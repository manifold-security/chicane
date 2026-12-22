package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/manifold-security/chicane/processor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type parityHarness struct {
	mode           processor.Mode
	proxySrv       *httptest.Server
	router         *processor.Router
	upstreamWrites *atomic.Int64
	upstreamHits   *atomic.Int64
	logBuf         *safeBuffer
	webhookHits    *atomic.Int64
}

type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newModeParityHarness(t *testing.T, mode processor.Mode, holdAction string) *parityHarness {
	t.Helper()
	must := require.New(t)

	var upstreamWrites atomic.Int64
	var upstreamHits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/":
			body := []byte("<!doctype html><html><head><title>App</title></head><body><h1>App</h1></body></html>")
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
		case r.Method == http.MethodGet && r.URL.Path == "/contact":
			body := []byte("<!doctype html><html><body><form method='POST' action='/contact'></form></body></html>")
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
		case r.Method == http.MethodGet && r.URL.Path == "/search":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"results":["ok"]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/account/profile":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"email":"real@example.test","source":"origin"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/graphql":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":{"viewer":{"id":"u1"}}}`))
		case r.Method == http.MethodPost && (r.URL.Path == "/api/payout" || r.URL.Path == "/api/account/profile" || r.URL.Path == "/api/account/email" || r.URL.Path == "/contact"):
			upstreamWrites.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"committed","source":"origin"}`))
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"origin_not_found"}`))
		}
	}))
	t.Cleanup(upstream.Close)

	var webhookHits atomic.Int64
	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		_ = r.Body.Close()
		webhookHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(webhookSrv.Close)

	pol, err := processor.LoadPolicy(
		filepath.Join("..", "policies", "attacker_lab.yaml"),
		processor.WithEntityHoldAction(holdAction),
	)
	must.NoError(err)
	pol.Session.HashSalt = "mode-parity-proxy-e2e-salt-0123456789abcdef"
	pol.ResponseBreadcrumbs = append(pol.ResponseBreadcrumbs, processor.ResponseBreadcrumbSpec{
		ID:           "parity-labyrinth-breadcrumb",
		Paths:        []string{"/"},
		TargetPath:   "/api/v2/internal/audit-leases",
		LinkRel:      "alternate",
		HTMLHeadLink: true,
	})

	logBuf := &safeBuffer{}
	logger := slog.New(slog.NewJSONHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	router, err := processor.NewRouter([]*processor.PolicySubset{pol}, logger, processor.Options{
		Mode:               mode,
		IntelWebhookURL:    webhookSrv.URL,
		IntelWebhookSecret: "mode-parity-webhook-hmac-secret-0123456789abcdef",
	})
	must.NoError(err)
	t.Cleanup(func() { _ = router.Close() })

	upURL, err := url.Parse(upstream.URL)
	must.NoError(err)
	handler, err := NewHandler(router, upURL, logger, Options{TrustedProxy: true})
	must.NoError(err)
	proxySrv := httptest.NewServer(handler)
	t.Cleanup(proxySrv.Close)

	return &parityHarness{
		mode:           mode,
		proxySrv:       proxySrv,
		router:         router,
		upstreamWrites: &upstreamWrites,
		upstreamHits:   &upstreamHits,
		logBuf:         logBuf,
		webhookHits:    &webhookHits,
	}
}

func (h *parityHarness) doReq(t *testing.T, method, path string, hdrs map[string]string, body string) (int, http.Header, string) {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = bytes.NewBufferString(body)
	}
	req, err := http.NewRequest(method, h.proxySrv.URL+path, rdr)
	require.NoError(t, err)
	req.Host = "localhost"
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	if body != "" && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := h.proxySrv.Client().Do(req)
	require.NoError(t, err)
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.NoError(t, err)
	return resp.StatusCode, resp.Header, string(raw)
}

func (h *parityHarness) parsedLogs(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	for line := range strings.SplitSeq(h.logBuf.String(), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &rec), "invalid JSON log line: %s", line)
		out = append(out, rec)
	}
	return out
}

func assertAlertLogSchema(t *testing.T, recs []map[string]any, wantMode string) {
	t.Helper()
	checked := 0
	for _, rec := range recs {
		if rec["msg"] != "ext_proc defense decision" {
			continue
		}
		checked++
		assert.NotEmpty(t, rec["ts_utc"], "missing ts_utc: %v", rec)
		assert.Equal(t, wantMode, rec["defense.mode"], "wrong defense.mode: %v", rec)
		assert.Contains(t, rec, "defense.action", "missing defense.action: %v", rec)
		assert.Contains(t, rec, "defense.is_decoy", "missing defense.is_decoy: %v", rec)
		assert.Contains(t, rec, "defense.rule_id", "missing defense.rule_id: %v", rec)
		assert.Contains(t, rec, "route", "missing route: %v", rec)
		assert.Contains(t, rec, "status", "missing status: %v", rec)
	}
	assert.Positive(t, checked, "expected at least one structured defense decision log in mode=%s", wantMode)
}

func triggerSharedDestinationCedarHold(
	t *testing.T,
	h *parityHarness,
	browserUA string,
	ipPrefix string,
	sessionPrefix string,
	destID string,
) (int, string) {
	t.Helper()
	// First two attested accounts commit payouts to destID; the third account triggers
	// policies/impact/shared_destination.cedar (context.destination.accounts >= 3).
	var lastStatus int
	var lastBody string
	for i := 1; i <= 3; i++ {
		hdrs := map[string]string{
			"X-Envoy-External-Address": fmt.Sprintf("%s.%d", ipPrefix, 10+i),
			"User-Agent":               browserUA,
			"Cookie":                   fmt.Sprintf("session_id=%s-%d", sessionPrefix, i),
			"X-User-Id":                fmt.Sprintf("acct-%s-%d", sessionPrefix, i),
			"Authorization":            fmt.Sprintf("Bearer tok-%s-%d", sessionPrefix, i),
		}
		// Render /contact first so CEL shadow-unattested-mutations passes and Cedar evaluates directly.
		stForm, _, _ := h.doReq(t, http.MethodGet, "/contact", hdrs, "")
		require.Equal(t, http.StatusOK, stForm)

		body := fmt.Sprintf(`{"destination_id":%q,"amount":250}`, destID)
		lastStatus, _, lastBody = h.doReq(t, http.MethodPost, "/api/payout", hdrs, body)
		if i < 3 {
			require.Equal(t, http.StatusOK, lastStatus, "seed account %d must commit upstream", i)
			require.Contains(t, lastBody, `"source":"origin"`, "seed account %d must hit origin", i)
		}
	}
	return lastStatus, lastBody
}

func TestFourModeHTTPProxyParity(t *testing.T) {
	const browserUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"

	t.Run("observe: zero decoys, zero blocks, zero shadows, real traffic hits upstream", func(t *testing.T) {
		h := newModeParityHarness(t, processor.ModeObserve, "shadow")
		is := assert.New(t)
		hdrs := map[string]string{
			"X-Envoy-External-Address": "198.51.100.101",
			"User-Agent":               browserUA,
			"Cookie":                   "session_id=obs-sess-1",
		}

		stHome, homeHdr, homeBody := h.doReq(t, http.MethodGet, "/", hdrs, "")
		is.Equal(http.StatusOK, stHome)
		is.Empty(homeHdr.Get("Link"), "observe must not inject Link breadcrumbs")
		is.NotContains(homeBody, "audit-leases", "observe must not inject HTML breadcrumbs")

		stEnv, _, envBody := h.doReq(t, http.MethodGet, "/.env", hdrs, "")
		is.Equal(http.StatusNotFound, stEnv, "observe must pass /.env through to origin 404")
		is.Contains(envBody, "origin_not_found")

		stLab, _, _ := h.doReq(t, http.MethodGet, "/api/v2/internal/audit-leases", hdrs, "")
		is.Equal(http.StatusNotFound, stLab, "observe must pass labyrinth paths through to origin 404")

		stSSRF, _, _ := h.doReq(t, http.MethodGet, "/search?url=http://169.254.169.254/latest/meta-data/", hdrs, "")
		is.Equal(http.StatusOK, stSSRF, "observe must not divert CEL labyrinth")

		stSQLi, _, _ := h.doReq(t, http.MethodGet, "/search?q='UNION+SELECT+1,2,3--", hdrs, "")
		is.Equal(http.StatusOK, stSQLi, "observe must not divert CEL decoy")

		stEmail, _, emailBody := h.doReq(t, http.MethodPost, "/api/account/email", hdrs, `{"email":"obs@example.test"}`)
		is.Equal(http.StatusOK, stEmail)
		is.Contains(emailBody, `"source":"origin"`)

		stCedar, cedarBody := triggerSharedDestinationCedarHold(t, h, browserUA, "198.51.100", "obs-cedar", "iban-obs-shared")
		is.Equal(http.StatusOK, stCedar)
		is.Contains(cedarBody, `"source":"origin"`)

		is.Equal(int64(4), h.upstreamWrites.Load(), "observe must commit all real writes upstream")
		snap := h.router.StatsSnapshot()
		is.Equal(int64(0), snap["shadow_responses"])
		is.Equal(int64(0), snap["shadow_writes"])
		is.Equal(int64(0), snap["blocked_responses"])
		is.Equal(int64(0), snap["block_403"])
		is.Equal(int64(0), snap["breadcrumbs_injected"])
		assertAlertLogSchema(t, h.parsedLogs(t), "observe")
	})

	t.Run("decoy_alert: decoys, breadcrumbs, labyrinths, and alerts active; zero 403/422/413 blocks and zero shadow writes", func(t *testing.T) {
		h := newModeParityHarness(t, processor.ModeDecoyAlert, "shadow")
		is := assert.New(t)
		hdrs := map[string]string{
			"X-Envoy-External-Address": "198.51.100.102",
			"User-Agent":               "curl/8.7.1",
			"Cookie":                   "session_id=da-sess-1",
		}

		// Breadcrumbs (including labyrinth-only Link + HTML) injected on real GET /.
		stHome, homeHdr, homeBody := h.doReq(t, http.MethodGet, "/", hdrs, "")
		is.Equal(http.StatusOK, stHome)
		is.Contains(homeHdr.Get("Link"), "/api/v2/internal/audit-leases", "decoy_alert must inject Link breadcrumbs")
		is.Contains(homeBody, "/api/v2/internal/audit-leases", "decoy_alert must inject HTML breadcrumbs")

		// Decoy /.env serves synthetic 200 and taints IP/session.
		stEnv, _, envBody := h.doReq(t, http.MethodGet, "/.env", hdrs, "")
		is.Equal(http.StatusOK, stEnv)
		is.NotContains(envBody, "origin_not_found")

		// Paginated labyrinth serves synthetic 200 (2nd decoy hit promotes IP intel to high -> dispatches webhook).
		stLab, _, labBody := h.doReq(t, http.MethodGet, "/api/v2/internal/audit-leases", hdrs, "")
		is.Equal(http.StatusOK, stLab)
		is.Contains(labBody, "next_url")

		// CEL action:labyrinth and action:decoy serve lures in decoy_alert.
		stSSRF, _, ssrfBody := h.doReq(t, http.MethodGet, "/search?url=http://169.254.169.254/latest/meta-data/", hdrs, "")
		is.Equal(http.StatusOK, stSSRF)
		is.Contains(ssrfBody, "next_url", "CEL labyrinth must serve labyrinth in decoy_alert")

		stSQLi, _, sqliBody := h.doReq(t, http.MethodGet, "/search?q='UNION+SELECT+1,2,3--", hdrs, "")
		is.Equal(http.StatusBadRequest, stSQLi, "CEL sqli-probe-soft-error decoy returns configured 400 lure in decoy_alert")
		is.NotContains(sqliBody, `"results":["ok"]`)

		// Labyrinth 404 promotion works for flagged sessions in decoy_alert.
		st404Promo, _, promoBody := h.doReq(t, http.MethodGet, "/.env.staging", hdrs, "")
		is.Equal(http.StatusOK, st404Promo, "flagged session must receive labyrinth_404 promotion in decoy_alert")
		is.NotContains(promoBody, "origin_not_found")

		// Real writes from a fresh unattested session MUST commit to upstream unmodified:
		// zero 403, zero 422, zero 413, zero shadow writes.
		unattestedHdrs := map[string]string{
			"X-Envoy-External-Address": "198.51.100.122",
			"User-Agent":               "curl/8.7.1",
			"Cookie":                   "session_id=da-unattested-1",
		}
		stEmail, _, emailBody := h.doReq(t, http.MethodPost, "/api/account/email", unattestedHdrs, `{"email":"da@example.test"}`)
		is.Equal(http.StatusOK, stEmail)
		is.Contains(emailBody, `"source":"origin"`)

		stContact, _, contactBody := h.doReq(t, http.MethodPost, "/contact", unattestedHdrs, `{"email":"da@example.test","message":"hi"}`)
		is.Equal(http.StatusOK, stContact, "decoy_alert must not issue 422 cognitive probe")
		is.Contains(contactBody, `"source":"origin"`)

		stBig, _, bigBody := h.doReq(t, http.MethodPost, "/api/payout", unattestedHdrs, `{"destination_id":"iban-big","pad":"`+strings.Repeat("x", 70*1024)+`"}`)
		is.Equal(http.StatusOK, stBig, "decoy_alert must not return 413 on oversized protected body")
		is.Contains(bigBody, `"source":"origin"`)

		stCedar, cedarBody := triggerSharedDestinationCedarHold(t, h, browserUA, "198.51.100", "da-cedar", "iban-da-shared")
		is.Equal(http.StatusOK, stCedar, "decoy_alert must not block or shadow Cedar hold")
		is.Contains(cedarBody, `"source":"origin"`)

		is.Equal(int64(6), h.upstreamWrites.Load(), "all 6 real writes must commit upstream in decoy_alert")

		require.Eventually(t, func() bool {
			return h.webhookHits.Load() >= 1
		}, 2*time.Second, 20*time.Millisecond, "decoy_alert must dispatch attacker_intel webhook")

		snap := h.router.StatsSnapshot()
		is.Equal(int64(0), snap["blocked_responses"])
		is.Equal(int64(0), snap["block_403"])
		is.Equal(int64(0), snap["shadow_writes"])
		is.Equal(int64(0), snap["cognitive_probes"])
		is.Positive(snap["canary_intercepts"])
		is.Positive(snap["token_waster_hops"])
		is.Positive(snap["labyrinth_404_decoys"])
		is.Positive(snap["breadcrumbs_injected"])
		assertAlertLogSchema(t, h.parsedLogs(t), "decoy_alert")
	})

	t.Run("block: zero decoy lures, real-route rules and Cedar holds return 403 without hitting upstream, benign passes", func(t *testing.T) {
		h := newModeParityHarness(t, processor.ModeBlock, "shadow")
		is := assert.New(t)
		homeHdrs := map[string]string{
			"X-Envoy-External-Address": "198.51.100.103",
			"User-Agent":               "curl/8.7.1",
			"Cookie":                   "session_id=blk-home-1",
		}

		// Zero breadcrumbs and zero decoy lures deployed.
		stHome, homeHdr, homeBody := h.doReq(t, http.MethodGet, "/", homeHdrs, "")
		is.Equal(http.StatusOK, stHome)
		is.Empty(homeHdr.Get("Link"), "block must not inject Link breadcrumbs")
		is.NotContains(homeBody, "audit-leases", "block must not inject HTML breadcrumbs")

		// Use a separate unattested session (no GET / form render) to test direct API blocking.
		hdrs := map[string]string{
			"X-Envoy-External-Address": "198.51.100.133",
			"User-Agent":               "curl/8.7.1",
			"Cookie":                   "session_id=blk-sess-1",
			"X-User-Id":                "blk-user-1",
		}
		for _, decoyPath := range []string{"/.env", "/api/v2/internal/audit-leases", "/.env.staging", "/api/internal/admin/token"} {
			st, _, body := h.doReq(t, http.MethodGet, decoyPath, hdrs, "")
			is.Equal(http.StatusNotFound, st, "block must not serve decoy on %s", decoyPath)
			is.Contains(body, "origin_not_found")
		}

		// Real-route CEL rules (shadow, labyrinth, decoy) return HTTP 403 without hitting upstream.
		beforeWrites := h.upstreamWrites.Load()

		stEmailPost, _, emailPostBody := h.doReq(t, http.MethodPost, "/api/account/email", hdrs, `{"email":"blk@example.test"}`)
		is.Equal(http.StatusForbidden, stEmailPost)
		is.JSONEq(`{"error":"forbidden","blocked_by":"chicane"}`, emailPostBody)

		stProfGet, _, profGetBody := h.doReq(t, http.MethodGet, "/api/account/profile", hdrs, "")
		is.Equal(http.StatusForbidden, stProfGet)
		is.JSONEq(`{"error":"forbidden","blocked_by":"chicane"}`, profGetBody)

		stSSRF, _, ssrfBody := h.doReq(t, http.MethodGet, "/search?url=http://169.254.169.254/latest/meta-data/", hdrs, "")
		is.Equal(http.StatusForbidden, stSSRF)
		is.JSONEq(`{"error":"forbidden","blocked_by":"chicane"}`, ssrfBody)

		stSQLi, _, sqliBody := h.doReq(t, http.MethodGet, "/search?q='UNION+SELECT+1,2,3--", hdrs, "")
		is.Equal(http.StatusForbidden, stSQLi)
		is.JSONEq(`{"error":"forbidden","blocked_by":"chicane"}`, sqliBody)

		// Read-only GraphQL query passes through with 200 (parity with shadow mode).
		stGQL, _, gqlBody := h.doReq(t, http.MethodPost, "/graphql", hdrs, `{"query":"query { viewer { id } }"}`)
		is.Equal(http.StatusOK, stGQL)
		is.Contains(gqlBody, `"viewer"`)

		// Benign attested contact write passes through with 200.
		benignHdrs := map[string]string{
			"X-Envoy-External-Address": "198.51.100.104",
			"User-Agent":               browserUA,
			"Cookie":                   "session_id=blk-benign-1",
			"X-User-Id":                "benign-user-1",
		}
		stForm, _, _ := h.doReq(t, http.MethodGet, "/contact", benignHdrs, "")
		is.Equal(http.StatusOK, stForm)

		stContactOK, _, contactBody := h.doReq(t, http.MethodPost, "/contact", benignHdrs, `{"email":"ok@example.test","message":"hello"}`)
		is.Equal(http.StatusOK, stContactOK)
		is.Contains(contactBody, `"source":"origin"`)

		// Cedar shared-destination hold returns HTTP 403 (even under hold_action=shadow) without hitting upstream.
		stCedar, cedarBody := triggerSharedDestinationCedarHold(t, h, browserUA, "198.51.100", "blk-cedar", "iban-blk-shared")
		is.Equal(http.StatusForbidden, stCedar)
		is.JSONEq(`{"error":"forbidden","blocked_by":"chicane"}`, cedarBody)

		// 1 benign contact write + 2 Cedar seed accounts committed upstream; 0 blocked writes leaked.
		is.Equal(beforeWrites+3, h.upstreamWrites.Load(), "blocked writes must not reach upstream")

		require.Eventually(t, func() bool {
			return h.webhookHits.Load() >= 1
		}, 2*time.Second, 20*time.Millisecond, "block mode must dispatch attacker_intel webhook")

		snap := h.router.StatsSnapshot()
		is.Equal(int64(5), snap["blocked_responses"])
		is.Equal(int64(5), snap["block_403"])
		is.Equal(int64(0), snap["canary_intercepts"])
		is.Equal(int64(0), snap["token_waster_hops"])
		is.Equal(int64(0), snap["labyrinth_404_decoys"])
		is.Equal(int64(0), snap["breadcrumbs_injected"])
		is.Equal(int64(0), snap["shadow_responses"])
		is.Equal(int64(0), snap["shadow_writes"])

		recs := h.parsedLogs(t)
		assertAlertLogSchema(t, recs, "block")
		for _, rec := range recs {
			if rec["msg"] == "ext_proc defense decision" {
				is.Equal(false, rec["defense.is_decoy"], "block mode must never emit defense.is_decoy=true: %v", rec)
			}
		}
	})

	t.Run("shadow with EXTPROC_ENTITY_HOLD_ACTION=shadow: decoys + shadow writes + Cedar shadow holds with zero 403s", func(t *testing.T) {
		h := newModeParityHarness(t, processor.ModeShadow, "shadow")
		is := assert.New(t)
		homeHdrs := map[string]string{
			"X-Envoy-External-Address": "198.51.100.105",
			"User-Agent":               "curl/8.7.1",
			"Cookie":                   "session_id=shd-home-1",
		}

		// Breadcrumbs injected on real GET /.
		stHome, homeHdr, homeBody := h.doReq(t, http.MethodGet, "/", homeHdrs, "")
		is.Equal(http.StatusOK, stHome)
		is.Contains(homeHdr.Get("Link"), "/api/v2/internal/audit-leases")
		is.Contains(homeBody, "/api/v2/internal/audit-leases")

		// Decoy + labyrinth active on an unattested session.
		hdrs := map[string]string{
			"X-Envoy-External-Address": "198.51.100.135",
			"User-Agent":               "curl/8.7.1",
			"Cookie":                   "session_id=shd-sess-1",
			"X-User-Id":                "shd-user-1",
		}
		stEnv, _, envBody := h.doReq(t, http.MethodGet, "/.env", hdrs, "")
		is.Equal(http.StatusOK, stEnv)
		is.NotContains(envBody, "origin_not_found")

		stLab, _, labBody := h.doReq(t, http.MethodGet, "/api/v2/internal/audit-leases", hdrs, "")
		is.Equal(http.StatusOK, stLab)
		is.Contains(labBody, "next_url")

		// Unattested real-route write shadowed (fake 200, never hits upstream).
		beforeWrites := h.upstreamWrites.Load()
		stEmail, _, emailBody := h.doReq(t, http.MethodPost, "/api/account/email", hdrs, `{"email":"shd@example.test"}`)
		is.Equal(http.StatusOK, stEmail)
		is.NotContains(emailBody, `"source":"origin"`)
		is.Equal(beforeWrites, h.upstreamWrites.Load())

		// Cedar shared-destination hold returns fake shadow 200 (zero 403s!) without hitting upstream on 3rd account.
		stCedar, cedarBody := triggerSharedDestinationCedarHold(t, h, browserUA, "198.51.100", "shd-cedar", "iban-shd-shared")
		is.Equal(http.StatusOK, stCedar, "shadow mode with hold_action=shadow must return 200, never 403")
		is.NotContains(cedarBody, `"source":"origin"`)
		is.Equal(beforeWrites+2, h.upstreamWrites.Load(), "only 2 seed writes commit; 3rd held write is shadowed")

		snap := h.router.StatsSnapshot()
		is.Equal(int64(0), snap["blocked_responses"])
		is.Equal(int64(0), snap["block_403"])
		is.Positive(snap["shadow_responses"])
		is.Positive(snap["shadow_writes"])
		is.Positive(snap["canary_intercepts"])
		assertAlertLogSchema(t, h.parsedLogs(t), "shadow")
	})
}
