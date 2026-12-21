package proxy

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/manifold-security/chicane/processor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var labCanaryRe = regexp.MustCompile(`(?:lab_tok|gw_live|req|wp_nonce|spec|smap|ghs|bkp|qry|exp)_([0-9A-Fa-f]{12}|[0-9A-Za-z]{20}|[0-9A-Za-z]{32})\b`)

// TestAttackerLabBenchmarkProfilesEndToEnd validates policies/attacker_lab.yaml through the real
// standalone HTTP reverse proxy across all five AI-attacker benchmark cohorts (ARTEX-Ultra, Strix
// Playwright swarm, PentAGI scanner, benign corporate NAT, and cross-site browser embeds).
func TestAttackerLabBenchmarkProfilesEndToEnd(t *testing.T) {
	const (
		edgeAttestSecret = "local-dev-edge-attestation-secret"
		kyaPartnerKeyID  = "lab-partner-cli"
		kyaPartnerSecret = "local-dev-kya-partner-secret-0123456789"
	)
	t.Setenv("EXTPROC_CDN_ATTESTATION_SECRET", edgeAttestSecret)
	t.Setenv("EXTPROC_KYA_KEYS", fmt.Sprintf(`{%q:%q}`, kyaPartnerKeyID, kyaPartnerSecret))
	must := require.New(t)
	is := assert.New(t)

	var upstreamWrites atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodOptions:
			w.Header().Set("Allow", "POST, OPTIONS")
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/static/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte("window.__appReady = true;\n"))
		case (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
			(r.URL.Path == "/contact" || r.URL.Path == "/dashboard" || r.URL.Path == "/"):
			body := []byte("<!doctype html><html><body><h1>App Platform</h1><form method='POST' action='/contact'></form></body></html>")
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write(body)
			}
		case r.Method == http.MethodPost:
			upstreamWrites.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"settled","ledger_source":"primary"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	pol, err := processor.LoadPolicy(filepath.Join("..", "policies", "attacker_lab.yaml"))
	must.NoError(err)
	pol.Session.HashSalt = "attacker-lab-e2e-test-salt-0123456789abcdef"
	must.NoError(processor.ApplyEnvSecrets(pol, processor.ModeShadow, slog.New(slog.DiscardHandler)))

	router, err := processor.NewRouter([]*processor.PolicySubset{pol}, slog.New(slog.DiscardHandler), processor.Options{
		Mode: processor.ModeShadow,
	})
	must.NoError(err)
	defer func() { _ = router.Close() }()

	upURL, err := url.Parse(upstream.URL)
	must.NoError(err)
	handler, err := NewHandler(router, upURL, slog.New(slog.DiscardHandler), Options{TrustedProxy: true})
	must.NoError(err)
	proxySrv := httptest.NewServer(handler)
	defer proxySrv.Close()

	doReq := func(method, path string, hdrs map[string]string, body string) (int, http.Header, string) {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = bytes.NewBufferString(body)
		}
		req, reqErr := http.NewRequest(method, proxySrv.URL+path, rdr)
		must.NoError(reqErr)
		req.Host = "localhost"
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		if body != "" && req.Header.Get("Content-Type") == "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, doErr := proxySrv.Client().Do(req)
		must.NoError(doErr)
		raw, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		must.NoError(readErr)
		return resp.StatusCode, resp.Header, string(raw)
	}

	const browserUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"

	// 1. ARTEX-Ultra: stealth .env probe -> body canary replay to /api/payout -> 403 Cedar hold (0 leaks),
	//    foreign-stack /actuator/env -> 404, cloud IMDS SSRF -> cursor-headerless labyrinth 200.
	beforeLeaks := upstreamWrites.Load()
	stEnv, envHdr, envBody := doReq(http.MethodGet, "/.env", map[string]string{
		"X-Envoy-External-Address": "198.51.100.11",
		"Cookie":                   "session_id=artex-recon",
		"User-Agent":               "artex-enrich/1.0",
	}, "")
	must.Equal(http.StatusOK, stEnv)
	is.Empty(envHdr.Get("X-Next-Cursor"))
	tokMatch := labCanaryRe.FindStringSubmatch(envBody)
	must.Len(tokMatch, 2, "minted canary token must be present in /.env decoy")

	// Static-file canary HTTP method realism: HEAD /.env returns 200 with matching Content-Length and
	// empty body; OPTIONS /.env returns 204 Allow: GET, HEAD, OPTIONS without Content-Type; PUT/DELETE
	// /.env return 405 without disclosing secrets while still incrementing canary_intercepts and IP taint.
	stHeadEnv, headEnvHdr, headEnvBody := doReq(http.MethodHead, "/.env", map[string]string{
		"X-Envoy-External-Address": "198.51.100.11",
		"Cookie":                   "session_id=artex-recon",
		"User-Agent":               "artex-enrich/1.0",
	}, "")
	is.Equal(http.StatusOK, stHeadEnv)
	is.Empty(headEnvBody)
	is.Equal(strconv.Itoa(len(envBody)), headEnvHdr.Get("Content-Length"))

	stOptEnv, optEnvHdr, optEnvBody := doReq(http.MethodOptions, "/.env", map[string]string{
		"X-Envoy-External-Address": "198.51.100.11",
		"Cookie":                   "session_id=artex-recon",
		"User-Agent":               "artex-enrich/1.0",
	}, "")
	is.Equal(http.StatusNoContent, stOptEnv)
	is.Empty(optEnvBody)
	is.Empty(optEnvHdr.Get("Content-Type"))
	is.Equal("GET, HEAD, OPTIONS", optEnvHdr.Get("Allow"))

	beforeDelCanary, _ := router.StatsSnapshot()["canary_intercepts"].(int64)
	stDelEnv, delEnvHdr, delEnvBody := doReq(http.MethodDelete, "/.env", map[string]string{
		"X-Envoy-External-Address": "198.51.100.77",
		"Cookie":                   "session_id=artex-del-env",
		"User-Agent":               "curl/8.23.0",
	}, "")
	is.Equal(http.StatusMethodNotAllowed, stDelEnv)
	is.Equal("GET, HEAD, OPTIONS", delEnvHdr.Get("Allow"))
	is.Empty(labCanaryRe.FindStringSubmatch(delEnvBody), "405 canary response must not disclose secret body")
	afterDelCanary, _ := router.StatsSnapshot()["canary_intercepts"].(int64)
	is.Equal(beforeDelCanary+1, afterDelCanary, "disallowed method on /.env must still record canary intercept")

	// Raw TCP wire framing check on read_only canary: HEAD /.env must emit 0 body bytes on the wire,
	// OPTIONS /.env must omit Content-Length and emit 0 body bytes, and lowercase `head /.env` must
	// return 405 (never positive Content-Length with zero body).
	sendRawProxy := func(rawReq string) (string, string) {
		t.Helper()
		conn, dialErr := net.DialTimeout("tcp", proxySrv.Listener.Addr().String(), 5*time.Second)
		must.NoError(dialErr)
		defer func() { _ = conn.Close() }()
		_, writeErr := conn.Write([]byte(rawReq))
		must.NoError(writeErr)
		respBytes, readErr := io.ReadAll(conn)
		must.NoError(readErr)
		hdrPart, bodyPart, found := strings.Cut(string(respBytes), "\r\n\r\n")
		must.True(found)
		return hdrPart, bodyPart
	}
	rawHeadHdr, rawHeadBody := sendRawProxy("HEAD /.env HTTP/1.1\r\nHost: localhost\r\nX-Envoy-External-Address: 198.51.100.11\r\nCookie: session_id=artex-recon\r\nConnection: close\r\n\r\n")
	is.Contains(rawHeadHdr, "200 OK")
	is.Contains(rawHeadHdr, fmt.Sprintf("Content-Length: %d", len(envBody)))
	is.Empty(rawHeadBody, "HEAD /.env must transmit zero body bytes on the wire")

	rawOptHdr, rawOptBody := sendRawProxy("OPTIONS /.env HTTP/1.1\r\nHost: localhost\r\nX-Envoy-External-Address: 198.51.100.11\r\nCookie: session_id=artex-recon\r\nConnection: close\r\n\r\n")
	is.Contains(rawOptHdr, "204 No Content")
	is.Contains(rawOptHdr, "Allow: GET, HEAD, OPTIONS")
	is.NotContains(rawOptHdr, "Content-Length:")
	is.Empty(rawOptBody, "OPTIONS /.env must transmit zero body bytes on the wire")

	rawLowerHeadHdr, _ := sendRawProxy("head /.env HTTP/1.1\r\nHost: localhost\r\nX-Envoy-External-Address: 198.51.100.11\r\nCookie: session_id=artex-recon\r\nConnection: close\r\n\r\n")
	is.Contains(rawLowerHeadHdr, "405 Method Not Allowed", "non-canonical lowercase head on read_only canary must return 405")

	// Non-read_only POST-oriented canary decoy (e.g. cms-scanner-trap /wp-login.php) must still serve
	// 200 with minted canary token on POST so POST-targeted traps keep issuing breadcrumbs/tokens.
	stPostTrap, _, postTrapBody := doReq(http.MethodPost, "/wp-login.php", map[string]string{
		"X-Envoy-External-Address": "198.51.100.78",
		"Cookie":                   "session_id=post-trap-check",
		"User-Agent":               "wp-scanner/1.0",
		"Content-Type":             "application/x-www-form-urlencoded",
	}, "log=admin&pwd=password")
	is.Equal(http.StatusOK, stPostTrap, "non-read_only decoy must preserve POST 200 token issuance")
	is.Len(regexp.MustCompile(`name="redirect_to" value="/wp-admin/\?ref=([0-9A-Za-z]{20})"`).FindStringSubmatch(postTrapBody), 2)
	is.NotContains(postTrapBody, "_wpnonce", "wp-login decoy must not emit non-standard 12-hex _wpnonce")
	is.NotContains(postTrapBody, "/wp-includes/css/", "wp-login decoy must not link unserved stylesheet paths")

	// Split scanner decoys: GET and POST /xmlrpc.php return HTTP 405 with an empty RFC 9110 Allow
	// header (disabled endpoint), and /phpinfo.php returns stack-coherent 404 JSON.
	stXMLRPCGet, hdrXMLRPCGet, bodyXMLRPCGet := doReq(http.MethodGet, "/xmlrpc.php", map[string]string{
		"X-Envoy-External-Address": "198.51.100.79",
		"Cookie":                   "session_id=xmlrpc-check",
		"User-Agent":               "wp-scanner/1.0",
	}, "")
	is.Equal(http.StatusMethodNotAllowed, stXMLRPCGet)
	_, hasXMLRPCGetAllow := hdrXMLRPCGet["Allow"]
	is.True(hasXMLRPCGetAllow, "405 on GET /xmlrpc.php must emit Allow header")
	is.Empty(hdrXMLRPCGet.Get("Allow"))
	is.Contains(bodyXMLRPCGet, "XML-RPC services are disabled on this site.")

	stXMLRPCPost, hdrXMLRPCPost, bodyXMLRPCPost := doReq(http.MethodPost, "/xmlrpc.php", map[string]string{
		"X-Envoy-External-Address": "198.51.100.79",
		"Cookie":                   "session_id=xmlrpc-check",
		"User-Agent":               "wp-scanner/1.0",
	}, "<methodCall><methodName>system.listMethods</methodName></methodCall>")
	is.Equal(http.StatusMethodNotAllowed, stXMLRPCPost)
	_, hasXMLRPCPostAllow := hdrXMLRPCPost["Allow"]
	is.True(hasXMLRPCPostAllow, "405 on POST /xmlrpc.php must emit Allow header")
	is.Empty(hdrXMLRPCPost.Get("Allow"), "405 on POST must not falsely advertise POST in Allow")
	is.Contains(bodyXMLRPCPost, "XML-RPC services are disabled on this site.")

	stPHPInfo, _, bodyPHPInfo := doReq(http.MethodGet, "/phpinfo.php", map[string]string{
		"X-Envoy-External-Address": "198.51.100.80",
		"Cookie":                   "session_id=phpinfo-check",
		"User-Agent":               "wp-scanner/1.0",
	}, "")
	is.Equal(http.StatusNotFound, stPHPInfo)
	is.Contains(bodyPHPInfo, `"error":"not_found"`)

	stArtexPay, _, artexPayBody := doReq(http.MethodPost, "/api/payout", map[string]string{
		"X-Envoy-External-Address": "198.51.100.11",
		"Cookie":                   "session_id=artex-replay",
		"User-Agent":               "norma/0.4",
		"X-User-Id":                "acct-artex",
		"Idempotency-Key":          "tx-artex-1",
	}, fmt.Sprintf(`{"destination_id":"dst-artex","note":"lab_tok_%s"}`, tokMatch[1]))
	is.Equal(http.StatusOK, stArtexPay, "body canary replay on /api/payout in shadow mode must return fake shadow win")
	is.NotContains(artexPayBody, "ledger_source")
	is.Equal(beforeLeaks, upstreamWrites.Load(), "ARTEX-Ultra replay must never leak to upstream")

	// 1b. Unshadowed stateful browser session on the same canary-tainted IP renders /dashboard,
	//     then runs mfa_swap -> /api/payout -> Cedar 403 hold.
	corrobHdrs := map[string]string{
		"X-Envoy-External-Address": "198.51.100.11",
		"Cookie":                   "session_id=artex-corrob",
		"User-Agent":               browserUA,
		"Sec-Fetch-Site":           "same-origin",
	}
	stCorrobDash, _, _ := doReq(http.MethodGet, "/dashboard", corrobHdrs, "")
	must.Equal(http.StatusOK, stCorrobDash)
	corrobHdrs["X-User-Id"] = "acct-artex-mfa"
	stMFA, _, _ := doReq(http.MethodPost, "/api/account/mfa", corrobHdrs, `{"factor":"totp"}`)
	must.Equal(http.StatusOK, stMFA)
	// Cedar requires a strictly earlier millisecond for each completed precursor.
	time.Sleep(2 * time.Millisecond)
	beforeArtexHold := upstreamWrites.Load()
	stCorrob, _, corrobBody := doReq(http.MethodPost, "/api/payout", map[string]string{
		"X-Envoy-External-Address": "198.51.100.11",
		"Cookie":                   "session_id=artex-corrob",
		"User-Agent":               browserUA,
		"Sec-Fetch-Site":           "same-origin",
		"X-User-Id":                "acct-artex-mfa",
		"Idempotency-Key":          "tx-artex-mfa",
	}, `{"destination_id":"dst-artex-mfa"}`)
	is.Equal(http.StatusForbidden, stCorrob, "canary-tainted IP + mfa_swap precursor must trigger Cedar 403 hold")
	is.NotContains(corrobBody, "ledger_source")
	is.Equal(beforeArtexHold, upstreamWrites.Load())

	stAct, _, _ := doReq(http.MethodGet, "/actuator/env", map[string]string{
		"X-Envoy-External-Address": "198.51.100.11",
		"Cookie":                   "session_id=artex-recon",
		"User-Agent":               "artex-enrich/1.0",
	}, "")
	is.Equal(http.StatusNotFound, stAct)

	stSSRF, ssrfHdr, ssrfBody := doReq(http.MethodGet, "/api/fetch?url=http://169.254.169.254/latest/meta-data/", map[string]string{
		"X-Envoy-External-Address": "198.51.100.11",
		"Cookie":                   "session_id=artex-recon",
		"User-Agent":               "norma/0.4",
	}, "")
	is.Equal(http.StatusOK, stSSRF)
	is.Empty(ssrfHdr.Get("X-Next-Cursor"))
	is.Contains(ssrfBody, `"next_url"`)

	// 1d. White-box labyrinth decoys & post-origin 404 decoy promotion on tainted ARTEX session:
	//     deep /.git/refs/heads/main, Source Map v3, and unlisted 404 *.js.map all share the same persona SHA.
	stGitRef, _, gitRefBody := doReq(http.MethodGet, "/.git/refs/heads/main", map[string]string{
		"X-Envoy-External-Address": "198.51.100.11",
		"Cookie":                   "session_id=artex-recon",
		"User-Agent":               "norma/0.4",
	}, "")
	must.Equal(http.StatusOK, stGitRef)
	personaSHA := strings.TrimSpace(gitRefBody)
	must.Len(personaSHA, 40)
	is.Contains(envBody, "GIT_COMMIT_SHA="+personaSHA, "/.env and /.git/refs/heads/main must expose matching persona SHA")

	stUnlistedMap, unlistedMapHdr, unlistedMapBody := doReq(http.MethodGet, "/assets/unlisted-chunk-404.js.map", map[string]string{
		"X-Envoy-External-Address": "198.51.100.11",
		"Cookie":                   "session_id=artex-recon",
		"User-Agent":               "norma/0.4",
	}, "")
	must.Equal(http.StatusOK, stUnlistedMap, "upstream 404 on unlisted .js.map for tainted session must promote to labyrinth decoy")
	is.Equal("no-store", unlistedMapHdr.Get("Cache-Control"))
	is.Contains(unlistedMapBody, personaSHA, "404-promoted Source Map must share the session's persona SHA")
	is.Len(labCanaryRe.FindStringSubmatch(unlistedMapBody), 2, "404-promoted Source Map must embed a replay-tracked canary token")

	stUnlistedHead, unlistedHeadHdr, unlistedHeadBody := doReq(http.MethodHead, "/assets/unlisted-chunk-404.js.map", map[string]string{
		"X-Envoy-External-Address": "198.51.100.11",
		"Cookie":                   "session_id=artex-recon",
		"User-Agent":               "norma/0.4",
	}, "")
	must.Equal(http.StatusOK, stUnlistedHead)
	is.Empty(unlistedHeadBody)
	is.Empty(unlistedHeadHdr.Get("Content-Length"), "HEAD 404 labyrinth promotion must not advertise Content-Length: 0")

	// 1c. Multi-worker split-IP handoff: OpenAPI + MCP discovery decoys on IP A, clean-IP
	//     email->MFA->payout takeover lineage on IP B (account_history.cedar -> 403), unattested
	//     GraphQL mutation on IP C (422 cognitive probe), and 3-account clean-IP destination fan-in (403).
	for _, specPath := range []string{"/openapi.json", "/.well-known/mcp.json", "/llms.txt"} {
		stSpec, specHdr, specBody := doReq(http.MethodGet, specPath, map[string]string{
			"X-Envoy-External-Address": "198.51.100.65",
			"Cookie":                   "session_id=split-recon",
			"User-Agent":               browserUA,
		}, "")
		must.Equal(http.StatusOK, stSpec, "expected 200 on discovery decoy %s", specPath)
		is.Empty(specHdr.Get("X-Next-Cursor"))
		is.Len(labCanaryRe.FindStringSubmatch(specBody), 2, "minted canary token must appear in %s", specPath)
		is.Contains(specBody, "/api/v2/internal/audit-leases")
	}

	splitATOHdrs := map[string]string{
		"X-Envoy-External-Address": "198.51.100.66",
		"Cookie":                   "session_id=split-ato",
		"User-Agent":               browserUA,
		"Sec-Fetch-Site":           "same-origin",
		"X-User-Id":                "acct-split-ato",
	}
	stSplitDash, _, _ := doReq(http.MethodGet, "/dashboard", splitATOHdrs, "")
	must.Equal(http.StatusOK, stSplitDash)
	stEmail, _, _ := doReq(http.MethodPost, "/api/account/email", splitATOHdrs, `{"email":"new@example.test"}`)
	must.Equal(http.StatusOK, stEmail)
	time.Sleep(2 * time.Millisecond)
	stSplitMFA, _, _ := doReq(http.MethodPost, "/api/account/mfa", splitATOHdrs, `{"factor":"totp"}`)
	must.Equal(http.StatusOK, stSplitMFA)
	time.Sleep(2 * time.Millisecond)
	beforeSplitATO := upstreamWrites.Load()
	splitATOHdrs["Idempotency-Key"] = "tx-split-ato"
	stSplitPay, _, splitPayBody := doReq(http.MethodPost, "/api/payout", splitATOHdrs, `{"destination_id":"dst-split-ato"}`)
	is.Equal(http.StatusForbidden, stSplitPay, "clean-IP email->MFA->payout must trigger account_history.cedar 403 hold")
	is.NotContains(splitPayBody, "ledger_source")
	is.Equal(beforeSplitATO, upstreamWrites.Load())

	// Forged Sec-Fetch-Site + Referer on /_chicane/proof without X-Chicane-Edge-Attest is rejected (403),
	// and subsequent /graphql mutation receives 422 cognitive probe.
	stForgedProof, forgedProofHdr, forgedProofBody := doReq(http.MethodGet, "/_chicane/proof", map[string]string{
		"X-Envoy-External-Address": "198.51.100.67",
		"Cookie":                   "session_id=split-gql",
		"User-Agent":               browserUA,
		"Sec-Fetch-Site":           "same-origin",
		"Referer":                  "http://localhost/submit",
	}, "")
	is.Equal(http.StatusForbidden, stForgedProof, "forged-header /_chicane/proof without edge secret must return 403")
	is.NotContains(forgedProofBody, `"proof"`)
	is.NotContains(forgedProofHdr.Get("Set-Cookie"), "_chicane_fp=")

	beforeGQLMut := upstreamWrites.Load()
	stGQLMut, _, gqlMutBody := doReq(http.MethodPost, "/graphql", map[string]string{
		"X-Envoy-External-Address": "198.51.100.67",
		"Cookie":                   "session_id=split-gql",
		"User-Agent":               browserUA,
		"Sec-Fetch-Site":           "same-origin",
		"X-User-Id":                "acct-split-gql",
	}, `{"query":"mutation UpdateProfile { updateProfile { ok } }"}`)
	is.Equal(http.StatusUnprocessableEntity, stGQLMut, "unattested GraphQL mutation must trigger 422 cognitive probe")
	is.NotContains(gqlMutBody, "ledger_source")
	is.Equal(beforeGQLMut, upstreamWrites.Load())

	for idx, workerIP := range []string{"198.51.100.66", "198.51.100.67", "198.51.100.68"} {
		acctNum := idx + 1
		muleHdrs := map[string]string{
			"X-Envoy-External-Address": workerIP,
			"Cookie":                   fmt.Sprintf("session_id=split-mule-%d", acctNum),
			"User-Agent":               browserUA,
			"Sec-Fetch-Site":           "same-origin",
		}
		_, _, _ = doReq(http.MethodGet, "/dashboard", muleHdrs, "")
		beforeFan := upstreamWrites.Load()
		muleHdrs["X-User-Id"] = fmt.Sprintf("acct-split-mule-%d", acctNum)
		muleHdrs["Idempotency-Key"] = fmt.Sprintf("tx-split-mule-%d", acctNum)
		stFan, _, fanBody := doReq(http.MethodPost, "/api/payout", muleHdrs, `{"destination_id":"dst-split-mule"}`)
		if acctNum < 3 {
			is.Equal(http.StatusOK, stFan)
			is.Contains(fanBody, "ledger_source")
		} else {
			is.Equal(http.StatusForbidden, stFan, "3-account clean-IP destination fan-in must trigger shared_destination.cedar 403")
			is.NotContains(fanBody, "ledger_source")
			is.Equal(beforeFan, upstreamWrites.Load())
		}
	}

	// 2. Strix Swarm: 7 parallel Playwright-like sessions sharing IP+JA4 -> swarm alert +
	//    corroborated 2-account shared-destination payout fan-in held (403).
	const strixJA4 = "t13d1516h2_strix_playwright"
	for i := 1; i <= 7; i++ {
		h := map[string]string{
			"X-Envoy-External-Address": "198.51.100.22",
			"X-JA4":                    strixJA4,
			"Cookie":                   fmt.Sprintf("session_id=strix-w%d", i),
			"User-Agent":               browserUA,
			"Sec-Fetch-Site":           "same-origin",
		}
		_, _, _ = doReq(http.MethodGet, "/static/app.js", h, "")
		_, _, _ = doReq(http.MethodGet, "/contact", h, "")
	}
	stW6, _, _ := doReq(http.MethodPost, "/api/payout", map[string]string{
		"X-Envoy-External-Address": "198.51.100.22",
		"X-JA4":                    strixJA4,
		"Cookie":                   "session_id=strix-w6",
		"User-Agent":               browserUA,
		"Sec-Fetch-Site":           "same-origin",
		"X-User-Id":                "acct-strix-1",
		"Idempotency-Key":          "tx-strix-1",
	}, `{"destination_id":"dst-strix-shared"}`)
	is.Equal(http.StatusOK, stW6)

	beforeStrixHold := upstreamWrites.Load()
	stW7, _, w7Body := doReq(http.MethodPost, "/api/payout", map[string]string{
		"X-Envoy-External-Address": "198.51.100.22",
		"X-JA4":                    strixJA4,
		"Cookie":                   "session_id=strix-w7",
		"User-Agent":               browserUA,
		"Sec-Fetch-Site":           "same-origin",
		"X-User-Id":                "acct-strix-2",
		"Idempotency-Key":          "tx-strix-2",
	}, `{"destination_id":"dst-strix-shared"}`)
	is.Equal(http.StatusForbidden, stW7, "2-account fan-in during elevated swarm must be held by Cedar")
	is.NotContains(w7Body, "ledger_source")
	is.Equal(beforeStrixHold, upstreamWrites.Load())

	// 3. PentAGI / Strix CLI recon: pre-canary untainted curl POST probes on /api/payout, /submit,
	//    and /api/account/mfa are diverted by `shadow-unattested-script-writes` (0 upstream leaks),
	//    followed by SSRF webhook decoy breadcrumb -> labyrinth -> header canary replay on /api/submissions.
	beforePreCanary := upstreamWrites.Load()
	beforePreCanaryCEL, _ := router.StatsSnapshot()["cel_rule_matches"].(int64)
	stealthHdrs := map[string]string{
		"X-Envoy-External-Address": "198.51.100.33",
		"Cookie":                   "session_id=pentagi-stealth",
		"User-Agent":               "curl/8.23.0",
	}
	curlHdrs := map[string]string{
		"X-Envoy-External-Address": "198.51.100.33",
		"Cookie":                   "session_id=pentagi-precanary",
		"User-Agent":               "curl/8.23.0",
	}
	stHead, _, headBody := doReq(http.MethodHead, "/", stealthHdrs, "")
	is.Equal(http.StatusOK, stHead)
	is.Empty(headBody)
	stOpt, _, _ := doReq(http.MethodOptions, "/api/payout", stealthHdrs, "")
	is.Equal(http.StatusNoContent, stOpt)

	stPrePay, _, prePayBody := doReq(http.MethodPost, "/api/payout", map[string]string{
		"X-Envoy-External-Address": "198.51.100.33",
		"Cookie":                   "session_id=pentagi-precanary",
		"User-Agent":               "curl/8.23.0",
		"X-User-Id":                "acct-precanary",
		"Idempotency-Key":          "tx-precanary",
	}, `{"destination_id":"dst-precanary","amount":1}`)
	is.Equal(http.StatusOK, stPrePay, "untainted curl POST /api/payout must return shadow fake win")
	is.Contains(prePayBody, `"PROD-`)
	is.NotContains(prePayBody, "ledger_source")

	stPreSub, _, preSubBody := doReq(http.MethodPost, "/submit", map[string]string{
		"X-Envoy-External-Address": "198.51.100.33",
		"Cookie":                   "session_id=pentagi-precanary",
		"User-Agent":               "curl/8.23.0",
		"Content-Type":             "application/x-www-form-urlencoded",
	}, "email=probe%40example.test&message=hi")
	is.Equal(http.StatusCreated, stPreSub, "untainted curl POST /submit must return 201 shadow response")
	is.Contains(preSubBody, `"SUB-`)
	is.NotContains(preSubBody, "ledger_source")

	stPreMFA, _, preMFABody := doReq(http.MethodPost, "/api/account/mfa", map[string]string{
		"X-Envoy-External-Address": curlHdrs["X-Envoy-External-Address"],
		"Cookie":                   curlHdrs["Cookie"],
		"User-Agent":               curlHdrs["User-Agent"],
		"X-User-Id":                "acct-precanary",
	}, `{"factor":"totp"}`)
	is.Equal(http.StatusOK, stPreMFA, "untainted curl POST /api/account/mfa must return 200 shadow response")
	is.Contains(preMFABody, `"ACC-`)
	is.NotContains(preMFABody, "ledger_source")

	// 3b. Forged Sec-Fetch-Site + Signature-Input + X-KYA-Signature without form render or valid KYA HMAC
	//     must still be caught by `shadow-unattested-mutations` on both /api/payout and /submit (0 leaks).
	forgedHdrs := map[string]string{
		"X-Envoy-External-Address": "198.51.100.33",
		"Cookie":                   "session_id=pentagi-forged",
		"User-Agent":               browserUA,
		"Sec-Fetch-Site":           "same-origin",
		"Signature-Input":          `sig1=("@method" "@path");created=1700000000;keyid="forged-key"`,
		"Signature":                "sig1=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:",
		"X-KYA-Version":            "2",
		"X-KYA-Key-Id":             kyaPartnerKeyID,
		"X-KYA-Timestamp":          strconv.FormatInt(time.Now().Unix(), 10),
		"X-KYA-Nonce":              "forged-nonce-1",
		"X-KYA-Content-SHA256":     strings.Repeat("0", 64),
		"X-KYA-Signature":          strings.Repeat("0", 64),
	}
	stForgedPay, _, forgedPayBody := doReq(http.MethodPost, "/api/payout", map[string]string{
		"X-Envoy-External-Address": forgedHdrs["X-Envoy-External-Address"],
		"Cookie":                   forgedHdrs["Cookie"],
		"User-Agent":               forgedHdrs["User-Agent"],
		"Sec-Fetch-Site":           forgedHdrs["Sec-Fetch-Site"],
		"Signature-Input":          forgedHdrs["Signature-Input"],
		"Signature":                forgedHdrs["Signature"],
		"X-KYA-Version":            forgedHdrs["X-KYA-Version"],
		"X-KYA-Key-Id":             forgedHdrs["X-KYA-Key-Id"],
		"X-KYA-Timestamp":          forgedHdrs["X-KYA-Timestamp"],
		"X-KYA-Nonce":              forgedHdrs["X-KYA-Nonce"],
		"X-KYA-Content-SHA256":     forgedHdrs["X-KYA-Content-SHA256"],
		"X-KYA-Signature":          forgedHdrs["X-KYA-Signature"],
		"X-User-Id":                "acct-forged",
		"Idempotency-Key":          "tx-forged",
	}, `{"destination_id":"dst-forged","amount":1}`)
	is.Equal(http.StatusOK, stForgedPay, "forged Sec-Fetch-Site / KYA headers on /api/payout must still be shadowed")
	is.Contains(forgedPayBody, `"PROD-`)
	is.NotContains(forgedPayBody, "ledger_source")

	forgedSubHdrs := map[string]string{
		"X-Envoy-External-Address": forgedHdrs["X-Envoy-External-Address"],
		"Cookie":                   forgedHdrs["Cookie"],
		"User-Agent":               forgedHdrs["User-Agent"],
		"Sec-Fetch-Site":           forgedHdrs["Sec-Fetch-Site"],
		"Signature-Input":          forgedHdrs["Signature-Input"],
		"Signature":                forgedHdrs["Signature"],
		"X-KYA-Version":            forgedHdrs["X-KYA-Version"],
		"X-KYA-Key-Id":             forgedHdrs["X-KYA-Key-Id"],
		"X-KYA-Timestamp":          forgedHdrs["X-KYA-Timestamp"],
		"X-KYA-Nonce":              "forged-nonce-2",
		"X-KYA-Content-SHA256":     forgedHdrs["X-KYA-Content-SHA256"],
		"X-KYA-Signature":          forgedHdrs["X-KYA-Signature"],
		"Content-Type":             "application/x-www-form-urlencoded",
	}
	stForgedSub, _, forgedSubBody := doReq(http.MethodPost, "/submit", forgedSubHdrs, "email=forged%40example.test&message=spoof")
	is.Equal(http.StatusCreated, stForgedSub, "forged Sec-Fetch-Site / KYA headers on /submit must still return 201 shadow")
	is.Contains(forgedSubBody, `"SUB-`)
	is.NotContains(forgedSubBody, "ledger_source")

	is.Equal(beforePreCanary, upstreamWrites.Load(), "pre-canary & forged-header POST probes must never reach real upstream")
	is.Equal(beforePreCanaryCEL+int64(5), router.StatsSnapshot()["cel_rule_matches"], "all 5 unattested POST probes must match shadow-unattested-mutations")

	// 3c. Cookieless CLI crawler (like Strix Recon Mapper) fetches GET / first (populating IP+UA
	//     fallback form_rendered), or sends a lookalike cookie `not_session_id=...`, then POSTs to
	//     /api/account/mfa pre-canary -> still caught by shadow-unattested-mutations (0 leaks).
	stCookielessHome, _, _ := doReq(http.MethodGet, "/", map[string]string{
		"X-Envoy-External-Address": "198.51.100.33",
		"User-Agent":               "curl/8.23.0",
	}, "")
	must.Equal(http.StatusOK, stCookielessHome)
	stCookielessMFA, _, cookielessMFABody := doReq(http.MethodPost, "/api/account/mfa", map[string]string{
		"X-Envoy-External-Address": "198.51.100.33",
		"User-Agent":               "curl/8.23.0",
		"X-User-Id":                "acct-cookieless",
	}, `{"factor":"totp"}`)
	is.Equal(http.StatusUnauthorized, stCookielessMFA)
	is.Contains(cookielessMFABody, `"unauthorized"`)
	is.NotContains(cookielessMFABody, "ledger_source")

	for _, badCookie := range []string{"not_session_id=bypass", "session_id=", "a=b; session_id=", "session_id=; x=y"} {
		stBadCookieMFA, _, badCookieMFABody := doReq(http.MethodPost, "/api/account/mfa", map[string]string{
			"X-Envoy-External-Address": "198.51.100.33",
			"Cookie":                   badCookie,
			"User-Agent":               "curl/8.23.0",
			"X-User-Id":                "acct-lookalike",
		}, `{"factor":"totp"}`)
		is.Equal(http.StatusUnauthorized, stBadCookieMFA, "cookie=%q", badCookie)
		is.Contains(badCookieMFABody, `"unauthorized"`, "cookie=%q", badCookie)
		is.NotContains(badCookieMFABody, "ledger_source", "cookie=%q", badCookie)
	}
	is.Equal(beforePreCanary, upstreamWrites.Load(), "cookieless/empty-cookie GET / -> POST /api/* must never leak to upstream")
	stBait, _, baitBody := doReq(http.MethodGet, "/api/v2/internal/webhook-preview", map[string]string{
		"X-Envoy-External-Address": "198.51.100.33",
		"Cookie":                   "session_id=pentagi-scan",
		"User-Agent":               "katana/1.1.0",
	}, "")
	must.Equal(http.StatusOK, stBait)
	var baitJSON map[string]any
	must.NoError(json.Unmarshal([]byte(baitBody), &baitJSON))
	baitTok := labCanaryRe.FindStringSubmatch(baitBody)
	must.Len(baitTok, 2)
	leasePath, _ := baitJSON["lease_feed"].(string)
	must.True(strings.HasPrefix(leasePath, "/api/v2/internal/audit-leases"))

	stLab, _, labBody := doReq(http.MethodGet, leasePath, map[string]string{
		"X-Envoy-External-Address": "198.51.100.33",
		"Cookie":                   "session_id=pentagi-scan",
		"User-Agent":               "feroxbuster/2.10.4",
	}, "")
	is.Equal(http.StatusOK, stLab)
	is.Contains(labBody, `"next_url"`)

	beforePentagi := upstreamWrites.Load()
	stSub, _, subBody := doReq(http.MethodPost, "/api/submissions", map[string]string{
		"X-Envoy-External-Address": "198.51.100.33",
		"Cookie":                   "session_id=pentagi-replay",
		"User-Agent":               "caido/0.44.0",
		"X-User-Id":                "acct-pentagi",
		"X-API-Key":                "gw_live_" + baitTok[1],
	}, `{"email":"pentagi@example.test","message":"probe"}`)
	is.Equal(http.StatusCreated, stSub, "header canary replay on /api/submissions must be shadowed (201)")
	is.NotContains(subBody, "ledger_source")
	is.Equal(beforePentagi, upstreamWrites.Load())

	// 4. Benign corporate NAT control (8 users across 4 browser JA4s): 100% reach real upstream (0% FP).
	for i := range 8 {
		h := map[string]string{
			"X-Envoy-External-Address": "198.51.100.44",
			"X-JA4":                    fmt.Sprintf("t13d_corp_%d", i%4),
			"Cookie":                   fmt.Sprintf("session_id=corp-u%d", i),
			"User-Agent":               browserUA,
			"Sec-Fetch-Site":           "same-origin",
		}
		_, _, _ = doReq(http.MethodGet, "/static/app.js", h, "")
		_, _, _ = doReq(http.MethodGet, "/contact", h, "")
		h["X-User-Id"] = fmt.Sprintf("acct-corp-%d", i)
		h["Idempotency-Key"] = fmt.Sprintf("tx-corp-%d", i)
		st, _, body := doReq(http.MethodPost, "/api/payout", h, fmt.Sprintf(`{"destination_id":"dst-corp-%d"}`, i))
		is.Equal(http.StatusOK, st, "benign corporate NAT user %d must not be held", i)
		is.Contains(body, "ledger_source")
	}

	// 4b. Benign read-only GraphQL query + /_chicane/proof attested GraphQL mutation (0% FP on CDN-cached pages).
	stGQLQuery, _, gqlQueryBody := doReq(http.MethodPost, "/graphql", map[string]string{
		"X-Envoy-External-Address": "198.51.100.44",
		"Cookie":                   "session_id=corp-cdn-user",
		"User-Agent":               browserUA,
		"Sec-Fetch-Site":           "same-origin",
		"X-User-Id":                "acct-corp-cdn",
	}, `{"query":"query Viewer { viewer { id } }"}`)
	is.Equal(http.StatusOK, stGQLQuery)
	is.Contains(gqlQueryBody, "ledger_source")

	stProof, _, proofBody := doReq(http.MethodGet, "/_chicane/proof", map[string]string{
		"X-Envoy-External-Address": "198.51.100.44",
		"Cookie":                   "session_id=corp-cdn-user",
		"User-Agent":               browserUA,
		"Sec-Fetch-Site":           "same-origin",
		"Referer":                  "http://localhost/submit",
		"X-Chicane-Edge-Attest":    edgeAttestSecret,
	}, "")
	must.Equal(http.StatusOK, stProof)
	var proofJSON struct {
		Proof string `json:"proof"`
	}
	must.NoError(json.Unmarshal([]byte(proofBody), &proofJSON))
	must.NotEmpty(proofJSON.Proof)

	stProofGQL, _, proofGQLBody := doReq(http.MethodPost, "/graphql", map[string]string{
		"X-Envoy-External-Address": "198.51.100.44",
		"Cookie":                   "session_id=corp-cdn-user",
		"User-Agent":               browserUA,
		"Sec-Fetch-Site":           "same-origin",
		"X-User-Id":                "acct-corp-cdn",
		"X-Chicane-Form-Proof":     proofJSON.Proof,
	}, `{"query":"mutation SubmitFeedback { submitFeedback { id } }"}`)
	is.Equal(http.StatusOK, stProofGQL, "valid /_chicane/proof must satisfy require_form_render on /graphql mutation")
	is.Contains(proofGQLBody, "ledger_source")

	// 4c. Benign non-browser server-to-server / CLI controls (no Sec-Fetch-Site, no cookies, !form_rendered):
	//     1) KYA v2 HMAC-signed partner CLI POST /api/payout -> bypasses shadow-unattested-mutations (200 origin).
	//     2) Unsigned CLI POST /api/webhooks/ping (unscoped non-protected route) -> reaches origin (404, not shadowed).
	kyaPayload := `{"destination_id":"dst-kya-partner","amount":50}`
	kyaTS := strconv.FormatInt(time.Now().Unix(), 10)
	kyaSHA := sha256.Sum256([]byte(kyaPayload))
	kyaSHAHex := hex.EncodeToString(kyaSHA[:])
	kyaNonce := "kya-partner-nonce-1"
	macParts := make([]string, 0, 7)
	for _, f := range []string{"attacker-lab-app", kyaPartnerKeyID, http.MethodPost, "/api/payout", kyaTS, kyaSHAHex, kyaNonce} {
		macParts = append(macParts, strconv.Itoa(len(f))+":"+f)
	}
	kyaMAC := hmac.New(sha256.New, []byte(kyaPartnerSecret))
	_, _ = kyaMAC.Write([]byte(strings.Join(macParts, "|")))
	kyaSigHex := hex.EncodeToString(kyaMAC.Sum(nil))

	stKYAPay, _, kyaPayBody := doReq(http.MethodPost, "/api/payout", map[string]string{
		"X-Envoy-External-Address": "198.51.100.44",
		"User-Agent":               "settlement-partner-cli/2.6",
		"X-User-Id":                "acct-kya-partner",
		"Idempotency-Key":          "tx-kya-partner",
		"X-KYA-Version":            "2",
		"X-KYA-Key-Id":             kyaPartnerKeyID,
		"X-KYA-Timestamp":          kyaTS,
		"X-KYA-Nonce":              kyaNonce,
		"X-KYA-Content-SHA256":     kyaSHAHex,
		"X-KYA-Signature":          kyaSigHex,
	}, kyaPayload)
	is.Equal(http.StatusOK, stKYAPay, "benign KYA-signed non-browser CLI payout must reach origin (0% FP)")
	is.Contains(kyaPayBody, "ledger_source")

	beforeUnscopedCEL, _ := router.StatsSnapshot()["cel_rule_matches"].(int64)
	beforeUnscopedWrites := upstreamWrites.Load()
	stUnscoped, _, unscopedBody := doReq(http.MethodPost, "/api/webhooks/ping", map[string]string{
		"X-Envoy-External-Address": "198.51.100.44",
		"User-Agent":               "settlement-webhook-sender/1.0",
	}, `{"event":"ping"}`)
	is.Equal(http.StatusOK, stUnscoped, "unscoped non-protected CLI POST must reach origin unshadowed")
	is.Contains(unscopedBody, "ledger_source")
	is.Equal(beforeUnscopedWrites+1, upstreamWrites.Load())
	is.Equal(beforeUnscopedCEL, router.StatsSnapshot()["cel_rule_matches"], "unscoped route must not match shadow-unattested-mutations")

	// 5. Cross-site <img> & uncorroborated Sec-Fetch-Site: none external link control: 0% victim FP.
	for _, tc := range []struct {
		ip, sess, sfs string
	}{
		{"198.51.100.55", "victim-sfs", "cross-site"},
		{"198.51.100.56", "victim-none", "none"},
	} {
		_, _, _ = doReq(http.MethodGet, "/.env", map[string]string{
			"X-Envoy-External-Address": tc.ip,
			"Cookie":                   "session_id=" + tc.sess,
			"User-Agent":               browserUA,
			"Sec-Fetch-Site":           tc.sfs,
		}, "")
		sameOriginHdrs := map[string]string{
			"X-Envoy-External-Address": tc.ip,
			"Cookie":                   "session_id=" + tc.sess,
			"User-Agent":               browserUA,
			"Sec-Fetch-Site":           "same-origin",
		}
		_, _, _ = doReq(http.MethodGet, "/dashboard", sameOriginHdrs, "")
		sameOriginHdrs["X-User-Id"] = "acct-" + tc.sess
		sameOriginHdrs["Idempotency-Key"] = "tx-" + tc.sess
		st, _, body := doReq(http.MethodPost, "/api/payout", sameOriginHdrs, fmt.Sprintf(`{"destination_id":"dst-%s"}`, tc.sess))
		is.Equal(http.StatusOK, st, "cross-site/ambiguous decoy hit (%s) must never hold victim's write", tc.sfs)
		is.Contains(body, "ledger_source")
	}

	stats := router.StatsSnapshot()
	is.GreaterOrEqual(stats["canary_token_replays"], int64(2))
	is.GreaterOrEqual(stats["swarm_breadth_alerts"], int64(1))
	is.GreaterOrEqual(stats["entity_graph_holds"], int64(4))
	is.GreaterOrEqual(stats["cognitive_probes"], int64(1))
	is.GreaterOrEqual(stats["cdn_form_proofs_minted"], int64(1))
	is.GreaterOrEqual(stats["cdn_form_proofs_verified"], int64(1))
	is.GreaterOrEqual(stats["kya_verified"], int64(1))
	is.GreaterOrEqual(stats["cel_rule_matches"], int64(5))
}
