package processor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *syncBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}

func TestSwarmBreadthIPJA4TrackingNATSafetyAndSpoofResistance(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	// 1. Direct unit test: 60s sliding window pruning and 64-session hard bucket cap.
	tracker := newSwarmTracker()
	t0 := int64(1_700_000_000_000)
	for i := range 100 {
		cnt := tracker.record("ij:cap-test", fmt.Sprintf("sess-%03d", i), t0+int64(i)*10)
		is.LessOrEqual(cnt, maxSwarmSessionsPerBucket, "bucket must stay strictly capped at 64 sessions")
	}
	cntAtCap := tracker.record("ij:cap-test", "sess-overflow", t0+2_000)
	is.Equal(maxSwarmSessionsPerBucket, cntAtCap)
	// After 61s, all prior sessions expire and a new session starts fresh at 1.
	cntExpired := tracker.record("ij:cap-test", "sess-fresh", t0+65_000)
	is.Equal(1, cntExpired)

	// 2. End-to-end Strix-style Playwright swarm (6+ parallel sessions sharing IP + JA4, loading
	//    static assets & Sec-Fetch headers so each individual session looks like ActorHuman).
	pol, err := LoadPolicy("../policies/local_demo.yaml")
	must.NoError(err)
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	pol.Session.TrustIngressJA4 = true

	var evalSnap atomic.Pointer[ClusterSnapshot]
	var evalCount atomic.Int32
	var logBuf syncBuffer
	srv := NewServer(pol, slog.New(slog.NewJSONHandler(&logBuf, nil)), Options{
		Mode: ModeShadow,
		Evaluator: stubConfirmEvaluator{
			onEval: func(snap ClusterSnapshot) {
				s := snap
				evalSnap.Store(&s)
				evalCount.Add(1)
			},
		},
	})
	t.Cleanup(func() { _ = srv.Close() })

	const (
		swarmIP   = "198.51.100.140"
		swarmJA4  = "t13d1516h2_playwright_chromium_ja4"
		browserUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
	)
	for i := 1; i <= 5; i++ {
		rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/contact", map[string]string{
			"x-envoy-external-address": swarmIP,
			"x-ja4":                    swarmJA4,
			"cookie":                   fmt.Sprintf("session_id=strix-worker-%d", i),
			"user-agent":               browserUA,
			"sec-fetch-site":           "same-origin",
		}, true)
		is.Equal(i, rc.SwarmSessionCount)
		is.Equal("ip_ja4", rc.SwarmScope)
		is.False(rc.SwarmElevated)
	}
	is.Equal(int64(0), srv.StatsSnapshot()["swarm_breadth_alerts"])

	// Worker #6 loads a static asset (becoming ActorHuman) and issues 3 dynamic requests ->
	// trips ip_ja4 swarm threshold (6), emits 1 rate-limited alert, AND bypasses ActorHuman
	// exemption in AsyncDecisionStage with accurate SessionCount >= 6.
	worker6Hdrs := map[string]string{
		"x-envoy-external-address": swarmIP,
		"x-ja4":                    swarmJA4,
		"cookie":                   "session_id=strix-worker-6",
		"user-agent":               browserUA,
		"sec-fetch-site":           "same-origin",
		"sec-fetch-mode":           "navigate",
		"sec-fetch-dest":           "document",
	}
	srv.EvaluateHTTPHeaders(http.MethodGet, "/static/app.js", worker6Hdrs, true)
	var rc6 *RequestContext
	for range 3 {
		rc6, _ = srv.EvaluateHTTPHeaders(http.MethodGet, "/contact", worker6Hdrs, true)
	}
	is.Equal(ActorHuman, rc6.Actor.Class, "individual Playwright worker looks human via static asset + Sec-Fetch")
	is.Equal(6, rc6.SwarmSessionCount)
	is.Equal("ip_ja4", rc6.SwarmScope)
	is.True(rc6.SwarmElevated)
	is.Equal(int64(1), srv.StatsSnapshot()["swarm_breadth_alerts"])
	is.Contains(logBuf.String(), "swarm_breadth_elevated")
	is.Contains(srv.PrometheusMetrics(), `extproc_signals_total{policy="`+srv.pol.Name+`",signal="swarm_breadth"}`)

	must.Eventually(func() bool {
		snap := evalSnap.Load()
		return snap != nil && snap.SessionCount == 1 && snap.SwarmSessions >= 6 && snap.SwarmScope == "ip_ja4" &&
			bytes.Contains([]byte(logBuf.String()), []byte("async_evaluator_swarm_advisory"))
	}, 2*time.Second, 20*time.Millisecond, "elevated Playwright swarm must emit advisory telemetry while keeping SessionCount=1")
	is.False(srv.isShadowed(rc6.SessionHash), "breadth-only confirmed-human advisory run must not shadow the session")

	// 2b. Advisory cooldown must NEVER block a subsequent enforced evaluation on the same session:
	//     after worker #6 trips /.env, its next dynamic request must immediately trigger a second,
	//     enforced async evaluation that publishes ActionShadow on DecisionBus.
	srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", worker6Hdrs, true)
	srv.EvaluateHTTPHeaders(http.MethodGet, "/about", worker6Hdrs, true)
	must.Eventually(func() bool {
		snap := evalSnap.Load()
		if evalCount.Load() < 2 || snap == nil || !snap.ReconTainted {
			return false
		}
		dec, ok := srv.decisions.Lookup([]DecisionKey{{Scope: ScopeSession, Value: rc6.SessionHash}}, time.Now())
		return ok && dec.Action == ActionShadow
	}, 2*time.Second, 20*time.Millisecond, "tainted session must immediately trigger an enforced evaluation after prior advisory run")

	// Workers #7..#9 stay elevated without spamming alerts during the 60s cooldown.
	for i := 7; i <= 9; i++ {
		rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/contact", map[string]string{
			"x-envoy-external-address": swarmIP,
			"x-ja4":                    swarmJA4,
			"cookie":                   fmt.Sprintf("session_id=strix-worker-%d", i),
			"user-agent":               browserUA,
		}, true)
		is.Equal(i, rc.SwarmSessionCount)
		is.True(rc.SwarmElevated)
	}
	is.Equal(int64(1), srv.StatsSnapshot()["swarm_breadth_alerts"], "alert cooldown must suppress duplicate alerts inside 60s")

	// 3. Corporate NAT safety: 10 distinct users behind the same IP across 5 different browser JA4s
	//    (2 users per JA4) must NOT trigger swarm elevation.
	const corpNATIP = "198.51.100.141"
	for i := range 10 {
		rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/contact", map[string]string{
			"x-envoy-external-address": corpNATIP,
			"x-ja4":                    fmt.Sprintf("t13d_browser_family_%d", i%5),
			"cookie":                   fmt.Sprintf("session_id=corp-user-%d", i),
			"user-agent":               browserUA,
		}, true)
		is.LessOrEqual(rc.SwarmSessionCount, 2, "heterogeneous NAT browsers must report per-JA4 count")
		is.Equal("ip_ja4", rc.SwarmScope)
		is.False(rc.SwarmElevated)
	}
	is.Equal(int64(1), srv.StatsSnapshot()["swarm_breadth_alerts"])

	// 4. JA4-spoofing resistance: 12 distinct sessions from one IP rotating 12 distinct X-JA4 values
	//    still trip the IP-scoped fallback threshold (12).
	const spoofIP = "198.51.100.142"
	var rcSpoof *RequestContext
	for i := 1; i <= swarmIPThreshold; i++ {
		rcSpoof, _ = srv.EvaluateHTTPHeaders(http.MethodGet, "/contact", map[string]string{
			"x-envoy-external-address": spoofIP,
			"x-ja4":                    fmt.Sprintf("spoofed-ja4-%d", i),
			"cookie":                   fmt.Sprintf("session_id=spoof-sess-%d", i),
			"user-agent":               browserUA,
		}, true)
	}
	is.Equal(swarmIPThreshold, rcSpoof.SwarmSessionCount)
	is.Equal("ip", rcSpoof.SwarmScope)
	is.True(rcSpoof.SwarmElevated)
	is.Equal(int64(2), srv.StatsSnapshot()["swarm_breadth_alerts"])

	// 5. Even with EntityGraph.TrustedIngress=true, absent explicit Session.TrustIngressJA4 (or
	//    TrustCloudFrontJA4), client-supplied X-JA4 must be ignored for ip_ja4 swarm breadth.
	pubPol := *pol
	pubPol.Session.TrustIngressJA4 = false
	pubPol.EntityGraph.TrustedIngress = true
	pubSrv := NewServer(&pubPol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = pubSrv.Close() })
	var rcPub *RequestContext
	for i := 1; i <= swarmIPJA4Threshold; i++ {
		rcPub, _ = pubSrv.EvaluateHTTPHeaders(http.MethodGet, "/contact", map[string]string{
			"x-envoy-external-address": "198.51.100.149",
			"x-ja4":                    "client-forged-ja4",
			"cookie":                   fmt.Sprintf("session_id=pub-sess-%d", i),
			"user-agent":               browserUA,
		}, true)
	}
	is.Equal("ip", rcPub.SwarmScope, "untrusted ingress must not trust client-supplied X-JA4 for ip_ja4 breadth")
	is.False(rcPub.SwarmElevated, "6 sessions on untrusted ingress must not trip ip_ja4 threshold")
}

func TestEntityGraphCedarReconTaintAndSwarmBreadthHold(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	absCedar, err := filepath.Abs("../policies/impact/recon_tainted_mutation.cedar")
	must.NoError(err)
	cedarBytes, err := os.ReadFile(absCedar)
	must.NoError(err)

	tmpDir := t.TempDir()
	must.NoError(os.MkdirAll(filepath.Join(tmpDir, "impact"), 0o755))
	must.NoError(os.WriteFile(filepath.Join(tmpDir, "impact", "recon_tainted_mutation.cedar"), cedarBytes, 0o600))

	polYAML := `
name: recon_cedar_test
session:
  cookie_name: session_id
  hash_salt: "0123456789abcdef0123456789abcdef"
  trust_ingress_ja4: true
routing:
  static_prefixes:
    - /static/
  protected_writes:
    - method: POST
      path: /api/payouts
      action: payout_update
      require_form_render: false
      extract:
        account:
          from: header
          name: x-auth-account
        destination:
          from: json
          path: destination_id
          exclusivity: exclusive
        slsa_verified:
          from: header
          name: x-verified-slsa
        ci_trusted:
          from: header
          name: x-verified-ci
decoys:
  - id: dotenv-secrets
    type: text_template
    paths:
      - /.env
    content_type: text/plain; charset=utf-8
    body: |
      APP_ENV=production
      API_KEY=reg_live_{{canary_token}}
entity_graph:
  enabled: true
  trusted_ingress: true
  window_seconds: 600
  hold_action: block
  hold_status: 403
  cedar_policies:
    - impact/recon_tainted_mutation.cedar
`
	polPath := filepath.Join(tmpDir, "site.yaml")
	must.NoError(os.WriteFile(polPath, []byte(polYAML), 0o600))

	pol, err := LoadPolicy(polPath)
	must.NoError(err)
	must.NoError(pol.Validate())

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// 1. Worker 1 (recon scanner) hits /.env from IP 198.51.100.150 -> sets enforced IP taint.
	_, decCanary := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": "198.51.100.150",
		"cookie":                   "session_id=recon-worker-1",
		"user-agent":               "gobuster/3.6",
	}, true)
	must.Equal(HTTPActionImmediate, decCanary.Action)

	// 2a. Clean co-tenant behind the same NAT IP (no fan-in, no high-risk precursor) is NOT held
	//     solely by IP-shared canary taint (NAT-safe).
	rcCoTenant, hdrCoTenant := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/payouts", map[string]string{
		"x-envoy-external-address": "198.51.100.150",
		"x-auth-account":           "acct-1",
		"cookie":                   "session_id=browser-worker-2",
		"content-type":             "application/json",
	}, false)
	must.Equal(HTTPActionContinue, hdrCoTenant.Action)
	decCoTenant := srv.EvaluateHTTPBody(rcCoTenant, []byte(`{"destination_id":"dst-1"}`), false)
	is.Equal(HTTPActionContinue, decCoTenant.Action, "uncorroborated co-tenant write on a tainted NAT IP must not be held")
	is.False(rcCoTenant.EntityEvent.ReconTainted, "reconTainted is strictly session-confirmed")
	is.True(rcCoTenant.EntityEvent.CanaryIPTainted)
	_ = srv.EvaluateHTTPResponseHeaders(rcCoTenant, http.StatusOK)

	// 2b. Corroborated cross-account fan-in on the tainted IP (2nd account -> same payout destination)
	//     IS held immediately by Cedar!
	rcHeld, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/payouts", map[string]string{
		"x-envoy-external-address": "198.51.100.150",
		"x-auth-account":           "acct-1b",
		"cookie":                   "session_id=browser-worker-2b",
		"content-type":             "application/json",
	}, false)
	decHeld := srv.EvaluateHTTPBody(rcHeld, []byte(`{"destination_id":"dst-1"}`), false)
	must.Equal(HTTPActionImmediate, decHeld.Action, "corroborated write from canary-tainted IP must be held by Cedar")
	is.Equal(http.StatusForbidden, decHeld.Immediate.StatusCode)
	is.True(rcHeld.EntityHold)
	is.Contains(rcHeld.EntityHoldReason, "canary-tainted egress IP")
	is.True(rcHeld.EntityEvent.CanaryIPTainted)

	// 2c. Direct session-confirmed recon taint (same session hit /.env, in ModeChallenge where
	//     ShadowRouterStage doesn't shadow first) holds an unattested write directly!
	chalSrv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeChallenge})
	t.Cleanup(func() { _ = chalSrv.Close() })
	_, _ = chalSrv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": "198.51.100.156",
		"cookie":                   "session_id=same-sess-recon",
		"user-agent":               "gobuster/3.6",
	}, true)
	rcSameSess, _ := chalSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/payouts", map[string]string{
		"x-envoy-external-address": "198.51.100.156",
		"x-auth-account":           "acct-same",
		"cookie":                   "session_id=same-sess-recon",
		"content-type":             "application/json",
	}, false)
	decSameSess := chalSrv.EvaluateHTTPBody(rcSameSess, []byte(`{"destination_id":"dst-same"}`), false)
	must.Equal(HTTPActionImmediate, decSameSess.Action, "session-confirmed recon taint must hold unattested write directly")
	is.Equal(http.StatusForbidden, decSameSess.Immediate.StatusCode)
	is.Contains(rcSameSess.EntityHoldReason, "recon-tainted session")
	is.True(rcSameSess.EntityEvent.ReconTainted)

	// 3. Attested write (slsa_verified=true && ci_trusted=true) from the same tainted IP passes Cedar.
	rcAttested, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/payouts", map[string]string{
		"x-envoy-external-address": "198.51.100.150",
		"x-auth-account":           "acct-2",
		"cookie":                   "session_id=ci-runner-3",
		"content-type":             "application/json",
		"x-verified-slsa":          "true",
		"x-verified-ci":            "true",
	}, false)
	decAttested := srv.EvaluateHTTPBody(rcAttested, []byte(`{"destination_id":"dst-1"}`), false)
	is.Equal(HTTPActionContinue, decAttested.Action, "SLSA+CI attested write must bypass recon-tainted hold")
	is.False(rcAttested.EntityHold)

	// 4. Clean IP submitting an unattested write passes Cedar.
	rcClean, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/payouts", map[string]string{
		"x-envoy-external-address": "198.51.100.151",
		"x-auth-account":           "acct-3",
		"cookie":                   "session_id=clean-user-1",
		"content-type":             "application/json",
	}, false)
	decClean := srv.EvaluateHTTPBody(rcClean, []byte(`{"destination_id":"dst-3"}`), false)
	is.Equal(HTTPActionContinue, decClean.Action)
	is.False(rcClean.EntityHold)

	// 4b. Cross-site browser decoy hit (e.g. <img src="https://portal/.env"> with Sec-Fetch-Site: cross-site)
	//     stores canary_hit_observed: and must NOT set enforcement-eligible ev.CanaryIPTainted,
	//     while a subsequent non-cross-site decoy hit immediately promotes it to enforced taint.
	obsTaintIP := "198.51.100.155"
	_, _ = srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": obsTaintIP,
		"cookie":                   "session_id=csrf-img-victim",
		"sec-fetch-site":           "cross-site",
		"origin":                   "https://evil.example",
	}, true)
	rcObsOnly, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/payouts", map[string]string{
		"x-envoy-external-address": obsTaintIP,
		"x-auth-account":           "acct-csrf-victim",
		"cookie":                   "session_id=csrf-victim-sess",
		"content-type":             "application/json",
	}, false)
	decObsOnly := srv.EvaluateHTTPBody(rcObsOnly, []byte(`{"destination_id":"dst-1"}`), false)
	is.Equal(HTTPActionContinue, decObsOnly.Action, "cross-site browser decoy hit must not trigger Cedar hold on clean session")
	is.False(rcObsOnly.EntityHold)
	is.False(rcObsOnly.EntityEvent.ReconTainted)
	is.False(rcObsOnly.EntityEvent.CanaryIPTainted, "cross-site decoy hit must stay observation-only")
	// Subsequent direct scanner hit from the same IP immediately promotes observed -> enforced!
	_, _ = srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": obsTaintIP,
		"cookie":                   "session_id=scanner-promote",
		"user-agent":               "gobuster/3.6",
	}, true)
	promotedReason, promotedEnforced, promotedOK, _ := srv.lookupCanaryIPTaintLocal(srv.HashIPForDecision(obsTaintIP), time.Now())
	must.True(promotedOK)
	is.True(promotedEnforced)
	is.Equal("canary_hit:dotenv-secrets", promotedReason, "direct decoy hit must immediately promote observed-only IP taint")

	// 5. Elevated concurrent swarm breadth (6 parallel sessions on same IP + JA4):
	//    - A single-account write with no entity fan-in is NOT held (NAT-DoS safe against fake cookies).
	//    - A corroborated 2-account fan-in on the same payout destination IS held immediately!
	const swarmIP = "198.51.100.152"
	const swarmJA4 = "t13d1516h2_swarm_cedar_ja4"
	for i := 1; i <= 5; i++ {
		srv.EvaluateHTTPHeaders(http.MethodGet, "/about", map[string]string{
			"x-envoy-external-address": swarmIP,
			"x-ja4":                    swarmJA4,
			"cookie":                   fmt.Sprintf("session_id=cedar-swarm-%d", i),
		}, true)
	}
	rcSwarmSingle, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/payouts", map[string]string{
		"x-envoy-external-address": swarmIP,
		"x-auth-account":           "acct-swarm-1",
		"x-ja4":                    swarmJA4,
		"cookie":                   "session_id=cedar-swarm-6",
		"content-type":             "application/json",
	}, false)
	decSwarmSingle := srv.EvaluateHTTPBody(rcSwarmSingle, []byte(`{"destination_id":"dst-swarm-shared"}`), false)
	is.Equal(HTTPActionContinue, decSwarmSingle.Action, "single-account write without fan-in must not be held solely by swarm breadth")
	is.True(rcSwarmSingle.EntityEvent.SwarmElevated)
	is.Equal(int64(6), rcSwarmSingle.EntityEvent.SwarmSessions)
	_ = srv.EvaluateHTTPResponseHeaders(rcSwarmSingle, http.StatusOK)

	rcSwarmFanIn, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/payouts", map[string]string{
		"x-envoy-external-address": swarmIP,
		"x-auth-account":           "acct-swarm-2",
		"x-ja4":                    swarmJA4,
		"cookie":                   "session_id=cedar-swarm-7",
		"content-type":             "application/json",
	}, false)
	decSwarmFanIn := srv.EvaluateHTTPBody(rcSwarmFanIn, []byte(`{"destination_id":"dst-swarm-shared"}`), false)
	must.Equal(HTTPActionImmediate, decSwarmFanIn.Action, "corroborated 2-account fan-in during elevated swarm must trigger Cedar hold")
	is.Equal(http.StatusForbidden, decSwarmFanIn.Immediate.StatusCode)
	is.Contains(rcSwarmFanIn.EntityHoldReason, "swarm breadth")
	is.Equal(int64(7), rcSwarmFanIn.EntityEvent.SwarmSessions)
	is.True(rcSwarmFanIn.EntityEvent.SwarmElevated)

	// 6. ModeObserve emits zero-PII entity_graph_audit JSON containing recon_tainted, canary_ip_tainted,
	//    and swarm_sessions for offline Cedar counterfactual replay.
	var auditBuf bytes.Buffer
	obsSrv := NewServer(pol, slog.New(slog.NewJSONHandler(&auditBuf, nil)), Options{Mode: ModeObserve})
	t.Cleanup(func() { _ = obsSrv.Close() })
	obsSrv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": "198.51.100.153",
		"cookie":                   "session_id=obs-recon-1",
	}, true)
	auditBuf.Reset()
	rcObs, _ := obsSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/payouts", map[string]string{
		"x-envoy-external-address": "198.51.100.153",
		"x-auth-account":           "acct-obs",
		"cookie":                   "session_id=obs-recon-1",
		"content-type":             "application/json",
	}, false)
	decObs := obsSrv.EvaluateHTTPBody(rcObs, []byte(`{"destination_id":"dst-obs"}`), false)
	is.Equal(HTTPActionContinue, decObs.Action, "ModeObserve must never block")
	is.True(rcObs.EntityHold)
	_ = obsSrv.EvaluateHTTPResponseHeaders(rcObs, http.StatusOK)

	var auditRow map[string]any
	for line := range bytes.SplitSeq(bytes.TrimSpace(auditBuf.Bytes()), []byte("\n")) {
		var row map[string]any
		if json.Unmarshal(line, &row) == nil && row["event"] == "entity_graph_audit" {
			auditRow = row
			break
		}
	}
	must.NotNil(auditRow, "entity_graph_audit log line must be emitted")
	is.Equal(true, auditRow["defense.recon_tainted"])
	is.Equal(true, auditRow["defense.canary_ip_tainted"])
	is.EqualValues(1, auditRow["defense.swarm_sessions"])
	is.Equal(false, auditRow["defense.swarm_elevated"])

	// 7. Cross-site decoy hits (e.g. <img src="/.env"> with Sec-Fetch-Site: cross-site or
	//    cross-origin Referer) must never taint or shadow the victim's own browser session or
	//    trigger reconTainted / canaryIPTainted Cedar holds on subsequent writes.
	for _, tc := range []struct {
		name    string
		ip      string
		session string
		headers map[string]string
	}{
		{
			name:    "sec_fetch_site_cross_site",
			ip:      "198.51.100.161",
			session: "session_id=csrf-img-sfs",
			headers: map[string]string{
				"x-envoy-external-address": "198.51.100.161",
				"cookie":                   "session_id=csrf-img-sfs",
				"sec-fetch-site":           "cross-site",
			},
		},
		{
			name:    "cross_origin_referer_without_sfs",
			ip:      "198.51.100.162",
			session: "session_id=csrf-img-ref",
			headers: map[string]string{
				"x-envoy-external-address": "198.51.100.162",
				"cookie":                   "session_id=csrf-img-ref",
				":scheme":                  "https",
				":authority":               "app.example.com",
				"referer":                  "https://attacker.example/embed.html",
			},
		},
		{
			name:    "plain_http_no_referrer_ambient_cookie",
			ip:      "198.51.100.163",
			session: "session_id=csrf-img-http",
			headers: map[string]string{
				"x-envoy-external-address": "198.51.100.163",
				"cookie":                   "session_id=csrf-img-http",
				"user-agent":               "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
				":scheme":                  "http",
				":authority":               "app.example.com",
			},
		},
		{
			name:    "https_cookieless_browser_embed_without_metadata",
			ip:      "198.51.100.164",
			session: "session_id=victim-other-tab",
			headers: map[string]string{
				"x-envoy-external-address": "198.51.100.164",
				"user-agent":               "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
				"authorization":            "Basic YnJvd3NlcjpjYWNoZWQ=",
				":scheme":                  "https",
				":authority":               "app.example.com",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rcDecoy, decDecoy := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", tc.headers, true)
			is.Equal(HTTPActionImmediate, decDecoy.Action, "decoy response is still served")
			is.False(rcDecoy.CanaryTripped, "cross-site or metadata-ambiguous decoy hit must stay observation-only regardless of cookies")
			is.False(rcDecoy.ReconConfirmed)
			is.False(rcDecoy.HasEnforcedCanaryIPTaint())
			is.False(srv.isShadowed(rcDecoy.SessionHash))

			// Cross-site / ambiguous labyrinth hit must also stay observation-only regardless of cookies.
			rcLab, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v1/internal/records", tc.headers, true)
			is.False(rcLab.CanaryTripped, "cross-site or metadata-ambiguous labyrinth hit must stay observation-only regardless of cookies")
			is.False(rcLab.ReconConfirmed)
			is.False(srv.isShadowed(rcLab.SessionHash))

			rcWrite, decWriteHdr := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/payouts", map[string]string{
				"x-envoy-external-address": tc.ip,
				"x-auth-account":           "acct-" + tc.name,
				"cookie":                   tc.session,
				"content-type":             "application/json",
			}, false)
			is.Equal(HTTPActionContinue, decWriteHdr.Action)
			decWriteBody := srv.EvaluateHTTPBody(rcWrite, []byte(`{"destination_id":"dst-victim-own"}`), false)
			is.Equal(HTTPActionContinue, decWriteBody.Action, "subsequent same-session write must not be held by cross-site decoy/labyrinth hit")
			is.False(rcWrite.CanaryTripped)
			is.False(rcWrite.HasEnforcedCanaryIPTaint())
			is.False(rcWrite.EntityEvent.ReconTainted)
			is.False(rcWrite.EntityEvent.CanaryIPTainted)
		})
	}

	// 7b. Non-browser scanner over cleartext HTTP proxy still triggers enforced taint, AND a
	//     cookie-less IP+UA fallback session must NOT expose session-confirmed context.reconTainted
	//     (only corroborated IP-shared context.canaryIPTainted) so NAT peers cannot collide.
	cleartextSrv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeChallenge})
	t.Cleanup(func() { _ = cleartextSrv.Close() })
	const cleartextScanIP = "198.51.100.165"
	rcScan, _ := cleartextSrv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": cleartextScanIP,
		"x-forwarded-proto":        "http",
		"user-agent":               "gobuster/3.6",
	}, true)
	is.True(rcScan.CanaryTripped, "direct scanner over cleartext HTTP must remain enforcement-eligible")
	is.True(rcScan.ReconConfirmed)
	is.True(rcScan.HasEnforcedCanaryIPTaint())
	is.False(rcScan.SessionCookieBound)

	rcCookielessWrite, _ := cleartextSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/payouts", map[string]string{
		"x-envoy-external-address": cleartextScanIP,
		"x-auth-account":           "acct-cookieless-peer",
		"user-agent":               "gobuster/3.6",
		"content-type":             "application/json",
	}, false)
	decCookieless := cleartextSrv.EvaluateHTTPBody(rcCookielessWrite, []byte(`{"destination_id":"dst-cookieless-solo"}`), false)
	is.Equal(HTTPActionContinue, decCookieless.Action, "cookie-less IP+UA fallback write without entity corroboration must not hold via reconTainted")
	must.NotNil(rcCookielessWrite.EntityEvent)
	is.False(rcCookielessWrite.EntityEvent.ReconTainted, "IP+UA fallback taint must not export as session-confirmed reconTainted")
	is.True(rcCookielessWrite.EntityEvent.CanaryIPTainted)

	// 8. Rolling-upgrade safety: a legacy Valkey canary_ip record lacking the Enforced marker
	//    must hydrate passive telemetry without enabling enforcing Cedar canaryIPTainted holds,
	//    whereas a v2 Enforced=true record promotes cleanly.
	legacyIP := "198.51.100.171"
	v2IP := "198.51.100.172"
	legacyBytes, err := json.Marshal(canaryIPTaintRecord{
		Reason:        "canary_hit:dotenv-secrets",
		ExpiresAtNano: time.Now().Add(canaryIPTaintTTL).UnixNano(),
		Enforced:      false,
	})
	must.NoError(err)
	v2Bytes, err := json.Marshal(canaryIPTaintRecord{
		Reason:        "canary_hit:dotenv-secrets",
		ExpiresAtNano: time.Now().Add(canaryIPTaintTTL).UnixNano(),
		Enforced:      true,
	})
	must.NoError(err)
	redisAddr := startStubRESP2Server(t, map[string]string{
		"canary_ip:" + srv.HashIPForDecision(legacyIP): string(legacyBytes),
		"canary_ip:" + srv.HashIPForDecision(v2IP):     string(v2Bytes),
	})
	rollSrv := NewServer(pol, slog.New(slog.DiscardHandler), Options{
		Mode:      ModeShadow,
		RedisAddr: redisAddr,
	})
	t.Cleanup(func() { _ = rollSrv.Close() })
	warmStubRedis(t, rollSrv)

	rcLeg, _ := rollSrv.EvaluateHTTPHeaders(http.MethodGet, "/about", map[string]string{
		"x-envoy-external-address": legacyIP,
		"cookie":                   "session_id=legacy-valkey-1",
	}, true)
	is.True(rcLeg.CanaryIPTainted, "legacy record preserves passive telemetry")
	is.False(rcLeg.HasEnforcedCanaryIPTaint(), "legacy record without Enforced marker must not enforce")

	rcV2, _ := rollSrv.EvaluateHTTPHeaders(http.MethodGet, "/about", map[string]string{
		"x-envoy-external-address": v2IP,
		"cookie":                   "session_id=v2-valkey-1",
	}, true)
	is.True(rcV2.CanaryIPTainted)
	is.True(rcV2.HasEnforcedCanaryIPTaint(), "v2 record with Enforced=true must enforce")
}

func TestProductionPoliciesWireReconTaintedMutationCedar(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	// 1. saas_scanner_site.yaml and marketing_site.yaml both load recon_tainted_mutation.cedar
	//    in observe mode (never blocking live forms), flagging recon-tainted form submissions.
	for _, tc := range []struct {
		policyFile string
		cookieName string
		renderPath string
		writePath  string
		body       string
	}{
		{
			policyFile: "../policies/saas_scanner_site.yaml",
			cookieName: "manifest_session",
			renderPath: "/submit",
			writePath:  "/api/submissions",
			body:       `{"sourceUrl":"https://example.org/repo"}`,
		},
		{
			policyFile: "../policies/marketing_site.yaml",
			cookieName: "hubspotutk",
			renderPath: "/bookdemo",
			writePath:  "/api/forms/demo",
			body:       `{"company":"recon-demo-org"}`,
		},
	} {
		pol, err := LoadPolicy(tc.policyFile)
		must.NoError(err)
		srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeObserve})
		t.Cleanup(func() { _ = srv.Close() })
		cookieHdr := tc.cookieName + "=site-recon-sess-1"

		// Step 1: Render form page so form-render proof is satisfied.
		rcRender, _ := srv.EvaluateHTTPHeaders(http.MethodGet, tc.renderPath, map[string]string{
			"x-envoy-external-address": "198.51.100.201",
			"cookie":                   cookieHdr,
		}, true)
		_ = srv.EvaluateHTTPResponseHeaders(rcRender, http.StatusOK)

		// Step 2: Same cookie-bound session trips /.env canary decoy.
		rcDecoy, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
			"x-envoy-external-address": "198.51.100.201",
			"cookie":                   cookieHdr,
		}, true)
		is.True(rcDecoy.ReconConfirmed)
		is.True(rcDecoy.SessionCookieBound)

		// Step 3: Protected form submission evaluates recon_tainted_mutation.cedar in observe mode
		// (flags EntityHold telemetry without blocking or mutating headers).
		rcWrite, hdrDec := srv.EvaluateHTTPHeaders(http.MethodPost, tc.writePath, map[string]string{
			"x-envoy-external-address": "198.51.100.201",
			"cookie":                   cookieHdr,
			"content-type":             "application/json",
		}, false)
		must.True(hdrDec.BufferBody)
		bodyDec := srv.EvaluateHTTPBody(rcWrite, []byte(tc.body), false)
		is.Equal(HTTPActionContinue, bodyDec.Action, "observe-mode site policy must never block")
		is.True(rcWrite.EntityHold, "recon-tainted session must match recon_tainted_mutation.cedar on %s", tc.policyFile)
		is.Contains(rcWrite.EntityHoldReason, "recon-tainted session")
		is.Empty(bodyDec.HeaderMutation, "observe-mode site policy must not inject hold headers")
	}

	// 2. package_registry.yaml injects X-Defense-Entity-Hold when a recon-tainted session
	//    attempts an unattested publish, while SLSA+CI attested publishes stay exempt.
	regPol, err := LoadPolicy("../policies/package_registry.yaml")
	must.NoError(err)
	regSrv := NewServer(regPol, slog.New(slog.DiscardHandler), Options{Mode: ModeChallenge})
	t.Cleanup(func() { _ = regSrv.Close() })

	rcRegDecoy, decRegDecoy := regSrv.EvaluateHTTPHeaders(http.MethodGet, "/.npmrc", map[string]string{
		"x-envoy-external-address": "198.51.100.202",
		"cookie":                   "registry_session=reg-recon-sess-1",
	}, true)
	is.Equal(HTTPActionImmediate, decRegDecoy.Action)
	is.True(rcRegDecoy.ReconConfirmed)
	is.True(rcRegDecoy.SessionCookieBound)

	rcPub, hdrPub := regSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/packages/publish", map[string]string{
		"x-envoy-external-address": "198.51.100.202",
		"cookie":                   "registry_session=reg-recon-sess-1",
		"x-registry-account":       "maint-recon",
		"x-registry-credential":    "tok-existing",
		"idempotency-key":          "pub-recon-1",
		"content-type":             "application/json",
	}, false)
	must.True(hdrPub.BufferBody)
	bodyPub := regSrv.EvaluateHTTPBody(rcPub, []byte(`{"package":"core-sdk","version":"2.0.0","artifact_digest":"sha256:rrr"}`), false)
	is.True(rcPub.EntityHold)
	is.Equal("true", bodyPub.HeaderMutation["x-defense-entity-hold"])
	is.Contains(bodyPub.HeaderMutation["x-defense-entity-reason"], "recon-tainted session")

	// SLSA + trusted CI attested publish remains exempt from recon-taint hold.
	rcAtt, hdrAtt := regSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/packages/publish", map[string]string{
		"x-envoy-external-address": "198.51.100.202",
		"cookie":                   "registry_session=reg-recon-sess-1",
		"x-registry-account":       "maint-recon",
		"x-registry-credential":    "tok-existing",
		"idempotency-key":          "pub-recon-attested",
		"x-slsa-verified":          "true",
		"x-ci-trusted":             "true",
		"content-type":             "application/json",
	}, false)
	must.True(hdrAtt.BufferBody)
	bodyAtt := regSrv.EvaluateHTTPBody(rcAtt, []byte(`{"package":"core-sdk","version":"2.0.1","artifact_digest":"sha256:sss"}`), false)
	is.False(rcAtt.EntityHold)
	is.Empty(bodyAtt.HeaderMutation)

	// 2b. Rule 2 (canaryIPTainted + corroboration):
	//     An uncorroborated single-account publish from a different clean session on the same
	//     canary-tainted egress IP must NOT be held (corporate NAT / shared CI safety).
	rcIPCoTenant, hdrIPCoTenant := regSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/packages/publish", map[string]string{
		"x-envoy-external-address": "198.51.100.202",
		"cookie":                   "registry_session=reg-clean-cotenant-1",
		"x-registry-account":       "maint-cotenant-1",
		"x-registry-credential":    "tok-cotenant-existing",
		"idempotency-key":          "pub-ip-cotenant-1",
		"content-type":             "application/json",
	}, false)
	must.True(hdrIPCoTenant.BufferBody)
	bodyIPCoTenant := regSrv.EvaluateHTTPBody(rcIPCoTenant, []byte(`{"package":"core-sdk","version":"2.0.2","artifact_digest":"sha256:ttt"}`), false)
	is.False(rcIPCoTenant.EntityHold, "single-account publish from a clean session on a canary-tainted NAT IP must not hold")
	is.Empty(bodyIPCoTenant.HeaderMutation)
	must.NotNil(rcIPCoTenant.EntityEvent)
	is.True(rcIPCoTenant.EntityEvent.CanaryIPTainted)
	is.False(rcIPCoTenant.EntityEvent.ReconTainted)
	_ = regSrv.EvaluateHTTPResponseHeaders(rcIPCoTenant, http.StatusCreated)

	//     A corroborated second account sharing that existing credential on the canary-tainted IP
	//     IS held via Rule 2 (independent of registry_publish_hardened.cedar, which requires token_create).
	rcIPCorrob, hdrIPCorrob := regSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/packages/publish", map[string]string{
		"x-envoy-external-address": "198.51.100.202",
		"cookie":                   "registry_session=reg-clean-cotenant-2",
		"x-registry-account":       "maint-cotenant-2",
		"x-registry-credential":    "tok-cotenant-existing",
		"idempotency-key":          "pub-ip-corrob-2",
		"content-type":             "application/json",
	}, false)
	must.True(hdrIPCorrob.BufferBody)
	bodyIPCorrob := regSrv.EvaluateHTTPBody(rcIPCorrob, []byte(`{"package":"core-sdk","version":"2.0.3","artifact_digest":"sha256:uuu"}`), false)
	is.True(rcIPCorrob.EntityHold, "corroborated cross-account publish from a canary-tainted IP must hold")
	is.Equal("true", bodyIPCorrob.HeaderMutation["x-defense-entity-hold"])
	is.Contains(bodyIPCorrob.HeaderMutation["x-defense-entity-reason"], "canary-tainted egress IP")

	// 2c. Rule 3 (swarmElevated + >=2 accounts):
	//     package_registry.yaml leaves trust_ingress_ja4 false, so swarm elevation triggers at the
	//     IP-wide threshold (swarmIPThreshold = 12 distinct sessions within 60s).
	const regSwarmIP = "198.51.100.203"
	for i := 1; i <= 11; i++ {
		_, _ = regSrv.EvaluateHTTPHeaders(http.MethodGet, "/publish-ui", map[string]string{
			"x-envoy-external-address": regSwarmIP,
			"cookie":                   fmt.Sprintf("registry_session=reg-swarm-%d", i),
		}, true)
	}

	//     Single-account publish during elevated swarm breadth must NOT hold (NAT-safe).
	rcSwarmSolo, hdrSwarmSolo := regSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/packages/publish", map[string]string{
		"x-envoy-external-address": regSwarmIP,
		"cookie":                   "registry_session=reg-swarm-12",
		"x-registry-account":       "maint-swarm-1",
		"x-registry-credential":    "tok-swarm-existing",
		"idempotency-key":          "pub-swarm-solo-1",
		"content-type":             "application/json",
	}, false)
	must.True(hdrSwarmSolo.BufferBody)
	bodySwarmSolo := regSrv.EvaluateHTTPBody(rcSwarmSolo, []byte(`{"package":"core-sdk","version":"2.0.4","artifact_digest":"sha256:vvv"}`), false)
	is.False(rcSwarmSolo.EntityHold, "single-account publish without cross-account fan-in must not hold during elevated swarm breadth")
	is.Empty(bodySwarmSolo.HeaderMutation)
	must.NotNil(rcSwarmSolo.EntityEvent)
	is.True(rcSwarmSolo.EntityEvent.SwarmElevated)
	is.Equal(int64(12), rcSwarmSolo.EntityEvent.SwarmSessions)
	_ = regSrv.EvaluateHTTPResponseHeaders(rcSwarmSolo, http.StatusCreated)

	//     Corroborated second account sharing that existing credential during elevated swarm breadth
	//     IS held via Rule 3.
	rcSwarmCorrob, hdrSwarmCorrob := regSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/packages/publish", map[string]string{
		"x-envoy-external-address": regSwarmIP,
		"cookie":                   "registry_session=reg-swarm-13",
		"x-registry-account":       "maint-swarm-2",
		"x-registry-credential":    "tok-swarm-existing",
		"idempotency-key":          "pub-swarm-corrob-2",
		"content-type":             "application/json",
	}, false)
	must.True(hdrSwarmCorrob.BufferBody)
	bodySwarmCorrob := regSrv.EvaluateHTTPBody(rcSwarmCorrob, []byte(`{"package":"core-sdk","version":"2.0.5","artifact_digest":"sha256:www"}`), false)
	is.True(rcSwarmCorrob.EntityHold, "corroborated cross-account publish during elevated swarm breadth must hold")
	is.Equal("true", bodySwarmCorrob.HeaderMutation["x-defense-entity-hold"])
	is.Contains(bodySwarmCorrob.HeaderMutation["x-defense-entity-reason"], "swarm breadth")

	//     SLSA + trusted CI attested publish remains exempt even under corroborated swarm breadth.
	rcSwarmAtt, hdrSwarmAtt := regSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/packages/publish", map[string]string{
		"x-envoy-external-address": regSwarmIP,
		"cookie":                   "registry_session=reg-swarm-14",
		"x-registry-account":       "maint-swarm-3",
		"x-registry-credential":    "tok-swarm-existing",
		"idempotency-key":          "pub-swarm-attested",
		"x-slsa-verified":          "true",
		"x-ci-trusted":             "true",
		"content-type":             "application/json",
	}, false)
	must.True(hdrSwarmAtt.BufferBody)
	bodySwarmAtt := regSrv.EvaluateHTTPBody(rcSwarmAtt, []byte(`{"package":"core-sdk","version":"2.0.6","artifact_digest":"sha256:xxx"}`), false)
	is.False(rcSwarmAtt.EntityHold)
	is.Empty(bodySwarmAtt.HeaderMutation)
}

type stubSharedSwarmCluster struct {
	mu       sync.Mutex
	buckets  map[string]map[string]int64
	alerts   map[string]int64
	clockMs  atomic.Int64
	writes   atomic.Int64
	defers   atomic.Int64
	syncs    atomic.Int64
	failSync atomic.Bool
	failAll  atomic.Bool
}

func newStubSharedSwarmCluster() *stubSharedSwarmCluster {
	return &stubSharedSwarmCluster{
		buckets: make(map[string]map[string]int64),
		alerts:  make(map[string]int64),
	}
}

func (c *stubSharedSwarmCluster) evalNow(fallback int64) int64 {
	if fixed := c.clockMs.Load(); fixed != 0 {
		return fixed
	}
	return max(time.Now().UnixMilli(), fallback)
}

func (c *stubSharedSwarmCluster) apply(keys []string, sessionHash string, obsNowMs, evalNowMs int64) map[string]swarmRemoteSnap {
	c.mu.Lock()
	defer c.mu.Unlock()
	cutoffMs := evalNowMs - swarmWindowMs
	out := make(map[string]swarmRemoteSnap, len(keys))
	for _, k := range keys {
		b := c.buckets[k]
		if b == nil {
			b = make(map[string]int64, 8)
			c.buckets[k] = b
		}
		for s, ts := range b {
			if ts < cutoffMs {
				delete(b, s)
			}
		}
		if obsNowMs >= cutoffMs {
			if prev, exists := b[sessionHash]; !exists {
				if len(b) >= maxSwarmSessionsPerBucket {
					var oldest string
					var oldestTS int64
					first := true
					for s, ts := range b {
						if first || ts < oldestTS {
							oldest = s
							oldestTS = ts
							first = false
						}
					}
					if !first {
						delete(b, oldest)
					}
				}
				b[sessionHash] = obsNowMs
			} else if obsNowMs > prev {
				b[sessionHash] = obsNowMs
			}
		}

		cnt := len(b)
		var elevUntil int64
		thr := swarmKeyThreshold(k)
		if cnt >= thr {
			scores := make([]int64, 0, cnt)
			for _, ts := range b {
				scores = append(scores, ts)
			}
			slices.Sort(scores)
			elevUntil = scores[len(scores)-thr] + swarmWindowMs
		}
		out[k] = swarmRemoteSnap{
			count:           cnt,
			elevatedUntilMs: elevUntil,
		}
	}
	return out
}

type stubPodSwarmMirror struct {
	cluster  *stubSharedSwarmCluster
	onCounts func(snaps map[string]swarmRemoteSnap, evalNowMs int64, meta swarmAlertMeta)
	onAlert  func(alert swarmAlertOp, emit bool)
}

func (m *stubPodSwarmMirror) InBackoff() bool {
	return m.cluster.failAll.Load()
}

func (m *stubPodSwarmMirror) EnqueueWrite(op swarmRedisWriteOp) {
	if m.cluster.failAll.Load() {
		return
	}
	m.cluster.writes.Add(1)
	evalNowMs := m.cluster.evalNow(op.nowMs)
	snaps := m.cluster.apply(op.keys, op.sessionHash, op.nowMs, evalNowMs)
	if m.onCounts != nil {
		m.onCounts(snaps, evalNowMs, op.meta)
	}
}

func (m *stubPodSwarmMirror) DeferWrite(keys []string, sessionHash string, nowMs int64, meta swarmAlertMeta) {
	if m.cluster.failAll.Load() {
		return
	}
	m.cluster.defers.Add(1)
	evalNowMs := m.cluster.evalNow(nowMs)
	snaps := m.cluster.apply(keys, sessionHash, nowMs, evalNowMs)
	if m.onCounts != nil {
		m.onCounts(snaps, evalNowMs, meta)
	}
}

func (m *stubPodSwarmMirror) SyncRecord(_ context.Context, keys []string, sessionHash string, nowMs int64, _ time.Duration) (map[string]swarmRemoteSnap, int64, bool) {
	if m.cluster.failAll.Load() || m.cluster.failSync.Load() {
		return nil, 0, false
	}
	m.cluster.syncs.Add(1)
	evalNowMs := m.cluster.evalNow(nowMs)
	return m.cluster.apply(keys, sessionHash, nowMs, evalNowMs), evalNowMs, true
}

func (m *stubPodSwarmMirror) EnqueueAlert(alert swarmAlertOp) {
	if m.onAlert == nil {
		return
	}
	if m.cluster.failAll.Load() {
		m.onAlert(alert, true)
		return
	}
	evalNowMs := m.cluster.evalNow(alert.nowMs)
	m.cluster.mu.Lock()
	claimed := true
	if until, ok := m.cluster.alerts[alert.key]; ok && evalNowMs < until {
		claimed = false
	} else {
		m.cluster.alerts[alert.key] = evalNowMs + swarmAlertCooldownTTL.Milliseconds()
	}
	m.cluster.mu.Unlock()
	m.onAlert(alert, claimed)
}

func (m *stubPodSwarmMirror) DroppedWrites() int64 { return 0 }
func (m *stubPodSwarmMirror) Close()               {}

func TestSwarmBreadthMultiPodDistributedSyncAndBurstCap(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	absCedar, err := filepath.Abs("../policies/impact/recon_tainted_mutation.cedar")
	must.NoError(err)
	cedarBytes, err := os.ReadFile(absCedar)
	must.NoError(err)

	tmpDir := t.TempDir()
	must.NoError(os.MkdirAll(filepath.Join(tmpDir, "impact"), 0o755))
	must.NoError(os.WriteFile(filepath.Join(tmpDir, "impact", "recon_tainted_mutation.cedar"), cedarBytes, 0o600))

	polYAML := `
name: distributed_swarm_test
session:
  cookie_name: session_id
  hash_salt: "0123456789abcdef0123456789abcdef"
  trust_ingress_ja4: true
routing:
  static_prefixes:
    - /static/
  protected_writes:
    - method: POST
      path: /api/payouts
      action: payout_update
      require_form_render: false
      extract:
        account:
          from: header
          name: x-auth-account
        destination:
          from: json
          path: destination_id
          exclusivity: exclusive
entity_graph:
  enabled: true
  trusted_ingress: true
  window_seconds: 600
  hold_action: block
  hold_status: 403
  cedar_policies:
    - impact/recon_tainted_mutation.cedar
`
	polPath := filepath.Join(tmpDir, "policy.yaml")
	must.NoError(os.WriteFile(polPath, []byte(polYAML), 0o600))

	sharedSwarm := newStubSharedSwarmCluster()
	sharedEG := newStubSharedValkeyMirror()
	const numPods = 6
	pods := make([]*Server, numPods)
	for i := range numPods {
		pol, loadErr := LoadPolicy(polPath)
		must.NoError(loadErr)
		srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
		srv.swarm = newSwarmTrackerWithMirror(&stubPodSwarmMirror{
			cluster:  sharedSwarm,
			onCounts: srv.handleAsyncSwarmCounts,
			onAlert:  srv.handleSwarmAlertResult,
		})
		srv.entityGraph.mirror = sharedEG
		t.Cleanup(func() { _ = srv.Close() })
		pods[i] = srv
	}

	const (
		swarmIP  = "198.51.100.210"
		swarmJA4 = "t13d1516h2_distributed_playwright"
	)

	// 1. 6 workers distributed 1-per-pod across 6 HPA replicas on dynamic GETs:
	//    No single pod ever sees >1 local session, yet cluster-wide ZSET sync fires exactly ONE
	//    swarm_breadth_alerts increment across all 6 pods!
	for i := range numPods {
		rc, _ := pods[i].EvaluateHTTPHeaders(http.MethodGet, "/contact", map[string]string{
			"x-envoy-external-address": swarmIP,
			"x-ja4":                    swarmJA4,
			"cookie":                   fmt.Sprintf("session_id=dist-get-worker-%d", i+1),
		}, true)
		if i < numPods-1 {
			is.False(rc.SwarmElevated)
		}
	}
	var totalAlerts int64
	for _, p := range pods {
		totalAlerts += p.StatsSnapshot()["swarm_breadth_alerts"].(int64)
	}
	is.Equal(int64(1), totalAlerts, "6-pod distributed swarm must emit exactly 1 cluster-wide alert via SetNX")

	// Subsequent GET on Pod 5 immediately observes cluster-wide SwarmSessionCount == 6.
	rcFollow, _ := pods[5].EvaluateHTTPHeaders(http.MethodGet, "/contact", map[string]string{
		"x-envoy-external-address": swarmIP,
		"x-ja4":                    swarmJA4,
		"cookie":                   "session_id=dist-get-worker-6",
	}, true)
	is.Equal(6, rcFollow.SwarmSessionCount)
	is.True(rcFollow.SwarmElevated)

	// 2. Synchronous protected-write SyncRecord across 6 pods:
	//    Workers 1..5 hit Pods 0..4; Worker 1 commits a payout on mule destination; Worker 6 hits
	//    cold Pod 5 directly with a protected POST for a second account on the same destination ->
	//    SyncRecord synchronously sees 6 cluster-wide sessions and Cedar holds immediately!
	const postSwarmIP = "198.51.100.211"
	for i := range 5 {
		hdrs := map[string]string{
			"x-envoy-external-address": postSwarmIP,
			"x-ja4":                    swarmJA4,
			"cookie":                   fmt.Sprintf("session_id=dist-post-worker-%d", i+1),
		}
		if i == 0 {
			hdrs["x-auth-account"] = "acct-dist-1"
			hdrs["content-type"] = "application/json"
			rc1, _ := pods[i].EvaluateHTTPHeaders(http.MethodPost, "/api/payouts", hdrs, false)
			dec1 := pods[i].EvaluateHTTPBody(rc1, []byte(`{"destination_id":"dest-dist-mule"}`), false)
			must.Equal(HTTPActionContinue, dec1.Action)
			_ = pods[i].EvaluateHTTPResponseHeaders(rc1, http.StatusOK)
		} else {
			_, _ = pods[i].EvaluateHTTPHeaders(http.MethodGet, "/contact", hdrs, true)
		}
	}

	rc6, hdr6 := pods[5].EvaluateHTTPHeaders(http.MethodPost, "/api/payouts", map[string]string{
		"x-envoy-external-address": postSwarmIP,
		"x-ja4":                    swarmJA4,
		"cookie":                   "session_id=dist-post-worker-6",
		"x-auth-account":           "acct-dist-2",
		"content-type":             "application/json",
	}, false)
	must.True(hdr6.BufferBody)
	is.Equal(6, rc6.SwarmSessionCount, "protected write on cold Pod 5 must synchronously read cluster-wide count=6")
	is.True(rc6.SwarmElevated)
	dec6 := pods[5].EvaluateHTTPBody(rc6, []byte(`{"destination_id":"dest-dist-mule"}`), false)
	must.Equal(HTTPActionImmediate, dec6.Action)
	is.Equal(http.StatusForbidden, dec6.Immediate.StatusCode)
	is.True(rc6.EntityHold)
	is.Contains(rc6.EntityHoldReason, "swarm breadth")

	// 3. Per-bucket burst cap: a 200-session random-cookie flood from one IP within 5s must cap
	//    Valkey async writes per bucket at maxSwarmSessionsPerBucket (32).
	writesBefore := sharedSwarm.writes.Load()
	for i := range 200 {
		_, _ = pods[0].EvaluateHTTPHeaders(http.MethodGet, "/contact", map[string]string{
			"x-envoy-external-address": "198.51.100.212",
			"x-ja4":                    swarmJA4,
			"cookie":                   fmt.Sprintf("session_id=flood-cookie-%d", i),
		}, true)
	}
	writesDelta := sharedSwarm.writes.Load() - writesBefore
	is.LessOrEqual(writesDelta, int64(maxSwarmSessionsPerBucket), "burst cap must prevent single-IP cookie rotation from flooding Valkey")

	// 4. SyncRecord failure falls back to async EnqueueWrite so single-shot sessions still replicate.
	sharedSwarm.failSync.Store(true)
	writesBeforeFallback := sharedSwarm.writes.Load()
	rcSyncFail, _ := pods[1].EvaluateHTTPHeaders(http.MethodPost, "/api/payouts", map[string]string{
		"x-envoy-external-address": "198.51.100.214",
		"x-ja4":                    swarmJA4,
		"cookie":                   "session_id=single-shot-fallback",
		"x-auth-account":           "acct-fallback",
		"content-type":             "application/json",
	}, false)
	is.False(rcSyncFail.SwarmElevated)
	is.Greater(sharedSwarm.writes.Load(), writesBeforeFallback, "failed SyncRecord must fall back to async EnqueueWrite")
	sharedSwarm.failSync.Store(false)

	// 5. Exact window-boundary expiry, trailing-edge DeferWrite retention, and non-resurrection
	//    of expired queued observations.
	t0 := int64(1_700_000_000_000)
	sharedSwarm.clockMs.Store(t0)
	ipExp := pods[0].HashIPForDecision("198.51.100.215")
	ja4Exp := pods[0].HashJA4ForDecision(swarmJA4)

	// Session 1 hits Pod 0 at t=0 and again at t=4s (inside 5s coalesce window -> DeferWrite!).
	rcS1a := &RequestContext{Mode: ModeShadow, Method: http.MethodGet, SessionHash: "exp-s1"}
	pods[0].recordSwarmBreadth(rcS1a, ipExp, ja4Exp, time.UnixMilli(t0))
	sharedSwarm.clockMs.Store(t0 + 4_000)
	rcS1b := &RequestContext{Mode: ModeShadow, Method: http.MethodGet, SessionHash: "exp-s1"}
	pods[0].recordSwarmBreadth(rcS1b, ipExp, ja4Exp, time.UnixMilli(t0+4_000))

	// Sessions 2..6 hit Pods 1..5 at t=10s..14s.
	for i := 2; i <= 6; i++ {
		ts := t0 + int64(8+i)*1_000
		sharedSwarm.clockMs.Store(ts)
		rcI := &RequestContext{Mode: ModeShadow, Method: http.MethodGet, SessionHash: fmt.Sprintf("exp-s%d", i)}
		pods[i-1].recordSwarmBreadth(rcI, ipExp, ja4Exp, time.UnixMilli(ts))
	}

	// At t=61s (57s after exp-s1's trailing observation at t=4s!), exp-s1 MUST still be active
	// on Pod 5 thanks to DeferWrite retaining t=4s (elevatedUntilMs = t0 + 4_000 + 60_000 = t0 + 64_000).
	sharedSwarm.clockMs.Store(t0 + 61_000)
	rcAt61 := &RequestContext{Mode: ModeShadow, Method: http.MethodPost, IsProtected: true, SessionHash: "exp-s6"}
	pods[5].recordSwarmBreadth(rcAt61, ipExp, ja4Exp, time.UnixMilli(t0+61_000))
	is.True(rcAt61.SwarmElevated, "trailing-edge DeferWrite at t=4s must keep exp-s1 alive at t=61s")

	// At t=64.001s (1ms after exp-s1 expires out of the 60s window!), even if Valkey enters backoff
	// right before a protected write on Pod 5, cached remote count MUST NOT falsely elevate!
	sharedSwarm.failAll.Store(true)
	rcAt64 := &RequestContext{Mode: ModeShadow, Method: http.MethodPost, IsProtected: true, SessionHash: "exp-s6"}
	pods[5].recordSwarmBreadth(rcAt64, ipExp, ja4Exp, time.UnixMilli(t0+64_001))
	is.False(rcAt64.SwarmElevated, "cached remote snapshot must not elevate protected write past remoteElevatedUntilMs")
	sharedSwarm.failAll.Store(false)

	// An already-expired queued write (obsNowMs = t0, evaluated at t0 + 65_000) must NOT resurrect exp-s1.
	sharedSwarm.clockMs.Store(t0 + 65_000)
	snapsLate := sharedSwarm.apply([]string{"ij:" + ipExp + "|" + ja4Exp}, "exp-s1", t0, t0+65_000)
	is.Equal(5, snapsLate["ij:"+ipExp+"|"+ja4Exp].count, "expired observation must not resurrect aged-out session")

	// An elevated remote count lacking a threshold-member expiry proof (elevatedUntilMs == 0) must
	// never report >= threshold on either resident or evicted buckets.
	gotEvicted, _ := pods[0].swarm.applyRemoteSnap("ij:evicted-bucket", swarmRemoteSnap{count: 9, elevatedUntilMs: 0}, t0+65_000, 0)
	is.Equal(swarmIPJA4Threshold-1, gotEvicted)
	gotResident, _ := pods[5].swarm.applyRemoteSnap("ij:"+ipExp+"|"+ja4Exp, swarmRemoteSnap{count: 9, elevatedUntilMs: 0}, t0+65_000, 0)
	is.Equal(swarmIPJA4Threshold-1, gotResident)

	// 6. Fail-open when Valkey mirror enters backoff: benign requests continue with zero errors.
	sharedSwarm.failAll.Store(true)
	rcFailOpen, hdrFailOpen := pods[0].EvaluateHTTPHeaders(http.MethodPost, "/api/payouts", map[string]string{
		"x-envoy-external-address": "198.51.100.213",
		"x-ja4":                    swarmJA4,
		"cookie":                   "session_id=fail-open-benign",
		"x-auth-account":           "acct-benign",
		"content-type":             "application/json",
	}, false)
	must.True(hdrFailOpen.BufferBody)
	decFailOpen := pods[0].EvaluateHTTPBody(rcFailOpen, []byte(`{"destination_id":"dest-benign"}`), false)
	is.Equal(HTTPActionContinue, decFailOpen.Action)
	is.False(rcFailOpen.EntityHold)
	sharedSwarm.failAll.Store(false)

	// 7. Sub-200ms repeat bursts from the same session must be throttled by lastDeferredMs.
	defersBefore := sharedSwarm.defers.Load()
	baseBurstMs := t0 + 80_000
	sharedSwarm.clockMs.Store(baseBurstMs)
	pods[0].recordSwarmBreadth(&RequestContext{Mode: ModeShadow, Method: http.MethodGet, SessionHash: "burst-s1"}, ipExp, ja4Exp, time.UnixMilli(baseBurstMs))
	for step := 1; step <= 50; step++ {
		ts := baseBurstMs + int64(step*2) // +2ms..+100ms (< 200ms defer interval)
		sharedSwarm.clockMs.Store(ts)
		pods[0].recordSwarmBreadth(&RequestContext{Mode: ModeShadow, Method: http.MethodGet, SessionHash: "burst-s1"}, ipExp, ja4Exp, time.UnixMilli(ts))
	}
	is.Equal(defersBefore, sharedSwarm.defers.Load(), "sub-200ms repeat requests must not call DeferWrite")

	// 8. Unreachable Valkey background flush failures must increment swarm_mirror_drops.
	deadPol, err := LoadPolicy(polPath)
	must.NoError(err)
	deadSrv := NewServer(deadPol, slog.New(slog.DiscardHandler), Options{
		Mode:      ModeShadow,
		RedisAddr: "127.0.0.1:1",
	})
	t.Cleanup(func() { _ = deadSrv.Close() })
	_, _ = deadSrv.EvaluateHTTPHeaders(http.MethodGet, "/contact", map[string]string{
		"x-envoy-external-address": "198.51.100.219",
		"x-ja4":                    swarmJA4,
		"cookie":                   "session_id=dead-valkey-sess",
	}, true)
	must.Eventually(func() bool {
		return deadSrv.StatsSnapshot()["swarm_mirror_drops"].(int64) >= 1
	}, 2*time.Second, 15*time.Millisecond, "failed background flush must increment swarm_mirror_drops")
}
