package processor

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
)

type stubConfirmEvaluator struct {
	onEval func(ClusterSnapshot)
}

func (e stubConfirmEvaluator) Evaluate(_ context.Context, snap ClusterSnapshot) (EvaluatorVerdict, error) {
	if e.onEval != nil {
		e.onEval(snap)
	}
	return EvaluatorVerdict{
		MeanRisk:      0.92,
		AIAttribution: 0.88,
		Archetype:     "llm_agent_campaign",
		Rationale:     "confirmed swarm probe",
		Source:        "stub-eval",
		ConfirmedAt:   time.Now(),
	}, nil
}

func TestDecisionStoreLifecycleAndValidation(t *testing.T) {
	t.Parallel()

	now := time.Now()
	ds := NewDecisionStore(nil, "test:", 10*time.Minute)

	// Invalid scope / action / expired decisions are rejected.
	ok, _ := ds.Publish(ActiveDecision{Scope: "bogus", Value: "abc", Action: ActionShadow}, now)
	assert.False(t, ok)
	ok, _ = ds.Publish(ActiveDecision{Scope: ScopeIP, Value: "abc", Action: "drop"}, now)
	assert.False(t, ok)
	ok, _ = ds.Publish(ActiveDecision{Scope: ScopeIP, Value: "abc", Action: ActionShadow, ExpiresAt: now.Add(-time.Minute).Unix()}, now)
	assert.False(t, ok)

	// Minimum 10s default TTL works even at fractional-second timestamps.
	dsMin := NewDecisionStore(nil, "test:", 10*time.Second)
	fracNow := time.Unix(now.Unix(), 750_000_000)
	ok, _ = dsMin.Publish(ActiveDecision{Scope: ScopeIP, Value: "min-ttl-ip", Action: ActionShadow}, fracNow)
	require.True(t, ok)
	_, okMin := dsMin.Lookup([]DecisionKey{{Scope: ScopeIP, Value: "min-ttl-ip"}}, fracNow)
	assert.True(t, okMin)

	// Valid publish succeeds and resolves by priority order.
	ok, _ = ds.Publish(ActiveDecision{
		Scope:     ScopeIP,
		Value:     "hashed-ip-1",
		Action:    ActionLabyrinth,
		ActorType: ActorAIAgent,
		Reason:    "forensics_confirmed",
		Source:    "forensics_replay",
	}, now)
	require.True(t, ok)
	assert.Equal(t, 1, ds.Count())

	got, ok := ds.Lookup([]DecisionKey{
		{Scope: ScopeSession, Value: "sess-unknown"},
		{Scope: ScopeIP, Value: "hashed-ip-1"},
	}, now)
	require.True(t, ok)
	assert.Equal(t, ActionLabyrinth, got.Action)
	assert.Equal(t, ActorAIAgent, got.ActorType)
	assert.Equal(t, "forensics_replay", got.Source)

	// Expired entries are evicted lazily on Lookup.
	_, okAfterExpiry := ds.Lookup([]DecisionKey{{Scope: ScopeIP, Value: "hashed-ip-1"}}, now.Add(15*time.Minute))
	assert.False(t, okAfterExpiry)
	assert.Equal(t, 0, ds.Count())
}

func TestDecisionStoreValkeyOutageBackoff(t *testing.T) {
	t.Parallel()

	// Unreachable loopback port triggers immediate fail-open error on first Lookup and sets backoff.
	rm := NewRedisMirror("127.0.0.1:1", slog.New(slog.DiscardHandler))
	require.NotNil(t, rm)
	t.Cleanup(func() { _ = rm.Close() })

	ds := NewDecisionStore(rm, "test:", 10*time.Minute)
	now := time.Now()

	// First miss hits Valkey, fails open, and trips the 1s cooldown.
	_, ok := ds.Lookup([]DecisionKey{{Scope: ScopeIP, Value: "miss-1"}}, now)
	assert.False(t, ok)
	errsAfterFirst := rm.ErrorCount()
	assert.GreaterOrEqual(t, errsAfterFirst, int64(1))

	// Subsequent misses during the 1s cooldown skip Valkey completely (zero additional Redis errors).
	for i := range 20 {
		_, ok = ds.Lookup([]DecisionKey{{Scope: ScopeIP, Value: "miss-burst-" + string(rune('a'+i))}}, now.Add(100*time.Millisecond))
		assert.False(t, ok)
	}
	assert.Equal(t, errsAfterFirst, rm.ErrorCount(), "outage backoff must prevent per-request Valkey stalls")
}

func TestDecisionBusStageEnforcementAndAsyncPublish(t *testing.T) {
	t.Parallel()

	pol, err := LoadPolicy("../policies/local_demo.yaml")
	require.NoError(t, err)
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"

	t.Run("shadow mode enforces IP-scoped labyrinth and JA4-scoped shadow decisions", func(t *testing.T) {
		t.Parallel()
		srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
		t.Cleanup(func() { _ = srv.Close() })

		// Publish an IPv6 decision in compressed form and verify expanded IPv6 spelling matches.
		require.True(t, srv.PublishDecision(ActiveDecision{
			Scope:     ScopeIP,
			Value:     srv.HashIPForDecision("2001:db8::1"),
			Action:    ActionLabyrinth,
			ActorType: ActorAIAgent,
			Reason:    "ipv6_canonical",
			Source:    "forensics_cli",
		}))
		assert.Equal(t, srv.HashIPForDecision("2001:db8::1"), srv.HashIPForDecision("2001:0db8:0:0:0:0:0:1"))
		assert.Empty(t, srv.HashIPForDecision("not-an-ip"))

		// Publish an IP-scoped labyrinth decision (using salted HMAC pseudonym, never raw IP).
		require.True(t, srv.PublishDecision(ActiveDecision{
			Scope:     ScopeIP,
			Value:     srv.HashIPForDecision("198.51.100.77"),
			Action:    ActionLabyrinth,
			ActorType: ActorAIAgent,
			Reason:    "swarm_confirmed",
			Source:    "forensics_cli",
		}))

		// Non-static GET from that IP is immediately routed into the token-waster labyrinth.
		rc, dec := srv.EvaluateHTTPHeaders(http.MethodGet, "/contact", map[string]string{
			"x-envoy-external-address": "198.51.100.77",
			"user-agent":               "python-httpx/0.28",
		}, true)
		require.Equal(t, HTTPActionImmediate, dec.Action)
		assert.Equal(t, http.StatusOK, dec.Immediate.StatusCode)
		assert.Contains(t, string(dec.Immediate.Body), `"next_url"`)
		require.NotNil(t, rc.ActiveDecision)
		assert.Equal(t, ScopeIP, rc.ActiveDecision.Scope)
		assert.Equal(t, int64(1), srv.stats.DecisionsEnforced.Load())

		// Publish a JA4-scoped shadow decision -> protected write is transparently shadowed.
		require.True(t, srv.PublishDecision(ActiveDecision{
			Scope:     ScopeJA4,
			Value:     srv.HashJA4ForDecision("t13d1516h2_8daaf6152771_e5627efa2ab1"),
			Action:    ActionShadow,
			ActorType: ActorClassicScript,
			Reason:    "bot_fingerprint",
			Source:    "edge_intel",
		}))
		rc2, hdrDec := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/submissions", map[string]string{
			"cookie":       "session_id=ja4-sess-1",
			"x-ja4":        "t13d1516h2_8daaf6152771_e5627efa2ab1",
			"content-type": "application/json",
		}, false)
		require.Equal(t, HTTPActionContinue, hdrDec.Action)
		require.True(t, hdrDec.BufferBody)
		bodyDec := srv.EvaluateHTTPBody(rc2, []byte(`{"email":"bot@example.com"}`), false)
		require.Equal(t, HTTPActionImmediate, bodyDec.Action)
		assert.Equal(t, http.StatusCreated, bodyDec.Immediate.StatusCode)
		assert.Contains(t, string(bodyDec.Immediate.Body), `"SUB-`)

		// CloudFront-Viewer-JA4-Fingerprint is ignored unless session.trust_cloudfront_ja4 is explicitly enabled.
		rcCFIgnored, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/submissions", map[string]string{
			"cookie":                            "session_id=cf-ja4-untrusted",
			"cloudfront-viewer-ja4-fingerprint": "t13d1516h2_8daaf6152771_e5627efa2ab1",
			"content-type":                      "application/json",
		}, false)
		assert.Nil(t, rcCFIgnored.ActiveDecision)

		// Whitespace-only x-ja4 falls back cleanly to x-tls-ja4 on non-CloudFront ingress.
		rcTLSFallback, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/submissions", map[string]string{
			"cookie":       "session_id=tls-ja4-fallback",
			"x-ja4":        "   ",
			"x-tls-ja4":    "t13d1516h2_8daaf6152771_e5627efa2ab1",
			"content-type": "application/json",
		}, false)
		require.NotNil(t, rcTLSFallback.ActiveDecision)
		assert.Equal(t, ScopeJA4, rcTLSFallback.ActiveDecision.Scope)

		// When session.trust_cloudfront_ja4 is enabled, CloudFront JA4 is authoritative and
		// client-supplied X-JA4 / X-TLS-JA4 headers cannot override or spoof it.
		cfPol := *pol
		cfPol.Session.TrustCloudFrontJA4 = true
		cfSrv := NewServer(&cfPol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
		t.Cleanup(func() { _ = cfSrv.Close() })
		require.True(t, cfSrv.PublishDecision(ActiveDecision{
			Scope:     ScopeJA4,
			Value:     cfSrv.HashJA4ForDecision("t13d1516h2_8daaf6152771_e5627efa2ab1"),
			Action:    ActionShadow,
			ActorType: ActorClassicScript,
			Reason:    "cf_bot_fingerprint",
			Source:    "edge_intel",
		}))
		rcCF, hdrDecCF := cfSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/submissions", map[string]string{
			"cookie":                            "session_id=cf-ja4-sess-1",
			"x-ja4":                             "attacker-spoofed-ja4",
			"x-tls-ja4":                         "attacker-spoofed-tls-ja4",
			"cloudfront-viewer-ja4-fingerprint": "t13d1516h2_8daaf6152771_e5627efa2ab1",
			"content-type":                      "application/json",
		}, false)
		require.Equal(t, HTTPActionContinue, hdrDecCF.Action)
		require.True(t, hdrDecCF.BufferBody)
		require.NotNil(t, rcCF.ActiveDecision)
		assert.Equal(t, ScopeJA4, rcCF.ActiveDecision.Scope)

		// Without CloudFront-Viewer-JA4-Fingerprint, spoofed X-JA4 must not match under trust_cloudfront_ja4.
		rcCFNoEdge, _ := cfSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/submissions", map[string]string{
			"cookie":       "session_id=cf-ja4-no-edge",
			"x-ja4":        "t13d1516h2_8daaf6152771_e5627efa2ab1",
			"content-type": "application/json",
		}, false)
		assert.Nil(t, rcCFNoEdge.ActiveDecision)
	})

	t.Run("observe mode logs decision matches without disrupting requests", func(t *testing.T) {
		t.Parallel()
		srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeObserve})
		t.Cleanup(func() { _ = srv.Close() })

		require.True(t, srv.PublishDecision(ActiveDecision{
			Scope:  ScopeIP,
			Value:  srv.HashIPForDecision("203.0.113.9"),
			Action: ActionLabyrinth,
			Reason: "test_observe",
			Source: "analyst",
		}))
		_, dec := srv.EvaluateHTTPHeaders(http.MethodGet, "/contact", map[string]string{
			"x-envoy-external-address": "203.0.113.9",
		}, true)
		assert.Equal(t, HTTPActionContinue, dec.Action)
		assert.Equal(t, int64(0), srv.stats.DecisionsEnforced.Load(), "observe mode must not count enforcement")
	})

	t.Run("async evaluator publishes confirmed session decision into DecisionStore", func(t *testing.T) {
		t.Parallel()
		var navActorClass atomic.Value
		srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{
			Mode: ModeShadow,
			Evaluator: stubConfirmEvaluator{
				onEval: func(snap ClusterSnapshot) {
					if snap.ActorClass != "" {
						navActorClass.Store(snap.ActorClass)
					}
				},
			},
		})
		t.Cleanup(func() { _ = srv.Close() })

		hdrs := map[string]string{
			"cookie":     "session_id=async-decision-sess",
			"user-agent": "python-httpx/0.28",
		}
		// Trigger 3 dynamic non-static requests with 0 static subresources to enqueue async eval.
		for range 3 {
			srv.EvaluateHTTPHeaders(http.MethodGet, "/api/submissions", hdrs, true)
		}
		sessHash := srv.sessionHashFromHeaders(hdrs)
		require.Eventually(t, func() bool {
			dec, ok := srv.decisions.Lookup([]DecisionKey{{Scope: ScopeSession, Value: sessHash}}, time.Now())
			return ok && dec.Action == ActionShadow && dec.Source == "async_evaluator:stub-eval"
		}, 2*time.Second, 20*time.Millisecond)
		assert.Contains(t, srv.PrometheusMetrics(), `extproc_storage_events_total{kind="decision",policy="`+pol.Name+`",subsystem="mirror_drop"}`)

		// A session with only unverified first-hit navigation headers (0.72 advisory human)
		// must NOT be exempted from async evaluation when it continues issuing dynamic requests.
		navHdrs := map[string]string{
			"cookie":          "session_id=nav-forged-async-sess",
			"user-agent":      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
			"sec-fetch-mode":  "navigate",
			"sec-fetch-dest":  "document",
			"sec-fetch-site":  "none",
			"accept":          "text/html",
			"accept-language": "en-US",
		}
		srv.EvaluateHTTPHeaders(http.MethodGet, "/about", navHdrs, true)
		apiHdrs := map[string]string{
			"cookie":     "session_id=nav-forged-async-sess",
			"user-agent": navHdrs["user-agent"],
		}
		srv.EvaluateHTTPHeaders(http.MethodGet, "/api/submissions", apiHdrs, true)
		srv.EvaluateHTTPHeaders(http.MethodGet, "/api/submissions", apiHdrs, true)
		navSessHash := srv.sessionHashFromHeaders(apiHdrs)
		require.Eventually(t, func() bool {
			dec, ok := srv.decisions.Lookup([]DecisionKey{{Scope: ScopeSession, Value: navSessHash}}, time.Now())
			return ok && dec.Action == ActionShadow && dec.Source == "async_evaluator:stub-eval"
		}, 2*time.Second, 20*time.Millisecond)
		assert.Equal(t, string(ActorUnknown), navActorClass.Load(), "advisory navigation-only human verdict must report unknown to async evaluator")
	})
}

// TestAllEnforcementPathsEmitCacheControlNoStore pins the CDN cache-safety invariant required by
// CloudFront origin-request policies that forward non-keyed viewer headers: every synthetic or
// enforcement response (decoy, CEL labyrinth, DecisionBus labyrinth on cacheable HTML pages,
// cognitive probe 422 challenge, shadow write, and shadow readback) MUST emit
// `cache-control: no-store`, and static Next.js routes MUST bypass enforcement altogether.
func TestAllEnforcementPathsEmitCacheControlNoStore(t *testing.T) {
	t.Parallel()

	pol, err := LoadPolicy("../policies/marketing_site.yaml")
	require.NoError(t, err)
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"

	assertNoStore := func(t *testing.T, label string, dec HTTPDecision) {
		t.Helper()
		require.Equal(t, HTTPActionImmediate, dec.Action, label)
		require.NotNil(t, dec.Immediate, label)
		assert.Equal(t, "no-store", dec.Immediate.Headers["cache-control"], label)
	}

	shadowSrv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = shadowSrv.Close() })

	// 1. Canary decoy on GET /.env
	_, decoyDec := shadowSrv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-forwarded-for": "198.51.100.50, 203.0.113.1",
	}, true)
	assertNoStore(t, "canary decoy", decoyDec)

	// 2. CEL labyrinth on nested .env spray
	_, celDec := shadowSrv.EvaluateHTTPHeaders(http.MethodGet, "/2023/.env", map[string]string{
		"x-forwarded-for": "198.51.100.51, 203.0.113.1",
	}, true)
	assertNoStore(t, "cel labyrinth", celDec)

	// 3. Active DecisionBus labyrinth on cacheable HTML pages (GET /about, GET /blog/post)
	require.True(t, shadowSrv.PublishDecision(ActiveDecision{
		Scope:     ScopeIP,
		Value:     shadowSrv.HashIPForDecision("198.51.100.52"),
		Action:    ActionLabyrinth,
		ActorType: ActorAIAgent,
		Reason:    "cache_poison_guard_test",
		Source:    "unit_test",
	}))
	for _, page := range []string{"/about", "/blog/test-post"} {
		_, pageDec := shadowSrv.EvaluateHTTPHeaders(http.MethodGet, page, map[string]string{
			"x-forwarded-for": "198.51.100.52, 203.0.113.1",
		}, true)
		assertNoStore(t, "decision_bus labyrinth on cacheable page "+page, pageDec)
	}

	// 4. Static Next.js routes (/ _next/static/* and /_next/image) bypass enforcement even with an active labyrinth IP.
	for _, asset := range []string{"/_next/static/chunks/app-1234.js", "/_next/image?url=/logo.png&w=640&q=75"} {
		_, assetDec := shadowSrv.EvaluateHTTPHeaders(http.MethodGet, asset, map[string]string{
			"x-forwarded-for": "198.51.100.52, 203.0.113.1",
		}, true)
		assert.Equal(t, HTTPActionContinue, assetDec.Action, "static route must never enforce: %s", asset)
	}

	// 5. Shadow write + shadow GET/HEAD readback (triggered by active shadow decision)
	shadowHdrs := map[string]string{
		"cookie":          "hubspotutk=shadow-cache-test",
		"x-forwarded-for": "198.51.100.53, 203.0.113.1",
		"content-type":    "application/json",
	}
	require.True(t, shadowSrv.PublishDecision(ActiveDecision{
		Scope:     ScopeSession,
		Value:     shadowSrv.sessionHashFromHeaders(shadowHdrs),
		Action:    ActionShadow,
		ActorType: ActorAIAgent,
		Reason:    "shadow_cache_test",
		Source:    "unit_test",
	}))
	rcWrite, writeHdrDec := shadowSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/forms/contact", shadowHdrs, false)
	require.Equal(t, HTTPActionContinue, writeHdrDec.Action)
	require.True(t, writeHdrDec.BufferBody)
	writeBodyDec := shadowSrv.EvaluateHTTPBody(rcWrite, []byte(`{"email":"bot@example.com","message":"hi"}`), false)
	assertNoStore(t, "shadow write", writeBodyDec)

	_, readDec := shadowSrv.EvaluateHTTPHeaders(http.MethodGet, "/api/forms/contact", shadowHdrs, true)
	assertNoStore(t, "shadow GET readback", readDec)

	_, headDec := shadowSrv.EvaluateHTTPHeaders(http.MethodHead, "/api/forms/contact", shadowHdrs, true)
	assertNoStore(t, "shadow HEAD readback", headDec)

	// 6. Cognitive probe 422 challenge in challenge mode (explicitly enable RequireFormRender on copy)
	challengePol := *pol
	challengePol.Routing.ProtectedWrites = append([]ProtectedWriteSpec(nil), pol.Routing.ProtectedWrites...)
	reqTrue := true
	for i := range challengePol.Routing.ProtectedWrites {
		challengePol.Routing.ProtectedWrites[i].RequireFormRender = &reqTrue
	}
	challengeSrv := NewServer(&challengePol, slog.New(slog.DiscardHandler), Options{Mode: ModeChallenge})
	t.Cleanup(func() { _ = challengeSrv.Close() })
	rcChall, challHdrDec := challengeSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/forms/contact", map[string]string{
		"cookie":          "hubspotutk=challenge-cache-test",
		"x-forwarded-for": "198.51.100.54, 203.0.113.1",
		"content-type":    "application/json",
	}, false)
	require.Equal(t, HTTPActionContinue, challHdrDec.Action)
	require.True(t, challHdrDec.BufferBody)
	challBodyDec := challengeSrv.EvaluateHTTPBody(rcChall, []byte(`{"email":"bot@example.com","message":"hi"}`), false)
	assertNoStore(t, "cognitive probe 422 challenge", challBodyDec)
	assert.Equal(t, http.StatusUnprocessableEntity, challBodyDec.Immediate.StatusCode)
}

func TestWatermarkOwnerDecision(t *testing.T) {
	for _, tc := range []struct {
		name      string
		mode      Mode
		session   string
		published bool
	}{
		{"foreign session", ModeShadow, "other", true},
		{"same session retry", ModeShadow, "owner", false},
		{"unidentified session", ModeShadow, "", false},
		{"observe", ModeObserve, "other", false},
		{"challenge", ModeChallenge, "other", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := NewServer(newStageFixTestPolicy(t, false), slog.New(slog.DiscardHandler), Options{Mode: tc.mode})
			t.Cleanup(func() { _ = srv.Close() })
			contract := srv.mintContract("owner", []string{"routing"})
			alias := contract["aliases"].(map[string]string)["routing"]
			require.NotEmpty(t, alias)
			stage := WatermarkStage{srv: srv}
			stage.OnRequestBody(&RequestContext{
				Mode: tc.mode, SessionHash: tc.session, IsProtected: true, BodyParsed: true,
				Method: http.MethodPost, Path: "/api/write", Telemetry: &SessionTelemetry{},
				BodyMap: map[string]any{alias: "synthetic"},
			})
			if !tc.published {
				assert.Zero(t, srv.decisions.Count())
				return
			}

			require.Equal(t, 1, srv.decisions.Count(), "only the original session gets a decision")
			dec, ok := srv.decisions.Lookup([]DecisionKey{{Scope: ScopeSession, Value: "owner"}}, time.Now())
			require.True(t, ok)
			assert.Equal(t, ActionShadow, dec.Action)
			assert.Equal(t, "watermark_collision", dec.Reason)
			assert.Equal(t, "extproc", dec.Source)
			assert.Empty(t, dec.ActorType, "the replaying session's classification does not identify the owner")
		})
	}
}

func TestCloudFrontOriginVerifyAuthenticationAndStripping(t *testing.T) {
	const (
		primarySecret  = "cf-origin-verify-primary-secret-0123456789abcdef"
		previousSecret = "cf-origin-verify-previous-secret-fedcba9876543210"
		testJA4        = "t13d1516h2_8daaf6152771_e5627efa2ab1"
	)

	basePol, err := LoadPolicy(filepath.Join("..", "policies", "marketing_site.yaml"))
	require.NoError(t, err)
	assert.True(t, basePol.Session.TrustCloudFrontJA4)
	assert.True(t, basePol.Session.CloudFrontOriginVerifyHeader.Set)
	assert.Equal(t, "x-origin-verify", basePol.Session.CloudFrontOriginVerifyHeader.Value)

	t.Run("policy validation rejects misconfigured origin verify headers", func(t *testing.T) {
		pNoTrust := *basePol
		pNoTrust.Session.TrustCloudFrontJA4 = false
		pNoTrust.Session.CloudFrontOriginVerifyHeader = NewOptionalString("x-origin-verify")
		require.ErrorContains(t, pNoTrust.Validate(), "requires session.trust_cloudfront_ja4")

		pEmpty := *basePol
		pEmpty.Session.CloudFrontOriginVerifyHeader = NewOptionalString("   ")
		require.ErrorContains(t, pEmpty.Validate(), "must not be empty or null")

		// Explicitly null YAML value must also fail validation rather than falling back to legacy mode.
		var nullPol PolicySubset
		require.NoError(t, parsePolicyYAML([]byte("name: test\nsession:\n  cookie_name: sid\n  trust_cloudfront_ja4: true\n  cloudfront_origin_verify_header: null\n"), &nullPol, false))
		require.ErrorContains(t, nullPol.Validate(), "must not be empty or null")

		// Misspelled session keys must fail YAML parsing immediately.
		var typoPol PolicySubset
		require.ErrorContains(t, parsePolicyYAML([]byte("name: test\nsession:\n  cookie_name: sid\n  trust_cloudfront_ja4: true\n  cloudfront_origin_verify_hdr: x-origin-verify\n"), &typoPol, false), "unknown field")

		// Omitted OptionalString must survive JSON round-trip without becoming Set=true (json:",omitzero").
		omitPol := *basePol
		omitPol.Session.CloudFrontOriginVerifyHeader = OptionalString{}
		encoded, err := json.Marshal(&omitPol)
		require.NoError(t, err)
		var decoded PolicySubset
		require.NoError(t, json.Unmarshal(encoded, &decoded))
		assert.False(t, decoded.Session.CloudFrontOriginVerifyHeader.Set)
		require.NoError(t, decoded.Validate())

		pBadToken := *basePol
		pBadToken.Session.CloudFrontOriginVerifyHeader = NewOptionalString("bad header\r\n")
		require.ErrorContains(t, pBadToken.Validate(), "invalid characters")

		for _, reserved := range []string{"Cookie", "Sec-Fetch-Site", "Referer", "Range", "Request-Range", "Proxy-Authenticate", "X-Agent-Model", "X-LLM-Model", "X-Agent-Harness", "X-Client-Harness", "X-KYA-Signature", "X-Amz-Date", "X-Edge-Secret", "X-Envoy-Origin-Verify", "CloudFront-Custom"} {
			pReserved := *basePol
			pReserved.Session.CloudFrontOriginVerifyHeader = NewOptionalString(reserved)
			require.Error(t, pReserved.Validate(), "reserved header %q must be rejected", reserved)
		}

		// Cross-policy collision: sibling policy reading x-origin-verify as CDN attestation or entity header is rejected.
		sibling := PolicySubset{
			Name:  "sibling-site",
			Hosts: []string{"sibling.example.com"},
			Decoys: []DecoySpec{{
				ID:          "env-trap",
				Type:        "text_template",
				Paths:       []string{"/.env"},
				ContentType: "text/plain",
				Body:        "SECRET={{canary_token}}\n",
			}},
		}
		sibling.Session.CookieName = "sid"
		sibling.Session.CDNFormProof = CDNFormProofConfig{Enabled: true, AttestationHeader: "x-origin-verify"}
		require.ErrorContains(t, ValidatePolicySet([]*PolicySubset{basePol, &sibling}), "conflicts with policy")

		sibling.Session.CDNFormProof = CDNFormProofConfig{}
		sibling.Routing.ProtectedWrites = []ProtectedWriteSpec{{
			Method:  http.MethodPost,
			Path:    "/api/payout",
			Action:  "payout",
			Extract: &EntityExtractSpec{Account: &EntityExtractor{From: "header", Name: "x-origin-verify"}},
		}}
		require.ErrorContains(t, ValidatePolicySet([]*PolicySubset{basePol, &sibling}), "conflicts with policy")

		// Router-wide stripping: host fallback to a sibling policy without origin-verify must STILL
		// redact and remove x-origin-verify so the secret never leaks upstream on unlisted hosts.
		manifestPol, err := LoadPolicy(filepath.Join("..", "policies", "saas_scanner_site.yaml"))
		require.NoError(t, err)
		manifestPol.Session.HashSalt = "unit-test-hash-salt-32-chars-minimum-0123"
		wwwPol := *basePol
		wwwPol.Session.HashSalt = "unit-test-hash-salt-32-chars-minimum-0123"
		multiRouter, err := NewRouter([]*PolicySubset{manifestPol, &wwwPol}, slog.New(slog.DiscardHandler), Options{Mode: ModeObserve})
		require.NoError(t, err)
		t.Cleanup(func() { _ = multiRouter.Close() })
		_, fbRC, fbDec := multiRouter.EvaluateHTTPHeaders("unlisted-origin.example.com", http.MethodGet, "/about", map[string]string{
			"x-origin-verify": primarySecret,
		}, true)
		assert.NotContains(t, fbRC.Headers, "x-origin-verify")
		assert.Contains(t, fbDec.RemoveHeaders, "x-origin-verify")

		// Multi-policy router rejects >1 policy configuring cloudfront_origin_verify_header.
		p2 := *basePol
		p2.Name = "second-cf-site"
		p2.Hosts = []string{"other.example.com"}
		require.ErrorContains(t, ValidatePolicySet([]*PolicySubset{basePol, &p2}), "only one origin-verified CloudFront policy")

		// ForwardAuth mode rejects policies requiring upstream secret-header stripping.
		faPol := PolicySubset{
			Name:  "fa-cf",
			Hosts: []string{"fa.example.com"},
			Decoys: []DecoySpec{{
				ID:          "env-trap",
				Type:        "text_template",
				Paths:       []string{"/.env"},
				ContentType: "text/plain",
				Body:        "SECRET={{canary_token}}\n",
			}},
		}
		faPol.Session.CookieName = "sid"
		faPol.Session.HashSalt = "unit-test-hash-salt-32-chars-minimum-0123"
		faPol.Session.TrustCloudFrontJA4 = true
		faPol.Session.CloudFrontOriginVerifyHeader = NewOptionalString("x-origin-verify")
		faRouter, err := NewRouter([]*PolicySubset{&faPol}, slog.New(slog.DiscardHandler), Options{Mode: ModeObserve})
		require.NoError(t, err)
		t.Cleanup(func() { _ = faRouter.Close() })
		require.ErrorContains(t, faRouter.ValidateForwardAuthCompatibility(), "unavailable in forward-auth mode")
	})

	t.Run("ApplyEnvSecrets validates secret length and fails closed when unset", func(t *testing.T) {
		t.Setenv("EXTPROC_HASH_SALT", "unit-test-hash-salt-32-chars-minimum-0123")

		// Unset secret warns and succeeds (dev without CloudFront) while failing closed at runtime.
		t.Setenv("EXTPROC_ORIGIN_VERIFY_SECRET", "")
		t.Setenv("EXTPROC_ORIGIN_VERIFY_SECRET_PREVIOUS", "")
		p := *basePol
		require.NoError(t, ApplyEnvSecrets(&p, ModeShadow, slog.New(slog.DiscardHandler)))

		// Previous secret without primary fails fast.
		t.Setenv("EXTPROC_ORIGIN_VERIFY_SECRET_PREVIOUS", previousSecret)
		require.ErrorContains(t, ApplyEnvSecrets(&p, ModeObserve, slog.New(slog.DiscardHandler)), "requires EXTPROC_ORIGIN_VERIFY_SECRET")

		// Weak primary or previous secret fails fast.
		t.Setenv("EXTPROC_ORIGIN_VERIFY_SECRET", "too-short")
		t.Setenv("EXTPROC_ORIGIN_VERIFY_SECRET_PREVIOUS", "")
		require.ErrorContains(t, ApplyEnvSecrets(&p, ModeObserve, slog.New(slog.DiscardHandler)), "at least 32 characters")

		t.Setenv("EXTPROC_ORIGIN_VERIFY_SECRET", primarySecret)
		t.Setenv("EXTPROC_ORIGIN_VERIFY_SECRET_PREVIOUS", "too-short")
		require.ErrorContains(t, ApplyEnvSecrets(&p, ModeObserve, slog.New(slog.DiscardHandler)), "EXTPROC_ORIGIN_VERIFY_SECRET_PREVIOUS must be at least 32 characters")

		t.Setenv("EXTPROC_ORIGIN_VERIFY_SECRET_PREVIOUS", previousSecret)
		require.NoError(t, ApplyEnvSecrets(&p, ModeShadow, slog.New(slog.DiscardHandler)))
	})

	t.Run("unset secret fails closed, deletes header from rc.Headers, and records failure/readiness metrics", func(t *testing.T) {
		t.Setenv("EXTPROC_ORIGIN_VERIFY_SECRET", "")
		t.Setenv("EXTPROC_ORIGIN_VERIFY_SECRET_PREVIOUS", "")

		pol := *basePol
		pol.Session.HashSalt = "unit-test-hash-salt-32-chars-minimum-0123"
		srv := NewServer(&pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
		t.Cleanup(func() { _ = srv.Close() })

		require.True(t, srv.PublishDecision(ActiveDecision{
			Scope:  ScopeJA4,
			Value:  srv.HashJA4ForDecision(testJA4),
			Action: ActionShadow,
			Reason: "cf_bot_fingerprint",
			Source: "edge_intel",
		}))

		rc, dec := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/forms/contact", map[string]string{
			"cookie":                            "hubspotutk=ov-unset-1",
			"x-origin-verify":                   primarySecret,
			"cloudfront-viewer-ja4-fingerprint": testJA4,
			"x-ja4":                             testJA4,
			"content-type":                      "application/json",
		}, false)
		assert.Nil(t, rc.ActiveDecision, "JA4 must not be trusted when EXTPROC_ORIGIN_VERIFY_SECRET is unset")
		assert.NotContains(t, rc.Headers, "x-origin-verify", "credential must be removed from rc.Headers before stages/telemetry")
		assert.Contains(t, dec.RemoveHeaders, "x-origin-verify")
		assert.Equal(t, false, srv.StatsSnapshot()["origin_verify_configured"])
		assert.Equal(t, int64(1), srv.StatsSnapshot()["origin_verify_failures"])
		assert.Contains(t, srv.PrometheusMetrics(), `extproc_origin_verify_configured{policy="`+pol.Name+`"} 0`)
	})

	t.Run("primary and previous secrets verify JA4; invalid, missing, and duplicate headers fail closed", func(t *testing.T) {
		t.Setenv("EXTPROC_ORIGIN_VERIFY_SECRET", primarySecret)
		t.Setenv("EXTPROC_ORIGIN_VERIFY_SECRET_PREVIOUS", previousSecret)

		pol := *basePol
		pol.Session.HashSalt = "unit-test-hash-salt-32-chars-minimum-0123"
		srv := NewServer(&pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
		t.Cleanup(func() { _ = srv.Close() })

		require.True(t, srv.PublishDecision(ActiveDecision{
			Scope:     ScopeJA4,
			Value:     srv.HashJA4ForDecision(testJA4),
			Action:    ActionShadow,
			ActorType: ActorClassicScript,
			Reason:    "cf_bot_fingerprint",
			Source:    "edge_intel",
		}))

		// 1. Valid primary secret trusts CloudFront JA4, deletes header from rc.Headers, and strips upstream.
		rcPrimary, decPrimary := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/forms/contact", map[string]string{
			"cookie":                            "hubspotutk=ov-primary",
			"x-origin-verify":                   primarySecret,
			"cloudfront-viewer-ja4-fingerprint": testJA4,
			"x-ja4":                             "spoofed-ja4",
			"content-type":                      "application/json",
		}, false)
		require.NotNil(t, rcPrimary.ActiveDecision)
		assert.Equal(t, ScopeJA4, rcPrimary.ActiveDecision.Scope)
		assert.True(t, rcPrimary.OriginVerified)
		assert.NotContains(t, rcPrimary.Headers, "x-origin-verify")
		assert.Contains(t, decPrimary.RemoveHeaders, "x-origin-verify")

		// 2. Valid previous rotation secret also trusts CloudFront JA4.
		rcPrev, decPrev := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/forms/contact", map[string]string{
			"cookie":                            "hubspotutk=ov-prev",
			"x-origin-verify":                   previousSecret,
			"cloudfront-viewer-ja4-fingerprint": testJA4,
			"content-type":                      "application/json",
		}, false)
		require.NotNil(t, rcPrev.ActiveDecision)
		assert.Equal(t, ScopeJA4, rcPrev.ActiveDecision.Scope)
		assert.NotContains(t, rcPrev.Headers, "x-origin-verify")
		assert.Contains(t, decPrev.RemoveHeaders, "x-origin-verify")

		// 3. Static-asset fast path also deletes header from rc.Headers and strips x-origin-verify upstream.
		rcStatic, decStatic := srv.EvaluateHTTPHeaders(http.MethodGet, "/_next/static/chunks/app.js", map[string]string{
			"x-origin-verify": primarySecret,
		}, true)
		assert.Equal(t, HTTPActionContinue, decStatic.Action)
		assert.NotContains(t, rcStatic.Headers, "x-origin-verify")
		assert.Contains(t, decStatic.RemoveHeaders, "x-origin-verify")

		// 4. Wrong secret (e.g., rogue third-party CloudFront distribution) fails closed.
		rcWrong, decWrong := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/forms/contact", map[string]string{
			"cookie":                            "hubspotutk=ov-wrong",
			"x-origin-verify":                   "wrong-origin-verify-secret-0123456789abcdef01234",
			"cloudfront-viewer-ja4-fingerprint": testJA4,
			"x-ja4":                             testJA4,
			"content-type":                      "application/json",
		}, false)
		assert.Nil(t, rcWrong.ActiveDecision)
		assert.NotContains(t, rcWrong.Headers, "x-origin-verify")
		assert.Contains(t, decWrong.RemoveHeaders, "x-origin-verify")

		// 5. Missing header fails closed.
		rcMissing, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/forms/contact", map[string]string{
			"cookie":                            "hubspotutk=ov-missing",
			"cloudfront-viewer-ja4-fingerprint": testJA4,
			"content-type":                      "application/json",
		}, false)
		assert.Nil(t, rcMissing.ActiveDecision)

		// 6. Duplicate x-origin-verify header is rejected in both HTTP and Envoy gRPC header parsing.
		rcDup, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodPost, "/api/forms/contact", map[string]string{
			"cookie":                            "hubspotutk=ov-dup",
			"x-origin-verify":                   primarySecret,
			"cloudfront-viewer-ja4-fingerprint": testJA4,
			"content-type":                      "application/json",
		}, false, HTTPRequestOptions{DuplicateOriginVerify: true})
		assert.Nil(t, rcDup.ActiveDecision)

		hdrs, _, dupOV, _, _ := headerMapWithMeta(makeHeaders("x-origin-verify", "bogus", "x-origin-verify", primarySecret), "x-origin-verify")
		assert.True(t, dupOV)
		assert.NotContains(t, hdrs, "x-origin-verify")

		assert.Equal(t, true, srv.StatsSnapshot()["origin_verify_configured"])
		assert.Equal(t, int64(3), srv.StatsSnapshot()["origin_verify_failures"])
		assert.Contains(t, srv.PrometheusMetrics(), `extproc_origin_verify_configured{policy="`+pol.Name+`"} 1`)
		assert.Contains(t, srv.PrometheusMetrics(), `extproc_signals_total{policy="`+pol.Name+`",signal="origin_verify_failure"} 3`)
	})

	t.Run("gRPC Process stream enforces origin-verify, rejects duplicate headers, and strips upstream", func(t *testing.T) {
		t.Setenv("EXTPROC_ORIGIN_VERIFY_SECRET", primarySecret)
		t.Setenv("EXTPROC_ORIGIN_VERIFY_SECRET_PREVIOUS", "")

		pol := *basePol
		pol.Session.HashSalt = "unit-test-hash-salt-32-chars-minimum-0123"
		srv := NewServer(&pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
		t.Cleanup(func() { _ = srv.Close() })

		require.True(t, srv.PublishDecision(ActiveDecision{
			Scope:     ScopeJA4,
			Value:     srv.HashJA4ForDecision(testJA4),
			Action:    ActionLabyrinth,
			ActorType: ActorClassicScript,
			Reason:    "cf_bot_fingerprint",
			Source:    "edge_intel",
		}))

		// 1. Duplicate x-origin-verify over Envoy gRPC must fail closed (no labyrinth match),
		// increment origin_verify_failures, and still emit RemoveHeaders for x-origin-verify.
		dupStream := newEntityMockStream([]*extprocv3.ProcessingRequest{{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(
						":method", http.MethodGet,
						":path", "/about",
						":authority", "www.example.com",
						"cookie", "hubspotutk=grpc-ov-dup",
						"cloudfront-viewer-ja4-fingerprint", testJA4,
						"x-origin-verify", "bogus-first-header",
						"x-origin-verify", primarySecret,
					),
					EndOfStream: true,
				},
			},
		}})
		require.NoError(t, srv.Process(dupStream))
		require.Len(t, dupStream.sent, 1)
		require.Nil(t, dupStream.sent[0].GetImmediateResponse(), "duplicate x-origin-verify must not trust CloudFront JA4")
		dupMut := dupStream.sent[0].GetRequestHeaders().GetResponse().GetHeaderMutation()
		require.NotNil(t, dupMut)
		assert.Contains(t, dupMut.GetRemoveHeaders(), "x-origin-verify")
		assert.Equal(t, int64(1), srv.StatsSnapshot()["origin_verify_failures"])

		// 2. Single valid x-origin-verify over Envoy gRPC trusts JA4 and enforces the labyrinth decision.
		validStream := newEntityMockStream([]*extprocv3.ProcessingRequest{{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(
						":method", http.MethodGet,
						":path", "/about",
						":authority", "www.example.com",
						"cookie", "hubspotutk=grpc-ov-ok",
						"cloudfront-viewer-ja4-fingerprint", testJA4,
						"x-origin-verify", primarySecret,
					),
					EndOfStream: true,
				},
			},
		}})
		require.NoError(t, srv.Process(validStream))
		require.Len(t, validStream.sent, 1)
		require.NotNil(t, validStream.sent[0].GetImmediateResponse(), "single valid x-origin-verify must trust CloudFront JA4")
		assert.Equal(t, int64(1), srv.StatsSnapshot()["origin_verify_failures"])

		// 3. Static-asset fast path over Envoy gRPC strips x-origin-verify without incrementing failures.
		staticStream := newEntityMockStream([]*extprocv3.ProcessingRequest{{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(
						":method", http.MethodGet,
						":path", "/_next/static/chunks/app.js",
						":authority", "www.example.com",
						"x-origin-verify", primarySecret,
					),
					EndOfStream: true,
				},
			},
		}})
		require.NoError(t, srv.Process(staticStream))
		require.Len(t, staticStream.sent, 1)
		staticMut := staticStream.sent[0].GetRequestHeaders().GetResponse().GetHeaderMutation()
		require.NotNil(t, staticMut)
		assert.Contains(t, staticMut.GetRemoveHeaders(), "x-origin-verify")
		assert.Equal(t, int64(1), srv.StatsSnapshot()["origin_verify_failures"])
	})
}

// TestPrdShadowModeFormPathAndNATIsolation verifies both production site policies under ModeShadow:
//   - Clean prospects behind CloudFront edge cache (no prior GET seen by ext_proc) reach the origin
//     with zero 422s and zero shadow writes.
//   - A scanner tripping /.env on a shared corporate NAT IP never shadows clean cookied OR ad-blocked
//     (cookieless) browser prospects on the same egress IP.
//   - A session that actually trips a canary decoy receives a synthetic shadow write (`SUB-...`,
//     Cache-Control: no-store) that never reaches the origin and increments extproc_shadow_writes_total.
func TestPrdShadowModeFormPathAndNATIsolation(t *testing.T) {
	const (
		sharedNATIP = "198.51.100.77"
		browserUA   = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
		scannerUA   = "curl/8.7.1"
	)

	t.Run("marketing_site.yaml form submissions pass cleanly and isolate NAT scanners from prospects", func(t *testing.T) {
		const cfVerifySecret = "prd-cloudfront-origin-verify-secret-32c"
		t.Setenv("EXTPROC_ORIGIN_VERIFY_SECRET", cfVerifySecret)
		pol, err := LoadPolicy(filepath.Join("..", "policies", "marketing_site.yaml"))
		require.NoError(t, err)
		pol.Session.HashSalt = "unit-test-hash-salt-32-chars-minimum-0123"
		srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
		t.Cleanup(func() { _ = srv.Close() })

		// 1. Scanner on shared corporate NAT IP trips /.env -> decoy served (does NOT increment shadow_writes).
		_, decoyDec := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
			"x-forwarded-for": sharedNATIP + ", 203.0.113.10",
			"user-agent":      scannerUA,
		}, true)
		require.Equal(t, HTTPActionImmediate, decoyDec.Action)
		assert.Equal(t, http.StatusOK, decoyDec.Immediate.StatusCode)
		assert.Equal(t, "no-store", decoyDec.Immediate.Headers["cache-control"])
		assert.Equal(t, int64(0), srv.StatsSnapshot()["shadow_writes"], "canary decoy hits must not trigger lead-loss shadow_writes alert")

		// 2. Clean cookied prospect on the EXACT SAME corporate NAT IP (whose GET /bookdemo was
		//    served from CloudFront edge cache, so ext_proc never saw GET /bookdemo) mints `/_chicane/proof`
		//    via `postFormJson` and submits demo form.
		_, proofCleanDec := srv.EvaluateHTTPHeaders(http.MethodGet, "/_chicane/proof", map[string]string{
			":authority":        "www.example.com",
			"x-forwarded-proto": "https",
			"x-origin-verify":   cfVerifySecret,
			"cookie":            "hubspotutk=clean-prospect-cookie-1",
			"x-forwarded-for":   sharedNATIP + ", 203.0.113.10",
			"user-agent":        browserUA,
			"sec-fetch-site":    "same-origin",
			"sec-fetch-mode":    "same-origin",
			"sec-fetch-dest":    "empty",
			"referer":           "https://www.example.com/bookdemo",
		}, true)
		require.Equal(t, HTTPActionImmediate, proofCleanDec.Action)
		require.Equal(t, http.StatusOK, proofCleanDec.Immediate.StatusCode)
		var cleanProofPayload struct {
			Proof string `json:"proof"`
		}
		require.NoError(t, json.Unmarshal(proofCleanDec.Immediate.Body, &cleanProofPayload))
		require.NotEmpty(t, cleanProofPayload.Proof)

		cleanBody := []byte(`{"email":"buyer@acme.example","company":"Acme Corp","firstName":"Ada","lastName":"Lovelace"}`)
		rcClean, hdrClean := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/forms/demo", map[string]string{
			"cookie":               "hubspotutk=clean-prospect-cookie-1",
			"x-chicane-form-proof": cleanProofPayload.Proof,
			"x-forwarded-for":      sharedNATIP + ", 203.0.113.10",
			"user-agent":           browserUA,
			"content-type":         "application/json",
			"sec-fetch-site":       "same-origin",
		}, false)
		require.Equal(t, HTTPActionContinue, hdrClean.Action)
		require.True(t, hdrClean.BufferBody)
		bodyClean := srv.EvaluateHTTPBody(rcClean, cleanBody, false)
		assert.Equal(t, HTTPActionContinue, bodyClean.Action, "clean CloudFront-cached prospect with /_chicane/proof must reach origin without 422 or shadow")
		assert.Equal(t, int64(0), srv.StatsSnapshot()["shadow_writes"])

		// 2b. Unrendered direct-POST script without `/_chicane/proof` receives 422 cognitive probe on
		//     graduated routes (`/api/forms/demo`, `/api/forms/partner`, `/api/forms/reportDownload`,
		//     `/api/careers`), while `/api/forms/partner` and `/api/forms/reportDownload` with
		//     `/_chicane/proof` plus unexercised routes (`/api/forms/tum`, `/api/forms/claimDeck`) reach
		//     origin cleanly.
		for _, path := range []string{"/api/forms/demo", "/api/forms/partner", "/api/forms/reportDownload", "/api/careers"} {
			rcNoProof, _ := srv.EvaluateHTTPHeaders(http.MethodPost, path, map[string]string{
				"cookie":          "hubspotutk=direct-post-no-proof-" + path,
				"x-forwarded-for": "198.51.100.88, 203.0.113.10",
				"user-agent":      browserUA,
				"content-type":    "application/json",
			}, false)
			bodyNoProof := srv.EvaluateHTTPBody(rcNoProof, cleanBody, false)
			require.Equal(t, HTTPActionImmediate, bodyNoProof.Action, "graduated route %s must probe without proof", path)
			assert.Equal(t, http.StatusUnprocessableEntity, bodyNoProof.Immediate.StatusCode, path)
		}

		for _, graduatedWithProof := range []string{"/api/forms/partner", "/api/forms/reportDownload"} {
			rcGraduated, _ := srv.EvaluateHTTPHeaders(http.MethodPost, graduatedWithProof, map[string]string{
				"cookie":               "hubspotutk=clean-prospect-cookie-1",
				"x-chicane-form-proof": cleanProofPayload.Proof,
				"x-forwarded-for":      sharedNATIP + ", 203.0.113.10",
				"user-agent":           browserUA,
				"content-type":         "application/json",
			}, false)
			bodyGraduated := srv.EvaluateHTTPBody(rcGraduated, cleanBody, false)
			assert.Equal(t, HTTPActionContinue, bodyGraduated.Action, "%s with /_chicane/proof must reach origin cleanly", graduatedWithProof)
		}

		for _, unexercised := range []string{"/api/forms/tum", "/api/forms/claimDeck"} {
			rcUnexercised, _ := srv.EvaluateHTTPHeaders(http.MethodPost, unexercised, map[string]string{
				"cookie":          "hubspotutk=rollout-prospect-" + unexercised,
				"x-forwarded-for": sharedNATIP + ", 203.0.113.10",
				"user-agent":      browserUA,
				"content-type":    "application/json",
			}, false)
			bodyUnexercised := srv.EvaluateHTTPBody(rcUnexercised, cleanBody, false)
			assert.Equal(t, HTTPActionContinue, bodyUnexercised.Action, "unexercised route %s stays require_form_render=false until verified in prd", unexercised)
		}

		// 3. Clean ad-blocked (cookieless) Chrome prospect on the EXACT SAME corporate NAT IP
		//    mints `/_chicane/proof` (bound to IP+UA) and submits /api/careers via X-Chicane-Form-Proof header.
		_, proofAdblockDec := srv.EvaluateHTTPHeaders(http.MethodGet, "/_chicane/proof", map[string]string{
			":authority":        "www.example.com",
			"x-forwarded-proto": "https",
			"x-origin-verify":   cfVerifySecret,
			"x-forwarded-for":   sharedNATIP + ", 203.0.113.10",
			"user-agent":        browserUA,
			"sec-fetch-site":    "same-origin",
			"sec-fetch-mode":    "same-origin",
			"sec-fetch-dest":    "empty",
			"referer":           "https://www.example.com/careers",
		}, true)
		require.Equal(t, HTTPActionImmediate, proofAdblockDec.Action)
		require.Equal(t, http.StatusOK, proofAdblockDec.Immediate.StatusCode)
		var adblockProofPayload struct {
			Proof string `json:"proof"`
		}
		require.NoError(t, json.Unmarshal(proofAdblockDec.Immediate.Body, &adblockProofPayload))
		require.NotEmpty(t, adblockProofPayload.Proof)

		rcAdblock, hdrAdblock := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/careers", map[string]string{
			"x-chicane-form-proof": adblockProofPayload.Proof,
			"x-forwarded-for":      sharedNATIP + ", 203.0.113.10",
			"user-agent":           browserUA,
			"content-type":         "application/json",
			"sec-fetch-site":       "same-origin",
		}, false)
		require.Equal(t, HTTPActionContinue, hdrAdblock.Action)
		bodyAdblock := srv.EvaluateHTTPBody(rcAdblock, []byte(`{"email":"candidate@example.org"}`), false)
		assert.Equal(t, HTTPActionContinue, bodyAdblock.Action, "cookieless browser on same NAT IP as curl scanner must reach origin")
		assert.Equal(t, int64(0), srv.StatsSnapshot()["shadow_writes"])

		// 4. Tripped session (attacker who hit /.env) posts to /api/forms/demo -> receives synthetic
		//    shadow response with Cache-Control: no-store and increments extproc_shadow_writes_total.
		rcTripped, hdrTripped := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/forms/demo", map[string]string{
			"x-forwarded-for": sharedNATIP + ", 203.0.113.10",
			"user-agent":      scannerUA,
			"content-type":    "application/json",
		}, false)
		require.Equal(t, HTTPActionContinue, hdrTripped.Action)
		require.True(t, hdrTripped.BufferBody)
		bodyTripped := srv.EvaluateHTTPBody(rcTripped, cleanBody, false)
		require.Equal(t, HTTPActionImmediate, bodyTripped.Action, "canary-tripped attacker write must be shadowed")
		assert.Equal(t, http.StatusOK, bodyTripped.Immediate.StatusCode)
		assert.Equal(t, "no-store", bodyTripped.Immediate.Headers["cache-control"])
		assert.Contains(t, string(bodyTripped.Immediate.Body), `"SUB-`)
		assert.Equal(t, int64(1), srv.StatsSnapshot()["shadow_writes"])
		assert.Contains(t, srv.PrometheusMetrics(), `extproc_deceptions_total{kind="shadow_write",policy="`+pol.Name+`"} 1`)

		// 5. CORS OPTIONS preflight from the tripped session on a shadow-CRUD path must pass through
		//    and never fire the shadow_writes lead-loss counter.
		_, optDec := srv.EvaluateHTTPHeaders(http.MethodOptions, "/api/forms/demo", map[string]string{
			"x-forwarded-for": sharedNATIP + ", 203.0.113.10",
			"user-agent":      scannerUA,
		}, true)
		assert.Equal(t, HTTPActionContinue, optDec.Action)
		assert.Equal(t, int64(1), srv.StatsSnapshot()["shadow_writes"])

		// 6. A write shadowed outside ShadowRouterStage (e.g. SettlementStage race after void)
		//    still increments extproc_shadow_writes_total via shadowWriteResponse.
		raceHeaders := map[string]string{
			"cookie":          "hubspotutk=race-session-cookie",
			"x-forwarded-for": "198.51.100.91, 203.0.113.10",
			"user-agent":      browserUA,
			"content-type":    "application/json",
		}
		rcRace, hdrRace := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/forms/demo", raceHeaders, false)
		require.Equal(t, HTTPActionContinue, hdrRace.Action)
		srv.voidSession(rcRace.SessionHash, "unit_test_concurrent_void")
		bodyRace := srv.EvaluateHTTPBody(rcRace, cleanBody, false)
		require.Equal(t, HTTPActionImmediate, bodyRace.Action)
		assert.Equal(t, int64(2), srv.StatsSnapshot()["shadow_writes"])
	})

	t.Run("saas_scanner_site.yaml clean leads and submissions reach origin while tripped sessions are shadowed", func(t *testing.T) {
		pol, err := LoadPolicy(filepath.Join("..", "policies", "saas_scanner_site.yaml"))
		require.NoError(t, err)
		pol.Session.HashSalt = "unit-test-hash-salt-32-chars-minimum-0123"
		srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
		t.Cleanup(func() { _ = srv.Close() })

		// Clean browser submits /api/leads without prior cookie/render proof -> passes to origin
		// while saas_scanner_site.yaml remains in monitoring-only require_form_render=false mode.
		rcLead, hdrLead := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/leads", map[string]string{
			"x-envoy-external-address": "198.51.100.88",
			"user-agent":               browserUA,
			"content-type":             "application/json",
		}, false)
		require.Equal(t, HTTPActionContinue, hdrLead.Action)
		bodyLead := srv.EvaluateHTTPBody(rcLead, []byte(`{"company":"Beta Inc","email":"user@beta.example"}`), false)
		assert.Equal(t, HTTPActionContinue, bodyLead.Action)
		assert.Equal(t, int64(0), srv.StatsSnapshot()["shadow_writes"])

		// Tripped session hitting /.env then POST /api/submissions -> shadowed and counted.
		_, _ = srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
			"x-envoy-external-address": "198.51.100.89",
			"user-agent":               scannerUA,
		}, true)
		rcSub, hdrSub := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/submissions", map[string]string{
			"x-envoy-external-address": "198.51.100.89",
			"user-agent":               scannerUA,
			"content-type":             "application/json",
		}, false)
		require.Equal(t, HTTPActionContinue, hdrSub.Action)
		bodySub := srv.EvaluateHTTPBody(rcSub, []byte(`{"sourceUrl":"https://github.com/attacker/repo"}`), false)
		require.Equal(t, HTTPActionImmediate, bodySub.Action)
		assert.Equal(t, "no-store", bodySub.Immediate.Headers["cache-control"])
		assert.Equal(t, int64(1), srv.StatsSnapshot()["shadow_writes"])
	})
}
