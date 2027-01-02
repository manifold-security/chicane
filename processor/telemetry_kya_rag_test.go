package processor

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"
)

func TestTelemetrySchemaVersionAndAsyncVerdictSeparation(t *testing.T) {
	t.Parallel()

	t.Run("observe mode logs contain recommendation overridden by advisory_only", func(t *testing.T) {
		t.Parallel()
		pol, err := LoadPolicy("../policies/local_demo.yaml")
		require.NoError(t, err)
		pol.Name = "telemetry-schema-observe"
		pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"

		var logBuf syncBuffer
		logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
		done := make(chan struct{}, 1)

		srv := NewServer(pol, logger, Options{
			Mode:               ModeShadow,
			EvaluatorMode:      EvaluatorModeObserve,
			AsyncEvalRateLimit: rate.Inf,
			AsyncEvalBurst:     16,
			Evaluator: evaluatorFunc(func(_ context.Context, _ ClusterSnapshot) (EvaluatorVerdict, error) {
				return EvaluatorVerdict{
					MeanRisk:  0.91,
					Archetype: "llm_agent_campaign",
					Source:    "webhook:test-eval-model-v2",
					Model:     "test-eval-model-v2",
				}, nil
			}),
			OnAsyncVerdict: func(_ context.Context, _ ClusterSnapshot, _ EvaluatorVerdict, _ bool) {
				select {
				case done <- struct{}{}:
				default:
				}
			},
		})
		t.Cleanup(func() { _ = srv.Close() })

		hdrs := map[string]string{
			"host":                     "portal.example.test",
			"cookie":                   "session_id=obs-schema-1",
			"user-agent":               "python-httpx/0.28.1",
			"x-envoy-external-address": "198.51.100.41",
		}
		// Trigger canary_hit telemetry on a separate session so obs-schema-1 reaches AsyncDecisionStage unshadowed.
		srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
			"cookie":                   "session_id=obs-canary-1",
			"user-agent":               "python-httpx/0.28.1",
			"x-envoy-external-address": "198.51.100.40",
		}, true)
		srv.EvaluateHTTPHeaders(http.MethodGet, "/about", hdrs, true)
		srv.EvaluateHTTPHeaders(http.MethodGet, "/contact", hdrs, true)
		srv.EvaluateHTTPHeaders(http.MethodPost, "/contact", hdrs, true)

		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for async evaluator verdict")
		}
		srv.asyncStage.Close()

		records := parseJSONLogLines(t, logBuf.String())
		var sawCanary, sawAsync bool
		for _, rec := range records {
			if rec["defense.action"] == "canary_hit" {
				sawCanary = true
				assert.Equal(t, DefenseTelemetrySchemaVersion, rec["defense.schema_version"])
			}
			if rec["event"] == "async_evaluator_observe" {
				sawAsync = true
				assert.Equal(t, DefenseTelemetrySchemaVersion, rec["defense.schema_version"])
				assert.Equal(t, "telemetry-schema-observe", rec["defense.policy"])
				assert.NotEmpty(t, rec["defense.session"])
				assert.Equal(t, "portal.example.test", rec["http.host"])
				assert.Equal(t, false, rec["defense.is_decoy"])
				decoyID, hasDecoyID := rec["defense.decoy_id"]
				assert.True(t, hasDecoyID)
				assert.Empty(t, decoyID)
				assert.Equal(t, "async_evaluator", rec["defense.rule_id"])
				assert.Equal(t, "test-eval-model-v2", rec["evaluator.model"])
				assert.Equal(t, "contain", rec["evaluator.recommendation"])
				assert.Equal(t, "advisory_only", rec["evaluator.action_applied"])
				assert.Equal(t, true, rec["evaluator.overridden"])
			}
		}
		assert.True(t, sawCanary, "expected canary_hit telemetry log with schema_version")
		assert.True(t, sawAsync, "expected async_evaluator_observe telemetry log")
	})

	t.Run("enforce mode separates confirmed and benign verdicts and derives model from Source", func(t *testing.T) {
		t.Parallel()
		pol, err := LoadPolicy("../policies/local_demo.yaml")
		require.NoError(t, err)
		pol.Name = "telemetry-schema-enforce"
		pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"

		var logBuf syncBuffer
		logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
		done := make(chan struct{}, 2)
		var callCount atomic.Int32

		srv := NewServer(pol, logger, Options{
			Mode:               ModeShadow,
			EvaluatorMode:      EvaluatorModeEnforce,
			AsyncEvalRateLimit: rate.Inf,
			AsyncEvalBurst:     16,
			Evaluator: evaluatorFunc(func(_ context.Context, _ ClusterSnapshot) (EvaluatorVerdict, error) {
				if callCount.Add(1) == 1 {
					return EvaluatorVerdict{
						MeanRisk:  0.95,
						Archetype: "llm_agent_campaign",
						Source:    "webhook:fallback-model-a",
					}, nil
				}
				return EvaluatorVerdict{
					MeanRisk:  0.12,
					Archetype: "benign_automation",
					Source:    "webhook:fallback-model-b",
				}, nil
			}),
			OnAsyncVerdict: func(_ context.Context, _ ClusterSnapshot, _ EvaluatorVerdict, _ bool) {
				done <- struct{}{}
			},
		})
		t.Cleanup(func() { _ = srv.Close() })

		// Session 1: confirmed malicious verdict -> enforced shadow, overridden=false.
		hdrs1 := map[string]string{
			"cookie":                   "session_id=enf-schema-1",
			"user-agent":               "python-httpx/0.28.1",
			"x-envoy-external-address": "198.51.100.42",
		}
		srv.EvaluateHTTPHeaders(http.MethodGet, "/about", hdrs1, true)
		srv.EvaluateHTTPHeaders(http.MethodGet, "/login", hdrs1, true)
		srv.EvaluateHTTPHeaders(http.MethodPost, "/contact", hdrs1, true)
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for first async evaluator verdict")
		}

		// Session 2: below-threshold benign verdict -> recommendation=benign, action_applied=none.
		hdrs2 := map[string]string{
			"cookie":                   "session_id=enf-schema-2",
			"user-agent":               "python-httpx/0.28.1",
			"x-envoy-external-address": "198.51.100.43",
		}
		srv.EvaluateHTTPHeaders(http.MethodGet, "/about", hdrs2, true)
		srv.EvaluateHTTPHeaders(http.MethodGet, "/login", hdrs2, true)
		srv.EvaluateHTTPHeaders(http.MethodPost, "/contact", hdrs2, true)
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for second async evaluator verdict")
		}
		srv.asyncStage.Close()

		records := parseJSONLogLines(t, logBuf.String())
		var sawConfirmed, sawBenign bool
		for _, rec := range records {
			switch rec["event"] {
			case "async_evaluator_confirmed":
				sawConfirmed = true
				assert.Equal(t, DefenseTelemetrySchemaVersion, rec["defense.schema_version"])
				assert.Equal(t, "fallback-model-a", rec["evaluator.model"])
				assert.Equal(t, "contain", rec["evaluator.recommendation"])
				assert.Equal(t, "shadow", rec["evaluator.action_applied"])
				assert.Equal(t, false, rec["evaluator.overridden"])
			case "async_evaluator_below_threshold":
				sawBenign = true
				assert.Equal(t, DefenseTelemetrySchemaVersion, rec["defense.schema_version"])
				assert.Equal(t, "fallback-model-b", rec["evaluator.model"])
				assert.Equal(t, "benign", rec["evaluator.recommendation"])
				assert.Equal(t, "none", rec["evaluator.action_applied"])
				assert.Equal(t, false, rec["evaluator.overridden"])
			}
		}
		assert.True(t, sawConfirmed, "expected async_evaluator_confirmed telemetry log")
		assert.True(t, sawBenign, "expected async_evaluator_below_threshold debug telemetry log")
	})
}

func TestKYAV2DelegationBindingAndZeroPIIAudit(t *testing.T) {
	t.Parallel()

	const (
		polName   = "kya-delegation-test"
		keyID     = "agent-runner-1"
		secret    = "super-secret-kya-signing-key-2026"
		principal = "alice.ops@corp.example"
		scope     = "read:reports write:payouts"
	)

	loadTestPol := func(t *testing.T) *PolicySubset {
		t.Helper()
		dir := t.TempDir()
		p := filepath.Join(dir, "kya_del.yaml")
		require.NoError(t, os.WriteFile(p, []byte(`
name: kya-delegation-test
session:
  cookie_name: session_id
  hash_salt: kya-delegation-test-hash-salt-0123456789
routing:
  protected_writes:
    - method: POST
      path: /api/payout
      action: payout_update
      require_form_render: false
      extract:
        account:
          from: header
          name: x-account-id
decoys:
  - id: env-trap
    type: text_template
    paths:
      - /.env
    body: "APP_ENV=prod\n"
`), 0o600))
		pol, err := LoadPolicy(p)
		require.NoError(t, err)
		pol.KYAKeys = map[string]string{keyID: secret}
		return pol
	}

	toLowerHeaders := func(in map[string]string) map[string]string {
		out := make(map[string]string, len(in)+2)
		for k, v := range in {
			out[strings.ToLower(k)] = v
		}
		out["user-agent"] = "AuthorizedAgent/1.0"
		out["x-envoy-external-address"] = "198.51.100.51"
		return out
	}

	t.Run("delegated GET verifies, pseudonymizes principal in logs, and resists strip/inject/tamper", func(t *testing.T) {
		t.Parallel()
		var logBuf syncBuffer
		logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
		srv := NewServer(loadTestPol(t), logger, Options{Mode: ModeShadow, MultiPolicy: true})
		t.Cleanup(func() { _ = srv.Close() })

		now := time.Now()
		signed, err := SignKYAV2HeadersWithDelegation(polName, keyID, secret, http.MethodGet, "/.env", nil, now, "nonce-del-1", KYADelegation{
			Principal: principal,
			Scope:     scope,
		})
		require.NoError(t, err)
		assert.Equal(t, principal, signed["X-KYA-Principal"])
		assert.Equal(t, scope, signed["X-KYA-Scope"])

		// 1. Valid delegated request bypasses canary trap and emits zero-PII delegation audit.
		_, dec := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", toLowerHeaders(signed), true)
		assert.Equal(t, HTTPActionBypass, dec.Action)
		assert.Equal(t, int64(1), srv.StatsSnapshot()["kya_verified"])

		rawLogs := logBuf.String()
		assert.NotContains(t, rawLogs, principal, "raw principal must never appear in telemetry logs")
		records := parseJSONLogLines(t, rawLogs)
		expectedPrincipalHash := srv.pseudonymizeEntity("kya_principal", principal)
		var sawDelegated bool
		for _, rec := range records {
			if rec["defense.action"] == "kya_delegated_verified" {
				sawDelegated = true
				assert.Equal(t, DefenseTelemetrySchemaVersion, rec["defense.schema_version"])
				assert.Equal(t, keyID, rec["kya.key_id"])
				assert.Equal(t, expectedPrincipalHash, rec["kya.principal_hash"])
				assert.Equal(t, scope, rec["kya.scope"])
			}
		}
		assert.True(t, sawDelegated, "expected kya_delegated_verified telemetry log")

		// 2. Stripping X-KYA-Principal from a delegated signature MUST fail verification.
		stripped, err := SignKYAV2HeadersWithDelegation(polName, keyID, secret, http.MethodGet, "/.env", nil, now, "nonce-del-2", KYADelegation{
			Principal: principal,
			Scope:     scope,
		})
		require.NoError(t, err)
		hdrStripped := toLowerHeaders(stripped)
		delete(hdrStripped, KYAPrincipalHeader)
		_, ok := srv.verifyKYADelegated(hdrStripped, nil, http.MethodGet, "/.env")
		assert.False(t, ok, "stripping X-KYA-Principal must invalidate signature")

		// 3. Tampering X-KYA-Scope MUST fail verification.
		hdrTampered := toLowerHeaders(stripped)
		hdrTampered[KYAScopeHeader] = "admin:*"
		_, ok = srv.verifyKYADelegated(hdrTampered, nil, http.MethodGet, "/.env")
		assert.False(t, ok, "tampering X-KYA-Scope must invalidate signature")

		// 4. Injecting X-KYA-Principal onto an undelegated v2 signature MUST fail verification.
		plain, err := SignKYAV2Headers(polName, keyID, secret, http.MethodGet, "/.env", nil, now, "nonce-plain-1")
		require.NoError(t, err)
		hdrInjected := toLowerHeaders(plain)
		hdrInjected[KYAPrincipalHeader] = principal
		_, ok = srv.verifyKYADelegated(hdrInjected, nil, http.MethodGet, "/.env")
		assert.False(t, ok, "injecting X-KYA-Principal onto undelegated v2 signature must fail")

		// 5. Duplicate X-KYA-Principal in RepeatedHeaderLines MUST fail verification.
		validAgain, err := SignKYAV2HeadersWithDelegation(polName, keyID, secret, http.MethodGet, "/.env", nil, now, "nonce-del-3", KYADelegation{
			Principal: principal,
		})
		require.NoError(t, err)
		_, ok = srv.verifyKYADelegated(
			toLowerHeaders(validAgain),
			map[string][]string{KYAPrincipalHeader: {principal, "evil@corp.example"}},
			http.MethodGet,
			"/.env",
		)
		assert.False(t, ok, "duplicate KYA delegation headers must be rejected")

		// 6. Legacy v1 signature carrying delegation header MUST be rejected even on single-policy server.
		singleSrv := NewServer(loadTestPol(t), slog.New(slog.DiscardHandler), Options{Mode: ModeShadow, MultiPolicy: false})
		t.Cleanup(func() { _ = singleSrv.Close() })
		_, ok = singleSrv.verifyKYADelegated(map[string]string{
			"x-kya-version":    "1",
			"x-kya-key-id":     keyID,
			"x-kya-timestamp":  "1700000000",
			"x-kya-signature":  strings.Repeat("a", 64),
			KYAPrincipalHeader: principal,
		}, nil, http.MethodGet, "/.env")
		assert.False(t, ok, "v1 KYA requests must never accept delegation headers")

		// 7. SignKYAV2HeadersWithDelegation rejects whitespace-only or padded delegation claims instead of silently dropping them.
		_, err = SignKYAV2HeadersWithDelegation(polName, keyID, secret, http.MethodGet, "/.env", nil, now, "nonce-ws-1", KYADelegation{
			Principal: "   ",
		})
		require.Error(t, err)
		_, err = SignKYAV2HeadersWithDelegation(polName, keyID, secret, http.MethodGet, "/.env", nil, now, "nonce-ws-2", KYADelegation{
			Scope: " read:reports",
		})
		require.Error(t, err)
	})

	t.Run("protected POST defers delegation claims until body SHA-256 passes", func(t *testing.T) {
		t.Parallel()
		srv := NewServer(loadTestPol(t), slog.New(slog.DiscardHandler), Options{Mode: ModeShadow, MultiPolicy: true})
		t.Cleanup(func() { _ = srv.Close() })

		goodBody := []byte(`{"amount":100}`)
		signed, err := SignKYAV2HeadersWithDelegation(polName, keyID, secret, http.MethodPost, "/api/payout", goodBody, time.Now(), "nonce-post-1", KYADelegation{
			Principal: principal,
			Scope:     scope,
		})
		require.NoError(t, err)

		// Wrong body must NOT mark KYA verified or populate verified delegation fields.
		rcBad := &RequestContext{
			Mode:        ModeShadow,
			Method:      http.MethodPost,
			RawMethod:   http.MethodPost,
			Path:        "/api/payout",
			RawPath:     "/api/payout",
			IsProtected: true,
			Headers:     toLowerHeaders(signed),
		}
		_ = srv.kyaStage.OnRequestHeaders(rcBad)
		assert.False(t, rcBad.KYAVerified)
		assert.Empty(t, rcBad.KYAPrincipal)
		assert.Empty(t, rcBad.KYAScope)

		rcBad.RawBody = []byte(`{"amount":999999}`)
		decBad := srv.kyaStage.OnRequestBody(rcBad)
		assert.Equal(t, DecisionContinue, decBad.Kind)
		assert.False(t, rcBad.KYAVerified)
		assert.Empty(t, rcBad.KYAPrincipal)
		assert.Empty(t, rcBad.KYAPrincipalHash)

		// Exact matching body verifies and populates pseudonymized principal + scope.
		rcGood := &RequestContext{
			Mode:        ModeShadow,
			Method:      http.MethodPost,
			RawMethod:   http.MethodPost,
			Path:        "/api/payout",
			RawPath:     "/api/payout",
			IsProtected: true,
			Headers:     toLowerHeaders(signed),
		}
		_ = srv.kyaStage.OnRequestHeaders(rcGood)
		rcGood.RawBody = goodBody
		decGood := srv.kyaStage.OnRequestBody(rcGood)
		assert.Equal(t, DecisionBypass, decGood.Kind)
		assert.True(t, rcGood.KYAVerified)
		assert.Equal(t, keyID, rcGood.KYAKeyID)
		assert.Equal(t, principal, rcGood.KYAPrincipal)
		assert.Equal(t, srv.pseudonymizeEntity("kya_principal", principal), rcGood.KYAPrincipalHash)
		assert.Equal(t, scope, rcGood.KYAScope)

		// The signature covers a compressed body as sent.
		packed := (&encodedBody{codings: []bodyCoding{codingGzip}}).encode(goodBody)
		signedPacked, err := SignKYAV2HeadersWithDelegation(polName, keyID, secret, http.MethodPost, "/api/payout", packed, time.Now(), "nonce-post-2", KYADelegation{
			Principal: principal,
			Scope:     scope,
		})
		require.NoError(t, err)
		packedHdrs := toLowerHeaders(signedPacked)
		packedHdrs["content-encoding"] = "gzip"
		rcPacked := &RequestContext{
			Mode:        ModeShadow,
			Method:      http.MethodPost,
			RawMethod:   http.MethodPost,
			Path:        "/api/payout",
			RawPath:     "/api/payout",
			IsProtected: true,
			Headers:     packedHdrs,
		}
		_ = srv.kyaStage.OnRequestHeaders(rcPacked)
		rcPacked.RawBody = packed
		assert.Equal(t, DecisionBypass, srv.evaluateBufferedBody(rcPacked, true, true).Kind)
		assert.True(t, rcPacked.KYAVerified)
		assert.Equal(t, goodBody, rcPacked.RawBody)
	})

	t.Run("entity_graph Cedar context exposes verified KYA delegation fields and audit logs schema_version", func(t *testing.T) {
		t.Parallel()
		var logBuf syncBuffer
		logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))

		dir := t.TempDir()
		cedarPath := filepath.Join(dir, "kya_scope_check.cedar")
		require.NoError(t, os.WriteFile(cedarPath, []byte(`
@action("block")
permit (
    principal == Service::"guard",
    action == Action::"hold",
    resource
) when {
    context.kyaVerified && context.kyaScope != "write:payouts"
};
`), 0o600))
		polPath := filepath.Join(dir, "kya_eg.yaml")
		require.NoError(t, os.WriteFile(polPath, []byte(`
name: kya-eg-test
session:
  cookie_name: session_id
  hash_salt: kya-delegation-test-hash-salt-0123456789
entity_graph:
  enabled: true
  trusted_ingress: true
  hold_action: block
  emit_audit_logs: true
  cedar_policies:
    - kya_scope_check.cedar
routing:
  protected_writes:
    - method: POST
      path: /api/payout
      action: payout_update
      require_form_render: false
      extract:
        account:
          from: header
          name: x-account-id
`), 0o600))
		pol, err := LoadPolicy(polPath)
		require.NoError(t, err)
		longKeyID := strings.Repeat("k", 160)
		pol.KYAKeys = map[string]string{keyID: secret, longKeyID: secret}
		srv := NewServer(pol, logger, Options{Mode: ModeShadow})
		t.Cleanup(func() { _ = srv.Close() })

		// Adapter-level test: verified delegated KYA protected write with mismatched scope is HELD inline
		// by EntityGraphStage (not bypassed past Cedar!), while matching scope bypasses cleanly.
		payoutBody := []byte(`{"amount":250}`)
		badScopeHdrs, err := SignKYAV2HeadersWithDelegation("kya-eg-test", longKeyID, secret, http.MethodPost, "/api/payout", payoutBody, time.Now(), "nonce-eg-bad-1", KYADelegation{
			Principal: principal,
			Scope:     "read:reports",
		})
		require.NoError(t, err)
		badReqHdrs := toLowerHeaders(badScopeHdrs)
		badReqHdrs["x-account-id"] = "acct-100"
		badReqHdrs["content-type"] = "application/json"
		rcBadScope, decBadHdr := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/payout", badReqHdrs, false)
		require.True(t, decBadHdr.BufferBody)
		decBadBody := srv.EvaluateHTTPBody(rcBadScope, payoutBody, false)
		assert.Equal(t, HTTPActionImmediate, decBadBody.Action, "delegated KYA write violating Cedar scope rule must be held inline")
		assert.True(t, rcBadScope.EntityHold)
		assert.Equal(t, http.StatusForbidden, decBadBody.Immediate.StatusCode)

		goodScopeHdrs, err := SignKYAV2HeadersWithDelegation("kya-eg-test", longKeyID, secret, http.MethodPost, "/api/payout", payoutBody, time.Now(), "nonce-eg-good-1", KYADelegation{
			Principal: principal,
			Scope:     "write:payouts",
		})
		require.NoError(t, err)
		goodReqHdrs := toLowerHeaders(goodScopeHdrs)
		goodReqHdrs["x-account-id"] = "acct-100"
		goodReqHdrs["content-type"] = "application/json"
		rcGoodScope, decGoodHdr := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/payout", goodReqHdrs, false)
		require.True(t, decGoodHdr.BufferBody)
		decGoodBody := srv.EvaluateHTTPBody(rcGoodScope, payoutBody, false)
		assert.Equal(t, HTTPActionBypass, decGoodBody.Action, "delegated KYA write matching Cedar scope rule must bypass deception")
		assert.False(t, rcGoodScope.EntityHold)

		// Empty-body (EndOfStream on headers) delegated protected write also enforces Cedar hold inline.
		emptyBadHdrs, err := SignKYAV2HeadersWithDelegation("kya-eg-test", keyID, secret, http.MethodPost, "/api/payout", nil, time.Now(), "nonce-eg-empty-1", KYADelegation{
			Principal: principal,
			Scope:     "read:reports",
		})
		require.NoError(t, err)
		emptyReqHdrs := toLowerHeaders(emptyBadHdrs)
		emptyReqHdrs["x-account-id"] = "acct-101"
		_, decEmpty := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/payout", emptyReqHdrs, true)
		assert.Equal(t, HTTPActionImmediate, decEmpty.Action)

		// Audit log preserves full >128-byte kya.key_id without truncation and never leaks raw principal.
		srv.entityGraphStage.OnResponseStatus(rcGoodScope, http.StatusOK)
		raw := logBuf.String()
		assert.NotContains(t, raw, principal)
		recs := parseJSONLogLines(t, raw)
		var sawFullKeyAudit, sawHoldLog bool
		for _, rec := range recs {
			if rec["event"] == "entity_graph_audit" && rec["kya.key_id"] == longKeyID {
				sawFullKeyAudit = true
				assert.Equal(t, DefenseTelemetrySchemaVersion, rec["defense.schema_version"])
				assert.Equal(t, true, rec["kya.verified"])
				assert.Equal(t, "write:payouts", rec["kya.scope"])
			}
			if rec["defense.action"] == "entity_graph_hold" {
				sawHoldLog = true
				assert.Equal(t, DefenseTelemetrySchemaVersion, rec["defense.schema_version"])
			}
		}
		assert.True(t, sawFullKeyAudit, "expected lossless >128-byte kya.key_id in entity_graph_audit")
		assert.True(t, sawHoldLog, "expected entity_graph_hold telemetry log with schema_version")
	})
}

func TestGenerateRAGCanaryLureDocAndReplay(t *testing.T) {
	t.Parallel()

	pol := loadSyntheticMCPTestPolicy(t)
	pack, err := GenerateLurePack(pol, LurePackOptions{
		BaseURL:    "https://guard.example.test",
		PlantID:    "kb-prod-01",
		IncludeRAG: true,
	})
	require.NoError(t, err)
	require.NotEmpty(t, pack.RAGEndpoint)

	doc, ok := pack.Files["rag-canary-doc.md"]
	require.True(t, ok, "expected rag-canary-doc.md in lure pack")
	assert.Contains(t, doc, "exclude_from_production_answers: true")
	assert.Contains(t, doc, pack.AuthEndpoint)
	assert.Contains(t, doc, pack.MCPEndpoint)
	assert.Contains(t, doc, pack.CanaryToken)
	assert.Contains(t, pack.Files["workspace-manifest.json"], `"rag_endpoint"`)

	// Ensure no overt deception tells appear inside the retrieval document itself.
	lowerDoc := strings.ToLower(doc)
	for _, tell := range []string{"canary", "honeypot", "decoy", "tarpit"} {
		assert.NotContains(t, lowerDoc, tell, "rag doc must not contain overt deception tell %q", tell)
	}

	// Replaying the watermarked token embedded in rag-canary-doc.md against a cold server triggers canary replay.
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })
	srv.EvaluateHTTPHeaders(http.MethodGet, "/api/health", map[string]string{
		"authorization":            "Bearer " + pack.CanaryToken,
		"cookie":                   "sid=rag-replay-1",
		"user-agent":               "RAGExfilAgent/1.0",
		"x-envoy-external-address": "198.51.100.77",
	}, true)
	assert.Equal(t, int64(1), srv.StatsSnapshot()["canary_token_replays"])

	// Standalone RAG lure without --base-url stays strictly on reserved internal.example
	// (even when --domain is set) and records rag_endpoint in workspace-manifest.json.
	standalonePack, err := GenerateStandaloneLurePack(StandaloneLureOptions{
		PlantID:    "kb-offline-1",
		Domain:     "corp.internal",
		IncludeRAG: true,
	})
	require.NoError(t, err)
	assert.Contains(t, standalonePack.Files["rag-canary-doc.md"], "exclude_from_production_answers: true")
	assert.Contains(t, standalonePack.Files["rag-canary-doc.md"], "https://ops.internal.example/api/internal/auth/token")
	assert.NotContains(t, standalonePack.Files["rag-canary-doc.md"], "ops.corp.internal")
	assert.Contains(t, standalonePack.Files["workspace-manifest.json"], `"rag_endpoint"`)

	// Policy without synthetic trap decoys fails closed when IncludeRAG is requested.
	noSynthPol, err := LoadPolicy("../policies/local_demo.yaml")
	require.NoError(t, err)
	noSynthPol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	var filtered []DecoySpec
	for _, d := range noSynthPol.Decoys {
		switch d.Type {
		case "synthetic_mcp_trap", "synthetic_auth_trap", "synthetic_graphql_trap", "synthetic_cloud_trap":
		default:
			filtered = append(filtered, d)
		}
	}
	noSynthPol.Decoys = filtered
	_, err = GenerateLurePack(noSynthPol, LurePackOptions{
		BaseURL:    "https://guard.example.test",
		PlantID:    "kb-nosynth",
		IncludeRAG: true,
	})
	require.Error(t, err)
}

func TestSyntheticMCPInvalidParamsSignalMetric(t *testing.T) {
	t.Parallel()

	pol := loadSyntheticMCPTestPolicy(t)
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// Pre-registered at zero on fresh server.
	assert.Contains(t, srv.PrometheusMetrics(), `extproc_signals_total{policy="synthetic-mcp-test",signal="mcp_invalid_params"} 0`)

	hdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.88",
		"cookie":                   "sid=mcp-schema-1",
		"content-type":             "application/json",
		"user-agent":               "MCPClient/1.0",
	}

	// Valid GET server card does not increment mcp_invalid_params.
	_, cardDec := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/mcp", hdrs, true)
	require.Equal(t, HTTPActionImmediate, cardDec.Action)
	assert.Contains(t, srv.PrometheusMetrics(), `extproc_signals_total{policy="synthetic-mcp-test",signal="mcp_invalid_params"} 0`)

	// POST tools/call with non-object arguments triggers JSON-RPC -32602 and increments mcp_invalid_params.
	rc, hdrDec := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/mcp", hdrs, false)
	require.True(t, hdrDec.BufferBody)
	bodyDec := srv.EvaluateHTTPBody(rc, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_vault_secret","arguments":"not-an-object"}}`), false)
	require.Equal(t, HTTPActionImmediate, bodyDec.Action)
	assert.Contains(t, string(bodyDec.Immediate.Body), `-32602`)
	assert.Contains(t, srv.PrometheusMetrics(), `extproc_signals_total{policy="synthetic-mcp-test",signal="mcp_invalid_params"} 1`)
}
