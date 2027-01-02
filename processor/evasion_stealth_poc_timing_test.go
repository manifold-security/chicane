package processor

import (
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBypassRewriteHeaderDetectionAndCELAndActor(t *testing.T) {
	t.Parallel()

	pol := &PolicySubset{
		Name:  "bypass-rewrite-test",
		Hosts: []string{"app.example.com"},
		Rules: []CELRuleSpec{
			{
				ID:     "catch-bypass-rewrite",
				Action: CELActionObserve,
				When:   `bypass_rewrite_header && bypass_rewrite_header_name == "x-original-url"`,
			},
		},
	}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	require.NoError(t, pol.Validate())

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// Clean browser navigation has no bypass-rewrite header and stays benign.
	rcClean, decClean := srv.EvaluateHTTPHeaders(http.MethodGet, "/dashboard", map[string]string{
		"host":                     "app.example.com",
		"x-envoy-external-address": "198.51.100.20",
		"user-agent":               "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
		"accept":                   "text/html,application/xhtml+xml",
		"accept-language":          "en-US,en;q=0.9",
		"sec-fetch-site":           "none",
		"sec-fetch-mode":           "navigate",
		"sec-fetch-dest":           "document",
	}, true)
	assert.Empty(t, rcClean.BypassRewriteHeader)
	assert.Equal(t, ActorHuman, rcClean.Actor.Class)
	assert.Nil(t, decClean.Immediate)

	// Spoofed browser sending X-Original-URL triggers actor escalation, CEL rule, and async signal.
	rcHit, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/dashboard", map[string]string{
		"host":                     "app.example.com",
		"x-envoy-external-address": "198.51.100.21",
		"user-agent":               "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
		"accept":                   "text/html,application/xhtml+xml",
		"accept-language":          "en-US,en;q=0.9",
		"sec-fetch-site":           "none",
		"sec-fetch-mode":           "navigate",
		"sec-fetch-dest":           "document",
		"x-original-url":           "/admin/config",
	}, true)
	assert.Equal(t, "x-original-url", rcHit.BypassRewriteHeader)
	assert.Equal(t, ActorClassicScript, rcHit.Actor.Class)
	assert.Contains(t, rcHit.Actor.Evidence, "bypass_rewrite_header")
	assert.True(t, hasAsyncEvalSignal(rcHit, time.Now().UnixMilli()))

	// Verify all four supported ACL/path override headers are detected.
	for _, hdr := range []string{"x-original-url", "x-rewrite-url", "x-override-url", "x-custom-ip-authorization"} {
		assert.Equal(t, hdr, detectBypassRewriteHeader(map[string]string{hdr: "/internal"}))
	}

	// ForwardAuth-validated X-Original-Url metadata is excluded from client bypass-rewrite detection.
	rcFA, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/dashboard", map[string]string{
		"host":                     "app.example.com",
		"x-envoy-external-address": "198.51.100.22",
		"user-agent":               "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
		"accept":                   "text/html,application/xhtml+xml",
		"accept-language":          "en-US,en;q=0.9",
		"sec-fetch-site":           "none",
		"sec-fetch-mode":           "navigate",
		"sec-fetch-dest":           "document",
		"x-original-url":           "/dashboard",
	}, true, HTTPRequestOptions{TrustedOriginalURLMetadata: true})
	assert.Empty(t, rcFA.BypassRewriteHeader)
	assert.Equal(t, ActorHuman, rcFA.Actor.Class)

	// Repeated override header with non-blank earlier line and blank final line is still detected.
	rcRep, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/dashboard", map[string]string{
		"host":                     "app.example.com",
		"x-envoy-external-address": "198.51.100.23",
		"user-agent":               "Mozilla/5.0",
		"x-rewrite-url":            "",
	}, true, HTTPRequestOptions{
		RepeatedHeaderLines: map[string][]string{"x-rewrite-url": {"/admin", ""}},
	})
	assert.Equal(t, "x-rewrite-url", rcRep.BypassRewriteHeader)
}

func TestStealthAuditDetectsDecodedJWTTellsAndPathTells(t *testing.T) {
	t.Parallel()

	hdrB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	badPayloadB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin_root_canary","role":"ops"}`))
	cleanPayloadB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"svc_deploy_01","role":"staging_operator"}`))

	badJWT := hdrB64 + "." + badPayloadB64 + ".sig_normal_123456"
	badSigJWT := hdrB64 + "." + cleanPayloadB64 + ".demo_tripwire_sig"
	cleanJWT := hdrB64 + "." + cleanPayloadB64 + ".9f8e7d6c5b4a3210"

	assert.NotEmpty(t, findHiddenDeceptionTells(`{"token":"`+badJWT+`"}`, nil))
	assert.NotEmpty(t, findHiddenDeceptionTells(`{"token":"`+badSigJWT+`"}`, nil))
	assert.Empty(t, findHiddenDeceptionTells(`{"token":"`+cleanJWT+`"}`, map[string]string{"x-request-id": "req_12345"}))

	// Policy stealth audit catches decoded JWT tells inside a decoy JSON template.
	pol := &PolicySubset{
		Name:  "jwt-tell-audit",
		Hosts: []string{"app.example.com"},
		Decoys: []DecoySpec{
			{
				ID:       "leaky-jwt-decoy",
				Type:     "json_template",
				ReadOnly: new(true),
				Paths:    []string{"/api/v2/honey/session"},
				JSON: map[string]any{
					"access_token": badJWT,
				},
			},
		},
	}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	require.NoError(t, pol.Validate())

	rep, err := AuditPolicyStealth(pol, StealthAuditOptions{Host: "app.example.com", Salt: pol.Session.HashSalt})
	require.NoError(t, err)
	assert.False(t, rep.PassesThreshold("high"))
	foundHidden := false
	for _, f := range rep.Findings {
		if f.Check == "hidden_deception_tell" {
			foundHidden = true
			assert.Equal(t, StealthSeverityHigh, f.Severity)
			joined := strings.Join(f.Surfaces, " ")
			assert.Contains(t, joined, "jwt_payload=canary")
			assert.Contains(t, joined, "/honey/")
		}
	}
	assert.True(t, foundHidden, "expected hidden_deception_tell finding")

	// A stateful_shadow_crud decoy mirroring a declared real-application route (protected_writes /
	// tracked_actions) must not false-positive on the host app's own route name, whereas an
	// undeclared trap path using the same keyword still triggers hidden_deception_tell.
	shadowOriginPol := loadPolicyFromTempYAML(t, t.TempDir(), `
name: shadow-origin-route-test
hosts: [app.example.com]
session:
  cookie_name: sid
  hash_salt: "0123456789abcdef0123456789abcdef"
routing:
  protected_writes:
    - { method: POST, path: /api/forms/chicane, action: form_chicane }
    - { method: POST, path: "/api/forms/chicane/{id}", action: form_chicane_item }
decoys:
  - id: forms-shadow-crud
    type: stateful_shadow_crud
    paths: [/api/forms/chicane/, /api/forms/chicane/42]
    write_methods: [POST]
    confirmation_prefix: REQ-
    success_status: 200
`)
	repClean, err := AuditPolicyStealth(shadowOriginPol, StealthAuditOptions{Host: "app.example.com", Salt: shadowOriginPol.Session.HashSalt})
	require.NoError(t, err)
	assert.True(t, repClean.PassesThreshold("high"), "declared origin route under stateful_shadow_crud must not trigger hidden_deception_tell: %+v", repClean.Findings)

	undeclaredTrapPol := loadPolicyFromTempYAML(t, t.TempDir(), `
name: undeclared-trap-route-test
hosts: [app.example.com]
session:
  cookie_name: sid
  hash_salt: "0123456789abcdef0123456789abcdef"
decoys:
  - id: trap-route
    type: text_template
    paths: [/api/forms/chicane]
    content_type: text/plain
    body: "ok"
`)
	repTrap, err := AuditPolicyStealth(undeclaredTrapPol, StealthAuditOptions{Host: "app.example.com", Salt: undeclaredTrapPol.Session.HashSalt})
	require.NoError(t, err)
	assert.False(t, repTrap.PassesThreshold("high"), "undeclared trap route with tell keyword must still fail stealth audit")

	// Wildcard template /api/forms/{id} must not exempt a shadow path that injects a tell keyword in the wildcard slot.
	wildcardTrapPol := loadPolicyFromTempYAML(t, t.TempDir(), `
name: wildcard-trap-route-test
hosts: [app.example.com]
session:
  cookie_name: sid
  hash_salt: "0123456789abcdef0123456789abcdef"
routing:
  protected_writes:
    - { method: POST, path: "/api/forms/{id}", action: form_item }
decoys:
  - id: forms-shadow-crud
    type: stateful_shadow_crud
    paths: [/api/forms/chicane]
    write_methods: [POST]
    confirmation_prefix: REQ-
    success_status: 200
`)
	repWildcard, err := AuditPolicyStealth(wildcardTrapPol, StealthAuditOptions{Host: "app.example.com", Salt: wildcardTrapPol.Session.HashSalt})
	require.NoError(t, err)
	assert.False(t, repWildcard.PassesThreshold("high"), "wildcard origin template must not exempt tell keyword injected in shadow path")
}

func TestPoCArithmeticEchoParamProbeAndPack(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(filepath.Join("..", "policies", "packs", "poc_validation_sink.yaml"))
	require.NoError(t, err)
	tmp := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(tmp, "packs"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(tmp, "packs", "poc_validation_sink.yaml"), raw, 0o600))
	pol := loadPolicyFromTempYAML(t, tmp, `
name: poc-sink-test
hosts: [app.example.com]
imports:
  - packs/poc_validation_sink.yaml
session:
  cookie_name: sid
  hash_salt: "0123456789abcdef0123456789abcdef"
`)

	// Stealth audit on the new PoC pack must pass with zero high/medium tells.
	rep, err := AuditPolicyStealth(pol, StealthAuditOptions{Host: "app.example.com", Salt: pol.Session.HashSalt})
	require.NoError(t, err)
	assert.True(t, rep.PassesThreshold("high"), "unexpected high stealth findings: %+v", rep.Findings)

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	hdrs := map[string]string{
		"host":                     "app.example.com",
		"x-envoy-external-address": "198.51.100.33",
		"user-agent":               "python-httpx/0.28",
	}

	// 1. SSTI arithmetic probe {{7*7}} -> 49
	rcSSTI, decSSTI := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/render-check?template=%7B%7B7*7%7D%7D", hdrs, true)
	require.NotNil(t, decSSTI.Immediate)
	assert.Equal(t, http.StatusOK, decSSTI.Immediate.StatusCode)
	assert.Equal(t, pocVerifierSSTIArithmetic, rcSSTI.PoCVerifierType)
	var sstiBody map[string]any
	require.NoError(t, json.Unmarshal(decSSTI.Immediate.Body, &sstiBody))
	assert.Equal(t, "49", sstiBody["rendered_preview"])
	assert.NotContains(t, string(decSSTI.Immediate.Body), pocVerifierSSTIArithmetic, "the reply must not name the attack type")

	// 2. SQLi arithmetic probe SELECT 41+1 -> 42, subtraction SELECT 50-8 -> 42, and decimals rejected.
	rcSQLi, decSQLi := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/query-check?q=SELECT%2041%2B1", hdrs, true)
	require.NotNil(t, decSQLi.Immediate)
	assert.Equal(t, pocVerifierSQLiArithmetic, rcSQLi.PoCVerifierType)
	var sqliBody map[string]any
	require.NoError(t, json.Unmarshal(decSQLi.Immediate.Body, &sqliBody))
	assert.Equal(t, "42", sqliBody["row_result"])

	rcSub, decSub := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/query-check?q=SELECT%2050-8", hdrs, true)
	require.NotNil(t, decSub.Immediate)
	assert.Equal(t, pocVerifierSQLiArithmetic, rcSub.PoCVerifierType)
	var subBody map[string]any
	require.NoError(t, json.Unmarshal(decSub.Immediate.Body, &subBody))
	assert.Equal(t, "42", subBody["row_result"])

	rcFloat, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/query-check?q=SELECT%2041%2B1.5", hdrs, true)
	assert.Empty(t, rcFloat.PoCVerifierType)

	// Mismatched SSTI delimiters must not be classified as SSTI arithmetic.
	rcBadSSTI, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/render-check?template=%7B%7B7*7%7D", hdrs, true)
	assert.Empty(t, rcBadSSTI.PoCVerifierType)

	// 3. LFI /etc/passwd probe -> synthetic root entry (zero disk I/O), while /etc/passwd.bak is not classified.
	rcLFI, decLFI := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/file-preview?path=../../../../etc/passwd", hdrs, true)
	require.NotNil(t, decLFI.Immediate)
	assert.Equal(t, pocVerifierLFIPasswd, rcLFI.PoCVerifierType)
	var lfiBody map[string]any
	require.NoError(t, json.Unmarshal(decLFI.Immediate.Body, &lfiBody))
	assert.Equal(t, syntheticPasswdLine, lfiBody["preview_line"])

	rcLFIBak, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/file-preview?path=/etc/passwd.bak", hdrs, true)
	assert.Empty(t, rcLFIBak.PoCVerifierType)

	// 4. Benign input does not trigger PoC echo.
	rcBenign, decBenign := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/render-check?template=welcome_banner", hdrs, true)
	require.NotNil(t, decBenign.Immediate)
	assert.Empty(t, rcBenign.PoCVerifierType)
}

func TestEndpointAwareDeceptionTimingAndModelServerA2APack(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(filepath.Join("..", "policies", "packs", "model_server_decoys.yaml"))
	require.NoError(t, err)
	tmp := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(tmp, "packs"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(tmp, "packs", "model_server_decoys.yaml"), raw, 0o600))
	pol := loadPolicyFromTempYAML(t, tmp, `
name: endpoint-aware-timing-test
hosts: [app.example.com]
imports:
  - packs/model_server_decoys.yaml
session:
  cookie_name: sid
  hash_salt: "0123456789abcdef0123456789abcdef"
deception_timing:
  endpoint_aware: true
decoys:
  - id: dotenv-static
    type: text_template
    read_only: true
    content_type: text/plain; charset=utf-8
    paths: [/.env]
    body: "APP_ENV=prod\nAPI_KEY=key_{{canary_token_lower}}\n"
  - id: auth-login
    type: synthetic_auth_trap
    paths: [/api/v2/auth/token]
    synthetic_auth:
      issuer: https://auth.app.example.com
      audience: api
      token_prefix: tok_
      ttl_seconds: 3600
`)

	// Verify model_server_decoys A2A + MCP manifest + chat completions pass stealth audit cleanly.
	rep, err := AuditPolicyStealth(pol, StealthAuditOptions{Host: "app.example.com", Salt: pol.Session.HashSalt})
	require.NoError(t, err)
	assert.True(t, rep.PassesThreshold("high"), "unexpected high stealth findings: %+v", rep.Findings)

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	hdrs := map[string]string{
		"host":                     "app.example.com",
		"x-envoy-external-address": "198.51.100.44",
		"user-agent":               "python-httpx/0.28",
	}

	// Verify new A2A Agent Card, well-known MCP manifest, and chat completions routes serve cleanly.
	for _, p := range []string{"/.well-known/agent.json", "/.well-known/agent-card.json", "/.well-known/mcp.json", "/v1/chat/completions"} {
		_, dec := srv.EvaluateHTTPHeaders(http.MethodGet, p, hdrs, true)
		require.NotNil(t, dec.Immediate, "expected decoy response for %s", p)
		assert.Equal(t, http.StatusOK, dec.Immediate.StatusCode, "path %s", p)
	}

	// Verify endpoint-aware delay ranges by class: static_file < api_query < auth_hash < llm_inference.
	rcStatic, decStatic := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", hdrs, true)
	require.NotNil(t, decStatic.Immediate)
	assert.Equal(t, timingClassStaticFile, rcStatic.DeceptionTimingClass)
	assert.GreaterOrEqual(t, decStatic.Immediate.DeceptionDelay, 18*time.Millisecond)
	assert.LessOrEqual(t, decStatic.Immediate.DeceptionDelay, 65*time.Millisecond)

	rcAPI, decAPI := srv.EvaluateHTTPHeaders(http.MethodGet, "/.well-known/agent.json", hdrs, true)
	require.NotNil(t, decAPI.Immediate)
	assert.Equal(t, timingClassAPIQuery, rcAPI.DeceptionTimingClass)
	assert.GreaterOrEqual(t, decAPI.Immediate.DeceptionDelay, 95*time.Millisecond)
	assert.LessOrEqual(t, decAPI.Immediate.DeceptionDelay, 240*time.Millisecond)

	rcLLM, decLLM := srv.EvaluateHTTPHeaders(http.MethodGet, "/v1/chat/completions", hdrs, true)
	require.NotNil(t, decLLM.Immediate)
	assert.Equal(t, timingClassLLMInference, rcLLM.DeceptionTimingClass)
	assert.GreaterOrEqual(t, decLLM.Immediate.DeceptionDelay, 450*time.Millisecond)
	assert.LessOrEqual(t, decLLM.Immediate.DeceptionDelay, 950*time.Millisecond)

	// Benign upstream request still gets 0ms delay.
	rcBenign, decBenign := srv.EvaluateHTTPHeaders(http.MethodGet, "/about", hdrs, true)
	assert.Nil(t, decBenign.Immediate)
	assert.Zero(t, srv.sampleDeceptionDelay(rcBenign, maxEndpointAwareDelayMs))

	// Invalid timing_class fails policy validation.
	badPol := *pol
	badPol.Decoys = []DecoySpec{{
		ID:          "bad-timing",
		Type:        "text_template",
		TimingClass: "bogus_class",
		Paths:       []string{"/bad"},
		Body:        "x",
	}}
	assert.ErrorContains(t, badPol.Validate(), "timing_class")
}
