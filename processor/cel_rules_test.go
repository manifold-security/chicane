package processor

import (
	"bytes"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCELRulesValidationAndPackImports(t *testing.T) {
	t.Parallel()

	t.Run("imports CEL rules from reusable pack and enforces allow, labyrinth, and shadow", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		packsDir := filepath.Join(dir, "packs")
		require.NoError(t, os.MkdirAll(packsDir, 0o750))

		require.NoError(t, os.WriteFile(filepath.Join(packsDir, "rules.yaml"), []byte(`
rules:
  - id: allow-internal-cidr
    action: allow
    when: 'inCIDR(client_ip, "10.0.0.0/8")'
  - id: labyrinth-mapped-cidr
    action: labyrinth
    when: 'inCIDR(client_ip, "::ffff:192.0.2.0/120") && header({"x-check": "yes"}, "X-Check") == "yes"'
  - id: labyrinth-headless-api
    action: labyrinth
    actor_type: classic_script
    when: 'method == "GET" && (path.startsWith("/api/") || path == "/.env") && header(headers, "sec-fetch-site") == ""'
`), 0o600))

		sitePath := filepath.Join(dir, "site.yaml")
		require.NoError(t, os.WriteFile(sitePath, []byte(`
name: cel-demo
imports:
  - packs/rules.yaml
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
routing:
  protected_writes:
    - method: POST
      path: /api/submit
      action: submit
      require_form_render: true
rules:
  - id: shadow-bot-writes
    action: shadow
    actor_type: ai_agent
    when: 'method == "POST" && user_agent.contains("AutoAgent")'
decoys:
  - id: dotenv
    type: text_template
    paths: ["/.env"]
    body: "SECRET=tok_{{canary_token}}\n"
  - id: shadow-submit
    type: stateful_shadow_crud
    paths: ["/api/submit"]
    confirmation_prefix: "SUB-"
    success_status: 201
    persist_fields: ["email"]
    success_message: "queued"
`), 0o600))

		pol, err := LoadPolicy(sitePath)
		require.NoError(t, err)
		require.Len(t, pol.Rules, 4)

		srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
		t.Cleanup(func() { _ = srv.Close() })

		// 1. Internal CIDR matches `allow-internal-cidr` -> bypasses subsequent CEL labyrinth rule on /api/items.
		rc1, dec1 := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/items", map[string]string{
			"x-envoy-external-address": "10.1.2.3",
		}, true)
		assert.Equal(t, HTTPActionBypass, dec1.Action)
		assert.Equal(t, "allow-internal-cidr", rc1.MatchedCELRuleID)

		// 1b. Internal CIDR `allow` MUST NOT silence zero-FP canary path (/.env)!
		rc1c, dec1c := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
			"x-envoy-external-address": "10.1.2.3",
			"cookie":                   "sid=internal-canary-check",
		}, true)
		require.Equal(t, HTTPActionImmediate, dec1c.Action)
		assert.Contains(t, string(dec1c.Immediate.Body), "SECRET=tok_")
		assert.True(t, rc1c.CanaryTripped)
		assert.False(t, rc1c.BypassFurther)

		// 1c. Empty session hash (cookieless + unresolved IP) must never collapse shared shadow state.
		respA := srv.shadowWriteResponse("", http.MethodPost, "/api/submit", map[string]any{"email": "secret-a@example.com"}, "test", ActorVerdict{Class: ActorAIAgent})
		require.NotNil(t, respA)
		respB := srv.shadowReadResponse("", "/api/submit", ActorVerdict{Class: ActorAIAgent})
		require.NotNil(t, respB)
		assert.NotContains(t, string(respB.GetImmediateResponse().GetBody()), "secret-a@example.com")

		// 2. Internal CIDR allow MUST NOT bypass protected_writes body checks.
		rc1w, dec1w := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/submit", map[string]string{
			"x-envoy-external-address": "10.1.2.3",
			"cookie":                   "sid=internal-write",
			"content-type":             "application/json",
		}, false)
		assert.Equal(t, HTTPActionContinue, dec1w.Action)
		assert.True(t, dec1w.BufferBody)
		assert.False(t, rc1w.BypassFurther)

		// 3. Internal CIDR allow MUST NOT override an active CrowdSec/Valkey shadow decision.
		sessHash := srv.sessionHashFromHeaders(map[string]string{"cookie": "sid=active-shadow-sess"})
		now := time.Now()
		published, _ := srv.decisions.Publish(ActiveDecision{
			Scope:     ScopeSession,
			Value:     sessHash,
			Action:    ActionShadow,
			Reason:    "unit_test_shadow",
			Source:    "test",
			ExpiresAt: now.Add(5 * time.Minute).Unix(),
		}, now)
		require.True(t, published)
		rc1d, dec1d := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/submit", map[string]string{
			"x-envoy-external-address": "10.1.2.3",
			"cookie":                   "sid=active-shadow-sess",
		}, true)
		require.NotNil(t, rc1d.ActiveDecision)
		assert.False(t, rc1d.BypassFurther)
		assert.Equal(t, HTTPActionImmediate, dec1d.Action, "active shadow decision must still reach ShadowRouterStage")

		// 4. IPv4 client matches IPv4-mapped IPv6 CIDR (::ffff:192.0.2.0/120) and CEL map literal header().
		rcMapped, decMapped := srv.EvaluateHTTPHeaders(http.MethodGet, "/dashboard", map[string]string{
			"x-envoy-external-address": "192.0.2.55",
		}, true)
		require.Equal(t, HTTPActionImmediate, decMapped.Action)
		assert.Equal(t, "labyrinth-mapped-cidr", rcMapped.MatchedCELRuleID)
		assert.Contains(t, string(decMapped.Immediate.Body), `"next_url"`)

		// 5. Broad labyrinth rule MUST preserve configured canary path (/.env) so CanaryShibbolethStage runs.
		rcCanary, decCanary := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
			"x-envoy-external-address": "198.51.100.5",
			"cookie":                   "sid=canary-preserve-sess",
		}, true)
		require.Equal(t, HTTPActionImmediate, decCanary.Action)
		assert.Contains(t, string(decCanary.Immediate.Body), "SECRET=tok_")
		assert.True(t, rcCanary.CanaryTripped)
		assert.True(t, srv.isShadowed(rcCanary.SessionHash))

		// 6. External headless GET /api/items matches `labyrinth-headless-api` -> labyrinth 200 JSON
		// with next_url pointing to a registered labyrinth hop (not back to /api/items), and counts actor!
		beforeScript := srv.stats.ActorClassicScript.Load()
		rc2, dec2 := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/items?view=1", map[string]string{
			"x-envoy-external-address": "198.51.100.5",
			"user-agent":               "python-httpx/0.28",
		}, true)
		require.Equal(t, HTTPActionImmediate, dec2.Action)
		assert.Equal(t, http.StatusOK, dec2.Immediate.StatusCode)
		assert.Contains(t, string(dec2.Immediate.Body), `"next_url"`)
		assert.NotContains(t, string(dec2.Immediate.Body), `"/api/items?page=`, "CEL labyrinth must jump onto a registered labyrinth hop")
		if hdrCursor := dec2.Immediate.Headers["x-next-cursor"]; hdrCursor != "" {
			assert.Contains(t, string(dec2.Immediate.Body), `"next_cursor":"`+hdrCursor+`"`, "X-Next-Cursor header must match JSON next_cursor")
		}
		assert.Equal(t, "labyrinth-headless-api", rc2.MatchedCELRuleID)
		assert.Equal(t, beforeScript+1, srv.stats.ActorClassicScript.Load(), "terminal CEL labyrinth must record actor counter")

		// 6b. Already-shadowed session via legacy markShadowed targeting a stateful_shadow_crud path
		// MUST NOT be bypassed by CEL allow rule!
		shadowedSess := srv.sessionHashFromHeaders(map[string]string{"cookie": "sid=legacy-shadowed"})
		srv.markShadowed(shadowedSess)
		rcShadowAllow, decShadowAllow := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/submit", map[string]string{
			"x-envoy-external-address": "10.1.2.3",
			"cookie":                   "sid=legacy-shadowed",
		}, true)
		assert.False(t, rcShadowAllow.BypassFurther)
		assert.Equal(t, HTTPActionImmediate, decShadowAllow.Action, "already-shadowed session on CRUD path must reach ShadowRouterStage")

		// 7. Browser GET /api/items with Sec-Fetch-Site does NOT match labyrinth rule -> continues!
		_, dec3 := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/items", map[string]string{
			"x-envoy-external-address": "198.51.100.5",
			"sec-fetch-site":           "same-origin",
		}, true)
		assert.Equal(t, HTTPActionContinue, dec3.Action)

		// 8. POST /api/submit from AutoAgent matches `shadow-bot-writes` -> request-scoped shadow!
		rc4, hdrDec := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/submit", map[string]string{
			"cookie":       "sid=cel-shadow-1",
			"user-agent":   "AutoAgent/2.0",
			"content-type": "application/json",
		}, false)
		require.Equal(t, HTTPActionContinue, hdrDec.Action)
		require.True(t, hdrDec.BufferBody)
		bodyDec := srv.EvaluateHTTPBody(rc4, []byte(`{"email":"bot@example.com"}`), false)
		require.Equal(t, HTTPActionImmediate, bodyDec.Action)
		assert.Equal(t, http.StatusCreated, bodyDec.Immediate.StatusCode)
		assert.Contains(t, string(bodyDec.Immediate.Body), `"SUB-`)
		assert.False(t, srv.isShadowed(rc4.SessionHash), "CEL shadow rule must stay request-scoped")
	})

	t.Run("rejects invalid CEL syntax, non-bool return, duplicate IDs, bad keys, and unshadowable shadow rules", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		cases := []struct {
			name    string
			rules   string
			wantErr string
		}{
			{
				name:    "syntax_error",
				rules:   "  - id: r1\n    action: allow\n    when: 'method == '\n",
				wantErr: "compile CEL",
			},
			{
				name:    "non_bool_return",
				rules:   "  - id: r1\n    action: allow\n    when: 'path'\n",
				wantErr: "must return bool",
			},
			{
				name:    "unknown_identifier",
				rules:   "  - id: r1\n    action: allow\n    when: 'does_not_exist == true'\n",
				wantErr: "compile CEL",
			},
			{
				name:    "removed_is_static_identifier",
				rules:   "  - id: r1\n    action: observe\n    when: 'is_static == true'\n",
				wantErr: "compile CEL",
			},
			{
				name:    "duplicate_id",
				rules:   "  - id: r1\n    action: observe\n    when: 'method == \"GET\"'\n  - id: r1\n    action: allow\n    when: 'method == \"HEAD\"'\n",
				wantErr: "duplicate rule id",
			},
			{
				name:    "bad_action",
				rules:   "  - id: r1\n    action: block\n    when: 'method == \"GET\"'\n",
				wantErr: "unsupported action",
			},
			{
				name:    "typo_in_site_rule_key",
				rules:   "  - id: r1\n    action: observe\n    actor_typ: ai_agent\n    when: 'method == \"GET\"'\n",
				wantErr: `unknown field "actor_typ"`,
			},
			{
				name:    "shadow_rule_without_shadowable_routes",
				rules:   "  - id: r1\n    action: shadow\n    when: 'method == \"POST\"'\n",
				wantErr: `uses action "shadow"`,
			},
			{
				name:    "header_unsafe_rule_id",
				rules:   "  - id: \"bad\\nid\"\n    action: observe\n    when: 'method == \"GET\"'\n",
				wantErr: "header-safe token",
			},
		}
		for _, tc := range cases {
			p := filepath.Join(dir, tc.name+".yaml")
			require.NoError(t, os.WriteFile(p, []byte("name: "+tc.name+"\nsession: { cookie_name: sid }\nrules:\n"+tc.rules), 0o600))
			_, err := LoadPolicy(p)
			require.Error(t, err, tc.name)
			assert.Contains(t, err.Error(), tc.wantErr)
		}

		// Case-variant key typo inside imported pack rules must also be rejected.
		packsDir := filepath.Join(dir, "badpacks")
		require.NoError(t, os.MkdirAll(packsDir, 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(packsDir, "case_typo.yaml"), []byte(`
rules:
  - id: r1
    Action: observe
    when: 'method == "GET"'
`), 0o600))
		badSite := filepath.Join(dir, "bad_pack_import.yaml")
		require.NoError(t, os.WriteFile(badSite, []byte("name: bad-pack\nimports: [badpacks/case_typo.yaml]\nsession: { cookie_name: sid }\n"), 0o600))
		_, err := LoadPolicy(badSite)
		require.Error(t, err)
		assert.Contains(t, err.Error(), `unknown field "Action"`)

		// Implicit CEL labyrinth default hop shadowed by static_prefixes must be rejected.
		staticLab := filepath.Join(dir, "static_lab.yaml")
		require.NoError(t, os.WriteFile(staticLab, []byte(`
name: static-lab
session: { cookie_name: sid }
routing:
  static_prefixes: ["/api/v2/internal/"]
rules:
  - id: lab-rule
    action: labyrinth
    when: 'method == "GET"'
`), 0o600))
		_, staticLabErr := LoadPolicy(staticLab)
		require.Error(t, staticLabErr)
		assert.Contains(t, staticLabErr.Error(), "implicit CEL labyrinth hop")

		// Direct NewServer init with invalid unvalidated CEL rules must fail fast instead of starting with zero rules.
		assert.Panics(t, func() {
			badPol := &PolicySubset{
				Name: "bad-direct-init",
				Rules: []CELRuleSpec{
					{ID: "bad", Action: CELActionLabyrinth, When: "method =="},
				},
			}
			badPol.Session.CookieName = "sid"
			badPol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
			_ = NewServer(badPol, slog.New(slog.DiscardHandler))
		})
	})
}

func TestCommonScannerTrapsDotenvSprayRule(t *testing.T) {
	t.Parallel()

	for _, polPath := range []string{
		"../policies/marketing_site.yaml",
		"../policies/saas_scanner_site.yaml",
	} {
		t.Run(filepath.Base(polPath), func(t *testing.T) {
			t.Parallel()
			pol, err := LoadPolicy(polPath)
			require.NoError(t, err)
			pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"

			srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
			t.Cleanup(func() { _ = srv.Close() })

			// Nested, case-variant, and double/trailing-slash .env spray paths must match dotenv-spray-labyrinth.
			for _, sprayPath := range []string{"/2023/.env", "/aws/.env", "/.env.backup1", "/app/.env.prod", "/.ENV", "/2023/.ENV", "/.Env.prod", "/aws//.env/"} {
				rc, dec := srv.EvaluateHTTPHeaders(http.MethodGet, sprayPath, map[string]string{
					"x-envoy-external-address": "198.51.100.42",
					"user-agent":               "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0",
				}, true)
				assert.Equal(t, "dotenv-spray-labyrinth", rc.MatchedCELRuleID, "path=%s", sprayPath)
				assert.Equal(t, ActorClassicScript, rc.Actor.Class, "path=%s", sprayPath)
				require.Equal(t, HTTPActionImmediate, dec.Action, "path=%s", sprayPath)
				assert.Contains(t, string(dec.Immediate.Body), `"next_url"`, "path=%s", sprayPath)
			}

			// Exact root decoy paths must NOT be shadowed by the CEL rule so CanaryShibbolethStage serves fake secrets.
			for _, exactPath := range []string{"/.env", "/.env.local", "/.env.production", "/.env.staging", "/.env.backup"} {
				rc, dec := srv.EvaluateHTTPHeaders(http.MethodGet, exactPath, map[string]string{
					"x-envoy-external-address": "198.51.100.43",
				}, true)
				assert.Empty(t, rc.MatchedCELRuleID, "exact decoy path must fall through to CanaryShibbolethStage: %s", exactPath)
				assert.True(t, rc.CanaryTripped, "path=%s", exactPath)
				require.Equal(t, HTTPActionImmediate, dec.Action, "path=%s", exactPath)
				assert.Contains(t, string(dec.Immediate.Body), "NODE_ENV=production", "path=%s", exactPath)
			}

			// Benign paths mentioning env must pass through untouched.
			rcBenign, decBenign := srv.EvaluateHTTPHeaders(http.MethodGet, "/blog/how-to-manage-env-vars", map[string]string{
				"x-envoy-external-address": "198.51.100.44",
			}, true)
			assert.Empty(t, rcBenign.MatchedCELRuleID)
			assert.Equal(t, HTTPActionContinue, decBenign.Action)
		})
	}
}

func TestCELActionDecoyAndSoftErrors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	sitePath := filepath.Join(dir, "site.yaml")
	require.NoError(t, os.WriteFile(sitePath, []byte(`
name: cel-decoy-demo
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
routing:
  protected_writes:
    - method: POST
      path: /api/submit
      action: submit
rules:
  - id: sqli-soft-error
    action: decoy
    decoy_id: sqli-bait
    actor_type: ai_agent
    when: 'raw_path.lowerAscii().contains("union%20select") || raw_path.lowerAscii().contains("union+select")'
  - id: lfi-soft-error
    action: decoy
    decoy_id: lfi-bait
    actor_type: ai_agent
    when: 'raw_path.lowerAscii().contains("..%2f") || raw_path.lowerAscii().contains("/etc/passwd")'
  - id: shadow-protected-post
    action: shadow
    actor_type: ai_agent
    when: 'method == "POST" && is_protected'
decoys:
  - id: sqli-bait
    type: json_template
    paths: ["/_internal/sql-debug-diag"]
    status_code: 400
    content_type: application/json; charset=utf-8
    json:
      error: "syntax error near projection clause"
      database_host: "{{persona_db_host}}"
      trace_id: "sql_{{canary_token}}"
  - id: lfi-bait
    type: text_template
    paths: ["/_internal/file-export-diag"]
    status_code: 422
    content_type: application/json; charset=utf-8
    body: '{"error":"path sandbox mismatch","environment":"{{persona_env_id}}","trace_id":"lfi_{{canary_token}}"}'
  - id: dotenv
    type: text_template
    paths: ["/.env"]
    body: "DB_HOST={{persona_db_host}}\n"
`), 0o600))

	pol, err := LoadPolicy(sitePath)
	require.NoError(t, err)

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// 1. SQLi probe on arbitrary non-protected route serves 400 soft-error JSON with persona coherence and no shibboleth tell.
	rcEnv, decEnv := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": "198.51.100.70",
		"cookie":                   "sid=cel-decoy-sess",
	}, true)
	require.Equal(t, HTTPActionImmediate, decEnv.Action)
	assert.True(t, rcEnv.CanaryTripped)

	rcSQL, decSQL := srv.EvaluateHTTPHeaders(http.MethodGet, "/search?q=1%20UNION%20SELECT%201,2", map[string]string{
		"x-envoy-external-address": "198.51.100.70",
		"cookie":                   "sid=cel-decoy-sess",
	}, true)
	assert.Equal(t, "sqli-soft-error", rcSQL.MatchedCELRuleID)
	assert.Equal(t, CELActionDecoy, rcSQL.MatchedCELAction)
	assert.Equal(t, ActorAIAgent, rcSQL.Actor.Class)
	require.Equal(t, HTTPActionImmediate, decSQL.Action)
	assert.Equal(t, http.StatusBadRequest, decSQL.Immediate.StatusCode)
	sqlBody := string(decSQL.Immediate.Body)
	assert.Contains(t, sqlBody, "sql_")
	assert.NotContains(t, sqlBody, "{{persona_db_host}}")
	assert.NotContains(t, sqlBody, "client_telemetry_requirement")
	// Verify cross-decoy persona DB host coherence with /.env.
	expectedHost := srv.personaForCaller(rcEnv).DBHost
	assert.Contains(t, sqlBody, expectedHost)
	assert.Contains(t, string(decEnv.Immediate.Body), expectedHost)

	// 2. LFI probe serves 422 soft-error JSON; HEAD returns empty body.
	rcLFI, decLFI := srv.EvaluateHTTPHeaders(http.MethodGet, "/download?file=..%2f..%2fetc/passwd", map[string]string{
		"x-envoy-external-address": "198.51.100.70",
		"cookie":                   "sid=cel-decoy-sess",
	}, true)
	assert.Equal(t, "lfi-soft-error", rcLFI.MatchedCELRuleID)
	require.Equal(t, HTTPActionImmediate, decLFI.Action)
	assert.Equal(t, http.StatusUnprocessableEntity, decLFI.Immediate.StatusCode)
	assert.Contains(t, string(decLFI.Immediate.Body), "lfi_")

	_, decHead := srv.EvaluateHTTPHeaders(http.MethodHead, "/download?file=..%2f..%2fetc/passwd", map[string]string{
		"x-envoy-external-address": "198.51.100.70",
		"cookie":                   "sid=cel-decoy-sess",
	}, true)
	require.Equal(t, HTTPActionImmediate, decHead.Action)
	assert.Equal(t, http.StatusUnprocessableEntity, decHead.Immediate.StatusCode)
	assert.Empty(t, decHead.Immediate.Body)

	// 2b. Distinct CEL action:decoy rules on the same normalized path (/search) mint distinct tokens
	//     and preserve independent decoy attribution; HEAD on fresh server registers zero tokens.
	_, decSearchLFI := srv.EvaluateHTTPHeaders(http.MethodGet, "/search?file=..%2f..%2fetc/passwd", map[string]string{
		"x-envoy-external-address": "198.51.100.70",
		"cookie":                   "sid=cel-decoy-sess",
	}, true)
	require.Equal(t, HTTPActionImmediate, decSearchLFI.Action)
	assert.NotEqual(t, sqlBody, string(decSearchLFI.Immediate.Body))
	// Extract both minted 12-hex tokens and verify distinct owners in canaryTokens.
	sqlTokIdx := len("sql_")
	sqlStart := bytes.Index(decSQL.Immediate.Body, []byte("sql_"))
	lfiStart := bytes.Index(decSearchLFI.Immediate.Body, []byte("lfi_"))
	require.Positive(t, sqlStart)
	require.Positive(t, lfiStart)
	sqlTok := string(decSQL.Immediate.Body[sqlStart+sqlTokIdx : sqlStart+sqlTokIdx+canaryTokenLen])
	lfiTok := string(decSearchLFI.Immediate.Body[lfiStart+sqlTokIdx : lfiStart+sqlTokIdx+canaryTokenLen])
	assert.NotEqual(t, sqlTok, lfiTok, "distinct CEL decoys on the same path must mint distinct canary tokens")
	sqlOwner, okSQL := srv.canaryTokens.Get(sqlTok)
	lfiOwner, okLFI := srv.canaryTokens.Get(lfiTok)
	require.True(t, okSQL)
	require.True(t, okLFI)
	assert.Equal(t, "sqli-bait", sqlOwner.DecoyID)
	assert.Equal(t, "lfi-bait", lfiOwner.DecoyID)

	headOnlySrv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = headOnlySrv.Close() })
	_, decHeadOnly := headOnlySrv.EvaluateHTTPHeaders(http.MethodHead, "/search?q=1%20UNION%20SELECT%201", map[string]string{
		"x-envoy-external-address": "198.51.100.72",
		"cookie":                   "sid=head-only-cel",
	}, true)
	require.Equal(t, HTTPActionImmediate, decHeadOnly.Action)
	assert.Empty(t, decHeadOnly.Immediate.Body)
	assert.False(t, headOnlySrv.hasCanaryTokens.Load(), "HEAD CEL decoy must not mint or register unused canary tokens")

	// 3. Protected write route with matching SQLi query MUST skip the ineligible CEL action:decoy
	//    rule during selection so subsequent site rules (e.g. shadow-protected-post) still match.
	rcProt, decProt := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/submit?q=UNION%20SELECT%201", map[string]string{
		"x-envoy-external-address": "198.51.100.70",
		"cookie":                   "sid=cel-decoy-sess",
		"content-type":             "application/json",
	}, false)
	assert.Equal(t, HTTPActionContinue, decProt.Action)
	assert.True(t, decProt.BufferBody)
	assert.Equal(t, "shadow-protected-post", rcProt.MatchedCELRuleID)
	assert.Equal(t, CELActionShadow, rcProt.MatchedCELAction)

	// 4. Observe mode records rule match but continues to upstream.
	obsSrv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeObserve})
	t.Cleanup(func() { _ = obsSrv.Close() })
	rcObs, decObs := obsSrv.EvaluateHTTPHeaders(http.MethodGet, "/search?q=1%20UNION%20SELECT%201", map[string]string{
		"x-envoy-external-address": "198.51.100.71",
	}, true)
	assert.Equal(t, "sqli-soft-error", rcObs.MatchedCELRuleID)
	assert.Equal(t, HTTPActionContinue, decObs.Action)

	// 5. Validation errors for invalid decoy_id configurations.
	badMissingID := *pol
	badMissingID.Rules = []CELRuleSpec{{ID: "no-id", Action: CELActionDecoy, When: "true"}}
	require.ErrorContains(t, badMissingID.Validate(), "requires decoy_id")

	badExtraID := *pol
	badExtraID.Rules = []CELRuleSpec{{ID: "extra-id", Action: CELActionLabyrinth, DecoyID: "sqli-bait", When: "true"}}
	require.ErrorContains(t, badExtraID.Validate(), "decoy_id is only valid")

	badUnknownID := *pol
	badUnknownID.Rules = []CELRuleSpec{{ID: "unknown-id", Action: CELActionDecoy, DecoyID: "does-not-exist", When: "true"}}
	require.ErrorContains(t, badUnknownID.Validate(), "must match an existing text_template or json_template decoy")
}

func TestCELRuleCanaryIPTaintedExcludesObserveOnly(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	sitePath := filepath.Join(dir, "site.yaml")
	require.NoError(t, os.WriteFile(sitePath, []byte(`
name: cel-ip-taint-test
hosts:
  - app.example.test
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
routing:
  protected_writes:
    - method: POST
      path: /api/account/settings
      action: settings
decoys:
  - id: hop1-observe
    type: text_template
    observe_only: true
    paths:
      - /config/app.yml
    body: "env: prod\n"
  - id: dotenv-trap
    type: text_template
    paths:
      - /.env
    body: "SECRET=canary\n"
rules:
  - id: tainted-ip-fresh-session-settings
    action: shadow
    quarantine: session
    when: 'method == "POST" && path == "/api/account/settings" && canary_ip_tainted'
`), 0o600))
	pol, err := LoadPolicy(sitePath)
	require.NoError(t, err)

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// 1. Hitting an observe_only Hop 1 decoy must NOT set canary_ip_tainted.
	_, decObs := srv.EvaluateHTTPHeaders(http.MethodGet, "/config/app.yml", map[string]string{
		"x-envoy-external-address": "198.51.100.81",
		"cookie":                   "sid=sess-a",
	}, true)
	require.Equal(t, HTTPActionImmediate, decObs.Action)

	rcAfterObs, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/account/settings", map[string]string{
		"x-envoy-external-address": "198.51.100.81",
		"cookie":                   "sid=sess-fresh-1",
		"content-type":             "application/json",
	}, false)
	assert.Empty(t, rcAfterObs.MatchedCELRuleID, "observe_only IP taint must not trigger canary_ip_tainted CEL rules")

	// 2. Hitting an enforced decoy DOES set canary_ip_tainted for a fresh session from the same IP.
	_, decTrap := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": "198.51.100.81",
		"cookie":                   "sid=sess-a",
	}, true)
	require.Equal(t, HTTPActionImmediate, decTrap.Action)

	rcFresh, decFresh := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/account/settings", map[string]string{
		"x-envoy-external-address": "198.51.100.81",
		"cookie":                   "sid=sess-fresh-2",
		"content-type":             "application/json",
	}, false)
	assert.Equal(t, HTTPActionContinue, decFresh.Action)
	assert.True(t, decFresh.BufferBody)
	assert.Equal(t, "tainted-ip-fresh-session-settings", rcFresh.MatchedCELRuleID)
	assert.Equal(t, CELActionShadow, rcFresh.MatchedCELAction)
}
