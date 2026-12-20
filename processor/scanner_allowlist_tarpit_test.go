package processor

import (
	"bytes"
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

func parseJSONLogRecords(t *testing.T, raw []byte) []map[string]any {
	t.Helper()
	var records []map[string]any
	for line := range strings.SplitSeq(strings.TrimSpace(string(raw)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &rec))
		records = append(records, rec)
	}
	return records
}

func TestScannerAllowlistYAMLDecodeDeceptionScopeAndSIEMTelemetry(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	// Load directly via LoadPolicy (exercising yaml_decode.go strict key & null validation).
	policyYAML := `name: saas-app
hosts:
  - app.example.test
session:
  cookie_name: sid
  hash_salt: "0123456789abcdef0123456789abcdef"
routing:
  static_prefixes:
    - /static/
  form_render_routes:
    - /contact
  protected_writes:
    - method: POST
      path: /api/submissions
      action: submit_form
      require_form_render: true
scanner_allowlist:
  cidrs:
    - "198.51.100.0/24"
    - "2001:db8:cafe::1"
  allow_token_header: true
rules:
  - id: cel-decoy-bait
    action: decoy
    decoy_id: sqli-bait
    when: 'path == "/debug/sql"'
decoys:
  - id: dotenv-canary
    type: text_template
    paths:
      - /.env
    content_type: text/plain; charset=utf-8
    body: |
      API_KEY=tok_{{canary_token}}
  - id: sqli-bait
    type: text_template
    paths:
      - /_unused/sqli
    content_type: text/plain; charset=utf-8
    body: |
      DB_ERR={{canary_token}}
  - id: shadow-sub
    type: stateful_shadow_crud
    paths:
      - /api/submissions
    confirmation_prefix: SUB-
    success_status: 201
`
	tmpDir := t.TempDir()
	polPath := filepath.Join(tmpDir, "policy.yaml")
	must.NoError(os.WriteFile(polPath, []byte(policyYAML), 0o600))

	pol, err := LoadPolicy(polPath)
	must.NoError(err)
	pol.scannerTokens = map[string]string{
		"qualys": "scanner-secret-token-0123456789ab",
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	srv := NewServer(pol, logger, Options{Mode: ModeShadow, DebugHeaders: true})
	t.Cleanup(func() { _ = srv.Close() })

	// 1. Authorized scanner IP bypasses /.env decoy cleanly without triggering canary or intel.
	rcCIDR, decCIDR := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/.env",
		map[string]string{
			"host":       "app.example.test",
			"user-agent": "QualysGuard/4.0",
		},
		true,
		HTTPRequestOptions{ClientIP: "198.51.100.42", ClientIPResolved: true},
	)
	is.Equal(HTTPActionBypass, decCIDR.Action)
	is.True(rcCIDR.ScannerAllowlisted)
	is.True(rcCIDR.BypassFurther)
	is.False(rcCIDR.CanaryTripped)
	is.Equal("authorized_scanner_bypass", decCIDR.HeaderMutation["x-defense-action"])
	is.Equal(int64(1), srv.stats.ScannerAllowlistBypasses.Load())
	is.Zero(srv.stats.CanaryIntercepts.Load())

	// 1b. Unverified 0-hop X-Forwarded-For without x-envoy-external-address or ClientIPResolved MUST NOT bypass.
	_, decSpoofXFF := srv.EvaluateHTTPHeaders(
		http.MethodGet,
		"/.env",
		map[string]string{
			"host":            "app.example.test",
			"x-forwarded-for": "198.51.100.42",
		},
		true,
	)
	is.Equal(HTTPActionImmediate, decSpoofXFF.Action, "unverified 0-hop XFF must never match scanner_allowlist CIDRs")

	// 1c. Exact IPv6 allowlist match via VerifiedClientIP bypasses cleanly, while unverified headers fail closed.
	_, decUnverHdr := srv.EvaluateHTTPHeaders(
		http.MethodGet,
		"/.env",
		map[string]string{
			"host":                     "app.example.test",
			"x-envoy-external-address": "2001:db8:cafe::1",
		},
		true,
	)
	is.Equal(HTTPActionImmediate, decUnverHdr.Action, "unverified EvaluateHTTPHeaders wrapper must fail closed on CIDR allowlists")

	rcIPv6, decIPv6 := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/.env",
		map[string]string{"host": "app.example.test"},
		true,
		HTTPRequestOptions{VerifiedClientIP: "2001:db8:cafe::1", VerifiedClientIPSet: true},
	)
	is.Equal(HTTPActionBypass, decIPv6.Action)
	is.True(rcIPv6.ScannerAllowlisted)
	is.Equal(int64(2), srv.stats.ScannerAllowlistBypasses.Load())

	// 2. Authorized scanner token bypasses from an arbitrary IP and strips X-Chicane-Scanner-Token.
	rcTok, decTok := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/.env",
		map[string]string{
			"host":             "app.example.test",
			"user-agent":       "Nuclei/3.3",
			ScannerTokenHeader: "scanner-secret-token-0123456789ab",
		},
		true,
		HTTPRequestOptions{ClientIP: "203.0.113.99", ClientIPResolved: true},
	)
	is.Equal(HTTPActionBypass, decTok.Action)
	is.True(rcTok.ScannerAllowlisted)
	is.NotContains(rcTok.Headers, ScannerTokenHeader)
	is.Contains(decTok.RemoveHeaders, ScannerTokenHeader)
	is.Equal(int64(3), srv.stats.ScannerAllowlistBypasses.Load())

	// 3. Protected write from allowlisted scanner does NOT bypass form-proof / cognitive-probe enforcement
	//    and does NOT receive a fake 201 shadow receipt.
	rcProt, decProt := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodPost,
		"/api/submissions",
		map[string]string{
			"host":         "app.example.test",
			"content-type": "application/json",
		},
		false,
		HTTPRequestOptions{ClientIP: "198.51.100.42", ClientIPResolved: true},
	)
	is.Equal(HTTPActionContinue, decProt.Action, "protected write must continue to body evaluation rather than bypassing")
	is.True(rcProt.ScannerAllowlisted)
	is.True(decProt.BufferBody)
	bodyDec := srv.EvaluateHTTPBody(rcProt, []byte(`{"email":"scan@example.com","message":"probe"}`), false)
	is.Equal(HTTPActionImmediate, bodyDec.Action)
	is.Equal(http.StatusUnprocessableEntity, bodyDec.Immediate.StatusCode, "missing form proof on protected write must still return 422 probe, not bypass or fake 201")
	dims := srv.AssessDimensions(rcProt)
	is.NotEqual(DimHigh, dims.AuthorizationConfidence, "scanner allowlist must not claim high authorization on protected writes missing form proof")

	// 3b. Body-only canary token replay from an allowlisted scanner MUST still be shadow-contained
	//     instead of leaking to the real origin.
	_, decMint := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/.env",
		map[string]string{"host": "app.example.test", "cookie": "sid=other-sess"},
		true,
		HTTPRequestOptions{ClientIP: "203.0.113.88", ClientIPResolved: true},
	)
	must.Equal(HTTPActionImmediate, decMint.Action)
	envBody := strings.TrimSpace(string(decMint.Immediate.Body))
	_, mintedTok, _ := strings.Cut(envBody, "API_KEY=tok_")
	must.NotEmpty(mintedTok)

	rcReplay, decReplayHdr := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodPost,
		"/api/submissions",
		map[string]string{
			"host":         "app.example.test",
			"content-type": "application/json",
		},
		false,
		HTTPRequestOptions{ClientIP: "198.51.100.42", ClientIPResolved: true},
	)
	is.Equal(HTTPActionContinue, decReplayHdr.Action)
	is.True(rcReplay.ScannerAllowlisted)
	replayBodyDec := srv.EvaluateHTTPBody(rcReplay, []byte(`{"email":"scan@example.com","message":"`+mintedTok+`"}`), false)
	is.Equal(HTTPActionImmediate, replayBodyDec.Action)
	is.Equal(http.StatusCreated, replayBodyDec.Immediate.StatusCode, "body-phase canary replay must engage shadow containment even on allowlisted scanner")

	// 3c. When trusted_xff_hops > 0 and X-Forwarded-For is short or malformed, scanner_allowlist
	//     must fail closed without falling back to x-envoy-external-address.
	xffPol := *pol
	xffPol.Session.TrustedXFFHops = 1
	xffSrv := NewServer(&xffPol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = xffSrv.Close() })
	_, decBadXFF := xffSrv.EvaluateHTTPHeaders(
		http.MethodGet,
		"/.env",
		map[string]string{
			"host":                     "app.example.test",
			"x-forwarded-for":          "198.51.100.42",
			"x-envoy-external-address": "198.51.100.42",
		},
		true,
	)
	is.Equal(HTTPActionImmediate, decBadXFF.Action, "short XFF chain must fail closed without falling back to x-envoy-external-address")
	is.Empty(extractStrictScannerXFF("198.51.100.42", 1))
	is.Empty(extractStrictScannerXFF("198.51.100.42, not-an-ip", 1))
	is.Equal("198.51.100.42", extractStrictScannerXFF("198.51.100.42, 10.0.0.1", 1))

	// 4. Static .map request from allowlisted scanner marks BypassFurther, sets debug header, and records actor class only once.
	beforeActors := srv.stats.ActorUnknown.Load() + srv.stats.ActorHuman.Load() + srv.stats.ActorClassicScript.Load() + srv.stats.ActorAIAgent.Load()
	rcMap, decMap := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/static/app.js.map",
		map[string]string{"host": "app.example.test"},
		true,
		HTTPRequestOptions{ClientIP: "198.51.100.42", ClientIPResolved: true, ExpectUpstreamResponse: true},
	)
	afterActors := srv.stats.ActorUnknown.Load() + srv.stats.ActorHuman.Load() + srv.stats.ActorClassicScript.Load() + srv.stats.ActorAIAgent.Load()
	is.Equal(HTTPActionContinue, decMap.Action)
	is.True(rcMap.ScannerAllowlisted)
	is.True(rcMap.BypassFurther)
	is.Equal("authorized_scanner_bypass", decMap.HeaderMutation["x-defense-action"])
	is.Equal(int64(1), afterActors-beforeActors, "static fast path must record actor class exactly once")

	// 5. CEL action:decoy on non-allowlisted caller emits cel_decoy_served with defense.is_decoy=true.
	_, decCEL := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/debug/sql",
		map[string]string{"host": "app.example.test"},
		true,
		HTTPRequestOptions{ClientIP: "203.0.113.77", ClientIPResolved: true},
	)
	is.Equal(HTTPActionImmediate, decCEL.Action)

	// 6. Verify structured SIEM fields (defense.policy, http.host, defense.is_decoy, defense.decoy_id).
	records := parseJSONLogRecords(t, logBuf.Bytes())
	var sawBypass, sawCELDecoy bool
	for _, rec := range records {
		switch rec["defense.action"] {
		case "authorized_scanner_bypass":
			sawBypass = true
			is.Equal("saas-app", rec["defense.policy"])
			is.Equal("app.example.test", rec["http.host"])
			is.Equal(false, rec["defense.is_decoy"])
		case "cel_decoy_served":
			sawCELDecoy = true
			is.Equal("saas-app", rec["defense.policy"])
			is.Equal(true, rec["defense.is_decoy"])
			is.Equal("sqli-bait", rec["defense.decoy_id"])
		case "cel_rule_matched":
			is.Equal(false, rec["defense.is_decoy"])
		}
	}
	is.True(sawBypass)
	is.True(sawCELDecoy)
	is.False(isDecoyTelemetryEvent(nil, "synthetic_auth_header_overflow", nil))
	is.False(isDecoyTelemetryEvent(nil, "canary_ip_taint_matched", nil))
}

func TestScannerAllowlistRequireBothAndGatewayCompatibility(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol := &PolicySubset{
		Name:  "strict-scan",
		Hosts: []string{"strict.example.test"},
		ScannerAllowlist: ScannerAllowlistConfig{
			CIDRs:            []string{"198.51.100.10/32"},
			AllowTokenHeader: true,
			RequireBoth:      true,
		},
		Decoys: []DecoySpec{
			{
				ID:          "dotenv-canary",
				Type:        "text_template",
				Paths:       []string{"/.env"},
				ContentType: "text/plain; charset=utf-8",
				Body:        "SECRET={{canary_token}}\n",
			},
		},
	}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	pol.scannerTokens = map[string]string{"pentest": "pentest-token-secret-0123456789ab"}
	must.NoError(pol.Validate())

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// CIDR alone does NOT bypass when require_both is true.
	_, decCIDROnly := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet, "/.env", map[string]string{"host": "strict.example.test"}, true,
		HTTPRequestOptions{ClientIP: "198.51.100.10", ClientIPResolved: true},
	)
	is.Equal(HTTPActionImmediate, decCIDROnly.Action)

	// Token alone does NOT bypass when require_both is true.
	_, decTokOnly := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet, "/.env",
		map[string]string{"host": "strict.example.test", ScannerTokenHeader: "pentest-token-secret-0123456789ab"},
		true,
		HTTPRequestOptions{ClientIP: "203.0.113.5", ClientIPResolved: true},
	)
	is.Equal(HTTPActionImmediate, decTokOnly.Action)

	// Both CIDR and token together bypass cleanly.
	_, decBoth := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet, "/.env",
		map[string]string{"host": "strict.example.test", ScannerTokenHeader: "pentest-token-secret-0123456789ab"},
		true,
		HTTPRequestOptions{ClientIP: "198.51.100.10", ClientIPResolved: true},
	)
	is.Equal(HTTPActionBypass, decBoth.Action)

	// ForwardAuth and Envoy ext_proc serve compatibility checks use dedicated EXTPROC_SCANNER_GATEWAY_STRIP.
	rTok, err := NewRouter([]*PolicySubset{pol}, slog.New(slog.DiscardHandler), Options{Mode: ModeChallenge})
	must.NoError(err)
	t.Cleanup(func() { _ = rTok.Close() })
	must.ErrorContains(rTok.ValidateForwardAuthCompatibility(), ScannerTokenHeader)
	must.NoError(rTok.ValidateExtProcServeCompatibility(false), "monitorGatewayStrip alone must not govern scanner tokens")
	must.ErrorContains(rTok.ValidateScannerServeCompatibility(false), "EXTPROC_SCANNER_GATEWAY_STRIP")
	must.NoError(rTok.ValidateScannerServeCompatibility(true))
}

func TestApplyEnvSecretsScannerTokens(t *testing.T) {
	must := require.New(t)
	is := assert.New(t)

	t.Setenv("EXTPROC_SCANNER_TOKENS", `{"qualys":"global-scanner-secret-0123456789ab"}`)
	t.Setenv("EXTPROC_SCANNER_POLICY_TOKENS", `{"site-a":{"pentest":"scoped-scanner-secret-0123456789cd"}}`)

	pol := &PolicySubset{
		Name:  "site-a",
		Hosts: []string{"a.example.test"},
		ScannerAllowlist: ScannerAllowlistConfig{
			AllowTokenHeader: true,
		},
		Decoys: []DecoySpec{
			{ID: "d", Type: "text_template", Paths: []string{"/.env"}, Body: "K={{canary_token}}"},
		},
	}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	must.NoError(ApplyEnvSecrets(pol, ModeShadow, slog.New(slog.DiscardHandler)))
	is.Equal("global-scanner-secret-0123456789ab", pol.scannerTokens["qualys"])
	is.Equal("scoped-scanner-secret-0123456789cd", pol.scannerTokens["pentest"])
}

func TestLabyrinthYAMLDecodeProgressiveTarpitAndDeadEnd(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	// Load via LoadPolicy to exercise yaml_decode.go allowedLabyrinthKeys.
	policyYAML := `name: tarpit-demo
hosts:
  - tarpit.example.test
session:
  cookie_name: sid
  hash_salt: "0123456789abcdef0123456789abcdef"
decoys:
  - id: slow-export-maze
    type: paginated_labyrinth
    paths:
      - /api/v2/internal/export
    labyrinth:
      hop_paths:
        - /api/v2/internal/export
        - /api/v2/internal/audit
      page_size: 3
      rotate_every: 2
      tarpit_base_ms: 50
      tarpit_max_ms: 150
      dead_end_page: 3
      dead_end_status: 200
      dead_end_message: "Archive partition sealed; no further shards available."
  - id: blackhole-maze
    type: paginated_labyrinth
    paths:
      - /api/v2/internal/blackhole
    labyrinth:
      hop_paths:
        - /api/v2/internal/blackhole
      page_size: 2
      tarpit_base_ms: 40
      tarpit_max_ms: 80
      dead_end_page: 2
      dead_end_status: 504
      dead_end_message: "Upstream shard storage timed out."
`
	tmpDir := t.TempDir()
	polPath := filepath.Join(tmpDir, "tarpit.yaml")
	must.NoError(os.WriteFile(polPath, []byte(policyYAML), 0o600))
	pol, err := LoadPolicy(polPath)
	must.NoError(err)

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	srv := NewServer(pol, logger, Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	hdrs := map[string]string{
		"host":       "tarpit.example.test",
		"cookie":     "sid=agent-tarpit-1",
		"user-agent": "python-httpx/0.28",
	}

	// Page 1 -> 50ms tarpit delay, has_more: true
	_, dec1 := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/export?page=1", hdrs, true)
	must.Equal(HTTPActionImmediate, dec1.Action)
	is.Equal(50*time.Millisecond, dec1.Immediate.DeceptionDelay)
	var p1 wasterPayload
	must.NoError(json.Unmarshal(dec1.Immediate.Body, &p1))
	is.True(p1.HasMore)

	// Page 2 -> 100ms tarpit delay
	_, dec2 := srv.EvaluateHTTPHeaders(http.MethodGet, p1.NextURL, hdrs, true)
	must.Equal(HTTPActionImmediate, dec2.Action)
	is.Equal(100*time.Millisecond, dec2.Immediate.DeceptionDelay)
	var p2 wasterPayload
	must.NoError(json.Unmarshal(dec2.Immediate.Body, &p2))
	is.True(p2.HasMore)

	// Page 3 -> dead-end 200 OK with 150ms capped tarpit delay
	_, dec3 := srv.EvaluateHTTPHeaders(http.MethodGet, p2.NextURL, hdrs, true)
	must.Equal(HTTPActionImmediate, dec3.Action)
	is.Equal(http.StatusOK, dec3.Immediate.StatusCode)
	is.Equal(150*time.Millisecond, dec3.Immediate.DeceptionDelay)
	var p3 wasterPayload
	must.NoError(json.Unmarshal(dec3.Immediate.Body, &p3))
	is.False(p3.HasMore)
	is.Empty(p3.Items)
	is.Empty(p3.NextURL)

	// Promoted 404 paginated feed on an already-flagged session also honors dead_end_page and tarpit.
	rc404, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/unlisted-export?page=3", hdrs, true)
	_, imm404 := srv.EvaluateHTTPResponse(rc404, http.StatusNotFound)
	must.NotNil(imm404)
	is.Equal(150*time.Millisecond, imm404.DeceptionDelay)
	var p404 wasterPayload
	must.NoError(json.Unmarshal(imm404.Body, &p404))
	is.False(p404.HasMore)
	is.Empty(p404.NextURL)

	// Validation requires both tarpit_base_ms and tarpit_max_ms when either is positive.
	halfTarpit := *pol
	halfTarpit.Decoys = []DecoySpec{{
		ID:        "half",
		Type:      "paginated_labyrinth",
		Paths:     []string{"/api/v2/internal/half"},
		Labyrinth: &LabyrinthConfig{TarpitBaseMs: 100},
	}}
	must.ErrorContains(halfTarpit.Validate(), "tarpit_max_ms")

	// Validation rejects tarpit_start_page without tarpit_base_ms or exceeding dead_end_page.
	orphanStart := *pol
	orphanStart.Decoys = []DecoySpec{{
		ID:        "orphan_start",
		Type:      "paginated_labyrinth",
		Paths:     []string{"/api/v2/internal/orphan"},
		Labyrinth: &LabyrinthConfig{TarpitStartPage: 3},
	}}
	must.ErrorContains(orphanStart.Validate(), "tarpit_start_page")

	pastDeadEnd := *pol
	pastDeadEnd.Decoys = []DecoySpec{{
		ID:    "past_dead",
		Type:  "paginated_labyrinth",
		Paths: []string{"/api/v2/internal/past"},
		Labyrinth: &LabyrinthConfig{
			TarpitBaseMs:    100,
			TarpitMaxMs:     500,
			TarpitStartPage: 6,
			DeadEndPage:     4,
		},
	}}
	must.ErrorContains(pastDeadEnd.Validate(), "must not exceed labyrinth.dead_end_page")

	// Delayed tarpit ramp (tarpit_start_page: 3): pages 1-2 stay at origin-parity jitter (<= 30ms),
	// while page 3 starts at 1*base (120ms) and page 4 ramps to 2*base (240ms).
	rampPol := *pol
	rampPol.DeceptionTiming = DeceptionTimingConfig{MinMs: 5, MaxMs: 25}
	rampPol.Decoys = []DecoySpec{{
		ID:    "ramp_lab",
		Type:  "paginated_labyrinth",
		Paths: []string{"/api/v2/internal/ramp-export"},
		Labyrinth: &LabyrinthConfig{
			HopPaths:        []string{"/api/v2/internal/ramp-export"},
			PageSize:        2,
			TarpitBaseMs:    120,
			TarpitMaxMs:     400,
			TarpitStartPage: 3,
		},
	}}
	must.NoError(rampPol.Validate())
	rampSrv := NewServer(&rampPol, nil, Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = rampSrv.Close() })

	_, rDec1 := rampSrv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/ramp-export?page=1", hdrs, true)
	must.Equal(HTTPActionImmediate, rDec1.Action)
	is.LessOrEqual(rDec1.Immediate.DeceptionDelay, 25*time.Millisecond)
	var rp1 wasterPayload
	must.NoError(json.Unmarshal(rDec1.Immediate.Body, &rp1))

	_, rDec2 := rampSrv.EvaluateHTTPHeaders(http.MethodGet, rp1.NextURL, hdrs, true)
	must.Equal(HTTPActionImmediate, rDec2.Action)
	is.LessOrEqual(rDec2.Immediate.DeceptionDelay, 25*time.Millisecond)
	var rp2 wasterPayload
	must.NoError(json.Unmarshal(rDec2.Immediate.Body, &rp2))

	_, rDec3 := rampSrv.EvaluateHTTPHeaders(http.MethodGet, rp2.NextURL, hdrs, true)
	must.Equal(HTTPActionImmediate, rDec3.Action)
	is.Equal(120*time.Millisecond, rDec3.Immediate.DeceptionDelay)
	var rp3 wasterPayload
	must.NoError(json.Unmarshal(rDec3.Immediate.Body, &rp3))

	_, rDec4 := rampSrv.EvaluateHTTPHeaders(http.MethodGet, rp3.NextURL, hdrs, true)
	must.Equal(HTTPActionImmediate, rDec4.Action)
	is.Equal(240*time.Millisecond, rDec4.Immediate.DeceptionDelay)
}

func TestStandaloneAndRepoSafeLuresAndStackPacks(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	// 1. Repo-targeted GenerateLurePack keeps .env.local strictly INTERNAL_* (never DATABASE_URL/JWT_SIGNING_SECRET)
	//    and rejects policies without lure-capable synthetic traps.
	mcpPol := loadSyntheticMCPTestPolicy(t)
	repoPack, err := GenerateLurePack(mcpPol, LurePackOptions{
		BaseURL: "https://guard.example.test",
		PlantID: "laptop-dev-01",
	})
	must.NoError(err)
	is.True(repoPack.Monitored)
	is.NotContains(repoPack.Files[".env.local"], "DATABASE_URL=")
	is.NotContains(repoPack.Files[".env.local"], "JWT_SIGNING_SECRET=")

	localDemo, err := LoadPolicy("../policies/local_demo.yaml")
	must.NoError(err)
	_, err = GenerateLurePack(localDemo, LurePackOptions{
		BaseURL: "http://127.0.0.1:8080",
		PlantID: "dev-demo-01",
		Salt:    "0123456789abcdef0123456789abcdef",
	})
	must.ErrorContains(err, "synthetic_")

	// 2. Standalone offline lure writes .env.decoy (never .env.local), marks Monitored=false,
	//    prefers explicit --domain over base-url host, and rejects empty hostnames or IP domains.
	offlinePack, err := GenerateStandaloneLurePack(StandaloneLureOptions{
		BaseURL: "https://[2001:db8::1]:8443",
		PlantID: "prod-web-01",
		Domain:  "corp.internal",
	})
	must.NoError(err)
	is.False(offlinePack.Monitored)
	is.Empty(offlinePack.CanaryToken)
	is.NotContains(offlinePack.Files, ".env.local")
	envDecoy := offlinePack.Files[".env.decoy"]
	is.Contains(envDecoy, "@db.corp.internal:5432")
	is.Contains(envDecoy, "INTERNAL_SERVICE_TOKEN='tok_")
	is.NotContains(envDecoy, "INTERNAL_EXPORT_URL=")

	_, err = GenerateStandaloneLurePack(StandaloneLureOptions{BaseURL: "https://:8443"})
	must.ErrorContains(err, "hostname")
	_, err = GenerateStandaloneLurePack(StandaloneLureOptions{Domain: "localhost."})
	must.ErrorContains(err, "domain")

	// 3. Importing all four stack-mismatch packs alongside common_scanner_traps and whitebox_labyrinth
	// must load and validate with zero path or decoy ID collisions.
	tmpDir := t.TempDir()
	policiesDir, err := filepath.Abs("../policies")
	must.NoError(err)
	packsDst := filepath.Join(tmpDir, "packs")
	must.NoError(os.MkdirAll(packsDst, 0o700))
	packFiles := []string{
		"common_scanner_traps.yaml",
		"whitebox_labyrinth.yaml",
		"non_php_stack.yaml",
		"non_java_stack.yaml",
		"non_python_rails_stack.yaml",
		"cloud_infra_decoys.yaml",
		"inline_breadcrumbs.yaml",
	}
	for _, pf := range packFiles {
		raw, readErr := os.ReadFile(filepath.Join(policiesDir, "packs", pf))
		must.NoError(readErr)
		must.NoError(os.WriteFile(filepath.Join(packsDst, pf), raw, 0o600))
	}
	siteYAML := `name: all-packs-smoke
hosts:
  - smoke.example.test
session:
  cookie_name: sid
imports:
  - packs/common_scanner_traps.yaml
  - packs/whitebox_labyrinth.yaml
  - packs/non_php_stack.yaml
  - packs/non_java_stack.yaml
  - packs/non_python_rails_stack.yaml
  - packs/cloud_infra_decoys.yaml
  - packs/inline_breadcrumbs.yaml
`
	sitePath := filepath.Join(tmpDir, "site.yaml")
	must.NoError(os.WriteFile(sitePath, []byte(siteYAML), 0o600))

	combined, err := LoadPolicy(sitePath)
	must.NoError(err)
	must.NoError(combined.Validate())
	is.GreaterOrEqual(len(combined.Decoys), 28)
	is.Len(combined.ResponseBreadcrumbs, 1)
}
