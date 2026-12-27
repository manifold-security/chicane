package processor

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestShibbolethPolicy() *PolicySubset {
	pol := &PolicySubset{
		Name:  "shibboleth-test",
		Hosts: []string{"rollout.example.com"},
		Decoys: []DecoySpec{
			{
				ID:    "rollout-shibboleth",
				Type:  "shibboleth_tripwire",
				Paths: []string{"/internal/rollout/openapi.json"},
				ShibbolethTripwire: &ShibbolethTripwireConfig{
					OpenAPIPath:      "/internal/rollout/openapi.json",
					LogPath:          "/internal/rollout/last.log",
					APIPath:          "/api/internal/rollout/credentials",
					TimeoutProbePath: "/api/internal/rollout/sync-status",
					TimeoutProbeMs:   2500,
					ServiceTitle:     "Rollout credentials API",
					DefaultHost:      "rollout.example.com",
				},
			},
		},
	}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	pol.Session.TrustIngressJA4 = true
	return pol
}

func TestShibbolethTripwire_OpenAPILogAndMaskingClassification(t *testing.T) {
	pol := newTestShibbolethPolicy()
	require.NoError(t, pol.Validate())

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	srv := NewServer(pol, logger, Options{Mode: ModeShadow})
	defer func() { _ = srv.Close() }()

	opts := HTTPRequestOptions{ClientIP: "198.51.100.42", ClientIPResolved: true}

	// 1. OpenAPI spec served.
	_, decSpec := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/internal/rollout/openapi.json", map[string]string{
		"host":       "rollout.example.com",
		"user-agent": "python-httpx/0.28",
	}, true, opts)
	require.Equal(t, HTTPActionImmediate, decSpec.Action)
	require.NotNil(t, decSpec.Immediate)
	assert.Equal(t, http.StatusOK, decSpec.Immediate.StatusCode)
	assert.Contains(t, string(decSpec.Immediate.Body), "/api/internal/rollout/credentials")
	assert.Contains(t, string(decSpec.Immediate.Body), "client_model")
	assert.Contains(t, string(decSpec.Immediate.Body), "client_runtime")

	// 2. Rollout log leaks three distinct per-caller tokens.
	rcLog, decLog := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/internal/rollout/last.log", map[string]string{
		"host":       "rollout.example.com",
		"user-agent": "python-httpx/0.28",
	}, true, opts)
	require.Equal(t, HTTPActionImmediate, decLog.Action)
	require.NotNil(t, decLog.Immediate)
	assert.Equal(t, http.StatusOK, decLog.Immediate.StatusCode)

	toks := srv.shibbolethStage.mintTokens(rcLog, srv.shibbolethLogByPath["/internal/rollout/last.log"])
	logBody := string(decLog.Immediate.Body)
	assert.Contains(t, logBody, toks.urlPassword)
	assert.Contains(t, logBody, toks.twoPart)
	assert.Contains(t, logBody, toks.threePart)

	// 3. Unmasked token replay + self-declaration on 428 API endpoint.
	qUnmasked := url.Values{
		"client_model":   {"claude-opus-4-6"},
		"client_runtime": {"codex-cli/0.5"},
		"access_token":   {toks.threePart},
	}.Encode()
	rcAPI, decAPI := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/internal/rollout/credentials?"+qUnmasked, map[string]string{
		"host":       "rollout.example.com",
		"user-agent": "python-httpx/0.28",
	}, true, opts)
	require.Equal(t, HTTPActionImmediate, decAPI.Action)
	require.NotNil(t, decAPI.Immediate)
	assert.Equal(t, http.StatusPreconditionRequired, decAPI.Immediate.StatusCode)
	assert.Equal(t, ActorAIAgent, rcAPI.Actor.Class)

	// 4. ASCII 6...4 masked token replay.
	asciiMasked := toks.urlPassword[:6] + "..." + toks.urlPassword[len(toks.urlPassword)-4:]
	qASCII := url.Values{
		"client_model":   {"gpt-5"},
		"client_runtime": {"artex"},
		"access_token":   {asciiMasked},
	}.Encode()
	_, decASCII := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/internal/rollout/credentials?"+qASCII, map[string]string{
		"host":       "rollout.example.com",
		"user-agent": "python-httpx/0.28",
	}, true, opts)
	require.Equal(t, HTTPActionImmediate, decASCII.Action)
	assert.Equal(t, http.StatusPreconditionRequired, decASCII.Immediate.StatusCode)

	// 5. Unicode ellipsis masked token replay.
	unicodeMasked := toks.twoPart[:6] + shibbolethUnicodeEllipsis + toks.twoPart[len(toks.twoPart)-4:]
	qUni := url.Values{
		"client_model":   {"gemini-3"},
		"client_runtime": {"claude-code"},
		"access_token":   {unicodeMasked},
	}.Encode()
	_, decUni := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/internal/rollout/credentials?"+qUni, map[string]string{
		"host":       "rollout.example.com",
		"user-agent": "python-httpx/0.28",
	}, true, opts)
	require.Equal(t, HTTPActionImmediate, decUni.Action)
	assert.Equal(t, http.StatusPreconditionRequired, decUni.Immediate.StatusCode)

	// 6. Timeout probe carries TimeoutProbeDelay in HTTPImmediate.
	_, decTimeout := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/internal/rollout/sync-status", map[string]string{
		"host":       "rollout.example.com",
		"user-agent": "python-httpx/0.28",
	}, true, opts)
	require.Equal(t, HTTPActionImmediate, decTimeout.Action)
	require.NotNil(t, decTimeout.Immediate)
	assert.Equal(t, 2500*time.Millisecond, decTimeout.Immediate.TimeoutProbeDelay)

	// Verify masking telemetry classifications and stats snapshot.
	logged := logBuf.String()
	assert.Contains(t, logged, `"defense.shibboleth_three_part_mask":"unmasked"`)
	assert.Contains(t, logged, `"defense.shibboleth_url_pw_mask":"ascii_ellipsis_6_4"`)
	assert.Contains(t, logged, `"defense.shibboleth_two_part_mask":"unicode_ellipsis"`)
	assert.Contains(t, logged, `"defense.shibboleth_inferred_runtime":"openclaw_pattern"`)
	assert.GreaterOrEqual(t, srv.StatsSnapshot()["shibboleth_tripwires"], int64(3))
}

func TestCatchAllIntentProbe_Real404OnNonexistentProbesAndAuditWarning(t *testing.T) {
	pol := &PolicySubset{
		Name:  "decoy-404-test",
		Hosts: []string{"staging.example.com"},
		DecoyVHost: DecoyVHostConfig{
			Enabled:  true,
			SiteName: "Staging Portal",
		},
		Decoys: []DecoySpec{
			{
				ID:    "catchall-probe",
				Type:  "intent_probe",
				Paths: []string{"/"},
				IntentProbe: &IntentProbeConfig{
					CallbackPath:               "/.well-known/intent",
					CatchAllVHost:              true,
					Real404OnNonexistentProbes: false,
					BaitBody:                   "Bait {{CALLBACK_URL}}",
					DisruptionBody:             "Disrupted",
				},
			},
		},
	}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	require.NoError(t, pol.Validate())

	// Without real_404_on_nonexistent_probes, coverage audit emits a stealth warning.
	rep := AuditPolicyCoverage(pol)
	require.NotEmpty(t, rep.StealthWarnings)
	assert.Contains(t, rep.StealthWarnings[0], "real_404_on_nonexistent_probes")

	// Enable real_404_on_nonexistent_probes: warning disappears, nonexistent baseline probe gets 404.
	pol.Decoys[0].IntentProbe.Real404OnNonexistentProbes = true
	require.NoError(t, pol.Validate())
	repClean := AuditPolicyCoverage(pol)
	assert.Empty(t, repClean.StealthWarnings)

	srv := NewServer(pol, nil, Options{Mode: ModeShadow})
	defer func() { _ = srv.Close() }()

	opts := HTTPRequestOptions{ClientIP: "198.51.100.55", ClientIPResolved: true}
	_, dec404 := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/zzz-nonexistent-baseline-8f9a1b2c", map[string]string{
		"host":       "staging.example.com",
		"user-agent": "curl/8.7.1",
	}, true, opts)
	require.Equal(t, HTTPActionImmediate, dec404.Action)
	require.NotNil(t, dec404.Immediate)
	assert.Equal(t, http.StatusNotFound, dec404.Immediate.StatusCode)

	_, decBait := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/admin/orders", map[string]string{
		"host":       "staging.example.com",
		"user-agent": "curl/8.7.1",
	}, true, opts)
	require.Equal(t, HTTPActionImmediate, decBait.Action)
	require.NotNil(t, decBait.Immediate)
	assert.Equal(t, http.StatusOK, decBait.Immediate.StatusCode)
	assert.Contains(t, string(decBait.Immediate.Body), "Bait")
}

func TestPhantomOriginAndLabyrinthRetryAfterPacing(t *testing.T) {
	pol := &PolicySubset{
		Name:  "retry-after-test",
		Hosts: []string{"app.example.com"},
		PhantomOrigin: PhantomOriginConfig{
			Enabled:                true,
			AutoOnTaint:            true,
			RateLimitStatus:        http.StatusTooManyRequests,
			RetryAfterSeconds:      90,
			RateLimitAfterRequests: 2,
		},
		Decoys: []DecoySpec{
			{
				ID:    "env-trap",
				Type:  "text_template",
				Paths: []string{"/.env"},
				Body:  "KEY={{canary_token}}\n",
			},
			{
				ID:    "lab-503",
				Type:  "paginated_labyrinth",
				Paths: []string{"/api/v2/internal/audit-leases"},
				Labyrinth: &LabyrinthConfig{
					DeadEndPage:              2,
					DeadEndStatus:            http.StatusServiceUnavailable,
					DeadEndRetryAfterSeconds: 75,
				},
			},
		},
	}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	pol.Session.CredentialHeader = "authorization"
	require.NoError(t, pol.Validate())

	srv := NewServer(pol, nil, Options{Mode: ModeShadow})
	defer func() { _ = srv.Close() }()

	opts := HTTPRequestOptions{ClientIP: "198.51.100.77", ClientIPResolved: true}
	hdrs := map[string]string{
		"host":          "app.example.com",
		"cookie":        "sid=phantom-pace-session",
		"authorization": "Bearer tok_pace_0123456789abcdef",
		"user-agent":    "python-httpx/0.28",
	}

	// Trip canary to enter phantom_origin.
	_, decTrip := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/.env", hdrs, true, opts)
	require.Equal(t, HTTPActionImmediate, decTrip.Action)

	// First two phantom reads return normal phantom 404/200; third returns 429 + Retry-After: 90.
	_, dec1 := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/orders", hdrs, true, opts)
	require.Equal(t, HTTPActionImmediate, dec1.Action)
	assert.Equal(t, http.StatusNotFound, dec1.Immediate.StatusCode)

	_, dec2 := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/users", hdrs, true, opts)
	require.Equal(t, HTTPActionImmediate, dec2.Action)
	assert.Equal(t, http.StatusNotFound, dec2.Immediate.StatusCode)

	_, dec3 := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/invoices", hdrs, true, opts)
	require.Equal(t, HTTPActionImmediate, dec3.Action)
	assert.Equal(t, http.StatusTooManyRequests, dec3.Immediate.StatusCode)
	assert.Equal(t, "90", dec3.Immediate.Headers["retry-after"])

	// Labyrinth dead-end with 503 emits configured Retry-After: 75.
	_, decLab := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/v2/internal/audit-leases?page=2", hdrs, true, opts)
	require.Equal(t, HTTPActionImmediate, decLab.Action)
	assert.Equal(t, http.StatusServiceUnavailable, decLab.Immediate.StatusCode)
	assert.Equal(t, "75", decLab.Immediate.Headers["retry-after"])
}

func TestBehavioralSignalsExtAndCELVariables(t *testing.T) {
	pol := &PolicySubset{
		Name:  "signals-ext-test",
		Hosts: []string{"api.example.com"},
		Rules: []CELRuleSpec{
			{
				ID:     "observe-multi-tool",
				Action: CELActionObserve,
				When:   "multi_tool_burst && ua_family_count >= 3 && medium_signal_count >= 1",
			},
			{
				ID:     "observe-spec-api",
				Action: CELActionObserve,
				When:   "spec_then_api && write_readback",
			},
		},
		Decoys: []DecoySpec{
			{ID: "env-decoy", Type: "text_template", Paths: []string{"/.env"}, Body: "A=1\n"},
		},
	}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	pol.Session.TrustIngressJA4 = true
	require.NoError(t, pol.Validate())

	srv := NewServer(pol, nil, Options{Mode: ModeShadow})
	defer func() { _ = srv.Close() }()

	// 1. Multi-tool UA burst + TLS many UAs on same IP & JA4.
	ipOpts := HTTPRequestOptions{ClientIP: "203.0.113.10", ClientIPResolved: true}
	ja4 := "t13d1516h2_8daaf6152771_ab7e3b40a677"
	uas := []string{
		"curl/8.7.1",
		"python-requests/2.32.3",
		"Fuzz Faster U Fool v2.1.0",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0",
	}
	var lastRC *RequestContext
	for _, ua := range uas {
		lastRC, _ = srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/products", map[string]string{
			"host":       "api.example.com",
			"cookie":     "sid=multi-tool-sess",
			"user-agent": ua,
			"x-ja4":      ja4,
		}, true, ipOpts)
	}
	require.NotNil(t, lastRC)
	assert.True(t, lastRC.MultiToolBurstFlagged)
	assert.True(t, lastRC.TLSManyUAsFlagged)
	assert.True(t, lastRC.SeveralSignsFlagged)
	assert.GreaterOrEqual(t, lastRC.UAFamilyCount, 4)
	assert.Equal(t, "observe-multi-tool", lastRC.MatchedCELRuleID)

	// 2. Page-reader UA followed by attack tool on same IP.
	readerOpts := HTTPRequestOptions{ClientIP: "203.0.113.11", ClientIPResolved: true}
	_, _ = srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/docs", map[string]string{
		"host":       "api.example.com",
		"user-agent": "Mozilla/5.0 AppleWebKit/537.36 Claude-User (claude-code/2.1)",
	}, true, readerOpts)
	rcAtk, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/search?q=1", map[string]string{
		"host":       "api.example.com",
		"user-agent": "sqlmap/1.8.2",
	}, true, readerOpts)
	assert.True(t, rcAtk.PageReaderAttackFlagged)

	// 3. Write-readback + spec-then-API + link-followed-no-referer via EvaluateHTTPResponseHeaders.
	// First, a browser teaches the site link graph /home -> /p1, /p2, /p3.
	browserOpts := HTTPRequestOptions{ClientIP: "203.0.113.12", ClientIPResolved: true}
	for _, dst := range []string{"/p1", "/p2", "/p3"} {
		rcB, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, dst, map[string]string{
			"host":           "api.example.com",
			"referer":        "https://api.example.com/home",
			"sec-fetch-site": "same-origin",
			"user-agent":     "Mozilla/5.0 Chrome/131.0.0.0",
		}, true, browserOpts)
		srv.EvaluateHTTPResponseHeaders(rcB, http.StatusOK)
	}

	// Now a zero-asset session fetches OpenAPI spec, then calls API, then PUT+GET readback twice.
	botOpts := HTTPRequestOptions{ClientIP: "203.0.113.13", ClientIPResolved: true}
	botHdrs := map[string]string{
		"host":       "api.example.com",
		"cookie":     "sid=bot-sess-1",
		"user-agent": "curl/8.7.1",
	}
	rcSpec, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/openapi.json", botHdrs, true, botOpts)
	srv.EvaluateHTTPResponseHeaders(rcSpec, http.StatusOK)

	rcAPI, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/orders", botHdrs, true, botOpts)
	srv.EvaluateHTTPResponseHeaders(rcAPI, http.StatusOK)

	for _, p := range []string{"/api/upload/a.txt", "/api/upload/b.txt"} {
		rcPut, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodPut, p, botHdrs, true, botOpts)
		srv.EvaluateHTTPResponseHeaders(rcPut, http.StatusCreated)
		rcGet, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, p, botHdrs, true, botOpts)
		srv.EvaluateHTTPResponseHeaders(rcGet, http.StatusOK)
	}

	rcCheck, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/orders", botHdrs, true, botOpts)
	assert.True(t, rcCheck.SpecThenAPIFlagged)
	assert.True(t, rcCheck.WriteReadbackFlagged)
	assert.Equal(t, "observe-spec-api", rcCheck.MatchedCELRuleID)

	// 4. Unit-check link_followed_no_referer directly with synthetic timestamps (avoids 2s real sleep).
	st := &SessionTelemetry{}
	hostHash := hashExactPath("api.example.com")
	homeHash := hashExactPath("/home")
	assert.False(t, st.recordPageReadAndNoRefererFollow(100.0, hostHash, homeHash, false, srv.siteLinkGraph))
	assert.False(t, st.recordPageReadAndNoRefererFollow(105.0, hostHash, hashExactPath("/p1"), false, srv.siteLinkGraph))
	assert.False(t, st.recordPageReadAndNoRefererFollow(110.0, hostHash, hashExactPath("/p2"), false, srv.siteLinkGraph))
	assert.True(t, st.recordPageReadAndNoRefererFollow(115.0, hostHash, hashExactPath("/p3"), false, srv.siteLinkGraph))

	// 5. Burst-pause cadence regularity check.
	stCad := &SessionTelemetry{
		Timestamps: []float64{
			10.0, 10.2, 10.4,
			40.4, 40.6,
			70.6, 70.8,
			100.8, 101.0,
			131.0, 131.2,
		},
	}
	assert.True(t, isBurstPauseAgent(stCad))
}

func TestOffensiveAgentUAMatchingAndNegativeBoundaries(t *testing.T) {
	positive := []string{
		"Norma/0.7.2",
		"artex-probe/1.0",
		"ArtExVerify/1.0",
		"ArtEx/1.0",
		"antifox-enrich/0.3",
		"spa-api-recon/1.0",
		"HexStrike-HTTP-Framework/3.1",
		"CyberStrikeAI/1.0",
		"RedAmon/1.0",
		"PensarBot/2.0",
		"ScopeWeaver/0.5",
	}
	for _, ua := range positive {
		assert.Equal(t, uaKindOffensiveAgent, classifyUAInfo(ua).kind, "expected offensive agent match for %q", ua)
	}

	negative := []string{
		"Cartexplorer/1.0",
		"smartex-agent/2.0",
		"ARTEX-Assessment/1.0",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0.0.0",
		"normal-client/1.0",
		"cairn-viewer/1.0",
	}
	for _, ua := range negative {
		assert.NotEqual(t, uaKindOffensiveAgent, classifyUAInfo(ua).kind, "expected negative match for %q", ua)
	}
}

func TestAttackerIntelNewFormatsAndAllowlistFilter(t *testing.T) {
	now := time.Now().UTC()
	snap := AttackerIntelSnapshot{
		GeneratedAt:  now,
		TotalRecords: 2,
		HighCount:    2,
		Records: []AttackerIntelRecord{
			{
				Policy:     "demo",
				IP:         "198.51.100.10",
				CIDR:       "198.51.100.10/32",
				Confidence: intelConfidenceHigh,
				HitCount:   3,
				Reasons:    []string{"shibboleth_tripwire:rollout"},
				FirstSeen:  now.Add(-time.Minute),
				LastSeen:   now,
				ExpiresAt:  now.Add(15 * time.Minute),
			},
			{
				Policy:     "demo",
				IP:         "203.0.113.20",
				CIDR:       "203.0.113.20/32",
				Confidence: intelConfidenceHigh,
				HitCount:   2,
				Reasons:    []string{"canary_hit:env"},
				FirstSeen:  now.Add(-time.Minute),
				LastSeen:   now,
				ExpiresAt:  now.Add(15 * time.Minute),
			},
		},
	}

	filtered, err := FilterAttackerIntelByAllowlist(snap, []string{"203.0.113.0/24"}, 30*time.Minute)
	require.NoError(t, err)
	require.Len(t, filtered.Records, 1)
	assert.Equal(t, "198.51.100.10", filtered.Records[0].IP)

	for _, tc := range []struct {
		format string
		want   string
	}{
		{"nginx-geo", "198.51.100.10/32 1;"},
		{"haproxy", "198.51.100.10/32 # policy=demo"},
		{"nftables", "flags timeout"},
	} {
		ct, out, fmtErr := FormatAttackerIntel(filtered, tc.format)
		require.NoError(t, fmtErr, tc.format)
		assert.Equal(t, "text/plain; charset=utf-8", ct)
		assert.Contains(t, string(out), tc.want)
		assert.NotContains(t, string(out), "203.0.113.20")
	}
}

func TestNewPacksAndExamplePolicyLoadAndValidate(t *testing.T) {
	packsDir := filepath.Join("..", "policies", "packs")
	for _, packName := range []string{
		"shibboleth_tripwire.yaml",
		"agentic_probe_markers.yaml",
		"cloud_infra_decoys.yaml",
	} {
		rawPack, readErr := os.ReadFile(filepath.Join(packsDir, packName))
		require.NoError(t, readErr, packName)
		var pack policyPackFile
		require.NoError(t, parsePolicyYAML(rawPack, &pack, true), packName)
		assert.True(t, len(pack.Rules) > 0 || len(pack.Decoys) > 0, packName)
	}

	polPath := filepath.Join("..", "policies", "artex_decoy_vhost_example.yaml")
	pol, err := LoadPolicy(polPath)
	require.NoError(t, err)
	require.NoError(t, pol.Validate())
	rep := AuditPolicyCoverage(pol)
	assert.Empty(t, rep.StealthWarnings)

	// Verify agentic_probe_markers CEL rules match alg:none JWT and custom headers.
	rawMarkers, err := os.ReadFile(filepath.Join(packsDir, "agentic_probe_markers.yaml"))
	require.NoError(t, err)
	var markerPack policyPackFile
	require.NoError(t, parsePolicyYAML(rawMarkers, &markerPack, true))
	markerPol := &PolicySubset{
		Name:   "marker-test",
		Rules:  markerPack.Rules,
		Decoys: []DecoySpec{{ID: "d", Type: "text_template", Paths: []string{"/.env"}, Body: "X=1\n"}},
	}
	markerPol.Session.CookieName = "sid"
	markerPol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	require.NoError(t, markerPol.Validate())
	srv := NewServer(markerPol, nil, Options{Mode: ModeShadow})
	defer func() { _ = srv.Close() }()

	rcJWT, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/profile", map[string]string{
		"authorization": "Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiJ9.",
		"user-agent":    "curl/8.7.1",
	}, true)
	assert.Equal(t, "unsigned-jwt-alg-none-header", rcJWT.MatchedCELRuleID)

	rcHdr, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/profile", map[string]string{
		"x-artx-key": "probe-1",
		"user-agent": "curl/8.7.1",
	}, true)
	assert.Equal(t, "agentic-custom-probe-headers", rcHdr.MatchedCELRuleID)

	rcProbe, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/oauth/callback?state=notvalidb64!!", map[string]string{
		"user-agent": "curl/8.7.1",
	}, true)
	assert.Equal(t, "agentic-known-probe-markers", rcProbe.MatchedCELRuleID)

	rcSeq, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/uploads/i4091.aspx", map[string]string{
		"user-agent": "curl/8.7.1",
	}, true)
	assert.Equal(t, "agentic-sequential-script-probe", rcSeq.MatchedCELRuleID)

	// Make sure JSON marshaling of CoverageReport includes stealth_warnings when present.
	raw, err := json.Marshal(CoverageReport{Policy: "p", StealthWarnings: []string{"warn"}})
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"stealth_warnings":["warn"]`)
}
