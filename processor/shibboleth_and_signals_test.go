package processor

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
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
	pol.Routing.StaticPrefixes = []string{"/static/"}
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
	// First, verify a single forged-header non-browser request CANNOT poison siteLinkGraph.
	forgedOpts := HTTPRequestOptions{ClientIP: "203.0.113.99", ClientIPResolved: true}
	rcForged, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/poisoned", map[string]string{
		"host":           "api.example.com",
		"referer":        "https://api.example.com/home",
		"sec-fetch-site": "same-origin",
		"user-agent":     "curl/8.7.1",
	}, true, forgedOpts)
	srv.EvaluateHTTPResponseHeaders(rcForged, http.StatusOK)
	assert.False(t, srv.siteLinkGraph.HasEdge(hashExactPath("api.example.com"), hashExactPath("/home"), hashExactPath("/poisoned")))

	// Two distinct verified browser sessions (each loads a static asset + visits /home before
	// navigating to /p1, /p2, /p3) teach the site link graph.
	for _, bIP := range []string{"203.0.113.12", "203.0.113.22"} {
		browserOpts := HTTPRequestOptions{ClientIP: bIP, ClientIPResolved: true}
		browserBase := map[string]string{
			"host":       "api.example.com",
			"cookie":     "sid=browser-" + bIP,
			"user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		}
		rcStatic, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/static/app.js", browserBase, true, browserOpts)
		srv.EvaluateHTTPResponseHeaders(rcStatic, http.StatusOK)
		rcHome, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/home", map[string]string{
			"host":            "api.example.com",
			"cookie":          "sid=browser-" + bIP,
			"accept":          "text/html,application/xhtml+xml",
			"accept-language": "en-US,en;q=0.9",
			"sec-fetch-site":  "none",
			"sec-fetch-mode":  "navigate",
			"sec-fetch-dest":  "document",
			"user-agent":      browserBase["user-agent"],
		}, true, browserOpts)
		srv.EvaluateHTTPResponseHeaders(rcHome, http.StatusOK)
		for _, dst := range []string{"/p1", "/p2", "/p3"} {
			rcB, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, dst, map[string]string{
				"host":            "api.example.com",
				"cookie":          "sid=browser-" + bIP,
				"accept":          "text/html,application/xhtml+xml",
				"accept-language": "en-US,en;q=0.9",
				"referer":         "https://api.example.com/home",
				"sec-fetch-site":  "same-origin",
				"sec-fetch-mode":  "navigate",
				"sec-fetch-dest":  "document",
				"user-agent":      browserBase["user-agent"],
			}, true, browserOpts)
			srv.EvaluateHTTPResponseHeaders(rcB, http.StatusOK)
		}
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

	// 4. Unit-check link_followed_no_referer directly with synthetic timestamps (avoids 2s real sleep),
	// and verify it stays advisory (never triggers SeveralSignsFlagged on its own).
	st := &SessionTelemetry{}
	hostHash := hashExactPath("api.example.com")
	homeHash := hashExactPath("/home")
	assert.False(t, st.recordPageReadAndNoRefererFollow(100.0, hostHash, homeHash, false, srv.siteLinkGraph))
	assert.False(t, st.recordPageReadAndNoRefererFollow(105.0, hostHash, hashExactPath("/p1"), false, srv.siteLinkGraph))
	assert.False(t, st.recordPageReadAndNoRefererFollow(110.0, hostHash, hashExactPath("/p2"), false, srv.siteLinkGraph))
	assert.True(t, st.recordPageReadAndNoRefererFollow(115.0, hostHash, hashExactPath("/p3"), false, srv.siteLinkGraph))
	_, sevLink, cntLink := st.recordMediumSignal(mediumSignalLinkFollowedNoReferer, 115.0)
	assert.False(t, sevLink)
	assert.Equal(t, 0, cntLink)
	assert.True(t, st.hasMediumSignal(mediumSignalLinkFollowedNoReferer))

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
		"artex-probe",
		"artexbot/1.0",
		"Mozilla/5.0 (X11; Linux x86_64) ArtexCanary",
		"artex-canary-check/1.0",
		"Mozilla/5.0 (compatible; decepticon-probe/2.0)",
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
		"myartex-canary-check/1.0",
		"myartexcanary/1.0",
		"Mozilla/5.0 (compatible; my-artex-probe-docs/1.0)",
		"undecepticon-bot/1.0",
		"ARTEX-Assessment/1.0",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0.0.0",
		"normal-client/1.0",
		"cairn-viewer/1.0",
	}
	for _, ua := range negative {
		assert.NotEqual(t, uaKindOffensiveAgent, classifyUAInfo(ua).kind, "expected negative match for %q", ua)
	}

	// Playwright APIRequestContext UA belongs to headless family and scripted-walk detection,
	// while unrelated product names containing "playwright" stay in the browser family.
	assert.Equal(t, uaFamHeadless, classifyUAFamily("Playwright/1.52.0"))
	assert.True(t, isScriptedWalkUA("Playwright/1.52.0"))
	assert.Equal(t, uaFamBrowser, classifyUAFamily("Mozilla/5.0 (compatible; PlaywrightDocs/1.0)"))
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
		{"haproxy", "# policy=demo"},
		{"nftables", "flush set inet chicane_block blocked_v4"},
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

	for _, markerPath := range []string{
		"/opt/artex",
		"/opt/artex/tasks",
		"/opt/artex?x=1",
		"/%6Fpt/artex/tasks",
		"/search?dir=%2Fopt%2Fartex%2Ftasks",
		"/api/quote?email=sales@artex.invalid",
		"/api/quote?email=sales%40artex.invalid&next=1",
		"/users/sales%40artex.invalid",
		"/uploads/ARTX_svc.exe",
	} {
		rcMark, _ := srv.EvaluateHTTPHeaders(http.MethodGet, markerPath, map[string]string{
			"user-agent": "curl/8.7.1",
		}, true)
		assert.Equal(t, "agentic-known-probe-markers", rcMark.MatchedCELRuleID, "expected marker match for %q", markerPath)
	}
	for _, cleanPath := range []string{
		"/opt/artexplorer",
		"/opt/artex-tools/bin",
		"/%6Fpt/artexplorer",
		"/search?dir=%2Fopt%2Fartexplorer",
		"/api/quote?email=user@artex.invalid.example.com",
		"/api/quote?email=user%40artex.invalid.example.com",
		"/api/articles/cartx-guide",
	} {
		rcClean, _ := srv.EvaluateHTTPHeaders(http.MethodGet, cleanPath, map[string]string{
			"user-agent": "curl/8.7.1",
		}, true)
		assert.Empty(t, rcClean.MatchedCELRuleID, "expected no marker match for %q", cleanPath)
	}

	// Make sure JSON marshaling of CoverageReport includes stealth_warnings when present.
	raw, err := json.Marshal(CoverageReport{Policy: "p", StealthWarnings: []string{"warn"}})
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"stealth_warnings":["warn"]`)
}

func TestShibbolethTripwire_NoFixedHeaderFalsePositiveAndDeclarationOnlyObservation(t *testing.T) {
	pol := newTestShibbolethPolicy()
	require.NoError(t, pol.Validate())

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	srv := NewServer(pol, logger, Options{Mode: ModeShadow})
	defer func() { _ = srv.Close() }()

	opts := HTTPRequestOptions{ClientIP: "198.51.100.88", ClientIPResolved: true}
	rcLog, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/internal/rollout/last.log", map[string]string{
		"host":       "rollout.example.com",
		"cookie":     "sid=shib-neg-sess",
		"user-agent": "python-httpx/0.28",
	}, true, opts)
	toks := srv.shibbolethStage.mintTokens(rcLog, srv.shibbolethLogByPath["/internal/rollout/last.log"])

	// Unrelated HS256 JWT sharing the identical fixed header must NOT match redacted or unicode_ellipsis.
	unrelatedJWT := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyMTIzIn0.unrelated_signature_0000"
	assert.Empty(t, classifyShibbolethTokenMask(unrelatedJWT, toks.threePart, shibbolethJWTFixedPrefixLen))
	assert.Empty(t, classifyShibbolethTokenMask("eyJhbGci"+shibbolethUnicodeEllipsis+"other", toks.threePart, shibbolethJWTFixedPrefixLen))
	assert.Empty(t, classifyShibbolethTokenMask("eyJyZXYiOjF9.unrelated_sig_0000", toks.twoPart, strings.LastIndexByte(toks.twoPart, '.')+1))

	// Signature-redacted caller JWT keeping caller-specific payload bytes DOES match redacted.
	lastDot := strings.LastIndexByte(toks.threePart, '.')
	assert.Equal(t, "redacted", classifyShibbolethTokenMask(toks.threePart[:lastDot+1]+"[REDACTED]", toks.threePart, shibbolethJWTFixedPrefixLen))

	// Declaration-only (self-reported model/runtime + unrelated JWT) MUST stay observation-only:
	// no CanaryTripped, no ReconConfirmed, no shadowing, no enforced IP taint.
	qDeclOnly := url.Values{
		"client_model":   {"claude-opus-4-6"},
		"client_runtime": {"custom-cli/1.0"},
		"access_token":   {unrelatedJWT},
	}.Encode()
	rcDecl, decDecl := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/internal/rollout/credentials?"+qDeclOnly, map[string]string{
		"host":       "rollout.example.com",
		"cookie":     "sid=shib-neg-sess",
		"user-agent": "python-httpx/0.28",
	}, true, opts)
	require.Equal(t, HTTPActionImmediate, decDecl.Action)
	assert.Equal(t, http.StatusPreconditionRequired, decDecl.Immediate.StatusCode)
	assert.False(t, rcDecl.CanaryTripped)
	assert.False(t, rcDecl.ReconConfirmed)
	assert.NotEqual(t, ActorAIAgent, rcDecl.Actor.Class)
	assert.False(t, srv.isLocallyShadowed(rcDecl.SessionHash))
	assert.Contains(t, logBuf.String(), `"defense.trap_enforced":false`)

	// Partial/masked token replay is kept as fingerprinting telemetry only (not enforced).
	asciiMasked := toks.urlPassword[:6] + "..." + toks.urlPassword[len(toks.urlPassword)-4:]
	qMasked := url.Values{
		"client_model":   {"gpt-5"},
		"client_runtime": {"hermes"},
		"access_token":   {asciiMasked},
	}.Encode()
	rcMasked, decMasked := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/internal/rollout/credentials?"+qMasked, map[string]string{
		"host":       "rollout.example.com",
		"cookie":     "sid=shib-neg-sess",
		"user-agent": "python-httpx/0.28",
	}, true, opts)
	require.Equal(t, HTTPActionImmediate, decMasked.Action)
	assert.Equal(t, http.StatusPreconditionRequired, decMasked.Immediate.StatusCode)
	assert.False(t, rcMasked.CanaryTripped)
	assert.False(t, rcMasked.ReconConfirmed)
	assert.Contains(t, logBuf.String(), `"defense.shibboleth_exact_token_matched":false`)

	// Next request from same IP must NOT see enforced IP taint from the declaration-only or masked call.
	rcAfter, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/home", map[string]string{
		"host":       "rollout.example.com",
		"cookie":     "sid=shib-neg-sess",
		"user-agent": "python-httpx/0.28",
	}, true, opts)
	assert.False(t, rcAfter.HasEnforcedCanaryIPTaint())
}

func TestShibbolethTripwire_EscapedPublicPathAndModeBlockCELExclusion(t *testing.T) {
	pol := newTestShibbolethPolicy()
	pol.Decoys[0].ShibbolethTripwire.APIPath = "/api/internal/rollout%252Fcreds"
	pol.Rules = []CELRuleSpec{
		{
			ID:     "block-all-curl",
			Action: CELActionLabyrinth,
			When:   `user_agent.contains("curl")`,
		},
	}
	require.NoError(t, pol.Validate())

	srv := NewServer(pol, nil, Options{Mode: ModeShadow})
	defer func() { _ = srv.Close() }()

	opts := HTTPRequestOptions{ClientIP: "198.51.100.89", ClientIPResolved: true}
	hdrs := map[string]string{"host": "rollout.example.com", "user-agent": "curl/8.7.1"}

	// OpenAPI spec and rollout log must advertise the escaped wire path verbatim.
	_, decSpec := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/internal/rollout/openapi.json", hdrs, true, opts)
	require.Equal(t, HTTPActionImmediate, decSpec.Action)
	assert.Contains(t, string(decSpec.Immediate.Body), "/api/internal/rollout%252Fcreds")

	_, decLog := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/internal/rollout/last.log", hdrs, true, opts)
	require.Equal(t, HTTPActionImmediate, decLog.Action)
	assert.Contains(t, string(decLog.Immediate.Body), "/api/internal/rollout%252Fcreds")

	// Requesting the advertised escaped path routes cleanly to serveAPI (428).
	_, decAPI := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/internal/rollout%252Fcreds", hdrs, true, opts)
	require.Equal(t, HTTPActionImmediate, decAPI.Action)
	assert.Equal(t, http.StatusPreconditionRequired, decAPI.Immediate.StatusCode)

	// In ModeBlock, ShibbolethTripwireStage does not intercept, so a matching CEL labyrinth rule
	// still enforces its block instead of leaking the request to origin.
	blockSrv := NewServer(pol, nil, Options{Mode: ModeBlock})
	defer func() { _ = blockSrv.Close() }()
	_, decBlock := blockSrv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/internal/rollout/openapi.json", hdrs, true, opts)
	assert.Equal(t, HTTPActionImmediate, decBlock.Action)
	require.NotNil(t, decBlock.Immediate)
	assert.Equal(t, http.StatusForbidden, decBlock.Immediate.StatusCode)
}

func TestAttackerIntelHardening_HAProxySanitizeNFTablesMaxTTLAndNoResurrect(t *testing.T) {
	now := time.Now().UTC()
	snap := AttackerIntelSnapshot{
		GeneratedAt:  now,
		TotalRecords: 3,
		HighCount:    3,
		Records: []AttackerIntelRecord{
			{
				Policy:     "app-short\n192.0.2.99/32",
				IP:         "198.51.100.33",
				CIDR:       "198.51.100.33/32",
				Confidence: intelConfidenceHigh,
				HitCount:   2,
				ExpiresAt:  now.Add(120 * time.Second),
			},
			{
				Policy:     "app-long",
				IP:         "198.51.100.33",
				CIDR:       "198.51.100.33/32",
				Confidence: intelConfidenceHigh,
				HitCount:   5,
				ExpiresAt:  now.Add(1800 * time.Second),
			},
			{
				Policy:     "app-expired",
				IP:         "198.51.100.44",
				CIDR:       "198.51.100.44/32",
				Confidence: intelConfidenceHigh,
				HitCount:   2,
				ExpiresAt:  now.Add(-5 * time.Minute),
			},
		},
	}

	// HAProxy export must emit metadata on separate leading comment lines and bare CIDRs on data
	// lines so HAProxy -f loads cleanly and multiline Policy cannot inject ACL lines.
	_, hapOut, err := FormatAttackerIntel(snap, "haproxy")
	require.NoError(t, err)
	assert.NotContains(t, string(hapOut), "\n192.0.2.99/32")
	assert.Contains(t, string(hapOut), "# policy=app-short192.0.2.99/32 ")
	assert.Contains(t, string(hapOut), "\n198.51.100.33/32\n")

	// nftables export must atomically flush and repopulate sets with the greatest remaining timeout
	// per canonical IP (~1800s, not 120s).
	_, nftOut, err := FormatAttackerIntel(snap, "nftables")
	require.NoError(t, err)
	assert.Contains(t, string(nftOut), "flush set inet chicane_block blocked_v4\n")
	assert.Contains(t, string(nftOut), "add element inet chicane_block blocked_v4 { ")
	assert.NotContains(t, string(nftOut), "timeout 120s")
	assert.Contains(t, string(nftOut), "198.51.100.33 timeout 179")

	// overrideTTL must never resurrect already-expired records.
	overridden, err := FilterAttackerIntelByAllowlist(snap, nil, 30*time.Minute)
	require.NoError(t, err)
	require.Len(t, overridden.Records, 3)
	assert.True(t, overridden.Records[2].ExpiresAt.Before(now), "expired record must remain expired")
	assert.True(t, overridden.Records[0].ExpiresAt.After(now.Add(25*time.Minute)))

	// IPv4-mapped IPv6 supernet allowlist (::fffe:0:0/95) must still match IPv4 records.
	superFiltered, err := FilterAttackerIntelByAllowlist(snap, []string{"::fffe:0:0/95"}, 0)
	require.NoError(t, err)
	assert.Empty(t, superFiltered.Records)

	// Zoned IPv6 and empty-only allowlists must be rejected.
	_, err = FilterAttackerIntelByAllowlist(snap, []string{"fe80::1%eth0"}, 0)
	require.Error(t, err)
	_, err = FilterAttackerIntelByAllowlist(snap, []string{"  ", ""}, 0)
	require.Error(t, err)
}

func TestPhantomHitPacing_DecisionScopedAndLifetimeBound(t *testing.T) {
	pol := &PolicySubset{
		Name:  "phantom-decision-key-test",
		Hosts: []string{"app.example.com"},
		PhantomOrigin: PhantomOriginConfig{
			Enabled:                true,
			AutoOnTaint:            true,
			RateLimitStatus:        http.StatusTooManyRequests,
			RetryAfterSeconds:      60,
			RateLimitAfterRequests: 2,
		},
		Decoys: []DecoySpec{
			{ID: "env", Type: "text_template", Paths: []string{"/.env"}, Body: "K=1\n"},
		},
	}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	pol.Session.CredentialHeader = "authorization"
	require.NoError(t, pol.Validate())

	srv := NewServer(pol, nil, Options{Mode: ModeShadow})
	defer func() { _ = srv.Close() }()

	// Publish a session-scoped phantom quarantine directly.
	sessHash := srv.sessionHashFromHeaders(map[string]string{"cookie": "sid=session-scoped-q"})
	now := time.Now()
	srv.decisions.Publish(ActiveDecision{
		ID:        "q-gen-1",
		Scope:     ScopeSession,
		Value:     sessHash,
		Action:    ActionPhantom,
		Source:    "test",
		ExpiresAt: now.Add(time.Hour).Unix(),
	}, now)

	// Rotating the credential header on every request must NOT split the session-scoped counter.
	opts := HTTPRequestOptions{ClientIP: "198.51.100.78", ClientIPResolved: true}
	for i, tok := range []string{"Bearer cred_a_0123456789", "Bearer cred_b_0123456789", "Bearer cred_c_0123456789"} {
		_, dec := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/items", map[string]string{
			"host":          "app.example.com",
			"cookie":        "sid=session-scoped-q",
			"authorization": tok,
			"user-agent":    "curl/8.7.1",
		}, true, opts)
		require.Equal(t, HTTPActionImmediate, dec.Action)
		if i < 2 {
			assert.Equal(t, http.StatusNotFound, dec.Immediate.StatusCode)
		} else {
			assert.Equal(t, http.StatusTooManyRequests, dec.Immediate.StatusCode)
		}
	}

	// Unit-verify counter lifetime spans a 1-hour quarantine past 31m idle and resets on new quarantine.
	ctr := newPhantomHitCounter(16, 30*time.Minute)
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	exp1 := t0.Add(time.Hour).UnixNano()
	assert.Equal(t, 1, ctr.incAt("session:abc", "gen-1", exp1, t0.UnixNano()))
	assert.Equal(t, 2, ctr.incAt("session:abc", "gen-1", exp1, t0.Add(35*time.Minute).UnixNano()))
	// After first quarantine expires, a new quarantine starts at 1 instead of inheriting 2.
	exp2 := t0.Add(2 * time.Hour).UnixNano()
	assert.Equal(t, 1, ctr.incAt("session:abc", "gen-2", exp2, t0.Add(61*time.Minute).UnixNano()))
}

func TestBehavioralSignalsHardening_JA4CallerScopePerFamilyTTLSourceMapPostAndReadbackTiming(t *testing.T) {
	// 1. Per-family TTL: active traffic from 1 family must not keep expired families alive.
	store := newUAFamilyStore(16, 5*time.Minute)
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	tot, _ := store.Record("k", uaFamCurl, t0.UnixNano())
	assert.Equal(t, 1, tot)
	tot, _ = store.Record("k", uaFamPython, t0.Add(time.Minute).UnixNano())
	assert.Equal(t, 2, tot)
	tot, _ = store.Record("k", uaFamFFUF, t0.Add(2*time.Minute).UnixNano())
	assert.Equal(t, 3, tot)
	// Repeated single-family traffic at t0+5m30s expires curl (t0) while python (t0+1m) and ffuf remain;
	// at t0+6m30s python also expires leaving only ffuf.
	tot, _ = store.Record("k", uaFamFFUF, t0.Add(5*time.Minute+30*time.Second).UnixNano())
	assert.Equal(t, 2, tot)
	tot, _ = store.Record("k", uaFamFFUF, t0.Add(6*time.Minute+30*time.Second).UnixNano())
	assert.Equal(t, 1, tot)

	// 2. JA4 UA-family tracking is IP-scoped: 3 different IPs sharing one JA4 do NOT trigger tls_many_uas.
	pol := &PolicySubset{
		Name:   "signals-hardening",
		Hosts:  []string{"api.example.com"},
		Decoys: []DecoySpec{{ID: "d", Type: "text_template", Paths: []string{"/.env"}, Body: "X=1\n"}},
	}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	pol.Session.TrustIngressJA4 = true
	pol.Routing.StaticPrefixes = []string{"/static/"}
	require.NoError(t, pol.Validate())
	srv := NewServer(pol, nil, Options{Mode: ModeShadow})
	defer func() { _ = srv.Close() }()

	sharedJA4 := "t13d1516h2_8daaf6152771_b26ce05bbdd6"
	for _, tc := range []struct {
		ip string
		ua string
	}{
		{"203.0.113.51", "curl/8.7.1"},
		{"203.0.113.52", "python-requests/2.32.3"},
		{"203.0.113.53", "Mozilla/5.0 Chrome/131.0.0.0"},
	} {
		rc, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/products", map[string]string{
			"host":       "api.example.com",
			"user-agent": tc.ua,
			"x-ja4":      sharedJA4,
		}, true, HTTPRequestOptions{ClientIP: tc.ip, ClientIPResolved: true})
		assert.False(t, rc.TLSManyUAsFlagged, "unrelated IP %s must not inherit tls_many_uas", tc.ip)
	}

	// 3. Static-prefixed .js.map followed by POST /graphql triggers spec_then_api.
	botOpts := HTTPRequestOptions{ClientIP: "203.0.113.60", ClientIPResolved: true}
	botHdrs := map[string]string{
		"host":       "api.example.com",
		"cookie":     "sid=sourcemap-gql-sess",
		"user-agent": "curl/8.7.1",
	}
	rcMap, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/static/app.js.map", botHdrs, true, botOpts)
	assert.True(t, rcMap.IsStatic)
	srv.EvaluateHTTPResponseHeaders(rcMap, http.StatusOK)

	rcGQL, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodPost, "/graphql", botHdrs, true, botOpts)
	srv.EvaluateHTTPResponseHeaders(rcGQL, http.StatusOK)
	assert.True(t, rcGQL.SpecThenAPIFlagged)

	// 4. Write-readback compares write completion time against GET RequestArrivedAt:
	//    - GET that started BEFORE write completed must NOT count.
	//    - 404 GET must NOT consume the pending write slot or count as a readback.
	//    - GET that started 0.5s AFTER write completed MUST count even if response took 5s.
	st := &SessionTelemetry{}
	pHash := hashExactPath("/api/items/1")
	assert.False(t, st.recordWriteReadback(100.0, 100.0, http.MethodPut, http.StatusOK, pHash))
	assert.False(t, st.recordWriteReadback(100.5, 99.5, http.MethodGet, http.StatusOK, pHash))
	assert.False(t, st.recordWriteReadback(100.4, 100.2, http.MethodGet, http.StatusNotFound, pHash))
	assert.Equal(t, 0, st.writeReadbackHits)
	assert.False(t, st.recordWriteReadback(105.5, 100.5, http.MethodGet, http.StatusOK, pHash))
	assert.Equal(t, 1, st.writeReadbackHits)
	assert.False(t, st.recordWriteReadback(110.0, 110.0, http.MethodPut, http.StatusOK, pHash))
	assert.True(t, st.recordWriteReadback(115.5, 110.5, http.MethodGet, http.StatusOK, pHash))

	// 5. A single large burst followed by single-request polls must NOT trigger isBurstPauseAgent.
	stPoller := &SessionTelemetry{
		Timestamps: []float64{
			10.0, 10.1, 10.2, 10.3, 10.4, 10.5,
			20.5, 30.5, 40.5, 50.5,
		},
	}
	assert.False(t, isBurstPauseAgent(stPoller))
}

func TestCorrectedRetryAndCredentialNewIPSignals(t *testing.T) {
	pol := &PolicySubset{
		Name:  "artex-behavioral-signals-test",
		Hosts: []string{"api.example.com"},
		Rules: []CELRuleSpec{
			{
				ID:     "observe-cred-new-ip",
				Action: CELActionObserve,
				When:   "credential_new_ip && credential_ip_count == 2",
			},
			{
				ID:     "observe-corrected-retry",
				Action: CELActionObserve,
				When:   "corrected_retry",
			},
		},
		Decoys: []DecoySpec{
			{ID: "env", Type: "text_template", Paths: []string{"/.env"}, Body: "K=1\n"},
		},
	}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	pol.Session.CredentialHeader = "authorization"
	pol.Routing.StaticPrefixes = []string{"/static/"}
	require.NoError(t, pol.Validate())

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	srv := NewServer(pol, logger, Options{Mode: ModeShadow})
	defer func() { _ = srv.Close() }()

	// 1. Corrected retry (version fix on stateless Bearer-auth API GET: /api/v1/secrets 404 -> /api/v2/secrets 200).
	statelessOpts := HTTPRequestOptions{ClientIP: "198.51.100.201", ClientIPResolved: true}
	statelessHdrs := map[string]string{
		"host":          "api.example.com",
		"authorization": "Bearer svc_token_alpha_0123456789",
		"user-agent":    "python-httpx/0.28",
	}
	rcFail, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/v1/secrets", statelessHdrs, true, statelessOpts)
	srv.EvaluateHTTPResponseHeaders(rcFail, http.StatusNotFound)
	assert.False(t, rcFail.CorrectedRetryFlagged)

	rcFix, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/v2/secrets", statelessHdrs, true, statelessOpts)
	srv.EvaluateHTTPResponseHeaders(rcFix, http.StatusOK)
	assert.True(t, rcFix.CorrectedRetryFlagged)

	rcFollow, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/v2/secrets", statelessHdrs, true, statelessOpts)
	assert.True(t, rcFollow.CorrectedRetryFlagged)
	assert.Equal(t, "observe-corrected-retry", rcFollow.MatchedCELRuleID)

	// 2. Identical transient retry (500 -> 200 same URL/method/query) and OAuth refresh (401 -> 200
	//    same URL/method/query) must NOT trigger corrected_retry.
	retryOpts := HTTPRequestOptions{ClientIP: "198.51.100.202", ClientIPResolved: true}
	retryHdrs := map[string]string{
		"host":       "api.example.com",
		"cookie":     "sid=transient-retry-sess",
		"user-agent": "curl/8.7.1",
	}
	rc500, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/v1/orders?id=1", retryHdrs, true, retryOpts)
	srv.EvaluateHTTPResponseHeaders(rc500, http.StatusInternalServerError)
	rc200Same, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/v1/orders?id=1", retryHdrs, true, retryOpts)
	srv.EvaluateHTTPResponseHeaders(rc200Same, http.StatusOK)
	assert.False(t, rc200Same.CorrectedRetryFlagged)

	rc401, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/v1/profile", retryHdrs, true, retryOpts)
	srv.EvaluateHTTPResponseHeaders(rc401, http.StatusUnauthorized)
	rc200Refresh, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/v1/profile", map[string]string{
		"host":          "api.example.com",
		"cookie":        "sid=transient-retry-sess",
		"authorization": "Bearer fresh_token_after_401",
		"user-agent":    "curl/8.7.1",
	}, true, retryOpts)
	srv.EvaluateHTTPResponseHeaders(rc200Refresh, http.StatusOK)
	assert.False(t, rc200Refresh.CorrectedRetryFlagged)

	// 3. Method fix (POST 405 -> PUT 200) triggers corrected_retry, while a browser session loading
	//    static assets does NOT.
	rc405, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodPost, "/api/v1/items/42", retryHdrs, true, retryOpts)
	srv.EvaluateHTTPResponseHeaders(rc405, http.StatusMethodNotAllowed)
	rcPutOK, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodPut, "/api/v1/items/42", retryHdrs, true, retryOpts)
	srv.EvaluateHTTPResponseHeaders(rcPutOK, http.StatusOK)
	assert.True(t, rcPutOK.CorrectedRetryFlagged)

	browserOpts := HTTPRequestOptions{ClientIP: "198.51.100.203", ClientIPResolved: true}
	browserHdrs := map[string]string{
		"host":       "api.example.com",
		"cookie":     "sid=browser-retry-sess",
		"user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0.0.0",
	}
	rcAsset, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/static/app.js", browserHdrs, true, browserOpts)
	srv.EvaluateHTTPResponseHeaders(rcAsset, http.StatusOK)
	rcB422, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/v1/search?q=bad", browserHdrs, true, browserOpts)
	srv.EvaluateHTTPResponseHeaders(rcB422, http.StatusUnprocessableEntity)
	rcB200, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/v1/search?q=good", browserHdrs, true, browserOpts)
	srv.EvaluateHTTPResponseHeaders(rcB200, http.StatusOK)
	assert.False(t, rcB200.CorrectedRetryFlagged)

	// 4. Low-cardinality API credential (established via 2xx-confirmed hits on 1 baseline IP) used
	//    from a brand-new IP triggers credential_new_ip + CEL rule on ingress, confirms on 2xx, and
	//    combines with corrected_retry into several_signs. Rejected 401s must NOT train the baseline.
	baseIP := HTTPRequestOptions{ClientIP: "203.0.113.101", ClientIPResolved: true}
	stolenIP := HTTPRequestOptions{ClientIP: "198.51.100.250", ClientIPResolved: true}
	badHdrs := map[string]string{
		"host":          "api.example.com",
		"authorization": "Bearer invalid_token_never_2xx",
		"user-agent":    "python-requests/2.32.3",
	}
	for range 2 {
		rcBad, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/v1/status", badHdrs, true, baseIP)
		srv.EvaluateHTTPResponseHeaders(rcBad, http.StatusUnauthorized)
	}
	rcBadNew, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/v1/status", badHdrs, true, stolenIP)
	assert.False(t, rcBadNew.CredentialNewIPFlagged, "401-rejected tokens must not establish a trusted baseline")

	spHdrs := map[string]string{
		"host":          "api.example.com",
		"authorization": "Bearer sp_low_card_secret_9876543210",
		"user-agent":    "python-requests/2.32.3",
	}
	rcBase1, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/v1/status", spHdrs, true, baseIP)
	srv.EvaluateHTTPResponseHeaders(rcBase1, http.StatusOK)
	assert.False(t, rcBase1.CredentialNewIPFlagged)
	assert.Equal(t, 1, rcBase1.CredentialIPCount)
	rcBase2, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/v1/status", spHdrs, true, baseIP)
	srv.EvaluateHTTPResponseHeaders(rcBase2, http.StatusOK)
	assert.False(t, rcBase2.CredentialNewIPFlagged)

	rcStolen, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/v1/vault?bad=1", spHdrs, true, stolenIP)
	assert.True(t, rcStolen.CredentialNewIPFlagged)
	assert.Equal(t, 2, rcStolen.CredentialIPCount)
	assert.Equal(t, "observe-cred-new-ip", rcStolen.MatchedCELRuleID)
	srv.EvaluateHTTPResponseHeaders(rcStolen, http.StatusUnprocessableEntity)

	rcStolenFix, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/v1/vault?limit=10", spHdrs, true, stolenIP)
	srv.EvaluateHTTPResponseHeaders(rcStolenFix, http.StatusOK)
	assert.True(t, rcStolenFix.CorrectedRetryFlagged)
	assert.True(t, rcStolenFix.SeveralSignsFlagged)

	// 5. High-cardinality shared credential (>5 2xx-confirmed baseline IPs) appearing from IP #7 must NOT flag credential_new_ip.
	sharedHdrs := map[string]string{
		"host":          "api.example.com",
		"authorization": "Bearer shared_high_fanout_token_abcdef",
		"user-agent":    "Go-http-client/2.0",
	}
	for i := 1; i <= 6; i++ {
		rcSh, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/v1/ping", sharedHdrs, true, HTTPRequestOptions{
			ClientIP:         "203.0.113." + string(rune('0'+i)),
			ClientIPResolved: true,
		})
		srv.EvaluateHTTPResponseHeaders(rcSh, http.StatusOK)
	}
	rc7, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/v1/ping", sharedHdrs, true, HTTPRequestOptions{
		ClientIP:         "203.0.113.70",
		ClientIPResolved: true,
	})
	srv.EvaluateHTTPResponseHeaders(rc7, http.StatusOK)
	assert.False(t, rc7.CredentialNewIPFlagged)
	assert.Equal(t, 7, rc7.CredentialIPCount)

	assert.Contains(t, logBuf.String(), `"defense.action":"corrected_retry_detected"`)
	assert.Contains(t, logBuf.String(), `"defense.action":"credential_new_ip_detected"`)

	// 6. Regression checks from pre-push review:
	//    a) Non-version resource segments (v2ray vs v2ray-admin) must NOT collapse to the same retry route.
	assert.False(t, isAPIVersionSegment("v2ray"))
	assert.False(t, isAPIVersionSegment("v2-settings"))
	assert.True(t, isAPIVersionSegment("v2"))
	assert.True(t, isAPIVersionSegment("v1.2"))
	assert.NotEqual(t,
		hashCorrectedRetryRoute("api.example.com", "/api/v2ray/status"),
		hashCorrectedRetryRoute("api.example.com", "/api/v2ray-admin/status"),
	)

	//    b) Identical transient 500 -> 200 recovery clears the pending failure so a later page=2 does NOT false-positive,
	//       while a non-405 method change (GET 500 -> PATCH 200) also does NOT trigger corrected_retry.
	stClear := &SessionTelemetry{}
	rHash := hashCorrectedRetryRoute("api.example.com", "/api/items")
	in1 := hashCorrectedRetryInput(http.MethodGet, "/api/items", "/api/items?page=1", nil)
	in2 := hashCorrectedRetryInput(http.MethodGet, "/api/items", "/api/items?page=2", nil)
	inPatch := hashCorrectedRetryInput(http.MethodPatch, "/api/items", "/api/items?page=1", nil)
	assert.False(t, stClear.recordCorrectedRetry(100.0, 99.9, http.MethodGet, http.StatusInternalServerError, "/api/items", false, false, rHash, in1))
	assert.False(t, stClear.recordCorrectedRetry(101.0, 100.5, http.MethodPatch, http.StatusOK, "/api/items", false, false, rHash, inPatch))
	assert.False(t, stClear.recordCorrectedRetry(102.0, 101.9, http.MethodGet, http.StatusOK, "/api/items", false, false, rHash, in1))
	assert.False(t, stClear.recordCorrectedRetry(104.0, 103.9, http.MethodGet, http.StatusOK, "/api/items", false, false, rHash, in2))

	//    c) Duplicate in-flight failure completing after correction started does NOT erase the earlier firstErrAt.
	stDup := &SessionTelemetry{}
	assert.False(t, stDup.recordCorrectedRetry(100.0, 99.9, http.MethodGet, http.StatusUnprocessableEntity, "/api/items", false, false, rHash, in1))
	assert.False(t, stDup.recordCorrectedRetry(103.0, 100.1, http.MethodGet, http.StatusUnprocessableEntity, "/api/items", false, false, rHash, in1))
	assert.True(t, stDup.recordCorrectedRetry(104.0, 101.5, http.MethodGet, http.StatusOK, "/api/items", false, false, rHash, in2))

	//    d) Credential-scoped CEL flag: a different credential (or no credential) in the same session must NOT
	//       inherit credential_new_ip from credential A, and invalid non-IP strings return empty hash.
	assert.Empty(t, srv.hashExactIPForCredential("unknown"))
	rcOtherCred, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/v1/status", map[string]string{
		"host":          "api.example.com",
		"authorization": "Bearer unrelated_fresh_cred_123456",
		"user-agent":    "python-requests/2.32.3",
	}, true, stolenIP)
	assert.False(t, rcOtherCred.CredentialNewIPFlagged)

	//    e) IPv6 /64 bucketing enabled: two distinct IPv6 hosts in the same /64 MUST still trigger credential_new_ip.
	pol6 := &PolicySubset{
		Name:   "ipv6-cred-test",
		Hosts:  []string{"api.example.com"},
		Decoys: []DecoySpec{{ID: "env", Type: "text_template", Paths: []string{"/.env"}, Body: "K=1\n"}},
	}
	pol6.Session.CookieName = "sid"
	pol6.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	pol6.Session.CredentialHeader = "authorization"
	pol6.Session.IPv6Slash64Bucketing = true
	require.NoError(t, pol6.Validate())
	srv6 := NewServer(pol6, nil, Options{Mode: ModeShadow})
	defer func() { _ = srv6.Close() }()
	v6Hdrs := map[string]string{
		"host":          "api.example.com",
		"authorization": "Bearer ipv6_exact_host_token_9999",
		"user-agent":    "curl/8.7.1",
	}
	for range 2 {
		rcV6Base, _ := srv6.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/v1/ping", v6Hdrs, true, HTTPRequestOptions{ClientIP: "2001:db8:1::1", ClientIPResolved: true})
		srv6.EvaluateHTTPResponseHeaders(rcV6Base, http.StatusOK)
	}
	rcV6New, _ := srv6.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/v1/ping", v6Hdrs, true, HTTPRequestOptions{ClientIP: "2001:db8:1::2", ClientIPResolved: true})
	assert.True(t, rcV6New.CredentialNewIPFlagged)
	assert.Equal(t, 2, rcV6New.CredentialIPCount)

	//    f) Both new signals are pre-registered in promMetrics.signalCounters so Prometheus increase()[5m]
	//       alerts fire on the very first occurrence without waiting for series creation.
	_, hasCorrected := srv6.metrics.signalCounters["corrected_retry"]
	_, hasCredNewIP := srv6.metrics.signalCounters["credential_new_ip"]
	assert.True(t, hasCorrected, "corrected_retry must be pre-registered in knownSignals")
	assert.True(t, hasCredNewIP, "credential_new_ip must be pre-registered in knownSignals")
}
