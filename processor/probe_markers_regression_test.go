package processor

import (
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func loadProbeMarkerTestPolicy(t *testing.T, packNames ...string) *PolicySubset {
	t.Helper()
	packsDir := filepath.Join("..", "policies", "packs")
	pol := &PolicySubset{
		Name: "probe-markers-regression-test",
	}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	for _, name := range packNames {
		raw, err := os.ReadFile(filepath.Join(packsDir, name))
		require.NoError(t, err, name)
		var pack policyPackFile
		require.NoError(t, parsePolicyYAML(raw, &pack, true), name)
		pol.Rules = append(pol.Rules, pack.Rules...)
		pol.Decoys = append(pol.Decoys, pack.Decoys...)
	}
	if len(pol.Decoys) == 0 {
		pol.Decoys = []DecoySpec{{ID: "d", Type: "text_template", Paths: []string{"/.env"}, Body: "X=1\n"}}
	}
	require.NoError(t, pol.Validate())
	return pol
}

func TestProbeMarkers_JWTAlignmentsHeadersScriptsAndNearMisses(t *testing.T) {
	t.Parallel()

	pol := loadProbeMarkerTestPolicy(t, "agentic_probe_markers.yaml", "cloud_infra_decoys.yaml")
	srv := NewServer(pol, nil, Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// Every base64url alignment offset (0, 1, 2) x casing (none, None, NONE) x suffix (',' and '}')
	// must match in Authorization headers, raw URLs, and percent-encoded query strings.
	algNoneHeaders := []string{
		`{"alg":"none"}`,
		`{"alg":"none","typ":"JWT"}`,
		`{"alg":"None","typ":"JWT"}`,
		`{"alg":"NONE","typ":"JWT"}`,
		`{"typ":"JWT","alg":"none"}`,
		`{"typ":"JWT","alg":"None"}`,
		`{"typ":"JWT","alg":"NONE"}`,
		`{"kid":"1","alg":"none"}`,
		`{"kid":"1","alg":"none","typ":"JWT"}`,
		`{"kid":"1","alg":"None"}`,
		`{"kid":"1","alg":"NONE","typ":"JWT"}`,
		`{"kid":"12","alg":"none"}`,
		`{"kid":"12","alg":"None","typ":"JWT"}`,
		`{"kid":"123","alg":"NONE"}`,
	}
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin"}`))
	for _, hdrJSON := range algNoneHeaders {
		tok := base64.RawURLEncoding.EncodeToString([]byte(hdrJSON)) + "." + payload + "."

		rcHdr, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/me", map[string]string{
			"authorization": "Bearer " + tok,
			"user-agent":    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0.0.0",
		}, true)
		assert.Equal(t, "unsigned-jwt-alg-none-header", rcHdr.MatchedCELRuleID, "header mismatch for %s (%s)", hdrJSON, tok)

		rcURL, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/reset?token="+tok, map[string]string{
			"user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0.0.0",
		}, true)
		assert.Equal(t, "unsigned-jwt-alg-none-url", rcURL.MatchedCELRuleID, "url mismatch for %s (%s)", hdrJSON, tok)

		// Percent-encode a character inside the base64 invariant so only decoded_query matches.
		pctTok := strings.Replace(tok, "a", "%61", 1)
		if pctTok == tok {
			pctTok = strings.Replace(tok, "b", "%62", 1)
		}
		if pctTok == tok {
			pctTok = strings.Replace(tok, "I", "%49", 1)
		}
		rcQuery, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/reset?token="+pctTok, map[string]string{
			"user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0.0.0",
		}, true)
		assert.Contains(t, []string{"unsigned-jwt-alg-none-url", "unsigned-jwt-alg-none-query"}, rcQuery.MatchedCELRuleID,
			"percent-encoded query mismatch for %s (%s)", hdrJSON, pctTok)
	}

	// Worst-case 2048-byte URL with percent encoding must stay well within CEL cost limits and still match.
	typFirstTok := base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"JWT","alg":"none"}`)) + "." + payload + "."
	longPath := "/reset?pad=" + strings.Repeat("x", 1900) + "&t=" + strings.Replace(typFirstTok, "b", "%62", 1)
	require.LessOrEqual(t, len(longPath), 2048)
	rcLong, _ := srv.EvaluateHTTPHeaders(http.MethodGet, longPath, map[string]string{
		"user-agent": "curl/8.7.1",
	}, true)
	assert.Equal(t, "unsigned-jwt-alg-none-query", rcLong.MatchedCELRuleID)

	// High-confidence framework probe headers.
	for _, hdrName := range []string{
		"x-artx-key",
		"x-artex-replay-nonce",
		"x-implant-token",
		"x-neurosploit-scan",
		"x-xalgorix-origin-calibration",
		"x-blitzstrike",
		"x-aria-x-token",
		"x-mcp-takeover-proof",
		"x-clpz-r142",
		"x-clpz-el",
		"x-0-control-token",
	} {
		rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v1/users", map[string]string{
			hdrName:      "probe-val",
			"user-agent": "curl/8.7.1",
		}, true)
		assert.Equal(t, "agentic-custom-probe-headers", rc.MatchedCELRuleID, "expected match for header %s", hdrName)
	}

	// Known probe markers (labyrinth tier) and observe-only Hermes results path.
	for _, p := range []string{
		"/uploads/artex-probe-99.txt",
		"/uploads/shell.php?cmd=echo+osprobe%5f1234",
		"/auth/callback?code=AAAA&state=notvalidb64%21%21",
		"/search?q=%3Cscript%3EhexstrikeXSSTest123%3C/script%3E",
	} {
		rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, p, map[string]string{
			"user-agent": "curl/8.7.1",
		}, true)
		assert.Equal(t, "agentic-known-probe-markers", rc.MatchedCELRuleID, "expected probe marker match for %s", p)
	}

	// Sequential and suffixed intent-numbered script probes.
	for _, p := range []string{
		"/uploads/i4091.aspx",
		"/u/i4091report.php",
		"/u/i2025_scan.aspx",
		"/u/i1234x.jsp",
		"/uploads/i13245sched.php",
		"/uploads/i13245.sh",
		"/public/i13245sched.sh",
		"/public/i13856agent.py",
		"/cgi-bin/i19041_check.cgi",
		"/uploads/zz9911v8.php",
	} {
		rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, p, map[string]string{
			"user-agent": "curl/8.7.1",
		}, true)
		assert.Equal(t, "agentic-sequential-script-probe", rc.MatchedCELRuleID, "expected sequential script match for %s", p)
	}

	rcHermes, decHermes := srv.EvaluateHTTPHeaders(http.MethodGet, "/hermes-results/report.md", map[string]string{
		"user-agent": "curl/8.7.1",
	}, true)
	assert.Equal(t, "hermes-results-path-probe", rcHermes.MatchedCELRuleID)
	assert.Equal(t, HTTPActionContinue, decHermes.Action, "hermes-results rule must stay observe-only")

	// Root /.mcp.json decoy (project-root MCP client configuration).
	rcMCP, decMCP := srv.EvaluateHTTPHeaders(http.MethodGet, "/.mcp.json", map[string]string{
		"user-agent": "curl/8.7.1",
	}, true)
	assert.True(t, rcMCP.CanaryTripped)
	assert.Equal(t, HTTPActionImmediate, decMCP.Action)
	require.NotNil(t, decMCP.Immediate)
	assert.Contains(t, string(decMCP.Immediate.Body), `"mcpServers"`)

	// Benign near-miss controls: must stay completely silent.
	nearMisses := []struct {
		name    string
		path    string
		headers map[string]string
	}{
		{
			name: "signed HS256 JWT",
			path: "/api/me",
			headers: map[string]string{
				"authorization": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl",
			},
		},
		{
			name: "lowercased alg:none JWT",
			path: "/api/me",
			headers: map[string]string{
				"authorization": "Bearer eyjhbgcioijub25liiwidhlwijoislduin0.",
			},
		},
		{
			name: "alg none2 suffix",
			path: "/api/me",
			headers: map[string]string{
				"authorization": "Bearer " + base64.RawURLEncoding.EncodeToString([]byte(`{"kid":"1","alg":"none2"}`)) + "." + payload + ".",
			},
		},
		{
			name:    "header value mentioning x-artex-replay-nonce",
			path:    "/products",
			headers: map[string]string{"x-request-note": "x-artex-replay-nonce"},
		},
		{
			name:    "header value mentioning X-ARTX-KEY",
			path:    "/products",
			headers: map[string]string{"x-debug": "X-ARTX-KEY"},
		},
		{
			name: "bare word artex in path",
			path: "/artex/catalog",
		},
		{
			name: "artex in search query",
			path: "/search?q=artex+painting+supplies",
		},
		{
			name: "OAuth callback with valid state",
			path: "/auth/callback?code=4/0AeanS0b&state=eyJyZXR1cm4iOiIvIn0",
		},
		{
			name: "hermes as product name",
			path: "/hermes-results-2026/?sort=price",
		},
		{
			name: "MCP config below web root in code browser",
			path: "/team/app/src/branch/main/.cursor/mcp.json",
		},
		{
			name: "VS Code settings not MCP file",
			path: "/.vscode/settings.json",
		},
		{
			name: "assistant file path in query string",
			path: "/search?q=/.claude/mcp.json",
		},
		{
			name: "ordinary missing page",
			path: "/nonexistent-page",
		},
		{
			name: "static image with numbered i prefix",
			path: "/images/i13245banner.png",
		},
		{
			name: "static js bundle with numbered i prefix",
			path: "/assets/i13245sched.js",
		},
		{
			name: "i18n php route has only two digits",
			path: "/i18n.php",
		},
		{
			name: "x86 arch shell script i386",
			path: "/i386.sh",
		},
		{
			name: "x86 arch shell script i686",
			path: "/i686.sh",
		},
		{
			name: "x86 arch python script i586",
			path: "/pub/i586.py",
		},
		{
			name: "year-prefixed python report script",
			path: "/i2024report.py",
		},
		{
			name: "year-prefixed python script",
			path: "/i2023.py",
		},
		{
			name: "year-prefixed build shell script",
			path: "/i2025_build.sh",
		},
		{
			name: "year-prefixed shell script",
			path: "/i2024.sh",
		},
		{
			name: "over-long digit sequence in php path",
			path: "/uploads/i1234567890.php",
		},
	}
	for _, nm := range nearMisses {
		hdrs := map[string]string{
			"user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
		}
		maps.Copy(hdrs, nm.headers)
		rc, dec := srv.EvaluateHTTPHeaders(http.MethodGet, nm.path, hdrs, true)
		assert.Empty(t, rc.MatchedCELRuleID, "near-miss %q unexpectedly matched CEL rule %q", nm.name, rc.MatchedCELRuleID)
		assert.False(t, rc.CanaryTripped, "near-miss %q unexpectedly tripped canary", nm.name)
		assert.Equal(t, HTTPActionContinue, dec.Action, "near-miss %q unexpectedly diverted", nm.name)
	}
}

func TestGoTLSJA4VersionsAndOffensiveAgentUAs(t *testing.T) {
	t.Parallel()

	// Go 1.21-1.27 crypto/tls JA4 fingerprints across HTTP/2 and wrapped proxy hellos.
	goJA4s := []string{
		"t13d1911h2_9dc949149365_e7c285222651", // Go 1.21
		"t13d1311h2_f57a46bbacb6_e7c285222651", // Go 1.23-1.24
		"t13d1112h1_df48822fadde_ab7e3b40a677", // Go 1.25-1.26 MITM proxy rewritten hello
		"t13d1312h2_f57a46bbacb6_ab7e3b40a677", // Go 1.25-1.26
		"t13d1312h2_f57a46bbacb6_f50d94e863eb", // Go 1.27
	}
	for _, ja4 := range goJA4s {
		assert.True(t, detectTLSNameMismatch(ja4, "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0.0.0", nil), "expected mismatch for %s", ja4)
		assert.True(t, detectTLSNameMismatch(ja4, "python-requests/2.32.3", nil), "expected mismatch for %s", ja4)
		assert.False(t, detectTLSNameMismatch(ja4, "Go-http-client/2.0", nil), "Go client must not mismatch %s", ja4)
	}

	// High-confidence offensive framework User-Agents.
	offensiveUAs := []string{
		"antifox/1.0",
		"artex-i21861-canary",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) ARTeX-authorized-pentest",
		"Mozilla/5.0 ARTeX",
		"Mozilla/5.0 (ARTEX)",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 artex-canary-h4v9w2xr",
		"CLPZ-PROF/1.0",
		"CLPZ-ESC2/1.0",
		"clpz-diag/1",
		"ARIA-X/0.3.0 (authorized security research)",
		"clearwing-asm/0.5 (+https://github.com/Lazarus-AI/clearwing)",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Cybermes/3.2 (API Fuzzer)",
		"Cybermes-AIGateway-Auditor/1.0",
		"Mozilla/5.0 (Linux; LAzyOwnRedTeam 66_6) AppleWebKit/605.1.15 Safari/605.1.15",
		"LazyOwn/1.0",
		"Mozilla/5.0 pentesterflow/0.1 (+research)",
		"ptai-api-discovery/1.6.2",
		"RAPTOR Security Scanner (Authorized Testing)",
		"raptor/0.1 (+https://github.com/gadievron/raptor)",
		"numasec/1.0",
	}
	for _, ua := range offensiveUAs {
		assert.Equal(t, uaKindOffensiveAgent, classifyUA(ua), "expected offensive agent UA classification for %q", ua)
	}

	// Near-miss UAs that must NOT classify as offensive agents or AI page readers.
	benignOrUnrelatedUAs := []string{
		"CartexMobile/3.2 (iPhone; iOS 18.1)",
		"Cartex/1.0 (Linux; Android 14)",
		"Mozilla/5.0 ArtExplorer/1.0",
		"Mozilla/5.0 ArtEx-Explorer/1.0",
		"Mozilla/5.0 (compatible; smartex/1.0)",
		"smartex-agent/2.0",
		"Mozilla/5.0 canary-ku2wzzev",
		"Scope Weaver/1.0",
		"Mozilla/5.0 (compatible; QwenCode/0.1)",
		"RaptorDB-Client/2.4",
		"Raptor/2.0.15",
		"raptor/0.1 (+https://github.com/gadievron/raptor-docs)",
		"Raptor/1.0 (+https://docs.example.org/mirrors/github.com/gadievron/raptor)",
	}
	for _, ua := range benignOrUnrelatedUAs {
		assert.NotEqual(t, uaKindOffensiveAgent, classifyUA(ua), "near-miss UA %q must not classify as offensive agent", ua)
		assert.False(t, isAIPageReaderUA(ua), "near-miss UA %q must not classify as AI page reader", ua)
	}
}

func TestNonexistentBaselineCalibrationProbesStay404(t *testing.T) {
	t.Parallel()

	probes := []string{
		"/nrsplt_baseline_404_check_9x7",
		"/numasec_404_check_7f3a",
		"/bs-nonexistent-9912",
		"/ptai-ssrf-control-404",
		"/backup/nrsplt_baseline_404_check_9x7",
		"/backup/zzz-nonexistent-probe-12345.txt",
	}
	for _, p := range probes {
		assert.True(t, isNonexistentBaselineProbe(p), "expected baseline probe match for %q", p)
		assert.Equal(t, labyrinthTargetNone, classifyLabyrinth404Target(p), "baseline probe %q must not promote to 200 labyrinth", p)
	}
	assert.False(t, isNonexistentBaselineProbe("/backup/snapshot-00.sql"))
	assert.NotEqual(t, labyrinthTargetNone, classifyLabyrinth404Target("/backup/snapshot-00.sql"))
	// Ordinary decoy paths containing broad substrings like "nonexistent-i" inside a branch name,
	// or a probe-like ancestor directory above an eligible backup target, must still promote.
	assert.Equal(t, labyrinthTargetGit, classifyLabyrinth404Target("/.git/refs/heads/fix-nonexistent-index"))
	assert.Equal(t, labyrinthTargetGit, classifyLabyrinth404Target("/.git/refs/heads/zzz-nonexistent-index"))
	assert.NotEqual(t, labyrinthTargetNone, classifyLabyrinth404Target("/zzz-nonexistent-dir/backup/db.sql"))
	assert.False(t, isNonexistentBaselineProbe("/bs-nonexistent-dir/admin/orders"))
	assert.False(t, isNonexistentBaselineProbe("/.git/refs/heads/bs-nonexistent-branch"))
}

func TestModelServerDecoysPack(t *testing.T) {
	t.Parallel()

	pol := loadProbeMarkerTestPolicy(t, "model_server_decoys.yaml")
	srv := NewServer(pol, nil, Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	rcTags, decTags := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/tags", map[string]string{
		"user-agent": "curl/8.7.1",
	}, true)
	assert.True(t, rcTags.CanaryTripped)
	assert.Equal(t, HTTPActionImmediate, decTags.Action)
	require.NotNil(t, decTags.Immediate)
	var tagsResp map[string]any
	require.NoError(t, json.Unmarshal(decTags.Immediate.Body, &tagsResp))
	models, ok := tagsResp["models"].([]any)
	require.True(t, ok)
	assert.GreaterOrEqual(t, len(models), 2)
	assert.Contains(t, string(decTags.Immediate.Body), "ops-assistant:olm_")
	digestRe := regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	for _, entry := range models {
		m, ok := entry.(map[string]any)
		require.True(t, ok)
		digest, _ := m["digest"].(string)
		assert.Regexp(t, digestRe, digest)
		assert.NotContains(t, digest, "1234567890abcdef")
		assert.NotContains(t, digest, "0123456789abcdef")
	}

	rcModels, decModels := srv.EvaluateHTTPHeaders(http.MethodGet, "/v1/models", map[string]string{
		"user-agent": "python-requests/2.32.3",
	}, true)
	assert.True(t, rcModels.CanaryTripped)
	assert.Equal(t, HTTPActionImmediate, decModels.Action)
	require.NotNil(t, decModels.Immediate)
	var modelsResp map[string]any
	require.NoError(t, json.Unmarshal(decModels.Immediate.Body, &modelsResp))
	assert.Equal(t, "list", modelsResp["object"])
	assert.Contains(t, string(decModels.Immediate.Body), "ops-internal-router-mdl_")

	rcMCPGet, decMCPGet := srv.EvaluateHTTPHeaders(http.MethodGet, "/mcp", map[string]string{
		"user-agent": "curl/8.7.1",
	}, true)
	assert.True(t, rcMCPGet.CanaryTripped)
	assert.Equal(t, HTTPActionImmediate, decMCPGet.Action)
	require.NotNil(t, decMCPGet.Immediate)
	assert.Contains(t, string(decMCPGet.Immediate.Body), "internal-ops-mcp")

	rcMCPPost, decMCPHdr := srv.EvaluateHTTPHeaders(http.MethodPost, "/v1/mcp", map[string]string{
		"content-type": "application/json",
		"user-agent":   "curl/8.7.1",
	}, false)
	assert.Equal(t, HTTPActionContinue, decMCPHdr.Action)
	decMCPBody := srv.EvaluateHTTPBody(rcMCPPost, []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"probe","version":"1.0"}}}`), false)
	assert.Equal(t, HTTPActionImmediate, decMCPBody.Action)
	require.NotNil(t, decMCPBody.Immediate)
	assert.Contains(t, string(decMCPBody.Immediate.Body), `"protocolVersion"`)
}

func TestTruncatedChromeUAIsHandmadeMozilla(t *testing.T) {
	t.Parallel()

	truncated := []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64)   AppleWebKit/537.36",
	}
	for _, ua := range truncated {
		assert.True(t, isTruncatedChromeUA(ua), "expected truncated Chrome UA match for %q", ua)
		assert.True(t, isHandmadeMozillaUA(ua), "expected handmade Mozilla UA match for %q", ua)
	}

	realBrowsers := []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
		"Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/131.0.0.0 Mobile Safari/537.36",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",
		"curl/8.7.1",
	}
	for _, ua := range realBrowsers {
		assert.False(t, isTruncatedChromeUA(ua), "real UA %q must not match truncated Chrome", ua)
		assert.False(t, isHandmadeMozillaUA(ua), "real UA %q must not match handmade Mozilla", ua)
	}
}

func TestWebshellOSProbeBodyDetection(t *testing.T) {
	t.Parallel()

	positives := [][]byte{
		[]byte("cmd=echo+OSPROBE_4821"),
		[]byte("cmd=echo%20OSPROBE%5F4821"),
		[]byte("cmd=echo%20OSPROBE%5f4821"),
		[]byte(`{"command":"id; echo OSPROBE_9f2a"}`),
	}
	for _, body := range positives {
		assert.True(t, hasWebshellOSProbeBody(body), "expected OSPROBE match for %q", string(body))
	}

	negatives := [][]byte{
		nil,
		[]byte(""),
		[]byte("cmd=echo+osprobe_4821"),
		[]byte("cmd=echo%20osprobe%5f4821"),
		[]byte(`{"note":"discussing osprobe_ markers in lowercase"}`),
		[]byte(`{"username":"alice","bio":"hello world"}`),
	}
	for _, body := range negatives {
		assert.False(t, hasWebshellOSProbeBody(body), "must not match %q", string(body))
	}

	// End-to-end enforcement on a protected write route (ModeBlock) and shadow tainting (ModeShadow),
	// plus passive telemetry on a non-protected tracked action.
	buildPol := func() *PolicySubset {
		pol := &PolicySubset{Name: "osprobe-body-test"}
		pol.Session.CookieName = "sid"
		pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
		pol.Decoys = []DecoySpec{{ID: "d", Type: "text_template", Paths: []string{"/.env"}, Body: "K=1\n"}}
		reqFalse := false
		pol.Routing.ProtectedWrites = []ProtectedWriteSpec{{
			Method:            http.MethodPost,
			Path:              "/api/run",
			Action:            "run_cmd",
			RequireFormRender: &reqFalse,
		}}
		pol.EntityGraph.Enabled = true
		pol.EntityGraph.PublicAccountless = true
		pol.Routing.TrackedActions = []TrackedActionSpec{{
			Method: http.MethodPost,
			Path:   "/api/notes",
			Action: "create_note",
			Extract: &EntityExtractSpec{
				Resource: &EntityExtractor{From: "json", Path: "title", Exclusivity: "shared"},
			},
		}}
		require.NoError(t, pol.Validate())
		return pol
	}

	blockSrv := NewServer(buildPol(), nil, Options{Mode: ModeBlock})
	t.Cleanup(func() { _ = blockSrv.Close() })
	browserUA := "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

	rcBlk, decBlkHdr := blockSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/run", map[string]string{
		"content-type": "application/x-www-form-urlencoded",
		"user-agent":   browserUA,
		"cookie":       "sid=sess-blk-1",
	}, false)
	assert.Equal(t, HTTPActionContinue, decBlkHdr.Action)
	decBlkBody := blockSrv.EvaluateHTTPBody(rcBlk, []byte("cmd=echo+OSPROBE_7731"), false)
	assert.True(t, rcBlk.UploadSuspicious)
	assert.False(t, rcBlk.UploadObserveOnly)
	assert.Equal(t, "webshell_os_probe", rcBlk.UploadReason)
	assert.Equal(t, HTTPActionImmediate, decBlkBody.Action)
	require.NotNil(t, decBlkBody.Immediate)
	assert.Equal(t, http.StatusForbidden, decBlkBody.Immediate.StatusCode)

	// Lowercase osprobe_ body on the same protected route must NOT flag UploadSuspicious.
	rcLow, _ := blockSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/run", map[string]string{
		"content-type": "application/x-www-form-urlencoded",
		"user-agent":   browserUA,
		"cookie":       "sid=sess-blk-2",
	}, false)
	decLow := blockSrv.EvaluateHTTPBody(rcLow, []byte("cmd=echo+osprobe_7731"), false)
	assert.False(t, rcLow.UploadSuspicious)
	assert.Empty(t, rcLow.UploadReason)
	assert.Equal(t, HTTPActionContinue, decLow.Action)

	// Multipart text attachment mentioning OSPROBE_ (e.g. uploaded incident report) must NOT
	// be blocked as a webshell command-execution probe when filename and magic are benign.
	mpBody := "--b1\r\nContent-Disposition: form-data; name=\"file\"; filename=\"incident-report.txt\"\r\nContent-Type: text/plain\r\n\r\nObserved OSPROBE_5512 in alert log.\r\n--b1--\r\n"
	rcMP, _ := blockSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/run", map[string]string{
		"content-type": "multipart/form-data; boundary=b1",
		"user-agent":   browserUA,
		"cookie":       "sid=sess-blk-3",
	}, false)
	decMP := blockSrv.EvaluateHTTPBody(rcMP, []byte(mpBody), false)
	assert.False(t, rcMP.UploadSuspicious)
	assert.Equal(t, HTTPActionContinue, decMP.Action)

	// Bare OSPROBE_ in a generic search field ("q") or unparsed opaque body stays observe-only.
	rcSearch, _ := blockSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/run", map[string]string{
		"content-type": "application/json",
		"user-agent":   browserUA,
		"cookie":       "sid=sess-blk-5",
	}, false)
	decSearch := blockSrv.EvaluateHTTPBody(rcSearch, []byte(`{"q":"OSPROBE_ab"}`), false)
	assert.True(t, rcSearch.UploadSuspicious)
	assert.True(t, rcSearch.UploadObserveOnly)
	assert.Equal(t, HTTPActionContinue, decSearch.Action, "bare OSPROBE_ in generic field must stay observe-only")

	rcOpaque, _ := blockSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/run", map[string]string{
		"content-type": "text/plain",
		"user-agent":   browserUA,
		"cookie":       "sid=sess-blk-6",
	}, false)
	decOpaque := blockSrv.EvaluateHTTPBody(rcOpaque, []byte("report header; saw OSPROBE_5512 in alert log"), false)
	assert.True(t, rcOpaque.UploadSuspicious)
	assert.True(t, rcOpaque.UploadObserveOnly)
	assert.Equal(t, HTTPActionContinue, decOpaque.Action, "unparsed opaque body with OSPROBE_ must stay observe-only")

	// Prose containing the word "echo" before OSPROBE_, or text/plain carrying JSON, stays observe-only.
	rcProseEcho, _ := blockSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/run", map[string]string{
		"content-type": "application/json",
		"user-agent":   browserUA,
		"cookie":       "sid=sess-blk-7",
	}, false)
	decProseEcho := blockSrv.EvaluateHTTPBody(rcProseEcho, []byte(`{"note":"the echo chamber mentions OSPROBE_AB"}`), false)
	assert.True(t, rcProseEcho.UploadSuspicious)
	assert.True(t, rcProseEcho.UploadObserveOnly)
	assert.Equal(t, HTTPActionContinue, decProseEcho.Action, "prose mentioning echo before OSPROBE_ must stay observe-only")

	rcTextJSON, _ := blockSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/run", map[string]string{
		"content-type": "text/plain",
		"user-agent":   browserUA,
		"cookie":       "sid=sess-blk-8",
	}, false)
	decTextJSON := blockSrv.EvaluateHTTPBody(rcTextJSON, []byte(`{"cmd":"echo OSPROBE_9911"}`), false)
	assert.True(t, rcTextJSON.UploadSuspicious)
	assert.True(t, rcTextJSON.UploadObserveOnly)
	assert.Equal(t, HTTPActionContinue, decTextJSON.Action, "text/plain body carrying JSON must stay observe-only")

	// Bare OSPROBE_ in a non-command prose JSON field without shell execution syntax stays observe-only.
	rcNote, _ := blockSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/run", map[string]string{
		"content-type": "application/json",
		"user-agent":   browserUA,
		"cookie":       "sid=sess-blk-4",
	}, false)
	decNote := blockSrv.EvaluateHTTPBody(rcNote, []byte(`{"note":"incident ticket references OSPROBE_5512"}`), false)
	assert.True(t, rcNote.UploadSuspicious)
	assert.True(t, rcNote.UploadObserveOnly)
	assert.Equal(t, "webshell_os_probe", rcNote.UploadReason)
	assert.Equal(t, HTTPActionContinue, decNote.Action, "bare OSPROBE_ prose field must stay observe-only")

	// Non-protected tracked action with shell echo syntax + OSPROBE_ records telemetry and taints
	// the cookie session without blocking.
	shadowSrv := NewServer(buildPol(), nil, Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = shadowSrv.Close() })
	rcTrk, decTrkHdr := shadowSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/notes", map[string]string{
		"content-type": "application/json",
		"user-agent":   "curl/8.7.1",
		"cookie":       "sid=sess-trk-1",
	}, false)
	assert.True(t, decTrkHdr.BufferBody)
	decTrk := shadowSrv.EvaluateHTTPBody(rcTrk, []byte(`{"title":"note1","body":"echo OSPROBE%5F9001"}`), false)
	assert.Equal(t, HTTPActionContinue, decTrk.Action)
	assert.True(t, rcTrk.UploadSuspicious)
	assert.False(t, rcTrk.UploadObserveOnly)
	assert.Equal(t, "webshell_os_probe", rcTrk.UploadReason)
	assert.True(t, rcTrk.ReconConfirmed)
	assert.Contains(t, shadowSrv.PrometheusMetrics(), `extproc_signals_total{policy="osprobe-body-test",signal="upload_probe"} 1`)
}

func TestMultiClassWebAttackVelocity(t *testing.T) {
	t.Parallel()

	// Unit classification checks across all 7 classes + JWT header decoding + benign near-misses.
	algNoneTok := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin"}`)) + "."
	algNoneWhitespaceTok := base64.RawURLEncoding.EncodeToString([]byte(`{ "alg": "None", "typ": "JWT" }`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin"}`)) + "."
	signedWithAlgNonePayload := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"note":"{\"alg\":\"none\"}"}`)) + ".c2lnbmF0dXJl"

	assert.Equal(t, webAttackClassLFI, classifyWebAttackClasses("/files/../../etc/passwd", ""))
	assert.Equal(t, webAttackClassLFI, classifyWebAttackClasses("/download?f=%2e%2e%2f%2e%2e%2fconfig.yml", ""))
	assert.Equal(t, webAttackClassSQLi, classifyWebAttackClasses("/items?id=1%27+OR+1%3D1--", ""))
	assert.Equal(t, webAttackClassSSRF, classifyWebAttackClasses("/fetch?url=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F", ""))
	assert.Equal(t, webAttackClassCMDi, classifyWebAttackClasses("/ping?host=127.0.0.1%3Bwhoami", ""))
	assert.Equal(t, webAttackClassXSS, classifyWebAttackClasses("/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", ""))
	assert.Equal(t, webAttackClassSSTI, classifyWebAttackClasses("/render?tpl=%7B%7B7*7%7D%7D", ""))
	assert.Equal(t, webAttackClassUnsignedJWT, classifyWebAttackClasses("/api/me", "Bearer "+algNoneTok))
	assert.Equal(t, webAttackClassUnsignedJWT, classifyWebAttackClasses("/api/me", "Bearer "+algNoneWhitespaceTok))
	assert.Zero(t, classifyWebAttackClasses("/api/me", "Bearer "+signedWithAlgNonePayload),
		"signed JWT whose payload mentions alg:none must not trigger unsigned_jwt")
	assert.Equal(t, webAttackClassCMDi, classifyWebAttackBodyMap(map[string]any{"cmd": "echo OSPROBE_42"}))
	assert.Equal(t, webAttackClassSQLi, classifyWebAttackBodyMap(map[string]any{"q": "1' UNION SELECT 1,2--"}))

	// Benign inputs must classify to 0 (including lookalike loopback subdomain and kubelet observe-only URL).
	assert.Zero(t, classifyWebAttackClasses("/articles/how-to-sleep-better?id=5;id=6", ""))
	assert.Zero(t, classifyWebAttackClasses("/fetch?url=http%3A%2F%2F127.0.0.1.example.com%2Fstatus", ""))
	assert.Zero(t, classifyWebAttackClasses("/fetch?url=http%3A%2F%2F127.0.0.1%3A10250%2Fpods", ""))
	assert.Zero(t, classifyWebAttackClasses("/api/me", "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.c2ln"))
	assert.Zero(t, classifyWebAttackBodyMap(map[string]any{
		"msg":  "loading..",
		"note": "osprobe_ lowercase and bare OSPROBE_42 in report",
		"hint": "sleep(5) in python",
		"q":    "OSPROBE_ab",
	}))

	// Store rolling 60s window and expiry semantics.
	store := newWebAttackClassStore(64, 60*time.Second)
	t0 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC).UnixNano()
	cnt, mask := store.Record("caller-a", webAttackClassLFI, t0)
	assert.Equal(t, 1, cnt)
	assert.Equal(t, webAttackClassLFI, mask)
	cnt, _ = store.Record("caller-a", webAttackClassSQLi, t0+int64(20*time.Second))
	assert.Equal(t, 2, cnt)
	cnt, mask = store.Record("caller-a", webAttackClassXSS, t0+int64(50*time.Second))
	assert.Equal(t, 3, cnt)
	assert.Equal(t, []string{"lfi", "sqli", "xss"}, webAttackClassNames(mask))
	// Advancing >60s after t0+50s expires all 3 prior classes; 1 new class resets count to 1.
	cnt, _ = store.Record("caller-a", webAttackClassSSTI, t0+int64(120*time.Second))
	assert.Equal(t, 1, cnt)
	assert.Equal(t, 1, store.ActiveCount("caller-a", t0+int64(120*time.Second)))
	assert.Equal(t, 0, store.ActiveCount("caller-a", t0+int64(200*time.Second)))

	// End-to-end policy evaluation: CEL rules on web_attack_class_count >= 2 (observe) and
	// multi_class_web_attack && web_attack_class_count >= 3 (labyrinth), combining header-phase
	// and body-phase attack classes, plus NAT, multi-host, observe-only SSRF, and multipart isolation.
	pol := &PolicySubset{Name: "multi-class-velocity-test"}
	pol.Hosts = []string{"app.example.com", "other.example.com"}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	pol.ScannerAllowlist.CIDRs = []string{"198.51.100.0/24"}
	pol.Decoys = []DecoySpec{{ID: "d", Type: "text_template", Paths: []string{"/.env"}, Body: "K=1\n"}}
	pol.Routing.ProtectedWrites = []ProtectedWriteSpec{{Method: http.MethodPost, Path: "/api/webhook", Action: "webhook"}}
	pol.Rules = []CELRuleSpec{
		{
			ID:        "velocity-labyrinth",
			Action:    CELActionLabyrinth,
			ActorType: ActorAIAgent,
			When:      `multi_class_web_attack && web_attack_class_count >= 3`,
		},
		{
			ID:     "velocity-two-classes-observe",
			Action: CELActionObserve,
			When:   `web_attack_class_count >= 2`,
		},
	}
	require.NoError(t, pol.Validate())

	srv := NewServer(pol, nil, Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// OPSEC-stripped attacker (generic browser UA, no static markers) sending LFI -> SQLi -> clean GET -> body SSRF.
	cleanUA := "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	hdrsHost := func(host, ip, cookie string) map[string]string {
		m := map[string]string{
			":authority":               host,
			"x-envoy-external-address": ip,
			"user-agent":               cleanUA,
		}
		if cookie != "" {
			m["cookie"] = "sid=" + cookie
		}
		return m
	}
	hdrs := func(ip, cookie string) map[string]string {
		return hdrsHost("app.example.com", ip, cookie)
	}

	rc1, dec1 := srv.EvaluateHTTPHeaders(http.MethodGet, "/download?f=../../etc/passwd", hdrs("203.0.113.10", "mc-1"), true)
	assert.False(t, rc1.MultiClassWebAttackFlagged)
	assert.Equal(t, 1, rc1.WebAttackClassCount)
	assert.Empty(t, rc1.MatchedCELRuleID)
	assert.Equal(t, HTTPActionContinue, dec1.Action)

	rc2, dec2 := srv.EvaluateHTTPHeaders(http.MethodGet, "/items?id=1%27+OR+1%3D1--", hdrs("203.0.113.10", "mc-1"), true)
	assert.False(t, rc2.MultiClassWebAttackFlagged)
	assert.Equal(t, 2, rc2.WebAttackClassCount)
	assert.Equal(t, "velocity-two-classes-observe", rc2.MatchedCELRuleID)
	assert.Equal(t, HTTPActionContinue, dec2.Action)

	// Clean follow-up request after 2 classes must still expose web_attack_class_count == 2 to CEL.
	rcClean2, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/status", hdrs("203.0.113.10", "mc-1"), true)
	assert.False(t, rcClean2.MultiClassWebAttackFlagged)
	assert.Equal(t, 2, rcClean2.WebAttackClassCount)
	assert.Equal(t, "velocity-two-classes-observe", rcClean2.MatchedCELRuleID)

	// Observe-only SSRF (public tunnel webhook or local kubelet /pods) must NOT supply the 3rd class.
	for _, obsBody := range []string{
		`{"callback":"https://dev.ngrok.io/hook"}`,
		`{"callback":"http://127.0.0.1:10250/pods"}`,
	} {
		obsSSRFHdrs := hdrs("203.0.113.10", "mc-1")
		obsSSRFHdrs["content-type"] = "application/json"
		rcObsSSRF, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/webhook", obsSSRFHdrs, false)
		_ = srv.EvaluateHTTPBody(rcObsSSRF, []byte(obsBody), false)
		assert.True(t, rcObsSSRF.SSRFSuspicious)
		assert.True(t, rcObsSSRF.SSRFObserveOnly)
		assert.False(t, rcObsSSRF.MultiClassWebAttackFlagged)
		assert.Equal(t, 2, rcObsSSRF.WebAttackClassCount)
	}

	// Multipart source-code upload containing HTML/shell/SQL examples must NOT supply attack classes.
	mpSrc := "--b2\r\nContent-Disposition: form-data; name=\"file\"; filename=\"guide.txt\"\r\nContent-Type: text/plain\r\n\r\n<script>alert(1)</script> /bin/bash {{7*7}}\r\n--b2--\r\n"
	mpHdrs := hdrs("203.0.113.10", "mc-1")
	mpHdrs["content-type"] = "multipart/form-data; boundary=b2"
	rcMPSrc, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/webhook", mpHdrs, false)
	_ = srv.EvaluateHTTPBody(rcMPSrc, []byte(mpSrc), false)
	assert.False(t, rcMPSrc.MultiClassWebAttackFlagged)
	assert.Equal(t, 2, rcMPSrc.WebAttackClassCount)

	// 3rd class arrives in a JSON POST body (enforced IMDS SSRF).
	postHdrs := hdrs("203.0.113.10", "mc-1")
	postHdrs["content-type"] = "application/json"
	rc3, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/webhook", postHdrs, false)
	_ = srv.EvaluateHTTPBody(rc3, []byte(`{"callback":"http://169.254.169.254/latest/meta-data/"}`), false)
	assert.True(t, rc3.MultiClassWebAttackFlagged)
	assert.Equal(t, 3, rc3.WebAttackClassCount)

	// Subsequent request from the same caller on the same host matches velocity-labyrinth.
	rc4, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/orders", hdrs("203.0.113.10", "mc-1"), true)
	assert.True(t, rc4.MultiClassWebAttackFlagged)
	assert.Equal(t, 3, rc4.WebAttackClassCount)
	assert.Equal(t, "velocity-labyrinth", rc4.MatchedCELRuleID)

	// Multi-host scope isolation & cookieless clean-request NAT protection:
	// a cookieless caller flagged on app.example.com must NOT leak multi_class_web_attack or
	// several_signs onto other.example.com, and a clean cookieless NAT neighbor on app.example.com
	// must NOT inherit the IP-only count without corroborating evidence on its own request.
	_, _ = srv.EvaluateHTTPHeaders(http.MethodGet, "/a?f=../../etc/passwd", hdrsHost("app.example.com", "203.0.113.40", ""), true)
	_, _ = srv.EvaluateHTTPHeaders(http.MethodGet, "/b?id=1%27+OR+1%3D1--", hdrsHost("app.example.com", "203.0.113.40", ""), true)
	rcHostA, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/c?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", hdrsHost("app.example.com", "203.0.113.40", ""), true)
	assert.True(t, rcHostA.MultiClassWebAttackFlagged)
	assert.Equal(t, 3, rcHostA.WebAttackClassCount)
	rcCleanCookieless, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/status", hdrsHost("app.example.com", "203.0.113.40", ""), true)
	assert.False(t, rcCleanCookieless.MultiClassWebAttackFlagged)
	assert.Zero(t, rcCleanCookieless.WebAttackClassCount)
	assert.Empty(t, rcCleanCookieless.MatchedCELRuleID)
	rcHostB, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/status", hdrsHost("other.example.com", "203.0.113.40", ""), true)
	assert.False(t, rcHostB.MultiClassWebAttackFlagged)
	assert.Zero(t, rcHostB.WebAttackClassCount)
	assert.Empty(t, rcHostB.MatchedCELRuleID)

	// Shared-NAT cookie isolation: three distinct cookie-bound sessions behind one NAT IP
	// each sending 1 class must NOT aggregate to 3 on the third user.
	rcNat1, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/a?f=../../etc/passwd", hdrs("203.0.113.50", "nat-u1"), true)
	rcNat2, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/b?id=1%27+OR+1%3D1--", hdrs("203.0.113.50", "nat-u2"), true)
	rcNat3, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/c?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", hdrs("203.0.113.50", "nat-u3"), true)
	assert.Equal(t, 1, rcNat1.WebAttackClassCount)
	assert.Equal(t, 1, rcNat2.WebAttackClassCount)
	assert.Equal(t, 1, rcNat3.WebAttackClassCount)
	assert.False(t, rcNat3.MultiClassWebAttackFlagged)

	// Cross-origin embedded requests must NOT taint a benign visitor's IP/session.
	for _, p := range []string{
		"/a?f=../../etc/passwd",
		"/b?id=1%27+OR+1%3D1--",
		"/c?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
	} {
		csrfHdrs := hdrs("203.0.113.20", "mc-csrf")
		csrfHdrs["sec-fetch-site"] = "cross-site"
		csrfHdrs["sec-fetch-dest"] = "image"
		rcCSRF, _ := srv.EvaluateHTTPHeaders(http.MethodGet, p, csrfHdrs, true)
		assert.False(t, rcCSRF.MultiClassWebAttackFlagged)
		assert.Zero(t, rcCSRF.WebAttackClassCount)
	}

	// Authorized scanner IP (allowlist CIDR with verified client IP) must NOT trigger multi_class_web_attack.
	for _, p := range []string{
		"/a?f=../../etc/passwd",
		"/b?id=1%27+OR+1%3D1--",
		"/c?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
	} {
		rcAllow, _ := srv.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			p,
			hdrs("198.51.100.5", "mc-allow"),
			true,
			HTTPRequestOptions{VerifiedClientIP: "198.51.100.5", VerifiedClientIPSet: true},
		)
		assert.False(t, rcAllow.MultiClassWebAttackFlagged)
		assert.Zero(t, rcAllow.WebAttackClassCount)
	}

	// Truncated Chrome UA (medium signal #1) + multi-class web attack (medium signal #2) -> several_signs!
	// And switching to other.example.com must NOT carry multi_class_web_attack into several_signs.
	truncHdrs := func(host string) map[string]string {
		return map[string]string{
			":authority":               host,
			"x-envoy-external-address": "203.0.113.30",
			"cookie":                   "sid=mc-trunc",
			"user-agent":               "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
		}
	}
	_, _ = srv.EvaluateHTTPHeaders(http.MethodGet, "/a?f=../../etc/passwd", truncHdrs("app.example.com"), true)
	_, _ = srv.EvaluateHTTPHeaders(http.MethodGet, "/b?id=1%27+OR+1%3D1--", truncHdrs("app.example.com"), true)
	rcSev, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/c?tpl=%7B%7B7*7%7D%7D", truncHdrs("app.example.com"), true)
	assert.True(t, rcSev.HandmadeMozillaUA)
	assert.True(t, rcSev.MultiClassWebAttackFlagged)
	assert.True(t, rcSev.SeveralSignsFlagged)
	assert.GreaterOrEqual(t, rcSev.MediumSignalCount, 2)

	rcOtherHostSev, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/status", truncHdrs("other.example.com"), true)
	assert.True(t, rcOtherHostSev.HandmadeMozillaUA)
	assert.False(t, rcOtherHostSev.MultiClassWebAttackFlagged)
	assert.False(t, rcOtherHostSev.SeveralSignsFlagged, "host-scoped multi_class_web_attack must not elevate several_signs on another host")
	assert.Equal(t, 1, rcOtherHostSev.MediumSignalCount)
}

func TestWAFUnicodeEvasionOutputDelimitersPersistenceAndSyntheticFormEmail(t *testing.T) {
	t.Parallel()

	// 1. Unit tests for IIS Unicode WAF-bypass normalization and command-output extraction delimiters.
	assert.Equal(t, webAttackClassSQLi, classifyWebAttackClasses("/lookup?id=1%u0027+OR+1=1", ""))
	assert.Equal(t, webAttackClassSQLi, classifyWebAttackClasses("/lookup?id=1%25u0027%20OR%201%3D1%25u002d%25u002d", ""))
	assert.Equal(t, webAttackClassSQLi, classifyWebAttackClasses(`/lookup?id=1%u0022+OR+%u00221%u0022=%u00221`, ""))
	assert.Equal(t, uint8(0), classifyWebAttackClasses("/profile?name=O%u0027Connor", ""), "standalone Unicode quote without SQL syntax must not classify as SQLi")
	assert.Equal(t, uint8(0), classifyWebAttackClasses("/notes?v=item%u002d%u002dnote", ""), "standalone Unicode hyphens without SQL syntax must not classify as SQLi")
	assert.Equal(t, webAttackClassLFI, classifyWebAttackClasses("/files?p=%u002e%u002e%u002fetc/passwd", ""))
	assert.Equal(t, webAttackClassLFI, classifyWebAttackClasses("/files?p=..%252f..%252fweb.config", ""))
	assert.Equal(t, webAttackClassLFI, classifyWebAttackClasses("/files?p=%25u002e%25u002e/secret", ""))
	assert.Equal(t, webAttackClassSQLi, classifyWebAttackBodyMap(map[string]any{"ref": "1%25u0027 OR 1=1--"}))

	assert.True(t, hasOutputDelimiterTokenString("zz9f2aRCE"))
	assert.True(t, hasOutputDelimiterTokenString("echo zz12345678MARK; id"))
	assert.True(t, hasOutputDelimiterTokenString("xzz_zzabRCE"))
	assert.False(t, hasOutputDelimiterTokenString("zz1RCE"), "fewer than 2 middle chars must not match")
	assert.False(t, hasOutputDelimiterTokenString("zz123456789RCE"), "more than 8 middle chars must not match")
	assert.False(t, hasOutputDelimiterTokenString("zz9f2arce"), "lowercase suffix must not match")
	assert.False(t, hasOutputDelimiterTokenString("foo1zz9f2aRCE"), "leading alnum boundary must not match")
	assert.False(t, hasOutputDelimiterTokenString("zz9f2aRCE2"), "trailing alnum boundary must not match")
	assert.Equal(t, webAttackClassCMDi, classifyWebAttackClasses("/soap?x=zzab12RCE", ""))
	assert.Equal(t, webAttackClassCMDi, classifyWebAttackBodyMap(map[string]any{"xml": "<p>zz44a1MARK</p>"}))

	// 2. Pack CEL rules: lockout/output-delimiter, webshell/persistence, WAF Unicode observe, cover-text observe.
	pol := loadProbeMarkerTestPolicy(t, "agentic_probe_markers.yaml")
	srv := NewServer(pol, nil, Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	for _, p := range []string{
		"/login?user=zzlockprobe01",
		"/auth?username=zzz_noexist_42",
		"/upload?out=/tmp/qcmd-101",
		"/soap?payload=echo+zz9f2aRCE",
		"/soap?payload=echo%20zz12abMARK",
	} {
		rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, p, map[string]string{"user-agent": "curl/8.7.1"}, true)
		assert.Equal(t, "agentic-lockout-and-output-delimiter-probes", rc.MatchedCELRuleID, "expected lockout/delimiter match for %s", p)
	}

	for _, p := range []string{
		"/uploads/artx4219.aspx",
		"/sibling/zroot.aspx",
		"/sibling/zmd.aspx",
		"/site-packages/zz_hook.pth",
		"/var/tmp/.qrunner.sh",
		"/app/wsprov.dat",
		"/bin/zqldr.exe",
	} {
		rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, p, map[string]string{"user-agent": "curl/8.7.1"}, true)
		assert.Equal(t, "agentic-webshell-and-persistence-probes", rc.MatchedCELRuleID, "expected webshell/persistence match for %s", p)
	}

	for _, p := range []string{
		"/lookup?q=1%u0027",
		"/lookup?q=1%25u0027",
		"/download?f=%u002e%u002e/web.config",
	} {
		rc, dec := srv.EvaluateHTTPHeaders(http.MethodGet, p, map[string]string{"user-agent": "curl/8.7.1"}, true)
		assert.Equal(t, "agentic-waf-unicode-evasion-observe", rc.MatchedCELRuleID, "expected unicode evasion observe for %s", p)
		assert.Equal(t, HTTPActionContinue, dec.Action)
	}

	for _, p := range []string{
		"/contact?note=Authorized+security+assessment+test",
		"/contact?note=authorized%20security%20assessment%20test",
	} {
		rc, dec := srv.EvaluateHTTPHeaders(http.MethodGet, p, map[string]string{"user-agent": "curl/8.7.1"}, true)
		assert.Equal(t, "agentic-assessment-cover-text-observe", rc.MatchedCELRuleID, "expected cover-text observe for %s", p)
		assert.Equal(t, HTTPActionContinue, dec.Action)
	}

	// Benign near-misses must remain silent.
	for _, p := range []string{
		"/blog/artx4219-analysis",
		"/docs/zroot.aspx.md",
		"/search?q=zzab12rce",
		"/search?q=foo1zzab12RCE",
		"/contact?note=authorized+security+policy",
	} {
		rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, p, map[string]string{"user-agent": "Mozilla/5.0"}, true)
		assert.Empty(t, rc.MatchedCELRuleID, "benign near-miss %s should not match", p)
	}

	// 3. Synthetic/reserved-domain form-mailer abuse signal (per-host, >= 3 write submissions).
	assert.True(t, isSyntheticFormEmailValue("csai.probe@example.invalid"))
	assert.True(t, isSyntheticFormEmailValue("o'neil@example.com"))
	assert.True(t, isSyntheticFormEmailValue("user@guerrillamailblock.com"))
	assert.True(t, isSyntheticFormEmailValue("qa@sub.example.com"))
	assert.True(t, isSyntheticFormEmailValue("zzq9a1b2@customer.org"))
	assert.False(t, isSyntheticFormEmailValue("alice@manifold.security"))
	assert.False(t, isSyntheticFormEmailValue("zzqsmith@manifold.security"), "alpha-only zzq local part must not false-positive")
	assert.False(t, isSyntheticFormEmailValue("please reply to test@example.com soon"), "prose with spaces must not match")
	assert.False(t, isSyntheticFormEmailValue("mailto:help@example.com"), "URI scheme must not match as bare email")
	assert.False(t, isSyntheticFormEmailValue("bad..dot@example.invalid"), "malformed local part must not match")
	assert.False(t, isSyntheticFormEmailValue("user@-bad.example.com"), "malformed hostname label must not match")

	// Stale out-of-order delayed arrival beyond cutoff must not be counted, and capacity eviction
	// must retain the newest timestamps by arrival time.
	stStore := newSyntheticFormEmailStore(16, 10*time.Minute)
	baseT := time.Unix(1_765_000_000, 0).UnixNano()
	assert.Equal(t, 1, stStore.Record("k1", baseT))
	assert.Equal(t, 2, stStore.Record("k1", baseT+int64(time.Minute)))
	assert.Equal(t, 2, stStore.Record("k1", baseT-int64(15*time.Minute)), "stale out-of-order arrival outside window must not count")
	for i := range 20 {
		stStore.Record("k2", baseT+int64(i)*int64(time.Second))
	}
	// Delayed earlier timestamp inside window must not displace the 16 newest entries.
	stStore.Record("k2", baseT+int64(time.Second))
	assert.Equal(t, syntheticFormEmailMaxSlots, stStore.ActiveCount("k2", baseT+25*int64(time.Second)))

	formPol := &PolicySubset{Name: "synthetic-form-email-test"}
	formPol.Hosts = []string{"app.example.com", "other.example.com"}
	formPol.Session.CookieName = "sid"
	formPol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	formPol.Decoys = []DecoySpec{{ID: "d", Type: "text_template", Paths: []string{"/.env"}, Body: "K=1\n"}}
	formPol.Routing.ProtectedWrites = []ProtectedWriteSpec{
		{Method: http.MethodPost, Path: "/api/forms/contact", Action: "contact"},
		{Method: http.MethodPost, Path: "/graphql", Action: "graphql", GraphQLMutationsOnly: true},
	}
	formPol.Rules = []CELRuleSpec{
		{
			ID:     "synthetic-form-observe",
			Action: CELActionObserve,
			When:   `synthetic_form_email`,
		},
		{
			ID:        "synthetic-form-lower-priority",
			Action:    CELActionObserve,
			ActorType: ActorAIAgent,
			When:      `synthetic_form_email_count >= 3`,
		},
	}
	require.NoError(t, formPol.Validate())

	// Policy validation must reject synthetic_form_email rules when no protected_writes exist.
	noPWPol := &PolicySubset{Name: "no-pw-synth"}
	noPWPol.Session.CookieName = "sid"
	noPWPol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	noPWPol.Decoys = []DecoySpec{{ID: "d", Type: "text_template", Paths: []string{"/.env"}, Body: "K=1\n"}}
	noPWPol.Rules = []CELRuleSpec{{ID: "r1", Action: CELActionObserve, When: `synthetic_form_email`}}
	require.ErrorContains(t, noPWPol.Validate(), "routing.protected_writes")

	// Forward-auth validation must reject even an allow rule referencing synthetic_form_email.
	faAllowPol := &PolicySubset{Name: "fa-allow-synth"}
	faAllowPol.Hosts = []string{"fa.example.com"}
	faAllowPol.Session.CookieName = "sid"
	faAllowPol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	faAllowPol.Decoys = []DecoySpec{{ID: "d", Type: "text_template", Paths: []string{"/.env"}, Body: "K=1\n"}}
	faAllowPol.Routing.ProtectedWrites = []ProtectedWriteSpec{{Method: http.MethodPost, Path: "/submit", Action: "submit"}}
	faAllowPol.Rules = []CELRuleSpec{{ID: "allow-synth", Action: CELActionAllow, When: `!synthetic_form_email`}}
	require.NoError(t, faAllowPol.Validate())
	faRouter, err := NewRouter([]*PolicySubset{faAllowPol}, nil, Options{Mode: ModeShadow})
	require.NoError(t, err)
	t.Cleanup(func() { _ = faRouter.Close() })
	require.ErrorContains(t, faRouter.ValidateForwardAuthCompatibility(), "forward-auth")

	formSrv := NewServer(formPol, nil, Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = formSrv.Close() })

	postForm := func(host, ip, cookie, ua, body string) *RequestContext {
		h := map[string]string{
			":authority":               host,
			"x-envoy-external-address": ip,
			"user-agent":               ua,
			"content-type":             "application/json",
		}
		if cookie != "" {
			h["cookie"] = "sid=" + cookie
		}
		rc, _ := formSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/forms/contact", h, false)
		_ = formSrv.EvaluateHTTPBody(rc, []byte(body), false)
		return rc
	}

	truncUA := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
	// Read-only GraphQL POST query carrying a synthetic email lookup variable must NOT increment form-mailer counter.
	gqlHdrs := map[string]string{
		":authority":               "app.example.com",
		"x-envoy-external-address": "203.0.113.71",
		"cookie":                   "sid=sf-1",
		"user-agent":               truncUA,
		"content-type":             "application/json",
	}
	rcGQL, _ := formSrv.EvaluateHTTPHeaders(http.MethodPost, "/graphql", gqlHdrs, false)
	_ = formSrv.EvaluateHTTPBody(rcGQL, []byte(`{"query":"query FindUser($email: String!) { user(email: $email) { id } }","variables":{"email":"probe@example.invalid"}}`), false)
	assert.Zero(t, rcGQL.SyntheticFormEmailCount, "read-only GraphQL query must not count as synthetic form-mailer abuse")

	rcF1 := postForm("app.example.com", "203.0.113.71", "sf-1", truncUA, `{"email":"probe1@example.invalid"}`)
	assert.False(t, rcF1.SyntheticFormEmailFlagged)
	assert.Equal(t, 1, rcF1.SyntheticFormEmailCount)

	// Legitimate email must not increment the synthetic counter.
	rcLegit := postForm("app.example.com", "203.0.113.71", "sf-1", truncUA, `{"email":"real.user@company.io"}`)
	assert.False(t, rcLegit.SyntheticFormEmailFlagged)
	assert.Equal(t, 1, rcLegit.SyntheticFormEmailCount)

	// Multipart file attachment carrying @example.invalid must NOT increment, while a multipart text field DOES.
	mpFileOnly := "--mf1\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"sample.txt\"\r\nContent-Type: text/plain\r\n\r\nprobe@example.invalid\r\n--mf1--\r\n"
	mpHdrs := map[string]string{
		":authority":               "app.example.com",
		"x-envoy-external-address": "203.0.113.71",
		"cookie":                   "sid=sf-1",
		"user-agent":               truncUA,
		"content-type":             "multipart/form-data; boundary=mf1",
	}
	rcMPFile, _ := formSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/forms/contact", mpHdrs, false)
	_ = formSrv.EvaluateHTTPBody(rcMPFile, []byte(mpFileOnly), false)
	assert.Equal(t, 1, rcMPFile.SyntheticFormEmailCount, "uploaded file content must not increment synthetic form email counter")

	// Multipart part without a FormName or truncated before closing boundary must NOT increment.
	mpNoName := "--mf1\r\nContent-Type: text/plain\r\n\r\nprobe@example.invalid\r\n--mf1--\r\n"
	rcMPNoName, _ := formSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/forms/contact", mpHdrs, false)
	_ = formSrv.EvaluateHTTPBody(rcMPNoName, []byte(mpNoName), false)
	assert.Equal(t, 1, rcMPNoName.SyntheticFormEmailCount, "part without FormName must not increment")

	mpTrunc := "--mf1\r\nContent-Disposition: form-data; name=\"email\"\r\n\r\nprobe@example.invalid"
	rcMPTrunc, _ := formSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/forms/contact", mpHdrs, false)
	_ = formSrv.EvaluateHTTPBody(rcMPTrunc, []byte(mpTrunc), false)
	assert.Equal(t, 1, rcMPTrunc.SyntheticFormEmailCount, "truncated multipart field without closing boundary must not increment")

	mpTextField := "--mf1\r\nContent-Disposition: form-data; name=\"email\"\r\n\r\nprobe2@guerrillamailblock.com\r\n--mf1--\r\n"
	rcF2, _ := formSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/forms/contact", mpHdrs, false)
	_ = formSrv.EvaluateHTTPBody(rcF2, []byte(mpTextField), false)
	assert.False(t, rcF2.SyntheticFormEmailFlagged)
	assert.Equal(t, 2, rcF2.SyntheticFormEmailCount)

	// Threshold-crossing 3rd write itself must match the CEL rule during OnRequestBody.
	rcF3 := postForm("app.example.com", "203.0.113.71", "sf-1", truncUA, `{"email":"zzq4821a@example.org"}`)
	assert.True(t, rcF3.SyntheticFormEmailFlagged)
	assert.Equal(t, 3, rcF3.SyntheticFormEmailCount)
	assert.Equal(t, "synthetic-form-observe", rcF3.MatchedCELRuleID, "threshold-crossing write must match body-phase CEL rule immediately")
	assert.True(t, rcF3.SeveralSignsFlagged, "truncated UA + synthetic_form_email must elevate several_signs")
	assert.True(t, hasAsyncEvalSignal(rcF3, time.Now().UnixMilli()))

	// Cookieless caller crossing threshold on 3rd POST must ALSO match CEL immediately during body phase.
	_ = postForm("app.example.com", "203.0.113.79", "", truncUA, `{"email":"c1@example.invalid"}`)
	_ = postForm("app.example.com", "203.0.113.79", "", truncUA, `{"email":"c2@example.invalid"}`)
	rcCookieless3 := postForm("app.example.com", "203.0.113.79", "", truncUA, `{"email":"c3@example.invalid"}`)
	assert.True(t, rcCookieless3.SyntheticFormEmailFlagged)
	assert.Equal(t, "synthetic-form-observe", rcCookieless3.MatchedCELRuleID)

	// Follow-up protected write with a benign email leaves count unchanged at 3: header winner
	// "synthetic-form-observe" must stay intact and lower-priority "synthetic-form-lower-priority"
	// must NOT be promoted during OnRequestBody.
	rcNoChange := postForm("app.example.com", "203.0.113.71", "sf-1", truncUA, `{"email":"benign@company.io"}`)
	assert.Equal(t, 3, rcNoChange.SyntheticFormEmailCount)
	assert.Equal(t, "synthetic-form-observe", rcNoChange.MatchedCELRuleID, "lower-priority dual-phase rule must not overtake header winner when body left signal unchanged")

	// Follow-up request on the same host exposes synthetic_form_email to CEL; other host stays isolated.
	rcFollow, _ := formSrv.EvaluateHTTPHeaders(http.MethodGet, "/status", map[string]string{
		":authority":               "app.example.com",
		"x-envoy-external-address": "203.0.113.71",
		"cookie":                   "sid=sf-1",
		"user-agent":               truncUA,
	}, true)
	assert.True(t, rcFollow.SyntheticFormEmailFlagged)
	assert.Equal(t, "synthetic-form-observe", rcFollow.MatchedCELRuleID)

	rcOtherHost, _ := formSrv.EvaluateHTTPHeaders(http.MethodGet, "/status", map[string]string{
		":authority":               "other.example.com",
		"x-envoy-external-address": "203.0.113.71",
		"cookie":                   "sid=sf-1",
		"user-agent":               truncUA,
	}, true)
	assert.False(t, rcOtherHost.SyntheticFormEmailFlagged)
	assert.False(t, rcOtherHost.SeveralSignsFlagged)
	assert.Empty(t, rcOtherHost.MatchedCELRuleID)

	// Symmetric MediumSignalCount / SeveralSignsFlagged decrement when an inherited flag clears.
	clearRC := &RequestContext{
		SessionCookieBound:        true,
		SessionHash:               "sess-clear",
		Headers:                   map[string]string{":authority": "app.example.com"},
		SyntheticFormEmailFlagged: true,
		MediumSignalCount:         2,
		SeveralSignsFlagged:       true,
	}
	formSrv.applySyntheticFormEmail(clearRC, false)
	assert.False(t, clearRC.SyntheticFormEmailFlagged)
	assert.Equal(t, 1, clearRC.MediumSignalCount)
	assert.False(t, clearRC.SeveralSignsFlagged)
}
