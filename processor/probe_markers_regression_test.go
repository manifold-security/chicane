package processor

import (
	"encoding/base64"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
		"/uploads/i13245sched.php",
		"/public/i13245sched.sh",
		"/public/i13856agent.py",
		"/cgi-bin/i9041_check.cgi",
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
