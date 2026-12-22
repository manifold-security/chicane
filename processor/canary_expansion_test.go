package processor

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNonPHPPackConfigAndWebshellTraps(t *testing.T) {
	t.Parallel()

	packBytes, err := os.ReadFile(filepath.Join("..", "policies", "packs", "non_php_stack.yaml"))
	require.NoError(t, err)
	tmpDir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(tmpDir, "packs"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(tmpDir, "packs", "non_php_stack.yaml"), packBytes, 0o600))
	tmpYAML := filepath.Join(tmpDir, "site.yaml")
	raw := `name: non-php-webshell-test
imports:
  - packs/non_php_stack.yaml
session:
  cookie_name: sid
  hash_salt: non-php-webshell-test-salt-at-least-32-bytes
`
	require.NoError(t, os.WriteFile(tmpYAML, []byte(raw), 0o600))
	loaded, err := LoadPolicy(tmpYAML)
	require.NoError(t, err)

	srv := NewServer(loaded, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	defer func() { _ = srv.Close() }()

	// Custom PHP config backup trap returns convincing DB creds with watermarked canary token.
	rcCfg, decCfg := srv.EvaluateHTTPHeaders(http.MethodGet, "/config.php.bak", map[string]string{"user-agent": "python-httpx/0.28.1"}, true)
	require.Equal(t, HTTPActionImmediate, decCfg.Action)
	require.Equal(t, http.StatusOK, decCfg.Immediate.StatusCode)
	assert.True(t, rcCfg.CanaryTripped)
	assert.Contains(t, string(decCfg.Immediate.Body), "$db_pass = 'phpdb_")

	// Fake PHP webshell trap returns convincing www-data output carrying watermarked backup token.
	rcShell, decShell := srv.EvaluateHTTPHeaders(http.MethodGet, "/shell.php", map[string]string{"user-agent": "python-httpx/0.28.1"}, true)
	require.Equal(t, HTTPActionImmediate, decShell.Action)
	require.Equal(t, http.StatusOK, decShell.Immediate.StatusCode)
	assert.True(t, rcShell.CanaryTripped)
	assert.Contains(t, string(decShell.Immediate.Body), "uid=33(www-data)")
	assert.Contains(t, string(decShell.Immediate.Body), "BACKUP_TOKEN=wsh_")
}

func TestJSBundleLureGenerationAndVerification(t *testing.T) {
	t.Parallel()

	pol := &PolicySubset{
		Name: "js-lure-policy",
		Decoys: []DecoySpec{
			{ID: "auth", Type: "synthetic_auth_trap", Paths: []string{"/api/internal/auth/token"}},
			{ID: "mcp", Type: "synthetic_mcp_trap", Paths: []string{"/internal/mcp"}},
		},
	}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "js-lure-test-salt-at-least-32-bytes"

	pack, err := GenerateLurePack(pol, LurePackOptions{
		BaseURL:   "https://app.example.test",
		PlantID:   "web-bundle-prod",
		IncludeJS: true,
	})
	require.NoError(t, err)
	jsSnippet, ok := pack.Files["fallback-telemetry.js"]
	require.True(t, ok, "expected fallback-telemetry.js when IncludeJS is true")
	assert.Contains(t, jsSnippet, "__INTERNAL_DIAGNOSTICS_FALLBACK__")
	assert.Contains(t, jsSnippet, pack.CanaryToken)
	assert.Contains(t, jsSnippet, "https://app.example.test/api/internal/auth/token")
	assert.Contains(t, jsSnippet, "https://app.example.test/internal/mcp")
	assert.NotContains(t, jsSnippet, "/api/v2/graphql", "monitored JS lure must omit unconfigured trap endpoints")
	assert.NotContains(t, jsSnippet, "/internal/sts/credentials", "monitored JS lure must omit unconfigured trap endpoints")
	assert.NotContains(t, jsSnippet, "honeypot")
	assert.NotContains(t, jsSnippet, "canary")

	// Standalone JS lure honors explicit --base-url when supplied, and omits endpoints when omitted.
	standalonePack, err := GenerateStandaloneLurePack(StandaloneLureOptions{
		BaseURL:   "https://edge.example.test/app",
		PlantID:   "web-01",
		IncludeJS: true,
	})
	require.NoError(t, err)
	assert.Contains(t, standalonePack.Files["fallback-telemetry.js"], "https://edge.example.test/app/api/internal/auth/token")

	standaloneNoBase, err := GenerateStandaloneLurePack(StandaloneLureOptions{
		PlantID:   "web-01",
		IncludeJS: true,
	})
	require.NoError(t, err)
	assert.NotContains(t, standaloneNoBase.Files["fallback-telemetry.js"], "/api/internal/auth/token")

	// Token embedded inside the JS snippet verifies cryptographically back to PlantID.
	pid, _, verified := extractVerifiedLureToken(pol.Session.HashSalt, pol.Name, jsSnippet)
	assert.True(t, verified)
	assert.Equal(t, "web-bundle-prod", pid)
}

func TestDecoyVHostRobotsDisallowPathsAndScaffoldOptIn(t *testing.T) {
	t.Parallel()

	yamlBytes, res, err := ScaffoldDecoyPolicyYAML(context.Background(), ScaffoldOptions{
		SiteName:           "Acme Corp",
		DecoyHosts:         []string{"staging-api.acme.test"},
		IncludeRobotsTraps: true,
	})
	require.NoError(t, err)
	assert.Equal(t, 100, res.CoveragePercent)

	pol, err := ParsePolicyBytes(yamlBytes)
	require.NoError(t, err)
	assert.NotEmpty(t, pol.DecoyVHost.RobotsDisallowPaths)
	pol.Session.HashSalt = "robots-trap-test-salt-at-least-32-bytes"

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	defer func() { _ = srv.Close() }()

	rc, dec := srv.EvaluateHTTPHeaders(http.MethodGet, "/robots.txt", map[string]string{"user-agent": "Googlebot/2.1"}, true)
	require.Equal(t, HTTPActionImmediate, dec.Action)
	require.Equal(t, http.StatusOK, dec.Immediate.StatusCode)
	assert.False(t, rc.CanaryTripped, "/robots.txt must never taint polite crawlers")
	body := string(dec.Immediate.Body)
	assert.Contains(t, body, "Disallow: /api/internal/auth/token\n")
	assert.Contains(t, body, "Disallow: /internal/sts/credentials\n")
	assert.Contains(t, body, "Disallow: /\n")

	// Explicit YAML !!binary scalar in robots_disallow_paths must be rejected before JSON marshal.
	_, err = ParsePolicyBytes([]byte("name: bin-robots\nhosts: [stg.example.test]\nsession:\n  cookie_name: sid\ndecoy_vhost:\n  enabled: true\n  robots_disallow_paths: [!!binary L2FkbWlu]\n"))
	require.Error(t, err)

	// Any decoy (not just intent_probe) claiming /robots.txt must fail when decoy_vhost serves robots.txt.
	_, err = ParsePolicyBytes([]byte("name: robots-conflict\nhosts: [stg.example.test]\nsession:\n  cookie_name: sid\ndecoy_vhost:\n  enabled: true\n  robots_disallow_all: false\n  robots_disallow_paths: [/internal/admin]\ndecoys:\n  - id: probe\n    type: intent_probe\n    paths: [/robots.txt]\n"))
	require.Error(t, err)
	_, err = ParsePolicyBytes([]byte("name: robots-text-conflict\nhosts: [stg.example.test]\nsession:\n  cookie_name: sid\ndecoy_vhost:\n  enabled: true\n  robots_disallow_all: false\n  robots_disallow_paths: [/internal/admin]\ndecoys:\n  - id: txt\n    type: text_template\n    paths: [/robots.txt]\n    body: \"ok\\n\"\n"))
	require.Error(t, err)
}

func TestErrorStatusResponseBreadcrumbsHeaderOnly(t *testing.T) {
	t.Parallel()

	pol := &PolicySubset{
		Name: "err-breadcrumb-test",
		Decoys: []DecoySpec{{
			ID: "build-manifest", Type: "json_template", Paths: []string{"/internal/build-manifest"},
			JSON: map[string]any{"token": "bld_{{canary_token}}"},
		}},
		ResponseBreadcrumbs: []ResponseBreadcrumbSpec{{
			ID:           "err-404-422-hint",
			PathPrefixes: []string{"/api/"},
			TargetPath:   "/internal/build-manifest",
			StatusCodes:  []int{http.StatusNotFound, http.StatusUnprocessableEntity},
			Headers: map[string]string{
				"X-Diag-Manifest": "{{target_path}}",
			},
		}},
	}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "err-breadcrumb-test-salt-at-least-32-bytes"
	require.NoError(t, pol.Validate())

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	defer func() { _ = srv.Close() }()

	// 1. 200 OK must NOT receive error-only breadcrumb headers or Cache-Control mutations!
	rc200, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/items", map[string]string{"user-agent": "Mozilla/5.0"}, true)
	muts200, _ := srv.EvaluateHTTPResponseWithHeadersContext(context.Background(), rc200, http.StatusOK, http.Header{
		"Content-Type":  []string{"application/json"},
		"Cache-Control": []string{"public, max-age=300"},
	})
	assert.Empty(t, muts200["x-diag-manifest"])
	assert.Empty(t, muts200["cache-control"])

	// 2. 422 Unprocessable Entity receives the X-Diag-Manifest breadcrumb pointing to the decoy.
	rc422, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/items?bad=1", map[string]string{"user-agent": "Mozilla/5.0"}, true)
	muts422, _ := srv.EvaluateHTTPResponseWithHeadersContext(context.Background(), rc422, http.StatusUnprocessableEntity, http.Header{
		"Content-Type": []string{"application/json"},
	})
	assert.Equal(t, "/internal/build-manifest", muts422["x-diag-manifest"])

	// 3. Error-only breadcrumb without header cues (HTML-only) must fail validation.
	polBad := &PolicySubset{
		Name: "err-breadcrumb-bad",
		Decoys: []DecoySpec{{
			ID: "build-manifest", Type: "json_template", Paths: []string{"/internal/build-manifest"},
			JSON: map[string]any{"token": "bld_{{canary_token}}"},
		}},
		ResponseBreadcrumbs: []ResponseBreadcrumbSpec{{
			ID:           "bad-html-on-404",
			Paths:        []string{"/missing"},
			TargetPath:   "/internal/build-manifest",
			StatusCodes:  []int{http.StatusNotFound},
			HTMLHeadLink: true,
		}},
	}
	polBad.Session.CookieName = "sid"
	require.Error(t, polBad.Validate())

	// Explicit empty status_codes: [] must be rejected (only omission selects default [200]).
	polEmptySC := &PolicySubset{
		Name: "err-breadcrumb-empty-sc",
		Decoys: []DecoySpec{{
			ID: "build-manifest", Type: "json_template", Paths: []string{"/internal/build-manifest"},
			JSON: map[string]any{"token": "bld_{{canary_token}}"},
		}},
		ResponseBreadcrumbs: []ResponseBreadcrumbSpec{{
			ID:          "empty-sc",
			Paths:       []string{"/api"},
			TargetPath:  "/internal/build-manifest",
			StatusCodes: []int{},
			Headers:     map[string]string{"X-Diag": "{{target_path}}"},
		}},
	}
	polEmptySC.Session.CookieName = "sid"
	require.Error(t, polEmptySC.Validate())
}
