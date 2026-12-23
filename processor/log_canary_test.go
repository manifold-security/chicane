package processor

import (
	"compress/gzip"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGenerateLogCanariesAndWebpackChunkRoundTrip(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	// 1. Plain nginx combined log with real multi-segment paths, SPA catch-all filler, and sensitive /admin paths.
	combinedPath := filepath.Join(tmp, "access.log")
	var combined strings.Builder
	for range 4 {
		combined.WriteString(`198.51.100.1 - - [22/Dec/2026:10:00:01 +0000] "GET /rest/products HTTP/1.1" 200 1840 "-" "Mozilla/5.0"` + "\n")
		combined.WriteString(`198.51.100.1 - - [22/Dec/2026:10:00:02 +0000] "GET /rest/user/profile HTTP/1.1" 200 620 "-" "Mozilla/5.0"` + "\n")
		combined.WriteString(`198.51.100.2 - - [22/Dec/2026:10:00:03 +0000] "GET /admin/secret-board HTTP/1.1" 200 940 "-" "Mozilla/5.0"` + "\n")
	}
	// Six distinct SPA unknown paths returning the exact same 200/4096 index.html filler.
	for _, probe := range []string{"/backup", "/backups", "/dump", "/secret", "/secrets", "/unknown-x"} {
		combined.WriteString(`203.0.113.9 - - [22/Dec/2026:10:00:05 +0000] "GET ` + probe + ` HTTP/1.1" 200 4096 "-" "ffuf"` + "\n")
	}
	require.NoError(t, os.WriteFile(combinedPath, []byte(combined.String()), 0o600))

	// 2. Rotated gzipped JSONL log contributing another real API path.
	gzPath := filepath.Join(tmp, "access.log.1.gz")
	gzFile, err := os.Create(gzPath)
	require.NoError(t, err)
	gzw := gzip.NewWriter(gzFile)
	for range 4 {
		_, writeErr := gzw.Write([]byte(`{"uri":"/api/orders","status":200,"bytes_out":1200}` + "\n"))
		require.NoError(t, writeErr)
	}
	require.NoError(t, gzw.Close())
	require.NoError(t, gzFile.Close())

	const secret = "deployment-canary-secret-at-least-16"
	bundle, err := GenerateLogCanaries(LogCanaryOptions{
		Secret:            secret,
		AccessLogs:        []string{gzPath, combinedPath},
		LeaveOut:          []string{"/admin"},
		Count:             6,
		TopLevelCount:     2,
		ScriptDir:         "/assets",
		IgnoreSPACatchAll: true,
	})
	require.NoError(t, err)

	// Deterministic output for the same secret and inputs.
	bundle2, err := GenerateLogCanaries(LogCanaryOptions{
		Secret:            secret,
		AccessLogs:        []string{gzPath, combinedPath},
		LeaveOut:          []string{"/admin"},
		Count:             6,
		TopLevelCount:     2,
		ScriptDir:         "/assets",
		IgnoreSPACatchAll: true,
	})
	require.NoError(t, err)
	assert.Equal(t, bundle, bundle2)

	assert.Len(t, bundle.Routes, 6)
	assert.Len(t, bundle.TopLevelRoutes, 2)
	assert.Len(t, bundle.WebpackChunkPaths, 2)
	assert.Empty(t, bundle.NamedRealPaths, "log-inferred routes must stay private for modeling and never publish in JS by default")
	assert.Contains(t, bundle.ScriptBody, "window.__routes=Object.freeze(")
	assert.Contains(t, bundle.ScriptBody, "window.__chunks=c;")
	assert.Contains(t, bundle.WebpackChunkBody, "self.webpackChunk")

	// Every canary route appears in each extractor shape, and no shape names a path without a trap.
	for _, route := range bundle.Routes {
		assert.Contains(t, bundle.ScriptBody, `{path:"`+route+`"`)
		assert.Contains(t, bundle.ScriptBody, `link:"`+route+`"}`)
	}
	assert.Contains(t, bundle.ScriptBody, `d=["`+bundle.WebpackChunkPaths[0]+`"];`)
	assert.Equal(t, 2, strings.Count(bundle.ScriptBody, "window."), "only __routes and __chunks may be global")
	for _, m := range regexp.MustCompile(`(?:path|link):"([^"]+)"`).FindAllStringSubmatch(bundle.ScriptBody, -1) {
		assert.Contains(t, bundle.Routes, m[1])
	}

	// --leave-out /admin and log-only real routes must never appear in public JS.
	for _, p := range append(append([]string{}, bundle.Routes...), bundle.NamedRealPaths...) {
		assert.False(t, strings.HasPrefix(p, "/admin"), "sensitive prefix leaked: %s", p)
	}
	assert.NotContains(t, bundle.ScriptBody, "/admin")
	assert.NotContains(t, bundle.ScriptBody, "/rest/user/profile")

	// robots.txt disallows ONLY the script (without trailing $) and never exposes decoy routes.
	assert.Equal(t, "Disallow: "+bundle.ScriptPath+"\n", bundle.RobotsDisallowLine)
	assert.False(t, strings.HasSuffix(strings.TrimSpace(bundle.RobotsDisallowLine), "$"))
	for _, r := range bundle.Routes {
		assert.NotContains(t, bundle.RobotsDisallowLine, r)
	}

	// Round-trip: import generated canary-pack.yaml into a real Chicane site policy and verify both
	// webpack chunk paths and canary routes execute cleanly through the live Server pipeline!
	outDir := filepath.Join(tmp, "out")
	written, err := WriteLogCanaryBundle(bundle, outDir)
	require.NoError(t, err)
	assert.Len(t, written, 4)

	sitePolicy := `
name: log-canary-roundtrip
hosts:
  - shop.example.com
imports:
  - ./out/canary-pack.yaml
session:
  cookie_name: session_id
  hash_salt: roundtrip-salt-16-bytes-min
routing:
  static_prefixes:
    - /static/
`
	policyFile := filepath.Join(tmp, "site.yaml")
	require.NoError(t, os.WriteFile(policyFile, []byte(sitePolicy), 0o600))

	pol, err := LoadPolicy(policyFile)
	require.NoError(t, err)
	srv := NewServer(pol, nil, Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// Fetching either fake webpack chunk URL triggers a 200 OK JavaScript decoy and taints the session.
	for _, chunkPath := range bundle.WebpackChunkPaths {
		rc, dec := srv.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			chunkPath,
			map[string]string{
				"cookie":     "session_id=chunk-harvester",
				"user-agent": "Mozilla/5.0 (spa-api-recon)",
			},
			true,
			HTTPRequestOptions{ClientIP: "198.51.100.77", ClientIPResolved: true},
		)
		require.Equal(t, HTTPActionImmediate, dec.Action)
		assert.Equal(t, http.StatusOK, dec.Immediate.StatusCode)
		assert.Contains(t, string(dec.Immediate.Body), "self.webpackChunk")
		assert.True(t, rc.ReconConfirmed)
	}

	// Fetching a derived API canary route returns 200 OK JSON with a minted canary token and cursor.
	_, dec := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		bundle.Routes[0],
		map[string]string{"cookie": "session_id=route-prober", "user-agent": "curl/8.5.0"},
		true,
		HTTPRequestOptions{ClientIP: "198.51.100.78", ClientIPResolved: true},
	)
	require.Equal(t, HTTPActionImmediate, dec.Action)
	assert.Equal(t, http.StatusOK, dec.Immediate.StatusCode)
	assert.Contains(t, string(dec.Immediate.Body), `"next_cursor"`)
	assert.Contains(t, string(dec.Immediate.Body), `"service_token"`)
}

func TestGenerateLogCanariesCollisionAndValidationEdgeCases(t *testing.T) {
	t.Parallel()
	const secret = "edge-case-canary-secret-at-least-16"

	t.Run("reserves 401/403 authenticated routes and identical-size real routes", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		logPath := filepath.Join(tmp, "auth.jsonl")
		var lines strings.Builder
		// Five real API endpoints returning the exact same 200/512 payload (>=3 times each)
		// PLUS an authenticated /api/exports endpoint returning only 401.
		for range 3 {
			for _, p := range []string{"/api/orders", "/api/users", "/api/items", "/api/billing", "/api/accounts"} {
				lines.WriteString(`{"uri":"` + p + `","status":200,"bytes_out":512}` + "\n")
			}
		}
		lines.WriteString(`{"uri":"/api/exports","status":401,"bytes_out":64}` + "\n")
		require.NoError(t, os.WriteFile(logPath, []byte(lines.String()), 0o600))

		b, err := GenerateLogCanaries(LogCanaryOptions{
			Secret:     secret,
			AccessLogs: []string{logPath},
			Count:      4,
		})
		require.NoError(t, err)
		for _, r := range b.Routes {
			assert.NotEqual(t, "/api/exports", r, "authenticated 401 path must never be claimed as a decoy")
			assert.NotEqual(t, "/api/orders", r)
			assert.NotEqual(t, "/api/users", r)
		}
		assert.True(t, strings.HasPrefix(b.ScriptPath, "/_chunks/"), "default script dir avoids /assets static prefix")
	})

	t.Run("rejects malformed script-dir, unrecognized non-empty log, and leave-out root", func(t *testing.T) {
		t.Parallel()
		_, err := GenerateLogCanaries(LogCanaryOptions{
			Secret:    secret,
			RealPaths: []string{"/api/orders"},
			ScriptDir: "/static%zz",
		})
		require.ErrorContains(t, err, "percent-escape")

		tmp := t.TempDir()
		badLog := filepath.Join(tmp, "garbage.log")
		require.NoError(t, os.WriteFile(badLog, []byte("not a valid log line\nstill garbage\n"), 0o600))
		_, err = GenerateLogCanaries(LogCanaryOptions{
			Secret:     secret,
			AccessLogs: []string{badLog},
		})
		require.ErrorContains(t, err, "0 recognized")

		// --leave-out / excludes every candidate path (including script-dir and fallback /api/...).
		_, err = GenerateLogCanaries(LogCanaryOptions{
			Secret:    secret,
			RealPaths: []string{"/about"},
			LeaveOut:  []string{"/"},
			Count:     2,
		})
		require.ErrorContains(t, err, "leave-out")
	})

	t.Run("rederives webpack chunk path when colliding with --avoid", func(t *testing.T) {
		t.Parallel()
		base, err := GenerateLogCanaries(LogCanaryOptions{
			Secret:    secret,
			RealPaths: []string{"/api/orders"},
			Count:     2,
		})
		require.NoError(t, err)

		avoided := base.WebpackChunkPaths[0]
		alt, err := GenerateLogCanaries(LogCanaryOptions{
			Secret:     secret,
			RealPaths:  []string{"/api/orders"},
			AvoidPaths: []string{avoided},
			Count:      2,
		})
		require.NoError(t, err)
		assert.NotContains(t, alt.WebpackChunkPaths, avoided)
		assert.NotEqual(t, avoided, alt.ScriptPath)
	})

	t.Run("rejects suspicious leave-out, reserves 204/405, excludes 403+200 staff routes from JS, and supports versioned APIs", func(t *testing.T) {
		t.Parallel()
		_, err := GenerateLogCanaries(LogCanaryOptions{
			Secret:    secret,
			RealPaths: []string{"/api/v2/orders"},
			LeaveOut:  []string{"/internal/./"},
		})
		require.ErrorContains(t, err, "leave-out")

		tmp := t.TempDir()
		logPath := filepath.Join(tmp, "mixed.jsonl")
		var lines strings.Builder
		for range 4 {
			lines.WriteString(`{"uri":"/api/v2/orders","status":200,"bytes_out":1400}` + "\n")
			// Staff route returning both 403 and 200 must stay reserved AND out of public JS examples.
			lines.WriteString(`{"uri":"/api/v2/staff","status":200,"bytes_out":900}` + "\n")
		}
		lines.WriteString(`{"uri":"/api/v2/staff","status":403,"bytes_out":40}` + "\n")
		lines.WriteString(`{"uri":"/api/v2/webhooks","status":405,"bytes_out":20}` + "\n")
		// Five distinct 204 No Content endpoints must NOT be discarded as SPA catch-all filler.
		for _, p := range []string{"/api/v2/backups", "/api/v2/exports", "/api/v2/tokens", "/api/v2/secrets", "/api/v2/keys"} {
			lines.WriteString(`{"uri":"` + p + `","status":204,"bytes_out":0}` + "\n")
		}
		require.NoError(t, os.WriteFile(logPath, []byte(lines.String()), 0o600))

		b, err := GenerateLogCanaries(LogCanaryOptions{
			Secret:     secret,
			AccessLogs: []string{logPath},
			Count:      3,
		})
		require.NoError(t, err)
		assert.NotContains(t, b.NamedRealPaths, "/api/v2/staff")
		assert.NotContains(t, b.ScriptBody, "/api/v2/staff")
		for _, r := range b.Routes {
			assert.True(t, strings.HasPrefix(r, "/api/v2/"), "versioned parent preserved: %s", r)
			assert.NotEqual(t, "/api/v2/webhooks", r)
			assert.NotEqual(t, "/api/v2/backups", r)
			assert.NotEqual(t, "/api/v2/exports", r)
		}
	})

	t.Run("reserves 422, identical-size single-hit real routes by default, keeps SSO 302 private, and validates --avoid and --script-dir", func(t *testing.T) {
		t.Parallel()
		// Invalid --avoid must fail loudly instead of silently skipping reservation.
		_, err := GenerateLogCanaries(LogCanaryOptions{
			Secret:     secret,
			RealPaths:  []string{"/api/orders"},
			AvoidPaths: []string{"/api//exports"},
		})
		require.ErrorContains(t, err, "avoid")

		// --script-dir under --leave-out must be rejected.
		_, err = GenerateLogCanaries(LogCanaryOptions{
			Secret:    secret,
			RealPaths: []string{"/api/orders"},
			LeaveOut:  []string{"/internal"},
			ScriptDir: "/internal/chunks",
		})
		require.ErrorContains(t, err, "leave-out")

		tmp := t.TempDir()
		logPath := filepath.Join(tmp, "conservative.jsonl")
		var lines strings.Builder
		for range 4 {
			lines.WriteString(`{"uri":"/api/orders","status":200,"bytes_out":1400}` + "\n")
			// Staff route redirecting unauthenticated callers to SSO 302 must stay out of public JS.
			lines.WriteString(`{"uri":"/staff/console","status":302,"bytes_out":0}` + "\n")
		}
		// Live POST endpoint that only returned 422 validation error in sampled logs.
		lines.WriteString(`{"uri":"/api/exports","status":422,"bytes_out":120}` + "\n")
		// Five distinct single-hit real routes returning identical 200/512 payload must stay reserved by default!
		for _, p := range []string{"/api/backups", "/api/tokens", "/api/secrets", "/api/keys", "/api/audits"} {
			lines.WriteString(`{"uri":"` + p + `","status":200,"bytes_out":512}` + "\n")
		}
		require.NoError(t, os.WriteFile(logPath, []byte(lines.String()), 0o600))

		b, err := GenerateLogCanaries(LogCanaryOptions{
			Secret:     secret,
			AccessLogs: []string{logPath},
			Count:      3,
		})
		require.NoError(t, err)
		assert.NotContains(t, b.ScriptBody, "/staff/console")
		assert.Empty(t, b.NamedRealPaths)
		for _, r := range b.Routes {
			assert.NotEqual(t, "/api/exports", r, "422 route must stay reserved")
			assert.NotEqual(t, "/api/backups", r, "identical-size real route must stay reserved by default")
			assert.NotEqual(t, "/api/tokens", r)
			assert.NotEqual(t, "/api/secrets", r)
			assert.NotEqual(t, "/api/keys", r)
			assert.NotEqual(t, "/api/audits", r)
		}
	})
}
