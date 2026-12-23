package processor

import (
	"compress/gzip"
	"net/http"
	"os"
	"path/filepath"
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
		Secret:        secret,
		AccessLogs:    []string{gzPath, combinedPath},
		LeaveOut:      []string{"/admin"},
		Count:         6,
		TopLevelCount: 2,
		ScriptDir:     "/assets",
	})
	require.NoError(t, err)

	// Deterministic output for the same secret and inputs.
	bundle2, err := GenerateLogCanaries(LogCanaryOptions{
		Secret:        secret,
		AccessLogs:    []string{gzPath, combinedPath},
		LeaveOut:      []string{"/admin"},
		Count:         6,
		TopLevelCount: 2,
		ScriptDir:     "/assets",
	})
	require.NoError(t, err)
	assert.Equal(t, bundle, bundle2)

	assert.Len(t, bundle.Routes, 6)
	assert.Len(t, bundle.TopLevelRoutes, 2)
	assert.Len(t, bundle.WebpackChunkPaths, 2)
	assert.Contains(t, bundle.ScriptBody, "window.__routes=Object.freeze(")
	assert.Contains(t, bundle.ScriptBody, "window.__chunks=c;")
	assert.Contains(t, bundle.WebpackChunkBody, "self.webpackChunk")

	// --leave-out /admin must never appear in routes or named real paths.
	for _, p := range append(append([]string{}, bundle.Routes...), bundle.NamedRealPaths...) {
		assert.False(t, strings.HasPrefix(p, "/admin"), "sensitive prefix leaked: %s", p)
	}
	assert.NotContains(t, bundle.ScriptBody, "/admin")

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
