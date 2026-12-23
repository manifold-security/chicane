package proxy

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/manifold-security/chicane/processor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const debugTokenPolicy = `{
	"name": "duplicate-header-demo",
	"session": {"cookie_name": "sid", "hash_salt": "test-salt-at-least-thirty-two-characters-long-1234"},
	"rules": [
		{"id": "debug-token", "action": "shadow", "when": "path == \"/api/payout\" && header(headers, \"x-debug-token\") != \"\""}
	],
	"decoys": [
		{"id": "shadow_payout", "type": "stateful_shadow_crud", "paths": ["/api/payout"], "confirmation_prefix": "PAY-", "persist_fields": ["destination_id"]}
	]
}`

// The upstream reads the first X-Debug-Token line. A second, empty line must not
// carry the request past the rule.
func TestProxyRuleSeesEveryDuplicateHeaderLine(t *testing.T) {
	t.Parallel()

	var upstreamHits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	var pol processor.PolicySubset
	require.NoError(t, json.Unmarshal([]byte(debugTokenPolicy), &pol))
	require.NoError(t, pol.Validate())
	router, err := processor.NewRouter([]*processor.PolicySubset{&pol}, slog.New(slog.DiscardHandler), processor.Options{
		Mode: processor.ModeShadow,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = router.Close() })

	u, err := url.Parse(upstream.URL)
	require.NoError(t, err)
	h, err := NewHandler(router, u, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	proxySrv := httptest.NewServer(h)
	defer proxySrv.Close()

	payout := func(tokenLines ...string) {
		req, reqErr := http.NewRequest(http.MethodPost, proxySrv.URL+"/api/payout", strings.NewReader(`{"destination_id":"dst-1"}`))
		require.NoError(t, reqErr)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Cookie", "sid=duplicate-header-attacker")
		for _, line := range tokenLines {
			req.Header.Add("X-Debug-Token", line)
		}
		resp, doErr := proxySrv.Client().Do(req)
		require.NoError(t, doErr)
		_ = resp.Body.Close()
	}

	payout()
	assert.Equal(t, int64(1), upstreamHits.Load(), "no token header: forwarded")

	payout("admin-token")
	assert.Equal(t, int64(1), upstreamHits.Load(), "single line: shadowed")

	payout("admin-token", "")
	assert.Equal(t, int64(1), upstreamHits.Load(), "token first, empty last: shadowed")
}

const proxyMetadataPolicy = `{
	"name": "proxy-metadata-demo",
	"session": {"cookie_name": "sid", "hash_salt": "test-salt-at-least-thirty-two-characters-long-1234"},
	"rules": [
		{"id": "spoofed-proto", "action": "shadow", "when": "path == \"/api/payout\" && header(headers, \"x-forwarded-proto\").contains(\"spoofed\")"},
		{"id": "internal-peer", "action": "shadow", "when": "path == \"/api/payout\" && header(headers, \"x-envoy-external-address\").startsWith(\"10.\")"}
	],
	"decoys": [
		{"id": "shadow_payout", "type": "stateful_shadow_crud", "paths": ["/api/payout"], "confirmation_prefix": "PAY-", "persist_fields": ["destination_id"]}
	]
}`

// Without a trusted fronting proxy, scheme and client address are derived from the connection.
// Repeating those headers must not put the client's own values in front of rules, even when
// the last line equals the derived value.
func TestProxyHidesUntrustedProxyMetadataFromRules(t *testing.T) {
	t.Parallel()

	var upstreamHits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	var pol processor.PolicySubset
	require.NoError(t, json.Unmarshal([]byte(proxyMetadataPolicy), &pol))
	require.NoError(t, pol.Validate())
	router, err := processor.NewRouter([]*processor.PolicySubset{&pol}, slog.New(slog.DiscardHandler), processor.Options{
		Mode: processor.ModeShadow,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = router.Close() })

	u, err := url.Parse(upstream.URL)
	require.NoError(t, err)
	h, err := NewHandler(router, u, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	proxySrv := httptest.NewServer(h)
	defer proxySrv.Close()

	for _, tc := range []struct {
		header string
		lines  []string
	}{
		{header: "X-Forwarded-Proto", lines: []string{"spoofed", "spoofed"}},
		{header: "X-Forwarded-Proto", lines: []string{"spoofed", "http"}},
		{header: "X-Envoy-External-Address", lines: []string{"10.0.0.1", "10.0.0.1"}},
		{header: "X-Envoy-External-Address", lines: []string{"10.0.0.1", "127.0.0.1"}},
	} {
		before := upstreamHits.Load()

		req, reqErr := http.NewRequest(http.MethodPost, proxySrv.URL+"/api/payout", strings.NewReader(`{"destination_id":"dst-1"}`))
		require.NoError(t, reqErr)
		req.Header.Set("Content-Type", "application/json")
		for _, line := range tc.lines {
			req.Header.Add(tc.header, line)
		}
		resp, doErr := proxySrv.Client().Do(req)
		require.NoError(t, doErr)
		_ = resp.Body.Close()

		assert.Equal(t, before+1, upstreamHits.Load(), "%s %v must not reach rules", tc.header, tc.lines)
	}
}

const forwardAuthTokenPolicy = `{
	"name": "forward-auth-repeated-header",
	"session": {"cookie_name": "sid", "hash_salt": "test-salt-at-least-thirty-two-characters-long-1234"},
	"rules": [
		{"id": "debug-token", "action": "decoy", "decoy_id": "bait", "when": "header(headers, \"x-debug-token\") == \"admin-token\""}
	],
	"decoys": [
		{"id": "bait", "type": "text_template", "paths": ["/_internal/bait"], "body": "ok\n"}
	]
}`

// ForwardAuth receives the original request's headers from the fronting proxy, repeated lines included.
func TestForwardAuthRuleSeesEveryHeaderLine(t *testing.T) {
	t.Parallel()

	var pol processor.PolicySubset
	require.NoError(t, json.Unmarshal([]byte(forwardAuthTokenPolicy), &pol))
	require.NoError(t, pol.Validate())
	router, err := processor.NewRouter([]*processor.PolicySubset{&pol}, slog.New(slog.DiscardHandler), processor.Options{
		Mode: processor.ModeShadow,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = router.Close() })

	fa, err := NewForwardAuthHandler(router, slog.New(slog.DiscardHandler))
	require.NoError(t, err)

	status := func(tokenLines ...string) int {
		req := httptest.NewRequest(http.MethodGet, "/_chicane/forward-auth", nil)
		req.RemoteAddr = "127.0.0.1:54321"
		req.Header.Set("X-Forwarded-Method", http.MethodGet)
		req.Header.Set("X-Forwarded-Uri", "/search")
		req.Header.Set("X-Forwarded-Host", "example.com")
		req.Header.Set("X-Forwarded-For", "198.51.100.10")
		for _, line := range tokenLines {
			req.Header.Add("X-Debug-Token", line)
		}
		rec := httptest.NewRecorder()
		fa.ServeHTTP(rec, req)

		return rec.Code
	}

	assert.Equal(t, http.StatusOK, status("other"))
	assert.Equal(t, http.StatusForbidden, status("admin-token"))
	assert.Equal(t, http.StatusForbidden, status("admin-token", "other"), "origin may act on the first line")
}
