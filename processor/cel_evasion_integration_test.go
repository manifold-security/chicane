//go:build integration

package processor

import (
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/manifold-security/chicane/envoytest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const envoyDuplicateHeaderPolicy = `
name: envoy-duplicate-header
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
rules:
  - id: debug-token
    action: shadow
    when: 'path == "/api/payout" && header(headers, "x-debug-token") != ""'
decoys:
  - id: shadow-payout
    type: stateful_shadow_crud
    paths: ["/api/payout"]
    confirmation_prefix: PAY-
    persist_fields: ["destination_id"]
`

// Real Envoy forwards both X-Debug-Token lines, and the upstream reads the first.
// The rule must therefore fire even when the last line is empty.
func TestIntegrationRealEnvoyDuplicateHeaderRule(t *testing.T) {
	srv := newEvasionServer(t, envoyDuplicateHeaderPolicy)

	var mu sync.Mutex
	seenByPath := map[string][]string{}
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenByPath[r.URL.Path] = append(seenByPath[r.URL.Path], r.Header.Get("X-Debug-Token"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	envoyEndpoint := envoytest.Start(t, "../deploy/envoy/envoy.yaml", upstream, srv)
	httpClient := &http.Client{Timeout: 5 * time.Second}

	post := func(path string) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, envoyEndpoint+path, strings.NewReader(`{"destination_id":"dst-1"}`))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Cookie", "sid=envoy-duplicate-header")
		req.Header.Add("X-Debug-Token", "admin-token")
		req.Header.Add("X-Debug-Token", "")
		resp, err := httpClient.Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
	}

	post("/api/unruled")
	post("/api/payout")

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []string{"admin-token"}, seenByPath["/api/unruled"], "premise: the upstream acts on the first line")
	assert.Empty(t, seenByPath["/api/payout"], "the payout must be shadowed, not forwarded")
}
