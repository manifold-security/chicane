package proxy_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/manifold-security/chicane/processor"
	"github.com/manifold-security/chicane/proxy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProxySlowDripAndJA4MutationEscalationEndToEnd(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("origin-ok"))
	}))
	defer origin.Close()

	polYAML := `name: proxy-drip-e2e
hosts:
  - trap.example.test
session:
  cookie_name: sid
  trust_ingress_ja4: true
  trusted_xff_hops: 1
decoys:
  - id: drip-labyrinth
    type: paginated_labyrinth
    paths:
      - /api/v2/internal/shards
    labyrinth:
      hop_paths:
        - /api/v2/internal/shards
      tarpit_base_ms: 40
      tarpit_max_ms: 400
      tarpit_ja4_mutation_ms: 80
      drip_bytes_per_sec: 5
      drip_min_bytes_per_sec: 3
      drip_ja4_step_bytes_per_sec: 1
      drip_max_duration_ms: 200
      dead_end_page: 2
      dead_end_status: 429
      dead_end_message: "Export rate exceeded."
`
	polPath := filepath.Join(t.TempDir(), "policy.yaml")
	must.NoError(os.WriteFile(polPath, []byte(polYAML), 0o600))
	pol, err := processor.LoadPolicy(polPath)
	must.NoError(err)

	router, err := processor.NewRouter([]*processor.PolicySubset{pol}, nil, processor.Options{Mode: processor.ModeShadow})
	must.NoError(err)
	originURL, err := url.Parse(origin.URL)
	must.NoError(err)

	handler, err := proxy.NewHandler(router, originURL, nil, proxy.Options{
		TrustedProxy: true,
		PreserveHost: true,
	})
	must.NoError(err)

	edge := httptest.NewServer(handler)
	defer edge.Close()

	client := edge.Client()

	// 1. First hit with JA4 A on page 1 -> 200 OK, dripped across >=150ms (40ms tarpit + 200ms drip cap).
	req1, err := http.NewRequestWithContext(t.Context(), http.MethodGet, edge.URL+"/api/v2/internal/shards", nil)
	must.NoError(err)
	req1.Host = "trap.example.test"
	req1.Header.Set("X-Forwarded-For", "198.51.100.88, 10.0.0.1")
	req1.Header.Set("X-JA4", "t13d3112h2_e8f1e7e78f70_b26ce05bbdd6")
	req1.Header.Set("User-Agent", "curl/8.5.0")
	t0 := time.Now()
	resp1, err := client.Do(req1)
	must.NoError(err)
	body1, err := io.ReadAll(resp1.Body)
	must.NoError(err)
	must.NoError(resp1.Body.Close())
	is.Equal(http.StatusOK, resp1.StatusCode)
	is.Contains(string(body1), `"has_more":true`)
	is.GreaterOrEqual(time.Since(t0), 180*time.Millisecond)

	// 2. Retry from same verified IP with mutated JA4 B on page 2 -> 429 dead-end with Retry-After + escalated tarpit & drip.
	req2, err := http.NewRequestWithContext(t.Context(), http.MethodGet, edge.URL+"/api/v2/internal/shards?page=2", nil)
	must.NoError(err)
	req2.Host = "trap.example.test"
	req2.Header.Set("X-Forwarded-For", "198.51.100.88, 10.0.0.1")
	req2.Header.Set("X-JA4", "t13d1711h2_5b57614c22b0_ab7e3b40a677")
	req2.Header.Set("User-Agent", "python-requests/2.32.0")
	t1 := time.Now()
	resp2, err := client.Do(req2)
	must.NoError(err)
	body2, err := io.ReadAll(resp2.Body)
	must.NoError(err)
	must.NoError(resp2.Body.Close())
	is.Equal(http.StatusTooManyRequests, resp2.StatusCode)
	is.Equal("30", resp2.Header.Get("Retry-After"))
	is.Contains(string(body2), `"rate_limited"`)
	// Page 2 base (80ms) + 1 JA4 mutation (80ms) + 200ms drip cap = ~360ms.
	is.GreaterOrEqual(time.Since(t1), 300*time.Millisecond)

	// 3. HEAD request does not drip a body.
	reqHead, err := http.NewRequestWithContext(t.Context(), http.MethodHead, edge.URL+"/api/v2/internal/shards", nil)
	must.NoError(err)
	reqHead.Host = "trap.example.test"
	reqHead.Header.Set("X-Forwarded-For", "198.51.100.88, 10.0.0.1")
	reqHead.Header.Set("X-JA4", "t13d1711h2_5b57614c22b0_ab7e3b40a677")
	respHead, err := client.Do(reqHead)
	must.NoError(err)
	bodyHead, err := io.ReadAll(respHead.Body)
	must.NoError(err)
	must.NoError(respHead.Body.Close())
	is.Equal(http.StatusOK, respHead.StatusCode)
	is.Empty(bodyHead)
}

func TestProxyShibbolethTimeoutProbeExtendsWriteDeadline(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("origin-ok"))
	}))
	defer origin.Close()

	pol := &processor.PolicySubset{
		Name:  "shibboleth-timeout-deadline-test",
		Hosts: []string{"rollout.example.test"},
		Decoys: []processor.DecoySpec{
			{
				ID:    "rollout-shib",
				Type:  "shibboleth_tripwire",
				Paths: []string{"/internal/rollout/openapi.json"},
				ShibbolethTripwire: &processor.ShibbolethTripwireConfig{
					OpenAPIPath:      "/internal/rollout/openapi.json",
					LogPath:          "/internal/rollout/last.log",
					APIPath:          "/api/internal/rollout/credentials",
					TimeoutProbePath: "/api/internal/rollout/sync-status",
					TimeoutProbeMs:   250,
				},
			},
		},
	}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	must.NoError(pol.Validate())

	router, err := processor.NewRouter([]*processor.PolicySubset{pol}, nil, processor.Options{Mode: processor.ModeShadow})
	must.NoError(err)
	defer func() { _ = router.Close() }()

	originURL, err := url.Parse(origin.URL)
	must.NoError(err)
	handler, err := proxy.NewHandler(router, originURL, nil, proxy.Options{PreserveHost: true})
	must.NoError(err)

	// Set a server WriteTimeout strictly shorter than TimeoutProbeMs (250ms) to prove
	// writeImmediate extends the per-response write deadline via http.ResponseController.
	edge := httptest.NewUnstartedServer(handler)
	edge.Config.WriteTimeout = 100 * time.Millisecond
	edge.Start()
	defer edge.Close()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, edge.URL+"/api/internal/rollout/sync-status", nil)
	must.NoError(err)
	req.Host = "rollout.example.test"
	req.Header.Set("User-Agent", "curl/8.7.1")

	t0 := time.Now()
	resp, err := edge.Client().Do(req)
	must.NoError(err)
	body, err := io.ReadAll(resp.Body)
	must.NoError(err)
	must.NoError(resp.Body.Close())

	is.Equal(http.StatusOK, resp.StatusCode)
	is.Contains(string(body), `"status":"completed"`)
	is.GreaterOrEqual(time.Since(t0), 220*time.Millisecond)
}
