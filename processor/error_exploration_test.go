package processor

import (
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestArtexProbeUserAgentPrefixClassification(t *testing.T) {
	t.Parallel()

	var st SessionTelemetry
	st.Record(1.0, false, false, "ARTEX-probe/0.4")
	v := st.Classify()
	assert.Equal(t, ActorAIAgent, v.Class)
	assert.GreaterOrEqual(t, v.Confidence, 0.90)
	assert.Contains(t, v.Evidence, "declared_aof_harness_ua")

	// Non-prefix substring must NOT false-positive.
	var stBenign SessionTelemetry
	stBenign.Record(1.0, false, false, "Mozilla/5.0 (compatible; my-artex-probe-docs/1.0)")
	vBenign := stBenign.Classify()
	assert.NotEqual(t, ActorAIAgent, vBenign.Class)
}

func TestErrorDrivenExplorationMutatedRetriesAndMultiRoute(t *testing.T) {
	t.Parallel()

	pol := &PolicySubset{
		Name: "error-explore-test",
		Decoys: []DecoySpec{{
			ID: "env", Type: "text_template", Paths: []string{"/.env"}, Body: "K=CANARY_{{session_hash}}\n",
		}},
	}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "error-explore-test-salt-at-least-32-bytes"

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	defer func() { _ = srv.Close() }()

	// 1. Agent mutating query parameters across 400/422 responses on a real endpoint at non-metronomic
	//    >250ms spacing (simulating LLM error-reading cadence).
	//    First request establishes routeKey, next 3 mutated inputs trigger error_driven_exploration.
	baseTime := time.Now()
	queries := []string{"/api/search?q=a", "/api/search?q=a%27", "/api/search?q=1&sort=desc", "/api/search?q=1&filter=admin"}
	offsetsSec := []float64{0.0, 0.45, 1.35, 2.90}
	var lastRC *RequestContext
	for i, rawPath := range queries {
		rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, rawPath, map[string]string{
			"cookie":     "sid=agent-mutate-sess",
			"user-agent": "Mozilla/5.0",
		}, true)
		reqAt := baseTime.Add(time.Duration(offsetsSec[i]*1000) * time.Millisecond)
		rc.RequestArrivedAt = reqAt
		sh := rc.Shard
		sh.mu.Lock()
		n := len(rc.Telemetry.Timestamps)
		if n > 0 {
			rc.Telemetry.Timestamps[n-1] = float64(reqAt.UnixNano()) / 1e9
		}
		sh.mu.Unlock()
		srv.recordErrorExplorationOnResponse(rc, http.StatusUnprocessableEntity, reqAt.Add(20*time.Millisecond))
		lastRC = rc
	}
	require.NotNil(t, lastRC)
	assert.True(t, lastRC.ErrorExplorationFlagged)
	assert.Equal(t, 3, lastRC.ErrorExplorationRetries)
	assert.Equal(t, 1, lastRC.ErrorExplorationRoutes)
	assert.Equal(t, ActorAIAgent, lastRC.Actor.Class)
	assert.Contains(t, lastRC.Actor.Evidence, "error_driven_exploration")
	assert.Equal(t, int64(1), srv.StatsSnapshot()["error_exploration_alerts"])

	// 2. Identical duplicate retries must NOT inflate mutated retry count.
	for i := range 5 {
		rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/items?id=same", map[string]string{
			"cookie":     "sid=dup-retry-sess",
			"user-agent": "Mozilla/5.0",
		}, true)
		srv.recordErrorExplorationOnResponse(rc, http.StatusBadRequest, baseTime.Add(time.Duration(i)*time.Second))
		assert.False(t, rc.ErrorExplorationFlagged)
		assert.Equal(t, 0, rc.ErrorExplorationRetries)
	}

	// 3. Multi-route error exploration across >=4 distinct real routes triggers detection.
	routes := []string{"/api/v1/users", "/api/v1/billing", "/api/v1/keys", "/api/v1/export"}
	var multiRC *RequestContext
	for i, path := range routes {
		rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, path, map[string]string{
			"cookie":     "sid=multi-route-agent",
			"user-agent": "Mozilla/5.0",
		}, true)
		sh := rc.Shard
		sh.mu.Lock()
		n := len(rc.Telemetry.Timestamps)
		if n > 0 {
			rc.Telemetry.Timestamps[n-1] = float64(baseTime.Unix()) + offsetsSec[i]
		}
		sh.mu.Unlock()
		srv.recordErrorExplorationOnResponse(rc, http.StatusForbidden, baseTime.Add(time.Duration(offsetsSec[i]*1000)*time.Millisecond))
		multiRC = rc
	}
	require.NotNil(t, multiRC)
	assert.True(t, multiRC.ErrorExplorationFlagged)
	assert.Equal(t, 4, multiRC.ErrorExplorationRoutes)
	assert.Equal(t, ActorAIAgent, multiRC.Actor.Class)

	// 4. Benign human browser with Sec-Fetch metadata / static assets NEVER triggers error exploration.
	for i, rawPath := range queries {
		rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, rawPath, map[string]string{
			"cookie":         "sid=human-browser-sess",
			"user-agent":     "Mozilla/5.0",
			"sec-fetch-site": "same-origin",
			"sec-fetch-mode": "cors",
			"sec-fetch-dest": "empty",
		}, true)
		srv.recordErrorExplorationOnResponse(rc, http.StatusBadRequest, baseTime.Add(time.Duration(i)*time.Second))
		assert.False(t, rc.ErrorExplorationFlagged)
		assert.NotEqual(t, ActorAIAgent, rc.Actor.Class)
	}
	// Still only 2 alerts total (agent-mutate-sess + multi-route-agent), zero from human or dup-retry.
	assert.Equal(t, int64(2), srv.StatsSnapshot()["error_exploration_alerts"])

	// 5. Concurrent requests that all started BEFORE the first error completed must NOT count as causal retries.
	batchStart := baseTime.Add(10 * time.Second)
	for i, rawPath := range queries {
		rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, rawPath, map[string]string{
			"cookie":     "sid=concurrent-outage-sess",
			"user-agent": "Mozilla/5.0",
		}, true)
		rc.RequestArrivedAt = batchStart
		srv.recordErrorExplorationOnResponse(rc, http.StatusInternalServerError, batchStart.Add(time.Duration(i+1)*50*time.Millisecond))
		assert.False(t, rc.ErrorExplorationFlagged)
		assert.Equal(t, 0, rc.ErrorExplorationRetries)
	}

	// 6. Cookieless requests (shared NAT IP+UA fallback) must never trigger error exploration.
	for i, path := range routes {
		rc, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, path, map[string]string{
			"user-agent": "Mozilla/5.0",
		}, true, HTTPRequestOptions{ClientIP: "198.51.100.44", ClientIPResolved: true})
		srv.recordErrorExplorationOnResponse(rc, http.StatusForbidden, baseTime.Add(time.Duration(i)*time.Second))
		assert.False(t, rc.ErrorExplorationFlagged)
	}

	// 7. Expired error slots (>60s old) clear ErrorExplorationFlagged on prune.
	sh := lastRC.Shard
	sh.mu.Lock()
	retriesAfterExpiry, routesAfterExpiry := lastRC.Telemetry.pruneErrorExploration(float64(baseTime.Add(120*time.Second).UnixNano()) / 1e9)
	flaggedAfterExpiry := lastRC.Telemetry.ErrorExplorationFlagged
	sh.mu.Unlock()
	assert.Equal(t, 0, retriesAfterExpiry)
	assert.Equal(t, 0, routesAfterExpiry)
	assert.False(t, flaggedAfterExpiry)

	// 8. Query/body length-prefixing preserves boundary even with literal '|' characters, templated
	//    paths distinguish IDs, and RequestArrivedAt is populated without entity_graph enabled.
	assert.NotEqual(t, hashExplorationInput("/api", "/api", "/api?a|b", nil), hashExplorationInput("/api", "/api", "/api?a", []byte("b")))
	assert.NotEqual(t, hashExplorationInput("/items/1", "/items/{id}", "/items/1", nil), hashExplorationInput("/items/2", "/items/{id}", "/items/2", nil))
	rcArrival, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/check", map[string]string{"cookie": "sid=arrival-check"}, true)
	assert.False(t, rcArrival.RequestArrivedAt.IsZero())
}
