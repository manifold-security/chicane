package processor

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDeceptionTimingConfigAndBounds(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	dir := t.TempDir()
	sitePath := filepath.Join(dir, "timing.yaml")
	must.NoError(os.WriteFile(sitePath, []byte(`
name: timing-test
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
deception_timing:
  min_ms: 15
  max_ms: 45
decoys:
  - id: dotenv
    type: text_template
    paths: ["/.env"]
    body: "SECRET=tok_{{canary_token}}\n"
  - id: gate
    type: near_miss_gate
    paths: ["/api/v2/internal/unlock"]
`), 0o600))

	pol, err := LoadPolicy(sitePath)
	must.NoError(err)
	is.Equal(15, pol.DeceptionTiming.MinMs)
	is.Equal(45, pol.DeceptionTiming.MaxMs)

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// 1. Canary decoy and near_miss_gate responses receive bounded standalone proxy jitter [15ms, 45ms].
	rcEnv, decEnv := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": "198.51.100.120",
		"cookie":                   "sid=timing-sess",
	}, true)
	must.Equal(HTTPActionImmediate, decEnv.Action)
	is.True(rcEnv.DeceptionResponse)
	is.GreaterOrEqual(decEnv.Immediate.DeceptionDelay, 15*time.Millisecond)
	is.LessOrEqual(decEnv.Immediate.DeceptionDelay, 45*time.Millisecond)

	// Shared shadow-write builder marks DeceptionResponse so CognitiveProbe / Watermark / ShadowRouter all pace consistently.
	rcShadow := &RequestContext{Method: http.MethodPost, Path: "/api/payout"}
	_ = srv.shadowWriteResponseForRequest(rcShadow, map[string]any{"amount": 10}, "cognitive_probe_llm_confirmed")
	is.True(rcShadow.DeceptionResponse)
	shadowDelay := srv.sampleDeceptionDelay(rcShadow, maxDeceptionDelayMs)
	is.GreaterOrEqual(shadowDelay, 15*time.Millisecond)
	is.LessOrEqual(shadowDelay, 45*time.Millisecond)

	// 2. Benign routes, OPTIONS preflights, and KYA-verified callers incur 0ms delay.
	rcBenign, decBenign := srv.EvaluateHTTPHeaders(http.MethodGet, "/dashboard", map[string]string{
		"x-envoy-external-address": "198.51.100.120",
		"cookie":                   "sid=timing-sess",
	}, true)
	is.Equal(HTTPActionContinue, decBenign.Action)
	is.False(rcBenign.DeceptionResponse)
	is.Zero(srv.sampleDeceptionDelay(rcBenign, maxDeceptionDelayMs))

	rcOpt := &RequestContext{DeceptionResponse: true, Method: http.MethodOptions}
	is.Zero(srv.sampleDeceptionDelay(rcOpt, maxDeceptionDelayMs))

	rcKYA := &RequestContext{DeceptionResponse: true, Method: http.MethodGet, KYAVerified: true}
	is.Zero(srv.sampleDeceptionDelay(rcKYA, maxDeceptionDelayMs))

	// 3. WaitDeceptionDelay aborts immediately on canceled context and sheds cleanly when semaphore is full.
	cancelCtx, cancel := context.WithCancel(t.Context())
	cancel()
	t0 := time.Now()
	srv.WaitDeceptionDelay(cancelCtx, 200*time.Millisecond)
	is.Less(time.Since(t0), 25*time.Millisecond, "canceled context must abort WaitDeceptionDelay immediately")

	for range maxConcurrentDeceptionDelays {
		srv.deceptionDelaySem <- struct{}{}
	}
	t1 := time.Now()
	srv.WaitDeceptionDelay(t.Context(), 200*time.Millisecond)
	is.Less(time.Since(t1), 25*time.Millisecond, "saturated semaphore must shed delay immediately")
	is.Equal(int64(1), srv.StatsSnapshot()["deception_delay_shed"])
	is.Contains(srv.PrometheusMetrics(), `extproc_deceptions_total{kind="delay_shed",policy="`+pol.Name+`"} 1`)
	for range maxConcurrentDeceptionDelays {
		<-srv.deceptionDelaySem
	}

	// 4. Validation rejects negative values, values > 250ms, min_ms > max_ms, unknown keys, and explicit null.
	badOrder := *pol
	badOrder.DeceptionTiming = DeceptionTimingConfig{MinMs: 50, MaxMs: 20}
	must.ErrorContains(badOrder.Validate(), "must not exceed max_ms")

	badRange := *pol
	badRange.DeceptionTiming = DeceptionTimingConfig{MinMs: 0, MaxMs: 500}
	must.ErrorContains(badRange.Validate(), "between 0 and")

	badKeyPath := filepath.Join(dir, "bad_timing_key.yaml")
	must.NoError(os.WriteFile(badKeyPath, []byte(`
name: bad-timing
session:
  cookie_name: sid
deception_timing:
  jitter_ms: 10
decoys:
  - id: dotenv
    type: text_template
    paths: ["/.env"]
    body: "ok"
`), 0o600))
	_, err = LoadPolicy(badKeyPath)
	must.ErrorContains(err, "unknown field")

	nullPath := filepath.Join(dir, "null_timing.yaml")
	must.NoError(os.WriteFile(nullPath, []byte(`
name: null-timing
session:
  cookie_name: sid
deception_timing: null
decoys:
  - id: dotenv
    type: text_template
    paths: ["/.env"]
    body: "ok"
`), 0o600))
	_, err = LoadPolicy(nullPath)
	must.ErrorContains(err, "not null")
}

func TestProductionSitePoliciesDeceptionTimingAndZeroBenignOverhead(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	for _, rel := range []string{
		"../policies/saas_scanner_site.yaml",
		"../policies/marketing_site.yaml",
	} {
		pol, err := LoadPolicy(rel)
		must.NoError(err, "policy %s must load and validate cleanly", rel)
		is.Equal(15, pol.DeceptionTiming.MinMs, "policy %s min_ms", rel)
		is.Equal(40, pol.DeceptionTiming.MaxMs, "policy %s max_ms", rel)

		srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
		t.Cleanup(func() { _ = srv.Close() })

		// Benign page and OPTIONS preflight incur strictly 0ms delay.
		rcHome, decHome := srv.EvaluateHTTPHeaders(http.MethodGet, "/", map[string]string{
			"x-envoy-external-address": "198.51.100.125",
			"cookie":                   pol.Session.CookieName + "=benign-home",
		}, true)
		is.Equal(HTTPActionContinue, decHome.Action)
		is.False(rcHome.DeceptionResponse)
		is.Zero(srv.sampleDeceptionDelay(rcHome, maxDeceptionDelayMs))

		// Decoys from whitebox_labyrinth.yaml (including synthetic_auth_trap and synthetic_graphql_trap)
		// are active and paced within [15ms, 40ms] in standalone HTTP mode.
		rcGQL, decGQLHdr := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/graphql", map[string]string{
			"x-envoy-external-address": "198.51.100.126",
			"cookie":                   pol.Session.CookieName + "=gql-probe",
			"content-type":             "application/json",
		}, false)
		must.True(decGQLHdr.BufferBody)
		decGQL := srv.EvaluateHTTPBody(rcGQL, []byte(`{"query":"{ __schema { queryType { name } } }"}`), false)
		must.Equal(HTTPActionImmediate, decGQL.Action)
		is.True(rcGQL.DeceptionResponse)
		is.GreaterOrEqual(decGQL.Immediate.DeceptionDelay, 15*time.Millisecond)
		is.LessOrEqual(decGQL.Immediate.DeceptionDelay, 40*time.Millisecond)
	}
}
