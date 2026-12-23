package processor

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sony/gobreaker/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"
)

func TestAsyncEvaluatorAdvisoryVsEnforceModeAndVerdictHook(t *testing.T) {
	t.Parallel()

	t.Run("advisory mode in ModeShadow logs and records metrics without shadowing or voiding", func(t *testing.T) {
		pol, err := LoadPolicy("../policies/local_demo.yaml")
		require.NoError(t, err)
		pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"

		var evalCalls atomic.Int32
		var lastSnap atomic.Pointer[ClusterSnapshot]
		var hookCalled atomic.Bool
		var hookEnforced atomic.Bool
		var logBuf syncBuffer

		srv := NewServer(pol, slog.New(slog.NewJSONHandler(&logBuf, nil)), Options{
			Mode:               ModeShadow,
			EvaluatorMode:      EvaluatorModeAdvisory,
			AsyncEvalRateLimit: rate.Inf,
			AsyncEvalBurst:     16,
			Evaluator: stubConfirmEvaluator{
				onEval: func(snap ClusterSnapshot) {
					s := snap
					lastSnap.Store(&s)
					evalCalls.Add(1)
				},
			},
			OnAsyncVerdict: func(ctx context.Context, _ ClusterSnapshot, verdict EvaluatorVerdict, enforced bool) {
				_, hasDeadline := ctx.Deadline()
				assert.True(t, hasDeadline)
				if verdict.MeanRisk >= 0.70 {
					hookEnforced.Store(enforced)
					hookCalled.Store(true)
				}
			},
		})
		t.Cleanup(func() { _ = srv.Close() })

		hdrs := map[string]string{
			"cookie":                   "session_id=advisory-burnin-1",
			"user-agent":               "python-httpx/0.28.1",
			"x-envoy-external-address": "198.51.100.77",
		}
		// Interleave a static asset, a custom extension HTTP method, and an unmatched secret-bearing
		// capability URL with configured routes to verify SamplePaths maps unknown methods to OTHER,
		// redacts unmatched paths to "/*", and excludes static hits.
		srv.EvaluateHTTPHeaders(http.MethodGet, "/static/app.js", hdrs, true)
		srv.EvaluateHTTPHeaders("SECRET_METHOD_TOK", "/reset-password/secret-capability-tok-999", hdrs, true)
		srv.EvaluateHTTPHeaders(http.MethodGet, "/contact", hdrs, true)
		rc, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/contact", hdrs, true)

		require.Eventually(t, hookCalled.Load, 2*time.Second, 10*time.Millisecond)

		// Subsequent requests on the same session within the 5m cooldown must NOT re-trigger Evaluate.
		srv.EvaluateHTTPHeaders(http.MethodGet, "/dashboard", hdrs, true)
		srv.EvaluateHTTPHeaders(http.MethodGet, "/submit", hdrs, true)
		srv.asyncStage.Close()

		assert.Equal(t, int32(1), evalCalls.Load(), "advisory mode must cool down evaluated sessions for 5m")
		assert.False(t, hookEnforced.Load())
		assert.False(t, srv.isShadowed(rc.SessionHash), "advisory mode must never shadow sessions in ModeShadow")
		_, hasDec := srv.decisions.Lookup([]DecisionKey{{Scope: ScopeSession, Value: rc.SessionHash}}, time.Now())
		assert.False(t, hasDec, "advisory mode must never publish DecisionBus entries")

		snap := lastSnap.Load()
		require.NotNil(t, snap)
		assert.Equal(t, []string{"OTHER /*", "GET /contact", "POST /contact"}, snap.SamplePaths)
		for _, sp := range snap.SamplePaths {
			assert.NotContains(t, sp, "secret-capability-tok-999")
			assert.NotContains(t, sp, "SECRET_METHOD_TOK")
		}
		assert.NotContains(t, logBuf.String(), "evaluator.rationale")

		stats := srv.StatsSnapshot()
		assert.Equal(t, "observe", stats["evaluator_mode"])
		assert.Equal(t, 0, stats["async_in_flight"])
		assert.Equal(t, int64(1), stats["async_confirmations"])
		assert.Equal(t, int64(1), stats["async_advisory_confirmations"])
		assert.Equal(t, int64(0), stats["async_enforced_confirmations"])

		metricsText := srv.PrometheusMetrics()
		assert.Contains(t, metricsText, `extproc_async_eval_events_total{event="advisory",policy="`+pol.Name+`"} 1`)
		assert.Contains(t, metricsText, `extproc_async_eval_events_total{event="enforced",policy="`+pol.Name+`"} 0`)
		assert.Contains(t, metricsText, `extproc_async_eval_duration_seconds_count{policy="`+pol.Name+`"} 1`)
		assert.Contains(t, logBuf.String(), `"event":"async_evaluator_observe"`)
	})

	t.Run("enforce mode in ModeShadow shadows session, publishes decision, and recovers panicking hook", func(t *testing.T) {
		pol, err := LoadPolicy("../policies/local_demo.yaml")
		require.NoError(t, err)
		pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"

		var logBuf syncBuffer
		srv := NewServer(pol, slog.New(slog.NewJSONHandler(&logBuf, nil)), Options{
			Mode:               ModeShadow,
			EvaluatorMode:      EvaluatorModeEnforce,
			AsyncEvalRateLimit: rate.Inf,
			AsyncEvalBurst:     16,
			Evaluator:          stubConfirmEvaluator{},
			OnAsyncVerdict: func(_ context.Context, _ ClusterSnapshot, _ EvaluatorVerdict, _ bool) {
				panic("boom in custom observer hook")
			},
		})
		t.Cleanup(func() { _ = srv.Close() })

		hdrs := map[string]string{
			"cookie":                   "session_id=enforce-live-1",
			"user-agent":               "python-httpx/0.28.1",
			"x-envoy-external-address": "198.51.100.88",
		}
		srv.EvaluateHTTPHeaders(http.MethodGet, "/about", hdrs, true)
		srv.EvaluateHTTPHeaders(http.MethodGet, "/login", hdrs, true)
		rc, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/contact", hdrs, true)

		require.Eventually(t, func() bool {
			return srv.isShadowed(rc.SessionHash)
		}, 2*time.Second, 10*time.Millisecond)
		srv.asyncStage.Close()

		dec, ok := srv.decisions.Lookup([]DecisionKey{{Scope: ScopeSession, Value: rc.SessionHash}}, time.Now())
		require.True(t, ok)
		assert.Equal(t, ActionShadow, dec.Action)

		stats := srv.StatsSnapshot()
		assert.Equal(t, "enforce", stats["evaluator_mode"])
		assert.Equal(t, int64(1), stats["async_enforced_confirmations"])
		assert.Contains(t, logBuf.String(), `"event":"async_evaluator_confirmed"`)
		assert.Contains(t, logBuf.String(), "async verdict observer hook panic recovered")

		// Programmatic invalid EvaluatorMode must fail in NewRouter and fail closed to enforce (with ERROR log) in NewServer.
		_, routerErr := NewRouter([]*PolicySubset{pol}, nil, Options{EvaluatorMode: "misspelled"})
		require.ErrorContains(t, routerErr, "EvaluatorMode")
		var badModeLog syncBuffer
		safeSrv := NewServer(pol, slog.New(slog.NewJSONHandler(&badModeLog, nil)), Options{Mode: ModeShadow, EvaluatorMode: "misspelled"})
		t.Cleanup(func() { _ = safeSrv.Close() })
		assert.Equal(t, "enforce", safeSrv.StatsSnapshot()["evaluator_mode"])
		assert.Contains(t, badModeLog.String(), "invalid Options.EvaluatorMode; failing closed to enforce")
	})
}

func TestSessionSamplePathsSlidingRingBounds(t *testing.T) {
	t.Parallel()

	var st SessionTelemetry
	st.recordSamplePath("GET /api/step-1")
	st.recordSamplePath("GET /api/step-1") // consecutive duplicate collapsed
	for i := 2; i <= 14; i++ {
		st.recordSamplePath(fmt.Sprintf("GET /api/step-%d", i))
	}
	require.Len(t, st.SamplePaths, maxSessionSamplePaths)
	assert.Equal(t, "GET /api/step-5", st.SamplePaths[0])
	assert.Equal(t, "GET /api/step-14", st.SamplePaths[maxSessionSamplePaths-1])

	// Ensure failing async evaluator calls increment error outcome metrics without shadowing.
	pol, err := LoadPolicy("../policies/local_demo.yaml")
	require.NoError(t, err)
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	srv := NewServer(pol, nil, Options{
		Mode:               ModeShadow,
		EvaluatorMode:      EvaluatorModeEnforce,
		AsyncEvalRateLimit: rate.Inf,
		AsyncEvalBurst:     8,
		Evaluator: evaluatorFunc(func(_ context.Context, _ ClusterSnapshot) (EvaluatorVerdict, error) {
			return EvaluatorVerdict{}, fmt.Errorf("upstream timeout")
		}),
	})
	t.Cleanup(func() { _ = srv.Close() })

	hdrs := map[string]string{"cookie": "session_id=err-1", "user-agent": "curl/8.7.1", "x-envoy-external-address": "198.51.100.99"}
	for i := range 3 {
		srv.EvaluateHTTPHeaders(http.MethodGet, fmt.Sprintf("/p%d", i), hdrs, true)
	}
	require.Eventually(t, func() bool {
		return srv.StatsSnapshot()["async_eval_errors"].(int64) == 1
	}, 2*time.Second, 10*time.Millisecond)
	assert.Contains(t, srv.PrometheusMetrics(), `extproc_async_eval_events_total{event="error",policy="`+pol.Name+`"} 1`)

	// Unscored 202/204 webhook acknowledgements must fail closed in enforce mode WITHOUT tripping
	// the circuit breaker (>=5 consecutive responses stay StateClosed), while recording
	// outcome="acknowledged" in observe mode, and cookie-less sessions must not retain cross-request SamplePaths.
	enforceAckSrv := NewServer(pol, nil, Options{
		Mode:               ModeShadow,
		EvaluatorMode:      EvaluatorModeEnforce,
		AsyncEvalRateLimit: rate.Inf,
		AsyncEvalBurst:     16,
		Evaluator: evaluatorFunc(func(_ context.Context, snap ClusterSnapshot) (EvaluatorVerdict, error) {
			assert.Len(t, snap.SamplePaths, 1, "cookie-less NAT fallback must not accumulate cross-request SamplePaths")
			return EvaluatorVerdict{AcknowledgedOnly: true, Archetype: "webhook_accepted"}, nil
		}),
	})
	t.Cleanup(func() { _ = enforceAckSrv.Close() })
	for idx := range 6 {
		cookielessHdrs := map[string]string{
			"user-agent":               "curl/8.7.1",
			"x-envoy-external-address": fmt.Sprintf("198.51.100.%d", 101+idx),
		}
		for _, p := range []string{"/login", "/contact", "/submit"} {
			enforceAckSrv.EvaluateHTTPHeaders(http.MethodGet, p, cookielessHdrs, true)
		}
	}
	require.Eventually(t, func() bool {
		return enforceAckSrv.StatsSnapshot()["async_eval_errors"].(int64) == 6
	}, 2*time.Second, 10*time.Millisecond)
	assert.Equal(t, gobreaker.StateClosed, enforceAckSrv.asyncStage.breaker.State())

	// Concurrent enqueue vs Close must never strand items in s.ch or leave PendingCount() > 0.
	raceSrv := NewServer(pol, nil, Options{
		Mode:               ModeShadow,
		EvaluatorMode:      EvaluatorModeObserve,
		AsyncEvalRateLimit: rate.Inf,
		AsyncEvalBurst:     256,
		Evaluator: evaluatorFunc(func(ctx context.Context, _ ClusterSnapshot) (EvaluatorVerdict, error) {
			<-ctx.Done()
			return EvaluatorVerdict{}, ctx.Err()
		}),
	})
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for j := range 20 {
				h := map[string]string{
					"cookie":                   fmt.Sprintf("session_id=race-%d-%d", workerID, j),
					"user-agent":               "curl/8.7.1",
					"x-envoy-external-address": "198.51.100.200",
				}
				for _, p := range []string{"/login", "/contact", "/submit"} {
					raceSrv.EvaluateHTTPHeaders(http.MethodGet, p, h, true)
				}
			}
		}(g)
	}
	time.Sleep(5 * time.Millisecond)
	require.NoError(t, raceSrv.Close())
	wg.Wait()
	assert.Equal(t, 0, raceSrv.asyncStage.PendingCount())
	assert.Equal(t, int64(0), raceSrv.StatsSnapshot()["async_eval_errors"], "context.Canceled on Close must not count as an eval error")
	assert.Contains(t, raceSrv.PrometheusMetrics(), `extproc_async_eval_duration_seconds_count{policy="`+pol.Name+`"} 0`)

	// Downstream context.Canceled while the stage itself is still running MUST record an eval error and latency.
	downstreamCancelSrv := NewServer(pol, nil, Options{
		Mode:               ModeShadow,
		EvaluatorMode:      EvaluatorModeObserve,
		AsyncEvalRateLimit: rate.Inf,
		AsyncEvalBurst:     8,
		Evaluator: evaluatorFunc(func(_ context.Context, _ ClusterSnapshot) (EvaluatorVerdict, error) {
			return EvaluatorVerdict{}, fmt.Errorf("upstream client canceled: %w", context.Canceled)
		}),
	})
	t.Cleanup(func() { _ = downstreamCancelSrv.Close() })
	dcHdrs := map[string]string{"cookie": "session_id=dc-1", "user-agent": "curl/8.7.1", "x-envoy-external-address": "198.51.100.201"}
	for _, p := range []string{"/login", "/contact", "/submit"} {
		downstreamCancelSrv.EvaluateHTTPHeaders(http.MethodGet, p, dcHdrs, true)
	}
	require.Eventually(t, func() bool {
		return downstreamCancelSrv.StatsSnapshot()["async_eval_errors"].(int64) == 1
	}, 2*time.Second, 10*time.Millisecond)
	assert.Contains(t, downstreamCancelSrv.PrometheusMetrics(), `extproc_async_eval_duration_seconds_count{policy="`+pol.Name+`"} 1`)

	advAckSrv := NewServer(pol, nil, Options{
		Mode:               ModeShadow,
		EvaluatorMode:      EvaluatorModeAdvisory,
		AsyncEvalRateLimit: rate.Inf,
		AsyncEvalBurst:     8,
		Evaluator: evaluatorFunc(func(_ context.Context, _ ClusterSnapshot) (EvaluatorVerdict, error) {
			return EvaluatorVerdict{AcknowledgedOnly: true, Archetype: "webhook_accepted"}, nil
		}),
	})
	t.Cleanup(func() { _ = advAckSrv.Close() })
	advHdrs := map[string]string{"cookie": "session_id=ack-adv-1", "user-agent": "curl/8.7.1", "x-envoy-external-address": "198.51.100.102"}
	for _, p := range []string{"/login", "/contact", "/submit"} {
		advAckSrv.EvaluateHTTPHeaders(http.MethodGet, p, advHdrs, true)
	}
	require.Eventually(t, func() bool {
		return assert.ObjectsAreEqual(
			true,
			containsSubstr(advAckSrv.PrometheusMetrics(), `extproc_async_eval_events_total{event="acknowledged",policy="`+pol.Name+`"} 1`),
		)
	}, 2*time.Second, 10*time.Millisecond)

	// Retry and fallback telemetry counters increment on both recovered verdicts and terminal EvalAttemptStats errors,
	// and site policy YAML validates evaluator_model overrides strictly.
	retryFallbackSrv := NewServer(pol, nil, Options{
		Mode:               ModeShadow,
		EvaluatorMode:      EvaluatorModeObserve,
		AsyncEvalRateLimit: rate.Inf,
		AsyncEvalBurst:     8,
		AsyncEvalTimeout:   5 * time.Second,
		Evaluator: evaluatorFunc(func(_ context.Context, snap ClusterSnapshot) (EvaluatorVerdict, error) {
			if strings.HasPrefix(snap.UserAgent, "fail-agent") {
				return EvaluatorVerdict{}, stubAttemptErr{retries: 2, fallback: true}
			}
			return EvaluatorVerdict{
				MeanRisk:     0.85,
				Archetype:    "llm_agent_campaign",
				Source:       "fireworks:accounts/fireworks/routers/glm-5p3-flash-flex",
				Retries:      1,
				FallbackUsed: true,
			}, nil
		}),
	})
	t.Cleanup(func() { _ = retryFallbackSrv.Close() })
	okHdrs := map[string]string{"cookie": "session_id=rf-ok", "user-agent": "curl/8.7.1", "x-envoy-external-address": "198.51.100.210"}
	failHdrs := map[string]string{"cookie": "session_id=rf-fail", "user-agent": "fail-agent/1.0", "x-envoy-external-address": "198.51.100.211"}
	for _, p := range []string{"/login", "/contact", "/submit"} {
		retryFallbackSrv.EvaluateHTTPHeaders(http.MethodGet, p, okHdrs, true)
		retryFallbackSrv.EvaluateHTTPHeaders(http.MethodGet, p, failHdrs, true)
	}
	require.Eventually(t, func() bool {
		snap := retryFallbackSrv.StatsSnapshot()
		return snap["async_eval_retries"].(int64) == 3 && snap["async_eval_fallbacks"].(int64) == 2
	}, 2*time.Second, 10*time.Millisecond)
	promText := retryFallbackSrv.PrometheusMetrics()
	assert.Contains(t, promText, `extproc_async_eval_events_total{event="retry",policy="`+pol.Name+`"} 3`)
	assert.Contains(t, promText, `extproc_async_eval_events_total{event="fallback",policy="`+pol.Name+`"} 2`)

	var parsedPol PolicySubset
	require.NoError(t, parsePolicyYAML([]byte("name: test\nevaluator_model: accounts/fireworks/routers/glm-5p3-flash-flex\nsession:\n  cookie_name: sid\ndecoys:\n  - id: d1\n    type: text_template\n    paths: [/.env]\n    body: x\n"), &parsedPol, false))
	require.NoError(t, parsedPol.Validate())
	assert.Equal(t, "accounts/fireworks/routers/glm-5p3-flash-flex", parsedPol.EvaluatorModel)
	require.ErrorContains(t, parsePolicyYAML([]byte("name: test\nevaluator_model: \"\"\nsession:\n  cookie_name: sid\n"), &parsedPol, false), "evaluator_model")
	require.ErrorContains(t, parsePolicyYAML([]byte("name: test\nevaluator_model: !!timestamp 2026-12-16\nsession:\n  cookie_name: sid\n"), &parsedPol, false), "evaluator_model")
	parsedPol.EvaluatorModel = " padded-model "
	require.ErrorContains(t, parsedPol.Validate(), "leading or trailing whitespace")

	// Hourly budget charges additional attempts admitted via AdmitAdditionalEvalAttempt.
	var upstreamAttempts atomic.Int32
	budgetCapSrv := NewServer(pol, nil, Options{
		Mode:                ModeShadow,
		EvaluatorMode:       EvaluatorModeObserve,
		AsyncEvalRateLimit:  rate.Inf,
		AsyncEvalBurst:      8,
		AsyncEvalMaxPerHour: 2,
		Evaluator: evaluatorFunc(func(ctx context.Context, _ ClusterSnapshot) (EvaluatorVerdict, error) {
			upstreamAttempts.Add(1)
			for range 4 {
				if err := AdmitAdditionalEvalAttempt(ctx); err != nil {
					return EvaluatorVerdict{}, err
				}
				upstreamAttempts.Add(1)
			}
			return EvaluatorVerdict{MeanRisk: 0.9}, nil
		}),
	})
	t.Cleanup(func() { _ = budgetCapSrv.Close() })
	bcHdrs := map[string]string{"cookie": "session_id=bc-1", "user-agent": "curl/8.7.1", "x-envoy-external-address": "198.51.100.212"}
	for _, p := range []string{"/login", "/contact", "/submit"} {
		budgetCapSrv.EvaluateHTTPHeaders(http.MethodGet, p, bcHdrs, true)
	}
	require.Eventually(t, func() bool {
		return budgetCapSrv.StatsSnapshot()["async_rate_limited"].(int64) >= 1
	}, 2*time.Second, 10*time.Millisecond)
	assert.Equal(t, int32(2), upstreamAttempts.Load(), "hourly cap of 2 must stop retries after 2 total upstream requests")
}

type stubAttemptErr struct {
	retries  int
	fallback bool
}

func (e stubAttemptErr) Error() string                    { return "all models failed" }
func (e stubAttemptErr) EvalAttemptMetadata() (int, bool) { return e.retries, e.fallback }

func containsSubstr(haystack, needle string) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}

type evaluatorFunc func(ctx context.Context, snap ClusterSnapshot) (EvaluatorVerdict, error)

func (f evaluatorFunc) Evaluate(ctx context.Context, snap ClusterSnapshot) (EvaluatorVerdict, error) {
	return f(ctx, snap)
}
