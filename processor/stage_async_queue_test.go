package processor

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"
)

func TestAsyncEvaluatorQueueTelemetry(t *testing.T) {
	t.Parallel()

	pol, err := LoadPolicy("../policies/local_demo.yaml")
	require.NoError(t, err)
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"

	// Stall the sole worker before filling the channel, then let it take precisely one item.
	// Neither queue saturation nor recovery depends on timing out the evaluator.
	started := make(chan string, 1)
	advance, drain := make(chan struct{}), make(chan struct{})
	registry := prometheus.NewRegistry()
	srv := NewServer(pol, nil, Options{
		MetricsRegistry:     registry,
		EvaluatorMode:       EvaluatorModeObserve,
		AsyncEvalRateLimit:  rate.Inf,
		AsyncEvalMaxPerHour: 2048,
		Evaluator: evaluatorFunc(func(ctx context.Context, snap ClusterSnapshot) (EvaluatorVerdict, error) {
			select {
			case started <- snap.ClusterKey:
			case <-ctx.Done():
				return EvaluatorVerdict{}, ctx.Err()
			}
			if snap.ClusterKey == "provider-error" {
				return EvaluatorVerdict{}, errors.New("synthetic provider failure")
			}
			if snap.ClusterKey == "close-blocked" {
				<-ctx.Done()
				return EvaluatorVerdict{}, ctx.Err()
			}
			select {
			case <-advance:
			case <-drain:
			case <-ctx.Done():
				return EvaluatorVerdict{}, ctx.Err()
			}
			return EvaluatorVerdict{AcknowledgedOnly: true}, nil
		}),
	})
	t.Cleanup(func() { _ = srv.Close() })
	disabledPolicy, err := LoadPolicy("../policies/local_demo.yaml")
	require.NoError(t, err)
	disabledPolicy.Name = "queue-disabled"
	disabledPolicy.Session.HashSalt = pol.Session.HashSalt
	disabledSrv := NewServer(disabledPolicy, nil, Options{MetricsRegistry: registry})
	t.Cleanup(func() { _ = disabledSrv.Close() })

	admit := func(session string) {
		srv.asyncStage.OnRequestHeaders(&RequestContext{
			SessionHash:  session,
			DynamicCount: 3,
			SamplePaths:  []string{"GET /*"},
		})
	}
	waitStarted := func(want string) {
		t.Helper()
		select {
		case got := <-started:
			require.Equal(t, want, got)
		case <-time.After(5 * time.Second):
			t.Fatalf("worker did not start %q", want)
		}
	}
	assertTelemetry := func(queued, full int64, pending int, providerErrors int64) {
		t.Helper()
		stats := srv.StatsSnapshot()
		assert.Equal(t, queued, stats["async_eval_queued"])
		assert.Equal(t, full, stats["async_eval_queue_full"])
		assert.Equal(t, pending, stats["async_in_flight"])
		assert.Equal(t, providerErrors, stats["async_eval_errors"])
		assert.Equal(t, int64(0), stats["async_rate_limited"])
		assert.Equal(t, int64(0), stats["async_circuit_open"])

		exposition := srv.PrometheusMetrics()
		for event, count := range map[string]int64{
			"queued":       queued,
			"queue_full":   full,
			"error":        providerErrors,
			"rate_limited": 0,
			"circuit_open": 0,
		} {
			want := fmt.Sprintf("extproc_async_eval_events_total{event=%q,policy=%q} %d", event, pol.Name, count)
			assertAsyncQueueSample(t, exposition, want)
		}
		want := fmt.Sprintf("extproc_async_eval_pending{policy=%q} %d", pol.Name, pending)
		assertAsyncQueueSample(t, exposition, want)
	}

	assertTelemetry(0, 0, 0, 0)
	admit("first")
	waitStarted("first")
	capacity := cap(srv.asyncStage.ch)
	for i := range capacity {
		admit(fmt.Sprintf("waiting-%d", i))
	}
	admit("first") // a duplicate is rejected before reaching the full channel
	admit("overflow")
	admit("overflow") // the failed send must release the in-flight claim
	accepted := int64(capacity + 1)
	assertTelemetry(accepted, 2, capacity+1, 0)
	disabledStats := disabledSrv.StatsSnapshot()
	assert.Equal(t, int64(0), disabledStats["async_eval_queued"])
	assert.Equal(t, int64(0), disabledStats["async_eval_queue_full"])
	assert.Equal(t, 0, disabledStats["async_in_flight"])
	disabledMetrics := disabledSrv.PrometheusMetrics()
	for _, want := range []string{
		`extproc_async_eval_events_total{event="queued",policy="queue-disabled"} 0`,
		`extproc_async_eval_events_total{event="queue_full",policy="queue-disabled"} 0`,
		`extproc_async_eval_pending{policy="queue-disabled"} 0`,
	} {
		assertAsyncQueueSample(t, disabledMetrics, want)
	}

	select {
	case advance <- struct{}{}:
	case <-time.After(5 * time.Second):
		t.Fatal("evaluator did not accept release")
	}
	waitStarted("waiting-0")
	admit("overflow")
	accepted++
	assertTelemetry(accepted, 2, capacity+1, 0)
	close(drain)
	for i := 1; i < capacity; i++ {
		waitStarted(fmt.Sprintf("waiting-%d", i))
	}
	waitStarted("overflow")
	require.Eventually(t, func() bool { return srv.asyncStage.PendingCount() == 0 }, 5*time.Second, time.Millisecond)
	assertTelemetry(accepted, 2, 0, 0)

	admit("provider-error")
	waitStarted("provider-error")
	require.Eventually(t, func() bool { return srv.asyncStage.PendingCount() == 0 }, 5*time.Second, time.Millisecond)
	accepted++
	assertTelemetry(accepted, 2, 0, 1)

	admit("close-blocked")
	waitStarted("close-blocked")
	admit("close-queued")
	accepted += 2
	assertTelemetry(accepted, 2, 2, 1)
	require.NoError(t, srv.Close())
	admit("after-close")
	assertTelemetry(accepted, 2, 0, 1)
	assert.Empty(t, started, "shutdown must cancel the active evaluation and drain queued work without dispatching it")
}

func TestAsyncEvaluatorQueueTelemetryRateLimited(t *testing.T) {
	t.Parallel()

	pol, err := LoadPolicy("../policies/local_demo.yaml")
	require.NoError(t, err)
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	srv := NewServer(pol, nil, Options{
		AsyncEvalRateLimit: 0.001,
		AsyncEvalBurst:     1,
		Evaluator: evaluatorFunc(func(ctx context.Context, _ ClusterSnapshot) (EvaluatorVerdict, error) {
			<-ctx.Done()
			return EvaluatorVerdict{}, ctx.Err()
		}),
	})
	t.Cleanup(func() { _ = srv.Close() })

	for _, session := range []string{"accepted", "rate-limited"} {
		srv.asyncStage.OnRequestHeaders(&RequestContext{
			SessionHash:  session,
			DynamicCount: 3,
			SamplePaths:  []string{"GET /*"},
		})
	}
	stats := srv.StatsSnapshot()
	assert.Equal(t, int64(1), stats["async_eval_queued"])
	assert.Equal(t, int64(1), stats["async_rate_limited"])
	assert.Equal(t, int64(0), stats["async_eval_queue_full"])
	assert.Equal(t, 1, stats["async_in_flight"])
	metrics := srv.PrometheusMetrics()
	for event, count := range map[string]int64{"queued": 1, "rate_limited": 1, "queue_full": 0} {
		want := fmt.Sprintf("extproc_async_eval_events_total{event=%q,policy=%q} %d", event, pol.Name, count)
		assertAsyncQueueSample(t, metrics, want)
	}
}

func assertAsyncQueueSample(t *testing.T, exposition, want string) {
	t.Helper()
	if !strings.Contains(exposition, want+"\n") {
		t.Errorf("missing sample %s", want)
	}
}

func TestAsyncEvaluatorQueueWithoutServer(t *testing.T) {
	t.Parallel()

	// Standalone admission without a worker or a metrics registry.
	stage := NewAsyncDecisionStage(nil, nil, rate.Inf, 1)
	t.Cleanup(stage.Close)
	for i := range cap(stage.ch) + 1 {
		stage.OnRequestHeaders(&RequestContext{
			SessionHash:  fmt.Sprintf("session-%d", i),
			DynamicCount: 3,
			SamplePaths:  []string{"GET /*"},
		})
	}
	require.Equal(t, cap(stage.ch), stage.PendingCount())
}
