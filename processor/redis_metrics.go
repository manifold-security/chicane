package processor

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/redis/go-redis/v9"
)

// Each mirror owns one client and one set of metrics. Initialize them before
// starting the warm-up ping, then attach the server's policy at registration.
type redisMetrics struct {
	duration    *prometheus.HistogramVec
	timeouts    *prometheus.CounterVec
	connections prometheus.Counter
}

func newRedisMetrics() redisMetrics {
	m := redisMetrics{
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "extproc_redis_operation_duration_seconds",
			Help:    "End-to-end Valkey mirror latency including pool acquisition. Each pipeline counts once.",
			Buckets: []float64{0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.5, 1},
		}, []string{"operation"}),
		timeouts: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "extproc_redis_timeouts_total",
			Help: "Valkey mirror operations that failed with a deadline, socket or pool timeout.",
		}, []string{"operation"}),
		connections: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "extproc_redis_connections_opened_total",
			Help: "Valkey connections successfully initialized by the client, including replacements.",
		}),
	}
	// Expose zeros before the first timeout so increase() sees the first failure.
	for _, op := range []string{"startup_ping", "get", "mget", "setnx", "set_max_unix", "set", "set_drain", "entity_read", "entity_write", "swarm_sync", "swarm_write", "swarm_alert"} {
		m.timeouts.WithLabelValues(op)
		m.duration.WithLabelValues(op)
	}
	return m
}

func (m redisMetrics) observe(op string, start time.Time, err error) {
	m.duration.WithLabelValues(op).Observe(time.Since(start).Seconds())
	if err == nil || errors.Is(err, redis.Nil) {
		return
	}
	var timeout net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, redis.ErrPoolTimeout) ||
		(errors.As(err, &timeout) && timeout.Timeout()) {
		m.timeouts.WithLabelValues(op).Inc()
	}
}

func (r *RedisMirror) registerMetrics(reg prometheus.Registerer) {
	if !r.Enabled() {
		return
	}
	reg.MustRegister(r.metrics.duration, r.metrics.timeouts, r.metrics.connections,
		prometheus.NewCounterFunc(prometheus.CounterOpts{
			Name: "extproc_redis_pool_misses_total",
			Help: "Valkey connection acquisitions that found no idle connection.",
		}, func() float64 { return float64(r.client.PoolStats().Misses) }),
		prometheus.NewCounterFunc(prometheus.CounterOpts{
			Name: "extproc_redis_pool_timeouts_total",
			Help: "Valkey pool waits that timed out.",
		}, func() float64 { return float64(r.client.PoolStats().Timeouts) }),
		prometheus.NewCounterFunc(prometheus.CounterOpts{
			Name: "extproc_redis_pool_connections_removed_total",
			Help: "Valkey connections removed from the pool, including stale or failed connections.",
		}, func() float64 { return float64(r.client.PoolStats().StaleConns) }),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "extproc_redis_pool_connections",
			Help: "Current number of Valkey connections in the pool.",
		}, func() float64 { return float64(r.client.PoolStats().TotalConns) }),
	)
}
