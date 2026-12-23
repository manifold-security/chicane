package processor

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/redis/go-redis/v9"
)

var standardRedisOps = []string{
	"startup_ping",
	"get",
	"mget",
	"setnx",
	"set_max_unix",
	"set",
	"set_drain",
	"entity_read",
	"entity_write",
	"swarm_sync",
	"swarm_write",
	"swarm_alert",
}

type redisTimeoutCounters struct {
	mu     sync.RWMutex
	counts map[string]*atomic.Uint64
}

func newRedisTimeoutCounters() *redisTimeoutCounters {
	counts := make(map[string]*atomic.Uint64, len(standardRedisOps))
	for _, op := range standardRedisOps {
		counts[op] = &atomic.Uint64{}
	}
	return &redisTimeoutCounters{counts: counts}
}

func (c *redisTimeoutCounters) inc(op string) {
	if c == nil || op == "" {
		return
	}
	c.mu.RLock()
	ctr, ok := c.counts[op]
	c.mu.RUnlock()
	if ok {
		ctr.Add(1)
		return
	}
	c.mu.Lock()
	ctr, ok = c.counts[op]
	if !ok {
		ctr = &atomic.Uint64{}
		c.counts[op] = ctr
	}
	c.mu.Unlock()
	ctr.Add(1)
}

func (c *redisTimeoutCounters) snapshot() map[string]uint64 {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make(map[string]uint64, len(c.counts))
	for op, ctr := range c.counts {
		out[op] = ctr.Load()
	}
	return out
}

// Each mirror owns one client and one set of metrics. Initialize them before
// starting the warm-up ping, then attach the server's policy at registration.
type redisMetrics struct {
	duration    *prometheus.HistogramVec
	timeouts    *redisTimeoutCounters
	connections *atomic.Uint64
}

func newRedisMetrics() redisMetrics {
	m := redisMetrics{
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "extproc_redis_operation_duration_seconds",
			Help:    "End-to-end Valkey mirror latency including pool acquisition. Each pipeline counts once.",
			Buckets: []float64{0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.5, 1},
		}, []string{"operation"}),
		timeouts:    newRedisTimeoutCounters(),
		connections: &atomic.Uint64{},
	}
	// Expose zero buckets before the first observation so increase()/rate() see the first event.
	for _, op := range standardRedisOps {
		m.duration.WithLabelValues(op)
	}
	return m
}

func (m redisMetrics) incConnection() {
	if m.connections != nil {
		m.connections.Add(1)
	}
}

func (m redisMetrics) observe(op string, start time.Time, err error) {
	if m.duration != nil {
		m.duration.WithLabelValues(op).Observe(time.Since(start).Seconds())
	}
	if err == nil || errors.Is(err, redis.Nil) {
		return
	}
	var timeout net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, redis.ErrPoolTimeout) ||
		(errors.As(err, &timeout) && timeout.Timeout()) {
		m.timeouts.inc(op)
	}
}

func (r *RedisMirror) collectStorageMetrics(desc *prometheus.Desc, ch chan<- prometheus.Metric) {
	ch <- prometheus.MustNewConstMetric(desc, prometheus.CounterValue, float64(r.ErrorCount()), "redis", "error")
	for k, kindLabel := range redisDropKindLabels {
		ch <- prometheus.MustNewConstMetric(
			desc,
			prometheus.CounterValue,
			float64(r.DroppedWriteCountByKind(RedisDropKind(k))),
			"redis_drop",
			kindLabel,
		)
	}
	if r == nil || !r.Enabled() {
		return
	}
	timeouts := r.metrics.timeouts.snapshot()
	ops := make([]string, 0, len(timeouts))
	for op := range timeouts {
		ops = append(ops, op)
	}
	slices.Sort(ops)
	for _, op := range ops {
		ch <- prometheus.MustNewConstMetric(desc, prometheus.CounterValue, float64(timeouts[op]), "redis_timeout", op)
	}
	var opened uint64
	if r.metrics.connections != nil {
		opened = r.metrics.connections.Load()
	}
	ps := r.client.PoolStats()
	ch <- prometheus.MustNewConstMetric(desc, prometheus.CounterValue, float64(opened), "redis_pool", "conn_opened")
	ch <- prometheus.MustNewConstMetric(desc, prometheus.CounterValue, float64(ps.Misses), "redis_pool", "miss")
	ch <- prometheus.MustNewConstMetric(desc, prometheus.CounterValue, float64(ps.Timeouts), "redis_pool", "timeout")
	ch <- prometheus.MustNewConstMetric(desc, prometheus.CounterValue, float64(ps.StaleConns), "redis_pool", "conn_removed")
}

func (r *RedisMirror) collectStateMetrics(desc *prometheus.Desc, ch chan<- prometheus.Metric) {
	if r == nil || !r.Enabled() {
		return
	}
	ch <- prometheus.MustNewConstMetric(desc, prometheus.GaugeValue, float64(r.client.PoolStats().TotalConns), "redis_pool_connections")
}

// registerMetrics registers standalone RedisMirror metrics into reg (used when testing
// RedisMirror in isolation outside a Server; Server registers duration alongside its unified
// storage and state collectors).
func (r *RedisMirror) registerMetrics(reg prometheus.Registerer) {
	if r == nil || !r.Enabled() {
		return
	}
	reg.MustRegister(
		r.metrics.duration,
		&storageEventsCollector{
			desc: prometheus.NewDesc(
				"extproc_storage_events_total",
				storageEventsMetricHelp,
				[]string{"subsystem", "kind"},
				nil,
			),
			mirror: r,
		},
		&stateEntriesCollector{
			desc: prometheus.NewDesc(
				"extproc_state_entries",
				stateEntriesMetricHelp,
				[]string{"store"},
				nil,
			),
			mirror: r,
		},
	)
}
