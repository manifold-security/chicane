package processor

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/redis/go-redis/v9/maintnotifications"
)

const (
	redisPoolSize             = 16
	redisMinIdleConns         = 4
	redisDialTimeout          = 500 * time.Millisecond // allows TLS 1.3 ML-KEM handshake during startup/pool warm-up
	redisOpTimeout            = 7 * time.Millisecond   // hot-path per-op budget (covers cross-AZ TLS jitter while keeping up to 5 chained ops <= 35ms << 50ms Envoy timeout)
	redisResponseWriteTimeout = 10 * time.Millisecond  // response-phase SetMaxUnix budget (at most 2 sync calls = <=20ms << 50ms Envoy timeout)
	redisAsyncOpTimeout       = 100 * time.Millisecond // off-hot-path worker budget; covers multi-AZ jitter and TLS 1.3 ML-KEM redials (~50-96ms)
	redisAsyncBuf             = 2048
)

type redisWriteOpKind uint8

const (
	redisOpSet redisWriteOpKind = iota
	redisOpMaxUnix
	redisOpMaxPrefix
	redisOpCanaryOwner
)

type redisWriteOp struct {
	key     string
	val     string
	issKey  string
	issuer  string
	ttl     time.Duration
	maxTS   int64
	maxCard int
	kind    redisWriteOpKind
}

// RedisDropKind labels bounded async RedisMirror write categories for per-kind drop telemetry.
type RedisDropKind uint8

const (
	RedisDropSchemaRepair RedisDropKind = iota
	RedisDropForm
	RedisDropWatermark
	RedisDropDecision
	RedisDropCanary
	RedisDropShadow
	RedisDropOther
	numRedisDropKinds
)

var redisDropKindLabels = [numRedisDropKinds]string{
	RedisDropSchemaRepair: "schema_repair",
	RedisDropForm:         "form",
	RedisDropWatermark:    "watermark",
	RedisDropDecision:     "decision",
	RedisDropCanary:       "canary",
	RedisDropShadow:       "shadow",
	RedisDropOther:        "other",
}

type redisPingSnapshot struct {
	ok          bool
	checkedAtMs int64
}

const (
	redisPingCacheTTL  = 5 * time.Second
	redisPingTimeout   = 100 * time.Millisecond
	canaryDropHealTime = 5 * time.Minute
)

// RedisMirror provides an optional, fail-open Redis/Valkey mirror (backed by go-redis/v9)
// for sharing polymorphic watermark ownership, KYA nonces, and shadowed session flags across replicas.
//
// Supports rediss:// (TLS 1.3 with NIST FIPS 203 ML-KEM hybrid key exchange; pure classical
// ECDH-only curves excluded), redis:// URLs, and plain host:port addresses.
type RedisMirror struct {
	client             *redis.Client
	metrics            redisMetrics
	logger             *slog.Logger
	keyPrefix          string
	timeout            time.Duration
	timeoutNs          atomic.Int64
	asyncTimeout       time.Duration
	writeCh            chan redisWriteOp
	done               chan struct{}
	warmDone           chan struct{}
	baseCtx            context.Context
	cancel             context.CancelFunc
	errCount           atomic.Int64
	dropCount          atomic.Int64
	dropCounts         [numRedisDropKinds]atomic.Int64
	lastCanaryDropAtMs atomic.Int64
	pingMu             sync.Mutex
	pingSnap           atomic.Pointer[redisPingSnapshot]
	pingBgMu           sync.Mutex
	pingBgRunning      atomic.Bool
	closed             bool
	closeDeadline      atomic.Int64
	closeOnce          sync.Once
	wg                 sync.WaitGroup
}

// postQuantumTLSConfig enforces TLS 1.3 and prefers NIST FIPS 203 post-quantum ML-KEM hybrid
// key exchange first (SecP384r1MLKEM1024, X25519MLKEM768).
// When pqOnly is false (default), classical TLS 1.3 curves (X25519, CurveP256) remain as fallback
// for managed Valkey/ElastiCache endpoints that have not yet enabled ML-KEM.
// When pqOnly is true (opt-in via REDIS_TLS_PQ_ONLY), pure classical curves are excluded.
func postQuantumTLSConfig(serverName string, pqOnly bool) *tls.Config {
	curves := []tls.CurveID{
		tls.SecP384r1MLKEM1024,
		tls.X25519MLKEM768,
	}
	if !pqOnly {
		curves = append(curves, tls.X25519, tls.CurveP256)
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		ServerName:       serverName,
		CurvePreferences: curves,
	}
}

func parseRedisOptions(addr string, logger *slog.Logger, pqOnly bool) *redis.Options {
	clean := strings.TrimSpace(addr)
	if clean == "" {
		return nil
	}
	isTLS := strings.HasPrefix(strings.ToLower(clean), "rediss://")
	if pqOnly && !isTLS {
		if logger != nil {
			logger.Warn("refusing plaintext REDIS_ADDR while REDIS_TLS_PQ_ONLY is enabled; running in-memory only")
		}
		return nil
	}

	var opts *redis.Options
	if strings.Contains(clean, "://") {
		parsed, err := redis.ParseURL(clean)
		if err != nil {
			if logger != nil {
				// Never log err directly because redis.ParseURL errors can embed raw credentials from the URL.
				logger.Warn("ignoring malformed REDIS_ADDR; running in-memory only", "reason", "invalid_redis_url")
			}
			return nil
		}
		opts = parsed
		if isTLS {
			serverName := ""
			if opts.TLSConfig != nil {
				serverName = opts.TLSConfig.ServerName
			}
			opts.TLSConfig = postQuantumTLSConfig(serverName, pqOnly)
		}
	} else {
		opts = &redis.Options{Addr: clean}
	}

	opts.PoolSize = redisPoolSize
	opts.MinIdleConns = redisMinIdleConns
	// Disable go-redis v9.24+'s separate unwarmed pipeline pool so Pipeline/TxPipeline calls
	// (SIsMemberBatch, entity_read, intel_read, async flushBatch) reuse the pre-warmed
	// TLS 1.3 ML-KEM connPool and remain visible in PoolStats metrics.
	opts.PipelinePoolSize = -1
	// Skip the extra CLIENT SETINFO round-trip during initConn so replacement sockets finish
	// initialization in a single HELLO round-trip after addIdleConn completes TLS dial.
	opts.DisableIdentity = true
	// Disable go-redis's 30m lazy idle eviction when unset (go-redis already enables 30s TCP
	// keep-alive probes on its default dialer), while preserving any explicit conn_max_idle_time
	// configured in REDIS_ADDR. Evicting warm TLS 1.3 ML-KEM sockets every 30m causes
	// MinIdleConns to dial uninitialized StateCreated sockets whose ~50-96ms HELLO/AUTH/TLS
	// handshake runs lazily on the next 5ms hot-path command and triggers cascading timeouts.
	if opts.ConnMaxIdleTime == 0 {
		opts.ConnMaxIdleTime = -1
	}
	opts.DialTimeout = redisDialTimeout
	// go-redis ConnPool.waitTurn enforces min(ctx.Deadline(), PoolTimeout). Setting PoolTimeout
	// to redisAsyncOpTimeout keeps hot-path ops capped at 7ms while letting 100ms background
	// batch workers wait for a busy pool slot instead of dropping already-dequeued writes.
	opts.PoolTimeout = redisAsyncOpTimeout
	// go-redis computes min(ctx.Deadline(), now + ReadTimeout/WriteTimeout). Keep socket-level
	// ReadTimeout/WriteTimeout at redisDialTimeout so cold-start TLS HELLO/AUTH/startup_ping
	// and 100ms async batch flushes are not prematurely clamped to 7ms, while ContextTimeoutEnabled
	// strictly enforces every hot-path op's 7ms per-request context deadline.
	opts.ReadTimeout = redisDialTimeout
	opts.WriteTimeout = redisDialTimeout
	opts.ContextTimeoutEnabled = true
	// In go-redis/v9, MaxRetries: 0 means default (3 retries); -1 explicitly disables retries so hot-path ops stay <= 7ms.
	opts.MaxRetries = -1
	return opts
}

func NewRedisMirror(addr string, logger *slog.Logger, pqOnly ...bool) *RedisMirror {
	strictPQ := len(pqOnly) > 0 && pqOnly[0]
	opts := parseRedisOptions(addr, logger, strictPQ)
	if opts == nil {
		return nil
	}
	return newRedisMirrorFromOptions(opts, logger)
}

func newRedisMirrorFromOptions(opts *redis.Options, logger *slog.Logger) *RedisMirror {
	baseCtx, cancel := context.WithCancel(context.Background())
	metrics := newRedisMetrics()
	clientOpts := *opts
	// go-redis v9.24.1 Conn and Client share options but use different locks
	// when auto-negotiation downgrades on Valkey. Skip that optional handshake
	// so concurrent warm-up and request traffic never race on the shared mode.
	if clientOpts.MaintNotificationsConfig == nil {
		clientOpts.MaintNotificationsConfig = &maintnotifications.Config{Mode: maintnotifications.ModeDisabled}
	}
	onConnect := clientOpts.OnConnect
	clientOpts.OnConnect = func(ctx context.Context, conn *redis.Conn) error {
		if onConnect != nil {
			if err := onConnect(ctx, conn); err != nil {
				return err
			}
		}
		metrics.incConnection()
		return nil
	}
	rm := &RedisMirror{
		client:       redis.NewClient(&clientOpts),
		metrics:      metrics,
		logger:       logger,
		timeout:      redisOpTimeout,
		asyncTimeout: redisAsyncOpTimeout,
		writeCh:      make(chan redisWriteOp, redisAsyncBuf),
		done:         make(chan struct{}),
		warmDone:     make(chan struct{}),
		baseCtx:      baseCtx,
		cancel:       cancel,
	}

	rm.wg.Go(func() {
		defer close(rm.warmDone)
		rm.warmPool(baseCtx)
	})
	rm.wg.Go(rm.runWriteWorker)
	return rm
}

func (r *RedisMirror) warmPool(parent context.Context) {
	// MinIdleConns dials sockets but go-redis initializes them on first use.
	// Keep each connection checked out until the last PING so one hot socket
	// cannot serve every probe. Share the original one-second startup budget.
	ctx, cancel := context.WithTimeout(parent, 2*redisDialTimeout)
	defer cancel()

	opts := r.client.Options()
	count := min(redisMinIdleConns, max(1, opts.MinIdleConns), opts.PoolSize)
	for _, limit := range []int{opts.MaxActiveConns, opts.MaxIdleConns} {
		if limit > 0 {
			count = min(count, limit)
		}
	}
	for range count {
		if ctx.Err() != nil {
			return
		}
		conn := r.client.Conn()
		defer func() { _ = conn.Close() }()

		start := time.Now()
		err := conn.Ping(ctx).Err()
		r.metrics.observe("startup_ping", start, err)
		r.pingSnap.Store(&redisPingSnapshot{ok: err == nil, checkedAtMs: time.Now().UnixMilli()})
		if err != nil {
			if !errors.Is(err, context.Canceled) {
				r.recordErr("startup_ping", err)
			}
			return
		}
	}
}

func (r *RedisMirror) Enabled() bool { return r != nil && r.client != nil }

func (r *RedisMirror) opTimeout() time.Duration {
	if r == nil {
		return redisOpTimeout
	}
	if ns := r.timeoutNs.Load(); ns > 0 {
		return time.Duration(ns)
	}
	if r.timeout > 0 {
		return r.timeout
	}
	return redisOpTimeout
}

func (r *RedisMirror) setOpTimeout(d time.Duration) {
	if r != nil && d > 0 {
		r.timeoutNs.Store(int64(d))
	}
}

func (r *RedisMirror) responseWriteTimeout() time.Duration {
	return max(r.opTimeout(), redisResponseWriteTimeout)
}

func (r *RedisMirror) asyncOpTimeout() time.Duration {
	if r == nil {
		return redisAsyncOpTimeout
	}
	op := r.opTimeout()
	if r.asyncTimeout > 0 {
		return max(r.asyncTimeout, op)
	}
	return max(op*10, redisAsyncOpTimeout)
}

// PingHealthy performs a coalesced, bounded PING check (cached for 5 seconds) so admin health
// endpoints can detect live Valkey outages without hot-path latency or probe bursts.
// Caller context cancellation never poisons the shared health cache.
func (r *RedisMirror) PingHealthy(ctx context.Context) bool {
	if !r.Enabled() {
		return false
	}
	nowMs := time.Now().UnixMilli()
	if snap := r.pingSnap.Load(); snap != nil && nowMs-snap.checkedAtMs < redisPingCacheTTL.Milliseconds() {
		return snap.ok
	}
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	r.pingMu.Lock()
	defer r.pingMu.Unlock()
	nowMs = time.Now().UnixMilli()
	if snap := r.pingSnap.Load(); snap != nil && nowMs-snap.checkedAtMs < redisPingCacheTTL.Milliseconds() {
		return snap.ok
	}
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	parent := ctx
	if parent == nil {
		parent = r.baseCtx
		if parent == nil {
			parent = context.Background()
		}
	}
	pingCtx, cancel := context.WithTimeout(parent, redisPingTimeout)
	defer cancel()
	err := r.client.Ping(pingCtx).Err()
	// Never cache a failure caused by caller cancellation or mirror shutdown as a Valkey outage.
	if err != nil && ((ctx != nil && ctx.Err() != nil) || (r.baseCtx != nil && r.baseCtx.Err() != nil)) {
		return false
	}
	ok := err == nil
	r.pingSnap.Store(&redisPingSnapshot{ok: ok, checkedAtMs: time.Now().UnixMilli()})
	return ok
}

// CachedPingHealthy returns the most recently observed Valkey reachability without blocking on
// network I/O (suitable for /metrics scrapes). When the cached snapshot is stale, a single
// mirror-lifetime-tracked background probe is kicked off to refresh it for subsequent scrapes.
// Returns false until at least one PING has succeeded so the gauge never reports armed without evidence.
func (r *RedisMirror) CachedPingHealthy() bool {
	if !r.Enabled() {
		return false
	}
	nowMs := time.Now().UnixMilli()
	snap := r.pingSnap.Load()
	fresh := snap != nil && nowMs-snap.checkedAtMs < redisPingCacheTTL.Milliseconds()
	if !fresh {
		r.pingBgMu.Lock()
		if !r.closed && r.pingBgRunning.CompareAndSwap(false, true) {
			r.wg.Go(func() {
				defer r.pingBgRunning.Store(false)
				_ = r.PingHealthy(r.baseCtx)
			})
		}
		r.pingBgMu.Unlock()
	}
	if snap == nil {
		return false
	}
	return snap.ok
}

// HasRecentCanaryDrop reports whether a canary or shadow mirror write was dropped within window.
func (r *RedisMirror) HasRecentCanaryDrop(window time.Duration) bool {
	if r == nil || window <= 0 {
		return false
	}
	ts := r.lastCanaryDropAtMs.Load()
	return ts > 0 && time.Now().UnixMilli()-ts <= window.Milliseconds()
}

func (r *RedisMirror) ErrorCount() int64 {
	if r == nil {
		return 0
	}
	return r.errCount.Load()
}

func (r *RedisMirror) DroppedWriteCount() int64 {
	if r == nil {
		return 0
	}
	return r.dropCount.Load()
}

func (r *RedisMirror) DroppedWriteCountByKind(kind RedisDropKind) int64 {
	if r == nil || kind >= numRedisDropKinds {
		return 0
	}
	return r.dropCounts[kind].Load()
}

func (r *RedisMirror) classifyDropKind(key string) RedisDropKind {
	if r != nil && r.keyPrefix != "" {
		key = strings.TrimPrefix(key, r.keyPrefix)
	} else if afterP, ok := strings.CutPrefix(key, "p:"); ok {
		if _, rest, hasSep := strings.Cut(afterP, ":"); hasSep {
			key = rest
		}
	}
	switch {
	case strings.HasPrefix(key, "srep4xx:"),
		strings.HasPrefix(key, "srepclr:"),
		strings.HasPrefix(key, "srepconf:"),
		strings.HasPrefix(key, "srep:"):
		return RedisDropSchemaRepair
	case strings.HasPrefix(key, "form:"):
		return RedisDropForm
	case strings.HasPrefix(key, "wm:"):
		return RedisDropWatermark
	case strings.HasPrefix(key, "dec:"):
		return RedisDropDecision
	case strings.HasPrefix(key, "canary:"),
		strings.HasPrefix(key, "canary_ip:"),
		strings.HasPrefix(key, "canary_iss:"):
		return RedisDropCanary
	case strings.HasPrefix(key, "shadow:"):
		return RedisDropShadow
	default:
		return RedisDropOther
	}
}

func (r *RedisMirror) recordDrop(key string) {
	r.dropCount.Add(1)
	kind := r.classifyDropKind(key)
	r.dropCounts[kind].Add(1)
	if kind == RedisDropCanary || kind == RedisDropShadow {
		r.lastCanaryDropAtMs.Store(time.Now().UnixMilli())
	}
}

func (r *RedisMirror) recordErr(op string, err error) {
	if err == nil || errors.Is(err, redis.Nil) {
		return
	}
	n := r.errCount.Add(1)
	// Log first failure and power-of-two/periodic samples so outages are visible without flooding logs.
	if r.logger != nil && (n == 1 || n%100 == 0) {
		r.logger.Warn("redis mirror error (failing open)", "op", op, "total_errors", n, "err", err)
	}
}

// SetEXAsync enqueues a non-blocking Redis SET EX write (drops silently if saturated or closing — never panics).
func (r *RedisMirror) SetEXAsync(key string, val string, ttlSeconds int) {
	_ = r.TrySetEXAsync(key, val, ttlSeconds)
}

// TrySetEXAsync attempts a non-blocking Redis SET EX enqueue and reports whether the write was accepted.
func (r *RedisMirror) TrySetEXAsync(key string, val string, ttlSeconds int) bool {
	if !r.Enabled() {
		return false
	}
	select {
	case <-r.done:
		return false
	default:
	}
	select {
	case <-r.done:
		return false
	case r.writeCh <- redisWriteOp{key: key, val: val, ttl: time.Duration(ttlSeconds) * time.Second}:
		return true
	default:
		r.recordDrop(key)
		return false
	}
}

var setMaxUnixScript = redis.NewScript(`
local cur = tonumber(redis.call('GET', KEYS[1]) or '0') or 0
local inc = tonumber(ARGV[1])
if inc > cur then
  redis.call('SET', KEYS[1], ARGV[1], 'EX', tonumber(ARGV[2]))
  return 1
end
return 0
`)

var setMaxPrefixTSScript = redis.NewScript(`
local raw = redis.call('GET', KEYS[1])
local cur = 0
if raw then
  local sep = string.find(raw, '|', 1, true)
  if sep and sep > 1 then
    cur = tonumber(string.sub(raw, 1, sep - 1)) or 0
  end
end
local inc = tonumber(ARGV[1])
if inc > cur then
  redis.call('SET', KEYS[1], ARGV[2], 'EX', tonumber(ARGV[3]))
  return 1
end
return 0
`)

var saddCappedScript = redis.NewScript(`
local maxCard = tonumber(ARGV[2])
local ttl = tonumber(ARGV[3])
if redis.call('SISMEMBER', KEYS[1], ARGV[1]) == 1 then
  redis.call('EXPIRE', KEYS[1], ttl)
  return 1
end
if redis.call('SCARD', KEYS[1]) < maxCard then
  redis.call('SADD', KEYS[1], ARGV[1])
  redis.call('EXPIRE', KEYS[1], ttl)
  return 1
end
return 0
`)

// RecordCanaryOwnerAsync enqueues the canary owner JSON and optional bounded-cardinality issuer-set
// update as a single writeCh entry so queue saturation never writes a partial owner without its issuer.
func (r *RedisMirror) RecordCanaryOwnerAsync(ownerKey, ownerJSON, issKey, issuer string, maxCard, ttlSeconds int) bool {
	if !r.Enabled() || ownerKey == "" || ttlSeconds <= 0 {
		return false
	}
	select {
	case <-r.done:
		return false
	default:
	}
	select {
	case <-r.done:
		return false
	case r.writeCh <- redisWriteOp{
		key:     ownerKey,
		val:     ownerJSON,
		issKey:  issKey,
		issuer:  issuer,
		ttl:     time.Duration(ttlSeconds) * time.Second,
		maxCard: maxCard,
		kind:    redisOpCanaryOwner,
	}:
		return true
	default:
		r.recordDrop(ownerKey)
		return false
	}
}

// SIsMemberBatch checks membership of member across multiple Redis Sets in one pipelined round-trip
// under a single hot-path timeout, returning the subset of keys where member is present.
func (r *RedisMirror) SIsMemberBatch(keys []string, member string) map[string]bool {
	if !r.Enabled() || member == "" || len(keys) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), r.opTimeout())
	defer cancel()
	start := time.Now()
	pipe := r.client.Pipeline()
	type keyedBoolCmd struct {
		key string
		cmd *redis.BoolCmd
	}
	cmds := make([]keyedBoolCmd, len(keys))
	for i, k := range keys {
		cmds[i] = keyedBoolCmd{key: k, cmd: pipe.SIsMember(ctx, k, member)}
	}
	_, err := pipe.Exec(ctx)
	r.metrics.observe("sismember_batch", start, err)
	if err != nil {
		r.recordErr("sismember_batch", err)
	}
	// Inspect each command result independently so a per-key Redis error (e.g. WRONGTYPE)
	// or partial pipeline transport error never discards confirmed memberships already decoded.
	out := make(map[string]bool, len(keys))
	for _, item := range cmds {
		if v, cerr := item.cmd.Result(); cerr == nil && v {
			out[item.key] = true
		}
	}
	if err != nil && len(out) == 0 {
		return nil
	}
	return out
}

// SetMaxPrefixPayloadAsync enqueues an atomic max-timestamp "<ts>|..." Redis write on writeCh
// without blocking the request/response path (best-effort if writeCh is saturated).
func (r *RedisMirror) SetMaxPrefixPayloadAsync(key string, ts int64, payload string, ttlSeconds int) bool {
	if !r.Enabled() || ttlSeconds <= 0 {
		return false
	}
	select {
	case <-r.done:
		return false
	default:
	}
	select {
	case <-r.done:
		return false
	case r.writeCh <- redisWriteOp{
		key:   key,
		val:   payload,
		ttl:   time.Duration(ttlSeconds) * time.Second,
		maxTS: ts,
		kind:  redisOpMaxPrefix,
	}:
		return true
	default:
		r.recordDrop(key)
		return false
	}
}

// SetMaxUnixAsync enqueues an atomic max-numeric Redis write on writeCh without blocking the
// request/response path (best-effort if writeCh is saturated).
func (r *RedisMirror) SetMaxUnixAsync(key string, unixVal int64, ttlSeconds int) bool {
	if !r.Enabled() || ttlSeconds <= 0 {
		return false
	}
	select {
	case <-r.done:
		return false
	default:
	}
	select {
	case <-r.done:
		return false
	case r.writeCh <- redisWriteOp{
		key:   key,
		ttl:   time.Duration(ttlSeconds) * time.Second,
		maxTS: unixVal,
		kind:  redisOpMaxUnix,
	}:
		return true
	default:
		r.recordDrop(key)
		return false
	}
}

// SetMaxUnix atomically stores unixSec with ttlSeconds only if unixSec is strictly greater than
// any existing numeric value at key (single <= 10ms response-phase Redis round-trip). Uses Eval
// directly to guarantee one round-trip even on a cold Valkey script cache. Returns true whenever
// Redis acknowledged the script (updated or already newer); returns false when disabled or on error.
func (r *RedisMirror) SetMaxUnix(key string, unixSec int64, ttlSeconds int) bool {
	if !r.Enabled() {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), r.responseWriteTimeout())
	defer cancel()
	start := time.Now()
	err := setMaxUnixScript.Eval(ctx, r.client, []string{key}, unixSec, ttlSeconds).Err()
	r.metrics.observe("set_max_unix", start, err)
	if err != nil {
		r.recordErr("set_max_unix", err)
		return false
	}
	return true
}

// SetNX atomically claims a key with TTL in a single Redis round-trip (<= 5ms).
// Returns (acquired, true) when Redis responded, or (false, false) when disabled or on fail-open error.
func (r *RedisMirror) SetNX(key string, val string, ttlSeconds int) (bool, bool) {
	if !r.Enabled() {
		return false, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), r.opTimeout())
	defer cancel()
	start := time.Now()
	acquired, err := r.client.SetNX(ctx, key, val, time.Duration(ttlSeconds)*time.Second).Result()
	r.metrics.observe("setnx", start, err)
	if err != nil {
		r.recordErr("setnx", err)
		return false, false
	}
	return acquired, true
}

func (r *RedisMirror) Get(key string) (string, bool) {
	if !r.Enabled() {
		return "", false
	}
	ctx, cancel := context.WithTimeout(context.Background(), r.opTimeout())
	defer cancel()
	start := time.Now()
	val, err := r.client.Get(ctx, key).Result()
	r.metrics.observe("get", start, err)
	if err != nil {
		r.recordErr("get", err)
		return "", false
	}
	if val == "" {
		return "", false
	}
	return val, true
}

// MGet fetches multiple keys in a single round-trip so multi-alias lookups stay well under 5ms.
func (r *RedisMirror) MGet(keys []string) map[string]string {
	if !r.Enabled() || len(keys) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), r.opTimeout())
	defer cancel()
	start := time.Now()
	vals, err := r.client.MGet(ctx, keys...).Result()
	r.metrics.observe("mget", start, err)
	if err != nil {
		r.recordErr("mget", err)
		return nil
	}
	if len(vals) != len(keys) {
		return nil
	}
	out := make(map[string]string, len(keys))
	for i, k := range keys {
		if i >= len(vals) {
			break
		}
		if s, ok := vals[i].(string); ok && s != "" {
			out[k] = s
		}
	}
	return out
}

// HSetRouteShield atomically writes one shield field inside a policy's Valkey route_shields hash
// and ensures the hash key has an expiry of at least ttlSeconds so sibling replicas never clobber
// each other's concurrent updates.
func (r *RedisMirror) HSetRouteShield(key, field, value string, ttlSeconds int) error {
	if !r.Enabled() {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), r.opTimeout())
	defer cancel()
	start := time.Now()
	pipe := r.client.Pipeline()
	pipe.HSet(ctx, key, field, value)
	if ttlSeconds > 0 {
		ttl := time.Duration(ttlSeconds) * time.Second
		// ExpireNX initializes TTL on a newly created hash (ExpireGT is a no-op when no TTL exists),
		// and ExpireGT extends TTL on an existing hash without shortening longer-lived entries.
		pipe.ExpireNX(ctx, key, ttl)
		pipe.ExpireGT(ctx, key, ttl)
	}
	_, err := pipe.Exec(ctx)
	r.metrics.observe("hset_route_shield", start, err)
	if err != nil {
		r.recordErr("hset_route_shield", err)
		return err
	}
	return nil
}

// A different replica can renew a shield after our HGETALL. Only discard
// fields whose exact values are still the ones we classified as stale.
var pruneRouteShieldsScript = redis.NewScript(`
for i = 1, #ARGV, 2 do
  if redis.call('HGET', KEYS[1], ARGV[i]) == ARGV[i+1] then
    redis.call('HDEL', KEYS[1], ARGV[i])
  end
end
return 0
`)

func (r *RedisMirror) pruneRouteShields(key string, fields []string, observed map[string]string) {
	// Bound work per refresh even if several replicas populated the hash.
	// Later refreshes will pick up any remaining stale fields.
	fields = fields[:min(len(fields), maxRouteShields)]
	args := make([]any, 0, 2*len(fields))
	for _, field := range fields {
		args = append(args, field, observed[field])
	}
	ctx, cancel := context.WithTimeout(context.Background(), r.opTimeout())
	defer cancel()
	start := time.Now()
	err := pruneRouteShieldsScript.Eval(ctx, r.client, []string{key}, args...).Err()
	r.metrics.observe("hdel_route_shield", start, err)
	if err != nil {
		r.recordErr("hdel_route_shield", err)
	}
}

// HDelRouteShields atomically deletes one or more shield IDs from a policy's Valkey route_shields hash.
func (r *RedisMirror) HDelRouteShields(key string, fields []string) error {
	if !r.Enabled() || len(fields) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), r.opTimeout())
	defer cancel()
	start := time.Now()
	err := r.client.HDel(ctx, key, fields...).Err()
	r.metrics.observe("hdel_route_shield", start, err)
	if err != nil {
		r.recordErr("hdel_route_shield", err)
		return err
	}
	return nil
}

// HGetAllRouteShields fetches the authoritative map of shield ID -> JSON from Valkey.
// Returns (emptyMap, true) when the key does not exist (all shields deleted/expired), and
// (nil, false) ONLY on a Valkey transport/timeout error so outages never wipe local shields.
func (r *RedisMirror) HGetAllRouteShields(key string) (map[string]string, bool) {
	if !r.Enabled() {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), r.opTimeout())
	defer cancel()
	start := time.Now()
	vals, err := r.client.HGetAll(ctx, key).Result()
	r.metrics.observe("hgetall_route_shield", start, err)
	if err != nil {
		r.recordErr("hgetall_route_shield", err)
		return nil, false
	}
	return vals, true
}

// Close signals the background write worker to stop via done channel (never closing writeCh)
// and closes the pooled Redis client cleanly.
func (r *RedisMirror) Close() error {
	if !r.Enabled() {
		return nil
	}
	var closeErr error
	r.closeOnce.Do(func() {
		r.pingBgMu.Lock()
		r.closed = true
		r.pingBgMu.Unlock()
		r.closeDeadline.Store(time.Now().Add(500 * time.Millisecond).UnixNano())
		if r.cancel != nil {
			r.cancel()
		}
		if r.done != nil {
			close(r.done)
		}
		r.wg.Wait()
		if err := r.client.Close(); err != nil {
			closeErr = fmt.Errorf("close redis mirror: %w", err)
		}
	})
	return closeErr
}

func (r *RedisMirror) flushBatch(parent context.Context, batch []redisWriteOp, opName string) {
	if len(batch) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(parent, r.asyncOpTimeout())
	defer cancel()
	start := time.Now()
	if len(batch) == 1 {
		op := batch[0]
		var err error
		switch op.kind {
		case redisOpMaxPrefix:
			err = setMaxPrefixTSScript.Run(ctx, r.client, []string{op.key}, op.maxTS, op.val, int(op.ttl/time.Second)).Err()
		case redisOpMaxUnix:
			err = setMaxUnixScript.Run(ctx, r.client, []string{op.key}, op.maxTS, int(op.ttl/time.Second)).Err()
		case redisOpCanaryOwner:
			pipe := r.client.Pipeline()
			pipe.Set(ctx, op.key, op.val, op.ttl)
			if op.issKey != "" && op.issuer != "" && op.maxCard > 0 {
				saddCappedScript.Eval(ctx, pipe, []string{op.issKey}, op.issuer, op.maxCard, int(op.ttl/time.Second))
			}
			_, err = pipe.Exec(ctx)
		default:
			err = r.client.Set(ctx, op.key, op.val, op.ttl).Err()
		}
		r.metrics.observe(opName, start, err)
		if err != nil {
			r.recordErr(opName, err)
		}
		return
	}
	pipe := r.client.Pipeline()
	for _, op := range batch {
		switch op.kind {
		case redisOpMaxPrefix:
			setMaxPrefixTSScript.Eval(ctx, pipe, []string{op.key}, op.maxTS, op.val, int(op.ttl/time.Second))
		case redisOpMaxUnix:
			setMaxUnixScript.Eval(ctx, pipe, []string{op.key}, op.maxTS, int(op.ttl/time.Second))
		case redisOpCanaryOwner:
			pipe.Set(ctx, op.key, op.val, op.ttl)
			if op.issKey != "" && op.issuer != "" && op.maxCard > 0 {
				saddCappedScript.Eval(ctx, pipe, []string{op.issKey}, op.issuer, op.maxCard, int(op.ttl/time.Second))
			}
		default:
			pipe.Set(ctx, op.key, op.val, op.ttl)
		}
	}
	_, err := pipe.Exec(ctx)
	r.metrics.observe(opName, start, err)
	if err != nil {
		r.recordErr(opName, err)
	}
}

func (r *RedisMirror) drainWriteQueue(initial []redisWriteOp, maxBatch int) {
	// Drain already-queued mirror writes within the remaining 500ms budget anchored when Close()
	// began, so any normal flush that was already in flight counts toward the same total ceiling.
	deadline := time.Now().Add(500 * time.Millisecond)
	if ns := r.closeDeadline.Load(); ns > 0 {
		deadline = time.Unix(0, ns)
	}
	drainCtx, drainCancel := context.WithDeadline(context.Background(), deadline)
	defer drainCancel()
	batch := initial
	for drainCtx.Err() == nil {
		if len(batch) == 0 {
			batch = make([]redisWriteOp, 0, maxBatch)
		}
	drainCollect:
		for len(batch) < maxBatch {
			select {
			case op := <-r.writeCh:
				batch = append(batch, op)
			default:
				break drainCollect
			}
		}
		if len(batch) == 0 {
			return
		}
		r.flushBatch(drainCtx, batch, "set_drain")
		batch = batch[:0]
	}
}

func (r *RedisMirror) runWriteWorker() {
	const maxBatch = 32
	batch := make([]redisWriteOp, 0, maxBatch)
	for {
		// Prioritize shutdown over a non-empty writeCh so Close() never waits on
		// extra 100ms normal flushes outside the 500ms drain budget.
		select {
		case <-r.done:
			r.drainWriteQueue(nil, maxBatch)
			return
		default:
		}
		select {
		case <-r.done:
			r.drainWriteQueue(nil, maxBatch)
			return
		case first := <-r.writeCh:
			batch = append(batch[:0], first)
		collect:
			for len(batch) < maxBatch {
				select {
				case <-r.done:
					r.drainWriteQueue(batch, maxBatch)
					return
				case op := <-r.writeCh:
					batch = append(batch, op)
				default:
					break collect
				}
			}
			select {
			case <-r.done:
				r.drainWriteQueue(batch, maxBatch)
				return
			default:
			}
			r.flushBatch(context.Background(), batch, "set")
		}
	}
}
