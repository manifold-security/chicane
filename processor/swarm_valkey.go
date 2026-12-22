package processor

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	swarmRedisAsyncBuf      = 4096
	swarmRedisAlertBuf      = 1024
	swarmRedisBackoff       = 1 * time.Second
	swarmRedisTTL           = 65 * time.Second // swarmWindowMs (60s) + 5s skew margin
	swarmAlertCooldownTTL   = 60 * time.Second
	swarmMirrorCoalesceMs   = 5_000
	swarmBucketRefreshMs    = 1_000
	swarmProtectedRecheckMs = 250
	swarmRemoteCountTTLMs   = 15_000
	swarmAlertRetryProbeMs  = 5_000
	swarmDeferFlushInterval = 200 * time.Millisecond
	swarmWorkerBatchTimeout = redisAsyncOpTimeout
)

type swarmAlertMeta struct {
	mode          Mode
	method        string
	sessionHash   string
	actorClass    ActorClass
	routeTemplate string
	suppressAlert bool
}

type swarmRedisWriteOp struct {
	keys        []string
	sessionHash string
	nowMs       int64
	ttl         time.Duration
	meta        swarmAlertMeta
}

type swarmAlertOp struct {
	key   string
	scope string
	count int
	nowMs int64
	meta  swarmAlertMeta
}

type swarmRemoteSnap struct {
	count           int
	elevatedUntilMs int64
}

type deferredSwarmBucket struct {
	sessions map[string]int64
	meta     swarmAlertMeta
}

type deferredSwarmShard struct {
	mu      sync.Mutex
	buckets map[string]*deferredSwarmBucket
}

// swarmMirror abstracts cross-replica sliding-window session breadth replication (Valkey/Redis
// ZSETs in production, or an in-memory multi-replica stub in unit tests). All implementations
// must fail open on error or saturation.
type swarmMirror interface {
	InBackoff() bool
	EnqueueWrite(op swarmRedisWriteOp)
	DeferWrite(keys []string, sessionHash string, nowMs int64, meta swarmAlertMeta)
	SyncRecord(reqCtx context.Context, keys []string, sessionHash string, nowMs int64, ttl time.Duration) (map[string]swarmRemoteSnap, int64, bool)
	EnqueueAlert(alert swarmAlertOp)
	DroppedWrites() int64
	Close()
}

func swarmKeyThreshold(key string) int {
	switch {
	case strings.HasPrefix(key, "ij:"):
		return swarmIPJA4Threshold
	case strings.HasPrefix(key, "id:"):
		return swarmIdentityThreshold
	case strings.HasPrefix(key, "asn:"):
		return swarmASNThreshold
	default:
		return swarmIPThreshold
	}
}

// valkeySwarmMirror replicates pseudonymized (IP, JA4) and IP concurrent session sets across HPA
// replicas using Valkey Sorted Sets (ZSETs). Ordinary dynamic requests coalesce writes (with
// trailing-edge 200ms flushing so last-seen scores are never lost) and refresh cluster-wide
// ZCARD counts asynchronously off the critical path; protected writes execute a single-RTT
// pipelined ZADD+prune+ZCARD+threshold-expiry lookup under a request-scoped 5ms timeout with a
// 1s fail-open circuit breaker. Cross-replica alert SET NX claims always execute off the request path.
type valkeySwarmMirror struct {
	redis             *RedisMirror
	prefix            string
	alertPrefix       string
	nowFn             func() time.Time
	onCounts          func(snaps map[string]swarmRemoteSnap, evalNowMs int64, meta swarmAlertMeta)
	onAlert           func(alert swarmAlertOp, emit bool)
	writeCh           chan swarmRedisWriteOp
	alertCh           chan swarmAlertOp
	deferCh           chan struct{}
	deferShards       [numSwarmShards]deferredSwarmShard
	deferredTotal     atomic.Int64
	done              chan struct{}
	ctx               context.Context
	cancel            context.CancelFunc
	wg                sync.WaitGroup
	closeOnce         sync.Once
	drops             atomic.Int64
	backoffUntil      atomic.Int64 // Unix ns until which synchronous SyncRecord RPCs fast-fail to local L1
	alertBackoffUntil atomic.Int64 // Unix ns until which async alertWorker SetNX fast-fails open without touching SyncRecord
}

func newValkeySwarmMirror(
	rm *RedisMirror,
	prefix string,
	onCounts func(snaps map[string]swarmRemoteSnap, evalNowMs int64, meta swarmAlertMeta),
	onAlert func(alert swarmAlertOp, emit bool),
) *valkeySwarmMirror {
	if rm == nil || !rm.Enabled() {
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &valkeySwarmMirror{
		redis:       rm,
		prefix:      prefix + "sw:",
		alertPrefix: prefix + "swa:",
		nowFn:       time.Now,
		onCounts:    onCounts,
		onAlert:     onAlert,
		writeCh:     make(chan swarmRedisWriteOp, swarmRedisAsyncBuf),
		alertCh:     make(chan swarmAlertOp, swarmRedisAlertBuf),
		deferCh:     make(chan struct{}, 1),
		done:        make(chan struct{}),
		ctx:         ctx,
		cancel:      cancel,
	}
	for i := range m.deferShards {
		m.deferShards[i].buckets = make(map[string]*deferredSwarmBucket)
	}
	m.wg.Add(2)
	go m.worker()
	go m.alertWorker()
	return m
}

func (m *valkeySwarmMirror) nowMs() int64 {
	if m != nil && m.nowFn != nil {
		return m.nowFn().UnixMilli()
	}
	return time.Now().UnixMilli()
}

func (m *valkeySwarmMirror) InBackoff() bool {
	if m == nil || m.redis == nil || !m.redis.Enabled() {
		return true
	}
	select {
	case <-m.done:
		return true
	default:
	}
	return time.Now().UnixNano() < m.backoffUntil.Load()
}

func (m *valkeySwarmMirror) EnqueueWrite(op swarmRedisWriteOp) {
	if m == nil || len(op.keys) == 0 || op.sessionHash == "" {
		return
	}
	select {
	case <-m.done:
		return
	default:
	}
	select {
	case m.writeCh <- op:
	case <-m.done:
	default:
		m.drops.Add(1)
	}
}

func (m *valkeySwarmMirror) workerTimeout() time.Duration {
	if m == nil || m.redis == nil {
		return swarmWorkerBatchTimeout
	}
	return max(m.redis.asyncOpTimeout(), swarmWorkerBatchTimeout)
}

func mergeSwarmAlertMeta(prev swarmAlertMeta, hadPrev bool, next swarmAlertMeta) swarmAlertMeta {
	if !hadPrev {
		return next
	}
	// Preserve metadata from an alert-eligible request whenever one is present in a coalesced batch.
	if !prev.suppressAlert && next.suppressAlert {
		return prev
	}
	if prev.suppressAlert && !next.suppressAlert {
		return next
	}
	return next
}

func (m *valkeySwarmMirror) DeferWrite(keys []string, sessionHash string, nowMs int64, meta swarmAlertMeta) {
	if m == nil || len(keys) == 0 || sessionHash == "" {
		return
	}
	select {
	case <-m.done:
		return
	default:
	}

	added := false
	for _, k := range keys {
		sh := &m.deferShards[entityShardIdx(k)]
		sh.mu.Lock()
		db, ok := sh.buckets[k]
		if !ok {
			if m.deferredTotal.Add(1) > maxTrackedSwarmKeys {
				m.deferredTotal.Add(-1)
				sh.mu.Unlock()
				m.drops.Add(1)
				continue
			}
			db = &deferredSwarmBucket{
				sessions: make(map[string]int64, 4),
			}
			sh.buckets[k] = db
		}
		if prev, exists := db.sessions[sessionHash]; exists {
			if nowMs > prev {
				db.sessions[sessionHash] = nowMs
				db.meta = mergeSwarmAlertMeta(db.meta, len(db.sessions) > 0, meta)
				added = true
			}
		} else if len(db.sessions) < maxSwarmSessionsPerBucket {
			hadPrev := len(db.sessions) > 0
			db.sessions[strings.Clone(sessionHash)] = nowMs
			db.meta = mergeSwarmAlertMeta(db.meta, hadPrev, meta)
			added = true
		} else {
			var oldestSess string
			var oldestTS int64
			first := true
			for s, ts := range db.sessions {
				if first || ts < oldestTS {
					oldestSess = s
					oldestTS = ts
					first = false
				}
			}
			if !first && nowMs > oldestTS {
				delete(db.sessions, oldestSess)
				db.sessions[strings.Clone(sessionHash)] = nowMs
				db.meta = mergeSwarmAlertMeta(db.meta, true, meta)
				added = true
			} else {
				m.drops.Add(1)
			}
		}
		sh.mu.Unlock()
	}

	if added {
		select {
		case m.deferCh <- struct{}{}:
		default:
		}
	}
}

func (m *valkeySwarmMirror) EnqueueAlert(alert swarmAlertOp) {
	if m == nil || alert.key == "" {
		return
	}
	select {
	case <-m.done:
		return
	default:
	}
	select {
	case m.alertCh <- alert:
	case <-m.done:
	default:
		m.drops.Add(1)
		// Fail open to local rate-limited alert emission if the async alert queue is saturated.
		if m.onAlert != nil {
			m.onAlert(alert, true)
		}
	}
}

func (m *valkeySwarmMirror) takeDeferredForKeys(keys []string) map[string]map[string]int64 {
	var out map[string]map[string]int64
	var removed int64
	for _, k := range keys {
		sh := &m.deferShards[entityShardIdx(k)]
		sh.mu.Lock()
		if db, ok := sh.buckets[k]; ok {
			delete(sh.buckets, k)
			removed++
			if len(db.sessions) > 0 {
				if out == nil {
					out = make(map[string]map[string]int64, len(keys))
				}
				out[k] = db.sessions
			}
		}
		sh.mu.Unlock()
	}
	if removed > 0 {
		m.deferredTotal.Add(-removed)
	}
	return out
}

func (m *valkeySwarmMirror) takeDeferredChunk(maxKeys int) (map[string]*deferredSwarmBucket, bool) {
	var out map[string]*deferredSwarmBucket
	var removed int64
	hasMore := false
	for i := range m.deferShards {
		sh := &m.deferShards[i]
		sh.mu.Lock()
		for k, db := range sh.buckets {
			if len(out) >= maxKeys {
				hasMore = true
				break
			}
			if out == nil {
				out = make(map[string]*deferredSwarmBucket, min(len(sh.buckets), maxKeys))
			}
			out[k] = db
			delete(sh.buckets, k)
			removed++
		}
		if len(sh.buckets) > 0 {
			hasMore = true
		}
		sh.mu.Unlock()
		if hasMore && len(out) >= maxKeys {
			break
		}
	}
	if removed > 0 {
		m.deferredTotal.Add(-removed)
	}
	return out, hasMore
}

func (m *valkeySwarmMirror) worker() {
	defer m.wg.Done()
	deferTimer := time.NewTimer(swarmDeferFlushInterval)
	if !deferTimer.Stop() {
		select {
		case <-deferTimer.C:
		default:
		}
	}
	timerArmed := false

	for {
		select {
		case <-m.done:
			if timerArmed && !deferTimer.Stop() {
				select {
				case <-deferTimer.C:
				default:
				}
			}
			return
		case op := <-m.writeCh:
			m.flushWriteBatch(op)
		case <-m.deferCh:
			if !timerArmed {
				deferTimer.Reset(swarmDeferFlushInterval)
				timerArmed = true
			}
		case <-deferTimer.C:
			timerArmed = false
			m.flushDeferred()
		}
	}
}

// alertWorker isolates swarm_alert SetNX deduplication on its own goroutine so a slow
// alert claim (up to redisAsyncOpTimeout) never delays swarm_write count replication.
func (m *valkeySwarmMirror) alertWorker() {
	defer m.wg.Done()
	for {
		select {
		case <-m.done:
			return
		default:
		}
		select {
		case <-m.done:
			return
		case alert := <-m.alertCh:
			m.processAlert(alert)
		}
	}
}

func (m *valkeySwarmMirror) execMembersPipeline(
	reqCtx context.Context,
	opName string,
	opTimeout time.Duration,
	membersByKey map[string]map[string]int64,
	evalNowMs int64,
	ttl time.Duration,
	tripBackoff bool,
) (map[string]swarmRemoteSnap, int, bool) {
	if m == nil || m.redis == nil || !m.redis.Enabled() || len(membersByKey) == 0 {
		return nil, 0, false
	}
	select {
	case <-m.done:
		return nil, 0, false
	default:
	}

	evalCutoffMs := evalNowMs - swarmWindowMs
	activeKeys := make([]string, 0, len(membersByKey))
	zMembersByKey := make(map[string][]redis.Z, len(membersByKey))
	activeUpdates := 0
	for k, sessMap := range membersByKey {
		zs := make([]redis.Z, 0, len(sessMap))
		for sess, scoreMs := range sessMap {
			if sess == "" || scoreMs < evalCutoffMs {
				continue
			}
			zs = append(zs, redis.Z{Score: float64(scoreMs), Member: sess})
		}
		if len(zs) > 0 {
			activeKeys = append(activeKeys, k)
			zMembersByKey[k] = zs
			activeUpdates += len(zs)
		}
	}
	if len(activeKeys) == 0 {
		return map[string]swarmRemoteSnap{}, 0, true
	}

	baseCtx := reqCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	if baseCtx.Err() != nil {
		return nil, activeUpdates, false
	}
	if opTimeout <= 0 {
		opTimeout = m.redis.opTimeout()
	}
	ctx, cancel := context.WithTimeout(baseCtx, opTimeout)
	stopClose := context.AfterFunc(m.ctx, cancel)
	defer func() {
		stopClose()
		cancel()
	}()

	minPrune := strconv.FormatInt(evalCutoffMs-1, 10)
	maxRankStop := int64(-(maxSwarmSessionsPerBucket + 1))

	pipe := m.redis.client.Pipeline()
	cardCmds := make([]*redis.IntCmd, len(activeKeys))
	kthCmds := make([]*redis.ZSliceCmd, len(activeKeys))
	for i, k := range activeKeys {
		rk := m.prefix + k
		thr := swarmKeyThreshold(k)
		pipe.ZAddArgs(ctx, rk, redis.ZAddArgs{
			GT:      true,
			Members: zMembersByKey[k],
		})
		pipe.ZRemRangeByScore(ctx, rk, "-inf", minPrune)
		pipe.ZRemRangeByRank(ctx, rk, 0, maxRankStop)
		pipe.PExpire(ctx, rk, ttl)
		cardCmds[i] = pipe.ZCard(ctx, rk)
		kthCmds[i] = pipe.ZRangeWithScores(ctx, rk, int64(-thr), int64(-thr))
	}

	start := time.Now()
	_, err := pipe.Exec(ctx)
	if m.ctx.Err() != nil || (reqCtx != nil && reqCtx.Err() != nil) {
		return nil, 0, false
	}
	m.redis.metrics.observe(opName, start, err)
	if err != nil && !errors.Is(err, redis.Nil) {
		m.redis.recordErr(opName, err)
		if tripBackoff {
			m.backoffUntil.Store(time.Now().Add(swarmRedisBackoff).UnixNano())
		}
		return nil, activeUpdates, false
	}

	out := make(map[string]swarmRemoteSnap, len(activeKeys))
	for i, k := range activeKeys {
		n, cmdErr := cardCmds[i].Result()
		if cmdErr != nil {
			continue
		}
		cnt := min(max(int(n), 0), maxSwarmSessionsPerBucket)
		var elevUntil int64
		thr := swarmKeyThreshold(k)
		if cnt >= thr {
			if zs, kErr := kthCmds[i].Result(); kErr == nil && len(zs) == 1 {
				elevUntil = int64(zs[0].Score) + swarmWindowMs
			}
			// Require a live threshold-member expiry proof before reporting an elevated count.
			if elevUntil <= evalNowMs {
				cnt = thr - 1
				elevUntil = 0
			}
		}
		out[k] = swarmRemoteSnap{
			count:           cnt,
			elevatedUntilMs: elevUntil,
		}
	}
	return out, activeUpdates, true
}

func (m *valkeySwarmMirror) flushWriteBatch(first swarmRedisWriteOp) {
	const maxBatchOps = 64
	const maxKeysPerPipeline = 64

	membersByKey := make(map[string]map[string]int64, 4)
	metaByKey := make(map[string]swarmAlertMeta, 4)
	absorb := func(op swarmRedisWriteOp) {
		if len(op.keys) == 0 || op.sessionHash == "" {
			return
		}
		extra := m.takeDeferredForKeys(op.keys)
		for _, k := range op.keys {
			sm := membersByKey[k]
			if sm == nil {
				sm = make(map[string]int64, 1+len(extra[k]))
				membersByKey[k] = sm
			}
			for s, ts := range extra[k] {
				if prev, exists := sm[s]; !exists || ts > prev {
					sm[s] = ts
				}
			}
			if prev, exists := sm[op.sessionHash]; !exists || op.nowMs > prev {
				sm[op.sessionHash] = op.nowMs
				prevMeta, hadMeta := metaByKey[k]
				metaByKey[k] = mergeSwarmAlertMeta(prevMeta, hadMeta, op.meta)
			}
		}
	}

	absorb(first)
	for range maxBatchOps - 1 {
		if len(membersByKey) >= maxKeysPerPipeline {
			break
		}
		select {
		case next := <-m.writeCh:
			absorb(next)
		default:
			goto flush
		}
	}

flush:
	if len(membersByKey) == 0 {
		return
	}
	evalNowMs := m.nowMs()
	snaps, attempted, ok := m.execMembersPipeline(m.ctx, "swarm_write", m.workerTimeout(), membersByKey, evalNowMs, swarmRedisTTL, false)
	if !ok {
		if m.ctx.Err() == nil && attempted > 0 {
			m.drops.Add(int64(attempted))
		}
		return
	}
	if m.onCounts != nil {
		for k, snap := range snaps {
			m.onCounts(map[string]swarmRemoteSnap{k: snap}, evalNowMs, metaByKey[k])
		}
	}
}

func (m *valkeySwarmMirror) flushDeferred() {
	const maxKeysPerPipeline = 64
	batch, hasMore := m.takeDeferredChunk(maxKeysPerPipeline)
	if hasMore {
		select {
		case m.deferCh <- struct{}{}:
		default:
		}
	}
	if len(batch) == 0 {
		return
	}
	evalNowMs := m.nowMs()
	chunk := make(map[string]map[string]int64, len(batch))
	metaByKey := make(map[string]swarmAlertMeta, len(batch))
	for k, db := range batch {
		chunk[k] = db.sessions
		metaByKey[k] = db.meta
	}
	snaps, attempted, ok := m.execMembersPipeline(m.ctx, "swarm_write", m.workerTimeout(), chunk, evalNowMs, swarmRedisTTL, false)
	if !ok {
		if m.ctx.Err() == nil && attempted > 0 {
			m.drops.Add(int64(attempted))
		}
		return
	}
	if m.onCounts != nil {
		for k, snap := range snaps {
			m.onCounts(map[string]swarmRemoteSnap{k: snap}, evalNowMs, metaByKey[k])
		}
	}
}

func (m *valkeySwarmMirror) SyncRecord(
	reqCtx context.Context,
	keys []string,
	sessionHash string,
	nowMs int64,
	ttl time.Duration,
) (map[string]swarmRemoteSnap, int64, bool) {
	if m.InBackoff() {
		return nil, 0, false
	}
	// Do not drain pending deferred writes from other sessions on a request-cancellable sync path,
	// so canceling reqCtx can never discard unrelated sessions' coalesced observations.
	membersByKey := make(map[string]map[string]int64, len(keys))
	for _, k := range keys {
		membersByKey[k] = map[string]int64{sessionHash: nowMs}
	}
	evalNowMs := max(m.nowMs(), nowMs)
	snaps, _, ok := m.execMembersPipeline(reqCtx, "swarm_sync", m.redis.opTimeout(), membersByKey, evalNowMs, ttl, true)
	if !ok {
		return nil, 0, false
	}
	doneNowMs := max(m.nowMs(), evalNowMs)
	return snaps, doneNowMs, true
}

func (m *valkeySwarmMirror) processAlert(alert swarmAlertOp) {
	if m.onAlert == nil {
		return
	}
	// Drop stale queued alerts older than the 60s swarm window so recovery after a prolonged outage
	// cannot claim a fresh cooldown for an expired swarm and suppress a current one.
	if alert.nowMs > 0 && m.nowMs()-alert.nowMs > swarmWindowMs {
		return
	}
	// processAlert runs on its own isolated alertWorker goroutine with m.workerTimeout(); do NOT
	// skip SetNX due to m.InBackoff() (which is strictly for 5ms synchronous SyncRecord RPCs),
	// otherwise a transient hot-path timeout would bypass cluster-wide alert deduplication.
	// Use an alert-worker-specific circuit breaker so prolonged Valkey outages still fail open fast.
	if m.redis == nil || !m.redis.Enabled() || time.Now().UnixNano() < m.alertBackoffUntil.Load() {
		m.onAlert(alert, true)
		return
	}
	ctx, cancel := context.WithTimeout(m.ctx, m.workerTimeout())
	defer cancel()

	start := time.Now()
	acquired, err := m.redis.client.SetNX(ctx, m.alertPrefix+alert.key, "1", swarmAlertCooldownTTL).Result()
	if errors.Is(err, context.Canceled) && m.ctx.Err() != nil {
		return
	}
	m.redis.metrics.observe("swarm_alert", start, err)
	if err != nil {
		m.redis.recordErr("swarm_alert", err)
		m.alertBackoffUntil.Store(time.Now().Add(swarmRedisBackoff).UnixNano())
		// Fail open to local rate-limited alert on Valkey outage without tripping the SyncRecord breaker.
		m.onAlert(alert, true)
		return
	}
	m.onAlert(alert, acquired)
}

func (m *valkeySwarmMirror) DroppedWrites() int64 {
	if m == nil {
		return 0
	}
	return m.drops.Load()
}

func (m *valkeySwarmMirror) Close() {
	if m == nil {
		return
	}
	m.closeOnce.Do(func() {
		close(m.done)
		m.cancel()
		m.wg.Wait()
	})
}
