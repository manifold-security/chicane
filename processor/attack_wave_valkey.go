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
	attackWaveRedisAsyncBuf       = 2048
	attackWaveRedisBackoff        = 1 * time.Second
	attackWaveRedisZSetTTL        = 65 * time.Second // attackWaveWindowMs (60s) + 5s skew margin
	attackWaveAlertCooldownTTL    = 60 * time.Second
	attackWaveWorkerBatchTimeout  = 50 * time.Millisecond
	attackWaveMaxConcurrentLookup = 16 // protect shared Valkey pool from 404 lookup bursts
)

type attackWaveAlertMeta struct {
	mode        Mode
	method      string
	sessionHash string
	actorClass  ActorClass
}

type attackWaveWriteOp struct {
	sessionHash    string
	sampleKey      string
	nowMs          int64
	localTriggered bool
	localCount     int
	meta           attackWaveAlertMeta
}

// attackWaveMirror abstracts cross-replica cookie-session 404 attack-wave replication so
// scanners round-robining probes across multiple HPA pods still cross attackWaveSessionThreshold
// and promote subsequent lure 404s to labyrinth decoys on any replica.
type attackWaveMirror interface {
	InBackoff() bool
	EnqueueSample(op attackWaveWriteOp) bool
	LookupRemoteTaint(reqCtx context.Context, sessionHash string) (remainingTTL time.Duration, ok bool)
	DroppedWrites() int64
	Close()
}

type valkeyAttackWaveMirror struct {
	redis             *RedisMirror
	samplePrefix      string
	taintPrefix       string
	alertPrefix       string
	onPromoted        func(sessionHash string, count int, claimAlert bool, meta attackWaveAlertMeta)
	onLocalFallback   func(sessionHash string, localCount int, nowMs int64, meta attackWaveAlertMeta)
	writeCh           chan attackWaveWriteOp
	lookupSem         chan struct{}
	admittedMu        sync.Mutex
	admitted          map[string]int64 // bounded admission table (<= maxTrackedAttackWaveKeys) capping live Valkey keys
	nextSweepMs       int64
	closeMu           sync.RWMutex
	closed            bool
	done              chan struct{}
	ctx               context.Context
	cancel            context.CancelFunc
	wg                sync.WaitGroup
	closeOnce         sync.Once
	drops             atomic.Int64
	readBackoffUntil  atomic.Int64
	writeBackoffUntil atomic.Int64
}

func newValkeyAttackWaveMirror(
	rm *RedisMirror,
	prefix string,
	onPromoted func(sessionHash string, count int, claimAlert bool, meta attackWaveAlertMeta),
	onLocalFallback func(sessionHash string, localCount int, nowMs int64, meta attackWaveAlertMeta),
) *valkeyAttackWaveMirror {
	if rm == nil || !rm.Enabled() {
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &valkeyAttackWaveMirror{
		redis:           rm,
		samplePrefix:    prefix + "aw:s:",
		taintPrefix:     prefix + "aw:t:",
		alertPrefix:     prefix + "aw:a:",
		onPromoted:      onPromoted,
		onLocalFallback: onLocalFallback,
		writeCh:         make(chan attackWaveWriteOp, attackWaveRedisAsyncBuf),
		lookupSem:       make(chan struct{}, attackWaveMaxConcurrentLookup),
		admitted:        make(map[string]int64, 256),
		done:            make(chan struct{}),
		ctx:             ctx,
		cancel:          cancel,
	}
	m.wg.Add(1)
	go m.worker()
	return m
}

func (m *valkeyAttackWaveMirror) InBackoff() bool {
	if m == nil || m.redis == nil || !m.redis.Enabled() {
		return true
	}
	select {
	case <-m.done:
		return true
	default:
	}
	return time.Now().UnixNano() < m.writeBackoffUntil.Load()
}

func (m *valkeyAttackWaveMirror) inReadBackoff() bool {
	if m == nil || m.redis == nil || !m.redis.Enabled() {
		return true
	}
	select {
	case <-m.done:
		return true
	default:
	}
	return time.Now().UnixNano() < m.readBackoffUntil.Load()
}

func (m *valkeyAttackWaveMirror) reserveSession(sessionHash string, nowMs int64) (admitted bool, isNew bool, prevExpMs int64) {
	expMs := nowMs + attackWaveRedisZSetTTL.Milliseconds()
	m.admittedMu.Lock()
	defer m.admittedMu.Unlock()
	if prev, exists := m.admitted[sessionHash]; exists {
		m.admitted[sessionHash] = expMs
		return true, false, prev
	}
	if len(m.admitted) >= maxTrackedAttackWaveKeys {
		if nowMs < m.nextSweepMs {
			return false, false, 0
		}
		var minExp int64
		for k, v := range m.admitted {
			if v <= nowMs {
				delete(m.admitted, k)
			} else if minExp == 0 || v < minExp {
				minExp = v
			}
		}
		m.nextSweepMs = minExp
		if len(m.admitted) >= maxTrackedAttackWaveKeys {
			return false, false, 0
		}
	}
	m.admitted[sessionHash] = expMs
	if m.nextSweepMs == 0 || expMs < m.nextSweepMs {
		m.nextSweepMs = expMs
	}
	return true, true, 0
}

func (m *valkeyAttackWaveMirror) rollbackSession(sessionHash string, isNew bool, prevExpMs, reservedExpMs int64) {
	m.admittedMu.Lock()
	defer m.admittedMu.Unlock()
	if cur, exists := m.admitted[sessionHash]; exists && cur == reservedExpMs {
		if isNew {
			delete(m.admitted, sessionHash)
		} else {
			m.admitted[sessionHash] = prevExpMs
		}
	}
}

func (m *valkeyAttackWaveMirror) EnqueueSample(op attackWaveWriteOp) bool {
	if m == nil || op.sessionHash == "" || op.sampleKey == "" {
		return false
	}
	select {
	case <-m.done:
		return false
	default:
	}
	if m.InBackoff() {
		m.drops.Add(1)
		return false
	}
	reservedExpMs := op.nowMs + attackWaveRedisZSetTTL.Milliseconds()
	admitted, isNew, prevExpMs := m.reserveSession(op.sessionHash, op.nowMs)
	if !admitted {
		m.drops.Add(1)
		return false
	}
	m.closeMu.RLock()
	if m.closed {
		m.closeMu.RUnlock()
		m.rollbackSession(op.sessionHash, isNew, prevExpMs, reservedExpMs)
		return false
	}
	var queued bool
	select {
	case m.writeCh <- op:
		queued = true
	default:
	}
	m.closeMu.RUnlock()
	if queued {
		return true
	}
	m.rollbackSession(op.sessionHash, isNew, prevExpMs, reservedExpMs)
	m.drops.Add(1)
	return false
}

func (m *valkeyAttackWaveMirror) LookupRemoteTaint(reqCtx context.Context, sessionHash string) (remainingTTL time.Duration, ok bool) {
	if m == nil || sessionHash == "" || m.inReadBackoff() {
		return 0, false
	}
	if m.lookupSem != nil {
		select {
		case m.lookupSem <- struct{}{}:
			defer func() { <-m.lookupSem }()
		default:
			return 0, false
		}
	}
	baseCtx := m.ctx
	if reqCtx != nil {
		baseCtx = reqCtx
	}
	ctx, cancel := context.WithTimeout(baseCtx, m.redis.opTimeout())
	stopClose := context.AfterFunc(m.ctx, cancel)
	defer func() {
		stopClose()
		cancel()
	}()

	// Single-RTT PTTL returns -2 when absent, -1 when present without expiry, or remaining TTL > 0,
	// letting sibling replicas inherit the exact shared expiry without extending a fresh 10m window.
	start := time.Now()
	d, err := m.redis.client.PTTL(ctx, m.taintPrefix+sessionHash).Result()
	if m.ctx.Err() != nil || (reqCtx != nil && reqCtx.Err() != nil) {
		return 0, false
	}
	m.redis.metrics.observe("attack_wave_taint_get", start, err)
	if err != nil {
		m.redis.recordErr("attack_wave_taint_get", err)
		m.readBackoffUntil.Store(time.Now().Add(attackWaveRedisBackoff).UnixNano())
		return 0, false
	}
	switch {
	case d == -2:
		return 0, true
	case d == -1:
		return attackWaveTaintTTL, true
	case d > 0:
		return min(d, attackWaveTaintTTL), true
	default:
		return 0, true
	}
}

func (m *valkeyAttackWaveMirror) DroppedWrites() int64 {
	if m == nil {
		return 0
	}
	return m.drops.Load()
}

func (m *valkeyAttackWaveMirror) Close() {
	if m == nil {
		return
	}
	m.closeOnce.Do(func() {
		m.closeMu.Lock()
		m.closed = true
		close(m.done)
		m.closeMu.Unlock()
		m.cancel()
		m.wg.Wait()
		// Account for accepted ops still queued at shutdown so localTriggered waves still
		// invoke local fallback and DroppedWrites reflects lost replication samples.
		for {
			select {
			case op := <-m.writeCh:
				m.drops.Add(1)
				if op.localTriggered && m.onLocalFallback != nil {
					m.onLocalFallback(op.sessionHash, op.localCount, op.nowMs, op.meta)
				}
			default:
				return
			}
		}
	})
}

func (m *valkeyAttackWaveMirror) workerTimeout() time.Duration {
	if m == nil || m.redis == nil {
		return attackWaveWorkerBatchTimeout
	}
	return max(m.redis.opTimeout()*10, attackWaveWorkerBatchTimeout)
}

func (m *valkeyAttackWaveMirror) worker() {
	defer m.wg.Done()
	for {
		select {
		case <-m.done:
			return
		case first := <-m.writeCh:
			m.flushBatch(first)
		}
	}
}

func (m *valkeyAttackWaveMirror) flushBatch(first attackWaveWriteOp) {
	const maxBatchOps = 64

	type localFallbackInfo struct {
		triggered bool
		count     int
		nowMs     int64
	}
	membersBySess := make(map[string]map[string]int64, 4)
	metaBySess := make(map[string]attackWaveAlertMeta, 4)
	fallbackBySess := make(map[string]localFallbackInfo, 4)
	var batchSamples int64
	absorb := func(op attackWaveWriteOp) {
		if op.sessionHash == "" || op.sampleKey == "" {
			return
		}
		batchSamples++
		sm := membersBySess[op.sessionHash]
		if sm == nil {
			sm = make(map[string]int64, 4)
			membersBySess[op.sessionHash] = sm
		}
		if prev, exists := sm[op.sampleKey]; !exists || op.nowMs > prev {
			sm[strings.Clone(op.sampleKey)] = op.nowMs
		}
		metaBySess[op.sessionHash] = op.meta
		if op.localTriggered {
			fb := fallbackBySess[op.sessionHash]
			fb.triggered = true
			if op.localCount > fb.count {
				fb.count = op.localCount
			}
			if op.nowMs > fb.nowMs {
				fb.nowMs = op.nowMs
			}
			fallbackBySess[op.sessionHash] = fb
		}
	}
	absorb(first)
	for range maxBatchOps - 1 {
		select {
		case op := <-m.writeCh:
			absorb(op)
		default:
			goto execBatch
		}
	}

execBatch:
	if len(membersBySess) == 0 {
		return
	}
	emitLocalFallbacks := func(onlySessions []string) {
		if m.onLocalFallback == nil {
			return
		}
		for _, sh := range onlySessions {
			if fb := fallbackBySess[sh]; fb.triggered {
				m.onLocalFallback(sh, fb.count, fb.nowMs, metaBySess[sh])
			}
		}
	}
	sessions := make([]string, 0, len(membersBySess))
	for sh := range membersBySess {
		sessions = append(sessions, sh)
	}
	if m.InBackoff() {
		m.drops.Add(batchSamples)
		emitLocalFallbacks(sessions)
		return
	}
	nowMs := time.Now().UnixMilli()
	cutoff := strconv.FormatInt(nowMs-attackWaveWindowMs-1, 10)
	minScore := "(" + cutoff
	maxRankStop := int64(-(maxAttackWaveSamplesPerBucket + 1))

	ctx, cancel := context.WithTimeout(m.ctx, m.workerTimeout())
	defer cancel()

	// Use TxPipeline (MULTI/EXEC) so ZADD, window prune, rank trim, PEXPIRE, and ZCOUNT execute
	// atomically in Valkey — a mid-flight disconnect can never leave a sample ZSET without a TTL.
	pipe := m.redis.client.TxPipeline()
	cardCmds := make([]*redis.IntCmd, len(sessions))
	for i, sh := range sessions {
		rk := m.samplePrefix + sh
		sm := membersBySess[sh]
		zs := make([]redis.Z, 0, len(sm))
		for member, ts := range sm {
			zs = append(zs, redis.Z{Score: float64(ts), Member: member})
		}
		pipe.ZAddArgs(ctx, rk, redis.ZAddArgs{GT: true, Members: zs})
		pipe.ZRemRangeByScore(ctx, rk, "-inf", cutoff)
		pipe.ZRemRangeByRank(ctx, rk, 0, maxRankStop)
		pipe.PExpire(ctx, rk, attackWaveRedisZSetTTL)
		// Count strictly within the active window so a stale score concurrently inserted by
		// another replica with an older cutoff cannot contribute to promotion.
		cardCmds[i] = pipe.ZCount(ctx, rk, minScore, "+inf")
	}

	start := time.Now()
	_, err := pipe.Exec(ctx)
	if m.ctx.Err() == nil {
		m.redis.metrics.observe("attack_wave_sync", start, err)
	}
	if err != nil && !errors.Is(err, redis.Nil) {
		if m.ctx.Err() == nil {
			m.redis.recordErr("attack_wave_sync", err)
			m.writeBackoffUntil.Store(time.Now().Add(attackWaveRedisBackoff).UnixNano())
		}
		m.drops.Add(batchSamples)
		emitLocalFallbacks(sessions)
		return
	}

	var promoted []int
	var subThresholdFallbacks []string
	for i, sh := range sessions {
		n, cmdErr := cardCmds[i].Result()
		if cmdErr == nil && int(n) >= attackWaveSessionThreshold {
			promoted = append(promoted, i)
		} else if fallbackBySess[sh].triggered {
			subThresholdFallbacks = append(subThresholdFallbacks, sh)
		}
	}
	emitLocalFallbacks(subThresholdFallbacks)
	if len(promoted) == 0 {
		return
	}

	// Publish cluster-wide 10m taint marker and claim 60s alert cooldown in one pipelined RTT.
	taintPipe := m.redis.client.Pipeline()
	alertCmds := make([]*redis.BoolCmd, len(promoted))
	for j, idx := range promoted {
		sh := sessions[idx]
		taintPipe.Set(ctx, m.taintPrefix+sh, "1", attackWaveTaintTTL)
		alertCmds[j] = taintPipe.SetNX(ctx, m.alertPrefix+sh, "1", attackWaveAlertCooldownTTL)
	}
	tStart := time.Now()
	_, tErr := taintPipe.Exec(ctx)
	if m.ctx.Err() == nil {
		m.redis.metrics.observe("attack_wave_promote", tStart, tErr)
		if tErr != nil && !errors.Is(tErr, redis.Nil) {
			m.redis.recordErr("attack_wave_promote", tErr)
			m.writeBackoffUntil.Store(time.Now().Add(attackWaveRedisBackoff).UnixNano())
		}
	}

	// The atomic sample TxPipeline already confirmed n >= attackWaveSessionThreshold, so always
	// apply local taint on this replica regardless of promotion-pipe errors, and fall back to
	// local alert cooldown independently whenever SET NX errors without confirming a cluster decision.
	for j, idx := range promoted {
		sh := sessions[idx]
		alertErr := alertCmds[j].Err()
		claimed := alertErr == nil && alertCmds[j].Val()
		n, _ := cardCmds[idx].Result()
		if m.onPromoted != nil {
			m.onPromoted(sh, int(n), claimed, metaBySess[sh])
		}
		if alertErr != nil && fallbackBySess[sh].triggered {
			emitLocalFallbacks([]string{sh})
		}
	}
}
