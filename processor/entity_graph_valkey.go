package processor

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	entityRedisAsyncBuf        = 4096
	entityRedisBackoff         = 1 * time.Second
	entityInflightKeyTTL       = 60 * time.Second
	entityBaselineTTL          = 180 * 24 * time.Hour
	maxResourceReleaseObs      = 64
	maxResourceBaselineAccts   = 256
	credentialBurstWindowMs    = 60_000
	credentialBurstSlackMs     = 30_000
	credentialBurstRetentionMs = credentialBurstWindowMs + credentialBurstSlackMs
	credentialBurstBucketMs    = 10_000
	credentialBurstBucketsMax  = credentialBurstRetentionMs/credentialBurstBucketMs + 2
	credentialBurstKeyTTL      = 95 * time.Second
	maxCredentialBurstRes      = 32
	maxCredentialBurstEntries  = maxCredentialBurstRes * credentialBurstBucketsMax
)

type remoteInflightEntry struct {
	originInstance string
	inflightID     uint64
	resource       string
	rec            entityGraphRecord
}

type releaseObsEntry struct {
	tsMs  int64
	obsID string
}

type credBurstEntry struct {
	bucket       int64
	earliestTSMs int64
	latestTSMs   int64
	resource     string
}

type resourceBaselineMeta struct {
	lastTSMs        int64
	earliestUnattMs int64
	releases        []releaseObsEntry
	burst           []credBurstEntry
	accountPrior    bool
}

func mergeCredentialBurstMeta(a, b resourceBaselineMeta, retentionCutoffMs int64) resourceBaselineMeta {
	if len(a.burst) == 0 && len(b.burst) == 0 {
		return resourceBaselineMeta{}
	}
	type resBucketKey struct {
		bucket int64
		res    string
	}
	type minMax struct {
		earliest int64
		latest   int64
	}
	byKey := make(map[resBucketKey]minMax, len(a.burst)+len(b.burst))
	accumulate := func(items []credBurstEntry) {
		for _, item := range items {
			if item.resource == "" || item.latestTSMs < retentionCutoffMs {
				continue
			}
			effEarliest := item.earliestTSMs
			if effEarliest < retentionCutoffMs {
				effEarliest = item.latestTSMs
			}
			k := resBucketKey{bucket: item.bucket, res: item.resource}
			if cur, exists := byKey[k]; exists {
				if effEarliest < cur.earliest {
					cur.earliest = effEarliest
				}
				if item.latestTSMs > cur.latest {
					cur.latest = item.latestTSMs
				}
				byKey[k] = cur
			} else {
				byKey[k] = minMax{earliest: effEarliest, latest: item.latestTSMs}
			}
		}
	}
	accumulate(a.burst)
	accumulate(b.burst)
	out := make([]credBurstEntry, 0, len(byKey))
	for k, mm := range byKey {
		out = append(out, credBurstEntry{
			bucket:       k.bucket,
			earliestTSMs: mm.earliest,
			latestTSMs:   mm.latest,
			resource:     k.res,
		})
	}
	return resourceBaselineMeta{burst: out}
}

func mergeResourceBaselineMeta(a, b resourceBaselineMeta, beforeMs int64) resourceBaselineMeta {
	out := resourceBaselineMeta{
		accountPrior: a.accountPrior || b.accountPrior,
	}
	if a.lastTSMs > 0 && a.lastTSMs < beforeMs {
		out.lastTSMs = a.lastTSMs
	}
	if b.lastTSMs > out.lastTSMs && b.lastTSMs < beforeMs {
		out.lastTSMs = b.lastTSMs
	}
	if a.earliestUnattMs > 0 {
		out.earliestUnattMs = a.earliestUnattMs
	}
	if b.earliestUnattMs > 0 && (out.earliestUnattMs == 0 || b.earliestUnattMs < out.earliestUnattMs) {
		out.earliestUnattMs = b.earliestUnattMs
	}
	switch {
	case len(a.releases) == 0 && len(b.releases) > 0:
		for _, r := range b.releases {
			if r.tsMs < beforeMs {
				out.releases = append(out.releases, r)
			}
		}
	case len(b.releases) == 0 && len(a.releases) > 0:
		for _, r := range a.releases {
			if r.tsMs < beforeMs {
				out.releases = append(out.releases, r)
			}
		}
	case len(a.releases) > 0 && len(b.releases) > 0:
		byID := make(map[string]int64, len(a.releases)+len(b.releases))
		for _, r := range a.releases {
			if r.tsMs >= beforeMs {
				continue
			}
			if prev, exists := byID[r.obsID]; !exists || r.tsMs > prev {
				byID[r.obsID] = r.tsMs
			}
		}
		for _, r := range b.releases {
			if r.tsMs >= beforeMs {
				continue
			}
			if prev, exists := byID[r.obsID]; !exists || r.tsMs > prev {
				byID[r.obsID] = r.tsMs
			}
		}
		out.releases = make([]releaseObsEntry, 0, len(byID))
		for id, ts := range byID {
			out.releases = append(out.releases, releaseObsEntry{tsMs: ts, obsID: id})
		}
	}
	return out
}

// entityGraphMirror abstracts distributed L2 replication (Valkey/Redis ZSETs in production,
// or an in-memory multi-replica stub in unit tests). All implementations must be fail-open.
type entityGraphMirror interface {
	ReserveAndFetchNodes(
		readKeys []string,
		reserveKeys []string,
		inflightMember string,
		expiresAtMs int64,
		cutoffMs int64,
		nowMs int64,
		action string,
		resourceID string,
	) (map[string][]entityGraphRecord, map[string][]remoteInflightEntry, map[string]resourceBaselineMeta, bool)
	EnqueueWrite(
		keys []string,
		rec entityGraphRecord,
		resObsID string,
		resourceID string,
		cutoffMs int64,
		ttl time.Duration,
		releaseKeys []string,
		inflightMember string,
	)
	ReleaseInflight(keys []string, inflightMember, action, resourceID string)
	DroppedWrites() int64
	Close()
}

type entityRedisWriteOp struct {
	keys              []string
	rec               entityGraphRecord
	resObsID          string
	resourceID        string
	cutoffMs          int64
	ttl               time.Duration
	releaseKeys       []string
	inflightMember    string
	releaseAction     string
	releaseResourceID string
	expiresAtMs       int64
}

// valkeyEntityGraphMirror replicates pseudonymized entity-graph edges, short-lived in-flight
// reservations, and long-horizon resource baseline metadata across Envoy ext_proc pods using
// versioned Redis/Valkey Sorted Sets (`eg2:` / `eginf2:` / `eg2:base:`) while dual-reading
// legacy `eg:` / `eginf:` keys during rolling upgrades (`eg2:base:` provenance baselines start
// empty on initial rollout and warm up organically as new confirmed writes occur).
type valkeyEntityGraphMirror struct {
	redis                *RedisMirror
	prefix               string
	policyPrefix         string
	legacyPrefix         string
	inflightPrefix       string
	legacyInflightPrefix string
	writeCh              chan entityRedisWriteOp
	releaseCh            chan entityRedisWriteOp
	fallbackSem          chan struct{}
	retrySem             chan struct{}
	done                 chan struct{}
	cancel               context.CancelFunc
	wg                   sync.WaitGroup
	closeOnce            sync.Once
	drops                atomic.Int64
	backoffUntil         atomic.Int64 // Unix ns until which Valkey reads fast-fail to local L1
}

func newValkeyEntityGraphMirror(rm *RedisMirror, prefix, policyName string) *valkeyEntityGraphMirror {
	if rm == nil || !rm.Enabled() {
		return nil
	}
	// Always namespace eginf2: keys by policy name (even for the primary policy whose legacy
	// prefix is empty) so independent single-policy deployments sharing Valkey and EXTPROC_HASH_SALT
	// never cross-contaminate pending in-flight counts.
	inflightBase := prefix
	if inflightBase == "" && policyName != "" {
		inflightBase = "p:" + policyName + ":"
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &valkeyEntityGraphMirror{
		redis:                rm,
		prefix:               prefix + "eg2:",
		policyPrefix:         inflightBase + "eg2:",
		legacyPrefix:         prefix + "eg:",
		inflightPrefix:       inflightBase + "eginf2:",
		legacyInflightPrefix: inflightBase + "eginf:",
		writeCh:              make(chan entityRedisWriteOp, entityRedisAsyncBuf),
		releaseCh:            make(chan entityRedisWriteOp, entityRedisAsyncBuf),
		fallbackSem:          make(chan struct{}, 16),
		retrySem:             make(chan struct{}, 256),
		done:                 make(chan struct{}),
		cancel:               cancel,
	}
	m.wg.Add(2)
	go m.writeWorker(ctx)
	go m.releaseWorker(ctx)
	return m
}

func (m *valkeyEntityGraphMirror) EnqueueWrite(
	keys []string,
	rec entityGraphRecord,
	resObsID string,
	resourceID string,
	cutoffMs int64,
	ttl time.Duration,
	releaseKeys []string,
	inflightMember string,
) {
	if m == nil || (len(keys) == 0 && (len(releaseKeys) == 0 || inflightMember == "")) {
		return
	}
	var expiresAtMs int64
	if len(releaseKeys) > 0 && inflightMember != "" {
		expiresAtMs = time.Now().UnixMilli() + entityInflightTTLMs
	}
	op := entityRedisWriteOp{
		keys:              keys,
		rec:               rec,
		resObsID:          resObsID,
		resourceID:        resourceID,
		cutoffMs:          cutoffMs,
		ttl:               ttl,
		releaseKeys:       releaseKeys,
		inflightMember:    inflightMember,
		releaseAction:     rec.action,
		releaseResourceID: resourceID,
		expiresAtMs:       expiresAtMs,
	}
	m.enqueueOp(op)
}

func (m *valkeyEntityGraphMirror) ReleaseInflight(keys []string, inflightMember, action, resourceID string) {
	if m == nil || len(keys) == 0 || inflightMember == "" {
		return
	}
	op := entityRedisWriteOp{
		releaseKeys:       keys,
		inflightMember:    inflightMember,
		releaseAction:     action,
		releaseResourceID: resourceID,
		expiresAtMs:       time.Now().UnixMilli() + entityInflightTTLMs,
	}
	select {
	case <-m.done:
		return
	default:
	}
	if time.Now().UnixNano() >= m.backoffUntil.Load() {
		select {
		case m.fallbackSem <- struct{}{}:
			ok := m.flushWrite(context.Background(), op, m.redis.opTimeout())
			<-m.fallbackSem
			if ok {
				return
			}
		default:
		}
	}
	select {
	case m.releaseCh <- op:
	case <-m.done:
	default:
		m.drops.Add(1)
	}
}

func (m *valkeyEntityGraphMirror) enqueueOp(op entityRedisWriteOp) {
	select {
	case <-m.done:
		return
	default:
	}
	select {
	case m.writeCh <- op:
		return
	case <-m.done:
		return
	default:
	}
	if len(op.releaseKeys) > 0 && op.inflightMember != "" {
		select {
		case m.fallbackSem <- struct{}{}:
			ok := m.flushWrite(context.Background(), op, m.redis.opTimeout())
			<-m.fallbackSem
			if ok {
				return
			}
		default:
		}
		m.drops.Add(1)
		select {
		case m.releaseCh <- entityRedisWriteOp{
			releaseKeys:       op.releaseKeys,
			inflightMember:    op.inflightMember,
			releaseAction:     op.releaseAction,
			releaseResourceID: op.releaseResourceID,
			expiresAtMs:       time.Now().UnixMilli() + entityInflightTTLMs,
		}:
		case <-m.done:
		default:
		}
		return
	}
	m.drops.Add(1)
}

func (m *valkeyEntityGraphMirror) writeWorker(parent context.Context) {
	defer m.wg.Done()
	for {
		select {
		case <-m.done:
			return
		case op := <-m.writeCh:
			if m.flushWrite(parent, op, m.redis.asyncOpTimeout()) {
				continue
			}
			m.drops.Add(1)
			if len(op.releaseKeys) > 0 && op.inflightMember != "" {
				exp := op.expiresAtMs
				if exp <= 0 {
					exp = time.Now().UnixMilli() + entityInflightTTLMs
				}
				m.scheduleReleaseRetry(entityRedisWriteOp{
					releaseKeys:       op.releaseKeys,
					inflightMember:    op.inflightMember,
					releaseAction:     op.releaseAction,
					releaseResourceID: op.releaseResourceID,
					expiresAtMs:       exp,
				})
			}
		}
	}
}

func (m *valkeyEntityGraphMirror) releaseWorker(parent context.Context) {
	defer m.wg.Done()
	for {
		select {
		case <-m.done:
			return
		case op := <-m.releaseCh:
			if time.Now().UnixNano() >= m.backoffUntil.Load() && m.flushWrite(parent, op, m.redis.asyncOpTimeout()) {
				continue
			}
			m.scheduleReleaseRetry(op)
		}
	}
}

func (m *valkeyEntityGraphMirror) scheduleReleaseRetry(op entityRedisWriteOp) {
	nowMs := time.Now().UnixMilli()
	if op.expiresAtMs <= nowMs {
		return
	}
	delay := 100 * time.Millisecond
	if boNs := m.backoffUntil.Load(); boNs > 0 {
		if rem := time.Until(time.Unix(0, boNs)); rem > delay {
			delay = rem
		}
	}
	if remLease := time.Duration(op.expiresAtMs-nowMs) * time.Millisecond; delay >= remLease {
		return
	}
	select {
	case <-m.done:
		return
	case m.retrySem <- struct{}{}:
	default:
		m.drops.Add(1)
		return
	}
	m.wg.Go(func() {
		defer func() { <-m.retrySem }()
		timer := time.NewTimer(delay)
		select {
		case <-m.done:
			timer.Stop()
			return
		case <-timer.C:
		}
		if time.Now().UnixMilli() >= op.expiresAtMs {
			return
		}
		select {
		case <-m.done:
		case m.releaseCh <- op:
		default:
			m.drops.Add(1)
		}
	})
}

func (m *valkeyEntityGraphMirror) flushWrite(parent context.Context, op entityRedisWriteOp, timeout time.Duration) bool {
	if m.redis == nil || !m.redis.Enabled() {
		return false
	}
	hasConfirmed := len(op.keys) > 0
	hasRelease := len(op.releaseKeys) > 0 && op.inflightMember != ""
	if !hasConfirmed && !hasRelease {
		return true
	}

	if timeout <= 0 {
		timeout = m.redis.opTimeout()
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	// TxPipeline (MULTI/EXEC) promotes eg2:<k> (+ eg2:base:<k>) and removes eginf2:<k> atomically
	// so concurrent readers never observe a gap between confirmed and in-flight sets.
	pipe := m.redis.client.TxPipeline()
	if hasConfirmed {
		member := encodeEntityRecord(op.rec)
		minPrune := strconv.FormatInt(op.cutoffMs-1, 10)
		maxRankStop := int64(-(maxEventsPerEntityNode + 1))
		maxRelRankStop := int64(-(maxResourceReleaseObs + 1))
		for _, k := range op.keys {
			rk := m.prefix + k
			pipe.ZAddArgs(ctx, rk, redis.ZAddArgs{
				GT:      true,
				Members: []redis.Z{{Score: float64(op.rec.tsMs), Member: member}},
			})
			pipe.ZRemRangeByScore(ctx, rk, "-inf", minPrune)
			pipe.ZRemRangeByRank(ctx, rk, 0, maxRankStop)
			pipe.Expire(ctx, rk, op.ttl)
			if strings.HasPrefix(k, "res:") && op.rec.isProtected && !op.rec.stagedUnconfirmed && op.rec.action != "" {
				bk := m.prefix + "base:" + k
				pipe.ZAddArgs(ctx, bk, redis.ZAddArgs{
					GT:      true,
					Members: []redis.Z{{Score: float64(op.rec.tsMs), Member: "last:" + op.rec.action}},
				})
				if !op.rec.attested {
					pipe.ZAddArgs(ctx, bk, redis.ZAddArgs{
						LT:      true,
						Members: []redis.Z{{Score: float64(op.rec.tsMs), Member: "unatt:" + op.rec.action}},
					})
				}
				pipe.Expire(ctx, bk, entityBaselineTTL)
				if op.resObsID != "" {
					rkRel := m.prefix + "base:rel:" + op.rec.action + ":" + k
					pipe.ZAddArgs(ctx, rkRel, redis.ZAddArgs{
						NX:      true,
						Members: []redis.Z{{Score: float64(op.rec.tsMs), Member: op.resObsID}},
					})
					pipe.ZRemRangeByScore(ctx, rkRel, "-inf", minPrune)
					pipe.ZRemRangeByRank(ctx, rkRel, 0, maxRelRankStop)
					pipe.Expire(ctx, rkRel, op.ttl)
				}
			}
			if strings.HasPrefix(k, "crd:") && op.rec.isProtected && !op.rec.stagedUnconfirmed && op.rec.action != "" && op.resourceID != "" {
				cbKey := m.policyPrefix + "cburst:" + op.rec.action + ":" + k
				bucketStr := strconv.FormatInt(op.rec.tsMs/credentialBurstBucketMs, 10)
				burstMinPrune := strconv.FormatInt(op.rec.tsMs-credentialBurstRetentionMs-1, 10)
				maxBurstRankStop := int64(-(2*maxCredentialBurstEntries + 1))
				// Retain 90s (60s window + 30s skew slack) and bucket per 10s (<60s window) so
				// out-of-order confirmations before/inside/after an older request's [t-60s, t]
				// window never overwrite in-window observations or prematurely prune active state.
				pipe.ZRemRangeByScore(ctx, cbKey, "-inf", burstMinPrune)
				pipe.ZAddArgs(ctx, cbKey, redis.ZAddArgs{
					LT:      true,
					Members: []redis.Z{{Score: float64(op.rec.tsMs), Member: "eb:" + bucketStr + ":" + op.resourceID}},
				})
				pipe.ZAddArgs(ctx, cbKey, redis.ZAddArgs{
					GT:      true,
					Members: []redis.Z{{Score: float64(op.rec.tsMs), Member: "lb:" + bucketStr + ":" + op.resourceID}},
				})
				pipe.ZRemRangeByRank(ctx, cbKey, 0, maxBurstRankStop)
				pipe.Expire(ctx, cbKey, credentialBurstKeyTTL)
			}
		}
	}
	if hasRelease {
		leasePrefix, _, hasLeasePrefix := strings.Cut(op.inflightMember, "|")
		for _, k := range op.releaseKeys {
			pipe.ZRem(ctx, m.inflightPrefix+k, op.inflightMember)
			if hasLeasePrefix && leasePrefix != "" && op.releaseAction != "" && op.releaseResourceID != "" && strings.HasPrefix(k, "crd:") {
				pipe.ZRem(ctx, m.inflightPrefix+"cburst:"+op.releaseAction+":"+k, leasePrefix+"|"+op.releaseResourceID)
			}
		}
	}
	start := time.Now()
	_, err := pipe.Exec(ctx)
	m.redis.metrics.observe("entity_write", start, err)
	if err != nil {
		m.redis.errCount.Add(1)
		m.backoffUntil.Store(time.Now().Add(entityRedisBackoff).UnixNano())
		return false
	}
	return true
}

func (m *valkeyEntityGraphMirror) ReserveAndFetchNodes(
	readKeys []string,
	reserveKeys []string,
	inflightMember string,
	expiresAtMs int64,
	cutoffMs int64,
	nowMs int64,
	action string,
	resourceID string,
) (map[string][]entityGraphRecord, map[string][]remoteInflightEntry, map[string]resourceBaselineMeta, bool) {
	if m == nil || m.redis == nil || !m.redis.Enabled() || (len(readKeys) == 0 && len(reserveKeys) == 0) {
		return nil, nil, nil, false
	}
	nowNs := time.Now().UnixNano()
	if nowNs < m.backoffUntil.Load() {
		return nil, nil, nil, false
	}

	ctx, cancel := context.WithTimeout(context.Background(), m.redis.opTimeout())
	defer cancel()

	// TxPipeline (MULTI/EXEC) executes reservation + confirmed/in-flight/baseline reads as a
	// single atomic transaction on Valkey.
	pipe := m.redis.client.TxPipeline()
	maxRankStop := int64(-(maxEventsPerEntityNode + 1))

	if inflightMember != "" && expiresAtMs > nowMs {
		leasePrefix, _, hasLeasePrefix := strings.Cut(inflightMember, "|")
		for _, k := range reserveKeys {
			ik := m.inflightPrefix + k
			pipe.ZAdd(ctx, ik, redis.Z{
				Score:  float64(expiresAtMs),
				Member: inflightMember,
			})
			pipe.ZRemRangeByRank(ctx, ik, 0, maxRankStop)
			pipe.Expire(ctx, ik, entityInflightKeyTTL)
			if hasLeasePrefix && leasePrefix != "" && action != "" && resourceID != "" && strings.HasPrefix(k, "crd:") {
				cbInfKey := m.inflightPrefix + "cburst:" + action + ":" + k
				pipe.ZAdd(ctx, cbInfKey, redis.Z{
					Score:  float64(expiresAtMs),
					Member: leasePrefix + "|" + resourceID,
				})
				pipe.ZRemRangeByRank(ctx, cbInfKey, 0, maxRankStop)
				pipe.Expire(ctx, cbInfKey, entityInflightKeyTTL)
			}
		}
	}

	minConfirmedScore := strconv.FormatInt(cutoffMs, 10)
	minBurstScore := strconv.FormatInt(nowMs-credentialBurstRetentionMs, 10)
	maxExpiredInflight := strconv.FormatInt(nowMs, 10)
	minActiveInflight := strconv.FormatInt(nowMs+1, 10)

	confirmedCmds := make([]*redis.ZSliceCmd, len(readKeys))
	legacyConfirmedCmds := make([]*redis.ZSliceCmd, len(readKeys))
	inflightCmds := make([]*redis.ZSliceCmd, len(readKeys))
	legacyInflightCmds := make([]*redis.ZSliceCmd, len(readKeys))
	baseCmds := make(map[string]*redis.FloatSliceCmd, 1)
	relCmds := make(map[string]*redis.ZSliceCmd, 1)
	cburstCmds := make(map[string]*redis.ZSliceCmd, 1)
	cburstInfCmds := make(map[string]*redis.ZSliceCmd, 1)
	for i, k := range readKeys {
		ik := m.inflightPrefix + k
		pipe.ZRemRangeByScore(ctx, ik, "-inf", maxExpiredInflight)
		confirmedCmds[i] = pipe.ZRangeByScoreWithScores(ctx, m.prefix+k, &redis.ZRangeBy{
			Min:   minConfirmedScore,
			Max:   "+inf",
			Count: maxEventsPerEntityNode,
		})
		legacyConfirmedCmds[i] = pipe.ZRangeByScoreWithScores(ctx, m.legacyPrefix+k, &redis.ZRangeBy{
			Min:   minConfirmedScore,
			Max:   "+inf",
			Count: maxEventsPerEntityNode,
		})
		inflightCmds[i] = pipe.ZRangeByScoreWithScores(ctx, ik, &redis.ZRangeBy{
			Min:   minActiveInflight,
			Max:   "+inf",
			Count: maxEventsPerEntityNode,
		})
		legacyInflightCmds[i] = pipe.ZRangeByScoreWithScores(ctx, m.legacyInflightPrefix+k, &redis.ZRangeBy{
			Min:   minActiveInflight,
			Max:   "+inf",
			Count: maxEventsPerEntityNode,
		})
		if action != "" && strings.HasPrefix(k, "res:") {
			baseCmds[k] = pipe.ZMScore(ctx, m.prefix+"base:"+k, "last:"+action, "unatt:"+action)
			relCmds[k] = pipe.ZRangeByScoreWithScores(ctx, m.prefix+"base:rel:"+action+":"+k, &redis.ZRangeBy{
				Min:   minConfirmedScore,
				Max:   "+inf",
				Count: maxResourceReleaseObs,
			})
		}
		if action != "" && strings.HasPrefix(k, "crd:") {
			cbInfKey := m.inflightPrefix + "cburst:" + action + ":" + k
			pipe.ZRemRangeByScore(ctx, cbInfKey, "-inf", maxExpiredInflight)
			cburstCmds[k] = pipe.ZRangeByScoreWithScores(ctx, m.policyPrefix+"cburst:"+action+":"+k, &redis.ZRangeBy{
				Min:   minBurstScore,
				Max:   "+inf",
				Count: 2 * maxCredentialBurstEntries,
			})
			cburstInfCmds[k] = pipe.ZRangeByScoreWithScores(ctx, cbInfKey, &redis.ZRangeBy{
				Min:   minActiveInflight,
				Max:   "+inf",
				Count: maxEventsPerEntityNode,
			})
		}
	}

	start := time.Now()
	_, err := pipe.Exec(ctx)
	m.redis.metrics.observe("entity_read", start, err)
	if err != nil && !errors.Is(err, redis.Nil) {
		m.redis.errCount.Add(1)
		m.backoffUntil.Store(time.Now().Add(entityRedisBackoff).UnixNano())
		return nil, nil, nil, false
	}

	confirmedOut := make(map[string][]entityGraphRecord, len(readKeys))
	inflightOut := make(map[string][]remoteInflightEntry, len(readKeys))
	for i, cmd := range confirmedCmds {
		var recs []entityGraphRecord
		if zs, cmdErr := cmd.Result(); cmdErr == nil && len(zs) > 0 {
			recs = make([]entityGraphRecord, 0, len(zs))
			for _, z := range zs {
				raw, ok := z.Member.(string)
				if !ok {
					continue
				}
				tsMs := int64(z.Score)
				if rec, valid := decodeEntityMember(raw, tsMs); valid && rec.tsMs >= cutoffMs {
					recs = append(recs, rec)
				}
			}
		}
		if lzs, lerr := legacyConfirmedCmds[i].Result(); lerr == nil && len(lzs) > 0 {
			for _, z := range lzs {
				raw, ok := z.Member.(string)
				if !ok {
					continue
				}
				tsMs := int64(z.Score)
				if rec, valid := decodeLegacyEntityMember(raw, tsMs); valid && rec.tsMs >= cutoffMs {
					recs = append(recs, rec)
				}
			}
		}
		if len(recs) > 0 {
			confirmedOut[readKeys[i]] = recs
		}

		var entries []remoteInflightEntry
		if infZs, infErr := inflightCmds[i].Result(); infErr == nil && len(infZs) > 0 {
			entries = make([]remoteInflightEntry, 0, len(infZs))
			for _, z := range infZs {
				if int64(z.Score) <= nowMs {
					continue
				}
				raw, ok := z.Member.(string)
				if !ok {
					continue
				}
				if entry, valid := decodeInflightMember(raw, nowMs); valid {
					entries = append(entries, entry)
				}
			}
		}
		if linfZs, linfErr := legacyInflightCmds[i].Result(); linfErr == nil && len(linfZs) > 0 {
			for _, z := range linfZs {
				if int64(z.Score) <= nowMs {
					continue
				}
				raw, ok := z.Member.(string)
				if !ok {
					continue
				}
				if entry, valid := decodeLegacyInflightMember(raw, nowMs); valid {
					entries = append(entries, entry)
				}
			}
		}
		if len(entries) > 0 {
			if cbInfCmd, hasCBInf := cburstInfCmds[readKeys[i]]; hasCBInf {
				if cbInfZs, cbInfErr := cbInfCmd.Result(); cbInfErr == nil && len(cbInfZs) > 0 {
					resByLease := make(map[string]string, len(cbInfZs))
					for _, z := range cbInfZs {
						if int64(z.Score) <= nowMs {
							continue
						}
						raw, ok := z.Member.(string)
						if !ok {
							continue
						}
						leaseKey, resVal, ok := strings.Cut(raw, "|")
						if ok && leaseKey != "" && resVal != "" {
							resByLease[leaseKey] = resVal
						}
					}
					for j := range entries {
						lk := entries[j].originInstance + ":" + strconv.FormatUint(entries[j].inflightID, 10)
						entries[j].resource = resByLease[lk]
					}
				}
			}
			inflightOut[readKeys[i]] = entries
		}
	}
	var baseOut map[string]resourceBaselineMeta
	for k, cbCmd := range cburstCmds {
		if bzs, berr := cbCmd.Result(); berr == nil && len(bzs) > 0 {
			retentionCutoff := nowMs - credentialBurstRetentionMs
			type resBucketKey struct {
				bucket int64
				res    string
			}
			type minMax struct {
				earliest int64
				latest   int64
			}
			byKey := make(map[resBucketKey]minMax, len(bzs))
			for _, z := range bzs {
				rawRes, ok := z.Member.(string)
				tsMs := int64(z.Score)
				if !ok || tsMs < retentionCutoff {
					continue
				}
				bucket := tsMs / credentialBurstBucketMs
				resVal := rawRes
				if rest, hasEB := strings.CutPrefix(rawRes, "eb:"); hasEB {
					if bStr, rRest, cutOK := strings.Cut(rest, ":"); cutOK {
						if parsedB, pErr := strconv.ParseInt(bStr, 10, 64); pErr == nil {
							bucket = parsedB
						}
						resVal = rRest
					}
				} else if rest, hasLB := strings.CutPrefix(rawRes, "lb:"); hasLB {
					if bStr, rRest, cutOK := strings.Cut(rest, ":"); cutOK {
						if parsedB, pErr := strconv.ParseInt(bStr, 10, 64); pErr == nil {
							bucket = parsedB
						}
						resVal = rRest
					}
				} else if rest, hasE := strings.CutPrefix(rawRes, "e:"); hasE {
					resVal = rest
				} else if rest, hasL := strings.CutPrefix(rawRes, "l:"); hasL {
					resVal = rest
				}
				if resVal == "" {
					continue
				}
				rk := resBucketKey{bucket: bucket, res: resVal}
				if cur, exists := byKey[rk]; exists {
					if tsMs < cur.earliest {
						cur.earliest = tsMs
					}
					if tsMs > cur.latest {
						cur.latest = tsMs
					}
					byKey[rk] = cur
				} else {
					byKey[rk] = minMax{earliest: tsMs, latest: tsMs}
				}
			}
			if len(byKey) > 0 {
				entries := make([]credBurstEntry, 0, len(byKey))
				for rk, mm := range byKey {
					entries = append(entries, credBurstEntry{
						bucket:       rk.bucket,
						earliestTSMs: mm.earliest,
						latestTSMs:   mm.latest,
						resource:     rk.res,
					})
				}
				if baseOut == nil {
					baseOut = make(map[string]resourceBaselineMeta, len(baseCmds)+len(cburstCmds))
				}
				baseOut[k] = resourceBaselineMeta{burst: entries}
			}
		}
	}
	for k, bcmd := range baseCmds {
		var meta resourceBaselineMeta
		if scores, berr := bcmd.Result(); berr == nil && len(scores) >= 2 {
			if scores[0] > 0 {
				meta.lastTSMs = int64(scores[0])
			}
			if scores[1] > 0 {
				meta.earliestUnattMs = int64(scores[1])
			}
		}
		if rcmd, ok := relCmds[k]; ok {
			if rzs, rerr := rcmd.Result(); rerr == nil && len(rzs) > 0 {
				meta.releases = make([]releaseObsEntry, 0, len(rzs))
				for _, z := range rzs {
					obsID, ok := z.Member.(string)
					if !ok || obsID == "" {
						continue
					}
					tsMs := int64(z.Score)
					if tsMs >= cutoffMs {
						meta.releases = append(meta.releases, releaseObsEntry{tsMs: tsMs, obsID: obsID})
					}
				}
			}
		}
		if meta.lastTSMs > 0 || meta.earliestUnattMs > 0 || len(meta.releases) > 0 {
			if baseOut == nil {
				baseOut = make(map[string]resourceBaselineMeta, len(baseCmds))
			}
			baseOut[k] = meta
		}
	}
	return confirmedOut, inflightOut, baseOut, true
}

func (m *valkeyEntityGraphMirror) DroppedWrites() int64 {
	if m == nil {
		return 0
	}
	return m.drops.Load()
}

func (m *valkeyEntityGraphMirror) Close() {
	if m == nil {
		return
	}
	m.closeOnce.Do(func() {
		close(m.done)
		m.cancel()
		m.wg.Wait()
	})
}

// encodeEntityRecord serializes a zero-PII entityGraphRecord into a deterministic ZSET member
// (omitting tsMs, which is stored as the ZSET score) under the versioned `eg2:` namespace.
// Repeated requests from the same (isProtected, action, account, session, credential, attested,
// stagedUnconfirmed) tuple update the score in-place in Valkey, bounding ZSET cardinality to
// O(distinct active tuples) instead of O(total requests).
// Format: <0/1 prot>|<actionLen>:<action>|<account>|<session>|<credential>|<0/1 attested>|<0/1 staged>
func encodeEntityRecord(rec entityGraphRecord) string {
	prot := "0"
	if rec.isProtected {
		prot = "1"
	}
	att := "0"
	if rec.attested {
		att = "1"
	}
	staged := "0"
	if rec.stagedUnconfirmed {
		staged = "1"
	}
	return fmt.Sprintf("%s|%d:%s|%s|%s|%s|%s|%s",
		prot,
		len(rec.action),
		rec.action,
		rec.account,
		rec.session,
		rec.credential,
		att,
		staged,
	)
}

// encodeInflightMember wraps an encoded entityGraphRecord with a pod-unique reservation prefix
// so concurrent in-flight writes from the same or sibling pods never overwrite each other and the
// originating pod can deduplicate against its own authoritative L1 in-flight slice.
// Format: <instanceID>:<inflightID>|<encodedEntityRecord>
func encodeInflightMember(instanceID string, inflightID uint64, rec entityGraphRecord) string {
	return fmt.Sprintf("%s:%d|%s", instanceID, inflightID, encodeEntityRecord(rec))
}

func decodeInflightMember(raw string, fallbackTSMs int64) (remoteInflightEntry, bool) {
	return decodeInflightMemberWith(raw, fallbackTSMs, decodeEntityMember)
}

func decodeLegacyInflightMember(raw string, fallbackTSMs int64) (remoteInflightEntry, bool) {
	return decodeInflightMemberWith(raw, fallbackTSMs, decodeLegacyEntityMember)
}

func decodeInflightMemberWith(
	raw string,
	fallbackTSMs int64,
	decFn func(string, int64) (entityGraphRecord, bool),
) (remoteInflightEntry, bool) {
	prefix, encodedRec, ok := strings.Cut(raw, "|")
	if !ok {
		return remoteInflightEntry{}, false
	}
	inst, idStr, ok := strings.Cut(prefix, ":")
	if !ok || inst == "" || idStr == "" {
		return remoteInflightEntry{}, false
	}
	id, err := strconv.ParseUint(idStr, 10, 64)
	if err != nil {
		return remoteInflightEntry{}, false
	}
	rec, valid := decFn(encodedRec, fallbackTSMs)
	if !valid {
		return remoteInflightEntry{}, false
	}
	return remoteInflightEntry{
		originInstance: inst,
		inflightID:     id,
		rec:            rec,
	}, true
}

func decodeEntityMember(raw string, tsMs int64) (entityGraphRecord, bool) {
	protStr, rest, ok := strings.Cut(raw, "|")
	if !ok || (protStr != "0" && protStr != "1") {
		return entityGraphRecord{}, false
	}
	actionLenStr, rest, ok := strings.Cut(rest, ":")
	if !ok {
		return entityGraphRecord{}, false
	}
	actionLen, err := strconv.Atoi(actionLenStr)
	if err != nil || actionLen < 0 || actionLen+1 > len(rest) || rest[actionLen] != '|' {
		return entityGraphRecord{}, false
	}
	action := rest[:actionLen]
	rest = rest[actionLen+1:]

	account, rest, ok := strings.Cut(rest, "|")
	if !ok {
		return entityGraphRecord{}, false
	}
	session, rest, ok := strings.Cut(rest, "|")
	if !ok {
		return entityGraphRecord{}, false
	}
	credential, tail, ok := strings.Cut(rest, "|")
	if !ok {
		return entityGraphRecord{}, false
	}
	attStr, stagedStr, ok := strings.Cut(tail, "|")
	if !ok || (attStr != "0" && attStr != "1") || (stagedStr != "0" && stagedStr != "1") {
		return entityGraphRecord{}, false
	}
	return entityGraphRecord{
		tsMs:              tsMs,
		action:            action,
		account:           account,
		session:           session,
		isProtected:       protStr == "1",
		credential:        credential,
		attested:          attStr == "1",
		provenanceKnown:   true,
		stagedUnconfirmed: stagedStr == "1",
	}, true
}

func decodeLegacyEntityMember(raw string, tsMs int64) (entityGraphRecord, bool) {
	protStr, rest, ok := strings.Cut(raw, "|")
	if !ok || (protStr != "0" && protStr != "1") {
		return entityGraphRecord{}, false
	}
	actionLenStr, rest, ok := strings.Cut(rest, ":")
	if !ok {
		return entityGraphRecord{}, false
	}
	actionLen, err := strconv.Atoi(actionLenStr)
	if err != nil || actionLen < 0 || actionLen+1 > len(rest) || rest[actionLen] != '|' {
		return entityGraphRecord{}, false
	}
	action := rest[:actionLen]
	rest = rest[actionLen+1:]

	account, rest, ok := strings.Cut(rest, "|")
	if !ok {
		return entityGraphRecord{}, false
	}
	session, credential, ok := strings.Cut(rest, "|")
	if !ok || strings.ContainsRune(credential, '|') {
		return entityGraphRecord{}, false
	}
	return entityGraphRecord{
		tsMs:            tsMs,
		action:          action,
		account:         account,
		session:         session,
		isProtected:     protStr == "1",
		credential:      credential,
		provenanceKnown: false,
	}, true
}
