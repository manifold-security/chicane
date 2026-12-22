package processor

import (
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/golang-lru/v2/simplelru"
)

const (
	numSwarmShards            = 64
	maxTrackedSwarmKeys       = 8_192 // 128 buckets/shard * 32 sessions/bucket = 262K max entries (<15 MiB worst case)
	maxSwarmSessionsPerBucket = 32
	swarmWindowMs             = 60_000
	swarmAlertCooldownMs      = 60_000
	swarmIPJA4Threshold       = 6
	swarmIdentityThreshold    = 8
	swarmIPThreshold          = 12
	swarmASNThreshold         = 24
)

type swarmSessionEntry struct {
	lastSeenMs     int64
	lastMirroredMs int64
	lastDeferredMs int64
}

type swarmBucket struct {
	sessions              map[string]swarmSessionEntry
	nextAlertAllowedMs    int64
	hasAlertCooldown      bool
	remoteCount           int
	remoteSyncedMs        int64
	remoteElevatedUntilMs int64
	lastRefreshQueuedMs   int64
	lastProtectedSyncMs   int64
	syncInFlight          bool
	syncToken             uint64
	burstStartMs          int64
	burstWrites           int
}

type swarmRecordResult struct {
	count           int
	localCount      int
	elevatedUntilMs int64
	syncToken       uint64
	wantSync        bool
	wantAsyncMirror bool
	wantDeferMirror bool
}

type swarmShard struct {
	mu      sync.Mutex
	buckets *simplelru.LRU[string, *swarmBucket]
}

// swarmTracker is a lock-striped, bounded O(1) sliding-window tracker that counts distinct
// concurrent session hashes per (IP, JA4) and per IP within a 60-second window, with optional
// cross-replica Valkey ZSET synchronization so HPA load balancing across pods cannot dilute a
// parallel headless-browser swarm below per-bucket thresholds.
//
// Security note: session hashes derive from client-supplied cookies (or IP+UA fallback) and are
// not cryptographically verified session IDs; treat swarmSessions / swarmElevated as an advisory
// breadth signal that should be corroborated by entity-graph fan-in, recon taint, or async
// evaluation rather than used as a standalone IP-wide hold predicate.
type swarmTracker struct {
	shards [numSwarmShards]swarmShard
	mirror swarmMirror
}

func newSwarmTracker() *swarmTracker {
	return newSwarmTrackerWithMirror(nil)
}

func newSwarmTrackerWithMirror(mirror swarmMirror) *swarmTracker {
	st := &swarmTracker{mirror: mirror}
	basePerShard := maxTrackedSwarmKeys / numSwarmShards
	remPerShard := maxTrackedSwarmKeys % numSwarmShards
	for i := range st.shards {
		capForShard := basePerShard
		if i < remPerShard {
			capForShard++
		}
		lru, err := simplelru.NewLRU[string, *swarmBucket](max(capForShard, 1), nil)
		if err != nil {
			panic(fmt.Sprintf("newSwarmTracker: init shard %d: %v", i, err))
		}
		st.shards[i].buckets = lru
	}
	return st
}

// record inserts or refreshes sessionHash in bucket key, prunes expired sessions outside the
// rolling 60s window, and returns the bounded distinct session count.
func (st *swarmTracker) record(key, sessionHash string, nowMs int64) int {
	return st.recordLocal(key, sessionHash, nowMs, maxSwarmSessionsPerBucket, false).count
}

func (st *swarmTracker) recordLocal(
	key, sessionHash string,
	nowMs int64,
	threshold int,
	isProtected bool,
) swarmRecordResult {
	sh := &st.shards[entityShardIdx(key)]
	cutoff := nowMs - swarmWindowMs
	mirrorActive := st.mirror != nil
	mirrorAvailable := mirrorActive && !st.mirror.InBackoff()

	sh.mu.Lock()
	b, ok := sh.buckets.Get(key)
	if !ok {
		b = &swarmBucket{
			sessions: make(map[string]swarmSessionEntry, 4),
		}
		sh.buckets.Add(key, b)
	}
	for sess, ent := range b.sessions {
		if ent.lastSeenMs < cutoff {
			delete(b.sessions, sess)
		}
	}
	ent, exists := b.sessions[sessionHash]
	admitted := exists
	if !exists {
		if len(b.sessions) >= maxSwarmSessionsPerBucket {
			var oldestSess string
			var oldestTS int64
			first := true
			for sess, cur := range b.sessions {
				if first || cur.lastSeenMs < oldestTS {
					oldestSess = sess
					oldestTS = cur.lastSeenMs
					first = false
				}
			}
			if !first {
				delete(b.sessions, oldestSess)
			}
		}
		admitted = true
	}
	if !exists || nowMs > ent.lastSeenMs {
		ent.lastSeenMs = nowMs
	}

	localCount := len(b.sessions)
	if !exists && admitted {
		localCount++
	}

	effectiveCount := localCount
	var effectiveElevUntil int64
	if isProtected {
		// Never elevate a protected Cedar hold decision from a cached remote count unless Valkey
		// proved that >=threshold distinct sessions remain unexpired past nowMs.
		if b.remoteElevatedUntilMs > nowMs && b.remoteCount > effectiveCount {
			effectiveCount = max(effectiveCount, min(b.remoteCount, maxSwarmSessionsPerBucket))
			effectiveElevUntil = b.remoteElevatedUntilMs
		}
	} else if b.remoteSyncedMs != 0 && nowMs-b.remoteSyncedMs <= swarmRemoteCountTTLMs && b.remoteCount > effectiveCount {
		if b.remoteCount < threshold {
			effectiveCount = b.remoteCount
		} else if b.remoteElevatedUntilMs > nowMs {
			effectiveCount = b.remoteCount
			effectiveElevUntil = b.remoteElevatedUntilMs
		}
	}

	var wantSync, wantAsyncMirror, wantDeferMirror bool
	var claimTok uint64
	if mirrorActive {
		if b.burstStartMs == 0 || nowMs-b.burstStartMs >= swarmMirrorCoalesceMs {
			b.burstStartMs = nowMs
			b.burstWrites = 0
		}
		sessionStale := !exists || ent.lastMirroredMs == 0 || nowMs-ent.lastMirroredMs >= swarmMirrorCoalesceMs
		bucketStale := b.lastRefreshQueuedMs == 0 || nowMs-b.lastRefreshQueuedMs >= swarmBucketRefreshMs
		canBurst := b.burstWrites < maxSwarmSessionsPerBucket

		if isProtected && mirrorAvailable && localCount < threshold && !b.syncInFlight {
			alreadyConfirmedValid := b.remoteElevatedUntilMs > nowMs &&
				b.remoteCount >= threshold &&
				b.lastProtectedSyncMs != 0 &&
				nowMs-b.lastProtectedSyncMs < swarmBucketRefreshMs
			if !alreadyConfirmedValid {
				if !exists && canBurst {
					wantSync = true
				} else if exists && (b.lastProtectedSyncMs == 0 || b.remoteCount >= threshold || nowMs-b.lastProtectedSyncMs >= swarmProtectedRecheckMs) {
					wantSync = true
				}
			}
		}

		switch {
		case wantSync:
			b.syncToken++
			claimTok = b.syncToken
			b.syncInFlight = true
			b.lastProtectedSyncMs = nowMs
			b.lastRefreshQueuedMs = nowMs
			ent.lastMirroredMs = nowMs
			ent.lastDeferredMs = nowMs
			if sessionStale && canBurst {
				b.burstWrites++
			}
		case (sessionStale && canBurst) || bucketStale:
			wantAsyncMirror = true
			b.lastRefreshQueuedMs = nowMs
			ent.lastMirroredMs = nowMs
			ent.lastDeferredMs = nowMs
			if sessionStale && canBurst {
				b.burstWrites++
			}
		case exists && nowMs > ent.lastMirroredMs && nowMs-ent.lastDeferredMs >= swarmDeferFlushInterval.Milliseconds():
			// Throttle deferred updates per session to one per 200ms flush interval across 64
			// striped deferred shards so repeat requests stay lock-contention-free on the hot path.
			ent.lastDeferredMs = nowMs
			wantDeferMirror = true
		}
	}

	if !exists {
		b.sessions[strings.Clone(sessionHash)] = ent
	} else {
		b.sessions[sessionHash] = ent
	}
	sh.mu.Unlock()

	return swarmRecordResult{
		count:           effectiveCount,
		localCount:      localCount,
		elevatedUntilMs: effectiveElevUntil,
		syncToken:       claimTok,
		wantSync:        wantSync,
		wantAsyncMirror: wantAsyncMirror,
		wantDeferMirror: wantDeferMirror,
	}
}

func validatedSnapCount(key string, snap swarmRemoteSnap, evalMs int64) (int, int64) {
	thr := swarmKeyThreshold(key)
	clamped := min(max(snap.count, 0), maxSwarmSessionsPerBucket)
	elevUntil := snap.elevatedUntilMs
	if clamped >= thr {
		if elevUntil <= 0 || evalMs >= elevUntil {
			clamped = thr - 1
			elevUntil = 0
		}
	} else {
		elevUntil = 0
	}
	return clamped, elevUntil
}

func (st *swarmTracker) applyRemoteSnap(key string, snap swarmRemoteSnap, syncMs int64, claimTok uint64) (int, int64) {
	clamped, elevUntil := validatedSnapCount(key, snap, syncMs)
	sh := &st.shards[entityShardIdx(key)]
	cutoff := syncMs - swarmWindowMs

	sh.mu.Lock()
	defer sh.mu.Unlock()
	b, ok := sh.buckets.Peek(key)
	if !ok {
		return clamped, elevUntil
	}
	if claimTok != 0 && b.syncToken == claimTok {
		b.syncInFlight = false
	}
	if b.remoteSyncedMs == 0 || syncMs > b.remoteSyncedMs || (syncMs == b.remoteSyncedMs && clamped > b.remoteCount) {
		b.remoteCount = clamped
		b.remoteSyncedMs = syncMs
		b.remoteElevatedUntilMs = elevUntil
	}
	localActive := 0
	for _, ent := range b.sessions {
		if ent.lastSeenMs >= cutoff {
			localActive++
		}
	}
	cachedValid := b.remoteCount
	cachedElevUntil := b.remoteElevatedUntilMs
	thr := swarmKeyThreshold(key)
	if cachedValid >= thr && (cachedElevUntil <= 0 || syncMs >= cachedElevUntil) {
		cachedValid = thr - 1
		cachedElevUntil = 0
	}
	merged := max(localActive, clamped, cachedValid)
	outElevUntil := max(elevUntil, cachedElevUntil)
	return merged, outElevUntil
}

// tryClaimAlert claims the per-bucket 60s alert cooldown only when the caller intends to emit
// an alert for this scope, preventing an unused scope from suppressing later alerts.
func (st *swarmTracker) tryClaimAlert(key string, nowMs int64) bool {
	sh := &st.shards[entityShardIdx(key)]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	b, ok := sh.buckets.Get(key)
	if !ok {
		return false
	}
	if b.hasAlertCooldown && nowMs < b.nextAlertAllowedMs {
		return false
	}
	b.hasAlertCooldown = true
	b.nextAlertAllowedMs = nowMs + swarmAlertCooldownMs
	return true
}

func (st *swarmTracker) deferAlertProbe(key string, nowMs int64) {
	sh := &st.shards[entityShardIdx(key)]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	b, ok := sh.buckets.Peek(key)
	if !ok {
		return
	}
	if b.hasAlertCooldown && b.nextAlertAllowedMs == nowMs+swarmAlertCooldownMs {
		b.nextAlertAllowedMs = nowMs + swarmAlertRetryProbeMs
	}
}

func (st *swarmTracker) releaseProtectedSyncClaim(key string, claimTok uint64, nowMs int64, resetLastSync bool) {
	if claimTok == 0 {
		return
	}
	sh := &st.shards[entityShardIdx(key)]
	sh.mu.Lock()
	if b, ok := sh.buckets.Peek(key); ok && b.syncToken == claimTok {
		b.syncInFlight = false
		if resetLastSync && b.lastProtectedSyncMs == nowMs {
			b.lastProtectedSyncMs = 0
		}
	}
	sh.mu.Unlock()
}

func (st *swarmTracker) DroppedMirrorWrites() int64 {
	if st == nil || st.mirror == nil {
		return 0
	}
	return st.mirror.DroppedWrites()
}

func (st *swarmTracker) Close() {
	if st == nil || st.mirror == nil {
		return
	}
	st.mirror.Close()
}

func (s *Server) recordSwarmBreadth(rc *RequestContext, ipHash, ja4Hash string, now time.Time) {
	if s.swarm == nil || rc == nil || (rc.IsStatic && !rc.IsProtected) || rc.SwarmScope != "" || ipHash == "" || rc.SessionHash == "" {
		return
	}
	nowMs := now.UnixMilli()
	ipKey := "ip:" + ipHash
	ipRes := s.swarm.recordLocal(ipKey, rc.SessionHash, nowMs, swarmIPThreshold, rc.IsProtected)
	ipCount := ipRes.count
	ipElevUntil := ipRes.elevatedUntilMs

	ijKey := ""
	var ijRes swarmRecordResult
	if ja4Hash != "" {
		ijKey = "ij:" + ipHash + "|" + ja4Hash
		ijRes = s.swarm.recordLocal(ijKey, rc.SessionHash, nowMs, swarmIPJA4Threshold, rc.IsProtected)
	}
	ijCount := ijRes.count
	ijElevUntil := ijRes.elevatedUntilMs

	idKey := ""
	var idRes swarmRecordResult
	if idHash := s.attestedIdentityHash(rc); idHash != "" {
		idKey = "id:" + idHash
		idRes = s.swarm.recordLocal(idKey, rc.SessionHash, nowMs, swarmIdentityThreshold, rc.IsProtected)
	}
	idCount := idRes.count
	idElevUntil := idRes.elevatedUntilMs

	asnKey := ""
	var asnRes swarmRecordResult
	if asn := s.attestedASN(rc); asn != "" {
		rc.ClientASN = asn
		asnKey = "asn:" + s.hmacTag("swarm:asn", asn)[:16]
		asnRes = s.swarm.recordLocal(asnKey, rc.SessionHash, nowMs, swarmASNThreshold, rc.IsProtected)
	}
	asnCount := asnRes.count
	asnElevUntil := asnRes.elevatedUntilMs

	routeTemplate := ""
	if rc.EntityRoute != nil {
		routeTemplate = rc.EntityRoute.routeTemplate
	}
	// Keep collecting breadth for policy/entity-graph evaluation, but suppress noisy alert
	// emissions for uncorroborated verified official AI provider egress (e.g. ChatGPT-User /
	// Claude SAIL shared egress) unless it matched a known swarm IOC, spoofed a UA, or hit decoys.
	suppressAlert := rc.IPIntelVerifiedAIProvider && !rc.IPIntelKnownSwarm && !rc.IPIntelSpoofedAIUA && !rc.CanaryTripped && !rc.ReconConfirmed
	meta := swarmAlertMeta{
		mode:          rc.Mode,
		method:        rc.Method,
		sessionHash:   rc.SessionHash,
		actorClass:    rc.Actor.Class,
		routeTemplate: routeTemplate,
		suppressAlert: suppressAlert,
	}

	if s.swarm.mirror != nil {
		var syncKeysBuf [4]string
		syncN := 0
		if ipRes.wantSync {
			syncKeysBuf[syncN] = ipKey
			syncN++
		}
		if ijKey != "" && ijRes.wantSync {
			syncKeysBuf[syncN] = ijKey
			syncN++
		}
		if idKey != "" && idRes.wantSync {
			syncKeysBuf[syncN] = idKey
			syncN++
		}
		if asnKey != "" && asnRes.wantSync {
			syncKeysBuf[syncN] = asnKey
			syncN++
		}

		var asyncKeysBuf [4]string
		asyncN := 0
		if ipRes.wantAsyncMirror {
			asyncKeysBuf[asyncN] = ipKey
			asyncN++
		}
		if ijKey != "" && ijRes.wantAsyncMirror {
			asyncKeysBuf[asyncN] = ijKey
			asyncN++
		}
		if idKey != "" && idRes.wantAsyncMirror {
			asyncKeysBuf[asyncN] = idKey
			asyncN++
		}
		if asnKey != "" && asnRes.wantAsyncMirror {
			asyncKeysBuf[asyncN] = asnKey
			asyncN++
		}

		if syncN > 0 {
			if snaps, evalNowMs, ok := s.swarm.mirror.SyncRecord(rc.Ctx, syncKeysBuf[:syncN], rc.SessionHash, nowMs, swarmRedisTTL); ok {
				if ipRes.wantSync {
					if snap, hasIP := snaps[ipKey]; hasIP {
						ipCount, ipElevUntil = s.swarm.applyRemoteSnap(ipKey, snap, evalNowMs, ipRes.syncToken)
					} else {
						s.swarm.releaseProtectedSyncClaim(ipKey, ipRes.syncToken, nowMs, false)
					}
				}
				if ijKey != "" && ijRes.wantSync {
					if snap, hasIJ := snaps[ijKey]; hasIJ {
						ijCount, ijElevUntil = s.swarm.applyRemoteSnap(ijKey, snap, evalNowMs, ijRes.syncToken)
					} else {
						s.swarm.releaseProtectedSyncClaim(ijKey, ijRes.syncToken, nowMs, false)
					}
				}
				if idKey != "" && idRes.wantSync {
					if snap, hasID := snaps[idKey]; hasID {
						idCount, idElevUntil = s.swarm.applyRemoteSnap(idKey, snap, evalNowMs, idRes.syncToken)
					} else {
						s.swarm.releaseProtectedSyncClaim(idKey, idRes.syncToken, nowMs, false)
					}
				}
				if asnKey != "" && asnRes.wantSync {
					if snap, hasASN := snaps[asnKey]; hasASN {
						asnCount, asnElevUntil = s.swarm.applyRemoteSnap(asnKey, snap, evalNowMs, asnRes.syncToken)
					} else {
						s.swarm.releaseProtectedSyncClaim(asnKey, asnRes.syncToken, nowMs, false)
					}
				}
			} else {
				// On sync failure or mid-flight backoff, release matching token claims and fall
				// back to the bounded async write queue so single-shot observations still replicate.
				if ipRes.wantSync {
					s.swarm.releaseProtectedSyncClaim(ipKey, ipRes.syncToken, nowMs, true)
					asyncKeysBuf[asyncN] = ipKey
					asyncN++
				}
				if ijKey != "" && ijRes.wantSync {
					s.swarm.releaseProtectedSyncClaim(ijKey, ijRes.syncToken, nowMs, true)
					asyncKeysBuf[asyncN] = ijKey
					asyncN++
				}
				if idKey != "" && idRes.wantSync {
					s.swarm.releaseProtectedSyncClaim(idKey, idRes.syncToken, nowMs, true)
					asyncKeysBuf[asyncN] = idKey
					asyncN++
				}
				if asnKey != "" && asnRes.wantSync {
					s.swarm.releaseProtectedSyncClaim(asnKey, asnRes.syncToken, nowMs, true)
					asyncKeysBuf[asyncN] = asnKey
					asyncN++
				}
			}
		}

		if asyncN > 0 {
			keysCopy := make([]string, asyncN)
			copy(keysCopy, asyncKeysBuf[:asyncN])
			s.swarm.mirror.EnqueueWrite(swarmRedisWriteOp{
				keys:        keysCopy,
				sessionHash: rc.SessionHash,
				nowMs:       nowMs,
				ttl:         swarmRedisTTL,
				meta:        meta,
			})
		}

		var deferKeysBuf [4]string
		deferN := 0
		if ipRes.wantDeferMirror {
			deferKeysBuf[deferN] = ipKey
			deferN++
		}
		if ijKey != "" && ijRes.wantDeferMirror {
			deferKeysBuf[deferN] = ijKey
			deferN++
		}
		if idKey != "" && idRes.wantDeferMirror {
			deferKeysBuf[deferN] = idKey
			deferN++
		}
		if asnKey != "" && asnRes.wantDeferMirror {
			deferKeysBuf[deferN] = asnKey
			deferN++
		}
		if deferN > 0 {
			s.swarm.mirror.DeferWrite(deferKeysBuf[:deferN], rc.SessionHash, nowMs, meta)
		}
	}

	if ja4Hash != "" {
		switch {
		case ijCount >= swarmIPJA4Threshold:
			rc.SwarmSessionCount = ijCount
			rc.SwarmScope = "ip_ja4"
			rc.SwarmBucketKey = ipHash + "|" + ja4Hash
			rc.SwarmElevated = true
			rc.SwarmLocalElevated = ijRes.localCount >= swarmIPJA4Threshold
			rc.SwarmRemoteElevatedUntilMs = ijElevUntil
		case ipCount >= swarmIPThreshold:
			rc.SwarmSessionCount = ipCount
			rc.SwarmScope = "ip"
			rc.SwarmElevated = true
			rc.SwarmLocalElevated = ipRes.localCount >= swarmIPThreshold
			rc.SwarmRemoteElevatedUntilMs = ipElevUntil
		case idKey != "" && idCount >= swarmIdentityThreshold:
			rc.SwarmSessionCount = idCount
			rc.SwarmScope = "identity"
			rc.SwarmBucketKey = idKey
			rc.SwarmElevated = true
			rc.SwarmLocalElevated = idRes.localCount >= swarmIdentityThreshold
			rc.SwarmRemoteElevatedUntilMs = idElevUntil
		case asnKey != "" && asnCount >= swarmASNThreshold:
			rc.SwarmSessionCount = asnCount
			rc.SwarmScope = "asn"
			rc.SwarmBucketKey = asnKey
			rc.SwarmElevated = true
			rc.SwarmLocalElevated = asnRes.localCount >= swarmASNThreshold
			rc.SwarmRemoteElevatedUntilMs = asnElevUntil
		default:
			// Below all thresholds: expose same-JA4 breadth so heterogeneous browsers behind a
			// shared corporate NAT do not inflate per-session Cedar/async swarm counts.
			rc.SwarmSessionCount = ijCount
			rc.SwarmScope = "ip_ja4"
			rc.SwarmBucketKey = ipHash + "|" + ja4Hash
		}
	} else {
		switch {
		case ipCount >= swarmIPThreshold:
			rc.SwarmSessionCount = ipCount
			rc.SwarmScope = "ip"
			rc.SwarmElevated = true
			rc.SwarmLocalElevated = ipRes.localCount >= swarmIPThreshold
			rc.SwarmRemoteElevatedUntilMs = ipElevUntil
		case idKey != "" && idCount >= swarmIdentityThreshold:
			rc.SwarmSessionCount = idCount
			rc.SwarmScope = "identity"
			rc.SwarmBucketKey = idKey
			rc.SwarmElevated = true
			rc.SwarmLocalElevated = idRes.localCount >= swarmIdentityThreshold
			rc.SwarmRemoteElevatedUntilMs = idElevUntil
		case asnKey != "" && asnCount >= swarmASNThreshold:
			rc.SwarmSessionCount = asnCount
			rc.SwarmScope = "asn"
			rc.SwarmBucketKey = asnKey
			rc.SwarmElevated = true
			rc.SwarmLocalElevated = asnRes.localCount >= swarmASNThreshold
			rc.SwarmRemoteElevatedUntilMs = asnElevUntil
		default:
			rc.SwarmSessionCount = ipCount
			rc.SwarmScope = "ip"
		}
	}

	if ijKey != "" && ijCount >= swarmIPJA4Threshold {
		s.maybeEmitSwarmAlert(ijKey, "ip_ja4", ijCount, nowMs, meta)
	}
	if ipCount >= swarmIPThreshold {
		s.maybeEmitSwarmAlert(ipKey, "ip", ipCount, nowMs, meta)
	}
	if idKey != "" && idCount >= swarmIdentityThreshold {
		s.maybeEmitSwarmAlert(idKey, "identity", idCount, nowMs, meta)
	}
	if asnKey != "" && asnCount >= swarmASNThreshold {
		s.maybeEmitSwarmAlert(asnKey, "asn", asnCount, nowMs, meta)
	}
}

func (s *Server) handleAsyncSwarmCounts(snaps map[string]swarmRemoteSnap, evalNowMs int64, meta swarmAlertMeta) {
	if s.swarm == nil {
		return
	}
	for k, snap := range snaps {
		merged, _ := s.swarm.applyRemoteSnap(k, snap, evalNowMs, 0)
		switch {
		case strings.HasPrefix(k, "ij:") && merged >= swarmIPJA4Threshold:
			s.maybeEmitSwarmAlert(k, "ip_ja4", merged, evalNowMs, meta)
		case strings.HasPrefix(k, "ip:") && merged >= swarmIPThreshold:
			s.maybeEmitSwarmAlert(k, "ip", merged, evalNowMs, meta)
		case strings.HasPrefix(k, "id:") && merged >= swarmIdentityThreshold:
			s.maybeEmitSwarmAlert(k, "identity", merged, evalNowMs, meta)
		case strings.HasPrefix(k, "asn:") && merged >= swarmASNThreshold:
			s.maybeEmitSwarmAlert(k, "asn", merged, evalNowMs, meta)
		}
	}
}

func (s *Server) handleSwarmAlertResult(alert swarmAlertOp, emit bool) {
	if !emit {
		if s.swarm != nil {
			s.swarm.deferAlertProbe(alert.key, alert.nowMs)
		}
		return
	}
	s.incSwarmBreadthAlert()
	s.logSwarmAlert(alert.scope, alert.count, alert.meta)
}

// maybeEmitSwarmAlert claims the local per-bucket 60s alert cooldown in O(1) memory and, when a
// cross-replica Valkey mirror is active, dispatches the SET NX dedup check to the background
// worker so request stages never wait on alert RPCs.
func (s *Server) maybeEmitSwarmAlert(key, scope string, count int, nowMs int64, meta swarmAlertMeta) {
	if s.swarm == nil || meta.suppressAlert || !s.swarm.tryClaimAlert(key, nowMs) {
		return
	}
	if s.swarm.mirror != nil {
		s.swarm.mirror.EnqueueAlert(swarmAlertOp{
			key:   key,
			scope: scope,
			count: count,
			nowMs: nowMs,
			meta:  meta,
		})
		return
	}
	s.incSwarmBreadthAlert()
	s.logSwarmAlert(scope, count, meta)
}

// logSwarmAlert logs zero-PII swarm breadth telemetry. Never log raw rc.Path on untracked dynamic
// routes where path segments may carry identifiers or tokens.
func (s *Server) logSwarmAlert(scope string, count int, meta swarmAlertMeta) {
	if s.logger == nil {
		return
	}
	attrs := []any{
		slog.String("event", "swarm_breadth_elevated"),
		slog.String("policy", s.pol.Name),
		slog.String("defense.mode", string(meta.mode)),
		slog.String("http.method", sanitizeLogValue(meta.method, 16)),
		slog.String("session_hash", meta.sessionHash),
		slog.String("actor.class", string(meta.actorClass)),
		slog.Int("defense.swarm_sessions", count),
		slog.String("defense.swarm_scope", scope),
	}
	if meta.routeTemplate != "" {
		attrs = append(attrs, slog.String("http.route", sanitizeLogValue(meta.routeTemplate, 128)))
	}
	s.logger.Info("defense telemetry", attrs...)
}
