package processor

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	intelMirrorQueueCap          = 512
	intelMirrorCoalesceInterval  = 60 * time.Second
	intelMirrorTrailingFlush     = 2 * time.Second
	intelMirrorCloseDrainCap     = 1 * time.Second
	intelMirrorReadTimeout       = 500 * time.Millisecond
	intelMirrorReadChunkSize     = 512
	intelMirrorMaxPrunePerWrite  = 64
	intelWebhookLeaseTTL         = 30 * time.Second
	intelWebhookDoneMinTTL       = 60 * time.Second
	intelWebhookDoneMaxTTL       = 1 * time.Hour
	intelValkeyAEADDomainSep     = "chicane:intel-valkey-aead:v1:"
	intelValkeySaltGenDomainSep  = "chicane:intel-salt-gen:v1:"
	intelValkeyIndexKeySuffix    = "idx"
	intelValkeyRecordKeySuffix   = "rec"
	intelValkeyHitsKeySuffix     = "hits"
	intelValkeyWebhookPrefixPart = "wh:"
)

type webhookClaimStatus uint8

const (
	webhookClaimContended webhookClaimStatus = iota // another replica currently holds an in-flight lease
	webhookClaimAcquired                            // this replica acquired the in-flight lease
	webhookClaimDone                                // another replica already completed 2xx delivery
)

// intelUpsertScript atomically prunes a bounded slice of expired entries, resets stale per-IP
// counters if the target IP's previous expiry has passed, enforces optimistic CAS against the
// currently stored AEAD record so concurrent replicas decrypt-and-merge TrapDepth, LurePlacements,
// and Reasons without clobbering richer state or double-counting hitDelta, caps cardinality at
// maxEntries (oldest expiry evicted first), refreshes key TTLs, and returns {1, totalHits} on
// commit or {0, currentBlob} when a CAS merge retry is required.
//
// KEYS[1] = intel:<gen>:idx  (ZSET: member=ipHash, score=expiresAtUnixMs)
// KEYS[2] = intel:<gen>:rec  (HASH: field=ipHash, value=AEAD(json))
// KEYS[3] = intel:<gen>:hits (HASH: field=ipHash, value=cluster hit count)
// ARGV[1] = ipHash
// ARGV[2] = expMs
// ARGV[3] = nowMs
// ARGV[4] = encBlob
// ARGV[5] = hitDelta
// ARGV[6] = maxEntries
// ARGV[7] = keyTTLMs
// ARGV[8] = maxPrune
// ARGV[9] = expectedPrevBlob ("" when writing a fresh/unmerged record)
var intelUpsertScript = redis.NewScript(`
local idxKey = KEYS[1]
local recKey = KEYS[2]
local hitsKey = KEYS[3]
local ipHash = ARGV[1]
local expMs = tonumber(ARGV[2])
local nowMs = tonumber(ARGV[3])
local encBlob = ARGV[4]
local hitDelta = tonumber(ARGV[5])
local maxEntries = tonumber(ARGV[6])
local keyTTLMs = tonumber(ARGV[7])
local maxPrune = tonumber(ARGV[8])
local expectedPrev = ARGV[9] or ""

local expired = redis.call("ZRANGEBYSCORE", idxKey, "-inf", nowMs, "LIMIT", 0, maxPrune)
if #expired > 0 then
	redis.call("ZREM", idxKey, unpack(expired))
	redis.call("HDEL", recKey, unpack(expired))
	redis.call("HDEL", hitsKey, unpack(expired))
end

local prevScore = tonumber(redis.call("ZSCORE", idxKey, ipHash))
local totalHits = 0
if prevScore == nil or prevScore <= nowMs then
	if expectedPrev ~= "" then
		-- The previously observed record expired or was evicted; signal empty conflict so the
		-- caller retries with its fresh unmerged record rather than resurrecting stale intel.
		return {0, ""}
	end
	redis.call("ZADD", idxKey, expMs, ipHash)
	redis.call("HSET", recKey, ipHash, encBlob)
	if hitDelta > 0 then
		redis.call("HSET", hitsKey, ipHash, hitDelta)
		totalHits = hitDelta
	else
		redis.call("HDEL", hitsKey, ipHash)
	end
else
	local curBlob = redis.call("HGET", recKey, ipHash) or ""
	if curBlob ~= "" and curBlob ~= expectedPrev then
		return {0, curBlob}
	end
	local finalExp = expMs
	if prevScore > finalExp then
		finalExp = prevScore
	end
	redis.call("ZADD", idxKey, finalExp, ipHash)
	redis.call("HSET", recKey, ipHash, encBlob)
	if hitDelta > 0 then
		totalHits = tonumber(redis.call("HINCRBY", hitsKey, ipHash, hitDelta)) or hitDelta
	else
		totalHits = tonumber(redis.call("HGET", hitsKey, ipHash)) or 0
	end
end

local card = redis.call("ZCARD", idxKey)
if card > maxEntries then
	local excessCount = card - maxEntries
	if excessCount > maxPrune then
		excessCount = maxPrune
	end
	local evicted = redis.call("ZRANGE", idxKey, 0, excessCount - 1)
	if #evicted > 0 then
		redis.call("ZREM", idxKey, unpack(evicted))
		redis.call("HDEL", recKey, unpack(evicted))
		redis.call("HDEL", hitsKey, unpack(evicted))
	end
end

redis.call("PEXPIRE", idxKey, keyTTLMs)
redis.call("PEXPIRE", recKey, keyTTLMs)
redis.call("PEXPIRE", hitsKey, keyTTLMs)
return {1, totalHits}
`)

// intelWebhookClaimScript distinguishes an already-completed delivery ("done" -> 2), an active
// in-flight lease held by another replica (-> 0), and a newly acquired lease (-> 1).
var intelWebhookClaimScript = redis.NewScript(`
local cur = redis.call("GET", KEYS[1])
if cur == "done" then
	return 2
end
if cur then
	return 0
end
redis.call("SET", KEYS[1], ARGV[1], "PX", tonumber(ARGV[2]))
return 1
`)

var intelWebhookConfirmScript = redis.NewScript(`
if redis.call("GET", KEYS[1]) == ARGV[1] then
	redis.call("SET", KEYS[1], "done", "PX", tonumber(ARGV[2]))
	return 1
end
return 0
`)

var intelWebhookReleaseScript = redis.NewScript(`
if redis.call("GET", KEYS[1]) == ARGV[1] then
	return redis.call("DEL", KEYS[1])
end
return 0
`)

// intelCorruptPruneScript atomically removes a corrupt record ONLY if the stored ciphertext still
// matches the exact undecodable value observed during FetchActive, so a concurrent healthy upsert
// on another replica is never deleted.
var intelCorruptPruneScript = redis.NewScript(`
if redis.call("HGET", KEYS[2], ARGV[1]) == ARGV[2] then
	redis.call("HDEL", KEYS[2], ARGV[1])
	redis.call("HDEL", KEYS[3], ARGV[1])
	redis.call("ZREM", KEYS[1], ARGV[1])
	return 1
end
return 0
`)

type intelMirrorWriteOp struct {
	record    AttackerIntelRecord
	hitDelta  int64
	ttl       time.Duration
	onApplied func(appliedDelta, clusterHits int64, ok bool)
}

// valkeyIntelMirror replicates confirmed attacker intel across HPA replicas with zero hot-path
// blocking, zero Valkey KEYS/SCAN, salt-generation-scoped keys, hard-capped memory, AES-256-GCM
// encryption at rest derived from the shared policy salt, trailing-edge coalescing flushes, and
// lease-vs-done cluster-wide webhook deduplication.
type valkeyIntelMirror struct {
	redis         *RedisMirror
	prefix        string
	idxKey        string
	recKey        string
	hitsKey       string
	webhookPrefix string
	aead          cipher.AEAD
	logger        *slog.Logger
	mu            sync.Mutex
	closed        bool
	deferred      map[string]intelMirrorWriteOp
	writeCh       chan intelMirrorWriteOp
	deferCh       chan struct{}
	writeCtx      context.Context
	writeCancel   context.CancelFunc
	ctx           context.Context
	cancel        context.CancelFunc
	done          chan struct{}
	closeOnce     sync.Once
	drops         atomic.Int64
	corruptRecs   atomic.Int64
}

func newIntelAEAD(saltBytes []byte) (cipher.AEAD, error) {
	h := sha256.New()
	_, _ = h.Write([]byte(intelValkeyAEADDomainSep))
	_, _ = h.Write(saltBytes)
	block, err := aes.NewCipher(h.Sum(nil))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func intelSaltGenerationTag(saltBytes []byte) string {
	h := sha256.New()
	_, _ = h.Write([]byte(intelValkeySaltGenDomainSep))
	_, _ = h.Write(saltBytes)
	return hex.EncodeToString(h.Sum(nil)[:4])
}

func newValkeyIntelMirror(rm *RedisMirror, policyPrefix string, saltBytes []byte, logger *slog.Logger) *valkeyIntelMirror {
	if rm == nil || !rm.Enabled() || len(saltBytes) == 0 {
		return nil
	}
	aead, err := newIntelAEAD(saltBytes)
	if err != nil {
		return nil
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	// Scope intel keys by salt generation so rolling hash-salt rotations never mix unreadable
	// ciphertexts or evict live entries across generations.
	genPrefix := policyPrefix + "intel:" + intelSaltGenerationTag(saltBytes) + ":"
	ctx, cancel := context.WithCancel(context.Background())
	writeCtx, writeCancel := context.WithCancel(ctx)
	m := &valkeyIntelMirror{
		redis:         rm,
		prefix:        genPrefix,
		idxKey:        genPrefix + intelValkeyIndexKeySuffix,
		recKey:        genPrefix + intelValkeyRecordKeySuffix,
		hitsKey:       genPrefix + intelValkeyHitsKeySuffix,
		webhookPrefix: genPrefix + intelValkeyWebhookPrefixPart,
		aead:          aead,
		logger:        logger,
		deferred:      make(map[string]intelMirrorWriteOp, 64),
		writeCh:       make(chan intelMirrorWriteOp, intelMirrorQueueCap),
		deferCh:       make(chan struct{}, 1),
		writeCtx:      writeCtx,
		writeCancel:   writeCancel,
		ctx:           ctx,
		cancel:        cancel,
		done:          make(chan struct{}),
	}
	go m.worker()
	return m
}

func (m *valkeyIntelMirror) workerTimeout() time.Duration {
	if m == nil || m.redis == nil {
		return redisAsyncOpTimeout
	}
	return m.redis.asyncOpTimeout()
}

func (m *valkeyIntelMirror) seal(rec AttackerIntelRecord) ([]byte, error) {
	plain, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, m.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	aad := []byte(m.prefix + rec.IPHash)
	return m.aead.Seal(nonce, nonce, plain, aad), nil
}

func (m *valkeyIntelMirror) open(ipHash string, blob []byte) (AttackerIntelRecord, bool) {
	nonceSize := m.aead.NonceSize()
	if len(blob) < nonceSize+m.aead.Overhead() {
		return AttackerIntelRecord{}, false
	}
	aad := []byte(m.prefix + ipHash)
	plain, err := m.aead.Open(nil, blob[:nonceSize], blob[nonceSize:], aad)
	if err != nil {
		return AttackerIntelRecord{}, false
	}
	var rec AttackerIntelRecord
	if err := json.Unmarshal(plain, &rec); err != nil {
		return AttackerIntelRecord{}, false
	}
	return rec, true
}

func (m *valkeyIntelMirror) EnqueueWrite(op intelMirrorWriteOp) bool {
	if m == nil || op.record.IPHash == "" {
		return false
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return false
	}
	combined := op
	prev, hadDeferred := m.deferred[op.record.IPHash]
	if hadDeferred {
		combined.hitDelta += prev.hitDelta
		combined.record = mergeIntelRecords(prev.record, combined.record)
		if combined.onApplied == nil {
			combined.onApplied = prev.onApplied
		}
	}
	accepted := false
	select {
	case m.writeCh <- combined:
		accepted = true
		if hadDeferred {
			delete(m.deferred, op.record.IPHash)
		}
	default:
		m.drops.Add(1)
	}
	m.mu.Unlock()
	return accepted
}

// DeferWrite coalesces rapid repeat hits for the same IP into a bounded trailing-edge flush so
// the final hit count, merged depth/placements, pending callback, and extended expiry always
// reach Valkey even if no further traffic arrives.
func (m *valkeyIntelMirror) DeferWrite(op intelMirrorWriteOp) bool {
	if m == nil || op.record.IPHash == "" {
		return false
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return false
	}
	if prev, exists := m.deferred[op.record.IPHash]; exists {
		op.hitDelta += prev.hitDelta
		op.record = mergeIntelRecords(prev.record, op.record)
		if op.onApplied == nil {
			op.onApplied = prev.onApplied
		}
		m.deferred[op.record.IPHash] = op
	} else if len(m.deferred) < maxTrackedAttackerIntel {
		m.deferred[op.record.IPHash] = op
	} else {
		m.mu.Unlock()
		m.drops.Add(1)
		return false
	}
	m.mu.Unlock()
	select {
	case m.deferCh <- struct{}{}:
	default:
	}
	return true
}

func (m *valkeyIntelMirror) takeDeferred() []intelMirrorWriteOp {
	m.mu.Lock()
	if len(m.deferred) == 0 {
		m.mu.Unlock()
		return nil
	}
	ops := make([]intelMirrorWriteOp, 0, len(m.deferred))
	for k, op := range m.deferred {
		ops = append(ops, op)
		delete(m.deferred, k)
	}
	m.mu.Unlock()
	return ops
}

func (m *valkeyIntelMirror) worker() {
	defer close(m.done)
	timer := time.NewTimer(intelMirrorTrailingFlush)
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timerArmed := false

	for {
		select {
		case op, ok := <-m.writeCh:
			if !ok {
				if timerArmed && !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				for _, dop := range m.takeDeferred() {
					m.flushOne(dop)
				}
				return
			}
			m.flushOne(op)
		case <-m.deferCh:
			if !timerArmed {
				timer.Reset(intelMirrorTrailingFlush)
				timerArmed = true
			}
		case <-timer.C:
			timerArmed = false
			for _, dop := range m.takeDeferred() {
				m.flushOne(dop)
			}
		}
	}
}

func (m *valkeyIntelMirror) flushOne(op intelMirrorWriteOp) {
	if m == nil || m.redis == nil || !m.redis.Enabled() {
		if op.onApplied != nil {
			op.onApplied(op.hitDelta, 0, false)
		}
		return
	}
	keyTTL := op.ttl
	if keyTTL <= 0 {
		keyTTL = defaultAttackerIntelTTL
	}
	rec := op.record
	expectedPrev := ""
	const maxCASAttempts = 4

	ctx, cancel := context.WithTimeout(m.writeCtx, m.workerTimeout())
	defer cancel()

	for range maxCASAttempts {
		now := time.Now().UTC()
		nowMs := now.UnixMilli()
		expMs := rec.ExpiresAt.UTC().UnixMilli()
		if expMs <= nowMs {
			if op.onApplied != nil {
				op.onApplied(op.hitDelta, 0, false)
			}
			return
		}
		enc, err := m.seal(rec)
		if err != nil {
			m.drops.Add(1)
			m.logger.Warn("attacker intel valkey encrypt failed", "err", err)
			if op.onApplied != nil {
				op.onApplied(op.hitDelta, 0, false)
			}
			return
		}
		start := time.Now()
		res, err := intelUpsertScript.Run(
			ctx,
			m.redis.client,
			[]string{m.idxKey, m.recKey, m.hitsKey},
			rec.IPHash,
			expMs,
			nowMs,
			string(enc),
			op.hitDelta,
			maxTrackedAttackerIntel,
			keyTTL.Milliseconds(),
			intelMirrorMaxPrunePerWrite,
			expectedPrev,
		).Slice()
		if errors.Is(err, context.Canceled) && m.writeCtx.Err() != nil {
			if op.onApplied != nil {
				op.onApplied(op.hitDelta, 0, false)
			}
			return
		}
		m.redis.metrics.observe("intel_write", start, err)
		if err != nil {
			m.drops.Add(1)
			m.redis.recordErr("intel_write", err)
			if op.onApplied != nil {
				op.onApplied(op.hitDelta, 0, false)
			}
			return
		}
		if len(res) < 2 {
			m.drops.Add(1)
			if op.onApplied != nil {
				op.onApplied(op.hitDelta, 0, false)
			}
			return
		}
		status, okStatus := res[0].(int64)
		if !okStatus {
			m.drops.Add(1)
			if op.onApplied != nil {
				op.onApplied(op.hitDelta, 0, false)
			}
			return
		}
		if status == 1 {
			clusterHits, _ := res[1].(int64)
			if op.onApplied != nil {
				op.onApplied(op.hitDelta, clusterHits, true)
			}
			return
		}
		// status == 0: CAS mismatch (concurrent active record or entry expired mid-retry).
		// Always rebuild from the original op.record so expired state is never carried forward.
		curBlob, _ := res[1].(string)
		rec = op.record
		if curBlob != "" {
			if remoteRec, okOpen := m.open(op.record.IPHash, []byte(curBlob)); okOpen && remoteRec.ExpiresAt.After(now) {
				rec = mergeIntelRecords(remoteRec, op.record)
			}
		}
		expectedPrev = curBlob
	}
	// Retry exhaustion: never clobber another replica's concurrent commit; report failure so
	// onApplied rolls back queuedHits and future traffic retries cleanly.
	m.drops.Add(1)
	if op.onApplied != nil {
		op.onApplied(op.hitDelta, 0, false)
	}
}

// FetchActive reads unexpired AEAD-encrypted attacker intel entries from Valkey in bounded O(active)
// pipelined chunks for admin /_extproc/intel scrapes. Returns complete=false when Valkey fails or
// times out mid-read so enforcement exports can fail closed instead of publishing partial deny lists.
func (m *valkeyIntelMirror) FetchActive(parent context.Context) (records []AttackerIntelRecord, complete bool) {
	if m == nil || m.redis == nil || !m.redis.Enabled() {
		return nil, true
	}
	if parent == nil {
		parent = m.ctx
	}
	if parent.Err() != nil || m.ctx.Err() != nil {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(parent, intelMirrorReadTimeout)
	stopClose := context.AfterFunc(m.ctx, cancel)
	defer func() {
		stopClose()
		cancel()
	}()

	now := time.Now().UTC()
	nowMs := strconv.FormatInt(now.UnixMilli(), 10)
	start := time.Now()
	hashes, err := m.redis.client.ZRangeArgs(ctx, redis.ZRangeArgs{
		Key:     m.idxKey,
		Start:   "(" + nowMs,
		Stop:    "+inf",
		ByScore: true,
		Offset:  0,
		Count:   maxTrackedAttackerIntel,
	}).Result()
	m.redis.metrics.observe("intel_read", start, err)
	if err != nil {
		if (!errors.Is(err, context.Canceled) || m.ctx.Err() == nil) && parent.Err() == nil {
			m.redis.recordErr("intel_read", err)
		}
		return nil, false
	}
	if len(hashes) == 0 {
		return nil, true
	}

	type corruptEntry struct {
		ipHash string
		raw    string
	}
	out := make([]AttackerIntelRecord, 0, len(hashes))
	var corruptItems []corruptEntry
	for offset := 0; offset < len(hashes); offset += intelMirrorReadChunkSize {
		if ctx.Err() != nil {
			return out, false
		}
		end := min(offset+intelMirrorReadChunkSize, len(hashes))
		chunk := hashes[offset:end]

		pipe := m.redis.client.Pipeline()
		recCmd := pipe.HMGet(ctx, m.recKey, chunk...)
		hitsCmd := pipe.HMGet(ctx, m.hitsKey, chunk...)
		chunkStart := time.Now()
		_, pipeErr := pipe.Exec(ctx)
		m.redis.metrics.observe("intel_read", chunkStart, pipeErr)
		if pipeErr != nil {
			if (!errors.Is(pipeErr, context.Canceled) || m.ctx.Err() == nil) && parent.Err() == nil {
				m.redis.recordErr("intel_read", pipeErr)
			}
			return out, false
		}
		recVals := recCmd.Val()
		hitVals := hitsCmd.Val()
		for i, ipHash := range chunk {
			if i >= len(recVals) || recVals[i] == nil {
				continue
			}
			rawStr, ok := recVals[i].(string)
			if !ok {
				continue
			}
			rec, ok := m.open(ipHash, []byte(rawStr))
			if !ok {
				// Reserve complete=false for Valkey transport/timeout failures so a single corrupt
				// record cannot 503 every WAF export until its TTL expires; log, count, and CAS-prune it.
				m.corruptRecs.Add(1)
				m.logger.Warn("skipping corrupt attacker intel valkey record", "prefix", m.prefix, "ip_hash", ipHash)
				corruptItems = append(corruptItems, corruptEntry{ipHash: ipHash, raw: rawStr})
				continue
			}
			if !rec.ExpiresAt.After(now) {
				continue
			}
			if _, _, exportable := canonicalIPAndCIDR(rec.IP); !exportable {
				continue
			}
			if i < len(hitVals) && hitVals[i] != nil {
				if hs, ok := hitVals[i].(string); ok {
					if parsed, pErr := strconv.ParseInt(hs, 10, 64); pErr == nil && parsed > rec.HitCount {
						rec.HitCount = parsed
					}
				}
			}
			if rec.HitCount >= 2 {
				rec.Confidence = intelConfidenceHigh
			}
			enrichIntelRecordSummary(&rec)
			out = append(out, rec)
		}
	}
	if len(corruptItems) > 0 && m.ctx.Err() == nil {
		// Best-effort compare-and-delete under a short bounded budget so cleanup never deletes a
		// concurrently refreshed record and never consumes the caller's multi-policy scrape budget.
		cleanCtx, cleanCancel := context.WithTimeout(m.ctx, 100*time.Millisecond)
		for _, item := range corruptItems {
			if cleanCtx.Err() != nil {
				break
			}
			_ = intelCorruptPruneScript.Run(cleanCtx, m.redis.client, []string{m.idxKey, m.recKey, m.hitsKey}, item.ipHash, item.raw).Err()
		}
		cleanCancel()
	}
	return out, true
}

// ClaimWebhook acquires a short in-flight SetNX lease for ipHash and distinguishes an already
// completed 2xx delivery ("done") from a contended in-flight lease so failed deliveries remain
// retryable across replicas. Fails open on Valkey errors.
func (m *valkeyIntelMirror) ClaimWebhook(parent context.Context, ipHash string) (token string, status webhookClaimStatus) {
	if m == nil || m.redis == nil || !m.redis.Enabled() || ipHash == "" {
		return "", webhookClaimAcquired
	}
	if m.ctx.Err() != nil {
		return "", webhookClaimContended
	}
	var tokBytes [16]byte
	if _, err := rand.Read(tokBytes[:]); err != nil {
		return "", webhookClaimAcquired
	}
	tok := "lease:" + hex.EncodeToString(tokBytes[:])
	if parent == nil {
		parent = m.ctx
	}
	ctx, cancel := context.WithTimeout(parent, m.workerTimeout())
	stopClose := context.AfterFunc(m.ctx, cancel)
	defer func() {
		stopClose()
		cancel()
	}()
	start := time.Now()
	code, err := intelWebhookClaimScript.Run(
		ctx,
		m.redis.client,
		[]string{m.webhookPrefix + ipHash},
		tok,
		intelWebhookLeaseTTL.Milliseconds(),
	).Int64()
	if errors.Is(err, context.Canceled) && m.ctx.Err() != nil {
		return "", webhookClaimContended
	}
	m.redis.metrics.observe("intel_webhook_claim", start, err)
	if err != nil {
		m.redis.recordErr("intel_webhook_claim", err)
		return "", webhookClaimAcquired // fail open on Valkey outage
	}
	switch code {
	case 2:
		return "", webhookClaimDone
	case 1:
		return tok, webhookClaimAcquired
	default:
		return "", webhookClaimContended
	}
}

// ConfirmWebhook upgrades this replica's in-flight lease to a completed "done" marker after a 2xx
// webhook response so sibling replicas suppress duplicate pushes without outliving expiresAt.
func (m *valkeyIntelMirror) ConfirmWebhook(ipHash, token string, expiresAt time.Time) {
	if m == nil || m.redis == nil || !m.redis.Enabled() || ipHash == "" || token == "" {
		return
	}
	var ttl time.Duration
	if !expiresAt.IsZero() {
		ttl = time.Until(expiresAt)
		if ttl <= 0 {
			m.ReleaseWebhook(ipHash, token)
			return
		}
		if ttl > intelWebhookDoneMaxTTL {
			ttl = intelWebhookDoneMaxTTL
		}
	} else {
		ttl = intelWebhookDoneMinTTL
	}
	for attempt := range 2 {
		ctx, cancel := context.WithTimeout(m.ctx, m.workerTimeout())
		start := time.Now()
		err := intelWebhookConfirmScript.Run(ctx, m.redis.client, []string{m.webhookPrefix + ipHash}, token, ttl.Milliseconds()).Err()
		cancel()
		if errors.Is(err, context.Canceled) && m.ctx.Err() != nil {
			return
		}
		m.redis.metrics.observe("intel_webhook_confirm", start, err)
		if err == nil {
			return
		}
		if attempt == 0 {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		m.redis.recordErr("intel_webhook_confirm", err)
	}
}

// ReleaseWebhook deletes this replica's in-flight lease when an HTTP delivery fails so retry after
// backoff can succeed on this or another replica.
func (m *valkeyIntelMirror) ReleaseWebhook(ipHash, token string) {
	if m == nil || m.redis == nil || !m.redis.Enabled() || ipHash == "" || token == "" {
		return
	}
	ctx, cancel := context.WithTimeout(m.ctx, m.workerTimeout())
	defer cancel()
	_ = intelWebhookReleaseScript.Run(ctx, m.redis.client, []string{m.webhookPrefix + ipHash}, token).Err()
}

func (m *valkeyIntelMirror) DroppedWrites() int64 {
	if m == nil {
		return 0
	}
	return m.drops.Load()
}

func (m *valkeyIntelMirror) CorruptReadCount() int64 {
	if m == nil {
		return 0
	}
	return m.corruptRecs.Load()
}

// DrainWrites stops accepting new intel writes and gives the worker a bounded window to flush
// already-accepted and coalesced writes to Valkey while the webhook pusher and Redis remain open.
func (m *valkeyIntelMirror) DrainWrites() {
	if m == nil {
		return
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	close(m.writeCh)
	m.mu.Unlock()

	timer := time.NewTimer(intelMirrorCloseDrainCap)
	defer timer.Stop()
	select {
	case <-m.done:
	case <-timer.C:
		// Cancel only the write worker so webhook lease claims/confirmations stay alive while the pusher drains.
		m.writeCancel()
		<-m.done
	}
}

// Close drains any remaining writes and cancels the mirror context so no background RPCs outlive
// the owning Server's Redis client.
func (m *valkeyIntelMirror) Close() {
	if m == nil {
		return
	}
	m.closeOnce.Do(func() {
		m.DrainWrites()
		m.writeCancel()
		m.cancel()
		<-m.done
	})
}
