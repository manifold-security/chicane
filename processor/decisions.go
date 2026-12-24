package processor

import (
	"cmp"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/golang-lru/v2/simplelru"
)

const (
	maxTrackedDecisions  = 50_000
	defaultDecisionTTL   = 30 * time.Minute
	minDecisionTTL       = 10 * time.Second
	maxDecisionTTL       = 24 * time.Hour
	decisionCacheSyncTTL = 5 * time.Second // refresh window for both positive & negative Redis cache entries
	decisionRedisBackoff = 1 * time.Second // fast-fail cooldown after a Valkey MGet error/timeout
	maxDecisionReasonLen = 128
	maxDecisionSourceLen = 64
)

// DecisionScope identifies which entity an ActiveDecision targets (CrowdSec-style scoped decisions).
type DecisionScope string

const (
	ScopeSession DecisionScope = "session"
	ScopeIP      DecisionScope = "ip"
	ScopeJA4     DecisionScope = "ja4"
)

// DecisionAction controls how extproc enforces an ActiveDecision when the server is in an active mode.
type DecisionAction string

const (
	ActionObserve   DecisionAction = "observe"
	ActionShadow    DecisionAction = "shadow"
	ActionLabyrinth DecisionAction = "labyrinth"
)

// DecisionKey is a (scope, hashedValue) lookup tuple. Values must be pre-hashed pseudonyms for PII
// scopes (session, ip, ja4) so raw client IP addresses or cookies are never stored in Valkey keys.
type DecisionKey struct {
	Scope DecisionScope
	Value string
}

// ActiveDecision is the canonical, Valkey-replicable enforcement decision shared between Tier-1
// Envoy/proxy replicas, the async LLM evaluator, and out-of-band forensics pipelines.
type ActiveDecision struct {
	ID        string         `json:"id,omitempty"`
	Scope     DecisionScope  `json:"scope"`
	Value     string         `json:"value"`
	Action    DecisionAction `json:"action"`
	ActorType ActorClass     `json:"actor_type,omitempty"`
	Reason    string         `json:"reason,omitempty"`
	Source    string         `json:"source"`
	ExpiresAt int64          `json:"expires_at"` // Unix seconds
}

// Validate checks that a decision has a supported scope, action, non-empty key, and valid expiry.
func (d ActiveDecision) Validate(now time.Time) error {
	switch d.Scope {
	case ScopeSession, ScopeIP, ScopeJA4:
	default:
		return errors.New("unsupported decision scope")
	}
	switch d.Action {
	case ActionObserve, ActionShadow, ActionLabyrinth:
	default:
		return errors.New("unsupported decision action")
	}
	if strings.TrimSpace(d.Value) == "" {
		return errors.New("decision value is required")
	}
	if d.ExpiresAt <= now.Unix() {
		return errors.New("decision is expired")
	}
	return nil
}

type cachedDecision struct {
	decision      ActiveDecision
	refreshAfter  int64 // Unix ms when Redis-backed entries should re-check Valkey
	localWriteAt  int64 // monotonic write generation (Unix ns) preventing stale MGet overwrite
	mirrorDropped bool  // true ONLY when TrySetEXAsync dropped the Valkey mirror write so local enforcement persists
}

// sharedDecisionCaches holds the concurrency-safe LRU caches backing DecisionStore.
type sharedDecisionCaches struct {
	mu                sync.Mutex
	posCache          *simplelru.LRU[string, cachedDecision]
	negCache          *simplelru.LRU[string, int64]
	redisBackoffUntil atomic.Int64 // Unix ms deadline to skip Valkey MGet after an outage/timeout
	droppedWrites     atomic.Int64
}

func newSharedDecisionCaches() *sharedDecisionCaches {
	posCache, err := simplelru.NewLRU[string, cachedDecision](maxTrackedDecisions, nil)
	if err != nil {
		panic("newSharedDecisionCaches: init positive cache: " + err.Error())
	}
	negCache, err := simplelru.NewLRU[string, int64](maxTrackedDecisions, nil)
	if err != nil {
		panic("newSharedDecisionCaches: init negative cache: " + err.Error())
	}
	return &sharedDecisionCaches{
		posCache: posCache,
		negCache: negCache,
	}
}

// DecisionStore provides a bounded in-memory LRU cache backed by an optional fail-open Valkey/Redis
// mirror with a 5s refresh window for both positive and negative lookups and a 1s outage backoff
// so normal traffic stays in-memory (<200ns) while external updates propagate across replicas.
type DecisionStore struct {
	caches      *sharedDecisionCaches
	redis       *RedisMirror
	keyPrefix   string
	defaultTTL  time.Duration
	cacheSyncTT time.Duration
	backoffTTL  time.Duration
}

// NewDecisionStore constructs a bounded local+Valkey decision bus.
func NewDecisionStore(redis *RedisMirror, keyPrefix string, defaultTTL time.Duration) *DecisionStore {
	if defaultTTL <= 0 {
		defaultTTL = defaultDecisionTTL
	}
	if defaultTTL < minDecisionTTL {
		defaultTTL = minDecisionTTL
	}
	if defaultTTL > maxDecisionTTL {
		defaultTTL = maxDecisionTTL
	}
	return &DecisionStore{
		caches:      newSharedDecisionCaches(),
		redis:       redis,
		keyPrefix:   keyPrefix,
		defaultTTL:  defaultTTL,
		cacheSyncTT: decisionCacheSyncTTL,
		backoffTTL:  decisionRedisBackoff,
	}
}

func decisionCacheKey(scope DecisionScope, value string) string {
	return string(scope) + ":" + value
}

func (ds *DecisionStore) redisKey(scope DecisionScope, value string) string {
	return ds.keyPrefix + "dec:" + string(scope) + ":" + value
}

// Publish stores a decision locally and mirrors it asynchronously to Valkey/Redis with bounded TTL,
// returning whether the local publish succeeded and whether the async Valkey mirror enqueue dropped.
func (ds *DecisionStore) Publish(dec ActiveDecision, now time.Time) (published bool, mirrorDropped bool) {
	if ds == nil {
		return false, false
	}
	dec.Value = strings.TrimSpace(dec.Value)
	dec.Source = sanitizeLogValue(cmp.Or(strings.TrimSpace(dec.Source), "extproc"), maxDecisionSourceLen)
	dec.Reason = sanitizeLogValue(strings.TrimSpace(dec.Reason), maxDecisionReasonLen)

	var ttl time.Duration
	if dec.ExpiresAt == 0 {
		ttl = ds.defaultTTL
		// Round up to the next whole Unix second so minimum TTLs (e.g. 10s) are never truncated below
		// minDecisionTTL when converted to Unix seconds.
		dec.ExpiresAt = now.Add(ttl).Unix()
		if now.Nanosecond() > 0 {
			dec.ExpiresAt++
		}
	} else {
		remainingSec := dec.ExpiresAt - now.Unix()
		if remainingSec < int64(minDecisionTTL.Seconds()) {
			return false, false
		}
		ttl = time.Duration(remainingSec) * time.Second
		if ttl > maxDecisionTTL {
			ttl = maxDecisionTTL
			dec.ExpiresAt = now.Add(ttl).Unix()
		}
	}
	if err := dec.Validate(now); err != nil {
		return false, false
	}

	var payloadStr string
	var ttlSec int
	if ds.redis.Enabled() {
		if payload, err := json.Marshal(dec); err == nil {
			payloadStr = string(payload)
			ttlSec = max(int(ttl.Seconds()), int(minDecisionTTL.Seconds()))
		}
	}

	ck := decisionCacheKey(dec.Scope, dec.Value)
	ds.caches.mu.Lock()
	if payloadStr != "" {
		if !ds.redis.TrySetEXAsync(ds.redisKey(dec.Scope, dec.Value), payloadStr, ttlSec) {
			ds.caches.droppedWrites.Add(1)
			mirrorDropped = true
		}
	}
	entry := cachedDecision{
		decision:      dec,
		refreshAfter:  now.Add(ds.cacheSyncTT).UnixMilli(),
		localWriteAt:  now.UnixNano(),
		mirrorDropped: mirrorDropped,
	}
	ds.caches.posCache.Add(ck, entry)
	ds.caches.negCache.Remove(ck)
	ds.caches.mu.Unlock()
	return true, mirrorDropped
}

// Lookup checks candidate (scope, value) keys in strict priority order. Higher-priority uncached
// keys are resolved before returning a lower-priority cached match, in-flight MGet responses never
// overwrite fresher local publishes, and Valkey outages trigger a 1s fast-fail cooldown so hot-path
// requests never stall for 5ms per request inside Envoy's 50ms budget.
func (ds *DecisionStore) Lookup(keys []DecisionKey, now time.Time) (ActiveDecision, bool) {
	dec, ok, _, _ := ds.lookupWithExtra(keys, now, "")
	return dec, ok
}

// lookupWithExtra resolves DecisionStore keys and optionally piggybacks one isolated extra Valkey
// key (such as passive canary IP taint) onto the same single MGet round-trip without mixing the
// extra key into DecisionStore's LRU or ActiveDecision precedence.
func (ds *DecisionStore) lookupWithExtra(keys []DecisionKey, now time.Time, extraRedisKey string) (ActiveDecision, bool, string, bool) {
	if ds == nil || (len(keys) == 0 && extraRedisKey == "") {
		return ActiveDecision{}, false, "", false
	}
	nowUnix := now.Unix()
	nowMs := now.UnixMilli()
	lookupStartNs := now.UnixNano()
	redisAllowed := ds.redis.Enabled() && nowMs >= ds.caches.redisBackoffUntil.Load()
	fetchExtra := redisAllowed && extraRedisKey != ""

	type candidate struct {
		key      DecisionKey
		cacheKey string
		redisKey string
		fallback *ActiveDecision
	}
	var toFetch []candidate
	var fallbackHit *ActiveDecision
	fallbackIdx := len(keys)

	ds.caches.mu.Lock()
	for idx, k := range keys {
		val := strings.TrimSpace(k.Value)
		if val == "" {
			continue
		}
		ck := decisionCacheKey(k.Scope, val)
		if entry, ok := ds.caches.posCache.Get(ck); ok {
			if entry.decision.ExpiresAt > nowUnix {
				if !redisAllowed || entry.refreshAfter > nowMs {
					// Fresh positive hit: return immediately when no higher-priority decision key
					// needs fetching; taint-only lookups run via lookupCanaryIPTaintRemote so their
					// backoff stays isolated from DecisionStore.
					if len(toFetch) == 0 {
						ds.caches.mu.Unlock()
						return entry.decision, true, "", false
					}
					d := entry.decision
					fallbackHit = &d
					fallbackIdx = idx
					break
				}
				// Positive entry is due for a Redis refresh; keep it as fail-open fallback.
				d := entry.decision
				toFetch = append(toFetch, candidate{
					key:      DecisionKey{Scope: k.Scope, Value: val},
					cacheKey: ck,
					redisKey: ds.redisKey(k.Scope, val),
					fallback: &d,
				})
				continue
			}
			ds.caches.posCache.Remove(ck)
		}
		if redisAllowed {
			if expMs, negOK := ds.caches.negCache.Get(ck); negOK {
				if expMs > nowMs {
					continue
				}
				ds.caches.negCache.Remove(ck)
			}
			toFetch = append(toFetch, candidate{
				key:      DecisionKey{Scope: k.Scope, Value: val},
				cacheKey: ck,
				redisKey: ds.redisKey(k.Scope, val),
			})
		}
	}
	ds.caches.mu.Unlock()

	if len(toFetch) == 0 {
		if fallbackHit != nil {
			return *fallbackHit, true, "", false
		}
		return ActiveDecision{}, false, "", false
	}

	redisKeys := make([]string, 0, len(toFetch)+1)
	for _, c := range toFetch {
		redisKeys = append(redisKeys, c.redisKey)
	}
	if fetchExtra {
		redisKeys = append(redisKeys, extraRedisKey)
	}
	vals := ds.redis.MGet(redisKeys)
	if vals == nil {
		// Trip fast-fail cooldown so an unavailable Valkey never adds 5ms to every request.
		ds.caches.redisBackoffUntil.Store(now.Add(ds.backoffTTL).UnixMilli())
		for _, c := range toFetch {
			if c.fallback != nil {
				return *c.fallback, true, "", false
			}
		}
		if fallbackHit != nil {
			return *fallbackHit, true, "", false
		}
		return ActiveDecision{}, false, "", false
	}

	extraVal := ""
	if fetchExtra {
		extraVal = vals[extraRedisKey]
	}

	refreshMs := now.Add(ds.cacheSyncTT).UnixMilli()
	var matched ActiveDecision
	found := false

	if len(toFetch) > 0 {
		ds.caches.mu.Lock()
		for _, c := range toFetch {
			// Never let an in-flight MGet overwrite a fresher local Publish that landed concurrently.
			if cur, ok := ds.caches.posCache.Get(c.cacheKey); ok && cur.localWriteAt >= lookupStartNs && cur.decision.ExpiresAt > nowUnix {
				if !found {
					matched = cur.decision
					found = true
				}
				continue
			}
			raw, ok := vals[c.redisKey]
			if !ok || raw == "" {
				// Retain ONLY entries whose async Valkey write was actually dropped on queue saturation;
				// decisions that mirrored cleanly follow Valkey deletions/revocations within the 5s refresh.
				if cur, hasCur := ds.caches.posCache.Get(c.cacheKey); hasCur && cur.mirrorDropped && cur.decision.ExpiresAt > nowUnix {
					cur.refreshAfter = refreshMs
					ds.caches.posCache.Add(c.cacheKey, cur)
					if !found {
						matched = cur.decision
						found = true
					}
					continue
				}
				ds.caches.posCache.Remove(c.cacheKey)
				ds.caches.negCache.Add(c.cacheKey, refreshMs)
				continue
			}
			var dec ActiveDecision
			if err := json.Unmarshal([]byte(raw), &dec); err != nil {
				ds.caches.posCache.Remove(c.cacheKey)
				ds.caches.negCache.Add(c.cacheKey, refreshMs)
				continue
			}
			// Enforce key-to-payload binding so a tampered/corrupted value cannot redirect scopes.
			if dec.Scope != c.key.Scope || dec.Value != c.key.Value || dec.Validate(now) != nil {
				ds.caches.posCache.Remove(c.cacheKey)
				ds.caches.negCache.Add(c.cacheKey, refreshMs)
				continue
			}
			ds.caches.posCache.Add(c.cacheKey, cachedDecision{
				decision:      dec,
				refreshAfter:  refreshMs,
				localWriteAt:  0,
				mirrorDropped: false,
			})
			ds.caches.negCache.Remove(c.cacheKey)
			if !found {
				matched = dec
				found = true
			}
		}
		ds.caches.mu.Unlock()
	}

	if found {
		return matched, true, extraVal, fetchExtra
	}
	if fallbackHit != nil && fallbackIdx < len(keys) {
		return *fallbackHit, true, extraVal, fetchExtra
	}
	return ActiveDecision{}, false, extraVal, fetchExtra
}

// Count returns the number of currently cached positive decisions (for stats/tests).
func (ds *DecisionStore) Count() int {
	if ds == nil {
		return 0
	}
	ds.caches.mu.Lock()
	defer ds.caches.mu.Unlock()
	return ds.caches.posCache.Len()
}

// DroppedWrites returns the count of async Valkey mirror writes dropped due to queue saturation.
func (ds *DecisionStore) DroppedWrites() int64 {
	if ds == nil {
		return 0
	}
	return ds.caches.droppedWrites.Load()
}

// DecisionBusStage enforces canonical CrowdSec-style ActiveDecisions propagated across replicas
// via Valkey/Redis or published by the async LLM evaluator / out-of-band forensics pipeline.
// Decision-derived shadowing stays strictly request-scoped (via rc.ActiveDecision) so expired
// decisions stop immediately without renewing legacy 30-minute sliding shadow markers.
type DecisionBusStage struct {
	srv    *Server
	waster *TokenWasterStage
}

func (s *DecisionBusStage) Name() string { return "decision_bus" }

func (s *DecisionBusStage) OnRequestHeaders(rc *RequestContext) Decision {
	if s.srv.decisions == nil {
		return Decision{Kind: DecisionContinue}
	}
	var keys [4]DecisionKey
	n := 0
	if rc.SessionHash != "" {
		keys[n] = DecisionKey{Scope: ScopeSession, Value: rc.SessionHash}
		n++
	}
	var ipHash string
	var exactIPHash string
	if ip := s.srv.clientIPForContext(rc); ip != "" {
		exactIPHash = s.srv.HashExactIPForDecision(ip)
		if exactIPHash != "" {
			keys[n] = DecisionKey{Scope: ScopeIP, Value: exactIPHash}
			n++
		}
		ipHash = s.srv.HashIPForDecision(ip)
		if ipHash != "" && ipHash != exactIPHash &&
			!actorIPMatchesAllowlist(ip, s.srv.scannerAllowlistCIDRs, true) {
			keys[n] = DecisionKey{Scope: ScopeIP, Value: ipHash}
			n++
		}
	}
	ja4 := s.srv.authoritativeJA4(rc)
	ja4Hash := ""
	if ja4 != "" {
		ja4Hash = s.srv.HashJA4ForDecision(ja4)
		keys[n] = DecisionKey{Scope: ScopeJA4, Value: ja4Hash}
		n++
	}
	if n == 0 {
		return Decision{Kind: DecisionContinue}
	}

	now := time.Now()
	extraTaintKey := ""
	swarmJA4Hash := ""
	if ipHash != "" && rc.KYABodySHA256 == "" {
		if swarmJA4 := s.srv.attestedSwarmJA4(rc); swarmJA4 != "" {
			swarmJA4Hash = s.srv.HashJA4ForDecision(swarmJA4)
		}
		s.srv.recordSwarmBreadth(rc, ipHash, swarmJA4Hash, now)
		reason, enforced, hit, needRemote := s.srv.lookupCanaryIPTaintLocal(ipHash, now)
		if hit {
			s.srv.recordCanaryIPTaintMatch(rc, reason, enforced)
		}
		if needRemote && (s.srv.canaryIPTaint == nil || now.UnixMilli() >= s.srv.canaryIPTaint.remoteBackoffUntil.Load()) {
			extraTaintKey = s.srv.redisKey("canary_ip:" + ipHash)
		}
	}

	dec, ok, extraVal, extraFetched := s.srv.decisions.lookupWithExtra(keys[:n], now, extraTaintKey)
	if extraFetched && ipHash != "" {
		s.srv.hydrateCanaryIPTaint(rc, ipHash, extraVal, now)
	} else if extraTaintKey != "" && ipHash != "" {
		// All decision keys hit fresh local caches (or DecisionStore was in backoff); run the
		// taint-only lookup with its isolated backoff so taint timeouts never pause DecisionStore.
		s.srv.lookupCanaryIPTaintRemote(rc, ipHash, now)
	}
	if ipHash != "" && swarmJA4Hash != "" && rc.KYABodySHA256 == "" {
		s.srv.checkJA4SecondToolCascade(rc, swarmJA4Hash, ipHash, now)
	}
	if !ok && s.srv.ja4Campaign != nil && swarmJA4Hash != "" && ipHash != "" && rc.KYABodySHA256 == "" {
		campDec, exemptReg, campOK := s.srv.ja4Campaign.LookupActive(swarmJA4Hash, ipHash, s.srv.mode, now)
		if campOK {
			if exemptReg || rc.MonitorVerified || s.srv.isAuthorizedScanner(rc) {
				s.srv.incJA4CampaignRegularExemption()
				s.srv.logTelemetry(
					rc,
					"ja4_campaign_regular_exempted",
					slog.String("defense.ja4_hash", swarmJA4Hash),
				)
				return Decision{Kind: DecisionContinue}
			}
			dec = campDec
			ok = true
		}
	}
	if !ok {
		return Decision{Kind: DecisionContinue}
	}
	rc.ActiveDecision = &dec
	if dec.ActorType != "" && rc.Actor.Class != ActorAIAgent {
		if rc.Actor.AdvisoryOnly {
			rc.Actor = ActorVerdict{
				Class:      dec.ActorType,
				Confidence: 0.90,
				Evidence:   evDecisionOverride,
			}
		} else {
			rc.Actor.Class = dec.ActorType
		}
	}
	s.srv.logTelemetry(
		rc,
		"decision_bus_matched",
		slog.String("decision.scope", string(dec.Scope)),
		slog.String("decision.action", string(dec.Action)),
		slog.String("decision.source", dec.Source),
		slog.String("decision.reason", dec.Reason),
	)

	if !rc.Mode.keepsFromOrigin() || dec.Action == ActionObserve {
		return Decision{Kind: DecisionContinue}
	}

	// Only count enforcement when active shadow/labyrinth/block handling actually engages.
	if dec.Action == ActionLabyrinth && rc.Method == http.MethodGet && !rc.IsProtected && (rc.Mode == ModeBlock || s.waster != nil) {
		if rc.Mode == ModeBlock {
			s.srv.incDecisionEnforced()
			s.srv.recordActorClass(rc.Actor.Class)
			return s.srv.blockDecision(rc, "decision_bus:"+dec.Source, cmp.Or(dec.Reason, "decision_bus_labyrinth_blocked"))
		}
		// Let TokenWasterStage / NearMissGateStage handle their configured paths directly so
		// handshake manifests, html_autoindex children, and canary hit bookkeeping stay coherent.
		if s.waster.isRegisteredPath(rc.Path) {
			s.srv.incDecisionEnforced()
			return Decision{Kind: DecisionContinue}
		}
		if _, isGate := s.srv.nearMissGateByPath[rc.Path]; isGate {
			s.srv.incDecisionEnforced()
			return Decision{Kind: DecisionContinue}
		}
		if s.srv.isSyntheticAuthPath(rc.Path) || s.srv.handlesSyntheticGraphQL(rc) || s.srv.handlesSyntheticMCP(rc) || s.srv.handlesSyntheticCloud(rc) || s.srv.handlesIntentProbe(rc) {
			return Decision{Kind: DecisionContinue}
		}
		s.srv.incDecisionEnforced()
		return s.waster.serveLabyrinth(rc, s.waster.fallback, "decision_bus:"+dec.Source)
	}
	if dec.Action == ActionShadow || dec.Action == ActionLabyrinth {
		// Downstream ShadowRouterStage enforces rc.DecisionRequiresShadow() without extending legacy
		// 30-minute sliding shadow markers past dec.ExpiresAt.
		s.srv.incDecisionEnforced()
	}
	return Decision{Kind: DecisionContinue}
}
