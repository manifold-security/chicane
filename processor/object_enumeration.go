package processor

import (
	"hash/fnv"
	"log/slog"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	numObjectEnumShards       = 64
	maxTrackedObjectEnumKeys  = 8_192
	maxObjectEnumKeysPerShard = maxTrackedObjectEnumKeys / numObjectEnumShards
	objectEnumEvictSample     = 8
	defaultObjectEnumMinIDs   = 25
	minObjectEnumMinIDs       = 5
	maxObjectEnumMinIDs       = 1000
	defaultObjectEnumWindow   = 60
	minObjectEnumWindowSec    = 10
	maxObjectEnumWindowSec    = 3600
	defaultObjectEnumTTLSec   = 900
	maxObjectEnumPathPrefixes = 32
	objectEnumHourSec         = 3600
	objectEnumSpareIDs        = 4 // IDs kept above the limit, so a bucket always holds the latest ones
)

// ObjectEnumerationConfig configures live 200-OK object/IDOR enumeration detection on real API
// endpoints (e.g. GET /api/v1/invoices/1001, 1002, ...). Legitimate static assets, KYA-verified
// agents, synthetic monitors, and allowlisted scanners are always exempt.
type ObjectEnumerationConfig struct {
	Enabled        bool     `json:"enabled"`
	Action         string   `json:"action,omitempty"`           // "observe" (default), "shadow" (writes only), "labyrinth" (GET diversion), or "phantom" (full cutoff)
	MinDistinctIDs int      `json:"min_distinct_ids,omitempty"` // default 25, range [5, 1000]
	WindowSeconds  int      `json:"window_seconds,omitempty"`   // default 60, range [10, 3600]
	TTLSeconds     int      `json:"ttl_seconds,omitempty"`      // default 900, range [60, 86400]
	PathPrefixes   []string `json:"path_prefixes,omitempty"`    // optional segment-safe prefixes; defaults to routing.api_prefixes if set
	ExemptPrefixes []string `json:"exempt_prefixes,omitempty"`  // optional segment-safe prefixes to skip

	// CredentialIDsPerHour also counts distinct IDs per credential over an hour, which catches a
	// stolen token that reads too slowly for window_seconds. Off when omitted, range [5, 1000].
	CredentialIDsPerHour int `json:"credential_ids_per_hour,omitempty"`
}

func (c ObjectEnumerationConfig) isConfigured() bool {
	return c.Enabled || c.Action != "" || c.MinDistinctIDs != 0 || c.WindowSeconds != 0 ||
		c.TTLSeconds != 0 || c.CredentialIDsPerHour != 0 || len(c.PathPrefixes) > 0 || len(c.ExemptPrefixes) > 0
}

func (c ObjectEnumerationConfig) effectiveAction() DecisionAction {
	switch strings.ToLower(strings.TrimSpace(c.Action)) {
	case string(ActionShadow):
		return ActionShadow
	case string(ActionLabyrinth):
		return ActionLabyrinth
	case string(ActionPhantom):
		return ActionPhantom
	default:
		return ActionObserve
	}
}

func (c ObjectEnumerationConfig) effectiveMinDistinctIDs() int {
	if c.MinDistinctIDs > 0 {
		return c.MinDistinctIDs
	}
	return defaultObjectEnumMinIDs
}

func (c ObjectEnumerationConfig) effectiveWindow() time.Duration {
	if c.WindowSeconds > 0 {
		return time.Duration(c.WindowSeconds) * time.Second
	}
	return defaultObjectEnumWindow * time.Second
}

func (c ObjectEnumerationConfig) effectiveTTL() time.Duration {
	if c.TTLSeconds > 0 {
		return time.Duration(c.TTLSeconds) * time.Second
	}
	return defaultObjectEnumTTLSec * time.Second
}

type objectEnumBucket struct {
	seen            map[uint64]int64 // idHash -> lastSeenMs
	lastMs          int64
	cooldownUntilMs int64
}

type objectEnumShard struct {
	mu      sync.Mutex
	buckets map[string]*objectEnumBucket
}

// objectEnumTracker counts distinct 200-OK resource IDs per (actor, normalized path template)
// inside a rolling window using lock-striped, zero-goroutine bounded maps.
type objectEnumTracker struct {
	shards         [numObjectEnumShards]objectEnumShard
	minDistinctIDs int
	windowMs       int64
	cooldownMs     int64
	pathPrefixes   []string
	exemptPrefixes []string
}

func newObjectEnumTracker(cfg ObjectEnumerationConfig, apiPrefixes []string) *objectEnumTracker {
	prefixes := cfg.PathPrefixes
	if len(prefixes) == 0 && len(apiPrefixes) > 0 {
		prefixes = apiPrefixes
	}
	windowMs := cfg.effectiveWindow().Milliseconds()
	cooldownMs := windowMs
	if ttlMs := cfg.effectiveTTL().Milliseconds(); ttlMs > 0 && ttlMs < cooldownMs {
		cooldownMs = ttlMs
	}
	t := &objectEnumTracker{
		minDistinctIDs: cfg.effectiveMinDistinctIDs(),
		windowMs:       windowMs,
		cooldownMs:     cooldownMs,
		pathPrefixes:   normalizePrefixList(prefixes),
		exemptPrefixes: normalizePrefixList(cfg.ExemptPrefixes),
	}
	for i := range t.shards {
		t.shards[i].buckets = make(map[string]*objectEnumBucket)
	}
	return t
}

// newHourlyEnumTracker counts per credential over an hour instead of window_seconds.
// Returns nil, which records nothing, when credential_ids_per_hour is not set.
// Counts live in this replica's memory. hourlyEnumMirror adds them up over replicas when Valkey is configured.
func newHourlyEnumTracker(cfg ObjectEnumerationConfig, apiPrefixes []string) *objectEnumTracker {
	if cfg.CredentialIDsPerHour == 0 {
		return nil
	}

	cfg.MinDistinctIDs = cfg.CredentialIDsPerHour
	cfg.WindowSeconds = objectEnumHourSec

	return newObjectEnumTracker(cfg, apiPrefixes)
}

func normalizePrefixList(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		norm, _ := normalizePath(trimmed)
		if norm == "" {
			continue
		}
		out = append(out, norm)
	}
	return out
}

func matchesAnySegmentPrefix(normPath string, prefixes []string) bool {
	for _, pfx := range prefixes {
		if pfx == "/" {
			return true
		}
		clean := strings.TrimRight(pfx, "/")
		if normPath == clean || strings.HasPrefix(normPath, clean+"/") {
			return true
		}
	}
	return false
}

func (t *objectEnumTracker) matchesPath(normPath string) bool {
	if len(t.exemptPrefixes) > 0 && matchesAnySegmentPrefix(normPath, t.exemptPrefixes) {
		return false
	}
	if len(t.pathPrefixes) > 0 && !matchesAnySegmentPrefix(normPath, t.pathPrefixes) {
		return false
	}
	return true
}

func (t *objectEnumTracker) shardFor(key string) *objectEnumShard {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return &t.shards[h.Sum32()%numObjectEnumShards]
}

// fewestReads picks the entry to drop from a full table: the one with the fewest reads among a few
// random ones. A client can send a new made-up token with every request to a public route. Those
// have one read each, so they replace each other and not a token that keeps reading.
func fewestReads[V any](table map[string]V, reads func(V) int) string {
	var victim string
	fewest, sampled := math.MaxInt, 0
	for key, v := range table { // starts at a random entry
		if n := reads(v); n < fewest {
			victim, fewest = key, n
		}

		sampled++
		if sampled == objectEnumEvictSample {
			break
		}
	}

	return victim
}

// record adds idHash to the rolling window for (actorKey, tmpl) and reports whether the bucket
// newly crossed minDistinctIDs outside its cooldown window.
func (t *objectEnumTracker) record(actorKey, tmpl string, idHash uint64, nowMs int64) (fired bool, distinctCount int) {
	if t == nil || actorKey == "" || tmpl == "" {
		return false, 0
	}
	key := actorKey + "\x00" + tmpl
	sh := t.shardFor(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()

	cutoff := nowMs - t.windowMs
	b, ok := sh.buckets[key]
	if !ok {
		if len(sh.buckets) >= maxObjectEnumKeysPerShard {
			delete(sh.buckets, fewestReads(sh.buckets, func(b *objectEnumBucket) int {
				if b.lastMs < cutoff {
					return 0
				}

				return len(b.seen)
			}))
		}
		b = &objectEnumBucket{
			seen: make(map[uint64]int64, min(t.minDistinctIDs+4, 32)),
		}
		sh.buckets[key] = b
	}
	b.lastMs = nowMs
	for k, ts := range b.seen {
		if ts < cutoff {
			delete(b.seen, k)
		}
	}
	// Cap resident IDs per bucket at minDistinctIDs+4 by evicting the least recently seen entry
	// when full so sustained enumeration always tracks the latest distinct IDs in the rolling window.
	maxBucketIDs := t.minDistinctIDs + 4
	if _, exists := b.seen[idHash]; !exists && len(b.seen) >= maxBucketIDs {
		var oldestKey uint64
		var oldestTS int64
		first := true
		for k, ts := range b.seen {
			if first || ts < oldestTS {
				oldestKey = k
				oldestTS = ts
				first = false
			}
		}
		if !first {
			delete(b.seen, oldestKey)
		}
	}
	b.seen[idHash] = nowMs
	distinctCount = len(b.seen)
	if distinctCount >= t.minDistinctIDs && nowMs >= b.cooldownUntilMs {
		b.cooldownUntilMs = nowMs + t.cooldownMs
		return true, distinctCount
	}
	return false, distinctCount
}

// extractObjectEnumTemplate normalizes resource-ID path segments to "{id}" and returns the
// bounded template plus an FNV-1a 64-bit digest of the extracted ID tuple.
// Requires depth >= 2, at least one non-ID leading segment, and at least one ID segment.
func extractObjectEnumTemplate(normPath string) (tmpl string, idHash uint64, ok bool) {
	trimmed := strings.Trim(normPath, "/")
	if trimmed == "" {
		return "", 0, false
	}
	parts := strings.Split(trimmed, "/")
	if len(parts) < 2 || len(parts) > 16 {
		return "", 0, false
	}
	var (
		hasID      bool
		hasLiteral bool
		idHasher   = fnv.New64a()
		outParts   = make([]string, len(parts))
	)
	for i, seg := range parts {
		if seg == "" {
			return "", 0, false
		}
		// Never treat segment 0 (collection root) or API version tags (v1, v2) as resource IDs.
		if i > 0 && !isAPIVersionSegment(seg) && isObjectIDSegment(seg, i < len(parts)-1) {
			hasID = true
			outParts[i] = "{id}"
			_, _ = idHasher.Write([]byte(seg))
			_, _ = idHasher.Write([]byte{0})
		} else {
			hasLiteral = true
			outParts[i] = seg
		}
	}
	if !hasID || !hasLiteral {
		return "", 0, false
	}
	return "/" + strings.Join(outParts, "/"), idHasher.Sum64(), true
}

func isASCIILetter(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isObjectIDSegment(seg string, hasFollowing bool) bool {
	n := len(seg)
	if n == 0 || n > 64 {
		return false
	}
	// 1. Pure ASCII digits (1..24 chars), skipping 4-digit year segments (1900..2099) when
	// followed by further path segments (e.g. /blog/2026/12/post-slug).
	allDigits := true
	for i := range n {
		if seg[i] < '0' || seg[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		if n > 24 {
			return false
		}
		if hasFollowing && n == 4 && ((seg[0] == '1' && seg[1] == '9') || (seg[0] == '2' && seg[1] == '0')) {
			return false
		}
		return true
	}
	// 2. Canonical hyphenated UUID (8-4-4-4-12).
	if n == 36 && seg[8] == '-' && seg[13] == '-' && seg[18] == '-' && seg[23] == '-' {
		hexOK := true
		for i := range n {
			if i == 8 || i == 13 || i == 18 || i == 23 {
				continue
			}
			if !isHexByte(seg[i]) {
				hexOK = false
				break
			}
		}
		if hexOK {
			return true
		}
	}
	// 3. Long pure hex IDs (16..64 chars, e.g. Mongo ObjectID 24-hex, SHA prefixes).
	if n >= 16 {
		allHex := true
		for i := range n {
			if !isHexByte(seg[i]) {
				allHex = false
				break
			}
		}
		if allHex {
			return true
		}
	}
	// 4. Prefixed opaque IDs (<2..8 letters>[_-]<>=6 alnum with >=1 digit>, e.g. inv_8f3a92c1, ord-998812).
	if sep := strings.IndexAny(seg, "_-"); sep >= 2 && sep <= 8 && n-sep-1 >= 6 {
		prefixOK := true
		for i := range sep {
			if !isASCIILetter(seg[i]) {
				prefixOK = false
				break
			}
		}
		if prefixOK {
			suffixOK := true
			hasDigit := false
			for i := sep + 1; i < n; i++ {
				c := seg[i]
				if c >= '0' && c <= '9' {
					hasDigit = true
				} else if !isASCIILetter(c) {
					suffixOK = false
					break
				}
			}
			if suffixOK && hasDigit {
				return true
			}
		}
	}
	// 5. Opaque mixed alphanumeric IDs (12..64 chars, e.g. ULIDs / base62 tokens) with both
	// letters and digits (rejects natural English words and kebab-case slugs).
	if n >= 12 {
		hasDigit := false
		hasLetter := false
		allAlnum := true
		for i := range n {
			c := seg[i]
			switch {
			case c >= '0' && c <= '9':
				hasDigit = true
			case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
				hasLetter = true
			default:
				allAlnum = false
			}
		}
		if allAlnum && hasDigit && hasLetter {
			return true
		}
	}
	return false
}

// evaluateObjectEnumerationResponse inspects 2xx GET responses on real routes for rapid
// distinct-object enumeration (IDOR scraping) and emits signals or publishes scoped quarantine
// decisions according to policy.object_enumeration.
func (s *Server) evaluateObjectEnumerationResponse(rc *RequestContext, statusCode int, now time.Time) {
	if s == nil || s.objectEnum == nil || rc == nil {
		return
	}
	if rc.IsStatic || rc.DeceptionResponse || rc.ShadowRouted || rc.PhantomRouted {
		return
	}
	if rc.KYAVerified || rc.MonitorBypassed || rc.ScannerAllowlisted {
		return
	}
	if rc.Method != http.MethodGet || statusCode != http.StatusOK || isCrossOriginRequest(rc) {
		return
	}
	if !s.objectEnum.matchesPath(rc.Path) {
		return
	}
	tmpl, idHash, ok := extractObjectEnumTemplate(rc.Path)
	if !ok {
		return
	}
	nowMs := now.UnixMilli()
	var (
		sessFired bool
		sessCount int
		credFired bool
		credCount int
		window    = s.objectEnum.windowMs
	)
	if rc.SessionHash != "" {
		sessFired, sessCount = s.objectEnum.record("s:"+rc.SessionHash, tmpl, idHash, nowMs)
	}
	if rc.CredentialHash != "" {
		credFired, credCount = s.objectEnum.record("c:"+rc.CredentialHash, tmpl, idHash, nowMs)

		// Both windows see every read, so a token that slows down is still counted from its first one.
		if fired, count := s.recordHourlyRead(rc, tmpl, idHash, nowMs); fired {
			credFired, credCount = true, count
			window = s.objectEnumHourly.windowMs
		}
	}
	if !sessFired && !credFired {
		return
	}
	distinct := 0
	if sessFired {
		distinct = max(distinct, sessCount)
	}
	if credFired {
		distinct = max(distinct, credCount)
	}
	rc.ObjectEnumerationFlagged = true
	rc.ObjectEnumerationCount = distinct
	s.metrics.incSignal("object_enumeration")

	enforcedAction := ActionObserve
	// Keep automatic session containment restricted strictly to cookie-bound sessions so
	// unrelated clients behind a shared NAT IP+UA can never combine to quarantine peers.
	// Cookieless fallback keys emit observation telemetry only.
	if sessFired && rc.SessionCookieBound && rc.SessionHash != "" {
		enforcedAction = s.enforceEnum(ScopeSession, rc.SessionHash, rc.Mode, rc.Actor.Class, now)
	}
	// Credential-scoped containment fires ONLY when the credential itself crossed min_distinct_ids,
	// preventing shared NAT peers from tainting an innocent credential.
	if credFired && rc.CredentialHash != "" {
		if action := s.enforceEnum(ScopeCredential, rc.CredentialHash, rc.Mode, rc.Actor.Class, now); action != ActionObserve {
			enforcedAction = action
		}
	}

	scope := "session"
	switch {
	case sessFired && credFired:
		scope = "session_and_credential"
	case credFired:
		scope = "credential"
	}
	s.logEnumeration(rc, s.enumTemplateHash(tmpl), distinct, window/time.Second.Milliseconds(), scope, enforcedAction)
}

// enforceEnum applies the policy's action to one session or credential and returns what took effect.
func (s *Server) enforceEnum(scope DecisionScope, value string, mode Mode, class ActorClass, now time.Time) DecisionAction {
	cfg := s.pol.ObjectEnumeration
	action := cfg.effectiveAction()
	if !mode.keepsFromOrigin() || action == ActionObserve {
		return ActionObserve
	}
	if action == ActionPhantom && !s.pol.PhantomOrigin.Enabled {
		action = ActionShadow
	}

	ttl := cfg.effectiveTTL()
	expUnix := now.Add(ttl).Unix()
	if now.Nanosecond() > 0 && ttl < maxDecisionTTL {
		expUnix++
	}

	published, _ := s.decisions.PublishPreservingPhantom(ActiveDecision{
		Scope:     scope,
		Value:     value,
		Action:    action,
		ActorType: class,
		Reason:    "object_enumeration",
		Source:    "object_enumeration",
		ExpiresAt: expUnix,
	}, now)
	if !published {
		return ActionObserve
	}

	return action
}

// enumTemplateHash hashes the inferred path template with policy salt so unrecognized path segments
// (e.g. account slugs or email addresses) are never emitted in plaintext to logs or decision records.
func (s *Server) enumTemplateHash(tmpl string) string {
	return s.hmacTag("objenum:tmpl", tmpl)[:16]
}

func (s *Server) logEnumeration(rc *RequestContext, tmplHash string, distinct int, windowSec int64, scope string, action DecisionAction) {
	s.logTelemetry(
		rc,
		"object_enumeration_detected",
		slog.String("defense.enum_template_hash", tmplHash),
		slog.Int("defense.enum_distinct_ids", distinct),
		slog.Int64("defense.enum_window_seconds", windowSec),
		slog.String("defense.enum_scope", scope),
		slog.String("defense.enum_action", string(action)),
	)
}
