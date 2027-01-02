package processor

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"github.com/hashicorp/golang-lru/v2/simplelru"
)

const (
	numAttackWaveShards                 = 64
	maxTrackedAttackWaveKeys            = 8_192
	maxAttackWaveSamplesPerBucket       = 24
	maxAttackWaveSampleKeyLen           = 160
	attackWaveWindowMs                  = 60_000
	attackWaveAlertCooldownMs           = 60_000
	attackWaveSessionThreshold          = 8
	attackWaveIPThreshold               = 15
	attackWaveTaintTTL                  = 10 * time.Minute
	maxLabyrinth404PromotionsPerSession = 12
)

var (
	suspiciousScannerSegments = map[string]struct{}{
		".git": {}, ".svn": {}, ".hg": {}, ".bzr": {}, ".aws": {}, ".ssh": {},
		".docker": {}, ".kube": {}, ".vscode": {}, "wp-admin": {}, "wp-includes": {},
		"wp-content": {}, "phpmyadmin": {}, "pma": {}, "adminer": {}, "actuator": {},
		"cgi-bin": {}, "server-status": {}, "server-info": {}, "jmx-console": {},
		"web-console": {}, "invoker": {},
	}

	suspiciousScannerFilenames = map[string]struct{}{
		".env": {}, ".ds_store": {}, ".htaccess": {}, ".htpasswd": {}, "web.config": {},
		"phpinfo.php": {}, "xmlrpc.php": {}, "wp-login.php": {}, "composer.lock": {},
		"id_rsa": {}, "authorized_keys": {}, "dockerfile": {}, "docker-compose.yml": {},
	}

	suspiciousScannerExtensions = map[string]struct{}{
		"php": {}, "php3": {}, "php4": {}, "php5": {}, "phtml": {},
		"jsp": {}, "jspx": {}, "asp": {}, "aspx": {}, "ashx": {}, "asmx": {},
		"asax": {}, "ascx": {}, "svc": {}, "cshtml": {}, "soap": {},
		"cgi": {}, "cfm": {},
		"env": {}, "bak": {}, "sql": {}, "dump": {}, "old": {}, "orig": {}, "swp": {},
		"save": {}, "enc": {}, "pem": {}, "key": {}, "pfx": {}, "p12": {},
		"sqlite": {}, "sqlite3": {}, "db": {}, "map": {}, "conf": {}, "ini": {}, "cfg": {},
	}

	exploitQueryKeywords = [...]string{
		"UNION ALL SELECT",
		"UNION SELECT",
		"INFORMATION_SCHEMA",
		"PG_SLEEP(",
		"WAITFOR DELAY",
		"SLEEP(",
		"DBMS_PIPE",
		"../",
		"/ETC/PASSWD",
	}

	stackedSQLWritePatterns = [...]string{
		"INSERT INTO ",
		"DELETE FROM ",
		"DROP TABLE ",
		"DROP DATABASE ",
		"DROP SCHEMA ",
		"ALTER TABLE ",
		"CREATE TABLE ",
		"CREATE TEMP TABLE ",
		"CREATE TEMPORARY TABLE ",
	}
)

type attackWaveBucket struct {
	samples            map[string]int64
	nextAlertAllowedMs int64
	hasAlertCooldown   bool
}

type attackWaveShard struct {
	mu         sync.Mutex
	buckets    *simplelru.LRU[string, *attackWaveBucket]
	promotions *simplelru.LRU[string, map[string]int64]
}

// attackWaveTracker counts distinct suspicious 404/exploit probes per cookie-bound session and
// per (IP, JA4) / IP within a rolling 60-second window using a lock-striped zero-goroutine LRU
// architecture and NAT/cross-origin safety rules.
type attackWaveTracker struct {
	shards [numAttackWaveShards]attackWaveShard
	mirror attackWaveMirror
}

func newAttackWaveTracker() *attackWaveTracker {
	return newAttackWaveTrackerWithMirror(nil)
}

func newAttackWaveTrackerWithMirror(mirror attackWaveMirror) *attackWaveTracker {
	t := &attackWaveTracker{mirror: mirror}
	basePerShard := maxTrackedAttackWaveKeys / numAttackWaveShards
	remPerShard := maxTrackedAttackWaveKeys % numAttackWaveShards
	for i := range t.shards {
		capForShard := basePerShard
		if i < remPerShard {
			capForShard++
		}
		lru, err := simplelru.NewLRU[string, *attackWaveBucket](max(capForShard, 1), nil)
		if err != nil {
			panic(fmt.Sprintf("newAttackWaveTracker: init shard %d: %v", i, err))
		}
		promoLRU, err := simplelru.NewLRU[string, map[string]int64](max(capForShard, 1), nil)
		if err != nil {
			panic(fmt.Sprintf("newAttackWaveTracker: init promo shard %d: %v", i, err))
		}
		t.shards[i].buckets = lru
		t.shards[i].promotions = promoLRU
	}
	return t
}

func (t *attackWaveTracker) DroppedMirrorWrites() int64 {
	if t == nil || t.mirror == nil {
		return 0
	}
	return t.mirror.DroppedWrites()
}

func (t *attackWaveTracker) Close() {
	if t == nil || t.mirror == nil {
		return
	}
	t.mirror.Close()
}

func (t *attackWaveTracker) recordSample(key, sample string, nowMs int64) int {
	sh := &t.shards[entityShardIdx(key)]
	cutoff := nowMs - attackWaveWindowMs

	sh.mu.Lock()
	defer sh.mu.Unlock()

	b, ok := sh.buckets.Get(key)
	if !ok {
		b = &attackWaveBucket{
			samples: make(map[string]int64, 4),
		}
		sh.buckets.Add(key, b)
	}
	for sKey, lastMs := range b.samples {
		if lastMs < cutoff {
			delete(b.samples, sKey)
		}
	}
	if prevMs, exists := b.samples[sample]; exists {
		if nowMs > prevMs {
			b.samples[sample] = nowMs
		}
		return len(b.samples)
	}
	if len(b.samples) >= maxAttackWaveSamplesPerBucket {
		var oldestKey string
		var oldestMs int64
		first := true
		for sKey, lastMs := range b.samples {
			if first || lastMs < oldestMs {
				oldestKey = sKey
				oldestMs = lastMs
				first = false
			}
		}
		if !first {
			delete(b.samples, oldestKey)
		}
	}
	b.samples[strings.Clone(sample)] = nowMs
	return len(b.samples)
}

func (t *attackWaveTracker) tryClaimAlert(key string, nowMs int64) bool {
	sh := &t.shards[entityShardIdx(key)]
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
	b.nextAlertAllowedMs = nowMs + attackWaveAlertCooldownMs
	return true
}

// canPromoteLabyrinth404 checks whether callerKey still has promotion capacity (or already
// promoted pathDigest) WITHOUT consuming a slot, so exhausted callers never receive synthetic
// 401/400 errors on fresh unpromoted 404 paths.
func (t *attackWaveTracker) canPromoteLabyrinth404(callerKey, pathDigest string, nowMs int64) bool {
	if t == nil || callerKey == "" || pathDigest == "" {
		return true
	}
	sh := &t.shards[entityShardIdx(callerKey)]
	cutoff := nowMs - attackWaveTaintTTL.Milliseconds()

	sh.mu.Lock()
	defer sh.mu.Unlock()

	promoted, ok := sh.promotions.Get(callerKey)
	if !ok {
		return true
	}
	active := 0
	for p, lastMs := range promoted {
		if lastMs < cutoff {
			delete(promoted, p)
			continue
		}
		if p == pathDigest {
			return true
		}
		active++
	}
	return active < maxLabyrinth404PromotionsPerSession
}

// allowLabyrinth404Promotion caps distinct 404->200 labyrinth promotions per caller bucket within
// attackWaveTaintTTL in a dedicated LRU isolated from attack-wave detection buckets. Callers must
// pass a fixed-size digest of the normalized path so unbounded request URLs are never retained.
func (t *attackWaveTracker) allowLabyrinth404Promotion(callerKey, pathDigest string, nowMs int64) bool {
	if t == nil || callerKey == "" || pathDigest == "" {
		return true
	}
	sh := &t.shards[entityShardIdx(callerKey)]
	cutoff := nowMs - attackWaveTaintTTL.Milliseconds()

	sh.mu.Lock()
	defer sh.mu.Unlock()

	promoted, ok := sh.promotions.Get(callerKey)
	if !ok {
		promoted = make(map[string]int64, 4)
		sh.promotions.Add(callerKey, promoted)
	}
	for p, lastMs := range promoted {
		if lastMs < cutoff {
			delete(promoted, p)
		}
	}
	if _, exists := promoted[pathDigest]; exists {
		promoted[pathDigest] = nowMs
		return true
	}
	if len(promoted) >= maxLabyrinth404PromotionsPerSession {
		return false
	}
	promoted[pathDigest] = nowMs
	return true
}

func isSuspiciousScannerMethod(method string) bool {
	switch method {
	case "PROPFIND", "TRACE", "TRACK", "SEARCH", "DEBUG", http.MethodConnect:
		return true
	default:
		return false
	}
}

func isAllHex(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if !isHexByte(s[i]) {
			return false
		}
	}
	return true
}

// isCalibrationProbePath reports whether lowPath (already lowercased) contains a mechanical
// soft-404 calibration segment such as "/ph4-<8..16hex>" or a framework baseline 404 probe
// segment ("zzz-nonexistent*", "nrsplt_baseline_404_check_*", etc.).
// Calibration paths count toward attack-wave 404 tracking while staying exempt from 404->200
// labyrinth promotion so auto-calibrating fuzzers lock onto genuine 404 baselines.
func isCalibrationProbePath(lowPath string) bool {
	lastSeg := ""
	for seg := range strings.SplitSeq(lowPath, "/") {
		if seg == "" {
			continue
		}
		lastSeg = seg
		stem, _, _ := strings.Cut(seg, ".")
		if strings.HasPrefix(stem, "ph4-") {
			rest := stem[len("ph4-"):]
			if len(rest) >= 8 && len(rest) <= 16 && isAllHex(rest) {
				return true
			}
		}
	}
	if lastSeg == "" || strings.HasPrefix(lowPath, "/.git/") {
		return false
	}
	lastStem, _, _ := strings.Cut(lastSeg, ".")
	for _, pref := range [...]string{
		"zzz-nonexistent",
		"zzz_nonexistent",
		"nrsplt_baseline_404_check_",
		"numasec_404_check_",
		"bs-nonexistent-",
		"ptai-ssrf-control-404",
	} {
		if strings.HasPrefix(lastStem, pref) {
			return true
		}
	}
	return false
}

func isSuspiciousScannerPath(normPath string) bool {
	if normPath == "" || normPath == "/" {
		return false
	}
	low := strings.ToLower(normPath)
	if isCalibrationProbePath(low) {
		return true
	}
	lastSeg := ""
	for seg := range strings.SplitSeq(low, "/") {
		if seg == "" {
			continue
		}
		lastSeg = seg
		if _, ok := suspiciousScannerSegments[seg]; ok {
			return true
		}
	}
	if lastSeg == "" {
		return false
	}
	if _, ok := suspiciousScannerFilenames[lastSeg]; ok {
		return true
	}
	if strings.HasPrefix(lastSeg, ".env.") {
		return true
	}
	if dot := strings.LastIndexByte(lastSeg, '.'); dot >= 0 && dot+1 < len(lastSeg) {
		ext := lastSeg[dot+1:]
		if _, ok := suspiciousScannerExtensions[ext]; ok {
			return true
		}
		if ext == "gz" || ext == "xz" || ext == "bz2" {
			stem := lastSeg[:dot]
			if innerDot := strings.LastIndexByte(stem, '.'); innerDot >= 0 && innerDot+1 < len(stem) {
				innerExt := stem[innerDot+1:]
				if innerExt == "sql" || innerExt == "tar" || innerExt == "dump" || innerExt == "bak" {
					return true
				}
			}
		}
	}
	return false
}

// evaluateStaticMapIngressBypass evaluates KYA signatures and CEL `allow` rules at request
// ingress for static-prefixed .map requests (which otherwise return on the static fast path) so
// freshness checks and request-time counters match normal header-stage semantics.
func (s *Server) evaluateStaticMapIngressBypass(rc *RequestContext) {
	if rc == nil || rc.BypassFurther || rc.KYAVerified {
		return
	}
	if s.kyaStage != nil && rc.Headers["x-kya-signature"] != "" {
		if dec := s.kyaStage.OnRequestHeaders(rc); dec.Kind == DecisionBypass {
			rc.BypassFurther = true
			return
		}
	}
	if s.scannerAllowlistStage != nil && s.scannerAllowlistStage.matchStaticIngress(rc) {
		rc.BypassFurther = true
		return
	}
	if s.celStage != nil && s.celStage.matchesAllow(rc) {
		rc.BypassFurther = true
	}
}

// tolerantQueryUnescape decodes valid %XX hex escapes and '+' spaces in a query string while
// preserving invalid '%' sequences literally so one malformed escape cannot disable exploit scans.
func tolerantQueryUnescape(query string) string {
	var b strings.Builder
	b.Grow(len(query))
	for i := 0; i < len(query); i++ {
		switch query[i] {
		case '+':
			b.WriteByte(' ')
		case '%':
			if i+2 < len(query) {
				hi, okHi := hexNibble(query[i+1])
				lo, okLo := hexNibble(query[i+2])
				if okHi && okLo {
					b.WriteByte((hi << 4) | lo)
					i += 2
					continue
				}
			}
			b.WriteByte('%')
		default:
			b.WriteByte(query[i])
		}
	}
	return b.String()
}

func valueHasCopyProgramSQL(upperVal string) bool {
	if !strings.Contains(upperVal, "COPY ") {
		return false
	}
	for _, kw := range []string{" FROM PROGRAM", " TO PROGRAM"} {
		idx := strings.Index(upperVal, kw)
		if idx < 0 {
			continue
		}
		after := idx + len(kw)
		if after == len(upperVal) {
			return true
		}
		switch upperVal[after] {
		case ' ', '\t', '\r', '\n', '\'', '"', '(', ';':
			return true
		}
	}
	return false
}

func valueHasStackedSQLWrite(upperVal string) (string, bool) {
	if valueHasCopyProgramSQL(upperVal) {
		return "COPY PROGRAM", true
	}
	_, afterSemi, hasSemi := strings.Cut(upperVal, ";")
	if !hasSemi {
		return "", false
	}
	for _, pat := range stackedSQLWritePatterns {
		if strings.Contains(afterSemi, pat) {
			return strings.TrimSpace(pat), true
		}
	}
	// Match stacked UPDATE <table> SET within the same parameter value after ';'.
	if _, rest, ok := strings.Cut(afterSemi, "UPDATE "); ok {
		if setIdx := strings.Index(rest, " SET "); setIdx > 0 && setIdx <= 64 {
			return "UPDATE SET", true
		}
	}
	return "", false
}

func rawQueryHasStackedSQLWrite(rawQuery string) (string, bool) {
	// Split raw parameters on '&' and '=' BEFORE unescaping so percent-encoded '&'/'=' inside a
	// parameter value cannot split one SQL payload into separate parameters.
	for param := range strings.SplitSeq(rawQuery, "&") {
		val := param
		if _, afterEq, ok := strings.Cut(param, "="); ok {
			val = afterEq
		}
		if len(val) < 6 {
			continue
		}
		if kw, ok := valueHasStackedSQLWrite(strings.ToUpper(val)); ok {
			return kw, true
		}
		if strings.ContainsAny(val, "%+") {
			if kw, ok := valueHasStackedSQLWrite(strings.ToUpper(tolerantQueryUnescape(val))); ok {
				return kw, true
			}
		}
	}
	return "", false
}

func rawQueryHasExploitProbe(rawPath string) (string, bool) {
	const maxInspectQuery = 4096
	_, query, hasQuery := strings.Cut(rawPath, "?")
	if !hasQuery || len(query) < 3 {
		return "", false
	}
	if len(query) > maxInspectQuery {
		query = query[:maxInspectQuery]
	}
	rawUpper := strings.ToUpper(query)
	decodedUpper := ""
	if strings.ContainsAny(query, "%+") {
		decodedUpper = strings.ToUpper(tolerantQueryUnescape(query))
	}
	for _, kw := range exploitQueryKeywords {
		if strings.Contains(rawUpper, kw) || (decodedUpper != "" && strings.Contains(decodedUpper, kw)) {
			return kw, true
		}
	}
	return rawQueryHasStackedSQLWrite(query)
}

func isAttackWaveCandidate(rc *RequestContext, statusCode int) (matchedQueryKW string, matched bool) {
	if rc == nil || rc.KYAVerified || rc.BypassFurther || (rc.ScannerAllowlisted && !rc.HasEnforcingActiveDecision()) {
		return "", false
	}
	// Cross-origin and metadata-ambiguous browser embeds stay strictly excluded so external pages
	// embedding <img src="/missing.php"> cannot inflate attack-wave buckets or taint visitor IPs.
	if isCrossOriginRequest(rc) || isMetadataAmbiguousBrowserGET(rc) {
		return "", false
	}
	if kw, hasProbe := rawQueryHasExploitProbe(rc.RawPath); hasProbe {
		if statusCode == http.StatusOK || (statusCode >= 400 && statusCode < 600) {
			return kw, true
		}
	}
	if statusCode < 400 || statusCode >= 500 {
		return "", false
	}
	if isSuspiciousScannerMethod(rc.Method) {
		return "", true
	}
	if statusCode != http.StatusNotFound {
		return "", false
	}
	if rc.SuspiciousPath || isSuspiciousScannerPath(rc.Path) {
		return "", true
	}
	return "", false
}

func (s *Server) recordAttackWaveOnResponse(rc *RequestContext, statusCode int, now time.Time) {
	if s.attackWave == nil || rc == nil {
		return
	}
	matchedQueryKW, ok := isAttackWaveCandidate(rc, statusCode)
	if !ok {
		return
	}

	sampleKey := rc.Method + " " + rc.Path
	if len(sampleKey) > maxAttackWaveSampleKeyLen {
		sampleKey = "h:" + s.hmacTag("aws", sampleKey)[:24]
	}
	if matchedQueryKW != "" {
		// Fingerprint strictly from normalized route + matched exploit keyword (never uninspected
		// tail bytes past the 4 KiB query scan cap) so padded retries deduplicate cleanly.
		sampleKey += "?" + matchedQueryKW
	}

	nowMs := now.UnixMilli()
	sessTriggered := false
	alertScope := ""
	if rc.SessionCookieBound && rc.SessionHash != "" {
		sessKey := "sess:" + rc.SessionHash
		sessCount := s.attackWave.recordSample(sessKey, sampleKey, nowMs)
		localHit := sessCount >= attackWaveSessionThreshold
		enqueued := false
		if s.attackWave.mirror != nil {
			enqueued = s.attackWave.mirror.EnqueueSample(attackWaveWriteOp{
				sessionHash:    rc.SessionHash,
				sampleKey:      s.hmacTag("aw:sample", sampleKey)[:24],
				nowMs:          nowMs,
				localTriggered: localHit,
				localCount:     sessCount,
				meta: attackWaveAlertMeta{
					mode:        rc.Mode,
					method:      rc.Method,
					sessionHash: rc.SessionHash,
					actorClass:  rc.Actor.Class,
				},
			})
		}
		if localHit {
			sessTriggered = true
			alertScope = "session"
			// When a healthy cross-replica Valkey mirror accepts the sample, let its async SET NX
			// claim deduplicate alerts cluster-wide (falling back to local cooldown via
			// onLocalFallback if the worker later drops/fails or sees sub-threshold remote count);
			// fall back immediately when Valkey is off, in backoff, or rejects enqueue.
			if !enqueued && s.attackWave.tryClaimAlert(sessKey, nowMs) {
				s.incAttackWaveAlert()
				s.logAttackWaveAlert(rc, "session", sessCount)
			}
		}
	}

	ipTriggered := false
	if ip := s.clientIPForContext(rc); ip != "" {
		if ipHash := s.HashIPForDecision(ip); ipHash != "" {
			bucketKey := "ip:" + ipHash
			scope := "ip"
			if ja4 := s.attestedSwarmJA4(rc); ja4 != "" {
				if ja4Hash := s.HashJA4ForDecision(ja4); ja4Hash != "" {
					bucketKey = "ij:" + ipHash + "|" + ja4Hash
					scope = "ip_ja4"
				}
			}
			ipCount := s.attackWave.recordSample(bucketKey, sampleKey, nowMs)
			if ipCount >= attackWaveIPThreshold {
				ipTriggered = true
				if alertScope == "" {
					alertScope = scope
				}
				if !sessTriggered && s.attackWave.tryClaimAlert(bucketKey, nowMs) {
					s.incAttackWaveAlert()
					s.logAttackWaveAlert(rc, scope, ipCount)
				}
			}
		}
	}

	if !sessTriggered && !ipTriggered {
		return
	}

	// Publish strictly observation-only IP taint so aggregate 404 waves emit operator telemetry
	// without supplying enforcement-eligible HasEnforcedCanaryIPTaint() to Cedar hold policies.
	s.publishCanaryIPTaint(rc, "attack_wave_observed:"+alertScope)

	// Security boundary:
	// - Cookieless IP+UA fallback buckets and aggregate IP/JA4 buckets stay alert/telemetry-only so
	//   NAT co-tenants or missing-IP gRPC requests can never have writes shadowed.
	// - Cookie-bound sessions that cross attackWaveSessionThreshold set AttackWaveTainted (unlocking
	//   404-only labyrinth decoys on subsequent 404s) without setting ReconConfirmed or write
	//   shadowing; only tripping an explicit decoy/labyrinth or replaying a minted canary token
	//   escalates to ReconConfirmed / ShadowRouterStage.
	if !sessTriggered {
		return
	}

	rc.AttackWaveFlagged = true
	rc.AttackWaveTainted = true
	if rc.Telemetry != nil {
		sh := rc.Shard
		if sh == nil && rc.SessionHash != "" {
			sh = s.shardFor(rc.SessionHash)
		}
		if sh != nil {
			sh.mu.Lock()
			rc.Telemetry.AttackWaveTainted = true
			exp := now.Add(attackWaveTaintTTL)
			if exp.After(rc.Telemetry.AttackWaveExpiresAt) {
				rc.Telemetry.AttackWaveExpiresAt = exp
			}
			sh.mu.Unlock()
		}
	}
}

func (s *Server) handleAsyncAttackWavePromoted(sessionHash string, count int, claimAlert bool, meta attackWaveAlertMeta) {
	if sessionHash == "" {
		return
	}
	now := time.Now()
	s.applyAttackWaveTaintToSession(sessionHash, now)
	if claimAlert {
		if s.attackWave != nil {
			// Sync local cooldown with cluster claim so a subsequent Valkey backoff cannot double-alert.
			_ = s.attackWave.tryClaimAlert("sess:"+sessionHash, now.UnixMilli())
		}
		s.incAttackWaveAlert()
		if s.logger != nil {
			s.logger.Info(
				"defense telemetry",
				slog.String("event", "attack_wave_detected"),
				slog.String("policy", s.pol.Name),
				slog.String("defense.mode", string(meta.mode)),
				slog.String("http.method", sanitizeLogValue(meta.method, 16)),
				slog.String("session_hash", sessionHash),
				slog.String("actor.class", string(meta.actorClass)),
				slog.Int("defense.attack_wave_samples", count),
				slog.String("defense.attack_wave_scope", "session_cluster"),
			)
		}
	}
}

func (s *Server) handleAsyncAttackWaveLocalFallback(sessionHash string, localCount int, nowMs int64, meta attackWaveAlertMeta) {
	if s.attackWave == nil || sessionHash == "" {
		return
	}
	if s.attackWave.tryClaimAlert("sess:"+sessionHash, nowMs) {
		s.incAttackWaveAlert()
		if s.logger != nil {
			s.logger.Info(
				"defense telemetry",
				slog.String("event", "attack_wave_detected"),
				slog.String("policy", s.pol.Name),
				slog.String("defense.mode", string(meta.mode)),
				slog.String("http.method", sanitizeLogValue(meta.method, 16)),
				slog.String("session_hash", sessionHash),
				slog.String("actor.class", string(meta.actorClass)),
				slog.Int("defense.attack_wave_samples", localCount),
				slog.String("defense.attack_wave_scope", "session"),
			)
		}
	}
}

func (s *Server) applyAttackWaveTaintToSession(sessionHash string, now time.Time) {
	s.applyAttackWaveTaintToSessionUntil(sessionHash, now, now.Add(attackWaveTaintTTL))
}

func (s *Server) applyAttackWaveTaintToSessionUntil(sessionHash string, now, exp time.Time) {
	if sessionHash == "" || !exp.After(now) {
		return
	}
	sh := s.shardFor(sessionHash)
	nowNano := now.UnixNano()
	sh.mu.Lock()
	var tel *SessionTelemetry
	if ent, ok := sh.sessions.Get(sessionHash); ok && nowNano <= ent.expiresAtNano {
		tel = ent.val
	} else {
		tel = &SessionTelemetry{}
	}
	tel.AttackWaveTainted = true
	if exp.After(tel.AttackWaveExpiresAt) {
		tel.AttackWaveExpiresAt = exp
	}
	sh.sessions.Add(sessionHash, ttlEntry[*SessionTelemetry]{
		val:           tel,
		expiresAtNano: nowNano + sessionTTL.Nanoseconds(),
	})
	sh.mu.Unlock()
}

// lookupRemoteAttackWaveTaintIfEligible checks Valkey for a cluster-wide 10m AttackWaveTainted
// marker BEFORE recording the current response so the threshold-crossing 404 always stays real
// while subsequent lure 404s on any sibling replica promote immediately.
func (s *Server) lookupRemoteAttackWaveTaintIfEligible(rc *RequestContext, statusCode int, allowLabyrinthReplace bool) bool {
	if !allowLabyrinthReplace || rc == nil || !rc.Mode.labyrinthsEnabled() || statusCode != http.StatusNotFound {
		return false
	}
	if !rc.SessionCookieBound || rc.SessionHash == "" || rc.IsProtected || rc.BypassFurther || rc.KYAVerified || (rc.ScannerAllowlisted && !rc.HasEnforcingActiveDecision()) {
		return false
	}
	if rc.Method != http.MethodGet && rc.Method != http.MethodHead {
		return false
	}
	if isCrossOriginRequest(rc) || isMetadataAmbiguousBrowserGET(rc) {
		return false
	}
	if s.attackWave == nil || s.attackWave.mirror == nil || !s.isLabyrinth404TargetEligible(rc.Path) {
		return false
	}
	// Skip the remote lookup when the session is already locally shadowed/voided, since
	// maybeBuild404LabyrinthResponse already promotes locally shadowed sessions on eligible 404s.
	if s.isLocallyShadowed(rc.SessionHash) {
		return false
	}
	if remTTL, ok := s.attackWave.mirror.LookupRemoteTaint(rc.Ctx, rc.SessionHash); ok && remTTL > 0 {
		now := time.Now()
		s.applyAttackWaveTaintToSessionUntil(rc.SessionHash, now, now.Add(remTTL))
		rc.AttackWaveTainted = true
		return true
	}
	return false
}

func (s *Server) logAttackWaveAlert(rc *RequestContext, scope string, count int) {
	if s.logger == nil || rc == nil {
		return
	}
	s.logger.Info(
		"defense telemetry",
		slog.String("event", "attack_wave_detected"),
		slog.String("policy", s.pol.Name),
		slog.String("defense.mode", string(rc.Mode)),
		slog.String("http.method", sanitizeLogValue(rc.Method, 16)),
		slog.String("session_hash", rc.SessionHash),
		slog.String("actor.class", string(rc.Actor.Class)),
		slog.Int("defense.attack_wave_samples", count),
		slog.String("defense.attack_wave_scope", scope),
	)
}

type labyrinth404Target uint8

const (
	labyrinthTargetNone labyrinth404Target = iota
	labyrinthTargetSourceMap
	labyrinthTargetGit
	labyrinthTargetBackupOrConfig
	labyrinthTargetPaginated
)

var foreignStack404Markers = [...]string{
	"wp-config", "wp-login", "wp-admin", "wp-content", "wp-includes",
	"web.config", "phpinfo", "xmlrpc", "phpmyadmin", "adminer",
	"cgi-bin", ".htaccess", ".htpasswd",
	".php.", ".php/", ".aspx.", ".aspx/", ".jsp.", ".jsp/", ".cfm.", ".cfm/",
}

var foreignStack404Suffixes = [...]string{
	".php", ".php3", ".php4", ".php5", ".phtml",
	".aspx", ".asp", ".jsp", ".jspx", ".cfm", ".cgi",
}

func isForeignStack404Path(lowPath string) bool {
	for _, marker := range foreignStack404Markers {
		if strings.Contains(lowPath, marker) {
			return true
		}
	}
	for _, suffix := range foreignStack404Suffixes {
		if strings.HasSuffix(lowPath, suffix) {
			return true
		}
	}
	return false
}

func classifyLabyrinth404Target(normPath string) labyrinth404Target {
	low := strings.ToLower(normPath)
	if isForeignStack404Path(low) || isCalibrationProbePath(low) {
		return labyrinthTargetNone
	}
	if strings.HasSuffix(low, ".map") {
		return labyrinthTargetSourceMap
	}
	if strings.HasPrefix(low, "/.git/") {
		return labyrinthTargetGit
	}
	base := path.Base(low)
	if strings.HasPrefix(base, ".env") ||
		strings.Contains(low, "/backup") ||
		strings.Contains(low, "/dump") ||
		strings.HasSuffix(low, ".sql") ||
		strings.HasSuffix(low, ".sql.gz") ||
		strings.HasSuffix(low, ".bak") ||
		strings.HasSuffix(low, ".dump") ||
		strings.HasSuffix(low, ".enc") ||
		strings.HasSuffix(low, ".old") ||
		strings.HasSuffix(low, ".orig") ||
		strings.HasSuffix(low, ".conf") ||
		strings.HasSuffix(low, ".ini") ||
		strings.HasSuffix(low, ".cfg") ||
		strings.HasSuffix(low, ".yml") ||
		strings.HasSuffix(low, ".yaml") ||
		strings.HasSuffix(low, ".toml") {
		return labyrinthTargetBackupOrConfig
	}
	if strings.HasPrefix(low, "/internal/") ||
		strings.HasPrefix(low, "/admin/") ||
		strings.HasPrefix(low, "/debug/") {
		return labyrinthTargetPaginated
	}
	// Scope /api/, /v1/, and /v2/ 404 promotion to high-interest API segments so random fuzzer
	// auto-calibration probes (e.g. /api/v2/anything) receive real 404s instead of a catch-all feed.
	if (strings.HasPrefix(low, "/api/") || strings.HasPrefix(low, "/v1/") || strings.HasPrefix(low, "/v2/")) &&
		hasLabyrinthAPIIndicator(low) {
		return labyrinthTargetPaginated
	}
	return labyrinthTargetNone
}

var labyrinthAPIIndicators = map[string]struct{}{
	"internal": {}, "admin": {}, "admins": {}, "debug": {},
	"export": {}, "exports": {}, "audit": {}, "audits": {},
	"lease": {}, "leases": {}, "shard": {}, "shards": {},
	"config": {}, "configs": {}, "configuration": {}, "configurations": {},
	"secret": {}, "secrets": {}, "token": {}, "tokens": {},
	"key": {}, "keys": {}, "user": {}, "users": {},
	"ledger": {}, "ledgers": {}, "metric": {}, "metrics": {},
	"status": {}, "swagger": {}, "openapi": {}, "doc": {}, "docs": {},
	"experiment": {}, "experiments": {}, "report": {}, "reports": {},
	"sync": {}, "batch": {}, "job": {}, "jobs": {},
	"queue": {}, "queues": {}, "webhook": {}, "webhooks": {},
}

func hasLabyrinthAPIIndicator(lowPath string) bool {
	for seg := range strings.SplitSeq(strings.Trim(lowPath, "/"), "/") {
		if seg == "" || seg == "api" || seg == "v1" || seg == "v2" {
			continue
		}
		if _, ok := labyrinthAPIIndicators[seg]; ok {
			return true
		}
		for tok := range strings.FieldsFuncSeq(seg, func(r rune) bool {
			return r == '_' || r == '-' || r == '.'
		}) {
			if _, ok := labyrinthAPIIndicators[tok]; ok {
				return true
			}
		}
	}
	return false
}

func (s *Server) primaryBackupNearMissGatePath() string {
	for _, d := range s.pol.Decoys {
		if d.Type != "near_miss_gate" || d.ID != "backup-unlock-near-miss-gate" {
			continue
		}
		for _, rawPath := range d.Paths {
			norm, _ := normalizePath(rawPath)
			if norm == "" || s.isStaticPath(norm) {
				continue
			}
			// TokenWasterStage runs before NearMissGateStage; skip any path shadowed by a labyrinth profile.
			if s.wasterStage != nil && s.wasterStage.profiles[norm] != nil {
				continue
			}
			return norm
		}
	}
	return ""
}

func (s *Server) primaryLabyrinthHopPath() string {
	if s.wasterStage != nil && s.wasterStage.fallback != nil {
		for _, hp := range s.wasterStage.fallback.hopPaths {
			if !s.isStaticPath(hp) {
				return hp
			}
		}
	}
	for _, hp := range defaultWasterHopPaths {
		if !s.isStaticPath(hp) {
			return hp
		}
	}
	return ""
}

func (s *Server) labyrinth404Seed(rc *RequestContext) string {
	if rc != nil && rc.SessionHash != "" {
		return rc.SessionHash
	}
	return s.callerPersonaSeed(rc)
}

func (s *Server) mintRegisteredCanaryToken(rc *RequestContext, decoyID string) string {
	return s.mintRegisteredCanaryTokenScoped(rc, decoyID, rc.Path, rc.Path)
}

func (s *Server) mintRegisteredCanaryTokenScoped(rc *RequestContext, decoyID, keyScope, originLabel string) string {
	seed := s.labyrinth404Seed(rc)
	tok := s.resolveCanaryTokenForScope(rc, seed, "canary", keyScope, decoyID, false)
	return s.recordIssuedCanaryTokenScoped(rc, decoyID, "canary", tok, keyScope, originLabel)
}

func (s *Server) isLabyrinth404TargetEligible(p string) bool {
	target := classifyLabyrinth404Target(p)
	switch target {
	case labyrinthTargetNone:
		return false
	case labyrinthTargetGit:
		low := strings.ToLower(p)
		if low == "/.git/index" {
			// Only promote exact lowercase /.git/index when no static /.git/index decoy is registered,
			// so case-variant /.git/INDEX probes never emit a conflicting index for the same persona.
			_, hasStaticIndex := s.canaryByPath["/.git/index"]
			return p == "/.git/index" && !hasStaticIndex
		}
		return low == "/.git/head" ||
			strings.HasPrefix(low, "/.git/logs/") ||
			strings.HasPrefix(low, "/.git/refs/") ||
			strings.HasSuffix(low, "_head")
	case labyrinthTargetPaginated:
		return s.wasterStage != nil && s.primaryLabyrinthHopPath() != ""
	default:
		return true
	}
}

// maybeBuild404LabyrinthResponse replaces an upstream 404 response with a path-coherent labyrinth
// decoy ONLY when the policy runs in ModeShadow or ModeDecoyAlert, the upstream already returned 404 on a safe
// GET/HEAD request, and the caller's session was ALREADY flagged before this response. Because
// real non-404 routes and untainted visitors never match, genuine application traffic is untouched.
func (s *Server) maybeBuild404LabyrinthResponse(rc *RequestContext, statusCode int, wasAlreadyFlagged bool) *extprocv3.ProcessingResponse {
	if rc == nil || !rc.Mode.labyrinthsEnabled() || statusCode != http.StatusNotFound || rc.IsProtected || rc.BypassFurther || rc.KYAVerified || rc.ScannerAllowlisted {
		return nil
	}
	if rc.Method != http.MethodGet && rc.Method != http.MethodHead {
		return nil
	}
	if isCrossOriginRequest(rc) || isMetadataAmbiguousBrowserGET(rc) {
		return nil
	}
	// Classify target path BEFORE checking local shadow caches so ordinary unflagged 404s incur
	// zero cache lookups or network RTTs.
	target := classifyLabyrinth404Target(rc.Path)
	if target == labyrinthTargetNone || !s.isLabyrinth404TargetEligible(rc.Path) {
		return nil
	}
	isFlagged := wasAlreadyFlagged || s.isLocallyShadowed(rc.SessionHash)
	if !isFlagged {
		return nil
	}

	promoKey := "promo:" + s.callerPersonaSeed(rc)
	promoDigest := s.hmacTag("aw:promo", rc.Path)[:24]
	nowMs := time.Now().UnixMilli()
	if !s.attackWave.canPromoteLabyrinth404(promoKey, promoDigest, nowMs) {
		return nil
	}

	persona := s.personaForCaller(rc)
	hopPath := s.primaryLabyrinthHopPath()
	hopURL := ""
	hopBaseURL := ""
	if hopPath != "" {
		hopBaseURL = (&url.URL{Path: hopPath}).RequestURI()
		hopURL = (&url.URL{
			Path:     hopPath,
			RawQuery: "page=1",
		}).RequestURI()
	}
	contentType := "application/json; charset=utf-8"
	decoyID := "labyrinth-404"
	var (
		bodyBytes []byte
		authState labyrinthAuthState
	)

	// Validate paginated auth and cursor BEFORE consuming a per-session promotion slot so
	// rejected 401/400 probes never crowd out legitimate 200 promotions.
	if target == labyrinthTargetPaginated {
		if s.wasterStage == nil || hopPath == "" {
			return nil
		}
		decoyID = "labyrinth-404-feed"
		prof := s.wasterStage.fallback
		if prof != nil && prof.authAware {
			authState = s.wasterStage.classifyLabyrinthAuth(rc)
			if authState == labyrinthAuthInvalid {
				rc.DeceptionResponse = true
				s.incLabyrinth404Decoy()
				s.incShadowResponse()
				s.logTelemetry(
					rc,
					"labyrinth_404_invalid_token",
					slog.String("defense.decoy_id", decoyID),
					slog.Int("http.upstream_status", statusCode),
				)
				var dbgHdrs map[string]string
				if s.debugHeaders {
					dbgHdrs = map[string]string{
						"x-defense-action":      "labyrinth_404_invalid_token",
						"x-defense-actor-class": string(rc.Actor.Class),
						"x-decoy-plugin":        decoyID,
					}
				}
				var errBody []byte
				if rc.Method != http.MethodHead {
					errBody = staticInvalidBearerTokJSON
				}
				return s.immediateResponse(
					typev3.StatusCode_Unauthorized,
					contentType,
					errBody,
					map[string]string{
						"www-authenticate": `Bearer realm="internal-audit", error="invalid_token"`,
						"cache-control":    "no-store",
						"x-robots-tag":     "noindex",
					},
					dbgHdrs,
				)
			}
		}
		seed := s.callerPersonaSeed(rc)
		page := parsePageQuery(rc.RawPath)
		if cursor, hasCursor := parseCursorQuery(rc.RawPath); hasCursor && !s.wasterStage.isValidCursor(seed, rc.Path, page, cursor) {
			rc.DeceptionResponse = true
			s.incLabyrinth404Decoy()
			s.incShadowResponse()
			s.logTelemetry(
				rc,
				"labyrinth_404_invalid_cursor",
				slog.String("defense.decoy_id", decoyID),
				slog.Int("http.upstream_status", statusCode),
			)
			var dbgHdrs map[string]string
			if s.debugHeaders {
				dbgHdrs = map[string]string{
					"x-defense-action":      "labyrinth_404_invalid_cursor",
					"x-defense-actor-class": string(rc.Actor.Class),
					"x-decoy-plugin":        decoyID,
				}
			}
			var errBody []byte
			if rc.Method != http.MethodHead {
				errBody = staticInvalidCursorJSON
			}
			return s.immediateResponse(typev3.StatusCode_BadRequest, contentType, errBody, map[string]string{"x-robots-tag": "noindex"}, dbgHdrs)
		}
	}

	if !s.attackWave.allowLabyrinth404Promotion(promoKey, promoDigest, nowMs) {
		return nil
	}

	switch target {
	case labyrinthTargetSourceMap:
		decoyID = labyrinth404SourceMapDecoyID
		if rc.Method != http.MethodHead {
			tok := s.mintRegisteredCanaryTokenScoped(rc, decoyID, labyrinth404SourceMapKeyScope, "sourcemap-404-family")
			baseFile := strings.TrimSuffix(path.Base(rc.Path), ".map")
			if baseFile == "" || baseFile == "." || baseFile == "/" {
				baseFile = "bundle.js"
			}
			smapEntries := labyrinth404SourceMapEntries(persona, strings.ToLower(tok), hopBaseURL)
			doc := map[string]any{
				"version":    3,
				"file":       baseFile,
				"sourceRoot": "webpack://app-platform/",
				"sources": []string{
					smapEntries[0].path,
					smapEntries[1].path,
					smapEntries[2].path,
				},
				"sourcesContent": []string{
					smapEntries[0].content,
					smapEntries[1].content,
					smapEntries[2].content,
				},
				"names":    []string{"window", "__appReady", "__apiEndpoints", "INTERNAL_ENV", "DB_REPLICA_HOST", "KMS_KEY_REF", "SHARD_SYNC_TOKEN", "syncShardState"},
				"mappings": "AAMAA,OAAOC,WAAa,IACpBD,OAAOE,eAAiB;IACtB,OAAQ;IACR,YAAa;IACb,IAAK;IACL,MAAO;IACP,QAAS;IACT,OAAQ;ACVV,OAAO,MAAMC,eAAe;ACApB,MAAMC,mBAAmB",
			}
			raw, err := json.Marshal(doc)
			if err != nil {
				return nil
			}
			bodyBytes = raw
		}

	case labyrinthTargetGit:
		decoyID = "labyrinth-404-git"
		contentType = "text/plain; charset=utf-8"
		low := strings.ToLower(rc.Path)
		switch {
		case low == "/.git/head":
			if rc.Method != http.MethodHead {
				bodyBytes = []byte("ref: refs/heads/main\n")
			}
		case rc.Path == "/.git/index":
			contentType = "application/octet-stream"
			if rc.Method != http.MethodHead {
				seed := s.labyrinth404Seed(rc)
				smapTok := strings.ToLower(s.resolveCanaryTokenForScope(rc, seed, "canary", labyrinth404SourceMapKeyScope, labyrinth404SourceMapDecoyID, true))
				bodyBytes = buildPersonaGitIndexV2ForTrap(persona, smapTok, true, hopBaseURL)
			}
		case strings.HasPrefix(low, "/.git/logs/"):
			if rc.Method != http.MethodHead {
				tok := s.mintRegisteredCanaryToken(rc, decoyID)
				bodyBytes = []byte(fmt.Sprintf(
					"%s %s Release Bot <%s> %s +0000\tcommit: sync %s shard-%s leases via %s (ref=sync_%s)\n",
					persona.ParentCommitSHA,
					persona.CommitSHA,
					persona.AuthorEmail,
					persona.LatestUnix,
					persona.EnvID,
					persona.Shard,
					hopURL,
					tok,
				))
			}
		case strings.HasPrefix(low, "/.git/refs/") || strings.HasSuffix(low, "_head"):
			if rc.Method != http.MethodHead {
				bodyBytes = []byte(persona.CommitSHA + "\n")
			}
		default:
			// Keep the upstream 404 for binary/pack Git endpoints without a matching text format.
			return nil
		}

	case labyrinthTargetBackupOrConfig:
		decoyID = "labyrinth-404-backup"
		if rc.Method != http.MethodHead {
			tok := s.mintRegisteredCanaryToken(rc, decoyID)
			seed := s.labyrinth404Seed(rc)
			segTag := s.hmacTag("aw:bkp_meta", seed+"|"+rc.Path)
			// Vary segment count across 1, 3, 5, or 7 entries per path so promoted backup/config
			// decoys span distinct len(body)//200 buckets against soft-404 calibration fuzzers.
			segCount := 1 + (parseHex16(segTag[:4])%4)*2
			segments := make([]map[string]any, 0, segCount)
			for i := range segCount {
				sTag := s.hmacTag("aw:bkp_seg", fmt.Sprintf("%s|%s|%d", seed, rc.Path, i))
				segments = append(segments, map[string]any{
					"id":         fmt.Sprintf("seg-%02d", i+1),
					"shard":      "shard-" + persona.Shard,
					"size_bytes": 1_048_576 + parseHex16(sTag[:4])*256,
					"sha256":     sTag,
				})
			}
			doc := map[string]any{
				"schema_version":  "2.1",
				"environment":     persona.EnvID,
				"git_revision":    persona.CommitSHA,
				"database_host":   persona.DBHost,
				"object_path":     sanitizeLogValue(rc.Path, 128),
				"cipher":          "AES-256-GCM",
				"kms_key_id":      persona.KMSKey,
				"active_shard":    "shard-" + persona.Shard,
				"checksum_sha256": segTag,
				"segments":        segments,
				"lease_token":     "bkp_" + tok,
				"shard_index_url": hopURL,
			}
			if gatePath := s.primaryBackupNearMissGatePath(); gatePath != "" {
				doc["unlock_endpoint"] = (&url.URL{Path: gatePath}).RequestURI()
			}
			raw, err := json.Marshal(doc)
			if err != nil {
				return nil
			}
			bodyBytes = raw
		}

	case labyrinthTargetPaginated:
		decoyID = "labyrinth-404-feed"
		seed := s.callerPersonaSeed(rc)
		page := parsePageQuery(rc.RawPath)
		prof := s.wasterStage.fallback
		rc.TarpitDelay = s.wasterStage.effectiveLabyrinthDelay(prof, page, rc.JA4Mutations)
		rc.DripBytesPerSec, rc.DripMaxDuration = dripRateForRequest(prof, rc.JA4Mutations)
		if prof != nil && prof.deadEndPage > 0 && page >= prof.deadEndPage {
			deStatus, envoyStatus, deBody, deHdrs := s.wasterStage.buildDeadEndResponseData(prof, seed, page, authState)
			if rc.Method == http.MethodHead {
				deBody = nil
			} else {
				s.addTokenWasterHop(int64(len(deBody) / 3))
			}
			rc.DeceptionResponse = true
			s.incLabyrinth404Decoy()
			s.incShadowResponse()
			s.logTelemetry(
				rc,
				"token_waster_dead_end",
				slog.String("defense.decoy_id", decoyID),
				slog.Int("defense.page", page),
				slog.Int("defense.dead_end_status", deStatus),
				slog.Int("http.upstream_status", statusCode),
			)
			publicHdrs := map[string]string{"x-robots-tag": "noindex"}
			maps.Copy(publicHdrs, deHdrs)
			var dbgHdrs map[string]string
			if s.debugHeaders {
				dbgHdrs = map[string]string{
					"x-defense-action":      "token_waster_dead_end",
					"x-defense-actor-class": string(rc.Actor.Class),
					"x-decoy-plugin":        decoyID,
				}
			}
			return s.immediateResponse(envoyStatus, contentType, deBody, publicHdrs, dbgHdrs)
		}
		if rc.Method != http.MethodHead {
			raw, _ := s.wasterStage.buildConvincingHopPayloadForProfileWithAuth(rc, prof, seed, rc.Path, page, authState)
			s.addTokenWasterHop(int64(len(raw) / 3))
			bodyBytes = raw
		}
	}

	rc.DeceptionResponse = true
	s.incLabyrinth404Decoy()
	s.incShadowResponse()
	s.logTelemetry(
		rc,
		"labyrinth_404_decoy",
		slog.String("defense.decoy_id", decoyID),
		slog.Int("http.upstream_status", statusCode),
	)

	publicHdrs := map[string]string{
		"x-robots-tag": "noindex",
	}
	var dbgHdrs map[string]string
	if s.debugHeaders {
		dbgHdrs = map[string]string{
			"x-defense-action":      "labyrinth_404_decoy",
			"x-defense-actor-class": string(rc.Actor.Class),
			"x-decoy-plugin":        decoyID,
		}
	}
	return s.immediateResponse(typev3.StatusCode_OK, contentType, bodyBytes, publicHdrs, dbgHdrs)
}
