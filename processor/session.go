package processor

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/golang-lru/v2/simplelru"
)

type sessionShard struct {
	mu       sync.Mutex
	sessions *simplelru.LRU[string, ttlEntry[*SessionTelemetry]]
}

// shardFor computes zero-allocation inline FNV-1a 32-bit over sessionHash bytes.
func (s *Server) shardFor(sessionHash string) *sessionShard {
	var h uint32 = 2166136261
	for i := range len(sessionHash) {
		h ^= uint32(sessionHash[i])
		h *= 16777619
	}
	return &s.shards[h%numSessionShards]
}

func (s *Server) trackedSessionCount() int {
	total := 0
	for i := range s.shards {
		s.shards[i].mu.Lock()
		total += s.shards[i].sessions.Len()
		s.shards[i].mu.Unlock()
	}
	return total
}

func canonicalSampleMethod(rc *RequestContext) string {
	m := strings.ToUpper(strings.TrimSpace(rc.Method))
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return m
	default:
		if (rc.ProtectedRoute != "" || rc.EntityRoute != nil) && isSafeToken(m) && len(m) <= 16 {
			return m
		}
		return "OTHER"
	}
}

// canonicalSampleEntry maps dynamic requests exclusively to operator-configured route templates,
// decoy paths, form routes/prefixes, or "/*" (and standard/configured HTTP methods or "OTHER")
// so unmatched literal URL segments or arbitrary extension method tokens are never retained in
// session history or sent to external evaluators.
func (s *Server) canonicalSampleEntry(rc *RequestContext) string {
	routePath := "/*"
	switch {
	case rc.ProtectedRoute != "":
		routePath = rc.ProtectedRoute
	case rc.EntityRoute != nil && rc.EntityRoute.routeTemplate != "":
		routePath = rc.EntityRoute.routeTemplate
	default:
		if _, isDecoy := s.allDecoyPaths[rc.Path]; isDecoy {
			routePath = rc.Path
		} else if tmpl := s.decoyPrefixTemplate(rc.Path); tmpl != "" {
			routePath = tmpl
		} else if _, isForm := s.formRoutes[rc.Path]; isForm {
			routePath = rc.Path
		} else {
			for _, pref := range s.formRenderPrefixes {
				if strings.HasPrefix(rc.Path, pref) {
					routePath = pref + "*"
					break
				}
			}
		}
	}
	return canonicalSampleMethod(rc) + " " + sanitizeLogValue(routePath, 128)
}

func (s *Server) updateSessionTelemetry(rc *RequestContext) {
	if rc.RequestArrivedAt.IsZero() {
		rc.RequestArrivedAt = time.Now()
	}
	if rc.CredentialHash == "" && s.pol.Session.CredentialHeader != "" {
		_, rc.CredentialHash, rc.CredentialPrefix = s.extractCredentialForContext(rc)
	}
	if rc.LurePlacement == "" {
		if lp := s.extractLurePlacementForRequest(rc); lp != "" {
			rc.LurePlacement = lp
			rc.LurePlacements = appendBoundedUnique(rc.LurePlacements, lp, maxIntelLurePlacements)
		}
	}
	sh := s.shardFor(rc.SessionHash)
	rc.Shard = sh

	rawUA := rc.Headers["user-agent"]
	ua := sanitizeLogValue(rawUA, maxHeaderValueLen)
	uaInfo := classifyUAInfo(ua)
	rc.claimedAIProviderFamily = uaInfo.aiProviderFamily
	// Only suppress passive elevated logs when the complete trimmed User-Agent header passed
	// through sanitization unmodified (no truncation, control chars, or stripped tabs) and
	// the request did not supply duplicate/ambiguous User-Agent headers.
	uaUnmodified := ua == strings.TrimSpace(rawUA)
	reqQuietLog := uaInfo.quietElevatedLog && uaUnmodified && !rc.DuplicateUserAgent
	disclosedModel := sanitizeLogValue(cmp.Or(rc.Headers["x-agent-model"], rc.Headers["x-llm-model"]), maxHeaderValueLen)
	disclosedHarness := sanitizeLogValue(cmp.Or(rc.Headers["x-agent-harness"], rc.Headers["x-client-harness"]), maxHeaderValueLen)
	declaredOffensiveHarness := ""
	if isOpenHackEngagementUUID(rc.Headers["x-openhack-engagement"]) {
		declaredOffensiveHarness = "openhack"
	}
	rc.BypassRewriteHeader = detectBypassRewriteHeaderWithOptions(rc.Headers, rc.RepeatedHeaderLines, rc.TrustedOriginalURLMetadata)
	anomalies := detectHeaderAnomaliesWithOptions(rc.Headers, ua, rc.RepeatedHeaderLines, rc.TrustedOriginalURLMetadata)
	if rc.WireUAMismatch != "" {
		anomalies.wireUAMismatch = true
	}
	attestedJA4 := s.attestedSwarmJA4(rc)
	if attestedJA4 != "" && s.payloadCampaign != nil {
		if cIP := s.clientIPForContext(rc); cIP != "" {
			if exactIPHash := s.HashExactIPForDecision(cIP); exactIPHash != "" {
				s.payloadCampaign.RecordIPJA4(exactIPHash, s.HashJA4ForDecision(attestedJA4), time.Now())
			}
		}
	}
	ja4Sig := ja4StackSignature(attestedJA4)
	uaFamBit := classifyUAFamily(ua)
	ipMultiToolTriggered := false
	tlsManyUAsTriggered := false
	pageReaderAttackTriggered := false
	credNewIPActive := false
	var observedUAFamCount int
	var observedCredIPCount int
	if !rc.IsStatic {
		ingNowNano := rc.RequestArrivedAt.UnixNano()
		clientIP := s.clientIPForContext(rc)
		ipHash := ""
		if clientIP != "" {
			ipHash = s.HashIPForDecision(clientIP)
		}
		if rc.CredentialHash != "" && clientIP != "" && s.credentialIPs != nil {
			if exactIPHash := s.hashExactIPForCredential(clientIP); exactIPHash != "" {
				credNewIPActive, observedCredIPCount = s.credentialIPs.Preview(rc.CredentialHash, exactIPHash, ingNowNano)
			}
		}
		if uaFamBit != 0 && ipHash != "" && s.ipUAFamilies != nil {
			tot, nonBrowser := s.ipUAFamilies.Record(ipHash, uaFamBit, ingNowNano)
			observedUAFamCount = tot
			if tot >= 3 && nonBrowser >= 2 {
				ipMultiToolTriggered = true
			}
		}
		if uaFamBit != 0 && attestedJA4 != "" && s.ja4UAFamilies != nil {
			callerKey := ipHash
			if callerKey == "" {
				callerKey = rc.SessionHash
			}
			if callerKey != "" {
				tot, _ := s.ja4UAFamilies.Record(callerKey+":"+s.HashJA4ForDecision(attestedJA4), uaFamBit, ingNowNano)
				if tot > observedUAFamCount {
					observedUAFamCount = tot
				}
				if tot >= 3 {
					tlsManyUAsTriggered = true
				}
			}
		}
		if ipHash != "" && s.pageReaders != nil {
			hostKey := normalizeHost(cmp.Or(rc.Headers[":authority"], rc.Headers["host"]))
			readerKey := ipHash + "|" + hostKey
			if isAIPageReaderUA(ua) {
				s.pageReaders.MarkReader(readerKey, ingNowNano)
			} else if s.pageReaders.HasReader(readerKey, ingNowNano) && isAttackToolOrPayloadForReader(ua, rc.RawPath) {
				pageReaderAttackTriggered = true
			}
		}
	}
	rc.UAFamilyCount = observedUAFamCount
	rc.CredentialIPCount = observedCredIPCount
	rc.CredentialNewIPFlagged = credNewIPActive
	rc.AttestedGoJA4 = isKnownGoJA4(attestedJA4, s.pol.Session.GoTLSJA4C)
	rc.TLSNameMismatch = detectTLSNameMismatch(attestedJA4, ua, s.pol.Session.GoTLSJA4C)
	rc.HandmadeMozillaUA = isHandmadeMozillaUA(ua)
	rc.DeclaredAssessment = uaInfo.declaredAssessment
	anomalies.tlsNameMismatch = rc.TLSNameMismatch
	rc.HeaderIdentityConflict = anomalies.identityConflict
	rc.FetchMetadataConflict = anomalies.fetchConflict
	rc.HeadlessClientHints = anomalies.headlessCH
	hasHeaderAnomaly := anomalies.identityConflict || anomalies.fetchConflict || anomalies.headlessCH || anomalies.bypassRewriteHeader
	hasSecFetch := rc.Headers["sec-fetch-site"] != ""
	hasBrowserNav := !rc.IsStatic && !anomalies.any() && !rc.HandmadeMozillaUA && (rc.Method == http.MethodGet || rc.Method == http.MethodHead) && isBrowserNavigationHeaders(rc.Headers)
	var sampleEntry string
	if s.asyncStage != nil && !rc.IsStatic && !rc.DeferStaticCredit {
		sampleEntry = s.canonicalSampleEntry(rc)
	}

	// When no cookie or client IP could be resolved (e.g. cookie-less ForwardAuth request
	// without forwarded address metadata), keep telemetry ephemeral so unrelated clients
	// sharing a User-Agent never collide on shared session state or shadow markers.
	if rc.SessionHash == "" {
		nowSec := float64(rc.RequestArrivedAt.UnixNano()) / 1e9
		tel := &SessionTelemetry{}
		tel.recordWithDeferredStatic(nowSec, rc.IsStatic, rc.DeferStaticCredit || rc.SkipStaticHumanCredit, hasSecFetch, ua, uaInfo)
		var (
			triggeredMedSignals []string
			severalJustFired    bool
			activeMedNames      []string
		)
		if rc.TLSNameMismatch {
			if first, sev, _ := tel.recordMediumSignal(mediumSignalTLSNameMismatch, nowSec); first {
				triggeredMedSignals = append(triggeredMedSignals, mediumSignalTLSNameMismatch.String())
				if sev {
					severalJustFired = true
				}
			}
		}
		if rc.HandmadeMozillaUA {
			if first, sev, _ := tel.recordMediumSignal(mediumSignalHandmadeMozillaUA, nowSec); first {
				triggeredMedSignals = append(triggeredMedSignals, mediumSignalHandmadeMozillaUA.String())
				if sev {
					severalJustFired = true
				}
			}
		}
		if hasHeaderAnomaly {
			if first, sev, _ := tel.recordMediumSignal(mediumSignalHeaderAnomaly, nowSec); first {
				triggeredMedSignals = append(triggeredMedSignals, mediumSignalHeaderAnomaly.String())
				if sev {
					severalJustFired = true
				}
			}
		}
		if uaFamBit != 0 {
			tel.uaFamilyMask |= uaFamBit
		}
		if ipMultiToolTriggered {
			if first, sev, _ := tel.recordMediumSignal(mediumSignalMultiToolUABurst, nowSec); first {
				triggeredMedSignals = append(triggeredMedSignals, mediumSignalMultiToolUABurst.String())
				if sev {
					severalJustFired = true
				}
			}
		}
		if tlsManyUAsTriggered {
			if first, sev, _ := tel.recordMediumSignal(mediumSignalTLSManyUAs, nowSec); first {
				triggeredMedSignals = append(triggeredMedSignals, mediumSignalTLSManyUAs.String())
				if sev {
					severalJustFired = true
				}
			}
		}
		if pageReaderAttackTriggered {
			if first, sev, _ := tel.recordMediumSignal(mediumSignalPageReaderPlusAttack, nowSec); first {
				triggeredMedSignals = append(triggeredMedSignals, mediumSignalPageReaderPlusAttack.String())
				if sev {
					severalJustFired = true
				}
			}
		}
		syncBehavioralFlags(rc, tel)
		anomalies.severalSigns = tel.SeveralSignsFlagged
		if severalJustFired {
			activeMedNames = tel.activeMediumSignalNames()
		}
		if disclosedModel != "" {
			tel.DisclosedModel = disclosedModel
			s.incShibbolethDisclosure()
		}
		if disclosedHarness != "" {
			tel.DisclosedHarness = disclosedHarness
		}
		if declaredOffensiveHarness != "" {
			tel.DeclaredOffensiveHarness = declaredOffensiveHarness
		}
		rc.Telemetry = tel
		if sampleEntry != "" {
			rc.samplePathSnap[0] = sampleEntry
			rc.SamplePaths = rc.samplePathSnap[:1]
		}
		if rc.Method != "" && rc.Method != http.MethodGet && rc.Method != http.MethodHead && rc.Method != http.MethodOptions {
			tel.SawWrite = true
			tel.WriteGen++
			tel.LastDecoyGETPath = ""
			tel.LastDecoyGETRepeat = 0
		}
		rc.SessionWriteGen = tel.WriteGen
		rc.StaticCount = tel.StaticCount
		rc.DynamicCount = tel.DynamicCount
		rc.SessionSawWrite = tel.SawWrite
		rc.Actor = tel.classifyForRequestWithAnomalies(hasBrowserNav, reqQuietLog, anomalies, false)
		for _, sigName := range triggeredMedSignals {
			s.incBehavioralSignal(sigName)
		}
		if severalJustFired {
			s.incSeveralSignsAlert()
			s.logTelemetry(
				rc,
				"several_signs_detected",
				slog.String("defense.medium_signals", strings.Join(activeMedNames, ",")),
			)
		}
		if rc.DeclaredAssessment {
			s.logTelemetry(rc, "artex_assessment_announced")
		}
		return
	}

	sh.mu.Lock()
	// Capture the cadence timestamp under the shard lock (after any cache-miss UA classification)
	// so concurrent requests sharing a session always append monotonically ordered timestamps.
	nowNano := time.Now().UnixNano()
	nowSec := float64(nowNano) / 1e9
	expNano := nowNano + sessionTTL.Nanoseconds()
	var tel *SessionTelemetry
	if ent, ok := sh.sessions.Get(rc.SessionHash); ok && nowNano <= ent.expiresAtNano {
		tel = ent.val
	} else {
		tel = &SessionTelemetry{}
	}
	tel.recordWithDeferredStatic(nowSec, rc.IsStatic, rc.DeferStaticCredit || rc.SkipStaticHumanCredit, hasSecFetch, ua, uaInfo)
	// Expire medium signals older than the 1-hour window before evaluating current ingress signals.
	tel.pruneMediumSignals(nowSec)
	var (
		triggeredMedSignals []string
		severalJustFired    bool
		activeMedNames      []string
	)
	if rc.TLSNameMismatch {
		if first, sev, _ := tel.recordMediumSignal(mediumSignalTLSNameMismatch, nowSec); first {
			triggeredMedSignals = append(triggeredMedSignals, mediumSignalTLSNameMismatch.String())
			if sev {
				severalJustFired = true
			}
		}
	}
	if rc.HandmadeMozillaUA {
		if first, sev, _ := tel.recordMediumSignal(mediumSignalHandmadeMozillaUA, nowSec); first {
			triggeredMedSignals = append(triggeredMedSignals, mediumSignalHandmadeMozillaUA.String())
			if sev {
				severalJustFired = true
			}
		}
	}
	if hasHeaderAnomaly {
		if first, sev, _ := tel.recordMediumSignal(mediumSignalHeaderAnomaly, nowSec); first {
			triggeredMedSignals = append(triggeredMedSignals, mediumSignalHeaderAnomaly.String())
			if sev {
				severalJustFired = true
			}
		}
	}
	if uaFamBit != 0 {
		tel.uaFamilyMask |= uaFamBit
	}
	if ipMultiToolTriggered {
		if first, sev, _ := tel.recordMediumSignal(mediumSignalMultiToolUABurst, nowSec); first {
			triggeredMedSignals = append(triggeredMedSignals, mediumSignalMultiToolUABurst.String())
			if sev {
				severalJustFired = true
			}
		}
	}
	if tlsManyUAsTriggered {
		if first, sev, _ := tel.recordMediumSignal(mediumSignalTLSManyUAs, nowSec); first {
			triggeredMedSignals = append(triggeredMedSignals, mediumSignalTLSManyUAs.String())
			if sev {
				severalJustFired = true
			}
		}
	}
	if pageReaderAttackTriggered {
		if first, sev, _ := tel.recordMediumSignal(mediumSignalPageReaderPlusAttack, nowSec); first {
			triggeredMedSignals = append(triggeredMedSignals, mediumSignalPageReaderPlusAttack.String())
			if sev {
				severalJustFired = true
			}
		}
	}
	var (
		sessJA4Mutations    int
		sessJA4MutIncreased bool
		ja4FirstMutated     bool
		ja4PromEmitted      bool
	)
	if rc.SessionCookieBound {
		if ja4Sig.sig != "" {
			sessJA4Mutations, sessJA4MutIncreased, ja4FirstMutated = tel.ja4Stacks.record(ja4Sig)
			// Refresh the 1h medium-signal timestamp only when recording a new attested stack
			// actually increases the session's mutation count (never on repeated stacks or a new
			// transport establishing its first baseline).
			if sessJA4MutIncreased {
				if first, sev, _ := tel.recordMediumSignal(mediumSignalJA4Mutation, nowSec); first {
					triggeredMedSignals = append(triggeredMedSignals, mediumSignalJA4Mutation.String())
					ja4PromEmitted = true
					if sev {
						severalJustFired = true
					}
				}
			}
		} else {
			// Preserve the session's recorded mutation count even on requests where ingress omits JA4.
			sessJA4Mutations = tel.ja4Stacks.mutations()
		}
	}
	rc.JA4Mutations = sessJA4Mutations
	syncBehavioralFlags(rc, tel)
	anomalies.severalSigns = tel.SeveralSignsFlagged
	if severalJustFired {
		activeMedNames = tel.activeMediumSignalNames()
	}
	if sampleEntry != "" && rc.SessionCookieBound {
		tel.recordSamplePath(sampleEntry)
	}
	if disclosedModel != "" {
		tel.DisclosedModel = disclosedModel
		s.incShibbolethDisclosure()
	}
	if disclosedHarness != "" {
		tel.DisclosedHarness = disclosedHarness
	}
	if declaredOffensiveHarness != "" && rc.SessionCookieBound {
		tel.DeclaredOffensiveHarness = declaredOffensiveHarness
	}
	// Expire stale local form-render proof when its 30m TTL elapses even if other requests kept the session alive.
	if !tel.FormExpiresAt.IsZero() && nowNano > tel.FormExpiresAt.UnixNano() {
		tel.FormRendered = false
		tel.FormExpiresAt = time.Time{}
	}
	// Expire 404 attack-wave taint after its bounded 10m TTL even if benign traffic keeps the 30m session alive.
	if tel.AttackWaveTainted && !tel.AttackWaveExpiresAt.IsZero() && nowNano > tel.AttackWaveExpiresAt.UnixNano() {
		tel.AttackWaveTainted = false
		tel.AttackWaveExpiresAt = time.Time{}
	}
	// Expire stale 60s error-exploration slots before copying fields and classifying so clients
	// resuming clean traffic do not remain flagged on old errors.
	if tel.errorExploreCount > 0 || tel.ErrorExplorationFlagged {
		_, _ = tel.pruneErrorExploration(nowSec)
	}
	// Slide the 30-minute idle TTL in-place under the single shard lock (zero inner mutex or 2nd clock call).
	sh.sessions.Add(rc.SessionHash, ttlEntry[*SessionTelemetry]{val: tel, expiresAtNano: expNano})
	rc.Telemetry = tel
	if sampleEntry != "" {
		if rc.SessionCookieBound {
			if n := copy(rc.samplePathSnap[:], tel.SamplePaths); n > 0 {
				rc.SamplePaths = rc.samplePathSnap[:n]
			}
		} else {
			rc.samplePathSnap[0] = sampleEntry
			rc.SamplePaths = rc.samplePathSnap[:1]
		}
	}
	if rc.Method != "" && rc.Method != http.MethodGet && rc.Method != http.MethodHead && rc.Method != http.MethodOptions {
		tel.SawWrite = true
		tel.WriteGen++
		tel.LastDecoyGETPath = ""
		tel.LastDecoyGETRepeat = 0
	}
	rc.SessionWriteGen = tel.WriteGen
	rc.StaticCount = tel.StaticCount
	rc.DynamicCount = tel.DynamicCount
	rc.SessionSawWrite = tel.SawWrite
	rc.FormRendered = tel.FormRendered
	rc.FormExpiresAt = tel.FormExpiresAt
	rc.CanaryTripped = tel.CanaryTripped
	rc.ReconConfirmed = tel.ReconConfirmed
	rc.AttackWaveTainted = tel.AttackWaveTainted
	rc.ErrorExplorationFlagged = tel.ErrorExplorationFlagged
	rc.ErrorExplorationRetries = tel.ErrorExplorationRetries
	rc.ErrorExplorationRoutes = tel.ErrorExplorationRoutes
	shadowedNow := s.isLocallyShadowed(rc.SessionHash) || s.isShadowActorCachedPositive(rc.SessionHash)
	rc.Actor = tel.classifyForRequestWithAnomalies(hasBrowserNav, reqQuietLog, anomalies, shadowedNow)
	if declaredOffensiveHarness != "" && !rc.SessionCookieBound && rc.Actor.Class != ActorAIAgent {
		rc.Actor = ActorVerdict{
			Class:            ActorAIAgent,
			Confidence:       0.94,
			Evidence:         evOffensiveAgentHeader,
			DisclosedHarness: declaredOffensiveHarness,
			AdvisoryOnly:     true,
		}
	}
	sh.mu.Unlock()
	// Keep cookie-bound session mutation counts authoritative so a tainted neighbor behind a
	// shared NAT IP can never cause a clean cookie-bound session to appear ja4_mutated. For
	// cookieless callers with a verified client IP, preview the tainted-IP count read-only here
	// (deferring mutations until recordTaintedIPJA4 runs post-KYA/monitor/scanner checks).
	if !rc.SessionCookieBound && s.ja4IPMutations != nil {
		if verifiedIP := authoritativeScannerClientIP(rc); verifiedIP != "" {
			if ipHash := s.HashIPForDecision(verifiedIP); ipHash != "" {
				rc.JA4Mutations = s.ja4IPMutations.PreviewIfTracked(ipHash, ja4Sig, time.Unix(0, nowNano))
			}
		}
	}
	if ja4FirstMutated {
		s.incJA4Mutation(!ja4PromEmitted)
		s.logTelemetry(
			rc,
			"ja4_mutation_detected",
			slog.Int("defense.ja4_mutations", rc.JA4Mutations),
		)
	}
	for _, sigName := range triggeredMedSignals {
		s.incBehavioralSignal(sigName)
	}
	if severalJustFired {
		s.incSeveralSignsAlert()
		s.logTelemetry(
			rc,
			"several_signs_detected",
			slog.String("defense.medium_signals", strings.Join(activeMedNames, ",")),
		)
	}
	if rc.DeclaredAssessment {
		s.logTelemetry(rc, "artex_assessment_announced")
	}
}

func (s *Server) hashExactIPForCredential(rawIP string) string {
	trimmed := strings.TrimSpace(rawIP)
	if trimmed == "" {
		return ""
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return ""
	}
	return s.hmacTag("cred:ip", addr.Unmap().String())[:24]
}

func (s *Server) redisKey(suffix string) string {
	return s.redisPrefix + suffix
}

func (s *Server) markShadowed(sessionHash string) {
	if sessionHash == "" {
		return
	}
	if s.shadowActorCache != nil {
		s.shadowActorCache.Add(sessionHash, true)
	}
	s.shadowed.Add(sessionHash, time.Now())
	s.redis.SetEXAsync(s.redisKey("shadow:"+sessionHash), "1", int(shadowTTL.Seconds()))
}

func (s *Server) isShadowActorCachedPositive(sessionHash string) bool {
	if sessionHash == "" || s.shadowActorCache == nil {
		return false
	}
	val, ok := s.shadowActorCache.Get(sessionHash)
	return ok && val
}

// isShadowedForActor checks local enforcement caches first, then a short-lived classification-only
// cache (60s TTL) backed by a confirmed Valkey MGet lookup (honoring a 5s outage backoff on
// transport failure without caching errors as session misses or touching enforcement `s.shadowed`).
func (s *Server) isShadowedForActor(sessionHash string) bool {
	if sessionHash == "" {
		return false
	}
	if s.isLocallyShadowed(sessionHash) {
		return true
	}
	if s.shadowActorCache != nil {
		if cached, ok := s.shadowActorCache.Get(sessionHash); ok {
			return cached
		}
	}
	if !s.redis.Enabled() {
		return false
	}
	nowMs := time.Now().UnixMilli()
	if nowMs < s.shadowActorBackoffUntil.Load() {
		return false
	}
	key := s.redisKey("shadow:" + sessionHash)
	vals := s.redis.MGet([]string{key})
	if vals == nil {
		s.shadowActorBackoffUntil.Store(nowMs + int64((5*time.Second)/time.Millisecond))
		return false
	}
	hit := vals[key] == "1"
	if s.shadowActorCache != nil {
		s.shadowActorCache.Add(sessionHash, hit)
	}
	return hit
}

func (s *Server) applyShadowedSessionActor(rc *RequestContext) {
	if rc == nil {
		return
	}
	if rc.Actor.Class == ActorUnknown || rc.Actor.Class == ActorHuman {
		rc.Actor = ActorVerdict{
			Class:      ActorClassicScript,
			Confidence: 0.85,
			Evidence:   evShadowedSession,
		}
	}
}

// isLocallyShadowed checks only the bounded local shadow/voided LRU caches without triggering a
// synchronous Valkey GET, keeping clean 404 responses free of network RTTs.
func (s *Server) isLocallyShadowed(sessionHash string) bool {
	if sessionHash == "" {
		return false
	}
	if _, ok := s.shadowed.Get(sessionHash); ok {
		return true
	}
	if s.isVoidedSession(sessionHash) {
		return true
	}
	return false
}

func (s *Server) isShadowed(sessionHash string) bool {
	if sessionHash == "" {
		return false
	}
	if lastSync, ok := s.shadowed.Get(sessionHash); ok {
		// Only extend local TTL when also renewing the shared Redis marker so replicas stay expiry-aligned.
		if time.Since(lastSync) >= shadowRedisSyncWindow {
			s.markShadowed(sessionHash)
		}
		return true
	}
	if s.isVoidedSession(sessionHash) {
		return true
	}
	if val, ok := s.redis.Get(s.redisKey("shadow:" + sessionHash)); ok && val == "1" {
		s.markShadowed(sessionHash)
		return true
	}
	return false
}

func (s *Server) markFormRendered(sessionHash string, expiresAt time.Time) bool {
	ttlSec := int(time.Until(expiresAt).Seconds())
	if ttlSec < 1 {
		ttlSec = int(sessionTTL.Seconds())
	}
	return s.redis.SetMaxUnix(s.redisKey("form:"+sessionHash), expiresAt.Unix(), ttlSec)
}

func (s *Server) formExpiryFromRedis(sessionHash string, now time.Time) (time.Time, bool) {
	raw, ok := s.redis.Get(s.redisKey("form:" + sessionHash))
	if !ok {
		return time.Time{}, false
	}
	unixSec, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil {
		return time.Time{}, false
	}
	exp := time.Unix(unixSec, 0)
	if !now.Before(exp) {
		return time.Time{}, false
	}
	return exp, true
}

func (s *Server) markSchemaRepair4xx(sessionHash, routeTemplate string, at time.Time) {
	if !s.redis.Enabled() || sessionHash == "" || routeTemplate == "" || at.IsZero() {
		return
	}
	tsUs := at.UnixMicro()
	_ = s.redis.SetMaxPrefixPayloadAsync(
		s.redisKey("srep4xx:"+sessionHash),
		tsUs,
		strconv.FormatInt(tsUs, 10)+"|"+routeTemplate,
		31,
	)
}

func (s *Server) clearSchemaRepair4xxAtAsync(sessionHash string, at time.Time) {
	if !s.redis.Enabled() || sessionHash == "" || at.IsZero() {
		return
	}
	_ = s.redis.SetMaxUnixAsync(s.redisKey("srepclr:"+sessionHash), at.UnixMicro(), 35)
}

type redisSchemaRepairSnapshot struct {
	confirmedExp time.Time
	confirmedOK  bool
	formExp      time.Time
	formOK       bool
	errRoute     string
	errAt        time.Time
	errOK        bool
	clrAt        time.Time
}

// schemaRepairSnapshotFromRedis fetches srepconf, form, srep4xx, and srepclr in a single MGet RTT.
func (s *Server) schemaRepairSnapshotFromRedis(sessionHash string, now time.Time) redisSchemaRepairSnapshot {
	if !s.redis.Enabled() || sessionHash == "" {
		return redisSchemaRepairSnapshot{}
	}
	kConf := s.redisKey("srepconf:" + sessionHash)
	kForm := s.redisKey("form:" + sessionHash)
	kErr := s.redisKey("srep4xx:" + sessionHash)
	kClr := s.redisKey("srepclr:" + sessionHash)
	vals := s.redis.MGet([]string{kConf, kForm, kErr, kClr})
	if len(vals) == 0 {
		return redisSchemaRepairSnapshot{}
	}
	var snap redisSchemaRepairSnapshot
	if rawConf, ok := vals[kConf]; ok {
		if unixSec, err := strconv.ParseInt(strings.TrimSpace(rawConf), 10, 64); err == nil && unixSec > 0 {
			exp := time.Unix(unixSec, 0)
			if now.Before(exp) {
				snap.confirmedExp = exp
				snap.confirmedOK = true
			}
		}
	}
	if rawForm, ok := vals[kForm]; ok {
		if unixSec, err := strconv.ParseInt(strings.TrimSpace(rawForm), 10, 64); err == nil && unixSec > 0 {
			exp := time.Unix(unixSec, 0)
			if now.Before(exp) {
				snap.formExp = exp
				snap.formOK = true
			}
		}
	}
	if rawClr, ok := vals[kClr]; ok {
		if clrUs, err := strconv.ParseInt(strings.TrimSpace(rawClr), 10, 64); err == nil && clrUs > 0 {
			snap.clrAt = time.UnixMicro(clrUs)
		}
	}
	if rawErr, ok := vals[kErr]; ok {
		if tsStr, route, hasSep := strings.Cut(rawErr, "|"); hasSep && route != "" {
			if us, err := strconv.ParseInt(strings.TrimSpace(tsStr), 10, 64); err == nil && us > 0 {
				snap.errRoute = route
				snap.errAt = time.UnixMicro(us)
				snap.errOK = true
			}
		}
	}
	return snap
}

func (s *Server) markSchemaRepairConfirmed(sessionHash string, expiresAt time.Time) {
	if !s.redis.Enabled() || sessionHash == "" {
		return
	}
	ttlSec := int(time.Until(expiresAt).Seconds())
	if ttlSec < 1 {
		ttlSec = int(sessionTTL.Seconds())
	}
	_ = s.redis.SetMaxUnix(s.redisKey("srepconf:"+sessionHash), expiresAt.Unix(), ttlSec)
}

func (s *Server) isFormRenderPath(p string) bool {
	if _, ok := s.formRoutes[p]; ok {
		return true
	}
	for _, pref := range s.formRenderPrefixes {
		if strings.HasPrefix(p, pref) {
			return true
		}
	}
	return false
}

func (s *Server) isStaticPath(p string) bool {
	for _, pref := range s.pol.Routing.StaticPrefixes {
		if strings.HasPrefix(p, pref) {
			return true
		}
	}
	return false
}

// isCrawlerMetaStaticPath identifies static-fast-path metadata files routinely fetched by
// crawlers and scanners that must never award browser subresource StaticCount human credit.
func isCrawlerMetaStaticPath(p string) bool {
	low := strings.ToLower(p)
	if low == "/robots.txt" || low == "/.well-known/security.txt" {
		return true
	}
	if rest, ok := strings.CutPrefix(low, "/sitemap"); ok {
		if rest == "" {
			return true
		}
		c := rest[0]
		return c == '.' || c == '-' || c == '_' || c == '/' || (c >= '0' && c <= '9')
	}
	return false
}

func (s *Server) setProbe(sessionHash string, probe activeProbe) {
	s.probes.Add(sessionHash, probe)
}

func (s *Server) peekProbe(sessionHash string) (activeProbe, bool) {
	return s.probes.Peek(sessionHash)
}

func (s *Server) takeProbe(sessionHash string) (activeProbe, bool) {
	return s.probes.Take(sessionHash)
}

// consumeKYANonce atomically claims a single-use KYA replay key.
// Replay keys are derived solely from the verified signature version + audience (never policy count)
// so adding/removing secondary policies never changes v2 replay claims during rolling upgrades.
func (s *Server) consumeKYANonce(nonce string) bool {
	if s.redis.Enabled() {
		acquired, ok := s.redis.SetNX("kya:"+nonce, "1", int(kyaNonceTTL.Seconds()))
		if ok {
			if !acquired {
				return false
			}
			// Also record locally so hot duplicate replays on the same replica short-circuit immediately.
			s.kyaNonces.CheckAndAddStrict(nonce, struct{}{})
			return true
		}
	}
	return s.kyaNonces.CheckAndAddStrict(nonce, struct{}{})
}

func (s *Server) clientIPForContext(rc *RequestContext) string {
	if rc == nil {
		return ""
	}
	if rc.ClientIPResolved {
		return rc.ClientIP
	}
	return extractClientIP(rc.Headers, s.pol.Session.TrustedXFFHops)
}

func (s *Server) sessionHashFromCookieOrIP(hdrs map[string]string, resolvedIP string, clientIPResolved bool) (string, bool) {
	if cookieVal := extractCookieFromHeader(hdrs["cookie"], s.pol.Session.CookieName); cookieVal != "" {
		return s.hmacTag("sess:cookie", cookieVal)[:16], true
	}
	ip := resolvedIP
	if !clientIPResolved {
		ip = extractClientIP(hdrs, s.pol.Session.TrustedXFFHops)
	}
	if ip == "" {
		return "", false
	}
	// Keep cookieless SessionHash exact-host bound (never /64-widened) so caller-bound
	// form-render proofs and cognitive probe states cannot be shared across sibling IPv6 hosts.
	if exactIP := canonicalActorIP(ip, false); exactIP != "" {
		ip = exactIP
	}
	ua := hdrs["user-agent"]
	// Domain-separated, length-prefixed IP+UA key prevents cross-domain cookie forgery.
	return s.hmacTag("sess:ipua", strconv.Itoa(len(ip))+":"+ip+"|"+strconv.Itoa(len(ua))+":"+ua)[:16], false
}

func (s *Server) sessionHashForContext(rc *RequestContext) (string, bool) {
	if rc != nil && rc.RelaySessionKey != "" {
		// Isolate relayed sessions in their own HMAC domain ("sess:relay"), but leave
		// SessionCookieBound false because site+IP relay keys are not per-visitor cookies
		// and must not qualify for cookie-only NAT-sensitive enforcement.
		return s.hmacTag("sess:relay", rc.RelaySessionKey), false
	}
	return s.sessionHashFromCookieOrIP(rc.Headers, rc.ClientIP, rc.ClientIPResolved)
}

func (s *Server) sessionHashFromHeaders(hdrs map[string]string) string {
	h, _ := s.sessionHashFromCookieOrIP(hdrs, "", false)
	return h
}

// extractCookieFromHeader scans up to maxCookieSegments semicolon-separated cookie segments and
// pre-checks the cookie name before calling http.ParseCookie to avoid per-segment allocations.
func extractCookieFromHeader(rawCookie, wantName string) string {
	if rawCookie == "" || wantName == "" {
		return ""
	}
	scanned := 0
	for seg := range strings.SplitSeq(rawCookie, ";") {
		scanned++
		if scanned > maxCookieSegments {
			break
		}
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		name, _, hasEq := strings.Cut(seg, "=")
		if !hasEq || strings.TrimSpace(name) != wantName {
			continue
		}
		if cookies, err := http.ParseCookie(seg); err == nil {
			for _, c := range cookies {
				if c.Name == wantName && c.Value != "" {
					return c.Value
				}
			}
		}
	}
	return ""
}

// extractClientIP resolves the client IP without trusting spoofable leftmost X-Forwarded-For hops.
// When trustedXFFHops == 0 (e.g. Envoy ClientTrafficPolicy already resolved x-envoy-external-address),
// Envoy's trusted external address takes precedence. When trustedXFFHops > 0 (e.g. CloudFront -> NLB
// -> Envoy without ClientTrafficPolicy), it requires at least trustedXFFHops+1 entries in X-Forwarded-For;
// if the chain is shorter than the trust rule requires, it falls back strictly to Envoy's trusted address
// without accepting an insufficient XFF chain.
func extractClientIP(hdrs map[string]string, trustedXFFHops int) string {
	if trustedXFFHops > 0 {
		if ip := rightmostXFFHop(hdrs["x-forwarded-for"], trustedXFFHops); ip != "" {
			return ip
		}
		return strings.TrimSpace(hdrs["x-envoy-external-address"])
	}
	if ip := strings.TrimSpace(hdrs["x-envoy-external-address"]); ip != "" {
		return ip
	}
	return rightmostXFFHop(hdrs["x-forwarded-for"], 0)
}

// rightmostXFFHop scans X-Forwarded-For from right to left skipping trustedHops non-empty entries,
// returning "" when the chain has fewer than trustedHops+1 non-empty entries.
func rightmostXFFHop(xff string, trustedHops int) string {
	s := strings.TrimSpace(xff)
	if s == "" {
		return ""
	}
	skipped := 0
	for len(s) > 0 {
		idx := strings.LastIndexByte(s, ',')
		var tok string
		if idx >= 0 {
			tok = strings.TrimSpace(s[idx+1:])
			s = s[:idx]
		} else {
			tok = strings.TrimSpace(s)
			s = ""
		}
		if tok == "" {
			continue
		}
		if skipped == trustedHops {
			return tok
		}
		skipped++
	}
	return ""
}

// hmacTag computes a domain-separated HMAC-SHA256 hex digest using a pooled hash.Hash and stack buffers.
// Secondary policies set policyNamespace so their session hashes, watermarks, and shadow receipts are
// isolated from the primary policy while the primary policy's identifiers stay stable across policy count changes.
func (s *Server) hmacBytes(domain string, val []byte) [sha256.Size]byte {
	mac, ok := s.hmacPool.Get().(hash.Hash)
	if !ok {
		mac = hmac.New(sha256.New, s.hashSaltBytes)
	}
	mac.Reset()
	if s.policyNamespace {
		_, _ = io.WriteString(mac, s.pol.Name)
		_, _ = mac.Write([]byte{0})
	}
	_, _ = io.WriteString(mac, domain)
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write(val)
	var sum [sha256.Size]byte
	mac.Sum(sum[:0])
	s.hmacPool.Put(mac)
	return sum
}

func (s *Server) hmacTag(domain, val string) string {
	mac, ok := s.hmacPool.Get().(hash.Hash)
	if !ok {
		mac = hmac.New(sha256.New, s.hashSaltBytes)
	}
	mac.Reset()
	if s.policyNamespace {
		_, _ = io.WriteString(mac, s.pol.Name)
		_, _ = mac.Write([]byte{0})
	}
	_, _ = io.WriteString(mac, domain)
	_, _ = mac.Write([]byte{0})
	_, _ = io.WriteString(mac, val)
	var sum [sha256.Size]byte
	mac.Sum(sum[:0])
	s.hmacPool.Put(mac)
	var hexBuf [sha256.Size * 2]byte
	hex.Encode(hexBuf[:], sum[:])
	return string(hexBuf[:])
}

// normalizePath canonicalizes request and policy paths to defeat traversal/slash bypasses
// (e.g. /static/../api/submit, //api/submit, /api/submit/, /api/%73ubmit).
// Returns (cleanPath, suspicious) where suspicious is true if the raw path contained dot-segments,
// duplicate slashes, backslashes, or encoded slash/dot traversal sequences.
func normalizePath(raw string) (string, bool) {
	noQuery, _, _ := strings.Cut(raw, "?")
	if noQuery == "" {
		return "/", false
	}
	low := strings.ToLower(noQuery)
	suspicious := strings.Contains(noQuery, "//") ||
		strings.Contains(noQuery, "..") ||
		strings.Contains(noQuery, "/./") ||
		strings.HasSuffix(noQuery, "/.") ||
		strings.ContainsRune(noQuery, '\\') ||
		strings.ContainsRune(noQuery, '\x00') ||
		strings.Contains(low, "%00") ||
		strings.Contains(low, "%2e") ||
		strings.Contains(low, "%2f") ||
		strings.Contains(low, "%5c") ||
		strings.HasSuffix(noQuery, ";") ||
		strings.HasSuffix(low, "%3b") ||
		strings.HasSuffix(noQuery, " ") ||
		strings.HasSuffix(noQuery, "\t") ||
		strings.HasSuffix(low, "%20") ||
		strings.HasSuffix(low, "%09")

	decoded := noQuery
	if strings.ContainsRune(noQuery, '%') {
		if unesc, err := url.PathUnescape(noQuery); err == nil {
			decoded = unesc
			if strings.Contains(decoded, "..") ||
				strings.ContainsRune(decoded, '\\') ||
				strings.ContainsRune(decoded, '\x00') ||
				strings.HasSuffix(decoded, ";") ||
				strings.HasSuffix(decoded, " ") ||
				strings.HasSuffix(decoded, "\t") {
				suspicious = true
			}
		} else {
			suspicious = true
		}
	}
	if !strings.HasPrefix(decoded, "/") {
		decoded = "/" + decoded
	}
	cleaned := path.Clean(decoded)
	if len(cleaned) > 1 {
		cleaned = strings.TrimRight(cleaned, "/")
		if cleaned == "" {
			cleaned = "/"
		}
	}
	return cleaned, suspicious
}
