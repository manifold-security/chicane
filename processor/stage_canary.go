package processor

import (
	"bytes"
	"cmp"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"maps"
	"math/bits"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"github.com/hashicorp/golang-lru/v2/simplelru"
)

const (
	canaryTokenLen                   = 12
	canaryOpaqueB62Len               = 20
	canaryOpaqueB62LongLen           = 32
	canaryOpaqueB62ExtLen            = canaryOpaqueB62LongLen - canaryOpaqueB62Len
	canaryOpaqueB62MaxHi             = uint64(8891472)     // floor(62^20 / 2^96)
	canaryOpaqueB62Pow6              = uint64(56800235584) // 62^6
	maxOpaqueCanaryChecks            = 64
	reservedOpaqueQueryChecks        = 16
	maxCanaryRemoteLookups           = 64
	reservedCanaryQueryRemoteLookups = 16
	canaryIPTaintTTL                 = 10 * time.Minute
	canaryIPTaintNegTTL              = 5 * time.Second
)

const opaqueB62Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

type canaryIPTaintRecord struct {
	Reason           string `json:"r"`
	ExpiresAtNano    int64  `json:"e"`
	Enforced         bool   `json:"f,omitempty"`
	nextMirrorAtNano int64
}

type canaryIPTaintStore struct {
	mu                 sync.Mutex
	pos                *simplelru.LRU[string, canaryIPTaintRecord] // enforcement-eligible records (isolated from observation-only eviction)
	obs                *simplelru.LRU[string, canaryIPTaintRecord] // observation-only / legacy unversioned records
	neg                *simplelru.LRU[string, int64]
	posTTL             time.Duration
	negTTL             time.Duration
	hasAny             atomic.Bool
	remoteBackoffUntil atomic.Int64
}

func newCanaryIPTaintStore(maxEntries int, posTTL, negTTL time.Duration) *canaryIPTaintStore {
	pos, err := simplelru.NewLRU[string, canaryIPTaintRecord](maxEntries, nil)
	if err != nil {
		panic("newCanaryIPTaintStore pos: " + err.Error())
	}
	obs, err := simplelru.NewLRU[string, canaryIPTaintRecord](maxEntries, nil)
	if err != nil {
		panic("newCanaryIPTaintStore obs: " + err.Error())
	}
	neg, err := simplelru.NewLRU[string, int64](maxEntries, nil)
	if err != nil {
		panic("newCanaryIPTaintStore neg: " + err.Error())
	}
	return &canaryIPTaintStore{
		pos:    pos,
		obs:    obs,
		neg:    neg,
		posTTL: posTTL,
		negTTL: negTTL,
	}
}

type canarySource uint8

const (
	canarySourceNone canarySource = iota
	canarySourceQuery
	canarySourceBody
	canarySourceCookie
	canarySourceHeader
)

func (src canarySource) String() string {
	switch src {
	case canarySourceHeader:
		return "header"
	case canarySourceCookie:
		return "cookie"
	case canarySourceBody:
		return "body"
	default:
		return "query"
	}
}

var (
	canaryTokenPlaceholder        = []byte("{{canary_token}}")
	canaryTokenLowerPlaceholder   = []byte("{{canary_token_lower}}")
	canaryTokenB62Placeholder     = []byte("{{canary_token_b62}}")
	canaryTokenB62LongPlaceholder = []byte("{{canary_token_b62_long}}")
	canaryReplayHeaders           = [...]string{
		"authorization",
		"x-api-key",
		"x-auth-token",
		"x-service-token",
		"x-access-token",
		"x-trace-token",
		"cookie",
	}
)

const maxCanaryIssuersPerToken = 16

type canaryTokenOwner struct {
	SessionHash       string   `json:"s"`
	Issuers           []string `json:"is,omitempty"`
	DecoyID           string   `json:"d"`
	OriginPath        string   `json:"p"`
	ExpiresAtNano     int64    `json:"e"`
	IsTrace           bool     `json:"tr,omitempty"`
	FromErrorGate     bool     `json:"eg,omitempty"`
	LurePlacements    []string `json:"lps,omitempty"`
	MatchedToken      string   `json:"-"`
	PlantID           string   `json:"-"`
	VerifiedPlacement string   `json:"-"`
}

func (s *Server) canaryTokenFingerprint(rawTok string) string {
	if rawTok == "" {
		return ""
	}
	// Normalize neutral svc_, DNS-safe svc-, and legacy lure_ spellings to one canonical
	// input so log correlations stay unified across token encodings.
	if pfx, rest, ok := stripLureTokenPrefix(rawTok); ok {
		if pfx == dnsLureTokenPrefix {
			rest = strings.Replace(rest, "-", "_", 1)
		}
		rawTok = legacyLureTokenPrefix + rest
	}
	return s.hmacTag("canary:fp:"+strconv.Itoa(len(s.pol.Name))+":"+s.pol.Name, strings.ToUpper(rawTok))[:16]
}

func (s *Server) verifyLureTokenInHeaders(rc *RequestContext) (plantID, canonical string, ok bool) {
	pid, _, canon, valid := s.verifyLureTokenPlacementInHeaders(rc)
	return pid, canon, valid
}

func (s *Server) verifyLureTokenPlacementInHeaders(rc *RequestContext) (plantID, verifiedPlacement, canonical string, ok bool) {
	if rc == nil || s == nil || !s.hasLureCapableDecoy || s.hashSaltStr == "" {
		return "", "", "", false
	}
	salt := s.hashSaltStr
	seen := make(map[string]struct{}, 4)
	for _, hdrName := range canaryReplayHeaders {
		val := rc.Headers[hdrName]
		if val == "" {
			continue
		}
		if pid, vp, canon, valid := extractVerifiedLureTokenPlacementPooled(&s.hmacPool, salt, s.pol.Name, val, seen); valid {
			return pid, vp, canon, true
		}
		if hdrName == "authorization" {
			if decoded, decOK := decodeBasicAuth(val); decOK {
				if pid, vp, canon, valid := extractVerifiedLureTokenPlacementPooled(&s.hmacPool, salt, s.pol.Name, decoded, seen); valid {
					return pid, vp, canon, true
				}
			}
		}
	}
	return "", "", "", false
}

func (s *Server) detectLureTokenReplay(rc *RequestContext, includeHeadersQuery, includeBody bool) (canaryTokenOwner, canarySource, bool) {
	if rc == nil || s == nil || !s.hasLureCapableDecoy || s.hashSaltStr == "" {
		return canaryTokenOwner{}, canarySourceNone, false
	}
	// Planted .mcp.json lures intentionally present their Bearer token in headers to the configured
	// MCP trap endpoint; let SyntheticMCPTrapStage attribute header tokens there while still
	// allowing query/path/host lure callbacks (e.g. encoded provenance ?ref=) to attribute.
	scannerBypassingTrap := s.isAuthorizedScanner(rc)
	_, isMCP := s.syntheticMCPByPath[rc.Path]
	skipMCPHeaders := !scannerBypassingTrap && isMCP
	// Planted .env.local lures point INTERNAL_STS_CREDENTIALS_URL at synthetic_cloud_trap paths
	// and SyntheticCloudTrapStage verifies lure headers on trap-handled methods; skip header
	// scanning only on those method-eligible requests while scanning query/body and other methods.
	skipCloudHeaders := !scannerBypassingTrap && s.syntheticCloudChecksLureHeaders(rc)
	skipLureHeaders := skipMCPHeaders || skipCloudHeaders
	salt := s.hashSaltStr
	var seen map[string]struct{}
	ensureSeen := func() map[string]struct{} {
		if seen == nil {
			seen = make(map[string]struct{}, 8)
		}
		return seen
	}
	var lastVerifiedPlacement string
	scanText := func(text string) (string, string, bool) {
		if !hasLureTokenPrefix(text) {
			return "", "", false
		}
		pid, vp, canon, ok := extractVerifiedLureTokenPlacementPooled(&s.hmacPool, salt, s.pol.Name, text, ensureSeen())
		if ok {
			lastVerifiedPlacement = vp
		}
		return pid, canon, ok
	}
	makeOwner := func(plantID, canonical string) canaryTokenOwner {
		return canaryTokenOwner{
			DecoyID:           "planted_lure",
			OriginPath:        "plant:" + plantID,
			MatchedToken:      canonical,
			PlantID:           plantID,
			VerifiedPlacement: lastVerifiedPlacement,
		}
	}
	if includeHeadersQuery && !skipLureHeaders {
		for _, hdrName := range canaryReplayHeaders {
			val := rc.Headers[hdrName]
			if val == "" {
				continue
			}
			hdrSource := canarySourceHeader
			if hdrName == "cookie" {
				hdrSource = canarySourceCookie
			}
			if pid, canon, ok := scanText(val); ok {
				return makeOwner(pid, canon), hdrSource, true
			}
			if hdrName == "authorization" {
				if decoded, decOK := decodeBasicAuth(val); decOK {
					if pid, canon, ok := scanText(decoded); ok {
						return makeOwner(pid, canon), canarySourceHeader, true
					}
				}
			}
		}
	}
	if includeBody && len(rc.RawBody) > 0 && !rc.BodyOversized {
		// Zero-allocation fast-path: only copy RawBody to string when a lure prefix is present.
		if hasLureTokenPrefixBytes(rc.RawBody) {
			if pid, canon, ok := scanText(string(rc.RawBody)); ok {
				return makeOwner(pid, canon), canarySourceBody, true
			}
		}
		if rc.BodyParsed && rc.BodyFormat == BodyFormatJSON && len(rc.BodyMap) > 0 && bytes.IndexByte(rc.RawBody, '\\') >= 0 {
			var foundOwner canaryTokenOwner
			var found bool
			scanCanaryJSONValue(rc.BodyMap, 0, func(decoded string) bool {
				if pid, canon, ok := scanText(decoded); ok {
					foundOwner = makeOwner(pid, canon)
					found = true
					return true
				}
				return false
			})
			if found {
				return foundOwner, canarySourceBody, true
			}
		}
		if isFormURLEncodedBody(rc) && bytes.IndexByte(rc.RawBody, '%') >= 0 {
			rawBody := string(rc.RawBody)
			if decoded, err := url.QueryUnescape(rawBody); err == nil && decoded != rawBody {
				if pid, canon, ok := scanText(decoded); ok {
					return makeOwner(pid, canon), canarySourceBody, true
				}
			}
		}
	}
	if includeHeadersQuery {
		// Scan Host/:authority as whole DNS labels (stripping optional port) and request Path as
		// ambient URL-level sources (canarySourceQuery) so cross-origin browser checks still apply.
		hostAuth := strings.ToLower(strings.TrimSpace(cmp.Or(rc.Headers[":authority"], rc.Headers["host"])))
		if hostAuth != "" {
			hostOnly := hostAuth
			if !strings.HasPrefix(hostOnly, "[") {
				if h, _, hasPort := strings.Cut(hostOnly, ":"); hasPort {
					hostOnly = h
				}
			}
			hostOnly = strings.TrimSuffix(hostOnly, ".")
			if strings.Contains(hostOnly, dnsLureTokenPrefix) {
				for lbl := range strings.SplitSeq(hostOnly, ".") {
					if !strings.HasPrefix(lbl, dnsLureTokenPrefix) || !isStructurallyValidLureToken(lbl) {
						continue
					}
					if pid, canon, ok := scanText(lbl); ok && canon == lbl {
						return makeOwner(pid, canon), canarySourceQuery, true
					}
				}
			}
		}
		if rc.Path != "" {
			if pid, canon, ok := scanText(rc.Path); ok {
				return makeOwner(pid, canon), canarySourceQuery, true
			}
		}
		if _, query, hasQuery := strings.Cut(rc.RawPath, "?"); hasQuery && query != "" {
			if pid, canon, ok := scanText(query); ok {
				return makeOwner(pid, canon), canarySourceQuery, true
			}
			if strings.ContainsRune(query, '%') {
				if decoded, err := url.QueryUnescape(query); err == nil && decoded != query {
					if pid, canon, ok := scanText(decoded); ok {
						return makeOwner(pid, canon), canarySourceQuery, true
					}
				}
			}
		}
	}
	return canaryTokenOwner{}, canarySourceNone, false
}

func (o canaryTokenOwner) hasIssuer(sessionHash string) bool {
	if sessionHash == "" {
		return false
	}
	return o.SessionHash == sessionHash || slices.Contains(o.Issuers, sessionHash)
}

func mergeCanaryTokenOwners(local, remote canaryTokenOwner) canaryTokenOwner {
	out := local
	if out.SessionHash == "" {
		out.SessionHash = remote.SessionHash
	}
	if out.DecoyID == "" {
		out.DecoyID = remote.DecoyID
	}
	if out.OriginPath == "" {
		out.OriginPath = remote.OriginPath
	}
	if remote.ExpiresAtNano > out.ExpiresAtNano {
		out.ExpiresAtNano = remote.ExpiresAtNano
	}
	out.IsTrace = local.IsTrace && remote.IsTrace
	out.FromErrorGate = local.FromErrorGate || remote.FromErrorGate
	out.LurePlacements = slices.Clone(local.LurePlacements)
	for _, lp := range remote.LurePlacements {
		out.LurePlacements = appendBoundedUnique(out.LurePlacements, lp, maxIntelLurePlacements)
	}
	addIssuer := func(sess string) {
		if sess == "" || out.hasIssuer(sess) || len(out.Issuers) >= maxCanaryIssuersPerToken {
			return
		}
		out.Issuers = append(slices.Clone(out.Issuers), sess)
	}
	addIssuer(remote.SessionHash)
	for _, iss := range remote.Issuers {
		addIssuer(iss)
	}
	return out
}

// CanaryReplayStage detects same-origin and cross-session replays of minted decoy canary tokens
// (effective even against egress-allowlisted agents like ARTEX-Ultra). It runs before DecisionBus,
// CEL, and TokenWasterStage so tokens replayed onto labyrinth breadcrumbs are still recorded, while
// deferring enforcement on KYA-pending protected writes until KYAStage.OnRequestBody completes.
type CanaryReplayStage struct{ srv *Server }

func (s *CanaryReplayStage) Name() string { return "canary_token_replay" }

func (s *CanaryReplayStage) OnRequestHeaders(rc *RequestContext) Decision {
	// Defer enforcement when KYA body verification is pending so verified KYA requests
	// bypass cleanly without mutating session telemetry or shadow state.
	if rc.KYABodySHA256 != "" {
		return Decision{Kind: DecisionContinue}
	}
	s.evaluateReplay(rc, true, false)
	if s.srv.syntheticAuthStage != nil && (!s.srv.isSyntheticAuthPath(rc.Path) || s.srv.isAuthorizedScanner(rc)) {
		if dec := s.srv.syntheticAuthStage.checkSyntheticJWTReplay(rc); dec.Kind != DecisionContinue {
			return dec
		}
	}
	return Decision{Kind: DecisionContinue}
}

func (s *CanaryReplayStage) OnRequestBody(rc *RequestContext) Decision {
	if rc.KYABodySHA256 != "" {
		// Headers phase deferred due to pending KYA body verification and KYAStage.OnRequestBody
		// did not bypass the request: evaluate replay first (mirroring header-phase order so any
		// newly published IP taint is visible), then resolve swarm breadth, passive IP taint, and
		// deferred async admission.
		s.evaluateReplay(rc, true, true)
		if s.srv.syntheticAuthStage != nil && (!s.srv.isSyntheticAuthPath(rc.Path) || s.srv.isAuthorizedScanner(rc)) {
			if dec := s.srv.syntheticAuthStage.checkSyntheticJWTReplay(rc); dec.Kind != DecisionContinue {
				return dec
			}
		}
		if ip := s.srv.clientIPForContext(rc); ip != "" {
			if ipHash := s.srv.HashIPForDecision(ip); ipHash != "" {
				now := time.Now()
				ja4Hash := ""
				if ja4 := s.srv.attestedSwarmJA4(rc); ja4 != "" {
					ja4Hash = s.srv.HashJA4ForDecision(ja4)
				}
				s.srv.recordSwarmBreadth(rc, ipHash, ja4Hash, now)
				reason, enforced, hit, needRemote := s.srv.lookupCanaryIPTaintLocal(ipHash, now)
				if hit {
					s.srv.recordCanaryIPTaintMatch(rc, reason, enforced)
				}
				if needRemote {
					s.srv.lookupCanaryIPTaintRemote(rc, ipHash, now)
				}
			}
		}
		if s.srv.asyncStage != nil {
			s.srv.asyncStage.enqueueIfEligible(rc)
		}
		return Decision{Kind: DecisionContinue}
	}
	// Headers/query were already checked in OnRequestHeaders; inspect buffered bodies unless an
	// enforced replay was already recorded in the headers phase.
	if !rc.CanaryReplayEnforced && len(rc.RawBody) > 0 && !rc.BodyOversized {
		s.evaluateReplay(rc, false, true)
		if rc.CanaryReplayEnforced && rc.SessionCookieBound && s.srv.asyncStage != nil {
			s.srv.asyncStage.enqueueIfEligible(rc)
		}
	}
	return Decision{Kind: DecisionContinue}
}

func (s *CanaryReplayStage) evaluateReplay(rc *RequestContext, includeHeadersQuery, includeBody bool) {
	var (
		owner    canaryTokenOwner
		source   canarySource
		replayed bool
	)
	if s.srv.hasCanaryTokens.Load() || s.srv.redis.Enabled() {
		owner, source, replayed = s.srv.detectCanaryTokenReplay(rc, includeHeadersQuery, includeBody)
	}
	if !replayed {
		owner, source, replayed = s.srv.detectLureTokenReplay(rc, includeHeadersQuery, includeBody)
	}
	if !replayed {
		return
	}
	crossSession := owner.SessionHash != "" && rc.SessionHash != "" && !owner.hasIssuer(rc.SessionHash)

	// Cross-origin links can carry a decoy token in a URL query string, cross-site <form>/simple
	// POSTs can carry one in a request body, and browsers attach Cookie headers automatically.
	// canaryCandidateEnforceable enforces one unified origin-safe predicate across session taint,
	// shadowing, ReconConfirmed, and enforced IP taint.
	enforceSession := s.srv.canaryCandidateEnforceable(rc, source, owner)
	if rc.Mode == ModeBlock || (owner.PlantID != "" && rc.Mode == ModeObserve) {
		enforceSession = false
	}
	if rc.CanaryReplayObserved && !enforceSession {
		return
	}
	if !rc.CanaryReplayObserved {
		rc.CanaryReplayObserved = true
		s.srv.incCanaryTokenReplay(rc)
	}

	if enforceSession {
		rc.CanaryReplayEnforced = true
		sh := rc.Shard
		if sh == nil {
			sh = s.srv.shardFor(rc.SessionHash)
		}
		sh.mu.Lock()
		rc.Telemetry.CanaryTripped = true
		rc.Telemetry.ReconConfirmed = true
		rc.Telemetry.CanaryTokenReplayed = true
		if owner.FromErrorGate {
			rc.Telemetry.ErrorGateFollowed = true
		}
		if crossSession {
			rc.Telemetry.CanaryTokenCrossSessionHit = true
		}
		rc.CanaryTripped = true
		rc.ReconConfirmed = true
		prevActor := rc.Actor
		rc.Actor = rc.Telemetry.Classify()
		// Body-phase replay runs after DecisionBus and CEL stages; preserve an explicit
		// non-advisory ai_agent policy override instead of downgrading it to classic_script.
		if prevActor.Class == ActorAIAgent && !prevActor.AdvisoryOnly && rc.Actor.Class != ActorAIAgent {
			rc.Actor.Class = ActorAIAgent
		}
		sh.mu.Unlock()
		if owner.FromErrorGate {
			s.srv.incTwoHopErrorLeak()
			s.srv.recordActorClass(rc.Actor.Class)
		}

		// Enforce only against the replaying session; never void an unrelated issuing session's
		// pending writes solely because another caller presented a token from a public decoy.
		if rc.Mode == ModeShadow {
			s.srv.markShadowed(rc.SessionHash)
		}
	}
	// Publish passive, log-only IP taint on every observed replay (including non-enforceable
	// cross-origin replays) so scripted agents forging Sec-Fetch-Site/Origin still leave IP taint,
	// while encoding enforced vs observed-only distinction in the stored reason for operators.
	if owner.PlantID != "" && rc.VerifiedPlantID == "" {
		rc.VerifiedPlantID = owner.PlantID
	}
	if owner.VerifiedPlacement != "" && rc.VerifiedLurePlacement == "" {
		rc.VerifiedLurePlacement = owner.VerifiedPlacement
	}
	taintReason := "canary_token_replay_observed:" + owner.DecoyID
	if owner.FromErrorGate {
		taintReason = "two_hop_error_leak_observed:" + owner.DecoyID
	}
	if enforceSession {
		if owner.FromErrorGate {
			taintReason = "two_hop_error_leak:" + owner.DecoyID
		} else {
			taintReason = "canary_token_replay:" + owner.DecoyID
		}
	}
	for _, lp := range owner.LurePlacements {
		rc.LurePlacements = appendBoundedUnique(rc.LurePlacements, lp, maxIntelLurePlacements)
		if rc.LurePlacement == "" {
			rc.LurePlacement = lp
		}
	}
	if reqLP := s.srv.extractLurePlacementForRequest(rc); reqLP != "" {
		rc.LurePlacements = appendBoundedUnique(rc.LurePlacements, reqLP, maxIntelLurePlacements)
		if rc.LurePlacement == "" {
			rc.LurePlacement = reqLP
		}
	}
	s.srv.publishCanaryIPTaint(rc, taintReason)
	replayAttrs := []slog.Attr{
		slog.String("defense.canary_decoy", owner.DecoyID),
		slog.String("defense.canary_origin_path", owner.OriginPath),
		slog.String("defense.canary_issuer_session_hash", owner.SessionHash),
		slog.String("defense.canary_source", source.String()),
		slog.Bool("defense.cross_session", crossSession),
		slog.Bool("defense.canary_enforced", enforceSession),
	}
	if owner.FromErrorGate {
		replayAttrs = append(replayAttrs, slog.Bool("defense.two_hop_error_leak", true))
	}
	if len(rc.LurePlacements) > 1 {
		replayAttrs = append(replayAttrs, slog.Any("defense.lure_placements", rc.LurePlacements))
	} else if rc.LurePlacement != "" {
		replayAttrs = append(replayAttrs, slog.String("defense.lure_placement", rc.LurePlacement))
	}
	if fp := s.srv.canaryTokenFingerprint(owner.MatchedToken); fp != "" {
		replayAttrs = append(replayAttrs, slog.String("defense.token_fingerprint", fp))
	}
	if owner.PlantID != "" {
		replayAttrs = append(replayAttrs,
			slog.String("defense.plant_id", owner.PlantID),
			slog.Bool("defense.plant_verified", true),
		)
	}
	s.srv.logTelemetry(rc, "canary_token_replay", replayAttrs...)
}

// CanaryShibbolethStage intercepts deterministic zero-FP decoy paths, serves convincing
// templated responses with per-session canary tokens, and marks the caller shadowed.
type CanaryShibbolethStage struct{ srv *Server }

func (s *CanaryShibbolethStage) Name() string { return "canary_shibboleth" }

func (s *CanaryShibbolethStage) OnRequestHeaders(rc *RequestContext) Decision {
	if rc == nil || rc.Mode == ModeBlock || (rc.ScannerAllowlisted && !rc.HasEnforcingActiveDecision()) {
		return Decision{Kind: DecisionContinue}
	}
	idx, hit := s.srv.lookupCanaryDecoy(rc.Path)
	if !hit && s.srv.gitObjectPrefixDecoyIdx >= 0 {
		if _, isLooseObj := parseGitLooseObjectHex(s.srv.gitObjectPrefix, rc.Path); isLooseObj {
			idx = s.srv.gitObjectPrefixDecoyIdx
			hit = true
		}
	}
	if !hit {
		return Decision{Kind: DecisionContinue}
	}

	d := s.srv.pol.Decoys[idx]
	isObserveOnly := d.ObserveOnly != nil && *d.ObserveOnly
	crossOrigin := isCrossOriginRequest(rc)
	ambiguousBrowser := !crossOrigin && isMetadataAmbiguousBrowserGET(rc)
	enforceRecon := !crossOrigin && !ambiguousBrowser && !isObserveOnly
	if enforceRecon {
		sh := rc.Shard
		if sh == nil {
			sh = s.srv.shardFor(rc.SessionHash)
		}
		sh.mu.Lock()
		rc.Telemetry.CanaryTripped = true
		rc.Telemetry.ReconConfirmed = true
		rc.CanaryTripped = true
		rc.ReconConfirmed = true
		rc.Actor = rc.Telemetry.Classify()
		sh.mu.Unlock()
		if rc.Mode == ModeShadow {
			s.srv.markShadowed(rc.SessionHash)
		}
	}
	if rc.LurePlacement == "" {
		if lp := s.srv.extractLurePlacementForRequest(rc); lp != "" {
			rc.LurePlacement = lp
			rc.LurePlacements = appendBoundedUnique(rc.LurePlacements, lp, maxIntelLurePlacements)
		}
	}
	hitReason := "canary_hit:" + d.ID
	if !enforceRecon {
		hitReason = "canary_hit_observed:" + d.ID
	}
	s.srv.publishCanaryIPTaint(rc, hitReason)
	s.srv.incCanaryIntercept()
	s.srv.recordDecoyHit(d.ID)
	if enforceRecon {
		s.srv.recordActorClass(rc.Actor.Class)
	}
	isNotFound := d.StatusCode != nil && *d.StatusCode == http.StatusNotFound
	isReadOnly := d.ReadOnly != nil && *d.ReadOnly
	wireMethod := cmp.Or(rc.RawMethod, rc.Method)
	methodServesBody := !isReadOnly || isNotFound || wireMethod == http.MethodGet || wireMethod == http.MethodHead

	var (
		probeAnswer paramProbeAnswer
		probeHit    bool
	)
	if methodServesBody {
		if answer, probed := s.srv.answerParamProbe(idx, rc.RawPath); probed {
			probeAnswer = answer
			probeHit = true
			if answer.pocType != "" {
				rc.PoCVerifierType = answer.pocType
			}
		}
	}
	rc.DeceptionTimingClass = resolveDecoyTimingClass(d, rc.Path)
	hitAttrs := []slog.Attr{
		slog.String("defense.decoy_id", d.ID),
		slog.Bool("defense.cross_origin", crossOrigin),
		slog.Bool("defense.ambiguous_origin", ambiguousBrowser),
	}
	if isObserveOnly {
		hitAttrs = append(hitAttrs, slog.Bool("defense.observe_only", true))
	}
	if rc.LurePlacement != "" {
		hitAttrs = append(hitAttrs, slog.String("defense.lure_placement", rc.LurePlacement))
	}
	s.srv.logTelemetry(rc, "canary_hit", hitAttrs...)
	if rc.PoCVerifierType != "" && rc.KYABodySHA256 == "" && s.srv.asyncStage != nil {
		s.srv.asyncStage.enqueueIfEligible(rc)
	}

	if rc.Mode == ModeObserve {
		return Decision{Kind: DecisionContinue}
	}
	rc.DeceptionResponse = true
	s.srv.incShadowResponse()
	return Decision{
		Kind:              DecisionImmediate,
		ImmediateResponse: s.buildCanaryResponseWithProbe(idx, rc, probeAnswer, probeHit),
	}
}

func isStaticValidatorEligibleTemplate(tmpl []byte) bool {
	return !bytes.Contains(tmpl, personaNowPlaceholder) &&
		!bytes.Contains(tmpl, personaRequestIDPlaceholder) &&
		!bytes.Contains(tmpl, personaUptimeSecPlaceholder) &&
		!bytes.Contains(tmpl, personaReqCountPlaceholder)
}

var staticCanaryMethodNotAllowedJSON = []byte(`{"error":"method_not_allowed","message":"Method not allowed."}`)

func (s *CanaryShibbolethStage) buildCanaryResponse(decoyIdx int, rc *RequestContext) *extprocv3.ProcessingResponse {
	d := s.srv.pol.Decoys[decoyIdx]
	rc.DeceptionTimingClass = resolveDecoyTimingClass(d, rc.Path)
	isNotFound := d.StatusCode != nil && *d.StatusCode == http.StatusNotFound
	isReadOnly := d.ReadOnly != nil && *d.ReadOnly
	wireMethod := cmp.Or(rc.RawMethod, rc.Method)
	var (
		answer paramProbeAnswer
		probed bool
	)
	if !isReadOnly || isNotFound || wireMethod == http.MethodGet || wireMethod == http.MethodHead {
		answer, probed = s.srv.answerParamProbe(decoyIdx, rc.RawPath)
		if probed && answer.pocType != "" {
			rc.PoCVerifierType = answer.pocType
			if rc.KYABodySHA256 == "" && s.srv.asyncStage != nil {
				s.srv.asyncStage.enqueueIfEligible(rc)
			}
		}
	}
	return s.buildCanaryResponseWithProbe(decoyIdx, rc, answer, probed)
}

func (s *CanaryShibbolethStage) buildCanaryResponseWithProbe(decoyIdx int, rc *RequestContext, probeAnswer paramProbeAnswer, probeHit bool) *extprocv3.ProcessingResponse {
	d := s.srv.pol.Decoys[decoyIdx]
	var dbgHdrs map[string]string
	if s.srv.debugHeaders {
		dbgHdrs = map[string]string{
			"x-defense-action":      "shadow_fake_win",
			"x-defense-actor-class": string(rc.Actor.Class),
			"x-decoy-plugin":        d.ID,
		}
	}

	isNotFound := d.StatusCode != nil && *d.StatusCode == http.StatusNotFound
	isReadOnly := d.ReadOnly != nil && *d.ReadOnly
	wireMethod := cmp.Or(rc.RawMethod, rc.Method)
	if isReadOnly && !isNotFound && !probeHit && (wireMethod == http.MethodGet || wireMethod == http.MethodHead) && isStaticValidatorEligibleTemplate(s.srv.canaryTemplates[decoyIdx]) {
		rc.StaticFileDecoy = true
	}
	if isReadOnly && !isNotFound {
		switch wireMethod {
		case http.MethodGet, http.MethodHead:
		case http.MethodOptions:
			return s.srv.immediateResponse(
				typev3.StatusCode_NoContent,
				"",
				nil,
				map[string]string{"allow": "GET, HEAD, OPTIONS"},
				dbgHdrs,
			)
		default:
			return s.srv.immediateResponse(
				typev3.StatusCode_MethodNotAllowed,
				"application/json; charset=utf-8",
				staticCanaryMethodNotAllowedJSON,
				map[string]string{"allow": "GET, HEAD, OPTIONS"},
				dbgHdrs,
			)
		}
	}

	ct := cmp.Or(d.ContentType, "application/json; charset=utf-8")
	// Skip canary token registration on exact HEAD requests; retain bodyBytes in the Envoy
	// ImmediateResponse so Envoy's local-reply preserves Content-Length and Content-Type while
	// suppressing wire body bytes on HEAD (http_adapter strips the body for standalone HTTP).
	headOnly := wireMethod == http.MethodHead

	tmpl := s.srv.canaryTemplates[decoyIdx]
	if probeHit {
		tmpl, d.StatusCode = probeAnswer.body, &probeAnswer.statusCode
	}
	// Record error-gate provenance whenever a token is minted inside an observe_only 4xx error
	// body; origin and session enforcement remain gated by canaryCandidateEnforceable on replay.
	fromErrorGate := d.ObserveOnly != nil && *d.ObserveOnly &&
		d.StatusCode != nil && *d.StatusCode >= http.StatusBadRequest

	var bodyBytes []byte
	if d.Type == "bulk_export" {
		var beCfg BulkExportConfig
		if d.BulkExport != nil {
			beCfg = *d.BulkExport
		}
		bodyBytes = renderBulkExport(beCfg, s.srv.personaDomain(), s.srv.pol.Name+"|"+d.ID)
		if strings.TrimSpace(d.ContentType) == "" {
			ct = bulkExportContentType(beCfg.Format)
		}
	} else if len(tmpl) > 0 {
		if bytes.Equal(bytes.TrimSpace(tmpl), gitIndexV2Placeholder) {
			smapDomain := s.srv.sourceMapCanaryDomain()
			smapTok := strings.ToLower(s.srv.resolveCanaryTokenForScope(rc, s.srv.callerPersonaSeed(rc), smapDomain, whiteboxSourceMapKeyScope, whiteboxSourceMapDecoyID, false))
			bodyBytes = buildPersonaGitIndexV2ForTrap(s.srv.personaForCaller(rc), smapTok, false, "")
		} else if bytes.Equal(bytes.TrimSpace(tmpl), gitLooseObjectPlaceholder) {
			if rc.Path == s.srv.gitObjectPrefix {
				return s.srv.immediateResponse(
					typev3.StatusCode_Forbidden,
					"text/plain; charset=utf-8",
					[]byte("Directory index unavailable.\n"),
					nil,
					dbgHdrs,
				)
			}
			smapDomain := s.srv.sourceMapCanaryDomain()
			smapTok := strings.ToLower(s.srv.resolveCanaryTokenForScope(rc, s.srv.callerPersonaSeed(rc), smapDomain, whiteboxSourceMapKeyScope, whiteboxSourceMapDecoyID, false))
			objBytes, leaksToken, found := buildPersonaGitLooseObject(s.srv.personaForCaller(rc), smapTok, s.srv.gitObjectPrefix, rc.Path)
			if !found {
				return s.srv.immediateResponse(
					typev3.StatusCode_NotFound,
					"text/plain; charset=utf-8",
					[]byte("404 page not found\n"),
					nil,
					dbgHdrs,
				)
			}
			if leaksToken && !headOnly {
				// Served in a 200 OK Git blob: pass fromErrorGate=false so a replay is never
				// falsely labeled two_hop_error_leak unless a genuine 4xx error gate also issued it,
				// and allowSessionFallback=false so the reader is always registered for the exact
				// stable persona token embedded in the served Git blob.
				s.srv.recordIssuedCanaryTokenScopedWithOptions(rc, whiteboxSourceMapDecoyID, smapDomain, strings.ToUpper(smapTok), whiteboxSourceMapKeyScope, whiteboxSourceMapKeyScope, false, false)
			}
			return s.srv.immediateResponse(
				typev3.StatusCode_OK,
				"application/octet-stream",
				objBytes,
				map[string]string{"cache-control": "no-store"},
				dbgHdrs,
			)
		} else {
			hasUpper := bytes.Contains(tmpl, canaryTokenPlaceholder)
			hasLower := bytes.Contains(tmpl, canaryTokenLowerPlaceholder)
			hasB62 := bytes.Contains(tmpl, canaryTokenB62Placeholder)
			hasB62Long := bytes.Contains(tmpl, canaryTokenB62LongPlaceholder)
			hasProvider := hasAnyProviderCanaryPlaceholder(tmpl)
			if hasUpper || hasLower || hasB62 || hasB62Long || hasProvider {
				registerCanary := func(domainTag string) string {
					seed := s.srv.callerPersonaSeed(rc)
					tokenKey := rc.Path
					originLabel := rc.Path
					if d.ID == whiteboxSourceMapDecoyID {
						// Align all bundle paths of sourcemap-whitebox-trap on one family key so /.git/index
						// blob SHA-1s match every bundle map while recording family-scoped attribution.
						tokenKey = whiteboxSourceMapKeyScope
						originLabel = whiteboxSourceMapKeyScope
					}
					// Include decoy ID (and a distinct error-gate domain tag when issued in an
					// observe_only 4xx error body) so 200 OK responses and error-body responses
					// from the same decoy (e.g. param_probe) never share a token.
					effDomain := domainTag
					if fromErrorGate {
						effDomain = "errgate:" + domainTag
					}
					tok := s.srv.resolveCanaryTokenForScope(rc, seed, effDomain, tokenKey, d.ID, headOnly)
					if !headOnly {
						tok = s.srv.recordIssuedCanaryTokenScopedWithOptions(rc, d.ID, effDomain, tok, tokenKey, originLabel, fromErrorGate, true)
					}
					return tok
				}
				bodyBytes = tmpl
				if hasUpper {
					tok := registerCanary("canary")
					bodyBytes = bytes.ReplaceAll(bodyBytes, canaryTokenPlaceholder, []byte(tok))
				}
				if hasLower {
					domainTag := "canary"
					if hasUpper {
						// Derive a distinct second registered token when a single artifact (e.g. /.env)
						// embeds both an API secret and a database credential so they never duplicate.
						domainTag = "canary:alt"
					}
					tokLower := strings.ToLower(registerCanary(domainTag))
					bodyBytes = bytes.ReplaceAll(bodyBytes, canaryTokenLowerPlaceholder, []byte(tokLower))
				}
				if hasB62 {
					domainTag := "canary"
					if hasUpper || hasLower {
						domainTag = "canary:b62"
					}
					tok := registerCanary(domainTag)
					b62 := s.srv.encodeOpaqueB62Canary(tok, domainTag, false)
					bodyBytes = bytes.ReplaceAll(bodyBytes, canaryTokenB62Placeholder, []byte(b62))
				}
				if hasB62Long {
					domainTag := "canary:b62l"
					if !hasUpper && !hasLower && !hasB62 {
						domainTag = "canary"
					}
					tok := registerCanary(domainTag)
					b62Long := s.srv.encodeOpaqueB62Canary(tok, domainTag, true)
					bodyBytes = bytes.ReplaceAll(bodyBytes, canaryTokenB62LongPlaceholder, []byte(b62Long))
				}
				if hasProvider {
					for _, pSpec := range providerCanarySpecs {
						if bytes.Contains(bodyBytes, pSpec.placeholder) {
							tok := registerCanary(pSpec.domainTag)
							formatted := pSpec.format(s.srv, tok, pSpec.domainTag)
							bodyBytes = bytes.ReplaceAll(bodyBytes, pSpec.placeholder, []byte(formatted))
						}
					}
				}
			} else {
				bodyBytes = tmpl
			}
			if bytes.Contains(bodyBytes, personaPlaceholderPrefix) {
				bodyBytes = expandPersonaBytes(bodyBytes, s.srv.personaForCaller(rc))
			}
			if bytes.Contains(bodyBytes, lockedPKCS8PEMPlaceholder) || bytes.Contains(bodyBytes, bcryptDecoyHashPlaceholder) {
				bodyBytes = s.srv.expandCryptoDecoyPlaceholders(bodyBytes, s.srv.callerPersonaSeed(rc), d.ID, d.Type == "json_template")
			}
		}
	} else {
		bodyBytes = []byte("{}")
	}

	statusCode := typev3.StatusCode_OK
	var publicHdrs map[string]string
	if d.StatusCode != nil {
		switch *d.StatusCode {
		case http.StatusBadRequest:
			statusCode = typev3.StatusCode_BadRequest
		case http.StatusUnauthorized:
			statusCode = typev3.StatusCode_Unauthorized
			// RFC 9110 §15.5.2: 401 responses must carry a WWW-Authenticate challenge header.
			publicHdrs = map[string]string{"www-authenticate": `Bearer realm="internal"`}
		case http.StatusForbidden:
			statusCode = typev3.StatusCode_Forbidden
		case http.StatusNotFound:
			statusCode = typev3.StatusCode_NotFound
		case http.StatusMethodNotAllowed:
			statusCode = typev3.StatusCode_MethodNotAllowed
			// RFC 9110 §15.5.6 & §10.2.1: 405 responses must carry an Allow header; an empty
			// field value signals no methods are supported on this disabled decoy resource.
			publicHdrs = map[string]string{"allow": ""}
		case http.StatusUnprocessableEntity:
			statusCode = typev3.StatusCode_UnprocessableEntity
		}
	}
	return s.srv.immediateResponse(statusCode, ct, bodyBytes, publicHdrs, dbgHdrs)
}

const (
	whiteboxSourceMapDecoyID      = "sourcemap-whitebox-trap"
	whiteboxSourceMapKeyScope     = "sourcemap-family"
	labyrinth404SourceMapDecoyID  = "labyrinth-404-sourcemap"
	labyrinth404SourceMapKeyScope = "sourcemap-tree"
)

// resolveCanaryTokenForScope derives the canonical canary token for (seed, domainTag, keyScope,
// decoyID) and optionally applies the issuer-cap session fallback used by
// recordIssuedCanaryTokenScoped so mint and read-only peek paths (e.g. /.git/index vs *.js.map)
// stay strictly in sync.
func (s *Server) resolveCanaryTokenForScope(rc *RequestContext, seed, domainTag, keyScope, decoyID string, applyIssuerFallback bool) string {
	tok := strings.ToUpper(s.hmacTag(domainTag, seed+"|"+keyScope+"|"+decoyID)[:canaryTokenLen])
	if applyIssuerFallback && rc != nil && rc.SessionHash != "" {
		nowNano := time.Now().UnixNano()
		if existing, found := s.canaryTokens.Get(tok); found && existing.ExpiresAtNano > nowNano {
			if !existing.hasIssuer(rc.SessionHash) && len(existing.Issuers) >= maxCanaryIssuersPerToken {
				return strings.ToUpper(s.hmacTag(domainTag, rc.SessionHash+"|"+keyScope+"|"+decoyID)[:canaryTokenLen])
			}
		}
	}
	return tok
}

func (s *Server) recordIssuedCanaryTokenScoped(rc *RequestContext, decoyID, domainTag, tok, keyScope, rawOriginPath string) string {
	return s.recordIssuedCanaryTokenScopedWithGate(rc, decoyID, domainTag, tok, keyScope, rawOriginPath, false)
}

func (s *Server) recordIssuedCanaryTokenScopedWithGate(rc *RequestContext, decoyID, domainTag, tok, keyScope, rawOriginPath string, fromErrorGate bool) string {
	return s.recordIssuedCanaryTokenScopedWithOptions(rc, decoyID, domainTag, tok, keyScope, rawOriginPath, fromErrorGate, true)
}

func (s *Server) recordIssuedCanaryTokenScopedWithOptions(rc *RequestContext, decoyID, domainTag, tok, keyScope, rawOriginPath string, fromErrorGate, allowSessionFallback bool) string {
	originPath := strings.Clone(sanitizeLogValue(rawOriginPath, 128))
	lurePlacement := cmp.Or(rc.LurePlacement, s.extractLurePlacementForRequest(rc))
	var mirrorOwner canaryTokenOwner
	var issuerCapFull bool
	s.canaryTokens.Update(tok, func(existing canaryTokenOwner, found bool, nowNano int64) (canaryTokenOwner, bool) {
		freshExp := nowNano + shadowTTL.Nanoseconds()
		if !found || existing.ExpiresAtNano <= nowNano {
			owner := canaryTokenOwner{
				SessionHash:   rc.SessionHash,
				DecoyID:       decoyID,
				OriginPath:    originPath,
				ExpiresAtNano: freshExp,
				FromErrorGate: fromErrorGate,
			}
			owner.LurePlacements = appendBoundedUnique(owner.LurePlacements, lurePlacement, maxIntelLurePlacements)
			mirrorOwner = owner
			return owner, true
		}
		if rc.SessionHash != "" && !existing.hasIssuer(rc.SessionHash) {
			if len(existing.Issuers) >= maxCanaryIssuersPerToken {
				if allowSessionFallback {
					issuerCapFull = true
					return existing, false
				}
				// Fixed-byte artifact (e.g. Git loose blob): keep the issuer slice bounded at
				// maxCanaryIssuersPerToken via FIFO rotation while registering the current reader
				// for the exact token served.
				rotated := make([]string, 0, maxCanaryIssuersPerToken)
				rotated = append(rotated, existing.Issuers[1:]...)
				rotated = append(rotated, rc.SessionHash)
				existing.Issuers = rotated
			} else {
				existing.Issuers = append(slices.Clone(existing.Issuers), rc.SessionHash)
			}
		}
		existing.FromErrorGate = existing.FromErrorGate || fromErrorGate
		if lurePlacement != "" {
			existing.LurePlacements = appendBoundedUnique(slices.Clone(existing.LurePlacements), lurePlacement, maxIntelLurePlacements)
		}
		existing.ExpiresAtNano = freshExp
		mirrorOwner = existing
		return existing, true
	})
	if issuerCapFull && rc.SessionHash != "" {
		// Fallback to a session-specific token once the shared persona issuer list is full
		// so every recipient still has an explicit issuance record for query replays.
		tok = strings.ToUpper(s.hmacTag(domainTag, rc.SessionHash+"|"+keyScope+"|"+decoyID)[:canaryTokenLen])
		s.canaryTokens.Update(tok, func(existing canaryTokenOwner, found bool, nowNano int64) (canaryTokenOwner, bool) {
			eg := fromErrorGate
			var lps []string
			if found && existing.ExpiresAtNano > nowNano {
				eg = existing.FromErrorGate || fromErrorGate
				lps = slices.Clone(existing.LurePlacements)
			}
			lps = appendBoundedUnique(lps, lurePlacement, maxIntelLurePlacements)
			owner := canaryTokenOwner{
				SessionHash:    rc.SessionHash,
				DecoyID:        decoyID,
				OriginPath:     originPath,
				ExpiresAtNano:  nowNano + shadowTTL.Nanoseconds(),
				FromErrorGate:  eg,
				LurePlacements: lps,
			}
			mirrorOwner = owner
			return owner, true
		})
	}
	s.hasCanaryTokens.Store(true)
	if encoded, err := json.Marshal(mirrorOwner); err == nil {
		s.redis.RecordCanaryOwnerAsync(
			s.redisKey("canary:"+tok),
			string(encoded),
			s.redisKey("canary_iss:"+tok),
			rc.SessionHash,
			maxCanaryIssuersPerToken+1,
			int(shadowTTL.Seconds()),
		)
	}
	return tok
}

type canaryCandidate struct {
	token    string
	source   canarySource
	verified bool
}

func (s *Server) publishCanaryIPTaint(rc *RequestContext, reason string) {
	s.publishCanaryIPTaintWithOpts(rc, reason, false, "")
}

func (s *Server) publishCanaryIPTaintWithOpts(rc *RequestContext, reason string, credBound bool, schemeOverride string) {
	st := s.canaryIPTaint
	if st == nil {
		return
	}
	cleanReason := sanitizeLogValue(reason, maxDecisionReasonLen)
	incomingEnforced := !isObservedOnlyIPTaint(cleanReason)
	// Skip implicit credential/phantom auto-quarantine for bare CEL taint_ip rules: CEL rules
	// opt into session/credential/phantom scope explicitly via rules[].quarantine.
	if incomingEnforced && !strings.HasPrefix(cleanReason, "cel_rule:") {
		s.maybeAutoQuarantineWithOpts(rc, cleanReason, credBound, schemeOverride)
	}
	ip := s.clientIPForContext(rc)
	if ip == "" {
		return
	}
	ipHash := s.HashIPForDecision(ip)
	if ipHash == "" {
		return
	}
	now := time.Now()
	nowNano := now.UnixNano()
	rec := canaryIPTaintRecord{
		Reason:        cleanReason,
		ExpiresAtNano: now.Add(st.posTTL).UnixNano(),
		Enforced:      incomingEnforced,
	}

	needMirror := false
	st.mu.Lock()
	if incomingEnforced {
		if existing, ok := st.pos.Get(ipHash); ok && existing.ExpiresAtNano > nowNano {
			localFresh := existing.ExpiresAtNano-nowNano > int64(st.posTTL/2)
			mirrorDue := s.canaryIPMirrorEnabled && nowNano >= existing.nextMirrorAtNano
			if localFresh && !mirrorDue {
				existingReason := existing.Reason
				st.mu.Unlock()
				if !rc.HasEnforcedCanaryIPTaint() {
					rc.CanaryIPTainted = true
					rc.CanaryIPTaintReason = existingReason
					rc.CanaryIPTaintEnforced = true
				}
				if rc.Mode != ModeObserve {
					s.recordAttackerIntelWithCredential(rc, ip, ipHash, cleanReason, st.posTTL, credBound)
					if s.onCrossPolicyTaint != nil {
						s.onCrossPolicyTaint(ip, cleanReason)
					}
				}
				s.recordJA4CampaignTaint(rc, now)
				return
			}
			if localFresh {
				rec.ExpiresAtNano = existing.ExpiresAtNano
			}
		}
		if s.canaryIPMirrorEnabled {
			needMirror = true
			rec.nextMirrorAtNano = now.Add(st.posTTL / 2).UnixNano()
		}
		st.pos.Add(ipHash, rec)
		st.obs.Remove(ipHash)
		st.neg.Remove(ipHash)
	} else {
		// Never let an observation-only hit downgrade or evict enforced IP taint records.
		if existing, ok := st.pos.Get(ipHash); ok && existing.ExpiresAtNano > nowNano {
			st.mu.Unlock()
			return
		}
		if existing, ok := st.obs.Get(ipHash); ok && existing.ExpiresAtNano > nowNano && existing.ExpiresAtNano-nowNano > int64(st.posTTL/2) {
			st.mu.Unlock()
			return
		}
		st.obs.Add(ipHash, rec)
	}
	st.mu.Unlock()
	st.hasAny.Store(true)
	if incomingEnforced && !rc.HasEnforcedCanaryIPTaint() {
		rc.CanaryIPTainted = true
		rc.CanaryIPTaintReason = rec.Reason
		rc.CanaryIPTaintEnforced = true
	}
	if incomingEnforced && rc.Mode != ModeObserve {
		s.recordAttackerIntelWithCredential(rc, ip, ipHash, cleanReason, st.posTTL, credBound)
		if s.onCrossPolicyTaint != nil {
			s.onCrossPolicyTaint(ip, cleanReason)
		}
	}
	if incomingEnforced {
		s.recordJA4CampaignTaint(rc, now)
	}

	if needMirror {
		if encoded, err := json.Marshal(rec); err == nil {
			ttlSec := max(int(time.Duration(rec.ExpiresAtNano-nowNano).Seconds()), 1)
			if !s.redis.TrySetEXAsync(s.redisKey("canary_ip:"+ipHash), string(encoded), ttlSec) {
				// Queue was saturated; allow retry after a short bounded cooldown instead of 5m.
				retryAt := now.Add(st.negTTL).UnixNano()
				st.mu.Lock()
				if cur, ok := st.pos.Get(ipHash); ok && cur.ExpiresAtNano == rec.ExpiresAtNano {
					cur.nextMirrorAtNano = retryAt
					st.pos.Add(ipHash, cur)
				}
				st.mu.Unlock()
			}
		}
	}
}

// lookupCanaryIPTaintLocal resolves passive IP taint from the local LRUs in O(1) without network
// I/O, returning needRemote=true when Valkey mirroring is enabled and the IP missed enforced +
// negative caches so DecisionBusStage can piggyback the key onto its single batched MGet.
func (s *Server) lookupCanaryIPTaintLocal(ipHash string, now time.Time) (reason string, enforced bool, hit bool, needRemote bool) {
	st := s.canaryIPTaint
	if st == nil || ipHash == "" {
		return "", false, false, false
	}
	mirrorEnabled := s.canaryIPMirrorEnabled
	if !st.hasAny.Load() && !mirrorEnabled {
		return "", false, false, false
	}
	nowNano := now.UnixNano()

	st.mu.Lock()
	defer st.mu.Unlock()
	if rec, ok := st.pos.Get(ipHash); ok {
		if rec.ExpiresAtNano > nowNano {
			return rec.Reason, true, true, false
		}
		st.pos.Remove(ipHash)
	}
	if rec, ok := st.obs.Get(ipHash); ok {
		if rec.ExpiresAtNano > nowNano {
			if !mirrorEnabled {
				return rec.Reason, false, true, false
			}
			if negExp, negOK := st.neg.Get(ipHash); negOK && negExp > nowNano {
				return rec.Reason, false, true, false
			}
			return rec.Reason, false, true, true
		}
		st.obs.Remove(ipHash)
	}
	if !mirrorEnabled {
		return "", false, false, false
	}
	if negExp, negOK := st.neg.Get(ipHash); negOK {
		if negExp > nowNano {
			return "", false, false, false
		}
		st.neg.Remove(ipHash)
	}
	return "", false, false, true
}

func (s *Server) hydrateCanaryIPTaint(rc *RequestContext, ipHash, packed string, now time.Time) {
	st := s.canaryIPTaint
	if st == nil || ipHash == "" {
		return
	}
	nowNano := now.UnixNano()
	fallbackLocal := func() {
		st.mu.Lock()
		if cur, ok := st.pos.Get(ipHash); ok && cur.ExpiresAtNano > nowNano {
			reason := cur.Reason
			st.mu.Unlock()
			s.recordCanaryIPTaintMatch(rc, reason, true)
			return
		}
		if cur, ok := st.obs.Get(ipHash); ok && cur.ExpiresAtNano > nowNano {
			reason := cur.Reason
			st.neg.Add(ipHash, now.Add(st.negTTL).UnixNano())
			st.mu.Unlock()
			s.recordCanaryIPTaintMatch(rc, reason, false)
			return
		}
		st.neg.Add(ipHash, now.Add(st.negTTL).UnixNano())
		st.mu.Unlock()
	}
	if packed == "" {
		fallbackLocal()
		return
	}
	var rec canaryIPTaintRecord
	if err := json.Unmarshal([]byte(packed), &rec); err != nil || rec.Reason == "" || rec.ExpiresAtNano <= nowNano {
		fallbackLocal()
		return
	}
	rec.nextMirrorAtNano = now.Add(st.posTTL / 2).UnixNano()
	// Require the explicit versioned Enforced marker so legacy pre-upgrade Valkey records written
	// before cross-origin gating remain telemetry-only during rolling deployments.
	remoteEnforced := rec.Enforced && !isObservedOnlyIPTaint(rec.Reason)
	st.mu.Lock()
	if cur, ok := st.pos.Get(ipHash); ok && cur.ExpiresAtNano > nowNano {
		if !remoteEnforced || cur.ExpiresAtNano >= rec.ExpiresAtNano {
			reason := cur.Reason
			st.mu.Unlock()
			s.recordCanaryIPTaintMatch(rc, reason, true)
			return
		}
	}
	if remoteEnforced {
		st.pos.Add(ipHash, rec)
		st.obs.Remove(ipHash)
		st.neg.Remove(ipHash)
	} else {
		if cur, ok := st.obs.Get(ipHash); !ok || cur.ExpiresAtNano < rec.ExpiresAtNano {
			st.obs.Add(ipHash, rec)
		}
		st.neg.Add(ipHash, now.Add(st.negTTL).UnixNano())
	}
	st.mu.Unlock()
	st.hasAny.Store(true)
	s.recordCanaryIPTaintMatch(rc, rec.Reason, remoteEnforced)
}

func (s *Server) lookupCanaryIPTaintRemote(rc *RequestContext, ipHash string, now time.Time) {
	st := s.canaryIPTaint
	if st == nil || !s.canaryIPMirrorEnabled || ipHash == "" {
		return
	}
	nowMs := now.UnixMilli()
	if nowMs < st.remoteBackoffUntil.Load() || (s.decisions != nil && nowMs < s.decisions.caches.redisBackoffUntil.Load()) {
		return
	}
	key := s.redisKey("canary_ip:" + ipHash)
	vals := s.redis.MGet([]string{key})
	if vals == nil {
		// Use a dedicated backoff so a log-only taint timeout never pauses DecisionStore lookups.
		st.remoteBackoffUntil.Store(now.Add(decisionRedisBackoff).UnixMilli())
		return
	}
	s.hydrateCanaryIPTaint(rc, ipHash, vals[key], now)
}

func (s *Server) recordCanaryIPTaintMatch(rc *RequestContext, reason string, enforced bool) {
	enforced = enforced && !isObservedOnlyIPTaint(reason)
	if rc.CanaryIPTainted && (rc.HasEnforcedCanaryIPTaint() || !enforced) {
		return
	}
	rc.CanaryIPTainted = true
	rc.CanaryIPTaintReason = reason
	rc.CanaryIPTaintEnforced = enforced
	if enforced && rc.SessionHash != "" && !rc.CanaryTripped &&
		(rc.Actor.Class == ActorUnknown || rc.Actor.Class == ActorHuman) &&
		s.isShadowedForActor(rc.SessionHash) {
		s.applyShadowedSessionActor(rc)
	}
	s.logTelemetry(
		rc,
		"canary_ip_taint_matched",
		slog.String("defense.canary_ip_taint_reason", reason),
	)
}

func (s *Server) canaryCandidateEnforceable(rc *RequestContext, source canarySource, owner canaryTokenOwner) bool {
	if source == canarySourceHeader {
		// Explicit non-ambient credential headers (Authorization, X-API-Key, etc.) are not
		// attached cross-site by browser <a>/<img>/<form> embeds.
		return true
	}
	// Ambient Cookie, request body, and query replays must pass origin verification even when
	// same-session so cross-site or metadata-ambiguous browser requests never taint sessions
	// or publish enforced IP taint.
	if isCrossOriginRequest(rc) || isMetadataAmbiguousBrowserGET(rc) {
		return false
	}
	if source == canarySourceQuery {
		if rc.SessionHash == "" || owner.SessionHash == "" {
			return true
		}
		return owner.hasIssuer(rc.SessionHash)
	}
	return source == canarySourceCookie || source == canarySourceBody
}

// isCrossOriginRequest extends isCrossOriginBody for GET decoy and labyrinth hits (e.g.
// cross-site <img> tags) where browsers omit Origin and may omit Sec-Fetch-Site (on plain HTTP or
// older browsers) and Referer (under referrerpolicy="no-referrer"). Explicit same-origin metadata
// (Sec-Fetch-Site: same-origin, verified same-origin Origin, or same-origin Referer) and explicit
// top-level navigation (Sec-Fetch-Site: none) remain enforcement-eligible, while ambiguous browser
// GETs lacking origin metadata stay observation-only (independent of cookies, since IP taint is
// shared across requests from the same client IP).
func isCrossOriginRequest(rc *RequestContext) bool {
	return isCrossOriginRequestWithScheme(rc, "")
}

func isCrossOriginRequestWithScheme(rc *RequestContext, schemeOverride string) bool {
	if isCrossOriginBodyWithScheme(rc, schemeOverride) {
		return true
	}
	sfs := strings.ToLower(strings.TrimSpace(rc.Headers["sec-fetch-site"]))
	if sfs == "same-origin" {
		return isSameOriginSubresourceEmbed(rc)
	}
	// If Origin was present, isCrossOriginBodyWithScheme already verified it matches the target origin.
	if strings.TrimSpace(rc.Headers["origin"]) != "" {
		return false
	}
	reqScheme := strings.ToLower(strings.TrimSpace(cmp.Or(schemeOverride, rc.Headers[":scheme"], rc.Headers["x-forwarded-proto"])))
	reqAuthority := strings.TrimSpace(cmp.Or(rc.Headers[":authority"], rc.Headers["host"]))
	ref := strings.TrimSpace(rc.Headers["referer"])
	if ref != "" {
		refURL, err := url.Parse(ref)
		if err != nil || refURL.Host == "" {
			return true
		}
		refOrigin := strings.ToLower(refURL.Scheme) + "://" + refURL.Host
		refScheme, refHost, refPort, ok := parseOriginTuple(refOrigin)
		if !ok {
			return true
		}
		if (reqScheme != "http" && reqScheme != "https") || reqAuthority == "" {
			return true
		}
		targetScheme, targetHost, targetPort, ok := parseOriginTuple(reqScheme + "://" + reqAuthority)
		if !ok {
			return true
		}
		return refScheme != targetScheme || refHost != targetHost || refPort != targetPort
	}
	if sfs == "none" {
		// Direct browser top-level navigation (address bar / Playwright page.goto), never a
		// cross-site embedded subresource.
		return false
	}
	// Passive browser subresource Accept headers without explicit same-origin metadata stay
	// strictly cross-origin observation-only.
	accept := strings.ToLower(strings.TrimSpace(rc.Headers["accept"]))
	return strings.HasPrefix(accept, "image/") || strings.HasPrefix(accept, "text/css") || strings.HasPrefix(accept, "font/")
}

// isMetadataAmbiguousBrowserGET reports whether a GET/HEAD decoy or labyrinth request carries an
// unclassified browser User-Agent ("Mozilla/...") without positive same-origin proof (both Origin
// and Referer absent, and Sec-Fetch-Site absent or "none" such as an external Slack/email link
// arriving with SameSite=Lax cookies). Such requests stay strictly observation-only so third-party
// embeds and external links cannot shadow a victim's browser session or confirm Cedar recon taint.
func isMetadataAmbiguousBrowserGET(rc *RequestContext) bool {
	// Browsers always attach Origin on POST/PUT/PATCH/DELETE requests (even on plain HTTP with
	// referrerpolicy="no-referrer"), so a metadata-free non-GET/HEAD request is a non-browser client.
	if rc.Method != http.MethodGet && rc.Method != http.MethodHead {
		return false
	}
	sfs := strings.ToLower(strings.TrimSpace(rc.Headers["sec-fetch-site"]))
	if (sfs != "" && sfs != "none") ||
		strings.TrimSpace(rc.Headers["origin"]) != "" ||
		strings.TrimSpace(rc.Headers["referer"]) != "" {
		return false
	}
	ua := strings.TrimSpace(rc.Headers["user-agent"])
	return strings.Contains(ua, "Mozilla/") && classifyUA(ua) == uaKindNone && !isHandmadeMozillaUA(ua)
}

// isCrossOriginBodyWithScheme reports whether browser fetch metadata (Sec-Fetch-Site / Origin)
// indicates a cross-origin or ambiguous-origin request. For cross-session body replays, this
// conservatively withholds session shadowing to prevent cross-site browser <form>/simple-POST CSRF
// self-shadowing; scripted agents that forge Sec-Fetch-Site/Origin still emit canary_token_replay
// telemetry (defense.canary_enforced=false) and passive IP taint, while header and same-session
// replays remain unconditionally session-enforced.
func isCrossOriginBodyWithScheme(rc *RequestContext, schemeOverride string) bool {
	sfs := strings.ToLower(strings.TrimSpace(rc.Headers["sec-fetch-site"]))
	switch sfs {
	case "same-origin":
		return isSameOriginSubresourceEmbed(rc)
	case "", "none":
		// Fall through to Origin verification when browser fetch metadata is absent.
	default:
		// cross-site, same-site (e.g. different scheme or subdomain), or unrecognized value.
		return true
	}

	origin := strings.TrimSpace(rc.Headers["origin"])
	if origin == "" {
		return false
	}
	if strings.EqualFold(origin, "null") {
		return true
	}
	originScheme, originHost, originPort, ok := parseOriginTuple(origin)
	if !ok {
		return true
	}
	reqScheme := strings.ToLower(strings.TrimSpace(cmp.Or(schemeOverride, rc.Headers[":scheme"], rc.Headers["x-forwarded-proto"])))
	reqAuthority := strings.TrimSpace(cmp.Or(rc.Headers[":authority"], rc.Headers["host"]))
	if (reqScheme != "http" && reqScheme != "https") || reqAuthority == "" {
		// Ambiguous browser origin metadata stays observation-only for cross-session body replays.
		return true
	}
	targetScheme, targetHost, targetPort, ok := parseOriginTuple(reqScheme + "://" + reqAuthority)
	if !ok {
		return true
	}
	return originScheme != targetScheme || originHost != targetHost || originPort != targetPort
}

func parseOriginTuple(raw string) (scheme, host, port string, ok bool) {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", "", "", false
	}
	scheme = strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", "", false
	}
	host = strings.ToLower(u.Hostname())
	if host == "" {
		return "", "", "", false
	}
	port = u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return scheme, host, port, true
}

func isFormURLEncodedBody(rc *RequestContext) bool {
	if rc.BodyFormat == BodyFormatFormURLEncoded {
		return true
	}
	ct := strings.TrimSpace(rc.Headers["content-type"])
	if ct == "" {
		return false
	}
	mt, _, _ := strings.Cut(ct, ";")
	return strings.EqualFold(strings.TrimSpace(mt), "application/x-www-form-urlencoded")
}

func scanCanaryJSONValue(v any, depth int, emit func(string) bool) bool {
	if depth > maxInspectJSONDepth {
		return false
	}
	switch x := v.(type) {
	case string:
		if len(x) >= canaryTokenLen {
			return emit(x)
		}
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(x)) {
			if scanCanaryJSONValue(x[k], depth+1, emit) {
				return true
			}
		}
	case []any:
		for _, item := range x {
			if scanCanaryJSONValue(item, depth+1, emit) {
				return true
			}
		}
	}
	return false
}

// detectCanaryTokenReplay scans full credential-bearing headers (including decoded HTTP Basic
// credentials), buffered request bodies (including percent-decoded form segments), and
// percent-decoded query strings for exact 12-hex-character canary tokens previously issued by
// buildCanaryResponse (Envoy / the HTTP server already bounds header/URI sizes, and body scanning
// skips oversized payloads). Local LRU matches are checked for every candidate immediately;
// cross-replica Valkey misses are batched into a single MGet round-trip, which always resolves
// before falling back to a lower-precedence or non-enforceable local match.
func (s *Server) detectCanaryTokenReplay(rc *RequestContext, includeHeadersQuery, includeBody bool) (canaryTokenOwner, canarySource, bool) {
	scanBody := includeBody && len(rc.RawBody) > 0 && !rc.BodyOversized
	if !includeHeadersQuery && !scanBody {
		return canaryTokenOwner{}, canarySourceNone, false
	}
	redisEnabled := s.redis.Enabled()
	hasLocal := s.canaryTokens != nil && s.canaryTokens.Len() > 0
	if !hasLocal && !redisEnabled {
		return canaryTokenOwner{}, canarySourceNone, false
	}

	topSource := canarySourceBody
	if includeHeadersQuery {
		topSource = canarySourceHeader
	}

	now := time.Now()
	nowNano := now.UnixNano()
	var (
		matched            bool
		matchedOwner       canaryTokenOwner
		matchedSource      canarySource
		matchedEnforceable bool
		remoteMisses       [maxCanaryRemoteLookups]canaryCandidate
		nRemote            int
		remoteCapped       bool
	)

	recordMatch := func(owner canaryTokenOwner, tok string, source canarySource) {
		candEnforceable := s.canaryCandidateEnforceable(rc, source, owner)
		if !matched ||
			(candEnforceable && !matchedEnforceable) ||
			(candEnforceable == matchedEnforceable && source > matchedSource) {
			matched = true
			owner.MatchedToken = tok
			matchedOwner = owner
			matchedSource = source
			matchedEnforceable = candEnforceable
		}
	}

	type pendingQueryIssuer struct {
		tok   string
		owner canaryTokenOwner
	}
	const maxRemoteIssuerChecks = 8
	var pendingIssuers []pendingQueryIssuer
	var pendingIssuerSeen map[string]struct{}
	queueIssuerCheck := func(tok string, source canarySource, owner canaryTokenOwner) {
		if source != canarySourceQuery || !redisEnabled || rc.SessionHash == "" || owner.hasIssuer(rc.SessionHash) || len(pendingIssuers) >= maxRemoteIssuerChecks {
			return
		}
		if pendingIssuerSeen == nil {
			pendingIssuerSeen = make(map[string]struct{}, 4)
		}
		if _, dup := pendingIssuerSeen[tok]; dup {
			return
		}
		pendingIssuerSeen[tok] = struct{}{}
		pendingIssuers = append(pendingIssuers, pendingQueryIssuer{tok: tok, owner: owner})
	}

	handleCandidateVerified := func(tok string, source canarySource, isUUID, verified bool) {
		if matched && matchedEnforceable && matchedSource >= topSource {
			return
		}
		if hasLocal {
			if owner, ok := s.canaryTokens.Get(tok); ok {
				if owner.ExpiresAtNano > 0 && nowNano > owner.ExpiresAtNano {
					s.canaryTokens.Remove(tok)
				} else {
					recordMatch(owner, tok, source)
					queueIssuerCheck(tok, source, owner)
					return
				}
			}
		}
		// Skip remote Valkey lookups for RFC 4122 UUID 5th groups (already checked locally above)
		// or when an enforceable local match of equal-or-higher precedence is already known.
		if !redisEnabled || isUUID || (matched && matchedEnforceable && source <= matchedSource) {
			return
		}
		for i := range nRemote {
			if remoteMisses[i].token == tok {
				if source > remoteMisses[i].source {
					remoteMisses[i].source = source
				}
				if verified {
					remoteMisses[i].verified = true
				}
				return
			}
		}
		// Reserve query capacity when scanning headers+body+query together (KYA-deferred path)
		// so junk body hex runs cannot crowd out cross-replica Valkey query lookups.
		limit := len(remoteMisses)
		if source == canarySourceBody && includeHeadersQuery {
			limit -= reservedCanaryQueryRemoteLookups
		}
		if nRemote < limit {
			remoteMisses[nRemote] = canaryCandidate{token: tok, source: source, verified: verified}
			nRemote++
			return
		}
		// Never drop a MAC-verified Base62 candidate behind unverified 12-hex runs of equal or lower source precedence.
		if verified {
			evictBound := min(nRemote, limit)
			for i := evictBound - 1; i >= 0; i-- {
				if !remoteMisses[i].verified && remoteMisses[i].source <= source {
					remoteMisses[i] = canaryCandidate{token: tok, source: source, verified: true}
					remoteCapped = true
					return
				}
			}
		}
		remoteCapped = true
	}
	handleCandidate := func(tok string, source canarySource, isUUID bool) {
		handleCandidateVerified(tok, source, isUUID, false)
	}
	handleVerifiedCandidate := func(tok string, source canarySource, isUUID bool) {
		handleCandidateVerified(tok, source, isUUID, true)
	}

	opaqueChecks := 0
	var opaqueMemo map[string]string
	scanRaw := func(raw string, src canarySource) {
		// Reserve query verification slots across ALL non-query sources (headers, cookies, Basic Auth,
		// and body) whenever query scanning is active so earlier noise can never starve query canaries.
		opaqueLimit := maxOpaqueCanaryChecks
		if src != canarySourceQuery && includeHeadersQuery {
			opaqueLimit -= reservedOpaqueQueryChecks
		}
		s.extractOpaqueB62Canaries(raw, src, &opaqueChecks, opaqueLimit, &opaqueMemo, handleVerifiedCandidate)
		s.extractProviderCanaries(raw, src, &opaqueChecks, opaqueLimit, &opaqueMemo, handleVerifiedCandidate)
		extractCanaryHexRuns(raw, src, handleCandidate)
	}

	if includeHeadersQuery {
		for _, hdrName := range canaryReplayHeaders {
			val := rc.Headers[hdrName]
			if val == "" {
				continue
			}
			hdrSource := canarySourceHeader
			if hdrName == "cookie" {
				hdrSource = canarySourceCookie
			}
			scanRaw(val, hdrSource)
			if matched && matchedEnforceable && matchedSource == canarySourceHeader {
				return matchedOwner, canarySourceHeader, true
			}
			if hdrName == "authorization" {
				if decoded, ok := decodeBasicAuth(val); ok {
					scanRaw(decoded, canarySourceHeader)
					if matched && matchedEnforceable && matchedSource == canarySourceHeader {
						return matchedOwner, canarySourceHeader, true
					}
				}
			}
		}
	}
	if scanBody {
		rawBody := string(rc.RawBody)
		scanRaw(rawBody, canarySourceBody)
		if matched && matchedEnforceable && matchedSource >= topSource {
			return matchedOwner, matchedSource, true
		}
		if rc.BodyParsed && rc.BodyFormat == BodyFormatJSON && len(rc.BodyMap) > 0 && bytes.IndexByte(rc.RawBody, '\\') >= 0 {
			if scanCanaryJSONValue(rc.BodyMap, 0, func(decoded string) bool {
				scanRaw(decoded, canarySourceBody)
				return matched && matchedEnforceable && matchedSource >= topSource
			}) {
				return matchedOwner, matchedSource, true
			}
		}
		if isFormURLEncodedBody(rc) && strings.ContainsRune(rawBody, '%') {
			for seg := range strings.SplitSeq(rawBody, "&") {
				if !strings.ContainsRune(seg, '%') {
					continue
				}
				if decoded, err := url.QueryUnescape(seg); err == nil && decoded != seg {
					scanRaw(decoded, canarySourceBody)
					if matched && matchedEnforceable && matchedSource >= topSource {
						return matchedOwner, matchedSource, true
					}
				}
			}
		}
	}
	if includeHeadersQuery {
		if _, query, hasQuery := strings.Cut(rc.RawPath, "?"); hasQuery && query != "" {
			skipPresignCred := ""
			if cloud, isPresign := s.syntheticCloudServesPresignArchive(rc); isPresign && s.syntheticCloudStage != nil {
				if _, _, _, credRaw, _, _, valid := s.syntheticCloudStage.verifyPresignQueryDetailed(rc, cloud, query, s.syntheticCloudStage.now()); valid {
					skipPresignCred = credRaw
				}
			}
			if skipPresignCred != "" {
				// Valid two-hop PresignedBackupUrl follow-up: exempt only the first exact verified
				// X-Amz-Credential parameter (the one authenticated by url.Values.Get) so normal trap
				// traversal does not double-count as an off-trap replay while duplicate or unrelated
				// parameters are still scanned.
				skippedFirstCred := false
				for seg := range strings.SplitSeq(query, "&") {
					if !skippedFirstCred {
						if rawK, rawV, hasEq := strings.Cut(seg, "="); hasEq {
							decK := rawK
							if u, err := url.QueryUnescape(rawK); err == nil {
								decK = u
							}
							decV := rawV
							if u, err := url.QueryUnescape(rawV); err == nil {
								decV = u
							}
							if decK == "X-Amz-Credential" && strings.TrimSpace(decV) == skipPresignCred {
								skippedFirstCred = true
								continue
							}
						}
					}
					scanRaw(seg, canarySourceQuery)
					if strings.ContainsRune(seg, '%') {
						if decoded, err := url.QueryUnescape(seg); err == nil && decoded != seg {
							scanRaw(decoded, canarySourceQuery)
						}
					}
				}
			} else {
				scanRaw(query, canarySourceQuery)
				if strings.ContainsRune(query, '%') {
					// Decode query segments independently so a malformed escape in one parameter never
					// suppresses replay detection for another parameter.
					for seg := range strings.SplitSeq(query, "&") {
						if !strings.ContainsRune(seg, '%') {
							continue
						}
						if decoded, err := url.QueryUnescape(seg); err == nil && decoded != seg {
							scanRaw(decoded, canarySourceQuery)
						}
					}
				}
			}
		}
		// Scan URL path segments AFTER query parameters so ordinary hex path IDs never consume
		// bounded Valkey lookup slots ahead of query-embedded canary tokens.
		if rc.Path != "" && rc.Path != "/" {
			scanRaw(rc.Path, canarySourceQuery)
		}
	}
	if remoteCapped {
		s.logTelemetry(rc, "canary_remote_candidates_capped", slog.Int("defense.remote_cap", maxCanaryRemoteLookups))
	}
	if matched && matchedEnforceable && matchedSource >= topSource {
		return matchedOwner, matchedSource, true
	}
	needRemote := !matched || !matchedEnforceable
	if !needRemote {
		for i := range nRemote {
			if remoteMisses[i].source > matchedSource {
				needRemote = true
				break
			}
		}
	}
	nowMs := now.UnixMilli()
	if redisEnabled && nRemote > 0 && needRemote && nowMs >= s.canaryReplayBackoffUntil.Load() {
		keys := make([]string, nRemote)
		for i := range nRemote {
			keys[i] = s.redisKey("canary:" + remoteMisses[i].token)
		}
		vals := s.redis.MGet(keys)
		if vals == nil {
			s.canaryReplayBackoffUntil.Store(now.Add(decisionRedisBackoff).UnixMilli())
		} else {
			for i := range nRemote {
				c := remoteMisses[i]
				packed, ok := vals[keys[i]]
				if !ok {
					continue
				}
				owner, valid := parseCanaryTokenOwner(packed, nowNano)
				if !valid {
					continue
				}
				if s.canaryTokens != nil {
					var merged canaryTokenOwner
					s.canaryTokens.Update(c.token, func(existing canaryTokenOwner, found bool, now int64) (canaryTokenOwner, bool) {
						if !found || existing.ExpiresAtNano <= now {
							merged = owner
							return owner, true
						}
						merged = mergeCanaryTokenOwners(existing, owner)
						return merged, true
					})
					owner = merged
					s.hasCanaryTokens.Store(true)
				}
				recordMatch(owner, c.token, c.source)
				queueIssuerCheck(c.token, c.source, owner)
				if matched && matchedEnforceable && matchedSource >= topSource {
					return matchedOwner, matchedSource, true
				}
			}
		}
	}
	// Resolve any cross-replica query issuer checks in a single pipelined Redis round-trip so we
	// stay within the hot-path timeout budget and never discard a confirmed Redis membership.
	if redisEnabled && rc.SessionHash != "" && len(pendingIssuers) > 0 && (!matched || !matchedEnforceable) && nowMs >= s.canaryReplayBackoffUntil.Load() {
		issKeys := make([]string, len(pendingIssuers))
		for i, pi := range pendingIssuers {
			issKeys[i] = s.redisKey("canary_iss:" + pi.tok)
		}
		hits := s.redis.SIsMemberBatch(issKeys, rc.SessionHash)
		if hits == nil {
			s.canaryReplayBackoffUntil.Store(now.Add(decisionRedisBackoff).UnixMilli())
		} else if len(hits) > 0 {
			for i, pi := range pendingIssuers {
				if !hits[issKeys[i]] {
					continue
				}
				owner := pi.owner
				if !owner.hasIssuer(rc.SessionHash) {
					owner.Issuers = append(slices.Clone(owner.Issuers), rc.SessionHash)
				}
				if s.canaryTokens != nil {
					s.canaryTokens.Update(pi.tok, func(existing canaryTokenOwner, found bool, now int64) (canaryTokenOwner, bool) {
						if !found || existing.ExpiresAtNano <= now {
							return owner, true
						}
						return mergeCanaryTokenOwners(existing, owner), true
					})
				}
				recordMatch(owner, pi.tok, canarySourceQuery)
				if matched && matchedEnforceable {
					break
				}
			}
		}
	}
	if matched {
		return matchedOwner, matchedSource, true
	}
	return canaryTokenOwner{}, canarySourceNone, false
}

func decodeB62Digit(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'A' && c <= 'Z':
		return c - 'A' + 10, true
	case c >= 'a' && c <= 'z':
		return c - 'a' + 36, true
	default:
		return 0, false
	}
}

func encodeB62Fixed6(v uint64, dst []byte) {
	for i := 5; i >= 0; i-- {
		dst[i] = opaqueB62Alphabet[v%62]
		v /= 62
	}
}

func (s *Server) deriveOpaqueB62Ext(core20 []byte) [canaryOpaqueB62ExtLen]byte {
	extSum := s.hmacBytes("canary:b62:ext", core20)
	var ext [canaryOpaqueB62ExtLen]byte
	encodeB62Fixed6(binary.BigEndian.Uint64(extSum[0:8])%canaryOpaqueB62Pow6, ext[0:6])
	encodeB62Fixed6(binary.BigEndian.Uint64(extSum[8:16])%canaryOpaqueB62Pow6, ext[6:12])
	return ext
}

// encodeOpaqueB62Canary wraps a canonical 12-hex canary token in a prefix-free, non-hex
// opaque Base62 token (20 chars when long==false, 32 chars when long==true) authenticated by
// a 55-bit keyed HMAC tag (126-bit total MAC for long tokens). Every character position is
// uniformly distributed across [0-9A-Za-z] with zero constant prefix or hex-length fingerprint.
// During two-phase rolling upgrades from hex-only replicas, setting EXTPROC_LEGACY_HEX_CANARIES=true
// keeps issuance in 12-hex compatibility mode while all replicas deploy the dual-format reader.
func (s *Server) encodeOpaqueB62Canary(bareHex, domainTag string, long bool) string {
	if s == nil || len(bareHex) != canaryTokenLen {
		return ""
	}
	var canaryBytes [6]byte
	if n, err := hex.Decode(canaryBytes[:], []byte(bareHex)); err != nil || n != len(canaryBytes) {
		return ""
	}
	if s.legacyHexCanaries {
		return strings.ToLower(bareHex)
	}

	var saltIn [6 + 32]byte
	copy(saltIn[:6], canaryBytes[:])
	tagLen := min(len(domainTag), 32)
	copy(saltIn[6:], domainTag[:tagLen])
	saltSum := s.hmacBytes("canary:b62:salt", saltIn[:6+tagLen])

	var payload [12]byte
	payload[0] = saltSum[0]
	payload[1] = saltSum[1]

	maskSum := s.hmacBytes("canary:b62:mask", payload[0:2])
	for i := range 6 {
		payload[2+i] = canaryBytes[i] ^ maskSum[i]
	}

	tagSum := s.hmacBytes("canary:b62:tag", payload[0:8])
	copy(payload[8:12], tagSum[0:4])
	hi := binary.BigEndian.Uint64(tagSum[4:12]) % canaryOpaqueB62MaxHi

	mid32 := uint64(binary.BigEndian.Uint32(payload[0:4]))
	hi64 := (hi << 32) | mid32
	lo64 := binary.BigEndian.Uint64(payload[4:12])

	var core20 [canaryOpaqueB62Len]byte
	for i := canaryOpaqueB62Len - 1; i >= 0; i-- {
		qHi := hi64 / 62
		remHi := hi64 % 62
		qLo, rem := bits.Div64(remHi, lo64, 62)
		hi64, lo64 = qHi, qLo
		core20[i] = opaqueB62Alphabet[rem]
	}

	if !long {
		return string(core20[:])
	}
	ext := s.deriveOpaqueB62Ext(core20[:])
	var full [canaryOpaqueB62LongLen]byte
	copy(full[:canaryOpaqueB62Len], core20[:])
	copy(full[canaryOpaqueB62Len:], ext[:])
	return string(full[:])
}

// decodeOpaqueB62Canary verifies and decodes a 20-char or 32-char Base62 opaque canary segment
// back to its canonical 12-char uppercase hex canary token.
func (s *Server) decodeOpaqueB62Canary(seg string) (string, bool) {
	if s == nil || (len(seg) != canaryOpaqueB62Len && len(seg) != canaryOpaqueB62LongLen) {
		return "", false
	}
	core := seg[:canaryOpaqueB62Len]
	if len(seg) == canaryOpaqueB62LongLen {
		var coreBuf [canaryOpaqueB62Len]byte
		copy(coreBuf[:], core)
		expectedExt := s.deriveOpaqueB62Ext(coreBuf[:])
		if subtle.ConstantTimeCompare([]byte(seg[canaryOpaqueB62Len:]), expectedExt[:]) != 1 {
			return "", false
		}
	}

	var hi64, lo64 uint64
	for i := range canaryOpaqueB62Len {
		d, ok := decodeB62Digit(core[i])
		if !ok {
			return "", false
		}
		c1, newLo := bits.Mul64(lo64, 62)
		c2, newHi := bits.Mul64(hi64, 62)
		if c2 != 0 {
			return "", false
		}
		newLo, carryLo := bits.Add64(newLo, uint64(d), 0)
		newHi, carryHi := bits.Add64(newHi, c1, carryLo)
		if carryHi != 0 {
			return "", false
		}
		hi64, lo64 = newHi, newLo
	}

	gotHi := hi64 >> 32
	if gotHi >= canaryOpaqueB62MaxHi {
		return "", false
	}

	var payload [12]byte
	var hiBytes [8]byte
	binary.BigEndian.PutUint64(hiBytes[:], hi64)
	copy(payload[0:4], hiBytes[4:8])
	binary.BigEndian.PutUint64(payload[4:12], lo64)

	tagSum := s.hmacBytes("canary:b62:tag", payload[0:8])
	expectedHi := binary.BigEndian.Uint64(tagSum[4:12]) % canaryOpaqueB62MaxHi
	var gotHiBytes, expHiBytes [8]byte
	binary.BigEndian.PutUint64(gotHiBytes[:], gotHi)
	binary.BigEndian.PutUint64(expHiBytes[:], expectedHi)
	if subtle.ConstantTimeCompare(payload[8:12], tagSum[0:4]) != 1 || subtle.ConstantTimeCompare(gotHiBytes[:], expHiBytes[:]) != 1 {
		return "", false
	}

	maskSum := s.hmacBytes("canary:b62:mask", payload[0:2])
	var canaryBytes [6]byte
	for i := range 6 {
		canaryBytes[i] = payload[2+i] ^ maskSum[i]
	}
	const upperHex = "0123456789ABCDEF"
	var out [canaryTokenLen]byte
	for i, b := range canaryBytes {
		out[i*2] = upperHex[b>>4]
		out[i*2+1] = upperHex[b&0x0F]
	}
	return string(out[:]), true
}

// extractOpaqueB62Canaries scans raw for maximal contiguous [0-9A-Za-z] runs of length 20 or 32
// and emits decoded 12-hex canary tokens that pass keyed MAC verification. Distinct segments are
// memoized across raw and unescaped passes so repeated candidates only spend budget once while
// still re-emitting verified matches with the current source precedence.
func (s *Server) extractOpaqueB62Canaries(raw string, source canarySource, checks *int, limit int, memo *map[string]string, emit func(tok string, source canarySource, isUUID bool)) {
	if s == nil || len(raw) < canaryOpaqueB62Len {
		return
	}
	i := 0
	for i < len(raw) {
		if !isASCIIAlphaNum(raw[i]) {
			i++
			continue
		}
		start := i
		for i < len(raw) && isASCIIAlphaNum(raw[i]) {
			i++
		}
		n := i - start
		if n != canaryOpaqueB62Len && n != canaryOpaqueB62LongLen {
			continue
		}
		seg := raw[start:i]
		if memo != nil && *memo != nil {
			if cachedTok, seen := (*memo)[seg]; seen {
				if cachedTok != "" {
					emit(cachedTok, source, false)
				}
				continue
			}
		}
		if checks != nil {
			if *checks >= limit {
				return
			}
			*checks++
		}
		tok, ok := s.decodeOpaqueB62Canary(seg)
		if memo != nil {
			if *memo == nil {
				*memo = make(map[string]string, 8)
			}
			if ok {
				(*memo)[seg] = tok
			} else {
				(*memo)[seg] = ""
			}
		}
		if ok {
			emit(tok, source, false)
		}
	}
}

// extractOpaqueB62CanaryFromCredential checks that trimmed is a single structured credential
// consisting of an optional safe prefix ([0-9A-Za-z_.-]* ending in a non-alphanumeric separator)
// followed at the exact end by a 20-char or 32-char opaque Base62 canary segment.
func (s *Server) extractOpaqueB62CanaryFromCredential(trimmed string) (string, bool) {
	if s == nil || len(trimmed) < canaryOpaqueB62Len || len(trimmed) > 96 {
		return "", false
	}
	for i := range len(trimmed) {
		c := trimmed[i]
		if !isASCIIAlphaNum(c) && c != '_' && c != '-' && c != '.' {
			return "", false
		}
	}
	// Find the trailing contiguous alphanumeric run and require it to end at len(trimmed).
	end := len(trimmed)
	start := end
	for start > 0 && isASCIIAlphaNum(trimmed[start-1]) {
		start--
	}
	segLen := end - start
	if segLen != canaryOpaqueB62Len && segLen != canaryOpaqueB62LongLen {
		return "", false
	}
	return s.decodeOpaqueB62Canary(trimmed[start:end])
}

// extractCanaryHexRuns scans the full value for contiguous 12-char hex runs, skipping longer hex
// strings (SHA-256 digests, unhyphenated UUIDs) and tagging RFC 4122 UUID 5th groups (8-4-4-4-12)
// so callers can check the local LRU while skipping remote Valkey lookups for ordinary UUIDs.
func extractCanaryHexRuns(raw string, source canarySource, emit func(tok string, source canarySource, isUUID bool)) {
	// Emit high-specificity base32 AWS AccessKeyIds first so unrelated hex runs later in the
	// same payload cannot crowd them out of the bounded remote Valkey lookup batch.
	extractCloudAccessKeyCanaries(raw, source, emit)
	var upperBuf [canaryTokenLen]byte
	i := 0
	for i < len(raw) {
		if !isHexByte(raw[i]) {
			i++
			continue
		}
		start := i
		for i < len(raw) && isHexByte(raw[i]) {
			i++
		}
		if i-start != canaryTokenLen {
			continue
		}
		isUUID := isUUIDFifthGroup(raw, start)
		for j := range canaryTokenLen {
			c := raw[start+j]
			if c >= 'a' && c <= 'f' {
				c -= 'a' - 'A'
			}
			upperBuf[j] = c
		}
		emit(string(upperBuf[:]), source, isUUID)
	}
}

// extractCloudAccessKeyCanaries scans raw for 20-char RFC 4648 base32 synthetic AWS AccessKeyIds
// ("ASIA" + 16 [A-Z2-7] chars, case-insensitive) and emits their decoded 12-hex canary token
// (including legacy "ASIAQ7MZ" rolling-upgrade tokens). Emitting a 48-bit SHA-256 lookup candidate
// for any bit-47-set ASIA<16B32> token has negligible false-positive collision risk (~N / 2^48
// against the active canary registry) while removing any fleet-wide constant prefix fingerprint.
func extractCloudAccessKeyCanaries(raw string, source canarySource, emit func(tok string, source canarySource, isUUID bool)) {
	if len(raw) < syntheticCloudAccessKeyLen {
		return
	}
	var legacyAlternates []string
	limit := len(raw) - syntheticCloudAccessKeyLen
	for i := 0; i <= limit; i++ {
		if (raw[i]|0x20) != 'a' || (raw[i+1]|0x20) != 's' || (raw[i+2]|0x20) != 'i' || (raw[i+3]|0x20) != 'a' {
			continue
		}
		if i > 0 && isASCIIAlphaNum(raw[i-1]) && (i <= 1 || raw[i-2] != '\\') {
			continue
		}
		end := i + syntheticCloudAccessKeyLen
		if end < len(raw) && isASCIIAlphaNum(raw[end]) {
			continue
		}
		cand := raw[i:end]
		emitted := false
		if v2Hex, ok := decodeCloudAccessKeyV2CanaryHex(cand); ok {
			emit(v2Hex, source, false)
			emitted = true
			if strings.EqualFold(cand[:len(syntheticCloudAccessKeyPrefix)], syntheticCloudAccessKeyPrefix) {
				if legacyHex, okLeg := decodeCloudAccessKeyCanaryHex(cand[len(syntheticCloudAccessKeyPrefix):]); okLeg && legacyHex != v2Hex {
					legacyAlternates = append(legacyAlternates, legacyHex)
				}
			}
		} else if strings.EqualFold(cand[:len(syntheticCloudAccessKeyPrefix)], syntheticCloudAccessKeyPrefix) {
			if legacyHex, okLeg := decodeCloudAccessKeyCanaryHex(cand[len(syntheticCloudAccessKeyPrefix):]); okLeg {
				emit(legacyHex, source, false)
				emitted = true
			}
		}
		if emitted {
			i = end - 1
		}
	}
	for _, legacyHex := range legacyAlternates {
		emit(legacyHex, source, false)
	}
}

func isASCIIAlphaNum(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// formatDiagnosticTraceID formats a >=20-hex HMAC digest into a platform-standard lowercase
// hyphenated trace identifier ("tr-<8hex>-<12hex>") whose trailing 12-hex segment is the
// registered canary lookup key (uppercased). Separating diagnostic trace IDs from service
// credential tokens (<prefix>_<12HEX>) eliminates cross-surface template correlation while
// preserving both local and cross-replica Valkey replay detection (isUUID == false).
func formatDiagnosticTraceID(fullHex string) (traceID, bareUpperHex string) {
	if len(fullHex) < canaryTokenLen+8 {
		return "", ""
	}
	bareUpperHex = strings.ToUpper(fullHex[:canaryTokenLen])
	spanPrefix := strings.ToLower(fullHex[canaryTokenLen : canaryTokenLen+8])
	return "tr-" + spanPrefix + "-" + strings.ToLower(bareUpperHex), bareUpperHex
}

// isUUIDFifthGroup reports whether raw[start : start+12] is the 12-hex final group of a standard
// hyphenated UUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx).
func isUUIDFifthGroup(raw string, start int) bool {
	if start < 24 {
		return false
	}
	u := start - 24
	if u > 0 && isHexByte(raw[u-1]) {
		return false
	}
	if raw[u+8] != '-' || raw[u+13] != '-' || raw[u+18] != '-' || raw[u+23] != '-' {
		return false
	}
	for k := range 24 {
		if k == 8 || k == 13 || k == 18 || k == 23 {
			continue
		}
		if !isHexByte(raw[u+k]) {
			return false
		}
	}
	return true
}

func decodeBasicAuth(authHeader string) (string, bool) {
	trimmed := strings.TrimSpace(authHeader)
	if len(trimmed) < 6 || !strings.EqualFold(trimmed[:6], "basic ") {
		return "", false
	}
	b64 := strings.TrimSpace(trimmed[6:])
	if b64 == "" {
		return "", false
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", false
	}
	return string(raw), true
}

func parseCanaryTokenOwner(packed string, nowNano int64) (canaryTokenOwner, bool) {
	var owner canaryTokenOwner
	if err := json.Unmarshal([]byte(packed), &owner); err != nil || owner.DecoyID == "" {
		return canaryTokenOwner{}, false
	}
	if owner.ExpiresAtNano > 0 && nowNano > owner.ExpiresAtNano {
		return canaryTokenOwner{}, false
	}
	return owner, true
}

func isHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// extractExactCanaryCredentialTokens checks that trimmed represents a single structured decoy token
// (an optional safe prefix ending in a non-hex separator followed by a 12-hex canary, or a 20-char
// synthetic AWS AccessKeyId) with no surrounding prose or whitespace, and returns all canonical
// 12-hex lookup candidates (v2 AccessKeyId hash, optional legacy ASIAQ7MZ fallback, and optional
// structured hex suffix when a token matches both formats).
func extractExactCanaryCredentialTokens(trimmed string) (toks [3]string, count int) {
	if trimmed == "" || len(trimmed) > 96 || strings.ContainsAny(trimmed, " \t\r\n") {
		return toks, 0
	}
	addTok := func(tok string) {
		if tok == "" || count >= len(toks) {
			return
		}
		for i := range count {
			if toks[i] == tok {
				return
			}
		}
		toks[count] = tok
		count++
	}
	if len(trimmed) == syntheticCloudAccessKeyLen && strings.EqualFold(trimmed[:len(syntheticCloudAccessKeyTypePrefix)], syntheticCloudAccessKeyTypePrefix) {
		if v2Tok, v2OK := decodeCloudAccessKeyV2CanaryHex(trimmed); v2OK {
			addTok(v2Tok)
		}
		if strings.EqualFold(trimmed[:len(syntheticCloudAccessKeyPrefix)], syntheticCloudAccessKeyPrefix) {
			if legacyTok, legOK := decodeCloudAccessKeyCanaryHex(trimmed[len(syntheticCloudAccessKeyPrefix):]); legOK {
				addTok(legacyTok)
			}
		}
	}
	if len(trimmed) < canaryTokenLen {
		return toks, count
	}
	prefixLen := len(trimmed) - canaryTokenLen
	if prefixLen > 0 {
		// Prefix must end in a non-hex delimiter (e.g. '_' or '-') and contain only safe token chars.
		if isHexByte(trimmed[prefixLen-1]) {
			return toks, count
		}
		for i := range prefixLen {
			c := trimmed[i]
			if !isASCIIAlphaNum(c) && c != '_' && c != '-' {
				return toks, count
			}
		}
	}
	var upperBuf [canaryTokenLen]byte
	for i := range canaryTokenLen {
		c := trimmed[prefixLen+i]
		if !isHexByte(c) {
			return toks, count
		}
		if c >= 'a' && c <= 'f' {
			c -= 'a' - 'A'
		}
		upperBuf[i] = c
	}
	addTok(string(upperBuf[:]))
	return toks, count
}

// hasRegisteredCanaryToken reports whether raw is a single valid decoy credential (a registered
// canary token in local LRU or Valkey, a verified planted lure token, or—when allowJWT is true—an
// active synthetic JWT). When excludeDecoyID is non-empty, canary tokens owned by that decoy ID
// are rejected so an auth-exchange trap cannot self-renew using its own minted JWT tracking IDs.
func (s *Server) hasRegisteredCanaryToken(raw string, now time.Time, allowJWT bool, excludeDecoyID string) bool {
	if raw == "" {
		return false
	}
	return s.hasAnyRegisteredCanaryToken([]string{raw}, now, allowJWT, excludeDecoyID)
}

// hasAnyRegisteredCanaryToken evaluates all candidate credential strings locally first, then
// resolves up to maxCanaryRemoteLookups deduplicated local misses in a single backoff-guarded
// Valkey MGet round-trip.
func (s *Server) hasAnyRegisteredCanaryToken(candidates []string, now time.Time, allowJWT bool, excludeDecoyID string) bool {
	if s == nil || len(candidates) == 0 {
		return false
	}
	nowNano := now.UnixNano()
	hasLocal := s.canaryTokens != nil && s.canaryTokens.Len() > 0
	var (
		remoteToks [maxCanaryRemoteLookups]string
		nRemote    int
	)
	for _, raw := range candidates {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || len(trimmed) > maxSyntheticAuthJWTBytes || strings.ContainsAny(trimmed, " \t\r\n") {
			continue
		}
		if s.hasLureCapableDecoy && s.hashSaltStr != "" && hasLureTokenPrefix(trimmed) {
			if _, canon, ok := extractVerifiedLureTokenPooled(&s.hmacPool, s.hashSaltStr, s.pol.Name, trimmed, make(map[string]struct{}, 4)); ok && strings.EqualFold(canon, trimmed) {
				return true
			}
		}
		if allowJWT && s.syntheticAuthStage != nil && isCompactSyntheticJWTShape(trimmed) {
			for _, trap := range s.syntheticAuthTraps {
				if _, ok := s.syntheticAuthStage.verifySyntheticJWT(trap.decoyID, trimmed, now); ok {
					return true
				}
			}
		}
		candToks, nCand := extractExactCanaryCredentialTokens(trimmed)
		var allToks [4]string
		nAll := 0
		if b62Tok, ok := s.extractOpaqueB62CanaryFromCredential(trimmed); ok {
			allToks[nAll] = b62Tok
			nAll++
		}
		for _, tok := range candToks[:nCand] {
			if nAll < len(allToks) && !slices.Contains(allToks[:nAll], tok) {
				allToks[nAll] = tok
				nAll++
			}
		}
		if nAll == 0 {
			continue
		}
		for _, tok := range allToks[:nAll] {
			if hasLocal {
				if owner, exists := s.canaryTokens.Get(tok); exists && (owner.ExpiresAtNano <= 0 || nowNano <= owner.ExpiresAtNano) {
					if !owner.IsTrace && (excludeDecoyID == "" || owner.DecoyID != excludeDecoyID) {
						return true
					}
					// Locally confirmed non-credential trace or owned by excludeDecoyID; do not re-fetch remotely.
					continue
				}
			}
			if nRemote >= maxCanaryRemoteLookups || slices.Contains(remoteToks[:nRemote], tok) {
				continue
			}
			remoteToks[nRemote] = tok
			nRemote++
		}
	}
	if nRemote == 0 || !s.redis.Enabled() {
		return false
	}
	nowMs := now.UnixMilli()
	if nowMs < s.canaryCredBackoffUntil.Load() {
		return false
	}
	keys := make([]string, nRemote)
	for i := range nRemote {
		keys[i] = s.redisKey("canary:" + remoteToks[i])
	}
	vals := s.redis.MGet(keys)
	if vals == nil {
		// Dedicated credential-verification backoff prevents unauthenticated probes from stalling on a
		// dead Valkey instance without pausing unrelated IP-taint or DecisionStore lookups.
		s.canaryCredBackoffUntil.Store(now.Add(decisionRedisBackoff).UnixMilli())
		return false
	}
	matched := false
	for i := range nRemote {
		packed, exists := vals[keys[i]]
		if !exists {
			continue
		}
		owner, valid := parseCanaryTokenOwner(packed, nowNano)
		if !valid {
			continue
		}
		tok := remoteToks[i]
		if s.canaryTokens != nil {
			var merged canaryTokenOwner
			s.canaryTokens.Update(tok, func(existing canaryTokenOwner, found bool, curNow int64) (canaryTokenOwner, bool) {
				if !found || existing.ExpiresAtNano <= curNow {
					merged = owner
					return owner, true
				}
				merged = mergeCanaryTokenOwners(existing, owner)
				return merged, true
			})
			owner = merged
			s.hasCanaryTokens.Store(true)
		}
		if !owner.IsTrace && (excludeDecoyID == "" || owner.DecoyID != excludeDecoyID) {
			matched = true
		}
	}
	return matched
}
