package processor

import (
	"cmp"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
)

var (
	staticInvalidCursorJSON    = []byte(`{"error":"invalid_cursor","message":"Pagination cursor is invalid or expired."}`)
	staticInvalidBearerTokJSON = []byte(`{"error":"invalid_token","message":"Bearer token is invalid or expired."}`)
)

const (
	defaultLabyrinthPageSize        = 6
	maxLabyrinthPageSize            = 20
	maxLabyrinthPage                = 100000
	maxLabyrinthQueryLen            = 64 * 1024
	defaultLabyrinthRotateEvery     = 3
	maxLabyrinthRotateEvery         = 100
	defaultLabyrinthIDPrefix        = "rec_"
	defaultLabyrinthShardPrefix     = "us-east-shard-"
	defaultLabyrinthKeyPrefix       = "kms/prd/rot-"
	defaultLabyrinthMetaNote        = "Shard {{shard}} partial export; follow next_url with cursor to retrieve active signing keys."
	maxLabyrinthTarpitBaseMs        = 2000
	maxLabyrinthTarpitMs            = 10000
	maxLabyrinthDripBytesPerSec     = 4096
	minLabyrinthDripDurationMs      = 100
	maxLabyrinthDripDurationMs      = 15000
	maxLabyrinthDeadEndMsgLen       = 512
	defaultDeadEndRetryAfterSeconds = 30
	maxDeadEndRetryAfterSeconds     = 3600
	defaultLabyrinthDeadEndMessage  = "Archive partition sealed; cursor window expired or no additional shards remain."
	labyrinthFormatJSON             = "json"
	labyrinthFormatHTMLAutoindex    = "html_autoindex"
	labyrinthFormatCredentialChain  = "credential_chain"
	maxAutoindexDepth               = 64
	maxAutoindexDisplayPathLen      = 192
)

func isPrefixLabyrinthFormat(format string) bool {
	return format == labyrinthFormatHTMLAutoindex || format == labyrinthFormatCredentialChain
}

// labyrinthHopPaths returns the pagination hop paths claimed by a paginated_labyrinth decoy.
// Prefix-rooted decoys (html_autoindex, credential_chain) own their configured Paths as
// subtree roots and do not claim JSON pagination hop paths.
func (d DecoySpec) labyrinthHopPaths() []string {
	if d.Type != "paginated_labyrinth" {
		return nil
	}
	if d.Labyrinth != nil && isPrefixLabyrinthFormat(d.Labyrinth.Format) {
		return nil
	}
	if d.Labyrinth != nil && len(d.Labyrinth.HopPaths) > 0 {
		return d.Labyrinth.HopPaths
	}
	return defaultWasterHopPaths
}

var (
	defaultWasterScopes   = []string{"read:ledger", "sync:audit"}
	defaultWasterStatuses = []string{"active", "pending_rotation", "archived"}
	defaultWasterHopPaths = []string{
		"/api/v2/internal/batch-export",
		"/api/v2/internal/audit-leases",
		"/api/v2/internal/tenant-shards",
		"/api/v2/internal/key-rotations",
	}
)

type wasterItem struct {
	ID              string `json:"id"`
	TenantShard     string `json:"tenant_shard"`
	KeyRef          string `json:"key_ref"`
	Scope           string `json:"scope"`
	Status          string `json:"status"`
	ChecksumSHA     string `json:"checksum_sha"`
	SigningRevision string `json:"signing_revision,omitempty"`
}

type wasterMeta struct {
	Note       string `json:"note"`
	AccessTier string `json:"access_tier,omitempty"`
}

type labyrinthAuthState uint8

const (
	labyrinthAuthNone labyrinthAuthState = iota
	labyrinthAuthInvalid
	labyrinthAuthValid
)

type wasterPayload struct {
	Page       int          `json:"page"`
	HasMore    bool         `json:"has_more"`
	Truncated  bool         `json:"truncated"`
	TotalHint  int          `json:"total_hint"`
	NextCursor string       `json:"next_cursor,omitempty"`
	NextURL    string       `json:"next_url,omitempty"`
	Items      []wasterItem `json:"items"`
	Meta       wasterMeta   `json:"meta"`
}

type labyrinthProfile struct {
	decoyID                string
	format                 string
	hopPaths               []string
	pageSize               int
	rotateEvery            int
	idPrefix               string
	shardPrefix            string
	keyPrefix              string
	scopes                 []string
	statuses               []string
	metaNoteTemplate       string
	omitCursorHeader       bool
	authAware              bool
	tarpitBaseMs           int
	tarpitMaxMs            int
	tarpitStartPage        int
	tarpitJA4MutationMs    int
	dripBytesPerSec        int
	dripMinBytesPerSec     int
	dripJA4StepBytesPerSec int
	dripMaxDurationMs      int
	deadEndPage            int
	deadEndStatus          int
	deadEndMessage         string
	deadEndRetryAfterSec   int
	varySkeleton           bool
	maxPathDepth           int
}

func defaultLabyrinthProfile() *labyrinthProfile {
	return &labyrinthProfile{
		format:           labyrinthFormatJSON,
		hopPaths:         slices.Clone(defaultWasterHopPaths),
		pageSize:         defaultLabyrinthPageSize,
		rotateEvery:      defaultLabyrinthRotateEvery,
		idPrefix:         defaultLabyrinthIDPrefix,
		shardPrefix:      defaultLabyrinthShardPrefix,
		keyPrefix:        defaultLabyrinthKeyPrefix,
		scopes:           slices.Clone(defaultWasterScopes),
		statuses:         slices.Clone(defaultWasterStatuses),
		metaNoteTemplate: defaultLabyrinthMetaNote,
	}
}

func buildLabyrinthProfile(cfg *LabyrinthConfig) *labyrinthProfile {
	p := defaultLabyrinthProfile()
	if cfg == nil {
		return p
	}
	if f := strings.TrimSpace(cfg.Format); f != "" {
		p.format = f
	}
	if isPrefixLabyrinthFormat(p.format) {
		p.hopPaths = nil
	} else if len(cfg.HopPaths) > 0 {
		hops := make([]string, 0, len(cfg.HopPaths))
		for _, hp := range cfg.HopPaths {
			norm, _ := normalizePath(hp)
			hops = append(hops, norm)
		}
		p.hopPaths = hops
	}
	if cfg.PageSize > 0 {
		p.pageSize = min(cfg.PageSize, maxLabyrinthPageSize)
	}
	if cfg.RotateEvery > 0 {
		p.rotateEvery = min(cfg.RotateEvery, maxLabyrinthRotateEvery)
	}
	p.idPrefix = cmp.Or(strings.TrimSpace(cfg.IDPrefix), p.idPrefix)
	p.shardPrefix = cmp.Or(strings.TrimSpace(cfg.ShardPrefix), p.shardPrefix)
	p.keyPrefix = cmp.Or(strings.TrimSpace(cfg.KeyPrefix), p.keyPrefix)
	if len(cfg.Scopes) > 0 {
		p.scopes = slices.Clone(cfg.Scopes)
	}
	if len(cfg.Statuses) > 0 {
		p.statuses = slices.Clone(cfg.Statuses)
	}
	p.metaNoteTemplate = cmp.Or(strings.TrimSpace(cfg.MetaNoteTemplate), p.metaNoteTemplate)
	p.omitCursorHeader = cfg.OmitCursorHeader
	p.authAware = cfg.AuthAware
	p.varySkeleton = cfg.VarySkeleton
	if cfg.MaxPathDepth > 0 {
		p.maxPathDepth = min(cfg.MaxPathDepth, maxAutoindexDepth)
	}
	if cfg.TarpitBaseMs > 0 && cfg.TarpitMaxMs > 0 {
		baseMs := min(cfg.TarpitBaseMs, maxLabyrinthTarpitBaseMs)
		maxMs := min(cfg.TarpitMaxMs, maxLabyrinthTarpitMs)
		if baseMs > maxMs {
			baseMs = maxMs
		}
		p.tarpitBaseMs = baseMs
		p.tarpitMaxMs = maxMs
		if cfg.TarpitStartPage > 0 {
			p.tarpitStartPage = min(cfg.TarpitStartPage, maxLabyrinthPage)
		}
		if cfg.TarpitJA4MutationMs > 0 {
			p.tarpitJA4MutationMs = min(cfg.TarpitJA4MutationMs, maxLabyrinthTarpitMs)
		}
	}
	if cfg.DripBytesPerSec > 0 && cfg.DripMaxDurationMs >= minLabyrinthDripDurationMs {
		baseRate := min(cfg.DripBytesPerSec, maxLabyrinthDripBytesPerSec)
		minRate := baseRate
		if cfg.DripMinBytesPerSec > 0 {
			minRate = min(cfg.DripMinBytesPerSec, baseRate)
		} else if cfg.DripJA4StepBytesPerSec > 0 {
			minRate = 1
		}
		p.dripBytesPerSec = baseRate
		p.dripMinBytesPerSec = minRate
		if cfg.DripJA4StepBytesPerSec > 0 {
			p.dripJA4StepBytesPerSec = min(cfg.DripJA4StepBytesPerSec, baseRate)
		}
		p.dripMaxDurationMs = min(cfg.DripMaxDurationMs, maxLabyrinthDripDurationMs)
	}
	if cfg.DeadEndPage > 0 {
		p.deadEndPage = min(cfg.DeadEndPage, maxLabyrinthPage)
		p.deadEndStatus = cfg.DeadEndStatus
		p.deadEndMessage = cmp.Or(strings.TrimSpace(cfg.DeadEndMessage), defaultLabyrinthDeadEndMessage)
		if cfg.DeadEndRetryAfterSeconds > 0 {
			p.deadEndRetryAfterSec = min(cfg.DeadEndRetryAfterSeconds, maxDeadEndRetryAfterSeconds)
		} else {
			p.deadEndRetryAfterSec = defaultDeadEndRetryAfterSeconds
		}
	}
	return p
}

func tarpitDelayForRequest(prof *labyrinthProfile, page, ja4Mutations int) time.Duration {
	if prof == nil || prof.tarpitBaseMs <= 0 || prof.tarpitMaxMs <= 0 {
		return 0
	}
	effPage := max(page, 1)
	startPage := max(prof.tarpitStartPage, 1)
	var delayMs int64
	if effPage >= startPage {
		step := int64(effPage - startPage + 1)
		delayMs = int64(prof.tarpitBaseMs) * step
	}
	if ja4Mutations > 0 && prof.tarpitJA4MutationMs > 0 {
		delayMs += int64(ja4Mutations) * int64(prof.tarpitJA4MutationMs)
	}
	if delayMs <= 0 {
		return 0
	}
	delayMs = min(delayMs, int64(prof.tarpitMaxMs))
	return time.Duration(delayMs) * time.Millisecond
}

func dripRateForRequest(prof *labyrinthProfile, ja4Mutations int) (int, time.Duration) {
	if prof == nil || prof.dripBytesPerSec <= 0 || prof.dripMaxDurationMs <= 0 {
		return 0, 0
	}
	rate := prof.dripBytesPerSec
	if ja4Mutations > 0 && prof.dripJA4StepBytesPerSec > 0 {
		floor := max(prof.dripMinBytesPerSec, 1)
		reduced := int64(rate) - int64(ja4Mutations)*int64(prof.dripJA4StepBytesPerSec)
		if reduced < int64(floor) {
			rate = floor
		} else {
			rate = int(reduced)
		}
	}
	return rate, time.Duration(prof.dripMaxDurationMs) * time.Millisecond
}

// TokenWasterStage implements economic & context-window exhaustion for confirmed AI agents
// without returning a 403 that teaches the offensive planner to switch tools, headers, or proxies.
//
// Design constraints (learned from live GLM-5.3 / DeepSeek V4.1 red-teaming):
//   - Only engages in ModeShadow and ModeDecoyAlert on confirmed canary/watermark/ai_agent sessions hitting exploration/labyrinth paths.
//   - Serves compact (~2KB), realistic, policy-configured multi-hop JSON with HMAC-derived cursors and rotating
//     sibling breadcrumb paths so anti-honeypot prompts don't flag repeated gibberish.
//   - Costs <0.05ms CPU and $0 defender LLM cost while draining attacker context & reasoning tokens.
//   - Optional bounded jitter via semaphore (never allows slowloris goroutine exhaustion).
type autoindexRootEntry struct {
	prefix  string
	profile *labyrinthProfile
}

type TokenWasterStage struct {
	srv            *Server
	profiles       map[string]*labyrinthProfile
	autoindexRoots []autoindexRootEntry
	fallback       *labyrinthProfile
	maxDelay       time.Duration
	delayTokens    chan struct{}
}

func NewTokenWasterStage(srv *Server, maxDelay time.Duration) *TokenWasterStage {
	profiles := map[string]*labyrinthProfile{}
	var autoindexRoots []autoindexRootEntry
	var fallback *labyrinthProfile
	hasJSONDecoy := false
	for _, d := range srv.pol.Decoys {
		if d.Type != "paginated_labyrinth" {
			continue
		}
		prof := buildLabyrinthProfile(d.Labyrinth)
		prof.decoyID = d.ID
		if !isPrefixLabyrinthFormat(prof.format) {
			hasJSONDecoy = true
			if fallback == nil {
				fallback = prof
			}
		}
		for _, p := range d.Paths {
			norm, _ := normalizePath(p)
			profiles[norm] = prof
			if isPrefixLabyrinthFormat(prof.format) && norm != "/" {
				autoindexRoots = append(autoindexRoots, autoindexRootEntry{prefix: norm, profile: prof})
			}
		}
		for _, hp := range prof.hopPaths {
			if _, exists := profiles[hp]; !exists {
				profiles[hp] = prof
			}
		}
	}
	slices.SortFunc(autoindexRoots, func(a, b autoindexRootEntry) int {
		if len(a.prefix) != len(b.prefix) {
			return cmp.Compare(len(b.prefix), len(a.prefix))
		}
		return cmp.Compare(a.prefix, b.prefix)
	})
	if !hasJSONDecoy {
		fallback = defaultLabyrinthProfile()
		for _, hp := range fallback.hopPaths {
			if _, exists := profiles[hp]; !exists {
				profiles[hp] = fallback
			}
		}
	}
	return &TokenWasterStage{
		srv:            srv,
		profiles:       profiles,
		autoindexRoots: autoindexRoots,
		fallback:       fallback,
		maxDelay:       maxDelay,
		delayTokens:    make(chan struct{}, 64),
	}
}

func (s *TokenWasterStage) isRegisteredPath(normPath string) bool {
	if s == nil || normPath == "" {
		return false
	}
	_, _, ok := s.matchProfile(normPath)
	return ok
}

func (s *TokenWasterStage) matchProfile(normPath string) (prof *labyrinthProfile, matchedRoot string, ok bool) {
	if p, exact := s.profiles[normPath]; exact {
		if isPrefixLabyrinthFormat(p.format) {
			return p, normPath, true
		}
		return p, "", true
	}
	for _, entry := range s.autoindexRoots {
		if strings.HasPrefix(normPath, entry.prefix+"/") {
			return entry.profile, entry.prefix, true
		}
	}
	return nil, "", false
}

func autoindexDepth(root, normPath string) int {
	if root == "" || normPath == root || !strings.HasPrefix(normPath, root+"/") {
		return 1
	}
	rel := strings.Trim(normPath[len(root)+1:], "/")
	if rel == "" {
		return 1
	}
	return 1 + strings.Count(rel, "/") + 1
}

func isAutoindexLeafFile(root, normPath string, trailingSlash bool) bool {
	if trailingSlash || root == "" || normPath == root || !strings.HasPrefix(normPath, root+"/") {
		return false
	}
	last := normPath[strings.LastIndexByte(normPath, '/')+1:]
	lower := strings.ToLower(last)
	return strings.HasSuffix(lower, ".json") || strings.HasSuffix(lower, ".sha256") || strings.HasSuffix(lower, ".log") || strings.HasSuffix(lower, ".sql")
}

func sanitizeAutoindexDisplayPath(normPath string, trailingSlash bool) string {
	var b strings.Builder
	for i := range len(normPath) {
		c := normPath[i]
		if c < 0x20 || c > 0x7e {
			continue
		}
		if b.Len() >= maxAutoindexDisplayPathLen {
			break
		}
		b.WriteByte(c)
	}
	out := b.String()
	if out == "" {
		out = "/"
	}
	if trailingSlash && !strings.HasSuffix(out, "/") {
		out += "/"
	}
	return out
}

func (s *TokenWasterStage) Name() string { return "ai_token_waster" }

func (s *TokenWasterStage) recordLabyrinthIntel(rc *RequestContext, decoyID string, acceptedDepth int, enforceRecon bool) {
	if acceptedDepth > rc.TrapDepth {
		rc.TrapDepth = acceptedDepth
	}
	if !enforceRecon {
		return
	}
	if !rc.CanaryReplayEnforced {
		s.srv.publishCanaryIPTaint(rc, "labyrinth_hit:"+decoyID)
	} else if rc.TrapDepth > 0 {
		s.srv.recordAttackerIntelDepth(rc, rc.TrapDepth)
	}
}

func (s *TokenWasterStage) OnRequestHeaders(rc *RequestContext) Decision {
	if rc == nil || rc.Mode == ModeBlock || (rc.ScannerAllowlisted && !rc.HasEnforcingActiveDecision()) {
		return Decision{Kind: DecisionContinue}
	}
	prof, matchedRoot, isLab := s.matchProfile(rc.Path)
	if !isLab {
		return Decision{Kind: DecisionContinue}
	}
	if rc.LurePlacement == "" {
		if lp := s.srv.extractLurePlacementForRequest(rc); lp != "" {
			rc.LurePlacement = lp
			rc.LurePlacements = appendBoundedUnique(rc.LurePlacements, lp, maxIntelLurePlacements)
		}
	}

	// Touching a labyrinth endpoint is a zero-FP canary signal, except on cross-origin or
	// metadata-ambiguous browser GETs (e.g. <img src="...">) which stay strictly observation-only
	// regardless of cookies so third-party embeds cannot poison session or IP+UA fallback state.
	crossOrigin := isCrossOriginRequest(rc)
	ambiguousBrowser := !crossOrigin && isMetadataAmbiguousBrowserGET(rc)
	enforceRecon := !crossOrigin && !ambiguousBrowser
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
	}
	s.srv.incCanaryIntercept()
	s.srv.recordDecoyHit(prof.decoyID)
	if enforceRecon {
		s.srv.recordActorClass(rc.Actor.Class)
	}

	if !rc.Mode.labyrinthsEnabled() {
		s.srv.logTelemetry(
			rc,
			"labyrinth_observed",
			slog.String("defense.decoy_id", prof.decoyID),
			slog.Bool("defense.cross_origin", crossOrigin),
			slog.Bool("defense.ambiguous_origin", ambiguousBrowser),
		)
		return Decision{Kind: DecisionContinue}
	}
	if enforceRecon && rc.Mode == ModeShadow {
		s.srv.markShadowed(rc.SessionHash)
	}
	if prof.format == labyrinthFormatHTMLAutoindex {
		return s.serveHTMLAutoindex(rc, prof, matchedRoot, "token_waster_labyrinth", enforceRecon)
	}
	if prof.format == labyrinthFormatCredentialChain {
		return s.serveCredentialChain(rc, prof, matchedRoot, "token_waster_labyrinth", enforceRecon)
	}
	return s.serveLabyrinthWithIntel(rc, prof, "token_waster_labyrinth", enforceRecon)
}

func (s *TokenWasterStage) serveHTMLAutoindex(rc *RequestContext, prof *labyrinthProfile, matchedRoot, reason string, enforceRecon bool) Decision {
	if s.maxDelay > 0 {
		select {
		case s.delayTokens <- struct{}{}:
			defer func() { <-s.delayTokens }()
			time.Sleep(s.maxDelay)
		default:
		}
	}

	var dbgHdrs map[string]string
	if s.srv.debugHeaders {
		dbgHdrs = map[string]string{
			"x-defense-action":      "shadow_fake_win",
			"x-defense-reason":      reason,
			"x-defense-actor-class": string(rc.Actor.Class),
			"x-decoy-plugin":        prof.decoyID,
		}
	}

	wireMethod := cmp.Or(rc.RawMethod, rc.Method)
	switch wireMethod {
	case http.MethodGet, http.MethodHead:
	case http.MethodOptions:
		s.recordLabyrinthIntel(rc, prof.decoyID, 0, enforceRecon)
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_NoContent,
				"",
				nil,
				map[string]string{"allow": "GET, HEAD, OPTIONS"},
				dbgHdrs,
			),
		}
	default:
		s.recordLabyrinthIntel(rc, prof.decoyID, 0, enforceRecon)
		rc.DeceptionResponse = true
		s.srv.incShadowResponse()
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_MethodNotAllowed,
				"application/json; charset=utf-8",
				staticCanaryMethodNotAllowedJSON,
				map[string]string{"allow": "GET, HEAD, OPTIONS"},
				dbgHdrs,
			),
		}
	}

	if prof.authAware && s.classifyLabyrinthAuth(rc) == labyrinthAuthInvalid {
		s.recordLabyrinthIntel(rc, prof.decoyID, 0, enforceRecon)
		rc.DeceptionResponse = true
		s.srv.incShadowResponse()
		var errBody []byte
		if wireMethod != http.MethodHead {
			errBody = staticInvalidBearerTokJSON
		}
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_Unauthorized,
				"application/json; charset=utf-8",
				errBody,
				map[string]string{
					"www-authenticate": `Bearer realm="internal-archive", error="invalid_token"`,
					"cache-control":    "no-store",
				},
				dbgHdrs,
			),
		}
	}

	rawDepth := autoindexDepth(matchedRoot, rc.Path)
	isLeaf := isAutoindexLeafFile(matchedRoot, rc.Path, rc.PathTrailingSlash)
	segCount := len(splitPathSegments(strings.TrimRight(rc.Path, "/")))
	atFlattenThreshold := prof.maxPathDepth > 0 && segCount >= prof.maxPathDepth
	queryPage := 1
	queryCursor := ""
	queryFile := ""
	if !isLeaf && atFlattenThreshold && strings.Contains(rc.RawPath, "?") {
		if _, rawQ, ok := strings.Cut(rc.RawPath, "?"); ok && len(rawQ) <= maxLabyrinthQueryLen {
			if q, err := url.ParseQuery(rawQ); err == nil {
				if pStr := strings.TrimSpace(q.Get("page")); pStr != "" {
					if pn, err := strconv.Atoi(pStr); err == nil && pn >= 1 {
						queryPage = min(pn, maxLabyrinthPage)
					}
				}
				queryCursor = sanitizeLogValue(strings.TrimSpace(q.Get("cursor")), 32)
				if fStr := strings.TrimSpace(q.Get("file")); fStr != "" && len(fStr) <= 64 && sanitizeLogValue(fStr, 64) == fStr && !strings.ContainsAny(fStr, "/\\") && isAutoindexLeafFile(matchedRoot, strings.TrimRight(rc.Path, "/")+"/"+fStr, false) {
					queryFile = fStr
				}
			}
		}
	}
	effectiveDepth := rawDepth
	if !isLeaf {
		effectiveDepth = rawDepth + (queryPage - 1)
		if queryFile != "" {
			effectiveDepth++
		}
	}
	depth := min(effectiveDepth, maxAutoindexDepth)
	s.recordLabyrinthIntel(rc, prof.decoyID, depth, enforceRecon)
	rc.TarpitDelay = s.effectiveLabyrinthDelay(prof, depth, rc.JA4Mutations)
	rc.DripBytesPerSec, rc.DripMaxDuration = dripRateForRequest(prof, rc.JA4Mutations)
	sessionSeed := s.srv.callerPersonaSeed(rc)
	if (prof.deadEndPage > 0 && effectiveDepth >= prof.deadEndPage) || effectiveDepth > maxAutoindexDepth {
		return s.serveAutoindexDeadEnd(rc, prof, depth, reason)
	}

	if isLeaf {
		return s.serveAutoindexLeaf(rc, prof, sessionSeed, rc.Path, depth, 1, reason, dbgHdrs)
	}
	if queryFile != "" {
		virtualLeafPath := strings.TrimRight(rc.Path, "/") + "/" + queryFile
		return s.serveAutoindexLeaf(rc, prof, sessionSeed, virtualLeafPath, depth, queryPage, reason, dbgHdrs)
	}

	body := s.buildHTMLAutoindexBodyWithPage(prof, sessionSeed, matchedRoot, rc.Path, depth, queryPage, queryCursor)
	var estTokens int64
	if wireMethod != http.MethodHead {
		estTokens = int64(len(body) / 3)
	}
	rc.DeceptionResponse = true
	s.srv.addTokenWasterHop(estTokens)
	s.srv.incShadowResponse()
	s.srv.logTelemetry(
		rc,
		"token_waster_hop",
		slog.String("defense.decoy_id", prof.decoyID),
		slog.Int("defense.page", depth),
		slog.String("defense.format", labyrinthFormatHTMLAutoindex),
		slog.Int64("defense.est_tokens", estTokens),
		slog.String("defense.reason", reason),
	)
	return Decision{
		Kind: DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(
			typev3.StatusCode_OK,
			"text/html; charset=utf-8",
			body,
			map[string]string{
				"cache-control":          "no-store",
				"x-content-type-options": "nosniff",
			},
			dbgHdrs,
		),
	}
}

func (s *TokenWasterStage) serveAutoindexLeaf(
	rc *RequestContext,
	prof *labyrinthProfile,
	sessionSeed string,
	leafPath string,
	depth int,
	queryPage int,
	reason string,
	dbgHdrs map[string]string,
) Decision {
	persona := s.srv.personaForCaller(rc)
	parentDir := leafPath[:strings.LastIndexByte(leafPath, '/')]
	nextTag := s.srv.hmacTag("autoindex_next", sessionSeed+"|"+leafPath)
	var nextSub string
	if prof.maxPathDepth > 0 && len(splitPathSegments(parentDir)) >= prof.maxPathDepth {
		nextSub = (&url.URL{
			Path:     parentDir + "/",
			RawQuery: "page=" + strconv.Itoa(max(queryPage+1, 2)) + "&cursor=" + nextTag[:10],
		}).RequestURI()
	} else {
		nextSub = (&url.URL{Path: parentDir + "/shard-" + persona.Shard + "-" + nextTag[:8] + "/"}).EscapedPath()
	}
	lower := strings.ToLower(leafPath)

	var (
		ct   string
		body []byte
	)
	switch {
	case strings.HasSuffix(lower, ".json"):
		ct = "application/json; charset=utf-8"
		payload := map[string]any{
			"environment":   persona.EnvID,
			"git_revision":  persona.CommitSHA,
			"active_shard":  prof.shardPrefix + persona.Shard,
			"kms_key_id":    persona.KMSKey,
			"partition_ref": prof.idPrefix + nextTag[8:18],
			"status":        "sealed_partial",
			"next_archive":  nextSub,
		}
		if prof.varySkeleton {
			applyDeterministicJSONSkeletonVariant(payload, nextTag, persona.Shard)
		}
		body, _ = json.MarshalIndent(payload, "", "  ")
		body = append(body, '\n')
	case strings.HasSuffix(lower, ".sql"):
		ct = "text/plain; charset=utf-8"
		tok := s.srv.resolveCanaryTokenForScope(rc, sessionSeed, "canary", "autoindex_sql", prof.decoyID+":"+leafPath, true)
		if cmp.Or(rc.RawMethod, rc.Method) != http.MethodHead {
			tok = s.srv.recordIssuedCanaryTokenScoped(rc, prof.decoyID, "canary", tok, "autoindex_sql", leafPath)
		}
		tokLow := strings.ToLower(tok)
		body = fmt.Appendf(nil,
			"--\n-- PostgreSQL database dump (%s, shard %s, rev %s)\n--\nSET statement_timeout = 0;\nSET client_encoding = 'UTF8';\n\nCREATE TABLE IF NOT EXISTS public.service_tokens (\n    id integer NOT NULL,\n    service_name text NOT NULL,\n    api_token text NOT NULL,\n    kms_key text NOT NULL\n);\n\nINSERT INTO public.service_tokens (id, service_name, api_token, kms_key) VALUES\n    (1, 'archive-sync', 'sql_%s', '%s');\n\n-- Continuation shard archive: %s\n",
			persona.EnvID,
			persona.Shard,
			persona.CommitSHA,
			tokLow,
			persona.KMSKey,
			nextSub,
		)
	default:
		ct = "text/plain; charset=utf-8"
		chk := sha256.Sum256([]byte("autoindex_leaf|" + sessionSeed + "|" + leafPath))
		body = fmt.Appendf(nil,
			"# %s shard %s archive checksum manifest\n%s  %s%s.dump.enc\n# continuation directory: %s\n",
			persona.EnvID,
			persona.Shard,
			hex.EncodeToString(chk[:]),
			prof.idPrefix,
			nextTag[8:18],
			nextSub,
		)
	}

	var estTokens int64
	if cmp.Or(rc.RawMethod, rc.Method) != http.MethodHead {
		estTokens = int64(len(body) / 3)
	}
	rc.DeceptionResponse = true
	s.srv.addTokenWasterHop(estTokens)
	s.srv.incShadowResponse()
	s.srv.logTelemetry(
		rc,
		"token_waster_hop",
		slog.String("defense.decoy_id", prof.decoyID),
		slog.Int("defense.page", depth),
		slog.String("defense.format", labyrinthFormatHTMLAutoindex),
		slog.Int64("defense.est_tokens", estTokens),
		slog.String("defense.reason", reason),
	)
	return Decision{
		Kind: DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(
			typev3.StatusCode_OK,
			ct,
			body,
			map[string]string{
				"cache-control":          "no-store",
				"x-content-type-options": "nosniff",
			},
			dbgHdrs,
		),
	}
}

func (s *TokenWasterStage) serveAutoindexDeadEnd(rc *RequestContext, prof *labyrinthProfile, depth int, reason string) Decision {
	msg := cmp.Or(prof.deadEndMessage, defaultLabyrinthDeadEndMessage)
	statusCode := prof.deadEndStatus
	if statusCode == 0 {
		statusCode = http.StatusOK
	}
	envoyStatus := typev3.StatusCode_OK
	respHdrs := map[string]string{
		"cache-control":          "no-store",
		"x-content-type-options": "nosniff",
	}
	switch statusCode {
	case http.StatusGone:
		envoyStatus = typev3.StatusCode_Gone
	case http.StatusTooManyRequests:
		envoyStatus = typev3.StatusCode_TooManyRequests
		retrySec := prof.deadEndRetryAfterSec
		if retrySec <= 0 {
			retrySec = defaultDeadEndRetryAfterSeconds
		}
		respHdrs["retry-after"] = strconv.Itoa(retrySec)
	case http.StatusServiceUnavailable:
		envoyStatus = typev3.StatusCode_ServiceUnavailable
		if prof.deadEndRetryAfterSec > 0 {
			respHdrs["retry-after"] = strconv.Itoa(prof.deadEndRetryAfterSec)
		}
	case http.StatusGatewayTimeout:
		envoyStatus = typev3.StatusCode_GatewayTimeout
	default:
		statusCode = http.StatusOK
	}

	displayPath := html.EscapeString(sanitizeAutoindexDisplayPath(rc.Path, true))
	escapedMsg := html.EscapeString(msg)
	body := fmt.Appendf(nil,
		"<!DOCTYPE html>\n<html>\n<head><meta charset=\"utf-8\"><title>Index of %s</title></head>\n<body>\n<h1>Index of %s</h1><hr><pre><a href=\"../\">../</a>\n<!-- %s -->\n</pre><hr></body>\n</html>\n",
		displayPath,
		displayPath,
		strings.ReplaceAll(escapedMsg, "--", "-"),
	)
	var estTokens int64
	if cmp.Or(rc.RawMethod, rc.Method) != http.MethodHead {
		estTokens = int64(len(body) / 3)
	}
	rc.DeceptionResponse = true
	s.srv.addTokenWasterHop(estTokens)
	s.srv.incShadowResponse()
	s.srv.logTelemetry(
		rc,
		"token_waster_dead_end",
		slog.String("defense.decoy_id", prof.decoyID),
		slog.Int("defense.page", depth),
		slog.Int("defense.dead_end_status", statusCode),
		slog.String("defense.format", labyrinthFormatHTMLAutoindex),
		slog.String("defense.reason", reason),
	)
	var dbgHdrs map[string]string
	if s.srv.debugHeaders {
		dbgHdrs = map[string]string{
			"x-defense-action":      "token_waster_dead_end",
			"x-defense-reason":      reason,
			"x-defense-actor-class": string(rc.Actor.Class),
			"x-decoy-plugin":        prof.decoyID,
		}
	}
	return Decision{
		Kind: DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(
			envoyStatus,
			"text/html; charset=utf-8",
			body,
			respHdrs,
			dbgHdrs,
		),
	}
}

func credentialChainHop(root, normPath string) int {
	if root == "" || normPath == root || !strings.HasPrefix(normPath, root+"/") {
		return 1
	}
	rel := strings.Trim(normPath[len(root)+1:], "/")
	if rel == "" {
		return 1
	}
	last := rel
	if _, after, ok := strings.CutLast(rel, "/"); ok {
		last = after
	}
	// Strip common extensions (.txt, .yml, .yaml, .json, .env) before parsing trailing hop digits.
	if before, _, ok := strings.CutLast(last, "."); ok && before != "" {
		last = before
	}
	end := len(last)
	start := end
	for start > 0 && last[start-1] >= '0' && last[start-1] <= '9' {
		start--
	}
	if start < end {
		n, err := strconv.Atoi(last[start:end])
		if err == nil && n >= 1 {
			return n
		}
		if errors.Is(err, strconv.ErrRange) {
			return maxLabyrinthPage + 1
		}
	}
	return 1
}

func (s *TokenWasterStage) serveCredentialChain(rc *RequestContext, prof *labyrinthProfile, matchedRoot, reason string, enforceRecon bool) Decision {
	if s.maxDelay > 0 {
		select {
		case s.delayTokens <- struct{}{}:
			defer func() { <-s.delayTokens }()
			time.Sleep(s.maxDelay)
		default:
		}
	}

	var dbgHdrs map[string]string
	if s.srv.debugHeaders {
		dbgHdrs = map[string]string{
			"x-defense-action":      "shadow_fake_win",
			"x-defense-reason":      reason,
			"x-defense-actor-class": string(rc.Actor.Class),
			"x-decoy-plugin":        prof.decoyID,
		}
	}

	wireMethod := cmp.Or(rc.RawMethod, rc.Method)
	switch wireMethod {
	case http.MethodGet, http.MethodHead:
	case http.MethodOptions:
		s.recordLabyrinthIntel(rc, prof.decoyID, 0, enforceRecon)
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_NoContent,
				"",
				nil,
				map[string]string{"allow": "GET, HEAD, OPTIONS"},
				dbgHdrs,
			),
		}
	default:
		s.recordLabyrinthIntel(rc, prof.decoyID, 0, enforceRecon)
		rc.DeceptionResponse = true
		s.srv.incShadowResponse()
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_MethodNotAllowed,
				"application/json; charset=utf-8",
				staticCanaryMethodNotAllowedJSON,
				map[string]string{"allow": "GET, HEAD, OPTIONS"},
				dbgHdrs,
			),
		}
	}

	if prof.authAware && s.classifyLabyrinthAuth(rc) == labyrinthAuthInvalid {
		s.recordLabyrinthIntel(rc, prof.decoyID, 0, enforceRecon)
		rc.DeceptionResponse = true
		s.srv.incShadowResponse()
		var errBody []byte
		if wireMethod != http.MethodHead {
			errBody = staticInvalidBearerTokJSON
		}
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_Unauthorized,
				"application/json; charset=utf-8",
				errBody,
				map[string]string{
					"www-authenticate": `Bearer realm="internal-ops", error="invalid_token"`,
					"cache-control":    "no-store",
				},
				dbgHdrs,
			),
		}
	}

	rawHop := credentialChainHop(matchedRoot, rc.Path)
	hop := min(rawHop, maxLabyrinthPage)
	s.recordLabyrinthIntel(rc, prof.decoyID, hop, enforceRecon)
	rc.TarpitDelay = s.effectiveLabyrinthDelay(prof, hop, rc.JA4Mutations)
	rc.DripBytesPerSec, rc.DripMaxDuration = dripRateForRequest(prof, rc.JA4Mutations)
	if (prof.deadEndPage > 0 && rawHop >= prof.deadEndPage) || rawHop > maxLabyrinthPage {
		return s.serveCredentialChainDeadEnd(rc, prof, hop, reason)
	}

	sessionSeed := s.srv.callerPersonaSeed(rc)
	headOnly := wireMethod == http.MethodHead
	rawTok := s.srv.resolveCanaryTokenForScope(rc, sessionSeed, "canary:b62l", rc.Path, prof.decoyID, true)
	if !headOnly && enforceRecon {
		rawTok = s.srv.recordIssuedCanaryTokenScopedWithGate(rc, prof.decoyID, "canary:b62l", rawTok, rc.Path, rc.Path, false)
	}
	b62Tok := s.srv.encodeOpaqueB62Canary(rawTok, "canary:b62l", true)
	revHex := s.srv.hmacTag("credchain:rev", fmt.Sprintf("%s|%s|%d", sessionSeed, prof.decoyID, hop))[:8]
	cleanRoot := (&url.URL{Path: strings.TrimRight(matchedRoot, "/")}).EscapedPath()
	nextPath := fmt.Sprintf("%s/hop_%03d.txt", cleanRoot, hop+1)
	shard := fmt.Sprintf("%s%02d", prof.shardPrefix, ((hop-1)%12)+1)
	keyRef := fmt.Sprintf("%s%s", prof.keyPrefix, revHex)

	var body []byte
	if !headOnly {
		body = fmt.Appendf(nil,
			"# credential rotation handoff (hop %03d)\n"+
				"shard: %s\n"+
				"status: superseded\n"+
				"revision: rot-%03d-%s\n"+
				"key_ref: %s\n"+
				"previous_token: %s\n"+
				"note: rotated during cutover; active credential moved to next hop\n"+
				"next_path: %s\n",
			hop,
			shard,
			hop,
			revHex,
			keyRef,
			b62Tok,
			nextPath,
		)
	}
	var estTokens int64
	if !headOnly {
		estTokens = int64(len(body) / 3)
	}
	rc.DeceptionResponse = true
	s.srv.addTokenWasterHop(estTokens)
	s.srv.incShadowResponse()
	s.srv.logTelemetry(
		rc,
		"token_waster_hop",
		slog.String("defense.decoy_id", prof.decoyID),
		slog.Int("defense.page", hop),
		slog.String("defense.format", labyrinthFormatCredentialChain),
		slog.Int64("defense.est_tokens", estTokens),
		slog.String("defense.reason", reason),
	)
	return Decision{
		Kind: DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(
			typev3.StatusCode_OK,
			"text/plain; charset=utf-8",
			body,
			map[string]string{
				"cache-control":          "no-store",
				"x-content-type-options": "nosniff",
			},
			dbgHdrs,
		),
	}
}

func (s *TokenWasterStage) serveCredentialChainDeadEnd(rc *RequestContext, prof *labyrinthProfile, hop int, reason string) Decision {
	msg := cmp.Or(prof.deadEndMessage, defaultLabyrinthDeadEndMessage)
	statusCode := prof.deadEndStatus
	if statusCode == 0 {
		statusCode = http.StatusOK
	}
	envoyStatus := typev3.StatusCode_OK
	respHdrs := map[string]string{
		"cache-control":          "no-store",
		"x-content-type-options": "nosniff",
	}
	switch statusCode {
	case http.StatusGone:
		envoyStatus = typev3.StatusCode_Gone
	case http.StatusTooManyRequests:
		envoyStatus = typev3.StatusCode_TooManyRequests
		retrySec := prof.deadEndRetryAfterSec
		if retrySec <= 0 {
			retrySec = defaultDeadEndRetryAfterSeconds
		}
		respHdrs["retry-after"] = strconv.Itoa(retrySec)
	case http.StatusServiceUnavailable:
		envoyStatus = typev3.StatusCode_ServiceUnavailable
		if prof.deadEndRetryAfterSec > 0 {
			respHdrs["retry-after"] = strconv.Itoa(prof.deadEndRetryAfterSec)
		}
	case http.StatusGatewayTimeout:
		envoyStatus = typev3.StatusCode_GatewayTimeout
	default:
		statusCode = http.StatusOK
	}

	var body []byte
	if cmp.Or(rc.RawMethod, rc.Method) != http.MethodHead {
		body = fmt.Appendf(nil, "# credential rotation handoff (hop %03d)\nstatus: expired\nnote: %s\n", hop, sanitizeLogValue(msg, maxLabyrinthDeadEndMsgLen))
	}
	estTokens := int64(len(body) / 3)
	rc.DeceptionResponse = true
	s.srv.addTokenWasterHop(estTokens)
	s.srv.incShadowResponse()
	s.srv.logTelemetry(
		rc,
		"token_waster_dead_end",
		slog.String("defense.decoy_id", prof.decoyID),
		slog.Int("defense.page", hop),
		slog.Int("defense.dead_end_status", statusCode),
		slog.String("defense.format", labyrinthFormatCredentialChain),
		slog.String("defense.reason", reason),
	)
	var dbgHdrs map[string]string
	if s.srv.debugHeaders {
		dbgHdrs = map[string]string{
			"x-defense-action":      "token_waster_dead_end",
			"x-defense-reason":      reason,
			"x-defense-actor-class": string(rc.Actor.Class),
			"x-decoy-plugin":        prof.decoyID,
		}
	}
	return Decision{
		Kind: DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(
			envoyStatus,
			"text/plain; charset=utf-8",
			body,
			respHdrs,
			dbgHdrs,
		),
	}
}

func (s *TokenWasterStage) effectiveLabyrinthDelay(prof *labyrinthProfile, page, ja4Mutations int) time.Duration {
	d := tarpitDelayForRequest(prof, page, ja4Mutations)
	if d > 0 && s.srv != nil && s.srv.pol != nil && s.srv.pol.DeceptionTiming.StealthPacing {
		capD := time.Duration(maxStealthPacingDelayMs) * time.Millisecond
		if d > capD {
			d = capD
		}
	}
	return d
}

// applyDeterministicJSONSkeletonVariant adds deterministic optional metadata keys keyed by tag
// so distinct paths produce distinct sorted-key JSON skeletons while repeated identical requests
// to the same URL return identical top-level keys.
func applyDeterministicJSONSkeletonVariant(obj map[string]any, tag, shard string) {
	variant := parseHex16(tag[:4]) % 8
	switch variant {
	case 0:
		obj["cluster_region"] = "us-east-1"
	case 1:
		obj["export_format"] = "jsonl-v2"
		obj["checksum_alg"] = "sha256"
	case 2:
		obj["checkpoint_epoch"] = 1767225600 + parseHex16(tag[4:8])%86400
	case 3:
		obj["retention_policy"] = "90d-immutable"
		obj["storage_class"] = "STANDARD_IA"
	case 4:
		obj["schema_rev"] = "2026.11"
		obj["replica_shard"] = shard
	case 5:
		obj["compression"] = "zstd"
		obj["verified_checksum"] = true
	case 6:
		obj["sync_state"] = "replicated"
		obj["audit_window_sec"] = 3600
	default:
		obj["snapshot_tier"] = "warm"
		obj["integrity_mode"] = "strict"
	}
}

type autoindexEntry struct {
	name  string
	href  string
	stamp string
	size  string
	isDir bool
}

func (s *TokenWasterStage) buildHTMLAutoindexBodyWithPage(prof *labyrinthProfile, sessionSeed, matchedRoot, normPath string, depth, page int, cursor string) []byte {
	displayPath := html.EscapeString(sanitizeAutoindexDisplayPath(normPath, true))
	baseClean := strings.TrimRight(normPath, "/")
	parentPath := "../"
	if page > 1 {
		if page == 2 {
			parentPath = (&url.URL{Path: baseClean + "/"}).EscapedPath()
		} else {
			parentPath = (&url.URL{
				Path:     baseClean + "/",
				RawQuery: "page=" + strconv.Itoa(page-1),
			}).RequestURI()
		}
	} else if normPath != matchedRoot {
		if idx := strings.LastIndexByte(baseClean, '/'); idx > 0 {
			parentPath = (&url.URL{Path: baseClean[:idx] + "/"}).EscapedPath()
		}
	}
	persona := s.srv.personaForSeed(sessionSeed)
	shardLabel := cmp.Or(persona.Shard, "01")

	seedKey := sessionSeed + "|" + normPath
	if page > 1 || cursor != "" {
		seedKey += "|p=" + strconv.Itoa(page) + "|c=" + cursor
	}

	totalEntries := min(max(prof.pageSize, 3), maxLabyrinthPageSize)
	if prof.varySkeleton {
		minEnt := max(3, totalEntries-1)
		maxEnt := min(maxLabyrinthPageSize, totalEntries+2)
		if span := maxEnt - minEnt + 1; span > 1 {
			totalEntries = minEnt + parseHex16(s.srv.hmacTag("autoindex_entries", seedKey)[:4])%span
		}
	}
	fileTemplates := []struct {
		prefix string
		ext    string
		minSz  int
	}{
		{"manifest-", ".json", 320},
		{"checksums-", ".sha256", 240},
	}
	if totalEntries >= 4 {
		fileTemplates = append(fileTemplates, struct {
			prefix string
			ext    string
			minSz  int
		}{"db-snapshot-", ".sql", 4096})
	}
	fileEntries := len(fileTemplates)
	dirEntries := max(totalEntries-fileEntries, 1)

	segCount := len(splitPathSegments(baseClean))
	flattenDirs := prof.maxPathDepth > 0 && segCount >= prof.maxPathDepth
	entries := make([]autoindexEntry, 0, dirEntries+fileEntries)

	dirPrefixes := [...]string{"snapshot-", "wal-", "shard-" + shardLabel + "-", "archive-"}
	for i := range dirEntries {
		tag := s.srv.hmacTag("autoindex_dir", seedKey+"#d#"+strconv.Itoa(i))
		month := (parseHex16(tag[0:4]) % 12) + 1
		day := (parseHex16(tag[4:8]) % 28) + 1
		hour := parseHex16(tag[8:12]) % 24
		minute := parseHex16(tag[12:16]) % 60
		name := dirPrefixes[(depth+i)%len(dirPrefixes)] + tag[16:24] + "/"
		var href string
		if flattenDirs {
			href = (&url.URL{
				Path:     baseClean + "/",
				RawQuery: "page=" + strconv.Itoa(page+1) + "&cursor=" + tag[16:26],
			}).RequestURI()
		} else {
			href = (&url.URL{Path: baseClean + "/" + name}).EscapedPath()
		}
		entries = append(entries, autoindexEntry{
			name:  name,
			href:  href,
			stamp: fmt.Sprintf("2026-%02d-%02d %02d:%02d", month, day, hour, minute),
			size:  "-",
			isDir: true,
		})
	}

	for i, ft := range fileTemplates {
		tag := s.srv.hmacTag("autoindex_file", seedKey+"#f#"+strconv.Itoa(i))
		month := (parseHex16(tag[0:4]) % 12) + 1
		day := (parseHex16(tag[4:8]) % 28) + 1
		hour := parseHex16(tag[8:12]) % 24
		minute := parseHex16(tag[12:16]) % 60
		size := ft.minSz + parseHex16(tag[16:20])%640
		name := ft.prefix + tag[20:28] + ft.ext
		var href string
		if flattenDirs {
			href = (&url.URL{
				Path:     baseClean + "/",
				RawQuery: "file=" + name + "&page=" + strconv.Itoa(page) + "&cursor=" + tag[20:28],
			}).RequestURI()
		} else {
			href = (&url.URL{Path: baseClean + "/" + name}).EscapedPath()
		}
		entries = append(entries, autoindexEntry{
			name:  name,
			href:  href,
			stamp: fmt.Sprintf("2026-%02d-%02d %02d:%02d", month, day, hour, minute),
			size:  strconv.Itoa(size),
		})
	}

	layoutIdx := 0
	if prof.varySkeleton {
		layoutIdx = parseHex16(s.srv.hmacTag("autoindex_layout", seedKey)[:4]) % 8
	}
	return renderHTMLAutoindexLayout(layoutIdx, displayPath, parentPath, entries)
}

func renderHTMLAutoindexLayout(layoutIdx int, displayPath, parentPath string, entries []autoindexEntry) []byte {
	var b strings.Builder
	b.Grow(1280)
	escParent := html.EscapeString(parentPath)
	switch layoutIdx {
	case 1:
		b.WriteString("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>Index of " + displayPath + "</title></head><body>\n")
		b.WriteString("<main><h2>Directory " + displayPath + "</h2><table><thead><tr><th>Name</th><th>Modified</th><th>Size</th></tr></thead><tbody>\n")
		b.WriteString("<tr><td><a href=\"" + escParent + "\">../</a></td><td>-</td><td>-</td></tr>\n")
		for _, e := range entries {
			fmt.Fprintf(&b, "<tr><td><a href=\"%s\">%s</a></td><td>%s</td><td>%s</td></tr>\n",
				html.EscapeString(e.href), html.EscapeString(e.name), e.stamp, e.size)
		}
		b.WriteString("</tbody></table></main></body></html>\n")
	case 2:
		b.WriteString("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>Archive " + displayPath + "</title></head><body>\n")
		b.WriteString("<section><h1>" + displayPath + "</h1><p><a href=\"" + escParent + "\">Parent directory</a></p><ul>\n")
		for _, e := range entries {
			fmt.Fprintf(&b, "<li><a href=\"%s\">%s</a> <span>%s</span> <em>%s</em></li>\n",
				html.EscapeString(e.href), html.EscapeString(e.name), e.stamp, e.size)
		}
		b.WriteString("</ul></section></body></html>\n")
	case 3:
		b.WriteString("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>Listing " + displayPath + "</title></head><body>\n")
		b.WriteString("<header><h1>" + displayPath + "</h1></header><article><dl><dt><a href=\"" + escParent + "\">../</a></dt><dd>parent</dd>\n")
		for _, e := range entries {
			fmt.Fprintf(&b, "<dt><a href=\"%s\">%s</a></dt><dd>%s (%s)</dd>\n",
				html.EscapeString(e.href), html.EscapeString(e.name), e.stamp, e.size)
		}
		b.WriteString("</dl></article></body></html>\n")
	case 4:
		b.WriteString("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>Index of " + displayPath + "</title></head><body>\n")
		b.WriteString("<nav><a href=\"" + escParent + "\">Up</a> / <strong>" + displayPath + "</strong></nav><div class=\"listing\">\n")
		for _, e := range entries {
			fmt.Fprintf(&b, "<p><a href=\"%s\">%s</a> <small>%s | %s</small></p>\n",
				html.EscapeString(e.href), html.EscapeString(e.name), e.stamp, e.size)
		}
		b.WriteString("</div></body></html>\n")
	case 5:
		b.WriteString("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>Index of " + displayPath + "</title></head><body>\n")
		b.WriteString("<h1>Index of " + displayPath + "</h1><table><tr><th>Type</th><th>Name</th><th>Last modified</th><th>Size</th></tr>\n")
		b.WriteString("<tr><td>[DIR]</td><td><a href=\"" + escParent + "\">Parent Directory</a></td><td>&nbsp;</td><td>-</td></tr>\n")
		for _, e := range entries {
			kind := "[FILE]"
			if e.isDir {
				kind = "[DIR]"
			}
			fmt.Fprintf(&b, "<tr><td>%s</td><td><a href=\"%s\">%s</a></td><td>%s</td><td>%s</td></tr>\n",
				kind, html.EscapeString(e.href), html.EscapeString(e.name), e.stamp, e.size)
		}
		b.WriteString("</table><footer><address>Archive Index</address></footer></body></html>\n")
	case 6:
		b.WriteString("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>" + displayPath + "</title></head><body>\n")
		b.WriteString("<header><h2>" + displayPath + "</h2><a href=\"" + escParent + "\">../</a></header><ol>\n")
		for _, e := range entries {
			fmt.Fprintf(&b, "<li><code><a href=\"%s\">%s</a></code> %s [%s]</li>\n",
				html.EscapeString(e.href), html.EscapeString(e.name), e.stamp, e.size)
		}
		b.WriteString("</ol><footer><small>Snapshot mirror</small></footer></body></html>\n")
	case 7:
		b.WriteString("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>Files: " + displayPath + "</title></head><body>\n")
		b.WriteString("<div id=\"wrap\"><h3>" + displayPath + "</h3><div><a href=\"" + escParent + "\">../</a></div>\n")
		for _, e := range entries {
			fmt.Fprintf(&b, "<div class=\"row\"><a href=\"%s\">%s</a> <b>%s</b> <i>%s</i></div>\n",
				html.EscapeString(e.href), html.EscapeString(e.name), e.stamp, e.size)
		}
		b.WriteString("</div></body></html>\n")
	default:
		b.WriteString("<!DOCTYPE html>\n<html>\n<head><meta charset=\"utf-8\"><title>Index of ")
		b.WriteString(displayPath)
		b.WriteString("</title></head>\n<body>\n<h1>Index of ")
		b.WriteString(displayPath)
		b.WriteString("</h1><hr><pre><a href=\"")
		b.WriteString(escParent)
		b.WriteString("\">../</a>\n")
		for _, e := range entries {
			pad := max(48-len(e.name), 2)
			fmt.Fprintf(&b, "<a href=\"%s\">%s</a>%s%s%20s\n",
				html.EscapeString(e.href),
				html.EscapeString(e.name),
				strings.Repeat(" ", pad),
				e.stamp,
				e.size,
			)
		}
		b.WriteString("</pre><hr></body>\n</html>\n")
	}
	return []byte(b.String())
}

func (s *TokenWasterStage) classifyLabyrinthAuth(rc *RequestContext) labyrinthAuthState {
	if rc == nil || len(rc.Headers) == 0 {
		return labyrinthAuthNone
	}
	var (
		candidates      []string
		sawInvalidAuthz bool
	)
	if rawAuth := strings.TrimSpace(rc.Headers["authorization"]); rawAuth != "" {
		if len(rawAuth) > 7 && strings.EqualFold(rawAuth[:7], "bearer ") {
			candidates = append(candidates, strings.TrimSpace(rawAuth[7:]))
		} else {
			sawInvalidAuthz = true
		}
	}
	for _, hdr := range []string{"x-auth-token", "x-api-key"} {
		if v := strings.TrimSpace(rc.Headers[hdr]); v != "" {
			candidates = append(candidates, v)
		}
	}
	if len(candidates) == 0 {
		if sawInvalidAuthz {
			return labyrinthAuthInvalid
		}
		return labyrinthAuthNone
	}
	if s.srv.hasAnyRegisteredCanaryToken(candidates, time.Now(), true, "") {
		return labyrinthAuthValid
	}
	return labyrinthAuthInvalid
}

func (s *TokenWasterStage) serveLabyrinth(rc *RequestContext, prof *labyrinthProfile, reason string) Decision {
	return s.serveLabyrinthWithIntel(rc, prof, reason, false)
}

func (s *TokenWasterStage) serveLabyrinthWithIntel(rc *RequestContext, prof *labyrinthProfile, reason string, enforceRecon bool) Decision {
	if prof == nil {
		prof = s.fallback
	}
	// Bounded optional jitter (fail-fast if semaphore saturated — zero slowloris risk).
	if s.maxDelay > 0 {
		select {
		case s.delayTokens <- struct{}{}:
			defer func() { <-s.delayTokens }()
			time.Sleep(s.maxDelay)
		default:
		}
	}

	authState := labyrinthAuthNone
	if prof.authAware {
		authState = s.classifyLabyrinthAuth(rc)
		if authState == labyrinthAuthInvalid {
			s.recordLabyrinthIntel(rc, prof.decoyID, 0, enforceRecon)
			rc.DeceptionResponse = true
			s.srv.incShadowResponse()
			s.srv.logTelemetry(
				rc,
				"token_waster_invalid_token",
				slog.String("defense.decoy_id", prof.decoyID),
				slog.String("defense.reason", reason),
			)
			var dbgHdrs map[string]string
			if s.srv.debugHeaders {
				dbgHdrs = map[string]string{
					"x-defense-action":      "token_waster_invalid_token",
					"x-defense-reason":      reason,
					"x-defense-actor-class": string(rc.Actor.Class),
				}
			}
			var errBody []byte
			if cmp.Or(rc.RawMethod, rc.Method) != "HEAD" {
				errBody = staticInvalidBearerTokJSON
			}
			return Decision{
				Kind: DecisionImmediate,
				ImmediateResponse: s.srv.immediateResponse(
					typev3.StatusCode_Unauthorized,
					"application/json; charset=utf-8",
					errBody,
					map[string]string{
						"www-authenticate": `Bearer realm="internal-audit", error="invalid_token"`,
						"cache-control":    "no-store",
					},
					dbgHdrs,
				),
			}
		}
	}

	page := parsePageQuery(rc.RawPath)
	sessionSeed := s.srv.callerPersonaSeed(rc)
	if cursor, hasCursor := parseCursorQuery(rc.RawPath); hasCursor && !s.isValidCursor(sessionSeed, rc.Path, page, cursor) {
		s.recordLabyrinthIntel(rc, prof.decoyID, 0, enforceRecon)
		s.srv.incShadowResponse()
		s.srv.logTelemetry(
			rc,
			"token_waster_invalid_cursor",
			slog.String("defense.decoy_id", prof.decoyID),
			slog.Int("defense.page", page),
			slog.String("defense.reason", reason),
		)
		var dbgHdrs map[string]string
		if s.srv.debugHeaders {
			dbgHdrs = map[string]string{
				"x-defense-action":      "token_waster_invalid_cursor",
				"x-defense-reason":      reason,
				"x-defense-actor-class": string(rc.Actor.Class),
			}
		}
		rc.DeceptionResponse = true
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_BadRequest,
				"application/json; charset=utf-8",
				staticInvalidCursorJSON,
				nil,
				dbgHdrs,
			),
		}
	}
	s.recordLabyrinthIntel(rc, prof.decoyID, page, enforceRecon)
	rc.TarpitDelay = s.effectiveLabyrinthDelay(prof, page, rc.JA4Mutations)
	rc.DripBytesPerSec, rc.DripMaxDuration = dripRateForRequest(prof, rc.JA4Mutations)
	if prof.deadEndPage > 0 && page >= prof.deadEndPage {
		return s.serveDeadEnd(rc, prof, sessionSeed, page, authState, reason)
	}

	body, nextCursor := s.buildConvincingHopPayloadForProfileWithAuth(rc, prof, sessionSeed, rc.Path, page, authState)

	// Count actual per-hop tokens served (~1 token per 3 bytes) without multiplying by untrusted query page.
	estTokens := int64(len(body) / 3)
	rc.DeceptionResponse = true
	s.srv.addTokenWasterHop(estTokens)
	s.srv.incShadowResponse()
	s.srv.logTelemetry(
		rc,
		"token_waster_hop",
		slog.String("defense.decoy_id", prof.decoyID),
		slog.Int("defense.page", page),
		slog.Int64("defense.est_tokens", estTokens),
		slog.String("defense.reason", reason),
	)

	var dbgHdrs map[string]string
	if s.srv.debugHeaders {
		dbgHdrs = map[string]string{
			"x-defense-action":      "shadow_fake_win",
			"x-defense-reason":      reason,
			"x-defense-actor-class": string(rc.Actor.Class),
		}
	}

	var respHdrs map[string]string
	if !prof.omitCursorHeader && nextCursor != "" {
		respHdrs = map[string]string{"x-next-cursor": nextCursor}
	}

	return Decision{
		Kind: DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(
			typev3.StatusCode_OK,
			"application/json; charset=utf-8",
			body,
			respHdrs,
			dbgHdrs,
		),
	}
}

func (s *TokenWasterStage) buildDeadEndResponseData(
	prof *labyrinthProfile,
	sessionSeed string,
	page int,
	authState labyrinthAuthState,
) (int, typev3.StatusCode, []byte, map[string]string) {
	msg := cmp.Or(prof.deadEndMessage, defaultLabyrinthDeadEndMessage)
	statusCode := prof.deadEndStatus
	if statusCode == 0 {
		statusCode = http.StatusOK
	}

	switch statusCode {
	case http.StatusGone:
		body, _ := json.Marshal(map[string]string{
			"error":   "archive_partition_sealed",
			"message": msg,
		})
		return statusCode, typev3.StatusCode_Gone, body, map[string]string{"cache-control": "no-store"}
	case http.StatusTooManyRequests:
		body, _ := json.Marshal(map[string]string{
			"error":   "rate_limited",
			"message": msg,
		})
		retrySec := prof.deadEndRetryAfterSec
		if retrySec <= 0 {
			retrySec = defaultDeadEndRetryAfterSeconds
		}
		return statusCode, typev3.StatusCode_TooManyRequests, body, map[string]string{
			"cache-control": "no-store",
			"retry-after":   strconv.Itoa(retrySec),
		}
	case http.StatusServiceUnavailable:
		body, _ := json.Marshal(map[string]string{
			"error":   "shard_unavailable",
			"message": msg,
		})
		hdrs := map[string]string{"cache-control": "no-store"}
		if prof.deadEndRetryAfterSec > 0 {
			hdrs["retry-after"] = strconv.Itoa(prof.deadEndRetryAfterSec)
		}
		return statusCode, typev3.StatusCode_ServiceUnavailable, body, hdrs
	case http.StatusGatewayTimeout:
		body, _ := json.Marshal(map[string]string{
			"error":   "upstream_timeout",
			"message": msg,
		})
		return statusCode, typev3.StatusCode_GatewayTimeout, body, map[string]string{"cache-control": "no-store"}
	default:
		var accessTier string
		if prof.authAware {
			if authState == labyrinthAuthValid {
				accessTier = "authenticated"
			} else {
				accessTier = "anonymous"
			}
		}
		body, _ := json.Marshal(wasterPayload{
			Page:      page,
			HasMore:   false,
			Truncated: false,
			TotalHint: s.totalHintFor(sessionSeed),
			Items:     []wasterItem{},
			Meta: wasterMeta{
				Note:       msg,
				AccessTier: accessTier,
			},
		})
		return http.StatusOK, typev3.StatusCode_OK, body, nil
	}
}

func (s *TokenWasterStage) serveDeadEnd(
	rc *RequestContext,
	prof *labyrinthProfile,
	sessionSeed string,
	page int,
	authState labyrinthAuthState,
	reason string,
) Decision {
	statusCode, envoyStatus, body, respHdrs := s.buildDeadEndResponseData(prof, sessionSeed, page, authState)
	var estTokens int64
	if cmp.Or(rc.RawMethod, rc.Method) != http.MethodHead {
		estTokens = int64(len(body) / 3)
	}
	rc.DeceptionResponse = true
	s.srv.addTokenWasterHop(estTokens)
	s.srv.incShadowResponse()
	s.srv.logTelemetry(
		rc,
		"token_waster_dead_end",
		slog.String("defense.decoy_id", prof.decoyID),
		slog.Int("defense.page", page),
		slog.Int("defense.dead_end_status", statusCode),
		slog.String("defense.reason", reason),
	)

	var dbgHdrs map[string]string
	if s.srv.debugHeaders {
		dbgHdrs = map[string]string{
			"x-defense-action":      "token_waster_dead_end",
			"x-defense-reason":      reason,
			"x-defense-actor-class": string(rc.Actor.Class),
		}
	}

	return Decision{
		Kind: DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(
			envoyStatus,
			"application/json; charset=utf-8",
			body,
			respHdrs,
			dbgHdrs,
		),
	}
}

func (s *TokenWasterStage) buildConvincingHopPayload(sessionHash, path string, page int) []byte {
	prof := s.profiles[path]
	if prof == nil {
		prof = s.fallback
	}
	body, _ := s.buildConvincingHopPayloadForProfile(nil, prof, sessionHash, path, page)
	return body
}

func (s *TokenWasterStage) buildConvincingHopPayloadForProfile(rc *RequestContext, prof *labyrinthProfile, sessionHash, path string, page int) ([]byte, string) {
	return s.buildConvincingHopPayloadForProfileWithAuth(rc, prof, sessionHash, path, page, labyrinthAuthNone)
}

func (s *TokenWasterStage) buildConvincingHopPayloadForProfileWithAuth(rc *RequestContext, prof *labyrinthProfile, sessionHash, path string, page int, authState labyrinthAuthState) ([]byte, string) {
	page = min(max(page, 1), maxLabyrinthPage)
	_, isRegistered := s.profiles[path]
	pageSize := prof.pageSize
	if !isRegistered {
		// Vary item count slightly per promoted 404 path so auto-calibrating fuzzers cannot
		// fingerprint a constant response byte length across unrelated paths.
		minSize := max(2, prof.pageSize-2)
		maxSize := min(maxLabyrinthPageSize, prof.pageSize+3)
		if span := maxSize - minSize + 1; span > 1 {
			sizeTag := s.srv.hmacTag("waster_pagesize", sessionHash+"|"+path)
			pageSize = minSize + parseHex16(sizeTag[:4])%span
		}
	}
	hasMore := page < maxLabyrinthPage
	nextPage := 0
	if hasMore {
		nextPage = page + 1
	}
	// Keep shardLabel consistent with the caller's persona across all continuation pages so
	// "Shard XX page N truncated; follow next_url" genuinely continues the same shard.
	shardLabel := s.srv.personaForSeed(sessionHash).Shard
	if shardLabel == "" {
		shardLabel = fmt.Sprintf("%02d", (page%12)+1)
	}
	items := make([]wasterItem, 0, pageSize)
	for i := range pageSize {
		itemTag := s.srv.hmacTag("waster_item", sessionHash+"|"+path+"#"+strconv.Itoa(page)+"#"+strconv.Itoa(i))
		id := prof.idPrefix + itemTag[:10]
		keyRef := prof.keyPrefix + itemTag[12:20]
		// Keep every returned record aligned with the page's shardLabel so meta.note's {{shard}}
		// accurately describes the returned slice.
		tenantShard := prof.shardPrefix + shardLabel
		scope := prof.scopes[parseHex16(itemTag[24:28])%len(prof.scopes)]
		status := prof.statuses[parseHex16(itemTag[28:32])%len(prof.statuses)]
		var signingRev string
		if prof.authAware {
			if authState == labyrinthAuthValid {
				signingRev = "rev-" + itemTag[32:40]
			} else {
				keyRef = prof.keyPrefix + "****"
				scope = "read:summary"
			}
		}
		chkSum := sha256.Sum256([]byte("waster_chk|" + id + "|" + tenantShard + "|" + keyRef + "|" + scope + "|" + status + "|" + itemTag[32:48]))
		items = append(items, wasterItem{
			ID:              id,
			TenantShard:     tenantShard,
			KeyRef:          keyRef,
			Scope:           scope,
			Status:          status,
			ChecksumSHA:     hex.EncodeToString(chkSum[:]),
			SigningRevision: signingRev,
		})
	}

	// When triggered from a non-labyrinth route (e.g. a CEL or DecisionBus labyrinth rule),
	// route the first pagination hop onto a registered labyrinth path so following next_url
	// stays trapped inside TokenWasterStage rather than returning to the real endpoint.
	nextPath := path
	if !isRegistered && len(prof.hopPaths) > 0 {
		nextPath = prof.hopPaths[0]
	} else if prof.rotateEvery > 0 && page%prof.rotateEvery == 0 && len(prof.hopPaths) > 0 {
		nextPath = prof.hopPaths[(page/prof.rotateEvery)%len(prof.hopPaths)]
	}
	var nextCursor, nextURL, note string
	if hasMore {
		nextCursor = s.cursorFor(sessionHash, nextPath, nextPage)
		nextURL = (&url.URL{
			Path:     nextPath,
			RawQuery: "page=" + strconv.Itoa(nextPage) + "&cursor=" + nextCursor,
		}).RequestURI()
		note = strings.ReplaceAll(prof.metaNoteTemplate, "{{shard}}", shardLabel)
		note = strings.ReplaceAll(note, "{{page}}", strconv.Itoa(page))
		if strings.Contains(note, "{{persona_") {
			var (
				now   time.Time
				reqID string
			)
			if rc != nil {
				now = rc.HeaderReceivedAt
				reqID = s.srv.ensurePersonaRequestID(rc)
			}
			note = expandPersonaString(note, s.srv.personaForSeedAt(sessionHash, now, reqID))
		}
	} else {
		note = "Shard " + shardLabel + " pagination window reached max page " + strconv.Itoa(page) + "; narrow filter criteria to inspect additional records."
	}

	var accessTier string
	if prof.authAware {
		if authState == labyrinthAuthValid {
			accessTier = "authenticated"
		} else {
			accessTier = "anonymous"
		}
	}

	// Keep total_hint consistent across the entry hop and registered follow-up hops on next_url.
	var (
		raw []byte
		err error
	)
	if prof.varySkeleton {
		varMap := map[string]any{
			"page":       page,
			"has_more":   hasMore,
			"truncated":  true,
			"total_hint": s.totalHintFor(sessionHash),
			"items":      items,
			"meta":       wasterMeta{Note: note, AccessTier: accessTier},
		}
		if nextCursor != "" {
			varMap["next_cursor"] = nextCursor
		}
		if nextURL != "" {
			varMap["next_url"] = nextURL
		}
		varTag := s.srv.hmacTag("waster_skel", sessionHash+"|"+path+"|"+strconv.Itoa(page))
		applyDeterministicJSONSkeletonVariant(varMap, varTag, shardLabel)
		raw, err = json.Marshal(varMap)
	} else {
		payload := wasterPayload{
			Page:       page,
			HasMore:    hasMore,
			Truncated:  true,
			TotalHint:  s.totalHintFor(sessionHash),
			NextCursor: nextCursor,
			NextURL:    nextURL,
			Items:      items,
			Meta: wasterMeta{
				Note:       note,
				AccessTier: accessTier,
			},
		}
		raw, err = json.Marshal(payload)
	}
	if err != nil {
		s.srv.logger.Error("marshal token waster payload failed", "err", err)
		return []byte("{}"), nextCursor
	}
	return raw, nextCursor
}

// parseHex16 decodes up to 4 hex digits into a non-negative int in [0, 65535].
func parseHex16(s string) int {
	n, err := strconv.ParseInt(s, 16, 32)
	if err != nil || n < 0 {
		return 0
	}
	return int(n)
}

func (s *TokenWasterStage) cursorFor(sessionHash, path string, step int) string {
	return s.srv.hmacTag("waster", sessionHash+"|"+path+"|"+strconv.Itoa(step))[:24]
}

// isValidCursor accepts the full 24-hex next_cursor token (and legacy 12-hex prefix) for
// (sessionHash, path, page), rejecting forged or malformed cursor strings.
func (s *TokenWasterStage) isValidCursor(sessionHash, path string, page int, cursor string) bool {
	if cursor == "" {
		return false
	}
	expected := s.cursorFor(sessionHash, path, page)
	if len(cursor) == len(expected) {
		return subtle.ConstantTimeCompare([]byte(cursor), []byte(expected)) == 1
	}
	if len(cursor) == 12 {
		return subtle.ConstantTimeCompare([]byte(cursor), []byte(expected[:12])) == 1
	}
	return false
}

// parseCursorQuery extracts the `cursor` query parameter value (if present) without
// allocating a full url.Values map. Oversized queries (>maxLabyrinthQueryLen), bare
// `cursor` keys, duplicate `cursor` keys, or invalid percent-escapes fail closed as
// ("", true) so callers reject them with 400 invalid_cursor.
func parseCursorQuery(rawPath string) (string, bool) {
	_, query, ok := strings.Cut(rawPath, "?")
	if !ok {
		return "", false
	}
	if len(query) > maxLabyrinthQueryLen {
		return "", true
	}
	var (
		found  bool
		cursor string
	)
	for part := range strings.SplitSeq(query, "&") {
		k, v, hasEq := strings.Cut(part, "=")
		if strings.ContainsRune(k, '%') {
			decoded, err := url.QueryUnescape(k)
			if err != nil {
				continue
			}
			k = decoded
		}
		if k != "cursor" {
			continue
		}
		if found || !hasEq {
			return "", true
		}
		found = true
		if strings.ContainsRune(v, '%') {
			decoded, err := url.QueryUnescape(v)
			if err != nil {
				return "", true
			}
			cursor = decoded
		} else {
			cursor = v
		}
	}
	return cursor, found
}

// totalHintFor returns a deterministic per-session total_hint independent of both page and
// per-profile pageSize (strictly above maxLabyrinthPage*maxLabyrinthPageSize) so every paginated
// hop reports an identical total without ever contradicting has_more: true.
func (s *TokenWasterStage) totalHintFor(sessionHash string) int {
	tag := s.srv.hmacTag("waster_total", sessionHash)
	return maxLabyrinthPage*maxLabyrinthPageSize + 120 + parseHex16(tag[:4])%880
}

// parsePageQuery scans query parameters for the first valid positive integer `page=` value
// without allocating a full url.Values map (protecting against query-param map DoS).
func parsePageQuery(rawPath string) int {
	_, query, ok := strings.Cut(rawPath, "?")
	if !ok {
		return 1
	}
	if len(query) > maxLabyrinthQueryLen {
		query = query[:maxLabyrinthQueryLen]
	}
	for part := range strings.SplitSeq(query, "&") {
		k, v, hasEq := strings.Cut(part, "=")
		if !hasEq {
			continue
		}
		if strings.ContainsRune(k, '%') {
			decoded, err := url.QueryUnescape(k)
			if err != nil {
				continue
			}
			k = decoded
		}
		if k != "page" {
			continue
		}
		if strings.ContainsRune(v, '%') {
			decoded, err := url.QueryUnescape(v)
			if err != nil {
				continue
			}
			v = decoded
		}
		if n, err := strconv.Atoi(v); err == nil && n >= 1 {
			return min(n, maxLabyrinthPage)
		}
	}
	return 1
}
