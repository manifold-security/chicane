package processor

import (
	"cmp"
	"log/slog"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// maxLiveEvents and maxLiveSessions apply to each liveTier separately.
	maxLiveEvents             = 250
	maxLiveSessions           = 128
	maxLiveReplayEdges        = 64
	maxLiveSessionDecoys      = 12
	maxLiveSessionHosts       = 8
	liveSessionHashLen        = 12
	defaultTokenUSDPerMillion = 3.00
	baselineDecoyTurnTokens   = 220
	// Fixed-width UTC RFC3339 format guarantees lexicographical sorting equals chronological order.
	liveTimestampFormat = "2006-01-02T15:04:05.000000000Z"
)

// LiveActivityEvent represents a single zero-PII request or defense event captured in the
// bounded in-memory ring buffer for the admin Live UI and /_extproc/activity endpoint.
type LiveActivityEvent struct {
	Seq             uint64 `json:"seq"`
	Timestamp       string `json:"timestamp"`
	Policy          string `json:"policy"`
	Mode            string `json:"mode"`
	Session         string `json:"session"`
	Host            string `json:"host,omitempty"`
	Method          string `json:"method"`
	Path            string `json:"path"`
	Category        string `json:"category"`
	Action          string `json:"action"`
	RuleID          string `json:"rule_id,omitempty"`
	ActorClass      string `json:"actor_class"`
	Depth           int    `json:"depth,omitempty"`
	EstTokens       int64  `json:"est_tokens,omitempty"`
	SourceSession   string `json:"source_session,omitempty"`
	CrossSession    bool   `json:"cross_session,omitempty"`
	OriginProtected bool   `json:"origin_protected,omitempty"`
	Stage           int    `json:"stage"`
	StageLabel      string `json:"stage_label,omitempty"`
	RepeatOf        uint64 `json:"repeat_of,omitempty"` // Seq of the event before this one in the same request

	tier liveTier
}

// LiveSessionSummary aggregates zero-PII live activity metrics for one hashed caller session.
type LiveSessionSummary struct {
	Session         string   `json:"session"`
	Policy          string   `json:"policy"`
	ActorClass      string   `json:"actor_class"`
	Stage           int      `json:"stage"`
	StageLabel      string   `json:"stage_label"`
	Requests        int64    `json:"requests"`
	OriginPass      int64    `json:"origin_pass"`
	DecoyHits       int64    `json:"decoy_hits"`
	CanaryReplays   int64    `json:"canary_replays"`
	ShadowWrites    int64    `json:"shadow_writes"`
	LabyrinthHops   int64    `json:"labyrinth_hops"`
	VHostHits       int64    `json:"vhost_hits"`
	MaxDepth        int      `json:"max_depth"`
	EstTokensBurned int64    `json:"est_tokens_burned"`
	Tainted         bool     `json:"tainted"`
	FirstSeen       string   `json:"first_seen"`
	LastSeen        string   `json:"last_seen"`
	LastAction      string   `json:"last_action"`
	LastPath        string   `json:"last_path"`
	DecoysHit       []string `json:"decoys_hit,omitempty"`
	Hosts           []string `json:"hosts,omitempty"`
	VHostHosts      []string `json:"vhost_hosts,omitempty"`

	Steps        []VisitorStep `json:"steps,omitempty"`
	AllowedUntil string        `json:"allowed_until,omitempty"` // an operator lets this visitor through

	tier liveTier
}

// liveTier separates storage for ordinary, suspicious and flagged traffic, so a burst in one
// tier cannot evict entries in another.
type liveTier int

const (
	liveTierOrdinary liveTier = iota
	liveTierSuspicious
	liveTierFlagged
	liveTierCount
)

// LiveReplayEdge captures a cross-session canary or watermark correlation link between the
// session that harvested a minted credential and the session that replayed it.
type LiveReplayEdge struct {
	Policy      string `json:"policy"`
	FromSession string `json:"from_session"`
	ToSession   string `json:"to_session"`
	DecoyID     string `json:"decoy_id,omitempty"`
	OriginPath  string `json:"origin_path,omitempty"`
	Count       int64  `json:"count"`
	LastSeen    string `json:"last_seen"`
	Trapped     bool   `json:"trapped,omitempty"` // false while every replay was only recorded
}

// LiveActivitySummary contains high-level counters displayed in the Live UI telemetry bar.
type LiveActivitySummary struct {
	StreamsProcessed         int64   `json:"streams_processed"`
	OriginPass               int64   `json:"origin_pass"`
	ContainedLocal           int64   `json:"contained_local"`
	OriginMutationsPrevented int64   `json:"origin_mutations_prevented"`
	DecoyHits                int64   `json:"decoy_hits"`
	CanaryReplays            int64   `json:"canary_replays"`
	ShadowWrites             int64   `json:"shadow_writes"`
	LabyrinthHops            int64   `json:"labyrinth_hops"`
	DecoyVHostHits           int64   `json:"decoy_vhost_hits"`
	BlockedResponses         int64   `json:"blocked_responses"`
	MaxDepth                 int     `json:"max_depth"`
	TrackedSessions          int     `json:"tracked_sessions"`
	TaintedSessions          int     `json:"tainted_sessions"`
	LabyrinthTokensBurned    int64   `json:"labyrinth_tokens_burned"`
	EstimatedTokensBurned    int64   `json:"estimated_tokens_burned"`
	EstimatedAttackerUSD     float64 `json:"estimated_attacker_usd"`
	DefenderLLMUSD           float64 `json:"defender_llm_usd"`
	TokenRateUSDPerMillion   float64 `json:"token_rate_usd_per_million"`

	// The part of the two counts above whose requests still reached the app, because Chicane
	// only recorded them: in observe mode, or for an allowed visitor.
	DecoyHitsPassed     int64 `json:"decoy_hits_passed"`
	CanaryReplaysPassed int64 `json:"canary_replays_passed"`
}

// LiveActivitySnapshot is the JSON payload served by GET /_extproc/activity.
type LiveActivitySnapshot struct {
	GeneratedAt string               `json:"generated_at"`
	Mode        string               `json:"mode"`
	WatchOnly   bool                 `json:"watch_only,omitempty"` // an operator switched Mode to observe
	Policies    []string             `json:"policies"`
	Summary     LiveActivitySummary  `json:"summary"`
	Sessions    []LiveSessionSummary `json:"sessions"`
	ReplayEdges []LiveReplayEdge     `json:"replay_edges"`
	Events      []LiveActivityEvent  `json:"events"`
}

type liveSessionRecord struct {
	summary   LiveSessionSummary
	firstSeen time.Time
	lastSeen  time.Time
}

type liveReplayRecord struct {
	edge     LiveReplayEdge
	lastSeen time.Time
}

type liveActivityTracker struct {
	mu                       sync.Mutex
	seq                      atomic.Uint64
	originPassTotal          atomic.Int64
	containedLocalTotal      atomic.Int64
	originMutationsPrevented atomic.Int64
	decoyHitsTotal           atomic.Int64
	extraTokensBurned        atomic.Int64
	decoyHitsPassed          atomic.Int64
	canaryReplaysPassed      atomic.Int64

	events   [liveTierCount]liveEventRing
	sessions [liveTierCount]map[string]*liveSessionRecord

	replayEdges map[string]*liveReplayRecord
	maxDepth    int
}

type liveEventRing struct {
	events [maxLiveEvents]LiveActivityEvent
	head   int
	count  int
}

func (r *liveEventRing) add(ev LiveActivityEvent) {
	r.events[r.head] = ev
	r.head = (r.head + 1) % maxLiveEvents
	if r.count < maxLiveEvents {
		r.count++
	}
}

func newLiveActivityTracker() *liveActivityTracker {
	t := &liveActivityTracker{
		replayEdges: make(map[string]*liveReplayRecord, 16),
	}
	for tier := range t.sessions {
		t.sessions[tier] = make(map[string]*liveSessionRecord, 16)
	}
	return t
}

// liveTally is what the dashboard has counted for one request so far. Observe mode gives
// GET /.env two events, a decoy hit and an origin pass, and it is still one request.
type liveTally struct {
	lastSeq       uint64             // the request's latest event
	countedIn     *liveSessionRecord // the visitor record that counted the request
	link          *liveReplayRecord  // the pair of visitors its replay linked
	decoyHits     int64
	canaryReplays int64
	reachedApp    bool
}

// countHit adds a decoy hit or replay to the request, and to passed if the app already has the request.
func (l *liveTally) countHit(hits *int64, passed *atomic.Int64) {
	*hits++
	if l.reachedApp {
		passed.Add(1)
	}
}

// liveTierForSignal classifies a "signal" event. Signals that record routine success or an
// exemption count as ordinary traffic.
func liveTierForSignal(action string, extra []slog.Attr) liveTier {
	switch action {
	case "cdn_form_proof_minted", "cdn_form_proof_verified", "kya_delegated_verified", "authorized_scanner_bypass", "ja4_campaign_regular_exempted":
		return liveTierOrdinary
	case "cel_rule_matched":
		for _, a := range extra {
			if a.Key == "cel.action" && a.Value.String() == string(CELActionAllow) {
				return liveTierOrdinary
			}
		}
	}
	return liveTierSuspicious
}

func shortSessionHash(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "anon"
	}
	if len(trimmed) > liveSessionHashLen {
		return trimmed[:liveSessionHashLen]
	}
	return trimmed
}

func classifyLiveCategory(action string, isDecoy bool) string {
	switch {
	case action == "origin_pass":
		return "origin_pass"
	case action == "canary_token_replay" || action == "watermark_collision" || action == "watermark_alias_padding_flood" || action == "watermark_unidentified_alias":
		return "replay"
	case strings.HasPrefix(action, "token_waster_") || strings.HasPrefix(action, "labyrinth_"):
		return "labyrinth"
	case strings.HasPrefix(action, "shadow_") || action == "oversized_shadow_body":
		return "shadow"
	case strings.HasPrefix(action, "decoy_vhost_") || strings.HasPrefix(action, "phantom_origin_"):
		return "vhost"
	case action == actionBlock403:
		return "block"
	case strings.HasPrefix(action, "intent_probe_") || strings.HasPrefix(action, "cognitive_probe") || strings.HasPrefix(action, "crypto_puzzle_") || strings.HasPrefix(action, "near_miss_gate"):
		return "probe"
	case isDecoy || action == "canary_hit" || strings.HasPrefix(action, "synthetic_") || action == "cel_decoy_served":
		return "decoy"
	default:
		return "signal"
	}
}

func isShadowWriteAction(action string) bool {
	switch action {
	case "shadow_post_write", "shadow_header_write", "shadow_settlement_race_intercept":
		return true
	default:
		return false
	}
}

func isServedLabyrinthHopAction(action string) bool {
	switch action {
	case "token_waster_hop", "token_waster_dead_end", "labyrinth_404_decoy":
		return true
	default:
		return false
	}
}

// canonicalConfiguredPath returns a safe zero-PII path string restricted to configured decoy
// paths, decoy prefix templates, form routes, or fixed literal labels—never arbitrary request suffixes.
func (s *Server) canonicalConfiguredPath(rawPath string) string {
	if rawPath == "" {
		return "/*"
	}
	if _, isDecoy := s.allDecoyPaths[rawPath]; isDecoy {
		return sanitizeLogValue(rawPath, 128)
	}
	if tmpl := s.decoyPrefixTemplate(rawPath); tmpl != "" {
		return sanitizeLogValue(tmpl, 128)
	}
	if _, isForm := s.formRoutes[rawPath]; isForm {
		return sanitizeLogValue(rawPath, 128)
	}
	for _, pref := range s.formRenderPrefixes {
		if strings.HasPrefix(rawPath, pref) {
			return sanitizeLogValue(pref+"*", 128)
		}
	}
	if s.pol.DecoyVHost.Enabled {
		switch rawPath {
		case "/", "/login", "/signin", "/portal", "/robots.txt", "/openapi.json", "/swagger.json":
			return rawPath
		}
		switch {
		case strings.HasPrefix(rawPath, "/.well-known/"):
			return "/.well-known/*"
		case strings.HasPrefix(rawPath, "/.env"):
			return "/.env*"
		case strings.HasPrefix(rawPath, "/.git/"):
			return "/.git/*"
		}
	}
	return "/*"
}

func (s *Server) canonicalActivityPath(rc *RequestContext) string {
	if rc == nil {
		return "/*"
	}
	switch {
	case rc.EntityRoute != nil && rc.EntityRoute.routeTemplate != "":
		return sanitizeLogValue(rc.EntityRoute.routeTemplate, 128)
	case rc.ProtectedRoute != "":
		return sanitizeLogValue(rc.ProtectedRoute, 128)
	}
	return s.canonicalConfiguredPath(rc.Path)
}

func (s *Server) canonicalActivityHost(rc *RequestContext) string {
	if rc == nil {
		return ""
	}
	norm := normalizeHost(cmp.Or(rc.Headers[":authority"], rc.Headers["host"]))
	if norm == "" {
		return ""
	}
	for _, h := range s.pol.Hosts {
		if normalizeHost(h) == norm {
			return norm
		}
	}
	if ws := normalizeHost(s.pol.DecoyVHost.WildcardSuffix); ws != "" && isValidLiteralHostname(norm) && strings.HasSuffix(norm, "."+ws) {
		return "*." + ws
	}
	return "unmatched"
}

func (s *Server) recordLiveOriginPass(rc *RequestContext) {
	if s == nil || s.liveActivity == nil || rc == nil {
		return
	}
	s.liveActivity.originPassTotal.Add(1)
	s.liveActivity.decoyHitsPassed.Add(rc.live.decoyHits)
	s.liveActivity.canaryReplaysPassed.Add(rc.live.canaryReplays)
	rc.live.reachedApp = true
	if rc.IsStatic {
		return
	}
	now := time.Now().UTC()
	ev := LiveActivityEvent{
		Timestamp:  now.Format(liveTimestampFormat),
		Policy:     s.pol.Name,
		Mode:       string(rc.Mode),
		Session:    shortSessionHash(rc.SessionHash),
		Host:       s.canonicalActivityHost(rc),
		Method:     canonicalSampleMethod(rc),
		Path:       s.canonicalActivityPath(rc),
		Category:   "origin_pass",
		Action:     "origin_pass",
		ActorClass: cmp.Or(string(rc.Actor.Class), string(ActorUnknown)),
	}
	s.liveActivity.record(ev, now, &rc.live, "", "")
}

func (s *Server) recordLiveContainedLocal(rc *RequestContext) {
	if s == nil || s.liveActivity == nil {
		return
	}
	s.liveActivity.containedLocalTotal.Add(1)
	if rc == nil || rc.live.link == nil {
		return
	}
	s.liveActivity.mu.Lock()
	defer s.liveActivity.mu.Unlock()
	rc.live.link.edge.Trapped = true
}

func (s *Server) recordLiveMutationPrevented() {
	if s == nil || s.liveActivity == nil {
		return
	}
	s.liveActivity.originMutationsPrevented.Add(1)
}

func (s *Server) recordLiveTelemetryEvent(rc *RequestContext, action, ruleID string, extra []slog.Attr) {
	if s == nil || s.liveActivity == nil || rc == nil {
		return
	}
	// Skip secondary diagnostic signals so each HTTP request appears once under its primary
	// outcome (canary_hit, canary_token_replay, token_waster_hop, shadow_post_write, etc.).
	switch action {
	case "elevated_actor_observed", "canary_ip_taint_matched", "canary_remote_candidates_capped", "deception_delay_shed", "drip_stream_shed", "trajectory_review":
		return
	}
	isDecoy := isDecoyTelemetryEvent(rc, action, extra)
	category := classifyLiveCategory(action, isDecoy)
	if category == "decoy" || category == "probe" {
		s.liveActivity.decoyHitsTotal.Add(1)
		rc.live.countHit(&rc.live.decoyHits, &s.liveActivity.decoyHitsPassed)
	}
	var (
		depth         int
		estTokens     int64
		issuerSession string
		originPath    string
		crossSession  bool
	)
	for _, a := range extra {
		switch a.Key {
		case "defense.page":
			if a.Value.Kind() == slog.KindInt64 {
				depth = int(a.Value.Int64())
			}
		case "defense.est_tokens":
			if a.Value.Kind() == slog.KindInt64 {
				estTokens = a.Value.Int64()
			}
		case "defense.canary_issuer_session_hash":
			issuerSession = shortSessionHash(a.Value.String())
		case "defense.canary_origin_path":
			originPath = s.canonicalConfiguredPath(a.Value.String())
		case "defense.cross_session":
			if a.Value.Kind() == slog.KindBool {
				crossSession = a.Value.Bool()
			}
		}
	}
	if estTokens == 0 && (category == "decoy" || category == "shadow" || category == "vhost" || category == "probe" || category == "replay") {
		estTokens = baselineDecoyTurnTokens
		s.liveActivity.extraTokensBurned.Add(estTokens)
	}
	now := time.Now().UTC()
	ev := LiveActivityEvent{
		Timestamp:       now.Format(liveTimestampFormat),
		Policy:          s.pol.Name,
		Mode:            string(rc.Mode),
		Session:         shortSessionHash(rc.SessionHash),
		Host:            s.canonicalActivityHost(rc),
		Method:          canonicalSampleMethod(rc),
		Path:            s.canonicalActivityPath(rc),
		Category:        category,
		Action:          sanitizeLogValue(action, 64),
		RuleID:          sanitizeLogValue(ruleID, 128),
		ActorClass:      cmp.Or(string(rc.Actor.Class), string(ActorUnknown)),
		Depth:           depth,
		EstTokens:       estTokens,
		SourceSession:   issuerSession,
		CrossSession:    crossSession,
		OriginProtected: rc.ShadowRouted || rc.DeceptionResponse || rc.BlockRouted || rc.PhantomRouted || (rc.Mode != ModeObserve && (category == "decoy" || category == "labyrinth" || category == "shadow" || category == "vhost" || category == "block")),
	}
	if category == "signal" {
		ev.tier = liveTierForSignal(action, extra)
	}
	s.liveActivity.record(ev, now, &rc.live, issuerSession, originPath)
}

func (t *liveActivityTracker) record(ev LiveActivityEvent, now time.Time, live *liveTally, issuerSession, originPath string) {
	evStage := killChainStageForLiveEvent(ev)
	ev.Stage = evStage
	ev.StageLabel = killChainStageLabel(evStage)
	// Every category with a stage above zero taints its session.
	if evStage > 0 {
		ev.tier = liveTierFlagged
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	// Assign Seq under the lock so it matches insertion order across tiers.
	ev.Seq = t.seq.Add(1)
	ev.RepeatOf, live.lastSeq = live.lastSeq, ev.Seq
	t.events[ev.tier].add(ev)
	if ev.Depth > t.maxDepth {
		t.maxDepth = ev.Depth
	}

	rec := t.sessionLocked(&ev, now)
	if evStage > rec.summary.Stage {
		rec.summary.Stage = evStage
		rec.summary.StageLabel = killChainStageLabel(evStage)
	}
	if !now.Before(rec.lastSeen) {
		rec.lastSeen = now
		rec.summary.LastSeen = ev.Timestamp
		rec.summary.LastAction = ev.Action
		rec.summary.LastPath = ev.Path
	}
	rec.summary.ActorClass = preferStrongerActorClass(rec.summary.ActorClass, ev.ActorClass)
	// A record evicted in between is replaced by a new one, which has not counted this request.
	if live.countedIn != rec {
		live.countedIn = rec
		rec.summary.Requests++
	}
	if ev.EstTokens > 0 {
		rec.summary.EstTokensBurned += ev.EstTokens
	}
	if ev.Depth > rec.summary.MaxDepth {
		rec.summary.MaxDepth = ev.Depth
	}
	if ev.Host != "" && !slices.Contains(rec.summary.Hosts, ev.Host) && len(rec.summary.Hosts) < maxLiveSessionHosts {
		rec.summary.Hosts = append(rec.summary.Hosts, ev.Host)
	}

	switch ev.Category {
	case "origin_pass":
		rec.summary.OriginPass++
	case "decoy", "probe":
		rec.summary.DecoyHits++
		rec.summary.Tainted = true
		label := cmp.Or(ev.RuleID, ev.Path)
		if label != "" && !slices.Contains(rec.summary.DecoysHit, label) && len(rec.summary.DecoysHit) < maxLiveSessionDecoys {
			rec.summary.DecoysHit = append(rec.summary.DecoysHit, label)
		}
	case "replay":
		rec.summary.CanaryReplays++
		rec.summary.Tainted = true
		label := cmp.Or(ev.RuleID, ev.Path)
		if label != "" && !slices.Contains(rec.summary.DecoysHit, label) && len(rec.summary.DecoysHit) < maxLiveSessionDecoys {
			rec.summary.DecoysHit = append(rec.summary.DecoysHit, label)
		}
	case "shadow":
		if isShadowWriteAction(ev.Action) {
			rec.summary.ShadowWrites++
		}
		rec.summary.Tainted = true
	case "labyrinth":
		if isServedLabyrinthHopAction(ev.Action) {
			rec.summary.LabyrinthHops++
		}
		rec.summary.Tainted = true
		label := cmp.Or(ev.RuleID, ev.Path)
		if label != "" && !slices.Contains(rec.summary.DecoysHit, label) && len(rec.summary.DecoysHit) < maxLiveSessionDecoys {
			rec.summary.DecoysHit = append(rec.summary.DecoysHit, label)
		}
	case "vhost":
		rec.summary.VHostHits++
		rec.summary.Tainted = true
		if ev.Host != "" && !slices.Contains(rec.summary.VHostHosts, ev.Host) && len(rec.summary.VHostHosts) < maxLiveSessionHosts {
			rec.summary.VHostHosts = append(rec.summary.VHostHosts, ev.Host)
		}
	case "block":
		rec.summary.Tainted = true
	}

	rec.summary.AddStep(ev)

	if ev.Category == "replay" && ev.CrossSession && issuerSession != "" && ev.Session != "" && issuerSession != "anon" && ev.Session != "anon" && issuerSession != ev.Session {
		edgeKey := ev.Policy + "|" + issuerSession + "->" + ev.Session + "|" + ev.RuleID
		edgeRec, exists := t.replayEdges[edgeKey]
		if !exists {
			if len(t.replayEdges) >= maxLiveReplayEdges {
				t.evictOldestReplayEdgeLocked()
			}
			edgeRec = &liveReplayRecord{
				edge: LiveReplayEdge{
					Policy:      ev.Policy,
					FromSession: issuerSession,
					ToSession:   ev.Session,
					DecoyID:     ev.RuleID,
					OriginPath:  originPath,
				},
			}
			t.replayEdges[edgeKey] = edgeRec
		}
		edgeRec.edge.Count++
		live.link = edgeRec
		if !now.Before(edgeRec.lastSeen) {
			edgeRec.edge.LastSeen = ev.Timestamp
			edgeRec.lastSeen = now
		}
	}
}

// sessionLocked finds or creates the record for ev's session and moves it up to ev's tier.
func (t *liveActivityTracker) sessionLocked(ev *LiveActivityEvent, now time.Time) *liveSessionRecord {
	key := ev.Policy + "|" + ev.Session
	var rec *liveSessionRecord
	for _, store := range t.sessions {
		found, ok := store[key]
		if !ok {
			continue
		}
		if ev.tier <= found.summary.tier {
			return found
		}
		delete(store, key)
		rec = found
		break
	}
	if rec == nil {
		rec = &liveSessionRecord{
			summary: LiveSessionSummary{
				Session:    ev.Session,
				Policy:     ev.Policy,
				ActorClass: ev.ActorClass,
				Stage:      0,
				StageLabel: killChainStageLabel(0),
				FirstSeen:  ev.Timestamp,
			},
			firstSeen: now,
		}
	}
	rec.summary.tier = ev.tier
	store := t.sessions[ev.tier]
	if len(store) >= maxLiveSessions {
		evictOldestSession(store)
	}
	store[key] = rec
	return rec
}

func evictOldestSession(sessions map[string]*liveSessionRecord) {
	var oldestKey string
	var oldestTime time.Time
	for k, rec := range sessions {
		if oldestKey == "" || rec.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = rec.lastSeen
		}
	}
	if oldestKey != "" {
		delete(sessions, oldestKey)
	}
}

func (t *liveActivityTracker) evictOldestReplayEdgeLocked() {
	var oldestKey string
	var oldestTime time.Time
	for k, rec := range t.replayEdges {
		if oldestKey == "" || rec.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = rec.lastSeen
		}
	}
	if oldestKey != "" {
		delete(t.replayEdges, oldestKey)
	}
}

func preferStrongerActorClass(prev, next string) string {
	rank := func(c string) int {
		switch ActorClass(c) {
		case ActorAIAgent:
			return 4
		case ActorClassicScript:
			return 3
		case ActorHuman:
			return 2
		default:
			return 1
		}
	}
	if rank(next) >= rank(prev) {
		return cmp.Or(next, string(ActorUnknown))
	}
	return cmp.Or(prev, string(ActorUnknown))
}

func roundUSD(v float64) float64 {
	return math.Round(v*10000) / 10000
}

// LiveActivitySnapshot returns a bounded, zero-PII snapshot of recent defense activity,
// active sessions, and cross-session canary replay links for this Server.
func (s *Server) LiveActivitySnapshot() LiveActivitySnapshot {
	now := time.Now().UTC()
	snap := LiveActivitySnapshot{
		GeneratedAt: now.Format(liveTimestampFormat),
		Mode:        string(s.currentMode()),
		WatchOnly:   s.watchingOnly(now),
		Policies:    []string{s.pol.Name},
		Sessions:    []LiveSessionSummary{},
		ReplayEdges: []LiveReplayEdge{},
		Events:      []LiveActivityEvent{},
	}
	if s.liveActivity == nil {
		return snap
	}

	t := s.liveActivity
	t.mu.Lock()
	eventCount, sessionCount := 0, 0
	for tier := range t.events {
		eventCount += t.events[tier].count
		sessionCount += len(t.sessions[tier])
	}
	events := make([]LiveActivityEvent, 0, eventCount)
	sessions := make([]LiveSessionSummary, 0, sessionCount)
	taintedCount := 0
	allowed := s.allowedVisitors(now)
	for tier := range t.events {
		ring := &t.events[tier]
		events = append(events, ring.events[:ring.count]...)
		for _, rec := range t.sessions[tier] {
			sum := rec.summary
			sum.DecoysHit = slices.Clone(sum.DecoysHit)
			sum.Hosts = slices.Clone(sum.Hosts)
			sum.VHostHosts = slices.Clone(sum.VHostHosts)
			sum.Steps = slices.Clone(sum.Steps)
			sum.AllowedUntil = allowed[sum.Session]
			delete(allowed, sum.Session)
			if sum.Tainted {
				taintedCount++
			}
			sessions = append(sessions, sum)
		}
	}
	edges := make([]LiveReplayEdge, 0, len(t.replayEdges))
	for _, rec := range t.replayEdges {
		edges = append(edges, rec.edge)
	}
	maxDepth := t.maxDepth
	t.mu.Unlock()

	// check-log relies on the newest event coming first.
	slices.SortFunc(events, func(a, b LiveActivityEvent) int { return cmp.Compare(b.Seq, a.Seq) })
	tracked := len(sessions)
	// Keep quiet allowed visitors listed, so an operator can still stop allowing them.
	for visitor, until := range allowed {
		sessions = append(sessions, LiveSessionSummary{
			Session: visitor, Policy: s.pol.Name, ActorClass: string(ActorUnknown), AllowedUntil: until,
		})
	}
	sortLiveSessions(sessions)
	slices.SortFunc(edges, func(a, b LiveReplayEdge) int {
		if a.LastSeen != b.LastSeen {
			return cmp.Compare(b.LastSeen, a.LastSeen)
		}
		return cmp.Compare(a.Policy+"|"+a.FromSession+"->"+a.ToSession, b.Policy+"|"+b.FromSession+"->"+b.ToSession)
	})

	labyrinthTokens := s.stats.EstimatedTokensBurned.Load()
	totalEstTokens := labyrinthTokens + t.extraTokensBurned.Load()
	estUSD := roundUSD((float64(totalEstTokens) / 1_000_000.0) * defaultTokenUSDPerMillion)

	snap.Summary = LiveActivitySummary{
		StreamsProcessed:         s.stats.StreamsProcessed.Load(),
		OriginPass:               t.originPassTotal.Load(),
		ContainedLocal:           t.containedLocalTotal.Load(),
		OriginMutationsPrevented: t.originMutationsPrevented.Load(),
		DecoyHits:                t.decoyHitsTotal.Load(),
		CanaryReplays:            s.stats.CanaryTokenReplays.Load() + s.stats.WatermarkCollisions.Load(),
		ShadowWrites:             s.stats.ShadowWrites.Load(),
		LabyrinthHops:            s.stats.TokenWasterHops.Load(),
		DecoyVHostHits:           s.stats.DecoyVHostHits.Load() + s.stats.PhantomOriginHits.Load(),
		BlockedResponses:         s.stats.BlockedResponses.Load(),
		MaxDepth:                 maxDepth,
		TrackedSessions:          tracked,
		TaintedSessions:          taintedCount,
		LabyrinthTokensBurned:    labyrinthTokens,
		EstimatedTokensBurned:    totalEstTokens,
		EstimatedAttackerUSD:     estUSD,
		DefenderLLMUSD:           0,
		TokenRateUSDPerMillion:   defaultTokenUSDPerMillion,
		DecoyHitsPassed:          t.decoyHitsPassed.Load(),
		CanaryReplaysPassed:      t.canaryReplaysPassed.Load(),
	}
	snap.Sessions = sessions
	snap.ReplayEdges = edges
	snap.Events = events
	return snap
}

func sortLiveSessions(sessions []LiveSessionSummary) {
	slices.SortFunc(sessions, func(a, b LiveSessionSummary) int {
		if (a.AllowedUntil == "") != (b.AllowedUntil == "") {
			return cmp.Compare(b.AllowedUntil, a.AllowedUntil)
		}
		if a.Tainted != b.Tainted {
			if a.Tainted {
				return -1
			}
			return 1
		}
		if a.EstTokensBurned != b.EstTokensBurned {
			return cmp.Compare(b.EstTokensBurned, a.EstTokensBurned)
		}
		if a.LastSeen != b.LastSeen {
			return cmp.Compare(b.LastSeen, a.LastSeen)
		}
		return cmp.Compare(a.Policy+"|"+a.Session, b.Policy+"|"+b.Session)
	})
}

// capLiveTiers keeps the first limit entries of each tier, preserving order.
func capLiveTiers[T any](entries []T, limit int, tierOf func(*T) liveTier) []T {
	if len(entries) <= limit {
		return entries
	}
	var kept [liveTierCount]int
	out := entries[:0]
	for i := range entries {
		tier := tierOf(&entries[i])
		if kept[tier] < limit {
			kept[tier]++
			out = append(out, entries[i])
		}
	}
	return out
}

// LiveActivitySnapshot aggregates bounded, zero-PII live activity across all policies in the Router.
func (r *Router) LiveActivitySnapshot() LiveActivitySnapshot {
	if len(r.servers) == 1 {
		return r.defaultSrv.LiveActivitySnapshot()
	}
	now := time.Now().UTC()
	out := LiveActivitySnapshot{
		GeneratedAt: now.Format(liveTimestampFormat),
		Mode:        string(r.defaultSrv.currentMode()),
		WatchOnly:   r.defaultSrv.watchingOnly(now),
		Policies:    r.PolicyNames(),
		Summary: LiveActivitySummary{
			TokenRateUSDPerMillion: defaultTokenUSDPerMillion,
		},
		Sessions:    []LiveSessionSummary{},
		ReplayEdges: []LiveReplayEdge{},
		Events:      []LiveActivityEvent{},
	}
	for _, srv := range r.servers {
		sub := srv.LiveActivitySnapshot()
		out.Summary.StreamsProcessed += sub.Summary.StreamsProcessed
		out.Summary.OriginPass += sub.Summary.OriginPass
		out.Summary.ContainedLocal += sub.Summary.ContainedLocal
		out.Summary.OriginMutationsPrevented += sub.Summary.OriginMutationsPrevented
		out.Summary.DecoyHits += sub.Summary.DecoyHits
		out.Summary.CanaryReplays += sub.Summary.CanaryReplays
		out.Summary.DecoyHitsPassed += sub.Summary.DecoyHitsPassed
		out.Summary.CanaryReplaysPassed += sub.Summary.CanaryReplaysPassed
		out.Summary.ShadowWrites += sub.Summary.ShadowWrites
		out.Summary.LabyrinthHops += sub.Summary.LabyrinthHops
		out.Summary.DecoyVHostHits += sub.Summary.DecoyVHostHits
		out.Summary.BlockedResponses += sub.Summary.BlockedResponses
		if sub.Summary.MaxDepth > out.Summary.MaxDepth {
			out.Summary.MaxDepth = sub.Summary.MaxDepth
		}
		out.Summary.TrackedSessions += sub.Summary.TrackedSessions
		out.Summary.TaintedSessions += sub.Summary.TaintedSessions
		out.Summary.LabyrinthTokensBurned += sub.Summary.LabyrinthTokensBurned
		out.Summary.EstimatedTokensBurned += sub.Summary.EstimatedTokensBurned
		out.Sessions = append(out.Sessions, sub.Sessions...)
		out.ReplayEdges = append(out.ReplayEdges, sub.ReplayEdges...)
		out.Events = append(out.Events, sub.Events...)
	}
	out.Summary.EstimatedAttackerUSD = roundUSD((float64(out.Summary.EstimatedTokensBurned) / 1_000_000.0) * defaultTokenUSDPerMillion)
	sortLiveSessions(out.Sessions)
	out.Sessions = capLiveTiers(out.Sessions, maxLiveSessions, func(s *LiveSessionSummary) liveTier { return s.tier })
	slices.SortFunc(out.Events, func(a, b LiveActivityEvent) int {
		if a.Timestamp != b.Timestamp {
			return cmp.Compare(b.Timestamp, a.Timestamp)
		}
		return cmp.Compare(b.Seq, a.Seq)
	})
	out.Events = capLiveTiers(out.Events, maxLiveEvents, func(e *LiveActivityEvent) liveTier { return e.tier })
	slices.SortFunc(out.ReplayEdges, func(a, b LiveReplayEdge) int {
		if a.LastSeen != b.LastSeen {
			return cmp.Compare(b.LastSeen, a.LastSeen)
		}
		return cmp.Compare(a.Policy+"|"+a.FromSession+"->"+a.ToSession, b.Policy+"|"+b.FromSession+"->"+b.ToSession)
	})
	if len(out.ReplayEdges) > maxLiveReplayEdges {
		out.ReplayEdges = out.ReplayEdges[:maxLiveReplayEdges]
	}
	return out
}
