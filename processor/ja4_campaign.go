package processor

import (
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/hashicorp/golang-lru/v2/simplelru"
)

const (
	ja4CampaignDecisionSource = "ja4_campaign"

	defaultJA4CampaignMinIPs        = 3
	defaultJA4CampaignWindowSec     = 60
	defaultJA4CampaignRegularMinSec = 1800
	defaultJA4CampaignMaxRegulars   = 100
	defaultJA4CampaignTTLSec        = 3600
	defaultJA4CampaignMaxPerHour    = 4

	maxJA4CampaignFingerprints = 1000
	maxJA4ActedIPs             = 16384
	maxJA4BurstEntries         = 256
	ja4ActedIPTTL              = 24 * time.Hour
	ja4CommonCooldown          = time.Hour
)

// JA4CampaignConfig configures rotating-proxy TLS fingerprint containment with a "regulars"
// baseline exemption so legitimate monitors or SDKs sharing an OpenSSL/Go JA4 stay untouched
// while multi-IP attackers rotating behind proxies are quietly diverted to shadow/labyrinth.
type JA4CampaignConfig struct {
	Enabled           bool   `json:"enabled"`
	Action            string `json:"action,omitempty"`              // "shadow" (default) or "labyrinth"
	MinDistinctIPs    int    `json:"min_distinct_ips,omitempty"`    // default 3
	WindowSeconds     int    `json:"window_seconds,omitempty"`      // default 60
	RegularMinSeconds int    `json:"regular_min_seconds,omitempty"` // default 1800 (30m)
	MaxRegulars       int    `json:"max_regulars,omitempty"`        // default 100
	TTLSeconds        int    `json:"ttl_seconds,omitempty"`         // default 3600 (1h)
	MaxPerHour        int    `json:"max_per_hour,omitempty"`        // default 4
	CascadeSecondTool *bool  `json:"cascade_second_tool,omitempty"` // default true
}

func (c JA4CampaignConfig) effectiveAction() DecisionAction {
	if c.Action == string(ActionLabyrinth) {
		return ActionLabyrinth
	}
	return ActionShadow
}

func (c JA4CampaignConfig) effectiveMinDistinctIPs() int {
	if c.MinDistinctIPs > 0 {
		return c.MinDistinctIPs
	}
	return defaultJA4CampaignMinIPs
}

func (c JA4CampaignConfig) effectiveWindow() time.Duration {
	if c.WindowSeconds > 0 {
		return time.Duration(c.WindowSeconds) * time.Second
	}
	return time.Duration(defaultJA4CampaignWindowSec) * time.Second
}

func (c JA4CampaignConfig) effectiveRegularMinAge() time.Duration {
	if c.RegularMinSeconds > 0 {
		return time.Duration(c.RegularMinSeconds) * time.Second
	}
	return time.Duration(defaultJA4CampaignRegularMinSec) * time.Second
}

func (c JA4CampaignConfig) effectiveMaxRegulars() int {
	if c.MaxRegulars > 0 {
		return c.MaxRegulars
	}
	return defaultJA4CampaignMaxRegulars
}

func (c JA4CampaignConfig) effectiveTTL() time.Duration {
	if c.TTLSeconds > 0 {
		return time.Duration(c.TTLSeconds) * time.Second
	}
	return time.Duration(defaultJA4CampaignTTLSec) * time.Second
}

func (c JA4CampaignConfig) effectiveMaxPerHour() int {
	if c.MaxPerHour > 0 {
		return c.MaxPerHour
	}
	return defaultJA4CampaignMaxPerHour
}

func (c JA4CampaignConfig) effectiveCascadeSecondTool() bool {
	if c.CascadeSecondTool != nil {
		return *c.CascadeSecondTool
	}
	return true
}

func validateJA4CampaignConfig(cfg JA4CampaignConfig) error {
	if cfg.Action != "" && cfg.Action != string(ActionShadow) && cfg.Action != string(ActionLabyrinth) {
		return fmt.Errorf("session.ja4_campaign.action %q must be \"shadow\" or \"labyrinth\"", cfg.Action)
	}
	if cfg.MinDistinctIPs < 0 || cfg.MinDistinctIPs > 64 {
		return fmt.Errorf("session.ja4_campaign.min_distinct_ips %d must be between 1 and 64", cfg.MinDistinctIPs)
	}
	if cfg.WindowSeconds < 0 || cfg.WindowSeconds > 3600 {
		return fmt.Errorf("session.ja4_campaign.window_seconds %d must be between 1 and 3600", cfg.WindowSeconds)
	}
	if cfg.RegularMinSeconds < 0 || cfg.RegularMinSeconds > 86400 {
		return fmt.Errorf("session.ja4_campaign.regular_min_seconds %d must be between 1 and 86400", cfg.RegularMinSeconds)
	}
	if cfg.MaxRegulars < 0 || cfg.MaxRegulars > 10000 {
		return fmt.Errorf("session.ja4_campaign.max_regulars %d must be between 1 and 10000", cfg.MaxRegulars)
	}
	if cfg.TTLSeconds != 0 && (cfg.TTLSeconds < int(minDecisionTTL.Seconds()) || cfg.TTLSeconds > int(maxDecisionTTL.Seconds())) {
		return fmt.Errorf("session.ja4_campaign.ttl_seconds %d must be between %d and %d", cfg.TTLSeconds, int(minDecisionTTL.Seconds()), int(maxDecisionTTL.Seconds()))
	}
	if cfg.MaxPerHour < 0 || cfg.MaxPerHour > 64 {
		return fmt.Errorf("session.ja4_campaign.max_per_hour %d must be between 1 and 64", cfg.MaxPerHour)
	}
	return nil
}

type cleanRegularSighting struct {
	firstSeen time.Time
	lastSeen  time.Time
}

type activeJA4Campaign struct {
	expiresAt      time.Time
	action         DecisionAction
	reason         string
	frozenRegulars map[string]struct{}
}

type ja4FingerprintState struct {
	cleanSightings map[string]cleanRegularSighting // ipHash -> earliest + latest clean non-403 sighting
	newestCleanKey string                          // cached newest firstSeen entry for O(1) fast rejection when full
	newestCleanTS  time.Time
	lastStalePrune time.Time            // rate-limits stale-slot reclamation scans when full
	taintedBurst   map[string]time.Time // ipHash -> recent high-confidence taint sighting
	arrivalBurst   map[string]time.Time // ipHash -> recent non-regular arrival while another JA4 is escalated
	quietUntil     time.Time            // burst dedup or commonality cooldown
	escalatedUntil time.Time
}

type ja4CampaignDecision struct {
	escalated  bool
	skipReason string
	reason     string
	regulars   int
	ttl        time.Duration
	action     DecisionAction
}

// ja4CampaignTracker detects rotating-proxy multi-IP attacks sharing an attested JA4 fingerprint
// and enforces warmup, commonality, hourly-cap, and regular-IP exemption safety bounds.
// Active escalations, their frozen regulars, and 24h admission freezes live outside the `byJA4`
// LRU so fingerprint churn can never evict an active campaign, its regular exemptions, or its
// post-escalation freeze before expiry.
type ja4CampaignTracker struct {
	mu                 sync.Mutex
	cfg                JA4CampaignConfig
	startedAt          time.Time
	byJA4              *simplelru.LRU[string, *ja4FingerprintState]
	actedIPs           *simplelru.LRU[string, time.Time] // ipHash -> expiry (24h)
	hourlyEscalations  []time.Time
	active             map[string]*activeJA4Campaign // ja4Hash -> active escalation + frozen regulars
	frozen             map[string]time.Time          // ja4Hash -> 24h new-regular admission freeze deadline
	maxCleanTrackedCap int
}

func newJA4CampaignTracker(cfg JA4CampaignConfig, startedAt time.Time) *ja4CampaignTracker {
	byJA4, err := simplelru.NewLRU[string, *ja4FingerprintState](maxJA4CampaignFingerprints, nil)
	if err != nil {
		panic("newJA4CampaignTracker byJA4: " + err.Error())
	}
	actedIPs, err := simplelru.NewLRU[string, time.Time](maxJA4ActedIPs, nil)
	if err != nil {
		panic("newJA4CampaignTracker actedIPs: " + err.Error())
	}
	cleanCap := max(cfg.effectiveMaxRegulars()*4, 512)
	return &ja4CampaignTracker{
		cfg:                cfg,
		startedAt:          startedAt,
		byJA4:              byJA4,
		actedIPs:           actedIPs,
		active:             map[string]*activeJA4Campaign{},
		frozen:             map[string]time.Time{},
		maxCleanTrackedCap: cleanCap,
	}
}

func (t *ja4CampaignTracker) getOrCreateLocked(ja4Hash string) *ja4FingerprintState {
	if st, ok := t.byJA4.Get(ja4Hash); ok {
		return st
	}
	st := &ja4FingerprintState{
		cleanSightings: make(map[string]cleanRegularSighting, 8),
		taintedBurst:   make(map[string]time.Time, 4),
		arrivalBurst:   make(map[string]time.Time, 4),
	}
	t.byJA4.Add(ja4Hash, st)
	return st
}

func (t *ja4CampaignTracker) isActedLocked(ipHash string, now time.Time) bool {
	exp, ok := t.actedIPs.Get(ipHash)
	if !ok {
		return false
	}
	if !now.Before(exp) {
		t.actedIPs.Remove(ipHash)
		return false
	}
	return true
}

func (t *ja4CampaignTracker) markActedLocked(ipHash string, now time.Time) {
	t.actedIPs.Add(ipHash, now.Add(ja4ActedIPTTL))
}

func (t *ja4CampaignTracker) sweepExpiredLocked(now time.Time) {
	for k, camp := range t.active {
		if !now.Before(camp.expiresAt) {
			delete(t.active, k)
		}
	}
	for k, exp := range t.frozen {
		if !now.Before(exp) {
			delete(t.frozen, k)
		}
	}
}

func (t *ja4CampaignTracker) hasActiveEscalationLocked(now time.Time) bool {
	t.sweepExpiredLocked(now)
	return len(t.active) > 0
}

func (st *ja4FingerprintState) refreshNewestClean() {
	st.newestCleanKey = ""
	st.newestCleanTS = time.Time{}
	for k, sight := range st.cleanSightings {
		if st.newestCleanKey == "" || sight.firstSeen.After(st.newestCleanTS) {
			st.newestCleanKey = k
			st.newestCleanTS = sight.firstSeen
		}
	}
}

// RecordClean records an untainted, non-403 request for (ja4Hash, ipHash) so longstanding
// legitimate clients build regular status before any attack starts.
func (t *ja4CampaignTracker) RecordClean(ja4Hash, ipHash string, now time.Time) {
	if t == nil || ja4Hash == "" || ipHash == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.isActedLocked(ipHash, now) {
		return
	}
	st := t.getOrCreateLocked(ja4Hash)
	// Always refresh existing regulars' lastSeen even during a 24h post-escalation freeze so
	// actively visiting exempt clients never go stale across a freeze window (without changing
	// any active campaign's frozen snapshot or admitting new IPs).
	if existing, exists := st.cleanSightings[ipHash]; exists {
		if now.After(existing.lastSeen) {
			existing.lastSeen = now
		}
		if now.Before(existing.firstSeen) {
			existing.firstSeen = now
			if ipHash == st.newestCleanKey {
				st.refreshNewestClean()
			}
		}
		st.cleanSightings[ipHash] = existing
		return
	}
	// Do not admit new regulars while a 24h post-escalation freeze window is active so attacker IPs
	// seen during a campaign cannot age into regulars for a subsequent wave.
	if freezeExp, frozen := t.frozen[ja4Hash]; frozen {
		if now.Before(freezeExp) {
			return
		}
		delete(t.frozen, ja4Hash)
	}
	if len(st.cleanSightings) >= t.maxCleanTrackedCap {
		// Reclaim expired sightings (>24h idle) at most once per minute when full so replacement
		// legitimate clients are not permanently starved by departed baselines.
		if st.lastStalePrune.IsZero() || now.Sub(st.lastStalePrune) >= time.Minute {
			staleCutoff := now.Add(-ja4ActedIPTTL)
			removed := false
			for k, sight := range st.cleanSightings {
				if sight.lastSeen.Before(staleCutoff) {
					delete(st.cleanSightings, k)
					removed = true
				}
			}
			st.lastStalePrune = now
			if removed {
				st.refreshNewestClean()
			}
		}
	}
	if len(st.cleanSightings) >= t.maxCleanTrackedCap {
		// O(1) fast path: when full and incoming sighting is not strictly older than the cached
		// newest entry, reject immediately without scanning the table under the mutex.
		if st.newestCleanKey != "" && !now.Before(st.newestCleanTS) {
			return
		}
		if st.newestCleanKey == "" {
			st.refreshNewestClean()
		}
		if st.newestCleanKey != "" && !now.Before(st.newestCleanTS) {
			return
		}
		if st.newestCleanKey != "" {
			delete(st.cleanSightings, st.newestCleanKey)
		}
		st.cleanSightings[ipHash] = cleanRegularSighting{firstSeen: now, lastSeen: now}
		st.refreshNewestClean()
		return
	}
	st.cleanSightings[ipHash] = cleanRegularSighting{firstSeen: now, lastSeen: now}
	if st.newestCleanKey == "" || now.After(st.newestCleanTS) {
		st.newestCleanKey = ipHash
		st.newestCleanTS = now
	}
}

// LookupActive returns the active local JA4 campaign decision for (ja4Hash, ipHash) along with
// whether ipHash belongs to the frozen regulars snapshot captured at escalation time. Keeping the
// escalation and its frozen regulars co-located outside the LRU prevents eviction drift and avoids
// overwriting higher-priority explicit DecisionStore verdicts.
func (t *ja4CampaignTracker) LookupActive(
	ja4Hash string,
	ipHash string,
	mode Mode,
	now time.Time,
) (ActiveDecision, bool, bool) {
	if t == nil || ja4Hash == "" || ipHash == "" {
		return ActiveDecision{}, false, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	camp, ok := t.active[ja4Hash]
	if !ok {
		return ActiveDecision{}, false, false
	}
	if !now.Before(camp.expiresAt) {
		delete(t.active, ja4Hash)
		return ActiveDecision{}, false, false
	}
	if _, exempt := camp.frozenRegulars[ipHash]; exempt {
		return ActiveDecision{}, true, true
	}
	action := camp.action
	if mode == ModeObserve {
		action = ActionObserve
	}
	return ActiveDecision{
		Scope:     ScopeJA4,
		Value:     ja4Hash,
		Action:    action,
		ActorType: ActorClassicScript,
		Reason:    camp.reason,
		Source:    ja4CampaignDecisionSource,
		ExpiresAt: camp.expiresAt.Unix(),
	}, false, true
}

// IsExemptRegular reports whether ipHash is a frozen regular of ja4Hash and must bypass a
// global ScopeJA4 campaign decision.
func (t *ja4CampaignTracker) IsExemptRegular(ja4Hash, ipHash string, now time.Time) bool {
	if t == nil || ja4Hash == "" || ipHash == "" {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	camp, ok := t.active[ja4Hash]
	if !ok || !now.Before(camp.expiresAt) {
		return false
	}
	_, exempt := camp.frozenRegulars[ipHash]
	return exempt
}

func pruneAndInsertBurst(burst map[string]time.Time, ipHash string, now, cutoff time.Time) {
	for k, ts := range burst {
		if ts.Before(cutoff) {
			delete(burst, k)
		}
	}
	if _, exists := burst[ipHash]; !exists && len(burst) >= maxJA4BurstEntries {
		var oldestKey string
		var oldestTS time.Time
		first := true
		for k, ts := range burst {
			if first || ts.Before(oldestTS) {
				oldestKey = k
				oldestTS = ts
				first = false
			}
		}
		if !first {
			delete(burst, oldestKey)
		}
	}
	burst[ipHash] = now
}

// RecordTainted registers a high-confidence enforcement-eligible taint event for (ja4Hash, ipHash)
// and escalates ja4Hash when >= minDistinctIPs distinct IPs trigger within WindowSeconds while
// passing warmup, commonality, and hourly-cap safety gates.
func (t *ja4CampaignTracker) RecordTainted(ja4Hash, ipHash string, now time.Time) ja4CampaignDecision {
	return t.recordTainted(ja4Hash, ipHash, now, false)
}

// RecordTaintedWithoutEscalation revokes clean sightings and active regular exemptions for
// (ja4Hash, ipHash) without counting ipHash toward an IP-level JA4 campaign escalation vote
// (used for shared CGNAT/corporate NAT exits with >= 6 distinct TLS JA4 clients).
func (t *ja4CampaignTracker) RecordTaintedWithoutEscalation(ja4Hash, ipHash string, now time.Time) {
	_ = t.recordTainted(ja4Hash, ipHash, now, true)
}

func (t *ja4CampaignTracker) recordTainted(ja4Hash, ipHash string, now time.Time, skipEscalation bool) ja4CampaignDecision {
	if t == nil || ja4Hash == "" || ipHash == "" {
		return ja4CampaignDecision{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	t.markActedLocked(ipHash, now)
	st := t.getOrCreateLocked(ja4Hash)
	if _, existed := st.cleanSightings[ipHash]; existed {
		delete(st.cleanSightings, ipHash)
		if ipHash == st.newestCleanKey {
			st.refreshNewestClean()
		}
	}
	if camp, hasActive := t.active[ja4Hash]; hasActive && camp.frozenRegulars != nil {
		delete(camp.frozenRegulars, ipHash)
	}
	if skipEscalation {
		return ja4CampaignDecision{}
	}
	if now.Before(st.quietUntil) || now.Before(st.escalatedUntil) {
		return ja4CampaignDecision{}
	}
	if camp, hasActive := t.active[ja4Hash]; hasActive && now.Before(camp.expiresAt) {
		return ja4CampaignDecision{}
	}

	window := t.cfg.effectiveWindow()
	pruneAndInsertBurst(st.taintedBurst, ipHash, now, now.Add(-window))

	if len(st.taintedBurst) < t.cfg.effectiveMinDistinctIPs() {
		return ja4CampaignDecision{}
	}
	st.quietUntil = now.Add(window)
	return t.tryEscalateLocked(
		ja4Hash,
		st,
		st.taintedBurst,
		now,
		fmt.Sprintf("ja4_rotating_proxy:%d_distinct_ips_in_%ds", len(st.taintedBurst), int(window.Seconds())),
	)
}

// RecordArrival implements second-tool cascade detection: while at least one JA4 campaign
// decision is active, >= minDistinctIPs new non-regular IPs arriving within WindowSeconds with a
// different non-common JA4 and a corroborating non-browser/adversarial signal escalate that tool.
func (t *ja4CampaignTracker) RecordArrival(ja4Hash, ipHash string, now time.Time) ja4CampaignDecision {
	if t == nil || !t.cfg.effectiveCascadeSecondTool() || ja4Hash == "" || ipHash == "" {
		return ja4CampaignDecision{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	if !t.hasActiveEscalationLocked(now) {
		return ja4CampaignDecision{}
	}
	st := t.getOrCreateLocked(ja4Hash)
	if now.Before(st.escalatedUntil) || now.Before(st.quietUntil) {
		return ja4CampaignDecision{}
	}
	if camp, hasActive := t.active[ja4Hash]; hasActive && now.Before(camp.expiresAt) {
		return ja4CampaignDecision{}
	}
	regularMinAge := t.cfg.effectiveRegularMinAge()
	isRegular := func(candidateIP string) bool {
		sight, ok := st.cleanSightings[candidateIP]
		if !ok || t.isActedLocked(candidateIP, now) {
			return false
		}
		if now.Sub(sight.lastSeen) > ja4ActedIPTTL {
			return false
		}
		return now.Sub(sight.firstSeen) >= regularMinAge
	}
	// Known regulars of this JA4 do not contribute to second-tool cascade counts.
	if isRegular(ipHash) {
		return ja4CampaignDecision{}
	}

	window := t.cfg.effectiveWindow()
	pruneAndInsertBurst(st.arrivalBurst, ipHash, now, now.Add(-window))
	// Recheck all retained arrivals so IPs that aged into regulars since arrival are excluded
	// from both the burst count and triggerIPs.
	for k := range st.arrivalBurst {
		if isRegular(k) {
			delete(st.arrivalBurst, k)
		}
	}

	if len(st.arrivalBurst) < t.cfg.effectiveMinDistinctIPs() {
		return ja4CampaignDecision{}
	}
	st.quietUntil = now.Add(window)
	return t.tryEscalateLocked(
		ja4Hash,
		st,
		st.arrivalBurst,
		now,
		fmt.Sprintf("ja4_second_tool_cascade:%d_new_ips_in_%ds", len(st.arrivalBurst), int(window.Seconds())),
	)
}

func (t *ja4CampaignTracker) tryEscalateLocked(
	ja4Hash string,
	st *ja4FingerprintState,
	triggerIPs map[string]time.Time,
	now time.Time,
	reason string,
) ja4CampaignDecision {
	regularMinAge := t.cfg.effectiveRegularMinAge()
	if now.Sub(t.startedAt) < regularMinAge {
		return ja4CampaignDecision{skipReason: "warmup_incomplete"}
	}

	hourCutoff := now.Add(-time.Hour)
	kept := t.hourlyEscalations[:0]
	for _, ts := range t.hourlyEscalations {
		if !ts.Before(hourCutoff) {
			kept = append(kept, ts)
		}
	}
	t.hourlyEscalations = kept
	if len(t.hourlyEscalations) >= t.cfg.effectiveMaxPerHour() {
		return ja4CampaignDecision{skipReason: "hourly_cap"}
	}

	maxRegulars := t.cfg.effectiveMaxRegulars()
	staleCutoff := now.Add(-ja4ActedIPTTL)
	regulars := make(map[string]struct{})
	removedNewest := false
	for ipHash, sight := range st.cleanSightings {
		if sight.lastSeen.Before(staleCutoff) {
			delete(st.cleanSightings, ipHash)
			if ipHash == st.newestCleanKey {
				removedNewest = true
			}
			continue
		}
		if now.Sub(sight.firstSeen) < regularMinAge {
			continue
		}
		if t.isActedLocked(ipHash, now) {
			continue
		}
		if _, inBurst := triggerIPs[ipHash]; inBurst {
			continue
		}
		regulars[ipHash] = struct{}{}
		if len(regulars) > maxRegulars {
			if removedNewest {
				st.refreshNewestClean()
			}
			st.quietUntil = now.Add(ja4CommonCooldown)
			return ja4CampaignDecision{skipReason: "too_common"}
		}
	}
	if removedNewest {
		st.refreshNewestClean()
	}

	ttl := t.cfg.effectiveTTL()
	action := t.cfg.effectiveAction()
	exp := now.Add(ttl)
	t.sweepExpiredLocked(now)
	st.escalatedUntil = exp
	t.frozen[ja4Hash] = now.Add(ja4ActedIPTTL)
	t.hourlyEscalations = append(t.hourlyEscalations, now)
	t.active[ja4Hash] = &activeJA4Campaign{
		expiresAt:      exp,
		action:         action,
		reason:         reason,
		frozenRegulars: regulars,
	}

	return ja4CampaignDecision{
		escalated: true,
		reason:    reason,
		regulars:  len(regulars),
		ttl:       ttl,
		action:    action,
	}
}

func (s *Server) applyJA4CampaignDecision(rc *RequestContext, ja4Hash string, res ja4CampaignDecision, _ time.Time) {
	if s == nil {
		return
	}
	if res.skipReason != "" {
		s.incJA4CampaignSkipped(res.skipReason)
		if rc != nil {
			s.logTelemetry(
				rc,
				"ja4_campaign_skipped",
				slog.String("defense.ja4_hash", ja4Hash),
				slog.String("defense.skip_reason", res.skipReason),
			)
		}
		return
	}
	if !res.escalated {
		return
	}
	action := res.action
	s.incJA4CampaignEscalation()
	if rc != nil {
		if rc.Mode == ModeObserve {
			action = ActionObserve
		}
		s.logTelemetry(
			rc,
			"ja4_campaign_escalated",
			slog.String("defense.ja4_hash", ja4Hash),
			slog.String("decision.action", string(action)),
			slog.String("decision.reason", res.reason),
			slog.Int("defense.ja4_regulars_exempted", res.regulars),
		)
	}
}

func (s *Server) recordJA4CampaignTaint(rc *RequestContext, now time.Time) {
	if s == nil || s.ja4Campaign == nil || rc == nil {
		return
	}
	if rc.KYAVerified || rc.MonitorBypassed || rc.IsScannerDeceptionExempt() {
		return
	}
	ja4 := s.attestedSwarmJA4(rc)
	if ja4 == "" {
		return
	}
	ip := s.clientIPForContext(rc)
	if ip == "" {
		return
	}
	ipHash := s.HashIPForDecision(ip)
	if ipHash == "" {
		return
	}
	ja4Hash := s.HashJA4ForDecision(ja4)
	exactIPHash := s.HashExactIPForDecision(ip)
	if exactIPHash != "" && s.payloadCampaign != nil && s.payloadCampaign.RecordIPJA4(exactIPHash, ja4Hash, now) {
		// Exact IP exhibits >= 6 distinct TLS JA4 clients (corporate NAT / carrier CGNAT / VPN exit):
		// still revoke clean/regular bookkeeping for this taint, but skip IP-level JA4 campaign escalation.
		s.ja4Campaign.RecordTaintedWithoutEscalation(ja4Hash, ipHash, now)
		return
	}
	res := s.ja4Campaign.RecordTainted(ja4Hash, ipHash, now)
	s.applyJA4CampaignDecision(rc, ja4Hash, res, now)
}

func (s *Server) recordJA4CampaignCleanResponse(rc *RequestContext, statusCode int, now time.Time) {
	if s == nil || s.ja4Campaign == nil || rc == nil {
		return
	}
	if statusCode == http.StatusForbidden ||
		rc.StaticFastPath ||
		rc.DeceptionResponse ||
		rc.CanaryTripped ||
		rc.ReconConfirmed ||
		rc.ActiveDecision != nil ||
		rc.HasEnforcedCanaryIPTaint() {
		return
	}
	ja4 := s.attestedSwarmJA4(rc)
	if ja4 == "" {
		return
	}
	ip := s.clientIPForContext(rc)
	if ip == "" {
		return
	}
	ipHash := s.HashIPForDecision(ip)
	if ipHash == "" {
		return
	}
	ja4Hash := s.HashJA4ForDecision(ja4)
	s.ja4Campaign.RecordClean(ja4Hash, ipHash, now)
}

func hasSecondToolCascadeSignal(rc *RequestContext) bool {
	if rc == nil {
		return false
	}
	return rc.TLSNameMismatch ||
		rc.HandmadeMozillaUA ||
		rc.SuspiciousPath ||
		rc.HeaderIdentityConflict ||
		rc.FetchMetadataConflict ||
		rc.HeadlessClientHints ||
		rc.HasEnforcedCanaryIPTaint() ||
		rc.SeveralSignsFlagged ||
		rc.Actor.Class == ActorAIAgent
}

func (s *Server) checkJA4SecondToolCascade(rc *RequestContext, ja4Hash, ipHash string, now time.Time) {
	if s == nil || s.ja4Campaign == nil || rc == nil || ja4Hash == "" || ipHash == "" {
		return
	}
	if rc.KYAVerified || rc.MonitorVerified || rc.MonitorBypassed || rc.IsScannerDeceptionExempt() || s.isAuthorizedScanner(rc) {
		return
	}
	if isCrossOriginRequest(rc) {
		return
	}
	if !hasSecondToolCascadeSignal(rc) {
		return
	}
	res := s.ja4Campaign.RecordArrival(ja4Hash, ipHash, now)
	s.applyJA4CampaignDecision(rc, ja4Hash, res, now)
}
