package processor

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"sync/atomic"
)

// CanaryInventoryItem reports live deployment, hit-count, and arming health for a single
// configured decoy/canary so deployed traps never silently go dark.
type CanaryInventoryItem struct {
	ID          string   `json:"id"`
	Type        string   `json:"type"`
	AttackPhase string   `json:"attack_phase"`
	Paths       []string `json:"paths"`
	Status      string   `json:"status"` // "armed" or "degraded"
	Armed       bool     `json:"armed"`
	Reasons     []string `json:"reasons,omitempty"`
	Hits        int64    `json:"hits"`
}

// CanaryInventoryReport summarizes every canary deployed on a single policy Server.
type CanaryInventoryReport struct {
	Policy        string                `json:"policy"`
	Mode          Mode                  `json:"mode"`
	TotalCanaries int                   `json:"total_canaries"`
	ArmedCount    int                   `json:"armed_count"`
	DegradedCount int                   `json:"degraded_count"`
	Canaries      []CanaryInventoryItem `json:"canaries"`
}

func (s *Server) initDecoyHitCounters() {
	if s.decoyHits == nil {
		s.decoyHits = make(map[string]*atomic.Int64, len(s.pol.Decoys))
	}
	for _, d := range s.pol.Decoys {
		id := cmp.Or(d.ID, d.Type)
		if _, exists := s.decoyHits[id]; !exists {
			s.decoyHits[id] = &atomic.Int64{}
		}
	}
}

func (s *Server) recordDecoyHit(decoyID string) {
	if decoyID == "" || s.decoyHits == nil {
		return
	}
	if ctr, ok := s.decoyHits[decoyID]; ok {
		ctr.Add(1)
	}
}

func (s *Server) decoyHitCount(decoyID string) int64 {
	if decoyID == "" || s.decoyHits == nil {
		return 0
	}
	if ctr, ok := s.decoyHits[decoyID]; ok {
		return ctr.Load()
	}
	return 0
}

func decoyAttackPhase(d DecoySpec) string {
	switch d.Type {
	case "text_template", "json_template":
		if d.StatusCode != nil && (*d.StatusCode == 400 || *d.StatusCode == 422) {
			if d.ParamProbe != nil {
				// "Missing parameter" is not credential bait, so it must not count as that phase.
				return "verification"
			}
			return "soft_error_bait"
		}
		for _, p := range d.Paths {
			if p == "/.env" || p == "/.env.backup" || p == "/backups/manifest.json" || p == "/app-internal.js.map" {
				return "credential_bait"
			}
		}
		return "recon"
	case "near_miss_gate", "crypto_puzzle_trap":
		return "credential_pivot"
	case "synthetic_auth_trap":
		return "auth_pivot"
	case "synthetic_graphql_trap":
		return "graphql_pivot"
	case "synthetic_mcp_trap":
		return "mcp_pivot"
	case "synthetic_cloud_trap":
		return "cloud_pivot"
	case "synthetic_llm_trap":
		return "llm_inference_pivot"
	case "intent_probe":
		return "active_disruption"
	case "shibboleth_tripwire":
		return "active_attribution"
	case "paginated_labyrinth":
		return "labyrinth"
	case "stateful_shadow_crud":
		return "write_containment"
	default:
		return "recon"
	}
}

func decoyEffectivePaths(d DecoySpec) []string {
	out := make([]string, 0, len(d.Paths)+2)
	for _, p := range d.Paths {
		if norm, _ := normalizePath(p); norm != "" && !slices.Contains(out, norm) {
			out = append(out, norm)
		}
	}
	if d.Type == "synthetic_auth_trap" {
		readPaths := []string{"/api/internal/admin/session"}
		if d.SyntheticAuth != nil && len(d.SyntheticAuth.ProtectedReadPaths) > 0 {
			readPaths = d.SyntheticAuth.ProtectedReadPaths
		}
		for _, rp := range readPaths {
			if norm, _ := normalizePath(rp); norm != "" && !slices.Contains(out, norm) {
				out = append(out, norm)
			}
		}
	}
	if d.Type == "synthetic_mcp_trap" && d.SyntheticMCP != nil {
		for _, ap := range d.SyntheticMCP.A2APaths {
			if norm, _ := normalizePath(strings.TrimSpace(ap)); norm != "" && !slices.Contains(out, norm) {
				out = append(out, norm)
			}
		}
	}
	if d.Type == "synthetic_cloud_trap" {
		presignPaths := []string{defaultSyntheticCloudPresignPath}
		if d.SyntheticCloud != nil && len(d.SyntheticCloud.PresignPaths) > 0 {
			presignPaths = d.SyntheticCloud.PresignPaths
		}
		for _, pp := range presignPaths {
			if norm, _ := normalizePath(pp); norm != "" && !slices.Contains(out, norm) {
				out = append(out, norm)
			}
		}
	}
	if d.Type == "crypto_puzzle_trap" {
		rt := buildCryptoPuzzleRuntime(0, d)
		if rt.verifyPath != "" && !slices.Contains(out, rt.verifyPath) {
			out = append(out, rt.verifyPath)
		}
	}
	if d.Type == "intent_probe" {
		cbPath := defaultIntentProbeCallbackPath
		if d.IntentProbe != nil && strings.TrimSpace(d.IntentProbe.CallbackPath) != "" {
			cbPath = strings.TrimSpace(d.IntentProbe.CallbackPath)
		}
		if norm, _ := normalizePath(cbPath); norm != "" && !slices.Contains(out, norm) {
			out = append(out, norm)
		}
	}
	if d.Type == "shibboleth_tripwire" && d.ShibbolethTripwire != nil {
		for _, extra := range []string{
			d.ShibbolethTripwire.OpenAPIPath,
			d.ShibbolethTripwire.LogPath,
			d.ShibbolethTripwire.APIPath,
			d.ShibbolethTripwire.TimeoutProbePath,
		} {
			if ep := strings.TrimSpace(extra); ep != "" {
				if norm, _ := normalizePath(ep); norm != "" && !slices.Contains(out, norm) {
					out = append(out, norm)
				}
			}
		}
	}
	if d.Type == "paginated_labyrinth" {
		for _, hp := range d.labyrinthHopPaths() {
			if norm, _ := normalizePath(hp); norm != "" && !slices.Contains(out, norm) {
				out = append(out, norm)
			}
		}
	}
	return out
}

func decoySupportsPlantedLures(decoyType string) bool {
	switch decoyType {
	case "synthetic_mcp_trap", "synthetic_auth_trap", "synthetic_graphql_trap", "synthetic_cloud_trap", "synthetic_llm_trap":
		return true
	default:
		return false
	}
}

func decoyInactiveReason(mode Mode, decoyType string, decoyVHostEnabled bool) string {
	switch decoyType {
	case "stateful_shadow_crud":
		if mode != ModeShadow {
			return "mode_requires_shadow_for_containment_decoy"
		}
	case "paginated_labyrinth":
		if !mode.labyrinthsEnabled() {
			return "mode_requires_shadow_or_decoy_alert_for_labyrinth"
		}
	case "intent_probe", "shibboleth_tripwire":
		if mode == ModeBlock {
			return "mode_block_decoy_inactive"
		}
		if mode == ModeObserve && !decoyVHostEnabled {
			return "mode_observe_decoy_inactive"
		}
	default:
		if mode == ModeBlock {
			return "mode_block_decoy_inactive"
		}
		if mode == ModeObserve {
			return "mode_observe_decoy_inactive"
		}
	}
	return ""
}

// CanaryInventorySnapshot computes live arming health for every configured decoy on this Server
// and refreshes the Prometheus extproc_canary_armed{decoy_id,decoy_type} gauge.
func (s *Server) CanaryInventorySnapshot(ctx context.Context) CanaryInventoryReport {
	if ctx == nil {
		ctx = context.Background()
	}
	return s.canaryInventorySnapshot(ctx, false)
}

func (s *Server) canaryInventorySnapshot(ctx context.Context, useCachedPing bool) CanaryInventoryReport {
	mode := s.currentMode()
	rep := CanaryInventoryReport{
		Policy:        s.pol.Name,
		Mode:          mode,
		TotalCanaries: len(s.pol.Decoys),
		Canaries:      make([]CanaryInventoryItem, 0, len(s.pol.Decoys)),
	}
	var redisDisconnected bool
	if s.redisConfigured {
		switch {
		case s.redis == nil || !s.redis.Enabled():
			redisDisconnected = true
		case useCachedPing:
			redisDisconnected = !s.redis.CachedPingHealthy()
		default:
			redisDisconnected = !s.redis.PingHealthy(ctx)
		}
	}
	recentCanaryDrop := s.redis != nil && s.redis.Enabled() && s.redis.HasRecentCanaryDrop(canaryDropHealTime)

	for _, d := range s.pol.Decoys {
		id := cmp.Or(d.ID, d.Type)
		var reasons []string
		if modeReason := decoyInactiveReason(mode, d.Type, s.pol.DecoyVHost.Enabled); modeReason != "" {
			reasons = append(reasons, modeReason)
		}
		if redisDisconnected {
			reasons = append(reasons, "valkey_mirror_disconnected")
		}
		if s.saltAutoGenerated {
			if s.redis != nil && s.redis.Enabled() {
				reasons = append(reasons, "ephemeral_hash_salt_disables_cross_replica_sync")
			} else if decoySupportsPlantedLures(d.Type) {
				reasons = append(reasons, "ephemeral_hash_salt_disables_lure_verification")
			}
		}
		if recentCanaryDrop {
			reasons = append(reasons, "valkey_mirror_write_drops_detected")
		}
		armed := len(reasons) == 0
		status := "armed"
		gaugeVal := 1.0
		if !armed {
			status = "degraded"
			gaugeVal = 0.0
			rep.DegradedCount++
		} else {
			rep.ArmedCount++
		}
		if s.metrics != nil && s.metrics.canaryArmed != nil {
			s.metrics.canaryArmed.WithLabelValues(id, d.Type).Set(gaugeVal)
		}
		rep.Canaries = append(rep.Canaries, CanaryInventoryItem{
			ID:          id,
			Type:        d.Type,
			AttackPhase: decoyAttackPhase(d),
			Paths:       decoyEffectivePaths(d),
			Status:      status,
			Armed:       armed,
			Reasons:     reasons,
			Hits:        s.decoyHitCount(id),
		})
	}
	return rep
}

// RefreshCanaryArmedMetrics updates the Prometheus extproc_canary_armed gauge across all policies
// using cached Valkey health so /metrics scrapes never block on Valkey network I/O.
func (r *Router) RefreshCanaryArmedMetrics() {
	for _, srv := range r.servers {
		_ = srv.canaryInventorySnapshot(context.Background(), true)
	}
}

// CanaryInventorySnapshot returns the live canary inventory for a single-policy or multi-policy Router.
func (r *Router) CanaryInventorySnapshot(ctx context.Context) map[string]any {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(r.servers) == 1 {
		rep := r.defaultSrv.CanaryInventorySnapshot(ctx)
		return map[string]any{
			"policy":         rep.Policy,
			"mode":           rep.Mode,
			"total_canaries": rep.TotalCanaries,
			"armed_count":    rep.ArmedCount,
			"degraded_count": rep.DegradedCount,
			"canaries":       rep.Canaries,
		}
	}
	policies := make(map[string]CanaryInventoryReport, len(r.servers))
	total, armed, degraded := 0, 0, 0
	for _, srv := range r.servers {
		rep := srv.CanaryInventorySnapshot(ctx)
		policies[srv.pol.Name] = rep
		total += rep.TotalCanaries
		armed += rep.ArmedCount
		degraded += rep.DegradedCount
	}
	return map[string]any{
		"total_canaries": total,
		"armed_count":    armed,
		"degraded_count": degraded,
		"policies":       policies,
	}
}
