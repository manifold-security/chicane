package processor

import (
	"cmp"
	"context"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"
	"unicode"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
)

var staticModeBlockJSON = []byte(`{"error":"forbidden","blocked_by":"chicane"}`)

// --- Synchronized Stats + Prometheus Metric Helpers ---

func (s *Server) incKYAVerified() {
	s.stats.KYAVerified.Add(1)
	s.metrics.kyaVerifiedTotal.Inc()
}

func (s *Server) incMonitorVerified() {
	s.stats.MonitorVerified.Add(1)
	s.metrics.monitorVerifiedTotal.Inc()
}

func (s *Server) incScannerAllowlistBypass() {
	s.stats.ScannerAllowlistBypasses.Add(1)
	s.metrics.scannerAllowlistBypasses.Inc()
}

func (s *Server) incBreadcrumbInjected(surface string) {
	s.stats.BreadcrumbsInjected.Add(1)
	switch surface {
	case "html":
		s.metrics.breadcrumbsHTML.Inc()
	default:
		s.metrics.breadcrumbsHeader.Inc()
	}
}

func (s *Server) incCanaryIntercept() {
	s.stats.CanaryIntercepts.Add(1)
	s.metrics.canaryIntercepts.Inc()
}

func (s *Server) incCanaryTokenReplay() {
	s.stats.CanaryTokenReplays.Add(1)
	s.metrics.canaryTokenReplays.Inc()
}

func (s *Server) incSwarmBreadthAlert() {
	s.stats.SwarmBreadthAlerts.Add(1)
	s.metrics.swarmBreadthAlerts.Inc()
}

func (s *Server) incAttackWaveAlert() {
	s.stats.AttackWaveAlerts.Add(1)
	s.metrics.attackWaveAlerts.Inc()
}

func (s *Server) incLabyrinth404Decoy() {
	s.stats.Labyrinth404Decoys.Add(1)
	s.metrics.labyrinth404Decoys.Inc()
}

func (s *Server) incNearMissGateStep() {
	s.stats.NearMissGateSteps.Add(1)
	s.metrics.nearMissGateSteps.Inc()
}

func (s *Server) incSyntheticAuthTokenMinted() {
	s.stats.SyntheticAuthTokensMinted.Add(1)
	s.metrics.syntheticAuthTokensMinted.Inc()
}

func (s *Server) incSyntheticGraphQLQuery() {
	s.stats.SyntheticGraphQLQueries.Add(1)
	s.metrics.syntheticGraphQLQueries.Inc()
}

func (s *Server) incSyntheticMCPCall() {
	s.stats.SyntheticMCPCalls.Add(1)
	s.metrics.syntheticMCPCalls.Inc()
}

func (s *Server) incSyntheticCloudCall() {
	s.stats.SyntheticCloudCalls.Add(1)
	s.metrics.syntheticCloudCalls.Inc()
}

func (s *Server) incIntentProbeBait() {
	s.stats.IntentProbeBaits.Add(1)
	s.metrics.intentProbeBaits.Inc()
}

func (s *Server) incIntentProbeDisclosure() {
	s.stats.IntentProbeDisclosures.Add(1)
	s.metrics.intentProbeDisclosures.Inc()
}

func (s *Server) incDecoyVHostHit() {
	s.stats.DecoyVHostHits.Add(1)
	s.metrics.decoyVHostHits.Inc()
}

func (s *Server) incCrossPolicyTaint(sourcePolicy string) {
	s.stats.CrossPolicyTaints.Add(1)
	if sourcePolicy == "" {
		sourcePolicy = "unknown"
	}
	s.metrics.crossPolicyTaints.WithLabelValues(sourcePolicy).Inc()
}

func (s *Server) incAttackerIntelSighting(confidence string) {
	if s == nil || s.metrics == nil {
		return
	}
	if confidence == intelConfidenceHigh {
		s.metrics.attackerIntelHigh.Inc()
	} else {
		s.metrics.attackerIntelMedium.Inc()
	}
}

func (s *Server) incIntelWebhookOutcome(result string) {
	if s == nil || s.metrics == nil {
		return
	}
	switch result {
	case "sent":
		s.metrics.intelWebhookSent.Inc()
	case "deduped":
		s.metrics.intelWebhookDeduped.Inc()
	case "contended":
		s.metrics.intelWebhookContended.Inc()
	default:
		s.metrics.intelWebhookDropped.Inc()
	}
}

func (s *Server) incDeceptionDelayShed() {
	s.stats.DeceptionDelayShed.Add(1)
	s.metrics.deceptionDelayShed.Inc()
}

func (s *Server) incShibbolethDisclosure() {
	s.stats.ShibbolethDisclosures.Add(1)
	s.metrics.shibbolethDisclosed.Inc()
}

func (s *Server) incWatermarkCollision() {
	s.stats.WatermarkCollisions.Add(1)
	s.metrics.watermarkCollisions.Inc()
}

func (s *Server) incOversizedBody() {
	s.stats.OversizedBodies.Add(1)
	s.metrics.oversizedBodies.Inc()
}

func (s *Server) addPatientZeroVoided(n int) {
	if n <= 0 {
		return
	}
	s.stats.PatientZeroVoided.Add(int64(n))
	s.metrics.patientZeroVoided.Add(float64(n))
}

func (s *Server) incCognitiveProbe() {
	s.stats.CognitiveProbes.Add(1)
	s.metrics.cognitiveProbes.Inc()
}

func (s *Server) incCognitiveConfirmed() {
	s.stats.CognitiveConfirmed.Add(1)
	s.metrics.cognitiveConfirmed.Inc()
}

func (s *Server) incAsyncConfirmation() {
	s.stats.AsyncConfirmations.Add(1)
	s.metrics.asyncConfirmations.Inc()
}

func (s *Server) incAsyncEvalEnforced() {
	s.stats.AsyncEnforcedConfirmations.Add(1)
	s.metrics.asyncEvalEnforced.Inc()
}

func (s *Server) incAsyncEvalAdvisory() {
	s.stats.AsyncAdvisoryConfirmations.Add(1)
	s.metrics.asyncEvalAdvisory.Inc()
}

func (s *Server) incAsyncEvalBenign() {
	s.metrics.asyncEvalBenign.Inc()
}

func (s *Server) incAsyncEvalAcknowledged() {
	s.metrics.asyncEvalAcknowledged.Inc()
}

func (s *Server) incAsyncEvalError() {
	s.stats.AsyncEvalErrors.Add(1)
	s.metrics.asyncEvalError.Inc()
}

func (s *Server) addAsyncEvalRetries(n int) {
	if n <= 0 {
		return
	}
	s.stats.AsyncEvalRetries.Add(int64(n))
	s.metrics.asyncEvalRetries.Add(float64(n))
}

func (s *Server) incAsyncEvalFallback() {
	s.stats.AsyncEvalFallbacks.Add(1)
	s.metrics.asyncEvalFallbacks.Inc()
}

func (s *Server) observeAsyncEvalDuration(seconds float64) {
	s.metrics.asyncEvalDuration.Observe(seconds)
}

func (s *Server) incAsyncRateLimited() {
	s.stats.AsyncRateLimited.Add(1)
	s.metrics.asyncRateLimited.Inc()
}

func (s *Server) incAsyncCircuitOpen() {
	s.stats.AsyncCircuitOpen.Add(1)
	s.metrics.asyncCircuitOpen.Inc()
}

func (s *Server) addTokenWasterHop(estTokens int64) {
	s.stats.TokenWasterHops.Add(1)
	s.metrics.tokenWasterHops.Inc()
	if estTokens > 0 {
		s.stats.EstimatedTokensBurned.Add(estTokens)
		s.metrics.estimatedTokensBurn.Add(float64(estTokens))
	}
}

func (s *Server) incShadowResponse() {
	s.stats.ShadowResponses.Add(1)
	s.metrics.shadowResponses.Inc()
}

func (s *Server) incShadowWrite() {
	s.stats.ShadowWrites.Add(1)
	s.metrics.shadowWrites.Inc()
}

func (s *Server) incBlockedResponse(statusCode int) {
	s.stats.BlockedResponses.Add(1)
	s.metrics.blockedResponses.Inc()
	if statusCode == http.StatusForbidden {
		s.stats.Block403.Add(1)
		s.metrics.block403.Inc()
	}
}

func (s *Server) shadowStatusCodeForPath(path string) int {
	if cfg, ok := s.shadowPaths[path]; ok && cfg.successStatus != 0 {
		return int(cfg.successStatus)
	}
	return http.StatusOK
}

// recordBlock403MetricsAndIntel updates blocked-response counters, actor-class stats, and
// high-confidence attacker_intel for any HTTP 403 block emitted in ModeBlock.
func (s *Server) recordBlock403MetricsAndIntel(rc *RequestContext, ruleID, reason string) string {
	s.incBlockedResponse(http.StatusForbidden)
	s.recordActorClass(rc.Actor.Class)
	effRuleID := cmp.Or(ruleID, rc.MatchedCELRuleID, reason, "block_403")
	if ip := s.clientIPForContext(rc); ip != "" {
		if ipHash := s.HashIPForDecision(ip); ipHash != "" {
			intelReason := "block_403:" + cmp.Or(effRuleID, reason, "block_403")
			s.recordAttackerIntel(rc, ip, ipHash, intelReason, defaultAttackerIntelTTL)
		}
	}
	return effRuleID
}

// buildBlock403Response returns a clean HTTP 403 Forbidden response for ModeBlock while emitting
// structured block alert telemetry, attacker_intel / webhook alerts, and block counters.
func (s *Server) buildBlock403Response(rc *RequestContext, action, ruleID, reason string) *extprocv3.ProcessingResponse {
	effRuleID := s.recordBlock403MetricsAndIntel(rc, ruleID, cmp.Or(reason, action))
	s.logTelemetry(
		rc,
		action,
		slog.String("defense.rule_id", sanitizeLogValue(effRuleID, 128)),
		slog.String("defense.block_reason", sanitizeLogValue(reason, 256)),
		slog.Int("status", http.StatusForbidden),
	)
	var dbgHdrs map[string]string
	if s.debugHeaders {
		dbgHdrs = map[string]string{
			"x-defense-action":      action,
			"x-defense-actor-class": string(rc.Actor.Class),
		}
		if effRuleID != "" {
			dbgHdrs["x-defense-rule-id"] = sanitizeLogValue(effRuleID, 128)
		}
	}
	return s.immediateResponse(
		typev3.StatusCode_Forbidden,
		"application/json; charset=utf-8",
		staticModeBlockJSON,
		map[string]string{"cache-control": "no-store"},
		dbgHdrs,
	)
}

func (s *Server) incCDNFormProofMinted() {
	s.stats.CDNFormProofsMinted.Add(1)
	s.metrics.cdnFormProofsMinted.Inc()
}

func (s *Server) incCDNFormProofChecked(method, route string) {
	s.stats.CDNFormProofsChecked.Add(1)
	s.metrics.cdnFormProofsChecked.WithLabelValues(method, route).Inc()
	// Materialize the matching verified series at 0 so verified/checked reports 0% instead of empty data.
	s.metrics.cdnFormProofsVerified.WithLabelValues(method, route).Add(0)
}

func (s *Server) incCDNFormProofVerified(method, route string) {
	s.stats.CDNFormProofsVerified.Add(1)
	s.metrics.cdnFormProofsVerified.WithLabelValues(method, route).Inc()
}

func (s *Server) incDecisionEnforced() {
	s.stats.DecisionsEnforced.Add(1)
	s.metrics.decisionsEnforced.Inc()
}

func (s *Server) incCELRuleMatch(action CELRuleAction) {
	s.stats.CELRuleMatches.Add(1)
	switch action {
	case CELActionAllow:
		s.metrics.celMatchAllow.Inc()
	case CELActionObserve:
		s.metrics.celMatchObserve.Inc()
	case CELActionShadow:
		s.metrics.celMatchShadow.Inc()
	case CELActionLabyrinth:
		s.metrics.celMatchLabyrinth.Inc()
	case CELActionDecoy:
		s.metrics.celMatchDecoy.Inc()
	}
}

func (s *Server) incEntityGraphHold() {
	s.stats.EntityGraphHolds.Add(1)
	s.metrics.entityGraphHolds.Inc()
}

func (s *Server) incEntityGraphEvalError() {
	s.stats.EntityGraphEvalErrors.Add(1)
	s.metrics.entityGraphEvalErrors.Inc()
}

func (s *Server) incEntityGraphMissingAccount() {
	s.stats.EntityGraphMissingAccount.Add(1)
	s.metrics.entityGraphMissingAccount.Inc()
}

func (s *Server) recordActorClass(cls ActorClass) {
	switch cls {
	case ActorHuman:
		s.stats.ActorHuman.Add(1)
		s.metrics.actorHuman.Inc()
	case ActorClassicScript:
		s.stats.ActorClassicScript.Add(1)
		s.metrics.actorClassicScript.Inc()
	case ActorAIAgent:
		s.stats.ActorAIAgent.Add(1)
		s.metrics.actorAIAgent.Inc()
	default:
		s.stats.ActorUnknown.Add(1)
		s.metrics.actorUnknown.Inc()
	}
}

func (s *Server) incIPIntelMatch(cat IPIntelCategory, verifiedAI bool) {
	s.stats.IPIntelMatches.Add(1)
	if verifiedAI {
		s.stats.IPIntelVerifiedAIProvider.Add(1)
	}
	switch cat {
	case IPIntelCategoryKnownSwarm:
		s.stats.IPIntelKnownSwarm.Add(1)
		s.metrics.ipIntelKnownSwarm.Inc()
	case IPIntelCategoryAIProviderEgress:
		s.metrics.ipIntelAIProvider.Inc()
	case IPIntelCategoryProxy:
		s.metrics.ipIntelProxy.Inc()
	default:
		s.metrics.ipIntelCustom.Inc()
	}
}

func (s *Server) incIPIntelSpoofedAIUA() {
	s.stats.IPIntelSpoofedAIUA.Add(1)
	s.metrics.ipIntelSpoofedAIUA.Inc()
}

const benignCrawlerLogSampleEvery uint64 = 20

func (s *Server) logElevatedActor(rc *RequestContext) {
	if rc == nil || (rc.Actor.Class != ActorAIAgent && rc.Actor.Class != ActorClassicScript) {
		return
	}
	if !shouldSampleBenignElevatedLog(rc) {
		s.logTelemetry(rc, "elevated_actor_observed")
		return
	}
	// Randomly sample 1-in-20 benign-crawler read-only hits at INFO (with explicit sample metadata)
	// and emit the rest at DEBUG so synchronized monitor batches cannot fall into modulo lockstep
	// and spoofed UAs always leave a live trace while cutting ~95% of INFO noise.
	if rand.Uint64N(benignCrawlerLogSampleEvery) == 0 { //nolint:gosec // G404: non-cryptographic 1-in-20 telemetry log sampling
		s.logTelemetryAtLevel(
			slog.LevelInfo,
			rc,
			"elevated_actor_observed",
			slog.Bool("defense.log_sampled", true),
			slog.Uint64("defense.log_sample_every", benignCrawlerLogSampleEvery),
		)
		return
	}
	s.logTelemetryAtLevel(slog.LevelDebug, rc, "elevated_actor_observed")
}

func (s *Server) logTelemetry(rc *RequestContext, action string, extra ...slog.Attr) {
	s.logTelemetryAtLevel(slog.LevelInfo, rc, action, extra...)
}

// isDecoyTelemetryEvent reports whether a structured defense log line represents a decoy,
// canary, labyrinth, shadow, or decoy_vhost hit (including observe-mode decoy sightings)
// so SIEM/SOAR pipelines can reliably distinguish planted traps from real application routes.
func isDecoyTelemetryEvent(rc *RequestContext, action string, extra []slog.Attr) bool {
	if action == "block_403" || (rc != nil && rc.Mode == ModeBlock) {
		return false
	}
	if rc != nil && (rc.DeceptionResponse || rc.ShadowRouted) {
		return true
	}
	for _, a := range extra {
		if (a.Key == "defense.decoy_id" || a.Key == "defense.canary_decoy") && a.Value.String() != "" {
			return true
		}
	}
	switch action {
	case "canary_hit",
		"canary_token_replay",
		"cel_decoy_served",
		"labyrinth_observed",
		"labyrinth_404_decoy",
		"labyrinth_404_invalid_token",
		"labyrinth_404_invalid_cursor",
		"token_waster_hop",
		"token_waster_dead_end",
		"token_waster_invalid_token",
		"token_waster_invalid_cursor",
		"shadow_head_readback",
		"shadow_get_readback",
		"shadow_method_not_allowed",
		"shadow_header_write",
		"shadow_post_write",
		"shadow_settlement_race_intercept",
		"oversized_shadow_body",
		"near_miss_gate_step",
		"synthetic_auth_trap_hit",
		"synthetic_auth_token_minted",
		"synthetic_auth_read_hit",
		"synthetic_graphql_trap_hit",
		"synthetic_mcp_trap_hit",
		"synthetic_cloud_trap_hit",
		"synthetic_cloud_presign_head",
		"synthetic_cloud_presign_manifest",
		"intent_probe_bait",
		"intent_probe_disclosed",
		"decoy_vhost_landing",
		"decoy_vhost_auth_probe",
		"decoy_vhost_not_found",
		"decoy_vhost_write_trap":
		return true
	default:
		return false
	}
}

func (s *Server) telemetryStatusForAction(rc *RequestContext, action string, extra []slog.Attr) int {
	switch action {
	case "block_403":
		return http.StatusForbidden
	case "shadow_post_write", "shadow_header_write", "shadow_settlement_race_intercept":
		return s.shadowStatusCodeForPath(rc.Path)
	case "shadow_get_readback", "shadow_head_readback",
		"token_waster_hop", "token_waster_dead_end", "labyrinth_404_decoy",
		"near_miss_gate_step", "synthetic_auth_token_minted", "synthetic_auth_admin_read",
		"decoy_vhost_landing", "intent_probe_bait_served", "intent_probe_disclosed":
		if rc.Mode.DecoysEnabled() || rc.DeceptionResponse || rc.ShadowRouted {
			return http.StatusOK
		}
		return 0
	case "canary_hit", "cel_decoy_served":
		if action == "canary_hit" && !rc.Mode.DecoysEnabled() {
			return 0
		}
		for _, a := range extra {
			if a.Key == "defense.decoy_id" {
				if idx, ok := s.decoyIndexByID[a.Value.String()]; ok && idx >= 0 && idx < len(s.pol.Decoys) {
					if sc := s.pol.Decoys[idx].StatusCode; sc != nil && *sc > 0 {
						return *sc
					}
				}
			}
		}
		return http.StatusOK
	case "oversized_protected_body", "oversized_shadow_body", "oversized_near_miss_gate_body", "oversized_synthetic_auth_body", "body_oversized_rejected":
		if rc.Mode.RealRouteEnforcementEnabled() || rc.DeceptionResponse || rc.ShadowRouted {
			return http.StatusRequestEntityTooLarge
		}
		return 0
	case "too_many_body_fields", "duplicate_json_key", "json_depth_exceeded", "malformed_form_encoding", "cognitive_probe_issued":
		if rc.Mode.RealRouteEnforcementEnabled() || rc.DeceptionResponse || rc.ShadowRouted {
			return http.StatusUnprocessableEntity
		}
		return 0
	case "shadow_method_not_allowed":
		return http.StatusMethodNotAllowed
	default:
		if rc.ResponseStatusCode > 0 {
			return rc.ResponseStatusCode
		}
		return 0
	}
}

func resolveTelemetryRuleID(rc *RequestContext, extra []slog.Attr) (ruleID string, explicit bool) {
	var fallback string
	for _, a := range extra {
		switch a.Key {
		case "defense.rule_id":
			return a.Value.String(), true
		case "cel.rule_id":
			if fallback == "" {
				fallback = a.Value.String()
			}
		case "defense.decoy_id", "defense.canary_decoy":
			if fallback == "" {
				fallback = a.Value.String()
			}
		}
	}
	if fallback != "" {
		return fallback, false
	}
	if rc != nil && rc.MatchedCELRuleID != "" {
		return rc.MatchedCELRuleID, false
	}
	return "", false
}

func (s *Server) logTelemetryAtLevel(level slog.Level, rc *RequestContext, action string, extra ...slog.Attr) {
	if !s.logger.Enabled(context.Background(), level) {
		return
	}
	logPath := rc.Path
	if rc.EntityRoute != nil && rc.EntityRoute.routeTemplate != "" {
		logPath = rc.EntityRoute.routeTemplate
	} else if rc.ProtectedRoute != "" {
		logPath = rc.ProtectedRoute
	}
	safeRoute := sanitizeLogValue(logPath, 128)
	host := normalizeHost(rc.Headers[":authority"])
	if host == "" {
		host = normalizeHost(rc.Headers["host"])
	}
	ruleID, hasExplicitRuleID := resolveTelemetryRuleID(rc, extra)
	hasExplicitStatus := false
	for _, a := range extra {
		if a.Key == "status" {
			hasExplicitStatus = true
			break
		}
	}
	dims := s.AssessDimensions(rc)
	attrs := make([]slog.Attr, 0, 26+len(extra))
	attrs = append(attrs,
		slog.String("ts_utc", time.Now().UTC().Format(time.RFC3339Nano)),
		slog.String("defense.policy", s.pol.Name),
		slog.String("defense.mode", string(rc.Mode)),
		slog.String("defense.session", rc.SessionHash),
		slog.String("http.host", sanitizeLogValue(host, 128)),
		slog.String("http.method", sanitizeLogValue(rc.Method, 16)),
		slog.String("http.path", safeRoute),
		slog.String("route", safeRoute),
		slog.String("http.user_agent", sanitizeLogValue(rc.Headers["user-agent"], 128)),
		slog.String("defense.action", action),
		slog.Bool("defense.is_decoy", isDecoyTelemetryEvent(rc, action, extra)),
		slog.String("defense.actor_class", string(rc.Actor.Class)),
		slog.Float64("defense.actor_confidence", rc.Actor.Confidence),
		slog.Any("defense.actor_evidence", rc.Actor.Evidence),
		slog.String("defense.disclosed_model", rc.Actor.DisclosedModel),
		slog.String("defense.disclosed_harness", rc.Actor.DisclosedHarness),
	)
	if !hasExplicitRuleID {
		attrs = append(attrs, slog.String("defense.rule_id", sanitizeLogValue(ruleID, 128)))
	}
	if !hasExplicitStatus {
		attrs = append(attrs, slog.Int("status", s.telemetryStatusForAction(rc, action, extra)))
	}
	if rc.IPIntelCategory != "" {
		attrs = append(attrs,
			slog.String("defense.ip_intel.category", string(rc.IPIntelCategory)),
			slog.String("defense.ip_intel.group", rc.IPIntelGroup),
			slog.String("defense.ip_intel.provider", rc.IPIntelProvider),
			slog.Bool("defense.ip_intel.known_swarm", rc.IPIntelKnownSwarm),
			slog.Bool("defense.ip_intel.verified_ai_provider", rc.IPIntelVerifiedAIProvider),
		)
	}
	if rc.IPIntelSpoofedAIUA {
		attrs = append(attrs, slog.Bool("defense.ip_intel.spoofed_ai_ua", true))
	}
	attrs = appendDimensionLogAttrs(attrs, dims)
	attrs = append(attrs, extra...)
	s.logger.LogAttrs(context.Background(), level, "ext_proc defense decision", attrs...)
}

// logEntityHold logs a Cedar entity-graph hold decision using the configured route template
// (never concrete request paths that may carry raw PII in {param} segments).
func (s *Server) logEntityHold(rc *RequestContext, ev *EntityEvent, holdAction EntityHoldAction, reason string) {
	if !s.logger.Enabled(context.Background(), slog.LevelInfo) || rc == nil || ev == nil {
		return
	}
	safeRoute := sanitizeLogValue(ev.RouteTemplate, 128)
	statusCode := 0
	switch holdAction {
	case EntityHoldBlock:
		if rc.Mode == ModeBlock {
			statusCode = http.StatusForbidden
		} else if s.entityGraph != nil {
			statusCode = s.entityGraph.holdStatus
		} else {
			statusCode = http.StatusForbidden
		}
	case EntityHoldShadow:
		statusCode = s.shadowStatusCodeForPath(rc.Path)
	}
	dims := s.AssessDimensions(rc)
	attrs := make([]slog.Attr, 0, 26)
	attrs = append(attrs,
		slog.String("ts_utc", time.Now().UTC().Format(time.RFC3339Nano)),
		slog.String("defense.policy", s.pol.Name),
		slog.String("defense.mode", string(rc.Mode)),
		slog.String("defense.session", rc.SessionHash),
		slog.String("http.method", sanitizeLogValue(rc.Method, 16)),
		slog.String("http.path", safeRoute),
		slog.String("route", safeRoute),
		slog.Int("status", statusCode),
		slog.String("defense.action", "entity_graph_hold"),
		slog.Bool("defense.is_decoy", false),
		slog.String("defense.rule_id", sanitizeLogValue(reason, 128)),
		slog.String("defense.entity_hold_action", string(holdAction)),
		slog.String("defense.tracked_action", ev.Action),
		slog.String("defense.entity_hold_reason", sanitizeLogValue(reason, 256)),
		slog.String("entity.account", ev.Account),
		slog.String("entity.destination", ev.Destination),
		slog.String("entity.credential", ev.Credential),
		slog.String("entity.resource", ev.Resource),
		slog.String("entity.transaction_id", ev.TransactionID),
	)
	attrs = appendDimensionLogAttrs(attrs, dims)
	s.logger.LogAttrs(context.Background(), slog.LevelInfo, "ext_proc defense decision", attrs...)
}

// logEntityAudit emits a zero-PII structured entity-graph audit event on upstream responses so
// offline Cedar counterfactual tooling can replay hold policies directly from Envoy observe logs
// without custom application or vendor connectors. Uses the configured route template (not the
// raw request path) so path-extracted identifiers are never logged in clear text.
func (s *Server) logEntityAudit(rc *RequestContext, ev *EntityEvent, statusCode int, observedAtMs int64) {
	s.logEntityAuditEvent("entity_graph_audit", false, rc, ev, statusCode, observedAtMs)
}

func (s *Server) logEntityShadowAudit(rc *RequestContext, ev *EntityEvent, statusCode int, observedAtMs int64) {
	s.logEntityAuditEvent("entity_graph_shadow_audit", true, rc, ev, statusCode, observedAtMs)
}

func (s *Server) logEntityAuditEvent(eventName string, shadowRouted bool, rc *RequestContext, ev *EntityEvent, statusCode int, observedAtMs int64) {
	if !s.logger.Enabled(context.Background(), slog.LevelInfo) || rc == nil || ev == nil {
		return
	}
	dims := s.AssessDimensions(rc)
	attrs := make([]slog.Attr, 0, 32)
	attrs = append(attrs,
		slog.String("event", eventName),
		slog.String("defense.policy", s.pol.Name),
		slog.String("defense.mode", string(rc.Mode)),
		slog.String("defense.session", rc.SessionHash),
		slog.String("defense.tracked_action", ev.Action),
		slog.Bool("defense.is_protected", ev.IsProtected),
		slog.String("http.method", sanitizeLogValue(rc.Method, 16)),
		slog.String("http.path", sanitizeLogValue(ev.RouteTemplate, 128)),
		slog.Int("http.status", statusCode),
		slog.Float64("ts", float64(ev.TimestampMs)/1000.0),
		slog.Float64("observed_at", float64(observedAtMs)/1000.0),
	)
	if shadowRouted {
		attrs = append(attrs,
			slog.Bool("defense.shadow_routed", true),
			slog.String("proxy_action", "shadow"),
		)
	}
	if ev.SLSAPresent {
		attrs = append(attrs, slog.Bool("entity.slsa_verified", ev.SLSAVerified))
	}
	if ev.CIPresent {
		attrs = append(attrs, slog.Bool("entity.ci_trusted", ev.CITrusted))
	}
	if ev.SLSAPresent || ev.CIPresent {
		attrs = append(attrs, slog.Bool("entity.provenance_trusted", ev.ProvenanceTrusted))
	}
	attrs = append(attrs,
		slog.Bool("entity.account_configured", ev.AccountConfigured),
		slog.Bool("entity.graph_indexed", ev.GraphIndexed),
	)
	if ev.Account != "" {
		attrs = append(attrs, slog.String("entity.account", ev.Account))
	}
	if ev.Destination != "" {
		attrs = append(attrs,
			slog.String("entity.destination", ev.Destination),
			slog.Bool("entity.destination_exclusive", ev.DestinationExclusive),
		)
	}
	if ev.Credential != "" {
		attrs = append(attrs,
			slog.String("entity.credential", ev.Credential),
			slog.Bool("entity.credential_exclusive", ev.CredentialExclusive),
		)
	}
	if ev.Resource != "" {
		attrs = append(attrs,
			slog.String("entity.resource", ev.Resource),
			slog.Bool("entity.resource_exclusive", ev.ResourceExclusive),
		)
	}
	if ev.TransactionID != "" {
		attrs = append(attrs, slog.String("entity.transaction_id", ev.TransactionID))
	}
	attrs = append(attrs,
		slog.Bool("defense.recon_tainted", ev.ReconTainted),
		slog.Bool("defense.canary_ip_tainted", ev.CanaryIPTainted),
		slog.Int64("defense.swarm_sessions", ev.SwarmSessions),
		slog.Bool("defense.swarm_elevated", ev.SwarmElevated),
		slog.Bool("defense.ip_intel.known_swarm", ev.IPIntelKnownSwarm),
		slog.Bool("defense.ip_intel.verified_ai_provider", ev.IPIntelVerifiedAIProvider),
		slog.Bool("defense.schema_repair", ev.SchemaRepair),
	)
	if ev.IPIntelCategory != "" {
		attrs = append(attrs,
			slog.String("defense.ip_intel.category", ev.IPIntelCategory),
			slog.String("defense.ip_intel.group", ev.IPIntelGroup),
		)
	}
	if rc.EntityHold {
		attrs = append(attrs,
			slog.Bool("defense.entity_hold", true),
			slog.String("defense.entity_hold_reason", sanitizeLogValue(rc.EntityHoldReason, 256)),
		)
	}
	attrs = appendDimensionLogAttrs(attrs, dims)
	s.logger.LogAttrs(context.Background(), slog.LevelInfo, "ext_proc entity graph audit", attrs...)
}

func isSafeToken(raw string) bool {
	if raw == "" || len(raw) > 64 {
		return false
	}
	for i := range len(raw) {
		c := raw[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

// sanitizeLogValue strips control characters and truncates untrusted header/path inputs
// to prevent log-volume DoS, ANSI/control injection, and unbounded session memory growth.
func sanitizeLogValue(s string, maxLen int) string {
	if s == "" || maxLen <= 0 {
		return ""
	}
	needsClean := len(s) > maxLen
	if !needsClean {
		for _, r := range s {
			if unicode.IsControl(r) {
				needsClean = true
				break
			}
		}
	}
	if !needsClean {
		return s
	}
	var b strings.Builder
	b.Grow(min(len(s), maxLen))
	for _, r := range s {
		if unicode.IsControl(r) {
			continue
		}
		if b.Len()+len(string(r)) > maxLen {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}
