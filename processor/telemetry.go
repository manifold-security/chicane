package processor

import (
	"cmp"
	"context"
	"log/slog"
	"math/rand/v2"
	"strings"
	"unicode"

	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
)

const (
	// DefenseTelemetrySchemaVersion versions the structured defense, entity-graph, and async
	// evaluator JSON log contract for downstream SIEM / OCSF / OTel normalization pipelines.
	DefenseTelemetrySchemaVersion = "1.0"

	actionBlock403 = "block_403"
	ruleIDAttr     = "defense.rule_id"
)

var staticBlockJSON = []byte(`{"error":"forbidden"}`)

// --- Synchronized Stats + Prometheus Metric Helpers ---

func (s *Server) incKYAVerified() {
	s.stats.KYAVerified.Add(1)
	s.metrics.incBypass("kya")
}

func (s *Server) incMonitorVerified() {
	s.stats.MonitorVerified.Add(1)
	s.metrics.incBypass("monitor")
}

func (s *Server) incScannerAllowlistBypass() {
	s.stats.ScannerAllowlistBypasses.Add(1)
	s.metrics.incBypass("scanner_allowlist")
}

func (s *Server) incBreadcrumbInjected(surface string) {
	s.stats.BreadcrumbsInjected.Add(1)
	if surface == "html" {
		s.metrics.incDeception("breadcrumb_html")
		return
	}
	s.metrics.incDeception("breadcrumb_header")
}

func (s *Server) incCanaryIntercept() {
	s.stats.CanaryIntercepts.Add(1)
	s.metrics.incDeception("canary_intercept")
}

func (s *Server) incCanaryTokenReplay(rc *RequestContext) {
	rc.live.countHit(&rc.live.canaryReplays, &s.liveActivity.canaryReplaysPassed)
	s.stats.CanaryTokenReplays.Add(1)
	s.metrics.incDeception("canary_replay")
}

func (s *Server) incTwoHopErrorLeak() {
	s.metrics.incSignal("two_hop_error_leak")
}

func (s *Server) incJWTForgery() {
	s.metrics.incSignal("jwt_forgery")
}

func (s *Server) incSwarmBreadthAlert() {
	s.stats.SwarmBreadthAlerts.Add(1)
	s.metrics.incSignal("swarm_breadth")
}

func (s *Server) incAttackWaveAlert() {
	s.stats.AttackWaveAlerts.Add(1)
	s.metrics.incSignal("attack_wave")
}

func (s *Server) incErrorExplorationAlert() {
	s.stats.ErrorExplorationAlerts.Add(1)
	s.metrics.incSignal("error_exploration")
}

func (s *Server) incLabyrinth404Decoy() {
	s.stats.Labyrinth404Decoys.Add(1)
	s.metrics.incDeception("labyrinth_404")
}

func (s *Server) incNearMissGateStep() {
	s.stats.NearMissGateSteps.Add(1)
	s.metrics.incDeception("near_miss_gate")
}

func (s *Server) incCryptoPuzzleCall() {
	s.stats.CryptoPuzzleCalls.Add(1)
	s.metrics.incDeception("crypto_puzzle")
}

func (s *Server) incSyntheticAuthTokenMinted() {
	s.stats.SyntheticAuthTokensMinted.Add(1)
	s.metrics.incDeception("synthetic_auth")
}

func (s *Server) incSyntheticGraphQLQuery() {
	s.stats.SyntheticGraphQLQueries.Add(1)
	s.metrics.incDeception("synthetic_graphql")
}

func (s *Server) incSyntheticMCPCall() {
	s.stats.SyntheticMCPCalls.Add(1)
	s.metrics.incDeception("synthetic_mcp")
}

func (s *Server) incMCPInvalidParams() {
	s.metrics.incSignal("mcp_invalid_params")
}

func (s *Server) incSyntheticCloudCall() {
	s.stats.SyntheticCloudCalls.Add(1)
	s.metrics.incDeception("synthetic_cloud")
}

func (s *Server) incSyntheticRegistryCall() {
	s.stats.SyntheticRegistryCalls.Add(1)
	s.metrics.incDeception("synthetic_registry")
}

func (s *Server) incSyntheticLLMCall() {
	s.stats.SyntheticLLMCalls.Add(1)
	s.metrics.incDeception("synthetic_llm")
}

func (s *Server) incCounterDeceptionProbe() {
	s.stats.CounterDeceptionProbes.Add(1)
	s.metrics.incSignal("counter_deception_probe")
}

func (s *Server) incIntentProbeBait() {
	s.stats.IntentProbeBaits.Add(1)
	s.metrics.incDeception("intent_probe_bait")
}

func (s *Server) incIntentProbeDisclosure() {
	s.stats.IntentProbeDisclosures.Add(1)
	s.metrics.incDeception("intent_probe_disclosure")
}

func (s *Server) incShibbolethTripwire() {
	s.stats.ShibbolethTripwires.Add(1)
	s.metrics.incDeception("shibboleth_tripwire")
}

func (s *Server) incDecoyVHostHit() {
	s.stats.DecoyVHostHits.Add(1)
	s.metrics.incDeception("decoy_vhost")
}

func (s *Server) incPhantomOriginHit() {
	s.stats.PhantomOriginHits.Add(1)
	s.metrics.incDeception("phantom_origin")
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
		s.metrics.incSignal("attacker_intel_high")
	} else {
		s.metrics.incSignal("attacker_intel_medium")
	}
}

func (s *Server) incIntelWebhookOutcome(result string) {
	if s == nil || s.metrics == nil {
		return
	}
	s.metrics.incIntelWebhook(result)
}

func (s *Server) incDeceptionDelayShed() {
	s.stats.DeceptionDelayShed.Add(1)
	s.metrics.incDeception("delay_shed")
}

func (s *Server) incDripStreamShed() {
	s.stats.DripStreamsShed.Add(1)
	s.metrics.incDeception("drip_shed")
}

func (s *Server) incJA4Mutation(emitSignalMetric bool) {
	s.stats.JA4MutationDetections.Add(1)
	if emitSignalMetric {
		s.metrics.incSignal("ja4_mutation")
	}
}

func (s *Server) incShibbolethDisclosure() {
	s.stats.ShibbolethDisclosures.Add(1)
	s.metrics.incSignal("shibboleth_disclosure")
}

func (s *Server) incWatermarkCollision(rc *RequestContext) {
	rc.live.countHit(&rc.live.canaryReplays, &s.liveActivity.canaryReplaysPassed)
	s.stats.WatermarkCollisions.Add(1)
	s.metrics.incSignal("watermark_collision")
}

func (s *Server) incOversizedBody() {
	s.stats.OversizedBodies.Add(1)
	s.metrics.incSignal("oversized_body")
}

func (s *Server) incURLTooLong() {
	s.metrics.incSignal(urlTooLong)
}

func (s *Server) incUploadProbe() {
	s.metrics.incSignal("upload_probe")
}

func (s *Server) incSSRFProbe() {
	s.metrics.incSignal("ssrf_probe")
}

func (s *Server) addPatientZeroVoided(n int) {
	if n <= 0 {
		return
	}
	s.stats.PatientZeroVoided.Add(int64(n))
	s.metrics.addAction("patient_zero", "voided", float64(n))
}

func (s *Server) incCognitiveProbe() {
	s.stats.CognitiveProbes.Add(1)
	s.metrics.incDeception("cognitive_probe_issued")
}

func (s *Server) incCognitiveConfirmed() {
	s.stats.CognitiveConfirmed.Add(1)
	s.metrics.incDeception("cognitive_probe_confirmed")
}

func (s *Server) incAsyncConfirmation() {
	s.stats.AsyncConfirmations.Add(1)
	s.metrics.incAsyncEvalEvent("confirmation")
}

func (s *Server) incAsyncEvalEnforced() {
	s.stats.AsyncEnforcedConfirmations.Add(1)
	s.metrics.incAsyncEvalEvent("enforced")
}

func (s *Server) incAsyncEvalAdvisory() {
	s.stats.AsyncAdvisoryConfirmations.Add(1)
	s.metrics.incAsyncEvalEvent("advisory")
}

func (s *Server) incAsyncEvalBenign() {
	s.metrics.incAsyncEvalEvent("benign")
}

func (s *Server) incAsyncEvalAcknowledged() {
	s.metrics.incAsyncEvalEvent("acknowledged")
}

func (s *Server) incAsyncEvalError() {
	s.stats.AsyncEvalErrors.Add(1)
	s.metrics.incAsyncEvalEvent("error")
}

func (s *Server) addAsyncEvalRetries(n int) {
	if n <= 0 {
		return
	}
	s.stats.AsyncEvalRetries.Add(int64(n))
	s.metrics.addAsyncEvalEvent("retry", float64(n))
}

func (s *Server) incAsyncEvalFallback() {
	s.stats.AsyncEvalFallbacks.Add(1)
	s.metrics.incAsyncEvalEvent("fallback")
}

func (s *Server) observeAsyncEvalDuration(seconds float64) {
	s.metrics.asyncEvalDuration.Observe(seconds)
}

func (s *Server) incAsyncRateLimited() {
	s.stats.AsyncRateLimited.Add(1)
	s.metrics.incAsyncEvalEvent("rate_limited")
}

func (s *Server) incAsyncCircuitOpen() {
	s.stats.AsyncCircuitOpen.Add(1)
	s.metrics.incAsyncEvalEvent("circuit_open")
}

func (s *Server) addTokenWasterHop(estTokens int64) {
	s.stats.TokenWasterHops.Add(1)
	s.metrics.incDeception("token_waster")
	if estTokens > 0 {
		s.stats.EstimatedTokensBurned.Add(estTokens)
		s.metrics.estimatedTokensBurn.Add(float64(estTokens))
	}
}

func (s *Server) incShadowResponse() {
	s.stats.ShadowResponses.Add(1)
	s.metrics.incDeception("shadow_response")
}

func (s *Server) incShadowWrite() {
	s.stats.ShadowWrites.Add(1)
	s.metrics.incDeception("shadow_write")
}

// blockDecision answers with a plain 403 in ModeBlock and records who was blocked and why.
// ruleID names the rule or check, e.g. "watermark_collision"; when it is empty, reason does.
func (s *Server) blockDecision(rc *RequestContext, ruleID, reason string) Decision {
	ruleID = cmp.Or(ruleID, reason)
	if rc != nil {
		rc.BlockRouted = true
	}
	s.stats.BlockedResponses.Add(1)
	s.metrics.incAction("block", "enforced")

	s.logTelemetry(
		rc,
		actionBlock403,
		slog.String("defense.block_rule", sanitizeLogValue(ruleID, 128)),
		slog.String("defense.block_reason", sanitizeLogValue(reason, 256)),
	)

	var debugHdrs map[string]string
	if s.debugHeaders {
		debugHdrs = map[string]string{
			"x-defense-action":      actionBlock403,
			"x-defense-actor-class": string(rc.Actor.Class),
			"x-defense-rule-id":     sanitizeLogValue(ruleID, 128),
		}
	}

	return Decision{
		Kind: DecisionImmediate,
		ImmediateResponse: s.immediateResponse(
			typev3.StatusCode_Forbidden,
			"application/json; charset=utf-8",
			staticBlockJSON,
			map[string]string{"cache-control": "no-store"},
			debugHdrs,
		),
	}
}

// recordRequestDisposition records the terminal request disposition at most once per RequestContext
// and increments extproc_origin_mutations_prevented_total when a configured protected write is
// contained before reaching upstream.
func (s *Server) recordRequestDisposition(rc *RequestContext, immediate bool) {
	if s == nil || s.metrics == nil || rc == nil || rc.dispositionRecorded {
		return
	}
	rc.dispositionRecorded = true
	if !immediate {
		s.metrics.incDisposition("origin_pass")
		s.recordLiveOriginPass(rc)
		return
	}
	s.recordLiveContainedLocal(rc)
	switch {
	case rc.BlockRouted:
		s.metrics.incDisposition("contained_block")
	case rc.PhantomRouted:
		s.metrics.incDisposition("contained_phantom")
	case rc.ShadowRouted:
		s.metrics.incDisposition("contained_shadow")
	case rc.DeceptionResponse:
		s.metrics.incDisposition("contained_decoy")
	default:
		s.metrics.incDisposition("contained_reject")
	}
	// On graphql_mutations_only routes, IsProtected is provisional until the buffered body is
	// evaluated and positively classified as a GraphQL mutation; avoid counting header-phase
	// blocks on queries or unparsed bodies as prevented mutations.
	confirmedMutation := rc.IsProtected && rc.ProtectedRoute != "" &&
		(!rc.GraphQLMutationsOnly || (rc.BodyEvaluated && !rc.BodyOversized && rc.BodyParsed && classifyGraphQLBody(rc.BodyMap) == graphqlMutation))
	if confirmedMutation {
		s.metrics.incOriginMutationPrevented(rc.ProtectedRoute)
		s.recordLiveMutationPrevented()
	}
}

func (s *Server) incCDNFormProofMinted() {
	s.stats.CDNFormProofsMinted.Add(1)
	s.metrics.cdnFormProofMinted.Inc()
}

func (s *Server) incCDNFormProofChecked(method, route string) {
	s.stats.CDNFormProofsChecked.Add(1)
	s.metrics.incCDNFormProofChecked(method, route)
}

func (s *Server) incCDNFormProofVerified(method, route string) {
	s.stats.CDNFormProofsVerified.Add(1)
	s.metrics.incCDNFormProofVerified(method, route)
}

func (s *Server) incDecisionEnforced() {
	s.stats.DecisionsEnforced.Add(1)
	s.metrics.incAction("decision_bus", "enforced")
}

func (s *Server) incCELRuleMatch(action CELRuleAction) {
	s.stats.CELRuleMatches.Add(1)
	s.metrics.incAction("cel", string(action))
}

func (s *Server) incEntityGraphHold() {
	s.stats.EntityGraphHolds.Add(1)
	s.metrics.incAction("entity_graph", "hold")
}

func (s *Server) incEntityGraphEvalError() {
	s.stats.EntityGraphEvalErrors.Add(1)
	s.metrics.incAction("entity_graph", "eval_error")
}

func (s *Server) incEntityGraphMissingAccount() {
	s.stats.EntityGraphMissingAccount.Add(1)
	s.metrics.incAction("entity_graph", "missing_account")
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
		s.metrics.incSignal("ip_intel_known_swarm")
	case IPIntelCategoryAIProviderEgress:
		s.metrics.incSignal("ip_intel_ai_provider")
	case IPIntelCategoryProxy:
		s.metrics.incSignal("ip_intel_proxy")
	default:
		s.metrics.incSignal("ip_intel_custom")
	}
}

func (s *Server) incIPIntelSpoofedAIUA() {
	s.stats.IPIntelSpoofedAIUA.Add(1)
	s.metrics.incSignal("ip_intel_spoofed_ai_ua")
}

func (s *Server) incBehavioralSignal(signal string) {
	if s == nil || s.metrics == nil || signal == "" {
		return
	}
	s.metrics.incSignal(signal)
}

func (s *Server) incSeveralSignsAlert() {
	if s == nil {
		return
	}
	s.stats.SeveralSignsAlerts.Add(1)
	s.metrics.incSignal("several_signs")
}

func (s *Server) incJA4CampaignEscalation() {
	if s == nil {
		return
	}
	s.stats.JA4CampaignEscalations.Add(1)
	s.metrics.incAction("ja4_campaign", "escalated")
}

func (s *Server) incJA4CampaignRegularExemption() {
	if s == nil {
		return
	}
	s.stats.JA4CampaignRegularExemptions.Add(1)
	s.metrics.incAction("ja4_campaign", "regular_exempt")
}

func (s *Server) incJA4CampaignSkipped(reason string) {
	if s == nil {
		return
	}
	s.stats.JA4CampaignSkipped.Add(1)
	if reason == "" {
		reason = "unknown"
	}
	s.metrics.incAction("ja4_campaign", "skipped_"+reason)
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
		"crypto_puzzle_issued",
		"crypto_puzzle_probe",
		"crypto_puzzle_solved",
		"synthetic_auth_trap_hit",
		"synthetic_auth_token_minted",
		"synthetic_auth_read_hit",
		"synthetic_graphql_trap_hit",
		"synthetic_mcp_trap_hit",
		"synthetic_mcp_tool_custom",
		"synthetic_mcp_tool_benign",
		"synthetic_a2a_trap_hit",
		"synthetic_a2a_message_send",
		"synthetic_a2a_tasks_get",
		"synthetic_a2a_tasks_cancel",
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

// telemetryRuleID names what fired: the rule or decoy in the event's own attributes, else the
// CEL rule the request matched, else "". One field to read, whichever stage logged the line.
func telemetryRuleID(rc *RequestContext, extra []slog.Attr) string {
	id := ""
	for _, a := range extra {
		switch a.Key {
		case "cel.rule_id", "defense.decoy_id", "defense.canary_decoy", "defense.block_rule":
			id = cmp.Or(id, a.Value.String())
		}
	}

	return cmp.Or(id, rc.MatchedCELRuleID)
}

func (s *Server) logTelemetryAtLevel(level slog.Level, rc *RequestContext, action string, extra ...slog.Attr) {
	ruleID := telemetryRuleID(rc, extra)
	s.recordLiveTelemetryEvent(rc, action, ruleID, extra)
	if !s.logger.Enabled(context.Background(), level) {
		return
	}
	logPath := rc.Path
	if rc.EntityRoute != nil && rc.EntityRoute.routeTemplate != "" {
		logPath = rc.EntityRoute.routeTemplate
	} else if rc.ProtectedRoute != "" {
		logPath = rc.ProtectedRoute
	}
	host := normalizeHost(rc.Headers[":authority"])
	if host == "" {
		host = normalizeHost(rc.Headers["host"])
	}
	dims := s.AssessDimensions(rc)
	attrs := make([]slog.Attr, 0, 25+len(extra))
	attrs = append(attrs,
		slog.String("defense.schema_version", DefenseTelemetrySchemaVersion),
		slog.String("defense.policy", s.pol.Name),
		slog.String("defense.mode", string(rc.Mode)),
		slog.String("defense.session", rc.SessionHash),
		slog.String("http.host", sanitizeLogValue(host, 128)),
		slog.String("http.method", sanitizeLogValue(rc.Method, 16)),
		slog.String("http.path", sanitizeLogValue(logPath, 128)),
		slog.String("http.user_agent", sanitizeLogValue(rc.Headers["user-agent"], 128)),
		slog.String("defense.action", action),
		slog.String(ruleIDAttr, sanitizeLogValue(ruleID, 128)),
		slog.Bool("defense.is_decoy", isDecoyTelemetryEvent(rc, action, extra)),
		slog.String("defense.actor_class", string(rc.Actor.Class)),
		slog.Float64("defense.actor_confidence", rc.Actor.Confidence),
		slog.Any("defense.actor_evidence", rc.Actor.Evidence),
		slog.String("defense.disclosed_model", rc.Actor.DisclosedModel),
		slog.String("defense.disclosed_harness", rc.Actor.DisclosedHarness),
	)
	if rc.HeaderOrderFingerprint != "" {
		attrs = append(attrs, slog.String("http.header_order_fp", rc.HeaderOrderFingerprint))
	}
	if rc.WireUAMismatch != "" {
		attrs = append(attrs, slog.String("http.ua_mismatch", rc.WireUAMismatch))
	}
	if rc.BypassRewriteHeader != "" {
		attrs = append(attrs, slog.String("http.bypass_rewrite_header", rc.BypassRewriteHeader))
	}
	if rc.PoCVerifierType != "" {
		attrs = append(attrs, slog.String("defense.poc_verifier_type", rc.PoCVerifierType))
	}
	if rc.PayloadClusterID != "" {
		attrs = append(attrs,
			slog.String("defense.payload_cluster_id", rc.PayloadClusterID),
			slog.String("defense.payload_cluster_rule", rc.PayloadClusterRule),
		)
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
	if rc.LurePlacement != "" {
		hasLP := false
		for _, a := range extra {
			if a.Key == "defense.lure_placement" {
				hasLP = true
				break
			}
		}
		if !hasLP {
			attrs = append(attrs, slog.String("defense.lure_placement", rc.LurePlacement))
		}
	}
	if rc.KYAVerified {
		if rc.KYAKeyID != "" {
			attrs = append(attrs, slog.String("kya.key_id", sanitizeLogValue(rc.KYAKeyID, 256)))
		}
		if rc.KYAPrincipalHash != "" {
			attrs = append(attrs, slog.String("kya.principal_hash", rc.KYAPrincipalHash))
		}
		if rc.KYAScope != "" {
			attrs = append(attrs, slog.String("kya.scope", sanitizeLogValue(rc.KYAScope, 256)))
		}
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
	dims := s.AssessDimensions(rc)
	host := normalizeHost(rc.Headers[":authority"])
	if host == "" {
		host = normalizeHost(rc.Headers["host"])
	}
	attrs := make([]slog.Attr, 0, 25)
	attrs = append(attrs,
		slog.String("defense.schema_version", DefenseTelemetrySchemaVersion),
		slog.String("defense.policy", s.pol.Name),
		slog.String("defense.mode", string(rc.Mode)),
		slog.String("defense.session", rc.SessionHash),
		slog.String("http.host", sanitizeLogValue(host, 128)),
		slog.String("http.method", sanitizeLogValue(rc.Method, 16)),
		slog.String("http.path", sanitizeLogValue(ev.RouteTemplate, 128)),
		slog.String("defense.action", "entity_graph_hold"),
		slog.String(ruleIDAttr, sanitizeLogValue(reason, 128)),
		slog.Bool("defense.is_decoy", holdAction == EntityHoldShadow),
		slog.String("defense.decoy_id", ""),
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
	host := normalizeHost(rc.Headers[":authority"])
	if host == "" {
		host = normalizeHost(rc.Headers["host"])
	}
	auditRuleID := ""
	if rc.EntityHold {
		auditRuleID = rc.EntityHoldReason
	}
	attrs := make([]slog.Attr, 0, 40)
	attrs = append(attrs,
		slog.String("event", eventName),
		slog.String("defense.schema_version", DefenseTelemetrySchemaVersion),
		slog.String("defense.policy", s.pol.Name),
		slog.String("defense.mode", string(rc.Mode)),
		slog.String("defense.session", rc.SessionHash),
		slog.String("http.host", sanitizeLogValue(host, 128)),
		slog.Bool("defense.is_decoy", shadowRouted),
		slog.String("defense.decoy_id", ""),
		slog.String(ruleIDAttr, sanitizeLogValue(auditRuleID, 128)),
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
	if ev.KYAVerified {
		attrs = append(attrs, slog.Bool("kya.verified", true))
		if ev.KYAKeyID != "" {
			attrs = append(attrs, slog.String("kya.key_id", sanitizeLogValue(ev.KYAKeyID, 256)))
		}
		if ev.KYAPrincipal != "" {
			attrs = append(attrs, slog.String("kya.principal_hash", ev.KYAPrincipal))
		}
		if ev.KYAScope != "" {
			attrs = append(attrs, slog.String("kya.scope", sanitizeLogValue(ev.KYAScope, 256)))
		}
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
