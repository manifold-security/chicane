package processor

import (
	"net/http"
	"time"

	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
)

var staticEntityHoldJSON = []byte(`{"error":"transaction_held","message":"Transaction requires additional verification before settlement."}`)

// EntityGraphStage extracts pseudonymized business-action entities from declarative YAML route
// specs, evaluates Cedar hold policies prospectively on protected writes, commits confirmed 2xx
// (non-202) mutations in OnResponseHeaders, and emits zero-PII audit telemetry for offline
// Cedar counterfactual replay.
type EntityGraphStage struct{ srv *Server }

func (s *EntityGraphStage) Name() string { return "entity_graph" }

func (s *EntityGraphStage) headerNames() (holdHdr, reasonHdr, txHdr string) {
	prefix := s.srv.entityGraph.headerPrefix
	return prefix + "-hold", prefix + "-reason", prefix + "-tx"
}

func (s *EntityGraphStage) OnRequestHeaders(rc *RequestContext) Decision {
	if s.srv.entityGraph == nil {
		return Decision{Kind: DecisionContinue}
	}
	if rc != nil && rc.HeaderReceivedAt.IsZero() {
		rc.HeaderReceivedAt = s.srv.entityGraph.now()
	}
	var removeHdrs []string
	if s.srv.entityGraph.shouldStripHoldHeaders() {
		holdHdr, reasonHdr, txHdr := s.headerNames()
		removeHdrs = []string{holdHdr, reasonHdr, txHdr}
	}
	// For non-protected tracked actions that do not need body inspection, extract entities now.
	if rc.EntityRoute != nil && !rc.IsProtected && !rc.TrackedActionNeedsBody {
		rc.EntityEvent = s.extractEvent(rc, rc.EntityRoute)
	}
	if len(removeHdrs) > 0 {
		return Decision{Kind: DecisionContinue, RemoveHeaders: removeHdrs}
	}
	return Decision{Kind: DecisionContinue}
}

func (s *EntityGraphStage) OnRequestBody(rc *RequestContext) Decision {
	if s.srv.entityGraph == nil || rc.EntityRoute == nil {
		return Decision{Kind: DecisionContinue}
	}
	if rc.EntityEvent == nil {
		rc.EntityEvent = s.extractEvent(rc, rc.EntityRoute)
	}
	ev := rc.EntityEvent
	if ev == nil || !ev.IsProtected {
		return Decision{Kind: DecisionContinue}
	}

	ceiling := s.srv.entityGraph.effectiveActionCeiling(ev)
	enforcing := rc.Mode.RealRouteEnforcementEnabled() && ceiling != EntityHoldObserve

	// Fail closed on ambiguous/malformed/unparseable entity extraction for enforcing protected writes
	// so attackers cannot bypass Cedar holds via duplicate query/form keys or oversized/malformed bodies.
	// Unauthenticated probes that solely omit the configured account identity still fail closed,
	// but increment entity_graph_missing_account instead of entity_graph_eval_errors so SRE/on-call
	// error metrics stay focused on true parse/evaluation failures.
	if ev.ExtractionError != "" {
		if ev.MissingAccount && ev.ExtractionError == "account: missing required account" {
			s.srv.incEntityGraphMissingAccount()
			s.srv.logger.Debug(
				"entity graph protected write missing required account",
				"policy", s.srv.pol.Name,
				"http.method", sanitizeLogValue(rc.Method, 16),
				"http.route", sanitizeLogValue(ev.RouteTemplate, 128),
				"fail_open", !enforcing || s.srv.entityGraph.failOpenOnError,
			)
		} else {
			s.srv.incEntityGraphEvalError()
			s.srv.logger.Warn(
				"entity graph extraction error on protected write",
				"policy", s.srv.pol.Name,
				"http.method", sanitizeLogValue(rc.Method, 16),
				"http.route", sanitizeLogValue(ev.RouteTemplate, 128),
				"reason", sanitizeLogValue(ev.ExtractionError, 128),
				"fail_open", !enforcing || s.srv.entityGraph.failOpenOnError,
			)
		}
		if enforcing && !s.srv.entityGraph.failOpenOnError {
			return s.applyHoldDecision(rc, ev, ceiling, "entity_extraction_failed: "+ev.ExtractionError)
		}
	}

	held, holdAction, reason, err := s.srv.entityGraph.EvaluateHoldWithAction(ev)
	if err != nil {
		s.srv.incEntityGraphEvalError()
		s.srv.logger.Warn(
			"entity graph cedar evaluation error",
			"policy", s.srv.pol.Name,
			"http.method", sanitizeLogValue(rc.Method, 16),
			"http.route", sanitizeLogValue(ev.RouteTemplate, 128),
			"fail_open", !enforcing || s.srv.entityGraph.failOpenOnError,
			"err", err,
		)
		if enforcing && !s.srv.entityGraph.failOpenOnError &&
			(!held || holdActionRank(holdAction) < holdActionRank(ceiling)) {
			errReason := "cedar_evaluation_error"
			if held && reason != "" {
				errReason = reason + "; cedar_evaluation_error"
			}
			return s.applyHoldDecision(rc, ev, ceiling, errReason)
		}
	}
	if err == nil && ev.ExtractionError == "" {
		s.srv.scoreWrite(rc)
	}
	if !held {
		return Decision{Kind: DecisionContinue}
	}

	return s.applyHoldDecision(rc, ev, holdAction, reason)
}

func (s *EntityGraphStage) applyHoldDecision(
	rc *RequestContext,
	ev *EntityEvent,
	effectiveAction EntityHoldAction,
	reason string,
) Decision {
	ceiling := s.srv.entityGraph.effectiveActionCeiling(ev)
	effectiveAction = capHoldAction(effectiveAction, ceiling)
	if !rc.Mode.RealRouteEnforcementEnabled() || ceiling == EntityHoldObserve || effectiveAction == "" {
		effectiveAction = EntityHoldObserve
	}
	if effectiveAction == EntityHoldHeader && rc.DisallowBodyHeaderMutation {
		evRoute := ""
		if ev != nil {
			evRoute = ev.RouteTemplate
		}
		switch {
		case s.srv.entityGraph.failOpenOnError:
			effectiveAction = EntityHoldObserve
			s.srv.logger.Warn(
				"entity graph header hold degraded to observe on HTTP/2 trailers",
				"policy", s.srv.pol.Name,
				"http.method", sanitizeLogValue(rc.Method, 16),
				"http.route", sanitizeLogValue(evRoute, 128),
			)
		case rc.Mode == ModeShadow && ceiling == EntityHoldShadow:
			effectiveAction = EntityHoldShadow
		default:
			effectiveAction = EntityHoldBlock
		}
	}
	if effectiveAction == EntityHoldShadow && rc.Mode != ModeShadow {
		effectiveAction = EntityHoldBlock
	}
	rc.EntityHold = true
	rc.EntityHoldAction = effectiveAction
	rc.EntityHoldReason = reason
	s.srv.incEntityGraphHold()
	s.srv.logEntityHold(rc, ev, effectiveAction, reason)

	// ModeObserve or @action("observe") never blocks or alters upstream semantics.
	if effectiveAction == EntityHoldObserve {
		return Decision{Kind: DecisionContinue}
	}

	switch effectiveAction {
	case EntityHoldHeader:
		holdHdr, reasonHdr, txHdr := s.headerNames()
		return Decision{
			Kind: DecisionContinue,
			HeaderMutation: map[string]string{
				holdHdr:   "true",
				reasonHdr: sanitizeLogValue(reason, 256),
				txHdr:     ev.TransactionID,
			},
		}
	case EntityHoldShadow:
		rc.EntityHoldBlocked = true
		s.srv.entityGraph.ReleaseInflight(ev)
		s.srv.incShadowResponse()
		return Decision{
			Kind:              DecisionImmediate,
			ImmediateResponse: s.srv.shadowWriteResponseForRequest(rc, rc.BodyMap, "entity_graph_hold"),
		}
	case EntityHoldBlock:
		rc.EntityHoldBlocked = true
		s.srv.entityGraph.ReleaseInflight(ev)
		statusCode := s.srv.entityGraph.holdStatus
		body := staticEntityHoldJSON
		contentType := "application/json"
		var extraHdrs map[string]string
		if rc.Mode == ModeBlock {
			statusCode = http.StatusForbidden
			body = staticModeBlockJSON
			contentType = "application/json; charset=utf-8"
			extraHdrs = map[string]string{"cache-control": "no-store"}
			s.srv.recordBlock403MetricsAndIntel(rc, "entity_graph_hold:"+reason, reason)
		} else {
			s.srv.incBlockedResponse(statusCode)
		}
		var dbgHdrs map[string]string
		if s.srv.debugHeaders {
			dims := s.srv.AssessDimensions(rc)
			dbgHdrs = map[string]string{
				"x-defense-action":                 "entity_graph_hold",
				"x-defense-entity-reason":          sanitizeLogValue(reason, 256),
				"x-defense-actor-class":            string(rc.Actor.Class),
				"x-defense-dim-automation":         string(dims.AutomationLikelihood),
				"x-defense-dim-ai-attribution":     string(dims.AIAttribution),
				"x-defense-dim-authz-confidence":   string(dims.AuthorizationConfidence),
				"x-defense-dim-business-impact":    string(dims.BusinessImpact),
				"x-defense-dim-campaign-linkage":   string(dims.CampaignLinkage),
				"x-defense-dim-recommended-action": string(dims.RecommendedAction),
			}
		}
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				envoyStatusCode(statusCode),
				contentType,
				body,
				extraHdrs,
				dbgHdrs,
			),
		}
	default:
		return Decision{Kind: DecisionContinue}
	}
}

func completed2xx(statusCode int) bool {
	return statusCode >= 200 && statusCode < 300 && statusCode != http.StatusAccepted
}

func (rc *RequestContext) mutationStaged() bool {
	return rc.UpstreamMutationStaged || (rc.EntityHold && rc.EntityHoldAction != EntityHoldObserve)
}

// OnResponseStatus commits completed 2xx (non-202) mutations to the rolling entity graph (releasing
// or promoting any in-flight reservation) and emits pseudonymized audit telemetry for offline
// Cedar counterfactual replay.
func (s *EntityGraphStage) OnResponseStatus(rc *RequestContext, statusCode int) {
	if s.srv.entityGraph == nil || rc == nil || rc.EntityRoute == nil {
		return
	}
	if rc.EntityEvent == nil {
		rc.EntityEvent = s.extractEvent(rc, rc.EntityRoute)
	}
	ev := rc.EntityEvent
	if ev == nil {
		return
	}
	if completed2xx(statusCode) && !rc.EntityHoldBlocked {
		ev.StagedUnconfirmed = rc.mutationStaged()
		s.srv.entityGraph.RecordConfirmed(ev)
	} else {
		s.srv.entityGraph.ReleaseInflight(ev)
	}
	// Preserve the exact SchemaRepair boolean evaluated by Cedar for entity_graph_audit parity;
	// update session/Redis confirmation state only for subsequent requests.
	if rc.IsProtected && !rc.EntityHoldBlocked && rc.SessionCookieBound && rc.Shard != nil && rc.Telemetry != nil {
		now := s.srv.entityGraph.now()
		reqAt := rc.HeaderReceivedAt
		if reqAt.IsZero() {
			reqAt = now
		}
		var sync4xx bool
		var clear4xx bool
		var syncConfirmed bool
		var confirmedExp time.Time
		rc.Shard.mu.Lock()
		switch {
		case statusCode == http.StatusBadRequest || statusCode == http.StatusUnprocessableEntity:
			if now.After(rc.Telemetry.lastProtected4xxAt) {
				rc.Telemetry.lastProtected4xxRoute = ev.RouteTemplate
				rc.Telemetry.lastProtected4xxAt = now
			}
			sync4xx = true
		case completed2xx(statusCode) && !ev.StagedUnconfirmed:
			// Only confirm schema repair and consume the 4xx marker when the 2xx mutation is
			// committed (neither enforced edge-held nor upstream-staged).
			if rc.SchemaRepairCandidate {
				confirmedExp = now.Add(sessionTTL)
				rc.Telemetry.SchemaRepairConfirmed = true
				if confirmedExp.After(rc.Telemetry.SchemaRepairExpiresAt) {
					rc.Telemetry.SchemaRepairExpiresAt = confirmedExp
				}
				rc.SchemaRepair = true
				syncConfirmed = true
			}
			if (!rc.Matched4xxAt.IsZero() && rc.Telemetry.lastProtected4xxAt.Equal(rc.Matched4xxAt)) ||
				(!rc.Telemetry.lastProtected4xxAt.IsZero() && !rc.Telemetry.lastProtected4xxAt.After(reqAt)) {
				rc.Telemetry.lastProtected4xxRoute = ""
				rc.Telemetry.lastProtected4xxAt = time.Time{}
			}
			if reqAt.After(rc.Telemetry.lastProtectedClearedAt) {
				rc.Telemetry.lastProtectedClearedAt = reqAt
			}
			clear4xx = true
		}
		rc.Shard.mu.Unlock()
		if sync4xx {
			s.srv.markSchemaRepair4xx(rc.SessionHash, ev.RouteTemplate, now)
		}
		if clear4xx {
			// Best-effort async max-unix clear keeps Valkey RTT off every committed 2xx response path
			// (matching the form-render path in grpc_adapter.go; saturation increments redis_dropped_writes).
			s.srv.clearSchemaRepair4xxAtAsync(rc.SessionHash, reqAt)
		}
		if syncConfirmed {
			s.srv.markSchemaRepairConfirmed(rc.SessionHash, confirmedExp)
		}
	}
	// Suppress empty audit logs for extractor-free read-only GET/HEAD tracked routes (e.g.
	// public catalog GET /api/skills) while keeping those routes indexed for precedence and header stages.
	suppressReadOnlyAudit := !rc.IsProtected &&
		(rc.Method == http.MethodGet || rc.Method == http.MethodHead) &&
		rc.EntityRoute.extract == nil
	if s.srv.entityGraph.emitAuditLogs && !suppressReadOnlyAudit {
		ev.ReconTainted = ev.ReconTainted || rc.HasSessionConfirmedReconTaint()
		ev.CanaryIPTainted = ev.CanaryIPTainted || rc.HasEnforcedCanaryIPTaint()
		if int64(rc.SwarmSessionCount) > ev.SwarmSessions {
			ev.SwarmSessions = int64(rc.SwarmSessionCount)
		}
		obsMs := max(s.srv.entityGraph.nowMs(), ev.TimestampMs)
		ev.SwarmElevated = ev.SwarmElevated || rc.EffectiveSwarmElevated(obsMs)
		s.srv.logEntityAudit(rc, ev, statusCode, obsMs)
	}
}

// AuditShadowWrite emits zero-PII entity-graph audit telemetry for writes intercepted by
// ShadowRouterStage without mutating the live entity graph (preventing shadowed sessions
// from poisoning real victim accounts) and under a distinct event name ("entity_graph_shadow_audit")
// so offline counterfactual replay does not confuse shadow receipts with real origin mutations.
func (s *EntityGraphStage) AuditShadowWrite(rc *RequestContext, statusCode int) {
	if s.srv.entityGraph == nil || !s.srv.entityGraph.emitAuditLogs || rc == nil || rc.EntityRoute == nil || rc.EntityShadowAudited {
		return
	}
	rc.EntityShadowAudited = true
	if rc.EntityEvent == nil {
		rc.EntityEvent = s.extractEvent(rc, rc.EntityRoute)
	}
	ev := rc.EntityEvent
	if ev == nil {
		return
	}
	ev.GraphIndexed = false
	ev.ReconTainted = ev.ReconTainted || rc.HasSessionConfirmedReconTaint()
	ev.CanaryIPTainted = ev.CanaryIPTainted || rc.HasEnforcedCanaryIPTaint()
	if int64(rc.SwarmSessionCount) > ev.SwarmSessions {
		ev.SwarmSessions = int64(rc.SwarmSessionCount)
	}
	obsMs := max(s.srv.entityGraph.nowMs(), ev.TimestampMs)
	ev.SwarmElevated = ev.SwarmElevated || rc.EffectiveSwarmElevated(obsMs)
	s.srv.logEntityShadowAudit(rc, ev, statusCode, obsMs)
}

// ReleaseStreamInflight releases any unconfirmed in-flight reservation if a stream or upstream
// connection aborts before ResponseHeaders arrives.
func (s *Server) ReleaseStreamInflight(rc *RequestContext) {
	if s == nil || s.entityGraph == nil || rc == nil || rc.EntityEvent == nil {
		return
	}
	s.entityGraph.ReleaseInflight(rc.EntityEvent)
}

func (s *EntityGraphStage) extractEvent(rc *RequestContext, route *entityRouteConfig) *EntityEvent {
	// Refresh session-scoped ReconConfirmed and adaptive 4xx->write SchemaRepair state under the shard
	// lock so concurrent session updates while the protected body was buffering are visible to Cedar.
	now := s.srv.entityGraph.now()
	reqAt := rc.HeaderReceivedAt
	if reqAt.IsZero() {
		reqAt = now
	}
	if rc.Shard != nil && rc.Telemetry != nil {
		var localFormExp time.Time
		rc.Shard.mu.Lock()
		rc.ReconConfirmed = rc.ReconConfirmed || rc.Telemetry.ReconConfirmed
		if rc.SessionCookieBound && rc.Telemetry.SchemaRepairConfirmed {
			if rc.Telemetry.SchemaRepairExpiresAt.IsZero() || reqAt.Before(rc.Telemetry.SchemaRepairExpiresAt) {
				rc.SchemaRepair = true
			} else {
				rc.Telemetry.SchemaRepairConfirmed = false
				rc.Telemetry.SchemaRepairExpiresAt = time.Time{}
			}
		}
		localFormExp = rc.Telemetry.FormExpiresAt
		rc.Shard.mu.Unlock()

		if route.isProtected && rc.SessionCookieBound && !rc.SchemaRepair && !rc.ShadowRouted {
			hasForm := rc.FormRendered || (!localFormExp.IsZero() && reqAt.Before(localFormExp))
			if !hasForm && s.srv.verifyCDNFormProof(rc, reqAt) {
				hasForm = true
				rc.FormRendered = true
			}
			var rSnap redisSchemaRepairSnapshot
			if s.srv.redis.Enabled() {
				rSnap = s.srv.schemaRepairSnapshotFromRedis(rc.SessionHash, reqAt)
			}
			if rSnap.confirmedOK {
				rc.Shard.mu.Lock()
				rc.Telemetry.SchemaRepairConfirmed = true
				if rSnap.confirmedExp.After(rc.Telemetry.SchemaRepairExpiresAt) {
					rc.Telemetry.SchemaRepairExpiresAt = rSnap.confirmedExp
				}
				rc.Shard.mu.Unlock()
				rc.SchemaRepair = true
			} else {
				if !hasForm && rSnap.formOK {
					hasForm = true
					rc.FormRendered = true
				}
				if !hasForm {
					rc.Shard.mu.Lock()
					chosenRoute := rc.Telemetry.lastProtected4xxRoute
					chosenAt := rc.Telemetry.lastProtected4xxAt
					maxClr := rc.Telemetry.lastProtectedClearedAt
					rc.Shard.mu.Unlock()
					if rSnap.clrAt.After(maxClr) {
						maxClr = rSnap.clrAt
					}
					if rSnap.errOK && rSnap.errAt.After(chosenAt) {
						chosenRoute = rSnap.errRoute
						chosenAt = rSnap.errAt
					}
					if !chosenAt.IsZero() && (maxClr.IsZero() || chosenAt.After(maxClr)) && chosenRoute == route.routeTemplate {
						delta := reqAt.Sub(chosenAt)
						if delta >= time.Second && delta <= 30*time.Second {
							rc.SchemaRepairCandidate = true
							rc.Matched4xxAt = chosenAt
						}
					}
				}
			}
		}
	}
	nowMs := now.UnixMilli()
	ev := &EntityEvent{
		Action:                    route.action,
		RouteTemplate:             route.routeTemplate,
		IsProtected:               route.isProtected,
		TimestampMs:               nowMs,
		Session:                   rc.SessionHash,
		ReconTainted:              rc.HasSessionConfirmedReconTaint(),
		CanaryIPTainted:           rc.HasEnforcedCanaryIPTaint(),
		SwarmSessions:             int64(rc.SwarmSessionCount),
		SwarmElevated:             rc.EffectiveSwarmElevated(nowMs),
		IPIntelKnownSwarm:         rc.IPIntelKnownSwarm,
		IPIntelVerifiedAIProvider: rc.IPIntelVerifiedAIProvider,
		IPIntelCategory:           string(rc.IPIntelCategory),
		IPIntelGroup:              rc.IPIntelGroup,
		IPIntelNonSwarmCategory:   string(rc.IPIntelNonSwarmCategory),
		IPIntelNonSwarmGroup:      rc.IPIntelNonSwarmGroup,
		SchemaRepair:              rc.HasSessionConfirmedSchemaRepair(),
	}
	setErr := func(field, reason string) {
		if reason != "" && ev.ExtractionError == "" {
			ev.ExtractionError = field + ": " + reason
		}
	}
	spec := route.extract
	if spec != nil {
		if spec.account != nil {
			ev.AccountConfigured = true
			if raw, errReason := extractRawEntity(spec.account, rc); errReason != "" {
				setErr("account", errReason)
			} else if raw != "" {
				ev.Account = s.srv.pseudonymizeEntity("account", raw)
			} else if ev.IsProtected {
				ev.MissingAccount = true
			}
		}
		if raw, errReason := extractRawEntity(spec.destination, rc); errReason != "" {
			setErr("destination", errReason)
		} else if raw != "" {
			ev.Destination = s.srv.pseudonymizeEntity("destination", raw)
			ev.DestinationExclusive = spec.destination.exclusivity == EntityExclusivityExclusive
		}
		if raw, errReason := extractRawEntity(spec.credential, rc); errReason != "" {
			setErr("credential", errReason)
		} else if raw != "" {
			ev.Credential = s.srv.pseudonymizeEntity("credential", raw)
			ev.CredentialExclusive = spec.credential.exclusivity == EntityExclusivityExclusive
		}
		if raw, errReason := extractRawEntity(spec.resource, rc); errReason != "" {
			setErr("resource", errReason)
		} else if raw != "" {
			ev.Resource = s.srv.pseudonymizeEntity("resource", raw)
			ev.ResourceExclusive = spec.resource.exclusivity == EntityExclusivityExclusive
		}
		if raw, errReason := extractRawEntity(spec.transactionID, rc); errReason != "" {
			setErr("transaction_id", errReason)
		} else if raw != "" {
			ev.TransactionID = s.srv.pseudonymizeEntity("tx", raw)
			ev.TransactionIDExtracted = true
		}
		if spec.slsaVerified != nil {
			val, present, errReason := extractBoolValue(spec.slsaVerified, rc)
			if errReason != "" {
				setErr("slsa_verified", errReason)
			} else {
				ev.SLSAVerified = val
				ev.SLSAPresent = present
			}
		}
		if spec.ciTrusted != nil {
			val, present, errReason := extractBoolValue(spec.ciTrusted, rc)
			if errReason != "" {
				setErr("ci_trusted", errReason)
			} else {
				ev.CITrusted = val
				ev.CIPresent = present
			}
		}
		if s.srv.pol.EntityGraph.TrustedIngress &&
			spec.slsaVerified != nil && spec.ciTrusted != nil &&
			spec.slsaVerified.from != "json" && spec.ciTrusted.from != "json" {
			ev.ProvenanceTrusted = true
		}
		if ev.MissingAccount && ev.ExtractionError == "" {
			setErr("account", "missing required account")
		}
	}
	if ev.IsProtected && ev.TransactionID == "" {
		ev.TransactionID = s.srv.entityGraph.nextTxID()
	}
	return ev
}

func (s *Server) pseudonymizeEntity(kind, raw string) string {
	return s.hmacTag("ent:"+kind, raw)[:24]
}

func envoyStatusCode(code int) typev3.StatusCode {
	switch code {
	case http.StatusConflict:
		return typev3.StatusCode_Conflict
	case http.StatusUnprocessableEntity:
		return typev3.StatusCode_UnprocessableEntity
	case http.StatusTooManyRequests:
		return typev3.StatusCode_TooManyRequests
	default:
		return typev3.StatusCode_Forbidden
	}
}
