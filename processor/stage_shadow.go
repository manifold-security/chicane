package processor

import (
	"net/http"
	"strconv"
	"strings"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
)

// ShadowRouterStage selectively intercepts shadowed sessions and active shadow decisions on
// protected write and stateful_shadow_crud routes without leaking real mutations to the origin.
type ShadowRouterStage struct{ srv *Server }

func (s *ShadowRouterStage) Name() string { return "shadow_router" }

func (s *ShadowRouterStage) recordShadowDecoyHit(path string) {
	if cfg, ok := s.srv.shadowPaths[path]; ok {
		s.srv.recordDecoyHit(cfg.decoyID)
	}
}

func (s *ShadowRouterStage) auditShadowDecision(rc *RequestContext, resp *extprocv3.ProcessingResponse) {
	if s.srv.entityGraphStage == nil || rc == nil || rc.EntityRoute == nil || resp == nil {
		return
	}
	s.srv.entityGraphStage.AuditShadowWrite(rc, int(resp.GetImmediateResponse().GetStatus().GetCode()))
}

func isShadowWriteMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func (s *ShadowRouterStage) OnRequestHeaders(rc *RequestContext) Decision {
	// Check local immutable route map BEFORE isShadowed() so ~95% of traffic avoids global cache locks
	// and synchronous Redis GET round-trips. Also defer when KYA body verification is pending.
	scannerExemptHdr := rc.ScannerAllowlisted && !rc.HasEnforcingActiveDecision() && !rc.CanaryReplayObserved && !rc.CanaryReplayEnforced
	if (rc.Mode != ModeShadow && rc.Mode != ModeBlock) || rc.KYABodySHA256 != "" || scannerExemptHdr || !s.srv.isShadowableRoute(rc.Path, rc.IsProtected) || (!s.srv.isShadowed(rc.SessionHash) && !rc.DecisionRequiresShadow()) {
		return Decision{Kind: DecisionContinue}
	}
	if rc.Method == http.MethodGet || rc.Method == http.MethodHead {
		if !s.srv.allowsShadowGetReadback(rc.Path) {
			return Decision{Kind: DecisionContinue}
		}
		if rc.Mode == ModeBlock {
			return Decision{
				Kind:              DecisionImmediate,
				ImmediateResponse: s.srv.buildBlock403Response(rc, "block_403", rc.MatchedCELRuleID, "shadow_readback_blocked"),
			}
		}
		rc.ShadowRouted = true
		rc.DeceptionResponse = true
		s.srv.incShadowResponse()
		s.recordShadowDecoyHit(rc.Path)
		s.srv.recordActorClass(rc.Actor.Class)
		if rc.Method == http.MethodHead {
			s.srv.logTelemetry(rc, "shadow_head_readback")
			return Decision{
				Kind:              DecisionImmediate,
				ImmediateResponse: s.srv.shadowHeadResponseForRequest(rc),
			}
		}
		s.srv.logTelemetry(rc, "shadow_get_readback")
		return Decision{
			Kind:              DecisionImmediate,
			ImmediateResponse: s.srv.shadowReadResponseForRequest(rc),
		}
	}
	if !rc.IsProtected && !isShadowWriteMethod(rc.Method) {
		return Decision{Kind: DecisionContinue}
	}
	// When a stateful_shadow_crud decoy declares explicit write_methods (e.g. [POST]), reject
	// unsupported write verbs (PUT/PATCH/DELETE) fail-closed with 405 Method Not Allowed so
	// shadowed sessions neither receive fake 200 receipts nor leak writes to the origin.
	if allowHdr, rejected := s.srv.shadowWriteMethodRejected(rc.Path, rc.Method); rejected {
		if rc.Mode == ModeBlock {
			return Decision{
				Kind:              DecisionImmediate,
				ImmediateResponse: s.srv.buildBlock403Response(rc, "block_403", rc.MatchedCELRuleID, "shadow_method_blocked"),
			}
		}
		rc.ShadowRouted = true
		rc.DeceptionResponse = true
		s.srv.incShadowResponse()
		s.recordShadowDecoyHit(rc.Path)
		s.srv.recordActorClass(rc.Actor.Class)
		s.srv.logTelemetry(rc, "shadow_method_not_allowed")
		var dbgHdrs map[string]string
		if s.srv.debugHeaders {
			dbgHdrs = map[string]string{
				"x-defense-action":      "shadow_method_not_allowed",
				"x-defense-actor-class": string(rc.Actor.Class),
			}
		}
		resp := s.srv.immediateResponse(
			typev3.StatusCode_MethodNotAllowed,
			"application/json; charset=utf-8",
			staticCanaryMethodNotAllowedJSON,
			map[string]string{"allow": allowHdr},
			dbgHdrs,
		)
		s.auditShadowDecision(rc, resp)
		return Decision{
			Kind:              DecisionImmediate,
			ImmediateResponse: resp,
		}
	}
	if !rc.EndOfStream && (rc.IsProtected || !s.srv.isHeadersOnlyShadowRoute(rc.Path)) {
		if rawCL := strings.TrimSpace(rc.Headers["content-length"]); rawCL != "" {
			if cl, err := strconv.ParseInt(rawCL, 10, 64); err == nil && cl > maxInspectBodyBytes {
				rc.ShadowRouted = true
				s.srv.incOversizedBody()
				s.srv.logTelemetry(rc, "oversized_shadow_body")
				var dbgHdrs map[string]string
				if s.srv.debugHeaders {
					dbgHdrs = map[string]string{
						"x-defense-action":      "oversized_body_rejected",
						"x-defense-actor-class": string(rc.Actor.Class),
					}
				}
				resp := s.srv.immediateResponse(typev3.StatusCode_PayloadTooLarge, "application/json", staticPayloadTooLargeJSON, nil, dbgHdrs)
				s.auditShadowDecision(rc, resp)
				return Decision{
					Kind:              DecisionImmediate,
					ImmediateResponse: resp,
				}
			}
		}
		rc.ShadowBodyPending = true
		return Decision{Kind: DecisionContinue}
	}
	if rc.Mode == ModeBlock {
		return Decision{
			Kind:              DecisionImmediate,
			ImmediateResponse: s.srv.buildBlock403Response(rc, "block_403", rc.MatchedCELRuleID, "shadow_header_write_blocked"),
		}
	}
	rc.ShadowRouted = true
	rc.DeceptionResponse = true
	s.srv.incShadowResponse()
	s.recordShadowDecoyHit(rc.Path)
	s.srv.recordActorClass(rc.Actor.Class)
	s.srv.logTelemetry(rc, "shadow_header_write")
	resp := s.srv.shadowWriteResponseForRequest(rc, nil, "extproc_session_shadowed")
	return Decision{
		Kind:              DecisionImmediate,
		ImmediateResponse: resp,
	}
}

func (s *ShadowRouterStage) OnRequestBody(rc *RequestContext) Decision {
	scannerExemptBody := rc.ScannerAllowlisted && !rc.HasEnforcingActiveDecision() && !rc.CanaryReplayObserved && !rc.CanaryReplayEnforced
	if (rc.Mode != ModeShadow && rc.Mode != ModeBlock) || scannerExemptBody || (!rc.IsProtected && !isShadowWriteMethod(rc.Method)) {
		return Decision{Kind: DecisionContinue}
	}
	if (rc.Method == http.MethodGet || rc.Method == http.MethodHead) && !s.srv.allowsShadowGetReadback(rc.Path) {
		return Decision{Kind: DecisionContinue}
	}
	// Preserve header-phase shadow selection across the body callback even if the bounded local
	// shadow marker is evicted mid-upload; still allow live shadow lookup for protected writes
	// that were not already selected on headers (e.g. KYA fallback or concurrent confirmation).
	selected := rc.ShadowBodyPending || (rc.IsProtected && (s.srv.isShadowed(rc.SessionHash) || rc.DecisionRequiresShadow()))
	if !selected {
		return Decision{Kind: DecisionContinue}
	}
	// Protected writes defer oversized/too-many-keys/duplicate-key/too-deep payloads to
	// WatermarkStage for consistent 413/422 fail-closed handling without clobbering shadow state.
	// Routes configured for application/x-www-form-urlencoded handle percent-decoding directly in
	// shadowWriteResponseCore for origin parity (e.g. Python parse_qs lenient literal '%' with
	// strict UTF-8 rejection); all other routes preserve fail-closed BodyMalformedForm rejection.
	formParityRoute := s.srv.shadowRouteAllowsForm(rc.Path)
	if rc.IsProtected && (rc.BodyOversized || rc.BodyTooManyKeys || rc.BodyDuplicateKey || rc.BodyTooDeep || (rc.BodyMalformedForm && !formParityRoute)) {
		rc.ShadowBodyPending = true
		return Decision{Kind: DecisionContinue}
	}
	// Non-protected stateful_shadow_crud routes enforce the same body limits before writing shadow state.
	if rc.BodyOversized {
		rc.ShadowRouted = true
		s.srv.incOversizedBody()
		s.srv.logTelemetry(rc, "oversized_shadow_body")
		var dbgHdrs map[string]string
		if s.srv.debugHeaders {
			dbgHdrs = map[string]string{
				"x-defense-action":      "oversized_body_rejected",
				"x-defense-actor-class": string(rc.Actor.Class),
			}
		}
		resp := s.srv.immediateResponse(typev3.StatusCode_PayloadTooLarge, "application/json", staticPayloadTooLargeJSON, nil, dbgHdrs)
		s.auditShadowDecision(rc, resp)
		return Decision{
			Kind:              DecisionImmediate,
			ImmediateResponse: resp,
		}
	}
	if rc.BodyTooManyKeys {
		rc.ShadowRouted = true
		s.srv.logTelemetry(rc, "too_many_body_fields")
		var dbgHdrs map[string]string
		if s.srv.debugHeaders {
			dbgHdrs = map[string]string{
				"x-defense-action":      "too_many_fields_rejected",
				"x-defense-actor-class": string(rc.Actor.Class),
			}
		}
		resp := s.srv.immediateResponse(typev3.StatusCode_UnprocessableEntity, "application/json", staticTooManyFieldsJSON, nil, dbgHdrs)
		s.auditShadowDecision(rc, resp)
		return Decision{
			Kind:              DecisionImmediate,
			ImmediateResponse: resp,
		}
	}
	if rc.BodyDuplicateKey || rc.BodyTooDeep || (rc.BodyMalformedForm && !formParityRoute) {
		rc.ShadowRouted = true
		action := "duplicate_json_key"
		errPayload := staticInvalidJSONJSON
		if rc.BodyTooDeep {
			action = "json_depth_exceeded"
		} else if rc.BodyMalformedForm && !formParityRoute {
			action = "malformed_form_encoding"
			errPayload = staticInvalidFormJSON
		}
		s.srv.logTelemetry(rc, action)
		var dbgHdrs map[string]string
		if s.srv.debugHeaders {
			dbgHdrs = map[string]string{
				"x-defense-action":      action,
				"x-defense-actor-class": string(rc.Actor.Class),
			}
		}
		resp := s.srv.immediateResponse(typev3.StatusCode_UnprocessableEntity, "application/json", errPayload, nil, dbgHdrs)
		s.auditShadowDecision(rc, resp)
		return Decision{
			Kind:              DecisionImmediate,
			ImmediateResponse: resp,
		}
	}
	if rc.Mode == ModeBlock {
		return Decision{
			Kind:              DecisionImmediate,
			ImmediateResponse: s.srv.buildBlock403Response(rc, "block_403", rc.MatchedCELRuleID, "shadow_post_write_blocked"),
		}
	}
	rc.ShadowRouted = true
	rc.DeceptionResponse = true
	s.srv.incShadowResponse()
	s.recordShadowDecoyHit(rc.Path)
	s.srv.logTelemetry(rc, "shadow_post_write")
	resp := s.srv.shadowWriteResponseForRequest(rc, rc.BodyMap, "extproc_session_shadowed")
	return Decision{
		Kind:              DecisionImmediate,
		ImmediateResponse: resp,
	}
}
