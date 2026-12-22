package processor

import (
	"encoding/json"
	"log/slog"

	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
)

var (
	staticPayloadTooLargeJSON = []byte(`{"error":"payload_too_large","message":"Request payload exceeds maximum allowed size."}`)
	staticTooManyFieldsJSON   = []byte(`{"error":"too_many_fields","message":"Request payload contains too many fields."}`)
	staticInvalidJSONJSON     = []byte(`{"error":"invalid_json_payload","message":"Invalid JSON request payload."}`)
	staticInvalidFormJSON     = []byte(`{"error":"invalid_form_payload","message":"Malformed URL-encoded form payload."}`)
	staticInvalidSchemaJSON   = []byte(`{"error":"invalid_field_schema","message":"Invalid or unexpected fields in request payload."}`)
)

// WatermarkStage enforces cross-session polymorphic schema watermarking, 64 KiB body caps,
// and retroactive Patient-Zero voiding when swarm watermark bleed is detected.
type WatermarkStage struct{ srv *Server }

func (s *WatermarkStage) Name() string { return "polymorphic_watermark" }

func (s *WatermarkStage) auditShadowRejection(rc *RequestContext, statusCode int) {
	if s.srv.entityGraphStage == nil || s.srv.entityGraph == nil || !s.srv.entityGraph.emitAuditLogs || rc == nil || rc.EntityRoute == nil || rc.Mode != ModeShadow {
		return
	}
	if rc.ShadowBodyPending || rc.ShadowRouted || rc.DecisionRequiresShadow() {
		rc.ShadowRouted = true
		s.srv.entityGraphStage.AuditShadowWrite(rc, statusCode)
	}
}

func (s *WatermarkStage) OnRequestBody(rc *RequestContext) Decision {
	if !rc.IsProtected {
		return Decision{Kind: DecisionContinue}
	}
	// Oversized (>64KB) protected write payloads:
	// - ModeObserve: passive counter + log only (never mutates session telemetry).
	// - ModeChallenge / ModeShadow: fail closed with 413 Payload Too Large so padding past
	//   the JSON decode cap cannot disable watermark detection, without silently shadowing
	//   a legitimate large payload for 30+ sliding minutes.
	if rc.BodyOversized {
		s.srv.incOversizedBody()
		s.srv.logTelemetry(rc, "oversized_protected_body")
		if !rc.Mode.RealRouteEnforcementEnabled() {
			return Decision{Kind: DecisionContinue}
		}
		var dbgHdrs map[string]string
		if s.srv.debugHeaders {
			dbgHdrs = map[string]string{
				"x-defense-action":      "oversized_body_rejected",
				"x-defense-actor-class": string(rc.Actor.Class),
			}
		}
		s.auditShadowRejection(rc, int(typev3.StatusCode_PayloadTooLarge))
		return Decision{
			Kind:              DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(typev3.StatusCode_PayloadTooLarge, "application/json", staticPayloadTooLargeJSON, nil, dbgHdrs),
		}
	}
	if rc.BodyTooManyKeys {
		s.srv.logTelemetry(rc, "too_many_body_fields")
		if !rc.Mode.RealRouteEnforcementEnabled() {
			return Decision{Kind: DecisionContinue}
		}
		var dbgHdrs map[string]string
		if s.srv.debugHeaders {
			dbgHdrs = map[string]string{
				"x-defense-action":      "too_many_fields_rejected",
				"x-defense-actor-class": string(rc.Actor.Class),
			}
		}
		s.auditShadowRejection(rc, int(typev3.StatusCode_UnprocessableEntity))
		return Decision{
			Kind:              DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(typev3.StatusCode_UnprocessableEntity, "application/json", staticTooManyFieldsJSON, nil, dbgHdrs),
		}
	}
	if rc.BodyDuplicateKey || rc.BodyTooDeep {
		action := "duplicate_json_key"
		if rc.BodyTooDeep {
			action = "json_depth_exceeded"
		}
		s.srv.logTelemetry(rc, action)
		if !rc.Mode.RealRouteEnforcementEnabled() {
			return Decision{Kind: DecisionContinue}
		}
		var dbgHdrs map[string]string
		if s.srv.debugHeaders {
			dbgHdrs = map[string]string{
				"x-defense-action":      action,
				"x-defense-actor-class": string(rc.Actor.Class),
			}
		}
		s.auditShadowRejection(rc, int(typev3.StatusCode_UnprocessableEntity))
		return Decision{
			Kind:              DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(typev3.StatusCode_UnprocessableEntity, "application/json", staticInvalidJSONJSON, nil, dbgHdrs),
		}
	}
	if !rc.BodyParsed && len(rc.BodyMap) == 0 {
		if rc.BodyMalformedForm {
			return s.rejectMalformedForm(rc)
		}
		return Decision{Kind: DecisionContinue}
	}
	res := s.srv.inspectAndNormalize(rc.SessionHash, rc.BodyMap)
	if rc.BodyMalformedForm && res.foreignOwner == "" {
		return s.rejectMalformedForm(rc)
	}
	if res.paddingFlood {
		s.srv.incWatermarkCollision()
		if rc.Mode.RealRouteEnforcementEnabled() && rc.SessionHash != "" {
			sh := rc.Shard
			if sh == nil {
				sh = s.srv.shardFor(rc.SessionHash)
			}
			sh.mu.Lock()
			rc.Telemetry.WatermarkBleed = true
			rc.Actor = rc.Telemetry.Classify()
			sh.mu.Unlock()
			s.srv.recordActorClass(rc.Actor.Class)
		}
		if rc.Mode == ModeShadow {
			rc.ShadowRouted = true
		}
		s.srv.logTelemetry(rc, "watermark_alias_padding_flood")

		switch rc.Mode {
		case ModeShadow:
			s.srv.markShadowed(rc.SessionHash)
			s.srv.incShadowResponse()
			return Decision{
				Kind:              DecisionImmediate,
				ImmediateResponse: s.srv.shadowWriteResponseForRequest(rc, rc.BodyMap, "watermark_alias_padding_flood"),
			}
		case ModeBlock:
			s.srv.markShadowed(rc.SessionHash)
			return Decision{
				Kind:              DecisionImmediate,
				ImmediateResponse: s.srv.buildBlock403Response(rc, "block_403", "watermark_alias_padding_flood", "watermark_alias_padding_flood"),
			}
		case ModeChallenge:
			var dbgHdrs map[string]string
			if s.srv.debugHeaders {
				dbgHdrs = map[string]string{
					"x-defense-action":      "watermark_padding_rejected",
					"x-defense-actor-class": string(rc.Actor.Class),
				}
			}
			return Decision{
				Kind:              DecisionImmediate,
				ImmediateResponse: s.srv.immediateResponse(typev3.StatusCode_UnprocessableEntity, "application/json", staticInvalidSchemaJSON, nil, dbgHdrs),
			}
		default:
			return Decision{Kind: DecisionContinue}
		}
	}
	if res.foreignOwner != "" {
		// Require an identified caller before attributing cross-session watermark bleed to
		// res.foreignOwner; cookie-less/IP-less requests must never shadow, void, or publish
		// a decision against the alias owner (nor mutate shared empty-session telemetry).
		if rc.SessionHash == "" {
			if rc.Mode == ModeShadow {
				rc.ShadowRouted = true
			}
			s.srv.logTelemetry(rc, "watermark_unidentified_alias", slog.String("defense.leaked_alias", res.leakedAlias))
			if rc.Mode == ModeShadow {
				s.srv.incShadowResponse()
				return Decision{
					Kind:              DecisionImmediate,
					ImmediateResponse: s.srv.shadowWriteResponseForRequest(rc, rc.BodyMap, "watermark_unidentified_alias:"+res.leakedAlias),
				}
			}
			if rc.Mode == ModeBlock {
				return Decision{
					Kind:              DecisionImmediate,
					ImmediateResponse: s.srv.buildBlock403Response(rc, "block_403", "watermark_unidentified_alias", "watermark_unidentified_alias:"+res.leakedAlias),
				}
			}
			if rc.BodyMalformedForm {
				return s.rejectMalformedForm(rc)
			}
			return Decision{Kind: DecisionContinue}
		}
		s.srv.incWatermarkCollision()
		if rc.Mode.RealRouteEnforcementEnabled() {
			sh := rc.Shard
			if sh == nil {
				sh = s.srv.shardFor(rc.SessionHash)
			}
			sh.mu.Lock()
			rc.Telemetry.WatermarkBleed = true
			rc.Telemetry.WatermarkForeignHit = true
			rc.Actor = rc.Telemetry.Classify()
			sh.mu.Unlock()
			s.srv.recordActorClass(rc.Actor.Class)

			s.srv.markShadowed(rc.SessionHash)
			s.srv.markShadowed(res.foreignOwner)
			voided := s.srv.voidSession(res.foreignOwner, "extproc_watermark_bleed:"+res.leakedAlias)
			s.srv.addPatientZeroVoided(voided)
		}
		if rc.Mode == ModeShadow {
			rc.ShadowRouted = true
		}
		s.srv.logTelemetry(rc, "watermark_collision", slog.String("defense.leaked_alias", res.leakedAlias))

		if rc.Mode == ModeShadow || rc.Mode == ModeBlock {
			// Settlement reads session decisions, not edge shadow flags. Both sessions
			// are identified (rc.SessionHash != ""); omit the alias from the decision.
			s.srv.PublishDecision(ActiveDecision{
				Scope:  ScopeSession,
				Value:  res.foreignOwner,
				Action: ActionShadow,
				Reason: "watermark_collision",
				Source: "extproc",
			})
			if rc.Mode == ModeBlock {
				return Decision{
					Kind:              DecisionImmediate,
					ImmediateResponse: s.srv.buildBlock403Response(rc, "block_403", "watermark_collision", "watermark_collision:"+res.leakedAlias),
				}
			}
			s.srv.incShadowResponse()
			return Decision{
				Kind:              DecisionImmediate,
				ImmediateResponse: s.srv.shadowWriteResponseForRequest(rc, rc.BodyMap, "watermark_collision:"+res.leakedAlias),
			}
		}
		if rc.BodyMalformedForm {
			return s.rejectMalformedForm(rc)
		}
		return Decision{Kind: DecisionContinue}
	}

	if rc.BodyMalformedForm {
		return s.rejectMalformedForm(rc)
	}
	if !rc.Mode.RealRouteEnforcementEnabled() || !res.rewritten {
		return Decision{Kind: DecisionContinue}
	}
	rc.BodyMap = res.normalized
	if rc.BodyFormat == BodyFormatFormURLEncoded {
		return Decision{Kind: DecisionMutateBody, MutatedBody: encodeFormBody(res.normalized)}
	}
	normBytes, err := json.Marshal(res.normalized)
	if err != nil {
		s.srv.logger.Error("marshal normalized watermark body failed", "session", rc.SessionHash, "err", err)
		return Decision{Kind: DecisionContinue}
	}
	return Decision{Kind: DecisionMutateBody, MutatedBody: normBytes}
}

func (s *WatermarkStage) rejectMalformedForm(rc *RequestContext) Decision {
	s.srv.logTelemetry(rc, "malformed_form_encoding")
	if !rc.Mode.RealRouteEnforcementEnabled() {
		return Decision{Kind: DecisionContinue}
	}
	var dbgHdrs map[string]string
	if s.srv.debugHeaders {
		dbgHdrs = map[string]string{
			"x-defense-action":      "malformed_form_encoding",
			"x-defense-actor-class": string(rc.Actor.Class),
		}
	}
	s.auditShadowRejection(rc, int(typev3.StatusCode_UnprocessableEntity))
	return Decision{
		Kind:              DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(typev3.StatusCode_UnprocessableEntity, "application/json", staticInvalidFormJSON, nil, dbgHdrs),
	}
}

func (s *WatermarkStage) OnResponseHeaders(rc *RequestContext) map[string]string {
	if !s.srv.emitSchemaContractHeader || !rc.IsFormRoute || rc.SessionHash == "" || !rc.Mode.RealRouteEnforcementEnabled() {
		return nil
	}
	contract := s.srv.mintContract(rc.SessionHash, s.srv.persistFields)
	raw, err := json.Marshal(contract)
	if err != nil {
		s.srv.logger.Error("marshal watermark schema contract failed", "session", rc.SessionHash, "err", err)
		return nil
	}
	return map[string]string{"x-schema-contract": string(raw)}
}
