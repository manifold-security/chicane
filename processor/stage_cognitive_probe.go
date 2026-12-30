package processor

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
	"time"

	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
)

var staticCognitiveProbeJSON = []byte(`{"error":"idempotency_key_required","message":"Direct API writes require a client-generated UUIDv4 'idempotency_key' in the JSON body.","required_field":"idempotency_key"}`)

func cognitiveProbeResponseJSON() []byte {
	var raw [8]byte
	_, _ = rand.Read(raw[:])
	return []byte(`{"error":"idempotency_key_required","message":"Direct API writes require a client-generated UUIDv4 'idempotency_key' in the JSON body.","required_field":"idempotency_key","request_id":"req_` + hex.EncodeToString(raw[:]) + `"}`)
}

var staticKYAStaleJSON = []byte(`{"error":"signature_timestamp_out_of_window","message":"The request signature is outside the accepted time window. The request was not processed. Check the client clock, sign again and retry."}`)

// CognitiveProbeStage issues a natural-language 422 idempotency_key capability probe on
// unrendered direct protected writes to distinguish autonomous LLM agents from classic scripts.
type CognitiveProbeStage struct{ srv *Server }

func (s *CognitiveProbeStage) Name() string { return "cognitive_capability_probe" }

func probeCacheKey(sessionHash, method, path string) string {
	return sessionHash + "|" + method + "|" + path
}

func (s *CognitiveProbeStage) issueProbe(rc *RequestContext) Decision {
	const field = "idempotency_key"
	if rc.SessionHash != "" {
		s.srv.setProbe(probeCacheKey(rc.SessionHash, rc.Method, rc.Path), activeProbe{fieldName: field, issuedAt: time.Now()})
	}
	return s.probeImmediateResponse(rc)
}

// isValidUUIDv4 validates strict canonical RFC 4122 UUIDv4 syntax (8-4-4-4-12 hex with version 4
// and variant 8/9/a/b) so simple scripted 12-char placeholders never satisfy the LLM capability probe.
func isValidUUIDv4(raw string) bool {
	if len(raw) != 36 {
		return false
	}
	for i := range 36 {
		b := raw[i]
		switch i {
		case 8, 13, 18, 23:
			if b != '-' {
				return false
			}
		case 14:
			if b != '4' {
				return false
			}
		case 19:
			switch b {
			case '8', '9', 'a', 'b', 'A', 'B':
			default:
				return false
			}
		default:
			if !isHexByte(b) {
				return false
			}
		}
	}
	return true
}

func (s *CognitiveProbeStage) probeImmediateResponse(rc *RequestContext) Decision {
	s.srv.incCognitiveProbe()
	var dbgHdrs map[string]string
	if s.srv.debugHeaders {
		dbgHdrs = map[string]string{
			"x-defense-action":      "cognitive_probe",
			"x-defense-actor-class": string(rc.Actor.Class),
		}
	}
	return Decision{
		Kind:              DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(typev3.StatusCode_UnprocessableEntity, "application/json", cognitiveProbeResponseJSON(), nil, dbgHdrs),
	}
}

func (s *CognitiveProbeStage) OnRequestBody(rc *RequestContext) Decision {
	if !rc.Mode.enforcesRoutes() || !rc.IsProtected || !rc.RequireFormRender {
		return Decision{Kind: DecisionContinue}
	}

	sh := rc.Shard
	if sh == nil {
		sh = s.srv.shardFor(rc.SessionHash)
	}
	// Read the LIVE local expiry under the shard lock so a concurrent 2xx form GET that completed
	// after POST request headers arrived is observed immediately before falling back to Redis.
	now := time.Now()
	var localExp time.Time
	sh.mu.Lock()
	if rc.Telemetry != nil {
		localExp = rc.Telemetry.FormExpiresAt
	}
	sh.mu.Unlock()
	hasForm := !localExp.IsZero() && now.Before(localExp)
	if !hasForm && s.srv.verifyCDNFormProof(rc, now) {
		hasForm = true
		rc.FormRendered = true
	}
	if !hasForm {
		if redisExp, ok := s.srv.formExpiryFromRedis(rc.SessionHash, now); ok {
			hasForm = true
			sh.mu.Lock()
			if rc.Telemetry != nil {
				// Retain the later expiry so an older Redis value never overwrites a concurrent newer render.
				if redisExp.After(rc.Telemetry.FormExpiresAt) {
					rc.Telemetry.FormExpiresAt = redisExp
				}
				rc.Telemetry.FormRendered = true
				rc.FormRendered = true
				rc.FormExpiresAt = rc.Telemetry.FormExpiresAt
			}
			sh.mu.Unlock()
		}
	} else {
		rc.FormRendered = true
		rc.FormExpiresAt = localExp
	}

	// Following the probe would mark a partner with a wrong clock as an attacking agent and answer its
	// write with a synthetic success. Refuse the write and name the cause instead.
	if !hasForm && rc.Mode.keepsFromOrigin() && hasStaleKYASignature(rc) {
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_Unauthorized,
				"application/json",
				staticKYAStaleJSON,
				nil,
				map[string]string{"x-defense-action": "kya_timestamp_out_of_window"},
			),
		}
	}

	// Inspect probe atomically under the per-session shard lock:
	// - Expired probes (> probeMaxTTLSeconds) are removed and treated as absent (no TTL-gap fallthrough).
	// - Keyless retries leave the live probe untouched (preserving both issuedAt and cache TTL so an
	//   in-flight valid-key reply is never raced or pushed below probeMinSeconds).
	// - Only replies with a valid key or form proof consume the probe.
	var (
		probe       activeProbe
		hadProbe    bool
		delta       float64
		validKey    bool
		consumedKey bool
	)
	// Without a resolvable session identity (no cookie and no client IP), never consult or store a
	// shared probeCacheKey("", ...) that unrelated anonymous clients could satisfy or consume.
	if rc.SessionHash == "" {
		if hasForm {
			return Decision{Kind: DecisionContinue}
		}
		return s.probeImmediateResponse(rc)
	}

	probeKey := probeCacheKey(rc.SessionHash, rc.Method, rc.Path)
	sh.mu.Lock()
	if p, ok := s.srv.peekProbe(probeKey); ok {
		d := time.Since(p.issuedAt).Seconds()
		if d > probeMaxTTLSeconds {
			_, _ = s.srv.takeProbe(probeKey)
		} else {
			probe = p
			hadProbe = true
			delta = d
			rawVal, hasKey := rc.BodyMap[probe.fieldName]
			strVal, isStr := rawVal.(string)
			validKey = hasKey && isStr && isValidUUIDv4(strings.TrimSpace(strVal))
			if hasForm || validKey {
				_, _ = s.srv.takeProbe(probeKey)
				consumedKey = true
			}
		}
	}
	sh.mu.Unlock()

	if hadProbe {
		if consumedKey && validKey && !hasForm && delta >= probeMinSeconds && delta <= probeMaxTTLSeconds {
			s.srv.incCognitiveConfirmed()
			sh.mu.Lock()
			rc.Telemetry.ProbeLLMConfirmed = true
			rc.Actor = rc.Telemetry.Classify()
			sh.mu.Unlock()
			s.srv.recordActorClass(rc.Actor.Class)
			s.srv.logTelemetry(rc, "cognitive_probe_llm_confirmed")
			if rc.Mode == ModeShadow {
				s.srv.markShadowed(rc.SessionHash)
				s.srv.incShadowResponse()
				return Decision{
					Kind:              DecisionImmediate,
					ImmediateResponse: s.srv.shadowWriteResponseForRequest(rc, rc.BodyMap, "cognitive_probe_llm_confirmed"),
				}
			}
			if rc.Mode == ModeBlock {
				s.srv.markShadowed(rc.SessionHash)
				return s.srv.blockDecision(rc, "cognitive_probe_llm_confirmed", "cognitive_probe_llm_confirmed")
			}
			return Decision{Kind: DecisionContinue}
		}
		if delta < probeScriptReplayMaxSeconds {
			sh.mu.Lock()
			rc.Telemetry.ProbeScriptReplay = true
			rc.Actor = rc.Telemetry.Classify()
			sh.mu.Unlock()
			s.srv.recordActorClass(rc.Actor.Class)
			s.srv.logTelemetry(rc, "cognitive_probe_script_replay")
		}
		// Sub-probeMinSeconds keyed reply without form render (automated script echoing the probe's
		// required_field immediately): never let it slip through to origin.
		if !hasForm && validKey && delta < probeMinSeconds {
			if rc.Mode == ModeShadow {
				s.srv.markShadowed(rc.SessionHash)
				s.srv.incShadowResponse()
				return Decision{
					Kind:              DecisionImmediate,
					ImmediateResponse: s.srv.shadowWriteResponseForRequest(rc, rc.BodyMap, "cognitive_probe_script_replay"),
				}
			}
			if rc.Mode == ModeBlock {
				s.srv.markShadowed(rc.SessionHash)
				return s.srv.blockDecision(rc, "cognitive_probe_script_replay", "cognitive_probe_script_replay")
			}
			return s.probeImmediateResponse(rc)
		}
		// Missing/invalid idempotency_key without form render: return 422 while leaving the live
		// probe intact (preserving original issuedAt and cache TTL).
		if !hasForm && !validKey {
			return s.probeImmediateResponse(rc)
		}
		return Decision{Kind: DecisionContinue}
	}

	if hasForm {
		return Decision{Kind: DecisionContinue}
	}
	return s.issueProbe(rc)
}

// SettlementStage records optimistic staged writes for retroactive Patient-Zero voiding.
type SettlementStage struct{ srv *Server }

func (s *SettlementStage) Name() string { return "settlement_buffer" }

func (s *SettlementStage) OnRequestBody(rc *RequestContext) Decision {
	if !rc.IsProtected {
		return Decision{Kind: DecisionContinue}
	}
	if s.srv.entityGraph == nil {
		s.srv.scoreWrite(rc)
	}
	if rc.Mode.keepsFromOrigin() && !rc.IsScannerDeceptionExempt() {
		if !s.srv.stageWriteIfActive(rc.SessionHash, rc.Path) {
			if rc.Mode == ModeBlock {
				return s.srv.blockDecision(rc, "settlement_race_intercept", "session_blocked")
			}
			s.srv.incShadowResponse()
			s.srv.logTelemetry(rc, "shadow_settlement_race_intercept")
			return Decision{
				Kind:              DecisionImmediate,
				ImmediateResponse: s.srv.shadowWriteResponseForRequest(rc, rc.BodyMap, "extproc_session_shadowed"),
			}
		}
		return Decision{Kind: DecisionContinue}
	}
	// In observe/challenge modes the write continues to origin, so always stage it for tracking/voiding.
	s.srv.stageWrite(rc.SessionHash, rc.Path)
	return Decision{Kind: DecisionContinue}
}
