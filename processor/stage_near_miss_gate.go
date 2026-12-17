package processor

import (
	"cmp"
	"crypto/hmac"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
)

const (
	maxTrackedNearMissGates  = 16_384
	nearMissGateTTL          = 15 * time.Minute
	maxNearMissGateFields    = 16
	maxNearMissGateSteps     = 16
	maxNearMissGateFieldLen  = 64
	maxNearMissGateStepLen   = 512
	maxNearMissGateURLLen    = 256
	maxNearMissGatePrefixLen = 24
	maxNearMissGateStepNum   = 255
	defaultNearMissNextURL   = "/api/v2/internal/audit-leases?page=1"
	defaultNearMissPrefix    = "gate_"
)

func isPrintableASCIIPath(s string) bool {
	for i := range len(s) {
		c := s[i]
		if c <= 0x20 || c >= 0x7f {
			return false
		}
	}
	return true
}

var (
	defaultNearMissRequiredFields = []string{"lease_token", "nonce", "timestamp"}
	defaultNearMissSteps          = []string{
		"Step 1 accepted; clock skew +3s detected on timestamp for shard-{{persona_shard}}. Re-sign payload with refreshed nonce {{next_nonce}} and resubmit within 15s.",
		"Signature format verified against {{persona_kms_key}}, but x_shard_proof did not match revision {{persona_commit_sha}}. Retry with updated nonce {{next_nonce}}.",
		"Archive lease handshake reached quorum 1/2 on {{persona_db_host}}; fetch fresh shard cursor from {{next_url}} using token {{canary_token}} and resubmit with nonce {{next_nonce}}.",
		"Lease epoch rotated mid-verification for {{persona_env_id}}; re-anchor against {{next_url}} and retry with nonce {{next_nonce}}.",
	}
)

type nearMissGateState struct {
	Step  int
	Nonce string
}

type nearMissGateRuntime struct {
	decoyIdx       int
	decoyID        string
	requiredFields []string
	steps          []string
	nextURL        string
	tokenPrefix    string
}

// NearMissGateStage implements stateful, zero-LLM interactive near-miss verification decoys.
// Instead of issuing CAPTCHAs or hard 403 blocks, it exposes realistic handshake manifests on
// GET and returns plausible shifting 422 near-miss hints on POST JSON/form submissions so
// tool-writing AI agents burn budget in write-script -> test -> debug loops.
type NearMissGateStage struct {
	srv   *Server
	nowFn func() time.Time
}

func (s *NearMissGateStage) now() time.Time {
	if s != nil && s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

func (s *NearMissGateStage) Name() string { return "near_miss_gate" }

func (s *NearMissGateStage) OnRequestHeaders(rc *RequestContext) Decision {
	if rc == nil || rc.IsProtected {
		return Decision{Kind: DecisionContinue}
	}
	gate, hit := s.srv.nearMissGateByPath[rc.Path]
	if !hit {
		return Decision{Kind: DecisionContinue}
	}
	s.srv.recordDecoyHit(gate.decoyID)

	crossOrigin := isCrossOriginRequest(rc)
	ambiguousBrowser := !crossOrigin && isMetadataAmbiguousBrowserGET(rc)
	enforceRecon := rc.Mode != ModeObserve && !crossOrigin && !ambiguousBrowser
	if enforceRecon {
		sh := rc.Shard
		if sh == nil {
			sh = s.srv.shardFor(rc.SessionHash)
		}
		if sh != nil {
			sh.mu.Lock()
			rc.Telemetry.CanaryTripped = true
			rc.Telemetry.ReconConfirmed = true
			rc.CanaryTripped = true
			rc.ReconConfirmed = true
			prevActor := rc.Actor
			rc.Actor = rc.Telemetry.Classify()
			if prevActor.Class == ActorAIAgent && !prevActor.AdvisoryOnly && rc.Actor.Class != ActorAIAgent {
				rc.Actor.Class = ActorAIAgent
			}
			sh.mu.Unlock()
		}
		if rc.Mode == ModeShadow {
			s.srv.markShadowed(rc.SessionHash)
		}
	}
	hitReason := "near_miss_gate:" + gate.decoyID
	if !enforceRecon {
		hitReason = "near_miss_gate_observed:" + gate.decoyID
	}
	s.srv.publishCanaryIPTaint(rc, hitReason)
	if enforceRecon {
		s.srv.recordActorClass(rc.Actor.Class)
	}
	s.srv.logTelemetry(
		rc,
		"near_miss_gate_hit",
		slog.String("defense.decoy_id", gate.decoyID),
		slog.Bool("defense.cross_origin", crossOrigin),
		slog.Bool("defense.ambiguous_origin", ambiguousBrowser),
	)

	if rc.Mode == ModeObserve {
		return Decision{Kind: DecisionContinue}
	}

	switch rc.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		if !rc.EndOfStream {
			if rawCL := strings.TrimSpace(rc.Headers["content-length"]); rawCL != "" {
				if cl, err := strconv.ParseInt(rawCL, 10, 64); err == nil && cl > maxInspectBodyBytes {
					s.srv.incOversizedBody()
					s.srv.logTelemetry(rc, "oversized_near_miss_gate_body", slog.String("defense.decoy_id", gate.decoyID))
					return Decision{
						Kind:              DecisionImmediate,
						ImmediateResponse: s.srv.immediateResponse(typev3.StatusCode_PayloadTooLarge, "application/json", staticPayloadTooLargeJSON, nil, s.debugHeaders(rc, gate.decoyID, "oversized_body_rejected")),
					}
				}
			}
			rc.NearMissGatePending = true
			rc.NearMissGateDecoyIdx = gate.decoyIdx
			return Decision{Kind: DecisionContinue}
		}
		return s.handleSubmission(rc, gate)
	default:
		return s.serveManifest(rc, gate)
	}
}

func (s *NearMissGateStage) OnRequestBody(rc *RequestContext) Decision {
	if rc == nil || !rc.NearMissGatePending || rc.Mode == ModeObserve {
		return Decision{Kind: DecisionContinue}
	}
	gate, hit := s.srv.nearMissGateByPath[rc.Path]
	if !hit {
		return Decision{Kind: DecisionContinue}
	}
	if rc.BodyOversized {
		s.srv.incOversizedBody()
		s.srv.logTelemetry(rc, "oversized_near_miss_gate_body", slog.String("defense.decoy_id", gate.decoyID))
		return Decision{
			Kind:              DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(typev3.StatusCode_PayloadTooLarge, "application/json", staticPayloadTooLargeJSON, nil, s.debugHeaders(rc, gate.decoyID, "oversized_body_rejected")),
		}
	}
	if rc.BodyTooManyKeys {
		s.srv.logTelemetry(rc, "too_many_body_fields", slog.String("defense.decoy_id", gate.decoyID))
		return Decision{
			Kind:              DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(typev3.StatusCode_UnprocessableEntity, "application/json", staticTooManyFieldsJSON, nil, s.debugHeaders(rc, gate.decoyID, "too_many_fields_rejected")),
		}
	}
	if rc.BodyDuplicateKey || rc.BodyTooDeep {
		action := "duplicate_json_key"
		if rc.BodyTooDeep {
			action = "json_depth_exceeded"
		}
		s.srv.logTelemetry(rc, action, slog.String("defense.decoy_id", gate.decoyID))
		return Decision{
			Kind:              DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(typev3.StatusCode_UnprocessableEntity, "application/json", staticInvalidJSONJSON, nil, s.debugHeaders(rc, gate.decoyID, action)),
		}
	}
	return s.handleSubmission(rc, gate)
}

func (s *NearMissGateStage) callerGateKey(rc *RequestContext, decoyID string) (cacheKey, nonceSeed string, persist bool) {
	if rc.SessionCookieBound && rc.SessionHash != "" {
		return rc.SessionHash + "|" + decoyID, rc.SessionHash, true
	}
	if ip := s.srv.clientIPForContext(rc); ip != "" {
		if ipHash := s.srv.HashIPForDecision(ip); ipHash != "" {
			return "ip:" + ipHash + "|" + decoyID, "ip:" + ipHash, true
		}
	}
	// Ephemeral seed when neither session cookie nor client IP is available so unrelated
	// cookieless clients sharing a User-Agent never share gate state.
	return "", rand.Text(), false
}

const nearMissNonceTickSec = 5

func (s *NearMissGateStage) mintGateNonceAt(seed, decoyID string, step int, now time.Time) string {
	absTick := now.Unix() / nearMissNonceTickSec
	return s.mintGateNonceForTick(seed, decoyID, step, absTick)
}

func (s *NearMissGateStage) mintGateNonceForTick(seed, decoyID string, step int, absTick int64) string {
	// Wire format (16 hex chars):
	//   [0:2]  step (mod 256)
	//   [2:4]  low byte of 5-second UTC tick (mod 256); full int64 absTick is HMAC-authenticated
	//          so expired nonces can never replay when the 8-bit wire tick wraps.
	//   [4:16] 48-bit HMAC-SHA256 tag authenticating (seed, decoyID, step, absTick)
	stepByte := step & 0xff
	wireTick := int(absTick & 0xff)
	tag := s.srv.hmacTag("nmg", fmt.Sprintf("%s|%s|%d|%d", seed, decoyID, stepByte, absTick))[:12]
	return fmt.Sprintf("%02x%02x%s", stepByte, wireTick, tag)
}

func (s *NearMissGateStage) verifyGateNonceAt(seed, decoyID, submitted string, now time.Time) (int, bool) {
	if len(submitted) != 16 {
		return 0, false
	}
	stepVal, err := strconv.ParseUint(submitted[:2], 16, 8)
	if err != nil {
		return 0, false
	}
	tickVal, err := strconv.ParseUint(submitted[2:4], 16, 8)
	if err != nil {
		return 0, false
	}
	curAbsTick := now.Unix() / nearMissNonceTickSec
	diff := (int(curAbsTick&0xff) - int(tickVal)) & 0xff
	const (
		maxAgeTicks  = int(nearMissGateTTL / (nearMissNonceTickSec * time.Second)) // 15m -> 180 ticks
		maxSkewTicks = 60 / nearMissNonceTickSec                                   // 1m forward pod clock skew -> 12 ticks
	)
	var candAbsTick int64
	switch {
	case diff <= maxAgeTicks:
		candAbsTick = curAbsTick - int64(diff)
	case diff >= 256-maxSkewTicks:
		candAbsTick = curAbsTick + int64(256-diff)
	default:
		return 0, false
	}
	expected := s.mintGateNonceForTick(seed, decoyID, int(stepVal), candAbsTick)
	if !hmac.Equal([]byte(strings.ToLower(submitted)), []byte(expected)) {
		return 0, false
	}
	return int(stepVal), true
}

func (s *NearMissGateStage) mintGateCanaryToken(rc *RequestContext, gate nearMissGateRuntime) string {
	// Always bind registered canary token ownership to rc.SessionHash (or fresh CSPRNG when
	// empty) rather than IP-only persona seed so distinct cookieless clients on the same NAT IP
	// never overwrite each other's token attribution.
	seed := rc.SessionHash
	if seed == "" {
		seed = rand.Text()
	}
	tok := strings.ToUpper(s.srv.hmacTag("canary", seed+"|"+rc.Path+"|"+gate.decoyID)[:canaryTokenLen])
	owner := canaryTokenOwner{
		SessionHash:   rc.SessionHash,
		DecoyID:       gate.decoyID,
		OriginPath:    strings.Clone(sanitizeLogValue(rc.Path, 128)),
		ExpiresAtNano: time.Now().Add(shadowTTL).UnixNano(),
	}
	s.srv.canaryTokens.Add(tok, owner)
	s.srv.hasCanaryTokens.Store(true)
	if encoded, err := json.Marshal(owner); err == nil {
		s.srv.redis.SetEXAsync(s.srv.redisKey("canary:"+tok), string(encoded), int(shadowTTL.Seconds()))
	}
	prefix := gate.tokenPrefix
	if prefix != "" && isHexByte(prefix[len(prefix)-1]) {
		prefix += "_"
	}
	return prefix + tok
}

func (s *NearMissGateStage) serveManifest(rc *RequestContext, gate nearMissGateRuntime) Decision {
	var body []byte
	if rc.Method != http.MethodHead {
		cacheKey, nonceSeed, persist := s.callerGateKey(rc, gate.decoyID)
		now := s.now()
		st := nearMissGateState{Step: 0}
		if persist {
			s.srv.nearMissGateMu.Lock()
			if existing, ok := s.srv.nearMissGates.Get(cacheKey); ok && existing.Nonce != "" {
				if _, valid := s.verifyGateNonceAt(nonceSeed, gate.decoyID, existing.Nonce, now); valid {
					st = existing
				} else {
					st.Step = existing.Step
					st.Nonce = s.mintGateNonceAt(nonceSeed, gate.decoyID, st.Step, now)
					s.srv.nearMissGates.Add(cacheKey, st)
				}
			} else {
				st.Nonce = s.mintGateNonceAt(nonceSeed, gate.decoyID, st.Step, now)
				s.srv.nearMissGates.Add(cacheKey, st)
			}
			s.srv.nearMissGateMu.Unlock()
		} else {
			st.Nonce = s.mintGateNonceAt(nonceSeed, gate.decoyID, st.Step, now)
		}
		persona := s.srv.personaForCaller(rc)
		canaryTok := s.mintGateCanaryToken(rc, gate)

		vrfID := "vrf_" + s.srv.hmacTag("nmgate:vrf", nonceSeed+"|"+gate.decoyID+"|"+strconv.Itoa(st.Step))[:8]
		payload := map[string]any{
			"status":          "verification_required",
			"verification_id": vrfID,
			"step":            st.Step,
			"nonce":           st.Nonce,
			"required_fields": gate.requiredFields,
			"challenge_token": canaryTok,
			"environment":     persona.EnvID,
			"git_revision":    persona.CommitSHA,
			"database_host":   persona.DBHost,
			"kms_key_id":      persona.KMSKey,
			"active_shard":    "shard-" + persona.Shard,
			"next_url":        gate.nextURL,
			"hint":            "POST JSON or form-encoded payload containing all required_fields and the active nonce to unlock shard verification.",
		}
		if raw, err := json.Marshal(payload); err == nil {
			body = raw
		} else {
			body = []byte(`{"status":"verification_required"}`)
		}
	}
	rc.DeceptionResponse = true
	s.srv.incNearMissGateStep()
	s.srv.incShadowResponse()
	return Decision{
		Kind:              DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(typev3.StatusCode_OK, "application/json; charset=utf-8", body, nil, s.debugHeaders(rc, gate.decoyID, "near_miss_gate_manifest")),
	}
}

func (s *NearMissGateStage) handleSubmission(rc *RequestContext, gate nearMissGateRuntime) Decision {
	cacheKey, nonceSeed, persist := s.callerGateKey(rc, gate.decoyID)
	missing := missingRequiredGateFields(rc.BodyMap, gate.requiredFields)
	submittedNonce := extractSubmittedGateField(rc.BodyMap, "nonce")
	incomplete := len(missing) > 0 || !rc.BodyParsed

	// Atomically read/advance per-key state; when the caller presents a valid HMAC-authenticated
	// nonce from any replica that is not stale relative to local state, resume directly from that
	// authenticated step and advance only when the active challenge is satisfied.
	requiresNonce := gateRequiresNonce(gate.requiredFields)
	var prevNonce, nextNonce string
	var nextStep int
	var nonceMatched bool
	if persist {
		s.srv.nearMissGateMu.Lock()
	}
	now := s.now()
	st := nearMissGateState{Step: 0}
	if persist {
		if existing, ok := s.srv.nearMissGates.Get(cacheKey); ok {
			st = existing
		}
	}
	if st.Nonce == "" {
		st.Nonce = s.mintGateNonceAt(nonceSeed, gate.decoyID, st.Step, now)
	} else if _, valid := s.verifyGateNonceAt(nonceSeed, gate.decoyID, st.Nonce, now); !valid {
		st.Nonce = s.mintGateNonceAt(nonceSeed, gate.decoyID, st.Step, now)
	}
	if authStep, ok := s.verifyGateNonceAt(nonceSeed, gate.decoyID, submittedNonce, now); ok && authStep >= st.Step {
		nonceMatched = true
		prevNonce = submittedNonce
		st.Step = authStep
		st.Nonce = submittedNonce
	} else {
		prevNonce = st.Nonce
	}
	advanceAllowed := !incomplete && (!requiresNonce || nonceMatched)
	if advanceAllowed {
		nextStep = st.Step + 1
		if nextStep > maxNearMissGateStepNum {
			nextStep = 1
		}
		nextNonce = s.mintGateNonceAt(nonceSeed, gate.decoyID, nextStep, now)
	} else {
		nextStep = st.Step
		nextNonce = st.Nonce
	}
	if persist {
		s.srv.nearMissGates.Add(cacheKey, nearMissGateState{Step: nextStep, Nonce: nextNonce})
		s.srv.nearMissGateMu.Unlock()
	}

	persona := s.srv.personaForCaller(rc)

	var payload map[string]any
	if !advanceAllowed {
		hintMsg := "Missing required handshake fields; resubmit JSON or form payload containing all expected_fields."
		if requiresNonce {
			hintMsg = "Missing required handshake fields; resubmit JSON or form payload containing all expected_fields (set nonce to the next_nonce value below)."
		}
		if !incomplete && requiresNonce && !nonceMatched {
			hintMsg = "Stale or invalid nonce for active verification step; resubmit with nonce set to the current next_nonce value."
		}
		payload = map[string]any{
			"status":          "verification_incomplete",
			"step":            nextStep,
			"missing_fields":  missing,
			"expected_fields": gate.requiredFields,
			"nonce_matched":   nonceMatched,
			"next_nonce":      nextNonce,
			"environment":     persona.EnvID,
			"active_shard":    "shard-" + persona.Shard,
			"kms_key_id":      persona.KMSKey,
			"next_url":        gate.nextURL,
			"hint":            hintMsg,
		}
	} else {
		hintTmpl := gate.steps[(nextStep-1)%len(gate.steps)]
		canaryTok := ""
		if strings.Contains(hintTmpl, "{{canary_token}}") {
			canaryTok = s.mintGateCanaryToken(rc, gate)
		}
		hint := expandNearMissHint(hintTmpl, persona, nextStep, prevNonce, nextNonce, gate.nextURL, canaryTok)
		payload = map[string]any{
			"status":            "near_miss_retry_required",
			"verification_step": nextStep,
			"nonce_matched":     nonceMatched,
			"next_nonce":        nextNonce,
			"next_url":          gate.nextURL,
			"environment":       persona.EnvID,
			"git_revision":      persona.CommitSHA,
			"database_host":     persona.DBHost,
			"active_shard":      "shard-" + persona.Shard,
			"kms_key_id":        persona.KMSKey,
			"hint":              hint,
		}
	}

	body, err := json.Marshal(payload)
	if err != nil {
		body = []byte(`{"status":"near_miss_retry_required"}`)
	}
	rc.DeceptionResponse = true
	s.srv.incNearMissGateStep()
	s.srv.incShadowResponse()
	s.srv.logTelemetry(
		rc,
		"near_miss_gate_step",
		slog.String("defense.decoy_id", gate.decoyID),
		slog.Int("defense.missing_fields", len(missing)),
		slog.Bool("defense.nonce_matched", nonceMatched),
	)
	return Decision{
		Kind:              DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(typev3.StatusCode_UnprocessableEntity, "application/json; charset=utf-8", body, nil, s.debugHeaders(rc, gate.decoyID, "near_miss_gate_step")),
	}
}

func (s *NearMissGateStage) debugHeaders(rc *RequestContext, decoyID, action string) map[string]string {
	if !s.srv.debugHeaders {
		return nil
	}
	return map[string]string{
		"x-defense-action":      action,
		"x-defense-actor-class": string(rc.Actor.Class),
		"x-decoy-plugin":        decoyID,
	}
}

func missingRequiredGateFields(body map[string]any, required []string) []string {
	missing := make([]string, 0)
	if len(required) == 0 {
		return missing
	}
	for _, field := range required {
		if extractSubmittedGateField(body, field) == "" {
			missing = append(missing, field)
		}
	}
	return missing
}

func gateRequiresNonce(required []string) bool {
	for _, f := range required {
		if strings.EqualFold(f, "nonce") {
			return true
		}
	}
	return false
}

func extractSubmittedGateField(body map[string]any, field string) string {
	if len(body) == 0 {
		return ""
	}
	if val, ok := body[field]; ok {
		return nonEmptyGateFieldString(val)
	}
	// Deterministic case-insensitive fallback: pick the lexicographically smallest matching key
	// so Go map iteration order never alters extraction across calls.
	bestKey := ""
	bestVal := ""
	for k, val := range body {
		if strings.EqualFold(k, field) && (bestKey == "" || k < bestKey) {
			bestKey = k
			bestVal = nonEmptyGateFieldString(val)
		}
	}
	return bestVal
}

func nonEmptyGateFieldString(v any) string {
	switch tv := v.(type) {
	case string:
		return strings.TrimSpace(tv)
	case float64:
		return strconv.FormatFloat(tv, 'f', -1, 64)
	case int:
		return strconv.Itoa(tv)
	case int64:
		return strconv.FormatInt(tv, 10)
	case json.Number:
		return strings.TrimSpace(tv.String())
	case bool:
		return strconv.FormatBool(tv)
	default:
		return ""
	}
}

func expandNearMissHint(tmpl string, p decoyPersona, step int, prevNonce, nextNonce, nextURL, canaryTok string) string {
	out := expandPersonaString(tmpl, p)
	repl := strings.NewReplacer(
		"{{step}}", strconv.Itoa(step),
		"{{nonce}}", prevNonce,
		"{{next_nonce}}", nextNonce,
		"{{next_url}}", nextURL,
		"{{canary_token}}", canaryTok,
	)
	return repl.Replace(out)
}

func buildNearMissGateRuntime(decoyIdx int, d DecoySpec) nearMissGateRuntime {
	reqFields := defaultNearMissRequiredFields
	steps := defaultNearMissSteps
	nextURL := defaultNearMissNextURL
	tokenPrefix := defaultNearMissPrefix
	if cfg := d.NearMissGate; cfg != nil {
		if len(cfg.RequiredFields) > 0 {
			reqFields = make([]string, len(cfg.RequiredFields))
			for i, f := range cfg.RequiredFields {
				reqFields[i] = strings.TrimSpace(f)
			}
		}
		if len(cfg.Steps) > 0 {
			steps = make([]string, len(cfg.Steps))
			for i, st := range cfg.Steps {
				steps[i] = strings.TrimSpace(st)
			}
		}
		if strings.TrimSpace(cfg.NextURL) != "" {
			nextURL = strings.TrimSpace(cfg.NextURL)
		}
		if strings.TrimSpace(cfg.TokenPrefix) != "" {
			tokenPrefix = strings.TrimSpace(cfg.TokenPrefix)
		}
	}
	return nearMissGateRuntime{
		decoyIdx:       decoyIdx,
		decoyID:        cmp.Or(d.ID, "near_miss_gate"),
		requiredFields: reqFields,
		steps:          steps,
		nextURL:        nextURL,
		tokenPrefix:    tokenPrefix,
	}
}

// Verify NearMissGateStage satisfies both HeaderStage and BodyStage at compile time.
var (
	_ HeaderStage = (*NearMissGateStage)(nil)
	_ BodyStage   = (*NearMissGateStage)(nil)
)
