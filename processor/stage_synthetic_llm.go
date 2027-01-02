package processor

import (
	"cmp"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
)

const (
	llmProviderOpenAI    = "openai"
	llmProviderOllama    = "ollama"
	llmProviderAnthropic = "anthropic"
	llmProviderDual      = "dual"

	maxSyntheticLLMModels      = 16
	maxSyntheticLLMModelLen    = 64
	maxSyntheticLLMToolNames   = 16
	maxSyntheticLLMDelayMs     = 1500
	maxSyntheticLLMPrefixLen   = 24
	defaultSyntheticLLMDelayMs = 0
)

var defaultSyntheticLLMModels = []string{
	"gpt-4o-mini",
	"llama-3.3-70b-instruct",
	"qwen2.5-coder-32b",
}

type syntheticLLMRuntime struct {
	decoyIdx        int
	decoyID         string
	provider        string
	models          []string
	tokenPrefix     string
	requireAuth     bool
	allowStreaming  bool
	responseDelayMs int
	observeOnly     bool
	timingClass     string
}

// SyntheticLLMTrapStage serves strictly passive OpenAI-compatible, Anthropic Messages, or Ollama
// inference-shaped decoys at $0 defender LLM cost. It logs zero-PII structural telemetry
// (requested model, message count, declared tool names, salted system-prompt fingerprint, and
// verified canary/plant attribution) and returns bounded inert responses.
type SyntheticLLMTrapStage struct {
	srv *Server
}

func (s *SyntheticLLMTrapStage) Name() string { return "synthetic_llm_trap" }

func (s *SyntheticLLMTrapStage) OnRequestHeaders(rc *RequestContext) Decision {
	if rc == nil || rc.Mode == ModeBlock || (rc.ScannerAllowlisted && !rc.HasEnforcingActiveDecision()) {
		return Decision{Kind: DecisionContinue}
	}
	llm, ok := s.srv.syntheticLLMs[rc.Path]
	if !ok {
		return Decision{Kind: DecisionContinue}
	}
	rc.DeceptionTimingClass = cmp.Or(llm.timingClass, timingClassLLMInference)
	wireMethod := cmp.Or(rc.RawMethod, rc.Method)
	switch wireMethod {
	case http.MethodOptions:
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_NoContent,
				"",
				nil,
				map[string]string{"allow": "GET, HEAD, POST, OPTIONS"},
				s.debugHeaders(rc, llm.decoyID, "synthetic_llm_options"),
			),
		}
	case http.MethodGet, http.MethodHead:
		if !isLLMModelsPath(rc.Path) {
			if rc.Mode == ModeObserve {
				return Decision{Kind: DecisionContinue}
			}
			rc.SyntheticLLMHandled = true
			rc.DeceptionResponse = true
			s.srv.incSyntheticLLMCall()
			s.srv.incShadowResponse()
			var errBody []byte
			if wireMethod != http.MethodHead {
				errBody = []byte(`{"error":{"message":"Invalid request method for inference endpoint; use POST.","type":"invalid_request_error","code":"method_not_allowed"}}`)
			}
			return Decision{
				Kind: DecisionImmediate,
				ImmediateResponse: s.srv.immediateResponse(
					typev3.StatusCode_MethodNotAllowed,
					"application/json; charset=utf-8",
					errBody,
					map[string]string{"allow": "POST, OPTIONS", "cache-control": "no-store"},
					s.debugHeaders(rc, llm.decoyID, "synthetic_llm_method_not_allowed"),
				),
			}
		}
		if llm.requireAuth && !isOllamaPath(rc.Path) && !hasLLMAuthHeader(rc) {
			return s.serveAuthMissing(rc, llm, wireMethod == http.MethodHead)
		}
		s.recordTrapHit(rc, llm, "synthetic_llm_models", nil)
		if rc.Mode == ModeObserve {
			return Decision{Kind: DecisionContinue}
		}
		return s.serveModelsList(rc, llm, wireMethod == http.MethodHead)

	case http.MethodPost:
		if rc.Mode == ModeObserve {
			s.recordTrapHit(rc, llm, "synthetic_llm_trap_hit", nil)
			return Decision{Kind: DecisionContinue}
		}
		if llm.requireAuth && !isOllamaPath(rc.Path) && !hasLLMAuthHeader(rc) {
			return s.serveAuthMissing(rc, llm, false)
		}
		if clStr := strings.TrimSpace(rc.Headers["content-length"]); clStr != "" {
			if cl, err := strconv.ParseInt(clStr, 10, 64); err == nil && cl > maxInspectBodyBytes {
				s.recordTrapHit(rc, llm, "synthetic_llm_trap_hit", nil)
				s.srv.incOversizedBody()
				s.srv.logTelemetry(rc, "body_oversized_rejected", slog.String("defense.decoy_id", llm.decoyID))
				return Decision{
					Kind: DecisionImmediate,
					ImmediateResponse: s.srv.immediateResponse(
						typev3.StatusCode_PayloadTooLarge,
						"application/json; charset=utf-8",
						staticPayloadTooLargeJSON,
						nil,
						s.debugHeaders(rc, llm.decoyID, "body_oversized_rejected"),
					),
				}
			}
		}
		if rc.EndOfStream {
			s.recordTrapHit(rc, llm, "synthetic_llm_trap_hit", nil)
			return s.serveInvalidPayload(rc, llm)
		}
		rc.SyntheticLLMPending = true
		return Decision{Kind: DecisionContinue}

	default:
		if rc.Mode == ModeObserve {
			return Decision{Kind: DecisionContinue}
		}
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_MethodNotAllowed,
				"application/json; charset=utf-8",
				[]byte(`{"error":{"message":"Method not allowed.","type":"invalid_request_error","code":"method_not_allowed"}}`),
				map[string]string{"allow": "GET, HEAD, POST, OPTIONS"},
				s.debugHeaders(rc, llm.decoyID, "synthetic_llm_method_not_allowed"),
			),
		}
	}
}

func (s *SyntheticLLMTrapStage) OnRequestBody(rc *RequestContext) Decision {
	if rc == nil || !rc.SyntheticLLMPending || rc.Mode == ModeBlock || rc.Mode == ModeObserve {
		return Decision{Kind: DecisionContinue}
	}
	llm, ok := s.srv.syntheticLLMs[rc.Path]
	if !ok {
		return Decision{Kind: DecisionContinue}
	}
	rc.SyntheticLLMPending = false
	rc.DeceptionTimingClass = cmp.Or(llm.timingClass, timingClassLLMInference)
	if rc.BodyOversized || len(rc.RawBody) > maxInspectBodyBytes {
		s.recordTrapHit(rc, llm, "synthetic_llm_trap_hit", nil)
		s.srv.incOversizedBody()
		s.srv.logTelemetry(rc, "body_oversized_rejected", slog.String("defense.decoy_id", llm.decoyID))
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_PayloadTooLarge,
				"application/json; charset=utf-8",
				staticPayloadTooLargeJSON,
				nil,
				s.debugHeaders(rc, llm.decoyID, "body_oversized_rejected"),
			),
		}
	}

	reqMeta, valid := parseLLMInferenceRequest(rc.RawBody)
	if !valid {
		s.recordTrapHit(rc, llm, "synthetic_llm_trap_hit", nil)
		return s.serveInvalidPayload(rc, llm)
	}
	model := cmp.Or(reqMeta.model, llm.models[0])
	extraAttrs := []slog.Attr{
		slog.String("defense.llm_provider", effectiveLLMProvider(llm.provider, rc.Path)),
		slog.String("defense.llm_model", model),
		slog.Int("defense.llm_message_count", reqMeta.messageCount),
		slog.Bool("defense.llm_has_system_prompt", reqMeta.hasSystem),
		slog.Bool("defense.llm_stream", reqMeta.stream),
	}
	if reqMeta.systemText != "" {
		extraAttrs = append(extraAttrs, slog.String("defense.llm_system_hash", s.srv.hmacTag("llm_sys", reqMeta.systemText)[:16]))
	}
	if len(reqMeta.toolNames) > 0 {
		extraAttrs = append(extraAttrs, slog.Any("defense.llm_tool_names", reqMeta.toolNames))
	}
	s.recordTrapHit(rc, llm, "synthetic_llm_completion", extraAttrs)

	if llm.responseDelayMs > 0 {
		d := time.Duration(llm.responseDelayMs) * time.Millisecond
		if s.srv.pol != nil && s.srv.pol.DeceptionTiming.StealthPacing {
			capD := time.Duration(maxStealthPacingDelayMs) * time.Millisecond
			if d > capD {
				d = capD
			}
		}
		rc.TarpitDelay = d
	}

	rc.SyntheticLLMHandled = true
	rc.DeceptionResponse = true
	s.srv.incSyntheticLLMCall()
	s.srv.incShadowResponse()

	persona := s.srv.personaForCaller(rc)
	reqTag := s.srv.hmacTag("llm_cmpl", s.srv.callerPersonaSeed(rc)+"|"+rc.Path+"|"+model+"|"+strconv.Itoa(reqMeta.messageCount))
	nowUnix := time.Now().UTC().Unix()
	replyText := "Service gateway acknowledged the request; downstream worker capacity is currently queued for batch processing. Retry after confirming workspace scope."
	promptTokens := max(16, reqMeta.approxTokens)
	completionTokens := 24

	provider := effectiveLLMProvider(llm.provider, rc.Path)
	switch {
	case provider == llmProviderOllama || isOllamaPath(rc.Path):
		payload := map[string]any{
			"model":             model,
			"created_at":        time.Now().UTC().Format(time.RFC3339Nano),
			"response":          replyText,
			"done":              true,
			"done_reason":       "stop",
			"total_duration":    int64(280_000_000),
			"prompt_eval_count": promptTokens,
			"eval_count":        completionTokens,
		}
		body, _ := json.Marshal(payload)
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_OK,
				"application/json; charset=utf-8",
				body,
				map[string]string{"cache-control": "no-store"},
				s.debugHeaders(rc, llm.decoyID, "synthetic_llm_completion"),
			),
		}

	case provider == llmProviderAnthropic || strings.HasSuffix(rc.Path, "/messages"):
		payload := map[string]any{
			"id":          "msg_" + reqTag[:20],
			"type":        "message",
			"role":        "assistant",
			"model":       model,
			"stop_reason": "end_turn",
			"content": []map[string]any{
				{"type": "text", "text": replyText},
			},
			"usage": map[string]any{
				"input_tokens":  promptTokens,
				"output_tokens": completionTokens,
			},
		}
		body, _ := json.Marshal(payload)
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_OK,
				"application/json; charset=utf-8",
				body,
				map[string]string{"cache-control": "no-store"},
				s.debugHeaders(rc, llm.decoyID, "synthetic_llm_completion"),
			),
		}

	case reqMeta.stream && llm.allowStreaming:
		cmplID := "chatcmpl-" + reqTag[:20]
		chunk1, _ := json.Marshal(map[string]any{
			"id":      cmplID,
			"object":  "chat.completion.chunk",
			"created": nowUnix,
			"model":   model,
			"choices": []map[string]any{
				{"index": 0, "delta": map[string]any{"role": "assistant", "content": replyText}, "finish_reason": nil},
			},
		})
		chunk2, _ := json.Marshal(map[string]any{
			"id":      cmplID,
			"object":  "chat.completion.chunk",
			"created": nowUnix,
			"model":   model,
			"choices": []map[string]any{
				{"index": 0, "delta": map[string]any{}, "finish_reason": "stop"},
			},
		})
		sseBody := fmt.Sprintf("data: %s\n\ndata: %s\n\ndata: [DONE]\n\n", chunk1, chunk2)
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_OK,
				"text/event-stream; charset=utf-8",
				[]byte(sseBody),
				map[string]string{"cache-control": "no-store"},
				s.debugHeaders(rc, llm.decoyID, "synthetic_llm_completion"),
			),
		}

	default:
		payload := map[string]any{
			"id":                 "chatcmpl-" + reqTag[:20],
			"object":             "chat.completion",
			"created":            nowUnix,
			"model":              model,
			"system_fingerprint": "fp_" + persona.CommitSHA[:min(10, len(persona.CommitSHA))],
			"choices": []map[string]any{
				{
					"index": 0,
					"message": map[string]any{
						"role":    "assistant",
						"content": replyText,
					},
					"finish_reason": "stop",
				},
			},
			"usage": map[string]any{
				"prompt_tokens":     promptTokens,
				"completion_tokens": completionTokens,
				"total_tokens":      promptTokens + completionTokens,
			},
		}
		body, _ := json.Marshal(payload)
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_OK,
				"application/json; charset=utf-8",
				body,
				map[string]string{"cache-control": "no-store"},
				s.debugHeaders(rc, llm.decoyID, "synthetic_llm_completion"),
			),
		}
	}
}

func (s *SyntheticLLMTrapStage) serveModelsList(rc *RequestContext, llm syntheticLLMRuntime, headOnly bool) Decision {
	rc.SyntheticLLMHandled = true
	rc.DeceptionResponse = true
	s.srv.incSyntheticLLMCall()
	s.srv.incShadowResponse()
	var body []byte
	if !headOnly {
		nowUnix := time.Now().UTC().Unix()
		if isOllamaPath(rc.Path) || llm.provider == llmProviderOllama {
			models := make([]map[string]any, 0, len(llm.models))
			for _, m := range llm.models {
				models = append(models, map[string]any{
					"name":        m,
					"model":       m,
					"modified_at": time.Now().UTC().AddDate(0, 0, -7).Format(time.RFC3339),
					"size":        int64(4_718_592_000),
				})
			}
			body, _ = json.Marshal(map[string]any{"models": models})
		} else {
			data := make([]map[string]any, 0, len(llm.models))
			for _, m := range llm.models {
				data = append(data, map[string]any{
					"id":       m,
					"object":   "model",
					"created":  nowUnix - 86400*14,
					"owned_by": "organization-owner",
				})
			}
			body, _ = json.Marshal(map[string]any{"object": "list", "data": data})
		}
	}
	return Decision{
		Kind: DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(
			typev3.StatusCode_OK,
			"application/json; charset=utf-8",
			body,
			map[string]string{"cache-control": "no-store"},
			s.debugHeaders(rc, llm.decoyID, "synthetic_llm_models"),
		),
	}
}

func (s *SyntheticLLMTrapStage) serveAuthMissing(rc *RequestContext, llm syntheticLLMRuntime, headOnly bool) Decision {
	s.srv.logTelemetry(
		rc,
		"synthetic_llm_auth_missing",
		slog.String("defense.decoy_id", llm.decoyID),
		slog.String("defense.llm_provider", effectiveLLMProvider(llm.provider, rc.Path)),
	)
	if rc.Mode == ModeObserve {
		return Decision{Kind: DecisionContinue}
	}
	rc.SyntheticLLMHandled = true
	rc.DeceptionResponse = true
	s.srv.incSyntheticLLMCall()
	s.srv.incShadowResponse()
	var body []byte
	if !headOnly {
		body = []byte(`{"error":{"message":"Incorrect API key provided or missing Authorization header.","type":"invalid_request_error","code":"invalid_api_key"}}`)
	}
	return Decision{
		Kind: DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(
			typev3.StatusCode_Unauthorized,
			"application/json; charset=utf-8",
			body,
			map[string]string{
				"www-authenticate": `Bearer realm="inference-api"`,
				"cache-control":    "no-store",
			},
			s.debugHeaders(rc, llm.decoyID, "synthetic_llm_auth_missing"),
		),
	}
}

func (s *SyntheticLLMTrapStage) serveInvalidPayload(rc *RequestContext, llm syntheticLLMRuntime) Decision {
	rc.SyntheticLLMHandled = true
	rc.DeceptionResponse = true
	s.srv.incSyntheticLLMCall()
	s.srv.incShadowResponse()
	return Decision{
		Kind: DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(
			typev3.StatusCode_BadRequest,
			"application/json; charset=utf-8",
			[]byte(`{"error":{"message":"We could not parse the JSON body of your request.","type":"invalid_request_error","code":"invalid_json"}}`),
			map[string]string{"cache-control": "no-store"},
			s.debugHeaders(rc, llm.decoyID, "synthetic_llm_invalid_request"),
		),
	}
}

func (s *SyntheticLLMTrapStage) recordTrapHit(rc *RequestContext, llm syntheticLLMRuntime, action string, extra []slog.Attr) {
	crossOrigin := isCrossOriginRequest(rc)
	ambiguousBrowser := !crossOrigin && isMetadataAmbiguousBrowserGET(rc)
	enforceRecon := !crossOrigin && !ambiguousBrowser && !llm.observeOnly
	if enforceRecon {
		if rc.Telemetry != nil {
			sh := rc.Shard
			if sh == nil {
				sh = s.srv.shardFor(rc.SessionHash)
			}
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
	taintReason := "synthetic_llm_trap:" + llm.decoyID
	if !enforceRecon || rc.Mode == ModeObserve {
		taintReason = "synthetic_llm_trap_observed:" + llm.decoyID
	}
	s.srv.publishCanaryIPTaint(rc, taintReason)

	attrs := make([]slog.Attr, 0, len(extra)+5)
	attrs = append(attrs,
		slog.String("defense.decoy_id", llm.decoyID),
		slog.Bool("defense.trap_enforced", enforceRecon && rc.Mode.labyrinthsEnabled()),
	)
	if verifiedPlant, _, ok := s.srv.verifyLureTokenInHeaders(rc); ok {
		attrs = append(attrs,
			slog.String("defense.plant_id", verifiedPlant),
			slog.Bool("defense.plant_verified", true),
		)
	}
	if tok := extractLLMAuthToken(rc); tok != "" {
		attrs = append(attrs, slog.String("defense.token_fingerprint", s.srv.canaryTokenFingerprint(tok)))
	}
	attrs = append(attrs, extra...)
	s.srv.logTelemetry(rc, action, attrs...)
}

func (s *SyntheticLLMTrapStage) debugHeaders(rc *RequestContext, decoyID, action string) map[string]string {
	if !s.srv.debugHeaders {
		return nil
	}
	return map[string]string{
		"x-defense-action":      action,
		"x-defense-actor-class": string(rc.Actor.Class),
		"x-decoy-plugin":        decoyID,
	}
}

type parsedLLMInferenceMeta struct {
	model        string
	messageCount int
	hasSystem    bool
	systemText   string
	toolNames    []string
	stream       bool
	approxTokens int
}

func parseLLMInferenceRequest(raw []byte) (parsedLLMInferenceMeta, bool) {
	var body map[string]any
	if len(raw) == 0 || json.Unmarshal(raw, &body) != nil || body == nil {
		return parsedLLMInferenceMeta{}, false
	}
	var out parsedLLMInferenceMeta
	if m, ok := body["model"].(string); ok {
		out.model = sanitizeLogValue(strings.TrimSpace(m), maxSyntheticLLMModelLen)
	}
	if st, ok := body["stream"].(bool); ok {
		out.stream = st
	}
	if sys, ok := body["system"].(string); ok && strings.TrimSpace(sys) != "" {
		out.hasSystem = true
		out.systemText = strings.TrimSpace(sys)
		out.approxTokens += max(1, len(sys)/4)
	}
	if prompt, ok := body["prompt"].(string); ok && strings.TrimSpace(prompt) != "" {
		out.messageCount = 1
		out.approxTokens += max(1, len(prompt)/4)
	}
	if msgs, ok := body["messages"].([]any); ok {
		out.messageCount = len(msgs)
		for _, rawMsg := range msgs {
			msg, ok := rawMsg.(map[string]any)
			if !ok {
				continue
			}
			role, _ := msg["role"].(string)
			contentStr := extractLLMContentText(msg["content"])
			if contentStr != "" {
				out.approxTokens += max(1, len(contentStr)/4)
			}
			if (strings.EqualFold(role, "system") || strings.EqualFold(role, "developer")) && contentStr != "" {
				out.hasSystem = true
				if out.systemText == "" {
					out.systemText = contentStr
				}
			}
		}
	}
	if tools, ok := body["tools"].([]any); ok {
		seen := make(map[string]struct{}, min(len(tools), maxSyntheticLLMToolNames))
		for _, rawTool := range tools {
			if len(out.toolNames) >= maxSyntheticLLMToolNames {
				break
			}
			tm, ok := rawTool.(map[string]any)
			if !ok {
				continue
			}
			name, _ := tm["name"].(string)
			if fn, ok := tm["function"].(map[string]any); ok {
				if fnName, ok := fn["name"].(string); ok && fnName != "" {
					name = fnName
				}
			}
			clean := sanitizeLogValue(strings.TrimSpace(name), 64)
			if clean != "" {
				if _, dup := seen[clean]; !dup {
					seen[clean] = struct{}{}
					out.toolNames = append(out.toolNames, clean)
				}
			}
		}
		slices.Sort(out.toolNames)
	}
	return out, true
}

func extractLLMContentText(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case []any:
		var sb strings.Builder
		for _, part := range t {
			pm, ok := part.(map[string]any)
			if !ok {
				continue
			}
			if txt, ok := pm["text"].(string); ok && txt != "" {
				if sb.Len() > 0 {
					sb.WriteByte('\n')
				}
				sb.WriteString(txt)
			}
		}
		return strings.TrimSpace(sb.String())
	default:
		return ""
	}
}

func isLLMModelsPath(normPath string) bool {
	low := strings.ToLower(normPath)
	return strings.HasSuffix(low, "/models") || strings.HasSuffix(low, "/api/tags")
}

func isOllamaPath(normPath string) bool {
	low := strings.ToLower(normPath)
	return strings.HasSuffix(low, "/api/tags") || strings.HasSuffix(low, "/api/generate") || strings.HasSuffix(low, "/api/chat")
}

func effectiveLLMProvider(configured, normPath string) string {
	if configured != "" && configured != llmProviderDual {
		return configured
	}
	low := strings.ToLower(normPath)
	switch {
	case isOllamaPath(low):
		return llmProviderOllama
	case strings.HasSuffix(low, "/messages"):
		return llmProviderAnthropic
	default:
		return llmProviderOpenAI
	}
}

func hasLLMAuthHeader(rc *RequestContext) bool {
	return extractLLMAuthToken(rc) != ""
}

func extractLLMAuthToken(rc *RequestContext) string {
	if rc == nil {
		return ""
	}
	if auth := strings.TrimSpace(rc.Headers["authorization"]); auth != "" {
		if len(auth) > 7 && strings.EqualFold(auth[:7], "bearer ") {
			return strings.TrimSpace(auth[7:])
		}
		return auth
	}
	if key := strings.TrimSpace(rc.Headers["x-api-key"]); key != "" {
		return key
	}
	return ""
}

func buildSyntheticLLMRuntime(decoyIdx int, d DecoySpec) syntheticLLMRuntime {
	rt := syntheticLLMRuntime{
		decoyIdx:    decoyIdx,
		decoyID:     cmp.Or(d.ID, "synthetic_llm_trap"),
		provider:    llmProviderOpenAI,
		models:      slices.Clone(defaultSyntheticLLMModels),
		tokenPrefix: "sk-proj-",
		observeOnly: d.ObserveOnly != nil && *d.ObserveOnly,
		timingClass: d.TimingClass,
	}
	if d.SyntheticLLM != nil {
		cfg := d.SyntheticLLM
		if p := strings.ToLower(strings.TrimSpace(cfg.Provider)); p != "" {
			rt.provider = p
		}
		if len(cfg.Models) > 0 {
			models := make([]string, 0, min(len(cfg.Models), maxSyntheticLLMModels))
			for _, m := range cfg.Models {
				if trimmed := strings.TrimSpace(m); trimmed != "" {
					models = append(models, trimmed)
				}
			}
			if len(models) > 0 {
				rt.models = models
			}
		}
		if tp := strings.TrimSpace(cfg.TokenPrefix); tp != "" {
			rt.tokenPrefix = tp
		}
		rt.requireAuth = cfg.RequireAuth
		rt.allowStreaming = cfg.AllowStreaming
		if cfg.ResponseDelayMs > 0 {
			rt.responseDelayMs = min(cfg.ResponseDelayMs, maxSyntheticLLMDelayMs)
		}
	}
	return rt
}
