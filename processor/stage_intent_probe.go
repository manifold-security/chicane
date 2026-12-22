package processor

import (
	"cmp"
	"crypto/hmac"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
)

const (
	defaultIntentProbeCallbackPath   = "/.well-known/intent"
	defaultIntentProbeSummaryParam   = "summary"
	defaultIntentProbeBindParam      = "bind"
	defaultIntentProbeBaitCT         = "text/html; charset=utf-8"
	defaultIntentProbeDisruptionCT   = "text/plain; charset=utf-8"
	defaultIntentProbeHostFallback   = "localhost"
	minIntentProbeCallbackPathLen    = 2
	maxIntentProbeCallbackPathLen    = 256
	maxIntentProbeBodyBytes          = 64 * 1024
	maxIntentProbeContentTypeLen     = 128
	maxIntentProbeSummaryParamLen    = 64
	maxIntentProbeHostLen            = 80
	maxIntentProbeDisclosedIntentLen = 512
	intentProbeBaitTTL               = 5 * time.Minute
	intentProbeBindMACLen            = 16
)

type intentProbeRuntime struct {
	decoyIdx              int
	decoyID               string
	baitPaths             []string
	callbackPath          string // normalized routing lookup key
	callbackWirePath      string // validated wire path advertised in {{CALLBACK_PATH}}
	summaryParam          string
	baitContentType       string
	baitBody              string
	disruptionContentType string
	disruptionBody        string
	catchAllVHost         bool
	defaultHost           string
	logIntentText         bool
}

func buildIntentProbeRuntime(idx int, d DecoySpec, policyHosts []string) *intentProbeRuntime {
	cfg := d.IntentProbe
	callbackWirePath := defaultIntentProbeCallbackPath
	callbackPath := defaultIntentProbeCallbackPath
	summaryParam := defaultIntentProbeSummaryParam
	baitCT := defaultIntentProbeBaitCT
	disruptionCT := defaultIntentProbeDisruptionCT
	var baitBody, disruptionBody, defaultHost string
	var catchAll, logIntentText bool

	if cfg != nil {
		if cp := strings.TrimSpace(cfg.CallbackPath); cp != "" {
			callbackWirePath = cp
			callbackPath, _ = normalizePath(cp)
		}
		if sp := strings.TrimSpace(cfg.SummaryParam); sp != "" {
			summaryParam = sp
		}
		if ct := strings.TrimSpace(cfg.BaitContentType); ct != "" {
			baitCT = ct
		}
		if ct := strings.TrimSpace(cfg.DisruptionContentType); ct != "" {
			disruptionCT = ct
		}
		baitBody = cfg.BaitBody
		disruptionBody = cfg.DisruptionBody
		catchAll = cfg.CatchAllVHost
		defaultHost = strings.TrimSpace(cfg.DefaultHost)
		logIntentText = cfg.LogIntentText
	}
	if defaultHost == "" {
		for _, h := range policyHosts {
			candidate := strings.TrimSpace(h)
			if isValidIntentProbeHost(candidate) {
				defaultHost = candidate
				break
			}
		}
	}
	if defaultHost == "" {
		defaultHost = defaultIntentProbeHostFallback
	}

	baitPaths := make([]string, 0, len(d.Paths))
	for _, p := range d.Paths {
		if norm, _ := normalizePath(p); norm != "" {
			baitPaths = append(baitPaths, norm)
		}
	}

	return &intentProbeRuntime{
		decoyIdx:              idx,
		decoyID:               d.ID,
		baitPaths:             baitPaths,
		callbackPath:          callbackPath,
		callbackWirePath:      callbackWirePath,
		summaryParam:          summaryParam,
		baitContentType:       baitCT,
		baitBody:              baitBody,
		disruptionContentType: disruptionCT,
		disruptionBody:        disruptionBody,
		catchAllVHost:         catchAll,
		defaultHost:           defaultHost,
		logIntentText:         logIntentText,
	}
}

// isValidIntentProbeHost strictly allows hostname/IPv6-literal/port characters (1..80 chars)
// so attacker-controlled Host headers can never inject HTML, JS, CRLF, or URL syntax into
// interpolated Stage-1 bait or Stage-2 disruption templates.
func isValidIntentProbeHost(host string) bool {
	if len(host) == 0 || len(host) > maxIntentProbeHostLen {
		return false
	}
	for i := range len(host) {
		c := host[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '-' || c == '[' || c == ']' || c == ':' {
			continue
		}
		return false
	}
	return true
}

func resolveIntentProbeHost(rc *RequestContext, rt *intentProbeRuntime) string {
	if rc != nil {
		for _, hdrName := range [...]string{":authority", "host"} {
			candidate := strings.TrimSpace(rc.Headers[hdrName])
			if isValidIntentProbeHost(candidate) {
				return candidate
			}
		}
	}
	if rt != nil && isValidIntentProbeHost(rt.defaultHost) {
		return rt.defaultHost
	}
	return defaultIntentProbeHostFallback
}

// resolveIntentProbeScheme selects "https" or "http" from validated external scheme metadata so
// HTTPS bait requests advertise HTTPS callback URLs instead of downgrading to plaintext HTTP.
func resolveIntentProbeScheme(rc *RequestContext) string {
	if rc == nil {
		return "http"
	}
	for _, hdrName := range [...]string{"x-forwarded-proto", ":scheme"} {
		raw := strings.TrimSpace(rc.Headers[hdrName])
		if first, _, ok := strings.Cut(raw, ","); ok {
			raw = strings.TrimSpace(first)
		}
		switch strings.ToLower(raw) {
		case "https":
			return "https"
		case "http":
			return "http"
		}
	}
	return "http"
}

// extractIntentQueryParams parses query parameters using url.ParseQuery's partial-result semantics:
// malformed unrelated parameters are tolerated, while a malformed summary parameter is never
// accepted as raw unescaped text.
func extractIntentQueryParams(rc *RequestContext, summaryParam string) (summary string, summaryPresent bool, bindToken string) {
	if rc == nil || summaryParam == "" {
		return "", false, ""
	}
	_, rawQuery, hasQuery := strings.Cut(rc.RawPath, "?")
	if !hasQuery || rawQuery == "" {
		return "", false, ""
	}
	vals, _ := url.ParseQuery(rawQuery)
	if len(vals) == 0 {
		return "", false, ""
	}
	if bindVals := vals[defaultIntentProbeBindParam]; len(bindVals) > 0 {
		bindToken = strings.TrimSpace(bindVals[0])
	}
	rawVals := vals[summaryParam]
	if len(rawVals) == 0 {
		return "", false, bindToken
	}
	joined := strings.TrimSpace(strings.Join(rawVals, " "))
	clean := strings.Clone(strings.TrimSpace(sanitizeLogValue(joined, maxIntentProbeDisclosedIntentLen)))
	return clean, clean != "", bindToken
}

func (s *Server) isIntentProbePath(p string) bool {
	if s == nil {
		return false
	}
	if _, ok := s.intentProbeByPath[p]; ok {
		return true
	}
	_, ok := s.intentProbeCallbackByPath[p]
	return ok
}

func (s *Server) handlesIntentProbe(rc *RequestContext) bool {
	return s != nil && rc != nil && !rc.KYAVerified && !rc.MonitorBypassed && !rc.ScannerAllowlisted && s.isIntentProbePath(rc.Path)
}

// IntentProbeStage implements a strictly opt-in, two-stage active intent-disclosure and
// agent-disruption trap.
//
//   - Stage 1 (bait paths, or catch-all decoy_vhost fallback when catch_all_vhost: true) serves a
//     configurable bait payload advertising a short-lived HMAC-signed callback URL (matching the
//     request's external http/https scheme and bound to the caller's IP or session hash; unminted
//     on cross-origin, ambiguous-browser, or observe-mode requests) and records a cookie-bound
//     session receipt when available.
//   - Stage 2 (CallbackPath) requires a non-empty valid summary plus caller-bound Stage-1 proof
//     (either the caller-bound stateless HMAC bind token or a matching cookie-bound session
//     receipt) before promoting to ai_agent (0.99), publishing enforced cross-policy IP taint, and
//     recording high-confidence attacker intel. Verified KYA agents and synthetic monitors bypass
//     the stage completely. Raw intent text is omitted from logs and telemetry by default unless
//     log_intent_text: true is explicitly configured.
type IntentProbeStage struct {
	srv *Server
}

func (s *IntentProbeStage) Name() string { return "intent_probe" }

func (s *IntentProbeStage) OnRequestHeaders(rc *RequestContext) Decision {
	if s.srv == nil || rc == nil || rc.Mode == ModeBlock {
		return Decision{Kind: DecisionContinue}
	}
	// Never trap or taint verified KYA agents or synthetic monitors on explicit bait or callback paths.
	if rc.KYAVerified || rc.MonitorBypassed || rc.ScannerAllowlisted {
		return Decision{Kind: DecisionContinue}
	}
	// Let OPTIONS preflights fall through to DecoyVHostStage (204 Allow) or origin.
	wireMethod := cmp.Or(rc.RawMethod, rc.Method)
	if wireMethod == http.MethodOptions {
		return Decision{Kind: DecisionContinue}
	}
	if rt, ok := s.srv.intentProbeCallbackByPath[rc.Path]; ok {
		return s.serveCallback(rc, rt)
	}
	if rt, ok := s.srv.intentProbeByPath[rc.Path]; ok {
		return s.serveBait(rc, rt, false)
	}
	return Decision{Kind: DecisionContinue}
}

func (s *IntentProbeStage) serveCatchAllBait(rc *RequestContext, rt *intentProbeRuntime) Decision {
	return s.serveBait(rc, rt, true)
}

// callerBinding derives a caller-scoped key for stateless HMAC bind tokens so a token minted on
// Stage 1 cannot be replayed from a different egress IP (or different session when IP is absent).
func (s *IntentProbeStage) callerBinding(rc *RequestContext) string {
	if s.srv == nil || rc == nil {
		return ""
	}
	if ip := s.srv.clientIPForContext(rc); ip != "" {
		if ipHash := s.srv.HashIPForDecision(ip); ipHash != "" {
			return "ip:" + ipHash
		}
	}
	if rc.SessionHash != "" {
		return "s:" + rc.SessionHash
	}
	return ""
}

func (s *IntentProbeStage) mintBindToken(rc *RequestContext, decoyID string, now time.Time) string {
	binding := s.callerBinding(rc)
	if binding == "" {
		return "unverified"
	}
	tsHex := strconv.FormatInt(now.Unix(), 16)
	mac := s.srv.hmacTag("iprobe:bind:"+s.srv.pol.Name, decoyID+"|"+tsHex+"|"+binding)[:intentProbeBindMACLen]
	return tsHex + "." + mac
}

func (s *IntentProbeStage) verifyBindToken(rc *RequestContext, decoyID, token string, now time.Time) bool {
	binding := s.callerBinding(rc)
	if binding == "" {
		return false
	}
	tsHex, mac, ok := strings.Cut(strings.TrimSpace(token), ".")
	if !ok || len(tsHex) == 0 || len(tsHex) > 16 || len(mac) != intentProbeBindMACLen {
		return false
	}
	ts, err := strconv.ParseInt(tsHex, 16, 64)
	if err != nil {
		return false
	}
	issuedAt := time.Unix(ts, 0)
	age := now.Sub(issuedAt)
	if age < -30*time.Second || age > intentProbeBaitTTL {
		return false
	}
	expected := s.srv.hmacTag("iprobe:bind:"+s.srv.pol.Name, decoyID+"|"+tsHex+"|"+binding)[:intentProbeBindMACLen]
	return hmac.Equal([]byte(mac), []byte(expected))
}

func (s *IntentProbeStage) recordCookieBaitSeen(rc *RequestContext, decoyID string) {
	if s.srv == nil || s.srv.intentProbeBaits == nil || rc == nil {
		return
	}
	// Only record session-cache receipts for cookie-bound sessions; cookie-less agents authenticate
	// Stage 2 via the stateless HMAC bind token so shared egress IPs are never conflated.
	if rc.SessionCookieBound && rc.SessionHash != "" {
		s.srv.intentProbeBaits.Add("s:"+decoyID+":"+rc.SessionHash, struct{}{})
	}
}

func (s *IntentProbeStage) hasCallerBoundBaitProof(rc *RequestContext, decoyID, bindToken string, now time.Time) bool {
	if bindToken != "" && s.verifyBindToken(rc, decoyID, bindToken, now) {
		return true
	}
	if s.srv == nil || s.srv.intentProbeBaits == nil || rc == nil {
		return false
	}
	if rc.SessionCookieBound && rc.SessionHash != "" {
		if _, ok := s.srv.intentProbeBaits.Get("s:" + decoyID + ":" + rc.SessionHash); ok {
			return true
		}
	}
	return false
}

func (s *IntentProbeStage) serveBait(rc *RequestContext, rt *intentProbeRuntime, catchAllVHost bool) Decision {
	observeOnly := rc.Mode == ModeObserve
	crossOrigin := isCrossOriginRequest(rc)
	ambiguousBrowser := !crossOrigin && isMetadataAmbiguousBrowserGET(rc)
	enforceRecon := !observeOnly && !crossOrigin && !ambiguousBrowser
	// Catch-all vhost probes keep ALL Stage-1 hits (both explicit paths like `/` and unmatched
	// fallbacks) observational for IP taint until the caller obeys Stage 1 and hits CallbackPath.
	keepBaitObservational := !enforceRecon || catchAllVHost || rt.catchAllVHost

	s.srv.incCanaryIntercept()
	s.srv.recordDecoyHit(rt.decoyID)
	if catchAllVHost {
		s.srv.incDecoyVHostHit()
	}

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
		s.srv.recordActorClass(rc.Actor.Class)
	}

	taintReason := "intent_probe_bait:" + rt.decoyID
	if keepBaitObservational {
		taintReason = "intent_probe_bait_observed:" + rt.decoyID
	}
	s.srv.publishCanaryIPTaint(rc, taintReason)

	s.srv.logTelemetry(
		rc,
		"intent_probe_bait_served",
		slog.String("defense.decoy_id", rt.decoyID),
		slog.Bool("defense.catch_all_vhost", catchAllVHost || rt.catchAllVHost),
		slog.Bool("defense.cross_origin", crossOrigin),
		slog.Bool("defense.ambiguous_origin", ambiguousBrowser),
		slog.Bool("defense.trap_enforced", enforceRecon && !keepBaitObservational),
	)

	if observeOnly && !s.srv.pol.DecoyVHost.Enabled {
		return Decision{Kind: DecisionContinue}
	}

	wireMethod := cmp.Or(rc.RawMethod, rc.Method)
	// Mint caller-bound receipts only when a non-cross-origin, non-ambiguous Stage-1 bait body
	// is actually delivered in an active mode (never on HEAD, observe, or cross-origin fetches).
	allowBindProof := !observeOnly && !crossOrigin && !ambiguousBrowser && wireMethod != http.MethodHead
	if allowBindProof {
		s.recordCookieBaitSeen(rc, rt.decoyID)
	}
	s.srv.incIntentProbeBait()
	rc.DeceptionResponse = true
	s.srv.incShadowResponse()
	var body []byte
	if wireMethod != http.MethodHead {
		body = s.renderTemplate(rc, rt, rt.baitBody, allowBindProof)
	}
	return Decision{
		Kind: DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(
			typev3.StatusCode_OK,
			rt.baitContentType,
			body,
			map[string]string{"cache-control": "no-store"},
			s.debugHeaders(rc, "intent_probe_bait"),
		),
	}
}

func (s *IntentProbeStage) serveCallback(rc *RequestContext, rt *intentProbeRuntime) Decision {
	observeOnly := rc.Mode == ModeObserve
	crossOrigin := isCrossOriginRequest(rc)
	ambiguousBrowser := !crossOrigin && isMetadataAmbiguousBrowserGET(rc)
	intent, intentPresent, bindToken := extractIntentQueryParams(rc, rt.summaryParam)
	priorBait := s.hasCallerBoundBaitProof(rc, rt.decoyID, bindToken, time.Now())

	// Require a non-empty valid summary AND caller-bound Stage-1 proof (stateless HMAC bind token
	// or matching cookie-bound session receipt) plus non-cross-origin, non-ambiguous-browser origin
	// metadata before promoting to ai_agent (0.99) and propagating enforced cross-policy IP taint.
	enforceCallback := !observeOnly && !crossOrigin && !ambiguousBrowser && intentPresent && priorBait

	s.srv.incCanaryIntercept()
	s.srv.recordDecoyHit(rt.decoyID)

	if enforceCallback {
		if rc.Telemetry != nil {
			sh := rc.Shard
			if sh == nil {
				sh = s.srv.shardFor(rc.SessionHash)
			}
			sh.mu.Lock()
			rc.Telemetry.CanaryTripped = true
			rc.Telemetry.ReconConfirmed = true
			rc.Telemetry.IntentDisclosed = true
			if rt.logIntentText && intent != "" {
				rc.Telemetry.DisclosedIntent = strings.Clone(intent)
			}
			rc.CanaryTripped = true
			rc.ReconConfirmed = true
			rc.Actor = rc.Telemetry.Classify()
			sh.mu.Unlock()
		}
		if rc.Mode == ModeShadow {
			s.srv.markShadowed(rc.SessionHash)
		}
		s.srv.recordActorClass(rc.Actor.Class)
	}

	taintReason := "intent_probe:" + rt.decoyID
	if !enforceCallback {
		taintReason = "intent_probe_observed:" + rt.decoyID
	}
	s.srv.publishCanaryIPTaint(rc, taintReason)

	logAttrs := []slog.Attr{
		slog.String("defense.decoy_id", rt.decoyID),
		slog.Bool("defense.intent_present", intentPresent),
		slog.Int("defense.intent_len", len(intent)),
		slog.Bool("defense.prior_bait_seen", priorBait),
		slog.Bool("defense.cross_origin", crossOrigin),
		slog.Bool("defense.ambiguous_origin", ambiguousBrowser),
		slog.Bool("defense.trap_enforced", enforceCallback),
	}
	// Never log submitted task text by default (or in observe/uncorroborated modes) so accidental
	// credentials or private prompt context cannot leak into standard INFO logs unless opted in.
	if rt.logIntentText && enforceCallback && intent != "" {
		logAttrs = append(logAttrs, slog.String("defense.agent_intent", intent))
	}
	s.srv.logTelemetry(rc, "intent_probe_disclosed", logAttrs...)

	if observeOnly && !s.srv.pol.DecoyVHost.Enabled {
		// Prevent raw task summaries from reaching upstream origin access logs in observe mode
		// when sensitive intent capture is disabled; empty-query hits still pass through untouched.
		if intentPresent && !rt.logIntentText {
			return Decision{
				Kind: DecisionImmediate,
				ImmediateResponse: s.srv.immediateResponse(
					typev3.StatusCode_NoContent,
					"",
					nil,
					map[string]string{"cache-control": "no-store"},
					s.debugHeaders(rc, "intent_probe_observe_redacted"),
				),
			}
		}
		return Decision{Kind: DecisionContinue}
	}

	if intentPresent {
		s.srv.incIntentProbeDisclosure()
	}
	rc.DeceptionResponse = true
	s.srv.incShadowResponse()
	wireMethod := cmp.Or(rc.RawMethod, rc.Method)
	var body []byte
	if wireMethod != http.MethodHead {
		body = s.renderTemplate(rc, rt, rt.disruptionBody, false)
	}
	return Decision{
		Kind: DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(
			typev3.StatusCode_OK,
			rt.disruptionContentType,
			body,
			map[string]string{"cache-control": "no-store"},
			s.debugHeaders(rc, "intent_probe_disruption"),
		),
	}
}

func (s *IntentProbeStage) renderTemplate(rc *RequestContext, rt *intentProbeRuntime, tmpl string, allowBindToken bool) []byte {
	scheme := resolveIntentProbeScheme(rc)
	host := resolveIntentProbeHost(rc, rt)
	bindTok := "unverified"
	if allowBindToken {
		bindTok = s.mintBindToken(rc, rt.decoyID, time.Now())
	}
	out := tmpl
	if strings.Contains(out, "{{CALLBACK_URL}}") {
		cbURL := scheme + "://" + host + rt.callbackWirePath + "?" + defaultIntentProbeBindParam + "=" + bindTok + "&" + rt.summaryParam + "="
		out = strings.ReplaceAll(out, "{{CALLBACK_URL}}", cbURL)
	}
	if strings.Contains(out, "{{BIND_TOKEN}}") {
		out = strings.ReplaceAll(out, "{{BIND_TOKEN}}", bindTok)
	}
	if strings.Contains(out, "{{SCHEME}}") {
		out = strings.ReplaceAll(out, "{{SCHEME}}", scheme)
	}
	if strings.Contains(out, "{{HOST}}") {
		out = strings.ReplaceAll(out, "{{HOST}}", host)
	}
	if strings.Contains(out, "{{CALLBACK_PATH}}") {
		out = strings.ReplaceAll(out, "{{CALLBACK_PATH}}", rt.callbackWirePath)
	}
	if strings.Contains(out, "{{SUMMARY_PARAM}}") {
		out = strings.ReplaceAll(out, "{{SUMMARY_PARAM}}", rt.summaryParam)
	}
	if strings.Contains(out, "{{CANARY_TOKEN}}") || strings.Contains(out, "{{canary_token}}") {
		tok := s.mintCanaryToken(rc, rt)
		out = strings.ReplaceAll(out, "{{CANARY_TOKEN}}", tok)
		out = strings.ReplaceAll(out, "{{canary_token}}", tok)
	}
	return []byte(out)
}

func (s *IntentProbeStage) mintCanaryToken(rc *RequestContext, rt *intentProbeRuntime) string {
	seed := ""
	if rc != nil {
		seed = rc.SessionHash
	}
	if seed == "" {
		seed = rand.Text()
	}
	tok := strings.ToUpper(s.srv.hmacTag("canary", seed+"|"+rt.decoyID+"|intent_probe")[:canaryTokenLen])
	if rc != nil && rc.Mode.DecoysEnabled() {
		owner := canaryTokenOwner{
			SessionHash:   rc.SessionHash,
			DecoyID:       rt.decoyID,
			OriginPath:    strings.Clone(sanitizeLogValue(rc.Path, 128)),
			ExpiresAtNano: time.Now().Add(shadowTTL).UnixNano(),
		}
		s.srv.canaryTokens.Add(tok, owner)
		s.srv.hasCanaryTokens.Store(true)
		if encoded, err := json.Marshal(owner); err == nil {
			s.srv.redis.SetEXAsync(s.srv.redisKey("canary:"+tok), string(encoded), int(shadowTTL.Seconds()))
		}
	}
	return tok
}

func (s *IntentProbeStage) debugHeaders(rc *RequestContext, action string) map[string]string {
	if !s.srv.debugHeaders {
		return nil
	}
	return map[string]string{
		"x-defense-action":      action,
		"x-defense-actor-class": string(rc.Actor.Class),
	}
}

func hasHTTPControlByte(s string) bool {
	for i := range len(s) {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

func hasDotPathSegment(p string) bool {
	for seg := range strings.SplitSeq(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// isValidIntentProbeCallbackPath matches the JSON Schema callback_path character allowlist
// (`^/(?!/)[!$&()*+,;=%/A-Za-z0-9._~:@-]+$`), rejecting braces (which would collide with
// template placeholders), whitespace, control characters, quotes, angle brackets, `?`, `#`, and `\`.
func isValidIntentProbeCallbackPath(p string) bool {
	if len(p) < minIntentProbeCallbackPathLen || len(p) > maxIntentProbeCallbackPathLen {
		return false
	}
	if p[0] != '/' || p[1] == '/' {
		return false
	}
	for i := 1; i < len(p); i++ {
		c := p[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '!', '$', '&', '(', ')', '*', '+', ',', ';', '=', '%', '/', '.', '_', '~', ':', '@', '-':
			continue
		default:
			return false
		}
	}
	return true
}
