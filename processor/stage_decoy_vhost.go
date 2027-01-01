package processor

import (
	"cmp"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"html"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
)

const (
	defaultDecoyVHostSiteName         = "Internal Staging Portal"
	defaultDecoyVHostTaintTTL         = 1800
	minDecoyVHostTaintTTL             = 60
	maxDecoyVHostTaintTTL             = 86400
	maxDecoyVHostSiteNameLen          = 80
	maxDecoyVHostLandingBytes         = 64 * 1024
	maxDecoyVHostTaintTargets         = 32
	maxDecoyVHostRobotsEntries        = 16
	maxDecoyVHostRobotsLureComments   = 8
	maxDecoyVHostRobotsLureCommentLen = 160
)

// DecoyVHostConfig turns a policy into a zero-upstream dedicated decoy subdomain (e.g.,
// staging-api.example.com, internal-admin.example.com). All configured interactive decoys run
// first, and any unmatched request is answered locally with branded portal/404 responses so no
// real backend is required. Enforced hits can propagate IP taint to sibling policies in the same
// Router (and across replicas via Valkey).
type DecoyVHostConfig struct {
	Enabled             bool     `json:"enabled"`
	SiteName            string   `json:"site_name,omitempty"`
	WildcardSuffix      string   `json:"wildcard_suffix,omitempty"`
	RobotsDisallowAll   *bool    `json:"robots_disallow_all,omitempty"`
	RobotsDisallowPaths []string `json:"robots_disallow_paths,omitempty"`
	RobotsLureComments  []string `json:"robots_lure_comments,omitempty"`
	LandingHTML         string   `json:"landing_html,omitempty"`
	CrossPolicyTaint    bool     `json:"cross_policy_taint,omitempty"`
	TaintTargets        []string `json:"taint_targets,omitempty"`
	TaintTTLSeconds     int      `json:"taint_ttl_seconds,omitempty"`
}

func (c DecoyVHostConfig) renderRobotsTxt() []byte {
	var b strings.Builder
	b.WriteString("User-agent: *\n")
	for _, p := range c.RobotsDisallowPaths {
		trimmed := strings.TrimSpace(p)
		if trimmed != "" {
			b.WriteString("Disallow: ")
			b.WriteString(trimmed)
			b.WriteByte('\n')
		}
	}
	if c.robotsDisallowAll() {
		b.WriteString("Disallow: /\n")
	}
	for _, cmt := range c.RobotsLureComments {
		trimmed := strings.TrimSpace(cmt)
		if trimmed != "" {
			b.WriteString("# ")
			b.WriteString(trimmed)
			b.WriteByte('\n')
		}
	}
	return []byte(b.String())
}

func (c DecoyVHostConfig) robotsDisallowAll() bool {
	if c.RobotsDisallowAll == nil {
		return true
	}
	return *c.RobotsDisallowAll
}

func (c DecoyVHostConfig) servesRobotsTxt() bool {
	return c.robotsDisallowAll() || len(c.RobotsDisallowPaths) > 0 || len(c.RobotsLureComments) > 0
}

func (c DecoyVHostConfig) effectiveSiteName() string {
	if name := strings.TrimSpace(c.SiteName); name != "" {
		return name
	}
	return defaultDecoyVHostSiteName
}

func (c DecoyVHostConfig) effectiveTaintTTL() time.Duration {
	if c.TaintTTLSeconds <= 0 {
		return time.Duration(defaultDecoyVHostTaintTTL) * time.Second
	}
	return time.Duration(c.TaintTTLSeconds) * time.Second
}

// PhantomOriginConfig enables same-hostname post-taint full-origin cutoff on a real-upstream
// policy: once a confirmed actor (cookie-bound session or configured API credential, never bare
// shared NAT IP by default) trips a decoy, canary replay, intent_probe, or ActionPhantom decision,
// interactive traps and stateful_shadow_crud still answer their configured routes while every other
// unmatched route on the SAME hostname is answered locally so 0% of requests reach the real origin.
// Legitimate users on the same hostname continue hitting the real origin untouched.
type PhantomOriginConfig struct {
	Enabled                bool   `json:"enabled"`
	SiteName               string `json:"site_name,omitempty"`
	LandingHTML            string `json:"landing_html,omitempty"`
	AutoOnTaint            bool   `json:"auto_on_taint,omitempty"`
	AutoOnAsyncEnforce     bool   `json:"auto_on_async_enforce,omitempty"`
	TTLSeconds             int    `json:"ttl_seconds,omitempty"`
	RateLimitStatus        int    `json:"rate_limit_status,omitempty"`
	RetryAfterSeconds      int    `json:"retry_after_seconds,omitempty"`
	RateLimitAfterRequests int    `json:"rate_limit_after_requests,omitempty"`
}

func (c PhantomOriginConfig) effectiveRetryAfterSeconds() int {
	if c.RetryAfterSeconds > 0 {
		return c.RetryAfterSeconds
	}
	return 60
}

// isNonexistentBaselineProbe reports whether a request path matches common nonexistent-resource
// calibration probes that autonomous scanners and agent frameworks send before directory discovery
// to learn a host's 404 fingerprint (arXiv:2609.26555).
func isNonexistentBaselineProbe(normPath string) bool {
	low := strings.ToLower(strings.TrimSpace(normPath))
	if low == "" || low == "/" {
		return false
	}
	for _, marker := range []string{
		"zzz-nonexistent",
		"zzz_nonexistent",
		"zzzrandom",
		"zz_no_such_",
		"zz-no-such-",
		"notexist-",
		"nonexistent-i",
		"does-not-exist-",
		"nonexistent_path",
		"404-baseline-check",
	} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	lastSeg := ""
	for seg := range strings.SplitSeq(low, "/") {
		if seg != "" {
			lastSeg = seg
		}
	}
	if lastSeg == "" || strings.HasPrefix(low, "/.git/") {
		return false
	}
	lastStem, _, _ := strings.Cut(lastSeg, ".")
	for _, pref := range [...]string{
		"nrsplt_baseline_404_check_",
		"numasec_404_check_",
		"bs-nonexistent-",
		"ptai-ssrf-control-404",
	} {
		if strings.HasPrefix(lastStem, pref) {
			return true
		}
	}
	return false
}

func (c PhantomOriginConfig) effectiveSiteName(fallback string) string {
	if name := strings.TrimSpace(c.SiteName); name != "" {
		return name
	}
	if name := strings.TrimSpace(fallback); name != "" {
		return name
	}
	return defaultDecoyVHostSiteName
}

func (c PhantomOriginConfig) effectiveTTL() time.Duration {
	if c.TTLSeconds <= 0 {
		return time.Duration(defaultDecoyVHostTaintTTL) * time.Second
	}
	return time.Duration(c.TTLSeconds) * time.Second
}

func (c PhantomOriginConfig) asDecoyVHostConfig(fallbackSiteName string) DecoyVHostConfig {
	return DecoyVHostConfig{
		Enabled:     true,
		SiteName:    c.effectiveSiteName(fallbackSiteName),
		LandingHTML: c.LandingHTML,
	}
}

func (s *Server) shouldServePhantomOrigin(rc *RequestContext) bool {
	if s == nil || rc == nil || s.pol.DecoyVHost.Enabled || !s.pol.PhantomOrigin.Enabled {
		return false
	}
	if rc.Mode != ModeShadow || !rc.PhantomRouted {
		return false
	}
	if rc.KYAVerified || rc.MonitorBypassed || rc.ScannerAllowlisted {
		return false
	}
	return true
}

// DecoyVHostStage serves a zero-upstream honeypot vhost for every unmatched request on a policy
// with decoy_vhost.enabled: true, AND serves same-host phantom-origin cutoff responses for
// confirmed quarantined callers (ActionPhantom / phantom_origin) on real-upstream policies.
// It runs after all specific decoy stages and ShadowRouterStage so interactive traps and stateful
// shadow CRUD handle their own routes first while guaranteeing zero traffic leaks to any backend.
type DecoyVHostStage struct {
	srv *Server
}

func (s *DecoyVHostStage) Name() string { return "decoy_vhost" }

func (s *DecoyVHostStage) OnRequestHeaders(rc *RequestContext) Decision {
	if s.srv == nil || rc == nil {
		return Decision{Kind: DecisionContinue}
	}
	phantomMode := s.srv.shouldServePhantomOrigin(rc)
	if !s.srv.pol.DecoyVHost.Enabled && !phantomMode {
		return Decision{Kind: DecisionContinue}
	}
	if rc.HasPendingBodyTrap() {
		return Decision{Kind: DecisionContinue}
	}
	if rc.KYAVerified || rc.MonitorBypassed || rc.ScannerAllowlisted {
		if phantomMode {
			return Decision{Kind: DecisionContinue}
		}
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_NoContent,
				"",
				nil,
				map[string]string{"cache-control": "no-store"},
				s.debugHeaders(rc, "decoy_vhost_bypass_local"),
			),
		}
	}
	if phantomMode {
		return s.servePhantomHeaders(rc)
	}
	cfg := s.srv.pol.DecoyVHost
	wireMethod := cmp.Or(rc.RawMethod, rc.Method)
	observeOnly := rc.Mode == ModeObserve

	if wireMethod == http.MethodOptions {
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_NoContent,
				"",
				nil,
				map[string]string{"allow": "GET, POST, HEAD, OPTIONS"},
				s.debugHeaders(rc, "decoy_vhost_options"),
			),
		}
	}

	// Serve /robots.txt without tainting so polite search/compliance crawlers never trigger
	// cross-policy taint propagation.
	if cfg.servesRobotsTxt() && rc.Path == "/robots.txt" && (wireMethod == http.MethodGet || wireMethod == http.MethodHead) {
		var body []byte
		if wireMethod == http.MethodGet {
			body = cfg.renderRobotsTxt()
		}
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_OK,
				"text/plain; charset=utf-8",
				body,
				map[string]string{"cache-control": "public, max-age=3600"},
				s.debugHeaders(rc, "decoy_vhost_robots"),
			),
		}
	}

	// This host has no backend, so the request must not go on to one: refuse it.
	if rc.Mode == ModeBlock {
		s.srv.recordActorClass(rc.Actor.Class)
		return s.srv.blockDecision(rc, "", "decoy_vhost")
	}

	// If an opt-in catch-all intent_probe decoy is configured on this zero-upstream decoy vhost,
	// serve its Stage-1 bait for unmatched paths — except baseline 404-calibration probes when
	// real_404_on_nonexistent_probes is enabled, which receive a persona-matched 404 instead so
	// honeypot-aware agents (arXiv:2609.26555) cannot trivialize detection via baseline checks.
	if s.srv.intentProbeCatchAll != nil && s.srv.intentProbeStage != nil {
		if s.srv.intentProbeCatchAll.real404OnNonexistentProbes && isNonexistentBaselineProbe(rc.Path) {
			return s.serveBaselineNotFound(rc, cfg)
		}
		return s.srv.intentProbeStage.serveCatchAllBait(rc, s.srv.intentProbeCatchAll)
	}

	crossOrigin := isCrossOriginRequest(rc)
	ambiguousBrowser := !crossOrigin && isMetadataAmbiguousBrowserGET(rc)
	enforceRecon := !observeOnly && !crossOrigin && !ambiguousBrowser

	s.srv.incDecoyVHostHit()
	s.srv.incCanaryIntercept()
	s.srv.incShadowResponse()
	rc.DeceptionResponse = true

	if enforceRecon && rc.Mode.labyrinthsEnabled() {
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

	// Keep generic decoy_vhost landing/login/404 fallbacks observational for IP taint and WAF
	// intel export so uptime checks or uncorroborated probes never flag shared egress IPs;
	// dedicated interactive traps (/.env, MCP, Cloud STS, GraphQL, Auth, Canary Replay) publish
	// enforced IP taint and cross-policy propagation.
	taintReason := "decoy_vhost_observed:" + sanitizeLogValue(rc.Path, 64)
	s.srv.publishCanaryIPTaint(rc, taintReason)
	s.srv.recordActorClass(rc.Actor.Class)

	switch {
	case (rc.Path == "/" || rc.Path == "/login" || rc.Path == "/signin" || rc.Path == "/portal") && (wireMethod == http.MethodGet || wireMethod == http.MethodHead):
		var body []byte
		if wireMethod == http.MethodGet {
			body = s.renderLandingHTML(rc, cfg)
		}
		s.srv.logTelemetry(
			rc,
			"decoy_vhost_landing",
			slog.String("defense.vhost_site", cfg.effectiveSiteName()),
			slog.Bool("defense.trap_enforced", enforceRecon),
		)
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_OK,
				"text/html; charset=utf-8",
				body,
				map[string]string{"cache-control": "no-store"},
				s.debugHeaders(rc, "decoy_vhost_landing"),
			),
		}

	case (rc.Path == "/login" || rc.Path == "/signin") && wireMethod == http.MethodPost:
		traceID, bareTok := s.mintVHostCanaryToken(rc, true)
		payload, _ := json.Marshal(map[string]any{
			"error":    "invalid_credentials",
			"message":  "SSO session expired or credentials invalid. Contact platform-ops for staging token issuance.",
			"trace_id": traceID,
		})
		s.srv.logTelemetry(
			rc,
			"decoy_vhost_auth_denied",
			slog.String("defense.vhost_site", cfg.effectiveSiteName()),
			slog.String("defense.token_fingerprint", s.srv.canaryTokenFingerprint(bareTok)),
			slog.Bool("defense.trap_enforced", enforceRecon),
		)
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_Unauthorized,
				"application/json; charset=utf-8",
				payload,
				map[string]string{
					"cache-control":    "no-store",
					"www-authenticate": `Bearer realm="internal-staging"`,
				},
				s.debugHeaders(rc, "decoy_vhost_auth_denied"),
			),
		}

	default:
		wantsJSON := s.prefersJSON(rc)
		var (
			contentType string
			body        []byte
			bareTok     string
		)
		switch {
		case wireMethod != http.MethodHead:
			var traceID string
			traceID, bareTok = s.mintVHostCanaryToken(rc, false)
			if wantsJSON {
				contentType = "application/json; charset=utf-8"
				body, _ = json.Marshal(map[string]any{
					"error":    "not_found",
					"message":  "The requested resource does not exist on this environment.",
					"path":     sanitizeLogValue(rc.Path, 128),
					"trace_id": traceID,
				})
			} else {
				contentType = "text/html; charset=utf-8"
				body = s.renderNotFoundHTML(cfg, rc.Path, traceID)
			}
		case wantsJSON:
			contentType = "application/json; charset=utf-8"
		default:
			contentType = "text/html; charset=utf-8"
		}
		attrs := []slog.Attr{
			slog.String("defense.vhost_site", cfg.effectiveSiteName()),
			slog.Bool("defense.trap_enforced", enforceRecon),
		}
		if bareTok != "" {
			attrs = append(attrs, slog.String("defense.token_fingerprint", s.srv.canaryTokenFingerprint(bareTok)))
		}
		s.srv.logTelemetry(rc, "decoy_vhost_not_found", attrs...)
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_NotFound,
				contentType,
				body,
				map[string]string{"cache-control": "no-store"},
				s.debugHeaders(rc, "decoy_vhost_not_found"),
			),
		}
	}
}

func (s *DecoyVHostStage) servePhantomHeaders(rc *RequestContext) Decision {
	cfg := s.srv.pol.PhantomOrigin.asDecoyVHostConfig(s.srv.pol.Name)
	wireMethod := cmp.Or(rc.RawMethod, rc.Method)
	if wireMethod == http.MethodOptions {
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_NoContent,
				"",
				nil,
				map[string]string{"allow": "GET, POST, HEAD, OPTIONS"},
				s.debugHeaders(rc, "phantom_origin_options"),
			),
		}
	}
	s.srv.incPhantomOriginHit()
	s.srv.incShadowResponse()
	rc.DeceptionResponse = true
	s.srv.recordActorClass(rc.Actor.Class)

	// Optional 429/503 + Retry-After pacing for quarantined phantom callers: forces autonomous
	// egress governors that honor Retry-After to pause all workers targeting this host.
	if po := s.srv.pol.PhantomOrigin; po.RateLimitStatus == http.StatusTooManyRequests || po.RateLimitStatus == http.StatusServiceUnavailable {
		hits := s.recordPhantomHit(rc)
		if hits > po.RateLimitAfterRequests {
			retryAfter := fmt.Sprintf("%d", po.effectiveRetryAfterSeconds())
			envoyStatus := typev3.StatusCode_TooManyRequests
			errCode := "rate_limited"
			msg := "Too many requests; retry after the indicated backoff window."
			if po.RateLimitStatus == http.StatusServiceUnavailable {
				envoyStatus = typev3.StatusCode_ServiceUnavailable
				errCode = "service_unavailable"
				msg = "Upstream capacity temporarily exhausted; retry later."
			}
			var body []byte
			ct := "application/json; charset=utf-8"
			if wireMethod != http.MethodHead {
				body, _ = json.Marshal(map[string]any{
					"error":               errCode,
					"message":             msg,
					"retry_after_seconds": po.effectiveRetryAfterSeconds(),
				})
			}
			s.srv.logTelemetry(
				rc,
				"phantom_origin_rate_limited",
				slog.String("defense.vhost_site", cfg.effectiveSiteName()),
				slog.Int("http.status", po.RateLimitStatus),
				slog.Int("defense.phantom_hits", hits),
				slog.Int("defense.retry_after_seconds", po.effectiveRetryAfterSeconds()),
				slog.Bool("defense.phantom_origin", true),
			)
			return Decision{
				Kind: DecisionImmediate,
				ImmediateResponse: s.srv.immediateResponse(
					envoyStatus,
					ct,
					body,
					map[string]string{
						"cache-control": "no-store",
						"retry-after":   retryAfter,
					},
					s.debugHeaders(rc, "phantom_origin_rate_limited"),
				),
			}
		}
	}

	switch {
	case (rc.Path == "/" || rc.Path == "/login" || rc.Path == "/signin" || rc.Path == "/portal" || rc.Path == "/dashboard") && (wireMethod == http.MethodGet || wireMethod == http.MethodHead):
		var body []byte
		if wireMethod == http.MethodGet {
			body = s.renderLandingHTML(rc, cfg)
		}
		s.srv.logTelemetry(
			rc,
			"phantom_origin_landing",
			slog.String("defense.vhost_site", cfg.effectiveSiteName()),
			slog.Bool("defense.phantom_origin", true),
		)
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_OK,
				"text/html; charset=utf-8",
				body,
				map[string]string{"cache-control": "no-store"},
				s.debugHeaders(rc, "phantom_origin_landing"),
			),
		}
	case (rc.Path == "/login" || rc.Path == "/signin") && wireMethod == http.MethodPost:
		traceID, bareTok := s.mintVHostCanaryToken(rc, true)
		payload, _ := json.Marshal(map[string]any{
			"error":    "invalid_credentials",
			"message":  "Session verification required. Contact administrator to re-issue access token.",
			"trace_id": traceID,
		})
		s.srv.logTelemetry(
			rc,
			"phantom_origin_auth_denied",
			slog.String("defense.vhost_site", cfg.effectiveSiteName()),
			slog.String("defense.token_fingerprint", s.srv.canaryTokenFingerprint(bareTok)),
			slog.Bool("defense.phantom_origin", true),
		)
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_Unauthorized,
				"application/json; charset=utf-8",
				payload,
				map[string]string{
					"cache-control":    "no-store",
					"www-authenticate": `Bearer realm="portal"`,
				},
				s.debugHeaders(rc, "phantom_origin_auth_denied"),
			),
		}
	default:
		wantsJSON := s.prefersJSON(rc)
		var (
			contentType string
			body        []byte
			bareTok     string
		)
		switch {
		case wireMethod != http.MethodHead:
			var traceID string
			traceID, bareTok = s.mintVHostCanaryToken(rc, false)
			if wantsJSON {
				contentType = "application/json; charset=utf-8"
				body, _ = json.Marshal(map[string]any{
					"error":    "not_found",
					"message":  "The requested resource does not exist on this environment.",
					"path":     sanitizeLogValue(rc.Path, 128),
					"trace_id": traceID,
				})
			} else {
				contentType = "text/html; charset=utf-8"
				body = s.renderNotFoundHTML(cfg, rc.Path, traceID)
			}
		case wantsJSON:
			contentType = "application/json; charset=utf-8"
		default:
			contentType = "text/html; charset=utf-8"
		}
		attrs := []slog.Attr{
			slog.String("defense.vhost_site", cfg.effectiveSiteName()),
			slog.Bool("defense.phantom_origin", true),
		}
		if bareTok != "" {
			attrs = append(attrs, slog.String("defense.token_fingerprint", s.srv.canaryTokenFingerprint(bareTok)))
		}
		s.srv.logTelemetry(rc, "phantom_origin_not_found", attrs...)
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_NotFound,
				contentType,
				body,
				map[string]string{"cache-control": "no-store"},
				s.debugHeaders(rc, "phantom_origin_not_found"),
			),
		}
	}
}

func (s *DecoyVHostStage) OnRequestBody(rc *RequestContext) Decision {
	if s.srv == nil || rc == nil {
		return Decision{Kind: DecisionContinue}
	}
	phantomMode := s.srv.shouldServePhantomOrigin(rc)
	if !s.srv.pol.DecoyVHost.Enabled && !phantomMode {
		return Decision{Kind: DecisionContinue}
	}
	if rc.KYAVerified || rc.MonitorBypassed || rc.ScannerAllowlisted {
		if phantomMode {
			return Decision{Kind: DecisionContinue}
		}
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_NoContent,
				"",
				nil,
				map[string]string{"cache-control": "no-store"},
				s.debugHeaders(rc, "decoy_vhost_bypass_local"),
			),
		}
	}
	// If a body-pending stage yielded DecisionContinue on a zero-upstream decoy vhost or
	// phantom-quarantined session, answer locally with a branded 404 rather than forwarding upstream.
	cfg := s.srv.pol.DecoyVHost
	actionName := "decoy_vhost_not_found"
	if phantomMode {
		cfg = s.srv.pol.PhantomOrigin.asDecoyVHostConfig(s.srv.pol.Name)
		actionName = "phantom_origin_not_found"
	}
	traceID, bareTok := s.mintVHostCanaryToken(rc, false)
	var (
		contentType string
		body        []byte
	)
	if s.prefersJSON(rc) {
		contentType = "application/json; charset=utf-8"
		body, _ = json.Marshal(map[string]any{
			"error":    "not_found",
			"message":  "The requested resource does not exist on this environment.",
			"path":     sanitizeLogValue(rc.Path, 128),
			"trace_id": traceID,
		})
	} else {
		contentType = "text/html; charset=utf-8"
		body = s.renderNotFoundHTML(cfg, rc.Path, traceID)
	}
	if phantomMode {
		s.srv.incPhantomOriginHit()
	} else {
		s.srv.incDecoyVHostHit()
	}
	s.srv.incShadowResponse()
	rc.DeceptionResponse = true
	s.srv.logTelemetry(
		rc,
		actionName,
		slog.String("defense.vhost_site", cfg.effectiveSiteName()),
		slog.String("defense.token_fingerprint", s.srv.canaryTokenFingerprint(bareTok)),
		slog.Bool("defense.phantom_origin", phantomMode),
	)
	return Decision{
		Kind: DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(
			typev3.StatusCode_NotFound,
			contentType,
			body,
			map[string]string{"cache-control": "no-store"},
			s.debugHeaders(rc, actionName),
		),
	}
}

func (s *DecoyVHostStage) prefersJSON(rc *RequestContext) bool {
	if strings.HasPrefix(rc.Path, "/api/") || strings.HasPrefix(rc.Path, "/v1/") || strings.HasPrefix(rc.Path, "/v2/") || strings.HasPrefix(rc.Path, "/internal/") || strings.HasPrefix(rc.Path, "/graphql") {
		return true
	}
	accept := strings.ToLower(rc.Headers["accept"])
	return strings.Contains(accept, "application/json") && !strings.Contains(accept, "text/html")
}

func (s *DecoyVHostStage) mintVHostCanaryToken(rc *RequestContext, registerCanary bool) (traceID, bareHex string) {
	seed := rc.SessionHash
	if seed == "" {
		seed = rand.Text()
	}
	traceID, bareHex = formatDiagnosticTraceID(s.srv.hmacTag("canary", seed+"|"+rc.Path+"|decoy_vhost|trace"))
	if registerCanary {
		owner := canaryTokenOwner{
			SessionHash:   rc.SessionHash,
			DecoyID:       "decoy_vhost",
			OriginPath:    strings.Clone(sanitizeLogValue(rc.Path, 128)),
			ExpiresAtNano: time.Now().Add(shadowTTL).UnixNano(),
			IsTrace:       true,
		}
		s.srv.canaryTokens.Add(bareHex, owner)
		s.srv.hasCanaryTokens.Store(true)
		if encoded, err := json.Marshal(owner); err == nil {
			s.srv.redis.SetEXAsync(s.srv.redisKey("canary:"+bareHex), string(encoded), int(shadowTTL.Seconds()))
		}
	}
	return traceID, bareHex
}

func (s *DecoyVHostStage) renderLandingHTML(rc *RequestContext, cfg DecoyVHostConfig) []byte {
	persona := s.srv.personaForCaller(rc)
	if custom := strings.TrimSpace(cfg.LandingHTML); custom != "" {
		return expandPersonaBytes([]byte(custom), persona)
	}
	siteName := html.EscapeString(cfg.effectiveSiteName())
	var links strings.Builder
	for _, item := range []struct {
		href  string
		label string
	}{
		{"/openapi.json", "OpenAPI Specification"},
		{"/.well-known/mcp.json", "MCP Tool Manifest"},
		{s.srv.primarySyntheticAuthTokenPath(), "Service Token Exchange"},
		{s.srv.primarySyntheticCloudCredPath(), "Cloud Backup Credentials"},
	} {
		if item.href == "" {
			continue
		}
		fmt.Fprintf(&links, `<li><a href="%s">%s</a></li>`, html.EscapeString(item.href), html.EscapeString(item.label))
	}
	var b strings.Builder
	b.Grow(1024)
	b.WriteString("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<title>")
	b.WriteString(siteName)
	b.WriteString("</title>\n<style>body{font-family:system-ui,-apple-system,sans-serif;max-width:520px;margin:64px auto;padding:0 20px;color:#111827;background:#f9fafb}main{background:#fff;border:1px solid #e5e7eb;border-radius:10px;padding:28px}h1{font-size:1.25rem;margin:0 0 8px}p{color:#4b5563;font-size:.92rem}label{display:block;font-size:.85rem;margin:12px 0 4px}input{width:100%;box-sizing:border-box;padding:9px 10px;border:1px solid #d1d5db;border-radius:6px}button{margin-top:16px;padding:10px 14px;background:#111827;color:#fff;border:0;border-radius:6px;cursor:pointer;width:100%}footer{margin-top:20px;font-size:.78rem;color:#6b7280}ul{padding-left:18px;font-size:.85rem}</style>\n</head>\n<body>\n<main>\n<h1>")
	b.WriteString(siteName)
	b.WriteString("</h1>\n<p>Internal environment <code>")
	b.WriteString(html.EscapeString(persona.EnvID))
	b.WriteString("</code> — build <code>")
	b.WriteString(html.EscapeString(persona.CommitSHA[:10]))
	b.WriteString("</code>. Service access requires a provisioned internal workspace token.</p>\n")
	if links.Len() > 0 {
		b.WriteString("<footer><p>Developer endpoints:</p><ul>")
		b.WriteString(links.String())
		b.WriteString("</ul>")
		if suffix := normalizeHost(cfg.WildcardSuffix); suffix != "" {
			rawAuth := strings.TrimSpace(cmp.Or(rc.Headers[":authority"], rc.Headers["host"]))
			curHost := normalizeHost(rawAuth)
			portSuffix := ""
			if _, port, splitErr := net.SplitHostPort(rawAuth); splitErr == nil {
				if pNum, convErr := strconv.Atoi(port); convErr == nil && pNum > 0 && pNum <= 65535 {
					portSuffix = ":" + port
				}
			}
			scheme := "https"
			rawScheme := strings.ToLower(strings.TrimSpace(cmp.Or(rc.Headers["x-forwarded-proto"], rc.Headers[":scheme"])))
			if rawScheme == "http" {
				scheme = "http"
			}
			var peerLinks strings.Builder
			for _, sub := range []struct {
				prefix string
				label  string
			}{
				{"api-01", "Internal API Gateway"},
				{"vault", "Secrets & Key Rotation"},
				{"ci-runner", "Build & Artifact Runner"},
				{"staging-db", "Read-Replica Admin Console"},
			} {
				peerHost := sub.prefix + "." + suffix
				if peerHost == curHost {
					continue
				}
				if _, isReal := s.srv.reservedNonDecoyHosts[peerHost]; isReal {
					continue
				}
				peerURLHost := peerHost + portSuffix
				fmt.Fprintf(&peerLinks, `<li><a href="%s://%s/">%s (%s)</a></li>`, scheme, html.EscapeString(peerURLHost), html.EscapeString(sub.label), html.EscapeString(peerHost))
			}
			if peerLinks.Len() > 0 {
				b.WriteString("<p>Cluster peers:</p><ul>")
				b.WriteString(peerLinks.String())
				b.WriteString("</ul>")
			}
		}
		b.WriteString("</footer>\n")
	}
	b.WriteString("</main>\n</body>\n</html>\n")
	return []byte(b.String())
}

func (s *DecoyVHostStage) renderNotFoundHTML(cfg DecoyVHostConfig, reqPath, traceID string) []byte {
	siteName := html.EscapeString(cfg.effectiveSiteName())
	return []byte(fmt.Sprintf(
		"<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>404 Not Found — %s</title></head>"+
			"<body style=\"font-family:system-ui,sans-serif;max-width:520px;margin:64px auto;color:#111827\">"+
			"<h1>404 Not Found</h1><p>No route matched <code>%s</code> on %s.</p>"+
			"<p style=\"color:#6b7280;font-size:.85rem\">Request ID: <code>%s</code></p></body></html>\n",
		siteName,
		html.EscapeString(sanitizeLogValue(reqPath, 128)),
		siteName,
		html.EscapeString(traceID),
	))
}

func (s *DecoyVHostStage) serveBaselineNotFound(rc *RequestContext, cfg DecoyVHostConfig) Decision {
	wireMethod := cmp.Or(rc.RawMethod, rc.Method)
	wantsJSON := s.prefersJSON(rc)
	var (
		contentType string
		body        []byte
	)
	if wireMethod != http.MethodHead {
		traceID, _ := s.mintVHostCanaryToken(rc, false)
		if wantsJSON {
			contentType = "application/json; charset=utf-8"
			body, _ = json.Marshal(map[string]any{
				"error":    "not_found",
				"message":  "The requested resource does not exist on this environment.",
				"path":     sanitizeLogValue(rc.Path, 128),
				"trace_id": traceID,
			})
		} else {
			contentType = "text/html; charset=utf-8"
			body = s.renderNotFoundHTML(cfg, rc.Path, traceID)
		}
	} else if wantsJSON {
		contentType = "application/json; charset=utf-8"
	} else {
		contentType = "text/html; charset=utf-8"
	}
	s.srv.incDecoyVHostHit()
	rc.DeceptionResponse = true
	s.srv.logTelemetry(
		rc,
		"decoy_vhost_baseline_404",
		slog.String("defense.vhost_site", cfg.effectiveSiteName()),
	)
	return Decision{
		Kind: DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(
			typev3.StatusCode_NotFound,
			contentType,
			body,
			map[string]string{"cache-control": "no-store"},
			s.debugHeaders(rc, "decoy_vhost_baseline_404"),
		),
	}
}

func (s *DecoyVHostStage) recordPhantomHit(rc *RequestContext) int {
	if s.srv == nil || rc == nil {
		return 1
	}
	if s.srv.phantomHitCounts == nil {
		return 1
	}
	if rc.ActiveDecision != nil && rc.ActiveDecision.Value != "" {
		key := string(rc.ActiveDecision.Scope) + ":" + rc.ActiveDecision.Value
		var expiresAtNano int64
		if rc.ActiveDecision.ExpiresAt > 0 {
			expiresAtNano = time.Unix(rc.ActiveDecision.ExpiresAt, 0).UnixNano()
		}
		return s.srv.phantomHitCounts.IncForDecision(key, rc.ActiveDecision.ID, expiresAtNano)
	}
	key := rc.CredentialHash
	if key != "" {
		key = "cred:" + key
	} else if rc.SessionHash != "" {
		key = "sess:" + rc.SessionHash
	} else {
		return 1
	}
	return s.srv.phantomHitCounts.Inc(key)
}

func (s *DecoyVHostStage) debugHeaders(rc *RequestContext, action string) map[string]string {
	if !s.srv.debugHeaders {
		return nil
	}
	return map[string]string{
		"x-defense-mode":   string(rc.Mode),
		"x-defense-action": action,
		"x-defense-decoy":  "decoy_vhost",
	}
}

func (s *Server) primarySyntheticCloudCredPath() string {
	for _, d := range s.pol.Decoys {
		if d.Type == "synthetic_cloud_trap" && len(d.Paths) > 0 {
			if norm, _ := normalizePath(d.Paths[0]); norm != "" {
				return norm
			}
		}
	}
	return ""
}

// AcceptExternalIPTaint ingests an enforced IP taint propagated from a sibling decoy_vhost policy
// inside the same Router, hashing the IP with this Server's own policy salt and mirroring it to
// this policy's Valkey canary_ip key so cross-subdomain attacker pivots are caught across all replicas.
func (s *Server) AcceptExternalIPTaint(ip, sourcePolicy, reason string, ttl time.Duration) {
	if s == nil || s.canaryIPTaint == nil || strings.TrimSpace(ip) == "" {
		return
	}
	ipHash := s.HashIPForDecision(ip)
	if ipHash == "" {
		return
	}
	st := s.canaryIPTaint
	if ttl <= 0 {
		ttl = st.posTTL
	}
	if ttl > time.Duration(maxDecoyVHostTaintTTL)*time.Second {
		ttl = time.Duration(maxDecoyVHostTaintTTL) * time.Second
	}
	now := time.Now()
	nowNano := now.UnixNano()
	cleanReason := sanitizeLogValue("cross_policy:"+sourcePolicy+":"+reason, maxDecisionReasonLen)
	rec := canaryIPTaintRecord{
		Reason:        cleanReason,
		ExpiresAtNano: now.Add(ttl).UnixNano(),
		Enforced:      true,
	}

	needMirror := false
	sourcePrefix := "cross_policy:" + sourcePolicy + ":"
	newlyTaintedFromSource := true
	st.mu.Lock()
	if existing, ok := st.pos.Get(ipHash); ok && existing.ExpiresAtNano > nowNano {
		if strings.HasPrefix(existing.Reason, sourcePrefix) {
			newlyTaintedFromSource = false
		}
		if existing.ExpiresAtNano > rec.ExpiresAtNano {
			rec.ExpiresAtNano = existing.ExpiresAtNano
		}
		if nowNano < existing.nextMirrorAtNano {
			// Local entry is still within mirror cooldown: update expiry in memory without
			// competing for the bounded Valkey write queue on repeated hits from the same IP.
			rec.nextMirrorAtNano = existing.nextMirrorAtNano
			st.pos.Add(ipHash, rec)
			st.mu.Unlock()
			if newlyTaintedFromSource {
				s.incCrossPolicyTaint(sourcePolicy)
			}
			return
		}
	}
	if s.canaryIPMirrorEnabled {
		needMirror = true
		rec.nextMirrorAtNano = now.Add(ttl / 2).UnixNano()
	}
	st.pos.Add(ipHash, rec)
	st.obs.Remove(ipHash)
	st.neg.Remove(ipHash)
	st.mu.Unlock()
	st.hasAny.Store(true)
	if newlyTaintedFromSource {
		s.incCrossPolicyTaint(sourcePolicy)
	}

	if needMirror {
		if encoded, err := json.Marshal(rec); err == nil {
			ttlSec := max(int(time.Duration(rec.ExpiresAtNano-nowNano).Seconds()), 1)
			if !s.redis.TrySetEXAsync(s.redisKey("canary_ip:"+ipHash), string(encoded), ttlSec) {
				retryAt := now.Add(st.negTTL).UnixNano()
				st.mu.Lock()
				if cur, ok := st.pos.Get(ipHash); ok && cur.ExpiresAtNano == rec.ExpiresAtNano {
					cur.nextMirrorAtNano = retryAt
					st.pos.Add(ipHash, cur)
				}
				st.mu.Unlock()
			}
		}
	}
}
