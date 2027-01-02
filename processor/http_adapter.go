package processor

import (
	"cmp"
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
)

// MaxInspectBodyBytes is the bounded request body inspection limit shared by Envoy ext_proc
// and the standalone HTTP reverse-proxy adapter.
const MaxInspectBodyBytes = maxInspectBodyBytes

// HTTPAction tells an HTTP middleware or reverse-proxy adapter how to handle a request phase.
type HTTPAction int

const (
	HTTPActionContinue HTTPAction = iota
	HTTPActionBypass
	HTTPActionImmediate
	HTTPActionMutateBody
)

// HTTPImmediate represents a synthetic short-circuit response (decoy, labyrinth, 422 probe, shadow, 413).
type HTTPImmediate struct {
	StatusCode        int
	Headers           map[string]string
	Body              []byte
	DeceptionDelay    time.Duration
	TimeoutProbeDelay time.Duration
	DripBytesPerSec   int
	DripMaxDuration   time.Duration
}

// HTTPDecision is the transport-neutral decision returned by EvaluateHTTPHeaders and EvaluateHTTPBody.
type HTTPDecision struct {
	Action         HTTPAction
	Immediate      *HTTPImmediate
	HeaderMutation map[string]string
	RemoveHeaders  []string
	MutatedBody    []byte
	// BufferBody is true when headers-phase evaluation indicates the adapter should buffer up to
	// MaxInspectBodyBytes+1 and call EvaluateHTTPBody before forwarding upstream.
	BufferBody bool
}

// PeekServer returns the policy Server that matches host (or defaultSrv) without incrementing
// host-fallback telemetry, allowing HTTP adapters to inspect policy header config before calling
// Router.EvaluateHTTPHeadersWithOptions.
func (r *Router) PeekServer(host string) *Server {
	if len(r.servers) == 1 || (len(r.byHost) == 0 && len(r.wildcardSuffixes) == 0) {
		return r.defaultSrv
	}
	if matched, ok := r.matchHost(normalizeHost(host)); ok {
		return matched
	}
	return r.defaultSrv
}

// SelectServer resolves the policy Server matching the normalized Host header (or default fallback),
// incrementing host-fallback telemetry identically to Envoy ext_proc gRPC routing.
func (r *Router) SelectServer(host string) *Server {
	if len(r.servers) == 1 || (len(r.byHost) == 0 && len(r.wildcardSuffixes) == 0) {
		return r.defaultSrv
	}
	norm := normalizeHost(host)
	if matched, ok := r.matchHost(norm); ok {
		return matched
	}
	n := r.hostFallbacks.Add(1)
	if r.hostFallbackMetric != nil {
		r.hostFallbackMetric.Inc()
	}
	if r.fallbackLogLimiter.Allow() {
		r.logger.Warn(
			"http proxy host did not match any configured policy; falling back to default policy",
			"http.host", sanitizeLogValue(norm, 128),
			"default_policy", r.defaultSrv.pol.Name,
			"total_fallbacks", n,
		)
	}
	return r.defaultSrv
}

// HTTPRequestOptions carries optional adapter-resolved metadata for HTTP evaluation
// (such as a client IP resolved by the ForwardAuth adapter's own proxy/hop trust boundary).
type HTTPRequestOptions struct {
	Context                     context.Context
	ClientIP                    string
	ClientIPResolved            bool
	VerifiedClientIP            string
	VerifiedClientIPSet         bool
	DuplicateUserAgent          bool
	DuplicateOriginVerify       bool
	DuplicateHeaders            map[string]struct{}
	ConnectionHeaders           map[string]struct{}
	RepeatedHeaderLines         map[string][]string
	CloudFrontJA4               string
	CloudFrontASN               string
	SyntheticAuthHeaderValues   []string
	SyntheticAuthHeaderOverflow bool
	WireHeaderFP                string
	WireUAMismatch              string
	RelaySessionKey             string
	// TrustedOriginalURLMetadata marks requests whose X-Original-Url header was validated as
	// trusted fronting-proxy URI metadata (e.g. ForwardAuth) so it is excluded from client
	// bypass-rewrite evasion detection without removing the raw header.
	TrustedOriginalURLMetadata bool
	// ExpectUpstreamResponse should be set true by adapters that invoke EvaluateHTTPResponse /
	// EvaluateHTTPResponseHeaders after forwarding upstream (e.g. standalone reverse proxy).
	// Headers-only adapters such as ForwardAuth leave it false so static .map credit is not deferred.
	ExpectUpstreamResponse bool
}

// EvaluateHTTPHeaders runs the full request-headers pipeline for a standalone HTTP adapter.
// Callers must pass lowercase header keys (use NormalizeHTTPHeaders).
func (r *Router) EvaluateHTTPHeaders(
	host string,
	method string,
	rawPath string,
	headers map[string]string,
	endOfStream bool,
) (*Server, *RequestContext, HTTPDecision) {
	return r.EvaluateHTTPHeadersWithOptions(host, method, rawPath, headers, endOfStream, HTTPRequestOptions{})
}

// EvaluateHTTPHeadersWithOptions runs the request-headers pipeline with explicit adapter metadata.
func (r *Router) EvaluateHTTPHeadersWithOptions(
	host string,
	method string,
	rawPath string,
	headers map[string]string,
	endOfStream bool,
	opts HTTPRequestOptions,
) (*Server, *RequestContext, HTTPDecision) {
	if len(r.servers) == 1 && r.defaultSrv.pol.DecoyVHost.Enabled && (len(r.byHost) > 0 || len(r.wildcardSuffixes) > 0) {
		norm := normalizeHost(host)
		if _, ok := r.matchHost(norm); !ok {
			return r.defaultSrv, &RequestContext{
				Mode:   r.defaultSrv.mode,
				Method: strings.ToUpper(cmp.Or(method, http.MethodGet)),
				Path:   rawPath,
			}, HTTPDecision{
				Action: HTTPActionImmediate,
				Immediate: &HTTPImmediate{
					StatusCode: http.StatusMisdirectedRequest,
					Headers:    map[string]string{"content-type": "text/plain; charset=utf-8", "cache-control": "no-store"},
					Body:       []byte("misdirected request: host not configured for decoy vhost\n"),
				},
			}
		}
	}
	srv := r.SelectServer(host)
	rc, dec := srv.EvaluateHTTPHeadersWithOptions(method, rawPath, headers, endOfStream, opts)
	return srv, rc, dec
}

// EvaluateHTTPHeaders runs the request-headers pipeline directly on a single policy Server.
func (s *Server) EvaluateHTTPHeaders(
	method string,
	rawPath string,
	headers map[string]string,
	endOfStream bool,
) (*RequestContext, HTTPDecision) {
	return s.EvaluateHTTPHeadersWithOptions(method, rawPath, headers, endOfStream, HTTPRequestOptions{})
}

// EvaluateHTTPHeadersWithOptions runs the request-headers pipeline directly on a single policy Server
// using explicit adapter-resolved metadata when supplied.
func (s *Server) EvaluateHTTPHeadersWithOptions(
	method string,
	rawPath string,
	headers map[string]string,
	endOfStream bool,
	opts HTTPRequestOptions,
) (*RequestContext, HTTPDecision) {
	start := time.Now()
	defer func() {
		s.metrics.durHeaders.Observe(time.Since(start).Seconds())
	}()

	s.stats.StreamsProcessed.Add(1)
	s.metrics.requestsTotal.Inc()

	if headers == nil {
		headers = map[string]string{}
	}
	rc := &RequestContext{
		Ctx:                         opts.Context,
		Mode:                        s.mode,
		Headers:                     headers,
		SyntheticAuthHeaderValues:   opts.SyntheticAuthHeaderValues,
		SyntheticAuthHeaderOverflow: opts.SyntheticAuthHeaderOverflow,
		DuplicateUserAgent:          opts.DuplicateUserAgent,
		DuplicateOriginVerify:       opts.DuplicateOriginVerify,
		DuplicateHeaders:            opts.DuplicateHeaders,
		ConnectionHeaders:           opts.ConnectionHeaders,
		RepeatedHeaderLines:         opts.RepeatedHeaderLines,
		CloudFrontJA4:               opts.CloudFrontJA4,
		CloudFrontASN:               opts.CloudFrontASN,
		ClientIP:                    opts.ClientIP,
		ClientIPResolved:            opts.ClientIPResolved,
		VerifiedClientIP:            opts.VerifiedClientIP,
		VerifiedClientIPSet:         opts.VerifiedClientIPSet,
		HeaderOrderFingerprint:      opts.WireHeaderFP,
		WireUAMismatch:              opts.WireUAMismatch,
		TrustedOriginalURLMetadata:  opts.TrustedOriginalURLMetadata,
		RelaySessionKey:             opts.RelaySessionKey,
		EndOfStream:                 endOfStream,
		RawMethod:                   cmp.Or(method, http.MethodGet),
		Method:                      strings.ToUpper(cmp.Or(method, http.MethodGet)),
		RawPath:                     cmp.Or(rawPath, "/"),
	}
	s.consumeOriginVerifyHeader(rc)
	rc.Path, rc.SuspiciousPath = normalizePath(rc.RawPath)
	rc.PathTrailingSlash = hasCleanTrailingSlash(rc.RawPath, rc.SuspiciousPath)
	rc.IsStatic = !rc.SuspiciousPath && s.isStaticPath(rc.Path)
	rc.SkipStaticHumanCredit = rc.IsStatic && isCrawlerMetaStaticPath(rc.Path)
	rc.DeferStaticCredit = opts.ExpectUpstreamResponse && rc.IsStatic &&
		(strings.HasSuffix(strings.ToLower(rc.Path), ".map") || rc.SyntheticAuthHeaderOverflow)
	rc.SessionHash, rc.SessionCookieBound = s.sessionHashForContext(rc)
	rc.Mode = s.modeFor(rc.SessionHash)
	rc.IsFormRoute = rc.Method == http.MethodGet && s.isFormRenderPath(rc.Path)
	s.classifyRoute(rc)

	s.updateSessionTelemetry(rc)

	if rc.IsStatic && !rc.IsProtected && rc.EntityRoute == nil && !s.pol.DecoyVHost.Enabled && !s.hasActivePhantomDecision(rc) {
		if len(s.syntheticAuthTraps) > 0 && s.syntheticAuthStage != nil && hasSyntheticAuthCandidate(rc) {
			if rc.Headers["x-kya-signature"] != "" && s.kyaStage != nil {
				_ = s.kyaStage.OnRequestHeaders(rc)
			}
			if !rc.KYAVerified {
				if dec := s.syntheticAuthStage.checkSyntheticJWTReplay(rc); dec.Kind == DecisionImmediate {
					s.recordRequestDisposition(rc, true)
					return rc, HTTPDecision{
						Action:    HTTPActionImmediate,
						Immediate: s.httpImmediateForContext(rc, dec.ImmediateResponse),
					}
				}
			}
		}
		rc.StaticFastPath = true
		if rc.DeferStaticCredit {
			s.evaluateStaticMapIngressBypass(rc)
		}
		s.recordActorClass(rc.Actor.Class)
		var staticHdrMut map[string]string
		if rc.ScannerAllowlisted && s.debugHeaders {
			staticHdrMut = map[string]string{"x-defense-action": "authorized_scanner_bypass"}
		}
		s.recordRequestDisposition(rc, false)
		return rc, HTTPDecision{
			Action:         HTTPActionContinue,
			HeaderMutation: staticHdrMut,
			RemoveHeaders:  s.baseRemoveHeaders(true),
		}
	}
	if s.originVerifyHeader != "" && !rc.OriginVerified {
		s.recordOriginVerifyFailure()
	}
	s.evaluateIPIntel(rc)

	var reqHeaderMut map[string]string
	reqRemoveHdrs := s.baseRemoveHeaders(false)
	for _, stage := range s.headerStages {
		dec := stage.OnRequestHeaders(rc)
		if len(dec.RemoveHeaders) > 0 {
			reqRemoveHdrs = append(reqRemoveHdrs, dec.RemoveHeaders...)
		}
		switch dec.Kind {
		case DecisionImmediate:
			s.observePayloadCluster(rc)
			s.recordRequestDisposition(rc, true)
			return rc, HTTPDecision{
				Action:    HTTPActionImmediate,
				Immediate: s.httpImmediateForContext(rc, dec.ImmediateResponse),
			}
		case DecisionBypass:
			if s.pol.DecoyVHost.Enabled {
				rc.DeceptionResponse = true
				s.recordRequestDisposition(rc, true)
				return rc, HTTPDecision{
					Action: HTTPActionImmediate,
					Immediate: &HTTPImmediate{
						StatusCode: http.StatusNoContent,
						Headers:    map[string]string{"cache-control": "no-store"},
					},
				}
			}
			s.recordRequestDisposition(rc, false)
			return rc, HTTPDecision{
				Action:         HTTPActionBypass,
				HeaderMutation: mergeHeaderMaps(reqHeaderMut, dec.HeaderMutation),
				RemoveHeaders:  reqRemoveHdrs,
			}
		default:
			if len(dec.HeaderMutation) > 0 {
				reqHeaderMut = mergeHeaderMaps(reqHeaderMut, dec.HeaderMutation)
			}
		}
	}

	s.recordActorClass(rc.Actor.Class)
	s.logElevatedActor(rc)

	if rc.IsProtected && rc.EndOfStream {
		rc.RawBody = nil
		rc.BodyMap = nil
		rc.BodyFormat = BodyFormatNone
		rc.BodyParsed = false
		for _, stage := range s.bodyStages {
			dec := stage.OnRequestBody(rc)
			switch dec.Kind {
			case DecisionImmediate:
				s.observePayloadCluster(rc)
				s.recordRequestDisposition(rc, true)
				return rc, HTTPDecision{
					Action:    HTTPActionImmediate,
					Immediate: s.httpImmediateForContext(rc, dec.ImmediateResponse),
				}
			case DecisionBypass:
				s.recordRequestDisposition(rc, false)
				return rc, HTTPDecision{
					Action:         HTTPActionBypass,
					HeaderMutation: mergeHeaderMaps(reqHeaderMut, dec.HeaderMutation),
					RemoveHeaders:  reqRemoveHdrs,
				}
			default:
				if len(dec.HeaderMutation) > 0 {
					reqHeaderMut = mergeHeaderMaps(reqHeaderMut, dec.HeaderMutation)
				}
			}
		}
	} else if !rc.IsProtected && rc.EntityRoute != nil && rc.EndOfStream && s.entityGraphStage != nil {
		_ = s.entityGraphStage.OnRequestBody(rc)
	}

	s.markHTMLBreadcrumbEligibility(rc)

	bufferBody := (rc.IsProtected || rc.ShadowBodyPending || rc.RouteShieldPending || rc.NearMissGatePending || rc.SyntheticAuthPending || rc.SyntheticGraphQLPending || rc.SyntheticMCPPending || rc.SyntheticCloudPending || rc.SyntheticLLMPending || rc.TrackedActionNeedsBody) && !rc.EndOfStream
	if !bufferBody {
		s.observePayloadCluster(rc)
		s.recordRequestDisposition(rc, false)
	}
	return rc, HTTPDecision{
		Action:         HTTPActionContinue,
		HeaderMutation: reqHeaderMut,
		RemoveHeaders:  reqRemoveHdrs,
		BufferBody:     bufferBody,
	}
}

// EvaluateHTTPBody runs the request-body pipeline for a standalone HTTP adapter on buffered protected writes
// and tracked actions requiring JSON entity extraction.
func (s *Server) EvaluateHTTPBody(rc *RequestContext, body []byte, oversized bool) HTTPDecision {
	start := time.Now()
	defer func() {
		s.metrics.durBody.Observe(time.Since(start).Seconds())
	}()

	if rc == nil || rc.BypassFurther || (!rc.IsProtected && !rc.ShadowBodyPending && !rc.RouteShieldPending && !rc.NearMissGatePending && !rc.SyntheticAuthPending && !rc.SyntheticGraphQLPending && !rc.SyntheticMCPPending && !rc.SyntheticCloudPending && !rc.SyntheticLLMPending && !rc.TrackedActionNeedsBody) {
		s.recordRequestDisposition(rc, false)
		return HTTPDecision{Action: HTTPActionContinue}
	}
	rc.BodyOversized = oversized
	if rc.BodyOversized {
		rc.RawBody = nil
	} else {
		rc.RawBody = body
	}

	dec := s.evaluateBufferedBody(rc, true, true)
	s.observePayloadCluster(rc)
	switch dec.Kind {
	case DecisionImmediate:
		s.recordRequestDisposition(rc, true)
		return HTTPDecision{
			Action:    HTTPActionImmediate,
			Immediate: s.httpImmediateForContext(rc, dec.ImmediateResponse),
		}
	case DecisionBypass:
		s.recordRequestDisposition(rc, false)
		return HTTPDecision{
			Action:         HTTPActionBypass,
			HeaderMutation: dec.HeaderMutation,
		}
	case DecisionMutateBody:
		s.recordRequestDisposition(rc, false)
		return HTTPDecision{
			Action:         HTTPActionMutateBody,
			HeaderMutation: dec.HeaderMutation,
			MutatedBody:    dec.MutatedBody,
		}
	default:
		s.recordRequestDisposition(rc, false)
		return HTTPDecision{
			Action:         HTTPActionContinue,
			HeaderMutation: dec.HeaderMutation,
		}
	}
}

// EvaluateHTTPResponseHeaders records 2xx GET form-render proofs, commits 2xx-confirmed entity-graph
// mutations, records 404 attack-wave probes, emits passive entity audit telemetry, and computes
// response header mutations for HTTP adapters.
func (s *Server) EvaluateHTTPResponseHeaders(rc *RequestContext, statusCode int) map[string]string {
	start := time.Now()
	defer func() {
		s.metrics.durResponse.Observe(time.Since(start).Seconds())
	}()
	if rc == nil {
		return nil
	}
	return s.evaluateResponseHeadersCore(rc, statusCode)
}

// EvaluateHTTPResponse runs full response-phase evaluation and optionally returns a synthetic
// labyrinth decoy replacement when an already recon-flagged session hits an upstream 404 lure path.
func (s *Server) EvaluateHTTPResponse(rc *RequestContext, statusCode int) (map[string]string, *HTTPImmediate) {
	if rc == nil {
		return nil, nil
	}
	return s.EvaluateHTTPResponseContext(rc.Ctx, rc, statusCode)
}

// EvaluateHTTPResponseWithHeadersContext runs full response-phase evaluation with upstream
// response header metadata (Content-Type and existing header names) for breadcrumb gating.
func (s *Server) EvaluateHTTPResponseWithHeadersContext(
	ctx context.Context,
	rc *RequestContext,
	statusCode int,
	respHeaders http.Header,
) (map[string]string, *HTTPImmediate) {
	if rc == nil {
		return nil, nil
	}
	if respHeaders != nil {
		if rc.ResponseContentLength == 0 {
			rc.ResponseContentLength = parsePositiveContentLength(firstHeaderValueFold(respHeaders, "Content-Length"))
		}
		if s.originHeaderMirror != nil {
			mirrorMap := make(map[string]string, len(mirrorableOriginStaticHeaders)+len(mirrorableOriginRequestIDHeaders))
			for _, mk := range mirrorableOriginStaticHeaders {
				if mk == "content-security-policy" {
					vals := allHeaderValuesFold(respHeaders, mk)
					if len(vals) == 1 && vals[0] != "" {
						mirrorMap[mk] = vals[0]
					}
					continue
				}
				if v := firstHeaderValueFold(respHeaders, mk); v != "" {
					mirrorMap[mk] = v
				}
			}
			for _, rk := range mirrorableOriginRequestIDHeaders {
				if v := firstHeaderValueFold(respHeaders, rk); v != "" {
					mirrorMap[rk] = v
				}
			}
			s.observeOriginResponseHeaders(rc, statusCode, mirrorMap)
		}
		if len(s.breadcrumbs) > 0 {
			rc.HTMLBreadcrumbsSupported = true
			rc.ResponseHeadersPresent = true
			rc.ResponseContentType = firstHeaderValueFold(respHeaders, "Content-Type")
			rc.ResponseCacheControl = allHeaderValuesFold(respHeaders, "Cache-Control")
			rc.ResponseSurrogateControl = allHeaderValuesFold(respHeaders, "Surrogate-Control")
			hdrSet := make(map[string]struct{}, len(respHeaders))
			for k, vals := range respHeaders {
				if len(vals) > 0 {
					hdrSet[strings.ToLower(k)] = struct{}{}
				}
			}
			rc.UpstreamResponseHeaderSet = hdrSet
		}
	}
	return s.EvaluateHTTPResponseContext(ctx, rc, statusCode)
}

func (s *Server) EvaluateHTTPResponseContext(ctx context.Context, rc *RequestContext, statusCode int) (map[string]string, *HTTPImmediate) {
	start := time.Now()
	defer func() {
		s.metrics.durResponse.Observe(time.Since(start).Seconds())
	}()
	if rc == nil {
		return nil, nil
	}
	if ctx != nil {
		rc.Ctx = ctx
	}
	muts, imm := s.evaluateResponseCore(rc, statusCode, true)
	if imm != nil {
		return nil, s.httpImmediateForContext(rc, imm)
	}
	return muts, nil
}

func (s *Server) httpImmediateForContext(rc *RequestContext, resp *extprocv3.ProcessingResponse) *HTTPImmediate {
	s.applyDeceptionHeaders(rc, resp)
	out := httpImmediateFromEnvoyForContext(rc, resp)
	if out != nil && rc != nil {
		capMs := maxDeceptionDelayMs
		if s.pol != nil && s.pol.DeceptionTiming.Progressive {
			capMs = maxProgressiveDelayMs
		} else if s.pol != nil && s.pol.DeceptionTiming.EndpointAware {
			capMs = maxEndpointAwareDelayMs
		}
		delay := s.sampleDeceptionDelay(rc, capMs)
		wireMethod := cmp.Or(rc.RawMethod, rc.Method)
		eligible := rc.DeceptionResponse && !rc.KYAVerified && !rc.IsScannerDeceptionExempt() && wireMethod != http.MethodOptions
		if eligible && rc.TarpitDelay > delay {
			delay = min(rc.TarpitDelay, time.Duration(maxLabyrinthTarpitMs)*time.Millisecond)
		}
		out.DeceptionDelay = delay
		if eligible && rc.TimeoutProbeDelay > 0 {
			out.TimeoutProbeDelay = min(rc.TimeoutProbeDelay, time.Duration(maxShibbolethTimeoutProbeMs)*time.Millisecond)
		}
		if eligible && wireMethod != http.MethodHead && rc.DripBytesPerSec > 0 && rc.DripMaxDuration > 0 {
			out.DripBytesPerSec = rc.DripBytesPerSec
			out.DripMaxDuration = min(rc.DripMaxDuration, time.Duration(maxLabyrinthDripDurationMs)*time.Millisecond)
		}
	}
	return out
}

func httpImmediateFromEnvoyForContext(rc *RequestContext, resp *extprocv3.ProcessingResponse) *HTTPImmediate {
	out := httpImmediateFromEnvoy(resp)
	if rc != nil && cmp.Or(rc.RawMethod, rc.Method) == http.MethodHead && len(out.Body) > 0 {
		hasCL := false
		hasCT := false
		for k := range out.Headers {
			if strings.EqualFold(k, "content-length") {
				hasCL = true
			} else if strings.EqualFold(k, "content-type") {
				hasCT = true
			}
		}
		if !hasCL {
			out.Headers["content-length"] = strconv.Itoa(len(out.Body))
		}
		if !hasCT {
			out.Headers["content-type"] = http.DetectContentType(out.Body)
		}
		out.Body = nil
	}
	return out
}

func httpImmediateFromEnvoy(resp *extprocv3.ProcessingResponse) *HTTPImmediate {
	if resp == nil {
		return &HTTPImmediate{StatusCode: http.StatusOK}
	}
	imm := resp.GetImmediateResponse()
	if imm == nil {
		return &HTTPImmediate{StatusCode: http.StatusOK}
	}
	code := int(imm.GetStatus().GetCode())
	if code == 0 {
		code = http.StatusOK
	}
	hdrs := make(map[string]string)
	if hm := imm.GetHeaders(); hm != nil {
		for _, opt := range hm.GetSetHeaders() {
			h := opt.GetHeader()
			if h == nil {
				continue
			}
			val := h.GetValue()
			if val == "" && len(h.GetRawValue()) > 0 {
				val = string(h.GetRawValue())
			}
			hdrs[h.GetKey()] = val
		}
	}
	return &HTTPImmediate{
		StatusCode: code,
		Headers:    hdrs,
		Body:       imm.GetBody(),
	}
}

// fieldLineSeparator combines several lines of one header into one value (RFC 9110 §5.3).
const fieldLineSeparator = ", "

// isMergedByAdapter reports headers whose lines the adapters already merge into Headers,
// each with its own separator, so rules need no other reading of them.
func isMergedByAdapter(lowerKey string) bool {
	return lowerKey == "cookie" || lowerKey == "x-forwarded-for" || lowerKey == "accept"
}

// RepeatedHeaderLinesFromHTTP returns every line of each header sent more than once, keyed by
// lowercase name, or nil when there is none.
// e.g. "X-Role: admin" + "X-Role: member" → {"x-role": ["admin", "member"]}.
// Headers keeps only the last line, yet an origin may act on the first, so CEL rules test both.
// Allocates nothing when no header is repeated.
func RepeatedHeaderLinesFromHTTP(hdrs http.Header) map[string][]string {
	var repeated map[string][]string
	for k, vals := range hdrs {
		if len(vals) < 2 {
			continue
		}

		lk := strings.ToLower(k)
		if isMergedByAdapter(lk) {
			continue
		}

		if repeated == nil {
			repeated = map[string][]string{}
		}
		repeated[lk] = vals
	}

	return repeated
}
