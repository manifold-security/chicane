package processor

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocfilterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Process is a thin Envoy gRPC stream adapter that delegates all logic to the registered stages.
func (s *Server) Process(stream extprocv3.ExternalProcessor_ProcessServer) error {
	return s.processStream(stream, nil)
}

func (s *Server) processStream(
	stream extprocv3.ExternalProcessor_ProcessServer,
	firstReq *extprocv3.ProcessingRequest,
) (retErr error) {
	defer func() {
		if r := recover(); r != nil {
			s.logger.Error("ext_proc panic recovered", "panic", r, "stack", string(debug.Stack()))
			retErr = status.Error(codes.Internal, "ext_proc panic recovered")
		}
	}()
	s.stats.StreamsProcessed.Add(1)
	s.metrics.requestsTotal.Inc()
	rc := &RequestContext{Ctx: stream.Context(), Mode: s.mode}
	defer s.ReleaseStreamInflight(rc)
	defer func() {
		if rc.SyntheticMCPPending && !rc.SyntheticMCPHitRecorded && s.syntheticMCPStage != nil {
			s.syntheticMCPStage.recordPendingFallbackHit(rc)
		}
	}()

	for {
		var req *extprocv3.ProcessingRequest
		var err error
		if firstReq != nil {
			req = firstReq
			firstReq = nil
		} else {
			req, err = stream.Recv()
		}
		if errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) || status.Code(err) == codes.Canceled {
			return nil
		}
		if err != nil {
			return fmt.Errorf("recv ext_proc stream: %w", err)
		}

		switch v := req.Request.(type) {
		case *extprocv3.ProcessingRequest_RequestHeaders:
			start := time.Now()
			done, err := s.handleRequestHeaders(stream, rc, v.RequestHeaders)
			s.metrics.durHeaders.Observe(time.Since(start).Seconds())
			if err != nil {
				return fmt.Errorf("handle request_headers: %w", err)
			}
			if done {
				return nil
			}
		case *extprocv3.ProcessingRequest_RequestBody:
			start := time.Now()
			done, err := s.handleRequestBodyChunk(stream, rc, v.RequestBody)
			s.metrics.durBody.Observe(time.Since(start).Seconds())
			if err != nil {
				return fmt.Errorf("handle request_body: %w", err)
			}
			if done {
				return nil
			}
		case *extprocv3.ProcessingRequest_ResponseHeaders:
			start := time.Now()
			err := s.handleResponseHeaders(stream, rc, v.ResponseHeaders)
			s.metrics.durResponse.Observe(time.Since(start).Seconds())
			if err != nil {
				return fmt.Errorf("handle response_headers: %w", err)
			}
		case *extprocv3.ProcessingRequest_RequestTrailers:
			// Envoy can deliver the complete buffered body with EndOfStream == false when HTTP/2
			// trailers follow (and may send trailers with no body frame for trailer-only requests);
			// finalize any pending body inspection before acknowledging trailers. Because Envoy's
			// TrailersResponse cannot rewrite an already-acknowledged body, pass allowBodyMutation=false
			// so watermark alias rewrites fail closed BEFORE SettlementStage runs.
			if !rc.BypassFurther && (rc.IsProtected || rc.ShadowBodyPending || rc.RouteShieldPending || rc.NearMissGatePending || rc.SyntheticAuthPending || rc.SyntheticGraphQLPending || rc.SyntheticMCPPending || rc.SyntheticCloudPending || rc.SyntheticLLMPending || rc.TrackedActionNeedsBody) && !rc.BodyEvaluated {
				start := time.Now()
				dec := s.evaluateBufferedBody(rc, false, false)
				s.observePayloadCluster(rc)
				s.metrics.durBody.Observe(time.Since(start).Seconds())
				if dec.Kind == DecisionImmediate {
					if err := s.sendImmediate(stream, rc, dec.ImmediateResponse); err != nil {
						return fmt.Errorf("send request_trailers immediate: %w", err)
					}
					s.recordRequestDisposition(rc, true)
					return nil
				}
			}
			if err := stream.Send(&extprocv3.ProcessingResponse{
				Response: &extprocv3.ProcessingResponse_RequestTrailers{RequestTrailers: &extprocv3.TrailersResponse{}},
			}); err != nil {
				return fmt.Errorf("send request_trailers: %w", err)
			}
			s.recordRequestDisposition(rc, false)
		case *extprocv3.ProcessingRequest_ResponseTrailers:
			if err := stream.Send(&extprocv3.ProcessingResponse{
				Response: &extprocv3.ProcessingResponse_ResponseTrailers{ResponseTrailers: &extprocv3.TrailersResponse{}},
			}); err != nil {
				return fmt.Errorf("send response_trailers: %w", err)
			}
		default:
			if err := stream.Send(&extprocv3.ProcessingResponse{
				Response: &extprocv3.ProcessingResponse_ResponseBody{ResponseBody: &extprocv3.BodyResponse{}},
			}); err != nil {
				return fmt.Errorf("send response_body: %w", err)
			}
		}
	}
}

func (s *Server) handleRequestHeaders(
	stream extprocv3.ExternalProcessor_ProcessServer,
	rc *RequestContext,
	reqHdrs *extprocv3.HttpHeaders,
) (bool, error) {
	rc.Headers, rc.DuplicateUserAgent, rc.DuplicateOriginVerify, rc.SyntheticAuthHeaderValues, rc.SyntheticAuthHeaderOverflow, rc.DuplicateHeaders, rc.ConnectionHeaders = headerMapWithShadowMeta(reqHdrs.GetHeaders(), s.originVerifyHeader, s.shadowTrackedHeaders, s.shadowTrackedMaxLen)
	rc.HeaderOrderFingerprint = computeHeaderOrderFingerprint(reqHdrs.GetHeaders(), s.originVerifyHeader)
	// More lines than names means some header was repeated; only then pay for the second pass.
	if len(reqHdrs.GetHeaders().GetHeaders()) > len(rc.Headers) {
		rc.RepeatedHeaderLines = repeatedHeaderLines(reqHdrs.GetHeaders())
	}

	s.consumeOriginVerifyHeader(rc)
	rc.EndOfStream = reqHdrs.GetEndOfStream()
	rc.RawMethod = cmp.Or(rc.Headers[":method"], http.MethodGet)
	rc.Method = strings.ToUpper(rc.RawMethod)
	rc.RawPath = cmp.Or(rc.Headers[":path"], "/")
	rc.Path, rc.SuspiciousPath = normalizePath(rc.RawPath)
	rc.PathTrailingSlash = hasCleanTrailingSlash(rc.RawPath, rc.SuspiciousPath)
	// Refuse static fast-path when raw path contains traversal/dot-segment/double-slash anomalies.
	rc.IsStatic = !rc.SuspiciousPath && s.isStaticPath(rc.Path)
	rc.SkipStaticHumanCredit = rc.IsStatic && isCrawlerMetaStaticPath(rc.Path)
	rc.DeferStaticCredit = rc.IsStatic && (strings.HasSuffix(strings.ToLower(rc.Path), ".map") || rc.SyntheticAuthHeaderOverflow)
	rc.VerifiedClientIPSet = true
	if s.pol.Session.TrustedXFFHops > 0 {
		rc.VerifiedClientIP = extractStrictScannerXFF(rc.Headers["x-forwarded-for"], s.pol.Session.TrustedXFFHops)
	} else {
		rc.VerifiedClientIP = strings.TrimSpace(rc.Headers["x-envoy-external-address"])
	}
	rc.SessionHash, rc.SessionCookieBound = s.sessionHashFromCookieOrIP(rc.Headers, "", false)
	rc.Mode = s.modeFor(rc.SessionHash)
	// Only GET requests are eligible for form-render proof, and the proof itself is recorded in
	// handleResponseHeaders only after upstream returns a 2xx response (preventing HEAD/404 bypasses).
	rc.IsFormRoute = rc.Method == http.MethodGet && s.isFormRenderPath(rc.Path)
	s.classifyRoute(rc)

	s.updateSessionTelemetry(rc)

	// Static-asset fast path: record subresource hit for human browser detection, then return
	// immediately without walking security stages or emitting request logs (<5µs).
	if rc.IsStatic && !rc.IsProtected && rc.EntityRoute == nil && !s.pol.DecoyVHost.Enabled && !s.hasActivePhantomDecision(rc) {
		if len(s.syntheticAuthTraps) > 0 && s.syntheticAuthStage != nil && hasSyntheticAuthCandidate(rc) {
			if rc.Headers["x-kya-signature"] != "" && s.kyaStage != nil {
				_ = s.kyaStage.OnRequestHeaders(rc)
			}
			if !rc.KYAVerified {
				if dec := s.syntheticAuthStage.checkSyntheticJWTReplay(rc); dec.Kind == DecisionImmediate {
					err := s.sendImmediate(stream, rc, dec.ImmediateResponse)
					if err == nil {
						s.recordRequestDisposition(rc, true)
					}
					return true, err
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
		err := stream.Send(continueHeadersMutation(staticHdrMut, s.baseRemoveHeaders(true)))
		if err == nil {
			s.recordRequestDisposition(rc, false)
		}
		return false, err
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
			err := s.sendImmediate(stream, rc, dec.ImmediateResponse)
			if err == nil {
				s.recordRequestDisposition(rc, true)
			}
			return true, err
		case DecisionBypass:
			if s.pol.DecoyVHost.Enabled {
				rc.DeceptionResponse = true
				err := stream.Send(s.immediateResponse(
					typev3.StatusCode_NoContent,
					"",
					nil,
					map[string]string{"cache-control": "no-store"},
					nil,
				))
				if err == nil {
					s.recordRequestDisposition(rc, true)
				}
				return true, err
			}
			merged := mergeHeaderMaps(reqHeaderMut, dec.HeaderMutation)
			err := stream.Send(continueHeadersMutation(merged, reqRemoveHdrs))
			if err == nil {
				s.recordRequestDisposition(rc, false)
			}
			return false, err
		default:
			if len(dec.HeaderMutation) > 0 {
				reqHeaderMut = mergeHeaderMaps(reqHeaderMut, dec.HeaderMutation)
			}
		}
	}

	s.recordActorClass(rc.Actor.Class)
	s.logElevatedActor(rc)

	// If a protected write already ended on headers (empty-body end_of_stream POST), Envoy will not
	// send a RequestBody frame — execute bodyStages here so KYA body binding, 422 cognitive probe,
	// entity-graph Cedar evaluation, and settlement staging are never bypassed.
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
				err := s.sendImmediate(stream, rc, dec.ImmediateResponse)
				if err == nil {
					s.recordRequestDisposition(rc, true)
				}
				return true, err
			case DecisionBypass:
				merged := mergeHeaderMaps(reqHeaderMut, dec.HeaderMutation)
				err := stream.Send(continueHeadersMutation(merged, reqRemoveHdrs))
				if err == nil {
					s.recordRequestDisposition(rc, false)
				}
				return false, err
			default:
				if len(dec.HeaderMutation) > 0 {
					reqHeaderMut = mergeHeaderMaps(reqHeaderMut, dec.HeaderMutation)
				}
			}
		}
	} else if !rc.IsProtected && rc.EntityRoute != nil && rc.EndOfStream && s.entityGraphStage != nil {
		// Non-protected tracked action with empty body: ensure header/path/query entities are extracted.
		_ = s.entityGraphStage.OnRequestBody(rc)
	}

	resp := continueHeadersMutation(reqHeaderMut, reqRemoveHdrs)
	willInspectBody := false
	willStreamBody := false
	if !rc.EndOfStream {
		if rc.IsProtected || rc.ShadowBodyPending || rc.RouteShieldPending || rc.NearMissGatePending || rc.SyntheticAuthPending || rc.SyntheticGraphQLPending || rc.SyntheticMCPPending || rc.SyntheticCloudPending || rc.SyntheticLLMPending {
			willInspectBody = true
			resp.ModeOverride = &extprocfilterv3.ProcessingMode{
				RequestBodyMode:    extprocfilterv3.ProcessingMode_BUFFERED,
				RequestTrailerMode: extprocfilterv3.ProcessingMode_SEND,
			}
		} else if rc.TrackedActionNeedsBody {
			// Use STREAMED mode for passive tracking-only routes so Envoy never rejects large
			// legitimate uploads with 413 due to Envoy's request buffer cap; handleRequestBodyChunk
			// accumulates up to maxInspectBodyBytes and fails open if oversized. Envoy forwards
			// streamed headers to upstream immediately, so leave willInspectBody=false to record
			// origin_pass even if upstream replies early before final body/trailers arrive.
			willStreamBody = true
			resp.ModeOverride = &extprocfilterv3.ProcessingMode{
				RequestBodyMode:    extprocfilterv3.ProcessingMode_STREAMED,
				RequestTrailerMode: extprocfilterv3.ProcessingMode_SEND,
			}
		}
	}
	if !willInspectBody && !willStreamBody {
		s.observePayloadCluster(rc)
	}
	err := stream.Send(resp)
	if err == nil && !willInspectBody {
		s.recordRequestDisposition(rc, false)
	}
	return false, err
}

func (s *Server) handleRequestBodyChunk(
	stream extprocv3.ExternalProcessor_ProcessServer,
	rc *RequestContext,
	bodyMsg *extprocv3.HttpBody,
) (bool, error) {
	if rc.BypassFurther || (!rc.IsProtected && !rc.ShadowBodyPending && !rc.RouteShieldPending && !rc.NearMissGatePending && !rc.SyntheticAuthPending && !rc.SyntheticGraphQLPending && !rc.SyntheticMCPPending && !rc.SyntheticCloudPending && !rc.SyntheticLLMPending && !rc.TrackedActionNeedsBody) {
		err := stream.Send(&extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_RequestBody{RequestBody: &extprocv3.BodyResponse{}},
		})
		if err == nil {
			s.recordRequestDisposition(rc, false)
		}
		return false, err
	}

	chunk := bodyMsg.GetBody()
	// Accumulate streamed body chunks up to maxInspectBodyBytes+1 without unbounded allocation.
	if !rc.BodyOversized {
		if len(rc.RawBody)+len(chunk) > maxInspectBodyBytes {
			rc.BodyOversized = true
			rc.RawBody = nil
		} else if len(chunk) > 0 {
			if len(rc.RawBody) == 0 && bodyMsg.GetEndOfStream() {
				rc.RawBody = chunk
			} else {
				rc.RawBody = append(rc.RawBody, chunk...)
			}
		}
	}

	if !bodyMsg.GetEndOfStream() {
		return false, stream.Send(&extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_RequestBody{RequestBody: &extprocv3.BodyResponse{}},
		})
	}

	dec := s.evaluateBufferedBody(rc, true, true)
	s.observePayloadCluster(rc)
	switch dec.Kind {
	case DecisionImmediate:
		err := s.sendImmediate(stream, rc, dec.ImmediateResponse)
		if err == nil {
			s.recordRequestDisposition(rc, true)
		}
		return true, err
	case DecisionBypass:
		bodyResp := &extprocv3.BodyResponse{}
		if len(dec.HeaderMutation) > 0 {
			bodyResp.Response = &extprocv3.CommonResponse{
				HeaderMutation: buildOverwriteHeaderMutation(dec.HeaderMutation, nil),
			}
		}
		err := stream.Send(&extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_RequestBody{RequestBody: bodyResp},
		})
		if err == nil {
			s.recordRequestDisposition(rc, false)
		}
		return false, err
	case DecisionMutateBody:
		common := &extprocv3.CommonResponse{
			BodyMutation: &extprocv3.BodyMutation{
				Mutation: &extprocv3.BodyMutation_Body{Body: dec.MutatedBody},
			},
		}
		// Envoy validates Content-Length against the rewritten buffered body.
		headers := mergeHeaderMaps(dec.HeaderMutation, map[string]string{"content-length": strconv.Itoa(len(dec.MutatedBody))})
		common.HeaderMutation = buildOverwriteHeaderMutation(headers, nil)
		err := stream.Send(&extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_RequestBody{
				RequestBody: &extprocv3.BodyResponse{Response: common},
			},
		})
		if err == nil {
			s.recordRequestDisposition(rc, false)
		}
		return false, err
	}
	if len(dec.HeaderMutation) > 0 {
		err := stream.Send(&extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_RequestBody{
				RequestBody: &extprocv3.BodyResponse{
					Response: &extprocv3.CommonResponse{
						HeaderMutation: buildOverwriteHeaderMutation(dec.HeaderMutation, nil),
					},
				},
			},
		})
		if err == nil {
			s.recordRequestDisposition(rc, false)
		}
		return false, err
	}
	err := stream.Send(&extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_RequestBody{RequestBody: &extprocv3.BodyResponse{}},
	})
	if err == nil {
		s.recordRequestDisposition(rc, false)
	}
	return false, err
}

func (s *Server) evaluateBufferedBody(rc *RequestContext, allowBodyMutation, allowHeaderMutation bool) Decision {
	rc.BodyEvaluated = true
	rc.DisallowBodyHeaderMutation = !allowHeaderMutation
	rc.BodyMap = nil
	rc.BodyFormat = BodyFormatNone
	rc.BodyParsed = false
	rc.BodyTooManyKeys = false
	rc.BodyDuplicateKey = false
	rc.BodyTooDeep = false
	rc.BodyMalformedForm = false
	rc.bodyReadings = nil
	rc.detectorReadings = nil
	if rc.encodedBody != nil {
		rc.RawBody, rc.encodedBody = rc.encodedBody.wire, nil
	}
	rc.UploadFilenames = nil
	rc.UploadSuspicious = false
	rc.UploadObserveOnly = false
	rc.UploadReason = ""
	rc.UploadFlaggedBytes = nil
	rc.UploadFlaggedFilename = ""
	rc.UploadFlaggedIsFilePart = false
	priorHeaderSSRF := rc.ssrfHeaderRecorded && rc.SSRFSuspicious
	rc.ssrfBodyDetected = false
	rc.SSRFScanTruncated = false
	if !priorHeaderSSRF {
		rc.SSRFSuspicious = false
		rc.SSRFObserveOnly = false
		rc.SSRFReason = ""
		rc.SSRFTarget = ""
		rc.ssrfRawTarget = ""
		rc.SSRFCampaign = ""
		rc.SSRFSurface = ""
	}
	if len(rc.RawBody) > 0 && !rc.BodyOversized {
		decoded, enc, tooBig := decodeRequestBody(rc.Headers["content-encoding"], rc.RepeatedHeaderLines["content-encoding"], rc.RawBody)
		if enc != nil || tooBig {
			size := len(decoded)
			if tooBig {
				size = maxInspectBodyBytes
			}
			if !chargeExpansion(cmp.Or(s.expansionBudget, expansionBudget), len(rc.RawBody), size) {
				if dec, shed := s.shedExpansion(rc); shed {
					return dec
				}
				enc, tooBig = nil, true
			}
		}
		switch {
		case tooBig:
			rc.BodyOversized, rc.RawBody = true, nil
		case enc != nil:
			rc.RawBody, rc.encodedBody = decoded, enc
			// Rewriting would repair a stream the origin may have rejected.
			allowBodyMutation = allowBodyMutation && !enc.damaged
		}
	}
	if len(rc.RawBody) > 0 && !rc.BodyOversized {
		parsed := parseInspectableBody(rc.Headers["content-type"], rc.RawBody)
		rc.BodyMap = parsed.fields
		rc.BodyFormat = parsed.format
		rc.BodyParsed = parsed.parsed
		rc.BodyTooManyKeys = parsed.tooManyKeys
		rc.BodyDuplicateKey = parsed.duplicateKey
		rc.BodyTooDeep = parsed.tooDeep
		rc.BodyMalformedForm = parsed.malformedForm
		forRules := rc.IsProtected && (rc.GraphQLMutationsOnly || s.celStage != nil && len(s.celStage.bodyRules) > 0)
		others := collectBodyReadings(rc.Headers["content-type"], rc.RepeatedHeaderLines["content-type"], rc.RawBody, parsed, !forRules)
		if forRules {
			rc.bodyReadings = others
			others = others.forDetectors(rc.Headers["content-type"], rc.RepeatedHeaderLines["content-type"], rc.RawBody, parsed)
		}
		rc.detectorReadings = others
		if up := inspectMultipartUpload(rc.Headers["content-type"], rc.RawBody); len(up.filenames) > 0 || up.suspicious {
			rc.UploadFilenames = up.filenames
			rc.UploadSuspicious = up.suspicious
			rc.UploadReason = up.reason
			rc.UploadFlaggedBytes = up.flaggedBytes
			rc.UploadFlaggedFilename = up.flaggedFilename
			rc.UploadFlaggedIsFilePart = up.isFilePart
		}
		if !rc.UploadSuspicious && rc.BodyParsed && len(rc.BodyMap) > 0 && isStructuredUploadContentType(rc.Headers["content-type"], rc.BodyFormat) {
			if up := inspectStructuredUpload(rc.BodyMap); len(up.filenames) > 0 || up.suspicious {
				if len(rc.UploadFilenames) == 0 {
					rc.UploadFilenames = up.filenames
				}
				rc.UploadSuspicious = up.suspicious
				rc.UploadObserveOnly = up.observeOnly
				rc.UploadReason = up.reason
			}
		}
		for _, rd := range others {
			if rc.UploadSuspicious && !rc.UploadObserveOnly {
				break
			}
			if !isStructuredUploadContentType(rd.typeOr(rc.Headers["content-type"]), rd.format) {
				continue
			}
			up := inspectStructuredUpload(rd.fields)
			if len(rc.UploadFilenames) == 0 {
				rc.UploadFilenames = up.filenames
			}
			if up.suspicious && (!rc.UploadSuspicious || !up.observeOnly) {
				rc.UploadSuspicious = true
				rc.UploadObserveOnly = up.observeOnly
				rc.UploadReason = up.reason
			}
		}
		if !rc.UploadSuspicious || rc.UploadObserveOnly {
			osProbe := inspectWebshellOSProbeBody(rc.Headers["content-type"], rc.BodyMap, rc.BodyParsed, rc.RawBody)
			for _, rd := range others {
				if osProbe.matched && !osProbe.observeOnly {
					break
				}
				if ct := rd.typeOr(rc.Headers["content-type"]); isStructuredCommandContentType(ct) {
					if other := inspectWebshellOSProbeBody(ct, rd.fields, true, rc.RawBody); other.matched && (!osProbe.matched || !other.observeOnly) {
						osProbe = other
					}
				}
			}
			if osProbe.matched {
				if !rc.UploadSuspicious || !osProbe.observeOnly {
					rc.UploadSuspicious = true
					rc.UploadObserveOnly = osProbe.observeOnly
					rc.UploadReason = "webshell_os_probe"
				}
			}
		}
		var ssrf ssrfProbeInfo
		if rc.BodyParsed && len(rc.BodyMap) > 0 {
			ssrf = inspectBodyMapForSSRF(rc.BodyMap)
		}
		ssrf = inspectReadingsForSSRF(ssrf, others)
		if ssrf.suspicious || ssrf.truncated {
			rc.SSRFScanTruncated = ssrf.truncated
			if ssrf.suspicious {
				bodyRaw := ssrf.rawTarget
				if bodyRaw == "" {
					bodyRaw = ssrf.target
				}
				headerRaw := rc.ssrfRawTarget
				if headerRaw == "" {
					headerRaw = rc.SSRFTarget
				}
				sameAsHeader := priorHeaderSSRF && ssrf.observeOnly && ssrf.reason == rc.SSRFReason && bodyRaw == headerRaw
				if !sameAsHeader {
					rc.SSRFSuspicious = true
					rc.SSRFObserveOnly = ssrf.observeOnly
					rc.SSRFReason = ssrf.reason
					rc.SSRFTarget = ssrf.target
					rc.ssrfRawTarget = bodyRaw
					rc.SSRFCampaign = ssrf.campaign
					rc.SSRFSurface = "body"
					rc.ssrfBodyDetected = true
				}
			}
		}
	}

	// Non-protected tracked actions run in Envoy STREAMED body mode so large uploads never hit
	// Envoy's request buffer cap. Extract JSON entities for the universal entity graph, check
	// canary token replays, and record upload/SSRF telemetry and session taint for subsequent
	// requests without attempting to block or shadow an already-streamed current request.
	if !rc.IsProtected && !rc.ShadowBodyPending && !rc.RouteShieldPending && !rc.NearMissGatePending && !rc.SyntheticAuthPending && !rc.SyntheticGraphQLPending && !rc.SyntheticMCPPending && !rc.SyntheticCloudPending && !rc.SyntheticLLMPending {
		if rc.KYABodySHA256 == "" && s.canaryReplayStage != nil {
			_ = s.canaryReplayStage.OnRequestBody(rc)
			if rc.Mode == ModeShadow && rc.CanaryReplayEnforced && s.shadowStage != nil && s.isShadowableRoute(rc.Path, false) {
				rc.ShadowBodyPending = true
				return s.shadowStage.OnRequestBody(rc)
			}
		}
		if rc.KYABodySHA256 == "" && s.uploadProbeStage != nil {
			s.uploadProbeStage.recordTrackedBody(rc)
		}
		if rc.KYABodySHA256 == "" && s.ssrfProbeStage != nil {
			s.ssrfProbeStage.recordTrackedBody(rc)
		}
		if rc.KYABodySHA256 == "" && s.webAttackVelocityStage != nil {
			s.webAttackVelocityStage.recordTrackedBody(rc)
		}
		if rc.EntityRoute != nil && s.entityGraphStage != nil {
			_ = s.entityGraphStage.OnRequestBody(rc)
		}
		return Decision{Kind: DecisionContinue}
	}

	// On GraphQL-filtered routes, ONLY bypass write stages when the body is positively parsed AND
	// classified as a read-only GraphQL query/subscription; unparseable, >256-key, or oversized bodies
	// fail closed and remain protected.
	if rc.GraphQLMutationsOnly && !rc.BodyOversized && rc.BodyParsed {
		if rc.isReadOnlyGraphQL() {
			// Resolve deferred KYA verification first, enforce any KYA-deferred ModeBlock phantom
			// decision if verification did not grant bypass, then run canary-token replay (covers
			// both KYA-deferred headers/query and GraphQL variable body replays).
			if rc.KYABodySHA256 != "" && s.kyaStage != nil {
				if dec := s.kyaStage.OnRequestBody(rc); dec.Kind == DecisionBypass || dec.Kind == DecisionImmediate {
					return dec
				}
			}
			if s.decisionBusStage != nil {
				if dec := s.decisionBusStage.OnRequestBody(rc); dec.Kind == DecisionBypass || dec.Kind == DecisionImmediate {
					return dec
				}
			}
			if s.canaryReplayStage != nil {
				if dec := s.canaryReplayStage.OnRequestBody(rc); dec.Kind == DecisionBypass || dec.Kind == DecisionImmediate {
					return dec
				}
			}
			if rc.RouteShieldPending && s.routeShieldStage != nil {
				if dec := s.routeShieldStage.OnRequestBody(rc); dec.Kind == DecisionBypass || dec.Kind == DecisionImmediate {
					return dec
				}
			}
			if s.uploadProbeStage != nil {
				s.uploadProbeStage.recordTrackedBody(rc)
			}
			if s.ssrfProbeStage != nil {
				s.ssrfProbeStage.recordTrackedBody(rc)
			}
			if s.webAttackVelocityStage != nil {
				s.webAttackVelocityStage.recordTrackedBody(rc)
			}
			rc.IsProtected = false
			rc.EntityRoute = nil

			// Phantom-quarantined callers never read through graphql_mutations_only to real origin.
			if s.decoyVHostStage != nil && s.shouldServePhantomOrigin(rc) {
				if dec := s.decoyVHostStage.OnRequestBody(rc); dec.Kind == DecisionImmediate || dec.Kind == DecisionBypass {
					return dec
				}
			}

			// The read goes on to the origin, unless no rule read its URL.
			return s.urlLimitStage.OnRequestBody(rc)
		}
	}

	// Record passive CDN form-proof coverage for buffered GraphQL mutations right after body
	// classification and before any body stage (KYA/Shadow/Watermark) can short-circuit.
	if rc.IsProtected && rc.GraphQLMutationsOnly {
		s.evaluateCDNFormProofOnce(rc, time.Now())
	}

	var mutatedBody []byte
	var headerMut map[string]string
	for _, stage := range s.bodyStages {
		dec := stage.OnRequestBody(rc)
		switch dec.Kind {
		case DecisionImmediate, DecisionBypass:
			if rc.SyntheticMCPPending && !rc.SyntheticMCPHitRecorded && s.syntheticMCPStage != nil {
				s.syntheticMCPStage.recordPendingFallbackHit(rc)
			}
			return dec
		case DecisionMutateBody:
			if !allowBodyMutation {
				if rc.Mode.enforcesRoutes() {
					return Decision{
						Kind:              DecisionImmediate,
						ImmediateResponse: s.immediateResponse(typev3.StatusCode_UnprocessableEntity, "application/json", staticInvalidSchemaJSON, nil, nil),
					}
				}
				continue
			}
			mutatedBody = dec.MutatedBody
			if len(dec.HeaderMutation) > 0 {
				headerMut = mergeHeaderMaps(headerMut, dec.HeaderMutation)
			}
		default:
			if len(dec.HeaderMutation) > 0 && allowHeaderMutation {
				headerMut = mergeHeaderMaps(headerMut, dec.HeaderMutation)
			}
		}
	}
	if len(mutatedBody) > 0 {
		if rc.encodedBody != nil {
			mutatedBody = rc.encodedBody.encode(mutatedBody)
		}
		return Decision{Kind: DecisionMutateBody, MutatedBody: mutatedBody, HeaderMutation: headerMut}
	}
	return Decision{Kind: DecisionContinue, HeaderMutation: headerMut}
}

// MutationCommittedHeader is the internal upstream-to-edge response header signaling whether a
// 2xx mutation was committed ("true"/"1") or staged pending settlement ("false"/"0"). It is
// stripped before forwarding responses to clients unless debugHeaders is enabled.
const MutationCommittedHeader = "X-Defense-Mutation-Committed"

const mutationCommittedHeaderLower = "x-defense-mutation-committed"

// IsMutationStagedHeaderValue reports whether an X-Defense-Mutation-Committed value indicates
// that an upstream 2xx mutation was staged rather than immediately committed.
func IsMutationStagedHeaderValue(raw string) bool {
	// A proxy can coalesce repeated fields. Any staged value wins.
	for value := range strings.SplitSeq(raw, ",") {
		value = strings.TrimSpace(value)
		if strings.EqualFold(value, "false") || value == "0" {
			return true
		}
	}
	return false
}

// DebugHeadersEnabled reports whether diagnostic x-defense-* response headers may be exposed.
func (s *Server) DebugHeadersEnabled() bool {
	return s != nil && s.debugHeaders
}

func (s *Server) handleResponseHeaders(
	stream extprocv3.ExternalProcessor_ProcessServer,
	rc *RequestContext,
	respHdrs *extprocv3.HttpHeaders,
) error {
	staged, hasCommittedHdr := responseMutationStaged(respHdrs)
	if rc != nil {
		rc.UpstreamMutationStaged = staged
		if respHdrs != nil && respHdrs.GetHeaders() != nil {
			hdrs := respHdrs.GetHeaders().GetHeaders()
			var hdrSet map[string]struct{}
			var mirrorMap map[string]string
			var multiCSP bool
			if len(s.breadcrumbs) > 0 {
				rc.ResponseHeadersPresent = true
				hdrSet = make(map[string]struct{}, len(hdrs))
			}
			if s.originHeaderMirror != nil {
				mirrorMap = make(map[string]string, len(mirrorableOriginStaticHeaders)+len(mirrorableOriginRequestIDHeaders))
			}
			for _, h := range hdrs {
				low := strings.ToLower(h.GetKey())
				if low == "" || low[0] == ':' {
					continue
				}
				if mirrorMap != nil {
					if low == "content-security-policy" {
						val := h.GetValue()
						if val == "" && len(h.GetRawValue()) > 0 {
							val = string(h.GetRawValue())
						}
						if val != "" {
							if _, already := mirrorMap[low]; already || multiCSP {
								multiCSP = true
								delete(mirrorMap, low)
							} else {
								mirrorMap[low] = val
							}
						}
					} else if _, already := mirrorMap[low]; !already && (slices.Contains(mirrorableOriginStaticHeaders, low) || slices.Contains(mirrorableOriginRequestIDHeaders, low)) {
						val := h.GetValue()
						if val == "" && len(h.GetRawValue()) > 0 {
							val = string(h.GetRawValue())
						}
						if val != "" {
							mirrorMap[low] = val
						}
					}
				}
				if low == "content-length" && rc.ResponseContentLength == 0 {
					val := h.GetValue()
					if val == "" && len(h.GetRawValue()) > 0 {
						val = string(h.GetRawValue())
					}
					rc.ResponseContentLength = parsePositiveContentLength(val)
				}
				if hdrSet == nil {
					continue
				}
				hdrSet[low] = struct{}{}
				if low == "content-type" && rc.ResponseContentType == "" {
					val := h.GetValue()
					if val == "" && len(h.GetRawValue()) > 0 {
						val = string(h.GetRawValue())
					}
					rc.ResponseContentType = val
				} else if low == "cache-control" {
					val := h.GetValue()
					if val == "" && len(h.GetRawValue()) > 0 {
						val = string(h.GetRawValue())
					}
					if val != "" {
						rc.ResponseCacheControl = append(rc.ResponseCacheControl, val)
					}
				} else if low == "surrogate-control" {
					val := h.GetValue()
					if val == "" && len(h.GetRawValue()) > 0 {
						val = string(h.GetRawValue())
					}
					if val != "" {
						rc.ResponseSurrogateControl = append(rc.ResponseSurrogateControl, val)
					}
				}
			}
			rc.UpstreamResponseHeaderSet = hdrSet
			if mirrorMap != nil {
				s.observeOriginResponseHeaders(rc, responseStatusCode(respHdrs), mirrorMap)
			}
		}
	}
	muts, immResp := s.evaluateResponseCore(rc, responseStatusCode(respHdrs), true)
	if immResp != nil {
		return s.sendImmediate(stream, rc, immResp)
	}
	var removeHeaders []string
	if hasCommittedHdr && !s.debugHeaders {
		removeHeaders = []string{mutationCommittedHeaderLower}
	}
	if len(muts) == 0 && len(removeHeaders) == 0 {
		return stream.Send(&extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_ResponseHeaders{
				ResponseHeaders: &extprocv3.HeadersResponse{},
			},
		})
	}
	var setHeaders []*corev3.HeaderValueOption
	if len(muts) > 0 {
		setHeaders = make([]*corev3.HeaderValueOption, 0, len(muts))
		for k, v := range muts {
			if isBreadcrumbCacheControlKey(k) {
				setHeaders = append(setHeaders, headerOptOverwrite(k, v))
				continue
			}
			setHeaders = append(setHeaders, headerOpt(k, v))
		}
	}
	return stream.Send(&extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_ResponseHeaders{
			ResponseHeaders: &extprocv3.HeadersResponse{
				Response: &extprocv3.CommonResponse{
					HeaderMutation: &extprocv3.HeaderMutation{
						SetHeaders:    setHeaders,
						RemoveHeaders: removeHeaders,
					},
				},
			},
		},
	})
}

func (s *Server) evaluateResponseHeadersCore(rc *RequestContext, statusCode int) map[string]string {
	muts, _ := s.evaluateResponseCore(rc, statusCode, false)
	return muts
}

func (s *Server) evaluateResponseCore(
	rc *RequestContext,
	statusCode int,
	allowLabyrinthReplace bool,
) (map[string]string, *extprocv3.ProcessingResponse) {
	if rc != nil {
		rc.ResponseStatusCode = statusCode
	}
	now := time.Now()
	respOK := statusCode >= 200 && statusCode < 300
	if s.entityGraphStage != nil {
		s.entityGraphStage.OnResponseStatus(rc, statusCode)
	}
	s.recordMediumSignalsOnResponse(rc, statusCode, now)
	s.evaluateObjectEnumerationResponse(rc, statusCode, now)
	// Apply deferred StaticCount/DynamicCount credit for static-prefixed .map requests only once
	// upstream confirms the status code (2xx or 304 Not Modified revalidation -> static; 4xx/5xx -> dynamic)
	// so concurrent session requests never observe provisional human credit from a missing *.js.map probe.
	if rc.DeferStaticCredit && rc.Telemetry != nil {
		sh := rc.Shard
		if sh == nil && rc.SessionHash != "" {
			sh = s.shardFor(rc.SessionHash)
		}
		if sh != nil {
			sh.mu.Lock()
			if respOK || statusCode == http.StatusNotModified {
				if !rc.SkipStaticHumanCredit {
					rc.Telemetry.StaticCount++
				}
			} else {
				rc.Telemetry.DynamicCount++
			}
			rc.StaticCount = rc.Telemetry.StaticCount
			rc.DynamicCount = rc.Telemetry.DynamicCount
			sh.mu.Unlock()
		}
	}
	// Ordinary static fast-path assets (.js, .css, images) skipped KYA/CEL header stages and never
	// participate in response-phase attack-wave accounting or 404 labyrinth replacement; only
	// static-prefixed .map requests (whose KYA/CEL allow checks ran at ingress) continue below.
	if !rc.StaticFastPath || rc.DeferStaticCredit {
		// Read live session taint under the shard lock BEFORE recording the current response so
		// concurrent requests observe newly set taint, expired AttackWaveTainted clears even if it
		// elapsed while upstream was responding, and the threshold-crossing 404 stays real.
		wasAlreadyFlagged := rc.CanaryTripped ||
			rc.ReconConfirmed ||
			rc.DecisionRequiresShadow()
		if !wasAlreadyFlagged {
			if rc.Telemetry != nil {
				sh := rc.Shard
				if sh == nil && rc.SessionHash != "" {
					sh = s.shardFor(rc.SessionHash)
				}
				if sh != nil {
					sh.mu.Lock()
					if rc.Telemetry.AttackWaveTainted && !rc.Telemetry.AttackWaveExpiresAt.IsZero() && now.After(rc.Telemetry.AttackWaveExpiresAt) {
						rc.Telemetry.AttackWaveTainted = false
						rc.Telemetry.AttackWaveExpiresAt = time.Time{}
						rc.AttackWaveTainted = false
					}
					wasAlreadyFlagged = rc.Telemetry.CanaryTripped || rc.Telemetry.ReconConfirmed || rc.Telemetry.AttackWaveTainted
					sh.mu.Unlock()
				}
			} else {
				wasAlreadyFlagged = rc.AttackWaveTainted
			}
		}
		if !wasAlreadyFlagged && s.lookupRemoteAttackWaveTaintIfEligible(rc, statusCode, allowLabyrinthReplace) {
			wasAlreadyFlagged = true
		}
		s.recordAttackWaveOnResponse(rc, statusCode, now)
		s.recordErrorExplorationOnResponse(rc, statusCode, now)
		if allowLabyrinthReplace && !rc.BypassFurther {
			if imm := s.maybeBuild404LabyrinthResponse(rc, statusCode, wasAlreadyFlagged); imm != nil {
				return nil, imm
			}
		}
	}
	// Record clean JA4 baseline sightings only after 404 labyrinth replacement so diverted
	// requests cannot contribute to the campaign's regular-client exemptions.
	s.recordJA4CampaignCleanResponse(rc, statusCode, now)
	// Pending responses cannot grant form proof, issue aliases or seed a completed trajectory.
	completed := completed2xx(statusCode) && !rc.EntityHoldBlocked && !rc.mutationStaged()
	// When Redis is enabled, keep local and shared expiries strictly aligned: only extend the expiry when
	// performing a monotonic Redis update (throttled to shadowRedisSyncWindow while still valid), and
	// advance FormSyncedAt only on acknowledged Redis success so dropped/failed writes retry immediately.
	if rc.IsFormRoute && completed && rc.Telemetry != nil && rc.SessionHash != "" {
		sh := rc.Shard
		if sh == nil {
			sh = s.shardFor(rc.SessionHash)
		}
		exp := now.Add(sessionTTL)
		if !s.redis.Enabled() {
			sh.mu.Lock()
			if exp.After(rc.Telemetry.FormExpiresAt) {
				rc.Telemetry.FormExpiresAt = exp
			}
			rc.Telemetry.FormRendered = true
			rc.Telemetry.lastProtected4xxRoute = ""
			rc.Telemetry.lastProtected4xxAt = time.Time{}
			if now.After(rc.Telemetry.lastProtectedClearedAt) {
				rc.Telemetry.lastProtectedClearedAt = now
			}
			rc.FormRendered = true
			rc.FormExpiresAt = rc.Telemetry.FormExpiresAt
			rc.Actor = rc.Telemetry.classifyForRequestWithAnomalies(false, false, headerAnomalies{
				identityConflict:    rc.HeaderIdentityConflict,
				fetchConflict:       rc.FetchMetadataConflict,
				headlessCH:          rc.HeadlessClientHints,
				tlsNameMismatch:     rc.TLSNameMismatch,
				severalSigns:        rc.SeveralSignsFlagged,
				wireUAMismatch:      rc.WireUAMismatch != "",
				bypassRewriteHeader: rc.BypassRewriteHeader != "",
			}, s.isLocallyShadowed(rc.SessionHash) || s.isShadowActorCachedPositive(rc.SessionHash))
			sh.mu.Unlock()
		} else {
			// Always publish srepclr asynchronously on every 2xx form render (decoupled from the
			// 5-min form-proof sync throttle) so sibling pods never read a stale 31s srep4xx marker.
			s.clearSchemaRepair4xxAtAsync(rc.SessionHash, now)
			sh.mu.Lock()
			rc.Telemetry.lastProtected4xxRoute = ""
			rc.Telemetry.lastProtected4xxAt = time.Time{}
			if now.After(rc.Telemetry.lastProtectedClearedAt) {
				rc.Telemetry.lastProtectedClearedAt = now
			}
			stillValid := now.Before(rc.Telemetry.FormExpiresAt)
			needsRedisSync := !stillValid || rc.Telemetry.FormSyncedAt.IsZero() || now.Sub(rc.Telemetry.FormSyncedAt) >= shadowRedisSyncWindow
			sh.mu.Unlock()

			if needsRedisSync {
				synced := s.markFormRendered(rc.SessionHash, exp)
				sh.mu.Lock()
				if exp.After(rc.Telemetry.FormExpiresAt) {
					rc.Telemetry.FormExpiresAt = exp
				}
				rc.Telemetry.FormRendered = true
				rc.Telemetry.lastProtected4xxRoute = ""
				rc.Telemetry.lastProtected4xxAt = time.Time{}
				if synced {
					rc.Telemetry.FormSyncedAt = now
				}
				rc.FormRendered = true
				rc.FormExpiresAt = rc.Telemetry.FormExpiresAt
				rc.Actor = rc.Telemetry.classifyForRequestWithAnomalies(false, false, headerAnomalies{
					identityConflict:    rc.HeaderIdentityConflict,
					fetchConflict:       rc.FetchMetadataConflict,
					headlessCH:          rc.HeadlessClientHints,
					tlsNameMismatch:     rc.TLSNameMismatch,
					severalSigns:        rc.SeveralSignsFlagged,
					wireUAMismatch:      rc.WireUAMismatch != "",
					bypassRewriteHeader: rc.BypassRewriteHeader != "",
				}, s.isLocallyShadowed(rc.SessionHash) || s.isShadowActorCachedPositive(rc.SessionHash))
				sh.mu.Unlock()
			}
		}
	} else if !completed {
		rc.IsFormRoute = false
	}

	if completed && (rc.IsFormRoute || rc.EntityRoute != nil) {
		s.onCompleted(rc)
	}

	var muts map[string]string
	if s.debugHeaders {
		dims := s.AssessDimensions(rc)
		muts = map[string]string{
			"x-defense-dim-automation":         string(dims.AutomationLikelihood),
			"x-defense-dim-ai-attribution":     string(dims.AIAttribution),
			"x-defense-dim-authz-confidence":   string(dims.AuthorizationConfidence),
			"x-defense-dim-business-impact":    string(dims.BusinessImpact),
			"x-defense-dim-campaign-linkage":   string(dims.CampaignLinkage),
			"x-defense-dim-recommended-action": string(dims.RecommendedAction),
		}
		if rc.Actor.Class != "" {
			muts["x-defense-actor-class"] = string(rc.Actor.Class)
		}
	}
	for _, stage := range s.responseStages {
		for k, v := range stage.OnResponseHeaders(rc) {
			if muts == nil {
				muts = map[string]string{}
			}
			muts[k] = v
		}
	}
	return muts, nil
}

func responseStatusCode(respHdrs *extprocv3.HttpHeaders) int {
	if respHdrs == nil || respHdrs.GetHeaders() == nil {
		return 0
	}
	for _, h := range respHdrs.GetHeaders().GetHeaders() {
		if !strings.EqualFold(h.GetKey(), ":status") {
			continue
		}
		val := h.GetValue()
		if val == "" && len(h.GetRawValue()) > 0 {
			val = string(h.GetRawValue())
		}
		code, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return 0
		}
		return code
	}
	return 0
}

func responseMutationStaged(respHdrs *extprocv3.HttpHeaders) (staged bool, present bool) {
	if respHdrs == nil || respHdrs.GetHeaders() == nil {
		return false, false
	}
	for _, h := range respHdrs.GetHeaders().GetHeaders() {
		if !strings.EqualFold(h.GetKey(), mutationCommittedHeaderLower) {
			continue
		}
		present = true
		val := h.GetValue()
		if val == "" && len(h.GetRawValue()) > 0 {
			val = string(h.GetRawValue())
		}
		if IsMutationStagedHeaderValue(val) {
			return true, true
		}
	}
	return false, present
}

// sendImmediate applies configured deception_headers (only when rc.DeceptionResponse is true)
// before transmitting an Envoy ImmediateResponse over the bidi stream.
func (s *Server) sendImmediate(
	stream extprocv3.ExternalProcessor_ProcessServer,
	rc *RequestContext,
	resp *extprocv3.ProcessingResponse,
) error {
	s.applyDeceptionHeaders(rc, resp)
	return stream.Send(resp)
}

// immediateResponse builds an Envoy ImmediateResponse. Diagnostic headers (x-defense-*, x-decoy-*)
// are omitted unless Server.debugHeaders is explicitly enabled so decoys and shadow responses never
// act as a client-visible classification oracle.
func (s *Server) immediateResponse(
	code typev3.StatusCode,
	contentType string,
	body []byte,
	publicHdrs map[string]string,
	debugHdrs map[string]string,
) *extprocv3.ProcessingResponse {
	extra := len(publicHdrs)
	if s.debugHeaders {
		extra += len(debugHdrs)
	}
	setHeaders := make([]*corev3.HeaderValueOption, 0, 3+extra)
	if contentType != "" {
		setHeaders = append(setHeaders, headerOpt("content-type", contentType))
	}
	setHeaders = append(setHeaders,
		headerOpt("x-content-type-options", "nosniff"),
		headerOpt("cache-control", "no-store"),
	)
	for k, v := range publicHdrs {
		setHeaders = append(setHeaders, headerOpt(k, v))
	}
	if s.debugHeaders {
		for k, v := range debugHdrs {
			setHeaders = append(setHeaders, headerOpt(k, v))
		}
	}
	return &extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_ImmediateResponse{
			ImmediateResponse: &extprocv3.ImmediateResponse{
				Status:  &typev3.HttpStatus{Code: code},
				Headers: &extprocv3.HeaderMutation{SetHeaders: setHeaders},
				Body:    body,
			},
		},
	}
}

// computeHeaderOrderFingerprint hashes the arrival order of stable HTTP header names
// (excluding pseudo-headers, Envoy/proxy headers, configured origin-verify header, and per-request
// variable headers) into an 8-hex digest so HTTP client libraries can be distinguished even when
// User-Agent is spoofed.
func computeHeaderOrderFingerprint(hm *corev3.HeaderMap, originVerifyHeader string) string {
	if hm == nil {
		return ""
	}
	hdrs := hm.GetHeaders()
	if len(hdrs) == 0 {
		return ""
	}
	ovLow := strings.ToLower(strings.TrimSpace(originVerifyHeader))
	var sb strings.Builder
	count := 0
	for _, h := range hdrs {
		k := strings.ToLower(strings.TrimSpace(h.GetKey()))
		if k == "" || strings.HasPrefix(k, ":") ||
			strings.HasPrefix(k, "x-envoy-") ||
			strings.HasPrefix(k, "x-forwarded-") ||
			strings.HasPrefix(k, "content-") ||
			k == "x-request-id" || (ovLow != "" && k == ovLow) ||
			k == "authorization" || k == "cookie" || k == "via" || k == "referer" {
			continue
		}
		if count > 0 {
			sb.WriteByte(0)
		}
		sb.WriteString(k)
		count++
		if count >= 32 {
			break
		}
	}
	if count == 0 {
		return ""
	}
	sum := sha256.Sum256([]byte(sb.String()))
	return hex.EncodeToString(sum[:4])
}

func headerMap(hm *corev3.HeaderMap) map[string]string {
	out, _, _, _, _, _, _ := headerMapWithShadowMeta(hm, "", nil, 0)
	return out
}

func headerMapWithMeta(hm *corev3.HeaderMap, originVerifyHeader string) (map[string]string, bool, bool, []string, bool) {
	out, dupUA, dupOV, authCands, authOv, _, _ := headerMapWithShadowMeta(hm, originVerifyHeader, nil, 0)
	return out, dupUA, dupOV, authCands, authOv
}

func headerMapWithShadowMeta(hm *corev3.HeaderMap, originVerifyHeader string, shadowTracked map[string]struct{}, maxShadowLen int) (map[string]string, bool, bool, []string, bool, map[string]struct{}, map[string]struct{}) {
	if hm == nil {
		return map[string]string{}, false, false, nil, false, nil, nil
	}
	hdrs := hm.GetHeaders()
	out := make(map[string]string, len(hdrs))
	var dupKYA map[string]struct{}
	var dupShadow map[string]struct{}
	var connShadow map[string]struct{}
	var authJWTCandidates []string
	authJWTOverflow := false
	dupUA := false
	dupOriginVerify := false
	if maxShadowLen <= 0 && len(shadowTracked) > 0 {
		for name := range shadowTracked {
			if len(name) > maxShadowLen {
				maxShadowLen = len(name)
			}
		}
	}
	for _, h := range hdrs {
		k := strings.ToLower(h.GetKey())
		val := h.GetValue()
		if val == "" && len(h.GetRawValue()) > 0 {
			val = string(h.GetRawValue())
		}
		if k == "connection" && len(shadowTracked) > 0 {
			connShadow = collectConnectionNominatedHeaders(connShadow, val, shadowTracked, maxShadowLen)
		}
		var ov bool
		authJWTCandidates, ov = appendSyntheticAuthCandidate(authJWTCandidates, extractSyntheticJWTFromHeaderValue(k, val))
		if ov {
			authJWTOverflow = true
		}
		if existing, exists := out[k]; exists {
			if k == "user-agent" {
				dupUA = true
			}
			if _, tracked := shadowTracked[k]; tracked {
				if dupShadow == nil {
					dupShadow = make(map[string]struct{}, 1)
				}
				dupShadow[k] = struct{}{}
			}
			if originVerifyHeader != "" && k == originVerifyHeader {
				dupOriginVerify = true
				continue
			}
			switch {
			case k == "cookie":
				// RFC 9113 §8.2.3 allows HTTP/2 Cookie header splitting; join instead of last-header-wins overwrite.
				out[k] = existing + "; " + val
			case k == "x-forwarded-for", k == "accept":
				out[k] = existing + ", " + val
			case strings.HasPrefix(k, "x-kya-"), k == MonitorTokenHeader, k == ScannerTokenHeader:
				// Reject duplicate KYA / monitor auth headers so smuggling two values never picks an ambiguous one.
				if dupKYA == nil {
					dupKYA = map[string]struct{}{}
				}
				dupKYA[k] = struct{}{}
			default:
				out[k] = val
			}
			continue
		}
		out[k] = val
	}
	for k := range dupKYA {
		delete(out, k)
	}
	if dupOriginVerify && originVerifyHeader != "" {
		delete(out, originVerifyHeader)
	}
	return out, dupUA, dupOriginVerify, authJWTCandidates, authJWTOverflow, dupShadow, connShadow
}

func headerOpt(k string, v string) *corev3.HeaderValueOption {
	return &corev3.HeaderValueOption{
		Header:         &corev3.HeaderValue{Key: k, RawValue: []byte(v)},
		KeepEmptyValue: v == "",
	}
}

func headerOptOverwrite(k string, v string) *corev3.HeaderValueOption {
	return &corev3.HeaderValueOption{
		Header:       &corev3.HeaderValue{Key: k, RawValue: []byte(v)},
		AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
	}
}

func buildOverwriteHeaderMutation(setHdrs map[string]string, removeHdrs []string) *extprocv3.HeaderMutation {
	if len(setHdrs) == 0 && len(removeHdrs) == 0 {
		return nil
	}
	hm := &extprocv3.HeaderMutation{
		RemoveHeaders: removeHdrs,
	}
	if len(setHdrs) > 0 {
		hm.SetHeaders = make([]*corev3.HeaderValueOption, 0, len(setHdrs))
		for k, v := range setHdrs {
			hm.SetHeaders = append(hm.SetHeaders, headerOptOverwrite(k, v))
		}
	}
	return hm
}

func continueHeadersMutation(setHdrs map[string]string, removeHdrs []string) *extprocv3.ProcessingResponse {
	hm := buildOverwriteHeaderMutation(setHdrs, removeHdrs)
	if hm == nil {
		return &extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_RequestHeaders{RequestHeaders: &extprocv3.HeadersResponse{}},
		}
	}
	return &extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_RequestHeaders{
			RequestHeaders: &extprocv3.HeadersResponse{
				Response: &extprocv3.CommonResponse{
					HeaderMutation: hm,
				},
			},
		},
	}
}

func mergeHeaderMaps(dst, src map[string]string) map[string]string {
	if len(src) == 0 {
		return dst
	}
	if dst == nil {
		dst = make(map[string]string, len(src))
	}
	maps.Copy(dst, src)
	return dst
}

func (s *Server) classifyRoute(rc *RequestContext) {
	key := routeKey{method: rc.Method, path: rc.Path}

	// 1. Always evaluate protected writes (exact, then template) BEFORE tracking-only routes so
	// adding telemetry on a tracked route can never downgrade a protected write.
	if pwCfg, ok := s.protectedWrites[key]; ok {
		rc.IsProtected = true
		rc.ProtectedRoute = rc.Path
		rc.writeSpec = pwCfg.spec
		rc.RequireFormRender = pwCfg.requireFormRender
		rc.GraphQLMutationsOnly = pwCfg.graphqlMutationsOnly
		if eRoute, ok := s.entityRoutes[key]; ok {
			rc.EntityRoute = eRoute
		}
		return
	}
	for i := range s.protectedTemplates {
		tpl := &s.protectedTemplates[i]
		if tpl.method != rc.Method {
			continue
		}
		segs, ok := matchTemplatePath(tpl.segments, rc.Path, rc.RawPath)
		if !ok {
			continue
		}
		rc.IsProtected = true
		rc.ProtectedRoute = tpl.routeTemplate
		rc.writeSpec = tpl.pwCfg.spec
		rc.RequireFormRender = tpl.pwCfg.requireFormRender
		rc.GraphQLMutationsOnly = tpl.pwCfg.graphqlMutationsOnly
		rc.MatchedPathSegments = segs
		if s.entityGraph != nil && tpl.cfg.action != "" {
			rc.EntityRoute = &tpl.cfg
		}
		return
	}

	// 2. Non-protected tracked actions (exact, then template).
	if eRoute, ok := s.entityRoutes[key]; ok {
		rc.EntityRoute = eRoute
		if eRoute.extract != nil && eRoute.extract.needsBody {
			rc.TrackedActionNeedsBody = true
		}
		return
	}
	for i := range s.trackedTemplates {
		tpl := &s.trackedTemplates[i]
		if tpl.method != rc.Method {
			continue
		}
		segs, ok := matchTemplatePath(tpl.segments, rc.Path, rc.RawPath)
		if !ok {
			continue
		}
		rc.MatchedPathSegments = segs
		if tpl.cfg.action != "" {
			rc.EntityRoute = &tpl.cfg
			if tpl.cfg.extract != nil && tpl.cfg.extract.needsBody {
				rc.TrackedActionNeedsBody = true
			}
		}
		return
	}
}

// repeatedHeaderLines is RepeatedHeaderLinesFromHTTP for an Envoy header list.
func repeatedHeaderLines(hm *corev3.HeaderMap) map[string][]string {
	lines := map[string][]string{}
	for _, h := range hm.GetHeaders() {
		k := strings.ToLower(h.GetKey())
		if isMergedByAdapter(k) {
			continue
		}

		val := h.GetValue()
		if val == "" && len(h.GetRawValue()) > 0 {
			val = string(h.GetRawValue())
		}
		lines[k] = append(lines[k], val)
	}

	for k, vals := range lines {
		if len(vals) < 2 {
			delete(lines, k)
		}
	}
	if len(lines) == 0 {
		return nil
	}

	return lines
}
