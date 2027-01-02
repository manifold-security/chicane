package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/manifold-security/chicane/processor"
)

const defaultUpstreamTimeout = 55 * time.Second

const (
	// Match httputil.ReverseProxy's default response copy size.
	responseCopyBufferSize = 32 << 10
	maxIdleResponseBuffers = 16
)

// responseBufferPool caps idle scratch space at 512 KiB per handler. When all
// buffers are in use, another response can allocate its own without waiting.
type responseBufferPool chan []byte

func (p responseBufferPool) Get() []byte {
	select {
	case buf := <-p:
		return buf
	default:
		return make([]byte, responseCopyBufferSize)
	}
}

func (p responseBufferPool) Put(buf []byte) {
	// The buffer can contain private response data, including a previous chunk.
	clear(buf)
	select {
	case p <- buf:
	default:
	}
}

type evalContextKey struct{}

type evalState struct {
	srv             *processor.Server
	rc              *processor.RequestContext
	removeHeaders   []string
	headerMutations map[string]string
	dripFlush       *dripFlushState
	bodyLen         int64
	bodyCount       *countingBody
}

// requestBodyLen is the declared length, or the bytes forwarded so far when none was declared.
func (st evalState) requestBodyLen() int64 {
	if st.bodyCount != nil {
		return st.bodyCount.n.Load()
	}
	return st.bodyLen
}

type countingBody struct {
	io.ReadCloser
	n atomic.Int64
}

func (b *countingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.n.Add(int64(n))
	return n, err
}

type dripFlushState struct {
	active atomic.Bool
}

type stitchedReadCloser struct {
	io.Reader
	closer io.Closer
}

func (s *stitchedReadCloser) Close() error {
	if s.closer != nil {
		return s.closer.Close()
	}
	return nil
}

// serverTrailerScrubBody deletes any upstream Server trailer populated at EOF so a normalized
// proxy Server banner cannot be contradicted by an origin-injected trailer.
type serverTrailerScrubBody struct {
	io.ReadCloser
	resp *http.Response
}

func (b *serverTrailerScrubBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && b.resp != nil && b.resp.Trailer != nil {
		b.resp.Trailer.Del("Server")
	}
	return n, err
}

func (b *serverTrailerScrubBody) Close() error {
	if b.resp != nil && b.resp.Trailer != nil {
		b.resp.Trailer.Del("Server")
	}
	return b.ReadCloser.Close()
}

// serverHeaderResponseWriter normalizes the Server header on 1xx informational responses (e.g.
// 103 Early Hints) forwarded by httputil.ReverseProxy before ModifyResponse runs, and flushes
// each chunk immediately ONLY when ModifyResponse activates a bounded slow-drip replacement.
type serverHeaderResponseWriter struct {
	http.ResponseWriter
	serverHeader string
	dripFlush    *dripFlushState
}

func (w *serverHeaderResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *serverHeaderResponseWriter) WriteHeader(statusCode int) {
	if w.serverHeader != "" && statusCode >= 100 && statusCode < 200 {
		w.Header().Set("Server", w.serverHeader)
	}
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *serverHeaderResponseWriter) Write(p []byte) (int, error) {
	if w.dripFlush == nil || !w.dripFlush.active.Load() {
		return w.ResponseWriter.Write(p)
	}
	n, err := w.ResponseWriter.Write(p)
	if err != nil {
		return n, err
	}
	rc := http.NewResponseController(w.ResponseWriter)
	if flushErr := rc.Flush(); flushErr != nil && !errors.Is(flushErr, http.ErrNotSupported) {
		return n, flushErr
	}
	return n, nil
}

// requestBindingTransport guarantees resp.Request is populated even when a caller supplies
// a custom http.RoundTripper that omits Response.Request, so ModifyResponse always observes
// the outbound request context.
type requestBindingTransport struct {
	base http.RoundTripper
}

func (t requestBindingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if resp != nil && resp.Request == nil {
		resp.Request = req
	}
	return resp, err
}

// Options configures optional standalone reverse-proxy behavior.
type Options struct {
	// PreserveHost forwards the incoming client Host header to the upstream instead of rewriting
	// it to the upstream URL's host. Required when routing multiple policies to a virtual-hosted upstream.
	PreserveHost bool
	// TrustedProxy allows trusting inbound X-Forwarded-For, X-Forwarded-Proto, and
	// X-Envoy-External-Address headers from an upstream CDN/load balancer. When false (default),
	// client-supplied forwarding headers are stripped and peer identity is derived strictly from
	// r.RemoteAddr and r.TLS.
	TrustedProxy bool
	// UpstreamTimeout bounds the total upstream round-trip including response-body streaming so a
	// stalled origin cannot pin handler goroutines indefinitely. Defaults to 55s.
	UpstreamTimeout time.Duration
	// Transport optionally overrides the upstream HTTP RoundTripper (used in tests or custom TLS).
	Transport http.RoundTripper
	// ServerHeader optionally sets a uniform HTTP Server response header on both proxied upstream
	// responses and synthetic deception responses so scanners cannot partition real origin vs.
	// proxy-generated responses by Server banner presence or value.
	ServerHeader string
	// ObserveResponse, when set, sees each upstream response before the processor changes
	// it. It must not retain rc or resp, modify them, or read the body. reqLen is the
	// declared request body length or, without one, the number of bytes forwarded so far.
	ObserveResponse func(rc *processor.RequestContext, resp *http.Response, reqLen int64)
}

// Handler is a standalone HTTP reverse proxy that runs the full processor.Router security pipeline
// (KYA, CDN form proof, Token-Waster labyrinth, declarative canaries, shadow router, polymorphic
// watermarks, 422 cognitive probe, settlement staging, and async LLM evaluator) without Envoy.
type Handler struct {
	router          *processor.Router
	proxy           *httputil.ReverseProxy
	logger          *slog.Logger
	trustedProxy    bool
	upstreamTimeout time.Duration
	serverHeader    string
	observed        bool
}

// NewHandler constructs a standalone HTTP reverse-proxy Handler forwarding permitted traffic to an
// origin-only upstream URL (scheme + host only, no path prefix or query string).
func NewHandler(router *processor.Router, upstream *url.URL, logger *slog.Logger, opts ...Options) (*Handler, error) {
	if router == nil {
		return nil, errors.New("router is required")
	}
	if upstream == nil {
		return nil, errors.New("upstream URL is required")
	}
	if upstream.Scheme != "http" && upstream.Scheme != "https" {
		return nil, fmt.Errorf("upstream scheme %q must be http or https", upstream.Scheme)
	}
	if upstream.Host == "" {
		return nil, errors.New("upstream host is required")
	}
	if (upstream.Path != "" && upstream.Path != "/") || upstream.RawQuery != "" || upstream.Fragment != "" {
		return nil, fmt.Errorf("upstream URL %q must be origin-only without a path prefix, query, or fragment", upstream.Redacted())
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	var cfg Options
	if len(opts) > 0 {
		cfg = opts[0]
	}
	serverHeader := strings.TrimSpace(cfg.ServerHeader)
	if serverHeader != "" {
		if len(serverHeader) > 128 {
			return nil, fmt.Errorf("ServerHeader length %d exceeds maximum of 128", len(serverHeader))
		}
		for i := range len(serverHeader) {
			if b := serverHeader[i]; b < 0x20 || b > 0x7e {
				return nil, fmt.Errorf("ServerHeader %q must contain printable ASCII characters only", serverHeader)
			}
		}
	}
	if len(router.PolicyNames()) > 1 && !cfg.PreserveHost {
		return nil, errors.New("multi-policy standalone proxy requires PreserveHost=true so policy host selection stays bound to the upstream virtual host")
	}

	upstreamTimeout := cfg.UpstreamTimeout
	if upstreamTimeout <= 0 {
		upstreamTimeout = defaultUpstreamTimeout
	}

	transport := cfg.Transport
	if transport == nil {
		transport = &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   5 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          128,
			MaxIdleConnsPerHost:   64,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		}
	}

	target := url.URL{Scheme: upstream.Scheme, Host: upstream.Host}
	rp := &httputil.ReverseProxy{
		Transport:  requestBindingTransport{base: transport},
		BufferPool: make(responseBufferPool, maxIdleResponseBuffers),
		Rewrite: func(pr *httputil.ProxyRequest) {
			// A rule on "x-debug-token" does not match "x_debug_token", so the origin must not
			// get that spelling either. Rules still see it and can match it by its own name.
			dropped := append(dropFoldableNames(pr.Out.Header), dropFoldableNames(pr.Out.Trailer)...)
			if len(dropped) > 0 {
				// Names only: a value may be a credential.
				logger.Debug("standalone proxy dropped headers", "method", pr.In.Method, "path", pr.In.URL.Path, "names", dropped)
			}

			// httputil.ReverseProxy strips Forwarded / X-Forwarded-* from pr.Out before Rewrite.
			// When TrustedProxy is enabled, restore X-Forwarded-For before SetXForwarded() so
			// SetXForwarded() appends the immediate peer to the trusted chain, and restore
			// X-Forwarded-Proto / X-Forwarded-Host afterward since SetXForwarded() overwrites them
			// from the local TCP/TLS leg.
			if cfg.TrustedProxy {
				for _, hdr := range []string{"X-Forwarded-For", "X-Envoy-External-Address"} {
					if vals := pr.In.Header.Values(hdr); len(vals) > 0 {
						pr.Out.Header[hdr] = append([]string(nil), vals...)
					}
				}
			} else {
				for _, hdr := range []string{"X-Envoy-External-Address", "X-JA4", "X-TLS-JA4", "CloudFront-Viewer-JA4-Fingerprint", "CloudFront-Viewer-ASN"} {
					pr.Out.Header.Del(hdr)
					if pr.Out.Trailer != nil {
						pr.Out.Trailer.Del(hdr)
					}
				}
			}
			pr.SetURL(&target)
			pr.SetXForwarded()
			if cfg.TrustedProxy {
				for _, hdr := range []string{"X-Forwarded-Proto", "X-Forwarded-Host"} {
					if vals := pr.In.Header.Values(hdr); len(vals) > 0 {
						pr.Out.Header[hdr] = append([]string(nil), vals...)
					}
				}
			}
			if cfg.PreserveHost && pr.In.Host != "" {
				pr.Out.Host = pr.In.Host
			}
			// Apply processor-generated header removals and mutations AFTER ReverseProxy's
			// hop-by-hop stripping so client Connection headers cannot suppress trusted guard signals.
			if st, ok := pr.In.Context().Value(evalContextKey{}).(evalState); ok {
				for _, k := range st.removeHeaders {
					pr.Out.Header.Del(k)
					if pr.Out.Trailer != nil {
						pr.Out.Trailer.Del(k)
					}
				}
				for k, v := range st.headerMutations {
					pr.Out.Header.Set(k, v)
				}
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			if resp.Request != nil {
				if st, ok := resp.Request.Context().Value(evalContextKey{}).(evalState); ok && st.srv != nil && st.rc != nil {
					if cfg.ObserveResponse != nil {
						cfg.ObserveResponse(st.rc, resp, st.requestBodyLen())
					}
					if vals := resp.Header.Values(processor.MutationCommittedHeader); len(vals) > 0 {
						if slices.ContainsFunc(vals, processor.IsMutationStagedHeaderValue) {
							st.rc.UpstreamMutationStaged = true
						}
						if !st.srv.DebugHeadersEnabled() {
							resp.Header.Del(processor.MutationCommittedHeader)
						}
					}
					muts, imm := st.srv.EvaluateHTTPResponseWithHeadersContext(resp.Request.Context(), st.rc, resp.StatusCode, resp.Header)
					if imm != nil {
						if resp.Body != nil {
							_ = resp.Body.Close()
						}
						delay := imm.DeceptionDelay
						if dl, hasDL := resp.Request.Context().Deadline(); hasDL {
							// Leave headroom so pacing never pushes a near-deadline response into timeout.
							const writeHeadroom = 500 * time.Millisecond
							if rem := time.Until(dl) - writeHeadroom; rem <= 0 {
								delay = 0
							} else if delay > rem {
								delay = rem
							}
						}
						sessHash := ""
						if st.rc != nil {
							sessHash = st.rc.SessionHash
						}
						st.srv.WaitDeceptionDelayWithSession(resp.Request.Context(), sessHash, delay)
						resp.Header = make(http.Header, len(imm.Headers)+1)
						for k, v := range imm.Headers {
							if strings.EqualFold(k, "set-cookie") {
								resp.Header.Add("Set-Cookie", v)
								continue
							}
							resp.Header.Set(k, v)
						}
						if serverHeader != "" {
							resp.Header.Set("Server", serverHeader)
						}
						code := imm.StatusCode
						if code == 0 {
							code = http.StatusOK
						}
						resp.StatusCode = code
						resp.Status = fmt.Sprintf("%d %s", code, http.StatusText(code))
						resp.TransferEncoding = nil
						resp.Trailer = nil
						if resp.Request.Method == http.MethodHead {
							resp.Body = http.NoBody
							resp.ContentLength = -1
							resp.Header.Del("Content-Length")
							return nil
						}
						if imm.DripBytesPerSec > 0 && imm.DripMaxDuration > 0 && len(imm.Body) > 0 {
							rdr, active := st.srv.NewDrippedReader(resp.Request.Context(), imm.Body, imm.DripBytesPerSec, imm.DripMaxDuration)
							resp.Body = rdr
							if active && st.dripFlush != nil {
								st.dripFlush.active.Store(true)
							}
						} else {
							resp.Body = io.NopCloser(bytes.NewReader(imm.Body))
						}
						resp.ContentLength = int64(len(imm.Body))
						resp.Header.Set("Content-Length", strconv.Itoa(len(imm.Body)))
						return nil
					}
					// Strip reserved guard-owned response headers (X-Defense-* and X-Decoy-Plugin) on
					// upstream passthrough so origins can never spoof defense diagnostic/attestation headers.
					for k := range resp.Header {
						low := strings.ToLower(k)
						if low == "x-decoy-plugin" || (strings.HasPrefix(low, "x-defense-") && (!st.srv.DebugHeadersEnabled() || !strings.EqualFold(k, processor.MutationCommittedHeader))) {
							resp.Header.Del(k)
						}
					}
					for k, v := range muts {
						if resp.Header == nil {
							resp.Header = make(http.Header, len(muts)+1)
						}
						if strings.EqualFold(k, "link") {
							resp.Header.Add("Link", v)
							continue
						}
						for existingKey := range resp.Header {
							if strings.EqualFold(existingKey, k) {
								delete(resp.Header, existingKey)
							}
						}
						resp.Header.Set(k, v)
					}
					if err := st.srv.MaybeInjectHTMLBreadcrumbs(st.rc, resp); err != nil {
						return err
					}
					if serverHeader != "" {
						if resp.Header == nil {
							resp.Header = make(http.Header, 1)
						}
						resp.Header.Set("Server", serverHeader)
						if resp.Trailer != nil {
							resp.Trailer.Del("Server")
						}
						if resp.StatusCode != http.StatusSwitchingProtocols && resp.Body != nil && resp.Body != http.NoBody {
							resp.Body = &serverTrailerScrubBody{ReadCloser: resp.Body, resp: resp}
						}
					}
				}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, context.Canceled) {
				return
			}
			logger.Warn("standalone proxy upstream error", "method", r.Method, "path", r.URL.Path, "err", err)
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			if serverHeader != "" {
				w.Header().Set("Server", serverHeader)
			}
			if errors.Is(err, context.DeadlineExceeded) {
				w.WriteHeader(http.StatusGatewayTimeout)
				_, _ = w.Write([]byte(`{"error":"gateway_timeout","message":"Upstream response timed out."}`))
				return
			}
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"error":"bad_gateway","message":"Upstream service unavailable."}`))
		},
	}

	return &Handler{
		router:          router,
		proxy:           rp,
		logger:          logger,
		trustedProxy:    cfg.TrustedProxy,
		upstreamTimeout: upstreamTimeout,
		serverHeader:    serverHeader,
		observed:        cfg.ObserveResponse != nil,
	}, nil
}

// NewHoneypotHandler constructs a zero-upstream standalone HTTP Handler for routers whose
// policies all enable decoy_vhost. No upstream dialer or ReverseProxy is constructed, so
// requests can never be forwarded to an external backend.
func NewHoneypotHandler(router *processor.Router, logger *slog.Logger, opts ...Options) (*Handler, error) {
	if router == nil {
		return nil, errors.New("router is required")
	}
	if !router.AllDecoyVHosts() {
		return nil, errors.New("honeypot handler requires decoy_vhost.enabled: true on every loaded policy")
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	var cfg Options
	if len(opts) > 0 {
		cfg = opts[0]
	}
	serverHeader := strings.TrimSpace(cfg.ServerHeader)
	if serverHeader != "" {
		if len(serverHeader) > 128 {
			return nil, fmt.Errorf("ServerHeader length %d exceeds maximum of 128", len(serverHeader))
		}
		for i := range len(serverHeader) {
			if b := serverHeader[i]; b < 0x20 || b > 0x7e {
				return nil, fmt.Errorf("ServerHeader %q must contain printable ASCII characters only", serverHeader)
			}
		}
	}
	return &Handler{
		router:       router,
		logger:       logger,
		trustedProxy: cfg.TrustedProxy,
		serverHeader: serverHeader,
	}, nil
}

// ServeHTTP evaluates incoming requests through the policy pipeline and either serves a synthetic
// immediate response (decoy, labyrinth, 422 probe, shadow CRUD, CDN form proof, 413) or forwards to upstream.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	wireInfo := popWireHeaderInfo(r)
	defer rearmWireHeaderConn(r)
	peekSrv := h.router.PeekServer(r.Host)
	hdrs := normalizeRequestHeaders(r, h.trustedProxy)
	dupOriginVerify := false
	var candidateCFJA4 string
	var candidateCFASN string
	if ovHdr := peekSrv.OriginVerifyHeader(); ovHdr != "" {
		dupOriginVerify = hasDuplicateHeader(r.Header, ovHdr)
		// Pass CloudFront-Viewer-JA4-Fingerprint and CloudFront-Viewer-ASN out-of-band when
		// PROXY_TRUSTED_PROXY=false so processor stages use them ONLY after constant-time origin
		// verification passes, without exposing unverified client headers to CEL rules or upstream.
		if !h.trustedProxy {
			if vals := r.Header.Values("CloudFront-Viewer-JA4-Fingerprint"); len(vals) > 0 {
				candidateCFJA4 = vals[len(vals)-1]
			}
			if vals := r.Header.Values("CloudFront-Viewer-ASN"); len(vals) > 0 {
				candidateCFASN = vals[len(vals)-1]
			}
		}
	}
	rawPath := r.URL.RequestURI()
	endOfStream := r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0

	synthJWTCands, synthJWTOverflow := processor.ExtractSyntheticAuthHeaderCandidatesFromHTTP(r.Header)
	dupShadowHdrs, connShadowHdrs := peekSrv.ExtractShadowHeaderParityFromHTTP(r.Header)
	verifiedClientIP := resolveVerifiedProxyClientIP(r, h.trustedProxy, peekSrv.TrustedXFFHops())
	srv, rc, hdrDec := h.router.EvaluateHTTPHeadersWithOptions(r.Host, r.Method, rawPath, hdrs, endOfStream, processor.HTTPRequestOptions{
		Context:                     r.Context(),
		VerifiedClientIP:            verifiedClientIP,
		VerifiedClientIPSet:         true,
		DuplicateUserAgent:          hasDuplicateHeader(r.Header, "user-agent"),
		DuplicateOriginVerify:       dupOriginVerify,
		DuplicateHeaders:            dupShadowHdrs,
		ConnectionHeaders:           connShadowHdrs,
		RepeatedHeaderLines:         repeatedHeaderLines(r, h.trustedProxy),
		CloudFrontJA4:               candidateCFJA4,
		CloudFrontASN:               candidateCFASN,
		SyntheticAuthHeaderValues:   synthJWTCands,
		SyntheticAuthHeaderOverflow: synthJWTOverflow,
		WireHeaderFP:                wireInfo.Fingerprint,
		WireUAMismatch:              wireInfo.UAMismatch,
		ExpectUpstreamResponse:      true,
	})
	defer srv.ReleaseStreamInflight(rc)
	if hdrDec.Action == processor.HTTPActionImmediate && hdrDec.Immediate != nil {
		// Close HTTP/1 connections when responding at the header phase with an unread request body
		// (e.g. headers_only multipart scan upload shadowing) so Go's server flushes immediately
		// without draining a stalled or multi-MiB upload body.
		h.writeImmediate(r.Context(), srv, rc, w, hdrDec.Immediate, !endOfStream)
		return
	}
	var removeHdrs []string
	var headerMuts map[string]string
	if len(hdrDec.RemoveHeaders) > 0 {
		removeHdrs = append(removeHdrs, hdrDec.RemoveHeaders...)
	}
	if len(hdrDec.HeaderMutation) > 0 {
		headerMuts = maps.Clone(hdrDec.HeaderMutation)
	}

	if hdrDec.BufferBody && r.Body != nil {
		origBody := r.Body
		limited := io.LimitReader(origBody, int64(processor.MaxInspectBodyBytes)+1)
		buf, err := io.ReadAll(limited)
		if err != nil {
			h.logger.Warn("standalone proxy failed reading request body", "method", r.Method, "path", r.URL.Path, "err", err)
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			if h.serverHeader != "" {
				w.Header().Set("Server", h.serverHeader)
			}
			w.Header().Set("Connection", "close")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"bad_request","message":"Failed to read request body."}`))
			return
		}
		oversized := len(buf) > processor.MaxInspectBodyBytes
		var inspectBuf []byte
		if !oversized {
			inspectBuf = buf
		}
		bodyDec := srv.EvaluateHTTPBody(rc, inspectBuf, oversized)
		switch bodyDec.Action {
		case processor.HTTPActionImmediate:
			// For oversized unread bodies, avoid calling origBody.Close() synchronously (which can
			// drain a stalled HTTP/1 upload); close the connection and let the server tear it down.
			if !oversized {
				_ = origBody.Close()
			}
			if bodyDec.Immediate != nil {
				h.writeImmediate(r.Context(), srv, rc, w, bodyDec.Immediate, oversized)
			}
			return
		case processor.HTTPActionMutateBody:
			_ = origBody.Close()
			r.Body = io.NopCloser(bytes.NewReader(bodyDec.MutatedBody))
			r.ContentLength = int64(len(bodyDec.MutatedBody))
			r.TransferEncoding = nil
		default:
			if oversized {
				r.Body = &stitchedReadCloser{
					Reader: io.MultiReader(bytes.NewReader(buf), origBody),
					closer: origBody,
				}
			} else {
				_ = origBody.Close()
				r.Body = io.NopCloser(bytes.NewReader(buf))
				if len(r.Trailer) > 0 {
					// Preserve chunked framing so Go's HTTP/1 transport forwards request trailers intact.
					r.ContentLength = -1
				} else {
					r.ContentLength = int64(len(buf))
					r.TransferEncoding = nil
				}
			}
		}
		if len(bodyDec.HeaderMutation) > 0 {
			if headerMuts == nil {
				headerMuts = make(map[string]string, len(bodyDec.HeaderMutation))
			}
			maps.Copy(headerMuts, bodyDec.HeaderMutation)
		}
	}

	if h.proxy == nil {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if h.serverHeader != "" {
			w.Header().Set("Server", h.serverHeader)
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("not found\n"))
		return
	}

	upCtx, cancel := context.WithTimeout(r.Context(), h.upstreamTimeout)
	defer cancel()
	dripState := &dripFlushState{}
	st := evalState{
		srv:             srv,
		rc:              rc,
		removeHeaders:   removeHdrs,
		headerMutations: headerMuts,
		dripFlush:       dripState,
		bodyLen:         r.ContentLength,
	}
	if h.observed && r.ContentLength < 0 && r.Body != nil && r.Body != http.NoBody {
		st.bodyCount = &countingBody{ReadCloser: r.Body}
		r.Body = st.bodyCount
	}
	reqWithEval := r.WithContext(context.WithValue(upCtx, evalContextKey{}, st))
	outW := &serverHeaderResponseWriter{
		ResponseWriter: w,
		serverHeader:   h.serverHeader,
		dripFlush:      dripState,
	}
	h.proxy.ServeHTTP(outW, reqWithEval)
}

func (h *Handler) writeImmediate(ctx context.Context, srv *processor.Server, reqCtx *processor.RequestContext, w http.ResponseWriter, imm *processor.HTTPImmediate, closeConn bool) {
	if srv != nil && imm.TimeoutProbeDelay > 0 && !closeConn {
		const timeoutProbeWriteHeadroom = 5 * time.Second
		rc := http.NewResponseController(w)
		if err := rc.SetWriteDeadline(time.Now().Add(imm.TimeoutProbeDelay + timeoutProbeWriteHeadroom)); err != nil && !errors.Is(err, http.ErrNotSupported) {
			h.logger.Debug("standalone proxy set timeout probe write deadline failed", "err", err)
		}
		srv.WaitTimeoutProbeDelay(ctx, imm.TimeoutProbeDelay)
	} else if srv != nil && imm.DeceptionDelay > 0 {
		totalWait := imm.DeceptionDelay + imm.DripMaxDuration
		const defaultWriteBudget = 60 * time.Second
		const delayWriteHeadroom = 5 * time.Second
		if totalWait+delayWriteHeadroom > defaultWriteBudget {
			rc := http.NewResponseController(w)
			if err := rc.SetWriteDeadline(time.Now().Add(totalWait + delayWriteHeadroom)); err != nil && !errors.Is(err, http.ErrNotSupported) {
				h.logger.Debug("standalone proxy set deception delay write deadline failed", "err", err)
			}
		}
		sessHash := ""
		if reqCtx != nil {
			sessHash = reqCtx.SessionHash
		}
		srv.WaitDeceptionDelayWithSession(ctx, sessHash, imm.DeceptionDelay)
	}
	if closeConn {
		w.Header().Set("Connection", "close")
	}
	for k, v := range imm.Headers {
		if strings.EqualFold(k, "set-cookie") {
			w.Header().Add("Set-Cookie", v)
			continue
		}
		w.Header().Set(k, v)
	}
	if h.serverHeader != "" {
		w.Header().Set("Server", h.serverHeader)
	}
	if len(imm.Body) > 0 && w.Header().Get("Content-Length") == "" {
		w.Header().Set("Content-Length", strconv.Itoa(len(imm.Body)))
	}
	code := imm.StatusCode
	if code == 0 {
		code = http.StatusOK
	}
	w.WriteHeader(code)
	if len(imm.Body) > 0 {
		var writeErr error
		if srv != nil && imm.DripBytesPerSec > 0 && imm.DripMaxDuration > 0 {
			writeErr = srv.WriteDrippedBody(ctx, w, imm.Body, imm.DripBytesPerSec, imm.DripMaxDuration)
		} else {
			_, writeErr = w.Write(imm.Body)
		}
		if writeErr != nil {
			h.logger.Debug("standalone proxy write immediate response failed", "err", writeErr)
		}
	}
}

func hasDuplicateHeader(h http.Header, lowerKey string) bool {
	count := 0
	for k, vals := range h {
		if strings.EqualFold(k, lowerKey) {
			count += len(vals)
			if count > 1 {
				return true
			}
		}
	}
	return false
}

// normalizeRequestHeaders matches Envoy headerMap semantics in internal/processor/grpc_adapter.go:
// joins Cookie with "; " and X-Forwarded-For with ", ", drops any duplicate x-kya-* header to
// prevent smuggling differentials, and uses last-value-wins for all other headers.
func resolveVerifiedProxyClientIP(r *http.Request, trustedProxy bool, trustedXFFHops int) string {
	if r == nil {
		return ""
	}
	if !trustedProxy {
		if r.RemoteAddr == "" {
			return ""
		}
		rawPeer := strings.TrimSpace(r.RemoteAddr)
		if host, _, err := net.SplitHostPort(rawPeer); err == nil && host != "" {
			rawPeer = host
		}
		if addr, err := netip.ParseAddr(rawPeer); err == nil {
			return addr.WithZone("").Unmap().String()
		}
		return rawPeer
	}
	// In TrustedProxy mode, require an explicit validated client-address header from the trusted
	// fronting proxy; never substitute r.RemoteAddr (the fronting proxy's own socket IP) or downgrade
	// across headers when trusted_xff_hops > 0 fails strict chain validation.
	if trustedXFFHops > 0 {
		vals := r.Header.Values("X-Forwarded-For")
		if len(vals) == 0 {
			return ""
		}
		ip, err := extractStrictRightmostXFF(strings.Join(vals, ", "), trustedXFFHops)
		if err != nil {
			return ""
		}
		return ip
	}
	extAddr, err := singleMetadataHeader(r, "X-Envoy-External-Address")
	if err != nil || extAddr == "" {
		return ""
	}
	ip, err := parseStrictIP(extAddr)
	if err != nil {
		return ""
	}
	return ip
}

// isPlainHeaderName reports whether name holds only letters, digits and "-". An origin may
// fold any other character into "-": PHP, WSGI and Rack read X_Debug_Token as
// X-Debug-Token, and PHP reads X.Debug.Token that way too.
func isPlainHeaderName(name string) bool {
	for i := range len(name) {
		c := name[i]
		isPlain := c == '-' || ('0' <= c && c <= '9') || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
		if !isPlain {
			return false
		}
	}

	return true
}

// dropFoldableNames deletes the headers an origin may read under another name, and returns
// their names, sorted. NGINX drops the same names by default.
func dropFoldableNames(hdrs http.Header) []string {
	var dropped []string
	for name := range hdrs {
		if !isPlainHeaderName(name) {
			delete(hdrs, name)
			dropped = append(dropped, name)
		}
	}
	slices.Sort(dropped)

	return dropped
}

// isProxyMetadataHeader reports headers only a trusted fronting proxy may set (client address, scheme, TLS fingerprint, viewer ASN).
func isProxyMetadataHeader(lowerKey string) bool {
	switch lowerKey {
	case "x-forwarded-for", "x-forwarded-proto", "x-envoy-external-address", "x-ja4", "x-tls-ja4", "cloudfront-viewer-ja4-fingerprint", "cloudfront-viewer-asn":
		return true
	}

	return false
}

// repeatedHeaderLines returns the repeated headers whose every line rules may read.
// Without a trusted fronting proxy, proxy metadata is derived from the connection,
// so the client's own copies stay hidden however many times they are sent.
func repeatedHeaderLines(r *http.Request, trustedProxy bool) map[string][]string {
	repeated := processor.RepeatedHeaderLinesFromHTTP(r.Header)
	if trustedProxy {
		return repeated
	}

	for name := range repeated {
		if isProxyMetadataHeader(name) {
			delete(repeated, name)
		}
	}

	return repeated
}

func normalizeRequestHeaders(r *http.Request, trustedProxy bool) map[string]string {
	return normalizeRequestHeadersCore(r, trustedProxy, false)
}

func normalizeRequestHeadersCore(r *http.Request, trustedProxy, forwardAuth bool) map[string]string {
	out := make(map[string]string, len(r.Header)+4)
	for k, vals := range r.Header {
		if len(vals) == 0 {
			continue
		}
		lk := strings.ToLower(k)
		if !trustedProxy && isProxyMetadataHeader(lk) {
			continue
		}
		switch {
		case lk == "cookie":
			out[lk] = strings.Join(vals, "; ")
		case lk == "x-forwarded-for", lk == "accept":
			out[lk] = strings.Join(vals, ", ")
		case strings.HasPrefix(lk, "x-kya-"), lk == processor.MonitorTokenHeader, lk == processor.ScannerTokenHeader:
			if len(vals) > 1 {
				// Reject duplicate KYA / monitor auth headers identically to Envoy ext_proc headerMap.
				continue
			}
			out[lk] = vals[0]
		default:
			out[lk] = vals[len(vals)-1]
		}
	}
	// In ForwardAuth mode, host, scheme, and peer IP belong to the auth subrequest rather than
	// the original client connection, so leave them to the ForwardAuth adapter's strict metadata
	// extraction instead of inferring them from r.Host / r.TLS / r.RemoteAddr.
	if forwardAuth {
		delete(out, "host")
		delete(out, ":authority")
		return out
	}
	if r.Host != "" {
		out["host"] = r.Host
		out[":authority"] = r.Host
	}
	if _, ok := out["x-forwarded-proto"]; !ok {
		if r.TLS != nil {
			out["x-forwarded-proto"] = "https"
		} else {
			out["x-forwarded-proto"] = "http"
		}
	}
	if _, ok := out["x-envoy-external-address"]; !ok && r.RemoteAddr != "" {
		rawHost := strings.TrimSpace(r.RemoteAddr)
		if host, _, err := net.SplitHostPort(rawHost); err == nil && host != "" {
			rawHost = host
		}
		if addr, err := netip.ParseAddr(rawHost); err == nil {
			out["x-envoy-external-address"] = addr.WithZone("").Unmap().String()
		} else {
			out["x-envoy-external-address"] = rawHost
		}
	}
	return out
}
