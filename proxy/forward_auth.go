package proxy

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/manifold-security/chicane/processor"
)

const (
	defaultForwardAuthBlockStatus = http.StatusForbidden
	maxForwardAuthMethodLen       = 32
	maxForwardAuthHostLen         = 255
	maxForwardAuthURILen          = 8192
)

// ForwardAuthOptions configures the universal ForwardAuth adapter for NGINX auth_request,
// Traefik ForwardAuth, Caddy forward_auth, and HAProxy.
type ForwardAuthOptions struct {
	// BlockStatus is returned whenever a policy intercepts a request (decoy, labyrinth, or
	// decision block) so fronting proxies never misinterpret a 2xx synthetic response as "allow".
	// Must be in [400, 499]; defaults to 403 Forbidden.
	//
	// Note for NGINX `auth_request`: NGINX only treats 2xx as allow and 401/403 as client denial;
	// any other status (including 400 from misconfigured proxy metadata or 429) causes NGINX to
	// return 500 Internal Server Error. Keep BlockStatus at 403 (or 401) for NGINX deployments.
	BlockStatus int
	// TrustedXFFHops is the number of trusted downstream proxy hops appended to the right side of
	// X-Forwarded-For before the real client IP (0 = direct client -> fronting proxy; 1 = CDN ->
	// fronting proxy). When > 0, X-Forwarded-For is strictly required to contain at least
	// TrustedXFFHops+1 valid right-hand IP entries (short or malformed chains are rejected with 400).
	// ForwardAuth never falls back to the fronting proxy's socket IP.
	TrustedXFFHops int
}

// ForwardAuthHandler adapts processor.Router to standard HTTP ForwardAuth
// subrequests (NGINX auth_request, Traefik ForwardAuth, Caddy forward_auth, HAProxy).
//
// Security and ingress contract:
//   - Bind ForwardAuth exclusively to loopback (default 127.0.0.1:8082) or an explicit private
//     network reachable only by the fronting reverse proxy.
//   - The fronting reverse proxy MUST overwrite or strip EVERY trusted metadata header and its
//     fallback aliases on incoming client requests before sending the subrequest:
//     X-Forwarded-Method, X-Original-Method, X-Forwarded-Uri, X-Original-URI, X-Original-Url,
//     X-Forwarded-Host, X-Original-Host, X-Forwarded-Proto, X-Forwarded-For, X-Real-IP,
//     X-Envoy-External-Address, X-JA4, X-TLS-JA4, CloudFront-Viewer-JA4-Fingerprint,
//     CloudFront-Viewer-ASN.
type ForwardAuthHandler struct {
	router         *processor.Router
	logger         *slog.Logger
	blockStatus    int
	trustedXFFHops int
}

// NewForwardAuthHandler creates a ForwardAuth HTTP handler backed by *processor.Router.
func NewForwardAuthHandler(router *processor.Router, logger *slog.Logger, opts ...ForwardAuthOptions) (*ForwardAuthHandler, error) {
	if router == nil {
		return nil, errors.New("router is required")
	}
	if err := router.ValidateForwardAuthCompatibility(); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	blockStatus := defaultForwardAuthBlockStatus
	trustedHops := 0
	if len(opts) > 0 {
		o := opts[0]
		if o.BlockStatus != 0 {
			if o.BlockStatus < 400 || o.BlockStatus > 499 {
				return nil, errors.New("forward-auth block status must be a 4xx HTTP status code")
			}
			blockStatus = o.BlockStatus
		}
		if o.TrustedXFFHops < 0 {
			return nil, errors.New("forward-auth trusted XFF hops must be non-negative")
		}
		trustedHops = o.TrustedXFFHops
	}
	return &ForwardAuthHandler{
		router:         router,
		logger:         logger,
		blockStatus:    blockStatus,
		trustedXFFHops: trustedHops,
	}, nil
}

// singleMetadataHeader reads a singleton header across its accepted aliases, rejecting duplicate
// header lines or conflicting alias values so routing and CEL headers never diverge.
func singleMetadataHeader(r *http.Request, names ...string) (string, error) {
	var found string
	var foundSet bool
	for _, name := range names {
		vals := r.Header.Values(name)
		if len(vals) == 0 {
			continue
		}
		if len(vals) > 1 {
			return "", fmt.Errorf("duplicate %s header values are not allowed", name)
		}
		v := strings.TrimSpace(vals[0])
		if v == "" {
			continue
		}
		if foundSet && v != found {
			return "", fmt.Errorf("conflicting forwarded metadata values across %v", names)
		}
		found = v
		foundSet = true
	}
	return found, nil
}

func isHTTPMethodToken(s string) bool {
	if len(s) == 0 || len(s) > maxForwardAuthMethodLen {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		default:
			return false
		}
	}
	return true
}

func extractForwardAuthMethod(r *http.Request) (string, error) {
	raw, err := singleMetadataHeader(r, "X-Forwarded-Method", "X-Original-Method")
	if err != nil {
		return "", err
	}
	if raw == "" {
		return "", errors.New("missing X-Forwarded-Method or X-Original-Method header")
	}
	if !isHTTPMethodToken(raw) {
		return "", fmt.Errorf("invalid forwarded HTTP method %q", raw)
	}
	return strings.ToUpper(raw), nil
}

func extractForwardAuthHost(r *http.Request) (string, error) {
	raw, err := singleMetadataHeader(r, "X-Forwarded-Host", "X-Original-Host")
	if err != nil {
		return "", err
	}
	if raw == "" {
		return "", errors.New("missing X-Forwarded-Host or X-Original-Host header")
	}
	if len(raw) > maxForwardAuthHostLen {
		return "", errors.New("forwarded host exceeds maximum length")
	}
	for i := range len(raw) {
		c := raw[i]
		if c <= 0x20 || c == 0x7f || c == '/' || c == '\\' || c == '?' || c == '#' || c == '@' || c == ',' {
			return "", errors.New("forwarded host contains invalid characters")
		}
	}
	return raw, nil
}

func extractForwardAuthURI(r *http.Request) (string, error) {
	raw, err := singleMetadataHeader(r, "X-Forwarded-Uri", "X-Original-URI", "X-Original-Url")
	if err != nil {
		return "", err
	}
	if raw == "" {
		return "", errors.New("missing X-Forwarded-Uri, X-Original-URI, or X-Original-Url header")
	}
	if len(raw) > maxForwardAuthURILen {
		return "", errors.New("forwarded URI exceeds maximum length")
	}
	for i := range len(raw) {
		c := raw[i]
		if c <= 0x20 || c == 0x7f {
			return "", errors.New("forwarded URI contains whitespace or control characters")
		}
	}
	if strings.HasPrefix(raw, "/") {
		return raw, nil
	}
	u, err := url.Parse(raw)
	if err == nil && u.Host != "" && (strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "https")) {
		return u.RequestURI(), nil
	}
	return "", errors.New("forwarded URI must be an origin-form path or absolute HTTP(S) URL")
}

func parseStrictIP(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("empty IP address")
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return "", fmt.Errorf("invalid IP address %q", s)
	}
	return addr.Unmap().String(), nil
}

// extractStrictRightmostXFF validates every one of the rightmost trustedHops+1 comma-separated
// entries in X-Forwarded-For so short or malformed right-hand chains are explicitly rejected.
func extractStrictRightmostXFF(xff string, trustedHops int) (string, error) {
	if strings.TrimSpace(xff) == "" {
		return "", errors.New("missing X-Forwarded-For header")
	}
	parts := strings.Split(xff, ",")
	need := trustedHops + 1
	if len(parts) < need {
		return "", fmt.Errorf("X-Forwarded-For has %d entries; requires at least %d for trusted_xff_hops=%d", len(parts), need, trustedHops)
	}
	var target string
	for step := range need {
		idx := len(parts) - 1 - step
		ip, err := parseStrictIP(parts[idx])
		if err != nil {
			return "", fmt.Errorf("X-Forwarded-For right-hand entry %d: %w", step, err)
		}
		if step == trustedHops {
			target = ip
		}
	}
	return target, nil
}

// extractForwardAuthClientIP resolves the client IP using ForwardAuth's own proxy/hop trust
// policy and never falls back to r.RemoteAddr (which is the fronting proxy's socket IP).
func extractForwardAuthClientIP(r *http.Request, hdrs map[string]string, trustedXFFHops int) (string, error) {
	if trustedXFFHops > 0 {
		// Strictly require a valid XFF chain with at least trustedXFFHops+1 right-hand IP entries;
		// never silently downgrade to another header or empty identity.
		return extractStrictRightmostXFF(hdrs["x-forwarded-for"], trustedXFFHops)
	}
	if extAddr, err := singleMetadataHeader(r, "X-Envoy-External-Address"); err != nil {
		return "", err
	} else if extAddr != "" {
		return parseStrictIP(extAddr)
	}
	if xff := hdrs["x-forwarded-for"]; strings.TrimSpace(xff) != "" {
		return extractStrictRightmostXFF(xff, 0)
	}
	if realIP, err := singleMetadataHeader(r, "X-Real-IP"); err != nil {
		return "", err
	} else if realIP != "" {
		return parseStrictIP(realIP)
	}
	return "", errors.New("missing forwarded client IP header (X-Envoy-External-Address, X-Forwarded-For, or X-Real-IP)")
}

func writeForwardAuthBadRequest(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Chicane-Decision", "invalid_request")
	w.WriteHeader(http.StatusBadRequest)
	_, _ = fmt.Fprintf(w, `{"error":"invalid_forward_auth_request","message":%q}`, msg)
}

// ServeHTTP evaluates the forwarded request headers against the active policy pipeline:
//   - 200 OK: allow reverse proxy to forward to upstream (with any HeaderMutation copied onto response).
//   - 400 Bad Request: missing, duplicate, or malformed forwarded host/method/URI/client-IP metadata
//     (note: NGINX auth_request turns 400 into 500 to alert operators of proxy misconfiguration).
//   - BlockStatus (default 403): deny upstream forwarding on any intercepted request.
func (h *ForwardAuthHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")

	host, err := extractForwardAuthHost(r)
	if err != nil {
		h.logger.Debug("forward-auth rejected request with invalid host metadata")
		writeForwardAuthBadRequest(w, "Missing or invalid forwarded host.")
		return
	}
	method, err := extractForwardAuthMethod(r)
	if err != nil {
		h.logger.Debug("forward-auth rejected request with invalid method metadata")
		writeForwardAuthBadRequest(w, "Missing or invalid forwarded HTTP method.")
		return
	}
	rawURI, err := extractForwardAuthURI(r)
	if err != nil {
		h.logger.Debug("forward-auth rejected request with invalid URI metadata")
		writeForwardAuthBadRequest(w, "Missing or invalid forwarded request URI.")
		return
	}

	hdrs := normalizeRequestHeadersCore(r, true, true)
	// Align canonical metadata headers with the exact validated values used for routing & CEL.
	hdrs["host"] = host
	hdrs[":authority"] = host
	hdrs["x-forwarded-host"] = host
	hdrs["x-forwarded-method"] = method
	hdrs["x-forwarded-uri"] = rawURI

	clientIP, err := extractForwardAuthClientIP(r, hdrs, h.trustedXFFHops)
	if err != nil {
		h.logger.Debug("forward-auth rejected request with invalid client IP metadata")
		writeForwardAuthBadRequest(w, "Missing or invalid forwarded client IP metadata.")
		return
	}

	peekSrv := h.router.PeekServer(host)
	dupOriginVerify := false
	if ovHdr := peekSrv.OriginVerifyHeader(); ovHdr != "" {
		dupOriginVerify = hasDuplicateHeader(r.Header, ovHdr)
	}
	synthJWTCands, synthJWTOverflow := processor.ExtractSyntheticAuthHeaderCandidatesFromHTTP(r.Header)
	dupShadowHdrs, connShadowHdrs := peekSrv.ExtractShadowHeaderParityFromHTTP(r.Header)
	_, _, dec := h.router.EvaluateHTTPHeadersWithOptions(host, method, rawURI, hdrs, true, processor.HTTPRequestOptions{
		Context:             r.Context(),
		ClientIP:            clientIP,
		ClientIPResolved:    true,
		VerifiedClientIP:    clientIP,
		VerifiedClientIPSet: true,
		// ForwardAuth subrequests from HTTP/1 fronting proxies (e.g. Traefik) can collapse
		// duplicate client User-Agent headers down to one value, so never suppress elevated logs here.
		DuplicateUserAgent:          true,
		DuplicateOriginVerify:       dupOriginVerify,
		DuplicateHeaders:            dupShadowHdrs,
		ConnectionHeaders:           connShadowHdrs,
		RepeatedHeaderLines:         processor.RepeatedHeaderLinesFromHTTP(r.Header),
		SyntheticAuthHeaderValues:   synthJWTCands,
		SyntheticAuthHeaderOverflow: synthJWTOverflow,
		TrustedOriginalURLMetadata:  true,
	})

	if dec.Action == processor.HTTPActionImmediate && dec.Immediate != nil {
		// Never return 2xx on a matched decoy, labyrinth, or shadow response in ForwardAuth mode,
		// and map all denials to BlockStatus (default 403) for direct NGINX/Traefik/Caddy compatibility.
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("X-Chicane-Decision", "blocked")
		w.WriteHeader(h.blockStatus)
		_, _ = w.Write([]byte(`{"error":"request_blocked","message":"Request intercepted by security policy."}`))
		return
	}

	for k, v := range dec.HeaderMutation {
		w.Header().Set(k, v)
	}
	w.Header().Set("X-Chicane-Decision", "allow")
	w.WriteHeader(http.StatusOK)
}
