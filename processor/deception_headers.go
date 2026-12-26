package processor

import (
	"cmp"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
)

const (
	maxDeceptionHeaders        = 16
	maxDeceptionHeaderNameLen  = 64
	maxDeceptionHeaderValueLen = 256
)

// DeceptionHeadersConfig configures origin-consistent response headers applied exclusively to
// synthetic deception responses (rc.DeceptionResponse == true) across both Envoy gRPC ext_proc
// and standalone HTTP proxy modes. Benign traffic, KYA-verified callers, OPTIONS preflights,
// CDN form-proof endpoints, and real upstream responses are never modified.
type DeceptionHeadersConfig struct {
	Headers         map[string]string `json:"headers,omitempty"`
	RequestIDHeader string            `json:"request_id_header,omitempty"`
}

type deceptionHeaderKV struct {
	key string
	val string
}

func isValidDeceptionHeaderName(s string) bool {
	if s == "" || len(s) > maxDeceptionHeaderNameLen {
		return false
	}
	c0 := s[0]
	if (c0 < 'a' || c0 > 'z') && (c0 < 'A' || c0 > 'Z') {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		isLower := c >= 'a' && c <= 'z'
		isUpper := c >= 'A' && c <= 'Z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isUpper && !isDigit && c != '-' {
			return false
		}
	}
	return true
}

func isValidDeceptionHeaderValue(v string) bool {
	if v == "" || len(v) > maxDeceptionHeaderValueLen || strings.TrimSpace(v) != v {
		return false
	}
	for i := range len(v) {
		b := v[i]
		if b < 0x20 || b > 0x7e {
			return false
		}
	}
	return true
}

func isForbiddenDeceptionHeader(lower string) bool {
	for _, pfx := range []string{
		"proxy-",
		"access-control-",
		"x-defense-",
		"x-decoy-",
		"x-chicane-",
		"x-kya-",
		"x-guard-",
		"x-envoy-",
	} {
		if strings.HasPrefix(lower, pfx) {
			return true
		}
	}
	switch lower {
	case "connection", "keep-alive", "te", "trailer", "transfer-encoding", "upgrade",
		"content-length", "content-type", "content-encoding", "content-disposition",
		"cache-control", "cdn-cache-control", "cloudflare-cdn-cache-control", "vercel-cdn-cache-control", "surrogate-control", "pragma", "expires", "vary", "age",
		"clear-site-data", "strict-transport-security", "refresh",
		"alt-svc", "nel", "report-to", "reporting-endpoints",
		"set-cookie", "location", "www-authenticate", "etag", "last-modified", "date", "allow",
		"server", "x-next-cursor", "x-robots-tag", "x-content-type-options", "host":
		return true
	default:
		return false
	}
}

func validateDeceptionHeadersConfig(cfg DeceptionHeadersConfig) error {
	if len(cfg.Headers) > maxDeceptionHeaders {
		return fmt.Errorf("deception_headers.headers count %d exceeds maximum of %d", len(cfg.Headers), maxDeceptionHeaders)
	}
	seen := make(map[string]string, len(cfg.Headers))
	for k, v := range cfg.Headers {
		if !isValidDeceptionHeaderName(k) {
			return fmt.Errorf("deception_headers.headers key %q must match ^[A-Za-z][A-Za-z0-9-]{0,63}$", k)
		}
		lower := strings.ToLower(k)
		if isForbiddenDeceptionHeader(lower) {
			return fmt.Errorf("deception_headers.headers key %q is forbidden (hop-by-hop, framing, caching, security-control, or internal prefix)", k)
		}
		if prev, dup := seen[lower]; dup {
			return fmt.Errorf("deception_headers.headers contains duplicate header %q (collides with %q)", k, prev)
		}
		seen[lower] = k
		if !isValidDeceptionHeaderValue(v) {
			return fmt.Errorf("deception_headers.headers[%q] must be a trimmed non-empty printable ASCII value up to %d bytes", k, maxDeceptionHeaderValueLen)
		}
	}
	if cfg.RequestIDHeader != "" {
		if !isValidDeceptionHeaderName(cfg.RequestIDHeader) {
			return fmt.Errorf("deception_headers.request_id_header %q must match ^[A-Za-z][A-Za-z0-9-]{0,63}$", cfg.RequestIDHeader)
		}
		lower := strings.ToLower(cfg.RequestIDHeader)
		if isForbiddenDeceptionHeader(lower) {
			return fmt.Errorf("deception_headers.request_id_header %q is forbidden (hop-by-hop, framing, caching, security-control, or internal prefix)", cfg.RequestIDHeader)
		}
		if prev, dup := seen[lower]; dup {
			return fmt.Errorf("deception_headers.request_id_header %q collides with deception_headers.headers[%q]", cfg.RequestIDHeader, prev)
		}
	}
	return nil
}

func compileDeceptionHeaders(cfg DeceptionHeadersConfig) ([]deceptionHeaderKV, string) {
	var out []deceptionHeaderKV
	if len(cfg.Headers) > 0 {
		out = make([]deceptionHeaderKV, 0, len(cfg.Headers))
		seen := make(map[string]struct{}, len(cfg.Headers))
		for k, v := range cfg.Headers {
			if !isValidDeceptionHeaderName(k) || !isValidDeceptionHeaderValue(v) {
				continue
			}
			lower := strings.ToLower(k)
			if isForbiddenDeceptionHeader(lower) {
				continue
			}
			if _, dup := seen[lower]; dup {
				continue
			}
			seen[lower] = struct{}{}
			out = append(out, deceptionHeaderKV{key: lower, val: v})
		}
		slices.SortFunc(out, func(a, b deceptionHeaderKV) int {
			return cmp.Compare(a.key, b.key)
		})
	}
	reqIDHdr := ""
	if cfg.RequestIDHeader != "" && isValidDeceptionHeaderName(cfg.RequestIDHeader) {
		lower := strings.ToLower(cfg.RequestIDHeader)
		if !isForbiddenDeceptionHeader(lower) {
			reqIDHdr = lower
		}
	}
	return out, reqIDHdr
}

func newUUIDv4() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand.Read on supported platforms never fails.
		panic(fmt.Errorf("crypto/rand.Read failed: %w", err))
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func (s *Server) ensurePersonaRequestID(rc *RequestContext) string {
	if rc != nil && rc.PersonaRequestID != "" {
		return rc.PersonaRequestID
	}
	id := newUUIDv4()
	if rc != nil {
		rc.PersonaRequestID = id
	}
	return id
}

func hasImmediateHeader(hdrs []*corev3.HeaderValueOption, lowerKey string) bool {
	for _, opt := range hdrs {
		h := opt.GetHeader()
		if h != nil && strings.EqualFold(h.GetKey(), lowerKey) {
			return true
		}
	}
	return false
}

// applyDeceptionHeaders decorates synthetic deception ImmediateResponses with configured
// origin-consistent headers and per-request correlation IDs (matching {{persona_request_id}}).
// It never overwrites headers already set on the response (preserving cache-control, content-type,
// www-authenticate, etc.) and is a no-op for non-deception, KYA-verified, monitor-bypassed, or
// OPTIONS responses.
func (s *Server) applyDeceptionHeaders(rc *RequestContext, resp *extprocv3.ProcessingResponse) {
	if s == nil || rc == nil || resp == nil {
		return
	}
	if !rc.DeceptionResponse || rc.KYAVerified || rc.MonitorBypassed || rc.IsScannerDeceptionExempt() {
		return
	}
	if cmp.Or(rc.RawMethod, rc.Method) == http.MethodOptions {
		return
	}
	// Seed tainted-IP JA4 tracking on every synthetic deception response so cookieless clients
	// that mutate their TLS stack after encountering a decoy/tarpit escalate on retry.
	s.recordTaintedIPJA4(rc)
	if len(s.deceptionHeaders) == 0 && s.deceptionRequestIDHeader == "" {
		return
	}
	imm := resp.GetImmediateResponse()
	if imm == nil {
		return
	}
	if imm.Headers == nil {
		imm.Headers = &extprocv3.HeaderMutation{}
	}
	for _, kv := range s.deceptionHeaders {
		if !hasImmediateHeader(imm.Headers.SetHeaders, kv.key) {
			imm.Headers.SetHeaders = append(imm.Headers.SetHeaders, headerOpt(kv.key, kv.val))
		}
	}
	if s.deceptionRequestIDHeader != "" && !hasImmediateHeader(imm.Headers.SetHeaders, s.deceptionRequestIDHeader) {
		imm.Headers.SetHeaders = append(imm.Headers.SetHeaders, headerOpt(s.deceptionRequestIDHeader, s.ensurePersonaRequestID(rc)))
	}
}

// yamlNonStrScalar wraps strings decoded from non-!!str YAML tags (e.g. !!binary or custom tags)
// so json.Marshal serializes them normally outside deception_headers while deception_headers
// strict-string validation rejects any effective header value that did not carry !!str.
type yamlNonStrScalar struct {
	val string
	tag string
}

func (s yamlNonStrScalar) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.val)
}

// validateDeceptionHeadersYAMLValue enforces strict string scalar types BEFORE json.Marshal so
// YAML timestamps (e.g. !!timestamp 2026-12-16) and non-string scalars are rejected instead of
// being coerced into JSON strings.
func validateDeceptionHeadersYAMLValue(raw any) error {
	dhMap, ok := raw.(map[string]any)
	if !ok {
		return errors.New("site policy deception_headers must be an object, not null")
	}
	if reqIDRaw, hasReqID := dhMap["request_id_header"]; hasReqID {
		reqID, isStr := reqIDRaw.(string)
		if !isStr || strings.TrimSpace(reqID) == "" {
			return errors.New("site policy deception_headers.request_id_header must be a non-empty string when specified")
		}
	}
	if hdrsRaw, hasHdrs := dhMap["headers"]; hasHdrs {
		hdrsMap, isMap := hdrsRaw.(map[string]any)
		if !isMap {
			return errors.New("site policy deception_headers.headers must be a map of strings")
		}
		for k, v := range hdrsMap {
			if _, isStr := v.(string); !isStr {
				return fmt.Errorf("site policy deception_headers.headers.%s must be a string", k)
			}
		}
	}
	return nil
}

func validateDeceptionHeadersRawJSON(raw []byte) error {
	if strings.TrimSpace(string(raw)) == "null" {
		return errors.New("site policy deception_headers must be an object, not null")
	}
	fields, err := validateExactKeys(raw, allowedDeceptionHeadersKeys, "site policy deception_headers")
	if err != nil {
		return err
	}
	for k, v := range fields {
		if strings.TrimSpace(string(v)) == "null" {
			return fmt.Errorf("site policy deception_headers.%s must not be null", k)
		}
	}
	if rawReqID, hasReqID := fields["request_id_header"]; hasReqID {
		var reqID string
		if err := json.Unmarshal(rawReqID, &reqID); err != nil {
			return fmt.Errorf("site policy deception_headers.request_id_header must be a string: %w", err)
		}
		if strings.TrimSpace(reqID) == "" {
			return errors.New("site policy deception_headers.request_id_header must not be empty when specified")
		}
	}
	if rawHeaders, hasHeaders := fields["headers"]; hasHeaders {
		var hdrMap map[string]*string
		if err := json.Unmarshal(rawHeaders, &hdrMap); err != nil {
			return fmt.Errorf("site policy deception_headers.headers must be a map of strings: %w", err)
		}
		for k, v := range hdrMap {
			if v == nil {
				return fmt.Errorf("site policy deception_headers.headers.%s must be a string, not null", k)
			}
		}
	}
	return nil
}
