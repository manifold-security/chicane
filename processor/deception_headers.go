package processor

import (
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
)

const (
	maxDeceptionHeaders        = 16
	maxDeceptionHeaderNameLen  = 64
	maxDeceptionHeaderValueLen = 256
	maxMirroredCSPValueLen     = 1024
	originMirrorMaxSamples     = 32
	originMirrorMaxHosts       = 32
)

// DeceptionHeadersConfig configures origin-consistent response headers applied exclusively to
// synthetic deception responses (rc.DeceptionResponse == true) across both Envoy gRPC ext_proc
// and standalone HTTP proxy modes. Benign traffic, KYA-verified callers, OPTIONS preflights,
// CDN form-proof endpoints, and real upstream responses are never modified.
type DeceptionHeadersConfig struct {
	Headers                 map[string]string `json:"headers,omitempty"`
	RequestIDHeader         string            `json:"request_id_header,omitempty"`
	ServerHeader            string            `json:"server_header,omitempty"`
	MirrorOrigin            bool              `json:"mirror_origin,omitempty"`
	SyntheticFileValidators bool              `json:"synthetic_file_validators,omitempty"`
}

type deceptionHeaderKV struct {
	key string
	val string
}

var (
	// mirrorableOriginStaticHeaders is the strict allowlist of non-PII, non-session,
	// non-cache-breaking upstream response headers that may be passively mirrored onto
	// synthetic deception responses when deception_headers.mirror_origin is enabled.
	mirrorableOriginStaticHeaders = []string{
		"server",
		"x-powered-by",
		"content-security-policy",
		"referrer-policy",
		"permissions-policy",
		"x-frame-options",
		"cross-origin-opener-policy",
		"cross-origin-resource-policy",
	}
	mirrorableOriginRequestIDHeaders = []string{
		"x-request-id",
		"x-correlation-id",
		"x-trace-id",
	}
)

type mirroredOriginSnapshot struct {
	headers         []deceptionHeaderKV
	requestIDHeader string
}

// originHeaderMirror passively observes recurring safe origin identity headers from genuine
// 2xx/3xx upstream responses scoped per normalized request hostname and publishes immutable
// lock-free snapshots for synthetic deception responses so decoys match each host's header
// signature without cross-host bleed.
type originHeaderMirror struct {
	mu    sync.RWMutex
	hosts map[string]*hostOriginHeaderMirror
}

type hostOriginHeaderMirror struct {
	snap atomic.Pointer[mirroredOriginSnapshot]

	mu         sync.Mutex
	samples    int
	valCounts  map[string]map[string]int
	reqIDCount map[string]int
}

func newOriginHeaderMirror() *originHeaderMirror {
	return &originHeaderMirror{
		hosts: make(map[string]*hostOriginHeaderMirror, 4),
	}
}

func newHostOriginHeaderMirror() *hostOriginHeaderMirror {
	return &hostOriginHeaderMirror{
		valCounts:  make(map[string]map[string]int, len(mirrorableOriginStaticHeaders)),
		reqIDCount: make(map[string]int, len(mirrorableOriginRequestIDHeaders)),
	}
}

func mirrorHostKeyForContext(rc *RequestContext) string {
	if rc == nil || len(rc.Headers) == 0 {
		return "_default"
	}
	if h := normalizeHost(cmp.Or(rc.Headers[":authority"], rc.Headers["host"])); h != "" {
		return h
	}
	return "_default"
}

func (m *originHeaderMirror) mirrorForHost(hostKey string, create bool) *hostOriginHeaderMirror {
	if m == nil {
		return nil
	}
	if hostKey == "" {
		hostKey = "_default"
	}
	m.mu.RLock()
	hm := m.hosts[hostKey]
	m.mu.RUnlock()
	if hm != nil || !create {
		return hm
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if hm = m.hosts[hostKey]; hm != nil {
		return hm
	}
	if len(m.hosts) >= originMirrorMaxHosts {
		return nil
	}
	hm = newHostOriginHeaderMirror()
	m.hosts[hostKey] = hm
	return hm
}

func (m *originHeaderMirror) snapshotForHost(hostKey string) *mirroredOriginSnapshot {
	if m == nil {
		return nil
	}
	hm := m.mirrorForHost(hostKey, false)
	if hm == nil {
		return nil
	}
	return hm.snap.Load()
}

func (m *originHeaderMirror) snapshot() *mirroredOriginSnapshot {
	return m.snapshotForHost("_default")
}

func (m *originHeaderMirror) observeForHost(hostKey string, headers map[string]string) {
	if m == nil {
		return
	}
	hm := m.mirrorForHost(hostKey, true)
	if hm == nil {
		return
	}
	hm.observe(headers)
}

func (m *hostOriginHeaderMirror) observe(headers map[string]string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.samples >= originMirrorMaxSamples {
		return
	}
	m.samples++
	for _, k := range mirrorableOriginStaticHeaders {
		if v := strings.TrimSpace(headers[k]); v != "" && isValidMirroredHeaderValue(k, v) {
			bucket := m.valCounts[k]
			if bucket == nil {
				bucket = make(map[string]int, 2)
				m.valCounts[k] = bucket
			}
			if _, exists := bucket[v]; exists || len(bucket) < 8 {
				bucket[v]++
			}
		}
	}
	for _, rk := range mirrorableOriginRequestIDHeaders {
		if strings.TrimSpace(headers[rk]) != "" {
			m.reqIDCount[rk]++
		}
	}
	m.publishLocked()
}

func (m *hostOriginHeaderMirror) publishLocked() {
	threshold := (m.samples + 1) / 2
	// Require at least 2 matching observations for static header values so per-response rotating
	// values (such as CSP nonces) are never mirrored after a single observation.
	minStaticMatches := max(threshold, 2)
	out := make([]deceptionHeaderKV, 0, len(mirrorableOriginStaticHeaders))
	for _, k := range mirrorableOriginStaticHeaders {
		bucket := m.valCounts[k]
		if len(bucket) == 0 {
			continue
		}
		bestVal, bestCount := "", 0
		for v, cnt := range bucket {
			if cnt > bestCount || (cnt == bestCount && v < bestVal) {
				bestVal = v
				bestCount = cnt
			}
		}
		if bestCount >= minStaticMatches && bestVal != "" {
			out = append(out, deceptionHeaderKV{key: k, val: bestVal})
		}
	}
	slices.SortFunc(out, func(a, b deceptionHeaderKV) int {
		return cmp.Compare(a.key, b.key)
	})
	bestReqID, bestReqIDCount := "", 0
	for _, rk := range mirrorableOriginRequestIDHeaders {
		cnt := m.reqIDCount[rk]
		if cnt >= threshold && (cnt > bestReqIDCount || (cnt == bestReqIDCount && rk < bestReqID)) {
			bestReqID = rk
			bestReqIDCount = cnt
		}
	}
	m.snap.Store(&mirroredOriginSnapshot{
		headers:         out,
		requestIDHeader: bestReqID,
	})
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
	if cfg.ServerHeader != "" && !isValidDeceptionHeaderValue(cfg.ServerHeader) {
		return fmt.Errorf("deception_headers.server_header must be a trimmed non-empty printable ASCII value up to %d bytes", maxDeceptionHeaderValueLen)
	}
	return nil
}

func compileDeceptionHeaders(cfg DeceptionHeadersConfig) ([]deceptionHeaderKV, string, string) {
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
	serverHdr := ""
	if cfg.ServerHeader != "" && isValidDeceptionHeaderValue(cfg.ServerHeader) {
		serverHdr = cfg.ServerHeader
	}
	return out, reqIDHdr, serverHdr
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
	// Seed tainted-IP JA4 tracking and repeat-read drift probe detection on every synthetic
	// deception response so cookieless clients mutating TLS stacks or probing decoy consistency
	// surface high-signal telemetry.
	s.recordTaintedIPJA4(rc)
	s.trackCounterDeceptionProbe(rc)
	snap := s.originHeaderMirror.snapshotForHost(mirrorHostKeyForContext(rc))
	hasMirrored := snap != nil && (len(snap.headers) > 0 || snap.requestIDHeader != "")
	wantsValidators := s.deceptionSyntheticFileValidators && rc.StaticFileDecoy
	if len(s.deceptionHeaders) == 0 && s.deceptionRequestIDHeader == "" && s.deceptionServerHeader == "" && !hasMirrored && !wantsValidators {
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
	if s.deceptionServerHeader != "" && !hasImmediateHeader(imm.Headers.SetHeaders, "server") {
		imm.Headers.SetHeaders = append(imm.Headers.SetHeaders, headerOpt("server", s.deceptionServerHeader))
	}
	if s.deceptionRequestIDHeader != "" && !hasImmediateHeader(imm.Headers.SetHeaders, s.deceptionRequestIDHeader) {
		imm.Headers.SetHeaders = append(imm.Headers.SetHeaders, headerOpt(s.deceptionRequestIDHeader, s.ensurePersonaRequestID(rc)))
	}
	if hasMirrored {
		for _, kv := range snap.headers {
			if !hasImmediateHeader(imm.Headers.SetHeaders, kv.key) {
				imm.Headers.SetHeaders = append(imm.Headers.SetHeaders, headerOpt(kv.key, kv.val))
			}
		}
		if snap.requestIDHeader != "" && s.deceptionRequestIDHeader == "" && !hasImmediateHeader(imm.Headers.SetHeaders, snap.requestIDHeader) {
			imm.Headers.SetHeaders = append(imm.Headers.SetHeaders, headerOpt(snap.requestIDHeader, s.ensurePersonaRequestID(rc)))
		}
	}
	if wantsValidators && imm.GetStatus().GetCode() == typev3.StatusCode_OK {
		body := imm.GetBody()
		var etagVal string
		if !hasImmediateHeader(imm.Headers.SetHeaders, "etag") {
			var digest [32]byte
			if len(body) > 0 {
				digest = sha256.Sum256(body)
			} else {
				digest = sha256.Sum256([]byte(s.pol.Name + "|" + rc.Path))
			}
			etagVal = `"` + hex.EncodeToString(digest[:8]) + `"`
			imm.Headers.SetHeaders = append(imm.Headers.SetHeaders, headerOpt("etag", etagVal))
		} else {
			etagVal = immediateHeaderValue(imm.Headers.SetHeaders, "etag")
		}
		if !hasImmediateHeader(imm.Headers.SetHeaders, "last-modified") {
			sum := sha256.Sum256([]byte("file_mtime|" + s.pol.Name + "|" + rc.Path))
			tag := hex.EncodeToString(sum[:8])
			daysBack := 2 + (parseHex16(tag[0:4]) % 28)
			hour := parseHex16(tag[4:8]) % 24
			minute := parseHex16(tag[8:12]) % 60
			sec := parseHex16(tag[12:16]) % 60
			// Deterministic fixed anchor shared identically across all replicas and restarts.
			baseDay := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC).AddDate(0, 0, -daysBack)
			mtime := baseDay.Add(time.Duration(hour)*time.Hour + time.Duration(minute)*time.Minute + time.Duration(sec)*time.Second)
			imm.Headers.SetHeaders = append(imm.Headers.SetHeaders, headerOpt("last-modified", mtime.UTC().Format(http.TimeFormat)))
		}
		// Honor RFC 9110 If-None-Match conditional GET/HEAD against the rendered validator so
		// repeat conditional reads return 304 Not Modified cleanly across both HTTP and gRPC adapters.
		if inm := strings.TrimSpace(rc.Headers["if-none-match"]); inm != "" && etagVal != "" && matchesIfNoneMatch(inm, etagVal) {
			imm.Status = &typev3.HttpStatus{Code: typev3.StatusCode_NotModified}
			imm.Body = nil
			imm.Headers.SetHeaders = removeImmediateHeader(imm.Headers.SetHeaders, "content-type")
		}
	}
}

func isValidMirroredHeaderValue(lowerKey, v string) bool {
	maxLen := maxDeceptionHeaderValueLen
	if lowerKey == "content-security-policy" {
		maxLen = maxMirroredCSPValueLen
		// Never mirror CSP policies carrying per-response cryptographic nonces.
		if strings.Contains(strings.ToLower(v), "'nonce-") {
			return false
		}
	}
	if v == "" || len(v) > maxLen || strings.TrimSpace(v) != v {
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

func immediateHeaderValue(hdrs []*corev3.HeaderValueOption, lowerKey string) string {
	for _, opt := range hdrs {
		h := opt.GetHeader()
		if h != nil && strings.EqualFold(h.GetKey(), lowerKey) {
			if len(h.GetRawValue()) > 0 {
				return string(h.GetRawValue())
			}
			return h.GetValue()
		}
	}
	return ""
}

func removeImmediateHeader(hdrs []*corev3.HeaderValueOption, lowerKey string) []*corev3.HeaderValueOption {
	out := hdrs[:0]
	for _, opt := range hdrs {
		h := opt.GetHeader()
		if h != nil && strings.EqualFold(h.GetKey(), lowerKey) {
			continue
		}
		out = append(out, opt)
	}
	return out
}

func matchesIfNoneMatch(headerVal, etag string) bool {
	trimmed := strings.TrimSpace(headerVal)
	if trimmed == "*" {
		return true
	}
	normTarget := strings.TrimPrefix(strings.TrimSpace(etag), "W/")
	inQuote := false
	start := 0
	for i := 0; i <= len(trimmed); i++ {
		if i < len(trimmed) {
			if trimmed[i] == '"' {
				inQuote = !inQuote
				continue
			}
			if trimmed[i] != ',' || inQuote {
				continue
			}
		}
		cand := strings.TrimSpace(trimmed[start:i])
		if cand != "" && strings.TrimPrefix(cand, "W/") == normTarget {
			return true
		}
		start = i + 1
	}
	return false
}

func (s *Server) observeOriginResponseHeaders(rc *RequestContext, statusCode int, headers map[string]string) {
	if s == nil || s.originHeaderMirror == nil || rc == nil {
		return
	}
	if rc.DeceptionResponse || rc.StaticFastPath || statusCode < 200 || statusCode >= 400 {
		return
	}
	s.originHeaderMirror.observeForHost(mirrorHostKeyForContext(rc), headers)
}

// trackCounterDeceptionProbe detects repeat identical GET reads to the same synthetic decoy
// route+query without an intervening write (a classic schema-drift / state-consistency probe).
// Write resets occur solely at session ingress (WriteGen increment) so delayed write responses
// can never erase a newer generation's GET baseline.
func (s *Server) trackCounterDeceptionProbe(rc *RequestContext) {
	if s == nil || rc == nil || rc.Telemetry == nil || rc.Path == "" {
		return
	}
	wireMethod := cmp.Or(rc.RawMethod, rc.Method)
	if wireMethod != http.MethodGet {
		return
	}
	sh := rc.Shard
	if sh == nil && rc.SessionHash != "" {
		sh = s.shardFor(rc.SessionHash)
	}
	if sh == nil {
		return
	}
	probeKey := rc.Path
	if _, rawQ, hasQ := strings.Cut(rc.RawPath, "?"); hasQ && rawQ != "" {
		probeKey += "?" + s.hmacTag("probe_q", rawQ)[:12]
	}
	var (
		emitProbe      bool
		baselineWalked bool
		repeatCount    int
	)
	nowNano := time.Now().UnixNano()
	sh.mu.Lock()
	if rc.SessionHash != "" {
		ent, ok := sh.sessions.Peek(rc.SessionHash)
		if !ok || nowNano > ent.expiresAtNano || ent.val != rc.Telemetry {
			sh.mu.Unlock()
			return
		}
	}
	if rc.Telemetry.WriteGen != rc.SessionWriteGen {
		sh.mu.Unlock()
		return
	}
	if rc.Telemetry.LastDecoyGETPath == probeKey {
		rc.Telemetry.LastDecoyGETRepeat++
		repeatCount = rc.Telemetry.LastDecoyGETRepeat
		if repeatCount == 2 {
			rc.Telemetry.CounterDeceptionProbes++
			emitProbe = true
			baselineWalked = rc.Telemetry.FormRendered || rc.Telemetry.DynamicCount >= 2
		}
	} else {
		rc.Telemetry.LastDecoyGETPath = probeKey
		rc.Telemetry.LastDecoyGETRepeat = 1
	}
	sh.mu.Unlock()
	if emitProbe {
		s.incCounterDeceptionProbe()
		s.logTelemetry(
			rc,
			"counter_deception_probe",
			slog.String("defense.probe_kind", "repeat_read_drift_check"),
			slog.Int("defense.repeat_count", repeatCount),
			slog.Bool("defense.wire_ua_mismatch", rc.WireUAMismatch != ""),
			slog.Bool("defense.baseline_walked", baselineWalked),
		)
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
	if srvRaw, hasSrv := dhMap["server_header"]; hasSrv {
		srvVal, isStr := srvRaw.(string)
		if !isStr || strings.TrimSpace(srvVal) == "" {
			return errors.New("site policy deception_headers.server_header must be a non-empty string when specified")
		}
	}
	for _, boolKey := range []string{"mirror_origin", "synthetic_file_validators"} {
		if rawVal, exists := dhMap[boolKey]; exists {
			if _, isBool := rawVal.(bool); !isBool {
				return fmt.Errorf("site policy deception_headers.%s must be a boolean", boolKey)
			}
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
	if rawSrv, hasSrv := fields["server_header"]; hasSrv {
		var srvVal string
		if err := json.Unmarshal(rawSrv, &srvVal); err != nil {
			return fmt.Errorf("site policy deception_headers.server_header must be a string: %w", err)
		}
		if strings.TrimSpace(srvVal) == "" {
			return errors.New("site policy deception_headers.server_header must not be empty when specified")
		}
	}
	for _, boolKey := range []string{"mirror_origin", "synthetic_file_validators"} {
		if rawBool, exists := fields[boolKey]; exists {
			var b bool
			if err := json.Unmarshal(rawBool, &b); err != nil {
				return fmt.Errorf("site policy deception_headers.%s must be a boolean: %w", boolKey, err)
			}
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
