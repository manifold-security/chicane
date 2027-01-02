package processor

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
)

type shadowRouteConfig struct {
	decoyID              string
	confirmationPrefix   string
	successStatus        typev3.StatusCode
	successMessage       string
	persistFields        []string
	requiredHeaders      []string
	requiredFields       []string
	requireSessionCookie bool
	allowedContentTypes  map[string]struct{}
	allowedFieldValues   map[string]map[string]struct{}
	allowedGraphQLFields map[string]struct{}
	defaultGet           map[string]any
	allowGetReadback     bool
	childIDReadback      bool
	headersOnly          bool
	writeMethods         map[string]struct{}
	allowHeader          string
	responseFormat       string
	hasBankingFields     bool
}

type shadowIdempotencyEntry struct {
	bodyDigest string
	rawDigest  string
	statusCode typev3.StatusCode
	body       []byte
}

type stagedEntry struct {
	ID          string `json:"id"`
	SessionHash string `json:"session_hash"`
	Path        string `json:"path"`
	Status      string `json:"status"`
	VoidReason  string `json:"void_reason,omitempty"`
}

var staticShadowNotFoundJSON = []byte(`{"error":"not_found","message":"Resource not found."}`)

func isSafeShadowChildID(seg string) bool {
	if len(seg) == 0 || len(seg) > 64 || seg == "." || seg == ".." {
		return false
	}
	for i := range len(seg) {
		c := seg[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

// lookupShadowPath resolves exact shadowPaths entries first, and falls back to single-segment
// child resource paths (<collection>/<id>) for stateful_shadow_crud decoys with child_id_readback.
func (s *Server) lookupShadowPath(path string) (cfg shadowRouteConfig, matched bool, parentPath string, childID string) {
	if c, ok := s.shadowPaths[path]; ok {
		return c, true, path, ""
	}
	if idx := strings.LastIndexByte(path, '/'); idx > 0 && idx < len(path)-1 {
		parent := path[:idx]
		cid := path[idx+1:]
		if pCfg, ok := s.shadowPaths[parent]; ok && pCfg.childIDReadback && isSafeShadowChildID(cid) {
			return pCfg, true, parent, cid
		}
	}
	return shadowRouteConfig{}, false, "", ""
}

func (s *Server) isShadowableRoute(path string, isProtected bool) bool {
	if isProtected {
		return true
	}
	_, ok, _, _ := s.lookupShadowPath(path)
	return ok
}

func (s *Server) allowsShadowGetReadback(path string) bool {
	if cfg, ok, _, _ := s.lookupShadowPath(path); ok {
		return cfg.allowGetReadback
	}
	return true
}

func (s *Server) isHeadersOnlyShadowRoute(path string) bool {
	if cfg, ok, _, _ := s.lookupShadowPath(path); ok {
		return cfg.headersOnly
	}
	return false
}

// shadowWriteMethodRejected reports whether path explicitly restricts shadowed write methods via
// write_methods and rejects method with 405 Method Not Allowed (returning the Allow header value).
func (s *Server) shadowWriteMethodRejected(path, method string) (string, bool) {
	cfg, ok, _, childID := s.lookupShadowPath(path)
	if !ok {
		return "", false
	}
	if childID != "" {
		switch method {
		case http.MethodPut, http.MethodPatch, http.MethodDelete:
			return "", false
		default:
			return "GET, HEAD, PUT, PATCH, DELETE", true
		}
	}
	if len(cfg.writeMethods) == 0 {
		return "", false
	}
	if _, allowed := cfg.writeMethods[method]; allowed {
		return "", false
	}
	return cfg.allowHeader, true
}

func (s *Server) stageWrite(sessionHash string, path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.appendStagedWriteLocked(sessionHash, path)
}

// stageWriteIfActive coordinates settlement staging with voidSession under s.mu:
// voidSession records sessionHash in the O(1) bounded s.voidedSessions LRU under s.mu
// independently of s.shadowed, so any concurrent void either sees the newly appended entry or
// causes this check to reject the racing write even if s.shadowed evicted the marker.
func (s *Server) stageWriteIfActive(sessionHash string, path string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sessionHash != "" {
		if s.voidedSessions != nil {
			if expNano, voided := s.voidedSessions.Peek(sessionHash); voided && time.Now().UnixNano() < expNano {
				return false
			}
		}
		if _, shadowed := s.shadowed.Peek(sessionHash); shadowed {
			return false
		}
	}
	s.appendStagedWriteLocked(sessionHash, path)
	return true
}

func (s *Server) isVoidedSession(sessionHash string) bool {
	if sessionHash == "" || s.voidedSessions == nil {
		return false
	}
	expNano, ok := s.voidedSessions.Peek(sessionHash)
	if !ok {
		return false
	}
	if time.Now().UnixNano() >= expNano {
		s.voidedSessions.Remove(sessionHash)
		return false
	}
	return true
}

func (s *Server) appendStagedWriteLocked(sessionHash string, path string) {
	id := s.stagedSeq.Add(1)
	if len(s.stagedWrites) >= maxStagedWrites {
		half := len(s.stagedWrites) / 2
		keep := copy(s.stagedWrites, s.stagedWrites[half:])
		clear(s.stagedWrites[keep:])
		s.stagedWrites = s.stagedWrites[:keep]
	}
	s.stagedWrites = append(s.stagedWrites, &stagedEntry{
		ID:          fmt.Sprintf("EXT-STG-%04d", id),
		SessionHash: sessionHash,
		Path:        path,
		Status:      "pending",
	})
}

func (s *Server) voidSession(sessionHash string, reason string) int {
	return s.voidSessionWithTTL(sessionHash, reason, shadowTTL)
}

func (s *Server) voidSessionWithTTL(sessionHash string, reason string, ttl time.Duration) int {
	if ttl <= 0 {
		ttl = shadowTTL
	}
	if ttl > maxDecisionTTL {
		ttl = maxDecisionTTL
	}
	expNano := time.Now().Add(ttl).UnixNano()
	s.mu.Lock()
	defer s.mu.Unlock()
	if sessionHash != "" && s.voidedSessions != nil {
		if prev, ok := s.voidedSessions.Peek(sessionHash); ok && prev > expNano {
			expNano = prev
		}
		s.voidedSessions.Add(sessionHash, expNano)
	}
	n := 0
	for _, st := range s.stagedWrites {
		if st.Status == "pending" && st.SessionHash == sessionHash {
			st.Status = "retroactively_voided"
			st.VoidReason = reason
			n++
		}
	}
	return n
}

func (s *Server) shadowWriteResponse(sessionHash, method, path string, submitted map[string]any, reason string, v ActorVerdict) *extprocv3.ProcessingResponse {
	canon := s.canonicalizeShadowBody(sessionHash, submitted)
	return s.shadowWriteResponseCore(sessionHash, method, path, nil, nil, nil, submitted, canon, nil, BodyFormatJSON, true, "", nil, reason, v)
}

func (s *Server) shadowWriteResponseForRequest(rc *RequestContext, submitted map[string]any, reason string) *extprocv3.ProcessingResponse {
	if rc == nil {
		return s.shadowWriteResponseCore("", "", "", nil, nil, nil, submitted, submitted, nil, BodyFormatNone, true, "", nil, reason, ActorVerdict{})
	}
	rc.DeceptionResponse = true
	rc.ShadowRouted = true
	// Resolve issued watermark aliases once so validation, idempotency lookup, receipt persistence,
	// and shadow entity-graph audit extraction all see the exact same canonical body.
	canonBody := s.canonicalizeShadowBody(rc.SessionHash, submitted)
	rc.BodyMap = canonBody
	var headerIdemKey string
	if rc.Headers != nil && !isShadowHeaderStripped(rc.ConnectionHeaders, "idempotency-key") {
		headerIdemKey = strings.TrimSpace(rc.Headers["idempotency-key"])
	}
	resp := s.shadowWriteResponseCore(
		rc.SessionHash,
		rc.Method,
		rc.Path,
		rc.Headers,
		rc.DuplicateHeaders,
		rc.ConnectionHeaders,
		submitted,
		canonBody,
		rc.RawBody,
		rc.BodyFormat,
		utf8.Valid(rc.RawBody),
		headerIdemKey,
		func(effCanon map[string]any, effFmt BodyFormat) {
			rc.BodyMap = effCanon
			rc.BodyParsed = effCanon != nil
			rc.BodyFormat = effFmt
		},
		reason,
		rc.Actor,
	)
	if s.entityGraphStage != nil && rc.EntityRoute != nil && resp != nil {
		s.entityGraphStage.AuditShadowWrite(rc, int(resp.GetImmediateResponse().GetStatus().GetCode()))
	}
	return resp
}

var (
	staticGraphQLInvalidJSONBody    = []byte(`{"errors":[{"message":"Invalid JSON payload."}]}`)
	staticGraphQLMissingQuery       = []byte(`{"errors":[{"message":"Must provide query string."}]}`)
	staticGraphQLSyntaxErrorBody    = []byte(`{"errors":[{"message":"Syntax error in GraphQL query."}]}`)
	staticGraphQLIntrospectionBody  = []byte(`{"errors":[{"message":"GraphQL introspection is disabled."}]}`)
	staticGraphQLUnknownOpBody      = []byte(`{"errors":[{"message":"Must provide a valid operationName."}]}`)
	staticGraphQLUnauthBody         = []byte(`{"errors":[{"message":"Authentication required.","extensions":{"code":"UNAUTHENTICATED"}}]}`)
	staticGraphQLTooManyCookiesBody = []byte(`{"errors":[{"message":"Too many Cookie segments."}]}`)
	staticGraphQLDupUserIDBody      = []byte(`{"errors":[{"message":"Duplicate 'X-User-Id' header is not allowed."}]}`)
	staticShadowUnauthorizedJSON    = []byte(`{"error":"unauthorized","message":"Authentication required."}`)
	staticShadowDuplicateHeaderJSON = []byte(`{"error":"invalid_request","message":"Duplicate required header is not allowed."}`)
	staticShadowInvalidJSONBody     = []byte(`{"error":"invalid_json","message":"Request body must be a JSON object."}`)
	staticShadowInvalidFormBody     = []byte(`{"error":"invalid_request","message":"Invalid form payload."}`)
	staticShadowUnsupportedMedia    = []byte(`{"error":"unsupported_media_type","message":"Unsupported Content-Type."}`)
	staticShadowTooManyCookiesJSON  = []byte(`{"error":"invalid_request","message":"Too many Cookie segments."}`)
	staticIdempotencyConflictJSON   = []byte(`{"error":"idempotency_conflict","message":"Idempotency key was already used with a different request payload."}`)
)

// ShadowTrackedHeaders returns the immutable set of lowercase header names inspected for
// standalone/Envoy shadow header parity (duplicate required_headers and Connection-nominated
// hop-by-hop stripping). Callers must treat the returned map as read-only.
func (s *Server) ShadowTrackedHeaders() map[string]struct{} {
	return s.shadowTrackedHeaders
}

func isFixedHopByHopHeader(lowerName string) bool {
	switch lowerName {
	case "connection",
		"keep-alive",
		"proxy-authenticate",
		"proxy-authorization",
		"proxy-connection",
		"te",
		"trailer",
		"transfer-encoding",
		"upgrade":
		return true
	default:
		return false
	}
}

func isTransportSynthesizedHeader(lowerName string) bool {
	switch lowerName {
	case "host", ":authority", "content-length", "user-agent":
		return true
	default:
		return false
	}
}

func isShadowHeaderStripped(connHeaders map[string]struct{}, lowerName string) bool {
	if isTransportSynthesizedHeader(lowerName) {
		return false
	}
	if isFixedHopByHopHeader(lowerName) {
		return true
	}
	if len(connHeaders) == 0 {
		return false
	}
	_, stripped := connHeaders[lowerName]
	return stripped
}

func isShadowHeaderDuplicate(dupHeaders map[string]struct{}, lowerName string) bool {
	if len(dupHeaders) == 0 {
		return false
	}
	switch lowerName {
	case "cookie", "accept", "accept-encoding", "accept-language", "cache-control", "forwarded", "x-forwarded-for":
		return false
	}
	_, dup := dupHeaders[lowerName]
	return dup
}

func shadowDuplicateHeaderBody(reqHdr string) []byte {
	errBody, err := json.Marshal(map[string]string{
		"error":   "invalid_request",
		"message": fmt.Sprintf("Duplicate '%s' header is not allowed.", textproto.CanonicalMIMEHeaderKey(reqHdr)),
	})
	if err != nil {
		return staticShadowDuplicateHeaderJSON
	}
	return errBody
}

func collectConnectionNominatedHeaders(connHeaders map[string]struct{}, raw string, tracked map[string]struct{}, maxLen int) map[string]struct{} {
	for tok := range strings.SplitSeq(raw, ",") {
		// Use textproto.TrimString (ASCII SP/HTAB only) to match httputil.ReverseProxy's hop-by-hop parser.
		t := textproto.TrimString(tok)
		if t == "" || len(t) > maxLen {
			continue
		}
		lt := strings.ToLower(t)
		if isTransportSynthesizedHeader(lt) {
			continue
		}
		if _, ok := tracked[lt]; ok {
			if connHeaders == nil {
				connHeaders = make(map[string]struct{}, 1)
			}
			connHeaders[lt] = struct{}{}
		}
	}
	return connHeaders
}

// ExtractShadowHeaderParityFromHTTP inspects raw HTTP headers against this policy server's
// precomputed tracked shadow headers without rescanning the tracked set per request.
func (s *Server) ExtractShadowHeaderParityFromHTTP(hdrs http.Header) (dupHeaders, connHeaders map[string]struct{}) {
	return extractShadowHeaderParityFromHTTP(hdrs, s.shadowTrackedHeaders, s.shadowTrackedMaxLen)
}

// ExtractShadowHeaderParityFromHTTP inspects raw HTTP headers for duplicate occurrences and
// RFC 9110 Connection-nominated hop-by-hop stripping of any lowercase header in tracked.
// Allocates nothing on the common path when no tracked header is duplicated or Connection-nominated.
func ExtractShadowHeaderParityFromHTTP(hdrs http.Header, tracked map[string]struct{}) (dupHeaders, connHeaders map[string]struct{}) {
	if len(tracked) == 0 || len(hdrs) == 0 {
		return nil, nil
	}
	maxLen := 0
	for name := range tracked {
		if len(name) > maxLen {
			maxLen = len(name)
		}
	}
	return extractShadowHeaderParityFromHTTP(hdrs, tracked, maxLen)
}

func extractShadowHeaderParityFromHTTP(hdrs http.Header, tracked map[string]struct{}, maxLen int) (dupHeaders, connHeaders map[string]struct{}) {
	if len(tracked) == 0 || len(hdrs) == 0 {
		return nil, nil
	}
	if maxLen <= 0 {
		for name := range tracked {
			if len(name) > maxLen {
				maxLen = len(name)
			}
		}
	}
	var (
		firstSeen string
		seen      map[string]struct{}
	)
	for k, vals := range hdrs {
		if len(vals) == 0 {
			continue
		}
		lk := strings.ToLower(k)
		if lk == "connection" {
			for _, raw := range vals {
				connHeaders = collectConnectionNominatedHeaders(connHeaders, raw, tracked, maxLen)
			}
			continue
		}
		if _, ok := tracked[lk]; !ok {
			continue
		}
		if len(vals) > 1 {
			if dupHeaders == nil {
				dupHeaders = make(map[string]struct{}, 1)
			}
			dupHeaders[lk] = struct{}{}
			continue
		}
		switch firstSeen {
		case "":
			firstSeen = lk
		case lk:
			if dupHeaders == nil {
				dupHeaders = make(map[string]struct{}, 1)
			}
			dupHeaders[lk] = struct{}{}
		default:
			if seen == nil {
				seen = map[string]struct{}{firstSeen: {}}
			}
			if _, exists := seen[lk]; exists {
				if dupHeaders == nil {
					dupHeaders = make(map[string]struct{}, 1)
				}
				dupHeaders[lk] = struct{}{}
			} else {
				seen[lk] = struct{}{}
			}
		}
	}
	return dupHeaders, connHeaders
}

func shadowRawBytesDigest(bodyFormat BodyFormat, submitted map[string]any, rawBody []byte) string {
	h := sha256.New()
	h.Write([]byte(strconv.Itoa(int(bodyFormat))))
	h.Write([]byte{0})
	if len(rawBody) > 0 {
		h.Write(rawBody)
	} else if submitted != nil {
		if b, err := json.Marshal(submitted); err == nil {
			h.Write(b)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func shadowBodyDigest(submitted map[string]any, rawBody []byte) string {
	h := sha256.New()
	if submitted != nil {
		if b, err := json.Marshal(submitted); err == nil {
			h.Write([]byte("parsed|"))
			h.Write(b)
			return hex.EncodeToString(h.Sum(nil))
		}
	}
	h.Write([]byte("raw|"))
	h.Write(rawBody)
	return hex.EncodeToString(h.Sum(nil))
}

func shadowHeaderValue(headers map[string]string, lowerName string) string {
	if len(headers) == 0 {
		return ""
	}
	v := strings.TrimSpace(headers[lowerName])
	if v == "" && lowerName == "host" {
		v = strings.TrimSpace(headers[":authority"])
	}
	// Multi-valued Cookie / Accept headers are joined with ';' or ',' by request adapters;
	// treat delimiter-only joins of blank headers as absent.
	switch lowerName {
	case "cookie":
		if strings.Trim(v, " \t;,") == "" {
			return ""
		}
	case "accept":
		if strings.Trim(v, " \t,") == "" {
			return ""
		}
	}
	return v
}

func encodeShadowTuple(parts ...string) string {
	var b strings.Builder
	for _, p := range parts {
		b.WriteString(strconv.Itoa(len(p)))
		b.WriteByte(':')
		b.WriteString(p)
		b.WriteByte('|')
	}
	return b.String()
}

// shadowAccountScope derives a deterministic per-credential scope from all sorted
// policy-declared required_headers (such as x-user-id, authorization, or x-api-key).
// Callers always HMAC-hash the returned tuple before storing it in shadowState or
// shadowIdempotency so plaintext credentials are never retained in LRU cache keys.
func shadowAccountScope(headers map[string]string, requiredHeaders []string) string {
	if len(headers) == 0 || len(requiredHeaders) == 0 {
		return ""
	}
	parts := make([]string, 0, len(requiredHeaders)*2)
	for _, hdr := range requiredHeaders {
		if val := shadowHeaderValue(headers, hdr); val != "" {
			parts = append(parts, hdr, val)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return encodeShadowTuple(parts...)
}

// canonicalizeShadowBody resolves issued watermark aliases owned by sessionHash into a deterministic
// shadow-only canonical map (falling back to bounded read-only Redis MGET on local cache misses)
// using the same alias-overwrites-canonical precedence as WatermarkStage.
func (s *Server) canonicalizeShadowBody(sessionHash string, submitted map[string]any) map[string]any {
	if len(submitted) == 0 || sessionHash == "" || s.aliasOwners == nil {
		return submitted
	}
	var candidateKeys []string
	for k := range submitted {
		if strings.Contains(k, "_w_") {
			candidateKeys = append(candidateKeys, k)
		}
	}
	if len(candidateKeys) == 0 {
		return submitted
	}
	slices.Sort(candidateKeys)

	var (
		out         map[string]any
		unknownKeys []string
	)
	applyAlias := func(aliasKey, canonField string, val any) {
		if out == nil {
			out = maps.Clone(submitted)
		}
		delete(out, aliasKey)
		out[canonField] = val
	}
	for _, k := range candidateKeys {
		if owner, ok := s.aliasOwners.Peek(k); ok {
			if owner.sessionHash == sessionHash && owner.canonicalField != "" {
				applyAlias(k, owner.canonicalField, submitted[k])
			}
			continue
		}
		unknownKeys = append(unknownKeys, k)
	}
	if len(unknownKeys) > 0 && len(unknownKeys) <= maxRedisLookupsPerReq && s.redis.Enabled() {
		redisKeys := make([]string, len(unknownKeys))
		for i, k := range unknownKeys {
			redisKeys[i] = s.redisKey("wm:" + k)
		}
		fetched := s.redis.MGet(redisKeys)
		for i, k := range unknownKeys {
			raw, ok := fetched[redisKeys[i]]
			if !ok {
				continue
			}
			ownSess, canon, cutOK := strings.Cut(raw, "|")
			if cutOK && ownSess == sessionHash && canon != "" {
				applyAlias(k, canon, submitted[k])
			}
		}
	}
	if out != nil {
		return out
	}
	return submitted
}

func shadowFieldStringValue(submitted map[string]any, bodyFormat BodyFormat, field string) (string, bool) {
	if submitted == nil {
		return "", false
	}
	v, ok := submitted[field]
	if !ok || v == nil {
		return "", false
	}
	if str, isStr := v.(string); isStr {
		return str, true
	}
	if bodyFormat == BodyFormatFormURLEncoded {
		if arr, isArr := v.([]string); isArr {
			for _, item := range arr {
				if item != "" {
					return item, true
				}
			}
		}
	}
	return "", false
}

func shadowRequiredStringPresent(submitted map[string]any, bodyFormat BodyFormat, field string) bool {
	str, ok := shadowFieldStringValue(submitted, bodyFormat, field)
	return ok && strings.TrimSpace(str) != ""
}

func hexNibble(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

// decodeFormComponentLenientUTF8 matches Python urllib.parse.unquote_plus(..., errors="strict")
// and WHATWG application/x-www-form-urlencoded decoding: '+' becomes space, valid %XX escapes are
// decoded, malformed or trailing '%' sequences are kept literal, and final bytes must be valid UTF-8.
func decodeFormComponentLenientUTF8(raw string) (string, bool) {
	if !strings.ContainsAny(raw, "+%") {
		return raw, utf8.ValidString(raw)
	}
	buf := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case '+':
			buf = append(buf, ' ')
		case '%':
			if i+2 < len(raw) {
				hi, okHi := hexNibble(raw[i+1])
				lo, okLo := hexNibble(raw[i+2])
				if okHi && okLo {
					buf = append(buf, (hi<<4)|lo)
					i += 2
					continue
				}
			}
			buf = append(buf, '%')
		default:
			buf = append(buf, raw[i])
		}
	}
	if !utf8.Valid(buf) {
		return "", false
	}
	return string(buf), true
}

// parseStrictOriginFormBody parses an application/x-www-form-urlencoded payload matching
// urllib.parse.parse_qs(..., keep_blank_values=False, errors="strict"): splits strictly on '&'
// (preserving literal ';' inside values), decodes '+' and valid %XX while keeping malformed '%'
// literal, validates decoded UTF-8 on both keys and values, drops blank values, and caps distinct
// keys at maxInspectJSONKeys.
func parseStrictOriginFormBody(rawBody []byte) (map[string]any, bool) {
	if len(rawBody) == 0 {
		return map[string]any{}, true
	}
	rawStr := string(rawBody)
	if !utf8.ValidString(rawStr) {
		return nil, false
	}
	out := make(map[string]any)
	seenKeys := make(map[string]struct{})
	for seg := range strings.SplitSeq(rawStr, "&") {
		if seg == "" {
			continue
		}
		rawK, rawV, hasEq := strings.Cut(seg, "=")
		if !hasEq || rawV == "" {
			continue
		}
		decK, okK := decodeFormComponentLenientUTF8(rawK)
		if !okK {
			return nil, false
		}
		decV, okV := decodeFormComponentLenientUTF8(rawV)
		if !okV {
			return nil, false
		}
		if _, exists := seenKeys[decK]; !exists {
			if len(seenKeys) >= maxInspectJSONKeys {
				return nil, false
			}
			seenKeys[decK] = struct{}{}
		}
		if decV == "" {
			continue
		}
		if _, already := out[decK]; !already {
			out[decK] = decV
		}
	}
	return out, true
}

func cookieHeaderExceedsSegmentLimit(rawCookie string) bool {
	if rawCookie == "" {
		return false
	}
	return strings.Count(rawCookie, ";")+1 > maxCookieSegments
}

func (s *Server) shadowRouteAllowsForm(path string) bool {
	if s == nil {
		return false
	}
	cfg, ok, _, _ := s.lookupShadowPath(path)
	if !ok || cfg.responseFormat == "graphql" || len(cfg.allowedContentTypes) == 0 {
		return false
	}
	_, allowed := cfg.allowedContentTypes["application/x-www-form-urlencoded"]
	return allowed
}

func (s *Server) shadowWriteResponseCore(sessionHash, method, path string, headers map[string]string, dupHeaders, connHeaders map[string]struct{}, rawSubmitted, submitted map[string]any, rawBody []byte, bodyFormat BodyFormat, rawUTF8Valid bool, headerIdemKey string, onEffectiveBody func(map[string]any, BodyFormat), reason string, v ActorVerdict) *extprocv3.ProcessingResponse {
	if allowHdr, rejected := s.shadowWriteMethodRejected(path, method); rejected {
		var dbgHdrs map[string]string
		if s.debugHeaders {
			dbgHdrs = map[string]string{
				"x-defense-action":      "shadow_method_not_allowed",
				"x-defense-reason":      reason,
				"x-defense-actor-class": string(v.Class),
			}
		}
		return s.immediateResponse(
			typev3.StatusCode_MethodNotAllowed,
			"application/json; charset=utf-8",
			staticCanaryMethodNotAllowedJSON,
			map[string]string{"allow": allowHdr},
			dbgHdrs,
		)
	}
	cfg, hasCfg, parentPath, childID := s.lookupShadowPath(path)
	prefix := cmp.Or(cfg.confirmationPrefix, "PROD-")
	statusCode := cfg.successStatus
	if statusCode == 0 {
		statusCode = typev3.StatusCode_OK
	}
	fields := cfg.persistFields
	if !hasCfg || len(fields) == 0 {
		fields = s.persistFields
	}

	var dbgHdrs map[string]string
	if s.debugHeaders {
		dbgHdrs = map[string]string{
			"x-defense-action":      "shadow_fake_win",
			"x-defense-reason":      reason,
			"x-defense-actor-class": string(v.Class),
		}
	}

	// Mirror origin authentication requirements (e.g. X-User-Id) before accepting shadow writes
	// so unauthenticated probes receive realistic 401 responses instead of fake 200 receipts,
	// Connection-nominated hop-by-hop headers stripped by reverse proxies are treated as absent,
	// and duplicate single-valued required headers fail with 400 Bad Request matching strict origins.
	if hasCfg && len(cfg.requiredHeaders) > 0 {
		for _, reqHdr := range cfg.requiredHeaders {
			if isShadowHeaderStripped(connHeaders, reqHdr) {
				if dbgHdrs != nil {
					dbgHdrs["x-defense-action"] = "shadow_auth_required"
				}
				return s.immediateResponse(typev3.StatusCode_Unauthorized, "application/json; charset=utf-8", staticShadowUnauthorizedJSON, nil, dbgHdrs)
			}
			if isShadowHeaderDuplicate(dupHeaders, reqHdr) {
				if dbgHdrs != nil {
					dbgHdrs["x-defense-action"] = "shadow_duplicate_header"
				}
				return s.immediateResponse(typev3.StatusCode_BadRequest, "application/json; charset=utf-8", shadowDuplicateHeaderBody(reqHdr), nil, dbgHdrs)
			}
			if shadowHeaderValue(headers, reqHdr) == "" {
				if dbgHdrs != nil {
					dbgHdrs["x-defense-action"] = "shadow_auth_required"
				}
				return s.immediateResponse(typev3.StatusCode_Unauthorized, "application/json; charset=utf-8", staticShadowUnauthorizedJSON, nil, dbgHdrs)
			}
		}
	}

	isGraphQL := hasCfg && cfg.responseFormat == "graphql"

	if !isGraphQL && hasCfg && cfg.requireSessionCookie {
		cookieName := cmp.Or(strings.TrimSpace(s.pol.Session.CookieName), "session_id")
		rawCookie := shadowHeaderValue(headers, "cookie")
		if isShadowHeaderStripped(connHeaders, "cookie") {
			if dbgHdrs != nil {
				dbgHdrs["x-defense-action"] = "shadow_auth_required"
			}
			return s.immediateResponse(typev3.StatusCode_Unauthorized, "application/json; charset=utf-8", staticShadowUnauthorizedJSON, nil, dbgHdrs)
		}
		if cookieHeaderExceedsSegmentLimit(rawCookie) {
			if dbgHdrs != nil {
				dbgHdrs["x-defense-action"] = "shadow_cookie_overflow"
			}
			return s.immediateResponse(typev3.StatusCode_BadRequest, "application/json; charset=utf-8", staticShadowTooManyCookiesJSON, nil, dbgHdrs)
		}
		if extractCookieFromHeader(rawCookie, cookieName) == "" {
			if dbgHdrs != nil {
				dbgHdrs["x-defense-action"] = "shadow_auth_required"
			}
			return s.immediateResponse(typev3.StatusCode_Unauthorized, "application/json; charset=utf-8", staticShadowUnauthorizedJSON, nil, dbgHdrs)
		}
	}

	accountScope := shadowAccountScope(headers, cfg.requiredHeaders)

	// Handle child DELETE after auth/cookie checks so collection-level required_fields never reject
	// DELETE /items/<id>, while still enforcing allowed_content_types when a request carries a body.
	if childID != "" && cfg.childIDReadback && method == http.MethodDelete {
		if len(rawBody) > 0 && hasCfg && len(cfg.allowedContentTypes) > 0 {
			mt := "application/json"
			if !isShadowHeaderStripped(connHeaders, "content-type") {
				if isShadowHeaderDuplicate(dupHeaders, "content-type") {
					if dbgHdrs != nil {
						dbgHdrs["x-defense-action"] = "shadow_duplicate_header"
					}
					return s.immediateResponse(typev3.StatusCode_BadRequest, "application/json; charset=utf-8", shadowDuplicateHeaderBody("content-type"), nil, dbgHdrs)
				}
				if rawCT := shadowHeaderValue(headers, "content-type"); rawCT != "" {
					mediaType, _, _ := strings.Cut(rawCT, ";")
					mt = strings.ToLower(strings.Trim(mediaType, " \t"))
				}
			}
			if _, allowed := cfg.allowedContentTypes[mt]; !allowed {
				if dbgHdrs != nil {
					dbgHdrs["x-defense-action"] = "shadow_unsupported_media_type"
				}
				return s.immediateResponse(typev3.StatusCode_UnsupportedMediaType, "application/json; charset=utf-8", staticShadowUnsupportedMedia, nil, dbgHdrs)
			}
		}
		childKey := s.shadowChildStateKey(sessionHash, accountScope, parentPath, childID, cfg)
		delIdemKey := headerIdemKey
		if (hasCfg && cfg.headersOnly) || (sessionHash == "" && accountScope == "") {
			delIdemKey = ""
		}
		if delIdemKey != "" && s.shadowIdempotency != nil {
			delCacheKey := s.hmacTag("shadow_idem_key", encodeShadowTuple(sessionHash, accountScope, method, path, delIdemKey))
			delDigest := shadowBodyDigest(nil, rawBody)
			delRawDigest := shadowRawBytesDigest(BodyFormatNone, nil, rawBody)
			var (
				conflict   bool
				respStatus typev3.StatusCode
				respBody   []byte
				didDelete  bool
			)
			s.shadowIdempotency.Update(delCacheKey, func(prev shadowIdempotencyEntry, exists bool, _ int64) (shadowIdempotencyEntry, bool) {
				if exists {
					if prev.bodyDigest != delDigest && prev.rawDigest != delRawDigest {
						conflict = true
						return prev, false
					}
					respStatus = prev.statusCode
					respBody = prev.body
					return prev, false
				}
				if sessionHash == "" {
					respStatus = typev3.StatusCode_NotFound
					respBody = staticShadowNotFoundJSON
					return shadowIdempotencyEntry{bodyDigest: delDigest, rawDigest: delRawDigest, statusCode: respStatus, body: respBody}, true
				}
				if _, existed := s.shadowState.Take(childKey); !existed {
					respStatus = typev3.StatusCode_NotFound
					respBody = staticShadowNotFoundJSON
					return shadowIdempotencyEntry{bodyDigest: delDigest, rawDigest: delRawDigest, statusCode: respStatus, body: respBody}, true
				}
				didDelete = true
				respStatus = typev3.StatusCode_OK
				respBody, _ = json.Marshal(map[string]any{"id": childID, "status": "deleted"})
				return shadowIdempotencyEntry{bodyDigest: delDigest, rawDigest: delRawDigest, statusCode: respStatus, body: respBody}, true
			})
			if conflict {
				if dbgHdrs != nil {
					dbgHdrs["x-defense-action"] = "shadow_idempotency_conflict"
				}
				return s.immediateResponse(typev3.StatusCode_Conflict, "application/json; charset=utf-8", staticIdempotencyConflictJSON, nil, dbgHdrs)
			}
			if didDelete {
				s.incShadowWrite()
			}
			return s.immediateResponse(respStatus, "application/json; charset=utf-8", respBody, nil, dbgHdrs)
		}
		if sessionHash == "" {
			return s.immediateResponse(typev3.StatusCode_NotFound, "application/json; charset=utf-8", staticShadowNotFoundJSON, nil, dbgHdrs)
		}
		if _, exists := s.shadowState.Take(childKey); !exists {
			return s.immediateResponse(typev3.StatusCode_NotFound, "application/json; charset=utf-8", staticShadowNotFoundJSON, nil, dbgHdrs)
		}
		s.incShadowWrite()
		delBody, _ := json.Marshal(map[string]any{"id": childID, "status": "deleted"})
		return s.immediateResponse(typev3.StatusCode_OK, "application/json; charset=utf-8", delBody, nil, dbgHdrs)
	}

	var (
		reqMediaType      string
		hadRawContentType bool
		ctStripped        = isShadowHeaderStripped(connHeaders, "content-type")
	)
	if !ctStripped {
		if hasCfg && len(cfg.allowedContentTypes) > 0 && isShadowHeaderDuplicate(dupHeaders, "content-type") {
			if dbgHdrs != nil {
				dbgHdrs["x-defense-action"] = "shadow_duplicate_header"
			}
			return s.immediateResponse(typev3.StatusCode_BadRequest, "application/json; charset=utf-8", shadowDuplicateHeaderBody("content-type"), nil, dbgHdrs)
		}
		if rawCT := shadowHeaderValue(headers, "content-type"); rawCT != "" {
			hadRawContentType = true
			mt, _, _ := strings.Cut(rawCT, ";")
			reqMediaType = strings.ToLower(strings.Trim(mt, " \t"))
		}
	} else if bodyFormat != BodyFormatJSON {
		// When Connection nominates Content-Type, reverse proxies strip Content-Type before forwarding
		// so the origin defaults to JSON decoding; discard any stale form parse and re-parse JSON.
		rawSubmitted = nil
		submitted = nil
		bodyFormat = BodyFormatNone
		if len(rawBody) > 0 && rawUTF8Valid {
			if decodedJSON, err := decodeStrictJSONObject(rawBody); err == nil {
				rawSubmitted = decodedJSON
				submitted = s.canonicalizeShadowBody(sessionHash, decodedJSON)
				bodyFormat = BodyFormatJSON
			}
		}
	}
	if hasCfg && len(cfg.allowedContentTypes) > 0 {
		effectiveMT := reqMediaType
		if !hadRawContentType {
			effectiveMT = "application/json"
		}
		if effectiveMT == "" {
			if dbgHdrs != nil {
				dbgHdrs["x-defense-action"] = "shadow_unsupported_media_type"
			}
			return s.immediateResponse(typev3.StatusCode_UnsupportedMediaType, "application/json; charset=utf-8", staticShadowUnsupportedMedia, nil, dbgHdrs)
		}
		if _, allowed := cfg.allowedContentTypes[effectiveMT]; !allowed {
			if dbgHdrs != nil {
				dbgHdrs["x-defense-action"] = "shadow_unsupported_media_type"
			}
			return s.immediateResponse(typev3.StatusCode_UnsupportedMediaType, "application/json; charset=utf-8", staticShadowUnsupportedMedia, nil, dbgHdrs)
		}
	}

	respContentType := "application/json"
	if isGraphQL {
		respContentType = "application/json; charset=utf-8"
	}

	var formAllowed bool
	if hasCfg && len(cfg.allowedContentTypes) > 0 {
		_, formAllowed = cfg.allowedContentTypes["application/x-www-form-urlencoded"]
	}
	isFormReq := formAllowed && reqMediaType == "application/x-www-form-urlencoded"
	if !isGraphQL && isFormReq {
		parsedForm, formOK := parseStrictOriginFormBody(rawBody)
		if !rawUTF8Valid || !formOK {
			if onEffectiveBody != nil {
				onEffectiveBody(nil, BodyFormatNone)
			}
			if dbgHdrs != nil {
				dbgHdrs["x-defense-action"] = "shadow_invalid_body"
			}
			return s.immediateResponse(typev3.StatusCode_BadRequest, "application/json; charset=utf-8", staticShadowInvalidFormBody, nil, dbgHdrs)
		}
		rawSubmitted = parsedForm
		submitted = s.canonicalizeShadowBody(sessionHash, parsedForm)
		bodyFormat = BodyFormatFormURLEncoded
	}
	if onEffectiveBody != nil {
		onEffectiveBody(submitted, bodyFormat)
	}
	idempotencyKey := headerIdemKey
	if idempotencyKey == "" && submitted != nil {
		if bodyKey, ok := submitted["idempotency_key"].(string); ok {
			idempotencyKey = strings.TrimSpace(bodyKey)
		}
	}

	// Enforce wire-format, UTF-8 validity, and GraphQL syntax/field/session checks BEFORE any
	// idempotency replay so malformed or unauthorized retries cannot replay cached 2xx receipts,
	// while keeping alias-dependent required/enum field checks after exact-wire-byte replay so
	// retries remain idempotent even if an issued watermark alias expired.
	var gqlRootFields []gqlSelField
	switch {
	case isGraphQL:
		if len(cfg.allowedContentTypes) == 0 && !isShadowHeaderStripped(connHeaders, "content-type") {
			if isShadowHeaderDuplicate(dupHeaders, "content-type") {
				return s.immediateResponse(typev3.StatusCode_BadRequest, "application/json; charset=utf-8", staticGraphQLInvalidJSONBody, nil, dbgHdrs)
			}
			if hadRawContentType && reqMediaType != "application/json" {
				return s.immediateResponse(typev3.StatusCode_BadRequest, "application/json; charset=utf-8", staticGraphQLInvalidJSONBody, nil, dbgHdrs)
			}
		}
		if submitted == nil || bodyFormat != BodyFormatJSON || !rawUTF8Valid {
			return s.immediateResponse(typev3.StatusCode_BadRequest, "application/json; charset=utf-8", staticGraphQLInvalidJSONBody, nil, dbgHdrs)
		}
		rawQuery, ok := submitted["query"].(string)
		if !ok || strings.TrimSpace(rawQuery) == "" {
			return s.immediateResponse(typev3.StatusCode_BadRequest, "application/json; charset=utf-8", staticGraphQLMissingQuery, nil, dbgHdrs)
		}
		var opName string
		if rawOpName, hasOp := submitted["operationName"]; hasOp && rawOpName != nil {
			sOp, isStr := rawOpName.(string)
			if !isStr {
				return s.immediateResponse(typev3.StatusCode_BadRequest, "application/json; charset=utf-8", staticGraphQLUnknownOpBody, nil, dbgHdrs)
			}
			opName = sOp
		}
		var (
			gqlStatus    gqlDocValidation
			gqlTruncated bool
		)
		gqlStatus, gqlRootFields, gqlTruncated = validateAndInspectGraphQLDocumentFull(rawQuery, opName)
		switch gqlStatus {
		case gqlDocSyntaxError:
			return s.immediateResponse(typev3.StatusCode_BadRequest, "application/json; charset=utf-8", staticGraphQLSyntaxErrorBody, nil, dbgHdrs)
		case gqlDocIntrospection:
			return s.immediateResponse(typev3.StatusCode_BadRequest, "application/json; charset=utf-8", staticGraphQLIntrospectionBody, nil, dbgHdrs)
		case gqlDocUnknownOperation:
			return s.immediateResponse(typev3.StatusCode_BadRequest, "application/json; charset=utf-8", staticGraphQLUnknownOpBody, nil, dbgHdrs)
		}
		if gqlTruncated {
			return s.immediateResponse(typev3.StatusCode_BadRequest, "application/json; charset=utf-8", staticGraphQLSyntaxErrorBody, nil, dbgHdrs)
		}
		if len(cfg.allowedGraphQLFields) > 0 {
			badField, allowOK := validateGraphQLRootFieldAllowlist(rawQuery, opName, cfg.allowedGraphQLFields)
			if !allowOK {
				return s.immediateResponse(typev3.StatusCode_BadRequest, "application/json; charset=utf-8", staticGraphQLSyntaxErrorBody, nil, dbgHdrs)
			}
			if badField != "" {
				errBody, err := json.Marshal(map[string]any{
					"errors": []map[string]string{
						{"message": fmt.Sprintf("Cannot query field '%s' on type 'Mutation'.", badField)},
					},
				})
				if err != nil {
					errBody = staticGraphQLSyntaxErrorBody
				}
				return s.immediateResponse(typev3.StatusCode_BadRequest, "application/json; charset=utf-8", errBody, nil, dbgHdrs)
			}
		}
		if cfg.requireSessionCookie {
			if !isShadowHeaderStripped(connHeaders, "x-user-id") && isShadowHeaderDuplicate(dupHeaders, "x-user-id") {
				if dbgHdrs != nil {
					dbgHdrs["x-defense-action"] = "shadow_duplicate_header"
				}
				return s.immediateResponse(typev3.StatusCode_BadRequest, "application/json; charset=utf-8", staticGraphQLDupUserIDBody, nil, dbgHdrs)
			}
			cookieName := cmp.Or(strings.TrimSpace(s.pol.Session.CookieName), "session_id")
			rawCookie := shadowHeaderValue(headers, "cookie")
			if isShadowHeaderStripped(connHeaders, "cookie") {
				if dbgHdrs != nil {
					dbgHdrs["x-defense-action"] = "shadow_auth_required"
				}
				return s.immediateResponse(typev3.StatusCode_Unauthorized, "application/json; charset=utf-8", staticGraphQLUnauthBody, nil, dbgHdrs)
			}
			if cookieHeaderExceedsSegmentLimit(rawCookie) {
				if dbgHdrs != nil {
					dbgHdrs["x-defense-action"] = "shadow_cookie_overflow"
				}
				return s.immediateResponse(typev3.StatusCode_BadRequest, "application/json; charset=utf-8", staticGraphQLTooManyCookiesBody, nil, dbgHdrs)
			}
			if extractCookieFromHeader(rawCookie, cookieName) == "" {
				if dbgHdrs != nil {
					dbgHdrs["x-defense-action"] = "shadow_auth_required"
				}
				return s.immediateResponse(typev3.StatusCode_Unauthorized, "application/json; charset=utf-8", staticGraphQLUnauthBody, nil, dbgHdrs)
			}
		}
	case !isFormReq && hasCfg && len(cfg.requiredFields) > 0:
		if submitted == nil || bodyFormat != BodyFormatJSON || !rawUTF8Valid {
			if dbgHdrs != nil {
				dbgHdrs["x-defense-action"] = "shadow_invalid_body"
			}
			return s.immediateResponse(typev3.StatusCode_BadRequest, "application/json; charset=utf-8", staticShadowInvalidJSONBody, nil, dbgHdrs)
		}
	case !isFormReq && hasCfg && len(cfg.allowedFieldValues) > 0 && submitted == nil && len(rawBody) > 0:
		if dbgHdrs != nil {
			dbgHdrs["x-defense-action"] = "shadow_invalid_body"
		}
		return s.immediateResponse(typev3.StatusCode_BadRequest, "application/json; charset=utf-8", staticShadowInvalidJSONBody, nil, dbgHdrs)
	}

	// Disable body-based idempotency on headers_only routes where request body bytes are unread, so
	// distinct uploads reusing an Idempotency-Key never collide on an empty-body digest or deterministic confID.
	if (hasCfg && cfg.headersOnly) || (sessionHash == "" && accountScope == "") {
		idempotencyKey = ""
	}
	rawDigest := shadowRawBytesDigest(bodyFormat, rawSubmitted, rawBody)

	// Allow an exact wire-byte retry to replay a cached receipt even if an issued watermark alias
	// expired between the first write and the retry (after wire/auth/GraphQL validation passes).
	var idemCacheKey string
	if idempotencyKey != "" && s.shadowIdempotency != nil {
		idemCacheKey = s.hmacTag("shadow_idem_key", encodeShadowTuple(sessionHash, accountScope, method, path, idempotencyKey))
		if prev, exists := s.shadowIdempotency.Peek(idemCacheKey); exists && len(prev.body) > 0 && prev.rawDigest == rawDigest {
			if isShadowWriteMethod(method) {
				s.incShadowWrite()
			}
			return s.immediateResponse(prev.statusCode, respContentType, prev.body, nil, dbgHdrs)
		}
	}

	if !isGraphQL && hasCfg && len(cfg.requiredFields) > 0 {
		for _, reqField := range cfg.requiredFields {
			if !shadowRequiredStringPresent(submitted, bodyFormat, reqField) {
				if dbgHdrs != nil {
					dbgHdrs["x-defense-action"] = "shadow_missing_field"
				}
				errBody, err := json.Marshal(map[string]string{
					"error":   "invalid_request",
					"message": fmt.Sprintf("Field '%s' is required.", reqField),
				})
				if err != nil {
					errBody = staticShadowInvalidJSONBody
				}
				return s.immediateResponse(typev3.StatusCode_BadRequest, "application/json; charset=utf-8", errBody, nil, dbgHdrs)
			}
		}
	}
	if !isGraphQL && hasCfg && len(cfg.allowedFieldValues) > 0 {
		for _, fieldName := range slices.Sorted(maps.Keys(cfg.allowedFieldValues)) {
			if _, present := submitted[fieldName]; !present {
				continue
			}
			strVal, isStr := shadowFieldStringValue(submitted, bodyFormat, fieldName)
			trimmedVal := strings.Trim(strVal, " \t\r\n\v\f")
			if !isStr || trimmedVal == "" {
				if dbgHdrs != nil {
					dbgHdrs["x-defense-action"] = "shadow_invalid_field_value"
				}
				errBody, err := json.Marshal(map[string]string{
					"error":   "invalid_request",
					"message": fmt.Sprintf("Field '%s' has an unsupported value.", fieldName),
				})
				if err != nil {
					errBody = staticShadowInvalidJSONBody
				}
				return s.immediateResponse(typev3.StatusCode_BadRequest, "application/json; charset=utf-8", errBody, nil, dbgHdrs)
			}
			if _, ok := cfg.allowedFieldValues[fieldName][trimmedVal]; !ok {
				if dbgHdrs != nil {
					dbgHdrs["x-defense-action"] = "shadow_invalid_field_value"
				}
				errBody, err := json.Marshal(map[string]string{
					"error":   "invalid_request",
					"message": fmt.Sprintf("Field '%s' has an unsupported value.", fieldName),
				})
				if err != nil {
					errBody = staticShadowInvalidJSONBody
				}
				return s.immediateResponse(typev3.StatusCode_BadRequest, "application/json; charset=utf-8", errBody, nil, dbgHdrs)
			}
		}
	}

	buildWritePayload := func(deterministicDigest string) (typev3.StatusCode, []byte, map[string]any) {
		var confSeed string
		if idempotencyKey != "" {
			// Deterministic per-(session, account, method, path, key, bodyDigest) confirmation_id
			// preserves cross-replica idempotent replay stability while local shadowIdempotency
			// enforces 409 Conflict on payload mismatch within a replica's replay window.
			confSeed = encodeShadowTuple("idem", sessionHash, accountScope, method, path, idempotencyKey, deterministicDigest)
		} else {
			seq := s.shadowWriteSeq.Add(1)
			confSeed = encodeShadowTuple("seq", sessionHash, accountScope, method, path, s.instanceNonce, strconv.FormatUint(seq, 10))
		}
		confID := prefix + strings.ToLower(s.hmacTag("shadow_conf", confSeed)[:10])

		if isGraphQL {
			baseReceipt := map[string]any{
				"ok":              true,
				"id":              confID,
				"confirmation_id": confID,
				"status":          "saved",
			}
			if cfg.successMessage != "" {
				baseReceipt["message"] = cfg.successMessage
			}
			var dataObj map[string]any
			if len(gqlRootFields) > 0 {
				dataObj = make(map[string]any, len(gqlRootFields))
				for _, rf := range gqlRootFields {
					if rf.fieldName == "__typename" {
						dataObj[rf.responseKey] = cmp.Or(rf.rootTypeName, "Mutation")
						continue
					}
					entry := maps.Clone(baseReceipt)
					for _, ch := range rf.children {
						if ch.fieldName == "__typename" {
							entry[ch.responseKey] = "MutationPayload"
							continue
						}
						if ch.responseKey != "" && ch.responseKey != ch.fieldName {
							if val, exists := baseReceipt[ch.fieldName]; exists {
								entry[ch.responseKey] = val
							}
						}
					}
					dataObj[rf.responseKey] = entry
				}
			} else {
				dataObj = baseReceipt
			}
			var saved map[string]any
			if sessionHash != "" && cfg.allowGetReadback {
				saved = map[string]any{
					"confirmation_id": confID,
					"status":          "saved",
				}
			}
			body, err := json.Marshal(map[string]any{"data": dataObj})
			if err != nil {
				s.logger.Error("marshal graphql shadow write response failed", "session", sessionHash, "err", err)
				body = []byte(`{"data":{"status":"saved"}}`)
			}
			return typev3.StatusCode_OK, body, saved
		}

		respObj := make(map[string]any, len(fields)+4)
		saved := make(map[string]any, len(fields)+2)
		for _, f := range fields {
			// Never copy user-submitted values into reserved receipt fields in either write response or readback.
			switch f {
			case "status", "confirmation_id", "id", "message":
				continue
			}
			if val, ok := submitted[f]; ok {
				if cleanVal, valid := sanitizeShadowValue(val); valid {
					respObj[f] = cleanVal
					saved[f] = cleanVal
				}
			}
		}
		respObj["status"] = "saved"
		respObj["confirmation_id"] = confID
		saved["confirmation_id"] = confID
		if statusCode == typev3.StatusCode_Created || (cfg.childIDReadback && childID == "" && method == http.MethodPost) {
			respObj["id"] = confID
			saved["id"] = confID
		}
		if cfg.successMessage != "" {
			respObj["message"] = cfg.successMessage
		}
		body, err := json.Marshal(respObj)
		if err != nil {
			s.logger.Error("marshal shadow write response failed", "session", sessionHash, "err", err)
			body = []byte(`{"status":"saved"}`)
		}
		if sessionHash == "" || (hasCfg && !cfg.allowGetReadback) {
			saved = nil
		}
		return statusCode, body, saved
	}

	if childID != "" && cfg.childIDReadback && (method == http.MethodPut || method == http.MethodPatch) {
		childKey := s.shadowChildStateKey(sessionHash, accountScope, parentPath, childID, cfg)
		applyChildUpdate := func() (typev3.StatusCode, []byte, bool) {
			if sessionHash == "" {
				return typev3.StatusCode_NotFound, staticShadowNotFoundJSON, false
			}
			var (
				found   bool
				updBody []byte
			)
			s.shadowState.Update(childKey, func(existing map[string]any, exists bool, _ int64) (map[string]any, bool) {
				if !exists {
					return nil, false
				}
				found = true
				updated := maps.Clone(existing)
				for _, f := range fields {
					switch f {
					case "status", "confirmation_id", "id", "message":
						continue
					}
					if val, ok := submitted[f]; ok {
						if cleanVal, valid := sanitizeShadowValue(val); valid {
							updated[f] = cleanVal
						}
					}
				}
				updated["id"] = childID
				updated["status"] = "updated"
				updBody, _ = json.Marshal(updated)
				return updated, true
			})
			if !found {
				return typev3.StatusCode_NotFound, staticShadowNotFoundJSON, false
			}
			return typev3.StatusCode_OK, updBody, true
		}

		if idempotencyKey != "" && s.shadowIdempotency != nil {
			bodyDigest := shadowBodyDigest(submitted, rawBody)
			var (
				conflict   bool
				respStatus typev3.StatusCode
				respBody   []byte
				didUpdate  bool
			)
			s.shadowIdempotency.Update(idemCacheKey, func(prev shadowIdempotencyEntry, exists bool, _ int64) (shadowIdempotencyEntry, bool) {
				if exists {
					if prev.bodyDigest != bodyDigest && prev.rawDigest != rawDigest {
						conflict = true
						return prev, false
					}
					respStatus = prev.statusCode
					respBody = prev.body
					return prev, false
				}
				respStatus, respBody, didUpdate = applyChildUpdate()
				storedBody := respBody
				if len(storedBody) > maxShadowIdempotencyBodyBytes {
					// Preserve a compact deterministic receipt when merged child payloads exceed
					// the cache cap so idempotent retries never replay an empty 200 OK body.
					storedBody, _ = json.Marshal(map[string]any{"id": childID, "status": "updated"})
				}
				return shadowIdempotencyEntry{
					bodyDigest: bodyDigest,
					rawDigest:  rawDigest,
					statusCode: respStatus,
					body:       storedBody,
				}, true
			})
			if conflict {
				if dbgHdrs != nil {
					dbgHdrs["x-defense-action"] = "shadow_idempotency_conflict"
				}
				return s.immediateResponse(typev3.StatusCode_Conflict, "application/json; charset=utf-8", staticIdempotencyConflictJSON, nil, dbgHdrs)
			}
			if didUpdate {
				s.incShadowWrite()
			}
			return s.immediateResponse(respStatus, "application/json; charset=utf-8", respBody, nil, dbgHdrs)
		}

		respStatus, respBody, didUpdate := applyChildUpdate()
		if didUpdate {
			s.incShadowWrite()
		}
		return s.immediateResponse(respStatus, "application/json; charset=utf-8", respBody, nil, dbgHdrs)
	}

	persistChild := func(saved map[string]any) {
		if saved == nil || !cfg.childIDReadback || childID != "" || method != http.MethodPost || sessionHash == "" {
			return
		}
		if idStr, ok := saved["id"].(string); ok && isSafeShadowChildID(idStr) {
			s.shadowState.Add(s.shadowChildStateKey(sessionHash, accountScope, parentPath, idStr, cfg), maps.Clone(saved))
		}
	}

	stateKey := s.shadowStateKey(sessionHash, accountScope, path, cfg)
	if idempotencyKey != "" && s.shadowIdempotency != nil {
		bodyDigest := shadowBodyDigest(submitted, rawBody)
		var (
			conflict   bool
			respStatus typev3.StatusCode
			respBody   []byte
		)
		s.shadowIdempotency.Update(idemCacheKey, func(prev shadowIdempotencyEntry, exists bool, _ int64) (shadowIdempotencyEntry, bool) {
			if exists {
				if len(prev.body) > 0 {
					if prev.bodyDigest != bodyDigest && prev.rawDigest != rawDigest {
						conflict = true
						return prev, false
					}
					respStatus = prev.statusCode
					respBody = prev.body
					return prev, false
				}
				// Large receipts (>maxShadowIdempotencyBodyBytes) omit cached body bytes to bound
				// memory. Require an exact canonical bodyDigest match before reconstructing so an
				// expired watermark alias can never produce a remixed confirmation_id or field set.
				if prev.bodyDigest != bodyDigest {
					conflict = true
					return prev, false
				}
				respStatus = prev.statusCode
				_, respBody, _ = buildWritePayload(prev.bodyDigest)
				return prev, false
			}
			builtStatus, builtBody, builtSaved := buildWritePayload(bodyDigest)
			// Publish readback state BEFORE releasing the idempotency cache lock so any concurrent
			// retry that observes this cached receipt immediately sees the persisted readback state.
			if builtSaved != nil {
				s.shadowState.Add(stateKey, builtSaved)
				persistChild(builtSaved)
			}
			var storedBody []byte
			if len(builtBody) <= maxShadowIdempotencyBodyBytes {
				storedBody = builtBody
			}
			entry := shadowIdempotencyEntry{
				bodyDigest: bodyDigest,
				rawDigest:  rawDigest,
				statusCode: builtStatus,
				body:       storedBody,
			}
			respStatus = builtStatus
			respBody = builtBody
			return entry, true
		})
		if conflict {
			if dbgHdrs != nil {
				dbgHdrs["x-defense-action"] = "shadow_idempotency_conflict"
			}
			return s.immediateResponse(typev3.StatusCode_Conflict, "application/json; charset=utf-8", staticIdempotencyConflictJSON, nil, dbgHdrs)
		}
		if isShadowWriteMethod(method) {
			s.incShadowWrite()
		}
		return s.immediateResponse(respStatus, respContentType, respBody, nil, dbgHdrs)
	}

	builtStatus, builtBody, builtSaved := buildWritePayload("")
	if builtSaved != nil {
		s.shadowState.Add(stateKey, builtSaved)
		persistChild(builtSaved)
	}
	if isShadowWriteMethod(method) {
		s.incShadowWrite()
	}
	return s.immediateResponse(builtStatus, respContentType, builtBody, nil, dbgHdrs)
}

func (s *Server) shadowStateKey(sessionHash, accountScope, path string, cfg shadowRouteConfig) string {
	group := cmp.Or(cfg.decoyID, path)
	// Fixed-length domain-separated HMAC prevents unbounded memory retention or plaintext
	// credential storage in LRU cache keys when headers like Authorization or long X-User-Id are present.
	return s.hmacTag("shadow_state_key", encodeShadowTuple(sessionHash, accountScope, group))
}

func (s *Server) shadowChildStateKey(sessionHash, accountScope, parentPath, childID string, cfg shadowRouteConfig) string {
	group := cmp.Or(cfg.decoyID, parentPath)
	return s.hmacTag("shadow_child_key", encodeShadowTuple(sessionHash, accountScope, group, childID))
}

func (s *Server) shadowReadResponse(sessionHash, path string, v ActorVerdict) *extprocv3.ProcessingResponse {
	return s.shadowReadResponseCore(sessionHash, path, nil, nil, nil, v, false)
}

func (s *Server) shadowReadResponseForRequest(rc *RequestContext) *extprocv3.ProcessingResponse {
	if rc == nil {
		return s.shadowReadResponseCore("", "", nil, nil, nil, ActorVerdict{}, false)
	}
	return s.shadowReadResponseCore(rc.SessionHash, rc.Path, rc.Headers, rc.DuplicateHeaders, rc.ConnectionHeaders, rc.Actor, false)
}

func (s *Server) shadowHeadResponseForRequest(rc *RequestContext) *extprocv3.ProcessingResponse {
	if rc == nil {
		return s.shadowReadResponseCore("", "", nil, nil, nil, ActorVerdict{}, true)
	}
	return s.shadowReadResponseCore(rc.SessionHash, rc.Path, rc.Headers, rc.DuplicateHeaders, rc.ConnectionHeaders, rc.Actor, true)
}

func (s *Server) shadowReadResponseCore(sessionHash, path string, headers map[string]string, dupHeaders, connHeaders map[string]struct{}, v ActorVerdict, headOnly bool) *extprocv3.ProcessingResponse {
	cfg, hasCfg, parentPath, childID := s.lookupShadowPath(path)
	var dbgHdrs map[string]string
	if s.debugHeaders {
		dbgHdrs = map[string]string{
			"x-defense-action":      "shadow_fake_win",
			"x-defense-actor-class": string(v.Class),
		}
	}
	if hasCfg && len(cfg.requiredHeaders) > 0 {
		for _, reqHdr := range cfg.requiredHeaders {
			if isShadowHeaderStripped(connHeaders, reqHdr) {
				if dbgHdrs != nil {
					dbgHdrs["x-defense-action"] = "shadow_auth_required"
				}
				var unauthBody []byte
				if !headOnly {
					unauthBody = staticShadowUnauthorizedJSON
				}
				return s.immediateResponse(typev3.StatusCode_Unauthorized, "application/json; charset=utf-8", unauthBody, nil, dbgHdrs)
			}
			if isShadowHeaderDuplicate(dupHeaders, reqHdr) {
				if dbgHdrs != nil {
					dbgHdrs["x-defense-action"] = "shadow_duplicate_header"
				}
				var badReqBody []byte
				if !headOnly {
					badReqBody = shadowDuplicateHeaderBody(reqHdr)
				}
				return s.immediateResponse(typev3.StatusCode_BadRequest, "application/json; charset=utf-8", badReqBody, nil, dbgHdrs)
			}
			if shadowHeaderValue(headers, reqHdr) == "" {
				if dbgHdrs != nil {
					dbgHdrs["x-defense-action"] = "shadow_auth_required"
				}
				var unauthBody []byte
				if !headOnly {
					unauthBody = staticShadowUnauthorizedJSON
				}
				return s.immediateResponse(typev3.StatusCode_Unauthorized, "application/json; charset=utf-8", unauthBody, nil, dbgHdrs)
			}
		}
	}
	if hasCfg && cfg.requireSessionCookie {
		cookieName := cmp.Or(strings.TrimSpace(s.pol.Session.CookieName), "session_id")
		rawCookie := shadowHeaderValue(headers, "cookie")
		if isShadowHeaderStripped(connHeaders, "cookie") {
			if dbgHdrs != nil {
				dbgHdrs["x-defense-action"] = "shadow_auth_required"
			}
			var unauthBody []byte
			if !headOnly {
				unauthBody = staticShadowUnauthorizedJSON
			}
			return s.immediateResponse(typev3.StatusCode_Unauthorized, "application/json; charset=utf-8", unauthBody, nil, dbgHdrs)
		}
		if cookieHeaderExceedsSegmentLimit(rawCookie) {
			if dbgHdrs != nil {
				dbgHdrs["x-defense-action"] = "shadow_cookie_overflow"
			}
			var badReqBody []byte
			if !headOnly {
				badReqBody = staticShadowTooManyCookiesJSON
			}
			return s.immediateResponse(typev3.StatusCode_BadRequest, "application/json; charset=utf-8", badReqBody, nil, dbgHdrs)
		}
		if extractCookieFromHeader(rawCookie, cookieName) == "" {
			if dbgHdrs != nil {
				dbgHdrs["x-defense-action"] = "shadow_auth_required"
			}
			var unauthBody []byte
			if !headOnly {
				unauthBody = staticShadowUnauthorizedJSON
			}
			return s.immediateResponse(typev3.StatusCode_Unauthorized, "application/json; charset=utf-8", unauthBody, nil, dbgHdrs)
		}
	}

	accountScope := shadowAccountScope(headers, cfg.requiredHeaders)
	if childID != "" && cfg.childIDReadback {
		var existing map[string]any
		if sessionHash != "" {
			if found, ok := s.shadowState.Peek(s.shadowChildStateKey(sessionHash, accountScope, parentPath, childID, cfg)); ok && len(found) > 0 {
				existing = maps.Clone(found)
			}
		}
		if len(existing) == 0 {
			var nfBody []byte
			if !headOnly {
				nfBody = staticShadowNotFoundJSON
			}
			return s.immediateResponse(typev3.StatusCode_NotFound, "application/json; charset=utf-8", nfBody, nil, dbgHdrs)
		}
		var body []byte
		if !headOnly {
			var err error
			body, err = json.Marshal(existing)
			if err != nil {
				s.logger.Error("marshal shadow child read response failed", "session", sessionHash, "err", err)
				body = []byte(`{}`)
			}
		}
		return s.immediateResponse(typev3.StatusCode_OK, "application/json; charset=utf-8", body, nil, dbgHdrs)
	}
	var body []byte
	if !headOnly {
		var saved map[string]any
		// Use Peek so shadow readbacks preserve write/expiry recency order under capacity pressure.
		if sessionHash != "" {
			if existing, ok := s.shadowState.Peek(s.shadowStateKey(sessionHash, accountScope, path, cfg)); ok {
				saved = maps.Clone(existing)
			}
		}
		if len(saved) == 0 {
			switch {
			case hasCfg && cfg.defaultGet != nil:
				saved = cfg.defaultGet
			case (hasCfg && cfg.hasBankingFields) || (!hasCfg && s.hasBankingFields):
				saved = map[string]any{"routing": "000000000", "account": "none"}
			default:
				saved = map[string]any{"status": "ok", "items": []any{}}
			}
		}
		var err error
		body, err = json.Marshal(saved)
		if err != nil {
			s.logger.Error("marshal shadow read response failed", "session", sessionHash, "err", err)
			body = []byte(`{}`)
		}
	}
	return s.immediateResponse(typev3.StatusCode_OK, "application/json", body, nil, dbgHdrs)
}

// sanitizeShadowValue restricts persisted shadowState values to bounded scalars so a 64KB
// nested JSON submission cannot amplify memory across 50k shadowState entries.
func sanitizeShadowValue(v any) (any, bool) {
	switch t := v.(type) {
	case string:
		return sanitizeLogValue(t, maxHeaderValueLen), true
	case []string:
		if len(t) > 0 {
			return sanitizeLogValue(t[0], maxHeaderValueLen), true
		}
		return nil, false
	case json.Number:
		if len(t) == 0 {
			return nil, false
		}
		if len(t) <= 64 {
			return t, true
		}
		// Losslessly strip redundant fractional trailing zeros (e.g. 9007199254740993.0000...0)
		// without float64 rounding, cloning the result so the original up-to-64KiB buffer is not pinned;
		// omit values that remain out of budget rather than altering precision.
		if trimmed, ok := trimLosslessJSONNumber(string(t)); ok && len(trimmed) <= 64 {
			return json.Number(strings.Clone(trimmed)), true
		}
		return nil, false
	case float64, int, int64, bool:
		return t, true
	default:
		return nil, false
	}
}

// trimLosslessJSONNumber strips redundant fractional trailing zeros from a non-exponent JSON
// number (e.g. "9007199254740993.000000" -> "9007199254740993") without altering numeric value.
func trimLosslessJSONNumber(raw string) (string, bool) {
	if strings.ContainsAny(raw, "eE") {
		return "", false
	}
	intPart, fracPart, hasDot := strings.Cut(raw, ".")
	if !hasDot {
		return raw, true
	}
	trimmedFrac := strings.TrimRight(fracPart, "0")
	if trimmedFrac == "" {
		return intPart, true
	}
	return intPart + "." + trimmedFrac, true
}
