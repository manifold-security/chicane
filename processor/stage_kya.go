package processor

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	kyaMaxSkewSeconds = 60

	// MonitorTokenHeader is the stripped static bearer header verified in constant time against
	// EXTPROC_MONITOR_TOKENS / EXTPROC_MONITOR_POLICY_TOKENS for read-only non-decoy synthetic checks
	// (such as external synthetic uptime checks that cannot sign per-request ±60s KYA nonces).
	MonitorTokenHeader = "x-chicane-monitor-token"
)

// KYAStage verifies symmetric HMAC-SHA256 KYA headers (±60s freshness + anti-replay nonce +
// body SHA-256 binding on protected mutations) so authorized agents bypass deception stages.
type KYAStage struct{ srv *Server }

func (s *KYAStage) Name() string { return "kya_verify" }

func (s *KYAStage) OnRequestHeaders(rc *RequestContext) Decision {
	contentHash, nonce, ts, ok := s.srv.verifyKYA(rc.Headers, rc.Method, rc.RawPath)
	if !ok {
		return Decision{Kind: DecisionContinue}
	}
	if !kyaTimestampFresh(ts) {
		// The signature is right and only its timestamp is off. The request gets no bypass, but
		// CognitiveProbeStage must not treat its sender as an unsigned caller.
		rc.KYAStaleBodySHA256 = contentHash
		s.srv.logTelemetry(rc, "kya_timestamp_out_of_window",
			slog.String("kya.key_id", sanitizeLogValue(rc.Headers["x-kya-key-id"], 128)),
			slog.Int64("kya.clock_offset_seconds", ts-time.Now().Unix()),
		)
		return Decision{Kind: DecisionContinue}
	}
	// For protected write routes, defer BypassFurther & nonce consumption until body SHA-256 matches x-kya-content-sha256.
	if rc.IsProtected {
		rc.KYABodySHA256 = contentHash
		rc.KYANonce = nonce
		rc.KYATimestamp = ts
		return Decision{Kind: DecisionContinue}
	}
	if !s.srv.consumeKYANonce(nonce) {
		s.srv.logTelemetry(rc, "kya_replay_rejected")
		return Decision{Kind: DecisionContinue}
	}
	s.srv.incKYAVerified()
	s.srv.recordActorClass(ActorAIAgent)
	rc.KYAVerified = true
	rc.BypassFurther = true
	var hdrs map[string]string
	if s.srv.debugHeaders {
		hdrs = map[string]string{"x-defense-action": "kya_verified"}
	}
	return Decision{
		Kind:           DecisionBypass,
		HeaderMutation: hdrs,
	}
}

func (s *KYAStage) OnRequestBody(rc *RequestContext) Decision {
	if rc.KYABodySHA256 == "" || rc.BodyOversized {
		return Decision{Kind: DecisionContinue}
	}
	// Re-check timestamp freshness in the body phase so a slow-dripped body frame cannot bypass after expiry.
	if !kyaTimestampFresh(rc.KYATimestamp) {
		rc.KYAStaleBodySHA256 = rc.KYABodySHA256
		s.srv.logTelemetry(rc, "kya_body_timestamp_expired")
		return Decision{Kind: DecisionContinue}
	}
	var expectedHash [sha256.Size]byte
	if len(rc.KYABodySHA256) != sha256.Size*2 {
		s.srv.logTelemetry(rc, "kya_body_hash_mismatch")
		return Decision{Kind: DecisionContinue}
	}
	if _, err := hex.Decode(expectedHash[:], []byte(rc.KYABodySHA256)); err != nil {
		s.srv.logTelemetry(rc, "kya_body_hash_mismatch")
		return Decision{Kind: DecisionContinue}
	}
	sum := sha256.Sum256(rc.RawBody)
	if !hmac.Equal(sum[:], expectedHash[:]) {
		s.srv.logTelemetry(rc, "kya_body_hash_mismatch")
		return Decision{Kind: DecisionContinue}
	}
	if !s.srv.consumeKYANonce(rc.KYANonce) {
		s.srv.logTelemetry(rc, "kya_replay_rejected")
		return Decision{Kind: DecisionContinue}
	}
	s.srv.incKYAVerified()
	s.srv.recordActorClass(ActorAIAgent)
	rc.KYAVerified = true
	rc.BypassFurther = true
	return Decision{Kind: DecisionBypass}
}

// kyaTimestampFresh reports whether a signed timestamp is inside the accepted window.
func kyaTimestampFresh(ts int64) bool {
	delta := time.Now().Unix() - ts
	return delta >= -kyaMaxSkewSeconds && delta <= kyaMaxSkewSeconds
}

// hasStaleKYASignature reports whether the request carries a valid KYA signature over this exact
// body whose timestamp is outside the accepted window.
func hasStaleKYASignature(rc *RequestContext) bool {
	if rc.KYAStaleBodySHA256 == "" || rc.BodyOversized {
		return false
	}
	sum := sha256.Sum256(rc.RawBody)
	return strings.EqualFold(hex.EncodeToString(sum[:]), rc.KYAStaleBodySHA256)
}

func appendLengthPrefixedFields(fields ...string) string {
	total := len(fields) * 6
	for _, f := range fields {
		total += len(f)
	}
	var b strings.Builder
	b.Grow(total)
	for i, v := range fields {
		if i > 0 {
			b.WriteByte('|')
		}
		b.WriteString(strconv.Itoa(len(v)))
		b.WriteByte(':')
		b.WriteString(v)
	}
	return b.String()
}

// buildKYAMACInputV1 constructs the legacy single-policy canonical HMAC input (no policy audience).
func buildKYAMACInputV1(keyID, method, rawPath, tsRaw, contentHash, reqNonce string) string {
	return appendLengthPrefixedFields(keyID, method, rawPath, tsRaw, contentHash, reqNonce)
}

// buildKYAMACInput constructs the v2 audience-bound canonical HMAC input (length-prefixed),
// binding every signature to the target policy name so a signature minted for one site can never
// be replayed against another site served by a multi-policy Router.
func buildKYAMACInput(audience, keyID, method, rawPath, tsRaw, contentHash, reqNonce string) string {
	return appendLengthPrefixedFields(audience, keyID, method, rawPath, tsRaw, contentHash, reqNonce)
}

// verifyKYA validates symmetric HMAC-SHA256 KYA headers and returns the signed body hash, the replay key
// and the timestamp. Callers check the timestamp with kyaTimestampFresh before granting anything.
// Multi-policy deployments strictly enforce audience-bound v2 MACs (never accepting audience-less v1
// signatures across policies). Single-policy deployments accept both v2 (x-kya-version: 2) and legacy v1
// so existing single-policy signers survive rolling upgrades without disruption.
func (s *Server) verifyKYA(hdrs map[string]string, method string, rawPath string) (string, string, int64, bool) {
	keyID := hdrs["x-kya-key-id"]
	tsRaw := hdrs["x-kya-timestamp"]
	sig := hdrs["x-kya-signature"]
	secret, ok := s.pol.KYAKeys[keyID]
	if !ok || strings.TrimSpace(secret) == "" || tsRaw == "" || sig == "" {
		return "", "", 0, false
	}
	ts, err := strconv.ParseInt(tsRaw, 10, 64)
	if err != nil {
		return "", "", 0, false
	}
	contentHash := hdrs["x-kya-content-sha256"]
	if method != http.MethodGet && method != http.MethodHead && contentHash == "" {
		return "", "", 0, false
	}
	// Optional client-supplied x-kya-nonce lets callers safely retry identical requests within the same second.
	reqNonce := hdrs["x-kya-nonce"]
	var macInput string
	var replayKeyPrefix string
	switch strings.TrimSpace(hdrs["x-kya-version"]) {
	case "2":
		macInput = buildKYAMACInput(s.pol.Name, keyID, method, rawPath, tsRaw, contentHash, reqNonce)
		replayKeyPrefix = "v2:" + s.pol.Name + "|"
	case "", "1":
		// Keep KYA version semantics fixed: v1 (or omitted) is always audience-less and is rejected
		// in multi-policy routers so signers must explicitly migrate to x-kya-version: 2 first.
		if s.multiPolicy {
			return "", "", 0, false
		}
		macInput = buildKYAMACInputV1(keyID, method, rawPath, tsRaw, contentHash, reqNonce)
	default:
		return "", "", 0, false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(macInput))
	var sum [sha256.Size]byte
	mac.Sum(sum[:0])
	var sigBytes [sha256.Size]byte
	if len(sig) != sha256.Size*2 {
		return "", "", 0, false
	}
	if _, err := hex.Decode(sigBytes[:], []byte(sig)); err != nil {
		return "", "", 0, false
	}
	if !hmac.Equal(sum[:], sigBytes[:]) {
		return "", "", 0, false
	}
	// Key replay detection on signature version + audience + canonical lowercase hex so case permutations
	// map to the same entry AND v2 replay keys stay identical even when adding/removing secondary policies.
	return contentHash, replayKeyPrefix + keyID + "|" + hex.EncodeToString(sigBytes[:]), ts, true
}

// MonitorBypassStage runs AFTER CanaryReplayStage and DecisionBusStage so canary-token / synthetic
// credential replays and active session/IP/JA4 containment decisions always take precedence before
// an allowlisted GET/HEAD synthetic health probe receives operational bypass.
type MonitorBypassStage struct{ srv *Server }

func (s *MonitorBypassStage) Name() string { return "monitor_bypass" }

func (s *Server) isMonitorBypassEligible(rc *RequestContext) bool {
	if s == nil || rc == nil || !rc.MonitorVerified || rc.SuspiciousPath || rc.IsProtected {
		return false
	}
	if rc.RawMethod != http.MethodGet && rc.RawMethod != http.MethodHead {
		return false
	}
	rawPathPart, _, _ := strings.Cut(rc.RawPath, "?")
	return rawPathPart == rc.Path && s.isMonitorAllowedPath(rc.Path)
}

func (s *MonitorBypassStage) OnRequestHeaders(rc *RequestContext) Decision {
	if !s.srv.isMonitorBypassEligible(rc) {
		return Decision{Kind: DecisionContinue}
	}
	if rc.ActiveDecision != nil || rc.CanaryTripped || rc.CanaryReplayObserved || s.srv.isShadowed(rc.SessionHash) {
		return Decision{Kind: DecisionContinue}
	}
	s.srv.incMonitorVerified()
	s.srv.recordActorClass(rc.Actor.Class)
	rc.MonitorBypassed = true
	rc.BypassFurther = true
	var hdrs map[string]string
	if s.srv.debugHeaders {
		hdrs = map[string]string{"x-defense-action": "monitor_verified"}
	}
	return Decision{
		Kind:           DecisionBypass,
		HeaderMutation: hdrs,
	}
}

func (s *Server) isMonitorAllowedPath(path string) bool {
	if len(s.monitorAllowPaths) == 0 {
		return false
	}
	_, ok := s.monitorAllowPaths[path]
	return ok
}

func isValidHTTPMethodToken(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		isAlphaNum := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if isAlphaNum {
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

func isValidKYAHeaderFieldValue(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		// Reject CTLs (including CR/LF/NUL/TAB/DEL) and non-ASCII bytes so Go's HTTP transport
		// always sends the exact signed bytes without normalization or rejection.
		if c < 0x20 || c >= 0x7f {
			return false
		}
	}
	return true
}

func isValidOriginFormTarget(rawPath string) bool {
	if !strings.HasPrefix(rawPath, "/") || strings.ContainsAny(rawPath, "# \t\r\n") {
		return false
	}
	for i := range len(rawPath) {
		c := rawPath[i]
		if c <= 0x20 || c >= 0x7f {
			return false
		}
	}
	u, err := url.ParseRequestURI(rawPath)
	if err != nil || u.Scheme != "" || u.Host != "" || u.Opaque != "" {
		return false
	}
	return u.RequestURI() == rawPath
}

// SignKYAV2Headers signs an audience-bound v2 KYA request header set using HMAC-SHA256.
// Callers supply the exact target policy name (audience), key ID, >=16-char secret, HTTP method,
// already-escaped origin-form request target (including any ?query, without URL #fragments),
// optional request body bytes, timestamp, and optional nonce.
func SignKYAV2Headers(policyName, keyID, secret, method, rawPath string, body []byte, now time.Time, nonce string) (map[string]string, error) {
	if strings.TrimSpace(policyName) == "" {
		return nil, errors.New("policy name (audience) is required")
	}
	keyID = strings.TrimSpace(keyID)
	if !isValidKYAHeaderFieldValue(keyID) {
		return nil, errors.New("key ID must be 1..256 printable ASCII characters without control characters")
	}
	if strings.TrimSpace(secret) != secret {
		return nil, errors.New("KYA secret must not have leading or trailing whitespace")
	}
	if len(secret) < minKYASecretLen {
		return nil, fmt.Errorf("KYA secret must be at least %d characters", minKYASecretLen)
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if !isValidHTTPMethodToken(method) {
		return nil, fmt.Errorf("HTTP method %q must be 1..64 RFC 9110 token characters", method)
	}
	rawPath = strings.TrimSpace(rawPath)
	if !isValidOriginFormTarget(rawPath) {
		return nil, fmt.Errorf("raw path %q must be a valid already-escaped ASCII origin-form target starting with '/' (percent-encode '#' as %%23 and non-ASCII bytes)", rawPath)
	}
	nonce = strings.TrimSpace(nonce)
	if nonce == "" {
		nonce = rand.Text()
	} else if !isValidKYAHeaderFieldValue(nonce) {
		return nil, errors.New("nonce must be 1..256 printable ASCII characters without control characters")
	}
	sum := sha256.Sum256(body)
	contentHash := hex.EncodeToString(sum[:])
	tsRaw := strconv.FormatInt(now.Unix(), 10)
	macInput := buildKYAMACInput(policyName, keyID, method, rawPath, tsRaw, contentHash, nonce)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(macInput))
	sig := hex.EncodeToString(mac.Sum(nil))

	out := map[string]string{
		"X-KYA-Version":        "2",
		"X-KYA-Key-Id":         keyID,
		"X-KYA-Timestamp":      tsRaw,
		"X-KYA-Nonce":          nonce,
		"X-KYA-Content-SHA256": contentHash,
		"X-KYA-Signature":      sig,
	}
	return out, nil
}
