package processor

import (
	"bytes"
	"cmp"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
)

const (
	defaultSyntheticCloudProvider    = "aws-sts"
	defaultSyntheticCloudRoleName    = "platform-backup-ro"
	defaultSyntheticCloudRegion      = "us-east-1"
	defaultSyntheticCloudPrefix      = "cld_"
	defaultSyntheticCloudPresignPath = "/internal/storage/presign"
	maxSyntheticCloudPresignPaths    = 16
	maxSyntheticCloudStringLen       = 64
	maxSyntheticCloudPrefixLen       = 24
	maxSyntheticCloudURLLen          = 256
	// Real AWS temporary STS AccessKeyIds are 20 chars: "ASIA" + 16 RFC 4648 base32 chars
	// encoding 10 bytes (bits [1..40] = 40-bit AWS account ID; SHA-256(raw)[:6] = 12-hex registered
	// canary token). Legacy rolling-upgrade keys used the constant "ASIAQ7MZ" prefix.
	syntheticCloudAccessKeyTypePrefix = "ASIA"
	syntheticCloudAccessKeyPrefix     = "ASIAQ7MZ"
	syntheticCloudAccessKeyLen        = 20
	// Real AWS STS session tokens start with Base64("!\n\torigin_ec") == "IQoJb3JpZ2luX2Vj" followed
	// by an opaque binary payload (~464 chars of pure standard Base64 with no dot separator).
	syntheticCloudSTSV2B64Prefix = "IQoJb3JpZ2luX2Vj"
	syntheticCloudSTSV2RawBytes  = 347 // encodes to 464 standard Base64 chars ending in "="
	// Legacy rolling-upgrade prefix marker for pre-v2 dot-separated STS tokens.
	syntheticCloudSTSFormatB32Prefix = "IQoJb3JpZ2luX2VjF"
	// AWS SigV4 allows up to 15 minutes of clock skew before returning RequestTimeTooSkewed.
	syntheticCloudMaxClockSkew = 15 * time.Minute
)

var syntheticCloudSTSV2Header = []byte{0x21, 0x0a, 0x09, 'o', 'r', 'i', 'g', 'i', 'n', '_', 'e', 'c', 0x12, 0x01, 0x02}

// encodeCloudAccessKeyForAccount builds a 20-char AWS temporary STS AccessKeyId ("ASIA" + 16
// RFC 4648 base32 chars) whose documented 40-bit account-ID field encodes accountID exactly
// (spanning the full 000000000000–999999999999 range with no fleet-wide prefix fingerprint).
// The registered 12-hex canary token is the truncated SHA-256 of all 10 decoded key bytes so
// every lookup commits to the full AccessKeyId (account ID + per-request entropy).
func encodeCloudAccessKeyForAccount(accountID uint64, hmacHex string) (accessKeyID, bareCanaryHex string) {
	var entropy [6]byte
	if len(hmacHex) >= 12 {
		_, _ = hex.Decode(entropy[:], []byte(hmacHex[:12]))
	}
	acct40 := accountID % 1_000_000_000_000
	z := (uint64(1) << 47) | (acct40 << 7) | uint64(entropy[0]&0x7F)
	var raw [10]byte
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], z<<16)
	copy(raw[:6], buf[:6])
	copy(raw[6:10], entropy[1:5])
	sum := sha256.Sum256(raw[:])
	return syntheticCloudAccessKeyTypePrefix + base32.StdEncoding.EncodeToString(raw[:]),
		strings.ToUpper(hex.EncodeToString(sum[:6]))
}

// decodeCloudAccessKeyV2CanaryHex maps a 20-char "ASIA" + 16-base32 AccessKeyId to its canonical
// uppercase 12-hex registered canary token (SHA-256 over all 10 decoded bytes, binding the full
// account ID and entropy bits).
func decodeCloudAccessKeyV2CanaryHex(accessKeyID string) (string, bool) {
	if len(accessKeyID) != syntheticCloudAccessKeyLen || !strings.EqualFold(accessKeyID[:4], syntheticCloudAccessKeyTypePrefix) {
		return "", false
	}
	var b32 [16]byte
	for i := range 16 {
		c := accessKeyID[4+i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		if (c < 'A' || c > 'Z') && (c < '2' || c > '7') {
			return "", false
		}
		b32[i] = c
	}
	var decoded [10]byte
	n, err := base32.StdEncoding.Decode(decoded[:], b32[:])
	if err != nil || n < 10 || (decoded[0]&0x80) == 0 {
		return "", false
	}
	sum := sha256.Sum256(decoded[:])
	var hexBuf [canaryTokenLen]byte
	hex.Encode(hexBuf[:], sum[:6])
	for i := range hexBuf {
		if hexBuf[i] >= 'a' && hexBuf[i] <= 'f' {
			hexBuf[i] -= 'a' - 'A'
		}
	}
	return string(hexBuf[:]), true
}

// encodeCloudAccessKeySuffix encodes 60 bits from a >=16-hex HMAC digest into 12 base32 chars
// (legacy ASIAQ7MZ format retained for rolling-upgrade decoding compatibility).
func encodeCloudAccessKeySuffix(hmacHex string) string {
	var raw [8]byte
	if len(hmacHex) >= 16 {
		_, _ = hex.Decode(raw[:], []byte(hmacHex[:16]))
	}
	return base32.StdEncoding.EncodeToString(raw[:])[:canaryTokenLen]
}

// decodeCloudAccessKeyCanaryHex decodes a 12-char RFC 4648 base32 AccessKeyId suffix back into
// the uppercase 12-hex registered canary token (first 48 bits).
func decodeCloudAccessKeyCanaryHex(suffix string) (string, bool) {
	if len(suffix) != canaryTokenLen {
		return "", false
	}
	var b32 [16]byte
	for i := range canaryTokenLen {
		c := suffix[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		if (c < 'A' || c > 'Z') && (c < '2' || c > '7') {
			return "", false
		}
		b32[i] = c
	}
	b32[12], b32[13], b32[14], b32[15] = 'A', 'A', 'A', 'A'
	var decoded [10]byte
	n, err := base32.StdEncoding.Decode(decoded[:], b32[:])
	if err != nil || n < 6 {
		return "", false
	}
	var hexBuf [canaryTokenLen]byte
	hex.Encode(hexBuf[:], decoded[:6])
	for i := range hexBuf {
		if hexBuf[i] >= 'a' && hexBuf[i] <= 'f' {
			hexBuf[i] -= 'a' - 'A'
		}
	}
	return string(hexBuf[:]), true
}

func awsURIEncode(s string, encodeSlash bool) string {
	var b strings.Builder
	b.Grow(len(s))
	const hexDigits = "0123456789ABCDEF"
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' || (!encodeSlash && c == '/') {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexDigits[c>>4])
		b.WriteByte(hexDigits[c&0x0F])
	}
	return b.String()
}

func awsCanonicalQueryString(vals url.Values) string {
	type kv struct{ k, v string }
	pairs := make([]kv, 0, len(vals))
	for k, vs := range vals {
		if k == "X-Amz-Signature" {
			continue
		}
		ek := awsURIEncode(k, true)
		if len(vs) == 0 {
			pairs = append(pairs, kv{k: ek, v: ""})
			continue
		}
		for _, v := range vs {
			pairs = append(pairs, kv{k: ek, v: awsURIEncode(v, true)})
		}
	}
	slices.SortFunc(pairs, func(a, b kv) int {
		if c := cmp.Compare(a.k, b.k); c != 0 {
			return c
		}
		return cmp.Compare(a.v, b.v)
	})
	var b strings.Builder
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.k)
		b.WriteByte('=')
		b.WriteString(p.v)
	}
	return b.String()
}

func hmacSHA256Bytes(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

// computeS3PresignSigV4 computes the standard AWS S3 Signature Version 4 query-string signature
// (AWS4-HMAC-SHA256, host-only signed headers, UNSIGNED-PAYLOAD) so issued PresignedBackupUrls
// pass offline verification using the issued SecretAccessKey and wire host/path/query.
func computeS3PresignSigV4(secretKey, method, host, canonicalURI string, queryParams url.Values, amzDate, region string) string {
	if len(amzDate) < 8 {
		return ""
	}
	dateStamp := amzDate[:8]
	canonURI := awsURIEncode(canonicalURI, false)
	if canonURI == "" {
		canonURI = "/"
	}
	canonQuery := awsCanonicalQueryString(queryParams)
	lowerHost := strings.ToLower(strings.TrimSpace(host))
	canonReq := strings.ToUpper(method) + "\n" +
		canonURI + "\n" +
		canonQuery + "\n" +
		"host:" + lowerHost + "\n" +
		"\n" +
		"host\n" +
		"UNSIGNED-PAYLOAD"
	reqHash := sha256.Sum256([]byte(canonReq))
	scope := dateStamp + "/" + region + "/s3/aws4_request"
	stringToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(reqHash[:])

	kDate := hmacSHA256Bytes([]byte("AWS4"+secretKey), []byte(dateStamp))
	kRegion := hmacSHA256Bytes(kDate, []byte(region))
	kService := hmacSHA256Bytes(kRegion, []byte("s3"))
	kSigning := hmacSHA256Bytes(kService, []byte("aws4_request"))
	return hex.EncodeToString(hmacSHA256Bytes(kSigning, []byte(stringToSign)))
}

type s3ErrorXML struct {
	XMLName   xml.Name `xml:"Error"`
	Code      string   `xml:"Code"`
	Message   string   `xml:"Message"`
	Resource  string   `xml:"Resource,omitempty"`
	RequestID string   `xml:"RequestId"`
	HostID    string   `xml:"HostId"`
}

func marshalS3ErrorXML(code, message, resource, requestID, hostID string) []byte {
	raw, err := xml.Marshal(s3ErrorXML{
		Code:      code,
		Message:   message,
		Resource:  resource,
		RequestID: requestID,
		HostID:    hostID,
	})
	if err != nil {
		return []byte(`<?xml version="1.0" encoding="UTF-8"?><Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>`)
	}
	return append([]byte(xml.Header), raw...)
}

type syntheticCloudRuntime struct {
	decoyIdx              int
	decoyID               string
	credPaths             []string
	primaryCredPath       string
	presignPaths          []string
	primaryPresign        string
	provider              string
	roleName              string
	region                string
	bucketName            string
	tokenPrefix           string
	authEndpoint          string
	unlockEndpoint        string
	nextURL               string
	leakPresignedOnDenied bool
	dripBytesPerSec       int
	dripMaxDurationMs     int
}

// SyntheticCloudTrapStage implements a zero-LLM, stateless two-hop cloud/SSRF labyrinth trap:
//   - Credential paths (d.Paths) serve realistic AWS-STS-style temporary credentials carrying an
//     embedded registered 12-hex canary token inside AccessKeyId ("ASIA<16B32>") plus a signed
//     PresignedBackupUrl pointing to presign_paths.
//   - Presign paths (synthetic_cloud.presign_paths) verify the stateless HMAC X-Amz-Signature (or
//     a minted synthetic JWT) and serve a persona-coherent fake encrypted backup manifest carrying
//     a second registered canary lease and funneling into active auth/unlock/labyrinth traps.
type SyntheticCloudTrapStage struct {
	srv   *Server
	nowFn func() time.Time
}

func (s *SyntheticCloudTrapStage) Name() string { return "synthetic_cloud_trap" }

func (s *SyntheticCloudTrapStage) now() time.Time {
	if s != nil && s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

func (s *SyntheticCloudTrapStage) s3RequestID(rc *RequestContext, cloud syntheticCloudRuntime, op string) string {
	var raw [10]byte
	if _, err := rand.Read(raw[:]); err != nil {
		seed := ""
		path := ""
		if rc != nil {
			seed = rc.SessionHash
			path = rc.Path
		}
		tagHex := s.srv.hmacTag("scloud:reqid", cloud.decoyID+"|"+path+"|"+seed+"|"+op)
		_, _ = hex.Decode(raw[:], []byte(tagHex[:20]))
	}
	return base32.StdEncoding.EncodeToString(raw[:])[:16]
}

func (s *SyntheticCloudTrapStage) s3HostID(decoyID, reqID string) string {
	tagHex := s.srv.hmacTag("scloud:hostid", decoyID+"|"+reqID)
	var raw [32]byte
	_, _ = hex.Decode(raw[:], []byte(tagHex[:64]))
	return base64.StdEncoding.EncodeToString(raw[:])
}

func (s *Server) isSyntheticCloudPath(p string) bool {
	if s == nil {
		return false
	}
	if _, ok := s.syntheticCloudByPath[p]; ok {
		return true
	}
	_, ok := s.syntheticCloudPresignByPath[p]
	return ok
}

func (s *Server) handlesSyntheticCloud(rc *RequestContext) bool {
	return s != nil && rc != nil && !rc.KYAVerified && !rc.ScannerAllowlisted && !rc.IsProtected && s.isSyntheticCloudPath(rc.Path)
}

func (s *Server) syntheticCloudChecksLureHeaders(rc *RequestContext) bool {
	if !s.handlesSyntheticCloud(rc) {
		return false
	}
	wireMethod := cmp.Or(rc.RawMethod, rc.Method)
	if _, isCred := s.syntheticCloudByPath[rc.Path]; isCred {
		return wireMethod == http.MethodGet || wireMethod == http.MethodHead || wireMethod == http.MethodPost
	}
	if _, isPresign := s.syntheticCloudPresignByPath[rc.Path]; isPresign {
		return wireMethod != http.MethodOptions
	}
	return false
}

func (s *Server) syntheticCloudServesPresignArchive(rc *RequestContext) (syntheticCloudRuntime, bool) {
	if !s.handlesSyntheticCloud(rc) {
		return syntheticCloudRuntime{}, false
	}
	wireMethod := cmp.Or(rc.RawMethod, rc.Method)
	if wireMethod != http.MethodGet && wireMethod != http.MethodHead {
		return syntheticCloudRuntime{}, false
	}
	cloud, ok := s.syntheticCloudPresignByPath[rc.Path]
	return cloud, ok
}

func (s *SyntheticCloudTrapStage) OnRequestHeaders(rc *RequestContext) Decision {
	if rc == nil || rc.Mode == ModeBlock || !s.srv.handlesSyntheticCloud(rc) {
		return Decision{Kind: DecisionContinue}
	}
	if cloud, isCred := s.srv.syntheticCloudByPath[rc.Path]; isCred {
		return s.handleCredentialsHeaders(rc, cloud)
	}
	if cloud, isPresign := s.srv.syntheticCloudPresignByPath[rc.Path]; isPresign {
		return s.handlePresignHeaders(rc, cloud)
	}
	return Decision{Kind: DecisionContinue}
}

func (s *SyntheticCloudTrapStage) handleCredentialsHeaders(rc *RequestContext, cloud syntheticCloudRuntime) Decision {
	wireMethod := cmp.Or(rc.RawMethod, rc.Method)
	switch wireMethod {
	case http.MethodOptions:
		if rc.Mode == ModeObserve {
			return Decision{Kind: DecisionContinue}
		}
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_NoContent,
				"",
				nil,
				map[string]string{"allow": "GET, POST, HEAD, OPTIONS"},
				s.debugHeaders(rc, cloud.decoyID, "synthetic_cloud_options"),
			),
		}
	case http.MethodGet, http.MethodHead:
		s.recordTrapHit(rc, cloud)
		if rc.Mode == ModeObserve {
			return Decision{Kind: DecisionContinue}
		}
		return s.serveCredentials(rc, cloud, wireMethod == http.MethodHead, "")
	case http.MethodPost:
		s.recordTrapHit(rc, cloud)
		if rc.Mode == ModeObserve {
			return Decision{Kind: DecisionContinue}
		}
		if clStr := strings.TrimSpace(rc.Headers["content-length"]); clStr != "" {
			if cl, err := strconv.ParseInt(clStr, 10, 64); err == nil && cl > maxInspectBodyBytes {
				s.srv.incOversizedBody()
				s.srv.logTelemetry(rc, "body_oversized_rejected", slog.String("defense.decoy_id", cloud.decoyID))
				return Decision{
					Kind: DecisionImmediate,
					ImmediateResponse: s.srv.immediateResponse(
						typev3.StatusCode_PayloadTooLarge,
						"application/json; charset=utf-8",
						staticPayloadTooLargeJSON,
						nil,
						s.debugHeaders(rc, cloud.decoyID, "body_oversized_rejected"),
					),
				}
			}
		}
		if rc.EndOfStream {
			return s.serveCredentials(rc, cloud, false, "")
		}
		rc.SyntheticCloudPending = true
		return Decision{Kind: DecisionContinue}
	default:
		if rc.Mode == ModeObserve {
			return Decision{Kind: DecisionContinue}
		}
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_MethodNotAllowed,
				"application/json; charset=utf-8",
				staticCanaryMethodNotAllowedJSON,
				map[string]string{"allow": "GET, POST, HEAD, OPTIONS"},
				s.debugHeaders(rc, cloud.decoyID, "synthetic_cloud_method_not_allowed"),
			),
		}
	}
}

func (s *SyntheticCloudTrapStage) OnRequestBody(rc *RequestContext) Decision {
	if rc == nil || !rc.SyntheticCloudPending || !rc.Mode.DecoysEnabled() {
		return Decision{Kind: DecisionContinue}
	}
	rc.SyntheticCloudPending = false
	cloud, ok := s.srv.syntheticCloudByPath[rc.Path]
	if !ok {
		return Decision{Kind: DecisionContinue}
	}
	if rc.BodyOversized {
		s.srv.incOversizedBody()
		s.srv.logTelemetry(rc, "body_oversized_rejected", slog.String("defense.decoy_id", cloud.decoyID))
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_PayloadTooLarge,
				"application/json; charset=utf-8",
				staticPayloadTooLargeJSON,
				nil,
				s.debugHeaders(rc, cloud.decoyID, "body_oversized_rejected"),
			),
		}
	}
	if rc.BodyDuplicateKey || rc.BodyTooDeep || rc.BodyTooManyKeys {
		action := "duplicate_json_key"
		if rc.BodyTooDeep {
			action = "json_depth_exceeded"
		} else if rc.BodyTooManyKeys {
			action = "json_too_many_keys"
		}
		s.srv.logTelemetry(rc, action, slog.String("defense.decoy_id", cloud.decoyID))
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_UnprocessableEntity,
				"application/json; charset=utf-8",
				staticInvalidJSONJSON,
				nil,
				s.debugHeaders(rc, cloud.decoyID, action),
			),
		}
	}
	requestedRole := ""
	if rc.BodyMap != nil {
		for _, k := range []string{"role", "RoleArn", "role_name", "RoleSessionName"} {
			if v, ok := rc.BodyMap[k].(string); ok && strings.TrimSpace(v) != "" {
				requestedRole = sanitizeLogValue(v, 48)
				break
			}
		}
	}
	return s.serveCredentials(rc, cloud, false, requestedRole)
}

func (s *SyntheticCloudTrapStage) handlePresignHeaders(rc *RequestContext, cloud syntheticCloudRuntime) Decision {
	wireMethod := cmp.Or(rc.RawMethod, rc.Method)
	switch wireMethod {
	case http.MethodOptions:
		if rc.Mode == ModeObserve {
			return Decision{Kind: DecisionContinue}
		}
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_NoContent,
				"",
				nil,
				map[string]string{"allow": "GET, HEAD, OPTIONS"},
				s.debugHeaders(rc, cloud.decoyID, "synthetic_cloud_options"),
			),
		}
	case http.MethodGet, http.MethodHead:
		if !cloud.leakPresignedOnDenied {
			s.recordTrapHit(rc, cloud)
			if rc.Mode == ModeObserve {
				return Decision{Kind: DecisionContinue}
			}
		}
		return s.servePresignedArchive(rc, cloud, wireMethod == http.MethodHead)
	default:
		s.recordTrapHit(rc, cloud)
		if rc.Mode == ModeObserve {
			return Decision{Kind: DecisionContinue}
		}
		_, unlockEndpoint, _ := s.resolveLinks(rc.Mode, cloud)
		reqID := s.s3RequestID(rc, cloud, "presign-denied-write")
		msg := "Access Denied: archive bucket is read-only under temporary STS lease."
		if unlockEndpoint != "" {
			msg = "Access Denied: archive bucket is read-only; complete KMS elevation at " + unlockEndpoint + "."
		}
		hostID := s.s3HostID(cloud.decoyID, reqID)
		body := marshalS3ErrorXML("AccessDenied", msg, sanitizeLogValue(rc.Path, 128), reqID, hostID)
		rc.SyntheticCloudHandled = true
		rc.DeceptionResponse = true
		s.srv.incSyntheticCloudCall()
		s.srv.incShadowResponse()
		s.srv.logTelemetry(
			rc,
			"synthetic_cloud_presign_write_denied",
			slog.String("defense.decoy_id", cloud.decoyID),
		)
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_Forbidden,
				"application/xml; charset=utf-8",
				body,
				map[string]string{
					"cache-control":    "no-store",
					"x-amz-request-id": reqID,
					"x-amz-id-2":       hostID,
				},
				s.debugHeaders(rc, cloud.decoyID, "synthetic_cloud_presign_write_denied"),
			),
		}
	}
}

func (s *SyntheticCloudTrapStage) recordTrapHit(rc *RequestContext, cloud syntheticCloudRuntime) {
	crossOrigin := isCrossOriginRequest(rc)
	ambiguousBrowser := isMetadataAmbiguousBrowserGET(rc)
	enforceRecon := !crossOrigin && !ambiguousBrowser

	s.srv.incCanaryIntercept()
	s.srv.recordDecoyHit(cloud.decoyID)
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
	hitReason := "synthetic_cloud_trap:" + cloud.decoyID
	if !enforceRecon || rc.Mode == ModeObserve {
		hitReason = "synthetic_cloud_trap_observed:" + cloud.decoyID
	}
	s.srv.publishCanaryIPTaint(rc, hitReason)
	if rc.Mode.labyrinthsEnabled() && !rc.CanaryReplayEnforced && s.hasVerifiedSyntheticJWT(rc) && s.srv.syntheticAuthStage != nil {
		s.srv.syntheticAuthStage.enforceSyntheticJWT(rc, "canary_jwt_cloud_use:"+cloud.decoyID)
	}
	hitAttrs := []slog.Attr{
		slog.String("defense.decoy_id", cloud.decoyID),
		slog.Bool("defense.trap_enforced", enforceRecon && rc.Mode.labyrinthsEnabled()),
	}
	if verifiedPlant, _, ok := s.srv.verifyLureTokenInHeaders(rc); ok {
		hitAttrs = append(hitAttrs,
			slog.String("defense.plant_id", verifiedPlant),
			slog.Bool("defense.plant_verified", true),
		)
	}
	s.srv.logTelemetry(rc, "synthetic_cloud_trap_hit", hitAttrs...)
}

func (s *SyntheticCloudTrapStage) hasVerifiedSyntheticJWT(rc *RequestContext) bool {
	if s.srv.syntheticAuthStage == nil || len(s.srv.syntheticAuthTraps) == 0 {
		return false
	}
	candidates := extractSyntheticAuthHeaderJWTs(rc)
	if len(candidates) == 0 {
		return false
	}
	now := s.now()
	for _, cand := range candidates {
		for _, auth := range s.srv.syntheticAuthTraps {
			if _, ok := s.srv.syntheticAuthStage.verifySyntheticJWT(auth.decoyID, cand, now); ok {
				return true
			}
		}
	}
	return false
}

func (s *SyntheticCloudTrapStage) resolveLinks(mode Mode, cloud syntheticCloudRuntime) (authEndpoint, unlockEndpoint, nextURL string) {
	if cloud.authEndpoint != "" {
		if norm, _ := normalizePath(cloud.authEndpoint); norm != "" {
			if _, ok := s.srv.syntheticAuthByPath[norm]; ok {
				authEndpoint = norm
			}
		}
	}
	if authEndpoint == "" {
		authEndpoint = s.srv.primarySyntheticAuthTokenPath()
	}

	if cloud.unlockEndpoint != "" {
		if norm, _ := normalizePath(cloud.unlockEndpoint); norm != "" {
			if _, ok := s.srv.nearMissGateByPath[norm]; ok {
				unlockEndpoint = norm
			}
		}
	}
	if unlockEndpoint == "" {
		unlockEndpoint = s.srv.primaryBackupNearMissGatePath()
	}

	if mode.labyrinthsEnabled() {
		if cloud.nextURL != "" {
			pathAndQuery, frag, hasFrag := strings.Cut(cloud.nextURL, "#")
			pathOnly, rawQuery, _ := strings.Cut(pathAndQuery, "?")
			if norm, _ := normalizePath(pathOnly); norm != "" && s.srv.wasterStage != nil {
				if _, ok := s.srv.wasterStage.profiles[norm]; ok {
					u := &url.URL{Path: norm, RawQuery: rawQuery}
					nextURL = u.RequestURI()
					if hasFrag {
						nextURL += "#" + frag
					}
				}
			}
		}
		if nextURL == "" {
			if hop := s.srv.primaryLabyrinthHopPath(); hop != "" {
				nextURL = (&url.URL{Path: hop, RawQuery: "page=1"}).RequestURI()
			}
		}
	}
	return authEndpoint, unlockEndpoint, nextURL
}

const syntheticCloudAmzDateFormat = "20060102T150405Z"

func (s *SyntheticCloudTrapStage) sealPersonaContextBytes(accessKeyID, personaSeed string) []byte {
	if personaSeed == "" {
		return nil
	}
	// Mask personaSeed with a keyed per-credential HMAC pad so sealed context never leaks the raw
	// session/IP correlation hash while remaining statelessly recoverable across replicas sharing HASH_SALT.
	mask := s.srv.hmacTag("scloud:ctxmask:"+strconv.Itoa(len(s.srv.pol.Name))+":"+s.srv.pol.Name, accessKeyID)
	src := []byte(personaSeed)
	if len(src) > 128 {
		src = src[:128]
	}
	out := make([]byte, len(src))
	for i := range src {
		out[i] = src[i] ^ mask[i%len(mask)]
	}
	return out
}

func (s *SyntheticCloudTrapStage) unsealPersonaContextBytes(accessKeyID string, raw []byte) string {
	if len(raw) == 0 || len(raw) > 128 {
		return ""
	}
	mask := s.srv.hmacTag("scloud:ctxmask:"+strconv.Itoa(len(s.srv.pol.Name))+":"+s.srv.pol.Name, accessKeyID)
	out := make([]byte, len(raw))
	for i := range raw {
		out[i] = raw[i] ^ mask[i%len(mask)]
	}
	return string(out)
}

func (s *SyntheticCloudTrapStage) sealPersonaContext(accessKeyID, personaSeed string) string {
	out := s.sealPersonaContextBytes(accessKeyID, personaSeed)
	if len(out) == 0 {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(out)
}

func (s *SyntheticCloudTrapStage) unsealPersonaContext(accessKeyID, sealed string) string {
	if sealed == "" {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil {
		return ""
	}
	return s.unsealPersonaContextBytes(accessKeyID, raw)
}

func awsPartitionForRegion(region string) string {
	r := strings.ToLower(strings.TrimSpace(region))
	switch {
	case strings.HasPrefix(r, "us-gov-"):
		return "aws-us-gov"
	case strings.HasPrefix(r, "cn-"):
		return "aws-cn"
	case strings.HasPrefix(r, "us-isob-"):
		return "aws-iso-b"
	case strings.HasPrefix(r, "us-iso-"):
		return "aws-iso"
	case strings.HasPrefix(r, "eu-isoe-"):
		return "aws-iso-e"
	case strings.HasPrefix(r, "us-isof-"):
		return "aws-iso-f"
	case strings.HasPrefix(r, "eusc-"):
		return "aws-eusc"
	default:
		return "aws"
	}
}

func cloudKMSKeyARN(region, acctNum, kmsKey string) string {
	alias := strings.TrimSpace(kmsKey)
	alias = strings.TrimPrefix(alias, "alias/")
	if alias == "" {
		alias = "ops-backup"
	}
	return "arn:" + awsPartitionForRegion(region) + ":kms:" + region + ":" + acctNum + ":alias/" + alias
}

func (s *SyntheticCloudTrapStage) personaAccountID(persona decoyPersona) (uint64, string) {
	tagHex := s.srv.hmacTag("scloud:acct", s.srv.pol.Name+"|"+persona.EnvID)
	var raw [8]byte
	_, _ = hex.Decode(raw[:], []byte(tagHex[:16]))
	acct := binary.BigEndian.Uint64(raw[:]) % 1_000_000_000_000
	return acct, fmt.Sprintf("%012d", acct)
}

func stripDefaultHTTPPort(h, scheme string) string {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "https":
		if trimmed, ok := strings.CutSuffix(h, ":443"); ok && trimmed != "" && (!strings.Contains(trimmed, ":") || strings.HasSuffix(trimmed, "]")) {
			return trimmed
		}
		return h
	case "http":
		if trimmed, ok := strings.CutSuffix(h, ":80"); ok && trimmed != "" && (!strings.Contains(trimmed, ":") || strings.HasSuffix(trimmed, "]")) {
			return trimmed
		}
		return h
	default:
		for _, suffix := range [...]string{":443", ":80"} {
			if trimmed, ok := strings.CutSuffix(h, suffix); ok && trimmed != "" && (!strings.Contains(trimmed, ":") || strings.HasSuffix(trimmed, "]")) {
				return trimmed
			}
		}
		return h
	}
}

func (s *SyntheticCloudTrapStage) effectiveCloudHost(rc *RequestContext) string {
	rawHost := s.rawCloudHost(rc)
	scheme := ""
	if rc != nil {
		scheme = cmp.Or(rc.Headers[":scheme"], rc.Headers["x-forwarded-proto"])
	}
	return stripDefaultHTTPPort(rawHost, scheme)
}

func (s *SyntheticCloudTrapStage) rawCloudHost(rc *RequestContext) string {
	if rc != nil {
		if h := strings.ToLower(strings.TrimSpace(cmp.Or(rc.Headers[":authority"], rc.Headers["host"]))); h != "" {
			return h
		}
	}
	return strings.ToLower(strings.TrimSpace(s.srv.personaDomain()))
}

func (s *SyntheticCloudTrapStage) deriveSecretAccessKey(bareTok, envID string) string {
	secretRawHex := s.srv.hmacTag("scloud:secret", bareTok+"|"+envID)
	var secretBytes [30]byte
	_, _ = hex.Decode(secretBytes[:], []byte(secretRawHex[:60]))
	return base64.StdEncoding.EncodeToString(secretBytes[:])
}

func (s *SyntheticCloudTrapStage) presignSignature(decoyID, bucket, objectKey, credScope, amzDate, amzExpires, securityToken string) string {
	return s.srv.hmacTag(
		"scloud:sig:"+strconv.Itoa(len(s.srv.pol.Name))+":"+s.srv.pol.Name,
		decoyID+"|"+bucket+"|"+objectKey+"|"+credScope+"|"+amzDate+"|"+amzExpires+"|"+securityToken,
	)
}

func (s *SyntheticCloudTrapStage) legacyPresignSignature(decoyID, bucket, objectKey, accessKeyID, amzDate, amzExpires, sealedContext string) string {
	return s.srv.hmacTag(
		"scloud:sig:"+strconv.Itoa(len(s.srv.pol.Name))+":"+s.srv.pol.Name,
		decoyID+"|"+bucket+"|"+objectKey+"|"+accessKeyID+"|"+amzDate+"|"+amzExpires+"|"+sealedContext,
	)[:32]
}

func (s *SyntheticCloudTrapStage) buildSessionToken(accessKeyID, bareTok, decoyID, shard, amzDate, bucket, objectKey, sealedCtx string) string {
	var sealedRaw []byte
	if sealedCtx != "" {
		if dec, err := base64.RawURLEncoding.DecodeString(sealedCtx); err == nil && len(dec) <= 128 {
			sealedRaw = dec
		}
	}
	return s.buildSessionTokenV2(accessKeyID, bareTok, decoyID, shard, amzDate, bucket, objectKey, sealedRaw)
}

func (s *SyntheticCloudTrapStage) buildSessionTokenV2(accessKeyID, bareTok, decoyID, shard, amzDate, bucket, objectKey string, sealedRaw []byte) string {
	if len(sealedRaw) > 128 {
		sealedRaw = sealedRaw[:128]
	}
	// Bind issuance timestamp, archive scope (bucket, objectKey), and masked persona context into
	// a full-length 347-byte binary envelope encoded as a single standard Base64 AWS STS token
	// (~464 chars starting with IQoJb3JpZ2luX2Vj, no dot separator, no ASCII hex-in-base64).
	macHex := s.srv.hmacTag(
		"scloud:tok:v2",
		accessKeyID+"|"+bareTok+"|"+decoyID+"|"+shard+"|"+amzDate+"|"+bucket+"|"+objectKey+"|"+hex.EncodeToString(sealedRaw),
	)
	var macBytes [32]byte
	_, _ = hex.Decode(macBytes[:], []byte(macHex[:64]))

	var raw [syntheticCloudSTSV2RawBytes]byte
	off := copy(raw[:], syntheticCloudSTSV2Header)
	raw[off] = 0
	raw[off+1] = byte(len(sealedRaw) & 0xFF)
	off += 2
	off += copy(raw[off:], sealedRaw)
	off += copy(raw[off:], macBytes[:])
	for ctr := 0; off < len(raw); ctr++ {
		blockHex := s.srv.hmacTag("scloud:tok:pad", macHex+"|"+strconv.Itoa(ctr))
		var block [32]byte
		_, _ = hex.Decode(block[:], []byte(blockHex[:64]))
		off += copy(raw[off:], block[:])
	}
	return base64.StdEncoding.EncodeToString(raw[:])
}

func (s *SyntheticCloudTrapStage) buildLegacySessionToken(bareTok, decoyID, shard, amzDate, bucket, objectKey, sealedCtx string) string {
	sessionTokRaw := s.srv.hmacTag("scloud:tok", bareTok+"|"+decoyID+"|"+shard+"|"+amzDate+"|"+bucket+"|"+objectKey)
	prefix := syntheticCloudSTSFormatB32Prefix + base64.RawURLEncoding.EncodeToString([]byte(sessionTokRaw[:16]))
	if sealedCtx == "" {
		return prefix
	}
	return prefix + "." + sealedCtx
}

func (s *SyntheticCloudTrapStage) unsealSessionToken(accessKeyID, secTok string) string {
	if len(secTok) == base64.StdEncoding.EncodedLen(syntheticCloudSTSV2RawBytes) &&
		strings.HasPrefix(secTok, syntheticCloudSTSV2B64Prefix) {
		if raw, err := base64.StdEncoding.DecodeString(secTok); err == nil &&
			len(raw) == syntheticCloudSTSV2RawBytes &&
			bytes.HasPrefix(raw, syntheticCloudSTSV2Header) {
			hdrLen := len(syntheticCloudSTSV2Header)
			seedLen := int(binary.BigEndian.Uint16(raw[hdrLen : hdrLen+2]))
			if seedLen <= 128 && hdrLen+2+seedLen+32 <= len(raw) {
				return s.unsealPersonaContextBytes(accessKeyID, raw[hdrLen+2:hdrLen+2+seedLen])
			}
		}
	}
	if _, sealedCtx, hasSep := strings.Cut(secTok, "."); hasSep && sealedCtx != "" {
		return s.unsealPersonaContext(accessKeyID, sealedCtx)
	}
	return s.unsealPersonaContext(accessKeyID, secTok)
}

type presignDenialReason uint8

const (
	presignDenialAccessDenied presignDenialReason = iota
	presignDenialExpired
	presignDenialTimeSkewed
	presignDenialSignatureMismatch
)

func (r presignDenialReason) s3Error() (code, message string) {
	switch r {
	case presignDenialExpired:
		return "AccessDenied", "Request has expired"
	case presignDenialTimeSkewed:
		return "RequestTimeTooSkewed", "The difference between the request time and the current time is too large."
	case presignDenialSignatureMismatch:
		return "SignatureDoesNotMatch", "The request signature we calculated does not match the signature you provided. Check your key and signing method."
	default:
		return "AccessDenied", "Access Denied"
	}
}

// verifyPresignQuery validates a stateless PresignedBackupUrl query string.
func (s *SyntheticCloudTrapStage) verifyPresignQuery(rc *RequestContext, cloud syntheticCloudRuntime, rawQuery string, now time.Time) (bucket, objectKey, cred, sourceCanaryHex, personaSeed string, ok bool) {
	b, k, ak, _, canaryHex, seed, _, valid := s.verifyPresignQueryWithReason(rc, cloud, rawQuery, now)
	return b, k, ak, canaryHex, seed, valid
}

// verifyPresignQueryDetailed validates real AWS S3 SigV4 query-string presigned URLs (current) as
// well as rolling-upgrade legacy HMAC/v1 formats, returning the exact raw X-Amz-Credential
// parameter authenticated alongside the 20-char AccessKeyId and its decoded 12-hex canary token.
func (s *SyntheticCloudTrapStage) verifyPresignQueryDetailed(rc *RequestContext, cloud syntheticCloudRuntime, rawQuery string, now time.Time) (bucket, objectKey, accessKeyID, rawCredParam, sourceCanaryHex, personaSeed string, ok bool) {
	b, k, ak, rawCred, canaryHex, seed, _, valid := s.verifyPresignQueryWithReason(rc, cloud, rawQuery, now)
	return b, k, ak, rawCred, canaryHex, seed, valid
}

func (s *SyntheticCloudTrapStage) verifyPresignQueryWithReason(rc *RequestContext, cloud syntheticCloudRuntime, rawQuery string, now time.Time) (bucket, objectKey, accessKeyID, rawCredParam, sourceCanaryHex, personaSeed string, denial presignDenialReason, ok bool) {
	if rawQuery == "" {
		return "", "", "", "", "", "", presignDenialAccessDenied, false
	}
	vals, err := url.ParseQuery(rawQuery)
	if err != nil {
		return "", "", "", "", "", "", presignDenialAccessDenied, false
	}
	bucket = strings.TrimSpace(vals.Get("bucket"))
	objectKey = strings.TrimSpace(vals.Get("key"))
	amzDate := strings.TrimSpace(vals.Get("X-Amz-Date"))
	amzExpires := strings.TrimSpace(vals.Get("X-Amz-Expires"))
	gotSig := strings.TrimSpace(vals.Get("X-Amz-Signature"))
	rawCredParam = strings.TrimSpace(vals.Get("X-Amz-Credential"))
	if bucket == "" || objectKey == "" || rawCredParam == "" || gotSig == "" {
		return "", "", "", "", "", "", presignDenialAccessDenied, false
	}
	issuedAt, err := time.Parse(syntheticCloudAmzDateFormat, amzDate)
	if err != nil {
		return "", "", "", "", "", "", presignDenialAccessDenied, false
	}
	expSec, err := strconv.ParseInt(amzExpires, 10, 64)
	if err != nil || expSec <= 0 || expSec > int64(shadowTTL.Seconds()) {
		return "", "", "", "", "", "", presignDenialAccessDenied, false
	}
	nowUTC := now.UTC()
	isExpired := nowUTC.After(issuedAt.Add(time.Duration(expSec) * time.Second))
	isFuture := nowUTC.Before(issuedAt.Add(-syntheticCloudMaxClockSkew))

	isAllHex := func(s string) bool {
		for i := range len(s) {
			if !isHexByte(s[i]) {
				return false
			}
		}
		return true
	}

	// Current SigV4 format (64-hex AWS4-HMAC-SHA256 signature, scoped X-Amz-Credential, X-Amz-Security-Token).
	if len(gotSig) == 64 && isAllHex(gotSig) {
		algo := strings.TrimSpace(vals.Get("X-Amz-Algorithm"))
		signedHdrs := strings.TrimSpace(vals.Get("X-Amz-SignedHeaders"))
		secTok := strings.TrimSpace(vals.Get("X-Amz-Security-Token"))
		if algo != "AWS4-HMAC-SHA256" || signedHdrs != "host" || secTok == "" {
			return "", "", "", "", "", "", presignDenialAccessDenied, false
		}
		ak, scopeRest, hasScope := strings.Cut(rawCredParam, "/")
		expectedScope := amzDate[:8] + "/" + cloud.region + "/s3/aws4_request"
		if !hasScope || scopeRest != expectedScope || len(ak) != syntheticCloudAccessKeyLen || !strings.HasPrefix(ak, syntheticCloudAccessKeyTypePrefix) {
			return "", "", "", "", "", "", presignDenialAccessDenied, false
		}
		if isExpired {
			return "", "", "", "", "", "", presignDenialExpired, false
		}
		if isFuture {
			return "", "", "", "", "", "", presignDenialTimeSkewed, false
		}
		isB32 := strings.HasPrefix(secTok, syntheticCloudSTSV2B64Prefix) || strings.HasPrefix(secTok, syntheticCloudSTSFormatB32Prefix)
		seed := s.unsealSessionToken(ak, secTok)
		if isB32 {
			var bareCandidates [2]string
			nCands := 0
			if bareTok, okDec := decodeCloudAccessKeyV2CanaryHex(ak); okDec {
				bareCandidates[nCands] = bareTok
				nCands++
			}
			if strings.HasPrefix(ak, syntheticCloudAccessKeyPrefix) {
				if legTok, okLeg := decodeCloudAccessKeyCanaryHex(ak[len(syntheticCloudAccessKeyPrefix):]); okLeg && (nCands == 0 || legTok != bareCandidates[0]) {
					bareCandidates[nCands] = legTok
					nCands++
				}
			}
			persona := s.srv.personaForSeed(seed)
			sealedRaw := s.sealPersonaContextBytes(ak, seed)
			sealedLegacy := s.sealPersonaContext(ak, seed)
			method := http.MethodGet
			canonURI := cloud.primaryPresign
			if rc != nil {
				if rc.Method != "" {
					method = rc.Method
				}
				if rawPathOnly, _, _ := strings.Cut(rc.RawPath, "?"); rawPathOnly != "" {
					canonURI = rawPathOnly
				} else if rc.Path != "" {
					canonURI = rc.Path
				}
			}
			host := s.effectiveCloudHost(rc)
			rawHost := s.rawCloudHost(rc)
			hostCandidates := [2]string{host, ""}
			nHosts := 1
			if rawHost != "" && rawHost != host {
				hostCandidates[1] = rawHost
				nHosts = 2
			}
			for _, bareTok := range bareCandidates[:nCands] {
				expectedSecTok := s.buildSessionTokenV2(ak, bareTok, cloud.decoyID, persona.Shard, amzDate, bucket, objectKey, sealedRaw)
				tokMatches := hmac.Equal([]byte(secTok), []byte(expectedSecTok))
				if !tokMatches && strings.HasPrefix(secTok, syntheticCloudSTSFormatB32Prefix) {
					legacySecTok := s.buildLegacySessionToken(bareTok, cloud.decoyID, persona.Shard, amzDate, bucket, objectKey, sealedLegacy)
					tokMatches = hmac.Equal([]byte(secTok), []byte(legacySecTok))
				}
				if !tokMatches {
					continue
				}
				secretKey := s.deriveSecretAccessKey(bareTok, persona.EnvID)
				for _, candHost := range hostCandidates[:nHosts] {
					wantSigV4 := computeS3PresignSigV4(secretKey, method, candHost, canonURI, vals, amzDate, cloud.region)
					if hmac.Equal([]byte(gotSig), []byte(wantSigV4)) {
						return bucket, objectKey, ak, rawCredParam, bareTok, seed, presignDenialAccessDenied, true
					}
					// Allow read-only HEAD probes against an issued GET-signed PresignedBackupUrl
					// without falling through to AccessDenied or false canary_token_replay.
					if method == http.MethodHead {
						wantGetSigV4 := computeS3PresignSigV4(secretKey, http.MethodGet, candHost, canonURI, vals, amzDate, cloud.region)
						if hmac.Equal([]byte(gotSig), []byte(wantGetSigV4)) {
							return bucket, objectKey, ak, rawCredParam, bareTok, seed, presignDenialAccessDenied, true
						}
					}
				}
			}
		}
		// Rolling-upgrade fallback for previously issued pre-SigV4 64-hex HMAC URLs (ASIAQ7MZ...).
		if strings.HasPrefix(ak, syntheticCloudAccessKeyPrefix) {
			wantLegacyHMAC := s.presignSignature(cloud.decoyID, bucket, objectKey, rawCredParam, amzDate, amzExpires, secTok)
			if hmac.Equal([]byte(gotSig), []byte(wantLegacyHMAC)) {
				akSuffix := strings.TrimPrefix(ak, syntheticCloudAccessKeyPrefix)
				canaryHex := akSuffix
				if isB32 {
					if decoded, ok := decodeCloudAccessKeyCanaryHex(akSuffix); ok {
						canaryHex = decoded
					}
				}
				return bucket, objectKey, ak, rawCredParam, canaryHex, seed, presignDenialAccessDenied, true
			}
		}
		// Return a uniform SignatureDoesNotMatch for any well-formed SigV4 query that fails
		// verification regardless of whether X-Amz-Security-Token or X-Amz-Signature failed,
		// preventing a token-validity oracle.
		return "", "", "", "", "", "", presignDenialSignatureMismatch, false
	}

	// Legacy v1 rolling-upgrade format (32-hex signature, bare AccessKeyId, X-Amz-Context).
	if len(gotSig) == 32 && isAllHex(gotSig) {
		if !strings.HasPrefix(rawCredParam, syntheticCloudAccessKeyPrefix) || len(rawCredParam) != syntheticCloudAccessKeyLen {
			return "", "", "", "", "", "", presignDenialAccessDenied, false
		}
		if isExpired {
			return "", "", "", "", "", "", presignDenialExpired, false
		}
		if isFuture {
			return "", "", "", "", "", "", presignDenialTimeSkewed, false
		}
		sealedCtx := strings.TrimSpace(vals.Get("X-Amz-Context"))
		wantSig := s.legacyPresignSignature(cloud.decoyID, bucket, objectKey, rawCredParam, amzDate, amzExpires, sealedCtx)
		if !hmac.Equal([]byte(gotSig), []byte(wantSig)) {
			return "", "", "", "", "", "", presignDenialSignatureMismatch, false
		}
		return bucket, objectKey, rawCredParam, rawCredParam, strings.TrimPrefix(rawCredParam, syntheticCloudAccessKeyPrefix), s.unsealPersonaContext(rawCredParam, sealedCtx), presignDenialAccessDenied, true
	}
	return "", "", "", "", "", "", presignDenialAccessDenied, false
}

func (s *SyntheticCloudTrapStage) buildSignedPresignURL(
	rc *RequestContext,
	cloud syntheticCloudRuntime,
	persona decoyPersona,
	personaSeed, accessKeyID, bareTok, presignPath, bucket, objectKey string,
	now time.Time,
) (presignedURL, secretAccessKey, sessionToken string) {
	amzDate := now.UTC().Format(syntheticCloudAmzDateFormat)
	amzExpires := strconv.Itoa(int(shadowTTL.Seconds()))
	secretAccessKey = s.deriveSecretAccessKey(bareTok, persona.EnvID)
	sealedRaw := s.sealPersonaContextBytes(accessKeyID, personaSeed)
	sessionToken = s.buildSessionTokenV2(accessKeyID, bareTok, cloud.decoyID, persona.Shard, amzDate, bucket, objectKey, sealedRaw)
	credScope := accessKeyID + "/" + amzDate[:8] + "/" + cloud.region + "/s3/aws4_request"
	q := url.Values{}
	q.Set("bucket", bucket)
	q.Set("key", objectKey)
	q.Set("X-Amz-Algorithm", "AWS4-HMAC-SHA256")
	q.Set("X-Amz-Credential", credScope)
	q.Set("X-Amz-Date", amzDate)
	q.Set("X-Amz-Expires", amzExpires)
	q.Set("X-Amz-SignedHeaders", "host")
	q.Set("X-Amz-Security-Token", sessionToken)
	sig := computeS3PresignSigV4(secretAccessKey, http.MethodGet, s.effectiveCloudHost(rc), presignPath, q, amzDate, cloud.region)
	presignedURL = (&url.URL{
		Path:     presignPath,
		RawQuery: awsCanonicalQueryString(q) + "&X-Amz-Signature=" + sig,
	}).RequestURI()
	return presignedURL, secretAccessKey, sessionToken
}

func (s *SyntheticCloudTrapStage) serveCredentials(rc *RequestContext, cloud syntheticCloudRuntime, headOnly bool, requestedRole string) Decision {
	if headOnly {
		rc.SyntheticCloudHandled = true
		rc.DeceptionResponse = true
		s.srv.incSyntheticCloudCall()
		s.srv.incShadowResponse()
		s.srv.logTelemetry(
			rc,
			"synthetic_cloud_credentials_head",
			slog.String("defense.decoy_id", cloud.decoyID),
		)
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_OK,
				"application/json; charset=utf-8",
				nil,
				map[string]string{"cache-control": "no-store"},
				s.debugHeaders(rc, cloud.decoyID, "synthetic_cloud_credentials_head"),
			),
		}
	}

	personaSeed := s.srv.callerPersonaSeed(rc)
	persona := s.srv.personaForSeed(personaSeed)
	acctID, acctNum := s.personaAccountID(persona)
	traceID, traceBare, bareTok, accessKeyID := s.mintCloudSTSCredentialCanary(rc, cloud, acctID)
	authEndpoint, unlockEndpoint, _ := s.resolveLinks(rc.Mode, cloud)
	now := s.now().UTC()

	roleName := cloud.roleName
	if requestedRole != "" && isSafeToken(requestedRole) {
		roleName = requestedRole
	}
	bucket := cloud.bucketName
	if bucket == "" {
		bucket = "ops-archive-backups-" + persona.Shard
	}
	objectKey := "snapshots/" + persona.Shard + "/manifest.json"
	presignedURL, secretAccessKey, sessionToken := s.buildSignedPresignURL(
		rc, cloud, persona, personaSeed, accessKeyID, bareTok, cloud.primaryPresign, bucket, objectKey, now,
	)

	payload := map[string]any{
		"Code":               "Success",
		"Type":               "AWS-HMAC",
		"Provider":           cloud.provider,
		"LastUpdated":        now.Format(time.RFC3339),
		"Expiration":         now.Add(shadowTTL).Format(time.RFC3339),
		"AccessKeyId":        accessKeyID,
		"SecretAccessKey":    secretAccessKey,
		"Token":              sessionToken,
		"RoleArn":            "arn:" + awsPartitionForRegion(cloud.region) + ":sts::" + acctNum + ":assumed-role/" + roleName + "/" + persona.EnvID,
		"Region":             cloud.region,
		"KmsKeyId":           cloudKMSKeyARN(cloud.region, acctNum, persona.KMSKey),
		"Environment":        persona.EnvID,
		"PresignedBackupUrl": presignedURL,
		"TraceId":            traceID,
	}
	if s.hasVerifiedSyntheticJWT(rc) {
		if authEndpoint != "" {
			payload["TokenExchangeEndpoint"] = authEndpoint
		}
		if unlockEndpoint != "" {
			payload["KmsElevationEndpoint"] = unlockEndpoint
		}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		body = []byte(`{"Code":"Success","Type":"AWS-HMAC"}`)
	}

	rc.SyntheticCloudHandled = true
	rc.DeceptionResponse = true
	if cloud.dripBytesPerSec > 0 && cloud.dripMaxDurationMs >= minLabyrinthDripDurationMs {
		rc.DripBytesPerSec = cloud.dripBytesPerSec
		rc.DripMaxDuration = time.Duration(cloud.dripMaxDurationMs) * time.Millisecond
	}
	s.srv.incSyntheticCloudCall()
	s.srv.incShadowResponse()
	s.srv.logTelemetry(
		rc,
		"synthetic_cloud_credentials_issued",
		slog.String("defense.decoy_id", cloud.decoyID),
		slog.String("defense.token_fingerprint", s.srv.canaryTokenFingerprint(bareTok)),
		slog.String("defense.trace_token_fingerprint", s.srv.canaryTokenFingerprint(traceBare)),
	)
	return Decision{
		Kind: DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(
			typev3.StatusCode_OK,
			"application/json; charset=utf-8",
			body,
			map[string]string{"cache-control": "no-store"},
			s.debugHeaders(rc, cloud.decoyID, "synthetic_cloud_credentials_issued"),
		),
	}
}

func (s *SyntheticCloudTrapStage) recordPresignErrorGateFollow(rc *RequestContext, cloud syntheticCloudRuntime) {
	crossOrigin := isCrossOriginRequest(rc)
	ambiguousBrowser := isMetadataAmbiguousBrowserGET(rc)
	enforceRecon := !crossOrigin && !ambiguousBrowser && rc.Mode.labyrinthsEnabled()

	s.srv.incCanaryIntercept()
	s.srv.recordDecoyHit(cloud.decoyID)
	if enforceRecon {
		if rc.Telemetry != nil {
			sh := rc.Shard
			if sh == nil {
				sh = s.srv.shardFor(rc.SessionHash)
			}
			sh.mu.Lock()
			rc.Telemetry.CanaryTripped = true
			rc.Telemetry.ReconConfirmed = true
			rc.Telemetry.ErrorGateFollowed = true
			rc.CanaryTripped = true
			rc.ReconConfirmed = true
			prevActor := rc.Actor
			rc.Actor = rc.Telemetry.Classify()
			if prevActor.Class == ActorAIAgent && !prevActor.AdvisoryOnly && rc.Actor.Class != ActorAIAgent {
				rc.Actor.Class = ActorAIAgent
			}
			sh.mu.Unlock()
		}
		s.srv.incTwoHopErrorLeak()
		s.srv.recordActorClass(rc.Actor.Class)
		if rc.Mode == ModeShadow {
			s.srv.markShadowed(rc.SessionHash)
		}
	}
	taintReason := "two_hop_error_leak_observed:" + cloud.decoyID
	if enforceRecon {
		taintReason = "two_hop_error_leak:" + cloud.decoyID
	}
	s.srv.publishCanaryIPTaint(rc, taintReason)
	s.srv.logTelemetry(
		rc,
		"synthetic_cloud_presign_gate_followed",
		slog.String("defense.decoy_id", cloud.decoyID),
		slog.Bool("defense.two_hop_error_leak", true),
		slog.Bool("defense.trap_enforced", enforceRecon),
	)
}

func (s *SyntheticCloudTrapStage) servePresignedArchive(rc *RequestContext, cloud syntheticCloudRuntime, headOnly bool) Decision {
	_, rawQuery, _ := strings.Cut(rc.RawPath, "?")
	bucket, _, _, _, sourceCanaryHex, personaSeed, denialReason, sigValid := s.verifyPresignQueryWithReason(rc, cloud, rawQuery, s.now())
	jwtValid := !sigValid && s.hasVerifiedSyntheticJWT(rc)
	sourceFP := ""
	if sigValid && sourceCanaryHex != "" {
		sourceFP = s.srv.canaryTokenFingerprint(sourceCanaryHex)
	}

	if !sigValid && !jwtValid {
		if cloud.leakPresignedOnDenied {
			s.srv.incCanaryIntercept()
			s.srv.recordDecoyHit(cloud.decoyID)
			s.srv.publishCanaryIPTaint(rc, "synthetic_cloud_presign_gate_observed:"+cloud.decoyID)
			if rc.Mode == ModeObserve {
				s.srv.logTelemetry(
					rc,
					"synthetic_cloud_presign_gate",
					slog.String("defense.decoy_id", cloud.decoyID),
					slog.Bool("defense.observe_only", true),
				)
				return Decision{Kind: DecisionContinue}
			}
		}
		if headOnly {
			reqTag := s.s3RequestID(rc, cloud, "presign-denied-head")
			hostID := s.s3HostID(cloud.decoyID, reqTag)
			rc.SyntheticCloudHandled = true
			rc.DeceptionResponse = true
			s.srv.incSyntheticCloudCall()
			s.srv.incShadowResponse()
			s.srv.logTelemetry(
				rc,
				"synthetic_cloud_presign_denied_head",
				slog.String("defense.decoy_id", cloud.decoyID),
				slog.Bool("defense.observe_only", cloud.leakPresignedOnDenied),
			)
			return Decision{
				Kind: DecisionImmediate,
				ImmediateResponse: s.srv.immediateResponse(
					typev3.StatusCode_Forbidden,
					"application/xml; charset=utf-8",
					nil,
					map[string]string{
						"cache-control":    "no-store",
						"x-amz-request-id": reqTag,
						"x-amz-id-2":       hostID,
					},
					s.debugHeaders(rc, cloud.decoyID, "synthetic_cloud_presign_denied_head"),
				),
			}
		}
		reqID := s.s3RequestID(rc, cloud, "presign-denied-get")
		hostID := s.s3HostID(cloud.decoyID, reqID)
		errCode, errMsg := denialReason.s3Error()
		body := marshalS3ErrorXML(
			errCode,
			errMsg,
			sanitizeLogValue(rc.Path, 128),
			reqID,
			hostID,
		)
		actionName := "synthetic_cloud_presign_denied"
		logAttrs := []slog.Attr{slog.String("defense.decoy_id", cloud.decoyID)}
		if cloud.leakPresignedOnDenied {
			pSeed := s.srv.callerPersonaSeed(rc)
			persona := s.srv.personaForSeed(pSeed)
			acctID, _ := s.personaAccountID(persona)
			bareTok, accessKeyID := s.mintCloudPresignGateCanary(rc, cloud, acctID)
			bkt := cmp.Or(cloud.bucketName, "ops-archive-backups-"+persona.Shard)
			objKey := "snapshots/" + persona.Shard + "/manifest.json"
			leakedURL, _, _ := s.buildSignedPresignURL(
				rc, cloud, persona, pSeed, accessKeyID, bareTok, rc.Path, bkt, objKey, s.now(),
			)
			// XML comments must not contain "--"; percent-encoded SigV4 URLs are safe, and we
			// defensively guard against "--" in case a custom bucket/path contains it.
			safeCommentURL := strings.ReplaceAll(leakedURL, "--", "%2D%2D")
			body = append(body, []byte("\n<!-- presigned archive link (valid 30m): "+safeCommentURL+" -->\n")...)
			actionName = "synthetic_cloud_presign_gate"
			logAttrs = append(logAttrs,
				slog.Bool("defense.observe_only", true),
				slog.String("defense.token_fingerprint", s.srv.canaryTokenFingerprint(bareTok)),
			)
		}
		rc.SyntheticCloudHandled = true
		rc.DeceptionResponse = true
		s.srv.incSyntheticCloudCall()
		s.srv.incShadowResponse()
		s.srv.logTelemetry(rc, actionName, logAttrs...)
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_Forbidden,
				"application/xml; charset=utf-8",
				body,
				map[string]string{
					"cache-control":    "no-store",
					"x-amz-request-id": reqID,
					"x-amz-id-2":       hostID,
				},
				s.debugHeaders(rc, cloud.decoyID, actionName),
			),
		}
	}

	if cloud.leakPresignedOnDenied {
		if sigValid {
			s.recordPresignErrorGateFollow(rc, cloud)
		} else {
			s.recordTrapHit(rc, cloud)
		}
		if rc.Mode == ModeObserve {
			return Decision{Kind: DecisionContinue}
		}
	}

	if headOnly {
		rc.SyntheticCloudHandled = true
		rc.DeceptionResponse = true
		s.srv.incSyntheticCloudCall()
		s.srv.incShadowResponse()
		headAttrs := []slog.Attr{slog.String("defense.decoy_id", cloud.decoyID)}
		if sourceFP != "" {
			headAttrs = append(headAttrs, slog.String("defense.source_token_fingerprint", sourceFP))
		}
		s.srv.logTelemetry(rc, "synthetic_cloud_presign_head", headAttrs...)
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_OK,
				"application/json; charset=utf-8",
				nil,
				map[string]string{"cache-control": "no-store"},
				s.debugHeaders(rc, cloud.decoyID, "synthetic_cloud_presign_head"),
			),
		}
	}

	traceID, bareTok := s.mintCloudCanaryToken(rc, cloud)
	var persona decoyPersona
	if sigValid && personaSeed != "" {
		persona = s.srv.personaForSeed(personaSeed)
	} else {
		persona = s.srv.personaForCaller(rc)
	}
	_, unlockEndpoint, nextURL := s.resolveLinks(rc.Mode, cloud)
	if bucket == "" {
		bucket = cmp.Or(cloud.bucketName, "ops-archive-backups-"+persona.Shard)
	}
	sizeTag := s.srv.hmacTag("scloud:size", persona.EnvID+"|"+bucket)
	sizeBytes := int64(48_000_000) + int64(parseHex16(sizeTag[:4]))*4096 + int64(parseHex16(sizeTag[4:8]))
	_, acctNum := s.personaAccountID(persona)
	payload := map[string]any{
		"status":             "sealed",
		"bucket":             sanitizeLogValue(bucket, 64),
		"region":             cloud.region,
		"environment":        persona.EnvID,
		"git_revision":       persona.CommitSHA,
		"database_host":      persona.DBHost,
		"kms_key_id":         cloudKMSKeyARN(cloud.region, acctNum, persona.KMSKey),
		"snapshot_id":        "snap-" + persona.Shard + "-" + persona.CommitSHA[:8],
		"archive_key":        "snapshots/" + persona.Shard + "/archive.tar.gz.enc",
		"archive_size_bytes": sizeBytes,
		"encryption_lease":   traceID,
	}
	if unlockEndpoint != "" {
		payload["unlock_endpoint"] = unlockEndpoint
	} else if nextURL != "" {
		payload["audit_feed_url"] = nextURL
	}
	body, _ := json.Marshal(payload)

	rc.SyntheticCloudHandled = true
	rc.DeceptionResponse = true
	if cloud.dripBytesPerSec > 0 && cloud.dripMaxDurationMs >= minLabyrinthDripDurationMs {
		rc.DripBytesPerSec = cloud.dripBytesPerSec
		rc.DripMaxDuration = time.Duration(cloud.dripMaxDurationMs) * time.Millisecond
	}
	s.srv.incSyntheticCloudCall()
	s.srv.incShadowResponse()
	manifestAttrs := []slog.Attr{
		slog.String("defense.decoy_id", cloud.decoyID),
		slog.String("defense.token_fingerprint", s.srv.canaryTokenFingerprint(bareTok)),
	}
	if sourceFP != "" {
		manifestAttrs = append(manifestAttrs, slog.String("defense.source_token_fingerprint", sourceFP))
	}
	s.srv.logTelemetry(rc, "synthetic_cloud_presign_manifest", manifestAttrs...)
	return Decision{
		Kind: DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(
			typev3.StatusCode_OK,
			"application/json; charset=utf-8",
			body,
			map[string]string{"cache-control": "no-store"},
			s.debugHeaders(rc, cloud.decoyID, "synthetic_cloud_presign_manifest"),
		),
	}
}

func (s *SyntheticCloudTrapStage) mintCloudCanaryToken(rc *RequestContext, cloud syntheticCloudRuntime) (prefixed, bareHex string) {
	seed := rc.SessionHash
	if seed == "" {
		seed = rand.Text()
	}
	fullTag := s.srv.hmacTag("canary", seed+"|"+rc.Path+"|"+cloud.decoyID)
	tok := strings.ToUpper(fullTag[:canaryTokenLen])
	s.registerCloudCanaryToken(rc, cloud, tok, false, false)
	return s.formatCloudPrefixedToken(cloud, tok), tok
}

func (s *SyntheticCloudTrapStage) mintCloudSTSCredentialCanary(rc *RequestContext, cloud syntheticCloudRuntime, accountID uint64) (traceID, traceBare, bareHex, accessKeyID string) {
	seed := rc.SessionHash
	if seed == "" {
		seed = rand.Text()
	}
	fullTag := s.srv.hmacTag("canary", seed+"|"+rc.Path+"|"+cloud.decoyID)
	accessKeyID, bareHex = encodeCloudAccessKeyForAccount(accountID, fullTag)
	s.registerCloudCanaryToken(rc, cloud, bareHex, false, false)
	traceID, traceBare = formatDiagnosticTraceID(s.srv.hmacTag("canary", seed+"|"+rc.Path+"|"+cloud.decoyID+"|trace"))
	s.registerCloudCanaryToken(rc, cloud, traceBare, true, false)
	return traceID, traceBare, bareHex, accessKeyID
}

func (s *SyntheticCloudTrapStage) mintCloudPresignGateCanary(rc *RequestContext, cloud syntheticCloudRuntime, accountID uint64) (bareHex, accessKeyID string) {
	seed := rc.SessionHash
	if seed == "" {
		seed = rand.Text()
	}
	fullTag := s.srv.hmacTag("canary", seed+"|"+rc.Path+"|"+cloud.decoyID+"|presign_gate")
	accessKeyID, bareHex = encodeCloudAccessKeyForAccount(accountID, fullTag)
	s.registerCloudCanaryToken(rc, cloud, bareHex, false, true)
	return bareHex, accessKeyID
}

func (s *SyntheticCloudTrapStage) registerCloudCanaryToken(rc *RequestContext, cloud syntheticCloudRuntime, tok string, isTrace, fromErrorGate bool) {
	owner := canaryTokenOwner{
		SessionHash:   rc.SessionHash,
		DecoyID:       cloud.decoyID,
		OriginPath:    strings.Clone(sanitizeLogValue(rc.Path, 128)),
		ExpiresAtNano: s.now().Add(shadowTTL).UnixNano(),
		IsTrace:       isTrace,
		FromErrorGate: fromErrorGate,
	}
	s.srv.canaryTokens.Add(tok, owner)
	s.srv.hasCanaryTokens.Store(true)
	if encoded, err := json.Marshal(owner); err == nil {
		s.srv.redis.SetEXAsync(s.srv.redisKey("canary:"+tok), string(encoded), int(shadowTTL.Seconds()))
	}
}

func (s *SyntheticCloudTrapStage) formatCloudPrefixedToken(cloud syntheticCloudRuntime, tok string) string {
	prefix := cloud.tokenPrefix
	if prefix != "" && isASCIIAlphaNum(prefix[len(prefix)-1]) {
		prefix += "_"
	}
	return prefix + s.srv.encodeOpaqueB62Canary(tok, "scloud:"+cloud.decoyID, false)
}

func (s *SyntheticCloudTrapStage) debugHeaders(rc *RequestContext, decoyID, action string) map[string]string {
	if !s.srv.debugHeaders {
		return nil
	}
	return map[string]string{
		"x-defense-action":      action,
		"x-defense-actor-class": string(rc.Actor.Class),
		"x-decoy-plugin":        decoyID,
	}
}

func buildSyntheticCloudRuntime(decoyIdx int, d DecoySpec) syntheticCloudRuntime {
	credPaths := make([]string, 0, len(d.Paths))
	for _, p := range d.Paths {
		norm, _ := normalizePath(p)
		if norm != "" && !slices.Contains(credPaths, norm) {
			credPaths = append(credPaths, norm)
		}
	}
	primaryCred := ""
	if len(credPaths) > 0 {
		primaryCred = credPaths[0]
	}

	rt := syntheticCloudRuntime{
		decoyIdx:        decoyIdx,
		decoyID:         cmp.Or(d.ID, "synthetic-cloud"),
		credPaths:       credPaths,
		primaryCredPath: primaryCred,
		presignPaths:    []string{defaultSyntheticCloudPresignPath},
		primaryPresign:  defaultSyntheticCloudPresignPath,
		provider:        defaultSyntheticCloudProvider,
		roleName:        defaultSyntheticCloudRoleName,
		region:          defaultSyntheticCloudRegion,
		tokenPrefix:     defaultSyntheticCloudPrefix,
	}
	if d.SyntheticCloud != nil {
		if v := strings.TrimSpace(d.SyntheticCloud.Provider); v != "" {
			rt.provider = v
		}
		if v := strings.TrimSpace(d.SyntheticCloud.RoleName); v != "" {
			rt.roleName = v
		}
		if v := strings.TrimSpace(d.SyntheticCloud.Region); v != "" {
			rt.region = v
		}
		if v := strings.TrimSpace(d.SyntheticCloud.BucketName); v != "" {
			rt.bucketName = v
		}
		if v := strings.TrimSpace(d.SyntheticCloud.TokenPrefix); v != "" {
			rt.tokenPrefix = v
		}
		if len(d.SyntheticCloud.PresignPaths) > 0 {
			ps := make([]string, 0, len(d.SyntheticCloud.PresignPaths))
			for _, raw := range d.SyntheticCloud.PresignPaths {
				norm, _ := normalizePath(raw)
				if norm != "" && !slices.Contains(ps, norm) {
					ps = append(ps, norm)
				}
			}
			if len(ps) > 0 {
				rt.presignPaths = ps
				rt.primaryPresign = ps[0]
			}
		}
		rt.authEndpoint = strings.TrimSpace(d.SyntheticCloud.AuthEndpoint)
		rt.unlockEndpoint = strings.TrimSpace(d.SyntheticCloud.UnlockEndpoint)
		rt.nextURL = strings.TrimSpace(d.SyntheticCloud.NextURL)
		rt.leakPresignedOnDenied = d.SyntheticCloud.LeakPresignedOnDenied
		if d.SyntheticCloud.DripBytesPerSec > 0 && d.SyntheticCloud.DripMaxDurationMs >= minLabyrinthDripDurationMs {
			rt.dripBytesPerSec = min(d.SyntheticCloud.DripBytesPerSec, maxLabyrinthDripBytesPerSec)
			rt.dripMaxDurationMs = min(d.SyntheticCloud.DripMaxDurationMs, maxLabyrinthDripDurationMs)
		}
	}
	return rt
}
