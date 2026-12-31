package processor

import (
	"cmp"
	"crypto/hmac"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
)

const (
	defaultCDNProofMintPath   = "/_chicane/proof"
	defaultCDNProofCookieName = "_chicane_fp"
	defaultCDNProofHeaderName = "x-chicane-form-proof"
	defaultCDNProofTTLSeconds = 1800
)

type cdnProofRuntime struct {
	enabled                   bool
	mintPath                  string
	cookieName                string
	headerName                string
	attestationHeader         string
	attestationSecret         []byte
	ttlSeconds                int
	allowAnySameOriginReferer bool
	requireFetchMetadata      bool
	allowUnverifiedOrigin     bool
	viewerScheme              string
}

var (
	staticCDNProofAttestationError = []byte(`{"error":"form_proof_attestation_required","message":"Form proof minting requires same-origin browser navigation or trusted edge attestation."}`)
	staticCDNProofSessionError     = []byte(`{"error":"form_proof_session_required","message":"Form proof minting requires a session cookie or resolvable client address."}`)
)

// CDNFormProofStage serves the optional uncached signed form-proof mint endpoint (/_chicane/proof)
// for CDN-cached sites whose HTML form GETs do not hit the origin.
type CDNFormProofStage struct{ srv *Server }

func (s *CDNFormProofStage) Name() string { return "cdn_form_proof" }

func (s *CDNFormProofStage) OnRequestHeaders(rc *RequestContext) Decision {
	if !s.srv.cdnProof.enabled {
		return Decision{Kind: DecisionContinue}
	}
	// Passively evaluate CDN form proofs on protected writes in the header phase (except
	// graphql_mutations_only routes, which are classified after JSON body parsing) so coverage
	// metrics remain accurate even in headers-only observe deployments (allowModeOverride: false)
	// and before downstream short-circuit stages run.
	if rc.IsProtected && (!rc.GraphQLMutationsOnly || rc.EndOfStream) {
		s.srv.evaluateCDNFormProofOnce(rc, time.Now())
	}
	if rc.Method != http.MethodGet || rc.Path != s.srv.cdnProof.mintPath {
		return Decision{Kind: DecisionContinue}
	}
	if !s.srv.canMintCDNFormProof(rc) {
		s.srv.logTelemetry(rc, "cdn_form_proof_rejected")
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_Forbidden,
				"application/json; charset=utf-8",
				staticCDNProofAttestationError,
				nil,
				nil,
			),
		}
	}
	if !s.srv.hasBindableSessionIdentity(rc) {
		s.srv.logTelemetry(rc, "cdn_form_proof_missing_session")
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_BadRequest,
				"application/json; charset=utf-8",
				staticCDNProofSessionError,
				nil,
				nil,
			),
		}
	}
	now := time.Now()
	token, exp := s.srv.mintCDNFormProof(rc.SessionHash, now)
	s.srv.incCDNFormProofMinted()
	s.srv.promoteCDNProofAdvisoryHuman(rc, 0.75, evHumanCDNFormMint)
	s.srv.logTelemetry(rc, "cdn_form_proof_minted")
	body, err := json.Marshal(struct {
		Proof     string `json:"proof"`
		ExpiresAt int64  `json:"expires_at"`
	}{
		Proof:     token,
		ExpiresAt: exp,
	})
	if err != nil {
		s.srv.logger.Error("marshal cdn form proof failed", "err", err)
		body = []byte("{}")
	}

	cookie := s.srv.cdnProof.cookieName + "=" + token + "; Path=/; HttpOnly; SameSite=Lax; Max-Age=" + strconv.Itoa(s.srv.cdnProof.ttlSeconds)
	scheme, authoritative := s.srv.effectiveViewerScheme(rc)
	if scheme == "https" || (!authoritative && strings.EqualFold(rc.Headers[":scheme"], "https")) {
		cookie += "; Secure"
	}
	return Decision{
		Kind: DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(
			typev3.StatusCode_OK,
			"application/json; charset=utf-8",
			body,
			map[string]string{"set-cookie": cookie},
			nil,
		),
	}
}

// canMintCDNFormProof enforces the configured mint gate before signing a CDN form proof:
//   - When session.cloudfront_origin_verify_header is configured on the policy, requires
//     rc.OriginVerified (failing closed when EXTPROC_ORIGIN_VERIFY_SECRET is missing unless
//     allow_unverified_origin / EXTPROC_ALLOW_UNVERIFIED_ORIGIN_PROOF explicitly opts out) so
//     direct-to-NLB callers bypassing CloudFront cannot mint proofs.
//   - When attestation_header is configured, requires a constant-time match against
//     EXTPROC_CDN_ATTESTATION_SECRET (fails closed if the secret is missing — never falls back).
//   - Without attestation_header, requires Sec-Fetch-Site: same-origin, blocks non-fetch browser
//     contexts (e.g. <img>/<script>/<iframe> subresources or top-level navigate via Sec-Fetch-Mode /
//     Sec-Fetch-Dest, and requires both headers when require_fetch_metadata is enabled), and checks
//     Referer against configured form routes. Intentionally independent of session taint/shadow
//     state so /_chicane/proof never acts as a client-visible shadow classification oracle.
func (s *Server) canMintCDNFormProof(rc *RequestContext) bool {
	if s.originVerifyHeader != "" && (len(s.originVerifySecret) > 0 || !s.cdnProof.allowUnverifiedOrigin) && !rc.OriginVerified {
		return false
	}
	if s.cdnProof.attestationHeader != "" {
		if len(s.cdnProof.attestationSecret) == 0 {
			return false
		}
		got := strings.TrimSpace(rc.Headers[s.cdnProof.attestationHeader])
		return got != "" && hmac.Equal([]byte(got), s.cdnProof.attestationSecret)
	}
	if !strings.EqualFold(strings.TrimSpace(rc.Headers["sec-fetch-site"]), "same-origin") {
		return false
	}
	secMode := strings.ToLower(strings.TrimSpace(rc.Headers["sec-fetch-mode"]))
	secDest := strings.ToLower(strings.TrimSpace(rc.Headers["sec-fetch-dest"]))
	if s.cdnProof.requireFetchMetadata && (secMode == "" || secDest == "") {
		return false
	}
	if secMode != "" && secMode != "same-origin" && secMode != "cors" {
		return false
	}
	if secDest != "" && secDest != "empty" {
		return false
	}
	if !s.cdnProof.allowAnySameOriginReferer && len(s.formRoutes) == 0 && len(s.formRenderPrefixes) == 0 {
		return true
	}
	ref := strings.TrimSpace(rc.Headers["referer"])
	if ref == "" {
		return false
	}
	u, err := url.Parse(ref)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return false
	}
	if !s.refererMatchesRequestOrigin(rc, u) {
		return false
	}
	refPath, suspicious := normalizePath(u.EscapedPath())
	if suspicious {
		return false
	}
	if s.cdnProof.allowAnySameOriginReferer {
		if refPath == s.cdnProof.mintPath || refPath == "/api" || strings.HasPrefix(refPath, "/api/") {
			return false
		}
		if s.isStaticPath(refPath) {
			return false
		}
		if s.isKnownDecoyPath(refPath) {
			return false
		}
		return true
	}
	return s.isFormRenderPath(refPath)
}

func splitHostPortWithDefault(rawHost, scheme string) (string, string, bool) {
	rawHost = strings.TrimSpace(rawHost)
	if rawHost == "" {
		return "", "", false
	}
	defaultPort := "443"
	if scheme == "http" {
		defaultPort = "80"
	}
	host := rawHost
	port := defaultPort
	if h, p, err := net.SplitHostPort(rawHost); err == nil {
		host = h
		port = p
	} else if strings.HasPrefix(rawHost, "[") && strings.HasSuffix(rawHost, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(rawHost, "["), "]")
	} else if strings.Count(rawHost, ":") == 1 {
		// Reject malformed host:port values that net.SplitHostPort failed to parse.
		return "", "", false
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || port == "" {
		return "", "", false
	}
	return host, port, true
}

func (s *Server) effectiveViewerScheme(rc *RequestContext) (string, bool) {
	if s.cdnProof.viewerScheme != "" {
		return s.cdnProof.viewerScheme, true
	}
	return strings.ToLower(strings.TrimSpace(cmp.Or(rc.Headers["x-forwarded-proto"], rc.Headers[":scheme"]))), false
}

func (s *Server) refererMatchesRequestOrigin(rc *RequestContext, u *url.URL) bool {
	refScheme := strings.ToLower(u.Scheme)
	refHost, refPort, ok := splitHostPortWithDefault(u.Host, refScheme)
	if !ok {
		return false
	}
	reqAuthority := strings.TrimSpace(cmp.Or(rc.Headers[":authority"], rc.Headers["host"]))
	reqScheme, _ := s.effectiveViewerScheme(rc)
	if reqAuthority == "" || (reqScheme != "http" && reqScheme != "https") {
		return false
	}
	if reqScheme != refScheme {
		return false
	}
	reqHost, reqPort, reqOK := splitHostPortWithDefault(reqAuthority, reqScheme)
	if !reqOK {
		return false
	}
	return refHost == reqHost && refPort == reqPort
}

func (s *Server) evaluateCDNFormProofOnce(rc *RequestContext, now time.Time) {
	if !s.cdnProof.enabled || rc.CDNProofChecked || rc.ProtectedRoute == "" {
		return
	}
	rc.CDNProofChecked = true
	s.incCDNFormProofChecked(rc.Method, rc.ProtectedRoute)
	if s.verifyCDNFormProof(rc, now) {
		rc.FormRendered = true
		s.incCDNFormProofVerified(rc.Method, rc.ProtectedRoute)
		s.promoteCDNProofAdvisoryHuman(rc, 0.78, evHumanCDNFormProof)
		s.logTelemetry(
			rc,
			"cdn_form_proof_verified",
			slog.String("defense.route", rc.ProtectedRoute),
			slog.String("http.request_id", sanitizeLogValue(rc.Headers["x-request-id"], 128)),
		)
	}
}

func (s *Server) promoteCDNProofAdvisoryHuman(rc *RequestContext, confidence float64, evidence []string) {
	if rc == nil || rc.Actor.Class != ActorUnknown {
		return
	}
	if rc.CanaryTripped ||
		rc.HandmadeMozillaUA ||
		rc.HeaderIdentityConflict ||
		rc.FetchMetadataConflict ||
		rc.HeadlessClientHints ||
		rc.TLSNameMismatch ||
		rc.SeveralSignsFlagged ||
		rc.MatchedCELRuleID != "" ||
		rc.ActiveDecision != nil ||
		s.isLocallyShadowed(rc.SessionHash) {
		return
	}
	rc.Actor = ActorVerdict{
		Class:        ActorHuman,
		Confidence:   confidence,
		Evidence:     evidence,
		AdvisoryOnly: true,
	}
}

func clearCDNProofAdvisoryHuman(rc *RequestContext) {
	if rc != nil && rc.Actor.AdvisoryOnly && rc.Actor.Class == ActorHuman &&
		slices.Equal(rc.Actor.Evidence, evHumanCDNFormProof) {
		rc.Actor = ActorVerdict{
			Class:      ActorUnknown,
			Confidence: 0.50,
			Evidence:   evInsufficient,
		}
	}
}

// mintCDNFormProof creates a short-lived symmetric HMAC-SHA256 token bound to sessionHash so
// full-page CDN-cached sites can prove real browser form visits via an uncached mint endpoint.
func (s *Server) mintCDNFormProof(sessionHash string, now time.Time) (string, int64) {
	exp := now.Unix() + int64(s.cdnProof.ttlSeconds)
	sig := s.hmacTag("cdnfp", sessionHash+"|"+strconv.FormatInt(exp, 10))[:32]
	return strconv.FormatInt(exp, 16) + "." + sig, exp
}

// hasBindableSessionIdentity reports whether rc has a real session cookie or a valid parsed client IP
// (preventing CDN form proofs from binding to an empty-IP or malformed-header User-Agent hash).
func (s *Server) hasBindableSessionIdentity(rc *RequestContext) bool {
	if rc == nil || rc.SessionHash == "" {
		return false
	}
	if extractCookieFromHeader(rc.Headers["cookie"], s.pol.Session.CookieName) != "" {
		return true
	}
	ip := strings.TrimSpace(s.clientIPForContext(rc))
	if ip == "" {
		return false
	}
	addr, err := netip.ParseAddr(ip)
	return err == nil && addr.Zone() == ""
}

// verifyCDNFormProof validates an HMAC-SHA256 CDN form proof supplied via header or cookie.
func (s *Server) verifyCDNFormProof(rc *RequestContext, now time.Time) bool {
	if !s.cdnProof.enabled || !s.hasBindableSessionIdentity(rc) {
		return false
	}
	candidate := strings.TrimSpace(rc.Headers[s.cdnProof.headerName])
	if candidate == "" {
		candidate = strings.TrimSpace(extractCookieFromHeader(rc.Headers["cookie"], s.cdnProof.cookieName))
	}
	if candidate == "" {
		return false
	}
	expHex, sigHex, ok := strings.Cut(candidate, ".")
	if !ok || expHex == "" || len(sigHex) != 32 {
		return false
	}
	exp, err := strconv.ParseInt(expHex, 16, 64)
	if err != nil {
		return false
	}
	nowUnix := now.Unix()
	if exp <= nowUnix || exp > nowUnix+int64(s.cdnProof.ttlSeconds)+60 {
		return false
	}
	expected := s.hmacTag("cdnfp", rc.SessionHash+"|"+strconv.FormatInt(exp, 10))[:32]
	return hmac.Equal([]byte(sigHex), []byte(expected))
}
