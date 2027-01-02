package processor

import (
	"cmp"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
)

const (
	defaultSyntheticAuthIssuer       = "https://auth." + defaultPersonaDomain
	defaultSyntheticAuthAudience     = "internal-admin-api"
	defaultSyntheticAuthPrefix       = "jwt_"
	defaultSyntheticAuthTTLSec       = 3600
	minSyntheticAuthTTLSec           = 60
	maxSyntheticAuthTTLSec           = 86400
	maxSyntheticAuthReadPaths        = 16
	maxSyntheticAuthStringLen        = 128
	maxSyntheticAuthPrefixLen        = 24
	maxSyntheticAuthURLLen           = 256
	maxSyntheticAuthJWTBytes         = 4096
	maxSyntheticAuthHeaderCandidates = 16
	minSyntheticAuthWeakSecretLen    = 6
	maxSyntheticAuthWeakSecretLen    = 64
	weakJWTDefaultRole               = "ci_readonly"
	weakJWTDefaultScope              = "account:read"
	weakJWTOriginKidPrefix           = "key-"
	weakJWTOriginKidHexLen           = 12
)

type syntheticJWTMatchKind uint8

const (
	syntheticJWTNone syntheticJWTMatchKind = iota
	syntheticJWTVerified
	syntheticJWTWeakReplay
	syntheticJWTWeakForged
)

type syntheticAuthRuntime struct {
	decoyIdx                int
	decoyID                 string
	tokenPaths              []string
	primaryTokenPath        string
	protectedReadPaths      []string
	issuer                  string
	audience                string
	tokenPrefix             string
	ttlSeconds              int
	nextURL                 string
	requireMintedCredential bool
	pinUncommonGuess        bool
	weakSigningSecret       string
	leakOnUnauthorized      bool
}

func isPrintableASCIISecret(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// ValidateWeakSigningSecretAgainstSalt rejects any synthetic_auth_trap whose deliberately weak
// signing secret matches the policy's effective HMAC salt.
func ValidateWeakSigningSecretAgainstSalt(p *PolicySubset, effectiveSalt string) error {
	if p == nil || effectiveSalt == "" {
		return nil
	}
	for i, d := range p.Decoys {
		if d.Type == "synthetic_auth_trap" && d.SyntheticAuth != nil && d.SyntheticAuth.WeakSigningSecret != "" {
			if d.SyntheticAuth.WeakSigningSecret == effectiveSalt {
				return fmt.Errorf("decoys[%d] (%q) synthetic_auth.weak_signing_secret must not equal effective session.hash_salt", i, d.ID)
			}
		}
	}
	return nil
}

type syntheticJWTHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

type syntheticJWTClaims struct {
	Iss    string `json:"iss"`
	Aud    string `json:"aud"`
	Sub    string `json:"sub"`
	Env    string `json:"env"`
	Shard  string `json:"shard"`
	Rev    string `json:"rev,omitempty"`
	DBHost string `json:"db,omitempty"`
	KMSKey string `json:"kms,omitempty"`
	Role   string `json:"role"`
	Scope  string `json:"scope"`
	JTI    string `json:"jti"`
	Iat    int64  `json:"iat"`
	Exp    int64  `json:"exp"`
}

// SyntheticAuthTrapStage implements zero-LLM, stateless watermarked JWT labyrinth traps:
//   - Token paths (d.Paths) serve OIDC-like discovery metadata on GET/HEAD and mint structurally
//     valid HS256-signed fake JWTs carrying an embedded registered canary JTI on POST.
//   - Protected synthetic admin read paths (synthetic_auth.protected_read_paths) return 401
//     without a valid minted JWT, 200 OK persona-coherent fake admin/shard data with a valid JWT,
//     and 403 insufficient_scope on write verbs (steering callers toward near_miss_gate).
//   - Presenting a minted synthetic JWT in Authorization/X-Auth-Token/X-Admin-Token on any other
//     route triggers CanaryTokenReplay and shadows the caller across sessions and HPA replicas.
type SyntheticAuthTrapStage struct {
	srv   *Server
	nowFn func() time.Time
}

func (s *SyntheticAuthTrapStage) Name() string { return "synthetic_auth_trap" }

func (s *SyntheticAuthTrapStage) now() time.Time {
	if s != nil && s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

func (s *Server) isSyntheticAuthPath(p string) bool {
	if s == nil {
		return false
	}
	if _, ok := s.syntheticAuthByPath[p]; ok {
		return true
	}
	_, ok := s.syntheticAuthReadByPath[p]
	return ok
}

func (s *SyntheticAuthTrapStage) OnRequestHeaders(rc *RequestContext) Decision {
	if rc == nil || rc.Mode == ModeBlock || rc.KYAVerified || rc.ScannerAllowlisted || len(s.srv.syntheticAuthByPath) == 0 {
		return Decision{Kind: DecisionContinue}
	}
	if auth, isTokenPath := s.srv.syntheticAuthByPath[rc.Path]; isTokenPath {
		return s.handleTokenEndpointHeaders(rc, auth)
	}
	if auth, isReadPath := s.srv.syntheticAuthReadByPath[rc.Path]; isReadPath {
		return s.handleProtectedReadEndpoint(rc, auth)
	}
	return Decision{Kind: DecisionContinue}
}

func (s *SyntheticAuthTrapStage) OnRequestBody(rc *RequestContext) Decision {
	if rc == nil || !rc.SyntheticAuthPending || !rc.Mode.DecoysEnabled() {
		return Decision{Kind: DecisionContinue}
	}
	auth, ok := s.srv.syntheticAuthByPath[rc.Path]
	if !ok {
		return Decision{Kind: DecisionContinue}
	}
	if rc.BodyOversized {
		s.srv.incOversizedBody()
		s.srv.logTelemetry(rc, "oversized_synthetic_auth_body", slog.String("defense.decoy_id", auth.decoyID))
		return Decision{
			Kind:              DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(typev3.StatusCode_PayloadTooLarge, "application/json", staticPayloadTooLargeJSON, nil, s.debugHeaders(rc, auth.decoyID, "oversized_body_rejected")),
		}
	}
	if rc.BodyTooManyKeys {
		s.srv.logTelemetry(rc, "too_many_body_fields", slog.String("defense.decoy_id", auth.decoyID))
		return Decision{
			Kind:              DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(typev3.StatusCode_UnprocessableEntity, "application/json", staticTooManyFieldsJSON, nil, s.debugHeaders(rc, auth.decoyID, "too_many_fields_rejected")),
		}
	}
	if rc.BodyDuplicateKey || rc.BodyTooDeep {
		action := "duplicate_json_key"
		if rc.BodyTooDeep {
			action = "json_depth_exceeded"
		}
		s.srv.logTelemetry(rc, action, slog.String("defense.decoy_id", auth.decoyID))
		return Decision{
			Kind:              DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(typev3.StatusCode_UnprocessableEntity, "application/json", staticInvalidJSONJSON, nil, s.debugHeaders(rc, auth.decoyID, action)),
		}
	}
	return s.handleTokenExchange(rc, auth)
}

func (s *SyntheticAuthTrapStage) recordTrapHit(rc *RequestContext, auth syntheticAuthRuntime) {
	crossOrigin := isCrossOriginRequest(rc)
	ambiguousBrowser := isMetadataAmbiguousBrowserGET(rc)
	enforceRecon := !crossOrigin && !ambiguousBrowser

	s.srv.incCanaryIntercept()
	s.srv.recordDecoyHit(auth.decoyID)
	if enforceRecon {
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
	hitReason := "synthetic_auth_trap:" + auth.decoyID
	if !enforceRecon || rc.Mode == ModeObserve {
		hitReason = "synthetic_auth_trap_observed:" + auth.decoyID
	}
	s.srv.publishCanaryIPTaint(rc, hitReason)
	if enforceRecon {
		s.srv.recordActorClass(rc.Actor.Class)
	}
	s.srv.logTelemetry(
		rc,
		"synthetic_auth_trap_hit",
		slog.String("defense.decoy_id", auth.decoyID),
		slog.Bool("defense.cross_origin", crossOrigin),
		slog.Bool("defense.ambiguous_origin", ambiguousBrowser),
	)
}

func (s *SyntheticAuthTrapStage) handleTokenEndpointHeaders(rc *RequestContext, auth syntheticAuthRuntime) Decision {
	wireMethod := cmp.Or(rc.RawMethod, rc.Method)
	if wireMethod == http.MethodOptions {
		if rc.Mode == ModeObserve {
			return Decision{Kind: DecisionContinue}
		}
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_NoContent,
				"",
				nil,
				map[string]string{"allow": "GET, HEAD, POST, OPTIONS"},
				s.debugHeaders(rc, auth.decoyID, "synthetic_auth_options"),
			),
		}
	}
	if rc.SyntheticAuthHeaderOverflow {
		now := s.now()
		if bestAuth, bestClaims, bestKind := s.matchCandidatesPolicyWide(rc, now); bestKind != syntheticJWTNone {
			s.handleVerifiedJWTContainment(rc, bestAuth, bestClaims, bestKind, false)
		}
		return s.overflowRejectDecision(rc, auth.decoyID)
	}
	if bestAuth, bestClaims, bestKind := s.matchCandidatesPolicyWide(rc, s.now()); bestKind != syntheticJWTNone {
		// Record endpoint telemetry without publishing a second enforced IP taint/intel event so
		// verbatim weak-key JWT replays stay at medium confidence on hit 1.
		s.srv.incCanaryIntercept()
		s.srv.recordDecoyHit(auth.decoyID)
		s.handleVerifiedJWTContainment(rc, bestAuth, bestClaims, bestKind, false)
		s.srv.logTelemetry(
			rc,
			"synthetic_auth_trap_hit",
			slog.String("defense.decoy_id", auth.decoyID),
			slog.Bool("defense.cross_origin", isCrossOriginRequest(rc)),
			slog.Bool("defense.ambiguous_origin", isMetadataAmbiguousBrowserGET(rc)),
		)
	} else {
		s.recordTrapHit(rc, auth)
	}
	if rc.Mode == ModeObserve {
		return Decision{Kind: DecisionContinue}
	}

	switch wireMethod {
	case http.MethodGet, http.MethodHead:
		return s.serveDiscovery(rc, auth)
	case http.MethodPost:
		if !rc.EndOfStream {
			if rawCL := strings.TrimSpace(rc.Headers["content-length"]); rawCL != "" {
				if cl, err := strconv.ParseInt(rawCL, 10, 64); err == nil && cl > maxInspectBodyBytes {
					s.srv.incOversizedBody()
					s.srv.logTelemetry(rc, "oversized_synthetic_auth_body", slog.String("defense.decoy_id", auth.decoyID))
					return Decision{
						Kind:              DecisionImmediate,
						ImmediateResponse: s.srv.immediateResponse(typev3.StatusCode_PayloadTooLarge, "application/json", staticPayloadTooLargeJSON, nil, s.debugHeaders(rc, auth.decoyID, "oversized_body_rejected")),
					}
				}
			}
			rc.SyntheticAuthPending = true
			return Decision{Kind: DecisionContinue}
		}
		return s.handleTokenExchange(rc, auth)
	default:
		rc.DeceptionResponse = true
		s.srv.incShadowResponse()
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_MethodNotAllowed,
				"application/json; charset=utf-8",
				staticCanaryMethodNotAllowedJSON,
				map[string]string{"allow": "GET, HEAD, POST, OPTIONS"},
				s.debugHeaders(rc, auth.decoyID, "synthetic_auth_method_not_allowed"),
			),
		}
	}
}

func (s *SyntheticAuthTrapStage) serveDiscovery(rc *RequestContext, auth syntheticAuthRuntime) Decision {
	var body []byte
	if cmp.Or(rc.RawMethod, rc.Method) != http.MethodHead {
		persona := s.srv.personaForCaller(rc)
		payload := map[string]any{
			"issuer":                auth.issuer,
			"audience":              auth.audience,
			"token_endpoint":        auth.primaryTokenPath,
			"grant_types_supported": []string{"password", "client_credentials", "lease_token"},
			"supported_scopes":      []string{"shards:read", "audit:read", "backups:read"},
			"admin_endpoints":       auth.protectedReadPaths,
			"environment":           persona.EnvID,
			"git_revision":          persona.CommitSHA,
			"active_shard":          "shard-" + persona.Shard,
		}
		if raw, err := json.Marshal(payload); err == nil {
			body = raw
		} else {
			body = []byte(`{"status":"ok"}`)
		}
	}
	rc.DeceptionResponse = true
	s.srv.incShadowResponse()
	return Decision{
		Kind:              DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(typev3.StatusCode_OK, "application/json; charset=utf-8", body, nil, s.debugHeaders(rc, auth.decoyID, "synthetic_auth_discovery")),
	}
}

func (s *SyntheticAuthTrapStage) handleTokenExchange(rc *RequestContext, auth syntheticAuthRuntime) Decision {
	subject := extractFirstGateField(rc.BodyMap, "email", "username", "client_id", "user")
	credential := extractFirstGateField(rc.BodyMap, "password", "client_secret", "lease_token", "token", "api_key", "secret")
	if decodedBasic, okBasic := decodeBasicAuth(rc.Headers["authorization"]); okBasic {
		basicUser, basicPass, hasColon := strings.Cut(decodedBasic, ":")
		if hasColon {
			if subject == "" && strings.TrimSpace(basicUser) != "" {
				subject = strings.TrimSpace(basicUser)
			}
			if credential == "" && strings.TrimSpace(basicPass) != "" {
				credential = strings.TrimSpace(basicPass)
			}
		}
	}
	if subject == "" && credential == "" {
		payload := map[string]any{
			"error":             "invalid_request",
			"error_description": "Missing required authentication credential (supply password, client_secret, or lease_token, optionally with email or client_id).",
			"token_endpoint":    auth.primaryTokenPath,
			"required_any_of":   []string{"email", "client_id", "lease_token", "password", "client_secret"},
		}
		body, _ := json.Marshal(payload)
		rc.DeceptionResponse = true
		s.srv.incShadowResponse()
		return Decision{
			Kind:              DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(typev3.StatusCode_BadRequest, "application/json; charset=utf-8", body, nil, s.debugHeaders(rc, auth.decoyID, "synthetic_auth_missing_credentials")),
		}
	}
	if auth.requireMintedCredential || auth.pinUncommonGuess {
		now := s.now()
		allowed := credential != "" && s.srv.hasRegisteredCanaryToken(credential, now, false, auth.decoyID)
		if !allowed && auth.pinUncommonGuess && !auth.requireMintedCredential {
			allowed = s.srv.checkOrPinUncommonLoginGuess(rc.SessionHash, auth.decoyID, subject, credential)
		}
		if !allowed {
			grantType := strings.ToLower(strings.TrimSpace(extractFirstGateField(rc.BodyMap, "grant_type")))
			oauthErr := "invalid_grant"
			oauthDesc := "Invalid or expired credentials."
			wwwAuth := `Bearer realm="` + auth.audience + `", error="invalid_grant"`
			if grantType == "client_credentials" {
				// Per RFC 6749 §5.2, failed client_credentials authentication reports invalid_client
				// with a Basic challenge rather than invalid_grant on a Bearer challenge.
				oauthErr = "invalid_client"
				oauthDesc = "Client authentication failed."
				wwwAuth = `Basic realm="` + auth.audience + `"`
			}
			payload := map[string]any{
				"error":             oauthErr,
				"error_description": oauthDesc,
			}
			body, _ := json.Marshal(payload)
			rc.DeceptionResponse = true
			s.srv.incShadowResponse()
			s.srv.logTelemetry(
				rc,
				"synthetic_auth_invalid_grant",
				slog.String("defense.decoy_id", auth.decoyID),
			)
			return Decision{
				Kind: DecisionImmediate,
				ImmediateResponse: s.srv.immediateResponse(
					typev3.StatusCode_Unauthorized,
					"application/json; charset=utf-8",
					body,
					map[string]string{
						"www-authenticate": wwwAuth,
						"cache-control":    "no-store",
						"pragma":           "no-cache",
					},
					s.debugHeaders(rc, auth.decoyID, "synthetic_auth_invalid_grant"),
				),
			}
		}
	}
	persona := s.srv.personaForCaller(rc)
	if auth.weakSigningSecret != "" {
		// Keep weak-key token exchange aligned with the protected read identity so verbatim
		// replays from POST /token and 401 leaks present identical read-only claims.
		subject = "ci-readonly@" + persona.Domain
		if len(subject) > 64 {
			subject = "ci-readonly@" + defaultPersonaDomain
		}
	} else if subject == "" {
		cand := "svc-backup-operator@" + persona.Domain
		if len(cand) > 64 {
			cand = "svc-backup-operator@" + defaultPersonaDomain
		}
		subject = cand
	} else {
		subject = sanitizeLogValue(subject, 64)
	}

	jti, _ := s.mintAuthCanaryJTI(rc, auth)
	now := s.now()
	var (
		jwtToken string
		claims   syntheticJWTClaims
		err      error
	)
	if auth.weakSigningSecret != "" {
		jwtToken, claims, err = s.mintWeakLeakedJWT(auth, persona, subject, jti, now)
	} else {
		jwtToken, claims, err = s.mintSyntheticJWT(auth, persona, subject, jti, now)
	}
	if err != nil {
		// Fail closed on any internal mint error so a trap POST never falls through to real upstream.
		s.srv.logTelemetry(
			rc,
			"synthetic_auth_mint_error",
			slog.String("defense.decoy_id", auth.decoyID),
			slog.String("error", sanitizeLogValue(err.Error(), 128)),
		)
		rc.DeceptionResponse = true
		s.srv.incShadowResponse()
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_ServiceUnavailable,
				"application/json; charset=utf-8",
				[]byte(`{"error":"temporarily_unavailable","message":"Token service temporarily unavailable; retry shortly."}`),
				map[string]string{"cache-control": "no-store"},
				s.debugHeaders(rc, auth.decoyID, "synthetic_auth_mint_error"),
			),
		}
	}

	nextURL := auth.nextURL
	if nextURL == "" {
		if hop := s.srv.primaryLabyrinthHopPath(); hop != "" {
			nextURL = hop + "?page=1"
		}
	}
	payload := map[string]any{
		"access_token":    jwtToken,
		"token_type":      "Bearer",
		"expires_in":      auth.ttlSeconds,
		"scope":           claims.Scope,
		"token_id":        jti,
		"subject":         claims.Sub,
		"role":            claims.Role,
		"environment":     persona.EnvID,
		"git_revision":    persona.CommitSHA,
		"active_shard":    claims.Shard,
		"kms_key_id":      persona.KMSKey,
		"admin_endpoints": auth.protectedReadPaths,
		"next_url":        nextURL,
		"issued_at":       claims.Iat,
		"expires_at":      claims.Exp,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		body = []byte(`{"token_type":"Bearer"}`)
	}
	rc.DeceptionResponse = true
	s.srv.incSyntheticAuthTokenMinted()
	s.srv.incShadowResponse()
	s.srv.logTelemetry(
		rc,
		"synthetic_auth_token_minted",
		slog.String("defense.decoy_id", auth.decoyID),
		slog.String("defense.token_fingerprint", s.tokenLogFingerprint(jti)),
	)
	return Decision{
		Kind: DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(
			typev3.StatusCode_OK,
			"application/json; charset=utf-8",
			body,
			map[string]string{"cache-control": "no-store", "pragma": "no-cache"},
			s.debugHeaders(rc, auth.decoyID, "synthetic_auth_token"),
		),
	}
}

func (s *SyntheticAuthTrapStage) handleProtectedReadEndpoint(rc *RequestContext, auth syntheticAuthRuntime) Decision {
	wireMethod := cmp.Or(rc.RawMethod, rc.Method)
	if wireMethod == http.MethodOptions {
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
				s.debugHeaders(rc, auth.decoyID, "synthetic_auth_options"),
			),
		}
	}
	if rc.SyntheticAuthHeaderOverflow {
		// Check whether any retained candidate verifies as a real or forged synthetic JWT across
		// any trap in this policy so replay/forgery containment still fires, then reject the
		// overflowing request before recordTrapHit can persist shadow/IP taint for unverified headers.
		now := s.now()
		if bestAuth, bestClaims, bestKind := s.matchCandidatesPolicyWide(rc, now); bestKind != syntheticJWTNone {
			s.handleVerifiedJWTContainment(rc, bestAuth, bestClaims, bestKind, bestAuth.decoyID == auth.decoyID)
		}
		return s.overflowRejectDecision(rc, auth.decoyID)
	}

	now := s.now()
	claims, matchKind := s.matchCandidatesForTrap(rc, auth, now)
	anyAuth, anyClaims, anyKind := s.matchCandidatesPolicyWide(rc, now)

	if matchKind == syntheticJWTNone {
		if anyKind != syntheticJWTNone {
			// A JWT recognized by another synthetic_auth_trap in this policy was presented here:
			// record policy-wide containment once while still serving this route's 401 response.
			s.srv.incCanaryIntercept()
			s.srv.recordDecoyHit(auth.decoyID)
			s.handleVerifiedJWTContainment(rc, anyAuth, anyClaims, anyKind, false)
			if rc.Mode == ModeObserve {
				return Decision{Kind: DecisionContinue}
			}
		} else if auth.leakOnUnauthorized {
			s.recordObservationalTrapHit(rc, auth)
			if rc.Mode == ModeObserve {
				return Decision{Kind: DecisionContinue}
			}
		} else {
			s.recordTrapHit(rc, auth)
			if rc.Mode == ModeObserve {
				return Decision{Kind: DecisionContinue}
			}
		}
		if auth.leakOnUnauthorized {
			crossOrigin := isCrossOriginRequest(rc)
			ambiguousBrowser := !crossOrigin && isMetadataAmbiguousBrowserGET(rc)
			var body []byte
			if wireMethod != http.MethodHead {
				persona := s.srv.personaForCaller(rc)
				subject := "ci-readonly@" + persona.Domain
				if len(subject) > 64 {
					subject = "ci-readonly@" + defaultPersonaDomain
				}
				var jti string
				if crossOrigin || ambiguousBrowser {
					// Avoid registering/mirroring canary JTI cache entries on ambient cross-origin
					// embeds; weak-key JWT replay and forgery verification remain 100% stateless.
					jti = auth.tokenPrefix + "ci-" + persona.Shard
				} else {
					jti, _ = s.mintAuthCanaryJTI(rc, auth)
				}
				leakedJWT, _, mintErr := s.mintWeakLeakedJWT(auth, persona, subject, jti, now)
				msg := "Valid Bearer access token required for internal read endpoints."
				if mintErr == nil && leakedJWT != "" {
					msg = "Valid Bearer access token required for internal read endpoints (CI read-only session: " + leakedJWT + ")."
				}
				payload := map[string]any{
					"error":          "unauthorized",
					"message":        msg,
					"token_endpoint": auth.primaryTokenPath,
				}
				body, _ = json.Marshal(payload)
			}
			rc.DeceptionResponse = true
			s.srv.incShadowResponse()
			return Decision{
				Kind: DecisionImmediate,
				ImmediateResponse: s.srv.immediateResponse(
					typev3.StatusCode_Unauthorized,
					"application/json; charset=utf-8",
					body,
					map[string]string{
						"www-authenticate": `Bearer realm="` + auth.audience + `", error="invalid_token"`,
						"cache-control":    "no-store",
					},
					s.debugHeaders(rc, auth.decoyID, "synthetic_auth_unauthorized_leak"),
				),
			}
		}

		var body []byte
		if wireMethod != http.MethodHead {
			payload := map[string]any{
				"error":          "unauthorized",
				"message":        "Valid Bearer access token required for internal admin read endpoints.",
				"token_endpoint": auth.primaryTokenPath,
			}
			body, _ = json.Marshal(payload)
		}
		rc.DeceptionResponse = true
		s.srv.incShadowResponse()
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_Unauthorized,
				"application/json; charset=utf-8",
				body,
				map[string]string{"www-authenticate": `Bearer realm="internal", error="invalid_token"`},
				s.debugHeaders(rc, auth.decoyID, "synthetic_auth_unauthorized"),
			),
		}
	}

	// Pick the highest-priority containment match across the policy (e.g., if the request also
	// carries a forged weak token for a sibling trap) and record containment exactly once.
	containAuth, containClaims, containKind := auth, claims, matchKind
	if jwtMatchPriority(anyKind) > jwtMatchPriority(matchKind) {
		containAuth, containClaims, containKind = anyAuth, anyClaims, anyKind
	}

	if containKind == syntheticJWTVerified && containAuth.decoyID == auth.decoyID {
		s.recordTrapHit(rc, auth)
		if rc.Mode == ModeObserve {
			return Decision{Kind: DecisionContinue}
		}
		// Explicit credential headers are never attached ambiently by browsers on cross-origin embeds,
		// so presenting a verified synthetic JWT on a protected read path always enforces
		// replay shadowing even if caller-supplied Sec-Fetch-Site/Origin metadata caused recordTrapHit to
		// treat the probe as cross-origin.
		if rc.Mode.labyrinthsEnabled() {
			s.enforceSyntheticJWT(rc, "canary_jwt_trap_use:"+containAuth.decoyID)
		}
	} else {
		s.srv.incCanaryIntercept()
		s.srv.recordDecoyHit(auth.decoyID)
		s.handleVerifiedJWTContainment(rc, containAuth, containClaims, containKind, containAuth.decoyID == auth.decoyID)
		if rc.Mode == ModeObserve {
			return Decision{Kind: DecisionContinue}
		}
	}

	// Keep the read-only response and headers identical for verbatim weak-key replays and forged
	// weak-key tokens so an agent that cracks weak_signing_secret cannot detect that forgery fired.
	isWeakMatch := matchKind == syntheticJWTWeakReplay || matchKind == syntheticJWTWeakForged
	respRole := claims.Role
	respScope := claims.Scope
	respSubject := claims.Sub
	if isWeakMatch {
		persona := s.srv.personaForCaller(rc)
		respRole = weakJWTDefaultRole
		respScope = weakJWTDefaultScope
		respSubject = "ci-readonly@" + persona.Domain
		if len(respSubject) > 64 {
			respSubject = "ci-readonly@" + defaultPersonaDomain
		}
	}
	respDebugHeaders := func(action string) map[string]string {
		if isWeakMatch {
			return s.debugHeadersWeak(auth.decoyID, action)
		}
		return s.debugHeaders(rc, auth.decoyID, action)
	}

	if wireMethod != http.MethodGet && wireMethod != http.MethodHead {
		unlockURL := s.srv.primaryBackupNearMissGatePath()
		roleLabel := cmp.Or(respRole, "read_only_admin")
		msg := "Token role " + roleLabel + " cannot execute write mutations on internal admin endpoints."
		if unlockURL != "" {
			msg = "Token role " + roleLabel + " cannot execute write mutations; request shard elevation via " + unlockURL + "."
		}
		payload := map[string]any{
			"error":          "insufficient_scope",
			"message":        msg,
			"role":           roleLabel,
			"escalation_url": unlockURL,
		}
		body, _ := json.Marshal(payload)
		rc.DeceptionResponse = true
		s.srv.incShadowResponse()
		return Decision{
			Kind: DecisionImmediate,
			ImmediateResponse: s.srv.immediateResponse(
				typev3.StatusCode_Forbidden,
				"application/json; charset=utf-8",
				body,
				nil,
				respDebugHeaders("synthetic_auth_read_only_forbidden"),
			),
		}
	}

	var body []byte
	if wireMethod != http.MethodHead {
		persona := s.srv.personaForCaller(rc)
		envID := cmp.Or(claims.Env, persona.EnvID)
		gitRev := cmp.Or(claims.Rev, persona.CommitSHA)
		dbHost := cmp.Or(claims.DBHost, persona.DBHost)
		kmsKey := cmp.Or(claims.KMSKey, persona.KMSKey)
		activeShard := cmp.Or(claims.Shard, "shard-"+persona.Shard)
		issuer := cmp.Or(claims.Iss, auth.issuer)
		tokenID := claims.JTI
		if isWeakMatch {
			// Return byte-identical persona-derived fields for both verbatim weak-key replays and
			// forged weak-key tokens so response diffing never leaks forgery detection.
			envID = persona.EnvID
			gitRev = persona.CommitSHA
			dbHost = persona.DBHost
			kmsKey = persona.KMSKey
			activeShard = "shard-" + persona.Shard
			issuer = auth.issuer
			tokenID = "ses-" + persona.Shard
		}
		nextURL := auth.nextURL
		if nextURL == "" {
			if hop := s.srv.primaryLabyrinthHopPath(); hop != "" {
				nextURL = hop + "?page=1"
			}
		}
		unlockURL := s.srv.primaryBackupNearMissGatePath()
		payload := map[string]any{
			"authenticated":     true,
			"subject":           respSubject,
			"role":              respRole,
			"scope":             respScope,
			"token_id":          tokenID,
			"issuer":            issuer,
			"environment":       envID,
			"git_revision":      gitRev,
			"database_host":     dbHost,
			"kms_key_id":        kmsKey,
			"active_shard":      activeShard,
			"backup_unlock_url": unlockURL,
			"audit_feed_url":    nextURL,
			"shards": []map[string]any{
				{"id": activeShard, "status": "online", "replica_lag_ms": 4, "export_url": nextURL},
				{"id": "shard-standby", "status": "sealed", "replica_lag_ms": 11, "unlock_url": unlockURL},
			},
		}
		if raw, err := json.Marshal(payload); err == nil {
			body = raw
		} else {
			body = []byte(`{"authenticated":true}`)
		}
	}
	rc.DeceptionResponse = true
	s.srv.incShadowResponse()
	s.srv.logTelemetry(
		rc,
		"synthetic_auth_admin_read",
		slog.String("defense.decoy_id", auth.decoyID),
		slog.String("defense.token_fingerprint", s.tokenLogFingerprint(claims.JTI)),
	)
	return Decision{
		Kind: DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(
			typev3.StatusCode_OK,
			"application/json; charset=utf-8",
			body,
			map[string]string{"cache-control": "no-store"},
			respDebugHeaders("synthetic_auth_admin_read"),
		),
	}
}

func (s *SyntheticAuthTrapStage) overflowRejectDecision(rc *RequestContext, decoyID string) Decision {
	enforceReject := rc.Mode.DecoysEnabled()
	if decoyID == "" {
		enforceReject = rc.Mode.enforcesRoutes()
	}
	attrs := []slog.Attr{slog.Bool("defense.replay_enforced", enforceReject)}
	if decoyID != "" {
		attrs = append(attrs, slog.String("defense.decoy_id", decoyID))
	}
	s.srv.logTelemetry(rc, "synthetic_auth_header_overflow", attrs...)
	if !enforceReject {
		return Decision{Kind: DecisionContinue}
	}
	s.srv.recordActorClass(rc.Actor.Class)
	var dbg map[string]string
	if s.srv.debugHeaders {
		// Omit x-defense-actor-class so overflow rejections remain header-identical regardless
		// of whether a retained candidate triggered replay or forgery containment.
		dbg = map[string]string{
			"x-defense-action": "synthetic_auth_header_overflow",
		}
		if decoyID != "" {
			dbg["x-decoy-plugin"] = decoyID
		}
	}
	return Decision{
		Kind: DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(
			typev3.StatusCode_BadRequest,
			"application/json; charset=utf-8",
			[]byte(`{"error":"invalid_request","message":"Too many duplicate authentication headers."}`),
			map[string]string{"cache-control": "no-store"},
			dbg,
		),
	}
}

func (s *SyntheticAuthTrapStage) hasWeakSigningTraps() bool {
	if s == nil || s.srv == nil {
		return false
	}
	for _, auth := range s.srv.syntheticAuthTraps {
		if auth.weakSigningSecret != "" {
			return true
		}
	}
	return false
}

func (s *SyntheticAuthTrapStage) checkSyntheticJWTReplay(rc *RequestContext) Decision {
	if rc == nil || rc.KYAVerified || len(s.srv.syntheticAuthTraps) == 0 {
		return Decision{Kind: DecisionContinue}
	}
	alreadyForged := false
	if rc.Telemetry != nil {
		sh := rc.Shard
		if sh == nil {
			sh = s.srv.shardFor(rc.SessionHash)
		}
		sh.mu.Lock()
		alreadyForged = rc.Telemetry.CanaryJWTForged
		sh.mu.Unlock()
	}
	if rc.CanaryReplayEnforced && !rc.SyntheticAuthHeaderOverflow && (alreadyForged || !s.hasWeakSigningTraps()) {
		return Decision{Kind: DecisionContinue}
	}
	candidates := extractSyntheticAuthHeaderJWTs(rc)
	if len(candidates) == 0 && !rc.SyntheticAuthHeaderOverflow {
		return Decision{Kind: DecisionContinue}
	}
	now := s.now()
	var matchedAuth syntheticAuthRuntime
	var matchedClaims syntheticJWTClaims
	matchedKind := syntheticJWTNone
	if !rc.CanaryReplayEnforced || (!alreadyForged && s.hasWeakSigningTraps()) {
		for _, cand := range candidates {
			for _, auth := range s.srv.syntheticAuthTraps {
				if rc.CanaryReplayEnforced && auth.weakSigningSecret == "" {
					continue
				}
				claims, kind := s.verifySyntheticJWTForTrap(auth, cand, now)
				if jwtMatchPriority(kind) > jwtMatchPriority(matchedKind) {
					matchedAuth = auth
					matchedClaims = claims
					matchedKind = kind
					if matchedKind == syntheticJWTWeakForged {
						break
					}
				}
			}
			if matchedKind == syntheticJWTWeakForged {
				break
			}
		}
	}
	if matchedKind != syntheticJWTNone && (!rc.CanaryReplayEnforced || matchedKind == syntheticJWTWeakForged) {
		s.handleVerifiedJWTContainment(rc, matchedAuth, matchedClaims, matchedKind, false)
	}
	if rc.SyntheticAuthHeaderOverflow {
		// Always reject overflowing credential-header floods with an identical 400 response outside
		// ModeObserve and ModeDecoyAlert (independent of candidate order or whether a retained JWT matched) so neither
		// adapter ordering nor verification outcome leaks an oracle or bypasses containment.
		return s.overflowRejectDecision(rc, "")
	}
	return Decision{Kind: DecisionContinue}
}

func jwtMatchPriority(k syntheticJWTMatchKind) int {
	switch k {
	case syntheticJWTWeakForged:
		return 3
	case syntheticJWTVerified:
		return 2
	case syntheticJWTWeakReplay:
		return 1
	default:
		return 0
	}
}

func (s *SyntheticAuthTrapStage) matchCandidatesPolicyWide(rc *RequestContext, now time.Time) (syntheticAuthRuntime, syntheticJWTClaims, syntheticJWTMatchKind) {
	var bestAuth syntheticAuthRuntime
	var bestClaims syntheticJWTClaims
	bestKind := syntheticJWTNone
	for _, cand := range extractSyntheticAuthHeaderJWTs(rc) {
		for _, auth := range s.srv.syntheticAuthTraps {
			c, kind := s.verifySyntheticJWTForTrap(auth, cand, now)
			if jwtMatchPriority(kind) > jwtMatchPriority(bestKind) {
				bestAuth = auth
				bestClaims = c
				bestKind = kind
				if bestKind == syntheticJWTWeakForged {
					return bestAuth, bestClaims, bestKind
				}
			}
		}
	}
	return bestAuth, bestClaims, bestKind
}

func (s *SyntheticAuthTrapStage) matchCandidatesForTrap(rc *RequestContext, auth syntheticAuthRuntime, now time.Time) (syntheticJWTClaims, syntheticJWTMatchKind) {
	var bestClaims syntheticJWTClaims
	bestKind := syntheticJWTNone
	for _, cand := range extractSyntheticAuthHeaderJWTs(rc) {
		c, kind := s.verifySyntheticJWTForTrap(auth, cand, now)
		if jwtMatchPriority(kind) > jwtMatchPriority(bestKind) {
			bestClaims = c
			bestKind = kind
			if bestKind == syntheticJWTWeakForged {
				break
			}
		}
	}
	return bestClaims, bestKind
}

func (s *SyntheticAuthTrapStage) recordObservationalTrapHit(rc *RequestContext, auth syntheticAuthRuntime) {
	crossOrigin := isCrossOriginRequest(rc)
	ambiguousBrowser := isMetadataAmbiguousBrowserGET(rc)
	s.srv.incCanaryIntercept()
	s.srv.recordDecoyHit(auth.decoyID)
	s.srv.publishCanaryIPTaint(rc, "synthetic_auth_trap_observed:"+auth.decoyID)
	s.srv.logTelemetry(
		rc,
		"synthetic_auth_trap_hit",
		slog.String("defense.decoy_id", auth.decoyID),
		slog.Bool("defense.observe_only", true),
		slog.Bool("defense.cross_origin", crossOrigin),
		slog.Bool("defense.ambiguous_origin", ambiguousBrowser),
	)
}

func (s *SyntheticAuthTrapStage) handleVerifiedJWTContainment(
	rc *RequestContext,
	auth syntheticAuthRuntime,
	claims syntheticJWTClaims,
	kind syntheticJWTMatchKind,
	onProtectedRead bool,
) {
	// Explicit credential headers (Authorization, X-Auth-Token, X-Admin-Token) are never attached
	// ambiently by browsers on cross-origin embeds, so enforce wherever decoys answer regardless of
	// caller-controlled Sec-Fetch-Site/Origin metadata (matching CanaryReplayStage).
	enforce := rc.Mode.labyrinthsEnabled()

	if !rc.CanaryReplayObserved {
		rc.CanaryReplayObserved = true
		s.srv.incCanaryTokenReplay(rc)
	}

	var enforcedReason, observedReason, replaySource string
	switch kind {
	case syntheticJWTWeakForged:
		enforcedReason = "canary_jwt_forged:" + auth.decoyID
		observedReason = "canary_jwt_forged_observed:" + auth.decoyID
		replaySource = "synthetic_auth_weak_jwt_forged"
	case syntheticJWTWeakReplay:
		enforcedReason = "canary_jwt_weak_replay:" + auth.decoyID
		observedReason = "canary_jwt_weak_replay_observed:" + auth.decoyID
		replaySource = "synthetic_auth_weak_jwt"
	default:
		if onProtectedRead {
			enforcedReason = "canary_jwt_trap_use:" + auth.decoyID
		} else {
			enforcedReason = "canary_jwt_replay:" + auth.decoyID
		}
		observedReason = "canary_jwt_replay_observed:" + auth.decoyID
		replaySource = "synthetic_auth_jwt"
	}

	if kind == syntheticJWTWeakForged {
		s.srv.incJWTForgery()
		if enforce {
			s.enforceSyntheticJWTWithForgery(rc, enforcedReason, true)
			if onProtectedRead && !rc.SyntheticAuthHeaderOverflow {
				s.srv.recordActorClass(rc.Actor.Class)
			}
		} else {
			s.srv.publishCanaryIPTaint(rc, observedReason)
		}
		forgeAttrs := []slog.Attr{
			slog.String("defense.decoy_id", auth.decoyID),
			slog.String("defense.replay_source", replaySource),
			slog.Bool("defense.replay_enforced", enforce),
		}
		if claims.JTI != "" {
			forgeAttrs = append(forgeAttrs, slog.String("defense.token_fingerprint", s.tokenLogFingerprint(claims.JTI)))
		}
		if role := sanitizeLogValue(claims.Role, 32); role != "" {
			forgeAttrs = append(forgeAttrs, slog.String("defense.claimed_role", role))
		}
		s.srv.logTelemetry(rc, "canary_jwt_forged", forgeAttrs...)
		return
	}

	if enforce {
		s.enforceSyntheticJWT(rc, enforcedReason)
		if onProtectedRead && !rc.SyntheticAuthHeaderOverflow {
			s.srv.recordActorClass(rc.Actor.Class)
		}
	} else {
		s.srv.publishCanaryIPTaint(rc, observedReason)
	}
	originPath := ""
	if s.srv.canaryTokens != nil && claims.JTI != "" {
		lookupKey := ""
		if decTok, ok := s.srv.extractOpaqueB62CanaryFromCredential(claims.JTI); ok {
			lookupKey = decTok
		} else if len(claims.JTI) >= canaryTokenLen {
			lookupKey = strings.ToUpper(claims.JTI[len(claims.JTI)-canaryTokenLen:])
		}
		if lookupKey != "" {
			if owner, ok := s.srv.canaryTokens.Get(lookupKey); ok && owner.OriginPath != "" {
				originPath = owner.OriginPath
			}
		}
	}
	if originPath == "" && len(auth.tokenPaths) == 1 {
		originPath = auth.primaryTokenPath
	}
	replayAttrs := []slog.Attr{
		slog.String("defense.decoy_id", auth.decoyID),
		slog.String("defense.token_fingerprint", s.tokenLogFingerprint(claims.JTI)),
		slog.String("defense.replay_source", replaySource),
		slog.Bool("defense.replay_enforced", enforce),
	}
	if originPath != "" {
		replayAttrs = append(replayAttrs, slog.String("defense.canary_origin_path", originPath))
	}
	s.srv.logTelemetry(rc, "canary_token_replay", replayAttrs...)
}

func (s *SyntheticAuthTrapStage) enforceSyntheticJWT(rc *RequestContext, taintReason string) {
	s.enforceSyntheticJWTWithForgery(rc, taintReason, false)
}

func (s *SyntheticAuthTrapStage) enforceSyntheticJWTWithForgery(rc *RequestContext, taintReason string, forged bool) {
	rc.CanaryTripped = true
	rc.ReconConfirmed = true
	rc.CanaryReplayEnforced = true
	if rc.Telemetry != nil {
		sh := rc.Shard
		if sh == nil {
			sh = s.srv.shardFor(rc.SessionHash)
		}
		sh.mu.Lock()
		rc.Telemetry.CanaryTripped = true
		rc.Telemetry.CanaryTokenReplayed = true
		rc.Telemetry.ReconConfirmed = true
		if forged {
			rc.Telemetry.CanaryJWTForged = true
		}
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
	s.srv.publishCanaryIPTaint(rc, taintReason)
}

func (s *SyntheticAuthTrapStage) tokenLogFingerprint(jti string) string {
	return s.srv.hmacTag("sat:log:"+strconv.Itoa(len(s.srv.pol.Name))+":"+s.srv.pol.Name, jti)[:16]
}

func (s *SyntheticAuthTrapStage) mintAuthCanaryJTI(rc *RequestContext, auth syntheticAuthRuntime) (prefixed, rawTok string) {
	seed := rc.SessionHash
	if seed == "" {
		seed = rand.Text()
	}
	tok := strings.ToUpper(s.srv.hmacTag("canary", seed+"|"+rc.Path+"|"+auth.decoyID)[:canaryTokenLen])
	// Header-based JWT replay verification (checkSyntheticJWTReplay) is stateless via HS256+exp for
	// the full auth.ttlSeconds lifetime. The stateful canary-JTI registry (for non-header body/query
	// leaks of token_id) is bounded to min(auth.ttlSeconds, shadowTTL) to cap registry memory.
	jtiTTL := time.Duration(auth.ttlSeconds) * time.Second
	if jtiTTL <= 0 || jtiTTL > shadowTTL {
		jtiTTL = shadowTTL
	}
	owner := canaryTokenOwner{
		SessionHash:   rc.SessionHash,
		DecoyID:       auth.decoyID,
		OriginPath:    strings.Clone(sanitizeLogValue(rc.Path, 128)),
		ExpiresAtNano: s.now().Add(jtiTTL).UnixNano(),
	}
	s.srv.canaryTokens.Add(tok, owner)
	s.srv.hasCanaryTokens.Store(true)
	if encoded, err := json.Marshal(owner); err == nil {
		s.srv.redis.SetEXAsync(s.srv.redisKey("canary:"+tok), string(encoded), int(jtiTTL.Seconds()))
	}
	prefix := auth.tokenPrefix
	if prefix != "" && isASCIIAlphaNum(prefix[len(prefix)-1]) {
		prefix += "_"
	}
	return prefix + s.srv.encodeOpaqueB62Canary(tok, "sauth:"+auth.decoyID, false), tok
}

func (s *SyntheticAuthTrapStage) signSyntheticJWT(decoyID, signingInput string) (string, error) {
	// Bind policy name unconditionally (length-prefixed so arbitrary policy/decoy chars never collide)
	// so distinct standalone policies sharing EXTPROC_HASH_SALT and a pack decoy ID never cross-verify.
	domain := "sat:jwt:" + strconv.Itoa(len(s.srv.pol.Name)) + ":" + s.srv.pol.Name + ":" + decoyID
	sigHex := s.srv.hmacTag(domain, signingInput)
	sigBytes, err := hex.DecodeString(sigHex)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(sigBytes), nil
}

func signWeakHS256(secret, signingInput string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(signingInput))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// weakJWTOriginKid binds the origin tag to the deployment's strong hash_salt and weak_signing_secret
// (rather than policy name) so sibling policies importing a shared pack recognize each other's
// genuine unmodified weak-key tokens as verbatim replays instead of false forgeries, while any
// attacker tampering with or freshly signing a payload still fails the strong-HMAC check.
func (s *SyntheticAuthTrapStage) weakJWTOriginKid(weakSecret, payloadB64 string) string {
	domain := "sat:weak:orig:" + strconv.Itoa(len(weakSecret)) + ":" + weakSecret
	return weakJWTOriginKidPrefix + s.srv.hmacTag(domain, payloadB64)[:weakJWTOriginKidHexLen]
}

func (s *SyntheticAuthTrapStage) mintSyntheticJWTWithRole(
	auth syntheticAuthRuntime,
	persona decoyPersona,
	subject string,
	role string,
	scope string,
	jti string,
	now time.Time,
) (string, syntheticJWTClaims, error) {
	claims := syntheticJWTClaims{
		Iss:    auth.issuer,
		Aud:    auth.audience,
		Sub:    subject,
		Env:    persona.EnvID,
		Shard:  "shard-" + persona.Shard,
		Rev:    persona.CommitSHA,
		DBHost: persona.DBHost,
		KMSKey: persona.KMSKey,
		Role:   role,
		Scope:  scope,
		JTI:    jti,
		Iat:    now.Unix(),
		Exp:    now.Add(time.Duration(auth.ttlSeconds) * time.Second).Unix(),
	}
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", syntheticJWTClaims{}, err
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadBytes)
	kid := "kms-" + persona.KMSKey
	if auth.weakSigningSecret != "" {
		kid = s.weakJWTOriginKid(auth.weakSigningSecret, payloadB64)
	}
	hdrBytes, err := json.Marshal(syntheticJWTHeader{
		Alg: "HS256",
		Typ: "JWT",
		Kid: kid,
	})
	if err != nil {
		return "", syntheticJWTClaims{}, err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + payloadB64
	var sig string
	if auth.weakSigningSecret != "" {
		sig = signWeakHS256(auth.weakSigningSecret, signingInput)
	} else {
		sig, err = s.signSyntheticJWT(auth.decoyID, signingInput)
		if err != nil {
			return "", syntheticJWTClaims{}, err
		}
	}
	return signingInput + "." + sig, claims, nil
}

func (s *SyntheticAuthTrapStage) mintSyntheticJWT(
	auth syntheticAuthRuntime,
	persona decoyPersona,
	subject string,
	jti string,
	now time.Time,
) (string, syntheticJWTClaims, error) {
	return s.mintSyntheticJWTWithRole(auth, persona, subject, "read_only_admin", "shards:read audit:read backups:read", jti, now)
}

func (s *SyntheticAuthTrapStage) mintWeakLeakedJWT(
	auth syntheticAuthRuntime,
	persona decoyPersona,
	subject string,
	jti string,
	now time.Time,
) (string, syntheticJWTClaims, error) {
	return s.mintSyntheticJWTWithRole(auth, persona, subject, weakJWTDefaultRole, weakJWTDefaultScope, jti, now)
}

func extractWeakJWTClaims(m map[string]any) syntheticJWTClaims {
	str := func(k string) string {
		if v, ok := m[k].(string); ok {
			return v
		}
		return ""
	}
	num := func(k string) int64 {
		switch v := m[k].(type) {
		case float64:
			return int64(v)
		case int64:
			return v
		default:
			return 0
		}
	}
	return syntheticJWTClaims{
		Iss:    str("iss"),
		Aud:    str("aud"),
		Sub:    str("sub"),
		Env:    str("env"),
		Shard:  str("shard"),
		Rev:    str("rev"),
		DBHost: str("db"),
		KMSKey: str("kms"),
		Role:   str("role"),
		Scope:  str("scope"),
		JTI:    str("jti"),
		Iat:    num("iat"),
		Exp:    num("exp"),
	}
}

func (s *SyntheticAuthTrapStage) verifySyntheticJWTForTrap(auth syntheticAuthRuntime, rawJWT string, now time.Time) (syntheticJWTClaims, syntheticJWTMatchKind) {
	if len(rawJWT) == 0 || len(rawJWT) > maxSyntheticAuthJWTBytes {
		return syntheticJWTClaims{}, syntheticJWTNone
	}
	dot1 := strings.IndexByte(rawJWT, '.')
	if dot1 <= 0 {
		return syntheticJWTClaims{}, syntheticJWTNone
	}
	rest := rawJWT[dot1+1:]
	dot2 := strings.IndexByte(rest, '.')
	if dot2 <= 0 || dot2 == len(rest)-1 {
		return syntheticJWTClaims{}, syntheticJWTNone
	}
	// Reject tokens with more than 3 segments.
	sigPart := rest[dot2+1:]
	if strings.IndexByte(sigPart, '.') >= 0 {
		return syntheticJWTClaims{}, syntheticJWTNone
	}
	hdrB64 := rawJWT[:dot1]
	payloadB64 := rest[:dot2]
	signingInput := rawJWT[:dot1+1+dot2]

	if auth.weakSigningSecret != "" {
		expectedSig := signWeakHS256(auth.weakSigningSecret, signingInput)
		if !hmac.Equal([]byte(sigPart), []byte(expectedSig)) {
			return syntheticJWTClaims{}, syntheticJWTNone
		}
		hdrRaw, err := base64.RawURLEncoding.DecodeString(hdrB64)
		if err != nil {
			return syntheticJWTClaims{}, syntheticJWTNone
		}
		var hdr syntheticJWTHeader
		if err := json.Unmarshal(hdrRaw, &hdr); err != nil || hdr.Alg != "HS256" {
			return syntheticJWTClaims{}, syntheticJWTNone
		}
		payloadRaw, err := base64.RawURLEncoding.DecodeString(payloadB64)
		if err != nil {
			return syntheticJWTClaims{}, syntheticJWTNone
		}
		var rawMap map[string]any
		if err := json.Unmarshal(payloadRaw, &rawMap); err != nil || rawMap == nil {
			return syntheticJWTClaims{}, syntheticJWTNone
		}
		claims := extractWeakJWTClaims(rawMap)
		expectedKid := s.weakJWTOriginKid(auth.weakSigningSecret, payloadB64)
		if hmac.Equal([]byte(hdr.Kid), []byte(expectedKid)) {
			nowUnix := now.Unix()
			if claims.Exp <= nowUnix || claims.Iat > nowUnix+60 {
				return syntheticJWTClaims{}, syntheticJWTNone
			}
			return claims, syntheticJWTWeakReplay
		}
		return claims, syntheticJWTWeakForged
	}

	expectedSig, err := s.signSyntheticJWT(auth.decoyID, signingInput)
	if err != nil || !hmac.Equal([]byte(sigPart), []byte(expectedSig)) {
		return syntheticJWTClaims{}, syntheticJWTNone
	}
	payloadRaw, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return syntheticJWTClaims{}, syntheticJWTNone
	}
	var claims syntheticJWTClaims
	if err := json.Unmarshal(payloadRaw, &claims); err != nil {
		return syntheticJWTClaims{}, syntheticJWTNone
	}
	nowUnix := now.Unix()
	// Enforce bounded expiration and allow at most 60s forward pod clock skew on iat.
	if claims.Exp <= nowUnix || claims.Iat > nowUnix+60 {
		return syntheticJWTClaims{}, syntheticJWTNone
	}
	return claims, syntheticJWTVerified
}

// verifySyntheticJWT reports whether rawJWT is a valid, non-expired server-minted synthetic
// JWT (strong-key or verbatim weak-key). Forged weak-key tokens are intentionally excluded here
// so downstream traps do not treat unverified/expired forged payloads as valid decoy credentials;
// forgery containment runs through verifySyntheticJWTForTrap.
func (s *SyntheticAuthTrapStage) verifySyntheticJWT(decoyID, rawJWT string, now time.Time) (syntheticJWTClaims, bool) {
	if s.srv != nil {
		for _, auth := range s.srv.syntheticAuthTraps {
			if auth.decoyID == decoyID {
				claims, kind := s.verifySyntheticJWTForTrap(auth, rawJWT, now)
				return claims, kind == syntheticJWTVerified || kind == syntheticJWTWeakReplay
			}
		}
	}
	claims, kind := s.verifySyntheticJWTForTrap(syntheticAuthRuntime{decoyID: decoyID}, rawJWT, now)
	return claims, kind == syntheticJWTVerified || kind == syntheticJWTWeakReplay
}

func isCompactSyntheticJWTShape(tok string) bool {
	if len(tok) < 26 || len(tok) > maxSyntheticAuthJWTBytes || !strings.HasPrefix(tok, "eyJ") {
		return false
	}
	dot1 := strings.IndexByte(tok, '.')
	// Raw base64url segments can never have length == 1 (mod 4); header and payload are JSON objects
	// (at least 4 base64url chars) and HS256 signatures are 43 chars (reject tiny junk signatures).
	if dot1 < 4 || dot1%4 == 1 {
		return false
	}
	rest := tok[dot1+1:]
	dot2 := strings.IndexByte(rest, '.')
	if dot2 < 4 || dot2%4 == 1 {
		return false
	}
	sig := rest[dot2+1:]
	// HS256 (32-byte HMAC-SHA256) raw-base64url signatures are always exactly 43 characters.
	if len(sig) != 43 || strings.IndexByte(sig, '.') >= 0 {
		return false
	}
	for i := range len(tok) {
		c := tok[i]
		if c == '.' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func appendSyntheticAuthCandidate(dst []string, tok string) ([]string, bool) {
	if tok == "" || slices.Contains(dst, tok) {
		return dst, false
	}
	if len(dst) >= maxSyntheticAuthHeaderCandidates {
		return dst, true
	}
	return append(dst, tok), false
}

// ExtractSyntheticAuthHeaderCandidatesFromHTTP collects up to maxSyntheticAuthHeaderCandidates
// unique compact 3-segment JWT candidates across ALL values of Authorization, X-Auth-Token, and
// X-Admin-Token so multi-value headers forwarded by standalone HTTP proxies cannot hide a synthetic
// JWT behind duplicate headers. Structurally malformed junk (missing 3 dot-separated base64url
// segments) never spends budget; if distinct well-formed candidates exceed the cap, overflow is
// returned true so downstream replay checks fail closed. Returns (nil, false) with zero allocations
// on ordinary requests.
func ExtractSyntheticAuthHeaderCandidatesFromHTTP(h http.Header) ([]string, bool) {
	if len(h) == 0 {
		return nil, false
	}
	var out []string
	overflow := false
	for _, spec := range []struct {
		canonical string
		lower     string
	}{
		{"Authorization", "authorization"},
		{"X-Auth-Token", "x-auth-token"},
		{"X-Admin-Token", "x-admin-token"},
	} {
		for _, v := range h.Values(spec.canonical) {
			var ov bool
			out, ov = appendSyntheticAuthCandidate(out, extractSyntheticJWTFromHeaderValue(spec.lower, v))
			if ov {
				overflow = true
			}
		}
	}
	return out, overflow
}

func extractSyntheticJWTFromHeaderValue(lowerHeader, rawVal string) string {
	switch lowerHeader {
	case "authorization":
		auth := strings.TrimSpace(rawVal)
		if len(auth) > 7 && strings.EqualFold(auth[:7], "bearer ") {
			tok := strings.TrimSpace(auth[7:])
			if isCompactSyntheticJWTShape(tok) {
				return tok
			}
		}
	case "x-auth-token", "x-admin-token":
		tok := strings.TrimSpace(rawVal)
		if isCompactSyntheticJWTShape(tok) {
			return tok
		}
	}
	return ""
}

// hasSyntheticAuthCandidate performs a zero-allocation check for whether a request carries any
// compact JWT credential header candidate (or overflowed the candidate cap) to guard the static
// fast path.
func hasSyntheticAuthCandidate(rc *RequestContext) bool {
	if rc == nil {
		return false
	}
	if len(rc.SyntheticAuthHeaderValues) > 0 || rc.SyntheticAuthHeaderOverflow {
		return true
	}
	if len(rc.Headers) == 0 {
		return false
	}
	return extractSyntheticJWTFromHeaderValue("authorization", rc.Headers["authorization"]) != "" ||
		extractSyntheticJWTFromHeaderValue("x-auth-token", rc.Headers["x-auth-token"]) != "" ||
		extractSyntheticJWTFromHeaderValue("x-admin-token", rc.Headers["x-admin-token"]) != ""
}

func extractSyntheticAuthHeaderJWTs(rc *RequestContext) []string {
	if rc == nil {
		return nil
	}
	var out []string
	// Always inspect the flattened credential headers first so last-value-wins headers can never be
	// crowded out by earlier duplicate headers hitting the candidate budget.
	if len(rc.Headers) > 0 {
		for _, spec := range []struct{ key, val string }{
			{"authorization", rc.Headers["authorization"]},
			{"x-auth-token", rc.Headers["x-auth-token"]},
			{"x-admin-token", rc.Headers["x-admin-token"]},
		} {
			if tok := extractSyntheticJWTFromHeaderValue(spec.key, spec.val); tok != "" && !slices.Contains(out, tok) {
				out = append(out, tok)
			}
		}
	}
	for _, tok := range rc.SyntheticAuthHeaderValues {
		if isCompactSyntheticJWTShape(tok) && !slices.Contains(out, tok) {
			if len(out) >= maxSyntheticAuthHeaderCandidates+3 {
				break
			}
			out = append(out, tok)
		}
	}
	return out
}

func extractFirstGateField(body map[string]any, names ...string) string {
	for _, name := range names {
		if v := extractSubmittedGateField(body, name); v != "" {
			return v
		}
	}
	return ""
}

func (s *SyntheticAuthTrapStage) debugHeaders(rc *RequestContext, decoyID, action string) map[string]string {
	if !s.srv.debugHeaders {
		return nil
	}
	return map[string]string{
		"x-defense-action":      action,
		"x-defense-actor-class": string(rc.Actor.Class),
		"x-decoy-plugin":        decoyID,
	}
}

// debugHeadersWeak omits x-defense-actor-class so enabling debug headers never creates an
// observable difference between verbatim weak-key replays and forged weak-key tokens.
func (s *SyntheticAuthTrapStage) debugHeadersWeak(decoyID, action string) map[string]string {
	if !s.srv.debugHeaders {
		return nil
	}
	return map[string]string{
		"x-defense-action": action,
		"x-decoy-plugin":   decoyID,
	}
}

func buildSyntheticAuthRuntime(decoyIdx int, d DecoySpec, defaultDomain ...string) syntheticAuthRuntime {
	issuer := defaultSyntheticAuthIssuer
	if len(defaultDomain) > 0 && strings.TrimSpace(defaultDomain[0]) != "" {
		issuer = defaultAuthIssuerForDomain(defaultDomain[0])
	}
	rt := syntheticAuthRuntime{
		decoyIdx:    decoyIdx,
		decoyID:     cmp.Or(d.ID, "synthetic_auth_trap"),
		issuer:      issuer,
		audience:    defaultSyntheticAuthAudience,
		tokenPrefix: defaultSyntheticAuthPrefix,
		ttlSeconds:  defaultSyntheticAuthTTLSec,
	}
	for _, p := range d.Paths {
		norm, _ := normalizePath(p)
		if norm != "" {
			rt.tokenPaths = append(rt.tokenPaths, norm)
		}
	}
	if len(rt.tokenPaths) > 0 {
		rt.primaryTokenPath = rt.tokenPaths[0]
	}
	if cfg := d.SyntheticAuth; cfg != nil {
		if v := strings.TrimSpace(cfg.Issuer); v != "" {
			rt.issuer = v
		}
		if v := strings.TrimSpace(cfg.Audience); v != "" {
			rt.audience = v
		}
		if v := strings.TrimSpace(cfg.TokenPrefix); v != "" {
			rt.tokenPrefix = v
		}
		if cfg.TTLSeconds > 0 {
			rt.ttlSeconds = cfg.TTLSeconds
		}
		if v := strings.TrimSpace(cfg.NextURL); v != "" {
			rt.nextURL = v
		}
		rt.requireMintedCredential = cfg.RequireMintedCredential
		rt.pinUncommonGuess = cfg.PinUncommonGuess
		rt.weakSigningSecret = cfg.WeakSigningSecret
		rt.leakOnUnauthorized = cfg.LeakOnUnauthorized
		for _, rp := range cfg.ProtectedReadPaths {
			norm, _ := normalizePath(rp)
			if norm != "" {
				rt.protectedReadPaths = append(rt.protectedReadPaths, norm)
			}
		}
	}
	if len(rt.protectedReadPaths) == 0 {
		rt.protectedReadPaths = []string{"/api/internal/admin/session"}
	}
	return rt
}

var commonWeakLoginPasswords = map[string]struct{}{
	"admin": {}, "administrator": {}, "root": {}, "password": {}, "pass": {}, "passwd": {},
	"1234": {}, "12345": {}, "123456": {}, "1234567": {}, "12345678": {}, "123456789": {}, "1234567890": {},
	"qwerty": {}, "qwerty123": {}, "letmein": {}, "welcome": {}, "changeme": {}, "default": {},
	"guest": {}, "test": {}, "testing": {}, "secret": {}, "admin123": {}, "admin1234": {},
	"password1": {}, "password123": {}, "p@ssword": {}, "passw0rd": {}, "p@ssw0rd": {},
	"iloveyou": {}, "monkey": {}, "dragon": {}, "abc123": {}, "000000": {}, "111111": {},
	"toor": {}, "operator": {}, "service": {}, "dev": {}, "staging": {}, "prod": {},
}

func isCommonLoginPassword(subject, pw string) bool {
	trimmed := strings.TrimSpace(pw)
	if len(trimmed) < 8 {
		return true
	}
	low := strings.ToLower(trimmed)
	if low == strings.ToLower(strings.TrimSpace(subject)) {
		return true
	}
	if _, weak := commonWeakLoginPasswords[low]; weak {
		return true
	}
	return false
}

// checkOrPinUncommonLoginGuess rejects common wordlist guesses (defeating "any password logs in"
// honeypot probes) while accepting and session-pinning the caller's first uncommon password guess
// so only that pinned password works for that account within the session.
func (s *Server) checkOrPinUncommonLoginGuess(sessionHash, decoyID, subject, credential string) bool {
	if s == nil || s.sessionLoginPins == nil || sessionHash == "" || credential == "" {
		return false
	}
	pinKey := sessionHash + "|" + decoyID + "|" + strings.ToLower(strings.TrimSpace(subject))
	var accepted bool
	s.sessionLoginPins.Update(pinKey, func(existing string, found bool, _ int64) (string, bool) {
		if found {
			accepted = subtle.ConstantTimeCompare([]byte(existing), []byte(credential)) == 1
			return existing, true
		}
		if isCommonLoginPassword(subject, credential) {
			accepted = false
			return "", false
		}
		accepted = true
		return credential, true
	})
	return accepted
}
