package processor

import (
	"cmp"
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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
		return s.overflowRejectDecision(rc, auth.decoyID)
	}
	s.recordTrapHit(rc, auth)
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
	if auth.requireMintedCredential {
		now := s.now()
		if credential == "" || !s.srv.hasRegisteredCanaryToken(credential, now, false, auth.decoyID) {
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
	if subject == "" {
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
	jwtToken, claims, err := s.mintSyntheticJWT(auth, persona, subject, jti, now)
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
		// Check whether any retained candidate verifies as a real synthetic JWT so replay
		// containment still fires, then reject the overflowing request before recordTrapHit
		// can persist shadow/IP taint for unverified headers.
		if rc.Mode.LabyrinthsEnabled() {
			now := s.now()
			for _, cand := range extractSyntheticAuthHeaderJWTs(rc) {
				if _, ok := s.verifySyntheticJWT(auth.decoyID, cand, now); ok {
					s.enforceSyntheticJWT(rc, "canary_jwt_trap_use:"+auth.decoyID)
					break
				}
			}
		}
		return s.overflowRejectDecision(rc, auth.decoyID)
	}
	s.recordTrapHit(rc, auth)
	if rc.Mode == ModeObserve {
		return Decision{Kind: DecisionContinue}
	}

	var claims syntheticJWTClaims
	valid := false
	now := s.now()
	for _, cand := range extractSyntheticAuthHeaderJWTs(rc) {
		if c, ok := s.verifySyntheticJWT(auth.decoyID, cand, now); ok {
			claims = c
			valid = true
			break
		}
	}
	if !valid {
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

	// Explicit credential headers are never attached ambiently by browsers on cross-origin embeds,
	// so presenting a verified synthetic JWT on a protected read path in ModeShadow always enforces
	// replay shadowing even if caller-supplied Sec-Fetch-Site/Origin metadata caused recordTrapHit to
	// treat the probe as cross-origin.
	if rc.Mode.LabyrinthsEnabled() {
		s.enforceSyntheticJWT(rc, "canary_jwt_trap_use:"+auth.decoyID)
	}

	if wireMethod != http.MethodGet && wireMethod != http.MethodHead {
		unlockURL := s.srv.primaryBackupNearMissGatePath()
		msg := "Token role read_only_admin cannot execute write mutations on internal admin endpoints."
		if unlockURL != "" {
			msg = "Token role read_only_admin cannot execute write mutations; request shard elevation via " + unlockURL + "."
		}
		payload := map[string]any{
			"error":          "insufficient_scope",
			"message":        msg,
			"role":           claims.Role,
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
				s.debugHeaders(rc, auth.decoyID, "synthetic_auth_read_only_forbidden"),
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
		nextURL := auth.nextURL
		if nextURL == "" {
			if hop := s.srv.primaryLabyrinthHopPath(); hop != "" {
				nextURL = hop + "?page=1"
			}
		}
		unlockURL := s.srv.primaryBackupNearMissGatePath()
		payload := map[string]any{
			"authenticated":     true,
			"subject":           claims.Sub,
			"role":              claims.Role,
			"scope":             claims.Scope,
			"token_id":          claims.JTI,
			"issuer":            claims.Iss,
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
			s.debugHeaders(rc, auth.decoyID, "synthetic_auth_admin_read"),
		),
	}
}

func (s *SyntheticAuthTrapStage) overflowRejectDecision(rc *RequestContext, decoyID string) Decision {
	enforceReject := rc.Mode.DecoysEnabled()
	if decoyID == "" {
		enforceReject = rc.Mode.RealRouteEnforcementEnabled()
	}
	attrs := []slog.Attr{slog.Bool("defense.replay_enforced", enforceReject)}
	if decoyID != "" {
		attrs = append(attrs, slog.String("defense.decoy_id", decoyID))
	}
	s.srv.logTelemetry(rc, "synthetic_auth_header_overflow", attrs...)
	if !enforceReject {
		return Decision{Kind: DecisionContinue}
	}
	var dbg map[string]string
	if s.srv.debugHeaders {
		dbg = map[string]string{
			"x-defense-action":      "synthetic_auth_header_overflow",
			"x-defense-actor-class": string(rc.Actor.Class),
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

func (s *SyntheticAuthTrapStage) checkSyntheticJWTReplay(rc *RequestContext) Decision {
	if rc == nil || rc.Mode == ModeBlock || rc.KYAVerified || len(s.srv.syntheticAuthTraps) == 0 {
		return Decision{Kind: DecisionContinue}
	}
	if rc.CanaryReplayEnforced && !rc.SyntheticAuthHeaderOverflow {
		return Decision{Kind: DecisionContinue}
	}
	candidates := extractSyntheticAuthHeaderJWTs(rc)
	if len(candidates) == 0 && !rc.SyntheticAuthHeaderOverflow {
		return Decision{Kind: DecisionContinue}
	}
	now := s.now()
	var matchedAuth syntheticAuthRuntime
	var matchedClaims syntheticJWTClaims
	matched := false
	if !rc.CanaryReplayEnforced {
		for _, cand := range candidates {
			for _, auth := range s.srv.syntheticAuthTraps {
				if claims, ok := s.verifySyntheticJWT(auth.decoyID, cand, now); ok {
					matchedAuth = auth
					matchedClaims = claims
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
	}
	if matched {
		// Explicit credential headers (Authorization, X-Auth-Token, X-Admin-Token) are never attached
		// ambiently by browsers on cross-origin embeds, so enforce in ModeShadow regardless of
		// caller-controlled Sec-Fetch-Site/Origin metadata (matching CanaryReplayStage).
		enforce := rc.Mode.LabyrinthsEnabled()

		if !rc.CanaryReplayObserved {
			rc.CanaryReplayObserved = true
			s.srv.incCanaryTokenReplay()
		}
		if enforce {
			s.enforceSyntheticJWT(rc, "canary_jwt_replay:"+matchedAuth.decoyID)
		} else {
			s.srv.publishCanaryIPTaint(rc, "canary_jwt_replay_observed:"+matchedAuth.decoyID)
		}
		originPath := ""
		if s.srv.canaryTokens != nil {
			lookupKey := ""
			if decTok, ok := s.srv.extractOpaqueB62CanaryFromCredential(matchedClaims.JTI); ok {
				lookupKey = decTok
			} else if len(matchedClaims.JTI) >= canaryTokenLen {
				lookupKey = strings.ToUpper(matchedClaims.JTI[len(matchedClaims.JTI)-canaryTokenLen:])
			}
			if lookupKey != "" {
				if owner, ok := s.srv.canaryTokens.Get(lookupKey); ok && owner.OriginPath != "" {
					originPath = owner.OriginPath
				}
			}
		}
		if originPath == "" && len(matchedAuth.tokenPaths) == 1 {
			originPath = matchedAuth.primaryTokenPath
		}
		replayAttrs := []slog.Attr{
			slog.String("defense.decoy_id", matchedAuth.decoyID),
			slog.String("defense.token_fingerprint", s.tokenLogFingerprint(matchedClaims.JTI)),
			slog.String("defense.replay_source", "synthetic_auth_jwt"),
			slog.Bool("defense.replay_enforced", enforce),
		}
		if originPath != "" {
			replayAttrs = append(replayAttrs, slog.String("defense.canary_origin_path", originPath))
		}
		s.srv.logTelemetry(rc, "canary_token_replay", replayAttrs...)
	}
	if rc.SyntheticAuthHeaderOverflow {
		// Always reject overflowing credential-header floods with an identical 400 response outside
		// ModeObserve (independent of candidate order or whether a retained JWT matched) so neither
		// adapter ordering nor verification outcome leaks an oracle or bypasses containment.
		return s.overflowRejectDecision(rc, "")
	}
	return Decision{Kind: DecisionContinue}
}

func (s *SyntheticAuthTrapStage) enforceSyntheticJWT(rc *RequestContext, taintReason string) {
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

func (s *SyntheticAuthTrapStage) mintSyntheticJWT(
	auth syntheticAuthRuntime,
	persona decoyPersona,
	subject string,
	jti string,
	now time.Time,
) (string, syntheticJWTClaims, error) {
	hdrBytes, err := json.Marshal(syntheticJWTHeader{
		Alg: "HS256",
		Typ: "JWT",
		Kid: "kms-" + persona.KMSKey,
	})
	if err != nil {
		return "", syntheticJWTClaims{}, err
	}
	claims := syntheticJWTClaims{
		Iss:    auth.issuer,
		Aud:    auth.audience,
		Sub:    subject,
		Env:    persona.EnvID,
		Shard:  "shard-" + persona.Shard,
		Rev:    persona.CommitSHA,
		DBHost: persona.DBHost,
		KMSKey: persona.KMSKey,
		Role:   "read_only_admin",
		Scope:  "shards:read audit:read backups:read",
		JTI:    jti,
		Iat:    now.Unix(),
		Exp:    now.Add(time.Duration(auth.ttlSeconds) * time.Second).Unix(),
	}
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", syntheticJWTClaims{}, err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payloadBytes)
	sig, err := s.signSyntheticJWT(auth.decoyID, signingInput)
	if err != nil {
		return "", syntheticJWTClaims{}, err
	}
	return signingInput + "." + sig, claims, nil
}

func (s *SyntheticAuthTrapStage) verifySyntheticJWT(decoyID, rawJWT string, now time.Time) (syntheticJWTClaims, bool) {
	if len(rawJWT) == 0 || len(rawJWT) > maxSyntheticAuthJWTBytes {
		return syntheticJWTClaims{}, false
	}
	dot1 := strings.IndexByte(rawJWT, '.')
	if dot1 <= 0 {
		return syntheticJWTClaims{}, false
	}
	rest := rawJWT[dot1+1:]
	dot2 := strings.IndexByte(rest, '.')
	if dot2 <= 0 || dot2 == len(rest)-1 {
		return syntheticJWTClaims{}, false
	}
	// Reject tokens with more than 3 segments.
	sigPart := rest[dot2+1:]
	if strings.IndexByte(sigPart, '.') >= 0 {
		return syntheticJWTClaims{}, false
	}
	signingInput := rawJWT[:dot1+1+dot2]
	expectedSig, err := s.signSyntheticJWT(decoyID, signingInput)
	if err != nil || !hmac.Equal([]byte(sigPart), []byte(expectedSig)) {
		return syntheticJWTClaims{}, false
	}
	payloadRaw, err := base64.RawURLEncoding.DecodeString(rest[:dot2])
	if err != nil {
		return syntheticJWTClaims{}, false
	}
	var claims syntheticJWTClaims
	if err := json.Unmarshal(payloadRaw, &claims); err != nil {
		return syntheticJWTClaims{}, false
	}
	nowUnix := now.Unix()
	// Enforce bounded expiration and allow at most 60s forward pod clock skew on iat.
	if claims.Exp <= nowUnix || claims.Iat > nowUnix+60 {
		return syntheticJWTClaims{}, false
	}
	return claims, true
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
