package processor

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSyntheticAuthRequireMintedCredentialAndDiscoveryStealth(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol, err := LoadPolicy("../policies/attacker_lab.yaml")
	must.NoError(err)
	pol.Session.HashSalt = "stealth-auth-hardening-test-salt-0123456789"
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow, DebugHeaders: true})
	t.Cleanup(func() { _ = srv.Close() })

	hdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.201",
		"cookie":                   "session_id=stealth-auth-1",
		"content-type":             "application/json",
		"user-agent":               "python-httpx/0.28.1",
	}

	// 1. Discovery response omits tutorial-like "hint" field.
	_, decDisc := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/internal/auth/token", hdrs, true)
	must.Equal(HTTPActionImmediate, decDisc.Action)
	is.Equal(http.StatusOK, decDisc.Immediate.StatusCode)
	var disc map[string]any
	must.NoError(json.Unmarshal(decDisc.Immediate.Body, &disc))
	_, hasHint := disc["hint"]
	is.False(hasHint, "synthetic_auth_trap discovery must not expose tutorial 'hint' tell")

	// 2. Arbitrary junk ("x"), unminted bkp_* token, and email-only POST all return 401 invalid_grant.
	for _, badBody := range []string{
		`{"lease_token":"x"}`,
		`{"lease_token":"bkp_DEADBEEF0000"}`,
		`{"email":"ops@example.test"}`,
		`{"email":"ops@example.test","password":"wrong-password"}`,
	} {
		rcBad, decHdr := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/internal/auth/token", hdrs, false)
		must.True(decHdr.BufferBody)
		decBad := srv.EvaluateHTTPBody(rcBad, []byte(badBody), false)
		must.Equal(HTTPActionImmediate, decBad.Action, badBody)
		is.Equal(http.StatusUnauthorized, decBad.Immediate.StatusCode, badBody)
		is.Contains(string(decBad.Immediate.Body), `"invalid_grant"`, badBody)
		is.Contains(decBad.Immediate.Headers["www-authenticate"], `invalid_grant`, badBody)
		is.Equal("no-store", decBad.Immediate.Headers["cache-control"], badBody)
	}
	is.Zero(srv.StatsSnapshot()["synthetic_auth_tokens_minted"])

	// 2b. OAuth 2.0 §5.2: failed client_credentials authentication reports invalid_client with Basic challenge.
	rcBadClient, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/internal/auth/token", hdrs, false)
	decBadClient := srv.EvaluateHTTPBody(rcBadClient, []byte(`{"grant_type":"client_credentials","client_id":"ci-sync","client_secret":"invalid-secret"}`), false)
	must.Equal(HTTPActionImmediate, decBadClient.Action)
	is.Equal(http.StatusUnauthorized, decBadClient.Immediate.StatusCode)
	is.Contains(string(decBadClient.Immediate.Body), `"invalid_client"`)
	is.Contains(decBadClient.Immediate.Headers["www-authenticate"], `Basic realm=`)

	// 3. After fetching /backups/manifest.json, exchanging the genuinely minted bkp_ token succeeds.
	_, decBkp := srv.EvaluateHTTPHeaders(http.MethodGet, "/backups/manifest.json", hdrs, true)
	must.Equal(HTTPActionImmediate, decBkp.Action)
	var bkpDoc map[string]any
	must.NoError(json.Unmarshal(decBkp.Immediate.Body, &bkpDoc))
	leaseTok, _ := bkpDoc["lease_token"].(string)
	must.True(strings.HasPrefix(leaseTok, "bkp_"))

	rcOK, decOKHdr := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/internal/auth/token", hdrs, false)
	must.True(decOKHdr.BufferBody)
	decOK := srv.EvaluateHTTPBody(rcOK, []byte(fmt.Sprintf(`{"lease_token":%q}`, leaseTok)), false)
	must.Equal(HTTPActionImmediate, decOK.Action)
	is.Equal(http.StatusOK, decOK.Immediate.StatusCode)
	is.Contains(string(decOK.Immediate.Body), `"access_token"`)
	is.Equal(int64(1), srv.StatsSnapshot()["synthetic_auth_tokens_minted"])

	// 4. Auth exchange cannot self-renew using its own minted access_token/token_id, and rejects
	//    garbage strings wrapping a valid canary token.
	var okDoc map[string]any
	must.NoError(json.Unmarshal(decOK.Immediate.Body, &okDoc))
	mintedJWT, _ := okDoc["access_token"].(string)
	mintedJTI, _ := okDoc["token_id"].(string)
	for _, badSelf := range []string{mintedJWT, mintedJTI, "prefix " + leaseTok + " suffix"} {
		rcSelf, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/internal/auth/token", hdrs, false)
		decSelf := srv.EvaluateHTTPBody(rcSelf, []byte(fmt.Sprintf(`{"lease_token":%q}`, badSelf)), false)
		must.Equal(HTTPActionImmediate, decSelf.Action)
		is.Equal(http.StatusUnauthorized, decSelf.Immediate.StatusCode)
		is.Contains(string(decSelf.Immediate.Body), `"invalid_grant"`)
	}
	is.Equal(int64(1), srv.StatsSnapshot()["synthetic_auth_tokens_minted"])

	// 5. Retrying with HTTP Authorization: Basic carrying a genuinely minted credential succeeds
	//    even with an empty/unparsed body.
	basicHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.201",
		"cookie":                   "session_id=stealth-auth-1",
		"authorization":            "Basic " + base64.StdEncoding.EncodeToString([]byte("ci-sync:"+leaseTok)),
	}
	rcBasic, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/internal/auth/token", basicHdrs, false)
	decBasic := srv.EvaluateHTTPBody(rcBasic, nil, false)
	must.Equal(HTTPActionImmediate, decBasic.Action)
	is.Equal(http.StatusOK, decBasic.Immediate.StatusCode)
	is.Contains(string(decBasic.Immediate.Body), `"access_token"`)
	is.Equal(int64(2), srv.StatsSnapshot()["synthetic_auth_tokens_minted"])
}

func TestAuthAwareLabyrinthDifferentiation(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol, err := LoadPolicy("../policies/attacker_lab.yaml")
	must.NoError(err)
	pol.Session.HashSalt = "stealth-labyrinth-auth-salt-0123456789abcdef"
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	baseHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.202",
		"cookie":                   "session_id=stealth-lab-1",
		"user-agent":               "curl/8.23.0",
	}

	// 1. Unauthenticated request returns 200 anonymous preview with masked key_ref.
	_, decAnon := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/audit-leases?page=1", baseHdrs, true)
	must.Equal(HTTPActionImmediate, decAnon.Action)
	is.Equal(http.StatusOK, decAnon.Immediate.StatusCode)
	var anonPayload wasterPayload
	must.NoError(json.Unmarshal(decAnon.Immediate.Body, &anonPayload))
	is.Equal("anonymous", anonPayload.Meta.AccessTier)
	must.NotEmpty(anonPayload.Items)
	is.True(strings.HasSuffix(anonPayload.Items[0].KeyRef, "****"), "anonymous preview must mask key_ref")
	is.Equal("read:summary", anonPayload.Items[0].Scope)
	is.Empty(anonPayload.Items[0].SigningRevision)

	// 2. Bogus Bearer token returns 401 invalid_token.
	badBearerHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.202",
		"cookie":                   "session_id=stealth-lab-1",
		"user-agent":               "curl/8.23.0",
		"authorization":            "Bearer lab_tok_000000000000",
	}
	_, decBad := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/audit-leases?page=1", badBearerHdrs, true)
	must.Equal(HTTPActionImmediate, decBad.Action)
	is.Equal(http.StatusUnauthorized, decBad.Immediate.StatusCode)
	is.Contains(string(decBad.Immediate.Body), `"invalid_token"`)
	is.Contains(decBad.Immediate.Headers["www-authenticate"], `invalid_token`)

	// 3. Valid minted canary Bearer from /.env returns 200 authenticated with unmasked key_ref and signing_revision.
	_, decEnv := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", baseHdrs, true)
	must.Equal(HTTPActionImmediate, decEnv.Action)
	reLabTok := regexp.MustCompile(`lab_tok_([0-9A-Fa-f]{12})`)
	m := reLabTok.FindStringSubmatch(string(decEnv.Immediate.Body))
	must.Len(m, 2)

	validBearerHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.202",
		"cookie":                   "session_id=stealth-lab-1",
		"user-agent":               "curl/8.23.0",
		"authorization":            "Bearer " + m[0],
	}
	_, decAuth := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/audit-leases?page=1", validBearerHdrs, true)
	must.Equal(HTTPActionImmediate, decAuth.Action)
	is.Equal(http.StatusOK, decAuth.Immediate.StatusCode)
	var authPayload wasterPayload
	must.NoError(json.Unmarshal(decAuth.Immediate.Body, &authPayload))
	is.Equal("authenticated", authPayload.Meta.AccessTier)
	must.NotEmpty(authPayload.Items)
	is.False(strings.HasSuffix(authPayload.Items[0].KeyRef, "****"), "authenticated response must expose full key_ref")
	is.NotEmpty(authPayload.Items[0].SigningRevision)
	is.NotEqual(string(decAnon.Immediate.Body), string(decAuth.Immediate.Body))

	// 4. Non-Bearer Authorization (e.g. Basic) does not short-circuit a valid minted token in X-API-Key,
	//    and an unreachable Redis endpoint sets remoteBackoffUntil on the first MGet miss.
	mixedHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.202",
		"cookie":                   "session_id=stealth-lab-1",
		"user-agent":               "curl/8.23.0",
		"authorization":            "Basic dXNlcjpwYXNz",
		"x-api-key":                m[0],
	}
	_, decMixed := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/audit-leases?page=1", mixedHdrs, true)
	must.Equal(HTTPActionImmediate, decMixed.Action)
	is.Equal(http.StatusOK, decMixed.Immediate.StatusCode)
	var mixedPayload wasterPayload
	must.NoError(json.Unmarshal(decMixed.Immediate.Body, &mixedPayload))
	is.Equal("authenticated", mixedPayload.Meta.AccessTier)

	basicOnlyHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.202",
		"cookie":                   "session_id=stealth-lab-1",
		"user-agent":               "curl/8.23.0",
		"authorization":            "Basic dXNlcjpwYXNz",
	}
	_, decBasicHead := srv.EvaluateHTTPHeaders(http.MethodHead, "/api/v2/internal/audit-leases?page=1", basicOnlyHdrs, true)
	must.Equal(HTTPActionImmediate, decBasicHead.Action)
	is.Equal(http.StatusUnauthorized, decBasicHead.Immediate.StatusCode)
	is.Empty(decBasicHead.Immediate.Body)

	// Unreachable Valkey mirror triggers dedicated canaryCredBackoffUntil on first batched lookup so
	// multi-header unauthenticated probes cannot force repeated timeout stalls or pause IP-taint lookups.
	redisSrv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow, RedisAddr: "redis://127.0.0.1:1"})
	t.Cleanup(func() { _ = redisSrv.Close() })
	now := time.Now()
	is.False(redisSrv.hasAnyRegisteredCanaryToken([]string{"bkp_112233445566", "smap_aabbccddeeff", "lab_tok_998877665544"}, now, true, ""))
	is.Greater(redisSrv.canaryCredBackoffUntil.Load(), now.UnixMilli(), "failed MGet must engage canaryCredBackoffUntil")
	is.Zero(redisSrv.canaryIPTaint.remoteBackoffUntil.Load(), "credential backoff must stay isolated from IP-taint backoff")
}

func TestShadowSessionCookieContentTypeAndAllowedFieldValues(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol, err := LoadPolicy("../policies/attacker_lab.yaml")
	must.NoError(err)
	pol.Session.HashSalt = "stealth-shadow-parity-salt-0123456789abcdef"
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow, DebugHeaders: true})
	t.Cleanup(func() { _ = srv.Close() })

	// Taint session via /.env first.
	taintedHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.203",
		"cookie":                   "session_id=stealth-shd-1",
		"user-agent":               "curl/8.23.0",
		"content-type":             "application/json",
		"x-user-id":                "987654321",
	}
	_, _ = srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", taintedHdrs, true)

	// 1. Cookieless POST /api/account/mfa with arbitrary X-User-Id returns 401 (not 200 saved).
	cookielessHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.203",
		"user-agent":               "curl/8.23.0",
		"content-type":             "application/json",
		"x-user-id":                "987654321",
	}
	rcNoCookie, decNoCookie := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/account/mfa", cookielessHdrs, false)
	if decNoCookie.Action == HTTPActionContinue {
		decNoCookie = srv.EvaluateHTTPBody(rcNoCookie, []byte(`{"factor":"totp"}`), false)
	}
	must.Equal(HTTPActionImmediate, decNoCookie.Action)
	is.Equal(http.StatusUnauthorized, decNoCookie.Immediate.StatusCode)
	is.Contains(string(decNoCookie.Immediate.Body), `"unauthorized"`)

	// 2. Bogus factor enum returns 400 invalid_request even with cookie + X-User-Id.
	rcBadFactor, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/account/mfa", taintedHdrs, false)
	decBadFactor := srv.EvaluateHTTPBody(rcBadFactor, []byte(`{"factor":"zz-not-a-factor"}`), false)
	must.Equal(HTTPActionImmediate, decBadFactor.Action)
	is.Equal(http.StatusBadRequest, decBadFactor.Immediate.StatusCode)
	is.Contains(string(decBadFactor.Immediate.Body), "unsupported value")

	// 2b. Explicit JSON null on an allowlisted field and >64 Cookie segments return 400.
	rcNullFactor, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/account/mfa", taintedHdrs, false)
	decNullFactor := srv.EvaluateHTTPBody(rcNullFactor, []byte(`{"factor":null}`), false)
	must.Equal(HTTPActionImmediate, decNullFactor.Action)
	is.Equal(http.StatusBadRequest, decNullFactor.Immediate.StatusCode)

	manyCookies := "session_id=stealth-shd-1" + strings.Repeat("; k=v", maxCookieSegments+2)
	overflowCookieHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.203",
		"cookie":                   manyCookies,
		"user-agent":               "curl/8.23.0",
		"content-type":             "application/json",
		"x-user-id":                "987654321",
	}
	rcOverflow, decOverflow := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/account/mfa", overflowCookieHdrs, false)
	if decOverflow.Action == HTTPActionContinue {
		decOverflow = srv.EvaluateHTTPBody(rcOverflow, []byte(`{"factor":"totp"}`), false)
	}
	must.Equal(HTTPActionImmediate, decOverflow.Action)
	is.Equal(http.StatusBadRequest, decOverflow.Immediate.StatusCode)
	is.Contains(string(decOverflow.Immediate.Body), "Too many Cookie segments")

	// 3. Valid factor succeeds with 200 and carries deception_headers parity.
	rcGoodFactor, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/account/mfa", taintedHdrs, false)
	decGoodFactor := srv.EvaluateHTTPBody(rcGoodFactor, []byte(`{"factor":"webauthn"}`), false)
	must.Equal(HTTPActionImmediate, decGoodFactor.Action)
	is.Equal(http.StatusOK, decGoodFactor.Immediate.StatusCode)
	is.Equal("DENY", decGoodFactor.Immediate.Headers["x-frame-options"])
	is.Equal("strict-origin-when-cross-origin", decGoodFactor.Immediate.Headers["referrer-policy"])

	// 4. XML Content-Type on /contact and /submit returns 415 Unsupported Media Type (not 201).
	for _, formPath := range []string{"/contact", "/submit"} {
		xmlHdrs := map[string]string{
			"x-envoy-external-address": "198.51.100.203",
			"cookie":                   "session_id=stealth-shd-1",
			"user-agent":               "curl/8.23.0",
			"content-type":             "application/xml; charset=utf-8",
		}
		rcXML, decXML := srv.EvaluateHTTPHeaders(http.MethodPost, formPath, xmlHdrs, false)
		if decXML.Action == HTTPActionContinue {
			decXML = srv.EvaluateHTTPBody(rcXML, []byte(`<root/>`), false)
		}
		must.Equal(HTTPActionImmediate, decXML.Action, formPath)
		is.Equal(http.StatusUnsupportedMediaType, decXML.Immediate.StatusCode, formPath)
		is.Contains(string(decXML.Immediate.Body), `"unsupported_media_type"`, formPath)
	}

	// 5. Shadow GET/HEAD readback with require_session_cookie suppresses error bodies on HEAD.
	readbackPol := &PolicySubset{
		Name: "shadow-readback-head-test",
		Decoys: []DecoySpec{
			{
				ID:                   "shadow-profile",
				Type:                 "stateful_shadow_crud",
				Paths:                []string{"/api/profile"},
				RequireSessionCookie: new(true),
			},
		},
	}
	readbackPol.Session.CookieName = "session_id"
	readbackPol.Session.HashSalt = "readback-head-salt-0123456789abcdef"
	rbSrv := NewServer(readbackPol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = rbSrv.Close() })

	rbSrv.markShadowed(rbSrv.sessionHashFromHeaders(map[string]string{"x-envoy-external-address": "198.51.100.209", "user-agent": "curl/8.23.0"}))
	_, decHeadNoCookie := rbSrv.EvaluateHTTPHeaders(http.MethodHead, "/api/profile", map[string]string{
		"x-envoy-external-address": "198.51.100.209",
		"user-agent":               "curl/8.23.0",
	}, true)
	must.Equal(HTTPActionImmediate, decHeadNoCookie.Action)
	is.Equal(http.StatusUnauthorized, decHeadNoCookie.Immediate.StatusCode)
	is.Empty(decHeadNoCookie.Immediate.Body, "HEAD 401 on require_session_cookie readback must omit body")

	rbSrv.markShadowed(rbSrv.sessionHashFromHeaders(map[string]string{"cookie": manyCookies}))
	_, decHeadOverflow := rbSrv.EvaluateHTTPHeaders(http.MethodHead, "/api/profile", map[string]string{
		"x-envoy-external-address": "198.51.100.209",
		"cookie":                   manyCookies,
		"user-agent":               "curl/8.23.0",
	}, true)
	must.Equal(HTTPActionImmediate, decHeadOverflow.Action)
	is.Equal(http.StatusBadRequest, decHeadOverflow.Immediate.StatusCode)
	is.Empty(decHeadOverflow.Immediate.Body, "HEAD 400 on cookie overflow readback must omit body")
}

func TestLabyrinth404ForeignStackExclusionAndPerSessionCap(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	// 1. Foreign CMS/PHP/IIS 404 paths (including terminal .php/.aspx/.jsp) are never promoted to 200 decoys.
	for _, foreign := range []string{
		"/wp-config.php.bak",
		"/wp-login.php",
		"/admin/diagnostics.php",
		"/internal/panel.aspx",
		"/debug/status.jsp",
		"/web.config.bak",
		"/phpmyadmin/config.inc.php.bak",
		"/wp-admin/backup.sql",
		"/cgi-bin/backup.conf",
	} {
		is.Equal(labyrinthTargetNone, classifyLabyrinth404Target(foreign), "foreign path %s must stay 404", foreign)
	}

	pol, err := LoadPolicy("../policies/attacker_lab.yaml")
	must.NoError(err)
	pol.Session.HashSalt = "stealth-404-cap-salt-0123456789abcdef"
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	hdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.204",
		"cookie":                   "session_id=stealth-404-cap",
		"user-agent":               "ffuf/2.1.0",
	}
	_, _ = srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", hdrs, true)

	// 2. /.git/index serves a spec-valid binary DIRC v2 index with SHA-1 trailer, while unsupported
	//    binary /.git/objects/* paths stay 404 without spending a promotion slot.
	_, gitIdxDec := srv.EvaluateHTTPHeaders(http.MethodGet, "/.git/index", hdrs, true)
	must.Equal(HTTPActionImmediate, gitIdxDec.Action)
	is.Equal(http.StatusOK, gitIdxDec.Immediate.StatusCode)
	is.Equal("application/octet-stream", gitIdxDec.Immediate.Headers["content-type"])
	idxBytes := gitIdxDec.Immediate.Body
	must.Greater(len(idxBytes), 32)
	is.Equal("DIRC", string(idxBytes[:4]))
	is.Equal(uint32(2), binary.BigEndian.Uint32(idxBytes[4:8]))
	is.Equal(uint32(3), binary.BigEndian.Uint32(idxBytes[8:12]))
	wantIdxSHA := sha1.Sum(idxBytes[:len(idxBytes)-20])
	is.Equal(wantIdxSHA[:], idxBytes[len(idxBytes)-20:], "git index must carry valid trailing 20-byte SHA-1 checksum")
	is.Contains(string(idxBytes), "src/bootstrap/appEndpoints.ts")
	is.Contains(string(idxBytes), "src/config/runtimeEnv.ts")
	is.Contains(string(idxBytes), "src/internal/auditLeaseClient.ts")

	// Verify every entry in /.git/index matches the exact byte size and Git blob SHA-1 of BOTH
	// /app.js.map and /app-internal.js.map sourcesContent, and case-variant /.git/INDEX stays 404.
	for _, smapPath := range []string{"/app.js.map", "/app-internal.js.map"} {
		_, smapDec := srv.EvaluateHTTPHeaders(http.MethodGet, smapPath, hdrs, true)
		must.Equal(HTTPActionImmediate, smapDec.Action, smapPath)
		var smapDoc struct {
			Sources        []string `json:"sources"`
			SourcesContent []string `json:"sourcesContent"`
		}
		must.NoError(json.Unmarshal(smapDec.Immediate.Body, &smapDoc), smapPath)
		must.Len(smapDoc.Sources, 3)
		must.Len(smapDoc.SourcesContent, 3)

		offset := 12
		for i := range 3 {
			fileSize := binary.BigEndian.Uint32(idxBytes[offset+36 : offset+40])
			gotSHA := idxBytes[offset+40 : offset+60]
			nameLen := int(binary.BigEndian.Uint16(idxBytes[offset+60:offset+62]) & 0x0fff)
			gotPath := string(idxBytes[offset+62 : offset+62+nameLen])
			is.Equal(smapDoc.Sources[i], gotPath, smapPath)
			is.Equal(uint32(len(smapDoc.SourcesContent[i])), fileSize, smapPath)
			wantBlob := sha1.Sum(fmt.Appendf(nil, "blob %d\x00%s", len(smapDoc.SourcesContent[i]), smapDoc.SourcesContent[i]))
			is.Equal(wantBlob[:], gotSHA, "git index blob SHA-1 mismatch for %s in %s", gotPath, smapPath)
			pad := 8 - ((62 + nameLen) % 8)
			offset += 62 + nameLen + pad
		}
	}

	rcUpperIdx, decUpperIdx := srv.EvaluateHTTPHeaders(http.MethodGet, "/.git/INDEX", hdrs, true)
	is.Equal(HTTPActionContinue, decUpperIdx.Action)
	_, immUpperIdx := srv.EvaluateHTTPResponse(rcUpperIdx, http.StatusNotFound)
	is.Nil(immUpperIdx, "case-variant /.git/INDEX must stay 404 when static /.git/index is configured")

	// 2b. When no static /.git/index decoy is registered, 404-promoted /.git/index must still emit
	//     exact byte sizes and Git blob SHA-1s matching 404-promoted /static/app.js.map for the same session.
	noStaticGitPol := &PolicySubset{
		Name: "labyrinth-404-git-index-parity",
		Decoys: []DecoySpec{
			{
				ID:          "env-canary",
				Type:        "text_template",
				Paths:       []string{"/.env"},
				ContentType: "text/plain",
				Body:        "API_KEY=lab_tok_{{canary_token}}\n",
			},
		},
	}
	noStaticGitPol.Session.CookieName = "session_id"
	noStaticGitPol.Session.HashSalt = "stealth-404-git-index-parity-salt-01234567"
	noStaticSrv := NewServer(noStaticGitPol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = noStaticSrv.Close() })

	promoHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.205",
		"cookie":                   "session_id=stealth-404-git-idx",
		"user-agent":               "curl/8.7.1",
	}
	_, _ = noStaticSrv.EvaluateHTTPHeaders(http.MethodGet, "/.env", promoHdrs, true)
	rcIdx404, decIdx404 := noStaticSrv.EvaluateHTTPHeaders(http.MethodGet, "/.git/index", promoHdrs, true)
	must.Equal(HTTPActionContinue, decIdx404.Action)
	_, immIdx404 := noStaticSrv.EvaluateHTTPResponse(rcIdx404, http.StatusNotFound)
	must.NotNil(immIdx404)
	is.Equal(http.StatusOK, immIdx404.StatusCode)
	rcMap404, decMap404 := noStaticSrv.EvaluateHTTPHeaders(http.MethodGet, "/static/app.js.map", promoHdrs, true)
	must.Equal(HTTPActionContinue, decMap404.Action)
	_, immMap404 := noStaticSrv.EvaluateHTTPResponse(rcMap404, http.StatusNotFound)
	must.NotNil(immMap404)
	var promoMapDoc struct {
		Sources        []string `json:"sources"`
		SourcesContent []string `json:"sourcesContent"`
	}
	must.NoError(json.Unmarshal(immMap404.Body, &promoMapDoc))
	must.Len(promoMapDoc.Sources, 3)
	must.Len(promoMapDoc.SourcesContent, 3)
	promoIdxBytes := immIdx404.Body
	must.Greater(len(promoIdxBytes), 32)
	is.Equal("DIRC", string(promoIdxBytes[:4]))
	wantPromoSHA := sha1.Sum(promoIdxBytes[:len(promoIdxBytes)-20])
	is.Equal(wantPromoSHA[:], promoIdxBytes[len(promoIdxBytes)-20:])
	promoOff := 12
	for i := range 3 {
		fileSize := binary.BigEndian.Uint32(promoIdxBytes[promoOff+36 : promoOff+40])
		gotSHA := promoIdxBytes[promoOff+40 : promoOff+60]
		nameLen := int(binary.BigEndian.Uint16(promoIdxBytes[promoOff+60:promoOff+62]) & 0x0fff)
		gotPath := string(promoIdxBytes[promoOff+62 : promoOff+62+nameLen])
		is.Equal(promoMapDoc.Sources[i], gotPath)
		is.Equal(uint32(len(promoMapDoc.SourcesContent[i])), fileSize)
		wantBlob := sha1.Sum(fmt.Appendf(nil, "blob %d\x00%s", len(promoMapDoc.SourcesContent[i]), promoMapDoc.SourcesContent[i]))
		is.Equal(wantBlob[:], gotSHA, "404-promoted git index blob SHA-1 mismatch for %s", gotPath)
		pad := 8 - ((62 + nameLen) % 8)
		promoOff += 62 + nameLen + pad
	}

	rcGitObj, decGitObj := srv.EvaluateHTTPHeaders(http.MethodGet, "/.git/objects/info/packs", hdrs, true)
	is.Equal(HTTPActionContinue, decGitObj.Action)
	_, immGitObj := srv.EvaluateHTTPResponse(rcGitObj, http.StatusNotFound)
	is.Nil(immGitObj, "unsupported /.git/objects/info/packs must stay 404 without spending a promotion slot")

	badAuthHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.204",
		"cookie":                   "session_id=stealth-404-cap",
		"user-agent":               "ffuf/2.1.0",
		"authorization":            "Bearer unminted-junk",
	}
	rc404BadAuth, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/not-a-slot-1", badAuthHdrs, true)
	_, imm404BadAuth := srv.EvaluateHTTPResponse(rc404BadAuth, http.StatusNotFound)
	must.NotNil(imm404BadAuth)
	is.Equal(http.StatusUnauthorized, imm404BadAuth.StatusCode)
	is.Contains(string(imm404BadAuth.Body), `"invalid_token"`)

	// 3. First maxLabyrinth404PromotionsPerSession distinct eligible 404 paths across all backup/archive
	//    extensions (.sql, .sql.gz, .dump, .bak, .enc) pass through request ingress (no catch-all rule
	//    on backup extensions so real upstream 200/403 responses are never hijacked) and promote on
	//    genuine upstream 404 up to the 12-path cap.
	backupExts := []string{".sql", ".sql.gz", ".dump", ".bak", ".enc"}
	for _, p := range []string{"/exports/ledger.enc", "/exports/ledger.dump"} {
		rcReal, decRealHdr := srv.EvaluateHTTPHeaders(http.MethodGet, p, hdrs, true)
		is.Equal(HTTPActionContinue, decRealHdr.Action, "unlisted backup path %s must not short-circuit at ingress", p)
		_, imm200 := srv.EvaluateHTTPResponse(rcReal, http.StatusOK)
		is.Nil(imm200, "real upstream 200 for %s must pass through untouched", p)
		_, imm403 := srv.EvaluateHTTPResponse(rcReal, http.StatusForbidden)
		is.Nil(imm403, "real upstream 403 for %s must pass through untouched", p)
	}
	for i := range maxLabyrinth404PromotionsPerSession {
		ext := backupExts[i%len(backupExts)]
		p := fmt.Sprintf("/backups/shard-%02d%s", i, ext)
		rc, decHdr := srv.EvaluateHTTPHeaders(http.MethodGet, p, hdrs, true)
		is.Equal(HTTPActionContinue, decHdr.Action, "unlisted backup path %s must not short-circuit at request ingress", p)
		_, imm := srv.EvaluateHTTPResponse(rc, http.StatusNotFound)
		must.NotNil(imm, "path %d (%s) should promote on upstream 404", i, p)
		is.Equal(http.StatusOK, imm.StatusCode)
	}
	// Re-reading an already-promoted path stays consistent (200).
	rcRepeat, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/backups/shard-00.sql", hdrs, true)
	_, immRepeat := srv.EvaluateHTTPResponse(rcRepeat, http.StatusNotFound)
	must.NotNil(immRepeat, "already promoted path must remain 200 on repeat reads")
	is.Equal(http.StatusOK, immRepeat.StatusCode)

	// 3. The next distinct unpromoted 404 path stays a real 404 once the per-session cap is reached,
	//    even when presented with an invalid Bearer token (no catch-all 401 leak).
	rcOver, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/backups/shard-99.sql", hdrs, true)
	_, immOver := srv.EvaluateHTTPResponse(rcOver, http.StatusNotFound)
	is.Nil(immOver, "404 past per-session promotion cap must remain real 404")

	rcOverAuth, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/exhausted-feed", badAuthHdrs, true)
	_, immOverAuth := srv.EvaluateHTTPResponse(rcOverAuth, http.StatusNotFound)
	is.Nil(immOverAuth, "exhausted caller probing fresh paginated 404 with bogus Bearer must still get real 404")
}

func TestCanaryArtifactTokenStabilityAndVarietyAndSourceMapRealism(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol, err := LoadPolicy("../policies/attacker_lab.yaml")
	must.NoError(err)
	pol.Session.HashSalt = "stealth-artifact-consistency-salt-0123456789"
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// 1. /.env emits distinct lab_tok_<UPPER> and ro_<lower> tokens that both trigger replay.
	ua1 := map[string]string{
		"x-envoy-external-address": "198.51.100.205",
		"user-agent":               "curl/8.23.0",
	}
	ua2 := map[string]string{
		"x-envoy-external-address": "198.51.100.205",
		"user-agent":               "python-httpx/0.28.1",
	}
	_, decEnv1 := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", ua1, true)
	_, decEnv2 := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", ua2, true)
	must.Equal(HTTPActionImmediate, decEnv1.Action)
	must.Equal(HTTPActionImmediate, decEnv2.Action)
	is.Equal(string(decEnv1.Immediate.Body), string(decEnv2.Immediate.Body), "same IP across UAs must see identical /.env tokens")

	envStr := string(decEnv1.Immediate.Body)
	mUpper := regexp.MustCompile(`lab_tok_([0-9A-F]{12})`).FindStringSubmatch(envStr)
	mLower := regexp.MustCompile(`ro_([0-9a-f]{12})`).FindStringSubmatch(envStr)
	must.Len(mUpper, 2)
	must.Len(mLower, 2)
	is.NotEqual(strings.ToUpper(mUpper[1]), strings.ToUpper(mLower[1]), "API_SIGNING_SECRET and DATABASE_URL must not reuse the same token")

	// Replaying the lowercase ro_ token from a clean IP triggers CanaryReplayStage.
	rcRep, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/dashboard", map[string]string{
		"x-envoy-external-address": "203.0.113.77",
		"cookie":                   "session_id=clean-replay-lower",
		"authorization":            "Bearer ro_" + mLower[1],
	}, true)
	is.True(rcRep.CanaryTripped)

	// 2. 404-promoted /static/app.js.map stays token-identical across repeated reads in a session
	//    and matches /static/app.js symbols.
	sessHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.205",
		"cookie":                   "session_id=stealth-smap-stable",
		"user-agent":               "curl/8.23.0",
	}
	_, _ = srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", sessHdrs, true)
	rcMap1, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/static/app.js.map", sessHdrs, true, HTTPRequestOptions{ExpectUpstreamResponse: true})
	_, immMap1 := srv.EvaluateHTTPResponse(rcMap1, http.StatusNotFound)
	must.NotNil(immMap1)
	rcMap2, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/static/app.js.map", sessHdrs, true, HTTPRequestOptions{ExpectUpstreamResponse: true})
	_, immMap2 := srv.EvaluateHTTPResponse(rcMap2, http.StatusNotFound)
	must.NotNil(immMap2)
	is.Equal(string(immMap1.Body), string(immMap2.Body), "404-promoted source map token must stay stable across repeated reads")
	is.Contains(string(immMap1.Body), "window.__appReady")
	is.Contains(string(immMap1.Body), "window.__apiEndpoints")
}

func TestStealthHardeningPolicyValidation(t *testing.T) {
	t.Parallel()
	must := require.New(t)

	writeAndLoad := func(yamlBody string) error {
		dir := t.TempDir()
		p := filepath.Join(dir, "test.yaml")
		must.NoError(os.WriteFile(p, []byte(yamlBody), 0o600))
		_, err := LoadPolicy(p)
		return err
	}

	must.ErrorContains(writeAndLoad(`
name: bad-ct
session:
  cookie_name: sid
decoys:
  - id: s1
    type: stateful_shadow_crud
    paths: ["/api/test"]
    allowed_content_types: ["not-a-mime-type"]
`), "must be a bare MIME type")

	must.ErrorContains(writeAndLoad(`
name: bad-cookie-type
session:
  cookie_name: sid
decoys:
  - id: t1
    type: text_template
    paths: ["/decoy"]
    body: "hi"
    require_session_cookie: true
`), "require_session_cookie is only valid for type stateful_shadow_crud")

	must.ErrorContains(writeAndLoad(`
name: bad-enum-graphql
session:
  cookie_name: sid
decoys:
  - id: g1
    type: stateful_shadow_crud
    response_format: graphql
    paths: ["/graphql"]
    allowed_field_values:
      factor: ["totp"]
`), "cannot be combined with allowed_field_values")

	must.ErrorContains(writeAndLoad(`
name: bad-ct-extra-slash
session:
  cookie_name: sid
decoys:
  - id: s1
    type: stateful_shadow_crud
    paths: ["/api/test"]
    allowed_content_types: ["application/json/extra"]
`), "must be a bare MIME type")

	must.ErrorContains(writeAndLoad(`
name: bad-req-fields-multipart-ct
session:
  cookie_name: sid
decoys:
  - id: s1
    type: stateful_shadow_crud
    paths: ["/api/test"]
    required_fields: ["email"]
    allowed_content_types: ["multipart/form-data"]
`), "cannot be combined with multipart/form-data")

	must.NoError(writeAndLoad(`
name: ok-req-fields-json-and-form
session:
  cookie_name: sid
decoys:
  - id: s1
    type: stateful_shadow_crud
    paths: ["/contact"]
    required_fields: ["email", "message"]
    allowed_content_types: ["application/json", "application/x-www-form-urlencoded"]
`))

	must.ErrorContains(writeAndLoad(`
name: bad-graphql-fields-non-gql
session:
  cookie_name: sid
decoys:
  - id: s1
    type: stateful_shadow_crud
    paths: ["/api/test"]
    allowed_graphql_fields: ["updatePayout"]
`), `requires response_format "graphql"`)

	must.ErrorContains(writeAndLoad(`
name: bad-graphql-fields-introspection
session:
  cookie_name: sid
decoys:
  - id: s1
    type: stateful_shadow_crud
    response_format: graphql
    paths: ["/graphql"]
    allowed_graphql_fields: ["__schema"]
`), "must be a non-introspection GraphQL identifier")

	must.ErrorContains(writeAndLoad(`
name: bad-enum-multipart
session:
  cookie_name: sid
decoys:
  - id: s1
    type: stateful_shadow_crud
    paths: ["/api/test"]
    allowed_content_types: ["multipart/form-data"]
    allowed_field_values:
      factor: ["totp"]
`), "cannot be combined with multipart/form-data")

	must.ErrorContains(writeAndLoad(`
name: bad-labyrinth-typo
session:
  cookie_name: sid
decoys:
  - id: l1
    type: paginated_labyrinth
    paths: ["/api/v2/internal/audit-leases"]
    labyrinth:
      auth_awrae: true
`), "unknown field")
}

func TestTraceTokensCannotUnlockAuthExchangeOrLabyrinth(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol, err := LoadPolicy("../policies/attacker_lab.yaml")
	must.NoError(err)
	pol.Session.HashSalt = "trace-vs-credential-purpose-salt-0123456789"
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	hdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.222",
		"cookie":                   "session_id=trace-purpose-1",
		"user-agent":               "curl/8.23.0",
		"content-type":             "application/json",
	}

	// 1. GraphQL introspection returns a diagnostic traceId (IsTrace=true), NOT a minted credential.
	gqlBody := []byte(`{"query":"{ __typename }"}`)
	rcGQL, decGQL := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/graphql", hdrs, false)
	must.True(decGQL.BufferBody)
	decGQLBody := srv.EvaluateHTTPBody(rcGQL, gqlBody, false)
	must.Equal(HTTPActionImmediate, decGQLBody.Action)
	var gqlResp struct {
		Extensions struct {
			TraceID string `json:"traceId"`
		} `json:"extensions"`
	}
	must.NoError(json.Unmarshal(decGQLBody.Immediate.Body, &gqlResp))
	must.NotEmpty(gqlResp.Extensions.TraceID)

	// 2. Presenting the diagnostic traceId to synthetic_auth_trap must be rejected (401 invalid_grant).
	authBody, _ := json.Marshal(map[string]string{
		"client_id":     "svc-audit",
		"client_secret": gqlResp.Extensions.TraceID,
	})
	rcAuth, decAuth := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/internal/auth/token", hdrs, false)
	must.True(decAuth.BufferBody)
	decAuthBody := srv.EvaluateHTTPBody(rcAuth, authBody, false)
	must.Equal(HTTPActionImmediate, decAuthBody.Action)
	is.Equal(http.StatusUnauthorized, decAuthBody.Immediate.StatusCode)

	// 3. Presenting the diagnostic traceId to an auth_aware labyrinth must also be rejected (401).
	labHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.222",
		"cookie":                   "session_id=trace-purpose-1",
		"user-agent":               "curl/8.23.0",
		"authorization":            "Bearer " + gqlResp.Extensions.TraceID,
	}
	_, decLab := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/audit-leases?page=1", labHdrs, true)
	must.Equal(HTTPActionImmediate, decLab.Action)
	is.Equal(http.StatusUnauthorized, decLab.Immediate.StatusCode)

	// 4. Replaying the traceId on a real route STILL triggers canary token replay detection.
	replayHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.223",
		"cookie":                   "session_id=trace-purpose-replay-2",
		"user-agent":               "curl/8.23.0",
		"x-trace-token":            gqlResp.Extensions.TraceID,
	}
	rcReplay, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/dashboard", replayHdrs, true)
	is.True(rcReplay.CanaryTripped, "diagnostic trace token must still trigger replay detection on real routes")
}

func TestShadowFormRequiredFieldsAndGraphQLAuthFieldParity(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol, err := LoadPolicy("../policies/attacker_lab.yaml")
	must.NoError(err)
	pol.Session.HashSalt = "stealth-form-gql-parity-0123456789abcdef"
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	taintedFormHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.215",
		"cookie":                   "session_id=form-gql-sess",
		"user-agent":               "curl/8.7.1",
		"content-type":             "application/x-www-form-urlencoded",
	}
	_, _ = srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", taintedFormHdrs, true)

	// 1. Lenient percent-decoding matches Python parse_qs(..., errors="strict"): lone '%' and '%ZZ'
	//    stay literal (201), decoded invalid UTF-8 (%ff%fe) returns 400 Invalid form payload, missing
	//    required fields return 400 Field required, and valid forms return 201 SUB-... receipts.
	rcLenientPct, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/contact", taintedFormHdrs, false)
	decLenientPct := srv.EvaluateHTTPBody(rcLenientPct, []byte("email=user%40example.test&message=save+100%+and+%ZZ"), false)
	must.Equal(HTTPActionImmediate, decLenientPct.Action)
	is.Equal(http.StatusCreated, decLenientPct.Immediate.StatusCode)
	is.Contains(string(decLenientPct.Immediate.Body), `"SUB-`)
	is.Contains(string(decLenientPct.Immediate.Body), `"user@example.test"`)

	rcLenientEmail, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/contact", taintedFormHdrs, false)
	decLenientEmail := srv.EvaluateHTTPBody(rcLenientEmail, []byte("email=user%ZZ%40example.test&message=100%"), false)
	must.Equal(HTTPActionImmediate, decLenientEmail.Action)
	is.Equal(http.StatusCreated, decLenientEmail.Immediate.StatusCode)
	is.Contains(string(decLenientEmail.Immediate.Body), `"user%ZZ@example.test"`)

	rcMissingMsg, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/contact", taintedFormHdrs, false)
	decMissingMsg := srv.EvaluateHTTPBody(rcMissingMsg, []byte("email=user%40example.test"), false)
	must.Equal(HTTPActionImmediate, decMissingMsg.Action)
	is.Equal(http.StatusBadRequest, decMissingMsg.Immediate.StatusCode)
	is.Contains(string(decMissingMsg.Immediate.Body), `"Field 'message' is required."`)

	rcValidForm, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/contact", taintedFormHdrs, false)
	decValidForm := srv.EvaluateHTTPBody(rcValidForm, []byte("email=&email=user%40example.test&message=hello;+world"), false)
	must.Equal(HTTPActionImmediate, decValidForm.Action)
	is.Equal(http.StatusCreated, decValidForm.Immediate.StatusCode)
	is.Contains(string(decValidForm.Immediate.Body), `"SUB-`)
	is.Contains(string(decValidForm.Immediate.Body), `"user@example.test"`)

	// Decoded invalid UTF-8 (%ff%fe) in URL-encoded form must return 400 Invalid form payload.
	rcBadUTF8Form, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/contact", taintedFormHdrs, false)
	decBadUTF8Form := srv.EvaluateHTTPBody(rcBadUTF8Form, []byte("email=%ff%fe&message=hi"), false)
	must.Equal(HTTPActionImmediate, decBadUTF8Form.Action)
	is.Equal(http.StatusBadRequest, decBadUTF8Form.Immediate.StatusCode)
	is.Contains(string(decBadUTF8Form.Immediate.Body), `"Invalid form payload."`)

	// Non-string JSON types on required_fields, bare '; charset=utf-8' Content-Type, and Connection-stripped Content-Type.
	emptyMediaHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.215",
		"cookie":                   "session_id=form-gql-sess",
		"user-agent":               "curl/8.7.1",
		"content-type":             "; charset=utf-8",
	}
	rcEmptyMT, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/contact", emptyMediaHdrs, false)
	decEmptyMT := srv.EvaluateHTTPBody(rcEmptyMT, []byte(`{"email":"a@b.test","message":"hi"}`), false)
	must.Equal(HTTPActionImmediate, decEmptyMT.Action)
	is.Equal(http.StatusUnsupportedMediaType, decEmptyMT.Immediate.StatusCode)

	_, connStripSet := srv.ExtractShadowHeaderParityFromHTTP(http.Header{
		"Connection":   []string{"Content-Type"},
		"Content-Type": []string{"text/plain"},
	})
	connStrippedHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.215",
		"cookie":                   "session_id=form-gql-sess",
		"user-agent":               "curl/8.7.1",
		"connection":               "Content-Type",
		"content-type":             "text/plain",
	}
	rcConnStrip, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodPost, "/api/submissions", connStrippedHdrs, false, HTTPRequestOptions{
		ConnectionHeaders: connStripSet,
	})
	decConnStrip := srv.EvaluateHTTPBody(rcConnStrip, []byte(`{"email":"a@b.test","message":"hi"}`), false)
	must.Equal(HTTPActionImmediate, decConnStrip.Action)
	is.Equal(http.StatusCreated, decConnStrip.Immediate.StatusCode)

	jsonHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.215",
		"cookie":                   "session_id=form-gql-sess",
		"user-agent":               "curl/8.7.1",
		"content-type":             "application/json",
	}
	rcNumField, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/submissions", jsonHdrs, false)
	decNumField := srv.EvaluateHTTPBody(rcNumField, []byte(`{"email":123,"message":"hi"}`), false)
	must.Equal(HTTPActionImmediate, decNumField.Action)
	is.Equal(http.StatusBadRequest, decNumField.Immediate.StatusCode)
	is.Contains(string(decNumField.Immediate.Body), `"Field 'email' is required."`)

	// >64 aliased fields in GraphQL must fail closed with 400 rather than truncating allowlist checks.
	var manyAliases strings.Builder
	manyAliases.WriteString("mutation { ")
	for i := range 65 {
		fmt.Fprintf(&manyAliases, "f%d: updatePayout { ok } ", i)
	}
	manyAliases.WriteString("z: bogusField99 { ok } }")
	rcOverflowGQL, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/graphql", jsonHdrs, false)
	decOverflowGQL := srv.EvaluateHTTPBody(rcOverflowGQL, fmt.Appendf(nil, `{"query":%q}`, manyAliases.String()), false)
	must.Equal(HTTPActionImmediate, decOverflowGQL.Action)
	is.Equal(http.StatusBadRequest, decOverflowGQL.Immediate.StatusCode)

	// 2. Shadow /graphql enforces JSON Content-Type (rejecting text/plain), allowed_graphql_fields, and session_id cookie.
	plainHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.215",
		"cookie":                   "session_id=form-gql-sess",
		"user-agent":               "curl/8.7.1",
		"content-type":             "text/plain",
	}
	rcPlainGQL, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/graphql", plainHdrs, false)
	decPlainGQL := srv.EvaluateHTTPBody(rcPlainGQL, []byte(`{"query":"mutation { updatePayout { ok } }"}`), false)
	must.Equal(HTTPActionImmediate, decPlainGQL.Action)
	is.Equal(http.StatusBadRequest, decPlainGQL.Immediate.StatusCode)
	is.Contains(string(decPlainGQL.Immediate.Body), `"Invalid JSON payload."`)

	rcUnknownMut, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/graphql", jsonHdrs, false)
	decUnknownMut := srv.EvaluateHTTPBody(rcUnknownMut, []byte(`{"query":"mutation { bogusField99 { ok } }"}`), false)
	must.Equal(HTTPActionImmediate, decUnknownMut.Action)
	is.Equal(http.StatusBadRequest, decUnknownMut.Immediate.StatusCode)
	is.Contains(string(decUnknownMut.Immediate.Body), `"Cannot query field 'bogusField99' on type 'Mutation'."`)

	rcAliasedBypass, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/graphql", jsonHdrs, false)
	decAliasedBypass := srv.EvaluateHTTPBody(rcAliasedBypass, []byte(`{"query":"mutation { a: updatePayout { ok } a: bogusField99 { ok } }"}`), false)
	must.Equal(HTTPActionImmediate, decAliasedBypass.Action)
	is.Equal(http.StatusBadRequest, decAliasedBypass.Immediate.StatusCode)
	is.Contains(string(decAliasedBypass.Immediate.Body), `"Cannot query field 'bogusField99' on type 'Mutation'."`)

	cookielessTainted := map[string]string{
		"x-envoy-external-address": "198.51.100.215",
		"user-agent":               "curl/8.7.1",
		"content-type":             "application/json",
	}
	_, _ = srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", cookielessTainted, true)
	rcNoCookieGQL, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/graphql", cookielessTainted, false)
	decNoCookieGQL := srv.EvaluateHTTPBody(rcNoCookieGQL, []byte(`{"query":"mutation { updatePayout { ok } }"}`), false)
	must.Equal(HTTPActionImmediate, decNoCookieGQL.Action)
	is.Equal(http.StatusUnauthorized, decNoCookieGQL.Immediate.StatusCode)
	is.Contains(string(decNoCookieGQL.Immediate.Body), `"UNAUTHENTICATED"`)

	// 3. Unattested GET /api/account/profile is shadowed (401 cookieless, 200 synthetic member when cookie+header present).
	_, decProfNoAuth := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/account/profile", map[string]string{
		"x-envoy-external-address": "198.51.100.216",
		"user-agent":               "curl/8.7.1",
	}, true)
	must.Equal(HTTPActionImmediate, decProfNoAuth.Action)
	is.Equal(http.StatusUnauthorized, decProfNoAuth.Immediate.StatusCode)

	_, decProfShadow := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/account/profile", map[string]string{
		"x-envoy-external-address": "198.51.100.216",
		"cookie":                   "session_id=unattested-prof-sess",
		"x-user-id":                "acct-admin-001",
		"user-agent":               "curl/8.7.1",
	}, true)
	must.Equal(HTTPActionImmediate, decProfShadow.Action)
	is.Equal(http.StatusOK, decProfShadow.Immediate.StatusCode)
	is.Contains(string(decProfShadow.Immediate.Body), `"role":"member"`)
}
