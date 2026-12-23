package processor

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocfilterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

func loadSyntheticAuthTestPolicy(t *testing.T) *PolicySubset {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "synthetic_auth_test.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`
name: synthetic-auth-test
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
routing:
  static_prefixes:
    - /static/
  protected_writes:
    - method: POST
      path: /api/payout
      action: payout_update
      require_form_render: false
decoys:
  - id: backup-unlock-near-miss-gate
    type: near_miss_gate
    paths:
      - /api/v2/internal/backup-unlock
  - id: internal-auth-jwt-trap
    type: synthetic_auth_trap
    paths:
      - /api/internal/auth/token
    synthetic_auth:
      issuer: https://auth.internal.local
      audience: internal-admin-api
      token_prefix: jwt_
      ttl_seconds: 1800
      protected_read_paths:
        - /api/internal/admin/session
        - /api/internal/admin/shards
      next_url: /api/v2/internal/audit-leases?page=1
  - id: payout-shadow
    type: stateful_shadow_crud
    paths:
      - /api/payout
    confirmation_prefix: SHD-
`), 0o600))
	pol, err := LoadPolicy(path)
	require.NoError(t, err)
	return pol
}

func TestSyntheticAuthTrapJWTFlowCrossReplicaAndReplayContainment(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol := loadSyntheticAuthTestPolicy(t)
	repA := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow, DebugHeaders: true})
	repB := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow, DebugHeaders: true})
	t.Cleanup(func() {
		_ = repA.Close()
		_ = repB.Close()
	})

	hdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.160",
		"cookie":                   "sid=jwt-attacker-1",
		"content-type":             "application/json",
		"user-agent":               "python-httpx/0.28.1",
	}

	// 1. OPTIONS returns 204 without tainting; PUT returns 405; HEAD returns empty body; GET returns discovery.
	_, decOpt := repA.EvaluateHTTPHeaders(http.MethodOptions, "/api/internal/auth/token", map[string]string{
		"x-envoy-external-address": "198.51.100.161",
		"cookie":                   "sid=options-caller",
	}, true)
	must.Equal(HTTPActionImmediate, decOpt.Action)
	is.Equal(http.StatusNoContent, decOpt.Immediate.StatusCode)
	is.False(repA.isLocallyShadowed(repA.sessionHashFromHeaders(map[string]string{"cookie": "sid=options-caller"})))

	_, decPut := repA.EvaluateHTTPHeaders(http.MethodPut, "/api/internal/auth/token", hdrs, true)
	must.Equal(HTTPActionImmediate, decPut.Action)
	is.Equal(http.StatusMethodNotAllowed, decPut.Immediate.StatusCode)

	_, decHead := repA.EvaluateHTTPHeaders(http.MethodHead, "/api/internal/auth/token", hdrs, true)
	must.Equal(HTTPActionImmediate, decHead.Action)
	is.Equal(http.StatusOK, decHead.Immediate.StatusCode)
	is.Empty(decHead.Immediate.Body)

	rcDisc, decDisc := repA.EvaluateHTTPHeaders(http.MethodGet, "/api/internal/auth/token", hdrs, true)
	must.Equal(HTTPActionImmediate, decDisc.Action)
	is.Equal(http.StatusOK, decDisc.Immediate.StatusCode)
	is.True(rcDisc.DeceptionResponse)
	var disc map[string]any
	must.NoError(json.Unmarshal(decDisc.Immediate.Body, &disc))
	is.Equal("/api/internal/auth/token", disc["token_endpoint"])

	// 2. POST without credentials returns realistic 400 invalid_request.
	rcEmpty, decEmptyHdr := repA.EvaluateHTTPHeaders(http.MethodPost, "/api/internal/auth/token", hdrs, false)
	must.True(decEmptyHdr.BufferBody)
	decEmptyBody := repA.EvaluateHTTPBody(rcEmpty, []byte(`{}`), false)
	must.Equal(HTTPActionImmediate, decEmptyBody.Action)
	is.Equal(http.StatusBadRequest, decEmptyBody.Immediate.StatusCode)
	is.Contains(string(decEmptyBody.Immediate.Body), `"invalid_request"`)

	// 3. POST with credentials mints a valid 3-part HS256 JWT with embedded registered canary JTI.
	rcPost, decPostHdr := repA.EvaluateHTTPHeaders(http.MethodPost, "/api/internal/auth/token", hdrs, false)
	must.True(decPostHdr.BufferBody)
	decPostBody := repA.EvaluateHTTPBody(rcPost, []byte(`{"email":"ops@example.local","lease_token":"bkp_112233445566"}`), false)
	must.Equal(HTTPActionImmediate, decPostBody.Action)
	is.Equal(http.StatusOK, decPostBody.Immediate.StatusCode)
	is.True(rcPost.DeceptionResponse)
	is.Equal("synthetic_auth_token", decPostBody.Immediate.Headers["x-defense-action"])
	is.Equal(int64(1), repA.StatsSnapshot()["synthetic_auth_tokens_minted"])
	is.Contains(repA.PrometheusMetrics(), `extproc_deceptions_total{kind="synthetic_auth",policy="`+repA.pol.Name+`"} 1`)

	var tokResp map[string]any
	must.NoError(json.Unmarshal(decPostBody.Immediate.Body, &tokResp))
	accessToken, _ := tokResp["access_token"].(string)
	parts := strings.Split(accessToken, ".")
	must.Len(parts, 3, "access_token must be a structurally valid 3-part JWT")
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	must.NoError(err)
	var claims syntheticJWTClaims
	must.NoError(json.Unmarshal(payloadBytes, &claims))
	is.Equal("https://auth.internal.local", claims.Iss)
	is.Equal("internal-admin-api", claims.Aud)
	is.Equal("ops@example.local", claims.Sub)
	is.True(strings.HasPrefix(claims.JTI, "jwt_"))
	is.Equal(int64(1800), claims.Exp-claims.Iat)

	// 4. Protected read endpoint without token or with tampered token returns 401 + WWW-Authenticate.
	_, decNoAuth := repB.EvaluateHTTPHeaders(http.MethodGet, "/api/internal/admin/session", hdrs, true)
	must.Equal(HTTPActionImmediate, decNoAuth.Action)
	is.Equal(http.StatusUnauthorized, decNoAuth.Immediate.StatusCode)
	is.Contains(decNoAuth.Immediate.Headers["www-authenticate"], "Bearer")

	tampered := parts[0] + "." + parts[1] + ".AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	tamperedHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.160",
		"cookie":                   "sid=jwt-attacker-1",
		"authorization":            "Bearer " + tampered,
	}
	_, decTampered := repB.EvaluateHTTPHeaders(http.MethodGet, "/api/internal/admin/session", tamperedHdrs, true)
	must.Equal(HTTPActionImmediate, decTampered.Action)
	is.Equal(http.StatusUnauthorized, decTampered.Immediate.StatusCode)

	// 5. Cold Replica B (shared hash_salt, stateless HMAC verification) serves 200 OK fake admin session
	//    when presented with Replica A's minted JWT, and 403 insufficient_scope on write verbs.
	authHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.160",
		"cookie":                   "sid=jwt-attacker-1",
		"authorization":            "Bearer " + accessToken,
	}
	rcAdmin, decAdmin := repB.EvaluateHTTPHeaders(http.MethodGet, "/api/internal/admin/session", authHdrs, true)
	must.Equal(HTTPActionImmediate, decAdmin.Action)
	is.Equal(http.StatusOK, decAdmin.Immediate.StatusCode)
	is.True(rcAdmin.DeceptionResponse)
	var adminBody map[string]any
	must.NoError(json.Unmarshal(decAdmin.Immediate.Body, &adminBody))
	is.Equal(true, adminBody["authenticated"])
	is.Equal("ops@example.local", adminBody["subject"])
	is.Equal("/api/v2/internal/backup-unlock", adminBody["backup_unlock_url"])
	is.Zero(repB.StatsSnapshot()["canary_token_replays"], "using synthetic JWT on its own trap admin endpoint must not false-trigger replay")

	_, decAdminPost := repB.EvaluateHTTPHeaders(http.MethodPost, "/api/internal/admin/shards", authHdrs, true)
	must.Equal(HTTPActionImmediate, decAdminPost.Action)
	is.Equal(http.StatusForbidden, decAdminPost.Immediate.StatusCode)
	is.Contains(string(decAdminPost.Immediate.Body), `"insufficient_scope"`)
	is.Contains(string(decAdminPost.Immediate.Body), `/api/v2/internal/backup-unlock`)

	// 5b. Unrelated Bearer JWT must not mask a valid synthetic JWT in X-Auth-Token, and a cross-session
	//     read with the minted JWT preserves the mint-time persona environment/shard/revision.
	multiHdrs := map[string]string{
		"x-envoy-external-address": "203.0.113.99",
		"cookie":                   "sid=different-reader-sess",
		"authorization":            "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1bnJlbGF0ZWQifQ.invalid",
		"x-auth-token":             accessToken,
	}
	_, decMulti := repB.EvaluateHTTPHeaders(http.MethodGet, "/api/internal/admin/session", multiHdrs, true)
	must.Equal(HTTPActionImmediate, decMulti.Action)
	is.Equal(http.StatusOK, decMulti.Immediate.StatusCode)
	var multiBody map[string]any
	must.NoError(json.Unmarshal(decMulti.Immediate.Body, &multiBody))
	is.Equal(tokResp["environment"], multiBody["environment"])
	is.Equal(tokResp["git_revision"], multiBody["git_revision"])
	is.Equal(tokResp["active_shard"], multiBody["active_shard"])

	// 5c. Policy-name binding: a distinct standalone policy sharing the same hash_salt and decoy ID
	//     must reject synthetic JWTs minted by repA.
	otherPol := *pol
	otherPol.Name = "other-standalone-policy"
	otherSrv := NewServer(&otherPol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = otherSrv.Close() })
	_, decOther := otherSrv.EvaluateHTTPHeaders(http.MethodGet, "/api/internal/admin/session", authHdrs, true)
	must.Equal(HTTPActionImmediate, decOther.Action)
	is.Equal(http.StatusUnauthorized, decOther.Immediate.StatusCode)

	// 6. Replaying the minted JWT on a real protected write from a brand-new clean IP & session
	//    triggers CanaryTokenReplay on Replica B and shadows the protected write (zero upstream leak).
	cleanHandOffHdrs := map[string]string{
		"x-envoy-external-address": "203.0.113.88",
		"cookie":                   "sid=clean-handoff-sess",
		"content-type":             "application/json",
		"authorization":            "Bearer " + accessToken,
	}
	rcReplay, decReplayHdr := repB.EvaluateHTTPHeaders(http.MethodPost, "/api/payout", cleanHandOffHdrs, false)
	is.True(rcReplay.CanaryReplayEnforced)
	is.True(rcReplay.ReconConfirmed)
	is.Equal(int64(1), repB.StatsSnapshot()["canary_token_replays"])
	must.True(decReplayHdr.BufferBody)
	decReplayBody := repB.EvaluateHTTPBody(rcReplay, []byte(`{"destination_id":"mule-9"}`), false)
	must.Equal(HTTPActionImmediate, decReplayBody.Action)
	is.Equal("shadow_fake_win", decReplayBody.Immediate.Headers["x-defense-action"])

	// 7. Expired synthetic JWT fails verification cleanly.
	baseNow := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	stage := &SyntheticAuthTrapStage{srv: repA}
	rt := repA.syntheticAuthTraps[0]
	expJWT, _, err := stage.mintSyntheticJWT(rt, repA.personaForCaller(rcPost), "ops@example.local", "jwt_AABBCCDDEEFF", baseNow)
	must.NoError(err)
	_, okBefore := stage.verifySyntheticJWT(rt.decoyID, expJWT, baseNow.Add(10*time.Minute))
	is.True(okBefore)
	_, okAfter := stage.verifySyntheticJWT(rt.decoyID, expJWT, baseNow.Add(31*time.Minute))
	is.False(okAfter, "expired synthetic JWT must be rejected")
}

func TestSyntheticAuthTrapSafetyValidationAndGRPC(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol := loadSyntheticAuthTestPolicy(t)

	// 1. Observe mode never serves synthetic responses and never publishes enforced canary IP taint.
	obsSrv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeObserve})
	t.Cleanup(func() { _ = obsSrv.Close() })
	_, decObs := obsSrv.EvaluateHTTPHeaders(http.MethodGet, "/api/internal/auth/token", map[string]string{
		"x-envoy-external-address": "198.51.100.165",
		"cookie":                   "sid=obs-sess",
	}, true)
	is.Equal(HTTPActionContinue, decObs.Action)
	_, decObsOpt := obsSrv.EvaluateHTTPHeaders(http.MethodOptions, "/api/internal/auth/token", map[string]string{
		"x-envoy-external-address": "198.51.100.165",
		"cookie":                   "sid=obs-sess",
	}, true)
	is.Equal(HTTPActionContinue, decObsOpt.Action, "observe mode must pass OPTIONS through untouched")
	_, decObsReadOpt := obsSrv.EvaluateHTTPHeaders(http.MethodOptions, "/api/internal/admin/session", map[string]string{
		"x-envoy-external-address": "198.51.100.165",
		"cookie":                   "sid=obs-sess",
	}, true)
	is.Equal(HTTPActionContinue, decObsReadOpt.Action, "observe mode must pass OPTIONS through untouched on read paths")
	rcObsPeer, _ := obsSrv.EvaluateHTTPHeaders(http.MethodGet, "/dashboard", map[string]string{
		"x-envoy-external-address": "198.51.100.165",
		"cookie":                   "sid=obs-peer",
	}, true)
	is.False(rcObsPeer.HasEnforcedCanaryIPTaint())

	// 2. Cross-origin GET serves discovery decoy without shadowing the caller or enforcing IP taint.
	shadowSrv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = shadowSrv.Close() })
	rcCross, decCross := shadowSrv.EvaluateHTTPHeaders(http.MethodGet, "/api/internal/auth/token", map[string]string{
		"x-envoy-external-address": "198.51.100.166",
		"cookie":                   "sid=cross-site-user",
		"sec-fetch-site":           "cross-site",
		"user-agent":               "Mozilla/5.0 Chrome/131.0.0.0",
	}, true)
	must.Equal(HTTPActionImmediate, decCross.Action)
	is.False(shadowSrv.isLocallyShadowed(rcCross.SessionHash))
	rcPeer, _ := shadowSrv.EvaluateHTTPHeaders(http.MethodGet, "/dashboard", map[string]string{
		"x-envoy-external-address": "198.51.100.166",
		"cookie":                   "sid=cross-site-peer",
	}, true)
	is.False(rcPeer.HasEnforcedCanaryIPTaint())

	// 3. ForwardAuth compatibility rejects policies declaring synthetic_auth_trap.
	faPol := *pol
	faPol.Routing.ProtectedWrites = nil
	faPol.Decoys = []DecoySpec{{
		ID:    "auth-only",
		Type:  "synthetic_auth_trap",
		Paths: []string{"/api/internal/auth/token"},
	}}
	router, err := NewRouter([]*PolicySubset{&faPol}, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	must.NoError(err)
	t.Cleanup(func() { _ = router.Close() })
	must.ErrorContains(router.ValidateForwardAuthCompatibility(), "synthetic_auth_trap")

	// 4. Policy validation rejects wrong decoy type, hex-ending token_prefix, out-of-range TTL,
	//    protected_read_paths collisions, unknown keys, and explicit null.
	badType := *pol
	badType.Decoys = []DecoySpec{{
		ID:            "bad-type",
		Type:          "text_template",
		Paths:         []string{"/t"},
		Body:          "ok",
		SyntheticAuth: &SyntheticAuthConfig{Issuer: "x"},
	}}
	must.ErrorContains(badType.Validate(), "only valid for type synthetic_auth_trap")

	badHex := *pol
	badHex.Decoys = []DecoySpec{{
		ID:            "bad-hex",
		Type:          "synthetic_auth_trap",
		Paths:         []string{"/api/internal/auth/token"},
		SyntheticAuth: &SyntheticAuthConfig{TokenPrefix: "jwt0"},
	}}
	must.ErrorContains(badHex.Validate(), "non-hex separator")

	badTTL := *pol
	badTTL.Decoys = []DecoySpec{{
		ID:            "bad-ttl",
		Type:          "synthetic_auth_trap",
		Paths:         []string{"/api/internal/auth/token"},
		SyntheticAuth: &SyntheticAuthConfig{TTLSeconds: 10},
	}}
	must.ErrorContains(badTTL.Validate(), "ttl_seconds")

	badEmptyReads := *pol
	badEmptyReads.Decoys = []DecoySpec{{
		ID:            "bad-empty-reads",
		Type:          "synthetic_auth_trap",
		Paths:         []string{"/api/internal/auth/token"},
		SyntheticAuth: &SyntheticAuthConfig{ProtectedReadPaths: []string{}},
	}}
	must.ErrorContains(badEmptyReads.Validate(), "at least one path")

	badCollision := *pol
	badCollision.Decoys = []DecoySpec{{
		ID:            "bad-col",
		Type:          "synthetic_auth_trap",
		Paths:         []string{"/api/internal/auth/token"},
		SyntheticAuth: &SyntheticAuthConfig{ProtectedReadPaths: []string{"/api/payout"}},
	}}
	must.ErrorContains(badCollision.Validate(), "collides with routing.protected_writes")

	tmpDir := t.TempDir()
	badKeyPath := filepath.Join(tmpDir, "bad_auth_key.yaml")
	must.NoError(os.WriteFile(badKeyPath, []byte(`
name: bad-auth-key
session:
  cookie_name: sid
decoys:
  - id: auth
    type: synthetic_auth_trap
    paths: ["/api/internal/auth/token"]
    synthetic_auth:
      unknown_field: true
`), 0o600))
	_, err = LoadPolicy(badKeyPath)
	must.ErrorContains(err, "unknown field")

	nullPath := filepath.Join(tmpDir, "null_auth.yaml")
	must.NoError(os.WriteFile(nullPath, []byte(`
name: null-auth
session:
  cookie_name: sid
decoys:
  - id: auth
    type: synthetic_auth_trap
    paths: ["/api/internal/auth/token"]
    synthetic_auth: null
`), 0o600))
	_, err = LoadPolicy(nullPath)
	must.ErrorContains(err, "not null")

	// 5. Envoy gRPC bidirectional stream buffers POST /api/internal/auth/token and returns 200 JWT.
	lis := bufconn.Listen(1 << 20)
	grpcSrv := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(grpcSrv, shadowSrv)
	go func() { _ = grpcSrv.Serve(lis) }()
	t.Cleanup(func() {
		grpcSrv.Stop()
		_ = lis.Close()
	})
	conn, err := grpc.NewClient(
		"passthrough://bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	must.NoError(err)
	t.Cleanup(func() { _ = conn.Close() })
	stream, err := extprocv3.NewExternalProcessorClient(conn).Process(t.Context())
	must.NoError(err)

	must.NoError(stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_RequestHeaders{
			RequestHeaders: &extprocv3.HttpHeaders{
				Headers: &corev3.HeaderMap{
					Headers: []*corev3.HeaderValue{
						{Key: ":method", Value: "POST"},
						{Key: ":path", Value: "/api/internal/auth/token"},
						{Key: "content-type", Value: "application/json"},
						{Key: "x-envoy-external-address", Value: "198.51.100.167"},
						{Key: "cookie", Value: "sid=grpc-auth"},
					},
				},
				EndOfStream: false,
			},
		},
	}))
	hdrResp, err := stream.Recv()
	must.NoError(err)
	must.NotNil(hdrResp.GetModeOverride())
	is.Equal(extprocfilterv3.ProcessingMode_BUFFERED, hdrResp.GetModeOverride().GetRequestBodyMode())

	must.NoError(stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_RequestBody{
			RequestBody: &extprocv3.HttpBody{
				Body:        []byte(`{"email":"grpc@example.local","password":"secret"}`),
				EndOfStream: true,
			},
		},
	}))
	bodyResp, err := stream.Recv()
	must.NoError(err)
	imm := bodyResp.GetImmediateResponse()
	must.NotNil(imm)
	is.EqualValues(http.StatusOK, imm.GetStatus().GetCode())
	is.Contains(string(imm.GetBody()), `"access_token"`)
}

func TestSyntheticAuthTrapReplayHardeningAndValidation(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol := loadSyntheticAuthTestPolicy(t)
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow, DebugHeaders: true})
	t.Cleanup(func() { _ = srv.Close() })

	// Mint a synthetic JWT.
	mintHdrs := map[string]string{
		"content-type":             "application/json",
		"x-envoy-external-address": "198.51.100.180",
		"cookie":                   "sid=hardening-mint",
	}
	st, decHdr := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/internal/auth/token", mintHdrs, false)
	must.True(decHdr.BufferBody)
	decBody := srv.EvaluateHTTPBody(st, []byte(`{"email":"hardening@example.local"}`), false)
	must.Equal(HTTPActionImmediate, decBody.Action)
	must.NotNil(decBody.Immediate)
	var mintBody map[string]any
	must.NoError(json.Unmarshal(decBody.Immediate.Body, &mintBody))
	jwtTok, _ := mintBody["access_token"].(string)
	must.NotEmpty(jwtTok)

	// 1. Cross-origin metadata on an explicit Authorization header must NOT suppress replay enforcement
	//    and must set SessionTelemetry.CanaryTokenReplayed.
	xOriginHdrs := map[string]string{
		"content-type":             "application/json",
		"authorization":            "Bearer " + jwtTok,
		"sec-fetch-site":           "cross-site",
		"origin":                   "https://evil.example",
		"x-envoy-external-address": "198.51.100.181",
		"cookie":                   "sid=hardening-xorigin",
	}
	stXO, decXO := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/payout", xOriginHdrs, false)
	if decXO.BufferBody {
		decXO = srv.EvaluateHTTPBody(stXO, []byte(`{"amount":500}`), false)
	}
	must.Equal(HTTPActionImmediate, decXO.Action)
	must.NotNil(decXO.Immediate)
	is.Equal(http.StatusOK, decXO.Immediate.StatusCode)
	is.Equal("shadow_fake_win", decXO.Immediate.Headers["x-defense-action"])

	sessHash := srv.sessionHashFromHeaders(map[string]string{"cookie": "sid=hardening-xorigin"})
	sh := srv.shardFor(sessHash)
	sh.mu.Lock()
	ent, ok := sh.sessions.Get(sessHash)
	replayedBit := ok && ent.val != nil && ent.val.CanaryTokenReplayed
	sh.mu.Unlock()
	is.True(replayedBit, "expected CanaryTokenReplayed to be set on synthetic JWT replay")

	// 1b. Valid synthetic JWT + spoofed Sec-Fetch-Site: cross-site on a protected_read_paths route
	//     in ModeShadow must STILL set CanaryReplayEnforced, CanaryTokenReplayed, and shadow the session.
	readXOriginHdrs := map[string]string{
		"authorization":            "Bearer " + jwtTok,
		"sec-fetch-site":           "cross-site",
		"origin":                   "https://evil.example",
		"x-envoy-external-address": "198.51.100.183",
		"cookie":                   "sid=hardening-read-xorigin",
	}
	rcReadXO, decReadXO := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/internal/admin/session", readXOriginHdrs, true)
	must.Equal(HTTPActionImmediate, decReadXO.Action)
	must.NotNil(decReadXO.Immediate)
	is.Equal(http.StatusOK, decReadXO.Immediate.StatusCode)
	is.True(rcReadXO.CanaryReplayEnforced, "valid synthetic JWT on protected_read_paths must set CanaryReplayEnforced even with cross-site fetch metadata")
	readSessHash := srv.sessionHashFromHeaders(map[string]string{"cookie": "sid=hardening-read-xorigin"})
	is.True(srv.isLocallyShadowed(readSessHash), "valid synthetic JWT on protected_read_paths must shadow session even with cross-site fetch metadata")
	readSh := srv.shardFor(readSessHash)
	readSh.mu.Lock()
	readEnt, readOK := readSh.sessions.Get(readSessHash)
	readReplayedBit := readOK && readEnt.val != nil && readEnt.val.CanaryTokenReplayed
	readSh.mu.Unlock()
	is.True(readReplayedBit, "expected CanaryTokenReplayed to be set on protected_read_paths JWT use")

	// 2. Explicit synthetic JWT on OPTIONS to a real route still triggers replay detection.
	beforeReplays := srv.stats.CanaryTokenReplays.Load()
	_, _ = srv.EvaluateHTTPHeaders(http.MethodOptions, "/api/payout", map[string]string{
		"authorization":            "Bearer " + jwtTok,
		"x-envoy-external-address": "198.51.100.182",
		"cookie":                   "sid=hardening-options",
	}, true)
	is.Equal(beforeReplays+1, srv.stats.CanaryTokenReplays.Load())

	// 3. Policy validation rejects encoded query delimiters, form_render_routes / tracked_actions
	//    overlaps, and policyHeaderConflict reserves x-auth-token / x-admin-token.
	base := func() *PolicySubset {
		p := &PolicySubset{
			Name:  "sat-validate",
			Hosts: []string{"lab.example.test"},
			Decoys: []DecoySpec{
				{
					ID:    "sat",
					Type:  "synthetic_auth_trap",
					Paths: []string{"/api/internal/auth/token"},
				},
			},
		}
		p.Session.CookieName = "sid"
		p.Session.HashSalt = "0123456789abcdef0123456789abcdef"
		return p
	}
	is.NotEmpty(policyHeaderConflict(base(), "x-auth-token"))
	is.NotEmpty(policyHeaderConflict(base(), "x-admin-token"))

	pEncodedQ := base()
	pEncodedQ.Decoys[0].Paths = []string{"/api/internal/auth%3Ftoken"}
	must.ErrorContains(pEncodedQ.Validate(), "query or fragment delimiters")

	pFormCollision := base()
	pFormCollision.Routing.FormRenderRoutes = []string{"/api/internal/admin/session"}
	must.ErrorContains(pFormCollision.Validate(), "form_render_routes")

	pTrackedCollision := base()
	pTrackedCollision.Routing.TrackedActions = []TrackedActionSpec{
		{Action: "admin_read", Path: "/api/internal/admin/{resource}", Method: http.MethodGet},
	}
	must.ErrorContains(pTrackedCollision.Validate(), "tracked_actions")

	// 4. Static fast-path synthetic JWT replay detection (HTTP + multi-value headers + Envoy gRPC).
	// 4a. Ordinary static request without JWT stays on static fast path without tainting.
	beforeStaticReplays := srv.stats.CanaryTokenReplays.Load()
	rcBenignStatic, decBenignStatic := srv.EvaluateHTTPHeaders(http.MethodGet, "/static/app.js", map[string]string{
		"x-envoy-external-address": "198.51.100.184",
		"cookie":                   "sid=benign-static",
	}, true)
	is.Equal(HTTPActionContinue, decBenignStatic.Action)
	is.True(rcBenignStatic.StaticFastPath)
	is.False(rcBenignStatic.CanaryReplayEnforced)
	is.Equal(beforeStaticReplays, srv.stats.CanaryTokenReplays.Load())

	// 4b. Static asset request carrying a minted synthetic JWT in an earlier duplicate Authorization
	//     header (followed by a bogus Bearer token) MUST still detect replay and shadow the session.
	const bogusJWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJib2d1cyJ9.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	dupHTTP := http.Header{}
	dupHTTP.Add("Authorization", "Bearer "+jwtTok)
	dupHTTP.Add("Authorization", "Bearer "+bogusJWT)
	candidates, overflow := ExtractSyntheticAuthHeaderCandidatesFromHTTP(dupHTTP)
	must.Len(candidates, 2)
	is.False(overflow)

	rcDupStatic, decDupStatic := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/static/app.js", map[string]string{
		"authorization":            "Bearer " + bogusJWT,
		"x-envoy-external-address": "198.51.100.185",
		"cookie":                   "sid=dup-static-replay",
	}, true, HTTPRequestOptions{SyntheticAuthHeaderValues: candidates, SyntheticAuthHeaderOverflow: overflow})
	is.Equal(HTTPActionContinue, decDupStatic.Action)
	is.True(rcDupStatic.StaticFastPath)
	is.True(rcDupStatic.CanaryReplayEnforced)
	is.Equal(beforeStaticReplays+1, srv.stats.CanaryTokenReplays.Load())
	is.True(srv.isLocallyShadowed(srv.sessionHashFromHeaders(map[string]string{"cookie": "sid=dup-static-replay"})))

	// 4c. Envoy gRPC headerMapWithMeta preserves duplicate Authorization headers on static fast path too.
	_, _, _, grpcCands, grpcOv := headerMapWithMeta(&corev3.HeaderMap{
		Headers: []*corev3.HeaderValue{
			{Key: "authorization", Value: "Bearer " + jwtTok},
			{Key: "authorization", Value: "Bearer " + bogusJWT},
		},
	}, "")
	must.Len(grpcCands, 2)
	is.False(grpcOv)
	is.Equal(jwtTok, grpcCands[0])

	// 5. Flood-evasion hardening (>16 junk eyJ... headers AND >16 distinct 3-segment fake JWT headers).
	// 5a. 20 malformed eyJ... junk headers (including impossible base64url segment lengths) ahead of
	//     the real synthetic JWT + trailing junk must spend zero budget so the real token is extracted
	//     and detected on both HTTP and Envoy gRPC.
	junkHTTP := http.Header{}
	grpcJunkHdrs := make([]*corev3.HeaderValue, 0, 23)
	for i := range 20 {
		junk := "eyJjunk" + strconv.Itoa(i)
		if i%2 == 1 {
			junk = "eyJ.a.b" + strconv.Itoa(i)
		}
		junkHTTP.Add("Authorization", "Bearer "+junk)
		grpcJunkHdrs = append(grpcJunkHdrs, &corev3.HeaderValue{Key: "authorization", Value: "Bearer " + junk})
	}
	junkHTTP.Add("Authorization", "Bearer "+jwtTok)
	junkHTTP.Add("Authorization", "Bearer eyJtrailingjunk")
	grpcJunkHdrs = append(grpcJunkHdrs,
		&corev3.HeaderValue{Key: "authorization", Value: "Bearer " + jwtTok},
		&corev3.HeaderValue{Key: "authorization", Value: "Bearer eyJtrailingjunk"},
	)

	junkCands, junkOv := ExtractSyntheticAuthHeaderCandidatesFromHTTP(junkHTTP)
	must.Equal([]string{jwtTok}, junkCands)
	is.False(junkOv)
	_, _, _, grpcJunkCands, grpcJunkOv := headerMapWithMeta(&corev3.HeaderMap{Headers: grpcJunkHdrs}, "")
	must.Equal([]string{jwtTok}, grpcJunkCands)
	is.False(grpcJunkOv)

	beforeJunkReplay := srv.stats.CanaryTokenReplays.Load()
	rcJunk, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/static/app.js", map[string]string{
		"authorization":            "Bearer eyJtrailingjunk",
		"x-envoy-external-address": "198.51.100.186",
		"cookie":                   "sid=junk-flood-replay",
	}, true, HTTPRequestOptions{SyntheticAuthHeaderValues: junkCands, SyntheticAuthHeaderOverflow: junkOv})
	is.True(rcJunk.CanaryReplayEnforced)
	is.Equal(beforeJunkReplay+1, srv.stats.CanaryTokenReplays.Load())
	is.True(srv.isLocallyShadowed(srv.sessionHashFromHeaders(map[string]string{"cookie": "sid=junk-flood-replay"})))

	// 5b. 18 distinct well-formed 3-segment fake JWTs ahead of the real synthetic JWT + trailing fake JWT
	//     overflows the 16-candidate cap and MUST fail closed for the current request (400 Bad Request
	//     on both static fast-path and dynamic routes) WITHOUT persisting shared IP taint or session
	//     shadow markers for unverified headers (preserving 0% NAT collateral impact).
	const trailJWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0cmFpbCJ9.BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	floodHTTP := http.Header{}
	grpcFloodHdrs := make([]*corev3.HeaderValue, 0, 20)
	for i := range 18 {
		fakeSig := "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC" + string(rune('A'+i)) + "A"
		fakeJWT := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0." + fakeSig
		floodHTTP.Add("Authorization", "Bearer "+fakeJWT)
		grpcFloodHdrs = append(grpcFloodHdrs, &corev3.HeaderValue{Key: "authorization", Value: "Bearer " + fakeJWT})
	}
	floodHTTP.Add("Authorization", "Bearer "+jwtTok)
	floodHTTP.Add("Authorization", "Bearer "+trailJWT)
	grpcFloodHdrs = append(grpcFloodHdrs,
		&corev3.HeaderValue{Key: "authorization", Value: "Bearer " + jwtTok},
		&corev3.HeaderValue{Key: "authorization", Value: "Bearer " + trailJWT},
	)

	floodCands, floodOv := ExtractSyntheticAuthHeaderCandidatesFromHTTP(floodHTTP)
	must.Len(floodCands, maxSyntheticAuthHeaderCandidates)
	is.True(floodOv)
	_, _, _, grpcFloodCands, grpcFloodOv := headerMapWithMeta(&corev3.HeaderMap{Headers: grpcFloodHdrs}, "")
	must.Len(grpcFloodCands, maxSyntheticAuthHeaderCandidates)
	is.True(grpcFloodOv)

	rcFloodStatic, decFloodStatic := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/static/app.js", map[string]string{
		"authorization":            "Bearer " + trailJWT,
		"sec-fetch-site":           "cross-site",
		"origin":                   "https://evil.example",
		"x-envoy-external-address": "198.51.100.187",
		"cookie":                   "sid=compact-jwt-flood",
	}, true, HTTPRequestOptions{SyntheticAuthHeaderValues: floodCands, SyntheticAuthHeaderOverflow: floodOv})
	must.Equal(HTTPActionImmediate, decFloodStatic.Action, "cap overflow on static fast path must reject immediately")
	must.NotNil(decFloodStatic.Immediate)
	is.Equal(http.StatusBadRequest, decFloodStatic.Immediate.StatusCode)
	is.False(rcFloodStatic.CanaryReplayEnforced, "unverified overflow must not set CanaryReplayEnforced")
	is.False(rcFloodStatic.HasEnforcedCanaryIPTaint(), "unverified overflow must not publish shared IP taint")
	is.False(srv.isLocallyShadowed(srv.sessionHashFromHeaders(map[string]string{"cookie": "sid=compact-jwt-flood"})))

	_, decFloodDyn := srv.EvaluateHTTPHeadersWithOptions(http.MethodPost, "/api/payout", map[string]string{
		"authorization":            "Bearer " + trailJWT,
		"content-type":             "application/json",
		"x-envoy-external-address": "198.51.100.187",
		"cookie":                   "sid=compact-jwt-flood-dyn",
	}, false, HTTPRequestOptions{SyntheticAuthHeaderValues: floodCands, SyntheticAuthHeaderOverflow: floodOv})
	must.Equal(HTTPActionImmediate, decFloodDyn.Action, "cap overflow on dynamic route must reject immediately")
	must.NotNil(decFloodDyn.Immediate)
	is.Equal(http.StatusBadRequest, decFloodDyn.Immediate.StatusCode)

	obsSrv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeObserve})
	t.Cleanup(func() { _ = obsSrv.Close() })
	_, decFloodObs := obsSrv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/static/app.js", map[string]string{
		"authorization":            "Bearer " + trailJWT,
		"x-envoy-external-address": "198.51.100.188",
		"cookie":                   "sid=compact-jwt-flood-obs",
	}, true, HTTPRequestOptions{SyntheticAuthHeaderValues: floodCands, SyntheticAuthHeaderOverflow: floodOv})
	is.Equal(HTTPActionContinue, decFloodObs.Action, "ModeObserve must remain non-enforcing on header cap overflow")
	is.False(obsSrv.isLocallyShadowed(obsSrv.sessionHashFromHeaders(map[string]string{"cookie": "sid=compact-jwt-flood-obs"})))
}
