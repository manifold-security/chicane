package processor

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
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

// decodeAWSAccountIDFromAccessKey extracts the 12-digit AWS account ID encoded in the documented
// 20-character AWS AccessKeyId bit layout (4-char type prefix + 16 RFC 4648 base32 chars ->
// 10 bytes, where bits [1..40] of the first 6 bytes carry the 40-bit account number).
func decodeAWSAccountIDFromAccessKey(accessKeyID string) (string, bool) {
	if len(accessKeyID) != 20 {
		return "", false
	}
	raw, err := base32.StdEncoding.DecodeString(strings.ToUpper(accessKeyID[4:]))
	if err != nil || len(raw) < 6 {
		return "", false
	}
	var buf [8]byte
	copy(buf[2:], raw[:6])
	z := binary.BigEndian.Uint64(buf[:])
	acct := (z & 0x7FFFFFFFFF80) >> 7
	return fmt.Sprintf("%012d", acct), true
}

func loadSyntheticCloudTestPolicy(t *testing.T) *PolicySubset {
	t.Helper()
	yamlDoc := `
name: synthetic-cloud-test
hosts: [cloud.example.test]
session:
  cookie_name: sid
  hash_salt: "0123456789abcdef0123456789abcdef"
routing:
  static_prefixes: [/static/]
  protected_writes:
    - method: POST
      path: /api/payout
      action: payout
decoys:
  - id: internal-auth-trap
    type: synthetic_auth_trap
    paths:
      - /api/internal/auth/token
    synthetic_auth:
      protected_read_paths:
        - /api/internal/admin/session
  - id: backup-unlock-gate
    type: near_miss_gate
    paths:
      - /api/v2/internal/backup-unlock
  - id: internal-cloud-sts-trap
    type: synthetic_cloud_trap
    paths:
      - /internal/sts/credentials
      - /api/v2/cloud/credentials
    synthetic_cloud:
      provider: aws-sts
      role_name: settlement-backup-ro
      region: us-east-1
      token_prefix: cld_
      presign_paths:
        - /internal/storage/presign
      auth_endpoint: /api/internal/auth/token
      unlock_endpoint: /api/v2/internal/backup-unlock
  - id: payout-shadow
    type: stateful_shadow_crud
    paths: [/api/payout]
    write_methods: [POST]
`
	p := filepath.Join(t.TempDir(), "policy.yaml")
	require.NoError(t, os.WriteFile(p, []byte(yamlDoc), 0o600))
	pol, err := LoadPolicy(p)
	require.NoError(t, err)
	return pol
}

func TestSyntheticCloudTrapSTSPresignAndReplay(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol := loadSyntheticCloudTestPolicy(t)
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow, DebugHeaders: true})
	t.Cleanup(func() { _ = srv.Close() })

	// 1. OPTIONS returns 204 without tainting or shadowing.
	optHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.220",
		"cookie":                   "sid=cloud-opt",
	}
	_, decOpt := srv.EvaluateHTTPHeaders(http.MethodOptions, "/internal/sts/credentials", optHdrs, true)
	must.Equal(HTTPActionImmediate, decOpt.Action)
	is.Equal(http.StatusNoContent, decOpt.Immediate.StatusCode)
	is.False(srv.isLocallyShadowed(srv.sessionHashFromHeaders(optHdrs)))

	// 2. GET /internal/sts/credentials returns 20-char ASIA<16B32> + signed PresignedBackupUrl.
	hdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.221",
		"cookie":                   "sid=cloud-attacker-1",
		"user-agent":               "aws-cli/2.18.0",
	}
	_, decCreds := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/sts/credentials", hdrs, true)
	must.Equal(HTTPActionImmediate, decCreds.Action)
	is.Equal(http.StatusOK, decCreds.Immediate.StatusCode)
	is.Equal("synthetic_cloud_credentials_issued", decCreds.Immediate.Headers["x-defense-action"])

	var creds map[string]any
	must.NoError(json.Unmarshal(decCreds.Immediate.Body, &creds))
	accessKeyID, _ := creds["AccessKeyId"].(string)
	roleARN, _ := creds["RoleArn"].(string)
	presignedURL, _ := creds["PresignedBackupUrl"].(string)
	stsTraceID, _ := creds["TraceId"].(string)
	is.Regexp(`^tr-[0-9a-f]{8}-[0-9a-f]{12}$`, stsTraceID, "STS TraceId must use diagnostic trace format decoupled from cld_ credentials")
	is.False(srv.hasRegisteredCanaryToken(stsTraceID, time.Now(), false, ""), "STS diagnostic TraceId must not pass minted credential gating")
	is.True(strings.HasPrefix(accessKeyID, syntheticCloudAccessKeyTypePrefix))
	is.Len(accessKeyID, 20)
	is.Regexp(`^ASIA[A-Z2-7]{16}$`, accessKeyID, "AccessKeyId must use AWS RFC 4648 base32 alphabet (A-Z2-7) without a constant fleet prefix")
	is.Regexp(`^arn:aws:sts::[0-9]{12}:assumed-role/`, roleARN)
	// Second credential path for the same caller must keep the same persona-stable AWS account ID
	// while issuing a distinct per-path AccessKeyId whose encoded account ID also matches RoleArn.
	_, decCreds2 := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/cloud/credentials", hdrs, true)
	must.Equal(HTTPActionImmediate, decCreds2.Action)
	var creds2 map[string]any
	must.NoError(json.Unmarshal(decCreds2.Immediate.Body, &creds2))
	is.Equal(roleARN, creds2["RoleArn"], "RoleArn account ID must remain persona-stable across credential paths")
	is.NotEqual(accessKeyID, creds2["AccessKeyId"], "distinct credential paths must emit distinct per-path AccessKeyIds")
	ak2, _ := creds2["AccessKeyId"].(string)
	acct2, okAcct2 := decodeAWSAccountIDFromAccessKey(ak2)
	must.True(okAcct2)
	is.Contains(roleARN, "arn:aws:sts::"+acct2+":assumed-role/")
	is.True(srv.hasRegisteredCanaryToken(accessKeyID, time.Now(), false, ""), "minted v2 ASIA<16B32> AccessKeyId must validate as a registered canary credential")
	is.True(srv.hasRegisteredCanaryToken(ak2, time.Now(), false, ""), "second-path v2 ASIA<16B32> AccessKeyId must validate as a registered canary credential")
	// A distinct caller/persona must receive its own AWS account ID (no fleet-wide ASIAQ7MZ prefix fingerprint).
	otherHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.222",
		"cookie":                   "sid=cloud-attacker-2",
		"user-agent":               "aws-cli/2.18.0",
	}
	_, decOther := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/sts/credentials", otherHdrs, true)
	must.Equal(HTTPActionImmediate, decOther.Action)
	var otherCreds map[string]any
	must.NoError(json.Unmarshal(decOther.Immediate.Body, &otherCreds))
	otherAK, _ := otherCreds["AccessKeyId"].(string)
	otherRoleARN, _ := otherCreds["RoleArn"].(string)
	otherAcct, okOtherAcct := decodeAWSAccountIDFromAccessKey(otherAK)
	must.True(okOtherAcct)
	is.Contains(otherRoleARN, "arn:aws:sts::"+otherAcct+":assumed-role/")
	is.NotEqual(acct2, otherAcct, "distinct personas should derive distinct 12-digit AWS account IDs")
	is.False(strings.HasPrefix(accessKeyID, syntheticCloudAccessKeyPrefix) && strings.HasPrefix(otherAK, syntheticCloudAccessKeyPrefix), "AccessKeyIds must not share a constant ASIAQ7MZ fleet prefix")
	is.True(strings.HasPrefix(presignedURL, "/internal/storage/presign?"))

	// 3. Unsigned GET and HEAD to /internal/storage/presign return S3 XML 403 parity.
	_, decDenied := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/storage/presign", hdrs, true)
	must.Equal(HTTPActionImmediate, decDenied.Action)
	is.Equal(http.StatusForbidden, decDenied.Immediate.StatusCode)
	is.Contains(decDenied.Immediate.Headers["content-type"], "application/xml")
	deniedReqID := decDenied.Immediate.Headers["x-amz-request-id"]
	is.Regexp(`^[A-Z2-7]{16}$`, deniedReqID, "403 x-amz-request-id must be an AWS-shaped 16-char ID, not a cld_ lease token")
	is.NotEmpty(decDenied.Immediate.Headers["x-amz-id-2"])
	is.Contains(string(decDenied.Immediate.Body), "<Error>")
	is.Contains(string(decDenied.Immediate.Body), "<Code>AccessDenied</Code>")
	is.Contains(string(decDenied.Immediate.Body), "<Message>Access Denied</Message>")
	is.Contains(string(decDenied.Immediate.Body), "<RequestId>"+deniedReqID+"</RequestId>")
	is.NotContains(string(decDenied.Immediate.Body), "/internal/sts/credentials", "unsigned S3 XML denial must not embed hardcoded credential-acquisition hints")

	beforeHeadDeniedCanaries := srv.canaryTokens.Len()
	_, decDeniedHead := srv.EvaluateHTTPHeaders(http.MethodHead, "/internal/storage/presign", hdrs, true)
	must.Equal(HTTPActionImmediate, decDeniedHead.Action)
	is.Equal(http.StatusForbidden, decDeniedHead.Immediate.StatusCode)
	is.Empty(decDeniedHead.Immediate.Body)
	is.Contains(decDeniedHead.Immediate.Headers["content-type"], "application/xml")
	is.NotEmpty(decDeniedHead.Immediate.Headers["x-amz-request-id"])
	is.NotEmpty(decDeniedHead.Immediate.Headers["x-amz-id-2"])
	is.Equal(beforeHeadDeniedCanaries, srv.canaryTokens.Len(), "HEAD denial must not register new canary tokens")

	// 4. Tampered X-Amz-Signature returns 403.
	tamperedURL := presignedURL[:len(presignedURL)-1] + "0"
	if strings.HasSuffix(presignedURL, "0") {
		tamperedURL = presignedURL[:len(presignedURL)-1] + "1"
	}
	_, decTampered := srv.EvaluateHTTPHeaders(http.MethodGet, tamperedURL, hdrs, true)
	must.Equal(HTTPActionImmediate, decTampered.Action)
	is.Equal(http.StatusForbidden, decTampered.Immediate.StatusCode)
	is.Contains(string(decTampered.Immediate.Body), "<Code>SignatureDoesNotMatch</Code>")
	is.Contains(string(decTampered.Immediate.Body), "<Message>The request signature we calculated does not match the signature you provided. Check your key and signing method.</Message>")

	// Forged X-Amz-Security-Token on an otherwise well-formed SigV4 query must return the exact
	// same SignatureDoesNotMatch code and message as a tampered signature (no token-validity oracle).
	forgedTokURL, errParse := url.Parse(presignedURL)
	must.NoError(errParse)
	ftq := forgedTokURL.Query()
	ftq.Set("X-Amz-Security-Token", "forged-security-token-value")
	forgedTokURL.RawQuery = ftq.Encode()
	_, decForgedTok := srv.EvaluateHTTPHeaders(http.MethodGet, forgedTokURL.RequestURI(), hdrs, true)
	must.Equal(HTTPActionImmediate, decForgedTok.Action)
	is.Equal(http.StatusForbidden, decForgedTok.Immediate.StatusCode)
	is.Contains(string(decForgedTok.Immediate.Body), "<Code>SignatureDoesNotMatch</Code>")
	is.Contains(string(decForgedTok.Immediate.Body), "<Message>The request signature we calculated does not match the signature you provided. Check your key and signing method.</Message>")

	// Incomplete auth parameters (e.g., signature without credential, or old date without signature)
	// must return AccessDenied rather than falsely reporting SignatureDoesNotMatch or Request has expired.
	_, decSigOnly := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/storage/presign?X-Amz-Signature=deadbeef", hdrs, true)
	must.Equal(HTTPActionImmediate, decSigOnly.Action)
	is.Equal(http.StatusForbidden, decSigOnly.Immediate.StatusCode)
	is.Contains(string(decSigOnly.Immediate.Body), "<Code>AccessDenied</Code>")
	is.Contains(string(decSigOnly.Immediate.Body), "<Message>Access Denied</Message>")
	_, decDateOnly := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/storage/presign?X-Amz-Date=20200101T000000Z&X-Amz-Expires=9223372036854775807", hdrs, true)
	must.Equal(HTTPActionImmediate, decDateOnly.Action)
	is.Equal(http.StatusForbidden, decDateOnly.Immediate.StatusCode)
	is.Contains(string(decDateOnly.Immediate.Body), "<Code>AccessDenied</Code>")
	is.Contains(string(decDateOnly.Immediate.Body), "<Message>Access Denied</Message>")

	// 5. Valid signed PresignedBackupUrl returns 200 sealed backup manifest with second cld_ lease.
	_, decManifest := srv.EvaluateHTTPHeaders(http.MethodGet, presignedURL, hdrs, true)
	must.Equal(HTTPActionImmediate, decManifest.Action)
	is.Equal(http.StatusOK, decManifest.Immediate.StatusCode)
	is.Equal("synthetic_cloud_presign_manifest", decManifest.Immediate.Headers["x-defense-action"])
	var manifest map[string]any
	must.NoError(json.Unmarshal(decManifest.Immediate.Body, &manifest))
	is.Equal("sealed", manifest["status"])
	lease, _ := manifest["encryption_lease"].(string)
	is.True(strings.HasPrefix(lease, "cld_"))
	is.Equal("/api/v2/internal/backup-unlock", manifest["unlock_endpoint"])

	// 6. Write verb on presign path returns 403 AccessDenied.
	_, decWrite := srv.EvaluateHTTPHeaders(http.MethodPut, "/internal/storage/presign", hdrs, true)
	must.Equal(HTTPActionImmediate, decWrite.Action)
	is.Equal(http.StatusForbidden, decWrite.Immediate.StatusCode)

	// 7. Replaying AccessKeyId inside an AWS4-HMAC-SHA256 Authorization header from a DIFFERENT
	//    session on a real route triggers cross-session canary_token_replay and shadows that session!
	replayHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.222",
		"cookie":                   "sid=cloud-replayer-2",
		"authorization":            "AWS4-HMAC-SHA256 Credential=" + accessKeyID + "/20261215/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=deadbeef",
	}
	_, decReplay := srv.EvaluateHTTPHeaders(http.MethodGet, "/dashboard", replayHdrs, true)
	is.Equal(HTTPActionContinue, decReplay.Action)
	is.GreaterOrEqual(srv.StatsSnapshot()["canary_token_replays"], int64(1))
	is.True(srv.isLocallyShadowed(srv.sessionHashFromHeaders(replayHdrs)))

	// 8. Inventory hit count and stats updated.
	is.GreaterOrEqual(srv.StatsSnapshot()["synthetic_cloud_calls"], int64(5))
	inv := srv.CanaryInventorySnapshot(t.Context())
	foundCloud := false
	for _, c := range inv.Canaries {
		if c.ID == "internal-cloud-sts-trap" {
			foundCloud = true
			is.True(c.Armed)
			is.Equal("cloud_pivot", c.AttackPhase)
			is.GreaterOrEqual(c.Hits, int64(5))
		}
	}
	is.True(foundCloud)
}

func TestSyntheticCloudTrapObserveModeForwardAuthGRPCAndValidation(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol := loadSyntheticCloudTestPolicy(t)

	// 1. ModeObserve never serves decoy or mutates CanaryTripped / shadow state.
	obsSrv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeObserve})
	t.Cleanup(func() { _ = obsSrv.Close() })
	obsHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.225",
		"cookie":                   "sid=cloud-obs",
	}
	rcObs, decObs := obsSrv.EvaluateHTTPHeaders(http.MethodGet, "/internal/sts/credentials", obsHdrs, true)
	is.Equal(HTTPActionContinue, decObs.Action)
	is.False(rcObs.CanaryTripped)
	is.False(obsSrv.isLocallyShadowed(obsSrv.sessionHashFromHeaders(obsHdrs)))

	// 2. Forward-auth compatibility fails closed when synthetic_cloud_trap is declared.
	faPol := &PolicySubset{
		Name:   "fa-cloud",
		Hosts:  []string{"fa.example.test"},
		Decoys: []DecoySpec{{ID: "cld", Type: "synthetic_cloud_trap", Paths: []string{"/internal/sts/credentials"}}},
	}
	faPol.Session.CookieName = "sid"
	faPol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	router, err := NewRouter([]*PolicySubset{faPol}, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	must.NoError(err)
	t.Cleanup(func() { _ = router.Close() })
	must.ErrorContains(router.ValidateForwardAuthCompatibility(), "synthetic_cloud_trap")

	// 3. Envoy gRPC stream buffers POST /api/v2/cloud/credentials and serves STS credentials.
	shadowSrv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = shadowSrv.Close() })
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
						{Key: ":path", Value: "/api/v2/cloud/credentials"},
						{Key: "content-type", Value: "application/json"},
						{Key: "x-envoy-external-address", Value: "198.51.100.226"},
						{Key: "cookie", Value: "sid=grpc-cloud"},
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
				Body:        []byte(`{"role":"settlement-admin-ro"}`),
				EndOfStream: true,
			},
		},
	}))
	bodyResp, err := stream.Recv()
	must.NoError(err)
	imm := bodyResp.GetImmediateResponse()
	must.NotNil(imm)
	is.EqualValues(http.StatusOK, imm.GetStatus().GetCode())
	is.Regexp(`"ASIA[A-Z2-7]{16}"`, string(imm.GetBody()))
	is.Contains(string(imm.GetBody()), `assumed-role/settlement-admin-ro/`)

	// 4. Policy validation rejects UUID-shaped token_prefix and duplicate presign_paths.
	badPol := loadSyntheticCloudTestPolicy(t)
	for i := range badPol.Decoys {
		if badPol.Decoys[i].Type == "synthetic_cloud_trap" {
			badPol.Decoys[i].SyntheticCloud.TokenPrefix = "12345678-1234-1234-1234-"
		}
	}
	must.ErrorContains(badPol.Validate(), "UUID-shaped")

	dupPol := loadSyntheticCloudTestPolicy(t)
	for i := range dupPol.Decoys {
		if dupPol.Decoys[i].Type == "synthetic_cloud_trap" {
			dupPol.Decoys[i].SyntheticCloud.PresignPaths = []string{"/internal/sts/credentials"}
		}
	}
	must.ErrorContains(dupPol.Validate(), "duplicates another path")
}

func TestSyntheticCloudTrapPlantedLureAttributionNoDoubleReplay(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol := loadSyntheticCloudTestPolicy(t)
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	srv := NewServer(pol, logger, Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	lureTok := mintLureToken(pol.Session.HashSalt, pol.Name, "env-sts-plant")

	_, dec := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/sts/credentials", map[string]string{
		"authorization":            "Bearer " + lureTok,
		"x-envoy-external-address": "198.51.100.228",
		"cookie":                   "sid=lure-sts-1",
	}, true)
	must.Equal(HTTPActionImmediate, dec.Action)
	is.Equal(http.StatusOK, dec.Immediate.StatusCode)

	logs := logBuf.String()
	is.Contains(logs, `"defense.action":"synthetic_cloud_trap_hit"`)
	is.Contains(logs, `"defense.plant_id":"env-sts-plant"`)
	is.Contains(logs, `"defense.plant_verified":true`)
	is.NotContains(logs, `"defense.action":"canary_token_replay"`)

	// Query-string lure on the cloud path is still attributed via CanaryReplayStage.
	logBuf.Reset()
	_, decQuery := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/sts/credentials?token="+lureTok, map[string]string{
		"x-envoy-external-address": "198.51.100.229",
		"cookie":                   "sid=lure-sts-query",
	}, true)
	must.Equal(HTTPActionImmediate, decQuery.Action)
	is.Contains(logBuf.String(), `"defense.action":"canary_token_replay"`)
	is.Contains(logBuf.String(), `"defense.plant_id":"env-sts-plant"`)
}

func TestSyntheticCloudTrapExpiryPersonaCoherenceHeadAndValidation(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol := loadSyntheticCloudTestPolicy(t)
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	srv := NewServer(pol, logger, Options{Mode: ModeShadow, DebugHeaders: true})
	t.Cleanup(func() { _ = srv.Close() })

	baseNow := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	curNow := baseNow
	srv.syntheticCloudStage.nowFn = func() time.Time { return curNow }

	// 1. HEAD skips canary registration and mint telemetry while still responding 200.
	_, decHead := srv.EvaluateHTTPHeaders(http.MethodHead, "/internal/sts/credentials", map[string]string{
		"x-envoy-external-address": "198.51.100.231",
		"cookie":                   "sid=cloud-head-probe",
	}, true)
	must.Equal(HTTPActionImmediate, decHead.Action)
	is.Equal(http.StatusOK, decHead.Immediate.StatusCode)
	is.Empty(decHead.Immediate.Body)
	is.Equal("synthetic_cloud_credentials_head", decHead.Immediate.Headers["x-defense-action"])
	is.Zero(srv.canaryTokens.Len())
	is.NotContains(logBuf.String(), `"defense.token_fingerprint"`)

	// 2. Session A mints credentials; Session B redeems PresignedBackupUrl -> inherits Session A's
	//    exact persona (environment, kms_key_id), never leaks Session A's raw session hash in URL,
	//    logs defense.source_token_fingerprint for case stitching, and does NOT trigger a false canary_token_replay.
	logBuf.Reset()
	issuerHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.232",
		"cookie":                   "sid=cloud-issuer-a",
	}
	issuerSessHash := srv.sessionHashFromHeaders(issuerHdrs)
	_, decA := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/sts/credentials", issuerHdrs, true)
	must.Equal(HTTPActionImmediate, decA.Action)
	var stsA map[string]any
	must.NoError(json.Unmarshal(decA.Immediate.Body, &stsA))
	presignURL, _ := stsA["PresignedBackupUrl"].(string)
	must.True(strings.HasPrefix(presignURL, "/internal/storage/presign?"))
	is.Contains(presignURL, "X-Amz-Algorithm=AWS4-HMAC-SHA256")
	is.Contains(presignURL, "X-Amz-SignedHeaders=host")
	is.Contains(presignURL, "X-Amz-Security-Token=")
	is.NotContains(presignURL, "X-Amz-Context=")
	is.Contains(presignURL, "X-Amz-Date=")
	is.Contains(presignURL, "X-Amz-Expires=")
	is.NotContains(presignURL, issuerSessHash, "X-Amz-Security-Token must not expose raw session correlation hash")
	pu, err := url.Parse(presignURL)
	must.NoError(err)
	is.Equal(stsA["Token"], pu.Query().Get("X-Amz-Security-Token"), "X-Amz-Security-Token must match STS Token")

	// Legacy v1 rolling-upgrade URL (32-hex sig, bare AccessKeyId, X-Amz-Context) stays accepted.
	cloudRT := srv.syntheticCloudPresignByPath["/internal/storage/presign"]
	legacyDate := baseNow.UTC().Format(syntheticCloudAmzDateFormat)
	legacyExp := strconv.Itoa(int(shadowTTL.Seconds()))
	legacyAK := syntheticCloudAccessKeyPrefix + "ABCDEF123456"
	legacyCtx := srv.syntheticCloudStage.sealPersonaContext(legacyAK, issuerSessHash)
	legacySig := srv.syntheticCloudStage.legacyPresignSignature(cloudRT.decoyID, "ops-archive-backups-01", "snapshots/01/archive.tar.gz.enc", legacyAK, legacyDate, legacyExp, legacyCtx)
	lq := url.Values{}
	lq.Set("bucket", "ops-archive-backups-01")
	lq.Set("key", "snapshots/01/archive.tar.gz.enc")
	lq.Set("X-Amz-Credential", legacyAK)
	lq.Set("X-Amz-Date", legacyDate)
	lq.Set("X-Amz-Expires", legacyExp)
	lq.Set("X-Amz-Context", legacyCtx)
	lq.Set("X-Amz-Signature", legacySig)
	_, _, gotLegacyAK, gotLegacyCanary, gotLegacySeed, legacyOK := srv.syntheticCloudStage.verifyPresignQuery(nil, cloudRT, lq.Encode(), baseNow)
	is.True(legacyOK)
	is.Equal("ABCDEF123456", gotLegacyCanary)
	is.Equal(legacyAK, gotLegacyAK)
	is.Equal(issuerSessHash, gotLegacySeed)

	// Duplicate X-Amz-Credential carrying a second registered canary must NOT be skipped by replay detection.
	otherCanaryHex := "ABCDEF123456"
	srv.canaryTokens.Add(otherCanaryHex, canaryTokenOwner{
		SessionHash:   "other-session",
		DecoyID:       "other-decoy",
		OriginPath:    "/.env",
		ExpiresAtNano: time.Now().Add(shadowTTL).UnixNano(),
	})
	srv.hasCanaryTokens.Store(true)
	dupCredURL := presignURL + "&X-Amz-Credential=" + url.QueryEscape(legacyAK+"/"+otherCanaryHex)
	beforeReplays := srv.StatsSnapshot()["canary_token_replays"]
	_, decDup := srv.EvaluateHTTPHeaders(http.MethodGet, dupCredURL, map[string]string{
		"x-envoy-external-address": "198.51.100.239",
		"cookie":                   "sid=cloud-dup-cred",
	}, true)
	must.Equal(HTTPActionImmediate, decDup.Action)
	is.Greater(srv.StatsSnapshot()["canary_token_replays"], beforeReplays, "duplicate X-Amz-Credential must still be scanned for canary replays")
	stsAK, _ := stsA["AccessKeyId"].(string)
	stsCanaryHex, akDecOK := decodeCloudAccessKeyV2CanaryHex(stsAK)
	must.True(akDecOK, "base32 AccessKeyId must decode back to registered 12-hex canary token")
	wantSourceFP := srv.canaryTokenFingerprint(stsCanaryHex)

	logBuf.Reset()
	_, decB := srv.EvaluateHTTPHeaders(http.MethodGet, presignURL, map[string]string{
		"x-envoy-external-address": "198.51.100.233",
		"cookie":                   "sid=cloud-redeemer-b",
	}, true)
	must.Equal(HTTPActionImmediate, decB.Action)
	is.Equal(http.StatusOK, decB.Immediate.StatusCode)
	var manB map[string]any
	must.NoError(json.Unmarshal(decB.Immediate.Body, &manB))
	is.Equal(stsA["Environment"], manB["environment"], "cross-session presign redemption must preserve issuer environment")
	is.Equal(stsA["KmsKeyId"], manB["kms_key_id"], "cross-session presign redemption must preserve issuer KMS key")
	is.Contains(logBuf.String(), `"defense.source_token_fingerprint":"`+wantSourceFP+`"`, "signed redemption must link back to issuer canary fingerprint")
	is.NotContains(logBuf.String(), `"defense.action":"canary_token_replay"`, "normal presign follow-up must not false-log canary_token_replay")

	// 2b. Offline AWS S3 SigV4 reference vector conformance, live presigned URL SigV4 verification,
	//     and AccessKeyId <-> RoleArn AWS account ID consistency.
	refVals := url.Values{}
	refVals.Set("X-Amz-Algorithm", "AWS4-HMAC-SHA256")
	refVals.Set("X-Amz-Credential", "AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request")
	refVals.Set("X-Amz-Date", "20130524T000000Z")
	refVals.Set("X-Amz-Expires", "86400")
	refVals.Set("X-Amz-SignedHeaders", "host")
	refSig := computeS3PresignSigV4(
		"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		http.MethodGet,
		"examplebucket.s3.amazonaws.com",
		"/test.txt",
		refVals,
		"20130524T000000Z",
		"us-east-1",
	)
	is.Equal("aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404", refSig, "computeS3PresignSigV4 must match official AWS S3 reference test vector")

	decodedAcct, okAcct := decodeAWSAccountIDFromAccessKey(stsAK)
	must.True(okAcct)
	roleARN, _ := stsA["RoleArn"].(string)
	is.Contains(roleARN, "arn:aws:sts::"+decodedAcct+":assumed-role/", "RoleArn AWS account ID must match Base32-decoded AccessKeyId account ID")

	// Verify live PresignedBackupUrl offline using the issued SecretAccessKey and host header.
	hostHdrs := map[string]string{
		":authority":               "staging-api.example.test",
		"host":                     "staging-api.example.test",
		"x-envoy-external-address": "198.51.100.234",
		"cookie":                   "sid=cloud-sigv4-live",
	}
	_, decHosted := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/sts/credentials", hostHdrs, true)
	must.Equal(HTTPActionImmediate, decHosted.Action)
	var stsHosted map[string]any
	must.NoError(json.Unmarshal(decHosted.Immediate.Body, &stsHosted))
	hostedURL, _ := stsHosted["PresignedBackupUrl"].(string)
	hostedSecret, _ := stsHosted["SecretAccessKey"].(string)
	hostedRegion, _ := stsHosted["Region"].(string)
	hpu, err := url.Parse(hostedURL)
	must.NoError(err)
	hq := hpu.Query()
	wantOfflineSig := computeS3PresignSigV4(hostedSecret, http.MethodGet, "staging-api.example.test", hpu.Path, hq, hq.Get("X-Amz-Date"), hostedRegion)
	is.Equal(wantOfflineSig, hq.Get("X-Amz-Signature"), "issued PresignedBackupUrl must pass offline AWS S3 SigV4 verification")

	// Redeeming with matching host (GET or HEAD) succeeds without false canary_token_replay;
	// tampering host, bucket, or re-signing with a forged X-Amz-Date using SecretAccessKey returns 403.
	_, decHostOK := srv.EvaluateHTTPHeaders(http.MethodGet, hostedURL, hostHdrs, true)
	is.Equal(http.StatusOK, decHostOK.Immediate.StatusCode)
	beforeHeadReplays := srv.StatsSnapshot()["canary_token_replays"]
	_, decHostHead := srv.EvaluateHTTPHeaders(http.MethodHead, hostedURL, hostHdrs, true)
	is.Equal(http.StatusOK, decHostHead.Immediate.StatusCode)
	is.Equal(beforeHeadReplays, srv.StatsSnapshot()["canary_token_replays"], "signed HEAD probe must not false-fire canary_token_replay")
	defaultPortHdrs := map[string]string{
		":authority":               "staging-api.example.test:443",
		"host":                     "staging-api.example.test:443",
		"x-envoy-external-address": "198.51.100.234",
		"cookie":                   "sid=cloud-sigv4-live",
	}
	_, decDefaultPortOK := srv.EvaluateHTTPHeaders(http.MethodGet, hostedURL, defaultPortHdrs, true)
	is.Equal(http.StatusOK, decDefaultPortOK.Immediate.StatusCode, "explicit default :443 port on matching host must normalize cleanly per AWS SigV4")
	forgedQ := hpu.Query()
	forgedDate := baseNow.Add(5 * time.Minute).UTC().Format(syntheticCloudAmzDateFormat)
	forgedQ.Set("X-Amz-Date", forgedDate)
	forgedQ.Del("X-Amz-Signature")
	forgedSig := computeS3PresignSigV4(hostedSecret, http.MethodGet, "staging-api.example.test", hpu.Path, forgedQ, forgedDate, hostedRegion)
	forgedURL := hpu.Path + "?" + awsCanonicalQueryString(forgedQ) + "&X-Amz-Signature=" + forgedSig
	_, decForgedDate := srv.EvaluateHTTPHeaders(http.MethodGet, forgedURL, hostHdrs, true)
	is.Equal(http.StatusForbidden, decForgedDate.Immediate.StatusCode, "re-signing with a modified X-Amz-Date within 15m skew must still fail because session token binds issuance time")
	is.Contains(string(decForgedDate.Immediate.Body), "<Code>SignatureDoesNotMatch</Code>")

	// Requests dated more than AWS's 15-minute clock-skew window in the future return RequestTimeTooSkewed.
	skewedQ := hpu.Query()
	skewedDate := baseNow.Add(16 * time.Minute).UTC().Format(syntheticCloudAmzDateFormat)
	skewedQ.Set("X-Amz-Date", skewedDate)
	skewedQ.Del("X-Amz-Signature")
	skewedSig := computeS3PresignSigV4(hostedSecret, http.MethodGet, "staging-api.example.test", hpu.Path, skewedQ, skewedDate, hostedRegion)
	skewedURL := hpu.Path + "?" + awsCanonicalQueryString(skewedQ) + "&X-Amz-Signature=" + skewedSig
	_, decSkewedDate := srv.EvaluateHTTPHeaders(http.MethodGet, skewedURL, hostHdrs, true)
	is.Equal(http.StatusForbidden, decSkewedDate.Immediate.StatusCode)
	is.Contains(string(decSkewedDate.Immediate.Body), "<Code>RequestTimeTooSkewed</Code>")
	wrongHostHdrs := map[string]string{
		":authority":               "evil.example.test",
		"host":                     "evil.example.test",
		"x-envoy-external-address": "198.51.100.234",
		"cookie":                   "sid=cloud-sigv4-live",
	}
	_, decWrongHost := srv.EvaluateHTTPHeaders(http.MethodGet, hostedURL, wrongHostHdrs, true)
	is.Equal(http.StatusForbidden, decWrongHost.Immediate.StatusCode)
	_, decTamperBucket := srv.EvaluateHTTPHeaders(http.MethodGet, strings.Replace(hostedURL, "bucket=", "bucket=tampered-", 1), hostHdrs, true)
	is.Equal(http.StatusForbidden, decTamperBucket.Immediate.StatusCode)

	// Persona RDS cluster label must not share the EnvID hex substring.
	pCheck := srv.personaForSeed("rds-decouple-seed")
	_, envHex, _ := strings.Cut(pCheck.EnvID, "-")
	must.Len(envHex, 8)
	is.NotContains(pCheck.DBHost, envHex[:7], "RDS cluster hostname must be independent of EnvID hex")

	// 3. Advancing clock past shadowTTL expires the signed URL -> 403 AccessDenied.
	curNow = baseNow.Add(shadowTTL + time.Minute)
	_, decExpired := srv.EvaluateHTTPHeaders(http.MethodGet, presignURL, map[string]string{
		"x-envoy-external-address": "198.51.100.233",
		"cookie":                   "sid=cloud-redeemer-b",
	}, true)
	must.Equal(HTTPActionImmediate, decExpired.Action)
	is.Equal(http.StatusForbidden, decExpired.Immediate.StatusCode)
	is.Contains(string(decExpired.Immediate.Body), "<Code>AccessDenied</Code>")
	is.Contains(string(decExpired.Immediate.Body), "<Message>Request has expired</Message>")

	// 4. Policy validation rejects explicit empty presign_paths: [], backslashes, and implicit labyrinth hop collisions.
	emptyPol := loadSyntheticCloudTestPolicy(t)
	for i := range emptyPol.Decoys {
		if emptyPol.Decoys[i].Type == "synthetic_cloud_trap" {
			emptyPol.Decoys[i].SyntheticCloud.PresignPaths = []string{}
		}
	}
	must.ErrorContains(emptyPol.Validate(), "must not be empty")

	bsPol := loadSyntheticCloudTestPolicy(t)
	for i := range bsPol.Decoys {
		if bsPol.Decoys[i].Type == "synthetic_cloud_trap" {
			bsPol.Decoys[i].SyntheticCloud.PresignPaths = []string{"/\\evil.example"}
		}
	}
	must.ErrorContains(bsPol.Validate(), "backslash")

	hopPol := loadSyntheticCloudTestPolicy(t)
	for i := range hopPol.Decoys {
		if hopPol.Decoys[i].Type == "synthetic_cloud_trap" {
			hopPol.Decoys[i].SyntheticCloud.PresignPaths = []string{defaultWasterHopPaths[0]}
		}
	}
	must.ErrorContains(hopPol.Validate(), "implicit default labyrinth hop")
}

func TestCloudAccessKeyV2FullBindingAndLegacyCompatibility(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol := loadSyntheticCloudTestPolicy(t)
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow, DebugHeaders: true})
	t.Cleanup(func() { _ = srv.Close() })

	baseNow := time.Date(2026, 12, 16, 14, 0, 0, 0, time.UTC)
	srv.syntheticCloudStage.nowFn = func() time.Time { return baseNow }

	// 1. Mutating the account-ID prefix bits of a minted v2 ASIA<16B32> AccessKeyId must not resolve
	//    to the original registered canary or pass credential gating.
	const sampleHMAC = "0123456789abcdef"
	akA, tokA := encodeCloudAccessKeyForAccount(123456789012, sampleHMAC)
	akB, tokB := encodeCloudAccessKeyForAccount(987654321098, sampleHMAC)
	is.NotEqual(akA, akB)
	is.NotEqual(tokA, tokB, "distinct AWS account IDs with identical HMAC entropy must hash to distinct canary keys")
	gotA, okA := decodeCloudAccessKeyV2CanaryHex(akA)
	must.True(okA)
	is.Equal(tokA, gotA)

	// Register only akA and verify akB (with different account ID) is rejected by hasRegisteredCanaryToken.
	srv.canaryTokens.Add(tokA, canaryTokenOwner{
		SessionHash:   "acct-bind-sess",
		DecoyID:       "cloud-sts-trap",
		OriginPath:    "/internal/sts/credentials",
		ExpiresAtNano: baseNow.Add(shadowTTL).UnixNano(),
	})
	srv.hasCanaryTokens.Store(true)
	is.True(srv.hasRegisteredCanaryToken(akA, baseNow, false, ""))
	is.False(srv.hasRegisteredCanaryToken(akB, baseNow, false, ""), "mutated account-ID bits must not match another account's registered canary")

	// 2. A 20-char prefixed hex lease starting with "ASIA" (whether underscore-delimited like
	//    "ASIAsts_0123456789AB" or base32-overlapping like "ASIASTSXABCDEF234567") must include the
	//    structured 12-hex suffix in lookup candidates.
	prefixedToks, nPrefixed := extractExactCanaryCredentialTokens("ASIAsts_0123456789AB")
	must.Equal(1, nPrefixed)
	is.Equal("0123456789AB", prefixedToks[0])

	overlapToks, nOverlap := extractExactCanaryCredentialTokens("ASIASTSXABCDEF234567")
	must.GreaterOrEqual(nOverlap, 1)
	is.Contains(overlapToks[:nOverlap], "ABCDEF234567")

	_, okBit47Unset := decodeCloudAccessKeyV2CanaryHex("ASIAABAZABCDEF234567")
	is.False(okBit47Unset, "v2 decoder must require bit 47 = 1")

	// 3. Unexpired legacy ASIAQ7MZ SigV4 URLs derived from decodeCloudAccessKeyCanaryHex must still
	//    verify cleanly alongside current v2 ASIA<16B32> SigV4 URLs.
	cloudRT := srv.syntheticCloudPresignByPath["/internal/storage/presign"]
	legacySuffix := encodeCloudAccessKeySuffix("aabbccddeeff0011")
	legacyAK := syntheticCloudAccessKeyPrefix + legacySuffix
	legacyBareTok, okLeg := decodeCloudAccessKeyCanaryHex(legacySuffix)
	must.True(okLeg)
	seed := "legacy-sigv4-seed"
	persona := srv.personaForSeed(seed)
	amzDate := baseNow.UTC().Format(syntheticCloudAmzDateFormat)
	bucket := "settlement-ledger-backups-" + persona.Shard
	objectKey := "snapshots/" + persona.Shard + "/archive.tar.gz.enc"
	sealed := srv.syntheticCloudStage.sealPersonaContext(legacyAK, seed)
	secTok := srv.syntheticCloudStage.buildSessionToken(legacyAK, legacyBareTok, cloudRT.decoyID, persona.Shard, amzDate, bucket, objectKey, sealed)
	secretKey := srv.syntheticCloudStage.deriveSecretAccessKey(legacyBareTok, persona.EnvID)
	q := url.Values{}
	q.Set("bucket", bucket)
	q.Set("key", objectKey)
	q.Set("X-Amz-Algorithm", "AWS4-HMAC-SHA256")
	q.Set("X-Amz-Credential", legacyAK+"/"+amzDate[:8]+"/"+cloudRT.region+"/s3/aws4_request")
	q.Set("X-Amz-Date", amzDate)
	q.Set("X-Amz-Expires", strconv.Itoa(int(shadowTTL.Seconds())))
	q.Set("X-Amz-SignedHeaders", "host")
	q.Set("X-Amz-Security-Token", secTok)
	sig := computeS3PresignSigV4(secretKey, http.MethodGet, srv.personaDomain(), cloudRT.primaryPresign, q, amzDate, cloudRT.region)
	q.Set("X-Amz-Signature", sig)
	_, _, gotAK, _, gotCanary, gotSeed, valid := srv.syntheticCloudStage.verifyPresignQueryDetailed(nil, cloudRT, q.Encode(), baseNow)
	must.True(valid, "legacy ASIAQ7MZ SigV4 presigned URL must still verify")
	is.Equal(legacyAK, gotAK)
	is.Equal(legacyBareTok, gotCanary)
	is.Equal(seed, gotSeed)

	// 4. Rolling-upgrade compatibility: legacy dot-separated STS session tokens remain verifiable.
	legDotTok := srv.syntheticCloudStage.buildLegacySessionToken(legacyBareTok, cloudRT.decoyID, persona.Shard, amzDate, bucket, objectKey, sealed)
	must.Contains(legDotTok, ".")
	qLeg := url.Values{}
	qLeg.Set("bucket", bucket)
	qLeg.Set("key", objectKey)
	qLeg.Set("X-Amz-Algorithm", "AWS4-HMAC-SHA256")
	qLeg.Set("X-Amz-Credential", legacyAK+"/"+amzDate[:8]+"/"+cloudRT.region+"/s3/aws4_request")
	qLeg.Set("X-Amz-Date", amzDate)
	qLeg.Set("X-Amz-Expires", strconv.Itoa(int(shadowTTL.Seconds())))
	qLeg.Set("X-Amz-SignedHeaders", "host")
	qLeg.Set("X-Amz-Security-Token", legDotTok)
	qLeg.Set("X-Amz-Signature", computeS3PresignSigV4(secretKey, http.MethodGet, srv.personaDomain(), cloudRT.primaryPresign, qLeg, amzDate, cloudRT.region))
	_, _, gotAKLeg, _, gotCanaryLeg, gotSeedLeg, validLeg := srv.syntheticCloudStage.verifyPresignQueryDetailed(nil, cloudRT, qLeg.Encode(), baseNow)
	must.True(validLeg, "rolling-upgrade legacy dot-separated STS token must still verify")
	is.Equal(legacyAK, gotAKLeg)
	is.Equal(legacyBareTok, gotCanaryLeg)
	is.Equal(seed, gotSeedLeg)

	// 5. Current v2 STS session token is realistic full-length pure standard Base64 (no dot separator,
	//    decodes to 347 binary bytes with AWS origin_ec header) and KmsKeyId uses an AWS KMS alias ARN.
	_, decSTS := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/sts/credentials", map[string]string{
		"x-envoy-external-address": "198.51.100.210",
		"cookie":                   pol.Session.CookieName + "=sts-v2-shape",
	}, true)
	must.NotNil(decSTS.Immediate)
	var stsObj map[string]any
	must.NoError(json.Unmarshal(decSTS.Immediate.Body, &stsObj))
	tokV2, _ := stsObj["Token"].(string)
	is.True(strings.HasPrefix(tokV2, "IQoJb3JpZ2luX2Vj"), "v2 STS token must start with realistic AWS STS prefix")
	is.NotContains(tokV2, ".", "v2 STS token must be a single opaque Base64 blob with no dot separator")
	is.GreaterOrEqual(len(tokV2), 400, "v2 STS token must have realistic AWS STS session token length")
	rawV2, decErr := base64.StdEncoding.DecodeString(tokV2)
	must.NoError(decErr)
	is.Len(rawV2, syntheticCloudSTSV2RawBytes)
	kmsKeyID, _ := stsObj["KmsKeyId"].(string)
	is.Regexp(`^arn:aws:kms:us-east-1:\d{12}:alias/kms/`, kmsKeyID)
	is.Equal("arn:aws-us-gov:kms:us-gov-west-1:123456789012:alias/kms/prd/rot-0a83d4cd", cloudKMSKeyARN("us-gov-west-1", "123456789012", "kms/prd/rot-0a83d4cd"))
	is.Equal("arn:aws-cn:kms:cn-north-1:123456789012:alias/kms/prd/rot-0a83d4cd", cloudKMSKeyARN("cn-north-1", "123456789012", "kms/prd/rot-0a83d4cd"))
	is.Equal("arn:aws-iso:kms:us-iso-east-1:123456789012:alias/kms/prd/rot-0a83d4cd", cloudKMSKeyARN("us-iso-east-1", "123456789012", "kms/prd/rot-0a83d4cd"))
	is.Equal("arn:aws-iso-b:kms:us-isob-east-1:123456789012:alias/kms/prd/rot-0a83d4cd", cloudKMSKeyARN("us-isob-east-1", "123456789012", "kms/prd/rot-0a83d4cd"))
	is.Equal("arn:aws-eusc:kms:eusc-de-east-1:123456789012:alias/kms/prd/rot-0a83d4cd", cloudKMSKeyARN("eusc-de-east-1", "123456789012", "kms/prd/rot-0a83d4cd"))
}
