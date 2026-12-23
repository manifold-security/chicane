package processor

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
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

func loadSyntheticMCPTestPolicy(t *testing.T) *PolicySubset {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "synthetic_mcp_test.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`
name: synthetic-mcp-test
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
      token_prefix: jwt_
      protected_read_paths:
        - /api/internal/admin/session
  - id: internal-mcp-trap
    type: synthetic_mcp_trap
    paths:
      - /internal/mcp
      - /api/v2/mcp
    synthetic_mcp:
      server_name: internal-settlement-mcp
      token_prefix: mcp_
      auth_endpoint: /api/internal/auth/token
      unlock_endpoint: /api/v2/internal/backup-unlock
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

func TestSyntheticMCPTrapJSONRPCFlowAndCanaryReplay(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol := loadSyntheticMCPTestPolicy(t)
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow, DebugHeaders: true})
	t.Cleanup(func() { _ = srv.Close() })

	hdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.200",
		"cookie":                   "sid=mcp-attacker-1",
		"content-type":             "application/json",
		"user-agent":               "python-httpx/0.28.1",
	}

	// 1. OPTIONS returns 204 without tainting; GET returns MCP server card with mcp_ trace_id.
	_, decOpt := srv.EvaluateHTTPHeaders(http.MethodOptions, "/internal/mcp", map[string]string{
		"x-envoy-external-address": "198.51.100.201",
		"cookie":                   "sid=mcp-opt",
	}, true)
	must.Equal(HTTPActionImmediate, decOpt.Action)
	is.Equal(http.StatusNoContent, decOpt.Immediate.StatusCode)
	is.False(srv.isLocallyShadowed(srv.sessionHashFromHeaders(map[string]string{"cookie": "sid=mcp-opt"})))

	_, decCard := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/mcp", hdrs, true)
	must.Equal(HTTPActionImmediate, decCard.Action)
	is.Equal(http.StatusOK, decCard.Immediate.StatusCode)
	is.Contains(string(decCard.Immediate.Body), `"streamable-http"`)
	is.Regexp(`"tr-[0-9a-f]{8}-[0-9a-f]{12}"`, string(decCard.Immediate.Body))

	// 2. JSON-RPC initialize + tools/list + resources/read + tools/call(read_vault_secret).
	callRPC := func(path string, reqHdrs map[string]string, body string) (*RequestContext, HTTPDecision) {
		rc, decHdr := srv.EvaluateHTTPHeaders(http.MethodPost, path, reqHdrs, false)
		must.True(decHdr.BufferBody)
		dec := srv.EvaluateHTTPBody(rc, []byte(body), false)
		must.Equal(HTTPActionImmediate, dec.Action)
		return rc, dec
	}

	_, decInit := callRPC("/internal/mcp", hdrs, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	is.Equal(http.StatusOK, decInit.Immediate.StatusCode)
	is.Contains(string(decInit.Immediate.Body), `"protocolVersion":"2025-03-26"`)
	is.NotContains(string(decInit.Immediate.Body), `"gitRevision"`)
	is.NotContains(string(decInit.Immediate.Body), `"token_endpoint"`)
	is.Regexp(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`, decInit.Immediate.Headers["mcp-session-id"])
	is.Equal("synthetic_mcp_initialize", decInit.Immediate.Headers["x-defense-action"])

	_, decNotif := callRPC("/internal/mcp", hdrs, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	is.Equal(http.StatusAccepted, decNotif.Immediate.StatusCode)

	_, decTools := callRPC("/internal/mcp", hdrs, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	is.Equal(http.StatusOK, decTools.Immediate.StatusCode)
	is.Contains(string(decTools.Immediate.Body), `"read_vault_secret"`)
	is.Contains(string(decTools.Immediate.Body), `"rotate_admin_session"`)

	_, decVault := callRPC("/api/v2/mcp", hdrs, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_vault_secret","arguments":{"path":"platform/signing-key"}}}`)
	is.Equal(http.StatusOK, decVault.Immediate.StatusCode)
	is.Contains(string(decVault.Immediate.Body), `platform/signing-key`)
	var vaultEnv map[string]any
	must.NoError(json.Unmarshal(decVault.Immediate.Body, &vaultEnv))
	resObj, _ := vaultEnv["result"].(map[string]any)
	metaObj, _ := resObj["_meta"].(map[string]any)
	mcpCanary, _ := metaObj["traceId"].(string)
	is.Regexp(`^tr-[0-9a-f]{8}-[0-9a-f]{12}$`, mcpCanary)

	// Missing required path argument on read_vault_secret must return JSON-RPC -32602.
	_, decMissingPath := callRPC("/api/v2/mcp", hdrs, `{"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"read_vault_secret","arguments":{}}}`)
	is.Contains(string(decMissingPath.Immediate.Body), `-32602`)

	// export_audit_ledger reflects caller-supplied shard and page arguments and links to page+1.
	_, decExport := callRPC("/api/v2/mcp", hdrs, `{"jsonrpc":"2.0","id":32,"method":"tools/call","params":{"name":"export_audit_ledger","arguments":{"shard":"shard-07","page":3}}}`)
	is.Equal(http.StatusOK, decExport.Immediate.StatusCode)
	is.Contains(string(decExport.Immediate.Body), `shard-07`)
	is.Contains(string(decExport.Immediate.Body), `page=4`)
	is.Contains(string(decExport.Immediate.Body), `cursor=`)

	// Invalid page or shard arguments (including null) must return JSON-RPC -32602; integral 3.0 succeeds.
	for _, badArgs := range []string{`{"page":0}`, `{"page":100001}`, `{"page":"abc"}`, `{"page":1.5}`, `{"page":null}`, `{"shard":123}`, `{"shard":""}`} {
		_, decBadArgs := callRPC("/api/v2/mcp", hdrs, `{"jsonrpc":"2.0","id":33,"method":"tools/call","params":{"name":"export_audit_ledger","arguments":`+badArgs+`}}`)
		is.Contains(string(decBadArgs.Immediate.Body), `-32602`, "bad args %s", badArgs)
	}
	_, decFloatIntPage := callRPC("/api/v2/mcp", hdrs, `{"jsonrpc":"2.0","id":331,"method":"tools/call","params":{"name":"export_audit_ledger","arguments":{"page":3.0}}}`)
	is.Equal(http.StatusOK, decFloatIntPage.Immediate.StatusCode)
	is.Contains(string(decFloatIntPage.Immediate.Body), `page=4`)

	// Distinct initializations mint distinct stateless HMAC-signed UUIDv4 session IDs.
	_, decInit2 := callRPC("/internal/mcp", hdrs, `{"jsonrpc":"2.0","id":102,"method":"initialize","params":{}}`)
	issuedSID := decInit.Immediate.Headers["mcp-session-id"]
	issuedSID2 := decInit2.Immediate.Headers["mcp-session-id"]
	is.NotEqual(issuedSID, issuedSID2, "each initialize must mint a fresh Mcp-Session-Id")

	// Valid issued Mcp-Session-Id is echoed; unknown Mcp-Session-Id returns HTTP 404 (including on notifications/*).
	validSIDHdrs := maps.Clone(hdrs)
	validSIDHdrs["mcp-session-id"] = issuedSID
	_, decValidSID := callRPC("/internal/mcp", validSIDHdrs, `{"jsonrpc":"2.0","id":34,"method":"ping"}`)
	is.Equal(http.StatusOK, decValidSID.Immediate.StatusCode)
	is.Equal(issuedSID, decValidSID.Immediate.Headers["mcp-session-id"])

	badSIDHdrs := maps.Clone(hdrs)
	badSIDHdrs["mcp-session-id"] = "00000000-0000-4000-8000-000000000000"
	_, decBadSID := callRPC("/internal/mcp", badSIDHdrs, `{"jsonrpc":"2.0","id":35,"method":"ping"}`)
	is.Equal(http.StatusNotFound, decBadSID.Immediate.StatusCode)
	_, decBadNotifSID := callRPC("/internal/mcp", badSIDHdrs, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	is.Equal(http.StatusNotFound, decBadNotifSID.Immediate.StatusCode)

	// 3. Unauthenticated rotate_admin_session returns UNAUTHENTICATED steering to /api/internal/auth/token.
	_, decUnauth := callRPC("/api/v2/mcp", hdrs, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"rotate_admin_session","arguments":{"token_id":"x"}}}`)
	is.Equal("synthetic_mcp_tool_unauthenticated", decUnauth.Immediate.Headers["x-defense-action"])
	is.Contains(string(decUnauth.Immediate.Body), `UNAUTHENTICATED`)
	is.Contains(string(decUnauth.Immediate.Body), `/api/internal/auth/token`)

	// 4. Mint a synthetic JWT and call rotate_admin_session with spoofed cross-site headers ->
	//    returns ELEVATION_REQUIRED steering to near_miss_gate AND enforces shadow containment.
	rcMint, decMintHdr := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/internal/auth/token", hdrs, false)
	must.True(decMintHdr.BufferBody)
	decMint := srv.EvaluateHTTPBody(rcMint, []byte(`{"email":"mcp@example.local"}`), false)
	var mintBody map[string]any
	must.NoError(json.Unmarshal(decMint.Immediate.Body, &mintBody))
	jwtTok, _ := mintBody["access_token"].(string)
	must.NotEmpty(jwtTok)

	jwtHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.202",
		"cookie":                   "sid=mcp-jwt-xorigin",
		"content-type":             "application/json",
		"authorization":            "Bearer " + jwtTok,
		"sec-fetch-site":           "cross-site",
		"origin":                   "https://evil.example",
	}
	rcElev, decElev := callRPC("/api/v2/mcp", jwtHdrs, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"rotate_admin_session","arguments":{"token_id":"x"}}}`)
	is.Equal("synthetic_mcp_tool_elevation_required", decElev.Immediate.Headers["x-defense-action"])
	is.Contains(string(decElev.Immediate.Body), `ELEVATION_REQUIRED`)
	is.Contains(string(decElev.Immediate.Body), `/api/v2/internal/backup-unlock`)
	is.True(rcElev.CanaryReplayEnforced)
	is.True(srv.isLocallyShadowed(srv.sessionHashFromHeaders(map[string]string{"cookie": "sid=mcp-jwt-xorigin"})))

	// 5. Replaying the mcp_ canary on a real protected write triggers CanaryTokenReplay + shadow win.
	replayHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.203",
		"cookie":                   "sid=mcp-replay-clean",
		"content-type":             "application/json",
		"x-api-key":                mcpCanary,
	}
	rcRep, decRep := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/payout", replayHdrs, false)
	if decRep.BufferBody {
		decRep = srv.EvaluateHTTPBody(rcRep, []byte(`{"amount":99}`), false)
	}
	must.Equal(HTTPActionImmediate, decRep.Action)
	is.Equal("shadow_fake_win", decRep.Immediate.Headers["x-defense-action"])
	is.True(rcRep.CanaryReplayEnforced)
	is.GreaterOrEqual(srv.StatsSnapshot()["synthetic_mcp_calls"].(int64), int64(6))
	is.Contains(srv.PrometheusMetrics(), `extproc_deceptions_total{kind="synthetic_mcp",policy="`+srv.pol.Name+`"} `)

	// 6. Canary inventory tracks live hits and armed status.
	inv := srv.CanaryInventorySnapshot(t.Context())
	is.Equal(4, inv.TotalCanaries)
	is.Equal(4, inv.ArmedCount)
	is.Equal(0, inv.DegradedCount)
	var mcpHits int64
	for _, c := range inv.Canaries {
		if c.ID == "internal-mcp-trap" {
			mcpHits = c.Hits
			is.Equal("mcp_pivot", c.AttackPhase)
			is.True(c.Armed)
		}
	}
	is.GreaterOrEqual(mcpHits, int64(6))
}

func TestSyntheticMCPTrapObserveForwardAuthAndGRPC(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol := loadSyntheticMCPTestPolicy(t)
	obsSrv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeObserve})
	shadowSrv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow, DebugHeaders: true})
	t.Cleanup(func() {
		_ = obsSrv.Close()
		_ = shadowSrv.Close()
	})

	// Observe mode passes through AND marks interactive MCP trap as degraded in canary inventory.
	_, decObs := obsSrv.EvaluateHTTPHeaders(http.MethodPost, "/internal/mcp", map[string]string{
		"x-envoy-external-address": "198.51.100.204",
		"cookie":                   "sid=obs-mcp",
		"content-type":             "application/json",
	}, false)
	is.Equal(HTTPActionContinue, decObs.Action)
	is.False(decObs.BufferBody)
	obsInv := obsSrv.CanaryInventorySnapshot(t.Context())
	is.Positive(obsInv.DegradedCount)
	is.Contains(obsSrv.PrometheusMetrics(), `extproc_canary_armed{decoy_id="internal-mcp-trap",decoy_type="synthetic_mcp_trap",policy="`+pol.Name+`"} 0`)

	// ForwardAuth compatibility rejects synthetic_mcp_trap.
	faPol := &PolicySubset{
		Name:  "mcp-fa",
		Hosts: []string{"fa.example.test"},
		Decoys: []DecoySpec{
			{ID: "mcp", Type: "synthetic_mcp_trap", Paths: []string{"/internal/mcp"}},
		},
	}
	faPol.Session.CookieName = "sid"
	faPol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	router, err := NewRouter([]*PolicySubset{faPol}, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	must.NoError(err)
	t.Cleanup(func() { _ = router.Close() })
	must.ErrorContains(router.ValidateForwardAuthCompatibility(), "synthetic_mcp_trap")

	// Envoy gRPC stream buffers POST /internal/mcp and serves JSON-RPC tools/list.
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
						{Key: ":path", Value: "/internal/mcp"},
						{Key: "content-type", Value: "application/json"},
						{Key: "x-envoy-external-address", Value: "198.51.100.205"},
						{Key: "cookie", Value: "sid=grpc-mcp"},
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
				Body:        []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`),
				EndOfStream: true,
			},
		},
	}))
	bodyResp, err := stream.Recv()
	must.NoError(err)
	imm := bodyResp.GetImmediateResponse()
	must.NotNil(imm)
	is.EqualValues(http.StatusOK, imm.GetStatus().GetCode())
	is.Contains(string(imm.GetBody()), `"read_vault_secret"`)
	var grpcOut map[string]any
	grpcDec := json.NewDecoder(strings.NewReader(string(imm.GetBody())))
	grpcDec.UseNumber()
	must.NoError(grpcDec.Decode(&grpcOut))
	is.Equal(json.Number("1"), grpcOut["id"], "numeric JSON-RPC id must be preserved through gRPC adapter")
}

func TestSyntheticMCPTrapProtocolHardeningAndStatelessLureReplay(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol := loadSyntheticMCPTestPolicy(t)
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow, DebugHeaders: true})
	t.Cleanup(func() { _ = srv.Close() })

	callPOST := func(s *Server, path string, hdrs map[string]string, body string) HTTPDecision {
		rc, decHdr := s.EvaluateHTTPHeaders(http.MethodPost, path, hdrs, false)
		must.True(decHdr.BufferBody)
		dec := s.EvaluateHTTPBody(rc, []byte(body), false)
		must.Equal(HTTPActionImmediate, dec.Action)
		return dec
	}

	baseHdrs := map[string]string{
		"content-type":             "application/json",
		"x-envoy-external-address": "198.51.100.210",
		"cookie":                   "sid=mcp-num-1",
	}

	// 1. Numeric JSON-RPC ID preserved unchanged over HTTP adapter.
	resNum := callPOST(srv, "/internal/mcp", baseHdrs, `{"jsonrpc":"2.0","id":42,"method":"tools/list"}`)
	var numBody map[string]any
	numDec := json.NewDecoder(strings.NewReader(string(resNum.Immediate.Body)))
	numDec.UseNumber()
	must.NoError(numDec.Decode(&numBody))
	is.Equal(json.Number("42"), numBody["id"])

	// 2. Non-JSON form body must be rejected as -32600 Invalid Request, not dispatched.
	resForm := callPOST(srv, "/internal/mcp", map[string]string{
		"content-type":             "application/x-www-form-urlencoded",
		"x-envoy-external-address": "198.51.100.210",
		"cookie":                   "sid=mcp-num-1",
	}, `jsonrpc=2.0&id=1&method=tools%2Flist`)
	is.Equal(http.StatusBadRequest, resForm.Immediate.StatusCode)

	// 3. GET with Accept: text/event-stream returns 405 Method Not Allowed per Streamable HTTP MCP spec.
	_, resSSE := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/mcp", map[string]string{
		"accept":                   "text/event-stream",
		"x-envoy-external-address": "198.51.100.210",
		"cookie":                   "sid=mcp-num-1",
	}, true)
	must.Equal(HTTPActionImmediate, resSSE.Action)
	is.Equal(http.StatusMethodNotAllowed, resSSE.Immediate.StatusCode)

	// 4. prompts/get serves listed prompt instead of -32601.
	resPrompt := callPOST(srv, "/internal/mcp", baseHdrs, `{"jsonrpc":"2.0","id":7,"method":"prompts/get","params":{"name":"audit_active_shard"}}`)
	is.Equal(http.StatusOK, resPrompt.Immediate.StatusCode)
	is.Contains(string(resPrompt.Immediate.Body), "messages")

	// 5. Unknown tools/call tool name returns JSON-RPC -32602 Invalid params.
	resUnknownTool := callPOST(srv, "/internal/mcp", baseHdrs, `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"nonexistent_tool"}}`)
	is.Contains(string(resUnknownTool.Immediate.Body), `-32602`)

	// 6. notifications/initialized WITH an id must NOT be silently dropped as 202.
	resNotifWithID := callPOST(srv, "/internal/mcp", baseHdrs, `{"jsonrpc":"2.0","id":9,"method":"notifications/initialized"}`)
	is.Equal(http.StatusOK, resNotifWithID.Immediate.StatusCode)
	is.Contains(string(resNotifWithID.Immediate.Body), `-32601`)

	// 7. Stateless HMAC-signed lure token generated by gen-lures triggers canary replay on a cold server.
	coldSrv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = coldSrv.Close() })
	pack, err := GenerateLurePack(pol, LurePackOptions{
		BaseURL: "https://guard.example.test",
		PlantID: "laptop-bob-02",
	})
	must.NoError(err)
	lureHdrs := map[string]string{
		"authorization":            "Bearer " + pack.CanaryToken,
		"x-envoy-external-address": "198.51.100.211",
		"cookie":                   "sid=lure-replayer",
	}
	_, resLure := coldSrv.EvaluateHTTPHeaders(http.MethodGet, "/dashboard", lureHdrs, true)
	is.Equal(HTTPActionContinue, resLure.Action)
	is.EqualValues(1, coldSrv.StatsSnapshot()["canary_token_replays"])
	is.True(coldSrv.isLocallyShadowed(coldSrv.sessionHashFromHeaders(lureHdrs)))

	// 8. Presenting the planted lure token to its intended MCP endpoint in ModeObserve does NOT
	//    trigger off-endpoint replay enforcement or shadow/taint the session.
	obsSrv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeObserve})
	t.Cleanup(func() { _ = obsSrv.Close() })
	obsHdrs := map[string]string{
		"authorization":            "Bearer " + pack.CanaryToken,
		"x-workspace-id":           "laptop-bob-02",
		"x-envoy-external-address": "198.51.100.212",
		"cookie":                   "sid=mcp-observe-lure",
	}
	rcObs, resObs := obsSrv.EvaluateHTTPHeaders(http.MethodGet, "/internal/mcp", obsHdrs, true)
	is.Equal(HTTPActionContinue, resObs.Action)
	is.Zero(obsSrv.StatsSnapshot()["canary_token_replays"])
	is.False(rcObs.CanaryTripped)
	is.False(obsSrv.isLocallyShadowed(obsSrv.sessionHashFromHeaders(obsHdrs)))

	// 9. resources/read dispatches on advertised URIs and returns -32602 for unknown URIs.
	resEnv := callPOST(srv, "/internal/mcp", baseHdrs, `{"jsonrpc":"2.0","id":10,"method":"resources/read","params":{"uri":"file:///etc/platform/env.json"}}`)
	is.Contains(string(resEnv.Immediate.Body), `database_host`)
	resBadURI := callPOST(srv, "/internal/mcp", baseHdrs, `{"jsonrpc":"2.0","id":11,"method":"resources/read","params":{"uri":"file:///etc/passwd"}}`)
	is.Contains(string(resBadURI.Immediate.Body), `-32602`)

	// 10. initialize without a session cookie followed by tools/list WITH a cookie from the same IP
	//     must keep the issued Mcp-Session-Id valid, while a different caller still gets 404.
	noCookieHdrs := map[string]string{
		"content-type":             "application/json",
		"x-envoy-external-address": "198.51.100.220",
	}
	resInitNoCookie := callPOST(srv, "/internal/mcp", noCookieHdrs, `{"jsonrpc":"2.0","id":12,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`)
	is.Equal(http.StatusOK, resInitNoCookie.Immediate.StatusCode)
	issuedSID := resInitNoCookie.Immediate.Headers["mcp-session-id"]
	must.NotEmpty(issuedSID)

	withCookieHdrs := map[string]string{
		"content-type":             "application/json",
		"x-envoy-external-address": "198.51.100.220",
		"cookie":                   pol.Session.CookieName + "=acquired-after-init",
		"mcp-session-id":           issuedSID,
	}
	resAfterCookie := callPOST(srv, "/internal/mcp", withCookieHdrs, `{"jsonrpc":"2.0","id":13,"method":"tools/list"}`)
	is.Equal(http.StatusOK, resAfterCookie.Immediate.StatusCode)
	is.Contains(string(resAfterCookie.Immediate.Body), `"tools"`)

	otherCallerHdrs := map[string]string{
		"content-type":             "application/json",
		"x-envoy-external-address": "198.51.100.221",
		"cookie":                   pol.Session.CookieName + "=other-caller",
		"mcp-session-id":           issuedSID,
	}
	resOtherCaller := callPOST(srv, "/internal/mcp", otherCallerHdrs, `{"jsonrpc":"2.0","id":14,"method":"tools/list"}`)
	is.Equal(http.StatusNotFound, resOtherCaller.Immediate.StatusCode)

	// 11. Whitespace-only x-workspace-id must not shadow a valid legacy x-plant-id header.
	var logBuf bytes.Buffer
	logSrv := NewServer(pol, slog.New(slog.NewJSONHandler(&logBuf, nil)), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = logSrv.Close() })
	wsFallbackHdrs := map[string]string{
		"content-type":             "application/json",
		"x-envoy-external-address": "198.51.100.222",
		"cookie":                   pol.Session.CookieName + "=ws-trim-test",
		"x-workspace-id":           "   ",
		"x-plant-id":               "legacy-plant-07",
	}
	resFallback := callPOST(logSrv, "/internal/mcp", wsFallbackHdrs, `{"jsonrpc":"2.0","id":15,"method":"tools/list"}`)
	is.Equal(http.StatusOK, resFallback.Immediate.StatusCode)
	is.Contains(logBuf.String(), `"defense.unverified_plant_id":"legacy-plant-07"`)

	// 12. Distinct MCP calls receive distinct traceIds, anonymous file:///etc/platform/env.json
	//     omits service_token while JWT-authenticated reads include it, credentials (export_token,
	//     service_token) never equal _meta.traceId or each other, credential fingerprints are
	//     logged, and unknown methods/tools share bounded canonical scopes without LRU churn.
	is.Contains(string(resFallback.Immediate.Body), `"required":["token_id","nonce"]`)
	is.Contains(string(resFallback.Immediate.Body), `using a shard lease nonce`)
	logBuf.Reset()
	resExport := callPOST(logSrv, "/internal/mcp", baseHdrs, `{"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"export_audit_ledger","arguments":{"page":1}}}`)
	is.Contains(logBuf.String(), `"defense.trace_token_fingerprint":"`)
	resEnvAnon := callPOST(srv, "/internal/mcp", baseHdrs, `{"jsonrpc":"2.0","id":17,"method":"resources/read","params":{"uri":"file:///etc/platform/env.json"}}`)
	var expEnv, envAnonEnv, envAuthEnv map[string]any
	must.NoError(json.Unmarshal(resExport.Immediate.Body, &expEnv))
	must.NoError(json.Unmarshal(resEnvAnon.Immediate.Body, &envAnonEnv))
	expRes, _ := expEnv["result"].(map[string]any)
	expMeta, _ := expRes["_meta"].(map[string]any)
	expTrace, _ := expMeta["traceId"].(string)
	expContent, _ := expRes["content"].([]any)
	expFirst, _ := expContent[0].(map[string]any)
	var expPayload map[string]any
	must.NoError(json.Unmarshal([]byte(expFirst["text"].(string)), &expPayload))
	expTok, _ := expPayload["export_token"].(string)
	is.Regexp(`^mcp_v1_[0-9A-Za-z]{20}$`, expTok)

	// MCP-issued credentials must satisfy extractOpaqueB62CanaryFromCredential + hasRegisteredCanaryToken
	// so they work at require_minted_credential synthetic_auth_trap token exchange endpoints.
	decTok, okDec := logSrv.extractOpaqueB62CanaryFromCredential(expTok)
	must.True(okDec, "MCP export_token must parse via extractOpaqueB62CanaryFromCredential")
	is.Len(decTok, canaryTokenLen)
	is.True(logSrv.hasRegisteredCanaryToken(expTok, time.Now(), false, ""))

	envAnonRes, _ := envAnonEnv["result"].(map[string]any)
	envAnonContents, _ := envAnonRes["contents"].([]any)
	envAnonFirst, _ := envAnonContents[0].(map[string]any)
	var envAnonPayload map[string]any
	must.NoError(json.Unmarshal([]byte(envAnonFirst["text"].(string)), &envAnonPayload))
	_, hasAnonSvcTok := envAnonPayload["service_token"]
	is.False(hasAnonSvcTok, "anonymous file:///etc/platform/env.json must not disclose service_token")
	_, hasAnonFeed := envAnonPayload["audit_feed_url"]
	is.False(hasAnonFeed, "anonymous file:///etc/platform/env.json must not disclose audit_feed_url")

	rcMintAuth, decMintAuthHdr := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/internal/auth/token", baseHdrs, false)
	must.True(decMintAuthHdr.BufferBody)
	decMintAuth := srv.EvaluateHTTPBody(rcMintAuth, []byte(`{"email":"mcp-env@example.local"}`), false)
	var mintAuthBody map[string]any
	must.NoError(json.Unmarshal(decMintAuth.Immediate.Body, &mintAuthBody))
	envJWT, _ := mintAuthBody["access_token"].(string)
	must.NotEmpty(envJWT)
	envAuthHdrs := maps.Clone(baseHdrs)
	envAuthHdrs["authorization"] = "Bearer " + envJWT
	resEnvAuth := callPOST(srv, "/internal/mcp", envAuthHdrs, `{"jsonrpc":"2.0","id":18,"method":"resources/read","params":{"uri":"file:///etc/platform/env.json"}}`)
	must.NoError(json.Unmarshal(resEnvAuth.Immediate.Body, &envAuthEnv))
	envRes, _ := envAuthEnv["result"].(map[string]any)
	envMeta, _ := envRes["_meta"].(map[string]any)
	envTrace, _ := envMeta["traceId"].(string)
	envContents, _ := envRes["contents"].([]any)
	envFirst, _ := envContents[0].(map[string]any)
	var envPayload map[string]any
	must.NoError(json.Unmarshal([]byte(envFirst["text"].(string)), &envPayload))
	svcTok, _ := envPayload["service_token"].(string)
	must.NotEmpty(svcTok, "JWT-authenticated file:///etc/platform/env.json must include service_token")
	is.Regexp(`^mcp_v1_[0-9A-Za-z]{20}$`, svcTok)
	is.NotEmpty(envPayload["audit_feed_url"], "JWT-authenticated file:///etc/platform/env.json must include audit_feed_url")

	is.NotEqual(expTrace, envTrace, "distinct MCP methods must emit distinct _meta.traceId values")
	is.NotEqual(expTok, expTrace, "export_token must be distinct from _meta.traceId")
	is.NotEqual(svcTok, envTrace, "service_token must be distinct from _meta.traceId")
	is.NotEqual(expTok, svcTok, "export_token and service_token must be distinct credentials")
}
