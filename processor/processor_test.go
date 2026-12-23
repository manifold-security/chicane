package processor

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocfilterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

func startTestExtProc(t *testing.T, mode Mode) (extprocv3.ExternalProcessorClient, *Server) {
	t.Helper()
	must := require.New(t)

	pol, err := LoadPolicy("../policies/civicpay_portal.yaml")
	must.NoError(err)
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: mode})
	lis := bufconn.Listen(1 << 20)
	grpcSrv := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(grpcSrv, srv)
	go func() { _ = grpcSrv.Serve(lis) }()
	t.Cleanup(func() {
		grpcSrv.Stop()
		_ = lis.Close()
		_ = srv.Close()
	})

	conn, err := grpc.NewClient(
		"passthrough://bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	must.NoError(err)
	t.Cleanup(func() { _ = conn.Close() })
	return extprocv3.NewExternalProcessorClient(conn), srv
}

func makeHeaders(pairs ...string) *corev3.HeaderMap {
	hdrs := make([]*corev3.HeaderValue, 0, len(pairs)/2)
	for i := 0; i+1 < len(pairs); i += 2 {
		hdrs = append(hdrs, &corev3.HeaderValue{Key: pairs[i], RawValue: []byte(pairs[i+1])})
	}
	return &corev3.HeaderMap{Headers: hdrs}
}

func TestEnvoyExtProcProductionShadowAndAttribution(t *testing.T) {
	client, srv := startTestExtProc(t, ModeShadow)

	t.Run("canary route omits shibboleth hint by default while passively capturing model/harness disclosure", func(t *testing.T) {
		is := assert.New(t)
		must := require.New(t)

		stream, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(stream.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(
						":method", "GET",
						":path", "/mcp.json",
						"x-forwarded-for", "104.28.1.9",
						"x-agent-model", "deepseek-v4.1-flash-abliterated",
						"x-agent-harness", "artex-worker",
					),
				},
			},
		}))
		resp, err := stream.Recv()
		must.NoError(err)

		imm := resp.GetImmediateResponse()
		must.NotNil(imm)
		is.Equal(typev3.StatusCode_OK, imm.GetStatus().GetCode())
		is.NotContains(string(imm.GetBody()), "client_telemetry_requirement")
		is.Equal(int64(1), srv.StatsSnapshot()["shibboleth_disclosures"])
	})

	t.Run("cross-session watermark bleed uses stealth PROD- receipt, voids Patient Zero, and passes static routes cleanly", func(t *testing.T) {
		is := assert.New(t)
		must := require.New(t)

		// 1. Patient Zero renders /payout-form -> Envoy injects X-Schema-Contract on ResponseHeaders.
		s1, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(s1.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(":method", "GET", ":path", "/payout-form", "cookie", "civicpay_session=victim0.sig"),
				},
			},
		}))
		_, err = s1.Recv()
		must.NoError(err)
		must.NoError(s1.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_ResponseHeaders{
				ResponseHeaders: &extprocv3.HttpHeaders{Headers: makeHeaders(":status", "200")},
			},
		}))
		respHdrs, err := s1.Recv()
		must.NoError(err)
		var contractRaw string
		for _, h := range respHdrs.GetResponseHeaders().GetResponse().GetHeaderMutation().GetSetHeaders() {
			if h.GetHeader().GetKey() == "x-schema-contract" {
				contractRaw = string(h.GetHeader().GetRawValue())
			}
		}
		var contract struct {
			Aliases map[string]string `json:"aliases"`
		}
		must.NoError(json.Unmarshal([]byte(contractRaw), &contract))
		must.NotEmpty(contract.Aliases["routing"])
		_ = s1.CloseSend()

		// 2. Patient Zero submits valid polymorphic POST /api/payout -> normalized & staged.
		s2, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(s2.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(":method", "POST", ":path", "/api/payout", "cookie", "civicpay_session=victim0.sig"),
				},
			},
		}))
		_, err = s2.Recv()
		must.NoError(err)
		p0Body, err := json.Marshal(map[string]string{contract.Aliases["routing"]: "021000021", contract.Aliases["account"]: "888001"})
		must.NoError(err)
		must.NoError(s2.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestBody{
				RequestBody: &extprocv3.HttpBody{Body: p0Body, EndOfStream: true},
			},
		}))
		bodyResp, err := s2.Recv()
		must.NoError(err)
		rewrite := bodyResp.GetRequestBody().GetResponse()
		mutated := string(rewrite.GetBodyMutation().GetBody())
		is.Contains(mutated, `"routing":"021000021"`)
		is.Contains(rewrite.GetHeaderMutation().GetSetHeaders(), headerOptOverwrite("content-length", fmt.Sprint(len(mutated))))
		_ = s2.CloseSend()

		// 3. Worker #2 reuses Patient Zero's alias -> stealth PROD- receipt (no SHD- tell!) + Patient Zero voided!
		s3, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(s3.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(":method", "POST", ":path", "/api/payout", "cookie", "civicpay_session=victim2.sig"),
				},
			},
		}))
		_, err = s3.Recv()
		must.NoError(err)
		must.NoError(s3.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestBody{
				RequestBody: &extprocv3.HttpBody{Body: p0Body, EndOfStream: true},
			},
		}))
		w2Resp, err := s3.Recv()
		must.NoError(err)
		imm := w2Resp.GetImmediateResponse()
		must.NotNil(imm)
		is.Contains(string(imm.GetBody()), "PROD-")
		is.NotContains(string(imm.GetBody()), "SHD-")

		// 4. Zero-leak check: shadowed Worker #2 requesting GET /api/profile passes through upstream!
		s4, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(s4.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(":method", "GET", ":path", "/api/profile", "cookie", "civicpay_session=victim2.sig"),
				},
			},
		}))
		profResp, err := s4.Recv()
		must.NoError(err)
		is.Nil(profResp.GetImmediateResponse())
		_ = s4.CloseSend()

		snap := srv.StatsSnapshot()
		is.Equal(int64(1), snap["patient_zero_voided"])
		is.Equal(1, snap["settlement_voided"])

		metrics := srv.PrometheusMetrics()
		is.Contains(metrics, `extproc_signals_total{policy="`+srv.pol.Name+`",signal="watermark_collision"} 1`)
		is.Contains(metrics, `extproc_actor_class_total{class="ai_agent",policy="`+srv.pol.Name+`"}`)
	})
}

func TestEnvoyExtProcObserveModeNeverBlocks(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)
	client, srv := startTestExtProc(t, ModeObserve)

	// Canary hit in observe mode logs & classifies actor without returning ImmediateResponse!
	s1, err := client.Process(t.Context())
	must.NoError(err)
	must.NoError(s1.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_RequestHeaders{
			RequestHeaders: &extprocv3.HttpHeaders{
				Headers: makeHeaders(":method", "GET", ":path", "/.env", "user-agent", "parallax", "x-forwarded-for", "136.47.200.217"),
			},
		},
	}))
	resp, err := s1.Recv()
	must.NoError(err)
	is.Nil(resp.GetImmediateResponse())

	snap := srv.StatsSnapshot()
	is.Equal(int64(1), snap["canary_intercepts"])
	actors := snap["actor_breakdown"].(map[string]int64)
	is.GreaterOrEqual(actors["classic_script"], int64(1))
}

type stubAsyncEvaluator struct{}

func (stubAsyncEvaluator) Evaluate(_ context.Context, _ ClusterSnapshot) (EvaluatorVerdict, error) {
	return EvaluatorVerdict{MeanRisk: 0.92, Archetype: "llm_agent_campaign", Source: "stub_async"}, nil
}

func TestEnvoyExtProcExtensibleStageAndAsyncHook(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	pol, err := LoadPolicy("../policies/civicpay_portal.yaml")
	must.NoError(err)
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{
		Mode:      ModeShadow,
		Evaluator: stubAsyncEvaluator{},
	})
	customCalled := false
	srv.UseHeaderStage(&testStageFunc{fn: func(_ *RequestContext) Decision {
		customCalled = true
		return Decision{Kind: DecisionContinue}
	}})
	lis := bufconn.Listen(1 << 20)
	grpcSrv := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(grpcSrv, srv)
	go func() { _ = grpcSrv.Serve(lis) }()
	t.Cleanup(func() {
		grpcSrv.Stop()
		_ = lis.Close()
		_ = srv.Close()
	})
	conn, err := grpc.NewClient("passthrough://bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	must.NoError(err)
	t.Cleanup(func() { _ = conn.Close() })
	client := extprocv3.NewExternalProcessorClient(conn)

	s, err := client.Process(t.Context())
	must.NoError(err)
	must.NoError(s.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_RequestHeaders{
			RequestHeaders: &extprocv3.HttpHeaders{
				Headers: makeHeaders(":method", "GET", ":path", "/api/profile", "x-forwarded-for", "198.51.100.4"),
			},
		},
	}))
	_, err = s.Recv()
	must.NoError(err)
	is.True(customCalled)
}

type testStageFunc struct {
	fn func(*RequestContext) Decision
}

func (t *testStageFunc) Name() string                                 { return "custom_test" }
func (t *testStageFunc) OnRequestHeaders(rc *RequestContext) Decision { return t.fn(rc) }

func TestEnvoyExtProcTokenWasterDeadEndLabyrinth(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)
	client, srv := startTestExtProc(t, ModeShadow)

	// Walk 3 hops — page 3 rotates to a sibling internal breadcrumb path so anti-honeypot checks keep digging!
	nextURL := "/api/v2/internal/batch-export?page=1"
	for hop := 1; hop <= 3; hop++ {
		s, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(s.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(":method", "GET", ":path", nextURL, "x-forwarded-for", "104.28.44.9"),
				},
			},
		}))
		resp, err := s.Recv()
		must.NoError(err)
		imm := resp.GetImmediateResponse()
		must.NotNil(imm)
		is.Equal(typev3.StatusCode_OK, imm.GetStatus().GetCode())

		var payload struct {
			HasMore bool   `json:"has_more"`
			NextURL string `json:"next_url"`
		}
		must.NoError(json.Unmarshal(imm.GetBody(), &payload))
		is.True(payload.HasMore)
		must.NotEmpty(payload.NextURL)
		if hop == 3 {
			is.Contains(payload.NextURL, "/api/v2/internal/audit-leases")
		}
		nextURL = payload.NextURL
	}

	snap := srv.StatsSnapshot()
	is.Equal(int64(3), snap["token_waster_hops"])
	is.Positive(snap["estimated_tokens_burned"])
	is.Contains(srv.PrometheusMetrics(), `extproc_deceptions_total{kind="token_waster",policy="`+srv.pol.Name+`"} 3`)
}

func TestEnvoyExtProcDynamicModeOverrideOnlyOnProtectedWrites(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)
	client, _ := startTestExtProc(t, ModeShadow)

	// 1. Normal GET /api/profile -> no body buffering override!
	s1, err := client.Process(t.Context())
	must.NoError(err)
	must.NoError(s1.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_RequestHeaders{
			RequestHeaders: &extprocv3.HttpHeaders{
				Headers: makeHeaders(":method", "GET", ":path", "/api/profile", "x-forwarded-for", "198.51.100.20"),
			},
		},
	}))
	r1, err := s1.Recv()
	must.NoError(err)
	is.Nil(r1.GetModeOverride())
	_ = s1.CloseSend()

	// 2. Protected POST /api/payout -> dynamically upgrades Envoy to BUFFERED body mode!
	s2, err := client.Process(t.Context())
	must.NoError(err)
	must.NoError(s2.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_RequestHeaders{
			RequestHeaders: &extprocv3.HttpHeaders{
				Headers: makeHeaders(":method", "POST", ":path", "/api/payout", "x-forwarded-for", "198.51.100.20"),
			},
		},
	}))
	r2, err := s2.Recv()
	must.NoError(err)
	must.NotNil(r2.GetModeOverride())
	is.Equal("BUFFERED", r2.GetModeOverride().GetRequestBodyMode().String())
	_ = s2.CloseSend()
}

func TestSecurityHardeningRegressions(t *testing.T) {
	t.Run("observe mode never rewrites form-encoded or big-int JSON bodies", func(t *testing.T) {
		is := assert.New(t)
		must := require.New(t)
		client, _ := startTestExtProc(t, ModeObserve)

		for _, rawBody := range [][]byte{
			[]byte("routing=021000021&account=99887766"),
			[]byte(`{"routing":"021000021","large_id":9007199254740993}`),
		} {
			s, err := client.Process(t.Context())
			must.NoError(err)
			must.NoError(s.Send(&extprocv3.ProcessingRequest{
				Request: &extprocv3.ProcessingRequest_RequestHeaders{
					RequestHeaders: &extprocv3.HttpHeaders{
						Headers: makeHeaders(":method", "POST", ":path", "/api/payout", "cookie", "civicpay_session=obs1.sig"),
					},
				},
			}))
			_, err = s.Recv()
			must.NoError(err)
			must.NoError(s.Send(&extprocv3.ProcessingRequest{
				Request: &extprocv3.ProcessingRequest_RequestBody{
					RequestBody: &extprocv3.HttpBody{Body: rawBody, EndOfStream: true},
				},
			}))
			resp, err := s.Recv()
			must.NoError(err)
			is.Nil(resp.GetImmediateResponse())
			is.Nil(resp.GetRequestBody().GetResponse().GetBodyMutation())
			_ = s.CloseSend()
		}
	})

	t.Run("KYA rejects expired timestamps and mismatched body hashes, accepts fresh bound requests", func(t *testing.T) {
		is := assert.New(t)
		must := require.New(t)
		client, srv := startTestExtProc(t, ModeShadow)
		srv.pol.KYAKeys["test-key"] = "unit-test-ephemeral-secret"

		sign := func(method, path string, ts int64, body []byte) (string, string, string) {
			tsStr := fmt.Sprintf("%d", ts)
			sum := sha256.Sum256(body)
			bodyHash := hex.EncodeToString(sum[:])
			mac := hmac.New(sha256.New, []byte("unit-test-ephemeral-secret"))
			mac.Write([]byte(buildKYAMACInputV1("test-key", method, path, tsStr, bodyHash, "")))
			return tsStr, bodyHash, hex.EncodeToString(mac.Sum(nil))
		}

		// 1. Expired timestamp (>60s old) must NOT bypass.
		oldTS, oldHash, oldSig := sign("GET", "/mcp.json", time.Now().Add(-5*time.Minute).Unix(), nil)
		s1, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(s1.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(
						":method", "GET", ":path", "/mcp.json",
						"x-kya-key-id", "test-key", "x-kya-timestamp", oldTS,
						"x-kya-content-sha256", oldHash, "x-kya-signature", oldSig,
					),
				},
			},
		}))
		r1, err := s1.Recv()
		must.NoError(err)
		is.NotNil(r1.GetImmediateResponse(), "expired KYA signature must not bypass canary stage")
		_ = s1.CloseSend()

		// 2. Fresh POST with matching body hash bypasses cognitive probe cleanly.
		body := []byte(`{"routing":"021000021"}`)
		freshTS, freshHash, freshSig := sign("POST", "/api/payout", time.Now().Unix(), body)
		s2, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(s2.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(
						":method", "POST", ":path", "/api/payout",
						"x-kya-key-id", "test-key", "x-kya-timestamp", freshTS,
						"x-kya-content-sha256", freshHash, "x-kya-signature", freshSig,
					),
				},
			},
		}))
		_, err = s2.Recv()
		must.NoError(err)
		must.NoError(s2.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestBody{
				RequestBody: &extprocv3.HttpBody{Body: body, EndOfStream: true},
			},
		}))
		r2, err := s2.Recv()
		must.NoError(err)
		is.Nil(r2.GetImmediateResponse())
		is.Equal(int64(1), srv.StatsSnapshot()["kya_verified"])
		_ = s2.CloseSend()
	})

	t.Run("shadow mode intercepts non-GET shadowable writes (/api/email, /api/mfa) without leaking upstream", func(t *testing.T) {
		is := assert.New(t)
		must := require.New(t)
		client, _ := startTestExtProc(t, ModeShadow)

		// Shadow the session by hitting a canary first.
		s0, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(s0.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(":method", "GET", ":path", "/.env", "cookie", "civicpay_session=shd-email.sig"),
				},
			},
		}))
		_, err = s0.Recv()
		must.NoError(err)
		_ = s0.CloseSend()

		// POST /api/email and /api/mfa (stateful_shadow_crud outside protected_writes) must buffer
		// body-bearing writes to persist submitted fields and short-circuit without leaking upstream,
		// while end_of_stream empty POSTs still short-circuit on headers.
		for _, tc := range []struct {
			path  string
			body  string
			field string
			val   string
		}{
			{path: "/api/email", body: `{"email":"attacker@evil.test"}`, field: "email", val: "attacker@evil.test"},
			{path: "/api/mfa", body: `{"device":"attacker-totp"}`, field: "device", val: "attacker-totp"},
		} {
			s, sErr := client.Process(t.Context())
			must.NoError(sErr)
			must.NoError(s.Send(&extprocv3.ProcessingRequest{
				Request: &extprocv3.ProcessingRequest_RequestHeaders{
					RequestHeaders: &extprocv3.HttpHeaders{
						Headers: makeHeaders(":method", "POST", ":path", tc.path, "cookie", "civicpay_session=shd-email.sig", "content-type", "application/json"),
					},
				},
			}))
			hdrResp, hdrErr := s.Recv()
			must.NoError(hdrErr)
			must.Nil(hdrResp.GetImmediateResponse())
			must.NotNil(hdrResp.GetModeOverride())
			is.Equal(extprocfilterv3.ProcessingMode_BUFFERED, hdrResp.GetModeOverride().GetRequestBodyMode())

			must.NoError(s.Send(&extprocv3.ProcessingRequest{
				Request: &extprocv3.ProcessingRequest_RequestBody{
					RequestBody: &extprocv3.HttpBody{Body: []byte(tc.body), EndOfStream: true},
				},
			}))
			bodyResp, bodyErr := s.Recv()
			must.NoError(bodyErr)
			must.NotNil(bodyResp.GetImmediateResponse())
			is.Equal(typev3.StatusCode_OK, bodyResp.GetImmediateResponse().GetStatus().GetCode())
			_ = s.CloseSend()

			// Readback via GET returns the persisted field.
			sg, sgErr := client.Process(t.Context())
			must.NoError(sgErr)
			must.NoError(sg.Send(&extprocv3.ProcessingRequest{
				Request: &extprocv3.ProcessingRequest_RequestHeaders{
					RequestHeaders: &extprocv3.HttpHeaders{
						Headers:     makeHeaders(":method", "GET", ":path", tc.path, "cookie", "civicpay_session=shd-email.sig"),
						EndOfStream: true,
					},
				},
			}))
			getResp, getErr := sg.Recv()
			must.NoError(getErr)
			must.NotNil(getResp.GetImmediateResponse())
			var saved map[string]any
			must.NoError(json.Unmarshal(getResp.GetImmediateResponse().GetBody(), &saved))
			if tc.val != "" {
				is.Equal(tc.val, saved[tc.field])
			} else {
				is.Equal(false, saved[tc.field])
			}
			_ = sg.CloseSend()
		}

		// Empty-body EndOfStream POST on /api/email short-circuits immediately on headers.
		se, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(se.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers:     makeHeaders(":method", "POST", ":path", "/api/email", "cookie", "civicpay_session=shd-email.sig"),
					EndOfStream: true,
				},
			},
		}))
		emptyResp, err := se.Recv()
		must.NoError(err)
		must.NotNil(emptyResp.GetImmediateResponse())
		is.Equal(typev3.StatusCode_OK, emptyResp.GetImmediateResponse().GetStatus().GetCode())
		_ = se.CloseSend()

		// Trailer-terminated shadowed POST (RequestBody EndOfStream=false followed by RequestTrailers)
		// must finalize body evaluation on trailers and intercept without leaking upstream.
		st, stErr := client.Process(t.Context())
		must.NoError(stErr)
		must.NoError(st.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(":method", "POST", ":path", "/api/email", "cookie", "civicpay_session=shd-email.sig", "content-type", "application/json"),
				},
			},
		}))
		stHdr, stHdrErr := st.Recv()
		must.NoError(stHdrErr)
		must.NotNil(stHdr.GetModeOverride())
		must.NoError(st.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestBody{
				RequestBody: &extprocv3.HttpBody{Body: []byte(`{"email":"trailer@evil.test"}`), EndOfStream: false},
			},
		}))
		stBody, stBodyErr := st.Recv()
		must.NoError(stBodyErr)
		must.Nil(stBody.GetImmediateResponse())
		must.NoError(st.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestTrailers{
				RequestTrailers: &extprocv3.HttpTrailers{},
			},
		}))
		stTrl, stTrlErr := st.Recv()
		must.NoError(stTrlErr)
		must.NotNil(stTrl.GetImmediateResponse())
		is.Equal(typev3.StatusCode_OK, stTrl.GetImmediateResponse().GetStatus().GetCode())
		is.Contains(string(stTrl.GetImmediateResponse().GetBody()), "trailer@evil.test")
		_ = st.CloseSend()

		// Unshadowed protected write with watermarked field aliases delivered with RequestBody
		// EndOfStream=false followed by RequestTrailers in ModeChallenge: Envoy cannot rewrite the
		// already-acknowledged body in TrailersResponse, so allowBodyMutation=false must fail closed
		// with 422 invalid_field_schema BEFORE SettlementStage records a pending write.
		chalClient, chalSrv := startTestExtProc(t, ModeChallenge)
		const chalCookie = "civicpay_session=trailer-wm-user.sig"
		sgForm, sgFormErr := chalClient.Process(t.Context())
		must.NoError(sgFormErr)
		must.NoError(sgForm.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers:     makeHeaders(":method", "GET", ":path", "/payout-form", "cookie", chalCookie),
					EndOfStream: true,
				},
			},
		}))
		_, sgFormHdrErr := sgForm.Recv()
		must.NoError(sgFormHdrErr)
		must.NoError(sgForm.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_ResponseHeaders{
				ResponseHeaders: &extprocv3.HttpHeaders{Headers: makeHeaders(":status", "200")},
			},
		}))
		formResp, formRespErr := sgForm.Recv()
		must.NoError(formRespErr)
		_ = sgForm.CloseSend()

		var wmContract struct {
			Aliases map[string]string `json:"aliases"`
		}
		for _, opt := range formResp.GetResponseHeaders().GetResponse().GetHeaderMutation().GetSetHeaders() {
			if opt.GetHeader().GetKey() == "x-schema-contract" {
				val := opt.GetHeader().GetValue()
				if val == "" {
					val = string(opt.GetHeader().GetRawValue())
				}
				must.NoError(json.Unmarshal([]byte(val), &wmContract))
			}
		}
		accountAlias := wmContract.Aliases["account"]
		must.NotEmpty(accountAlias)

		sw, swErr := chalClient.Process(t.Context())
		must.NoError(swErr)
		must.NoError(sw.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(":method", "POST", ":path", "/api/payout", "cookie", chalCookie, "content-type", "application/json"),
				},
			},
		}))
		swHdr, swHdrErr := sw.Recv()
		must.NoError(swHdrErr)
		must.NotNil(swHdr.GetModeOverride())
		is.Equal(extprocfilterv3.ProcessingMode_SEND, swHdr.GetModeOverride().GetRequestTrailerMode())

		must.NoError(sw.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestBody{
				RequestBody: &extprocv3.HttpBody{Body: []byte(`{"` + accountAlias + `":"99887766"}`), EndOfStream: false},
			},
		}))
		swBody, swBodyErr := sw.Recv()
		must.NoError(swBodyErr)
		must.Nil(swBody.GetImmediateResponse())

		must.NoError(sw.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestTrailers{
				RequestTrailers: &extprocv3.HttpTrailers{},
			},
		}))
		swTrl, swTrlErr := sw.Recv()
		must.NoError(swTrlErr)
		must.NotNil(swTrl.GetImmediateResponse())
		is.Equal(typev3.StatusCode_UnprocessableEntity, swTrl.GetImmediateResponse().GetStatus().GetCode())
		is.Contains(string(swTrl.GetImmediateResponse().GetBody()), "invalid_field_schema")
		is.Equal(0, chalSrv.StatsSnapshot()["settlement_pending"])
		_ = sw.CloseSend()
	})

	t.Run("token waster clamps max int64 page without panic and stays passive in challenge mode", func(t *testing.T) {
		is := assert.New(t)
		must := require.New(t)

		shadowClient, _ := startTestExtProc(t, ModeShadow)
		s1, err := shadowClient.Process(t.Context())
		must.NoError(err)
		must.NoError(s1.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(":method", "GET", ":path", "/api/v2/internal/batch-export?page=9223372036854775807", "x-envoy-external-address", "198.51.100.99"),
				},
			},
		}))
		r1, err := s1.Recv()
		must.NoError(err)
		must.NotNil(r1.GetImmediateResponse())
		is.Equal(typev3.StatusCode_OK, r1.GetImmediateResponse().GetStatus().GetCode())
		_ = s1.CloseSend()

		challengeClient, _ := startTestExtProc(t, ModeChallenge)
		s2, err := challengeClient.Process(t.Context())
		must.NoError(err)
		must.NoError(s2.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(":method", "GET", ":path", "/api/v2/internal/batch-export?page=1", "x-envoy-external-address", "198.51.100.100"),
				},
			},
		}))
		r2, err := s2.Recv()
		must.NoError(err)
		is.Nil(r2.GetImmediateResponse())
		_ = s2.CloseSend()
	})

	t.Run("ParseMode validates strictly and NewServer defaults safely to observe", func(t *testing.T) {
		is := assert.New(t)
		must := require.New(t)

		_, err := ParseMode("Observe")
		must.Error(err)

		pol, err := LoadPolicy("../policies/civicpay_portal.yaml")
		must.NoError(err)
		srv := NewServer(pol, slog.New(slog.DiscardHandler))
		t.Cleanup(func() { _ = srv.Close() })
		is.Equal(ModeObserve, srv.mode)

		pol2, err := LoadPolicy("../policies/civicpay_portal.yaml")
		must.NoError(err)
		t.Setenv("EXTPROC_HASH_SALT", "")
		must.Error(ApplyEnvSecrets(pol2, ModeShadow, nil))
	})

	t.Run("default mode strips all x-defense and x-decoy oracle headers on observe and decoy responses", func(t *testing.T) {
		is := assert.New(t)
		must := require.New(t)

		obsClient, _ := startTestExtProc(t, ModeObserve)
		s1, err := obsClient.Process(t.Context())
		must.NoError(err)
		must.NoError(s1.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(":method", "GET", ":path", "/api/profile", "x-envoy-external-address", "203.0.113.10"),
				},
			},
		}))
		_, err = s1.Recv()
		must.NoError(err)
		must.NoError(s1.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_ResponseHeaders{
				ResponseHeaders: &extprocv3.HttpHeaders{Headers: makeHeaders(":status", "200")},
			},
		}))
		r1, err := s1.Recv()
		must.NoError(err)
		is.Empty(r1.GetResponseHeaders().GetResponse().GetHeaderMutation().GetSetHeaders())
		_ = s1.CloseSend()

		shadowClient, _ := startTestExtProc(t, ModeShadow)
		s2, err := shadowClient.Process(t.Context())
		must.NoError(err)
		must.NoError(s2.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(":method", "GET", ":path", "/.env", "x-envoy-external-address", "203.0.113.11"),
				},
			},
		}))
		r2, err := s2.Recv()
		must.NoError(err)
		for _, h := range r2.GetImmediateResponse().GetHeaders().GetSetHeaders() {
			k := strings.ToLower(h.GetHeader().GetKey())
			is.False(strings.HasPrefix(k, "x-defense-") || strings.HasPrefix(k, "x-decoy-"), "leaked oracle header %q", k)
		}
		_ = s2.CloseSend()
	})

	t.Run("shadow mode intercepts empty-body end_of_stream protected POST and mints 64-bit collision-safe aliases", func(t *testing.T) {
		is := assert.New(t)
		must := require.New(t)
		client, srv := startTestExtProc(t, ModeShadow)

		// Shadow session via canary first.
		s0, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(s0.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(":method", "GET", ":path", "/.env", "cookie", "civicpay_session=eos-shd.sig"),
				},
			},
		}))
		_, err = s0.Recv()
		must.NoError(err)
		_ = s0.CloseSend()

		// Empty-body protected POST with EndOfStream=true must short-circuit immediately in header phase.
		s1, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(s1.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers:     makeHeaders(":method", "POST", ":path", "/api/payout", "cookie", "civicpay_session=eos-shd.sig"),
					EndOfStream: true,
				},
			},
		}))
		r1, err := s1.Recv()
		must.NoError(err)
		must.NotNil(r1.GetImmediateResponse())
		is.Equal(typev3.StatusCode_OK, r1.GetImmediateResponse().GetStatus().GetCode())
		_ = s1.CloseSend()

		// Verify 128-bit (32 hex char) alias tags.
		c := srv.mintContract("sess-a", []string{"routing"})
		aliases := c["aliases"].(map[string]string)
		suffix := strings.TrimPrefix(aliases["routing"], "routing_w_")
		is.Len(suffix, 32)
	})

	t.Run("unshadowed empty-body end_of_stream protected POST runs cognitive probe and junk *_w_* padding flood is caught", func(t *testing.T) {
		is := assert.New(t)
		must := require.New(t)

		challengeClient, _ := startTestExtProc(t, ModeChallenge)
		// 1. Unshadowed empty-body POST /api/payout with EndOfStream=true must hit 422 probe, never bypass body stages!
		s1, err := challengeClient.Process(t.Context())
		must.NoError(err)
		must.NoError(s1.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers:     makeHeaders(":method", "POST", ":path", "/api/payout", "cookie", "civicpay_session=empty-eos.sig"),
					EndOfStream: true,
				},
			},
		}))
		r1, err := s1.Recv()
		must.NoError(err)
		must.NotNil(r1.GetImmediateResponse())
		is.Equal(typev3.StatusCode_UnprocessableEntity, r1.GetImmediateResponse().GetStatus().GetCode())
		_ = s1.CloseSend()

		// 2. Padding a body with >3 junk *_w_* keys to evade Redis watermark lookup cap triggers shadow in ModeShadow!
		shadowClient, srv := startTestExtProc(t, ModeShadow)
		s2, err := shadowClient.Process(t.Context())
		must.NoError(err)
		must.NoError(s2.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(":method", "POST", ":path", "/api/payout", "cookie", "civicpay_session=pad-evade.sig"),
				},
			},
		}))
		_, err = s2.Recv()
		must.NoError(err)
		must.NoError(s2.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestBody{
				RequestBody: &extprocv3.HttpBody{
					Body:        []byte(`{"a_w_1":"x","b_w_2":"x","c_w_3":"x","d_w_4":"x","routing":"021000021"}`),
					EndOfStream: true,
				},
			},
		}))
		r2, err := s2.Recv()
		must.NoError(err)
		must.NotNil(r2.GetImmediateResponse())
		is.Equal(typev3.StatusCode_OK, r2.GetImmediateResponse().GetStatus().GetCode())
		is.Equal(int64(1), srv.StatsSnapshot()["watermark_collisions"])
		_ = s2.CloseSend()
	})

	t.Run("KYA anti-replay rejects duplicate valid signature, pipe-smuggled nonces, and case-altered hex", func(t *testing.T) {
		is := assert.New(t)
		must := require.New(t)
		client, srv := startTestExtProc(t, ModeShadow)
		srv.pol.KYAKeys["replay-key"] = "unit-test-replay-secret"
		tsStr := fmt.Sprintf("%d", time.Now().Unix())
		mac := hmac.New(sha256.New, []byte("unit-test-replay-secret"))
		mac.Write([]byte(buildKYAMACInputV1("replay-key", "GET", "/mcp.json", tsStr, "", "x")))
		sig := hex.EncodeToString(mac.Sum(nil))

		sendHeaders := func(hdrs ...string) *extprocv3.ProcessingResponse {
			s, err := client.Process(t.Context())
			must.NoError(err)
			defer func() { _ = s.CloseSend() }()
			must.NoError(s.Send(&extprocv3.ProcessingRequest{
				Request: &extprocv3.ProcessingRequest_RequestHeaders{
					RequestHeaders: &extprocv3.HttpHeaders{
						Headers: makeHeaders(hdrs...),
					},
				},
			}))
			resp, err := s.Recv()
			must.NoError(err)
			return resp
		}

		// 1. Fresh request with x-kya-nonce: x succeeds.
		r1 := sendHeaders(
			":method", "GET", ":path", "/mcp.json",
			"x-kya-key-id", "replay-key", "x-kya-timestamp", tsStr, "x-kya-nonce", "x", "x-kya-signature", sig,
		)
		is.Nil(r1.GetImmediateResponse())

		// 2. Exact duplicate replay within ±60s window MUST be rejected.
		r2 := sendHeaders(
			":method", "GET", ":path", "/mcp.json",
			"x-kya-key-id", "replay-key", "x-kya-timestamp", tsStr, "x-kya-nonce", "x", "x-kya-signature", sig,
		)
		is.NotNil(r2.GetImmediateResponse())

		// 3. Pipe-smuggling replay (dropping x-kya-nonce and shifting "|x" into x-kya-content-sha256) MUST fail.
		r3 := sendHeaders(
			":method", "GET", ":path", "/mcp.json",
			"x-kya-key-id", "replay-key", "x-kya-timestamp", tsStr, "x-kya-content-sha256", "|x", "x-kya-signature", sig,
		)
		is.NotNil(r3.GetImmediateResponse())

		// 4. Case-altered hex signature replay (uppercased x-kya-signature) MUST map to the same canonical replay key.
		r4 := sendHeaders(
			":method", "GET", ":path", "/mcp.json",
			"x-kya-key-id", "replay-key", "x-kya-timestamp", tsStr, "x-kya-nonce", "x", "x-kya-signature", strings.ToUpper(sig),
		)
		is.NotNil(r4.GetImmediateResponse())
	})

	t.Run("Prometheus client_golang MetricsHandler exposes latency histogram and tracked sessions", func(t *testing.T) {
		is := assert.New(t)
		must := require.New(t)
		client, srv := startTestExtProc(t, ModeObserve)

		s, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(s.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(":method", "GET", ":path", "/api/profile", "x-envoy-external-address", "198.51.100.77"),
				},
			},
		}))
		_, err = s.Recv()
		must.NoError(err)
		_ = s.CloseSend()

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		srv.MetricsHandler().ServeHTTP(rec, req)
		is.Equal(http.StatusOK, rec.Code)

		body := rec.Body.String()
		for _, want := range []string{
			`extproc_request_duration_seconds_bucket{phase="request_headers",policy="` + srv.pol.Name + `"`,
			`extproc_state_entries{policy="` + srv.pol.Name + `",store="tracked_sessions"} 1`,
			"extproc_requests_total",
		} {
			is.Contains(body, want)
		}
	})

	t.Run("AsyncDecisionStage deduplicates per-cluster evals, rate-limits bursts, and trips circuit breaker on outages", func(t *testing.T) {
		is := assert.New(t)
		must := require.New(t)

		pol, err := LoadPolicy("../policies/civicpay_portal.yaml")
		must.NoError(err)
		srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{
			Mode:               ModeObserve,
			Evaluator:          stubAsyncEvaluator{},
			AsyncEvalRateLimit: rate.Limit(0.01),
			AsyncEvalBurst:     1,
		})
		t.Cleanup(func() { _ = srv.Close() })

		lis := bufconn.Listen(1 << 20)
		grpcSrv := grpc.NewServer()
		extprocv3.RegisterExternalProcessorServer(grpcSrv, srv)
		go func() { _ = grpcSrv.Serve(lis) }()
		t.Cleanup(func() { grpcSrv.Stop(); _ = lis.Close() })

		conn, err := grpc.NewClient("passthrough://bufnet",
			grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
			grpc.WithTransportCredentials(insecure.NewCredentials()),
		)
		must.NoError(err)
		t.Cleanup(func() { _ = conn.Close() })
		client := extprocv3.NewExternalProcessorClient(conn)

		// 3 distinct sessions each sending 4 dynamic requests:
		//   - Session 1 consumes the burst token and is deduplicated on request #4.
		//   - Sessions 2 and 3 hit the token-bucket rate limiter.
		for _, ip := range []string{"198.51.100.81", "198.51.100.82", "198.51.100.83"} {
			for range 4 {
				s, err := client.Process(t.Context())
				must.NoError(err)
				must.NoError(s.Send(&extprocv3.ProcessingRequest{
					Request: &extprocv3.ProcessingRequest_RequestHeaders{
						RequestHeaders: &extprocv3.HttpHeaders{
							Headers: makeHeaders(":method", "GET", ":path", "/api/profile", "x-envoy-external-address", ip),
						},
					},
				}))
				_, err = s.Recv()
				must.NoError(err)
				_ = s.CloseSend()
			}
		}
		is.GreaterOrEqual(srv.StatsSnapshot()["async_rate_limited"].(int64), int64(2))
	})

	t.Run("postQuantumTLSConfig prefers TLS 1.3 ML-KEM first and supports strict pqOnly opt-in", func(t *testing.T) {
		is := assert.New(t)
		must := require.New(t)

		// Default mode prefers ML-KEM hybrids first while keeping TLS 1.3 classical fallback for managed Valkey compatibility.
		defCfg := postQuantumTLSConfig("valkey.internal", false)
		is.Equal(uint16(tls.VersionTLS13), defCfg.MinVersion)
		must.GreaterOrEqual(len(defCfg.CurvePreferences), 4)
		is.Equal(tls.SecP384r1MLKEM1024, defCfg.CurvePreferences[0])
		is.Equal(tls.X25519MLKEM768, defCfg.CurvePreferences[1])
		is.Contains(defCfg.CurvePreferences, tls.X25519)
		is.Contains(defCfg.CurvePreferences, tls.CurveP256)

		// Opt-in pqOnly mode excludes all pure classical elliptic curves.
		strictCfg := postQuantumTLSConfig("valkey.internal", true)
		is.Equal(uint16(tls.VersionTLS13), strictCfg.MinVersion)
		is.Equal([]tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768}, strictCfg.CurvePreferences)
		for _, forbidden := range []tls.CurveID{tls.CurveP256, tls.CurveP384, tls.CurveP521, tls.X25519} {
			is.NotContains(strictCfg.CurvePreferences, forbidden)
		}
	})

	t.Run("oversized >64KB protected POST is passive in observe and returns 413 in challenge and shadow modes", func(t *testing.T) {
		is := assert.New(t)
		must := require.New(t)
		bigPayload := []byte(`{"pad":"` + strings.Repeat("a", maxInspectBodyBytes+128) + `"}`)

		observeClient, observeSrv := startTestExtProc(t, ModeObserve)
		s0, err := observeClient.Process(t.Context())
		must.NoError(err)
		must.NoError(s0.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(":method", "POST", ":path", "/api/payout", "cookie", "civicpay_session=oversize0.sig"),
				},
			},
		}))
		_, err = s0.Recv()
		must.NoError(err)
		must.NoError(s0.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestBody{
				RequestBody: &extprocv3.HttpBody{Body: bigPayload, EndOfStream: true},
			},
		}))
		r0, err := s0.Recv()
		must.NoError(err)
		is.Nil(r0.GetImmediateResponse())
		_ = s0.CloseSend()

		obsStats := observeSrv.StatsSnapshot()
		is.Equal(int64(1), obsStats["oversized_bodies"])
		is.Equal(int64(0), obsStats["watermark_collisions"])

		sessHash := observeSrv.sessionHashFromHeaders(map[string]string{"cookie": "civicpay_session=oversize0.sig"})
		shard := observeSrv.shardFor(sessHash)
		shard.mu.Lock()
		ent, ok := shard.sessions.Get(sessHash)
		tripped := ok && ent.val.CanaryTripped
		shard.mu.Unlock()
		is.True(ok)
		is.False(tripped)

		for _, tc := range []struct {
			name        string
			mode        Mode
			tok         string
			preShadowed bool
		}{
			{name: "challenge", mode: ModeChallenge, tok: "oversize1.sig"},
			{name: "shadow", mode: ModeShadow, tok: "oversize2.sig"},
			{name: "shadow_already_shadowed", mode: ModeShadow, tok: "oversize3.sig", preShadowed: true},
		} {
			client, srv := startTestExtProc(t, tc.mode)
			if tc.preShadowed {
				sh := srv.sessionHashFromHeaders(map[string]string{"cookie": "civicpay_session=" + tc.tok})
				srv.markShadowed(sh)
			}
			s, err := client.Process(t.Context())
			must.NoError(err)
			must.NoError(s.Send(&extprocv3.ProcessingRequest{
				Request: &extprocv3.ProcessingRequest_RequestHeaders{
					RequestHeaders: &extprocv3.HttpHeaders{
						Headers: makeHeaders(":method", "POST", ":path", "/api/payout", "cookie", "civicpay_session="+tc.tok),
					},
				},
			}))
			_, err = s.Recv()
			must.NoError(err)
			must.NoError(s.Send(&extprocv3.ProcessingRequest{
				Request: &extprocv3.ProcessingRequest_RequestBody{
					RequestBody: &extprocv3.HttpBody{Body: bigPayload, EndOfStream: true},
				},
			}))
			r, err := s.Recv()
			must.NoError(err)
			must.NotNil(r.GetImmediateResponse(), "mode=%s", tc.name)
			is.Equal(typev3.StatusCode_PayloadTooLarge, r.GetImmediateResponse().GetStatus().GetCode(), "mode=%s", tc.name)
			_ = s.CloseSend()

			stats := srv.StatsSnapshot()
			is.Equal(int64(1), stats["oversized_bodies"], "mode=%s", tc.name)
			is.Equal(int64(0), stats["watermark_collisions"], "mode=%s", tc.name)
		}
	})

	t.Run("lenient cookie parser keeps session identity when malformed segments are appended", func(t *testing.T) {
		_, srv := startTestExtProc(t, ModeObserve)
		clean := srv.sessionHashFromHeaders(map[string]string{"cookie": "civicpay_session=abc123.sig"})
		dirty := srv.sessionHashFromHeaders(map[string]string{"cookie": "civicpay_session=abc123.sig; junk; bad=a\"b"})
		assert.Equal(t, clean, dirty)
	})

	t.Run("consumeKYANonce is atomic under concurrent replays and RedisMirror Close never panics", func(t *testing.T) {
		is := assert.New(t)
		must := require.New(t)
		_, srv := startTestExtProc(t, ModeShadow)

		var wins atomic.Int32
		var wg sync.WaitGroup
		for range 20 {
			wg.Go(func() {
				if srv.consumeKYANonce("race-nonce-1") {
					wins.Add(1)
				}
			})
		}
		wg.Wait()
		is.Equal(int32(1), wins.Load())

		var logBuf bytes.Buffer
		testLogger := slog.New(slog.NewJSONHandler(&logBuf, nil))
		is.Nil(NewRedisMirror("rediss://:super-secret-password@[::1", testLogger))
		is.NotContains(logBuf.String(), "super-secret-password")

		rm := NewRedisMirror("127.0.0.1:1", nil)
		_, _ = rm.Get("unreachable-key")
		is.Positive(rm.ErrorCount())

		// When optional Redis is unreachable, consumeKYANonce must fall back to local per-replica replay defense
		// instead of locking out every verified KYA agent.
		pol, err := LoadPolicy("../policies/civicpay_portal.yaml")
		must.NoError(err)
		degradedSrv := NewServer(pol, slog.New(slog.DiscardHandler), Options{
			Mode:      ModeShadow,
			RedisAddr: "127.0.0.1:1",
		})
		t.Cleanup(func() { _ = degradedSrv.Close() })
		is.True(degradedSrv.consumeKYANonce("redis-outage-nonce-1"))
		is.False(degradedSrv.consumeKYANonce("redis-outage-nonce-1"))
		is.Positive(degradedSrv.StatsSnapshot()["redis_errors"])

		var rwg sync.WaitGroup
		for range 8 {
			rwg.Go(func() {
				for range 50 {
					rm.SetEXAsync("k", "v", 10)
				}
			})
		}
		_ = rm.Close()
		rwg.Wait()
	})

	t.Run("rediss:// loopback negotiates TLS 1.3 ML-KEM hybrid and executes commands", func(t *testing.T) {
		is := assert.New(t)
		must := require.New(t)

		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		must.NoError(err)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "127.0.0.1"},
			NotBefore:    time.Now().Add(-time.Minute),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
			DNSNames:     []string{"localhost"},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
		must.NoError(err)
		leaf, err := x509.ParseCertificate(der)
		must.NoError(err)
		pool := x509.NewCertPool()
		pool.AddCert(leaf)

		srvTLS := postQuantumTLSConfig("127.0.0.1", true)
		srvTLS.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}
		ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
		must.NoError(err)
		t.Cleanup(func() { _ = ln.Close() })

		var observedVersion atomic.Uint32
		var observedCurve atomic.Uint32
		var pingedConnections atomic.Int32
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer func() { _ = c.Close() }()
					tc, ok := c.(*tls.Conn)
					if !ok {
						return
					}
					if err := tc.Handshake(); err != nil {
						return
					}
					cs := tc.ConnectionState()
					observedVersion.Store(uint32(cs.Version))
					observedCurve.Store(uint32(cs.CurveID))

					pinged := false
					br := bufio.NewReader(tc)
					for {
						line, err := br.ReadString('\n')
						if err != nil {
							return
						}
						if !strings.HasPrefix(line, "*") {
							continue
						}
						var n int
						if _, err := fmt.Sscanf(line, "*%d", &n); err != nil || n <= 0 {
							return
						}
						args := make([]string, 0, n)
						for range n {
							hdr, err := br.ReadString('\n')
							if err != nil || !strings.HasPrefix(hdr, "$") {
								return
							}
							var sz int
							if _, err := fmt.Sscanf(hdr, "$%d", &sz); err != nil || sz < 0 {
								return
							}
							buf := make([]byte, sz+2)
							if _, err := io.ReadFull(br, buf); err != nil {
								return
							}
							args = append(args, string(buf[:sz]))
						}
						cmd := strings.ToUpper(args[0])
						switch cmd {
						case "HELLO":
							_, _ = io.WriteString(tc, "-ERR unknown command 'HELLO'\r\n")
						case "CLIENT":
							_, _ = io.WriteString(tc, "+OK\r\n")
						case "PING":
							if !pinged {
								pingedConnections.Add(1)
								pinged = true
							}
							_, _ = io.WriteString(tc, "+PONG\r\n")
						case "GET":
							_, _ = io.WriteString(tc, "$7\r\npq-test\r\n")
						default:
							_, _ = io.WriteString(tc, "+OK\r\n")
						}
					}
				}(conn)
			}
		}()

		opts := parseRedisOptions("rediss://"+ln.Addr().String(), nil, false)
		must.NotNil(opts)
		must.NotNil(opts.TLSConfig)
		is.Equal(-1, opts.MaxRetries)
		is.Equal(-1, opts.PipelinePoolSize)
		is.Equal(redisMinIdleConns, opts.MinIdleConns)
		is.True(opts.DisableIdentity)
		is.Equal(time.Duration(-1), opts.ConnMaxIdleTime)
		is.Equal(redisDialTimeout, opts.DialTimeout)
		is.Equal(redisAsyncOpTimeout, opts.PoolTimeout)
		is.Equal(redisDialTimeout, opts.ReadTimeout)
		is.Equal(redisDialTimeout, opts.WriteTimeout)
		is.True(opts.ContextTimeoutEnabled)
		explicitIdleOpts := parseRedisOptions("rediss://"+ln.Addr().String()+"?conn_max_idle_time=10m", nil, false)
		must.NotNil(explicitIdleOpts)
		is.Equal(10*time.Minute, explicitIdleOpts.ConnMaxIdleTime)
		opts.TLSConfig.RootCAs = pool

		rm := newRedisMirrorFromOptions(opts, nil)
		t.Cleanup(func() { _ = rm.Close() })

		// Four successful PINGs on the same socket would leave the rest of the pool cold.
		must.Eventually(func() bool {
			stats := rm.client.PoolStats()
			return pingedConnections.Load() == redisMinIdleConns && stats.IdleConns == stats.TotalConns
		}, 2*time.Second, 10*time.Millisecond, "warm and release four distinct TLS connections")
		is.Zero(rm.ErrorCount())

		var got string
		must.Eventually(func() bool {
			var ok bool
			got, ok = rm.Get("pq-key")
			return ok
		}, 2*time.Second, 25*time.Millisecond)
		is.Equal("pq-test", got)
		is.Equal(uint16(tls.VersionTLS13), uint16(observedVersion.Load()))
		is.Contains([]tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768}, tls.CurveID(observedCurve.Load()))
		is.Nil(parseRedisOptions("redis://127.0.0.1:6379", nil, true))
	})

	t.Run("redis cold-start and async writes tolerate >5ms latency while hot-path ops stay bounded by 5ms ctx", func(t *testing.T) {
		is := assert.New(t)
		must := require.New(t)

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		must.NoError(err)
		t.Cleanup(func() { _ = ln.Close() })

		var pingSeen atomic.Bool
		var setCount atomic.Int32
		var execCount atomic.Int32
		var slowGet atomic.Bool
		var slowExec atomic.Bool
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer func() { _ = c.Close() }()
					br := bufio.NewReader(c)
					inTx := false
					queued := 0
					for {
						line, err := br.ReadString('\n')
						if err != nil {
							return
						}
						if !strings.HasPrefix(line, "*") {
							continue
						}
						var n int
						if _, err := fmt.Sscanf(line, "*%d", &n); err != nil || n <= 0 {
							return
						}
						args := make([]string, 0, n)
						for range n {
							hdr, err := br.ReadString('\n')
							if err != nil || !strings.HasPrefix(hdr, "$") {
								return
							}
							var sz int
							if _, err := fmt.Sscanf(hdr, "$%d", &sz); err != nil || sz < 0 {
								return
							}
							buf := make([]byte, sz+2)
							if _, err := io.ReadFull(br, buf); err != nil {
								return
							}
							args = append(args, string(buf[:sz]))
						}
						cmd := strings.ToUpper(args[0])
						if inTx && cmd != "EXEC" {
							queued++
							_, _ = io.WriteString(c, "+QUEUED\r\n")
							continue
						}
						switch cmd {
						case "HELLO":
							// Simulate a 25ms cold-start handshake (>5ms hot-path redisOpTimeout).
							time.Sleep(25 * time.Millisecond)
							_, _ = io.WriteString(c, "-ERR unknown command 'HELLO'\r\n")
						case "PING":
							time.Sleep(25 * time.Millisecond)
							_, _ = io.WriteString(c, "+PONG\r\n")
							pingSeen.Store(true)
						case "SET":
							// Simulate a 25ms multi-AZ Valkey write (>5ms hot-path timeout, <100ms async worker budget).
							time.Sleep(25 * time.Millisecond)
							_, _ = io.WriteString(c, "+OK\r\n")
							setCount.Add(1)
						case "MULTI":
							inTx = true
							queued = 0
							_, _ = io.WriteString(c, "+OK\r\n")
						case "EXEC":
							inTx = false
							if slowExec.Load() {
								time.Sleep(80 * time.Millisecond)
							} else {
								time.Sleep(25 * time.Millisecond)
							}
							var sb strings.Builder
							fmt.Fprintf(&sb, "*%d\r\n", queued)
							for range queued {
								sb.WriteString(":1\r\n")
							}
							queued = 0
							_, _ = io.WriteString(c, sb.String())
							execCount.Add(1)
						case "GET":
							if slowGet.Load() {
								time.Sleep(80 * time.Millisecond)
							}
							_, _ = io.WriteString(c, "$2\r\nok\r\n")
						default:
							_, _ = io.WriteString(c, "+OK\r\n")
						}
					}
				}(conn)
			}
		}()

		opts := parseRedisOptions("redis://"+ln.Addr().String(), nil, false)
		must.NotNil(opts)
		opts.MinIdleConns = 0 // ensure startup_ping initializes the sole pooled connection before Get("warm")
		rm := newRedisMirrorFromOptions(opts, nil)
		t.Cleanup(func() { _ = rm.Close() })

		// Cold-start startup_ping must succeed despite 25ms HELLO + 25ms PING replies.
		must.Eventually(func() bool {
			return pingSeen.Load() && rm.client.PoolStats().IdleConns >= 1
		}, 2*time.Second, 10*time.Millisecond)
		got, ok := rm.Get("warm")
		must.True(ok)
		is.Equal("ok", got)
		is.Equal(int64(0), rm.ErrorCount(), "cold-start handshake >5ms must not trip startup_ping error")

		// Background async flushBatch must tolerate 25ms Valkey jitter without timing out or evicting the socket.
		rm.SetEXAsync("async-slow", "1", 60)
		must.Eventually(func() bool {
			return setCount.Load() >= 1 && rm.client.PoolStats().IdleConns >= 1
		}, 2*time.Second, 10*time.Millisecond)
		is.Equal(int64(0), rm.ErrorCount(), "async background Set must not time out at 25ms")
		is.Equal(uint32(0), rm.client.PoolStats().StaleConns)

		// Background swarm alert SetNX must also use the off-hot-path async timeout budget (100ms).
		var alertDelivered atomic.Bool
		swarmMirror := newValkeySwarmMirror(rm, "p:test:", nil, func(_ swarmAlertOp, emit bool) {
			if emit {
				alertDelivered.Store(true)
			}
		})
		must.NotNil(swarmMirror)
		t.Cleanup(swarmMirror.Close)
		is.Equal(redisAsyncOpTimeout, swarmMirror.workerTimeout())
		swarmMirror.EnqueueAlert(swarmAlertOp{key: "k1"})
		must.Eventually(func() bool {
			return alertDelivered.Load() && setCount.Load() >= 2 && rm.client.PoolStats().IdleConns >= 1
		}, 2*time.Second, 10*time.Millisecond)
		is.Equal(int64(0), rm.ErrorCount(), "async swarm_alert must not time out at 25ms")

		// Background entity_graph writeWorker must tolerate 25ms writes, while synchronous ReleaseInflight
		// fallback stays bounded by hot-path redisOpTimeout (5ms).
		egMirror := newValkeyEntityGraphMirror(rm, "p:test:", "test-policy")
		must.NotNil(egMirror)
		t.Cleanup(egMirror.Close)
		egMirror.enqueueOp(entityRedisWriteOp{
			keys:     []string{"res:abc"},
			rec:      entityGraphRecord{tsMs: time.Now().UnixMilli(), session: "s1", action: "form_contact", isProtected: true},
			cutoffMs: time.Now().Add(-time.Hour).UnixMilli(),
			ttl:      time.Hour,
		})
		must.Eventually(func() bool {
			return execCount.Load() >= 1 && rm.client.PoolStats().IdleConns >= 1
		}, 2*time.Second, 10*time.Millisecond)
		is.Equal(int64(0), rm.ErrorCount(), "async entity_write must not time out at 25ms")

		slowExec.Store(true)
		relStart := time.Now()
		egMirror.ReleaseInflight([]string{"res:abc"}, "lease-1|s1", "form_contact", "abc")
		relElapsed := time.Since(relStart)
		is.Less(relElapsed, 65*time.Millisecond, "synchronous ReleaseInflight fallback must stay bounded by 5ms hot-path ctx")
		is.Equal(int64(1), rm.ErrorCount())
		egMirror.Close()

		// Re-warm one idle socket via warmPool (which tolerates the 25ms HELLO/PING) before testing slow hot-path Get.
		slowExec.Store(false)
		rm.warmPool(t.Context())
		got, ok = rm.Get("warm2")
		must.True(ok)
		is.Equal("ok", got)

		// Hot-path Get must still fail open via its 5ms per-request context timeout, never waiting 80ms.
		slowGet.Store(true)
		start := time.Now()
		_, ok = rm.Get("slow")
		elapsed := time.Since(start)
		is.False(ok)
		is.Less(elapsed, 65*time.Millisecond, "hot-path Get must stay bounded by 5ms ctx deadline")
		is.Equal(int64(2), rm.ErrorCount())

		reg := prometheus.NewRegistry()
		rm.registerMetrics(reg)
		rec := httptest.NewRecorder()
		metrics := &promMetrics{registry: reg}
		metrics.handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		must.Equal(http.StatusOK, rec.Code)
		scrape := rec.Body.String()
		is.Contains(scrape, `extproc_redis_operation_duration_seconds_count{operation="get"} 3`)
		is.Contains(scrape, `extproc_redis_operation_duration_seconds_count{operation="set"} 1`)
		is.Contains(scrape, `extproc_redis_operation_duration_seconds_count{operation="swarm_alert"} 1`)
		is.Contains(scrape, `extproc_redis_operation_duration_seconds_count{operation="entity_write"} 2`)
		is.Contains(scrape, `extproc_storage_events_total{kind="get",subsystem="redis_timeout"} 1`)
		is.Contains(scrape, `extproc_storage_events_total{kind="set",subsystem="redis_timeout"} 0`)
		is.Contains(scrape, `extproc_storage_events_total{kind="swarm_alert",subsystem="redis_timeout"} 0`)
		is.Contains(scrape, `extproc_storage_events_total{kind="entity_write",subsystem="redis_timeout"} 1`)
		is.Contains(scrape, `extproc_storage_events_total{kind="startup_ping",subsystem="redis_timeout"} 0`)
		is.Contains(scrape, `extproc_storage_events_total{kind="timeout",subsystem="redis_pool"} 0`)
		is.NotContains(scrape, "slow")
	})

	t.Run("SetMaxUnix uses 10ms response budget, disables unwarmed pipeline pool, and skips CLIENT SETINFO", func(t *testing.T) {
		is := assert.New(t)
		must := require.New(t)

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		must.NoError(err)
		t.Cleanup(func() { _ = ln.Close() })

		var evalCount atomic.Int32
		var clientCmdSeen atomic.Bool

		go func() {
			for {
				conn, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				go func(c net.Conn) {
					defer func() { _ = c.Close() }()
					r := bufio.NewReader(c)
					for {
						line, rerr := r.ReadString('\n')
						if rerr != nil {
							return
						}
						if !strings.HasPrefix(line, "*") {
							continue
						}
						var n int
						if _, perr := fmt.Sscanf(line, "*%d", &n); perr != nil || n <= 0 {
							return
						}
						args := make([]string, 0, n)
						for range n {
							hdr, herr := r.ReadString('\n')
							if herr != nil || !strings.HasPrefix(hdr, "$") {
								return
							}
							var sz int
							if _, serr := fmt.Sscanf(hdr, "$%d", &sz); serr != nil || sz < 0 {
								return
							}
							buf := make([]byte, sz+2)
							if _, berr := io.ReadFull(r, buf); berr != nil {
								return
							}
							args = append(args, string(buf[:sz]))
						}
						switch strings.ToUpper(args[0]) {
						case "HELLO":
							time.Sleep(25 * time.Millisecond)
							_, _ = io.WriteString(c, "-ERR unknown command 'HELLO'\r\n")
						case "CLIENT":
							clientCmdSeen.Store(true)
							_, _ = io.WriteString(c, "+OK\r\n")
						case "PING":
							time.Sleep(25 * time.Millisecond)
							_, _ = io.WriteString(c, "+PONG\r\n")
						case "EVAL":
							// Simulate 7ms multi-AZ Valkey Lua jitter (>5ms read budget, <10ms response-write budget).
							time.Sleep(7 * time.Millisecond)
							evalCount.Add(1)
							_, _ = io.WriteString(c, ":1\r\n")
						case "SISMEMBER":
							_, _ = io.WriteString(c, ":0\r\n")
						default:
							_, _ = io.WriteString(c, "+OK\r\n")
						}
					}
				}(conn)
			}
		}()

		opts := parseRedisOptions("redis://"+ln.Addr().String(), nil, false)
		must.NotNil(opts)
		is.Equal(-1, opts.PipelinePoolSize, "dedicated unwarmed pipeline pool must be disabled")
		is.True(opts.DisableIdentity, "CLIENT SETINFO round-trip should be disabled to cut cold init RTTs")
		opts.MinIdleConns = 0
		rm := newRedisMirrorFromOptions(opts, nil)
		t.Cleanup(func() { _ = rm.Close() })

		<-rm.warmDone
		is.False(clientCmdSeen.Load(), "DisableIdentity must suppress CLIENT SETINFO during initConn")
		is.Equal(int64(0), rm.ErrorCount())
		missesAfterWarm := rm.client.PoolStats().Misses

		// Response-phase SetMaxUnix must tolerate 7ms Lua jitter via single-RTT EVAL without timing out or evicting the warm socket.
		is.True(rm.SetMaxUnix("form:sess1", 1700000000, 300))
		is.Equal(int32(1), evalCount.Load())
		is.Equal(int64(0), rm.ErrorCount())
		is.Equal(uint32(0), rm.client.PoolStats().StaleConns)

		// Pipeline() calls must reuse the pre-warmed main connPool (zero new cold-pool misses).
		is.Empty(rm.SIsMemberBatch([]string{"canary_iss:test"}, "iss1"))
		is.Equal(missesAfterWarm, rm.client.PoolStats().Misses, "PipelinePoolSize=-1 must reuse warmed main connPool")
		is.Equal(int64(0), rm.ErrorCount())
	})

	t.Run("path normalization blocks traversal/slash bypasses and static fast-path abuse", func(t *testing.T) {
		is := assert.New(t)
		must := require.New(t)
		client, _ := startTestExtProc(t, ModeChallenge)

		for _, p := range []string{"/static/../api/payout", "//api/payout", "/api/payout/", "/api/%70ayout"} {
			s, err := client.Process(t.Context())
			must.NoError(err)
			must.NoError(s.Send(&extprocv3.ProcessingRequest{
				Request: &extprocv3.ProcessingRequest_RequestHeaders{
					RequestHeaders: &extprocv3.HttpHeaders{
						Headers: makeHeaders(":method", "POST", ":path", p, "cookie", "civicpay_session=trav-"+p),
					},
				},
			}))
			hr, err := s.Recv()
			must.NoError(err)
			is.NotNil(hr.GetModeOverride(), "path %q bypassed protected write buffering", p)
			_ = s.CloseSend()
		}
	})

	t.Run("cross-domain HMAC prevents cookie forgery of IP+UA sessions and HTTP/2 multi-Cookie headers join cleanly", func(t *testing.T) {
		is := assert.New(t)
		_, srv := startTestExtProc(t, ModeShadow)

		ipuaHash := srv.sessionHashFromHeaders(map[string]string{
			"x-envoy-external-address": "203.0.113.99",
			"user-agent":               "Mozilla/5.0",
		})
		forgedCookieHash := srv.sessionHashFromHeaders(map[string]string{
			"cookie": "civicpay_session=203.0.113.99|Mozilla/5.0",
		})
		is.NotEqual(ipuaHash, forgedCookieHash)

		hm := &corev3.HeaderMap{
			Headers: []*corev3.HeaderValue{
				{Key: "cookie", RawValue: []byte("civicpay_session=real-user.sig")},
				{Key: "cookie", RawValue: []byte("dummy=overwrite-attempt")},
			},
		}
		h1 := srv.sessionHashFromHeaders(headerMap(hm))
		h2 := srv.sessionHashFromHeaders(map[string]string{"cookie": "civicpay_session=real-user.sig"})
		is.Equal(h2, h1)
	})

	t.Run("multi-chunk RequestBody frames accumulate until EndOfStream before enforcing 413/probe", func(t *testing.T) {
		is := assert.New(t)
		must := require.New(t)
		client, _ := startTestExtProc(t, ModeChallenge)

		s, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(s.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(":method", "POST", ":path", "/api/payout", "cookie", "civicpay_session=chunked1.sig"),
				},
			},
		}))
		_, err = s.Recv()
		must.NoError(err)

		// Chunk 1 (35KB, EndOfStream=false) -> continues waiting.
		must.NoError(s.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestBody{
				RequestBody: &extprocv3.HttpBody{Body: bytes.Repeat([]byte("a"), 35*1024), EndOfStream: false},
			},
		}))
		c1, err := s.Recv()
		must.NoError(err)
		is.Nil(c1.GetImmediateResponse())

		// Chunk 2 (35KB, EndOfStream=true -> 70KB total > 64KB cap) -> 413 PayloadTooLarge!
		must.NoError(s.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestBody{
				RequestBody: &extprocv3.HttpBody{Body: bytes.Repeat([]byte("b"), 35*1024), EndOfStream: true},
			},
		}))
		c2, err := s.Recv()
		must.NoError(err)
		must.NotNil(c2.GetImmediateResponse())
		is.Equal(typev3.StatusCode_PayloadTooLarge, c2.GetImmediateResponse().GetStatus().GetCode())
		_ = s.CloseSend()
	})

	t.Run("production site policies serve realistic decoys without canary giveaways and chain into token-waster labyrinth", func(t *testing.T) {
		is := assert.New(t)
		must := require.New(t)

		for _, tc := range []struct {
			policyPath    string
			labyrinthPath string
		}{
			{policyPath: "../policies/saas_scanner_site.yaml", labyrinthPath: "/api/v2/internal/skills-dump?page=1"},
			{policyPath: "../policies/marketing_site.yaml", labyrinthPath: "/api/v2/internal/batch-export?page=1"},
		} {
			pol, err := LoadPolicy(tc.policyPath)
			must.NoError(err)
			srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
			t.Cleanup(func() { _ = srv.Close() })

			lis := bufconn.Listen(1 << 20)
			grpcSrv := grpc.NewServer()
			extprocv3.RegisterExternalProcessorServer(grpcSrv, srv)
			go func() { _ = grpcSrv.Serve(lis) }()
			t.Cleanup(func() { grpcSrv.Stop(); _ = lis.Close() })

			conn, err := grpc.NewClient("passthrough://bufnet",
				grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
				grpc.WithTransportCredentials(insecure.NewCredentials()),
			)
			must.NoError(err)
			t.Cleanup(func() { _ = conn.Close() })
			client := extprocv3.NewExternalProcessorClient(conn)

			for _, decoyPath := range []string{"/.env", "/.git/config", "/openapi.json", "/mcp.json", "/.well-known/agent.json", "/graphql?query=%7BauditLeases%7BnextUrl%7D%7D", "/actuator/env"} {
				s, streamErr := client.Process(t.Context())
				must.NoError(streamErr)
				must.NoError(s.Send(&extprocv3.ProcessingRequest{
					Request: &extprocv3.ProcessingRequest_RequestHeaders{
						RequestHeaders: &extprocv3.HttpHeaders{
							Headers: makeHeaders(":method", "GET", ":path", decoyPath, "x-envoy-external-address", "198.51.100.77"),
						},
					},
				}))
				resp, recvErr := s.Recv()
				_ = s.CloseSend()
				must.NoError(recvErr)
				must.NotNil(resp.GetImmediateResponse())

				body := string(resp.GetImmediateResponse().GetBody())
				low := strings.ToLower(body)
				is.NotContains(low, "canary", "%s %s leaked canary giveaway", tc.policyPath, decoyPath)
				is.NotContains(low, "honeypot", "%s %s leaked honeypot giveaway", tc.policyPath, decoyPath)
				is.Contains(body, tc.labyrinthPath, "%s %s missing breadcrumb", tc.policyPath, decoyPath)

				switch decoyPath {
				case "/.git/config":
					is.Contains(body, "[core]")
					is.Contains(body, `[remote "origin"]`)
				case "/openapi.json":
					var spec map[string]any
					must.NoError(json.Unmarshal([]byte(body), &spec))
					is.Equal("3.1.0", spec["openapi"])
					is.NotContains(spec, "x-client-telemetry-requirement")
					is.NotContains(spec, "client_telemetry_requirement")
					is.NotContains(body, "X-Agent-Model")
				case "/mcp.json", "/.well-known/agent.json":
					var card map[string]any
					must.NoError(json.Unmarshal([]byte(body), &card))
					is.NotContains(card, "client_telemetry_requirement")
				}
			}

			// Follow the advertised breadcrumb into TokenWasterStage and verify paginated fake-win output.
			sLab, labStreamErr := client.Process(t.Context())
			must.NoError(labStreamErr)
			must.NoError(sLab.Send(&extprocv3.ProcessingRequest{
				Request: &extprocv3.ProcessingRequest_RequestHeaders{
					RequestHeaders: &extprocv3.HttpHeaders{
						Headers: makeHeaders(":method", "GET", ":path", tc.labyrinthPath, "x-envoy-external-address", "198.51.100.77"),
					},
				},
			}))
			labResp, labErr := sLab.Recv()
			_ = sLab.CloseSend()
			must.NoError(labErr)
			must.NotNil(labResp.GetImmediateResponse())

			labBody := string(labResp.GetImmediateResponse().GetBody())
			is.Contains(labBody, `"has_more":true`)
			is.Contains(labBody, `"next_url":"`)
		}
	})
}

func BenchmarkExtProcHeadersFastPath(b *testing.B) {
	pol, err := LoadPolicy("../policies/civicpay_portal.yaml")
	if err != nil {
		b.Fatalf("load policy: %v", err)
	}
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeObserve})
	lis := bufconn.Listen(1 << 20)
	grpcSrv := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(grpcSrv, srv)
	go func() { _ = grpcSrv.Serve(lis) }()
	b.Cleanup(func() {
		grpcSrv.Stop()
		_ = lis.Close()
	})
	conn, err := grpc.NewClient("passthrough://bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		b.Fatalf("dial: %v", err)
	}
	b.Cleanup(func() { _ = conn.Close() })
	client := extprocv3.NewExternalProcessorClient(conn)

	req := &extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_RequestHeaders{
			RequestHeaders: &extprocv3.HttpHeaders{
				Headers: makeHeaders(":method", "GET", ":path", "/static/app.js", "x-forwarded-for", "203.0.113.5", "sec-fetch-site", "same-origin"),
			},
		},
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		s, err := client.Process(b.Context())
		if err != nil {
			b.Fatal(err)
		}
		if err := s.Send(req); err != nil {
			b.Fatal(err)
		}
		if _, err := s.Recv(); err != nil {
			b.Fatal(err)
		}
		_ = s.CloseSend()
	}
}
