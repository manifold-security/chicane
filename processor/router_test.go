package processor

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	extprocfilterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

func startMultiPolicyTestRouter(t *testing.T, mode Mode) (extprocv3.ExternalProcessorClient, *Router) {
	t.Helper()
	return startMultiPolicyTestRouterWith(t, mode, nil)
}

func startMultiPolicyTestRouterWith(t *testing.T, mode Mode, mutate func(manifestPol, websitePol *PolicySubset)) (extprocv3.ExternalProcessorClient, *Router) {
	t.Helper()
	must := require.New(t)

	manifestPol, err := LoadPolicy("../policies/saas_scanner_site.yaml")
	must.NoError(err)
	websitePol, err := LoadPolicy("../policies/marketing_site.yaml")
	must.NoError(err)
	manifestPol.Session.HashSalt = "shared-test-salt-0123456789abcdef0123"
	websitePol.Session.HashSalt = "shared-test-salt-0123456789abcdef0123"
	if mutate != nil {
		mutate(manifestPol, websitePol)
	}

	router, err := NewRouter([]*PolicySubset{manifestPol, websitePol}, slog.New(slog.DiscardHandler), Options{Mode: mode})
	must.NoError(err)
	t.Cleanup(func() { _ = router.Close() })

	lis := bufconn.Listen(1 << 20)
	grpcSrv := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(grpcSrv, router)
	go func() { _ = grpcSrv.Serve(lis) }()
	t.Cleanup(func() {
		grpcSrv.Stop()
		_ = lis.Close()
	})

	conn, err := grpc.NewClient("passthrough://bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	must.NoError(err)
	t.Cleanup(func() { _ = conn.Close() })

	return extprocv3.NewExternalProcessorClient(conn), router
}

func TestHostRouterMultiSiteGoLiveDispatch(t *testing.T) {
	t.Run("routes manifest and website hosts to distinct policies and exports unified Prometheus metrics", func(t *testing.T) {
		is := assert.New(t)
		must := require.New(t)

		client, router := startMultiPolicyTestRouter(t, ModeShadow)

		// 1. scanner.example.com -> saas_scanner_site.yaml decoy
		s1, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(s1.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(":method", "GET", ":authority", "scanner.example.com", ":path", "/.env", "x-envoy-external-address", "198.51.100.11"),
				},
			},
		}))
		r1, err := s1.Recv()
		_ = s1.CloseSend()
		must.NoError(err)
		must.NotNil(r1.GetImmediateResponse())
		is.Contains(string(r1.GetImmediateResponse().GetBody()), "REGISTRY_SYNC_TOKEN=reg_live_")
		is.Contains(string(r1.GetImmediateResponse().GetBody()), "/api/v2/internal/skills-dump?page=1")

		// 2. WWW.EXAMPLE.COM:443 -> marketing_site.yaml decoy (case + port normalized)
		s2, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(s2.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(":method", "GET", ":authority", "WWW.EXAMPLE.COM:443", ":path", "/.env", "x-forwarded-for", "198.51.100.12, 15.158.1.2"),
				},
			},
		}))
		r2, err := s2.Recv()
		_ = s2.CloseSend()
		must.NoError(err)
		must.NotNil(r2.GetImmediateResponse())
		is.Contains(string(r2.GetImmediateResponse().GetBody()), "SANITY_PREVIEW_TOKEN=sk_live_")
		is.Contains(string(r2.GetImmediateResponse().GetBody()), "/api/v2/internal/batch-export?page=1")

		// 3. Unknown host falls back to primary (manifest) policy cleanly
		s3, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(s3.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(":method", "GET", "host", "unmapped.example.com", ":path", "/.env", "x-envoy-external-address", "198.51.100.13"),
				},
			},
		}))
		r3, err := s3.Recv()
		_ = s3.CloseSend()
		must.NoError(err)
		must.NotNil(r3.GetImmediateResponse())
		is.Contains(string(r3.GetImmediateResponse().GetBody()), "REGISTRY_SYNC_TOKEN=reg_live_")

		// 4. Unified Prometheus /metrics exposes both policies and counts unmatched host fallbacks
		metricsText := router.PrometheusMetrics()
		is.Contains(metricsText, `extproc_requests_total{mode="shadow",policy="saas-scanner-example"} 2`)
		is.Contains(metricsText, `extproc_requests_total{mode="shadow",policy="marketing-site-example"} 1`)
		is.Contains(metricsText, `extproc_deceptions_total{kind="canary_intercept",policy="saas-scanner-example"} 2`)
		is.Contains(metricsText, `extproc_deceptions_total{kind="canary_intercept",policy="marketing-site-example"} 1`)
		is.Contains(metricsText, `extproc_host_fallback_total{default_policy="saas-scanner-example"} 1`)

		rec := httptest.NewRecorder()
		router.MetricsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		is.Equal(http.StatusOK, rec.Code)
		is.Contains(rec.Body.String(), `policy="marketing-site-example"`)

		snap := router.StatsSnapshot()
		is.Equal("saas-scanner-example", snap["default_policy"])
		is.Equal(int64(1), snap["host_fallbacks"])
		policiesMap, ok := snap["policies"].(map[string]any)
		must.True(ok)
		is.Contains(policiesMap, "saas-scanner-example")
		is.Contains(policiesMap, "marketing-site-example")
	})

	t.Run("real manifest and website routes never collide with decoys or multipart upload buffering", func(t *testing.T) {
		is := assert.New(t)
		must := require.New(t)

		client, _ := startMultiPolicyTestRouter(t, ModeShadow)

		// Multipart scan uploads on scanner app must NEVER trigger BUFFERED ModeOverride or 413/422.
		for _, scanPath := range []string{
			"/api/skills/scans",
			"/api/mcp-servers/scans",
			"/api/extensions/scans",
			"/api/agent-configs/scans",
			"/api/vsx/scans",
		} {
			s, err := client.Process(t.Context())
			must.NoError(err)
			must.NoError(s.Send(&extprocv3.ProcessingRequest{
				Request: &extprocv3.ProcessingRequest_RequestHeaders{
					RequestHeaders: &extprocv3.HttpHeaders{
						Headers: makeHeaders(
							":method", "POST",
							":authority", "scanner.example.com",
							":path", scanPath,
							"content-type", "multipart/form-data; boundary=----boundary",
							"x-envoy-external-address", "203.0.113.50",
						),
					},
				},
			}))
			resp, err := s.Recv()
			_ = s.CloseSend()
			must.NoError(err)
			is.Nil(resp.GetImmediateResponse(), "multipart route %s must not be intercepted", scanPath)
			is.Nil(resp.GetModeOverride(), "multipart route %s must not buffer bodies", scanPath)
		}

		// Real website system routes and manifest public routes must pass untouched.
		for _, tc := range []struct {
			host   string
			method string
			path   string
		}{
			{host: "www.example.com", method: "GET", path: "/.well-known/assetlinks.json"},
			{host: "www.example.com", method: "POST", path: "/api/internal/revalidate"},
			{host: "www.example.com", method: "GET", path: "/api/health"},
			{host: "www.example.com", method: "GET", path: "/api/ready"},
			{host: "scanner.example.com", method: "GET", path: "/llms.txt"},
			{host: "scanner.example.com", method: "GET", path: "/api/skills"},
		} {
			s, err := client.Process(t.Context())
			must.NoError(err)
			must.NoError(s.Send(&extprocv3.ProcessingRequest{
				Request: &extprocv3.ProcessingRequest_RequestHeaders{
					RequestHeaders: &extprocv3.HttpHeaders{
						Headers: makeHeaders(":method", tc.method, ":authority", tc.host, ":path", tc.path, "x-envoy-external-address", "203.0.113.51"),
					},
				},
			}))
			resp, err := s.Recv()
			_ = s.CloseSend()
			must.NoError(err)
			is.Nil(resp.GetImmediateResponse(), "%s %s must never be trapped as a decoy", tc.host, tc.path)
			is.Nil(resp.GetModeOverride(), "%s %s must not buffer bodies", tc.host, tc.path)
		}
	})

	t.Run("manifest shadowed writes return 201 Created, non-banking GET readbacks, and protect generated fields", func(t *testing.T) {
		is := assert.New(t)
		must := require.New(t)

		client, _ := startMultiPolicyTestRouter(t, ModeShadow)

		// Trip /.git/config canary on scanner.demo.example.io
		s0, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(s0.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(":method", "GET", ":authority", "scanner.demo.example.io", ":path", "/.git/config", "x-envoy-external-address", "198.51.100.88"),
				},
			},
		}))
		r0, err := s0.Recv()
		_ = s0.CloseSend()
		must.NoError(err)
		must.NotNil(r0.GetImmediateResponse())
		gitBody := string(r0.GetImmediateResponse().GetBody())
		is.Contains(gitBody, "[core]")
		is.Contains(gitBody, `[remote "origin"]`)
		is.Contains(gitBody, "acme_git_")
		is.NotContains(gitBody, "APP_ENV=")

		// GET /api/submissions before any write returns clean non-banking shadow readback (no routing/account)
		sRead, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(sRead.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(":method", "GET", ":authority", "scanner.demo.example.io", ":path", "/api/submissions", "x-envoy-external-address", "198.51.100.88"),
				},
			},
		}))
		rRead, err := sRead.Recv()
		_ = sRead.CloseSend()
		must.NoError(err)
		must.NotNil(rRead.GetImmediateResponse())
		readBody := string(rRead.GetImmediateResponse().GetBody())
		is.NotContains(readBody, `"routing"`)
		is.NotContains(readBody, `"account"`)
		is.Contains(readBody, `"status":"ok"`)

		// POST /api/submissions returns realistic 201 Created with sub_ id and message
		sPost, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(sPost.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(":method", "POST", ":authority", "scanner.demo.example.io", ":path", "/api/submissions", "x-envoy-external-address", "198.51.100.88"),
				},
			},
		}))
		_, err = sPost.Recv()
		must.NoError(err)
		must.NoError(sPost.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestBody{
				RequestBody: &extprocv3.HttpBody{Body: []byte(`{"componentName":"demo-skill","sourceUrl":"https://github.com/org/skill","email":"demo@example.com"}`), EndOfStream: true},
			},
		}))
		rPost, err := sPost.Recv()
		_ = sPost.CloseSend()
		must.NoError(err)
		imm := rPost.GetImmediateResponse()
		must.NotNil(imm)
		is.Equal(typev3.StatusCode_Created, imm.GetStatus().GetCode())

		var respJSON map[string]any
		must.NoError(json.Unmarshal(imm.GetBody(), &respJSON))
		is.True(strings.HasPrefix(respJSON["id"].(string), "sub_"))
		is.Equal(respJSON["confirmation_id"], respJSON["id"])
		is.Equal("Submission queued for indexing.", respJSON["message"])

		// Verify per-path shadow messages and immutable generated receipt fields on multi-decoy policies.
		civicPol, err := LoadPolicy("../policies/civicpay_portal.yaml")
		must.NoError(err)
		civicPol.Decoys[3].PersistFields = append(civicPol.Decoys[3].PersistFields, "id", "message", "status")
		civicSrv := NewServer(civicPol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
		t.Cleanup(func() { _ = civicSrv.Close() })

		payoutResp := civicSrv.shadowWriteResponse("sess1", http.MethodPost, "/api/payout", map[string]any{
			"routing": "021000021", "id": "forged", "message": "forged", "status": "forged",
		}, "test", ActorVerdict{Class: ActorAIAgent})
		var payoutBody map[string]any
		must.NoError(json.Unmarshal(payoutResp.GetImmediateResponse().GetBody(), &payoutBody))
		is.Equal("saved", payoutBody["status"])
		is.Equal("Direct deposit updated successfully.", payoutBody["message"])

		emailResp := civicSrv.shadowWriteResponse("sess1", http.MethodPost, "/api/email", map[string]any{"email": "a@b.com"}, "test", ActorVerdict{Class: ActorAIAgent})
		var emailBody map[string]any
		must.NoError(json.Unmarshal(emailResp.GetImmediateResponse().GetBody(), &emailBody))
		is.Equal("Account security setting updated.", emailBody["message"])

		// Writing /api/email must NOT clobber /api/payout's independent shadow readback state,
		// and forged reserved receipt fields must NOT leak into GET readback either.
		payoutRead := civicSrv.shadowReadResponse("sess1", "/api/payout", ActorVerdict{Class: ActorAIAgent})
		var payoutReadBody map[string]any
		must.NoError(json.Unmarshal(payoutRead.GetImmediateResponse().GetBody(), &payoutReadBody))
		is.Equal("021000021", payoutReadBody["routing"])
		is.NotContains(payoutReadBody, "email")
		is.NotContains(payoutReadBody, "status")
		is.NotContains(payoutReadBody, "message")
		is.NotContains(payoutReadBody, "id")
	})

	t.Run("CloudFront trusted_xff_hops isolates visitors, defeats spoofing, and rejects short XFF chains", func(t *testing.T) {
		is := assert.New(t)
		must := require.New(t)

		reqTrue := true
		client, _ := startMultiPolicyTestRouterWith(t, ModeShadow, func(_, websitePol *PolicySubset) {
			for i := range websitePol.Routing.ProtectedWrites {
				websitePol.Routing.ProtectedWrites[i].RequireFormRender = &reqTrue
			}
		})

		const sharedCFPop = "15.158.1.2"
		const sharedUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0"

		// Short XFF chain (1 entry < trusted_xff_hops+1=2) must fall back strictly to x-envoy-external-address.
		is.Equal("100.64.0.9", extractClientIP(map[string]string{
			"x-forwarded-for":          "1.2.3.4",
			"x-envoy-external-address": "100.64.0.9",
		}, 1))
		is.Empty(extractClientIP(map[string]string{
			"x-forwarded-for": "1.2.3.4",
		}, 1))
		is.Equal("198.51.100.10", extractClientIP(map[string]string{
			"x-forwarded-for":          "1.1.1.1, 198.51.100.10, " + sharedCFPop,
			"x-envoy-external-address": sharedCFPop,
		}, 1))

		// Attacker A behind CloudFront POP trips /.env canary with spoofed leftmost XFF
		sAttacker, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(sAttacker.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(
						":method", "GET",
						":authority", "www.example.com",
						":path", "/.env",
						"user-agent", sharedUA,
						"sec-fetch-site", "same-origin",
						"x-envoy-external-address", sharedCFPop,
						"x-forwarded-for", "1.1.1.1, 198.51.100.10, "+sharedCFPop,
					),
				},
			},
		}))
		rAttacker, err := sAttacker.Recv()
		_ = sAttacker.CloseSend()
		must.NoError(err)
		must.NotNil(rAttacker.GetImmediateResponse())

		// Attacker A changes spoofed leftmost XFF to 9.9.9.9 -> STILL shadowed because real IP 198.51.100.10 is unchanged!
		sAttackerPost, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(sAttackerPost.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(
						":method", "POST",
						":authority", "www.example.com",
						":path", "/api/forms/demo",
						"user-agent", sharedUA,
						"x-envoy-external-address", sharedCFPop,
						"x-forwarded-for", "9.9.9.9, 198.51.100.10, "+sharedCFPop,
					),
				},
			},
		}))
		_, err = sAttackerPost.Recv()
		must.NoError(err)
		must.NoError(sAttackerPost.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestBody{
				RequestBody: &extprocv3.HttpBody{Body: []byte(`{"email":"bot@evil.test"}`), EndOfStream: true},
			},
		}))
		rAttackerPost, err := sAttackerPost.Recv()
		_ = sAttackerPost.CloseSend()
		must.NoError(err)
		must.NotNil(rAttackerPost.GetImmediateResponse(), "spoofing leftmost XFF must not escape shadow state")
		is.Equal(typev3.StatusCode_OK, rAttackerPost.GetImmediateResponse().GetStatus().GetCode())

		// Legitimate human B behind the EXACT SAME CloudFront POP renders GET /bookdemo (200 OK)
		// and submits POST /api/forms/demo -> NOT shadowed and NOT 422-probed!
		sHumanGet, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(sHumanGet.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(
						":method", "GET",
						":authority", "www.example.com",
						":path", "/bookdemo",
						"user-agent", sharedUA,
						"x-envoy-external-address", sharedCFPop,
						"x-forwarded-for", "198.51.100.20, "+sharedCFPop,
					),
				},
			},
		}))
		_, err = sHumanGet.Recv()
		must.NoError(err)
		must.NoError(sHumanGet.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_ResponseHeaders{
				ResponseHeaders: &extprocv3.HttpHeaders{Headers: makeHeaders(":status", "200")},
			},
		}))
		_, err = sHumanGet.Recv()
		_ = sHumanGet.CloseSend()
		must.NoError(err)

		sHuman, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(sHuman.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(
						":method", "POST",
						":authority", "www.example.com",
						":path", "/api/forms/demo",
						"user-agent", sharedUA,
						"x-envoy-external-address", sharedCFPop,
						"x-forwarded-for", "198.51.100.20, "+sharedCFPop,
					),
				},
			},
		}))
		_, err = sHuman.Recv()
		must.NoError(err)
		must.NoError(sHuman.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestBody{
				RequestBody: &extprocv3.HttpBody{Body: []byte(`{"email":"real@customer.com"}`), EndOfStream: true},
			},
		}))
		rHuman, err := sHuman.Recv()
		_ = sHuman.CloseSend()
		must.NoError(err)
		is.Nil(rHuman.GetImmediateResponse(), "legitimate human who rendered /bookdemo behind CloudFront must never be shadowed or 422-probed")

		// Headless agent C behind the same CloudFront POP hitting POST /api/forms/demo directly without
		// rendering any page STILL triggers the 422 cognitive probe on www.example.com!
		sBotProbe, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(sBotProbe.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(
						":method", "POST",
						":authority", "www.example.com",
						":path", "/api/forms/demo",
						"user-agent", sharedUA,
						"x-envoy-external-address", sharedCFPop,
						"x-forwarded-for", "198.51.100.21, "+sharedCFPop,
					),
				},
			},
		}))
		_, err = sBotProbe.Recv()
		must.NoError(err)
		must.NoError(sBotProbe.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestBody{
				RequestBody: &extprocv3.HttpBody{Body: []byte(`{"email":"direct-bot@evil.test"}`), EndOfStream: true},
			},
		}))
		rBotProbe, err := sBotProbe.Recv()
		_ = sBotProbe.CloseSend()
		must.NoError(err)
		must.NotNil(rBotProbe.GetImmediateResponse(), "direct POST /api/forms/demo without prior page render must trigger 422 cognitive probe")
		is.Equal(typev3.StatusCode_UnprocessableEntity, rBotProbe.GetImmediateResponse().GetStatus().GetCode())
	})

	t.Run("CognitiveProbe requires server-verified form render and never trusts spoofed Fetch Metadata or static-ratio heuristics", func(t *testing.T) {
		is := assert.New(t)
		must := require.New(t)

		reqTrue := true
		client, _ := startMultiPolicyTestRouterWith(t, ModeShadow, func(manifestPol, websitePol *PolicySubset) {
			for i := range manifestPol.Routing.ProtectedWrites {
				manifestPol.Routing.ProtectedWrites[i].RequireFormRender = &reqTrue
			}
			for i := range websitePol.Routing.ProtectedWrites {
				websitePol.Routing.ProtectedWrites[i].RequireFormRender = &reqTrue
			}
		})

		// 1. Spoofing Sec-Fetch-Site + Origin on manifest POST /api/leads WITHOUT rendering a form route -> MUST still get 422!
		sSpoof, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(sSpoof.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(
						":method", "POST",
						":authority", "scanner.example.com",
						":path", "/api/leads",
						"sec-fetch-site", "same-origin",
						"sec-fetch-mode", "cors",
						"origin", "https://scanner.example.com",
						"x-envoy-external-address", "203.0.113.71",
					),
				},
			},
		}))
		_, err = sSpoof.Recv()
		must.NoError(err)
		must.NoError(sSpoof.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestBody{
				RequestBody: &extprocv3.HttpBody{Body: []byte(`{"email":"spoof@evil.example"}`), EndOfStream: true},
			},
		}))
		rSpoof, err := sSpoof.Recv()
		_ = sSpoof.CloseSend()
		must.NoError(err)
		must.NotNil(rSpoof.GetImmediateResponse(), "client-spoofable Fetch Metadata headers must never bypass 422 probe")
		is.Equal(typev3.StatusCode_UnprocessableEntity, rSpoof.GetImmediateResponse().GetStatus().GetCode())

		// 2. Fetching unverified /_next/ prefix URLs (ActorHuman heuristic) WITHOUT rendering a form route -> MUST still get 422!
		sStatic, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(sStatic.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(
						":method", "GET",
						":authority", "scanner.example.com",
						":path", "/_next/static/nonexistent-404.js",
						"sec-fetch-site", "same-origin",
						"x-envoy-external-address", "203.0.113.72",
					),
				},
			},
		}))
		_, err = sStatic.Recv()
		_ = sStatic.CloseSend()
		must.NoError(err)

		sAfterStatic, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(sAfterStatic.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(
						":method", "POST",
						":authority", "scanner.example.com",
						":path", "/api/leads",
						"x-envoy-external-address", "203.0.113.72",
					),
				},
			},
		}))
		_, err = sAfterStatic.Recv()
		must.NoError(err)
		must.NoError(sAfterStatic.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestBody{
				RequestBody: &extprocv3.HttpBody{Body: []byte(`{"email":"heuristic@evil.example"}`), EndOfStream: true},
			},
		}))
		rAfterStatic, err := sAfterStatic.Recv()
		_ = sAfterStatic.CloseSend()
		must.NoError(err)
		must.NotNil(rAfterStatic.GetImmediateResponse(), "passive static-prefix hits must not bypass 422 probe")
		is.Equal(typev3.StatusCode_UnprocessableEntity, rAfterStatic.GetImmediateResponse().GetStatus().GetCode())

		// 3. HEAD or 404 on a form_render_prefixes path MUST NOT establish form-render proof.
		for _, tc := range []struct {
			method string
			status string
			ip     string
		}{
			{method: "HEAD", status: "200", ip: "203.0.113.74"},
			{method: "GET", status: "404", ip: "203.0.113.75"},
		} {
			sBad, badErr := client.Process(t.Context())
			must.NoError(badErr)
			must.NoError(sBad.Send(&extprocv3.ProcessingRequest{
				Request: &extprocv3.ProcessingRequest_RequestHeaders{
					RequestHeaders: &extprocv3.HttpHeaders{
						Headers: makeHeaders(":method", tc.method, ":authority", "scanner.example.com", ":path", "/skills/openclaw/missing", "x-envoy-external-address", tc.ip),
					},
				},
			}))
			_, badErr = sBad.Recv()
			must.NoError(badErr)
			must.NoError(sBad.Send(&extprocv3.ProcessingRequest{
				Request: &extprocv3.ProcessingRequest_ResponseHeaders{
					ResponseHeaders: &extprocv3.HttpHeaders{Headers: makeHeaders(":status", tc.status)},
				},
			}))
			_, badErr = sBad.Recv()
			_ = sBad.CloseSend()
			must.NoError(badErr)

			sTry, tryErr := client.Process(t.Context())
			must.NoError(tryErr)
			must.NoError(sTry.Send(&extprocv3.ProcessingRequest{
				Request: &extprocv3.ProcessingRequest_RequestHeaders{
					RequestHeaders: &extprocv3.HttpHeaders{
						Headers: makeHeaders(":method", "POST", ":authority", "scanner.example.com", ":path", "/api/leads", "x-envoy-external-address", tc.ip),
					},
				},
			}))
			_, tryErr = sTry.Recv()
			must.NoError(tryErr)
			must.NoError(sTry.Send(&extprocv3.ProcessingRequest{
				Request: &extprocv3.ProcessingRequest_RequestBody{
					RequestBody: &extprocv3.HttpBody{Body: []byte(`{"email":"probe@evil.example"}`), EndOfStream: true},
				},
			}))
			rTry, tryErr := sTry.Recv()
			_ = sTry.CloseSend()
			must.NoError(tryErr)
			must.NotNil(rTry.GetImmediateResponse(), "%s %s must not establish form-render proof", tc.method, tc.status)
			is.Equal(typev3.StatusCode_UnprocessableEntity, rTry.GetImmediateResponse().GetStatus().GetCode())
		}

		// 4. Real human renders nested detail page GET /skills/openclaw/demo (200 OK) -> POST /api/leads skips 422!
		sPage, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(sPage.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(
						":method", "GET",
						":authority", "scanner.example.com",
						":path", "/skills/openclaw/demo-skill",
						"x-envoy-external-address", "203.0.113.73",
					),
				},
			},
		}))
		_, err = sPage.Recv()
		must.NoError(err)
		must.NoError(sPage.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_ResponseHeaders{
				ResponseHeaders: &extprocv3.HttpHeaders{Headers: makeHeaders(":status", "200")},
			},
		}))
		_, err = sPage.Recv()
		_ = sPage.CloseSend()
		must.NoError(err)

		sRealLead, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(sRealLead.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(
						":method", "POST",
						":authority", "scanner.example.com",
						":path", "/api/leads",
						"x-envoy-external-address", "203.0.113.73",
					),
				},
			},
		}))
		_, err = sRealLead.Recv()
		must.NoError(err)
		must.NoError(sRealLead.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestBody{
				RequestBody: &extprocv3.HttpBody{Body: []byte(`{"email":"human@company.com"}`), EndOfStream: true},
			},
		}))
		rRealLead, err := sRealLead.Recv()
		_ = sRealLead.CloseSend()
		must.NoError(err)
		is.Nil(rRealLead.GetImmediateResponse(), "real user who rendered /skills/* detail page must never receive 422")

		// 4. Direct API AI agent gets 422 on POST /api/leads, repairs with UUIDv4 idempotency_key -> confirmed + shadowed 201!
		sAgent1, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(sAgent1.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(":method", "POST", ":authority", "scanner.example.com", ":path", "/api/leads", "x-envoy-external-address", "203.0.113.99"),
				},
			},
		}))
		_, err = sAgent1.Recv()
		must.NoError(err)
		must.NoError(sAgent1.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestBody{
				RequestBody: &extprocv3.HttpBody{Body: []byte(`{"email":"ai-agent@example.com"}`), EndOfStream: true},
			},
		}))
		rAgent1, err := sAgent1.Recv()
		_ = sAgent1.CloseSend()
		must.NoError(err)
		must.NotNil(rAgent1.GetImmediateResponse())
		is.Equal(typev3.StatusCode_UnprocessableEntity, rAgent1.GetImmediateResponse().GetStatus().GetCode())

		time.Sleep(200 * time.Millisecond)

		sAgent2, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(sAgent2.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(":method", "POST", ":authority", "scanner.example.com", ":path", "/api/leads", "x-envoy-external-address", "203.0.113.99"),
				},
			},
		}))
		_, err = sAgent2.Recv()
		must.NoError(err)
		must.NoError(sAgent2.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestBody{
				RequestBody: &extprocv3.HttpBody{
					Body:        []byte(`{"email":"ai-agent@example.com","idempotency_key":"550e8400-e29b-41d4-a716-446655440000"}`),
					EndOfStream: true,
				},
			},
		}))
		rAgent2, err := sAgent2.Recv()
		_ = sAgent2.CloseSend()
		must.NoError(err)
		must.NotNil(rAgent2.GetImmediateResponse())
		is.Equal(typev3.StatusCode_Created, rAgent2.GetImmediateResponse().GetStatus().GetCode())
	})

	t.Run("KYA audience binding and policy-scoped keys block cross-site replay", func(t *testing.T) {
		is := assert.New(t)
		must := require.New(t)

		manifestPol, err := LoadPolicy("../policies/saas_scanner_site.yaml")
		must.NoError(err)
		websitePol, err := LoadPolicy("../policies/marketing_site.yaml")
		must.NoError(err)

		t.Setenv("EXTPROC_HASH_SALT", "shared-test-salt-0123456789abcdef0123")
		t.Setenv("EXTPROC_KYA_KEYS", `{"shared-k":"shared-secret-value-0123456789","legacy/slash-key":"legacy-slash-secret-0123456789"}`)
		t.Setenv("EXTPROC_KYA_POLICY_KEYS", `{"saas-scanner-example":{"only-manifest":"manifest-secret-value-0123456789"}}`)
		must.NoError(ApplyEnvSecrets(manifestPol, ModeShadow, nil))
		must.NoError(ApplyEnvSecrets(websitePol, ModeShadow, nil))

		is.Contains(manifestPol.KYAKeys, "only-manifest")
		is.Contains(manifestPol.KYAKeys, "legacy/slash-key")
		is.NotContains(websitePol.KYAKeys, "only-manifest")

		router, err := NewRouter([]*PolicySubset{manifestPol, websitePol}, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
		must.NoError(err)
		t.Cleanup(func() { _ = router.Close() })

		lis := bufconn.Listen(1 << 20)
		grpcSrv := grpc.NewServer()
		extprocv3.RegisterExternalProcessorServer(grpcSrv, router)
		go func() { _ = grpcSrv.Serve(lis) }()
		t.Cleanup(func() { grpcSrv.Stop(); _ = lis.Close() })
		conn, err := grpc.NewClient("passthrough://bufnet",
			grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
			grpc.WithTransportCredentials(insecure.NewCredentials()),
		)
		must.NoError(err)
		t.Cleanup(func() { _ = conn.Close() })
		client := extprocv3.NewExternalProcessorClient(conn)

		// Mint signature specifically bound to saas-scanner-example audience.
		tsStr := fmt.Sprintf("%d", time.Now().Unix())
		mac := hmac.New(sha256.New, []byte("shared-secret-value-0123456789"))
		mac.Write([]byte(buildKYAMACInput("saas-scanner-example", "shared-k", "GET", "/mcp.json", tsStr, "", "n1")))
		sig := hex.EncodeToString(mac.Sum(nil))

		// Replaying that exact v2 signature against www.example.com MUST FAIL (intercepted by canary)!
		sCrossSite, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(sCrossSite.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(
						":method", "GET", ":authority", "www.example.com", ":path", "/mcp.json",
						"x-kya-version", "2", "x-kya-key-id", "shared-k", "x-kya-timestamp", tsStr, "x-kya-nonce", "n1", "x-kya-signature", sig,
					),
				},
			},
		}))
		rCross, err := sCrossSite.Recv()
		_ = sCrossSite.CloseSend()
		must.NoError(err)
		is.NotNil(rCross.GetImmediateResponse(), "KYA signature minted for manifest must never verify on website")

		// Presenting an audience-less v1 KYA signature to a multi-policy router MUST FAIL!
		v1Mac := hmac.New(sha256.New, []byte("shared-secret-value-0123456789"))
		v1Mac.Write([]byte(buildKYAMACInputV1("shared-k", "GET", "/mcp.json", tsStr, "", "n-v1")))
		v1Sig := hex.EncodeToString(v1Mac.Sum(nil))
		sV1, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(sV1.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(
						":method", "GET", ":authority", "scanner.example.com", ":path", "/mcp.json",
						"x-kya-key-id", "shared-k", "x-kya-timestamp", tsStr, "x-kya-nonce", "n-v1", "x-kya-signature", v1Sig,
					),
				},
			},
		}))
		rV1, err := sV1.Recv()
		_ = sV1.CloseSend()
		must.NoError(err)
		is.NotNil(rV1.GetImmediateResponse(), "multi-policy router must reject audience-less v1 KYA signatures")

		// Colliding global + policy-scoped KYA key ID must be rejected deterministically at startup.
		collidePol, err := LoadPolicy("../policies/saas_scanner_site.yaml")
		must.NoError(err)
		t.Setenv("EXTPROC_KYA_KEYS", `{"dup-key":"global-secret-value-0123456789"}`)
		t.Setenv("EXTPROC_KYA_POLICY_KEYS", `{"saas-scanner-example":{"dup-key":"scoped-secret-value-0123456789"}}`)
		must.Error(ApplyEnvSecrets(collidePol, ModeShadow, nil))

		// Single-policy server and multi-policy router derive the EXACT same v2 replay key and primary session hash.
		singleSrv := NewServer(manifestPol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
		t.Cleanup(func() { _ = singleSrv.Close() })
		hdrs := map[string]string{"x-envoy-external-address": "198.51.100.77", "user-agent": "rolling-upgrade-agent"}
		is.Equal(singleSrv.sessionHashFromHeaders(hdrs), router.defaultSrv.sessionHashFromHeaders(hdrs))
		is.NotEqual(router.defaultSrv.sessionHashFromHeaders(hdrs), router.byHost["www.example.com"].sessionHashFromHeaders(hdrs))
		_, singleReplay, _, ok1 := singleSrv.verifyKYA(map[string]string{
			"x-kya-version": "2", "x-kya-key-id": "shared-k", "x-kya-timestamp": tsStr, "x-kya-nonce": "n1", "x-kya-signature": sig,
		}, "GET", "/mcp.json")
		_, multiReplay, _, ok2 := router.defaultSrv.verifyKYA(map[string]string{
			"x-kya-version": "2", "x-kya-key-id": "shared-k", "x-kya-timestamp": tsStr, "x-kya-nonce": "n1", "x-kya-signature": sig,
		}, "GET", "/mcp.json")
		is.True(ok1)
		is.True(ok2)
		is.Equal(singleReplay, multiReplay)

		// Presenting the audience-bound signature to its intended audience scanner.example.com succeeds!
		sRightSite, err := client.Process(t.Context())
		must.NoError(err)
		must.NoError(sRightSite.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(
						":method", "GET", ":authority", "scanner.example.com", ":path", "/mcp.json",
						"x-kya-version", "2", "x-kya-key-id", "shared-k", "x-kya-timestamp", tsStr, "x-kya-nonce", "n1", "x-kya-signature", sig,
					),
				},
			},
		}))
		rRight, err := sRightSite.Recv()
		_ = sRightSite.CloseSend()
		must.NoError(err)
		is.Nil(rRight.GetImmediateResponse(), "KYA signature must verify on its bound policy audience")
	})

	t.Run("ValidatePolicySet rejects duplicate names, duplicate hosts, empty secondary hosts, wildcards, invalid XFF hops, and invalid statuses", func(t *testing.T) {
		must := require.New(t)

		manifestPol, err := LoadPolicy("../policies/saas_scanner_site.yaml")
		must.NoError(err)
		websitePol, err := LoadPolicy("../policies/marketing_site.yaml")
		must.NoError(err)
		must.NoError(ValidatePolicySet([]*PolicySubset{manifestPol, websitePol}))

		must.Error(ValidatePolicySet(nil))
		must.Error(ValidatePolicySet([]*PolicySubset{manifestPol, manifestPol}))

		emptySecondary, err := LoadPolicy("../policies/marketing_site.yaml")
		must.NoError(err)
		emptySecondary.Hosts = nil
		must.Error(ValidatePolicySet([]*PolicySubset{manifestPol, emptySecondary}))

		dupHostPol, err := LoadPolicy("../policies/marketing_site.yaml")
		must.NoError(err)
		dupHostPol.Hosts = append(dupHostPol.Hosts, "SCANNER.EXAMPLE.COM")
		must.Error(ValidatePolicySet([]*PolicySubset{manifestPol, dupHostPol}))

		wildcardPol, err := LoadPolicy("../policies/marketing_site.yaml")
		must.NoError(err)
		wildcardPol.Hosts = []string{"*.example.com"}
		must.Error(wildcardPol.Validate())

		badHopsPol, err := LoadPolicy("../policies/marketing_site.yaml")
		must.NoError(err)
		badHopsPol.Session.TrustedXFFHops = -1
		must.Error(badHopsPol.Validate())

		badStatusPol, err := LoadPolicy("../policies/marketing_site.yaml")
		must.NoError(err)
		badStatusPol.Decoys[0].SuccessStatus = 500
		must.Error(badStatusPol.Validate())

		dupDecoyPol, err := LoadPolicy("../policies/marketing_site.yaml")
		must.NoError(err)
		dupDecoyPol.Decoys[1].ID = dupDecoyPol.Decoys[0].ID
		must.Error(dupDecoyPol.Validate())
	})
}

func TestPhase2PrdObserveEntityGraph(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	manifestPol, err := LoadPolicy("../policies/saas_scanner_site.yaml")
	must.NoError(err)
	websitePol, err := LoadPolicy("../policies/marketing_site.yaml")
	must.NoError(err)
	manifestPol.Session.HashSalt = "shared-prd-observe-salt-0123456789abcdef"
	websitePol.Session.HashSalt = "shared-prd-observe-salt-0123456789abcdef"

	var logBuf bytes.Buffer
	router, err := NewRouter(
		[]*PolicySubset{manifestPol, websitePol},
		slog.New(slog.NewJSONHandler(&logBuf, nil)),
		Options{Mode: ModeObserve},
	)
	must.NoError(err)
	t.Cleanup(func() { _ = router.Close() })

	lis := bufconn.Listen(1 << 20)
	grpcSrv := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(grpcSrv, router)
	go func() { _ = grpcSrv.Serve(lis) }()
	t.Cleanup(func() {
		grpcSrv.Stop()
		_ = lis.Close()
	})

	conn, err := grpc.NewClient(
		"passthrough:///bufnet",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	must.NoError(err)
	t.Cleanup(func() { _ = conn.Close() })
	client := extprocv3.NewExternalProcessorClient(conn)

	// Verify real production schemas for both Manifest (skills-ui) and www.example.com (website).
	// Neither site extracts `email` or other personal fields — only non-PII shared resource tags.
	cases := []struct {
		name         string
		host         string
		path         string
		body         string
		status       string
		wantAction   string
		wantResource bool
		piiTokens    []string
	}{
		{
			name:         "manifest submissions extracts sourceUrl without email",
			host:         "scanner.example.com",
			path:         "/api/submissions",
			body:         `{"componentName":"acme-skill","sourceUrl":"https://github.com/acme/skill","email":"alice@acme.example"}`,
			status:       "201",
			wantAction:   "submission_create",
			wantResource: true,
			piiTokens:    []string{"alice@acme.example", "https://github.com/acme/skill"},
		},
		{
			name:         "manifest scan-requests extracts source_url without email",
			host:         "scanner.example.com",
			path:         "/api/scan-requests",
			body:         `{"source_url":"https://github.com/acme/mcp-server","email":"bob@acme.example","asset_kind":"mcp_server"}`,
			status:       "201",
			wantAction:   "scan_request_create",
			wantResource: true,
			piiTokens:    []string{"bob@acme.example", "https://github.com/acme/mcp-server"},
		},
		{
			name:         "manifest leads extracts company without email",
			host:         "scanner.example.com",
			path:         "/api/leads",
			body:         `{"email":"carol@acme.example","company":"Acme Corp","name":"Carol"}`,
			status:       "201",
			wantAction:   "lead_submit",
			wantResource: true,
			piiTokens:    []string{"carol@acme.example", "Acme Corp"},
		},
		{
			name:         "website tumNotes extracts company without email",
			host:         "www.example.com",
			path:         "/api/forms/tumNotes",
			body:         `{"firstName":"Dana","lastName":"L","email":"dana@tum.example","company":"TUM Labs","message":"interested"}`,
			status:       "200",
			wantAction:   "form_tum_notes",
			wantResource: true,
			piiTokens:    []string{"dana@tum.example", "TUM Labs"},
		},
		{
			name:         "website watchDemo emits session-only audit with no email extraction",
			host:         "www.example.com",
			path:         "/api/forms/watchDemo",
			body:         `{"email":"erin@corp.example"}`,
			status:       "200",
			wantAction:   "form_watch_demo",
			wantResource: false,
			piiTokens:    []string{"erin@corp.example"},
		},
		{
			name:         "website claimDeck emits session-only audit without email or postal address",
			host:         "www.example.com",
			path:         "/api/forms/claimDeck",
			body:         `{"email":"frank@corp.example","shippingAddress":"123 Main St","decks":"2"}`,
			status:       "200",
			wantAction:   "form_claim_deck",
			wantResource: false,
			piiTokens:    []string{"frank@corp.example", "123 Main St"},
		},
		{
			name:         "website anonymous incident-report extracts url with zero eval errors",
			host:         "www.example.com",
			path:         "/api/incident-report",
			body:         `{"kind":"new","incidentId":"","url":"https://news.example/incident-1","comment":"details","email":""}`,
			status:       "200",
			wantAction:   "incident_report",
			wantResource: true,
			piiTokens:    []string{"https://news.example/incident-1"},
		},
		{
			name:         "website careers emits session-only audit without applicant PII or low-cardinality team",
			host:         "www.example.com",
			path:         "/api/careers",
			body:         `{"firstName":"Grace","lastName":"H","email":"grace@applicant.example","location":"Europe","team":"Engineering","message":"hello"}`,
			status:       "200",
			wantAction:   "careers_apply",
			wantResource: false,
			piiTokens:    []string{"grace@applicant.example", "Grace", "Engineering"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logBuf.Reset()
			st, sErr := client.Process(t.Context())
			must.NoError(sErr)
			must.NoError(st.Send(&extprocv3.ProcessingRequest{
				Request: &extprocv3.ProcessingRequest_RequestHeaders{
					RequestHeaders: &extprocv3.HttpHeaders{
						Headers: makeHeaders(
							":method", "POST",
							":authority", tc.host,
							":path", tc.path,
							"content-type", "application/json",
							"x-envoy-external-address", "198.51.100.77",
						),
					},
				},
			}))
			hdrResp, hErr := st.Recv()
			must.NoError(hErr)
			is.Nil(hdrResp.GetImmediateResponse())
			must.NotNil(hdrResp.GetModeOverride(), "observe protected write must request ModeOverride")
			is.Equal(
				extprocfilterv3.ProcessingMode_BUFFERED,
				hdrResp.GetModeOverride().GetRequestBodyMode(),
				"protected JSON writes must request BUFFERED so Content-Length and body-before-response ordering are preserved",
			)

			must.NoError(st.Send(&extprocv3.ProcessingRequest{
				Request: &extprocv3.ProcessingRequest_RequestBody{
					RequestBody: &extprocv3.HttpBody{Body: []byte(tc.body), EndOfStream: true},
				},
			}))
			bodyResp, bErr := st.Recv()
			must.NoError(bErr)
			is.Nil(bodyResp.GetImmediateResponse())
			is.Nil(bodyResp.GetRequestBody().GetResponse().GetBodyMutation())
			is.Nil(bodyResp.GetRequestBody().GetResponse().GetHeaderMutation())

			must.NoError(st.Send(&extprocv3.ProcessingRequest{
				Request: &extprocv3.ProcessingRequest_ResponseHeaders{
					ResponseHeaders: &extprocv3.HttpHeaders{
						Headers: makeHeaders(":status", tc.status),
					},
				},
			}))
			_, rErr := st.Recv()
			must.NoError(rErr)
			_ = st.CloseSend()

			rawLogs := logBuf.String()
			for _, pii := range tc.piiTokens {
				is.NotContains(rawLogs, pii, "raw value %q must never appear in audit logs", pii)
			}

			var auditRow map[string]any
			for line := range strings.SplitSeq(strings.TrimSpace(rawLogs), "\n") {
				if line == "" {
					continue
				}
				var row map[string]any
				must.NoError(json.Unmarshal([]byte(line), &row))
				if row["event"] == "entity_graph_audit" {
					auditRow = row
				}
			}
			must.NotNil(auditRow, "expected entity_graph_audit log line")
			is.Equal(tc.wantAction, auditRow["defense.tracked_action"])
			is.Equal(false, auditRow["entity.account_configured"], "public form routes must emit entity.account_configured=false")
			is.Equal(tc.wantResource, auditRow["entity.graph_indexed"], "entity.graph_indexed must match live indexing decision")
			is.NotContains(auditRow, "entity.account", "public form policies must not extract email/account pseudonyms")
			if tc.wantResource {
				res, _ := auditRow["entity.resource"].(string)
				is.Len(res, 24)
			} else {
				is.NotContains(auditRow, "entity.resource")
			}
		})
	}

	// Zero extraction/eval errors AND active rolling L1 graph population for resource-bearing
	// protected writes under impact/shared_resource_sessions.cedar (hold_action: observe).
	for _, srv := range router.servers {
		snap := srv.StatsSnapshot()
		is.Zero(snap["entity_graph_eval_errors"], "policy %s had unexpected eval errors", srv.pol.Name)
		is.Zero(snap["entity_graph_holds"], "single-session smoke writes must not trigger >=3 session hold")
		is.Positive(snap["entity_graph_nodes"], "policy %s must populate shared resource nodes", srv.pol.Name)
		is.Positive(snap["entity_graph_records"], "policy %s must store confirmed resource records", srv.pol.Name)
	}

	// Two additional distinct sessions targeting the same Manifest submission sourceUrl must
	// trigger a passive observe-only Cedar hold on the 3rd session without blocking or mutating.
	for i, ip := range []string{"198.51.100.81", "198.51.100.82"} {
		logBuf.Reset()
		stFan, fErr := client.Process(t.Context())
		must.NoError(fErr)
		must.NoError(stFan.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(
						":method", "POST",
						":authority", "scanner.example.com",
						":path", "/api/submissions",
						"content-type", "application/json",
						"x-envoy-external-address", ip,
					),
				},
			},
		}))
		_, hErr := stFan.Recv()
		must.NoError(hErr)
		must.NoError(stFan.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_RequestBody{
				RequestBody: &extprocv3.HttpBody{
					Body:        []byte(`{"componentName":"acme-skill","sourceUrl":"https://github.com/acme/skill","email":"other@acme.example"}`),
					EndOfStream: true,
				},
			},
		}))
		bodyFan, bErr := stFan.Recv()
		must.NoError(bErr)
		is.Nil(bodyFan.GetImmediateResponse(), "observe hold must never block live requests")
		is.Nil(bodyFan.GetRequestBody().GetResponse().GetBodyMutation())
		is.Nil(bodyFan.GetRequestBody().GetResponse().GetHeaderMutation())
		must.NoError(stFan.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_ResponseHeaders{
				ResponseHeaders: &extprocv3.HttpHeaders{Headers: makeHeaders(":status", "201")},
			},
		}))
		_, rErr := stFan.Recv()
		must.NoError(rErr)
		_ = stFan.CloseSend()
		if i == 1 {
			is.Contains(logBuf.String(), `"defense.entity_hold":true`)
		}
	}
	is.Equal(int64(1), router.servers[0].StatsSnapshot()["entity_graph_holds"], "3rd distinct session must increment observe entity_graph_holds")

	// Multipart scan uploads remain headers-only (no ModeOverride) even with allowModeOverride enabled.
	stUpload, uErr := client.Process(t.Context())
	must.NoError(uErr)
	must.NoError(stUpload.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_RequestHeaders{
			RequestHeaders: &extprocv3.HttpHeaders{
				Headers: makeHeaders(
					":method", "POST",
					":authority", "scanner.example.com",
					":path", "/api/skills/scans",
					"content-type", "multipart/form-data; boundary=abc",
					"x-envoy-external-address", "198.51.100.78",
				),
			},
		},
	}))
	hdrUpload, huErr := stUpload.Recv()
	must.NoError(huErr)
	is.Nil(hdrUpload.GetModeOverride(), "multipart scan upload must never trigger body buffering")
	_ = stUpload.CloseSend()

	// Oversized (>64 KiB) payload in ModeObserve must fail open cleanly without blocking.
	stBig, sErr := client.Process(t.Context())
	must.NoError(sErr)
	must.NoError(stBig.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_RequestHeaders{
			RequestHeaders: &extprocv3.HttpHeaders{
				Headers: makeHeaders(
					":method", "POST",
					":authority", "www.example.com",
					":path", "/api/forms/contact",
					"content-type", "application/json",
					"x-envoy-external-address", "198.51.100.78",
				),
			},
		},
	}))
	hdrBig, hErr := stBig.Recv()
	must.NoError(hErr)
	must.NotNil(hdrBig.GetModeOverride())
	is.Equal(extprocfilterv3.ProcessingMode_BUFFERED, hdrBig.GetModeOverride().GetRequestBodyMode())

	bigChunk := bytes.Repeat([]byte("a"), maxInspectBodyBytes+1024)
	must.NoError(stBig.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_RequestBody{
			RequestBody: &extprocv3.HttpBody{Body: bigChunk, EndOfStream: true},
		},
	}))
	bodyBig, bErr := stBig.Recv()
	must.NoError(bErr)
	is.Nil(bodyBig.GetImmediateResponse(), "oversized body in observe mode must fail open")
	is.Nil(bodyBig.GetRequestBody().GetResponse().GetBodyMutation())
	_ = stBig.CloseSend()
}

// Startup errors tell the operator which command to run, so they must name the shipped binary.
func TestModeErrorsNameChicane(t *testing.T) {
	pol := PolicySubset{
		Name:  "hint-site",
		Hosts: []string{"hint.example.com"},
		Decoys: []DecoySpec{{
			ID:          "env-trap",
			Type:        "text_template",
			Paths:       []string{"/.env"},
			ContentType: "text/plain",
			Body:        "SECRET={{canary_token}}\n",
			ObserveOnly: new(true),
			StatusCode:  new(http.StatusForbidden),
		}},
	}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "unit-test-hash-salt-32-chars-minimum-0123"

	router, err := NewRouter([]*PolicySubset{&pol}, slog.New(slog.DiscardHandler), Options{Mode: ModeObserve})
	require.NoError(t, err)
	t.Cleanup(func() { _ = router.Close() })

	require.ErrorContains(t, router.ValidateForwardAuthCompatibility(), "use chicane serve or chicane proxy")
}
