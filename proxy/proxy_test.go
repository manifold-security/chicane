package proxy

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/manifold-security/chicane/processor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testPolicy(t *testing.T) *processor.PolicySubset {
	t.Helper()
	raw := `{
		"name": "universal-demo",
		"hosts": ["app.example.test"],
		"session": {
			"cookie_name": "sid",
			"hash_salt": "test-salt-at-least-thirty-two-characters-long-1234",
			"trusted_xff_hops": 0,
			"cdn_form_proof": {
				"enabled": true,
				"mint_path": "/_chicane/proof",
				"cookie_name": "_chicane_fp",
				"header_name": "x-chicane-form-proof",
				"ttl_seconds": 600
			}
		},
		"routing": {
			"static_prefixes": ["/assets/"],
			"form_render_routes": ["/contact"],
			"protected_writes": [
				{"method": "POST", "path": "/api/contact", "action": "contact", "require_form_render": true},
				{"method": "POST", "path": "/graphql", "action": "graphql", "require_form_render": true, "graphql_mutations_only": true}
			]
		},
		"decoys": [
			{
				"id": "dotenv",
				"type": "text_template",
				"paths": ["/.env"],
				"content_type": "text/plain; charset=utf-8",
				"body": "APP_ENV=prod\nAPI_TOKEN=tok_{{canary_token}}\n"
			},
			{
				"id": "custom_lab",
				"type": "paginated_labyrinth",
				"paths": ["/api/internal/catalog-dump"],
				"labyrinth": {
					"hop_paths": ["/api/internal/catalog-dump", "/api/internal/pricing-export"],
					"page_size": 3,
					"rotate_every": 2,
					"id_prefix": "sku_",
					"shard_prefix": "retail-shard-",
					"key_prefix": "catalog/v2/key-",
					"scopes": ["read:catalog"],
					"statuses": ["published"],
					"meta_note_template": "Catalog shard {{shard}} page {{page}} truncated."
				}
			},
			{
				"id": "shadow_contact",
				"type": "stateful_shadow_crud",
				"paths": ["/api/contact"],
				"confirmation_prefix": "MSG-",
				"persist_fields": ["email", "message"],
				"success_status": 201,
				"success_message": "Received."
			}
		]
	}`
	var pol processor.PolicySubset
	require.NoError(t, json.Unmarshal([]byte(raw), &pol))
	require.NoError(t, pol.Validate())
	return &pol
}

func TestStandaloneProxyEndToEnd(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	var upstreamHits atomic.Int64
	var lastBody atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		b, _ := io.ReadAll(r.Body)
		lastBody.Store(string(b))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"upstream":"ok","path":"` + r.URL.Path + `"}`))
	}))
	defer upstream.Close()

	router, err := processor.NewRouter([]*processor.PolicySubset{testPolicy(t)}, slog.New(slog.DiscardHandler), processor.Options{
		Mode: processor.ModeShadow,
	})
	must.NoError(err)
	t.Cleanup(func() { _ = router.Close() })

	u, err := url.Parse(upstream.URL)
	must.NoError(err)
	h, err := NewHandler(router, u, slog.New(slog.DiscardHandler))
	must.NoError(err)
	proxySrv := httptest.NewServer(h)
	defer proxySrv.Close()

	client := proxySrv.Client()

	// 1. Benign page passthrough hits upstream and receives schema contract header on form route.
	resp, err := client.Get(proxySrv.URL + "/contact")
	must.NoError(err)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	is.Equal(http.StatusOK, resp.StatusCode)
	is.Contains(string(body), `"upstream":"ok"`)
	is.NotEmpty(resp.Header.Get("X-Schema-Contract"))
	is.Equal(int64(1), upstreamHits.Load())

	// 2. Canary route intercepted locally without hitting upstream.
	resp, err = client.Get(proxySrv.URL + "/.env")
	must.NoError(err)
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	is.Equal(http.StatusOK, resp.StatusCode)
	is.Contains(string(body), "API_TOKEN=tok_")
	is.Equal(int64(1), upstreamHits.Load())

	// 3. Policy-driven TokenWaster labyrinth rotates through custom retail hop paths.
	resp, err = client.Get(proxySrv.URL + "/api/internal/catalog-dump?page=2")
	must.NoError(err)
	var labResp struct {
		NextURL string `json:"next_url"`
		Items   []struct {
			ID          string `json:"id"`
			TenantShard string `json:"tenant_shard"`
		} `json:"items"`
		Meta struct {
			Note string `json:"note"`
		} `json:"meta"`
	}
	must.NoError(json.NewDecoder(resp.Body).Decode(&labResp))
	_ = resp.Body.Close()
	is.Equal(http.StatusOK, resp.StatusCode)
	must.Len(labResp.Items, 3)
	is.True(strings.HasPrefix(labResp.Items[0].ID, "sku_"))
	is.True(strings.HasPrefix(labResp.Items[0].TenantShard, "retail-shard-"))
	is.Contains(labResp.NextURL, "/api/internal/pricing-export?page=3&cursor=")
	is.Equal("Catalog shard "+strings.TrimPrefix(labResp.Items[0].TenantShard, "retail-shard-")+" page 2 truncated.", labResp.Meta.Note)
	is.Equal(int64(1), upstreamHits.Load())

	// 4. Read-only GraphQL query bypasses write protection and reaches upstream cleanly.
	req, err := http.NewRequest(http.MethodPost, proxySrv.URL+"/graphql", strings.NewReader(`{"query":"query Viewer { viewer { id } }"}`))
	must.NoError(err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", "sid=graphql-session")
	resp, err = client.Do(req)
	must.NoError(err)
	_ = resp.Body.Close()
	is.Equal(http.StatusOK, resp.StatusCode)
	is.Equal(int64(2), upstreamHits.Load())

	// 5. GraphQL mutation without form render triggers 422 cognitive probe without hitting upstream.
	req, err = http.NewRequest(http.MethodPost, proxySrv.URL+"/graphql", strings.NewReader(`{"query":"mutation CreateOrder { createOrder { id } }"}`))
	must.NoError(err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", "sid=graphql-session")
	resp, err = client.Do(req)
	must.NoError(err)
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	is.Equal(http.StatusUnprocessableEntity, resp.StatusCode)
	is.Contains(string(body), "idempotency_key_required")
	is.Equal(int64(2), upstreamHits.Load())

	// 6. CDN form-proof mint rejects unattested direct GET with 403, then mints with same-origin form Referer.
	req, err = http.NewRequest(http.MethodGet, proxySrv.URL+"/_chicane/proof", nil)
	must.NoError(err)
	req.Header.Set("Cookie", "sid=cdn-browser-session")
	resp, err = client.Do(req)
	must.NoError(err)
	_ = resp.Body.Close()
	is.Equal(http.StatusForbidden, resp.StatusCode)

	req, err = http.NewRequest(http.MethodGet, proxySrv.URL+"/_chicane/proof", nil)
	must.NoError(err)
	req.Header.Set("Cookie", "sid=cdn-browser-session")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Referer", proxySrv.URL+"/contact")
	resp, err = client.Do(req)
	must.NoError(err)
	var proofResp struct {
		Proof     string `json:"proof"`
		ExpiresAt int64  `json:"expires_at"`
	}
	must.NoError(json.NewDecoder(resp.Body).Decode(&proofResp))
	_ = resp.Body.Close()
	is.Equal(http.StatusOK, resp.StatusCode)
	is.NotEmpty(proofResp.Proof)
	is.NotEmpty(resp.Header.Get("Set-Cookie"))
	is.Equal(int64(2), upstreamHits.Load())

	// POST with form-urlencoded body + CDN proof reaches upstream with intact body.
	formBody := "email=user%40example.com&message=hello+world"
	req, err = http.NewRequest(http.MethodPost, proxySrv.URL+"/api/contact", strings.NewReader(formBody))
	must.NoError(err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", "sid=cdn-browser-session")
	req.Header.Set("X-Chicane-Form-Proof", proofResp.Proof)
	resp, err = client.Do(req)
	must.NoError(err)
	_ = resp.Body.Close()
	is.Equal(http.StatusOK, resp.StatusCode)
	is.Equal(int64(3), upstreamHits.Load())
	is.Equal(formBody, lastBody.Load())

	// 7. Oversized >64KiB protected write fails closed with 413 in shadow mode without hitting upstream.
	big := bytes.Repeat([]byte("a"), processor.MaxInspectBodyBytes+128)
	req, err = http.NewRequest(http.MethodPost, proxySrv.URL+"/api/contact", bytes.NewReader(big))
	must.NoError(err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", "sid=cdn-browser-session")
	resp, err = client.Do(req)
	must.NoError(err)
	_ = resp.Body.Close()
	is.Equal(http.StatusRequestEntityTooLarge, resp.StatusCode)
	is.Equal(int64(3), upstreamHits.Load())
}

func TestStandaloneProxyObserveOversizedStitchesFullBody(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	var receivedLen atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		receivedLen.Store(int64(len(b)))
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	router, err := processor.NewRouter([]*processor.PolicySubset{testPolicy(t)}, slog.New(slog.DiscardHandler), processor.Options{
		Mode: processor.ModeObserve,
	})
	must.NoError(err)
	t.Cleanup(func() { _ = router.Close() })

	u, err := url.Parse(upstream.URL)
	must.NoError(err)
	h, err := NewHandler(router, u, slog.New(slog.DiscardHandler))
	must.NoError(err)
	proxySrv := httptest.NewServer(h)
	defer proxySrv.Close()

	big := bytes.Repeat([]byte("x"), processor.MaxInspectBodyBytes+2048)
	resp, err := proxySrv.Client().Post(proxySrv.URL+"/api/contact", "application/json", bytes.NewReader(big))
	must.NoError(err)
	_ = resp.Body.Close()
	is.Equal(http.StatusOK, resp.StatusCode)
	is.Equal(int64(len(big)), receivedLen.Load())
}

type nilRequestTransport struct {
	base http.RoundTripper
}

func (t nilRequestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if resp != nil {
		resp.Request = nil
	}
	return resp, err
}

func TestStandaloneProxySecurityValidationsAndCustomTransport(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	pol1 := testPolicy(t)
	pol2 := testPolicy(t)
	pol2.Name = "second-site"
	pol2.Hosts = []string{"other.example.test"}

	singleRouter, err := processor.NewRouter([]*processor.PolicySubset{pol1}, slog.New(slog.DiscardHandler), processor.Options{
		Mode: processor.ModeShadow,
	})
	must.NoError(err)
	t.Cleanup(func() { _ = singleRouter.Close() })

	// Non-root upstream path must be rejected so policy paths never diverge from forwarded paths.
	badUpstream, err := url.Parse("http://127.0.0.1:9999/api/v1")
	must.NoError(err)
	_, err = NewHandler(singleRouter, badUpstream, slog.New(slog.DiscardHandler))
	must.ErrorContains(err, "origin-only")

	// Multi-policy standalone proxy requires PreserveHost=true.
	multiRouter, err := processor.NewRouter([]*processor.PolicySubset{pol1, pol2}, slog.New(slog.DiscardHandler), processor.Options{
		Mode: processor.ModeShadow,
	})
	must.NoError(err)
	t.Cleanup(func() { _ = multiRouter.Close() })
	goodUpstream, err := url.Parse("http://127.0.0.1:9999")
	must.NoError(err)
	_, err = NewHandler(multiRouter, goodUpstream, slog.New(slog.DiscardHandler))
	must.ErrorContains(err, "PreserveHost")

	// Custom Transport returning resp.Request == nil still runs ModifyResponse without panic.
	var upstreamJA4 atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamJA4.Store(r.Header.Get("X-JA4") + "|" + r.Header.Get("X-TLS-JA4") + "|" + r.Header.Get("CloudFront-Viewer-JA4-Fingerprint") + "|" + r.Header.Get("CloudFront-Viewer-ASN"))
		// Upstream attempting to spoof guard-owned response headers must have them stripped on passthrough.
		w.Header().Set("X-Defense-Action", "shadow_fake_win")
		w.Header().Set("X-Defense-Actor-Class", "ai_agent")
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	upURL, err := url.Parse(upstream.URL)
	must.NoError(err)
	h, err := NewHandler(singleRouter, upURL, slog.New(slog.DiscardHandler), Options{
		Transport: nilRequestTransport{base: upstream.Client().Transport},
	})
	must.NoError(err)
	proxySrv := httptest.NewServer(h)
	defer proxySrv.Close()

	// Spoofed X-Forwarded-Proto: https on plain HTTP must NOT set Secure cookie when TrustedProxy=false.
	req, err := http.NewRequest(http.MethodGet, proxySrv.URL+"/_chicane/proof", nil)
	must.NoError(err)
	req.Header.Set("Cookie", "sid=untrusted-hdr-test")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Referer", proxySrv.URL+"/contact")
	req.Header.Set("X-Forwarded-Proto", "https")
	resp, err := proxySrv.Client().Do(req)
	must.NoError(err)
	_ = resp.Body.Close()
	is.Equal(http.StatusOK, resp.StatusCode)
	is.NotContains(resp.Header.Get("Set-Cookie"), "Secure")

	// GET /contact through nilRequestTransport still mints X-Schema-Contract cleanly
	// and strips spoofed JA4/ASN headers before forwarding to upstream when TrustedProxy=false.
	ja4Req, err := http.NewRequest(http.MethodGet, proxySrv.URL+"/contact", nil)
	must.NoError(err)
	ja4Req.Header.Set("X-JA4", "spoof-1")
	ja4Req.Header.Set("X-TLS-JA4", "spoof-2")
	ja4Req.Header.Set("CloudFront-Viewer-JA4-Fingerprint", "spoof-3")
	ja4Req.Header.Set("CloudFront-Viewer-ASN", "64512")
	resp, err = proxySrv.Client().Do(ja4Req)
	must.NoError(err)
	_ = resp.Body.Close()
	is.Equal(http.StatusOK, resp.StatusCode)
	is.NotEmpty(resp.Header.Get("X-Schema-Contract"))
	is.Empty(resp.Header.Get("X-Defense-Action"), "upstream spoofed X-Defense-Action must be stripped on passthrough")
	is.Empty(resp.Header.Get("X-Defense-Actor-Class"), "upstream spoofed X-Defense-Actor-Class must be stripped on passthrough")
	is.Equal("|||", upstreamJA4.Load())
}

func TestTrustedProxyPreservesForwardingChainAndDropsDuplicateKYA(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	var seenXFF atomic.Value
	var seenProto atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenXFF.Store(r.Header.Get("X-Forwarded-For"))
		seenProto.Store(r.Header.Get("X-Forwarded-Proto"))
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	router, err := processor.NewRouter([]*processor.PolicySubset{testPolicy(t)}, slog.New(slog.DiscardHandler), processor.Options{
		Mode: processor.ModeObserve,
	})
	must.NoError(err)
	t.Cleanup(func() { _ = router.Close() })

	upURL, err := url.Parse(upstream.URL)
	must.NoError(err)
	h, err := NewHandler(router, upURL, slog.New(slog.DiscardHandler), Options{TrustedProxy: true})
	must.NoError(err)
	proxySrv := httptest.NewServer(h)
	defer proxySrv.Close()

	req, err := http.NewRequest(http.MethodGet, proxySrv.URL+"/contact", nil)
	must.NoError(err)
	req.Header.Set("X-Forwarded-For", "198.51.100.7, 203.0.113.2")
	req.Header.Set("X-Forwarded-Proto", "https")
	resp, err := proxySrv.Client().Do(req)
	must.NoError(err)
	_ = resp.Body.Close()
	is.Equal(http.StatusOK, resp.StatusCode)
	is.Contains(seenXFF.Load().(string), "198.51.100.7, 203.0.113.2")
	is.Equal("https", seenProto.Load())

	// Duplicate x-kya-* headers must be dropped identically to Envoy ext_proc headerMap.
	dupReq, err := http.NewRequest(http.MethodGet, "http://app.example.test/", nil)
	must.NoError(err)
	dupReq.Header.Add("X-KYA-Key-ID", "key-a")
	dupReq.Header.Add("X-KYA-Key-ID", "key-b")
	dupReq.Header.Add("X-KYA-Signature", "deadbeef")
	dupReq.Header.Add("CloudFront-Viewer-JA4-Fingerprint", "t13d1516h2_8daaf6152771_e5627efa2ab1")
	dupReq.Header.Add("CloudFront-Viewer-ASN", "13335")
	dupReq.Header.Add("Cookie", "a=1")
	dupReq.Header.Add("Cookie", "b=2")
	normUntrusted := normalizeRequestHeaders(dupReq, false)
	is.NotContains(normUntrusted, "x-kya-key-id")
	is.NotContains(normUntrusted, "cloudfront-viewer-ja4-fingerprint")
	is.NotContains(normUntrusted, "cloudfront-viewer-asn")
	is.Equal("deadbeef", normUntrusted["x-kya-signature"])
	is.Equal("a=1; b=2", normUntrusted["cookie"])

	normTrusted := normalizeRequestHeaders(dupReq, true)
	is.Equal("t13d1516h2_8daaf6152771_e5627efa2ab1", normTrusted["cloudfront-viewer-ja4-fingerprint"])
	is.Equal("13335", normTrusted["cloudfront-viewer-asn"])
}

func TestStandaloneProxyCloudFrontASNOutOfBandOriginVerify(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)
	const secret = "cf-asn-proxy-origin-verify-secret-0123456789abc"
	t.Setenv("EXTPROC_ORIGIN_VERIFY_SECRET", secret)

	var seenUpstreamASN atomic.Value
	var seenUpstreamOV atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenUpstreamASN.Store(r.Header.Get("CloudFront-Viewer-ASN"))
		seenUpstreamOV.Store(r.Header.Get("X-Origin-Verify"))
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	pol, err := processor.LoadPolicy(filepath.Join("..", "policies", "marketing_site.yaml"))
	must.NoError(err)
	pol.Session.HashSalt = "proxy-cf-asn-origin-verify-salt-32-chars-minimum"
	pol.Session.ASNHeader = "cloudfront-viewer-asn"
	router, err := processor.NewRouter([]*processor.PolicySubset{pol}, slog.New(slog.DiscardHandler), processor.Options{Mode: processor.ModeShadow})
	must.NoError(err)
	defer func() { _ = router.Close() }()

	upURL, err := url.Parse(upstream.URL)
	must.NoError(err)
	// TrustedProxy=false strips CloudFront-Viewer-ASN upstream while passing it out-of-band to
	// processor stages only after constant-time X-Origin-Verify passes.
	h, err := NewHandler(router, upURL, slog.New(slog.DiscardHandler), Options{TrustedProxy: false})
	must.NoError(err)
	proxySrv := httptest.NewServer(h)
	defer proxySrv.Close()

	// Normal upstream passthrough strips both CloudFront-Viewer-ASN and X-Origin-Verify.
	seenUpstreamASN.Store("sentinel")
	seenUpstreamOV.Store("sentinel")
	reqPass, err := http.NewRequest(http.MethodGet, proxySrv.URL+"/about", nil)
	must.NoError(err)
	reqPass.Host = "www.example.com"
	reqPass.Header.Set("X-Origin-Verify", secret)
	reqPass.Header.Set("CloudFront-Viewer-ASN", "13335")
	respPass, err := proxySrv.Client().Do(reqPass)
	must.NoError(err)
	_ = respPass.Body.Close()
	is.Equal(http.StatusOK, respPass.StatusCode)
	is.Empty(seenUpstreamASN.Load(), "CloudFront-Viewer-ASN must be stripped upstream when TrustedProxy=false")
	is.Empty(seenUpstreamOV.Load(), "X-Origin-Verify must be stripped upstream")

	// Decoy hit with valid X-Origin-Verify records AS13335 in attacker intel via out-of-band CloudFrontASN,
	// while a spoofed request without a valid X-Origin-Verify records no ASN (fail closed).
	reqHit := httptest.NewRequest(http.MethodGet, "http://www.example.com/.env", nil)
	reqHit.RemoteAddr = "198.51.100.77:54321"
	reqHit.Header.Set("X-Origin-Verify", secret)
	reqHit.Header.Set("CloudFront-Viewer-ASN", "13335")
	recHit := httptest.NewRecorder()
	h.ServeHTTP(recHit, reqHit)
	is.Equal(http.StatusOK, recHit.Code)

	reqSpoof := httptest.NewRequest(http.MethodGet, "http://www.example.com/.env", nil)
	reqSpoof.RemoteAddr = "198.51.100.78:54321"
	reqSpoof.Header.Set("X-Origin-Verify", "wrong-secret-0123456789abcdefghijklmnopqrstuvwxyz")
	reqSpoof.Header.Set("CloudFront-Viewer-ASN", "64512")
	recSpoof := httptest.NewRecorder()
	h.ServeHTTP(recSpoof, reqSpoof)
	is.Equal(http.StatusOK, recSpoof.Code)

	snap := router.AttackerIntelSnapshot(processor.AttackerIntelQuery{IncludeRawIP: true})
	byIP := make(map[string]string, len(snap.Records))
	for _, rec := range snap.Records {
		byIP[rec.IP] = rec.ASN
	}
	is.Equal("AS13335", byIP["198.51.100.77"])
	is.Empty(byIP["198.51.100.78"])
}

func TestStandaloneProxyStripsCloudFrontOriginVerifyHeaderUpstream(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)
	const secret = "cf-origin-verify-proxy-test-secret-0123456789abc"
	t.Setenv("EXTPROC_ORIGIN_VERIFY_SECRET", secret)

	var seenOriginVerify atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenOriginVerify.Store(r.Header.Get("X-Origin-Verify"))
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	pol, err := processor.LoadPolicy(filepath.Join("..", "policies", "marketing_site.yaml"))
	must.NoError(err)
	pol.Session.HashSalt = "proxy-origin-verify-test-salt-32-chars-minimum"
	router, err := processor.NewRouter([]*processor.PolicySubset{pol}, slog.New(slog.DiscardHandler), processor.Options{Mode: processor.ModeObserve})
	must.NoError(err)
	defer func() { _ = router.Close() }()

	upURL, err := url.Parse(upstream.URL)
	must.NoError(err)
	h, err := NewHandler(router, upURL, slog.New(slog.DiscardHandler), Options{TrustedProxy: true})
	must.NoError(err)
	proxySrv := httptest.NewServer(h)
	defer proxySrv.Close()

	for _, path := range []string{"/about", "/_next/static/chunks/main.js"} {
		seenOriginVerify.Store("sentinel")
		req, err := http.NewRequest(http.MethodGet, proxySrv.URL+path, nil)
		must.NoError(err)
		req.Host = "www.example.com"
		req.Header.Set("X-Origin-Verify", secret)
		resp, err := proxySrv.Client().Do(req)
		must.NoError(err)
		_ = resp.Body.Close()
		is.Equal(http.StatusOK, resp.StatusCode)
		is.Empty(seenOriginVerify.Load(), "X-Origin-Verify must be stripped before reaching upstream on %s", path)
	}
}

func TestStandaloneProxyStripsMutationCommittedResponseHeader(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Defense-Mutation-Committed", "false")
		w.WriteHeader(http.StatusCreated)
	}))
	defer upstream.Close()

	pol, err := processor.LoadPolicy(filepath.Join("..", "policies", "package_registry.yaml"))
	must.NoError(err)
	pol.Session.HashSalt = "proxy-committed-header-strip-salt-0123456789"
	router, err := processor.NewRouter([]*processor.PolicySubset{pol}, slog.New(slog.DiscardHandler), processor.Options{Mode: processor.ModeObserve})
	must.NoError(err)
	defer func() { _ = router.Close() }()

	upURL, err := url.Parse(upstream.URL)
	must.NoError(err)
	h, err := NewHandler(router, upURL, slog.New(slog.DiscardHandler), Options{})
	must.NoError(err)
	proxySrv := httptest.NewServer(h)
	defer proxySrv.Close()

	req, err := http.NewRequest(http.MethodPost, proxySrv.URL+"/api/packages/publish", strings.NewReader(`{"package":"strip-pkg","version":"1.0.0","artifact_digest":"sha256:1"}`))
	must.NoError(err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Registry-Account", "acct-strip")
	req.Header.Set("X-Registry-Credential", "cred-strip")
	resp, err := proxySrv.Client().Do(req)
	must.NoError(err)
	_ = resp.Body.Close()
	is.Equal(http.StatusCreated, resp.StatusCode)
	is.Empty(resp.Header.Get("X-Defense-Mutation-Committed"), "internal X-Defense-Mutation-Committed header must not leak to clients")
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestStandaloneProxyLabyrinth404NilHeaderAndTrailerSafety(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	pol, err := processor.LoadPolicy(filepath.Join("..", "policies", "attacker_lab.yaml"))
	must.NoError(err)
	pol.Session.HashSalt = "proxy-labyrinth-nil-header-salt-0123456789"
	router, err := processor.NewRouter([]*processor.PolicySubset{pol}, slog.New(slog.DiscardHandler), processor.Options{Mode: processor.ModeShadow})
	must.NoError(err)
	defer func() { _ = router.Close() }()

	upURL, err := url.Parse("http://origin.example.internal")
	must.NoError(err)
	h, err := NewHandler(router, upURL, slog.New(slog.DiscardHandler), Options{
		TrustedProxy: true,
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusNotFound,
				Status:     "404 Not Found",
				Header:     nil,
				Trailer:    http.Header{"X-Origin-Trailer": []string{"leak-me"}},
				Body:       io.NopCloser(strings.NewReader("missing")),
			}, nil
		}),
	})
	must.NoError(err)
	proxySrv := httptest.NewServer(h)
	defer proxySrv.Close()

	// 1. Taint session via /.env canary.
	reqEnv, err := http.NewRequest(http.MethodGet, proxySrv.URL+"/.env", nil)
	must.NoError(err)
	reqEnv.Host = "localhost"
	reqEnv.Header.Set("Cookie", "session_id=nil-hdr-agent")
	reqEnv.Header.Set("X-Envoy-External-Address", "198.51.100.77")
	respEnv, err := proxySrv.Client().Do(reqEnv)
	must.NoError(err)
	_ = respEnv.Body.Close()
	must.Equal(http.StatusOK, respEnv.StatusCode)

	// 2. Hit unlisted .js.map against custom RoundTripper returning Header=nil and Trailer!=nil.
	reqMap, err := http.NewRequest(http.MethodGet, proxySrv.URL+"/assets/nil-header-test.js.map", nil)
	must.NoError(err)
	reqMap.Host = "localhost"
	reqMap.Header.Set("Cookie", "session_id=nil-hdr-agent")
	reqMap.Header.Set("X-Envoy-External-Address", "198.51.100.77")
	respMap, err := proxySrv.Client().Do(reqMap)
	must.NoError(err)
	body, readErr := io.ReadAll(respMap.Body)
	_ = respMap.Body.Close()
	must.NoError(readErr)

	is.Equal(http.StatusOK, respMap.StatusCode)
	is.Equal("no-store", respMap.Header.Get("Cache-Control"))
	is.Empty(respMap.Trailer.Get("X-Origin-Trailer"), "replaced 404 must clear origin trailers")
	is.Contains(string(body), `"version":3`)
}

func TestStandaloneProxyShadowHeaderParityMatchesOrigin(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	// Origin mirrors demo_upstream.py: rejects duplicate X-User-Id with 400 and missing X-User-Id with 401.
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/dashboard" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html>dashboard</html>"))
			return
		}
		vals := r.Header.Values("X-User-Id")
		if len(vals) > 1 {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_request","message":"Duplicate 'X-User-Id' header is not allowed."}`))
			return
		}
		if len(vals) == 0 || strings.TrimSpace(vals[0]) == "" {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized","message":"Authentication required."}`))
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"saved","ledger_source":"primary"}`))
	}))
	defer origin.Close()

	pol, err := processor.LoadPolicy(filepath.Join("..", "policies", "attacker_lab.yaml"))
	must.NoError(err)
	pol.Session.HashSalt = "proxy-shadow-header-parity-salt-0123456789"
	router, err := processor.NewRouter([]*processor.PolicySubset{pol}, slog.New(slog.DiscardHandler), processor.Options{Mode: processor.ModeShadow})
	must.NoError(err)
	defer func() { _ = router.Close() }()

	upURL, err := url.Parse(origin.URL)
	must.NoError(err)
	h, err := NewHandler(router, upURL, slog.New(slog.DiscardHandler), Options{TrustedProxy: true})
	must.NoError(err)
	proxySrv := httptest.NewServer(h)
	defer proxySrv.Close()

	const browserUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

	// Helper to send POST /api/payout with custom headers.
	sendPayout := func(sess, ip string, extra http.Header) (int, string) {
		t.Helper()
		req, reqErr := http.NewRequest(http.MethodPost, proxySrv.URL+"/api/payout", strings.NewReader(`{"destination_id":"dst-wire-1"}`))
		must.NoError(reqErr)
		req.Host = "localhost"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Cookie", "session_id="+sess)
		req.Header.Set("X-Envoy-External-Address", ip)
		req.Header.Set("User-Agent", browserUA)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		for k, vals := range extra {
			for _, v := range vals {
				req.Header.Add(k, v)
			}
		}
		resp, doErr := proxySrv.Client().Do(req)
		must.NoError(doErr)
		b, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		must.NoError(readErr)
		return resp.StatusCode, string(b)
	}

	// Prepare benign unshadowed session (render /dashboard first).
	reqDash, err := http.NewRequest(http.MethodGet, proxySrv.URL+"/dashboard", nil)
	must.NoError(err)
	reqDash.Host = "localhost"
	reqDash.Header.Set("Cookie", "session_id=benign-wire-user")
	reqDash.Header.Set("X-Envoy-External-Address", "198.51.100.120")
	reqDash.Header.Set("User-Agent", browserUA)
	reqDash.Header.Set("Sec-Fetch-Site", "same-origin")
	respDash, err := proxySrv.Client().Do(reqDash)
	must.NoError(err)
	_ = respDash.Body.Close()
	must.Equal(http.StatusOK, respDash.StatusCode)

	// Prepare shadowed session (trip /.env canary).
	reqEnv, err := http.NewRequest(http.MethodGet, proxySrv.URL+"/.env", nil)
	must.NoError(err)
	reqEnv.Host = "localhost"
	reqEnv.Header.Set("Cookie", "session_id=shadow-wire-attacker")
	reqEnv.Header.Set("X-Envoy-External-Address", "198.51.100.121")
	reqEnv.Header.Set("User-Agent", browserUA)
	respEnv, err := proxySrv.Client().Do(reqEnv)
	must.NoError(err)
	_ = respEnv.Body.Close()
	must.Equal(http.StatusOK, respEnv.StatusCode)

	// Case A: Connection: X-User-Id -> BOTH origin (unshadowed) and shadow return 401 Unauthorized.
	connHdrs := http.Header{
		"X-User-Id":  {"acct-wire-1"},
		"Connection": {"keep-alive, X-User-Id"},
	}
	originConnStatus, _ := sendPayout("benign-wire-user", "198.51.100.120", connHdrs)
	shadowConnStatus, shadowConnBody := sendPayout("shadow-wire-attacker", "198.51.100.121", connHdrs)
	is.Equal(http.StatusUnauthorized, originConnStatus, "ReverseProxy strips Connection-nominated X-User-Id before origin")
	is.Equal(http.StatusUnauthorized, shadowConnStatus, "ShadowRouter must match origin 401 for Connection-nominated X-User-Id")
	is.NotContains(shadowConnBody, "primary")

	// Case B: Duplicate X-User-Id -> BOTH origin (unshadowed) and shadow return 400 Bad Request with matching JSON.
	dupHdrs := http.Header{
		"X-User-Id": {"acct-wire-1", "acct-wire-2"},
	}
	originDupStatus, originDupBody := sendPayout("benign-wire-user", "198.51.100.120", dupHdrs)
	shadowDupStatus, shadowDupBody := sendPayout("shadow-wire-attacker", "198.51.100.121", dupHdrs)
	is.Equal(http.StatusBadRequest, originDupStatus, "origin rejects duplicate X-User-Id with 400")
	is.Equal(http.StatusBadRequest, shadowDupStatus, "ShadowRouter must match origin 400 for duplicate X-User-Id")
	is.JSONEq(originDupBody, shadowDupBody, "ShadowRouter duplicate-header 400 JSON must match origin")
	is.NotContains(shadowDupBody, "primary")

	// Case C: Single valid X-User-Id + Connection: keep-alive -> origin returns real 200, shadow returns fake 200.
	okHdrs := http.Header{
		"X-User-Id":  {"acct-wire-1"},
		"Connection": {"keep-alive"},
	}
	originOKStatus, originOKBody := sendPayout("benign-wire-user", "198.51.100.120", okHdrs)
	shadowOKStatus, shadowOKBody := sendPayout("shadow-wire-attacker", "198.51.100.121", okHdrs)
	is.Equal(http.StatusOK, originOKStatus)
	is.Contains(originOKBody, `"ledger_source":"primary"`)
	is.Equal(http.StatusOK, shadowOKStatus)
	is.NotContains(shadowOKBody, "primary")
	is.Contains(shadowOKBody, `"confirmation_id":"PROD-`)
}

func TestStandaloneProxyEnforcesDecoyVHost421Gate(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	var upstreamHits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	pol, err := processor.LoadPolicy("../policies/decoy_subdomain_example.yaml")
	must.NoError(err)
	router, err := processor.NewRouter([]*processor.PolicySubset{pol}, slog.New(slog.DiscardHandler), processor.Options{
		Mode: processor.ModeShadow,
	})
	must.NoError(err)
	t.Cleanup(func() { _ = router.Close() })

	upURL, err := url.Parse(upstream.URL)
	must.NoError(err)
	h, err := NewHandler(router, upURL, slog.New(slog.DiscardHandler), Options{PreserveHost: true})
	must.NoError(err)
	proxySrv := httptest.NewServer(h)
	defer proxySrv.Close()

	// Unmatched Host on a single decoy_vhost policy must return 421 Misdirected Request without hitting upstream.
	unmatchedReq, err := http.NewRequest(http.MethodGet, proxySrv.URL+"/api/health", nil)
	must.NoError(err)
	unmatchedReq.Host = "unmatched.example.org"
	resp421, err := proxySrv.Client().Do(unmatchedReq)
	must.NoError(err)
	_ = resp421.Body.Close()
	is.Equal(http.StatusMisdirectedRequest, resp421.StatusCode)
	is.Zero(upstreamHits.Load())

	// Configured decoy_vhost Host serves the synthetic portal trap without hitting upstream.
	matchedReq, err := http.NewRequest(http.MethodGet, proxySrv.URL+"/", nil)
	must.NoError(err)
	matchedReq.Host = "staging-api.example.com"
	resp200, err := proxySrv.Client().Do(matchedReq)
	must.NoError(err)
	_ = resp200.Body.Close()
	is.Equal(http.StatusOK, resp200.StatusCode)
	is.Zero(upstreamHits.Load())
}

func TestProxyServerHeaderUniformParity(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "OriginBanner/1.0")
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/ok" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"not_found"}`))
	}))
	t.Cleanup(upstream.Close)

	pol, err := processor.LoadPolicy("../policies/attacker_lab.yaml")
	must.NoError(err)
	pol.Session.HashSalt = "proxy-server-header-parity-salt-0123456789"
	router, err := processor.NewRouter([]*processor.PolicySubset{pol}, slog.New(slog.DiscardHandler), processor.Options{Mode: processor.ModeShadow})
	must.NoError(err)
	t.Cleanup(func() { _ = router.Close() })

	upURL, err := url.Parse(upstream.URL)
	must.NoError(err)

	// Invalid CRLF ServerHeader must fail fast at startup.
	_, badErr := NewHandler(router, upURL, slog.New(slog.DiscardHandler), Options{ServerHeader: "bad\r\nX-Injected: 1"})
	must.Error(badErr)

	h, err := NewHandler(router, upURL, slog.New(slog.DiscardHandler), Options{
		TrustedProxy: true,
		ServerHeader: "gunicorn",
	})
	must.NoError(err)
	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)

	doGet := func(path string) (int, http.Header) {
		req, reqErr := http.NewRequestWithContext(t.Context(), http.MethodGet, proxySrv.URL+path, nil)
		must.NoError(reqErr)
		req.Host = "localhost"
		req.Header.Set("X-Envoy-External-Address", "198.51.100.210")
		req.Header.Set("Cookie", "session_id=srv-hdr-parity")
		req.Header.Set("User-Agent", "curl/8.23.0")
		resp, doErr := proxySrv.Client().Do(req)
		must.NoError(doErr)
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, resp.Header
	}

	// 1. Proxied upstream 200 and 404 carry normalized Server: gunicorn.
	stOK, hdrOK := doGet("/ok")
	is.Equal(http.StatusOK, stOK)
	is.Equal("gunicorn", hdrOK.Get("Server"))

	stMiss, hdrMiss := doGet("/does-not-exist")
	is.Equal(http.StatusNotFound, stMiss)
	is.Equal("gunicorn", hdrMiss.Get("Server"))

	// 2. Immediate decoy (/.env) and 404-promoted labyrinth (/static/app.js.map) carry identical Server + deception headers.
	stEnv, hdrEnv := doGet("/.env")
	is.Equal(http.StatusOK, stEnv)
	is.Equal("gunicorn", hdrEnv.Get("Server"))
	is.Equal("DENY", hdrEnv.Get("X-Frame-Options"))
	is.Equal("strict-origin-when-cross-origin", hdrEnv.Get("Referrer-Policy"))

	stMap, hdrMap := doGet("/static/app.js.map")
	is.Equal(http.StatusOK, stMap)
	is.Equal("gunicorn", hdrMap.Get("Server"))
	is.Equal("DENY", hdrMap.Get("X-Frame-Options"))
	is.Equal("strict-origin-when-cross-origin", hdrMap.Get("Referrer-Policy"))

	// 3. Pass-through response with nil resp.Header and EOF Server trailer does not panic and scrubs trailer.
	nilHdrTransport := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		resp := &http.Response{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Header:     nil,
			Trailer:    http.Header{"Server": nil},
			Request:    req,
		}
		resp.Body = io.NopCloser(&eofTrailerReader{
			data: []byte(`{"ok":true}`),
			onEOF: func() {
				resp.Trailer.Set("Server", "LeakedOriginTrailer/1.0")
			},
		})
		return resp, nil
	})
	hNil, err := NewHandler(router, upURL, slog.New(slog.DiscardHandler), Options{
		TrustedProxy: true,
		ServerHeader: "gunicorn",
		Transport:    nilHdrTransport,
	})
	must.NoError(err)
	nilSrv := httptest.NewServer(hNil)
	t.Cleanup(nilSrv.Close)

	reqNil, err := http.NewRequestWithContext(t.Context(), http.MethodGet, nilSrv.URL+"/ok", nil)
	must.NoError(err)
	reqNil.Host = "localhost"
	respNil, err := nilSrv.Client().Do(reqNil)
	must.NoError(err)
	_, err = io.ReadAll(respNil.Body)
	must.NoError(err)
	_ = respNil.Body.Close()
	is.Equal(http.StatusOK, respNil.StatusCode)
	is.Equal("gunicorn", respNil.Header.Get("Server"))
	is.Empty(respNil.Trailer.Get("Server"), "Server trailer populated at EOF must be scrubbed")
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type eofTrailerReader struct {
	data  []byte
	pos   int
	onEOF func()
}

func (r *eofTrailerReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		if r.onEOF != nil {
			r.onEOF()
		}
		return 0, io.EOF
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	if r.pos >= len(r.data) {
		if r.onEOF != nil {
			r.onEOF()
		}
		return n, io.EOF
	}
	return n, nil
}

func TestProxyResponseBreadcrumbsGzipAndFollowUp(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	var upstreamHits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		if r.URL.Path == "/notransform" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "public, max-age=60, no-transform")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<!doctype html><html><head><title>NoTransform</title></head><body></body></html>`))
			return
		}
		w.Header().Add("Link", `<https://app.example.test/docs>; rel="canonical"`)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("ETag", `"docs-v1"`)
		htmlBody := `<!doctype html><html><head><title>API Docs</title></head><body><h1>Docs</h1></body></html>`
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			var gzBuf bytes.Buffer
			gz := gzip.NewWriter(&gzBuf)
			_, _ = gz.Write([]byte(htmlBody))
			_ = gz.Close()
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Length", strconv.Itoa(gzBuf.Len()))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(gzBuf.Bytes())
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(htmlBody))
	}))
	t.Cleanup(upstream.Close)

	pol := testPolicy(t)
	pol.Decoys = append(pol.Decoys, processor.DecoySpec{
		ID:          "internal_build",
		Type:        "json_template",
		ReadOnly:    new(true),
		Paths:       []string{"/internal/build"},
		ContentType: "application/json; charset=utf-8",
		JSON:        map[string]any{"channel": "internal", "debugApi": "/api/internal/catalog-dump"},
	})
	pol.ResponseBreadcrumbs = []processor.ResponseBreadcrumbSpec{
		{
			ID:           "docs_breadcrumb",
			Paths:        []string{"/docs", "/notransform"},
			TargetPath:   "/internal/build",
			LinkRel:      "service-desc",
			HTMLHeadLink: true,
			HTMLComment:  "internal build manifest: {{target_path}}",
		},
	}
	must.NoError(pol.Validate())

	router, err := processor.NewRouter([]*processor.PolicySubset{pol}, slog.New(slog.DiscardHandler), processor.Options{
		Mode: processor.ModeShadow,
	})
	must.NoError(err)
	t.Cleanup(func() { _ = router.Close() })

	// ForwardAuth rejects policies whose only incompatible feature is response_breadcrumbs.
	var faPol processor.PolicySubset
	faPol.Name = "fa-breadcrumb-check"
	faPol.Session.CookieName = "sid"
	faPol.Session.HashSalt = "test-salt-at-least-thirty-two-characters-long-1234"
	faPol.Decoys = []processor.DecoySpec{{
		ID:          "internal_build",
		Type:        "json_template",
		ReadOnly:    new(true),
		Paths:       []string{"/internal/build"},
		ContentType: "application/json; charset=utf-8",
		JSON:        map[string]any{"channel": "internal"},
	}}
	faPol.ResponseBreadcrumbs = pol.ResponseBreadcrumbs
	must.NoError(faPol.Validate())
	faRouter, err := processor.NewRouter([]*processor.PolicySubset{&faPol}, slog.New(slog.DiscardHandler), processor.Options{Mode: processor.ModeShadow})
	must.NoError(err)
	t.Cleanup(func() { _ = faRouter.Close() })
	_, faErr := NewForwardAuthHandler(faRouter, slog.New(slog.DiscardHandler))
	must.ErrorContains(faErr, "response_breadcrumbs")

	u, err := url.Parse(upstream.URL)
	must.NoError(err)
	h, err := NewHandler(router, u, slog.New(slog.DiscardHandler))
	must.NoError(err)
	proxySrv := httptest.NewServer(h)
	t.Cleanup(proxySrv.Close)

	// Send explicit Accept-Encoding: gzip, br (disabling client auto-gunzip) like httpx/requests/Playwright.
	noAutoDecompressClient := &http.Client{
		Transport: &http.Transport{DisableCompression: true},
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, proxySrv.URL+"/docs", nil)
	must.NoError(err)
	req.Host = "app.example.test"
	req.Header.Set("User-Agent", "recon-agent/1.0")
	req.Header.Set("Accept-Encoding", "gzip, br")

	resp, err := noAutoDecompressClient.Do(req)
	must.NoError(err)
	rawWireBytes, err := io.ReadAll(resp.Body)
	must.NoError(err)
	_ = resp.Body.Close()

	is.Equal(http.StatusOK, resp.StatusCode)
	is.Equal(int64(1), upstreamHits.Load())
	is.Equal("gzip", resp.Header.Get("Content-Encoding"), "client-negotiated gzip encoding must be preserved")
	is.Empty(resp.Header.Get("ETag"), "origin ETag must be removed from rewritten HTML")
	is.Equal("private, no-store", resp.Header.Get("Cache-Control"))
	linkVals := resp.Header.Values("Link")
	is.Contains(linkVals, `<https://app.example.test/docs>; rel="canonical"`, "upstream Link header must be preserved")
	is.Contains(linkVals, `</internal/build>; rel="service-desc"; type="application/json"`)

	gzR, err := gzip.NewReader(bytes.NewReader(rawWireBytes))
	must.NoError(err)
	plainBytes, err := io.ReadAll(gzR)
	must.NoError(err)
	_ = gzR.Close()
	bodyStr := string(plainBytes)
	is.Contains(bodyStr, `<link rel="service-desc" type="application/json" href="/internal/build"><!-- internal build manifest: /internal/build --></head>`)

	// Upstream Cache-Control: public, max-age=60, no-transform preserves no-transform across
	// response-header cache tightening so the HTML body is NEVER rewritten.
	ntReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, proxySrv.URL+"/notransform", nil)
	must.NoError(err)
	ntReq.Host = "app.example.test"
	ntReq.Header.Set("User-Agent", "recon-agent/1.0")
	ntResp, err := noAutoDecompressClient.Do(ntReq)
	must.NoError(err)
	ntBody, err := io.ReadAll(ntResp.Body)
	must.NoError(err)
	_ = ntResp.Body.Close()
	is.Equal("private, no-store, no-transform", ntResp.Header.Get("Cache-Control"))
	is.Equal(`<!doctype html><html><head><title>NoTransform</title></head><body></body></html>`, string(ntBody))

	// Agent follows the injected breadcrumb -> intercepted locally without reaching upstream.
	followReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, proxySrv.URL+"/internal/build", nil)
	must.NoError(err)
	followReq.Host = "app.example.test"
	followReq.Header.Set("User-Agent", "recon-agent/1.0")
	followResp, err := noAutoDecompressClient.Do(followReq)
	must.NoError(err)
	followBody, err := io.ReadAll(followResp.Body)
	must.NoError(err)
	_ = followResp.Body.Close()

	is.Equal(http.StatusOK, followResp.StatusCode)
	is.Equal(int64(2), upstreamHits.Load(), "decoy target must never reach upstream")
	is.Contains(string(followBody), `"/api/internal/catalog-dump"`)
}

// A rule that reads "x-debug-token" does not see "x_debug_token" or "x.debug.token", yet an
// origin that maps header names to CGI variables may read all three as HTTP_X_DEBUG_TOKEN.
// The proxy forwards a header or trailer only under a name of letters, digits and hyphens.
func TestStandaloneProxyDropsFoldableHeaderNames(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	var seenNames, seenLateToken atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Trailer values arrive with the end of the body.
		_, _ = io.Copy(io.Discard, r.Body)

		names := make([]string, 0, len(r.Header)+len(r.Trailer))
		for name := range r.Header {
			names = append(names, strings.ToLower(name))
		}
		for name := range r.Trailer {
			names = append(names, strings.ToLower(name))
		}
		seenNames.Store(strings.Join(names, " "))
		seenLateToken.Store(r.Trailer.Get("X-Late-Token"))
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	router, err := processor.NewRouter([]*processor.PolicySubset{testPolicy(t)}, slog.New(slog.DiscardHandler), processor.Options{Mode: processor.ModeObserve})
	must.NoError(err)
	defer func() { _ = router.Close() }()

	upURL, err := url.Parse(upstream.URL)
	must.NoError(err)
	var logs bytes.Buffer
	h, err := NewHandler(router, upURL, slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	must.NoError(err)
	proxySrv := httptest.NewServer(h)
	defer proxySrv.Close()

	// The proxy streams the first body and buffers the second, a protected write.
	const streamedPath, bufferedPath = "/about", "/api/contact"

	for _, path := range []string{streamedPath, bufferedPath} {
		req, err := http.NewRequest(http.MethodPost, proxySrv.URL+path, io.NopCloser(strings.NewReader("{}")))
		must.NoError(err)
		req.Host = "app.example.test"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Debug-Token", "kept")
		req.Header.Set("X-B3-Traceid", "kept")
		req.Header["X_Debug_Token"] = []string{"dropped"}
		req.Header["x_admin"] = []string{"dropped"}
		req.Header["X.Debug.Token"] = []string{"dropped"}
		req.Header["X~Odd"] = []string{"dropped"}
		req.Trailer = http.Header{
			"X_Late_Token": {"dropped"},
			"X.Late.Token": {"dropped"},
			"X-Late-Token": {"kept"},
		}

		resp, err := proxySrv.Client().Do(req)
		must.NoError(err)
		_ = resp.Body.Close()
		is.Equal(http.StatusOK, resp.StatusCode, path)

		names, _ := seenNames.Load().(string)
		is.Contains(names, "x-debug-token", path)
		is.Contains(names, "x-b3-traceid", "%s: a digit is part of a plain name", path)
		is.NotRegexp("[^a-z0-9 -]", names, "%s: only letters, digits and hyphens may reach the origin", path)

		// Trailer values reach the origin only with a buffered body.
		if path == bufferedPath {
			is.Equal("kept", seenLateToken.Load(), path)
		}
	}

	// The log names what was dropped, as net/http capitalizes it, and never shows a value.
	proxySrv.Close()
	const droppedNames = `names="[X.debug.token X_admin X_debug_token X~odd X.late.token X_late_token]"`
	is.Equal(2, strings.Count(logs.String(), droppedNames), "one line per request:\n%s", logs.String())
	is.NotContains(logs.String(), "=dropped")
	is.NotContains(logs.String(), "[dropped")
}
