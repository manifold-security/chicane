package processor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var reUUIDv4 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestValidateDeceptionHeadersConfig(t *testing.T) {
	t.Parallel()
	must := require.New(t)

	// Valid configuration passes.
	must.NoError(validateDeceptionHeadersConfig(DeceptionHeadersConfig{
		Headers: map[string]string{
			"X-Powered-By":    "Next.js",
			"x-frame-options": "DENY",
			"referrer-policy": "strict-origin-when-cross-origin",
		},
		RequestIDHeader: "x-request-id",
	}))

	cases := []struct {
		name string
		cfg  DeceptionHeadersConfig
	}{
		{
			name: "hop-by-hop connection",
			cfg:  DeceptionHeadersConfig{Headers: map[string]string{"Connection": "keep-alive"}},
		},
		{
			name: "hop-by-hop transfer-encoding",
			cfg:  DeceptionHeadersConfig{Headers: map[string]string{"transfer-encoding": "chunked"}},
		},
		{
			name: "proxy prefix",
			cfg:  DeceptionHeadersConfig{Headers: map[string]string{"proxy-connection": "keep-alive"}},
		},
		{
			name: "cache-control forbidden",
			cfg:  DeceptionHeadersConfig{Headers: map[string]string{"cache-control": "public, max-age=60"}},
		},
		{
			name: "set-cookie forbidden",
			cfg:  DeceptionHeadersConfig{Headers: map[string]string{"set-cookie": "sid=abc"}},
		},
		{
			name: "content-type forbidden",
			cfg:  DeceptionHeadersConfig{Headers: map[string]string{"content-type": "text/html"}},
		},
		{
			name: "etag forbidden in static map",
			cfg:  DeceptionHeadersConfig{Headers: map[string]string{"etag": `"abc"`}},
		},
		{
			name: "clear-site-data forbidden",
			cfg:  DeceptionHeadersConfig{Headers: map[string]string{"Clear-Site-Data": `"cookies"`}},
		},
		{
			name: "strict-transport-security forbidden",
			cfg:  DeceptionHeadersConfig{Headers: map[string]string{"Strict-Transport-Security": "max-age=0"}},
		},
		{
			name: "refresh forbidden",
			cfg:  DeceptionHeadersConfig{Headers: map[string]string{"Refresh": "0; url=https://evil.example"}},
		},
		{
			name: "alt-svc forbidden",
			cfg:  DeceptionHeadersConfig{Headers: map[string]string{"Alt-Svc": `h3=":443"`}},
		},
		{
			name: "nel forbidden",
			cfg:  DeceptionHeadersConfig{Headers: map[string]string{"NEL": `{"report_to":"default"}`}},
		},
		{
			name: "report-to forbidden",
			cfg:  DeceptionHeadersConfig{Headers: map[string]string{"Report-To": `{"group":"default"}`}},
		},
		{
			name: "server forbidden",
			cfg:  DeceptionHeadersConfig{Headers: map[string]string{"Server": "nginx"}},
		},
		{
			name: "x-next-cursor forbidden",
			cfg:  DeceptionHeadersConfig{RequestIDHeader: "x-next-cursor"},
		},
		{
			name: "server request_id_header forbidden",
			cfg:  DeceptionHeadersConfig{RequestIDHeader: "Server"},
		},
		{
			name: "cors prefix forbidden",
			cfg:  DeceptionHeadersConfig{Headers: map[string]string{"access-control-allow-origin": "*"}},
		},
		{
			name: "oracle prefix x-defense forbidden",
			cfg:  DeceptionHeadersConfig{Headers: map[string]string{"x-defense-mode": "shadow"}},
		},
		{
			name: "oracle prefix x-decoy forbidden",
			cfg:  DeceptionHeadersConfig{Headers: map[string]string{"x-decoy-id": "env"}},
		},
		{
			name: "internal prefix x-chicane forbidden",
			cfg:  DeceptionHeadersConfig{Headers: map[string]string{"x-chicane-test": "1"}},
		},
		{
			name: "pseudo header rejected",
			cfg:  DeceptionHeadersConfig{Headers: map[string]string{":status": "200"}},
		},
		{
			name: "invalid header name with underscore",
			cfg:  DeceptionHeadersConfig{Headers: map[string]string{"x_custom": "val"}},
		},
		{
			name: "crlf injection in value",
			cfg:  DeceptionHeadersConfig{Headers: map[string]string{"x-powered-by": "Next.js\r\nSet-Cookie: a=1"}},
		},
		{
			name: "leading or trailing whitespace in value",
			cfg:  DeceptionHeadersConfig{Headers: map[string]string{"x-powered-by": " Next.js "}},
		},
		{
			name: "empty value",
			cfg:  DeceptionHeadersConfig{Headers: map[string]string{"x-powered-by": ""}},
		},
		{
			name: "case-insensitive duplicate key",
			cfg:  DeceptionHeadersConfig{Headers: map[string]string{"X-Powered-By": "Next.js", "x-powered-by": "Express"}},
		},
		{
			name: "request_id_header collides with static headers",
			cfg: DeceptionHeadersConfig{
				Headers:         map[string]string{"X-Request-Id": "static"},
				RequestIDHeader: "x-request-id",
			},
		},
		{
			name: "forbidden request_id_header",
			cfg:  DeceptionHeadersConfig{RequestIDHeader: "x-defense-trace"},
		},
		{
			name: "too many headers",
			cfg: func() DeceptionHeadersConfig {
				m := make(map[string]string, maxDeceptionHeaders+1)
				for i := range maxDeceptionHeaders + 1 {
					m[fmt.Sprintf("x-custom-%d", i)] = "ok"
				}
				return DeceptionHeadersConfig{Headers: m}
			}(),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			require.Error(t, validateDeceptionHeadersConfig(tc.cfg))
		})
	}
}

func TestParsePolicyBytesDeceptionHeadersStrictYAML(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	validYAML := `
name: realism-test
hosts:
  - app.example.com
session:
  cookie_name: sid
deception_headers:
  headers:
    x-powered-by: Next.js
    x-frame-options: DENY
  request_id_header: x-request-id
decoys:
  - id: env-bait
    type: text_template
    paths: ["/.env"]
    body: "REQ={{persona_request_id}}\nNOW={{persona_now_rfc3339}}\n"
`
	pol, err := ParsePolicyBytes([]byte(validYAML))
	must.NoError(err)
	is.Equal("Next.js", pol.DeceptionHeaders.Headers["x-powered-by"])
	is.Equal("x-request-id", pol.DeceptionHeaders.RequestIDHeader)

	badDocs := []string{
		"name: bad\nsession:\n  cookie_name: sid\ndeception_headers: null\ndecoys:\n  - id: a\n    type: text_template\n    paths: ['/.env']\n    body: hi\n",
		"name: bad\nsession:\n  cookie_name: sid\ndeception_headers:\n  unknown_key: true\ndecoys:\n  - id: a\n    type: text_template\n    paths: ['/.env']\n    body: hi\n",
		"name: bad\nsession:\n  cookie_name: sid\ndeception_headers:\n  headers:\n    x-powered-by: null\ndecoys:\n  - id: a\n    type: text_template\n    paths: ['/.env']\n    body: hi\n",
		"name: bad\nsession:\n  cookie_name: sid\ndeception_headers:\n  headers:\n    x-build-date: !!timestamp 2026-12-16\ndecoys:\n  - id: a\n    type: text_template\n    paths: ['/.env']\n    body: hi\n",
		"name: bad\nsession:\n  cookie_name: sid\ndeception_headers:\n  headers:\n    x-powered-by: !!binary TmV4dC5qcw==\ndecoys:\n  - id: a\n    type: text_template\n    paths: ['/.env']\n    body: hi\n",
		"name: bad\nsession:\n  cookie_name: sid\ndeception_headers:\n  request_id_header: null\ndecoys:\n  - id: a\n    type: text_template\n    paths: ['/.env']\n    body: hi\n",
		"name: bad\nsession:\n  cookie_name: sid\ndeception_headers:\n  request_id_header: \"\"\ndecoys:\n  - id: a\n    type: text_template\n    paths: ['/.env']\n    body: hi\n",
	}
	for _, doc := range badDocs {
		_, err := ParsePolicyBytes([]byte(doc))
		must.Error(err)
	}
}

func TestDeceptionHeadersAndPersonaTokensParity(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	polYAML := `
name: realism-parity
hosts:
  - staging.example.com
session:
  cookie_name: sid
  cdn_form_proof:
    enabled: true
    mint_path: /_chicane/proof
deception_headers:
  headers:
    X-Powered-By: Next.js
    x-frame-options: DENY
    referrer-policy: strict-origin-when-cross-origin
  request_id_header: x-request-id
decoy_vhost:
  enabled: true
  site_name: Example Staging
  robots_disallow_all: true
decoys:
  - id: status-json
    type: json_template
    paths: ["/internal/status.json"]
    content_type: application/json; charset=utf-8
    json:
      env: "{{persona_env_id}}"
      observed_at: "{{persona_now_rfc3339}}"
      request_id: "{{persona_request_id}}"
  - id: lab-bait
    type: paginated_labyrinth
    paths: ["/api/v2/internal/leases"]
    labyrinth:
      hop_paths: ["/api/v2/internal/leases"]
      page_size: 2
      meta_note_template: "shard={{shard}} req={{persona_request_id}}"
`
	pol, err := ParsePolicyBytes([]byte(polYAML))
	must.NoError(err)
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"

	srv := NewServer(pol, nil, Options{Mode: ModeShadow})
	defer srv.Close()

	// 1. Standalone HTTP adapter GET on synthetic decoy: headers + request_id body correlation.
	hdrs := map[string]string{
		"host":   "staging.example.com",
		"cookie": "sid=attacker-session-1",
	}
	_, res1 := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/status.json", hdrs, true)
	must.NotNil(res1.Immediate)
	is.Equal(http.StatusOK, res1.Immediate.StatusCode)
	is.Equal("Next.js", res1.Immediate.Headers["x-powered-by"])
	is.Equal("DENY", res1.Immediate.Headers["x-frame-options"])
	is.Equal("strict-origin-when-cross-origin", res1.Immediate.Headers["referrer-policy"])
	is.Equal("no-store", res1.Immediate.Headers["cache-control"])
	is.Equal("nosniff", res1.Immediate.Headers["x-content-type-options"])
	reqID1 := res1.Immediate.Headers["x-request-id"]
	is.Regexp(reUUIDv4, reqID1)

	var body1 map[string]string
	must.NoError(json.Unmarshal(res1.Immediate.Body, &body1))
	is.Equal(reqID1, body1["request_id"])
	_, err = time.Parse(time.RFC3339, body1["observed_at"])
	must.NoError(err)

	// 2. Second request keeps identical persona env_id and rotates request_id.
	_, res2 := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/status.json", hdrs, true)
	must.NotNil(res2.Immediate)
	var body2 map[string]string
	must.NoError(json.Unmarshal(res2.Immediate.Body, &body2))
	is.Equal(body1["env"], body2["env"])
	is.NotEqual(body1["request_id"], body2["request_id"])
	is.Equal(res2.Immediate.Headers["x-request-id"], body2["request_id"])

	// 3. Labyrinth meta_note_template {{persona_request_id}} matches x-request-id header.
	_, labRes := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/leases", hdrs, true)
	must.NotNil(labRes.Immediate)
	is.Equal(http.StatusOK, labRes.Immediate.StatusCode)
	labReqID := labRes.Immediate.Headers["x-request-id"]
	is.Regexp(reUUIDv4, labReqID)
	var labPayload struct {
		Meta struct {
			Note string `json:"note"`
		} `json:"meta"`
	}
	must.NoError(json.Unmarshal(labRes.Immediate.Body, &labPayload))
	is.Contains(labPayload.Meta.Note, "req="+labReqID)

	// 4. 404 decoy_vhost fallback emits deception headers & request_id.
	_, res404 := srv.EvaluateHTTPHeaders(http.MethodGet, "/does-not-exist", map[string]string{
		"host":   "staging.example.com",
		"accept": "application/json",
	}, true)
	must.NotNil(res404.Immediate)
	is.Equal(http.StatusNotFound, res404.Immediate.StatusCode)
	is.Equal("Next.js", res404.Immediate.Headers["x-powered-by"])
	is.Regexp(reUUIDv4, res404.Immediate.Headers["x-request-id"])

	// 5. /robots.txt, OPTIONS, and /_chicane/proof are NOT deception responses — no deception_headers injected.
	_, resRobots := srv.EvaluateHTTPHeaders(http.MethodGet, "/robots.txt", map[string]string{
		"host": "staging.example.com",
	}, true)
	must.NotNil(resRobots.Immediate)
	is.Equal(http.StatusOK, resRobots.Immediate.StatusCode)
	_, hasPBRobots := resRobots.Immediate.Headers["x-powered-by"]
	is.False(hasPBRobots)
	_, hasReqIDRobots := resRobots.Immediate.Headers["x-request-id"]
	is.False(hasReqIDRobots)

	_, resOpt := srv.EvaluateHTTPHeaders(http.MethodOptions, "/internal/status.json", map[string]string{
		"host": "staging.example.com",
	}, true)
	must.NotNil(resOpt.Immediate)
	_, hasPBOpt := resOpt.Immediate.Headers["x-powered-by"]
	is.False(hasPBOpt)

	_, resProof := srv.EvaluateHTTPHeaders(http.MethodGet, "/_chicane/proof", map[string]string{
		"host": "staging.example.com",
	}, true)
	must.NotNil(resProof.Immediate)
	_, hasPBProof := resProof.Immediate.Headers["x-powered-by"]
	is.False(hasPBProof)

	// 6. Envoy gRPC ext_proc Process stream emits identical deception_headers and correlated x-request-id.
	grpcStream := &stubExtProcStream{
		ctx: context.Background(),
		reqs: []*extprocv3.ProcessingRequest{
			{
				Request: &extprocv3.ProcessingRequest_RequestHeaders{
					RequestHeaders: &extprocv3.HttpHeaders{
						EndOfStream: true,
						Headers: &corev3.HeaderMap{
							Headers: []*corev3.HeaderValue{
								{Key: ":method", RawValue: []byte("GET")},
								{Key: ":path", RawValue: []byte("/internal/status.json")},
								{Key: "host", RawValue: []byte("staging.example.com")},
								{Key: "cookie", RawValue: []byte("sid=attacker-session-1")},
							},
						},
					},
				},
			},
		},
	}
	err = srv.Process(grpcStream)
	is.True(err == nil || errors.Is(err, io.EOF))
	must.Len(grpcStream.sent, 1)
	imm := grpcStream.sent[0].GetImmediateResponse()
	must.NotNil(imm)
	grpcHdrs := map[string]string{}
	for _, opt := range imm.GetHeaders().GetSetHeaders() {
		h := opt.GetHeader()
		grpcHdrs[strings.ToLower(h.GetKey())] = string(h.GetRawValue())
	}
	is.Equal("Next.js", grpcHdrs["x-powered-by"])
	is.Equal("DENY", grpcHdrs["x-frame-options"])
	is.Equal("strict-origin-when-cross-origin", grpcHdrs["referrer-policy"])
	is.Regexp(reUUIDv4, grpcHdrs["x-request-id"])

	var grpcBody map[string]string
	must.NoError(json.Unmarshal(imm.GetBody(), &grpcBody))
	is.Equal(grpcHdrs["x-request-id"], grpcBody["request_id"])
}

func TestScaffoldDecoyMirrorsSafeOriginHeaders(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	originHeaders := http.Header{}
	originHeaders.Set("X-Powered-By", "Next.js")
	originHeaders.Set("Server", "CloudFront")
	originHeaders.Set("X-Frame-Options", "SAMEORIGIN")
	originHeaders.Set("Referrer-Policy", "no-referrer")
	originHeaders.Set("X-Correlation-Id", "corr-12345")
	// Unsafe headers must never be mirrored into deception_headers.
	originHeaders.Set("Set-Cookie", "session=secret")
	originHeaders.Set("Cache-Control", "public, max-age=300")
	originHeaders.Set("Access-Control-Allow-Origin", "*")
	originHeaders.Set("X-Defense-Mode", "shadow")

	rawYAML, res, err := ScaffoldDecoyPolicyYAML(context.Background(), ScaffoldOptions{
		SourceURL:       "https://acme.example.com",
		HTMLContent:     `<html><head><title>Acme Cloud</title></head><body><script src="/_next/static/app.js"></script></body></html>`,
		ResponseHeaders: originHeaders,
		DecoyHosts:      []string{"staging-api.acme.example.com"},
	})
	must.NoError(err)
	is.Equal(100, res.CoveragePercent)
	is.Equal("x-correlation-id", res.Fingerprint.RequestIDHeader)
	is.Equal("Next.js", res.Fingerprint.OriginHeaders["x-powered-by"])
	_, hasServer := res.Fingerprint.OriginHeaders["server"]
	is.False(hasServer, "Server header must not be mirrored because Envoy overwrites it by default")
	is.Equal("SAMEORIGIN", res.Fingerprint.OriginHeaders["x-frame-options"])
	is.Equal("no-referrer", res.Fingerprint.OriginHeaders["referrer-policy"])
	_, hasCookie := res.Fingerprint.OriginHeaders["set-cookie"]
	is.False(hasCookie)

	pol, err := ParsePolicyBytes(rawYAML)
	must.NoError(err)
	is.Equal("x-correlation-id", pol.DeceptionHeaders.RequestIDHeader)
	is.Equal("Next.js", pol.DeceptionHeaders.Headers["x-powered-by"])
	_, hasPolServer := pol.DeceptionHeaders.Headers["server"]
	is.False(hasPolServer)
	_, hasSetCookie := pol.DeceptionHeaders.Headers["set-cookie"]
	is.False(hasSetCookie)

	// When fetched HTTP headers omit X-Powered-By and request-ID headers, preserve observed absence.
	minimalHeaders := http.Header{}
	minimalHeaders.Set("Referrer-Policy", "no-referrer")
	rawMinYAML, resMin, err := ScaffoldDecoyPolicyYAML(context.Background(), ScaffoldOptions{
		SourceURL:       "https://acme.example.com",
		HTMLContent:     `<html><body><script src="/_next/static/app.js"></script></body></html>`,
		ResponseHeaders: minimalHeaders,
		DecoyHosts:      []string{"staging-api.acme.example.com"},
	})
	must.NoError(err)
	is.Equal("nextjs", resMin.Fingerprint.Framework)
	_, hasObservedPB := resMin.Fingerprint.OriginHeaders["x-powered-by"]
	is.False(hasObservedPB)
	is.Empty(resMin.Fingerprint.RequestIDHeader)
	polMin, err := ParsePolicyBytes(rawMinYAML)
	must.NoError(err)
	is.Empty(polMin.DeceptionHeaders.RequestIDHeader)
	is.Equal("no-referrer", polMin.DeceptionHeaders.Headers["referrer-policy"])

	// Multi-line Referrer-Policy values are joined in wire order so the browser's last directive wins.
	multiRef := http.Header{}
	multiRef.Add("Referrer-Policy", "unsafe-url")
	multiRef.Add("Referrer-Policy", "no-referrer")
	fpMultiRef := ExtractSiteFingerprint("https://acme.example.com", `<html><body>hi</body></html>`, multiRef)
	is.Equal("unsafe-url, no-referrer", fpMultiRef.OriginHeaders["referrer-policy"])

	// HTML-only input (nil ResponseHeaders) invents NO deception_headers tells.
	rawHTMLOnly, _, err := ScaffoldDecoyPolicyYAML(context.Background(), ScaffoldOptions{
		SourceURL:   "https://acme.example.com",
		HTMLContent: `<html><body><script src="/_next/static/app.js"></script></body></html>`,
		DecoyHosts:  []string{"staging-api.acme.example.com"},
	})
	must.NoError(err)
	polHTMLOnly, err := ParsePolicyBytes(rawHTMLOnly)
	must.NoError(err)
	is.Empty(polHTMLOnly.DeceptionHeaders.Headers)
	is.Empty(polHTMLOnly.DeceptionHeaders.RequestIDHeader)
}

func TestValidateDeceptionHeadersYAMLDepthLimit(t *testing.T) {
	t.Parallel()
	var b strings.Builder
	b.WriteString("name: deep-merge\nsession:\n  cookie_name: sid\ndecoys:\n  - id: a\n    type: text_template\n    paths: ['/.env']\n    body: hi\ndeception_headers:\n  headers:\n")
	for i := range 70 {
		b.WriteString(strings.Repeat("  ", i+2))
		b.WriteString("<<:\n")
	}
	b.WriteString(strings.Repeat("  ", 72))
	b.WriteString("x-frame-options: DENY\n")
	_, err := ParsePolicyBytes([]byte(b.String()))
	require.Error(t, err)
}

// TestExamplePoliciesDeceptionHeadersMatchOriginSnapshots ensures example site policies
// only emit deception_headers aligned with expected origin snapshots, preventing decoy-only tells.
func TestExamplePoliciesDeceptionHeadersMatchOriginSnapshots(t *testing.T) {
	t.Parallel()

	originSnapshots := []struct {
		policyPath string
		headers    http.Header
	}{
		{
			policyPath: "../policies/saas_scanner_site.yaml",
			headers: http.Header{
				"X-Frame-Options":           {"DENY"},
				"Referrer-Policy":           {"strict-origin-when-cross-origin"},
				"Permissions-Policy":        {"camera=(), microphone=(), geolocation=(), interest-cohort=()"},
				"Strict-Transport-Security": {"max-age=31536000; includeSubDomains"},
				"X-Content-Type-Options":    {"nosniff"},
			},
		},
		{
			policyPath: "../policies/marketing_site.yaml",
			headers: http.Header{
				"Referrer-Policy":           {"strict-origin-when-cross-origin"},
				"Permissions-Policy":        {"camera=(), microphone=(), geolocation=(), browsing-topics=()"},
				"Strict-Transport-Security": {"max-age=31536000"},
				"X-Content-Type-Options":    {"nosniff"},
			},
		},
	}

	for _, tc := range originSnapshots {
		t.Run(tc.policyPath, func(t *testing.T) {
			t.Parallel()
			must := require.New(t)
			is := assert.New(t)

			pol, err := LoadPolicy(tc.policyPath)
			must.NoError(err)

			for k, v := range pol.DeceptionHeaders.Headers {
				observed := tc.headers.Values(k)
				must.NotEmpty(observed, "policy %s sets deception_headers.headers[%q], which is absent from the real origin snapshot", tc.policyPath, k)
				is.Equal(strings.Join(observed, ", "), v, "policy %s deception_headers.headers[%q] drifts from observed real origin value", tc.policyPath, k)
			}
			if reqIDHdr := pol.DeceptionHeaders.RequestIDHeader; reqIDHdr != "" {
				must.NotEmpty(tc.headers.Values(reqIDHdr), "policy %s sets request_id_header %q, which is absent from the real origin snapshot", tc.policyPath, reqIDHdr)
			}
		})
	}
}

func TestDecoySubdomainPolicyLoadsInMultiHostRouter(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	scannerPol, err := LoadPolicy("../policies/saas_scanner_site.yaml")
	must.NoError(err)
	mktPol, err := LoadPolicy("../policies/marketing_site.yaml")
	must.NoError(err)
	decoyPol, err := LoadPolicy("../policies/decoy_subdomain_example.yaml")
	must.NoError(err)

	for _, p := range []*PolicySubset{scannerPol, mktPol, decoyPol} {
		p.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	}

	router, err := NewRouter([]*PolicySubset{scannerPol, mktPol, decoyPol}, nil, Options{Mode: ModeShadow})
	must.NoError(err)
	defer router.Close()

	_, _, dec := router.EvaluateHTTPHeaders(
		"staging-api.example.com",
		http.MethodGet,
		"/internal/sts/credentials",
		map[string]string{
			"host":                     "staging-api.example.com",
			"x-envoy-external-address": "198.51.100.42",
			"user-agent":               "curl/8.7.1",
		},
		true,
	)
	must.NotNil(dec.Immediate)
	is.Equal(http.StatusOK, dec.Immediate.StatusCode)
	is.Equal("DENY", dec.Immediate.Headers["x-frame-options"])
	is.Equal("strict-origin-when-cross-origin", dec.Immediate.Headers["referrer-policy"])
	is.Equal("camera=(), microphone=(), geolocation=(), interest-cohort=()", dec.Immediate.Headers["permissions-policy"])
	_, hasPB := dec.Immediate.Headers["x-powered-by"]
	is.False(hasPB)
	_, hasReqID := dec.Immediate.Headers["x-request-id"]
	is.False(hasReqID)

	scannerSrv := router.SelectServer("scanner.example.com")
	mktSrv := router.SelectServer("www.example.com")
	must.NotNil(scannerSrv)
	must.NotNil(mktSrv)
	reasonS, enforcedS, hitS, _ := scannerSrv.lookupCanaryIPTaintLocal(scannerSrv.HashIPForDecision("198.51.100.42"), time.Now())
	reasonM, enforcedM, hitM, _ := mktSrv.lookupCanaryIPTaintLocal(mktSrv.HashIPForDecision("198.51.100.42"), time.Now())
	is.True(hitS && enforcedS)
	is.Contains(reasonS, "cross_policy:staging-decoy-subdomain:")
	is.True(hitM && enforcedM)
	is.Contains(reasonM, "cross_policy:staging-decoy-subdomain:")
}
