package processor

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

func baseBreadcrumbPolicy() *PolicySubset {
	var pol PolicySubset
	pol.Name = "breadcrumb-test"
	pol.Hosts = []string{"app.example.test"}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "breadcrumb-test-salt-at-least-32-characters-long"
	pol.Routing.StaticPrefixes = []string{"/static/"}
	pol.ScannerAllowlist = ScannerAllowlistConfig{
		CIDRs: []string{"198.51.100.10/32"},
	}
	pol.Decoys = []DecoySpec{
		{
			ID:          "build-info",
			Type:        "json_template",
			ReadOnly:    new(true),
			Paths:       []string{"/internal/build"},
			ContentType: "application/json; charset=utf-8",
			JSON:        map[string]any{"channel": "internal", "debugApi": "/internal/export"},
		},
		{
			ID:    "export-lab",
			Type:  "paginated_labyrinth",
			Paths: []string{"/internal/export"},
			Labyrinth: &LabyrinthConfig{
				HopPaths: []string{"/internal/export"},
				PageSize: 3,
			},
		},
		{
			ID:                 "shadow-only",
			Type:               "stateful_shadow_crud",
			Paths:              []string{"/api/orders"},
			ConfirmationPrefix: "ORD-",
			PersistFields:      []string{"item"},
		},
		{
			ID:    "probe-bait",
			Type:  "intent_probe",
			Paths: []string{"/internal/portal"},
			IntentProbe: &IntentProbeConfig{
				CallbackPath:   "/.well-known/intent",
				BaitBody:       "verify {{CALLBACK_URL}}",
				DisruptionBody: "stop",
			},
		},
	}
	pol.ResponseBreadcrumbs = []ResponseBreadcrumbSpec{
		{
			ID:           "docs-cue",
			Paths:        []string{"/", "/docs"},
			PathPrefixes: []string{"/docs/"},
			TargetPath:   "/internal/build",
			LinkRel:      "service-desc",
			Headers:      map[string]string{"X-Api-Manifest": "{{target_path}}"},
			HTMLHeadLink: true,
			HTMLComment:  "build manifest: {{target_path}}",
		},
		{
			ID:          "lab-only-cue",
			Paths:       []string{"/admin-login"},
			TargetPath:  "/internal/export",
			LinkRel:     "alternate",
			HTMLComment: "audit export: {{target_path}}",
		},
	}
	return &pol
}

func TestResponseBreadcrumbsValidation(t *testing.T) {
	t.Parallel()
	must := require.New(t)

	good := baseBreadcrumbPolicy()
	must.NoError(good.Validate())

	cases := []struct {
		name   string
		mutate func(p *PolicySubset)
		errSub string
	}{
		{
			name: "missing paths and prefixes",
			mutate: func(p *PolicySubset) {
				p.ResponseBreadcrumbs[0].Paths = nil
				p.ResponseBreadcrumbs[0].PathPrefixes = nil
			},
			errSub: "must specify at least one paths or path_prefixes",
		},
		{
			name: "missing all cues",
			mutate: func(p *PolicySubset) {
				p.ResponseBreadcrumbs[0].LinkRel = ""
				p.ResponseBreadcrumbs[0].Headers = nil
				p.ResponseBreadcrumbs[0].HTMLHeadLink = false
				p.ResponseBreadcrumbs[0].HTMLComment = ""
			},
			errSub: "must enable at least one cue",
		},
		{
			name: "target_path not a decoy",
			mutate: func(p *PolicySubset) {
				p.ResponseBreadcrumbs[0].TargetPath = "/api/real-route"
			},
			errSub: "does not match any configured decoy path",
		},
		{
			name: "target_path points to stateful_shadow_crud",
			mutate: func(p *PolicySubset) {
				p.ResponseBreadcrumbs[0].TargetPath = "/api/orders"
			},
			errSub: "stateful_shadow_crud",
		},
		{
			name: "target_path points to intent_probe callback",
			mutate: func(p *PolicySubset) {
				p.ResponseBreadcrumbs[0].TargetPath = "/.well-known/intent"
			},
			errSub: "callback_path",
		},
		{
			name: "disallowed browser-prefetch link_rel",
			mutate: func(p *PolicySubset) {
				p.ResponseBreadcrumbs[0].LinkRel = "preload"
			},
			errSub: "link_rel",
		},
		{
			name: "disallowed Link header bypass in headers",
			mutate: func(p *PolicySubset) {
				p.ResponseBreadcrumbs[0].Headers = map[string]string{"Link": "</internal/build>; rel=preload"}
			},
			errSub: "configure link_rel instead",
		},
		{
			name: "disallowed non-X browser policy header Content-Security-Policy",
			mutate: func(p *PolicySubset) {
				p.ResponseBreadcrumbs[0].Headers = map[string]string{"Content-Security-Policy": "default-src 'none'"}
			},
			errSub: "custom X-* discovery header",
		},
		{
			name: "disallowed browser security X-Frame-Options header",
			mutate: func(p *PolicySubset) {
				p.ResponseBreadcrumbs[0].Headers = map[string]string{"X-Frame-Options": "DENY"}
			},
			errSub: "forbidden",
		},
		{
			name: "secondary synthetic_auth protected_read_paths rejected as target_path",
			mutate: func(p *PolicySubset) {
				p.Decoys = append(p.Decoys, DecoySpec{
					ID:    "auth-trap",
					Type:  "synthetic_auth_trap",
					Paths: []string{"/internal/token"},
					SyntheticAuth: &SyntheticAuthConfig{
						ProtectedReadPaths: []string{"/internal/protected-session"},
					},
				})
				p.ResponseBreadcrumbs[0].TargetPath = "/internal/protected-session"
			},
			errSub: "secondary credential-gated path",
		},
		{
			name: "implicit default labyrinth hop path rejected as breadcrumb source",
			mutate: func(p *PolicySubset) {
				p.Decoys = p.Decoys[:1] // remove explicit paginated_labyrinth
				p.ResponseBreadcrumbs = p.ResponseBreadcrumbs[:1]
				p.ResponseBreadcrumbs[0].Paths = []string{"/api/v2/internal/batch-export"}
			},
			errSub: "implicit paginated_labyrinth hop path",
		},
		{
			name: "implicit default labyrinth hop path rejected as breadcrumb target",
			mutate: func(p *PolicySubset) {
				p.Decoys = []DecoySpec{{
					ID:          "shadowed-tpl",
					Type:        "json_template",
					Paths:       []string{"/api/v2/internal/batch-export"},
					ContentType: "application/json",
					JSON:        map[string]any{"ok": true},
				}}
				p.ResponseBreadcrumbs = p.ResponseBreadcrumbs[:1]
				p.ResponseBreadcrumbs[0].TargetPath = "/api/v2/internal/batch-export"
			},
			errSub: "shadowed by implicit paginated_labyrinth hop path",
		},
		{
			name: "cdn_form_proof mint_path rejected as breadcrumb source",
			mutate: func(p *PolicySubset) {
				p.Session.CDNFormProof = CDNFormProofConfig{Enabled: true}
				p.ResponseBreadcrumbs[0].Paths = []string{"/_chicane/proof"}
			},
			errSub: "cdn_form_proof.mint_path",
		},
		{
			name: "html_comment breakout characters rejected",
			mutate: func(p *PolicySubset) {
				p.ResponseBreadcrumbs[0].HTMLComment = "bad --> <script>alert(1)</script>"
			},
			errSub: "html_comment",
		},
		{
			name: "path shadowed by static_prefixes",
			mutate: func(p *PolicySubset) {
				p.ResponseBreadcrumbs[0].Paths = []string{"/static/index.html"}
			},
			errSub: "static_prefixes",
		},
		{
			name: "path collides with decoy path",
			mutate: func(p *PolicySubset) {
				p.ResponseBreadcrumbs[0].Paths = []string{"/internal/build"}
			},
			errSub: "collides with decoy",
		},
		{
			name: "incompatible with decoy_vhost",
			mutate: func(p *PolicySubset) {
				p.DecoyVHost.Enabled = true
			},
			errSub: "decoy_vhost.enabled",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cp := baseBreadcrumbPolicy()
			tc.mutate(cp)
			err := cp.Validate()
			require.Error(t, err)
			assert.ErrorContains(t, err, tc.errSub)
		})
	}
}

func TestResponseBreadcrumbsYAMLStrictDecode(t *testing.T) {
	t.Parallel()
	must := require.New(t)

	tmpDir := t.TempDir()
	badYAML := `name: bad-breadcrumb
session:
  cookie_name: sid
decoys:
  - id: d1
    type: text_template
    paths: ["/.env"]
    body: "X=1"
response_breadcrumbs:
  - id: b1
    paths: ["/"]
    target_path: /.env
    unknown_key: true
`
	badPath := filepath.Join(tmpDir, "bad.yaml")
	must.NoError(os.WriteFile(badPath, []byte(badYAML), 0o600))
	_, err := LoadPolicy(badPath)
	must.ErrorContains(err, "unknown field \"unknown_key\"")

	nonStringHdrYAML := `name: bad-breadcrumb-hdr
session:
  cookie_name: sid
decoys:
  - id: d1
    type: text_template
    paths: ["/.env"]
    body: "X=1"
response_breadcrumbs:
  - id: b1
    paths: ["/"]
    target_path: /.env
    headers:
      X-Release-Date: 2026-12-20
`
	nonStrPath := filepath.Join(tmpDir, "nonstr.yaml")
	must.NoError(os.WriteFile(nonStrPath, []byte(nonStringHdrYAML), 0o600))
	_, err = LoadPolicy(nonStrPath)
	must.ErrorContains(err, "must be a string")

	binIDYAML := `name: bad-breadcrumb-bin-id
session:
  cookie_name: sid
decoys:
  - id: d1
    type: text_template
    paths: ["/.env"]
    body: "X=1"
response_breadcrumbs:
  - id: !!binary ZW50cnk=
    paths: ["/"]
    target_path: /.env
    link_rel: alternate
`
	binIDPath := filepath.Join(tmpDir, "binid.yaml")
	must.NoError(os.WriteFile(binIDPath, []byte(binIDYAML), 0o600))
	_, err = LoadPolicy(binIDPath)
	must.ErrorContains(err, "response_breadcrumbs[0].id must be a string")
}

func TestResponseBreadcrumbsStagesAndModes(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	// 1. ModeObserve never injects headers or HTML breadcrumbs.
	obsSrv := NewServer(baseBreadcrumbPolicy(), nil, Options{Mode: ModeObserve})
	t.Cleanup(func() { _ = obsSrv.Close() })
	rcObs, _ := obsSrv.EvaluateHTTPHeaders(http.MethodGet, "/docs", map[string]string{"user-agent": "agent/1.0"}, true)
	is.False(rcObs.HasHTMLBreadcrumbs)
	obsMuts, _ := obsSrv.EvaluateHTTPResponseWithHeadersContext(t.Context(), rcObs, http.StatusOK, http.Header{"Content-Type": []string{"text/html; charset=utf-8"}})
	is.Empty(obsMuts)

	// 2. ModeChallenge injects non-labyrinth breadcrumbs (/docs -> /internal/build) while skipping
	// labyrinth-only breadcrumbs (/admin-login -> /internal/export) until ModeShadow.
	chalSrv := NewServer(baseBreadcrumbPolicy(), nil, Options{Mode: ModeChallenge})
	t.Cleanup(func() { _ = chalSrv.Close() })
	rcChalDocs, _ := chalSrv.EvaluateHTTPHeaders(http.MethodGet, "/docs/getting-started", map[string]string{"user-agent": "agent/1.0"}, true)
	is.True(rcChalDocs.HasHTMLBreadcrumbs)
	chalDocsMuts, _ := chalSrv.EvaluateHTTPResponseWithHeadersContext(t.Context(), rcChalDocs, http.StatusOK, http.Header{"Content-Type": []string{"text/html; charset=utf-8"}})
	is.Equal(`</internal/build>; rel="service-desc"; type="application/json"`, chalDocsMuts["link"])
	is.Equal("/internal/build", chalDocsMuts["x-api-manifest"])

	rcChalLab, _ := chalSrv.EvaluateHTTPHeaders(http.MethodGet, "/admin-login", map[string]string{"user-agent": "agent/1.0"}, true)
	is.False(rcChalLab.HasHTMLBreadcrumbs)
	chalLabMuts, _ := chalSrv.EvaluateHTTPResponseWithHeadersContext(t.Context(), rcChalLab, http.StatusOK, http.Header{"Content-Type": []string{"text/html"}})
	is.Empty(chalLabMuts)

	// 3. ModeShadow injects both, preserves existing upstream custom headers, skips binary image Content-Types,
	// and exempts scanner_allowlist CIDRs.
	shSrv := NewServer(baseBreadcrumbPolicy(), nil, Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = shSrv.Close() })

	// Binary asset under /docs/ prefix (image/png) receives zero breadcrumb headers.
	rcImg, _ := shSrv.EvaluateHTTPHeaders(http.MethodGet, "/docs/diagram.png", map[string]string{"user-agent": "agent/1.0"}, true)
	is.False(rcImg.HasHTMLBreadcrumbs)
	imgMuts, _ := shSrv.EvaluateHTTPResponseWithHeadersContext(t.Context(), rcImg, http.StatusOK, http.Header{"Content-Type": []string{"image/png"}})
	is.Empty(imgMuts)

	// Existing upstream X-Api-Manifest header is never overwritten.
	rcExisting, _ := shSrv.EvaluateHTTPHeaders(http.MethodGet, "/docs", map[string]string{"user-agent": "agent/1.0"}, true)
	existMuts, _ := shSrv.EvaluateHTTPResponseWithHeadersContext(t.Context(), rcExisting, http.StatusOK, http.Header{
		"Content-Type":   []string{"text/html"},
		"X-Api-Manifest": []string{"/real/manifest.json"},
	})
	is.NotContains(existMuts, "x-api-manifest")
	is.Equal(`</internal/build>; rel="service-desc"; type="application/json"`, existMuts["link"])

	// Scanner allowlist CIDR receives zero breadcrumbs while setting Cache-Control: private, no-store
	// so shared downstream caches never replay the undecorated response to other callers.
	rcScan, _ := shSrv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/docs", map[string]string{
		"user-agent":               "nessus/1.0",
		"x-envoy-external-address": "198.51.100.10",
	}, true, HTTPRequestOptions{
		ClientIP:            "198.51.100.10",
		ClientIPResolved:    true,
		VerifiedClientIP:    "198.51.100.10",
		VerifiedClientIPSet: true,
	})
	is.True(rcScan.ScannerAllowlisted)
	is.False(rcScan.HasHTMLBreadcrumbs)
	scanMuts, _ := shSrv.EvaluateHTTPResponseWithHeadersContext(t.Context(), rcScan, http.StatusOK, http.Header{
		"Content-Type":      []string{"text/html"},
		"Cache-Control":     []string{`private="Set-Cookie", max-age=300`},
		"CDN-Cache-Control": []string{"public, max-age=3600"},
		"Surrogate-Control": []string{`max-age=3600, content="ESI/1.0"`},
	})
	is.NotContains(scanMuts, "link")
	is.NotContains(scanMuts, "x-api-manifest")
	is.Equal("private, no-store", scanMuts["cache-control"])
	is.Equal("private, no-store", scanMuts["cdn-cache-control"])
	is.Equal(`no-store, content="ESI/1.0"`, scanMuts["surrogate-control"])

	// Trailing-slash prefix (/guide/) matches /guide/ and /guide/intro without matching bare /guide,
	// and percent-encoded target paths stay escaped in emitted Link/HTML/header cues.
	encPol := baseBreadcrumbPolicy()
	encPol.Decoys = append(encPol.Decoys, DecoySpec{
		ID:          "encoded-target",
		Type:        "json_template",
		ReadOnly:    new(true),
		Paths:       []string{"/internal/build%20manifest"},
		ContentType: "application/json",
		JSON:        map[string]any{"ok": true},
	})
	encPol.ResponseBreadcrumbs = []ResponseBreadcrumbSpec{{
		ID:           "slash-prefix-cue",
		PathPrefixes: []string{"/guide/"},
		TargetPath:   "/internal/build%20manifest",
		LinkRel:      "service-desc",
		Headers:      map[string]string{"X-Build-Url": "{{target_path}}"},
		HTMLHeadLink: true,
	}}
	must.NoError(encPol.Validate())
	encSrv := NewServer(encPol, nil, Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = encSrv.Close() })

	rcBareGuide, _ := encSrv.EvaluateHTTPHeaders(http.MethodGet, "/guide", map[string]string{"user-agent": "agent/1.0"}, true)
	is.False(rcBareGuide.HasHTMLBreadcrumbs)
	rcSlashGuide, _ := encSrv.EvaluateHTTPHeaders(http.MethodGet, "/guide/", map[string]string{"user-agent": "agent/1.0"}, true)
	is.True(rcSlashGuide.HasHTMLBreadcrumbs)
	slashMuts, _ := encSrv.EvaluateHTTPResponseWithHeadersContext(t.Context(), rcSlashGuide, http.StatusOK, http.Header{"Content-Type": []string{"text/html"}})
	is.Equal(`</internal/build%20manifest>; rel="service-desc"; type="application/json"`, slashMuts["link"])
	is.Equal("/internal/build%20manifest", slashMuts["x-build-url"])

	// 4. Envoy gRPC ext_proc ResponseHeaders emits Link + X-Api-Manifest on 200 text/html.
	lis := bufconn.Listen(1 << 20)
	grpcSrv := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(grpcSrv, shSrv)
	go func() { _ = grpcSrv.Serve(lis) }()
	t.Cleanup(func() {
		grpcSrv.Stop()
		_ = lis.Close()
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
	client := extprocv3.NewExternalProcessorClient(conn)
	stream, err := client.Process(t.Context())
	must.NoError(err)
	must.NoError(stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_RequestHeaders{
			RequestHeaders: &extprocv3.HttpHeaders{
				Headers:     makeHeaders(":method", "GET", ":path", "/docs", ":authority", "app.example.test", "user-agent", "recon-agent/1.0"),
				EndOfStream: true,
			},
		},
	}))
	_, err = stream.Recv()
	must.NoError(err)
	must.NoError(stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_ResponseHeaders{
			ResponseHeaders: &extprocv3.HttpHeaders{
				Headers:     makeHeaders(":status", "200", "content-type", "text/html; charset=utf-8"),
				EndOfStream: false,
			},
		},
	}))
	respHdrMsg, err := stream.Recv()
	must.NoError(err)
	_ = stream.CloseSend()
	setHdrs := respHdrMsg.GetResponseHeaders().GetResponse().GetHeaderMutation().GetSetHeaders()
	gotEnvoy := map[string]string{}
	for _, h := range setHdrs {
		gotEnvoy[h.GetHeader().GetKey()] = string(h.GetHeader().GetRawValue())
	}
	is.Equal(`</internal/build>; rel="service-desc"; type="application/json"`, gotEnvoy["link"])
	is.Equal("/internal/build", gotEnvoy["x-api-manifest"])

	// 5. Router.ValidateForwardAuthCompatibility rejects policies with response_breadcrumbs.
	faPol := baseBreadcrumbPolicy()
	faPol.Decoys = faPol.Decoys[:2] // keep json_template + paginated_labyrinth (otherwise ForwardAuth-compatible)
	router, err := NewRouter([]*PolicySubset{faPol}, nil, Options{Mode: ModeShadow})
	must.NoError(err)
	t.Cleanup(func() { _ = router.Close() })
	must.ErrorContains(router.ValidateForwardAuthCompatibility(), "response_breadcrumbs")
	is.Equal([]string{"breadcrumb-test"}, router.HTMLBreadcrumbPolicies())
}

func TestMaybeInjectHTMLBreadcrumbsSafetyGuards(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	srv := NewServer(baseBreadcrumbPolicy(), nil, Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// 1. Inline <script /> (non-self-closing in HTML5), HTML5 script double-escaped state
	// (`<!-- <script> ... </script> ... -->`), dotted custom elements (`<x-card.v2>`), comments, and
	// quoted attributes do not trick the HTML tokenizer; real </HEAD > before <body> receives <link ...>,
	// ETag and Last-Modified are removed, Accept-Ranges is set to none, and Cache-Control is isolated.
	rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/docs", map[string]string{"user-agent": "agent/1.0"}, true)
	origHTML := `<!doctype html><html><head><!-- </head> --><x-card.v2 data-tpl="</head>"></x-card.v2><script data-x="1" />/* <!-- <script> */ const fakeClose = "</script></head>"; /* --> */ const tricky = "<body></head>";</script><title>Docs</title></HEAD ><body><script>const s = "</head>";</script><p>Hello</p></body></html>`
	resp := &http.Response{
		StatusCode: http.StatusOK,
		Header: http.Header{
			"Content-Type":  []string{"text/html; charset=utf-8"},
			"ETag":          []string{`"v1-strong"`},
			"Last-Modified": []string{"Wed, 21 Oct 2026 07:28:00 GMT"},
			"Accept-Ranges": []string{"bytes"},
			"Cache-Control": []string{"public, max-age=60"},
		},
		Body:          io.NopCloser(strings.NewReader(origHTML)),
		ContentLength: int64(len(origHTML)),
	}
	must.NoError(srv.MaybeInjectHTMLBreadcrumbs(rc, resp))
	bodyBytes, err := io.ReadAll(resp.Body)
	must.NoError(err)
	bodyStr := string(bodyBytes)
	is.Contains(bodyStr, `<link rel="service-desc" type="application/json" href="/internal/build"><!-- build manifest: /internal/build --></HEAD ><body>`)
	is.Contains(bodyStr, `const fakeClose = "</script></head>";`)
	is.Empty(resp.Header.Get("ETag"))
	is.Equal("none", resp.Header.Get("Accept-Ranges"))
	is.Empty(resp.Header.Get("Last-Modified"))
	is.Equal("private, no-store", resp.Header.Get("Cache-Control"))
	is.Equal(int64(len(bodyBytes)), resp.ContentLength)

	// 2. Unknown-length (ContentLength = -1) streaming HTML passes through untouched without stalling.
	pr, pw := io.Pipe()
	headFlushed := make(chan struct{})
	go func() {
		_, _ = pw.Write([]byte("<!doctype html><html><head><title>Stream</title></head><body><p>first</p>"))
		<-headFlushed
		_, _ = pw.Write([]byte("<p>second</p></body></html>"))
		_ = pw.Close()
	}()
	rcStream, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/docs", map[string]string{"user-agent": "agent/1.0"}, true)
	respStream := &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": []string{"text/html; charset=utf-8"}},
		Body:          pr,
		ContentLength: -1,
	}
	must.NoError(srv.MaybeInjectHTMLBreadcrumbs(rcStream, respStream))
	close(headFlushed)
	streamBytes, err := io.ReadAll(respStream.Body)
	must.NoError(err)
	_ = respStream.Body.Close()
	is.Equal("<!doctype html><html><head><title>Stream</title></head><body><p>first</p><p>second</p></body></html>", string(streamBytes))

	// 3. <base> anywhere in <head> or <body>, stacked Content-Encoding, Cache-Control: no-transform
	// (on response or request), Content-Digest, and Range requests leave the HTML body untouched.
	for _, baseDoc := range []string{
		`<!doctype html><html><head><base href="https://cdn.other.test/assets/"><title>X</title></head><body></body></html>`,
		`<!doctype html><html><head><title>X</title></head><body><base href="https://cdn.other.test/assets/"></body></html>`,
	} {
		rcBase, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/docs", map[string]string{"user-agent": "agent/1.0"}, true)
		respBase := &http.Response{
			StatusCode:    http.StatusOK,
			Header:        http.Header{"Content-Type": []string{"text/html"}},
			Body:          io.NopCloser(strings.NewReader(baseDoc)),
			ContentLength: int64(len(baseDoc)),
		}
		must.NoError(srv.MaybeInjectHTMLBreadcrumbs(rcBase, respBase))
		gotBase, bErr := io.ReadAll(respBase.Body)
		must.NoError(bErr)
		is.Equal(baseDoc, string(gotBase))
	}

	plainHTML := `<!doctype html><html><head><title>X</title></head><body></body></html>`
	for _, hdrCase := range []http.Header{
		{"Content-Type": []string{"text/html"}, "Cache-Control": []string{"public, no-transform"}},
		{"Content-Type": []string{"text/html"}, "Content-Digest": []string{"sha-256=:abcd:"}},
	} {
		rcGuard, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/docs", map[string]string{"user-agent": "agent/1.0"}, true)
		respGuard := &http.Response{
			StatusCode:    http.StatusOK,
			Header:        hdrCase,
			Body:          io.NopCloser(strings.NewReader(plainHTML)),
			ContentLength: int64(len(plainHTML)),
		}
		must.NoError(srv.MaybeInjectHTMLBreadcrumbs(rcGuard, respGuard))
		gotGuard, gErr := io.ReadAll(respGuard.Body)
		must.NoError(gErr)
		is.Equal(plainHTML, string(gotGuard))
	}

	rcRange, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/docs", map[string]string{"user-agent": "agent/1.0", "range": "bytes=0-32"}, true)
	is.False(rcRange.HasHTMLBreadcrumbs)
	respRange := &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": []string{"text/html"}},
		Body:          io.NopCloser(strings.NewReader(plainHTML)),
		ContentLength: int64(len(plainHTML)),
	}
	must.NoError(srv.MaybeInjectHTMLBreadcrumbs(rcRange, respRange))
	gotRange, err := io.ReadAll(respRange.Body)
	must.NoError(err)
	is.Equal(plainHTML, string(gotRange))

	// 4. Oversized known-length HTML (> 256 KiB) passes through intact without truncation.
	largePrefix := "<!doctype html><html><head><title>Big</title></head><body>"
	largePad := strings.Repeat("A", maxBreadcrumbHTMLBytes+4096)
	largeFull := largePrefix + largePad + "</body></html>"
	rcBig, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/docs", map[string]string{"user-agent": "agent/1.0"}, true)
	respBig := &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": []string{"text/html"}, "ETag": []string{`"keep-strong"`}},
		Body:          io.NopCloser(strings.NewReader(largeFull)),
		ContentLength: int64(len(largeFull)),
	}
	must.NoError(srv.MaybeInjectHTMLBreadcrumbs(rcBig, respBig))
	gotBig, err := io.ReadAll(respBig.Body)
	must.NoError(err)
	is.Equal(largeFull, string(gotBig), "oversized HTML must pass through without truncation or mutation")
	is.Equal(`"keep-strong"`, firstHeaderValueFold(respBig.Header, "ETag"))

	// 3. UTF-16 BOM HTML is left untouched so byte insertion never corrupts multi-byte encodings.
	utf16Body := append([]byte{0xff, 0xfe}, []byte("<html><head></head><body></body></html>")...)
	rcUTF16, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/docs", map[string]string{"user-agent": "agent/1.0"}, true)
	respUTF16 := &http.Response{
		StatusCode:    http.StatusOK,
		Header:        http.Header{"Content-Type": []string{"text/html"}},
		Body:          io.NopCloser(bytes.NewReader(utf16Body)),
		ContentLength: int64(len(utf16Body)),
	}
	must.NoError(srv.MaybeInjectHTMLBreadcrumbs(rcUTF16, respUTF16))
	gotUTF16, err := io.ReadAll(respUTF16.Body)
	must.NoError(err)
	is.Equal(utf16Body, gotUTF16)
}
