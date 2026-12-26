package proxy

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/manifold-security/chicane/processor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v4"
)

func writeForwardAuthTestPolicy(t *testing.T) *processor.PolicySubset {
	t.Helper()
	p := filepath.Join(t.TempDir(), "forward_auth_site.yaml")
	require.NoError(t, os.WriteFile(p, []byte(`
name: fa-site
hosts: ["example.com"]
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
rules:
  - id: allow-trusted-cidr
    action: allow
    when: 'inCIDR(client_ip, "203.0.113.0/24")'
  - id: labyrinth-webdav-or-root-probe
    action: labyrinth
    when: 'method == "PROPFIND" || path == "/api/items" || (method == "GET" && path == "/" && raw_path.contains("view=trap")) || (path == "/proto-check" && header(headers, "x-forwarded-proto") != "")'
decoys:
  - id: dotenv
    type: text_template
    paths: ["/.env"]
    body: "SECRET=tok_{{canary_token}}\n"
`), 0o600))
	pol, err := processor.LoadPolicy(p)
	require.NoError(t, err)
	return pol
}

func TestForwardAuthHandler(t *testing.T) {
	t.Parallel()

	pol := writeForwardAuthTestPolicy(t)
	router, err := processor.NewRouter([]*processor.PolicySubset{pol}, slog.New(slog.DiscardHandler), processor.Options{
		Mode: processor.ModeShadow,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = router.Close() })

	fa, err := NewForwardAuthHandler(router, slog.New(slog.DiscardHandler))
	require.NoError(t, err)

	t.Run("benign GET returns 200 OK allow", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/_chicane/forward-auth", nil)
		req.RemoteAddr = "127.0.0.1:54321"
		req.Header.Set("X-Forwarded-Method", http.MethodGet)
		req.Header.Set("X-Forwarded-Uri", "/contact")
		req.Header.Set("X-Forwarded-Host", "example.com")
		req.Header.Set("X-Forwarded-For", "198.51.100.10")
		rec := httptest.NewRecorder()
		fa.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "allow", rec.Header().Get("X-Chicane-Decision"))
	})

	t.Run("decoy hit returns default 403 NGINX-compatible block status (never 200 allow)", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/_chicane/forward-auth", nil)
		req.RemoteAddr = "127.0.0.1:54321"
		req.Header.Set("X-Forwarded-Method", http.MethodGet)
		req.Header.Set("X-Forwarded-Uri", "/.env")
		req.Header.Set("X-Forwarded-Host", "example.com")
		req.Header.Set("X-Forwarded-For", "198.51.100.11")
		rec := httptest.NewRecorder()
		fa.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Equal(t, "blocked", rec.Header().Get("X-Chicane-Decision"))
	})

	t.Run("resolves real client IP from X-Forwarded-For instead of proxy socket RemoteAddr", func(t *testing.T) {
		// RemoteAddr is proxy loopback 127.0.0.1; X-Forwarded-For has trusted 203.0.113.42
		// which matches `allow-trusted-cidr` and exempts /api/items from the subsequent CEL labyrinth rule.
		req := httptest.NewRequest(http.MethodGet, "/_chicane/forward-auth", nil)
		req.RemoteAddr = "127.0.0.1:54321"
		req.Header.Set("X-Forwarded-Method", http.MethodGet)
		req.Header.Set("X-Forwarded-Uri", "/api/items")
		req.Header.Set("X-Forwarded-Host", "example.com")
		req.Header.Set("X-Forwarded-For", "198.51.100.99, 203.0.113.42")
		rec := httptest.NewRecorder()
		fa.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "allow", rec.Header().Get("X-Chicane-Decision"))
	})

	t.Run("honors TrustedXFFHops for multi-hop CDN + proxy chains", func(t *testing.T) {
		faHops, hopsErr := NewForwardAuthHandler(router, slog.New(slog.DiscardHandler), ForwardAuthOptions{
			TrustedXFFHops: 1,
		})
		require.NoError(t, hopsErr)

		// Spoofed leftmost 10.0.0.1, real client 203.0.113.7, CDN edge 198.51.100.200 -> skipping 1 hop yields 203.0.113.7.
		req := httptest.NewRequest(http.MethodGet, "/_chicane/forward-auth", nil)
		req.RemoteAddr = "127.0.0.1:54321"
		req.Header.Set("X-Forwarded-Method", http.MethodGet)
		req.Header.Set("X-Forwarded-Uri", "/api/items")
		req.Header.Set("X-Forwarded-Host", "example.com")
		req.Header.Set("X-Forwarded-For", "10.0.0.1, 203.0.113.7, 198.51.100.200")
		rec := httptest.NewRecorder()
		faHops.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "allow", rec.Header().Get("X-Chicane-Decision"))

		// Short XFF chain under TrustedXFFHops=1 MUST reject with 400 (never silently downgrade).
		reqShort := httptest.NewRequest(http.MethodGet, "/_chicane/forward-auth", nil)
		reqShort.Header.Set("X-Forwarded-Method", http.MethodGet)
		reqShort.Header.Set("X-Forwarded-Uri", "/contact")
		reqShort.Header.Set("X-Forwarded-Host", "example.com")
		reqShort.Header.Set("X-Forwarded-For", "198.51.100.200")
		reqShort.Header.Set("X-Envoy-External-Address", "203.0.113.7")
		recShort := httptest.NewRecorder()
		faHops.ServeHTTP(recShort, reqShort)
		assert.Equal(t, http.StatusBadRequest, recShort.Code)
		assert.Equal(t, "invalid_request", recShort.Header().Get("X-Chicane-Decision"))

		// Duplicate singleton metadata headers MUST be rejected with 400.
		reqDup := httptest.NewRequest(http.MethodGet, "/_chicane/forward-auth", nil)
		reqDup.Header.Add("X-Forwarded-Method", http.MethodGet)
		reqDup.Header.Add("X-Forwarded-Method", http.MethodPost)
		reqDup.Header.Set("X-Forwarded-Uri", "/contact")
		reqDup.Header.Set("X-Forwarded-Host", "example.com")
		reqDup.Header.Set("X-Forwarded-For", "203.0.113.7, 198.51.100.200")
		recDup := httptest.NewRecorder()
		faHops.ServeHTTP(recDup, reqDup)
		assert.Equal(t, http.StatusBadRequest, recDup.Code)
		assert.Equal(t, "invalid_request", recDup.Header().Get("X-Chicane-Decision"))
	})

	t.Run("preserves valid non-standard HTTP token methods for CEL rules", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/_chicane/forward-auth", nil)
		req.Header.Set("X-Forwarded-Method", "propfind")
		req.Header.Set("X-Forwarded-Uri", "/dav/")
		req.Header.Set("X-Forwarded-Host", "example.com")
		req.Header.Set("X-Forwarded-For", "198.51.100.12")
		rec := httptest.NewRecorder()
		fa.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Equal(t, "blocked", rec.Header().Get("X-Chicane-Decision"))
	})

	t.Run("parses absolute HTTP(S) URL with empty path as root path with query", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/_chicane/forward-auth", nil)
		req.Header.Set("X-Forwarded-Method", http.MethodGet)
		req.Header.Set("X-Original-Url", "https://example.com?view=trap")
		req.Header.Set("X-Forwarded-Host", "example.com")
		req.Header.Set("X-Forwarded-For", "198.51.100.13")
		rec := httptest.NewRecorder()
		fa.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Equal(t, "blocked", rec.Header().Get("X-Chicane-Decision"))
	})

	t.Run("rejects missing or invalid forwarded host, method, and URI with 400 Bad Request", func(t *testing.T) {
		reqNoHost := httptest.NewRequest(http.MethodGet, "/_chicane/forward-auth", nil)
		reqNoHost.Header.Set("X-Forwarded-Method", http.MethodGet)
		reqNoHost.Header.Set("X-Forwarded-Uri", "/contact")
		rec0 := httptest.NewRecorder()
		fa.ServeHTTP(rec0, reqNoHost)
		assert.Equal(t, http.StatusBadRequest, rec0.Code)
		assert.Equal(t, "invalid_request", rec0.Header().Get("X-Chicane-Decision"))

		reqNoMethod := httptest.NewRequest(http.MethodGet, "/.env", nil)
		reqNoMethod.Header.Set("X-Forwarded-Host", "example.com")
		reqNoMethod.Header.Set("X-Forwarded-Uri", "/contact")
		rec1 := httptest.NewRecorder()
		fa.ServeHTTP(rec1, reqNoMethod)
		assert.Equal(t, http.StatusBadRequest, rec1.Code)
		assert.Equal(t, "invalid_request", rec1.Header().Get("X-Chicane-Decision"))

		reqNoURI := httptest.NewRequest(http.MethodGet, "/.env", nil)
		reqNoURI.Header.Set("X-Forwarded-Host", "example.com")
		reqNoURI.Header.Set("X-Forwarded-Method", http.MethodGet)
		rec2 := httptest.NewRecorder()
		fa.ServeHTTP(rec2, reqNoURI)
		assert.Equal(t, http.StatusBadRequest, rec2.Code)
		assert.Equal(t, "invalid_request", rec2.Header().Get("X-Chicane-Decision"))

		reqBadMethod := httptest.NewRequest(http.MethodGet, "/_chicane/forward-auth", nil)
		reqBadMethod.Header.Set("X-Forwarded-Host", "example.com")
		reqBadMethod.Header.Set("X-Forwarded-Method", "GET /evil")
		reqBadMethod.Header.Set("X-Forwarded-Uri", "/contact")
		rec3 := httptest.NewRecorder()
		fa.ServeHTTP(rec3, reqBadMethod)
		assert.Equal(t, http.StatusBadRequest, rec3.Code)
		assert.Equal(t, "invalid_request", rec3.Header().Get("X-Chicane-Decision"))
	})

	t.Run("does not synthesize x-forwarded-proto from subrequest TLS and rejects missing client IP with 400", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/_chicane/forward-auth", nil)
		req.Header.Set("X-Forwarded-Host", "example.com")
		req.Header.Set("X-Forwarded-Method", http.MethodGet)
		req.Header.Set("X-Forwarded-Uri", "/proto-check")
		req.Header.Set("X-Forwarded-For", "198.51.100.14")
		req.Header.Set("User-Agent", "SharedBrowser/1.0")
		rec := httptest.NewRecorder()
		fa.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code, "absent X-Forwarded-Proto must stay unset rather than inferred as http")
		assert.Equal(t, "allow", rec.Header().Get("X-Chicane-Decision"))

		// Missing forwarded client IP header MUST reject with 400 instead of silently disabling IP policy.
		reqNoIP := httptest.NewRequest(http.MethodGet, "/_chicane/forward-auth", nil)
		reqNoIP.Header.Set("X-Forwarded-Host", "example.com")
		reqNoIP.Header.Set("X-Forwarded-Method", http.MethodGet)
		reqNoIP.Header.Set("X-Forwarded-Uri", "/contact")
		reqNoIP.Header.Set("User-Agent", "SharedBrowser/1.0")
		recNoIP := httptest.NewRecorder()
		fa.ServeHTTP(recNoIP, reqNoIP)
		assert.Equal(t, http.StatusBadRequest, recNoIP.Code)
		assert.Equal(t, "invalid_request", recNoIP.Header().Get("X-Chicane-Decision"))
	})

	t.Run("rejects incompatible policies with protected_writes, cdn_form_proof, form_render_routes, or CEL form_rendered", func(t *testing.T) {
		pwPath := filepath.Join(t.TempDir(), "pw_only.yaml")
		require.NoError(t, os.WriteFile(pwPath, []byte(`
name: pw-only-site
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
routing:
  protected_writes:
    - method: POST
      path: /api/submit
      action: submit
      require_form_render: true
`), 0o600))
		pwPol, pwLoadErr := processor.LoadPolicy(pwPath)
		require.NoError(t, pwLoadErr)
		pwRouter, pwRErr := processor.NewRouter([]*processor.PolicySubset{pwPol}, slog.New(slog.DiscardHandler), processor.Options{
			Mode: processor.ModeShadow,
		})
		require.NoError(t, pwRErr)
		t.Cleanup(func() { _ = pwRouter.Close() })

		_, faErr := NewForwardAuthHandler(pwRouter, slog.New(slog.DiscardHandler))
		require.Error(t, faErr)
		assert.Contains(t, faErr.Error(), "protected_writes")

		cdnPath := filepath.Join(t.TempDir(), "cdn_proof.yaml")
		require.NoError(t, os.WriteFile(cdnPath, []byte(`
name: cdn-proof-site
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
  cdn_form_proof:
    enabled: true
decoys:
  - id: dotenv
    type: text_template
    paths: ["/.env"]
    body: "SECRET=tok_{{canary_token}}\n"
`), 0o600))
		cdnPol, cdnLoadErr := processor.LoadPolicy(cdnPath)
		require.NoError(t, cdnLoadErr)
		cdnRouter, cdnRErr := processor.NewRouter([]*processor.PolicySubset{cdnPol}, slog.New(slog.DiscardHandler), processor.Options{
			Mode: processor.ModeShadow,
		})
		require.NoError(t, cdnRErr)
		t.Cleanup(func() { _ = cdnRouter.Close() })

		_, cdnFAErr := NewForwardAuthHandler(cdnRouter, slog.New(slog.DiscardHandler))
		require.Error(t, cdnFAErr)
		assert.Contains(t, cdnFAErr.Error(), "cdn_form_proof")

		formPath := filepath.Join(t.TempDir(), "form_render.yaml")
		require.NoError(t, os.WriteFile(formPath, []byte(`
name: form-render-site
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
routing:
  form_render_routes: ["/contact"]
decoys:
  - id: dotenv
    type: text_template
    paths: ["/.env"]
    body: "SECRET=tok_{{canary_token}}\n"
`), 0o600))
		formPol, formLoadErr := processor.LoadPolicy(formPath)
		require.NoError(t, formLoadErr)
		formRouter, formRErr := processor.NewRouter([]*processor.PolicySubset{formPol}, slog.New(slog.DiscardHandler), processor.Options{Mode: processor.ModeShadow})
		require.NoError(t, formRErr)
		t.Cleanup(func() { _ = formRouter.Close() })
		_, formFAErr := NewForwardAuthHandler(formRouter, slog.New(slog.DiscardHandler))
		require.Error(t, formFAErr)
		assert.Contains(t, formFAErr.Error(), "form_render")

		celFormPath := filepath.Join(t.TempDir(), "cel_form.yaml")
		require.NoError(t, os.WriteFile(celFormPath, []byte(`
name: cel-form-site
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
rules:
  - id: require-form
    action: labyrinth
    when: '!form_rendered'
`), 0o600))
		celFormPol, celFormLoadErr := processor.LoadPolicy(celFormPath)
		require.NoError(t, celFormLoadErr)
		celFormRouter, celFormRErr := processor.NewRouter([]*processor.PolicySubset{celFormPol}, slog.New(slog.DiscardHandler), processor.Options{Mode: processor.ModeShadow})
		require.NoError(t, celFormRErr)
		t.Cleanup(func() { _ = celFormRouter.Close() })
		_, celFormFAErr := NewForwardAuthHandler(celFormRouter, slog.New(slog.DiscardHandler))
		require.Error(t, celFormFAErr)
		assert.Contains(t, celFormFAErr.Error(), "form_rendered")
	})

	t.Run("rejects non-4xx block status and negative trusted hops", func(t *testing.T) {
		_, badStatusErr := NewForwardAuthHandler(router, slog.New(slog.DiscardHandler), ForwardAuthOptions{
			BlockStatus: http.StatusOK,
		})
		require.Error(t, badStatusErr)

		_, badHopsErr := NewForwardAuthHandler(router, slog.New(slog.DiscardHandler), ForwardAuthOptions{
			TrustedXFFHops: -1,
		})
		require.Error(t, badHopsErr)
	})

	t.Run("shipped forward_auth_example.yaml loads cleanly and enforces CEL + decoy rules", func(t *testing.T) {
		exPol, loadErr := processor.LoadPolicy("../policies/forward_auth_example.yaml")
		require.NoError(t, loadErr)
		exPol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
		exRouter, rErr := processor.NewRouter([]*processor.PolicySubset{exPol}, slog.New(slog.DiscardHandler), processor.Options{
			Mode: processor.ModeShadow,
		})
		require.NoError(t, rErr)
		t.Cleanup(func() { _ = exRouter.Close() })

		exFA, exErr := NewForwardAuthHandler(exRouter, slog.New(slog.DiscardHandler))
		require.NoError(t, exErr)

		// Internal monitor hitting /api/health is allowed by allow-internal-monitors
		reqInt := httptest.NewRequest(http.MethodGet, "/_chicane/auth", nil)
		reqInt.Header.Set("X-Forwarded-Host", "app.example.com")
		reqInt.Header.Set("X-Forwarded-Method", http.MethodGet)
		reqInt.Header.Set("X-Forwarded-Uri", "/api/health")
		reqInt.Header.Set("X-Forwarded-For", "10.1.2.3")
		recInt := httptest.NewRecorder()
		exFA.ServeHTTP(recInt, reqInt)
		assert.Equal(t, http.StatusOK, recInt.Code)
		assert.Equal(t, "allow", recInt.Header().Get("X-Chicane-Decision"))

		// Negative check: internal CIDR hitting a non-/api/health path does NOT short-circuit allow
		// and still reaches CEL detection rules (headless script -> 403 blocked).
		reqIntNonHealth := httptest.NewRequest(http.MethodGet, "/_chicane/auth", nil)
		reqIntNonHealth.Header.Set("X-Forwarded-Host", "app.example.com")
		reqIntNonHealth.Header.Set("X-Forwarded-Method", http.MethodGet)
		reqIntNonHealth.Header.Set("X-Forwarded-Uri", "/api/items")
		reqIntNonHealth.Header.Set("X-Forwarded-For", "10.1.2.3")
		reqIntNonHealth.Header.Set("User-Agent", "python-httpx/0.28")
		recIntNonHealth := httptest.NewRecorder()
		exFA.ServeHTTP(recIntNonHealth, reqIntNonHealth)
		assert.Equal(t, http.StatusForbidden, recIntNonHealth.Code)
		assert.Equal(t, "blocked", recIntNonHealth.Header().Get("X-Chicane-Decision"))

		// External headless script hitting /api/items is blocked (403) by CEL labyrinth rule
		reqBot := httptest.NewRequest(http.MethodGet, "/_chicane/auth", nil)
		reqBot.Header.Set("X-Forwarded-Host", "app.example.com")
		reqBot.Header.Set("X-Forwarded-Method", http.MethodGet)
		reqBot.Header.Set("X-Forwarded-Uri", "/api/items")
		reqBot.Header.Set("X-Forwarded-For", "198.51.100.77")
		reqBot.Header.Set("User-Agent", "python-httpx/0.28")
		recBot := httptest.NewRecorder()
		exFA.ServeHTTP(recBot, reqBot)
		assert.Equal(t, http.StatusForbidden, recBot.Code)
		assert.Equal(t, "blocked", recBot.Header().Get("X-Chicane-Decision"))

		// Even internal monitor hitting /.env still triggers zero-FP canary -> 403 blocked
		reqCanary := httptest.NewRequest(http.MethodGet, "/_chicane/auth", nil)
		reqCanary.Header.Set("X-Forwarded-Host", "app.example.com")
		reqCanary.Header.Set("X-Forwarded-Method", http.MethodGet)
		reqCanary.Header.Set("X-Forwarded-Uri", "/.env")
		reqCanary.Header.Set("X-Forwarded-For", "10.1.2.3")
		recCanary := httptest.NewRecorder()
		exFA.ServeHTTP(recCanary, reqCanary)
		assert.Equal(t, http.StatusForbidden, recCanary.Code)
		assert.Equal(t, "blocked", recCanary.Header().Get("X-Chicane-Decision"))
	})
}

func TestForwardAuthDeployExamples(t *testing.T) {
	t.Parallel()
	aliases := []string{
		"X-Original-Host", "X-Original-Method", "X-Original-URI", "X-Original-Url",
		"X-Real-IP", "X-Envoy-External-Address", "X-JA4", "X-TLS-JA4", "CloudFront-Viewer-JA4-Fingerprint", "CloudFront-Viewer-ASN",
	}
	for _, tc := range []struct {
		name, composePath, cfgPath, readmePath string
		cfgIsYAML                              bool
	}{
		{"traefik", "../deploy/traefik/docker-compose.yml", "../deploy/traefik/dynamic.yml", "../deploy/traefik/README.md", true},
		{"caddy", "../deploy/caddy/docker-compose.yml", "../deploy/caddy/Caddyfile", "../deploy/caddy/README.md", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rawCompose, err := os.ReadFile(tc.composePath)
			require.NoError(t, err)
			var parsed struct {
				Services map[string]struct {
					Image string `yaml:"image"`
				} `yaml:"services"`
			}
			require.NoError(t, yaml.Unmarshal(rawCompose, &parsed))
			for svc, def := range parsed.Services {
				if def.Image != "" {
					assert.Contains(t, def.Image, "@sha256:", "service %s image must be digest-pinned", svc)
				}
			}
			for _, want := range []string{`command: ["forward-auth"]`, `FORWARD_AUTH_ALLOW_NON_LOOPBACK: "true"`, "forward_auth_example.yaml", "../local/demo_upstream.py:/app/demo_upstream.py:ro"} {
				assert.Contains(t, string(rawCompose), want)
			}
			rawCfg, err := os.ReadFile(tc.cfgPath)
			require.NoError(t, err)
			if tc.cfgIsYAML {
				var cfgParsed map[string]any
				require.NoError(t, yaml.Unmarshal(rawCfg, &cfgParsed))
			}
			for _, hdr := range aliases {
				assert.Contains(t, string(rawCfg), hdr)
			}
			rawReadme, err := os.ReadFile(tc.readmePath)
			require.NoError(t, err)
			for _, want := range []string{"/healthz", "/.env", "/about", "X-Original-URI", "X-Real-IP"} {
				assert.Contains(t, string(rawReadme), want)
			}
		})
	}
}

func TestZonedIPv6RejectedInForwardAuthAndNormalizedForRemoteAddr(t *testing.T) {
	t.Parallel()

	// Forwarded IP headers with IPv6 zone identifiers must fail closed.
	for _, raw := range []string{"2001:db8::1%eth0", "fe80::1%en0", "::ffff:198.51.100.1%eth0"} {
		_, err := parseStrictIP(raw)
		require.Error(t, err, "parseStrictIP must reject zoned IPv6 %q", raw)
	}
	got, err := parseStrictIP("2001:db8::1")
	require.NoError(t, err)
	assert.Equal(t, "2001:db8::1", got)

	pol := writeForwardAuthTestPolicy(t)
	router, err := processor.NewRouter([]*processor.PolicySubset{pol}, slog.New(slog.DiscardHandler), processor.Options{
		Mode: processor.ModeShadow,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = router.Close() })

	fa, err := NewForwardAuthHandler(router, slog.New(slog.DiscardHandler))
	require.NoError(t, err)

	for _, hdr := range []string{"X-Forwarded-For", "X-Real-IP", "X-Envoy-External-Address"} {
		req := httptest.NewRequest(http.MethodGet, "/_chicane/forward-auth", nil)
		req.RemoteAddr = "127.0.0.1:54321"
		req.Header.Set("X-Forwarded-Method", http.MethodGet)
		req.Header.Set("X-Forwarded-Uri", "/contact")
		req.Header.Set("X-Forwarded-Host", "example.com")
		req.Header.Set(hdr, "2001:db8::1%eth0")
		rec := httptest.NewRecorder()
		fa.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusBadRequest, rec.Code, "header %s must reject zoned IPv6", hdr)
	}

	// Direct peer RemoteAddr on a link-local IPv6 socket strips %zone consistently with VerifiedClientIP.
	req := httptest.NewRequest(http.MethodGet, "http://app.example.com/contact", nil)
	req.RemoteAddr = "[fe80::1%en0]:54321"
	hdrs := normalizeRequestHeadersCore(req, false, false)
	assert.Equal(t, "fe80::1", hdrs["x-envoy-external-address"])
	assert.Equal(t, "fe80::1", resolveVerifiedProxyClientIP(req, false, 0))
}
