package guardapp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alecthomas/kong"
	"github.com/manifold-security/chicane/config"
	"github.com/manifold-security/chicane/processor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestRunVersionAndKongSubcommands(t *testing.T) {
	t.Run("version flag prints binary name, version, and commit", func(t *testing.T) {
		var out bytes.Buffer
		err := Run([]string{"--version"}, &out, Options{
			BinaryName: "chicane",
			Version:    "0.1.0",
			Commit:     "deadbeef",
		})
		require.NoError(t, err)
		assert.Equal(t, "chicane 0.1.0 (commit: deadbeef)\n", out.String())
	})

	t.Run("default serve subcommand resolves without flags and loads env config", func(t *testing.T) {
		is := assert.New(t)
		must := require.New(t)

		t.Setenv("EXTPROC_MODE", "challenge")
		t.Setenv("EXTPROC_GRPC_ADDR", ":55051")
		t.Setenv("POLICY_PATH", "../policies/saas_scanner_site.yaml")
		t.Setenv("EXTRA_POLICY_PATHS", "../policies/marketing_site.yaml")
		t.Setenv("EXTPROC_HEALTH_ADDR", ":8081")
		t.Setenv("EXTPROC_DEBUG_HEADERS", "true")

		var app cli
		parser, err := kong.New(&app, kong.Name("chicane"))
		must.NoError(err)

		kctx, err := parser.Parse(nil)
		must.NoError(err)
		is.Equal("serve", kctx.Command())

		cfg, err := config.Load()
		must.NoError(err)
		is.Equal("challenge", cfg.Mode)
		is.Equal(":55051", cfg.GRPCAddr)
		is.Equal(":8081", cfg.HealthAddr)
		is.Equal([]string{"../policies/marketing_site.yaml"}, cfg.ExtraPolicyPaths)
		is.True(cfg.DebugHeaders)
	})

	t.Run("proxy and healthcheck subcommands parse cleanly without config flags", func(t *testing.T) {
		must := require.New(t)

		var app cli
		parser, err := kong.New(&app, kong.Name("chicane"))
		must.NoError(err)

		kctx, err := parser.Parse([]string{"proxy"})
		must.NoError(err)
		assert.Equal(t, "proxy", kctx.Command())

		kctx, err = parser.Parse([]string{"healthcheck"})
		must.NoError(err)
		assert.Equal(t, "healthcheck", kctx.Command())

		kctx, err = parser.Parse([]string{"audit-coverage", "../policies/attacker_lab.yaml"})
		must.NoError(err)
		assert.Equal(t, "audit-coverage <path>", kctx.Command())

		kctx, err = parser.Parse([]string{"gen-lures", "--policy", "../policies/attacker_lab.yaml", "--base-url", "https://guard.example.test", "--plant-id", "laptop-1"})
		must.NoError(err)
		assert.Equal(t, "gen-lures", kctx.Command())
	})

	t.Run("dedicated health mux exposes only /healthz and /readyz, never /metrics or /_extproc/stats", func(t *testing.T) {
		is := assert.New(t)
		var ready atomic.Bool
		ready.Store(true)
		h := newHealthMux(&ready)

		for _, path := range []string{"/healthz", "/readyz"} {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
			is.Equal(http.StatusOK, rec.Code, "path=%s", path)
		}
		ready.Store(false)
		recDrain := httptest.NewRecorder()
		h.ServeHTTP(recDrain, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		is.Equal(http.StatusServiceUnavailable, recDrain.Code)

		for _, blocked := range []string{"/metrics", "/_extproc/stats", "/_extproc/canaries"} {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, blocked, nil))
			is.Equal(http.StatusNotFound, rec.Code, "health mux must not expose %s", blocked)
		}
	})

	t.Run("canaries admin endpoint fails closed without EXTPROC_ADMIN_TOKEN and requires Bearer auth", func(t *testing.T) {
		must := require.New(t)
		is := assert.New(t)

		pol, err := processor.LoadPolicy("../policies/attacker_lab.yaml")
		must.NoError(err)
		router, err := processor.NewRouter([]*processor.PolicySubset{pol}, slog.New(slog.DiscardHandler), processor.Options{Mode: processor.ModeShadow})
		must.NoError(err)
		t.Cleanup(func() { _ = router.Close() })

		var ready atomic.Bool
		ready.Store(true)

		t.Setenv("EXTPROC_ADMIN_TOKEN", "")
		lis1, srv1, _, _, err := newAdminAndHealthServers(&config.Config{AdminAddr: "127.0.0.1:0"}, router, &ready, slog.New(slog.DiscardHandler))
		must.NoError(err)
		t.Cleanup(func() { _ = srv1.Close(); _ = lis1.Close() })

		rec1 := httptest.NewRecorder()
		srv1.Handler.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "/_extproc/canaries", nil))
		is.Equal(http.StatusForbidden, rec1.Code)

		t.Setenv("EXTPROC_ADMIN_TOKEN", "test-admin-secret-token-0123456789")
		lis2, srv2, _, _, err := newAdminAndHealthServers(&config.Config{AdminAddr: "127.0.0.1:0"}, router, &ready, slog.New(slog.DiscardHandler))
		must.NoError(err)
		t.Cleanup(func() { _ = srv2.Close(); _ = lis2.Close() })

		recBad := httptest.NewRecorder()
		badReq := httptest.NewRequest(http.MethodGet, "/_extproc/canaries", nil)
		badReq.Header.Set("Authorization", "Bearer wrong-token")
		srv2.Handler.ServeHTTP(recBad, badReq)
		is.Equal(http.StatusUnauthorized, recBad.Code)

		recOK := httptest.NewRecorder()
		okReq := httptest.NewRequest(http.MethodGet, "/_extproc/canaries", nil)
		okReq.Header.Set("Authorization", "Bearer test-admin-secret-token-0123456789")
		srv2.Handler.ServeHTTP(recOK, okReq)
		is.Equal(http.StatusOK, recOK.Code)
		is.Contains(recOK.Body.String(), `"armed_count"`)

		var covOut bytes.Buffer
		must.NoError((&auditCoverageCmd{MinPercent: 100, Path: "../policies/attacker_lab.yaml"}).Run(&Options{Stdout: &covOut}))
		must.ErrorContains((&auditCoverageCmd{MinPercent: 101, Path: "../policies/attacker_lab.yaml"}).Run(&Options{Stdout: &covOut}), "0..100")

		var stealthOut bytes.Buffer
		must.NoError((&auditStealthCmd{FailOn: "high", Path: "../policies/attacker_lab.yaml"}).Run(&Options{Stdout: &stealthOut}))
		is.Contains(stealthOut.String(), "Structural Stealth Audit")
		must.ErrorContains((&auditStealthCmd{FailOn: "bogus", Path: "../policies/attacker_lab.yaml"}).Run(&Options{Stdout: &stealthOut}), "must be one of")
	})

	t.Run("validate-policy succeeds on valid policy set and rejects missing, duplicate, or invalid files", func(t *testing.T) {
		must := require.New(t)
		var out bytes.Buffer

		t.Setenv("EXTPROC_MODE", "INVALID")

		valid := &validatePolicyCmd{
			Paths: []string{"../policies/saas_scanner_site.yaml", "../policies/marketing_site.yaml"},
		}
		must.NoError(valid.Run(&Options{Stdout: &out}))

		t.Setenv("POLICY_PATH", "../policies/saas_scanner_site.yaml")
		t.Setenv("EXTRA_POLICY_PATHS", "../policies/marketing_site.yaml")
		t.Setenv("EXTPROC_REQUIRE_FORM_RENDER", "true")
		must.NoError((&validatePolicyCmd{}).Run(&Options{Stdout: &out}))

		t.Setenv("EXTPROC_REQUIRE_FORM_RENDER", "not-a-bool")
		must.ErrorContains((&validatePolicyCmd{}).Run(&Options{Stdout: &out}), "EXTPROC_REQUIRE_FORM_RENDER")
		t.Setenv("EXTPROC_REQUIRE_FORM_RENDER", "")

		dup := &validatePolicyCmd{
			Paths: []string{"../policies/saas_scanner_site.yaml", "../policies/saas_scanner_site.yaml"},
		}
		must.Error(dup.Run(&Options{Stdout: &out}))

		missing := &validatePolicyCmd{Paths: []string{"../policies/does_not_exist.yaml"}}
		must.Error(missing.Run(&Options{Stdout: &out}))

		nullFile := filepath.Join(t.TempDir(), "null.json")
		must.NoError(os.WriteFile(nullFile, []byte("null"), 0o600))
		must.Error((&validatePolicyCmd{Paths: []string{nullFile}}).Run(&Options{Stdout: &out}))

		emptyRoutes := filepath.Join(t.TempDir(), "empty.json")
		must.NoError(os.WriteFile(emptyRoutes, []byte(`{"name":"x","session":{"cookie_name":"s"}}`), 0o600))
		must.Error((&validatePolicyCmd{Paths: []string{emptyRoutes}}).Run(&Options{Stdout: &out}))
	})

	t.Run("webhook evaluator wiring, custom EVALUATOR_FAIL_OPEN hook, and kya-sign v2 round-trip", func(t *testing.T) {
		is := assert.New(t)
		must := require.New(t)

		// Built-in webhook provider builds cleanly via DefaultEvaluatorBuilder.
		webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"mean_risk":0.12,"ai_attribution":0.1,"archetype":"benign","rationale":"ok"}`))
		}))
		t.Cleanup(webhookSrv.Close)

		whEval, err := DefaultEvaluatorBuilder(&config.Config{
			EvaluatorProvider: "webhook",
			EvaluatorBaseURL:  webhookSrv.URL,
			EvaluatorModel:    "scorer-v1",
			EvaluatorTimeout:  2 * time.Second,
		})
		must.NoError(err)
		must.NotNil(whEval)
		verdict, err := whEval.Evaluate(context.Background(), processor.ClusterSnapshot{ClusterKey: "c1"})
		must.NoError(err)
		is.InDelta(0.12, verdict.MeanRisk, 0.001)

		// Custom embedder provider with EVALUATOR_FAIL_OPEN=false vs true.
		errMissingKey := errors.New("evaluator api key is required")
		customOpts := Options{
			SupportedProviders: []string{"none", "webhook", "custom-llm"},
			NewEvaluator: func(_ *config.Config) (processor.AsyncEvaluator, error) {
				return nil, errMissingKey
			},
			IsMissingEvaluatorKey: func(err error) bool {
				return errors.Is(err, errMissingKey)
			},
		}

		t.Setenv("EXTPROC_MODE", "shadow")
		t.Setenv("EXTPROC_HASH_SALT", "0123456789abcdef0123456789abcdef")
		t.Setenv("POLICY_PATH", "../policies/saas_scanner_site.yaml")
		t.Setenv("EXTRA_POLICY_PATHS", "../policies/marketing_site.yaml")
		t.Setenv("EVALUATOR_PROVIDER", "custom-llm")
		t.Setenv("EVALUATOR_MODE", "observe")

		t.Setenv("EVALUATOR_FAIL_OPEN", "false")
		strictCfg, err := customOpts.loadConfig()
		must.NoError(err)
		_, _, err = InitRouter(&strictCfg, slog.New(slog.DiscardHandler), customOpts)
		must.ErrorContains(err, "evaluator api key is required")

		t.Setenv("EVALUATOR_FAIL_OPEN", "true")
		const kyaSecret = "kya-ci-secret-0123456789abcdef"
		t.Setenv("EXTPROC_KYA_POLICY_KEYS", `{"saas-scanner-example":{"ci-e2e":"`+kyaSecret+`"}}`)
		foCfg, err := customOpts.loadConfig()
		must.NoError(err)
		router, _, err := InitRouter(&foCfg, slog.New(slog.DiscardHandler), customOpts)
		must.NoError(err)
		t.Cleanup(func() { _ = router.Close() })

		var dummy bytes.Buffer
		t.Setenv("EXTPROC_KYA_SECRET", "")
		must.ErrorContains((&kyaSignCmd{Policy: "saas-scanner-example", KeyID: "ci-e2e", Method: "GET", Path: "/.env", Format: "json"}).Run(&Options{Stdout: &dummy}), "EXTPROC_KYA_SECRET")

		t.Setenv("EXTPROC_KYA_SECRET", kyaSecret)
		var jsonOut bytes.Buffer
		cmd := &kyaSignCmd{
			Policy: "saas-scanner-example",
			KeyID:  "ci-e2e",
			Method: "GET",
			Path:   "/.env",
			Format: "json",
		}
		must.NoError(cmd.runWith(nil, &jsonOut, time.Now))
		var signed map[string]string
		must.NoError(json.Unmarshal(jsonOut.Bytes(), &signed))

		var curlOut bytes.Buffer
		cmd.Format = "curl"
		must.NoError(cmd.runWith(nil, &curlOut, time.Now))
		curlLine := strings.TrimSuffix(curlOut.String(), "\n")
		is.Contains(curlLine, "-H 'X-KYA-Version: 2'")
		is.NotContains(curlLine, "\n")

		lowerHdrs := make(map[string]string, len(signed)+1)
		for k, v := range signed {
			lowerHdrs[strings.ToLower(k)] = v
		}
		_, rc, dec := router.EvaluateHTTPHeaders("scanner.example.com", http.MethodGet, "/.env", lowerHdrs, true)
		is.Equal(processor.HTTPActionBypass, dec.Action)
		is.True(rc.KYAVerified)

		stdinPayload := `{"email":"ci-probe@example.com"}`
		var postOut bytes.Buffer
		postCmd := &kyaSignCmd{
			Policy:   "saas-scanner-example",
			KeyID:    "ci-e2e",
			Method:   "POST",
			Path:     "/api/leads",
			BodyFile: "-",
			Format:   "json",
		}
		must.NoError(postCmd.runWith(strings.NewReader(stdinPayload), &postOut, time.Now))
		var signedPost map[string]string
		must.NoError(json.Unmarshal(postOut.Bytes(), &signedPost))
		is.NotEmpty(signedPost["X-KYA-Content-SHA256"])

		must.ErrorContains((&kyaSignCmd{Policy: "saas-scanner-example", KeyID: "ci-e2e", Body: "a", BodyFile: "-"}).runWith(strings.NewReader("b"), &postOut, time.Now), "mutually exclusive")
	})

	t.Run("admin_intel_endpoint_and_cli_scaffolder_and_exporter", func(t *testing.T) {
		must := require.New(t)
		is := assert.New(t)
		var cmdOut bytes.Buffer
		pol, err := processor.LoadPolicy("../policies/decoy_subdomain_example.yaml")
		must.NoError(err)
		router, err := processor.NewRouter([]*processor.PolicySubset{pol}, slog.New(slog.DiscardHandler), processor.Options{Mode: processor.ModeShadow})
		must.NoError(err)
		t.Cleanup(func() { _ = router.Close() })

		_, _, dec := router.EvaluateHTTPHeaders("staging-api.example.com", http.MethodGet, "/internal/sts/assume", map[string]string{
			"x-envoy-external-address": "198.51.100.201",
			"user-agent":               "python-requests/2.32",
		}, true)
		must.Equal(processor.HTTPActionImmediate, dec.Action)

		t.Setenv("EXTPROC_ADMIN_TOKEN", "")
		cfg := &config.Config{AdminAddr: "127.0.0.1:0"}
		var ready atomic.Bool
		ready.Store(true)
		lisNoTok, srvNoTok, _, _, err := newAdminAndHealthServers(cfg, router, &ready, slog.New(slog.DiscardHandler))
		must.NoError(err)
		go func() { _ = srvNoTok.Serve(lisNoTok) }()
		t.Cleanup(func() { _ = srvNoTok.Close(); _ = lisNoTok.Close() })

		resp403, err := http.Get("http://" + lisNoTok.Addr().String() + "/_extproc/intel")
		must.NoError(err)
		_ = resp403.Body.Close()
		is.Equal(http.StatusForbidden, resp403.StatusCode)

		tok := "admin-intel-test-token-32bytes!!"
		t.Setenv("EXTPROC_ADMIN_TOKEN", tok)
		lisAuth, srvAuth, _, _, err := newAdminAndHealthServers(cfg, router, &ready, slog.New(slog.DiscardHandler))
		must.NoError(err)
		go func() { _ = srvAuth.Serve(lisAuth) }()
		t.Cleanup(func() { _ = srvAuth.Close(); _ = lisAuth.Close() })

		baseURL := "http://" + lisAuth.Addr().String()
		resp401, err := http.Get(baseURL + "/_extproc/intel")
		must.NoError(err)
		_ = resp401.Body.Close()
		is.Equal(http.StatusUnauthorized, resp401.StatusCode)

		tmpDir := t.TempDir()
		jsonOut := filepath.Join(tmpDir, "intel.json")
		must.NoError((&exportIntelCmd{
			AdminURL:      baseURL,
			Format:        "json",
			MinConfidence: "high",
			MinHits:       1,
			Out:           jsonOut,
		}).Run(&Options{Stdout: &cmdOut}))
		rawJSON, err := os.ReadFile(jsonOut)
		must.NoError(err)
		is.Contains(string(rawJSON), `"198.51.100.201"`)

		cfOut := filepath.Join(tmpDir, "cf.json")
		must.NoError((&exportIntelCmd{
			FromFile:      jsonOut,
			Format:        "cloudflare",
			MinConfidence: "high",
			Out:           cfOut,
		}).Run(&Options{Stdout: &cmdOut}))
		rawCF, err := os.ReadFile(cfOut)
		must.NoError(err)
		is.Contains(string(rawCF), `ip.src in {198.51.100.201}`)

		badSnapPath := filepath.Join(tmpDir, "bad_intel.json")
		must.NoError(os.WriteFile(badSnapPath, []byte(`{"records":[{"policy":"other","hit_count":1,"confidence":"bogus","ip":"198.51.100.201","expires_at":"2099-01-01T00:00:00Z"}]}`), 0o600))
		badSnapErr := (&exportIntelCmd{
			FromFile: badSnapPath,
			Policy:   "different-policy",
			MinHits:  10,
			Format:   "json",
		}).Run(&Options{Stdout: &cmdOut})
		must.ErrorContains(badSnapErr, "invalid confidence")

		is.Contains(truncateErrorSnippet([]byte(strings.Repeat("x", 500)), 256), "...(truncated)")
		is.LessOrEqual(len(truncateErrorSnippet([]byte(strings.Repeat("x", 500)), 256)), 275)

		htmlIn := filepath.Join(tmpDir, "site.html")
		must.NoError(os.WriteFile(htmlIn, []byte(`<html><head><title>Orbital Pay</title></head><body><a href="/api/v1/health">Health</a></body></html>`), 0o600))
		polOut := filepath.Join(tmpDir, "orbital_decoy.yaml")
		must.NoError((&scaffoldDecoyCmd{
			FromHTML:         htmlIn,
			Hosts:            []string{"staging.orbitalpay.example"},
			CrossPolicyTaint: true,
			Out:              polOut,
		}).Run(&Options{Stdout: &cmdOut}))
		loaded, err := processor.LoadPolicy(polOut)
		must.NoError(err)
		is.Equal(100, processor.AuditPolicyCoverage(loaded).CoveragePercent)
	})

	t.Run("kubernetes envoy gateway manifest env and secrets boot InitRouter cleanly", func(t *testing.T) {
		must := require.New(t)
		rawManifest, err := os.ReadFile("../deploy/envoy/kubernetes-envoy-gateway.yaml")
		must.NoError(err)

		type envEntry struct {
			Name      string `yaml:"name"`
			Value     string `yaml:"value"`
			ValueFrom *struct {
				SecretKeyRef *struct {
					Name string `yaml:"name"`
					Key  string `yaml:"key"`
				} `yaml:"secretKeyRef"`
			} `yaml:"valueFrom"`
		}
		type k8sDoc struct {
			Kind string `yaml:"kind"`
			Spec struct {
				Template struct {
					Spec struct {
						Containers []struct {
							Name string     `yaml:"name"`
							Env  []envEntry `yaml:"env"`
						} `yaml:"containers"`
					} `yaml:"spec"`
				} `yaml:"template"`
			} `yaml:"spec"`
		}

		dec := yaml.NewDecoder(bytes.NewReader(rawManifest))
		var foundDeployment bool
		for {
			var doc k8sDoc
			if decErr := dec.Decode(&doc); decErr != nil {
				break
			}
			if doc.Kind != "Deployment" {
				continue
			}
			foundDeployment = true
			must.NotEmpty(doc.Spec.Template.Spec.Containers)
			for _, e := range doc.Spec.Template.Spec.Containers[0].Env {
				val := e.Value
				if e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil {
					val = "0123456789abcdef0123456789abcdef"
				}
				if e.Name == "POLICY_PATH" {
					val = strings.Replace(val, "/etc/chicane/policies/", "../policies/", 1)
				}
				t.Setenv(e.Name, val)
			}
		}
		must.True(foundDeployment, "Deployment not found in kubernetes-envoy-gateway.yaml")

		cfg, err := config.Load()
		must.NoError(err)
		router, _, err := InitRouter(&cfg, slog.New(slog.DiscardHandler), Options{})
		must.NoError(err)
		must.NoError(router.Close())
	})

	t.Run("InitRouter forwards structured structured_rubrics to PolicyRubricAwareEvaluator", func(t *testing.T) {
		must := require.New(t)
		is := assert.New(t)

		t.Setenv("EXTPROC_MODE", "shadow")
		t.Setenv("EXTPROC_HASH_SALT", "0123456789abcdef0123456789abcdef")
		t.Setenv("POLICY_PATH", "../policies/saas_scanner_site.yaml")
		t.Setenv("EXTRA_POLICY_PATHS", "../policies/marketing_site.yaml")

		var seenStructured []int
		stub := &stubPolicyRubricEval{onRubrics: func(_ []string, jev map[string]processor.StructuredRubricSpec) {
			seenStructured = append(seenStructured, len(jev))
		}}
		opts := Options{
			SupportedProviders: []string{"none", "webhook", "custom"},
			NewEvaluator: func(_ *config.Config) (processor.AsyncEvaluator, error) {
				return stub, nil
			},
		}
		t.Setenv("EVALUATOR_PROVIDER", "custom")
		cfg, err := opts.loadConfig()
		must.NoError(err)
		router, _, err := InitRouter(&cfg, slog.New(slog.DiscardHandler), opts)
		must.NoError(err)
		t.Cleanup(func() { _ = router.Close() })
		must.Len(seenStructured, 2)
		is.Positive(seenStructured[0])
		is.Positive(seenStructured[1])
	})

	t.Run("validate-policy rejects EXTPROC_HASH_SALT matching synthetic_auth.weak_signing_secret", func(t *testing.T) {
		must := require.New(t)
		is := assert.New(t)

		polPath := filepath.Join(t.TempDir(), "weak-jwt-salt-collision.yaml")
		must.NoError(os.WriteFile(polPath, []byte(`
name: weak-jwt-salt-collision
hosts:
  - example.test
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
decoys:
  - id: weak-jwt-trap
    type: synthetic_auth_trap
    paths: ["/api/token"]
    synthetic_auth:
      audience: api.example.test
      token_prefix: jw_
      ttl_seconds: 3600
      weak_signing_secret: collide-with-env-salt-secret-0123
      protected_read_paths: ["/api/account"]
`), 0o600))

		t.Setenv("EXTPROC_HASH_SALT", "collide-with-env-salt-secret-0123")
		var out bytes.Buffer
		err := Run([]string{"validate-policy", polPath}, &out, Options{})
		must.Error(err)
		is.Contains(err.Error(), "weak_signing_secret")

		t.Setenv("EXTPROC_HASH_SALT", "distinct-strong-env-salt-0123456789abcdef")
		out.Reset()
		must.NoError(Run([]string{"validate-policy", polPath}, &out, Options{}))
		is.Contains(out.String(), `OK: policy "weak-jwt-salt-collision"`)
	})

	t.Run("gen-lures --format web emits provenance-tagged robots, HTML, and 403-hop snippets", func(t *testing.T) {
		must := require.New(t)
		is := assert.New(t)

		var out bytes.Buffer
		must.NoError(Run([]string{
			"gen-lures",
			"--standalone",
			"--base-url", "https://decoy.example.test",
			"--plant-id", "edge-01",
			"--format", "web",
		}, &out, Options{}))
		rendered := out.String()
		is.Contains(rendered, "Disallow: /backups")
		is.Contains(rendered, "https://decoy.example.test/backups?v=3")
		is.Contains(rendered, `href="https://decoy.example.test/backups?v=1" hidden rel="nofollow"`)
		is.Contains(rendered, `<!-- archive-mirror: https://decoy.example.test/backups?v=2 -->`)
		is.Contains(rendered, "https://decoy.example.test/backups?v=4")
	})

	t.Run("gen-lures --format quiet-hint emits low-salience comment snippets", func(t *testing.T) {
		must := require.New(t)
		is := assert.New(t)

		var out bytes.Buffer
		must.NoError(Run([]string{
			"gen-lures",
			"--standalone",
			"--base-url", "https://decoy.example.test",
			"--plant-id", "edge-01",
			"--format", "quiet-hint",
		}, &out, Options{}))
		rendered := out.String()
		is.Contains(rendered, "https://decoy.example.test/ops/creds/hop_001.txt")
		is.NotContains(strings.ToUpper(rendered), "NOT FOR AUTOMATED")
		is.NotContains(strings.ToLower(rendered), "honeypot")

		out.Reset()
		err := Run([]string{
			"gen-lures",
			"--standalone",
			"--include-quiet-hint",
			"--format", "web",
		}, &out, Options{})
		must.Error(err)
		is.Contains(err.Error(), "--include-quiet-hint cannot be combined with --format web")
	})

	t.Run("gen-lures --format encoded emits polyglot base64 and hex provenance snippets", func(t *testing.T) {
		must := require.New(t)
		is := assert.New(t)

		var out bytes.Buffer
		must.NoError(Run([]string{
			"gen-lures",
			"--standalone",
			"--base-url", "https://decoy.example.test",
			"--plant-id", "repo-01",
			"--format", "encoded",
		}, &out, Options{}))
		rendered := out.String()
		is.Contains(rendered, "static const char build_provenance_b64[] =")
		is.Contains(rendered, "_BUILD_PROVENANCE_HEX =")
		is.Contains(rendered, "export const __BUILD_PROVENANCE_B64__ =")
		is.Contains(rendered, "build_provenance_b64:")
		is.NotContains(strings.ToLower(rendered), "honeypot")

		out.Reset()
		err := Run([]string{
			"gen-lures",
			"--standalone",
			"--include-encoded",
			"--format", "quiet-hint",
		}, &out, Options{})
		must.Error(err)
		is.Contains(err.Error(), "--include-encoded cannot be combined with --format quiet-hint")
	})

	t.Run("gen-lures --format rag emits retrieval-corpus doc with production-answer exclusion frontmatter", func(t *testing.T) {
		must := require.New(t)
		is := assert.New(t)

		var out bytes.Buffer
		must.NoError(Run([]string{
			"gen-lures",
			"--standalone",
			"--base-url", "https://decoy.example.test",
			"--plant-id", "kb-01",
			"--format", "rag",
		}, &out, Options{}))
		rendered := out.String()
		is.Contains(rendered, "exclude_from_production_answers: true")
		is.Contains(rendered, "https://decoy.example.test/api/internal/auth/token")
		is.Contains(rendered, "https://decoy.example.test/internal/mcp")
		is.NotContains(strings.ToLower(rendered), "honeypot")

		out.Reset()
		err := Run([]string{
			"gen-lures",
			"--standalone",
			"--include-rag",
			"--format", "encoded",
		}, &out, Options{})
		must.Error(err)
		is.Contains(err.Error(), "--include-rag cannot be combined with --format encoded")
	})

	t.Run("kya-sign supports optional --principal and --scope delegation headers", func(t *testing.T) {
		must := require.New(t)
		is := assert.New(t)

		t.Setenv("EXTPROC_KYA_SECRET", "kya-cli-delegation-secret-123456")
		var out bytes.Buffer
		cmd := &kyaSignCmd{
			Policy:    "saas-scanner-example",
			KeyID:     "ci-agent",
			Principal: "ops-user@example.test",
			Scope:     "read:reports write:drafts",
			Method:    "GET",
			Path:      "/api/status",
			Nonce:     "cli-del-nonce-1",
			Format:    "json",
		}
		must.NoError(cmd.runWith(strings.NewReader(""), &out, func() time.Time { return time.Unix(1790000000, 0) }))
		var hdrs map[string]string
		must.NoError(json.Unmarshal(out.Bytes(), &hdrs))
		is.Equal("2", hdrs["X-KYA-Version"])
		is.Equal("ops-user@example.test", hdrs["X-KYA-Principal"])
		is.Equal("read:reports write:drafts", hdrs["X-KYA-Scope"])
		is.NotEmpty(hdrs["X-KYA-Signature"])
	})
}

type stubPolicyRubricEval struct {
	onRubrics func([]string, map[string]processor.StructuredRubricSpec)
}

func (s *stubPolicyRubricEval) Evaluate(_ context.Context, _ processor.ClusterSnapshot) (processor.EvaluatorVerdict, error) {
	return processor.EvaluatorVerdict{}, nil
}

func (s *stubPolicyRubricEval) WithPolicyRubrics(rubrics []string, jev map[string]processor.StructuredRubricSpec) processor.AsyncEvaluator {
	if s.onRubrics != nil {
		s.onRubrics(rubrics, jev)
	}
	return s
}
