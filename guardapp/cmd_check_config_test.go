package guardapp

import (
	"bytes"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/manifold-security/chicane/config"
	"github.com/manifold-security/chicane/processor"
	"github.com/stretchr/testify/require"
)

func TestCheckConfig(t *testing.T) {
	const (
		secret  = "test-value-never-print-01234567890123456789"
		tokens  = `{"ci":"` + secret + `"}`
		primary = "../policies/saas_scanner_site.yaml"
		extra   = "../policies/marketing_site.yaml"
	)
	for _, key := range []string{
		"EXTRA_POLICY_PATHS", "EXTPROC_CDN_ATTESTATION_SECRET", "EXTPROC_ENTITY_HOLD_ACTION",
		"EXTPROC_REQUIRE_FORM_RENDER", "EXTPROC_KYA_KEYS", "EXTPROC_KYA_POLICY_KEYS",
		"EXTPROC_MONITOR_TOKENS", "EXTPROC_MONITOR_POLICY_TOKENS", "EXTPROC_MONITOR_GATEWAY_STRIP",
		"EXTPROC_SCANNER_TOKENS", "EXTPROC_SCANNER_POLICY_TOKENS", "EXTPROC_SCANNER_GATEWAY_STRIP",
		"EXTPROC_INTEL_WEBHOOK_URL", "EXTPROC_ORIGIN_VERIFY_SECRET", "EXTPROC_ORIGIN_VERIFY_SECRET_PREVIOUS",
		"EXTPROC_ALLOW_UNVERIFIED_ORIGIN_PROOF", "PROXY_PRESERVE_HOST", "PROXY_UPSTREAM_URL",
		"FORWARD_AUTH_LISTEN_ADDR", "FORWARD_AUTH_BLOCK_STATUS", "EVALUATOR_BASE_URL", "EVALUATOR_PROVIDER",
	} {
		t.Setenv(key, "")
	}
	t.Setenv("POLICY_PATH", primary)
	t.Setenv("EXTPROC_MODE", "shadow")
	t.Setenv("EXTPROC_HASH_SALT", secret)

	for _, tt := range []struct {
		name, target string
		env          map[string]string
		wantErr      string
	}{
		{"unknown target", "other", nil, "serve"},
		{"invalid mode", "serve", map[string]string{"EXTPROC_MODE": "typo"}, "EXTPROC_MODE"},
		{"missing salt", "serve", map[string]string{"EXTPROC_HASH_SALT": ""}, "EXTPROC_HASH_SALT is required"},
		{"short salt", "serve", map[string]string{"EXTPROC_HASH_SALT": "too-short"}, "EXTPROC_HASH_SALT must be at least"},
		{"ephemeral observe salt", "serve", map[string]string{"EXTPROC_HASH_SALT": "", "EXTPROC_MODE": "observe"}, ""},
		{"demo needs attestation", "serve", map[string]string{"POLICY_PATH": "../policies/local_demo.yaml"}, "EXTPROC_CDN_ATTESTATION_SECRET"},
		{"bad KYA map", "serve", map[string]string{"EXTPROC_KYA_KEYS": secret}, "parse EXTPROC_KYA_KEYS"},
		{"second policy conflict", "serve", map[string]string{"EXTRA_POLICY_PATHS": extra, "EXTPROC_KYA_KEYS": tokens, "EXTPROC_KYA_POLICY_KEYS": `{"marketing-site-example":` + tokens + `}`}, "marketing-site-example"},
		{"unknown scope", "serve", map[string]string{"EXTPROC_MONITOR_POLICY_TOKENS": `{"absent":` + tokens + `}`}, "unknown policy"},
		{"monitor stripping", "serve", map[string]string{"EXTPROC_MONITOR_TOKENS": tokens}, "EXTPROC_MONITOR_GATEWAY_STRIP"},
		{"scanner stripping", "serve", map[string]string{"EXTPROC_SCANNER_TOKENS": tokens}, "EXTPROC_SCANNER_GATEWAY_STRIP"},
		{"webhook endpoint", "serve", map[string]string{"EVALUATOR_PROVIDER": "webhook"}, "EVALUATOR_BASE_URL"},
		{"proxy needs origin", "proxy", nil, "PROXY_UPSTREAM_URL"},
		{"malformed origin", "proxy", map[string]string{"PROXY_UPSTREAM_URL": "http://%zz/" + secret}, "PROXY_UPSTREAM_URL"},
		{"origin query", "proxy", map[string]string{"PROXY_UPSTREAM_URL": "https://app.example.com/?key=" + secret}, "origin-only"},
		{"multi-host routing", "proxy", map[string]string{"PROXY_UPSTREAM_URL": "https://app.example.com", "EXTRA_POLICY_PATHS": extra}, "PreserveHost"},
		{"explicit policy", "forward-auth", map[string]string{"POLICY_PATH": ""}, "POLICY_PATH"},
		{"bad status", "forward-auth", map[string]string{"FORWARD_AUTH_BLOCK_STATUS": "200"}, "FORWARD_AUTH_BLOCK_STATUS"},
		{"CDN proof", "forward-auth", nil, "cdn_form_proof"},
		{"headers only", "forward-auth", map[string]string{"POLICY_PATH": "../policies/forward_auth_example.yaml"}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			var out bytes.Buffer
			err := Run([]string{"check-config", tt.target}, &out, Options{})
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				require.NotContains(t, err.Error(), secret)
				require.Empty(t, out.String())
				return
			}
			require.NoError(t, err)
			require.Contains(t, out.String(), "OK: "+tt.target)
			require.NotContains(t, out.String(), secret)
		})
	}

	t.Run("offline even with integrations configured and listen addresses occupied", func(t *testing.T) {
		var connections atomic.Int32
		srv := httptest.NewUnstartedServer(http.NotFoundHandler())
		srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				connections.Add(1)
			}
		}
		srv.Start()
		defer srv.Close()
		addr := srv.Listener.Addr().String()
		t.Setenv("PROXY_LISTEN_ADDR", addr)
		t.Setenv("EXTPROC_ADMIN_ADDR", addr)
		t.Setenv("PROXY_UPSTREAM_URL", srv.URL)
		t.Setenv("PROXY_PRESERVE_HOST", "true")
		t.Setenv("EXTRA_POLICY_PATHS", extra)
		t.Setenv("REDIS_ADDR", addr)
		t.Setenv("EVALUATOR_PROVIDER", "webhook")
		t.Setenv("EVALUATOR_BASE_URL", srv.URL)
		t.Setenv("EXTPROC_INTEL_WEBHOOK_URL", srv.URL)
		t.Setenv("EXTPROC_INTEL_WEBHOOK_SECRET", secret)
		var out bytes.Buffer
		err := Run([]string{"check-config", "proxy"}, &out, Options{
			NewEvaluator: func(*config.Config) (processor.AsyncEvaluator, error) {
				t.Fatal("called evaluator factory")
				return nil, nil
			},
			NewIPClassifiers: func(*config.Config, *slog.Logger) ([]processor.IPClassifier, error) {
				t.Fatal("called classifier factory")
				return nil, nil
			},
		})
		require.NoError(t, err)
		require.Equal(t, "OK: proxy (mode=shadow, policies=2)\n", out.String())
		require.Zero(t, connections.Load())
	})
}
