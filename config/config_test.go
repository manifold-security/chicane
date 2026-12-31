package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadDefaultsAndOverrides(t *testing.T) {
	t.Setenv("EXTPROC_MODE", "challenge")
	t.Setenv("EXTPROC_ENTITY_HOLD_ACTION", "header")
	t.Setenv("EXTPROC_REQUIRE_FORM_RENDER", "true")
	t.Setenv("EXTPROC_GRPC_ADDR", ":55051")
	t.Setenv("EXTPROC_HEALTH_ADDR", ":8081")
	t.Setenv("POLICY_PATH", "policies/saas_scanner_site.yaml")
	t.Setenv("EXTRA_POLICY_PATHS", "policies/marketing_site.yaml, policies/local_demo.yaml")
	t.Setenv("EXTPROC_DECISION_TTL", "45m")
	t.Setenv("EXTPROC_DEBUG_HEADERS", "true")
	t.Setenv("LOG_LEVEL", "debug")
	t.Setenv("LOG_FORMAT", "json")
	t.Setenv("EVALUATOR_PROVIDER", "webhook")
	t.Setenv("EVALUATOR_BASE_URL", "https://scorer.internal.example/v1/evaluate")
	t.Setenv("EVALUATOR_MODEL", "scorer-v1")
	t.Setenv("EVALUATOR_FALLBACK_MODELS", "scorer-v2, scorer-v3, scorer-v2")
	t.Setenv("EVALUATOR_MAX_RETRIES", "1")
	t.Setenv("EVALUATOR_TIMEOUT", "25s")
	t.Setenv("EVALUATOR_MAX_PER_HOUR", "120")
	t.Setenv("PROXY_UPSTREAM_URL", "http://127.0.0.1:3000")
	t.Setenv("PROXY_PRESERVE_HOST", "true")
	t.Setenv("PROXY_TRUSTED_PROXY", "true")

	cfg, err := Load()
	require.NoError(t, err)
	assert.Equal(t, "challenge", cfg.Mode)
	assert.Equal(t, "header", cfg.EntityHoldAction)
	assert.True(t, cfg.RequireFormRender)
	assert.Equal(t, ":55051", cfg.GRPCAddr)
	assert.Equal(t, "127.0.0.1:9090", cfg.AdminAddr)
	assert.Equal(t, ":8081", cfg.HealthAddr)
	assert.Equal(t, "policies/saas_scanner_site.yaml", cfg.PolicyPath)
	assert.Equal(t, []string{"policies/marketing_site.yaml", "policies/local_demo.yaml"}, cfg.ExtraPolicyPaths)
	assert.Equal(t, 45*time.Minute, cfg.DecisionTTL)
	assert.True(t, cfg.DebugHeaders)
	assert.Equal(t, "debug", cfg.LogLevel)
	assert.Equal(t, "json", cfg.LogFormat)
	assert.Equal(t, "webhook", cfg.EvaluatorProvider)
	assert.Equal(t, "scorer-v1", cfg.EvaluatorModel)
	assert.Equal(t, []string{"scorer-v2", "scorer-v3"}, cfg.EvaluatorFallbackModels)
	assert.Equal(t, 1, cfg.EvaluatorMaxRetries)
	assert.True(t, cfg.EvaluatorMaxRetriesSet)
	assert.Equal(t, 25*time.Second, cfg.EvaluatorTimeout)
	assert.Equal(t, 120, cfg.EvaluatorMaxPerHour)
	assert.Equal(t, "http://127.0.0.1:3000", cfg.ProxyUpstreamURL)
	assert.True(t, cfg.ProxyPreserveHost)
	assert.True(t, cfg.ProxyTrustedProxy)
}

func TestLoadTreatsEmptyEnvPlaceholdersAsDefaults(t *testing.T) {
	t.Setenv("EXTPROC_MODE", "")
	t.Setenv("EXTPROC_ENTITY_HOLD_ACTION", "")
	t.Setenv("EXTPROC_REQUIRE_FORM_RENDER", "")
	t.Setenv("LOG_LEVEL", "")
	t.Setenv("LOG_FORMAT", "")
	t.Setenv("EXTPROC_GRPC_ADDR", "")
	t.Setenv("EXTPROC_ADMIN_ADDR", "")
	t.Setenv("EXTPROC_DEBUG_HEADERS", "")
	t.Setenv("EVALUATOR_PROVIDER", "")
	t.Setenv("EVALUATOR_FALLBACK_MODELS", "")
	t.Setenv("EVALUATOR_MAX_RETRIES", "")
	t.Setenv("EVALUATOR_TIMEOUT", "")
	t.Setenv("EVALUATOR_RPS", "")
	t.Setenv("EVALUATOR_BURST", "")
	t.Setenv("EVALUATOR_MAX_PER_HOUR", "")
	t.Setenv("HEALTHCHECK_URL", "")
	t.Setenv("HEALTHCHECK_TIMEOUT", "")

	cfg, err := Load()
	require.NoError(t, err)
	assert.Equal(t, "observe", cfg.Mode)
	assert.Empty(t, cfg.EntityHoldAction)
	assert.False(t, cfg.RequireFormRender)
	assert.Equal(t, "info", cfg.LogLevel)
	assert.Equal(t, "auto", cfg.LogFormat)
	assert.Equal(t, ":50051", cfg.GRPCAddr)
	assert.Equal(t, "127.0.0.1:9090", cfg.AdminAddr)
	assert.False(t, cfg.DebugHeaders)
	assert.Equal(t, "none", cfg.EvaluatorProvider)
	assert.Empty(t, cfg.EvaluatorFallbackModels)
	assert.Equal(t, 2, cfg.EvaluatorMaxRetries)
	assert.Equal(t, 20*time.Second, cfg.EvaluatorTimeout)
	assert.InDelta(t, 0.5, cfg.EvaluatorRPS, 1e-9)
	assert.Equal(t, 10, cfg.EvaluatorBurst)
	assert.Equal(t, 300, cfg.EvaluatorMaxPerHour)

	hc, err := LoadHealthcheck()
	require.NoError(t, err)
	assert.Equal(t, "http://127.0.0.1:9090/healthz", hc.URL)
	assert.Equal(t, 3*time.Second, hc.Timeout)

	fa, err := LoadForwardAuth()
	require.NoError(t, err)
	assert.Equal(t, "127.0.0.1:8082", fa.ListenAddr)
	assert.Equal(t, 403, fa.BlockStatus)
	assert.Equal(t, 0, fa.TrustedXFFHops)
}

func TestLoadHealthcheckIsolatedFromInvalidRuntimeEnv(t *testing.T) {
	t.Setenv("EXTPROC_MODE", "INVALID_MODE")
	t.Setenv("EVALUATOR_PROVIDER", "not-a-provider")
	t.Setenv("HEALTHCHECK_URL", "http://127.0.0.1:8081/healthz")
	t.Setenv("HEALTHCHECK_TIMEOUT", "5s")

	hc, err := LoadHealthcheck()
	require.NoError(t, err)
	assert.Equal(t, "http://127.0.0.1:8081/healthz", hc.URL)
	assert.Equal(t, 5*time.Second, hc.Timeout)
}

func TestLoadValidationErrorsAndCustomProviders(t *testing.T) {
	t.Run("rejects case-mismatched or unknown mode", func(t *testing.T) {
		t.Setenv("EXTPROC_MODE", "Observe")
		_, err := Load()
		require.ErrorContains(t, err, "EXTPROC_MODE")
	})

	t.Run("rejects unknown entity hold action override", func(t *testing.T) {
		t.Setenv("EXTPROC_ENTITY_HOLD_ACTION", "drop")
		_, err := Load()
		require.ErrorContains(t, err, "EXTPROC_ENTITY_HOLD_ACTION")
	})

	t.Run("rejects unknown log format", func(t *testing.T) {
		t.Setenv("LOG_FORMAT", "yaml")
		_, err := Load()
		require.ErrorContains(t, err, "LOG_FORMAT")
	})

	t.Run("rejects unregistered evaluator provider by default and accepts via LoadWithOptions", func(t *testing.T) {
		t.Setenv("EVALUATOR_PROVIDER", "custom-llm")
		_, err := Load()
		require.ErrorContains(t, err, "EVALUATOR_PROVIDER")

		cfg, err := LoadWithOptions(LoadOptions{SupportedProviders: []string{"none", "webhook", "custom-llm"}})
		require.NoError(t, err)
		assert.Equal(t, "custom-llm", cfg.EvaluatorProvider)
	})

	t.Run("webhook defaults max_retries to 0 unless explicitly set", func(t *testing.T) {
		t.Setenv("EVALUATOR_PROVIDER", "webhook")
		t.Setenv("EVALUATOR_BASE_URL", "https://scorer.internal.example/v1/evaluate")
		t.Setenv("EVALUATOR_MODE", "advisory")
		cfg, err := Load()
		require.NoError(t, err)
		assert.Equal(t, "webhook", cfg.EvaluatorProvider)
		assert.Equal(t, 0, cfg.EvaluatorMaxRetries)
		assert.False(t, cfg.EvaluatorMaxRetriesSet)
	})

	t.Run("validates evaluator model, fallback models, retries, and timeout bounds", func(t *testing.T) {
		t.Setenv("EVALUATOR_PROVIDER", "none")
		t.Setenv("EVALUATOR_MODEL", "bad\ncontrol")
		_, err := Load()
		require.NoError(t, err)

		t.Setenv("EVALUATOR_PROVIDER", "webhook")
		t.Setenv("EVALUATOR_MODEL", "Évaluation v1")
		_, err = Load()
		require.NoError(t, err)

		t.Setenv("EVALUATOR_MODEL", "bad\ncontrol")
		_, err = Load()
		require.ErrorContains(t, err, "EVALUATOR_MODEL")
		t.Setenv("EVALUATOR_MODEL", "")

		t.Setenv("EVALUATOR_FALLBACK_MODELS", "m1,m2,m3,m4,m5")
		_, err = Load()
		require.ErrorContains(t, err, "EVALUATOR_FALLBACK_MODELS")
		t.Setenv("EVALUATOR_FALLBACK_MODELS", "")
		t.Setenv("EVALUATOR_PROVIDER", "")

		t.Setenv("EVALUATOR_MAX_RETRIES", "6")
		_, err = Load()
		require.ErrorContains(t, err, "EVALUATOR_MAX_RETRIES")
		t.Setenv("EVALUATOR_MAX_RETRIES", "-1")
		_, err = Load()
		require.ErrorContains(t, err, "EVALUATOR_MAX_RETRIES")
		t.Setenv("EVALUATOR_MAX_RETRIES", "")

		t.Setenv("EVALUATOR_TIMEOUT", "0s")
		_, err = Load()
		require.ErrorContains(t, err, "EVALUATOR_TIMEOUT")
		t.Setenv("EVALUATOR_TIMEOUT", "5m")
		_, err = Load()
		require.ErrorContains(t, err, "EVALUATOR_TIMEOUT")
		t.Setenv("EVALUATOR_TIMEOUT", "")

		for _, badRPS := range []string{"NaN", "+Inf", "-Inf", "-0.5"} {
			t.Setenv("EVALUATOR_RPS", badRPS)
			_, err = Load()
			require.ErrorContains(t, err, "EVALUATOR_RPS")
		}
	})

	t.Run("validates forward-auth and intel webhook settings", func(t *testing.T) {
		t.Setenv("FORWARD_AUTH_LISTEN_ADDR", "0.0.0.0:8082")
		_, err := LoadForwardAuth()
		require.ErrorContains(t, err, "FORWARD_AUTH_ALLOW_NON_LOOPBACK")

		t.Setenv("EXTPROC_INTEL_WEBHOOK_URL", "https://169.254.169.254/latest/meta-data")
		t.Setenv("EXTPROC_INTEL_WEBHOOK_SECRET", "valid-webhook-secret")
		_, err = Load()
		require.ErrorContains(t, err, "blocked")
	})
}

func TestProxyUpstreamTimeout(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want time.Duration
	}{
		{"", 55 * time.Second},
		{" 1m30s ", 90 * time.Second},
		{"15m", 15 * time.Minute},
	} {
		t.Setenv("PROXY_UPSTREAM_TIMEOUT", tc.raw)
		cfg, err := Load()
		require.NoError(t, err)
		assert.Equal(t, tc.want, cfg.ProxyUpstreamTimeout)
	}
	for _, raw := range []string{"0s", "-1s", "15m1s", "invalid", "90"} {
		t.Setenv("PROXY_UPSTREAM_TIMEOUT", raw)
		_, err := Load()
		require.ErrorContains(t, err, "PROXY_UPSTREAM_TIMEOUT", "input %q", raw)
	}
}
