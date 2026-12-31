package config

import (
	"cmp"
	"fmt"
	"math"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kelseyhightower/envconfig"
	"github.com/manifold-security/chicane/observability"
	"github.com/manifold-security/chicane/processor"
	"github.com/manifold-security/chicane/proxy"
)

const (
	// ProviderNone disables the optional async evaluator.
	ProviderNone = "none"
	// ProviderWebhook sends sanitized session snapshots to an operator HTTP/HTTPS webhook.
	ProviderWebhook = "webhook"

	defaultLogLevel               = "info"
	defaultLogFormat              = "auto"
	defaultGRPCAddr               = ":50051"
	defaultProxyListenAddr        = ":8080"
	maxProxyUpstreamTimeout       = 15 * time.Minute
	defaultForwardAuthListenAddr  = "127.0.0.1:8082"
	defaultForwardAuthBlockStatus = 403
	defaultAdminAddr              = "127.0.0.1:9090"
	defaultMode                   = "observe"
	defaultEvaluatorProvider      = ProviderNone
	defaultEvaluatorMode          = "enforce"
	defaultEvaluatorMaxRetries    = processor.DefaultEvalMaxRetries
	defaultEvaluatorTimeout       = processor.DefaultEvalTimeout
	defaultEvaluatorRPS           = 0.5
	defaultEvaluatorBurst         = 10
	defaultEvaluatorMaxPerHour    = 300
	maxEvaluatorTimeout           = 2 * time.Minute
	defaultHealthcheckURL         = "http://127.0.0.1:9090/healthz"
	defaultHealthcheckTimeout     = 3 * time.Second
	defaultDecisionTTL            = 30 * time.Minute
)

// DefaultSupportedProviders lists the built-in zero-SDK evaluator providers in OSS chicane.
// Downstream embedders can register additional providers via LoadOptions.SupportedProviders.
var DefaultSupportedProviders = []string{ProviderNone, ProviderWebhook}

// LoadOptions customizes runtime config validation for embedders that register extra evaluator providers.
type LoadOptions struct {
	SupportedProviders []string
}

type emptySafeBool struct {
	val bool
}

func (b *emptySafeBool) Decode(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	v, err := strconv.ParseBool(s)
	if err != nil {
		return err
	}
	b.val = v
	return nil
}

type emptySafeInt struct {
	val int
	set bool
}

func (n *emptySafeInt) Decode(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return err
	}
	n.val = v
	n.set = true
	return nil
}

type emptySafeFloat64 struct {
	val float64
}

func (f *emptySafeFloat64) Decode(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return err
	}
	f.val = v
	return nil
}

type emptySafeDuration struct {
	val time.Duration
}

func (d *emptySafeDuration) Decode(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	d.val = v
	return nil
}

// Config holds all runtime configuration loaded exclusively from environment variables.
type Config struct {
	LogLevel                string
	LogFormat               string
	GRPCAddr                string
	ProxyListenAddr         string
	ProxyUpstreamURL        string
	ProxyUpstreamTimeout    time.Duration
	ProxyPreserveHost       bool
	ProxyTrustedProxy       bool
	ProxyServerHeader       string
	AdminAddr               string
	HealthAddr              string
	PolicyPath              string
	ExtraPolicyPaths        []string
	DecisionTTL             time.Duration
	Mode                    string
	EntityHoldAction        string
	RequireFormRender       bool
	MonitorGatewayStrip     bool
	ScannerGatewayStrip     bool
	DebugHeaders            bool
	RedisAddr               string
	RedisTLSPQOnly          bool
	EvaluatorProvider       string
	EvaluatorMode           string
	EvaluatorFailOpen       bool
	EvaluatorModel          string
	EvaluatorFallbackModels []string
	EvaluatorBaseURL        string
	EvaluatorReasoning      string
	EvaluatorMaxRetries     int
	EvaluatorMaxRetriesSet  bool
	EvaluatorTimeout        time.Duration
	EvaluatorRPS            float64
	EvaluatorBurst          int
	EvaluatorMaxPerHour     int
	IntelWebhookURL         string
	IntelWebhookSecret      string
}

// ForwardAuthConfig holds the isolated environment settings used exclusively by `forward-auth`.
type ForwardAuthConfig struct {
	ListenAddr       string
	BlockStatus      int
	TrustedXFFHops   int
	AllowNonLoopback bool
}

// HealthcheckConfig holds the isolated environment settings used by `healthcheck`.
type HealthcheckConfig struct {
	URL     string
	Timeout time.Duration
}

type rawRuntimeEnv struct {
	LogLevel                string            `envconfig:"LOG_LEVEL"`
	LogFormat               string            `envconfig:"LOG_FORMAT"`
	GRPCAddr                string            `envconfig:"EXTPROC_GRPC_ADDR"`
	ProxyListenAddr         string            `envconfig:"PROXY_LISTEN_ADDR"`
	ProxyUpstreamURL        string            `envconfig:"PROXY_UPSTREAM_URL"`
	ProxyUpstreamTimeout    emptySafeDuration `envconfig:"PROXY_UPSTREAM_TIMEOUT"`
	ProxyPreserveHost       emptySafeBool     `envconfig:"PROXY_PRESERVE_HOST"`
	ProxyTrustedProxy       emptySafeBool     `envconfig:"PROXY_TRUSTED_PROXY"`
	ProxyServerHeader       string            `envconfig:"PROXY_SERVER_HEADER"`
	AdminAddr               string            `envconfig:"EXTPROC_ADMIN_ADDR"`
	HealthAddr              string            `envconfig:"EXTPROC_HEALTH_ADDR"`
	PolicyPath              string            `envconfig:"POLICY_PATH"`
	ExtraPolicyPaths        []string          `envconfig:"EXTRA_POLICY_PATHS"`
	DecisionTTL             emptySafeDuration `envconfig:"EXTPROC_DECISION_TTL"`
	Mode                    string            `envconfig:"EXTPROC_MODE"`
	EntityHoldAction        string            `envconfig:"EXTPROC_ENTITY_HOLD_ACTION"`
	RequireFormRender       emptySafeBool     `envconfig:"EXTPROC_REQUIRE_FORM_RENDER"`
	MonitorGatewayStrip     emptySafeBool     `envconfig:"EXTPROC_MONITOR_GATEWAY_STRIP"`
	ScannerGatewayStrip     emptySafeBool     `envconfig:"EXTPROC_SCANNER_GATEWAY_STRIP"`
	DebugHeaders            emptySafeBool     `envconfig:"EXTPROC_DEBUG_HEADERS"`
	RedisAddr               string            `envconfig:"REDIS_ADDR"`
	RedisTLSPQOnly          emptySafeBool     `envconfig:"REDIS_TLS_PQ_ONLY"`
	EvaluatorProvider       string            `envconfig:"EVALUATOR_PROVIDER"`
	EvaluatorMode           string            `envconfig:"EVALUATOR_MODE"`
	EvaluatorFailOpen       emptySafeBool     `envconfig:"EVALUATOR_FAIL_OPEN"`
	EvaluatorModel          string            `envconfig:"EVALUATOR_MODEL"`
	EvaluatorFallbackModels []string          `envconfig:"EVALUATOR_FALLBACK_MODELS"`
	EvaluatorBaseURL        string            `envconfig:"EVALUATOR_BASE_URL"`
	EvaluatorReasoning      string            `envconfig:"EVALUATOR_REASONING_EFFORT"`
	EvaluatorMaxRetries     emptySafeInt      `envconfig:"EVALUATOR_MAX_RETRIES"`
	EvaluatorTimeout        emptySafeDuration `envconfig:"EVALUATOR_TIMEOUT"`
	EvaluatorRPS            emptySafeFloat64  `envconfig:"EVALUATOR_RPS"`
	EvaluatorBurst          emptySafeInt      `envconfig:"EVALUATOR_BURST"`
	EvaluatorMaxPerHour     emptySafeInt      `envconfig:"EVALUATOR_MAX_PER_HOUR"`
	IntelWebhookURL         string            `envconfig:"EXTPROC_INTEL_WEBHOOK_URL"`
	IntelWebhookSecret      string            `envconfig:"EXTPROC_INTEL_WEBHOOK_SECRET"`
}

type rawForwardAuthEnv struct {
	ListenAddr       string        `envconfig:"FORWARD_AUTH_LISTEN_ADDR"`
	BlockStatus      emptySafeInt  `envconfig:"FORWARD_AUTH_BLOCK_STATUS"`
	TrustedXFFHops   emptySafeInt  `envconfig:"FORWARD_AUTH_TRUSTED_XFF_HOPS"`
	AllowNonLoopback emptySafeBool `envconfig:"FORWARD_AUTH_ALLOW_NON_LOOPBACK"`
}

type rawHealthcheckEnv struct {
	URL     string            `envconfig:"HEALTHCHECK_URL"`
	Timeout emptySafeDuration `envconfig:"HEALTHCHECK_TIMEOUT"`
}

// Load parses and validates runtime configuration using DefaultSupportedProviders ("none", "webhook").
func Load() (Config, error) {
	return LoadWithOptions(LoadOptions{})
}

// LoadWithOptions parses and validates runtime configuration with a customizable evaluator provider allowlist.
func LoadWithOptions(opts LoadOptions) (Config, error) {
	raw := rawRuntimeEnv{
		ProxyUpstreamTimeout: emptySafeDuration{val: proxy.DefaultUpstreamTimeout},
		DecisionTTL:          emptySafeDuration{val: defaultDecisionTTL},
		EvaluatorMaxRetries:  emptySafeInt{val: defaultEvaluatorMaxRetries},
		EvaluatorTimeout:     emptySafeDuration{val: defaultEvaluatorTimeout},
		EvaluatorRPS:         emptySafeFloat64{val: defaultEvaluatorRPS},
		EvaluatorBurst:       emptySafeInt{val: defaultEvaluatorBurst},
		EvaluatorMaxPerHour:  emptySafeInt{val: defaultEvaluatorMaxPerHour},
	}
	if err := envconfig.Process("", &raw); err != nil {
		return Config{}, fmt.Errorf("process env config: %w", err)
	}

	extras := make([]string, 0, len(raw.ExtraPolicyPaths))
	for _, p := range raw.ExtraPolicyPaths {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			extras = append(extras, trimmed)
		}
	}
	fallbacks := make([]string, 0, len(raw.EvaluatorFallbackModels))
	seenFallbacks := make(map[string]struct{}, len(raw.EvaluatorFallbackModels))
	for _, m := range raw.EvaluatorFallbackModels {
		trimmed := strings.TrimSpace(m)
		if trimmed == "" {
			continue
		}
		if _, dup := seenFallbacks[trimmed]; dup {
			continue
		}
		seenFallbacks[trimmed] = struct{}{}
		fallbacks = append(fallbacks, trimmed)
	}

	if raw.ProxyUpstreamTimeout.val == 0 {
		return Config{}, fmt.Errorf("PROXY_UPSTREAM_TIMEOUT must be positive")
	}
	if raw.EvaluatorTimeout.val <= 0 {
		return Config{}, fmt.Errorf("EVALUATOR_TIMEOUT %s must be > 0 and <= %s", raw.EvaluatorTimeout.val, maxEvaluatorTimeout)
	}
	effProvider := cmp.Or(strings.TrimSpace(raw.EvaluatorProvider), defaultEvaluatorProvider)
	effMaxRetries := raw.EvaluatorMaxRetries.val
	if !raw.EvaluatorMaxRetries.set && strings.EqualFold(effProvider, ProviderWebhook) {
		effMaxRetries = 0
	}
	cfg := Config{
		LogLevel:                cmp.Or(strings.TrimSpace(raw.LogLevel), defaultLogLevel),
		LogFormat:               cmp.Or(strings.TrimSpace(raw.LogFormat), defaultLogFormat),
		GRPCAddr:                cmp.Or(strings.TrimSpace(raw.GRPCAddr), defaultGRPCAddr),
		ProxyListenAddr:         cmp.Or(strings.TrimSpace(raw.ProxyListenAddr), defaultProxyListenAddr),
		ProxyUpstreamURL:        strings.TrimSpace(raw.ProxyUpstreamURL),
		ProxyUpstreamTimeout:    raw.ProxyUpstreamTimeout.val,
		ProxyPreserveHost:       raw.ProxyPreserveHost.val,
		ProxyTrustedProxy:       raw.ProxyTrustedProxy.val,
		ProxyServerHeader:       strings.TrimSpace(raw.ProxyServerHeader),
		AdminAddr:               cmp.Or(strings.TrimSpace(raw.AdminAddr), defaultAdminAddr),
		HealthAddr:              strings.TrimSpace(raw.HealthAddr),
		PolicyPath:              strings.TrimSpace(raw.PolicyPath),
		ExtraPolicyPaths:        extras,
		DecisionTTL:             raw.DecisionTTL.val,
		Mode:                    cmp.Or(strings.TrimSpace(raw.Mode), defaultMode),
		EntityHoldAction:        strings.TrimSpace(raw.EntityHoldAction),
		RequireFormRender:       raw.RequireFormRender.val,
		MonitorGatewayStrip:     raw.MonitorGatewayStrip.val,
		ScannerGatewayStrip:     raw.ScannerGatewayStrip.val,
		DebugHeaders:            raw.DebugHeaders.val,
		RedisAddr:               strings.TrimSpace(raw.RedisAddr),
		RedisTLSPQOnly:          raw.RedisTLSPQOnly.val,
		EvaluatorProvider:       effProvider,
		EvaluatorMode:           cmp.Or(strings.TrimSpace(raw.EvaluatorMode), defaultEvaluatorMode),
		EvaluatorFailOpen:       raw.EvaluatorFailOpen.val,
		EvaluatorModel:          strings.TrimSpace(raw.EvaluatorModel),
		EvaluatorFallbackModels: fallbacks,
		EvaluatorBaseURL:        strings.TrimSpace(raw.EvaluatorBaseURL),
		EvaluatorReasoning:      strings.TrimSpace(raw.EvaluatorReasoning),
		EvaluatorMaxRetries:     effMaxRetries,
		EvaluatorMaxRetriesSet:  raw.EvaluatorMaxRetries.set,
		EvaluatorTimeout:        raw.EvaluatorTimeout.val,
		EvaluatorRPS:            raw.EvaluatorRPS.val,
		EvaluatorBurst:          raw.EvaluatorBurst.val,
		EvaluatorMaxPerHour:     raw.EvaluatorMaxPerHour.val,
		IntelWebhookURL:         strings.TrimSpace(raw.IntelWebhookURL),
		IntelWebhookSecret:      strings.TrimSpace(raw.IntelWebhookSecret),
	}
	if err := cfg.ValidateWithProviders(opts.SupportedProviders); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// LoadForwardAuth parses and validates ForwardAuth-only settings exclusively for `forward-auth`.
func LoadForwardAuth() (ForwardAuthConfig, error) {
	raw := rawForwardAuthEnv{
		BlockStatus: emptySafeInt{val: defaultForwardAuthBlockStatus},
	}
	if err := envconfig.Process("", &raw); err != nil {
		return ForwardAuthConfig{}, fmt.Errorf("process forward-auth env: %w", err)
	}
	fa := ForwardAuthConfig{
		ListenAddr:       cmp.Or(strings.TrimSpace(raw.ListenAddr), defaultForwardAuthListenAddr),
		BlockStatus:      raw.BlockStatus.val,
		TrustedXFFHops:   raw.TrustedXFFHops.val,
		AllowNonLoopback: raw.AllowNonLoopback.val,
	}
	host, port, err := net.SplitHostPort(fa.ListenAddr)
	if err != nil || strings.TrimSpace(port) == "" {
		return ForwardAuthConfig{}, fmt.Errorf("FORWARD_AUTH_LISTEN_ADDR %q must be a valid host:port address", fa.ListenAddr)
	}
	if !isLoopbackHost(host) && !fa.AllowNonLoopback {
		return ForwardAuthConfig{}, fmt.Errorf(
			"FORWARD_AUTH_LISTEN_ADDR %q binds non-loopback host %q; ForwardAuth trusts forwarded metadata headers and requires loopback by default (set FORWARD_AUTH_ALLOW_NON_LOOPBACK=true only on an isolated proxy network)",
			fa.ListenAddr,
			host,
		)
	}
	if fa.BlockStatus < 400 || fa.BlockStatus > 499 {
		return ForwardAuthConfig{}, fmt.Errorf("FORWARD_AUTH_BLOCK_STATUS %d must be a 4xx HTTP status code", fa.BlockStatus)
	}
	if fa.TrustedXFFHops < 0 {
		return ForwardAuthConfig{}, fmt.Errorf("FORWARD_AUTH_TRUSTED_XFF_HOPS %d must be non-negative", fa.TrustedXFFHops)
	}
	return fa, nil
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" {
		return false
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(h)
	return err == nil && addr.IsLoopback()
}

// LoadHealthcheck parses only HEALTHCHECK_URL and HEALTHCHECK_TIMEOUT.
func LoadHealthcheck() (HealthcheckConfig, error) {
	raw := rawHealthcheckEnv{
		Timeout: emptySafeDuration{val: defaultHealthcheckTimeout},
	}
	if err := envconfig.Process("", &raw); err != nil {
		return HealthcheckConfig{}, fmt.Errorf("process healthcheck env: %w", err)
	}
	hc := HealthcheckConfig{
		URL:     cmp.Or(strings.TrimSpace(raw.URL), defaultHealthcheckURL),
		Timeout: raw.Timeout.val,
	}
	if hc.Timeout <= 0 {
		return HealthcheckConfig{}, fmt.Errorf("HEALTHCHECK_TIMEOUT %s must be positive", hc.Timeout)
	}
	return hc, nil
}

// Validate checks enum and numeric bounds against DefaultSupportedProviders.
func (c *Config) Validate() error {
	return c.ValidateWithProviders(nil)
}

// ValidateWithProviders checks enum and numeric bounds against an explicit evaluator provider allowlist.
func (c *Config) ValidateWithProviders(supportedProviders []string) error {
	if _, err := processor.ParseMode(c.Mode); err != nil {
		return fmt.Errorf("EXTPROC_MODE: %w", err)
	}
	if c.EntityHoldAction != "" {
		if _, err := processor.ParseEntityHoldAction(c.EntityHoldAction); err != nil {
			return fmt.Errorf("EXTPROC_ENTITY_HOLD_ACTION: %w", err)
		}
	}
	switch observability.Format(strings.ToLower(strings.TrimSpace(c.LogFormat))) {
	case observability.FormatAuto, observability.FormatJSON, observability.FormatText:
	default:
		return fmt.Errorf("LOG_FORMAT %q must be auto, json, or text", c.LogFormat)
	}
	allowed := DefaultSupportedProviders
	if len(supportedProviders) > 0 {
		allowed = supportedProviders
	}
	prov := strings.ToLower(strings.TrimSpace(c.EvaluatorProvider))
	if prov != "" && !slices.ContainsFunc(allowed, func(item string) bool {
		return strings.EqualFold(strings.TrimSpace(item), prov)
	}) {
		return fmt.Errorf("EVALUATOR_PROVIDER %q is not supported (supported: %s)", c.EvaluatorProvider, strings.Join(allowed, ", "))
	}
	if _, err := processor.ParseEvaluatorMode(c.EvaluatorMode); err != nil {
		return fmt.Errorf("EVALUATOR_MODE: %w", err)
	}
	if prov != "" && prov != ProviderNone {
		if c.EvaluatorModel != "" {
			if _, err := processor.ValidateEvalModelName(c.EvaluatorModel); err != nil {
				return fmt.Errorf("EVALUATOR_MODEL: %w", err)
			}
		}
		if len(c.EvaluatorFallbackModels) > processor.MaxEvalFallbackModels {
			return fmt.Errorf("EVALUATOR_FALLBACK_MODELS count %d exceeds maximum of %d", len(c.EvaluatorFallbackModels), processor.MaxEvalFallbackModels)
		}
		for _, fb := range c.EvaluatorFallbackModels {
			if _, err := processor.ValidateEvalModelName(fb); err != nil {
				return fmt.Errorf("EVALUATOR_FALLBACK_MODELS: %w", err)
			}
		}
	}
	if c.EvaluatorMaxRetries < 0 || c.EvaluatorMaxRetries > processor.MaxEvalRetries {
		return fmt.Errorf("EVALUATOR_MAX_RETRIES %d must be between 0 and %d", c.EvaluatorMaxRetries, processor.MaxEvalRetries)
	}
	if c.EvaluatorTimeout != 0 && (c.EvaluatorTimeout < 0 || c.EvaluatorTimeout > maxEvaluatorTimeout) {
		return fmt.Errorf("EVALUATOR_TIMEOUT %s must be > 0 and <= %s", c.EvaluatorTimeout, maxEvaluatorTimeout)
	}
	if math.IsNaN(c.EvaluatorRPS) || math.IsInf(c.EvaluatorRPS, 0) || c.EvaluatorRPS < 0 {
		return fmt.Errorf("EVALUATOR_RPS %v must be finite and non-negative", c.EvaluatorRPS)
	}
	if c.EvaluatorBurst < 0 {
		return fmt.Errorf("EVALUATOR_BURST %d must be non-negative", c.EvaluatorBurst)
	}
	if c.EvaluatorMaxPerHour < 0 {
		return fmt.Errorf("EVALUATOR_MAX_PER_HOUR %d must be non-negative", c.EvaluatorMaxPerHour)
	}
	if c.ProxyUpstreamTimeout < 0 || c.ProxyUpstreamTimeout > maxProxyUpstreamTimeout {
		return fmt.Errorf("PROXY_UPSTREAM_TIMEOUT %s must be > 0 and <= %s", c.ProxyUpstreamTimeout, maxProxyUpstreamTimeout)
	}
	if c.DecisionTTL < 0 {
		return fmt.Errorf("EXTPROC_DECISION_TTL %s must be non-negative", c.DecisionTTL)
	}
	if err := processor.ValidateIntelWebhookConfig(c.IntelWebhookURL, c.IntelWebhookSecret); err != nil {
		return fmt.Errorf("intel webhook config: %w", err)
	}
	return nil
}
