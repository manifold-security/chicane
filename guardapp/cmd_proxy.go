package guardapp

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/manifold-security/chicane/config"
	"github.com/manifold-security/chicane/observability"
	"github.com/manifold-security/chicane/processor"
	"github.com/manifold-security/chicane/proxy"
)

type proxyCmd struct {
	Upstream         string `short:"u" help:"Upstream origin URL (overrides PROXY_UPSTREAM_URL, e.g. http://127.0.0.1:3000)."`
	Listen           string `short:"l" help:"Proxy listen address (overrides PROXY_LISTEN_ADDR, default :8080)."`
	Admin            string `help:"Admin, metrics, and Live Web UI listen address (overrides EXTPROC_ADMIN_ADDR, default 127.0.0.1:9090)."`
	Policy           string `short:"p" help:"YAML policy file path (overrides POLICY_PATH; falls back to embedded starter policy when omitted)."`
	Mode             string `short:"m" help:"Defense mode: observe, decoy_alert, challenge, block, or shadow (overrides EXTPROC_MODE)."`
	ServerHeader     string `name:"server-header" help:"Uniform Server header applied to proxied and decoy responses (overrides PROXY_SERVER_HEADER)."`
	EphemeralSecrets bool   `name:"ephemeral-secrets" help:"Generate ephemeral single-node signing secrets when EXTPROC_HASH_SALT is unset (for local evaluation only)."`
}

func (c *proxyCmd) Run(opts *Options) error {
	var eff Options
	if opts != nil {
		eff = *opts
	}
	eff = eff.withDefaults()
	cfg, err := eff.loadConfig()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	if v := strings.TrimSpace(c.Upstream); v != "" {
		cfg.ProxyUpstreamURL = v
	}
	if v := strings.TrimSpace(c.Listen); v != "" {
		cfg.ProxyListenAddr = v
	}
	if v := strings.TrimSpace(c.Admin); v != "" {
		cfg.AdminAddr = v
	}
	if v := strings.TrimSpace(c.Policy); v != "" {
		cfg.PolicyPath = v
	}
	if v := strings.TrimSpace(c.Mode); v != "" {
		cfg.Mode = v
	}
	if v := strings.TrimSpace(c.ServerHeader); v != "" {
		cfg.ProxyServerHeader = v
	}
	if err := cfg.ValidateWithProviders(eff.SupportedProviders); err != nil {
		return fmt.Errorf("validate proxy config: %w", err)
	}

	logger := observability.SetupLogging(cfg.LogLevel, cfg.LogFormat)
	err = runProxyWithSecrets(&cfg, logger, eff, processor.SecretOptions{
		AllowEphemeralSecrets: c.EphemeralSecrets,
	})
	if err != nil {
		logger.Error("extproc proxy exited with error", "err", err)
	}
	return err
}

func runProxyWithSecrets(cfg *config.Config, logger *slog.Logger, opts Options, secretOpts processor.SecretOptions) error {
	rawUpstream := strings.TrimSpace(cfg.ProxyUpstreamURL)
	if rawUpstream == "" {
		return errors.New("PROXY_UPSTREAM_URL (or --upstream) is required in proxy mode")
	}
	upstream, err := url.Parse(rawUpstream)
	if err != nil {
		return fmt.Errorf("parse PROXY_UPSTREAM_URL: %w", err)
	}

	var fallbackPolicies []*processor.PolicySubset
	if strings.TrimSpace(cfg.PolicyPath) == "" && len(cfg.ExtraPolicyPaths) == 0 {
		if starter, parseErr := processor.ParsePolicyBytes([]byte(embeddedStarterProxyPolicyYAML)); parseErr == nil {
			fallbackPolicies = []*processor.PolicySubset{starter}
		}
	}

	router, mode, err := initRouterWithOptions(cfg, logger, opts, secretOpts, fallbackPolicies)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := router.Close(); cerr != nil {
			logger.Warn("close proxy router failed", "err", cerr)
		}
	}()

	handler, err := proxy.NewHandler(router, upstream, logger, proxy.Options{
		PreserveHost: cfg.ProxyPreserveHost,
		TrustedProxy: cfg.ProxyTrustedProxy,
		ServerHeader: cfg.ProxyServerHeader,
	})
	if err != nil {
		return fmt.Errorf("init standalone proxy handler: %w", err)
	}

	lis, err := net.Listen("tcp", cfg.ProxyListenAddr)
	if err != nil {
		return fmt.Errorf("listen proxy %q: %w", cfg.ProxyListenAddr, err)
	}

	proxySrv := &http.Server{
		Addr:              cfg.ProxyListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}

	return runWithAdmin(
		cfg,
		router,
		lis,
		logger,
		func() error {
			logger.Info(
				"standalone http defense reverse proxy listening",
				"listen_addr", cfg.ProxyListenAddr,
				"upstream", upstream.Redacted(),
				"admin_addr", cfg.AdminAddr,
				"live_ui", formatLoopbackURL(cfg.AdminAddr)+"/ui",
				"health_addr", cfg.HealthAddr,
				"policies", router.PolicyNames(),
				"host_routes", router.HostRoutes(),
				"mode", mode,
				"entity_hold_action_override", cfg.EntityHoldAction,
				"require_form_render_override", cfg.RequireFormRender,
				"redis_enabled", router.RedisEnabled(),
				"evaluator_provider", cfg.EvaluatorProvider,
				"evaluator_mode", cfg.EvaluatorMode,
			)
			if err := proxySrv.Serve(lis); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return fmt.Errorf("serve proxy http: %w", err)
			}
			return nil
		},
		func() {
			shutdownHTTPServer(proxySrv, "proxy", 15*time.Second, logger)
		},
	)
}
