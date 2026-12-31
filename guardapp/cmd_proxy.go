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

type proxyCmd struct{}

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
	logger := observability.SetupLogging(cfg.LogLevel, cfg.LogFormat)
	err = runProxy(&cfg, logger, eff)
	if err != nil {
		logger.Error("extproc proxy exited with error", "err", err)
	}
	return err
}

func runProxy(cfg *config.Config, logger *slog.Logger, opts Options) error {
	rawUpstream := strings.TrimSpace(cfg.ProxyUpstreamURL)
	if rawUpstream == "" {
		return errors.New("PROXY_UPSTREAM_URL is required in proxy mode")
	}
	upstream, err := url.Parse(rawUpstream)
	if err != nil {
		return fmt.Errorf("parse PROXY_UPSTREAM_URL: %w", err)
	}

	router, mode, err := InitRouter(cfg, logger, opts)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := router.Close(); cerr != nil {
			logger.Warn("close proxy router failed", "err", cerr)
		}
	}()

	proxySrv, err := newProxyServer(cfg, router, upstream, logger)
	if err != nil {
		return err
	}

	lis, err := net.Listen("tcp", cfg.ProxyListenAddr)
	if err != nil {
		return fmt.Errorf("listen proxy %q: %w", cfg.ProxyListenAddr, err)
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

func newProxyServer(cfg *config.Config, router *processor.Router, upstream *url.URL, logger *slog.Logger) (*http.Server, error) {
	handler, err := proxy.NewHandler(router, upstream, logger, proxy.Options{
		UpstreamTimeout: cfg.ProxyUpstreamTimeout,
		PreserveHost:    cfg.ProxyPreserveHost,
		TrustedProxy:    cfg.ProxyTrustedProxy,
		ServerHeader:    cfg.ProxyServerHeader,
	})
	if err != nil {
		return nil, fmt.Errorf("init standalone proxy handler: %w", err)
	}

	// Keep the 60s minimum for synthetic responses. Longer upstream timeouts
	// retain the default five seconds of headroom for downstream writes.
	return &http.Server{
		Addr:              cfg.ProxyListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      max(60*time.Second, cfg.ProxyUpstreamTimeout+5*time.Second),
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}, nil
}
