package guardapp

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/manifold-security/chicane/config"
	"github.com/manifold-security/chicane/observability"
	"github.com/manifold-security/chicane/proxy"
)

type forwardAuthCmd struct{}

func (c *forwardAuthCmd) Run(opts *Options) error {
	var eff Options
	if opts != nil {
		eff = *opts
	}
	eff = eff.withDefaults()
	cfg, err := eff.loadConfig()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	faCfg, err := config.LoadForwardAuth()
	if err != nil {
		return fmt.Errorf("load forward-auth config: %w", err)
	}
	logger := observability.SetupLogging(cfg.LogLevel, cfg.LogFormat)
	err = runForwardAuth(&cfg, &faCfg, logger, eff)
	if err != nil {
		logger.Error("extproc forward-auth exited with error", "err", err)
	}
	return err
}

func requireForwardAuthPolicy(cfg *config.Config) error {
	if strings.TrimSpace(cfg.PolicyPath) == "" {
		return errors.New("POLICY_PATH is required for forward-auth mode (bundled site policies declare protected_writes/form_render_routes; provide a headers-only YAML policy with decoys and/or CEL rules)")
	}
	return nil
}

func runForwardAuth(cfg *config.Config, faCfg *config.ForwardAuthConfig, logger *slog.Logger, opts Options) error {
	if err := requireForwardAuthPolicy(cfg); err != nil {
		return err
	}
	router, mode, err := InitRouter(cfg, logger, opts)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := router.Close(); cerr != nil {
			logger.Warn("close forward-auth router failed", "err", cerr)
		}
	}()

	handler, err := proxy.NewForwardAuthHandler(router, logger, proxy.ForwardAuthOptions{
		BlockStatus:    faCfg.BlockStatus,
		TrustedXFFHops: faCfg.TrustedXFFHops,
	})
	if err != nil {
		return fmt.Errorf("init forward-auth handler: %w", err)
	}

	lis, err := net.Listen("tcp", faCfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen forward-auth %q: %w", faCfg.ListenAddr, err)
	}

	authSrv := &http.Server{
		Addr:              faCfg.ListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}

	return runWithAdmin(
		cfg,
		router,
		lis,
		logger,
		func() error {
			if faCfg.AllowNonLoopback {
				logger.Warn(
					"forward-auth non-loopback bind explicitly enabled; ensure network access is restricted to the fronting reverse proxy and all trusted metadata headers are overwritten/stripped",
					"listen_addr", faCfg.ListenAddr,
				)
			}
			logger.Info(
				"http forward-auth defense server listening",
				"listen_addr", faCfg.ListenAddr,
				"block_status", faCfg.BlockStatus,
				"trusted_xff_hops", faCfg.TrustedXFFHops,
				"admin_addr", cfg.AdminAddr,
				"health_addr", cfg.HealthAddr,
				"policies", router.PolicyNames(),
				"host_routes", router.HostRoutes(),
				"mode", mode,
				"redis_enabled", router.RedisEnabled(),
				"evaluator_provider", cfg.EvaluatorProvider,
				"evaluator_mode", cfg.EvaluatorMode,
			)
			if err := authSrv.Serve(lis); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return fmt.Errorf("serve forward-auth http: %w", err)
			}
			return nil
		},
		func() {
			shutdownHTTPServer(authSrv, "forward-auth", 10*time.Second, logger)
		},
	)
}
