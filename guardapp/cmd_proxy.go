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
	Admin            string `help:"Admin, metrics, TAXII 2.1, and Live Web UI listen address (overrides EXTPROC_ADMIN_ADDR, default 127.0.0.1:9090)."`
	RelayAddr        string `name:"relay-addr" help:"Optional dedicated listen address serving ONLY POST /_extproc/relay and GET /healthz for Vercel/PaaS signed 404 relays (requires EXTPROC_RELAY_SECRET)."`
	Policy           string `short:"p" help:"YAML policy file path (overrides POLICY_PATH; observe mode falls back to embedded starter policy when omitted)."`
	Mode             string `short:"m" help:"Defense mode: observe, decoy_alert, challenge, block, or shadow (overrides EXTPROC_MODE)."`
	ServerHeader     string `name:"server-header" help:"Uniform Server header applied to proxied and decoy responses (overrides PROXY_SERVER_HEADER)."`
	EphemeralSecrets bool   `name:"ephemeral-secrets" help:"Generate an ephemeral single-node EXTPROC_HASH_SALT when unset (for local evaluation only)."`
	UINoAuth         bool   `name:"ui-no-auth" help:"Allow unauthenticated /_extproc/activity on loopback-only admin listeners when EXTPROC_ADMIN_TOKEN is unset."`
	Learn            string `name:"learn" placeholder:"FILE" help:"Learn the app from observed traffic and keep a draft policy in FILE (.yaml or .yml). Observe mode with the built-in starter policy only. Stop with Ctrl-C for a summary."`
}

func (c *proxyCmd) Run(opts *Options) error {
	var eff Options
	if opts != nil {
		eff = *opts
	}
	eff = eff.withDefaults()
	cfg, err := eff.loadConfigWithMutate(func(cfg *config.Config) {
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
	})
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	logger := observability.SetupLogging(cfg.LogLevel, cfg.LogFormat)
	learn, err := newLearnConfig(c.Learn, &cfg, &eff)
	if err != nil {
		return err
	}
	err = runProxyWithSecrets(&cfg, logger, eff, processor.SecretOptions{
		AllowEphemeralSecrets: c.EphemeralSecrets,
	}, c.UINoAuth, c.RelayAddr, learn)
	if err != nil {
		logger.Error("extproc proxy exited with error", "err", err)
	}
	return err
}

func runProxyWithSecrets(cfg *config.Config, logger *slog.Logger, opts Options, secretOpts processor.SecretOptions, uiNoAuth bool, relayAddr string, learn *learnConfig) error {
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

	var learning *learnRun
	var observe func(*processor.RequestContext, *http.Response, int64)
	if learn != nil {
		learning, err = newLearnRun(learn, cfg, upstream, opts.withDefaults().BinaryName, uiNoAuth, relayAddr, logger)
		if err != nil {
			return err
		}
		observe = learning.observe
	}

	handler, err := proxy.NewHandler(router, upstream, logger, proxy.Options{
		PreserveHost:    cfg.ProxyPreserveHost,
		TrustedProxy:    cfg.ProxyTrustedProxy,
		ServerHeader:    cfg.ProxyServerHeader,
		ObserveResponse: observe,
	})
	if err != nil {
		return fmt.Errorf("init standalone proxy handler: %w", err)
	}

	lis, err := net.Listen("tcp", cfg.ProxyListenAddr)
	if err != nil {
		return fmt.Errorf("listen proxy %q: %w", cfg.ProxyListenAddr, err)
	}
	lis = proxy.WrapListenerForWireHeaderFP(lis)

	proxySrv := &http.Server{
		Addr:              cfg.ProxyListenAddr,
		Handler:           handler,
		ConnContext:       proxy.ConnContextWithWireHeaderFP,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}

	boundAdminAddr := cfg.AdminAddr
	stopLearning, served := func() {}, false
	if learning != nil {
		stopLearning = learning.start(learnInterval)
	}
	err = runWithAdminOptions(
		cfg,
		router,
		lis,
		logger,
		adminServerOptions{
			AllowUnauthLoopbackActivity: uiNoAuth,
			RelayAddr:                   relayAddr,
			OnAdminBound: func(addr string) {
				boundAdminAddr = addr
			},
		},
		func() error {
			served = true
			logger.Info(
				"standalone http defense reverse proxy listening",
				"listen_addr", lis.Addr().String(),
				"upstream", upstream.Redacted(),
				"admin_addr", boundAdminAddr,
				"live_ui", formatLoopbackURL(boundAdminAddr)+"/ui",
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
			if learning != nil {
				logger.Info("learning a policy from traffic; stop the proxy to finish", "path", learn.abs)
			}
			if err := proxySrv.Serve(lis); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return fmt.Errorf("serve proxy http: %w", err)
			}
			return nil
		},
		func() {
			shutdownHTTPServer(proxySrv, "proxy", 15*time.Second, logger)
		},
	)
	stopLearning()
	if learning != nil && served {
		err = errors.Join(err, learning.finish(opts.withDefaults().Stdout))
	}
	return err
}
