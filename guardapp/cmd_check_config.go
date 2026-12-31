package guardapp

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/manifold-security/chicane/config"
	"github.com/manifold-security/chicane/processor"
	"github.com/manifold-security/chicane/proxy"
)

type checkConfigCmd struct {
	Target string `arg:"" enum:"serve,proxy,forward-auth" help:"Deployment command to check (serve, proxy, forward-auth)."`
}

func (c *checkConfigCmd) Run(opts *Options) error {
	cfg, err := opts.loadConfig()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	var upstream *url.URL
	switch c.Target {
	case "proxy":
		upstream, err = proxyUpstream(&cfg)
		if err != nil {
			return err
		}
	case "forward-auth":
		if _, err = config.LoadForwardAuth(); err != nil {
			return fmt.Errorf("load forward-auth config: %w", err)
		}
		if err = requireForwardAuthPolicy(&cfg); err != nil {
			return err
		}
	}

	policies, mode, err := loadRuntimePolicies(&cfg, nil, *opts)
	if err != nil {
		return err
	}
	// The built-in webhook constructor validates the endpoint locally. Never invoke
	// custom provider or classifier factories, which may dial external services.
	if strings.EqualFold(cfg.EvaluatorProvider, config.ProviderWebhook) {
		if _, err = DefaultEvaluatorBuilder(&cfg); err != nil {
			return fmt.Errorf("init async evaluator: %w", err)
		}
	}

	// Use the real compiled router for cross-policy token scopes and transport
	// compatibility. Leave Redis, evaluator workers and intel delivery disconnected.
	router, err := processor.NewRouter(policies, nil, processor.Options{Mode: mode})
	if err != nil {
		return fmt.Errorf("init policy router: %w", err)
	}
	defer func() { _ = router.Close() }()

	switch c.Target {
	case "serve":
		err = validateServeConfig(&cfg, router)
	case "proxy":
		// Exercise the same origin, host and header validation as runProxy.
		_, err = proxy.NewHandler(router, upstream, nil, proxy.Options{
			PreserveHost: cfg.ProxyPreserveHost,
			TrustedProxy: cfg.ProxyTrustedProxy,
			ServerHeader: cfg.ProxyServerHeader,
		})
	case "forward-auth":
		err = router.ValidateForwardAuthCompatibility()
	}
	if err != nil {
		return fmt.Errorf("%s: %w", c.Target, err)
	}
	_, err = fmt.Fprintf(opts.Stdout, "OK: %s (mode=%s, policies=%d)\n", c.Target, mode, len(policies))
	return err
}
