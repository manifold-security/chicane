package guardapp

import (
	"cmp"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/manifold-security/chicane/config"
	"github.com/manifold-security/chicane/observability"
	"github.com/manifold-security/chicane/processor"
	"github.com/manifold-security/chicane/proxy"
)

type honeypotCmd struct {
	Domain       string   `short:"d" default:"trap.local" help:"Primary decoy domain (wildcard subdomains *.<domain> are also served unless --no-wildcard is set)."`
	ExtraHosts   []string `name:"extra-host" help:"Additional literal hostnames served by this standalone honeypot (repeatable)."`
	SiteName     string   `name:"site-name" help:"Custom portal title rendered on decoy landing pages."`
	Persona      string   `default:"saas" help:"Built-in decoy organization persona: saas, fintech, cloud, healthcare, or ci-cd."`
	Policy       string   `short:"p" help:"Optional custom decoy_vhost YAML policy file (overrides --domain/--persona)."`
	Listen       string   `short:"l" default:":8080" help:"HTTP listen address for incoming attacker/scanner traffic."`
	Admin        string   `default:"127.0.0.1:9090" help:"Loopback admin, Prometheus metrics, and Live Web UI listen address."`
	Mode         string   `short:"m" default:"shadow" help:"Defense mode: shadow (default), decoy_alert, or observe."`
	ServerHeader string   `name:"server-header" default:"nginx" help:"Uniform Server response header value."`
	TrustedProxy bool     `name:"trusted-proxy" help:"Trust fronting proxy metadata (built-in policy requires the proxy to overwrite X-Envoy-External-Address; XFF requires a custom --policy with trusted_xff_hops > 0)."`
	NoWildcard   bool     `name:"no-wildcard" help:"Disable wildcard *.<domain> subdomain routing and match only explicit hosts."`
	UINoAuth     bool     `name:"ui-no-auth" help:"Allow unauthenticated /_extproc/activity on loopback-only admin listeners when EXTPROC_ADMIN_TOKEN is unset."`
}

func (c *honeypotCmd) Run(_ *Options) error {
	mode, err := processor.ParseMode(cmp.Or(strings.TrimSpace(c.Mode), "shadow"))
	if err != nil {
		return err
	}
	adminAddr := cmp.Or(strings.TrimSpace(c.Admin), "127.0.0.1:9090")
	listenAddr := cmp.Or(strings.TrimSpace(c.Listen), ":8080")
	logger := observability.SetupLogging("info", "auto")

	var pol *processor.PolicySubset
	if customPath := strings.TrimSpace(c.Policy); customPath != "" {
		pol, err = processor.LoadPolicy(customPath)
		if err != nil {
			return fmt.Errorf("load honeypot policy %q: %w", customPath, err)
		}
		if !pol.DecoyVHost.Enabled {
			return fmt.Errorf("policy %q must enable decoy_vhost.enabled: true for standalone honeypot mode", pol.Name)
		}
	} else {
		pol, err = buildHoneypotPolicy(c.Domain, c.SiteName, c.Persona, c.ExtraHosts, !c.NoWildcard)
		if err != nil {
			return err
		}
	}

	if err := processor.ApplyEnvSecretsWithOptions(pol, mode, logger, processor.SecretOptions{AllowEphemeralSecrets: true}); err != nil {
		return fmt.Errorf("init honeypot secrets: %w", err)
	}

	router, err := processor.NewRouter([]*processor.PolicySubset{pol}, logger, processor.Options{
		Mode: mode,
	})
	if err != nil {
		return fmt.Errorf("init honeypot router: %w", err)
	}
	defer func() {
		if cerr := router.Close(); cerr != nil {
			logger.Warn("close honeypot router failed", "err", cerr)
		}
	}()

	handler, err := proxy.NewHoneypotHandler(router, logger, proxy.Options{
		TrustedProxy: c.TrustedProxy,
		ServerHeader: c.ServerHeader,
	})
	if err != nil {
		return fmt.Errorf("init honeypot handler: %w", err)
	}

	lis, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen honeypot %q: %w", listenAddr, err)
	}
	hpSrv := &http.Server{
		Addr:              listenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}

	cfg := &config.Config{
		AdminAddr: adminAddr,
	}
	boundAdminAddr := adminAddr
	return runWithAdminOptions(
		cfg,
		router,
		lis,
		logger,
		adminServerOptions{
			AllowUnauthLoopbackActivity: c.UINoAuth,
			OnAdminBound: func(addr string) {
				boundAdminAddr = addr
			},
		},
		func() error {
			logger.Info(
				"standalone zero-upstream honeypot listening",
				"listen_addr", lis.Addr().String(),
				"admin_addr", boundAdminAddr,
				"live_ui", formatLoopbackURL(boundAdminAddr)+"/ui",
				"policy", pol.Name,
				"hosts", pol.Hosts,
				"wildcard_suffix", pol.DecoyVHost.WildcardSuffix,
				"mode", mode,
			)
			if err := hpSrv.Serve(lis); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return fmt.Errorf("serve honeypot http: %w", err)
			}
			return nil
		},
		func() {
			shutdownHTTPServer(hpSrv, "honeypot", 10*time.Second, logger)
		},
	)
}
