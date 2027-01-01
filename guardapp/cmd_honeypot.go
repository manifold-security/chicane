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
	Domain            string   `short:"d" default:"trap.local" help:"Primary decoy domain (wildcard subdomains *.<domain> are also served unless --no-wildcard is set)."`
	ExtraHosts        []string `name:"extra-host" help:"Additional literal hostnames served by this standalone honeypot (repeatable)."`
	SiteName          string   `name:"site-name" help:"Custom portal title rendered on decoy landing pages."`
	Persona           string   `default:"saas" help:"Built-in decoy organization persona: saas, fintech, cloud, healthcare, or ci-cd."`
	SeedFile          string   `name:"seed-file" help:"Optional 32-byte deployment seed file (created if missing) that deterministically varies company brand, internal paths, and optional decoy surfaces across installs."`
	PrintIdentity     bool     `name:"print-identity" help:"Print the resolved polymorphic honeypot identity and exit without listening."`
	ProgressiveTarpit bool     `name:"progressive-tarpit" help:"Enable logarithmic sub-24s progressive response slowdown (d = min(18s, L*(250ms + 900ms*ln(1+depth))) with jitter) on honeypot responses."`
	Policy            string   `short:"p" help:"Optional custom decoy_vhost YAML policy file (overrides --domain/--persona/--seed-file)."`
	Listen            string   `short:"l" default:":8080" help:"HTTP listen address for incoming attacker/scanner traffic."`
	Admin             string   `default:"127.0.0.1:9090" help:"Loopback admin, Prometheus metrics, TAXII 2.1, and Live Web UI listen address."`
	RelayAddr         string   `name:"relay-addr" help:"Optional dedicated listen address serving ONLY POST /_extproc/relay and GET /healthz for Vercel/PaaS signed 404 relays (requires EXTPROC_RELAY_SECRET)."`
	Mode              string   `short:"m" default:"shadow" help:"Defense mode: shadow (default), decoy_alert, or observe."`
	ServerHeader      string   `name:"server-header" default:"nginx" help:"Uniform Server response header value."`
	TrustedProxy      bool     `name:"trusted-proxy" help:"Trust fronting proxy metadata (built-in policy requires the proxy to overwrite X-Envoy-External-Address; XFF requires a custom --policy with trusted_xff_hops > 0)."`
	NoWildcard        bool     `name:"no-wildcard" help:"Disable wildcard *.<domain> subdomain routing and match only explicit hosts."`
	UINoAuth          bool     `name:"ui-no-auth" help:"Allow unauthenticated /_extproc/activity on loopback-only admin listeners when EXTPROC_ADMIN_TOKEN is unset."`
}

func (c *honeypotCmd) Run(opts *Options) error {
	var eff Options
	if opts != nil {
		eff = *opts
	}
	eff = eff.withDefaults()
	mode, err := processor.ParseMode(cmp.Or(strings.TrimSpace(c.Mode), "shadow"))
	if err != nil {
		return err
	}
	adminAddr := cmp.Or(strings.TrimSpace(c.Admin), "127.0.0.1:9090")
	listenAddr := cmp.Or(strings.TrimSpace(c.Listen), ":8080")
	logger := observability.SetupLogging("info", "auto")

	var pol *processor.PolicySubset
	var ident honeypotIdentity
	if customPath := strings.TrimSpace(c.Policy); customPath != "" {
		pol, err = processor.LoadPolicy(customPath)
		if err != nil {
			return fmt.Errorf("load honeypot policy %q: %w", customPath, err)
		}
		if !pol.DecoyVHost.Enabled {
			return fmt.Errorf("policy %q must enable decoy_vhost.enabled: true for standalone honeypot mode", pol.Name)
		}
		derivedExport := "not configured"
		derivedAdmin := "not configured"
		for _, d := range pol.Decoys {
			if derivedExport == "not configured" && d.Type == "paginated_labyrinth" && len(d.Paths) > 0 {
				derivedExport = d.Paths[0]
			}
			if derivedAdmin == "not configured" && d.Type == "synthetic_auth_trap" && len(d.Paths) > 0 {
				derivedAdmin = d.Paths[0]
			}
		}
		ident = honeypotIdentity{
			Brand:      cmp.Or(pol.DecoyVHost.SiteName, pol.Name),
			Domain:     firstPolicyHost(pol),
			Persona:    "custom",
			ExportPath: derivedExport,
			AdminPath:  derivedAdmin,
		}
	} else {
		var seedBytes []byte
		if sf := strings.TrimSpace(c.SeedFile); sf != "" {
			seedBytes, err = loadOrCreateDeploymentSeed(sf)
			if err != nil {
				return fmt.Errorf("load deployment seed %q: %w", sf, err)
			}
		}
		pol, ident, err = buildSeededHoneypotPolicy(c.Domain, c.SiteName, c.Persona, c.ExtraHosts, !c.NoWildcard, seedBytes, c.ProgressiveTarpit)
		if err != nil {
			return err
		}
	}
	if c.PrintIdentity {
		_, _ = fmt.Fprintf(eff.Stdout, "brand       %s (initials %s)\n", ident.Brand, ident.Initials)
		_, _ = fmt.Fprintf(eff.Stdout, "persona     %s\n", ident.Persona)
		_, _ = fmt.Fprintf(eff.Stdout, "domain      %s (wildcard=%t)\n", ident.Domain, pol.DecoyVHost.WildcardSuffix != "")
		_, _ = fmt.Fprintf(eff.Stdout, "export_path %s\n", ident.ExportPath)
		_, _ = fmt.Fprintf(eff.Stdout, "admin_path  %s\n", ident.AdminPath)
		_, _ = fmt.Fprintf(eff.Stdout, "decoys      %d\n", len(pol.Decoys))
		_, _ = fmt.Fprintf(eff.Stdout, "progressive %t\n", pol.DeceptionTiming.Progressive)
		return nil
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
	lis = proxy.WrapListenerForWireHeaderFP(lis)
	hpSrv := &http.Server{
		Addr:              listenAddr,
		Handler:           handler,
		ConnContext:       proxy.ConnContextWithWireHeaderFP,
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
			RelayAddr:                   c.RelayAddr,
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
