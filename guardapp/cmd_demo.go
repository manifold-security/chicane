package guardapp

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/manifold-security/chicane/config"
	"github.com/manifold-security/chicane/observability"
	"github.com/manifold-security/chicane/processor"
	"github.com/manifold-security/chicane/proxy"
)

type demoCmd struct {
	Listen      string        `short:"l" default:"127.0.0.1:8080" help:"Local proxy listen address."`
	Admin       string        `default:"127.0.0.1:9090" help:"Local admin & Live Web UI listen address."`
	Mode        string        `short:"m" default:"shadow" help:"Defense mode for the demo: observe, decoy_alert, challenge, block, or shadow."`
	Policy      string        `short:"p" help:"Optional custom YAML policy file path (defaults to the embedded demo policy)."`
	NoSim       bool          `name:"no-sim" help:"Start the demo stack without running the automatic attack-agent simulation wave."`
	Loop        bool          `help:"Continuously repeat simulation waves every --sim-interval so the Live UI stays in motion."`
	SimInterval time.Duration `name:"sim-interval" default:"12s" help:"Interval between simulation waves when --loop is enabled."`
	Open        bool          `help:"Open the Live Web UI in your default browser after startup."`
}

type demoOriginCounters struct {
	reads         atomic.Int64
	writes        atomic.Int64
	attackerLeaks atomic.Int64
}

func newDemoOriginHandler(counters *demoOriginCounters) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("GET /static/app.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("console.debug('chicane demo app loaded');\n"))
	})
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		counters.reads.Add(1)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<!doctype html><html><head><meta charset=\"utf-8\"><title>Demo App</title></head><body><h1>Sample Web App</h1><p>Protected by Chicane.</p><a href=\"/contact\">Contact form</a></body></html>\n"))
	})
	mux.HandleFunc("GET /contact", func(w http.ResponseWriter, _ *http.Request) {
		counters.reads.Add(1)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<!doctype html><html><head><meta charset=\"utf-8\"><title>Contact</title></head><body><h1>Contact Us</h1><form method=\"post\" action=\"/api/submissions\"><input name=\"email\"><input name=\"message\"><button>Send</button></form></body></html>\n"))
	})
	mux.HandleFunc("POST /api/submissions", func(w http.ResponseWriter, r *http.Request) {
		writeID := counters.writes.Add(1)
		body, _ := io.ReadAll(io.LimitReader(r.Body, 16*1024))
		if strings.Contains(strings.ToLower(string(body)), "attacker.invalid") {
			counters.attackerLeaks.Add(1)
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":          "committed",
			"origin":          "real-demo-app",
			"confirmation_id": fmt.Sprintf("REAL-%d", writeID),
		})
	})
	mux.HandleFunc("POST /contact", func(w http.ResponseWriter, _ *http.Request) {
		counters.writes.Add(1)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"committed","origin":"real-demo-app"}`))
	})
	mux.HandleFunc("POST /graphql", func(w http.ResponseWriter, _ *http.Request) {
		counters.reads.Add(1)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":{"viewer":{"id":"demo-user"}}}`))
	})
	return mux
}

func (c *demoCmd) Run(opts *Options) error {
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

	var pol *processor.PolicySubset
	if customPath := strings.TrimSpace(c.Policy); customPath != "" {
		pol, err = processor.LoadPolicy(customPath)
		if err != nil {
			return fmt.Errorf("load demo policy %q: %w", customPath, err)
		}
	} else {
		pol, err = processor.ParsePolicyBytes([]byte(embeddedDemoPolicyYAML))
		if err != nil {
			return fmt.Errorf("parse embedded demo policy: %w", err)
		}
	}

	logger := observability.SetupLogging("warn", "text")
	if err := processor.ApplyEnvSecretsWithOptions(pol, mode, logger, processor.SecretOptions{AllowEphemeralSecrets: true}); err != nil {
		return fmt.Errorf("init demo secrets: %w", err)
	}

	router, err := processor.NewRouter([]*processor.PolicySubset{pol}, logger, processor.Options{
		Mode: mode,
	})
	if err != nil {
		return fmt.Errorf("init demo router: %w", err)
	}
	defer func() { _ = router.Close() }()

	// Start in-process sample upstream application on an ephemeral loopback port.
	var originCounters demoOriginCounters
	originLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("listen demo upstream: %w", err)
	}
	originSrv := &http.Server{
		Handler:           newDemoOriginHandler(&originCounters),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	go func() {
		_ = originSrv.Serve(originLis)
	}()
	defer shutdownHTTPServer(originSrv, "demo-upstream", 2*time.Second, logger)

	upstreamURL, err := url.Parse("http://" + originLis.Addr().String())
	if err != nil {
		return err
	}
	handler, err := proxy.NewHandler(router, upstreamURL, logger, proxy.Options{
		ServerHeader: "nginx",
	})
	if err != nil {
		return fmt.Errorf("init demo proxy handler: %w", err)
	}

	proxyLis, err := net.Listen("tcp", c.Listen)
	if err != nil {
		return fmt.Errorf("listen demo proxy %q: %w", c.Listen, err)
	}
	proxyLis = proxy.WrapListenerForWireHeaderFP(proxyLis)
	proxySrv := &http.Server{
		Addr:              c.Listen,
		Handler:           handler,
		ConnContext:       proxy.ConnContextWithWireHeaderFP,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	proxyDisplay := formatLoopbackURL(proxyLis.Addr().String())
	simCtx, simCancel := context.WithCancel(context.Background())
	defer simCancel()

	cfg := &config.Config{
		AdminAddr: adminAddr,
	}
	return runWithAdminOptions(
		cfg,
		router,
		proxyLis,
		logger,
		adminServerOptions{
			AllowUnauthLoopbackActivity: true,
			OnAdminBound: func(boundAdminAddr string) {
				adminDisplay := formatLoopbackURL(boundAdminAddr)
				uiURL := adminDisplay + "/ui"
				_, _ = fmt.Fprintf(eff.Stdout, "\nChicane interactive demo running (mode=%s, zero Docker, $0 defender LLM cost)\n", mode)
				_, _ = fmt.Fprintf(eff.Stdout, "  Live Web UI:    %s\n", uiURL)
				_, _ = fmt.Fprintf(eff.Stdout, "  Chicane Proxy:  %s  ->  sample app (%s)\n", proxyDisplay, upstreamURL.String())
				_, _ = fmt.Fprintf(eff.Stdout, "  Stats JSON:     %s/_extproc/stats\n\n", adminDisplay)

				if c.Open {
					go func() {
						time.Sleep(300 * time.Millisecond)
						openLocalBrowser(uiURL)
					}()
				}
				if !c.NoSim {
					go func() {
						select {
						case <-simCtx.Done():
							return
						case <-time.After(350 * time.Millisecond):
						}
						wave := 0
						runWave := func() {
							if simCtx.Err() != nil {
								return
							}
							wave++
							_, simErr := runSimulation(simCtx, simConfig{
								TargetURL:      proxyDisplay,
								Scenario:       "strix",
								LabyrinthPages: 8,
								Repeat:         1,
								StartWave:      wave,
								Pause:          80 * time.Millisecond,
								AllowWrites:    true, // the only upstream is the in-process sample app
								Out:            eff.Stdout,
							})
							if simErr != nil && !errors.Is(simErr, context.Canceled) {
								_, _ = fmt.Fprintf(eff.Stdout, "Demo simulation note: %v\n", simErr)
								return
							}
							if simCtx.Err() == nil {
								totalWrites := originCounters.writes.Load()
								leakedWrites := originCounters.attackerLeaks.Load()
								_, _ = fmt.Fprintf(
									eff.Stdout,
									"Real Origin Audit: %d total reads, %d total writes committed (%d attacker writes leaked) — open %s\n\n",
									originCounters.reads.Load(),
									totalWrites,
									leakedWrites,
									uiURL,
								)
							}
						}
						runWave()
						if c.Loop {
							interval := max(c.SimInterval, 2*time.Second)
							ticker := time.NewTicker(interval)
							defer ticker.Stop()
							for {
								select {
								case <-simCtx.Done():
									return
								case <-ticker.C:
									runWave()
								}
							}
						}
					}()
				}
			},
		},
		func() error {
			if err := proxySrv.Serve(proxyLis); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return fmt.Errorf("serve demo proxy: %w", err)
			}
			return nil
		},
		func() {
			simCancel()
			shutdownHTTPServer(proxySrv, "demo-proxy", 3*time.Second, logger)
		},
	)
}

func formatLoopbackURL(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "http://" + addr
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port)
}

func openLocalBrowser(targetURL string) {
	u, err := url.Parse(targetURL)
	if err != nil || u.Scheme != "http" {
		return
	}
	host := u.Hostname()
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", u.String()) // #nosec G204 -- validated loopback http:// URL
	case "linux":
		cmd = exec.Command("xdg-open", u.String()) // #nosec G204 -- validated loopback http:// URL
	default:
		return
	}
	_ = cmd.Run()
}
