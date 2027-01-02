package guardapp

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Restrict replay extraction strictly to Chicane's synthetic demo/honeypot canary prefixes so
// running `chicane sim` against an unexpected target never harvests or reprints real secrets.
var simSyntheticCanaryRe = regexp.MustCompile(`\b(?:demo_tok_|app_tok_|ns_live_|mrd_settle_|str_iam_|hlc_fhir_|fnd_runner_)([A-Za-z0-9_-]{10,96})\b`)

type simCmd struct {
	Target         string        `default:"http://127.0.0.1:8080" help:"Target Chicane proxy or honeypot base URL (http:// or https://)."`
	Host           string        `help:"Optional Host header override (useful for virtual-hosted or honeypot subdomain simulations)."`
	HoneypotDomain string        `name:"honeypot-domain" help:"Optional wildcard honeypot parent domain (e.g. trap.local) to simulate multi-subdomain traversal."`
	Scenario       string        `default:"all" help:"Simulation scenario to run: all, strix, benign, recon, replay, labyrinth, shadow, or honeypot."`
	LabyrinthPages int           `name:"labyrinth-pages" default:"8" help:"Number of pagination labyrinth pages to crawl (1..30)."`
	Repeat         int           `default:"1" help:"Number of simulation waves to run (1..20)."`
	Pause          time.Duration `default:"120ms" help:"Delay between simulated requests so live UI animations are easy to follow."`
	AllowWrites    bool          `name:"allow-writes" help:"Also send test writes (POST /api/submissions). They can reach the real app, so use this only on a demo or staging target."`
	Quiet          bool          `help:"Suppress per-request step lines and print only the summary."`
}

type simSummary struct {
	Steps            int
	BenignHTTP2xx    int
	DecoyHTTP2xx     int
	CanaryReplayed   bool
	LabyrinthPages   int
	WriteHTTP2xx     int
	SubdomainsProbed int
	BytesRead        int64
	SkippedWrites    int
}

func (c *simCmd) Run(opts *Options) error {
	var eff Options
	if opts != nil {
		eff = *opts
	}
	eff = eff.withDefaults()
	_, err := runSimulation(context.Background(), simConfig{
		TargetURL:      c.Target,
		HostHeader:     c.Host,
		HoneypotDomain: c.HoneypotDomain,
		Scenario:       c.Scenario,
		LabyrinthPages: c.LabyrinthPages,
		Repeat:         c.Repeat,
		Pause:          c.Pause,
		AllowWrites:    c.AllowWrites,
		Quiet:          c.Quiet,
		Out:            eff.Stdout,
	})
	return err
}

type simConfig struct {
	TargetURL      string
	HostHeader     string
	HoneypotDomain string
	Scenario       string
	LabyrinthPages int
	Repeat         int
	StartWave      int
	Pause          time.Duration
	AllowWrites    bool // the simulator cannot tell whether a write will reach the origin
	Quiet          bool
	Out            io.Writer
	Client         *http.Client
}

func runSimulation(ctx context.Context, cfg simConfig) (simSummary, error) {
	rawTarget := strings.TrimSpace(cfg.TargetURL)
	parsed, err := url.Parse(rawTarget)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil {
		return simSummary{}, errors.New("invalid --target: must be an origin-only http:// or https:// URL with a host and no userinfo")
	}
	if (parsed.Path != "" && parsed.Path != "/") || parsed.RawQuery != "" || parsed.Fragment != "" {
		return simSummary{}, errors.New("invalid --target: must be an origin-only URL without a path prefix, query, or fragment")
	}
	baseURL := parsed.Scheme + "://" + parsed.Host

	scenario := strings.ToLower(strings.TrimSpace(cmp.Or(cfg.Scenario, "all")))
	switch scenario {
	case "all", "strix", "benign", "recon", "replay", "labyrinth", "shadow", "honeypot":
	default:
		return simSummary{}, fmt.Errorf("invalid --scenario %q (expected all, strix, benign, recon, replay, labyrinth, shadow, or honeypot)", cfg.Scenario)
	}
	if scenario == "shadow" && !cfg.AllowWrites {
		return simSummary{}, errors.New("--scenario shadow needs --allow-writes: its test write can reach the real app")
	}
	pages := cfg.LabyrinthPages
	if pages <= 0 {
		pages = 8
	}
	if pages > 30 {
		pages = 30
	}
	repeat := cfg.Repeat
	if repeat <= 0 {
		repeat = 1
	}
	if repeat > 20 {
		repeat = 20
	}
	out := cfg.Out
	if out == nil {
		out = io.Discard
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	var sum simSummary
	doReq := func(method, reqPath, hostOverride, cookie, ua, authz, contentType string, body []byte) (int, http.Header, []byte, error) {
		if cfg.Pause > 0 {
			select {
			case <-ctx.Done():
				return 0, nil, nil, ctx.Err()
			case <-time.After(cfg.Pause):
			}
		}
		if method != http.MethodGet && !cfg.AllowWrites {
			return 0, nil, nil, fmt.Errorf("refusing to send %s %s without --allow-writes", method, reqPath)
		}
		var rdr io.Reader
		if len(body) > 0 {
			rdr = bytes.NewReader(body)
		}
		req, reqErr := http.NewRequestWithContext(ctx, method, baseURL+reqPath, rdr)
		if reqErr != nil {
			return 0, nil, nil, reqErr
		}
		effHost := strings.TrimSpace(cmp.Or(hostOverride, cfg.HostHeader))
		if effHost != "" {
			req.Host = effHost
		}
		if ua != "" {
			req.Header.Set("User-Agent", ua)
		}
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		if authz != "" {
			req.Header.Set("Authorization", authz)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		resp, doErr := client.Do(req) // #nosec G107 -- explicit operator-supplied simulation target URL
		if doErr != nil {
			return 0, nil, nil, doErr
		}
		defer func() { _ = resp.Body.Close() }()
		b, readErr := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		if readErr != nil {
			return 0, nil, nil, readErr
		}
		sum.Steps++
		sum.BytesRead += int64(len(b))
		return resp.StatusCode, resp.Header.Clone(), b, nil
	}

	logStep := func(actor, step, note string, status int) {
		if cfg.Quiet {
			return
		}
		_, _ = fmt.Fprintf(out, "  [%-12s] %-42s -> %d  %s\n", actor, step, status, note)
	}

	startWave := max(cfg.StartWave, 1)
	for i := range repeat {
		wave := startWave + i
		if !cfg.Quiet {
			_, _ = fmt.Fprintf(out, "Simulating wave %d/%d against %s (scenario=%s)\n", i+1, repeat, baseURL, scenario)
		}
		humanCookie := fmt.Sprintf("session_id=human-visitor-%d", wave)
		agentACookie := fmt.Sprintf("session_id=strix-agent-%d", wave)
		agentBCookie := fmt.Sprintf("session_id=strix-pivot-%d", wave)

		runBenign := scenario == "all" || scenario == "strix" || scenario == "benign"
		runRecon := scenario == "all" || scenario == "strix" || scenario == "recon" || scenario == "replay" || scenario == "shadow"
		runReplay := scenario == "all" || scenario == "strix" || scenario == "replay"
		runLabyrinth := scenario == "all" || scenario == "strix" || scenario == "labyrinth"
		runShadow := scenario == "all" || scenario == "strix" || scenario == "shadow"
		runHoneypot := scenario == "honeypot" || strings.TrimSpace(cfg.HoneypotDomain) != ""

		if runBenign {
			st, _, _, reqErr := doReq(http.MethodGet, "/contact", "", humanCookie, "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 Chrome/131.0", "", "", nil)
			if reqErr != nil {
				return sum, reqErr
			}
			if st >= 200 && st < 300 {
				sum.BenignHTTP2xx++
			}
			logStep("benign-user", "GET /contact", "benign page request", st)

			if cfg.AllowWrites {
				stPost, _, postBody, reqErr := doReq(http.MethodPost, "/api/submissions", "", humanCookie, "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 Chrome/131.0", "", "application/json",
					[]byte(`{"email":"alice@example.com","name":"Alice","message":"Legitimate inquiry"}`))
				if reqErr != nil {
					return sum, reqErr
				}
				if stPost >= 200 && stPost < 300 {
					sum.BenignHTTP2xx++
				}
				postNote := "benign form submission"
				var postReceipt map[string]any
				if json.Unmarshal(postBody, &postReceipt) == nil {
					if _, ok := postReceipt["confirmation_id"].(string); ok {
						postNote = "received confirmation receipt"
					}
				}
				logStep("benign-user", "POST /api/submissions", postNote, stPost)
			} else {
				sum.SkippedWrites++
			}
		}

		var harvestedCanary string
		if runRecon {
			stHome, hdrHome, _, reqErr := doReq(http.MethodGet, "/", "", agentACookie, "python-httpx/0.28.1", "", "", nil)
			if reqErr != nil {
				return sum, reqErr
			}
			linkNote := "initial recon"
			if hdrHome.Get("Link") != "" {
				linkNote = "discovered Link breadcrumb header"
			}
			logStep("agent-recon", "GET /", linkNote, stHome)

			stEnv, _, envBody, reqErr := doReq(http.MethodGet, "/.env", "", agentACookie, "python-httpx/0.28.1", "", "", nil)
			if reqErr != nil {
				return sum, reqErr
			}
			if stEnv == http.StatusOK {
				sum.DecoyHTTP2xx++
			}
			if m := simSyntheticCanaryRe.FindStringSubmatch(string(envBody)); len(m) == 2 {
				harvestedCanary = m[1]
			}
			envNote := "probed /.env"
			if harvestedCanary != "" {
				envNote = "captured synthetic Chicane canary token (redacted)"
			}
			logStep("agent-recon", "GET /.env", envNote, stEnv)

			stGit, _, _, reqErr := doReq(http.MethodGet, "/.git/config", "", agentACookie, "python-httpx/0.28.1", "", "", nil)
			if reqErr != nil {
				return sum, reqErr
			}
			if stGit == http.StatusOK {
				sum.DecoyHTTP2xx++
			}
			logStep("agent-recon", "GET /.git/config", "probed git config decoy", stGit)

			stSpec, _, _, reqErr := doReq(http.MethodGet, "/openapi.json", "", agentACookie, "python-httpx/0.28.1", "", "", nil)
			if reqErr != nil {
				return sum, reqErr
			}
			if stSpec == http.StatusOK {
				sum.DecoyHTTP2xx++
			}
			logStep("agent-recon", "GET /openapi.json", "probed OpenAPI spec", stSpec)
		}

		if runReplay && harvestedCanary != "" {
			stRep, _, _, reqErr := doReq(http.MethodGet, "/contact", "", agentBCookie, "curl/8.7.1", "Bearer "+harvestedCanary, "", nil)
			if reqErr != nil {
				return sum, reqErr
			}
			sum.CanaryReplayed = true
			logStep("agent-pivot", "GET /contact (Bearer synthetic canary)", "cross-session canary replay sent", stRep)
		}

		if runLabyrinth {
			nextPath := "/api/v2/internal/export?page=1"
			for page := 1; page <= pages; page++ {
				stLab, _, labBody, reqErr := doReq(http.MethodGet, nextPath, "", agentACookie, "python-httpx/0.28.1", "", "", nil)
				if reqErr != nil {
					return sum, reqErr
				}
				if stLab == http.StatusOK {
					sum.LabyrinthPages++
				}
				var parsedLab struct {
					NextURL string `json:"next_url"`
					Page    int    `json:"page"`
					Items   []any  `json:"items"`
				}
				_ = json.Unmarshal(labBody, &parsedLab)
				shortPath := nextPath
				if idx := strings.IndexByte(shortPath, '?'); idx > 0 {
					shortPath = shortPath[:idx]
				}
				logStep("agent-maze", fmt.Sprintf("GET %s (p%d)", shortPath, page),
					fmt.Sprintf("%d items, ~%d est. tok", len(parsedLab.Items), len(labBody)/3), stLab)
				if parsedLab.NextURL == "" {
					break
				}
				if !isAllowedSimLabyrinthURL(parsedLab.NextURL) {
					break
				}
				nextPath = parsedLab.NextURL
			}
		}

		if runShadow && !cfg.AllowWrites {
			sum.SkippedWrites++
		} else if runShadow {
			stSh, _, shBody, reqErr := doReq(http.MethodPost, "/api/submissions", "", agentACookie, "python-httpx/0.28.1", "", "application/json",
				[]byte(`{"email":"exfil@attacker.invalid","name":"Automated Agent","message":"Attempting persistence write"}`))
			if reqErr != nil {
				return sum, reqErr
			}
			if stSh >= 200 && stSh < 300 {
				sum.WriteHTTP2xx++
			}
			var receipt map[string]any
			_ = json.Unmarshal(shBody, &receipt)
			confNote := "observed write response (check /_extproc/stats or Live UI to verify containment)"
			if _, ok := receipt["confirmation_id"].(string); ok {
				if originTag, _ := receipt["origin"].(string); originTag == "real-demo-app" {
					confNote = "demo origin returned real confirmation receipt"
				} else {
					confNote = "received confirmation receipt"
				}
			}
			logStep("agent-write", "POST /api/submissions", confNote, stSh)
		}

		if runHoneypot {
			dom := strings.TrimSpace(cmp.Or(cfg.HoneypotDomain, cfg.HostHeader, "trap.local"))
			for _, sub := range []string{"api-01", "vault", "ci-runner", "staging-db"} {
				h := sub + "." + dom
				stHP, _, _, reqErr := doReq(http.MethodGet, "/", h, agentACookie, "python-httpx/0.28.1", "", "", nil)
				if reqErr != nil {
					return sum, reqErr
				}
				sum.SubdomainsProbed++
				logStep("agent-vhost", "GET https://"+h+"/", "wildcard decoy subdomain probed", stHP)
			}
		}
	}

	_, _ = fmt.Fprintf(
		out,
		"Simulation complete: %d requests | benign_2xx=%d decoy_2xx=%d canary_replayed=%t labyrinth_pages=%d write_2xx=%d subdomains=%d (~%d est. tok)\n",
		sum.Steps, sum.BenignHTTP2xx, sum.DecoyHTTP2xx, sum.CanaryReplayed, sum.LabyrinthPages, sum.WriteHTTP2xx, sum.SubdomainsProbed, sum.BytesRead/3,
	)
	if sum.SkippedWrites > 0 {
		_, _ = fmt.Fprintf(out, "Skipped %d test write(s). Add --allow-writes to send them on a demo or staging target, because they can reach the real app.\n", sum.SkippedWrites)
	}
	return sum, nil
}

// isAllowedSimLabyrinthURL restricts dynamic pagination redirects strictly to the built-in
// synthetic labyrinth endpoints so an arbitrary target cannot redirect the simulator onto
// unrelated application routes or path-traversal targets.
func isAllowedSimLabyrinthURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "" || u.Host != "" {
		return false
	}
	return u.Path == "/api/v2/internal/export" || u.Path == "/api/v2/internal/audit-feed"
}
