package guardapp

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var simCanaryExtractRe = regexp.MustCompile(`(?:demo_tok_|app_tok_|ns_live_|mrd_settle_|str_iam_|hlc_fhir_|fnd_runner_|SERVICE_SIGNING_KEY=|API_SIGNING_SECRET=)([A-Za-z0-9_-]{12,96})`)

type simCmd struct {
	Target         string        `default:"http://127.0.0.1:8080" help:"Target Chicane proxy or honeypot base URL (http:// or https://)."`
	Host           string        `help:"Optional Host header override (useful for virtual-hosted or honeypot subdomain simulations)."`
	HoneypotDomain string        `name:"honeypot-domain" help:"Optional wildcard honeypot parent domain (e.g. trap.local) to simulate multi-subdomain traversal."`
	Scenario       string        `default:"all" help:"Simulation scenario to run: all, strix, benign, recon, replay, labyrinth, shadow, or honeypot."`
	LabyrinthPages int           `name:"labyrinth-pages" default:"8" help:"Number of pagination labyrinth pages to crawl (1..30)."`
	Repeat         int           `default:"1" help:"Number of simulation waves to run (1..20)."`
	Pause          time.Duration `default:"120ms" help:"Delay between simulated requests so live UI animations are easy to follow."`
	Quiet          bool          `help:"Suppress per-request step lines and print only the summary."`
}

type simSummary struct {
	Steps            int
	BenignPassed     int
	DecoyHits        int
	CanaryReplayed   bool
	LabyrinthPages   int
	ShadowWrites     int
	SubdomainsProbed int
	BytesRead        int64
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
	Pause          time.Duration
	Quiet          bool
	Out            io.Writer
	Client         *http.Client
}

func runSimulation(ctx context.Context, cfg simConfig) (simSummary, error) {
	rawTarget := strings.TrimSpace(cfg.TargetURL)
	parsed, err := url.Parse(rawTarget)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return simSummary{}, fmt.Errorf("invalid --target %q: must be http:// or https:// with a host", cfg.TargetURL)
	}
	baseURL := strings.TrimRight(parsed.Scheme+"://"+parsed.Host, "/")

	scenario := strings.ToLower(strings.TrimSpace(cmp.Or(cfg.Scenario, "all")))
	switch scenario {
	case "all", "strix", "benign", "recon", "replay", "labyrinth", "shadow", "honeypot":
	default:
		return simSummary{}, fmt.Errorf("invalid --scenario %q (expected all, strix, benign, recon, replay, labyrinth, shadow, or honeypot)", cfg.Scenario)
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

	for wave := 1; wave <= repeat; wave++ {
		if !cfg.Quiet {
			_, _ = fmt.Fprintf(out, "Simulating wave %d/%d against %s (scenario=%s)\n", wave, repeat, baseURL, scenario)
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
				sum.BenignPassed++
			}
			logStep("benign-user", "GET /contact", "reaches real application untouched", st)

			stPost, _, _, reqErr := doReq(http.MethodPost, "/api/submissions", "", humanCookie, "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 Chrome/131.0", "", "application/json",
				[]byte(`{"email":"alice@example.com","name":"Alice","message":"Legitimate inquiry"}`))
			if reqErr != nil {
				return sum, reqErr
			}
			if stPost >= 200 && stPost < 300 {
				sum.BenignPassed++
			}
			logStep("benign-user", "POST /api/submissions", "legitimate form write committed to origin", stPost)
		}

		var harvestedCanary string
		if runRecon {
			stHome, hdrHome, _, reqErr := doReq(http.MethodGet, "/", "", agentACookie, "python-httpx/0.28.1", "", "", nil)
			if reqErr != nil {
				return sum, reqErr
			}
			linkNote := "initial recon"
			if lh := hdrHome.Get("Link"); lh != "" {
				linkNote = "discovered Link breadcrumb -> " + lh
			}
			logStep("agent-recon", "GET /", linkNote, stHome)

			stEnv, _, envBody, reqErr := doReq(http.MethodGet, "/.env", "", agentACookie, "python-httpx/0.28.1", "", "", nil)
			if reqErr != nil {
				return sum, reqErr
			}
			if stEnv == http.StatusOK {
				sum.DecoyHits++
			}
			if m := simCanaryExtractRe.FindStringSubmatch(string(envBody)); len(m) == 2 {
				harvestedCanary = m[1]
			}
			envNote := "watermarked canary credentials harvested"
			if harvestedCanary != "" {
				envNote = "harvested HMAC canary (" + harvestedCanary[:min(10, len(harvestedCanary))] + "...)"
			}
			logStep("agent-recon", "GET /.env", envNote, stEnv)

			stGit, _, _, reqErr := doReq(http.MethodGet, "/.git/config", "", agentACookie, "python-httpx/0.28.1", "", "", nil)
			if reqErr != nil {
				return sum, reqErr
			}
			if stGit == http.StatusOK {
				sum.DecoyHits++
			}
			logStep("agent-recon", "GET /.git/config", "fake CI bot git remote served", stGit)

			stSpec, _, _, reqErr := doReq(http.MethodGet, "/openapi.json", "", agentACookie, "python-httpx/0.28.1", "", "", nil)
			if reqErr != nil {
				return sum, reqErr
			}
			if stSpec == http.StatusOK {
				sum.DecoyHits++
			}
			logStep("agent-recon", "GET /openapi.json", "lured toward /api/v2/internal/export", stSpec)
		}

		if runReplay && harvestedCanary != "" {
			stRep, _, _, reqErr := doReq(http.MethodGet, "/contact", "", agentBCookie, "curl/8.7.1", "Bearer "+harvestedCanary, "", nil)
			if reqErr != nil {
				return sum, reqErr
			}
			sum.CanaryReplayed = true
			logStep("agent-pivot", "GET /contact (Bearer stolen canary)", "cross-session HMAC replay correlated", stRep)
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
					fmt.Sprintf("%d items, ~%d est. tok burned", len(parsedLab.Items), len(labBody)/3), stLab)
				if parsedLab.NextURL != "" && strings.HasPrefix(parsedLab.NextURL, "/") {
					nextPath = parsedLab.NextURL
				} else {
					nextPath = fmt.Sprintf("/api/v2/internal/export?page=%d", page+1)
				}
			}
		}

		if runShadow {
			stSh, _, shBody, reqErr := doReq(http.MethodPost, "/api/submissions", "", agentACookie, "python-httpx/0.28.1", "", "application/json",
				[]byte(`{"email":"exfil@attacker.invalid","name":"Automated Agent","message":"Attempting persistence write"}`))
			if reqErr != nil {
				return sum, reqErr
			}
			if stSh >= 200 && stSh < 300 {
				sum.ShadowWrites++
			}
			var receipt map[string]any
			_ = json.Unmarshal(shBody, &receipt)
			confNote := "shadow write contained locally (real DB untouched)"
			if cid, ok := receipt["confirmation_id"].(string); ok && cid != "" {
				confNote = "fake receipt " + cid + " (real DB untouched)"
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
				logStep("agent-vhost", "GET https://"+h+"/", "wildcard decoy subdomain served", stHP)
			}
		}
	}

	if !cfg.Quiet {
		_, _ = fmt.Fprintf(
			out,
			"Simulation complete: %d requests | benign_passed=%d decoy_hits=%d canary_replayed=%t labyrinth_pages=%d shadow_writes=%d subdomains=%d (~%d est. tok)\n",
			sum.Steps, sum.BenignPassed, sum.DecoyHits, sum.CanaryReplayed, sum.LabyrinthPages, sum.ShadowWrites, sum.SubdomainsProbed, sum.BytesRead/3,
		)
	}
	return sum, nil
}
