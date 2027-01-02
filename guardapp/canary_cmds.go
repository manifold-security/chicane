package guardapp

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/manifold-security/chicane/internal/secretfile"
	"github.com/manifold-security/chicane/processor"
)

type auditCoverageCmd struct {
	JSON       bool   `help:"Emit structured JSON coverage report instead of human-readable summary."`
	MinPercent int    `name:"min-percent" default:"0" help:"Fail with exit status 1 if coverage_percent is below this threshold (0..100)."`
	Path       string `arg:"" optional:"" help:"Path to YAML policy file (defaults to POLICY_PATH)."`
}

func (c *auditCoverageCmd) Run(opts *Options) error {
	var eff Options
	if opts != nil {
		eff = *opts
	}
	eff = eff.withDefaults()
	if c.MinPercent < 0 || c.MinPercent > 100 {
		return fmt.Errorf("--min-percent %d must be in range 0..100", c.MinPercent)
	}
	policyPath := cmp.Or(strings.TrimSpace(c.Path), strings.TrimSpace(os.Getenv("POLICY_PATH")), eff.resolveDefaultPolicyPath())
	pol, err := processor.LoadPolicy(policyPath)
	if err != nil {
		return fmt.Errorf("load policy %q: %w", policyPath, err)
	}
	rep := processor.AuditPolicyCoverage(pol)
	if c.JSON {
		enc := json.NewEncoder(eff.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return err
		}
		if rep.CoveragePercent < c.MinPercent {
			return fmt.Errorf("policy %q coverage %d%% is below required minimum %d%%", rep.Policy, rep.CoveragePercent, c.MinPercent)
		}
		return nil
	}
	var writeErr error
	printf := func(format string, args ...any) {
		if writeErr == nil {
			_, writeErr = fmt.Fprintf(eff.Stdout, format, args...)
		}
	}
	println := func(args ...any) {
		if writeErr == nil {
			_, writeErr = fmt.Fprintln(eff.Stdout, args...)
		}
	}
	printf("Policy %q — Kill-Chain Canary Coverage: %d/%d (%d%%)\n",
		rep.Policy, rep.CoveredPhases, rep.TotalPhases, rep.CoveragePercent)
	printf("  decoys=%d protected_writes=%d deception_timing=%t entity_graph=%t\n",
		rep.TotalDecoys, rep.ProtectedWrites, rep.DeceptionTiming, rep.EntityGraphEnabled)
	for _, ph := range rep.Phases {
		mark := "MISSING"
		if ph.Covered {
			mark = "COVERED"
		}
		printf("  [%s] %s (%d decoys)\n", mark, ph.Phase, len(ph.DecoyIDs))
	}
	println("Agent-Loop Trap Classes (informational):")
	for _, tc := range rep.TrapClasses {
		mark := "MISSING"
		if tc.Covered {
			mark = "COVERED"
		}
		printf("  [%s] %s (%d decoys)\n", mark, tc.Class, len(tc.DecoyIDs))
	}
	if len(rep.OWASPASI) > 0 {
		println("OWASP Agentic Top 10 Coverage (informational):")
		for _, asi := range rep.OWASPASI {
			mark := "MISSING"
			if asi.Fit == "preventive" {
				mark = "NOT ASSESSED"
			} else if asi.Covered {
				mark = "COVERED"
			}
			if asi.Note != "" {
				printf("  [%s] %s %s (%d decoys) — %s\n", mark, asi.ID, asi.Name, len(asi.DecoyIDs), asi.Note)
			} else {
				printf("  [%s] %s %s (%d decoys)\n", mark, asi.ID, asi.Name, len(asi.DecoyIDs))
			}
		}
	}
	if len(rep.ProtectedWriteGaps) > 0 {
		println("Protected Write Gaps:")
		for _, g := range rep.ProtectedWriteGaps {
			printf("  - %s\n", g)
		}
	}
	if len(rep.StealthWarnings) > 0 {
		println("Stealth Warnings:")
		for _, w := range rep.StealthWarnings {
			printf("  - %s\n", w)
		}
	}
	if len(rep.Suggestions) > 0 {
		println("Collision-Free Suggestions:")
		for _, s := range rep.Suggestions {
			printf("  - [%s] %s at %s — %s\n", s.Phase, s.RecommendedType, s.SuggestedPath, s.Rationale)
		}
	}
	if writeErr != nil {
		return writeErr
	}
	if rep.CoveragePercent < c.MinPercent {
		return fmt.Errorf("policy %q coverage %d%% is below required minimum %d%%", rep.Policy, rep.CoveragePercent, c.MinPercent)
	}
	return nil
}

type auditStealthCmd struct {
	JSON          bool     `help:"Emit structured JSON stealth audit report instead of human-readable summary."`
	FailOn        string   `name:"fail-on" default:"high" help:"Fail with exit status 1 if any finding meets or exceeds this severity (high, medium, low, none)."`
	MaxStaleDays  int      `name:"max-stale-days" default:"365" help:"Maximum age in days for the newest hardcoded date across decoys before flagging stale_newest_date (offline mode)."`
	Target        string   `name:"target" help:"Optional live origin-only HTTP(S) Chicane proxy/honeypot URL to probe for wire-level giveaways instead of offline policy checks."`
	Host          string   `name:"host" help:"Optional Host header override for --target live stealth checks."`
	BenignPath    string   `name:"benign-path" default:"/contact" help:"Known real/benign baseline path for --target header and latency parity checks."`
	DecoyPath     []string `name:"decoy-path" help:"Decoy path(s) to probe in --target mode (repeatable; defaults to /.env, /.git/config, /openapi.json)."`
	SessionCookie string   `name:"session-cookie" default:"session_id" help:"Session cookie name used for per-session canary rotation probes in --target mode (e.g. __Host-chicane-sid for honeypots)."`
	TimingSamples int      `name:"timing-samples" default:"5" help:"Number of latency samples per path in --target mode (1..20)."`
	AllowCatchAll bool     `name:"allow-catch-all" help:"Skip the random nonsense-path 200 OK check when auditing a catch-all honeypot in --target mode."`
	Path          string   `arg:"" optional:"" help:"Path to YAML policy file for offline checks (defaults to POLICY_PATH)."`
}

func (c *auditStealthCmd) Run(opts *Options) error {
	var eff Options
	if opts != nil {
		eff = *opts
	}
	eff = eff.withDefaults()
	failOn := strings.ToLower(strings.TrimSpace(c.FailOn))
	switch failOn {
	case "", "none", "high", "medium", "low":
	default:
		return fmt.Errorf("--fail-on %q must be one of high, medium, low, or none", c.FailOn)
	}
	var (
		rep       *processor.StealthAuditReport
		err       error
		modeLabel = "Structural Stealth Audit"
	)
	if target := strings.TrimSpace(c.Target); target != "" {
		if strings.TrimSpace(c.Path) != "" {
			return errors.New("--target and positional policy path are mutually exclusive")
		}
		if c.TimingSamples < 1 || c.TimingSamples > 20 {
			return fmt.Errorf("--timing-samples %d must be in range 1..20", c.TimingSamples)
		}
		modeLabel = "Live Wire-Level Stealth Audit"
		decoyCount := len(c.DecoyPath)
		if decoyCount == 0 {
			decoyCount = 3
		}
		auditTimeout := min(max(30*time.Second, time.Duration(c.TimingSamples*(decoyCount+1)*2)*time.Second), 180*time.Second)
		ctx, cancel := context.WithTimeout(context.Background(), auditTimeout)
		defer cancel()
		rep, err = processor.AuditLiveStealth(ctx, processor.LiveStealthAuditOptions{
			TargetURL:         target,
			HostHeader:        c.Host,
			BenignPath:        c.BenignPath,
			DecoyPaths:        c.DecoyPath,
			SessionCookieName: c.SessionCookie,
			TimingSamples:     c.TimingSamples,
			AllowCatchAll:     c.AllowCatchAll,
		})
		if err != nil {
			return fmt.Errorf("audit live stealth: %w", err)
		}
	} else {
		policyPath := cmp.Or(strings.TrimSpace(c.Path), strings.TrimSpace(os.Getenv("POLICY_PATH")), eff.resolveDefaultPolicyPath())
		pol, loadErr := processor.LoadPolicy(policyPath)
		if loadErr != nil {
			return fmt.Errorf("load policy %q: %w", policyPath, loadErr)
		}
		rep, err = processor.AuditPolicyStealth(pol, processor.StealthAuditOptions{
			MaxStaleAgeDays: c.MaxStaleDays,
		})
		if err != nil {
			return fmt.Errorf("audit stealth %q: %w", policyPath, err)
		}
	}
	if c.JSON {
		enc := json.NewEncoder(eff.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return err
		}
		if !rep.PassesThreshold(failOn) {
			return fmt.Errorf("policy %q stealth audit failed threshold %q (high=%d medium=%d low=%d)", rep.Policy, failOn, rep.HighCount, rep.MediumCount, rep.LowCount)
		}
		return nil
	}
	if _, err := fmt.Fprintf(eff.Stdout, "Target %q — %s: %d/%d checks passed (%d exchanges)\n",
		rep.Policy, modeLabel, rep.PassedChecks, rep.TotalChecks, rep.ExchangesChecked); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(eff.Stdout, "  high=%d medium=%d low=%d\n", rep.HighCount, rep.MediumCount, rep.LowCount); err != nil {
		return err
	}
	if len(rep.SkippedSurfaces) > 0 {
		if _, err := fmt.Fprintf(eff.Stdout, "  skipped (uncaptured): %s\n", strings.Join(rep.SkippedSurfaces, ", ")); err != nil {
			return err
		}
	}
	for _, f := range rep.Findings {
		if _, err := fmt.Fprintf(eff.Stdout, "  [%s] %s: %s\n", strings.ToUpper(string(f.Severity)), f.Check, f.Detail); err != nil {
			return err
		}
		if len(f.Surfaces) > 0 {
			if _, err := fmt.Fprintf(eff.Stdout, "         surfaces: %s\n", strings.Join(f.Surfaces, ", ")); err != nil {
				return err
			}
		}
	}
	if !rep.PassesThreshold(failOn) {
		return fmt.Errorf("policy %q stealth audit failed threshold %q (high=%d medium=%d low=%d)", rep.Policy, failOn, rep.HighCount, rep.MediumCount, rep.LowCount)
	}
	return nil
}

type genLuresCmd struct {
	Policy           string `help:"Path to YAML policy file defining synthetic_mcp_trap/synthetic_auth_trap/synthetic_graphql_trap/synthetic_cloud_trap decoys (required unless --standalone is set)."`
	Standalone       bool   `help:"Generate an offline standalone .env.decoy lure pack (outside repo .env.local auto-load paths) without requiring a YAML policy file."`
	BaseURL          string `name:"base-url" help:"External guard-proxy base URL (https://... or loopback http://127.0.0.1:8080; required when --policy is used, optional with --standalone)."`
	PlantID          string `name:"plant-id" help:"Unique identifier for the host, laptop, or repository where these canary lures will be planted (defaults to web-01 with --standalone)."`
	Domain           string `help:"Optional internal persona domain suffix for --standalone mode (defaults to internal.example)."`
	Salt             string `help:"Optional >=16-char salt override for --policy mode (prefer EXTPROC_HASH_SALT_FILE or EXTPROC_HASH_SALT over --salt to avoid shell history/ps exposure; defaults to policy session.hash_salt)."`
	IncludeJS        bool   `name:"include-js" help:"Also emit an inert frontend JS bundle snippet (fallback-telemetry.js) carrying the watermarked token and decoy endpoints."`
	IncludeWeb       bool   `name:"include-web" help:"Also emit provenance-tagged robots.txt, hidden HTML link/comment, and reverse-proxy 403-hop lure snippets."`
	IncludeQuietHint bool   `name:"include-quiet-hint" help:"Also emit low-salience config/HTML quiet-hint comment snippets (quiet-hint-snippets.txt) without overt warning banners."`
	IncludeEncoded   bool   `name:"include-encoded" help:"Also emit polyglot base64/hex build-provenance lure snippets (encoded-provenance-snippets.txt) targeting automated source scanners."`
	IncludeRAG       bool   `name:"include-rag" help:"Also emit an internal retrieval-corpus reference document (rag-canary-doc.md) carrying exclude_from_production_answers: true metadata (metadata only — verify your RAG indexer/retriever enforces exclusion before chunks reach production models)."`
	IncludeMemory    bool   `name:"include-memory" help:"Also emit an agent memory / vector-store JSON seed record (memory-canary-record.json) carrying exclude_from_production_answers: true metadata and ?src=memory provenance attribution."`
	WebHopPath       string `name:"web-hop-path" help:"Optional explicit unused source path for reverse-proxy-403-hop.conf (requires --include-web or --format web; validated against policy routes)."`
	Format           string `default:"json" help:"Stdout format when --out-dir is omitted: json, env (dotenv lure), js (dead-code JS bundle snippet), web (robots/HTML/403-hop snippets), quiet-hint, encoded, rag, or memory."`
	OutDir           string `name:"out-dir" help:"Directory to write lure files (.env.local/.mcp.json for --policy, or .env.decoy for --standalone, plus workspace-manifest.json)."`
}

func (c *genLuresCmd) Run(opts *Options) error {
	var eff Options
	if opts != nil {
		eff = *opts
	}
	eff = eff.withDefaults()
	format := strings.ToLower(strings.TrimSpace(cmp.Or(c.Format, "json")))
	if format != "json" && format != "env" && format != "js" && format != "web" && format != "quiet-hint" && format != "encoded" && format != "rag" && format != "memory" {
		return fmt.Errorf("--format %q must be json, env, js, web, quiet-hint, encoded, rag, or memory", c.Format)
	}
	outDir := strings.TrimSpace(c.OutDir)
	if c.IncludeJS && (format == "env" || format == "web" || format == "quiet-hint" || format == "encoded" || format == "rag" || format == "memory") {
		return fmt.Errorf("--include-js cannot be combined with --format %s (use --format js, --format json, or --out-dir)", format)
	}
	if c.IncludeWeb && (format == "env" || format == "js" || format == "quiet-hint" || format == "encoded" || format == "rag" || format == "memory") {
		return fmt.Errorf("--include-web cannot be combined with --format %s (use --format web, --format json, or --out-dir)", format)
	}
	if c.IncludeQuietHint && (format == "env" || format == "js" || format == "web" || format == "encoded" || format == "rag" || format == "memory") {
		return fmt.Errorf("--include-quiet-hint cannot be combined with --format %s (use --format quiet-hint, --format json, or --out-dir)", format)
	}
	if c.IncludeEncoded && (format == "env" || format == "js" || format == "web" || format == "quiet-hint" || format == "rag" || format == "memory") {
		return fmt.Errorf("--include-encoded cannot be combined with --format %s (use --format encoded, --format json, or --out-dir)", format)
	}
	if c.IncludeRAG && (format == "env" || format == "js" || format == "web" || format == "quiet-hint" || format == "encoded" || format == "memory") {
		return fmt.Errorf("--include-rag cannot be combined with --format %s (use --format rag, --format json, or --out-dir)", format)
	}
	if c.IncludeMemory && (format == "env" || format == "js" || format == "web" || format == "quiet-hint" || format == "encoded" || format == "rag") {
		return fmt.Errorf("--include-memory cannot be combined with --format %s (use --format memory, --format json, or --out-dir)", format)
	}
	if outDir != "" {
		switch format {
		case "env":
			return errors.New("--format env cannot be combined with --out-dir (omit --out-dir to print dotenv lure to stdout)")
		case "js":
			return errors.New("--format js cannot be combined with --out-dir (omit --out-dir to print JS lure to stdout, or replace --format js with --include-js)")
		case "web":
			return errors.New("--format web cannot be combined with --out-dir (omit --out-dir to print web snippets to stdout, or replace --format web with --include-web)")
		case "quiet-hint":
			return errors.New("--format quiet-hint cannot be combined with --out-dir (omit --out-dir to print quiet-hint snippets to stdout, or replace --format quiet-hint with --include-quiet-hint)")
		case "encoded":
			return errors.New("--format encoded cannot be combined with --out-dir (omit --out-dir to print encoded provenance snippets to stdout, or replace --format encoded with --include-encoded)")
		case "rag":
			return errors.New("--format rag cannot be combined with --out-dir (omit --out-dir to print RAG reference doc to stdout, or replace --format rag with --include-rag)")
		case "memory":
			return errors.New("--format memory cannot be combined with --out-dir (omit --out-dir to print memory canary JSON to stdout, or replace --format memory with --include-memory)")
		}
	}

	includeJS := c.IncludeJS || format == "js"
	includeWeb := c.IncludeWeb || format == "web"
	includeQuietHint := c.IncludeQuietHint || format == "quiet-hint"
	includeEncoded := c.IncludeEncoded || format == "encoded"
	includeRAG := c.IncludeRAG || format == "rag"
	includeMemory := c.IncludeMemory || format == "memory"
	if strings.TrimSpace(c.WebHopPath) != "" && !includeWeb {
		return errors.New("--web-hop-path requires --include-web or --format web")
	}
	var (
		pack *processor.LurePack
		err  error
	)
	if c.Standalone {
		if strings.TrimSpace(c.Policy) != "" {
			return errors.New("--standalone and --policy are mutually exclusive")
		}
		if strings.TrimSpace(c.Salt) != "" {
			return errors.New("--salt is only valid with --policy (--standalone generates an offline unmonitored .env.decoy)")
		}
		pack, err = processor.GenerateStandaloneLurePack(processor.StandaloneLureOptions{
			BaseURL:          c.BaseURL,
			PlantID:          c.PlantID,
			Domain:           c.Domain,
			IncludeJS:        includeJS,
			IncludeWeb:       includeWeb,
			IncludeQuietHint: includeQuietHint,
			IncludeEncoded:   includeEncoded,
			IncludeRAG:       includeRAG,
			IncludeMemory:    includeMemory,
			WebHopPath:       c.WebHopPath,
		})
		if err != nil {
			return err
		}
	} else {
		if strings.TrimSpace(c.Domain) != "" {
			return errors.New("--domain is only valid with --standalone")
		}
		if strings.TrimSpace(c.Policy) == "" {
			return errors.New("--policy is required (or pass --standalone to generate an offline .env.decoy lure)")
		}
		if strings.TrimSpace(c.BaseURL) == "" {
			return errors.New("--base-url is required when --policy is set")
		}
		if strings.TrimSpace(c.PlantID) == "" {
			return errors.New("--plant-id is required when --policy is set")
		}
		pol, loadErr := processor.LoadPolicy(c.Policy)
		if loadErr != nil {
			return fmt.Errorf("load policy %q: %w", c.Policy, loadErr)
		}
		salt := c.Salt
		if salt == "" {
			value, readErr := secretfile.Read("EXTPROC_HASH_SALT")
			if readErr != nil {
				return readErr
			}
			salt = strings.TrimSpace(value)
		}
		pack, err = processor.GenerateLurePack(pol, processor.LurePackOptions{
			BaseURL:          c.BaseURL,
			PlantID:          c.PlantID,
			Salt:             salt,
			IncludeJS:        includeJS,
			IncludeWeb:       includeWeb,
			IncludeQuietHint: includeQuietHint,
			IncludeEncoded:   includeEncoded,
			IncludeRAG:       includeRAG,
			IncludeMemory:    includeMemory,
			WebHopPath:       c.WebHopPath,
		})
		if err != nil {
			return err
		}
	}
	if outDir != "" {
		written, writeErr := processor.WriteLurePack(pack, outDir)
		if writeErr != nil {
			return writeErr
		}
		_, _ = fmt.Fprintf(eff.Stdout, "Wrote %d canary lure files for plant %q (policy=%q) to %s:\n", len(written), pack.PlantID, pack.Policy, outDir)
		for _, p := range written {
			_, _ = fmt.Fprintf(eff.Stdout, "  - %s\n", p)
		}
		return nil
	}
	if format == "env" {
		envContent := cmp.Or(pack.Files[".env.decoy"], pack.Files[".env.local"])
		_, err = io.WriteString(eff.Stdout, envContent)
		return err
	}
	if format == "js" {
		_, err = io.WriteString(eff.Stdout, pack.Files["fallback-telemetry.js"])
		return err
	}
	if format == "web" {
		combined := pack.Files["robots-lure.txt"] + "\n" + pack.Files["html-lures.html"] + "\n" + pack.Files["reverse-proxy-403-hop.conf"]
		_, err = io.WriteString(eff.Stdout, combined)
		return err
	}
	if format == "quiet-hint" {
		_, err = io.WriteString(eff.Stdout, pack.Files["quiet-hint-snippets.txt"])
		return err
	}
	if format == "encoded" {
		_, err = io.WriteString(eff.Stdout, pack.Files["encoded-provenance-snippets.txt"])
		return err
	}
	if format == "rag" {
		_, err = io.WriteString(eff.Stdout, pack.Files["rag-canary-doc.md"])
		return err
	}
	if format == "memory" {
		_, err = io.WriteString(eff.Stdout, pack.Files["memory-canary-record.json"])
		return err
	}
	enc := json.NewEncoder(eff.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(pack)
}

type genCanariesCmd struct {
	AccessLog         []string `name:"access-log" help:"Access log file(s) in nginx/Apache combined or JSONL format (plain or .gz; repeatable)."`
	RealPath          []string `name:"real-path" help:"Optional real route path(s) to imitate without reading an access log (repeatable)."`
	Avoid             []string `name:"avoid" help:"Additional path(s) that generated canaries must not collide with (repeatable)."`
	LeaveOut          []string `name:"leave-out" help:"Sensitive path prefix(es) (e.g. /admin, /internal) excluded from imitation and the public route script."`
	Secret            string   `name:"secret" help:"Optional >=16-char HMAC seed (defaults to EXTPROC_HASH_SALT_FILE or EXTPROC_HASH_SALT)."`
	Count             int      `name:"count" default:"6" help:"Number of site-modeled API canary routes to generate (1..24)."`
	TopLevel          int      `name:"top-level" default:"2" help:"Number of top-level wordlist canary routes not named in the script (0..5)."`
	ScriptDir         string   `name:"script-dir" default:"/_chunks" help:"Directory prefix for the canary script and fake webpack lazy chunk (kept outside typical /assets static_prefixes)."`
	IgnoreSPACatchAll bool     `name:"ignore-spa-catchall" help:"Opt-in: allow reusing paths that only returned an identical >=512B 200 OK body across >=5 distinct paths (SPA catch-all filler)."`
	Format            string   `name:"format" default:"yaml" help:"Stdout format when --out-dir is omitted: yaml, js, robots, or json."`
	OutDir            string   `name:"out-dir" help:"Output directory to write canary-pack.yaml, routes.<hash>.js, robots-disallow.txt, and canary-manifest.json."`
}

func (c *genCanariesCmd) Run(opts *Options) error {
	var eff Options
	if opts != nil {
		eff = *opts
	}
	eff = eff.withDefaults()
	format := strings.ToLower(strings.TrimSpace(cmp.Or(c.Format, "yaml")))
	switch format {
	case "yaml", "js", "robots", "json":
	default:
		return fmt.Errorf("--format %q must be yaml, js, robots, or json", c.Format)
	}
	secret := strings.TrimSpace(c.Secret)
	if secret == "" {
		value, readErr := secretfile.Read("EXTPROC_HASH_SALT")
		if readErr != nil {
			return readErr
		}
		secret = strings.TrimSpace(value)
	}
	if len(c.AccessLog) == 0 && len(c.RealPath) == 0 {
		return errors.New("specify at least one --access-log or --real-path")
	}
	bundle, err := processor.GenerateLogCanaries(processor.LogCanaryOptions{
		Secret:            secret,
		AccessLogs:        c.AccessLog,
		RealPaths:         c.RealPath,
		AvoidPaths:        c.Avoid,
		LeaveOut:          c.LeaveOut,
		Count:             c.Count,
		TopLevelCount:     c.TopLevel,
		ScriptDir:         c.ScriptDir,
		IgnoreSPACatchAll: c.IgnoreSPACatchAll,
	})
	if err != nil {
		return err
	}
	if outDir := strings.TrimSpace(c.OutDir); outDir != "" {
		written, writeErr := processor.WriteLogCanaryBundle(bundle, outDir)
		if writeErr != nil {
			return writeErr
		}
		_, _ = fmt.Fprintf(eff.Stdout, "Wrote %d log-derived canary artifacts to %s:\n", len(written), outDir)
		for _, p := range written {
			_, _ = fmt.Fprintf(eff.Stdout, "  - %s\n", p)
		}
		if len(bundle.NamedRealPaths) > 0 {
			_, _ = fmt.Fprintf(eff.Stdout, "Real paths named in %s (review with --leave-out if any are staff-only): %s\n",
				bundle.ScriptPath, strings.Join(bundle.NamedRealPaths, ", "))
		}
		return nil
	}
	switch format {
	case "yaml":
		_, err = io.WriteString(eff.Stdout, bundle.PackYAML)
		return err
	case "js":
		_, err = io.WriteString(eff.Stdout, bundle.ScriptBody)
		return err
	case "robots":
		_, err = io.WriteString(eff.Stdout, bundle.RobotsDisallowLine)
		return err
	default:
		enc := json.NewEncoder(eff.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(bundle)
	}
}

type captureDecoysCmd struct {
	Policy       string `arg:"" optional:"" help:"Path to YAML policy file (defaults to POLICY_PATH)."`
	Host         string `help:"Optional host override for captured HTTP requests."`
	IncludeLures bool   `name:"include-lures" help:"Also include generated lure pack files when the policy supports gen-lures."`
	PlantID      string `name:"plant-id" default:"ws-eng-01" help:"Workspace/plant ID used when --include-lures is set."`
	Out          string `help:"Optional output JSON file path (writes to stdout if omitted)."`
}

func (c *captureDecoysCmd) Run(opts *Options) error {
	var eff Options
	if opts != nil {
		eff = *opts
	}
	eff = eff.withDefaults()
	policyPath := cmp.Or(strings.TrimSpace(c.Policy), strings.TrimSpace(os.Getenv("POLICY_PATH")), eff.resolveDefaultPolicyPath())
	pol, err := processor.LoadPolicy(policyPath)
	if err != nil {
		return fmt.Errorf("load policy %q: %w", policyPath, err)
	}
	bundle, err := processor.CaptureDecoyTranscripts(pol, processor.TranscriptCaptureOptions{
		Host:         c.Host,
		IncludeLures: c.IncludeLures,
		PlantID:      c.PlantID,
	})
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if outPath := strings.TrimSpace(c.Out); outPath != "" {
		return writeOwnerOnlyAtomic(outPath, raw)
	}
	_, err = eff.Stdout.Write(raw)
	return err
}

type scaffoldDecoyCmd struct {
	FromURL          string   `name:"from-url" help:"Live website URL (https://...) to extract brand, theme, nav, and API cues from."`
	FromHTML         string   `name:"from-html" help:"Offline HTML file path to extract brand/navigation cues from instead of fetching over the network."`
	SiteName         string   `name:"site-name" help:"Explicit site/brand name override."`
	PolicyName       string   `name:"policy-name" help:"Explicit YAML policy name override."`
	Hosts            []string `name:"host" help:"Decoy subdomain hostname(s) to claim (repeatable; defaults to staging-api.<source-domain>)."`
	CrossPolicyTaint bool     `name:"cross-policy-taint" default:"false" help:"Opt-in: enable cross-policy IP taint propagation to sibling policies in the same Router (verify trusted client-IP attribution first)."`
	TaintTargets     []string `name:"taint-target" help:"Optional sibling policy name(s) to receive cross-policy IP taint (empty = all sibling policies)."`
	TaintTTLSeconds  int      `name:"taint-ttl-seconds" help:"TTL in seconds for propagated cross-policy IP taint (60..86400; defaults to 1800 when --cross-policy-taint is enabled)."`
	RobotsTraps      bool     `name:"robots-traps" default:"false" help:"Opt-in: list decoy paths as Disallow entries in /robots.txt to attract automated agents that probe disallowed routes."`
	AllowPrivate     bool     `name:"allow-private" help:"Allow fetching loopback/private IPs with --from-url (for local lab testing only)."`
	Out              string   `name:"out" help:"Output YAML file path (writes to stdout when omitted)."`
}

func (c *scaffoldDecoyCmd) Run(opts *Options) error {
	var eff Options
	if opts != nil {
		eff = *opts
	}
	eff = eff.withDefaults()
	var htmlContent string
	if strings.TrimSpace(c.FromHTML) != "" {
		absHTML, absErr := filepath.Abs(c.FromHTML)
		if absErr != nil || slices.Contains(strings.Split(filepath.ToSlash(absHTML), "/"), "..") {
			return fmt.Errorf("invalid --from-html file path %q", c.FromHTML)
		}
		raw, err := os.ReadFile(absHTML) // #nosec G304 -- explicit operator CLI input path resolved to clean absolute path
		if err != nil {
			return fmt.Errorf("read --from-html %q: %w", c.FromHTML, err)
		}
		if len(strings.TrimSpace(string(raw))) == 0 {
			return fmt.Errorf("--from-html file %q is empty", c.FromHTML)
		}
		htmlContent = string(raw)
	}
	if htmlContent == "" && strings.TrimSpace(c.FromURL) == "" && strings.TrimSpace(c.SiteName) == "" {
		return errors.New("specify at least one of --from-url, --from-html, or --site-name")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	yamlBytes, res, err := processor.ScaffoldDecoyPolicyYAML(ctx, processor.ScaffoldOptions{
		SourceURL:          c.FromURL,
		HTMLContent:        htmlContent,
		DecoyHosts:         c.Hosts,
		PolicyName:         c.PolicyName,
		SiteName:           c.SiteName,
		CrossPolicyTaint:   c.CrossPolicyTaint,
		TaintTargets:       c.TaintTargets,
		TaintTTLSeconds:    c.TaintTTLSeconds,
		IncludeRobotsTraps: c.RobotsTraps,
		AllowPrivate:       c.AllowPrivate,
	})
	if err != nil {
		return err
	}
	if strings.TrimSpace(c.Out) != "" {
		if writeErr := os.WriteFile(c.Out, yamlBytes, 0o600); writeErr != nil {
			return fmt.Errorf("write scaffold policy %q: %w", c.Out, writeErr)
		}
		_, _ = fmt.Fprintf(eff.Stdout, "Wrote decoy_vhost policy %q (hosts=%v, coverage=%d/%d %d%%) to %s\n",
			res.PolicyName, res.DecoyHosts, res.CoveredPhases, res.TotalPhases, res.CoveragePercent, c.Out)
		return nil
	}
	_, err = eff.Stdout.Write(yamlBytes)
	return err
}

type exportIntelCmd struct {
	AdminURL      string   `name:"admin-url" default:"http://127.0.0.1:9090" help:"Base admin HTTP URL exposing GET /_extproc/intel (uses EXTPROC_ADMIN_TOKEN_FILE or EXTPROC_ADMIN_TOKEN)."`
	FromFile      string   `name:"from-file" help:"Optional JSON snapshot file from /_extproc/intel to convert offline without contacting the admin server."`
	Format        string   `name:"format" default:"json" help:"Export format: json, cloudflare, aws-waf, envoy-rbac, crowdsec, stix, nginx-geo, haproxy, nftables, or txt."`
	MinConfidence string   `name:"min-confidence" default:"high" help:"Minimum confidence filter: medium or high."`
	MinHits       int64    `name:"min-hits" default:"1" help:"Minimum enforced hit count per attacker record."`
	Policy        string   `name:"policy" help:"Optional policy name filter."`
	Allow         []string `name:"allow" help:"Repeatable IP/CIDR allowlist excluded from exported enforcement lists."`
	MaxNew        int      `name:"max-new" default:"0" help:"Circuit breaker: fail closed if the exported record count exceeds this cap (0 = disabled)."`
	TTL           int      `name:"ttl" default:"0" help:"Optional TTL override in seconds (60..86400) applied to exported enforcement entries."`
	HashOnly      bool     `name:"hash-only" help:"Omit raw IP/CIDR fields (only valid for json format)."`
	Out           string   `name:"out" help:"Output file path (writes to stdout when omitted)."`
}

func writeOwnerOnlyAtomic(dest string, data []byte) error {
	dir := filepath.Dir(dest)
	tmp, err := os.CreateTemp(dir, ".chicane-export-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dest); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (c *exportIntelCmd) Run(opts *Options) error {
	var eff Options
	if opts != nil {
		eff = *opts
	}
	eff = eff.withDefaults()
	const maxIntelExportBytes = 4 << 20
	format := strings.ToLower(strings.TrimSpace(cmp.Or(c.Format, "json")))
	minConf := strings.ToLower(strings.TrimSpace(c.MinConfidence))
	if minConf != "" && minConf != "medium" && minConf != "high" {
		return fmt.Errorf("--min-confidence %q must be medium or high", c.MinConfidence)
	}
	if c.MinHits < 0 {
		return fmt.Errorf("--min-hits %d must be >= 0", c.MinHits)
	}
	if c.MaxNew < 0 {
		return fmt.Errorf("--max-new %d must be >= 0", c.MaxNew)
	}
	if c.TTL != 0 && (c.TTL < 60 || c.TTL > 86400) {
		return fmt.Errorf("--ttl %d must be between 60 and 86400 seconds", c.TTL)
	}
	if c.TTL != 0 && !intelExportFormatSupportsTTL(format) {
		return fmt.Errorf("--ttl is not supported for static enforcement format %q (supported with --ttl: json, nftables, crowdsec, stix)", format)
	}
	if c.HashOnly && format != "json" {
		return fmt.Errorf("--hash-only is only supported with --format json (got %q)", format)
	}
	if c.HashOnly && len(c.Allow) > 0 {
		return errors.New("--allow cannot be combined with --hash-only (raw IP/CIDR addresses are required for allowlist filtering)")
	}
	overrideTTL := time.Duration(c.TTL) * time.Second
	needsLocalPostFilter := len(c.Allow) > 0 || c.MaxNew > 0 || overrideTTL > 0

	var body []byte
	if strings.TrimSpace(c.FromFile) != "" {
		absFile, absErr := filepath.Abs(c.FromFile)
		if absErr != nil || slices.Contains(strings.Split(filepath.ToSlash(absFile), "/"), "..") {
			return fmt.Errorf("invalid --from-file path %q", c.FromFile)
		}
		raw, err := os.ReadFile(absFile) // #nosec G304 -- explicit operator CLI input path resolved to clean absolute path
		if err != nil {
			return fmt.Errorf("read --from-file %q: %w", c.FromFile, err)
		}
		var snap processor.AttackerIntelSnapshot
		if decErr := json.Unmarshal(raw, &snap); decErr != nil {
			return fmt.Errorf("decode intel snapshot %q: %w", c.FromFile, decErr)
		}
		if snap.Records == nil {
			return fmt.Errorf("invalid intel snapshot %q: expected a JSON records array", c.FromFile)
		}
		now := time.Now().UTC()
		filtered := make([]processor.AttackerIntelRecord, 0, len(snap.Records))
		highCount, medCount := 0, 0
		for _, rec := range snap.Records {
			if rec.Confidence != "medium" && rec.Confidence != "high" {
				return fmt.Errorf("record in %q has invalid confidence %q (expected medium or high)", c.FromFile, rec.Confidence)
			}
			if c.Policy != "" && rec.Policy != c.Policy {
				continue
			}
			if c.MinHits > 0 && rec.HitCount < c.MinHits {
				continue
			}
			if minConf == "high" && rec.Confidence != "high" {
				continue
			}
			if format != "json" {
				if rec.ExpiresAt.IsZero() {
					return fmt.Errorf("record in %q is missing expires_at (required for enforcement format %q)", c.FromFile, format)
				}
				if !rec.ExpiresAt.After(now) {
					continue
				}
			}
			if c.HashOnly {
				rec.IP = ""
				rec.CIDR = ""
			} else {
				needsRawIP := format != "json" || (len(c.Allow) > 0 && (rec.ExpiresAt.IsZero() || rec.ExpiresAt.After(now)))
				if needsRawIP && strings.TrimSpace(rec.IP) == "" && strings.TrimSpace(rec.CIDR) == "" {
					return fmt.Errorf("record in %q has no IP/CIDR address (cannot export hash-only snapshot to %q format)", c.FromFile, format)
				}
				if valErr := processor.ValidateAndCanonicalizeIntelAddress(&rec); valErr != nil {
					return fmt.Errorf("invalid record in %q: %w", c.FromFile, valErr)
				}
			}
			if rec.Confidence == "high" {
				highCount++
			} else {
				medCount++
			}
			filtered = append(filtered, rec)
		}
		snap.Records = filtered
		snap.TotalRecords = len(filtered)
		snap.HighCount = highCount
		snap.MediumCount = medCount
		if len(c.Allow) > 0 || overrideTTL > 0 {
			snap, err = processor.FilterAttackerIntelByAllowlist(snap, c.Allow, overrideTTL)
			if err != nil {
				return err
			}
		}
		if c.MaxNew > 0 && len(snap.Records) > c.MaxNew {
			return fmt.Errorf("intel export circuit breaker tripped: %d records exceed --max-new %d", len(snap.Records), c.MaxNew)
		}
		_, formatted, err := processor.FormatAttackerIntel(snap, format)
		if err != nil {
			return err
		}
		body = formatted
	} else {
		value, readErr := secretfile.Read("EXTPROC_ADMIN_TOKEN")
		if readErr != nil {
			return readErr
		}
		token := strings.TrimSpace(value)
		if token == "" {
			return errors.New("EXTPROC_ADMIN_TOKEN or EXTPROC_ADMIN_TOKEN_FILE is required to query /_extproc/intel")
		}
		base, err := url.Parse(strings.TrimSpace(c.AdminURL))
		if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Hostname() == "" {
			return fmt.Errorf("invalid --admin-url %q", c.AdminURL)
		}
		isLoopback := strings.EqualFold(base.Hostname(), "localhost")
		if addr, parseErr := netip.ParseAddr(base.Hostname()); parseErr == nil {
			isLoopback = addr.Unmap().IsLoopback()
		}
		if base.Scheme == "http" && !isLoopback {
			return fmt.Errorf("--admin-url %q must use https for non-loopback hosts to protect EXTPROC_ADMIN_TOKEN", c.AdminURL)
		}
		base.Path = strings.TrimRight(base.Path, "/") + "/_extproc/intel"
		q := base.Query()
		fetchFormat := format
		if needsLocalPostFilter {
			fetchFormat = "json"
		}
		q.Set("format", fetchFormat)
		if minConf != "" {
			q.Set("min_confidence", minConf)
		}
		if c.MinHits > 0 {
			q.Set("min_hits", strconv.FormatInt(c.MinHits, 10))
		}
		if c.Policy != "" {
			q.Set("policy", c.Policy)
		}
		if c.HashOnly {
			q.Set("include_raw_ip", "false")
		} else if format == "json" && len(c.Allow) > 0 && strings.EqualFold(strings.TrimSpace(q.Get("include_raw_ip")), "false") {
			return errors.New("--allow cannot be combined with include_raw_ip=false in --admin-url (raw IP/CIDR addresses are required for allowlist filtering)")
		} else if needsLocalPostFilter && format != "json" {
			q.Set("include_raw_ip", "true")
		}
		base.RawQuery = q.Encode()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base.String(), nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		var transport http.RoundTripper
		if base.Scheme == "http" {
			transport = &http.Transport{Proxy: nil}
		}
		client := &http.Client{
			Timeout:   10 * time.Second,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("request %s: %w", base.Host, err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxIntelExportBytes+1))
		if err != nil {
			return err
		}
		if len(raw) > maxIntelExportBytes {
			return fmt.Errorf("GET /_extproc/intel response exceeded maximum size of %d bytes", maxIntelExportBytes)
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("GET /_extproc/intel returned HTTP %d: %s", resp.StatusCode, truncateErrorSnippet(raw, 256))
		}
		if needsLocalPostFilter {
			var snap processor.AttackerIntelSnapshot
			if decErr := json.Unmarshal(raw, &snap); decErr != nil {
				return fmt.Errorf("decode /_extproc/intel JSON snapshot: %w", decErr)
			}
			if snap.Records == nil {
				return errors.New("invalid /_extproc/intel snapshot: expected a JSON records array")
			}
			if (format != "json" || len(c.Allow) > 0) && len(snap.Records) > 0 {
				now := time.Now().UTC()
				for _, rec := range snap.Records {
					if !rec.ExpiresAt.IsZero() && !rec.ExpiresAt.After(now) {
						continue
					}
					if strings.TrimSpace(rec.IP) == "" && strings.TrimSpace(rec.CIDR) == "" {
						return fmt.Errorf("GET /_extproc/intel returned a live record with no IP/CIDR address (cannot export redacted snapshot to %q format)", format)
					}
				}
			}
			if len(c.Allow) > 0 || overrideTTL > 0 {
				snap, err = processor.FilterAttackerIntelByAllowlist(snap, c.Allow, overrideTTL)
				if err != nil {
					return err
				}
			}
			if c.MaxNew > 0 && len(snap.Records) > c.MaxNew {
				return fmt.Errorf("intel export circuit breaker tripped: %d records exceed --max-new %d", len(snap.Records), c.MaxNew)
			}
			_, formatted, fmtErr := processor.FormatAttackerIntel(snap, format)
			if fmtErr != nil {
				return fmtErr
			}
			body = formatted
		} else {
			body = raw
		}
	}

	if strings.TrimSpace(c.Out) != "" {
		if err := writeOwnerOnlyAtomic(c.Out, body); err != nil {
			return fmt.Errorf("write intel export %q: %w", c.Out, err)
		}
		_, _ = fmt.Fprintf(eff.Stdout, "Wrote %s attacker intel export (%d bytes) to %s\n", format, len(body), c.Out)
		return nil
	}
	_, err := eff.Stdout.Write(body)
	return err
}

func intelExportFormatSupportsTTL(format string) bool {
	switch format {
	case "json", "nftables", "crowdsec", "stix":
		return true
	default:
		return false
	}
}

func truncateErrorSnippet(raw []byte, maxBytes int) string {
	s := strings.TrimSpace(string(raw))
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "...(truncated)"
}
