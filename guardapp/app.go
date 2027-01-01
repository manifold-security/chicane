// Package guardapp provides the reusable CLI and server runtime for chicane and downstream
// embedders that plug in custom AsyncEvaluator providers or AsyncVerdictHooks.
package guardapp

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/KimMachineGun/automemlimit/memlimit"
	"github.com/alecthomas/kong"
	"github.com/manifold-security/chicane/config"
	"github.com/manifold-security/chicane/processor"
	"github.com/manifold-security/chicane/webhook"
	"golang.org/x/time/rate"
)

const (
	defaultBinaryName          = "chicane"
	defaultDescription         = "Active-defense Envoy ext_proc filter, standalone HTTP reverse proxy, and ForwardAuth server against autonomous agentic attacks."
	defaultContainerPolicyPath = "/etc/chicane/policies/local_demo.yaml"
	defaultLocalPolicyPath     = "policies/local_demo.yaml"
)

func init() {
	// Configure GOMEMLIMIT from container cgroup limits without noisy stderr logs on non-cgroup hosts (e.g. macOS).
	_, _ = memlimit.Set(memlimit.WithLogger(slog.New(slog.DiscardHandler)))
}

// Options customizes binary metadata, default policy lookup, and optional evaluator/verdict hooks.
type Options struct {
	BinaryName                 string
	Description                string
	Version                    string
	Commit                     string
	Stdin                      io.Reader
	Stdout                     io.Writer
	DefaultContainerPolicyPath string
	DefaultLocalPolicyPath     string
	SupportedProviders         []string
	NewEvaluator               func(cfg *config.Config) (processor.AsyncEvaluator, error)
	IsMissingEvaluatorKey      func(err error) bool
	OnAsyncVerdict             func(ctx context.Context, snap processor.ClusterSnapshot, v processor.EvaluatorVerdict, enf bool)
	IPClassifiers              []processor.IPClassifier
	NewIPClassifiers           func(cfg *config.Config, logger *slog.Logger) ([]processor.IPClassifier, error)

	// preferFallbackPolicy makes guided setup use the starter policy even when the
	// bundled demo policy exists on disk.
	preferFallbackPolicy bool
}

func (o Options) withDefaults() Options {
	o.BinaryName = cmp.Or(strings.TrimSpace(o.BinaryName), defaultBinaryName)
	o.Description = cmp.Or(strings.TrimSpace(o.Description), defaultDescription)
	o.Version = cmp.Or(strings.TrimSpace(o.Version), "dev")
	o.Commit = cmp.Or(strings.TrimSpace(o.Commit), "unknown")
	if o.Stdin == nil {
		o.Stdin = os.Stdin
	}
	if o.Stdout == nil {
		o.Stdout = os.Stdout
	}
	if len(o.SupportedProviders) == 0 {
		o.SupportedProviders = config.DefaultSupportedProviders
	}
	if o.NewEvaluator == nil {
		o.NewEvaluator = DefaultEvaluatorBuilder
	}
	return o
}

func (o Options) resolveDefaultPolicyPath() string {
	o = o.withDefaults()
	if o.DefaultContainerPolicyPath != "" {
		if _, err := os.Stat(o.DefaultContainerPolicyPath); err == nil {
			return o.DefaultContainerPolicyPath
		}
	} else {
		if _, err := os.Stat(defaultContainerPolicyPath); err == nil {
			return defaultContainerPolicyPath
		}
	}
	return cmp.Or(strings.TrimSpace(o.DefaultLocalPolicyPath), defaultLocalPolicyPath)
}

func (o Options) loadConfig() (config.Config, error) {
	return o.loadConfigWithMutate(nil)
}

func (o Options) loadConfigWithMutate(mutate func(*config.Config)) (config.Config, error) {
	o = o.withDefaults()
	return config.LoadWithOptions(config.LoadOptions{
		SupportedProviders: o.SupportedProviders,
		Mutate:             mutate,
	})
}

// DefaultEvaluatorBuilder constructs the built-in zero-SDK stdlib HTTP webhook evaluator when
// EVALUATOR_PROVIDER=webhook, or returns (nil, nil) when EVALUATOR_PROVIDER=none.
func DefaultEvaluatorBuilder(cfg *config.Config) (processor.AsyncEvaluator, error) {
	prov := strings.ToLower(strings.TrimSpace(cfg.EvaluatorProvider))
	switch prov {
	case "", config.ProviderNone:
		return nil, nil
	case config.ProviderWebhook:
		var maxRetriesOpt *int
		if cfg.EvaluatorMaxRetriesSet {
			maxRetriesOpt = new(cfg.EvaluatorMaxRetries)
		}
		return webhook.New(webhook.Config{
			BaseURL:        cfg.EvaluatorBaseURL,
			Model:          cfg.EvaluatorModel,
			FallbackModels: cfg.EvaluatorFallbackModels,
			Timeout:        cfg.EvaluatorTimeout,
			MaxRetries:     maxRetriesOpt,
		})
	default:
		return nil, fmt.Errorf("EVALUATOR_PROVIDER %q is not registered in this build", cfg.EvaluatorProvider)
	}
}

type cli struct {
	Serve          serveCmd          `cmd:"" default:"1" help:"Run the Envoy ext_proc defense gRPC server (configured via env vars)."`
	Proxy          proxyCmd          `cmd:"" name:"proxy" help:"Run as a standalone HTTP reverse proxy (env vars or --upstream/--mode/--policy flags, no Envoy required)."`
	Demo           demoCmd           `cmd:"" name:"demo" help:"Launch a zero-Docker local demo app + Chicane proxy + Live Web UI + built-in attack simulator."`
	Sim            simCmd            `cmd:"" name:"sim" help:"Run a multi-step simulated AI attack agent and benign visitor against a running Chicane proxy or honeypot."`
	Replay         replayCmd         `cmd:"" name:"replay" help:"Run a declarative YAML attack scenario in-memory against a policy for CI/CD self-testing."`
	CheckLog       checkLogCmd       `cmd:"" name:"check-log" help:"Read nginx, Apache or Cloudflare access logs offline and show who asked for a decoy and what they did next."`
	Honeypot       honeypotCmd       `cmd:"" name:"honeypot" help:"Run as a standalone zero-upstream decoy honeynet with optional wildcard subdomain routing and Live Web UI."`
	ForwardAuth    forwardAuthCmd    `cmd:"" name:"forward-auth" help:"Run as an HTTP ForwardAuth subrequest server for NGINX auth_request, Traefik, Caddy, and HAProxy."`
	ValidatePolicy validatePolicyCmd `cmd:"" name:"validate-policy" help:"Validate declarative YAML policy files (from positional args or POLICY_PATH / EXTRA_POLICY_PATHS)."`
	AuditCoverage  auditCoverageCmd  `cmd:"" name:"audit-coverage" help:"Audit kill-chain canary coverage and suggest collision-free decoys for a policy."`
	AuditStealth   auditStealthCmd   `cmd:"" name:"audit-stealth" help:"Run offline structural stealth checks on a YAML policy or live wire-level giveaway checks against --target."`
	VerifyCutoff   verifyCutoffCmd   `cmd:"" name:"verify-cutoff" help:"Run a repeatable observe-vs-shadow NIST SP 800-53 SC-26 origin-cutoff verification check against a policy."`
	GenLures       genLuresCmd       `cmd:"" name:"gen-lures" help:"Generate self-hosted developer-laptop/repo canary lure files (.mcp.json, .env.local)."`
	GenCanaries    genCanariesCmd    `cmd:"" name:"gen-canaries" help:"Generate log-derived site-native canary routes, fake webpack lazy-chunk lures, and a Chicane YAML pack."`
	PlantLures     plantLuresCmd     `cmd:"" name:"plant-lures" help:"Reference a gen-canaries route script from the pages of a built static site (undo with --remove)."`
	CaptureDecoys  captureDecoysCmd  `cmd:"" name:"capture-decoys" help:"Capture wire-level HTTP decoy transcripts for a policy (for offline stealth audits and blind LLM discriminator runs)."`
	ScaffoldDecoy  scaffoldDecoyCmd  `cmd:"" name:"scaffold-decoy" help:"Auto-scaffold a site-cloned zero-upstream decoy_vhost YAML policy with 100% kill-chain coverage."`
	ScaffoldPolicy scaffoldPolicyCmd `cmd:"" name:"scaffold-policy" help:"Map an OpenAPI spec or route manifest first, then scaffold a collision-free multi-step decoy policy."`
	ExportIntel    exportIntelCmd    `cmd:"" name:"export-intel" help:"Fetch or convert confirmed attacker intel into Cloudflare WAF, AWS WAF, Envoy RBAC, CrowdSec, STIX, or CIDR lists."`
	KYASign        kyaSignCmd        `cmd:"" name:"kya-sign" help:"Sign audience-bound v2 KYA request headers using EXTPROC_KYA_SECRET."`
	Healthcheck    healthcheckCmd    `cmd:"" name:"healthcheck" help:"Probe HEALTHCHECK_URL (default http://127.0.0.1:9090/healthz) for distroless container healthchecks."`
}

// Execute parses os.Args[1:] and runs the selected subcommand, exiting on error.
func Execute(opts Options) {
	if err := Run(os.Args[1:], os.Stdout, opts); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
}

// Run parses args and executes the selected subcommand without calling os.Exit on command errors.
func Run(args []string, stdout io.Writer, opts Options) error {
	if stdout != nil {
		opts.Stdout = stdout
	}
	opts = opts.withDefaults()
	if len(args) == 1 && (args[0] == "--version" || args[0] == "-v" || args[0] == "version") {
		_, err := fmt.Fprintf(opts.Stdout, "%s %s (commit: %s)\n", opts.BinaryName, opts.Version, opts.Commit)
		return err
	}
	var app cli
	parser, err := kong.New(
		&app,
		kong.Name(opts.BinaryName),
		kong.Description(opts.Description),
		kong.UsageOnError(),
		kong.Bind(&opts),
	)
	if err != nil {
		return err
	}
	kctx, err := parser.Parse(args)
	if err != nil {
		return err
	}
	return kctx.Run(&opts)
}

// LoadPolicies loads and validates primary + extra YAML policy files.
func LoadPolicies(primaryPath string, extraPaths []string, entityHoldActionOverride string, requireFormRenderOverride bool, defaultPath string) ([]*processor.PolicySubset, error) {
	paths := make([]string, 0, 1+len(extraPaths))
	paths = append(paths, cmp.Or(strings.TrimSpace(primaryPath), defaultPath))
	for _, p := range extraPaths {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			paths = append(paths, trimmed)
		}
	}
	policies := make([]*processor.PolicySubset, 0, len(paths))
	for _, p := range paths {
		pol, err := processor.LoadPolicy(
			p,
			processor.WithEntityHoldAction(entityHoldActionOverride),
			processor.WithRequireFormRender(requireFormRenderOverride),
		)
		if err != nil {
			return nil, fmt.Errorf("load policy %q: %w", p, err)
		}
		policies = append(policies, pol)
	}
	if err := processor.ValidatePolicySet(policies); err != nil {
		return nil, fmt.Errorf("validate policy set: %w", err)
	}
	return policies, nil
}

// InitRouter initializes a multi-policy Router from cfg and opts.
func InitRouter(cfg *config.Config, logger *slog.Logger, opts Options) (*processor.Router, processor.Mode, error) {
	return initRouterWithOptions(cfg, logger, opts, processor.SecretOptions{}, nil)
}

func initRouterWithOptions(
	cfg *config.Config,
	logger *slog.Logger,
	opts Options,
	secretOpts processor.SecretOptions,
	fallbackPolicy []*processor.PolicySubset,
) (*processor.Router, processor.Mode, error) {
	opts = opts.withDefaults()
	mode, err := processor.ParseMode(cfg.Mode)
	if err != nil {
		return nil, "", fmt.Errorf("parse mode: %w", err)
	}
	var policies []*processor.PolicySubset
	if len(fallbackPolicy) > 0 && strings.TrimSpace(cfg.PolicyPath) == "" && len(cfg.ExtraPolicyPaths) == 0 {
		containerCandidate := cmp.Or(strings.TrimSpace(opts.DefaultContainerPolicyPath), defaultContainerPolicyPath)
		if _, cErr := os.Stat(containerCandidate); cErr != nil && !errors.Is(cErr, os.ErrNotExist) {
			return nil, "", fmt.Errorf("stat container policy %q: %w", containerCandidate, cErr)
		}
		defaultPath := opts.resolveDefaultPolicyPath()
		_, statErr := os.Stat(defaultPath)
		if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
			return nil, "", fmt.Errorf("stat default policy %q: %w", defaultPath, statErr)
		}
		if errors.Is(statErr, os.ErrNotExist) || opts.preferFallbackPolicy {
			if mode != processor.ModeObserve && !secretOpts.AllowEphemeralSecrets {
				return nil, "", fmt.Errorf("default policy %q not found; pass --policy / POLICY_PATH explicitly in %s mode (or use observe mode for the built-in starter policy)", defaultPath, mode)
			}
			policies = fallbackPolicy
			if logger != nil {
				logger.Info("no POLICY_PATH file found on disk; loaded embedded starter policy", "policy", policies[0].Name)
			}
		}
	}
	if len(policies) == 0 {
		policies, err = LoadPolicies(cfg.PolicyPath, cfg.ExtraPolicyPaths, cfg.EntityHoldAction, cfg.RequireFormRender, opts.resolveDefaultPolicyPath())
		if err != nil {
			return nil, "", err
		}
	}
	for _, pol := range policies {
		if err = processor.ApplyEnvSecretsWithOptions(pol, mode, logger, secretOpts); err != nil {
			return nil, "", fmt.Errorf("validate runtime secrets for %q: %w", pol.Name, err)
		}
	}

	evalMode, err := processor.ParseEvaluatorMode(cfg.EvaluatorMode)
	if err != nil {
		return nil, "", fmt.Errorf("parse evaluator mode: %w", err)
	}
	baseEval, err := opts.NewEvaluator(cfg)
	if err != nil {
		if cfg.EvaluatorFailOpen && opts.IsMissingEvaluatorKey != nil && opts.IsMissingEvaluatorKey(err) {
			if logger != nil {
				logger.Warn(
					"async evaluator API key unset; running with Tier-2 evaluator disabled (EVALUATOR_FAIL_OPEN=true)",
					"provider", cfg.EvaluatorProvider,
				)
			}
			baseEval = nil
		} else {
			return nil, "", fmt.Errorf("init async evaluator: %w", err)
		}
	}

	var evalFactory func(*processor.PolicySubset) processor.AsyncEvaluator
	if baseEval != nil {
		byPolicy := make(map[string]processor.AsyncEvaluator, len(policies))
		for _, pol := range policies {
			polEval := baseEval
			if pol.EvaluatorModel != "" {
				if sw, ok := polEval.(processor.ModelSwitchableEvaluator); ok {
					polEval, err = sw.WithModel(pol.EvaluatorModel)
					if err != nil {
						return nil, "", fmt.Errorf("configure evaluator model for policy %q: %w", pol.Name, err)
					}
				}
			}
			if pra, ok := polEval.(processor.PolicyRubricAwareEvaluator); ok {
				polEval = pra.WithPolicyRubrics(pol.EvaluatorRubrics, pol.StructuredRubrics)
			} else if ra, ok := polEval.(processor.RubricAwareEvaluator); ok {
				polEval = ra.WithRubrics(pol.EvaluatorRubrics)
			}
			byPolicy[pol.Name] = polEval
		}
		evalFactory = func(pol *processor.PolicySubset) processor.AsyncEvaluator {
			return byPolicy[pol.Name]
		}
	}

	var ipClassifiers []processor.IPClassifier
	var builtIPClassifiers []processor.IPClassifier
	if len(opts.IPClassifiers) > 0 {
		ipClassifiers = append(ipClassifiers, opts.IPClassifiers...)
	}
	if opts.NewIPClassifiers != nil {
		built, clsErr := opts.NewIPClassifiers(cfg, logger)
		if clsErr != nil {
			return nil, "", fmt.Errorf("init IP classifiers: %w", clsErr)
		}
		builtIPClassifiers = built
		ipClassifiers = append(ipClassifiers, built...)
	}

	var evalRate rate.Limit
	if cfg.EvaluatorRPS > 0 {
		evalRate = rate.Limit(cfg.EvaluatorRPS)
	}
	router, err := processor.NewRouter(policies, logger, processor.Options{
		Mode:                mode,
		RedisAddr:           cfg.RedisAddr,
		RedisTLSPQOnly:      cfg.RedisTLSPQOnly,
		EvaluatorForPolicy:  evalFactory,
		EvaluatorMode:       evalMode,
		AsyncEvalRateLimit:  evalRate,
		AsyncEvalBurst:      cfg.EvaluatorBurst,
		AsyncEvalMaxPerHour: cfg.EvaluatorMaxPerHour,
		AsyncEvalTimeout:    cfg.EvaluatorTimeout,
		OnAsyncVerdict:      opts.OnAsyncVerdict,
		DecisionTTL:         cfg.DecisionTTL,
		DebugHeaders:        cfg.DebugHeaders,
		IntelWebhookURL:     cfg.IntelWebhookURL,
		IntelWebhookSecret:  cfg.IntelWebhookSecret,
		IPClassifiers:       ipClassifiers,
	})
	if err != nil {
		for _, cls := range builtIPClassifiers {
			if closer, ok := cls.(io.Closer); ok {
				_ = closer.Close()
			}
		}
		return nil, "", fmt.Errorf("init policy router: %w", err)
	}
	return router, mode, nil
}
