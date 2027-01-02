package processor

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/prometheus/common/expfmt"
	"golang.org/x/time/rate"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type wildcardVHostRoute struct {
	suffix string
	srv    *Server
}

// Router dispatches Envoy ext_proc streams to per-site Server instances matched by
// normalized :authority / host header, falling back to the primary (first) policy.
type Router struct {
	extprocv3.UnimplementedExternalProcessorServer
	defaultSrv             *Server
	byHost                 map[string]*Server
	wildcardSuffixes       []wildcardVHostRoute
	hostPolicy             map[string]string
	servers                []*Server
	registry               *prometheus.Registry
	hostFallbackMetric     prometheus.Counter
	hostFallbacks          atomic.Int64
	fallbackLogLimiter     *rate.Limiter
	sharedIntelWebhook     *intelWebhookPusher
	ipClassifiers          []IPClassifier
	registeredIPCollectors []prometheus.Collector
	logger                 *slog.Logger
}

// ValidatePolicySet checks that a set of policies has no duplicate policy names
// and no conflicting host claims across policies.
func ValidatePolicySet(policies []*PolicySubset) error {
	if len(policies) == 0 {
		return errors.New("at least one policy is required")
	}
	seenNames := make(map[string]struct{}, len(policies))
	seenHosts := make(map[string]string)
	seenWildcards := make(map[string]string)
	originVerifyPolicy := ""
	originVerifyHeader := ""
	for i, pol := range policies {
		if pol == nil {
			return fmt.Errorf("policies[%d] is nil", i)
		}
		if err := pol.Validate(); err != nil {
			return fmt.Errorf("policies[%d] (%q): %w", i, pol.Name, err)
		}
		if _, dup := seenNames[pol.Name]; dup {
			return fmt.Errorf("duplicate policy name %q", pol.Name)
		}
		seenNames[pol.Name] = struct{}{}
		if pol.Session.CloudFrontOriginVerifyHeader.Set {
			if originVerifyPolicy != "" {
				return fmt.Errorf("policies %q and %q both configure session.cloudfront_origin_verify_header; only one origin-verified CloudFront policy per process is supported", originVerifyPolicy, pol.Name)
			}
			originVerifyPolicy = pol.Name
			originVerifyHeader = strings.ToLower(strings.TrimSpace(pol.Session.CloudFrontOriginVerifyHeader.Value))
		}
		if i > 0 && len(pol.Hosts) == 0 {
			return fmt.Errorf("secondary policy %q must declare at least one host in hosts", pol.Name)
		}
		for _, rawHost := range pol.Hosts {
			h := normalizeHost(rawHost)
			if owner, dup := seenHosts[h]; dup {
				return fmt.Errorf("host %q claimed by both policy %q and %q", h, owner, pol.Name)
			}
			seenHosts[h] = pol.Name
		}
		if ws := normalizeHost(pol.DecoyVHost.WildcardSuffix); ws != "" {
			if owner, dup := seenWildcards[ws]; dup {
				return fmt.Errorf("decoy_vhost.wildcard_suffix %q claimed by both policy %q and %q", ws, owner, pol.Name)
			}
			for existing, owner := range seenWildcards {
				if strings.HasSuffix(ws, "."+existing) || strings.HasSuffix(existing, "."+ws) {
					return fmt.Errorf("decoy_vhost.wildcard_suffix %q (policy %q) overlaps %q (policy %q)", ws, pol.Name, existing, owner)
				}
			}
			seenWildcards[ws] = pol.Name
		}
	}
	if len(policies) > 1 && policies[0].DecoyVHost.Enabled {
		return fmt.Errorf("primary fallback policy %q cannot enable decoy_vhost in a multi-policy router (configure decoy_vhost as a secondary host-matched policy so unmatched hosts never receive decoy responses or cross-taint sibling production policies)", policies[0].Name)
	}
	for _, pol := range policies {
		for _, tgt := range pol.DecoyVHost.TaintTargets {
			trimmed := strings.TrimSpace(tgt)
			if _, exists := seenNames[trimmed]; !exists {
				return fmt.Errorf("policy %q decoy_vhost.taint_targets references unknown policy %q", pol.Name, trimmed)
			}
		}
	}
	if originVerifyHeader != "" {
		// Because the router strips the configured origin-verify credential across EVERY policy,
		// reject any sibling policy that reads the same header for CDN form-proof or entity extraction.
		for _, pol := range policies {
			if conflict := policyHeaderConflict(pol, originVerifyHeader); conflict != "" {
				return fmt.Errorf("policy %q session.cloudfront_origin_verify_header (%q) conflicts with policy %q %s", originVerifyPolicy, originVerifyHeader, pol.Name, conflict)
			}
		}
	}
	return nil
}

// NewRouter constructs a single- or multi-policy Envoy ext_proc router.
// When only one policy is provided, it preserves standalone single-policy metrics and stats output.
// When multiple policies are provided, all servers register into a single shared Prometheus registry
// with per-policy labels so /metrics cleanly breaks down traffic per site.
func NewRouter(policies []*PolicySubset, logger *slog.Logger, opts Options) (*Router, error) {
	if err := ValidatePolicySet(policies); err != nil {
		return nil, err
	}
	for _, pol := range policies {
		if err := ValidateWeakSigningSecretAgainstSalt(pol, pol.Session.HashSalt); err != nil {
			return nil, fmt.Errorf("invalid policy %q: %w", pol.Name, err)
		}
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	if opts.EvaluatorMode != "" {
		if _, err := ParseEvaluatorMode(string(opts.EvaluatorMode)); err != nil {
			return nil, fmt.Errorf("Options.EvaluatorMode: %w", err)
		}
	}

	var sharedReg *prometheus.Registry
	if len(policies) > 1 {
		sharedReg = prometheus.NewRegistry()
		sharedReg.MustRegister(
			collectors.NewGoCollector(),
			collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		)
	}

	servers := make([]*Server, 0, len(policies))
	byHost := make(map[string]*Server)
	var wildcardSuffixes []wildcardVHostRoute
	hostPolicy := make(map[string]string)

	sharedBudget := opts.SharedHourlyBudget
	if sharedBudget == nil && (opts.Evaluator != nil || opts.EvaluatorForPolicy != nil) {
		sharedBudget = NewHourlyBudget(opts.AsyncEvalMaxPerHour)
	}

	loadedPolicySet := make(map[string]struct{}, len(policies))
	loadedNames := make([]string, 0, len(policies))
	for _, pol := range policies {
		loadedPolicySet[pol.Name] = struct{}{}
		loadedNames = append(loadedNames, pol.Name)
	}
	var reservedOV []string
	anyMonitorTokens := false
	anyScannerTokens := false
	for _, pol := range policies {
		if pol.Session.CloudFrontOriginVerifyHeader.Set {
			if h := strings.ToLower(strings.TrimSpace(pol.Session.CloudFrontOriginVerifyHeader.Value)); h != "" {
				reservedOV = append(reservedOV, h)
			}
		}
		for _, scopedName := range pol.monitorPolicyScopes {
			if _, exists := loadedPolicySet[scopedName]; !exists {
				return nil, fmt.Errorf("EXTPROC_MONITOR_POLICY_TOKENS references unknown policy %q (loaded policies: %v)", scopedName, loadedNames)
			}
		}
		if len(pol.monitorTokens) > 0 {
			anyMonitorTokens = true
		}
		for _, scopedName := range pol.scannerPolicyScopes {
			if _, exists := loadedPolicySet[scopedName]; !exists {
				return nil, fmt.Errorf("EXTPROC_SCANNER_POLICY_TOKENS references unknown policy %q (loaded policies: %v)", scopedName, loadedNames)
			}
		}
		if len(pol.scannerTokens) > 0 || pol.ScannerAllowlist.AllowTokenHeader {
			anyScannerTokens = true
		}
	}

	var sharedIntelHook *intelWebhookPusher
	if strings.TrimSpace(opts.IntelWebhookURL) != "" {
		var hookErr error
		sharedIntelHook, hookErr = newIntelWebhookPusher(opts.IntelWebhookURL, opts.IntelWebhookSecret, logger)
		if hookErr != nil {
			return nil, fmt.Errorf("Options.IntelWebhookURL: %w", hookErr)
		}
	}

	for i, pol := range policies {
		srvOpts := opts
		srvOpts.MetricsRegistry = sharedReg
		srvOpts.SharedHourlyBudget = sharedBudget
		srvOpts.ReservedOriginVerifyHeaders = reservedOV
		srvOpts.StripMonitorHeader = opts.StripMonitorHeader || anyMonitorTokens
		srvOpts.StripScannerHeader = opts.StripScannerHeader || anyScannerTokens
		srvOpts.sharedIntelWebhook = sharedIntelHook
		srvOpts.routerOwnedIPClassifiers = true
		if opts.EvaluatorForPolicy != nil {
			srvOpts.Evaluator = opts.EvaluatorForPolicy(pol)
		}
		if len(policies) > 1 {
			srvOpts.MultiPolicy = true
		}
		// Keep primary policy (index 0) on the default namespace so adding/removing secondary
		// policies during a rolling upgrade never invalidates live primary-policy Redis state
		// or session hashes; isolate every secondary policy under its own policy namespace.
		if i > 0 {
			srvOpts.PolicyNamespace = true
		}
		if i > 0 {
			srvOpts.sharedOverrides = servers[0].overrides
		}
		srv := NewServer(pol, logger, srvOpts)
		servers = append(servers, srv)
		for _, rawHost := range pol.Hosts {
			h := normalizeHost(rawHost)
			if h != "" {
				byHost[h] = srv
				hostPolicy[h] = pol.Name
			}
		}
		if ws := normalizeHost(pol.DecoyVHost.WildcardSuffix); ws != "" {
			wildcardSuffixes = append(wildcardSuffixes, wildcardVHostRoute{suffix: ws, srv: srv})
			hostPolicy["*."+ws] = pol.Name
		}
	}
	slices.SortFunc(wildcardSuffixes, func(a, b wildcardVHostRoute) int {
		if len(a.suffix) != len(b.suffix) {
			return cmp.Compare(len(b.suffix), len(a.suffix))
		}
		return cmp.Compare(a.suffix, b.suffix)
	})

	byPolicy := make(map[string]*Server, len(servers))
	nonDecoyHosts := make(map[string]struct{})
	for _, srv := range servers {
		byPolicy[srv.pol.Name] = srv
		if !srv.pol.DecoyVHost.Enabled {
			for _, h := range srv.pol.Hosts {
				if nh := normalizeHost(h); nh != "" {
					nonDecoyHosts[nh] = struct{}{}
				}
			}
		}
	}
	if len(nonDecoyHosts) > 0 {
		for _, srv := range servers {
			if srv.pol.DecoyVHost.Enabled {
				srv.reservedNonDecoyHosts = nonDecoyHosts
			}
		}
	}
	for _, srcSrv := range servers {
		if !srcSrv.pol.DecoyVHost.Enabled || !srcSrv.pol.DecoyVHost.CrossPolicyTaint {
			continue
		}
		var targets []*Server
		if len(srcSrv.pol.DecoyVHost.TaintTargets) > 0 {
			for _, tgtName := range srcSrv.pol.DecoyVHost.TaintTargets {
				if tgtSrv, ok := byPolicy[strings.TrimSpace(tgtName)]; ok && tgtSrv != srcSrv {
					targets = append(targets, tgtSrv)
				}
			}
		} else {
			for _, cand := range servers {
				if cand != srcSrv {
					targets = append(targets, cand)
				}
			}
		}
		if len(targets) > 0 {
			srcName := srcSrv.pol.Name
			taintTTL := srcSrv.pol.DecoyVHost.effectiveTaintTTL()
			for _, tgt := range targets {
				if tgt.redis.Enabled() && !tgt.saltAutoGenerated {
					tgt.canaryIPMirrorEnabled = true
				}
				// Pre-initialize the Prometheus series at 0 so increase(...[5m]) > 0 fires on the first pivot.
				if tgt.metrics != nil && tgt.metrics.crossPolicyTaints != nil {
					tgt.metrics.crossPolicyTaints.WithLabelValues(srcName)
				}
			}
			srcSrv.onCrossPolicyTaint = func(ip, reason string) {
				for _, tgt := range targets {
					tgt.AcceptExternalIPTaint(ip, srcName, reason, taintTTL)
				}
			}
			srcSrv.onCrossPolicyCredentialTaint = func(rawCred, reason string) {
				for _, tgt := range targets {
					tgt.AcceptExternalCredentialTaint(rawCred, srcName, reason, taintTTL)
				}
			}
		}
	}

	reg := sharedReg
	if reg == nil {
		reg = servers[0].metrics.registry
	}
	var hostFallbackMetric prometheus.Counter
	if len(policies) > 1 {
		hostFallbackMetric = prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_host_fallback_total",
			Help:        "Total Envoy ext_proc streams whose :authority/Host matched no configured policy and fell back to the default policy.",
			ConstLabels: prometheus.Labels{"default_policy": servers[0].pol.Name},
		})
		reg.MustRegister(hostFallbackMetric)
	}
	// Register router-owned IPClassifier Prometheus collectors once, strictly after all built-in
	// router metrics (including extproc_host_fallback_total) are registered.
	registeredCols := registerIPClassifierCollectors(reg, opts.IPClassifiers, logger)

	return &Router{
		defaultSrv:             servers[0],
		byHost:                 byHost,
		wildcardSuffixes:       wildcardSuffixes,
		hostPolicy:             hostPolicy,
		servers:                servers,
		registry:               reg,
		hostFallbackMetric:     hostFallbackMetric,
		fallbackLogLimiter:     rate.NewLimiter(rate.Every(10*time.Second), 3),
		sharedIntelWebhook:     sharedIntelHook,
		ipClassifiers:          slices.Clone(opts.IPClassifiers),
		registeredIPCollectors: registeredCols,
		logger:                 logger,
	}, nil
}

// matchHost resolves a normalized hostname against exact policy hosts first, then opt-in
// decoy_vhost wildcard_suffix domains.
func (r *Router) matchHost(normHost string) (*Server, bool) {
	if normHost == "" {
		return nil, false
	}
	if matched, ok := r.byHost[normHost]; ok {
		return matched, true
	}
	if len(r.wildcardSuffixes) == 0 || !isValidLiteralHostname(normHost) {
		return nil, false
	}
	for _, w := range r.wildcardSuffixes {
		if strings.HasSuffix(normHost, "."+w.suffix) {
			return w.srv, true
		}
	}
	return nil, false
}

// AllDecoyVHosts reports whether every loaded policy in the router has decoy_vhost.enabled: true
// (zero-upstream standalone honeynet mode).
func (r *Router) AllDecoyVHosts() bool {
	if r == nil || len(r.servers) == 0 {
		return false
	}
	for _, srv := range r.servers {
		if !srv.pol.DecoyVHost.Enabled {
			return false
		}
	}
	return true
}

// Process routes each Envoy ext_proc stream to the Server matching :authority / host,
// or falls back to the primary default Server. A standalone decoy_vhost policy requires an
// explicit Host match and rejects unmatched hosts locally with 421 Misdirected Request.
func (r *Router) Process(stream extprocv3.ExternalProcessor_ProcessServer) error {
	if len(r.servers) == 1 && !r.defaultSrv.pol.DecoyVHost.Enabled {
		return r.defaultSrv.Process(stream)
	}
	if len(r.byHost) == 0 {
		return r.defaultSrv.Process(stream)
	}

	firstReq, err := stream.Recv()
	if errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) || status.Code(err) == codes.Canceled {
		return nil
	}
	if err != nil {
		return fmt.Errorf("recv ext_proc stream: %w", err)
	}

	target := r.defaultSrv
	matchedHost := false
	var host string
	if reqHdrs := firstReq.GetRequestHeaders(); reqHdrs != nil {
		host = extractHostFromHeaderMap(reqHdrs.GetHeaders())
		if matched, ok := r.matchHost(host); ok {
			target = matched
			matchedHost = true
		}
	}
	if !matchedHost {
		if len(r.servers) == 1 && r.defaultSrv.pol.DecoyVHost.Enabled {
			return stream.Send(r.defaultSrv.immediateResponse(
				421,
				"text/plain; charset=utf-8",
				[]byte("misdirected request: host not configured for decoy vhost\n"),
				map[string]string{"cache-control": "no-store"},
				nil,
			))
		}
		n := r.hostFallbacks.Add(1)
		if r.hostFallbackMetric != nil {
			r.hostFallbackMetric.Inc()
		}
		if r.fallbackLogLimiter.Allow() {
			r.logger.Warn(
				"ext_proc host did not match any configured policy; falling back to default policy",
				"http.host", sanitizeLogValue(host, 128),
				"default_policy", r.defaultSrv.pol.Name,
				"total_fallbacks", n,
			)
		}
	}
	return target.processStream(stream, firstReq)
}

// MetricsHandler exposes unified Prometheus /metrics across all loaded policies.
func (r *Router) MetricsHandler() http.Handler {
	return promhttp.HandlerFor(r.registry, promhttp.HandlerOpts{})
}

// PrometheusMetrics renders the unified Prometheus text exposition across all loaded policies.
func (r *Router) PrometheusMetrics() string {
	mfs, err := r.registry.Gather()
	if err != nil {
		r.logger.Warn("gather prometheus metrics failed", "err", err)
		return ""
	}
	var buf bytes.Buffer
	enc := expfmt.NewEncoder(&buf, expfmt.NewFormat(expfmt.TypeTextPlain))
	for _, mf := range mfs {
		if err := enc.Encode(mf); err != nil {
			r.logger.Warn("encode prometheus metric family failed", "family", mf.GetName(), "err", err)
		}
	}
	return buf.String()
}

// StatsSnapshot returns the primary policy's snapshot in single-policy mode, or an aggregated
// per-policy map when multiple policies are active.
func (r *Router) StatsSnapshot() map[string]any {
	if len(r.servers) == 1 {
		return r.defaultSrv.StatsSnapshot()
	}
	perPolicy := make(map[string]any, len(r.servers))
	for _, srv := range r.servers {
		perPolicy[srv.pol.Name] = srv.StatsSnapshot()
	}
	return map[string]any{
		"default_policy": r.defaultSrv.pol.Name,
		"mode":           string(r.defaultSrv.currentMode()),
		"redis_enabled":  r.RedisEnabled(),
		"host_routes":    r.HostRoutes(),
		"host_fallbacks": r.hostFallbacks.Load(),
		"policies":       perPolicy,
	}
}

// RedisEnabled reports whether any configured policy server has an active Redis/Valkey mirror.
func (r *Router) RedisEnabled() bool {
	for _, srv := range r.servers {
		if srv.RedisEnabled() {
			return true
		}
	}
	return false
}

// PolicyNames returns the loaded policy names in registration order.
func (r *Router) PolicyNames() []string {
	out := make([]string, len(r.servers))
	for i, srv := range r.servers {
		out[i] = srv.pol.Name
	}
	return out
}

// ValidateForwardAuthCompatibility verifies that every loaded policy can be safely enforced
// in headers-only ForwardAuth mode (which never receives request bodies or upstream responses
// and cannot return 200 OK Set-Cookie responses without allowing the request upstream).
func (r *Router) ValidateForwardAuthCompatibility() error {
	for _, srv := range r.servers {
		if srv.pol.Session.CDNFormProof.Enabled {
			return fmt.Errorf("policy %q enables session.cdn_form_proof, which requires returning 200 OK with Set-Cookie and is incompatible with forward-auth (use chicane serve or chicane proxy)", srv.pol.Name)
		}
		if len(srv.pol.Routing.ProtectedWrites) > 0 {
			return fmt.Errorf("policy %q declares routing.protected_writes, which require request-body and upstream-response inspection unavailable in forward-auth mode (use chicane serve or chicane proxy)", srv.pol.Name)
		}
		if len(srv.pol.Routing.FormRenderRoutes) > 0 || len(srv.pol.Routing.FormRenderPrefixes) > 0 {
			return fmt.Errorf("policy %q declares routing.form_render_routes/form_render_prefixes, which require upstream response inspection unavailable in forward-auth mode (use chicane serve or chicane proxy)", srv.pol.Name)
		}
		if srv.pol.EntityGraph.Enabled {
			return fmt.Errorf("policy %q enables entity_graph, which requires upstream 2xx response confirmation and optional request-body extraction unavailable in forward-auth mode (use chicane serve or chicane proxy)", srv.pol.Name)
		}
		if srv.celStage != nil && srv.celStage.usesFormRendered {
			return fmt.Errorf("policy %q has CEL rules referencing form_rendered, which requires upstream response inspection unavailable in forward-auth mode (use chicane serve or chicane proxy)", srv.pol.Name)
		}
		if len(srv.nearMissGateByPath) > 0 {
			return fmt.Errorf("policy %q declares near_miss_gate decoys, which require request-body inspection unavailable in forward-auth mode (use chicane serve or chicane proxy)", srv.pol.Name)
		}
		if len(srv.syntheticAuthByPath) > 0 {
			return fmt.Errorf("policy %q declares synthetic_auth_trap decoys, which require request-body inspection unavailable in forward-auth mode (use chicane serve or chicane proxy)", srv.pol.Name)
		}
		if len(srv.syntheticGraphQLByPath) > 0 {
			return fmt.Errorf("policy %q declares synthetic_graphql_trap decoys, which require request-body inspection unavailable in forward-auth mode (use chicane serve or chicane proxy)", srv.pol.Name)
		}
		if len(srv.syntheticMCPByPath) > 0 {
			return fmt.Errorf("policy %q declares synthetic_mcp_trap decoys, which require request-body inspection unavailable in forward-auth mode (use chicane serve or chicane proxy)", srv.pol.Name)
		}
		if len(srv.syntheticCloudByPath) > 0 {
			return fmt.Errorf("policy %q declares synthetic_cloud_trap decoys, which require request-body inspection unavailable in forward-auth mode (use chicane serve or chicane proxy)", srv.pol.Name)
		}
		if len(srv.syntheticRegistries) > 0 {
			return fmt.Errorf("policy %q declares synthetic_registry_trap decoys, which require serving multi-hop error and archive bodies unavailable in forward-auth mode (use chicane serve or chicane proxy)", srv.pol.Name)
		}
		if len(srv.syntheticLLMs) > 0 {
			return fmt.Errorf("policy %q declares synthetic_llm_trap decoys, which require request-body inspection unavailable in forward-auth mode (use chicane serve or chicane proxy)", srv.pol.Name)
		}
		if len(srv.intentProbeByPath) > 0 || len(srv.intentProbeCallbackByPath) > 0 {
			return fmt.Errorf("policy %q declares intent_probe decoys, which require returning 200 OK bait and disruption bodies unavailable in forward-auth mode (use chicane serve or chicane proxy)", srv.pol.Name)
		}
		for _, d := range srv.pol.Decoys {
			if d.ObserveOnly != nil && *d.ObserveOnly {
				return fmt.Errorf("policy %q declares observe_only decoy %q, which requires serving error-body responses unavailable in forward-auth mode (use chicane serve or chicane proxy)", srv.pol.Name, d.ID)
			}
		}
		if srv.pol.DecoyVHost.Enabled {
			return fmt.Errorf("policy %q enables decoy_vhost zero-upstream serving, which is incompatible with forward-auth mode (use chicane serve or chicane proxy)", srv.pol.Name)
		}
		if srv.pol.PhantomOrigin.Enabled {
			return fmt.Errorf("policy %q enables phantom_origin same-host cutoff serving, which is incompatible with forward-auth mode (use chicane serve or chicane proxy)", srv.pol.Name)
		}
		if srv.originVerifyHeader != "" {
			return fmt.Errorf("policy %q configures session.cloudfront_origin_verify_header (%q), which requires stripping the secret header before forwarding upstream (unavailable in forward-auth mode; use chicane serve or chicane proxy)", srv.pol.Name, srv.originVerifyHeader)
		}
		if len(srv.monitorTokenSecrets) > 0 || srv.stripMonitorHeader {
			return fmt.Errorf("policy %q configures EXTPROC_MONITOR_TOKENS / EXTPROC_MONITOR_POLICY_TOKENS (%q), which requires stripping the secret header before forwarding upstream (unavailable in forward-auth mode; use chicane serve or chicane proxy)", srv.pol.Name, MonitorTokenHeader)
		}
		if len(srv.scannerTokenSecrets) > 0 || srv.stripScannerHeader || srv.pol.ScannerAllowlist.AllowTokenHeader {
			return fmt.Errorf("policy %q configures scanner_allowlist token authentication (%q), which requires stripping the secret header before forwarding upstream (unavailable in forward-auth mode; use CIDR-only scanner_allowlist or chicane serve / chicane proxy)", srv.pol.Name, ScannerTokenHeader)
		}
		if len(srv.breadcrumbs) > 0 {
			return fmt.Errorf("policy %q configures response_breadcrumbs, which require upstream response inspection unavailable in forward-auth mode (use chicane serve or chicane proxy)", srv.pol.Name)
		}
		if srv.celStage != nil && (len(srv.celStage.bodyRules) > 0 || srv.celStage.hasBodySignals) {
			return fmt.Errorf("policy %q declares CEL rules referencing body_fields or body-derived signals (synthetic_form_email), which require request-body inspection unavailable in forward-auth mode (use chicane serve or chicane proxy)", srv.pol.Name)
		}
	}
	return nil
}

// ValidateExtProcServeCompatibility ensures static monitor tokens cannot be enabled on Envoy
// ext_proc routes unless the operator confirms gateway-level header stripping (e.g. HTTPRoute
// RequestHeaderModifier.remove: ["x-chicane-monitor-token"] or EnvoyExtensionPolicy failOpen: false)
// so an ext_proc timeout under failOpen: true never forwards the reusable monitor secret upstream.
func (r *Router) ValidateExtProcServeCompatibility(monitorGatewayStrip bool) error {
	for _, srv := range r.servers {
		if (len(srv.monitorTokenSecrets) > 0 || srv.stripMonitorHeader) && !monitorGatewayStrip {
			return fmt.Errorf("policy %q configures monitor header %q in chicane serve mode without EXTPROC_MONITOR_GATEWAY_STRIP=true: configure HTTPRoute RequestHeaderModifier.remove: [%q] (or EnvoyExtensionPolicy failOpen: false) so fail-open timeouts never leak the token upstream", srv.pol.Name, MonitorTokenHeader, MonitorTokenHeader)
		}
	}
	return nil
}

// ValidateScannerServeCompatibility ensures static scanner allowlist tokens cannot be enabled on
// Envoy ext_proc routes unless the operator separately confirms gateway-level removal of
// x-chicane-scanner-token (EXTPROC_SCANNER_GATEWAY_STRIP=true).
func (r *Router) ValidateScannerServeCompatibility(scannerGatewayStrip bool) error {
	for _, srv := range r.servers {
		if (len(srv.scannerTokenSecrets) > 0 || srv.stripScannerHeader || srv.pol.ScannerAllowlist.AllowTokenHeader) && !scannerGatewayStrip {
			return fmt.Errorf("policy %q configures scanner allowlist header %q in chicane serve mode without EXTPROC_SCANNER_GATEWAY_STRIP=true: configure HTTPRoute RequestHeaderModifier.remove: [%q] (or EnvoyExtensionPolicy failOpen: false) so fail-open timeouts never leak the token upstream", srv.pol.Name, ScannerTokenHeader, ScannerTokenHeader)
		}
	}
	return nil
}

// HTMLBreadcrumbPolicies returns the names of loaded policies that configure HTML body breadcrumbs
// (html_head_link or html_comment), allowing Envoy ext_proc serve mode to log a startup notice.
func (r *Router) HTMLBreadcrumbPolicies() []string {
	var out []string
	for _, srv := range r.servers {
		if srv.hasHTMLBreadcrumbs {
			out = append(out, srv.pol.Name)
		}
	}
	return out
}

// HostRoutes returns a copy of normalized hostname -> policy name mappings.
func (r *Router) HostRoutes() map[string]string {
	return maps.Clone(r.hostPolicy)
}

// Close shuts down every managed Server cleanly.
func (r *Router) Close() error {
	// 1. Drain accepted/coalesced intel writes while the shared webhook pusher and Redis remain open
	//    so cross-replica promotions triggered during drain can still enqueue webhooks.
	for _, srv := range r.servers {
		if srv.attackerIntel != nil {
			srv.attackerIntel.DrainWrites()
		}
	}
	// 2. Drain the shared webhook pusher while Server Redis mirrors remain open for lease confirms/releases.
	if r.sharedIntelWebhook != nil {
		r.sharedIntelWebhook.Close()
	}
	// 3. Close every managed Server (including mirror contexts and Redis connections).
	var errs []error
	for _, srv := range r.servers {
		if err := srv.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if r.registry != nil {
		for _, col := range r.registeredIPCollectors {
			r.registry.Unregister(col)
		}
		r.registeredIPCollectors = nil
	}
	for _, cls := range r.ipClassifiers {
		if closer, ok := cls.(io.Closer); ok {
			if err := closer.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

func extractHostFromHeaderMap(hm *corev3.HeaderMap) string {
	if hm == nil {
		return ""
	}
	var hostFallback string
	for _, h := range hm.GetHeaders() {
		k := h.GetKey()
		if !strings.EqualFold(k, ":authority") && !strings.EqualFold(k, "host") {
			continue
		}
		val := h.GetValue()
		if val == "" && len(h.GetRawValue()) > 0 {
			val = string(h.GetRawValue())
		}
		if strings.EqualFold(k, ":authority") {
			if norm := normalizeHost(val); norm != "" {
				return norm
			}
		} else if hostFallback == "" {
			hostFallback = normalizeHost(val)
		}
	}
	return hostFallback
}

// normalizeHost canonicalizes an HTTP :authority or Host header to a lowercase bare hostname
// with optional :port and trailing FQDN dot stripped.
func normalizeHost(raw string) string {
	h := strings.TrimSpace(raw)
	if h == "" {
		return ""
	}
	if strings.ContainsRune(h, ':') {
		if splitHost, _, err := net.SplitHostPort(h); err == nil {
			h = splitHost
		} else {
			h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
		}
	}
	h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	return h
}

// isValidLiteralHostname validates that a configured policy host is an exact RFC 1123 DNS hostname
// without wildcards, scheme, port, path, or whitespace (since Router performs exact byHost lookup).
func isValidLiteralHostname(raw string) bool {
	if raw == "" || strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, "/*?: \t\r\n") {
		return false
	}
	h := strings.TrimSuffix(strings.ToLower(raw), ".")
	if h == "" || len(h) > 253 {
		return false
	}
	for label := range strings.SplitSeq(h, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}
