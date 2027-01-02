package processor

import (
	"cmp"
	"net/http"
	"slices"
	"sync/atomic"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

const (
	storageEventsMetricHelp = "Cumulative storage, Valkey mirror, pool, eviction, corrupt-read, and webhook delivery events labeled by subsystem and kind."
	stateEntriesMetricHelp  = "Current resident entries across local caches, stores, and pools labeled by store."
)

type actionKey struct {
	source  string
	outcome string
}

type stateGaugeSource struct {
	store string
	fn    func() float64
}

type storageCounterSource struct {
	subsystem string
	kind      string
	fn        func() float64
}

type promMetricsConfig struct {
	policyName               string
	mode                     Mode
	sharedReg                *prometheus.Registry
	mirror                   *RedisMirror
	originVerifyConfiguredFn func() float64
	watchOnlyFn              func() float64
	stateGauges              []stateGaugeSource
	storageCounters          []storageCounterSource
}

var (
	knownBypassKinds = []string{
		"kya",
		"monitor",
		"scanner_allowlist",
	}
	knownDispositions = []string{
		"origin_pass",
		"contained_shadow",
		"contained_phantom",
		"contained_decoy",
		"contained_block",
		"contained_reject",
	}
	knownSignals = []string{
		"tls_name_mismatch",
		"handmade_mozilla_ua",
		"tool_read_scripts",
		"spa_path_sweep",
		"refused_post_burst",
		"repeated_post_burst",
		"scripted_site_walk",
		"response_size_spike",
		"write_readback",
		"spec_then_api",
		"multi_tool_ua_burst",
		"tls_many_uas",
		"page_reader_plus_attack",
		"link_followed_no_referer",
		"corrected_retry",
		"credential_new_ip",
		"object_enumeration",
		"upload_probe",
		"ssrf_probe",
		"mcp_invalid_params",
		"header_anomaly",
		"several_signs",
		"swarm_breadth",
		"attack_wave",
		"error_exploration",
		"ip_intel_known_swarm",
		"ip_intel_ai_provider",
		"ip_intel_proxy",
		"ip_intel_custom",
		"ip_intel_spoofed_ai_ua",
		"attacker_intel_medium",
		"attacker_intel_high",
		"shibboleth_disclosure",
		"two_hop_error_leak",
		"jwt_forgery",
		"watermark_collision",
		"oversized_body",
		urlTooLong,
		"origin_verify_failure",
	}
	knownDeceptionKinds = []string{
		"breadcrumb_header",
		"breadcrumb_html",
		"canary_intercept",
		"canary_replay",
		"labyrinth_404",
		"token_waster",
		"shadow_response",
		"shadow_write",
		"near_miss_gate",
		"crypto_puzzle",
		"synthetic_auth",
		"synthetic_graphql",
		"synthetic_mcp",
		"synthetic_cloud",
		"synthetic_registry",
		"intent_probe_bait",
		"intent_probe_disclosure",
		"shibboleth_tripwire",
		"decoy_vhost",
		"phantom_origin",
		"cognitive_probe_issued",
		"cognitive_probe_confirmed",
		"delay_shed",
	}
	knownActions = []actionKey{
		{source: "cel", outcome: string(CELActionAllow)},
		{source: "cel", outcome: string(CELActionObserve)},
		{source: "cel", outcome: string(CELActionShadow)},
		{source: "cel", outcome: string(CELActionLabyrinth)},
		{source: "cel", outcome: string(CELActionDecoy)},
		{source: "decision_bus", outcome: "enforced"},
		{source: "ja4_campaign", outcome: "escalated"},
		{source: "ja4_campaign", outcome: "regular_exempt"},
		{source: "ja4_campaign", outcome: "skipped_warmup_incomplete"},
		{source: "ja4_campaign", outcome: "skipped_too_common"},
		{source: "ja4_campaign", outcome: "skipped_hourly_cap"},
		{source: "entity_graph", outcome: "hold"},
		{source: "entity_graph", outcome: "eval_error"},
		{source: "entity_graph", outcome: "missing_account"},
		{source: "patient_zero", outcome: "voided"},
		{source: "block", outcome: "enforced"},
		{source: "route_shield", outcome: "enforced"},
		{source: "route_shield", outcome: "observed"},
	}
	knownAsyncEvalEvents = []string{
		"enforced",
		"advisory",
		"benign",
		"acknowledged",
		"error",
		"confirmation",
		"retry",
		"fallback",
		"rate_limited",
		"circuit_open",
		"queued",
		"queue_full",
	}
	knownIntelWebhookResults = []string{
		"sent",
		"dropped",
		"deduped",
		"contended",
	}
)

type storageEventsCollector struct {
	desc          *prometheus.Desc
	mirror        *RedisMirror
	sources       []storageCounterSource
	webhookCounts map[string]*atomic.Uint64
}

func (c *storageEventsCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.desc
}

func (c *storageEventsCollector) Collect(ch chan<- prometheus.Metric) {
	c.mirror.collectStorageMetrics(c.desc, ch)
	for _, src := range c.sources {
		if src.fn == nil {
			continue
		}
		ch <- prometheus.MustNewConstMetric(c.desc, prometheus.CounterValue, src.fn(), src.subsystem, src.kind)
	}
	for _, res := range knownIntelWebhookResults {
		if ctr, ok := c.webhookCounts[res]; ok {
			ch <- prometheus.MustNewConstMetric(c.desc, prometheus.CounterValue, float64(ctr.Load()), "intel_webhook", res)
		}
	}
}

type stateEntriesCollector struct {
	desc    *prometheus.Desc
	mirror  *RedisMirror
	sources []stateGaugeSource
}

func (c *stateEntriesCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.desc
}

func (c *stateEntriesCollector) Collect(ch chan<- prometheus.Metric) {
	for _, src := range c.sources {
		if src.fn == nil {
			continue
		}
		ch <- prometheus.MustNewConstMetric(c.desc, prometheus.GaugeValue, src.fn(), src.store)
	}
	if c.mirror != nil {
		c.mirror.collectStateMetrics(c.desc, ch)
	}
}

type promMetrics struct {
	registry                      *prometheus.Registry
	requestsTotal                 prometheus.Counter
	requestDispositionsTotal      *prometheus.CounterVec
	dispositionCounters           map[string]prometheus.Counter
	originMutationsPreventedTotal *prometheus.CounterVec
	requestDuration               *prometheus.HistogramVec
	durHeaders                    prometheus.Observer
	durBody                       prometheus.Observer
	durResponse                   prometheus.Observer
	actorClassTotal               *prometheus.CounterVec
	actorHuman                    prometheus.Counter
	actorClassicScript            prometheus.Counter
	actorAIAgent                  prometheus.Counter
	actorUnknown                  prometheus.Counter
	bypassesTotal                 *prometheus.CounterVec
	bypassCounters                map[string]prometheus.Counter
	cdnFormProofsTotal            *prometheus.CounterVec
	cdnFormProofMinted            prometheus.Counter
	signalsTotal                  *prometheus.CounterVec
	signalCounters                map[string]prometheus.Counter
	deceptionsTotal               *prometheus.CounterVec
	deceptionCounters             map[string]prometheus.Counter
	estimatedTokensBurn           prometheus.Counter
	actionsTotal                  *prometheus.CounterVec
	actionCounters                map[actionKey]prometheus.Counter
	crossPolicyTaints             *prometheus.CounterVec
	asyncEvalEventsTotal          *prometheus.CounterVec
	asyncEvalCounters             map[string]prometheus.Counter
	asyncEvalDuration             prometheus.Histogram
	canaryArmed                   *prometheus.GaugeVec
	originVerifyConfigured        prometheus.GaugeFunc
	watchOnly                     prometheus.GaugeFunc
	intelWebhookCounts            map[string]*atomic.Uint64
}

func newPromMetrics(cfg promMetricsConfig) *promMetrics {
	reg := cfg.sharedReg
	if reg == nil {
		reg = prometheus.NewRegistry()
		reg.MustRegister(
			collectors.NewGoCollector(),
			collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		)
	}

	policyName := cmp.Or(cfg.policyName, "default")
	policyLabels := prometheus.Labels{"policy": policyName}

	originVerifyFn := cfg.originVerifyConfiguredFn
	if originVerifyFn == nil {
		originVerifyFn = func() float64 { return 0 }
	}
	watchOnlyFn := cfg.watchOnlyFn
	if watchOnlyFn == nil {
		watchOnlyFn = func() float64 { return 0 }
	}

	webhookCounts := make(map[string]*atomic.Uint64, len(knownIntelWebhookResults))
	for _, res := range knownIntelWebhookResults {
		webhookCounts[res] = &atomic.Uint64{}
	}

	m := &promMetrics{
		registry: reg,
		requestsTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_requests_total",
			Help:        "Total Envoy ext_proc gRPC streams or HTTP requests processed.",
			ConstLabels: prometheus.Labels{"policy": policyName, "mode": string(cfg.mode)},
		}),
		requestDispositionsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name:        "extproc_request_dispositions_total",
			Help:        "Processor request dispositions labeled by disposition (origin_pass vs contained_shadow, contained_phantom, contained_decoy, contained_block, contained_reject) for measuring legitimate pass-through ratio under active attack.",
			ConstLabels: policyLabels,
		}, []string{"disposition"}),
		originMutationsPreventedTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name:        "extproc_origin_mutations_prevented_total",
			Help:        "Protected origin write mutations intercepted by ext_proc before forwarding upstream, labeled by configured protected route template.",
			ConstLabels: policyLabels,
		}, []string{"route"}),
		requestDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:        "extproc_request_duration_seconds",
			Help:        "Latency distribution of ext_proc phases (budget: 50ms).",
			ConstLabels: policyLabels,
			Buckets:     []float64{0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05},
		}, []string{"phase"}),
		actorClassTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name:        "extproc_actor_class_total",
			Help:        "Requests attributed by behavioral actor class.",
			ConstLabels: policyLabels,
		}, []string{"class"}),
		bypassesTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name:        "extproc_bypasses_total",
			Help:        "Requests verified to bypass active deception and tainting, labeled by bypass kind.",
			ConstLabels: policyLabels,
		}, []string{"kind"}),
		cdnFormProofsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name:        "extproc_cdn_form_proofs_total",
			Help:        "CDN form proof lifecycle events labeled by stage (minted, checked, verified), method, and route template.",
			ConstLabels: policyLabels,
		}, []string{"stage", "method", "route"}),
		signalsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name:        "extproc_signals_total",
			Help:        "Detection, behavioral anomaly, swarm, attack-wave, IP intelligence, and integrity signals labeled by signal.",
			ConstLabels: policyLabels,
		}, []string{"signal"}),
		deceptionsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name:        "extproc_deceptions_total",
			Help:        "Active deception, canary, breadcrumb, labyrinth, shadow, synthetic trap, and probe responses labeled by kind.",
			ConstLabels: policyLabels,
		}, []string{"kind"}),
		estimatedTokensBurn: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_estimated_attacker_tokens_burned_total",
			Help:        "Estimated cumulative attacker LLM context tokens drained in labyrinth.",
			ConstLabels: policyLabels,
		}),
		actionsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name:        "extproc_actions_total",
			Help:        "Policy and containment outcomes labeled by source (cel, decision_bus, ja4_campaign, entity_graph, patient_zero) and outcome.",
			ConstLabels: policyLabels,
		}, []string{"source", "outcome"}),
		crossPolicyTaints: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name:        "extproc_cross_policy_taint_total",
			Help:        "Total enforced cross-policy IP taints accepted from sibling decoy_vhost policies.",
			ConstLabels: policyLabels,
		}, []string{"source_policy"}),
		asyncEvalEventsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name:        "extproc_async_eval_events_total",
			Help:        "Tier-2 async evaluator admission, outcomes, and resilience events labeled by event.",
			ConstLabels: policyLabels,
		}, []string{"event"}),
		asyncEvalDuration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:        "extproc_async_eval_duration_seconds",
			Help:        "Latency distribution of off-hot-path async evaluator provider calls.",
			ConstLabels: policyLabels,
			Buckets:     []float64{0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 15},
		}),
		canaryArmed: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name:        "extproc_canary_armed",
			Help:        "Live arming state of each configured decoy/canary (1 = armed, 0 = degraded).",
			ConstLabels: policyLabels,
		}, []string{"decoy_id", "decoy_type"}),
		originVerifyConfigured: prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name:        "extproc_origin_verify_configured",
			Help:        "1 when EXTPROC_ORIGIN_VERIFY_SECRET is loaded for this policy, 0 otherwise.",
			ConstLabels: policyLabels,
		}, originVerifyFn),
		watchOnly: prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name:        "extproc_watch_only",
			Help:        "1 while an operator has stopped trapping for this policy from the dashboard, 0 otherwise.",
			ConstLabels: policyLabels,
		}, watchOnlyFn),
		intelWebhookCounts: webhookCounts,
	}

	// Pre-bind known label series once at startup so hot-path recording avoids WithLabelValues
	// map/mutex lookups and PromQL increase() queries never miss the first 0->1 transition.
	m.durHeaders = m.requestDuration.WithLabelValues("request_headers")
	m.durBody = m.requestDuration.WithLabelValues("request_body")
	m.durResponse = m.requestDuration.WithLabelValues("response_headers")

	m.actorHuman = m.actorClassTotal.WithLabelValues(string(ActorHuman))
	m.actorClassicScript = m.actorClassTotal.WithLabelValues(string(ActorClassicScript))
	m.actorAIAgent = m.actorClassTotal.WithLabelValues(string(ActorAIAgent))
	m.actorUnknown = m.actorClassTotal.WithLabelValues(string(ActorUnknown))

	m.bypassCounters = make(map[string]prometheus.Counter, len(knownBypassKinds))
	for _, kind := range knownBypassKinds {
		m.bypassCounters[kind] = m.bypassesTotal.WithLabelValues(kind)
	}

	m.dispositionCounters = make(map[string]prometheus.Counter, len(knownDispositions))
	for _, disp := range knownDispositions {
		m.dispositionCounters[disp] = m.requestDispositionsTotal.WithLabelValues(disp)
	}

	m.cdnFormProofMinted = m.cdnFormProofsTotal.WithLabelValues("minted", "", "")

	m.signalCounters = make(map[string]prometheus.Counter, len(knownSignals))
	for _, sig := range knownSignals {
		m.signalCounters[sig] = m.signalsTotal.WithLabelValues(sig)
	}

	m.deceptionCounters = make(map[string]prometheus.Counter, len(knownDeceptionKinds))
	for _, kind := range knownDeceptionKinds {
		m.deceptionCounters[kind] = m.deceptionsTotal.WithLabelValues(kind)
	}

	m.actionCounters = make(map[actionKey]prometheus.Counter, len(knownActions))
	for _, key := range knownActions {
		m.actionCounters[key] = m.actionsTotal.WithLabelValues(key.source, key.outcome)
	}

	m.asyncEvalCounters = make(map[string]prometheus.Counter, len(knownAsyncEvalEvents))
	for _, ev := range knownAsyncEvalEvents {
		m.asyncEvalCounters[ev] = m.asyncEvalEventsTotal.WithLabelValues(ev)
	}

	storageSources := slices.Clone(cfg.storageCounters)
	stateSources := slices.Clone(cfg.stateGauges)

	storageCol := &storageEventsCollector{
		desc: prometheus.NewDesc(
			"extproc_storage_events_total",
			storageEventsMetricHelp,
			[]string{"subsystem", "kind"},
			policyLabels,
		),
		mirror:        cfg.mirror,
		sources:       storageSources,
		webhookCounts: webhookCounts,
	}
	stateCol := &stateEntriesCollector{
		desc: prometheus.NewDesc(
			"extproc_state_entries",
			stateEntriesMetricHelp,
			[]string{"store"},
			policyLabels,
		),
		mirror:  cfg.mirror,
		sources: stateSources,
	}

	reg.MustRegister(
		m.requestsTotal,
		m.requestDispositionsTotal,
		m.originMutationsPreventedTotal,
		m.requestDuration,
		m.actorClassTotal,
		m.bypassesTotal,
		m.cdnFormProofsTotal,
		m.signalsTotal,
		m.deceptionsTotal,
		m.estimatedTokensBurn,
		m.actionsTotal,
		m.crossPolicyTaints,
		m.asyncEvalEventsTotal,
		m.asyncEvalDuration,
		m.canaryArmed,
		m.originVerifyConfigured,
		m.watchOnly,
		storageCol,
		stateCol,
	)
	if cfg.mirror != nil && cfg.mirror.Enabled() && cfg.mirror.metrics.duration != nil {
		prometheus.WrapRegistererWith(policyLabels, reg).MustRegister(cfg.mirror.metrics.duration)
	}
	return m
}

func (m *promMetrics) registerAsyncEvalPending(policy string, pending func() float64) {
	m.registry.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name:        "extproc_async_eval_pending",
		Help:        "Current accepted Tier-2 async evaluations queued or executing.",
		ConstLabels: prometheus.Labels{"policy": cmp.Or(policy, "default")},
	}, pending))
}

func (m *promMetrics) incBypass(kind string) {
	if m == nil || kind == "" {
		return
	}
	if ctr, ok := m.bypassCounters[kind]; ok {
		ctr.Inc()
		return
	}
	m.bypassesTotal.WithLabelValues(kind).Inc()
}

func (m *promMetrics) incDisposition(disposition string) {
	if m == nil || disposition == "" {
		return
	}
	if ctr, ok := m.dispositionCounters[disposition]; ok {
		ctr.Inc()
		return
	}
	m.requestDispositionsTotal.WithLabelValues(disposition).Inc()
}

func (m *promMetrics) initOriginMutationPreventedRoute(route string) {
	if m == nil || route == "" {
		return
	}
	m.originMutationsPreventedTotal.WithLabelValues(route).Add(0)
}

func (m *promMetrics) incOriginMutationPrevented(route string) {
	if m == nil || route == "" {
		return
	}
	m.originMutationsPreventedTotal.WithLabelValues(route).Inc()
}

func (m *promMetrics) incSignal(signal string) {
	if m == nil || signal == "" {
		return
	}
	if ctr, ok := m.signalCounters[signal]; ok {
		ctr.Inc()
		return
	}
	m.signalsTotal.WithLabelValues(signal).Inc()
}

func (m *promMetrics) incDeception(kind string) {
	if m == nil || kind == "" {
		return
	}
	if ctr, ok := m.deceptionCounters[kind]; ok {
		ctr.Inc()
		return
	}
	m.deceptionsTotal.WithLabelValues(kind).Inc()
}

func (m *promMetrics) incAction(source, outcome string) {
	if m == nil || source == "" || outcome == "" {
		return
	}
	if ctr, ok := m.actionCounters[actionKey{source: source, outcome: outcome}]; ok {
		ctr.Inc()
		return
	}
	m.actionsTotal.WithLabelValues(source, outcome).Inc()
}

func (m *promMetrics) addAction(source, outcome string, n float64) {
	if m == nil || source == "" || outcome == "" || n <= 0 {
		return
	}
	if ctr, ok := m.actionCounters[actionKey{source: source, outcome: outcome}]; ok {
		ctr.Add(n)
		return
	}
	m.actionsTotal.WithLabelValues(source, outcome).Add(n)
}

func (m *promMetrics) incAsyncEvalEvent(event string) {
	if m == nil || event == "" {
		return
	}
	if ctr, ok := m.asyncEvalCounters[event]; ok {
		ctr.Inc()
		return
	}
	m.asyncEvalEventsTotal.WithLabelValues(event).Inc()
}

func (m *promMetrics) addAsyncEvalEvent(event string, n float64) {
	if m == nil || event == "" || n <= 0 {
		return
	}
	if ctr, ok := m.asyncEvalCounters[event]; ok {
		ctr.Add(n)
		return
	}
	m.asyncEvalEventsTotal.WithLabelValues(event).Add(n)
}

func (m *promMetrics) incIntelWebhook(result string) {
	if m == nil {
		return
	}
	if ctr, ok := m.intelWebhookCounts[result]; ok {
		ctr.Add(1)
		return
	}
	if ctr, ok := m.intelWebhookCounts["dropped"]; ok {
		ctr.Add(1)
	}
}

func (m *promMetrics) initCDNFormProofRoute(method, route string) {
	if m == nil {
		return
	}
	m.cdnFormProofsTotal.WithLabelValues("checked", method, route).Add(0)
	m.cdnFormProofsTotal.WithLabelValues("verified", method, route).Add(0)
}

func (m *promMetrics) incCDNFormProofChecked(method, route string) {
	if m == nil {
		return
	}
	m.cdnFormProofsTotal.WithLabelValues("checked", method, route).Inc()
	// Materialize matching verified series at 0 so verified/checked reports 0% instead of empty data.
	m.cdnFormProofsTotal.WithLabelValues("verified", method, route).Add(0)
}

func (m *promMetrics) incCDNFormProofVerified(method, route string) {
	if m == nil {
		return
	}
	m.cdnFormProofsTotal.WithLabelValues("verified", method, route).Inc()
}

func (m *promMetrics) handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}
