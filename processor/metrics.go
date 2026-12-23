package processor

import (
	"maps"
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type promMetrics struct {
	registry                     *prometheus.Registry
	requestsTotal                prometheus.Counter
	actorClassTotal              *prometheus.CounterVec
	kyaVerifiedTotal             prometheus.Counter
	monitorVerifiedTotal         prometheus.Counter
	scannerAllowlistBypasses     prometheus.Counter
	breadcrumbsInjected          *prometheus.CounterVec
	breadcrumbsHeader            prometheus.Counter
	breadcrumbsHTML              prometheus.Counter
	canaryIntercepts             prometheus.Counter
	canaryTokenReplays           prometheus.Counter
	swarmBreadthAlerts           prometheus.Counter
	attackWaveAlerts             prometheus.Counter
	errorExplorationAlerts       prometheus.Counter
	labyrinth404Decoys           prometheus.Counter
	nearMissGateSteps            prometheus.Counter
	syntheticAuthTokensMinted    prometheus.Counter
	syntheticGraphQLQueries      prometheus.Counter
	syntheticMCPCalls            prometheus.Counter
	syntheticCloudCalls          prometheus.Counter
	intentProbeBaits             prometheus.Counter
	intentProbeDisclosures       prometheus.Counter
	decoyVHostHits               prometheus.Counter
	crossPolicyTaints            *prometheus.CounterVec
	attackerIntelSightings       *prometheus.CounterVec
	attackerIntelMedium          prometheus.Counter
	attackerIntelHigh            prometheus.Counter
	attackerIntelEntries         prometheus.GaugeFunc
	intelMirrorDrops             prometheus.CounterFunc
	intelValkeyCorruptReads      prometheus.CounterFunc
	intelWebhookDeliveries       *prometheus.CounterVec
	intelWebhookSent             prometheus.Counter
	intelWebhookDropped          prometheus.Counter
	intelWebhookDeduped          prometheus.Counter
	intelWebhookContended        prometheus.Counter
	canaryArmed                  *prometheus.GaugeVec
	deceptionDelayShed           prometheus.Counter
	shibbolethDisclosed          prometheus.Counter
	watermarkCollisions          prometheus.Counter
	oversizedBodies              prometheus.Counter
	patientZeroVoided            prometheus.Counter
	cognitiveProbes              prometheus.Counter
	cognitiveConfirmed           prometheus.Counter
	asyncConfirmations           prometheus.Counter
	asyncEvaluationsTotal        *prometheus.CounterVec
	asyncEvalEnforced            prometheus.Counter
	asyncEvalAdvisory            prometheus.Counter
	asyncEvalBenign              prometheus.Counter
	asyncEvalAcknowledged        prometheus.Counter
	asyncEvalError               prometheus.Counter
	asyncEvalRetries             prometheus.Counter
	asyncEvalFallbacks           prometheus.Counter
	asyncEvalDuration            prometheus.Histogram
	asyncRateLimited             prometheus.Counter
	asyncCircuitOpen             prometheus.Counter
	tokenWasterHops              prometheus.Counter
	estimatedTokensBurn          prometheus.Counter
	shadowResponses              prometheus.Counter
	shadowWrites                 prometheus.Counter
	cdnFormProofsMinted          prometheus.Counter
	cdnFormProofsChecked         *prometheus.CounterVec
	cdnFormProofsVerified        *prometheus.CounterVec
	decisionsEnforced            prometheus.Counter
	originVerifyFailures         prometheus.Counter
	originVerifyConfigured       prometheus.GaugeFunc
	activeDecisionsGauge         prometheus.GaugeFunc
	decisionMirrorDrops          prometheus.CounterFunc
	celRuleMatches               *prometheus.CounterVec
	celMatchAllow                prometheus.Counter
	celMatchObserve              prometheus.Counter
	celMatchShadow               prometheus.Counter
	celMatchLabyrinth            prometheus.Counter
	celMatchDecoy                prometheus.Counter
	entityGraphHolds             prometheus.Counter
	entityGraphEvalErrors        prometheus.Counter
	entityGraphMissingAccount    prometheus.Counter
	entityGraphNodes             prometheus.GaugeFunc
	entityGraphRecords           prometheus.GaugeFunc
	entityGraphEvictions         prometheus.CounterFunc
	entityGraphMirrorDrops       prometheus.CounterFunc
	swarmMirrorDrops             prometheus.CounterFunc
	attackWaveMirrorDrops        prometheus.CounterFunc
	redisErrorsCounter           prometheus.CounterFunc
	redisDroppedWrites           [numRedisDropKinds]prometheus.CounterFunc
	requestDuration              *prometheus.HistogramVec
	durHeaders                   prometheus.Observer
	durBody                      prometheus.Observer
	durResponse                  prometheus.Observer
	actorHuman                   prometheus.Counter
	actorClassicScript           prometheus.Counter
	actorAIAgent                 prometheus.Counter
	actorUnknown                 prometheus.Counter
	ipIntelMatches               *prometheus.CounterVec
	ipIntelKnownSwarm            prometheus.Counter
	ipIntelAIProvider            prometheus.Counter
	ipIntelProxy                 prometheus.Counter
	ipIntelCustom                prometheus.Counter
	ipIntelSpoofedAIUA           prometheus.Counter
	behavioralSignals            *prometheus.CounterVec
	severalSignsAlerts           prometheus.Counter
	ja4CampaignEscalations       prometheus.Counter
	ja4CampaignRegularExemptions prometheus.Counter
	ja4CampaignSkipped           *prometheus.CounterVec
	trackedSessionsGauge         prometheus.GaugeFunc
}

func newPromMetrics(
	policyName string,
	mode Mode,
	sharedReg *prometheus.Registry,
	trackedSessionsFn func() float64,
	mirror *RedisMirror,
	activeDecisionsFn func() float64,
	decisionMirrorDropsFn func() float64,
	entityGraphNodesFn func() float64,
	entityGraphRecordsFn func() float64,
	entityGraphEvictionsFn func() float64,
	entityGraphMirrorDropsFn func() float64,
	swarmMirrorDropsFn func() float64,
	attackWaveMirrorDropsFn func() float64,
	originVerifyConfiguredFn func() float64,
	attackerIntelEntriesFn func() float64,
	intelMirrorDropsFn func() float64,
	intelValkeyCorruptReadsFn func() float64,
) *promMetrics {
	reg := sharedReg
	var perPolicyLabels prometheus.Labels
	if reg == nil {
		reg = prometheus.NewRegistry()
		reg.MustRegister(
			collectors.NewGoCollector(),
			collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		)
	} else {
		perPolicyLabels = prometheus.Labels{"policy": policyName}
	}

	alwaysPolicyLabels := prometheus.Labels{"policy": policyName}

	m := &promMetrics{
		registry: reg,
		requestsTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_requests_total",
			Help:        "Total Envoy ext_proc gRPC streams processed.",
			ConstLabels: prometheus.Labels{"policy": policyName, "mode": string(mode)},
		}),
		actorClassTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name:        "extproc_actor_class_total",
			Help:        "Requests attributed by behavioral actor class.",
			ConstLabels: perPolicyLabels,
		}, []string{"class"}),
		ipIntelMatches: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name:        "extproc_ip_intel_matches_total",
			Help:        "Requests matched by registered IP intelligence classifiers, labeled by primary category.",
			ConstLabels: perPolicyLabels,
		}, []string{"category"}),
		ipIntelSpoofedAIUA: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_ip_intel_spoofed_ai_ua_total",
			Help:        "Requests declaring an AI crawler User-Agent from an IP outside verified AI provider ranges.",
			ConstLabels: perPolicyLabels,
		}),
		behavioralSignals: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name:        "extproc_behavioral_signals_total",
			Help:        "Distinct medium-confidence behavioral anomaly signals first observed per session.",
			ConstLabels: perPolicyLabels,
		}, []string{"signal"}),
		severalSignsAlerts: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_several_signs_alerts_total",
			Help:        "Total sessions accumulating two or more distinct medium-confidence behavioral signals within one hour.",
			ConstLabels: perPolicyLabels,
		}),
		ja4CampaignEscalations: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_ja4_campaign_escalations_total",
			Help:        "Total rotating-proxy JA4 campaign decisions auto-published after passing warmup, commonality, and cap bounds.",
			ConstLabels: perPolicyLabels,
		}),
		ja4CampaignRegularExemptions: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_ja4_campaign_regular_exemptions_total",
			Help:        "Total requests from pre-existing regular IPs exempted from an active JA4 campaign decision.",
			ConstLabels: perPolicyLabels,
		}),
		ja4CampaignSkipped: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name:        "extproc_ja4_campaign_skipped_total",
			Help:        "Total JA4 campaign escalations skipped by safety bounds (warmup_incomplete, too_common, hourly_cap).",
			ConstLabels: perPolicyLabels,
		}, []string{"reason"}),
		kyaVerifiedTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_kya_verified_total",
			Help:        "Total requests verified via cryptographic KYA signatures.",
			ConstLabels: perPolicyLabels,
		}),
		monitorVerifiedTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_monitor_verified_total",
			Help:        "Total read-only non-decoy requests verified via stripped synthetic monitor tokens.",
			ConstLabels: perPolicyLabels,
		}),
		scannerAllowlistBypasses: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_scanner_allowlist_bypasses_total",
			Help:        "Total requests bypassing decoys and tainting via operator-configured scanner_allowlist CIDRs or tokens.",
			ConstLabels: perPolicyLabels,
		}),
		breadcrumbsInjected: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name:        "extproc_breadcrumbs_injected_total",
			Help:        "Total upstream 200 OK GET responses decorated with passive decoy breadcrumbs, labeled by surface (header or html).",
			ConstLabels: perPolicyLabels,
		}, []string{"surface"}),
		canaryIntercepts: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_canary_intercepts_total",
			Help:        "Total deterministic decoy/canary route hits.",
			ConstLabels: perPolicyLabels,
		}),
		canaryTokenReplays: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_canary_token_replays_total",
			Help:        "Total same-origin or cross-session replays of issued decoy canary tokens.",
			ConstLabels: perPolicyLabels,
		}),
		swarmBreadthAlerts: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_swarm_breadth_alerts_total",
			Help:        "Rate-limited alerts when concurrent distinct sessions per IP+JA4 or IP exceed swarm breadth thresholds.",
			ConstLabels: perPolicyLabels,
		}),
		attackWaveAlerts: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_attack_wave_alerts_total",
			Help:        "Rate-limited alerts when distinct suspicious 404 or exploit-query probes per session or IP exceed attack-wave thresholds.",
			ConstLabels: perPolicyLabels,
		}),
		errorExplorationAlerts: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_error_exploration_alerts_total",
			Help:        "Rate-limited alerts when non-browser sessions exhibit error-driven exploration (repeated mutated 4xx/5xx retries or multi-route error probing).",
			ConstLabels: perPolicyLabels,
		}),
		labyrinth404Decoys: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_labyrinth_404_decoys_total",
			Help:        "Total upstream 404 responses on recon-flagged sessions dynamically replaced with path-coherent labyrinth decoys.",
			ConstLabels: perPolicyLabels,
		}),
		nearMissGateSteps: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_near_miss_gate_steps_total",
			Help:        "Total interactive near_miss_gate manifest and multi-step verification decoy responses served.",
			ConstLabels: perPolicyLabels,
		}),
		syntheticAuthTokensMinted: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_synthetic_auth_tokens_minted_total",
			Help:        "Total watermarked synthetic JWT tokens minted by synthetic_auth_trap decoys.",
			ConstLabels: perPolicyLabels,
		}),
		syntheticGraphQLQueries: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_synthetic_graphql_queries_total",
			Help:        "Total synthetic GraphQL introspection, query, and mutation responses served by synthetic_graphql_trap decoys.",
			ConstLabels: perPolicyLabels,
		}),
		syntheticMCPCalls: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_synthetic_mcp_calls_total",
			Help:        "Total interactive JSON-RPC 2.0 MCP calls and server-card fetches served by synthetic_mcp_trap decoys.",
			ConstLabels: perPolicyLabels,
		}),
		syntheticCloudCalls: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_synthetic_cloud_calls_total",
			Help:        "Total fake STS credential and presigned-backup responses served by synthetic_cloud_trap decoys.",
			ConstLabels: perPolicyLabels,
		}),
		intentProbeBaits: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_intent_probe_baits_total",
			Help:        "Total Stage-1 intent_probe bait responses served.",
			ConstLabels: perPolicyLabels,
		}),
		intentProbeDisclosures: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_intent_probe_disclosures_total",
			Help:        "Total Stage-2 intent_probe callback disclosures captured and answered with disruption payloads.",
			ConstLabels: perPolicyLabels,
		}),
		decoyVHostHits: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_decoy_vhost_hits_total",
			Help:        "Total zero-upstream decoy subdomain (decoy_vhost) landing, auth, and 404 trap responses served.",
			ConstLabels: alwaysPolicyLabels,
		}),
		crossPolicyTaints: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name:        "extproc_cross_policy_taint_total",
			Help:        "Total enforced cross-policy IP taints accepted from sibling decoy_vhost policies.",
			ConstLabels: alwaysPolicyLabels,
		}, []string{"source_policy"}),
		attackerIntelSightings: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name:        "extproc_attacker_intel_sightings_total",
			Help:        "Total confirmed, origin-safe attacker intel sightings recorded by confidence level (medium, high).",
			ConstLabels: alwaysPolicyLabels,
		}, []string{"confidence"}),
		attackerIntelEntries: prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name:        "extproc_attacker_intel_entries",
			Help:        "Current resident confirmed attacker intel entries in this replica's local cache.",
			ConstLabels: alwaysPolicyLabels,
		}, attackerIntelEntriesFn),
		intelMirrorDrops: prometheus.NewCounterFunc(prometheus.CounterOpts{
			Name:        "extproc_intel_mirror_drops_total",
			Help:        "Cumulative attacker-intel Valkey mirror writes dropped due to queue saturation or failed background flushes.",
			ConstLabels: alwaysPolicyLabels,
		}, intelMirrorDropsFn),
		intelValkeyCorruptReads: prometheus.NewCounterFunc(prometheus.CounterOpts{
			Name:        "extproc_intel_valkey_corrupt_reads_total",
			Help:        "Cumulative undecodable/corrupt Valkey attacker-intel AEAD blobs skipped and pruned during admin scrapes.",
			ConstLabels: alwaysPolicyLabels,
		}, intelValkeyCorruptReadsFn),
		intelWebhookDeliveries: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name:        "extproc_intel_webhook_deliveries_total",
			Help:        "Total attacker-intel webhook delivery outcomes by result (sent, dropped, deduped, contended).",
			ConstLabels: alwaysPolicyLabels,
		}, []string{"result"}),
		canaryArmed: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name:        "extproc_canary_armed",
			Help:        "Live arming state of each configured decoy/canary (1 = armed, 0 = degraded due to inactive mode, ephemeral hash salt disabling cross-replica or planted-lure verification, or Valkey sync issues).",
			ConstLabels: perPolicyLabels,
		}, []string{"decoy_id", "decoy_type"}),
		deceptionDelayShed: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_deception_delay_shed_total",
			Help:        "Total synthetic deception responses whose pacing delay was shed due to semaphore saturation under flood.",
			ConstLabels: perPolicyLabels,
		}),
		shibbolethDisclosed: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_shibboleth_disclosures_total",
			Help:        "Total agent model/harness disclosures captured on decoy routes.",
			ConstLabels: perPolicyLabels,
		}),
		watermarkCollisions: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_watermark_collisions_total",
			Help:        "Total cross-session polymorphic watermark bleeds or padding floods detected.",
			ConstLabels: perPolicyLabels,
		}),
		oversizedBodies: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_oversized_bodies_total",
			Help:        "Total protected write payloads exceeding the 64KB JSON inspection cap.",
			ConstLabels: perPolicyLabels,
		}),
		patientZeroVoided: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_patient_zero_voided_total",
			Help:        "Total staged Patient-Zero writes retroactively voided upon swarm proof.",
			ConstLabels: perPolicyLabels,
		}),
		cognitiveProbes: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_cognitive_probes_issued_total",
			Help:        "Total 422 idempotency_key capability probes issued.",
			ConstLabels: perPolicyLabels,
		}),
		cognitiveConfirmed: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_cognitive_probes_confirmed_total",
			Help:        "Total autonomous AI agents confirmed via capability probe response.",
			ConstLabels: perPolicyLabels,
		}),
		asyncConfirmations: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_async_confirmations_total",
			Help:        "Total high-risk verdicts returned by the async decision evaluator.",
			ConstLabels: perPolicyLabels,
		}),
		asyncEvaluationsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name:        "extproc_async_evaluations_total",
			Help:        "Total completed async evaluator calls by outcome (enforced, advisory, benign, acknowledged, error).",
			ConstLabels: perPolicyLabels,
		}, []string{"outcome"}),
		asyncEvalDuration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:        "extproc_async_eval_duration_seconds",
			Help:        "Latency distribution of off-hot-path async evaluator provider calls.",
			ConstLabels: perPolicyLabels,
			Buckets:     []float64{0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 15},
		}),
		asyncEvalRetries: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_async_eval_retries_total",
			Help:        "Total transient retry attempts executed by the async evaluator before returning or failing.",
			ConstLabels: perPolicyLabels,
		}),
		asyncEvalFallbacks: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_async_eval_fallbacks_total",
			Help:        "Total async evaluations that failed over to a configured fallback model.",
			ConstLabels: perPolicyLabels,
		}),
		asyncRateLimited: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_async_rate_limited_total",
			Help:        "Total async evaluator submissions shed by the token-bucket budget limiter.",
			ConstLabels: perPolicyLabels,
		}),
		asyncCircuitOpen: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_async_circuit_open_total",
			Help:        "Total async evaluator submissions skipped while the circuit breaker was open.",
			ConstLabels: perPolicyLabels,
		}),
		tokenWasterHops: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_token_waster_hops_total",
			Help:        "Total token-waster labyrinth pages served to confirmed agents.",
			ConstLabels: perPolicyLabels,
		}),
		estimatedTokensBurn: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_estimated_attacker_tokens_burned_total",
			Help:        "Estimated cumulative attacker LLM context tokens drained in labyrinth.",
			ConstLabels: perPolicyLabels,
		}),
		shadowResponses: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_shadow_responses_total",
			Help:        "Total synthetic decoy or stateful shadow responses served.",
			ConstLabels: perPolicyLabels,
		}),
		shadowWrites: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_shadow_writes_total",
			Help:        "Total protected or shadow-CRUD write requests intercepted with synthetic shadow responses (lead-loss guard).",
			ConstLabels: perPolicyLabels,
		}),
		cdnFormProofsMinted: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_cdn_form_proofs_minted_total",
			Help:        "Total signed CDN form proofs minted via session.cdn_form_proof.mint_path.",
			ConstLabels: perPolicyLabels,
		}),
		cdnFormProofsChecked: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name:        "extproc_cdn_form_proofs_checked_total",
			Help:        "Total protected write requests evaluated for a CDN form proof, labeled by configured method and route template.",
			ConstLabels: perPolicyLabels,
		}, []string{"method", "route"}),
		cdnFormProofsVerified: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name:        "extproc_cdn_form_proofs_verified_total",
			Help:        "Total protected write requests carrying a valid session-bound CDN form proof, labeled by configured method and route template.",
			ConstLabels: perPolicyLabels,
		}, []string{"method", "route"}),
		decisionsEnforced: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_decisions_enforced_total",
			Help:        "Total requests matching an active CrowdSec-style decision bus entry.",
			ConstLabels: perPolicyLabels,
		}),
		originVerifyFailures: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_origin_verify_failures_total",
			Help:        "Total non-static requests failing CloudFront origin-verify authentication (missing/invalid/duplicate header or unset secret).",
			ConstLabels: perPolicyLabels,
		}),
		originVerifyConfigured: prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name:        "extproc_origin_verify_configured",
			Help:        "1 when EXTPROC_ORIGIN_VERIFY_SECRET is loaded for this policy, 0 otherwise.",
			ConstLabels: perPolicyLabels,
		}, originVerifyConfiguredFn),
		activeDecisionsGauge: prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name:        "extproc_active_decisions",
			Help:        "Current resident positive entries in the local decision bus cache.",
			ConstLabels: perPolicyLabels,
		}, activeDecisionsFn),
		decisionMirrorDrops: prometheus.NewCounterFunc(prometheus.CounterOpts{
			Name:        "extproc_decision_mirror_drops_total",
			Help:        "Cumulative decision bus Valkey mirror writes dropped due to async queue saturation.",
			ConstLabels: perPolicyLabels,
		}, decisionMirrorDropsFn),
		celRuleMatches: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name:        "extproc_cel_rule_matches_total",
			Help:        "Total requests matching declarative CEL rules by action.",
			ConstLabels: perPolicyLabels,
		}, []string{"action"}),
		entityGraphHolds: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_entity_graph_holds_total",
			Help:        "Total protected writes matched by universal entity-graph Cedar hold policies.",
			ConstLabels: perPolicyLabels,
		}),
		entityGraphEvalErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_entity_graph_eval_errors_total",
			Help:        "Total entity-graph extraction or Cedar evaluation errors on protected writes.",
			ConstLabels: perPolicyLabels,
		}),
		entityGraphMissingAccount: prometheus.NewCounter(prometheus.CounterOpts{
			Name:        "extproc_entity_graph_missing_account_total",
			Help:        "Total protected writes missing the configured required account identity (e.g. unauthenticated probes).",
			ConstLabels: perPolicyLabels,
		}),
		entityGraphNodes: prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name:        "extproc_entity_graph_nodes",
			Help:        "Current resident pseudonymized entity nodes in the rolling entity-graph LRU.",
			ConstLabels: perPolicyLabels,
		}, entityGraphNodesFn),
		entityGraphRecords: prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name:        "extproc_entity_graph_records",
			Help:        "Current resident confirmed entity-graph records across all shards.",
			ConstLabels: perPolicyLabels,
		}, entityGraphRecordsFn),
		entityGraphEvictions: prometheus.NewCounterFunc(prometheus.CounterOpts{
			Name:        "extproc_entity_graph_evictions_total",
			Help:        "Cumulative active entity-graph nodes evicted by per-shard LRU capacity limits.",
			ConstLabels: perPolicyLabels,
		}, entityGraphEvictionsFn),
		entityGraphMirrorDrops: prometheus.NewCounterFunc(prometheus.CounterOpts{
			Name:        "extproc_entity_graph_mirror_drops_total",
			Help:        "Cumulative entity-graph Valkey mirror writes dropped due to async queue saturation.",
			ConstLabels: perPolicyLabels,
		}, entityGraphMirrorDropsFn),
		swarmMirrorDrops: prometheus.NewCounterFunc(prometheus.CounterOpts{
			Name:        "extproc_swarm_mirror_drops_total",
			Help:        "Cumulative swarm breadth Valkey mirror writes dropped due to async queue saturation or failed background batch flushes.",
			ConstLabels: perPolicyLabels,
		}, swarmMirrorDropsFn),
		attackWaveMirrorDrops: prometheus.NewCounterFunc(prometheus.CounterOpts{
			Name:        "extproc_attack_wave_mirror_drops_total",
			Help:        "Cumulative 404 attack-wave Valkey mirror writes dropped due to async queue saturation or failed background batch flushes.",
			ConstLabels: perPolicyLabels,
		}, attackWaveMirrorDropsFn),
		requestDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:        "extproc_request_duration_seconds",
			Help:        "Latency distribution of Envoy ext_proc phases (budget: 50ms).",
			ConstLabels: perPolicyLabels,
			Buckets:     []float64{0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05},
		}, []string{"phase"}),
		trackedSessionsGauge: prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name:        "extproc_tracked_sessions",
			Help:        "Current resident session cache entries across all LRU shards (bounded by 30m idle TTL).",
			ConstLabels: perPolicyLabels,
		}, trackedSessionsFn),
		redisErrorsCounter: prometheus.NewCounterFunc(prometheus.CounterOpts{
			Name:        "extproc_redis_errors_total",
			Help:        "Cumulative non-Nil Redis/Valkey mirror errors (fail-open).",
			ConstLabels: perPolicyLabels,
		}, func() float64 { return float64(mirror.ErrorCount()) }),
	}
	for k, kindLabel := range redisDropKindLabels {
		dropKind := RedisDropKind(k)
		labels := make(prometheus.Labels, len(perPolicyLabels)+1)
		maps.Copy(labels, perPolicyLabels)
		labels["kind"] = kindLabel
		m.redisDroppedWrites[k] = prometheus.NewCounterFunc(prometheus.CounterOpts{
			Name:        "extproc_redis_dropped_writes_total",
			Help:        "Cumulative async Redis/Valkey mirror writes dropped due to write queue saturation, labeled by key kind.",
			ConstLabels: labels,
		}, func() float64 { return float64(mirror.DroppedWriteCountByKind(dropKind)) })
	}

	// Pre-bind fixed label series once so hot-path recording avoids WithLabelValues map/mutex lookups
	// and PromQL queries never return empty series.
	m.actorHuman = m.actorClassTotal.WithLabelValues(string(ActorHuman))
	m.actorClassicScript = m.actorClassTotal.WithLabelValues(string(ActorClassicScript))
	m.actorAIAgent = m.actorClassTotal.WithLabelValues(string(ActorAIAgent))
	m.actorUnknown = m.actorClassTotal.WithLabelValues(string(ActorUnknown))
	m.durHeaders = m.requestDuration.WithLabelValues("request_headers")
	m.durBody = m.requestDuration.WithLabelValues("request_body")
	m.durResponse = m.requestDuration.WithLabelValues("response_headers")
	m.celMatchAllow = m.celRuleMatches.WithLabelValues(string(CELActionAllow))
	m.celMatchObserve = m.celRuleMatches.WithLabelValues(string(CELActionObserve))
	m.celMatchShadow = m.celRuleMatches.WithLabelValues(string(CELActionShadow))
	m.celMatchLabyrinth = m.celRuleMatches.WithLabelValues(string(CELActionLabyrinth))
	m.celMatchDecoy = m.celRuleMatches.WithLabelValues(string(CELActionDecoy))
	m.asyncEvalEnforced = m.asyncEvaluationsTotal.WithLabelValues("enforced")
	m.asyncEvalAdvisory = m.asyncEvaluationsTotal.WithLabelValues("advisory")
	m.asyncEvalBenign = m.asyncEvaluationsTotal.WithLabelValues("benign")
	m.asyncEvalAcknowledged = m.asyncEvaluationsTotal.WithLabelValues("acknowledged")
	m.asyncEvalError = m.asyncEvaluationsTotal.WithLabelValues("error")
	m.attackerIntelMedium = m.attackerIntelSightings.WithLabelValues(intelConfidenceMedium)
	m.attackerIntelHigh = m.attackerIntelSightings.WithLabelValues(intelConfidenceHigh)
	m.intelWebhookSent = m.intelWebhookDeliveries.WithLabelValues("sent")
	m.intelWebhookDropped = m.intelWebhookDeliveries.WithLabelValues("dropped")
	m.intelWebhookDeduped = m.intelWebhookDeliveries.WithLabelValues("deduped")
	m.intelWebhookContended = m.intelWebhookDeliveries.WithLabelValues("contended")
	m.breadcrumbsHeader = m.breadcrumbsInjected.WithLabelValues("header")
	m.breadcrumbsHTML = m.breadcrumbsInjected.WithLabelValues("html")
	m.ipIntelKnownSwarm = m.ipIntelMatches.WithLabelValues(string(IPIntelCategoryKnownSwarm))
	m.ipIntelAIProvider = m.ipIntelMatches.WithLabelValues(string(IPIntelCategoryAIProviderEgress))
	m.ipIntelProxy = m.ipIntelMatches.WithLabelValues(string(IPIntelCategoryProxy))
	m.ipIntelCustom = m.ipIntelMatches.WithLabelValues(string(IPIntelCategoryCustom))

	reg.MustRegister(
		m.requestsTotal,
		m.actorClassTotal,
		m.ipIntelMatches,
		m.ipIntelSpoofedAIUA,
		m.behavioralSignals,
		m.severalSignsAlerts,
		m.ja4CampaignEscalations,
		m.ja4CampaignRegularExemptions,
		m.ja4CampaignSkipped,
		m.kyaVerifiedTotal,
		m.monitorVerifiedTotal,
		m.scannerAllowlistBypasses,
		m.breadcrumbsInjected,
		m.canaryIntercepts,
		m.canaryTokenReplays,
		m.swarmBreadthAlerts,
		m.attackWaveAlerts,
		m.errorExplorationAlerts,
		m.labyrinth404Decoys,
		m.nearMissGateSteps,
		m.syntheticAuthTokensMinted,
		m.syntheticGraphQLQueries,
		m.syntheticMCPCalls,
		m.syntheticCloudCalls,
		m.intentProbeBaits,
		m.intentProbeDisclosures,
		m.decoyVHostHits,
		m.crossPolicyTaints,
		m.attackerIntelSightings,
		m.attackerIntelEntries,
		m.intelMirrorDrops,
		m.intelValkeyCorruptReads,
		m.intelWebhookDeliveries,
		m.canaryArmed,
		m.deceptionDelayShed,
		m.shibbolethDisclosed,
		m.watermarkCollisions,
		m.oversizedBodies,
		m.patientZeroVoided,
		m.cognitiveProbes,
		m.cognitiveConfirmed,
		m.asyncConfirmations,
		m.asyncEvaluationsTotal,
		m.asyncEvalDuration,
		m.asyncEvalRetries,
		m.asyncEvalFallbacks,
		m.asyncRateLimited,
		m.asyncCircuitOpen,
		m.tokenWasterHops,
		m.estimatedTokensBurn,
		m.shadowResponses,
		m.shadowWrites,
		m.cdnFormProofsMinted,
		m.cdnFormProofsChecked,
		m.cdnFormProofsVerified,
		m.decisionsEnforced,
		m.originVerifyFailures,
		m.originVerifyConfigured,
		m.activeDecisionsGauge,
		m.decisionMirrorDrops,
		m.celRuleMatches,
		m.entityGraphHolds,
		m.entityGraphEvalErrors,
		m.entityGraphMissingAccount,
		m.entityGraphNodes,
		m.entityGraphRecords,
		m.entityGraphEvictions,
		m.entityGraphMirrorDrops,
		m.swarmMirrorDrops,
		m.attackWaveMirrorDrops,
		m.requestDuration,
		m.trackedSessionsGauge,
		m.redisErrorsCounter,
	)
	for _, c := range m.redisDroppedWrites {
		reg.MustRegister(c)
	}
	mirror.registerMetrics(prometheus.WrapRegistererWith(perPolicyLabels, reg))
	return m
}

func (m *promMetrics) handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}
