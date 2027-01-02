package processor

import (
	"context"
	"errors"
	"strings"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
)

// DecisionKind tells the thin Envoy gRPC adapter what to emit after a stage runs.
type DecisionKind int

const (
	DecisionContinue   DecisionKind = iota
	DecisionBypass                  // stop running further stages and forward untouched
	DecisionImmediate               // short-circuit with an Envoy ImmediateResponse
	DecisionMutateBody              // replace buffered request body before forwarding upstream
)

// Decision is the uniform return value from any HeaderStage or BodyStage.
type Decision struct {
	Kind              DecisionKind
	ImmediateResponse *extprocv3.ProcessingResponse
	HeaderMutation    map[string]string
	RemoveHeaders     []string
	MutatedBody       []byte
}

// BodyFormat records how a protected write request body was decoded so watermark rewrites
// preserve the original wire encoding (JSON vs application/x-www-form-urlencoded).
type BodyFormat int

const (
	BodyFormatNone BodyFormat = iota
	BodyFormatJSON
	BodyFormatFormURLEncoded
)

// RequestContext carries per-stream parsed metadata and shared telemetry across pipeline stages.
type RequestContext struct {
	writeSpec                     *ProtectedWriteSpec
	Trajectory                    Trajectory
	Ctx                           context.Context
	Mode                          Mode
	RawMethod                     string // raw wire HTTP method before uppercase normalization
	Method                        string
	Path                          string // normalized clean path (query stripped, dot-segments collapsed)
	RawPath                       string // raw :path including query string (for KYA HMAC binding)
	PathTrailingSlash             bool   // true when the clean non-root request path before '?' ended with '/'
	SuspiciousPath                bool   // true if raw path contained traversal/dot-segment/double-slash anomalies
	Headers                       map[string]string
	SyntheticAuthHeaderValues     []string            // bounded unique compact JWT candidates across duplicate Authorization/X-Auth-Token/X-Admin-Token headers
	SyntheticAuthHeaderOverflow   bool                // true when distinct compact JWT candidates exceeded maxSyntheticAuthHeaderCandidates (fail-closed signal)
	DuplicateUserAgent            bool                // true when the request supplied multiple User-Agent headers
	DuplicateOriginVerify         bool                // true when the request supplied multiple origin-verify headers
	DuplicateHeaders              map[string]struct{} // lowercase tracked shadow required_headers supplied more than once
	ConnectionHeaders             map[string]struct{} // lowercase tracked shadow headers nominated as hop-by-hop via Connection
	RepeatedHeaderLines           map[string][]string // lowercase header -> every line in arrival order, for headers sent more than once (read by CEL rules)
	OriginVerified                bool                // true when cloudfront_origin_verify_header matched in constant time (header deleted from Headers)
	CloudFrontJA4                 string              // optional out-of-band CloudFront JA4 candidate (used only after OriginVerified succeeds)
	CloudFrontASN                 string              // optional out-of-band CloudFront ASN candidate (used only after OriginVerified succeeds)
	ClientIP                      string              // canonical client IP when resolved at the adapter boundary
	ClientIPResolved              bool                // true when ClientIP was authoritatively resolved by the adapter
	ClientASN                     string              // canonical attested ASN (e.g. "AS13335") when session.asn_header is configured
	VerifiedClientIP              string              // verified client IP eligible for CIDR authorization (excludes front-proxy socket fallback and unverified 0-hop XFF)
	VerifiedClientIPSet           bool                // true when the adapter explicitly evaluated VerifiedClientIP
	EndOfStream                   bool
	SessionHash                   string
	SessionCookieBound            bool   // true when SessionHash came from the configured session cookie (not IP+UA fallback)
	RelaySessionKey               string // adapter-only signed relay identity hashed under isolated "sess:relay" domain
	CredentialHash                string // policy-salted HMAC pseudonym of session.credential_header when configured and present
	CredentialPrefix              string // safe non-secret key prefix (e.g. "ghp_") derived without revealing token entropy
	CredentialHeaderAmbiguous     bool   // true when session.credential_header was supplied more than once with ambiguous values
	DisclosedIntent               string // opted-in sanitized intent string captured by IntentProbeStage when log_intent_text is true
	IsStatic                      bool
	StaticFastPath                bool // true when RequestHeaders exited early via the static fast path
	DeferStaticCredit             bool // true for static-prefixed .map requests whose StaticCount credit waits for upstream 2xx/304
	SkipStaticHumanCredit         bool // true for crawler-metadata static paths (/robots.txt, /sitemap*) that never prove human rendering
	IsProtected                   bool
	ProtectedRoute                string // configured protected route template (bounded cardinality for metrics)
	RequireFormRender             bool
	GraphQLMutationsOnly          bool
	IsFormRoute                   bool
	RawBody                       []byte
	BodyMap                       map[string]any
	BodyFormat                    BodyFormat
	BodyParsed                    bool
	BodyOversized                 bool
	BodyTooManyKeys               bool
	BodyDuplicateKey              bool
	BodyTooDeep                   bool
	BodyMalformedForm             bool
	bodyReadings                  bodyReadings
	detectorReadings              bodyReadings
	encodedBody                   *encodedBody
	BodyEvaluated                 bool
	UploadFilenames               []string
	UploadSuspicious              bool
	UploadObserveOnly             bool
	UploadReason                  string
	UploadFlaggedBytes            []byte // extracted bytes of the flagged uploaded file part (never the MIME envelope)
	UploadFlaggedFilename         string // sanitized filename of the flagged uploaded file part
	UploadFlaggedIsFilePart       bool   // true when UploadFlaggedBytes came from a multipart file part
	SSRFSuspicious                bool
	SSRFObserveOnly               bool
	SSRFScanTruncated             bool
	SSRFReason                    string
	SSRFTarget                    string
	ssrfRawTarget                 string // untruncated normalized target host for dedup before 96-char log truncation
	SSRFCampaign                  string // normalized OOB callback campaign prefix (e.g. Interactsh <20-char>*.oast.pro)
	SSRFSurface                   string // detection surface ("body", "query", or "header")
	ssrfHeaderDeferred            bool   // true when header/query OOB scan awaits KYA body verification
	ssrfHeaderRecorded            bool   // true once header/query OOB telemetry/taint has been emitted
	ssrfBodyDetected              bool   // true when body inspection recorded or upgraded an SSRF hit
	ssrfMetricRecorded            bool   // ensures ssrf_probe signal counter increments at most once per request
	HeaderOrderFingerprint        string // wire header-name arrival order fingerprint (Envoy ext_proc or standalone HTTP/1.x proxy)
	WireUAMismatch                string // comma-joined spoofed-browser header invariants (host_not_first,no_accept,...)
	TrustedOriginalURLMetadata    bool   // true when ForwardAuth validated X-Original-Url as trusted fronting-proxy URI metadata
	BypassRewriteHeader           string // matched path/ACL-override evasion header name (x-original-url, x-rewrite-url, ...)
	PoCVerifierType               string // pure-memory L4 PoC verifier class matched on a decoy probe (ssti_arithmetic, sqli_arithmetic, lfi_passwd_probe)
	DeceptionTimingClass          string // optional endpoint-aware timing class (static_file, api_query, auth_hash, llm_inference)
	PayloadClusterID              string // campaign cluster ID from high-entropy encoded blob or normalized exploit template
	PayloadClusterRule            string // "payload_blob" or "exploit_template"
	PayloadClusterDistinctSources int    // distinct sources observed for this cluster within the rolling window
	payloadClusterObserved        bool   // ensures each request is recorded once across header/body paths
	DisallowBodyHeaderMutation    bool   // true when finalizing body on HTTP/2 RequestTrailers (Envoy TrailersResponse cannot mutate request headers)
	ShadowBodyPending             bool
	ShadowRouted                  bool
	RouteShieldPending            bool
	RouteShieldMatched            *RouteShield
	PhantomRouted                 bool // true when a confirmed session/credential decision cuts this caller off from real origin via local phantom responses
	BlockRouted                   bool // true when ModeBlock returned a 403 via blockDecision
	live                          liveTally
	dispositionRecorded           bool // ensures extproc_request_dispositions_total increments at most once per request
	EntityShadowAudited           bool
	DeceptionResponse             bool
	StaticFileDecoy               bool   // true on read-only/static decoy hits eligible for deterministic ETag/Last-Modified validators
	SessionWriteGen               uint64 // monotonic session write generation captured at ingress to order repeat-read drift probes
	PersonaRequestID              string // per-request UUIDv4 shared between {{persona_request_id}} body tokens and deception_headers.request_id_header
	NearMissGatePending           bool
	NearMissGateDecoyIdx          int
	SyntheticAuthPending          bool
	SyntheticGraphQLPending       bool
	SyntheticMCPPending           bool
	SyntheticMCPHandled           bool
	SyntheticMCPHitRecorded       bool
	SyntheticCloudPending         bool
	SyntheticCloudHandled         bool
	SyntheticRegistryHandled      bool
	SyntheticLLMPending           bool
	SyntheticLLMHandled           bool
	VerifiedPlantID               string // verified HMAC-authenticated plant ID from lure token replay or trap header
	VerifiedLurePlacement         string // verified placement bound into the HMAC lure token (e.g. "src=memory")
	KYAKeyID                      string // verified KYA key ID (populated only after signature + freshness + body/nonce verification)
	KYAPrincipal                  string // optional verified KYA initiating principal (never logged raw)
	KYAPrincipalHash              string // policy-salted HMAC pseudonym of verified KYAPrincipal for zero-PII audit logs
	KYAScope                      string // optional verified KYA delegated scope
	kyaPendingKeyID               string // deferred until protected write body SHA-256 + nonce verification succeeds
	kyaPendingPrincipal           string
	kyaPendingScope               string
	KYABodySHA256                 string
	KYANonce                      string
	KYATimestamp                  int64
	KYAStaleBodySHA256            string // signed body hash of a valid KYA signature outside the time window
	KYAVerified                   bool
	MonitorVerified               bool
	MonitorBypassed               bool
	ScannerTokenVerified          bool
	ScannerAllowlisted            bool
	HasHTMLBreadcrumbs            bool
	HTMLBreadcrumbsSupported      bool
	ResponseStatusCode            int
	ResponseContentLength         int64
	ResponseContentType           string
	ResponseCacheControl          []string
	ResponseSurrogateControl      []string
	ResponseNoTransform           bool
	ResponseHeadersPresent        bool
	UpstreamResponseHeaderSet     map[string]struct{}
	TarpitDelay                   time.Duration
	TimeoutProbeDelay             time.Duration
	DripBytesPerSec               int
	DripMaxDuration               time.Duration
	JA4Mutations                  int
	Shard                         *sessionShard
	Telemetry                     *SessionTelemetry
	samplePathSnap                [maxSessionSamplePaths]string
	SamplePaths                   []string
	StaticCount                   int
	DynamicCount                  int
	SessionSawWrite               bool
	FormRendered                  bool
	FormExpiresAt                 time.Time
	CDNProofChecked               bool
	CanaryTripped                 bool
	ReconConfirmed                bool // origin-verified decoy/labyrinth hit or enforced canary token replay (Cedar reconTainted eligible)
	CanaryReplayObserved          bool
	TrapDepth                     int      // max labyrinth page or autoindex directory depth observed on this request
	LurePlacement                 string   // optional sanitized lure placement provenance marker (e.g. "v=1")
	LurePlacements                []string // bounded set of placement provenance markers carried from token issuance or request query
	CanaryReplayEnforced          bool     // session telemetry/taint enforced on replay (shadow markers are only written in ModeShadow)
	CanaryIPTainted               bool
	CanaryIPTaintReason           string
	CanaryIPTaintEnforced         bool
	AttackWaveTainted             bool // cookie-bound session previously crossed the 404 attack-wave threshold
	AttackWaveFlagged             bool
	ErrorExplorationFlagged       bool
	ErrorExplorationRetries       int
	ErrorExplorationRoutes        int
	ObjectEnumerationFlagged      bool
	ObjectEnumerationCount        int
	SwarmSessionCount             int
	SwarmScope                    string
	SwarmBucketKey                string
	SwarmElevated                 bool
	SwarmLocalElevated            bool
	SwarmRemoteElevatedUntilMs    int64
	IdentityBreadthCount          int
	IdentityBreadthElevated       bool
	ASNBreadthCount               int
	ASNBreadthElevated            bool
	HeaderReceivedAt              time.Time
	RequestArrivedAt              time.Time
	Matched4xxAt                  time.Time
	SchemaRepair                  bool
	SchemaRepairCandidate         bool
	UpstreamMutationStaged        bool
	ActiveDecision                *ActiveDecision
	MatchedCELRuleID              string
	MatchedCELAction              CELRuleAction
	CELSpentCost                  uint64
	Actor                         ActorVerdict
	claimedAIProviderFamily       string
	HeaderIdentityConflict        bool
	FetchMetadataConflict         bool
	HeadlessClientHints           bool
	AttestedGoJA4                 bool
	TLSNameMismatch               bool
	HandmadeMozillaUA             bool
	SeveralSignsFlagged           bool
	MediumSignalCount             int
	WriteReadbackFlagged          bool
	SpecThenAPIFlagged            bool
	MultiToolBurstFlagged         bool
	TLSManyUAsFlagged             bool
	PageReaderAttackFlagged       bool
	LinkNoRefererFlagged          bool
	CorrectedRetryFlagged         bool
	CredentialNewIPFlagged        bool
	CredentialIPCount             int
	MultiClassWebAttackFlagged    bool
	WebAttackClassCount           int
	webAttackHeaderDeferred       bool
	SyntheticFormEmailFlagged     bool
	SyntheticFormEmailCount       int
	syntheticFormEmailChecked     bool
	syntheticFormEmailChanged     bool
	UAFamilyCount                 int
	DeclaredAssessment            bool
	IPIntelMatches                []IPIntelMatch
	IPIntelCategory               IPIntelCategory
	IPIntelGroup                  string
	IPIntelProvider               string
	IPIntelNonSwarmCategory       IPIntelCategory
	IPIntelNonSwarmGroup          string
	IPIntelTags                   []string
	IPIntelKnownSwarm             bool
	IPIntelVerifiedAIProvider     bool
	IPIntelSpoofedAIUA            bool
	BypassFurther                 bool
	EntityRoute                   *entityRouteConfig
	MatchedPathSegments           []string
	TrackedActionNeedsBody        bool
	EntityEvent                   *EntityEvent
	EntityHold                    bool
	EntityHoldAction              EntityHoldAction
	EntityHoldReason              string
	EntityHoldBlocked             bool
	// urlOverLimit marks a request whose URL is over max_url_length in shadow or block mode: no rule
	// read it, and urlLimitStage refuses it unless a trap stage answers first.
	urlOverLimit bool
}

// HasSessionConfirmedReconTaint reports whether recon taint is both origin-verified (excluding
// cross-origin and metadata-ambiguous browser embeds) and bound to a cookie-identified session
// (excluding IP+UA fallback sessions where unrelated cookie-less NAT peers could collide).
func (rc *RequestContext) HasSessionConfirmedReconTaint() bool {
	return rc != nil && rc.ReconConfirmed && rc.SessionCookieBound
}

// EffectiveSwarmElevated revalidates whether SwarmElevated remains active at evalNowMs,
// dropping remote-only elevation if the remote threshold member's 60s window expired while
// the request body was buffering.
func (rc *RequestContext) EffectiveSwarmElevated(evalNowMs int64) bool {
	if rc == nil || !rc.SwarmElevated {
		return false
	}
	if rc.SwarmLocalElevated {
		return true
	}
	return rc.SwarmRemoteElevatedUntilMs == 0 || evalNowMs < rc.SwarmRemoteElevatedUntilMs
}

// HasSessionConfirmedSchemaRepair reports whether a cookie-bound session exhibited an adaptive
// 400/422 -> write retry within [1s, 30s] without an intervening or valid UI form render.
func (rc *RequestContext) HasSessionConfirmedSchemaRepair() bool {
	return rc != nil && rc.SessionCookieBound && (rc.SchemaRepair || rc.SchemaRepairCandidate)
}

// HasEnforcedCanaryIPTaint reports whether the request's IP carries an enforcement-eligible
// canary taint (explicitly attested as non-cross-origin / enforced, excluding both observation-only
// cross-origin hits/replays and legacy unversioned Valkey records during rolling upgrades).
func (rc *RequestContext) HasEnforcedCanaryIPTaint() bool {
	if rc == nil || !rc.CanaryIPTainted || !rc.CanaryIPTaintEnforced {
		return false
	}
	return !isObservedOnlyIPTaint(rc.CanaryIPTaintReason)
}

func isObservedOnlyIPTaint(reason string) bool {
	return strings.HasPrefix(reason, "canary_token_replay_observed:") ||
		strings.HasPrefix(reason, "two_hop_error_leak_observed:") ||
		strings.HasPrefix(reason, "canary_jwt_replay_observed:") ||
		strings.HasPrefix(reason, "canary_jwt_weak_replay_observed:") ||
		strings.HasPrefix(reason, "canary_jwt_forged_observed:") ||
		strings.HasPrefix(reason, "canary_hit_observed:") ||
		strings.HasPrefix(reason, "near_miss_gate_observed:") ||
		strings.HasPrefix(reason, "synthetic_auth_trap_observed:") ||
		strings.HasPrefix(reason, "synthetic_graphql_trap_observed:") ||
		strings.HasPrefix(reason, "synthetic_mcp_trap_observed:") ||
		strings.HasPrefix(reason, "synthetic_a2a_trap_observed:") ||
		strings.HasPrefix(reason, "synthetic_cloud_trap_observed:") ||
		strings.HasPrefix(reason, "synthetic_cloud_presign_gate_observed:") ||
		strings.HasPrefix(reason, "synthetic_registry_gate_observed:") ||
		strings.HasPrefix(reason, "synthetic_registry_trap_observed:") ||
		strings.HasPrefix(reason, "synthetic_llm_trap_observed:") ||
		strings.HasPrefix(reason, "synthetic_llm_discovery_observed:") ||
		strings.HasPrefix(reason, "intent_probe_observed:") ||
		strings.HasPrefix(reason, "intent_probe_bait_observed:") ||
		strings.HasPrefix(reason, "shibboleth_tripwire_observed:") ||
		strings.HasPrefix(reason, "crypto_puzzle_observed:") ||
		strings.HasPrefix(reason, "decoy_vhost_observed:") ||
		strings.HasPrefix(reason, "attack_wave_observed:") ||
		strings.HasPrefix(reason, "cel_rule_observed:") ||
		strings.HasPrefix(reason, "upload_probe_observed:") ||
		strings.HasPrefix(reason, "ssrf_probe_observed:")
}

// HasPendingBodyTrap reports whether an interactive trap or KYA stage requires body buffering
// before any zero-upstream decoy_vhost fallback may respond.
func (rc *RequestContext) HasPendingBodyTrap() bool {
	if rc == nil {
		return false
	}
	return rc.NearMissGatePending ||
		rc.SyntheticAuthPending ||
		rc.SyntheticGraphQLPending ||
		rc.SyntheticMCPPending ||
		rc.SyntheticCloudPending ||
		rc.SyntheticLLMPending ||
		rc.ShadowBodyPending ||
		rc.KYABodySHA256 != ""
}

// HasEnforcingActiveDecision reports whether rc matched a non-observe DecisionBus verdict in ModeShadow or ModeBlock.
func (rc *RequestContext) HasEnforcingActiveDecision() bool {
	return rc != nil && rc.Mode.keepsFromOrigin() && rc.ActiveDecision != nil && rc.ActiveDecision.Action != ActionObserve
}

// IsScannerDeceptionExempt reports whether rc matched scanner_allowlist without an enforcing
// DecisionBus verdict or observed/enforced canary replay.
func (rc *RequestContext) IsScannerDeceptionExempt() bool {
	return rc != nil && rc.ScannerAllowlisted && !rc.HasEnforcingActiveDecision() && !rc.CanaryReplayObserved && !rc.CanaryReplayEnforced
}

// DecisionRequiresShadow reports whether the current request matched a non-expired shadow/labyrinth/phantom
// ActiveDecision or a request-scoped shadow/labyrinth CEL rule (never extending legacy shadow markers).
func (rc *RequestContext) DecisionRequiresShadow() bool {
	if rc == nil {
		return false
	}
	if rc.ActiveDecision != nil &&
		(rc.ActiveDecision.Action == ActionShadow || rc.ActiveDecision.Action == ActionLabyrinth || rc.ActiveDecision.Action == ActionPhantom) {
		return true
	}
	return rc.MatchedCELAction == CELActionShadow || rc.MatchedCELAction == CELActionLabyrinth
}

// HeaderStage runs during Envoy RequestHeaders phase (must complete in <1ms).
type HeaderStage interface {
	Name() string
	OnRequestHeaders(rc *RequestContext) Decision
}

// BodyStage runs during Envoy RequestBody phase on buffered protected mutations.
type BodyStage interface {
	Name() string
	OnRequestBody(rc *RequestContext) Decision
}

// ResponseHeaderStage runs during Envoy ResponseHeaders phase (e.g. minting schema contracts).
type ResponseHeaderStage interface {
	Name() string
	OnResponseHeaders(rc *RequestContext) map[string]string
}

// ClusterSnapshot is the compact behavioral summary passed asynchronously to an optional
// scoring webhook or custom AsyncEvaluator off the request hot path.
type ClusterSnapshot struct {
	Trajectory                 Trajectory `json:"trajectory,omitzero"`
	ClusterKey                 string     `json:"cluster_key"`
	SessionCount               int        `json:"session_count"`
	SamplePaths                []string   `json:"sample_paths"`
	UserAgent                  string     `json:"user_agent"`
	ActorClass                 string     `json:"actor_class"`
	StaticRatio                float64    `json:"static_ratio"`
	SwarmSessions              int        `json:"swarm_sessions,omitempty"`
	SwarmScope                 string     `json:"swarm_scope,omitempty"`
	ClientASN                  string     `json:"client_asn,omitempty"`
	IdentityBreadthCount       int        `json:"identity_breadth_count,omitempty"`
	ASNBreadthCount            int        `json:"asn_breadth_count,omitempty"`
	SessionCookieBound         bool       `json:"session_cookie_bound,omitempty"`
	SessionSawWrite            bool       `json:"session_saw_write,omitempty"`
	ReconTainted               bool       `json:"recon_tainted,omitempty"`
	CanaryIPTainted            bool       `json:"canary_ip_tainted,omitempty"`
	IPIntelCategory            string     `json:"ip_intel_category,omitempty"`
	IPIntelGroup               string     `json:"ip_intel_group,omitempty"`
	IPIntelProvider            string     `json:"ip_intel_provider,omitempty"`
	IPIntelKnownSwarm          bool       `json:"ip_intel_known_swarm,omitempty"`
	IPIntelVerifiedAIProvider  bool       `json:"ip_intel_verified_ai_provider,omitempty"`
	IPIntelSpoofedAIUA         bool       `json:"ip_intel_spoofed_ai_ua,omitempty"`
	HeaderIdentityConflict     bool       `json:"header_identity_conflict,omitempty"`
	FetchMetadataConflict      bool       `json:"fetch_metadata_conflict,omitempty"`
	HeadlessClientHints        bool       `json:"headless_client_hints,omitempty"`
	ErrorExplorationFlagged    bool       `json:"error_exploration_flagged,omitempty"`
	ErrorExplorationRetries    int        `json:"error_exploration_retries,omitempty"`
	ErrorExplorationRoutes     int        `json:"error_exploration_routes,omitempty"`
	MultiClassWebAttackFlagged bool       `json:"multi_class_web_attack_flagged,omitempty"`
	WebAttackClassCount        int        `json:"web_attack_class_count,omitempty"`
	SyntheticFormEmailFlagged  bool       `json:"synthetic_form_email_flagged,omitempty"`
	SyntheticFormEmailCount    int        `json:"synthetic_form_email_count,omitempty"`
	HeaderOrderFingerprint     string     `json:"header_order_fingerprint,omitempty"`
	WireUAMismatch             string     `json:"wire_ua_mismatch,omitempty"`
	BypassRewriteHeader        string     `json:"bypass_rewrite_header,omitempty"`
	PoCVerifierType            string     `json:"poc_verifier_type,omitempty"`
	PayloadClusterID           string     `json:"payload_cluster_id,omitempty"`
	PayloadClusterRule         string     `json:"payload_cluster_rule,omitempty"`
}

// EvaluatorVerdict is returned asynchronously by an AsyncEvaluator.
// MeanRisk reflects decoupled behavioral/business abuse risk; AIAttribution is advisory only.
type EvaluatorVerdict struct {
	MeanRisk         float64
	AIAttribution    float64
	Archetype        string
	Rationale        string
	Source           string
	Model            string // optional model identifier; when empty, derived from Source suffix after ':'
	ConfirmedAt      time.Time
	AcknowledgedOnly bool // true when a webhook sink returned 202/204 without scoring
	Retries          int  // transient retry attempts executed before returning this verdict
	FallbackUsed     bool // true when a fallback model answered after the primary model failed
}

// EvalAttemptStats is optionally implemented by errors returned from AsyncEvaluator.Evaluate so
// retry and model-fallback counters remain accurate even when all attempts ultimately fail.
type EvalAttemptStats interface {
	error
	EvalAttemptMetadata() (retries int, fallbackUsed bool)
}

// ErrEvalBudgetExhausted indicates that an additional retry or fallback attempt inside Evaluate
// was denied by the shared replica hourly budget or dispatch rate limiter.
var ErrEvalBudgetExhausted = errors.New("async evaluator retry/fallback budget exhausted")

type evalAttemptAdmitKey struct{}

// WithEvalAttemptAdmitter attaches a per-attempt admission gate to ctx so multi-attempt evaluators
// charge every retry and fallback request against the shared dispatch rate limiter and hourly budget.
func WithEvalAttemptAdmitter(ctx context.Context, admit func(context.Context) error) context.Context {
	if admit == nil {
		return ctx
	}
	return context.WithValue(ctx, evalAttemptAdmitKey{}, admit)
}

// AdmitAdditionalEvalAttempt charges one dispatch + hourly budget slot before an AsyncEvaluator
// executes a retry or model-fallback request. Returns nil when no admitter is attached to ctx.
func AdmitAdditionalEvalAttempt(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	admit, _ := ctx.Value(evalAttemptAdmitKey{}).(func(context.Context) error)
	if admit == nil {
		return nil
	}
	return admit(ctx)
}

// AsyncEvaluator decouples optional asynchronous session scoring from request transport.
type AsyncEvaluator interface {
	Evaluate(ctx context.Context, snap ClusterSnapshot) (EvaluatorVerdict, error)
}

// RubricAwareEvaluator is optionally implemented by AsyncEvaluator implementations that accept
// per-policy rubric strings loaded from YAML policy files.
type RubricAwareEvaluator interface {
	WithRubrics(rubrics []string) AsyncEvaluator
}

// PolicyRubricAwareEvaluator is optionally implemented by AsyncEvaluator implementations that
// accept both sequential `evaluator_rubrics` and structured `structured_rubrics` from a PolicySubset.
type PolicyRubricAwareEvaluator interface {
	WithPolicyRubrics(rubrics []string, structuredRubrics map[string]StructuredRubricSpec) AsyncEvaluator
}

// ModelSwitchableEvaluator is optionally implemented by AsyncEvaluator implementations that support
// per-policy `evaluator_model` overrides while preserving shared fallback models.
type ModelSwitchableEvaluator interface {
	WithModel(modelOverride string) (AsyncEvaluator, error)
}
