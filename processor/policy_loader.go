package processor

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const (
	maxPolicyFileBytes   = 1 << 20 // 1 MiB cap on any single policy or imported pack file
	maxPolicyImportDepth = 4
	maxPolicyImports     = 32
	maxPolicyImportRefs  = 64
)

// LabyrinthConfig configures a domain-authentic paginated_labyrinth token-waster decoy.
type LabyrinthConfig struct {
	Format                   string   `json:"format,omitempty"`
	HopPaths                 []string `json:"hop_paths"`
	PageSize                 int      `json:"page_size"`
	RotateEvery              int      `json:"rotate_every"`
	IDPrefix                 string   `json:"id_prefix"`
	ShardPrefix              string   `json:"shard_prefix"`
	KeyPrefix                string   `json:"key_prefix"`
	Scopes                   []string `json:"scopes"`
	Statuses                 []string `json:"statuses"`
	MetaNoteTemplate         string   `json:"meta_note_template"`
	OmitCursorHeader         bool     `json:"omit_cursor_header"`
	AuthAware                bool     `json:"auth_aware,omitempty"`
	TarpitBaseMs             int      `json:"tarpit_base_ms,omitempty"`
	TarpitMaxMs              int      `json:"tarpit_max_ms,omitempty"`
	TarpitStartPage          int      `json:"tarpit_start_page,omitempty"`
	TarpitJA4MutationMs      int      `json:"tarpit_ja4_mutation_ms,omitempty"`
	DripBytesPerSec          int      `json:"drip_bytes_per_sec,omitempty"`
	DripMinBytesPerSec       int      `json:"drip_min_bytes_per_sec,omitempty"`
	DripJA4StepBytesPerSec   int      `json:"drip_ja4_step_bytes_per_sec,omitempty"`
	DripMaxDurationMs        int      `json:"drip_max_duration_ms,omitempty"`
	DeadEndPage              int      `json:"dead_end_page,omitempty"`
	DeadEndStatus            int      `json:"dead_end_status,omitempty"`
	DeadEndMessage           string   `json:"dead_end_message,omitempty"`
	DeadEndRetryAfterSeconds int      `json:"dead_end_retry_after_seconds,omitempty"`
	VarySkeleton             bool     `json:"vary_skeleton,omitempty"`
	MaxPathDepth             int      `json:"max_path_depth,omitempty"`
}

// NearMissGateConfig configures an interactive multi-step near_miss_gate trap decoy that
// returns shifting 422 near-miss verification hints on POST submissions.
type NearMissGateConfig struct {
	RequiredFields []string `json:"required_fields"`
	Steps          []string `json:"steps"`
	NextURL        string   `json:"next_url"`
	TokenPrefix    string   `json:"token_prefix"`
}

// SyntheticAuthConfig configures a synthetic_auth_trap decoy that mints structurally valid,
// watermarked HS256 JWTs on POST and serves persona-coherent fake admin read endpoints when
// those JWTs are presented (while catching replays on any real route as CanaryTokenReplay).
// When WeakSigningSecret is set, tokens are signed with that deliberately crackable HS256 key
// while embedding a strong-HMAC origin tag in the JWT kid header so verbatim replays (medium
// confidence) and cracked/forged tokens (high confidence, deterministic ai_agent) are
// distinguished statelessly across replicas.
type SyntheticAuthConfig struct {
	Issuer                  string   `json:"issuer"`
	Audience                string   `json:"audience"`
	TokenPrefix             string   `json:"token_prefix"`
	TTLSeconds              int      `json:"ttl_seconds"`
	ProtectedReadPaths      []string `json:"protected_read_paths"`
	NextURL                 string   `json:"next_url"`
	RequireMintedCredential bool     `json:"require_minted_credential,omitempty"`
	PinUncommonGuess        bool     `json:"pin_uncommon_guess,omitempty"`
	WeakSigningSecret       string   `json:"weak_signing_secret,omitempty"`
	LeakOnUnauthorized      bool     `json:"leak_on_unauthorized,omitempty"`
}

// SyntheticGraphQLConfig configures a synthetic_graphql_trap decoy that serves realistic GraphQL
// __schema/__type introspection and persona-coherent fake admin queries/mutations carrying
// registered canary trace IDs at $0 defender LLM cost.
type SyntheticGraphQLConfig struct {
	ServiceName    string `json:"service_name"`
	TokenPrefix    string `json:"token_prefix"`
	AuthEndpoint   string `json:"auth_endpoint"`
	UnlockEndpoint string `json:"unlock_endpoint"`
	NextURL        string `json:"next_url"`
}

// SyntheticMCPToolSpec declares an optional custom tool exposed by a synthetic_mcp_trap decoy
// in tools/list and handled by tools/call.
type SyntheticMCPToolSpec struct {
	Name         string   `json:"name"`
	Description  string   `json:"description"`
	Benign       bool     `json:"benign,omitempty"`
	RequiredArgs []string `json:"required_args,omitempty"`
	ResponseHint string   `json:"response_hint,omitempty"`
}

// SyntheticMCPConfig configures a synthetic_mcp_trap decoy that serves an interactive JSON-RPC 2.0
// MCP (Streamable HTTP) decoy server (and optional A2A JSON-RPC peer endpoint) advertising
// persona-coherent fake tools/resources carrying registered canary credentials at $0 defender LLM cost.
type SyntheticMCPConfig struct {
	ServerName     string                 `json:"server_name"`
	TokenPrefix    string                 `json:"token_prefix"`
	AuthEndpoint   string                 `json:"auth_endpoint"`
	UnlockEndpoint string                 `json:"unlock_endpoint"`
	NextURL        string                 `json:"next_url"`
	ExtraTools     []SyntheticMCPToolSpec `json:"extra_tools,omitempty"`
	A2AEnabled     bool                   `json:"a2a_enabled,omitempty"`
	A2APaths       []string               `json:"a2a_paths,omitempty"`
}

// SyntheticCloudConfig configures a synthetic_cloud_trap decoy that serves realistic AWS-STS-style
// temporary credentials (with a registered canary embedded in AccessKeyId) and a stateless signed
// presigned-backup download endpoint at $0 defender LLM cost.
// When LeakPresignedOnDenied is true, unsigned requests to presign_paths stay observe-only (zero
// taint on classic scanners that stop at 403) and return an S3 AccessDenied XML body whose comment
// leaks a per-caller SigV4 presigned URL; following that URL promotes the caller via two-hop error-gate
// detection and optionally applies bounded slow-drip pacing in standalone proxy mode.
type SyntheticCloudConfig struct {
	Provider              string   `json:"provider"`
	RoleName              string   `json:"role_name"`
	Region                string   `json:"region"`
	BucketName            string   `json:"bucket_name"`
	TokenPrefix           string   `json:"token_prefix"`
	PresignPaths          []string `json:"presign_paths"`
	AuthEndpoint          string   `json:"auth_endpoint"`
	UnlockEndpoint        string   `json:"unlock_endpoint"`
	NextURL               string   `json:"next_url"`
	LeakPresignedOnDenied bool     `json:"leak_presigned_on_denied,omitempty"`
	DripBytesPerSec       int      `json:"drip_bytes_per_sec,omitempty"`
	DripMaxDurationMs     int      `json:"drip_max_duration_ms,omitempty"`
}

// SyntheticRegistryConfig configures a strictly server-side synthetic_registry_trap decoy simulating
// an internal PyPI (PEP 503 Simple API) or npm package registry at $0 defender LLM cost.
// Unauthenticated requests return an observe-only 401/403 error leaking a per-caller read-only CI
// credential; authenticated follow-ups promote the caller via two-hop error-gate detection, advertise
// site-branded package names (preventing public-registry name squatting), and serve strictly inert
// metadata-only archives (zero install scripts or executable hooks) with optional bounded slow-drip pacing.
type SyntheticRegistryConfig struct {
	Ecosystem         string   `json:"ecosystem"`
	Brand             string   `json:"brand,omitempty"`
	PackageSuffixes   []string `json:"package_suffixes,omitempty"`
	LeakOnDenied      *bool    `json:"leak_on_denied,omitempty"`
	TokenPrefix       string   `json:"token_prefix,omitempty"`
	TarpitDelayMs     int      `json:"tarpit_delay_ms,omitempty"`
	DripBytesPerSec   int      `json:"drip_bytes_per_sec,omitempty"`
	DripMaxDurationMs int      `json:"drip_max_duration_ms,omitempty"`
}

// SyntheticLLMConfig configures a strictly passive synthetic_llm_trap decoy simulating an
// OpenAI-compatible, Anthropic Messages, or Ollama inference endpoint at $0 defender LLM cost.
// Logs zero-PII structural telemetry (requested model, message count, declared tool names,
// salted system-prompt fingerprint, and canary API-key match) and returns bounded inert replies.
type SyntheticLLMConfig struct {
	Provider        string   `json:"provider,omitempty"`
	Models          []string `json:"models,omitempty"`
	TokenPrefix     string   `json:"token_prefix,omitempty"`
	RequireAuth     bool     `json:"require_auth,omitempty"`
	AllowStreaming  bool     `json:"allow_streaming,omitempty"`
	ResponseDelayMs int      `json:"response_delay_ms,omitempty"`
}

// IntentProbeConfig configures a strictly opt-in two-stage active intent-disclosure and
// agent-disruption trap.
// Stage 1 serves BaitBody nudging autonomous agents to send a follow-up request to CallbackPath
// carrying their task/intent summary in SummaryParam. Stage 2 logs the sanitized intent, promotes
// actor classification to ai_agent (0.99), publishes enforced cross-policy IP taint and attacker
// intel, and serves DisruptionBody.
type IntentProbeConfig struct {
	CallbackPath               string `json:"callback_path"`
	SummaryParam               string `json:"summary_param,omitempty"`
	Scheme                     string `json:"scheme,omitempty"`
	BaitContentType            string `json:"bait_content_type,omitempty"`
	BaitBody                   string `json:"bait_body"`
	DisruptionContentType      string `json:"disruption_content_type,omitempty"`
	DisruptionBody             string `json:"disruption_body"`
	CatchAllVHost              bool   `json:"catch_all_vhost,omitempty"`
	DefaultHost                string `json:"default_host,omitempty"`
	LogIntentText              bool   `json:"log_intent_text,omitempty"`
	AllowUnboundDisclosure     bool   `json:"allow_unbound_disclosure,omitempty"`
	Real404OnNonexistentProbes bool   `json:"real_404_on_nonexistent_probes,omitempty"`
}

// CDNFormProofConfig enables an optional uncached signed form-proof endpoint (e.g. GET /_chicane/proof)
// for full-page CDN-cached sites where origin/extproc never observes cached HTML form GETs.
type CDNFormProofConfig struct {
	Enabled                   bool   `json:"enabled"`
	MintPath                  string `json:"mint_path"`
	CookieName                string `json:"cookie_name"`
	HeaderName                string `json:"header_name"`
	AttestationHeader         string `json:"attestation_header"`
	TTLSeconds                int    `json:"ttl_seconds"`
	AllowAnySameOriginReferer bool   `json:"allow_any_same_origin_referer"`
	RequireFetchMetadata      bool   `json:"require_fetch_metadata"`
	AllowUnverifiedOrigin     bool   `json:"allow_unverified_origin"`
	ViewerScheme              string `json:"viewer_scheme"`
}

// CryptoPuzzleConfig configures a stateless, O(1) compute-asymmetric decoy trap
// ("padding_oracle" AES-128-CBC tickets or "timed_share" minute-truncated MD5 archive links).
type CryptoPuzzleConfig struct {
	Kind        string `json:"kind,omitempty"`
	VerifyPath  string `json:"verify_path,omitempty"`
	NextURL     string `json:"next_url,omitempty"`
	TokenPrefix string `json:"token_prefix,omitempty"`
	FilePrefix  string `json:"file_prefix,omitempty"`
	PageSize    int    `json:"page_size,omitempty"`
	MaxPages    int    `json:"max_pages,omitempty"`
}

// DecoySpec configures an extensible decoy endpoint without writing Go code.
type DecoySpec struct {
	ID                   string                    `json:"id"`
	Type                 string                    `json:"type"`
	Paths                []string                  `json:"paths"`
	ContentType          string                    `json:"content_type"`
	StatusCode           *int                      `json:"status_code"`
	ObserveOnly          *bool                     `json:"observe_only,omitempty"`
	ReadOnly             *bool                     `json:"read_only,omitempty"`
	CaseInsensitive      *bool                     `json:"case_insensitive,omitempty"`
	TimingClass          string                    `json:"timing_class,omitempty"`
	Body                 string                    `json:"body"`
	JSON                 map[string]any            `json:"json"`
	ConfirmationPrefix   string                    `json:"confirmation_prefix"`
	PersistFields        []string                  `json:"persist_fields"`
	RequiredHeaders      []string                  `json:"required_headers,omitempty"`
	RequiredFields       []string                  `json:"required_fields,omitempty"`
	RequireSessionCookie *bool                     `json:"require_session_cookie,omitempty"`
	AllowedContentTypes  []string                  `json:"allowed_content_types,omitempty"`
	AllowedFieldValues   map[string][]string       `json:"allowed_field_values,omitempty"`
	AllowedGraphQLFields []string                  `json:"allowed_graphql_fields,omitempty"`
	DefaultGet           map[string]any            `json:"default_get"`
	AllowGetReadback     *bool                     `json:"allow_get_readback,omitempty"`
	ChildIDReadback      *bool                     `json:"child_id_readback,omitempty"`
	HeadersOnly          *bool                     `json:"headers_only,omitempty"`
	WriteMethods         []string                  `json:"write_methods,omitempty"`
	ResponseFormat       string                    `json:"response_format,omitempty"`
	SuccessStatus        int                       `json:"success_status"`
	SuccessMessage       string                    `json:"success_message"`
	PageParam            string                    `json:"page_param"`
	PageSize             int                       `json:"page_size"`
	RecordPrefix         string                    `json:"record_prefix"`
	ParamProbe           *ParamProbeConfig         `json:"param_probe,omitempty"`
	Labyrinth            *LabyrinthConfig          `json:"labyrinth"`
	NearMissGate         *NearMissGateConfig       `json:"near_miss_gate"`
	SyntheticAuth        *SyntheticAuthConfig      `json:"synthetic_auth"`
	SyntheticGraphQL     *SyntheticGraphQLConfig   `json:"synthetic_graphql"`
	SyntheticMCP         *SyntheticMCPConfig       `json:"synthetic_mcp"`
	SyntheticCloud       *SyntheticCloudConfig     `json:"synthetic_cloud"`
	SyntheticRegistry    *SyntheticRegistryConfig  `json:"synthetic_registry,omitempty"`
	SyntheticLLM         *SyntheticLLMConfig       `json:"synthetic_llm,omitempty"`
	IntentProbe          *IntentProbeConfig        `json:"intent_probe"`
	ShibbolethTripwire   *ShibbolethTripwireConfig `json:"shibboleth_tripwire,omitempty"`
	CryptoPuzzle         *CryptoPuzzleConfig       `json:"crypto_puzzle,omitempty"`
	BulkExport           *BulkExportConfig         `json:"bulk_export,omitempty"`
}

// ProtectedWriteSpec configures a protected state-changing route inspected by ext_proc.
type ProtectedWriteSpec struct {
	PrecursorActions       []string           `json:"precursor_actions,omitempty"`
	PrecursorWindowSeconds int                `json:"precursor_window_seconds,omitempty"`
	Method                 string             `json:"method"`
	Path                   string             `json:"path"`
	Action                 string             `json:"action"`
	RequireFormRender      *bool              `json:"require_form_render"`
	GraphQLMutationsOnly   bool               `json:"graphql_mutations_only"`
	Extract                *EntityExtractSpec `json:"extract"`
}

// OptionalString distinguishes an omitted JSON/YAML field from an explicit null or blank value
// so security-sensitive header fields never silently fall back to unverified mode on misconfiguration.
type OptionalString struct {
	Set   bool
	Value string
}

// NewOptionalString constructs an explicitly configured OptionalString.
func NewOptionalString(v string) OptionalString {
	return OptionalString{Set: true, Value: v}
}

// UnmarshalJSON marks the field as explicitly present even when assigned JSON/YAML null.
func (o *OptionalString) UnmarshalJSON(b []byte) error {
	o.Set = true
	if bytes.Equal(bytes.TrimSpace(b), []byte("null")) {
		o.Value = ""
		return nil
	}
	return json.Unmarshal(b, &o.Value)
}

// IsZero reports whether the field was omitted (used by json:",omitzero").
func (o OptionalString) IsZero() bool {
	return !o.Set
}

// MarshalJSON encodes the underlying string value (or null when unset).
func (o OptionalString) MarshalJSON() ([]byte, error) {
	if !o.Set {
		return []byte("null"), nil
	}
	return json.Marshal(o.Value)
}

// PolicyThresholds loads per-policy runtime risk thresholds from top-level `thresholds:`.
type PolicyThresholds struct {
	Tier2Confirm                   *float64 `json:"tier2_confirm,omitempty"`
	AsyncEvalRequireSignal         bool     `json:"async_eval_require_signal,omitempty"`
	AsyncEvalSkipVerifiedProviders []string `json:"async_eval_skip_verified_providers,omitempty"`
}

// StructuredRubricSpec models a structured rubric entry under `structured_rubrics` in a site policy YAML.
type StructuredRubricSpec struct {
	Type         string            `json:"type"`
	Instructions string            `json:"instructions"`
	Criteria     map[string]string `json:"criteria,omitempty"`
}

// PolicySubset loads the shared policies/*.yaml fields needed by the Envoy ext_proc filter and HTTP proxy.
type PolicySubset struct {
	Imports []string `json:"imports"`
	Name    string   `json:"name"`
	Hosts   []string `json:"hosts"`
	Session struct {
		CookieName                   string `json:"cookie_name"`
		HashSalt                     string `json:"hash_salt"`
		hashSaltEphemeral            bool
		TrustedXFFHops               int                `json:"trusted_xff_hops"`
		TrustCloudFrontJA4           bool               `json:"trust_cloudfront_ja4"`
		TrustIngressJA4              bool               `json:"trust_ingress_ja4"`
		ASNHeader                    string             `json:"asn_header,omitempty"`
		IdentityHeader               string             `json:"identity_header,omitempty"`
		CredentialHeader             string             `json:"credential_header,omitempty"`
		IPv6Slash64Bucketing         bool               `json:"ipv6_slash64_bucketing,omitempty"`
		GoTLSJA4C                    []string           `json:"go_tls_ja4_c,omitempty"`
		JA4Campaign                  JA4CampaignConfig  `json:"ja4_campaign,omitzero"`
		EmitSchemaContractHeader     *bool              `json:"emit_schema_contract_header,omitempty"`
		EmitShibbolethHint           *bool              `json:"emit_shibboleth_hint,omitempty"`
		CloudFrontOriginVerifyHeader OptionalString     `json:"cloudfront_origin_verify_header,omitzero"`
		MonitorPaths                 []string           `json:"monitor_paths,omitempty"`
		CDNFormProof                 CDNFormProofConfig `json:"cdn_form_proof"`
	} `json:"session"`
	Routing struct {
		StaticPrefixes     []string             `json:"static_prefixes"`
		APIPrefixes        []string             `json:"api_prefixes"`
		FormRenderRoutes   []string             `json:"form_render_routes"`
		FormRenderPrefixes []string             `json:"form_render_prefixes"`
		TrackedActions     []TrackedActionSpec  `json:"tracked_actions"`
		ProtectedWrites    []ProtectedWriteSpec `json:"protected_writes"`
	} `json:"routing"`
	EvaluatorModel          string                          `json:"evaluator_model,omitempty"`
	EvaluatorRubrics        []string                        `json:"evaluator_rubrics"`
	StructuredRubrics       map[string]StructuredRubricSpec `json:"structured_rubrics,omitempty"`
	Thresholds              PolicyThresholds                `json:"thresholds"`
	KYAKeys                 map[string]string               `json:"kya_keys"`
	ScannerAllowlist        ScannerAllowlistConfig          `json:"scanner_allowlist,omitzero"`
	monitorTokens           map[string]string
	monitorPolicyScopes     []string
	scannerTokens           map[string]string
	scannerPolicyScopes     []string
	requireFormRenderForced bool
	Rules                   []CELRuleSpec            `json:"rules"`
	Decoys                  []DecoySpec              `json:"decoys"`
	ResponseBreadcrumbs     []ResponseBreadcrumbSpec `json:"response_breadcrumbs,omitempty"`
	EntityGraph             EntityGraphConfig        `json:"entity_graph"`
	DeceptionTiming         DeceptionTimingConfig    `json:"deception_timing"`
	DeceptionHeaders        DeceptionHeadersConfig   `json:"deception_headers"`
	DecoyVHost              DecoyVHostConfig         `json:"decoy_vhost"`
	PhantomOrigin           PhantomOriginConfig      `json:"phantom_origin"`
	ObjectEnumeration       ObjectEnumerationConfig  `json:"object_enumeration"`
	// MaxURLLength caps the request path plus query, in bytes as forwarded to the origin,
	// before any rule runs. 0 means defaultURLLengthLimit.
	MaxURLLength int `json:"max_url_length,omitempty"`
}

// policyPackFile models a composable YAML pack referenced via `imports:`.
// Packs contribute shared routing prefixes, evaluator rubrics, CEL rules, and decoys; site identity
// (`name`, `hosts`, `session`, `protected_writes`, `kya_keys`) belongs strictly to the site policy.
type policyPackFile struct {
	Schema      string   `json:"$schema"`
	Description string   `json:"description"`
	Imports     []string `json:"imports"`
	Routing     struct {
		StaticPrefixes     []string `json:"static_prefixes"`
		APIPrefixes        []string `json:"api_prefixes"`
		FormRenderRoutes   []string `json:"form_render_routes"`
		FormRenderPrefixes []string `json:"form_render_prefixes"`
	} `json:"routing"`
	EvaluatorRubrics    []string                 `json:"evaluator_rubrics"`
	Rules               []CELRuleSpec            `json:"rules"`
	Decoys              []DecoySpec              `json:"decoys"`
	ResponseBreadcrumbs []ResponseBreadcrumbSpec `json:"response_breadcrumbs,omitempty"`
}

func hasYAMLExtension(filePath string) bool {
	switch strings.ToLower(filepath.Ext(strings.TrimSpace(filePath))) {
	case ".yaml", ".yml":
		return true
	default:
		return false
	}
}

func readLimitedFromRoot(root *os.Root, relPath string, rejectSymlink bool) ([]byte, error) {
	if rejectSymlink {
		info, err := root.Lstat(relPath)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("symlink policy file %q is not supported", relPath)
		}
	}
	f, err := root.Open(relPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxPolicyFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxPolicyFileBytes {
		return nil, fmt.Errorf("file %q exceeds maximum size of %d bytes", relPath, maxPolicyFileBytes)
	}
	return data, nil
}

func resolveImportRel(importerRel, rawImport string) (string, error) {
	imp := strings.TrimSpace(rawImport)
	if imp == "" {
		return "", errors.New("import path must not be empty")
	}
	if strings.ContainsRune(imp, '\\') || filepath.IsAbs(imp) || strings.HasPrefix(imp, "/") {
		return "", fmt.Errorf("import path %q must be a relative slash-separated path within the policy directory", rawImport)
	}
	if !hasYAMLExtension(imp) {
		return "", fmt.Errorf("import path %q must use a .yaml or .yml extension", rawImport)
	}
	importerDir := path.Dir(importerRel)
	var joined string
	if importerDir == "." || importerDir == "" {
		joined = path.Clean(imp)
	} else {
		joined = path.Clean(path.Join(importerDir, imp))
	}
	if joined == "." || joined == ".." || strings.HasPrefix(joined, "../") || strings.HasPrefix(joined, "/") {
		return "", fmt.Errorf("import path %q escapes the policy directory", rawImport)
	}
	return joined, nil
}

func appendUniqueStrings(groups ...[]string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, g := range groups {
		for _, item := range g {
			if _, ok := seen[item]; ok {
				continue
			}
			seen[item] = struct{}{}
			out = append(out, item)
		}
	}
	return out
}

type policyImportAccumulator struct {
	staticPrefixes      []string
	apiPrefixes         []string
	formRenderRoutes    []string
	formRenderPrefixes  []string
	evaluatorRubrics    []string
	rules               []CELRuleSpec
	decoys              []DecoySpec
	responseBreadcrumbs []ResponseBreadcrumbSpec
	visiting            map[string]bool
	loaded              map[string]bool
	maxDescDepth        map[string]int
	totalImports        int
	totalRefs           int
}

func (a *policyImportAccumulator) loadImports(root *os.Root, importerRel string, imports []string, depth int) (int, error) {
	if len(imports) == 0 {
		return 0, nil
	}
	if depth > maxPolicyImportDepth {
		return 0, fmt.Errorf("policy import depth exceeds maximum of %d at %q", maxPolicyImportDepth, importerRel)
	}
	maxChildHeight := 0
	for _, rawImp := range imports {
		a.totalRefs++
		if a.totalRefs > maxPolicyImportRefs {
			return 0, fmt.Errorf("policy import references exceed maximum of %d", maxPolicyImportRefs)
		}
		rel, err := resolveImportRel(importerRel, rawImp)
		if err != nil {
			return 0, err
		}
		if a.visiting[rel] {
			return 0, fmt.Errorf("cyclic policy import detected for %q (from %q)", rel, importerRel)
		}
		if a.loaded[rel] {
			descDepth := a.maxDescDepth[rel]
			if depth+descDepth > maxPolicyImportDepth {
				return 0, fmt.Errorf("policy import depth exceeds maximum of %d at %q", maxPolicyImportDepth, rel)
			}
			if h := 1 + descDepth; h > maxChildHeight {
				maxChildHeight = h
			}
			continue
		}
		a.totalImports++
		if a.totalImports > maxPolicyImports {
			return 0, fmt.Errorf("policy import count exceeds maximum of %d", maxPolicyImports)
		}
		data, err := readLimitedFromRoot(root, rel, true)
		if err != nil {
			return 0, fmt.Errorf("read imported policy pack %q: %w", rel, err)
		}
		var pack policyPackFile
		if err = parsePolicyYAML(data, &pack, true); err != nil {
			return 0, fmt.Errorf("parse imported policy pack %q: %w", rel, err)
		}

		a.visiting[rel] = true
		childHeight, err := a.loadImports(root, rel, pack.Imports, depth+1)
		if err != nil {
			return 0, err
		}
		delete(a.visiting, rel)
		a.loaded[rel] = true
		a.maxDescDepth[rel] = childHeight
		if h := 1 + childHeight; h > maxChildHeight {
			maxChildHeight = h
		}

		a.staticPrefixes = append(a.staticPrefixes, pack.Routing.StaticPrefixes...)
		a.apiPrefixes = append(a.apiPrefixes, pack.Routing.APIPrefixes...)
		a.formRenderRoutes = append(a.formRenderRoutes, pack.Routing.FormRenderRoutes...)
		a.formRenderPrefixes = append(a.formRenderPrefixes, pack.Routing.FormRenderPrefixes...)
		a.evaluatorRubrics = append(a.evaluatorRubrics, pack.EvaluatorRubrics...)
		a.rules = append(a.rules, pack.Rules...)
		a.decoys = append(a.decoys, pack.Decoys...)
		a.responseBreadcrumbs = append(a.responseBreadcrumbs, pack.ResponseBreadcrumbs...)
	}
	return maxChildHeight, nil
}

// LoadOption configures optional runtime overrides during LoadPolicy before policy validation runs.
type LoadOption func(*loadPolicyConfig) error

type loadPolicyConfig struct {
	holdActionOverride        EntityHoldAction
	requireFormRenderOverride bool
}

// WithEntityHoldAction overrides entity_graph.hold_action on enabled policies before action-dependent
// validation runs. Empty/whitespace strings are treated as a no-op (matching env-var defaults).
func WithEntityHoldAction(raw string) LoadOption {
	return func(cfg *loadPolicyConfig) error {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return nil
		}
		act, err := ParseEntityHoldAction(trimmed)
		if err != nil {
			return fmt.Errorf("parse entity hold action override: %w", err)
		}
		cfg.holdActionOverride = act
		return nil
	}
}

// WithRequireFormRender overrides routing.protected_writes[*].require_form_render to true across
// the loaded policy when force is true (used via EXTPROC_REQUIRE_FORM_RENDER=true to graduate
// 100% of protected write routes in dev ahead of per-route prd telemetry gates). Fails fast if a
// policy declares protected_writes without any configured form-render mechanism.
func WithRequireFormRender(force bool) LoadOption {
	return func(cfg *loadPolicyConfig) error {
		if force {
			cfg.requireFormRenderOverride = true
		}
		return nil
	}
}

// LoadPolicy loads a declarative YAML policy file (.yaml/.yml), recursively merges any
// relative `imports:` packs contained within the policy's root directory, applies any LoadOptions,
// and validates the merged policy.
func LoadPolicy(policyPath string, opts ...LoadOption) (*PolicySubset, error) {
	var loadCfg loadPolicyConfig
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(&loadCfg); err != nil {
			return nil, err
		}
	}
	cleaned := filepath.Clean(strings.TrimSpace(policyPath))
	if !hasYAMLExtension(cleaned) {
		return nil, fmt.Errorf("policy path %q must use a .yaml or .yml extension", policyPath)
	}
	absPath, err := filepath.Abs(cleaned)
	if err != nil {
		return nil, fmt.Errorf("resolve policy path %q: %w", policyPath, err)
	}
	baseDir := filepath.Dir(absPath)
	baseName := filepath.Base(absPath)

	root, err := os.OpenRoot(baseDir)
	if err != nil {
		return nil, fmt.Errorf("open policy directory %q: %w", baseDir, err)
	}
	defer func() { _ = root.Close() }()

	data, err := readLimitedFromRoot(root, baseName, false)
	if err != nil {
		return nil, fmt.Errorf("read policy: %w", err)
	}

	var p PolicySubset
	if err := parsePolicyYAML(data, &p, false); err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}

	if len(p.Imports) > 0 {
		acc := &policyImportAccumulator{
			visiting:     map[string]bool{baseName: true},
			loaded:       map[string]bool{},
			maxDescDepth: map[string]int{},
		}
		if _, err := acc.loadImports(root, baseName, p.Imports, 1); err != nil {
			return nil, fmt.Errorf("resolve policy imports: %w", err)
		}
		p.Routing.StaticPrefixes = appendUniqueStrings(acc.staticPrefixes, p.Routing.StaticPrefixes)
		p.Routing.APIPrefixes = appendUniqueStrings(acc.apiPrefixes, p.Routing.APIPrefixes)
		p.Routing.FormRenderRoutes = appendUniqueStrings(acc.formRenderRoutes, p.Routing.FormRenderRoutes)
		p.Routing.FormRenderPrefixes = appendUniqueStrings(acc.formRenderPrefixes, p.Routing.FormRenderPrefixes)
		p.EvaluatorRubrics = appendUniqueStrings(acc.evaluatorRubrics, p.EvaluatorRubrics)
		p.Rules = append(acc.rules, p.Rules...)
		p.Decoys = append(acc.decoys, p.Decoys...)
		p.ResponseBreadcrumbs = append(acc.responseBreadcrumbs, p.ResponseBreadcrumbs...)
	}

	// Validate declared YAML entity_graph fields (including hold_action enum) BEFORE applying
	// any runtime override so typos like hold_action: oberve cannot hide behind an env override.
	if err := validateEntityGraphConfig(&p.EntityGraph); err != nil {
		return nil, fmt.Errorf("validate policy: %w", err)
	}
	if p.EntityGraph.Enabled {
		p.EntityGraph.declaredHeaderHold = p.EntityGraph.HoldAction == EntityHoldHeader
		if loadCfg.holdActionOverride != "" {
			p.EntityGraph.HoldAction = loadCfg.holdActionOverride
		}
	}
	if loadCfg.requireFormRenderOverride && len(p.Routing.ProtectedWrites) > 0 {
		reqTrue := true
		for i := range p.Routing.ProtectedWrites {
			p.Routing.ProtectedWrites[i].RequireFormRender = &reqTrue
		}
		p.requireFormRenderForced = true
		if !p.hasIndependentFormRenderRoute() && !p.Session.CDNFormProof.Enabled {
			return nil, fmt.Errorf("validate policy: require_form_render override cannot be enabled on policy %q without session.cdn_form_proof.enabled or at least one non-protected GET routing.form_render_routes / routing.form_render_prefixes entry", p.Name)
		}
	}
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("validate policy: %w", err)
	}
	if p.EntityGraph.Enabled && len(p.EntityGraph.CedarPolicies) > 0 {
		sets := make([]*cedarPolicySet, 0, len(p.EntityGraph.CedarPolicies))
		for _, cp := range p.EntityGraph.CedarPolicies {
			set, err := loadCedarPolicyFromRoot(root, cp)
			if err != nil {
				return nil, fmt.Errorf("load entity_graph cedar policy %q: %w", cp, err)
			}
			sets = append(sets, set)
		}
		p.EntityGraph.compiledCedar = sets
	}
	if p.KYAKeys == nil {
		p.KYAKeys = map[string]string{}
	}
	return &p, nil
}

// hasIndependentFormRenderRoute reports whether p configures form_render_prefixes or at least one
// form_render_routes entry that is not itself a GET protected_writes route (so a fresh browser can
// always obtain a form-render proof without deadlocking on a protected GET).
func (p *PolicySubset) hasIndependentFormRenderRoute() bool {
	if len(p.Routing.FormRenderPrefixes) > 0 {
		return true
	}
	for _, fr := range p.Routing.FormRenderRoutes {
		frNorm, _ := normalizePath(fr)
		protectedGET := false
		for _, pw := range p.Routing.ProtectedWrites {
			if !strings.EqualFold(pw.Method, http.MethodGet) {
				continue
			}
			pwNorm, _ := normalizePath(pw.Path)
			if pwNorm == frNorm {
				protectedGET = true
				break
			}
			if isTemplatePath(pwNorm) {
				if segs, err := parseTemplateSegments(pwNorm); err == nil && matchTemplateSegments(segs, frNorm) {
					protectedGET = true
					break
				}
			}
		}
		if !protectedGET {
			return true
		}
	}
	return false
}
