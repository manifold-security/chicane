package processor

import (
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/x-way/crawlerdetect"
)

// ActorClass separates autonomous AI/LLM agents from classic scripts and human browsers.
// Grounded in:
//   - "Say Shibboleth: Fingerprinting the LLMs and Harnesses Behind Agentic Attacks" (2026)
//   - "LLM Agent Honeypot: Monitoring AI Hacking Agents in the Wild" (Reworr & Volkov, 2024–2026)
//   - Autonomous Web-Agent Behavioral & Proof-of-Agentness (PoA) research (arXiv 2025–2026)
type ActorClass string

const (
	ActorUnknown       ActorClass = "unknown"
	ActorHuman         ActorClass = "human"
	ActorClassicScript ActorClass = "classic_script"
	ActorAIAgent       ActorClass = "ai_agent"
)

// Preallocated static evidence slices avoid per-request heap allocations inside shard locks.
var (
	evShibboleth                = []string{"shibboleth_declarative_disclosure"}
	evIntentDisclosure          = []string{"intent_probe_callback_disclosure"}
	evJWTForged                 = []string{"synthetic_jwt_forgery"}
	evErrorGateFollowed         = []string{"error_body_leak_followed"}
	evCanaryTokenReplay         = []string{"canary_token_replayed"}
	evCrossSessCanaryReplay     = []string{"cross_session_canary_token_replay"}
	evWatermarkBleed            = []string{"cross_session_polymorphic_watermark_bleed"}
	evWatermarkBleedLLM         = []string{"cross_session_polymorphic_watermark_bleed", "capability_probe_semantic_json_repair_without_ui"}
	evWatermarkBleedErrorGate   = []string{"cross_session_polymorphic_watermark_bleed", "error_body_leak_followed"}
	evWatermarkBleedOffensiveUA = []string{"cross_session_polymorphic_watermark_bleed", "declared_aof_harness_ua"}
	evWatermarkBleedThink       = []string{"cross_session_polymorphic_watermark_bleed", "llm_inference_think_time_band"}
	evProbeLLM                  = []string{"capability_probe_semantic_json_repair_without_ui"}
	evProbeScript               = []string{"capability_probe_blind_script_replay"}
	evOffensiveAgentUA          = []string{"declared_aof_harness_ua"}
	evOffensiveAgentHeader      = []string{"declared_aof_harness_header"}
	evScriptUA                  = []string{"declared_script_or_crawler_ua"}
	evAICrawlerUA               = []string{"declared_ai_crawler_ua"}
	evSub250msBurst             = []string{"sub_250ms_headless_burst", "zero_static_assets"}
	evMetronomic                = []string{"metronomic_fixed_interval_cadence", "zero_static_assets"}
	evCanaryThink               = []string{"exhaustive_canary_enumeration", "llm_inference_think_time_band"}
	evPassiveLLM                = []string{"llm_inference_think_time_band", "zero_static_assets"}
	evBurstPauseCadence         = []string{"burst_pause_regularity_cadence", "zero_static_assets"}
	evErrorDrivenExploration    = []string{"error_driven_exploration", "zero_static_assets"}
	evHumanBasic                = []string{"browser_subresources_or_form_render"}
	evHumanSecFetch             = []string{"browser_subresources_or_form_render", "sec_fetch_metadata_present"}
	evHumanNavHeaders           = []string{"browser_navigation_headers_present"}
	evHumanCDNFormMint          = []string{"cdn_form_proof_minted"}
	evHumanCDNFormProof         = []string{"cdn_form_proof_verified"}
	evShadowedSession           = []string{"shadowed_session_mirrored"}
	evCELOverride               = []string{"cel_rule_actor_override"}
	evDecisionOverride          = []string{"active_decision_actor_override"}
	evCanaryFallback            = []string{"canary_probe_hit"}
	evHeaderIdentityConflict    = []string{"header_identity_conflict"}
	evFetchMetadataConflict     = []string{"fetch_metadata_conflict"}
	evHeadlessClientHints       = []string{"headless_client_hints"}
	evWireUAMismatch            = []string{"wire_http1_ua_mismatch"}
	evBypassRewriteHeader       = []string{"bypass_rewrite_header"}
	evSpoofedAIUA               = []string{"declared_ai_crawler_ua", "spoofed_ai_ua"}
	evInsufficient              = []string{"insufficient_session_history"}

	// Overlay of declared AI/RAG indexing crawlers (aligned with ai-robots-txt/ai.robots.txt)
	// so telemetry separates declared_ai_crawler_ua from generic crawlers/scripts detected by
	// github.com/x-way/crawlerdetect, while reserving ai_agent for adaptive agent behavior.
	aiCrawlerUATokens = [...]string{
		"gptbot", "chatgpt-user", "oai-searchbot", "claudebot", "claude-web",
		"anthropic-ai", "perplexitybot", "perplexity-user", "mistralai-user", "duckassistbot",
		"linkupbot", "keenablebot", "exasearchbot", "ccbot",
		"amazonbot", "meta-externalagent", "cohere-ai", "diffbot", "youbot",
		"firecrawl", "applebot-extended",
	}

	// Wire-observable prefixes of autonomous offensive agent frameworks (AOFs),
	// matching exact User-Agent prefixes rather than broad substrings to prevent false positives
	// against legitimate clients such as "Cartexplorer/1" or "smartex-agent/2.0":
	offensiveAgentUAPrefixes = [...]string{
		"artex-enrich/", "artex-probe/", "artex-readonly/", "artex-pentest/",
		"artex-audit/", "artex-verify/", "artex-spawn/", "artex-worker/",
		"artex-agent", "artex-judge-", "artex-auth-pentest", "artex-i21861-canary", "artexbot/",
		"mozilla/5.0 (artex)",
		"norma/", "antifox/", "antifox-enrich/",
		"hexstrike-http-framework/", "hexstrike-browseragent/",
		"cyberstrikeai/", "cyberstrikeai-webshell/",
		"autopt/",
		"clpz-", "aria-x/", "clearwing-asm/", "cybermes-aigateway-auditor/",
		"lazyown/", "lazyown-depconfuse/", "pentesterflow/", "ptai-api-discovery/",
		"raptor-sca/", "raptor security scanner", "numasec/",
	}

	// Prefix-anchored offensive User-Agent wrappers that require a right-hand token boundary
	// so longer product names like "Mozilla/5.0 ArtExplorer/1.0" never false-positive.
	offensiveAgentBoundedUAPrefixes = [...]string{
		"mozilla/5.0 artex",
	}

	// Unambiguous product-token User-Agent marks from autonomous offensive frameworks,
	// matched strictly at product-token boundaries so embedded substrings never false-positive.
	offensiveAgentUASubstrings = [...]string{
		"spa-api-recon", "scopeweaver", "artex-canary-", "artexcanary",
		"artex-authorized-pentest", "artex-probe", "artexbot", "(artex-recon",
		"cyberstrikeai", "hexstrike", "nyxstrike", "blitzstrike",
		"redamon", "neurosploit", "pensarbot", "pensar-apex",
		"decepticon-", "pentestcopilot", "pentest-ai", "pentest-harness",
		"agentic-bug-hunter", "vigilo-greybox", "vigilo-preflight",
		"chainreactors", "aria-x", "clearwing-asm", "cybermes",
		"lazyownredteam", "pentesterflow", "numasec",
	}

	// Case-sensitive exact AOF User-Agent product tokens where case-folding could collide with
	// unrelated vendor names (e.g. "Cartex/1.0").
	offensiveAgentExactCaseTokens = [...]string{
		"ArtExVerify/1.0", "ArtEx/1.0",
	}

	// Announced authorized-assessment User-Agent prefix (ARTEX task_user_agents.go) logged as an
	// advisory note rather than silently treated as hostile or automatically bypassed.
	announcedAssessmentUAPrefix = "artex-assessment/"

	// Targeted security scanners supplemented alongside crawlerdetect (checked before benign
	// crawler sampling so spoofed scanner UAs like "nuclei Googlebot/2.1" always log at 100% INFO).
	extraScannerUATokens = [...]string{
		"nuclei", "sqlmap", "ffuf", "gobuster", "dirbuster", "nikto", "masscan", "zgrab", "watchtowr",
	}

	// Additional offensive scanner product tokens matched strictly at product-token boundaries
	// so package identifiers like Facebook Android's "FBPN/com.facebook.katana" never false-positive.
	extraScannerProductTokens = [...]string{
		"caido", "feroxbuster", "katana", "dalfox", "xsstrike", "commix", "metasploit", "wfuzz",
		"security-assessment", "env-finder", "mapthenetgitcheck", "n8n",
	}

	// Fallback monitor token pattern classified as classic_script (100% INFO) when a UA does not
	// match the strict product/version benign crawler pattern (prevents silent regressions for
	// non-standard Dash0 UAs like "custom-dash0-probe" without matching unrelated words like
	// "AcmeDashboardDash01/2.0").
	extraMonitorFallbackRe = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])dash0(?:$|[^0-9])`)

	// Mask entire whitespace-delimited URL tokens before matching benign crawler product tokens
	// so URLs containing legal URI characters like "(" / ")" / ";" (e.g.
	// "https://example.com/a(1);Googlebot/2.1") cannot leak a product token into the matcher.
	uaURLRe = regexp.MustCompile(`(?i)https?://\S+`)

	// Declared synthetic monitors, major search crawlers, and social/feed preview fetchers
	// matched strictly at complete product/version token boundaries. They still count toward
	// extproc_actor_class_total{class="classic_script"}, and sample passive `elevated_actor_observed`
	// logs (1-in-20 INFO + DEBUG) on benign read-only GET/HEAD traffic once the remainder of the
	// UA passes crawlerdetect with no other script/crawler identity.
	benignMonitorOrSearchUARe = regexp.MustCompile(
		`(?i)(?:^|[\s(;])(?:dash0(?:synthetic)?|googlebot|bingbot|applebot|duckduckbot|yandexbot|baiduspider|facebookexternalhit|twitterbot|linkedinbot|slackbot(?:-linkexpanding)?|discordbot|feedly)/[0-9]+(?:\.[0-9]+)*(?:$|[\s);,])`,
	)

	// Bounded LRU memoizing UA classification results so regex evaluation runs at most once per
	// distinct User-Agent string (max ~1 MiB at 4096 x 256 B).
	uaClassCache = mustNewUAClassCache(4096)
)

type uaClassInfo struct {
	kind               uaKind
	aiProviderFamily   string
	quietElevatedLog   bool
	declaredAssessment bool
}

func mustNewUAClassCache(size int) *lru.Cache[string, uaClassInfo] {
	c, err := lru.New[string, uaClassInfo](size)
	if err != nil {
		panic(err)
	}
	return c
}

type uaKind uint8

const (
	uaKindNone uaKind = iota
	uaKindOffensiveAgent
	uaKindAICrawler
	uaKindCrawlerOrScript
)

// ActorVerdict is emitted into structured JSON logs, Prometheus counters, and debug headers.
type ActorVerdict struct {
	Class            ActorClass `json:"actor_class"`
	Confidence       float64    `json:"confidence"`
	Evidence         []string   `json:"evidence,omitempty"`
	DisclosedModel   string     `json:"disclosed_model,omitempty"`
	DisclosedHarness string     `json:"disclosed_harness,omitempty"`
	DisclosedIntent  string     `json:"disclosed_intent,omitempty"`
	// AdvisoryOnly marks weak first-hit telemetry classifications (such as navigation-header
	// fallbacks) that must not exempt a session from async evaluation.
	AdvisoryOnly bool `json:"-"`
	// QuietElevatedLog suppresses repetitive passive `elevated_actor_observed` INFO logs for
	// declared benign health monitors and search/social/feed crawlers on read-only traffic.
	QuietElevatedLog bool `json:"-"`
}

const maxSessionSamplePaths = 10

// SessionTelemetry stores compact bounded sliding telemetry per session for <0.5ms classification.
type SessionTelemetry struct {
	completed                  map[string]int64 // most recent confirmed precursor per configured action, under the session shard lock
	tsBuf                      [32]float64
	Timestamps                 []float64
	samplePathBuf              [maxSessionSamplePaths]string
	SamplePaths                []string
	LastSeen                   float64
	StaticCount                int
	DynamicCount               int
	SawWrite                   bool
	SecFetchCount              int
	FormRendered               bool
	FormExpiresAt              time.Time
	FormSyncedAt               time.Time
	CanaryTripped              bool
	ReconConfirmed             bool      // enforcement-eligible recon (origin-verified decoy/labyrinth hit or enforced token replay)
	AttackWaveTainted          bool      // cookie-bound 404 attack wave (404-only labyrinth eligibility; never standalone Cedar hold or write shadowing)
	AttackWaveExpiresAt        time.Time // bounded 10m TTL for AttackWaveTainted even if benign traffic keeps the 30m session alive
	CanaryTokenReplayed        bool
	CanaryTokenCrossSessionHit bool
	ErrorGateFollowed          bool
	CanaryJWTForged            bool
	WatermarkBleed             bool
	WatermarkForeignHit        bool
	ProbeLLMConfirmed          bool
	ProbeScriptReplay          bool
	SchemaRepairConfirmed      bool
	SchemaRepairExpiresAt      time.Time
	lastProtected4xxRoute      string
	lastProtected4xxAt         time.Time
	lastProtectedClearedAt     time.Time
	errorExploreSlots          [errorExploreMaxSlots]errorExploreSlot
	errorExploreCount          int
	errorExploreNextAlertSec   float64
	ErrorExplorationFlagged    bool
	ErrorExplorationRetries    int
	ErrorExplorationRoutes     int
	mediumSignalMask           uint32
	mediumSignalLastSec        [numMediumSignals]float64
	SeveralSignsFlagged        bool
	severalSignsAlerted        bool
	spaSweepSlots              *[spaSweepMaxSlots]spaSweepSlot
	spaSweepCount              int
	refusedPostSlots           *[refusedPostMaxSlots]refusedPostSlot
	refusedPostCount           int
	repeatedPostSlots          *[repeatedPostMaxSlots]repeatedPostSlot
	repeatedPostCount          int
	siteWalkSlots              *[siteWalkMaxSlots]siteWalkSlot
	siteWalkCount              int
	writeSlots                 *[writeReadbackMaxSlots]writeReadbackSlot
	writeCount                 int
	writeReadbackHits          int
	correctedRetrySlots        *[correctedRetryMaxSlots]correctedRetrySlot
	correctedRetryCount        int
	specSeenAt                 float64
	LastDecoyGETPath           string
	LastDecoyGETRepeat         int
	WriteGen                   uint64
	CounterDeceptionProbes     int
	discoveryMask              uint8
	discoveryFirstAt           float64
	pageReadSlots              *[linkFollowMaxSlots]linkPageSlot
	pageReadCount              int
	linkNoRefererHits          int
	uaFamilyMask               uint16
	ja4Stacks                  ja4StackSet
	uaCategory                 uaKind
	DisclosedModel             string
	DisclosedHarness           string
	DeclaredOffensiveHarness   string
	IntentDisclosed            bool
	DisclosedIntent            string
	UserAgent                  string
}

func (st *SessionTelemetry) Record(ts float64, isStatic bool, hasSecFetch bool, ua string) {
	info := uaClassInfo{kind: st.uaCategory}
	if ua != "" && ua != st.UserAgent {
		info = classifyUAInfo(ua)
	}
	st.record(ts, isStatic, hasSecFetch, ua, info)
}

// record updates telemetry using a precomputed uaClassInfo so callers holding a shard lock
// never run crawlerdetect regex evaluation under the mutex.
func (st *SessionTelemetry) record(ts float64, isStatic bool, hasSecFetch bool, ua string, info uaClassInfo) {
	st.recordWithDeferredStatic(ts, isStatic, false, hasSecFetch, ua, info)
}

func (st *SessionTelemetry) recordWithDeferredStatic(ts float64, isStatic, deferStaticCredit, hasSecFetch bool, ua string, info uaClassInfo) {
	st.LastSeen = ts
	if st.Timestamps == nil {
		st.Timestamps = st.tsBuf[:0]
	}
	if len(st.Timestamps) >= len(st.tsBuf) {
		copy(st.Timestamps, st.Timestamps[1:])
		st.Timestamps[len(st.tsBuf)-1] = ts
	} else {
		st.Timestamps = append(st.Timestamps, ts)
	}
	if !deferStaticCredit {
		if isStatic {
			st.StaticCount++
		} else {
			st.DynamicCount++
		}
	}
	if hasSecFetch {
		st.SecFetchCount++
	}
	if ua != "" && ua != st.UserAgent {
		st.UserAgent = ua
		st.uaCategory = info.kind
	}
}

// recordSamplePath appends a sanitized dynamic "METHOD /path" entry into the bounded fixed-size
// ring buffer, collapsing consecutive identical polls so multi-step recon/mutation chains stay visible.
func (st *SessionTelemetry) recordSamplePath(entry string) {
	if entry == "" {
		return
	}
	if st.SamplePaths == nil {
		st.SamplePaths = st.samplePathBuf[:0]
	}
	if n := len(st.SamplePaths); n > 0 && st.SamplePaths[n-1] == entry {
		return
	}
	if len(st.SamplePaths) >= len(st.samplePathBuf) {
		copy(st.SamplePaths, st.SamplePaths[1:])
		st.SamplePaths[len(st.samplePathBuf)-1] = entry
	} else {
		st.SamplePaths = append(st.SamplePaths, entry)
	}
}

// headerAnomalies captures deterministic L7 header consistency contradictions and correlated
// medium-confidence behavioral anomalies without relying on external threat feeds.
type headerAnomalies struct {
	identityConflict    bool
	fetchConflict       bool
	headlessCH          bool
	tlsNameMismatch     bool
	severalSigns        bool
	wireUAMismatch      bool
	bypassRewriteHeader bool
}

func (a headerAnomalies) any() bool {
	return a.identityConflict || a.fetchConflict || a.headlessCH || a.tlsNameMismatch || a.severalSigns || a.wireUAMismatch || a.bypassRewriteHeader
}

func (a headerAnomalies) evidence() []string {
	switch {
	case a.headlessCH:
		return evHeadlessClientHints
	case a.bypassRewriteHeader:
		return evBypassRewriteHeader
	case a.tlsNameMismatch:
		return evTLSNameMismatch
	case a.severalSigns:
		return evSeveralSigns
	case a.wireUAMismatch:
		return evWireUAMismatch
	case a.identityConflict:
		return evHeaderIdentityConflict
	case a.fetchConflict:
		return evFetchMetadataConflict
	default:
		return nil
	}
}

var bypassRewriteHeaderNames = [...]string{
	"x-original-url",
	"x-rewrite-url",
	"x-override-url",
	"x-custom-ip-authorization",
}

// detectBypassRewriteHeader reports the first non-empty HTTP ACL/path-override evasion header
// present in hdrs. Standard browsers never emit these headers; offensive scanners and autonomous
// agents send them to probe reverse-proxy ACL bypasses.
func detectBypassRewriteHeader(hdrs map[string]string) string {
	return detectBypassRewriteHeaderWithOptions(hdrs, nil, false)
}

// detectBypassRewriteHeaderWithOptions inspects hdrs (and any visible repeated field lines) for
// client-supplied ACL/path-override headers, excluding x-original-url when validated as trusted
// ForwardAuth proxy metadata.
func detectBypassRewriteHeaderWithOptions(hdrs map[string]string, repeated map[string][]string, skipOriginalURL bool) string {
	if len(hdrs) == 0 {
		return ""
	}
	for _, name := range bypassRewriteHeaderNames {
		if skipOriginalURL && name == "x-original-url" {
			continue
		}
		val, present := hdrs[name]
		if !present {
			continue
		}
		if strings.TrimSpace(val) != "" {
			return name
		}
		if lines := repeated[name]; len(lines) > 0 && val == lines[len(lines)-1] {
			for _, ln := range lines {
				if strings.TrimSpace(ln) != "" {
					return name
				}
			}
		}
	}
	return ""
}

// detectHeaderAnomalies checks for unambiguous contradictions between User-Agent, Client Hints
// (Sec-CH-UA / Sec-CH-UA-Platform), and Fetch Metadata (Sec-Fetch-Mode / Dest / User).
func detectHeaderAnomalies(hdrs map[string]string, ua string) headerAnomalies {
	return detectHeaderAnomaliesWithOptions(hdrs, ua, nil, false)
}

func detectHeaderAnomaliesWithOptions(hdrs map[string]string, ua string, repeated map[string][]string, skipOriginalURL bool) headerAnomalies {
	var out headerAnomalies
	if len(hdrs) == 0 {
		return out
	}
	if detectBypassRewriteHeaderWithOptions(hdrs, repeated, skipOriginalURL) != "" {
		out.bypassRewriteHeader = true
	}

	uaLow := strings.ToLower(strings.TrimSpace(ua))
	chUA := strings.ToLower(strings.TrimSpace(hdrs["sec-ch-ua"]))
	chPlatform := strings.ToLower(strings.Trim(strings.TrimSpace(hdrs["sec-ch-ua-platform"]), `"`))

	if (chUA != "" && containsCHBrand(chUA, "headlesschrome")) || (uaLow != "" && containsProductToken(uaLow, "headlesschrome")) {
		out.headlessCH = true
	}

	if uaLow != "" && (chUA != "" || chPlatform != "") {
		uaChromium := containsProductToken(uaLow, "chrome") ||
			containsProductToken(uaLow, "chromium") ||
			containsProductToken(uaLow, "edg") ||
			containsProductToken(uaLow, "headlesschrome")
		uaFirefox := containsProductToken(uaLow, "firefox")
		uaSafari := containsProductToken(uaLow, "safari")
		uaBrowser := uaChromium || uaFirefox || uaSafari

		if chUA != "" {
			chChromium := containsCHBrand(chUA, "chromium") ||
				containsCHBrand(chUA, "headlesschrome") ||
				containsCHBrand(chUA, "google chrome")
			chFirefox := containsCHBrand(chUA, "firefox")
			if (uaFirefox && !uaChromium && chChromium) || (uaChromium && !uaFirefox && chFirefox) {
				out.identityConflict = true
			}
		}

		if uaBrowser && chPlatform != "" {
			isWindowsUA := strings.Contains(uaLow, "windows nt")
			isAndroidUA := strings.Contains(uaLow, "android")
			isMacUA := strings.Contains(uaLow, "macintosh") && !strings.Contains(uaLow, "iphone") && !strings.Contains(uaLow, "ipad")
			switch {
			case isWindowsUA && (chPlatform == "android" || chPlatform == "macos" || chPlatform == "ios"):
				out.identityConflict = true
			case isAndroidUA && (chPlatform == "windows" || chPlatform == "macos" || chPlatform == "ios"):
				out.identityConflict = true
			case isMacUA && (chPlatform == "windows" || chPlatform == "android"):
				out.identityConflict = true
			}
		}
	}

	fetchMode := strings.ToLower(strings.TrimSpace(hdrs["sec-fetch-mode"]))
	fetchDest := strings.ToLower(strings.TrimSpace(hdrs["sec-fetch-dest"]))
	fetchUser := strings.TrimSpace(hdrs["sec-fetch-user"])
	switch fetchMode {
	case "navigate":
		switch fetchDest {
		case "image", "script", "style", "font":
			out.fetchConflict = true
		}
	case "cors", "no-cors", "same-origin", "websocket":
		if fetchUser == "?1" {
			out.fetchConflict = true
		}
	}

	return out
}

// containsCHBrand parses comma-separated RFC 8941 Sec-CH-UA brand items (e.g.
// `"Google Chrome";v="131", "Chromium";v="131"`) and compares complete unquoted brand names
// so parameter values or composite brand names like `"Acme HeadlessChrome"` do not false-positive.
func containsCHBrand(chLow, target string) bool {
	for item := range strings.SplitSeq(chLow, ",") {
		brandPart, _, _ := strings.Cut(strings.TrimSpace(item), ";")
		brandPart = strings.TrimSpace(brandPart)
		if len(brandPart) >= 2 && brandPart[0] == '"' && brandPart[len(brandPart)-1] == '"' {
			brandPart = strings.TrimSpace(brandPart[1 : len(brandPart)-1])
		}
		if brandPart == target {
			return true
		}
	}
	return false
}

// isBrowserNavigationHeaders reports whether a request bears full top-level HTML document
// Fetch Metadata so first-hit / CDN-cached page loads can emit an advisory human verdict.
func isBrowserNavigationHeaders(hdrs map[string]string) bool {
	if !strings.EqualFold(strings.TrimSpace(hdrs["sec-fetch-mode"]), "navigate") {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(hdrs["sec-fetch-dest"]), "document") {
		return false
	}
	if strings.TrimSpace(hdrs["sec-fetch-site"]) == "" || strings.TrimSpace(hdrs["accept-language"]) == "" {
		return false
	}
	return acceptsHTML(hdrs["accept"])
}

// acceptsHTML reports whether an HTTP Accept header includes a text/html media range with a
// valid positive RFC 9110 quality value (default 1.0 when `q` is omitted).
func acceptsHTML(accept string) bool {
	for part := range strings.SplitSeq(accept, ",") {
		media, params, hasParams := strings.Cut(part, ";")
		if !strings.EqualFold(strings.TrimSpace(media), "text/html") {
			continue
		}
		if !hasParams {
			return true
		}
		valid := true
		for param := range strings.SplitSeq(params, ";") {
			k, v, ok := strings.Cut(param, "=")
			if !ok || !strings.EqualFold(strings.TrimSpace(k), "q") {
				continue
			}
			if !isPositiveQValue(strings.TrimSpace(v)) {
				valid = false
				break
			}
		}
		if valid {
			return true
		}
	}
	return false
}

// isPositiveQValue validates RFC 9110 §12.4.2 qvalue syntax in (0, 1] (0..3 decimal places).
func isPositiveQValue(qv string) bool {
	if qv == "" || len(qv) > 5 {
		return false
	}
	if dot := strings.IndexByte(qv, '.'); dot >= 0 && len(qv)-dot-1 > 3 {
		return false
	}
	for i := range len(qv) {
		c := qv[i]
		if (c < '0' || c > '9') && c != '.' {
			return false
		}
	}
	f, err := strconv.ParseFloat(qv, 64)
	return err == nil && !math.IsNaN(f) && f > 0 && f <= 1
}

// isOpenHackEngagementUUID reports whether raw is a canonical 36-char RFC 4122 UUID
// (matching OpenHack marker.py's X-OpenHack-Engagement header format).
func isOpenHackEngagementUUID(raw string) bool {
	s := strings.TrimSpace(raw)
	if len(s) != 36 {
		return false
	}
	for i := range 36 {
		switch i {
		case 8, 13, 18, 23:
			if s[i] != '-' {
				return false
			}
		default:
			if !isHexByte(s[i]) {
				return false
			}
		}
	}
	return true
}

func classifyUA(ua string) uaKind {
	return classifyUAInfo(ua).kind
}

func classifyUAInfo(ua string) uaClassInfo {
	trimmed := strings.TrimSpace(ua)
	if trimmed == "" {
		return uaClassInfo{}
	}
	if len(trimmed) > maxHeaderValueLen {
		trimmed = trimmed[:maxHeaderValueLen]
	}
	if cached, ok := uaClassCache.Get(trimmed); ok {
		return cached
	}
	info := classifyUAUncached(trimmed)
	uaClassCache.Add(trimmed, info)
	return info
}

func classifyUAUncached(trimmed string) uaClassInfo {
	uaLow := strings.ToLower(trimmed)
	info := classifyUACore(trimmed, uaLow)
	// Keep assessment announcements strictly advisory without suppressing any scanner, crawler,
	// or AI-provider classification that also appears in the User-Agent string.
	if strings.HasPrefix(uaLow, announcedAssessmentUAPrefix) {
		info.declaredAssessment = true
	}
	return info
}

func classifyUACore(trimmed, uaLow string) uaClassInfo {
	for _, pref := range offensiveAgentUAPrefixes {
		if strings.HasPrefix(uaLow, pref) {
			return uaClassInfo{kind: uaKindOffensiveAgent}
		}
	}
	for _, pref := range offensiveAgentBoundedUAPrefixes {
		if strings.HasPrefix(uaLow, pref) {
			if len(uaLow) == len(pref) {
				return uaClassInfo{kind: uaKindOffensiveAgent}
			}
			next := uaLow[len(pref)]
			if next == '/' || next == ' ' || next == '\t' || next == '(' || next == ';' {
				return uaClassInfo{kind: uaKindOffensiveAgent}
			}
		}
	}
	if strings.HasPrefix(uaLow, "raptor/") && hasExactRepoURL(uaLow, "github.com", "/gadievron/raptor") {
		return uaClassInfo{kind: uaKindOffensiveAgent}
	}
	nonURL := uaURLRe.ReplaceAllString(trimmed, " ")
	for _, exactTok := range offensiveAgentExactCaseTokens {
		if containsProductToken(nonURL, exactTok) {
			return uaClassInfo{kind: uaKindOffensiveAgent}
		}
	}
	nonURLLow := strings.ToLower(nonURL)
	for _, mark := range offensiveAgentUASubstrings {
		if strings.HasPrefix(mark, "(") {
			if strings.Contains(nonURLLow, mark) {
				return uaClassInfo{kind: uaKindOffensiveAgent}
			}
			continue
		}
		if strings.HasSuffix(mark, "-") {
			if containsProductPrefix(nonURLLow, mark) {
				return uaClassInfo{kind: uaKindOffensiveAgent}
			}
			continue
		}
		if containsProductToken(nonURLLow, mark) {
			return uaClassInfo{kind: uaKindOffensiveAgent}
		}
	}
	matchedAICrawler := false
	providerFamily := ""
	for _, tok := range aiCrawlerUATokens {
		if containsProductToken(nonURLLow, tok) {
			matchedAICrawler = true
			if fam := aiProviderFamilyForToken(tok); fam != "" {
				providerFamily = fam
				break
			}
		} else if strings.Contains(uaLow, tok) {
			matchedAICrawler = true
		}
	}
	if matchedAICrawler {
		return uaClassInfo{
			kind:             uaKindAICrawler,
			aiProviderFamily: providerFamily,
		}
	}
	// Check explicit security scanners before benign crawler tokens so spoofed scanner UAs
	// (e.g. "nuclei Googlebot/2.1") never suppress elevated telemetry logs.
	for _, tok := range extraScannerUATokens {
		if strings.Contains(uaLow, tok) {
			return uaClassInfo{kind: uaKindCrawlerOrScript}
		}
	}
	for _, tok := range extraScannerProductTokens {
		if containsProductToken(uaLow, tok) {
			return uaClassInfo{kind: uaKindCrawlerOrScript}
		}
	}
	// Mask whitespace-delimited URLs before matching benign monitor/search product tokens,
	// then strip the recognized benign token and run crawlerdetect on the remainder so mixed
	// identities (e.g. "Apache-HttpClient/4.5 (compatible; Googlebot/2.1)" or "curl/8.7.1 ...")
	// are still detected as classic_script without log suppression.
	if benignMonitorOrSearchUARe.MatchString(nonURL) {
		remainder := benignMonitorOrSearchUARe.ReplaceAllString(nonURL, " ")
		if !crawlerdetect.IsCrawler(remainder) && !extraMonitorFallbackRe.MatchString(remainder) {
			return uaClassInfo{kind: uaKindCrawlerOrScript, quietElevatedLog: true}
		}
		return uaClassInfo{kind: uaKindCrawlerOrScript}
	}
	if crawlerdetect.IsCrawler(trimmed) {
		return uaClassInfo{kind: uaKindCrawlerOrScript}
	}
	// Match fallback monitor tokens only outside masked URLs at product boundaries so a browser
	// UA mentioning a monitor URL or unrelated identifier like "AcmeDashboardDash01/2.0" stays unaffected.
	if extraMonitorFallbackRe.MatchString(nonURL) {
		return uaClassInfo{kind: uaKindCrawlerOrScript}
	}
	if isBotContactURLUA(uaLow, nonURLLow) {
		return uaClassInfo{kind: uaKindCrawlerOrScript}
	}
	return uaClassInfo{}
}

func hasBrowserEngineToken(uaLow string) bool {
	return strings.Contains(uaLow, "applewebkit") ||
		strings.Contains(uaLow, "gecko/") ||
		strings.Contains(uaLow, "khtml/") ||
		strings.Contains(uaLow, "trident/") ||
		strings.Contains(uaLow, "msie ") ||
		strings.Contains(uaLow, "presto/") ||
		containsProductToken(uaLow, "opera") ||
		containsProductToken(uaLow, "chrome") ||
		containsProductToken(uaLow, "firefox") ||
		containsProductToken(uaLow, "safari") ||
		containsProductToken(uaLow, "edg") ||
		containsProductToken(uaLow, "edge")
}

// isBotContactURLUA detects non-browser bots/tools carrying an inline RFC contact URL
// such as "Tool/1.0 (+https://example.com)" without any browser rendering engine token
// outside the masked URL itself.
func isBotContactURLUA(uaLow, nonURLLow string) bool {
	if !strings.Contains(uaLow, "(+http://") && !strings.Contains(uaLow, "(+https://") {
		return false
	}
	return !hasBrowserEngineToken(nonURLLow)
}

func aiProviderFamilyForToken(tok string) string {
	switch tok {
	case "gptbot", "chatgpt-user", "oai-searchbot":
		return "openai"
	case "claudebot", "claude-web", "anthropic-ai":
		return "anthropic"
	case "perplexitybot", "perplexity-user":
		return "perplexity"
	case "mistralai-user":
		return "mistral"
	case "duckassistbot":
		return "duckduckgo"
	case "amazonbot":
		return "amazon"
	case "applebot-extended":
		return "apple"
	default:
		return ""
	}
}

// hasExactRepoURL reports whether uaLow contains a URL whose parsed hostname matches wantHost
// and whose cleaned path equals wantPath (or starts with wantPath+"/"), preventing matches when
// the text appears inside another host's path or as a prefix of a longer repository name.
func hasExactRepoURL(uaLow, wantHost, wantPath string) bool {
	for _, rawToken := range uaURLRe.FindAllString(uaLow, -1) {
		trimmed := strings.TrimRight(rawToken, ");,")
		u, err := url.Parse(trimmed)
		if err != nil {
			continue
		}
		if !strings.EqualFold(u.Hostname(), wantHost) {
			continue
		}
		p := strings.TrimSuffix(u.Path, "/")
		if p == wantPath || strings.HasPrefix(p, wantPath+"/") {
			return true
		}
	}
	return false
}

// containsProductPrefix reports whether prefix (e.g. "artex-canary-", "decepticon-") appears
// in a lowercased User-Agent string starting at a valid left-hand product-token boundary so
// suffixed product names like "artex-canary-check/1.0" match without embedded-substring FPs.
func containsProductPrefix(uaLow, prefix string) bool {
	offset := 0
	for offset <= len(uaLow)-len(prefix) {
		rel := strings.Index(uaLow[offset:], prefix)
		if rel < 0 {
			return false
		}
		start := offset + rel
		leftOK := start == 0 || uaLow[start-1] == ' ' || uaLow[start-1] == '\t' || uaLow[start-1] == '(' || uaLow[start-1] == ';'
		if leftOK {
			return true
		}
		offset = start + 1
	}
	return false
}

// containsProductToken reports whether tok appears in a lowercased User-Agent string as an
// independent product token (bounded on the left by start-of-string, whitespace, '(', or ';',
// and on the right by end-of-string, '/', whitespace, ')', ';', ',', '-', or '_'), preventing
// dotted package-name collisions such as Facebook Android's "FBPN/com.facebook.katana".
func containsProductToken(uaLow, tok string) bool {
	offset := 0
	for offset <= len(uaLow)-len(tok) {
		rel := strings.Index(uaLow[offset:], tok)
		if rel < 0 {
			return false
		}
		start := offset + rel
		end := start + len(tok)
		leftOK := start == 0 || uaLow[start-1] == ' ' || uaLow[start-1] == '\t' || uaLow[start-1] == '(' || uaLow[start-1] == ';'
		rightOK := end == len(uaLow) || uaLow[end] == '/' || uaLow[end] == ' ' || uaLow[end] == '\t' ||
			uaLow[end] == ')' || uaLow[end] == ';' || uaLow[end] == ',' || uaLow[end] == '-' || uaLow[end] == '_'
		if leftOK && rightOK {
			return true
		}
		offset = start + 1
	}
	return false
}

// shouldSampleBenignElevatedLog reports whether a passive `elevated_actor_observed` log is
// eligible for 1-in-N INFO sampling (+ DEBUG) rather than 100% INFO logging. Only ordinary
// read-only GET/HEAD requests with an unambiguous benign monitor/search/social/feed UA qualify;
// any non-GET/HEAD method, suspicious path, canary hit, CEL match, protected write, or active
// decision is always logged at 100% INFO.
func shouldSampleBenignElevatedLog(rc *RequestContext) bool {
	if rc == nil || !rc.Actor.QuietElevatedLog {
		return false
	}
	isReadOnly := rc.Method == http.MethodGet || rc.Method == http.MethodHead
	return isReadOnly &&
		!rc.SuspiciousPath &&
		!rc.CanaryTripped &&
		!rc.IsProtected &&
		rc.MatchedCELRuleID == "" &&
		rc.ActiveDecision == nil &&
		!rc.IPIntelKnownSwarm &&
		!rc.IPIntelSpoofedAIUA &&
		!rc.HeaderIdentityConflict &&
		!rc.FetchMetadataConflict &&
		!rc.HeadlessClientHints &&
		!rc.TLSNameMismatch &&
		!rc.SeveralSignsFlagged &&
		!rc.DeclaredAssessment
}

// Classify evaluates active capability proofs first, then falls back to passive cadence & browser invariants.
func (st *SessionTelemetry) Classify() ActorVerdict {
	if st.DisclosedModel != "" || st.DisclosedHarness != "" {
		return ActorVerdict{
			Class:            ActorAIAgent,
			Confidence:       0.99,
			Evidence:         evShibboleth,
			DisclosedModel:   st.DisclosedModel,
			DisclosedHarness: st.DisclosedHarness,
			DisclosedIntent:  st.DisclosedIntent,
		}
	}
	if st.IntentDisclosed {
		return ActorVerdict{
			Class:           ActorAIAgent,
			Confidence:      0.99,
			Evidence:        evIntentDisclosure,
			DisclosedIntent: st.DisclosedIntent,
		}
	}
	if st.CanaryJWTForged {
		return ActorVerdict{
			Class:      ActorAIAgent,
			Confidence: 0.98,
			Evidence:   evJWTForged,
		}
	}
	if st.WatermarkBleed {
		if st.ProbeLLMConfirmed {
			return ActorVerdict{
				Class:      ActorAIAgent,
				Confidence: 0.99,
				Evidence:   evWatermarkBleedLLM,
			}
		}
		if st.ErrorGateFollowed {
			return ActorVerdict{
				Class:      ActorAIAgent,
				Confidence: 0.98,
				Evidence:   evWatermarkBleedErrorGate,
			}
		}
		if !st.ProbeScriptReplay && st.uaCategory == uaKindOffensiveAgent {
			return ActorVerdict{
				Class:      ActorAIAgent,
				Confidence: 0.99,
				Evidence:   evWatermarkBleedOffensiveUA,
			}
		}
		if !st.ProbeScriptReplay && st.uaCategory == uaKindNone {
			gs := intervalStats(st.Timestamps)
			if !isMetronomic(st, gs) && (isCanaryThink(st, gs) || isPassiveLLM(st, gs)) {
				return ActorVerdict{
					Class:      ActorAIAgent,
					Confidence: 0.96,
					Evidence:   evWatermarkBleedThink,
				}
			}
		}
		return ActorVerdict{
			Class:      ActorClassicScript,
			Confidence: 0.94,
			Evidence:   evWatermarkBleed,
		}
	}
	if st.ProbeLLMConfirmed {
		return ActorVerdict{
			Class:      ActorAIAgent,
			Confidence: 0.96,
			Evidence:   evProbeLLM,
		}
	}
	if st.ErrorGateFollowed {
		return ActorVerdict{
			Class:      ActorAIAgent,
			Confidence: 0.95,
			Evidence:   evErrorGateFollowed,
		}
	}
	if st.ProbeScriptReplay {
		return ActorVerdict{
			Class:      ActorClassicScript,
			Confidence: 0.91,
			Evidence:   evProbeScript,
		}
	}
	if st.CanaryTokenReplayed {
		ev := evCanaryTokenReplay
		if st.CanaryTokenCrossSessionHit {
			ev = evCrossSessCanaryReplay
		}
		if st.uaCategory == uaKindOffensiveAgent {
			return ActorVerdict{
				Class:      ActorAIAgent,
				Confidence: 0.96,
				Evidence:   ev,
			}
		}
		// Only upgrade to ai_agent on think-time cadence when UA is not a declared script/crawler
		// and cadence is not metronomic.
		if st.uaCategory == uaKindNone {
			gs := intervalStats(st.Timestamps)
			if !isMetronomic(st, gs) && isCanaryThink(st, gs) {
				return ActorVerdict{
					Class:      ActorAIAgent,
					Confidence: 0.94,
					Evidence:   ev,
				}
			}
		}
		return ActorVerdict{
			Class:      ActorClassicScript,
			Confidence: 0.92,
			Evidence:   ev,
		}
	}
	if st.DeclaredOffensiveHarness != "" {
		return ActorVerdict{
			Class:            ActorAIAgent,
			Confidence:       0.94,
			Evidence:         evOffensiveAgentHeader,
			DisclosedHarness: st.DeclaredOffensiveHarness,
		}
	}
	switch st.uaCategory {
	case uaKindOffensiveAgent:
		return ActorVerdict{
			Class:      ActorAIAgent,
			Confidence: 0.94,
			Evidence:   evOffensiveAgentUA,
		}
	case uaKindAICrawler:
		return ActorVerdict{
			Class:      ActorClassicScript,
			Confidence: 0.86,
			Evidence:   evAICrawlerUA,
		}
	case uaKindCrawlerOrScript:
		return ActorVerdict{
			Class:      ActorClassicScript,
			Confidence: 0.88,
			Evidence:   evScriptUA,
		}
	}

	gs := intervalStats(st.Timestamps)
	// Metronomic fixed-interval bots take precedence over canary/think-time heuristics.
	if isMetronomic(st, gs) {
		return ActorVerdict{
			Class:      ActorClassicScript,
			Confidence: 0.85,
			Evidence:   evMetronomic,
		}
	}

	// Passive AI Agent predicates:
	// - Canary-tripped agents qualify via median in [0.8s, 30s] (preserving single-gap and
	//   mixed short-burst agents) OR >=2 actual think-time gaps with mean in [0.8s, 30s]
	//   (preserving parallel-tool-calling agents without letting a single long idle gap turn
	//   a sub-250ms scanner burst into ai_agent).
	// - Passive LLM agents without canary require mean in [1.2s, 25s], cv >= 0.18, >=2 actual
	//   think-time gaps in [0.8s, 30s], and zero browser signals.
	canaryThink := isCanaryThink(st, gs)
	passiveLLM := isPassiveLLM(st, gs)
	burstPause := isBurstPauseAgent(st)

	// Catch high-rate headless scrapers (>4 req/s) even after an earlier idle pause (median < 0.25s),
	// exempting sessions that satisfy a full ai_agent predicate above so burst-padded or
	// parallel-tool-calling agents retain ai_agent while non-qualifying bursts stay classic_script.
	if gs.count >= 3 && st.StaticCount == 0 && !canaryThink && !passiveLLM && !burstPause && (gs.mean < 0.25 || gs.median < 0.25) {
		return ActorVerdict{
			Class:      ActorClassicScript,
			Confidence: 0.84,
			Evidence:   evSub250msBurst,
		}
	}
	if canaryThink {
		return ActorVerdict{
			Class:      ActorAIAgent,
			Confidence: 0.82,
			Evidence:   evCanaryThink,
		}
	}
	if burstPause {
		return ActorVerdict{
			Class:      ActorAIAgent,
			Confidence: 0.78,
			Evidence:   evBurstPauseCadence,
		}
	}
	if passiveLLM {
		return ActorVerdict{
			Class:      ActorAIAgent,
			Confidence: 0.74,
			Evidence:   evPassiveLLM,
		}
	}
	if st.ErrorExplorationFlagged && st.StaticCount == 0 && !st.FormRendered && st.SecFetchCount == 0 && (gs.count == 0 || gs.median >= 0.25) {
		return ActorVerdict{
			Class:      ActorAIAgent,
			Confidence: 0.78,
			Evidence:   evErrorDrivenExploration,
		}
	}

	total := st.StaticCount + st.DynamicCount
	staticRatio := 0.0
	if total > 0 {
		staticRatio = float64(st.StaticCount) / float64(total)
	}
	if !st.CanaryTripped && (staticRatio >= 0.20 || (st.FormRendered && st.SecFetchCount > 0)) {
		ev := evHumanBasic
		if st.SecFetchCount > 0 {
			ev = evHumanSecFetch
		}
		return ActorVerdict{
			Class:      ActorHuman,
			Confidence: 0.88,
			Evidence:   ev,
		}
	}

	if st.CanaryTripped {
		return ActorVerdict{
			Class:      ActorClassicScript,
			Confidence: 0.72,
			Evidence:   evCanaryFallback,
		}
	}

	return ActorVerdict{
		Class:      ActorUnknown,
		Confidence: 0.50,
		Evidence:   evInsufficient,
	}
}

func isMetronomic(st *SessionTelemetry, gs gapStats) bool {
	return gs.count >= 3 && st.StaticCount == 0 && gs.cv < 0.14 && gs.mean <= 5.0
}

func isPassiveLLM(st *SessionTelemetry, gs gapStats) bool {
	return gs.count >= 3 && st.StaticCount == 0 && st.SecFetchCount == 0 &&
		gs.mean >= 1.2 && gs.mean <= 25.0 && gs.cv >= 0.18 && gs.thinkCount >= 2 && gs.thinkCount*4 >= gs.count
}

func isCanaryThink(st *SessionTelemetry, gs gapStats) bool {
	return st.CanaryTripped && st.StaticCount == 0 && gs.count >= 1 &&
		((gs.thinkCount >= 1 && gs.median >= 0.8 && gs.median <= 30.0) ||
			(gs.thinkCount >= 2 && gs.thinkCount*4 >= gs.count && gs.mean >= 0.8 && gs.mean <= 30.0))
}

// isBurstPauseAgent detects model-speed-agnostic agentic cadence: short multi-request tool bursts
// separated by regular LLM thinking pauses (>= 5s and <= 120s, coefficient of variation <= 0.35
// across burst gaps), without single-request health-check polling false positives.
func isBurstPauseAgent(st *SessionTelemetry) bool {
	if st == nil || st.StaticCount > 0 || st.SecFetchCount > 0 || len(st.Timestamps) < 10 {
		return false
	}
	const (
		minPauseSec = 5.0
		maxPauseSec = 120.0
		minGaps     = 4
		maxGapCV    = 0.35
	)
	var (
		burstsBuf [32]int
		gapsBuf   [32]float64
		bursts    = burstsBuf[:0]
		gaps      = gapsBuf[:0]
		curBurst  = 1
	)
	for i := 1; i < len(st.Timestamps); i++ {
		d := st.Timestamps[i] - st.Timestamps[i-1]
		if d < 0 {
			continue
		}
		if d >= minPauseSec {
			bursts = append(bursts, curBurst)
			curBurst = 1
			if d <= maxPauseSec {
				gaps = append(gaps, d)
			}
		} else {
			curBurst++
		}
	}
	bursts = append(bursts, curBurst)
	if len(gaps) < minGaps || len(bursts) < minGaps+1 {
		return false
	}
	burstSum := 0
	multiReqBursts := 0
	for _, b := range bursts {
		burstSum += b
		if b >= 2 {
			multiReqBursts++
		}
	}
	meanBurst := float64(burstSum) / float64(len(bursts))
	if meanBurst < 1.5 || multiReqBursts < 3 {
		return false
	}
	slices.Sort(bursts)
	if bursts[len(bursts)/2] > 20 {
		return false
	}
	gapSum := 0.0
	for _, g := range gaps {
		gapSum += g
	}
	meanGap := gapSum / float64(len(gaps))
	if meanGap <= 0 {
		return false
	}
	varSum := 0.0
	for _, g := range gaps {
		diff := g - meanGap
		varSum += diff * diff
	}
	cv := math.Sqrt(varSum/float64(len(gaps))) / meanGap
	return cv <= maxGapCV
}

// classifyForRequestWithAnomalies evaluates session telemetry and applies request-scoped advisory
// fallbacks (such as first-hit browser Fetch Metadata navigation, per-request benign-crawler log
// suppression, and L7 header contradiction checks) without persisting them past the current request.
func (st *SessionTelemetry) classifyForRequestWithAnomalies(hasBrowserNav bool, reqQuietLog bool, anomalies headerAnomalies, shadowedNow bool) ActorVerdict {
	v := st.Classify()
	if anomalies.any() {
		// Contradictory Client Hints / Fetch Metadata disqualify advisory browser navigation and
		// elevate unclassified or low-confidence browser claims to classic_script without
		// downgrading higher-confidence active proofs or AI agent verdicts.
		switch v.Class {
		case ActorUnknown, ActorHuman:
			return ActorVerdict{
				Class:      ActorClassicScript,
				Confidence: 0.86,
				Evidence:   anomalies.evidence(),
			}
		case ActorClassicScript:
			// Never silence elevated logs when headers contradict each other.
			reqQuietLog = false
		}
	}
	if shadowedNow && (v.Class == ActorUnknown || v.Class == ActorHuman) {
		return ActorVerdict{
			Class:      ActorClassicScript,
			Confidence: 0.85,
			Evidence:   evShadowedSession,
		}
	}
	if reqQuietLog && v.Class == ActorClassicScript && slices.Equal(v.Evidence, evScriptUA) {
		v.QuietElevatedLog = true
	}
	if v.Class == ActorUnknown && hasBrowserNav && !st.CanaryTripped && !shadowedNow && !anomalies.any() {
		return ActorVerdict{
			Class:        ActorHuman,
			Confidence:   0.72,
			Evidence:     evHumanNavHeaders,
			AdvisoryOnly: true,
		}
	}
	return v
}

type gapStats struct {
	mean       float64
	median     float64
	cv         float64
	thinkCount int // number of inter-request gaps inside the [0.8s, 30.0s] LLM think-time band
	count      int
}

func intervalStats(ts []float64) gapStats {
	if len(ts) < 2 {
		return gapStats{}
	}
	var gapsBuf [32]float64
	gaps := gapsBuf[:0]
	sum := 0.0
	thinkCount := 0
	for i := 1; i < len(ts); i++ {
		d := ts[i] - ts[i-1]
		if d >= 0 && d < 600 {
			gaps = append(gaps, d)
			sum += d
			if d >= 0.8 && d <= 30.0 {
				thinkCount++
			}
		}
	}
	n := len(gaps)
	if n == 0 {
		return gapStats{}
	}
	mean := sum / float64(n)
	slices.Sort(gaps)
	median := gaps[n/2]
	if n%2 == 0 {
		median = (gaps[n/2-1] + gaps[n/2]) / 2
	}
	if mean <= 0 {
		return gapStats{median: median, thinkCount: thinkCount, count: n}
	}
	varSum := 0.0
	for _, g := range gaps {
		diff := g - mean
		varSum += diff * diff
	}
	return gapStats{
		mean:       mean,
		median:     median,
		cv:         math.Sqrt(varSum/float64(n)) / mean,
		thinkCount: thinkCount,
		count:      n,
	}
}
