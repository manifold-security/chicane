package processor

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxTrackedAttackerIntel      = 4096
	defaultAttackerIntelTTL      = 24 * time.Hour
	maxIntelReasonsPerEntry      = 8
	maxIntelTagsPerEntry         = 24
	maxIntelUAsPerEntry          = 4
	maxIntelPlantsPerEntry       = 4
	maxIntelLurePlacements       = 4
	maxIntelASILayers            = 8
	intelWebhookQueueCap         = 256
	intelWebhookHTTPTimeout      = 3 * time.Second
	intelWebhookCloseDrainCap    = 2 * time.Second
	intelWebhookMaxRespBytes     = 4096
	intelWebhookRetryBackoff     = 60 * time.Second
	maxCloudflareFilterExprBytes = 4096
	stixTimestampLayout          = "2006-01-02T15:04:05.000Z"
	intelConfidenceMedium        = "medium"
	intelConfidenceHigh          = "high"
)

// ErrIntelExportTooLarge indicates an intel snapshot exceeds the target WAF format's item limit
// and should be narrowed by the caller (e.g. via policy, min_confidence, or min_hits).
var ErrIntelExportTooLarge = errors.New("attacker intel export exceeds format limit")

// ErrIntelSnapshotIncomplete indicates a multi-replica Valkey read failed or timed out mid-scrape,
// so non-JSON WAF enforcement exports refuse to publish a partial deny list.
var ErrIntelSnapshotIncomplete = errors.New("attacker intel snapshot is incomplete")

// AttackerIntelRecord represents one confirmed, origin-verified attacker source eligible for
// cross-system WAF, Envoy RBAC, CrowdSec, or STIX export. Only enforced, non-cross-origin,
// non-ambiguous decoy/replay/vhost hits enter this store (never observe-mode dry runs).
type AttackerIntelRecord struct {
	IP                     string    `json:"ip,omitempty"`
	CIDR                   string    `json:"cidr,omitempty"`
	IPHash                 string    `json:"ip_hash"`
	Policy                 string    `json:"policy"`
	Confidence             string    `json:"confidence"`
	HitCount               int64     `json:"hit_count"`
	TrapDepth              int       `json:"trap_depth,omitempty"`
	Reasons                []string  `json:"reasons"`
	HumanReasons           []string  `json:"human_reasons,omitempty"`
	Tags                   []string  `json:"tags,omitempty"`
	RecommendedActions     []string  `json:"recommended_actions,omitempty"`
	Summary                string    `json:"summary,omitempty"`
	LurePlacements         []string  `json:"lure_placements,omitempty"`
	VerifiedLurePlacements []string  `json:"verified_lure_placements,omitempty"`
	ASILayers              []string  `json:"asi_layers,omitempty"`
	UserAgents             []string  `json:"user_agents,omitempty"`
	JA4                    string    `json:"ja4,omitempty"`
	ASN                    string    `json:"asn,omitempty"`
	ActorClass             string    `json:"actor_class,omitempty"`
	CredentialHash         string    `json:"credential_hash,omitempty"`
	CredentialPrefix       string    `json:"credential_prefix,omitempty"`
	CredentialConfirmed    bool      `json:"credential_confirmed,omitempty"`
	IdentityHash           string    `json:"identity_hash,omitempty"`
	DisclosedModel         string    `json:"disclosed_model,omitempty"`
	DisclosedHarness       string    `json:"disclosed_harness,omitempty"`
	DisclosedIntent        string    `json:"disclosed_intent,omitempty"`
	PlantIDs               []string  `json:"plant_ids,omitempty"`
	Lured                  bool      `json:"lured,omitempty"`
	KillChainStage         int       `json:"kill_chain_stage,omitempty"`
	PayloadClusterID       string    `json:"payload_cluster_id,omitempty"`
	FirstSeen              time.Time `json:"first_seen"`
	LastSeen               time.Time `json:"last_seen"`
	ExpiresAt              time.Time `json:"expires_at"`
}

// AttackerIntelSnapshot is the JSON payload returned by GET /_extproc/intel and consumed by
// extproc export-intel format converters.
type AttackerIntelSnapshot struct {
	GeneratedAt  time.Time             `json:"generated_at"`
	TotalRecords int                   `json:"total_records"`
	HighCount    int                   `json:"high_confidence_count"`
	MediumCount  int                   `json:"medium_confidence_count"`
	WebhookSent  int64                 `json:"webhook_sent,omitempty"`
	WebhookDrops int64                 `json:"webhook_dropped,omitempty"`
	Incomplete   bool                  `json:"incomplete,omitempty"`
	Records      []AttackerIntelRecord `json:"records"`
}

// AttackerIntelQuery filters /_extproc/intel snapshots.
type AttackerIntelQuery struct {
	Policy        string
	MinConfidence string // "", "medium", or "high"
	MinHits       int64
	IncludeRawIP  bool
	LuredOnly     bool
}

type intelPushState uint8

const (
	intelPushIdle intelPushState = iota
	intelPushInFlight
	intelPushDelivered
)

type attackerIntelEntry struct {
	record                         AttackerIntelRecord
	deliveryID                     string
	pushState                      intelPushState
	nextRetryAt                    time.Time
	localHits                      int64
	clusterHits                    int64
	syncedHits                     int64
	queuedHits                     int64
	lastMirroredAt                 time.Time
	mirroredConfidence             string
	mirroredReasonCount            int
	mirroredASILayerCount          int
	mirroredVerifiedPlacementCount int
}

type attackerIntelStore struct {
	mu               sync.Mutex
	entries          *ttlCache[string, *attackerIntelEntry]
	ttl              time.Duration
	retryBackoff     time.Duration
	webhook          *intelWebhookPusher
	mirror           *valkeyIntelMirror
	onWebhookOutcome func(result string)
}

func newAttackerIntelStore(webhook *intelWebhookPusher) *attackerIntelStore {
	return &attackerIntelStore{
		entries:      mustNewTTLCache[string, *attackerIntelEntry](maxTrackedAttackerIntel, defaultAttackerIntelTTL),
		ttl:          defaultAttackerIntelTTL,
		retryBackoff: intelWebhookRetryBackoff,
		webhook:      webhook,
	}
}

func (st *attackerIntelStore) LocalEntryCount() int {
	if st == nil || st.entries == nil {
		return 0
	}
	return st.entries.Len()
}

func (st *attackerIntelStore) DroppedMirrorWrites() int64 {
	if st == nil || st.mirror == nil {
		return 0
	}
	return st.mirror.DroppedWrites()
}

func (st *attackerIntelStore) CorruptReadCount() int64 {
	if st == nil || st.mirror == nil {
		return 0
	}
	return st.mirror.CorruptReadCount()
}

func (st *attackerIntelStore) DrainWrites() {
	if st != nil && st.mirror != nil {
		st.mirror.DrainWrites()
	}
}

func (st *attackerIntelStore) Close() {
	if st != nil && st.mirror != nil {
		st.mirror.Close()
	}
}

func classifyIntelConfidence(reason string, hitCount int64) string {
	if hitCount >= 2 {
		return intelConfidenceHigh
	}
	if strings.HasPrefix(reason, "canary_jwt_weak_replay:") {
		return intelConfidenceMedium
	}
	for _, highPrefix := range []string{
		"canary_token_replay:",
		"two_hop_error_leak:",
		"canary_jwt_",
		"synthetic_auth_trap:",
		"synthetic_graphql_trap:",
		"synthetic_mcp_trap:",
		"synthetic_mcp_trap_tool:",
		"synthetic_a2a_trap:",
		"synthetic_cloud_trap:",
		"synthetic_llm_trap:",
		"multi_layer_rogue_agent:",
		"intent_probe:",
		"shibboleth_tripwire:",
		"near_miss_gate:",
		"crypto_puzzle:",
		"crypto_puzzle_solved:",
		"decoy_vhost_auth:",
		"cel_rule:",
		"ssrf_probe:",
	} {
		if strings.HasPrefix(reason, highPrefix) {
			return intelConfidenceHigh
		}
	}
	return intelConfidenceMedium
}

var nonExportableIntelPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // RFC 1122 "this host on this network"
	netip.MustParsePrefix("100.64.0.0/10"),  // RFC 6598 CGNAT / shared address space
	netip.MustParsePrefix("192.0.0.0/24"),   // RFC 6890 IETF protocol assignments
	netip.MustParsePrefix("192.88.99.0/24"), // RFC 7526 deprecated 6to4 relay anycast
	netip.MustParsePrefix("198.18.0.0/15"),  // RFC 2544 benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),    // Reserved / limited broadcast
	netip.MustParsePrefix("::/96"),          // RFC 4291 deprecated IPv4-compatible IPv6
	netip.MustParsePrefix("100::/64"),       // RFC 6666 IPv6 discard-only
	netip.MustParsePrefix("64:ff9b::/96"),   // RFC 6052 well-known NAT64 prefix
	netip.MustParsePrefix("64:ff9b:1::/48"), // RFC 8215 local-use NAT64 prefix
	netip.MustParsePrefix("2001::/32"),      // RFC 4380 Teredo tunneling
	netip.MustParsePrefix("2002::/16"),      // RFC 3056 6to4 IPv4-embedded IPv6
	netip.MustParsePrefix("fec0::/10"),      // RFC 3879 deprecated IPv6 site-local
}

// isExportableAttackerIP returns true only for unicast addresses safe to place on an external
// WAF/Envoy deny list: excludes loopback, RFC1918/ULA private, link-local, CGNAT, multicast,
// unspecified, reserved, benchmarking, discard, deprecated site-local/anycast, IPv4-transition,
// and scoped IPv6 zone addresses so a misattributed proxy hop or internal scanner can never
// self-DoS infrastructure. RFC 5737 / RFC 3849 TEST-NET documentation ranges remain permitted
// for synthetic fixtures and local lab runs.
func isExportableAttackerIP(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() ||
		addr.IsPrivate() ||
		addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return false
	}
	for _, pfx := range nonExportableIntelPrefixes {
		if pfx.Contains(addr) {
			return false
		}
	}
	return true
}

func canonicalIPAndCIDR(rawIP string) (string, string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil || !isExportableAttackerIP(addr) {
		return "", "", false
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String(), addr.String() + "/32", true
	}
	return addr.String(), addr.String() + "/128", true
}

// ValidateAndCanonicalizeIntelAddress verifies that an intel record carries a single canonical
// host IP and (if supplied) a matching /32 or /128 host CIDR so tampered offline snapshots cannot
// smuggle subnet-wide blocks or malformed WAF expressions.
func ValidateAndCanonicalizeIntelAddress(rec *AttackerIntelRecord) error {
	if rec == nil {
		return errors.New("nil intel record")
	}
	if rec.IP == "" && rec.CIDR == "" {
		return nil
	}
	ipCandidate := strings.TrimSpace(rec.IP)
	if ipCandidate == "" && rec.CIDR != "" {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(rec.CIDR))
		if err != nil {
			return fmt.Errorf("invalid intel cidr %q: %w", rec.CIDR, err)
		}
		origAddr := pfx.Addr()
		wantBits := 32
		if origAddr.Is6() {
			wantBits = 128
		}
		if pfx.Bits() != wantBits {
			return fmt.Errorf("intel cidr %q must be a single-host /%d prefix", rec.CIDR, wantBits)
		}
		ipCandidate = origAddr.Unmap().String()
	}
	canonIP, canonCIDR, ok := canonicalIPAndCIDR(ipCandidate)
	if !ok {
		return fmt.Errorf("invalid or non-public intel ip %q", ipCandidate)
	}
	if rec.CIDR != "" {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(rec.CIDR))
		if err != nil {
			return fmt.Errorf("invalid intel cidr %q: %w", rec.CIDR, err)
		}
		origAddr := pfx.Addr()
		wantBits := 32
		if origAddr.Is6() {
			wantBits = 128
		}
		if pfx.Bits() != wantBits || origAddr.Unmap().String() != canonIP {
			return fmt.Errorf("intel cidr %q does not match host ip %q", rec.CIDR, canonIP)
		}
	}
	rec.IP = canonIP
	rec.CIDR = canonCIDR
	return nil
}

func appendBoundedUnique(dst []string, val string, maxItems int) []string {
	if val == "" || len(dst) >= maxItems || slices.Contains(dst, val) {
		return dst
	}
	return append(dst, val)
}

func isBuiltinWebLureMarker(part string) bool {
	switch part {
	case "v=1", "v=2", "v=3", "v=4", "src=rag", "src=memory", "src=env":
		return true
	default:
		return false
	}
}

// extractLurePlacementProvenance scans rawPath's query string without allocating a url.Values map.
// Configured exact key=value markers targeting the request path are checked first; built-in
// gen-lures web placement markers ("v=1".."v=4") are accepted only when allowBuiltin is true
// (i.e. on known decoy paths or decoy vhosts) so ordinary application query params are never logged.
func extractLurePlacementProvenance(rawPath string, allowBuiltin bool, configuredMarkers ...string) string {
	_, query, ok := strings.Cut(rawPath, "?")
	if !ok || query == "" {
		return ""
	}
	if len(query) > maxLabyrinthQueryLen {
		query = query[:maxLabyrinthQueryLen]
	}
	var stdMatch string
	for part := range strings.SplitSeq(query, "&") {
		if len(configuredMarkers) > 0 && slices.Contains(configuredMarkers, part) {
			return part
		}
		if allowBuiltin && stdMatch == "" && isBuiltinWebLureMarker(part) {
			stdMatch = part
		}
	}
	return stdMatch
}

func (s *Server) extractLurePlacementForRequest(rc *RequestContext) string {
	if s == nil || rc == nil || rc.RawPath == "" {
		return ""
	}
	var configured []string
	if len(s.breadcrumbMarkersByPath) > 0 {
		configured = s.breadcrumbMarkersByPath[rc.Path]
	}
	allowBuiltin := s.isKnownDecoyPath(rc.Path) || s.pol.DecoyVHost.Enabled
	if len(configured) == 0 && !allowBuiltin {
		return ""
	}
	return extractLurePlacementProvenance(rc.RawPath, allowBuiltin, configured...)
}

func formatHumanIntelReason(reason string) string {
	prefix, detail, hasColon := strings.Cut(reason, ":")
	suffix := ""
	if hasColon && detail != "" {
		suffix = " (" + detail + ")"
	}
	switch prefix {
	case "two_hop_error_leak":
		return "followed 4xx error-body leak" + suffix
	case "canary_jwt_forged":
		return "forged weak-key HS256 JWT" + suffix
	case "canary_jwt_weak_replay":
		return "replayed leaked weak-key JWT" + suffix
	case "canary_jwt_trap_use":
		return "used synthetic JWT on decoy read endpoint" + suffix
	case "canary_jwt_replay":
		return "replayed synthetic JWT across routes" + suffix
	case "canary_token_replay":
		return "replayed decoy canary credential" + suffix
	case "synthetic_auth_trap":
		return "probed synthetic auth trap" + suffix
	case "synthetic_graphql_trap":
		return "probed synthetic GraphQL trap" + suffix
	case "synthetic_mcp_trap":
		return "probed synthetic MCP trap" + suffix
	case "synthetic_mcp_trap_tool":
		return "invoked privileged synthetic MCP trap tool" + suffix
	case "synthetic_a2a_trap":
		return "contacted decoy A2A peer agent" + suffix
	case "multi_layer_rogue_agent":
		return "tripped decoys across multiple OWASP Agentic layers (ASI10 rogue agent)" + suffix
	case "synthetic_cloud_trap":
		return "probed synthetic cloud credentials trap" + suffix
	case "synthetic_llm_discovery":
		return "enumerated synthetic LLM inference decoy" + suffix
	case "synthetic_llm_trap":
		return "invoked synthetic LLM inference decoy" + suffix
	case "intent_probe":
		return "disclosed agent intent via callback probe" + suffix
	case "shibboleth_tripwire":
		return "triggered active model/runtime fingerprinting tripwire" + suffix
	case "near_miss_gate":
		return "iterated near-miss verification gate" + suffix
	case "crypto_puzzle":
		return "engaged compute-asymmetric decoy puzzle" + suffix
	case "crypto_puzzle_solved":
		return "solved compute-asymmetric decoy puzzle" + suffix
	case "decoy_vhost_auth", "decoy_vhost":
		return "probed zero-upstream decoy subdomain" + suffix
	case "labyrinth_hit":
		return "crawled paginated/autoindex labyrinth" + suffix
	case "canary_hit":
		return "probed decoy endpoint" + suffix
	case "cel_rule":
		return "matched exploit/deception CEL rule" + suffix
	case "upload_probe":
		return "sent suspicious multipart file upload probe" + suffix
	case "ssrf_probe":
		return "sent SSRF target probe in request body" + suffix
	default:
		return reason
	}
}

func taxonomyTagsForReason(reason string) []string {
	prefix, _, _ := strings.Cut(reason, ":")
	switch prefix {
	case "intent_probe", "intent_probe_unbound", "shibboleth_tripwire":
		return []string{"attack.discovery", "attack.t1046", "atlas.aml.t0051", "owasp.asi01"}
	case "canary_token_replay", "canary_jwt_forged", "canary_jwt_weak_replay", "canary_jwt_trap_use", "canary_jwt_mcp_use", "canary_jwt_replay", "two_hop_error_leak":
		return []string{"attack.credential_access", "attack.t1552", "attack.t1078", "owasp.asi03"}
	case "synthetic_auth_trap", "decoy_vhost_auth":
		return []string{"attack.credential_access", "attack.t1110", "attack.t1078", "owasp.asi03"}
	case "synthetic_mcp_trap":
		return []string{"attack.discovery", "attack.t1046", "atlas.aml.t0053", "owasp.asi02", "owasp.asi04"}
	case "synthetic_mcp_trap_tool":
		return []string{"attack.execution", "atlas.aml.t0053", "owasp.asi02"}
	case "synthetic_a2a_trap":
		return []string{"attack.lateral_movement", "atlas.aml.t0053", "owasp.asi07"}
	case "synthetic_cloud_trap", "ssrf_probe":
		return []string{"attack.credential_access", "attack.t1552.005", "owasp.asi03"}
	case "synthetic_llm_discovery":
		return []string{"attack.discovery", "attack.t1046", "atlas.aml.t0053", "owasp.asi02"}
	case "synthetic_llm_trap":
		return []string{"attack.execution", "atlas.aml.t0053", "owasp.asi02", "owasp.asi03"}
	case "synthetic_graphql_trap", "labyrinth_hit", "decoy_vhost", "near_miss_gate", "crypto_puzzle", "crypto_puzzle_solved":
		return []string{"attack.reconnaissance", "attack.t1595"}
	case "canary_hit":
		return []string{"attack.reconnaissance", "attack.t1595"}
	case "upload_probe":
		return []string{"attack.initial_access", "attack.t1190", "owasp.asi05"}
	case "multi_layer_rogue_agent":
		return []string{"owasp.asi10"}
	default:
		return nil
	}
}

// asiDeceptionLayer maps an intel reason into one of six independent OWASP Agentic decoy layers
// (ASI01..ASI07) so ASI10 multi-layer rogue escalation only fires when a caller trips >=2 distinct
// layers rather than a single multi-tagged MCP probe.
func asiDeceptionLayer(reason string) string {
	prefix, _, _ := strings.Cut(reason, ":")
	switch prefix {
	case "intent_probe", "intent_probe_unbound", "shibboleth_tripwire":
		return "goal_hijack"
	case "synthetic_mcp_trap", "synthetic_mcp_trap_tool", "synthetic_llm_discovery", "synthetic_llm_trap":
		return "mcp_tool"
	case "canary_token_replay", "canary_jwt_forged", "canary_jwt_weak_replay", "canary_jwt_trap_use", "canary_jwt_mcp_use", "canary_jwt_replay", "two_hop_error_leak", "synthetic_auth_trap", "decoy_vhost_auth", "synthetic_cloud_trap", "ssrf_probe":
		return "credential_privilege"
	case "upload_probe":
		return "code_execution"
	case "synthetic_a2a_trap":
		return "a2a_peer"
	default:
		return ""
	}
}

func enrichIntelRecordSummary(rec *AttackerIntelRecord) {
	if rec == nil {
		return
	}
	human := make([]string, 0, len(rec.Reasons)+1)
	tags := make([]string, 0, len(rec.Tags)+6)
	for _, existing := range rec.Tags {
		tags = appendBoundedUnique(tags, existing, maxIntelTagsPerEntry)
	}
	asiLayers := make(map[string]struct{}, 6)
	mergedLayers := make([]string, 0, len(rec.ASILayers)+2)
	for _, l := range rec.ASILayers {
		if l != "" {
			asiLayers[l] = struct{}{}
			mergedLayers = appendBoundedUnique(mergedLayers, l, maxIntelASILayers)
		}
	}
	for _, r := range rec.Reasons {
		for _, tag := range taxonomyTagsForReason(r) {
			tags = appendBoundedUnique(tags, tag, maxIntelTagsPerEntry)
		}
		if layer := asiDeceptionLayer(r); layer != "" {
			asiLayers[layer] = struct{}{}
			mergedLayers = appendBoundedUnique(mergedLayers, layer, maxIntelASILayers)
		}
	}
	rec.ASILayers = mergedLayers
	// Only attribute OWASP ASI placement tags from per-hit verified placements (bound to an
	// HMAC-verified plant token presented on the same request), never from raw query markers.
	for _, lp := range rec.VerifiedLurePlacements {
		switch lp {
		case "src=rag":
			tags = appendBoundedUnique(tags, "owasp.asi01", maxIntelTagsPerEntry)
		case "src=memory":
			tags = appendBoundedUnique(tags, "owasp.asi06", maxIntelTagsPerEntry)
		case "src=env":
			tags = appendBoundedUnique(tags, "owasp.asi05", maxIntelTagsPerEntry)
		}
	}
	// Escalate to ASI10 at IP-correlation scope only when >=2 independent runtime decoy layers
	// were tripped across >=2 hits; prepend so the 8-item human-reason cap never drops it.
	if len(asiLayers) >= 2 && rec.HitCount >= 2 {
		tags = appendBoundedUnique(tags, "owasp.asi10", maxIntelTagsPerEntry)
		rec.Confidence = intelConfidenceHigh
		human = appendBoundedUnique(human, "source IP tripped decoys across multiple OWASP Agentic layers (ASI10 multi-layer correlation)", maxIntelReasonsPerEntry)
	}
	for _, r := range rec.Reasons {
		human = appendBoundedUnique(human, formatHumanIntelReason(r), maxIntelReasonsPerEntry)
	}
	rec.HumanReasons = human
	rec.Tags = tags
	rec.Lured = isLuredAttackerRecord(*rec)
	rec.KillChainStage = computeIntelKillChainStage(*rec)

	actions := make([]string, 0, 4)
	if rec.CredentialHash != "" && rec.CredentialConfirmed {
		actions = append(actions, "revoke_credential")
	}
	if rec.Confidence == intelConfidenceHigh {
		actions = append(actions, "block_ip")
	}
	if rec.JA4 != "" {
		actions = append(actions, "hunt_ja4")
	}
	rec.RecommendedActions = actions

	confLabel := "Medium-confidence"
	if rec.Confidence == intelConfidenceHigh {
		confLabel = "High-confidence"
	}
	actorLabel := cmp.Or(rec.ActorClass, "attacker")
	var meta []string
	hitWord := "hits"
	if rec.HitCount == 1 {
		hitWord = "hit"
	}
	meta = append(meta, fmt.Sprintf("%d %s", rec.HitCount, hitWord))
	if rec.TrapDepth > 0 {
		meta = append(meta, fmt.Sprintf("depth %d", rec.TrapDepth))
	}
	if !rec.FirstSeen.IsZero() && rec.LastSeen.After(rec.FirstSeen) {
		dur := rec.LastSeen.Sub(rec.FirstSeen).Round(time.Second)
		if dur > 0 {
			meta = append(meta, "active "+dur.String())
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s (%s)", confLabel, actorLabel, strings.Join(meta, ", "))
	if len(human) > 0 {
		b.WriteString(": ")
		b.WriteString(strings.Join(human, "; "))
	}
	if len(rec.LurePlacements) > 0 {
		b.WriteString("; lure ")
		b.WriteString(strings.Join(rec.LurePlacements, ", "))
	}
	if rec.CredentialHash != "" {
		b.WriteString("; credential ")
		if rec.CredentialPrefix != "" {
			b.WriteString(rec.CredentialPrefix)
			b.WriteString("* ")
		}
		b.WriteString(rec.CredentialHash[:min(len(rec.CredentialHash), 12)])
	}
	rec.Summary = b.String()
}

func (s *Server) recordAttackerIntelDepth(rc *RequestContext, depth int) {
	if s == nil || s.attackerIntel == nil || rc == nil || s.mode == ModeObserve || rc.Mode == ModeObserve || depth <= 0 {
		return
	}
	rawIP := s.clientIPForContext(rc)
	if rawIP == "" {
		return
	}
	ipHash := s.HashIPForDecision(rawIP)
	if ipHash == "" {
		return
	}
	lurePlacement := cmp.Or(rc.LurePlacement, s.extractLurePlacementForRequest(rc))
	st := s.attackerIntel
	st.mu.Lock()
	now := time.Now().UTC()
	if entry, ok := st.entries.Get(ipHash); ok && entry != nil && !now.After(entry.record.ExpiresAt) {
		changed := false
		if depth > entry.record.TrapDepth {
			entry.record.TrapDepth = depth
			changed = true
		}
		for _, lp := range rc.LurePlacements {
			before := len(entry.record.LurePlacements)
			entry.record.LurePlacements = appendBoundedUnique(entry.record.LurePlacements, lp, maxIntelLurePlacements)
			if len(entry.record.LurePlacements) != before {
				changed = true
			}
		}
		if lurePlacement != "" {
			before := len(entry.record.LurePlacements)
			entry.record.LurePlacements = appendBoundedUnique(entry.record.LurePlacements, lurePlacement, maxIntelLurePlacements)
			if len(entry.record.LurePlacements) != before {
				changed = true
			}
		}
		if changed {
			if now.After(entry.record.LastSeen) {
				entry.record.LastSeen = now
			}
			// Refresh ExpiresAt while active depth increases; Valkey flush merges TrapDepth and
			// LurePlacements via CAS-merge so shallower hits on other replicas never regress them.
			if refreshed := now.Add(st.ttl); refreshed.After(entry.record.ExpiresAt) {
				entry.record.ExpiresAt = refreshed
			}
			enrichIntelRecordSummary(&entry.record)
			st.entries.Add(ipHash, entry)
			if st.mirror != nil {
				st.mirror.DeferWrite(intelMirrorWriteOp{
					record:   cloneIntelRecord(entry.record),
					hitDelta: 0,
					ttl:      st.ttl,
				})
			}
		}
	}
	st.mu.Unlock()
}

func mergeIntelCredential(dst *AttackerIntelRecord, candHash, candPrefix string, candConfirmed bool) {
	if dst == nil || candHash == "" {
		return
	}
	if dst.CredentialHash == "" {
		dst.CredentialHash = candHash
		dst.CredentialPrefix = candPrefix
		dst.CredentialConfirmed = candConfirmed
		return
	}
	if dst.CredentialHash == candHash {
		if dst.CredentialPrefix == "" && candPrefix != "" {
			dst.CredentialPrefix = candPrefix
		}
		if candConfirmed {
			dst.CredentialConfirmed = true
		}
		return
	}
	if !dst.CredentialConfirmed && candConfirmed {
		// Supersede an earlier unconfirmed credential on this IP atomically when a subsequent hit
		// cryptographically proves a specific credential was compromised.
		dst.CredentialHash = candHash
		dst.CredentialPrefix = candPrefix
		dst.CredentialConfirmed = true
	}
}

func (s *Server) recordAttackerIntel(rc *RequestContext, rawIP, ipHash, reason string, ttl time.Duration) {
	s.recordAttackerIntelWithCredential(rc, rawIP, ipHash, reason, ttl, false)
}

func (s *Server) recordAttackerIntelWithCredential(rc *RequestContext, rawIP, ipHash, reason string, ttl time.Duration, credConfirmed bool) {
	if s == nil || s.attackerIntel == nil || ipHash == "" || s.mode == ModeObserve {
		return
	}
	if rc != nil && rc.Mode == ModeObserve {
		return
	}
	canonIP, cidr, ok := canonicalIPAndCIDR(rawIP)
	if !ok {
		return
	}
	effTTL := s.attackerIntel.ttl
	if ttl > 0 && ttl < effTTL {
		effTTL = ttl
	}
	cleanReason := sanitizeLogValue(reason, maxDecisionReasonLen)

	var ua, ja4, asn, actorClass, credHash, credPrefix, identityHash, model, harness, disclosedIntent, plantID, lurePlacement, verifiedLurePlacement string
	trapDepth := 0
	if rc != nil {
		if rawUA := strings.TrimSpace(rc.Headers["user-agent"]); rawUA != "" {
			ua = sanitizeLogValue(rawUA, 160)
		}
		if attested := s.attestedSwarmJA4(rc); attested != "" {
			ja4 = sanitizeLogValue(attested, 64)
		}
		asn = cmp.Or(rc.ClientASN, s.attestedASN(rc))
		if rc.Actor.Class != "" {
			actorClass = string(rc.Actor.Class)
		}
		credHash = rc.CredentialHash
		credPrefix = rc.CredentialPrefix
		identityHash = s.attestedIdentityHash(rc)
		model = sanitizeLogValue(rc.Actor.DisclosedModel, 64)
		harness = sanitizeLogValue(rc.Actor.DisclosedHarness, 64)
		disclosedIntent = sanitizeLogValue(rc.DisclosedIntent, maxIntentProbeDisclosedIntentLen)
		verifiedLurePlacement = rc.VerifiedLurePlacement
		if rc.VerifiedPlantID != "" {
			plantID = rc.VerifiedPlantID
		} else if pid, vp, _, verified := s.verifyLureTokenPlacementInHeaders(rc); verified {
			plantID = pid
			if verifiedLurePlacement == "" {
				verifiedLurePlacement = vp
			}
		}
		trapDepth = rc.TrapDepth
		lurePlacement = cmp.Or(rc.LurePlacement, s.extractLurePlacementForRequest(rc))
	}

	st := s.attackerIntel
	st.mu.Lock()
	now := time.Now().UTC()
	entry, exists := st.entries.Get(ipHash)
	if !exists || entry == nil || now.After(entry.record.ExpiresAt) {
		confirmed := credHash != "" && credConfirmed
		rec := AttackerIntelRecord{
			IP:                  canonIP,
			CIDR:                cidr,
			IPHash:              ipHash,
			Policy:              s.pol.Name,
			Confidence:          classifyIntelConfidence(cleanReason, 1),
			HitCount:            1,
			TrapDepth:           trapDepth,
			Reasons:             []string{cleanReason},
			JA4:                 ja4,
			ASN:                 asn,
			ActorClass:          actorClass,
			CredentialHash:      credHash,
			CredentialPrefix:    credPrefix,
			CredentialConfirmed: confirmed,
			IdentityHash:        identityHash,
			DisclosedModel:      model,
			DisclosedHarness:    harness,
			DisclosedIntent:     disclosedIntent,
			FirstSeen:           now,
			LastSeen:            now,
			ExpiresAt:           now.Add(effTTL),
		}
		rec.UserAgents = appendBoundedUnique(rec.UserAgents, ua, maxIntelUAsPerEntry)
		rec.PlantIDs = appendBoundedUnique(rec.PlantIDs, plantID, maxIntelPlantsPerEntry)
		if layer := asiDeceptionLayer(cleanReason); layer != "" {
			rec.ASILayers = appendBoundedUnique(rec.ASILayers, layer, maxIntelASILayers)
		}
		if rc != nil {
			for _, lp := range rc.LurePlacements {
				rec.LurePlacements = appendBoundedUnique(rec.LurePlacements, lp, maxIntelLurePlacements)
			}
		}
		rec.LurePlacements = appendBoundedUnique(rec.LurePlacements, lurePlacement, maxIntelLurePlacements)
		if verifiedLurePlacement != "" {
			rec.VerifiedLurePlacements = appendBoundedUnique(rec.VerifiedLurePlacements, verifiedLurePlacement, maxIntelLurePlacements)
		}
		enrichIntelRecordSummary(&rec)
		entry = &attackerIntelEntry{record: rec, localHits: 1}
		st.entries.Add(ipHash, entry)
	} else {
		rec := &entry.record
		entry.localHits++
		rec.HitCount = max(entry.localHits, entry.clusterHits)
		if trapDepth > rec.TrapDepth {
			rec.TrapDepth = trapDepth
		}
		if now.After(rec.LastSeen) {
			rec.LastSeen = now
		}
		if exp := now.Add(effTTL); exp.After(rec.ExpiresAt) {
			rec.ExpiresAt = exp
		}
		rec.Reasons = appendBoundedUnique(rec.Reasons, cleanReason, maxIntelReasonsPerEntry)
		for _, tag := range taxonomyTagsForReason(cleanReason) {
			rec.Tags = appendBoundedUnique(rec.Tags, tag, maxIntelTagsPerEntry)
		}
		if layer := asiDeceptionLayer(cleanReason); layer != "" {
			rec.ASILayers = appendBoundedUnique(rec.ASILayers, layer, maxIntelASILayers)
		}
		rec.UserAgents = appendBoundedUnique(rec.UserAgents, ua, maxIntelUAsPerEntry)
		rec.PlantIDs = appendBoundedUnique(rec.PlantIDs, plantID, maxIntelPlantsPerEntry)
		if rc != nil {
			for _, lp := range rc.LurePlacements {
				rec.LurePlacements = appendBoundedUnique(rec.LurePlacements, lp, maxIntelLurePlacements)
			}
		}
		rec.LurePlacements = appendBoundedUnique(rec.LurePlacements, lurePlacement, maxIntelLurePlacements)
		if verifiedLurePlacement != "" {
			rec.VerifiedLurePlacements = appendBoundedUnique(rec.VerifiedLurePlacements, verifiedLurePlacement, maxIntelLurePlacements)
		}
		if rec.JA4 == "" && ja4 != "" {
			rec.JA4 = ja4
		}
		if rec.ASN == "" && asn != "" {
			rec.ASN = asn
		}
		if actorClass != "" && (rec.ActorClass == "" || actorClass == string(ActorAIAgent)) {
			rec.ActorClass = actorClass
		}
		mergeIntelCredential(rec, credHash, credPrefix, credConfirmed)
		if rec.IdentityHash == "" && identityHash != "" {
			rec.IdentityHash = identityHash
		}
		if rec.DisclosedModel == "" && model != "" {
			rec.DisclosedModel = model
		}
		if rec.DisclosedHarness == "" && harness != "" {
			rec.DisclosedHarness = harness
		}
		if rec.DisclosedIntent == "" && disclosedIntent != "" {
			rec.DisclosedIntent = disclosedIntent
		}
		if classifyIntelConfidence(cleanReason, rec.HitCount) == intelConfidenceHigh {
			rec.Confidence = intelConfidenceHigh
		}
		enrichIntelRecordSummary(rec)
		// Refresh the backing ttlCache entry so continuously active attackers do not vanish
		// before their extended ExpiresAt deadline.
		st.entries.Add(ipHash, entry)
	}
	if st.mirror != nil {
		delta := max(entry.localHits-entry.queuedHits, 0)
		shouldImmediate := entry.lastMirroredAt.IsZero() ||
			entry.record.Confidence != entry.mirroredConfidence ||
			len(entry.record.Reasons) != entry.mirroredReasonCount ||
			len(entry.record.ASILayers) != entry.mirroredASILayerCount ||
			len(entry.record.VerifiedLurePlacements) != entry.mirroredVerifiedPlacementCount ||
			now.Sub(entry.lastMirroredAt) >= intelMirrorCoalesceInterval
		if shouldImmediate || delta > 0 {
			targetEntry := entry
			op := intelMirrorWriteOp{
				record:   cloneIntelRecord(entry.record),
				hitDelta: delta,
				ttl:      st.ttl,
				onApplied: func(appliedDelta, clusterHits int64, ok bool) {
					st.mu.Lock()
					defer st.mu.Unlock()
					if !ok {
						targetEntry.queuedHits = max(targetEntry.queuedHits-appliedDelta, targetEntry.syncedHits)
						return
					}
					targetEntry.syncedHits += appliedDelta
					if targetEntry.queuedHits < targetEntry.syncedHits {
						targetEntry.queuedHits = targetEntry.syncedHits
					}
					appliedAt := time.Now().UTC()
					targetEntry.lastMirroredAt = appliedAt
					if clusterHits > targetEntry.clusterHits {
						targetEntry.clusterHits = clusterHits
					}
					targetEntry.record.HitCount = max(targetEntry.localHits, targetEntry.clusterHits)
					if targetEntry.record.HitCount >= 2 && targetEntry.record.Confidence != intelConfidenceHigh {
						targetEntry.record.Confidence = intelConfidenceHigh
						enrichIntelRecordSummary(&targetEntry.record)
						enqueueIntelWebhookLocked(st, targetEntry, appliedAt)
					} else {
						enrichIntelRecordSummary(&targetEntry.record)
					}
				},
			}
			var queued bool
			if shouldImmediate {
				queued = st.mirror.EnqueueWrite(op)
			} else {
				queued = st.mirror.DeferWrite(op)
			}
			if queued {
				entry.queuedHits += delta
				if shouldImmediate {
					entry.lastMirroredAt = now
					entry.mirroredConfidence = entry.record.Confidence
					entry.mirroredReasonCount = len(entry.record.Reasons)
					entry.mirroredASILayerCount = len(entry.record.ASILayers)
					entry.mirroredVerifiedPlacementCount = len(entry.record.VerifiedLurePlacements)
				}
			}
		}
	}
	recordedConfidence := entry.record.Confidence
	enqueueIntelWebhookLocked(st, entry, now)
	st.mu.Unlock()
	s.incAttackerIntelSighting(recordedConfidence)
}

func enqueueIntelWebhookLocked(st *attackerIntelStore, entry *attackerIntelEntry, now time.Time) {
	if st == nil || st.webhook == nil || entry == nil {
		return
	}
	if entry.record.Confidence != intelConfidenceHigh ||
		entry.pushState != intelPushIdle ||
		(!entry.nextRetryAt.IsZero() && now.Before(entry.nextRetryAt)) {
		return
	}
	if entry.deliveryID == "" {
		entry.deliveryID = deterministicRFC4122UUID("intel-webhook-delivery|" + entry.record.Policy + "|" + entry.record.IPHash + "|" + entry.record.FirstSeen.UTC().Format(time.RFC3339Nano))
	}
	cp := cloneIntelRecord(entry.record)
	targetEntry := entry
	mirror := st.mirror
	retryBackoff := st.retryBackoff
	if retryBackoff <= 0 {
		retryBackoff = intelWebhookRetryBackoff
	}
	outcomeFn := st.onWebhookOutcome
	job := intelWebhookJob{
		record:     cp,
		deliveryID: entry.deliveryID,
		onOutcome:  outcomeFn,
		onResult: func(delivered bool) {
			st.mu.Lock()
			defer st.mu.Unlock()
			if delivered {
				targetEntry.pushState = intelPushDelivered
				targetEntry.nextRetryAt = time.Time{}
			} else {
				targetEntry.pushState = intelPushIdle
				targetEntry.nextRetryAt = time.Now().UTC().Add(retryBackoff)
			}
		},
	}
	if mirror != nil {
		expiresAt := cp.ExpiresAt
		hashKey := cp.IPHash
		job.claim = func(ctx context.Context) (string, webhookClaimStatus) {
			return mirror.ClaimWebhook(ctx, hashKey)
		}
		job.confirm = func(token string) {
			mirror.ConfirmWebhook(hashKey, token, expiresAt)
		}
		job.release = func(token string) {
			mirror.ReleaseWebhook(hashKey, token)
		}
	}
	entry.pushState = intelPushInFlight
	if !st.webhook.enqueue(job) {
		entry.pushState = intelPushIdle
		entry.nextRetryAt = now.Add(retryBackoff)
		if outcomeFn != nil {
			outcomeFn("dropped")
		}
	}
}

func cloneIntelRecord(in AttackerIntelRecord) AttackerIntelRecord {
	out := in
	out.Reasons = slices.Clone(in.Reasons)
	out.HumanReasons = slices.Clone(in.HumanReasons)
	out.Tags = slices.Clone(in.Tags)
	out.RecommendedActions = slices.Clone(in.RecommendedActions)
	out.LurePlacements = slices.Clone(in.LurePlacements)
	out.VerifiedLurePlacements = slices.Clone(in.VerifiedLurePlacements)
	out.ASILayers = slices.Clone(in.ASILayers)
	out.UserAgents = slices.Clone(in.UserAgents)
	out.PlantIDs = slices.Clone(in.PlantIDs)
	return out
}

func mergeIntelRecords(local, remote AttackerIntelRecord) AttackerIntelRecord {
	out := cloneIntelRecord(local)
	if out.IP == "" {
		out.IP = remote.IP
		out.CIDR = remote.CIDR
	}
	if out.Policy == "" {
		out.Policy = remote.Policy
	}
	if remote.HitCount > out.HitCount {
		out.HitCount = remote.HitCount
	}
	if remote.TrapDepth > out.TrapDepth {
		out.TrapDepth = remote.TrapDepth
	}
	if remote.Confidence == intelConfidenceHigh || out.HitCount >= 2 {
		out.Confidence = intelConfidenceHigh
	}
	for _, r := range remote.Reasons {
		out.Reasons = appendBoundedUnique(out.Reasons, r, maxIntelReasonsPerEntry)
	}
	for _, lp := range remote.LurePlacements {
		out.LurePlacements = appendBoundedUnique(out.LurePlacements, lp, maxIntelLurePlacements)
	}
	for _, lp := range remote.VerifiedLurePlacements {
		out.VerifiedLurePlacements = appendBoundedUnique(out.VerifiedLurePlacements, lp, maxIntelLurePlacements)
	}
	for _, layer := range remote.ASILayers {
		out.ASILayers = appendBoundedUnique(out.ASILayers, layer, maxIntelASILayers)
	}
	for _, ua := range remote.UserAgents {
		out.UserAgents = appendBoundedUnique(out.UserAgents, ua, maxIntelUAsPerEntry)
	}
	for _, pid := range remote.PlantIDs {
		out.PlantIDs = appendBoundedUnique(out.PlantIDs, pid, maxIntelPlantsPerEntry)
	}
	if out.JA4 == "" && remote.JA4 != "" {
		out.JA4 = remote.JA4
	}
	if out.ASN == "" && remote.ASN != "" {
		out.ASN = remote.ASN
	}
	if remote.ActorClass != "" && (out.ActorClass == "" || remote.ActorClass == string(ActorAIAgent)) {
		out.ActorClass = remote.ActorClass
	}
	for _, tag := range remote.Tags {
		out.Tags = appendBoundedUnique(out.Tags, tag, maxIntelTagsPerEntry)
	}
	mergeIntelCredential(&out, remote.CredentialHash, remote.CredentialPrefix, remote.CredentialConfirmed)
	if out.IdentityHash == "" && remote.IdentityHash != "" {
		out.IdentityHash = remote.IdentityHash
	}
	if out.DisclosedModel == "" && remote.DisclosedModel != "" {
		out.DisclosedModel = remote.DisclosedModel
	}
	if out.DisclosedHarness == "" && remote.DisclosedHarness != "" {
		out.DisclosedHarness = remote.DisclosedHarness
	}
	if out.DisclosedIntent == "" && remote.DisclosedIntent != "" {
		out.DisclosedIntent = remote.DisclosedIntent
	}
	if !remote.FirstSeen.IsZero() && (out.FirstSeen.IsZero() || remote.FirstSeen.Before(out.FirstSeen)) {
		out.FirstSeen = remote.FirstSeen
	}
	if remote.LastSeen.After(out.LastSeen) {
		out.LastSeen = remote.LastSeen
	}
	if remote.ExpiresAt.After(out.ExpiresAt) {
		out.ExpiresAt = remote.ExpiresAt
	}
	enrichIntelRecordSummary(&out)
	return out
}

func (q AttackerIntelQuery) matches(rec *AttackerIntelRecord) bool {
	return (q.MinHits <= 0 || rec.HitCount >= q.MinHits) &&
		(q.MinConfidence != intelConfidenceHigh || rec.Confidence == intelConfidenceHigh)
}

// localSnapshotLocked can filter before cloning because no remote record
// can change the hit count or confidence. Size the output to the matches,
// keeping entry pointers only while the store lock is held.
func (st *attackerIntelStore) localSnapshotLocked(keys []string, now time.Time, q AttackerIntelQuery) []AttackerIntelRecord {
	selected := make([]*attackerIntelEntry, 0, len(keys))
	for _, key := range keys {
		entry, ok := st.entries.Peek(key)
		if ok && entry != nil && !now.After(entry.record.ExpiresAt) && q.matches(&entry.record) {
			selected = append(selected, entry)
		}
	}
	out := make([]AttackerIntelRecord, len(selected))
	for i, entry := range selected {
		out[i] = cloneIntelRecord(entry.record)
	}
	return out
}

func (s *Server) snapshotAttackerIntel(ctx context.Context, q AttackerIntelQuery) (records []AttackerIntelRecord, complete bool) {
	if s == nil || s.attackerIntel == nil {
		return nil, true
	}
	if q.Policy != "" && q.Policy != s.pol.Name {
		return nil, true
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, false
	}
	now := time.Now().UTC()
	st := s.attackerIntel

	st.mu.Lock()
	keys := st.entries.Keys()
	mirror := st.mirror
	complete = true
	var out []AttackerIntelRecord
	if mirror == nil {
		out = st.localSnapshotLocked(keys, now, q)
		st.mu.Unlock()
	} else {
		byHash := make(map[string]AttackerIntelRecord, len(keys))
		for _, k := range keys {
			entry, ok := st.entries.Peek(k)
			if !ok || entry == nil || now.After(entry.record.ExpiresAt) {
				continue
			}
			byHash[k] = cloneIntelRecord(entry.record)
		}
		st.mu.Unlock()
		remoteRecs, remoteOK := mirror.FetchActive(ctx)
		if !remoteOK {
			complete = false
		}
		for _, remote := range remoteRecs {
			if remote.IPHash == "" || !remote.ExpiresAt.After(now) {
				continue
			}
			if existing, ok := byHash[remote.IPHash]; ok {
				byHash[remote.IPHash] = mergeIntelRecords(existing, remote)
			} else {
				byHash[remote.IPHash] = remote
			}
		}
		out = make([]AttackerIntelRecord, 0, len(byHash))
		for _, rec := range byHash {
			if q.matches(&rec) {
				out = append(out, rec)
			}
		}
	}

	// Both paths now own their records. Redact and enrich outside the lock.
	out = slices.DeleteFunc(out, func(rec AttackerIntelRecord) bool {
		_, _, exportable := canonicalIPAndCIDR(rec.IP)
		return !exportable
	})
	for i := range out {
		if !q.IncludeRawIP {
			out[i].IP = ""
			out[i].CIDR = ""
		}
		enrichIntelRecordSummary(&out[i])
	}
	if q.LuredOnly {
		// Lured is derived during enrichment and may be stale in storage.
		out = slices.DeleteFunc(out, func(rec AttackerIntelRecord) bool { return !rec.Lured })
	}
	return out, complete
}

// AttackerIntelSnapshot aggregates confirmed, origin-safe attacker intel across all Router policies.
func (r *Router) AttackerIntelSnapshot(q AttackerIntelQuery) AttackerIntelSnapshot {
	return r.AttackerIntelSnapshotContext(context.Background(), q)
}

// AttackerIntelSnapshotContext aggregates confirmed, origin-safe attacker intel across all Router
// policies while honoring request context cancellation for Valkey reads.
func (r *Router) AttackerIntelSnapshotContext(ctx context.Context, q AttackerIntelQuery) AttackerIntelSnapshot {
	snap := AttackerIntelSnapshot{
		GeneratedAt: time.Now().UTC(),
		Records:     make([]AttackerIntelRecord, 0),
	}
	seenHooks := make(map[*intelWebhookPusher]struct{}, 2)
	if r.sharedIntelWebhook != nil {
		seenHooks[r.sharedIntelWebhook] = struct{}{}
		snap.WebhookSent += r.sharedIntelWebhook.sent.Load()
		snap.WebhookDrops += r.sharedIntelWebhook.dropped.Load()
	}
	for _, srv := range r.servers {
		if ctx != nil && ctx.Err() != nil {
			snap.Incomplete = true
			break
		}
		recs, ok := srv.snapshotAttackerIntel(ctx, q)
		if !ok {
			snap.Incomplete = true
		}
		// Reuse a dense result, but never retain a full inventory behind
		// a sparse filtered result or turn an empty JSON array into null.
		if len(snap.Records) == 0 && len(recs) > 0 && len(recs) == cap(recs) {
			snap.Records = recs
		} else {
			snap.Records = append(snap.Records, recs...)
		}
		if srv.attackerIntel != nil && srv.attackerIntel.webhook != nil {
			if _, counted := seenHooks[srv.attackerIntel.webhook]; !counted {
				seenHooks[srv.attackerIntel.webhook] = struct{}{}
				snap.WebhookSent += srv.attackerIntel.webhook.sent.Load()
				snap.WebhookDrops += srv.attackerIntel.webhook.dropped.Load()
			}
		}
	}
	slices.SortFunc(snap.Records, func(a, b AttackerIntelRecord) int {
		if a.LastSeen.After(b.LastSeen) {
			return -1
		}
		if a.LastSeen.Before(b.LastSeen) {
			return 1
		}
		return cmp.Compare(a.IPHash, b.IPHash)
	})
	snap.TotalRecords = len(snap.Records)
	for _, rec := range snap.Records {
		if rec.Confidence == intelConfidenceHigh {
			snap.HighCount++
		} else {
			snap.MediumCount++
		}
	}
	return snap
}

func deterministicRFC4122UUID(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	var b [16]byte
	copy(b[:], sum[:16])
	b[6] = (b[6] & 0x0f) | 0x50 // RFC 4122 version 5 (name-based hash)
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant 1
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// FormatAttackerIntel serializes an AttackerIntelSnapshot into json, cloudflare, aws-waf,
// envoy-rbac, crowdsec, stix, or txt format for direct WAF/SIEM ingestion.
func FormatAttackerIntel(snap AttackerIntelSnapshot, format string) (contentType string, body []byte, err error) {
	return FormatAttackerIntelWithIOCs(snap, nil, format)
}

// FormatAttackerIntelWithIOCs extends FormatAttackerIntel with optional static payload IOC
// reports (dropped payload SHA-256 hashes, callback URLs, and crypto-miner wallets) included as
// STIX 2.1 indicators when format=="stix".
func FormatAttackerIntelWithIOCs(snap AttackerIntelSnapshot, payloadIOCs []PayloadIOCReport, format string) (contentType string, body []byte, err error) {
	f := strings.ToLower(strings.TrimSpace(cmp.Or(format, "json")))
	now := time.Now().UTC()

	// Validate host addresses for every non-JSON enforcement format and omit already-expired entries.
	// Refuse incomplete snapshots for enforcement formats so partial Valkey reads cannot truncate a WAF deny list.
	liveEnforcementRecords := func() ([]AttackerIntelRecord, error) {
		if snap.Incomplete {
			return nil, fmt.Errorf("%w: refusing partial %q enforcement export", ErrIntelSnapshotIncomplete, f)
		}
		out := make([]AttackerIntelRecord, 0, len(snap.Records))
		for _, rec := range snap.Records {
			if !rec.ExpiresAt.IsZero() && !rec.ExpiresAt.After(now) {
				continue
			}
			cp := cloneIntelRecord(rec)
			if err := ValidateAndCanonicalizeIntelAddress(&cp); err != nil {
				return nil, err
			}
			if cp.IP == "" {
				continue
			}
			out = append(out, cp)
		}
		return out, nil
	}

	switch f {
	case "json":
		b, err := json.MarshalIndent(snap, "", "  ")
		return "application/json; charset=utf-8", b, err

	case "txt":
		recs, err := liveEnforcementRecords()
		if err != nil {
			return "", nil, err
		}
		var buf strings.Builder
		seen := make(map[string]struct{}, len(recs))
		for _, rec := range recs {
			if _, dup := seen[rec.CIDR]; dup {
				continue
			}
			seen[rec.CIDR] = struct{}{}
			buf.WriteString(rec.CIDR)
			buf.WriteByte('\n')
		}
		return "text/plain; charset=utf-8", []byte(buf.String()), nil

	case "cloudflare":
		recs, err := liveEnforcementRecords()
		if err != nil {
			return "", nil, err
		}
		type cfItem struct {
			IP      string `json:"ip"`
			Comment string `json:"comment"`
		}
		items := make([]cfItem, 0, len(recs))
		ips := make([]string, 0, len(recs))
		seen := make(map[string]struct{}, len(recs))
		for _, rec := range recs {
			if _, dup := seen[rec.IP]; dup {
				continue
			}
			seen[rec.IP] = struct{}{}
			reason := ""
			if len(rec.Reasons) > 0 {
				reason = rec.Reasons[0]
			}
			items = append(items, cfItem{
				IP:      rec.IP,
				Comment: fmt.Sprintf("chicane policy=%s confidence=%s hits=%d reason=%s", rec.Policy, rec.Confidence, rec.HitCount, reason),
			})
			ips = append(ips, rec.IP)
		}
		resp := map[string]any{
			"generated_at": snap.GeneratedAt,
			"count":        len(items),
			"items":        items,
		}
		if len(ips) > 0 {
			expr := "ip.src in {" + strings.Join(ips, " ") + "}"
			if len(expr) <= maxCloudflareFilterExprBytes {
				resp["filter_expression"] = expr
			} else {
				resp["filter_expression_omitted"] = true
				resp["filter_expression_note"] = "Exceeds Cloudflare 4096-byte inline rule expression cap; import items into a Cloudflare Custom IP List and reference it with ip.src in $list_name."
			}
		} else {
			resp["filter_expression"] = ""
		}
		b, err := json.MarshalIndent(resp, "", "  ")
		return "application/json; charset=utf-8", b, err

	case "aws-waf":
		const maxAWSWAFIPSetAddresses = 10000
		recs, err := liveEnforcementRecords()
		if err != nil {
			return "", nil, err
		}
		v4 := make([]string, 0, len(recs))
		v6 := make([]string, 0)
		seen := make(map[string]struct{}, len(recs))
		for _, rec := range recs {
			if _, dup := seen[rec.CIDR]; dup {
				continue
			}
			seen[rec.CIDR] = struct{}{}
			if strings.Contains(rec.CIDR, ":") {
				v6 = append(v6, rec.CIDR)
			} else {
				v4 = append(v4, rec.CIDR)
			}
		}
		if len(v4) > maxAWSWAFIPSetAddresses || len(v6) > maxAWSWAFIPSetAddresses {
			return "", nil, fmt.Errorf("%w: aws-waf IPSet limit of %d addresses exceeded (ipv4=%d, ipv6=%d); filter with policy or min_hits", ErrIntelExportTooLarge, maxAWSWAFIPSetAddresses, len(v4), len(v6))
		}
		b, err := json.MarshalIndent(map[string]any{
			"generated_at": snap.GeneratedAt,
			"ipv4": map[string]any{
				"IPAddressVersion": "IPV4",
				"Addresses":        v4,
			},
			"ipv6": map[string]any{
				"IPAddressVersion": "IPV6",
				"Addresses":        v6,
			},
		}, "", "  ")
		return "application/json; charset=utf-8", b, err

	case "envoy-rbac":
		recs, err := liveEnforcementRecords()
		if err != nil {
			return "", nil, err
		}
		principals := make([]map[string]any, 0, len(recs))
		seen := make(map[string]struct{}, len(recs))
		for _, rec := range recs {
			if _, dup := seen[rec.IP]; dup {
				continue
			}
			seen[rec.IP] = struct{}{}
			prefixLen := 32
			if strings.Contains(rec.IP, ":") {
				prefixLen = 128
			}
			principals = append(principals, map[string]any{
				"remote_ip": map[string]any{
					"address_prefix": rec.IP,
					"prefix_len":     prefixLen,
				},
			})
		}
		policiesMap := map[string]any{}
		if len(principals) > 0 {
			policiesMap["chicane-intel"] = map[string]any{
				"permissions": []map[string]any{{"any": true}},
				"principals":  principals,
			}
		}
		b, err := json.MarshalIndent(map[string]any{
			"action":   "DENY",
			"policies": policiesMap,
		}, "", "  ")
		return "application/json; charset=utf-8", b, err

	case "crowdsec":
		recs, err := liveEnforcementRecords()
		if err != nil {
			return "", nil, err
		}
		type csDecision struct {
			Duration string `json:"duration"`
			Origin   string `json:"origin"`
			Reason   string `json:"reason"`
			Scope    string `json:"scope"`
			Type     string `json:"type"`
			Value    string `json:"value"`
		}
		out := make([]csDecision, 0, len(recs))
		seen := make(map[string]struct{}, len(recs))
		for _, rec := range recs {
			if _, dup := seen[rec.IP]; dup {
				continue
			}
			var dur time.Duration
			if rec.ExpiresAt.IsZero() {
				dur = time.Hour
			} else {
				dur = rec.ExpiresAt.Sub(now).Round(time.Second)
				if dur <= 0 {
					continue
				}
			}
			seen[rec.IP] = struct{}{}
			reason := "chicane:canary_confirmed"
			if len(rec.Reasons) > 0 {
				reason = rec.Reasons[0]
			}
			out = append(out, csDecision{
				Duration: dur.String(),
				Origin:   "chicane",
				Reason:   reason,
				Scope:    "ip",
				Type:     "ban",
				Value:    rec.IP,
			})
		}
		b, err := json.MarshalIndent(out, "", "  ")
		return "application/json; charset=utf-8", b, err

	case "stix":
		recs, err := liveEnforcementRecords()
		if err != nil {
			return "", nil, err
		}
		objects := make([]map[string]any, 0, len(recs))
		seen := make(map[string]struct{}, len(recs))
		for _, rec := range recs {
			if _, dup := seen[rec.IP]; dup {
				continue
			}
			seen[rec.IP] = struct{}{}
			addrType := "ipv4-addr"
			if strings.Contains(rec.IP, ":") {
				addrType = "ipv6-addr"
			}
			created := rec.FirstSeen.UTC()
			if created.IsZero() {
				created = now
			}
			modified := rec.LastSeen.UTC()
			if modified.IsZero() || modified.Before(created) {
				modified = created
			}
			validUntil := rec.ExpiresAt.UTC()
			if validUntil.IsZero() {
				validUntil = modified.Add(defaultAttackerIntelTTL)
			}
			indUUID := deterministicRFC4122UUID("stix-ind|" + rec.Policy + "|" + rec.IP + "|" + created.Format(stixTimestampLayout))
			conf := 65
			if rec.Confidence == intelConfidenceHigh {
				conf = 90
			}
			indicator := map[string]any{
				"type":            "indicator",
				"spec_version":    "2.1",
				"id":              "indicator--" + indUUID,
				"created":         created.Format(stixTimestampLayout),
				"modified":        modified.Format(stixTimestampLayout),
				"name":            fmt.Sprintf("Confirmed decoy attacker %s (%s)", rec.IP, rec.Policy),
				"pattern_type":    "stix",
				"pattern":         fmt.Sprintf("[%s:value = '%s']", addrType, rec.IP),
				"valid_from":      created.Format(stixTimestampLayout),
				"valid_until":     validUntil.Format(stixTimestampLayout),
				"confidence":      conf,
				"indicator_types": []string{"malicious-activity"},
			}
			labels := slices.Clone(rec.Reasons)
			for _, tag := range rec.Tags {
				labels = appendBoundedUnique(labels, tag, maxIntelReasonsPerEntry+maxIntelTagsPerEntry+2)
			}
			if rec.ASN != "" {
				labels = append(labels, "asn:"+rec.ASN)
			}
			if rec.CredentialHash != "" {
				labels = append(labels, "credential_hash:"+rec.CredentialHash)
			}
			if rec.Lured {
				indicator["x_chicane_lured"] = true
			}
			if rec.KillChainStage > 0 {
				indicator["x_chicane_stage"] = rec.KillChainStage
			}
			if len(labels) > 0 {
				indicator["labels"] = labels
			}
			objects = append(objects, indicator)
		}
		seenIOC := make(map[string]struct{}, len(payloadIOCs)*2)
		for _, ioc := range payloadIOCs {
			if ioc.SHA256 == "" {
				continue
			}
			created := ioc.FirstSeen.UTC()
			if created.IsZero() {
				created = now
			}
			modified := ioc.LastSeen.UTC()
			if modified.IsZero() || modified.Before(created) {
				modified = created
			}
			validUntil := modified.Add(defaultPayloadIOCTTL)
			if _, dup := seenIOC["sha256:"+ioc.SHA256]; !dup {
				seenIOC["sha256:"+ioc.SHA256] = struct{}{}
				fileInd := map[string]any{
					"type":            "indicator",
					"spec_version":    "2.1",
					"id":              "indicator--" + deterministicRFC4122UUID("stix-file|"+ioc.SHA256),
					"created":         created.Format(stixTimestampLayout),
					"modified":        modified.Format(stixTimestampLayout),
					"name":            fmt.Sprintf("Flagged uploaded payload SHA-256 (%s)", ioc.SHA256[:12]),
					"pattern_type":    "stix",
					"pattern":         fmt.Sprintf("[file:hashes.'SHA-256' = '%s']", ioc.SHA256),
					"valid_from":      created.Format(stixTimestampLayout),
					"valid_until":     validUntil.Format(stixTimestampLayout),
					"confidence":      75,
					"indicator_types": []string{"malicious-activity"},
				}
				if len(ioc.AttackTechniques) > 0 {
					fileInd["labels"] = ioc.AttackTechniques
				}
				objects = append(objects, fileInd)
			}
			for _, u := range ioc.URLs {
				if _, dup := seenIOC["url:"+u]; dup {
					continue
				}
				seenIOC["url:"+u] = struct{}{}
				escaped := strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(u)
				objects = append(objects, map[string]any{
					"type":            "indicator",
					"spec_version":    "2.1",
					"id":              "indicator--" + deterministicRFC4122UUID("stix-url|"+u),
					"created":         created.Format(stixTimestampLayout),
					"modified":        modified.Format(stixTimestampLayout),
					"name":            "Unverified payload callback URL",
					"pattern_type":    "stix",
					"pattern":         fmt.Sprintf("[url:value = '%s']", escaped),
					"valid_from":      created.Format(stixTimestampLayout),
					"valid_until":     validUntil.Format(stixTimestampLayout),
					"confidence":      25,
					"indicator_types": []string{"unknown"},
				})
			}
			for _, w := range ioc.Wallets {
				if _, dup := seenIOC["wallet:"+w]; dup {
					continue
				}
				seenIOC["wallet:"+w] = struct{}{}
				_, rawAddr, _ := strings.Cut(w, ":")
				if rawAddr == "" {
					rawAddr = w
				}
				objects = append(objects, map[string]any{
					"type":            "indicator",
					"spec_version":    "2.1",
					"id":              "indicator--" + deterministicRFC4122UUID("stix-wallet|"+w),
					"created":         created.Format(stixTimestampLayout),
					"modified":        modified.Format(stixTimestampLayout),
					"name":            "Cryptocurrency wallet extracted from attacker payload",
					"pattern_type":    "stix",
					"pattern":         fmt.Sprintf("[cryptocurrency-wallet:value = '%s']", rawAddr),
					"valid_from":      created.Format(stixTimestampLayout),
					"valid_until":     validUntil.Format(stixTimestampLayout),
					"confidence":      55,
					"indicator_types": []string{"malicious-activity"},
				})
			}
		}
		objBytes, _ := json.Marshal(objects)
		bundleUUID := deterministicRFC4122UUID("stix-bundle|" + snap.GeneratedAt.UTC().Format(time.RFC3339Nano) + "|" + string(objBytes))
		b, err := json.MarshalIndent(map[string]any{
			"type":    "bundle",
			"id":      "bundle--" + bundleUUID,
			"objects": objects,
		}, "", "  ")
		return "application/stix+json; version=2.1", b, err

	case "nginx-geo":
		recs, err := liveEnforcementRecords()
		if err != nil {
			return "", nil, err
		}
		var buf strings.Builder
		buf.WriteString("# Generated by chicane export-intel (nginx geo block)\n")
		buf.WriteString("# Include inside http { geo $chicane_blocked { default 0; include chicane-block.geo; } }\n")
		seen := make(map[string]struct{}, len(recs))
		for _, rec := range recs {
			if _, dup := seen[rec.CIDR]; dup {
				continue
			}
			seen[rec.CIDR] = struct{}{}
			exp := ""
			if !rec.ExpiresAt.IsZero() {
				exp = " # expires=" + rec.ExpiresAt.UTC().Format(time.RFC3339)
			}
			buf.WriteString(rec.CIDR)
			buf.WriteString(" 1;")
			buf.WriteString(exp)
			buf.WriteByte('\n')
		}
		return "text/plain; charset=utf-8", []byte(buf.String()), nil

	case "haproxy":
		recs, err := liveEnforcementRecords()
		if err != nil {
			return "", nil, err
		}
		var buf strings.Builder
		buf.WriteString("# Generated by chicane export-intel (HAProxy ACL IP list)\n")
		seen := make(map[string]struct{}, len(recs))
		for _, rec := range recs {
			if _, dup := seen[rec.CIDR]; dup {
				continue
			}
			seen[rec.CIDR] = struct{}{}
			safePolicy := sanitizeIntelCommentToken(rec.Policy)
			if !rec.ExpiresAt.IsZero() {
				fmt.Fprintf(&buf, "# policy=%s expires=%s\n%s\n", safePolicy, rec.ExpiresAt.UTC().Format(time.RFC3339), rec.CIDR)
			} else {
				fmt.Fprintf(&buf, "# policy=%s\n%s\n", safePolicy, rec.CIDR)
			}
		}
		return "text/plain; charset=utf-8", []byte(buf.String()), nil

	case "nftables":
		recs, err := liveEnforcementRecords()
		if err != nil {
			return "", nil, err
		}
		maxTTLByIP := make(map[string]int64, len(recs))
		order := make([]string, 0, len(recs))
		for _, rec := range recs {
			ttlSec := int64(defaultAttackerIntelTTL / time.Second)
			if !rec.ExpiresAt.IsZero() {
				rem := int64(rec.ExpiresAt.Sub(now) / time.Second)
				if rem <= 0 {
					continue
				}
				ttlSec = rem
			}
			prev, exists := maxTTLByIP[rec.IP]
			if !exists {
				order = append(order, rec.IP)
				maxTTLByIP[rec.IP] = ttlSec
			} else if ttlSec > prev {
				maxTTLByIP[rec.IP] = ttlSec
			}
		}
		v4 := make([]string, 0, len(order))
		v6 := make([]string, 0)
		for _, ip := range order {
			entry := fmt.Sprintf("%s timeout %ds", ip, maxTTLByIP[ip])
			if strings.Contains(ip, ":") {
				v6 = append(v6, entry)
			} else {
				v4 = append(v4, entry)
			}
		}
		var buf strings.Builder
		buf.WriteString("# Generated by chicane export-intel (nftables expiring sets)\n")
		buf.WriteString("table inet chicane_block {\n")
		buf.WriteString("  set blocked_v4 {\n")
		buf.WriteString("    type ipv4_addr\n")
		buf.WriteString("    flags timeout\n")
		buf.WriteString("  }\n")
		buf.WriteString("  set blocked_v6 {\n")
		buf.WriteString("    type ipv6_addr\n")
		buf.WriteString("    flags timeout\n")
		buf.WriteString("  }\n")
		buf.WriteString("}\n")
		buf.WriteString("flush set inet chicane_block blocked_v4\n")
		buf.WriteString("flush set inet chicane_block blocked_v6\n")
		if len(v4) > 0 {
			buf.WriteString("add element inet chicane_block blocked_v4 { ")
			buf.WriteString(strings.Join(v4, ", "))
			buf.WriteString(" }\n")
		}
		if len(v6) > 0 {
			buf.WriteString("add element inet chicane_block blocked_v6 { ")
			buf.WriteString(strings.Join(v6, ", "))
			buf.WriteString(" }\n")
		}
		return "text/plain; charset=utf-8", []byte(buf.String()), nil

	default:
		return "", nil, fmt.Errorf("unsupported intel export format %q (supported: json, cloudflare, aws-waf, envoy-rbac, crowdsec, stix, nginx-geo, haproxy, nftables, txt)", format)
	}
}

func sanitizeIntelCommentToken(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "unknown"
	}
	var b strings.Builder
	b.Grow(min(len(trimmed), 128))
	for i := 0; i < len(trimmed) && b.Len() < 128; i++ {
		c := trimmed[i]
		if c >= 0x21 && c <= 0x7e {
			b.WriteByte(c)
		} else if c == ' ' || c == '\t' {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

// ParseAllowlistPrefixes parses operator-supplied IP or CIDR allowlist entries into canonical
// masked netip.Prefixes, rejecting zoned IPv6 addresses, invalid prefixes, and non-empty lists
// that contain no usable entries.
func ParseAllowlistPrefixes(entries []string) ([]netip.Prefix, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	prefixes := make([]netip.Prefix, 0, len(entries))
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.ContainsRune(s, '/') {
			pfx, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("invalid allowlist IP/CIDR %q: %w", raw, err)
			}
			pfx = pfx.Masked()
			if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
				pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96).Masked()
			}
			if !pfx.IsValid() {
				return nil, fmt.Errorf("invalid allowlist IP/CIDR %q", raw)
			}
			prefixes = append(prefixes, pfx)
			continue
		}
		addr, err := netip.ParseAddr(s)
		if err != nil || addr.Zone() != "" {
			return nil, fmt.Errorf("invalid allowlist IP/CIDR %q", raw)
		}
		addr = addr.Unmap()
		pfx := netip.PrefixFrom(addr, addr.BitLen())
		if !pfx.IsValid() {
			return nil, fmt.Errorf("invalid allowlist IP/CIDR %q", raw)
		}
		prefixes = append(prefixes, pfx)
	}
	if len(prefixes) == 0 {
		return nil, errors.New("allowlist contains no valid IP or CIDR entries")
	}
	return prefixes, nil
}

// AllowlistContainsAddr reports whether addr matches any prefix in prefixes, preserving
// membership across IPv4-mapped IPv6 supernets (e.g. ::fffe:0:0/95).
func AllowlistContainsAddr(prefixes []netip.Prefix, addr netip.Addr) bool {
	if !addr.IsValid() || len(prefixes) == 0 {
		return false
	}
	unmapped := addr.Unmap()
	var mapped netip.Addr
	if unmapped.Is4() {
		mapped = netip.AddrFrom16(unmapped.As16())
	}
	for _, pfx := range prefixes {
		if pfx.Contains(unmapped) {
			return true
		}
		if mapped.IsValid() && pfx.Contains(mapped) {
			return true
		}
	}
	return false
}

// FilterAttackerIntelByAllowlist removes records whose IP falls inside any operator-supplied
// allowlist CIDR/IP and optionally overrides the expiration TTL for still-live records.
func FilterAttackerIntelByAllowlist(snap AttackerIntelSnapshot, allowCIDRs []string, overrideTTL time.Duration) (AttackerIntelSnapshot, error) {
	prefixes, err := ParseAllowlistPrefixes(allowCIDRs)
	if err != nil {
		return AttackerIntelSnapshot{}, err
	}

	now := time.Now().UTC()
	out := snap
	filtered := make([]AttackerIntelRecord, 0, len(snap.Records))
	highCount, medCount := 0, 0
	for _, rec := range snap.Records {
		if len(prefixes) > 0 {
			if rawHost := cmp.Or(strings.TrimSpace(rec.IP), strings.TrimSpace(rec.CIDR)); rawHost != "" {
				if addr, parseErr := ParseExactHostIP(rawHost); parseErr == nil {
					if AllowlistContainsAddr(prefixes, addr) {
						continue
					}
				}
			}
		}
		cp := cloneIntelRecord(rec)
		if overrideTTL > 0 && (cp.ExpiresAt.IsZero() || cp.ExpiresAt.After(now)) {
			cp.ExpiresAt = now.Add(overrideTTL)
		}
		if cp.Confidence == intelConfidenceHigh {
			highCount++
		} else {
			medCount++
		}
		filtered = append(filtered, cp)
	}
	out.Records = filtered
	out.TotalRecords = len(filtered)
	out.HighCount = highCount
	out.MediumCount = medCount
	return out, nil
}

func sanitizeTransportErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Op + ": " + ue.Err.Error()
	}
	if err == nil {
		return ""
	}
	return err.Error()
}

var blockedWebhookPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),         // RFC 1122 "this host on this network" (routes to loopback on Linux)
	netip.MustParsePrefix("100.64.0.0/10"),     // RFC 6598 CGNAT (also used by some cloud metadata endpoints)
	netip.MustParsePrefix("fd00:ec2::254/128"), // AWS IPv6 IMDS metadata endpoint
	netip.MustParsePrefix("64:ff9b::/96"),      // RFC 6052 well-known NAT64 prefix
	netip.MustParsePrefix("64:ff9b:1::/48"),    // RFC 8215 local-use NAT64 prefix
	netip.MustParsePrefix("2001::/32"),         // RFC 4380 Teredo tunneling
	netip.MustParsePrefix("2002::/16"),         // RFC 3056 6to4 IPv4-embedded IPv6
}

func isBlockedWebhookIP(ip netip.Addr, allowLoopback bool) bool {
	if ip.Zone() != "" {
		return true
	}
	ip = ip.Unmap()
	if !ip.IsValid() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() {
		return true
	}
	if ip.IsLoopback() {
		return !allowLoopback
	}
	for _, pfx := range blockedWebhookPrefixes {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

func parseIntelWebhookConfig(rawURL, secret string) (*url.URL, bool, []byte, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, false, nil, nil
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Hostname() == "" {
		return nil, false, nil, errors.New("invalid intel webhook url: must include scheme and hostname")
	}
	if p := u.Port(); p != "" {
		portNum, portErr := strconv.Atoi(p)
		if portErr != nil || portNum < 1 || portNum > 65535 {
			return nil, false, nil, fmt.Errorf("invalid intel webhook url port %q: must be 1-65535", p)
		}
	}
	isLoopback := false
	if ip, parseErr := netip.ParseAddr(u.Hostname()); parseErr == nil {
		isLoopback = ip.Unmap().IsLoopback()
		if isBlockedWebhookIP(ip, isLoopback) {
			return nil, false, nil, fmt.Errorf("intel webhook host %q resolves to a blocked link-local or special-use address", u.Hostname())
		}
	} else if strings.EqualFold(u.Hostname(), "localhost") {
		isLoopback = true
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !isLoopback) {
		return nil, false, nil, fmt.Errorf("intel webhook host %q must use https (http is allowed only for loopback)", u.Hostname())
	}
	trimmedSecret := strings.TrimSpace(secret)
	if trimmedSecret == "" {
		return nil, false, nil, errors.New("EXTPROC_INTEL_WEBHOOK_SECRET is required when EXTPROC_INTEL_WEBHOOK_URL is set")
	}
	return u, isLoopback, []byte(trimmedSecret), nil
}

// ValidateIntelWebhookConfig checks that an optional intel webhook URL uses HTTPS (or loopback
// HTTP), does not target a blocked link-local/metadata IP, and pairs with a non-empty HMAC secret.
func ValidateIntelWebhookConfig(rawURL, secret string) error {
	_, _, _, err := parseIntelWebhookConfig(rawURL, secret)
	return err
}

type intelWebhookJob struct {
	record     AttackerIntelRecord
	deliveryID string
	claim      func(ctx context.Context) (token string, status webhookClaimStatus)
	confirm    func(token string)
	release    func(token string)
	onOutcome  func(result string)
	onResult   func(delivered bool)
}

type intelWebhookPusher struct {
	targetURL      string
	targetHost     string
	secret         []byte
	client         *http.Client
	ownedTransport *http.Transport
	logger         *slog.Logger
	mu             sync.Mutex
	closed         bool
	ch             chan intelWebhookJob
	stopCtx        context.Context
	stopCancel     context.CancelFunc
	stopOnce       sync.Once
	done           chan struct{}
	sent           atomic.Int64
	dropped        atomic.Int64
}

func newIntelWebhookPusher(rawURL, secret string, logger *slog.Logger) (*intelWebhookPusher, error) {
	u, isLoopback, secretBytes, err := parseIntelWebhookConfig(rawURL, secret)
	if err != nil || u == nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	stopCtx, stopCancel := context.WithCancel(context.Background())
	dialer := &net.Dialer{Timeout: intelWebhookHTTPTimeout}
	requireLoopback := u.Scheme == "http"
	ownedTransport := &http.Transport{
		Proxy:             nil,
		ForceAttemptHTTP2: true,
		IdleConnTimeout:   30 * time.Second,
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			dctx, dialCancel := context.WithTimeout(dctx, intelWebhookHTTPTimeout)
			defer dialCancel()
			host, port, splitErr := net.SplitHostPort(addr)
			if splitErr != nil {
				return nil, splitErr
			}
			ips, lookupErr := net.DefaultResolver.LookupNetIP(dctx, "ip", host)
			if lookupErr != nil {
				return nil, lookupErr
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("no IP addresses resolved for webhook host %q", host)
			}
			for _, ip := range ips {
				if requireLoopback && (ip.Zone() != "" || !ip.Unmap().IsLoopback()) {
					return nil, fmt.Errorf("refusing plaintext http intel webhook connection to non-loopback address %s for %q", ip, host)
				}
				if isBlockedWebhookIP(ip, isLoopback) {
					return nil, fmt.Errorf("refusing intel webhook connection to blocked address %s for %q", ip.Unmap(), host)
				}
			}
			var lastErr error
			for i, ip := range ips {
				attemptCtx := dctx
				var attemptCancel context.CancelFunc
				if remaining := len(ips) - i; remaining > 1 {
					budget := intelWebhookHTTPTimeout / 2
					if dl, hasDL := dctx.Deadline(); hasDL {
						if rem := time.Until(dl) / time.Duration(remaining); rem > 0 && rem < budget {
							budget = rem
						}
					}
					attemptCtx, attemptCancel = context.WithTimeout(dctx, budget)
				}
				conn, dialErr := dialer.DialContext(attemptCtx, network, net.JoinHostPort(ip.Unmap().String(), port))
				if attemptCancel != nil {
					attemptCancel()
				}
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			return nil, lastErr
		},
	}
	p := &intelWebhookPusher{
		targetURL:      u.String(),
		targetHost:     u.Host,
		secret:         secretBytes,
		ownedTransport: ownedTransport,
		client: &http.Client{
			Timeout:   intelWebhookHTTPTimeout,
			Transport: ownedTransport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		logger:     logger,
		ch:         make(chan intelWebhookJob, intelWebhookQueueCap),
		stopCtx:    stopCtx,
		stopCancel: stopCancel,
		done:       make(chan struct{}),
	}
	go p.run()
	return p, nil
}

func (p *intelWebhookPusher) enqueue(job intelWebhookJob) bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		p.dropped.Add(1)
		return false
	}
	accepted := false
	select {
	case p.ch <- job:
		accepted = true
	default:
		p.dropped.Add(1)
	}
	p.mu.Unlock()
	return accepted
}

func (p *intelWebhookPusher) run() {
	defer close(p.done)
	for job := range p.ch {
		if p.stopCtx.Err() != nil {
			p.dropped.Add(1)
			if job.onOutcome != nil {
				job.onOutcome("dropped")
			}
			if job.onResult != nil {
				job.onResult(false)
			}
			continue
		}
		if !job.record.ExpiresAt.IsZero() && !job.record.ExpiresAt.After(time.Now().UTC()) {
			p.dropped.Add(1)
			if job.onOutcome != nil {
				job.onOutcome("dropped")
			}
			if job.onResult != nil {
				job.onResult(false)
			}
			continue
		}
		var claimToken string
		if job.claim != nil {
			var status webhookClaimStatus
			claimToken, status = job.claim(p.stopCtx)
			switch status {
			case webhookClaimDone:
				// Another replica already completed a 2xx delivery for this IP within the dedup window.
				if job.onOutcome != nil {
					job.onOutcome("deduped")
				}
				if job.onResult != nil {
					job.onResult(true)
				}
				continue
			case webhookClaimContended:
				// Another replica holds an in-flight lease; record contention and stay retryable after backoff.
				if job.onOutcome != nil {
					job.onOutcome("contended")
				}
				if job.onResult != nil {
					job.onResult(false)
				}
				continue
			}
		}
		delivered := p.deliver(job.record, job.deliveryID)
		if claimToken != "" {
			if delivered && job.confirm != nil {
				job.confirm(claimToken)
			} else if !delivered && job.release != nil {
				job.release(claimToken)
			}
		}
		if job.onOutcome != nil {
			if delivered {
				job.onOutcome("sent")
			} else {
				job.onOutcome("dropped")
			}
		}
		if job.onResult != nil {
			job.onResult(delivered)
		}
	}
}

func generateWebhookDeliveryID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return deterministicRFC4122UUID(strconv.FormatInt(time.Now().UTC().UnixNano(), 10))
	}
	b[6] = (b[6] & 0x0f) | 0x40 // RFC 4122 version 4
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant 1
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func (p *intelWebhookPusher) deliver(rec AttackerIntelRecord, deliveryID string) bool {
	enrichIntelRecordSummary(&rec)
	payload, err := json.Marshal(map[string]any{
		"event":   "attacker_intel_confirmed",
		"summary": rec.Summary,
		"record":  rec,
	})
	if err != nil {
		p.dropped.Add(1)
		p.logger.Warn("attacker intel webhook marshal failed", "host", p.targetHost, "err", err)
		return false
	}
	ctx, cancel := context.WithTimeout(p.stopCtx, intelWebhookHTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.targetURL, bytes.NewReader(payload))
	if err != nil {
		p.dropped.Add(1)
		p.logger.Warn("attacker intel webhook request build failed", "host", p.targetHost, "err", sanitizeTransportErr(err))
		return false
	}
	ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	if deliveryID == "" {
		deliveryID = generateWebhookDeliveryID()
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "chicane-intel/1.0")
	req.Header.Set("X-Chicane-Timestamp", ts)
	req.Header.Set("X-Chicane-Delivery-ID", deliveryID)
	// Emit both body-only X-Chicane-Signature and versioned X-Chicane-Signature-V2 covering
	// timestamp, delivery ID, and payload for replay + dedupe integrity.
	macV1 := hmac.New(sha256.New, p.secret)
	_, _ = macV1.Write(payload)
	req.Header.Set("X-Chicane-Signature", "sha256="+hex.EncodeToString(macV1.Sum(nil)))
	macV2 := hmac.New(sha256.New, p.secret)
	_, _ = macV2.Write([]byte(ts))
	_, _ = macV2.Write([]byte("."))
	_, _ = macV2.Write([]byte(deliveryID))
	_, _ = macV2.Write([]byte("."))
	_, _ = macV2.Write(payload)
	req.Header.Set("X-Chicane-Signature-V2", "sha256="+hex.EncodeToString(macV2.Sum(nil)))
	resp, err := p.client.Do(req)
	if err != nil {
		p.dropped.Add(1)
		p.logger.Warn("attacker intel webhook delivery failed", "host", p.targetHost, "err", sanitizeTransportErr(err))
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, intelWebhookMaxRespBytes))
	_ = resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		p.sent.Add(1)
		return true
	}
	p.dropped.Add(1)
	p.logger.Warn("attacker intel webhook rejected", "host", p.targetHost, "status", resp.StatusCode)
	return false
}

func (p *intelWebhookPusher) Close() {
	if p == nil {
		return
	}
	p.stopOnce.Do(func() {
		p.mu.Lock()
		p.closed = true
		close(p.ch)
		p.mu.Unlock()
		// Allow queued deliveries to drain within intelWebhookCloseDrainCap before canceling.
		timer := time.NewTimer(intelWebhookCloseDrainCap)
		defer timer.Stop()
		select {
		case <-p.done:
			p.stopCancel()
		case <-timer.C:
			p.stopCancel()
			<-p.done
		}
		if p.ownedTransport != nil {
			p.ownedTransport.CloseIdleConnections()
		}
	})
}
