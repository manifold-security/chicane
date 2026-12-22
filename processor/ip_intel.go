package processor

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// IPIntelCategory classifies an IP intelligence match into a bounded, orthogonal category.
type IPIntelCategory string

const (
	IPIntelCategoryKnownSwarm       IPIntelCategory = "known_swarm"
	IPIntelCategoryAIProviderEgress IPIntelCategory = "ai_provider_egress"
	IPIntelCategoryProxy            IPIntelCategory = "proxy"
	IPIntelCategoryCustom           IPIntelCategory = "custom"
)

// IPIntelMatch describes a single intelligence attribution produced by an IPClassifier.
type IPIntelMatch struct {
	Category   IPIntelCategory `json:"category"`
	Group      string          `json:"group,omitempty"`
	Provider   string          `json:"provider,omitempty"`
	Confidence string          `json:"confidence,omitempty"` // "low", "medium", "high"
	Source     string          `json:"source,omitempty"`
	Tags       []string        `json:"tags,omitempty"`
	ExpiresAt  time.Time       `json:"expires_at,omitzero"`
}

// IPClassifier classifies an authoritative client IP address into zero or more intelligence
// matches. Multiple classifiers may be registered on Options.IPClassifiers and are evaluated
// in registration order. Implementations must be safe for concurrent hot-path reads (<1µs)
// and must never perform blocking network I/O inside ClassifyIP.
type IPClassifier interface {
	Name() string
	ClassifyIP(addr netip.Addr, now time.Time) []IPIntelMatch
}

// AIProviderVerifier may optionally be implemented by an IPClassifier that maintains live
// verified AI provider/crawler IP ranges. When VerifiesAIProvider(family, now) returns true
// for a request's declared AI crawler provider family (e.g. "openai", "anthropic", "perplexity"),
// arriving from an authoritative client IP that does not match that provider family is flagged
// as spoofed_ai_ua. Unverified families (e.g. crawlers without published IP feeds or feeds
// currently degraded/expired) return false so they never false-positive.
type AIProviderVerifier interface {
	VerifiesAIProvider(family string, now time.Time) bool
}

// IPClassifierFunc adapts a plain function into an IPClassifier.
type IPClassifierFunc struct {
	ClassifierName             string
	Classify                   func(addr netip.Addr, now time.Time) []IPIntelMatch
	VerifiesAllAIProviders     bool
	VerifiedAIProviderFamilies []string
}

// Name returns the classifier name.
func (f IPClassifierFunc) Name() string {
	return cmp.Or(strings.TrimSpace(f.ClassifierName), "custom")
}

// ClassifyIP invokes f.Classify when non-nil.
func (f IPClassifierFunc) ClassifyIP(addr netip.Addr, now time.Time) []IPIntelMatch {
	if f.Classify == nil {
		return nil
	}
	return f.Classify(addr, now)
}

// VerifiesAIProvider reports whether this classifier verifies the given AI provider family.
func (f IPClassifierFunc) VerifiesAIProvider(family string, _ time.Time) bool {
	fam := strings.ToLower(strings.TrimSpace(family))
	if fam == "" {
		return false
	}
	if f.VerifiesAllAIProviders {
		return true
	}
	for _, cand := range f.VerifiedAIProviderFamilies {
		if strings.EqualFold(strings.TrimSpace(cand), fam) {
			return true
		}
	}
	return false
}

func providerMatchesFamily(provider, family string) bool {
	p := strings.ToLower(strings.TrimSpace(provider))
	f := strings.ToLower(strings.TrimSpace(family))
	if p == "" || f == "" {
		return false
	}
	return p == f || strings.HasPrefix(p, f+".")
}

func ipIntelCategoryRank(cat IPIntelCategory) int {
	switch cat {
	case IPIntelCategoryKnownSwarm:
		return 4
	case IPIntelCategoryAIProviderEgress:
		return 3
	case IPIntelCategoryProxy:
		return 2
	case IPIntelCategoryCustom:
		return 1
	default:
		return 0
	}
}

func normalizeIPIntelCategory(cat IPIntelCategory) IPIntelCategory {
	switch IPIntelCategory(strings.ToLower(strings.TrimSpace(string(cat)))) {
	case IPIntelCategoryKnownSwarm:
		return IPIntelCategoryKnownSwarm
	case IPIntelCategoryAIProviderEgress:
		return IPIntelCategoryAIProviderEgress
	case IPIntelCategoryProxy:
		return IPIntelCategoryProxy
	default:
		return IPIntelCategoryCustom
	}
}

// PrefixIntelEntry binds an IP prefix (including exact /32 IPv4 and /128 IPv6 hosts) to an
// IPIntelMatch with optional expiry.
type PrefixIntelEntry struct {
	Prefix netip.Prefix
	Match  IPIntelMatch
}

var (
	globalIPv6Prefix = netip.MustParsePrefix("2000::/3")
	reservedPrefixes = func() []netip.Prefix {
		raw := []string{
			"0.0.0.0/8",
			"10.0.0.0/8",
			"100.64.0.0/10",
			"127.0.0.0/8",
			"169.254.0.0/16",
			"172.16.0.0/12",
			"192.0.0.0/24",
			"192.0.2.0/24",
			"192.31.196.0/24",
			"192.52.193.0/24",
			"192.88.99.0/24",
			"192.168.0.0/16",
			"192.175.48.0/24",
			"198.18.0.0/15",
			"198.51.100.0/24",
			"203.0.113.0/24",
			"224.0.0.0/3",
			"2001::/32",
			"2001:3::/32",
			"2001:4:112::/48",
			"2001:db8::/32",
			"2002::/16",
			"2620:4f:8000::/48",
			"3fff::/20",
		}
		out := make([]netip.Prefix, 0, len(raw))
		for _, s := range raw {
			out = append(out, netip.MustParsePrefix(s))
		}
		return out
	}()
)

// ParsePublicPrefixOrAddr parses an IP address (converted to /32 or /128) or CIDR prefix,
// rejecting IPv4-mapped IPv6 addresses, and validates that it is a public unicast prefix within
// safe prefix-length bounds (minV4Bits defaults to 10, minV6Bits defaults to 18 when <= 0).
func ParsePublicPrefixOrAddr(raw string, minV4Bits, minV6Bits int) (netip.Prefix, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return netip.Prefix{}, errors.New("empty IP or CIDR")
	}
	var pfx netip.Prefix
	if strings.ContainsRune(trimmed, '/') {
		parsed, err := netip.ParsePrefix(trimmed)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q: %w", raw, err)
		}
		if parsed != parsed.Masked() {
			return netip.Prefix{}, fmt.Errorf("unmasked CIDR %q (expected %s)", raw, parsed.Masked())
		}
		pfx = parsed
	} else {
		addr, err := netip.ParseAddr(trimmed)
		if err != nil || addr.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("invalid IP %q", raw)
		}
		if addr.Is4In6() {
			return netip.Prefix{}, fmt.Errorf("IPv4-mapped IPv6 address %q is not allowed", raw)
		}
		pfx = netip.PrefixFrom(addr, addr.BitLen())
	}
	if pfx.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("IPv4-mapped IPv6 prefix %q is not allowed", raw)
	}
	if err := ValidatePublicPrefix(pfx, minV4Bits, minV6Bits); err != nil {
		return netip.Prefix{}, err
	}
	return pfx, nil
}

// ValidatePublicPrefix verifies that pfx is a masked global-unicast public prefix that does not
// overlap private, loopback, link-local, documentation, or special-purpose IANA ranges.
func ValidatePublicPrefix(pfx netip.Prefix, minV4Bits, minV6Bits int) error {
	if minV4Bits <= 0 {
		minV4Bits = 10
	}
	if minV6Bits <= 0 {
		minV6Bits = 18
	}
	if !pfx.IsValid() || pfx != pfx.Masked() {
		return fmt.Errorf("invalid or unmasked prefix %v", pfx)
	}
	addr := pfx.Addr()
	if addr.Zone() != "" || addr.Is4In6() || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return fmt.Errorf("non-public prefix %v", pfx)
	}
	if addr.Is4() {
		if pfx.Bits() < minV4Bits {
			return fmt.Errorf("IPv4 prefix %v is broader than /%d", pfx, minV4Bits)
		}
	} else {
		if pfx.Bits() < minV6Bits || !globalIPv6Prefix.Contains(addr) {
			return fmt.Errorf("IPv6 prefix %v is outside 2000::/3 or broader than /%d", pfx, minV6Bits)
		}
	}
	for _, reserved := range reservedPrefixes {
		if reserved.Overlaps(pfx) {
			return fmt.Errorf("reserved or special-purpose prefix %v", pfx)
		}
	}
	return nil
}

// prefixTrieNode is a compact flat-slice binary radix trie node (zero heap pointers between nodes).
type prefixTrieNode struct {
	child   [2]int
	matches []IPIntelMatch
}

func newPrefixTrieRoot() []prefixTrieNode {
	return []prefixTrieNode{{child: [2]int{-1, -1}}}
}

func insertPrefixTrie4(nodes *[]prefixTrieNode, octets [4]byte, bits int, m IPIntelMatch) {
	if len(*nodes) == 0 {
		*nodes = newPrefixTrieRoot()
	}
	cur := 0
	for b := range bits {
		bit := (octets[b/8] >> uint(7-b%8)) & 1
		next := (*nodes)[cur].child[bit]
		if next < 0 {
			next = len(*nodes)
			*nodes = append(*nodes, prefixTrieNode{child: [2]int{-1, -1}})
			(*nodes)[cur].child[bit] = next
		}
		cur = next
	}
	(*nodes)[cur].matches = append((*nodes)[cur].matches, m)
}

func insertPrefixTrie6(nodes *[]prefixTrieNode, octets [16]byte, bits int, m IPIntelMatch) {
	if len(*nodes) == 0 {
		*nodes = newPrefixTrieRoot()
	}
	cur := 0
	for b := range bits {
		bit := (octets[b/8] >> uint(7-b%8)) & 1
		next := (*nodes)[cur].child[bit]
		if next < 0 {
			next = len(*nodes)
			*nodes = append(*nodes, prefixTrieNode{child: [2]int{-1, -1}})
			(*nodes)[cur].child[bit] = next
		}
		cur = next
	}
	(*nodes)[cur].matches = append((*nodes)[cur].matches, m)
}

// lookupPrefixTrie4 walks at most 32 flat-slice nodes and appends non-expired matches
// ordered from longest prefix to shortest prefix.
func lookupPrefixTrie4(nodes []prefixTrieNode, octets [4]byte, now time.Time, out []IPIntelMatch) []IPIntelMatch {
	if len(nodes) == 0 {
		return out
	}
	var hitNodes [33]int
	hitN := 0
	cur := 0
	if len(nodes[0].matches) > 0 {
		hitNodes[hitN] = 0
		hitN++
	}
	for b := range 32 {
		bit := (octets[b/8] >> uint(7-b%8)) & 1
		next := nodes[cur].child[bit]
		if next < 0 {
			break
		}
		cur = next
		if len(nodes[cur].matches) > 0 {
			hitNodes[hitN] = cur
			hitN++
		}
	}
	for i := hitN - 1; i >= 0; i-- {
		for _, m := range nodes[hitNodes[i]].matches {
			if !m.ExpiresAt.IsZero() && !now.Before(m.ExpiresAt) {
				continue
			}
			out = append(out, m)
		}
	}
	return out
}

// lookupPrefixTrie6 walks at most 128 flat-slice nodes and appends non-expired matches
// ordered from longest prefix to shortest prefix.
func lookupPrefixTrie6(nodes []prefixTrieNode, octets [16]byte, now time.Time, out []IPIntelMatch) []IPIntelMatch {
	if len(nodes) == 0 {
		return out
	}
	var hitNodes [129]int
	hitN := 0
	cur := 0
	if len(nodes[0].matches) > 0 {
		hitNodes[hitN] = 0
		hitN++
	}
	for b := range 128 {
		bit := (octets[b/8] >> uint(7-b%8)) & 1
		next := nodes[cur].child[bit]
		if next < 0 {
			break
		}
		cur = next
		if len(nodes[cur].matches) > 0 {
			hitNodes[hitN] = cur
			hitN++
		}
	}
	for i := hitN - 1; i >= 0; i-- {
		for _, m := range nodes[hitNodes[i]].matches {
			if !m.ExpiresAt.IsZero() && !now.Before(m.ExpiresAt) {
				continue
			}
			out = append(out, m)
		}
	}
	return out
}

type prefixSnapshot struct {
	hosts     map[netip.Addr][]IPIntelMatch
	v4Trie    []prefixTrieNode
	v6Trie    []prefixTrieNode
	cidrCount int
}

type verifiedFamiliesSnapshot struct {
	all      bool
	families map[string]time.Time // zero time = non-expiring; non-zero = valid until
}

// PrefixIPClassifier is a concurrency-safe, lock-free IPClassifier backed by Go stdlib net/netip.
// Exact host matches (/32 IPv4 and /128 IPv6) resolve in O(1) via hash lookup; network ranges
// resolve in <= 32 (IPv4) or <= 128 (IPv6) steps via an immutable flat-slice binary radix trie
// swapped atomically via Replace.
type PrefixIPClassifier struct {
	name     string
	verified atomic.Pointer[verifiedFamiliesSnapshot]
	snap     atomic.Pointer[prefixSnapshot]
}

// NewPrefixIPClassifier constructs a PrefixIPClassifier from validated entries.
func NewPrefixIPClassifier(name string, entries []PrefixIntelEntry) (*PrefixIPClassifier, error) {
	c := &PrefixIPClassifier{
		name: cmp.Or(strings.TrimSpace(name), "prefix_ip_intel"),
	}
	if err := c.Replace(entries); err != nil {
		return nil, err
	}
	return c, nil
}

// Name returns the classifier's identifier.
func (c *PrefixIPClassifier) Name() string {
	if c == nil {
		return ""
	}
	return c.name
}

// SetVerifiesAIProviders marks whether this classifier verifies all AI provider families
// (convenience helper when a single classifier covers every tracked provider family).
func (c *PrefixIPClassifier) SetVerifiesAIProviders(enabled bool) {
	if c == nil {
		return
	}
	if !enabled {
		c.verified.Store(nil)
		return
	}
	c.verified.Store(&verifiedFamiliesSnapshot{all: true})
}

// SetVerifiedAIProviderFamilies atomically updates the map of provider families (e.g. "openai",
// "anthropic", "perplexity") that currently have complete, non-expired official IP coverage,
// mapped to each family's earliest snapshot expiry (zero time = non-expiring).
func (c *PrefixIPClassifier) SetVerifiedAIProviderFamilies(families map[string]time.Time) {
	if c == nil {
		return
	}
	if len(families) == 0 {
		c.verified.Store(nil)
		return
	}
	norm := make(map[string]time.Time, len(families))
	for k, exp := range families {
		if fam := strings.ToLower(strings.TrimSpace(k)); fam != "" {
			norm[fam] = exp
		}
	}
	c.verified.Store(&verifiedFamiliesSnapshot{families: norm})
}

// VerifiesAIProvider reports whether family currently has complete, non-expired IP coverage.
func (c *PrefixIPClassifier) VerifiesAIProvider(family string, now time.Time) bool {
	if c == nil {
		return false
	}
	v := c.verified.Load()
	if v == nil {
		return false
	}
	fam := strings.ToLower(strings.TrimSpace(family))
	if fam == "" {
		return false
	}
	if v.all {
		return true
	}
	exp, ok := v.families[fam]
	if !ok {
		return false
	}
	return exp.IsZero() || now.Before(exp)
}

// Replace atomically replaces the classifier's snapshot with a new set of prefix entries.
func (c *PrefixIPClassifier) Replace(entries []PrefixIntelEntry) error {
	if c == nil {
		return errors.New("nil PrefixIPClassifier")
	}
	s := &prefixSnapshot{
		hosts: make(map[netip.Addr][]IPIntelMatch),
	}
	for i, ent := range entries {
		if !ent.Prefix.IsValid() {
			return fmt.Errorf("entries[%d]: invalid prefix", i)
		}
		pfx := ent.Prefix.Masked()
		if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
			pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96).Masked()
		}
		m := ent.Match
		m.Category = normalizeIPIntelCategory(m.Category)
		m.Group = sanitizeLogValue(m.Group, 128)
		m.Provider = sanitizeLogValue(m.Provider, 128)
		m.Confidence = strings.ToLower(strings.TrimSpace(m.Confidence))
		m.Source = cmp.Or(sanitizeLogValue(m.Source, 128), c.name)
		if len(m.Tags) > 0 {
			tags := make([]string, 0, len(m.Tags))
			for _, t := range m.Tags {
				if clean := sanitizeLogValue(t, 64); clean != "" {
					tags = append(tags, clean)
				}
			}
			m.Tags = tags
		}
		addr := pfx.Addr().Unmap()
		if pfx.IsSingleIP() {
			s.hosts[addr] = append(s.hosts[addr], m)
		} else if addr.Is4() {
			insertPrefixTrie4(&s.v4Trie, addr.As4(), pfx.Bits(), m)
			s.cidrCount++
		} else {
			insertPrefixTrie6(&s.v6Trie, addr.As16(), pfx.Bits(), m)
			s.cidrCount++
		}
	}
	c.snap.Store(s)
	return nil
}

// EntryCount returns the total number of host and CIDR entries currently loaded.
func (c *PrefixIPClassifier) EntryCount() int {
	if c == nil {
		return 0
	}
	s := c.snap.Load()
	if s == nil {
		return 0
	}
	n := s.cidrCount
	for _, list := range s.hosts {
		n += len(list)
	}
	return n
}

// ClassifyIP returns all non-expired matches for addr (exact host matches first, followed by
// CIDR radix-trie matches from longest prefix to shortest).
func (c *PrefixIPClassifier) ClassifyIP(addr netip.Addr, now time.Time) []IPIntelMatch {
	if c == nil || !addr.IsValid() {
		return nil
	}
	s := c.snap.Load()
	if s == nil {
		return nil
	}
	addr = addr.Unmap()
	var out []IPIntelMatch
	if hostMatches := s.hosts[addr]; len(hostMatches) > 0 {
		for _, m := range hostMatches {
			if !m.ExpiresAt.IsZero() && !now.Before(m.ExpiresAt) {
				continue
			}
			out = append(out, m)
		}
	}
	if addr.Is4() {
		out = lookupPrefixTrie4(s.v4Trie, addr.As4(), now, out)
	} else {
		out = lookupPrefixTrie6(s.v6Trie, addr.As16(), now, out)
	}
	return out
}

// IPDecisionInput describes an exact /32 (IPv4) or /128 (IPv6) IP decision to publish into
// Chicane's DecisionStore (local LRU + optional Valkey Decision Bus).
type IPDecisionInput struct {
	IP           string         `json:"ip"`
	Action       DecisionAction `json:"action"`
	ActorType    ActorClass     `json:"actor_type,omitempty"`
	Reason       string         `json:"reason,omitempty"`
	Source       string         `json:"source,omitempty"`
	TTL          time.Duration  `json:"-"`
	TTLSeconds   int64          `json:"ttl_seconds,omitempty"`
	AllowPrivate bool           `json:"-"`
}

// PublishIPDecision hashes a validated /32 or /128 client IP with the server's policy salt
// and publishes a bounded-TTL ScopeIP ActiveDecision into the local + Valkey DecisionStore.
func (s *Server) PublishIPDecision(in IPDecisionInput) (bool, error) {
	if s == nil || s.decisions == nil {
		return false, errors.New("decision store unavailable")
	}
	raw := strings.TrimSpace(in.IP)
	if raw == "" {
		return false, errors.New("ip is required")
	}
	var addr netip.Addr
	if strings.ContainsRune(raw, '/') {
		pfx, err := netip.ParsePrefix(raw)
		if err != nil {
			return false, fmt.Errorf("invalid ip/cidr %q: %w", in.IP, err)
		}
		if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
			pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96).Masked()
		}
		if !pfx.IsSingleIP() {
			return false, fmt.Errorf("decision bus requires a single host IP (/32 or /128), got %q", in.IP)
		}
		addr = pfx.Addr().Unmap()
	} else {
		parsed, err := netip.ParseAddr(raw)
		if err != nil || parsed.Zone() != "" {
			return false, fmt.Errorf("invalid ip %q", in.IP)
		}
		addr = parsed.Unmap()
	}
	if !in.AllowPrivate {
		hostPfx := netip.PrefixFrom(addr, addr.BitLen())
		if err := ValidatePublicPrefix(hostPfx, 32, 128); err != nil {
			return false, err
		}
	}

	action := DecisionAction(strings.ToLower(strings.TrimSpace(string(in.Action))))
	if action == "" {
		action = ActionObserve
	}
	switch action {
	case ActionObserve, ActionShadow, ActionLabyrinth:
	default:
		return false, fmt.Errorf("unsupported decision action %q (expected observe, shadow, or labyrinth)", in.Action)
	}

	actorType := ActorClass(strings.ToLower(strings.TrimSpace(string(in.ActorType))))
	switch actorType {
	case "", ActorUnknown, ActorHuman, ActorClassicScript, ActorAIAgent:
	default:
		return false, fmt.Errorf("unsupported actor_type %q", in.ActorType)
	}

	ttl := in.TTL
	if ttl <= 0 && in.TTLSeconds > 0 {
		ttl = time.Duration(in.TTLSeconds) * time.Second
	}
	if ttl <= 0 {
		ttl = s.decisions.defaultTTL
	}
	if ttl < minDecisionTTL || ttl > maxDecisionTTL {
		return false, fmt.Errorf("ttl %s out of allowed range [%s, %s]", ttl, minDecisionTTL, maxDecisionTTL)
	}

	now := time.Now()
	ipHash := s.HashIPForDecision(addr.String())
	dec := ActiveDecision{
		Scope:     ScopeIP,
		Value:     ipHash,
		Action:    action,
		ActorType: actorType,
		Reason:    sanitizeLogValue(in.Reason, maxDecisionReasonLen),
		Source:    cmp.Or(sanitizeLogValue(in.Source, maxDecisionSourceLen), "ip_intel"),
		ExpiresAt: now.Add(ttl).Unix(),
	}
	if err := dec.Validate(now); err != nil {
		return false, err
	}
	return s.decisions.Publish(dec, now), nil
}

// PublishIPDecisionsBatch validates and publishes up to maxBatchSize exact /32 or /128 IP
// decisions to the server's DecisionStore, returning the count of newly published entries.
func (s *Server) PublishIPDecisionsBatch(inputs []IPDecisionInput) (int, error) {
	const maxBatchSize = 4096
	if len(inputs) > maxBatchSize {
		return 0, fmt.Errorf("decision batch size %d exceeds maximum of %d", len(inputs), maxBatchSize)
	}
	published := 0
	for i, in := range inputs {
		ok, err := s.PublishIPDecision(in)
		if err != nil {
			return published, fmt.Errorf("decisions[%d] (%q): %w", i, in.IP, err)
		}
		if ok {
			published++
		}
	}
	return published, nil
}

// PublishIPDecision publishes an exact /32 or /128 IP decision to a specific named policy
// (or to every policy served by Router when policyName is empty).
func (r *Router) PublishIPDecision(policyName string, in IPDecisionInput) (int, error) {
	if r == nil {
		return 0, errors.New("nil router")
	}
	target := strings.TrimSpace(policyName)
	matched := 0
	published := 0
	for _, srv := range r.servers {
		if target != "" && srv.pol.Name != target {
			continue
		}
		matched++
		ok, err := srv.PublishIPDecision(in)
		if err != nil {
			return published, err
		}
		if ok {
			published++
		}
	}
	if target != "" && matched == 0 {
		return 0, fmt.Errorf("unknown policy %q", policyName)
	}
	return published, nil
}

// evaluateIPIntel runs all registered IPClassifiers against the request's authoritative client IP
// (after the static-asset fast path), populates RequestContext IP-intel fields, detects per-family
// spoofed AI crawler User-Agents, and records Prometheus + stats counters.
func (s *Server) evaluateIPIntel(rc *RequestContext) {
	if s == nil || rc == nil || len(s.ipClassifiers) == 0 {
		return
	}
	rawIP := authoritativeScannerClientIP(rc)
	if rawIP == "" {
		return
	}
	addr, err := netip.ParseAddr(rawIP)
	if err != nil || addr.Zone() != "" {
		return
	}
	addr = addr.Unmap()
	now := time.Now()

	var matches []IPIntelMatch
	claimedFamily := rc.claimedAIProviderFamily
	familyVerified := false
	for _, cls := range s.ipClassifiers {
		if cls == nil {
			continue
		}
		if claimedFamily != "" && !familyVerified {
			if verifier, ok := cls.(AIProviderVerifier); ok && verifier.VerifiesAIProvider(claimedFamily, now) {
				familyVerified = true
			}
		}
		if ms := cls.ClassifyIP(addr, now); len(ms) > 0 {
			matches = append(matches, ms...)
		}
	}

	familyMatched := false
	if len(matches) > 0 {
		rc.IPIntelMatches = matches
		bestRank := -1
		var tags []string
		for _, m := range matches {
			cat := normalizeIPIntelCategory(m.Category)
			if cat == IPIntelCategoryKnownSwarm {
				rc.IPIntelKnownSwarm = true
			}
			if cat == IPIntelCategoryAIProviderEgress {
				rc.IPIntelVerifiedAIProvider = true
			}
			if claimedFamily != "" && providerMatchesFamily(m.Provider, claimedFamily) {
				familyMatched = true
			}
			if r := ipIntelCategoryRank(cat); r > bestRank {
				bestRank = r
				rc.IPIntelCategory = cat
				rc.IPIntelGroup = m.Group
				rc.IPIntelProvider = m.Provider
			}
			for _, t := range m.Tags {
				if t != "" && !slices.Contains(tags, t) {
					tags = append(tags, t)
				}
			}
		}
		rc.IPIntelTags = tags
		s.incIPIntelMatch(rc.IPIntelCategory)
	}

	// Spoofed AI UA detection: only when a live verifier confirms complete, non-expired IP
	// coverage for the specific declared AI provider family (e.g. "openai" vs "anthropic"),
	// flag requests whose authoritative client IP did not match that family's ranges.
	if familyVerified && !familyMatched {
		rc.IPIntelSpoofedAIUA = true
		s.incIPIntelSpoofedAIUA()
		if rc.Actor.Class != ActorAIAgent {
			rc.Actor = ActorVerdict{
				Class:      ActorClassicScript,
				Confidence: 0.90,
				Evidence:   evSpoofedAIUA,
			}
		}
	}
}
