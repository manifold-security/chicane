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
// arriving from an authoritative client IP that does not match an official ai_provider_egress
// range for that provider family is flagged as spoofed_ai_ua. Unverified families (e.g. crawlers
// without published IP feeds or feeds currently degraded/expired) return false so they never
// false-positive.
type AIProviderVerifier interface {
	VerifiesAIProvider(family string, now time.Time) bool
}

// AtomicAIProviderClassifier may optionally be implemented by an IPClassifier to return both
// IP matches and provider-family verification status from a single atomic snapshot, avoiding
// generation skew across concurrent feed refreshes.
type AtomicAIProviderClassifier interface {
	IPClassifier
	ClassifyIPWithProviderCheck(addr netip.Addr, claimedFamily string, now time.Time) (matches []IPIntelMatch, familyVerified bool)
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
			"64:ff9b::/96",
			"64:ff9b:1::/48",
			"100::/64",
			"2001::/23",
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

func cloneMatch(m IPIntelMatch) IPIntelMatch {
	if len(m.Tags) > 0 {
		m.Tags = slices.Clone(m.Tags)
	}
	return m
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
			out = append(out, cloneMatch(m))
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
			out = append(out, cloneMatch(m))
		}
	}
	return out
}

type prefixSnapshot struct {
	hosts     map[netip.Addr][]IPIntelMatch
	v4Trie    []prefixTrieNode
	v6Trie    []prefixTrieNode
	cidrCount int
	verified  *verifiedFamiliesSnapshot
}

type verifiedFamiliesSnapshot struct {
	all      bool
	families map[string]time.Time // zero time = non-expiring; non-zero = valid until
}

func (v *verifiedFamiliesSnapshot) verifies(family string, now time.Time) bool {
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

// PrefixIPClassifier is a concurrency-safe, lock-free IPClassifier backed by Go stdlib net/netip.
// Exact host matches (/32 IPv4 and /128 IPv6) resolve in O(1) via hash lookup; network ranges
// resolve in <= 32 (IPv4) or <= 128 (IPv6) steps via an immutable flat-slice binary radix trie
// swapped atomically together with provider-family verification metadata via Replace /
// ReplaceWithVerifiedAIProviders.
type PrefixIPClassifier struct {
	name string
	snap atomic.Pointer[prefixSnapshot]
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
	var v *verifiedFamiliesSnapshot
	if enabled {
		v = &verifiedFamiliesSnapshot{all: true}
	}
	c.swapVerified(v)
}

// SetVerifiedAIProviderFamilies atomically updates the map of provider families (e.g. "openai",
// "anthropic", "perplexity") that currently have complete, non-expired official IP coverage,
// mapped to each family's earliest snapshot expiry (zero time = non-expiring).
func (c *PrefixIPClassifier) SetVerifiedAIProviderFamilies(families map[string]time.Time) {
	if c == nil {
		return
	}
	c.swapVerified(normalizeVerifiedFamilies(families))
}

func normalizeVerifiedFamilies(families map[string]time.Time) *verifiedFamiliesSnapshot {
	if len(families) == 0 {
		return nil
	}
	norm := make(map[string]time.Time, len(families))
	for k, exp := range families {
		if fam := strings.ToLower(strings.TrimSpace(k)); fam != "" {
			norm[fam] = exp
		}
	}
	if len(norm) == 0 {
		return nil
	}
	return &verifiedFamiliesSnapshot{families: norm}
}

func (c *PrefixIPClassifier) swapVerified(v *verifiedFamiliesSnapshot) {
	for {
		cur := c.snap.Load()
		var next prefixSnapshot
		if cur != nil {
			next = *cur
		} else {
			next.hosts = make(map[netip.Addr][]IPIntelMatch)
		}
		next.verified = v
		if c.snap.CompareAndSwap(cur, &next) {
			return
		}
	}
}

// VerifiesAIProvider reports whether family currently has complete, non-expired IP coverage.
func (c *PrefixIPClassifier) VerifiesAIProvider(family string, now time.Time) bool {
	if c == nil {
		return false
	}
	s := c.snap.Load()
	if s == nil {
		return false
	}
	return s.verified.verifies(family, now)
}

// Replace atomically replaces the classifier's prefix snapshot while preserving whichever
// verified AI provider family metadata is active on the snapshot actually being replaced.
func (c *PrefixIPClassifier) Replace(entries []PrefixIntelEntry) error {
	if c == nil {
		return errors.New("nil PrefixIPClassifier")
	}
	base, err := c.buildSnapshot(entries, nil)
	if err != nil {
		return err
	}
	for {
		cur := c.snap.Load()
		next := *base
		if cur != nil {
			next.verified = cur.verified
		}
		if c.snap.CompareAndSwap(cur, &next) {
			return nil
		}
	}
}

// ReplaceWithVerifiedAIProviders atomically publishes both prefix ranges and verified AI
// provider family metadata in a single snapshot swap so concurrent request evaluations never
// observe mixed generations across a feed refresh.
func (c *PrefixIPClassifier) ReplaceWithVerifiedAIProviders(entries []PrefixIntelEntry, families map[string]time.Time) error {
	if c == nil {
		return errors.New("nil PrefixIPClassifier")
	}
	s, err := c.buildSnapshot(entries, normalizeVerifiedFamilies(families))
	if err != nil {
		return err
	}
	c.snap.Store(s)
	return nil
}

func (c *PrefixIPClassifier) buildSnapshot(entries []PrefixIntelEntry, verified *verifiedFamiliesSnapshot) (*prefixSnapshot, error) {
	s := &prefixSnapshot{
		hosts:    make(map[netip.Addr][]IPIntelMatch),
		verified: verified,
	}
	for i, ent := range entries {
		if !ent.Prefix.IsValid() {
			return nil, fmt.Errorf("entries[%d]: invalid prefix", i)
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
	return s, nil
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
	matches, _ := c.ClassifyIPWithProviderCheck(addr, "", now)
	return matches
}

// ClassifyIPWithProviderCheck atomically evaluates both IP prefix matches and provider-family
// verification against the exact same immutable snapshot.
func (c *PrefixIPClassifier) ClassifyIPWithProviderCheck(addr netip.Addr, claimedFamily string, now time.Time) ([]IPIntelMatch, bool) {
	if c == nil || !addr.IsValid() {
		return nil, false
	}
	s := c.snap.Load()
	if s == nil {
		return nil, false
	}
	addr = addr.Unmap()
	var out []IPIntelMatch
	if hostMatches := s.hosts[addr]; len(hostMatches) > 0 {
		for _, m := range hostMatches {
			if !m.ExpiresAt.IsZero() && !now.Before(m.ExpiresAt) {
				continue
			}
			out = append(out, cloneMatch(m))
		}
	}
	if addr.Is4() {
		out = lookupPrefixTrie4(s.v4Trie, addr.As4(), now, out)
	} else {
		out = lookupPrefixTrie6(s.v6Trie, addr.As16(), now, out)
	}
	verified := claimedFamily != "" && s.verified.verifies(claimedFamily, now)
	return out, verified
}

// IPDecisionInput describes an exact /32 (IPv4) or /128 (IPv6) IP decision (or a pre-hashed
// ScopeCredential decision via CredentialHash) to publish into Chicane's DecisionStore (local LRU
// + optional Valkey Decision Bus).
type IPDecisionInput struct {
	IP             string         `json:"ip,omitempty"`
	CredentialHash string         `json:"credential_hash,omitempty"`
	Action         DecisionAction `json:"action"`
	ActorType      ActorClass     `json:"actor_type,omitempty"`
	Reason         string         `json:"reason,omitempty"`
	Source         string         `json:"source,omitempty"`
	TTL            time.Duration  `json:"-"`
	TTLSeconds     int64          `json:"ttl_seconds,omitempty"`
	AllowPrivate   bool           `json:"-"`
}

// PublishIPDecision hashes a validated /32 or /128 client IP (or accepts an explicit
// CredentialHash for ScopeCredential) and publishes a bounded-TTL ActiveDecision into the local +
// Valkey DecisionStore, returning whether the local publish succeeded and whether the async Valkey
// mirror enqueue dropped.
func isHexPseudonym24(s string) bool {
	if len(s) != 24 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ParseExactHostIP parses either a bare IP address (without an IPv6 zone) or a single-host
// /32 or /128 CIDR (unmapping IPv4-in-IPv6 addresses) and returns the canonical netip.Addr.
func ParseExactHostIP(raw string) (netip.Addr, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return netip.Addr{}, errors.New("ip is required")
	}
	if strings.ContainsRune(trimmed, '/') {
		pfx, parseErr := netip.ParsePrefix(trimmed)
		if parseErr != nil {
			return netip.Addr{}, fmt.Errorf("invalid ip/cidr %q: %w", raw, parseErr)
		}
		if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
			pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96).Masked()
		}
		if !pfx.IsValid() || !pfx.IsSingleIP() {
			return netip.Addr{}, fmt.Errorf("decision bus requires a single host IP (/32 or /128), got %q", raw)
		}
		return pfx.Addr().Unmap(), nil
	}
	parsed, parseErr := netip.ParseAddr(trimmed)
	if parseErr != nil || parsed.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("invalid ip %q", raw)
	}
	return parsed.Unmap(), nil
}

func (s *Server) PublishIPDecision(in IPDecisionInput) (published bool, mirrorDropped bool, err error) {
	if s == nil || s.decisions == nil {
		return false, false, errors.New("decision store unavailable")
	}
	raw := strings.TrimSpace(in.IP)
	rawCredHash := strings.TrimSpace(in.CredentialHash)
	if raw != "" && rawCredHash != "" {
		return false, false, errors.New("specify either ip or credential_hash, not both")
	}
	if raw == "" && rawCredHash == "" {
		return false, false, errors.New("ip or credential_hash is required")
	}
	var (
		scope DecisionScope
		value string
	)
	if rawCredHash != "" {
		if s.pol == nil || strings.TrimSpace(s.pol.Session.CredentialHeader) == "" {
			return false, false, errors.New("credential-scoped decisions require session.credential_header on the target policy")
		}
		if !isHexPseudonym24(rawCredHash) {
			return false, false, errors.New("invalid credential_hash: expected 24 lowercase hex characters")
		}
		scope = ScopeCredential
		value = rawCredHash
	} else {
		addr, parseErr := ParseExactHostIP(raw)
		if parseErr != nil {
			return false, false, parseErr
		}
		if !in.AllowPrivate {
			hostPfx := netip.PrefixFrom(addr, addr.BitLen())
			if valErr := ValidatePublicPrefix(hostPfx, 32, 128); valErr != nil {
				return false, false, valErr
			}
		}
		scope = ScopeIP
		value = s.HashExactIPForDecision(addr.String())
	}

	action := DecisionAction(strings.ToLower(strings.TrimSpace(string(in.Action))))
	if action == "" {
		action = ActionObserve
	}
	switch action {
	case ActionObserve, ActionShadow, ActionLabyrinth:
	case ActionPhantom:
		if scope != ScopeCredential {
			return false, false, errors.New("action phantom requires credential_hash scope (IP-scoped phantom cutoff is disallowed)")
		}
		if !s.pol.PhantomOrigin.Enabled {
			return false, false, errors.New("action phantom requires phantom_origin.enabled: true on the target policy")
		}
	default:
		return false, false, fmt.Errorf("unsupported decision action %q (expected observe, shadow, labyrinth, or phantom)", in.Action)
	}

	actorType := ActorClass(strings.ToLower(strings.TrimSpace(string(in.ActorType))))
	switch actorType {
	case "", ActorUnknown, ActorHuman, ActorClassicScript, ActorAIAgent:
	default:
		return false, false, fmt.Errorf("unsupported actor_type %q", in.ActorType)
	}

	if in.TTL < 0 || in.TTLSeconds < 0 {
		return false, false, fmt.Errorf("ttl must not be negative")
	}
	var ttl time.Duration
	switch {
	case in.TTL > 0:
		ttl = in.TTL
	case in.TTLSeconds > 0:
		minSec := int64(minDecisionTTL / time.Second)
		maxSec := int64(maxDecisionTTL / time.Second)
		if in.TTLSeconds < minSec || in.TTLSeconds > maxSec {
			return false, false, fmt.Errorf("ttl_seconds %d out of allowed range [%d, %d]", in.TTLSeconds, minSec, maxSec)
		}
		ttl = time.Duration(in.TTLSeconds) * time.Second
	default:
		ttl = s.decisions.defaultTTL
	}
	if ttl < minDecisionTTL || ttl > maxDecisionTTL {
		return false, false, fmt.Errorf("ttl %s out of allowed range [%s, %s]", ttl, minDecisionTTL, maxDecisionTTL)
	}

	now := time.Now()
	expUnix := now.Add(ttl).Unix()
	if now.Nanosecond() > 0 && ttl < maxDecisionTTL {
		expUnix++
	}
	dec := ActiveDecision{
		Scope:     scope,
		Value:     value,
		Action:    action,
		ActorType: actorType,
		Reason:    sanitizeLogValue(in.Reason, maxDecisionReasonLen),
		Source:    cmp.Or(sanitizeLogValue(in.Source, maxDecisionSourceLen), "ip_intel"),
		ExpiresAt: expUnix,
	}
	if valErr := dec.Validate(now); valErr != nil {
		return false, false, valErr
	}
	pub, dropped := s.decisions.Publish(dec, now)
	return pub, dropped, nil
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
		ok, _, err := s.PublishIPDecision(in)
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
// (or to every policy served by Router when policyName is empty), returning both the count
// of local policy publications and the count of Valkey mirror enqueue drops.
func (r *Router) PublishIPDecision(policyName string, in IPDecisionInput) (published int, mirrorDropped int, err error) {
	if r == nil {
		return 0, 0, errors.New("nil router")
	}
	target := strings.TrimSpace(policyName)
	if strings.TrimSpace(in.CredentialHash) != "" && target == "" && len(r.servers) > 1 {
		return 0, 0, errors.New("credential_hash decisions require an explicit policy name when multiple policies are loaded")
	}
	matched := 0
	for _, srv := range r.servers {
		if target != "" && srv.pol.Name != target {
			continue
		}
		matched++
		ok, dropped, pubErr := srv.PublishIPDecision(in)
		if pubErr != nil {
			return published, mirrorDropped, pubErr
		}
		if ok {
			published++
		}
		if dropped {
			mirrorDropped++
		}
	}
	if target != "" && matched == 0 {
		return 0, 0, fmt.Errorf("unknown policy %q", policyName)
	}
	return published, mirrorDropped, nil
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
		var ms []IPIntelMatch
		if atomicCls, ok := cls.(AtomicAIProviderClassifier); ok {
			var verified bool
			ms, verified = atomicCls.ClassifyIPWithProviderCheck(addr, claimedFamily, now)
			if verified {
				familyVerified = true
			}
		} else {
			if claimedFamily != "" && !familyVerified {
				if verifier, ok := cls.(AIProviderVerifier); ok && verifier.VerifiesAIProvider(claimedFamily, now) {
					familyVerified = true
				}
			}
			ms = cls.ClassifyIP(addr, now)
		}
		for _, m := range ms {
			// Enforce ExpiresAt centrally across every IPClassifier implementation.
			if !m.ExpiresAt.IsZero() && !now.Before(m.ExpiresAt) {
				continue
			}
			matches = append(matches, cloneMatch(m))
		}
	}

	familyMatched := false
	if len(matches) > 0 {
		rc.IPIntelMatches = matches
		bestRank := -1
		bestNonSwarmRank := -1
		var tags []string
		for _, m := range matches {
			cat := normalizeIPIntelCategory(m.Category)
			if cat == IPIntelCategoryKnownSwarm {
				rc.IPIntelKnownSwarm = true
			}
			if cat == IPIntelCategoryAIProviderEgress {
				rc.IPIntelVerifiedAIProvider = true
				if claimedFamily != "" && providerMatchesFamily(m.Provider, claimedFamily) {
					familyMatched = true
				}
			}
			r := ipIntelCategoryRank(cat)
			if r > bestRank {
				bestRank = r
				rc.IPIntelCategory = cat
				rc.IPIntelGroup = m.Group
				rc.IPIntelProvider = m.Provider
			}
			if cat != IPIntelCategoryKnownSwarm && r > bestNonSwarmRank {
				bestNonSwarmRank = r
				rc.IPIntelNonSwarmCategory = cat
				rc.IPIntelNonSwarmGroup = m.Group
			}
			for _, t := range m.Tags {
				if t != "" && !slices.Contains(tags, t) {
					tags = append(tags, t)
				}
			}
		}
		rc.IPIntelTags = tags
		s.incIPIntelMatch(rc.IPIntelCategory, rc.IPIntelVerifiedAIProvider)
	}

	// Spoofed AI UA detection: only when a live verifier confirms complete, non-expired IP
	// coverage for the specific declared AI provider family (e.g. "openai" vs "anthropic"),
	// flag requests whose authoritative client IP did not match an official ai_provider_egress
	// range for that family.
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
