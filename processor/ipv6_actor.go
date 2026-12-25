package processor

import (
	"net/netip"
	"slices"
	"strings"
)

// canonicalActorIP canonicalizes rawIP for actor, session, swarm, and bucketed IP-decision tracking.
// IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) are always unmapped to IPv4.
// When ipv6Slash64 is true, IPv6 addresses collapse to their canonical /64 prefix
// (e.g. "2001:db8:1:2::/64") so an attacker rotating host addresses within a single /64
// cannot evade session, attack-wave, swarm, or bucketed taint tracking.
// Returns "" for invalid IP literals.
func canonicalActorIP(rawIP string, ipv6Slash64 bool) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil || addr.Zone() != "" {
		return ""
	}
	addr = addr.Unmap()
	if addr.Is4() || !ipv6Slash64 {
		return addr.String()
	}
	return netip.PrefixFrom(addr, 64).Masked().String()
}

// canonicalActorPrefix returns the canonical prefix for rawIP: /32 for IPv4,
// /64 for IPv6 when ipv6Slash64 is true, or /128 for IPv6 when ipv6Slash64 is false.
func canonicalActorPrefix(rawIP string, ipv6Slash64 bool) (netip.Prefix, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil || addr.Zone() != "" {
		return netip.Prefix{}, false
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return netip.PrefixFrom(addr, 32), true
	}
	if ipv6Slash64 {
		return netip.PrefixFrom(addr, 64).Masked(), true
	}
	return netip.PrefixFrom(addr, 128), true
}

// exactIPMatchesAllowlist reports whether the exact client host address rawIP is contained in
// any allowlisted CIDR. Use this for per-request authorization (e.g. scanner allowlists) so an
// allowlisted IPv6 /128 never authorizes sibling addresses in its /64.
func exactIPMatchesAllowlist(rawIP string, cidrs []netip.Prefix) bool {
	if len(cidrs) == 0 {
		return false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	return slices.ContainsFunc(cidrs, func(pfx netip.Prefix) bool {
		return pfx.Contains(addr)
	})
}

// actorIPMatchesAllowlist reports whether rawIP's actor bucket overlaps any allowlisted CIDR.
// Use ONLY to guard bucket-wide actions (e.g. skipping a /64-wide decision when a protected
// /128 host lives inside that /64), NEVER for granting per-request authorization.
func actorIPMatchesAllowlist(rawIP string, cidrs []netip.Prefix, ipv6Slash64 bool) bool {
	if len(cidrs) == 0 {
		return false
	}
	target, ok := canonicalActorPrefix(rawIP, ipv6Slash64)
	if !ok {
		return false
	}
	return slices.ContainsFunc(cidrs, target.Overlaps)
}
