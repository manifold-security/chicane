package processor

import (
	"net/netip"
	"slices"
	"strings"
)

// canonicalActorIP canonicalizes rawIP for actor, session, swarm, and IP-decision bucketing.
// IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) are always unmapped to IPv4.
// When ipv6Slash64 is true, IPv6 addresses collapse to their canonical /64 prefix
// (e.g. "2001:db8:1:2::/64") so an attacker rotating host addresses within a single /64
// cannot evade session, attack-wave, swarm, or IP decision tracking.
// Returns "" for invalid IP literals.
func canonicalActorIP(rawIP string, ipv6Slash64 bool) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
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
	if err != nil {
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

// actorIPMatchesAllowlist reports whether rawIP matches any allowlisted CIDR.
// When ipv6Slash64 is true, an IPv6 client's /64 is treated as protected if ANY allowlisted
// prefix overlaps that /64 (so a /64-scoped action can never affect a protected host inside it).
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
