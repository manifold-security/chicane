package processor

import (
	"encoding/binary"
	"log/slog"
	"net/netip"
	"net/url"
	stdpath "path"
	"slices"
	"strconv"
	"strings"
)

const (
	maxSSRFWalkDepth   = 12
	maxSSRFWalkValues  = 512
	maxSSRFValueLen    = 4096
	maxSSRFTargetLen   = 96
	maxOOBHeaderCount  = 64
	maxOOBHostLabelLen = 63
	maxOOBHostTotalLen = 253
)

var (
	cloudMetadataIPs = map[netip.Addr]struct{}{
		netip.MustParseAddr("169.254.169.254"): {},
		netip.MustParseAddr("169.254.170.2"):   {},
		netip.MustParseAddr("100.100.100.200"): {},
		netip.MustParseAddr("fd00:ec2::254"):   {},
	}

	cloudMetadataHosts = map[string]struct{}{
		"metadata.google.internal": {},
		"metadata.goog":            {},
		"metadata.azure.internal":  {},
	}

	// cloudMetadataPathPrefixes matches cloud IMDS endpoint paths (AWS/EC2, GCP, Azure, OCI)
	// when paired with an internal or non-public target host (single-label DNS alias, internal
	// domain suffix, or loopback/private/link-local IP).
	cloudMetadataPathPrefixes = []string{
		"/latest/meta-data",
		"/latest/user-data",
		"/latest/api/token",
		"/latest/dynamic/instance-identity",
		"/computemetadata/v1",
		"/metadata/instance",
		"/metadata/identity/oauth2/token",
		"/opc/v1/instance",
		"/opc/v2/instance",
	}

	// digitalOceanMetadataScalarLeaves lists documented DigitalOcean IMDS v1 scalar endpoints
	// matched strictly without arbitrary descendants (so e.g. /metadata/v1/hostname/history is not
	// falsely flagged on an unrelated internal service).
	digitalOceanMetadataScalarLeaves = []string{
		"id",
		"hostname",
		"user-data",
		"vendor-data",
		"region",
	}

	// digitalOceanMetadataTreeLeaves lists documented DigitalOcean IMDS v1 subtree endpoints that
	// legitimately expose nested paths (e.g. /metadata/v1/interfaces/public/0/ipv4/address).
	digitalOceanMetadataTreeLeaves = []string{
		"public-keys",
		"interfaces",
		"dns",
		"floating_ip",
		"reserved_ip",
		"tags",
	}

	// openStackMetadataLeaves lists documented OpenStack IMDS resources under
	// /openstack/latest or /openstack/YYYY-MM-DD.
	openStackMetadataLeaves = []string{
		"meta_data.json",
		"user_data",
		"network_data.json",
		"vendor_data.json",
		"vendor_data2.json",
		"password",
	}

	internalHostSuffixes = []string{
		".internal",
		".local",
		".localhost",
		".cluster.local",
		".lan",
		".home.arpa",
	}

	wildcardDNSSuffixes = []string{
		".nip.io",
		".sslip.io",
		".xip.io",
		".localtest.me",
	}

	// oobCallbackSuffixes, publicTunnelSubdomainSuffixes, and publicCaptureDomains are
	// observe-only signals (matching packs/ssrf_traps.yaml): they emit telemetry and metrics
	// without disrupting authorized security testing or developer webhook workflows.
	oobCallbackSuffixes = []string{
		".oastify.com",
		".oast.pro",
		".oast.live",
		".oast.site",
		".oast.online",
		".oast.fun",
		".oast.me",
		".interact.sh",
		".burpcollaborator.net",
		".dnslog.cn",
		".ceye.io",
	}

	publicTunnelSubdomainSuffixes = []string{
		".ngrok-free.app",
		".ngrok.io",
		".ngrok.app",
		".trycloudflare.com",
		".localtunnel.me",
	}

	publicCaptureDomains = []string{
		"webhook.site",
		"pipedream.net",
		"requestbin.net",
	}

	ssrfAllowedSchemes = map[string]struct{}{
		"http":   {},
		"https":  {},
		"gopher": {},
		"dict":   {},
		"ftp":    {},
	}

	unicodeDotReplacer = strings.NewReplacer(
		"\u3002", ".", // ideographic full stop
		"\uff0e", ".", // fullwidth full stop
		"\uff61", ".", // halfwidth ideographic full stop
	)
)

type ssrfProbeInfo struct {
	suspicious  bool
	observeOnly bool
	truncated   bool
	reason      string
	target      string
	rawTarget   string
	campaign    string
	surface     string
}

// NormalizeOOBCallbackTarget collapses per-probe random suffixes on Interactsh OAST domains
// (<20-char campaign id><13-char nonce>.oast.<tld> or .interact.sh -> <20-char campaign id>*.<domain>)
// so forensics and campaign clustering can attribute rotating-IP probes to the same operator.
// Returns "" when no structured OAST campaign prefix can be extracted (callers retain defense.ssrf_target).
func NormalizeOOBCallbackTarget(rawHost string) string {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rawHost), "."))
	if host == "" {
		return ""
	}
	for _, suffix := range []string{
		".oast.pro", ".oast.live", ".oast.site", ".oast.online", ".oast.fun", ".oast.me", ".interact.sh",
	} {
		prefix, ok := strings.CutSuffix(host, suffix)
		if !ok || prefix == "" {
			continue
		}
		// Take the rightmost subdomain label immediately preceding the OAST suffix.
		label := prefix
		if _, after, found := strings.CutLast(prefix, "."); found {
			label = after
		}
		if len(label) == 33 && isLowerAlphaNum(label) {
			return label[:20] + "*" + suffix
		}
		return ""
	}
	return ""
}

func isLowerAlphaNum(s string) bool {
	for i := range len(s) {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	return len(s) > 0
}

type ssrfWalkFrame struct {
	key   string
	val   any
	depth int
}

// inspectBodyMapForSSRF walks a parsed JSON or form-urlencoded body map deterministically in
// breadth-first order (sorted map keys, forward array order, bounded in depth and visited value
// count) looking for URL values targeting cloud IMDS endpoints (including decimal, hex, octal,
// short-form, percent-encoded, Unicode-dot, and IPv4-mapped/IPv4-compatible IPv6 encodings),
// DNS-rebinding services, or observe-only kubelet, OOB callback, and public tunnel/capture hosts.
//
// Enforced matches always take precedence over observe-only matches; truncated is set when the
// walk hits maxSSRFWalkDepth or maxSSRFWalkValues without an enforced hit. Note that edge payload
// inspection complements—but does not replace—connection-time egress IP validation for open
// redirects and arbitrary attacker-controlled DNS-rebinding domains.
func inspectBodyMapForSSRF(bodyMap map[string]any) ssrfProbeInfo {
	if len(bodyMap) == 0 {
		return ssrfProbeInfo{}
	}
	rootKeys := make([]string, 0, len(bodyMap))
	for k := range bodyMap {
		rootKeys = append(rootKeys, k)
	}
	slices.Sort(rootKeys)

	queue := make([]ssrfWalkFrame, 0, len(rootKeys))
	for _, k := range rootKeys {
		queue = append(queue, ssrfWalkFrame{key: k, val: bodyMap[k], depth: 1})
	}

	var observed ssrfProbeInfo
	truncated := false
	visited := 0

	for head := 0; head < len(queue); head++ {
		if visited >= maxSSRFWalkValues {
			truncated = true
			break
		}
		frame := queue[head]
		visited++

		switch typed := frame.val.(type) {
		case string:
			if len(typed) > maxSSRFValueLen {
				truncated = true
			} else if info := inspectSSRFStringValue(typed); info.suspicious {
				if !info.observeOnly {
					return info
				}
				if !observed.suspicious || (observed.campaign == "" && info.campaign != "") {
					observed = info
				}
			}
		case []string:
			if frame.depth >= maxSSRFWalkDepth {
				if len(typed) > 0 {
					truncated = true
				}
				continue
			}
			for _, item := range typed {
				if len(queue)-head >= maxSSRFWalkValues {
					truncated = true
					break
				}
				queue = append(queue, ssrfWalkFrame{key: frame.key, val: item, depth: frame.depth + 1})
			}
		case []any:
			if frame.depth >= maxSSRFWalkDepth {
				if len(typed) > 0 {
					truncated = true
				}
				continue
			}
			for _, item := range typed {
				if len(queue)-head >= maxSSRFWalkValues {
					truncated = true
					break
				}
				queue = append(queue, ssrfWalkFrame{key: frame.key, val: item, depth: frame.depth + 1})
			}
		case map[string]any:
			if frame.depth >= maxSSRFWalkDepth {
				if len(typed) > 0 {
					truncated = true
				}
				continue
			}
			keys := make([]string, 0, len(typed))
			for k := range typed {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			for _, k := range keys {
				if len(queue)-head >= maxSSRFWalkValues {
					truncated = true
					break
				}
				queue = append(queue, ssrfWalkFrame{key: k, val: typed[k], depth: frame.depth + 1})
			}
		}
	}
	observed.truncated = truncated
	return observed
}

func inspectSSRFStringValue(raw string) ssrfProbeInfo {
	if len(raw) == 0 || len(raw) > maxSSRFValueLen {
		return ssrfProbeInfo{}
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ssrfProbeInfo{}
	}
	return inspectSSRFURL(trimmed)
}

func inspectSSRFURL(raw string) ssrfProbeInfo {
	candidate := strings.TrimSpace(raw)
	if candidate == "" || len(candidate) > maxSSRFValueLen {
		return ssrfProbeInfo{}
	}
	low := strings.ToLower(candidate)
	if strings.HasPrefix(low, "http%3a%2f%2f") || strings.HasPrefix(low, "https%3a%2f%2f") {
		if unescaped, err := url.QueryUnescape(candidate); err == nil {
			candidate = strings.TrimSpace(unescaped)
			low = strings.ToLower(candidate)
		}
	}

	schemeEnd := strings.Index(low, "://")
	if schemeEnd <= 0 {
		return ssrfProbeInfo{}
	}
	scheme := low[:schemeEnd]
	if _, ok := ssrfAllowedSchemes[scheme]; !ok {
		return ssrfProbeInfo{}
	}

	// Reject strings with whitespace (prose/sentences rather than a URL parameter).
	if strings.ContainsAny(candidate, " \t\r\n") {
		return ssrfProbeInfo{}
	}

	var observed ssrfProbeInfo
	u, err := url.Parse(candidate)
	if err == nil && u != nil && u.Host != "" {
		if info := classifySSRFHostAndPath(u.Hostname(), u.Port(), u.Path, u.EscapedPath()); info.suspicious {
			if !info.observeOnly {
				return info
			}
			observed = info
		}
	}

	// Also inspect the raw authority segment to catch percent-encoded hosts (e.g.
	// http://169%2e254%2e169%2e254/ or http://%32%38%35%32%30%33%39%31%36%36/) and authority
	// parser differentials (e.g. http://allowed.example\@169.254.169.254/).
	rest := candidate[schemeEnd+3:]
	authEnd := strings.IndexAny(rest, "/?#")
	authority := rest
	pathPart := ""
	if authEnd >= 0 {
		authority = rest[:authEnd]
		if rest[authEnd] == '/' {
			rawRestPath := rest[authEnd:]
			if qIdx := strings.IndexAny(rawRestPath, "?#"); qIdx >= 0 {
				pathPart = rawRestPath[:qIdx]
			} else {
				pathPart = rawRestPath
			}
		}
	}
	decodedPathPart := pathPart
	if strings.ContainsRune(pathPart, '%') {
		if unescaped, uerr := url.PathUnescape(pathPart); uerr == nil {
			decodedPathPart = unescaped
		}
	}
	rawHost, rawPort := splitHostPortLenient(authority)
	if strings.Contains(rawHost, "%") {
		if info := classifySSRFHostAndPath(rawHost, rawPort, decodedPathPart, pathPart); info.suspicious {
			if !info.observeOnly {
				return info
			}
			if !observed.suspicious {
				observed = info
			}
		}
	}
	if idx := strings.LastIndexAny(authority, "@\\"); idx >= 0 && idx+1 < len(authority) {
		altHost, altPort := splitHostPortLenient(authority[idx+1:])
		if info := classifySSRFHostAndPath(altHost, altPort, decodedPathPart, pathPart); info.suspicious {
			if !info.observeOnly {
				return info
			}
			if !observed.suspicious {
				observed = info
			}
		}
	}
	return observed
}

func splitHostPortLenient(hostport string) (host, port string) {
	hp := strings.TrimSpace(hostport)
	if hp == "" {
		return "", ""
	}
	if strings.HasPrefix(hp, "[") {
		if closeIdx := strings.IndexByte(hp, ']'); closeIdx > 1 {
			host = hp[1:closeIdx]
			if closeIdx+2 <= len(hp) && hp[closeIdx+1] == ':' {
				port = hp[closeIdx+2:]
			}
			return host, port
		}
	}
	if colon := strings.LastIndexByte(hp, ':'); colon >= 0 && strings.IndexByte(hp, ':') == colon {
		return hp[:colon], hp[colon+1:]
	}
	return hp, ""
}

func normalizeRawHostLabel(rawHost string) (normalized string, wasPercentOrUnicodeEncoded bool) {
	host := strings.TrimSpace(rawHost)
	if host == "" {
		return "", false
	}
	if strings.Contains(host, "%") {
		if unescaped, err := url.PathUnescape(host); err == nil && unescaped != host {
			host = unescaped
			wasPercentOrUnicodeEncoded = true
		}
	}
	replaced := unicodeDotReplacer.Replace(host)
	if replaced != host {
		host = replaced
		wasPercentOrUnicodeEncoded = true
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return host, wasPercentOrUnicodeEncoded
}

// extractWildcardDNSIP parses the address-bearing tail of a wildcard DNS prefix (such as
// 169.254.169.254, app.169.254.169.254, app-169-254-169-254, or app.a9fea9fe for nip.io/sslip.io).
func extractWildcardDNSIP(prefix string) (netip.Addr, bool) {
	if prefix == "" {
		return netip.Addr{}, false
	}
	labels := strings.Split(prefix, ".")
	// 1. Dotted IPv4 in the trailing 4 labels (e.g. 169.254.169.254 or app.169.254.169.254).
	if len(labels) >= 4 {
		tail := strings.Join(labels[len(labels)-4:], ".")
		if addr, err := netip.ParseAddr(tail); err == nil && addr.Is4() {
			return addr, true
		}
	}
	last := labels[len(labels)-1]
	// 2. Hyphenated IPv4 at the end of the final label (e.g. 169-254-169-254 or app-169-254-169-254).
	if parts := strings.Split(last, "-"); len(parts) >= 4 {
		tail := strings.Join(parts[len(parts)-4:], ".")
		if addr, err := netip.ParseAddr(tail); err == nil && addr.Is4() {
			return addr, true
		}
	}
	// 3. Exact 8-hex-digit label (e.g. a9fea9fe or app.a9fea9fe).
	if len(last) == 8 {
		if v, ok := parseInetAtonPart("0x" + last); ok {
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], v)
			return netip.AddrFrom4(b), true
		}
	}
	return netip.Addr{}, false
}

func classifySSRFHostAndPath(rawHost, port, decodedPath, escapedPath string) ssrfProbeInfo {
	host, hostEncoded := normalizeRawHostLabel(rawHost)
	if host == "" {
		return ssrfProbeInfo{}
	}

	parsedAddr, ipEncoded, ipOK := normalizeIPHost(host)
	if ipOK {
		if _, isIMDS := cloudMetadataIPs[parsedAddr]; isIMDS {
			reason := "cloud_metadata_ip"
			if ipEncoded || hostEncoded {
				reason = "cloud_metadata_encoded_ip"
			}
			return ssrfProbeInfo{
				suspicious: true,
				reason:     reason,
				target:     sanitizeLogValue(parsedAddr.String(), maxSSRFTargetLen),
			}
		}
		// Scoped IPv6 link-local / loopback / RFC1918 destinations targeting cloud IMDS paths
		// (checked here before the residual-'%' guard so IPv6 zone delimiters stay covered).
		if isInternalIP(parsedAddr) && isCloudMetadataPath(escapedPath) {
			return ssrfProbeInfo{
				suspicious: true,
				reason:     "cloud_metadata_path",
				target:     sanitizeLogValue(parsedAddr.String(), maxSSRFTargetLen),
			}
		}
	}

	// Residual percent signs are only valid as IPv6 zone delimiters (already handled by normalizeIPHost).
	if strings.ContainsRune(host, '%') {
		return ssrfProbeInfo{}
	}

	if _, isIMDSHost := cloudMetadataHosts[host]; isIMDSHost {
		return ssrfProbeInfo{
			suspicious: true,
			reason:     "cloud_metadata_host",
			target:     sanitizeLogValue(host, maxSSRFTargetLen),
		}
	}

	if host == "rbndr.us" || strings.HasSuffix(host, ".rbndr.us") {
		return ssrfProbeInfo{
			suspicious: true,
			reason:     "dns_rebinding",
			target:     sanitizeLogValue(host, maxSSRFTargetLen),
		}
	}

	for _, suffix := range wildcardDNSSuffixes {
		if prefix, found := strings.CutSuffix(host, suffix); found {
			if addr, ok := extractWildcardDNSIP(prefix); ok {
				if _, isIMDS := cloudMetadataIPs[addr]; isIMDS {
					return ssrfProbeInfo{
						suspicious: true,
						reason:     "dns_rebinding",
						target:     sanitizeLogValue(host, maxSSRFTargetLen),
					}
				}
			}
		}
	}

	// Enforce cloud IMDS endpoint paths when paired with an internal/non-public hostname
	// (single-label DNS alias or .internal/.local suffix). Evaluated before observe-only kubelet
	// so enforced IMDS hits take precedence on port 10250 while public APIs and capture services
	// (multi-label public FQDNs) never match.
	if !ipOK && isInternalHostname(host) && isCloudMetadataPath(escapedPath) {
		return ssrfProbeInfo{
			suspicious: true,
			reason:     "cloud_metadata_path",
			target:     sanitizeLogValue(host, maxSSRFTargetLen),
		}
	}

	// Kubelet, OOB callback, and public tunnel/capture hosts remain observe-only in parity with
	// policies/packs/ssrf_traps.yaml so internal ops and developer webhook testing are undisturbed.
	if port == "10250" {
		lowPath := strings.ToLower(decodedPath)
		if strings.HasPrefix(lowPath, "/pods") ||
			strings.HasPrefix(lowPath, "/run/") ||
			strings.HasPrefix(lowPath, "/logs/") {
			return ssrfProbeInfo{
				suspicious:  true,
				observeOnly: true,
				reason:      "kubelet_api",
				target:      sanitizeLogValue(host+":10250", maxSSRFTargetLen),
			}
		}
	}

	for _, suffix := range oobCallbackSuffixes {
		if strings.HasSuffix(host, suffix) {
			sanTarget := sanitizeLogValue(host, maxSSRFTargetLen)
			return ssrfProbeInfo{
				suspicious:  true,
				observeOnly: true,
				reason:      "oob_callback",
				target:      sanTarget,
				rawTarget:   host,
				campaign:    sanitizeLogValue(NormalizeOOBCallbackTarget(host), maxSSRFTargetLen),
			}
		}
	}

	for _, suffix := range publicTunnelSubdomainSuffixes {
		if strings.HasSuffix(host, suffix) {
			return ssrfProbeInfo{
				suspicious:  true,
				observeOnly: true,
				reason:      "public_tunnel",
				target:      sanitizeLogValue(host, maxSSRFTargetLen),
			}
		}
	}

	for _, domain := range publicCaptureDomains {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return ssrfProbeInfo{
				suspicious:  true,
				observeOnly: true,
				reason:      "public_tunnel",
				target:      sanitizeLogValue(host, maxSSRFTargetLen),
			}
		}
	}

	return ssrfProbeInfo{}
}

func isInternalIP(addr netip.Addr) bool {
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsUnspecified()
}

func isInternalHostname(host string) bool {
	if host == "" {
		return false
	}
	if !strings.ContainsRune(host, '.') {
		return true
	}
	for _, suffix := range internalHostSuffixes {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}

// isCloudMetadataPath expects an escaped URL path without query or fragment (e.g. u.EscapedPath()),
// percent-decoding it exactly once so encoded '?'/'#' characters stay part of the path segment.
func isCloudMetadataPath(escapedPath string) bool {
	if escapedPath == "" {
		return false
	}
	p := escapedPath
	if strings.ContainsRune(p, '%') {
		if unescaped, err := url.PathUnescape(p); err == nil {
			p = unescaped
		}
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	clean := strings.ToLower(stdpath.Clean(p))
	for _, prefix := range cloudMetadataPathPrefixes {
		if clean == prefix || strings.HasPrefix(clean, prefix+"/") {
			return true
		}
	}
	return isVersionedCloudMetadataPath(clean)
}

func isISODateSegment(seg string) bool {
	if len(seg) != 10 || seg[4] != '-' || seg[7] != '-' {
		return false
	}
	for i := range len(seg) {
		if i == 4 || i == 7 {
			continue
		}
		if seg[i] < '0' || seg[i] > '9' {
			return false
		}
	}
	year, errY := strconv.Atoi(seg[0:4])
	month, errM := strconv.Atoi(seg[5:7])
	day, errD := strconv.Atoi(seg[8:10])
	return errY == nil && errM == nil && errD == nil &&
		year >= 1990 && year <= 2100 &&
		month >= 1 && month <= 12 &&
		day >= 1 && day <= 31
}

// isVersionedCloudMetadataPath matches documented DigitalOcean IMDS v1 leaves
// (/metadata/v1, /metadata/v1/<leaf>), dated/versioned AWS EC2 IMDS paths (e.g. /1.0/meta-data,
// /2009-04-04/meta-data, /2021-03-23/dynamic/instance-identity), and OpenStack IMDS paths
// (/openstack/latest/<resource>, /openstack/YYYY-MM-DD/<resource>) on already-classified
// internal hosts without matching unrelated internal routes such as /metadata/v1/schemas or
// /openstack/2026-01-15/invoices.
func isVersionedCloudMetadataPath(clean string) bool {
	if clean == "/metadata/v1" || clean == "/metadata/v1.json" {
		return true
	}
	if rest, ok := strings.CutPrefix(clean, "/metadata/v1/"); ok {
		if slices.Contains(digitalOceanMetadataScalarLeaves, rest) {
			return true
		}
		leaf, _, _ := strings.Cut(rest, "/")
		return slices.Contains(digitalOceanMetadataTreeLeaves, leaf)
	}
	trimmed := strings.TrimPrefix(clean, "/")
	seg, rest, hasRest := strings.Cut(trimmed, "/")
	if !hasRest || seg == "" || rest == "" {
		return false
	}
	if seg == "openstack" {
		verSeg, subRest, hasSub := strings.Cut(rest, "/")
		if verSeg != "latest" && !isISODateSegment(verSeg) {
			return false
		}
		if !hasSub || subRest == "" {
			return true
		}
		if subRest == "content" || strings.HasPrefix(subRest, "content/") {
			return true
		}
		return slices.Contains(openStackMetadataLeaves, subRest)
	}
	if seg != "1.0" && !isISODateSegment(seg) {
		return false
	}
	if rest == "user-data" {
		return true
	}
	for _, suffix := range [...]string{"meta-data", "dynamic/instance-identity"} {
		if rest == suffix || strings.HasPrefix(rest, suffix+"/") {
			return true
		}
	}
	return false
}

// normalizeIPHost parses standard IPv4/IPv6 (unmapping IPv4-mapped and deprecated IPv4-compatible
// IPv6 addresses) as well as POSIX inet_aton / WHATWG non-standard IPv4 forms (decimal 32-bit,
// hex, octal, dotted-hex, mixed-radix, and 2/3-part short forms). encoded is true when the input
// used an obfuscated or IPv6-embedded form rather than canonical dotted-decimal IPv4 / canonical IPv6.
func normalizeIPHost(host string) (addr netip.Addr, encoded bool, ok bool) {
	return normalizeIPHostWithCompat(host, true)
}

func normalizeIPHostWithCompat(host string, unwrapIPv4Compat bool) (addr netip.Addr, encoded bool, ok bool) {
	if parsed, err := netip.ParseAddr(host); err == nil {
		hasZone := parsed.Zone() != ""
		parsed = parsed.WithZone("")
		if parsed.Is4In6() {
			return parsed.Unmap(), true, true
		}
		if unwrapIPv4Compat && parsed.Is6() {
			b := parsed.As16()
			allZeroPrefix := true
			for i := range 12 {
				if b[i] != 0 {
					allZeroPrefix = false
					break
				}
			}
			// Deprecated IPv4-compatible IPv6 (::a.b.c.d / ::a9fe:a9fe), excluding :: and ::1.
			if allZeroPrefix && (b[12] != 0 || b[13] != 0 || b[14] != 0 || b[15] > 1) {
				return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true, true
			}
		}
		return parsed, hasZone, true
	}

	parts := strings.Split(host, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return netip.Addr{}, false, false
	}
	vals := make([]uint32, len(parts))
	for i, part := range parts {
		v, valid := parseInetAtonPart(part)
		if !valid {
			return netip.Addr{}, false, false
		}
		vals[i] = v
	}

	var ip32 uint32
	switch len(vals) {
	case 1:
		ip32 = vals[0]
	case 2:
		if vals[0] > 0xFF || vals[1] > 0xFFFFFF {
			return netip.Addr{}, false, false
		}
		ip32 = (vals[0] << 24) | vals[1]
	case 3:
		if vals[0] > 0xFF || vals[1] > 0xFF || vals[2] > 0xFFFF {
			return netip.Addr{}, false, false
		}
		ip32 = (vals[0] << 24) | (vals[1] << 16) | vals[2]
	case 4:
		if vals[0] > 0xFF || vals[1] > 0xFF || vals[2] > 0xFF || vals[3] > 0xFF {
			return netip.Addr{}, false, false
		}
		ip32 = (vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3]
	}

	out := netip.AddrFrom4([4]byte{
		byte(ip32 >> 24),
		byte(ip32 >> 16),
		byte(ip32 >> 8),
		byte(ip32),
	})
	return out, host != out.String(), true
}

func parseInetAtonPart(part string) (uint32, bool) {
	if part == "" || len(part) > 16 {
		return 0, false
	}
	if strings.HasPrefix(part, "0x") || strings.HasPrefix(part, "0X") {
		digits := part[2:]
		if digits == "" {
			return 0, false
		}
		for i := 0; i < len(digits); i++ {
			c := digits[i]
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
				return 0, false
			}
		}
		v, err := strconv.ParseUint(digits, 16, 32)
		if err != nil {
			return 0, false
		}
		return uint32(v), true
	}
	if len(part) > 1 && part[0] == '0' {
		for i := 0; i < len(part); i++ {
			if part[i] < '0' || part[i] > '7' {
				return 0, false
			}
		}
		v, err := strconv.ParseUint(part, 8, 32)
		if err != nil {
			return 0, false
		}
		return uint32(v), true
	}
	for i := 0; i < len(part); i++ {
		if part[i] < '0' || part[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(part, 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(v), true
}

func isDNSLabelByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
}

func isDNSAlphaNum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

func isValidOOBPrefix(prefix string) bool {
	if prefix == "" || len(prefix) > maxOOBHostTotalLen {
		return false
	}
	labelLen := 0
	for i := range len(prefix) {
		c := prefix[i]
		if c == '.' {
			if labelLen == 0 || prefix[i-1] == '-' {
				return false
			}
			labelLen = 0
			continue
		}
		if !isDNSLabelByte(c) {
			return false
		}
		if labelLen == 0 && c == '-' {
			return false
		}
		labelLen++
		if labelLen > maxOOBHostLabelLen {
			return false
		}
	}
	return labelLen > 0 && prefix[len(prefix)-1] != '-'
}

func fromHexByte(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

// lenientPercentDecode decodes valid %XX byte escapes (and '+' to space when plusAsSpace is true)
// without aborting when unrelated malformed '%' characters appear elsewhere in the same header or
// query string.
func lenientPercentDecode(raw string, plusAsSpace bool) (string, bool) {
	if !strings.ContainsRune(raw, '%') && (!plusAsSpace || !strings.ContainsRune(raw, '+')) {
		return raw, false
	}
	var b strings.Builder
	b.Grow(len(raw))
	changed := false
	for i := 0; i < len(raw); i++ {
		if raw[i] == '%' && i+2 < len(raw) {
			hi, ok1 := fromHexByte(raw[i+1])
			lo, ok2 := fromHexByte(raw[i+2])
			if ok1 && ok2 {
				b.WriteByte((hi << 4) | lo)
				i += 2
				changed = true
				continue
			}
		}
		if plusAsSpace && raw[i] == '+' {
			b.WriteByte(' ')
			changed = true
			continue
		}
		b.WriteByte(raw[i])
	}
	if !changed {
		return raw, false
	}
	return b.String(), true
}

func hasNonASCIIByte(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}

// extractOOBCallbackFromText performs a bounded, linear suffix-anchored scan for both
// scheme-bearing URLs and bare OOB/OAST callback hostnames (e.g. Interactsh, Burp Collaborator,
// dnslog, ceye) embedded inside free-form query strings or HTTP header values. Bare root domains
// without a valid subdomain label, parent-domain collisions (e.g. a.oast.pro.example.com), and
// truncated boundary matches whose terminator fell past the scan cutoff are ignored.
// Campaign-bearing Interactsh hits take precedence over non-campaign matches.
func extractOOBCallbackFromText(raw string, truncated bool) ssrfProbeInfo {
	if len(raw) < 8 {
		return ssrfProbeInfo{}
	}
	s := raw
	if len(s) > maxSSRFValueLen {
		s = s[:maxSSRFValueLen]
		truncated = true
	}
	if hasNonASCIIByte(s) {
		s = unicodeDotReplacer.Replace(s)
	}
	if !strings.ContainsRune(s, '.') {
		return ssrfProbeInfo{}
	}
	low := strings.ToLower(s)
	var best ssrfProbeInfo
	for _, suffix := range oobCallbackSuffixes {
		pos := 0
		for pos < len(low) {
			rel := strings.Index(low[pos:], suffix)
			if rel < 0 {
				break
			}
			matchStart := pos + rel
			matchEnd := matchStart + len(suffix)
			pos = matchEnd

			// When the input was truncated at maxSSRFValueLen and no post-suffix terminator
			// byte was inspected (including a split trailing '%' escape), reject the boundary
			// match rather than falsely accepting a cut-off parent domain.
			if truncated && (matchEnd >= len(low) ||
				(matchEnd == len(low)-1 && (low[matchEnd] == '.' || low[matchEnd] == '%')) ||
				(matchEnd == len(low)-2 && low[matchEnd] == '%')) {
				continue
			}

			// Enforce right boundary (including non-ASCII IDN continuations) so ".oast.pro"
			// never matches ".oast.proxy.com", "sub.oast.pro.example.com", or IDN suffixes,
			// while permitting a trailing DNS root dot.
			if matchEnd < len(low) {
				next := low[matchEnd]
				if isDNSLabelByte(next) || next == '_' || next >= 0x80 {
					continue
				}
				if next == '.' && matchEnd+1 < len(low) {
					afterDot := low[matchEnd+1]
					if isDNSLabelByte(afterDot) || afterDot == '_' || afterDot >= 0x80 {
						continue
					}
				}
			}

			// Walk backwards across valid subdomain labels, stopping at non-DNS delimiters
			// (such as '/', '@', '=', '"', whitespace, '{', '}', or empty double-dots).
			maxPrefix := maxOOBHostTotalLen - len(suffix)
			start := matchStart
			for start > 0 && matchStart-start < maxPrefix {
				c := low[start-1]
				if c == '.' {
					if start == matchStart || low[start] == '.' {
						break
					}
					start--
					continue
				}
				if isDNSLabelByte(c) {
					start--
					continue
				}
				break
			}
			// Reject candidates whose left side hit the full hostname cap before a delimiter
			// or continues into a non-ASCII IDN label.
			if start > 0 {
				before := low[start-1]
				if (matchStart-start >= maxPrefix && (isDNSLabelByte(before) || before == '.')) || before >= 0x80 {
					continue
				}
			}
			prefix := strings.TrimLeft(low[start:matchStart], ".")
			if len(prefix)+len(suffix) > maxOOBHostTotalLen || !isValidOOBPrefix(prefix) || !isDNSAlphaNum(prefix[len(prefix)-1]) {
				continue
			}
			host := prefix + suffix
			cand := ssrfProbeInfo{
				suspicious:  true,
				observeOnly: true,
				reason:      "oob_callback",
				target:      sanitizeLogValue(host, maxSSRFTargetLen),
				rawTarget:   host,
				campaign:    sanitizeLogValue(NormalizeOOBCallbackTarget(host), maxSSRFTargetLen),
			}
			if cand.campaign != "" {
				return cand
			}
			if !best.suspicious {
				best = cand
			}
		}
	}
	return best
}

func extractOOBCallbackDecoded(raw string, plusAsSpace bool) ssrfProbeInfo {
	if len(raw) < 8 {
		return ssrfProbeInfo{}
	}
	cur := raw
	truncated := false
	if len(cur) > maxSSRFValueLen {
		cur = cur[:maxSSRFValueLen]
		truncated = true
	}
	// Decode up to 2 layers and match only against the final decoded view so encoded hostname
	// continuations (e.g. probe.oast.pro%2Eexample.com) cannot bypass right-boundary checks
	// via raw fallback, while malformed '%' escapes stay intact via lenientPercentDecode.
	for range 2 {
		decoded, changed := lenientPercentDecode(cur, plusAsSpace)
		if !changed {
			break
		}
		cur = decoded
		if len(cur) > maxSSRFValueLen {
			cur = cur[:maxSSRFValueLen]
			truncated = true
		}
	}
	return extractOOBCallbackFromText(cur, truncated)
}

// inspectQueryAndHeadersForOOB scans the request query string and eligible non-Host HTTP headers
// for observe-only OOB/OAST callback hostnames (scheme-bearing or bare) in deterministic key order.
func inspectQueryAndHeadersForOOB(rawPath string, headers map[string]string, repeated map[string][]string, originVerifyHeader string) ssrfProbeInfo {
	var best ssrfProbeInfo
	if qIdx := strings.IndexByte(rawPath, '?'); qIdx >= 0 && qIdx+1 < len(rawPath) {
		query := rawPath[qIdx+1:]
		if fragIdx := strings.IndexByte(query, '#'); fragIdx >= 0 {
			query = query[:fragIdx]
		}
		if cand := extractOOBCallbackDecoded(query, true); cand.suspicious {
			cand.surface = "query"
			if cand.campaign != "" {
				return cand
			}
			best = cand
		}
	}

	if len(headers) == 0 && len(repeated) == 0 {
		return best
	}
	skipOrigin := strings.ToLower(strings.TrimSpace(originVerifyHeader))
	keys := make([]string, 0, len(headers)+len(repeated))
	for k := range headers {
		keys = append(keys, k)
	}
	for k := range repeated {
		if _, exists := headers[k]; !exists {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)

	scanned := 0
	for _, k := range keys {
		if scanned >= maxOOBHeaderCount {
			break
		}
		lowKey := strings.ToLower(k)
		if strings.HasPrefix(lowKey, ":") ||
			lowKey == "host" ||
			lowKey == "cookie" ||
			lowKey == "x-request-id" ||
			strings.HasPrefix(lowKey, "x-envoy-") ||
			(skipOrigin != "" && lowKey == skipOrigin) {
			continue
		}
		if primary, ok := headers[k]; ok && len(primary) >= 8 {
			if scanned >= maxOOBHeaderCount {
				break
			}
			scanned++
			if cand := extractOOBCallbackDecoded(primary, false); cand.suspicious {
				cand.surface = "header"
				if cand.campaign != "" {
					return cand
				}
				if !best.suspicious {
					best = cand
				}
			}
		}
		if lines := repeated[k]; len(lines) > 0 {
			primary := headers[k]
			for _, line := range lines {
				if scanned >= maxOOBHeaderCount {
					break
				}
				if line == primary || len(line) < 8 {
					continue
				}
				scanned++
				if cand := extractOOBCallbackDecoded(line, false); cand.suspicious {
					cand.surface = "header"
					if cand.campaign != "" {
						return cand
					}
					if !best.suspicious {
						best = cand
					}
				}
			}
		}
	}
	return best
}

// SSRFProbeStage detects high-confidence SSRF target URLs inside buffered JSON and
// form-urlencoded request bodies (cloud metadata IPs including decimal/hex/octal/percent-encoded/
// Unicode-dot/IPv4-mapped/IPv4-compatible IPv6 forms, DNS-rebinding domains, and observe-only
// kubelet, OOB callback, and public tunnel/capture hosts), plus observe-only OOB/OAST callback
// hostnames in URL query strings and non-Host HTTP headers.
type SSRFProbeStage struct{ srv *Server }

func (s *SSRFProbeStage) Name() string { return "ssrf_probe" }

func (s *SSRFProbeStage) OnRequestHeaders(rc *RequestContext) Decision {
	if s == nil || s.srv == nil || rc == nil {
		return Decision{Kind: DecisionContinue}
	}
	if rc.KYAVerified || rc.ScannerAllowlisted || rc.MonitorBypassed || rc.BypassFurther || rc.IsStatic {
		return Decision{Kind: DecisionContinue}
	}
	if rc.KYABodySHA256 != "" {
		rc.ssrfHeaderDeferred = true
		return Decision{Kind: DecisionContinue}
	}
	info := inspectQueryAndHeadersForOOB(rc.RawPath, rc.Headers, rc.RepeatedHeaderLines, s.srv.originVerifyHeader)
	if !info.suspicious {
		return Decision{Kind: DecisionContinue}
	}
	rc.SSRFSuspicious = true
	rc.SSRFObserveOnly = true
	rc.SSRFReason = info.reason
	rc.SSRFTarget = info.target
	rc.ssrfRawTarget = info.rawTarget
	rc.SSRFCampaign = info.campaign
	rc.SSRFSurface = info.surface
	rc.ssrfHeaderRecorded = true
	s.emitObservedHeaderOOB(rc, info)
	return Decision{Kind: DecisionContinue}
}

func (s *SSRFProbeStage) emitObservedHeaderOOB(rc *RequestContext, info ssrfProbeInfo) {
	reason := info.reason
	if reason == "" {
		reason = "oob_callback"
	}
	if !rc.ssrfMetricRecorded {
		s.srv.incSSRFProbe()
		rc.ssrfMetricRecorded = true
	}
	s.srv.publishCanaryIPTaint(rc, "ssrf_probe_observed:"+reason)
	attrs := []slog.Attr{
		slog.String("defense.ssrf_reason", reason),
		slog.String("defense.ssrf_target", info.target),
		slog.Bool("defense.ssrf_observe_only", true),
		slog.Bool("defense.ssrf_scan_truncated", false),
		slog.Bool("defense.ssrf_streamed_tracked", false),
	}
	if info.surface != "" {
		attrs = append(attrs, slog.String("defense.ssrf_surface", info.surface))
	}
	if info.campaign != "" {
		attrs = append(attrs, slog.String("defense.ssrf_campaign", info.campaign))
	}
	s.srv.logTelemetry(rc, "ssrf_probe_detected", attrs...)
}

func (s *SSRFProbeStage) OnRequestBody(rc *RequestContext) Decision {
	return s.evaluate(rc, true)
}

// recordTrackedBody records telemetry and taints the session/IP for subsequent requests on
// non-protected STREAMED tracked_actions without attempting an immediate block/shadow response
// after earlier body chunks have already been forwarded to origin.
func (s *SSRFProbeStage) recordTrackedBody(rc *RequestContext) {
	_ = s.evaluate(rc, false)
}

func (s *SSRFProbeStage) evaluate(rc *RequestContext, allowImmediate bool) Decision {
	if s == nil || s.srv == nil || rc == nil {
		return Decision{Kind: DecisionContinue}
	}
	if rc.KYAVerified || rc.ScannerAllowlisted || rc.MonitorBypassed || rc.BypassFurther {
		return Decision{Kind: DecisionContinue}
	}
	if rc.ssrfHeaderDeferred {
		rc.ssrfHeaderDeferred = false
		hdrInfo := inspectQueryAndHeadersForOOB(rc.RawPath, rc.Headers, rc.RepeatedHeaderLines, s.srv.originVerifyHeader)
		if hdrInfo.suspicious {
			hdrRaw := hdrInfo.rawTarget
			if hdrRaw == "" {
				hdrRaw = hdrInfo.target
			}
			curRaw := rc.ssrfRawTarget
			if curRaw == "" {
				curRaw = rc.SSRFTarget
			}
			if !rc.SSRFSuspicious {
				rc.SSRFSuspicious = true
				rc.SSRFObserveOnly = true
				rc.SSRFReason = hdrInfo.reason
				rc.SSRFTarget = hdrInfo.target
				rc.ssrfRawTarget = hdrRaw
				rc.SSRFCampaign = hdrInfo.campaign
				rc.SSRFSurface = hdrInfo.surface
				rc.ssrfHeaderRecorded = true
				s.emitObservedHeaderOOB(rc, hdrInfo)
			} else if !rc.SSRFObserveOnly || rc.SSRFReason != hdrInfo.reason || curRaw != hdrRaw {
				// Emit the deferred observe-only header/query hit independently without
				// overwriting the body detection fields needed for enforcement or telemetry.
				s.emitObservedHeaderOOB(rc, hdrInfo)
			}
		}
	}
	if rc.ssrfHeaderRecorded && !rc.ssrfBodyDetected {
		if rc.SSRFScanTruncated {
			s.srv.logTelemetry(
				rc,
				"ssrf_probe_scan_truncated",
				slog.Bool("defense.ssrf_scan_truncated", true),
			)
		}
		return Decision{Kind: DecisionContinue}
	}
	if !rc.SSRFSuspicious {
		if rc.SSRFScanTruncated {
			s.srv.logTelemetry(
				rc,
				"ssrf_probe_scan_truncated",
				slog.Bool("defense.ssrf_scan_truncated", true),
			)
		}
		return Decision{Kind: DecisionContinue}
	}
	reason := rc.SSRFReason
	if reason == "" {
		reason = "suspicious_ssrf"
	}

	if !rc.ssrfMetricRecorded {
		s.srv.incSSRFProbe()
		rc.ssrfMetricRecorded = true
	}
	crossOrigin := isCrossOriginRequest(rc)
	ambiguousBrowser := !crossOrigin && isMetadataAmbiguousBrowserGET(rc)
	enforce := !rc.SSRFObserveOnly && !crossOrigin && !ambiguousBrowser && rc.Mode != ModeObserve

	ipReason := "ssrf_probe:" + reason
	if !enforce {
		ipReason = "ssrf_probe_observed:" + reason
	}
	s.srv.publishCanaryIPTaint(rc, ipReason)

	if enforce && rc.Mode.keepsFromOrigin() && rc.SessionCookieBound && rc.Telemetry != nil {
		sh := rc.Shard
		if sh == nil {
			sh = s.srv.shardFor(rc.SessionHash)
		}
		if sh != nil {
			sh.mu.Lock()
			rc.Telemetry.ReconConfirmed = true
			rc.ReconConfirmed = true
			sh.mu.Unlock()
		}
		s.srv.markShadowed(rc.SessionHash)
	}

	attrs := []slog.Attr{
		slog.String("defense.ssrf_reason", reason),
		slog.String("defense.ssrf_target", rc.SSRFTarget),
		slog.Bool("defense.ssrf_observe_only", rc.SSRFObserveOnly),
		slog.Bool("defense.ssrf_scan_truncated", rc.SSRFScanTruncated),
		slog.Bool("defense.ssrf_streamed_tracked", !allowImmediate),
	}
	if rc.SSRFSurface != "" {
		attrs = append(attrs, slog.String("defense.ssrf_surface", rc.SSRFSurface))
	}
	if rc.SSRFCampaign != "" {
		attrs = append(attrs, slog.String("defense.ssrf_campaign", rc.SSRFCampaign))
	}
	s.srv.logTelemetry(rc, "ssrf_probe_detected", attrs...)

	if !allowImmediate {
		return Decision{Kind: DecisionContinue}
	}
	if rc.Mode == ModeBlock && enforce {
		return s.srv.blockDecision(rc, "ssrf_probe", reason)
	}
	if rc.Mode == ModeShadow && enforce && s.srv.isShadowableRoute(rc.Path, rc.IsProtected) {
		rc.ShadowBodyPending = true
	}
	return Decision{Kind: DecisionContinue}
}
