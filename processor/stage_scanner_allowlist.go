package processor

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
)

const (
	// ScannerTokenHeader is the stripped static bearer header verified in constant time against
	// EXTPROC_SCANNER_TOKENS / EXTPROC_SCANNER_POLICY_TOKENS for authorized customer vulnerability
	// scanners or pentest vendors that cannot sign per-request ±60s X-KYA-* HMAC headers.
	ScannerTokenHeader = "x-chicane-scanner-token"

	maxScannerAllowlistCIDRs = 128
)

// ScannerAllowlistConfig allows authorized customer security scanners, pentest vendors, and trusted
// integration CIDRs to skip decoy traps, canary tainting, and attacker intel so legitimate scans
// see real origin responses (e.g. real 404s) without generating false positives, while preserving
// enforcing DecisionBus verdicts, canary replay containment, and protected-write / Cedar checks.
type ScannerAllowlistConfig struct {
	CIDRs            []string `json:"cidrs,omitempty"`
	AllowTokenHeader bool     `json:"allow_token_header,omitempty"`
	RequireBoth      bool     `json:"require_both,omitempty"`
}

func (c ScannerAllowlistConfig) enabled() bool {
	return len(c.CIDRs) > 0 || c.AllowTokenHeader || c.RequireBoth
}

func parseScannerAllowlistCIDRs(rawCIDRs []string) ([]netip.Prefix, error) {
	if len(rawCIDRs) > maxScannerAllowlistCIDRs {
		return nil, fmt.Errorf("scanner_allowlist.cidrs count %d exceeds maximum of %d", len(rawCIDRs), maxScannerAllowlistCIDRs)
	}
	if len(rawCIDRs) == 0 {
		return nil, nil
	}
	out := make([]netip.Prefix, 0, len(rawCIDRs))
	seen := make(map[netip.Prefix]struct{}, len(rawCIDRs))
	for i, raw := range rawCIDRs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return nil, fmt.Errorf("scanner_allowlist.cidrs[%d] must not be empty", i)
		}
		var pfx netip.Prefix
		if strings.ContainsRune(trimmed, '/') {
			parsed, err := netip.ParsePrefix(trimmed)
			if err != nil {
				return nil, fmt.Errorf("scanner_allowlist.cidrs[%d] %q is not a valid IP/CIDR: %w", i, raw, err)
			}
			pfx = parsed.Masked()
		} else {
			addr, err := netip.ParseAddr(trimmed)
			if err != nil {
				return nil, fmt.Errorf("scanner_allowlist.cidrs[%d] %q is not a valid IP/CIDR: %w", i, raw, err)
			}
			if addr.Zone() != "" {
				return nil, fmt.Errorf("scanner_allowlist.cidrs[%d] %q is not a valid IP/CIDR", i, raw)
			}
			addr = addr.Unmap()
			pfx = netip.PrefixFrom(addr, addr.BitLen())
		}
		if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
			pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96).Masked()
		}
		if pfx.Bits() == 0 {
			return nil, fmt.Errorf("scanner_allowlist.cidrs[%d] %q must not match all addresses (/0)", i, raw)
		}
		if _, dup := seen[pfx]; dup {
			continue
		}
		seen[pfx] = struct{}{}
		out = append(out, pfx)
	}
	return out, nil
}

func validateScannerAllowlistConfig(cfg ScannerAllowlistConfig) error {
	if !cfg.enabled() {
		return nil
	}
	if _, err := parseScannerAllowlistCIDRs(cfg.CIDRs); err != nil {
		return err
	}
	if cfg.RequireBoth {
		if len(cfg.CIDRs) == 0 || !cfg.AllowTokenHeader {
			return errors.New("scanner_allowlist.require_both requires both non-empty scanner_allowlist.cidrs and scanner_allowlist.allow_token_header: true")
		}
	}
	return nil
}

// extractStrictScannerXFF validates every one of the rightmost trustedHops+1 comma-separated
// entries in X-Forwarded-For so short or malformed right-hand chains fail closed.
func extractStrictScannerXFF(xff string, trustedHops int) string {
	if strings.TrimSpace(xff) == "" {
		return ""
	}
	parts := strings.Split(xff, ",")
	need := trustedHops + 1
	if len(parts) < need {
		return ""
	}
	var target string
	for step := range need {
		idx := len(parts) - 1 - step
		raw := strings.TrimSpace(parts[idx])
		if raw == "" {
			return ""
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil || addr.Zone() != "" {
			return ""
		}
		if step == trustedHops {
			target = addr.Unmap().String()
		}
	}
	return target
}

// authoritativeScannerClientIP resolves a verified client address supplied explicitly by a trusted
// ingress adapter (Envoy gRPC ext_proc, standalone reverse proxy, ForwardAuth, or explicit
// HTTPRequestOptions), failing closed when ingress provenance was not established.
func authoritativeScannerClientIP(rc *RequestContext) string {
	if rc == nil {
		return ""
	}
	if rc.VerifiedClientIPSet {
		return strings.TrimSpace(rc.VerifiedClientIP)
	}
	if rc.ClientIPResolved {
		return strings.TrimSpace(rc.ClientIP)
	}
	return ""
}

func (s *Server) isAuthorizedScanner(rc *RequestContext) bool {
	if s == nil || s.scannerAllowlistStage == nil || rc == nil {
		return false
	}
	if rc.ScannerAllowlisted {
		return true
	}
	matched, _ := s.scannerAllowlistStage.evaluateMatch(rc)
	return matched
}

// ScannerAllowlistStage exempts operator-authorized security scanners and trusted partner CIDRs
// from deception traps, canary tainting, and attacker intel while preserving enforcing DecisionBus
// verdicts, canary replay containment, and protected-write / Cedar entity-graph checks.
type ScannerAllowlistStage struct{ srv *Server }

func (s *ScannerAllowlistStage) Name() string { return "scanner_allowlist" }

func (s *ScannerAllowlistStage) evaluateMatch(rc *RequestContext) (bool, string) {
	if s == nil || s.srv == nil || rc == nil {
		return false, ""
	}
	cfg := s.srv.pol.ScannerAllowlist
	if !cfg.enabled() {
		return false, ""
	}

	cidrMatched := false
	if len(s.srv.scannerAllowlistCIDRs) > 0 {
		if rawIP := authoritativeScannerClientIP(rc); rawIP != "" {
			cidrMatched = exactIPMatchesAllowlist(rawIP, s.srv.scannerAllowlistCIDRs)
		}
	}

	tokenMatched := cfg.AllowTokenHeader && rc.ScannerTokenVerified

	switch {
	case cfg.RequireBoth:
		if cidrMatched && tokenMatched {
			return true, "cidr+token"
		}
		return false, ""
	case cidrMatched && tokenMatched:
		return true, "cidr+token"
	case cidrMatched:
		return true, "cidr"
	case tokenMatched:
		return true, "token"
	default:
		return false, ""
	}
}

// matchStaticIngress evaluates and records a scanner allowlist match at static-asset ingress
// without calling s.srv.recordActorClass (which the static fast path records once before returning).
func (s *ScannerAllowlistStage) matchStaticIngress(rc *RequestContext) bool {
	if s == nil || s.srv == nil || rc == nil {
		return false
	}
	if rc.ScannerAllowlisted {
		return true
	}
	if rc.HasEnforcingActiveDecision() || rc.CanaryReplayObserved || rc.KYABodySHA256 != "" {
		return false
	}
	matched, matchKind := s.evaluateMatch(rc)
	if !matched {
		return false
	}
	rc.ScannerAllowlisted = true
	s.srv.incScannerAllowlistBypass()
	s.srv.logTelemetry(
		rc,
		"authorized_scanner_bypass",
		slog.String("defense.allowlist_match", matchKind),
	)
	return true
}

func (s *ScannerAllowlistStage) OnRequestHeaders(rc *RequestContext) Decision {
	if s == nil || s.srv == nil || rc == nil {
		return Decision{Kind: DecisionContinue}
	}
	if rc.HasEnforcingActiveDecision() || rc.CanaryReplayObserved || rc.KYABodySHA256 != "" {
		return Decision{Kind: DecisionContinue}
	}
	if !s.matchStaticIngress(rc) {
		return Decision{Kind: DecisionContinue}
	}

	var hdrs map[string]string
	if s.srv.debugHeaders {
		hdrs = map[string]string{"x-defense-action": "authorized_scanner_bypass"}
	}
	// Preserve protected-write enforcement (form proof, cognitive probe, settlement watermarks),
	// Cedar entity-graph holds, and CDN form-proof minting while keeping ScannerAllowlisted=true
	// so deception/shadow stages do not serve fake 2xx responses or taint the scanner.
	if rc.IsProtected || rc.EntityRoute != nil || (s.srv.cdnProof.enabled && rc.Path == s.srv.cdnProof.mintPath) {
		return Decision{
			Kind:           DecisionContinue,
			HeaderMutation: hdrs,
		}
	}

	rc.BypassFurther = true
	s.srv.recordActorClass(rc.Actor.Class)
	return Decision{
		Kind:           DecisionBypass,
		HeaderMutation: hdrs,
	}
}
