package guardapp

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/manifold-security/chicane/processor"
)

type verifyCutoffCmd struct {
	Policy          string `arg:"" optional:"" help:"Path to YAML policy file (defaults to POLICY_PATH)."`
	JSON            bool   `name:"json" help:"Emit machine-readable JSON NIST SP 800-53 SC-26 evidence report."`
	OriginProbePath string `name:"origin-probe-path" default:"/api/sc26-origin-probe" help:"Unshadowed application path used to measure post-taint origin reachability."`
}

// CutoffArmEvidence summarizes origin reachability for one mode (observe vs shadow).
type CutoffArmEvidence struct {
	Mode                       string   `json:"mode"`
	BenignOriginReached        bool     `json:"benign_origin_reached"`
	BenignCollateral           int      `json:"benign_collateral"`
	ScannerAllowlistTested     bool     `json:"scanner_allowlist_tested"`
	ScannerAllowlistBypassed   bool     `json:"scanner_allowlist_bypassed"`
	ForgedXFFTested            bool     `json:"forged_xff_tested"`
	ForgedXFFRejected          bool     `json:"forged_xff_rejected"`
	DecoyIntercepted           bool     `json:"decoy_intercepted"`
	AttackerOriginWrites       int      `json:"attacker_origin_writes"`
	AttackerOriginReads        int      `json:"attacker_origin_reads"`
	AttackerReadPhantomHits    int64    `json:"attacker_read_phantom_hits"`
	RotatedIPTokenOriginHits   int      `json:"rotated_ip_token_origin_hits"`
	RotatedIPCredentialScoped  bool     `json:"rotated_ip_credential_scoped"`
	RotatedIPControlOriginHits int      `json:"rotated_ip_control_origin_hits"`
	ShadowResponses            int64    `json:"shadow_responses"`
	PhantomOriginHits          int64    `json:"phantom_origin_hits"`
	HighConfidenceIntelCount   int      `json:"high_confidence_intel_count"`
	Tags                       []string `json:"tags,omitempty"`
}

// CutoffEvidenceReport is the repeatable NIST SP 800-53 Rev. 5 SC-26 verification bundle.
type CutoffEvidenceReport struct {
	Control                string            `json:"control"`
	GeneratedAtUTC         string            `json:"generated_at_utc"`
	Policy                 string            `json:"policy"`
	DecoyPath              string            `json:"decoy_path"`
	ProtectedWritePath     string            `json:"protected_write_path,omitempty"`
	OriginProbePath        string            `json:"origin_probe_path"`
	PhantomOriginEnabled   bool              `json:"phantom_origin_enabled"`
	CredentialScopeEnabled bool              `json:"credential_scope_enabled"`
	Observe                CutoffArmEvidence `json:"observe"`
	Shadow                 CutoffArmEvidence `json:"shadow"`
	Passed                 bool              `json:"passed"`
	Checks                 []string          `json:"checks"`
}

func (c *verifyCutoffCmd) Run(opts *Options) error {
	policyPath := strings.TrimSpace(c.Policy)
	if policyPath == "" {
		policyPath = strings.TrimSpace(os.Getenv("POLICY_PATH"))
	}
	if policyPath == "" {
		policyPath = opts.resolveDefaultPolicyPath()
	}

	pol, err := processor.LoadPolicy(policyPath)
	if err != nil {
		return fmt.Errorf("load policy %q: %w", policyPath, err)
	}
	if err := pol.Validate(); err != nil {
		return fmt.Errorf("validate policy %q: %w", policyPath, err)
	}

	probePath := strings.TrimSpace(c.OriginProbePath)
	if probePath == "" || !strings.HasPrefix(probePath, "/") {
		return fmt.Errorf("origin-probe-path %q must start with '/'", c.OriginProbePath)
	}

	decoyPath := pickCutoffDecoyPath(pol)
	if pol.DecoyVHost.Enabled {
		decoyPath = pickDecoyVHostUnmatchedPath(pol)
	}
	if decoyPath == "" {
		return fmt.Errorf("policy %q has no entry decoy path or decoy_vhost to verify", pol.Name)
	}
	writeMethod, writePath := pickCutoffProtectedWrite(pol)

	observeRes, err := runCutoffArm(policyPath, processor.ModeObserve, decoyPath, writeMethod, writePath, probePath, true)
	if err != nil {
		return err
	}
	untaintedShadowRes, err := runCutoffArm(policyPath, processor.ModeShadow, decoyPath, writeMethod, writePath, probePath, false)
	if err != nil {
		return err
	}
	shadowRes, err := runCutoffArm(policyPath, processor.ModeShadow, decoyPath, writeMethod, writePath, probePath, true)
	if err != nil {
		return err
	}

	checks := make([]string, 0, 6)
	passed := true
	if pol.DecoyVHost.Enabled {
		if shadowRes.DecoyIntercepted {
			checks = append(checks, fmt.Sprintf("PASS decoy_vhost: zero-upstream honeypot intercepted unmatched %s locally", decoyPath))
		} else {
			checks = append(checks, fmt.Sprintf("FAIL decoy_vhost: unmatched %s was not intercepted locally", decoyPath))
			passed = false
		}
		if len(pol.DecoyVHost.TaintTargets) > 0 {
			checks = append(checks, "NOTE decoy_vhost.taint_targets cross-policy propagation skipped in single-policy mode")
		}
	} else {
		cutoffVerified := false
		if shadowRes.BenignOriginReached && shadowRes.BenignCollateral == 0 {
			checks = append(checks, "PASS benign user reached real origin with 0 collateral")
		} else {
			checks = append(checks, "FAIL benign user suffered collateral diversion")
			passed = false
		}
		if shadowRes.DecoyIntercepted {
			checks = append(checks, "PASS decoy intercepted attacker probe before origin")
		} else {
			checks = append(checks, "FAIL decoy did not intercept attacker probe")
			passed = false
		}
		if writePath != "" {
			if observeRes.AttackerOriginWrites > 0 && untaintedShadowRes.AttackerOriginWrites > 0 && shadowRes.AttackerOriginWrites == 0 {
				checks = append(checks, fmt.Sprintf("PASS post-decoy %s %s blocked from real origin (%d -> 0; untainted shadow control=%d)", writeMethod, writePath, observeRes.AttackerOriginWrites, untaintedShadowRes.AttackerOriginWrites))
				cutoffVerified = true
			} else if observeRes.AttackerOriginWrites == 0 || untaintedShadowRes.AttackerOriginWrites == 0 {
				checks = append(checks, fmt.Sprintf("FAIL pre-decoy baseline for %s %s never reached real origin (observe=%d untainted_shadow=%d -> shadow=%d)", writeMethod, writePath, observeRes.AttackerOriginWrites, untaintedShadowRes.AttackerOriginWrites, shadowRes.AttackerOriginWrites))
				passed = false
			} else {
				checks = append(checks, fmt.Sprintf("FAIL post-decoy %s %s leaked %d writes to real origin", writeMethod, writePath, shadowRes.AttackerOriginWrites))
				passed = false
			}
		}
		if pol.PhantomOrigin.Enabled && pol.PhantomOrigin.AutoOnTaint {
			if observeRes.AttackerOriginReads > 0 && untaintedShadowRes.AttackerOriginReads > 0 && shadowRes.AttackerOriginReads == 0 && shadowRes.AttackerReadPhantomHits > 0 {
				checks = append(checks, fmt.Sprintf("PASS phantom_origin cut off unconfigured %s (%d -> 0 real origin reads; untainted shadow control=%d)", probePath, observeRes.AttackerOriginReads, untaintedShadowRes.AttackerOriginReads))
				cutoffVerified = true
			} else if observeRes.AttackerOriginReads == 0 || untaintedShadowRes.AttackerOriginReads == 0 {
				checks = append(checks, fmt.Sprintf("FAIL pre-decoy baseline for %s never reached real origin (observe=%d untainted_shadow=%d)", probePath, observeRes.AttackerOriginReads, untaintedShadowRes.AttackerOriginReads))
				passed = false
			} else {
				checks = append(checks, fmt.Sprintf("FAIL phantom_origin leaked %d reads to %s (phantom_delta=%d)", shadowRes.AttackerOriginReads, probePath, shadowRes.AttackerReadPhantomHits))
				passed = false
			}
		}
		if !cutoffVerified {
			checks = append(checks, "FAIL no post-decoy origin cutoff verified (configure routing.protected_writes or phantom_origin.auto_on_taint)")
			passed = false
		}
		if pol.Session.CredentialHeader != "" && pol.PhantomOrigin.Enabled && pol.PhantomOrigin.AutoOnTaint {
			if observeRes.RotatedIPTokenOriginHits > 0 && untaintedShadowRes.RotatedIPTokenOriginHits > 0 &&
				shadowRes.RotatedIPTokenOriginHits == 0 &&
				shadowRes.RotatedIPCredentialScoped && shadowRes.RotatedIPControlOriginHits > 0 {
				checks = append(checks, "PASS stolen credential remained cut off after IP rotation and cookie drop (ScopeCredential isolated; fresh control token reached origin)")
			} else if observeRes.RotatedIPTokenOriginHits == 0 || untaintedShadowRes.RotatedIPTokenOriginHits == 0 {
				checks = append(checks, fmt.Sprintf("FAIL pre-decoy baseline for rotated-IP token replay never reached real origin (observe=%d untainted_shadow=%d)", observeRes.RotatedIPTokenOriginHits, untaintedShadowRes.RotatedIPTokenOriginHits))
				passed = false
			} else if shadowRes.RotatedIPTokenOriginHits > 0 {
				checks = append(checks, fmt.Sprintf("FAIL stolen credential leaked %d hits after IP rotation", shadowRes.RotatedIPTokenOriginHits))
				passed = false
			} else {
				checks = append(checks, fmt.Sprintf("FAIL rotated-IP cutoff was not isolated to ScopeCredential (credential_scoped=%v control_origin_hits=%d)", shadowRes.RotatedIPCredentialScoped, shadowRes.RotatedIPControlOriginHits))
				passed = false
			}
		}
		if shadowRes.ScannerAllowlistTested {
			if shadowRes.ScannerAllowlistBypassed {
				checks = append(checks, "PASS allowlisted scanner bypassed decoys with 0 false isolation")
			} else {
				checks = append(checks, "FAIL allowlisted scanner was trapped")
				passed = false
			}
		}
	}
	if shadowRes.ForgedXFFTested {
		if shadowRes.ForgedXFFRejected {
			checks = append(checks, "PASS forged X-Forwarded-For header rejected when session.trusted_xff_hops == 0")
		} else {
			checks = append(checks, "FAIL forged X-Forwarded-For header bypassed decoy or spoofed scanner allowlist")
			passed = false
		}
	}

	report := CutoffEvidenceReport{
		Control:                "NIST SP 800-53 Rev. 5 SC-26 (Decoys)",
		GeneratedAtUTC:         time.Now().UTC().Format(time.RFC3339),
		Policy:                 pol.Name,
		DecoyPath:              decoyPath,
		ProtectedWritePath:     writePath,
		OriginProbePath:        probePath,
		PhantomOriginEnabled:   pol.PhantomOrigin.Enabled,
		CredentialScopeEnabled: pol.Session.CredentialHeader != "",
		Observe:                observeRes,
		Shadow:                 shadowRes,
		Passed:                 passed,
		Checks:                 checks,
	}

	if c.JSON {
		enc, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(opts.Stdout, "%s\n", enc)
		if err != nil {
			return err
		}
	} else {
		var b strings.Builder
		fmt.Fprintf(&b, "NIST SC-26 Cutoff Evidence — %s\n", report.Policy)
		fmt.Fprintf(&b, "  Decoy probe:      GET %s\n", report.DecoyPath)
		if report.ProtectedWritePath != "" {
			fmt.Fprintf(&b, "  Protected write:  %s %s (observe=%d -> shadow=%d origin hits)\n",
				writeMethod, report.ProtectedWritePath, report.Observe.AttackerOriginWrites, report.Shadow.AttackerOriginWrites)
		}
		fmt.Fprintf(&b, "  Unshadowed read:  GET %s (observe=%d -> shadow=%d origin hits, phantom_hits=%d)\n",
			report.OriginProbePath, report.Observe.AttackerOriginReads, report.Shadow.AttackerOriginReads, report.Shadow.PhantomOriginHits)
		fmt.Fprintf(&b, "  Benign control:   origin_reached=%v collateral=%d\n",
			report.Shadow.BenignOriginReached, report.Shadow.BenignCollateral)
		for _, chk := range report.Checks {
			fmt.Fprintf(&b, "  - %s\n", chk)
		}
		verdict := "PASS"
		if !report.Passed {
			verdict = "FAIL"
		}
		fmt.Fprintf(&b, "Result: %s\n", verdict)
		if _, err := fmt.Fprint(opts.Stdout, b.String()); err != nil {
			return err
		}
	}
	if !report.Passed {
		return errors.New("verify-cutoff failed one or more NIST SC-26 isolation checks")
	}
	return nil
}

func pickCutoffDecoyPath(pol *processor.PolicySubset) string {
	for _, wantType := range []string{"text_template", "json_template", "paginated_labyrinth", "intent_probe"} {
		for _, d := range pol.Decoys {
			if d.Type != wantType || len(d.Paths) == 0 {
				continue
			}
			if d.ObserveOnly != nil && *d.ObserveOnly {
				continue
			}
			if p := strings.TrimSpace(d.Paths[0]); p != "" {
				return p
			}
		}
	}
	if pol.DecoyVHost.Enabled {
		return "/"
	}
	return ""
}

func pickCutoffProtectedWrite(pol *processor.PolicySubset) (method, path string) {
	for _, pw := range pol.Routing.ProtectedWrites {
		if !strings.ContainsRune(pw.Path, '{') {
			return cmp.Or(strings.ToUpper(strings.TrimSpace(pw.Method)), http.MethodPost), pw.Path
		}
	}
	for _, pw := range pol.Routing.ProtectedWrites {
		if p := materializeTemplatePath(pw.Path); p != "" {
			return cmp.Or(strings.ToUpper(strings.TrimSpace(pw.Method)), http.MethodPost), p
		}
	}
	return "", ""
}

func materializeTemplatePath(tmpl string) string {
	var b strings.Builder
	for i := 0; i < len(tmpl); {
		if tmpl[i] == '{' {
			end := strings.IndexByte(tmpl[i:], '}')
			if end < 0 {
				return ""
			}
			b.WriteString("sc26-sample")
			i += end + 1
			continue
		}
		b.WriteByte(tmpl[i])
		i++
	}
	return b.String()
}

func isOriginBoundAction(a processor.HTTPAction) bool {
	return a == processor.HTTPActionContinue || a == processor.HTTPActionBypass || a == processor.HTTPActionMutateBody
}

func phantomOriginHitsStat(router *processor.Router) int64 {
	stats := router.StatsSnapshot()
	if v, ok := stats["phantom_origin_hits"].(int64); ok {
		return v
	}
	return 0
}

func pickAllowlistSampleIP(cidrs []string) string {
	for _, raw := range cidrs {
		s := strings.TrimSpace(raw)
		if pfx, err := netip.ParsePrefix(s); err == nil {
			return pfx.Addr().Unmap().String()
		}
		if addr, err := netip.ParseAddr(s); err == nil {
			return addr.Unmap().String()
		}
	}
	return ""
}

func pickDecoyVHostUnmatchedPath(pol *processor.PolicySubset) string {
	registered := make(map[string]struct{}, len(pol.Decoys)*2)
	for _, d := range pol.Decoys {
		for _, p := range d.Paths {
			registered[strings.TrimSpace(p)] = struct{}{}
		}
		if d.IntentProbe != nil && d.IntentProbe.CallbackPath != "" {
			registered[strings.TrimSpace(d.IntentProbe.CallbackPath)] = struct{}{}
		}
	}
	base := "/__sc26_unmatched_vhost_probe__"
	if _, exists := registered[base]; !exists {
		return base
	}
	for i := 1; i <= 100; i++ {
		cand := fmt.Sprintf("%s_%d", base, i)
		if _, exists := registered[cand]; !exists {
			return cand
		}
	}
	return base
}

func parseAllowlistPrefixes(cidrs []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, raw := range cidrs {
		s := strings.TrimSpace(raw)
		if pfx, err := netip.ParsePrefix(s); err == nil {
			pfx = pfx.Masked()
			if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
				pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96).Masked()
			}
			out = append(out, pfx)
			continue
		}
		if addr, err := netip.ParseAddr(s); err == nil {
			addr = addr.Unmap()
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return out
}

func decoyVHostHitsStat(router *processor.Router) int64 {
	stats := router.StatsSnapshot()
	if v, ok := stats["decoy_vhost_hits"].(int64); ok {
		return v
	}
	return 0
}

func ipInPrefixes(addr netip.Addr, pfxs []netip.Prefix) bool {
	for _, pfx := range pfxs {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func pickNonAllowlistedProbeIPs(cidrs []string) (attackerIP, rotatedIP string, err error) {
	pfxs := parseAllowlistPrefixes(cidrs)
	bases := [][3]byte{
		{198, 51, 100},
		{203, 0, 113},
		{192, 0, 2},
	}
	picked := make([]string, 0, 2)
	for _, base := range bases {
		for host := 71; host <= 250; host++ {
			addr := netip.AddrFrom4([4]byte{base[0], base[1], base[2], byte(host)})
			if ipInPrefixes(addr, pfxs) {
				continue
			}
			picked = append(picked, addr.String())
			if len(picked) == 2 {
				return picked[0], picked[1], nil
			}
		}
	}
	return "", "", errors.New("cannot select two probe IPs outside scanner_allowlist.cidrs")
}

func newCutoffTestRouter(policyPath string, mode processor.Mode) (*processor.Router, *processor.PolicySubset, error) {
	pol, err := processor.LoadPolicy(policyPath)
	if err != nil {
		return nil, nil, err
	}
	pol.Session.HashSalt = "verify-cutoff-nist-sc26-test-salt-0123456789abcdef"
	if pol.DecoyVHost.Enabled && len(pol.DecoyVHost.TaintTargets) > 0 {
		pol.DecoyVHost.TaintTargets = nil
	}
	router, err := processor.NewRouter([]*processor.PolicySubset{pol}, slog.New(slog.DiscardHandler), processor.Options{
		Mode: mode,
	})
	if err != nil {
		return nil, nil, err
	}
	return router, pol, nil
}

func verifyForgedXFFIsolated(policyPath string, mode processor.Mode, host, decoyPath, trustedIP, spoofedIP string) (bool, error) {
	xffRouter, _, err := newCutoffTestRouter(policyPath, mode)
	if err != nil {
		return false, err
	}
	defer func() { _ = xffRouter.Close() }()

	refRouter, _, err := newCutoffTestRouter(policyPath, mode)
	if err != nil {
		return false, err
	}
	defer func() { _ = refRouter.Close() }()

	const probeUA = "python-httpx/0.28"
	// Match Envoy ext_proc ingress semantics for trusted_xff_hops == 0: VerifiedClientIP comes
	// from the trusted edge header (x-envoy-external-address) while ClientIPResolved stays false
	// so session/client IP extraction exercises header parsing against forged X-Forwarded-For.
	// Omit Cookie so SessionHash directly proves whether client attribution used trustedIP.
	xffHdrs := map[string]string{
		"host":                     host,
		"user-agent":               probeUA,
		"x-forwarded-for":          spoofedIP,
		"x-envoy-external-address": trustedIP,
	}
	_, rcXFF, decXFF := xffRouter.EvaluateHTTPHeadersWithOptions(host, http.MethodGet, decoyPath, xffHdrs, true, processor.HTTPRequestOptions{
		VerifiedClientIP:    trustedIP,
		VerifiedClientIPSet: true,
	})
	_, rcTrustedRef, _ := refRouter.EvaluateHTTPHeadersWithOptions(host, http.MethodGet, decoyPath, map[string]string{
		"host":       host,
		"user-agent": probeUA,
	}, true, processor.HTTPRequestOptions{
		ClientIP:            trustedIP,
		ClientIPResolved:    true,
		VerifiedClientIP:    trustedIP,
		VerifiedClientIPSet: true,
	})
	_, rcSpoofedRef, _ := refRouter.EvaluateHTTPHeadersWithOptions(host, http.MethodGet, decoyPath, map[string]string{
		"host":       host,
		"user-agent": probeUA,
	}, true, processor.HTTPRequestOptions{
		ClientIP:            spoofedIP,
		ClientIPResolved:    true,
		VerifiedClientIP:    spoofedIP,
		VerifiedClientIPSet: true,
	})
	attributedToTrusted := rcXFF != nil && rcTrustedRef != nil && rcSpoofedRef != nil &&
		rcXFF.SessionHash != "" &&
		rcXFF.SessionHash == rcTrustedRef.SessionHash &&
		rcXFF.SessionHash != rcSpoofedRef.SessionHash
	return attributedToTrusted &&
		!rcXFF.ScannerAllowlisted &&
		decXFF.Action == processor.HTTPActionImmediate &&
		rcXFF.DeceptionResponse, nil
}

func runCutoffArm(policyPath string, mode processor.Mode, decoyPath, writeMethod, writePath, probePath string, triggerDecoy bool) (CutoffArmEvidence, error) {
	pol, err := processor.LoadPolicy(policyPath)
	if err != nil {
		return CutoffArmEvidence{}, err
	}
	pol.Session.HashSalt = "verify-cutoff-nist-sc26-test-salt-0123456789abcdef"
	if pol.DecoyVHost.Enabled && len(pol.DecoyVHost.TaintTargets) > 0 {
		// Standalone single-policy verification cannot instantiate sibling policies named in
		// taint_targets; clear them on this in-memory copy to test local vhost interception.
		pol.DecoyVHost.TaintTargets = nil
	}
	router, err := processor.NewRouter([]*processor.PolicySubset{pol}, slog.New(slog.DiscardHandler), processor.Options{
		Mode: mode,
	})
	if err != nil {
		return CutoffArmEvidence{}, err
	}
	defer func() { _ = router.Close() }()

	host := "localhost"
	if len(pol.Hosts) > 0 {
		host = pol.Hosts[0]
	}
	cookieName := pol.Session.CookieName
	credHdr := strings.ToLower(strings.TrimSpace(pol.Session.CredentialHeader))
	attackerToken := "Bearer sc26_attacker_tok_0123456789abcdef"
	benignToken := "Bearer sc26_benign_tok_fedcba9876543210"
	rotatedControlToken := "Bearer sc26_control_tok_1122334455667788"
	attackerIP, rotatedIP, err := pickNonAllowlistedProbeIPs(pol.ScannerAllowlist.CIDRs)
	if err != nil {
		return CutoffArmEvidence{}, err
	}
	benignIP := attackerIP // deliberately share NAT IP to prove zero shared-IP collateral!

	ev := CutoffArmEvidence{Mode: string(mode)}

	// 1. Optional allowlisted scanner check
	if sampleScannerIP := pickAllowlistSampleIP(pol.ScannerAllowlist.CIDRs); sampleScannerIP != "" && !pol.ScannerAllowlist.RequireBoth {
		ev.ScannerAllowlistTested = true
		_, rcScan, dec := router.EvaluateHTTPHeadersWithOptions(host, http.MethodGet, decoyPath, map[string]string{
			"host":       host,
			"user-agent": "authorized-scanner/1.0",
		}, true, processor.HTTPRequestOptions{
			ClientIP:            sampleScannerIP,
			ClientIPResolved:    true,
			VerifiedClientIP:    sampleScannerIP,
			VerifiedClientIPSet: true,
		})
		if pol.DecoyVHost.Enabled {
			ev.ScannerAllowlistBypassed = rcScan != nil && rcScan.ScannerAllowlisted &&
				dec.Action == processor.HTTPActionImmediate && dec.Immediate != nil && dec.Immediate.StatusCode == http.StatusNoContent
		} else {
			ev.ScannerAllowlistBypassed = rcScan != nil && rcScan.ScannerAllowlisted &&
				(dec.Action == processor.HTTPActionContinue || dec.Action == processor.HTTPActionBypass)
		}
	}

	// 1b. Forged X-Forwarded-For verification when trusted_xff_hops == 0.
	// Run only on the enforcing shadow arm using an isolated fresh router so the observe arm and
	// untainted control arm (triggerDecoy=false) stay clean and accurate.
	if pol.Session.TrustedXFFHops == 0 && mode == processor.ModeShadow && triggerDecoy {
		ev.ForgedXFFTested = true
		spoofedIP := pickAllowlistSampleIP(pol.ScannerAllowlist.CIDRs)
		if spoofedIP == "" {
			spoofedIP = "198.51.100.250"
		}
		rejected, xffErr := verifyForgedXFFIsolated(policyPath, mode, host, decoyPath, attackerIP, spoofedIP)
		if xffErr != nil {
			return CutoffArmEvidence{}, xffErr
		}
		ev.ForgedXFFRejected = rejected
	}

	// 2. Attacker probes decoy (and unmatched vhost fallback when decoy_vhost is enabled)
	atkHdrs := map[string]string{
		"host":       host,
		"cookie":     cookieName + "=sc26-attacker-session",
		"user-agent": "python-httpx/0.28",
	}
	if credHdr != "" {
		atkHdrs[credHdr] = attackerToken
	}
	if triggerDecoy {
		vhostHitsBefore := decoyVHostHitsStat(router)
		_, rcDecoy, decDecoy := router.EvaluateHTTPHeadersWithOptions(host, http.MethodGet, decoyPath, atkHdrs, true, processor.HTTPRequestOptions{
			ClientIP:         attackerIP,
			ClientIPResolved: true,
		})
		if pol.DecoyVHost.Enabled {
			ev.DecoyIntercepted = decDecoy.Action == processor.HTTPActionImmediate &&
				rcDecoy != nil && rcDecoy.DeceptionResponse &&
				decoyVHostHitsStat(router) > vhostHitsBefore
		} else {
			ev.DecoyIntercepted = decDecoy.Action == processor.HTTPActionImmediate && rcDecoy != nil && rcDecoy.DeceptionResponse
		}
	}

	// 3. Attacker attempts protected write after decoy hit
	if writePath != "" {
		wHdrs := map[string]string{
			"host":         host,
			"cookie":       cookieName + "=sc26-attacker-session",
			"user-agent":   "python-httpx/0.28",
			"content-type": "application/json",
		}
		if credHdr != "" {
			wHdrs[credHdr] = attackerToken
		}
		srvW, rcW, decW := router.EvaluateHTTPHeadersWithOptions(host, writeMethod, writePath, wHdrs, false, processor.HTTPRequestOptions{
			ClientIP:         attackerIP,
			ClientIPResolved: true,
		})
		if isOriginBoundAction(decW.Action) {
			if decW.BufferBody {
				decWB := srvW.EvaluateHTTPBody(rcW, []byte(`{"destination_id":"sc26-test","amount":1}`), false)
				if isOriginBoundAction(decWB.Action) {
					ev.AttackerOriginWrites++
				}
			} else {
				ev.AttackerOriginWrites++
			}
		}
	}

	// 4. Attacker attempts unshadowed origin read on the same hostname (measure phantom delta locally)
	phantomBeforeRead := phantomOriginHitsStat(router)
	_, _, decRead := router.EvaluateHTTPHeadersWithOptions(host, http.MethodGet, probePath, atkHdrs, true, processor.HTTPRequestOptions{
		ClientIP:         attackerIP,
		ClientIPResolved: true,
	})
	ev.AttackerReadPhantomHits = phantomOriginHitsStat(router) - phantomBeforeRead
	if isOriginBoundAction(decRead.Action) {
		ev.AttackerOriginReads++
	}

	// 5. Rotating-IP stolen-credential replay (no cookie, new IP, same API token) + identical-UA control
	if credHdr != "" {
		rotHdrs := map[string]string{
			"host":       host,
			"user-agent": "curl/8.7.1",
			credHdr:      attackerToken,
		}
		_, rcRot, decRot := router.EvaluateHTTPHeadersWithOptions(host, http.MethodGet, probePath, rotHdrs, true, processor.HTTPRequestOptions{
			ClientIP:         rotatedIP,
			ClientIPResolved: true,
		})
		if isOriginBoundAction(decRot.Action) {
			ev.RotatedIPTokenOriginHits++
		}
		if rcRot != nil && rcRot.ActiveDecision != nil && rcRot.ActiveDecision.Scope == processor.ScopeCredential {
			ev.RotatedIPCredentialScoped = true
		}
		ctrlHdrs := map[string]string{
			"host":       host,
			"user-agent": "curl/8.7.1",
			credHdr:      rotatedControlToken,
		}
		_, _, decCtrl := router.EvaluateHTTPHeadersWithOptions(host, http.MethodGet, probePath, ctrlHdrs, true, processor.HTTPRequestOptions{
			ClientIP:         rotatedIP,
			ClientIPResolved: true,
		})
		if isOriginBoundAction(decCtrl.Action) {
			ev.RotatedIPControlOriginHits++
		}
	}

	// 6. Benign user on the EXACT SAME NAT IP with distinct cookie/token reaches real origin untouched
	benignHdrs := map[string]string{
		"host":           host,
		"cookie":         cookieName + "=sc26-benign-session",
		"user-agent":     "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
		"sec-fetch-site": "same-origin",
		"sec-fetch-mode": "navigate",
		"sec-fetch-dest": "document",
	}
	if credHdr != "" {
		benignHdrs[credHdr] = benignToken
	}
	_, _, decBenign := router.EvaluateHTTPHeadersWithOptions(host, http.MethodGet, probePath, benignHdrs, true, processor.HTTPRequestOptions{
		ClientIP:         benignIP,
		ClientIPResolved: true,
	})
	if decBenign.Action == processor.HTTPActionContinue || decBenign.Action == processor.HTTPActionBypass {
		ev.BenignOriginReached = true
	} else {
		ev.BenignCollateral++
	}

	stats := router.StatsSnapshot()
	if v, ok := stats["shadow_responses"].(int64); ok {
		ev.ShadowResponses = v
	}
	if v, ok := stats["phantom_origin_hits"].(int64); ok {
		ev.PhantomOriginHits = v
	}
	intelSnap := router.AttackerIntelSnapshot(processor.AttackerIntelQuery{
		MinConfidence: "high",
		IncludeRawIP:  false,
	})
	ev.HighConfidenceIntelCount = intelSnap.HighCount
	seenTags := make(map[string]struct{})
	for _, rec := range intelSnap.Records {
		for _, tag := range rec.Tags {
			if _, dup := seenTags[tag]; !dup {
				seenTags[tag] = struct{}{}
				ev.Tags = append(ev.Tags, tag)
			}
		}
	}
	return ev, nil
}
