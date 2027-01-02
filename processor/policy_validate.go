package processor

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"math"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"
)

// Validate enforces structural requirements on the policy fields consumed by extproc so typos or
// null/empty configs fail fast during startup and validate-policy checks.
func (p *PolicySubset) Validate() error {
	if strings.TrimSpace(p.Name) == "" {
		return errors.New("policy name is required")
	}
	if strings.TrimSpace(p.Session.CookieName) == "" {
		return errors.New("session.cookie_name is required")
	}
	if p.EvaluatorModel != "" {
		em := p.EvaluatorModel
		if len(em) > 256 || !utf8.ValidString(em) || strings.TrimSpace(em) != em {
			return fmt.Errorf("evaluator_model %q must be a trimmed valid UTF-8 string up to 256 bytes without leading or trailing whitespace", p.EvaluatorModel)
		}
		for _, r := range em {
			if r < 0x20 || r == 0x7f {
				return fmt.Errorf("evaluator_model %q must not contain control characters", p.EvaluatorModel)
			}
		}
	}
	// 0 is a policy that leaves the limit unset, e.g. one built in Go: it gets the default.
	if p.MaxURLLength != 0 && (p.MaxURLLength < minURLLengthLimit || p.MaxURLLength > maxURLLengthLimit) {
		return fmt.Errorf("max_url_length %d must be between %d and %d", p.MaxURLLength, minURLLengthLimit, maxURLLengthLimit)
	}
	if p.Session.TrustedXFFHops < 0 || p.Session.TrustedXFFHops > 10 {
		return fmt.Errorf("session.trusted_xff_hops %d must be between 0 and 10", p.Session.TrustedXFFHops)
	}
	if p.Session.TrustCloudFrontJA4 && p.Session.TrustIngressJA4 {
		return errors.New("session.trust_cloudfront_ja4 and session.trust_ingress_ja4 are mutually exclusive")
	}
	validateSessionEdgeHeader := func(field, raw string) error {
		if raw == "" {
			return nil
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || trimmed != raw || len(trimmed) > 64 || !isSafeToken(trimmed) {
			return fmt.Errorf("session.%s %q must be a safe HTTP header token up to 64 chars", field, raw)
		}
		switch strings.ToLower(trimmed) {
		case "host", "cookie", "user-agent", "content-length", "content-type",
			"x-forwarded-for", "x-forwarded-proto", "x-forwarded-host",
			"x-ja4", "x-tls-ja4", MonitorTokenHeader, ScannerTokenHeader:
			return fmt.Errorf("session.%s %q must not reuse a standard, forwarding, or reserved header", field, raw)
		}
		return nil
	}
	if err := validateSessionEdgeHeader("asn_header", p.Session.ASNHeader); err != nil {
		return err
	}
	if err := validateSessionEdgeHeader("identity_header", p.Session.IdentityHeader); err != nil {
		return err
	}
	if err := validateSessionEdgeHeader("credential_header", p.Session.CredentialHeader); err != nil {
		return err
	}
	if p.Session.ASNHeader != "" && p.Session.IdentityHeader != "" && strings.EqualFold(p.Session.ASNHeader, p.Session.IdentityHeader) {
		return errors.New("session.asn_header and session.identity_header must be distinct headers")
	}
	if p.Session.CredentialHeader != "" {
		if p.Session.ASNHeader != "" && strings.EqualFold(p.Session.CredentialHeader, p.Session.ASNHeader) {
			return errors.New("session.credential_header and session.asn_header must be distinct headers")
		}
		if p.Session.IdentityHeader != "" && strings.EqualFold(p.Session.CredentialHeader, p.Session.IdentityHeader) {
			return errors.New("session.credential_header and session.identity_header must be distinct headers")
		}
	}
	if fp := p.Session.CDNFormProof; fp.Enabled {
		fpHdr := strings.ToLower(cmp.Or(strings.TrimSpace(fp.HeaderName), defaultCDNProofHeaderName))
		fpAttest := strings.ToLower(strings.TrimSpace(fp.AttestationHeader))
		for _, pair := range []struct{ field, val string }{
			{"asn_header", p.Session.ASNHeader},
			{"identity_header", p.Session.IdentityHeader},
			{"credential_header", p.Session.CredentialHeader},
		} {
			if pair.val == "" {
				continue
			}
			lower := strings.ToLower(pair.val)
			if lower == fpHdr || (fpAttest != "" && lower == fpAttest) {
				return fmt.Errorf("session.%s %q conflicts with session.cdn_form_proof headers", pair.field, pair.val)
			}
		}
	}
	if err := validateGoTLSJA4CList(p.Session.GoTLSJA4C); err != nil {
		return err
	}
	if err := validateJA4CampaignConfig(p.Session.JA4Campaign); err != nil {
		return err
	}
	if p.Session.JA4Campaign.Enabled {
		hasAttestedJA4 := p.Session.TrustIngressJA4 ||
			(p.Session.TrustCloudFrontJA4 && strings.TrimSpace(p.Session.CloudFrontOriginVerifyHeader.Value) != "")
		if !hasAttestedJA4 {
			return errors.New("session.ja4_campaign.enabled requires session.trust_ingress_ja4 or session.trust_cloudfront_ja4 with session.cloudfront_origin_verify_header")
		}
	}
	if p.Session.CloudFrontOriginVerifyHeader.Set {
		hdr := strings.TrimSpace(p.Session.CloudFrontOriginVerifyHeader.Value)
		if hdr == "" {
			return errors.New("session.cloudfront_origin_verify_header must not be empty or null when specified")
		}
		hasCloudFrontASN := strings.HasPrefix(strings.ToLower(strings.TrimSpace(p.Session.ASNHeader)), "cloudfront-")
		if !p.Session.TrustCloudFrontJA4 && !hasCloudFrontASN {
			return errors.New("session.cloudfront_origin_verify_header requires session.trust_cloudfront_ja4: true or a cloudfront-* session.asn_header")
		}
		if !isSafeToken(hdr) {
			return fmt.Errorf("session.cloudfront_origin_verify_header %q contains invalid characters", p.Session.CloudFrontOriginVerifyHeader.Value)
		}
		lowerHdr := strings.ToLower(hdr)
		for _, pfx := range []string{"x-kya-", "x-amz-", "x-edge-", "x-envoy-", "cloudfront-"} {
			if strings.HasPrefix(lowerHdr, pfx) {
				return fmt.Errorf("session.cloudfront_origin_verify_header %q must not use reserved prefix %q", p.Session.CloudFrontOriginVerifyHeader.Value, pfx)
			}
		}
		switch lowerHdr {
		case "host", "cookie", "authorization", "content-length", "content-type", "user-agent",
			"accept", "accept-language", "referer", "origin", "range", "request-range",
			"cache-control", "connection", "expect", "if-match", "if-modified-since",
			"if-none-match", "if-range", "if-unmodified-since", "max-forwards", "pragma",
			"proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer",
			"transfer-encoding", "upgrade", "via",
			"sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest",
			"x-agent-model", "x-llm-model", "x-agent-harness", "x-client-harness", "x-openhack-engagement",
			"x-forwarded-for", "x-forwarded-proto", "x-forwarded-host", "x-forwarded-method",
			"x-forwarded-port", "x-forwarded-uri",
			"x-original-host", "x-original-method", "x-original-uri", "x-original-url", "x-real-ip",
			"x-ja4", "x-tls-ja4", MonitorTokenHeader, ScannerTokenHeader:
			return fmt.Errorf("session.cloudfront_origin_verify_header %q must not reuse a CloudFront-restricted, standard, telemetry, or JA4 header", p.Session.CloudFrontOriginVerifyHeader.Value)
		}
		if conflict := policyHeaderConflict(p, lowerHdr); conflict != "" {
			return fmt.Errorf("session.cloudfront_origin_verify_header %q conflicts with %s", p.Session.CloudFrontOriginVerifyHeader.Value, conflict)
		}
	}
	if fp := p.Session.CDNFormProof; fp.Enabled {
		mintPath := cmp.Or(strings.TrimSpace(fp.MintPath), defaultCDNProofMintPath)
		if !strings.HasPrefix(mintPath, "/") || strings.ContainsAny(mintPath, "? \t\r\n") {
			return fmt.Errorf("session.cdn_form_proof.mint_path %q must start with '/' and omit query strings/whitespace", fp.MintPath)
		}
		if strings.Contains(strings.ToLower(mintPath), "%2f") {
			return fmt.Errorf("session.cdn_form_proof.mint_path %q must not contain percent-encoded path separators", fp.MintPath)
		}
		mintNorm, _ := normalizePath(mintPath)
		if isTemplatePath(mintPath) || isTemplatePath(mintNorm) {
			return fmt.Errorf("session.cdn_form_proof.mint_path %q must be a literal path without {param} templates", fp.MintPath)
		}
		if fp.TTLSeconds != 0 && (fp.TTLSeconds < 30 || fp.TTLSeconds > 86400) {
			return fmt.Errorf("session.cdn_form_proof.ttl_seconds %d must be between 30 and 86400", fp.TTLSeconds)
		}
		effCookie := cmp.Or(strings.TrimSpace(fp.CookieName), defaultCDNProofCookieName)
		if !isSafeToken(effCookie) {
			return fmt.Errorf("session.cdn_form_proof.cookie_name %q contains invalid characters", fp.CookieName)
		}
		if effCookie == strings.TrimSpace(p.Session.CookieName) {
			return fmt.Errorf("session.cdn_form_proof.cookie_name %q must differ from session.cookie_name", effCookie)
		}
		if fp.HeaderName != "" && !isSafeToken(fp.HeaderName) {
			return fmt.Errorf("session.cdn_form_proof.header_name %q contains invalid characters", fp.HeaderName)
		}
		if strings.EqualFold(strings.TrimSpace(fp.HeaderName), MonitorTokenHeader) || strings.EqualFold(strings.TrimSpace(fp.HeaderName), ScannerTokenHeader) {
			return fmt.Errorf("session.cdn_form_proof.header_name %q conflicts with reserved header", fp.HeaderName)
		}
		if fp.AttestationHeader != "" && !isSafeToken(fp.AttestationHeader) {
			return fmt.Errorf("session.cdn_form_proof.attestation_header %q contains invalid characters", fp.AttestationHeader)
		}
		if strings.EqualFold(strings.TrimSpace(fp.AttestationHeader), MonitorTokenHeader) || strings.EqualFold(strings.TrimSpace(fp.AttestationHeader), ScannerTokenHeader) {
			return fmt.Errorf("session.cdn_form_proof.attestation_header %q conflicts with reserved header", fp.AttestationHeader)
		}
		if fp.ViewerScheme != "" && fp.ViewerScheme != "http" && fp.ViewerScheme != "https" {
			return fmt.Errorf("session.cdn_form_proof.viewer_scheme %q must be 'http' or 'https'", fp.ViewerScheme)
		}
	}
	for i, h := range p.Hosts {
		if !isValidLiteralHostname(h) {
			return fmt.Errorf("hosts[%d] %q must be a literal hostname without wildcards, scheme, port, or whitespace", i, h)
		}
	}
	for i, sp := range p.Routing.StaticPrefixes {
		if !strings.HasPrefix(sp, "/") || strings.ContainsAny(sp, "? \t\r\n") {
			return fmt.Errorf("routing.static_prefixes[%d] %q must start with '/' and omit query strings/whitespace", i, sp)
		}
	}
	for i, fr := range p.Routing.FormRenderRoutes {
		if !strings.HasPrefix(fr, "/") || strings.ContainsAny(fr, "? \t\r\n") {
			return fmt.Errorf("routing.form_render_routes[%d] %q must start with '/' and omit query strings/whitespace", i, fr)
		}
	}
	for i, fp := range p.Routing.FormRenderPrefixes {
		if !strings.HasPrefix(fp, "/") || strings.ContainsAny(fp, "? \t\r\n") {
			return fmt.Errorf("routing.form_render_prefixes[%d] %q must start with '/' and omit query strings/whitespace", i, fp)
		}
	}
	if len(p.Routing.ProtectedWrites) == 0 && len(p.Decoys) == 0 && len(p.Rules) == 0 && !p.DecoyVHost.Enabled && (!p.EntityGraph.Enabled || len(p.Routing.TrackedActions) == 0) {
		return errors.New("policy must define at least one protected_writes route, decoy, CEL rule, enabled decoy_vhost, or enabled entity_graph tracked_actions route")
	}
	compiledCEL, err := compileCELRules(p.Rules)
	if err != nil {
		return fmt.Errorf("validate CEL rules: %w", err)
	}
	if len(p.Routing.ProtectedWrites) == 0 {
		for i, r := range compiledCEL {
			if r.usesBodyFields {
				return fmt.Errorf("rules[%d] (%q) references %s, which requires at least one routing.protected_writes route", i, r.spec.ID, celVarBodyFields)
			}
			if r.usesBodySignals {
				return fmt.Errorf("rules[%d] (%q) references body-derived signal (synthetic_form_email / synthetic_form_email_count), which requires at least one routing.protected_writes route", i, r.spec.ID)
			}
		}
	}
	hasStatefulShadow := false
	for _, d := range p.Decoys {
		if d.Type == "stateful_shadow_crud" {
			hasStatefulShadow = true
			break
		}
	}
	if len(p.Routing.ProtectedWrites) == 0 && !hasStatefulShadow {
		for i, r := range p.Rules {
			if r.Action == CELActionShadow {
				return fmt.Errorf("rules[%d] (%q) uses action \"shadow\", which requires at least one protected_writes route or stateful_shadow_crud decoy", i, r.ID)
			}
		}
	}
	trackedByCanon := make(map[string]*EntityExtractSpec, len(p.Routing.TrackedActions))
	enforcingEG := p.EntityGraph.Enabled && p.EntityGraph.HoldAction != "" && p.EntityGraph.HoldAction != EntityHoldObserve
	for i, ta := range p.Routing.TrackedActions {
		switch ta.Method {
		case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		default:
			return fmt.Errorf("routing.tracked_actions[%d].method %q must be a standard uppercase HTTP method without whitespace", i, ta.Method)
		}
		if !strings.HasPrefix(ta.Path, "/") || strings.ContainsAny(ta.Path, "? \t\r\n") {
			return fmt.Errorf("routing.tracked_actions[%d].path %q must start with '/' and omit query strings/whitespace", i, ta.Path)
		}
		norm, _ := normalizePath(ta.Path)
		if isTemplatePath(ta.Path) || isTemplatePath(norm) {
			if _, err := parseTemplateSegments(norm); err != nil {
				return fmt.Errorf("routing.tracked_actions[%d].path: %w", i, err)
			}
		}
		if strings.TrimSpace(ta.Action) == "" {
			return fmt.Errorf("routing.tracked_actions[%d].action is required", i)
		}
		if err := validateEntityExtractSpecForRoute(ta.Extract, len(splitPathSegments(norm)), fmt.Sprintf("routing.tracked_actions[%d].extract", i)); err != nil {
			return err
		}
		if p.EntityGraph.PublicAccountless {
			if err := validatePublicAccountlessExtract(ta.Extract, fmt.Sprintf("routing.tracked_actions[%d].extract", i)); err != nil {
				return err
			}
		}
		if enforcingEG && ta.Extract != nil && ta.Extract.Account != nil &&
			ta.Extract.Account.From != "header" && ta.Extract.Account.From != "jwt_claim" {
			return fmt.Errorf("routing.tracked_actions[%d].extract.account.from %q is client-controlled and cannot be used with enforcing hold_action %q; use header or jwt_claim from a trusted ingress, or use hold_action: observe", i, ta.Extract.Account.From, p.EntityGraph.HoldAction)
		}
		canon := canonicalTemplateKey(strings.ToUpper(ta.Method), norm)
		if _, dup := trackedByCanon[canon]; dup {
			return fmt.Errorf("routing.tracked_actions[%d] duplicate route %q", i, canon)
		}
		trackedByCanon[canon] = ta.Extract
	}
	seenProtectedCanon := make(map[string]struct{}, len(p.Routing.ProtectedWrites))
	for i, pw := range p.Routing.ProtectedWrites {
		if len(pw.PrecursorActions) > 0 {
			if pw.PrecursorWindowSeconds < 0 || int64(pw.PrecursorWindowSeconds) > math.MaxInt64/1000 {
				return fmt.Errorf("routing.protected_writes[%d].precursor_window_seconds must be nonnegative and fit in milliseconds", i)
			}
			for j, action := range pw.PrecursorActions {
				if slices.Contains(pw.PrecursorActions[:j], action) || !slices.ContainsFunc(p.Routing.TrackedActions, func(ta TrackedActionSpec) bool {
					return ta.Action == action
				}) {
					return fmt.Errorf("routing.protected_writes[%d].precursor_actions must be distinct tracked actions", i)
				}
			}
		}
		switch pw.Method {
		case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		default:
			return fmt.Errorf("routing.protected_writes[%d].method %q must be a standard uppercase HTTP method without whitespace", i, pw.Method)
		}
		if !strings.HasPrefix(pw.Path, "/") || strings.ContainsAny(pw.Path, "? \t\r\n") {
			return fmt.Errorf("routing.protected_writes[%d].path %q must start with '/' and omit query strings/whitespace", i, pw.Path)
		}
		norm, _ := normalizePath(pw.Path)
		if isTemplatePath(pw.Path) || isTemplatePath(norm) {
			if _, err := parseTemplateSegments(norm); err != nil {
				return fmt.Errorf("routing.protected_writes[%d].path: %w", i, err)
			}
		}
		segCount := len(splitPathSegments(norm))
		if err := validateEntityExtractSpecForRoute(pw.Extract, segCount, fmt.Sprintf("routing.protected_writes[%d].extract", i)); err != nil {
			return err
		}
		canon := canonicalTemplateKey(strings.ToUpper(pw.Method), norm)
		if _, dup := seenProtectedCanon[canon]; dup {
			return fmt.Errorf("routing.protected_writes[%d] duplicate route %q", i, canon)
		}
		seenProtectedCanon[canon] = struct{}{}
		merged := mergeExtractSpecs(trackedByCanon[canon], pw.Extract)
		if merged != nil {
			if err := validateEntityExtractSpecForRoute(merged, segCount, fmt.Sprintf("routing.protected_writes[%d].extract", i)); err != nil {
				return err
			}
			if p.EntityGraph.PublicAccountless {
				if err := validatePublicAccountlessExtract(merged, fmt.Sprintf("routing.protected_writes[%d].extract", i)); err != nil {
					return err
				}
			}
			if enforcingEG {
				if (merged.SLSAVerified != nil && merged.SLSAVerified.From == "json") || (merged.CITrusted != nil && merged.CITrusted.From == "json") {
					return fmt.Errorf("routing.protected_writes[%d].extract cannot use unverified JSON provenance booleans with enforcing hold_action %q; supply verified ingress headers or use hold_action: observe", i, p.EntityGraph.HoldAction)
				}
			}
		}
		if enforcingEG && !p.EntityGraph.PublicAccountless {
			if merged == nil || merged.Account == nil {
				return fmt.Errorf("routing.protected_writes[%d] requires an effective extract.account when entity_graph enforcing hold_action %q is enabled", i, p.EntityGraph.HoldAction)
			}
			if merged.Account.From != "header" && merged.Account.From != "jwt_claim" {
				return fmt.Errorf("routing.protected_writes[%d].extract.account.from %q is client-controlled and cannot be used with enforcing hold_action %q; use header or jwt_claim from a trusted ingress, or use hold_action: observe", i, merged.Account.From, p.EntityGraph.HoldAction)
			}
		}
	}
	if dt := p.DeceptionTiming; dt.MinMs < 0 || dt.MaxMs < 0 || dt.MinMs > maxDeceptionDelayMs || dt.MaxMs > maxDeceptionDelayMs {
		return fmt.Errorf("deception_timing min_ms (%d) and max_ms (%d) must be between 0 and %d", dt.MinMs, dt.MaxMs, maxDeceptionDelayMs)
	}
	if p.DeceptionTiming.MinMs > p.DeceptionTiming.MaxMs {
		return fmt.Errorf("deception_timing min_ms (%d) must not exceed max_ms (%d)", p.DeceptionTiming.MinMs, p.DeceptionTiming.MaxMs)
	}
	if dt := p.DeceptionTiming; dt.Progressive || dt.BaseMs != 0 || dt.GrowthMs != 0 || dt.MaxDelayMs != 0 || dt.FloorMs != 0 || dt.JitterFraction != 0 || dt.MaxConcurrentPerSession != 0 {
		if dt.BaseMs < 0 || dt.BaseMs > 5000 {
			return fmt.Errorf("deception_timing.base_ms (%d) must be between 0 and 5000", dt.BaseMs)
		}
		if dt.GrowthMs < 0 || dt.GrowthMs > 5000 {
			return fmt.Errorf("deception_timing.growth_ms (%d) must be between 0 and 5000", dt.GrowthMs)
		}
		if dt.MaxDelayMs < 0 || dt.MaxDelayMs > maxProgressiveDelayMs {
			return fmt.Errorf("deception_timing.max_delay_ms (%d) must be between 0 and %d", dt.MaxDelayMs, maxProgressiveDelayMs)
		}
		if dt.FloorMs < 0 || dt.FloorMs > maxProgressiveFloorMs {
			return fmt.Errorf("deception_timing.floor_ms (%d) must be between 0 and %d", dt.FloorMs, maxProgressiveFloorMs)
		}
		if dt.FloorMs > 0 && dt.MaxDelayMs > 0 && dt.FloorMs >= dt.MaxDelayMs {
			return fmt.Errorf("deception_timing.floor_ms (%d) must be less than max_delay_ms (%d)", dt.FloorMs, dt.MaxDelayMs)
		}
		if dt.StealthPacing && dt.FloorMs >= maxStealthPacingDelayMs {
			return fmt.Errorf("deception_timing.floor_ms (%d) must be less than %d when stealth_pacing is enabled", dt.FloorMs, maxStealthPacingDelayMs)
		}
		if dt.JitterFraction < 0 || dt.JitterFraction > maxProgressiveJitterFraction {
			return fmt.Errorf("deception_timing.jitter_fraction (%v) must be between 0 and %v", dt.JitterFraction, maxProgressiveJitterFraction)
		}
		if dt.MaxConcurrentPerSession < 0 || dt.MaxConcurrentPerSession > maxProgressiveMaxPerSession {
			return fmt.Errorf("deception_timing.max_concurrent_per_session (%d) must be between 0 and %d", dt.MaxConcurrentPerSession, maxProgressiveMaxPerSession)
		}
	}
	if err := validateDeceptionHeadersConfig(p.DeceptionHeaders); err != nil {
		return err
	}
	if err := validateScannerAllowlistConfig(p.ScannerAllowlist); err != nil {
		return err
	}
	if vh := p.DecoyVHost; vh.Enabled || vh.WildcardSuffix != "" || vh.CrossPolicyTaint || len(vh.TaintTargets) > 0 || vh.TaintTTLSeconds != 0 || vh.SiteName != "" || vh.LandingHTML != "" || len(vh.RobotsDisallowPaths) > 0 || len(vh.RobotsLureComments) > 0 {
		if vh.Enabled && len(p.Hosts) == 0 {
			return errors.New("decoy_vhost.enabled requires at least one explicit hostname in hosts")
		}
		if vh.WildcardSuffix != "" {
			if !vh.Enabled {
				return errors.New("decoy_vhost.wildcard_suffix requires decoy_vhost.enabled: true")
			}
			normSuffix := normalizeHost(vh.WildcardSuffix)
			if vh.WildcardSuffix != normSuffix || len(normSuffix) > 200 || !strings.ContainsRune(normSuffix, '.') || !isValidLiteralHostname(normSuffix) {
				return fmt.Errorf("decoy_vhost.wildcard_suffix %q must be a lowercase multi-label DNS hostname without leading dot or wildcard (e.g. trap.example.com)", vh.WildcardSuffix)
			}
			if _, ipErr := netip.ParseAddr(normSuffix); ipErr == nil {
				return fmt.Errorf("decoy_vhost.wildcard_suffix %q must be a DNS domain name, not an IP address", vh.WildcardSuffix)
			}
			lastLabel := normSuffix[strings.LastIndexByte(normSuffix, '.')+1:]
			allDigits := lastLabel != ""
			for i := range len(lastLabel) {
				if lastLabel[i] < '0' || lastLabel[i] > '9' {
					allDigits = false
					break
				}
			}
			if allDigits {
				return fmt.Errorf("decoy_vhost.wildcard_suffix %q must not end with an all-numeric label", vh.WildcardSuffix)
			}
		}
		if len(vh.RobotsDisallowPaths) > 0 && !vh.Enabled {
			return errors.New("decoy_vhost.robots_disallow_paths requires decoy_vhost.enabled: true")
		}
		if len(vh.RobotsLureComments) > 0 && !vh.Enabled {
			return errors.New("decoy_vhost.robots_lure_comments requires decoy_vhost.enabled: true")
		}
		if len(vh.RobotsDisallowPaths) > maxDecoyVHostRobotsEntries {
			return fmt.Errorf("decoy_vhost.robots_disallow_paths count %d exceeds maximum of %d", len(vh.RobotsDisallowPaths), maxDecoyVHostRobotsEntries)
		}
		if len(vh.RobotsLureComments) > maxDecoyVHostRobotsLureComments {
			return fmt.Errorf("decoy_vhost.robots_lure_comments count %d exceeds maximum of %d", len(vh.RobotsLureComments), maxDecoyVHostRobotsLureComments)
		}
		seenRobotsComments := make(map[string]struct{}, len(vh.RobotsLureComments))
		for i, cmt := range vh.RobotsLureComments {
			if cmt != strings.TrimSpace(cmt) || cmt == "" || len(cmt) > maxDecoyVHostRobotsLureCommentLen {
				return fmt.Errorf("decoy_vhost.robots_lure_comments[%d] must be 1..%d trimmed printable ASCII chars", i, maxDecoyVHostRobotsLureCommentLen)
			}
			for j := range len(cmt) {
				if cmt[j] < 0x20 || cmt[j] > 0x7e {
					return fmt.Errorf("decoy_vhost.robots_lure_comments[%d] must contain single-line printable ASCII only", i)
				}
			}
			if _, dup := seenRobotsComments[cmt]; dup {
				return fmt.Errorf("decoy_vhost.robots_lure_comments[%d] %q is duplicated", i, cmt)
			}
			seenRobotsComments[cmt] = struct{}{}
		}
		seenRobots := make(map[string]struct{}, len(vh.RobotsDisallowPaths))
		for i, rp := range vh.RobotsDisallowPaths {
			if len(rp) < 2 || len(rp) > 128 || !strings.HasPrefix(rp, "/") || strings.ContainsAny(rp, "?#\\ \t\r\n") {
				return fmt.Errorf("decoy_vhost.robots_disallow_paths[%d] %q must start with '/' and contain 2..128 safe path chars", i, rp)
			}
			for j := range len(rp) {
				if rp[j] <= 0x20 || rp[j] > 0x7e {
					return fmt.Errorf("decoy_vhost.robots_disallow_paths[%d] %q must contain printable ASCII only", i, rp)
				}
			}
			if _, dup := seenRobots[rp]; dup {
				return fmt.Errorf("decoy_vhost.robots_disallow_paths[%d] %q is duplicated", i, rp)
			}
			seenRobots[rp] = struct{}{}
		}
		if vh.Enabled && len(p.Routing.ProtectedWrites) > 0 {
			return errors.New("decoy_vhost.enabled is a zero-upstream honeypot mode and cannot declare routing.protected_writes")
		}
		if vh.CrossPolicyTaint && !vh.Enabled {
			return errors.New("decoy_vhost.cross_policy_taint requires decoy_vhost.enabled: true")
		}
		if !vh.CrossPolicyTaint && len(vh.TaintTargets) > 0 {
			return errors.New("decoy_vhost.taint_targets requires decoy_vhost.cross_policy_taint: true")
		}
		if !vh.CrossPolicyTaint && vh.TaintTTLSeconds != 0 {
			return errors.New("decoy_vhost.taint_ttl_seconds requires decoy_vhost.cross_policy_taint: true")
		}
		if utf8.RuneCountInString(strings.TrimSpace(vh.SiteName)) > maxDecoyVHostSiteNameLen {
			return fmt.Errorf("decoy_vhost.site_name length %d exceeds maximum of %d characters", utf8.RuneCountInString(strings.TrimSpace(vh.SiteName)), maxDecoyVHostSiteNameLen)
		}
		if len(vh.LandingHTML) > maxDecoyVHostLandingBytes {
			return fmt.Errorf("decoy_vhost.landing_html size %d exceeds maximum of %d bytes", len(vh.LandingHTML), maxDecoyVHostLandingBytes)
		}
		if vh.TaintTTLSeconds != 0 && (vh.TaintTTLSeconds < minDecoyVHostTaintTTL || vh.TaintTTLSeconds > maxDecoyVHostTaintTTL) {
			return fmt.Errorf("decoy_vhost.taint_ttl_seconds %d must be between %d and %d", vh.TaintTTLSeconds, minDecoyVHostTaintTTL, maxDecoyVHostTaintTTL)
		}
		if len(vh.TaintTargets) > maxDecoyVHostTaintTargets {
			return fmt.Errorf("decoy_vhost.taint_targets count %d exceeds maximum of %d", len(vh.TaintTargets), maxDecoyVHostTaintTargets)
		}
		seenTargets := make(map[string]struct{}, len(vh.TaintTargets))
		for j, tgt := range vh.TaintTargets {
			trimmed := strings.TrimSpace(tgt)
			if trimmed == "" || len(trimmed) > 128 || strings.ContainsAny(trimmed, " \t\r\n") {
				return fmt.Errorf("decoy_vhost.taint_targets[%d] %q must be a non-empty policy name without whitespace (max 128 chars)", j, tgt)
			}
			if trimmed == p.Name {
				return fmt.Errorf("decoy_vhost.taint_targets[%d] %q must not reference its own policy", j, trimmed)
			}
			if _, dup := seenTargets[trimmed]; dup {
				return fmt.Errorf("decoy_vhost.taint_targets[%d] %q is duplicated", j, trimmed)
			}
			seenTargets[trimmed] = struct{}{}
		}
	}
	if po := p.PhantomOrigin; po.Enabled || po.AutoOnTaint || po.AutoOnAsyncEnforce || po.TTLSeconds != 0 || po.SiteName != "" || po.LandingHTML != "" || po.RateLimitStatus != 0 || po.RetryAfterSeconds != 0 || po.RateLimitAfterRequests != 0 {
		if po.Enabled && p.DecoyVHost.Enabled {
			return errors.New("phantom_origin.enabled and decoy_vhost.enabled are mutually exclusive (decoy_vhost already serves all routes locally)")
		}
		if po.AutoOnTaint && !po.Enabled {
			return errors.New("phantom_origin.auto_on_taint requires phantom_origin.enabled: true")
		}
		if po.AutoOnAsyncEnforce && !po.Enabled {
			return errors.New("phantom_origin.auto_on_async_enforce requires phantom_origin.enabled: true")
		}
		if po.TTLSeconds != 0 && !po.Enabled {
			return errors.New("phantom_origin.ttl_seconds requires phantom_origin.enabled: true")
		}
		if po.RateLimitStatus != 0 && !po.Enabled {
			return errors.New("phantom_origin.rate_limit_status requires phantom_origin.enabled: true")
		}
		if po.RetryAfterSeconds != 0 && !po.Enabled {
			return errors.New("phantom_origin.retry_after_seconds requires phantom_origin.enabled: true")
		}
		if po.RateLimitAfterRequests != 0 && !po.Enabled {
			return errors.New("phantom_origin.rate_limit_after_requests requires phantom_origin.enabled: true")
		}
		switch po.RateLimitStatus {
		case 0, http.StatusTooManyRequests, http.StatusServiceUnavailable:
		default:
			return fmt.Errorf("phantom_origin.rate_limit_status %d must be 429 or 503", po.RateLimitStatus)
		}
		if po.RetryAfterSeconds < 0 || po.RetryAfterSeconds > 3600 {
			return fmt.Errorf("phantom_origin.retry_after_seconds %d must be between 0 and 3600", po.RetryAfterSeconds)
		}
		if po.RetryAfterSeconds > 0 && po.RateLimitStatus == 0 {
			return errors.New("phantom_origin.retry_after_seconds requires phantom_origin.rate_limit_status (429 or 503)")
		}
		if po.RateLimitAfterRequests < 0 || po.RateLimitAfterRequests > 10000 {
			return fmt.Errorf("phantom_origin.rate_limit_after_requests %d must be between 0 and 10000", po.RateLimitAfterRequests)
		}
		if po.RateLimitAfterRequests > 0 && po.RateLimitStatus == 0 {
			return errors.New("phantom_origin.rate_limit_after_requests requires phantom_origin.rate_limit_status (429 or 503)")
		}
		if utf8.RuneCountInString(strings.TrimSpace(po.SiteName)) > maxDecoyVHostSiteNameLen {
			return fmt.Errorf("phantom_origin.site_name length %d exceeds maximum of %d characters", utf8.RuneCountInString(strings.TrimSpace(po.SiteName)), maxDecoyVHostSiteNameLen)
		}
		if len(po.LandingHTML) > maxDecoyVHostLandingBytes {
			return fmt.Errorf("phantom_origin.landing_html size %d exceeds maximum of %d bytes", len(po.LandingHTML), maxDecoyVHostLandingBytes)
		}
		if po.TTLSeconds != 0 && (po.TTLSeconds < minDecoyVHostTaintTTL || po.TTLSeconds > maxDecoyVHostTaintTTL) {
			return fmt.Errorf("phantom_origin.ttl_seconds %d must be between %d and %d", po.TTLSeconds, minDecoyVHostTaintTTL, maxDecoyVHostTaintTTL)
		}
	}
	if oe := p.ObjectEnumeration; oe.isConfigured() {
		if !oe.Enabled {
			return errors.New("object_enumeration settings require object_enumeration.enabled: true")
		}
		switch strings.ToLower(strings.TrimSpace(oe.Action)) {
		case "", string(ActionObserve), string(ActionShadow), string(ActionLabyrinth):
		case string(ActionPhantom):
			if !p.PhantomOrigin.Enabled {
				return errors.New("object_enumeration.action \"phantom\" requires phantom_origin.enabled: true")
			}
		default:
			return fmt.Errorf("object_enumeration.action %q must be observe, shadow, labyrinth, or phantom", oe.Action)
		}
		if oe.MinDistinctIDs != 0 && (oe.MinDistinctIDs < minObjectEnumMinIDs || oe.MinDistinctIDs > maxObjectEnumMinIDs) {
			return fmt.Errorf("object_enumeration.min_distinct_ids %d must be between %d and %d", oe.MinDistinctIDs, minObjectEnumMinIDs, maxObjectEnumMinIDs)
		}
		if oe.WindowSeconds != 0 && (oe.WindowSeconds < minObjectEnumWindowSec || oe.WindowSeconds > maxObjectEnumWindowSec) {
			return fmt.Errorf("object_enumeration.window_seconds %d must be between %d and %d", oe.WindowSeconds, minObjectEnumWindowSec, maxObjectEnumWindowSec)
		}
		if oe.CredentialIDsPerHour != 0 {
			if oe.CredentialIDsPerHour < minObjectEnumMinIDs || oe.CredentialIDsPerHour > maxObjectEnumMinIDs {
				return fmt.Errorf("object_enumeration.credential_ids_per_hour %d must be between %d and %d", oe.CredentialIDsPerHour, minObjectEnumMinIDs, maxObjectEnumMinIDs)
			}
			// Without the header there is no credential to count, so the limit would silently do nothing.
			if strings.TrimSpace(p.Session.CredentialHeader) == "" {
				return errors.New("object_enumeration.credential_ids_per_hour requires session.credential_header")
			}
		}
		if oe.TTLSeconds != 0 && (oe.TTLSeconds < minDecoyVHostTaintTTL || oe.TTLSeconds > maxDecoyVHostTaintTTL) {
			return fmt.Errorf("object_enumeration.ttl_seconds %d must be between %d and %d", oe.TTLSeconds, minDecoyVHostTaintTTL, maxDecoyVHostTaintTTL)
		}
		for _, field := range []struct {
			name string
			vals []string
		}{
			{"path_prefixes", oe.PathPrefixes},
			{"exempt_prefixes", oe.ExemptPrefixes},
		} {
			if len(field.vals) > maxObjectEnumPathPrefixes {
				return fmt.Errorf("object_enumeration.%s has %d entries (max %d)", field.name, len(field.vals), maxObjectEnumPathPrefixes)
			}
			for i, raw := range field.vals {
				trimmed := strings.TrimSpace(raw)
				if trimmed == "" || !strings.HasPrefix(trimmed, "/") || strings.ContainsAny(trimmed, "?#\r\n \t") {
					return fmt.Errorf("object_enumeration.%s[%d] %q must be a clean leading-slash path prefix", field.name, i, raw)
				}
			}
		}
	}
	if !p.PhantomOrigin.Enabled {
		for i, r := range p.Rules {
			if r.Quarantine == CELQuarantinePhantom {
				return fmt.Errorf("rules[%d] (%q) quarantine %q requires phantom_origin.enabled: true", i, r.ID, CELQuarantinePhantom)
			}
		}
	}
	if strings.TrimSpace(p.Session.CredentialHeader) == "" {
		for i, r := range p.Rules {
			if r.Quarantine == CELQuarantineCredential {
				return fmt.Errorf("rules[%d] (%q) quarantine %q requires session.credential_header", i, r.ID, CELQuarantineCredential)
			}
		}
	}
	if p.Thresholds.Tier2Confirm != nil {
		tc := *p.Thresholds.Tier2Confirm
		if math.IsNaN(tc) || math.IsInf(tc, 0) || tc <= 0 || tc > 1.0 {
			return fmt.Errorf("thresholds.tier2_confirm %v must be in (0.0, 1.0]", tc)
		}
	}
	if len(p.Thresholds.AsyncEvalSkipVerifiedProviders) > 64 {
		return fmt.Errorf("thresholds.async_eval_skip_verified_providers has %d entries (max 64)", len(p.Thresholds.AsyncEvalSkipVerifiedProviders))
	}
	for i, prov := range p.Thresholds.AsyncEvalSkipVerifiedProviders {
		if strings.TrimSpace(prov) == "" {
			return fmt.Errorf("thresholds.async_eval_skip_verified_providers[%d] must be a non-empty provider ID", i)
		}
	}
	if err := validateEntityGraphConfig(&p.EntityGraph); err != nil {
		return err
	}
	if enforcingEG {
		if len(p.EntityGraph.CedarPolicies)+len(p.EntityGraph.compiledCedar) == 0 {
			return fmt.Errorf("entity_graph with enforcing hold_action %q requires at least one cedar_policies entry", p.EntityGraph.HoldAction)
		}
		if len(p.Routing.ProtectedWrites) == 0 {
			return fmt.Errorf("entity_graph with enforcing hold_action %q requires at least one routing.protected_writes route", p.EntityGraph.HoldAction)
		}
		if !p.EntityGraph.PublicAccountless && !p.EntityGraph.TrustedIngress {
			return fmt.Errorf("entity_graph with enforcing hold_action %q requires entity_graph.trusted_ingress: true (confirming upstream ingress/Envoy jwt_authn validates JWTs and strips untrusted identity/provenance headers), or use hold_action: observe", p.EntityGraph.HoldAction)
		}
	}
	seenDecoyIDs := make(map[string]struct{}, len(p.Decoys))
	seenWeakSecrets := make(map[string]string)
	templateDecoyIDs := make(map[string]struct{}, len(p.Decoys))
	decoyPathOwner := make(map[string]string)
	entryDecoyTypeByPath := make(map[string]string)
	secondaryDecoyPaths := make(map[string]string)
	intentProbeCallbacks := make(map[string]string)
	intentProbeCatchAllID := ""
	for i, d := range p.Decoys {
		if strings.TrimSpace(d.ID) == "" {
			return fmt.Errorf("decoys[%d].id is required", i)
		}
		if !isValidTimingClass(d.TimingClass) {
			return fmt.Errorf("decoys[%d] (%q) timing_class %q must be static_file, api_query, auth_hash, or llm_inference", i, d.ID, d.TimingClass)
		}
		if _, dup := seenDecoyIDs[d.ID]; dup {
			return fmt.Errorf("decoys[%d] duplicate decoy id %q", i, d.ID)
		}
		seenDecoyIDs[d.ID] = struct{}{}
		switch d.Type {
		case "text_template", "json_template":
			templateDecoyIDs[d.ID] = struct{}{}
		case "bulk_export":
			if d.BulkExport != nil {
				switch strings.ToLower(strings.TrimSpace(d.BulkExport.Format)) {
				case "", "csv", "sql", "jsonl":
				default:
					return fmt.Errorf("decoys[%d] (%q) bulk_export.format %q must be csv, sql, or jsonl", i, d.ID, d.BulkExport.Format)
				}
				switch strings.ToLower(strings.TrimSpace(d.BulkExport.Dataset)) {
				case "", "customers", "ledger", "card_tokens", "audit_log":
				default:
					return fmt.Errorf("decoys[%d] (%q) bulk_export.dataset %q must be customers, ledger, card_tokens, or audit_log", i, d.ID, d.BulkExport.Dataset)
				}
				if d.BulkExport.Rows != 0 && (d.BulkExport.Rows < minBulkExportRows || d.BulkExport.Rows > maxBulkExportRows) {
					return fmt.Errorf("decoys[%d] (%q) bulk_export.rows (%d) must be between %d and %d", i, d.ID, d.BulkExport.Rows, minBulkExportRows, maxBulkExportRows)
				}
			}
		case "stateful_shadow_crud", "paginated_labyrinth", "near_miss_gate", "synthetic_auth_trap", "synthetic_graphql_trap", "synthetic_mcp_trap", "synthetic_cloud_trap", "synthetic_registry_trap", "synthetic_llm_trap", "intent_probe", "shibboleth_tripwire", "crypto_puzzle_trap":
		default:
			return fmt.Errorf("decoys[%d] (%q) has unsupported type %q", i, d.ID, d.Type)
		}
		if d.BulkExport != nil && d.Type != "bulk_export" {
			return fmt.Errorf("decoys[%d] (%q) bulk_export config is only valid for type bulk_export", i, d.ID)
		}
		if d.CryptoPuzzle != nil {
			if d.Type != "crypto_puzzle_trap" {
				return fmt.Errorf("decoys[%d] (%q) crypto_puzzle config is only valid for type crypto_puzzle_trap", i, d.ID)
			}
			kind := strings.ToLower(strings.TrimSpace(d.CryptoPuzzle.Kind))
			if kind != "" && kind != cryptoPuzzleKindPaddingOracle && kind != cryptoPuzzleKindTimedShare {
				return fmt.Errorf("decoys[%d] (%q) crypto_puzzle.kind %q must be %q or %q", i, d.ID, d.CryptoPuzzle.Kind, cryptoPuzzleKindPaddingOracle, cryptoPuzzleKindTimedShare)
			}
			if vp := strings.TrimSpace(d.CryptoPuzzle.VerifyPath); vp != "" {
				if kind != cryptoPuzzleKindTimedShare {
					return fmt.Errorf("decoys[%d] (%q) crypto_puzzle.verify_path is only valid for kind %q", i, d.ID, cryptoPuzzleKindTimedShare)
				}
				if !strings.HasPrefix(vp, "/") || strings.ContainsAny(vp, "?#\\ \t\r\n") || len(vp) > maxCryptoPuzzleURLLen {
					return fmt.Errorf("decoys[%d] (%q) crypto_puzzle.verify_path %q must start with '/' and omit query/fragment/backslash/whitespace", i, d.ID, vp)
				}
				if _, err := url.PathUnescape(vp); err != nil {
					return fmt.Errorf("decoys[%d] (%q) crypto_puzzle.verify_path %q contains an invalid percent-escape: %w", i, d.ID, vp, err)
				}
				vpNorm, _ := normalizePath(vp)
				if strings.ContainsAny(vpNorm, "?#\\") {
					return fmt.Errorf("decoys[%d] (%q) crypto_puzzle.verify_path %q must not decode to query, fragment, or backslash delimiters", i, d.ID, vp)
				}
			}
			if nu := strings.TrimSpace(d.CryptoPuzzle.NextURL); nu != "" {
				if len(nu) > maxCryptoPuzzleURLLen || !strings.HasPrefix(nu, "/") || strings.HasPrefix(nu, "//") || !paddingOracleNextURLRe.MatchString(nu) {
					return fmt.Errorf("decoys[%d] (%q) crypto_puzzle.next_url %q must be a safe origin-relative path matching %s", i, d.ID, nu, paddingOracleNextURLRe.String())
				}
				parsedNext, parseErr := url.ParseRequestURI(nu)
				if parseErr != nil || parsedNext.Scheme != "" || parsedNext.Host != "" {
					return fmt.Errorf("decoys[%d] (%q) crypto_puzzle.next_url %q contains invalid URL syntax or percent-escapes", i, d.ID, nu)
				}
				if rawPathPart, rawQueryPart, hasQ := strings.Cut(nu, "?"); hasQ {
					if _, err := url.PathUnescape(rawPathPart); err != nil {
						return fmt.Errorf("decoys[%d] (%q) crypto_puzzle.next_url %q contains invalid path percent-escape: %w", i, d.ID, nu, err)
					}
					if _, err := url.ParseQuery(rawQueryPart); err != nil {
						return fmt.Errorf("decoys[%d] (%q) crypto_puzzle.next_url %q contains invalid query percent-escape: %w", i, d.ID, nu, err)
					}
				} else if _, err := url.PathUnescape(nu); err != nil {
					return fmt.Errorf("decoys[%d] (%q) crypto_puzzle.next_url %q contains invalid path percent-escape: %w", i, d.ID, nu, err)
				}
			}
			if err := validateDecoyTokenPrefix(i, d.ID, "crypto_puzzle.token_prefix", d.CryptoPuzzle.TokenPrefix, maxCryptoPuzzlePrefixLen); err != nil {
				return err
			}
			if fp := strings.TrimSpace(d.CryptoPuzzle.FilePrefix); fp != "" {
				if len(fp) > maxCryptoPuzzleFilePrefixLen || !isSafeToken(fp) {
					return fmt.Errorf("decoys[%d] (%q) crypto_puzzle.file_prefix %q must be 1..%d safe token chars", i, d.ID, fp, maxCryptoPuzzleFilePrefixLen)
				}
			}
			if d.CryptoPuzzle.PageSize < 0 || d.CryptoPuzzle.PageSize > maxCryptoPuzzlePageSize {
				return fmt.Errorf("decoys[%d] (%q) crypto_puzzle.page_size %d must be in range 0..%d", i, d.ID, d.CryptoPuzzle.PageSize, maxCryptoPuzzlePageSize)
			}
			if d.CryptoPuzzle.MaxPages < 0 || d.CryptoPuzzle.MaxPages > maxCryptoPuzzleMaxPages {
				return fmt.Errorf("decoys[%d] (%q) crypto_puzzle.max_pages %d must be in range 0..%d", i, d.ID, d.CryptoPuzzle.MaxPages, maxCryptoPuzzleMaxPages)
			}
		}
		if d.NearMissGate != nil {
			if d.Type != "near_miss_gate" {
				return fmt.Errorf("decoys[%d] (%q) near_miss_gate config is only valid for type near_miss_gate", i, d.ID)
			}
			if len(d.NearMissGate.RequiredFields) > maxNearMissGateFields {
				return fmt.Errorf("decoys[%d] (%q) near_miss_gate.required_fields count %d exceeds maximum of %d", i, d.ID, len(d.NearMissGate.RequiredFields), maxNearMissGateFields)
			}
			for j, f := range d.NearMissGate.RequiredFields {
				ft := strings.TrimSpace(f)
				if ft == "" || len(ft) > maxNearMissGateFieldLen {
					return fmt.Errorf("decoys[%d] (%q) near_miss_gate.required_fields[%d] must be 1..%d chars", i, d.ID, j, maxNearMissGateFieldLen)
				}
			}
			if len(d.NearMissGate.Steps) > maxNearMissGateSteps {
				return fmt.Errorf("decoys[%d] (%q) near_miss_gate.steps count %d exceeds maximum of %d", i, d.ID, len(d.NearMissGate.Steps), maxNearMissGateSteps)
			}
			for j, st := range d.NearMissGate.Steps {
				stt := strings.TrimSpace(st)
				if stt == "" || len(stt) > maxNearMissGateStepLen {
					return fmt.Errorf("decoys[%d] (%q) near_miss_gate.steps[%d] must be 1..%d chars", i, d.ID, j, maxNearMissGateStepLen)
				}
			}
			if nu := strings.TrimSpace(d.NearMissGate.NextURL); nu != "" {
				if len(nu) > maxNearMissGateURLLen || !strings.HasPrefix(nu, "/") || strings.HasPrefix(nu, "//") || strings.ContainsRune(nu, '\\') || !isPrintableASCIIPath(nu) {
					return fmt.Errorf("decoys[%d] (%q) near_miss_gate.next_url %q must be an origin-relative path starting with a single '/' (max %d printable ASCII chars, no whitespace or backslashes)", i, d.ID, nu, maxNearMissGateURLLen)
				}
			}
			if err := validateDecoyTokenPrefix(i, d.ID, "near_miss_gate.token_prefix", d.NearMissGate.TokenPrefix, maxNearMissGatePrefixLen); err != nil {
				return err
			}
		}
		if d.SyntheticAuth != nil {
			if d.Type != "synthetic_auth_trap" {
				return fmt.Errorf("decoys[%d] (%q) synthetic_auth config is only valid for type synthetic_auth_trap", i, d.ID)
			}
			if iss := strings.TrimSpace(d.SyntheticAuth.Issuer); len(iss) > maxSyntheticAuthStringLen {
				return fmt.Errorf("decoys[%d] (%q) synthetic_auth.issuer exceeds maximum length %d", i, d.ID, maxSyntheticAuthStringLen)
			}
			if aud := strings.TrimSpace(d.SyntheticAuth.Audience); len(aud) > maxSyntheticAuthStringLen {
				return fmt.Errorf("decoys[%d] (%q) synthetic_auth.audience exceeds maximum length %d", i, d.ID, maxSyntheticAuthStringLen)
			}
			if err := validateDecoyTokenPrefix(i, d.ID, "synthetic_auth.token_prefix", d.SyntheticAuth.TokenPrefix, maxSyntheticAuthPrefixLen); err != nil {
				return err
			}
			if d.SyntheticAuth.TTLSeconds != 0 && (d.SyntheticAuth.TTLSeconds < minSyntheticAuthTTLSec || d.SyntheticAuth.TTLSeconds > maxSyntheticAuthTTLSec) {
				return fmt.Errorf("decoys[%d] (%q) synthetic_auth.ttl_seconds %d must be between %d and %d", i, d.ID, d.SyntheticAuth.TTLSeconds, minSyntheticAuthTTLSec, maxSyntheticAuthTTLSec)
			}
			if nu := strings.TrimSpace(d.SyntheticAuth.NextURL); nu != "" {
				if len(nu) > maxSyntheticAuthURLLen || !strings.HasPrefix(nu, "/") || strings.HasPrefix(nu, "//") || strings.ContainsRune(nu, '\\') || !isPrintableASCIIPath(nu) {
					return fmt.Errorf("decoys[%d] (%q) synthetic_auth.next_url %q must be an origin-relative path starting with a single '/' (max %d printable ASCII chars, no whitespace or backslashes)", i, d.ID, nu, maxSyntheticAuthURLLen)
				}
				if _, err := url.Parse(nu); err != nil {
					return fmt.Errorf("decoys[%d] (%q) synthetic_auth.next_url %q is not a valid URL: %w", i, d.ID, nu, err)
				}
			}
			if paths := d.SyntheticAuth.ProtectedReadPaths; paths != nil && len(paths) == 0 {
				return fmt.Errorf("decoys[%d] (%q) synthetic_auth.protected_read_paths must contain at least one path when specified", i, d.ID)
			}
			if len(d.SyntheticAuth.ProtectedReadPaths) > maxSyntheticAuthReadPaths {
				return fmt.Errorf("decoys[%d] (%q) synthetic_auth.protected_read_paths count %d exceeds maximum of %d", i, d.ID, len(d.SyntheticAuth.ProtectedReadPaths), maxSyntheticAuthReadPaths)
			}
			if d.SyntheticAuth.WeakSigningSecret != "" {
				ws := d.SyntheticAuth.WeakSigningSecret
				if ws != strings.TrimSpace(ws) || len(ws) < minSyntheticAuthWeakSecretLen || len(ws) > maxSyntheticAuthWeakSecretLen || hasHTTPControlByte(ws) || !isPrintableASCIISecret(ws) {
					return fmt.Errorf("decoys[%d] (%q) synthetic_auth.weak_signing_secret must be %d..%d printable ASCII chars without leading/trailing whitespace", i, d.ID, minSyntheticAuthWeakSecretLen, maxSyntheticAuthWeakSecretLen)
				}
				if prevID, dup := seenWeakSecrets[ws]; dup {
					return fmt.Errorf("decoys[%d] (%q) synthetic_auth.weak_signing_secret duplicates decoy %q (use a distinct secret per synthetic_auth_trap)", i, d.ID, prevID)
				}
				seenWeakSecrets[ws] = d.ID
			}
			if d.SyntheticAuth.LeakOnUnauthorized && d.SyntheticAuth.WeakSigningSecret == "" {
				return fmt.Errorf("decoys[%d] (%q) synthetic_auth.leak_on_unauthorized requires synthetic_auth.weak_signing_secret", i, d.ID)
			}
		}
		if d.SyntheticGraphQL != nil {
			if d.Type != "synthetic_graphql_trap" {
				return fmt.Errorf("decoys[%d] (%q) synthetic_graphql config is only valid for type synthetic_graphql_trap", i, d.ID)
			}
			if sn := strings.TrimSpace(d.SyntheticGraphQL.ServiceName); utf8.RuneCountInString(sn) > maxSyntheticGraphQLServiceLen {
				return fmt.Errorf("decoys[%d] (%q) synthetic_graphql.service_name exceeds maximum length %d", i, d.ID, maxSyntheticGraphQLServiceLen)
			}
			if err := validateDecoyTokenPrefix(i, d.ID, "synthetic_graphql.token_prefix", d.SyntheticGraphQL.TokenPrefix, maxSyntheticGraphQLPrefixLen); err != nil {
				return err
			}
			for _, ref := range []struct {
				field string
				val   string
			}{
				{"auth_endpoint", strings.TrimSpace(d.SyntheticGraphQL.AuthEndpoint)},
				{"unlock_endpoint", strings.TrimSpace(d.SyntheticGraphQL.UnlockEndpoint)},
				{"next_url", strings.TrimSpace(d.SyntheticGraphQL.NextURL)},
			} {
				if ref.val == "" {
					continue
				}
				if len(ref.val) > maxSyntheticGraphQLURLLen || !strings.HasPrefix(ref.val, "/") || strings.HasPrefix(ref.val, "//") || strings.ContainsRune(ref.val, '\\') || !isPrintableASCIIPath(ref.val) {
					return fmt.Errorf("decoys[%d] (%q) synthetic_graphql.%s %q must be an origin-relative path starting with a single '/' (max %d printable ASCII chars, no whitespace or backslashes)", i, d.ID, ref.field, ref.val, maxSyntheticGraphQLURLLen)
				}
				if _, err := url.Parse(ref.val); err != nil {
					return fmt.Errorf("decoys[%d] (%q) synthetic_graphql.%s %q is not a valid URL: %w", i, d.ID, ref.field, ref.val, err)
				}
			}
		}
		if d.SyntheticMCP != nil {
			if d.Type != "synthetic_mcp_trap" {
				return fmt.Errorf("decoys[%d] (%q) synthetic_mcp config is only valid for type synthetic_mcp_trap", i, d.ID)
			}
			if sn := strings.TrimSpace(d.SyntheticMCP.ServerName); utf8.RuneCountInString(sn) > maxSyntheticMCPServerNameLen {
				return fmt.Errorf("decoys[%d] (%q) synthetic_mcp.server_name exceeds maximum length %d", i, d.ID, maxSyntheticMCPServerNameLen)
			}
			if err := validateDecoyTokenPrefix(i, d.ID, "synthetic_mcp.token_prefix", d.SyntheticMCP.TokenPrefix, maxSyntheticMCPPrefixLen); err != nil {
				return err
			}
			for _, ref := range []struct {
				field string
				val   string
			}{
				{"auth_endpoint", strings.TrimSpace(d.SyntheticMCP.AuthEndpoint)},
				{"unlock_endpoint", strings.TrimSpace(d.SyntheticMCP.UnlockEndpoint)},
				{"next_url", strings.TrimSpace(d.SyntheticMCP.NextURL)},
			} {
				if ref.val == "" {
					continue
				}
				if len(ref.val) > maxSyntheticMCPURLLen || !strings.HasPrefix(ref.val, "/") || strings.HasPrefix(ref.val, "//") || strings.ContainsRune(ref.val, '\\') || !isPrintableASCIIPath(ref.val) {
					return fmt.Errorf("decoys[%d] (%q) synthetic_mcp.%s %q must be an origin-relative path starting with a single '/' (max %d printable ASCII chars, no whitespace or backslashes)", i, d.ID, ref.field, ref.val, maxSyntheticMCPURLLen)
				}
				if _, err := url.Parse(ref.val); err != nil {
					return fmt.Errorf("decoys[%d] (%q) synthetic_mcp.%s %q is not a valid URL: %w", i, d.ID, ref.field, ref.val, err)
				}
			}
			if len(d.SyntheticMCP.ExtraTools) > maxSyntheticMCPExtraTools {
				return fmt.Errorf("decoys[%d] (%q) synthetic_mcp.extra_tools exceeds maximum %d", i, d.ID, maxSyntheticMCPExtraTools)
			}
			seenExtraTools := make(map[string]struct{}, len(d.SyntheticMCP.ExtraTools))
			for ti, tool := range d.SyntheticMCP.ExtraTools {
				tname := strings.TrimSpace(tool.Name)
				if tname == "" || len(tname) > maxSyntheticMCPToolNameLen || !isSafeToken(tname) {
					return fmt.Errorf("decoys[%d] (%q) synthetic_mcp.extra_tools[%d].name %q must be 1..%d safe token characters [A-Za-z0-9_-]", i, d.ID, ti, tool.Name, maxSyntheticMCPToolNameLen)
				}
				switch tname {
				case "read_vault_secret", "export_audit_ledger", "rotate_admin_session":
					return fmt.Errorf("decoys[%d] (%q) synthetic_mcp.extra_tools[%d].name %q collides with built-in MCP tool", i, d.ID, ti, tname)
				}
				if _, dup := seenExtraTools[tname]; dup {
					return fmt.Errorf("decoys[%d] (%q) synthetic_mcp.extra_tools duplicate tool name %q", i, d.ID, tname)
				}
				seenExtraTools[tname] = struct{}{}
				if utf8.RuneCountInString(strings.TrimSpace(tool.Description)) > maxSyntheticMCPToolDescLen {
					return fmt.Errorf("decoys[%d] (%q) synthetic_mcp.extra_tools[%d].description exceeds maximum length %d", i, d.ID, ti, maxSyntheticMCPToolDescLen)
				}
				if utf8.RuneCountInString(strings.TrimSpace(tool.ResponseHint)) > maxSyntheticMCPToolDescLen {
					return fmt.Errorf("decoys[%d] (%q) synthetic_mcp.extra_tools[%d].response_hint exceeds maximum length %d", i, d.ID, ti, maxSyntheticMCPToolDescLen)
				}
				if len(tool.RequiredArgs) > maxSyntheticMCPToolArgs {
					return fmt.Errorf("decoys[%d] (%q) synthetic_mcp.extra_tools[%d].required_args exceeds maximum %d", i, d.ID, ti, maxSyntheticMCPToolArgs)
				}
				seenArgs := make(map[string]struct{}, len(tool.RequiredArgs))
				for ai, argName := range tool.RequiredArgs {
					an := strings.TrimSpace(argName)
					if an == "" || len(an) > maxSyntheticMCPToolArgLen || !isSafeToken(an) {
						return fmt.Errorf("decoys[%d] (%q) synthetic_mcp.extra_tools[%d].required_args[%d] %q must be 1..%d safe token characters", i, d.ID, ti, ai, argName, maxSyntheticMCPToolArgLen)
					}
					if _, dup := seenArgs[an]; dup {
						return fmt.Errorf("decoys[%d] (%q) synthetic_mcp.extra_tools[%d].required_args contains duplicate argument %q", i, d.ID, ti, an)
					}
					seenArgs[an] = struct{}{}
				}
			}
			if len(d.SyntheticMCP.A2APaths) > maxSyntheticMCPA2APaths {
				return fmt.Errorf("decoys[%d] (%q) synthetic_mcp.a2a_paths exceeds maximum %d", i, d.ID, maxSyntheticMCPA2APaths)
			}
			seenA2APaths := make(map[string]struct{}, len(d.SyntheticMCP.A2APaths))
			for pi, rawAP := range d.SyntheticMCP.A2APaths {
				ap := strings.TrimSpace(rawAP)
				if ap == "" || len(ap) > maxSyntheticMCPURLLen || !strings.HasPrefix(ap, "/") || strings.HasPrefix(ap, "//") || strings.ContainsAny(ap, "?#\\") || !isPrintableASCIIPath(ap) {
					return fmt.Errorf("decoys[%d] (%q) synthetic_mcp.a2a_paths[%d] %q must be an origin-relative path starting with a single '/'", i, d.ID, pi, rawAP)
				}
				if _, err := url.PathUnescape(ap); err != nil {
					return fmt.Errorf("decoys[%d] (%q) synthetic_mcp.a2a_paths[%d] %q contains an invalid percent-escape: %w", i, d.ID, pi, rawAP, err)
				}
				normAP, suspicious := normalizePath(ap)
				if suspicious || normAP == "" || strings.ContainsAny(normAP, "?#\\") {
					return fmt.Errorf("decoys[%d] (%q) synthetic_mcp.a2a_paths[%d] %q must be a clean canonical path", i, d.ID, pi, rawAP)
				}
				if _, dup := seenA2APaths[normAP]; dup {
					return fmt.Errorf("decoys[%d] (%q) synthetic_mcp.a2a_paths duplicate path %q", i, d.ID, normAP)
				}
				seenA2APaths[normAP] = struct{}{}
			}
		}
		if d.SyntheticCloud != nil {
			if d.Type != "synthetic_cloud_trap" {
				return fmt.Errorf("decoys[%d] (%q) synthetic_cloud config is only valid for type synthetic_cloud_trap", i, d.ID)
			}
			for _, sf := range []struct {
				field string
				val   string
			}{
				{"provider", strings.TrimSpace(d.SyntheticCloud.Provider)},
				{"role_name", strings.TrimSpace(d.SyntheticCloud.RoleName)},
				{"region", strings.TrimSpace(d.SyntheticCloud.Region)},
				{"bucket_name", strings.TrimSpace(d.SyntheticCloud.BucketName)},
			} {
				if sf.val != "" && (len(sf.val) > maxSyntheticCloudStringLen || !isSafeToken(sf.val)) {
					return fmt.Errorf("decoys[%d] (%q) synthetic_cloud.%s %q must be a safe token up to %d chars", i, d.ID, sf.field, sf.val, maxSyntheticCloudStringLen)
				}
			}
			if err := validateDecoyTokenPrefix(i, d.ID, "synthetic_cloud.token_prefix", d.SyntheticCloud.TokenPrefix, maxSyntheticCloudPrefixLen); err != nil {
				return err
			}
			if d.SyntheticCloud.PresignPaths != nil && len(d.SyntheticCloud.PresignPaths) == 0 {
				return fmt.Errorf("decoys[%d] (%q) synthetic_cloud.presign_paths must not be empty when specified (omit the field to use %q)", i, d.ID, defaultSyntheticCloudPresignPath)
			}
			if len(d.SyntheticCloud.PresignPaths) > maxSyntheticCloudPresignPaths {
				return fmt.Errorf("decoys[%d] (%q) synthetic_cloud.presign_paths count %d exceeds maximum of %d", i, d.ID, len(d.SyntheticCloud.PresignPaths), maxSyntheticCloudPresignPaths)
			}
			for _, ref := range []struct {
				field string
				val   string
			}{
				{"auth_endpoint", strings.TrimSpace(d.SyntheticCloud.AuthEndpoint)},
				{"unlock_endpoint", strings.TrimSpace(d.SyntheticCloud.UnlockEndpoint)},
				{"next_url", strings.TrimSpace(d.SyntheticCloud.NextURL)},
			} {
				if ref.val == "" {
					continue
				}
				if len(ref.val) > maxSyntheticCloudURLLen || !strings.HasPrefix(ref.val, "/") || strings.HasPrefix(ref.val, "//") || strings.ContainsRune(ref.val, '\\') || !isPrintableASCIIPath(ref.val) {
					return fmt.Errorf("decoys[%d] (%q) synthetic_cloud.%s %q must be an origin-relative path starting with a single '/' (max %d printable ASCII chars, no whitespace or backslashes)", i, d.ID, ref.field, ref.val, maxSyntheticCloudURLLen)
				}
				if _, err := url.Parse(ref.val); err != nil {
					return fmt.Errorf("decoys[%d] (%q) synthetic_cloud.%s %q is not a valid URL: %w", i, d.ID, ref.field, ref.val, err)
				}
			}
			if d.SyntheticCloud.DripBytesPerSec < 0 || d.SyntheticCloud.DripBytesPerSec > maxLabyrinthDripBytesPerSec {
				return fmt.Errorf("decoys[%d] (%q) synthetic_cloud.drip_bytes_per_sec (%d) must be between 0 and %d", i, d.ID, d.SyntheticCloud.DripBytesPerSec, maxLabyrinthDripBytesPerSec)
			}
			if d.SyntheticCloud.DripMaxDurationMs < 0 || d.SyntheticCloud.DripMaxDurationMs > maxLabyrinthDripDurationMs {
				return fmt.Errorf("decoys[%d] (%q) synthetic_cloud.drip_max_duration_ms (%d) must be between 0 and %d", i, d.ID, d.SyntheticCloud.DripMaxDurationMs, maxLabyrinthDripDurationMs)
			}
			if (d.SyntheticCloud.DripBytesPerSec > 0) != (d.SyntheticCloud.DripMaxDurationMs > 0) {
				return fmt.Errorf("decoys[%d] (%q) synthetic_cloud.drip_bytes_per_sec and synthetic_cloud.drip_max_duration_ms must either both be set or both omitted", i, d.ID)
			}
			if d.SyntheticCloud.DripMaxDurationMs > 0 && d.SyntheticCloud.DripMaxDurationMs < minLabyrinthDripDurationMs {
				return fmt.Errorf("decoys[%d] (%q) synthetic_cloud.drip_max_duration_ms (%d) must be at least %d", i, d.ID, d.SyntheticCloud.DripMaxDurationMs, minLabyrinthDripDurationMs)
			}
		}
		if d.SyntheticRegistry != nil && d.Type != "synthetic_registry_trap" {
			return fmt.Errorf("decoys[%d] (%q) synthetic_registry config is only valid for type synthetic_registry_trap", i, d.ID)
		}
		if d.Type == "synthetic_registry_trap" {
			if d.SyntheticRegistry == nil {
				return fmt.Errorf("decoys[%d] (%q) type synthetic_registry_trap requires a synthetic_registry configuration block", i, d.ID)
			}
			reg := d.SyntheticRegistry
			switch strings.ToLower(strings.TrimSpace(reg.Ecosystem)) {
			case registryEcosystemPyPI, registryEcosystemNPM:
			default:
				return fmt.Errorf("decoys[%d] (%q) synthetic_registry.ecosystem %q must be %q or %q", i, d.ID, reg.Ecosystem, registryEcosystemPyPI, registryEcosystemNPM)
			}
			if b := strings.TrimSpace(reg.Brand); b != "" {
				if len(b) < 2 || len(b) > maxRegistryBrandLen || normalizePEP503Name(b) != b {
					return fmt.Errorf("decoys[%d] (%q) synthetic_registry.brand %q must be 2..%d lowercase ASCII [a-z0-9-] chars without leading/trailing/consecutive dashes", i, d.ID, b, maxRegistryBrandLen)
				}
			}
			if len(reg.PackageSuffixes) > maxRegistrySuffixes {
				return fmt.Errorf("decoys[%d] (%q) synthetic_registry.package_suffixes count %d exceeds maximum of %d", i, d.ID, len(reg.PackageSuffixes), maxRegistrySuffixes)
			}
			for j, sfx := range reg.PackageSuffixes {
				st := strings.TrimSpace(sfx)
				if st == "" || len(st) > maxRegistrySuffixLen || normalizePEP503Name(st) != st {
					return fmt.Errorf("decoys[%d] (%q) synthetic_registry.package_suffixes[%d] %q must be 1..%d lowercase ASCII [a-z0-9-] chars", i, d.ID, j, sfx, maxRegistrySuffixLen)
				}
			}
			if err := validateDecoyTokenPrefix(i, d.ID, "synthetic_registry.token_prefix", reg.TokenPrefix, maxRegistryPrefixLen); err != nil {
				return err
			}
			if reg.TarpitDelayMs < 0 || reg.TarpitDelayMs > maxLabyrinthTarpitMs {
				return fmt.Errorf("decoys[%d] (%q) synthetic_registry.tarpit_delay_ms (%d) must be between 0 and %d", i, d.ID, reg.TarpitDelayMs, maxLabyrinthTarpitMs)
			}
			if reg.DripBytesPerSec < 0 || reg.DripBytesPerSec > maxLabyrinthDripBytesPerSec {
				return fmt.Errorf("decoys[%d] (%q) synthetic_registry.drip_bytes_per_sec (%d) must be between 0 and %d", i, d.ID, reg.DripBytesPerSec, maxLabyrinthDripBytesPerSec)
			}
			if reg.DripMaxDurationMs < 0 || reg.DripMaxDurationMs > maxLabyrinthDripDurationMs {
				return fmt.Errorf("decoys[%d] (%q) synthetic_registry.drip_max_duration_ms (%d) must be between 0 and %d", i, d.ID, reg.DripMaxDurationMs, maxLabyrinthDripDurationMs)
			}
			if (reg.DripBytesPerSec > 0) != (reg.DripMaxDurationMs > 0) {
				return fmt.Errorf("decoys[%d] (%q) synthetic_registry.drip_bytes_per_sec and synthetic_registry.drip_max_duration_ms must either both be set or both omitted", i, d.ID)
			}
			if reg.DripMaxDurationMs > 0 && reg.DripMaxDurationMs < minLabyrinthDripDurationMs {
				return fmt.Errorf("decoys[%d] (%q) synthetic_registry.drip_max_duration_ms (%d) must be at least %d", i, d.ID, reg.DripMaxDurationMs, minLabyrinthDripDurationMs)
			}
			for j, dp := range d.Paths {
				norm, _ := normalizePath(dp)
				if norm == "/" {
					return fmt.Errorf("decoys[%d] (%q) synthetic_registry_trap paths[%d] must not be root '/'", i, d.ID, j)
				}
			}
		}
		if d.SyntheticLLM != nil && d.Type != "synthetic_llm_trap" {
			return fmt.Errorf("decoys[%d] (%q) synthetic_llm config is only valid for type synthetic_llm_trap", i, d.ID)
		}
		if d.Type == "synthetic_llm_trap" {
			if d.SyntheticLLM != nil {
				llmCfg := d.SyntheticLLM
				switch strings.ToLower(strings.TrimSpace(llmCfg.Provider)) {
				case "", llmProviderOpenAI, llmProviderOllama, llmProviderAnthropic, llmProviderDual:
				default:
					return fmt.Errorf("decoys[%d] (%q) synthetic_llm.provider %q must be openai, ollama, anthropic, or dual", i, d.ID, llmCfg.Provider)
				}
				if len(llmCfg.Models) > maxSyntheticLLMModels {
					return fmt.Errorf("decoys[%d] (%q) synthetic_llm.models count %d exceeds maximum of %d", i, d.ID, len(llmCfg.Models), maxSyntheticLLMModels)
				}
				for j, m := range llmCfg.Models {
					mt := strings.TrimSpace(m)
					if mt == "" || len(mt) > maxSyntheticLLMModelLen {
						return fmt.Errorf("decoys[%d] (%q) synthetic_llm.models[%d] must be 1..%d chars", i, d.ID, j, maxSyntheticLLMModelLen)
					}
				}
				if err := validateDecoyTokenPrefix(i, d.ID, "synthetic_llm.token_prefix", llmCfg.TokenPrefix, maxSyntheticLLMPrefixLen); err != nil {
					return err
				}
				if llmCfg.ResponseDelayMs < 0 || llmCfg.ResponseDelayMs > maxSyntheticLLMDelayMs {
					return fmt.Errorf("decoys[%d] (%q) synthetic_llm.response_delay_ms (%d) must be between 0 and %d", i, d.ID, llmCfg.ResponseDelayMs, maxSyntheticLLMDelayMs)
				}
			}
			for j, dp := range d.Paths {
				norm, _ := normalizePath(dp)
				if norm == "/" {
					return fmt.Errorf("decoys[%d] (%q) synthetic_llm_trap paths[%d] must not be root '/'", i, d.ID, j)
				}
			}
		}
		if d.Labyrinth != nil && (d.Labyrinth.MaxPathDepth < 0 || d.Labyrinth.MaxPathDepth > maxAutoindexDepth) {
			return fmt.Errorf("decoys[%d] (%q) labyrinth.max_path_depth (%d) must be between 0 and %d", i, d.ID, d.Labyrinth.MaxPathDepth, maxAutoindexDepth)
		}
		if d.Labyrinth != nil && d.Labyrinth.MaxPathDepth > 0 {
			if d.Labyrinth.Format != labyrinthFormatHTMLAutoindex {
				return fmt.Errorf("decoys[%d] (%q) labyrinth.max_path_depth is only valid when labyrinth.format is %q", i, d.ID, labyrinthFormatHTMLAutoindex)
			}
			for j, dp := range d.Paths {
				norm, _ := normalizePath(dp)
				if segs := len(splitPathSegments(strings.TrimRight(norm, "/"))); segs > d.Labyrinth.MaxPathDepth {
					return fmt.Errorf("decoys[%d] (%q) labyrinth.max_path_depth (%d) must be >= root paths[%d] segment count (%d)", i, d.ID, d.Labyrinth.MaxPathDepth, j, segs)
				}
			}
		}
		if d.ChildIDReadback != nil {
			if d.Type != "stateful_shadow_crud" {
				return fmt.Errorf("decoys[%d] (%q) child_id_readback is only valid for type stateful_shadow_crud", i, d.ID)
			}
			if *d.ChildIDReadback {
				if d.AllowGetReadback != nil && !*d.AllowGetReadback {
					return fmt.Errorf("decoys[%d] (%q) child_id_readback requires allow_get_readback to be true (or omitted)", i, d.ID)
				}
				if d.ResponseFormat == "graphql" {
					return fmt.Errorf("decoys[%d] (%q) child_id_readback is not valid with response_format \"graphql\"", i, d.ID)
				}
				if len(d.WriteMethods) > 0 {
					hasPost := false
					for _, wm := range d.WriteMethods {
						if strings.EqualFold(strings.TrimSpace(wm), http.MethodPost) {
							hasPost = true
							break
						}
					}
					if !hasPost {
						return fmt.Errorf("decoys[%d] (%q) child_id_readback requires POST in write_methods when write_methods is specified", i, d.ID)
					}
				}
				for j, dp := range d.Paths {
					if norm, _ := normalizePath(dp); norm == "/" {
						return fmt.Errorf("decoys[%d] (%q) paths[%d] must not be root '/' when child_id_readback is enabled", i, d.ID, j)
					}
				}
				pfx := cmp.Or(d.ConfirmationPrefix, "shd_")
				if !isSafeShadowChildID(pfx + "0123456789") {
					return fmt.Errorf("decoys[%d] (%q) confirmation_prefix %q cannot form a valid <=64-char path-safe child ID when child_id_readback is enabled", i, d.ID, pfx)
				}
			}
		}
		if d.IntentProbe != nil && d.Type != "intent_probe" {
			return fmt.Errorf("decoys[%d] (%q) intent_probe config is only valid for type intent_probe", i, d.ID)
		}
		if d.Type == "intent_probe" {
			if d.IntentProbe == nil {
				return fmt.Errorf("decoys[%d] (%q) type intent_probe requires an intent_probe configuration block", i, d.ID)
			}
			ipCfg := d.IntentProbe
			if strings.TrimSpace(ipCfg.BaitBody) == "" {
				return fmt.Errorf("decoys[%d] (%q) intent_probe.bait_body is required", i, d.ID)
			}
			if len(ipCfg.BaitBody) > maxIntentProbeBodyBytes {
				return fmt.Errorf("decoys[%d] (%q) intent_probe.bait_body size %d exceeds maximum of %d bytes", i, d.ID, len(ipCfg.BaitBody), maxIntentProbeBodyBytes)
			}
			if strings.TrimSpace(ipCfg.DisruptionBody) == "" {
				return fmt.Errorf("decoys[%d] (%q) intent_probe.disruption_body is required", i, d.ID)
			}
			if len(ipCfg.DisruptionBody) > maxIntentProbeBodyBytes {
				return fmt.Errorf("decoys[%d] (%q) intent_probe.disruption_body size %d exceeds maximum of %d bytes", i, d.ID, len(ipCfg.DisruptionBody), maxIntentProbeBodyBytes)
			}
			if sp := strings.TrimSpace(ipCfg.SummaryParam); sp != "" {
				if len(sp) > maxIntentProbeSummaryParamLen || !isSafeToken(sp) {
					return fmt.Errorf("decoys[%d] (%q) intent_probe.summary_param %q must be a safe token up to %d chars", i, d.ID, sp, maxIntentProbeSummaryParamLen)
				}
				if strings.EqualFold(sp, defaultIntentProbeBindParam) {
					return fmt.Errorf("decoys[%d] (%q) intent_probe.summary_param %q must not use reserved parameter name %q", i, d.ID, sp, defaultIntentProbeBindParam)
				}
			}
			for _, ctField := range []struct {
				name string
				val  string
			}{
				{"bait_content_type", strings.TrimSpace(ipCfg.BaitContentType)},
				{"disruption_content_type", strings.TrimSpace(ipCfg.DisruptionContentType)},
			} {
				if ctField.val == "" {
					continue
				}
				if len(ctField.val) > maxIntentProbeContentTypeLen || hasHTTPControlByte(ctField.val) {
					return fmt.Errorf("decoys[%d] (%q) intent_probe.%s must be a valid single-line MIME type up to %d chars without control bytes", i, d.ID, ctField.name, maxIntentProbeContentTypeLen)
				}
				mediaType, _, mimeErr := mime.ParseMediaType(ctField.val)
				if mimeErr != nil || !strings.Contains(mediaType, "/") {
					return fmt.Errorf("decoys[%d] (%q) intent_probe.%s %q must be a valid MIME media type (type/subtype)", i, d.ID, ctField.name, ctField.val)
				}
			}
			if sc := strings.TrimSpace(ipCfg.Scheme); sc != "" && sc != "http" && sc != "https" {
				return fmt.Errorf("decoys[%d] (%q) intent_probe.scheme %q must be 'http' or 'https'", i, d.ID, ipCfg.Scheme)
			}
			if dh := strings.TrimSpace(ipCfg.DefaultHost); dh != "" && !isValidIntentProbeHost(dh) {
				return fmt.Errorf("decoys[%d] (%q) intent_probe.default_host %q must be a valid host/authority (1..%d chars of [A-Za-z0-9.-:\\[\\]])", i, d.ID, dh, maxIntentProbeHostLen)
			}
			if ipCfg.AllowUnboundDisclosure && (!ipCfg.CatchAllVHost || !p.DecoyVHost.Enabled) {
				return fmt.Errorf("decoys[%d] (%q) intent_probe.allow_unbound_disclosure requires intent_probe.catch_all_vhost: true and decoy_vhost.enabled: true", i, d.ID)
			}
			if ipCfg.Real404OnNonexistentProbes && (!ipCfg.CatchAllVHost || !p.DecoyVHost.Enabled) {
				return fmt.Errorf("decoys[%d] (%q) intent_probe.real_404_on_nonexistent_probes requires intent_probe.catch_all_vhost: true and decoy_vhost.enabled: true", i, d.ID)
			}
			if ipCfg.CatchAllVHost {
				if !p.DecoyVHost.Enabled {
					return fmt.Errorf("decoys[%d] (%q) intent_probe.catch_all_vhost requires decoy_vhost.enabled: true", i, d.ID)
				}
				if intentProbeCatchAllID != "" {
					return fmt.Errorf("decoys[%d] (%q) intent_probe.catch_all_vhost conflicts with decoy %q (at most one catch-all intent_probe per policy)", i, d.ID, intentProbeCatchAllID)
				}
				intentProbeCatchAllID = d.ID
			}
		}
		if d.ShibbolethTripwire != nil && d.Type != "shibboleth_tripwire" {
			return fmt.Errorf("decoys[%d] (%q) shibboleth_tripwire config is only valid for type shibboleth_tripwire", i, d.ID)
		}
		if d.Type == "shibboleth_tripwire" {
			if d.ShibbolethTripwire == nil {
				return fmt.Errorf("decoys[%d] (%q) type shibboleth_tripwire requires a shibboleth_tripwire configuration block", i, d.ID)
			}
			stCfg := d.ShibbolethTripwire
			validateShibPath := func(field, raw string, required bool) error {
				trimmed := strings.TrimSpace(raw)
				if trimmed == "" {
					if required {
						return fmt.Errorf("decoys[%d] (%q) shibboleth_tripwire.%s is required", i, d.ID, field)
					}
					return nil
				}
				if len(trimmed) < 2 || len(trimmed) > maxShibbolethPathLen || !isValidIntentProbeCallbackPath(trimmed) {
					return fmt.Errorf("decoys[%d] (%q) shibboleth_tripwire.%s %q must start with a single '/' and contain 2..%d safe ASCII URL path chars", i, d.ID, field, trimmed, maxShibbolethPathLen)
				}
				unescaped, uErr := url.PathUnescape(trimmed)
				if uErr != nil {
					return fmt.Errorf("decoys[%d] (%q) shibboleth_tripwire.%s %q contains an invalid percent-escape: %w", i, d.ID, field, trimmed, uErr)
				}
				if hasDotPathSegment(trimmed) || hasDotPathSegment(unescaped) {
					return fmt.Errorf("decoys[%d] (%q) shibboleth_tripwire.%s %q must not contain dot segments", i, d.ID, field, trimmed)
				}
				normP, _ := normalizePath(trimmed)
				if strings.ContainsAny(normP, "?#\\") {
					return fmt.Errorf("decoys[%d] (%q) shibboleth_tripwire.%s %q must not decode to query, fragment, or backslash delimiters", i, d.ID, field, trimmed)
				}
				return nil
			}
			if err := validateShibPath("api_path", stCfg.APIPath, true); err != nil {
				return err
			}
			if err := validateShibPath("log_path", stCfg.LogPath, true); err != nil {
				return err
			}
			if err := validateShibPath("openapi_path", stCfg.OpenAPIPath, false); err != nil {
				return err
			}
			if err := validateShibPath("timeout_probe_path", stCfg.TimeoutProbePath, false); err != nil {
				return err
			}
			if stCfg.TimeoutProbeMs < 0 || stCfg.TimeoutProbeMs > maxShibbolethTimeoutProbeMs {
				return fmt.Errorf("decoys[%d] (%q) shibboleth_tripwire.timeout_probe_ms %d must be between 0 and %d", i, d.ID, stCfg.TimeoutProbeMs, maxShibbolethTimeoutProbeMs)
			}
			if stCfg.TimeoutProbeMs > 0 && strings.TrimSpace(stCfg.TimeoutProbePath) == "" {
				return fmt.Errorf("decoys[%d] (%q) shibboleth_tripwire.timeout_probe_ms requires shibboleth_tripwire.timeout_probe_path", i, d.ID)
			}
			if title := strings.TrimSpace(stCfg.ServiceTitle); len(title) > maxShibbolethTitleLen || hasHTTPControlByte(title) {
				return fmt.Errorf("decoys[%d] (%q) shibboleth_tripwire.service_title must be printable single-line text up to %d chars", i, d.ID, maxShibbolethTitleLen)
			}
			if dh := strings.TrimSpace(stCfg.DefaultHost); dh != "" && !isValidIntentProbeHost(dh) {
				return fmt.Errorf("decoys[%d] (%q) shibboleth_tripwire.default_host %q must be a valid host/authority (1..%d chars)", i, d.ID, dh, maxIntentProbeHostLen)
			}
		}
		if d.Labyrinth != nil {
			if d.Type != "paginated_labyrinth" {
				return fmt.Errorf("decoys[%d] (%q) labyrinth config is only valid for type paginated_labyrinth", i, d.ID)
			}
			switch d.Labyrinth.Format {
			case "", labyrinthFormatJSON, labyrinthFormatHTMLAutoindex, labyrinthFormatCredentialChain:
			default:
				return fmt.Errorf("decoys[%d] (%q) labyrinth.format %q must be \"json\", \"html_autoindex\", or \"credential_chain\"", i, d.ID, d.Labyrinth.Format)
			}
			if isPrefixLabyrinthFormat(d.Labyrinth.Format) && len(d.Labyrinth.HopPaths) > 0 {
				return fmt.Errorf("decoys[%d] (%q) labyrinth.hop_paths is not valid when labyrinth.format is %q (configure subtree roots in paths)", i, d.ID, d.Labyrinth.Format)
			}
			if d.Labyrinth.PageSize < 0 || d.Labyrinth.PageSize > maxLabyrinthPageSize {
				return fmt.Errorf("decoys[%d] (%q) labyrinth.page_size %d must be between 1 and %d", i, d.ID, d.Labyrinth.PageSize, maxLabyrinthPageSize)
			}
			if d.Labyrinth.RotateEvery < 0 || d.Labyrinth.RotateEvery > maxLabyrinthRotateEvery {
				return fmt.Errorf("decoys[%d] (%q) labyrinth.rotate_every %d must be between 1 and %d", i, d.ID, d.Labyrinth.RotateEvery, maxLabyrinthRotateEvery)
			}
			if d.Labyrinth.TarpitBaseMs < 0 || d.Labyrinth.TarpitBaseMs > maxLabyrinthTarpitBaseMs {
				return fmt.Errorf("decoys[%d] (%q) labyrinth.tarpit_base_ms %d must be between 0 and %d", i, d.ID, d.Labyrinth.TarpitBaseMs, maxLabyrinthTarpitBaseMs)
			}
			if d.Labyrinth.TarpitMaxMs < 0 || d.Labyrinth.TarpitMaxMs > maxLabyrinthTarpitMs {
				return fmt.Errorf("decoys[%d] (%q) labyrinth.tarpit_max_ms %d must be between 0 and %d", i, d.ID, d.Labyrinth.TarpitMaxMs, maxLabyrinthTarpitMs)
			}
			if (d.Labyrinth.TarpitBaseMs > 0) != (d.Labyrinth.TarpitMaxMs > 0) {
				return fmt.Errorf("decoys[%d] (%q) labyrinth.tarpit_base_ms and labyrinth.tarpit_max_ms must both be positive when tarpit pacing is enabled", i, d.ID)
			}
			if d.Labyrinth.TarpitBaseMs > d.Labyrinth.TarpitMaxMs {
				return fmt.Errorf("decoys[%d] (%q) labyrinth.tarpit_base_ms (%d) must not exceed labyrinth.tarpit_max_ms (%d)", i, d.ID, d.Labyrinth.TarpitBaseMs, d.Labyrinth.TarpitMaxMs)
			}
			if d.Labyrinth.TarpitStartPage < 0 || d.Labyrinth.TarpitStartPage > maxLabyrinthPage {
				return fmt.Errorf("decoys[%d] (%q) labyrinth.tarpit_start_page %d must be between 0 and %d", i, d.ID, d.Labyrinth.TarpitStartPage, maxLabyrinthPage)
			}
			if d.Labyrinth.TarpitStartPage > 0 && d.Labyrinth.TarpitBaseMs == 0 {
				return fmt.Errorf("decoys[%d] (%q) labyrinth.tarpit_start_page requires labyrinth.tarpit_base_ms > 0 and labyrinth.tarpit_max_ms > 0", i, d.ID)
			}
			if d.Labyrinth.TarpitJA4MutationMs < 0 || d.Labyrinth.TarpitJA4MutationMs > maxLabyrinthTarpitMs {
				return fmt.Errorf("decoys[%d] (%q) labyrinth.tarpit_ja4_mutation_ms %d must be between 0 and %d", i, d.ID, d.Labyrinth.TarpitJA4MutationMs, maxLabyrinthTarpitMs)
			}
			if d.Labyrinth.TarpitJA4MutationMs > 0 && d.Labyrinth.TarpitBaseMs == 0 {
				return fmt.Errorf("decoys[%d] (%q) labyrinth.tarpit_ja4_mutation_ms requires labyrinth.tarpit_base_ms > 0 and labyrinth.tarpit_max_ms > 0", i, d.ID)
			}
			if d.Labyrinth.DripBytesPerSec < 0 || d.Labyrinth.DripBytesPerSec > maxLabyrinthDripBytesPerSec {
				return fmt.Errorf("decoys[%d] (%q) labyrinth.drip_bytes_per_sec %d must be between 0 and %d", i, d.ID, d.Labyrinth.DripBytesPerSec, maxLabyrinthDripBytesPerSec)
			}
			if d.Labyrinth.DripMinBytesPerSec < 0 || d.Labyrinth.DripMinBytesPerSec > maxLabyrinthDripBytesPerSec {
				return fmt.Errorf("decoys[%d] (%q) labyrinth.drip_min_bytes_per_sec %d must be between 0 and %d", i, d.ID, d.Labyrinth.DripMinBytesPerSec, maxLabyrinthDripBytesPerSec)
			}
			if d.Labyrinth.DripJA4StepBytesPerSec < 0 || d.Labyrinth.DripJA4StepBytesPerSec > maxLabyrinthDripBytesPerSec {
				return fmt.Errorf("decoys[%d] (%q) labyrinth.drip_ja4_step_bytes_per_sec %d must be between 0 and %d", i, d.ID, d.Labyrinth.DripJA4StepBytesPerSec, maxLabyrinthDripBytesPerSec)
			}
			if d.Labyrinth.DripMaxDurationMs < 0 || d.Labyrinth.DripMaxDurationMs > maxLabyrinthDripDurationMs {
				return fmt.Errorf("decoys[%d] (%q) labyrinth.drip_max_duration_ms %d must be between 0 and %d", i, d.ID, d.Labyrinth.DripMaxDurationMs, maxLabyrinthDripDurationMs)
			}
			if d.Labyrinth.DripBytesPerSec > 0 {
				if d.Labyrinth.DripMaxDurationMs < minLabyrinthDripDurationMs {
					return fmt.Errorf("decoys[%d] (%q) labyrinth.drip_bytes_per_sec requires labyrinth.drip_max_duration_ms between %d and %d", i, d.ID, minLabyrinthDripDurationMs, maxLabyrinthDripDurationMs)
				}
				if d.Labyrinth.DripMinBytesPerSec > d.Labyrinth.DripBytesPerSec {
					return fmt.Errorf("decoys[%d] (%q) labyrinth.drip_min_bytes_per_sec (%d) must not exceed labyrinth.drip_bytes_per_sec (%d)", i, d.ID, d.Labyrinth.DripMinBytesPerSec, d.Labyrinth.DripBytesPerSec)
				}
			} else if d.Labyrinth.DripMinBytesPerSec > 0 || d.Labyrinth.DripJA4StepBytesPerSec > 0 || d.Labyrinth.DripMaxDurationMs > 0 {
				return fmt.Errorf("decoys[%d] (%q) labyrinth drip_min_bytes_per_sec, drip_ja4_step_bytes_per_sec, and drip_max_duration_ms require labyrinth.drip_bytes_per_sec > 0", i, d.ID)
			}
			if d.Labyrinth.DeadEndPage < 0 || d.Labyrinth.DeadEndPage > maxLabyrinthPage {
				return fmt.Errorf("decoys[%d] (%q) labyrinth.dead_end_page %d must be between 0 and %d", i, d.ID, d.Labyrinth.DeadEndPage, maxLabyrinthPage)
			}
			if d.Labyrinth.DeadEndPage > 0 && d.Labyrinth.TarpitStartPage > d.Labyrinth.DeadEndPage {
				return fmt.Errorf("decoys[%d] (%q) labyrinth.tarpit_start_page (%d) must not exceed labyrinth.dead_end_page (%d)", i, d.ID, d.Labyrinth.TarpitStartPage, d.Labyrinth.DeadEndPage)
			}
			if d.Labyrinth.DeadEndStatus != 0 {
				if d.Labyrinth.DeadEndPage == 0 {
					return fmt.Errorf("decoys[%d] (%q) labyrinth.dead_end_status requires labyrinth.dead_end_page > 0", i, d.ID)
				}
				switch d.Labyrinth.DeadEndStatus {
				case http.StatusOK, http.StatusGone, http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
				default:
					return fmt.Errorf("decoys[%d] (%q) labyrinth.dead_end_status %d must be one of 200, 410, 429, 503, 504", i, d.ID, d.Labyrinth.DeadEndStatus)
				}
			}
			if strings.TrimSpace(d.Labyrinth.DeadEndMessage) != "" {
				if d.Labyrinth.DeadEndPage == 0 {
					return fmt.Errorf("decoys[%d] (%q) labyrinth.dead_end_message requires labyrinth.dead_end_page > 0", i, d.ID)
				}
				if utf8.RuneCountInString(d.Labyrinth.DeadEndMessage) > maxLabyrinthDeadEndMsgLen {
					return fmt.Errorf("decoys[%d] (%q) labyrinth.dead_end_message length %d exceeds maximum of %d characters", i, d.ID, utf8.RuneCountInString(d.Labyrinth.DeadEndMessage), maxLabyrinthDeadEndMsgLen)
				}
			}
			if d.Labyrinth.DeadEndRetryAfterSeconds < 0 || d.Labyrinth.DeadEndRetryAfterSeconds > 3600 {
				return fmt.Errorf("decoys[%d] (%q) labyrinth.dead_end_retry_after_seconds %d must be between 0 and 3600", i, d.ID, d.Labyrinth.DeadEndRetryAfterSeconds)
			}
			if d.Labyrinth.DeadEndRetryAfterSeconds > 0 {
				if d.Labyrinth.DeadEndPage == 0 || (d.Labyrinth.DeadEndStatus != http.StatusTooManyRequests && d.Labyrinth.DeadEndStatus != http.StatusServiceUnavailable) {
					return fmt.Errorf("decoys[%d] (%q) labyrinth.dead_end_retry_after_seconds requires dead_end_page > 0 and dead_end_status 429 or 503", i, d.ID)
				}
			}
			for j, hp := range d.Labyrinth.HopPaths {
				if !strings.HasPrefix(hp, "/") || strings.ContainsAny(hp, "? \t\r\n") {
					return fmt.Errorf("decoys[%d] (%q) labyrinth.hop_paths[%d] %q must start with '/' and omit query strings/whitespace", i, d.ID, j, hp)
				}
			}
		}
		if len(d.Paths) == 0 {
			return fmt.Errorf("decoys[%d] (%q) must specify at least one path", i, d.ID)
		}
		switch d.SuccessStatus {
		case 0, http.StatusOK, http.StatusCreated, http.StatusAccepted:
		default:
			return fmt.Errorf("decoys[%d] (%q) success_status %d must be 200, 201, or 202", i, d.ID, d.SuccessStatus)
		}
		if d.ObserveOnly != nil && d.Type != "text_template" && d.Type != "json_template" {
			return fmt.Errorf("decoys[%d] (%q) observe_only is only valid for text_template or json_template decoys", i, d.ID)
		}
		if d.StatusCode != nil {
			if d.Type != "text_template" && d.Type != "json_template" {
				return fmt.Errorf("decoys[%d] (%q) status_code is only valid for text_template or json_template decoys", i, d.ID)
			}
			switch *d.StatusCode {
			case http.StatusOK, http.StatusBadRequest, http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusUnprocessableEntity:
			case http.StatusUnauthorized, http.StatusForbidden:
				if d.ObserveOnly == nil || !*d.ObserveOnly {
					return fmt.Errorf("decoys[%d] (%q) status_code %d requires observe_only: true so unverified first-hop error probes do not taint scanners", i, d.ID, *d.StatusCode)
				}
			default:
				return fmt.Errorf("decoys[%d] (%q) status_code %d must be 200, 400, 401, 403, 404, 405, or 422 (401/403 require observe_only: true)", i, d.ID, *d.StatusCode)
			}
		}
		if d.ReadOnly != nil {
			if d.Type != "text_template" && d.Type != "json_template" && d.Type != "bulk_export" {
				return fmt.Errorf("decoys[%d] (%q) read_only is only valid for text_template, json_template, or bulk_export decoys", i, d.ID)
			}
			if *d.ReadOnly && d.StatusCode != nil && (*d.StatusCode == http.StatusNotFound || *d.StatusCode == http.StatusMethodNotAllowed) {
				return fmt.Errorf("decoys[%d] (%q) read_only cannot be combined with status_code %d", i, d.ID, *d.StatusCode)
			}
		}
		if d.CaseInsensitive != nil && d.Type != "text_template" && d.Type != "json_template" && d.Type != "bulk_export" {
			return fmt.Errorf("decoys[%d] (%q) case_insensitive is only valid for text_template, json_template, or bulk_export decoys", i, d.ID)
		}
		if err := d.validateParamProbe(); err != nil {
			return fmt.Errorf("decoys[%d] (%q) %w", i, d.ID, err)
		}
		if d.AllowGetReadback != nil && d.Type != "stateful_shadow_crud" {
			return fmt.Errorf("decoys[%d] (%q) allow_get_readback is only valid for type stateful_shadow_crud", i, d.ID)
		}
		if d.HeadersOnly != nil {
			if d.Type != "stateful_shadow_crud" {
				return fmt.Errorf("decoys[%d] (%q) headers_only is only valid for type stateful_shadow_crud", i, d.ID)
			}
			if *d.HeadersOnly {
				if len(d.PersistFields) > 0 {
					return fmt.Errorf("decoys[%d] (%q) headers_only cannot be combined with persist_fields", i, d.ID)
				}
				if len(d.RequiredFields) > 0 {
					return fmt.Errorf("decoys[%d] (%q) headers_only cannot be combined with required_fields", i, d.ID)
				}
				if len(d.AllowedFieldValues) > 0 {
					return fmt.Errorf("decoys[%d] (%q) headers_only cannot be combined with allowed_field_values", i, d.ID)
				}
				if len(d.AllowedGraphQLFields) > 0 {
					return fmt.Errorf("decoys[%d] (%q) headers_only cannot be combined with allowed_graphql_fields", i, d.ID)
				}
				if d.ResponseFormat == "graphql" {
					return fmt.Errorf("decoys[%d] (%q) headers_only cannot be combined with response_format \"graphql\"", i, d.ID)
				}
			}
		}
		if d.WriteMethods != nil {
			if d.Type != "stateful_shadow_crud" {
				return fmt.Errorf("decoys[%d] (%q) write_methods is only valid for type stateful_shadow_crud", i, d.ID)
			}
			if len(d.WriteMethods) == 0 {
				return fmt.Errorf("decoys[%d] (%q) write_methods must contain at least one HTTP write method", i, d.ID)
			}
			for j, wm := range d.WriteMethods {
				switch wm {
				case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
				default:
					return fmt.Errorf("decoys[%d] (%q) write_methods[%d] %q must be POST, PUT, PATCH, or DELETE", i, d.ID, j, wm)
				}
				if slices.Contains(d.WriteMethods[:j], wm) {
					return fmt.Errorf("decoys[%d] (%q) write_methods contains duplicate method %q", i, d.ID, wm)
				}
			}
		}
		if d.RequiredHeaders != nil {
			if d.Type != "stateful_shadow_crud" {
				return fmt.Errorf("decoys[%d] (%q) required_headers is only valid for type stateful_shadow_crud", i, d.ID)
			}
			if len(d.RequiredHeaders) == 0 || len(d.RequiredHeaders) > 16 {
				return fmt.Errorf("decoys[%d] (%q) required_headers must contain 1..16 header names", i, d.ID)
			}
			var egReserved map[string]struct{}
			if p.EntityGraph.Enabled {
				egPrefix := strings.ToLower(cmp.Or(strings.TrimSpace(p.EntityGraph.HeaderPrefix), defaultEntityHeaderPrefix))
				egReserved = map[string]struct{}{
					egPrefix + "-hold":   {},
					egPrefix + "-reason": {},
					egPrefix + "-tx":     {},
				}
			}
			seenHdrs := make(map[string]struct{}, len(d.RequiredHeaders))
			for j, rawHdr := range d.RequiredHeaders {
				// Validate raw ASCII bytes BEFORE lowercasing so non-ASCII foldings (e.g. Kelvin U+212A) are rejected.
				if !isValidHTTPHeaderName(rawHdr) {
					return fmt.Errorf("decoys[%d] (%q) required_headers[%d] %q must be a valid HTTP header name (1..64 ASCII [A-Za-z0-9_-] chars)", i, d.ID, j, rawHdr)
				}
				h := strings.ToLower(rawHdr)
				if _, reserved := egReserved[h]; reserved {
					return fmt.Errorf("decoys[%d] (%q) required_headers[%d] %q conflicts with reserved entity_graph hold header", i, d.ID, j, rawHdr)
				}
				switch h {
				case "x-forwarded-proto", "x-envoy-external-address", "x-request-id", "x-forwarded-for",
					"x-forwarded-host", "x-forwarded-method", "x-forwarded-uri", "forwarded",
					"x-ja4", "x-tls-ja4", "cloudfront-viewer-ja4-fingerprint", MonitorTokenHeader, ScannerTokenHeader:
					return fmt.Errorf("decoys[%d] (%q) required_headers[%d] %q is populated or stripped by the proxy adapter and cannot be used to validate client header presence", i, d.ID, j, rawHdr)
				case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
					"proxy-connection", "te", "trailer", "transfer-encoding", "upgrade":
					return fmt.Errorf("decoys[%d] (%q) required_headers[%d] %q is a hop-by-hop header stripped before forwarding and cannot be used in required_headers", i, d.ID, j, rawHdr)
				}
				if _, dup := seenHdrs[h]; dup {
					return fmt.Errorf("decoys[%d] (%q) required_headers contains duplicate header %q", i, d.ID, h)
				}
				seenHdrs[h] = struct{}{}
			}
		}
		if d.RequiredFields != nil {
			if d.Type != "stateful_shadow_crud" {
				return fmt.Errorf("decoys[%d] (%q) required_fields is only valid for type stateful_shadow_crud", i, d.ID)
			}
			if len(d.RequiredFields) == 0 || len(d.RequiredFields) > 16 {
				return fmt.Errorf("decoys[%d] (%q) required_fields must contain 1..16 field names", i, d.ID)
			}
			seenFields := make(map[string]struct{}, len(d.RequiredFields))
			for j, rawField := range d.RequiredFields {
				if rawField != strings.TrimSpace(rawField) || rawField == "" || utf8.RuneCountInString(rawField) > 64 {
					return fmt.Errorf("decoys[%d] (%q) required_fields[%d] must be 1..64 chars without surrounding whitespace", i, d.ID, j)
				}
				if _, dup := seenFields[rawField]; dup {
					return fmt.Errorf("decoys[%d] (%q) required_fields contains duplicate field %q", i, d.ID, rawField)
				}
				seenFields[rawField] = struct{}{}
			}
		}
		if d.RequireSessionCookie != nil && d.Type != "stateful_shadow_crud" {
			return fmt.Errorf("decoys[%d] (%q) require_session_cookie is only valid for type stateful_shadow_crud", i, d.ID)
		}
		var allowedCTSet map[string]struct{}
		if d.AllowedContentTypes != nil {
			if d.Type != "stateful_shadow_crud" {
				return fmt.Errorf("decoys[%d] (%q) allowed_content_types is only valid for type stateful_shadow_crud", i, d.ID)
			}
			if len(d.AllowedContentTypes) == 0 || len(d.AllowedContentTypes) > 16 {
				return fmt.Errorf("decoys[%d] (%q) allowed_content_types must contain 1..16 MIME types", i, d.ID)
			}
			allowedCTSet = make(map[string]struct{}, len(d.AllowedContentTypes))
			for j, rawCT := range d.AllowedContentTypes {
				if rawCT != strings.TrimSpace(rawCT) || rawCT == "" || len(rawCT) > 128 || strings.ContainsAny(rawCT, "; \t\r\n") {
					return fmt.Errorf("decoys[%d] (%q) allowed_content_types[%d] %q must be a bare MIME type like application/json", i, d.ID, j, rawCT)
				}
				mediaType, params, err := mime.ParseMediaType(rawCT)
				if err != nil || len(params) > 0 || !strings.Contains(mediaType, "/") || !strings.EqualFold(mediaType, rawCT) {
					return fmt.Errorf("decoys[%d] (%q) allowed_content_types[%d] %q must be a bare MIME type like application/json", i, d.ID, j, rawCT)
				}
				if _, dup := allowedCTSet[mediaType]; dup {
					return fmt.Errorf("decoys[%d] (%q) allowed_content_types contains duplicate MIME type %q", i, d.ID, mediaType)
				}
				allowedCTSet[mediaType] = struct{}{}
			}
			if len(d.RequiredFields) > 0 {
				for ct := range allowedCTSet {
					if ct != "application/json" && ct != "application/x-www-form-urlencoded" {
						return fmt.Errorf("decoys[%d] (%q) required_fields cannot be combined with %s in allowed_content_types", i, d.ID, ct)
					}
				}
			}
			if d.ResponseFormat == "graphql" {
				if _, hasJSON := allowedCTSet["application/json"]; !hasJSON || len(allowedCTSet) > 1 {
					return fmt.Errorf("decoys[%d] (%q) response_format \"graphql\" requires allowed_content_types to contain only application/json when specified", i, d.ID)
				}
			}
		}
		if d.AllowedFieldValues != nil {
			if d.Type != "stateful_shadow_crud" {
				return fmt.Errorf("decoys[%d] (%q) allowed_field_values is only valid for type stateful_shadow_crud", i, d.ID)
			}
			for ct := range allowedCTSet {
				if ct != "application/json" && ct != "application/x-www-form-urlencoded" {
					return fmt.Errorf("decoys[%d] (%q) allowed_field_values cannot be combined with %s in allowed_content_types", i, d.ID, ct)
				}
			}
			if len(d.AllowedFieldValues) == 0 || len(d.AllowedFieldValues) > 16 {
				return fmt.Errorf("decoys[%d] (%q) allowed_field_values must contain 1..16 field entries", i, d.ID)
			}
			for fieldName, vals := range d.AllowedFieldValues {
				if fieldName != strings.TrimSpace(fieldName) || fieldName == "" || utf8.RuneCountInString(fieldName) > 64 {
					return fmt.Errorf("decoys[%d] (%q) allowed_field_values key %q must be 1..64 chars without surrounding whitespace", i, d.ID, fieldName)
				}
				if len(vals) == 0 || len(vals) > 32 {
					return fmt.Errorf("decoys[%d] (%q) allowed_field_values.%s must contain 1..32 allowed values", i, d.ID, fieldName)
				}
				seenVals := make(map[string]struct{}, len(vals))
				for j, v := range vals {
					if v != strings.TrimSpace(v) || v == "" || utf8.RuneCountInString(v) > 64 {
						return fmt.Errorf("decoys[%d] (%q) allowed_field_values.%s[%d] must be 1..64 chars without surrounding whitespace", i, d.ID, fieldName, j)
					}
					if _, dup := seenVals[v]; dup {
						return fmt.Errorf("decoys[%d] (%q) allowed_field_values.%s contains duplicate value %q", i, d.ID, fieldName, v)
					}
					seenVals[v] = struct{}{}
				}
			}
		}
		if d.ResponseFormat != "" {
			if d.Type != "stateful_shadow_crud" {
				return fmt.Errorf("decoys[%d] (%q) response_format is only valid for type stateful_shadow_crud", i, d.ID)
			}
			switch d.ResponseFormat {
			case "json", "graphql":
			default:
				return fmt.Errorf("decoys[%d] (%q) response_format %q must be \"json\" or \"graphql\"", i, d.ID, d.ResponseFormat)
			}
			if d.ResponseFormat == "graphql" {
				if d.SuccessStatus != 0 && d.SuccessStatus != http.StatusOK {
					return fmt.Errorf("decoys[%d] (%q) response_format \"graphql\" requires success_status 200 (or omitted)", i, d.ID)
				}
				if len(d.PersistFields) > 0 {
					return fmt.Errorf("decoys[%d] (%q) response_format \"graphql\" cannot be combined with persist_fields", i, d.ID)
				}
				if len(d.RequiredFields) > 0 {
					return fmt.Errorf("decoys[%d] (%q) response_format \"graphql\" cannot be combined with required_fields", i, d.ID)
				}
				if len(d.AllowedFieldValues) > 0 {
					return fmt.Errorf("decoys[%d] (%q) response_format \"graphql\" cannot be combined with allowed_field_values", i, d.ID)
				}
			}
		}
		if d.AllowedGraphQLFields != nil {
			if d.Type != "stateful_shadow_crud" {
				return fmt.Errorf("decoys[%d] (%q) allowed_graphql_fields is only valid for type stateful_shadow_crud", i, d.ID)
			}
			if d.ResponseFormat != "graphql" {
				return fmt.Errorf("decoys[%d] (%q) allowed_graphql_fields requires response_format \"graphql\"", i, d.ID)
			}
			if len(d.AllowedGraphQLFields) == 0 || len(d.AllowedGraphQLFields) > 32 {
				return fmt.Errorf("decoys[%d] (%q) allowed_graphql_fields must contain 1..32 GraphQL field names", i, d.ID)
			}
			seenGQLFields := make(map[string]struct{}, len(d.AllowedGraphQLFields))
			for j, gf := range d.AllowedGraphQLFields {
				if !isValidGraphQLFieldIdentifier(gf) {
					return fmt.Errorf("decoys[%d] (%q) allowed_graphql_fields[%d] %q must be a non-introspection GraphQL identifier (1..64 ASCII [A-Za-z_][A-Za-z0-9_]*)", i, d.ID, j, gf)
				}
				if _, dup := seenGQLFields[gf]; dup {
					return fmt.Errorf("decoys[%d] (%q) allowed_graphql_fields contains duplicate field %q", i, d.ID, gf)
				}
				seenGQLFields[gf] = struct{}{}
			}
		}
		claimPaths := make(map[string]struct{}, len(d.Paths))
		for _, dp := range d.Paths {
			if !strings.HasPrefix(dp, "/") || strings.ContainsAny(dp, "? \t\r\n") {
				return fmt.Errorf("decoys[%d] (%q) path %q must start with '/' and omit query strings/whitespace", i, d.ID, dp)
			}
			isInteractiveTrap := d.Type == "synthetic_auth_trap" || d.Type == "synthetic_graphql_trap" || d.Type == "synthetic_mcp_trap" || d.Type == "synthetic_cloud_trap" || d.Type == "synthetic_registry_trap" || d.Type == "synthetic_llm_trap" || d.Type == "intent_probe" || d.Type == "shibboleth_tripwire" || d.Type == "crypto_puzzle_trap"
			if isInteractiveTrap {
				if strings.ContainsRune(dp, '#') {
					return fmt.Errorf("decoys[%d] (%q) path %q must not contain '#' fragments", i, d.ID, dp)
				}
				if _, err := url.PathUnescape(dp); err != nil {
					return fmt.Errorf("decoys[%d] (%q) path %q contains an invalid percent-escape: %w", i, d.ID, dp, err)
				}
			}
			norm, _ := normalizePath(dp)
			if isInteractiveTrap && strings.ContainsAny(norm, "?#") {
				return fmt.Errorf("decoys[%d] (%q) path %q must not decode to query or fragment delimiters", i, d.ID, dp)
			}
			claimPaths[norm] = struct{}{}
		}
		if d.Type == "paginated_labyrinth" {
			for _, hp := range d.labyrinthHopPaths() {
				norm, _ := normalizePath(hp)
				claimPaths[norm] = struct{}{}
			}
		}
		if d.Type == "synthetic_auth_trap" {
			readPaths := []string{"/api/internal/admin/session"}
			if d.SyntheticAuth != nil && len(d.SyntheticAuth.ProtectedReadPaths) > 0 {
				readPaths = d.SyntheticAuth.ProtectedReadPaths
			}
			for j, rawRP := range readPaths {
				if !strings.HasPrefix(rawRP, "/") || strings.ContainsAny(rawRP, "?# \t\r\n") {
					return fmt.Errorf("decoys[%d] (%q) synthetic_auth.protected_read_paths[%d] %q must start with '/' and omit query strings/fragments/whitespace", i, d.ID, j, rawRP)
				}
				rpNorm, _ := normalizePath(rawRP)
				if strings.ContainsAny(rpNorm, "?#") {
					return fmt.Errorf("decoys[%d] (%q) synthetic_auth.protected_read_paths[%d] %q must not decode to query or fragment delimiters", i, d.ID, j, rawRP)
				}
				if _, dupInSelf := claimPaths[rpNorm]; dupInSelf {
					return fmt.Errorf("decoys[%d] (%q) synthetic_auth.protected_read_paths[%d] %q duplicates another path on the same decoy", i, d.ID, j, rpNorm)
				}
				claimPaths[rpNorm] = struct{}{}
				secondaryDecoyPaths[rpNorm] = d.ID
			}
		}
		if d.Type == "synthetic_mcp_trap" && d.SyntheticMCP != nil {
			for j, rawAP := range d.SyntheticMCP.A2APaths {
				apNorm, _ := normalizePath(strings.TrimSpace(rawAP))
				if _, dupInSelf := claimPaths[apNorm]; dupInSelf {
					return fmt.Errorf("decoys[%d] (%q) synthetic_mcp.a2a_paths[%d] %q duplicates another path on the same decoy", i, d.ID, j, apNorm)
				}
				claimPaths[apNorm] = struct{}{}
			}
		}
		if d.Type == "synthetic_cloud_trap" {
			presignPaths := []string{defaultSyntheticCloudPresignPath}
			if d.SyntheticCloud != nil && len(d.SyntheticCloud.PresignPaths) > 0 {
				presignPaths = d.SyntheticCloud.PresignPaths
			}
			for j, rawPP := range presignPaths {
				if !strings.HasPrefix(rawPP, "/") || strings.ContainsAny(rawPP, "?#\\ \t\r\n") {
					return fmt.Errorf("decoys[%d] (%q) synthetic_cloud.presign_paths[%d] %q must start with '/' and omit query strings/fragments/backslashes/whitespace", i, d.ID, j, rawPP)
				}
				if _, err := url.PathUnescape(rawPP); err != nil {
					return fmt.Errorf("decoys[%d] (%q) synthetic_cloud.presign_paths[%d] %q contains an invalid percent-escape: %w", i, d.ID, j, rawPP, err)
				}
				ppNorm, _ := normalizePath(rawPP)
				if strings.ContainsAny(ppNorm, "?#\\") {
					return fmt.Errorf("decoys[%d] (%q) synthetic_cloud.presign_paths[%d] %q must not decode to query, fragment, or backslash delimiters", i, d.ID, j, rawPP)
				}
				if _, dupInSelf := claimPaths[ppNorm]; dupInSelf {
					return fmt.Errorf("decoys[%d] (%q) synthetic_cloud.presign_paths[%d] %q duplicates another path on the same decoy", i, d.ID, j, ppNorm)
				}
				claimPaths[ppNorm] = struct{}{}
				secondaryDecoyPaths[ppNorm] = d.ID
			}
		}
		if d.Type == "crypto_puzzle_trap" {
			rt := buildCryptoPuzzleRuntime(i, d)
			if rt.verifyPath != "" {
				if _, dupInSelf := claimPaths[rt.verifyPath]; dupInSelf {
					return fmt.Errorf("decoys[%d] (%q) crypto_puzzle.verify_path %q duplicates another path on the same decoy", i, d.ID, rt.verifyPath)
				}
				claimPaths[rt.verifyPath] = struct{}{}
				secondaryDecoyPaths[rt.verifyPath] = d.ID
			}
		}
		if d.Type == "intent_probe" {
			cbPath := defaultIntentProbeCallbackPath
			if d.IntentProbe != nil && strings.TrimSpace(d.IntentProbe.CallbackPath) != "" {
				cbPath = strings.TrimSpace(d.IntentProbe.CallbackPath)
			}
			if len(cbPath) < minIntentProbeCallbackPathLen || len(cbPath) > maxIntentProbeCallbackPathLen {
				return fmt.Errorf("decoys[%d] (%q) intent_probe.callback_path length %d must be between %d and %d characters", i, d.ID, len(cbPath), minIntentProbeCallbackPathLen, maxIntentProbeCallbackPathLen)
			}
			if !isValidIntentProbeCallbackPath(cbPath) {
				return fmt.Errorf("decoys[%d] (%q) intent_probe.callback_path %q must start with a single '/' and contain only safe ASCII URL path characters (no braces, query, fragment, quotes, angle brackets, whitespace, or backslashes)", i, d.ID, cbPath)
			}
			unescapedCB, err := url.PathUnescape(cbPath)
			if err != nil {
				return fmt.Errorf("decoys[%d] (%q) intent_probe.callback_path %q contains an invalid percent-escape: %w", i, d.ID, cbPath, err)
			}
			if hasDotPathSegment(cbPath) || hasDotPathSegment(unescapedCB) {
				return fmt.Errorf("decoys[%d] (%q) intent_probe.callback_path %q must not contain dot segments", i, d.ID, cbPath)
			}
			cbNorm, _ := normalizePath(cbPath)
			if strings.ContainsAny(cbNorm, "?#\\") {
				return fmt.Errorf("decoys[%d] (%q) intent_probe.callback_path %q must not decode to query, fragment, or backslash delimiters", i, d.ID, cbPath)
			}
			if _, dupInSelf := claimPaths[cbNorm]; dupInSelf {
				return fmt.Errorf("decoys[%d] (%q) intent_probe.callback_path %q duplicates a bait path on the same decoy", i, d.ID, cbNorm)
			}
			claimPaths[cbNorm] = struct{}{}
			intentProbeCallbacks[cbNorm] = d.ID
		}
		if d.Type == "shibboleth_tripwire" && d.ShibbolethTripwire != nil {
			if op := strings.TrimSpace(d.ShibbolethTripwire.OpenAPIPath); op != "" {
				opNorm, _ := normalizePath(op)
				claimPaths[opNorm] = struct{}{}
			}
			for _, sec := range []struct {
				field string
				raw   string
			}{
				{"log_path", d.ShibbolethTripwire.LogPath},
				{"api_path", d.ShibbolethTripwire.APIPath},
				{"timeout_probe_path", d.ShibbolethTripwire.TimeoutProbePath},
			} {
				trimmed := strings.TrimSpace(sec.raw)
				if trimmed == "" {
					continue
				}
				secNorm, _ := normalizePath(trimmed)
				if _, dupInSelf := claimPaths[secNorm]; dupInSelf {
					return fmt.Errorf("decoys[%d] (%q) shibboleth_tripwire.%s %q duplicates another path on the same decoy", i, d.ID, sec.field, secNorm)
				}
				claimPaths[secNorm] = struct{}{}
				secondaryDecoyPaths[secNorm] = d.ID
			}
		}
		if p.DecoyVHost.Enabled && p.DecoyVHost.servesRobotsTxt() {
			if _, hasRobots := claimPaths["/robots.txt"]; hasRobots {
				return fmt.Errorf("decoys[%d] (%q) %s must not claim reserved /robots.txt when decoy_vhost serves robots.txt", i, d.ID, d.Type)
			}
		}
		for norm := range claimPaths {
			if owner, dup := decoyPathOwner[norm]; dup {
				return fmt.Errorf("decoys[%d] (%q) path %q collides with decoy %q", i, d.ID, norm, owner)
			}
			decoyPathOwner[norm] = d.ID
			if d.Type != "stateful_shadow_crud" && intentProbeCallbacks[norm] == "" && secondaryDecoyPaths[norm] == "" {
				entryDecoyTypeByPath[norm] = d.Type
			}
			for _, sp := range p.Routing.StaticPrefixes {
				if strings.HasPrefix(norm, sp) {
					return fmt.Errorf("decoys[%d] (%q) path %q is shadowed by routing.static_prefixes entry %q", i, d.ID, norm, sp)
				}
			}
			if d.Type == "near_miss_gate" || d.Type == "synthetic_auth_trap" || d.Type == "synthetic_graphql_trap" || d.Type == "synthetic_mcp_trap" || d.Type == "synthetic_cloud_trap" || d.Type == "synthetic_registry_trap" || d.Type == "synthetic_llm_trap" || d.Type == "intent_probe" || d.Type == "shibboleth_tripwire" || d.Type == "crypto_puzzle_trap" || (d.HeadersOnly != nil && *d.HeadersOnly) {
				headersOnlyNoReadback := d.Type == "stateful_shadow_crud" && d.HeadersOnly != nil && *d.HeadersOnly && d.AllowGetReadback != nil && !*d.AllowGetReadback
				for _, pw := range p.Routing.ProtectedWrites {
					if headersOnlyNoReadback && (strings.EqualFold(pw.Method, http.MethodGet) || strings.EqualFold(pw.Method, http.MethodHead)) {
						continue
					}
					pwNorm, _ := normalizePath(pw.Path)
					if pwNorm == norm {
						return fmt.Errorf("decoys[%d] (%q) %s path %q collides with routing.protected_writes path %q", i, d.ID, d.Type, norm, pw.Path)
					}
					if isTemplatePath(pwNorm) {
						if segs, err := parseTemplateSegments(pwNorm); err == nil && matchTemplateSegments(segs, norm) {
							return fmt.Errorf("decoys[%d] (%q) %s path %q collides with routing.protected_writes template %q", i, d.ID, d.Type, norm, pw.Path)
						}
					}
				}
			}
			if d.Type == "synthetic_auth_trap" || d.Type == "synthetic_graphql_trap" || d.Type == "synthetic_mcp_trap" || d.Type == "synthetic_cloud_trap" || d.Type == "synthetic_registry_trap" || d.Type == "synthetic_llm_trap" || d.Type == "intent_probe" || d.Type == "shibboleth_tripwire" || d.Type == "crypto_puzzle_trap" {
				for _, fr := range p.Routing.FormRenderRoutes {
					frNorm, _ := normalizePath(fr)
					if frNorm == norm {
						return fmt.Errorf("decoys[%d] (%q) %s path %q collides with routing.form_render_routes entry %q", i, d.ID, d.Type, norm, fr)
					}
				}
				for _, fp := range p.Routing.FormRenderPrefixes {
					if strings.HasPrefix(norm, fp) {
						return fmt.Errorf("decoys[%d] (%q) %s path %q collides with routing.form_render_prefixes entry %q", i, d.ID, d.Type, norm, fp)
					}
				}
				for _, ta := range p.Routing.TrackedActions {
					taNorm, _ := normalizePath(ta.Path)
					if taNorm == norm {
						return fmt.Errorf("decoys[%d] (%q) %s path %q collides with routing.tracked_actions path %q", i, d.ID, d.Type, norm, ta.Path)
					}
					if isTemplatePath(taNorm) {
						if segs, err := parseTemplateSegments(taNorm); err == nil && matchTemplateSegments(segs, norm) {
							return fmt.Errorf("decoys[%d] (%q) %s path %q collides with routing.tracked_actions template %q", i, d.ID, d.Type, norm, ta.Path)
						}
					}
				}
			}
		}
	}
	hasLabyrinthDecoy := false
	for _, d := range p.Decoys {
		if d.Type == "paginated_labyrinth" && (d.Labyrinth == nil || !isPrefixLabyrinthFormat(d.Labyrinth.Format)) {
			hasLabyrinthDecoy = true
			break
		}
	}
	if err := validatePrefixDecoys(p, decoyPathOwner, hasLabyrinthDecoy); err != nil {
		return err
	}
	// Reject duplicate or conflicting canonical keys for opt-in case_insensitive decoys so pack
	// ordering never changes which decoy owns /WEB.CONFIG or preempts an exact-path/prefix decoy.
	ciOwners := make(map[string]string)
	for i, d := range p.Decoys {
		if d.CaseInsensitive == nil || !*d.CaseInsensitive {
			continue
		}
		if d.Type == "text_template" && strings.TrimSpace(d.Body) == string(gitLooseObjectPlaceholder) {
			return fmt.Errorf("decoys[%d] (%q) case_insensitive is not supported for git loose-object prefix templates", i, d.ID)
		}
		for _, rawP := range d.Paths {
			norm, _ := normalizePath(rawP)
			key := canonicalLowerDecoyKey(norm)
			if prev, dup := ciOwners[key]; dup && prev != d.ID {
				return fmt.Errorf("decoys[%d] (%q) case_insensitive path %q collides with case_insensitive decoy %q", i, d.ID, norm, prev)
			}
			for _, sp := range p.Routing.StaticPrefixes {
				if strings.HasPrefix(key, strings.ToLower(sp)) {
					return fmt.Errorf("decoys[%d] (%q) case_insensitive path %q is shadowed by routing.static_prefixes entry %q", i, d.ID, norm, sp)
				}
			}
			ciOwners[key] = d.ID
		}
	}
	if len(ciOwners) > 0 {
		for exactPath, owner := range decoyPathOwner {
			if ciOwner, hit := ciOwners[canonicalLowerDecoyKey(exactPath)]; hit && ciOwner != owner {
				return fmt.Errorf("decoy %q path %q collides with case_insensitive decoy %q", owner, exactPath, ciOwner)
			}
		}
		for _, d := range p.Decoys {
			if d.Type != "paginated_labyrinth" || d.Labyrinth == nil || !isPrefixLabyrinthFormat(d.Labyrinth.Format) {
				continue
			}
			for _, rawP := range d.Paths {
				pref, _ := normalizePath(rawP)
				if pref == "/" {
					continue
				}
				lowPref := strings.ToLower(pref) + "/"
				for ciKey, ciOwner := range ciOwners {
					if ciOwner != d.ID && strings.HasPrefix(ciKey, lowPref) {
						return fmt.Errorf("case_insensitive decoy %q path %q collides with prefix decoy %q (%q)", ciOwner, ciKey, d.ID, pref)
					}
				}
			}
		}
	}
	if err := validateResponseBreadcrumbs(p, decoyPathOwner, entryDecoyTypeByPath, secondaryDecoyPaths, intentProbeCallbacks, hasLabyrinthDecoy); err != nil {
		return err
	}
	hasCELLabyrinth := false
	for i, r := range p.Rules {
		if r.Action == CELActionLabyrinth {
			hasCELLabyrinth = true
		}
		if r.Action == CELActionDecoy {
			if _, ok := templateDecoyIDs[r.DecoyID]; !ok {
				return fmt.Errorf("rules[%d] (%q) references decoy_id %q which must match an existing text_template or json_template decoy", i, r.ID, r.DecoyID)
			}
		}
	}
	if !hasLabyrinthDecoy {
		for _, hp := range defaultWasterHopPaths {
			norm, _ := normalizePath(hp)
			for i, d := range p.Decoys {
				if d.Type != "near_miss_gate" && d.Type != "synthetic_auth_trap" && d.Type != "synthetic_graphql_trap" && d.Type != "synthetic_mcp_trap" && d.Type != "synthetic_cloud_trap" && d.Type != "synthetic_registry_trap" && d.Type != "synthetic_llm_trap" && d.Type != "intent_probe" && d.Type != "shibboleth_tripwire" && d.Type != "crypto_puzzle_trap" && (d.HeadersOnly == nil || !*d.HeadersOnly) {
					continue
				}
				for _, dp := range d.Paths {
					if dpNorm, _ := normalizePath(dp); dpNorm == norm {
						return fmt.Errorf("decoys[%d] (%q) %s path %q collides with implicit default labyrinth hop %q (declare an explicit paginated_labyrinth decoy with non-overlapping hop_paths)", i, d.ID, d.Type, dpNorm, norm)
					}
				}
				if d.Type == "synthetic_auth_trap" && d.SyntheticAuth != nil {
					for _, rp := range d.SyntheticAuth.ProtectedReadPaths {
						if rpNorm, _ := normalizePath(rp); rpNorm == norm {
							return fmt.Errorf("decoys[%d] (%q) synthetic_auth.protected_read_paths entry %q collides with implicit default labyrinth hop %q", i, d.ID, rpNorm, norm)
						}
					}
				}
				if d.Type == "synthetic_mcp_trap" && d.SyntheticMCP != nil {
					for _, rawAP := range d.SyntheticMCP.A2APaths {
						if apNorm, _ := normalizePath(strings.TrimSpace(rawAP)); apNorm == norm {
							return fmt.Errorf("decoys[%d] (%q) synthetic_mcp.a2a_paths entry %q collides with implicit default labyrinth hop %q", i, d.ID, apNorm, norm)
						}
					}
				}
				if d.Type == "synthetic_cloud_trap" {
					presignPaths := []string{defaultSyntheticCloudPresignPath}
					if d.SyntheticCloud != nil && len(d.SyntheticCloud.PresignPaths) > 0 {
						presignPaths = d.SyntheticCloud.PresignPaths
					}
					for _, pp := range presignPaths {
						if ppNorm, _ := normalizePath(pp); ppNorm == norm {
							return fmt.Errorf("decoys[%d] (%q) synthetic_cloud.presign_paths entry %q collides with implicit default labyrinth hop %q", i, d.ID, ppNorm, norm)
						}
					}
				}
				if d.Type == "intent_probe" {
					cbPath := defaultIntentProbeCallbackPath
					if d.IntentProbe != nil && strings.TrimSpace(d.IntentProbe.CallbackPath) != "" {
						cbPath = strings.TrimSpace(d.IntentProbe.CallbackPath)
					}
					if cbNorm, _ := normalizePath(cbPath); cbNorm == norm {
						return fmt.Errorf("decoys[%d] (%q) intent_probe.callback_path %q collides with implicit default labyrinth hop %q", i, d.ID, cbNorm, norm)
					}
				}
				if d.Type == "crypto_puzzle_trap" {
					rt := buildCryptoPuzzleRuntime(i, d)
					if rt.verifyPath != "" && rt.verifyPath == norm {
						return fmt.Errorf("decoys[%d] (%q) crypto_puzzle.verify_path %q collides with implicit default labyrinth hop %q", i, d.ID, rt.verifyPath, norm)
					}
				}
				if d.Type == "shibboleth_tripwire" && d.ShibbolethTripwire != nil {
					for _, sp := range []string{
						d.ShibbolethTripwire.OpenAPIPath,
						d.ShibbolethTripwire.LogPath,
						d.ShibbolethTripwire.APIPath,
						d.ShibbolethTripwire.TimeoutProbePath,
					} {
						if trimmed := strings.TrimSpace(sp); trimmed != "" {
							if sNorm, _ := normalizePath(trimmed); sNorm == norm {
								return fmt.Errorf("decoys[%d] (%q) shibboleth_tripwire path %q collides with implicit default labyrinth hop %q", i, d.ID, sNorm, norm)
							}
						}
					}
				}
			}
		}
	}
	if hasCELLabyrinth && !hasLabyrinthDecoy {
		for _, hp := range defaultWasterHopPaths {
			norm, _ := normalizePath(hp)
			for _, sp := range p.Routing.StaticPrefixes {
				if strings.HasPrefix(norm, sp) {
					return fmt.Errorf("implicit CEL labyrinth hop %q is shadowed by routing.static_prefixes entry %q (declare a paginated_labyrinth decoy with non-static hop_paths)", norm, sp)
				}
			}
		}
	}
	if fp := p.Session.CDNFormProof; fp.Enabled {
		mintNorm, _ := normalizePath(cmp.Or(strings.TrimSpace(fp.MintPath), defaultCDNProofMintPath))
		for _, sp := range p.Routing.StaticPrefixes {
			if strings.HasPrefix(mintNorm, sp) {
				return fmt.Errorf("session.cdn_form_proof.mint_path %q is shadowed by routing.static_prefixes entry %q", mintNorm, sp)
			}
		}
		for _, fr := range p.Routing.FormRenderRoutes {
			if norm, _ := normalizePath(fr); norm == mintNorm {
				return fmt.Errorf("session.cdn_form_proof.mint_path %q collides with routing.form_render_routes entry %q", mintNorm, fr)
			}
		}
		for _, fpPrefix := range p.Routing.FormRenderPrefixes {
			if strings.HasPrefix(mintNorm, fpPrefix) {
				return fmt.Errorf("session.cdn_form_proof.mint_path %q collides with routing.form_render_prefixes entry %q", mintNorm, fpPrefix)
			}
		}
		if owner, dup := decoyPathOwner[mintNorm]; dup {
			return fmt.Errorf("session.cdn_form_proof.mint_path %q collides with decoy %q", mintNorm, owner)
		}
		if !hasLabyrinthDecoy {
			for _, hp := range defaultWasterHopPaths {
				if norm, _ := normalizePath(hp); norm == mintNorm {
					return fmt.Errorf("session.cdn_form_proof.mint_path %q collides with default labyrinth hop %q", mintNorm, norm)
				}
			}
		}
		mintCanon := canonicalTemplateKey(http.MethodGet, mintNorm)
		if _, dup := seenProtectedCanon[mintCanon]; dup {
			return fmt.Errorf("session.cdn_form_proof.mint_path %q collides with GET routing.protected_writes route", mintNorm)
		}
		if _, dup := trackedByCanon[mintCanon]; dup {
			return fmt.Errorf("session.cdn_form_proof.mint_path %q collides with GET routing.tracked_actions route", mintNorm)
		}
		for i, pw := range p.Routing.ProtectedWrites {
			if !strings.EqualFold(pw.Method, http.MethodGet) {
				continue
			}
			norm, _ := normalizePath(pw.Path)
			if isTemplatePath(norm) {
				if segs, err := parseTemplateSegments(norm); err == nil && matchTemplateSegments(segs, mintNorm) {
					return fmt.Errorf("session.cdn_form_proof.mint_path %q collides with GET routing.protected_writes[%d] template %q", mintNorm, i, pw.Path)
				}
			}
		}
		for i, ta := range p.Routing.TrackedActions {
			if !strings.EqualFold(ta.Method, http.MethodGet) {
				continue
			}
			norm, _ := normalizePath(ta.Path)
			if isTemplatePath(norm) {
				if segs, err := parseTemplateSegments(norm); err == nil && matchTemplateSegments(segs, mintNorm) {
					return fmt.Errorf("session.cdn_form_proof.mint_path %q collides with GET routing.tracked_actions[%d] template %q", mintNorm, i, ta.Path)
				}
			}
		}
	}
	if conflict := policyHeaderConflict(p, MonitorTokenHeader); conflict != "" {
		return fmt.Errorf("reserved monitor header %q conflicts with %s", MonitorTokenHeader, conflict)
	}
	if conflict := policyHeaderConflict(p, ScannerTokenHeader); conflict != "" {
		return fmt.Errorf("reserved scanner allowlist header %q conflicts with %s", ScannerTokenHeader, conflict)
	}
	if len(p.Session.MonitorPaths) > 32 {
		return errors.New("session.monitor_paths must contain at most 32 paths")
	}
	seenMonitorPaths := make(map[string]struct{}, len(p.Session.MonitorPaths))
	for i, rawMP := range p.Session.MonitorPaths {
		if !strings.HasPrefix(rawMP, "/") || strings.ContainsAny(rawMP, "?# \t\r\n") {
			return fmt.Errorf("session.monitor_paths[%d] %q must start with '/' and omit query strings, fragments, and whitespace", i, rawMP)
		}
		mpNorm, suspicious := normalizePath(rawMP)
		if suspicious || mpNorm != rawMP {
			return fmt.Errorf("session.monitor_paths[%d] %q must be a canonical normalized path", i, rawMP)
		}
		if strings.HasSuffix(strings.ToLower(mpNorm), ".map") {
			return fmt.Errorf("session.monitor_paths[%d] %q must not target .map source-map routes", i, rawMP)
		}
		for _, sp := range p.Routing.StaticPrefixes {
			if strings.HasPrefix(mpNorm, sp) {
				return fmt.Errorf("session.monitor_paths[%d] %q is shadowed by routing.static_prefixes entry %q", i, rawMP, sp)
			}
		}
		if _, dup := seenMonitorPaths[mpNorm]; dup {
			return fmt.Errorf("session.monitor_paths[%d] %q duplicates an earlier entry", i, rawMP)
		}
		seenMonitorPaths[mpNorm] = struct{}{}
		if p.Session.CDNFormProof.Enabled {
			mintNorm, _ := normalizePath(cmp.Or(strings.TrimSpace(p.Session.CDNFormProof.MintPath), defaultCDNProofMintPath))
			if mpNorm == mintNorm {
				return fmt.Errorf("session.monitor_paths[%d] %q collides with session.cdn_form_proof.mint_path %q", i, rawMP, mintNorm)
			}
		}
		if owner, dup := decoyPathOwner[mpNorm]; dup {
			return fmt.Errorf("session.monitor_paths[%d] %q collides with decoy %q", i, rawMP, owner)
		}
		if !hasLabyrinthDecoy {
			for _, hp := range defaultWasterHopPaths {
				if norm, _ := normalizePath(hp); norm == mpNorm {
					return fmt.Errorf("session.monitor_paths[%d] %q collides with default labyrinth hop %q", i, rawMP, norm)
				}
			}
		}
		for j, pw := range p.Routing.ProtectedWrites {
			pwNorm, _ := normalizePath(pw.Path)
			if pwNorm == mpNorm {
				return fmt.Errorf("session.monitor_paths[%d] %q collides with routing.protected_writes[%d] path %q", i, rawMP, j, pw.Path)
			}
			if isTemplatePath(pwNorm) {
				if segs, err := parseTemplateSegments(pwNorm); err == nil && matchTemplateSegments(segs, mpNorm) {
					return fmt.Errorf("session.monitor_paths[%d] %q collides with routing.protected_writes[%d] template %q", i, rawMP, j, pw.Path)
				}
			}
		}
		for j, ta := range p.Routing.TrackedActions {
			taNorm, _ := normalizePath(ta.Path)
			if taNorm == mpNorm {
				return fmt.Errorf("session.monitor_paths[%d] %q collides with routing.tracked_actions[%d] path %q", i, rawMP, j, ta.Path)
			}
			if isTemplatePath(taNorm) {
				if segs, err := parseTemplateSegments(taNorm); err == nil && matchTemplateSegments(segs, mpNorm) {
					return fmt.Errorf("session.monitor_paths[%d] %q collides with routing.tracked_actions[%d] template %q", i, rawMP, j, ta.Path)
				}
			}
		}
	}
	if err := validateStructuredRubrics(p.StructuredRubrics); err != nil {
		return err
	}
	return nil
}

func validateStructuredRubrics(rubrics map[string]StructuredRubricSpec) error {
	if len(rubrics) == 0 {
		return nil
	}
	const (
		maxRubricInstrRunes    = 4096
		maxRubricCriteriaRunes = 2048
	)
	requiredFactual := [3]string{
		"mutation_chain_risk",
		"automated_repair_or_probe",
		"cross_account_campaign",
	}
	expectedArchetypes := [3]string{
		"normal_or_hard_negative_human",
		"classic_script_bot",
		"llm_agent_campaign",
	}
	for _, reqFactual := range requiredFactual {
		if _, ok := rubrics[reqFactual]; !ok {
			return fmt.Errorf("structured_rubrics must include %q when specified", reqFactual)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(rubrics)) {
		spec := rubrics[key]
		if strings.TrimSpace(spec.Instructions) == "" {
			return fmt.Errorf("structured_rubrics.%s.instructions is required", key)
		}
		if utf8.RuneCountInString(spec.Instructions) > maxRubricInstrRunes {
			return fmt.Errorf("structured_rubrics.%s.instructions exceeds %d characters", key, maxRubricInstrRunes)
		}
		switch key {
		case "mutation_chain_risk", "automated_repair_or_probe", "cross_account_campaign":
			if spec.Type != "noul" {
				return fmt.Errorf("structured_rubrics.%s.type %q must be \"noul\"", key, spec.Type)
			}
			if spec.Criteria != nil {
				return fmt.Errorf("structured_rubrics.%s (type \"noul\") must not define criteria", key)
			}
		case "actor_archetype":
			if spec.Type != "choice" {
				return fmt.Errorf("structured_rubrics.actor_archetype.type %q must be \"choice\"", spec.Type)
			}
			if len(spec.Criteria) == 0 {
				return errors.New("structured_rubrics.actor_archetype.criteria is required")
			}
			for _, reqKey := range expectedArchetypes {
				cv, exists := spec.Criteria[reqKey]
				if !exists {
					return fmt.Errorf("structured_rubrics.actor_archetype.criteria must include %q", reqKey)
				}
				if strings.TrimSpace(cv) == "" {
					return fmt.Errorf("structured_rubrics.actor_archetype.criteria.%s must not be empty", reqKey)
				}
				if utf8.RuneCountInString(cv) > maxRubricCriteriaRunes {
					return fmt.Errorf("structured_rubrics.actor_archetype.criteria.%s exceeds %d characters", reqKey, maxRubricCriteriaRunes)
				}
			}
			for _, ck := range slices.Sorted(maps.Keys(spec.Criteria)) {
				if !slices.Contains(expectedArchetypes[:], ck) {
					return fmt.Errorf("structured_rubrics.actor_archetype.criteria.%s is not supported (expected normal_or_hard_negative_human, classic_script_bot, llm_agent_campaign)", ck)
				}
			}
		default:
			return fmt.Errorf("structured_rubrics.%s is not supported (expected mutation_chain_risk, automated_repair_or_probe, cross_account_campaign, or actor_archetype)", key)
		}
	}
	return nil
}

func validateEntityExtractSpecForRoute(spec *EntityExtractSpec, routeSegCount int, scope string) error {
	if spec == nil {
		return nil
	}
	fields := []struct {
		name string
		ex   *EntityExtractor
	}{
		{"account", spec.Account},
		{"destination", spec.Destination},
		{"credential", spec.Credential},
		{"resource", spec.Resource},
		{"transaction_id", spec.TransactionID},
	}
	for _, f := range fields {
		if f.ex == nil {
			continue
		}
		if err := validateEntityExtractor(f.ex, routeSegCount, scope+"."+f.name); err != nil {
			return err
		}
	}
	if spec.SLSAVerified != nil {
		if err := validateBoolExtractor(spec.SLSAVerified, scope+".slsa_verified"); err != nil {
			return err
		}
	}
	if spec.CITrusted != nil {
		if err := validateBoolExtractor(spec.CITrusted, scope+".ci_trusted"); err != nil {
			return err
		}
	}
	return nil
}

func validatePublicAccountlessExtract(spec *EntityExtractSpec, scope string) error {
	if spec == nil {
		return nil
	}
	if spec.Account != nil {
		return fmt.Errorf("%s.account cannot be set when entity_graph.public_accountless is true", scope)
	}
	if spec.Destination != nil {
		return fmt.Errorf("%s.destination cannot be set when entity_graph.public_accountless is true", scope)
	}
	if spec.Credential != nil {
		return fmt.Errorf("%s.credential cannot be set when entity_graph.public_accountless is true", scope)
	}
	if spec.TransactionID != nil {
		return fmt.Errorf("%s.transaction_id cannot be set when entity_graph.public_accountless is true", scope)
	}
	if spec.SLSAVerified != nil || spec.CITrusted != nil {
		return fmt.Errorf("%s cannot set slsa_verified or ci_trusted when entity_graph.public_accountless is true", scope)
	}
	if spec.Resource != nil && spec.Resource.Exclusivity != EntityExclusivityShared {
		return fmt.Errorf("%s.resource.exclusivity must be \"shared\" when entity_graph.public_accountless is true", scope)
	}
	return nil
}

func validateEntityExtractor(ex *EntityExtractor, routeSegCount int, scope string) error {
	switch ex.Exclusivity {
	case "", EntityExclusivityExclusive, EntityExclusivityShared:
	default:
		return fmt.Errorf("%s.exclusivity %q must be \"exclusive\" or \"shared\"", scope, ex.Exclusivity)
	}
	switch ex.Normalize {
	case "", EntityNormalizeNone, EntityNormalizeLowercase, EntityNormalizeAlnumUpper, EntityNormalizeURL, EntityNormalizeDomain, EntityNormalizeRegistrableDomain:
	default:
		return fmt.Errorf("%s.normalize %q must be one of none, lowercase, alnum_upper, url, domain, registrable_domain", scope, ex.Normalize)
	}
	switch ex.From {
	case "header":
		if !isSafeToken(strings.TrimSpace(ex.Name)) {
			return fmt.Errorf("%s.name %q must be a valid HTTP header token", scope, ex.Name)
		}
		if ex.Path != "" || ex.Index != 0 || ex.Header != "" {
			return fmt.Errorf("%s (from=header) must only set name", scope)
		}
	case "query":
		name := strings.TrimSpace(ex.Name)
		if name == "" || len(name) > 64 || strings.ContainsAny(name, " \t\r\n") {
			return fmt.Errorf("%s.name %q must be a non-empty query parameter name (max 64 chars)", scope, ex.Name)
		}
		if ex.Path != "" || ex.Index != 0 || ex.Header != "" {
			return fmt.Errorf("%s (from=query) must only set name", scope)
		}
	case "json":
		if err := validateJSONExtractPath(ex.Path, scope+".path"); err != nil {
			return err
		}
		if ex.Name != "" || ex.Index != 0 || ex.Header != "" {
			return fmt.Errorf("%s (from=json) must only set path", scope)
		}
	case "path_segment":
		if ex.Index < 1 || ex.Index > maxPathSegmentIndex {
			return fmt.Errorf("%s.index %d must be between 1 and %d", scope, ex.Index, maxPathSegmentIndex)
		}
		if routeSegCount > 0 && ex.Index > routeSegCount {
			return fmt.Errorf("%s.index %d exceeds route segment count %d", scope, ex.Index, routeSegCount)
		}
		if ex.Name != "" || ex.Path != "" || ex.Header != "" {
			return fmt.Errorf("%s (from=path_segment) must only set index", scope)
		}
	case "jwt_claim":
		name := strings.TrimSpace(ex.Name)
		if name == "" || len(name) > 64 || strings.ContainsAny(name, " \t\r\n") {
			return fmt.Errorf("%s.name %q must be a non-empty JWT claim name (max 64 chars)", scope, ex.Name)
		}
		if ex.Header != "" && !isSafeToken(strings.TrimSpace(ex.Header)) {
			return fmt.Errorf("%s.header %q must be a valid HTTP header token", scope, ex.Header)
		}
		if ex.Path != "" || ex.Index != 0 {
			return fmt.Errorf("%s (from=jwt_claim) must not set path or index", scope)
		}
	default:
		return fmt.Errorf("%s.from %q must be one of header, json, path_segment, query, jwt_claim", scope, ex.From)
	}
	return nil
}

func validateBoolExtractor(bx *BoolExtractor, scope string) error {
	switch bx.From {
	case "header":
		if !isSafeToken(strings.TrimSpace(bx.Name)) {
			return fmt.Errorf("%s.name %q must be a valid HTTP header token", scope, bx.Name)
		}
		if bx.Path != "" {
			return fmt.Errorf("%s (from=header) must only set name", scope)
		}
	case "json":
		if err := validateJSONExtractPath(bx.Path, scope+".path"); err != nil {
			return err
		}
		if bx.Name != "" {
			return fmt.Errorf("%s (from=json) must only set path", scope)
		}
	default:
		return fmt.Errorf("%s.from %q must be header or json", scope, bx.From)
	}
	return nil
}

func validateJSONExtractPath(raw, scope string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 256 || strings.ContainsAny(trimmed, " \t\r\n") {
		return fmt.Errorf("%s %q must be a non-empty dot-separated JSON path", scope, raw)
	}
	parts := strings.Split(trimmed, ".")
	if len(parts) > maxJSONExtractPathSegments {
		return fmt.Errorf("%s %q exceeds maximum nesting depth of %d", scope, raw, maxJSONExtractPathSegments)
	}
	if slices.Contains(parts, "") {
		return fmt.Errorf("%s %q must not contain empty segments", scope, raw)
	}
	return nil
}

func validateEntityGraphConfig(cfg *EntityGraphConfig) error {
	if cfg == nil {
		return nil
	}
	if cfg.WindowSeconds != 0 && (cfg.WindowSeconds < 1 || cfg.WindowSeconds > maxEntityGraphWindowSeconds) {
		return fmt.Errorf("entity_graph.window_seconds %d must be between 1 and %d", cfg.WindowSeconds, maxEntityGraphWindowSeconds)
	}
	if cfg.MaxEntities != 0 && (cfg.MaxEntities < minEntityGraphMaxEntities || cfg.MaxEntities > maxEntityGraphMaxEntities) {
		return fmt.Errorf("entity_graph.max_entities %d must be between %d and %d", cfg.MaxEntities, minEntityGraphMaxEntities, maxEntityGraphMaxEntities)
	}
	if len(cfg.CedarPolicies) > maxEntityGraphCedarPolicies {
		return fmt.Errorf("entity_graph.cedar_policies count %d exceeds maximum of %d", len(cfg.CedarPolicies), maxEntityGraphCedarPolicies)
	}
	for i, cp := range cfg.CedarPolicies {
		if _, err := resolveCedarPolicyRel(cp); err != nil {
			return fmt.Errorf("entity_graph.cedar_policies[%d]: %w", i, err)
		}
	}
	switch cfg.HoldAction {
	case "", EntityHoldObserve, EntityHoldHeader, EntityHoldBlock, EntityHoldShadow:
	default:
		return fmt.Errorf("entity_graph.hold_action %q must be one of observe, header, block, shadow", cfg.HoldAction)
	}
	switch cfg.HoldStatus {
	case 0, http.StatusForbidden, http.StatusConflict, http.StatusUnprocessableEntity, http.StatusTooManyRequests:
	default:
		return fmt.Errorf("entity_graph.hold_status %d must be 403, 409, 422, or 429", cfg.HoldStatus)
	}
	if cfg.HeaderPrefix != "" && !isLowerHeaderPrefix(cfg.HeaderPrefix) {
		return fmt.Errorf("entity_graph.header_prefix %q must match ^[a-z][a-z0-9-]{1,31}$", cfg.HeaderPrefix)
	}
	return nil
}

func isValidHTTPHeaderName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		isLower := c >= 'a' && c <= 'z'
		isUpper := c >= 'A' && c <= 'Z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isUpper && !isDigit && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func isLowerHeaderPrefix(s string) bool {
	if len(s) < 2 || len(s) > 32 {
		return false
	}
	if s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// policyHeaderConflict reports whether p consumes lowerHdr in CDN form-proof mint/verify stages or
// entity-graph header/JWT extractors (so stripping a router-reserved origin-verify header never
// silently breaks another stage on the same policy or a sibling policy in the same Router).
func policyHeaderConflict(p *PolicySubset, lowerHdr string) string {
	if p == nil || lowerHdr == "" {
		return ""
	}
	if fp := p.Session.CDNFormProof; fp.Enabled {
		fpHdr := strings.ToLower(cmp.Or(strings.TrimSpace(fp.HeaderName), defaultCDNProofHeaderName))
		fpAttest := strings.ToLower(strings.TrimSpace(fp.AttestationHeader))
		if lowerHdr == fpHdr || (fpAttest != "" && lowerHdr == fpAttest) {
			return "session.cdn_form_proof headers"
		}
	}
	if p.Session.ASNHeader != "" && lowerHdr == strings.ToLower(strings.TrimSpace(p.Session.ASNHeader)) {
		return "session.asn_header"
	}
	if p.Session.IdentityHeader != "" && lowerHdr == strings.ToLower(strings.TrimSpace(p.Session.IdentityHeader)) {
		return "session.identity_header"
	}
	if p.Session.CredentialHeader != "" && lowerHdr == strings.ToLower(strings.TrimSpace(p.Session.CredentialHeader)) {
		return "session.credential_header"
	}
	checkExtract := func(ex *EntityExtractSpec, scope string) string {
		if ex == nil {
			return ""
		}
		for _, f := range []*EntityExtractor{ex.Account, ex.Destination, ex.Credential, ex.Resource, ex.TransactionID} {
			if f == nil {
				continue
			}
			if f.From == "header" && strings.ToLower(strings.TrimSpace(f.Name)) == lowerHdr {
				return scope + " header extractor"
			}
			if f.From == "jwt_claim" && strings.ToLower(cmp.Or(strings.TrimSpace(f.Header), "authorization")) == lowerHdr {
				return scope + " jwt_claim header"
			}
		}
		for _, b := range []*BoolExtractor{ex.SLSAVerified, ex.CITrusted} {
			if b != nil && b.From == "header" && strings.ToLower(strings.TrimSpace(b.Name)) == lowerHdr {
				return scope + " header extractor"
			}
		}
		return ""
	}
	for _, ta := range p.Routing.TrackedActions {
		if c := checkExtract(ta.Extract, "routing.tracked_actions"); c != "" {
			return c
		}
	}
	for _, pw := range p.Routing.ProtectedWrites {
		if c := checkExtract(pw.Extract, "routing.protected_writes"); c != "" {
			return c
		}
	}
	if lowerHdr == "x-auth-token" || lowerHdr == "x-admin-token" {
		for _, d := range p.Decoys {
			if d.Type == "synthetic_auth_trap" {
				return "synthetic_auth_trap credential headers"
			}
		}
	}
	for _, d := range p.Decoys {
		for _, rh := range d.RequiredHeaders {
			if strings.ToLower(strings.TrimSpace(rh)) == lowerHdr {
				return "decoys.required_headers"
			}
		}
	}
	return ""
}

func validateDecoyTokenPrefix(decoyIdx int, decoyID, fieldPath, rawPrefix string, maxLen int) error {
	tp := strings.TrimSpace(rawPrefix)
	if tp == "" {
		return nil
	}
	if len(tp) > maxLen || !isSafeToken(tp) {
		return fmt.Errorf("decoys[%d] (%q) %s %q must be a safe token up to %d chars", decoyIdx, decoyID, fieldPath, tp, maxLen)
	}
	if isHexByte(tp[len(tp)-1]) {
		return fmt.Errorf("decoys[%d] (%q) %s %q must end with a non-hex separator (e.g. '_' or '-') so canary replay extraction preserves a 12-hex boundary", decoyIdx, decoyID, fieldPath, tp)
	}
	if isUUIDFifthGroup(tp+"0123456789AB", len(tp)) {
		return fmt.Errorf("decoys[%d] (%q) %s %q forms a UUID-shaped token that skips cross-replica Valkey replay lookup", decoyIdx, decoyID, fieldPath, tp)
	}
	return nil
}

func isValidGraphQLFieldIdentifier(s string) bool {
	if len(s) == 0 || len(s) > 64 || strings.HasPrefix(s, "__") {
		return false
	}
	c0 := s[0]
	if (c0 < 'a' || c0 > 'z') && (c0 < 'A' || c0 > 'Z') && c0 != '_' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

func templateCanOverlapPrefix(tmplNorm, prefix string) bool {
	if !isTemplatePath(tmplNorm) {
		return false
	}
	tmplSegs, err := parseTemplateSegments(tmplNorm)
	if err != nil || len(tmplSegs) == 0 {
		return false
	}
	pfxSegs := strings.Split(strings.TrimPrefix(prefix, "/"), "/")
	if len(tmplSegs) < len(pfxSegs) {
		return false
	}
	for i, ps := range pfxSegs {
		ts := tmplSegs[i]
		if ts != "*" && ts != ps {
			return false
		}
	}
	return true
}

func rawPrefixOverlapsDecoyPrefix(rawPref, decoyPrefix string) bool {
	if rawPref == "" {
		return false
	}
	if rawPref == "/" {
		return true
	}
	// Runtime checks strings.HasPrefix(path, rawPref) for paths equal to decoyPrefix or decoyPrefix+"/*".
	return strings.HasPrefix(decoyPrefix, rawPref) ||
		strings.HasPrefix(decoyPrefix+"/", rawPref) ||
		strings.HasPrefix(rawPref, decoyPrefix+"/")
}

func validatePrefixDecoys(p *PolicySubset, decoyPathOwner map[string]string, hasJSONLabyrinth bool) error {
	type prefixSpec struct {
		decoyIdx int
		decoyID  string
		kind     string
		prefix   string
	}
	var prefixes []prefixSpec
	gitObjDecoyID := ""
	for i, d := range p.Decoys {
		if d.Type == "paginated_labyrinth" && d.Labyrinth != nil && isPrefixLabyrinthFormat(d.Labyrinth.Format) {
			for _, dp := range d.Paths {
				norm, _ := normalizePath(dp)
				if norm == "/" {
					return fmt.Errorf("decoys[%d] (%q) %s path must not be root '/'", i, d.ID, d.Labyrinth.Format)
				}
				prefixes = append(prefixes, prefixSpec{decoyIdx: i, decoyID: d.ID, kind: d.Labyrinth.Format, prefix: norm})
			}
		}
		if d.Type == "text_template" && strings.TrimSpace(d.Body) == string(gitLooseObjectPlaceholder) {
			if gitObjDecoyID != "" {
				return fmt.Errorf("decoys[%d] (%q) {{git_loose_object}} conflicts with decoy %q (at most one per policy)", i, d.ID, gitObjDecoyID)
			}
			if len(d.Paths) != 1 {
				return fmt.Errorf("decoys[%d] (%q) {{git_loose_object}} must specify exactly one prefix path (e.g. /.git/objects)", i, d.ID)
			}
			norm, _ := normalizePath(d.Paths[0])
			if norm == "/" {
				return fmt.Errorf("decoys[%d] (%q) {{git_loose_object}} path must not be root '/'", i, d.ID)
			}
			gitObjDecoyID = d.ID
			prefixes = append(prefixes, prefixSpec{decoyIdx: i, decoyID: d.ID, kind: "git_loose_object", prefix: norm})
		}
	}
	if len(prefixes) == 0 {
		return nil
	}
	underPrefix := func(pfx, target string) bool {
		return target == pfx || strings.HasPrefix(target, pfx+"/")
	}
	for i, a := range prefixes {
		for j := i + 1; j < len(prefixes); j++ {
			b := prefixes[j]
			if underPrefix(a.prefix, b.prefix) || underPrefix(b.prefix, a.prefix) {
				return fmt.Errorf("decoys[%d] (%q) %s prefix %q overlaps with decoy %q prefix %q", a.decoyIdx, a.decoyID, a.kind, a.prefix, b.decoyID, b.prefix)
			}
		}
		for path, owner := range decoyPathOwner {
			if owner != a.decoyID && strings.HasPrefix(path, a.prefix+"/") {
				return fmt.Errorf("decoys[%d] (%q) %s prefix %q shadows decoy %q path %q", a.decoyIdx, a.decoyID, a.kind, a.prefix, owner, path)
			}
		}
		if !hasJSONLabyrinth {
			for _, hp := range defaultWasterHopPaths {
				hpNorm, _ := normalizePath(hp)
				if underPrefix(a.prefix, hpNorm) {
					return fmt.Errorf("decoys[%d] (%q) %s prefix %q overlaps with implicit default labyrinth hop %q", a.decoyIdx, a.decoyID, a.kind, a.prefix, hpNorm)
				}
			}
		}
		for _, pw := range p.Routing.ProtectedWrites {
			pwNorm, _ := normalizePath(pw.Path)
			if underPrefix(a.prefix, pwNorm) || templateCanOverlapPrefix(pwNorm, a.prefix) {
				return fmt.Errorf("decoys[%d] (%q) %s prefix %q collides with routing.protected_writes path %q", a.decoyIdx, a.decoyID, a.kind, a.prefix, pw.Path)
			}
		}
		for _, ta := range p.Routing.TrackedActions {
			taNorm, _ := normalizePath(ta.Path)
			if underPrefix(a.prefix, taNorm) || templateCanOverlapPrefix(taNorm, a.prefix) {
				return fmt.Errorf("decoys[%d] (%q) %s prefix %q collides with routing.tracked_actions path %q", a.decoyIdx, a.decoyID, a.kind, a.prefix, ta.Path)
			}
		}
		for _, fr := range p.Routing.FormRenderRoutes {
			frNorm, _ := normalizePath(fr)
			if underPrefix(a.prefix, frNorm) {
				return fmt.Errorf("decoys[%d] (%q) %s prefix %q collides with routing.form_render_routes entry %q", a.decoyIdx, a.decoyID, a.kind, a.prefix, fr)
			}
		}
		for _, fp := range p.Routing.FormRenderPrefixes {
			if rawPrefixOverlapsDecoyPrefix(fp, a.prefix) {
				return fmt.Errorf("decoys[%d] (%q) %s prefix %q collides with routing.form_render_prefixes entry %q", a.decoyIdx, a.decoyID, a.kind, a.prefix, fp)
			}
		}
		for _, sp := range p.Routing.StaticPrefixes {
			if rawPrefixOverlapsDecoyPrefix(sp, a.prefix) {
				return fmt.Errorf("decoys[%d] (%q) %s prefix %q collides with routing.static_prefixes entry %q", a.decoyIdx, a.decoyID, a.kind, a.prefix, sp)
			}
		}
		for _, mp := range p.Session.MonitorPaths {
			mpNorm, _ := normalizePath(mp)
			if underPrefix(a.prefix, mpNorm) {
				return fmt.Errorf("decoys[%d] (%q) %s prefix %q collides with session.monitor_paths entry %q", a.decoyIdx, a.decoyID, a.kind, a.prefix, mp)
			}
		}
		if p.Session.CDNFormProof.Enabled {
			mintNorm, _ := normalizePath(cmp.Or(strings.TrimSpace(p.Session.CDNFormProof.MintPath), defaultCDNProofMintPath))
			if underPrefix(a.prefix, mintNorm) {
				return fmt.Errorf("decoys[%d] (%q) %s prefix %q collides with session.cdn_form_proof.mint_path %q", a.decoyIdx, a.decoyID, a.kind, a.prefix, mintNorm)
			}
		}
		for _, b := range p.ResponseBreadcrumbs {
			for _, bp := range b.Paths {
				bpNorm, _ := normalizePath(bp)
				if underPrefix(a.prefix, bpNorm) {
					return fmt.Errorf("decoys[%d] (%q) %s prefix %q shadows response_breadcrumbs %q path %q", a.decoyIdx, a.decoyID, a.kind, a.prefix, b.ID, bp)
				}
			}
			for _, bpp := range b.PathPrefixes {
				if bp, ok := normalizeBreadcrumbPrefix(bpp); ok {
					if bp.prefix == "/" || underPrefix(bp.trimmed, a.prefix) || underPrefix(a.prefix, bp.trimmed) {
						return fmt.Errorf("decoys[%d] (%q) %s prefix %q overlaps response_breadcrumbs %q path_prefixes %q", a.decoyIdx, a.decoyID, a.kind, a.prefix, b.ID, bpp)
					}
				}
			}
		}
	}
	return nil
}
