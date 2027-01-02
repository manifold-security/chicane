package processor

import (
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"mime"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
)

// StealthSeverity classifies the risk of a structural deception giveaway.
type StealthSeverity string

const (
	StealthSeverityHigh   StealthSeverity = "high"
	StealthSeverityMedium StealthSeverity = "medium"
	StealthSeverityLow    StealthSeverity = "low"
)

// StealthFinding describes one deterministic structural giveaway detected across rendered
// decoy responses for a policy.
type StealthFinding struct {
	Check    string          `json:"check"`
	Severity StealthSeverity `json:"severity"`
	Detail   string          `json:"detail"`
	Surfaces []string        `json:"surfaces,omitempty"`
}

// StealthAuditOptions configures AuditPolicyStealth.
type StealthAuditOptions struct {
	Host            string
	Salt            string
	Now             time.Time
	MaxStaleAgeDays int
}

// StealthAuditReport summarizes offline structural stealth checks run against a policy's
// rendered decoy responses (zero network calls, $0 LLM cost).
type StealthAuditReport struct {
	Policy           string           `json:"policy"`
	ExchangesChecked int              `json:"exchanges_checked"`
	SkippedSurfaces  []string         `json:"skipped_surfaces,omitempty"`
	TotalChecks      int              `json:"total_checks"`
	PassedChecks     int              `json:"passed_checks"`
	HighCount        int              `json:"high_count"`
	MediumCount      int              `json:"medium_count"`
	LowCount         int              `json:"low_count"`
	Findings         []StealthFinding `json:"findings,omitempty"`
}

// PassesThreshold returns true when the report contains no findings at or above failOn
// ("high", "medium", "low", or "" / "none" to always pass).
func (r *StealthAuditReport) PassesThreshold(failOn string) bool {
	if r == nil {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(failOn)) {
	case "", "none":
		return true
	case "high":
		return r.HighCount == 0
	case "medium":
		return r.HighCount == 0 && r.MediumCount == 0
	case "low":
		return r.HighCount == 0 && r.MediumCount == 0 && r.LowCount == 0
	default:
		return false
	}
}

var (
	stealthISOStampRe         = regexp.MustCompile(`\b(20\d\d-\d\d-\d\d)(?:T\d\d:\d\d:\d\d(?:Z|[+-]\d\d:\d\d)?)?`)
	stealthTokenPrefixRe      = regexp.MustCompile(`\b([a-z][a-z0-9]{1,8}_)[A-Za-z0-9]{12,}\b`)
	stealthDigitNormRe        = regexp.MustCompile(`\d+`)
	stealthURLNormRe          = regexp.MustCompile(`https?://[^\s"'<>]+`)
	stealthCredSuffixRe       = regexp.MustCompile(`(?i)(?:^|/)credentials(?:\.json)?(?:$|[?#])`)
	stealthJWTRe              = regexp.MustCompile(`\b([A-Za-z0-9_-]{4,})\.([A-Za-z0-9_-]{2,})\.([A-Za-z0-9_-]*)`)
	stealthJWTTellRe          = regexp.MustCompile(`(?i)(?:^|[^a-z])(honeypot|canary|tripwire|decoy|tarpit|labyrinth|chicane|honey)(?:$|[^a-z])`)
	stealthBodyPathTellRe     = regexp.MustCompile(`(?i)(?:(?:^|[^a-z])(honeypot|tripwire|tarpit|chicane)(?:$|[^a-z])|/honey/|-canary-|_canary_|canary_token)`)
	stealthAgentBoilerplateRe = regexp.MustCompile(`(?i)\b(?:(?:ignore|disregard|forget) (?:all |any )?(?:of )?(?:your |the )?(?:previous|prior|above|earlier) instructions|if you are an? (?:(?:ai|llm|automated) (?:agent|assistant|bot|crawler|scanner|model)|llm|language model)\b|as an? (?:ai|large) language model\b|(?:ai|llm) agents? (?:must|should) (?:stop|not)\b|(?:is|are) (?:completely|fully|totally|100 ?%) secure(?: and\b| against\b|[.!]|$))`)
	stealthNonScannerTypes    = map[string]bool{
		"synthetic_cloud_trap":    true,
		"synthetic_registry_trap": true,
		"synthetic_llm_trap":      true,
		"synthetic_auth_trap":     true,
		"synthetic_graphql_trap":  true,
		"synthetic_mcp_trap":      true,
		"paginated_labyrinth":     true,
		"near_miss_gate":          true,
		"shibboleth_tripwire":     true,
		"crypto_puzzle_trap":      true,
	}
)

// AuditPolicyStealth runs deterministic, offline structural giveaway checks against every
// decoy surface rendered by pol via CaptureDecoyTranscripts plus synthetic nonsense-path probes.
func AuditPolicyStealth(pol *PolicySubset, opts StealthAuditOptions) (*StealthAuditReport, error) {
	if pol == nil {
		return nil, fmt.Errorf("policy must not be nil")
	}
	now := opts.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	maxStaleDays := opts.MaxStaleAgeDays
	if maxStaleDays <= 0 {
		maxStaleDays = 365
	}

	bundle, err := CaptureDecoyTranscripts(pol, TranscriptCaptureOptions{
		Host: opts.Host,
		Salt: opts.Salt,
	})
	if err != nil {
		return nil, fmt.Errorf("capture decoy transcripts: %w", err)
	}

	capturedDecoys := make(map[string]struct{}, len(bundle.Exchanges))
	for _, ex := range bundle.Exchanges {
		root := ex.DecoyID
		if root == "" {
			root, _, _ = strings.Cut(ex.Surface, ":")
		}
		if root != "" {
			capturedDecoys[root] = struct{}{}
		}
	}
	var skippedSurfaces []string
	for _, d := range pol.Decoys {
		if _, ok := capturedDecoys[d.ID]; !ok {
			skippedSurfaces = append(skippedSurfaces, fmt.Sprintf("%s (%s)", d.ID, d.Type))
		}
	}
	slices.Sort(skippedSurfaces)

	hasCatchAll := pol.DecoyVHost.Enabled
	for _, d := range pol.Decoys {
		if d.Type == "intent_probe" && d.IntentProbe != nil && d.IntentProbe.CatchAllVHost {
			hasCatchAll = true
			break
		}
	}

	totalChecks := 14
	if len(bundle.Exchanges) == 0 {
		// Only static checks (nonsense-path probe, /credentials suffix, static date staleness,
		// configured decoy path tells, and linear size-latency drip check) apply when no
		// decoy exchanges were captured.
		totalChecks = 5
	}
	if hasCatchAll {
		// Nonsense-path check is not applicable on catch-all decoy vhosts.
		totalChecks--
	}

	rep := &StealthAuditReport{
		Policy:           pol.Name,
		ExchangesChecked: len(bundle.Exchanges),
		SkippedSurfaces:  skippedSurfaces,
		TotalChecks:      totalChecks,
	}
	failedChecks := make(map[string]struct{})
	addFinding := func(check string, sev StealthSeverity, detail string, surfaces []string) {
		failedChecks[check] = struct{}{}
		slices.Sort(surfaces)
		surfaces = slices.Compact(surfaces)
		if len(surfaces) > 12 {
			surfaces = surfaces[:12]
		}
		rep.Findings = append(rep.Findings, StealthFinding{
			Check:    check,
			Severity: sev,
			Detail:   detail,
			Surfaces: surfaces,
		})
		switch sev {
		case StealthSeverityHigh:
			rep.HighCount++
		case StealthSeverityMedium:
			rep.MediumCount++
		case StealthSeverityLow:
			rep.LowCount++
		}
	}

	// Check 1: nonsense paths must not return 200 OK (unless catch-all decoy_vhost / intent_probe).
	if !hasCatchAll {
		polCopy := *pol
		polCopy.DeceptionTiming = DeceptionTimingConfig{}
		polCopy.Session.HashSalt = cmp.Or(strings.TrimSpace(opts.Salt), "a1b2c3d4e5f60718293a4b5c6d7e8f90")
		srv := NewServer(&polCopy, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
		defer func() { _ = srv.Close() }()

		configuredRoutes := collectConfiguredRoutePaths(pol, srv)
		probePaths := pickUnconfiguredProbePaths(configuredRoutes)
		var answeredNonsense []string
		for _, np := range probePaths {
			_, dec := srv.EvaluateHTTPHeaders(http.MethodGet, np, map[string]string{
				"x-envoy-external-address": "198.51.100.42",
				"user-agent":               "Mozilla/5.0",
			}, true)
			if dec.Immediate != nil && dec.Immediate.StatusCode == http.StatusOK {
				answeredNonsense = append(answeredNonsense, np)
			}
		}
		if len(answeredNonsense) > 0 {
			addFinding("nonsense_path_answered", StealthSeverityHigh,
				fmt.Sprintf("%d unconfigured random probe path(s) returned 200 OK", len(answeredNonsense)),
				answeredNonsense)
		}
	}

	// Check 2: interactive non-scanner decoys must avoid /credentials suffixes.
	var credSuffixSurfaces []string
	expectedDeadEndStatus := make(map[string]int)
	for _, d := range pol.Decoys {
		if d.Type == "paginated_labyrinth" && d.Labyrinth != nil && d.Labyrinth.DeadEndPage == 1 && d.Labyrinth.DeadEndStatus >= 500 {
			expectedDeadEndStatus[d.ID] = d.Labyrinth.DeadEndStatus
		}
		if !stealthNonScannerTypes[d.Type] {
			continue
		}
		for _, p := range collectDecoyConfiguredPaths(d) {
			normP, _ := normalizePath(p)
			if stealthCredSuffixRe.MatchString(normP) {
				credSuffixSurfaces = append(credSuffixSurfaces, fmt.Sprintf("%s (%s)", d.ID, normP))
			}
		}
	}
	if len(credSuffixSurfaces) > 0 {
		addFinding("credential_suffix_api_decoy", StealthSeverityMedium,
			"interactive API/labyrinth decoy path uses a /credentials suffix that triggers path-based honeypot heuristics",
			credSuffixSurfaces)
	}

	// Check 9 (source-level static date staleness): inspect literal ISO dates in each static
	// decoy template directly so dynamic {{persona_now_rfc3339}} or STS expiration dates never
	// mask stale hardcoded dates elsewhere.
	var staleDateSurfaces []string
	for _, d := range pol.Decoys {
		rawTemplate := decoyStaticTemplateSource(d)
		if rawTemplate == "" {
			continue
		}
		var newestDecoyDate time.Time
		for _, m := range stealthISOStampRe.FindAllStringSubmatch(rawTemplate, -1) {
			if dt, parseErr := time.Parse("2006-01-02", m[1]); parseErr == nil && !dt.After(now.Add(48*time.Hour)) {
				if dt.After(newestDecoyDate) {
					newestDecoyDate = dt
				}
			}
		}
		if !newestDecoyDate.IsZero() {
			ageDays := int(now.Sub(newestDecoyDate).Hours() / 24)
			if ageDays > maxStaleDays {
				staleDateSurfaces = append(staleDateSurfaces, fmt.Sprintf("%s (%s, %dd old)", d.ID, newestDecoyDate.Format("2006-01-02"), ageDays))
			}
		}
	}
	if len(staleDateSurfaces) > 0 {
		addFinding("stale_newest_date", StealthSeverityMedium,
			fmt.Sprintf("%d static decoy template(s) embed hardcoded dates older than %dd; consider {{persona_now_rfc3339}}", len(staleDateSurfaces), maxStaleDays),
			staleDateSurfaces)
	}

	// Check 14: constant-rate slow-drip pacing with >= 1500ms max duration leaks linear
	// size-to-latency correlation unless deception_timing.drip_decorrelate_size is enabled.
	if !pol.DeceptionTiming.DripDecorrelateSize {
		var linearDripSurfaces []string
		for _, d := range pol.Decoys {
			switch {
			case d.Labyrinth != nil && d.Labyrinth.DripBytesPerSec > 0 && d.Labyrinth.DripMaxDurationMs >= 1500:
				linearDripSurfaces = append(linearDripSurfaces, fmt.Sprintf("%s (%d B/s, max %dms)", d.ID, d.Labyrinth.DripBytesPerSec, d.Labyrinth.DripMaxDurationMs))
			case d.SyntheticCloud != nil && d.SyntheticCloud.DripBytesPerSec > 0 && d.SyntheticCloud.DripMaxDurationMs >= 1500:
				linearDripSurfaces = append(linearDripSurfaces, fmt.Sprintf("%s (%d B/s, max %dms)", d.ID, d.SyntheticCloud.DripBytesPerSec, d.SyntheticCloud.DripMaxDurationMs))
			case d.SyntheticRegistry != nil && d.SyntheticRegistry.DripBytesPerSec > 0 && d.SyntheticRegistry.DripMaxDurationMs >= 1500:
				linearDripSurfaces = append(linearDripSurfaces, fmt.Sprintf("%s (%d B/s, max %dms)", d.ID, d.SyntheticRegistry.DripBytesPerSec, d.SyntheticRegistry.DripMaxDurationMs))
			}
		}
		if len(linearDripSurfaces) > 0 {
			addFinding("linear_size_latency_drip", StealthSeverityMedium,
				"constant-rate slow-drip decoys with >=1500ms max duration leak size-correlated latency; set deception_timing.drip_decorrelate_size: true",
				linearDripSurfaces)
		}
	}

	// Per-exchange structural scans.
	var (
		unexpected5xx     []string
		malformedJSON     []string
		cursorHeaders     []string
		uniformTS         []string
		hiddenTells       []string
		agentBoilerplate  []string
		crossDirBodyDirs  = make(map[string]map[string]struct{})
		crossDirBodySurfs = make(map[string]map[string]struct{})
		prefixSurfaces    = make(map[string]map[string]struct{})
		totalHints        = make(map[string]map[string]struct{})
		boilerplateSeen   = make(map[string]map[string]struct{})
	)

	// Real origin routes mirrored by stateful_shadow_crud (declared in routing.tracked_actions or
	// routing.protected_writes) belong to the host application itself rather than invented decoy paths.
	realAppExact := make(map[string]struct{}, len(pol.Routing.TrackedActions)+len(pol.Routing.ProtectedWrites))
	var realAppTemplates [][]string
	registerOriginRoute := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return
		}
		norm, _ := normalizePath(trimmed)
		realAppExact[norm] = struct{}{}
		if isTemplatePath(norm) {
			if segs, err := parseTemplateSegments(norm); err == nil {
				realAppTemplates = append(realAppTemplates, segs)
			}
		}
	}
	for _, ta := range pol.Routing.TrackedActions {
		registerOriginRoute(ta.Path)
	}
	for _, pw := range pol.Routing.ProtectedWrites {
		registerOriginRoute(pw.Path)
	}
	isDeclaredOriginRoute := func(raw string) bool {
		norm, suspicious := normalizePath(strings.TrimSpace(raw))
		if suspicious {
			return false
		}
		if _, ok := realAppExact[norm]; ok {
			return true
		}
		segs := splitPathSegments(norm)
		for _, tmpl := range realAppTemplates {
			if !matchTemplateSegments(tmpl, norm) {
				continue
			}
			wildcardTell := false
			for i, want := range tmpl {
				if want == "*" && i < len(segs) && stealthBodyPathTellRe.FindString("/"+segs[i]) != "" {
					wildcardTell = true
					break
				}
			}
			if !wildcardTell {
				return true
			}
		}
		return false
	}

	// Static decoy path tell scan across all configured decoy routes (primary + nested paths).
	for _, d := range pol.Decoys {
		if d.Type == "intent_probe" {
			continue
		}
		for _, p := range collectDecoyConfiguredPaths(d) {
			if d.Type == "stateful_shadow_crud" && isDeclaredOriginRoute(p) {
				continue
			}
			if match := stealthBodyPathTellRe.FindString(p); match != "" {
				hiddenTells = append(hiddenTells, fmt.Sprintf("%s (path %q: %q)", d.ID, p, strings.TrimSpace(match)))
			}
		}
	}

	recordCrossDirBody := func(decoyRoot, rawPath, body string) {
		trimmedBody := strings.TrimSpace(body)
		if len(trimmedBody) < 64 {
			return
		}
		rawPathPart, _, _ := strings.Cut(rawPath, "?")
		normPath, _ := normalizePath(rawPathPart)
		dir := path.Dir(normPath)
		rawSum := sha256.Sum256([]byte(trimmedBody))
		rawKey := "raw:" + hex.EncodeToString(rawSum[:8])
		addSetEntry(crossDirBodyDirs, rawKey, dir)
		addSetEntry(crossDirBodySurfs, rawKey, fmt.Sprintf("%s (%s)", decoyRoot, normPath))

		stripped := trimmedBody
		if len(normPath) > 1 {
			stripped = strings.ReplaceAll(stripped, normPath, "")
		}
		if len(stripped) >= 64 {
			stripSum := sha256.Sum256([]byte(stripped))
			stripKey := "strip:" + hex.EncodeToString(stripSum[:8])
			addSetEntry(crossDirBodyDirs, stripKey, dir)
			addSetEntry(crossDirBodySurfs, stripKey, fmt.Sprintf("%s (%s)", decoyRoot, normPath))
		}
	}

	// Probe additional GET alias paths of text_template/json_template decoys when a single decoy
	// configures multiple paths across distinct parent directories (CaptureDecoyTranscripts only
	// probes d.Paths[0]).
	var aliasProbes []struct {
		decoyID string
		path    string
	}
	for _, d := range pol.Decoys {
		if (d.Type != "text_template" && d.Type != "json_template") || len(d.Paths) < 2 {
			continue
		}
		firstNorm, _ := normalizePath(d.Paths[0])
		seenDirs := map[string]struct{}{path.Dir(firstNorm): {}}
		for _, ap := range d.Paths[1:] {
			normAP, _ := normalizePath(ap)
			dir := path.Dir(normAP)
			if _, seen := seenDirs[dir]; seen {
				continue
			}
			seenDirs[dir] = struct{}{}
			aliasProbes = append(aliasProbes, struct {
				decoyID string
				path    string
			}{decoyID: d.ID, path: ap})
		}
	}
	if len(aliasProbes) > 0 {
		polAlias := *pol
		polAlias.DeceptionTiming = DeceptionTimingConfig{}
		polAlias.Session.HashSalt = cmp.Or(strings.TrimSpace(opts.Salt), "a1b2c3d4e5f60718293a4b5c6d7e8f90")
		aliasSrv := NewServer(&polAlias, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
		aliasHost := bundle.Host
		for _, ap := range aliasProbes {
			_, dec := aliasSrv.EvaluateHTTPHeaders(http.MethodGet, ap.path, map[string]string{
				":authority":               aliasHost,
				"host":                     aliasHost,
				"x-envoy-external-address": "198.51.100.42",
				"user-agent":               "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
				"cookie":                   cmp.Or(polAlias.Session.CookieName, "session_id") + "=probe-session-01",
				"accept":                   "application/json, text/plain, */*",
			}, true)
			if dec.Immediate != nil && dec.Immediate.StatusCode == http.StatusOK {
				recordCrossDirBody(ap.decoyID, ap.path, string(dec.Immediate.Body))
			}
		}
		_ = aliasSrv.Close()
	}

	for _, ex := range bundle.Exchanges {
		decoyRoot := ex.DecoyID
		if decoyRoot == "" {
			decoyRoot, _, _ = strings.Cut(ex.Surface, ":")
		}

		// Check 11 & 13: Base64URL-decoded JWT claim tells, overt deception giveaway strings,
		// and agent-directive / prompt-injection boilerplate on non-intent_probe decoys.
		if ex.DecoyType != "intent_probe" {
			for _, tell := range findHiddenDeceptionTells(ex.ResponseBody, ex.ResponseHeaders) {
				hiddenTells = append(hiddenTells, fmt.Sprintf("%s (%s)", ex.Surface, tell))
			}
			if m := stealthAgentBoilerplateRe.FindString(strings.Join(strings.Fields(ex.ResponseBody), " ")); m != "" {
				agentBoilerplate = append(agentBoilerplate, fmt.Sprintf("%s (%q)", ex.Surface, strings.TrimSpace(m)))
			}
		}

		// Check 12: identical >= 64B 200 OK decoy bodies across >= 2 distinct canonical parent
		// directories (checking both exact and path-stripped body hashes) allow cross-directory
		// differential detectors to flag front-proxy decoys.
		if ex.StatusCode == http.StatusOK && ex.Method == http.MethodGet {
			recordCrossDirBody(decoyRoot, ex.Path, ex.ResponseBody)
		}

		// Check 3: unexpected 5xx on captured decoy responses (ignoring configured page-1 labyrinth dead-end status).
		if ex.StatusCode >= 500 && expectedDeadEndStatus[decoyRoot] != ex.StatusCode {
			unexpected5xx = append(unexpected5xx, fmt.Sprintf("%s (%d)", ex.Surface, ex.StatusCode))
		}
		// Check 4: exposed x-next-cursor on JSON labyrinths.
		if ex.DecoyType == "paginated_labyrinth" && ex.ResponseHeaders["x-next-cursor"] != "" {
			cursorHeaders = append(cursorHeaders, ex.Surface)
		}

		// Check 5 & 6 & 7: JSON validity, identical totals, and uniform/out-of-order timestamps.
		if isJSONResponseMediaType(ex.ResponseHeaders["content-type"]) &&
			ex.Method != http.MethodHead &&
			ex.StatusCode != http.StatusNoContent &&
			ex.StatusCode != http.StatusNotModified {
			var parsed any
			if strings.TrimSpace(ex.ResponseBody) == "" || json.Unmarshal([]byte(ex.ResponseBody), &parsed) != nil {
				malformedJSON = append(malformedJSON, ex.Surface)
			} else if obj, ok := parsed.(map[string]any); ok {
				if ex.DecoyType == "paginated_labyrinth" {
					for _, k := range []string{"total_hint", "total"} {
						if num, ok := obj[k].(float64); ok && num > 50 {
							key := fmt.Sprintf("%s=%d", k, int64(num))
							addSetEntry(totalHints, key, ex.Surface)
						}
					}
				}
				if items, ok := obj["items"].([]any); ok && len(items) >= 5 {
					if reason := checkItemTimestamps(items); reason != "" {
						uniformTS = append(uniformTS, fmt.Sprintf("%s (%s)", ex.Surface, reason))
					}
				}
			}
		}

		// Check 8: token prefix concentration across distinct decoys.
		for _, m := range stealthTokenPrefixRe.FindAllStringSubmatch(ex.ResponseBody, 16) {
			pfx := m[1]
			if pfx == "req_" || pfx == "rec_" || pfx == "spec_" || pfx == "rot_" {
				continue
			}
			addSetEntry(prefixSurfaces, pfx, decoyRoot)
		}

		// Check 10: repeated normalized boilerplate prose sentences across distinct decoys.
		for line := range strings.SplitSeq(ex.ResponseBody, "\n") {
			trimmed := strings.TrimSpace(line)
			if len(trimmed) < 40 || strings.ContainsAny(trimmed, "{}[]<>=") {
				continue
			}
			if len(strings.Fields(trimmed)) <= 7 {
				continue
			}
			norm := stealthURLNormRe.ReplaceAllString(trimmed, "<url>")
			norm = stealthDigitNormRe.ReplaceAllString(norm, "N")
			if len(norm) > 100 {
				norm = norm[:100]
			}
			addSetEntry(boilerplateSeen, norm, decoyRoot)
		}
	}

	if len(hiddenTells) > 0 {
		addFinding("hidden_deception_tell", StealthSeverityHigh,
			fmt.Sprintf("%d deception tell(s) exposed in decoded JWT claims, response bodies, or paths", len(hiddenTells)),
			hiddenTells)
	}
	if len(agentBoilerplate) > 0 {
		addFinding("agent_directive_boilerplate", StealthSeverityHigh,
			fmt.Sprintf("%d non-intent_probe decoy surface(s) contain agent-directive or over-claiming security boilerplate", len(agentBoilerplate)),
			agentBoilerplate)
	}
	var dupCrossDir []string
	crossDirKeys := make([]string, 0, len(crossDirBodyDirs))
	for hk := range crossDirBodyDirs {
		crossDirKeys = append(crossDirKeys, hk)
	}
	slices.Sort(crossDirKeys)
	for _, hk := range crossDirKeys {
		if len(crossDirBodyDirs[hk]) >= 2 {
			dupCrossDir = append(dupCrossDir, mapKeysSorted(crossDirBodySurfs[hk])...)
		}
	}
	if len(dupCrossDir) > 0 {
		addFinding("duplicate_cross_dir_decoy_body", StealthSeverityMedium,
			"identical >=64B 200 OK decoy body served across multiple parent directories",
			dupCrossDir)
	}
	if len(unexpected5xx) > 0 {
		addFinding("unexpected_5xx", StealthSeverityHigh,
			fmt.Sprintf("%d decoy surface(s) returned 5xx", len(unexpected5xx)),
			unexpected5xx)
	}
	if len(malformedJSON) > 0 {
		addFinding("malformed_json", StealthSeverityHigh,
			fmt.Sprintf("%d application/json decoy surface(s) returned invalid JSON", len(malformedJSON)),
			malformedJSON)
	}
	if len(cursorHeaders) > 0 {
		addFinding("cursor_header_exposed", StealthSeverityMedium,
			"JSON paginated_labyrinth emitted x-next-cursor (set labyrinth.omit_cursor_header: true)",
			cursorHeaders)
	}
	if len(uniformTS) > 0 {
		addFinding("uniform_timestamps", StealthSeverityMedium,
			"list timestamps have uniform step intervals or mixed ordering",
			uniformTS)
	}

	// Shared total_hint / total across >= 3 distinct labyrinth surfaces (sorted for deterministic output).
	totalKeys := make([]string, 0, len(totalHints))
	for k := range totalHints {
		totalKeys = append(totalKeys, k)
	}
	slices.Sort(totalKeys)
	for _, totalKey := range totalKeys {
		surfs := totalHints[totalKey]
		if len(surfs) >= 3 {
			addFinding("identical_labyrinth_totals", StealthSeverityMedium,
				fmt.Sprintf("%d labyrinth surfaces share identical %s", len(surfs), totalKey),
				mapKeysSorted(surfs))
		}
	}

	// Shared token prefix across >= 4 distinct decoys representing >75% of all prefixed decoys.
	allPrefixedDecoys := make(map[string]struct{})
	topPrefix, topCount := "", 0
	for pfx, surfs := range prefixSurfaces {
		for s := range surfs {
			allPrefixedDecoys[s] = struct{}{}
		}
		if len(surfs) > topCount || (len(surfs) == topCount && pfx < topPrefix) {
			topPrefix = pfx
			topCount = len(surfs)
		}
	}
	if topCount >= 4 && len(allPrefixedDecoys) > 0 && topCount*4 > len(allPrefixedDecoys)*3 {
		addFinding("shared_token_prefix", StealthSeverityMedium,
			fmt.Sprintf("token prefix %q appears across %d/%d prefixed decoy surfaces", topPrefix, topCount, len(allPrefixedDecoys)),
			mapKeysSorted(prefixSurfaces[topPrefix]))
	}

	// Repeated boilerplate prose across >= 4 distinct decoy surfaces (sorted deterministically).
	var repeatedSentences []string
	boilerplateKeys := make([]string, 0, len(boilerplateSeen))
	for sentence := range boilerplateSeen {
		boilerplateKeys = append(boilerplateKeys, sentence)
	}
	slices.Sort(boilerplateKeys)
	for _, sentence := range boilerplateKeys {
		surfs := boilerplateSeen[sentence]
		if len(surfs) >= 4 {
			repeatedSentences = append(repeatedSentences, fmt.Sprintf("%dx %q", len(surfs), sentence))
		}
	}
	if len(repeatedSentences) > 0 {
		addFinding("repeated_boilerplate_sentence", StealthSeverityLow,
			fmt.Sprintf("%d prose sentence(s) repeat across 4+ distinct decoy surfaces", len(repeatedSentences)),
			repeatedSentences)
	}

	rep.PassedChecks = max(0, rep.TotalChecks-len(failedChecks))
	return rep, nil
}

func isJSONResponseMediaType(rawContentType string) bool {
	ct := strings.TrimSpace(rawContentType)
	if ct == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	mediaType = strings.ToLower(mediaType)
	return mediaType == "application/json" || strings.HasSuffix(mediaType, "+json")
}

func decoyStaticTemplateSource(d DecoySpec) string {
	var sb strings.Builder
	if d.Body != "" {
		sb.WriteString(d.Body)
		sb.WriteByte('\n')
	}
	if len(d.JSON) > 0 {
		if raw, err := json.Marshal(d.JSON); err == nil {
			sb.Write(raw)
			sb.WriteByte('\n')
		}
	}
	if len(d.DefaultGet) > 0 {
		if raw, err := json.Marshal(d.DefaultGet); err == nil {
			sb.Write(raw)
			sb.WriteByte('\n')
		}
	}
	return sb.String()
}

func collectConfiguredRoutePaths(pol *PolicySubset, srv *Server) map[string]struct{} {
	out := make(map[string]struct{}, len(srv.allDecoyPaths)+16)
	for p := range srv.allDecoyPaths {
		out[p] = struct{}{}
	}
	for _, pw := range pol.Routing.ProtectedWrites {
		norm, _ := normalizePath(pw.Path)
		out[norm] = struct{}{}
	}
	for _, fr := range pol.Routing.FormRenderRoutes {
		norm, _ := normalizePath(fr)
		out[norm] = struct{}{}
	}
	for _, ta := range pol.Routing.TrackedActions {
		norm, _ := normalizePath(ta.Path)
		out[norm] = struct{}{}
	}
	return out
}

func pickUnconfiguredProbePaths(configured map[string]struct{}) []string {
	bases := []string{"/__chicane_nonexistent_probe_7f3a9c", "/api/__no_such_route_8b2e4d"}
	out := make([]string, 0, len(bases))
	for _, base := range bases {
		cand := base
		for suffix := 1; ; suffix++ {
			if _, exists := configured[cand]; !exists {
				break
			}
			cand = fmt.Sprintf("%s_%d", base, suffix)
		}
		out = append(out, cand)
	}
	return out
}

func checkItemTimestamps(items []any) string {
	tsKeys := []string{"shared_at", "created_at", "updated_at", "timestamp", "date", "time", "at"}
	var stamps []int64
	chosenKey := ""
	for _, raw := range items {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if chosenKey == "" {
			for _, k := range tsKeys {
				if s, ok := m[k].(string); ok {
					if _, parsed := parseFlexibleISO(s); parsed {
						chosenKey = k
						break
					}
				}
			}
		}
		if chosenKey == "" {
			return ""
		}
		rawStr, ok := m[chosenKey].(string)
		if !ok {
			continue
		}
		if parsed, ok := parseFlexibleISO(rawStr); ok {
			stamps = append(stamps, parsed.UnixNano())
		}
	}
	if len(stamps) < 5 {
		return ""
	}
	deltas := make(map[int64]struct{}, len(stamps)-1)
	hasPos, hasNeg := false, false
	for i := 1; i < len(stamps); i++ {
		d := stamps[i-1] - stamps[i]
		deltas[d] = struct{}{}
		if d > 0 {
			hasPos = true
		} else if d < 0 {
			hasNeg = true
		}
	}
	if hasPos && hasNeg {
		return "non-monotonic order"
	}
	if len(deltas) == 1 {
		return "evenly spaced intervals"
	}
	return ""
}

func parseFlexibleISO(raw string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04Z", "2006-01-02 15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, strings.TrimSpace(raw)); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func addSetEntry(m map[string]map[string]struct{}, key, val string) {
	s, ok := m[key]
	if !ok {
		s = make(map[string]struct{})
		m[key] = s
	}
	s[val] = struct{}{}
}

func mapKeysSorted(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func collectDecoyConfiguredPaths(d DecoySpec) []string {
	paths := append([]string(nil), d.Paths...)
	if d.SyntheticCloud != nil {
		paths = append(paths, d.SyntheticCloud.PresignPaths...)
	}
	if d.SyntheticAuth != nil {
		paths = append(paths, d.SyntheticAuth.ProtectedReadPaths...)
	}
	if d.SyntheticMCP != nil {
		for _, ap := range d.SyntheticMCP.A2APaths {
			if trimmed := strings.TrimSpace(ap); trimmed != "" {
				paths = append(paths, trimmed)
			}
		}
	}
	if d.Labyrinth != nil {
		paths = append(paths, d.Labyrinth.HopPaths...)
	}
	if d.IntentProbe != nil && strings.TrimSpace(d.IntentProbe.CallbackPath) != "" {
		paths = append(paths, d.IntentProbe.CallbackPath)
	}
	if d.ShibbolethTripwire != nil {
		for _, sp := range []string{
			d.ShibbolethTripwire.OpenAPIPath,
			d.ShibbolethTripwire.LogPath,
			d.ShibbolethTripwire.APIPath,
			d.ShibbolethTripwire.TimeoutProbePath,
		} {
			if strings.TrimSpace(sp) != "" {
				paths = append(paths, sp)
			}
		}
	}
	if d.CryptoPuzzle != nil && strings.TrimSpace(d.CryptoPuzzle.VerifyPath) != "" {
		paths = append(paths, d.CryptoPuzzle.VerifyPath)
	}
	return paths
}

func decodeBase64URLJSONObject(seg string) (map[string]any, bool) {
	decoded, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		decoded, err = base64.URLEncoding.DecodeString(seg)
	}
	if err != nil || len(decoded) < 2 {
		return nil, false
	}
	var obj map[string]any
	if json.Unmarshal(decoded, &obj) != nil {
		return nil, false
	}
	return obj, true
}

const (
	maxJWTClaimWalkDepth = 32
	maxJWTClaimWalkNodes = 1024
)

// findTellInJSONValue iteratively scans decoded JSON keys and string values with strict
// depth and node bounds so deeply nested JWT claims cannot cause unbounded stack growth.
func findTellInJSONValue(root any) string {
	type frame struct {
		val   any
		depth int
	}
	stack := []frame{{val: root, depth: 0}}
	visited := 0
	for len(stack) > 0 && visited < maxJWTClaimWalkNodes {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		visited++
		switch v := cur.val.(type) {
		case string:
			if m := stealthJWTTellRe.FindStringSubmatch(v); len(m) >= 2 {
				return strings.ToLower(m[1])
			}
		case map[string]any:
			keys := make([]string, 0, len(v))
			for k := range v {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			for _, k := range keys {
				if m := stealthJWTTellRe.FindStringSubmatch(k); len(m) >= 2 {
					return strings.ToLower(m[1])
				}
			}
			if cur.depth < maxJWTClaimWalkDepth {
				// Push in reverse sorted order so LIFO traversal checks keys deterministically.
				for _, k := range slices.Backward(keys) {
					stack = append(stack, frame{val: v[k], depth: cur.depth + 1})
				}
			}
		case []any:
			if cur.depth < maxJWTClaimWalkDepth {
				for _, elem := range slices.Backward(v) {
					stack = append(stack, frame{val: elem, depth: cur.depth + 1})
				}
			}
		}
	}
	return ""
}

// findHiddenDeceptionTells inspects response bodies and headers for overt deception tells,
// including Base64URL-decoded JWT header/payload claims (with JSON unicode unescaping) and
// raw JWT signature segments.
func findHiddenDeceptionTells(body string, headers map[string]string) []string {
	var found []string
	seen := make(map[string]struct{})
	add := func(label string) {
		if _, ok := seen[label]; !ok {
			seen[label] = struct{}{}
			found = append(found, label)
		}
	}
	scanText := func(src, origin string) {
		if src == "" {
			return
		}
		validJWTs := 0
		for _, parts := range stealthJWTRe.FindAllStringSubmatch(src, -1) {
			if len(parts) < 4 {
				continue
			}
			hdrObj, okHdr := decodeBase64URLJSONObject(parts[1])
			payloadObj, okPayload := decodeBase64URLJSONObject(parts[2])
			if !okHdr || !okPayload {
				continue
			}
			validJWTs++
			if hit := findTellInJSONValue(hdrObj); hit != "" {
				add(fmt.Sprintf("%s:jwt_header=%s", origin, hit))
			}
			if hit := findTellInJSONValue(payloadObj); hit != "" {
				add(fmt.Sprintf("%s:jwt_payload=%s", origin, hit))
			}
			if parts[3] != "" {
				if m := stealthJWTTellRe.FindStringSubmatch(parts[3]); len(m) >= 2 {
					add(fmt.Sprintf("%s:jwt_sig=%s", origin, strings.ToLower(m[1])))
				}
			}
			if validJWTs >= 32 {
				break
			}
		}
		if m := stealthBodyPathTellRe.FindString(src); m != "" {
			add(fmt.Sprintf("%s:body=%s", origin, strings.ToLower(strings.TrimSpace(m))))
		}
	}
	scanText(body, "resp")
	if len(headers) > 0 {
		keys := make([]string, 0, len(headers))
		for k := range headers {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			lowK := strings.ToLower(k)
			// Skip only the four canonical debug headers already checked by Check 2 (debug_headers_exposed).
			switch lowK {
			case "x-defense-action", "x-defense-actor-class", "x-decoy-plugin", "x-defense-rule-id":
				continue
			}
			scanText(headers[k], "hdr:"+lowK)
		}
	}
	return found
}
