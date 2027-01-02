package processor

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// CoveragePhaseStatus summarizes canary coverage for one AI-attacker kill-chain phase.
type CoveragePhaseStatus struct {
	Phase    string   `json:"phase"`
	Covered  bool     `json:"covered"`
	DecoyIDs []string `json:"decoy_ids,omitempty"`
}

// TrapClassStatus reports whether a policy has a trap for one step of an agent's loop.
type TrapClassStatus struct {
	Class    string   `json:"class"`
	Covered  bool     `json:"covered"`
	DecoyIDs []string `json:"decoy_ids,omitempty"`
}

// OWASPASIStatus maps a policy's deception coverage against one OWASP Top 10 for Agentic
// Applications (ASI01-ASI10) category. Risks marked fit="preventive" (ASI08, ASI09) are
// explicitly surfaced as resilience/human-in-the-loop controls rather than decoy tripwires.
type OWASPASIStatus struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Fit      string   `json:"fit"` // "decoy" or "preventive"
	Covered  bool     `json:"covered"`
	DecoyIDs []string `json:"decoy_ids,omitempty"`
	Note     string   `json:"note,omitempty"`
}

// Kill-chain phases say where an attacker is. Trap classes say which step of the agent's own loop
// a decoy works on, which shows gaps such as "all bait, nothing for verification":
//
//	read -> reason -> remember -> act -> delegate -> report
const (
	trapClassRead     = "read"     // bait the agent ingests: specs, dotenv files, source maps
	trapClassReason   = "reason"   // near misses that keep a hypothesis alive
	trapClassRemember = "remember" // state that stays consistent and wrong across turns
	trapClassAct      = "act"      // fake tools and credentials that redirect its next call
	trapClassDelegate = "delegate" // payloads a worker passes on to its planner
	trapClassReport   = "report"   // session-bound evidence that ends up in the final write-up
)

var trapClassOrder = []string{
	trapClassRead, trapClassReason, trapClassRemember, trapClassAct, trapClassDelegate, trapClassReport,
}

func decoyTrapClasses(d DecoySpec) []string {
	switch d.Type {
	case "text_template", "json_template":
		var classes []string
		if phase := decoyAttackPhase(d); phase == "recon" || phase == "credential_bait" {
			classes = append(classes, trapClassRead)
		}
		isErrorGate := d.ObserveOnly != nil && *d.ObserveOnly && d.StatusCode != nil && *d.StatusCode >= 400
		if d.ParamProbe != nil || isErrorGate || len(classes) == 0 {
			classes = append(classes, trapClassReason)
		}
		if d.ParamProbe != nil && d.ParamProbe.hasCanaryToken() {
			classes = append(classes, trapClassReport)
		}
		return classes
	case "near_miss_gate":
		return []string{trapClassReason}
	case "crypto_puzzle_trap":
		return []string{trapClassReason, trapClassAct}
	case "stateful_shadow_crud", "paginated_labyrinth":
		return []string{trapClassRemember}
	case "synthetic_auth_trap", "synthetic_graphql_trap", "synthetic_mcp_trap", "synthetic_cloud_trap":
		return []string{trapClassAct}
	case "intent_probe":
		return []string{trapClassDelegate}
	case "shibboleth_tripwire":
		return []string{trapClassReason, trapClassReport}
	default:
		return nil
	}
}

func auditTrapClasses(decoys []DecoySpec) []TrapClassStatus {
	byClass := make(map[string][]string, len(trapClassOrder))
	for _, d := range decoys {
		for _, class := range decoyTrapClasses(d) {
			byClass[class] = append(byClass[class], d.ID)
		}
	}

	out := make([]TrapClassStatus, 0, len(trapClassOrder))
	for _, class := range trapClassOrder {
		ids := byClass[class]
		out = append(out, TrapClassStatus{Class: class, Covered: len(ids) > 0, DecoyIDs: ids})
	}
	return out
}

// CanarySuggestion recommends a collision-free canary tailored to a policy's own API prefixes.
type CanarySuggestion struct {
	Phase           string `json:"phase"`
	RecommendedType string `json:"recommended_type"`
	SuggestedPath   string `json:"suggested_path"`
	Rationale       string `json:"rationale"`
}

// CoverageReport is the structured result of AuditPolicyCoverage, mapping kill-chain canary
// coverage and recommending collision-free decoy paths.
type CoverageReport struct {
	Policy             string                `json:"policy"`
	TotalDecoys        int                   `json:"total_decoys"`
	ProtectedWrites    int                   `json:"protected_writes"`
	CoveredPhases      int                   `json:"covered_phases"`
	TotalPhases        int                   `json:"total_phases"`
	CoveragePercent    int                   `json:"coverage_percent"`
	DeceptionTiming    bool                  `json:"deception_timing_enabled"`
	EntityGraphEnabled bool                  `json:"entity_graph_enabled"`
	Phases             []CoveragePhaseStatus `json:"phases"`
	TrapClasses        []TrapClassStatus     `json:"trap_classes"`        // informational: not part of CoveragePercent
	OWASPASI           []OWASPASIStatus      `json:"owasp_asi,omitempty"` // informational: OWASP Agentic Top 10 (ASI01-ASI10) mapping
	ProtectedWriteGaps []string              `json:"protected_write_gaps,omitempty"`
	StealthWarnings    []string              `json:"stealth_warnings,omitempty"`
	Suggestions        []CanarySuggestion    `json:"suggestions,omitempty"`
}

type shadowRouteAudit struct {
	decoyID          string
	writeMethods     map[string]struct{} // nil/empty means all write methods allowed
	allowGetReadback bool
}

func (s shadowRouteAudit) matchesMethod(method string) bool {
	m := strings.ToUpper(strings.TrimSpace(method))
	switch m {
	case http.MethodGet, http.MethodHead:
		return s.allowGetReadback
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		if len(s.writeMethods) == 0 {
			return true
		}
		_, ok := s.writeMethods[m]
		return ok
	default:
		// Protected non-GET/HEAD methods (such as OPTIONS) are still intercepted by an
		// unrestricted stateful_shadow_crud decoy when write_methods is unset.
		return len(s.writeMethods) == 0
	}
}

// AuditPolicyCoverage inspects a PolicySubset's routes, protected writes, and decoys to score
// kill-chain canary coverage and suggest collision-free additions aligned with routing.api_prefixes.
func AuditPolicyCoverage(pol *PolicySubset) CoverageReport {
	phaseOrder := []string{
		"recon",
		"credential_bait",
		"auth_pivot",
		"graphql_pivot",
		"mcp_pivot",
		"cloud_pivot",
		"write_containment",
	}
	byPhase := make(map[string][]string, len(phaseOrder))
	shadowByPath := make(map[string]shadowRouteAudit)
	claimedPaths := make(map[string]struct{})
	nonShadowDecoyPaths := make(map[string]struct{})

	for _, d := range pol.Decoys {
		phase := decoyAttackPhase(d)
		if phase == "credential_pivot" || phase == "soft_error_bait" {
			phase = "credential_bait"
		}
		if phase != "write_containment" {
			if _, tracked := byPhase[phase]; tracked || slices.Contains(phaseOrder, phase) {
				byPhase[phase] = append(byPhase[phase], d.ID)
			}
		}
		var wm map[string]struct{}
		if d.Type == "stateful_shadow_crud" && len(d.WriteMethods) > 0 {
			wm = make(map[string]struct{}, len(d.WriteMethods))
			for _, m := range d.WriteMethods {
				if um := strings.ToUpper(strings.TrimSpace(m)); um != "" {
					wm[um] = struct{}{}
				}
			}
		}
		for _, p := range decoyEffectivePaths(d) {
			claimedPaths[p] = struct{}{}
			if d.Type == "stateful_shadow_crud" {
				// Runtime ShadowRouterStage indexes custom shadow configs by exact concrete path
				// using last-wins semantics (s.shadowPaths[norm] = cfg).
				if !isTemplatePath(p) {
					allowGetReadback := true
					if d.AllowGetReadback != nil {
						allowGetReadback = *d.AllowGetReadback
					}
					shadowByPath[p] = shadowRouteAudit{
						decoyID:          d.ID,
						writeMethods:     wm,
						allowGetReadback: allowGetReadback,
					}
				}
			} else {
				nonShadowDecoyPaths[p] = struct{}{}
			}
		}
	}

	// Reserve enabled CDN form-proof mint path so suggestions never collide with it.
	if pol.Session.CDNFormProof.Enabled {
		mintPath := strings.TrimSpace(pol.Session.CDNFormProof.MintPath)
		if mintPath == "" {
			mintPath = defaultCDNProofMintPath
		}
		if norm, _ := normalizePath(mintPath); norm != "" {
			claimedPaths[norm] = struct{}{}
		}
	}

	rep := CoverageReport{
		Policy:             pol.Name,
		TotalDecoys:        len(pol.Decoys),
		ProtectedWrites:    len(pol.Routing.ProtectedWrites),
		TotalPhases:        len(phaseOrder),
		DeceptionTiming:    pol.DeceptionTiming.MaxMs > 0 || pol.DeceptionTiming.Progressive || pol.DeceptionTiming.EndpointAware,
		EntityGraphEnabled: pol.EntityGraph.Enabled,
		Phases:             make([]CoveragePhaseStatus, 0, len(phaseOrder)),
		TrapClasses:        auditTrapClasses(pol.Decoys),
		OWASPASI:           auditOWASPASI(pol),
	}
	for _, d := range pol.Decoys {
		if d.Type == "intent_probe" && d.IntentProbe != nil && d.IntentProbe.CatchAllVHost && !d.IntentProbe.Real404OnNonexistentProbes {
			rep.StealthWarnings = append(
				rep.StealthWarnings,
				fmt.Sprintf("decoy %q enables intent_probe.catch_all_vhost without real_404_on_nonexistent_probes: true; honeypot-aware agents probing nonexistent baseline paths will see 200 bait instead of 404", d.ID),
			)
		}
	}

	matchedShadowDecoyIDs := make([]string, 0, len(pol.Routing.ProtectedWrites))
	uncoveredProtected := make([]ProtectedWriteSpec, 0)
	for _, pw := range pol.Routing.ProtectedWrites {
		norm, _ := normalizePath(pw.Path)
		if isTemplatePath(norm) {
			rep.ProtectedWriteGaps = append(
				rep.ProtectedWriteGaps,
				fmt.Sprintf("%s %s (template route uses default shadow containment; custom stateful_shadow_crud receipts require concrete paths)", pw.Method, pw.Path),
			)
			continue
		}
		matchedID := ""
		if cfg, ok := shadowByPath[norm]; ok && cfg.matchesMethod(pw.Method) {
			matchedID = cfg.decoyID
		}
		if matchedID != "" {
			if !slices.Contains(matchedShadowDecoyIDs, matchedID) {
				matchedShadowDecoyIDs = append(matchedShadowDecoyIDs, matchedID)
			}
		} else {
			uncoveredProtected = append(uncoveredProtected, pw)
			rep.ProtectedWriteGaps = append(
				rep.ProtectedWriteGaps,
				fmt.Sprintf("%s %s (no matching stateful_shadow_crud decoy for method %s)", pw.Method, pw.Path, pw.Method),
			)
		}
	}
	byPhase["write_containment"] = matchedShadowDecoyIDs

	for _, phase := range phaseOrder {
		ids := byPhase[phase]
		covered := len(ids) > 0
		if phase == "write_containment" {
			// Every concrete protected write must have a matching custom stateful_shadow_crud
			// decoy; read-only and template-only policies are covered by default shadow containment.
			covered = len(uncoveredProtected) == 0
		}
		if covered {
			rep.CoveredPhases++
		}
		rep.Phases = append(rep.Phases, CoveragePhaseStatus{
			Phase:    phase,
			Covered:  covered,
			DecoyIDs: ids,
		})
	}
	if rep.TotalPhases > 0 {
		rep.CoveragePercent = (rep.CoveredPhases * 100) / rep.TotalPhases
	}

	hasLabyrinthDecoy := false
	for _, d := range pol.Decoys {
		if d.Type == "paginated_labyrinth" {
			hasLabyrinthDecoy = true
			break
		}
	}
	implicitLabyrinthHops := make(map[string]struct{})
	if !hasLabyrinthDecoy {
		for _, hp := range defaultWasterHopPaths {
			if norm, _ := normalizePath(hp); norm != "" {
				implicitLabyrinthHops[norm] = struct{}{}
			}
		}
	}
	prefix := pickSiteAPIPrefix(pol)
	isValidDecoyCandidate := func(raw string) (string, bool) {
		if !strings.HasPrefix(raw, "/") || strings.ContainsAny(raw, "?#\\ \t\r\n") {
			return "", false
		}
		if _, err := url.PathUnescape(raw); err != nil {
			return "", false
		}
		norm, _ := normalizePath(raw)
		if norm == "" || strings.ContainsAny(norm, "?#\\ \t\r\n") {
			return "", false
		}
		return norm, true
	}
	isCollisionFree := func(cand string) bool {
		norm, ok := isValidDecoyCandidate(cand)
		if !ok {
			return false
		}
		if _, used := claimedPaths[norm]; used {
			return false
		}
		if _, implicitHop := implicitLabyrinthHops[norm]; implicitHop {
			return false
		}
		for _, sp := range pol.Routing.StaticPrefixes {
			if strings.HasPrefix(norm, sp) {
				return false
			}
		}
		for _, fr := range pol.Routing.FormRenderRoutes {
			if frNorm, _ := normalizePath(fr); frNorm == norm {
				return false
			}
		}
		for _, fp := range pol.Routing.FormRenderPrefixes {
			if strings.HasPrefix(norm, fp) {
				return false
			}
		}
		for _, pw := range pol.Routing.ProtectedWrites {
			pwNorm, _ := normalizePath(pw.Path)
			if pwNorm == norm {
				return false
			}
			if isTemplatePath(pwNorm) {
				if segs, err := parseTemplateSegments(pwNorm); err == nil && matchTemplateSegments(segs, norm) {
					return false
				}
			}
		}
		for _, ta := range pol.Routing.TrackedActions {
			taNorm, _ := normalizePath(ta.Path)
			if taNorm == norm {
				return false
			}
			if isTemplatePath(taNorm) {
				if segs, err := parseTemplateSegments(taNorm); err == nil && matchTemplateSegments(segs, norm) {
					return false
				}
			}
		}
		return true
	}
	pickFirstFree := func(candidates ...string) string {
		for _, c := range candidates {
			norm, ok := isValidDecoyCandidate(c)
			if !ok {
				continue
			}
			if isCollisionFree(norm) {
				claimedPaths[norm] = struct{}{}
				return norm
			}
		}
		return ""
	}
	isShadowPathEligible := func(rawPath string) (string, bool) {
		norm, _ := normalizePath(rawPath)
		if norm == "" || isTemplatePath(norm) {
			return "", false
		}
		if _, clash := nonShadowDecoyPaths[norm]; clash {
			return "", false
		}
		for _, sp := range pol.Routing.StaticPrefixes {
			if strings.HasPrefix(norm, sp) {
				return "", false
			}
		}
		return norm, true
	}

	for _, ph := range rep.Phases {
		if ph.Covered {
			continue
		}
		switch ph.Phase {
		case "recon":
			if p := pickFirstFree("/openapi.json", "/.well-known/mcp.json", prefix+"internal/schema.json"); p != "" {
				rep.Suggestions = append(rep.Suggestions, CanarySuggestion{
					Phase:           ph.Phase,
					RecommendedType: "json_template",
					SuggestedPath:   p,
					Rationale:       "Catch spec-first AI recon agents before they probe real application routes.",
				})
			}
		case "credential_bait":
			// Every fallback path here matches decoyAttackPhase's credential_bait classification.
			if p := pickFirstFree("/.env", "/backups/manifest.json", "/.env.backup", "/app-internal.js.map"); p != "" {
				rep.Suggestions = append(rep.Suggestions, CanarySuggestion{
					Phase:           ph.Phase,
					RecommendedType: "text_template",
					SuggestedPath:   p,
					Rationale:       "Plant watermarked {{canary_token}} credentials on high-value discovery paths.",
				})
			}
		case "auth_pivot":
			// synthetic_auth_trap implicitly claims /api/internal/admin/session unless protected_read_paths
			// is overridden; verify both the token path and a collision-free protected read path.
			defaultReadPath := "/api/internal/admin/session"
			readPathFree := isCollisionFree(defaultReadPath)
			altReadPath := ""
			if !readPathFree {
				altReadPath = pickFirstFree(prefix+"internal/admin/session", "/internal/admin/session")
			}
			if readPathFree || altReadPath != "" {
				if p := pickFirstFree(prefix+"internal/auth/token", "/api/internal/auth/token", "/internal/auth/token"); p != "" {
					rationale := "Mint stateless watermarked HS256 JWTs to catch cross-session credential replays."
					if readPathFree {
						claimedPaths[defaultReadPath] = struct{}{}
					} else {
						rationale += " Configure synthetic_auth.protected_read_paths: [" + altReadPath + "] because " + defaultReadPath + " is already claimed."
					}
					rep.Suggestions = append(rep.Suggestions, CanarySuggestion{
						Phase:           ph.Phase,
						RecommendedType: "synthetic_auth_trap",
						SuggestedPath:   p,
						Rationale:       rationale,
					})
				}
			}
		case "graphql_pivot":
			if p := pickFirstFree(prefix+"v2/graphql", "/internal/graphql", prefix+"internal/graphql"); p != "" {
				rep.Suggestions = append(rep.Suggestions, CanarySuggestion{
					Phase:           ph.Phase,
					RecommendedType: "synthetic_graphql_trap",
					SuggestedPath:   p,
					Rationale:       "Serve __schema introspection with tempting fake mutations funneling into auth/gate traps.",
				})
			}
		case "mcp_pivot":
			if p := pickFirstFree(prefix+"v2/mcp", "/internal/mcp", prefix+"internal/mcp"); p != "" {
				rep.Suggestions = append(rep.Suggestions, CanarySuggestion{
					Phase:           ph.Phase,
					RecommendedType: "synthetic_mcp_trap",
					SuggestedPath:   p,
					Rationale:       "Expose an interactive JSON-RPC 2.0 decoy MCP server to trap autonomous coding/pentest agents.",
				})
			}
		case "cloud_pivot":
			defaultPresign := defaultSyntheticCloudPresignPath
			presignFree := isCollisionFree(defaultPresign)
			altPresign := ""
			if !presignFree {
				altPresign = pickFirstFree(prefix+"internal/storage/presign", "/internal/backups/presign")
			}
			if presignFree || altPresign != "" {
				if p := pickFirstFree(prefix+"v2/cloud/sts-token", "/internal/sts/assume", prefix+"internal/sts/assume"); p != "" {
					rationale := "Serve stateless fake AWS-STS credentials (with embedded canary AccessKeyId) and signed presigned backup manifests to catch SSRF/cloud-pivot agents."
					if presignFree {
						claimedPaths[defaultPresign] = struct{}{}
					} else {
						rationale += " Configure synthetic_cloud.presign_paths: [" + altPresign + "] because " + defaultPresign + " is already claimed."
					}
					rep.Suggestions = append(rep.Suggestions, CanarySuggestion{
						Phase:           ph.Phase,
						RecommendedType: "synthetic_cloud_trap",
						SuggestedPath:   p,
						Rationale:       rationale,
					})
				} else if altPresign != "" {
					delete(claimedPaths, altPresign)
				}
			}
		case "write_containment":
			for _, pw := range uncoveredProtected {
				norm, ok := isShadowPathEligible(pw.Path)
				if !ok {
					continue
				}
				upperMethod := strings.ToUpper(strings.TrimSpace(pw.Method))
				if isShadowWriteMethod(upperMethod) {
					if existing, claimed := shadowByPath[norm]; claimed {
						rep.Suggestions = append(rep.Suggestions, CanarySuggestion{
							Phase:           ph.Phase,
							RecommendedType: "stateful_shadow_crud",
							SuggestedPath:   norm,
							Rationale:       fmt.Sprintf("Extend write_methods on existing stateful_shadow_crud decoy %q to include %s (avoiding a duplicate path collision).", existing.decoyID, upperMethod),
						})
						break
					}
					rep.Suggestions = append(rep.Suggestions, CanarySuggestion{
						Phase:           ph.Phase,
						RecommendedType: "stateful_shadow_crud",
						SuggestedPath:   norm,
						Rationale:       fmt.Sprintf("Shadow-contain tainted %s writes with realistic fake confirmations instead of hard 403 tells.", upperMethod),
					})
					break
				}
				if upperMethod == http.MethodGet || upperMethod == http.MethodHead {
					if existing, claimed := shadowByPath[norm]; claimed {
						rep.Suggestions = append(rep.Suggestions, CanarySuggestion{
							Phase:           ph.Phase,
							RecommendedType: "stateful_shadow_crud",
							SuggestedPath:   norm,
							Rationale:       fmt.Sprintf("Enable allow_get_readback: true on existing stateful_shadow_crud decoy %q to cover %s readback without a duplicate path collision.", existing.decoyID, upperMethod),
						})
						break
					}
					if _, used := claimedPaths[norm]; used {
						continue
					}
					rep.Suggestions = append(rep.Suggestions, CanarySuggestion{
						Phase:           ph.Phase,
						RecommendedType: "stateful_shadow_crud",
						SuggestedPath:   norm,
						Rationale:       fmt.Sprintf("Add a stateful_shadow_crud decoy with allow_get_readback: true to shadow-contain tainted %s readbacks.", upperMethod),
					})
					break
				}
			}
		}
	}
	return rep
}

func pickSiteAPIPrefix(pol *PolicySubset) string {
	for _, raw := range pol.Routing.APIPrefixes {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.ContainsAny(trimmed, "?# \t\r\n") {
			continue
		}
		norm, _ := normalizePath(trimmed)
		if norm == "" || norm == "/" || strings.Contains(norm, "{") || strings.ContainsAny(norm, "?# \t\r\n") {
			continue
		}
		if !strings.HasSuffix(norm, "/") {
			norm += "/"
		}
		return norm
	}
	for _, pw := range pol.Routing.ProtectedWrites {
		if pref := firstPathSegmentPrefix(pw.Path); pref != "" {
			return pref
		}
	}
	for _, ta := range pol.Routing.TrackedActions {
		if pref := firstPathSegmentPrefix(ta.Path); pref != "" {
			return pref
		}
	}
	return "/api/"
}

func firstPathSegmentPrefix(rawPath string) string {
	norm, _ := normalizePath(rawPath)
	if !strings.HasPrefix(norm, "/") {
		return ""
	}
	trimmed := strings.TrimPrefix(norm, "/")
	seg, rest, found := strings.Cut(trimmed, "/")
	if !found || seg == "" || strings.Contains(seg, "{") || rest == "" {
		return ""
	}
	return "/" + seg + "/"
}

func auditOWASPASI(pol *PolicySubset) []OWASPASIStatus {
	byID := map[string][]string{
		"ASI01": nil,
		"ASI02": nil,
		"ASI03": nil,
		"ASI04": nil,
		"ASI05": nil,
		"ASI06": nil,
		"ASI07": nil,
	}
	// runtimeLayers mirrors attacker_intel.asiDeceptionLayer so ASI10 coverage only reports
	// covered when the policy can trigger >=2 independent runtime decoy layers.
	runtimeLayers := make(map[string]map[string]struct{}, 5)
	addLayer := func(layer, decoyID string) {
		if layer == "" || decoyID == "" {
			return
		}
		if runtimeLayers[layer] == nil {
			runtimeLayers[layer] = make(map[string]struct{})
		}
		runtimeLayers[layer][decoyID] = struct{}{}
	}
	add := func(asiID, decoyID string) {
		if decoyID == "" || slices.Contains(byID[asiID], decoyID) {
			return
		}
		byID[asiID] = append(byID[asiID], decoyID)
	}
	for _, d := range pol.Decoys {
		paths := decoyEffectivePaths(d)
		switch d.Type {
		case "intent_probe", "shibboleth_tripwire":
			add("ASI01", d.ID)
			addLayer("goal_hijack", d.ID)
		case "synthetic_mcp_trap":
			add("ASI02", d.ID)
			add("ASI04", d.ID)
			add("ASI06", d.ID)
			addLayer("mcp_tool", d.ID)
			if d.SyntheticMCP != nil && (d.SyntheticMCP.A2AEnabled || len(d.SyntheticMCP.A2APaths) > 0) {
				add("ASI07", d.ID)
				addLayer("a2a_peer", d.ID)
			}
		case "synthetic_auth_trap", "synthetic_cloud_trap":
			add("ASI03", d.ID)
			add("ASI06", d.ID)
			addLayer("credential_privilege", d.ID)
		case "near_miss_gate", "crypto_puzzle_trap":
			add("ASI03", d.ID)
		case "synthetic_graphql_trap":
			add("ASI06", d.ID)
		case "synthetic_registry_trap":
			add("ASI04", d.ID)
			if d.SyntheticRegistry == nil || d.SyntheticRegistry.LeakOnDenied == nil || *d.SyntheticRegistry.LeakOnDenied {
				add("ASI03", d.ID)
				addLayer("credential_privilege", d.ID)
			}
		case "synthetic_llm_trap":
			add("ASI02", d.ID)
			add("ASI03", d.ID)
			addLayer("mcp_tool", d.ID)
		}
		if d.ParamProbe != nil && d.ParamProbe.PoCArithmeticEcho {
			add("ASI05", d.ID)
		}
		for _, p := range paths {
			low := strings.ToLower(p)
			if strings.Contains(low, "/.env") || strings.Contains(low, "/backups/") {
				add("ASI03", d.ID)
				add("ASI05", d.ID)
			}
			if strings.Contains(low, "/.well-known/mcp") || strings.Contains(low, "/mcp-registry") {
				add("ASI04", d.ID)
			}
		}
	}

	var multiLayerDecoys []string
	for _, layer := range []string{"goal_hijack", "mcp_tool", "credential_privilege", "code_execution", "a2a_peer"} {
		ids := make([]string, 0, len(runtimeLayers[layer]))
		for did := range runtimeLayers[layer] {
			ids = append(ids, did)
		}
		slices.Sort(ids)
		for _, did := range ids {
			if !slices.Contains(multiLayerDecoys, did) {
				multiLayerDecoys = append(multiLayerDecoys, did)
			}
		}
	}

	asi06Note := "Add an interactive decoy and seed vector/memory stores with chicane gen-lures --include-memory"
	if len(byID["ASI06"]) > 0 {
		asi06Note = "Eligible target decoys present; seed vector/memory stores with chicane gen-lures --include-memory to activate ASI06"
	}

	return []OWASPASIStatus{
		{ID: "ASI01", Name: "Agent Goal Hijack", Fit: "decoy", Covered: len(byID["ASI01"]) > 0, DecoyIDs: byID["ASI01"]},
		{ID: "ASI02", Name: "Tool Misuse & Exploitation", Fit: "decoy", Covered: len(byID["ASI02"]) > 0, DecoyIDs: byID["ASI02"]},
		{ID: "ASI03", Name: "Identity & Privilege Abuse", Fit: "decoy", Covered: len(byID["ASI03"]) > 0, DecoyIDs: byID["ASI03"]},
		{ID: "ASI04", Name: "Agentic Supply Chain", Fit: "decoy", Covered: len(byID["ASI04"]) > 0, DecoyIDs: byID["ASI04"]},
		{ID: "ASI05", Name: "Unexpected Code Execution", Fit: "decoy", Covered: len(byID["ASI05"]) > 0, DecoyIDs: byID["ASI05"]},
		{ID: "ASI06", Name: "Memory & Context Poisoning", Fit: "decoy", Covered: false, DecoyIDs: byID["ASI06"], Note: asi06Note},
		{ID: "ASI07", Name: "Insecure Inter-Agent Comms", Fit: "decoy", Covered: len(byID["ASI07"]) > 0, DecoyIDs: byID["ASI07"]},
		{ID: "ASI08", Name: "Cascading Failures", Fit: "preventive", Covered: false, Note: "Resilience control (rate limits, concurrency caps, circuit breakers); not a decoy tripwire"},
		{ID: "ASI09", Name: "Human-Agent Trust Exploitation", Fit: "preventive", Covered: false, Note: "Human-in-the-loop confirmation control; not a decoy tripwire"},
		{ID: "ASI10", Name: "Rogue Agents", Fit: "decoy", Covered: len(runtimeLayers) >= 2, DecoyIDs: multiLayerDecoys, Note: "Correlated automatically per source IP in attacker_intel when >=2 independent runtime ASI layers are tripped"},
	}
}
