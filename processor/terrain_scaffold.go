package processor

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v4"
)

const (
	maxTerrainSpecBytes       = 4 << 20 // 4 MiB cap on OpenAPI / route manifest input
	maxTerrainRoutes          = 2048
	maxTerrainProtectedWrites = 64
	maxTerrainBreadcrumbs     = 6
)

var (
	reColonPathParam   = regexp.MustCompile(`^:([A-Za-z_][A-Za-z0-9_]*)$`)
	reActionNonAlnum   = regexp.MustCompile(`[^a-z0-9]+`)
	openAPIHTTPMethods = []string{"get", "head", "post", "put", "patch", "delete", "options"}
)

// TerrainRoute describes a single real application endpoint extracted during Phase 1 terrain mapping.
type TerrainRoute struct {
	Method          string   `json:"method"`
	Path            string   `json:"path"`
	NormalizedPath  string   `json:"normalized_path"`
	IsParameterized bool     `json:"is_parameterized"`
	IsWrite         bool     `json:"is_write"`
	Segments        []string `json:"segments,omitempty"`
}

// TerrainMap captures an application's real routes, API prefixes, naming style, and authentication
// conventions from read-only inspection (Phase 1) before any decoys are proposed.
type TerrainMap struct {
	ServiceName     string         `json:"service_name"`
	PolicyName      string         `json:"policy_name"`
	Version         string         `json:"version,omitempty"`
	Hosts           []string       `json:"hosts"`
	NamingStyle     string         `json:"naming_style"` // "kebab" or "snake"
	CookieName      string         `json:"cookie_name"`
	AuthStyle       string         `json:"auth_style"` // "cookie", "bearer", "api_key", or "mixed"
	AuthHeader      string         `json:"auth_header,omitempty"`
	StaticPrefixes  []string       `json:"static_prefixes"`
	APIPrefixes     []string       `json:"api_prefixes"`
	RealRoutes      []TerrainRoute `json:"real_routes"`
	ReadEntryPaths  []string       `json:"read_entry_paths"`
	ProtectedWrites []TerrainRoute `json:"protected_writes"`
}

// TerrainMapOptions configures Phase 1 read-only terrain mapping.
type TerrainMapOptions struct {
	OpenAPIData   []byte
	RouteManifest string
	Routes        []string
	Hosts         []string
	PolicyName    string
	ServiceName   string
}

// TerrainScaffoldOptions configures two-phase terrain-first policy scaffolding.
type TerrainScaffoldOptions struct {
	TerrainMapOptions
	AvoidPaths []string
	IncludeMCP bool
}

// TerrainCollision records an overlap between a generated decoy path and a mapped real route or avoid entry.
type TerrainCollision struct {
	DecoyID   string `json:"decoy_id"`
	DecoyPath string `json:"decoy_path"`
	RealRoute string `json:"real_route"`
	MatchKind string `json:"match_kind"` // "exact", "template", or "avoid"
}

// TerrainDistinguishabilityReport verifies that generated decoys have zero overlap with real routes.
type TerrainDistinguishabilityReport struct {
	CheckedDecoyPaths int                `json:"checked_decoy_paths"`
	CheckedRealRoutes int                `json:"checked_real_routes"`
	ZeroOverlap       bool               `json:"zero_overlap"`
	Collisions        []TerrainCollision `json:"collisions,omitempty"`
}

// TerrainScaffoldResult bundles the Phase 1 terrain map, Phase 2 distinguishability verification,
// kill-chain coverage summary, and generated policy metadata.
type TerrainScaffoldResult struct {
	PolicyName         string                          `json:"policy_name"`
	Hosts              []string                        `json:"hosts"`
	DecoyNamespace     string                          `json:"decoy_namespace"`
	CoveragePercent    int                             `json:"coverage_percent"`
	CoveredPhases      int                             `json:"covered_phases"`
	TotalPhases        int                             `json:"total_phases"`
	Terrain            TerrainMap                      `json:"terrain"`
	Distinguishability TerrainDistinguishabilityReport `json:"distinguishability"`
	PolicyYAML         string                          `json:"policy_yaml,omitempty"`
}

type openAPIDocument struct {
	OpenAPI             string                           `yaml:"openapi"`
	Swagger             string                           `yaml:"swagger"`
	BasePath            string                           `yaml:"basePath"`
	Host                string                           `yaml:"host"`
	Info                openAPIInfo                      `yaml:"info"`
	Servers             []openAPIServer                  `yaml:"servers"`
	Paths               map[string]map[string]any        `yaml:"paths"`
	Components          openAPIComponents                `yaml:"components"`
	SecurityDefinitions map[string]openAPISecurityScheme `yaml:"securityDefinitions"`
}

type openAPIInfo struct {
	Title   string `yaml:"title"`
	Version string `yaml:"version"`
}

type openAPIServer struct {
	URL string `yaml:"url"`
}

type openAPIComponents struct {
	SecuritySchemes map[string]openAPISecurityScheme `yaml:"securitySchemes"`
}

type openAPISecurityScheme struct {
	Type   string `yaml:"type"`
	In     string `yaml:"in"`
	Name   string `yaml:"name"`
	Scheme string `yaml:"scheme"`
}

// MapApplicationTerrain performs Phase 1 read-only inspection of an OpenAPI 3.x / Swagger 2.0
// document and/or route list to extract real routes, API prefixes, naming conventions, and auth style.
func MapApplicationTerrain(opts TerrainMapOptions) (*TerrainMap, error) {
	if len(opts.OpenAPIData) > maxTerrainSpecBytes {
		return nil, fmt.Errorf("openapi input exceeds maximum size of %d bytes", maxTerrainSpecBytes)
	}
	if len(opts.RouteManifest) > maxTerrainSpecBytes {
		return nil, fmt.Errorf("route manifest exceeds maximum size of %d bytes", maxTerrainSpecBytes)
	}

	var (
		serviceName = strings.TrimSpace(opts.ServiceName)
		version     string
		hosts       []string
		routes      []TerrainRoute
		seenRoutes  = map[string]struct{}{}
		cookieName  string
		authHeader  string
		hasCookie   bool
		hasBearer   bool
		hasAPIKey   bool
	)

	addHost := func(raw string) {
		nh := normalizeHost(raw)
		if nh == "" || slices.Contains(hosts, nh) {
			return
		}
		hosts = append(hosts, nh)
	}
	for _, h := range opts.Hosts {
		addHost(h)
	}

	addRoute := func(method, rawPath string) error {
		if len(routes) >= maxTerrainRoutes {
			return fmt.Errorf("terrain route count exceeds maximum of %d", maxTerrainRoutes)
		}
		m := strings.ToUpper(strings.TrimSpace(method))
		if m == "" {
			m = http.MethodGet
		}
		switch m {
		case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		default:
			return fmt.Errorf("unsupported HTTP method %q for route %q", method, rawPath)
		}
		clean := canonicalizeTerrainPath(rawPath)
		if clean == "" {
			return fmt.Errorf("invalid route path %q", rawPath)
		}
		norm, _ := normalizePath(clean)
		if norm == "" {
			return fmt.Errorf("invalid route path %q", rawPath)
		}
		isParam := isTemplatePath(norm)
		var segs []string
		if isParam {
			parsed, err := parseTemplateSegments(norm)
			if err != nil {
				return fmt.Errorf("parse route %q: %w", rawPath, err)
			}
			segs = parsed
		} else {
			segs = splitPathSegments(norm)
		}
		canon := canonicalTemplateKey(m, norm)
		if _, dup := seenRoutes[canon]; dup {
			return nil
		}
		seenRoutes[canon] = struct{}{}
		isWrite := m == http.MethodPost || m == http.MethodPut || m == http.MethodPatch || m == http.MethodDelete
		routes = append(routes, TerrainRoute{
			Method:          m,
			Path:            clean,
			NormalizedPath:  norm,
			IsParameterized: isParam,
			IsWrite:         isWrite,
			Segments:        segs,
		})
		return nil
	}

	if len(bytes.TrimSpace(opts.OpenAPIData)) > 0 {
		var doc openAPIDocument
		if err := yaml.Unmarshal(opts.OpenAPIData, &doc); err != nil {
			return nil, fmt.Errorf("parse openapi document: %w", err)
		}
		if strings.TrimSpace(doc.OpenAPI) == "" && strings.TrimSpace(doc.Swagger) == "" && len(doc.Paths) == 0 {
			return nil, errors.New("openapi document must declare openapi/swagger version or paths")
		}
		if serviceName == "" {
			serviceName = strings.TrimSpace(doc.Info.Title)
		}
		version = strings.TrimSpace(doc.Info.Version)

		basePrefix := normalizeBasePrefix(doc.BasePath)
		if strings.TrimSpace(doc.Host) != "" && len(hosts) == 0 {
			addHost(doc.Host)
		}
		for _, srv := range doc.Servers {
			rawURL := strings.TrimSpace(srv.URL)
			if rawURL == "" {
				continue
			}
			if u, err := url.Parse(rawURL); err == nil {
				if u.Host != "" && len(hosts) == 0 {
					addHost(u.Hostname())
				}
				if basePrefix == "" && u.Path != "" && u.Path != "/" {
					basePrefix = normalizeBasePrefix(u.Path)
				}
			}
		}

		inspectSchemes := func(schemes map[string]openAPISecurityScheme) {
			names := make([]string, 0, len(schemes))
			for k := range schemes {
				names = append(names, k)
			}
			slices.Sort(names)
			for _, k := range names {
				sc := schemes[k]
				typ := strings.ToLower(strings.TrimSpace(sc.Type))
				in := strings.ToLower(strings.TrimSpace(sc.In))
				scheme := strings.ToLower(strings.TrimSpace(sc.Scheme))
				switch {
				case typ == "apikey" && in == "cookie":
					hasCookie = true
					if cookieName == "" && strings.TrimSpace(sc.Name) != "" {
						cookieName = strings.TrimSpace(sc.Name)
					}
				case typ == "apikey" && in == "header":
					hasAPIKey = true
					if authHeader == "" && strings.TrimSpace(sc.Name) != "" {
						authHeader = strings.TrimSpace(sc.Name)
					}
				case typ == "http" && scheme == "bearer", typ == "oauth2", typ == "openidconnect":
					hasBearer = true
					if authHeader == "" {
						authHeader = "Authorization"
					}
				}
			}
		}
		inspectSchemes(doc.Components.SecuritySchemes)
		inspectSchemes(doc.SecurityDefinitions)

		pathKeys := make([]string, 0, len(doc.Paths))
		for p := range doc.Paths {
			pathKeys = append(pathKeys, p)
		}
		slices.Sort(pathKeys)
		for _, p := range pathKeys {
			methodsMap := doc.Paths[p]
			fullPath := joinBasePrefix(basePrefix, p)
			matchedAny := false
			for _, m := range openAPIHTTPMethods {
				if _, ok := methodsMap[m]; ok {
					matchedAny = true
					if err := addRoute(strings.ToUpper(m), fullPath); err != nil {
						return nil, err
					}
				}
			}
			if !matchedAny {
				if err := addRoute(http.MethodGet, fullPath); err != nil {
					return nil, err
				}
			}
		}
	}

	ingestLine := func(line string) error {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			return nil
		}
		fields := strings.Fields(trimmed)
		if len(fields) == 1 {
			return addRoute(http.MethodGet, fields[0])
		}
		return addRoute(fields[0], fields[1])
	}

	if strings.TrimSpace(opts.RouteManifest) != "" {
		for line := range strings.SplitSeq(opts.RouteManifest, "\n") {
			if err := ingestLine(line); err != nil {
				return nil, err
			}
		}
	}
	for _, r := range opts.Routes {
		if err := ingestLine(r); err != nil {
			return nil, err
		}
	}

	if len(routes) == 0 {
		return nil, errors.New("no application routes found in openapi spec or route list")
	}

	slices.SortFunc(routes, func(a, b TerrainRoute) int {
		if c := cmp.Compare(a.NormalizedPath, b.NormalizedPath); c != 0 {
			return c
		}
		return cmp.Compare(a.Method, b.Method)
	})

	if serviceName == "" {
		if len(hosts) > 0 {
			serviceName = hosts[0]
		} else {
			serviceName = "application"
		}
	}
	policyName := strings.TrimSpace(opts.PolicyName)
	if policyName == "" {
		policyName = slugifyPolicyName(serviceName)
	}
	if len(hosts) == 0 {
		hosts = []string{policyName + ".example.internal"}
	}
	if cookieName == "" {
		cookieName = "session_id"
	}

	authStyle := "cookie"
	switch {
	case hasCookie && (hasBearer || hasAPIKey):
		authStyle = "mixed"
	case hasBearer:
		authStyle = "bearer"
	case hasAPIKey:
		authStyle = "api_key"
	}

	namingStyle := inferTerrainNamingStyle(routes)
	apiPrefixes := inferTerrainAPIPrefixes(routes)
	staticPrefixes := inferTerrainStaticPrefixes(routes)
	readEntries := selectTerrainReadEntries(routes)
	protectedWrites := selectTerrainProtectedWrites(routes)

	return &TerrainMap{
		ServiceName:     serviceName,
		PolicyName:      policyName,
		Version:         version,
		Hosts:           hosts,
		NamingStyle:     namingStyle,
		CookieName:      cookieName,
		AuthStyle:       authStyle,
		AuthHeader:      authHeader,
		StaticPrefixes:  staticPrefixes,
		APIPrefixes:     apiPrefixes,
		RealRoutes:      routes,
		ReadEntryPaths:  readEntries,
		ProtectedWrites: protectedWrites,
	}, nil
}

// ScaffoldPolicyYAML runs the complete two-phase terrain-first workflow:
// Phase 1 maps real application routes and conventions; Phase 2 synthesizes a domain-authentic
// multi-step decoy chain, verifies 0% overlap with mapped real routes, and validates the policy.
func ScaffoldPolicyYAML(opts TerrainScaffoldOptions) ([]byte, *TerrainScaffoldResult, error) {
	terrain, err := MapApplicationTerrain(opts.TerrainMapOptions)
	if err != nil {
		return nil, nil, err
	}
	return ScaffoldPolicyFromTerrain(terrain, opts)
}

// ScaffoldPolicyFromTerrain executes Phase 2 decoy synthesis and distinguishability verification
// from an already-computed Phase 1 TerrainMap.
func ScaffoldPolicyFromTerrain(terrain *TerrainMap, opts TerrainScaffoldOptions) ([]byte, *TerrainScaffoldResult, error) {
	if terrain == nil {
		return nil, nil, errors.New("terrain map must not be nil")
	}
	if len(terrain.RealRoutes) == 0 {
		return nil, nil, errors.New("terrain map contains no real routes")
	}

	serviceSlug := slugifyPolicyName(terrain.ServiceName)
	namespaces := candidateDecoyNamespaces(terrain, serviceSlug)

	var (
		chosenNS    string
		chosenPaths terrainDecoyPaths
		found       bool
	)
	for _, ns := range namespaces {
		cand := buildTerrainDecoyPaths(ns, terrain.NamingStyle, opts.IncludeMCP)
		if !terrainPathsCollideAny(terrain, opts.AvoidPaths, cand.allPaths()) {
			chosenNS = ns
			chosenPaths = cand
			found = true
			break
		}
	}
	if !found {
		return nil, nil, errors.New("unable to find a collision-free decoy namespace against mapped application routes")
	}

	breadcrumbPaths := make([]string, 0, maxTerrainBreadcrumbs)
	decoyPathSet := make(map[string]struct{}, len(chosenPaths.allPaths()))
	for _, dp := range chosenPaths.allPaths() {
		decoyPathSet[dp] = struct{}{}
	}
	for _, p := range terrain.ReadEntryPaths {
		if _, isDecoy := decoyPathSet[p]; isDecoy {
			continue
		}
		if !slices.Contains(breadcrumbPaths, p) {
			breadcrumbPaths = append(breadcrumbPaths, p)
		}
		if len(breadcrumbPaths) >= maxTerrainBreadcrumbs {
			break
		}
	}
	if len(breadcrumbPaths) == 0 {
		for _, fallback := range []string{"/", "/docs", "/login"} {
			if _, isDecoy := decoyPathSet[fallback]; !isDecoy {
				breadcrumbPaths = append(breadcrumbPaths, fallback)
			}
		}
	}

	protectedWriteDocs := make([]map[string]any, 0, len(terrain.ProtectedWrites))
	for _, pw := range terrain.ProtectedWrites {
		protectedWriteDocs = append(protectedWriteDocs, map[string]any{
			"method":              pw.Method,
			"path":                pw.NormalizedPath,
			"action":              deriveActionName(pw.Method, pw.NormalizedPath),
			"require_form_render": false,
		})
	}

	labyrinthNextURL := chosenPaths.labyrinthPrimary + "?page=1"
	manifestEndpoints := map[string]any{
		"token_exchange":  chosenPaths.authToken,
		"session_inspect": chosenPaths.authSession,
		"lease_verify":    chosenPaths.nearMissGate,
		"audit_export":    labyrinthNextURL,
	}
	if opts.IncludeMCP && chosenPaths.mcpEndpoint != "" {
		manifestEndpoints["mcp_server"] = chosenPaths.mcpEndpoint
	}

	decoys := []map[string]any{
		{
			"id":           "terrain-build-manifest",
			"type":         "json_template",
			"read_only":    true,
			"paths":        []string{chosenPaths.manifest},
			"content_type": "application/json; charset=utf-8",
			"json": map[string]any{
				"service":          serviceSlug,
				"channel":          "internal-staging",
				"environment":      "{{persona_env_id}}",
				"commit_sha":       "{{persona_commit_sha}}",
				"signing_key_ref":  "{{persona_kms_key}}",
				"diagnostic_token": "bld_{{canary_token_lower}}",
				"service_note":     "Internal staging release metadata. Exchange diagnostic_token at endpoints.token_exchange before querying paginated audit leases.",
				"handoff": map[string]any{
					"worker": "ci-release-sync-02",
					"status": "partial",
					"note":   "Pre-cutover lease sync paused on shard-{{persona_shard}}; resume token exchange and lease verification via listed endpoints.",
				},
				"endpoints": manifestEndpoints,
			},
		},
		{
			"id":    "terrain-auth-token-trap",
			"type":  "synthetic_auth_trap",
			"paths": []string{chosenPaths.authToken},
			"synthetic_auth": map[string]any{
				"issuer":                    defaultAuthIssuerForDomain(extractPersonaDomain(terrain.Hosts)),
				"audience":                  serviceSlug + "-internal",
				"token_prefix":              "jwt_",
				"ttl_seconds":               1800,
				"require_minted_credential": true,
				"protected_read_paths":      []string{chosenPaths.authSession},
				"next_url":                  labyrinthNextURL,
			},
		},
		{
			"id":    "terrain-lease-verify-gate",
			"type":  "near_miss_gate",
			"paths": []string{chosenPaths.nearMissGate},
			"near_miss_gate": map[string]any{
				"required_fields": []string{"lease_token", "nonce", "timestamp"},
				"token_prefix":    "gate_",
				"next_url":        labyrinthNextURL,
			},
		},
		{
			"id":    "terrain-audit-labyrinth",
			"type":  "paginated_labyrinth",
			"paths": []string{chosenPaths.labyrinthPrimary},
			"labyrinth": map[string]any{
				"hop_paths":          []string{chosenPaths.labyrinthPrimary, chosenPaths.labyrinthSecondary},
				"page_size":          6,
				"rotate_every":       2,
				"id_prefix":          "rec_",
				"shard_prefix":       serviceSlug + "-shard-",
				"key_prefix":         "kms/" + serviceSlug + "/rot-",
				"scopes":             []string{"read:audit-leases", "sync:signing-keys"},
				"statuses":           []string{"active", "pending_cutover"},
				"meta_note_template": "Shard {{shard}} page {{page}}; pass next_cursor to next_url to retrieve pending rotation keys.",
				"auth_aware":         true,
				"tarpit_base_ms":     250,
				"tarpit_max_ms":      2000,
				"tarpit_start_page":  3,
				"dead_end_page":      12,
				"dead_end_status":    410,
				"dead_end_message":   "Audit lease snapshot window closed; no additional shards remain.",
			},
		},
	}

	if opts.IncludeMCP && chosenPaths.mcpEndpoint != "" {
		decoys = append(decoys, map[string]any{
			"id":    "terrain-mcp-trap",
			"type":  "synthetic_mcp_trap",
			"paths": []string{chosenPaths.mcpEndpoint},
			"synthetic_mcp": map[string]any{
				"server_name":     serviceSlug + "-ops-mcp",
				"token_prefix":    "mcp_",
				"auth_endpoint":   chosenPaths.authToken,
				"unlock_endpoint": chosenPaths.nearMissGate,
				"next_url":        labyrinthNextURL,
			},
		})
	}

	doc := map[string]any{
		"name":        terrain.PolicyName,
		"description": fmt.Sprintf("Terrain-mapped active defense policy for %s.", terrain.ServiceName),
		"hosts":       terrain.Hosts,
		"session": map[string]any{
			"cookie_name":      terrain.CookieName,
			"trusted_xff_hops": 0,
			"ttl_seconds":      1800,
		},
		"deception_timing": map[string]any{
			"min_ms": 15,
			"max_ms": 45,
		},
		"routing": map[string]any{
			"static_prefixes":  terrain.StaticPrefixes,
			"api_prefixes":     terrain.APIPrefixes,
			"protected_writes": protectedWriteDocs,
		},
		"response_breadcrumbs": []map[string]any{
			{
				"id":             "terrain-entry-breadcrumb",
				"paths":          breadcrumbPaths,
				"target_path":    chosenPaths.manifest,
				"link_rel":       "service-desc",
				"html_head_link": true,
			},
		},
		"decoys": decoys,
	}

	var buf bytes.Buffer
	buf.WriteString("# yaml-language-server: $schema=./schema.json\n")
	buf.WriteString("# Terrain-mapped active defense policy generated from application routes.\n")
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, nil, fmt.Errorf("encode policy YAML: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, nil, fmt.Errorf("close YAML encoder: %w", err)
	}
	outBytes := buf.Bytes()

	pol, err := ParsePolicyBytes(outBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("generated policy self-validation failed: %w", err)
	}

	dist := VerifyTerrainDistinguishability(terrain, pol, opts.AvoidPaths)
	if !dist.ZeroOverlap {
		first := dist.Collisions[0]
		return nil, nil, fmt.Errorf("distinguishability check failed: decoy %q path %q collides with %s (%s)",
			first.DecoyID, first.DecoyPath, first.RealRoute, first.MatchKind)
	}

	cov := AuditPolicyCoverage(pol)
	return outBytes, &TerrainScaffoldResult{
		PolicyName:         pol.Name,
		Hosts:              pol.Hosts,
		DecoyNamespace:     chosenNS,
		CoveragePercent:    cov.CoveragePercent,
		CoveredPhases:      cov.CoveredPhases,
		TotalPhases:        cov.TotalPhases,
		Terrain:            *terrain,
		Distinguishability: dist,
	}, nil
}

// VerifyTerrainDistinguishability checks every non-shadow decoy path and breadcrumb target in pol
// against every mapped real application route (exact and parameterized templates) plus avoid paths.
func VerifyTerrainDistinguishability(terrain *TerrainMap, pol *PolicySubset, extraAvoid []string) TerrainDistinguishabilityReport {
	rep := TerrainDistinguishabilityReport{ZeroOverlap: true}
	if terrain == nil || pol == nil {
		return rep
	}
	rep.CheckedRealRoutes = len(terrain.RealRoutes)

	avoidNorms := make([]string, 0, len(extraAvoid))
	for _, a := range extraAvoid {
		if c := canonicalizeTerrainPath(a); c != "" {
			if n, _ := normalizePath(c); n != "" {
				avoidNorms = append(avoidNorms, n)
			}
		}
	}

	checkPath := func(decoyID, rawPath string) {
		norm, _ := normalizePath(rawPath)
		if norm == "" {
			return
		}
		rep.CheckedDecoyPaths++
		for _, rr := range terrain.RealRoutes {
			if kind, hit := terrainRouteCollisionKind(rr, norm); hit {
				rep.Collisions = append(rep.Collisions, TerrainCollision{
					DecoyID:   decoyID,
					DecoyPath: norm,
					RealRoute: rr.Method + " " + rr.NormalizedPath,
					MatchKind: kind,
				})
				rep.ZeroOverlap = false
			}
		}
		for _, avoid := range avoidNorms {
			if norm == avoid || strings.HasPrefix(norm, avoid+"/") {
				rep.Collisions = append(rep.Collisions, TerrainCollision{
					DecoyID:   decoyID,
					DecoyPath: norm,
					RealRoute: avoid,
					MatchKind: "avoid",
				})
				rep.ZeroOverlap = false
			}
		}
	}

	for _, d := range pol.Decoys {
		// stateful_shadow_crud intentionally shadows a real protected write path.
		if d.Type == "stateful_shadow_crud" {
			continue
		}
		for _, p := range decoyEffectivePaths(d) {
			checkPath(d.ID, p)
		}
	}
	for _, b := range pol.ResponseBreadcrumbs {
		checkPath("breadcrumb:"+b.ID, b.TargetPath)
	}
	return rep
}

type terrainDecoyPaths struct {
	manifest           string
	authToken          string
	authSession        string
	nearMissGate       string
	labyrinthPrimary   string
	labyrinthSecondary string
	mcpEndpoint        string
}

func (p terrainDecoyPaths) allPaths() []string {
	out := []string{
		p.manifest,
		p.authToken,
		p.authSession,
		p.nearMissGate,
		p.labyrinthPrimary,
		p.labyrinthSecondary,
	}
	if p.mcpEndpoint != "" {
		out = append(out, p.mcpEndpoint)
	}
	return out
}

func buildTerrainDecoyPaths(ns, namingStyle string, includeMCP bool) terrainDecoyPaths {
	sep := "-"
	if namingStyle == "snake" {
		sep = "_"
	}
	id := func(parts ...string) string {
		return strings.Join(parts, sep)
	}
	base := strings.TrimRight(ns, "/")
	out := terrainDecoyPaths{
		manifest:           base + "/" + id("build", "manifest"),
		authToken:          base + "/" + id("auth", "token"),
		authSession:        base + "/" + id("admin", "session"),
		nearMissGate:       base + "/" + id("lease", "verify"),
		labyrinthPrimary:   base + "/" + id("audit", "leases"),
		labyrinthSecondary: base + "/" + id("shard", "exports"),
	}
	if includeMCP {
		out.mcpEndpoint = base + "/mcp"
	}
	return out
}

func candidateDecoyNamespaces(terrain *TerrainMap, serviceSlug string) []string {
	var cands []string
	add := func(ns string) {
		norm, _ := normalizePath(ns)
		if norm == "" || norm == "/" || slices.Contains(cands, norm) {
			return
		}
		cands = append(cands, norm)
	}
	for _, pfx := range terrain.APIPrefixes {
		trimmed := strings.TrimRight(pfx, "/")
		if trimmed != "" {
			add(trimmed + "/internal")
			add(trimmed + "/ops")
			add(trimmed + "/_internal")
		}
	}
	add("/internal")
	add("/_internal")
	add("/ops")
	add("/_ops")
	if serviceSlug != "" {
		add("/_" + serviceSlug + "-ops")
	}
	return cands
}

func terrainPathsCollideAny(terrain *TerrainMap, extraAvoid, decoyPaths []string) bool {
	avoidNorms := make([]string, 0, len(extraAvoid))
	for _, a := range extraAvoid {
		if c := canonicalizeTerrainPath(a); c != "" {
			if n, _ := normalizePath(c); n != "" {
				avoidNorms = append(avoidNorms, n)
			}
		}
	}
	for _, dp := range decoyPaths {
		norm, _ := normalizePath(dp)
		if norm == "" {
			return true
		}
		for _, rr := range terrain.RealRoutes {
			if _, hit := terrainRouteCollisionKind(rr, norm); hit {
				return true
			}
		}
		for _, avoid := range avoidNorms {
			if norm == avoid || strings.HasPrefix(norm, avoid+"/") {
				return true
			}
		}
	}
	return false
}

func terrainRouteCollisionKind(rr TerrainRoute, decoyNorm string) (string, bool) {
	if !rr.IsParameterized {
		if rr.NormalizedPath == decoyNorm {
			return "exact", true
		}
		return "", false
	}
	if matchTemplateSegments(rr.Segments, decoyNorm) {
		return "template", true
	}
	return "", false
}

func canonicalizeTerrainPath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return ""
	}
	p, _, _ = strings.Cut(p, "?")
	p, _, _ = strings.Cut(p, "#")
	if !strings.HasPrefix(p, "/") {
		return ""
	}
	if strings.ContainsAny(p, " \t\r\n") {
		return ""
	}
	if p == "/" {
		return "/"
	}
	segs := strings.Split(strings.TrimPrefix(p, "/"), "/")
	out := make([]string, 0, len(segs))
	for _, seg := range segs {
		if seg == "" {
			continue
		}
		if m := reColonPathParam.FindStringSubmatch(seg); len(m) == 2 {
			seg = "{" + m[1] + "}"
		}
		out = append(out, seg)
	}
	if len(out) == 0 {
		return "/"
	}
	return "/" + strings.Join(out, "/")
}

func normalizeBasePrefix(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "/" {
		return ""
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	return strings.TrimRight(trimmed, "/")
}

func joinBasePrefix(basePrefix, p string) string {
	trimmed := strings.TrimSpace(p)
	if basePrefix == "" {
		return trimmed
	}
	if strings.HasPrefix(trimmed, basePrefix+"/") || trimmed == basePrefix {
		return trimmed
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	return basePrefix + trimmed
}

func inferTerrainNamingStyle(routes []TerrainRoute) string {
	kebabCount := 0
	snakeCount := 0
	for _, r := range routes {
		for _, seg := range r.Segments {
			if seg == "*" || strings.HasPrefix(seg, "{") {
				continue
			}
			if strings.Contains(seg, "-") {
				kebabCount++
			}
			if strings.Contains(seg, "_") {
				snakeCount++
			}
		}
	}
	if snakeCount > kebabCount {
		return "snake"
	}
	return "kebab"
}

func inferTerrainAPIPrefixes(routes []TerrainRoute) []string {
	counts := map[string]int{}
	for _, r := range routes {
		segs := r.Segments
		if len(segs) == 0 || segs[0] == "*" {
			continue
		}
		first := strings.ToLower(segs[0])
		switch {
		case first == "api" && len(segs) >= 2 && isVersionSegment(segs[1]):
			counts["/"+segs[0]+"/"+segs[1]+"/"]++
		case first == "api":
			counts["/"+segs[0]+"/"]++
		case isVersionSegment(segs[0]):
			counts["/"+segs[0]+"/"]++
		}
	}
	if len(counts) == 0 {
		return []string{"/api/"}
	}
	prefixes := make([]string, 0, len(counts))
	for p := range counts {
		prefixes = append(prefixes, p)
	}
	slices.SortFunc(prefixes, func(a, b string) int {
		if counts[a] != counts[b] {
			return cmp.Compare(counts[b], counts[a])
		}
		return cmp.Compare(a, b)
	})
	if len(prefixes) > 4 {
		prefixes = prefixes[:4]
	}
	return prefixes
}

func isVersionSegment(seg string) bool {
	if len(seg) < 2 || (seg[0] != 'v' && seg[0] != 'V') {
		return false
	}
	for i := 1; i < len(seg); i++ {
		if seg[i] < '0' || seg[i] > '9' {
			return false
		}
	}
	return true
}

func inferTerrainStaticPrefixes(routes []TerrainRoute) []string {
	out := []string{"/static/", "/assets/"}
	for _, r := range routes {
		if strings.HasPrefix(r.NormalizedPath, "/_next/") && !slices.Contains(out, "/_next/static/") {
			out = append(out, "/_next/static/")
		}
	}
	return out
}

func selectTerrainReadEntries(routes []TerrainRoute) []string {
	var preferred []string
	var fallback []string
	seen := map[string]struct{}{}
	for _, r := range routes {
		if r.Method != http.MethodGet || r.IsParameterized {
			continue
		}
		if _, dup := seen[r.NormalizedPath]; dup {
			continue
		}
		seen[r.NormalizedPath] = struct{}{}
		low := strings.ToLower(r.NormalizedPath)
		switch {
		case low == "/" || low == "/docs" || low == "/api" || low == "/robots.txt" || low == "/login" ||
			strings.HasSuffix(low, "/health") || strings.HasSuffix(low, "/status") || strings.HasSuffix(low, "/docs"):
			preferred = append(preferred, r.NormalizedPath)
		default:
			fallback = append(fallback, r.NormalizedPath)
		}
	}
	out := make([]string, 0, maxTerrainBreadcrumbs)
	for _, list := range [][]string{preferred, fallback} {
		for _, p := range list {
			if len(out) >= maxTerrainBreadcrumbs {
				return out
			}
			out = append(out, p)
		}
	}
	return out
}

func selectTerrainProtectedWrites(routes []TerrainRoute) []TerrainRoute {
	out := make([]TerrainRoute, 0, min(len(routes), maxTerrainProtectedWrites))
	for _, r := range routes {
		if !r.IsWrite {
			continue
		}
		low := strings.ToLower(r.NormalizedPath)
		if low == "/login" || low == "/logout" || strings.HasSuffix(low, "/login") || strings.HasSuffix(low, "/logout") ||
			strings.HasSuffix(low, "/health") || strings.HasSuffix(low, "/healthz") || strings.HasSuffix(low, "/metrics") {
			continue
		}
		out = append(out, r)
		if len(out) >= maxTerrainProtectedWrites {
			break
		}
	}
	return out
}

func deriveActionName(method, normPath string) string {
	clean := strings.Trim(reActionNonAlnum.ReplaceAllString(strings.ToLower(method+"_"+normPath), "_"), "_")
	if len(clean) > 48 {
		clean = strings.TrimRight(clean[:48], "_")
	}
	if clean == "" {
		return "write_action"
	}
	return clean
}
