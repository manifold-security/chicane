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
	// MaxTerrainSpecBytes caps OpenAPI and route-manifest input sizes for terrain mapping.
	MaxTerrainSpecBytes       = 4 << 20 // 4 MiB
	maxTerrainRoutes          = 2048
	maxTerrainProtectedWrites = 64
	maxTerrainBreadcrumbs     = 6
	maxServerVarExpansions    = 32
)

var (
	reColonPathParam   = regexp.MustCompile(`^:([A-Za-z_][A-Za-z0-9_]*)$`)
	reActionNonAlnum   = regexp.MustCompile(`[^a-z0-9]+`)
	openAPIHTTPMethods = []string{"get", "head", "post", "put", "patch", "delete", "options", "trace"}
)

// TerrainRoute describes a single real application endpoint extracted during Phase 1 terrain mapping.
type TerrainRoute struct {
	Method              string   `json:"method"`
	Path                string   `json:"path"`
	NormalizedPath      string   `json:"normalized_path"`
	IsParameterized     bool     `json:"is_parameterized"`
	PolicyTemplateValid bool     `json:"policy_template_valid"`
	IsWrite             bool     `json:"is_write"`
	Segments            []string `json:"segments,omitempty"`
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
	MatchKind string `json:"match_kind"` // "exact", "template", "prefix", or "avoid"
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
	Paths               map[string]any                   `yaml:"paths"`
	Components          openAPIComponents                `yaml:"components"`
	SecurityDefinitions map[string]openAPISecurityScheme `yaml:"securityDefinitions"`
}

type openAPIInfo struct {
	Title   string `yaml:"title"`
	Version string `yaml:"version"`
}

type openAPIServer struct {
	URL       string                           `yaml:"url"`
	Variables map[string]openAPIServerVariable `yaml:"variables"`
}

type openAPIServerVariable struct {
	Default string   `yaml:"default"`
	Enum    []string `yaml:"enum"`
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

type resolvedServerBase struct {
	host       string // empty for relative server URLs (applies to every bound host)
	basePrefix string // normalized without trailing slash, or "" for root
}

// MapApplicationTerrain performs Phase 1 read-only inspection of an OpenAPI 3.x / Swagger 2.0
// document and/or route list to extract real routes, API prefixes, naming conventions, and auth style.
func MapApplicationTerrain(opts TerrainMapOptions) (*TerrainMap, error) {
	if len(opts.OpenAPIData) > MaxTerrainSpecBytes {
		return nil, fmt.Errorf("openapi input exceeds maximum size of %d bytes", MaxTerrainSpecBytes)
	}
	if len(opts.RouteManifest) > MaxTerrainSpecBytes {
		return nil, fmt.Errorf("route manifest exceeds maximum size of %d bytes", MaxTerrainSpecBytes)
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
	explicitHosts := false
	for _, h := range opts.Hosts {
		before := len(hosts)
		addHost(h)
		if len(hosts) > before {
			explicitHosts = true
		}
	}

	addRoute := func(method, rawPath string) error {
		m := strings.ToUpper(strings.TrimSpace(method))
		if m == "" {
			m = http.MethodGet
		}
		switch m {
		case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions, http.MethodTrace:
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
		isParam := strings.ContainsAny(norm, "{}")
		var (
			segs                []string
			policyTemplateValid = true
		)
		if isParam {
			parsed, err := parseTemplateSegments(norm)
			if err != nil {
				// Partial-segment OpenAPI templates (e.g. /reports/{id}.json) are valid for
				// collision matching even though routing.protected_writes requires full-segment
				// {param} placeholders.
				if !validateOpenAPISegmentTemplates(norm) {
					return fmt.Errorf("parse route %q: %w", rawPath, err)
				}
				policyTemplateValid = false
				segs = splitPathSegments(norm)
			} else {
				segs = parsed
			}
		} else {
			segs = splitPathSegments(norm)
		}
		// Distinguish literal '*' segments from template placeholders in the dedup key so
		// '/api/internal/*' and '/api/internal/{name}' are both preserved for collision checks.
		canon := terrainRouteDedupKey(m, norm)
		if _, dup := seenRoutes[canon]; dup {
			return nil
		}
		if len(routes) >= maxTerrainRoutes {
			return fmt.Errorf("terrain route count exceeds maximum of %d", maxTerrainRoutes)
		}
		seenRoutes[canon] = struct{}{}
		isWrite := m == http.MethodPost || m == http.MethodPut || m == http.MethodPatch || m == http.MethodDelete
		routes = append(routes, TerrainRoute{
			Method:              m,
			Path:                clean,
			NormalizedPath:      norm,
			IsParameterized:     isParam,
			PolicyTemplateValid: policyTemplateValid,
			IsWrite:             isWrite,
			Segments:            segs,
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

		docServers, err := resolveOpenAPIServers(doc.Servers, doc.Host, doc.BasePath)
		if err != nil {
			return nil, err
		}
		if !explicitHosts {
			for _, sb := range docServers {
				if sb.host != "" {
					addHost(sb.host)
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
			// Skip OpenAPI/Swagger vendor extensions (x-*) inside the paths object.
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(p)), "x-") {
				continue
			}
			pathKeys = append(pathKeys, p)
		}
		slices.Sort(pathKeys)

		for _, p := range pathKeys {
			if !strings.HasPrefix(strings.TrimSpace(p), "/") {
				return nil, fmt.Errorf("openapi paths key %q must start with '/'", p)
			}
			pathItem, ok := toStringMap(doc.Paths[p])
			if !ok {
				return nil, fmt.Errorf("openapi paths[%q] must be a mapping", p)
			}
			if rawRef, hasRef := pathItem["$ref"]; hasRef {
				return nil, fmt.Errorf("openapi paths[%q] uses unsupported $ref %v; dereference the spec before scaffolding", p, rawRef)
			}
			if _, hasQuery := pathItem["query"]; hasQuery {
				return nil, fmt.Errorf("openapi paths[%q] uses unsupported OpenAPI 3.2 'query' operation", p)
			}
			if _, hasAddOps := pathItem["additionalOperations"]; hasAddOps {
				return nil, fmt.Errorf("openapi paths[%q] uses unsupported OpenAPI 3.2 'additionalOperations'", p)
			}
			pathServers := docServers
			if rawPathSrvs, hasPathSrvs := pathItem["servers"]; hasPathSrvs {
				parsed, srvErr := parseRawOpenAPIServers(rawPathSrvs)
				if srvErr != nil {
					return nil, fmt.Errorf("openapi paths[%q].servers: %w", p, srvErr)
				}
				if len(parsed) > 0 {
					pathServers = parsed
					if !explicitHosts {
						for _, sb := range pathServers {
							if sb.host != "" {
								addHost(sb.host)
							}
						}
					}
				}
			}

			matchedAny := false
			for _, m := range openAPIHTTPMethods {
				rawOp, hasMethod := pathItem[m]
				if !hasMethod {
					continue
				}
				matchedAny = true
				opServers := pathServers
				if opMap, isMap := toStringMap(rawOp); isMap {
					if rawOpSrvs, hasOpSrvs := opMap["servers"]; hasOpSrvs {
						parsed, srvErr := parseRawOpenAPIServers(rawOpSrvs)
						if srvErr != nil {
							return nil, fmt.Errorf("openapi paths[%q].%s.servers: %w", p, m, srvErr)
						}
						if len(parsed) > 0 {
							opServers = parsed
							if !explicitHosts {
								for _, sb := range opServers {
									if sb.host != "" {
										addHost(sb.host)
									}
								}
							}
						}
					}
				}
				for _, basePrefix := range applicableBasePrefixes(opServers, hosts) {
					if err := addRoute(strings.ToUpper(m), joinBasePrefix(basePrefix, p)); err != nil {
						return nil, err
					}
				}
			}
			if !matchedAny {
				for _, basePrefix := range applicableBasePrefixes(pathServers, hosts) {
					if err := addRoute(http.MethodGet, joinBasePrefix(basePrefix, p)); err != nil {
						return nil, err
					}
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
	readEntries := selectTerrainReadEntries(routes, staticPrefixes)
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

	avoidNorms, err := normalizeAvoidPaths(opts.AvoidPaths)
	if err != nil {
		return nil, nil, err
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
		if !terrainPathsCollideAny(terrain, avoidNorms, cand.allPaths()) {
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
		if _, isDecoy := decoyPathSet[p]; isDecoy || pathUnderStaticPrefix(p, terrain.StaticPrefixes) {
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
			if _, isDecoy := decoyPathSet[fallback]; !isDecoy && !pathUnderStaticPrefix(fallback, terrain.StaticPrefixes) {
				breadcrumbPaths = append(breadcrumbPaths, fallback)
			}
		}
	}

	protectedWriteDocs := make([]map[string]any, 0, len(terrain.ProtectedWrites))
	for _, pw := range terrain.ProtectedWrites {
		protectedWriteDocs = append(protectedWriteDocs, map[string]any{
			"method":              pw.Method,
			"path":                pw.Path,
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

	dist, err := VerifyTerrainDistinguishability(terrain, pol, opts.AvoidPaths)
	if err != nil {
		return nil, nil, err
	}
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
func VerifyTerrainDistinguishability(terrain *TerrainMap, pol *PolicySubset, extraAvoid []string) (TerrainDistinguishabilityReport, error) {
	rep := TerrainDistinguishabilityReport{ZeroOverlap: true}
	if terrain == nil || pol == nil {
		return rep, nil
	}
	rep.CheckedRealRoutes = len(terrain.RealRoutes)

	avoidNorms, err := normalizeAvoidPaths(extraAvoid)
	if err != nil {
		return TerrainDistinguishabilityReport{}, err
	}

	checkPath := func(decoyID, rawPath string, subtree bool, avoidPaths []string) {
		norm, _ := normalizePath(rawPath)
		if norm == "" {
			return
		}
		rep.CheckedDecoyPaths++
		for _, rr := range terrain.RealRoutes {
			kind, hit := terrainRouteCollisionKind(rr, norm)
			if !hit && subtree && norm != "/" && terrainRouteUnderRoot(rr, norm) {
				kind, hit = "prefix", true
			}
			if hit {
				rep.Collisions = append(rep.Collisions, TerrainCollision{
					DecoyID:   decoyID,
					DecoyPath: norm,
					RealRoute: rr.Method + " " + rr.NormalizedPath,
					MatchKind: kind,
				})
				rep.ZeroOverlap = false
			}
		}
		for _, avoid := range avoidPaths {
			if pathMatchesAvoidPrefix(norm, avoid) || (subtree && pathMatchesAvoidPrefix(avoid, norm)) {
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

	hasJSONLabyrinth := false
	for _, d := range pol.Decoys {
		// stateful_shadow_crud intentionally shadows a real protected write path.
		if d.Type == "stateful_shadow_crud" {
			continue
		}
		subtree := d.Type == "paginated_labyrinth" && d.Labyrinth != nil && isPrefixLabyrinthFormat(d.Labyrinth.Format)
		if d.Type == "paginated_labyrinth" && !subtree {
			hasJSONLabyrinth = true
		}
		for _, p := range decoyEffectivePaths(d) {
			checkPath(d.ID, p, subtree, avoidNorms)
		}
	}
	// NewTokenWasterStage registers fallback hops even in a policy containing
	// only prefix labyrinths. They are runtime routes, not generated candidates.
	if !hasJSONLabyrinth {
		for _, p := range defaultWasterHopPaths {
			checkPath("implicit-labyrinth", p, false, nil)
		}
	}
	for _, b := range pol.ResponseBreadcrumbs {
		checkPath("breadcrumb:"+b.ID, b.TargetPath, false, avoidNorms)
	}
	return rep, nil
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

func normalizeAvoidPaths(extraAvoid []string) ([]string, error) {
	avoidNorms := make([]string, 0, len(extraAvoid))
	for _, a := range extraAvoid {
		if strings.TrimSpace(a) == "" {
			continue
		}
		c := canonicalizeTerrainPath(a)
		if c == "" {
			return nil, fmt.Errorf("invalid avoid path %q: must start with '/' and omit whitespace", a)
		}
		n, _ := normalizePath(c)
		if n == "" {
			return nil, fmt.Errorf("invalid avoid path %q", a)
		}
		avoidNorms = append(avoidNorms, n)
	}
	return avoidNorms, nil
}

func pathMatchesAvoidPrefix(norm, avoid string) bool {
	if avoid == "/" {
		return true
	}
	return norm == avoid || strings.HasPrefix(norm, avoid+"/")
}

func terrainPathsCollideAny(terrain *TerrainMap, avoidNorms, decoyPaths []string) bool {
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
			if pathMatchesAvoidPrefix(norm, avoid) {
				return true
			}
		}
	}
	return false
}

// A prefix labyrinth claims every descendant. Match only the route segments
// at the depth of the root, preserving full and partial template semantics.
func terrainRouteUnderRoot(rr TerrainRoute, root string) bool {
	if !rr.IsParameterized {
		return strings.HasPrefix(rr.NormalizedPath, root+"/")
	}
	depth := strings.Count(root, "/")
	if len(rr.Segments) <= depth {
		return false
	}
	rr.Segments = rr.Segments[:depth]
	_, hit := terrainRouteCollisionKind(rr, root)
	return hit
}

func terrainRouteCollisionKind(rr TerrainRoute, decoyNorm string) (string, bool) {
	if !rr.IsParameterized {
		if rr.NormalizedPath == decoyNorm {
			return "exact", true
		}
		return "", false
	}
	if rr.PolicyTemplateValid {
		if matchTemplateSegments(rr.Segments, decoyNorm) {
			return "template", true
		}
		return "", false
	}
	if matchOpenAPISegmentTemplates(rr.Segments, decoyNorm) {
		return "template", true
	}
	return "", false
}

func validateOpenAPISegmentTemplates(normPath string) bool {
	for _, seg := range splitPathSegments(normPath) {
		if !strings.ContainsAny(seg, "{}") {
			continue
		}
		inBrace := false
		varLen := 0
		for i := range len(seg) {
			switch seg[i] {
			case '{':
				if inBrace {
					return false
				}
				inBrace = true
				varLen = 0
			case '}':
				if !inBrace || varLen == 0 {
					return false
				}
				inBrace = false
			default:
				if inBrace {
					varLen++
				}
			}
		}
		if inBrace {
			return false
		}
	}
	return true
}

func terrainRouteDedupKey(method, normPath string) string {
	segs := splitPathSegments(normPath)
	var b strings.Builder
	b.WriteString(method)
	b.WriteByte(' ')
	if len(segs) == 0 {
		b.WriteByte('/')
		return b.String()
	}
	for _, seg := range segs {
		b.WriteByte('/')
		inBrace := false
		for i := range len(seg) {
			ch := seg[i]
			switch ch {
			case '{':
				inBrace = true
				b.WriteString("\x00P\x00")
			case '}':
				inBrace = false
			default:
				if !inBrace {
					if ch == '\x00' {
						continue
					}
					b.WriteByte('L')
					b.WriteByte(ch)
				}
			}
		}
	}
	return b.String()
}

func matchOpenAPISegmentTemplates(patternSegs []string, decoyNorm string) bool {
	gotSegs := splitPathSegments(decoyNorm)
	if len(gotSegs) != len(patternSegs) {
		return false
	}
	for i, pat := range patternSegs {
		if !matchSingleOpenAPISegment(pat, gotSegs[i]) {
			return false
		}
	}
	return true
}

// matchSingleOpenAPISegment matches an OpenAPI path segment that may contain one or more
// non-empty {param} placeholders (e.g. "{id}.json" or "v{major}-{minor}") against concrete.
func matchSingleOpenAPISegment(pat, concrete string) bool {
	if !strings.ContainsRune(pat, '{') {
		return pat == concrete
	}
	// Split pat into literal chunks separated by {param} wildcards.
	var literals []string
	var cur strings.Builder
	inBrace := false
	for i := range len(pat) {
		switch pat[i] {
		case '{':
			literals = append(literals, cur.String())
			cur.Reset()
			inBrace = true
		case '}':
			inBrace = false
		default:
			if !inBrace {
				cur.WriteByte(pat[i])
			}
		}
	}
	literals = append(literals, cur.String())
	if len(literals) < 2 {
		return pat == concrete
	}
	// First literal is a required prefix; last literal is a required suffix; every placeholder
	// must match at least 1 character.
	prefix := literals[0]
	suffix := literals[len(literals)-1]
	if !strings.HasPrefix(concrete, prefix) || !strings.HasSuffix(concrete, suffix) {
		return false
	}
	if len(concrete) < len(prefix)+len(suffix)+(len(literals)-1) {
		return false
	}
	rem := concrete[len(prefix) : len(concrete)-len(suffix)]
	for _, mid := range literals[1 : len(literals)-1] {
		// Require at least 1 char for the preceding placeholder.
		if len(rem) < 1+len(mid) {
			return false
		}
		if mid == "" {
			rem = rem[1:]
			continue
		}
		idx := strings.Index(rem[1:], mid)
		if idx < 0 {
			return false
		}
		rem = rem[1+idx+len(mid):]
	}
	return len(rem) >= 1
}

func resolveOpenAPIServers(servers []openAPIServer, swaggerHost, swaggerBasePath string) ([]resolvedServerBase, error) {
	if len(servers) == 0 {
		return []resolvedServerBase{{
			host:       normalizeHost(swaggerHost),
			basePrefix: normalizeBasePrefix(swaggerBasePath),
		}}, nil
	}
	out := make([]resolvedServerBase, 0, len(servers))
	for i, srv := range servers {
		expandedList, err := expandServerVariables(srv)
		if err != nil {
			return nil, fmt.Errorf("servers[%d]: %w", i, err)
		}
		for _, expanded := range expandedList {
			parsed, err := parseServerURL(expanded)
			if err != nil {
				return nil, fmt.Errorf("servers[%d]: %w", i, err)
			}
			if !slices.Contains(out, parsed) {
				out = append(out, parsed)
			}
		}
	}
	return out, nil
}

func parseRawOpenAPIServers(raw any) ([]resolvedServerBase, error) {
	encoded, err := yaml.Marshal(raw)
	if err != nil {
		return nil, err
	}
	var servers []openAPIServer
	if err := yaml.Unmarshal(encoded, &servers); err != nil {
		return nil, err
	}
	if len(servers) == 0 {
		return nil, nil
	}
	return resolveOpenAPIServers(servers, "", "")
}

func expandServerVariables(srv openAPIServer) ([]string, error) {
	rawURL := strings.TrimSpace(srv.URL)
	if rawURL == "" {
		return []string{"/"}, nil
	}
	if !strings.ContainsRune(rawURL, '{') {
		return []string{rawURL}, nil
	}
	type urlPart struct {
		literal string
		choices []string
	}
	var parts []urlPart
	for i := 0; i < len(rawURL); {
		if rawURL[i] != '{' {
			next := strings.IndexByte(rawURL[i:], '{')
			if next < 0 {
				parts = append(parts, urlPart{literal: rawURL[i:]})
				break
			}
			parts = append(parts, urlPart{literal: rawURL[i : i+next]})
			i += next
			continue
		}
		end := strings.IndexByte(rawURL[i+1:], '}')
		if end < 0 {
			return nil, fmt.Errorf("unterminated server variable in %q", rawURL)
		}
		varName := rawURL[i+1 : i+1+end]
		def, ok := srv.Variables[varName]
		if !ok || strings.TrimSpace(def.Default) == "" {
			return nil, fmt.Errorf("server URL %q references variable %q without a default value", rawURL, varName)
		}
		var choices []string
		addChoice := func(v string) {
			t := strings.TrimSpace(v)
			if t != "" && !slices.Contains(choices, t) {
				choices = append(choices, t)
			}
		}
		addChoice(def.Default)
		for _, ev := range def.Enum {
			addChoice(ev)
		}
		parts = append(parts, urlPart{choices: choices})
		i += end + 2
	}

	results := []string{""}
	for _, part := range parts {
		if len(part.choices) == 0 {
			for idx := range results {
				results[idx] += part.literal
			}
			continue
		}
		if len(results)*len(part.choices) > maxServerVarExpansions {
			return nil, fmt.Errorf("server URL %q variable enum combinations exceed maximum of %d", rawURL, maxServerVarExpansions)
		}
		next := make([]string, 0, len(results)*len(part.choices))
		for _, prefix := range results {
			for _, choice := range part.choices {
				next = append(next, prefix+choice)
			}
		}
		results = next
	}
	return results, nil
}

func parseServerURL(rawURL string) (resolvedServerBase, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" || trimmed == "/" {
		return resolvedServerBase{}, nil
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return resolvedServerBase{}, fmt.Errorf("invalid server url %q: %w", rawURL, err)
	}
	// Reject directory-relative server URLs (e.g. "internal" or "./v2") whose resolved base path
	// depends on the unknown URL from which the OpenAPI document was served.
	if u.Scheme == "" && u.Host == "" && !strings.HasPrefix(trimmed, "/") {
		return resolvedServerBase{}, fmt.Errorf("relative server url %q must start with '/' (or specify an absolute http/https URL)", rawURL)
	}
	host := ""
	if u.Host != "" {
		host = normalizeHost(u.Hostname())
	}
	return resolvedServerBase{
		host:       host,
		basePrefix: normalizeBasePrefix(u.Path),
	}, nil
}

func applicableBasePrefixes(servers []resolvedServerBase, boundHosts []string) []string {
	if len(servers) == 0 {
		return []string{""}
	}
	var out []string
	add := func(pfx string) {
		if !slices.Contains(out, pfx) {
			out = append(out, pfx)
		}
	}
	for _, s := range servers {
		if s.host == "" || len(boundHosts) == 0 || slices.Contains(boundHosts, s.host) {
			add(s.basePrefix)
		}
	}
	// If explicit --host overrides don't match spec server hostnames (e.g. scaffolding staging host
	// from a prod OpenAPI file), still map every declared server basePrefix so real routes are never dropped.
	if len(out) == 0 {
		for _, s := range servers {
			add(s.basePrefix)
		}
	}
	return out
}

func toStringMap(raw any) (map[string]any, bool) {
	switch m := raw.(type) {
	case map[string]any:
		return m, true
	case map[any]any:
		out := make(map[string]any, len(m))
		for k, v := range m {
			ks, ok := k.(string)
			if !ok {
				continue
			}
			out[ks] = v
		}
		return out, true
	default:
		return nil, false
	}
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
	if trimmed == "" || trimmed == "/" {
		return basePrefix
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
			if seg == "*" || strings.ContainsAny(seg, "{}") {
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
		if len(segs) == 0 || segs[0] == "*" || strings.ContainsAny(segs[0], "{}") {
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

func pathUnderStaticPrefix(normPath string, staticPrefixes []string) bool {
	for _, pfx := range staticPrefixes {
		if pfx == "" {
			continue
		}
		trimmed := strings.TrimRight(pfx, "/")
		if trimmed == "" {
			return true
		}
		if normPath == trimmed || strings.HasPrefix(normPath, trimmed+"/") {
			return true
		}
	}
	return false
}

func selectTerrainReadEntries(routes []TerrainRoute, staticPrefixes []string) []string {
	var preferred []string
	var fallback []string
	seen := map[string]struct{}{}
	for _, r := range routes {
		if r.Method != http.MethodGet || r.IsParameterized {
			continue
		}
		if pathUnderStaticPrefix(r.NormalizedPath, staticPrefixes) {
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
		if !r.IsWrite || !r.PolicyTemplateValid {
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
