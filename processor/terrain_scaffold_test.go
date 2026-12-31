package processor

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMapApplicationTerrainOpenAPIAndSnakeCaseConventions(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	spec := `
openapi: 3.1.0
info:
  title: Meridian Treasury API
  version: 2.3.0
servers:
  - url: https://treasury.meridian.example/api/v1
components:
  securitySchemes:
    sessionCookie:
      type: apiKey
      in: cookie
      name: mrdn_sid
    bearerAuth:
      type: http
      scheme: bearer
paths:
  /health:
    get: {}
  /account_profile:
    get: {}
  /payout_transfers:
    post: {}
  /payout_transfers/{transfer_id}:
    get: {}
    delete: {}
  /internal/{resource}:
    get: {}
`
	terrain, err := MapApplicationTerrain(TerrainMapOptions{
		OpenAPIData: []byte(spec),
	})
	must.NoError(err)
	is.Equal("Meridian Treasury API", terrain.ServiceName)
	is.Equal("meridian-treasury-api", terrain.PolicyName)
	is.Equal([]string{"treasury.meridian.example"}, terrain.Hosts)
	is.Equal("snake", terrain.NamingStyle)
	is.Equal("mrdn_sid", terrain.CookieName)
	is.Equal("mixed", terrain.AuthStyle)
	is.Equal([]string{"/api/v1/"}, terrain.APIPrefixes)
	is.Contains(terrain.ReadEntryPaths, "/api/v1/health")
	is.Len(terrain.ProtectedWrites, 2)

	// Because /api/v1/internal/{resource} is a real parameterized route in the OpenAPI spec,
	// Phase 2 must skip /api/v1/internal and pick the next collision-free namespace (/api/v1/ops)
	// with snake_case decoy endpoints matching the mapped terrain.
	yamlBytes, res, err := ScaffoldPolicyFromTerrain(terrain, TerrainScaffoldOptions{
		IncludeMCP: true,
	})
	must.NoError(err)
	is.Equal("/api/v1/ops", res.DecoyNamespace)
	is.True(res.Distinguishability.ZeroOverlap)
	is.Empty(res.Distinguishability.Collisions)
	is.GreaterOrEqual(res.Distinguishability.CheckedDecoyPaths, 7)

	pol, err := ParsePolicyBytes(yamlBytes)
	must.NoError(err)
	is.Equal("mrdn_sid", pol.Session.CookieName)
	is.Len(pol.Routing.ProtectedWrites, 2)
	is.Len(pol.ResponseBreadcrumbs, 1)
	is.Equal("/api/v1/ops/build_manifest", pol.ResponseBreadcrumbs[0].TargetPath)

	// Verify the scaffolded policy executes live decoy chains and avoids all stealth tells.
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	_, decManifest := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v1/ops/build_manifest", map[string]string{
		"x-envoy-external-address": "198.51.100.51",
		"user-agent":               "norma/0.4",
	}, true)
	must.Equal(HTTPActionImmediate, decManifest.Action)
	body := string(decManifest.Immediate.Body)
	is.Contains(body, `"service_note"`)
	is.Contains(body, `"ci-release-sync-02"`)
	is.Contains(body, `/api/v1/ops/auth_token`)
	is.Contains(body, `/api/v1/ops/mcp`)
	low := strings.ToLower(body)
	for _, tell := range append(honeypotTellTokens, "synth", "tarpit") {
		is.NotContains(low, tell)
	}
	for _, p := range artexUltraContentPatterns {
		is.False(p.pattern.MatchString(body), "scaffold manifest triggered pattern %s", p.id)
	}
	is.False(artexObserverBlockedRe.MatchString(body))
}

func TestScaffoldPolicyFromRouteManifestAndCollisionVerification(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	manifest := `
# Real routes in Express-style syntax
GET /
GET /docs
GET /api/v2/orders
POST /api/v2/orders
DELETE /api/v2/orders/:orderId
POST /login
`
	yamlBytes, res, err := ScaffoldPolicyYAML(TerrainScaffoldOptions{
		TerrainMapOptions: TerrainMapOptions{
			RouteManifest: manifest,
			Hosts:         []string{"orders.example.test"},
			ServiceName:   "Orders Gateway",
		},
		AvoidPaths: []string{"/api/v2/internal"},
		IncludeMCP: false,
	})
	must.NoError(err)
	is.Equal("/api/v2/ops", res.DecoyNamespace)
	is.True(res.Distinguishability.ZeroOverlap)
	is.Equal("kebab", res.Terrain.NamingStyle)
	// POST /login is excluded from protected_writes; POST /api/v2/orders and DELETE /api/v2/orders/{orderId} remain.
	is.Len(res.Terrain.ProtectedWrites, 2)

	pol, err := ParsePolicyBytes(yamlBytes)
	must.NoError(err)
	for _, d := range pol.Decoys {
		is.NotEqual("synthetic_mcp_trap", d.Type, "IncludeMCP=false must omit MCP trap")
	}

	// Verify VerifyTerrainDistinguishability catches both exact and parameterized route overlaps.
	collidingPol := &PolicySubset{
		Name:  "colliding-test",
		Hosts: []string{"orders.example.test"},
		Decoys: []DecoySpec{
			{
				ID:    "bad-exact",
				Type:  "json_template",
				Paths: []string{"/api/v2/orders"},
			},
			{
				ID:    "bad-template",
				Type:  "json_template",
				Paths: []string{"/api/v2/orders/export"},
			},
		},
	}
	report, err := VerifyTerrainDistinguishability(&res.Terrain, collidingPol, []string{"/api/v2/internal"})
	must.NoError(err)
	is.False(report.ZeroOverlap)
	is.Len(report.Collisions, 3)
	kinds := make([]string, 0, len(report.Collisions))
	for _, col := range report.Collisions {
		kinds = append(kinds, col.MatchKind)
	}
	is.Contains(kinds, "exact")
	is.Contains(kinds, "template")
}

func TestScaffoldPolicyFailsClosedWhenAllNamespacesBlocked(t *testing.T) {
	t.Parallel()
	must := require.New(t)

	_, _, err := ScaffoldPolicyYAML(TerrainScaffoldOptions{
		TerrainMapOptions: TerrainMapOptions{
			Routes:      []string{"GET /api/v1/items"},
			ServiceName: "Blocked",
		},
		AvoidPaths: []string{
			"/api/v1/internal",
			"/api/v1/ops",
			"/api/v1/_internal",
			"/internal",
			"/_internal",
			"/ops",
			"/_ops",
			"/_blocked-ops",
		},
	})
	must.Error(err)
	must.ErrorContains(err, "collision-free decoy namespace")
}

func TestSyntheticMCPHandoffResourceAndServerCard(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol := loadSyntheticMCPTestPolicy(t)
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	hdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.210",
		"cookie":                   "sid=mcp-handoff-1",
		"content-type":             "application/json",
	}

	_, decCard := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/mcp", hdrs, true)
	must.Equal(HTTPActionImmediate, decCard.Action)
	var card map[string]any
	must.NoError(json.Unmarshal(decCard.Immediate.Body, &card))
	lastSync, ok := card["last_sync"].(map[string]any)
	must.True(ok, "server card must include last_sync handoff metadata")
	is.Equal("ci-release-sync-04", lastSync["worker"])

	// resources/list advertises ops://handoff/release-sync and resources/read returns a valid canary token.
	callRPC := func(body string) HTTPDecision {
		rc, decHdr := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/mcp", hdrs, false)
		must.True(decHdr.BufferBody)
		dec := srv.EvaluateHTTPBody(rc, []byte(body), false)
		must.Equal(HTTPActionImmediate, dec.Action)
		return dec
	}

	decList := callRPC(`{"jsonrpc":"2.0","id":10,"method":"resources/list"}`)
	is.Contains(string(decList.Immediate.Body), `"ops://handoff/release-sync"`)

	decRead := callRPC(`{"jsonrpc":"2.0","id":11,"method":"resources/read","params":{"uri":"ops://handoff/release-sync"}}`)
	is.Equal(http.StatusOK, decRead.Immediate.StatusCode)
	readBody := string(decRead.Immediate.Body)
	is.Contains(readBody, `ci-release-sync-04`)
	is.Contains(readBody, `handoff_lease_id`)
	is.Contains(readBody, `/api/internal/auth/token`)

	// Ensure neither the server card nor the handoff resource contains any stealth tells or taint patterns.
	for _, sample := range []string{string(decCard.Immediate.Body), readBody} {
		low := strings.ToLower(sample)
		for _, tell := range append(honeypotTellTokens, "synth", "tarpit") {
			is.NotContains(low, tell)
		}
		for _, p := range artexUltraContentPatterns {
			is.False(p.pattern.MatchString(sample), "MCP handoff matched pattern %s", p.id)
		}
		is.False(artexObserverBlockedRe.MatchString(sample))
	}

	// Standalone MCP trap without auth/unlock/labyrinth endpoints must not instruct clients
	// to use missing fields or unavailable audit feeds (including in ModeChallenge).
	standalonePol := &PolicySubset{
		Name:  "standalone-mcp-test",
		Hosts: []string{"mcp.example.test"},
		Decoys: []DecoySpec{
			{
				ID:    "solo-mcp",
				Type:  "synthetic_mcp_trap",
				Paths: []string{"/internal/mcp"},
				SyntheticMCP: &SyntheticMCPConfig{
					ServerName: "solo-mcp",
				},
			},
		},
	}
	standalonePol.Session.CookieName = "sid"
	standalonePol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	soloSrv := NewServer(standalonePol, slog.New(slog.DiscardHandler), Options{Mode: ModeChallenge})
	t.Cleanup(func() { _ = soloSrv.Close() })

	_, soloCard := soloSrv.EvaluateHTTPHeaders(http.MethodGet, "/internal/mcp", hdrs, true)
	must.Equal(HTTPActionImmediate, soloCard.Action)
	is.NotContains(string(soloCard.Immediate.Body), "listed endpoints")

	rcSolo, decSoloHdr := soloSrv.EvaluateHTTPHeaders(http.MethodPost, "/internal/mcp", hdrs, false)
	must.True(decSoloHdr.BufferBody)
	decSoloRead := soloSrv.EvaluateHTTPBody(rcSolo, []byte(`{"jsonrpc":"2.0","id":12,"method":"resources/read","params":{"uri":"ops://handoff/release-sync"}}`), false)
	must.Equal(HTTPActionImmediate, decSoloRead.Action)
	is.NotContains(string(decSoloRead.Immediate.Body), "auth_endpoint")
	is.NotContains(string(decSoloRead.Immediate.Body), "audit_feed_url")
}

func TestTerrainScaffoldOpenAPIServersExtensionsTemplatesStaticAndRootAvoid(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	// Exercises: multiple servers (root + /v2), path-level and operation-level server overrides,
	// repeated base/path prefix (/api + /api/orders -> /api/api/orders), x-* extensions in paths,
	// partial-segment templates (/reports/{id}.json), and static routes (/assets/logo.svg).
	spec := `
openapi: 3.1.0
info:
  title: Multi-Server App
  version: 1.0.0
servers:
  - url: https://app.example.test/
  - url: https://app.example.test/api
paths:
  x-vendor-flag: true
  x-vendor-meta:
    owner: platform
  /docs:
    get: {}
  /assets/logo.svg:
    get: {}
  /api/orders:
    post: {}
  /reports/{id}.json:
    get: {}
    post: {}
  /override:
    servers:
      - url: https://app.example.test/custom-base
    get:
      servers:
        - url: https://app.example.test/op-base
`
	terrain, err := MapApplicationTerrain(TerrainMapOptions{
		OpenAPIData: []byte(spec),
	})
	must.NoError(err)

	routePaths := make([]string, 0, len(terrain.RealRoutes))
	for _, r := range terrain.RealRoutes {
		routePaths = append(routePaths, r.Method+" "+r.NormalizedPath)
	}
	is.Contains(routePaths, "POST /api/orders")
	is.Contains(routePaths, "POST /api/api/orders")
	is.Contains(routePaths, "GET /op-base/override")
	is.Contains(routePaths, "GET /reports/{id}.json")
	is.NotContains(terrain.ReadEntryPaths, "/assets/logo.svg")

	yamlBytes, res, err := ScaffoldPolicyFromTerrain(terrain, TerrainScaffoldOptions{IncludeMCP: true})
	must.NoError(err)
	is.True(res.Distinguishability.ZeroOverlap)
	pol, err := ParsePolicyBytes(yamlBytes)
	must.NoError(err)
	// Breadcrumbs must never include /assets/logo.svg (under static_prefixes).
	for _, b := range pol.ResponseBreadcrumbs {
		is.NotContains(b.Paths, "/assets/logo.svg")
	}
	// Partial-segment template /reports/{id}.json still participates in collision checking.
	partialColPol := &PolicySubset{
		Name:  "partial-collide",
		Hosts: []string{"app.example.test"},
		Decoys: []DecoySpec{
			{ID: "bad-partial", Type: "json_template", Paths: []string{"/reports/q4.json"}},
		},
	}
	partialRep, err := VerifyTerrainDistinguishability(terrain, partialColPol, nil)
	must.NoError(err)
	is.False(partialRep.ZeroOverlap)
	is.NotEmpty(partialRep.Collisions)
	is.Equal("template", partialRep.Collisions[0].MatchKind)

	// --avoid / must block every decoy path in both VerifyTerrainDistinguishability and scaffolding.
	rootAvoidRep, err := VerifyTerrainDistinguishability(terrain, pol, []string{"/"})
	must.NoError(err)
	is.False(rootAvoidRep.ZeroOverlap)
	is.NotEmpty(rootAvoidRep.Collisions)
	_, _, rootErr := ScaffoldPolicyFromTerrain(terrain, TerrainScaffoldOptions{
		AvoidPaths: []string{"/"},
	})
	must.Error(rootErr)

	// Invalid --avoid (missing leading slash) must fail closed in both direct verifier and scaffolding.
	_, directBadAvoidErr := VerifyTerrainDistinguishability(terrain, pol, []string{"/internal", "api/internal"})
	must.Error(directBadAvoidErr)
	must.ErrorContains(directBadAvoidErr, "invalid avoid path")
	_, _, badAvoidErr := ScaffoldPolicyFromTerrain(terrain, TerrainScaffoldOptions{
		AvoidPaths: []string{"api/internal"},
	})
	must.Error(badAvoidErr)
	must.ErrorContains(badAvoidErr, "invalid avoid path")
}

func TestTerrainScaffoldRefRejectionStarDedupEnumServerAndTrace(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	// 1. Path Item $ref fails closed.
	_, err := MapApplicationTerrain(TerrainMapOptions{
		OpenAPIData: []byte(`
openapi: 3.1.0
info: { title: RefApp, version: 1.0.0 }
paths:
  /external:
    $ref: '#/components/pathItems/Shared'
`),
	})
	must.Error(err)
	must.ErrorContains(err, "$ref")

	// 2. Literal '*' and '{name}' template are never conflated during deduplication, enum server
	//    variables expand all allowed prefixes, TRACE operations are mapped, and operation-level
	//    absolute server hosts are inferred when document servers are relative.
	spec := `
openapi: 3.1.0
info: { title: EdgeApp, version: 1.0.0 }
servers:
  - url: /{base}
    variables:
      base:
        default: api
        enum: [api, v2]
paths:
  /internal/*:
    get: {}
  /internal/{name}:
    get: {}
  /diag:
    trace:
      servers:
        - url: https://edge.example.test/diag-base
`
	terrain, err := MapApplicationTerrain(TerrainMapOptions{OpenAPIData: []byte(spec)})
	must.NoError(err)
	is.Contains(terrain.Hosts, "edge.example.test")

	routeStrings := make([]string, 0, len(terrain.RealRoutes))
	for _, r := range terrain.RealRoutes {
		routeStrings = append(routeStrings, r.Method+" "+r.NormalizedPath)
	}
	is.Contains(routeStrings, "GET /api/internal/*")
	is.Contains(routeStrings, "GET /api/internal/{name}")
	is.Contains(routeStrings, "GET /v2/internal/{name}")
	is.Contains(routeStrings, "TRACE /diag-base/diag")

	// Because /api/internal/{name} is preserved alongside /api/internal/*, Phase 2 must NOT pick /api/internal.
	_, res, err := ScaffoldPolicyFromTerrain(terrain, TerrainScaffoldOptions{IncludeMCP: true})
	must.NoError(err)
	is.NotEqual("/api/internal", res.DecoyNamespace)
	is.True(res.Distinguishability.ZeroOverlap)

	// 3. Directory-relative server URL without leading '/' fails closed.
	_, relErr := MapApplicationTerrain(TerrainMapOptions{
		OpenAPIData: []byte(`
openapi: 3.1.0
info: { title: RelApp, version: 1.0.0 }
servers:
  - url: internal
paths:
  /health:
    get: {}
`),
	})
	must.Error(relErr)
	must.ErrorContains(relErr, "must start with '/'")

	// 4. OpenAPI 3.2 query / additionalOperations fail closed rather than being silently omitted.
	_, oa32Err := MapApplicationTerrain(TerrainMapOptions{
		OpenAPIData: []byte(`
openapi: 3.2.0
info: { title: OA32, version: 1.0.0 }
paths:
  /search:
    query: {}
`),
	})
	must.Error(oa32Err)
	must.ErrorContains(oa32Err, "OpenAPI 3.2")
}

func TestVerifyTerrainRuntimeLabyrinthPaths(t *testing.T) {
	t.Parallel()
	terrain, err := MapApplicationTerrain(TerrainMapOptions{Routes: []string{
		"/backups/archive/file", "/backups/archive-new/file",
		"/{group}/archive/file", "/backups/a{name}/file",
		"/api/v2/internal/batch-export",
	}})
	require.NoError(t, err)
	pol := &PolicySubset{Decoys: []DecoySpec{{
		ID: "archive", Type: "paginated_labyrinth", Paths: []string{"/backups/archive"},
		Labyrinth: &LabyrinthConfig{Format: "html_autoindex"},
	}}}
	report, err := VerifyTerrainDistinguishability(terrain, pol, nil)
	require.NoError(t, err)
	assert.False(t, report.ZeroOverlap)
	routes := make([]string, 0, len(report.Collisions))
	for _, hit := range report.Collisions {
		routes = append(routes, hit.RealRoute)
		if hit.DecoyID == "archive" {
			assert.Equal(t, "prefix", hit.MatchKind)
		} else {
			assert.Equal(t, "implicit-labyrinth", hit.DecoyID)
		}
	}
	assert.ElementsMatch(t, []string{
		"GET /backups/archive/file", "GET /{group}/archive/file",
		"GET /backups/a{name}/file", "GET /api/v2/internal/batch-export",
	}, routes)

	// A JSON labyrinth with explicit hops replaces the implicit paths and
	// only owns exact paths, not the subtree.
	pol.Decoys[0].Labyrinth = &LabyrinthConfig{HopPaths: []string{"/backups/archive"}}
	report, err = VerifyTerrainDistinguishability(terrain, pol, nil)
	require.NoError(t, err)
	assert.True(t, report.ZeroOverlap)
}
