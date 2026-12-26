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
	report := VerifyTerrainDistinguishability(&res.Terrain, collidingPol, []string{"/api/v2/internal"})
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
}
