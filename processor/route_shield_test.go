package processor

import (
	"fmt"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRouteShieldValidationAndPrecedence(t *testing.T) {
	t.Parallel()

	pol, err := ParsePolicyBytes([]byte(`
name: shield-validation
hosts: ["app.example.test"]
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
decoys:
  - id: env-trap
    type: text_template
    paths: ["/.env"]
    body: "x\n"
`))
	require.NoError(t, err)
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	zero := int64(0)
	badInputs := []struct {
		name string
		in   RouteShieldInput
		want string
	}{
		{name: "bare root rejected", in: RouteShieldInput{PathPrefix: "/", Mode: RouteShieldShadowUnverified}, want: "non-root"},
		{name: "traversal rejected", in: RouteShieldInput{PathPrefix: "/api/../secret", Mode: RouteShieldShadowUnverified}, want: "traversal"},
		{name: "query string rejected", in: RouteShieldInput{PathPrefix: "/api/v1?x=1", Mode: RouteShieldShadowUnverified}, want: "query"},
		{name: "unsupported mode", in: RouteShieldInput{PathPrefix: "/api/v1", Mode: "bogus"}, want: "unsupported route shield mode"},
		{name: "shadow_writes with GET rejected", in: RouteShieldInput{PathPrefix: "/api/v1", Methods: []string{"GET"}, Mode: RouteShieldShadowWrites}, want: "only intercepts write methods"},
		{name: "explicit zero ttl_seconds rejected", in: RouteShieldInput{PathPrefix: "/api/v1", Mode: RouteShieldShadowUnverified, TTLSeconds: &zero}, want: "ttl_seconds"},
		{name: "invalid id rejected", in: RouteShieldInput{ID: "bad id!", PathPrefix: "/api/v1", Mode: RouteShieldShadowUnverified}, want: "id must be"},
	}
	for _, tc := range badInputs {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := srv.SetRouteShield(tc.in)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}

	// Segment-safe prefix matching and longest-prefix precedence.
	shBroad, _, err := srv.SetRouteShield(RouteShieldInput{
		PathPrefix: "/api/v1",
		Mode:       RouteShieldShadowUnverified,
		TTL:        5 * time.Minute,
	})
	require.NoError(t, err)
	shNarrow, _, err := srv.SetRouteShield(RouteShieldInput{
		PathPrefix: "/api/v1/export",
		Mode:       RouteShieldBlockUnverified,
		TTL:        5 * time.Minute,
	})
	require.NoError(t, err)

	now := time.Now()
	got, ok := srv.routeShields.Match(http.MethodGet, "/api/v1/export/123", now)
	require.True(t, ok)
	assert.Equal(t, shNarrow.ID, got.ID)

	// Sibling prefix /api/v1/export-status must NOT match /api/v1/export (only /api/v1).
	gotSib, ok := srv.routeShields.Match(http.MethodGet, "/api/v1/export-status", now)
	require.True(t, ok)
	assert.Equal(t, shBroad.ID, gotSib.ID)

	// Completely unrelated path must not match.
	_, ok = srv.routeShields.Match(http.MethodGet, "/health", now)
	assert.False(t, ok)

	// Capacity cap enforced at maxRouteShields (64).
	for i := range maxRouteShields - 2 {
		_, _, err := srv.SetRouteShield(RouteShieldInput{
			PathPrefix: fmt.Sprintf("/cap/r%d", i),
			Mode:       RouteShieldShadowUnverified,
		})
		require.NoError(t, err)
	}
	_, _, err = srv.SetRouteShield(RouteShieldInput{
		PathPrefix: "/cap/overflow",
		Mode:       RouteShieldShadowUnverified,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "maximum active route shields")

	// Deleting bare "/" must be rejected (cannot wipe every shield in the policy).
	_, _, err = srv.DeleteRouteShield("", "/")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "non-root")

	// Mutating returned Methods slice must not affect live matching.
	_, _, err = srv.DeleteRouteShield(shBroad.ID, "")
	require.NoError(t, err)
	shMethod, _, err := srv.SetRouteShield(RouteShieldInput{
		ID:         "methods-copy-check",
		PathPrefix: "/api/v1/copy",
		Methods:    []string{"POST"},
		Mode:       RouteShieldShadowWrites,
	})
	require.NoError(t, err)
	shMethod.Methods[0] = "DELETE"
	_, matchedPost := srv.routeShields.Match(http.MethodPost, "/api/v1/copy", time.Now())
	assert.True(t, matchedPost, "caller mutation of returned Methods slice must not alter live shield")
}

func TestRouteShieldEnforcedOnGraphQLMutationsOnlyReadQuery(t *testing.T) {
	t.Parallel()

	pol, err := ParsePolicyBytes([]byte(`
name: gql-shield-site
hosts: ["gql.example.test"]
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
routing:
  protected_writes:
    - method: POST
      path: /graphql
      graphql_mutations_only: true
      require_form_render: false
`))
	require.NoError(t, err)
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	_, _, err = srv.SetRouteShield(RouteShieldInput{
		ID:         "gql-post-shield",
		PathPrefix: "/graphql",
		Methods:    []string{"POST"},
		Mode:       RouteShieldShadowWrites,
	})
	require.NoError(t, err)

	rc, dec := srv.EvaluateHTTPHeaders(http.MethodPost, "/graphql", map[string]string{
		"user-agent":      "curl/8.7.1",
		"content-type":    "application/json",
		"x-forwarded-for": "198.51.100.90",
	}, false)
	require.Equal(t, HTTPActionContinue, dec.Action)
	require.True(t, dec.BufferBody)
	decBody := srv.EvaluateHTTPBody(rc, []byte(`{"query":"query Viewer { viewer { id } }"}`), false)
	require.Equal(t, HTTPActionImmediate, decBody.Action, "pending POST route shield must not be bypassed by graphql_mutations_only read-only branch")
	assert.True(t, rc.ShadowRouted)
}

func TestRouteShieldEnforcementAndExemptions(t *testing.T) {
	t.Parallel()

	pol, err := ParsePolicyBytes([]byte(`
name: under-attack-site
hosts: ["app.example.test"]
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
routing:
  static_prefixes: ["/static/"]
  form_render_routes: ["/checkout"]
  protected_writes:
    - method: POST
      path: /api/v1/checkout
      require_form_render: false
phantom_origin:
  enabled: true
decoys:
  - id: env-trap
    type: text_template
    paths: ["/.env"]
    body: "x\n"
`))
	require.NoError(t, err)

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// 1. Activate shadow_unverified shield on /api/v1/export.
	shExport, _, err := srv.SetRouteShield(RouteShieldInput{
		ID:         "export-hotfix",
		PathPrefix: "/api/v1/export",
		Mode:       RouteShieldShadowUnverified,
		Reason:     "active-idor-wave",
		TTL:        10 * time.Minute,
	})
	require.NoError(t, err)
	assert.Equal(t, "export-hotfix", shExport.ID)

	// Unverified script caller is diverted locally (zero origin hits).
	attackerHdrs := map[string]string{
		"user-agent":      "python-httpx/0.28.1",
		"x-forwarded-for": "198.51.100.40",
	}
	rcAtk, decAtk := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v1/export/invoices", attackerHdrs, true)
	require.Equal(t, HTTPActionImmediate, decAtk.Action)
	assert.True(t, rcAtk.PhantomRouted)

	// Established clean browser session (cookie + static asset credit) keeps hitting live origin!
	humanHdrs := map[string]string{
		"user-agent":      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
		"cookie":          "sid=established-human-1",
		"x-forwarded-for": "198.51.100.10",
	}
	_, decStatic := srv.EvaluateHTTPHeaders(http.MethodGet, "/static/app.js", humanHdrs, true)
	require.Equal(t, HTTPActionContinue, decStatic.Action)
	rcHuman, decHuman := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v1/export/invoices", humanHdrs, true)
	assert.Equal(t, HTTPActionContinue, decHuman.Action)
	assert.False(t, rcHuman.PhantomRouted)
	assert.False(t, rcHuman.ShadowRouted)

	// 2. Activate shadow_writes shield on /api/v1/checkout: GET stays live, POST is shadowed!
	_, _, err = srv.SetRouteShield(RouteShieldInput{
		ID:         "checkout-writes",
		PathPrefix: "/api/v1/checkout",
		Mode:       RouteShieldShadowWrites,
		TTL:        10 * time.Minute,
	})
	require.NoError(t, err)

	_, decGetCheckout := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v1/checkout", attackerHdrs, true)
	assert.Equal(t, HTTPActionContinue, decGetCheckout.Action)

	postHdrs := map[string]string{
		"user-agent":      humanHdrs["user-agent"],
		"cookie":          humanHdrs["cookie"],
		"content-type":    "application/json",
		"x-forwarded-for": humanHdrs["x-forwarded-for"],
	}
	rcPost, decPost := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/v1/checkout", postHdrs, false)
	require.Equal(t, HTTPActionContinue, decPost.Action)
	require.True(t, decPost.BufferBody)
	decPostBody := srv.EvaluateHTTPBody(rcPost, []byte(`{"amount":999}`), false)
	require.Equal(t, HTTPActionImmediate, decPostBody.Action)
	assert.True(t, rcPost.ShadowRouted)

	// 3. Activate block_unverified shield on /api/v1/admin-report: returns 403 to unverified even in ModeShadow.
	_, _, err = srv.SetRouteShield(RouteShieldInput{
		ID:         "admin-report-block",
		PathPrefix: "/api/v1/admin-report",
		Mode:       RouteShieldBlockUnverified,
		TTL:        10 * time.Minute,
	})
	require.NoError(t, err)

	rcBlk, decBlk := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v1/admin-report", attackerHdrs, true)
	require.Equal(t, HTTPActionImmediate, decBlk.Action)
	assert.Equal(t, http.StatusForbidden, decBlk.Immediate.StatusCode)
	assert.True(t, rcBlk.BlockRouted)

	// Established human still passes block_unverified.
	_, decHumanAdmin := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v1/admin-report", humanHdrs, true)
	assert.Equal(t, HTTPActionContinue, decHumanAdmin.Action)

	// 4. Deleting the shield immediately restores live origin pass-through.
	removed, _, err := srv.DeleteRouteShield("export-hotfix", "")
	require.NoError(t, err)
	assert.Equal(t, 1, removed)
	_, decAfterLift := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v1/export/invoices", attackerHdrs, true)
	assert.Equal(t, HTTPActionContinue, decAfterLift.Action)

	scrape := srv.PrometheusMetrics()
	assert.Contains(t, scrape, `extproc_actions_total{outcome="enforced",policy="under-attack-site",source="route_shield"} 3`)
	assert.Contains(t, scrape, `extproc_state_entries{policy="under-attack-site",store="route_shields"} 2`)
}

func TestRouteShieldObserveModeOnlyObserves(t *testing.T) {
	t.Parallel()

	pol, err := ParsePolicyBytes([]byte(`
name: observe-shield-site
hosts: ["app.example.test"]
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
decoys:
  - id: env-trap
    type: text_template
    paths: ["/.env"]
    body: "x\n"
`))
	require.NoError(t, err)

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeObserve})
	t.Cleanup(func() { _ = srv.Close() })

	_, _, err = srv.SetRouteShield(RouteShieldInput{
		PathPrefix: "/api/v1/export",
		Mode:       RouteShieldBlockUnverified,
		TTL:        5 * time.Minute,
	})
	require.NoError(t, err)

	_, dec := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v1/export/1", map[string]string{
		"user-agent":      "curl/8.7.1",
		"x-forwarded-for": "198.51.100.70",
	}, true)
	assert.Equal(t, HTTPActionContinue, dec.Action)
	assert.Contains(t, srv.PrometheusMetrics(), `extproc_actions_total{outcome="observed",policy="observe-shield-site",source="route_shield"} 1`)
}
