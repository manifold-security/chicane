package policylearn

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/manifold-security/chicane/processor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testStarter = `name: chicane-starter-proxy
hosts:
  - localhost
  - 127.0.0.1
session:
  cookie_name: session_id
  hash_salt: ""
  trusted_xff_hops: 0
routing:
  static_prefixes:
    - /assets/
    - /static/
    - /favicon.ico
decoys:
  - id: dotenv-canary
    type: text_template
    paths:
      - /.env
      - /.env.local
    content_type: text/plain; charset=utf-8
    body: |
      APP_ENV=production
      API_SIGNING_SECRET=app_tok_{{canary_token}}
  - id: git-config-canary
    type: text_template
    paths:
      - /.git/config
    content_type: text/plain; charset=utf-8
    body: |
      [core]
      	bare = false
  - id: export-labyrinth
    type: paginated_labyrinth
    paths:
      - /api/v2/internal/export
    labyrinth:
      hop_paths:
        - /api/v2/internal/export
        - /api/v2/internal/audit-feed
      page_size: 5
      rotate_every: 2
`

type fixture struct {
	t  *testing.T
	l  *Learner
	pl *Planner
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	l := NewLearner()
	pl, err := NewPlanner(l, []byte(testStarter))
	require.NoError(t, err)
	return &fixture{t: t, l: l, pl: pl}
}

func (f *fixture) hit(method, path string, status, client int) {
	f.l.Observe(Observation{Method: method, Path: path, Status: status, Host: "shop.example.com:8443",
		ClientIP: fmt.Sprintf("192.0.2.%d", client), UserAgent: "test", RespType: "application/json"})
}

func (f *fixture) login(client int, name string) {
	val := fmt.Sprintf("value-%08d-secret", client)
	f.l.Observe(Observation{Method: "GET", Path: "/", Status: 200, Host: "shop.example.com",
		ClientIP: fmt.Sprintf("192.0.2.%d", client), RespType: "text/html; charset=utf-8",
		SetCookies: []string{name + "=" + val + "; Path=/; HttpOnly"}})
	f.l.Observe(Observation{Method: "POST", Path: "/api/orders", Status: 201, Host: "shop.example.com",
		ClientIP: fmt.Sprintf("192.0.2.%d", client), Cookie: name + "=" + val + "; _ga=GA1.2.123456789"})
}

func (f *fixture) find(match func(Proposal) bool) (Proposal, bool) {
	for _, g := range f.pl.Plan().Snapshot().Groups {
		for _, p := range g.Proposals {
			if match(p) {
				return p, true
			}
		}
	}
	return Proposal{}, false
}

func (f *fixture) byID(id string) (Proposal, bool) {
	return f.find(func(p Proposal) bool { return p.ID == id })
}

func (f *fixture) byTitle(title string) (Proposal, bool) {
	return f.find(func(p Proposal) bool { return p.Title == title })
}

func (f *fixture) hasDecoyPath(path string) bool {
	_, ok := f.find(func(p Proposal) bool {
		return strings.HasPrefix(p.ID, "decoy-") && strings.Contains(" "+strings.Join(p.Paths, " ")+" ", " "+path+" ")
	})
	return ok
}

func (f *fixture) build() (string, *processor.PolicySubset) {
	f.t.Helper()
	out, err := f.pl.Plan().Build()
	require.NoError(f.t, err)
	pol, err := processor.ParsePolicyBytes(out)
	require.NoError(f.t, err)
	return string(out), pol
}

func TestTemplatePath(t *testing.T) {
	cases := map[string]string{
		"/":                     "/",
		"/api/v1/orders":        "/api/v1/orders",
		"/api/orders/123":       "/api/orders/{id}",
		"/api/orders/123/items": "/api/orders/{id}/items",
		"/u/3f2504e0-4f89-11d3-9a0c-0305e82c3301":     "/u/{id}",
		"/docs/507f1f77bcf86cd799439011":              "/docs/{id}",
		"/docs/01ARZ3NDEKTSV4RRFFQ69G5FAV":            "/docs/{id}",
		"/users/alice@example.com/profile":            "/users/{id}/profile",
		"/files/report-20240131.pdf":                  "/files/{id}",
		"/t/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc": "/t/{id}",
		"/k/sk_" + "live_4eC39HqLyjWDarjtT1zdp7dc":    "/k/{id}",
		"/k/aZ3kP9qL2mX7":                             "/k/{id}",
		"/k/xKqPzR7mWnBvT2":                           "/k/{id}",
		"/k/qwrtzpsdfghjkl":                           "/k/{id}",
		"/reset-password/letmein":                     "/reset-password/{id}",
		"/auth/token/refresh":                         "/auth/token/refresh",
		"/x/" + strings.Repeat("a", 60):               "/x/{id}",
		"/x/<script>alert(1)":                         "/x/{id}",
		"/x/a\nhosts: evil":                           "/x/{id}",
		"/x/{{canary_token}}":                         "/x/{id}",
		"/oauth2/authorize":                           "/oauth2/authorize",
		"/getUserProfileSettings":                     "/getUserProfileSettings",
		"/wp-login.php":                               "/wp-login.php",
		"/.git/config":                                "/.git/config",
		"/docker-compose.yml":                         "/docker-compose.yml",
		"/api/v2/internal/shard-leases":               "/api/v2/internal/shard-leases",
	}
	for in, want := range cases {
		got, _, ok := templatePath(in)
		require.True(t, ok, in)
		assert.Equal(t, want, got, in)
	}
	for _, p := range append(append(discoveryHomes, labyrinthPaths(labyrinthHomes[3])...), "/api/v2/internal/export", "/.env.production") {
		_, masked, _ := templatePath(p)
		assert.False(t, masked, p)
	}
	_, _, ok := templatePath(strings.Repeat("/segment", 30))
	assert.False(t, ok)
	_, _, ok = templatePath(strings.Repeat("/averyveryverylongsegmentname", 8))
	assert.False(t, ok)
}

func TestCookieRanking(t *testing.T) {
	f := newFixture(t)
	for i := range 5 {
		f.login(i, "connect.sid")
		ip := fmt.Sprintf("192.0.2.%d", i)
		f.l.Observe(Observation{Method: "GET", Path: "/", Status: 200, ClientIP: ip,
			Cookie: fmt.Sprintf("csrftoken=abcdefgh%d; XSRF-TOKEN=abcdefgh%d; AWSALB=abcdefgh%d; __cf_bm=abcdefgh%d; cf_clearance=abcdefgh%d; _gid=12345678%d; my_auth=tok-%08d; shared_pref_x=constantvalue; cart=%08dxyz", i, i, i, i, i, i, i, i)})
	}
	s := f.pl.Plan().Snapshot().Session
	require.True(t, s.Detected)
	assert.Equal(t, "connect.sid", s.CookieName)
	assert.Contains(t, s.Reason, "Express")
	require.GreaterOrEqual(t, len(s.Candidates), 2)
	assert.Equal(t, "my_auth", s.Candidates[1].Name)
	assert.True(t, s.Candidates[0].HTTPOnly)
	assert.Equal(t, 5, s.Candidates[0].Values)
	assert.Equal(t, 5, s.Candidates[0].Clients)
	for _, c := range s.Candidates {
		assert.Contains(t, []string{"connect.sid", "my_auth", "shared_pref_x", "cart"}, c.Name)
	}
}

func TestKnownAndExcludedCookies(t *testing.T) {
	for _, n := range []string{"sessionid", "JSESSIONID", "PHPSESSID", "connect.sid", "laravel_session", "_session",
		"next-auth.session-token", "__Secure-next-auth.session-token", "ASP.NET_SessionId", "_myapp_session"} {
		_, known := knownFramework(cookieBase(n))
		assert.True(t, known, n)
		assert.True(t, trackableCookie(n), n)
	}
	for _, n := range []string{"_ga", "_ga_ABC123", "_gid", "csrftoken", "XSRF-TOKEN", "__Host-next-auth.csrf-token",
		"AWSALB", "AWSALBCORS", "__cf_bm", "cf_clearance", "OptanonConsent", "CookieConsent", "_fbp", "intercom-session-abc", "rl_session"} {
		assert.False(t, trackableCookie(n), n)
	}
}

func TestWeakCookiesNotProposed(t *testing.T) {
	f := newFixture(t)
	for i := range 5 {
		f.l.Observe(Observation{Method: "GET", Path: "/", Status: 200, ClientIP: fmt.Sprint(i),
			Cookie: fmt.Sprintf("auth_mode=enabled-for-all; basket=%08dabc; sid=1", i)})
	}
	s := f.pl.Plan().Snapshot().Session
	assert.False(t, s.Detected)
	assert.Equal(t, "session_id", s.CookieName)
	assert.NotEmpty(t, s.Candidates)
	out, _ := f.build()
	assert.NotContains(t, out, "phantom_origin")
}

func TestCredentialHeader(t *testing.T) {
	f := newFixture(t)
	for i := range 4 {
		f.l.Observe(Observation{Method: "POST", Path: "/v1/charges", Status: 200, ClientIP: fmt.Sprint(i), APIKey: true})
	}
	f.hit("POST", "/v1/charges", 200, 9)
	s := f.pl.Plan().Snapshot().Session
	assert.Equal(t, "x-api-key", s.CredentialHeader)
	_, pol := f.build()
	assert.Equal(t, "x-api-key", pol.Session.CredentialHeader)
	assert.Equal(t, "session_id", pol.Session.CookieName)
}

func TestWriteProposals(t *testing.T) {
	f := newFixture(t)
	f.hit("PUT", "/api/orders/17", 200, 1)
	f.hit("PUT", "/api/orders/18", 204, 2)
	f.hit("POST", "/graphql", 200, 1)
	f.hit("POST", "/api/failed", 500, 1)
	f.hit("POST", "/api/missing", 404, 1)
	f.hit("GET", "/api/read", 200, 1)
	for _, p := range []string{"/login", "/api/auth/refresh", "/logout", "/healthz", "/webhooks/stripe", "/oauth/callback",
		"/api/telemetry", "/collect", "/api/upload", "/api/stream"} {
		f.hit("POST", p, 200, 1)
	}
	f.l.Observe(Observation{Method: "POST", Path: "/api/form", Status: 200, ReqContentType: "multipart/form-data; boundary=x"})
	f.l.Observe(Observation{Method: "POST", Path: "/api/ask", Status: 200, RespType: "text/event-stream"})
	f.l.Observe(Observation{Method: "POST", Path: "/api/big", Status: 200, ReqLength: 1 << 20})

	p, ok := f.byTitle("PUT /api/orders/{id}")
	require.True(t, ok)
	assert.True(t, p.Recommended)
	assert.Equal(t, int64(2), p.Requests)
	assert.Equal(t, 2, p.Clients)

	for _, g := range f.pl.Plan().Snapshot().Groups {
		if g.ID != GroupWrites {
			continue
		}
		for _, w := range g.Proposals {
			want := w.Title == "PUT /api/orders/{id}" || w.Title == "POST /graphql"
			assert.Equal(t, want, w.Recommended, w.Title)
		}
		assert.Len(t, g.Proposals, 15)
	}
	p, ok = f.byTitle("POST /api/big")
	require.True(t, ok)
	assert.Contains(t, p.Reason, "64 KiB")

	_, pol := f.build()
	require.Len(t, pol.Routing.ProtectedWrites, 2)
	for _, w := range pol.Routing.ProtectedWrites {
		require.NotNil(t, w.RequireFormRender)
		assert.False(t, *w.RequireFormRender)
		assert.Equal(t, w.Path == "/graphql", w.GraphQLMutationsOnly)
	}
}

func TestTemplateCoveringRiskyRoute(t *testing.T) {
	f := newFixture(t)
	f.hit("POST", "/users/42", 200, 1)
	f.hit("POST", "/users/login", 200, 1)
	p, ok := f.byTitle("POST /users/{id}")
	require.True(t, ok)
	assert.False(t, p.Recommended)
}

func TestFoldSiblingWrites(t *testing.T) {
	f := newFixture(t)
	for team := range strings.FieldsSeq("red blue green cyan pink gold gray teal") {
		f.hit("POST", "/teams/"+team+"/notes", 200, 1)
	}
	p, ok := f.byTitle("POST /teams/{id}/notes")
	require.True(t, ok)
	assert.Equal(t, int64(8), p.Requests)

	// A route that already has the folded shape joins it.
	f.hit("POST", "/teams/123/notes", 200, 2)
	p, ok = f.byTitle("POST /teams/{id}/notes")
	require.True(t, ok)
	assert.Equal(t, int64(9), p.Requests)
	assert.Equal(t, 2, p.Clients)
	_, pol := f.build()
	assert.Len(t, pol.Routing.ProtectedWrites, 1)

	f.l.Observe(Observation{Method: "POST", Path: "/teams/456/notes", Status: 200, ReqLength: 1 << 20})
	p, ok = f.byTitle("POST /teams/{id}/notes")
	require.True(t, ok)
	assert.False(t, p.Recommended)
}

func TestDecoyProposals(t *testing.T) {
	f := newFixture(t)
	f.login(1, "sessionid")
	targets := []string{"/.env.backup", "/app/.git/config", "/.git/logs/HEAD", "/wp-login.php", "/phpmyadmin",
		"/actuator/env", "/config.json", "/backup.zip", "/db.sql", "/openapi.json", "/server-status", "/docker-compose.yml"}
	for _, p := range targets {
		f.hit("GET", p, 404, 1)
		f.hit("GET", p, 404, 2)
	}
	f.hit("GET", "/.env.once", 404, 1)
	f.hit("GET", "/app/.git/HEAD", 404, 1)
	f.hit("GET", "/.env", 404, 1)
	f.hit("GET", "/.env", 404, 2)
	for i := range 8 {
		for _, p := range []string{"/favicon.ico", "/apple-touch-icon.png", "/app.js.map", "/logo.svg", "/f.woff2",
			"/.well-known/acme-challenge/abc", "/security.txt", "/.well-known/security.txt", "/robots.txt", "/old-page", "/static/x"} {
			f.hit("GET", p, 404, i%3)
		}
		f.hit("GET", "/private-area", 403, i%3)
	}
	for _, p := range targets {
		assert.True(t, f.hasDecoyPath(p), p)
	}
	for _, p := range []string{"/.env.once", "/.env", "/favicon.ico", "/apple-touch-icon.png", "/app.js.map", "/logo.svg",
		"/f.woff2", "/.well-known/acme-challenge/abc", "/security.txt", "/.well-known/security.txt", "/robots.txt", "/static/x", "/private-area"} {
		assert.False(t, f.hasDecoyPath(p), p)
	}
	generic, ok := f.byID("decoy /old-page")
	require.True(t, ok)
	assert.False(t, generic.Recommended)

	out, pol := f.build()
	assert.Equal(t, []string{"shop.example.com"}, pol.Hosts)
	require.Len(t, pol.ResponseBreadcrumbs, 1)
	assert.Equal(t, []string{"/"}, pol.ResponseBreadcrumbs[0].Paths)
	generated := 0
	for _, d := range pol.Decoys {
		if !strings.HasPrefix(d.ID, "decoy-") {
			continue
		}
		generated++
		content := d.Body + fmt.Sprint(d.JSON)
		assert.Contains(t, content, "{{canary_token", d.ID)
		assert.Contains(t, content, "/api/v2/internal/export", d.ID)
	}
	assert.Equal(t, 12, generated)
	assert.NotContains(t, out, "://shop.example.com")
	for _, bad := range []string{"corp.internal", "github.com", "persona_domain", "persona_db_host", "amazonaws"} {
		assert.NotContains(t, out, bad)
	}
}

func TestForbiddenAndLinkedProbes(t *testing.T) {
	f := newFixture(t)
	f.login(1, "sessionid")
	for i := range 2 {
		f.hit("GET", "/actuator/health", 403, i)
		f.hit("GET", "/api/backups", 403, i)
		f.hit("GET", "/app/.env", 403, i)
		f.hit("GET", "/app/.git/HEAD", 403, i)
		f.l.Observe(Observation{Method: "GET", Path: "/docs/swagger-ui", Status: 404, FromOwnPage: true,
			ClientIP: fmt.Sprintf("192.0.2.%d", i)})
	}
	f.hit("GET", "/api/backups", 404, 1)
	f.hit("GET", "/api/backups", 404, 2)
	assert.False(t, f.hasDecoyPath("/actuator/health"))
	assert.False(t, f.hasDecoyPath("/api/backups"))
	assert.True(t, f.hasDecoyPath("/app/.env"))
	assert.True(t, f.hasDecoyPath("/app/.git/config"))

	p, ok := f.byID("decoy /docs/swagger-ui")
	require.True(t, ok)
	assert.False(t, p.Recommended)
	assert.Contains(t, p.Reason, "your own pages")
	f.build()
}

func TestEveryDecoyKindBuilds(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "localhost", "www.shop.example.com"} {
		base, err := parseBase([]byte(testStarter))
		require.NoError(t, err)
		for k := range kindLabels {
			base.Decoys = append(base.Decoys, decoyFor(k, "k-"+string(k), []string{"/k/" + string(k)}, site{host: host, labyrinth: "/api/v2/internal/export"}))
		}
		out, err := encodePolicy(base, &notes{})
		require.NoError(t, err)
		_, err = processor.ParsePolicyBytes(out)
		require.NoError(t, err, string(out))
	}
}

func TestCollisions(t *testing.T) {
	f := newFixture(t)
	probe := func(p string) {
		f.hit("GET", p, 404, 1)
		f.hit("GET", p, 404, 2)
	}
	f.hit("GET", "/", 200, 3)
	probe("/config.json")
	probe("/admin/backup.sql")
	probe("/swagger.json")
	require.True(t, f.hasDecoyPath("/config.json"))

	f.hit("GET", "/config.json", 200, 3)
	f.hit("GET", "/admin/9912", 200, 3) // /admin/{id} covers /admin/backup.sql
	f.hit("POST", "/swagger.json", 405, 3)
	f.hit("GET", "/.env.local", 200, 3)
	f.hit("GET", "/api/v2/internal/audit-feed", 200, 3)

	for _, p := range []string{"/config.json", "/admin/backup.sql", "/swagger.json"} {
		assert.False(t, f.hasDecoyPath(p), p)
	}

	drop, ok := f.byID("drop-dotenv-canary")
	require.True(t, ok)
	assert.True(t, drop.Recommended)
	_, ok = f.byID("drop-git-config-canary")
	assert.False(t, ok)

	out, pol := f.build()
	assert.NotContains(t, out, "id: dotenv-canary")
	assert.Contains(t, out, "# Removed the built-in decoy dotenv-canary.")
	for line := range strings.Lines(out) {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			assert.NotContains(t, line, "/api/v2/internal")
		}
	}
	assert.Contains(t, out, "/_internal/ops/export")
	assert.Len(t, pol.Decoys, 3)
}

func TestSPAFallbackWarning(t *testing.T) {
	f := newFixture(t)
	for _, p := range []string{"/", "/.env", "/.git/config", "/backup.sql"} {
		f.l.Observe(Observation{Method: "GET", Path: p, Status: 200, RespType: "text/html", RespLength: 2048})
	}
	s := f.pl.Plan().Snapshot()
	require.NotEmpty(t, s.Warnings)
	assert.Contains(t, s.Warnings[0], "200 OK")
	drop, ok := f.byID("drop-dotenv-canary")
	require.True(t, ok)
	assert.False(t, drop.Recommended)

	g := newFixture(t)
	g.hit("GET", "/", 200, 1)
	g.hit("GET", "/nope", 404, 1)
	assert.Empty(t, g.pl.Plan().Snapshot().Warnings)
}

func TestInjection(t *testing.T) {
	f := newFixture(t)
	evil := []string{"/a\n- id: pwned", "/a: b", "/'quote", "/\"dq\"", "/#hash", "/*alias", "/&anchor", "/!!binary", "/<img src=x onerror=alert(1)>", "/a\x00b", "/{id}x"}
	for _, p := range evil {
		f.hit("POST", "/w"+p, 200, 1)
		f.hit("GET", p, 404, 1)
		f.hit("GET", p, 404, 2)
	}
	f.l.Observe(Observation{Method: "GET", Path: "/", Status: 200, Host: "evil.com\n- x",
		Cookie:     "sess<script>=abcdefghij; sess: x=abcdefghij; \"sess\"=abcdefghij; sess\nname=abcdefghij",
		SetCookies: []string{"sess{x}=abcdefghij; HttpOnly"}})
	f.l.Observe(Observation{Method: "POST", Path: "/ok", Status: 200, SuspiciousPath: true})

	out, pol := f.build()
	for _, bad := range []string{"pwned", "<", "script>", "evil", "alias", "anchor", "binary"} {
		assert.NotContains(t, out, bad)
	}
	for _, w := range pol.Routing.ProtectedWrites {
		assert.True(t, safePath(w.Path, true), w.Path)
		assert.NotEqual(t, "/ok", w.Path)
	}
	assert.Empty(t, f.pl.Plan().Snapshot().Session.Candidates)

	for _, c := range []string{"a\nhosts: [x]", "a b", strings.Repeat("a", 65)} {
		assert.False(t, validCookieName(c), c)
	}
	for _, h := range []string{"evil.com\nx: y", "http://x.com", "x.com:80", "*.x.com", "a_b"} {
		assert.False(t, validHost(h), h)
	}
	assert.Equal(t, "# a b: c\n", commentLines("a\rb: c"))
}

func TestAmbiguousScalarsStayStrings(t *testing.T) {
	f := newFixture(t)
	f.hit("GET", "/", 200, 1)
	for _, v := range []string{"true", "null", "yes", "off", "123", "1.5", "0x1f", "1e3", "2024-01-01", "0o17", "1_000", ".inf", "-1", ".5", "._x"} {
		plan := f.pl.Plan()
		plan.snap.Session.CookieName = v
		if validHost(v) {
			plan.snap.Host.Value = v
		}
		out, err := plan.Build()
		require.NoError(t, err, v)
		pol, err := processor.ParsePolicyBytes(out)
		require.NoError(t, err)
		assert.Equal(t, v, pol.Session.CookieName)
		assert.Equal(t, []string{plan.snap.Host.Value}, pol.Hosts)
	}
}

func TestComments(t *testing.T) {
	f := newFixture(t)
	traffic := func() {
		f.login(1, "JSESSIONID")
		f.hit("POST", "/login", 200, 1)
		f.hit("POST", "/graphql", 200, 1)
		f.hit("GET", "/wp-login.php", 404, 1)
		f.hit("GET", "/wp-login.php", 404, 2)
	}
	traffic()
	out, pol := f.build()
	for _, want := range []string{"# Standard Java session cookie", "# Routes your app accepted", "# GraphQL endpoint.",
		"# Common scanner target.", "# Built-in decoy.", "#   POST /login: Looks like a sign-in"} {
		assert.Contains(t, out, want)
	}
	traffic()
	again, _ := f.build()
	assert.Equal(t, out, again, "more of the same traffic leaves the file unchanged")

	require.False(t, pol.PhantomOrigin.Enabled)
	on := strings.NewReplacer("# phantom_origin:", "phantom_origin:", "#   enabled", "  enabled",
		"#   auto_on_taint", "  auto_on_taint", "#   ttl_seconds", "  ttl_seconds").Replace(out)
	pol, err := processor.ParsePolicyBytes([]byte(on))
	require.NoError(t, err)
	assert.True(t, pol.PhantomOrigin.Enabled)
	assert.True(t, pol.PhantomOrigin.AutoOnTaint)
}

func TestNothingSensitiveStored(t *testing.T) {
	f := newFixture(t)
	f.l.Observe(Observation{Method: "POST", Path: "/users/bob@example.com/keys/sk_" + "live_4eC39HqLyjWDarjtT1zdp7dc", Status: 200,
		ClientIP: "203.0.113.77", UserAgent: "SecretAgent/1.0", Cookie: "sessionid=supersecretvalue",
		SetCookies: []string{"sessionid=anothersecretvalue; HttpOnly"}, ReqContentType: "application/x-private"})
	f.l.Observe(Observation{Method: "GET", Path: "/leak/bob@example.com", Status: 404, ClientIP: "203.0.113.77"})
	dump := fmt.Sprintf("%+v", f.l.view())
	for _, c := range f.l.cookies {
		dump += fmt.Sprintf("%+v", *c)
	}
	for _, s := range []string{"bob", "sk_live", "203.0.113.77", "SecretAgent", "supersecret", "anothersecret", "x-private"} {
		assert.NotContains(t, dump, s)
	}
}

func letters(i int) string {
	b := []byte("item")
	for range 4 {
		b = append(b, byte('a'+i%26))
		i /= 26
	}
	return string(b) + "o"
}

func TestBounds(t *testing.T) {
	f := newFixture(t)
	for i := range maxServed + 50 {
		f.hit("GET", "/"+letters(i), 200, i%100)
	}
	late := "/" + letters(maxServed+10)
	for i := range maxWrites + 20 {
		f.hit("POST", "/w/"+letters(i), 200, i)
		f.l.Observe(Observation{Method: "GET", Path: "/", Status: 200, Host: letters(i) + ".example.com",
			Cookie: letters(i) + "=abcdefghij", ClientIP: fmt.Sprint(i)})
	}
	for i := range maxProbes + 20 {
		f.hit("GET", "/p/"+letters(i), 404, i)
	}
	for range 3 {
		f.hit("GET", late, 404, 1)
	}
	f.login(1, "PHPSESSID")

	assert.LessOrEqual(t, len(f.l.served), maxServed)
	assert.Len(t, f.l.writes, maxWrites)
	assert.Len(t, f.l.cookies, maxCookies)
	assert.Len(t, f.l.hosts, maxHosts)
	assert.Len(t, f.l.probes, maxProbes)
	assert.LessOrEqual(t, f.l.cookies["PHPSESSID"].clients.len(), maxDistinct)

	v := f.l.view()
	assert.Equal(t, late, v.collision(late), "paths served after the table filled stay protected")
	s := f.pl.Plan().Snapshot()
	assert.Equal(t, "PHPSESSID", s.Session.CookieName)
	assert.NotEmpty(t, s.Warnings)
	total := 0
	for _, g := range s.Groups {
		total += len(g.Proposals)
	}
	assert.LessOrEqual(t, total, 100)
	f.build()

	var d distinctSet
	for i := range 1000 {
		d.add(uint64(i))
	}
	assert.Equal(t, maxDistinct, d.len())
}

func TestConcurrentObserve(t *testing.T) {
	f := newFixture(t)
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Go(func() {
			for i := range 200 {
				f.login(g, "sessionid")
				f.hit(http.MethodGet, "/wp-login.php", 404, i)
			}
		})
	}
	wg.Go(func() {
		for range 20 {
			_, _ = f.pl.Plan().Build()
		}
	})
	wg.Wait()
	assert.Equal(t, int64(2400), f.pl.Plan().Snapshot().Requests)
}

func TestSPAKeepsOnlyFallbackLookalikes(t *testing.T) {
	f := newFixture(t)
	page := func(p string, size int64) {
		f.l.Observe(Observation{Method: "GET", Path: p, Status: 200, RespType: "text/html", RespLength: size})
	}
	page("/", 2048)
	page("/backup.sql", 2048)
	page("/.env", 2050)
	page("/.git/config", 9000)
	page("/api/v2/internal/export", 2048)

	kept, ok := f.byID("drop-dotenv-canary")
	require.True(t, ok)
	assert.False(t, kept.Recommended)
	real, ok := f.byID("drop-git-config-canary")
	require.True(t, ok)
	assert.True(t, real.Recommended)
	moved, ok := f.byID("drop-export-labyrinth")
	require.True(t, ok)
	assert.True(t, moved.Recommended)
	out, _ := f.build()
	assert.Contains(t, out, "/_internal/ops/export")
}

func TestLabyrinthIsNeverDropped(t *testing.T) {
	f := newFixture(t)
	f.hit("GET", "/api/v2/internal/export", 200, 1)
	for _, h := range labyrinthHomes {
		f.hit("GET", h+"/export", 200, 1)
	}
	for _, p := range spareHomes {
		for _, hop := range labyrinthPaths(p) {
			_, masked, ok := templatePath(hop)
			assert.True(t, ok && !masked, hop)
		}
	}
	_, pol := f.build()
	assert.True(t, slices.ContainsFunc(pol.Decoys, func(d processor.DecoySpec) bool { return d.Type == "paginated_labyrinth" }))

	for _, h := range spareHomes {
		f.hit("GET", h+"/export", 200, 1)
	}
	_, err := f.pl.Plan().Build()
	require.ErrorIs(t, err, ErrNoRoom)
}

func TestBuildNoticesNewerTraffic(t *testing.T) {
	for name, later := range map[string]Observation{
		"generated decoy": {Method: "GET", Path: "/config.json", Status: 200},
		"built-in decoy":  {Method: "GET", Path: "/.env", Status: 200},
		"large write":     {Method: "POST", Path: "/api/orders", Status: 200, ReqLength: 1 << 20},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.hit("GET", "/config.json", 404, 1)
			f.hit("GET", "/config.json", 404, 2)
			f.hit("POST", "/api/orders", 200, 1)
			plan := f.pl.Plan()
			f.hit("GET", "/about", 200, 1)
			_, err := plan.Build()
			require.NoError(t, err)
			f.l.Observe(later)
			_, err = plan.Build()
			require.ErrorIs(t, err, ErrStale)
			f.build()
		})
	}
}
