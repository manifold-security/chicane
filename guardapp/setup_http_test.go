package guardapp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/manifold-security/chicane/config"
	"github.com/manifold-security/chicane/guardapp/guidedsetup"
	"github.com/manifold-security/chicane/guardapp/ui"
	"github.com/manifold-security/chicane/processor"
	"github.com/manifold-security/chicane/proxy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var discardLogger = slog.New(slog.DiscardHandler)

func testSetupServer(t *testing.T, out string) *setupServer {
	t.Helper()
	cfg := &config.Config{Mode: "observe", ProxyListenAddr: "127.0.0.1:8080", AdminAddr: "127.0.0.1:9090"}
	var opts Options
	sc, err := newSetupConfig(true, out, cfg, &opts)
	require.NoError(t, err)
	up, _ := url.Parse("http://127.0.0.1:3000")
	s, err := newSetupServer(sc, cfg, up, "chicane", true, "", discardLogger)
	require.NoError(t, err)
	return s
}

func testSetupMux(s *setupServer, bypass bool) *http.ServeMux {
	mux := http.NewServeMux()
	s.register(mux, func(w http.ResponseWriter, r *http.Request, code, _ string) bool {
		if bypass {
			writeSetupError(w, http.StatusForbidden, code, "disabled")
			return false
		}
		if r.Header.Get("Authorization") != "Bearer good" {
			writeSetupError(w, http.StatusUnauthorized, "unauthorized", "no")
			return false
		}
		return true
	}, bypass)
	return mux
}

func setupPost(path, body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9090"+path, strings.NewReader(body))
	r.Header.Set("Origin", "http://127.0.0.1:9090")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set(setupHeader, "1")
	return r
}

func serveSetup(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestSetupConfigValidation(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "taken.yaml")
	require.NoError(t, os.WriteFile(existing, []byte("x"), 0o600))

	sc, err := newSetupConfig(false, "", &config.Config{Mode: "shadow"}, &Options{})
	require.NoError(t, err)
	assert.Nil(t, sc)

	for _, tc := range []struct {
		on   bool
		out  string
		cfg  config.Config
		opts Options
		want string
	}{
		{on: false, out: "a.yaml", cfg: config.Config{Mode: "observe"}, want: "--setup-out requires --setup"},
		{on: true, cfg: config.Config{Mode: "shadow"}, want: "only works in observe mode"},
		{on: true, cfg: config.Config{Mode: "observe", ExtraPolicyPaths: []string{"b.yaml"}}, want: "single policy"},
		{on: true, cfg: config.Config{Mode: "observe", PolicyPath: "mine.yaml"}, want: "your own policy file"},
		{on: true, cfg: config.Config{Mode: "observe"}, opts: Options{DefaultLocalPolicyPath: existing}, want: "default policy file"},
		{on: true, out: existing, cfg: config.Config{Mode: "observe"}, want: "already exists"},
		{on: true, out: filepath.Join(dir, "a.txt"), cfg: config.Config{Mode: "observe"}, want: ".yaml"},
		{on: true, out: filepath.Join(dir, "no", "a.yaml"), cfg: config.Config{Mode: "observe"}, want: "does not exist"},
	} {
		_, err := newSetupConfig(tc.on, tc.out, &tc.cfg, &tc.opts)
		require.ErrorContains(t, err, tc.want)
	}
}

func TestSetupFlagRejectedByCLI(t *testing.T) {
	t.Setenv("POLICY_PATH", "")
	t.Setenv("EXTRA_POLICY_PATHS", "")
	err := Run([]string{"proxy", "--upstream", "http://127.0.0.1:1", "--setup", "--mode", "shadow"}, io.Discard, Options{})
	require.ErrorContains(t, err, "--setup only works in observe mode")
	err = Run([]string{"proxy", "--upstream", "http://127.0.0.1:1", "--setup", "--mode", "observe", "--policy", "x.yaml"}, io.Discard, Options{})
	require.ErrorContains(t, err, "your own policy file")
}

func TestSetupUsesStarterOverBundledDefault(t *testing.T) {
	t.Chdir("..")
	t.Setenv("EXTPROC_HASH_SALT", "")
	cfg := &config.Config{Mode: "observe"}
	var opts Options
	_, err := newSetupConfig(true, "", cfg, &opts)
	require.NoError(t, err)
	starter, err := processor.ParsePolicyBytes([]byte(embeddedStarterProxyPolicyYAML))
	require.NoError(t, err)
	router, _, err := initRouterWithOptions(cfg, discardLogger, opts, processor.SecretOptions{}, []*processor.PolicySubset{starter})
	require.NoError(t, err)
	defer func() { _ = router.Close() }()
	assert.Equal(t, []string{"chicane-starter-proxy"}, router.PolicyNames())
}

func TestSetupAuthAndCSRF(t *testing.T) {
	s := testSetupServer(t, "")
	open := testSetupMux(s, true)
	const approve = "/_extproc/setup/approve"

	get := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090/_extproc/setup", nil)
	w := serveSetup(open, get)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	require.Equal(t, http.StatusOK, serveSetup(open, setupPost(approve, `{"proposals":[]}`)).Code)

	rebind := httptest.NewRequest(http.MethodGet, "http://evil.example:9090/_extproc/setup", nil)
	assert.Equal(t, http.StatusForbidden, serveSetup(open, rebind).Code)

	for name, tc := range map[string]struct {
		mut  func(*http.Request)
		want int
	}{
		"other port":       {func(r *http.Request) { r.Header.Set("Origin", "http://127.0.0.1:3000") }, 403},
		"other host":       {func(r *http.Request) { r.Header.Set("Origin", "http://localhost:9090") }, 403},
		"other scheme":     {func(r *http.Request) { r.Header.Set("Origin", "https://127.0.0.1:9090") }, 403},
		"no port":          {func(r *http.Request) { r.Header.Set("Origin", "http://127.0.0.1") }, 403},
		"no origin":        {func(r *http.Request) { r.Header.Del("Origin") }, 403},
		"null origin":      {func(r *http.Request) { r.Header.Set("Origin", "null") }, 403},
		"foreign origin":   {func(r *http.Request) { r.Header.Set("Origin", "http://evil.example") }, 403},
		"fetch none":       {func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "none") }, 403},
		"same site":        {func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") }, 403},
		"no custom header": {func(r *http.Request) { r.Header.Del(setupHeader) }, 403},
		"form":             {func(r *http.Request) { r.Header.Set("Content-Type", "application/x-www-form-urlencoded") }, 415},
		"text":             {func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, 415},
	} {
		for _, path := range []string{approve, "/_extproc/setup/preview"} {
			r := setupPost(path, `{}`)
			tc.mut(r)
			assert.Equal(t, tc.want, serveSetup(open, r).Code, name)
		}
	}

	for body, want := range map[string]int{
		`{"yaml":"name: x"}`:        400,
		`{"path":"/etc/passwd"}`:    400,
		`name: raw-yaml`:            400,
		`{} {}`:                     400,
		`{"proposals":["missing"]}`: 409,
		`{"plan":"expired"}`:        409,
		`{"cookie_name":"a\nb: c"}`: 422,
		`{"host":"` + strings.Repeat("a", maxSetupBodyBytes) + `"}`: 413,
	} {
		assert.Equal(t, want, serveSetup(open, setupPost(approve, body)).Code, body[:min(len(body), 40)])
	}
	assert.Equal(t, http.StatusMethodNotAllowed, serveSetup(open, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090"+approve, nil)).Code)

	locked := testSetupMux(s, false)
	assert.Equal(t, 401, serveSetup(locked, httptest.NewRequest(http.MethodGet, "/_extproc/setup", nil)).Code)
	assert.Equal(t, 401, serveSetup(locked, setupPost(approve, `{}`)).Code)
	r := setupPost(approve, `{}`)
	r.Header.Set("Authorization", "Bearer good")
	r.Header.Del("Origin")
	assert.Equal(t, 200, serveSetup(locked, r).Code)
}

func TestSetupAdminWiring(t *testing.T) {
	t.Setenv("EXTPROC_ADMIN_TOKEN", "")
	t.Setenv("EXTPROC_ADMIN_TOKEN_FILE", "")
	pol, err := processor.ParsePolicyBytes([]byte(embeddedStarterProxyPolicyYAML))
	require.NoError(t, err)
	pol.Session.HashSalt = "setup-test-salt-0123456789abcdef0123"
	router, err := processor.NewRouter([]*processor.PolicySubset{pol}, discardLogger, processor.Options{Mode: processor.ModeObserve})
	require.NoError(t, err)
	defer func() { _ = router.Close() }()

	admin := func(o adminServerOptions) http.Handler {
		var ready atomic.Bool
		lis, srv, _, _, err := newAdminAndHealthServersWithOptions(&config.Config{AdminAddr: "127.0.0.1:0"}, router, &ready, discardLogger, o)
		require.NoError(t, err)
		t.Cleanup(func() { _ = lis.Close() })
		return srv.Handler
	}
	get := func(h http.Handler, p string) *httptest.ResponseRecorder {
		return serveSetup(h, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090"+p, nil))
	}

	off := admin(adminServerOptions{AllowUnauthLoopbackActivity: true})
	assert.NotContains(t, get(off, "/ui").Body.String(), "/ui/setup")
	assert.Equal(t, 404, get(off, "/_extproc/setup").Code)

	s := testSetupServer(t, "")
	closed := admin(adminServerOptions{Setup: s})
	assert.Equal(t, 403, get(closed, "/_extproc/setup").Code)
	assert.Equal(t, 403, serveSetup(closed, setupPost("/_extproc/setup/approve", `{}`)).Code)

	on := admin(adminServerOptions{Setup: s, AllowUnauthLoopbackActivity: true})
	assert.Equal(t, 200, get(on, "/_extproc/setup").Code)
	assert.Contains(t, get(on, "/ui").Body.String(), `href="/ui/setup"`)
	page := get(on, "/ui/setup")
	require.Equal(t, 200, page.Code)
	assert.Contains(t, page.Body.String(), "Chicane guided setup")
	ref := serveSetup(ui.Handler(), httptest.NewRequest(http.MethodGet, "/ui", nil))
	assert.Equal(t, ref.Header().Get("Content-Security-Policy"), page.Header().Get("Content-Security-Policy"))
	for _, sink := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"} {
		assert.NotContains(t, page.Body.String(), sink)
	}

	t.Setenv("EXTPROC_ADMIN_TOKEN", "setup-admin-token-123456")
	tok := admin(adminServerOptions{Setup: s, AllowUnauthLoopbackActivity: true})
	assert.Equal(t, 401, get(tok, "/_extproc/setup").Code)
	r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090/_extproc/setup", nil)
	r.Header.Set("Authorization", "Bearer setup-admin-token-123456")
	assert.Equal(t, 200, serveSetup(tok, r).Code)
}

func TestSetupWritesOnlyItsOwnFile(t *testing.T) {
	out := filepath.Join(t.TempDir(), "policy.yaml")
	s := testSetupServer(t, out)
	h := testSetupMux(s, true)
	approve := func() *httptest.ResponseRecorder { return serveSetup(h, setupPost("/_extproc/setup/approve", `{}`)) }

	require.NoError(t, os.WriteFile(out, []byte("theirs"), 0o600))
	assert.Equal(t, 409, approve().Code)
	b, _ := os.ReadFile(out)
	assert.Equal(t, "theirs", string(b))
	require.NoError(t, os.Remove(out))

	require.Equal(t, 200, serveSetup(h, setupPost("/_extproc/setup/preview", `{}`)).Code)
	_, err := os.Stat(out)
	require.ErrorIs(t, err, os.ErrNotExist, "preview must not write")

	w := approve()
	require.Equal(t, 200, w.Code, w.Body.String())
	fi, err := os.Stat(out)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	_, err = processor.LoadPolicy(out)
	require.NoError(t, err)
	assert.Equal(t, 200, approve().Code)

	require.NoError(t, os.WriteFile(out, []byte("edited"), 0o600))
	assert.Equal(t, 409, approve().Code)
}

func TestSetupRestartCommand(t *testing.T) {
	t.Setenv("EXTPROC_HASH_SALT", "")
	t.Setenv("EXTPROC_HASH_SALT_FILE", "")
	up, _ := url.Parse("http://user:hunter2@10.0.0.5:3000")
	cmd := setupRestartCommand(&setupConfig{out: "my dir/p.yaml"}, &config.Config{ProxyListenAddr: ":8080", AdminAddr: "127.0.0.1:9090", ProxyTrustedProxy: true}, up, "chicane", false, "")
	assert.Equal(t, "export EXTPROC_HASH_SALT=\"$(openssl rand -hex 32)\"\n"+`PROXY_TRUSTED_PROXY=true chicane proxy --upstream http://10.0.0.5:3000 --listen :8080 --admin 127.0.0.1:9090 --policy 'my dir/p.yaml' --mode shadow`, cmd)

	for _, name := range []string{"EXTPROC_HASH_SALT", "EXTPROC_HASH_SALT_FILE"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "configured-value")
			kept := setupRestartCommand(&setupConfig{}, &config.Config{}, up, "chicane", false, "")
			assert.True(t, strings.HasPrefix(kept, "chicane proxy "), kept)
			assert.NotContains(t, kept, "configured-value")
		})
	}
}

func startSetupProxy(t *testing.T, pol *processor.PolicySubset, mode processor.Mode, upstream string, opts proxy.Options) string {
	t.Helper()
	pol.Session.HashSalt = "setup-test-salt-0123456789abcdef0123"
	router, err := processor.NewRouter([]*processor.PolicySubset{pol}, discardLogger, processor.Options{Mode: mode})
	require.NoError(t, err)
	t.Cleanup(func() { _ = router.Close() })
	u, _ := url.Parse(upstream)
	h, err := proxy.NewHandler(router, u, discardLogger, opts)
	require.NoError(t, err)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.URL
}

func doReq(t *testing.T, method, target, cookie, body string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequest(method, target, strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("User-Agent", "python-httpx/0.28")
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, resp.Header, string(b)
}

func TestSetupEndToEnd(t *testing.T) {
	var mu sync.Mutex
	hits := map[string]int{}
	var seq atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.Method+" "+r.URL.Path]++
		mu.Unlock()
		switch {
		case r.URL.Path == "/":
			http.SetCookie(w, &http.Cookie{Name: "connect.sid", Value: fmt.Sprintf("s3cr3tvalue%04d", seq.Add(1)), HttpOnly: true})
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, "<html><head><title>Shop</title></head><body>origin</body></html>")
		case strings.HasPrefix(r.URL.Path, "/api/orders") || r.URL.Path == "/login" || r.URL.Path == "/.git/config":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"from":"origin"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer origin.Close()
	count := func(k string) int {
		mu.Lock()
		defer mu.Unlock()
		return hits[k]
	}

	out := filepath.Join(t.TempDir(), "chicane-policy.yaml")
	s := testSetupServer(t, out)
	starter, err := processor.ParsePolicyBytes([]byte(embeddedStarterProxyPolicyYAML))
	require.NoError(t, err)
	learn := startSetupProxy(t, starter, processor.ModeObserve, origin.URL, proxy.Options{ObserveResponse: s.observe})

	for i := range 3 {
		_, hdr, _ := doReq(t, "GET", learn+"/", "", "")
		cookie, _, _ := strings.Cut(hdr.Get("Set-Cookie"), ";")
		doReq(t, "POST", learn+"/api/orders?token=querysecret", cookie, `{"item":"bodysecret"}`)
		doReq(t, "DELETE", fmt.Sprintf("%s/api/orders/%d", learn, 100+i), cookie, "")
		doReq(t, "POST", learn+"/login", cookie, `{}`)
	}
	doReq(t, "GET", learn+"/.git/config", "", "")
	for range 3 {
		doReq(t, "GET", learn+"/wp-login.php", "", "")
		doReq(t, "GET", learn+"/config.json", "", "")
	}

	admin := testSetupMux(s, true)
	w := serveSetup(admin, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090/_extproc/setup", nil))
	require.Equal(t, 200, w.Code)
	for _, secret := range []string{"s3cr3tvalue", "querysecret", "bodysecret"} {
		assert.NotContains(t, w.Body.String(), secret)
	}
	var st setupState
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &st))
	assert.Equal(t, int64(19), st.Requests)
	assert.Equal(t, "connect.sid", st.Session.CookieName)
	assert.Equal(t, "127.0.0.1", st.Host.Value)

	req := setupRequest{Plan: st.Plan, Selection: guidedsetup.Selection{}}
	for _, g := range st.Groups {
		for _, p := range g.Proposals {
			if p.Checked {
				req.Proposals = append(req.Proposals, p.ID)
			}
		}
	}
	body, _ := json.Marshal(req)
	var preview, approved setupResult
	w = serveSetup(admin, setupPost("/_extproc/setup/preview", string(body)))
	require.Equal(t, 200, w.Code, w.Body.String())
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &preview))
	w = serveSetup(admin, setupPost("/_extproc/setup/approve", string(body)))
	require.Equal(t, 200, w.Code, w.Body.String())
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &approved))
	assert.Equal(t, preview.YAML, approved.YAML)
	assert.Contains(t, approved.Command, "--policy "+out+" --mode shadow")

	var buf bytes.Buffer
	require.NoError(t, Run([]string{"validate-policy", out}, &buf, Options{}))
	assert.Contains(t, buf.String(), "2 protected writes")

	pol, err := processor.LoadPolicy(out)
	require.NoError(t, err)
	assert.NotContains(t, approved.YAML, "git-config-canary")
	live := startSetupProxy(t, pol, processor.ModeShadow, origin.URL, proxy.Options{})

	// A normal user's writes reach the origin.
	_, hdr, _ := doReq(t, "GET", live+"/", "connect.sid=gooduser0001", "")
	require.Len(t, pol.ResponseBreadcrumbs, 1)
	target := pol.ResponseBreadcrumbs[0].TargetPath
	assert.Contains(t, hdr.Get("Link"), target)
	before := count("POST /api/orders")
	code, _, resp := doReq(t, "POST", live+"/api/orders", "connect.sid=gooduser0001", `{"item":"book"}`)
	assert.Equal(t, 200, code)
	assert.Contains(t, resp, "origin")
	assert.Equal(t, before+1, count("POST /api/orders"))

	// Every generated decoy renders fully and leads to the labyrinth.
	canary := regexp.MustCompile(`[A-Z0-9]{12}`)
	for _, d := range pol.Decoys {
		if d.Type == "paginated_labyrinth" {
			continue
		}
		code, _, page := doReq(t, "GET", live+d.Paths[0], "connect.sid=probe-"+d.ID, "")
		assert.Equal(t, 200, code, d.ID)
		assert.NotContains(t, page, "{{", d.ID)
		assert.NotContains(t, page, "coreplatform", d.ID)
		assert.Regexp(t, canary, page, d.ID)
		assert.Contains(t, page, "/api/v2/internal/export", d.ID)
	}
	code, _, page := doReq(t, "GET", live+"/api/v2/internal/export?page=1", "connect.sid=probe-x", "")
	assert.Equal(t, 200, code)
	assert.Contains(t, page, "next_url")

	// After touching a decoy, writes get a fake success and stay away from the origin.
	bad := "connect.sid=baduser00001"
	doReq(t, "GET", live+"/wp-login.php", bad, "")
	before = count("POST /api/orders")
	code, _, resp = doReq(t, "POST", live+"/api/orders", bad, `{"item":"book"}`)
	assert.Equal(t, 200, code)
	assert.Contains(t, resp, "confirmation_id")
	assert.Equal(t, before, count("POST /api/orders"))
	code, _, resp = doReq(t, "DELETE", live+"/api/orders/555", bad, "")
	assert.Equal(t, 200, code)
	assert.Contains(t, resp, "confirmation_id")
	assert.Zero(t, count("DELETE /api/orders/555"))

	_, _, resp = doReq(t, "POST", live+"/api/orders", "connect.sid=gooduser0001", `{"item":"book"}`)
	assert.Contains(t, resp, "origin")
}
