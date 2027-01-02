package guardapp

import (
	"bytes"
	"errors"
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
	"syscall"
	"testing"
	"time"

	"github.com/manifold-security/chicane/config"
	"github.com/manifold-security/chicane/guardapp/policylearn"
	"github.com/manifold-security/chicane/processor"
	"github.com/manifold-security/chicane/proxy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var discardLogger = slog.New(slog.DiscardHandler)

func testLearnRun(t *testing.T, out string) *learnRun {
	t.Helper()
	cfg := &config.Config{Mode: "observe", ProxyListenAddr: "127.0.0.1:8080", AdminAddr: "127.0.0.1:9090"}
	var opts Options
	lc, err := newLearnConfig(out, cfg, &opts)
	require.NoError(t, err)
	up, _ := url.Parse("http://127.0.0.1:3000")
	s, err := newLearnRun(lc, cfg, up, "chicane", true, "", discardLogger)
	require.NoError(t, err)
	return s
}

func learnHit(s *learnRun, method, path string) {
	s.learner.Observe(policylearn.Observation{Method: method, Path: path, Status: 200, Host: "shop.example.com", RespType: "application/json"})
	s.seen.Add(1)
}

func TestLearnConfigValidation(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "taken.yaml")
	require.NoError(t, os.WriteFile(existing, []byte("x"), 0o600))
	fresh := filepath.Join(dir, "new.yaml")

	lc, err := newLearnConfig("", &config.Config{Mode: "shadow"}, &Options{})
	require.NoError(t, err)
	assert.Nil(t, lc)

	for _, tc := range []struct {
		out  string
		cfg  config.Config
		opts Options
		want string
	}{
		{out: fresh, cfg: config.Config{Mode: "shadow"}, want: "only works in observe mode"},
		{out: fresh, cfg: config.Config{Mode: "observe", ExtraPolicyPaths: []string{"b.yaml"}}, want: "single policy"},
		{out: fresh, cfg: config.Config{Mode: "observe", PolicyPath: "mine.yaml"}, want: "your own policy file"},
		{out: fresh, cfg: config.Config{Mode: "observe"}, opts: Options{DefaultLocalPolicyPath: existing}, want: "default policy file"},
		{out: existing, cfg: config.Config{Mode: "observe"}, want: "already exists"},
		{out: filepath.Join(dir, "a.txt"), cfg: config.Config{Mode: "observe"}, want: ".yaml"},
		{out: filepath.Join(dir, "no", "a.yaml"), cfg: config.Config{Mode: "observe"}, want: "does not exist"},
	} {
		_, err := newLearnConfig(tc.out, &tc.cfg, &tc.opts)
		require.ErrorContains(t, err, tc.want)
	}
}

func TestLearnFlagRejectedByCLI(t *testing.T) {
	t.Setenv("POLICY_PATH", "")
	t.Setenv("EXTRA_POLICY_PATHS", "")
	err := Run([]string{"proxy", "--upstream", "http://127.0.0.1:1", "--learn", "a.yaml", "--mode", "shadow"}, io.Discard, Options{})
	require.ErrorContains(t, err, "--learn only works in observe mode")
	err = Run([]string{"proxy", "--upstream", "http://127.0.0.1:1", "--learn", "a.yaml", "--mode", "observe", "--policy", "x.yaml"}, io.Discard, Options{})
	require.ErrorContains(t, err, "your own policy file")
}

func TestLearnUsesStarterOverBundledDefault(t *testing.T) {
	out := filepath.Join(t.TempDir(), "p.yaml")
	t.Chdir("..")
	t.Setenv("EXTPROC_HASH_SALT", "")
	cfg := &config.Config{Mode: "observe"}
	var opts Options
	_, err := newLearnConfig(out, cfg, &opts)
	require.NoError(t, err)
	starter, err := processor.ParsePolicyBytes([]byte(embeddedStarterProxyPolicyYAML))
	require.NoError(t, err)
	router, _, err := initRouterWithOptions(cfg, discardLogger, opts, processor.SecretOptions{}, []*processor.PolicySubset{starter})
	require.NoError(t, err)
	defer func() { _ = router.Close() }()
	assert.Equal(t, []string{"chicane-starter-proxy"}, router.PolicyNames())
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(b)
}

func TestLearnKeepsFileCurrent(t *testing.T) {
	out := filepath.Join(t.TempDir(), "policy.yaml")
	s := testLearnRun(t, out)

	var idle bytes.Buffer
	require.NoError(t, s.finish(&idle))
	assert.Contains(t, idle.String(), "No traffic arrived")
	assert.NoFileExists(t, out)

	stop := s.start(5 * time.Millisecond)
	defer stop()
	learnHit(s, "POST", "/api/orders")
	has := func(want string) func() bool {
		return func() bool {
			b, _ := os.ReadFile(out)
			return strings.Contains(string(b), want)
		}
	}
	require.Eventually(t, has("/api/orders"), 5*time.Second, 5*time.Millisecond)
	learnHit(s, "POST", "/api/refunds")
	require.Eventually(t, has("/api/refunds"), 5*time.Second, 5*time.Millisecond)

	fi, err := os.Stat(out)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	_, err = processor.LoadPolicy(out)
	require.NoError(t, err)
}

func TestLearnWritesOnlyItsOwnFile(t *testing.T) {
	out := filepath.Join(t.TempDir(), "policy.yaml")
	s := testLearnRun(t, out)
	require.NoError(t, os.WriteFile(out, []byte("theirs"), 0o600))
	learnHit(s, "POST", "/api/orders")
	require.ErrorIs(t, s.sync(), errLearnEdited)
	assert.Equal(t, "theirs", readFile(t, out))
	require.NoError(t, os.Remove(out))

	s = testLearnRun(t, out)
	learnHit(s, "POST", "/api/orders")
	require.NoError(t, s.sync())
	require.NoError(t, os.WriteFile(out, []byte("edited"), 0o600))
	learnHit(s, "POST", "/api/refunds")
	require.ErrorIs(t, s.sync(), errLearnEdited)
	var summary bytes.Buffer
	require.NoError(t, s.finish(&summary))
	assert.Contains(t, summary.String(), "stopped updating it")
	assert.NotContains(t, summary.String(), "/api/refunds")
	assert.Contains(t, summary.String(), "--mode shadow")
	assert.Equal(t, "edited", readFile(t, out))
	require.NoError(t, os.Remove(out))

	s = testLearnRun(t, out)
	learnHit(s, "POST", "/api/orders")
	require.NoError(t, s.sync())
	require.NoError(t, os.Remove(out))
	learnHit(s, "POST", "/api/refunds")
	require.ErrorIs(t, s.sync(), errLearnEdited)
	assert.NoFileExists(t, out)
}

func TestLearnOmitsCommandForMissingDraft(t *testing.T) {
	for name, replace := range map[string]func(string) error{
		"deleted": func(string) error { return nil },
		"pipe":    func(p string) error { return syscall.Mkfifo(p, 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "policy.yaml")
			s := testLearnRun(t, out)
			learnHit(s, "POST", "/api/orders")
			require.NoError(t, s.sync())
			require.NoError(t, os.Remove(out))
			require.NoError(t, replace(out))
			var summary bytes.Buffer
			require.NoError(t, s.finish(&summary))
			assert.Contains(t, summary.String(), "stopped updating it")
			assert.NotContains(t, summary.String(), "--mode shadow")
		})
	}
}

func TestLearnWithdrawsOutdatedDraft(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "policy.yaml")
	s := testLearnRun(t, out)
	build := s.build
	learnHit(s, "POST", "/api/orders")
	require.NoError(t, s.sync())

	calls := 0
	s.build = func() ([]byte, policylearn.Snapshot, error) {
		if calls++; calls == 1 {
			return nil, policylearn.Snapshot{}, policylearn.ErrStale
		}
		return build()
	}
	learnHit(s, "POST", "/api/refunds")
	require.NoError(t, s.sync())
	assert.Contains(t, readFile(t, out), "/api/refunds")

	s.build = func() ([]byte, policylearn.Snapshot, error) {
		return nil, policylearn.Snapshot{}, policylearn.ErrEmpty
	}
	learnHit(s, "POST", "/api/more")
	var summary bytes.Buffer
	require.ErrorIs(t, s.finish(&summary), policylearn.ErrEmpty)
	assert.NotContains(t, summary.String(), "--mode shadow")
	left, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, left)

	s.build = build
	require.NoError(t, s.sync())
	assert.Contains(t, readFile(t, out), "/api/more")
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestLearnFinishReportsProblems(t *testing.T) {
	t.Setenv("EXTPROC_HASH_SALT", "too-short")
	t.Setenv("EXTPROC_HASH_SALT_FILE", "")
	s := testLearnRun(t, filepath.Join(t.TempDir(), "policy.yaml"))
	require.ErrorContains(t, s.finish(failWriter{}), "closed")
	learnHit(s, "POST", "/api/orders")
	var summary bytes.Buffer
	require.NoError(t, s.finish(&summary))
	assert.Contains(t, summary.String(), "at least 32 characters")
	assert.NotContains(t, summary.String(), "too-short")
	require.ErrorContains(t, s.finish(failWriter{}), "closed")

	t.Setenv("EXTPROC_HASH_SALT", "")
	summary.Reset()
	require.NoError(t, s.finish(&summary))
	assert.NotContains(t, summary.String(), "refuse to start")
}

func TestLearnRestartCommand(t *testing.T) {
	t.Setenv("EXTPROC_HASH_SALT", "")
	t.Setenv("EXTPROC_HASH_SALT_FILE", "")
	up, _ := url.Parse("http://user:hunter2@10.0.0.5:3000")
	cmd := learnRestartCommand(&learnConfig{out: "my dir/p.yaml"}, &config.Config{ProxyListenAddr: ":8080", AdminAddr: "127.0.0.1:9090", ProxyTrustedProxy: true}, up, "chicane", false, "")
	assert.Equal(t, "export EXTPROC_HASH_SALT=\"$(openssl rand -hex 32)\"\n"+`PROXY_TRUSTED_PROXY=true chicane proxy --upstream http://10.0.0.5:3000 --listen :8080 --admin 127.0.0.1:9090 --policy 'my dir/p.yaml' --mode shadow`, cmd)

	for _, name := range []string{"EXTPROC_HASH_SALT", "EXTPROC_HASH_SALT_FILE"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "configured-value")
			kept := learnRestartCommand(&learnConfig{}, &config.Config{}, up, "chicane", false, "")
			assert.True(t, strings.HasPrefix(kept, "chicane proxy "), kept)
			assert.NotContains(t, kept, "configured-value")
		})
	}
}

func startLearnProxy(t *testing.T, pol *processor.PolicySubset, mode processor.Mode, upstream string, opts proxy.Options) string {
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

func TestLearnEndToEnd(t *testing.T) {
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
	s := testLearnRun(t, out)
	starter, err := processor.ParsePolicyBytes([]byte(embeddedStarterProxyPolicyYAML))
	require.NoError(t, err)
	learn := startLearnProxy(t, starter, processor.ModeObserve, origin.URL, proxy.Options{ObserveResponse: s.observe})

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

	require.NoError(t, s.sync())
	raw, err := os.ReadFile(out)
	require.NoError(t, err)
	var summary bytes.Buffer
	require.NoError(t, s.finish(&summary))
	for _, secret := range []string{"s3cr3tvalue", "querysecret", "bodysecret"} {
		assert.NotContains(t, summary.String()+string(raw), secret)
	}
	assert.Contains(t, summary.String(), "from 19 requests")
	assert.Contains(t, summary.String(), "Host:     127.0.0.1")
	assert.Contains(t, summary.String(), "Session:  connect.sid")
	assert.Contains(t, summary.String(), "POST /api/orders (requests: 3)")
	assert.Contains(t, summary.String(), "POST /login: Looks like a sign-in")
	assert.Contains(t, summary.String(), "--policy "+out+" --mode shadow")

	var buf bytes.Buffer
	require.NoError(t, Run([]string{"validate-policy", out}, &buf, Options{}))
	assert.Contains(t, buf.String(), "2 protected writes")

	pol, err := processor.LoadPolicy(out)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "id: git-config-canary")
	live := startLearnProxy(t, pol, processor.ModeShadow, origin.URL, proxy.Options{})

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
		assert.NotContains(t, page, "corp.internal", d.ID)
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
