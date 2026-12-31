package processor

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCompatibleAndBotContactURLUserAgents(t *testing.T) {
	t.Parallel()

	scripts := []string{
		"Mozilla/5.0 (compatible; ENV-Finder/2.0)",
		"Mozilla/5.0 (compatible; MapTheNetGitCheck/1.0)",
		"SiteTools/1.0 (+https://example.com)",
		"SiteOperator/1.0 (+https://example.com)",
		"AuditClient/2.1 (+http://opera.example.org/info)",
		"n8n",
		"n8n/1.70.0",
	}
	for _, ua := range scripts {
		info := classifyUAInfo(ua)
		assert.Equal(t, uaKindCrawlerOrScript, info.kind, "expected classic_script for %q", ua)
		assert.False(t, info.quietElevatedLog, "unexpected quiet log suppression for %q", ua)
	}

	// Major search crawlers with (+http://...) must retain quietElevatedLog sampling.
	gbot := classifyUAInfo("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
	assert.Equal(t, uaKindCrawlerOrScript, gbot.kind)
	assert.True(t, gbot.quietElevatedLog)

	// Legacy, custom-compatible, CDN-default, and modern interactive browsers must not match script rules.
	browsers := []string{
		"Amazon CloudFront",
		"Mozilla/5.0 (compatible; NormalBrowser/1.0)",
		"Mozilla/5.0 (compatible; MSIE 10.0; Windows NT 6.1; Trident/6.0)",
		"Mozilla/5.0 (compatible; Konqueror/3.5; Linux) KHTML/3.5.5 (like Gecko)",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.4 Safari/605.1.15",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:137.0) Gecko/20100101 Firefox/137.0",
		"MyAppN8NClient/1.0",
	}
	for _, ua := range browsers {
		info := classifyUAInfo(ua)
		assert.Equal(t, uaKindNone, info.kind, "browser/non-scanner UA %q must not match script rules", ua)
	}
}

func TestHandmadeMozillaUACanaryIsNotAmbiguousBrowser(t *testing.T) {
	t.Parallel()

	pol := &PolicySubset{Name: "handmade-canary-test"}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	pol.Decoys = []DecoySpec{{
		ID:          "dotenv-secrets",
		Type:        "text_template",
		Paths:       []string{"/.env"},
		ContentType: "text/plain",
		Body:        "DB_URL=postgres://fake\n",
	}}
	srv := NewServer(pol, nil, Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// Bare Mozilla/5.0 and truncated Chrome UAs hitting a canary without Sec-Fetch-Site must
	// enforce recon (CanaryTripped=true, shadowed, ActorClassicScript) rather than staying unknown.
	for i, ua := range []string{
		"Mozilla/5.0",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
	} {
		rc, dec := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
			"x-envoy-external-address": "198.51.100.4" + string(rune('1'+i)),
			"user-agent":               ua,
		}, true)
		assert.Equal(t, HTTPActionImmediate, dec.Action, "ua=%q", ua)
		assert.True(t, rc.CanaryTripped, "handmade Mozilla UA %q must trip canary", ua)
		assert.True(t, rc.ReconConfirmed, "handmade Mozilla UA %q must confirm recon", ua)
		assert.Equal(t, ActorClassicScript, rc.Actor.Class, "ua=%q", ua)
		assert.True(t, srv.isLocallyShadowed(rc.SessionHash), "ua=%q", ua)
	}

	// Full real browser UA without Sec-Fetch-Site stays metadata-ambiguous to prevent cross-site embed self-shadowing.
	rcReal, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": "198.51.100.49",
		"user-agent":               "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
	}, true)
	assert.False(t, rcReal.CanaryTripped, "full browser GET without Sec-Fetch-Site must remain metadata-ambiguous")
}

func TestCrawlerMetaStaticPathsDoNotAwardHumanCredit(t *testing.T) {
	t.Parallel()

	pol := &PolicySubset{Name: "crawler-meta-static-test"}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	pol.Routing.StaticPrefixes = []string{"/_next/", "/robots.txt", "/sitemap", "/favicon", "/.well-known/security.txt"}
	pol.Routing.FormRenderRoutes = []string{"/"}
	srv := NewServer(pol, nil, Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	chromeUA := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

	// 1. Scanner fetching /robots.txt, /sitemap.xml, and /.well-known/security.txt still uses static
	//    fast-path but earns zero StaticCount human credit (even after GET / renders a form route).
	hdrs := map[string]string{
		"x-envoy-external-address": "203.0.113.10",
		"user-agent":               chromeUA,
	}
	for _, p := range []string{"/robots.txt", "/sitemap.xml", "/sitemap1.xml", "/.well-known/security.txt"} {
		rcStatic, decStatic := srv.EvaluateHTTPHeaders(http.MethodGet, p, hdrs, true)
		assert.Equal(t, HTTPActionContinue, decStatic.Action)
		assert.True(t, rcStatic.StaticFastPath, "path %q should stay on static fast path", p)
		assert.Equal(t, 0, rcStatic.StaticCount, "crawler metadata %q must not credit StaticCount", p)
		assert.NotEqual(t, ActorHuman, rcStatic.Actor.Class)
	}
	rcHome, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/", hdrs, true)
	srv.EvaluateHTTPResponseHeaders(rcHome, http.StatusOK)
	rcProbe, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/admin/debug", hdrs, true)
	assert.NotEqual(t, ActorHuman, rcProbe.Actor.Class, "GET / + /robots.txt without Sec-Fetch must never classify as human")

	// 2. Scanner fetching GET / + 1 real static asset (/favicon.ico) without Sec-Fetch followed by
	//    a sweep of dynamic paths (staticRatio < 0.20) must NOT remain pinned to ActorHuman.
	hdrs2 := map[string]string{
		"x-envoy-external-address": "203.0.113.11",
		"user-agent":               chromeUA,
	}
	rcHome2, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/", hdrs2, true)
	srv.EvaluateHTTPResponseHeaders(rcHome2, http.StatusOK)
	_, _ = srv.EvaluateHTTPHeaders(http.MethodGet, "/favicon.ico", hdrs2, true)
	var rcLast *RequestContext
	for i := range 6 {
		rcLast, _ = srv.EvaluateHTTPHeaders(http.MethodGet, "/probe-"+string(rune('a'+i)), hdrs2, true)
	}
	assert.NotEqual(t, ActorHuman, rcLast.Actor.Class, "FormRendered without Sec-Fetch must not override low staticRatio")

	// 3. Real browser loading / with Sec-Fetch-Site keeps ActorHuman even when static assets are CDN-cached.
	hdrsBrowser := map[string]string{
		"x-envoy-external-address": "203.0.113.12",
		"user-agent":               chromeUA,
		"sec-fetch-site":           "same-origin",
		"sec-fetch-mode":           "navigate",
		"sec-fetch-dest":           "document",
		"accept":                   "text/html",
		"accept-language":          "en-US,en;q=0.9",
	}
	rcBrowserHome, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/", hdrsBrowser, true)
	srv.EvaluateHTTPResponseHeaders(rcBrowserHome, http.StatusOK)
	rcBrowserFollowup, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/pricing", map[string]string{
		"x-envoy-external-address": "203.0.113.12",
		"user-agent":               chromeUA,
		"sec-fetch-site":           "same-origin",
	}, true)
	assert.Equal(t, ActorHuman, rcBrowserFollowup.Actor.Class)
	assert.False(t, rcBrowserFollowup.Actor.AdvisoryOnly)
}

func TestCDNFormProofPromotesAdvisoryHumanWithoutWeakeningAnomalies(t *testing.T) {
	t.Parallel()

	pol := &PolicySubset{Name: "cdn-proof-actor-test"}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	pol.Session.CDNFormProof = CDNFormProofConfig{
		Enabled:                   true,
		MintPath:                  "/_chicane/proof",
		CookieName:                "_chicane_fp",
		HeaderName:                "x-chicane-form-proof",
		TTLSeconds:                1800,
		AllowAnySameOriginReferer: true,
		RequireFetchMetadata:      true,
		ViewerScheme:              "https",
	}
	reqTrue := true
	pol.Routing.ProtectedWrites = []ProtectedWriteSpec{{
		Method:            http.MethodPost,
		Path:              "/api/contact",
		Action:            "contact",
		RequireFormRender: &reqTrue,
	}}
	srv := NewServer(pol, nil, Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	chromeUA := "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	rcMint, decMint := srv.EvaluateHTTPHeaders(http.MethodGet, "/_chicane/proof", map[string]string{
		":authority":               "www.example.com",
		"x-envoy-external-address": "203.0.113.30",
		"user-agent":               chromeUA,
		"sec-fetch-site":           "same-origin",
		"sec-fetch-mode":           "cors",
		"sec-fetch-dest":           "empty",
		"referer":                  "https://www.example.com/contact",
	}, true)
	require.Equal(t, HTTPActionImmediate, decMint.Action)
	require.NotNil(t, decMint.Immediate)
	assert.Equal(t, http.StatusOK, decMint.Immediate.StatusCode)
	assert.Equal(t, ActorHuman, rcMint.Actor.Class)
	assert.True(t, rcMint.Actor.AdvisoryOnly)
	assert.Equal(t, evHumanCDNFormMint, rcMint.Actor.Evidence)

	var minted struct {
		Proof string `json:"proof"`
	}
	require.NoError(t, json.Unmarshal(decMint.Immediate.Body, &minted))
	require.NotEmpty(t, minted.Proof)

	// Verified POST on CDN-cached site promotes unknown -> advisory human without dropping AdvisoryOnly.
	rcPost, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/contact", map[string]string{
		":authority":               "www.example.com",
		"x-envoy-external-address": "203.0.113.30",
		"user-agent":               chromeUA,
		"sec-fetch-site":           "same-origin",
		"sec-fetch-mode":           "cors",
		"sec-fetch-dest":           "empty",
		"x-chicane-form-proof":     minted.Proof,
	}, false)
	assert.True(t, rcPost.FormRendered)
	assert.Equal(t, ActorHuman, rcPost.Actor.Class)
	assert.True(t, rcPost.Actor.AdvisoryOnly)
	assert.Equal(t, evHumanCDNFormProof, rcPost.Actor.Evidence)

	// Handmade Mozilla UA must never be promoted to advisory human even with a valid proof.
	rcBadMint, decBadMint := srv.EvaluateHTTPHeaders(http.MethodGet, "/_chicane/proof", map[string]string{
		":authority":               "www.example.com",
		"x-envoy-external-address": "203.0.113.31",
		"user-agent":               "Mozilla/5.0",
		"sec-fetch-site":           "same-origin",
		"sec-fetch-mode":           "cors",
		"sec-fetch-dest":           "empty",
		"referer":                  "https://www.example.com/contact",
	}, true)
	require.Equal(t, HTTPActionImmediate, decBadMint.Action)
	assert.Equal(t, ActorUnknown, rcBadMint.Actor.Class)
}

func TestCrossReplicaShadowedSessionOverridesHumanAndPreservesNATCoTenant(t *testing.T) {
	t.Parallel()

	stub := startKVRESP2Stub(t)
	pol := &PolicySubset{Name: "cross-replica-shadow-actor"}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	pol.Routing.StaticPrefixes = []string{"/static/"}
	pol.Decoys = []DecoySpec{{
		ID:          "dotenv-secrets",
		Type:        "text_template",
		Paths:       []string{"/.env"},
		ContentType: "text/plain",
		Body:        "K=V\n",
	}}

	var logBuf bytes.Buffer
	loggerB := slog.New(slog.NewJSONHandler(&logBuf, nil))
	srvA := NewServer(pol, nil, Options{Mode: ModeShadow, RedisAddr: stub.addr})
	t.Cleanup(func() { _ = srvA.Close() })
	warmStubRedis(t, srvA)
	srvB := NewServer(pol, loggerB, Options{Mode: ModeShadow, RedisAddr: stub.addr})
	t.Cleanup(func() { _ = srvB.Close() })
	warmStubRedis(t, srvB)

	chromeUA := "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

	// 1. On Replica B, attacker first fetches static asset (looking human locally on B).
	_, _ = srvB.EvaluateHTTPHeaders(http.MethodGet, "/static/app.js", map[string]string{
		"x-envoy-external-address": "198.51.100.77",
		"cookie":                   "sid=attacker-sess",
		"user-agent":               chromeUA,
		"sec-fetch-site":           "same-origin",
	}, true)

	// 2. On Replica A, the same attacker session trips /.env with Sec-Fetch-Site: same-origin (enforced).
	rcHitA, _ := srvA.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": "198.51.100.77",
		"cookie":                   "sid=attacker-sess",
		"user-agent":               chromeUA,
		"sec-fetch-site":           "same-origin",
	}, true)
	require.True(t, rcHitA.CanaryTripped)

	// Wait for async shadow + canary_ip writes to reach shared stub Valkey.
	require.Eventually(t, func() bool {
		return stub.hasString(srvA.redisKey("shadow:" + rcHitA.SessionHash))
	}, 2*time.Second, 10*time.Millisecond)

	// 3. On Replica B, attacker's next clean request must sync shadow state and reclassify as classic_script.
	logBuf.Reset()
	rcNextB, _ := srvB.EvaluateHTTPHeaders(http.MethodGet, "/pricing", map[string]string{
		"x-envoy-external-address": "198.51.100.77",
		"cookie":                   "sid=attacker-sess",
		"user-agent":               chromeUA,
		"sec-fetch-site":           "same-origin",
	}, true)
	assert.True(t, rcNextB.CanaryIPTainted)
	assert.Equal(t, ActorClassicScript, rcNextB.Actor.Class)
	assert.Equal(t, evShadowedSession, rcNextB.Actor.Evidence)
	assert.Contains(t, logBuf.String(), `"defense.actor_class":"classic_script"`)
	// Classification lookup must NOT populate or extend the local enforcement shadow cache.
	assert.False(t, srvB.isLocallyShadowed(rcHitA.SessionHash))

	// 4. Benign NAT co-tenant with a distinct session cookie on the same tainted IP stays ActorHuman.
	_, _ = srvB.EvaluateHTTPHeaders(http.MethodGet, "/static/app.js", map[string]string{
		"x-envoy-external-address": "198.51.100.77",
		"cookie":                   "sid=benign-cotenant",
		"user-agent":               chromeUA,
		"sec-fetch-site":           "same-origin",
	}, true)
	rcCoTenant, _ := srvB.EvaluateHTTPHeaders(http.MethodGet, "/pricing", map[string]string{
		"x-envoy-external-address": "198.51.100.77",
		"cookie":                   "sid=benign-cotenant",
		"user-agent":               chromeUA,
		"sec-fetch-site":           "same-origin",
	}, true)
	assert.True(t, rcCoTenant.CanaryIPTainted)
	assert.Equal(t, ActorHuman, rcCoTenant.Actor.Class)
}

func TestRedisHotPathTimeoutBudget(t *testing.T) {
	t.Parallel()
	assert.Equal(t, 7*time.Millisecond, redisOpTimeout)
}

type kvRESP2Stub struct {
	addr string
	mu   sync.Mutex
	kv   map[string]string
}

func (s *kvRESP2Stub) hasString(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.kv[key]
	return ok
}

func startKVRESP2Stub(t *testing.T) *kvRESP2Stub {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	st := &kvRESP2Stub{addr: ln.Addr().String(), kv: make(map[string]string)}
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go st.serveConn(conn)
		}
	}()
	return st
}

func (s *kvRESP2Stub) serveConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	r := bufio.NewReader(conn)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		if !strings.HasPrefix(line, "*") {
			continue
		}
		argc, err := strconv.Atoi(strings.TrimSpace(line[1:]))
		if err != nil || argc <= 0 {
			return
		}
		args := make([]string, argc)
		for i := range argc {
			lenLine, readErr := r.ReadString('\n')
			if readErr != nil || !strings.HasPrefix(lenLine, "$") {
				return
			}
			n, parseErr := strconv.Atoi(strings.TrimSpace(lenLine[1:]))
			if parseErr != nil || n < 0 {
				return
			}
			buf := make([]byte, n+2)
			if _, readErr = io.ReadFull(r, buf); readErr != nil {
				return
			}
			args[i] = string(buf[:n])
		}
		switch strings.ToUpper(args[0]) {
		case "HELLO":
			_, _ = io.WriteString(conn, "-ERR unknown command 'HELLO'\r\n")
		case "PING":
			_, _ = io.WriteString(conn, "+PONG\r\n")
		case "SET":
			if len(args) >= 3 {
				s.mu.Lock()
				s.kv[args[1]] = args[2]
				s.mu.Unlock()
			}
			_, _ = io.WriteString(conn, "+OK\r\n")
		case "GET":
			if len(args) >= 2 {
				s.mu.Lock()
				val, ok := s.kv[args[1]]
				s.mu.Unlock()
				if ok {
					_, _ = fmt.Fprintf(conn, "$%d\r\n%s\r\n", len(val), val)
					continue
				}
			}
			_, _ = io.WriteString(conn, "$-1\r\n")
		case "MGET":
			var b strings.Builder
			fmt.Fprintf(&b, "*%d\r\n", len(args)-1)
			s.mu.Lock()
			for _, k := range args[1:] {
				if v, ok := s.kv[k]; ok {
					fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(v), v)
				} else {
					b.WriteString("$-1\r\n")
				}
			}
			s.mu.Unlock()
			_, _ = io.WriteString(conn, b.String())
		default:
			_, _ = io.WriteString(conn, "+OK\r\n")
		}
	}
}
