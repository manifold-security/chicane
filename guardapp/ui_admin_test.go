package guardapp

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/manifold-security/chicane/config"
	"github.com/manifold-security/chicane/processor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAdminUIAndActivityEndpoints(t *testing.T) {
	pol := &processor.PolicySubset{
		Name:  "ui-test-policy",
		Hosts: []string{"127.0.0.1"},
		Decoys: []processor.DecoySpec{
			{
				ID:          "dotenv-canary",
				Type:        "text_template",
				Paths:       []string{"/.env"},
				ContentType: "text/plain; charset=utf-8",
				Body:        "API_KEY=ui_{{canary_token}}\n",
			},
		},
	}
	pol.Session.CookieName = "session_id"
	pol.Session.HashSalt = "ui-test-policy-salt-0123456789abcdef"
	require.NoError(t, pol.Validate())

	router, err := processor.NewRouter([]*processor.PolicySubset{pol}, slog.New(slog.DiscardHandler), processor.Options{Mode: processor.ModeShadow})
	require.NoError(t, err)
	defer func() { _ = router.Close() }()

	_, _, dec := router.EvaluateHTTPHeaders("127.0.0.1", http.MethodGet, "/.env", map[string]string{
		"host":       "127.0.0.1",
		"cookie":     "session_id=agent-ui-1",
		"user-agent": "python-httpx/0.28",
	}, true)
	require.Equal(t, processor.HTTPActionImmediate, dec.Action)

	t.Run("default fails closed without EXTPROC_ADMIN_TOKEN while serving static UI shell", func(t *testing.T) {
		t.Setenv("EXTPROC_ADMIN_TOKEN", "")
		t.Setenv("EXTPROC_ADMIN_TOKEN_FILE", "")
		var ready atomic.Bool
		ready.Store(true)
		cfg := &config.Config{AdminAddr: "127.0.0.1:0"}
		adminLis, adminSrv, _, _, err := newAdminAndHealthServers(cfg, router, &ready, slog.New(slog.DiscardHandler))
		require.NoError(t, err)
		defer func() { _ = adminSrv.Close() }()
		go func() { _ = adminSrv.Serve(adminLis) }()

		baseURL := "http://" + adminLis.Addr().String()

		respUI, err := http.Get(baseURL + "/ui")
		require.NoError(t, err)
		bodyUI, err := io.ReadAll(respUI.Body)
		_ = respUI.Body.Close()
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, respUI.StatusCode)
		assert.Contains(t, respUI.Header.Get("Content-Type"), "text/html")
		assert.Equal(t, "DENY", respUI.Header.Get("X-Frame-Options"))
		assert.NotEmpty(t, respUI.Header.Get("Content-Security-Policy"))
		assert.Contains(t, string(bodyUI), "Chicane Live Defense Topology")

		respAct, err := http.Get(baseURL + "/_extproc/activity")
		require.NoError(t, err)
		_ = respAct.Body.Close()
		assert.Equal(t, http.StatusForbidden, respAct.StatusCode)
	})

	t.Run("explicit loopback opt-in serves activity without token on loopback", func(t *testing.T) {
		t.Setenv("EXTPROC_ADMIN_TOKEN", "")
		t.Setenv("EXTPROC_ADMIN_TOKEN_FILE", "")
		var ready atomic.Bool
		ready.Store(true)
		cfg := &config.Config{AdminAddr: "127.0.0.1:0"}
		adminLis, adminSrv, _, _, err := newAdminAndHealthServersWithOptions(cfg, router, &ready, slog.New(slog.DiscardHandler), adminServerOptions{
			AllowUnauthLoopbackActivity: true,
		})
		require.NoError(t, err)
		defer func() { _ = adminSrv.Close() }()
		go func() { _ = adminSrv.Serve(adminLis) }()

		baseURL := "http://" + adminLis.Addr().String()
		respAct, err := http.Get(baseURL + "/_extproc/activity")
		require.NoError(t, err)
		var snap processor.LiveActivitySnapshot
		err = json.NewDecoder(respAct.Body).Decode(&snap)
		_ = respAct.Body.Close()
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, respAct.StatusCode)
		assert.Equal(t, "shadow", snap.Mode)
		assert.GreaterOrEqual(t, snap.Summary.DecoyHits, int64(1))
		assert.GreaterOrEqual(t, snap.Summary.ContainedLocal, int64(1))
		assert.NotEmpty(t, snap.Events)

		// DNS rebinding via non-loopback Host header must fail closed.
		reqRebind, err := http.NewRequest(http.MethodGet, baseURL+"/_extproc/activity", nil)
		require.NoError(t, err)
		reqRebind.Host = "evil.example:9090"
		respRebind, err := http.DefaultClient.Do(reqRebind)
		require.NoError(t, err)
		_ = respRebind.Body.Close()
		assert.Equal(t, http.StatusForbidden, respRebind.StatusCode)

		// Cross-site browser fetch metadata must fail closed.
		reqCrossSite, err := http.NewRequest(http.MethodGet, baseURL+"/_extproc/activity", nil)
		require.NoError(t, err)
		reqCrossSite.Header.Set("Sec-Fetch-Site", "cross-site")
		respCrossSite, err := http.DefaultClient.Do(reqCrossSite)
		require.NoError(t, err)
		_ = respCrossSite.Body.Close()
		assert.Equal(t, http.StatusForbidden, respCrossSite.StatusCode)

		// Cross-origin Origin header must fail closed.
		reqCrossOrigin, err := http.NewRequest(http.MethodGet, baseURL+"/_extproc/activity", nil)
		require.NoError(t, err)
		reqCrossOrigin.Header.Set("Origin", "https://evil.example")
		respCrossOrigin, err := http.DefaultClient.Do(reqCrossOrigin)
		require.NoError(t, err)
		_ = respCrossOrigin.Body.Close()
		assert.Equal(t, http.StatusForbidden, respCrossOrigin.StatusCode)

		// Same-origin loopback request succeeds.
		reqSameOrigin, err := http.NewRequest(http.MethodGet, baseURL+"/_extproc/activity", nil)
		require.NoError(t, err)
		reqSameOrigin.Header.Set("Sec-Fetch-Site", "same-origin")
		reqSameOrigin.Header.Set("Origin", baseURL)
		respSameOrigin, err := http.DefaultClient.Do(reqSameOrigin)
		require.NoError(t, err)
		_ = respSameOrigin.Body.Close()
		assert.Equal(t, http.StatusOK, respSameOrigin.StatusCode)
	})

	t.Run("configured EXTPROC_ADMIN_TOKEN protects activity endpoint even with loopback opt-in", func(t *testing.T) {
		t.Setenv("EXTPROC_ADMIN_TOKEN", "test-admin-secret-token-123456")
		t.Setenv("EXTPROC_ADMIN_TOKEN_FILE", "")
		var ready atomic.Bool
		ready.Store(true)
		cfg := &config.Config{AdminAddr: "127.0.0.1:0"}
		adminLis, adminSrv, _, _, err := newAdminAndHealthServersWithOptions(cfg, router, &ready, slog.New(slog.DiscardHandler), adminServerOptions{
			AllowUnauthLoopbackActivity: true,
		})
		require.NoError(t, err)
		defer func() { _ = adminSrv.Close() }()
		go func() { _ = adminSrv.Serve(adminLis) }()

		baseURL := "http://" + adminLis.Addr().String()

		respUnauth, err := http.Get(baseURL + "/_extproc/activity")
		require.NoError(t, err)
		_ = respUnauth.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, respUnauth.StatusCode)

		reqAuth, err := http.NewRequest(http.MethodGet, baseURL+"/_extproc/activity", nil)
		require.NoError(t, err)
		reqAuth.Header.Set("Authorization", "Bearer test-admin-secret-token-123456")
		respAuth, err := http.DefaultClient.Do(reqAuth)
		require.NoError(t, err)
		_ = respAuth.Body.Close()
		assert.Equal(t, http.StatusOK, respAuth.StatusCode)
	})
}
