package guardapp

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/manifold-security/chicane/config"
	"github.com/manifold-security/chicane/processor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	overrideToken = "test-override-token"
	watchOnlyPath = "/_extproc/watch-only"
	allowPath     = "/_extproc/allowed/1443a96af52d"
)

func overrideAdmin(t *testing.T, mode, token string, opts adminServerOptions) http.Handler {
	t.Helper()
	t.Setenv("EXTPROC_ADMIN_TOKEN", token)
	t.Setenv("EXTPROC_HASH_SALT", "test-hash-salt-at-least-32-bytes-long")
	t.Setenv("EXTPROC_CDN_ATTESTATION_SECRET", "test-attestation-secret-1234567890")
	cfg := &config.Config{
		Mode:              mode,
		AdminAddr:         "127.0.0.1:0",
		PolicyPath:        "../policies/local_demo.yaml",
		EvaluatorMode:     "observe",
		EvaluatorProvider: "none",
	}
	router, _, err := InitRouter(cfg, slog.New(slog.DiscardHandler), Options{})
	require.NoError(t, err)
	t.Cleanup(func() { _ = router.Close() })

	var ready atomic.Bool
	ready.Store(true)
	lis, srv, _, _, err := newAdminAndHealthServersWithOptions(cfg, router, &ready, slog.New(slog.DiscardHandler), opts)
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })
	return srv.Handler
}

func callAdmin(h http.Handler, method, path, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.Host = "127.0.0.1:9090"
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestOverridesNeedTheAdminToken(t *testing.T) {
	tests := []struct {
		name, serverToken, sent string
		opts                    adminServerOptions
		want                    int
	}{
		{"no token sent", overrideToken, "", adminServerOptions{}, http.StatusUnauthorized},
		{"wrong token", overrideToken, "nope", adminServerOptions{}, http.StatusUnauthorized},
		{"--ui-no-auth only opens the view", "", "", adminServerOptions{AllowUnauthLoopbackActivity: true}, http.StatusForbidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := overrideAdmin(t, "shadow", tt.serverToken, tt.opts)
			for _, path := range []string{watchOnlyPath, allowPath} {
				for _, method := range []string{http.MethodPut, http.MethodDelete} {
					assert.Equal(t, tt.want, callAdmin(h, method, path, tt.sent).Code, "%s %s", method, path)
				}
			}
		})
	}
}

func TestWatchOnlyEndpoint(t *testing.T) {
	h := overrideAdmin(t, "shadow", overrideToken, adminServerOptions{})
	mode := func() string {
		var snap processor.LiveActivitySnapshot
		rec := callAdmin(h, http.MethodGet, "/_extproc/activity", overrideToken)
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &snap))
		return snap.Mode
	}

	require.Equal(t, "shadow", mode())
	require.Equal(t, http.StatusOK, callAdmin(h, http.MethodPut, watchOnlyPath, overrideToken).Code)
	assert.Equal(t, "observe", mode())
	require.Equal(t, http.StatusOK, callAdmin(h, http.MethodDelete, watchOnlyPath, overrideToken).Code)
	assert.Equal(t, "shadow", mode())
}

func TestAllowEndpoint(t *testing.T) {
	h := overrideAdmin(t, "shadow", overrideToken, adminServerOptions{})

	rec := callAdmin(h, http.MethodPut, allowPath, overrideToken)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), `"allowed_until"`)
	assert.Equal(t, http.StatusOK, callAdmin(h, http.MethodDelete, allowPath, overrideToken).Code)

	for _, path := range []string{"/_extproc/allowed/*", "/_extproc/allowed/anon", allowPath + "?policy=other"} {
		rec := callAdmin(h, http.MethodPut, path, overrideToken)
		assert.Equal(t, http.StatusBadRequest, rec.Code, path)
		assert.Contains(t, rec.Body.String(), `"error"`, path)
	}
}

func TestWatchOnlyEndpointInObserveMode(t *testing.T) {
	h := overrideAdmin(t, "observe", overrideToken, adminServerOptions{})
	assert.Equal(t, http.StatusBadRequest, callAdmin(h, http.MethodPut, watchOnlyPath, overrideToken).Code)
}
