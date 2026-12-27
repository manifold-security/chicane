package guardapp

import (
	"bytes"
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

func TestAdminRouteShieldsLifecycle(t *testing.T) {
	t.Setenv("EXTPROC_ADMIN_TOKEN", "test-shield-secret")
	t.Setenv("EXTPROC_HASH_SALT", "test-hash-salt-at-least-32-bytes-long")
	t.Setenv("EXTPROC_CDN_ATTESTATION_SECRET", "test-attestation-secret-1234567890")

	cfg := &config.Config{
		Mode:              "shadow",
		AdminAddr:         "127.0.0.1:0",
		PolicyPath:        "../policies/local_demo.yaml",
		EvaluatorMode:     "observe",
		EvaluatorProvider: "none",
	}
	router, _, err := InitRouter(cfg, slog.New(slog.DiscardHandler), Options{})
	require.NoError(t, err)
	defer func() { _ = router.Close() }()

	var ready atomic.Bool
	ready.Store(true)
	adminLis, adminSrv, _, _, err := newAdminAndHealthServers(cfg, router, &ready, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	defer func() { _ = adminLis.Close() }()

	// 1. Unauthenticated requests rejected with 401.
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
		rec := httptest.NewRecorder()
		adminSrv.Handler.ServeHTTP(rec, httptest.NewRequest(method, "/_extproc/shields", nil))
		assert.Equal(t, http.StatusUnauthorized, rec.Code, "method=%s", method)
	}

	// 2. Invalid payloads rejected with 400.
	for _, badBody := range []string{
		`{"path_prefix":"/","mode":"shadow_unverified"}`,
		`{"path_prefix":"/api/v1/export","mode":"shadow_unverified","ttl_seconds":0}`,
		`{"path_prefix":"/api/v1/export","mode":"shadow_unverified","unknown":1}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/_extproc/shields", bytes.NewBufferString(badBody))
		req.Header.Set("Authorization", "Bearer test-shield-secret")
		rec := httptest.NewRecorder()
		adminSrv.Handler.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusBadRequest, rec.Code, "body=%s", badBody)
	}

	// 3. Activate a route shield via POST /_extproc/shields.
	createBody := `{"id":"hotfix-export","path_prefix":"/api/v1/export","mode":"block_unverified","ttl_seconds":600,"reason":"zero-day"}`
	reqCreate := httptest.NewRequest(http.MethodPost, "/_extproc/shields", bytes.NewBufferString(createBody))
	reqCreate.Header.Set("Authorization", "Bearer test-shield-secret")
	recCreate := httptest.NewRecorder()
	adminSrv.Handler.ServeHTTP(recCreate, reqCreate)
	require.Equal(t, http.StatusOK, recCreate.Code, recCreate.Body.String())

	var createResp struct {
		Published int                   `json:"published"`
		Shield    processor.RouteShield `json:"shield"`
	}
	require.NoError(t, json.Unmarshal(recCreate.Body.Bytes(), &createResp))
	assert.Equal(t, 1, createResp.Published)
	assert.Equal(t, "hotfix-export", createResp.Shield.ID)
	assert.Equal(t, "/api/v1/export", createResp.Shield.PathPrefix)

	// 4. List active shields via GET /_extproc/shields.
	reqList := httptest.NewRequest(http.MethodGet, "/_extproc/shields", nil)
	reqList.Header.Set("Authorization", "Bearer test-shield-secret")
	recList := httptest.NewRecorder()
	adminSrv.Handler.ServeHTTP(recList, reqList)
	require.Equal(t, http.StatusOK, recList.Code)
	var listResp struct {
		Shields []processor.RouteShield `json:"shields"`
	}
	require.NoError(t, json.Unmarshal(recList.Body.Bytes(), &listResp))
	require.Len(t, listResp.Shields, 1)
	assert.Equal(t, "hotfix-export", listResp.Shields[0].ID)

	// 5. Verify live enforcement on the router.
	_, _, decBlocked := router.EvaluateHTTPHeaders("localhost", http.MethodGet, "/api/v1/export/42", map[string]string{
		"user-agent":      "curl/8.7.1",
		"x-forwarded-for": "198.51.100.80",
	}, true)
	require.Equal(t, processor.HTTPActionImmediate, decBlocked.Action)
	assert.Equal(t, http.StatusForbidden, decBlocked.Immediate.StatusCode)

	// 6. Delete the shield via DELETE /_extproc/shields?id=hotfix-export and confirm traffic passes again.
	reqDel := httptest.NewRequest(http.MethodDelete, "/_extproc/shields?id=hotfix-export", nil)
	reqDel.Header.Set("Authorization", "Bearer test-shield-secret")
	recDel := httptest.NewRecorder()
	adminSrv.Handler.ServeHTTP(recDel, reqDel)
	require.Equal(t, http.StatusOK, recDel.Code)
	var delResp struct {
		Removed int `json:"removed"`
	}
	require.NoError(t, json.Unmarshal(recDel.Body.Bytes(), &delResp))
	assert.Equal(t, 1, delResp.Removed)

	_, _, decOpen := router.EvaluateHTTPHeaders("localhost", http.MethodGet, "/api/v1/export/42", map[string]string{
		"user-agent":      "curl/8.7.1",
		"x-forwarded-for": "198.51.100.80",
	}, true)
	assert.Equal(t, processor.HTTPActionContinue, decOpen.Action)
}
