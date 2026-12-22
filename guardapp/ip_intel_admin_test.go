package guardapp

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/manifold-security/chicane/config"
	"github.com/manifold-security/chicane/processor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInitRouterWithMultipleIPClassifiersAndAdminDecisionIngest(t *testing.T) {
	t.Setenv("EXTPROC_ADMIN_TOKEN", "test-admin-secret")
	t.Setenv("EXTPROC_CDN_ATTESTATION_SECRET", "test-attestation-secret-1234567890")

	staticCls, err := processor.NewPrefixIPClassifier("static-swarm", []processor.PrefixIntelEntry{
		{
			Prefix: netip.MustParsePrefix("45.153.126.223/32"),
			Match: processor.IPIntelMatch{
				Category: processor.IPIntelCategoryKnownSwarm,
				Group:    "swarm-alpha",
			},
		},
	})
	require.NoError(t, err)

	dynamicCls := processor.IPClassifierFunc{
		ClassifierName:             "provider-sync",
		VerifiedAIProviderFamilies: []string{"openai"},
		Classify: func(addr netip.Addr, _ time.Time) []processor.IPIntelMatch {
			if addr == netip.MustParseAddr("20.15.240.10") {
				return []processor.IPIntelMatch{{
					Category: processor.IPIntelCategoryAIProviderEgress,
					Provider: "openai.user",
				}}
			}
			return nil
		},
	}

	cfg := &config.Config{
		Mode:              "observe",
		AdminAddr:         "127.0.0.1:0",
		PolicyPath:        "../policies/local_demo.yaml",
		EvaluatorMode:     "observe",
		EvaluatorProvider: "none",
	}
	router, _, err := InitRouter(cfg, slog.New(slog.DiscardHandler), Options{
		IPClassifiers: []processor.IPClassifier{staticCls},
		NewIPClassifiers: func(*config.Config, *slog.Logger) ([]processor.IPClassifier, error) {
			return []processor.IPClassifier{dynamicCls}, nil
		},
	})
	require.NoError(t, err)
	defer func() { _ = router.Close() }()

	var ready atomic.Bool
	ready.Store(true)
	adminLis, adminSrv, _, _, err := newAdminAndHealthServers(cfg, router, &ready, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	defer func() { _ = adminLis.Close() }()

	// Unauthorized request rejected.
	reqUnauth := httptest.NewRequest(http.MethodPost, "/_extproc/decisions", bytes.NewBufferString(`{"decisions":[{"ip":"45.153.126.223","action":"observe"}]}`))
	recUnauth := httptest.NewRecorder()
	adminSrv.Handler.ServeHTTP(recUnauth, reqUnauth)
	assert.Equal(t, http.StatusUnauthorized, recUnauth.Code)

	// Valid batch accepted.
	body := `{"decisions":[{"ip":"45.153.126.223","action":"shadow","actor_type":"ai_agent","reason":"swarm-alpha","source":"commercial-feed","ttl_seconds":600}]}`
	reqOK := httptest.NewRequest(http.MethodPost, "/_extproc/decisions", bytes.NewBufferString(body))
	reqOK.Header.Set("Authorization", "Bearer test-admin-secret")
	recOK := httptest.NewRecorder()
	adminSrv.Handler.ServeHTTP(recOK, reqOK)
	require.Equal(t, http.StatusOK, recOK.Code)

	var resp map[string]int
	require.NoError(t, json.Unmarshal(recOK.Body.Bytes(), &resp))
	assert.Equal(t, 1, resp["accepted"])
	assert.Equal(t, 1, resp["published"])

	// Non-host CIDR rejected with 400.
	reqBad := httptest.NewRequest(http.MethodPost, "/_extproc/decisions", bytes.NewBufferString(`{"decisions":[{"ip":"8.8.8.0/24","action":"observe"}]}`))
	reqBad.Header.Set("Authorization", "Bearer test-admin-secret")
	recBad := httptest.NewRecorder()
	adminSrv.Handler.ServeHTTP(recBad, reqBad)
	assert.Equal(t, http.StatusBadRequest, recBad.Code)

	// Explicit null or non-string policy rejected with 400 (cannot silently fan out globally).
	for _, payload := range []string{
		`{"policy":null,"decisions":[{"ip":"45.153.126.223","action":"observe"}]}`,
		`{"policy":123,"decisions":[{"ip":"45.153.126.223","action":"observe"}]}`,
	} {
		reqNull := httptest.NewRequest(http.MethodPost, "/_extproc/decisions", bytes.NewBufferString(payload))
		reqNull.Header.Set("Authorization", "Bearer test-admin-secret")
		recNull := httptest.NewRecorder()
		adminSrv.Handler.ServeHTTP(recNull, reqNull)
		assert.Equal(t, http.StatusBadRequest, recNull.Code)
	}
}
