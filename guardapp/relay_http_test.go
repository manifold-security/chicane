package guardapp

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/manifold-security/chicane/processor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func signRelayBody(secret string, ts int64, rawBody []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte("v1:"))
	_, _ = mac.Write([]byte(strconv.FormatInt(ts, 10)))
	_, _ = mac.Write([]byte(":"))
	_, _ = mac.Write(rawBody)
	return fmt.Sprintf("v1;ts=%d;sig=%s", ts, hex.EncodeToString(mac.Sum(nil)))
}

func TestRelayEndpointHMACAuthHitMissAndSessionIsolation(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef0123456789abcdef"

	pol := &processor.PolicySubset{
		Name:  "vercel-relay-test",
		Hosts: []string{"myapp.vercel.app"},
		Decoys: []processor.DecoySpec{
			{
				ID:          "dotenv-canary",
				Type:        "text_template",
				Paths:       []string{"/.env"},
				ContentType: "text/plain; charset=utf-8",
				Body:        "GITHUB_TOKEN={{canary_ghp}}\n",
			},
		},
	}
	pol.Session.CookieName = "session_id"
	pol.Session.HashSalt = "vercel-relay-test-salt-0123456789abcdef"
	require.NoError(t, pol.Validate())

	router, err := processor.NewRouter([]*processor.PolicySubset{pol}, slog.New(slog.DiscardHandler), processor.Options{Mode: processor.ModeShadow})
	require.NoError(t, err)
	defer func() { _ = router.Close() }()

	handler := newRelayHandler(router, relayConfig{secret: []byte(secret)}, slog.New(slog.DiscardHandler))

	// 1. Missing or invalid HMAC fails 401.
	badReq := httptest.NewRequest(http.MethodPost, "/_extproc/relay", bytes.NewReader([]byte(`{}`)))
	badRec := httptest.NewRecorder()
	handler.ServeHTTP(badRec, badReq)
	assert.Equal(t, http.StatusUnauthorized, badRec.Code)

	// 2. Private client IP rejected by default (fail-closed).
	privBody, _ := json.Marshal(relayRequest{
		Site:     "acme-vercel",
		Method:   http.MethodGet,
		Path:     "/.env",
		Host:     "myapp.vercel.app",
		ClientIP: "127.0.0.1",
	})
	privReq := httptest.NewRequest(http.MethodPost, "/_extproc/relay", bytes.NewReader(privBody))
	privReq.Header.Set(relayAuthHeader, signRelayBody(secret, time.Now().Unix(), privBody))
	privRec := httptest.NewRecorder()
	handler.ServeHTTP(privRec, privReq)
	assert.Equal(t, http.StatusBadRequest, privRec.Code)

	// 3. Valid public-IP bait probe returns result=hit with checksum-valid GitHub canary.
	hitBody, _ := json.Marshal(relayRequest{
		Site:      "acme-vercel",
		Method:    http.MethodGet,
		Path:      "/.env",
		Host:      "myapp.vercel.app",
		ClientIP:  "45.33.32.156",
		UserAgent: "python-httpx/0.28.1",
	})
	hitReq := httptest.NewRequest(http.MethodPost, "/_extproc/relay", bytes.NewReader(hitBody))
	hitReq.Header.Set(relayAuthHeader, signRelayBody(secret, time.Now().Unix(), hitBody))
	hitRec := httptest.NewRecorder()
	handler.ServeHTTP(hitRec, hitReq)
	require.Equal(t, http.StatusOK, hitRec.Code)
	assert.Equal(t, "hit", hitRec.Header().Get(relayResultHeader))

	var respHit relayResponse
	require.NoError(t, json.Unmarshal(hitRec.Body.Bytes(), &respHit))
	assert.Equal(t, "hit", respHit.Result)
	assert.Equal(t, http.StatusOK, respHit.Status)
	assert.Contains(t, respHit.Body, "GITHUB_TOKEN=ghp_")

	// 4. Unconfigured 404 route returns result=miss so Vercel serves its native 404.
	missBody, _ := json.Marshal(relayRequest{
		Site:      "acme-vercel",
		Method:    http.MethodGet,
		Path:      "/totally-unknown-page",
		Host:      "myapp.vercel.app",
		ClientIP:  "45.33.32.156",
		UserAgent: "python-httpx/0.28.1",
	})
	missReq := httptest.NewRequest(http.MethodPost, "/_extproc/relay", bytes.NewReader(missBody))
	missReq.Header.Set(relayAuthHeader, signRelayBody(secret, time.Now().Unix(), missBody))
	missRec := httptest.NewRecorder()
	handler.ServeHTTP(missRec, missReq)
	require.Equal(t, http.StatusOK, missRec.Code)
	var respMiss relayResponse
	require.NoError(t, json.Unmarshal(missRec.Body.Bytes(), &respMiss))
	assert.Equal(t, "miss", respMiss.Result)

	// 5. Direct request carrying a forged cookie "relay|acme-vercel|45.33.32.156" must NOT share
	// the relay session hash (isolated "sess:relay" HMAC domain).
	_, rcDirect, _ := router.EvaluateHTTPHeaders("myapp.vercel.app", http.MethodGet, "/ok", map[string]string{
		"host":   "myapp.vercel.app",
		"cookie": "session_id=relay|acme-vercel|45.33.32.156",
	}, true)
	snap := router.LiveActivitySnapshot()
	shortDirect := rcDirect.SessionHash
	if len(shortDirect) > 12 {
		shortDirect = shortDirect[:12]
	}
	for _, s := range snap.Sessions {
		if s.Session == shortDirect {
			assert.Zero(t, s.DecoyHits, "forged direct cookie must not inherit relay session decoy hits")
		}
	}
}
