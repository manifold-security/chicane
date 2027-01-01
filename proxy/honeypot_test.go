package proxy

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/manifold-security/chicane/processor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewHoneypotHandlerZeroUpstream(t *testing.T) {
	hpPol := &processor.PolicySubset{
		Name:  "standalone-honeypot",
		Hosts: []string{"trap.example.test"},
		DecoyVHost: processor.DecoyVHostConfig{
			Enabled:        true,
			SiteName:       "Sandbox Internal Ops",
			WildcardSuffix: "trap.example.test",
		},
		Decoys: []processor.DecoySpec{
			{
				ID:          "dotenv-canary",
				Type:        "text_template",
				Paths:       []string{"/.env"},
				ContentType: "text/plain; charset=utf-8",
				Body:        "SECRET=hp_{{canary_token}}\n",
			},
		},
	}
	hpPol.Session.CookieName = "hp_sid"
	hpPol.Session.HashSalt = "standalone-honeypot-salt-0123456789abc"
	require.NoError(t, hpPol.Validate())

	router, err := processor.NewRouter([]*processor.PolicySubset{hpPol}, slog.New(slog.DiscardHandler), processor.Options{Mode: processor.ModeShadow})
	require.NoError(t, err)
	defer func() { _ = router.Close() }()

	h, err := NewHoneypotHandler(router, slog.New(slog.DiscardHandler), Options{ServerHeader: "nginx"})
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "http://vault.trap.example.test/.env", nil)
	req.Host = "vault.trap.example.test"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "nginx", rec.Header().Get("Server"))
	assert.Contains(t, rec.Body.String(), "SECRET=hp_")

	// Non-decoy_vhost policy must be rejected fail-closed.
	nonHP := &processor.PolicySubset{
		Name:  "inline-app",
		Hosts: []string{"app.example.test"},
		Decoys: []processor.DecoySpec{
			{ID: "env", Type: "text_template", Paths: []string{"/.env"}, ContentType: "text/plain", Body: "K={{canary_token}}"},
		},
	}
	nonHP.Session.CookieName = "sid"
	nonHP.Session.HashSalt = "inline-app-salt-0123456789abcdefghijk"
	require.NoError(t, nonHP.Validate())
	nonHPRouter, err := processor.NewRouter([]*processor.PolicySubset{nonHP}, slog.New(slog.DiscardHandler), processor.Options{Mode: processor.ModeShadow})
	require.NoError(t, err)
	defer func() { _ = nonHPRouter.Close() }()
	_, err = NewHoneypotHandler(nonHPRouter, slog.New(slog.DiscardHandler))
	require.Error(t, err)
}
