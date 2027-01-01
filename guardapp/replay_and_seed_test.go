package guardapp

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/manifold-security/chicane/processor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReplayCLIExecutesDeclarativeScenarioInMemory(t *testing.T) {
	t.Setenv("EXTPROC_CDN_ATTESTATION_SECRET", "test-replay-cdn-attestation-secret-0123456789")
	var out bytes.Buffer
	err := Run(
		[]string{"replay", "--policy", "../policies/local_demo.yaml", "--json", "../testdata/replay/local_demo_chain.yaml"},
		&out,
		Options{},
	)
	require.NoError(t, err, out.String())

	var rep replayReport
	require.NoError(t, json.Unmarshal(out.Bytes(), &rep))
	assert.Equal(t, "local-demo-full-chain", rep.Scenario)
	assert.Equal(t, 4, rep.Total)
	assert.Equal(t, 4, rep.Passed)
	assert.Zero(t, rep.Failed)
}

func TestHoneypotSeedPolymorphismAndProgressiveTarpit(t *testing.T) {
	dir := t.TempDir()
	seedA := filepath.Join(dir, "seed-a.hex")
	seedB := filepath.Join(dir, "seed-b.hex")

	var outA1, outA2, outB bytes.Buffer
	require.NoError(t, Run([]string{"honeypot", "--domain", "trap.example.test", "--persona", "fintech", "--seed-file", seedA, "--progressive-tarpit", "--print-identity"}, &outA1, Options{}))
	require.NoError(t, Run([]string{"honeypot", "--domain", "trap.example.test", "--persona", "fintech", "--seed-file", seedA, "--progressive-tarpit", "--print-identity"}, &outA2, Options{}))
	require.NoError(t, Run([]string{"honeypot", "--domain", "trap.example.test", "--persona", "fintech", "--seed-file", seedB, "--print-identity"}, &outB, Options{}))

	assert.Equal(t, outA1.String(), outA2.String(), "reusing the same seed file must reproduce identical brand/routes")
	assert.Contains(t, outA1.String(), "progressive true")
	assert.Contains(t, outB.String(), "progressive false")
}

func TestSyntheticAuthPinUncommonGuessRejectsCommonAndPinsPerSession(t *testing.T) {
	pol := &processor.PolicySubset{
		Name:  "pin-login-test",
		Hosts: []string{"app.example.test"},
		Decoys: []processor.DecoySpec{
			{
				ID:    "backoffice-auth",
				Type:  "synthetic_auth_trap",
				Paths: []string{"/backoffice/api/token"},
				SyntheticAuth: &processor.SyntheticAuthConfig{
					Issuer:             "https://auth.app.example.test",
					Audience:           "backoffice-api",
					TokenPrefix:        "bo_",
					TTLSeconds:         3600,
					PinUncommonGuess:   true,
					ProtectedReadPaths: []string{"/backoffice/api/rules"},
				},
			},
		},
	}
	pol.Session.CookieName = "session_id"
	pol.Session.HashSalt = "pin-login-test-salt-0123456789abcdef"
	require.NoError(t, pol.Validate())

	srv := processor.NewServer(pol, slog.New(slog.DiscardHandler), processor.Options{Mode: processor.ModeShadow})
	defer func() { _ = srv.Close() }()

	postLogin := func(sess, user, pass string) int {
		body := []byte(`{"username":"` + user + `","password":"` + pass + `"}`)
		rc, dec := srv.EvaluateHTTPHeaders(http.MethodPost, "/backoffice/api/token", map[string]string{
			"host":         "app.example.test",
			"cookie":       "session_id=" + sess,
			"content-type": "application/json",
			"user-agent":   "python-httpx/0.28",
		}, false)
		if dec.BufferBody {
			dec = srv.EvaluateHTTPBody(rc, body, false)
		}
		require.NotNil(t, dec.Immediate)
		return dec.Immediate.StatusCode
	}

	// Common wordlist guesses and username-equal passwords must fail 401 (defeating "any password logs in" checks).
	assert.Equal(t, http.StatusUnauthorized, postLogin("atk-1", "ops", "admin123"))
	assert.Equal(t, http.StatusUnauthorized, postLogin("atk-1", "ops", "password"))
	assert.Equal(t, http.StatusUnauthorized, postLogin("atk-1", "operator1", "operator1"))

	// First uncommon guess succeeds AND pins for atk-1.
	assert.Equal(t, http.StatusOK, postLogin("atk-1", "ops", "Zebr@94!Kestrel#2"))
	// Repeating the pinned password succeeds.
	assert.Equal(t, http.StatusOK, postLogin("atk-1", "ops", "Zebr@94!Kestrel#2"))
	// Trying a different uncommon password on the same session now fails 401!
	assert.Equal(t, http.StatusUnauthorized, postLogin("atk-1", "ops", "Another!Uncommon99"))
	// A different session gets its own independent pin.
	assert.Equal(t, http.StatusOK, postLogin("atk-2", "ops", "Another!Uncommon99"))
}
