package guardapp

import (
	"bytes"
	"context"
	"log/slog"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/manifold-security/chicane/processor"
	"github.com/manifold-security/chicane/proxy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEmbeddedPoliciesAndHoneypotPersonasValidate(t *testing.T) {
	demoPol, err := processor.ParsePolicyBytes([]byte(embeddedDemoPolicyYAML))
	require.NoError(t, err)
	assert.Equal(t, "chicane-local-demo", demoPol.Name)

	starterPol, err := processor.ParsePolicyBytes([]byte(embeddedStarterProxyPolicyYAML))
	require.NoError(t, err)
	assert.Equal(t, "chicane-starter-proxy", starterPol.Name)
	assert.NotContains(t, embeddedDemoPolicyYAML, "@github.com/")
	assert.NotContains(t, embeddedStarterProxyPolicyYAML, "@github.com/")

	for _, persona := range []string{"saas", "fintech", "cloud", "healthcare", "ci-cd"} {
		hp, hpErr := buildHoneypotPolicy("trap.example.test", "", persona, []string{"portal.example.test"}, true)
		require.NoError(t, hpErr, "persona %s", persona)
		assert.True(t, hp.DecoyVHost.Enabled)
		assert.Equal(t, "trap.example.test", hp.DecoyVHost.WildcardSuffix)
		for _, d := range hp.Decoys {
			assert.NotContains(t, d.Body, "@github.com/", "persona %s decoy %s", persona, d.ID)
			if d.ID == "git-config-canary" {
				assert.Contains(t, d.Body, "@git.trap.example.test/", "persona %s", persona)
			}
		}
	}
	_, badErr := buildHoneypotPolicy("trap.example.test", "", "unknown-persona", nil, true)
	require.Error(t, badErr)
}

func TestDemoSimulationEndToEndProtectsOriginAndLinksReplay(t *testing.T) {
	pol, err := processor.ParsePolicyBytes([]byte(embeddedDemoPolicyYAML))
	require.NoError(t, err)
	require.NoError(t, processor.ApplyEnvSecretsWithOptions(pol, processor.ModeShadow, slog.New(slog.DiscardHandler), processor.SecretOptions{AllowEphemeralSecrets: true}))

	router, err := processor.NewRouter([]*processor.PolicySubset{pol}, slog.New(slog.DiscardHandler), processor.Options{Mode: processor.ModeShadow})
	require.NoError(t, err)
	defer func() { _ = router.Close() }()

	var counters demoOriginCounters
	originSrv := httptest.NewServer(newDemoOriginHandler(&counters))
	defer originSrv.Close()

	upURL, err := url.Parse(originSrv.URL)
	require.NoError(t, err)
	handler, err := proxy.NewHandler(router, upURL, slog.New(slog.DiscardHandler), proxy.Options{ServerHeader: "nginx"})
	require.NoError(t, err)

	proxySrv := httptest.NewServer(handler)
	defer proxySrv.Close()

	var simOut bytes.Buffer
	sum, err := runSimulation(context.Background(), simConfig{
		TargetURL:      proxySrv.URL,
		Scenario:       "strix",
		LabyrinthPages: 4,
		Repeat:         1,
		Pause:          0,
		AllowWrites:    true,
		Out:            &simOut,
		Client:         proxySrv.Client(),
	})
	require.NoError(t, err)
	assert.GreaterOrEqual(t, sum.BenignHTTP2xx, 2)
	assert.GreaterOrEqual(t, sum.DecoyHTTP2xx, 3)
	assert.True(t, sum.CanaryReplayed)
	assert.Equal(t, 4, sum.LabyrinthPages)
	assert.Equal(t, 1, sum.WriteHTTP2xx)

	// Real origin received benign traffic only; ZERO attacker writes leaked!
	assert.Positive(t, counters.reads.Load())
	assert.Equal(t, int64(1), counters.writes.Load())
	assert.Equal(t, int64(0), counters.attackerLeaks.Load())

	// Live activity snapshot reflects both benign origin passthrough and attacker diversion + replay link.
	snap := router.LiveActivitySnapshot()
	assert.Positive(t, snap.Summary.OriginPass)
	assert.GreaterOrEqual(t, snap.Summary.DecoyHits, int64(3))
	assert.GreaterOrEqual(t, snap.Summary.CanaryReplays, int64(1))
	assert.GreaterOrEqual(t, snap.Summary.ShadowWrites, int64(1))
	assert.GreaterOrEqual(t, snap.Summary.MaxDepth, 4)
	assert.NotEmpty(t, snap.ReplayEdges)

	// Live audit-stealth --target against the demo proxy passes cleanly.
	var auditOut bytes.Buffer
	err = Run([]string{
		"audit-stealth",
		"--target", proxySrv.URL,
		"--timing-samples", "2",
		"--json",
	}, &auditOut, Options{})
	require.NoError(t, err)
	assert.Contains(t, auditOut.String(), `"high_count": 0`)
}
