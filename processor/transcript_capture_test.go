package processor

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCaptureDecoyTranscriptsAcrossPolicies(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol, err := LoadPolicy("../policies/attacker_lab.yaml")
	must.NoError(err)

	bundle, err := CaptureDecoyTranscripts(pol, TranscriptCaptureOptions{
		Host:         "app.example.io",
		IncludeLures: true,
		PlantID:      "ws-eng-01",
	})
	must.NoError(err)
	is.Equal(pol.Name, bundle.Policy)
	is.Equal("app.example.io", bundle.Host)
	must.NotEmpty(bundle.Exchanges)
	is.Contains(bundle.LureFiles, ".mcp.json")
	is.Contains(bundle.LureFiles, ".env.local")

	seenSurfaces := map[string]bool{}
	for _, ex := range bundle.Exchanges {
		seenSurfaces[ex.DecoyType] = true
		is.NotEmpty(ex.Method)
		is.NotEmpty(ex.Path)
		is.Positive(ex.StatusCode)
		is.NotContains(ex.RequestHeaders, ":authority", "wire capture must strip Envoy pseudo-headers")
		is.NotContains(ex.RequestHeaders, "x-envoy-external-address", "wire capture must strip Envoy internal headers")
	}
	is.True(seenSurfaces["synthetic_mcp_trap"])
	is.True(seenSurfaces["synthetic_cloud_trap"])
	is.True(seenSurfaces["synthetic_graphql_trap"])
	is.True(seenSurfaces["synthetic_auth_trap"])

	vhostPol, err := LoadPolicy("../policies/decoy_subdomain_example.yaml")
	must.NoError(err)
	vhostBundle, err := CaptureDecoyTranscripts(vhostPol, TranscriptCaptureOptions{})
	must.NoError(err)
	is.Equal("staging-api.example.com", vhostBundle.Host)
	foundVHostLanding := false
	for _, ex := range vhostBundle.Exchanges {
		if ex.Surface == "decoy_vhost:landing" && ex.StatusCode == 200 {
			foundVHostLanding = true
			is.Contains(ex.ResponseBody, "stg-", "staging host persona must emit stg- env ID rather than prd-")
			is.NotContains(ex.ResponseBody, "prd-")
		}
	}
	is.True(foundVHostLanding)

	is.Equal("stg", personaEnvTier([]string{"staging-api.internal.example.dev"}, "any"))
	is.Equal("dev", personaEnvTier([]string{"dev-api.example.com"}, "any"))
	is.Equal("prd", personaEnvTier([]string{"demo.example.dev"}, "prod-site"), ".dev TLD must not misclassify production hosts as dev")
	is.Equal("prd", personaEnvTier([]string{"api.dev-tools.com."}, "neutral"), "trailing DNS dot must not misclassify registrable domain as subdomain")
	is.Equal("prd", personaEnvTier([]string{"api.staging.co.uk"}, "neutral"), "multi-label public suffix must not misclassify registrable domain as subdomain")

	_, err = CaptureDecoyTranscripts(nil, TranscriptCaptureOptions{})
	must.Error(err)

	// A declared decoy whose path does not produce an immediate response (e.g. shadowed by a static
	// prefix) must return an error rather than appending a status_code=0 placeholder exchange.
	nonInterceptingPol := &PolicySubset{
		Name:  "non-intercepting-decoy",
		Hosts: []string{"app.example.test"},
		Decoys: []DecoySpec{
			{ID: "static-shadowed", Type: "text_template", Paths: []string{"/static/decoy.txt"}, Body: "never served"},
		},
	}
	nonInterceptingPol.Routing.StaticPrefixes = []string{"/static/"}
	nonInterceptingPol.Session.CookieName = "sid"
	nonInterceptingPol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	_, err = CaptureDecoyTranscripts(nonInterceptingPol, TranscriptCaptureOptions{})
	must.ErrorContains(err, "did not produce an immediate response")
}
