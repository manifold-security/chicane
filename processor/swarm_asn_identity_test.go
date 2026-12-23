package processor

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSwarmBreadthIdentityAndASNDimensions(t *testing.T) {
	t.Parallel()

	pol := &PolicySubset{
		Name: "swarm-asn-id-test",
		Decoys: []DecoySpec{{
			ID: "env", Type: "text_template", Paths: []string{"/.env"}, Body: "K=CANARY_{{session_hash}}\n",
		}},
	}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "swarm-asn-id-test-salt-at-least-32-bytes"
	pol.Session.ASNHeader = "cf-ipasn"
	pol.Session.IdentityHeader = "x-api-key-id"
	require.NoError(t, pol.Validate())

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	defer func() { _ = srv.Close() }()

	// 1. Same authenticated API key rotating across 8 distinct proxy IPs triggers identity swarm breadth.
	var lastIDRC *RequestContext
	for i := range swarmIdentityThreshold {
		ip := fmt.Sprintf("198.51.100.%d", i+1)
		rc, _ := srv.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/api/data",
			map[string]string{
				"x-api-key-id": "key_compromised_01",
				"cf-ipasn":     "13335",
				"user-agent":   "Mozilla/5.0",
			},
			true,
			HTTPRequestOptions{ClientIP: ip, ClientIPResolved: true},
		)
		lastIDRC = rc
	}
	require.NotNil(t, lastIDRC)
	assert.Equal(t, "AS13335", lastIDRC.ClientASN)
	assert.True(t, lastIDRC.IdentityBreadthElevated)
	assert.Equal(t, swarmIdentityThreshold, lastIDRC.IdentityBreadthCount)
	assert.False(t, lastIDRC.SwarmElevated, "advisory identity breadth must not flip Cedar SwarmElevated")

	// 2. Rotating across 24 distinct IPs & identities inside one ASN triggers advisory ASN breadth
	//    without flipping Cedar SwarmElevated (preventing shared-ISP false holds).
	var lastASNRC *RequestContext
	for i := range swarmASNThreshold {
		ip := fmt.Sprintf("203.0.113.%d", i+1)
		rc, _ := srv.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/api/catalog",
			map[string]string{
				"cf-ipasn":   "AS64512",
				"user-agent": "Mozilla/5.0",
			},
			true,
			HTTPRequestOptions{ClientIP: ip, ClientIPResolved: true},
		)
		lastASNRC = rc
	}
	require.NotNil(t, lastASNRC)
	assert.Equal(t, "AS64512", lastASNRC.ClientASN)
	assert.True(t, lastASNRC.ASNBreadthElevated)
	assert.Equal(t, swarmASNThreshold, lastASNRC.ASNBreadthCount)
	assert.False(t, lastASNRC.SwarmElevated, "raw ASN breadth must never flip Cedar SwarmElevated")

	// 3. Attacker intel records capture attested ASN and export it in JSON + STIX labels.
	rcHit, _ := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/.env",
		map[string]string{
			"cf-ipasn":   "49981",
			"user-agent": "python-httpx/0.28.1",
		},
		true,
		HTTPRequestOptions{ClientIP: "198.51.100.99", ClientIPResolved: true, VerifiedClientIP: "198.51.100.99", VerifiedClientIPSet: true},
	)
	require.True(t, rcHit.CanaryTripped)

	recs, complete := srv.snapshotAttackerIntel(context.Background(), AttackerIntelQuery{IncludeRawIP: true})
	require.True(t, complete)
	require.NotEmpty(t, recs)
	snap := AttackerIntelSnapshot{
		GeneratedAt:  time.Now().UTC(),
		TotalRecords: len(recs),
		Records:      recs,
	}
	var found bool
	for _, rec := range snap.Records {
		if rec.IP == "198.51.100.99" {
			found = true
			assert.Equal(t, "AS49981", rec.ASN)
		}
	}
	assert.True(t, found, "expected decoy hit IP in attacker intel snapshot")

	_, stixBytes, err := FormatAttackerIntel(snap, "stix")
	require.NoError(t, err)
	var bundle struct {
		Objects []struct {
			Labels []string `json:"labels"`
		} `json:"objects"`
	}
	require.NoError(t, json.Unmarshal(stixBytes, &bundle))
	require.NotEmpty(t, bundle.Objects)
	assert.Contains(t, bundle.Objects[0].Labels, "asn:AS49981")
}

func TestNormalizeASNAndSessionHeaderValidation(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "AS13335", normalizeASN("13335"))
	assert.Equal(t, "AS13335", normalizeASN("AS13335"))
	assert.Equal(t, "AS13335", normalizeASN("as13335"))
	assert.Empty(t, normalizeASN("0"))
	assert.Empty(t, normalizeASN("AS0"))
	assert.Empty(t, normalizeASN("AS99999999999"))
	assert.Empty(t, normalizeASN("not-an-asn"))

	pol := &PolicySubset{
		Name:   "bad-hdrs",
		Decoys: []DecoySpec{{ID: "env", Type: "text_template", Paths: []string{"/.env"}, Body: "K=1\n"}},
	}
	pol.Session.CookieName = "sid"
	pol.Session.ASNHeader = "x-client-asn"
	pol.Session.IdentityHeader = "X-Client-ASN"
	require.Error(t, pol.Validate())

	pol.Session.IdentityHeader = "cookie"
	require.Error(t, pol.Validate())

	// Whitespace-only header values and YAML non-string scalars must fail validation.
	polWS := &PolicySubset{
		Name:   "ws-hdr",
		Decoys: []DecoySpec{{ID: "env", Type: "text_template", Paths: []string{"/.env"}, Body: "K=1\n"}},
	}
	polWS.Session.CookieName = "sid"
	polWS.Session.ASNHeader = "   "
	require.Error(t, polWS.Validate())

	_, err := ParsePolicyBytes([]byte("name: bin-asn\nsession:\n  cookie_name: sid\n  asn_header: !!binary eC1hc24=\ndecoys:\n  - id: env\n    type: text_template\n    paths: [/.env]\n    body: \"K=1\\n\"\n"))
	require.Error(t, err)
	_, err = ParsePolicyBytes([]byte("name: blank-asn\nsession:\n  cookie_name: sid\n  asn_header: \"\"\ndecoys:\n  - id: env\n    type: text_template\n    paths: [/.env]\n    body: \"K=1\\n\"\n"))
	require.Error(t, err)

	// Collision with enabled cdn_form_proof.attestation_header must be rejected.
	polAttestConflict := &PolicySubset{
		Name:   "attest-conflict",
		Decoys: []DecoySpec{{ID: "env", Type: "text_template", Paths: []string{"/.env"}, Body: "K=1\n"}},
	}
	polAttestConflict.Session.CookieName = "sid"
	polAttestConflict.Session.ASNHeader = "X-Edge-Attest"
	polAttestConflict.Session.CDNFormProof.Enabled = true
	polAttestConflict.Session.CDNFormProof.AttestationHeader = "x-edge-attest"
	require.Error(t, polAttestConflict.Validate())
}
