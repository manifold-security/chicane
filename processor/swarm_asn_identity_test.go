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

func TestCloudFrontASNRequiresOriginVerify(t *testing.T) {
	const (
		primarySecret  = "cf-asn-origin-verify-primary-secret-0123456789ab"
		previousSecret = "cf-asn-origin-verify-previous-secret-fedcba98765"
	)

	buildPolicy := func() *PolicySubset {
		pol := &PolicySubset{
			Name: "cf-asn-origin-verify-test",
			Decoys: []DecoySpec{{
				ID: "env", Type: "text_template", Paths: []string{"/.env"}, Body: "K=CANARY_{{session_hash}}\n",
			}},
		}
		pol.Session.CookieName = "sid"
		pol.Session.HashSalt = "cf-asn-origin-verify-salt-at-least-32-bytes"
		// Deliberately leave TrustCloudFrontJA4=false to verify ASN-only CloudFront policies validate.
		pol.Session.ASNHeader = "cloudfront-viewer-asn"
		pol.Session.CloudFrontOriginVerifyHeader = NewOptionalString("x-origin-verify")
		require.NoError(t, pol.Validate())
		return pol
	}

	t.Run("enforces constant-time origin verification and out-of-band candidate", func(t *testing.T) {
		t.Setenv("EXTPROC_ORIGIN_VERIFY_SECRET", primarySecret)
		t.Setenv("EXTPROC_ORIGIN_VERIFY_SECRET_PREVIOUS", previousSecret)

		srv := NewServer(buildPolicy(), slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
		t.Cleanup(func() { _ = srv.Close() })

		// 1. Valid primary secret attests CloudFront-Viewer-ASN and strips x-origin-verify.
		rcPrimary, decPrimary := srv.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/api/data",
			map[string]string{
				"x-origin-verify":       primarySecret,
				"cloudfront-viewer-asn": "13335",
				"user-agent":            "Mozilla/5.0",
			},
			true,
			HTTPRequestOptions{ClientIP: "198.51.100.10", ClientIPResolved: true},
		)
		assert.True(t, rcPrimary.OriginVerified)
		assert.Equal(t, "AS13335", rcPrimary.ClientASN)
		assert.NotContains(t, rcPrimary.Headers, "x-origin-verify")
		assert.Contains(t, decPrimary.RemoveHeaders, "x-origin-verify")

		// 2. Valid previous rotation secret also attests CloudFront-Viewer-ASN.
		rcPrev, _ := srv.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/api/data",
			map[string]string{
				"x-origin-verify":       previousSecret,
				"cloudfront-viewer-asn": "AS15169",
				"user-agent":            "Mozilla/5.0",
			},
			true,
			HTTPRequestOptions{ClientIP: "198.51.100.11", ClientIPResolved: true},
		)
		assert.True(t, rcPrev.OriginVerified)
		assert.Equal(t, "AS15169", rcPrev.ClientASN)

		// 3. Missing, wrong, or duplicate x-origin-verify fails closed so spoofed ASN is ignored.
		for _, tc := range []struct {
			name string
			hdrs map[string]string
			opts HTTPRequestOptions
		}{
			{
				name: "missing",
				hdrs: map[string]string{"cloudfront-viewer-asn": "13335", "user-agent": "Mozilla/5.0"},
				opts: HTTPRequestOptions{ClientIP: "198.51.100.12", ClientIPResolved: true},
			},
			{
				name: "wrong",
				hdrs: map[string]string{"x-origin-verify": "wrong-secret-value-0123456789abcdef01234567", "cloudfront-viewer-asn": "13335", "user-agent": "Mozilla/5.0"},
				opts: HTTPRequestOptions{ClientIP: "198.51.100.13", ClientIPResolved: true},
			},
			{
				name: "duplicate",
				hdrs: map[string]string{"x-origin-verify": primarySecret, "cloudfront-viewer-asn": "13335", "user-agent": "Mozilla/5.0"},
				opts: HTTPRequestOptions{ClientIP: "198.51.100.14", ClientIPResolved: true, DuplicateOriginVerify: true},
			},
		} {
			rc, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/api/data", tc.hdrs, true, tc.opts)
			assert.False(t, rc.OriginVerified, tc.name)
			assert.Empty(t, rc.ClientASN, "unverified CloudFront-Viewer-ASN must fail closed (%s)", tc.name)
		}

		// 4. Out-of-band CloudFrontASN (standalone proxy TrustedProxy=false) is honored ONLY when verified.
		rcOOBOk, _ := srv.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/api/data",
			map[string]string{"x-origin-verify": primarySecret, "user-agent": "Mozilla/5.0"},
			true,
			HTTPRequestOptions{ClientIP: "198.51.100.15", ClientIPResolved: true, CloudFrontASN: "16509"},
		)
		assert.Equal(t, "AS16509", rcOOBOk.ClientASN)

		rcOOBBad, _ := srv.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/api/data",
			map[string]string{"x-origin-verify": "wrong-secret-value-0123456789abcdef01234567", "user-agent": "Mozilla/5.0"},
			true,
			HTTPRequestOptions{ClientIP: "198.51.100.16", ClientIPResolved: true, CloudFrontASN: "16509"},
		)
		assert.Empty(t, rcOOBBad.ClientASN)

		// 5. Attacker intel enrichment captures verified ASN and drops unverified ASN.
		rcVerifiedHit, _ := srv.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/.env",
			map[string]string{
				"x-origin-verify":       primarySecret,
				"cloudfront-viewer-asn": "49981",
				"user-agent":            "python-httpx/0.28.1",
			},
			true,
			HTTPRequestOptions{ClientIP: "198.51.100.21", ClientIPResolved: true, VerifiedClientIP: "198.51.100.21", VerifiedClientIPSet: true},
		)
		require.True(t, rcVerifiedHit.CanaryTripped)

		rcSpoofedHit, _ := srv.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/.env",
			map[string]string{
				"cloudfront-viewer-asn": "64512",
				"user-agent":            "python-httpx/0.28.1",
			},
			true,
			HTTPRequestOptions{ClientIP: "198.51.100.22", ClientIPResolved: true, VerifiedClientIP: "198.51.100.22", VerifiedClientIPSet: true},
		)
		require.True(t, rcSpoofedHit.CanaryTripped)

		recs, complete := srv.snapshotAttackerIntel(context.Background(), AttackerIntelQuery{IncludeRawIP: true})
		require.True(t, complete)
		byIP := make(map[string]string, len(recs))
		for _, rec := range recs {
			byIP[rec.IP] = rec.ASN
		}
		assert.Equal(t, "AS49981", byIP["198.51.100.21"])
		assert.Empty(t, byIP["198.51.100.22"])
	})

	t.Run("fails closed when EXTPROC_ORIGIN_VERIFY_SECRET is unset", func(t *testing.T) {
		t.Setenv("EXTPROC_ORIGIN_VERIFY_SECRET", "")
		t.Setenv("EXTPROC_ORIGIN_VERIFY_SECRET_PREVIOUS", "")

		srv := NewServer(buildPolicy(), slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
		t.Cleanup(func() { _ = srv.Close() })

		rc, _ := srv.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/api/data",
			map[string]string{
				"x-origin-verify":       primarySecret,
				"cloudfront-viewer-asn": "13335",
				"user-agent":            "Mozilla/5.0",
			},
			true,
			HTTPRequestOptions{ClientIP: "198.51.100.30", ClientIPResolved: true},
		)
		assert.False(t, rc.OriginVerified)
		assert.Empty(t, rc.ClientASN)
	})

	t.Run("ignores out-of-band CloudFrontASN when origin verification is not configured and rejects forward-auth", func(t *testing.T) {
		noOV := buildPolicy()
		noOV.Session.CloudFrontOriginVerifyHeader = OptionalString{}
		require.NoError(t, noOV.Validate())

		srv := NewServer(noOV, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
		t.Cleanup(func() { _ = srv.Close() })

		// Out-of-band CloudFrontASN must never be trusted when rc.OriginVerified is false.
		rcOOB, _ := srv.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/api/data",
			map[string]string{"user-agent": "Mozilla/5.0"},
			true,
			HTTPRequestOptions{ClientIP: "198.51.100.40", ClientIPResolved: true, CloudFrontASN: "16509"},
		)
		assert.False(t, rcOOB.OriginVerified)
		assert.Empty(t, rcOOB.ClientASN)

		// Ingress-attested header still works when origin-verify is intentionally not configured.
		rcHdr, _ := srv.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/api/data",
			map[string]string{"cloudfront-viewer-asn": "13335", "user-agent": "Mozilla/5.0"},
			true,
			HTTPRequestOptions{ClientIP: "198.51.100.41", ClientIPResolved: true},
		)
		assert.Equal(t, "AS13335", rcHdr.ClientASN)

		// ASN-only policy with cloudfront_origin_verify_header is still rejected in ForwardAuth mode.
		faRouter, err := NewRouter([]*PolicySubset{buildPolicy()}, slog.New(slog.DiscardHandler), Options{Mode: ModeObserve})
		require.NoError(t, err)
		t.Cleanup(func() { _ = faRouter.Close() })
		require.ErrorContains(t, faRouter.ValidateForwardAuthCompatibility(), "unavailable in forward-auth mode")
	})
}
