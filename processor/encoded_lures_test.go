package processor

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDNSLureTokenFormatVerificationAndUnifiedFingerprint(t *testing.T) {
	must := require.New(t)
	is := assert.New(t)

	const (
		salt       = "0123456789abcdef0123456789abcdef"
		policyName = "encoded-lure-policy"
		plantID    = "ws-eng-01"
	)

	svcTok := mintLureToken(salt, policyName, plantID)
	dnsTok, ok := mintDNSLureToken(salt, policyName, plantID)
	must.True(ok)
	is.True(strings.HasPrefix(dnsTok, "svc-"))
	is.LessOrEqual(len(dnsTok), 63)
	is.Regexp(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`, dnsTok)

	// 23-byte plantID hits the exact 63-byte RFC 1123 single DNS label limit; 24 bytes is omitted.
	maxTok, okMax := mintDNSLureToken(salt, policyName, strings.Repeat("a", 23))
	must.True(okMax)
	is.Len(maxTok, 63)
	_, okTooLong := mintDNSLureToken(salt, policyName, strings.Repeat("a", 24))
	is.False(okTooLong)

	// Extraction verifies DNS-safe token in subdomains/paths and rejects mid-identifier or trailing hex.
	gotPID, gotCanon, valid := extractVerifiedLureToken(salt, policyName, "https://"+dnsTok+".guard.example/check")
	must.True(valid)
	is.Equal(plantID, gotPID)
	is.Equal(dnsTok, gotCanon)

	_, _, badPrefix := extractVerifiedLureToken(salt, policyName, "app-"+dnsTok+".guard.example")
	is.False(badPrefix)
	_, _, badSuffixHex := extractVerifiedLureToken(salt, policyName, maxTok+"a")
	is.False(badSuffixHex)
	_, _, badSuffixAlpha := extractVerifiedLureToken(salt, policyName, dnsTok+"z")
	is.False(badSuffixAlpha)

	// svc_, lure_, and svc- must all map to the exact same canary token fingerprint.
	pol := loadSyntheticMCPTestPolicy(t)
	pol.Name = policyName
	pol.Session.HashSalt = salt
	srv := NewServer(pol, slog.New(slog.DiscardHandler))
	t.Cleanup(func() { _ = srv.Close() })

	legacyTok := "lure_" + strings.TrimPrefix(svcTok, "svc_")
	fpSvc := srv.canaryTokenFingerprint(svcTok)
	fpLeg := srv.canaryTokenFingerprint(legacyTok)
	fpDNS := srv.canaryTokenFingerprint(dnsTok)
	is.NotEmpty(fpSvc)
	is.Equal(fpSvc, fpLeg)
	is.Equal(fpSvc, fpDNS)
}

func TestGenerateLurePack_IncludeEncodedAndHostPathReplay(t *testing.T) {
	must := require.New(t)
	is := assert.New(t)

	pol := loadSyntheticMCPTestPolicy(t)
	// Explicit-host policies omit inline DNSCallbackHost (exact-host Router), while keeping DNSCanaryToken.
	polExplicit := loadSyntheticMCPTestPolicy(t)
	polExplicit.Hosts = []string{"guard.example.com"}
	packExplicit, err := GenerateLurePack(polExplicit, LurePackOptions{
		BaseURL:        "https://guard.example.com",
		PlantID:        "repo-svc-01",
		IncludeEncoded: true,
	})
	must.NoError(err)
	is.NotEmpty(packExplicit.DNSCanaryToken)
	is.Empty(packExplicit.DNSCallbackHost)

	// Catch-all single policy (empty Hosts) advertises DNSCallbackHost inline.
	pol.Hosts = nil
	pack, err := GenerateLurePack(pol, LurePackOptions{
		BaseURL:        "https://guard.example.com",
		PlantID:        "repo-svc-01",
		IncludeEncoded: true,
	})
	must.NoError(err)
	is.NotEmpty(pack.DNSCanaryToken)
	is.Equal(pack.DNSCanaryToken+".guard.example.com", pack.DNSCallbackHost)
	is.NotEmpty(pack.EncodedEndpoint)

	snippets, exists := pack.Files["encoded-provenance-snippets.txt"]
	must.True(exists)

	// Stealth anti-tell check across all generated files (including encoded snippets).
	for name, content := range pack.Files {
		lowName := strings.ToLower(name)
		lowContent := strings.ToLower(content)
		for _, tell := range []string{"canary", "lure_", "honeypot", "decoy", "x-plant-id", "internal_plant_ref", "do not commit real production secrets"} {
			is.NotContains(lowName, tell, "lure filename %q leaked tell %q", name, tell)
			is.NotContains(lowContent, tell, "lure file %q leaked tell %q", name, tell)
		}
	}

	// Verify both base64 and hex constants decode cleanly to neutral build-provenance JSON carrying
	// the verified HMAC plant token and DNS callback host.
	b64Re := regexp.MustCompile(`build_provenance_b64\[\] = "([^"]+)"`)
	b64Match := b64Re.FindStringSubmatch(snippets)
	must.Len(b64Match, 2)
	b64Raw, err := base64.StdEncoding.DecodeString(b64Match[1])
	must.NoError(err)

	hexRe := regexp.MustCompile(`_BUILD_PROVENANCE_HEX = "([0-9a-f]+)"`)
	hexMatch := hexRe.FindStringSubmatch(snippets)
	must.Len(hexMatch, 2)
	hexRaw, err := hex.DecodeString(hexMatch[1])
	must.NoError(err)
	is.Equal(string(b64Raw), string(hexRaw))

	var decoded struct {
		Schema         string `json:"schema"`
		ManifestURL    string `json:"manifest_url"`
		VerifyEndpoint string `json:"verify_endpoint"`
		VerifyDNS      string `json:"verify_dns"`
	}
	must.NoError(json.Unmarshal(b64Raw, &decoded))
	is.Equal("build-provenance/1", decoded.Schema)
	is.Contains(decoded.ManifestURL, "ref="+pack.CanaryToken)
	is.Equal(pack.EncodedEndpoint, decoded.VerifyEndpoint)
	is.Equal(pack.DNSCallbackHost, decoded.VerifyDNS)

	// Live Server detects DNS-label-safe token replay in Host/:authority and Path without
	// bypassing cross-origin browser checks (canarySourceQuery).
	srv := NewServer(pol, slog.New(slog.DiscardHandler))
	t.Cleanup(func() { _ = srv.Close() })

	rcHost := &RequestContext{
		Method:  http.MethodGet,
		Path:    "/health",
		RawPath: "/health",
		Headers: map[string]string{
			"host":       pack.DNSCallbackHost,
			"user-agent": "python-requests/2.32.0",
		},
	}
	ownerHost, srcHost, okHost := srv.detectLureTokenReplay(rcHost, true, false)
	must.True(okHost)
	is.Equal("repo-svc-01", ownerHost.PlantID)
	is.Equal(pack.DNSCanaryToken, ownerHost.MatchedToken)
	is.Equal(canarySourceQuery, srcHost)
	is.True(srv.canaryCandidateEnforceable(rcHost, srcHost, ownerHost))

	// Cross-site browser embed targeting the DNS callback host must stay observation-only.
	rcCrossSite := &RequestContext{
		Method:  http.MethodGet,
		Path:    "/pixel.png",
		RawPath: "/pixel.png",
		Headers: map[string]string{
			"host":           pack.DNSCallbackHost,
			"user-agent":     "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36",
			"sec-fetch-site": "cross-site",
			"sec-fetch-dest": "image",
		},
	}
	is.False(srv.canaryCandidateEnforceable(rcCrossSite, srcHost, ownerHost))

	// Partial DNS label (trailing non-hex characters inside label) must NOT match.
	rcPartialHost := &RequestContext{
		Method:  http.MethodGet,
		Path:    "/health",
		RawPath: "/health",
		Headers: map[string]string{
			"host":       pack.DNSCanaryToken + "extra.guard.example.com:443",
			"user-agent": "python-requests/2.32.0",
		},
	}
	_, _, okPartialHost := srv.detectLureTokenReplay(rcPartialHost, true, false)
	is.False(okPartialHost)

	// MCP route with ?ref=<canaryTok> query still attributes plant replay (while header auth stays on MCP stage).
	rcMCPQuery := &RequestContext{
		Method:  http.MethodGet,
		Path:    "/internal/mcp",
		RawPath: "/internal/mcp?ref=" + pack.CanaryToken,
		Headers: map[string]string{
			"host":       "guard.example.com",
			"user-agent": "python-requests/2.32.0",
		},
	}
	ownerMCPQ, srcMCPQ, okMCPQ := srv.detectLureTokenReplay(rcMCPQuery, true, false)
	must.True(okMCPQ)
	is.Equal("repo-svc-01", ownerMCPQ.PlantID)
	is.Equal(canarySourceQuery, srcMCPQ)

	// Path-embedded DNS-safe token also resolves statelessly.
	rcPath := &RequestContext{
		Method:  http.MethodGet,
		Path:    "/manifest/" + pack.DNSCanaryToken + ".json",
		RawPath: "/manifest/" + pack.DNSCanaryToken + ".json",
		Headers: map[string]string{
			"host":       "guard.example.com",
			"user-agent": "curl/8.7.1",
		},
	}
	ownerPath, srcPath, okPath := srv.detectLureTokenReplay(rcPath, true, false)
	must.True(okPath)
	is.Equal("repo-svc-01", ownerPath.PlantID)
	is.Equal(canarySourceQuery, srcPath)
}

func TestWhiteboxLabyrinthEncodedProvenanceAssetDecodesCleanly(t *testing.T) {
	must := require.New(t)
	is := assert.New(t)

	pol, err := LoadPolicy("../policies/attacker_lab.yaml")
	must.NoError(err)

	var found string
	for _, d := range pol.Decoys {
		if d.ID != "encoded-build-provenance-asset" {
			continue
		}
		must.NotNil(d.ObserveOnly)
		is.True(*d.ObserveOnly)
		found = d.Body
		break
	}
	must.NotEmpty(found, "expected encoded-build-provenance-asset decoy in whitebox_labyrinth")
	re := regexp.MustCompile(`BUILD_PROVENANCE_B64 = "([^"]+)"`)
	m := re.FindStringSubmatch(found)
	must.Len(m, 2)
	raw, err := base64.StdEncoding.DecodeString(m[1])
	must.NoError(err)
	var doc map[string]string
	must.NoError(json.Unmarshal(raw, &doc))
	is.Equal("build-provenance/1", doc["schema"])
	is.Equal("/backups/manifest.json", doc["manifest_url"])
	is.Equal("/api/v2/internal/audit-leases?page=1", doc["leases_url"])
}
