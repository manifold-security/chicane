package processor

import (
	"log/slog"
	"net/http"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestZonedIPv6RejectedConsistentlyAcrossActorAllowlistAndCEL(t *testing.T) {
	t.Parallel()

	const zoned = "2001:db8:1:2::1%eth0"
	cidrs := []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}

	assert.Empty(t, canonicalActorIP(zoned, false))
	assert.Empty(t, canonicalActorIP(zoned, true))
	_, okFalse := canonicalActorPrefix(zoned, false)
	_, okTrue := canonicalActorPrefix(zoned, true)
	assert.False(t, okFalse)
	assert.False(t, okTrue)
	assert.False(t, exactIPMatchesAllowlist(zoned, cidrs))
	assert.False(t, actorIPMatchesAllowlist(zoned, cidrs, true))
	assert.False(t, actorIPMatchesAllowlist(zoned, cidrs, false))
	assert.Empty(t, extractStrictScannerXFF(zoned, 0))

	_, err := parseScannerAllowlistCIDRs([]string{zoned})
	require.Error(t, err, "zoned single-IP scanner_allowlist.cidrs entries must be rejected")
	prefixes, err := parseScannerAllowlistCIDRs([]string{"2001:db8:1:2::1", "2001:db8::/32"})
	require.NoError(t, err)
	require.Equal(t, []netip.Prefix{
		netip.MustParsePrefix("2001:db8:1:2::1/128"),
		netip.MustParsePrefix("2001:db8::/32"),
	}, prefixes)
	_, err = loadPolicyFromYAML(t, `
name: zoned-scanner-allowlist
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
scanner_allowlist:
  cidrs:
    - "2001:db8:1:2::1%eth0"
`)
	require.Error(t, err, "policy load must reject zoned scanner_allowlist.cidrs entries")

	// Valid unzoned IPv6 continues to work identically.
	assert.Equal(t, "2001:db8:1:2::1", canonicalActorIP("2001:db8:1:2::1", false))
	assert.Equal(t, "2001:db8:1:2::/64", canonicalActorIP("2001:db8:1:2::1", true))
	assert.True(t, exactIPMatchesAllowlist("2001:db8:1:2::1", cidrs))
	assert.True(t, actorIPMatchesAllowlist("2001:db8:1:2::1", cidrs, true))
	assert.Equal(t, "2001:db8:1:2::1", extractStrictScannerXFF("2001:db8:1:2::1", 0))

	const celPolicy = `
name: zoned-ip-cel
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
decoys:
  - id: cidr-decoy
    type: text_template
    paths: ["/.internal-cidr"]
    content_type: text/plain; charset=utf-8
    body: "ok\n"
rules:
  - id: cidr-block
    action: decoy
    decoy_id: cidr-decoy
    when: 'inCIDR(client_ip, "2001:db8::/32") || inCIDR(header(headers, "x-test-ip"), "2001:db8::/32")'
`
	pol, err := loadPolicyFromYAML(t, celPolicy)
	require.NoError(t, err)
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeBlock})
	t.Cleanup(func() { _ = srv.Close() })

	// Clean IPv6 matches CIDR rule.
	_, decClean := srv.EvaluateHTTPHeaders(http.MethodGet, "/contact", map[string]string{
		"x-envoy-external-address": "2001:db8:1:2::1",
	}, true)
	assert.Equal(t, HTTPActionImmediate, decClean.Action)

	// Zoned IPv6 is rejected as invalid client_ip and by inCIDR() directly.
	rcZoned, decZoned := srv.EvaluateHTTPHeaders(http.MethodGet, "/contact", map[string]string{
		"x-envoy-external-address": zoned,
		"x-test-ip":                zoned,
	}, true)
	assert.Equal(t, HTTPActionContinue, decZoned.Action)
	vars := srv.celStage.buildVars(rcZoned)
	assert.Empty(t, vars["client_ip"])
}

func TestZonedIPv6RejectedAsCDNProofBindableSessionIP(t *testing.T) {
	t.Parallel()

	pol := newStageFixTestPolicy(t, true)
	pol.Session.CDNFormProof.Enabled = true
	require.NoError(t, pol.Validate())

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeChallenge})
	t.Cleanup(func() { _ = srv.Close() })

	const zoned = "2001:db8::1%eth0"
	mintHeaders := map[string]string{
		":authority":        "example.com",
		"x-forwarded-proto": "https",
		"sec-fetch-site":    "same-origin",
		"referer":           "https://example.com/form",
	}

	rcZoned, decZoned := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/_chicane/proof", mintHeaders, true, HTTPRequestOptions{
		ClientIPResolved: true,
		ClientIP:         zoned,
	})
	require.Equal(t, HTTPActionImmediate, decZoned.Action)
	require.NotNil(t, decZoned.Immediate)
	assert.Equal(t, http.StatusBadRequest, decZoned.Immediate.StatusCode)
	assert.NotContains(t, decZoned.Immediate.Headers, "set-cookie")
	assert.Contains(t, string(decZoned.Immediate.Body), "form_proof_session_required")
	assert.False(t, srv.hasBindableSessionIdentity(rcZoned))

	rcClean, decClean := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/_chicane/proof", mintHeaders, true, HTTPRequestOptions{
		ClientIPResolved: true,
		ClientIP:         "2001:db8::1",
	})
	require.Equal(t, HTTPActionImmediate, decClean.Action)
	require.NotNil(t, decClean.Immediate)
	assert.Equal(t, http.StatusOK, decClean.Immediate.StatusCode)
	assert.Contains(t, decClean.Immediate.Headers["set-cookie"], defaultCDNProofCookieName+"=")
	assert.True(t, srv.hasBindableSessionIdentity(rcClean))
}
