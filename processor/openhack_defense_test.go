package processor

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOpenHackAttributionAllowlistAndSoft404Evasion(t *testing.T) {
	must := require.New(t)
	is := assert.New(t)

	const scannerTok = "openhack-authorized-token-0123456789abcdef"
	t.Setenv("EXTPROC_SCANNER_TOKENS", `{"openhack-ci":"`+scannerTok+`"}`)

	rawPol := `
name: openhack-defense-test
session:
  cookie_name: sid
  hash_salt: "0123456789abcdef0123456789abcdef"
scanner_allowlist:
  allow_token_header: true
decoys:
  - id: dotenv-trap
    type: text_template
    read_only: true
    paths: ["/.env"]
    content_type: text/plain; charset=utf-8
    body: |
      API_KEY=oh_tok_{{canary_token}}
  - id: audit-labyrinth
    type: paginated_labyrinth
    paths: ["/api/v2/internal/audit-leases"]
    page_param: page
    page_size: 6
    labyrinth:
      hop_paths: ["/api/v2/internal/audit-leases"]
      page_size: 6
      id_prefix: lease_
      shard_prefix: shard-
      key_prefix: kms/prd/
      scopes: ["audit:read"]
      statuses: ["active"]
`
	tmpDir := t.TempDir()
	polPath := filepath.Join(tmpDir, "policy.yaml")
	must.NoError(os.WriteFile(polPath, []byte(rawPol), 0o600))
	pol, err := LoadPolicy(polPath)
	must.NoError(err)
	pol.scannerTokens = map[string]string{"openhack-ci": scannerTok}

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// 1. Unauthorized OpenHack request carrying X-OpenHack-Engagement is immediately attributed as
	//    ai_agent (DisclosedHarness="openhack") and still hits decoys.
	rcMarked, decMarked := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": "198.51.100.60",
		"cookie":                   "sid=openhack-unauth",
		"user-agent":               "Mozilla/5.0 (compatible; security-assessment)",
		"x-openhack-engagement":    "550e8400-e29b-41d4-a716-446655440000",
	}, true)
	must.Equal(HTTPActionImmediate, decMarked.Action)
	is.Equal(http.StatusOK, decMarked.Immediate.StatusCode)
	is.Equal(ActorAIAgent, rcMarked.Actor.Class)
	is.Equal("openhack", rcMarked.Actor.DisclosedHarness)
	is.InDelta(0.94, rcMarked.Actor.Confidence, 1e-9)

	// 1b. Non-UUID arbitrary X-OpenHack-Engagement header must NOT classify as openhack harness.
	rcBadHdr, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/", map[string]string{
		"x-envoy-external-address": "198.51.100.69",
		"cookie":                   "sid=openhack-non-uuid",
		"user-agent":               "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0.0.0",
		"x-openhack-engagement":    "not-a-uuid-engagement-label",
	}, true)
	is.Empty(rcBadHdr.Actor.DisclosedHarness)
	is.NotEqual(ActorAIAgent, rcBadHdr.Actor.Class)

	// 1c. Cookieless X-OpenHack-Engagement stays request-scoped (never pollutes shared IP+UA co-tenants).
	rcCookieless, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/", map[string]string{
		"x-envoy-external-address": "198.51.100.70",
		"user-agent":               "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0.0.0",
		"x-openhack-engagement":    "550e8400-e29b-41d4-a716-446655440002",
	}, true)
	is.Equal(ActorAIAgent, rcCookieless.Actor.Class)
	is.True(rcCookieless.Actor.AdvisoryOnly)
	rcCoTenant, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/", map[string]string{
		"x-envoy-external-address": "198.51.100.70",
		"user-agent":               "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0.0.0",
	}, true)
	is.NotEqual(ActorAIAgent, rcCoTenant.Actor.Class, "cookieless co-tenant without header must not inherit openhack verdict")

	// 2. Authorized OpenHack engagement carrying X-Chicane-Scanner-Token bypasses decoys & tainting.
	rcAllow, decAllow := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": "198.51.100.61",
		"cookie":                   "sid=openhack-auth",
		"user-agent":               "Mozilla/5.0 (compatible; security-assessment)",
		"x-openhack-engagement":    "550e8400-e29b-41d4-a716-446655440001",
		ScannerTokenHeader:         scannerTok,
	}, true)
	is.Equal(HTTPActionBypass, decAllow.Action)
	is.True(rcAllow.ScannerAllowlisted)

	// 3. Stripped-header recon_probe.py UA is classified as classic_script without quiet log suppression.
	uaInfo := classifyUAInfo("Mozilla/5.0 (compatible; security-assessment)")
	is.Equal(uaKindCrawlerOrScript, uaInfo.kind)
	is.False(uaInfo.quietElevatedLog)
	is.Equal(uaKindNone, classifyUAInfo("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36").kind)

	// 4. Mechanical ph4-<hex> calibration probes count toward AttackWave 404 tracking even with
	//    stripped headers & spoofed Chrome UA, while NEVER being promoted from 404 -> 200 labyrinth.
	strippedHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.62",
		"cookie":                   "sid=openhack-stripped-wave",
		"user-agent":               "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0.0.0",
		"sec-fetch-site":           "same-origin",
	}
	for i := range attackWaveSessionThreshold {
		probePath := fmt.Sprintf("/api/ph4-%010x", 0x1000+i)
		rcProbe, _ := srv.EvaluateHTTPHeaders(http.MethodGet, probePath, strippedHdrs, true)
		_, immResp := srv.EvaluateHTTPResponse(rcProbe, http.StatusNotFound)
		is.Nil(immResp, "calibration probe %s must stay real 404", probePath)
	}
	// Session is now AttackWaveTainted solely from the 8 calibration 404s.
	for _, calPath := range []string{
		"/ph4-a1b2c3d4e5",
		"/api/ph4-a1b2c3d4e5",
		"/admin/ph4-a1b2c3d4e5",
		"/internal/ph4-0123456789",
		"/backup/ph4-deadbeef01.json",
		"/ph4-deadbeef/cafebabe",
	} {
		is.True(isCalibrationProbePath(calPath), "expected %s to match calibration probe", calPath)
		rcCal, _ := srv.EvaluateHTTPHeaders(http.MethodGet, calPath, strippedHdrs, true)
		_, immCal := srv.EvaluateHTTPResponse(rcCal, http.StatusNotFound)
		is.Nil(immCal, "tainted session calibration probe %s must still return real 404", calPath)
	}
	is.False(isCalibrationProbePath("/api/ph4-status"), "non-hex ph4-* route must not match calibration probe")

	// 5. Real wordlist targets under /backup/* promote to 200 OK with deterministic per-path
	//    len(body)//200 variation to defeat recon_probe.py's soft_not_found signature filter.
	buckets := make(map[int]struct{})
	var firstBody []byte
	for i := range 10 {
		bkpPath := fmt.Sprintf("/backup/snapshot-%02d.sql", i)
		rcBkp, _ := srv.EvaluateHTTPHeaders(http.MethodGet, bkpPath, strippedHdrs, true)
		_, immBkp := srv.EvaluateHTTPResponse(rcBkp, http.StatusNotFound)
		must.NotNil(immBkp, "promoted backup path %s must serve decoy 200", bkpPath)
		is.Equal(http.StatusOK, immBkp.StatusCode)
		var doc map[string]any
		must.NoError(json.Unmarshal(immBkp.Body, &doc))
		is.Equal(bkpPath, doc["object_path"])
		segs, ok := doc["segments"].([]any)
		must.True(ok)
		is.NotEmpty(segs)
		buckets[len(immBkp.Body)/200] = struct{}{}
		if i == 0 {
			firstBody = immBkp.Body
		}
	}
	is.GreaterOrEqual(len(buckets), 3, "promoted backup decoys should span >=3 distinct len(body)//200 buckets")
	// Determinism: repeating the same backup path returns the exact same byte length & body.
	rcRepeat, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/backup/snapshot-00.sql", strippedHdrs, true)
	_, immRepeat := srv.EvaluateHTTPResponse(rcRepeat, http.StatusNotFound)
	must.NotNil(immRepeat)
	is.Len(immRepeat.Body, len(firstBody))

	// 6. Policy validation reserves x-openhack-engagement against misuse as origin-verify header.
	badPol := *pol
	badPol.Session.TrustCloudFrontJA4 = true
	badPol.Session.CloudFrontOriginVerifyHeader.Set = true
	badPol.Session.CloudFrontOriginVerifyHeader.Value = "X-OpenHack-Engagement"
	err = badPol.Validate()
	must.Error(err)
	is.Contains(err.Error(), "must not reuse")
}
