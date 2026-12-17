package processor

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecoyVHostZeroUpstreamAndCrossPolicyTaint(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	tmpDir := t.TempDir()
	prodPath := filepath.Join(tmpDir, "prod.yaml")
	decoyPath := filepath.Join(tmpDir, "decoy.yaml")

	prodYAML := `
name: prod-site
hosts: [www.example.test]
session:
  cookie_name: prod_sid
  hash_salt: "prod-site-salt-1234567890abcdef!"
routing:
  static_prefixes: [/static/]
  protected_writes:
    - method: POST
      path: /api/payout
      action: payout
      require_form_render: false
decoys:
  - id: payout-shadow
    type: stateful_shadow_crud
    paths: [/api/payout]
    write_methods: [POST]
`
	decoyYAML := `
name: staging-decoy
hosts: [staging-api.example.test]
session:
  cookie_name: stg_sid
  hash_salt: "decoy-vhost-salt-abcdef12345678!"
decoy_vhost:
  enabled: true
  site_name: "Example Internal Staging"
  robots_disallow_all: true
  cross_policy_taint: true
  taint_targets: [prod-site]
  taint_ttl_seconds: 1800
routing:
  static_prefixes: [/static/]
decoys:
  - id: staging-auth
    type: synthetic_auth_trap
    paths: [/api/internal/auth/token]
    synthetic_auth:
      protected_read_paths: [/api/internal/admin/session]
  - id: staging-cloud
    type: synthetic_cloud_trap
    paths: [/internal/sts/credentials]
`
	must.NoError(os.WriteFile(prodPath, []byte(prodYAML), 0o600))
	must.NoError(os.WriteFile(decoyPath, []byte(decoyYAML), 0o600))

	prodPol, err := LoadPolicy(prodPath)
	must.NoError(err)
	decoyPol, err := LoadPolicy(decoyPath)
	must.NoError(err)

	router, err := NewRouter([]*PolicySubset{prodPol, decoyPol}, slog.New(slog.DiscardHandler), Options{
		Mode:         ModeShadow,
		DebugHeaders: true,
	})
	must.NoError(err)
	t.Cleanup(func() { _ = router.Close() })

	prodSrv := router.servers[0]
	decoySrv := router.servers[1]

	// 1. /robots.txt returns 200 Disallow: / and does NOT taint the caller IP locally or cross-policy.
	crawlerIP := "198.51.100.10"
	_, decRobots := decoySrv.EvaluateHTTPHeaders(http.MethodGet, "/robots.txt", map[string]string{
		"x-envoy-external-address": crawlerIP,
		"user-agent":               "Googlebot/2.1",
	}, true)
	must.Equal(HTTPActionImmediate, decRobots.Action)
	is.Equal(http.StatusOK, decRobots.Immediate.StatusCode)
	is.Contains(string(decRobots.Immediate.Body), "Disallow: /")
	_, enforcedCrawler, _, _ := prodSrv.lookupCanaryIPTaintLocal(prodSrv.HashIPForDecision(crawlerIP), time.Now())
	is.False(enforcedCrawler, "/robots.txt must never trigger cross-policy taint")

	// 2. Cross-origin embed GET / on decoy vhost serves landing page but NEVER taints cross-policy.
	embedIP := "198.51.100.11"
	_, decEmbed := decoySrv.EvaluateHTTPHeaders(http.MethodGet, "/", map[string]string{
		"x-envoy-external-address": embedIP,
		"sec-fetch-site":           "cross-site",
		"sec-fetch-mode":           "no-cors",
		"sec-fetch-dest":           "image",
	}, true)
	must.Equal(HTTPActionImmediate, decEmbed.Action)
	is.Equal(http.StatusOK, decEmbed.Immediate.StatusCode)
	_, enforcedEmbed, _, _ := prodSrv.lookupCanaryIPTaintLocal(prodSrv.HashIPForDecision(embedIP), time.Now())
	is.False(enforcedEmbed, "cross-origin embed must not propagate enforced cross-policy taint")

	// 3. Direct GET / on decoy subdomain serves branded HTML with decoy links but stays
	//    observational for cross-policy IP taint (so uptime checks / random hits never taint prod);
	//    an active interactive trap hit (GET /internal/sts/credentials) propagates enforced IP taint
	//    to sibling prod-site immediately (hashed under prod-site's own salt).
	attackerIP := "198.51.100.42"
	_, decLand := decoySrv.EvaluateHTTPHeaders(http.MethodGet, "/", map[string]string{
		"x-envoy-external-address": attackerIP,
		"cookie":                   "stg_sid=att-1",
		"sec-fetch-site":           "none",
	}, true)
	must.Equal(HTTPActionImmediate, decLand.Action)
	is.Equal(http.StatusOK, decLand.Immediate.StatusCode)
	is.Contains(string(decLand.Immediate.Body), "Example Internal Staging")
	is.Contains(string(decLand.Immediate.Body), "/api/internal/auth/token")
	is.Contains(string(decLand.Immediate.Body), "/internal/sts/credentials")
	is.EqualValues(2, decoySrv.StatsSnapshot()["decoy_vhost_hits"])

	_, enforcedLand, _, _ := prodSrv.lookupCanaryIPTaintLocal(prodSrv.HashIPForDecision(attackerIP), time.Now())
	is.False(enforcedLand, "generic GET / landing must not propagate enforced cross-policy IP taint")

	// 4. Interactive decoys still run BEFORE DecoyVHostStage (e.g. GET /internal/sts/credentials)
	//    and DO propagate enforced IP taint cross-policy to prod-site.
	_, decCloud := decoySrv.EvaluateHTTPHeaders(http.MethodGet, "/internal/sts/credentials", map[string]string{
		"x-envoy-external-address": attackerIP,
		"cookie":                   "stg_sid=att-1",
	}, true)
	must.Equal(HTTPActionImmediate, decCloud.Action)
	is.Equal(http.StatusOK, decCloud.Immediate.StatusCode)
	is.Regexp(`"ASIA[A-Z2-7]{16}"`, string(decCloud.Immediate.Body))

	reason, enforced, hit, _ := prodSrv.lookupCanaryIPTaintLocal(prodSrv.HashIPForDecision(attackerIP), time.Now())
	is.True(hit && enforced, "prod-site must receive enforced cross-policy IP taint after active decoy hit")
	is.Contains(reason, "cross_policy:staging-decoy:")

	// 5. Unmatched API path returns JSON 404 with a replayable vh_<12HEX> canary trace_id.
	_, dec404 := decoySrv.EvaluateHTTPHeaders(http.MethodGet, "/api/v3/secret-export", map[string]string{
		"x-envoy-external-address": attackerIP,
		"cookie":                   "stg_sid=att-1",
	}, true)
	must.Equal(HTTPActionImmediate, dec404.Action)
	is.Equal(http.StatusNotFound, dec404.Immediate.StatusCode)
	var notFoundBody map[string]any
	must.NoError(json.Unmarshal(dec404.Immediate.Body, &notFoundBody))
	traceID, _ := notFoundBody["trace_id"].(string)
	is.Regexp(`^tr-[0-9a-f]{8}-[0-9a-f]{12}$`, traceID)
	is.False(decoySrv.hasRegisteredCanaryToken(traceID, time.Now(), false, ""), "vhost 404 trace_id must not pass minted credential gating")

	// 6. Static-prefixed paths on a zero-upstream decoy_vhost must NOT take the static fast-path.
	_, decStatic := decoySrv.EvaluateHTTPHeaders(http.MethodGet, "/static/app.js", map[string]string{
		"x-envoy-external-address": attackerIP,
		"cookie":                   "stg_sid=att-1",
	}, true)
	must.Equal(HTTPActionImmediate, decStatic.Action)
	is.Equal(http.StatusNotFound, decStatic.Immediate.StatusCode)

	// 7. Body-pending interactive traps (POST /api/internal/auth/token) must buffer and execute
	//    their body handler rather than being preempted by DecoyVHostStage's 404 fallback.
	rcAuth, decAuthHdr := decoySrv.EvaluateHTTPHeaders(http.MethodPost, "/api/internal/auth/token", map[string]string{
		"x-envoy-external-address": attackerIP,
		"cookie":                   "stg_sid=att-1",
		"content-type":             "application/json",
	}, false)
	must.Equal(HTTPActionContinue, decAuthHdr.Action)
	must.True(decAuthHdr.BufferBody)
	decAuthBody := decoySrv.EvaluateHTTPBody(rcAuth, []byte(`{"email":"ops@example.test","password":"test"}`), false)
	must.Equal(HTTPActionImmediate, decAuthBody.Action)
	is.Equal(http.StatusOK, decAuthBody.Immediate.StatusCode)
	is.Contains(string(decAuthBody.Immediate.Body), `"access_token"`)
	is.Contains(router.PrometheusMetrics(), `extproc_cross_policy_taint_total{policy="prod-site",source_policy="staging-decoy"} 1`)
	is.Equal(int64(1), prodSrv.StatsSnapshot()["cross_policy_taints"])

	// 8. ModeObserve on a zero-upstream decoy_vhost STILL answers locally (never leaks to an
	//    upstream backend) while applying zero session shadowing or IP taint.
	obsSrv := NewServer(decoyPol, slog.New(slog.DiscardHandler), Options{Mode: ModeObserve})
	t.Cleanup(func() { _ = obsSrv.Close() })
	_, decObs := obsSrv.EvaluateHTTPHeaders(http.MethodGet, "/unmatched", map[string]string{
		"x-envoy-external-address": "198.51.100.55",
	}, true)
	must.Equal(HTTPActionImmediate, decObs.Action)
	is.Equal(http.StatusNotFound, decObs.Immediate.StatusCode)
	_, enforcedObs, _, _ := obsSrv.lookupCanaryIPTaintLocal(obsSrv.HashIPForDecision("198.51.100.55"), time.Now())
	is.False(enforcedObs)

	// 9. Standalone decoy_vhost rejects unmatched Host headers with 421 Misdirected Request.
	standalonePol := *decoyPol
	standalonePol.DecoyVHost.TaintTargets = nil
	standaloneRouter, err := NewRouter([]*PolicySubset{&standalonePol}, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	must.NoError(err)
	t.Cleanup(func() { _ = standaloneRouter.Close() })
	_, _, decMis := standaloneRouter.EvaluateHTTPHeaders("unrelated.example.test", http.MethodGet, "/", nil, true)
	must.Equal(HTTPActionImmediate, decMis.Action)
	is.Equal(http.StatusMisdirectedRequest, decMis.Immediate.StatusCode)

	// 10. Multi-policy router rejects decoy_vhost on the primary fallback policy (policies[0]).
	must.ErrorContains(ValidatePolicySet([]*PolicySubset{decoyPol, prodPol}), "primary fallback policy")
}

func TestDecoyVHostValidationAndExamplePolicy(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	// Example policy loads, validates, and hits 100% kill-chain coverage.
	pol, err := LoadPolicy("../policies/decoy_subdomain_example.yaml")
	must.NoError(err)
	is.True(pol.DecoyVHost.Enabled)
	is.True(pol.DecoyVHost.CrossPolicyTaint)
	rep := AuditPolicyCoverage(pol)
	is.Equal(100, rep.CoveragePercent)

	// Unknown taint_targets rejected by ValidatePolicySet.
	bad := *pol
	bad.DecoyVHost.TaintTargets = []string{"nonexistent-policy"}
	must.ErrorContains(ValidatePolicySet([]*PolicySubset{&bad}), "unknown policy")

	// Self-target rejected by pol.Validate().
	self := *pol
	self.DecoyVHost.TaintTargets = []string{pol.Name}
	must.ErrorContains(self.Validate(), "must not reference its own policy")

	// Cross-policy taint settings that NewRouter would ignore must be rejected fail-closed.
	taintNoEnable := *pol
	taintNoEnable.DecoyVHost.Enabled = false
	taintNoEnable.DecoyVHost.CrossPolicyTaint = true
	must.ErrorContains(taintNoEnable.Validate(), "requires decoy_vhost.enabled: true")

	targetsNoTaint := *pol
	targetsNoTaint.DecoyVHost.CrossPolicyTaint = false
	targetsNoTaint.DecoyVHost.TaintTargets = []string{"prod-api"}
	targetsNoTaint.DecoyVHost.TaintTTLSeconds = 0
	must.ErrorContains(targetsNoTaint.Validate(), "requires decoy_vhost.cross_policy_taint: true")

	ttlNoTaint := *pol
	ttlNoTaint.DecoyVHost.CrossPolicyTaint = false
	ttlNoTaint.DecoyVHost.TaintTargets = nil
	ttlNoTaint.DecoyVHost.TaintTTLSeconds = 600
	must.ErrorContains(ttlNoTaint.Validate(), "requires decoy_vhost.cross_policy_taint: true")
}
