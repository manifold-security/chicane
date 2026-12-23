package processor

import (
	"log/slog"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const observeOrderPolicy = `
name: cel-observe-order
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
rules:
  - id: note-host
    action: observe
    when: 'raw_path.contains("internal.example")'
  - id: note-any-host
    action: observe
    when: 'raw_path.contains("example")'
  - id: note-role
    action: observe
    when: 'header(headers, "x-role") != ""'
  - id: monitor
    action: allow
    when: 'path == "/healthz"'
  - id: maze
    action: labyrinth
    when: 'path == "/maze"'
  - id: admin-role
    action: decoy
    decoy_id: bait
    when: 'header(headers, "x-role") == "admin"'
  - id: probe
    action: decoy
    decoy_id: bait
    when: 'path == "/search"'
  - id: later-probe
    action: decoy
    decoy_id: bait
    when: 'path.startsWith("/search")'
decoys:
  - id: bait
    type: text_template
    paths: ["/_internal/bait"]
    body: "ok\n"
`

// An observe rule only records or labels a request, so it must not keep another rule from acting on it,
// wherever the policy lists it. Among the others, and among observe rules, the first match wins.
func TestObserveRuleShieldsNoRule(t *testing.T) {
	t.Parallel()
	srv := newEvasionServer(t, observeOrderPolicy)

	for rawPath, wantRule := range map[string]string{
		"/search?u=internal.example":  "probe",
		"/healthz?u=internal.example": "monitor",
		"/maze?u=internal.example":    "maze",
		"/about?u=internal.example":   "note-host",
		"/about?u=example":            "note-any-host",
		"/about":                      "",
	} {
		rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, rawPath, map[string]string{
			"cookie":                   evasionSessionCookie,
			"x-envoy-external-address": evasionClientIP,
		}, true)

		assert.Equal(t, wantRule, rc.MatchedCELRuleID, rawPath)
	}
}

// The same holds when only one line of a repeated header matches the rule that acts.
func TestObserveRuleRepeatedHeader(t *testing.T) {
	t.Parallel()
	srv := newEvasionServer(t, observeOrderPolicy)

	for _, lines := range [][]string{{"admin", "none"}, {"none", "admin"}} {
		rc := evalHeaderLines(srv, http.MethodGet, "/about", http.Header{"X-Role": lines})
		rule, _ := srv.celStage.evalFirstMatch(rc)

		assert.Equal(t, "admin-role", rule.spec.ID, lines)
	}
}

// The lab's shadow rule must divert a request that an imported observe rule matches too.
func TestStockObserveRuleSparesShadowRule(t *testing.T) {
	t.Parallel()
	const shadowRule = "shadow-unattested-mutations"
	const clusterHost = "?x=http://db.prod.svc.cluster.local/"

	pol, err := LoadPolicy(filepath.Join("..", "policies", "attacker_lab.yaml"))
	require.NoError(t, err)

	for _, tc := range []struct{ method, path, body, wantRule string }{
		{http.MethodPost, "/api/account/email", `{"email":"a@example.com"}`, shadowRule},
		{http.MethodPost, "/api/account/mfa", `{"method":"totp"}`, shadowRule},
		{http.MethodGet, "/api/account/profile", "", shadowRule},
		{http.MethodPost, "/api/payout", `{"destination_id":"acct_1"}`, shadowRule},
		{http.MethodGet, "/about", "", "ssrf-internal-k8s-dns-observe"},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			t.Parallel()
			srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
			t.Cleanup(func() { _ = srv.Close() })

			rc, dec := srv.EvaluateHTTPHeaders(tc.method, tc.path+clusterHost, map[string]string{
				"cookie":                   "session_id=observe-order",
				"content-type":             "application/json",
				"x-envoy-external-address": evasionClientIP,
			}, tc.body == "")
			if dec.Action == HTTPActionContinue && dec.BufferBody {
				dec = srv.EvaluateHTTPBody(rc, []byte(tc.body), false)
			}

			assert.Equal(t, tc.wantRule, rc.MatchedCELRuleID)
			assert.Equal(t, tc.wantRule == shadowRule, dec.Action == HTTPActionImmediate,
				"only the shadow rule keeps a request from the origin")
		})
	}
}
