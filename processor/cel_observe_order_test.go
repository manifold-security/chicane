package processor

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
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

const (
	costlyFieldSize = 20_000 // bytes, enough for a costlyScan of the field to exceed maxCELCostLimit
	costlyScanTerms = 10
)

// costlyScan returns a condition that searches field for terms it does not hold.
func costlyScan(field string) string {
	terms := make([]string, costlyScanTerms)
	for i := range terms {
		terms[i] = fmt.Sprintf(`%s.lowerAscii().contains("term-%d")`, field, i)
	}

	return strings.Join(terms, " || ")
}

// costlyRules returns count rules that each use up a full rule's share of the request budget.
func costlyRules(count int, action CELRuleAction, field string) []CELRuleSpec {
	rules := make([]CELRuleSpec, count)
	for i := range rules {
		rules[i] = CELRuleSpec{ID: fmt.Sprintf("costly-%s-%d", action, i), Action: action, When: costlyScan(field)}
	}

	return rules
}

// newBudgetServer serves a policy with the given rules that lets a costlyFieldSize URL through.
func newBudgetServer(t *testing.T, rules ...CELRuleSpec) *Server {
	t.Helper()
	encoded, err := json.Marshal(rules)
	require.NoError(t, err)

	return newEvasionServer(t, fmt.Sprintf(`
name: cel-observe-budget
max_url_length: %d
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
rules: %s
decoys:
  - id: bait
    type: text_template
    paths: ["/_internal/bait"]
    body: "ok\n"
  - id: shadow-writes
    type: stateful_shadow_crud
    paths: ["/api/payout"]
    confirmation_prefix: WR-
    persist_fields: ["id"]
`, maxURLLengthLimit, encoded))
}

// Observe rules share the cost budget with the rules that act, so they run only once those have
// had every reading of a repeated header.
func TestObserveRuleBudgetRepeatedHeader(t *testing.T) {
	t.Parallel()
	const roleRule = "admin-role"
	const roleCondition = `header(headers, "x-role").contains("admin")`

	filler := strings.Repeat("x", costlyFieldSize)
	costlyObserve := costlyRules(6, CELActionObserve, celVarUserAgent)

	for name, rules := range map[string][]CELRuleSpec{
		"shadow":    append([]CELRuleSpec{{ID: roleRule, Action: CELActionShadow, When: roleCondition}}, costlyObserve...),
		"labyrinth": append([]CELRuleSpec{{ID: roleRule, Action: CELActionLabyrinth, When: roleCondition}}, costlyObserve...),
		"decoy":     append([]CELRuleSpec{{ID: roleRule, Action: CELActionDecoy, DecoyID: "bait", When: roleCondition}}, costlyObserve...),
		"costly rules of both kinds": slices.Concat(
			costlyRules(1, CELActionObserve, celVarUserAgent),
			costlyRules(3, CELActionShadow, "raw_path"),
			[]CELRuleSpec{{ID: roleRule, Action: CELActionShadow, When: roleCondition}},
		),
		// A costly rule that acts is not run again for a reading that leaves its input as it was.
		"costly rules on another header": slices.Concat(
			[]CELRuleSpec{{ID: "note-role", Action: CELActionObserve, When: `header(headers, "x-role") == "none"`}},
			costlyRules(3, CELActionShadow, celVarUserAgent),
			[]CELRuleSpec{{ID: roleRule, Action: CELActionShadow, When: roleCondition}},
		),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := newBudgetServer(t, rules...)

			for _, roles := range [][]string{{"admin"}, {"none", "admin"}, {"admin", "none"}, {"none", "admin", "none"}} {
				rc := evalHeaderLines(srv, http.MethodGet, "/about?pad="+filler, http.Header{
					"User-Agent": {filler},
					"X-Role":     roles,
				})

				assert.Equal(t, roleRule, rc.MatchedCELRuleID, roles)
			}
		})
	}
}

// An allow that another line withholds gives way to an observe rule, on whichever line that rule
// matches, also when costly observe rules that read the same on every line come before it.
func TestObserveRuleBudgetWithheldAllow(t *testing.T) {
	t.Parallel()
	const tierRule = "note-tier"

	filler := strings.Repeat("x", costlyFieldSize)

	for _, tc := range []struct {
		name        string
		costlyCount int
		costlyField string
		tier        string // the line that tierRule matches
	}{
		{name: "last line, costly rules on a header", costlyCount: 2, costlyField: celVarUserAgent, tier: "internal"},
		{name: "last line, costly rules on the URL", costlyCount: 2, costlyField: "raw_path", tier: "internal"},
		{name: "first line, costly rules on a header", costlyCount: 3, costlyField: celVarUserAgent, tier: "public"},
		{name: "first line, costly rules on the URL", costlyCount: 3, costlyField: "raw_path", tier: "public"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := newBudgetServer(t, slices.Concat(
				[]CELRuleSpec{{ID: "internal-tier", Action: CELActionAllow, When: `header(headers, "x-tier") == "internal"`}},
				costlyRules(tc.costlyCount, CELActionObserve, tc.costlyField),
				[]CELRuleSpec{{ID: tierRule, Action: CELActionObserve, ActorType: ActorAIAgent, When: fmt.Sprintf(`header(headers, "x-tier") == %q`, tc.tier)}},
			)...)

			rc := evalHeaderLines(srv, http.MethodGet, "/about?pad="+filler, http.Header{
				"User-Agent": {filler},
				"X-Tier":     {"public", "internal"},
			})

			assert.Equal(t, tierRule, rc.MatchedCELRuleID)
			assert.Equal(t, ActorAIAgent, rc.Actor.Class)
		})
	}
}

// The lab's shadow rule must divert a request that an imported observe rule matches too.
func TestStockObserveRuleSparesShadowRule(t *testing.T) {
	t.Parallel()
	const shadowRule = "shadow-unattested-mutations"
	const clusterHost = "?x=http://db.prod.svc.cluster.local/"

	for _, tc := range []struct{ method, path, body, wantRule string }{
		{http.MethodPost, "/api/account/email", `{"email":"a@example.com"}`, shadowRule},
		{http.MethodPost, "/api/account/mfa", `{"method":"totp"}`, shadowRule},
		{http.MethodGet, "/api/account/profile", "", shadowRule},
		{http.MethodPost, "/api/payout", `{"destination_id":"acct_1"}`, shadowRule},
		{http.MethodGet, "/about", "", "ssrf-internal-k8s-dns-observe"},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			t.Parallel()
			// NewServer writes a missing hash salt into the policy, so subtests cannot share one.
			pol, err := LoadPolicy(filepath.Join("..", "policies", "attacker_lab.yaml"))
			require.NoError(t, err)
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
