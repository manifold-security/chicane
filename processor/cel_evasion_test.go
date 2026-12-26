package processor

import (
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	evasionSessionCookie = "sid=evasion-attacker"
	evasionClientIP      = "198.51.100.44"
	evasionOtherIP       = "198.51.100.45"
)

func newEvasionServer(t *testing.T, policyYAML string) *Server {
	t.Helper()
	sitePath := filepath.Join(t.TempDir(), "site.yaml")
	require.NoError(t, os.WriteFile(sitePath, []byte(policyYAML), 0o600))

	pol, err := LoadPolicy(sitePath)
	require.NoError(t, err)

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

const repeatedHeaderPolicy = `
name: cel-repeated-header
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
rules:
  - id: trusted-partner
    action: allow
    when: 'header(headers, "x-partner") == "gold"'
  - id: debug-token
    action: decoy
    decoy_id: bait
    when: 'header(headers, "x-debug-token") == "admin-token"'
  - id: role-list
    action: decoy
    decoy_id: bait
    when: 'header(headers, "x-role").contains("admin")'
  - id: scanner-agent
    action: decoy
    decoy_id: bait
    when: 'user_agent.contains("sqlmap")'
  - id: xml-body
    action: decoy
    decoy_id: bait
    when: 'content_type == "text/xml"'
  - id: cross-site
    action: decoy
    decoy_id: bait
    when: 'sec_fetch_site == "cross-site"'
  - id: plain-scheme
    action: decoy
    decoy_id: bait
    when: 'header(headers, "x-forwarded-proto") == "http"'
  - id: hidden-fingerprint
    action: decoy
    decoy_id: bait
    when: '"x-ja4" in headers'
decoys:
  - id: bait
    type: text_template
    paths: ["/_internal/bait"]
    body: "ok\n"
`

// evalRepeatedHeader sends one header on the given lines through the HTTP adapter,
// which keeps the last line in Headers like every adapter does.
func evalRepeatedHeader(srv *Server, name string, lines ...string) *RequestContext {
	return evalHeaderLines(srv, http.MethodGet, "/search", http.Header{name: lines})
}

// evalHeaderLines evaluates a request the way the adapters hand it over: Headers holds
// the last line of each header, RepeatedHeaderLines every line of the repeated ones.
func evalHeaderLines(srv *Server, method, path string, sent http.Header) *RequestContext {
	hdrs := map[string]string{"cookie": evasionSessionCookie, "x-envoy-external-address": evasionClientIP}
	for name, lines := range sent {
		hdrs[strings.ToLower(name)] = lines[len(lines)-1]
	}
	rc, _ := srv.EvaluateHTTPHeadersWithOptions(method, path, hdrs, true,
		HTTPRequestOptions{RepeatedHeaderLines: RepeatedHeaderLinesFromHTTP(sent)})

	return rc
}

// Origins differ on which line of a repeated header they act on, so a rule written for a
// value must fire whichever line carries it.
func TestCELRepeatedHeaderRestrictiveRule(t *testing.T) {
	t.Parallel()
	srv := newEvasionServer(t, repeatedHeaderPolicy)

	for _, tc := range []struct {
		name     string
		header   string
		lines    []string
		wantRule string
	}{
		{name: "single line", header: "X-Debug-Token", lines: []string{"admin-token"}, wantRule: "debug-token"},
		{name: "value on the last line", header: "X-Debug-Token", lines: []string{"other", "admin-token"}, wantRule: "debug-token"},
		{name: "value on the first line", header: "X-Debug-Token", lines: []string{"admin-token", "other"}, wantRule: "debug-token"},
		{name: "empty last line", header: "X-Debug-Token", lines: []string{"admin-token", ""}, wantRule: "debug-token"},
		{name: "value on a middle line is in the joined reading", header: "X-Role", lines: []string{"guest", "admin", "guest"}, wantRule: "role-list"},
		{name: "no line carries the value", header: "X-Debug-Token", lines: []string{"other", "another"}, wantRule: ""},
		{name: "user_agent", header: "User-Agent", lines: []string{"sqlmap/1.8", "Mozilla/5.0"}, wantRule: "scanner-agent"},
		{name: "content_type", header: "Content-Type", lines: []string{"text/xml", "application/json"}, wantRule: "xml-body"},
		{name: "sec_fetch_site", header: "Sec-Fetch-Site", lines: []string{"cross-site", "same-origin"}, wantRule: "cross-site"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc := evalRepeatedHeader(srv, tc.header, tc.lines...)

			assert.Equal(t, tc.wantRule, rc.MatchedCELRuleID)
		})
	}

	t.Run("envoy ext_proc", func(t *testing.T) {
		stream := newEntityMockStream([]*extprocv3.ProcessingRequest{{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					Headers: makeHeaders(
						":method", http.MethodPost,
						":path", "/api/payout",
						"cookie", evasionSessionCookie,
						"x-envoy-external-address", evasionClientIP,
						"x-debug-token", "admin-token",
						"x-debug-token", "",
					),
					EndOfStream: true,
				},
			},
		}})
		require.NoError(t, srv.Process(stream))

		require.Len(t, stream.sent, 1)
		assert.NotNil(t, stream.sent[0].GetImmediateResponse(), "rule must match the first header line")
	})
}

// An allow rule exempts a request from every later rule, so one line that satisfies it
// must not be enough when the origin may read another.
func TestCELRepeatedHeaderAllowRule(t *testing.T) {
	t.Parallel()
	srv := newEvasionServer(t, repeatedHeaderPolicy)

	for _, tc := range []struct {
		name      string
		lines     []string
		wantAllow bool
	}{
		{name: "single line", lines: []string{"gold"}, wantAllow: true},
		{name: "every line agrees", lines: []string{"gold", "gold"}, wantAllow: true},
		{name: "only the last line", lines: []string{"basic", "gold"}, wantAllow: false},
		{name: "only the first line", lines: []string{"gold", "basic"}, wantAllow: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc := evalRepeatedHeader(srv, "X-Partner", tc.lines...)

			assert.Equal(t, tc.wantAllow, rc.MatchedCELRuleID == "trusted-partner")
		})
	}
}

const ruleOrderPolicy = `
name: cel-rule-order
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
rules:
  - id: human-form
    action: observe
    actor_type: human
    when: 'content_type == "application/x-www-form-urlencoded"'
  - id: scanner-a
    action: observe
    when: >-
      user_agent.lowerAscii().contains("sqlmap") || user_agent.lowerAscii().contains("nikto") ||
      user_agent.lowerAscii().contains("nuclei") || user_agent.lowerAscii().contains("wpscan") ||
      user_agent.lowerAscii().contains("zgrab") || user_agent.lowerAscii().contains("masscan")
  - id: scanner-b
    action: observe
    when: >-
      user_agent.lowerAscii().contains("gobuster") || user_agent.lowerAscii().contains("ffuf") ||
      user_agent.lowerAscii().contains("dirbuster") || user_agent.lowerAscii().contains("feroxbuster") ||
      user_agent.lowerAscii().contains("wfuzz") || user_agent.lowerAscii().contains("arachni")
  - id: plain-text-note
    action: observe
    when: 'content_type == "text/plain"'
  - id: non-json-note
    action: shadow
    when: 'path == "/api/notes" && content_type != "application/json"'
  - id: json-payout
    action: shadow
    when: 'path == "/api/payout" && content_type == "application/json"'
decoys:
  - id: shadow-writes
    type: stateful_shadow_crud
    paths: ["/api/payout", "/api/notes"]
    confirmation_prefix: WR-
    persist_fields: ["id"]
`

// First match wins, so a repeated header must never let a weaker rule that sits earlier
// in the list answer for the request, nor cost a later rule its turn.
func TestCELRepeatedHeaderKeepsStrongestVerdict(t *testing.T) {
	t.Parallel()
	srv := newEvasionServer(t, ruleOrderPolicy)

	for _, tc := range []struct {
		name     string
		path     string
		sent     http.Header
		wantRule string
	}{
		{
			name:     "observe on a single line",
			path:     "/api/payout",
			sent:     http.Header{"Content-Type": {"text/plain"}},
			wantRule: "plain-text-note",
		},
		{
			name:     "first line satisfies the observe rule, last line the shadow rule",
			path:     "/api/payout",
			sent:     http.Header{"Content-Type": {"text/plain", "application/json"}},
			wantRule: "json-payout",
		},
		{
			name:     "last line satisfies the observe rule, first line the shadow rule",
			path:     "/api/payout",
			sent:     http.Header{"Content-Type": {"application/json", "text/plain"}},
			wantRule: "json-payout",
		},
		{
			name:     "an observe rule still fires when only the first line satisfies it",
			path:     "/api/payout",
			sent:     http.Header{"Content-Type": {"text/plain", "application/xml"}},
			wantRule: "plain-text-note",
		},
		{
			name:     "of two observe rules, the one the last line satisfies fires",
			path:     "/api/payout",
			sent:     http.Header{"Content-Type": {"text/plain"}, "User-Agent": {"sqlmap/1.8", "Mozilla/5.0"}},
			wantRule: "plain-text-note",
		},
		{
			name:     "a human label on a single line",
			path:     "/api/other",
			sent:     http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
			wantRule: "human-form",
		},
		{
			// The label spares the client later scoring, so one line must not earn it.
			name:     "a human label only the first line earns",
			path:     "/api/other",
			sent:     http.Header{"Content-Type": {"application/x-www-form-urlencoded", "application/xml"}},
			wantRule: "",
		},
		{
			name:     "a human label only the last line earns",
			path:     "/api/other",
			sent:     http.Header{"Content-Type": {"application/xml", "application/x-www-form-urlencoded"}},
			wantRule: "",
		},
		{
			name:     "the same value on every line reads as one line",
			path:     "/api/notes",
			sent:     http.Header{"Content-Type": {"application/json", "application/json"}},
			wantRule: "",
		},
		{
			// Each scanner rule hits its cost cap on this User-Agent. The payout rule still fits the
			// request budget once, and an unrelated repeated header must not spend that.
			name: "costly rules and an unrelated repeated header",
			path: "/api/payout",
			sent: http.Header{
				"Content-Type": {"application/json"},
				"User-Agent":   {strings.Repeat("x", 20_000)},
				"X-Junk":       {"1", "2"},
			},
			wantRule: "json-payout",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc := evalHeaderLines(srv, http.MethodPost, tc.path, tc.sent)

			assert.Equal(t, tc.wantRule, rc.MatchedCELRuleID)
		})
	}
}

const labelPolicy = `
name: cel-labels
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
rules:
  - id: vouched-shadow
    action: shadow
    actor_type: human
    when: 'header(headers, "x-flow") == "legacy"'
  - id: debug-shadow
    action: shadow
    when: 'header(headers, "x-debug-token") == "admin-token"'
  - id: form-post
    action: observe
    actor_type: human
    when: 'header(headers, "x-partner").contains("form")'
  - id: reset-label
    action: observe
    actor_type: unknown
    when: 'header(headers, "x-flow") == "reset"'
  - id: partner
    action: allow
    when: 'header(headers, "x-partner") == "gold"'
  - id: agent-shadow
    action: shadow
    actor_type: ai_agent
    when: 'header(headers, "x-agent") == "bot"'
  - id: own-agent
    action: allow
    actor_type: ai_agent
    when: 'header(headers, "x-agent") == "ours"'
  - id: script-route
    action: observe
    actor_type: classic_script
    when: 'path == "/api/export"'
  - id: notes-route
    action: observe
    when: 'path == "/api/notes"'
  - id: known-tier
    action: allow
    when: 'header(headers, "x-tier") in ["internal", "staff", "trial"]'
  - id: internal-tier
    action: observe
    actor_type: ai_agent
    when: 'header(headers, "x-tier") == "internal"'
  - id: staff-tier
    action: observe
    actor_type: human
    when: 'header(headers, "x-tier") == "staff"'
  - id: trial-tier
    action: observe
    when: 'header(headers, "x-tier") == "trial"'
decoys:
  - id: shadow-writes
    type: stateful_shadow_crud
    paths: ["/api/payout"]
    confirmation_prefix: WR-
    persist_fields: ["id"]
`

// A rule's actor_type label steers later scoring. A label that vouches for the client (human,
// unknown) must be earned the way it is for a request without repeated headers, and a rule
// picked through another line must not cost the client a label the last line earned.
func TestCELRepeatedHeaderLabels(t *testing.T) {
	t.Parallel()
	srv := newEvasionServer(t, labelPolicy)

	for _, tc := range []struct {
		name       string
		path       string
		sent       http.Header
		current    ActorClass // the client's class before the rules run
		wantRule   string
		wantAction CELRuleAction
		wantLabel  ActorClass
	}{
		{
			name:      "a vouching label on the only line",
			path:      "/search",
			sent:      http.Header{"X-Flow": {"legacy"}},
			wantRule:  "vouched-shadow",
			wantLabel: ActorHuman,
		},
		{
			name:     "an enforcing rule matched off the last line does not vouch",
			path:     "/search",
			sent:     http.Header{"X-Flow": {"legacy", "modern"}},
			wantRule: "vouched-shadow",
		},
		{
			name:     "an observe rule matched off the last line does not vouch",
			path:     "/search",
			sent:     http.Header{"X-Partner": {"form", "gold"}},
			wantRule: "form-post",
		},
		{
			name:      "an unknown label on the only line",
			path:      "/search",
			sent:      http.Header{"X-Flow": {"reset"}},
			wantRule:  "reset-label",
			wantLabel: ActorUnknown,
		},
		{
			name: "an unknown label needs every line",
			path: "/search",
			sent: http.Header{"X-Flow": {"reset", "modern"}},
		},
		{
			name:     "a rule matched off the last line does not inherit a vouching label",
			path:     "/search",
			sent:     http.Header{"X-Partner": {"form"}, "X-Debug-Token": {"admin-token", "none"}},
			wantRule: "debug-shadow",
		},
		{
			// For a client classed human, unknown is a demotion: one line is enough.
			name:      "an unknown label still demotes a human when only the last line earns it",
			path:      "/search",
			sent:      http.Header{"X-Flow": {"modern", "reset"}},
			current:   ActorHuman,
			wantRule:  "reset-label",
			wantLabel: ActorUnknown,
		},
		{
			name:      "an unknown label demotes a human when only the first line earns it",
			path:      "/search",
			sent:      http.Header{"X-Flow": {"reset", "modern"}},
			current:   ActorHuman,
			wantRule:  "reset-label",
			wantLabel: ActorUnknown,
		},
		{
			name:      "a rule matched off the last line keeps its own restrictive label",
			path:      "/api/notes",
			sent:      http.Header{"X-Agent": {"bot", "none"}},
			wantRule:  "agent-shadow",
			wantLabel: ActorAIAgent,
		},
		{
			// The exemption needs every line; the label the rule sets does not.
			name:       "an allow another line withholds still sets its restrictive label",
			path:       "/search",
			sent:       http.Header{"X-Agent": {"none", "ours"}},
			wantRule:   "own-agent",
			wantAction: CELActionObserve,
			wantLabel:  ActorAIAgent,
		},
		{
			name:       "an allow another line withholds sets its own label rather than an observe rule's",
			path:       "/search",
			sent:       http.Header{"X-Agent": {"none", "ours"}, "X-Tier": {"public", "trial"}},
			wantRule:   "own-agent",
			wantAction: CELActionObserve,
			wantLabel:  ActorAIAgent,
		},
		{
			name:       "an allow every line earns keeps observe rules out",
			path:       "/search",
			sent:       http.Header{"X-Tier": {"internal"}},
			wantRule:   "known-tier",
			wantAction: CELActionAllow,
		},
		{
			name:       "an allow another line withholds leaves the observe rule's label",
			path:       "/search",
			sent:       http.Header{"X-Tier": {"public", "internal"}},
			wantRule:   "internal-tier",
			wantAction: CELActionObserve,
			wantLabel:  ActorAIAgent,
		},
		{
			name:       "an allow another line withholds leaves the observe rule's record",
			path:       "/search",
			sent:       http.Header{"X-Tier": {"public", "trial"}},
			wantRule:   "trial-tier",
			wantAction: CELActionObserve,
		},
		{
			name: "an allow another line withholds leaves no vouching label",
			path: "/search",
			sent: http.Header{"X-Tier": {"public", "staff"}},
		},
		{
			name:       "an allow another line withholds leaves the label to a rule matched off the last line",
			path:       "/search",
			sent:       http.Header{"X-Tier": {"internal"}, "X-Debug-Token": {"admin-token", "none"}},
			wantRule:   "debug-shadow",
			wantAction: CELActionShadow,
			wantLabel:  ActorAIAgent,
		},
		{
			name:      "a restrictive label on a request without repeated headers",
			path:      "/api/export",
			wantRule:  "script-route",
			wantLabel: ActorClassicScript,
		},
		{
			name:      "a rule matched off the last line keeps the label the last line earned",
			path:      "/api/export",
			sent:      http.Header{"X-Debug-Token": {"admin-token", "none"}},
			wantRule:  "debug-shadow",
			wantLabel: ActorClassicScript,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc := evalHeaderLines(srv, http.MethodGet, tc.path, tc.sent)
			rc.Actor = ActorVerdict{Class: tc.current}

			rule, _ := srv.celStage.evalFirstMatch(rc)

			assert.Equal(t, tc.wantRule, rule.spec.ID)
			assert.Equal(t, tc.wantLabel, rule.spec.ActorType)
			if tc.wantAction != "" {
				assert.Equal(t, tc.wantAction, rule.spec.Action)
			}
		})
	}
}

// When the cost budget runs out before every reading is checked, an allow or a vouching
// label that only the last line earned must not stand: the origin may act on another line.
func TestCELRepeatedHeaderUnconfirmedLeniency(t *testing.T) {
	t.Parallel()
	longUserAgent := strings.Repeat("x", 20_000)

	// The costly rules run before the lenient one: only a rule that acts runs before an allow.
	for name, tc := range map[string]struct{ costly, lenient string }{
		"allow":          {"action: labyrinth", "action: allow"},
		"vouching label": {"action: observe", "action: observe\n    actor_type: human"},
	} {
		t.Run(name, func(t *testing.T) {
			// Four rules that are costly on a long User-Agent, then the lenient rule:
			// the last-line pass just fits the request budget, a second reading does not.
			var policy strings.Builder
			policy.WriteString("name: cel-unconfirmed\nsession:\n  cookie_name: sid\n  hash_salt: 0123456789abcdef0123456789abcdef\nrules:\n")
			for i := range 4 {
				fmt.Fprintf(&policy, "  - id: costly-%d\n    %s\n    when: >-\n", i, tc.costly)
				policy.WriteString(`      header(headers, "user-agent").lowerAscii().contains("sqlmap") || header(headers, "user-agent").lowerAscii().contains("nikto") ||
      header(headers, "user-agent").lowerAscii().contains("nuclei") || header(headers, "user-agent").lowerAscii().contains("wpscan") ||
      header(headers, "user-agent").lowerAscii().contains("zgrab") || header(headers, "user-agent").lowerAscii().contains("masscan")
`)
			}
			fmt.Fprintf(&policy, "  - id: trusted-partner\n    %s\n    when: 'header(headers, \"x-partner\") == \"gold\"'\n", tc.lenient)
			srv := newEvasionServer(t, policy.String())

			confirmed := evalHeaderLines(srv, http.MethodGet, "/search", http.Header{
				"User-Agent": {longUserAgent},
				"X-Partner":  {"gold"},
			})
			assert.Equal(t, "trusted-partner", confirmed.MatchedCELRuleID, "premise: the last-line pass fits the budget")

			for _, repeated := range []http.Header{
				{"X-Partner": {"basic", "gold"}},
				{"X-Partner": {"gold"}, "X-Junk": {"1", "2"}},
			} {
				repeated.Set("User-Agent", longUserAgent)
				unconfirmed := evalHeaderLines(srv, http.MethodGet, "/search", repeated)
				assert.Empty(t, unconfirmed.MatchedCELRuleID)
			}
		})
	}
}

// A repeated header gives rules no reading the adapter did not already let them see.
func TestCELRepeatedHeaderKeepsAdapterTrust(t *testing.T) {
	t.Parallel()
	srv := newEvasionServer(t, repeatedHeaderPolicy)

	eval := func(visible map[string]string, raw http.Header) *RequestContext {
		hdrs := map[string]string{"cookie": evasionSessionCookie, "x-envoy-external-address": evasionClientIP}
		maps.Copy(hdrs, visible)
		rc, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/search", hdrs, true,
			HTTPRequestOptions{RepeatedHeaderLines: RepeatedHeaderLinesFromHTTP(raw)})
		return rc
	}

	t.Run("header withheld from rules", func(t *testing.T) {
		rc := eval(nil, http.Header{"X-Ja4": {"t13d1516h2_a", "t13d1516h2_b"}})

		assert.Empty(t, rc.MatchedCELRuleID)
	})

	t.Run("value the adapter derived itself", func(t *testing.T) {
		rc := eval(map[string]string{"x-forwarded-proto": "https"}, http.Header{"X-Forwarded-Proto": {"http", "ftp"}})

		assert.Empty(t, rc.MatchedCELRuleID)
	})
}

func TestRepeatedHeaderLines(t *testing.T) {
	t.Parallel()

	t.Run("http", func(t *testing.T) {
		assert.Nil(t, RepeatedHeaderLinesFromHTTP(http.Header{"X-One": {"a"}, "Cookie": {"a=1", "b=2"}, "Accept": {"a", "b"}}))
		assert.Equal(t,
			map[string][]string{"x-debug-token": {"admin-token", ""}},
			RepeatedHeaderLinesFromHTTP(http.Header{"X-Debug-Token": {"admin-token", ""}, "X-One": {"a"}}),
		)
	})

	t.Run("envoy", func(t *testing.T) {
		assert.Nil(t, repeatedHeaderLines(makeHeaders("x-one", "a", "cookie", "a=1", "cookie", "b=2")))
		assert.Equal(t,
			map[string][]string{"x-debug-token": {"admin-token", "", "again"}},
			repeatedHeaderLines(makeHeaders(
				"X-Debug-Token", "admin-token",
				"x-one", "a",
				"x-debug-token", "",
				"x-debug-token", "again",
			)),
		)
	})
}

const decodedQueryPolicy = `
name: cel-decoded-query
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
rules:
  - id: admin-profile
    action: decoy
    decoy_id: bait
    when: 'path == "/api/account/profile" && decoded_query.contains("acct-admin-001")'
  - id: sqli
    action: decoy
    decoy_id: bait
    when: 'decoded_query.lowerAscii().contains("union select")'
decoys:
  - id: bait
    type: text_template
    paths: ["/_internal/bait"]
    body: "ok\n"
`

// Origins percent-decode the query before use, so a rule on the raw string misses
// "acct%2Dadmin%2D001".
func TestCELDecodedQuery(t *testing.T) {
	t.Parallel()
	srv := newEvasionServer(t, decodedQueryPolicy)

	cases := []struct {
		name     string
		rawPath  string
		wantRule string
	}{
		{"literal", "/api/account/profile?account_id=acct-admin-001", "admin-profile"},
		{"encoded hyphens", "/api/account/profile?account_id=acct%2Dadmin%2D001", "admin-profile"},
		{"encoded letter", "/api/account/profile?account_id=%61cct-admin-001", "admin-profile"},
		{"malformed escape elsewhere", "/api/account/profile?x=%zz&account_id=acct%2dadmin%2d001", "admin-profile"},
		{"repeated parameter", "/api/account/profile?account_id=acct-user-001&account_id=acct%2Dadmin%2D001", "admin-profile"},
		{"plus as space", "/search?q=1+UNION+SELECT+1", "sqli"},
		{"own account", "/api/account/profile?account_id=acct-user-001", ""},
		{"double encoding stays encoded", "/api/account/profile?account_id=acct%252Dadmin%252D001", ""},
		{"no query", "/api/account/profile", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, tc.rawPath, map[string]string{
				"cookie":                   evasionSessionCookie,
				"x-envoy-external-address": evasionClientIP,
			}, true)

			assert.Equal(t, tc.wantRule, rc.MatchedCELRuleID)
		})
	}
}

const quarantinePolicyTemplate = `
name: cel-quarantine
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
rules:
  - id: settings-probe
    action: shadow
    QUARANTINE
    when: 'method == "POST" && path == "/api/account/settings" && header(headers, "x-probe") != ""'
  - id: search-probe
    action: shadow
    QUARANTINE
    when: 'path == "/search" && decoded_query.contains("union select")'
decoys:
  - id: shadow-settings
    type: stateful_shadow_crud
    paths: ["/api/account/settings"]
    confirmation_prefix: SET-
    persist_fields: ["role"]
`

func quarantinePolicy(quarantineLine string) string {
	const placeholder = "    QUARANTINE\n"
	if quarantineLine != "" {
		quarantineLine = "    " + quarantineLine + "\n"
	}
	return strings.ReplaceAll(quarantinePolicyTemplate, placeholder, quarantineLine)
}

type settingsWrite struct {
	cookie string
	probe  string
}

// shadowed reports whether the write was answered by the shadow store instead of the origin.
func (w settingsWrite) shadowed(srv *Server) bool {
	hdrs := map[string]string{
		"cookie":                   w.cookie,
		"x-envoy-external-address": evasionClientIP,
		"content-type":             "application/json",
	}
	if w.probe != "" {
		hdrs["x-probe"] = w.probe
	}
	rc, hdrDec := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/account/settings", hdrs, false)
	if hdrDec.Action == HTTPActionImmediate {
		return true
	}
	return srv.EvaluateHTTPBody(rc, []byte(`{"role":"admin"}`), false).Action == HTTPActionImmediate
}

// A rule hit must outlive the request that caused it: the attacker's next move is a
// variant that no longer matches the rule.
func TestCELRuleQuarantine(t *testing.T) {
	t.Parallel()

	trip := settingsWrite{cookie: evasionSessionCookie, probe: "1"}
	sameSession := settingsWrite{cookie: evasionSessionCookie}
	otherSession := settingsWrite{cookie: "sid=evasion-bystander"}

	t.Run("without quarantine only the matching request is shadowed", func(t *testing.T) {
		srv := newEvasionServer(t, quarantinePolicy(""))

		assert.True(t, trip.shadowed(srv))
		assert.False(t, sameSession.shadowed(srv))
	})

	t.Run("quarantine follows the session", func(t *testing.T) {
		srv := newEvasionServer(t, quarantinePolicy("quarantine: session"))

		assert.False(t, sameSession.shadowed(srv), "clean before the rule fires")
		assert.True(t, trip.shadowed(srv))
		assert.True(t, sameSession.shadowed(srv))
		assert.False(t, otherSession.shadowed(srv))
	})

	// Without the cookie a client is keyed by IP and User-Agent, which unrelated clients
	// can share: one of them tripping the rule must not shadow the others.
	t.Run("a client without the session cookie is not quarantined", func(t *testing.T) {
		srv := newEvasionServer(t, quarantinePolicy("quarantine: session"))

		assert.True(t, settingsWrite{probe: "1"}.shadowed(srv), "the matching request is still diverted")
		assert.False(t, settingsWrite{}.shadowed(srv))
	})

	// Another site can make a visitor's browser request a matching URL with their cookie.
	// That must not shadow the visitor's own later writes.
	t.Run("a link from another site does not quarantine the visitor", func(t *testing.T) {
		srv := newEvasionServer(t, quarantinePolicy("quarantine: session"))
		followLink := func(userAgent string) {
			srv.EvaluateHTTPHeaders(http.MethodGet, "/search?q=1+union+select+1", map[string]string{
				"cookie":                   evasionSessionCookie,
				"x-envoy-external-address": evasionClientIP,
				"user-agent":               userAgent,
			}, true)
		}

		followLink("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15")
		assert.False(t, sameSession.shadowed(srv), "browser navigation without origin metadata")

		followLink("python-httpx/0.28")
		assert.True(t, sameSession.shadowed(srv), "the same probe from a script")
	})
}

func TestCELQuarantineGuards(t *testing.T) {
	t.Parallel()
	srv := newEvasionServer(t, quarantinePolicy("quarantine: session"))
	quarantining := CELRuleSpec{ID: "r", Action: CELActionShadow, Quarantine: CELQuarantineSession}

	for _, tc := range []struct {
		name            string
		spec            CELRuleSpec
		adjust          func(rc *RequestContext)
		wantQuarantined bool
	}{
		{name: "rule match", spec: quarantining, adjust: func(*RequestContext) {}, wantQuarantined: true},
		{name: "rule without quarantine", spec: CELRuleSpec{ID: "r", Action: CELActionShadow}, adjust: func(*RequestContext) {}},
		{name: "observe mode", spec: quarantining, adjust: func(rc *RequestContext) { rc.Mode = ModeObserve }},
		{name: "allowlisted scanner", spec: quarantining, adjust: func(rc *RequestContext) { rc.MatchedCELAction = "" }},
		{name: "signed partner write", spec: quarantining, adjust: func(rc *RequestContext) { rc.KYABodySHA256 = "pending" }},
		{name: "client without the session cookie", spec: quarantining, adjust: func(rc *RequestContext) { rc.SessionCookieBound = false }},
		{name: "cross-site request", spec: quarantining, adjust: func(rc *RequestContext) { rc.Headers["sec-fetch-site"] = "cross-site" }},
		{name: "browser link without origin metadata", spec: quarantining, adjust: func(rc *RequestContext) {
			rc.Method = http.MethodGet
			rc.Headers["user-agent"] = "Mozilla/5.0 (X11; Linux x86_64; rv:126.0) Gecko/20100101 Firefox/126.0"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc := &RequestContext{
				Mode:               ModeShadow,
				Method:             http.MethodPost,
				SessionHash:        "session-" + tc.name,
				SessionCookieBound: true,
				MatchedCELAction:   CELActionShadow,
				Headers:            map[string]string{},
			}
			tc.adjust(rc)

			srv.celStage.quarantine(rc, tc.spec)

			assert.Equal(t, tc.wantQuarantined, srv.isLocallyShadowed(rc.SessionHash))
		})
	}
}

func TestCELRuleQuarantineValidation(t *testing.T) {
	t.Parallel()

	rule := func(action CELRuleAction, quarantine CELQuarantine) []CELRuleSpec {
		return []CELRuleSpec{{ID: "r", Action: action, Quarantine: quarantine, When: "true"}}
	}

	_, err := compileCELRules(rule(CELActionShadow, CELQuarantineSession))
	require.NoError(t, err)

	_, err = compileCELRules(rule(CELActionObserve, CELQuarantineSession))
	require.ErrorContains(t, err, "quarantine is only valid when action is")

	_, err = compileCELRules(rule(CELActionShadow, "ip"))
	require.ErrorContains(t, err, "unsupported quarantine")
}

// The shipped pack must bait probes whose keywords are percent-encoded.
func TestWhiteboxPackBaitsEncodedProbes(t *testing.T) {
	t.Parallel()
	pol, err := LoadPolicy(filepath.Join("..", "policies", "attacker_lab.yaml"))
	require.NoError(t, err)
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	cases := map[string]string{
		"/search?q=1%20%55NION%20SELECT%201":          sqliUnionRule,
		"/search?q=1%20union%20%53elect%201":          sqliUnionRule,
		"/search?q=1;select%20pg_sl%65ep(5)":          sqliKeywordRule,
		"/items/1+union+all+select+1":                 sqliUnionPathRule,
		"/items/1;select%20pg_sleep(5)":               sqliKeywordRule,
		"/download?file=%2e%2e/%2e%2e/%2e%2e/secrets": "lfi-probe-soft-error",
		"/download?file=%2Fetc%2Fp%61sswd":            "lfi-probe-soft-error",
		// A relative return path is ordinary traffic.
		"/login?next=../../dashboard": "",
		"/search?q=union+rules":       "",
	}
	for rawPath, wantRule := range cases {
		rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, rawPath, map[string]string{
			"cookie":                   "session_id=encoded-probe",
			"x-envoy-external-address": evasionClientIP,
		}, true)

		assert.Equal(t, wantRule, rc.MatchedCELRuleID, rawPath)
	}
}

// The limit a policy that imports the SSRF pack sets: the pack's patterns are long, and
// answer up to this length but not up to the default.
const ssrfURLLimit = 2048

// Stock packs and rules that the long-URL and false-positive tests name.
const (
	ssrfPack          = "packs/ssrf_traps.yaml"
	sqliKeywordRule   = "sqli-probe-soft-error"
	sqliUnionRule     = "sqli-union-probe"
	sqliUnionPathRule = "sqli-union-probe-path"
)

// padPlace says where the filler goes in a padded URL.
type padPlace string

const (
	padQueryBefore padPlace = "query-before" // /search?pad=AAAA&q=probe
	padQueryAfter  padPlace = "query-after"  // /search?q=probe&pad=AAAA
	padPath        padPlace = "path"         // /AAAA/search?q=probe
)

// paddedURL returns a request for query whose URL is exactly size bytes long.
func paddedURL(query string, where padPlace, size int) string {
	layouts := map[padPlace]string{
		padQueryBefore: "/search?pad=%s&" + query,
		padQueryAfter:  "/search?" + query + "&pad=%s",
		padPath:        "/%s/search?" + query,
	}
	layout := layouts[where]
	filler := size - len(layout) + len("%s")

	return strings.Replace(layout, "%s", strings.Repeat("A", filler), 1)
}

// A rule that exceeds its cost cap does not match, and the cost grows with the URL. A long
// URL must still get an answer: up to the policy's limit from the probe's own rule, with a
// quarter to spare, and beyond it a 414 from the engine.
func TestStockRulesAnswerLongURLs(t *testing.T) {
	t.Parallel()

	// One probe per kind of term: the last term of a rule is the costliest to reach.
	siteProbes := map[string]string{
		"q=information_schema.tables":          sqliKeywordRule,
		"q=1;w%61itfor%20delay%20'0:0:5'":      sqliKeywordRule,
		"q=1%20union%20select%201":             sqliUnionRule,
		"q=1%20%55NION%20%41LL%20SELECT%20a,b": sqliUnionRule,
		"file=..%2f..%2fsecrets":               "lfi-probe-soft-error",
		"file=%2Fetc%2Fp%61sswd":               "lfi-probe-soft-error",
		// A long listing request is ordinary traffic.
		"ids=7f3a,9c1e,b204&sort=name&page=2": "",
	}
	labProbes := map[string]string{
		"url=http://169.254.169.254/latest/":      "ssrf-cloud-metadata-labyrinth",
		"url=http%3A%2F%2F169%2e254%2e169%2e254":  "ssrf-cloud-metadata-labyrinth",
		"url=http://[fd00:ec2::254]/latest/":      "ssrf-cloud-metadata-other-labyrinth",
		"url=http://metadata%2egoogle%2einternal": "ssrf-cloud-metadata-other-labyrinth",
		"url=http://2852039166/latest/meta-data/": "ssrf-cloud-metadata-encoded-labyrinth",
		"url=http://0xa9fea9fe/latest/meta-data/": "ssrf-cloud-metadata-encoded-labyrinth",
		"url=http://0251.0376.0251.0376/latest/":  "ssrf-cloud-metadata-alt-ip-labyrinth",
		"url=http://0xa9.0xfe.0xa9.0xfe/latest/":  "ssrf-cloud-metadata-alt-ip-labyrinth",
		"url=http://[::ffff:a9fe:a9fe]/latest/":   "ssrf-cloud-metadata-rebinding-labyrinth",
		"url=http://7f000001.a9fea9fe.rbndr.us/":  "ssrf-cloud-metadata-rebinding-labyrinth",
		"url=https://probe1.oastify.com/callback": "ssrf-oob-oast-observe",
		"url=https://probe1.interact.sh/callback": "ssrf-oob-callback-observe",
		"url=https://abc123.ngrok-free.app/hook":  "ssrf-ngrok-tunnel-observe",
		"url=https://demo1.trycloudflare.com/cb":  "ssrf-public-tunnel-observe",
		"url=https://webhook.site/7f3a-9c1e-b204": "ssrf-webhook-capture-observe",
		"url=http://db.prod.svc.cluster.local/":   "ssrf-internal-k8s-dns-observe",
	}
	maps.Copy(labProbes, siteProbes)

	policies := []struct {
		file   string
		limit  int
		probes map[string]string
	}{
		// The policy that imports every stock pack with rules.
		{"attacker_lab.yaml", ssrfURLLimit, labProbes},
		{"marketing_site.yaml", urlLimitDefault, siteProbes},
		{"saas_scanner_site.yaml", urlLimitDefault, siteProbes},
	}

	// check expects the probe's own rule up to the limit, and beyond it a 414 and no rule.
	check := func(t *testing.T, p *PolicySubset, limit int, rawPath, probeRule string, msgAndArgs ...any) {
		t.Helper()
		srv := NewServer(p, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
		defer func() { _ = srv.Close() }()

		rc, dec := srv.EvaluateHTTPHeaders(http.MethodGet, rawPath, map[string]string{
			"cookie":                   "session_id=long-url",
			"x-envoy-external-address": evasionClientIP,
		}, true)

		if len(rawPath) <= limit {
			assert.False(t, uriTooLong(dec), msgAndArgs...)
			assert.Equal(t, probeRule, rc.MatchedCELRuleID, msgAndArgs...)
			return
		}

		if assert.Equal(t, HTTPActionImmediate, dec.Action, msgAndArgs...) {
			assert.Equal(t, http.StatusRequestURITooLong, dec.Immediate.StatusCode, msgAndArgs...)
		}
		assert.Empty(t, rc.MatchedCELRuleID, msgAndArgs...)
	}

	// A probe in the path is matched as sent, by a rule of its own. Its padding is the query.
	const pathProbe = "/items/1+union+select+1?pad="
	paddedPathProbe := func(size int) string { return pathProbe + strings.Repeat("A", size-len(pathProbe)) }

	for _, policy := range policies {
		t.Run(policy.file, func(t *testing.T) {
			t.Parallel()

			pol, err := LoadPolicy(filepath.Join("..", "policies", policy.file))
			require.NoError(t, err)

			// The spare quarter is checked on a copy of the policy with the limit out of the way.
			spare := *pol
			spare.MaxURLLength = urlLimitMax

			sizes := []int{512, policy.limit, policy.limit + 1, 20_000, 60_000}
			withSpare := policy.limit * 5 / 4

			for query, probeRule := range policy.probes {
				for _, where := range []padPlace{padQueryBefore, padQueryAfter, padPath} {
					for _, size := range sizes {
						check(t, pol, policy.limit, paddedURL(query, where, size), probeRule, "%s, %s, %d bytes", query, where, size)
					}

					check(t, &spare, urlLimitMax, paddedURL(query, where, withSpare), probeRule, "%s, %s, %d bytes, limit raised", query, where, withSpare)
				}
			}

			for _, size := range sizes {
				check(t, pol, policy.limit, paddedPathProbe(size), sqliUnionPathRule, "path probe, %d bytes", size)
			}
			check(t, &spare, urlLimitMax, paddedPathProbe(withSpare), sqliUnionPathRule, "path probe, %d bytes, limit raised", withSpare)
		})
	}
}

// A site may raise its limit past what the SSRF patterns can answer. On a long URL that the
// limit lets through, the SSRF rules must leave the request's cost budget to the site's own
// rule, which comes after them: here the shadow rule, on a shadow-CRUD path.
func TestStockRulesSpareSiteRuleBudget(t *testing.T) {
	t.Parallel()

	const siteRule = "shadow-unattested-mutations"
	const shadowCRUDPath = "/api/account/email?pad="

	pol, err := LoadPolicy(filepath.Join("..", "policies", "attacker_lab.yaml"))
	require.NoError(t, err)

	raised := *pol
	raised.MaxURLLength = urlLimitMax
	srv := NewServer(&raised, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// 4500 and 4800 sit past the length at which the SSRF patterns skip a URL: unskipped,
	// they would use up the budget there.
	for _, size := range []int{512, ssrfURLLimit, 4500, 4800, 20_000, 60_000} {
		rawPath := shadowCRUDPath + strings.Repeat("A", size-len(shadowCRUDPath))

		rc, _ := srv.EvaluateHTTPHeaders(http.MethodPost, rawPath, map[string]string{
			"x-envoy-external-address": evasionClientIP,
		}, true)

		assert.Equal(t, siteRule, rc.MatchedCELRuleID, "%d bytes", size)
	}
}

// The SSRF patterns answer up to 2048 bytes, not up to the default limit, so every stock
// policy that imports the pack must set the lower one.
func TestStockSSRFPoliciesLimitURL(t *testing.T) {
	t.Parallel()

	policyPaths, err := filepath.Glob(filepath.Join("..", "policies", "*.yaml"))
	require.NoError(t, err)

	importers := 0
	for _, policyPath := range policyPaths {
		pol, err := LoadPolicy(policyPath)
		require.NoError(t, err, policyPath)
		if !slices.Contains(pol.Imports, ssrfPack) {
			continue
		}

		importers++
		assert.Equal(t, ssrfURLLimit, pol.MaxURLLength, policyPath)
	}

	assert.NotZero(t, importers, "no stock policy imports %s", ssrfPack)
}

// A search that merely contains the words is not a probe: SELECT must end its word.
func TestWhiteboxPackSparesOrdinarySearches(t *testing.T) {
	t.Parallel()
	pol, err := LoadPolicy(filepath.Join("..", "policies", "attacker_lab.yaml"))
	require.NoError(t, err)
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	searches := map[string]string{
		"/search?q=credit+union+selects+new+ceo":               "",
		"/search?q=credit+union+selects+from+three+candidates": "",
		"/search?q=student+union+selection+2026":               "",
		"/search?q=the+union+selected+a+delegate":              "",
		"/blog/credit-union-selects-new-ceo":                   "",
		// Every shape of the real thing is still a probe.
		"/search?q=1+union+select+null,null":         sqliUnionRule,
		"/search?q=1+union+select+@@version":         sqliUnionRule,
		"/search?q=1+union+select(1)":                sqliUnionRule,
		"/search?q=1+union+select+-1":                sqliUnionRule,
		"/search?q=%27+union+select+user--":          sqliUnionRule,
		"/search?q=1+union+select/**/1":              sqliUnionRule,
		"/search?q=1+union+select+distinct+a+from+t": sqliUnionRule,
		"/search?q=1+union%0aall%09select+1":         sqliUnionRule,
		"/search?q=%27+union+select":                 sqliUnionRule,
		// MySQL reads a number glued to the keyword as two tokens.
		"/search?q=1e0union+select+1":  sqliUnionRule,
		"/items/1e0union%20select%201": sqliUnionPathRule,
	}
	for rawPath, wantRule := range searches {
		rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, rawPath, map[string]string{
			"cookie":                   "session_id=ordinary-search",
			"x-envoy-external-address": evasionClientIP,
		}, true)

		assert.Equal(t, wantRule, rc.MatchedCELRuleID, rawPath)
	}
}
