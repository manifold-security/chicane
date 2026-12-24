package processor

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// What max_url_length must enforce, stated apart from the engine's own constants.
const (
	urlLimitDefault = 8192
	urlLimitMin     = 512
	urlLimitMax     = 65536
	urlLimitSet     = 600 // the limit the test policy sets
)

const (
	urlLimitSearchRule = "search-probe"
	urlLimitWriteRule  = "settings-write"
	urlLimitWriteRoute = "/api/account/settings"
	urlLimitScannerIP  = "203.0.113.9"
	urlLimitEvent      = "url_too_long"
)

const urlLimitPolicyTemplate = `
name: url-length-limit
LIMIT
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
routing:
  protected_writes:
    - method: POST
      path: /api/account/settings
      action: update_settings
      require_form_render: false
scanner_allowlist:
  cidrs: ["203.0.113.9/32"]
rules:
  - id: search-probe
    action: decoy
    decoy_id: bait
    when: 'path == "/search"'
  - id: settings-write
    action: shadow
    when: 'method == "POST" && is_protected'
decoys:
  - id: bait
    type: text_template
    paths: ["/_internal/bait"]
    body: "ok\n"
`

// urlLimitPolicy returns the test policy with the given top-level line, e.g.
// "max_url_length: 600", or without one when the line is empty.
func urlLimitPolicy(limitLine string) string {
	const placeholder = "LIMIT\n"
	if limitLine != "" {
		limitLine += "\n"
	}

	return strings.Replace(urlLimitPolicyTemplate, placeholder, limitLine, 1)
}

// urlLimitLine is the policy line that sets the limit to n bytes.
func urlLimitLine(n int) string {
	return fmt.Sprintf("max_url_length: %d", n)
}

func newURLLimitServer(t *testing.T, limitLine string, mode Mode, logger *slog.Logger) *Server {
	t.Helper()
	pol, err := loadPolicyFromYAML(t, urlLimitPolicy(limitLine))
	require.NoError(t, err)

	srv := NewServer(pol, logger, Options{Mode: mode})
	t.Cleanup(func() { _ = srv.Close() })

	return srv
}

// sizedURL pads path with a query to exactly size bytes, e.g. "/search?pad=AAAA".
func sizedURL(path string, size int) string {
	prefix := path + "?pad="

	return prefix + strings.Repeat("A", size-len(prefix))
}

// evalSizedURL evaluates a request of the given URL size from an address the adapter resolved
// itself, which is the only kind the scanner allowlist trusts.
func evalSizedURL(srv *Server, method, path string, size int, clientIP string) (*RequestContext, HTTPDecision) {
	hdrs := map[string]string{"cookie": evasionSessionCookie}

	return srv.EvaluateHTTPHeadersWithOptions(method, sizedURL(path, size), hdrs, true,
		HTTPRequestOptions{ClientIP: clientIP, ClientIPResolved: true})
}

// uriTooLong reports whether the request was answered with 414 by the limit itself.
func uriTooLong(dec HTTPDecision) bool {
	return dec.Action == HTTPActionImmediate && dec.Immediate.StatusCode == http.StatusRequestURITooLong
}

// requireURITooLong fails unless the limit itself answered the request, with a 414.
func requireURITooLong(t *testing.T, dec HTTPDecision) {
	t.Helper()

	require.Equal(t, HTTPActionImmediate, dec.Action)
	require.Equal(t, http.StatusRequestURITooLong, dec.Immediate.StatusCode)
}

// A rule that exceeds its cost cap does not match, and the cost grows with the URL, so no
// rule reads a URL over the policy's limit: the engine refuses the request itself.
func TestURLLengthLimit(t *testing.T) {
	t.Parallel()
	discard := slog.New(slog.DiscardHandler)

	t.Run("shadow mode rejects one byte over the limit", func(t *testing.T) {
		t.Parallel()
		srv := newURLLimitServer(t, urlLimitLine(urlLimitSet), ModeShadow, discard)

		rc, dec := evalSizedURL(srv, http.MethodGet, "/search", urlLimitSet+1, evasionClientIP)

		requireURITooLong(t, dec)
		assert.NotEmpty(t, dec.Immediate.Body)
		assert.Empty(t, rc.MatchedCELRuleID, "no rule ran")
		assert.False(t, rc.DeceptionResponse, "a plain refusal, not a decoy")
	})

	t.Run("the rules run at the limit", func(t *testing.T) {
		t.Parallel()
		srv := newURLLimitServer(t, urlLimitLine(urlLimitSet), ModeShadow, discard)

		rc, dec := evalSizedURL(srv, http.MethodGet, "/search", urlLimitSet, evasionClientIP)

		assert.False(t, uriTooLong(dec))
		assert.Equal(t, urlLimitSearchRule, rc.MatchedCELRuleID)
	})

	// Decoy rules skip protected writes; the limit must not.
	t.Run("a protected write is limited too", func(t *testing.T) {
		t.Parallel()
		srv := newURLLimitServer(t, urlLimitLine(urlLimitSet), ModeShadow, discard)

		rc, dec := evalSizedURL(srv, http.MethodPost, urlLimitWriteRoute, urlLimitSet, evasionClientIP)
		assert.False(t, uriTooLong(dec))
		assert.Equal(t, urlLimitWriteRule, rc.MatchedCELRuleID)

		rc, dec = evalSizedURL(srv, http.MethodPost, urlLimitWriteRoute, urlLimitSet+1, evasionClientIP)
		requireURITooLong(t, dec)
		assert.Empty(t, rc.MatchedCELRuleID)
	})

	t.Run("decoy_alert mode only records", func(t *testing.T) {
		t.Parallel()
		srv := newURLLimitServer(t, urlLimitLine(urlLimitSet), ModeDecoyAlert, discard)

		rc, dec := evalSizedURL(srv, http.MethodGet, "/search", urlLimitSet+1, evasionClientIP)

		assert.False(t, uriTooLong(dec))
		assert.Equal(t, urlLimitSearchRule, rc.MatchedCELRuleID, "the rules still run")
	})

	t.Run("block mode refuses too", func(t *testing.T) {
		t.Parallel()
		srv := newURLLimitServer(t, urlLimitLine(urlLimitSet), ModeBlock, discard)

		_, dec := evalSizedURL(srv, http.MethodGet, "/search", urlLimitSet+1, evasionClientIP)

		requireURITooLong(t, dec)
	})

	for _, mode := range []Mode{ModeObserve, ModeChallenge} {
		t.Run(string(mode)+" mode only records", func(t *testing.T) {
			t.Parallel()
			srv := newURLLimitServer(t, urlLimitLine(urlLimitSet), mode, discard)

			rc, dec := evalSizedURL(srv, http.MethodGet, "/search", urlLimitSet+1, evasionClientIP)

			assert.NotEqual(t, HTTPActionImmediate, dec.Action)
			assert.Equal(t, urlLimitSearchRule, rc.MatchedCELRuleID, "the rules still run")
		})
	}

	// On a protected write an allowlisted scanner reaches the rule stage, and must see the origin.
	t.Run("an allowlisted scanner is not rejected", func(t *testing.T) {
		t.Parallel()
		srv := newURLLimitServer(t, urlLimitLine(urlLimitSet), ModeShadow, discard)

		rc, dec := evalSizedURL(srv, http.MethodPost, urlLimitWriteRoute, urlLimitSet+1, urlLimitScannerIP)

		require.True(t, rc.ScannerAllowlisted)
		assert.False(t, uriTooLong(dec))
		assert.Equal(t, urlLimitWriteRule, rc.MatchedCELRuleID, "the rules still run")
	})

	// "é" is one character and two bytes in a URL that reaches the engine unencoded.
	t.Run("the length is counted in bytes", func(t *testing.T) {
		t.Parallel()
		srv := newURLLimitServer(t, urlLimitLine(urlLimitSet), ModeShadow, discard)
		const twoBytes = "é"
		const prefix = "/search?q="
		hdrs := map[string]string{"cookie": evasionSessionCookie}

		atLimit := prefix + strings.Repeat(twoBytes, (urlLimitSet-len(prefix))/len(twoBytes))
		require.Len(t, atLimit, urlLimitSet)
		rc, dec := srv.EvaluateHTTPHeaders(http.MethodGet, atLimit, hdrs, true)
		assert.False(t, uriTooLong(dec))
		assert.Equal(t, urlLimitSearchRule, rc.MatchedCELRuleID)

		over := atLimit + twoBytes
		require.Less(t, utf8.RuneCountInString(over), urlLimitSet, "under the limit in characters")
		_, dec = srv.EvaluateHTTPHeaders(http.MethodGet, over, hdrs, true)
		requireURITooLong(t, dec)
	})

	t.Run("an unset limit is the default", func(t *testing.T) {
		t.Parallel()
		srv := newURLLimitServer(t, "", ModeShadow, discard)
		// The field stays 0, as in a policy built in Go: the default applies at use.
		require.Zero(t, srv.pol.MaxURLLength)

		rc, dec := evalSizedURL(srv, http.MethodGet, "/search", urlLimitDefault, evasionClientIP)
		assert.False(t, uriTooLong(dec))
		assert.Equal(t, urlLimitSearchRule, rc.MatchedCELRuleID)

		rc, dec = evalSizedURL(srv, http.MethodGet, "/search", urlLimitDefault+1, evasionClientIP)
		requireURITooLong(t, dec)
		assert.Empty(t, rc.MatchedCELRuleID)
	})
}

// The stock policies the trap tests load, and the cookie that binds a session in each.
const (
	labPolicy          = "attacker_lab.yaml"
	labSessionCookie   = "session_id=long-url"
	vhostPolicy        = "decoy_subdomain_example.yaml"
	vhostSessionCookie = "__Host-staging-sid=long-url"
	shortURL           = 64 // bytes: a URL no limit refuses
)

// The key a partner signs its requests with in the body-phase tests.
const (
	partnerKeyID  = "partner-1"
	partnerSecret = "0123456789abcdef0123456789abcdef"
)

// adapter is the way a request reaches the engine.
type adapter string

const (
	standaloneAdapter adapter = "standalone" // the HTTP proxy: headers, then the body on request
	envoyAdapter      adapter = "ext_proc"   // the Envoy stream: a headers frame, then a body frame
)

// bodyPhase says whether a request ends with its headers or a body follows them.
type bodyPhase int

const (
	headersOnly bodyPhase = iota
	bodyFollows
)

// originStatus stands for a request the engine answered nothing to: it goes on to the origin.
const originStatus = 0

func loadStockPolicy(t *testing.T, policyFile string) *PolicySubset {
	t.Helper()
	pol, err := LoadPolicy(filepath.Join("..", "policies", policyFile))
	require.NoError(t, err)

	return pol
}

func newShadowServer(t *testing.T, pol *PolicySubset) *Server {
	t.Helper()
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	return srv
}

func newStockServer(t *testing.T, policyFile string) *Server {
	t.Helper()

	return newShadowServer(t, loadStockPolicy(t, policyFile))
}

// stockHeaders are the headers of a JSON client in a cookie-bound session.
func stockHeaders(cookie, clientIP string) map[string]string {
	return map[string]string{
		"cookie":                   cookie,
		"content-type":             "application/json",
		"x-envoy-external-address": clientIP,
	}
}

// signRequest adds to hdrs a partner's signature over the request and signedBody.
func signRequest(t *testing.T, hdrs map[string]string, policyName, method, rawPath string, signedBody []byte) {
	t.Helper()
	signed, err := SignKYAV2Headers(policyName, partnerKeyID, partnerSecret, method, rawPath, signedBody, time.Now(), "")
	require.NoError(t, err)

	for name, value := range signed {
		hdrs[strings.ToLower(name)] = value
	}
}

// evalStockURL evaluates the headers of a request of the given URL size in a cookie-bound
// session.
func evalStockURL(srv *Server, method, cookie, path string, size int, body bodyPhase) (*RequestContext, HTTPDecision) {
	return srv.EvaluateHTTPHeaders(method, sizedURL(path, size), stockHeaders(cookie, evasionClientIP), body == headersOnly)
}

// answeredStatus runs a whole request through an adapter and returns the status the engine
// answered with itself, or originStatus. An empty body is a request without one.
func answeredStatus(t *testing.T, via adapter, srv *Server, method, rawPath string, hdrs map[string]string, body []byte) int {
	t.Helper()
	if via == envoyAdapter {
		return envoyStatus(t, srv, method, rawPath, hdrs, body)
	}

	rc, dec := srv.EvaluateHTTPHeaders(method, rawPath, hdrs, len(body) == 0)
	if dec.Action == HTTPActionContinue && dec.BufferBody {
		dec = srv.EvaluateHTTPBody(rc, body, false)
	}
	if dec.Action != HTTPActionImmediate {
		return originStatus
	}

	return dec.Immediate.StatusCode
}

func envoyStatus(t *testing.T, srv *Server, method, rawPath string, hdrs map[string]string, body []byte) int {
	t.Helper()
	frames := []*extprocv3.ProcessingRequest{makeEntityHeadersReq(method, rawPath, hdrs, len(body) == 0)}
	if len(body) > 0 {
		frames = append(frames, &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestBody{
			RequestBody: &extprocv3.HttpBody{Body: body, EndOfStream: true},
		}})
	}

	stream := newEntityMockStream(frames)
	require.NoError(t, srv.Process(stream))

	for _, resp := range stream.sent {
		if immediate := resp.GetImmediateResponse(); immediate != nil {
			return int(immediate.GetStatus().GetCode())
		}
	}

	return originStatus
}

// The limit must not take a trap's answer away: a long URL to a canary path, a labyrinth hop
// or a decoy host gets what a short one gets, marks on the client included.
func TestURLLengthLimitKeepsTraps(t *testing.T) {
	t.Parallel()

	// trapAnswer is what a trap leaves behind: its status and its marks on the client.
	type trapAnswer struct {
		status    int
		deception bool
		canary    bool
		recon     bool
		shadowed  bool
	}
	answer := func(t *testing.T, policyFile, cookie, path string, size int) trapAnswer {
		t.Helper()
		srv := newStockServer(t, policyFile)

		rc, dec := evalStockURL(srv, http.MethodGet, cookie, path, size, headersOnly)
		require.Equal(t, HTTPActionImmediate, dec.Action)

		return trapAnswer{
			status:    dec.Immediate.StatusCode,
			deception: rc.DeceptionResponse,
			canary:    rc.CanaryTripped,
			recon:     rc.ReconConfirmed,
			shadowed:  srv.isShadowed(rc.SessionHash),
		}
	}

	for _, tc := range []struct{ name, policyFile, cookie, path string }{
		{"canary path", labPolicy, labSessionCookie, "/.env"},
		{"labyrinth path", labPolicy, labSessionCookie, "/api/v2/internal/audit-leases"},
		{"decoy host", vhostPolicy, vhostSessionCookie, "/api/v1/users"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			short := answer(t, tc.policyFile, tc.cookie, tc.path, shortURL)
			long := answer(t, tc.policyFile, tc.cookie, tc.path, ssrfURLLimit+1)

			assert.NotEqual(t, http.StatusRequestURITooLong, long.status)
			assert.True(t, long.deception)
			assert.Equal(t, short, long, "the long URL gets the trap's answer and marks")
		})
	}
}

// A canary token replayed in the body of a protected write is caught by a trap of the
// engine's own. The body is therefore read, and the replay answered and marked as on a short
// URL, before the limit refuses anything.
func TestURLLengthLimitKeepsBodyReplay(t *testing.T) {
	t.Parallel()

	const issuerIP = "198.51.100.20"
	const issuerCookie = "session_id=issuer"
	tokenPattern := regexp.MustCompile(`API_SIGNING_SECRET=(\S+)`)

	// replayAnswer is what the replay leaves behind: its status and its marks on the client.
	type replayAnswer struct {
		status   int
		replays  any
		shadowed bool
		recon    bool
		ipTaint  string
	}
	answer := func(t *testing.T, via adapter, size int) replayAnswer {
		t.Helper()
		srv := newStockServer(t, labPolicy)

		// One session takes the token from the canary; another replays it in a write.
		_, dec := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", stockHeaders(issuerCookie, issuerIP), true)
		require.Equal(t, HTTPActionImmediate, dec.Action)
		token := tokenPattern.FindSubmatch(dec.Immediate.Body)
		require.Len(t, token, 2)

		replayer := stockHeaders(labSessionCookie, evasionClientIP)
		body := fmt.Appendf(nil, `{"note":%q}`, token[1])
		status := answeredStatus(t, via, srv, http.MethodPost, sizedURL("/api/payout", size), replayer, body)

		// The marks show on the session's next request.
		rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/about", replayer, true)

		return replayAnswer{
			status:   status,
			replays:  srv.StatsSnapshot()["canary_token_replays"],
			shadowed: srv.isShadowed(rc.SessionHash),
			recon:    rc.ReconConfirmed,
			ipTaint:  rc.CanaryIPTaintReason,
		}
	}

	for _, via := range []adapter{standaloneAdapter, envoyAdapter} {
		t.Run(string(via), func(t *testing.T) {
			t.Parallel()

			short := answer(t, via, shortURL)
			long := answer(t, via, ssrfURLLimit+1)

			assert.Equal(t, http.StatusUnauthorized, long.status)
			assert.EqualValues(t, 1, long.replays)
			assert.True(t, long.shadowed)
			assert.True(t, long.recon)
			assert.NotEmpty(t, long.ipTaint)
			assert.Equal(t, short, long, "the long URL gets the trap's answer and marks")
		})
	}
}

// Two more checks answer a protected write only once its body is read: a field alias minted for
// another session, and the 422 probe with its reply. Over the limit they answer and mark as they
// do for a short URL. Settlement workers read the decision on the alias owner.
func TestURLLengthLimitKeepsWriteChecks(t *testing.T) {
	t.Parallel()

	const formRoute = "/api/forms/demo"
	const aliasOwner = "alias-owner"
	const probeField = "idempotency_key"
	const replyDelay = 300 * time.Millisecond // an LLM's pace: a script answers at once

	// Each case prepares the server for the sender's session and returns the body it sends.
	skipsForm := func(*Server, string) string { return `{"company":"acme"}` }
	replaysAlias := func(srv *Server, _ string) string {
		aliases := srv.mintContract(aliasOwner, []string{"company"})["aliases"].(map[string]string)

		return fmt.Sprintf(`{%q:"acme"}`, aliases["company"])
	}
	answersProbe := func(srv *Server, sender string) string {
		srv.setProbe(probeCacheKey(sender, http.MethodPost, formRoute),
			activeProbe{fieldName: probeField, issuedAt: time.Now().Add(-replyDelay)})

		return fmt.Sprintf(`{%q:"7d9f3c52-6c1e-4b8a-9f43-2a1b5c6d7e8f"}`, probeField)
	}

	// writeAnswer is what the check leaves behind: its status, its counts and its marks.
	type writeAnswer struct {
		status        int
		collisions    any
		confirmed     any
		shadowed      bool
		ownerDecision bool
	}
	answer := func(t *testing.T, via adapter, prepare func(*Server, string) string, size int) writeAnswer {
		t.Helper()
		srv := newStockServer(t, "marketing_site.yaml")
		sender := stockHeaders("hubspotutk=long-url", evasionClientIP)
		rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/about", sender, true)

		body := prepare(srv, rc.SessionHash)
		status := answeredStatus(t, via, srv, http.MethodPost, sizedURL(formRoute, size), sender, []byte(body))
		_, decided := srv.decisions.Lookup([]DecisionKey{{Scope: ScopeSession, Value: aliasOwner}}, time.Now())

		return writeAnswer{
			status:        status,
			collisions:    srv.StatsSnapshot()["watermark_collisions"],
			confirmed:     srv.StatsSnapshot()["cognitive_confirmed"],
			shadowed:      srv.isShadowed(rc.SessionHash),
			ownerDecision: decided,
		}
	}

	for _, via := range []adapter{standaloneAdapter, envoyAdapter} {
		for _, tc := range []struct {
			name          string
			prepare       func(*Server, string) string
			collisions    int
			confirmed     int
			shadowed      bool
			ownerDecision bool
		}{
			{"a write without its form", skipsForm, 0, 0, false, false},
			{"another session's alias", replaysAlias, 1, 0, true, true},
			{"a reply to the probe", answersProbe, 0, 1, true, false},
		} {
			t.Run(string(via)+", "+tc.name, func(t *testing.T) {
				t.Parallel()

				short := answer(t, via, tc.prepare, shortURL)
				long := answer(t, via, tc.prepare, urlLimitDefault+1)

				require.EqualValues(t, tc.collisions, short.collisions, "premise: the check sees a short URL")
				require.EqualValues(t, tc.confirmed, short.confirmed, "premise: the check sees a short URL")
				assert.NotEqual(t, http.StatusRequestURITooLong, long.status)
				assert.Equal(t, tc.shadowed, long.shadowed)
				assert.Equal(t, tc.ownerDecision, long.ownerDecision)
				assert.Equal(t, short, long, "the long URL gets the check's answer and marks")
			})
		}
	}
}

// What no trap answers would go on to the origin with a URL no rule has read: it is refused.
// A refusal is not a trap: it leaves no mark, and the session's next request is served.
func TestURLLengthLimitGuardsOrigin(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ name, method, path string }{
		{"ordinary route", http.MethodGet, "/search"},
		{"protected write", http.MethodPost, "/api/payout"},
		{"shadow-CRUD path", http.MethodPost, "/api/account/email"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := newStockServer(t, labPolicy)

			rc, dec := evalStockURL(srv, tc.method, labSessionCookie, tc.path, ssrfURLLimit+1, headersOnly)

			requireURITooLong(t, dec)
			assert.Empty(t, rc.MatchedCELRuleID)
			assert.False(t, rc.DeceptionResponse)
			assert.False(t, rc.CanaryTripped)

			rc, dec = evalStockURL(srv, http.MethodGet, labSessionCookie, "/about", shortURL, headersOnly)

			assert.Equal(t, HTTPActionContinue, dec.Action, "the next request goes to the origin")
			assert.False(t, srv.isShadowed(rc.SessionHash))
			assert.False(t, rc.ReconConfirmed)
			assert.False(t, rc.CanaryIPTainted)
		})
	}
}

// A read-only query on a GraphQL route that protects only mutations skips the body stages.
// Over the limit it is refused all the same: no rule read its URL.
func TestURLLengthLimitGuardsGraphQLReads(t *testing.T) {
	t.Parallel()

	const graphQLRoute = "/graphql"
	readQuery := []byte(`{"query":"query { me { id } }"}`)
	otherQuery := []byte(`{"query":"query { me { name } }"}`)

	// sender is who sends the read.
	type sender string
	const (
		newSession      sender = "a new session"
		shadowedSession sender = "a shadowed session"
		signedOtherBody sender = "a partner whose signature covers another body"
	)

	status := func(t *testing.T, via adapter, who sender, size int) int {
		t.Helper()
		pol := loadStockPolicy(t, labPolicy)
		pol.KYAKeys = map[string]string{partnerKeyID: partnerSecret}
		srv := newShadowServer(t, pol)

		rawPath := sizedURL(graphQLRoute, size)
		hdrs := stockHeaders(labSessionCookie, evasionClientIP)
		switch who {
		case shadowedSession:
			rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/about", hdrs, true)
			srv.markShadowed(rc.SessionHash)
		case signedOtherBody:
			signRequest(t, hdrs, pol.Name, http.MethodPost, rawPath, otherQuery)
		}

		return answeredStatus(t, via, srv, http.MethodPost, rawPath, hdrs, readQuery)
	}

	for _, via := range []adapter{standaloneAdapter, envoyAdapter} {
		for _, who := range []sender{newSession, shadowedSession, signedOtherBody} {
			t.Run(string(via)+", "+string(who), func(t *testing.T) {
				t.Parallel()

				assert.Equal(t, originStatus, status(t, via, who, shortURL), "a short read goes to the origin")
				assert.Equal(t, http.StatusRequestURITooLong, status(t, via, who, ssrfURLLimit+1))
			})
		}
	}
}

// Some traps answer only once the body is read. The limit waits for them as the decoy vhost
// does, and refuses then what they leave unanswered.
func TestURLLengthLimitWaitsForBody(t *testing.T) {
	t.Parallel()

	// A shadowed session's write belongs to the shadow router, which answers it with the body.
	for _, tc := range []struct{ name, path, body string }{
		{"a shadowed protected write keeps its answer", "/api/payout", `{"destination_id":"acct_1"}`},
		{"a shadowed shadow-CRUD write keeps its answer", "/api/account/email", `{"email":"a@example.com"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := newStockServer(t, labPolicy)
			rc, _ := evalStockURL(srv, http.MethodGet, labSessionCookie, "/search", shortURL, headersOnly)
			srv.markShadowed(rc.SessionHash)

			rc, dec := evalStockURL(srv, http.MethodPost, labSessionCookie, tc.path, ssrfURLLimit+1, bodyFollows)
			require.Equal(t, HTTPActionContinue, dec.Action, "the shadow router waits for the body")
			require.True(t, dec.BufferBody)

			dec = srv.EvaluateHTTPBody(rc, []byte(tc.body), false)
			require.Equal(t, HTTPActionImmediate, dec.Action)
			assert.NotEqual(t, http.StatusRequestURITooLong, dec.Immediate.StatusCode)
			assert.True(t, rc.ShadowRouted)
		})
	}

	// A signed partner write goes to the origin once its body matches the signature. One that
	// does not match is an ordinary request again, with a URL no rule has read.
	signedBody := []byte(`{"theme":"dark"}`)

	for _, tc := range []struct {
		name string
		body []byte
		want HTTPAction
	}{
		{"a signed write reaches the origin", signedBody, HTTPActionBypass},
		{"a signed write with another body is refused", []byte(`{"theme":"light"}`), HTTPActionImmediate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			pol, err := loadPolicyFromYAML(t, urlLimitPolicy(urlLimitLine(urlLimitSet)))
			require.NoError(t, err)
			pol.KYAKeys = map[string]string{partnerKeyID: partnerSecret}
			srv := newShadowServer(t, pol)

			rawPath := sizedURL(urlLimitWriteRoute, urlLimitSet+1)
			hdrs := map[string]string{"content-type": "application/json"}
			signRequest(t, hdrs, pol.Name, http.MethodPost, rawPath, signedBody)

			rc, dec := srv.EvaluateHTTPHeaders(http.MethodPost, rawPath, hdrs, false)
			require.Equal(t, HTTPActionContinue, dec.Action, "the signature waits for the body")
			require.NotEmpty(t, rc.KYABodySHA256)

			dec = srv.EvaluateHTTPBody(rc, tc.body, false)
			require.Equal(t, tc.want, dec.Action)
			if tc.want == HTTPActionImmediate {
				requireURITooLong(t, dec)
			}
		})
	}
}

// A refused request is one request: its actor class is counted once, whichever phase
// refuses it.
func TestURLLengthLimitCountsActorOnce(t *testing.T) {
	t.Parallel()

	countedActors := func(srv *Server) int64 {
		var total int64
		for _, n := range srv.StatsSnapshot()["actor_breakdown"].(map[string]int64) {
			total += n
		}

		return total
	}

	for _, tc := range []struct {
		name, method, path string
		body               []byte
	}{
		{"refused on headers", http.MethodGet, "/search", nil},
		{"protected write without a body", http.MethodPost, "/api/payout", nil},
		{"protected write with a body", http.MethodPost, "/api/payout", []byte(`{"destination_id":"acct_1"}`)},
	} {
		for _, via := range []adapter{standaloneAdapter, envoyAdapter} {
			t.Run(tc.name+", "+string(via), func(t *testing.T) {
				t.Parallel()
				srv := newStockServer(t, labPolicy)
				hdrs := stockHeaders(labSessionCookie, evasionClientIP)

				status := answeredStatus(t, via, srv, tc.method, sizedURL(tc.path, ssrfURLLimit+1), hdrs, tc.body)

				require.Equal(t, http.StatusRequestURITooLong, status)
				assert.EqualValues(t, 1, countedActors(srv))
			})
		}
	}
}

// A session that sends only refused URLs is still handed to the async evaluator.
func TestURLLengthLimitKeepsEvaluator(t *testing.T) {
	t.Parallel()

	const requests = 3 // enough of a script's requests to make its session eligible
	eval := &countingEvaluator{}
	srv := NewServer(loadStockPolicy(t, labPolicy), slog.New(slog.DiscardHandler), Options{Mode: ModeShadow, Evaluator: eval})
	t.Cleanup(func() { _ = srv.Close() })

	hdrs := stockHeaders(labSessionCookie, evasionClientIP)
	hdrs["user-agent"] = "python-httpx/0.28.1"
	for range requests {
		_, dec := srv.EvaluateHTTPHeaders(http.MethodGet, sizedURL("/search", ssrfURLLimit+1), hdrs, true)
		requireURITooLong(t, dec)
	}

	assert.Eventually(t, func() bool { return eval.calls.Load() > 0 }, 2*time.Second, 10*time.Millisecond)
}

// The schema that editors and CI check a policy against must state the bounds the engine
// enforces.
func TestURLLengthLimitSchemaBounds(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(filepath.Join("..", "policies", "schema.json"))
	require.NoError(t, err)

	var schema struct {
		Properties struct {
			MaxURLLength struct {
				Minimum int `json:"minimum"`
				Maximum int `json:"maximum"`
				Default int `json:"default"`
			} `json:"max_url_length"`
		} `json:"properties"`
	}
	require.NoError(t, json.Unmarshal(raw, &schema))

	bounds := schema.Properties.MaxURLLength
	assert.Equal(t, minURLLengthLimit, bounds.Minimum)
	assert.Equal(t, maxURLLengthLimit, bounds.Maximum)
	assert.Equal(t, defaultURLLengthLimit, bounds.Default)
}

// Every mode counts and logs a URL over the limit, so observe mode shows what shadow mode
// would keep from the rules. The log line carries the two lengths, never the URL.
func TestURLLengthLimitTelemetry(t *testing.T) {
	t.Parallel()

	counter := func(n int) string {
		return fmt.Sprintf(`extproc_signals_total{policy="url-length-limit",signal=%q} %d`, urlLimitEvent, n)
	}

	for _, mode := range []Mode{ModeObserve, ModeShadow} {
		t.Run(string(mode), func(t *testing.T) {
			t.Parallel()
			var logBuf bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
			srv := newURLLimitServer(t, urlLimitLine(urlLimitSet), mode, logger)

			evalSizedURL(srv, http.MethodGet, "/search", urlLimitSet, evasionClientIP)
			assert.Contains(t, srv.PrometheusMetrics(), counter(0), "at the limit nothing is counted")

			_, dec := evalSizedURL(srv, http.MethodGet, "/search", urlLimitSet+1, evasionClientIP)
			assert.Contains(t, srv.PrometheusMetrics(), counter(1))
			if mode == ModeShadow {
				requireURITooLong(t, dec)
			}

			var events []map[string]any
			for _, rec := range parseJSONLogRecords(t, logBuf.Bytes()) {
				if rec["defense.action"] == urlLimitEvent {
					events = append(events, rec)
				}
			}
			require.Len(t, events, 1)
			assert.InDelta(t, urlLimitSet+1, events[0]["http.url_length"], 0)
			assert.InDelta(t, urlLimitSet, events[0]["defense.max_url_length"], 0)
			assert.Equal(t, false, events[0]["defense.is_decoy"])
			assert.NotContains(t, logBuf.String(), "pad=", "the URL itself is not logged")
		})
	}
}

func TestURLLengthLimitValidation(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name      string
		limitLine string
		wantErr   string
	}{
		{name: "lowest", limitLine: urlLimitLine(urlLimitMin)},
		{name: "highest", limitLine: urlLimitLine(urlLimitMax)},
		{name: "unset"},
		{name: "below the range", limitLine: urlLimitLine(urlLimitMin - 1), wantErr: "max_url_length 511 must be between 512 and 65536"},
		{name: "above the range", limitLine: urlLimitLine(urlLimitMax + 1), wantErr: "max_url_length 65537 must be between 512 and 65536"},
		{name: "negative", limitLine: urlLimitLine(-1), wantErr: "max_url_length -1 must be between 512 and 65536"},
		// Zero and null would otherwise read as unset and silently mean the default.
		{name: "zero", limitLine: urlLimitLine(0), wantErr: "max_url_length must be an integer between 512 and 65536"},
		{name: "null", limitLine: "max_url_length: null", wantErr: "max_url_length must be an integer between 512 and 65536"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := loadPolicyFromYAML(t, urlLimitPolicy(tc.limitLine))

			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.wantErr)
		})
	}

	// Packs carry shared rules and decoys; the limit belongs to the site.
	t.Run("a pack cannot set it", func(t *testing.T) {
		t.Parallel()
		var pack policyPackFile

		err := parsePolicyYAML([]byte(urlLimitLine(urlLimitSet)+"\n"), &pack, true)

		require.ErrorContains(t, err, `unknown field "max_url_length" in policy pack`)
	})
}
