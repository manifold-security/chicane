package processor

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type captureEvaluator struct {
	mu      sync.Mutex
	snaps   []ClusterSnapshot
	verdict EvaluatorVerdict
	called  chan struct{}
}

func (c *captureEvaluator) Evaluate(_ context.Context, snap ClusterSnapshot) (EvaluatorVerdict, error) {
	c.mu.Lock()
	c.snaps = append(c.snaps, snap)
	c.mu.Unlock()
	select {
	case c.called <- struct{}{}:
	default:
	}
	return c.verdict, nil
}

func TestPhantomAutoOnAsyncEnforce_ValidationAndEscalation(t *testing.T) {
	t.Parallel()

	t.Run("validation rejects auto_on_async_enforce without phantom_origin.enabled", func(t *testing.T) {
		t.Parallel()
		_, err := ParsePolicyBytes([]byte(`
name: bad-phantom-async
hosts: ["app.example.test"]
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
phantom_origin:
  auto_on_async_enforce: true
decoys:
  - id: env-trap
    type: text_template
    paths: ["/.env"]
    body: "TOKEN={{canary_token}}\n"
`))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "phantom_origin.auto_on_async_enforce requires phantom_origin.enabled: true")
	})

	t.Run("cookie-bound session and credential escalate to ActionPhantom without leaking credential to evaluator", func(t *testing.T) {
		t.Parallel()
		pol, err := ParsePolicyBytes([]byte(`
name: phantom-async-site
hosts: ["app.example.test"]
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
  credential_header: Authorization
routing:
  protected_writes:
    - method: POST
      path: /api/v1/orders
      require_form_render: false
phantom_origin:
  enabled: true
  auto_on_async_enforce: true
  ttl_seconds: 600
decoys:
  - id: env-trap
    type: text_template
    read_only: true
    paths: ["/.env"]
    body: "TOKEN={{canary_token}}\n"
`))
		require.NoError(t, err)

		eval := &captureEvaluator{
			verdict: EvaluatorVerdict{
				MeanRisk:  0.97,
				Archetype: "llm_agent_campaign",
				Source:    "test-llm",
			},
			called: make(chan struct{}, 4),
		}
		srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{
			Mode:          ModeShadow,
			Evaluator:     eval,
			EvaluatorMode: EvaluatorModeEnforce,
		})
		t.Cleanup(func() { _ = srv.Close() })

		const secretKey = "sk-live-stolen-attacker-key-99999"
		attackerHdrs := map[string]string{
			"user-agent":      "python-httpx/0.28.1",
			"cookie":          "sid=attacker-sess-1",
			"authorization":   "Bearer " + secretKey,
			"x-forwarded-for": "198.51.100.42",
		}
		// Trigger 3 dynamic requests so AsyncDecisionStage admits the non-human session.
		for _, p := range []string{"/api/v1/items", "/api/v1/profile", "/api/v1/billing"} {
			_, dec := srv.EvaluateHTTPHeaders(http.MethodGet, p, attackerHdrs, true)
			require.Equal(t, HTTPActionContinue, dec.Action)
		}

		select {
		case <-eval.called:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for async evaluator call")
		}

		// Wait briefly for processItem to publish the ActionPhantom decisions after Evaluate returns.
		require.Eventually(t, func() bool {
			rc, dec := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v1/account", attackerHdrs, true)
			return dec.Action == HTTPActionImmediate && rc.PhantomRouted
		}, 2*time.Second, 20*time.Millisecond, "cookie-bound session must be cut off from real GET routes via ActionPhantom")

		// Verify ClusterSnapshot serialized for the external LLM contains neither raw secret nor credential hash.
		eval.mu.Lock()
		require.NotEmpty(t, eval.snaps)
		snapJSON, err := json.Marshal(eval.snaps[0])
		eval.mu.Unlock()
		require.NoError(t, err)
		assert.NotContains(t, string(snapJSON), secretKey)
		assert.NotContains(t, strings.ToLower(string(snapJSON)), "credential")

		// Rotated IP with no cookie reusing the same stolen API key is ALSO cut off via ScopeCredential ActionPhantom!
		rotatedHdrs := map[string]string{
			"user-agent":      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
			"authorization":   "Bearer " + secretKey,
			"x-forwarded-for": "203.0.113.88",
		}
		rcRot, decRot := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v1/account", rotatedHdrs, true)
		require.Equal(t, HTTPActionImmediate, decRot.Action)
		assert.True(t, rcRot.PhantomRouted)
		require.NotNil(t, rcRot.ActiveDecision)
		assert.Equal(t, ScopeCredential, rcRot.ActiveDecision.Scope)
		assert.Equal(t, ActionPhantom, rcRot.ActiveDecision.Action)

		// Legitimate user on a separate session + key continues hitting real origin untouched.
		benignHdrs := map[string]string{
			"user-agent":      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
			"cookie":          "sid=legit-human-1",
			"authorization":   "Bearer sk-live-legit-customer-11111",
			"x-forwarded-for": "198.51.100.7",
		}
		rcBenign, decBenign := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v1/account", benignHdrs, true)
		assert.Equal(t, HTTPActionContinue, decBenign.Action)
		assert.False(t, rcBenign.PhantomRouted)
	})

	t.Run("cookieless session even with credential falls back safely to ActionShadow without credential phantom", func(t *testing.T) {
		t.Parallel()
		pol, err := ParsePolicyBytes([]byte(`
name: phantom-async-cookieless
hosts: ["app.example.test"]
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
  credential_header: Authorization
routing:
  protected_writes:
    - method: POST
      path: /api/v1/orders
      require_form_render: false
phantom_origin:
  enabled: true
  auto_on_async_enforce: true
`))
		require.NoError(t, err)

		eval := &captureEvaluator{
			verdict: EvaluatorVerdict{
				MeanRisk:  0.96,
				Archetype: "classic_script_bot",
				Source:    "test-llm",
			},
			called: make(chan struct{}, 4),
		}
		srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{
			Mode:          ModeShadow,
			Evaluator:     eval,
			EvaluatorMode: EvaluatorModeEnforce,
		})
		t.Cleanup(func() { _ = srv.Close() })

		// Cookieless script traffic behind shared NAT with a credential header.
		hdrs := map[string]string{
			"user-agent":      "curl/8.7.1",
			"authorization":   "Bearer sk-live-shared-nat-peer-token",
			"x-forwarded-for": "198.51.100.55",
		}
		for _, p := range []string{"/a", "/b", "/c"} {
			_, dec := srv.EvaluateHTTPHeaders(http.MethodGet, p, hdrs, true)
			require.Equal(t, HTTPActionContinue, dec.Action)
		}
		select {
		case <-eval.called:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for async evaluator call")
		}

		// Session is shadowed on protected writes, NOT phantom-cut-off on GET (NAT-safe),
		// and the credential on the cookieless request is NOT placed into ScopeCredential phantom.
		require.Eventually(t, func() bool {
			rc, dec := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/v1/orders", hdrs, true)
			return dec.Action == HTTPActionImmediate && rc.ShadowRouted
		}, 2*time.Second, 20*time.Millisecond)

		rcGet, decGet := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v1/public", hdrs, true)
		assert.Equal(t, HTTPActionContinue, decGet.Action)
		assert.False(t, rcGet.PhantomRouted)

		peerHdrs := map[string]string{
			"user-agent":      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
			"authorization":   "Bearer sk-live-shared-nat-peer-token",
			"x-forwarded-for": "203.0.113.99",
		}
		rcPeer, decPeer := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v1/public", peerHdrs, true)
		assert.Equal(t, HTTPActionContinue, decPeer.Action)
		assert.False(t, rcPeer.PhantomRouted)
	})

	t.Run("voidSessionWithTTL honors short phantom TTL expiry", func(t *testing.T) {
		t.Parallel()
		pol, err := ParsePolicyBytes([]byte(`
name: phantom-void-ttl
hosts: ["app.example.test"]
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
routing:
  protected_writes:
    - method: POST
      path: /api/v1/orders
      require_form_render: false
`))
		require.NoError(t, err)
		srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
		t.Cleanup(func() { _ = srv.Close() })

		srv.voidSessionWithTTL("sess-short-ttl", "test", 40*time.Millisecond)
		assert.True(t, srv.isVoidedSession("sess-short-ttl"))
		assert.False(t, srv.stageWriteIfActive("sess-short-ttl", "/api/v1/orders"))
		require.Eventually(t, func() bool {
			return !srv.isVoidedSession("sess-short-ttl")
		}, time.Second, 15*time.Millisecond)
		assert.True(t, srv.stageWriteIfActive("sess-short-ttl", "/api/v1/orders"))
	})
}

func TestRequestDispositionAndOriginMutationsPreventedMetrics(t *testing.T) {
	t.Parallel()

	pol, err := ParsePolicyBytes([]byte(`
name: uptime-metrics-site
hosts: ["app.example.test"]
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
routing:
  static_prefixes: ["/static/"]
  protected_writes:
    - method: POST
      path: /api/v1/orders
      require_form_render: false
phantom_origin:
  enabled: true
  auto_on_taint: true
decoys:
  - id: env-trap
    type: text_template
    read_only: true
    paths: ["/.env"]
    body: "SECRET={{canary_token}}\n"
`))
	require.NoError(t, err)

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	humanHdrs := map[string]string{
		"user-agent":      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
		"cookie":          "sid=human-1",
		"x-forwarded-for": "198.51.100.10",
	}

	// 1. Static fast-path + clean GET + clean buffered POST -> 3 origin_pass.
	_, dec := srv.EvaluateHTTPHeaders(http.MethodGet, "/static/app.js", humanHdrs, true)
	require.Equal(t, HTTPActionContinue, dec.Action)
	_, dec = srv.EvaluateHTTPHeaders(http.MethodGet, "/pricing", humanHdrs, true)
	require.Equal(t, HTTPActionContinue, dec.Action)
	rcPost, decPost := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/v1/orders", map[string]string{
		"user-agent":      humanHdrs["user-agent"],
		"cookie":          humanHdrs["cookie"],
		"content-type":    "application/json",
		"x-forwarded-for": humanHdrs["x-forwarded-for"],
	}, false)
	require.Equal(t, HTTPActionContinue, decPost.Action)
	require.True(t, decPost.BufferBody)
	decBody := srv.EvaluateHTTPBody(rcPost, []byte(`{"item":"widget"}`), false)
	require.Equal(t, HTTPActionContinue, decBody.Action)

	// 2. Decoy hit -> 1 contained_decoy (and auto_on_taint promotes cookie-bound session to ActionPhantom).
	attackerHdrs := map[string]string{
		"user-agent":      "curl/8.7.1",
		"cookie":          "sid=attacker-phantom",
		"x-forwarded-for": "198.51.100.20",
	}
	_, decEnv := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", attackerHdrs, true)
	require.Equal(t, HTTPActionImmediate, decEnv.Action)

	// 3. Phantom-quarantined GET + protected POST -> 2 contained_phantom + 1 origin_mutations_prevented.
	rcPhGet, decPhGet := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v1/profile", attackerHdrs, true)
	require.Equal(t, HTTPActionImmediate, decPhGet.Action)
	assert.True(t, rcPhGet.PhantomRouted)

	rcPhPost, decPhPost := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/v1/orders", attackerHdrs, true)
	require.Equal(t, HTTPActionImmediate, decPhPost.Action)
	assert.True(t, rcPhPost.PhantomRouted)

	// 4. Shadowed session protected POST (buffered headers+body) -> 1 contained_shadow + 1 origin_mutations_prevented.
	shadowHdrs := map[string]string{
		"user-agent":      "python-httpx/0.28.1",
		"cookie":          "sid=shadowed-1",
		"content-type":    "application/json",
		"x-forwarded-for": "198.51.100.30",
	}
	rcSeed, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/about", shadowHdrs, true)
	srv.markShadowed(rcSeed.SessionHash) // +1 origin_pass from /about
	rcShPost, decShPost := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/v1/orders", shadowHdrs, false)
	require.Equal(t, HTTPActionContinue, decShPost.Action)
	require.True(t, decShPost.BufferBody)
	decShBody := srv.EvaluateHTTPBody(rcShPost, []byte(`{"item":"exploit"}`), false)
	require.Equal(t, HTTPActionImmediate, decShBody.Action)
	assert.True(t, rcShPost.ShadowRouted)

	scrape := srv.PrometheusMetrics()
	assert.Contains(t, scrape, `extproc_request_dispositions_total{disposition="origin_pass",policy="uptime-metrics-site"} 4`)
	assert.Contains(t, scrape, `extproc_request_dispositions_total{disposition="contained_decoy",policy="uptime-metrics-site"} 1`)
	assert.Contains(t, scrape, `extproc_request_dispositions_total{disposition="contained_phantom",policy="uptime-metrics-site"} 2`)
	assert.Contains(t, scrape, `extproc_request_dispositions_total{disposition="contained_shadow",policy="uptime-metrics-site"} 1`)
	assert.Contains(t, scrape, `extproc_request_dispositions_total{disposition="contained_block",policy="uptime-metrics-site"} 0`)
	assert.Contains(t, scrape, `extproc_origin_mutations_prevented_total{policy="uptime-metrics-site",route="/api/v1/orders"} 2`)

	// 5. ModeBlock protected POST -> 1 contained_block + 1 origin_mutations_prevented.
	srvBlock := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeBlock})
	t.Cleanup(func() { _ = srvBlock.Close() })
	rcBlkSeed, _ := srvBlock.EvaluateHTTPHeaders(http.MethodGet, "/about", shadowHdrs, true)
	srvBlock.markShadowed(rcBlkSeed.SessionHash)
	rcBlkPost, decBlkPost := srvBlock.EvaluateHTTPHeaders(http.MethodPost, "/api/v1/orders", shadowHdrs, true)
	require.Equal(t, HTTPActionImmediate, decBlkPost.Action)
	assert.True(t, rcBlkPost.BlockRouted)

	scrapeBlock := srvBlock.PrometheusMetrics()
	assert.Contains(t, scrapeBlock, `extproc_request_dispositions_total{disposition="origin_pass",policy="uptime-metrics-site"} 1`)
	assert.Contains(t, scrapeBlock, `extproc_request_dispositions_total{disposition="contained_block",policy="uptime-metrics-site"} 1`)
	assert.Contains(t, scrapeBlock, `extproc_origin_mutations_prevented_total{policy="uptime-metrics-site",route="/api/v1/orders"} 1`)

	// 6. Oversized protected write rejection (413) classifies as contained_reject, not contained_decoy.
	rcOversized, decOversized := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/v1/orders", map[string]string{
		"user-agent":      humanHdrs["user-agent"],
		"cookie":          humanHdrs["cookie"],
		"content-type":    "application/json",
		"x-forwarded-for": humanHdrs["x-forwarded-for"],
	}, false)
	require.Equal(t, HTTPActionContinue, decOversized.Action)
	decOversizedBody := srv.EvaluateHTTPBody(rcOversized, nil, true)
	require.Equal(t, HTTPActionImmediate, decOversizedBody.Action)
	assert.Equal(t, http.StatusRequestEntityTooLarge, decOversizedBody.Immediate.StatusCode)
	scrapeAfterReject := srv.PrometheusMetrics()
	assert.Contains(t, scrapeAfterReject, `extproc_request_dispositions_total{disposition="contained_reject",policy="uptime-metrics-site"} 1`)
	assert.Contains(t, scrapeAfterReject, `extproc_request_dispositions_total{disposition="contained_decoy",policy="uptime-metrics-site"} 1`)

	// 7. Provisional graphql_mutations_only route blocked at headers does NOT count as a prevented mutation.
	gqlPol, err := ParsePolicyBytes([]byte(`
name: gql-disposition-site
hosts: ["gql.example.test"]
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
routing:
  protected_writes:
    - method: POST
      path: /graphql
      graphql_mutations_only: true
      require_form_render: false
phantom_origin:
  enabled: true
`))
	require.NoError(t, err)
	gqlSrv := NewServer(gqlPol, slog.New(slog.DiscardHandler), Options{Mode: ModeBlock})
	t.Cleanup(func() { _ = gqlSrv.Close() })
	gqlHdrs := map[string]string{
		"user-agent":      "curl/8.7.1",
		"cookie":          "sid=gql-blocked",
		"content-type":    "application/json",
		"x-forwarded-for": "198.51.100.77",
	}
	rcGqlSeed, _ := gqlSrv.EvaluateHTTPHeaders(http.MethodGet, "/", gqlHdrs, true)
	gqlSrv.PublishDecision(ActiveDecision{
		Scope:  ScopeSession,
		Value:  rcGqlSeed.SessionHash,
		Action: ActionPhantom,
		Reason: "test",
		Source: "test",
	})
	_, decGqlBlk := gqlSrv.EvaluateHTTPHeaders(http.MethodPost, "/graphql", gqlHdrs, false)
	require.Equal(t, HTTPActionImmediate, decGqlBlk.Action)
	gqlScrape := gqlSrv.PrometheusMetrics()
	assert.Contains(t, gqlScrape, `extproc_request_dispositions_total{disposition="contained_block",policy="gql-disposition-site"} 1`)
	assert.Contains(t, gqlScrape, `extproc_origin_mutations_prevented_total{policy="gql-disposition-site",route="/graphql"} 0`)
}
