package processor

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"
)

const overridePolicy = "override-test"

func newOverridePolicy(t *testing.T, name, host string) *PolicySubset {
	t.Helper()
	pol := &PolicySubset{
		Name:  name,
		Hosts: []string{host},
		Decoys: []DecoySpec{
			{
				ID:          "dotenv-canary",
				Type:        "text_template",
				Paths:       []string{"/.env"},
				ContentType: "text/plain; charset=utf-8",
				Body:        "API_KEY=tok_{{canary_token}}\n",
			},
			{
				ID:                 "shadow-submissions",
				Type:               "stateful_shadow_crud",
				Paths:              []string{"/api/submissions"},
				ConfirmationPrefix: "SUB-",
				PersistFields:      []string{"email"},
				SuccessStatus:      http.StatusCreated,
				SuccessMessage:     "Queued.",
			},
		},
	}
	pol.Session.CookieName = "session_id"
	pol.Session.HashSalt = "override-test-salt-0123456789abcdef"
	pol.Routing.FormRenderRoutes = []string{"/contact"}
	pol.Routing.ProtectedWrites = []ProtectedWriteSpec{
		{Method: http.MethodPost, Path: "/api/submissions", Action: "submit_form"},
	}
	require.NoError(t, pol.Validate())
	return pol
}

func newOverrideRouter(t *testing.T, mode Mode) *Router {
	t.Helper()
	pol := newOverridePolicy(t, overridePolicy, "app.example.test")
	router, err := NewRouter([]*PolicySubset{pol}, slog.New(slog.DiscardHandler), Options{Mode: mode})
	require.NoError(t, err)
	t.Cleanup(func() { _ = router.Close() })
	return router
}

func visitorHeaders(cookie string) map[string]string {
	return map[string]string{
		"host":         "app.example.test",
		"cookie":       "session_id=" + cookie,
		"content-type": "application/json",
		"user-agent":   "python-httpx/0.28",
	}
}

// readDecoy and sendWrite report whether the request was kept from the app.
func readDecoy(r *Router, cookie string) bool {
	_, _, dec := r.EvaluateHTTPHeaders("app.example.test", http.MethodGet, "/.env", visitorHeaders(cookie), true)
	return dec.Action == HTTPActionImmediate
}

func sendWrite(r *Router, cookie string) bool {
	srv, rc, dec := r.EvaluateHTTPHeaders("app.example.test", http.MethodPost, "/api/submissions", visitorHeaders(cookie), false)
	if dec.Action == HTTPActionImmediate {
		return true
	}
	return srv.EvaluateHTTPBody(rc, []byte(`{"email":"a@b.test"}`), false).Action == HTTPActionImmediate
}

func visitorID(r *Router, cookie string) string {
	_, rc, _ := r.EvaluateHTTPHeaders("app.example.test", http.MethodGet, "/", visitorHeaders(cookie), true)
	return shortSessionHash(rc.SessionHash)
}

func findVisitor(t *testing.T, r *Router, id string) LiveSessionSummary {
	t.Helper()
	for _, sess := range r.LiveActivitySnapshot().Sessions {
		if sess.Session == id {
			return sess
		}
	}
	t.Fatalf("visitor %s is not in the snapshot", id)
	return LiveSessionSummary{}
}

func TestWatchOnly(t *testing.T) {
	r := newOverrideRouter(t, ModeShadow)
	require.True(t, readDecoy(r, "attacker"))
	require.True(t, sendWrite(r, "attacker"))

	_, err := r.StartWatchOnly()
	require.NoError(t, err)
	assert.False(t, readDecoy(r, "attacker"), "decoys are off")
	assert.False(t, sendWrite(r, "attacker"), "writes reach the app")
	snap := r.LiveActivitySnapshot()
	assert.Equal(t, "observe", snap.Mode)
	assert.True(t, snap.WatchOnly)
	assert.Equal(t, "observe", r.StatsSnapshot()["mode"])

	_, err = r.StopWatchOnly()
	require.NoError(t, err)
	assert.True(t, readDecoy(r, "attacker"))
	assert.True(t, sendWrite(r, "attacker"))
	snap = r.LiveActivitySnapshot()
	assert.Equal(t, "shadow", snap.Mode)
	assert.False(t, snap.WatchOnly)
}

func TestWatchOnlyNeedsATrappingMode(t *testing.T) {
	r := newOverrideRouter(t, ModeObserve)
	_, err := r.StartWatchOnly()
	assert.ErrorContains(t, err, "observe")
}

func TestAllowVisitor(t *testing.T) {
	r := newOverrideRouter(t, ModeShadow)
	require.True(t, readDecoy(r, "customer"))
	require.True(t, readDecoy(r, "attacker"))
	id := visitorID(r, "customer")

	until, _, err := r.AllowVisitor(overridePolicy, id)
	require.NoError(t, err)
	assert.WithinDuration(t, time.Now().Add(24*time.Hour), until, 2*time.Second)
	assert.False(t, readDecoy(r, "customer"))
	assert.False(t, sendWrite(r, "customer"), "the allowed visitor reaches the app")
	assert.True(t, sendWrite(r, "attacker"), "everyone else is still trapped")
	assert.Equal(t, until.UTC().Format(time.RFC3339), findVisitor(t, r, id).AllowedUntil)
	assert.Empty(t, findVisitor(t, r, visitorID(r, "attacker")).AllowedUntil)

	_, err = r.DisallowVisitor(overridePolicy, id)
	require.NoError(t, err)
	assert.True(t, sendWrite(r, "customer"))
	assert.Empty(t, findVisitor(t, r, id).AllowedUntil)
}

// Envoy requests build their context separately from the HTTP adapters.
func TestAllowVisitorOverExtProc(t *testing.T) {
	r := newOverrideRouter(t, ModeShadow)
	headers := &corev3.HeaderMap{}
	for k, v := range visitorHeaders("customer") {
		headers.Headers = append(headers.Headers, &corev3.HeaderValue{Key: k, RawValue: []byte(v)})
	}
	for k, v := range map[string]string{":method": http.MethodGet, ":path": "/.env", ":authority": "app.example.test"} {
		headers.Headers = append(headers.Headers, &corev3.HeaderValue{Key: k, RawValue: []byte(v)})
	}
	send := func() *extprocv3.ProcessingResponse {
		stream := &stubExtProcStream{reqs: []*extprocv3.ProcessingRequest{{
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{Headers: headers, EndOfStream: true},
			},
		}}}
		require.NoError(t, r.Process(stream))
		require.NotEmpty(t, stream.sent)
		return stream.sent[0]
	}

	require.NotNil(t, send().GetImmediateResponse(), "trapped")
	_, _, err := r.AllowVisitor(overridePolicy, visitorID(r, "customer"))
	require.NoError(t, err)
	assert.NotNil(t, send().GetRequestHeaders(), "passed on to the app")
}

func TestAllowVisitorRejectsBadInput(t *testing.T) {
	r := newOverrideRouter(t, ModeShadow)
	tests := []struct {
		name, policy, id, want string
	}{
		{"everyone", overridePolicy, "*", "12"},
		{"visitors without an id", overridePolicy, "anon", "12"},
		{"too short", overridePolicy, "1443a9", "12"},
		{"not hex", overridePolicy, "zzzzzzzzzzzz", "12"},
		{"unknown policy", "other", "1443a96af52d", "unknown policy"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := r.AllowVisitor(tt.policy, tt.id)
			assert.ErrorContains(t, err, tt.want)
		})
	}
}

func TestObserveOverridesExpiryAndLimit(t *testing.T) {
	now := time.Now()
	o := newObserveOverrides(nil, "test")
	_, err := o.set("aaaaaaaaaaaa", now.Add(time.Hour).Unix(), now)
	require.NoError(t, err)
	assert.True(t, o.active("aaaaaaaaaaaa", now))
	assert.False(t, o.active("aaaaaaaaaaaa", now.Add(time.Hour)))

	for i := 1; i < maxObserveOverrides; i++ {
		_, err = o.set(fmt.Sprintf("%012x", i), now.Add(2*time.Hour).Unix(), now)
		require.NoError(t, err)
	}
	_, err = o.set("bbbbbbbbbbbb", now.Add(time.Hour).Unix(), now)
	require.ErrorContains(t, err, "already allowed")
	_, err = o.set(watchOnlyField, neverExpires, now)
	require.NoError(t, err, "a full list must not stop anyone from turning trapping off")

	_, err = o.set("bbbbbbbbbbbb", now.Add(3*time.Hour).Unix(), now.Add(time.Hour))
	require.NoError(t, err, "expired visitors make room")
}

// With Valkey down a change still applies here. Only a removal stays pending.
func TestObserveOverridesKeepWorkingWithoutValkey(t *testing.T) {
	rm := NewRedisMirror("127.0.0.1:1", slog.New(slog.DiscardHandler))
	t.Cleanup(func() { _ = rm.Close() })
	now := time.Now()
	o := newObserveOverrides(rm, "test")

	shared, err := o.set(watchOnlyField, neverExpires, now)
	require.NoError(t, err)
	assert.False(t, shared)
	assert.False(t, o.sync(now.Add(time.Minute)))
	assert.True(t, o.active(watchOnlyField, now.Add(time.Minute)))

	_, err = o.set(watchOnlyField, notSet, now)
	require.NoError(t, err)
	assert.False(t, o.active(watchOnlyField, now))
	assert.Contains(t, o.unsavedRemovals, watchOnlyField)
}

// A decoy site has no app. In block mode it answers 403, and observe mode would serve bait instead.
func TestDecoySitesKeepTheirMode(t *testing.T) {
	r := newOverrideRouter(t, ModeBlock)
	r.defaultSrv.pol.DecoyVHost.Enabled = true
	_, _, err := r.AllowVisitor(overridePolicy, "1443a96af52d")
	require.ErrorContains(t, err, "no app")
	_, err = r.StartWatchOnly()
	require.ErrorContains(t, err, "no app")

	_, err = r.defaultSrv.overrides.set(watchOnlyField, neverExpires, time.Now())
	require.NoError(t, err)
	assert.Equal(t, ModeBlock, r.defaultSrv.currentMode(), "watch only was meant for another policy")
}

// The dashboard must always be able to stop allowing someone.
func TestQuietAllowedVisitorStaysListed(t *testing.T) {
	r := newOverrideRouter(t, ModeShadow)
	require.True(t, readDecoy(r, "attacker"))
	_, _, err := r.AllowVisitor(overridePolicy, "1443a96af52d")
	require.NoError(t, err)

	snap := r.LiveActivitySnapshot()
	require.Len(t, snap.Sessions, 2)
	assert.Equal(t, "1443a96af52d", snap.Sessions[0].Session, "listed first, so a cap never hides it")
	assert.NotEmpty(t, snap.Sessions[0].AllowedUntil)
	assert.Equal(t, 1, snap.Summary.TrackedSessions, "not counted as a visitor")
}

// One switch covers every policy, so none can be left behind.
func TestWatchOnlyCoversEveryPolicy(t *testing.T) {
	pols := []*PolicySubset{
		newOverridePolicy(t, "shop", "shop.example.test"),
		newOverridePolicy(t, "blog", "blog.example.test"),
	}
	r, err := NewRouter(pols, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	require.NoError(t, err)
	t.Cleanup(func() { _ = r.Close() })

	_, err = r.StartWatchOnly()
	require.NoError(t, err)
	assert.Equal(t, ModeObserve, r.servers[0].currentMode())
	assert.Equal(t, ModeObserve, r.servers[1].currentMode())
	_, _, err = r.AllowVisitor("blog", "1443a96af52d")
	require.NoError(t, err)
	_, err = r.StopWatchOnly()
	require.NoError(t, err)
	assert.Equal(t, ModeShadow, r.servers[0].modeFor("1443a96af52d"), "allowed on the other policy only")
	assert.Equal(t, ModeObserve, r.servers[1].modeFor("1443a96af52d"))
}

// A verdict can arrive after trapping resumes. It must not punish a request that was only watched.
func TestLateVerdictSparesWatchedRequests(t *testing.T) {
	pol, err := LoadPolicy("../policies/local_demo.yaml")
	require.NoError(t, err)
	pol.Session.HashSalt = "override-test-salt-0123456789abcdef"
	var srv *Server
	verdict := make(chan bool, 1)
	srv = NewServer(pol, slog.New(slog.DiscardHandler), Options{
		Mode:               ModeShadow,
		AsyncEvalRateLimit: rate.Inf,
		AsyncEvalBurst:     16,
		Evaluator: stubConfirmEvaluator{onEval: func(ClusterSnapshot) {
			_, _ = srv.overrides.set(watchOnlyField, notSet, time.Now())
		}},
		OnAsyncVerdict: func(_ context.Context, _ ClusterSnapshot, _ EvaluatorVerdict, enforced bool) {
			select {
			case verdict <- enforced:
			default:
			}
		},
	})
	t.Cleanup(func() { _ = srv.Close() })

	_, err = srv.overrides.set(watchOnlyField, neverExpires, time.Now())
	require.NoError(t, err)
	headers := map[string]string{
		"cookie":                   "session_id=late-verdict",
		"user-agent":               "python-httpx/0.28.1",
		"x-envoy-external-address": "198.51.100.77",
	}
	srv.EvaluateHTTPHeaders(http.MethodGet, "/static/app.js", headers, true)
	srv.EvaluateHTTPHeaders(http.MethodGet, "/dashboard", headers, true)
	srv.EvaluateHTTPHeaders(http.MethodGet, "/contact", headers, true)
	rc, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/contact", headers, true)
	select {
	case enforced := <-verdict:
		assert.False(t, enforced)
	case <-time.After(2 * time.Second):
		t.Fatal("no verdict")
	}
	assert.False(t, srv.isShadowed(rc.SessionHash))
}

// A request that Chicane records and passes on is a decoy hit and an origin pass, but one request.
func TestPassedOnRequestsCountOnce(t *testing.T) {
	r := newOverrideRouter(t, ModeShadow)
	id := visitorID(r, "customer")
	_, _, trapped := r.EvaluateHTTPHeaders("app.example.test", http.MethodGet, "/.env", visitorHeaders("customer"), true)
	require.Equal(t, HTTPActionImmediate, trapped.Action)

	_, _, err := r.AllowVisitor(overridePolicy, id)
	require.NoError(t, err)
	require.False(t, readDecoy(r, "customer"))
	replay := visitorHeaders("customer")
	replay["authorization"] = "Bearer " + strings.TrimSpace(strings.TrimPrefix(string(trapped.Immediate.Body), "API_KEY="))
	_, _, dec := r.EvaluateHTTPHeaders("app.example.test", http.MethodGet, "/account", replay, true)
	require.NotEqual(t, HTTPActionImmediate, dec.Action)

	snap := r.LiveActivitySnapshot()
	assert.EqualValues(t, 4, snap.Summary.StreamsProcessed)
	assert.EqualValues(t, 4, findVisitor(t, r, id).Requests)
	assert.EqualValues(t, 1, snap.Summary.ContainedLocal)
	assert.EqualValues(t, 2, snap.Summary.DecoyHits)
	assert.EqualValues(t, 1, snap.Summary.DecoyHitsPassed)
	assert.EqualValues(t, 1, snap.Summary.CanaryReplays)
	assert.EqualValues(t, 1, snap.Summary.CanaryReplaysPassed)

	bySeq := map[uint64]LiveActivityEvent{}
	for _, ev := range snap.Events {
		bySeq[ev.Seq] = ev
	}
	repeats := []string{}
	for _, ev := range snap.Events {
		if ev.RepeatOf != 0 {
			repeats = append(repeats, bySeq[ev.RepeatOf].Category+" then "+ev.Category+" "+ev.Path)
		}
	}
	assert.Equal(t, []string{"replay then origin_pass /*", "decoy then origin_pass /.env"}, repeats)
}

func TestObserveModeCountsRequestsOnce(t *testing.T) {
	r := newOverrideRouter(t, ModeObserve)
	require.False(t, readDecoy(r, "visitor"))
	id := visitorID(r, "visitor")

	assert.EqualValues(t, 2, findVisitor(t, r, id).Requests)
	assert.EqualValues(t, 1, r.LiveActivitySnapshot().Summary.DecoyHitsPassed)
}

func TestWatchOnlyMetric(t *testing.T) {
	app := newOverridePolicy(t, "app", "app.example.test")
	decoy := newOverridePolicy(t, "decoy", "staging.example.test")
	r, err := NewRouter([]*PolicySubset{app, decoy}, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	require.NoError(t, err)
	t.Cleanup(func() { _ = r.Close() })
	r.servers[1].pol.DecoyVHost.Enabled = true
	assertGauge := func(want string) {
		t.Helper()
		metrics := r.PrometheusMetrics()
		assert.Contains(t, metrics, `extproc_watch_only{policy="app"} `+want)
		assert.Contains(t, metrics, `extproc_watch_only{policy="decoy"} 0`, "a decoy site keeps trapping")
	}

	assertGauge("0")
	_, err = r.StartWatchOnly()
	require.NoError(t, err)
	assertGauge("1")
	_, err = r.StopWatchOnly()
	require.NoError(t, err)
	assertGauge("0")
}

// Envoy can stream a body after the headers went to the app, so a replay may turn up late.
func TestReplayFoundAfterThePassCounts(t *testing.T) {
	srv := newLiveRetentionServer(t)
	rc := liveTestContext("visitor")
	srv.recordLiveOriginPass(rc)
	srv.incCanaryTokenReplay(rc)

	summary := srv.LiveActivitySnapshot().Summary
	assert.EqualValues(t, 1, summary.CanaryReplays)
	assert.EqualValues(t, 1, summary.CanaryReplaysPassed)
}

// Request A is still open when its visitor's record is evicted, and request B starts a new record.
// When A reaches the app, the new record must count it too.
func TestEvictedVisitorCountsBoth(t *testing.T) {
	srv := newLiveRetentionServer(t)
	a, b := liveTestContext("visitor"), liveTestContext("visitor")

	srv.recordLiveTelemetryEvent(a, "deception_decoy", "env", nil)
	for _, store := range srv.liveActivity.sessions {
		clear(store)
	}
	srv.recordLiveOriginPass(b)
	srv.recordLiveOriginPass(a)

	sessions := srv.LiveActivitySnapshot().Sessions
	require.Len(t, sessions, 1)
	assert.EqualValues(t, 2, sessions[0].OriginPass)
	assert.EqualValues(t, 2, sessions[0].Requests)
}

// A fake password reused on a real page is recorded and reaches the app, even while trapping is on.
// The dashboard lists the pair under "Trapped by Chicane" only once such a request was trapped.
func TestLinkFollowsTheOutcome(t *testing.T) {
	r := newOverrideRouter(t, ModeShadow)
	_, _, decoy := r.EvaluateHTTPHeaders("app.example.test", http.MethodGet, "/.env", visitorHeaders("harvester"), true)
	require.Equal(t, HTTPActionImmediate, decoy.Action)
	headers := visitorHeaders("replayer")
	headers["authorization"] = "Bearer " + strings.TrimSpace(strings.TrimPrefix(string(decoy.Immediate.Body), "API_KEY="))

	for _, tc := range []struct {
		path    string
		trapped bool
	}{{"/account", false}, {"/.env", true}} {
		_, _, dec := r.EvaluateHTTPHeaders("app.example.test", http.MethodGet, tc.path, headers, true)
		require.Equal(t, tc.trapped, dec.Action == HTTPActionImmediate, tc.path)

		edges := r.LiveActivitySnapshot().ReplayEdges
		require.Len(t, edges, 1)
		assert.Equal(t, tc.trapped, edges[0].Trapped, tc.path)
	}
}
