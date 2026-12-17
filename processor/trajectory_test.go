package processor

import (
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestTrajectoryAcrossSessionsUsesOnlyConfirmedAccountHistory(t *testing.T) {
	pol := newEntityGraphTestPolicy(t, EntityHoldBlock, "account_history.cedar")
	pw := &pol.Routing.ProtectedWrites[0]
	pw.PrecursorActions = []string{"email_change", "mfa_swap"}
	pw.PrecursorWindowSeconds = 300
	require.NoError(t, pol.Validate())
	srv := NewServer(pol, nil, Options{Mode: ModeChallenge})
	t.Cleanup(func() { _ = srv.Close() })
	setSteppingClock(srv, time.Unix(1_700_000_000, 0))

	apply := func(session, account, path string, status int) *RequestContext {
		rc, _, _ := runHTTPFlow(t, srv, http.MethodPost, path, map[string]string{
			"cookie": "sid=" + session, "x-user-id": account,
		}, nil, status)
		return rc
	}
	for _, status := range []int{202, 403, 500} {
		require.Zero(t, apply("a", "u", "/api/account/email", status).Trajectory.Score)
	}
	require.Equal(t, 1, apply("b", "u", "/api/account/mfa", 200).Trajectory.Score)
	require.Equal(t, 1, apply("c", "u", "/api/account/email", 200).Trajectory.Score)
	require.Equal(t, 1, apply("c", "other", "/api/account/mfa", 200).Trajectory.Score)
	mfa := apply("d", "u", "/api/account/mfa", 200)
	require.Equal(t, Trajectory{Score: 2, Completed: pw.PrecursorActions}, mfa.Trajectory)
	payout := apply("e", "u", "/api/payout", 200)
	require.True(t, payout.EntityHoldBlocked)
	require.Equal(t, Trajectory{Score: 3, Completed: pw.PrecursorActions, Proposed: "payout_update"}, payout.Trajectory)
	setSteppingClock(srv, time.Unix(1_700_000_301, 0))
	require.Zero(t, apply("f", "u", "/api/payout", 200).Trajectory.Score)
}

func TestTrajectoryAdvisoryAndSessionIsolation(t *testing.T) {
	pol, err := LoadPolicy("../policies/civicpay_portal.yaml")
	require.NoError(t, err)
	evaluated := make(chan ClusterSnapshot, 8)
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow,
		Evaluator: stubConfirmEvaluator{onEval: func(snap ClusterSnapshot) { evaluated <- snap }},
	})
	t.Cleanup(func() { _ = srv.Close() })
	headers := map[string]string{"cookie": "civicpay_session=one", "user-agent": "Mozilla/5.0", "sec-fetch-site": "same-origin", "x-envoy-external-address": "192.0.2.1"}
	form, _, _ := runHTTPFlow(t, srv, "GET", "/payout-form", headers, nil, 200)
	require.True(t, form.Trajectory.FormOnly)
	// Keep test-speed requests from activating the independent burst classifier.
	runHTTPFlow(t, srv, "GET", "/static/app.js", headers, nil, 200)
	email, _, _ := runHTTPFlow(t, srv, "POST", "/api/email", headers, nil, 200)
	require.Equal(t, 1, email.Trajectory.Score)
	time.Sleep(2 * time.Millisecond)
	mfa, _, _ := runHTTPFlow(t, srv, "POST", "/api/mfa", headers, nil, 200)
	require.Equal(t, 2, mfa.Trajectory.Score)
	payout, _, _ := runHTTPFlow(t, srv, "POST", "/api/payout", headers, nil, 200)
	require.Equal(t, 3, payout.Trajectory.Score)
	for _, want := range []int{1, 2, 3} {
		select {
		case snap := <-evaluated:
			require.Equal(t, want, snap.Trajectory.Score)
		case <-time.After(2 * time.Second):
			t.Fatalf("no evaluation for trajectory score %d", want)
		}
	}
	srv.asyncStage.Close()
	require.False(t, srv.isShadowed(payout.SessionHash))
	_, ok := srv.decisions.Lookup([]DecisionKey{{Scope: ScopeSession, Value: payout.SessionHash}}, time.Now())
	require.False(t, ok)
	for _, cookie := range []string{"civicpay_session=other", ""} {
		headers["cookie"] = cookie
		rc, _, _ := runHTTPFlow(t, srv, "POST", "/api/mfa", headers, nil, 200)
		require.LessOrEqual(t, rc.Trajectory.Score, 1)
		if cookie == "" {
			require.Zero(t, rc.Trajectory.Score)
		}
	}
}

func TestTrajectoryIgnoresUnconfirmedFormsAndPrecursorTies(t *testing.T) {
	pol, err := LoadPolicy("../policies/civicpay_portal.yaml")
	require.NoError(t, err)
	srv := NewServer(pol, nil, Options{Mode: ModeObserve})
	t.Cleanup(func() { _ = srv.Close() })
	for _, status := range []int{202, 403, 500} {
		rc, _, _ := runHTTPFlow(t, srv, "GET", "/payout-form", map[string]string{
			"cookie": "civicpay_session=test", "x-envoy-external-address": "192.0.2.1",
		}, nil, status)
		require.Zero(t, rc.Trajectory.Score)
	}
	pw := &pol.Routing.ProtectedWrites[0]
	require.Equal(t, []string{"email_change"}, orderedActions(pw, map[string]int64{"email_change": 100, "mfa_swap": 100}, 101))
	pw.PrecursorActions = []string{"unknown"}
	require.ErrorContains(t, pol.Validate(), "precursor_actions")
}

func TestTrajectoryReviewSurvivesEarlierClassification(t *testing.T) {
	pol := newEntityGraphTestPolicy(t, EntityHoldObserve)
	pw := &pol.Routing.ProtectedWrites[0]
	pw.PrecursorActions = []string{"email_change", "mfa_swap"}
	require.NoError(t, pol.Validate())
	srv := NewServer(pol, nil, Options{Mode: ModeObserve})
	t.Cleanup(func() { _ = srv.Close() })
	setSteppingClock(srv, time.Unix(1_700_000_000, 0))
	stage := NewAsyncDecisionStage(srv, nil, 10, 10)
	srv.asyncStage = stage
	headers := map[string]string{"cookie": "sid=one", "x-user-id": "alice"}
	runHTTPFlow(t, srv, "POST", "/api/account/email", headers, nil, 200)
	headers["cookie"] = "sid=two"
	session := srv.sessionHashFromHeaders(headers)
	token, ok := stage.claimInFlight(session)
	require.True(t, ok)
	stage.completeInFlight(session, token)
	for range 2 {
		write, _, _ := runHTTPFlow(t, srv, "POST", "/api/payout", headers, nil, 200)
		require.Equal(t, 2, write.Trajectory.Score)
	}
	require.Len(t, stage.ch, 1)
	item := <-stage.ch
	require.True(t, item.advisoryOnly)
	require.Equal(t, []string{"email_change"}, item.snap.Trajectory.Completed)
}
