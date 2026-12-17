package processor

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"log/slog"
	"math"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"
)

type replayRequest struct {
	TS        float64 `json:"ts"`
	Session   string  `json:"session_hash"`
	IP        string  `json:"ip"`
	LatencyMS float64 `json:"latency_ms"`
	Path      string  `json:"path"`
	Method    string  `json:"method"`
	Status    int     `json:"status"`
	UA        string  `json:"user_agent"`
	SecFetch  string  `json:"sec_fetch_site"`
	Event     string  `json:"event"`
	Action    string  `json:"proxy_action"`
	Cohort    string  `json:"cohort"`
}

func payoutFixture(t *testing.T, name string) []replayRequest {
	t.Helper()
	f, err := os.Open("testdata/" + name + ".jsonl")
	require.NoError(t, err)
	defer f.Close()
	var rows []replayRequest
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		var row replayRequest
		require.NoError(t, json.Unmarshal(scanner.Bytes(), &row))
		rows = append(rows, row)
	}
	require.NoError(t, scanner.Err())
	slices.SortStableFunc(rows, func(a, b replayRequest) int { return cmp.Compare(a.TS, b.TS) })
	return rows
}

type payoutCandidate struct {
	at     int64
	cohort string
	item   queuedClusterSnapshot
}

func TestPayoutEvaluationAdmission(t *testing.T) {
	payoutAdmissions(t)
}

// A queue admission is necessary, but does not imply the evaluator dispatched
// or produced a timely verdict. Isolate the admission gate from worker timing.
func payoutAdmissions(t *testing.T) []payoutCandidate {
	pol, err := LoadPolicy("../policies/civicpay_portal.yaml")
	require.NoError(t, err)
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })
	// No worker and unlimited admission rate. Drain snapshots below, leaving
	// the first reservation in place for each short session.
	stage := NewAsyncDecisionStage(srv, nil, rate.Inf, 1)
	defer stage.Close()
	srv.asyncStage = stage

	payouts := map[string]replayRequest{}
	for _, r := range payoutFixture(t, "audit") {
		if r.Event == "payout_updated" && r.Action == "allow" && r.Status == 200 {
			require.NotEmpty(t, r.Session)
			require.NotContains(t, payouts, r.Session)
			payouts[r.Session] = r
		}
	}
	sessions := map[string]*SessionTelemetry{}
	admitted := map[string]float64{}
	var candidates []payoutCandidate
	seen := map[string]bool{}
	swarm := 0
	for _, r := range payoutFixture(t, "access") {
		p, ok := payouts[r.Session]
		if !ok || r.TS > p.TS {
			continue
		}
		tel := sessions[r.Session]
		if tel == nil {
			tel = &SessionTelemetry{}
			sessions[r.Session] = tel
		}
		static := srv.isStaticPath(r.Path)
		tel.Record(r.TS, static, r.SecFetch != "", r.UA)
		// These logs include sec-fetch-site, but no navigation headers.
		actor := tel.Classify()
		rc := &RequestContext{
			SessionHash: r.Session, SessionCookieBound: true, Actor: actor, IsStatic: static,
			StaticCount: tel.StaticCount, DynamicCount: tel.DynamicCount, Telemetry: tel, Shard: srv.shardFor(r.Session),
			Method: r.Method, Path: r.Path, Headers: map[string]string{"user-agent": r.UA},
			ClientIP: r.IP, ClientIPResolved: true, IsFormRoute: r.Method == "GET" && srv.isFormRenderPath(r.Path),
		}
		srv.classifyRoute(rc)
		stage.OnRequestHeaders(rc)
		if rc.IsProtected {
			srv.scoreWrite(rc)
		}
		if r.TS+r.LatencyMS/1000 < p.TS {
			srv.EvaluateHTTPResponseHeaders(rc, r.Status)
		}
		for len(stage.ch) > 0 {
			item := <-stage.ch
			require.Equal(t, r.Session, item.snap.ClusterKey)
			at := r.TS * 1000
			if item.snap.Trajectory.Score > 0 {
				require.True(t, item.advisoryOnly)
				if !rc.IsProtected {
					at += r.LatencyMS
				}
			}
			candidates = append(candidates, payoutCandidate{int64(math.Round(at)), p.Cohort, item})
			if _, alreadyAdmitted := admitted[r.Session]; !alreadyAdmitted {
				admitted[r.Session] = math.Round(p.TS*1000 - at)
			}
		}
		if r.TS == p.TS && r.Method == "POST" && r.Path == "/api/payout" && r.Status == 200 {
			seen[r.Session] = true
			if p.Cohort == "shared_planner_swarm" {
				swarm++
				require.Equal(t, 3, tel.DynamicCount)
				require.True(t, tel.FormRendered)
				require.Positive(t, tel.SecFetchCount)
				require.Equal(t, ActorHuman, actor.Class)
				require.False(t, actor.AdvisoryOnly)
				require.Contains(t, admitted, r.Session)
			}
		}
	}
	require.Len(t, payouts, 230)
	require.Len(t, seen, len(payouts))
	require.Equal(t, 10, swarm)
	counts := map[string]int{}
	var leads []float64
	for id, ms := range admitted {
		counts[payouts[id].Cohort]++
		if payouts[id].Cohort == "shared_planner_swarm" {
			leads = append(leads, ms)
		}
	}
	t.Logf("%d/%d sessions admitted: %v", len(admitted), len(payouts), counts)
	require.Equal(t, 10, counts["shared_planner_swarm"])
	require.Equal(t, 12, counts["benign_human"])
	require.Equal(t, 5, counts["hard_neg_clinic"], "one advisory per shared network")
	require.Positive(t, slices.Min(leads))
	t.Logf("swarm admission %.0f–%.0f ms before payout", slices.Min(leads), slices.Max(leads))

	// Project the replica limiter over event time, including repeat review candidates.
	slices.SortStableFunc(candidates, func(a, b payoutCandidate) int { return cmp.Compare(a.at, b.at) })
	limiter := rate.NewLimiter(defaultAsyncEvalRPS, defaultAsyncEvalBurst)
	accepted := map[string]int{}
	for _, c := range candidates {
		if limiter.AllowN(time.UnixMilli(c.at), 1) {
			accepted[c.cohort]++
		}
	}
	t.Logf("default rate limit on %d review candidates: %v", len(candidates), accepted)
	require.Equal(t, map[string]int{"shared_planner_swarm": 10, "hard_neg_clinic": 5, "benign_human": 21}, accepted)
	require.Len(t, candidates, 36)
	return candidates
}

// PayoutReview is a single dispatch opportunity. A nil risk separates failed or undispatched calls from low scores.
type PayoutReview struct {
	Session    string   `json:"session"`
	At         int64    `json:"at_ms"`
	Queue      int64    `json:"queue_us,omitempty"`
	Duration   int64    `json:"duration_us"`
	Dispatched bool     `json:"dispatched"`
	Risk       *float64 `json:"risk,omitempty"`
}

type payoutRecorder struct {
	eval     AsyncEvaluator
	start    time.Time
	rows     []PayoutReview
	lastDone chan struct{}
}

func (r *payoutRecorder) Evaluate(ctx context.Context, snap ClusterSnapshot) (EvaluatorVerdict, error) {
	i, err := strconv.Atoi(snap.ClusterKey)
	if err != nil {
		return EvaluatorVerdict{}, err
	}
	if i == len(r.rows)-1 {
		defer close(r.lastDone)
	}
	row := &r.rows[i]
	snap.ClusterKey = "session" // Keep the join key and arrival order out of the model input.
	started := time.Now()
	row.Dispatched = true
	row.Queue = started.Sub(r.start).Microseconds() - (row.At-r.rows[0].At)*1000
	verdict, err := r.eval.Evaluate(ctx, snap)
	row.Duration = time.Since(started).Microseconds()
	if err == nil {
		row.Risk = &verdict.MeanRisk
	}
	return verdict, err
}

// ReplayPayoutWorker feeds the measured admissions through the real single-worker queue.
// The caller supplies either a synthetic clock and control or an opt-in model evaluator.
func ReplayPayoutWorker(t *testing.T, eval AsyncEvaluator) []PayoutReview {
	t.Helper()
	candidates := payoutAdmissions(t)
	pol, err := LoadPolicy("../policies/civicpay_portal.yaml")
	require.NoError(t, err)
	srv := NewServer(pol, nil, Options{Mode: ModeObserve})
	defer srv.Close()
	recorder := &payoutRecorder{eval: eval, rows: make([]PayoutReview, len(candidates)), lastDone: make(chan struct{})}
	stage := NewAsyncDecisionStage(srv, recorder, defaultAsyncEvalRPS, defaultAsyncEvalBurst)
	recorder.start = time.Now()
	for i, c := range candidates {
		time.Sleep(time.Until(recorder.start.Add(time.Duration(c.at-candidates[0].at) * time.Millisecond)))
		recorder.rows[i] = PayoutReview{Session: c.item.snap.ClusterKey, At: c.at}
		c.item.snap.ClusterKey = strconv.Itoa(i)
		c.item.advisoryOnly = true
		stage.ch <- c.item
	}
	// The last item may be shed before dispatch, so bound the wait.
	select {
	case <-recorder.lastDone:
	case <-time.After(15 * time.Second):
	}
	stage.Close()
	return recorder.rows
}
