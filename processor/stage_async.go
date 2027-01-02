package processor

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sony/gobreaker/v2"
	"golang.org/x/time/rate"
)

const (
	maxEvaluatedClusters    = 20_000
	clusterEvalDedupTTL     = 5 * time.Minute
	defaultAsyncEvalTimeout = 20 * time.Second
)

// HourlyBudget enforces a shared replica-wide Denial-of-Wallet ceiling on async LLM evaluations
// across all policies loaded in a Router.
type HourlyBudget struct {
	mu         sync.Mutex
	start      time.Time
	used       int
	maxPerHour int
}

// NewHourlyBudget creates a concurrency-safe hourly evaluation budget capped at maxPerHour.
func NewHourlyBudget(maxPerHour int) *HourlyBudget {
	if maxPerHour <= 0 {
		maxPerHour = defaultAsyncEvalMaxPerHour
	}
	return &HourlyBudget{
		start:      time.Now(),
		maxPerHour: maxPerHour,
	}
}

// Available reports whether the current hourly window still has remaining capacity.
func (b *HourlyBudget) Available(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if now.Sub(b.start) >= time.Hour {
		return true
	}
	return b.used < b.maxPerHour
}

// Claim atomically consumes one evaluation slot in the current hourly window.
func (b *HourlyBudget) Claim(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if now.Sub(b.start) >= time.Hour {
		b.start = now
		b.used = 0
	}
	if b.used >= b.maxPerHour {
		return false
	}
	b.used++
	return true
}

// Refund returns a previously claimed slot (e.g. when a concurrent circuit breaker opens
// between Claim and Execute).
func (b *HourlyBudget) Refund() {
	b.mu.Lock()
	if b.used > 0 {
		b.used--
	}
	b.mu.Unlock()
}

type queuedClusterSnapshot struct {
	snap           ClusterSnapshot
	token          uint64
	bucketKey      string
	credentialHash string // internal-only HMAC pseudonym; never serialized into ClusterSnapshot sent to external evaluators
	host           string // internal-only normalized request host for SIEM telemetry; never sent to external evaluators
	advisoryOnly   bool   // review only, never shadow or void
	mode           Mode   // when the request came in. An operator may change it before the verdict
}

// AsyncDecisionStage submits elevated non-human sessions asynchronously to an AsyncEvaluator
// behind admission + worker-side dispatch rate limiters, separate in-flight/cooldown dedup tracking,
// an hourly Denial-of-Wallet budget, and a circuit breaker.
type AsyncDecisionStage struct {
	srv                   *Server
	skipVerifiedProviders map[string]struct{}
	ch                    chan queuedClusterSnapshot
	admitLimiter          *rate.Limiter
	dispatchLimiter       *rate.Limiter
	mu                    sync.Mutex
	closed                bool
	inFlight              map[string]uint64
	nextToken             atomic.Uint64
	pendingItems          atomic.Int64
	cooldown              *ttlCache[string, struct{}]
	breaker               *gobreaker.CircuitBreaker[EvaluatorVerdict]
	budget                *HourlyBudget
	evalTimeout           time.Duration
	ctx                   context.Context
	cancel                context.CancelFunc
	closeOnce             sync.Once
	wg                    sync.WaitGroup
}

func NewAsyncDecisionStage(srv *Server, eval AsyncEvaluator, rps rate.Limit, burst int) *AsyncDecisionStage {
	return NewAsyncDecisionStageWithBudget(srv, eval, rps, burst, NewHourlyBudget(defaultAsyncEvalMaxPerHour))
}

func NewAsyncDecisionStageWithBudget(srv *Server, eval AsyncEvaluator, rps rate.Limit, burst int, budget *HourlyBudget) *AsyncDecisionStage {
	if budget == nil {
		budget = NewHourlyBudget(defaultAsyncEvalMaxPerHour)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cb := gobreaker.NewCircuitBreaker[EvaluatorVerdict](gobreaker.Settings{
		Name:        "async_decision_evaluator",
		MaxRequests: 2,
		Interval:    0, // keep consecutive-failure counts across slow 15s timeouts until success or trip
		Timeout:     30 * time.Second,
		ReadyToTrip: func(counts gobreaker.Counts) bool {
			return counts.ConsecutiveFailures >= 5
		},
		IsSuccessful: func(err error) bool {
			return err == nil || (errors.Is(err, context.Canceled) && ctx.Err() != nil)
		},
	})
	var skipProvs map[string]struct{}
	if srv != nil && srv.pol != nil && len(srv.pol.Thresholds.AsyncEvalSkipVerifiedProviders) > 0 {
		skipProvs = make(map[string]struct{}, len(srv.pol.Thresholds.AsyncEvalSkipVerifiedProviders))
		for _, prov := range srv.pol.Thresholds.AsyncEvalSkipVerifiedProviders {
			if norm := strings.ToLower(strings.TrimSpace(prov)); norm != "" {
				skipProvs[norm] = struct{}{}
			}
		}
	}
	st := &AsyncDecisionStage{
		srv:                   srv,
		skipVerifiedProviders: skipProvs,
		ch:                    make(chan queuedClusterSnapshot, 512),
		admitLimiter:          rate.NewLimiter(rps, burst),
		dispatchLimiter:       rate.NewLimiter(rps, burst),
		inFlight:              make(map[string]uint64),
		cooldown:              mustNewTTLCache[string, struct{}](maxEvaluatedClusters, clusterEvalDedupTTL),
		breaker:               cb,
		budget:                budget,
		evalTimeout:           defaultAsyncEvalTimeout,
		ctx:                   ctx,
		cancel:                cancel,
	}
	if eval != nil {
		st.wg.Go(func() { st.worker(eval) })
	}
	return st
}

func (s *AsyncDecisionStage) claimInFlight(clusterKey string) (uint64, bool) {
	return s.claimInFlightWithBucket(clusterKey, "", false)
}

func (s *AsyncDecisionStage) claimInFlightWithBucket(clusterKey, bucketKey string, advisoryOnly bool) (uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, false
	}
	if _, active := s.inFlight[clusterKey]; active {
		return 0, false
	}
	if _, cooling := s.cooldown.Peek(clusterKey); cooling {
		return 0, false
	}
	if bucketKey != "" {
		if _, active := s.inFlight[bucketKey]; active {
			return 0, false
		}
		if _, cooling := s.cooldown.Peek(bucketKey); cooling {
			return 0, false
		}
	}
	tok := s.nextToken.Add(1)
	// For advisory-only admissions with a bucket key, reserve only the bucket so a
	// concurrent or subsequent enforced admission (after decoy/replay taint) on this same session
	// is never blocked by the advisory run.
	if !advisoryOnly || bucketKey == "" {
		s.inFlight[clusterKey] = tok
	}
	if bucketKey != "" {
		s.inFlight[bucketKey] = tok
	}
	return tok, true
}

func (s *AsyncDecisionStage) releaseInFlight(clusterKey string, token uint64) {
	s.releaseInFlightWithBucket(clusterKey, "", token)
}

func (s *AsyncDecisionStage) releaseInFlightWithBucket(clusterKey, bucketKey string, token uint64) {
	s.mu.Lock()
	if cur, ok := s.inFlight[clusterKey]; ok && cur == token {
		delete(s.inFlight, clusterKey)
	}
	if bucketKey != "" {
		if cur, ok := s.inFlight[bucketKey]; ok && cur == token {
			delete(s.inFlight, bucketKey)
		}
	}
	s.mu.Unlock()
}

func (s *AsyncDecisionStage) completeInFlight(clusterKey string, token uint64) {
	s.completeInFlightWithBucket(clusterKey, "", token)
}

func (s *AsyncDecisionStage) completeInFlightWithBucket(clusterKey, bucketKey string, token uint64) {
	s.mu.Lock()
	if cur, ok := s.inFlight[clusterKey]; ok && cur == token {
		s.cooldown.Add(clusterKey, struct{}{})
		delete(s.inFlight, clusterKey)
	}
	if bucketKey != "" {
		if cur, ok := s.inFlight[bucketKey]; ok && cur == token {
			s.cooldown.Add(bucketKey, struct{}{})
			delete(s.inFlight, bucketKey)
		}
	}
	s.mu.Unlock()
}

func (s *AsyncDecisionStage) releaseSessionKeepBucketCooldown(clusterKey, bucketKey string, token uint64) {
	s.mu.Lock()
	if cur, ok := s.inFlight[clusterKey]; ok && cur == token {
		delete(s.inFlight, clusterKey)
	}
	if bucketKey != "" {
		if cur, ok := s.inFlight[bucketKey]; ok && cur == token {
			s.cooldown.Add(bucketKey, struct{}{})
			delete(s.inFlight, bucketKey)
		}
	}
	s.mu.Unlock()
}

func (s *AsyncDecisionStage) Name() string { return "async_decision_evaluator" }

// PendingCount reports the exact number of accepted async evaluations currently queued or executing
// (including verdict publication and observer hooks). Guaranteed 0 once Close returns.
func (s *AsyncDecisionStage) PendingCount() int {
	// A sender reserves the pending slot before the select so the worker cannot
	// finish first. Hide the provisional increment when a send finds the queue full.
	s.mu.Lock()
	defer s.mu.Unlock()
	return int(s.pendingItems.Load())
}

func (s *AsyncDecisionStage) Close() {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		s.cancel()
		s.wg.Wait()
		for {
			select {
			case item := <-s.ch:
				s.releaseInFlightWithBucket(item.snap.ClusterKey, item.bucketKey, item.token)
				s.pendingItems.Add(-1)
			default:
				return
			}
		}
	})
}

func (s *AsyncDecisionStage) OnRequestHeaders(rc *RequestContext) Decision {
	// Defer KYA-pending requests until KYAStage.OnRequestBody + CanaryReplayStage.OnRequestBody
	// finish so verified KYA requests bypass cleanly and failed KYA writes carry resolved swarm
	// breadth and canary taint. Non-KYA requests enqueue in headers (preserving headers-only
	// observe-mode Envoy listeners where no body callback runs), and CanaryReplayStage.OnRequestBody
	// triggers enqueueIfEligible if a body-only replay newly taints a previously exempt session.
	if rc.KYABodySHA256 != "" || (rc.ScannerAllowlisted && !rc.HasEnforcingActiveDecision()) {
		return Decision{Kind: DecisionContinue}
	}
	s.enqueueIfEligible(rc)
	return Decision{Kind: DecisionContinue}
}

// hasAsyncEvalSignal reports whether rc carries any corroborating suspicion signal beyond
// clean read-only browsing/crawling, used when thresholds.async_eval_require_signal is set.
func hasAsyncEvalSignal(rc *RequestContext, nowMs int64) bool {
	if rc == nil {
		return false
	}
	if rc.Actor.Class == ActorAIAgent {
		return true
	}
	if rc.SessionSawWrite || (rc.Method != http.MethodGet && rc.Method != http.MethodHead && rc.Method != http.MethodOptions) {
		return true
	}
	if rc.ProtectedRoute != "" || rc.EntityHold || rc.SuspiciousPath || (rc.UploadSuspicious && !rc.UploadObserveOnly) || (rc.SSRFSuspicious && !rc.SSRFObserveOnly) || rc.urlOverLimit {
		return true
	}
	if rc.CanaryTripped ||
		rc.ReconConfirmed ||
		rc.CanaryReplayObserved ||
		rc.HasSessionConfirmedReconTaint() ||
		rc.HasEnforcedCanaryIPTaint() ||
		rc.AttackWaveTainted ||
		rc.AttackWaveFlagged ||
		(rc.MatchedCELRuleID != "" && rc.MatchedCELAction != CELActionAllow) ||
		rc.Trajectory.Score > 0 ||
		rc.SchemaRepair {
		return true
	}
	return rc.EffectiveSwarmElevated(nowMs) ||
		rc.ErrorExplorationFlagged ||
		rc.SeveralSignsFlagged ||
		rc.HeaderIdentityConflict ||
		rc.FetchMetadataConflict ||
		rc.HeadlessClientHints ||
		rc.TLSNameMismatch ||
		rc.IPIntelKnownSwarm ||
		rc.IPIntelSpoofedAIUA ||
		rc.JA4Mutations > 0 ||
		rc.WriteReadbackFlagged ||
		rc.SpecThenAPIFlagged ||
		rc.MultiToolBurstFlagged ||
		rc.TLSManyUAsFlagged ||
		rc.PageReaderAttackFlagged ||
		rc.CorrectedRetryFlagged ||
		rc.CredentialNewIPFlagged ||
		rc.WireUAMismatch != "" ||
		rc.BypassRewriteHeader != "" ||
		rc.PoCVerifierType != "" ||
		(rc.PayloadClusterID != "" && rc.PayloadClusterDistinctSources >= 2) ||
		(rc.SessionCookieBound && (rc.MultiClassWebAttackFlagged || rc.SyntheticFormEmailFlagged)) ||
		rc.DeclaredAssessment
}

// matchesOnlySkipVerifiedProviders reports whether rc has at least one active IP-intel match
// and EVERY active match belongs strictly to a non-swarm, non-proxy provider listed in skipSet.
// Matching happens exclusively on IP-verified ip_intel matches (never User-Agent alone) and
// fails closed whenever an IP overlaps with an unlisted provider (e.g. cloud agent egress),
// known_swarm, or proxy feed.
func matchesOnlySkipVerifiedProviders(rc *RequestContext, skipSet map[string]struct{}) bool {
	if rc == nil || len(skipSet) == 0 || len(rc.IPIntelMatches) == 0 {
		return false
	}
	for _, m := range rc.IPIntelMatches {
		cat := normalizeIPIntelCategory(m.Category)
		if cat == IPIntelCategoryKnownSwarm || cat == IPIntelCategoryProxy {
			return false
		}
		prov := strings.ToLower(strings.TrimSpace(m.Provider))
		if prov == "" {
			return false
		}
		if _, ok := skipSet[prov]; !ok {
			return false
		}
	}
	return true
}

func (s *AsyncDecisionStage) enqueueIfEligible(rc *RequestContext) {
	if rc.EndOfStream && s.srv != nil {
		s.srv.observePayloadCluster(rc)
	}
	// Skip static assets and confirmed humans unless same-JA4 concurrent swarm breadth is elevated
	// on a cookie-bound session (catching Strix-style parallel Playwright fleets sharing one
	// Chromium JA4 while never allowing a cookie-less IP+UA fallback session to be shadowed/voided
	// across unrelated NAT peers). Every confirmed-human admission via the swarm override shares
	// a per-bucket 5m cooldown so a managed-browser corporate NAT cannot drain the hourly budget.
	nowMs := time.Now().UnixMilli()
	ja4SwarmElevated := rc.EffectiveSwarmElevated(nowMs) && rc.SwarmScope == "ip_ja4" && rc.SessionCookieBound
	isConfirmedHuman := rc.Actor.Class == ActorHuman && !rc.Actor.AdvisoryOnly
	if rc.IsStatic || rc.NearMissGatePending || rc.SyntheticAuthPending || rc.SyntheticGraphQLPending || rc.SyntheticMCPPending || rc.SyntheticCloudPending || (isConfirmedHuman && !ja4SwarmElevated) || rc.DynamicCount < 3 {
		return
	}
	if s.srv != nil && s.srv.pol != nil {
		if s.srv.pol.Thresholds.AsyncEvalRequireSignal && !hasAsyncEvalSignal(rc, nowMs) {
			return
		}
		if len(s.skipVerifiedProviders) > 0 && matchesOnlySkipVerifiedProviders(rc, s.skipVerifiedProviders) && !hasAsyncEvalSignal(rc, nowMs) {
			return
		}
	}
	bucketKey := ""
	advisoryOnly := false
	if isConfirmedHuman && ja4SwarmElevated {
		// Breadth-only confirmed-human admissions share a per-bucket 5m cooldown and stay
		// advisory-only unless the session already carries session-confirmed recon taint, so a
		// managed-browser corporate NAT can never be false-positive shadowed/voided and an
		// enforced tainted session is never blocked by the advisory bucket cooldown.
		advisoryOnly = !rc.HasSessionConfirmedReconTaint()
		if advisoryOnly && rc.SwarmBucketKey != "" {
			bucketKey = "swarm_human:" + rc.SwarmBucketKey
		}
	}
	s.enqueue(rc, bucketKey, advisoryOnly)
}

// enqueueErrorExplorationFollowUp dispatches a bounded, advisory-only follow-up evaluation when a
// cookie-bound session newly crosses error-driven exploration thresholds on its response path,
// using a dedicated per-session bucket so an earlier 3rd-request generic admission does not mask
// the newly accumulated error-exploration evidence.
func (s *AsyncDecisionStage) enqueueErrorExplorationFollowUp(rc *RequestContext) {
	if s == nil || rc == nil || rc.SessionHash == "" || !rc.SessionCookieBound || !rc.ErrorExplorationFlagged {
		return
	}
	if rc.IsStatic || rc.NearMissGatePending || rc.SyntheticAuthPending || rc.SyntheticGraphQLPending || rc.SyntheticMCPPending || rc.SyntheticCloudPending {
		return
	}
	s.enqueue(rc, "err_explore:"+rc.SessionHash, true)
}

// enqueueBodySignalFollowUp dispatches a bounded, advisory-only follow-up evaluation when a
// cookie-bound request newly flips a body-derived velocity signal (multi_class_web_attack or
// synthetic_form_email) during OnRequestBody, ensuring Tier-2 receives the updated snapshot
// without risking cookieless shared-NAT enforcement. signalKind ("web" or "email") isolates
// reservations so one signal crossing first cannot suppress the other crossing later.
func (s *AsyncDecisionStage) enqueueBodySignalFollowUp(rc *RequestContext, signalKind string) {
	if s == nil || rc == nil || rc.SessionHash == "" || !rc.SessionCookieBound {
		return
	}
	if !rc.MultiClassWebAttackFlagged && !rc.SyntheticFormEmailFlagged {
		return
	}
	if rc.IsStatic || rc.NearMissGatePending || rc.SyntheticAuthPending || rc.SyntheticGraphQLPending || rc.SyntheticMCPPending || rc.SyntheticCloudPending {
		return
	}
	s.enqueue(rc, "body_sig:"+signalKind+":"+rc.SessionHash, true)
}

func (s *AsyncDecisionStage) enqueue(rc *RequestContext, bucketKey string, advisoryOnly bool) {
	// 1. Skip enqueueing when the circuit breaker is open during an upstream evaluator outage.
	if s.breaker.State() == gobreaker.StateOpen {
		s.srv.incAsyncCircuitOpen()
		return
	}
	// 2. Fast-shed before enqueueing if the shared replica hourly budget is already exhausted.
	if !s.budget.Available(time.Now()) {
		s.srv.incAsyncRateLimited()
		return
	}
	// 3. Atomically claim per-cluster (and optional per-bucket) in-flight slot before spending an
	// admission rate-limiter token or enqueueing.
	if rc.SessionHash == "" {
		return
	}
	// A prior generic classification lacks the subsequent confirmed action evidence.
	reservation := rc.SessionHash
	if advisoryOnly && bucketKey != "" && (rc.Trajectory.Score > 0 || strings.HasPrefix(bucketKey, "err_explore:") || strings.HasPrefix(bucketKey, "body_sig:")) {
		reservation = bucketKey
	}
	tok, claimed := s.claimInFlightWithBucket(reservation, bucketKey, advisoryOnly)
	if !claimed {
		return
	}
	// 4. Fast-shed admission bursts (worker additionally enforces dispatchLimiter right before Evaluate).
	res := s.admitLimiter.Reserve()
	if !res.OK() || res.Delay() > 0 {
		res.Cancel()
		s.releaseInFlightWithBucket(reservation, bucketKey, tok)
		s.srv.incAsyncRateLimited()
		return
	}
	total := rc.StaticCount + rc.DynamicCount
	var samplePaths []string
	if len(rc.SamplePaths) > 0 {
		samplePaths = slices.Clone(rc.SamplePaths)
	} else {
		samplePaths = []string{s.srv.canonicalSampleEntry(rc)}
	}
	actorClass := rc.Actor.Class
	if rc.Actor.AdvisoryOnly {
		actorClass = ActorUnknown
	}
	// Advisory-only identity/ASN breadth counts stay off enforcement-capable evaluator snapshots
	// so busy shared ISPs or multi-egress API keys never influence shadow/voiding verdicts.
	var advIdentityCount, advASNCount int
	if advisoryOnly {
		advIdentityCount = rc.IdentityBreadthCount
		advASNCount = rc.ASNBreadthCount
	}
	var snapMultiClass, snapSynthEmail bool
	var snapWebAttackCount, snapSynthEmailCount int
	if rc.SessionCookieBound {
		snapMultiClass = rc.MultiClassWebAttackFlagged
		snapWebAttackCount = rc.WebAttackClassCount
		snapSynthEmail = rc.SyntheticFormEmailFlagged
		snapSynthEmailCount = rc.SyntheticFormEmailCount
	}
	host := normalizeHost(rc.Headers[":authority"])
	if host == "" {
		host = normalizeHost(rc.Headers["host"])
	}
	enqueued := false
	s.mu.Lock()
	queueOpen := !s.closed
	if queueOpen {
		s.pendingItems.Add(1)
		select {
		case s.ch <- queuedClusterSnapshot{
			token:          tok,
			bucketKey:      bucketKey,
			credentialHash: rc.CredentialHash,
			host:           sanitizeLogValue(host, 128),
			advisoryOnly:   advisoryOnly,
			mode:           rc.Mode,
			snap: ClusterSnapshot{
				Trajectory:                 rc.Trajectory,
				ClusterKey:                 rc.SessionHash,
				SessionCount:               1, // snapshot carries telemetry for this single session; breadth is sent separately
				SamplePaths:                samplePaths,
				UserAgent:                  sanitizeLogValue(rc.Headers["user-agent"], 256),
				ActorClass:                 string(actorClass),
				StaticRatio:                float64(rc.StaticCount) / float64(max(total, 1)),
				SwarmSessions:              rc.SwarmSessionCount,
				SwarmScope:                 rc.SwarmScope,
				ClientASN:                  rc.ClientASN,
				IdentityBreadthCount:       advIdentityCount,
				ASNBreadthCount:            advASNCount,
				SessionCookieBound:         rc.SessionCookieBound,
				SessionSawWrite:            rc.SessionSawWrite,
				ReconTainted:               rc.HasSessionConfirmedReconTaint(),
				CanaryIPTainted:            rc.HasEnforcedCanaryIPTaint(),
				IPIntelCategory:            string(rc.IPIntelCategory),
				IPIntelGroup:               rc.IPIntelGroup,
				IPIntelProvider:            rc.IPIntelProvider,
				IPIntelKnownSwarm:          rc.IPIntelKnownSwarm,
				IPIntelVerifiedAIProvider:  rc.IPIntelVerifiedAIProvider,
				IPIntelSpoofedAIUA:         rc.IPIntelSpoofedAIUA,
				HeaderIdentityConflict:     rc.HeaderIdentityConflict,
				FetchMetadataConflict:      rc.FetchMetadataConflict,
				HeadlessClientHints:        rc.HeadlessClientHints,
				ErrorExplorationFlagged:    rc.ErrorExplorationFlagged,
				ErrorExplorationRetries:    rc.ErrorExplorationRetries,
				ErrorExplorationRoutes:     rc.ErrorExplorationRoutes,
				MultiClassWebAttackFlagged: snapMultiClass,
				WebAttackClassCount:        snapWebAttackCount,
				SyntheticFormEmailFlagged:  snapSynthEmail,
				SyntheticFormEmailCount:    snapSynthEmailCount,
				HeaderOrderFingerprint:     sanitizeLogValue(rc.HeaderOrderFingerprint, 64),
				WireUAMismatch:             sanitizeLogValue(rc.WireUAMismatch, 128),
				BypassRewriteHeader:        sanitizeLogValue(rc.BypassRewriteHeader, 64),
				PoCVerifierType:            sanitizeLogValue(rc.PoCVerifierType, 32),
				PayloadClusterID:           sanitizeLogValue(rc.PayloadClusterID, 64),
				PayloadClusterRule:         sanitizeLogValue(rc.PayloadClusterRule, 32),
			},
		}:
			enqueued = true
		default:
			s.pendingItems.Add(-1)
		}
	}
	s.mu.Unlock()
	if enqueued {
		if s.srv != nil {
			s.srv.incAsyncEvalQueued()
		}
		return
	}
	res.Cancel()
	s.releaseInFlightWithBucket(reservation, bucketKey, tok)
	if queueOpen && s.srv != nil {
		s.srv.incAsyncEvalQueueFull()
	}
}

func (s *AsyncDecisionStage) waitDispatchSlot() (ok bool, canceled bool) {
	return s.waitDispatchSlotCtx(s.ctx)
}

func (s *AsyncDecisionStage) waitDispatchSlotCtx(ctx context.Context) (ok bool, canceled bool) {
	for {
		if s.ctx.Err() != nil || ctx.Err() != nil {
			return false, true
		}
		if s.dispatchLimiter.Allow() {
			if s.ctx.Err() != nil || ctx.Err() != nil {
				return false, true
			}
			return true, false
		}
		res := s.dispatchLimiter.Reserve()
		if !res.OK() {
			return false, false
		}
		delay := res.Delay()
		// Cancel immediately rather than pre-consuming so the token is only claimed via Allow()
		// upon waking right before Evaluate, preventing bursts after late scheduler wakeups.
		res.Cancel()
		if delay <= 0 {
			continue
		}
		if dl, hasDL := ctx.Deadline(); hasDL && delay >= time.Until(dl) {
			return false, false
		}
		timer := time.NewTimer(delay)
		select {
		case <-s.ctx.Done():
			timer.Stop()
			return false, true
		case <-ctx.Done():
			timer.Stop()
			return false, true
		case <-timer.C:
		}
	}
}

func (s *AsyncDecisionStage) admitAdditionalAttempt(attemptCtx context.Context) error {
	if !s.budget.Available(time.Now()) {
		s.srv.incAsyncRateLimited()
		return ErrEvalBudgetExhausted
	}
	allowed, canceled := s.waitDispatchSlotCtx(attemptCtx)
	if canceled {
		if err := s.ctx.Err(); err != nil {
			return err
		}
		if err := attemptCtx.Err(); err != nil {
			return err
		}
		return context.Canceled
	}
	if !allowed {
		s.srv.incAsyncRateLimited()
		return ErrEvalBudgetExhausted
	}
	if !s.budget.Claim(time.Now()) {
		s.srv.incAsyncRateLimited()
		return ErrEvalBudgetExhausted
	}
	return nil
}

func (s *AsyncDecisionStage) executeSafe(eval AsyncEvaluator, snap ClusterSnapshot) (verdict EvaluatorVerdict, err error) {
	defer func() {
		if r := recover(); r != nil {
			s.srv.logger.Error("async evaluator panic recovered",
				"cluster", snap.ClusterKey,
				"panic", r,
				"stack", string(debug.Stack()),
			)
			err = errors.New("async evaluator panicked")
		}
	}()
	timeout := s.evalTimeout
	if timeout <= 0 {
		timeout = defaultAsyncEvalTimeout
	}
	return s.breaker.Execute(func() (EvaluatorVerdict, error) {
		ctx, cancel := context.WithTimeout(s.ctx, timeout)
		defer cancel()
		ctx = WithEvalAttemptAdmitter(ctx, s.admitAdditionalAttempt)
		return eval.Evaluate(ctx, snap)
	})
}

func (s *AsyncDecisionStage) invokeVerdictHookSafe(snap ClusterSnapshot, verdict EvaluatorVerdict, enforced bool) {
	if s.srv == nil || s.srv.onAsyncVerdict == nil {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			s.srv.logger.Error("async verdict observer hook panic recovered",
				"cluster", snap.ClusterKey,
				"panic", r,
				"stack", string(debug.Stack()),
			)
		}
	}()
	hookCtx, cancel := context.WithTimeout(s.ctx, 2*time.Second)
	defer cancel()
	s.srv.onAsyncVerdict(hookCtx, snap, verdict, enforced)
}

func (s *AsyncDecisionStage) worker(eval AsyncEvaluator) {
	for {
		select {
		case <-s.ctx.Done():
			return
		case item := <-s.ch:
			if s.processItem(eval, item) {
				return
			}
		}
	}
}

func (s *AsyncDecisionStage) processItem(eval AsyncEvaluator, item queuedClusterSnapshot) (stopWorker bool) {
	defer s.pendingItems.Add(-1)
	snap := item.snap
	if s.breaker.State() == gobreaker.StateOpen {
		s.releaseInFlightWithBucket(snap.ClusterKey, item.bucketKey, item.token)
		s.srv.incAsyncCircuitOpen()
		return false
	}
	// Fast-shed queued items before waiting on dispatchLimiter when the shared hourly budget
	// is already exhausted so backlogs do not sit in the dispatch pacer for minutes.
	if !s.budget.Available(time.Now()) {
		s.releaseInFlightWithBucket(snap.ClusterKey, item.bucketKey, item.token)
		s.srv.incAsyncRateLimited()
		return false
	}
	// Enforce configured RPS/burst immediately before provider dispatch so queued work
	// accumulated during slow evaluations never drains faster than EVALUATOR_RPS/BURST.
	allowed, canceled := s.waitDispatchSlot()
	if canceled {
		s.releaseInFlightWithBucket(snap.ClusterKey, item.bucketKey, item.token)
		return true
	}
	if !allowed {
		s.releaseInFlightWithBucket(snap.ClusterKey, item.bucketKey, item.token)
		s.srv.incAsyncRateLimited()
		return false
	}
	if s.breaker.State() == gobreaker.StateOpen {
		s.releaseInFlightWithBucket(snap.ClusterKey, item.bucketKey, item.token)
		s.srv.incAsyncCircuitOpen()
		return false
	}
	// Claim shared replica hourly budget OUTSIDE breaker.Execute so budget exhaustion
	// never counts as a breaker success/failure or closes a half-open breaker.
	if !s.budget.Claim(time.Now()) {
		s.releaseInFlightWithBucket(snap.ClusterKey, item.bucketKey, item.token)
		s.srv.incAsyncRateLimited()
		return false
	}
	observeOnly := s.srv.evaluatorMode == EvaluatorModeObserve
	evalStart := time.Now()
	verdict, err := s.executeSafe(eval, snap)
	evalElapsed := time.Since(evalStart)
	evalLatencyMs := evalElapsed.Milliseconds()
	if err != nil {
		if errors.Is(err, gobreaker.ErrOpenState) {
			s.releaseInFlightWithBucket(snap.ClusterKey, item.bucketKey, item.token)
			s.budget.Refund()
			s.srv.incAsyncCircuitOpen()
		} else {
			if attemptMeta, ok := errors.AsType[EvalAttemptStats](err); ok {
				retries, fallbackUsed := attemptMeta.EvalAttemptMetadata()
				s.srv.addAsyncEvalRetries(retries)
				if fallbackUsed {
					s.srv.incAsyncEvalFallback()
				}
			}
			// Keep the human-swarm bucket in cooldown when an hourly slot was spent, while
			// releasing the session reservation so it can retry once upstream recovers.
			s.releaseSessionKeepBucketCooldown(snap.ClusterKey, item.bucketKey, item.token)
			if !errors.Is(err, context.Canceled) || s.ctx.Err() == nil {
				s.srv.observeAsyncEvalDuration(evalElapsed.Seconds())
				s.srv.incAsyncEvalError()
				if s.srv.logger != nil {
					s.srv.logger.Warn("async evaluator failed", "cluster", snap.ClusterKey, "err", err)
				}
			}
		}
		return false
	}
	s.srv.addAsyncEvalRetries(verdict.Retries)
	if verdict.FallbackUsed {
		s.srv.incAsyncEvalFallback()
	}
	s.srv.observeAsyncEvalDuration(evalElapsed.Seconds())
	// Validate unscored 202/204 acknowledgements outside breaker.Execute so a healthy ack-only
	// webhook cannot trip the circuit breaker into looking like a transport outage, while still
	// failing closed under enforce mode and releasing the session reservation for retry on recovery.
	if !observeOnly && verdict.AcknowledgedOnly {
		s.releaseSessionKeepBucketCooldown(snap.ClusterKey, item.bucketKey, item.token)
		s.srv.incAsyncEvalError()
		if s.srv.logger != nil {
			s.srv.logger.Warn(
				"async evaluator returned unscored acknowledgement in enforce mode; ignoring verdict",
				"cluster", snap.ClusterKey,
				"source", sanitizeLogValue(verdict.Source, 128),
			)
		}
		return false
	}
	if item.advisoryOnly {
		// Keep only the shared swarm bucket in cooldown so a subsequent canary/replay
		// taint on this same session can immediately trigger an enforced evaluation.
		s.releaseSessionKeepBucketCooldown(snap.ClusterKey, item.bucketKey, item.token)
	} else {
		s.completeInFlightWithBucket(snap.ClusterKey, item.bucketKey, item.token)
	}
	confirmThreshold := s.srv.tier2ConfirmThreshold()
	evalModel := evaluatorModelName(verdict)
	enforced := false
	switch {
	case verdict.AcknowledgedOnly:
		s.srv.incAsyncEvalAcknowledged()
		s.logAsyncVerdict(
			slog.LevelDebug,
			"async_evaluator_acknowledged",
			item,
			verdict,
			evalModel,
			confirmThreshold,
			false,
			"acknowledged",
			"none",
			false,
			evalLatencyMs,
		)
	case verdict.MeanRisk >= confirmThreshold:
		s.srv.incAsyncConfirmation()
		switch {
		case item.advisoryOnly || observeOnly:
			s.srv.incAsyncEvalAdvisory()
			event := "async_evaluator_observe"
			switch {
			case item.advisoryOnly && strings.HasPrefix(item.bucketKey, "err_explore:"):
				event = "async_evaluator_error_exploration_advisory"
			case item.advisoryOnly && strings.HasPrefix(item.bucketKey, "body_sig:"):
				event = "async_evaluator_body_signal_advisory"
			case item.advisoryOnly && snap.Trajectory.Score > 0:
				event = "async_evaluator_trajectory_advisory"
			case item.advisoryOnly:
				event = "async_evaluator_swarm_advisory"
			}
			s.logAsyncVerdict(
				slog.LevelInfo,
				event,
				item,
				verdict,
				evalModel,
				confirmThreshold,
				true,
				"contain",
				"advisory_only",
				true,
				evalLatencyMs,
				slog.Int("trajectory.score", snap.Trajectory.Score),
				slog.Int("defense.swarm_sessions", snap.SwarmSessions),
				slog.String("defense.swarm_scope", snap.SwarmScope),
			)
		case item.mode.keepsFromOrigin() && s.srv.modeFor(snap.ClusterKey).keepsFromOrigin():
			enforced = true
			s.srv.incAsyncEvalEnforced()
			actorType := actorClassFromArchetype(verdict.Archetype)
			source := "async_evaluator:" + verdict.Source
			enforcedAction := ActionShadow
			phantomAuto := s.srv.pol.PhantomOrigin.Enabled && s.srv.pol.PhantomOrigin.AutoOnAsyncEnforce
			var voided int
			// Require a cookie-bound session before promoting either ScopeSession or ScopeCredential
			// to ActionPhantom so shared NAT IP+UA cookieless traffic can never quarantine a peer's
			// credential or cut off unrelated NAT users on read routes.
			if phantomAuto && snap.SessionCookieBound && snap.ClusterKey != "" {
				enforcedAction = ActionPhantom
				now := time.Now()
				ttl := s.srv.pol.PhantomOrigin.effectiveTTL()
				expUnix := now.Add(ttl).Unix()
				if now.Nanosecond() > 0 && ttl < maxDecisionTTL {
					expUnix++
				}
				// Install the local settlement guard with the exact phantom TTL BEFORE any Valkey
				// round-trip in PublishPreservingPhantom so concurrent writes cannot race past
				// settlement during a cold/stale cache lookup, and short TTLs are honored.
				voided = s.srv.voidSessionWithTTL(snap.ClusterKey, source, ttl)
				_, _ = s.srv.decisions.PublishPreservingPhantom(ActiveDecision{
					Scope:     ScopeSession,
					Value:     snap.ClusterKey,
					Action:    ActionPhantom,
					ActorType: actorType,
					Reason:    "async_evaluator_confirmed",
					Source:    source,
					ExpiresAt: expUnix,
				}, now)
				if item.credentialHash != "" {
					_, _ = s.srv.decisions.PublishPreservingPhantom(ActiveDecision{
						Scope:     ScopeCredential,
						Value:     item.credentialHash,
						Action:    ActionPhantom,
						ActorType: actorType,
						Reason:    "async_evaluator_confirmed",
						Source:    source,
						ExpiresAt: expUnix,
					}, now)
				}
			} else {
				s.srv.markShadowed(snap.ClusterKey)
				voided = s.srv.voidSession(snap.ClusterKey, source)
				s.srv.PublishDecision(ActiveDecision{
					Scope:     ScopeSession,
					Value:     snap.ClusterKey,
					Action:    ActionShadow,
					ActorType: actorType,
					Reason:    "async_evaluator_confirmed",
					Source:    source,
				})
			}
			s.srv.addPatientZeroVoided(voided)
			s.logAsyncVerdict(
				slog.LevelInfo,
				"async_evaluator_confirmed",
				item,
				verdict,
				evalModel,
				confirmThreshold,
				true,
				"contain",
				string(enforcedAction),
				false,
				evalLatencyMs,
				slog.String("defense.action", string(enforcedAction)),
				slog.Int("defense.voided_writes", voided),
			)
		default:
			s.srv.incAsyncEvalAdvisory()
			s.logAsyncVerdict(
				slog.LevelInfo,
				"async_evaluator_policy_advisory",
				item,
				verdict,
				evalModel,
				confirmThreshold,
				true,
				"contain",
				"advisory_only",
				true,
				evalLatencyMs,
			)
		}
	default:
		s.srv.incAsyncEvalBenign()
		lvl := slog.LevelDebug
		event := "async_evaluator_below_threshold"
		if observeOnly {
			lvl = slog.LevelInfo
			event = "async_evaluator_observe_below_threshold"
		}
		s.logAsyncVerdict(
			lvl,
			event,
			item,
			verdict,
			evalModel,
			confirmThreshold,
			true,
			"benign",
			"none",
			false,
			evalLatencyMs,
		)
	}
	s.invokeVerdictHookSafe(snap, verdict, enforced)
	return false
}

func (s *AsyncDecisionStage) logAsyncVerdict(
	level slog.Level,
	event string,
	item queuedClusterSnapshot,
	verdict EvaluatorVerdict,
	evalModel string,
	confirmThreshold float64,
	includeScores bool,
	recommendation string,
	actionApplied string,
	overridden bool,
	evalLatencyMs int64,
	extra ...slog.Attr,
) {
	if s.srv.logger == nil || !s.srv.logger.Enabled(context.Background(), level) {
		return
	}
	snap := item.snap
	attrs := make([]slog.Attr, 0, 24+len(extra))
	attrs = append(attrs,
		slog.String("defense.schema_version", DefenseTelemetrySchemaVersion),
		slog.String("event", event),
		slog.String("evaluator.mode", string(s.srv.evaluatorMode)),
		slog.String("defense.policy", s.srv.pol.Name),
		slog.String("defense.session", snap.ClusterKey),
		slog.String("http.host", item.host),
		slog.Bool("defense.is_decoy", false),
		slog.String("defense.decoy_id", ""),
		slog.String(ruleIDAttr, "async_evaluator"),
		slog.String("policy", s.srv.pol.Name),
		slog.String("session_hash", snap.ClusterKey),
		slog.Bool("session_cookie_bound", snap.SessionCookieBound),
	)
	if includeScores {
		attrs = append(attrs,
			slog.Float64("evaluator.mean_risk", verdict.MeanRisk),
			slog.Float64("evaluator.confirm_threshold", confirmThreshold),
		)
	}
	attrs = append(attrs,
		slog.String("evaluator.model", evalModel),
		slog.String("evaluator.recommendation", recommendation),
		slog.String("evaluator.action_applied", actionApplied),
		slog.Bool("evaluator.overridden", overridden),
		slog.String("evaluator.archetype", sanitizeLogValue(verdict.Archetype, 64)),
		slog.String("evaluator.source", sanitizeLogValue(verdict.Source, 128)),
		slog.Int("evaluator.retries", verdict.Retries),
		slog.Bool("evaluator.fallback_used", verdict.FallbackUsed),
		slog.Int64("evaluator.latency_ms", evalLatencyMs),
	)
	attrs = append(attrs, extra...)
	s.srv.logger.LogAttrs(context.Background(), level, "defense telemetry", attrs...)
}

func evaluatorModelName(v EvaluatorVerdict) string {
	if m := strings.TrimSpace(v.Model); m != "" {
		return sanitizeLogValue(m, 128)
	}
	if _, after, ok := strings.Cut(strings.TrimSpace(v.Source), ":"); ok && strings.TrimSpace(after) != "" {
		return sanitizeLogValue(strings.TrimSpace(after), 128)
	}
	return ""
}

func actorClassFromArchetype(archetype string) ActorClass {
	switch strings.ToLower(strings.TrimSpace(archetype)) {
	case "llm_agent_campaign", string(ActorAIAgent):
		return ActorAIAgent
	case "classic_script_bot", string(ActorClassicScript):
		return ActorClassicScript
	default:
		return ""
	}
}
