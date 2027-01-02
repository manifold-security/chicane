package processor

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	watchOnlyField      = "*" // covers every visitor
	allowVisitorTTL     = 24 * time.Hour
	maxObserveOverrides = 500
	overrideSyncWindow  = 5 * time.Second
	overrideSyncRetry   = time.Second // after a failed read, such as a timeout on an idle connection

	notSet       int64 = 0
	neverExpires int64 = math.MaxInt64
)

// observeOverrides lists what an operator switched to observe from the dashboard: every visitor, or
// single ones. Their requests are handled as in ModeObserve, so they are recorded and reach the app.
//
//	"*"                 → watch only, until someone turns trapping back on
//	"shop|1443a96af52d" → one visitor allowed by the policy "shop", for 24 hours
//
// All policies use one list, so one change covers them all. Valkey, when configured, shares it
// between replicas. That happens in the background, so a request never waits for it.
type observeOverrides struct {
	redis *RedisMirror
	key   string

	until atomic.Pointer[map[string]int64] // field → expiry in Unix seconds. Replaced, never edited

	mu sync.Mutex // held by changes and by syncs

	// Removals Valkey has not confirmed yet. Every sync retries them. A missed "watch only" or
	// "allow" is not retried: replaying it could undo someone who turned protection back on since.
	unsavedRemovals map[string]struct{}

	stop    context.CancelFunc
	running sync.WaitGroup
}

func newObserveOverrides(redis *RedisMirror, prefix string) *observeOverrides {
	return &observeOverrides{redis: redis, key: prefix + "observe_overrides", unsavedRemovals: map[string]struct{}{}}
}

// start keeps this replica in step with the others until Close. It does nothing without Valkey.
func (o *observeOverrides) start() {
	if !o.redis.Enabled() {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	o.stop = cancel
	o.running.Go(func() {
		var wait time.Duration
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			wait = overrideSyncWindow
			if !o.sync(time.Now()) {
				wait = overrideSyncRetry
			}
		}
	})
}

// Close must run before Valkey closes, because it makes a last attempt to save pending removals.
func (o *observeOverrides) Close() {
	if o.stop == nil {
		return
	}
	o.stop()
	o.running.Wait()
	o.mu.Lock()
	defer o.mu.Unlock()
	o.retryRemovalsLocked()
}

func (o *observeOverrides) active(field string, now time.Time) bool {
	return o.expiry(field) > now.Unix()
}

func (o *observeOverrides) expiry(field string) int64 {
	current := o.until.Load()
	if current == nil {
		return notSet
	}
	return (*current)[field]
}

// set applies a change here at once, even when Valkey is down. It reports whether Valkey has it. If
// not, a removal is retried, and anything else ends here as soon as Valkey answers again.
func (o *observeOverrides) set(field string, until int64, now time.Time) (bool, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.pullLocked(now) {
		o.dropExpiredLocked(now)
	}

	next, visitors := o.unexpired(now)
	_, known := next[field]
	isNewVisitor := until != notSet && !known && field != watchOnlyField
	if isNewVisitor && visitors >= maxObserveOverrides {
		return false, fmt.Errorf("%d visitors are already allowed; remove one first", maxObserveOverrides)
	}
	if until == notSet {
		delete(next, field)
	} else {
		next[field] = until
	}
	o.until.Store(&next)

	if !o.redis.Enabled() {
		return true, nil
	}
	delete(o.unsavedRemovals, field)
	if o.save(field, until) == nil {
		return true, nil
	}
	if until == notSet {
		o.unsavedRemovals[field] = struct{}{}
	}
	return false, nil
}

// sync saves pending removals, then picks up changes from other replicas. It reports whether Valkey
// answered.
func (o *observeOverrides) sync(now time.Time) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.pullLocked(now)
}

func (o *observeOverrides) pullLocked(now time.Time) bool {
	o.retryRemovalsLocked()
	saved, ok := o.redis.HGetAllRouteShields(o.key)
	if !ok {
		return false
	}

	next := make(map[string]int64, len(saved))
	for field, raw := range saved {
		// A value that isn't a number counts as expired.
		next[field], _ = strconv.ParseInt(raw, 10, 64)
	}
	for field := range o.unsavedRemovals {
		delete(next, field)
	}
	o.until.Store(&next)
	return true
}

// dropExpiredLocked cleans up Valkey. Only an operator's change calls it: with every replica doing it
// all the time, one could delete a visitor that another had just allowed again.
func (o *observeOverrides) dropExpiredLocked(now time.Time) {
	var expired []string
	for field, until := range *o.until.Load() {
		if until <= now.Unix() {
			expired = append(expired, field)
		}
	}
	_ = o.redis.HDelRouteShields(o.key, expired)
}

// retryRemovalsLocked stops at the first failure, so an outage costs one timeout, not one per removal.
func (o *observeOverrides) retryRemovalsLocked() {
	for field := range o.unsavedRemovals {
		if err := o.save(field, notSet); err != nil {
			return
		}
		delete(o.unsavedRemovals, field)
	}
}

func (o *observeOverrides) save(field string, until int64) error {
	if until == notSet {
		return o.redis.HDelRouteShields(o.key, []string{field})
	}
	// The hash gets no expiry of its own: it would end watch only along with the oldest visitor.
	const noKeyTTL = 0
	return o.redis.HSetRouteShield(o.key, field, strconv.FormatInt(until, 10), noKeyTTL)
}

func (o *observeOverrides) unexpired(now time.Time) (next map[string]int64, visitors int) {
	next = map[string]int64{}
	current := o.until.Load()
	if current == nil {
		return next, 0
	}
	for field, until := range *current {
		if until <= now.Unix() {
			continue
		}
		next[field] = until
		if field != watchOnlyField {
			visitors++
		}
	}
	return next, visitors
}

// modeFor is how to handle a visitor right now: the startup mode, or observe while an operator
// watches only or allows this visitor.
func (s *Server) modeFor(sessionHash string) Mode {
	// A decoy site has no app to pass requests to. In observe mode it would serve more bait, not less.
	if s.mode == ModeObserve || s.pol.DecoyVHost.Enabled {
		return s.mode
	}
	now := time.Now()
	if s.overrides.active(watchOnlyField, now) || s.overrides.active(s.visitorField(shortSessionHash(sessionHash)), now) {
		return ModeObserve
	}
	return s.mode
}

func (s *Server) visitorField(visitor string) string { return s.pol.Name + "|" + visitor }

// currentMode is modeFor a visitor nobody allowed.
func (s *Server) currentMode() Mode { return s.modeFor("") }

func (s *Server) watchingOnly(now time.Time) bool {
	return s.mode != ModeObserve && s.overrides.active(watchOnlyField, now)
}

// allowedVisitors maps each visitor ID this policy allows to when that ends.
func (s *Server) allowedVisitors(now time.Time) map[string]string {
	current := s.overrides.until.Load()
	if current == nil {
		return nil
	}
	allowed := map[string]string{}
	for field, until := range *current {
		visitor, ok := strings.CutPrefix(field, s.visitorField(""))
		if ok && until > now.Unix() {
			allowed[visitor] = time.Unix(until, 0).UTC().Format(time.RFC3339)
		}
	}
	return allowed
}

// StartWatchOnly stops trapping on every policy until StopWatchOnly. Like the calls below, it returns
// 1 when Valkey did not get the change, so other replicas don't know about it.
func (r *Router) StartWatchOnly() (mirrorDropped int, err error) {
	if r.defaultSrv.mode == ModeObserve {
		return 0, errors.New("chicane already runs in observe mode")
	}
	if r.AllDecoyVHosts() {
		return 0, errors.New("decoy sites have no app to pass requests to")
	}
	return r.setWatchOnly(neverExpires)
}

// StopWatchOnly goes back to the startup mode.
func (r *Router) StopWatchOnly() (mirrorDropped int, err error) {
	return r.setWatchOnly(notSet)
}

func (r *Router) setWatchOnly(until int64) (mirrorDropped int, err error) {
	saved, err := r.defaultSrv.overrides.set(watchOnlyField, until, time.Now())
	if err != nil {
		return 0, err
	}
	r.defaultSrv.logger.Warn("watch_only_changed", "mode", r.defaultSrv.currentMode())
	return droppedCount(saved), nil
}

func droppedCount(saved bool) int {
	if saved {
		return 0
	}
	return 1
}

// AllowVisitor lets one visitor through to the app for 24 hours. The visitor is the 12-character ID
// shown in the dashboard.
func (r *Router) AllowVisitor(policyName, visitor string) (until time.Time, mirrorDropped int, err error) {
	until = time.Now().Add(allowVisitorTTL).Truncate(time.Second)
	mirrorDropped, err = r.setVisitor(policyName, visitor, until.Unix())
	return until, mirrorDropped, err
}

// DisallowVisitor ends AllowVisitor early.
func (r *Router) DisallowVisitor(policyName, visitor string) (mirrorDropped int, err error) {
	return r.setVisitor(policyName, visitor, notSet)
}

func (r *Router) setVisitor(policyName, visitor string, until int64) (mirrorDropped int, err error) {
	if !isVisitorID(visitor) {
		return 0, fmt.Errorf("visitor must be the %d-character ID shown in the dashboard", liveSessionHashLen)
	}
	srv, err := r.serverNamed(policyName)
	if err != nil {
		return 0, err
	}
	if srv.pol.DecoyVHost.Enabled {
		return 0, fmt.Errorf("policy %q is a decoy site with no app to let visitors through to", srv.pol.Name)
	}
	saved, err := srv.overrides.set(srv.visitorField(visitor), until, time.Now())
	if err != nil {
		return 0, err
	}
	srv.logger.Info("visitor_override_changed", "policy", srv.pol.Name, "visitor", visitor, "allowed", until != notSet)
	return droppedCount(saved), nil
}

func (r *Router) serverNamed(policyName string) (*Server, error) {
	if policyName == "" && len(r.servers) == 1 {
		return r.defaultSrv, nil
	}
	for _, srv := range r.servers {
		if srv.pol.Name == policyName {
			return srv, nil
		}
	}
	return nil, fmt.Errorf("unknown policy %q", policyName)
}

func isVisitorID(id string) bool {
	return len(id) == liveSessionHashLen && strings.Trim(id, "0123456789abcdef") == ""
}
