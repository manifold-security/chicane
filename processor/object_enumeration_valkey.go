package processor

import (
	"cmp"
	"context"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	enumMirrorQueue   = 2048
	enumMirrorBatch   = 64
	enumMirrorBackoff = time.Second
	enumMirrorKeyTTL  = objectEnumHourSec*time.Second + time.Minute
	enumTagLen        = 24
)

// enumForgetScript deletes counts this replica dropped from its table, unless another replica has
// added reads since. KEYS are counts, ARGV the reads this replica knew of.
var enumForgetScript = redis.NewScript(`
for i, key in ipairs(KEYS) do
  if redis.call('ZCARD', key) <= tonumber(ARGV[i]) then
    redis.call('DEL', key)
  end
end
return 0
`)

// enumSlot is one count that this replica keeps in Valkey.
type enumSlot struct {
	reads     int // shared count when this replica last looked
	expiresMs int64
}

// hourlyEnumRead is one record read by one credential, plus what the log event needs in case this
// read is the one that reaches the limit.
type hourlyEnumRead struct {
	credential string
	tmplHash   string
	idTag      string // keyed hash, so Valkey never holds record IDs
	atMs       int64

	localFired bool // this replica reached the limit by its own count
	localCount int

	mode           Mode
	actor          ActorVerdict
	host           string
	path           string
	protectedRoute string             // logged instead of path when set, because a path can hold personal data
	entityRoute    *entityRouteConfig // same
	userAgent      string
}

func (r hourlyEnumRead) key() string { return r.credential + ":" + r.tmplHash }

// hourlyEnumMirror adds up credential_ids_per_hour over all replicas in Valkey.
//
//	replica A --reads--> queue --batch--> sorted set per (credential, route) --count--> limit reached?
//	replica B --reads--> queue --batch-->            (last hour only)                   cut off, one logs
//
// Requests only enqueue and never wait for Valkey. When Valkey cannot answer, the replica's own
// count decides instead.
type hourlyEnumMirror struct {
	redis       *RedisMirror
	countPrefix string
	alertPrefix string
	limit       int
	cooldown    time.Duration
	enforce     func(r hourlyEnumRead) DecisionAction
	report      func(r hourlyEnumRead, count int, action DecisionAction)

	queue   chan hourlyEnumRead
	closeMu sync.RWMutex
	closed  bool
	wg      sync.WaitGroup
	drops   atomic.Int64

	// Used by the worker only, so they need no lock.
	tracked      map[string]enumSlot
	backoffUntil time.Time
}

// newHourlyEnumMirror returns nil, which mirrors nothing, without Valkey or credential_ids_per_hour.
func newHourlyEnumMirror(
	rm *RedisMirror,
	prefix string,
	cfg ObjectEnumerationConfig,
	enforce func(r hourlyEnumRead) DecisionAction,
	report func(r hourlyEnumRead, count int, action DecisionAction),
) *hourlyEnumMirror {
	if !rm.Enabled() || !cfg.Enabled || cfg.CredentialIDsPerHour == 0 {
		return nil
	}

	m := &hourlyEnumMirror{
		redis:       rm,
		countPrefix: prefix + "oe:c:",
		alertPrefix: prefix + "oe:a:",
		limit:       cfg.CredentialIDsPerHour,
		cooldown:    min(cfg.effectiveTTL(), objectEnumHourSec*time.Second),
		enforce:     enforce,
		report:      report,
		queue:       make(chan hourlyEnumRead, enumMirrorQueue),
		tracked:     make(map[string]enumSlot),
	}
	m.wg.Go(m.run)

	return m
}

// add queues a read and reports whether the shared count now decides for it.
func (m *hourlyEnumMirror) add(r hourlyEnumRead) bool {
	if m == nil {
		return false
	}

	m.closeMu.RLock()
	defer m.closeMu.RUnlock()
	if m.closed {
		return false
	}

	select {
	case m.queue <- r:
		return true
	default:
		m.drops.Add(1)
		return false
	}
}

func (m *hourlyEnumMirror) droppedReads() int64 {
	if m == nil {
		return 0
	}

	return m.drops.Load()
}

// Close stops new reads and finishes the queued ones, so a limit reached just before shutdown still counts.
func (m *hourlyEnumMirror) Close() {
	if m == nil {
		return
	}

	m.closeMu.Lock()
	if !m.closed {
		m.closed = true
		close(m.queue)
	}
	m.closeMu.Unlock()

	m.wg.Wait()
}

func (m *hourlyEnumMirror) run() {
	batch := make([]hourlyEnumRead, 0, enumMirrorBatch)
	for first := range m.queue {
		batch = append(batch[:0], first)
		for len(batch) < enumMirrorBatch && len(m.queue) > 0 {
			batch = append(batch, <-m.queue)
		}

		m.flush(batch)
	}
}

func (m *hourlyEnumMirror) flush(batch []hourlyEnumRead) {
	now := time.Now()
	if now.Before(m.backoffUntil) {
		m.decideLocally(batch)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), m.redis.asyncOpTimeout())
	defer cancel()

	counts, err := m.count(ctx, batch)
	if err != nil {
		m.backoffUntil = time.Now().Add(enumMirrorBackoff)
		m.decideLocally(batch)
		return
	}

	var reached []hourlyEnumRead
	var reachedCounts []int
	for i, r := range batch {
		if counts[i] >= m.limit {
			reached = append(reached, r)
			reachedCounts = append(reachedCounts, counts[i])
			continue
		}
		// The shared count can be behind, for example after Valkey restarted empty.
		m.actLocally(r)
	}

	m.act(ctx, reached, reachedCounts)

	// Without the deletes a flood would pile up counts in Valkey, so stop adding more for a moment.
	if err := m.forget(ctx, m.track(batch, counts, now.UnixMilli())); err != nil {
		m.backoffUntil = time.Now().Add(enumMirrorBackoff)
	}
}

// count adds each read to its sorted set and returns how many distinct IDs the last hour holds.
// One transaction, so a dropped connection never leaves a set without an expiry.
func (m *hourlyEnumMirror) count(ctx context.Context, reads []hourlyEnumRead) ([]int, error) {
	// Keep a few more than the limit, as the in-memory count does. The oldest go first.
	lastTrimmed := -int64(m.limit + objectEnumSpareIDs + 1)

	pipe := m.redis.client.TxPipeline()
	cmds := make([]*redis.IntCmd, len(reads))
	for i, r := range reads {
		key := m.countPrefix + r.key()
		tooOld := strconv.FormatInt(r.atMs-objectEnumHourSec*time.Second.Milliseconds()-1, 10)

		pipe.ZAddArgs(ctx, key, redis.ZAddArgs{GT: true, Members: []redis.Z{{Score: float64(r.atMs), Member: r.idTag}}})
		pipe.ZRemRangeByScore(ctx, key, "-inf", tooOld)
		pipe.ZRemRangeByRank(ctx, key, 0, lastTrimmed)
		pipe.PExpire(ctx, key, enumMirrorKeyTTL)
		cmds[i] = pipe.ZCount(ctx, key, "("+tooOld, "+inf")
	}

	start := time.Now()
	_, err := pipe.Exec(ctx)
	m.redis.metrics.observe("object_enum_sync", start, err)
	if err != nil {
		m.redis.recordErr("object_enum_sync", err)
		return nil, err
	}

	counts := make([]int, len(cmds))
	for i, cmd := range cmds {
		counts[i] = int(cmd.Val())
	}

	return counts, nil
}

// act cuts off credentials that reached the shared limit. Every replica that sees the limit enforces
// it, because the one that saw it first may only observe or lose its connection. The claim only picks
// who reports it, so a token over the limit is logged once per cooldown and not on every read.
func (m *hourlyEnumMirror) act(ctx context.Context, reads []hourlyEnumRead, counts []int) {
	if len(reads) == 0 {
		return
	}

	actions := make([]DecisionAction, len(reads))
	for i, r := range reads {
		actions[i] = m.enforce(r)
	}

	pipe := m.redis.client.Pipeline()
	cmds := make([]*redis.BoolCmd, len(reads))
	for i, r := range reads {
		cmds[i] = pipe.SetNX(ctx, m.alertPrefix+r.key(), "1", m.cooldown)
	}

	start := time.Now()
	_, err := pipe.Exec(ctx)
	m.redis.metrics.observe("object_enum_claim", start, err)
	m.redis.recordErr("object_enum_claim", err)

	for i, r := range reads {
		// Without an answer, a second log line is better than none.
		if cmds[i].Err() != nil || cmds[i].Val() {
			m.report(r, counts[i], actions[i])
		}
	}
}

// decideLocally handles reads that never reached Valkey.
func (m *hourlyEnumMirror) decideLocally(reads []hourlyEnumRead) {
	m.drops.Add(int64(len(reads)))
	for _, r := range reads {
		m.actLocally(r)
	}
}

func (m *hourlyEnumMirror) actLocally(r hourlyEnumRead) {
	if r.localFired {
		m.report(r, r.localCount, m.enforce(r))
	}
}

// track remembers the counts this replica keeps in Valkey and returns the ones it dropped to stay
// within maxTrackedObjectEnumKeys, with the reads it knew of.
func (m *hourlyEnumMirror) track(batch []hourlyEnumRead, counts []int, nowMs int64) map[string]int {
	dropped := make(map[string]int)
	for i, r := range batch {
		key := r.key()
		if _, ok := m.tracked[key]; !ok && len(m.tracked) >= maxTrackedObjectEnumKeys {
			victim := fewestReads(m.tracked, func(s enumSlot) int {
				if s.expiresMs <= nowMs {
					return 0
				}

				return s.reads
			})
			dropped[victim] = m.tracked[victim].reads
			delete(m.tracked, victim)
		}

		m.tracked[key] = enumSlot{reads: counts[i], expiresMs: nowMs + enumMirrorKeyTTL.Milliseconds()}
		delete(dropped, key)
	}

	return dropped
}

// forget deletes dropped counts from Valkey.
func (m *hourlyEnumMirror) forget(ctx context.Context, dropped map[string]int) error {
	if len(dropped) == 0 {
		return nil
	}

	keys := make([]string, 0, len(dropped))
	known := make([]any, 0, len(dropped))
	for key, reads := range dropped {
		keys = append(keys, m.countPrefix+key)
		known = append(known, reads)
	}

	start := time.Now()
	err := enumForgetScript.Run(ctx, m.redis.client, keys, known...).Err()
	m.redis.metrics.observe("object_enum_forget", start, err)
	m.redis.recordErr("object_enum_forget", err)

	return err
}

// recordHourlyRead counts a read against credential_ids_per_hour. It reports a hit only when this
// replica decides alone. With Valkey the worker decides.
func (s *Server) recordHourlyRead(rc *RequestContext, tmpl string, idHash uint64, nowMs int64) (fired bool, count int) {
	if s.objectEnumHourly == nil {
		return false, 0
	}

	fired, count = s.objectEnumHourly.record("c:"+rc.CredentialHash, tmpl, idHash, nowMs)
	if s.hourlyEnum == nil {
		return fired, count
	}

	queued := s.hourlyEnum.add(hourlyEnumRead{
		credential: rc.CredentialHash,
		tmplHash:   s.enumTemplateHash(tmpl),
		idTag:      s.hmacTag("objenum:id", strconv.FormatUint(idHash, 16))[:enumTagLen],
		atMs:       nowMs,
		localFired: fired,
		localCount: count,
		mode:       rc.Mode,
		actor:      rc.Actor,
		host:       cmp.Or(rc.Headers[":authority"], rc.Headers["host"]),
		path:       rc.Path,
		userAgent:  rc.Headers["user-agent"],

		protectedRoute: rc.ProtectedRoute,
		entityRoute:    rc.EntityRoute,
	})

	return fired && !queued, count
}

// enforceHourly cuts off a credential that reached the hourly limit.
func (s *Server) enforceHourly(r hourlyEnumRead) DecisionAction {
	return s.enforceEnum(ScopeCredential, r.credential, r.mode, r.actor.Class, time.Now())
}

// reportHourly logs a credential that reached the hourly limit. The request is long gone, so it logs
// from the fields the read carried.
func (s *Server) reportHourly(r hourlyEnumRead, count int, action DecisionAction) {
	s.metrics.incSignal("object_enumeration")

	rc := &RequestContext{
		Mode:           r.mode,
		Method:         http.MethodGet,
		Path:           r.path,
		ProtectedRoute: r.protectedRoute,
		EntityRoute:    r.entityRoute,
		CredentialHash: r.credential,
		Actor:          r.actor,
		Headers:        map[string]string{":authority": r.host, "user-agent": r.userAgent},
	}
	s.logEnumeration(rc, r.tmplHash, count, objectEnumHourSec, "credential", action)
}
