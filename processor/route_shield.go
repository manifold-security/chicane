package processor

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
)

const (
	maxRouteShields       = 64
	defaultRouteShieldTTL = 30 * time.Minute
	minRouteShieldTTL     = 10 * time.Second
	maxRouteShieldTTL     = 24 * time.Hour
	routeShieldSyncWindow = 5 * time.Second
	routeShieldBackoff    = 1 * time.Second
	maxRouteShieldPathLen = 256
	maxRouteShieldIDLen   = 64
)

// RouteShieldMode controls how an active per-route "Under Attack" shield protects an endpoint
// without taking the service offline. Static fast-path assets, KYA-verified agents, synthetic
// monitors, and allowlisted scanners remain exempt.
type RouteShieldMode string

const (
	// RouteShieldShadowUnverified allows verified KYA agents, synthetic monitors, allowlisted
	// scanners, and established clean cookie-bound browser sessions (prior form render, verified
	// CDN proof, or static subresource credit with zero confirmed taint) to hit live origin,
	// while transparently diverting unverified/new/anomalous callers into shadow/phantom responses.
	RouteShieldShadowUnverified RouteShieldMode = "shadow_unverified"

	// RouteShieldShadowWrites keeps GET/HEAD reads live on origin while diverting write methods
	// (POST, PUT, PATCH, DELETE) on the shielded route into synthetic shadow responses (or 403 in
	// ModeBlock), preventing origin mutations without taking the site offline while patching.
	RouteShieldShadowWrites RouteShieldMode = "shadow_writes"

	// RouteShieldBlockUnverified returns 403 Forbidden for unverified callers (even in ModeShadow)
	// while keeping verified KYA agents, monitors, allowlisted scanners, and established clean
	// browser sessions live on origin.
	RouteShieldBlockUnverified RouteShieldMode = "block_unverified"
)

// RouteShield is a bounded-TTL runtime containment rule scoped to a normalized path prefix.
type RouteShield struct {
	ID         string          `json:"id"`
	Policy     string          `json:"policy,omitempty"`
	PathPrefix string          `json:"path_prefix"`
	Methods    []string        `json:"methods,omitempty"`
	Mode       RouteShieldMode `json:"mode"`
	Reason     string          `json:"reason,omitempty"`
	Source     string          `json:"source,omitempty"`
	ExpiresAt  int64           `json:"expires_at"` // Unix seconds
}

// RouteShieldInput is the admin API / programmatic input for activating or updating a RouteShield.
type RouteShieldInput struct {
	ID         string          `json:"id,omitempty"`
	PathPrefix string          `json:"path_prefix"`
	Methods    []string        `json:"methods,omitempty"`
	Mode       RouteShieldMode `json:"mode"`
	Reason     string          `json:"reason,omitempty"`
	Source     string          `json:"source,omitempty"`
	TTL        time.Duration   `json:"-"`
	TTLSeconds *int64          `json:"ttl_seconds,omitempty"`
}

// RouteShieldStore maintains active per-route runtime shields with lock-free steady-state
// matching and optional per-field Valkey Hash replication across replicas.
type RouteShieldStore struct {
	redis      *RedisMirror
	prefix     string
	policyName string

	mu             sync.Mutex
	shields        map[string]RouteShield
	localDirty     map[string]RouteShield // local shields whose Valkey HSET failed; preserved across syncs until expiry/delete
	syncGen        uint64                 // incremented on every local Set/Delete so stale in-flight refreshes never clobber concurrent mutations
	matchSnapshot  atomic.Pointer[routeShieldMatchSnapshot]
	nextSyncMs     atomic.Int64
	backoffUntilMs atomic.Int64
	droppedWrites  atomic.Int64

	// Protected by mu. Forced admin reads can overlap periodic refreshes.
	refreshStarted uint64
	refreshApplied uint64
}

// routeShieldMatchSnapshot and the Methods slices it references are immutable after publication.
type routeShieldMatchSnapshot struct {
	shields    []RouteShield // longest prefix, highest mode rank, then smallest ID
	nextExpiry int64         // earliest expiry, in Unix seconds
}

func newRouteShieldStore(redis *RedisMirror, prefix, policyName string) *RouteShieldStore {
	return &RouteShieldStore{
		redis:      redis,
		prefix:     prefix,
		policyName: policyName,
		shields:    make(map[string]RouteShield),
		localDirty: make(map[string]RouteShield),
	}
}

func (st *RouteShieldStore) redisKey() string {
	return st.prefix + "route_shields"
}

func (st *RouteShieldStore) DroppedWrites() int64 {
	if st == nil {
		return 0
	}
	return st.droppedWrites.Load()
}

func (st *RouteShieldStore) Count() int {
	if st == nil {
		return 0
	}
	nowUnix := time.Now().Unix()
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.pruneExpiredLocked(nowUnix) {
		st.publishMatchSnapshotLocked()
	}
	return len(st.shields)
}

func (st *RouteShieldStore) pruneExpiredShieldsLocked(nowUnix int64) {
	for id, sh := range st.shields {
		if sh.ExpiresAt <= nowUnix {
			delete(st.shields, id)
		}
	}
}

func (st *RouteShieldStore) pruneExpiredLocked(nowUnix int64) bool {
	before := len(st.shields)
	st.pruneExpiredShieldsLocked(nowUnix)
	for id, sh := range st.localDirty {
		if sh.ExpiresAt <= nowUnix {
			delete(st.localDirty, id)
		}
	}
	return before != len(st.shields)
}

func (st *RouteShieldStore) publishMatchSnapshotLocked() {
	if len(st.shields) == 0 {
		st.matchSnapshot.Store(nil)
		return
	}
	snapshot := &routeShieldMatchSnapshot{shields: make([]RouteShield, 0, len(st.shields))}
	for _, sh := range st.shields {
		if len(snapshot.shields) == 0 || sh.ExpiresAt < snapshot.nextExpiry {
			snapshot.nextExpiry = sh.ExpiresAt
		}
		snapshot.shields = append(snapshot.shields, sh)
	}
	slices.SortFunc(snapshot.shields, func(a, b RouteShield) int {
		if order := cmp.Compare(len(b.PathPrefix), len(a.PathPrefix)); order != 0 {
			return order
		}
		if order := cmp.Compare(routeShieldModeRank(b.Mode), routeShieldModeRank(a.Mode)); order != 0 {
			return order
		}
		return strings.Compare(a.ID, b.ID)
	})
	st.matchSnapshot.Store(snapshot)
}

func (st *RouteShieldStore) pruneExpiredMatchSnapshot(nowUnix int64) *routeShieldMatchSnapshot {
	st.mu.Lock()
	defer st.mu.Unlock()
	// A concurrent match or admin update may already have removed the expired shields.
	if snapshot := st.matchSnapshot.Load(); snapshot == nil || nowUnix < snapshot.nextExpiry {
		return snapshot
	}
	st.pruneExpiredShieldsLocked(nowUnix)
	st.publishMatchSnapshotLocked()
	return st.matchSnapshot.Load()
}

func (st *RouteShieldStore) parseRemoteHash(vals map[string]string, nowUnix int64) (map[string]RouteShield, []string) {
	next := make(map[string]RouteShield, min(len(vals), maxRouteShields))
	var expiredFields []string
	for field, raw := range vals {
		var sh RouteShield
		if err := json.Unmarshal([]byte(raw), &sh); err != nil {
			expiredFields = append(expiredFields, field)
			continue
		}
		if sh.ID == "" || sh.PathPrefix == "" || sh.ExpiresAt <= nowUnix {
			expiredFields = append(expiredFields, field)
			continue
		}
		if len(next) >= maxRouteShields {
			continue
		}
		sh.Policy = st.policyName
		next[sh.ID] = sh
	}
	return next, expiredFields
}

func (st *RouteShieldStore) maybeSyncFromValkey(now time.Time, force bool) {
	if st == nil || st.redis == nil || !st.redis.Enabled() {
		return
	}
	nowMs := now.UnixMilli()
	if !force {
		if nowMs < st.backoffUntilMs.Load() {
			return
		}
		prev := st.nextSyncMs.Load()
		if nowMs < prev {
			return
		}
		// Single-flight reservation via CAS so concurrent callers never stampede Valkey.
		if !st.nextSyncMs.CompareAndSwap(prev, nowMs+routeShieldSyncWindow.Milliseconds()) {
			return
		}
	}
	st.mu.Lock()
	st.refreshStarted++
	refresh := st.refreshStarted
	startGen := st.syncGen
	st.mu.Unlock()

	vals, ok := st.redis.HGetAllRouteShields(st.redisKey())
	if !ok {
		st.backoffUntilMs.Store(nowMs + routeShieldBackoff.Milliseconds())
		return
	}
	nowUnix := now.Unix()
	next, expiredFields := st.parseRemoteHash(vals, nowUnix)
	if len(expiredFields) > 0 {
		st.redis.pruneRouteShields(st.redisKey(), expiredFields, vals)
	}
	st.mu.Lock()
	// An older response cannot replace a newer published snapshot. A
	// failed read, however, must not suppress an earlier successful one.
	if st.syncGen == startGen && refresh > st.refreshApplied {
		st.refreshApplied = refresh
		for id, sh := range st.localDirty {
			if sh.ExpiresAt <= nowUnix {
				delete(st.localDirty, id)
				continue
			}
			if _, exists := next[id]; !exists && len(next) < maxRouteShields {
				next[id] = sh
			}
		}
		st.shields = next
		st.publishMatchSnapshotLocked()
	}
	st.mu.Unlock()
	if force {
		st.nextSyncMs.Store(nowMs + routeShieldSyncWindow.Milliseconds())
	}
}

func isValidRouteShieldID(id string) bool {
	if len(id) == 0 || len(id) > maxRouteShieldIDLen {
		return false
	}
	for i := range len(id) {
		c := id[i]
		if !isASCIIAlphaNum(c) && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func normalizeRouteShieldInput(policyName string, in RouteShieldInput, now time.Time) (RouteShield, error) {
	rawPath := strings.TrimSpace(in.PathPrefix)
	if rawPath == "" || !strings.HasPrefix(rawPath, "/") || len(rawPath) > maxRouteShieldPathLen {
		return RouteShield{}, errors.New("path_prefix must start with '/' and be at most 256 characters")
	}
	if strings.ContainsAny(rawPath, "?#\r\n \t") {
		return RouteShield{}, errors.New("path_prefix must not contain query strings, fragments, or whitespace")
	}
	normPath, suspicious := normalizePath(rawPath)
	if suspicious || normPath == "" {
		return RouteShield{}, errors.New("path_prefix contains disallowed traversal or normalization anomalies")
	}
	normPath = strings.TrimRight(normPath, "/")
	if normPath == "" || normPath == "/" {
		return RouteShield{}, errors.New("path_prefix must target a specific non-root route prefix (e.g. /api/v1/checkout), not '/'")
	}

	mode := RouteShieldMode(strings.ToLower(strings.TrimSpace(string(in.Mode))))
	switch mode {
	case RouteShieldShadowUnverified, RouteShieldShadowWrites, RouteShieldBlockUnverified:
	default:
		return RouteShield{}, fmt.Errorf("unsupported route shield mode %q (expected shadow_unverified, shadow_writes, or block_unverified)", in.Mode)
	}

	if len(in.Methods) > 8 {
		return RouteShield{}, errors.New("methods must contain at most 8 entries")
	}
	var methods []string
	if len(in.Methods) > 0 {
		seen := make(map[string]struct{}, len(in.Methods))
		for _, rawM := range in.Methods {
			m := strings.ToUpper(strings.TrimSpace(rawM))
			switch m {
			case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
			default:
				return RouteShield{}, fmt.Errorf("unsupported HTTP method %q in route shield", rawM)
			}
			if mode == RouteShieldShadowWrites && !isShadowWriteMethod(m) {
				return RouteShield{}, fmt.Errorf("mode %q only intercepts write methods (POST, PUT, PATCH, DELETE), got %q", mode, m)
			}
			if _, dup := seen[m]; !dup {
				seen[m] = struct{}{}
				methods = append(methods, m)
			}
		}
		slices.Sort(methods)
	}

	var ttl time.Duration
	switch {
	case in.TTL < 0:
		return RouteShield{}, errors.New("ttl must not be negative")
	case in.TTL > 0:
		ttl = in.TTL
	case in.TTLSeconds != nil:
		sec := *in.TTLSeconds
		minSec := int64(minRouteShieldTTL / time.Second)
		maxSec := int64(maxRouteShieldTTL / time.Second)
		if sec < minSec || sec > maxSec {
			return RouteShield{}, fmt.Errorf("ttl_seconds %d out of allowed range [%d, %d]", sec, minSec, maxSec)
		}
		ttl = time.Duration(sec) * time.Second
	default:
		ttl = defaultRouteShieldTTL
	}
	if ttl < minRouteShieldTTL || ttl > maxRouteShieldTTL {
		return RouteShield{}, fmt.Errorf("ttl %s out of allowed range [%s, %s]", ttl, minRouteShieldTTL, maxRouteShieldTTL)
	}

	id := strings.TrimSpace(in.ID)
	if id != "" {
		if !isValidRouteShieldID(id) {
			return RouteShield{}, errors.New("id must be 1..64 characters of [A-Za-z0-9_-]")
		}
	} else {
		sum := sha256.Sum256([]byte(normPath + "|" + strings.Join(methods, ",")))
		id = "shd_" + hex.EncodeToString(sum[:6])
	}

	expUnix := now.Add(ttl).Unix()
	if now.Nanosecond() > 0 && ttl < maxRouteShieldTTL {
		expUnix++
	}
	return RouteShield{
		ID:         id,
		Policy:     policyName,
		PathPrefix: normPath,
		Methods:    methods,
		Mode:       mode,
		Reason:     sanitizeLogValue(strings.TrimSpace(in.Reason), maxDecisionReasonLen),
		Source:     sanitizeLogValue(cmp.Or(strings.TrimSpace(in.Source), "admin_api"), maxDecisionSourceLen),
		ExpiresAt:  expUnix,
	}, nil
}

// Set creates or updates a RouteShield in local memory and atomically writes the single shield
// field to Valkey (when enabled) so concurrent replica updates never clobber one another.
func (st *RouteShieldStore) Set(in RouteShieldInput, now time.Time) (RouteShield, bool, error) {
	if st == nil {
		return RouteShield{}, false, errors.New("route shield store unavailable")
	}
	shield, err := normalizeRouteShieldInput(st.policyName, in, now)
	if err != nil {
		return RouteShield{}, false, err
	}
	if st.redis != nil && st.redis.Enabled() {
		st.maybeSyncFromValkey(now, true)
	}
	st.mu.Lock()
	pruned := st.pruneExpiredLocked(now.Unix())
	if _, exists := st.shields[shield.ID]; !exists && len(st.shields) >= maxRouteShields {
		if pruned {
			st.publishMatchSnapshotLocked()
		}
		st.mu.Unlock()
		return RouteShield{}, false, fmt.Errorf("maximum active route shields (%d) reached for policy %q", maxRouteShields, st.policyName)
	}
	stored := shield
	stored.Methods = slices.Clone(shield.Methods)
	st.shields[shield.ID] = stored
	delete(st.localDirty, shield.ID)
	st.syncGen++
	st.publishMatchSnapshotLocked()
	st.mu.Unlock()

	dropped := false
	if st.redis != nil && st.redis.Enabled() {
		if payload, mErr := json.Marshal(stored); mErr == nil {
			ttlSec := max(int(shield.ExpiresAt-now.Unix()), 1)
			if hErr := st.redis.HSetRouteShield(st.redisKey(), shield.ID, string(payload), ttlSec); hErr != nil {
				st.droppedWrites.Add(1)
				dropped = true
				st.mu.Lock()
				st.localDirty[shield.ID] = stored
				st.mu.Unlock()
			}
		}
	}
	ret := stored
	ret.Methods = slices.Clone(stored.Methods)
	return ret, dropped, nil
}

// Delete removes matching active route shields by id and/or path_prefix, syncing authoritative
// Valkey state first when mirroring is enabled so deletions succeed on cold replicas.
func (st *RouteShieldStore) Delete(id, pathPrefix string, now time.Time) (removed int, mirrorDropped bool, err error) {
	if st == nil {
		return 0, false, errors.New("route shield store unavailable")
	}
	cleanID := strings.TrimSpace(id)
	cleanPath := strings.TrimSpace(pathPrefix)
	if cleanID == "" && cleanPath == "" {
		return 0, false, errors.New("specify id or path_prefix to remove a route shield")
	}
	if cleanPath != "" {
		norm, suspicious := normalizePath(cleanPath)
		if suspicious || norm == "" {
			return 0, false, errors.New("invalid path_prefix")
		}
		cleanPath = strings.TrimRight(norm, "/")
		if cleanPath == "" || cleanPath == "/" {
			return 0, false, errors.New("path_prefix must target a specific non-root route prefix, not '/'")
		}
	}
	if st.redis != nil && st.redis.Enabled() {
		st.maybeSyncFromValkey(now, true)
	}

	var deletedIDs []string
	st.mu.Lock()
	pruned := st.pruneExpiredLocked(now.Unix())
	for k, sh := range st.shields {
		if cleanID != "" && sh.ID != cleanID {
			continue
		}
		if cleanPath != "" && sh.PathPrefix != cleanPath {
			continue
		}
		delete(st.shields, k)
		delete(st.localDirty, k)
		deletedIDs = append(deletedIDs, k)
		removed++
	}
	if removed > 0 {
		st.syncGen++
	}
	if removed > 0 || pruned {
		st.publishMatchSnapshotLocked()
	}
	st.mu.Unlock()

	if len(deletedIDs) > 0 && st.redis != nil && st.redis.Enabled() {
		if hErr := st.redis.HDelRouteShields(st.redisKey(), deletedIDs); hErr != nil {
			st.droppedWrites.Add(1)
			mirrorDropped = true
		}
	}
	return removed, mirrorDropped, nil
}

// List returns all active non-expired route shields sorted deterministically by PathPrefix, ID.
func (st *RouteShieldStore) List(now time.Time) []RouteShield {
	if st == nil {
		return nil
	}
	st.maybeSyncFromValkey(now, false)
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.pruneExpiredLocked(now.Unix()) {
		st.publishMatchSnapshotLocked()
	}
	out := make([]RouteShield, 0, len(st.shields))
	for _, sh := range st.shields {
		cp := sh
		cp.Methods = slices.Clone(sh.Methods)
		out = append(out, cp)
	}
	slices.SortFunc(out, func(a, b RouteShield) int {
		if c := strings.Compare(a.PathPrefix, b.PathPrefix); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

func routeShieldModeRank(m RouteShieldMode) int {
	switch m {
	case RouteShieldBlockUnverified:
		return 3
	case RouteShieldShadowWrites:
		return 2
	case RouteShieldShadowUnverified:
		return 1
	default:
		return 0
	}
}

func routeShieldMatchesMethod(sh RouteShield, method string) bool {
	if sh.Mode == RouteShieldShadowWrites && !isShadowWriteMethod(method) {
		return false
	}
	if len(sh.Methods) == 0 {
		return true
	}
	return slices.Contains(sh.Methods, method)
}

func routeShieldMatchesPath(normPath, prefix string) bool {
	return strings.HasPrefix(normPath, prefix) && (len(normPath) == len(prefix) || normPath[len(prefix)] == '/')
}

// Match returns the highest-precedence active shield matching (method, normPath).
func (st *RouteShieldStore) Match(method, normPath string, now time.Time) (RouteShield, bool) {
	if st == nil || normPath == "" {
		return RouteShield{}, false
	}
	if st.redis != nil && st.redis.Enabled() {
		st.maybeSyncFromValkey(now, false)
	}
	snapshot := st.matchSnapshot.Load()
	if snapshot == nil {
		return RouteShield{}, false
	}
	if nowUnix := now.Unix(); nowUnix >= snapshot.nextExpiry {
		snapshot = st.pruneExpiredMatchSnapshot(nowUnix)
		if snapshot == nil {
			return RouteShield{}, false
		}
	}
	for i := range snapshot.shields {
		sh := &snapshot.shields[i]
		if routeShieldMatchesPath(normPath, sh.PathPrefix) && routeShieldMatchesMethod(*sh, method) {
			match := *sh
			match.Methods = slices.Clone(sh.Methods)
			return match, true
		}
	}
	return RouteShield{}, false
}

// SetRouteShield activates or updates a per-route runtime shield on this Server.
func (s *Server) SetRouteShield(in RouteShieldInput) (RouteShield, bool, error) {
	if s == nil || s.routeShields == nil {
		return RouteShield{}, false, errors.New("route shield store unavailable")
	}
	return s.routeShields.Set(in, time.Now())
}

// DeleteRouteShield removes matching per-route runtime shields on this Server.
func (s *Server) DeleteRouteShield(id, pathPrefix string) (int, bool, error) {
	if s == nil || s.routeShields == nil {
		return 0, false, errors.New("route shield store unavailable")
	}
	return s.routeShields.Delete(id, pathPrefix, time.Now())
}

// ListRouteShields returns all active per-route runtime shields on this Server.
func (s *Server) ListRouteShields() []RouteShield {
	if s == nil || s.routeShields == nil {
		return nil
	}
	return s.routeShields.List(time.Now())
}

// SetRouteShield activates or updates a runtime route shield on the targeted policy.
// When multiple policies are loaded, policyName must be explicitly specified to prevent
// accidentally shielding routes on unrelated sibling sites.
func (r *Router) SetRouteShield(policyName string, in RouteShieldInput) (RouteShield, int, int, error) {
	if r == nil {
		return RouteShield{}, 0, 0, errors.New("nil router")
	}
	target := strings.TrimSpace(policyName)
	if target == "" && len(r.servers) > 1 {
		return RouteShield{}, 0, 0, errors.New("policy name is required when multiple policies are loaded")
	}
	for _, srv := range r.servers {
		if target != "" && srv.pol.Name != target {
			continue
		}
		sh, dropped, err := srv.SetRouteShield(in)
		if err != nil {
			return RouteShield{}, 0, 0, err
		}
		mirrorDrops := 0
		if dropped {
			mirrorDrops = 1
		}
		return sh, 1, mirrorDrops, nil
	}
	return RouteShield{}, 0, 0, fmt.Errorf("unknown policy %q", policyName)
}

// DeleteRouteShield removes matching runtime route shields from the targeted policy.
func (r *Router) DeleteRouteShield(policyName, id, pathPrefix string) (removed int, mirrorDropped int, err error) {
	if r == nil {
		return 0, 0, errors.New("nil router")
	}
	target := strings.TrimSpace(policyName)
	if target == "" && len(r.servers) > 1 {
		return 0, 0, errors.New("policy name is required when multiple policies are loaded")
	}
	matched := 0
	for _, srv := range r.servers {
		if target != "" && srv.pol.Name != target {
			continue
		}
		matched++
		n, dropped, delErr := srv.DeleteRouteShield(id, pathPrefix)
		if delErr != nil {
			return removed, mirrorDropped, delErr
		}
		removed += n
		if dropped {
			mirrorDropped++
		}
	}
	if target != "" && matched == 0 {
		return 0, 0, fmt.Errorf("unknown policy %q", policyName)
	}
	return removed, mirrorDropped, nil
}

// ListRouteShields returns all active runtime route shields across all loaded policies (or filtered
// to policyName when non-empty).
func (r *Router) ListRouteShields(policyName string) ([]RouteShield, error) {
	if r == nil {
		return nil, errors.New("nil router")
	}
	target := strings.TrimSpace(policyName)
	matched := 0
	var out []RouteShield
	for _, srv := range r.servers {
		if target != "" && srv.pol.Name != target {
			continue
		}
		matched++
		out = append(out, srv.ListRouteShields()...)
	}
	if target != "" && matched == 0 {
		return nil, fmt.Errorf("unknown policy %q", policyName)
	}
	return out, nil
}

// RouteShieldStage enforces active per-route "Under Attack" runtime shields so operators can
// virtually contain a vulnerable endpoint without taking the service offline.
type RouteShieldStage struct{ srv *Server }

func (s *RouteShieldStage) Name() string { return "route_shield" }

func (s *RouteShieldStage) isEstablishedCleanSession(rc *RequestContext) bool {
	if rc == nil || !rc.SessionCookieBound {
		return false
	}
	if rc.ReconConfirmed || rc.CanaryTripped || rc.HasEnforcedCanaryIPTaint() || rc.HasEnforcingActiveDecision() {
		return false
	}
	if s.srv.isLocallyShadowed(rc.SessionHash) {
		return false
	}
	return rc.FormRendered || (rc.StaticCount > 0 && rc.Actor.Class == ActorHuman)
}

func (s *RouteShieldStage) OnRequestHeaders(rc *RequestContext) Decision {
	if s == nil || s.srv == nil || s.srv.routeShields == nil || rc == nil {
		return Decision{Kind: DecisionContinue}
	}
	// Keep static exemption strictly limited to requests eligible for the static fast path
	// (never exempting configured protected_writes that sit under a static prefix).
	if (rc.IsStatic && !rc.IsProtected) || rc.KYAVerified || rc.MonitorBypassed || rc.ScannerAllowlisted {
		return Decision{Kind: DecisionContinue}
	}
	shield, ok := s.srv.routeShields.Match(rc.Method, rc.Path, time.Now())
	if !ok {
		return Decision{Kind: DecisionContinue}
	}
	// Defer enforcement when KYA body signature verification or buffered GraphQL CDN form-proof
	// evaluation is pending so verified KYA agents and valid browser CDN proofs can satisfy
	// route-shield exemptions before any immediate 403/shadow response is emitted.
	if rc.KYABodySHA256 != "" || (rc.IsProtected && rc.GraphQLMutationsOnly && !rc.EndOfStream && s.srv.cdnProof.enabled && !rc.CDNProofChecked) {
		rc.RouteShieldPending = true
		shCopy := shield
		rc.RouteShieldMatched = &shCopy
		return Decision{Kind: DecisionContinue}
	}
	return s.applyShieldHeaders(rc, shield)
}

func (s *RouteShieldStage) OnRequestBody(rc *RequestContext) Decision {
	if s == nil || s.srv == nil || rc == nil || !rc.RouteShieldPending || rc.RouteShieldMatched == nil {
		return Decision{Kind: DecisionContinue}
	}
	if rc.KYAVerified || rc.MonitorBypassed || rc.ScannerAllowlisted {
		return Decision{Kind: DecisionContinue}
	}
	shield := *rc.RouteShieldMatched
	if shield.Mode != RouteShieldShadowWrites && s.isEstablishedCleanSession(rc) {
		return Decision{Kind: DecisionContinue}
	}
	if !rc.Mode.keepsFromOrigin() {
		s.srv.metrics.incAction("route_shield", "observed")
		s.srv.logTelemetry(rc, "route_shield_observed",
			slog.String("defense.shield_id", shield.ID),
			slog.String("defense.shield_mode", string(shield.Mode)),
			slog.String("defense.shield_prefix", shield.PathPrefix),
		)
		return Decision{Kind: DecisionContinue}
	}
	if shield.Mode == RouteShieldBlockUnverified || rc.Mode == ModeBlock {
		s.srv.metrics.incAction("route_shield", "enforced")
		return s.srv.blockDecision(rc, "route_shield:"+shield.ID, "route_shield_"+string(shield.Mode))
	}
	if isShadowWriteMethod(rc.Method) {
		if rc.BodyOversized {
			s.srv.metrics.incAction("route_shield", "enforced")
			s.srv.incOversizedBody()
			s.srv.logTelemetry(rc, "route_shield_oversized_body",
				slog.String("defense.shield_id", shield.ID),
				slog.String("defense.shield_mode", string(shield.Mode)),
			)
			return Decision{
				Kind:              DecisionImmediate,
				ImmediateResponse: s.srv.immediateResponse(typev3.StatusCode_PayloadTooLarge, "application/json", staticPayloadTooLargeJSON, nil, nil),
			}
		}
		if rc.BodyTooManyKeys {
			s.srv.metrics.incAction("route_shield", "enforced")
			s.srv.logTelemetry(rc, "too_many_body_fields")
			return Decision{
				Kind:              DecisionImmediate,
				ImmediateResponse: s.srv.immediateResponse(typev3.StatusCode_UnprocessableEntity, "application/json", staticTooManyFieldsJSON, nil, nil),
			}
		}
		if rc.BodyDuplicateKey || rc.BodyTooDeep || (rc.BodyMalformedForm && !s.srv.shadowRouteAllowsForm(rc.Path)) {
			s.srv.metrics.incAction("route_shield", "enforced")
			errPayload := staticInvalidJSONJSON
			action := "duplicate_json_key"
			if rc.BodyTooDeep {
				action = "json_depth_exceeded"
			} else if rc.BodyMalformedForm {
				action = "malformed_form_encoding"
				errPayload = staticInvalidFormJSON
			}
			s.srv.logTelemetry(rc, action)
			return Decision{
				Kind:              DecisionImmediate,
				ImmediateResponse: s.srv.immediateResponse(typev3.StatusCode_UnprocessableEntity, "application/json", errPayload, nil, nil),
			}
		}
		s.srv.metrics.incAction("route_shield", "enforced")
		rc.ShadowRouted = true
		rc.DeceptionResponse = true
		s.srv.incShadowResponse()
		s.srv.logTelemetry(rc, "route_shield_shadow_write",
			slog.String("defense.shield_id", shield.ID),
			slog.String("defense.shield_mode", string(shield.Mode)),
			slog.String("defense.shield_prefix", shield.PathPrefix),
		)
		resp := s.srv.shadowWriteResponseForRequest(rc, rc.BodyMap, "route_shield_"+shield.ID)
		return Decision{
			Kind:              DecisionImmediate,
			ImmediateResponse: resp,
		}
	}
	return s.serveShieldedRead(rc, shield, false)
}

func (s *RouteShieldStage) applyShieldHeaders(rc *RequestContext, shield RouteShield) Decision {
	if shield.Mode != RouteShieldShadowWrites && s.isEstablishedCleanSession(rc) {
		return Decision{Kind: DecisionContinue}
	}
	if !rc.Mode.keepsFromOrigin() {
		s.srv.metrics.incAction("route_shield", "observed")
		s.srv.logTelemetry(rc, "route_shield_observed",
			slog.String("defense.shield_id", shield.ID),
			slog.String("defense.shield_mode", string(shield.Mode)),
			slog.String("defense.shield_prefix", shield.PathPrefix),
		)
		return Decision{Kind: DecisionContinue}
	}
	if shield.Mode == RouteShieldBlockUnverified || rc.Mode == ModeBlock {
		s.srv.metrics.incAction("route_shield", "enforced")
		s.srv.recordActorClass(rc.Actor.Class)
		return s.srv.blockDecision(rc, "route_shield:"+shield.ID, "route_shield_"+string(shield.Mode))
	}
	if isShadowWriteMethod(rc.Method) {
		if !rc.EndOfStream {
			if rawCL := strings.TrimSpace(rc.Headers["content-length"]); rawCL != "" {
				if cl, err := strconv.ParseInt(rawCL, 10, 64); err == nil && cl > maxInspectBodyBytes {
					s.srv.metrics.incAction("route_shield", "enforced")
					s.srv.incOversizedBody()
					s.srv.logTelemetry(rc, "route_shield_oversized_body",
						slog.String("defense.shield_id", shield.ID),
						slog.String("defense.shield_mode", string(shield.Mode)),
					)
					return Decision{
						Kind:              DecisionImmediate,
						ImmediateResponse: s.srv.immediateResponse(typev3.StatusCode_PayloadTooLarge, "application/json", staticPayloadTooLargeJSON, nil, nil),
					}
				}
			}
			rc.RouteShieldPending = true
			shCopy := shield
			rc.RouteShieldMatched = &shCopy
			return Decision{Kind: DecisionContinue}
		}
		s.srv.metrics.incAction("route_shield", "enforced")
		rc.ShadowRouted = true
		rc.DeceptionResponse = true
		s.srv.incShadowResponse()
		s.srv.recordActorClass(rc.Actor.Class)
		s.srv.logTelemetry(rc, "route_shield_shadow_write",
			slog.String("defense.shield_id", shield.ID),
			slog.String("defense.shield_mode", string(shield.Mode)),
			slog.String("defense.shield_prefix", shield.PathPrefix),
		)
		resp := s.srv.shadowWriteResponseForRequest(rc, nil, "route_shield_"+shield.ID)
		return Decision{
			Kind:              DecisionImmediate,
			ImmediateResponse: resp,
		}
	}
	return s.serveShieldedRead(rc, shield, true)
}

var staticShieldedReadJSON = []byte(`{"status":"ok","items":[]}` + "\n")

func (s *RouteShieldStage) serveShieldedRead(rc *RequestContext, shield RouteShield, countActor bool) Decision {
	s.srv.metrics.incAction("route_shield", "enforced")
	s.srv.logTelemetry(rc, "route_shield_shadow_read",
		slog.String("defense.shield_id", shield.ID),
		slog.String("defense.shield_mode", string(shield.Mode)),
		slog.String("defense.shield_prefix", shield.PathPrefix),
	)
	if s.srv.pol.PhantomOrigin.Enabled && s.srv.decoyVHostStage != nil {
		rc.PhantomRouted = true
		rc.DeceptionResponse = true
		return s.srv.decoyVHostStage.servePhantomHeaders(rc)
	}
	if countActor {
		s.srv.recordActorClass(rc.Actor.Class)
	}
	rc.ShadowRouted = true
	rc.DeceptionResponse = true
	s.srv.incShadowResponse()
	var dbgHdrs map[string]string
	if s.srv.debugHeaders {
		dbgHdrs = map[string]string{
			"x-defense-action":      "route_shield_shadow_read",
			"x-defense-actor-class": string(rc.Actor.Class),
		}
	}
	body := staticShieldedReadJSON
	if rc.Method == http.MethodHead {
		body = nil
	}
	return Decision{
		Kind: DecisionImmediate,
		ImmediateResponse: s.srv.immediateResponse(
			typev3.StatusCode_OK,
			"application/json; charset=utf-8",
			body,
			map[string]string{"cache-control": "no-store"},
			dbgHdrs,
		),
	}
}
