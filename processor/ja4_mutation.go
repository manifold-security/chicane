package processor

import (
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/golang-lru/v2/simplelru"
)

const (
	maxJA4MutationSignatures = 8
	maxJA4IPMutationEntries  = 4096
	ja4IPMutationTTL         = 30 * time.Minute
	maxJA4StackSigLen        = 64
)

// ja4StackSignature extracts the TLS client-stack signature (JA4_b + "_" + JA4_c, covering
// sorted cipher suites, extensions, and signature algorithms) from an attested JA4 string.
// Ignoring JA4_a (protocol/ALPN prefix such as q13 vs t13 or h2 vs h1) avoids false positives
// when legitimate browsers switch between HTTP/3, HTTP/2, and HTTP/1.1 using the same TLS stack,
// while still detecting real TLS client/library or uTLS fingerprint mutations.
func ja4StackSignature(ja4 string) string {
	trimmed := strings.ToLower(strings.TrimSpace(ja4))
	if trimmed == "" {
		return ""
	}
	if first := strings.IndexByte(trimmed, '_'); first > 0 {
		rest := trimmed[first+1:]
		if second := strings.IndexByte(rest, '_'); second > 0 && second+1 < len(rest) && strings.IndexByte(rest[second+1:], '_') == -1 {
			if len(rest) > maxJA4StackSigLen {
				return rest[:maxJA4StackSigLen]
			}
			return rest
		}
	}
	if len(trimmed) > maxJA4StackSigLen {
		return trimmed[:maxJA4StackSigLen]
	}
	return trimmed
}

// ja4StackSet tracks a bounded set of distinct attested JA4 stack signatures observed for a
// session or tainted IP. Counting distinct stacks rather than pairwise transitions prevents
// out-of-order concurrent requests from inflating the mutation count.
type ja4StackSet struct {
	entries [maxJA4MutationSignatures]string
	count   uint8
}

func (s *ja4StackSet) record(sig string) (mutations int, firstMutation bool) {
	if sig == "" {
		return s.mutations(), false
	}
	for i := range int(s.count) {
		if s.entries[i] == sig {
			return s.mutations(), false
		}
	}
	if int(s.count) < len(s.entries) {
		s.entries[s.count] = sig
		s.count++
		return s.mutations(), s.count == 2
	}
	return s.mutations(), false
}

func (s *ja4StackSet) mutations() int {
	if s.count <= 1 {
		return 0
	}
	return int(s.count) - 1
}

type ja4IPMutationEntry struct {
	stacks    ja4StackSet
	expiresAt time.Time
}

// ja4IPMutationStore tracks attested JA4 stack mutations per HMAC-hashed IP ONLY for decoy
// vhosts or IPs that have already received a deception response / taint signal. Benign traffic
// behind shared corporate NATs is never admitted unless tainted.
type ja4IPMutationStore struct {
	mu    sync.Mutex
	cache *simplelru.LRU[string, ja4IPMutationEntry]
	ttl   time.Duration
}

func newJA4IPMutationStore(maxEntries int, ttl time.Duration) *ja4IPMutationStore {
	if maxEntries <= 0 {
		maxEntries = maxJA4IPMutationEntries
	}
	if ttl <= 0 {
		ttl = ja4IPMutationTTL
	}
	c, err := simplelru.NewLRU[string, ja4IPMutationEntry](maxEntries, nil)
	if err != nil {
		panic(err)
	}
	return &ja4IPMutationStore{cache: c, ttl: ttl}
}

// RecordTainted admits ipHash (or updates its existing entry) with attested JA4 stack sig.
func (st *ja4IPMutationStore) RecordTainted(ipHash, sig string, now time.Time) (mutations int, firstMutation bool) {
	if st == nil || ipHash == "" || sig == "" {
		return 0, false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	ent, ok := st.cache.Get(ipHash)
	if !ok || now.After(ent.expiresAt) {
		ent = ja4IPMutationEntry{}
	}
	mut, first := ent.stacks.record(sig)
	ent.expiresAt = now.Add(st.ttl)
	st.cache.Add(ipHash, ent)
	return mut, first
}

// LookupAndUpdateIfTracked updates an already-tracked tainted IP with sig and returns its
// current mutation count. Untracked (clean) IPs return (0, false) without allocating state.
func (st *ja4IPMutationStore) LookupAndUpdateIfTracked(ipHash, sig string, now time.Time) (mutations int, firstMutation bool) {
	if st == nil || ipHash == "" || sig == "" {
		return 0, false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	ent, ok := st.cache.Get(ipHash)
	if !ok {
		return 0, false
	}
	if now.After(ent.expiresAt) {
		st.cache.Remove(ipHash)
		return 0, false
	}
	mut, first := ent.stacks.record(sig)
	ent.expiresAt = now.Add(st.ttl)
	st.cache.Add(ipHash, ent)
	return mut, first
}

// recordTaintedIPJA4 seeds or updates the tainted-IP JA4 tracker after a deception response
// so subsequent cookieless retries from the same IP with a mutated TLS stack escalate cleanly.
func (s *Server) recordTaintedIPJA4(rc *RequestContext) {
	if s == nil || s.ja4IPMutations == nil || rc == nil {
		return
	}
	if rc.KYAVerified || rc.MonitorBypassed || rc.IsScannerDeceptionExempt() {
		return
	}
	attestedJA4 := s.attestedSwarmJA4(rc)
	if attestedJA4 == "" {
		return
	}
	sig := ja4StackSignature(attestedJA4)
	if sig == "" {
		return
	}
	ipHash := s.HashIPForDecision(s.clientIPForContext(rc))
	if ipHash == "" {
		return
	}
	mut, first := s.ja4IPMutations.RecordTainted(ipHash, sig, time.Now())
	if mut > rc.JA4Mutations {
		rc.JA4Mutations = mut
	}
	if first {
		s.incJA4Mutation()
	}
}
