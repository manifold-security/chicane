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

type ja4StackKey struct {
	transport byte   // 't' (TCP), 'q' (QUIC), or 0 (non-standard/unknown)
	sig       string // JA4_b + "_" + JA4_c
}

// ja4StackSignature extracts the transport class (JA4_a[0]: 't' for TCP, 'q' for QUIC) and TLS
// client-stack signature (JA4_b + "_" + JA4_c, covering sorted cipher suites, extensions, and
// signature algorithms) from an attested JA4 string.
//
// Comparing signatures within the same transport prevents false positives when legitimate
// browsers switch between HTTP/3 (QUIC, which carries QUIC-specific TLS extensions in JA4_c)
// and HTTP/2 or HTTP/1.1 (TCP, differing only in JA4_a ALPN), while still detecting real TLS
// client/library or uTLS fingerprint mutations on the same transport.
func ja4StackSignature(ja4 string) ja4StackKey {
	trimmed := strings.ToLower(strings.TrimSpace(ja4))
	if trimmed == "" {
		return ja4StackKey{}
	}
	if first := strings.IndexByte(trimmed, '_'); first > 0 {
		rest := trimmed[first+1:]
		if second := strings.IndexByte(rest, '_'); second > 0 && second+1 < len(rest) && strings.IndexByte(rest[second+1:], '_') == -1 {
			var transport byte
			if trimmed[0] == 't' || trimmed[0] == 'q' || trimmed[0] == 'd' {
				transport = trimmed[0]
			}
			if len(rest) > maxJA4StackSigLen {
				rest = rest[:maxJA4StackSigLen]
			}
			return ja4StackKey{transport: transport, sig: rest}
		}
	}
	if len(trimmed) > maxJA4StackSigLen {
		trimmed = trimmed[:maxJA4StackSigLen]
	}
	return ja4StackKey{sig: trimmed}
}

// ja4StackSet tracks a bounded set of distinct attested (transport, JA4_b_c) signatures observed
// for a session or tainted IP. Mutations are counted per transport so TCP<->QUIC transitions on
// the same browser never count as a mutation, and counting distinct signatures prevents
// out-of-order concurrent requests from inflating the count.
type ja4StackSet struct {
	entries [maxJA4MutationSignatures]ja4StackKey
	count   uint8
}

func (s *ja4StackSet) record(key ja4StackKey) (mutations int, addedNew bool, firstMutation bool) {
	if key.sig == "" {
		return s.mutations(), false, false
	}
	for i := range int(s.count) {
		if s.entries[i] == key {
			return s.mutations(), false, false
		}
	}
	prevMut := s.mutations()
	if int(s.count) < len(s.entries) {
		s.entries[s.count] = key
		s.count++
		newMut := s.mutations()
		return newMut, true, prevMut == 0 && newMut > 0
	}
	return prevMut, false, false
}

func (s *ja4StackSet) mutations() int {
	n := int(s.count)
	if n <= 1 {
		return 0
	}
	// Count extra distinct signatures beyond the first seen for each transport bucket.
	// With n <= maxJA4MutationSignatures (8), O(n^2) avoids heap allocation completely.
	mut := 0
	for i := range n {
		for j := range i {
			if s.entries[j].transport == s.entries[i].transport {
				mut++
				break
			}
		}
	}
	return mut
}

type ja4IPMutationEntry struct {
	stacks    ja4StackSet
	expiresAt time.Time
}

// ja4IPMutationStore tracks attested JA4 stack mutations per HMAC-hashed IP ONLY for IPs that
// have already received a deception response / taint signal. Benign traffic behind shared
// corporate NATs is never admitted unless tainted, and clean cookie-bound sessions always keep
// their own session-scoped count authoritative.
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

// RecordTainted admits ipHash (or refreshes its taint TTL) with attested JA4 stack key.
func (st *ja4IPMutationStore) RecordTainted(ipHash string, key ja4StackKey, now time.Time) (mutations int, firstMutation bool) {
	if st == nil || ipHash == "" || key.sig == "" {
		return 0, false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	ent, ok := st.cache.Get(ipHash)
	if !ok || now.After(ent.expiresAt) {
		ent = ja4IPMutationEntry{}
	}
	mut, _, first := ent.stacks.record(key)
	ent.expiresAt = now.Add(st.ttl)
	st.cache.Add(ipHash, ent)
	return mut, first
}

// LookupAndUpdateIfTracked records key on an already-tracked tainted IP without extending its
// taint TTL, returning the current mutation count. Untracked (clean) IPs return (0, false)
// without allocating state.
func (st *ja4IPMutationStore) LookupAndUpdateIfTracked(ipHash string, key ja4StackKey, now time.Time) (mutations int, firstMutation bool) {
	if st == nil || ipHash == "" || key.sig == "" {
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
	mut, added, first := ent.stacks.record(key)
	if added {
		st.cache.Add(ipHash, ent)
	}
	return mut, first
}

// recordTaintedIPJA4 seeds or refreshes the tainted-IP JA4 tracker after a deception response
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
	key := ja4StackSignature(attestedJA4)
	if key.sig == "" {
		return
	}
	ipHash := s.HashIPForDecision(s.clientIPForContext(rc))
	if ipHash == "" {
		return
	}
	mut, first := s.ja4IPMutations.RecordTainted(ipHash, key, time.Now())
	if !rc.SessionCookieBound && mut > rc.JA4Mutations {
		rc.JA4Mutations = mut
	}
	if first && !rc.SessionCookieBound {
		s.incJA4Mutation(true)
	}
}
