package processor

import (
	"fmt"
	"sync"
	"time"

	"github.com/hashicorp/golang-lru/v2/simplelru"
)

type ttlEntry[V any] struct {
	val           V
	expiresAtNano int64 // int64 avoids *time.Location GC pointer scans across 500k+ entries
}

// ttlCache is a concurrency-safe, O(1) bounded LRU cache with lazy TTL enforcement backed by
// hashicorp/golang-lru/v2/simplelru. Unlike expirable.LRU, it spawns zero background goroutines
// so repeated Server construction/teardown never leaks workers.
type ttlCache[K comparable, V any] struct {
	mu      sync.Mutex
	lru     *simplelru.LRU[K, ttlEntry[V]]
	maxSize int
	ttlNano int64
}

func mustNewTTLCache[K comparable, V any](size int, ttl time.Duration) *ttlCache[K, V] {
	inner, err := simplelru.NewLRU[K, ttlEntry[V]](size, nil)
	if err != nil {
		panic(fmt.Sprintf("mustNewTTLCache: invalid size %d: %v", size, err))
	}
	return &ttlCache[K, V]{lru: inner, maxSize: size, ttlNano: ttl.Nanoseconds()}
}

func (c *ttlCache[K, V]) Peek(key K) (V, bool) {
	now := time.Now().UnixNano()
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.lru.Peek(key)
	if !ok {
		var zero V
		return zero, false
	}
	if c.ttlNano > 0 && now > ent.expiresAtNano {
		c.lru.Remove(key)
		var zero V
		return zero, false
	}
	return ent.val, true
}

func (c *ttlCache[K, V]) Get(key K) (V, bool) {
	now := time.Now().UnixNano()
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.lru.Get(key)
	if !ok {
		var zero V
		return zero, false
	}
	if c.ttlNano > 0 && now > ent.expiresAtNano {
		c.lru.Remove(key)
		var zero V
		return zero, false
	}
	return ent.val, true
}

func (c *ttlCache[K, V]) Add(key K, val V) {
	exp := time.Now().UnixNano() + c.ttlNano
	c.mu.Lock()
	c.lru.Add(key, ttlEntry[V]{val: val, expiresAtNano: exp})
	c.mu.Unlock()
}

func (c *ttlCache[K, V]) Remove(key K) {
	c.mu.Lock()
	c.lru.Remove(key)
	c.mu.Unlock()
}

// Update atomically inspects and optionally replaces the entry for key under the cache mutex.
// fn receives the current live value (if present and unexpired) and the post-lock monotonic/wall
// timestamp in nanoseconds, returning the new value to store plus whether to write it back.
func (c *ttlCache[K, V]) Update(key K, fn func(existing V, found bool, nowNano int64) (V, bool)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now().UnixNano()
	var existing V
	found := false
	if ent, ok := c.lru.Peek(key); ok {
		if c.ttlNano <= 0 || now <= ent.expiresAtNano {
			existing = ent.val
			found = true
		} else {
			c.lru.Remove(key)
		}
	}
	next, write := fn(existing, found, now)
	if write {
		c.lru.Add(key, ttlEntry[V]{val: next, expiresAtNano: now + c.ttlNano})
	}
}

// CheckAndAdd atomically inserts (key, val) iff no non-expired entry exists, returning true when inserted.
func (c *ttlCache[K, V]) CheckAndAdd(key K, val V) bool {
	now := time.Now().UnixNano()
	c.mu.Lock()
	defer c.mu.Unlock()
	if ent, ok := c.lru.Get(key); ok {
		if c.ttlNano <= 0 || now <= ent.expiresAtNano {
			return false
		}
		c.lru.Remove(key)
	}
	c.lru.Add(key, ttlEntry[V]{val: val, expiresAtNano: now + c.ttlNano})
	return true
}

// CheckAndAddStrict atomically inserts (key, val) iff no non-expired entry exists AND capacity
// permits without evicting any live (unexpired) entry. Used for security-critical replay tables
// so capacity pressure fails closed instead of evicting active replay records.
func (c *ttlCache[K, V]) CheckAndAddStrict(key K, val V) bool {
	now := time.Now().UnixNano()
	c.mu.Lock()
	defer c.mu.Unlock()
	// Use Peek (not Get) so duplicate checks never disturb insertion/expiry recency ordering.
	if ent, ok := c.lru.Peek(key); ok {
		if c.ttlNano <= 0 || now <= ent.expiresAtNano {
			return false
		}
		c.lru.Remove(key)
	}
	// Evict expired oldest entries first before checking capacity.
	for c.lru.Len() >= c.maxSize {
		oldKey, oldEnt, ok := c.lru.GetOldest()
		if !ok || c.ttlNano <= 0 || now <= oldEnt.expiresAtNano {
			return false
		}
		c.lru.Remove(oldKey)
	}
	c.lru.Add(key, ttlEntry[V]{val: val, expiresAtNano: now + c.ttlNano})
	return true
}

// Take atomically retrieves and deletes a non-expired entry.
func (c *ttlCache[K, V]) Take(key K) (V, bool) {
	now := time.Now().UnixNano()
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.lru.Get(key)
	if !ok {
		var zero V
		return zero, false
	}
	c.lru.Remove(key)
	if c.ttlNano > 0 && now > ent.expiresAtNano {
		var zero V
		return zero, false
	}
	return ent.val, true
}

// Len returns the O(1) bounded entry count.
func (c *ttlCache[K, V]) Len() int {
	c.mu.Lock()
	n := c.lru.Len()
	c.mu.Unlock()
	return n
}

// Keys returns a snapshot slice of all currently cached keys.
func (c *ttlCache[K, V]) Keys() []K {
	c.mu.Lock()
	keys := c.lru.Keys()
	c.mu.Unlock()
	return keys
}
