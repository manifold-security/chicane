package processor

import (
	"maps"
	"slices"
	"strconv"
	"strings"
)

type aliasOwner struct {
	sessionHash    string
	canonicalField string
}

type watermarkResult struct {
	normalized   map[string]any
	foreignOwner string
	leakedAlias  string
	rewritten    bool
	paddingFlood bool
}

func (s *Server) mintContract(sessionHash string, fields []string) map[string]any {
	aliases := make(map[string]string, len(fields))
	// Precompute attempt-0 HMAC candidates outside s.aliasMu so global lock hold time is minimal.
	// 128-bit (32 hex char) tags eliminate birthday-collision false positives at scale.
	firstCandidates := make([]string, len(fields))
	for i, f := range fields {
		firstCandidates[i] = f + "_w_" + s.hmacTag("watermark", sessionHash+"|field|"+f)[:32]
	}
	type pendingWrite struct {
		alias string
		field string
	}
	toMirror := make([]pendingWrite, 0, len(fields))

	s.aliasMu.Lock()
	for i, f := range fields {
		var alias string
		for attempt := range 8 {
			candidate := firstCandidates[i]
			if attempt > 0 {
				seed := sessionHash + "|field|" + f + "#" + strconv.Itoa(attempt)
				candidate = f + "_w_" + s.hmacTag("watermark", seed)[:32]
			}
			if existing, exists := s.aliasOwners.Peek(candidate); !exists || existing.sessionHash == sessionHash {
				alias = candidate
				break
			}
		}
		if alias == "" {
			continue
		}
		aliases[f] = alias
		s.aliasOwners.Add(alias, aliasOwner{sessionHash: sessionHash, canonicalField: f})
		toMirror = append(toMirror, pendingWrite{alias: alias, field: f})
	}
	s.aliasMu.Unlock()

	for _, w := range toMirror {
		s.redis.SetEXAsync(s.redisKey("wm:"+w.alias), sessionHash+"|"+w.field, int(shadowTTL.Seconds()))
	}
	return map[string]any{"session_hash": sessionHash, "aliases": aliases}
}

func (s *Server) inspectAndNormalize(sessionHash string, body map[string]any) watermarkResult {
	var norm map[string]any
	var unknownKeys []string
	var rewritten bool

	for k, v := range body {
		if owner, known := s.aliasOwners.Get(k); known {
			if owner.sessionHash != sessionHash {
				return watermarkResult{foreignOwner: owner.sessionHash, leakedAlias: k}
			}
			if norm == nil {
				norm = maps.Clone(body)
			}
			delete(norm, k)
			norm[owner.canonicalField] = v
			rewritten = true
			continue
		}
		if strings.Contains(k, "_w_") {
			unknownKeys = append(unknownKeys, k)
		}
	}

	if len(unknownKeys) == 0 {
		return watermarkResult{normalized: norm, rewritten: rewritten}
	}
	slices.Sort(unknownKeys)
	if len(unknownKeys) > maxRedisLookupsPerReq {
		// Prevent padding evasion: flooding junk *_w_* keys to push a leaked alias past the Redis
		// lookup cap is itself flagged as suspicious watermark tampering.
		return watermarkResult{leakedAlias: unknownKeys[0], paddingFlood: true}
	}
	if !s.redis.Enabled() {
		return watermarkResult{normalized: norm, rewritten: rewritten}
	}

	// Single-RTT pipelined MGET across all policy-namespaced candidate watermark keys.
	redisKeys := make([]string, len(unknownKeys))
	for i, k := range unknownKeys {
		redisKeys[i] = s.redisKey("wm:" + k)
	}
	fetched := s.redis.MGet(redisKeys)
	for i, k := range unknownKeys {
		raw, ok := fetched[redisKeys[i]]
		if !ok {
			continue
		}
		ownSess, canon, cutOK := strings.Cut(raw, "|")
		if !cutOK {
			continue
		}
		if ownSess != sessionHash {
			return watermarkResult{foreignOwner: ownSess, leakedAlias: k}
		}
		if norm == nil {
			norm = maps.Clone(body)
		}
		delete(norm, k)
		norm[canon] = body[k]
		rewritten = true
	}
	return watermarkResult{normalized: norm, rewritten: rewritten}
}
