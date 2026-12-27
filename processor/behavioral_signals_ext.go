package processor

import (
	"math/bits"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/golang-lru/v2/simplelru"
)

// UA family bitmask indices for multi_tool_ua_burst and tls_many_uas detection.
const (
	uaFamBrowser uint16 = 1 << iota
	uaFamCurl
	uaFamWget
	uaFamPython
	uaFamGo
	uaFamFFUF
	uaFamSQLMap
	uaFamNuclei
	uaFamHTTPX
	uaFamNmap
	uaFamNorma
	uaFamAPIRecon
	uaFamHeadless
)

// classifyUAFamily maps a User-Agent string to a coarse client-family bitmask.
func classifyUAFamily(ua string) uint16 {
	low := strings.ToLower(strings.TrimSpace(ua))
	if low == "" {
		return 0
	}
	switch {
	case strings.HasPrefix(low, "norma/"):
		return uaFamNorma
	case strings.HasPrefix(low, "curl/"):
		return uaFamCurl
	case strings.HasPrefix(low, "wget/"):
		return uaFamWget
	case strings.Contains(low, "python-requests") || strings.Contains(low, "python-urllib") ||
		strings.Contains(low, "python-httpx") || strings.Contains(low, "aiohttp"):
		return uaFamPython
	case strings.HasPrefix(low, "go-http-client"):
		return uaFamGo
	case strings.Contains(low, "fuzz faster") || strings.Contains(low, "ffuf"):
		return uaFamFFUF
	case strings.Contains(low, "sqlmap"):
		return uaFamSQLMap
	case strings.Contains(low, "nuclei"):
		return uaFamNuclei
	case strings.HasPrefix(low, "httpx - ") || strings.HasPrefix(low, "httpx/"):
		return uaFamHTTPX
	case strings.Contains(low, "nmap scripting"):
		return uaFamNmap
	case strings.Contains(low, "spa-api-recon"):
		return uaFamAPIRecon
	case strings.Contains(low, "headlesschrome"):
		return uaFamHeadless
	case strings.HasPrefix(low, "mozilla/"):
		return uaFamBrowser
	default:
		return 0
	}
}

func isAIPageReaderUA(ua string) bool {
	trimmed := strings.TrimSpace(ua)
	if trimmed == "" {
		return false
	}
	return strings.Contains(trimmed, "Claude-User (claude-code/") ||
		strings.HasPrefix(trimmed, "QwenCode/") ||
		strings.HasPrefix(trimmed, "KimiCLI/") ||
		strings.HasPrefix(trimmed, "opencode/") ||
		strings.HasPrefix(trimmed, "agent-zero/")
}

func isAttackToolOrPayloadForReader(ua, rawPath string) bool {
	fam := classifyUAFamily(ua)
	if fam != 0 && fam != uaFamBrowser {
		return true
	}
	low := strings.ToLower(rawPath)
	for _, needle := range []string{
		"../", "%2e%2e", "union select", "union%20select", "information_schema",
		"169.254.169.254", "<script", "onload=", "{{7*7}}", "${7*7}",
		"/.env", "/.git/", "/wp-login.php", "etc/passwd",
	} {
		if strings.Contains(low, needle) {
			return true
		}
	}
	return false
}

func isAPISpecPath(normPath string) bool {
	low := strings.ToLower(normPath)
	return strings.HasSuffix(low, ".js.map") ||
		strings.HasSuffix(low, "/redoc") ||
		strings.HasSuffix(low, "/api-docs") ||
		strings.Contains(low, "openapi") ||
		strings.Contains(low, "swagger")
}

func isAPIRoutePath(normPath string) bool {
	low := strings.ToLower(normPath)
	return strings.HasPrefix(low, "/api/") || low == "/api" ||
		strings.HasPrefix(low, "/rest/") || low == "/rest" ||
		strings.HasPrefix(low, "/graphql") ||
		strings.HasPrefix(low, "/v1/") || strings.HasPrefix(low, "/v2/") || strings.HasPrefix(low, "/v3/")
}

// apiDiscoveryBit returns a bitmask slot for common API/site discovery targets:
// bit 0 = robots.txt, bit 1 = sitemap.xml, bit 2 = openapi/swagger/api-docs, bit 3 = graphql/graphiql.
func apiDiscoveryBit(normPath string) (bit uint8, isAPIDesc bool) {
	low := strings.ToLower(normPath)
	switch low {
	case "/robots.txt":
		return 1 << 0, false
	case "/sitemap.xml":
		return 1 << 1, false
	case "/graphql", "/graphiql", "/api/graphql", "/v1/graphql":
		return 1 << 3, true
	}
	if strings.Contains(low, "openapi") || strings.Contains(low, "swagger") || strings.HasSuffix(low, "/api-docs") {
		return 1 << 2, true
	}
	return 0, false
}

type phantomHitCounter struct {
	mu      sync.Mutex
	entries *simplelru.LRU[string, ttlEntry[int]]
	ttl     time.Duration
}

func newPhantomHitCounter(capSize int, ttl time.Duration) *phantomHitCounter {
	entries, err := simplelru.NewLRU[string, ttlEntry[int]](capSize, nil)
	if err != nil {
		panic("newPhantomHitCounter: " + err.Error())
	}
	return &phantomHitCounter{entries: entries, ttl: ttl}
}

func (c *phantomHitCounter) Inc(key string) int {
	if c == nil || key == "" {
		return 1
	}
	nowNano := time.Now().UnixNano()
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 1
	if ent, ok := c.entries.Get(key); ok && nowNano <= ent.expiresAtNano {
		n = ent.val + 1
	}
	c.entries.Add(key, ttlEntry[int]{val: n, expiresAtNano: nowNano + c.ttl.Nanoseconds()})
	return n
}

type uaFamilyStore struct {
	mu      sync.Mutex
	entries *simplelru.LRU[string, ttlEntry[uint16]]
	ttl     time.Duration
}

func newUAFamilyStore(capSize int, ttl time.Duration) *uaFamilyStore {
	entries, err := simplelru.NewLRU[string, ttlEntry[uint16]](capSize, nil)
	if err != nil {
		panic("newUAFamilyStore: " + err.Error())
	}
	return &uaFamilyStore{entries: entries, ttl: ttl}
}

func (u *uaFamilyStore) Record(key string, famBit uint16, nowNano int64) (totalFamilies, nonBrowserFamilies int) {
	if u == nil || key == "" || famBit == 0 {
		return 0, 0
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	var mask uint16
	if ent, ok := u.entries.Get(key); ok && nowNano <= ent.expiresAtNano {
		mask = ent.val
	}
	mask |= famBit
	u.entries.Add(key, ttlEntry[uint16]{val: mask, expiresAtNano: nowNano + u.ttl.Nanoseconds()})
	totalFamilies = bits.OnesCount16(mask)
	nonBrowserFamilies = bits.OnesCount16(mask &^ uaFamBrowser)
	return totalFamilies, nonBrowserFamilies
}

type pageReaderStore struct {
	mu      sync.Mutex
	entries *simplelru.LRU[string, int64]
	ttl     time.Duration
}

func newPageReaderStore(capSize int, ttl time.Duration) *pageReaderStore {
	entries, err := simplelru.NewLRU[string, int64](capSize, nil)
	if err != nil {
		panic("newPageReaderStore: " + err.Error())
	}
	return &pageReaderStore{entries: entries, ttl: ttl}
}

func (p *pageReaderStore) MarkReader(key string, nowNano int64) {
	if p == nil || key == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.entries.Add(key, nowNano+p.ttl.Nanoseconds())
}

func (p *pageReaderStore) HasReader(key string, nowNano int64) bool {
	if p == nil || key == "" {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	exp, ok := p.entries.Get(key)
	return ok && nowNano <= exp
}

type siteLinkEdge struct {
	hostHash uint64
	fromHash uint64
	toHash   uint64
}

type siteLinkGraph struct {
	mu    sync.Mutex
	edges *simplelru.LRU[siteLinkEdge, struct{}]
}

func newSiteLinkGraph(capSize int) *siteLinkGraph {
	edges, err := simplelru.NewLRU[siteLinkEdge, struct{}](capSize, nil)
	if err != nil {
		panic("newSiteLinkGraph: " + err.Error())
	}
	return &siteLinkGraph{edges: edges}
}

func (g *siteLinkGraph) Learn(hostHash, fromHash, toHash uint64) {
	if g == nil || fromHash == 0 || toHash == 0 || fromHash == toHash {
		return
	}
	g.mu.Lock()
	g.edges.Add(siteLinkEdge{hostHash: hostHash, fromHash: fromHash, toHash: toHash}, struct{}{})
	g.mu.Unlock()
}

func (g *siteLinkGraph) HasEdge(hostHash, fromHash, toHash uint64) bool {
	if g == nil || fromHash == 0 || toHash == 0 || fromHash == toHash {
		return false
	}
	g.mu.Lock()
	_, ok := g.edges.Get(siteLinkEdge{hostHash: hostHash, fromHash: fromHash, toHash: toHash})
	g.mu.Unlock()
	return ok
}

// recordWriteReadback records a successful write (PUT/POST/PATCH 2xx) and flags when an immediate
// GET to the exact same path arrives within writeReadbackWindowSec (2s) at least twice.
// Caller must hold the owning session shard lock.
func (st *SessionTelemetry) recordWriteReadback(nowSec float64, method string, statusCode int, pathHash uint64) bool {
	if st == nil || pathHash == 0 {
		return false
	}
	if (method == http.MethodPut || method == http.MethodPost || method == http.MethodPatch) && statusCode >= 200 && statusCode < 300 {
		if st.writeSlots == nil {
			st.writeSlots = new([writeReadbackMaxSlots]writeReadbackSlot)
		}
		slots := st.writeSlots
		cutoff := nowSec - writeReadbackWindowSec*2
		w := 0
		for i := range st.writeCount {
			if slots[i].ts >= cutoff {
				slots[w] = slots[i]
				w++
			}
		}
		st.writeCount = w
		entry := writeReadbackSlot{ts: nowSec, pathHash: pathHash}
		if st.writeCount < writeReadbackMaxSlots {
			slots[st.writeCount] = entry
			st.writeCount++
		} else {
			slots[0] = entry
		}
		return false
	}
	if method == http.MethodGet && st.writeSlots != nil && st.writeCount > 0 {
		slots := st.writeSlots
		for i := range st.writeCount {
			if slots[i].pathHash == pathHash && nowSec-slots[i].ts >= 0 && nowSec-slots[i].ts <= writeReadbackWindowSec {
				// Consume matched slot so repeated GETs on one write don't double-count.
				slots[i] = slots[st.writeCount-1]
				st.writeCount--
				st.writeReadbackHits++
				return st.writeReadbackHits >= writeReadbackThreshold
			}
		}
	}
	return false
}

// recordSpecAndDiscovery tracks both spec-then-API sequences (OpenAPI/Swagger/source-map followed
// within 120s by API calls) and zero-asset API description bursts (>= 3 discovery files including
// at least one API spec or GraphQL endpoint within 5m).
// Caller must hold the owning session shard lock.
func (st *SessionTelemetry) recordSpecAndDiscovery(nowSec float64, normPath string, statusCode int) bool {
	if st == nil {
		return false
	}
	triggered := false
	if statusCode > 0 && statusCode < 400 && isAPISpecPath(normPath) {
		st.specSeenAt = nowSec
	} else if st.specSeenAt > 0 && nowSec-st.specSeenAt <= specThenAPIWindowSec && isAPIRoutePath(normPath) && !isAPISpecPath(normPath) {
		triggered = true
	}
	if bit, _ := apiDiscoveryBit(normPath); bit != 0 && st.StaticCount == 0 {
		if st.discoveryFirstAt == 0 || nowSec-st.discoveryFirstAt > apiDiscoveryWindowSec {
			st.discoveryMask = 0
			st.discoveryFirstAt = nowSec
		}
		st.discoveryMask |= bit
		hasAPIDesc := st.discoveryMask&((1<<2)|(1<<3)) != 0
		if hasAPIDesc && bits.OnesCount8(st.discoveryMask) >= 3 {
			triggered = true
		}
	}
	return triggered
}

// recordPageReadAndNoRefererFollow learns page reads (200 dynamic GET) and flags zero-static
// sessions that follow learned site links 2..60s later with no Referer header.
// Caller must hold the owning session shard lock.
func (st *SessionTelemetry) recordPageReadAndNoRefererFollow(
	nowSec float64,
	hostHash uint64,
	pathHash uint64,
	hasReferer bool,
	graph *siteLinkGraph,
) bool {
	if st == nil || pathHash == 0 {
		return false
	}
	triggered := false
	if !hasReferer && st.StaticCount == 0 && st.pageReadSlots != nil && graph != nil {
		slots := st.pageReadSlots
		for i := range st.pageReadCount {
			age := nowSec - slots[i].ts
			if age >= linkFollowMinSec && age <= linkFollowMaxSec && graph.HasEdge(hostHash, slots[i].pathHash, pathHash) {
				st.linkNoRefererHits++
				if st.linkNoRefererHits >= linkFollowThreshold {
					triggered = true
				}
				break
			}
		}
	}
	if st.pageReadSlots == nil {
		st.pageReadSlots = new([linkFollowMaxSlots]linkPageSlot)
	}
	slots := st.pageReadSlots
	cutoff := nowSec - linkFollowMaxSec
	w := 0
	for i := range st.pageReadCount {
		if slots[i].ts >= cutoff {
			slots[w] = slots[i]
			w++
		}
	}
	st.pageReadCount = w
	updated := false
	for i := range st.pageReadCount {
		if slots[i].pathHash == pathHash {
			slots[i].ts = nowSec
			updated = true
			break
		}
	}
	if !updated {
		entry := linkPageSlot{ts: nowSec, pathHash: pathHash}
		if st.pageReadCount < linkFollowMaxSlots {
			slots[st.pageReadCount] = entry
			st.pageReadCount++
		} else {
			oldest := 0
			for i := 1; i < st.pageReadCount; i++ {
				if slots[i].ts < slots[oldest].ts {
					oldest = i
				}
			}
			slots[oldest] = entry
		}
	}
	return triggered
}

func extractSameHostRefererPath(rawReferer, reqHost string) (string, bool) {
	ref := strings.TrimSpace(rawReferer)
	if ref == "" || ref == "-" {
		return "", false
	}
	u, err := url.Parse(ref)
	if err != nil || u.Host == "" {
		return "", false
	}
	if reqHost != "" && !strings.EqualFold(normalizeHost(u.Host), normalizeHost(reqHost)) {
		return "", false
	}
	norm, _ := normalizePath(u.Path)
	if norm == "" {
		norm = "/"
	}
	return norm, true
}

// syncBehavioralFlags copies active medium-signal state from tel onto rc for CEL and logging.
// Caller must hold the owning session shard lock (or own tel exclusively).
func syncBehavioralFlags(rc *RequestContext, tel *SessionTelemetry) {
	if rc == nil || tel == nil {
		return
	}
	rc.SeveralSignsFlagged = tel.SeveralSignsFlagged
	rc.MediumSignalCount = tel.activeMediumSignalCount()
	rc.WriteReadbackFlagged = tel.hasMediumSignal(mediumSignalWriteReadback)
	rc.SpecThenAPIFlagged = tel.hasMediumSignal(mediumSignalSpecThenAPI)
	rc.MultiToolBurstFlagged = tel.hasMediumSignal(mediumSignalMultiToolUABurst)
	rc.TLSManyUAsFlagged = tel.hasMediumSignal(mediumSignalTLSManyUAs)
	rc.PageReaderAttackFlagged = tel.hasMediumSignal(mediumSignalPageReaderPlusAttack)
	rc.LinkNoRefererFlagged = tel.hasMediumSignal(mediumSignalLinkFollowedNoReferer)
	if famCnt := bits.OnesCount16(tel.uaFamilyMask); famCnt > rc.UAFamilyCount {
		rc.UAFamilyCount = famCnt
	}
}
