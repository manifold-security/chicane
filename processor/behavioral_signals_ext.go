package processor

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"hash/fnv"
	"io"
	"log/slog"
	"math/bits"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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
	case strings.Contains(low, "headlesschrome") || containsProductToken(low, "playwright"):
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

type phantomHitEntry struct {
	count         int
	decisionID    string
	expiresAtNano int64
}

type phantomHitCounter struct {
	mu      sync.Mutex
	entries *simplelru.LRU[string, phantomHitEntry]
	ttl     time.Duration
}

func newPhantomHitCounter(capSize int, ttl time.Duration) *phantomHitCounter {
	entries, err := simplelru.NewLRU[string, phantomHitEntry](capSize, nil)
	if err != nil {
		panic("newPhantomHitCounter: " + err.Error())
	}
	return &phantomHitCounter{entries: entries, ttl: ttl}
}

func (c *phantomHitCounter) Inc(key string) int {
	return c.incAt(key, "", 0, time.Now().UnixNano())
}

// IncForDecision increments the phantom pacing counter bound to a specific quarantine decision's
// scope/value and lifetime so long quarantines do not expire early at 30m and new quarantines
// start at hit 1 instead of inheriting counts from an expired decision.
func (c *phantomHitCounter) IncForDecision(key, decisionID string, decisionExpiresAtNano int64) int {
	return c.incAt(key, decisionID, decisionExpiresAtNano, time.Now().UnixNano())
}

func (c *phantomHitCounter) incAt(key, decisionID string, decisionExpiresAtNano, nowNano int64) int {
	if c == nil || key == "" {
		return 1
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	expNano := decisionExpiresAtNano
	if expNano <= nowNano {
		expNano = nowNano + c.ttl.Nanoseconds()
	}
	n := 1
	if ent, ok := c.entries.Get(key); ok && nowNano <= ent.expiresAtNano {
		sameGeneration := true
		if decisionID != "" && ent.decisionID != "" && decisionID != ent.decisionID {
			sameGeneration = false
		}
		if decisionExpiresAtNano > 0 && decisionExpiresAtNano < ent.expiresAtNano {
			sameGeneration = false
		}
		if sameGeneration {
			n = ent.count + 1
			if ent.expiresAtNano > expNano {
				expNano = ent.expiresAtNano
			}
			if decisionID == "" {
				decisionID = ent.decisionID
			}
		}
	}
	c.entries.Add(key, phantomHitEntry{
		count:         n,
		decisionID:    decisionID,
		expiresAtNano: expNano,
	})
	return n
}

type uaFamilyEntry struct {
	lastSeen [16]int64
}

type uaFamilyStore struct {
	mu      sync.Mutex
	entries *simplelru.LRU[string, uaFamilyEntry]
	ttl     time.Duration
}

func newUAFamilyStore(capSize int, ttl time.Duration) *uaFamilyStore {
	entries, err := simplelru.NewLRU[string, uaFamilyEntry](capSize, nil)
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
	ent, _ := u.entries.Get(key)
	if idx := bits.TrailingZeros16(famBit); idx < len(ent.lastSeen) {
		if nowNano > ent.lastSeen[idx] {
			ent.lastSeen[idx] = nowNano
		}
	}
	cutoff := nowNano - u.ttl.Nanoseconds()
	var mask uint16
	for i := range ent.lastSeen {
		if ent.lastSeen[i] > 0 && ent.lastSeen[i] >= cutoff {
			mask |= uint16(1) << i
		} else {
			ent.lastSeen[i] = 0
		}
	}
	u.entries.Add(key, ent)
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

type siteLinkEdgeEntry struct {
	firstObserver string
	confirmed     bool
}

type siteLinkGraph struct {
	mu    sync.Mutex
	edges *simplelru.LRU[siteLinkEdge, siteLinkEdgeEntry]
}

func newSiteLinkGraph(capSize int) *siteLinkGraph {
	edges, err := simplelru.NewLRU[siteLinkEdge, siteLinkEdgeEntry](capSize, nil)
	if err != nil {
		panic("newSiteLinkGraph: " + err.Error())
	}
	return &siteLinkGraph{edges: edges}
}

// Learn records a browser navigation edge observed by observerHash (typically hashed client IP)
// and promotes the edge to confirmed only once at least two distinct observers report it so a
// single client forging Referer headers cannot poison the policy-wide link graph.
func (g *siteLinkGraph) Learn(hostHash, fromHash, toHash uint64, observerHash string) {
	if g == nil || fromHash == 0 || toHash == 0 || fromHash == toHash || observerHash == "" {
		return
	}
	edge := siteLinkEdge{hostHash: hostHash, fromHash: fromHash, toHash: toHash}
	g.mu.Lock()
	if ent, ok := g.edges.Get(edge); ok {
		if !ent.confirmed && ent.firstObserver != observerHash {
			ent.confirmed = true
			g.edges.Add(edge, ent)
		}
	} else {
		g.edges.Add(edge, siteLinkEdgeEntry{firstObserver: observerHash})
	}
	g.mu.Unlock()
}

func (g *siteLinkGraph) HasEdge(hostHash, fromHash, toHash uint64) bool {
	if g == nil || fromHash == 0 || toHash == 0 || fromHash == toHash {
		return false
	}
	g.mu.Lock()
	ent, ok := g.edges.Get(siteLinkEdge{hostHash: hostHash, fromHash: fromHash, toHash: toHash})
	g.mu.Unlock()
	return ok && ent.confirmed
}

// recordWriteReadback records a successful write (PUT/POST/PATCH 2xx) at writeDoneSec and flags
// when an immediate GET to the exact same path arrives (at getArrivedSec) within
// writeReadbackWindowSec (2s) after the write completed, at least twice.
// Caller must hold the owning session shard lock.
func (st *SessionTelemetry) recordWriteReadback(writeDoneSec, getArrivedSec float64, method string, statusCode int, pathHash uint64) bool {
	if st == nil || pathHash == 0 {
		return false
	}
	if (method == http.MethodPut || method == http.MethodPost || method == http.MethodPatch) && statusCode >= 200 && statusCode < 300 {
		if st.writeSlots == nil {
			st.writeSlots = new([writeReadbackMaxSlots]writeReadbackSlot)
		}
		slots := st.writeSlots
		cutoff := writeDoneSec - writeReadbackWindowSec*2
		w := 0
		for i := range st.writeCount {
			if slots[i].ts >= cutoff {
				slots[w] = slots[i]
				w++
			}
		}
		st.writeCount = w
		entry := writeReadbackSlot{ts: writeDoneSec, pathHash: pathHash}
		if st.writeCount < writeReadbackMaxSlots {
			slots[st.writeCount] = entry
			st.writeCount++
		} else {
			oldest := 0
			for i := 1; i < st.writeCount; i++ {
				if slots[i].ts < slots[oldest].ts {
					oldest = i
				}
			}
			slots[oldest] = entry
		}
		return false
	}
	if method == http.MethodGet && statusCode >= 200 && statusCode < 300 && st.writeSlots != nil && st.writeCount > 0 {
		slots := st.writeSlots
		for i := range st.writeCount {
			delta := getArrivedSec - slots[i].ts
			if slots[i].pathHash == pathHash && delta >= 0 && delta <= writeReadbackWindowSec {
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

// recordSpecAndDiscovery tracks both spec-then-API sequences (OpenAPI/Swagger/source-map GET
// followed within 120s by API calls of any method, including POST/GraphQL) and zero-asset API
// description bursts (>= 3 discovery GETs including at least one API spec or GraphQL endpoint
// within 5m).
// Caller must hold the owning session shard lock.
func (st *SessionTelemetry) recordSpecAndDiscovery(nowSec float64, method, normPath string, statusCode int) bool {
	if st == nil {
		return false
	}
	triggered := false
	if method == http.MethodGet && statusCode > 0 && statusCode < 400 && isAPISpecPath(normPath) {
		st.specSeenAt = nowSec
	} else if st.specSeenAt > 0 && nowSec-st.specSeenAt <= specThenAPIWindowSec && isAPIRoutePath(normPath) && !isAPISpecPath(normPath) {
		triggered = true
	}
	if method == http.MethodGet {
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
	}
	return triggered
}

// hasRecentPageRead reports whether st recorded a 200 dynamic GET for pathHash within linkFollowMaxSec.
// Caller must hold the owning session shard lock.
func (st *SessionTelemetry) hasRecentPageRead(pathHash uint64, nowSec float64) bool {
	if st == nil || pathHash == 0 || st.pageReadSlots == nil {
		return false
	}
	slots := st.pageReadSlots
	for i := range st.pageReadCount {
		age := nowSec - slots[i].ts
		if slots[i].pathHash == pathHash && age >= 0 && age <= linkFollowMaxSec {
			return true
		}
	}
	return false
}

// recordPageRead records a 200 dynamic GET for pathHash in st's bounded page-read history.
// Caller must hold the owning session shard lock.
func (st *SessionTelemetry) recordPageRead(nowSec float64, pathHash uint64) {
	if st == nil || pathHash == 0 {
		return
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
	for i := range st.pageReadCount {
		if slots[i].pathHash == pathHash {
			slots[i].ts = nowSec
			return
		}
	}
	entry := linkPageSlot{ts: nowSec, pathHash: pathHash}
	if st.pageReadCount < linkFollowMaxSlots {
		slots[st.pageReadCount] = entry
		st.pageReadCount++
		return
	}
	oldest := 0
	for i := 1; i < st.pageReadCount; i++ {
		if slots[i].ts < slots[oldest].ts {
			oldest = i
		}
	}
	slots[oldest] = entry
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
	st.recordPageRead(nowSec, pathHash)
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
	norm, _ := normalizePath(u.EscapedPath())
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
	rc.CorrectedRetryFlagged = tel.hasMediumSignal(mediumSignalCorrectedRetry)
	if famCnt := bits.OnesCount16(tel.uaFamilyMask); famCnt > rc.UAFamilyCount {
		rc.UAFamilyCount = famCnt
	}
}

// isCorrectedRetryErrorStatus reports whether statusCode on normPath is a qualifying failure
// for Fail-then-Success ("corrected retry") tracking. 404 qualifies on API/protected/entity
// routes so version-path fixes (e.g. /api/v1/x 404 -> /api/v2/x 200) are detected without
// triggering on arbitrary web 404s.
func isCorrectedRetryErrorStatus(normPath string, isProtected, hasEntityRoute bool, statusCode int) bool {
	if isExplorationErrorStatus(statusCode) {
		return true
	}
	return statusCode == http.StatusNotFound && (isAPIRoutePath(normPath) || isProtected || hasEntityRoute)
}

// isAPIVersionSegment reports whether seg is strictly an API version path segment such as
// "v1", "v2", or "v1.2" (excluding ordinary words like "v2ray" or "v2-settings").
func isAPIVersionSegment(seg string) bool {
	if len(seg) < 2 || (seg[0] != 'v' && seg[0] != 'V') {
		return false
	}
	rest := seg[1:]
	partDigits := 0
	for i := range len(rest) {
		c := rest[i]
		if c >= '0' && c <= '9' {
			partDigits++
			continue
		}
		if c == '.' && partDigits > 0 && i+1 < len(rest) {
			partDigits = 0
			continue
		}
		return false
	}
	return partDigits > 0
}

// hashCorrectedRetryRoute hashes host + routePath with numeric IDs collapsed to "0" and API
// version segments (/v1/, /v2/, /v1.2/) collapsed to "v0", omitting HTTP method so method,
// version, or parameter corrections on the same resource share one route key.
func hashCorrectedRetryRoute(host, routePath string) uint64 {
	h := fnv.New64a()
	if host != "" {
		_, _ = h.Write([]byte(strings.ToLower(strings.TrimSpace(host))))
	}
	_, _ = h.Write([]byte{0})
	n := len(routePath)
	i := 0
	for i < n {
		if routePath[i] == '/' {
			_, _ = h.Write([]byte{'/'})
			i++
			continue
		}
		start := i
		allDigits := true
		for i < n && routePath[i] != '/' {
			if routePath[i] < '0' || routePath[i] > '9' {
				allDigits = false
			}
			i++
		}
		seg := routePath[start:i]
		switch {
		case allDigits && len(seg) > 0:
			_, _ = h.Write([]byte{'0'})
		case isAPIVersionSegment(seg):
			_, _ = h.Write([]byte("v0"))
		default:
			_, _ = h.Write([]byte(seg))
		}
	}
	return h.Sum64()
}

// hashCorrectedRetryInput hashes method + concrete path + query + bounded inspected body so
// identical transient retries (or OAuth token refreshes sending the exact same request) never
// match as mutated corrections. On headers-only routes (where rawBody is empty by design), this
// captures method, version, path, and query fixes without enabling body buffering.
func hashCorrectedRetryInput(method, normPath, rawPath string, rawBody []byte) uint64 {
	h := fnv.New64a()
	var lenBuf [8]byte
	writeLP := func(s string) {
		if len(s) > errorExploreMaxBodyDigestLen {
			s = s[:errorExploreMaxBodyDigestLen]
		}
		binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(s)))
		_, _ = h.Write(lenBuf[:])
		if s != "" {
			_, _ = h.Write([]byte(s))
		}
	}
	writeLP(method)
	writeLP(normPath)
	query := ""
	if _, q, hasQ := strings.Cut(rawPath, "?"); hasQ {
		query = q
	}
	writeLP(query)
	body := rawBody
	if len(body) > errorExploreMaxBodyDigestLen {
		body = body[:errorExploreMaxBodyDigestLen]
	}
	binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(body)))
	_, _ = h.Write(lenBuf[:])
	if len(body) > 0 {
		_, _ = h.Write(body)
	}
	return h.Sum64()
}

// recordCorrectedRetry tracks failing API requests and detects a mutated retry that succeeds
// (2xx) on the same normalized route within correctedRetryWindowSec (120s).
// Caller must hold the owning session shard lock.
func (st *SessionTelemetry) recordCorrectedRetry(
	respSec float64,
	reqArrivedSec float64,
	method string,
	statusCode int,
	normPath string,
	isProtected bool,
	hasEntityRoute bool,
	routeHash uint64,
	inputHash uint64,
) bool {
	if st == nil || routeHash == 0 {
		return false
	}
	if isCorrectedRetryErrorStatus(normPath, isProtected, hasEntityRoute, statusCode) {
		if st.correctedRetrySlots == nil {
			st.correctedRetrySlots = new([correctedRetryMaxSlots]correctedRetrySlot)
		}
		slots := st.correctedRetrySlots
		cutoff := respSec - correctedRetryWindowSec
		w := 0
		for i := range st.correctedRetryCount {
			if slots[i].createdAt >= cutoff {
				slots[w] = slots[i]
				w++
			}
		}
		st.correctedRetryCount = w
		for i := range st.correctedRetryCount {
			if slots[i].routeHash == routeHash && slots[i].inputHash == inputHash {
				// Preserve earliest failure timestamp for causal comparison under concurrent duplicates.
				if respSec < slots[i].firstErrAt {
					slots[i].firstErrAt = respSec
				}
				return false
			}
		}
		entry := correctedRetrySlot{
			createdAt:  respSec,
			firstErrAt: respSec,
			routeHash:  routeHash,
			inputHash:  inputHash,
			method:     method,
			statusCode: statusCode,
		}
		if st.correctedRetryCount < correctedRetryMaxSlots {
			slots[st.correctedRetryCount] = entry
			st.correctedRetryCount++
		} else {
			oldest := 0
			for i := 1; i < st.correctedRetryCount; i++ {
				if slots[i].createdAt < slots[oldest].createdAt {
					oldest = i
				}
			}
			slots[oldest] = entry
		}
		return false
	}
	if statusCode >= 200 && statusCode < 300 && st.correctedRetrySlots != nil && st.correctedRetryCount > 0 {
		slots := st.correctedRetrySlots
		// Prune relative to request arrival time so slow upstream responses do not shorten the 120s window.
		cutoff := reqArrivedSec - correctedRetryWindowSec
		w := 0
		for i := range st.correctedRetryCount {
			if slots[i].createdAt >= cutoff {
				slots[w] = slots[i]
				w++
			}
		}
		st.correctedRetryCount = w
		// First clear any causally-retried identical pending failure that recovered cleanly so
		// subsequent requests on the same route (e.g. next page) are never misclassified.
		for i := 0; i < st.correctedRetryCount; {
			delta := reqArrivedSec - slots[i].firstErrAt
			if slots[i].routeHash == routeHash && slots[i].inputHash == inputHash && delta >= 0 && delta <= correctedRetryWindowSec {
				slots[i] = slots[st.correctedRetryCount-1]
				st.correctedRetryCount--
				continue
			}
			i++
		}
		for i := range st.correctedRetryCount {
			delta := reqArrivedSec - slots[i].firstErrAt
			methodOK := slots[i].method == method || slots[i].statusCode == http.StatusMethodNotAllowed
			if slots[i].routeHash == routeHash && slots[i].inputHash != inputHash && methodOK && delta >= 0 && delta <= correctedRetryWindowSec {
				slots[i] = slots[st.correctedRetryCount-1]
				st.correctedRetryCount--
				return true
			}
		}
	}
	return false
}

type credentialIPState struct {
	ips           map[string]int64 // ipHash -> lastSeenNano (per-IP TTL pruning)
	flaggedNewIPs map[string]int64 // ipHash -> expiry (nanos) for active credential_new_ip CEL flagging
	hits          int
}

// credentialIPStore tracks bounded per-credential exact source IP cardinality from 2xx-confirmed
// requests so low-cardinality API credentials / service principals (baseline <= 5 active IPs)
// appearing from a never-before-seen IP raise credential_new_ip without storing raw tokens or IPs.
type credentialIPStore struct {
	mu      sync.Mutex
	entries *simplelru.LRU[string, *credentialIPState]
	ttl     time.Duration
}

func newCredentialIPStore(capSize int, ttl time.Duration) *credentialIPStore {
	entries, err := simplelru.NewLRU[string, *credentialIPState](capSize, nil)
	if err != nil {
		panic("newCredentialIPStore: " + err.Error())
	}
	return &credentialIPStore{entries: entries, ttl: ttl}
}

func (c *credentialIPStore) pruneLocked(ent *credentialIPState, nowNano int64) {
	cutoff := nowNano - c.ttl.Nanoseconds()
	for k, seenAt := range ent.ips {
		if seenAt < cutoff {
			delete(ent.ips, k)
		}
	}
	for k, flagExp := range ent.flaggedNewIPs {
		if nowNano > flagExp {
			delete(ent.flaggedNewIPs, k)
		}
	}
}

// Preview inspects read-only confirmed baseline state at request ingress so CEL rules can match
// credential_new_ip on the first request from an unseen IP without letting unauthenticated 401s
// train the baseline.
func (c *credentialIPStore) Preview(credHash, ipHash string, nowNano int64) (activeForIP bool, ipCount int) {
	if c == nil || credHash == "" || ipHash == "" {
		return false, 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.entries.Get(credHash)
	if !ok {
		return false, 0
	}
	c.pruneLocked(ent, nowNano)
	if len(ent.ips) == 0 {
		return false, 0
	}
	if _, known := ent.ips[ipHash]; known {
		if flagExp, flagged := ent.flaggedNewIPs[ipHash]; flagged && nowNano <= flagExp {
			return true, len(ent.ips)
		}
		return false, len(ent.ips)
	}
	baselineIPs := len(ent.ips)
	wouldFlag := ent.hits >= credentialBaselineMinHits && baselineIPs <= credentialBaselineMaxIPs
	projected := baselineIPs
	if projected < credentialIPMaxTracked {
		projected++
	}
	return wouldFlag, projected
}

// ObserveConfirmed updates the trusted baseline on an upstream-accepted (2xx) response.
func (c *credentialIPStore) ObserveConfirmed(credHash, ipHash string, nowNano int64) (justTriggered, activeForIP bool, ipCount int) {
	if c == nil || credHash == "" || ipHash == "" {
		return false, false, 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.entries.Get(credHash)
	if !ok {
		ent = &credentialIPState{
			ips:  map[string]int64{ipHash: nowNano},
			hits: 1,
		}
		c.entries.Add(credHash, ent)
		return false, false, 1
	}
	c.pruneLocked(ent, nowNano)
	if len(ent.ips) == 0 {
		ent.ips[ipHash] = nowNano
		ent.hits = 1
		return false, false, 1
	}
	if _, known := ent.ips[ipHash]; known {
		ent.ips[ipHash] = nowNano
		ent.hits++
		if flagExp, flagged := ent.flaggedNewIPs[ipHash]; flagged && nowNano <= flagExp {
			return false, true, len(ent.ips)
		}
		return false, false, len(ent.ips)
	}
	baselineIPs := len(ent.ips)
	priorHits := ent.hits
	if len(ent.ips) < credentialIPMaxTracked {
		ent.ips[ipHash] = nowNano
	}
	ent.hits++
	justTriggered = priorHits >= credentialBaselineMinHits && baselineIPs <= credentialBaselineMaxIPs
	if justTriggered {
		if ent.flaggedNewIPs == nil {
			ent.flaggedNewIPs = make(map[string]int64, 4)
		}
		if len(ent.flaggedNewIPs) < credentialIPMaxTracked {
			ent.flaggedNewIPs[ipHash] = nowNano + int64(severalSignsWindowSec*1e9)
		}
	}
	return justTriggered, justTriggered, len(ent.ips)
}

// Multi-class web attack velocity bitmask indices and thresholds.
// Tracks rapid pivoting across >= 3 distinct web vulnerability classes within 60 seconds,
// catching autonomous offensive agents even when static User-Agents, headers, and probe
// markers are stripped.
const (
	webAttackClassLFI uint8 = 1 << iota
	webAttackClassSQLi
	webAttackClassSSRF
	webAttackClassCMDi
	webAttackClassXSS
	webAttackClassSSTI
	webAttackClassUnsignedJWT

	numWebAttackClasses          = 7
	multiClassWebAttackThreshold = 3
	multiClassWebAttackWindow    = 60 * time.Second
	maxWebAttackClassTrackerCap  = 4096
	maxWebAttackScanBytes        = 8192
	maxWebAttackAuthHeaderBytes  = 2048
	maxWebAttackBodyValues       = 64
	maxWebAttackBodyDepth        = 6
	maxWebAttackJWTCandidates    = 16
	maxWebAttackJWTHeaderBytes   = 512
)

var (
	webAttackLFINeedles = [...]string{
		"../../", "..\\..\\",
		"%2e%2e%2f%2e%2e", "%2e%2e/%2e%2e", "..%2f..%2f",
		"%2e%2e%5c%2e%2e", "..%5c..%5c", "%252e%252e",
		"%252e%252e%252f", "%252e%252e%255c", "..%252f", "..%255c", "%252f..", "%255c..",
		"%u002e%u002e", "%25u002e%25u002e", "%u002e%u002e%u002f", "%u002e%u002e%u005c",
		"etc/passwd", "etc/shadow", "/proc/self/environ",
		"windows/win.ini", "php://filter", "php://input", "file:///etc/",
	}
	webAttackSQLiNeedles = [...]string{
		"union select ", "union all select ", "union+select+", "union%20select%20", "union/**/select",
		"information_schema",
		"' or '1'='1", "' or 1=1", `" or "1"="1`, `" or 1=1`,
		"' or true--", "or 1=1--", "or 1=1#",
		"' waitfor delay", "waitfor delay '", "pg_sleep(",
		"' and sleep(", ") and sleep(", "or sleep(",
		"benchmark(", "extractvalue(", "updatexml(", "load_file(", "into outfile", "sqlite_master",
	}
	iisUnicodeReplacer = strings.NewReplacer(
		"%25u0027", "'", "%u0027", "'",
		"%25u0022", "\"", "%u0022", "\"",
		"%25u002d", "-", "%u002d", "-",
		"%25u002e", ".", "%u002e", ".",
		"%25u002f", "/", "%u002f", "/",
		"%25u005c", "\\", "%u005c", "\\",
		"%25u0020", " ", "%u0020", " ",
	)
	webAttackCMDiNeedles = [...]string{
		";whoami", "; whoami", "|whoami", "| whoami", "&&whoami", "&& whoami", "$(whoami)", "`whoami`",
		"$(id)", "`id`",
		";cat /etc/", "|cat /etc/", "$(cat /etc/", "`cat /etc/",
		";uname -a", "; uname -a", "| uname -a", "$(uname",
		"/bin/sh", "/bin/bash", "cmd.exe /c", "powershell -enc", "powershell -nop",
		"; sleep ", "| sleep ", "$(sleep ", "&& sleep ",
		"; curl http", "| curl http", "$(curl ", "; wget http", "$(wget ",
	}
	webAttackXSSNeedles = [...]string{
		"<script", "%3cscript", "</script>",
		"javascript:alert", "javascript:confirm", "javascript:prompt",
		"onerror=", "onload=", "onfocus=", "onmouseover=",
		"<svg/onload", "<svg onload", "<img src=x",
		"document.cookie", "alert(1)", "prompt(1)", "confirm(1)",
	}
	webAttackSSTINeedles = [...]string{
		"{{7*7}}", "{{7*'7'}}", "${7*7}", "<%= 7*7 %>", "<%=7*7%>", "#{7*7}", "*{7*7}",
		"{{config.items", "{{self.__init__", "{{''.__class__", `{{"".__class__`,
		"lipsum.__globals__", "cycler.__init__", "__mro__", "__subclasses__",
		"freemarker.template.utility.execute", "java.lang.runtime",
	}
)

func containsAnyString(s string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

func isBase64URLChar(b byte) bool {
	return (b >= 'A' && b <= 'Z') ||
		(b >= 'a' && b <= 'z') ||
		(b >= '0' && b <= '9') ||
		b == '-' || b == '_'
}

// hasUnsecuredAlgNoneJWT reports whether s contains a compact JWS/JWT candidate
// ("<b64url-header>.<b64url-payload>.<sig>") whose base64url-decoded protected JSON header
// declares "alg": "none" (case-insensitive, supporting arbitrary key order and JSON whitespace).
// Decoding the protected header prevents signed JWT payloads from causing false positives.
func hasUnsecuredAlgNoneJWT(s string) bool {
	if len(s) < 12 || !strings.ContainsRune(s, '.') {
		return false
	}
	candidates := 0
	n := len(s)
	for i := 0; i < n && candidates < maxWebAttackJWTCandidates; {
		for i < n && !isBase64URLChar(s[i]) {
			i++
		}
		if i >= n {
			break
		}
		start := i
		dots := 0
		firstDot := -1
		secondDot := -1
		for i < n && (isBase64URLChar(s[i]) || s[i] == '.') {
			if s[i] == '.' {
				dots++
				switch dots {
				case 1:
					firstDot = i
				case 2:
					secondDot = i
				}
			}
			i++
		}
		if dots != 2 || firstDot <= start || secondDot <= firstDot+1 {
			continue
		}
		hdrEnc := s[start:firstDot]
		if len(hdrEnc) < 12 || len(hdrEnc) > maxWebAttackJWTHeaderBytes {
			continue
		}
		candidates++
		decoded, err := base64.RawURLEncoding.DecodeString(hdrEnc)
		if err != nil {
			continue
		}
		trimmed := bytes.TrimSpace(decoded)
		if len(trimmed) < 10 || trimmed[0] != '{' {
			continue
		}
		var hdr struct {
			Alg string `json:"alg"`
		}
		if json.Unmarshal(trimmed, &hdr) == nil && strings.EqualFold(hdr.Alg, "none") {
			return true
		}
	}
	return false
}

func normalizeIISUnicodeEscapes(low string) string {
	if !strings.Contains(low, "%u00") && !strings.Contains(low, "%25u00") {
		return low
	}
	return iisUnicodeReplacer.Replace(low)
}

func classifyLoweredWebAttackTextDirect(low string) uint8 {
	if low == "" {
		return 0
	}
	var mask uint8
	if containsAnyString(low, webAttackLFINeedles[:]) {
		mask |= webAttackClassLFI
	}
	if containsAnyString(low, webAttackSQLiNeedles[:]) {
		mask |= webAttackClassSQLi
	}
	if containsAnyString(low, webAttackCMDiNeedles[:]) {
		mask |= webAttackClassCMDi
	}
	if containsAnyString(low, webAttackXSSNeedles[:]) {
		mask |= webAttackClassXSS
	}
	if containsAnyString(low, webAttackSSTINeedles[:]) {
		mask |= webAttackClassSSTI
	}
	return mask
}

func classifyLoweredWebAttackText(low string) uint8 {
	mask := classifyLoweredWebAttackTextDirect(low)
	if norm := normalizeIISUnicodeEscapes(low); norm != low {
		mask |= classifyLoweredWebAttackTextDirect(norm)
	}
	return mask
}

// isEnforcedSSRFURLValue evaluates a single candidate URL string using Chicane's URL-aware
// SSRF classifier plus strict parsed-host loopback and non-HTTP scheme checks (gopher/dict),
// explicitly honoring observe-only verdicts (e.g. kubelet/tunnels) and rejecting lookalike
// subdomains such as http://127.0.0.1.example.com/.
func isEnforcedSSRFURLValue(candidate string) bool {
	trimmed := strings.TrimSpace(candidate)
	if trimmed == "" || len(trimmed) > maxSSRFValueLen {
		return false
	}
	if info := inspectSSRFURL(trimmed); info.suspicious {
		return !info.observeOnly
	}
	low := strings.ToLower(trimmed)
	if strings.HasPrefix(low, "http%3a%2f%2f") || strings.HasPrefix(low, "https%3a%2f%2f") ||
		strings.HasPrefix(low, "gopher%3a%2f%2f") || strings.HasPrefix(low, "dict%3a%2f%2f") {
		if unescaped, err := url.QueryUnescape(trimmed); err == nil {
			trimmed = strings.TrimSpace(unescaped)
		}
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return false
	}
	u, err := url.Parse(trimmed)
	if err != nil || u == nil || u.Host == "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "gopher" || scheme == "dict" {
		return true
	}
	if scheme != "http" && scheme != "https" {
		return false
	}
	host, _ := normalizeRawHostLabel(u.Hostname())
	if host == "" {
		return false
	}
	if addr, _, ok := normalizeIPHost(host); ok {
		return addr.IsLoopback() || addr.IsUnspecified()
	}
	return false
}

// hasEnforcedQuerySSRF checks bounded query parameter values in rawQuery for URL-parsed
// high-confidence SSRF targets without matching substring lookalike hosts.
func hasEnforcedQuerySSRF(rawQuery string) bool {
	if rawQuery == "" {
		return false
	}
	checked := 0
	for part := range strings.SplitSeq(rawQuery, "&") {
		if checked >= 32 {
			break
		}
		_, val, hasEq := strings.Cut(part, "=")
		if !hasEq || val == "" {
			continue
		}
		checked++
		if isEnforcedSSRFURLValue(val) {
			return true
		}
		if strings.ContainsAny(val, "%+") {
			if isEnforcedSSRFURLValue(tolerantQueryUnescape(val)) {
				return true
			}
		}
	}
	return false
}

// hasOutputDelimiterTokenString reports whether s contains a case-sensitive
// command-output extraction delimiter of the form "zz<2..8 alnum>(RCE|MARK)" at
// ASCII alphanumeric boundaries (used by automated exploit runners to slice command
// output out of HTTP/SOAP responses).
func hasOutputDelimiterTokenString(s string) bool {
	if len(s) < 7 {
		return false
	}
	off := 0
	for off+7 <= len(s) {
		idx := strings.Index(s[off:], "zz")
		if idx < 0 {
			return false
		}
		pos := off + idx
		off = pos + 2
		if pos > 0 && isASCIIAlnum(s[pos-1]) {
			continue
		}
		// Match 2..8 ASCII alphanumeric middle characters followed by "RCE" or "MARK".
		midStart := pos + 2
		for midLen := 2; midLen <= 8; midLen++ {
			if midStart+midLen > len(s) || !isASCIIAlnum(s[midStart+midLen-1]) {
				break
			}
			// Verify all preceding middle chars were ASCII alnum (checked inductively; verify index 0 on first iter).
			if midLen == 2 && !isASCIIAlnum(s[midStart]) {
				break
			}
			rem := s[midStart+midLen:]
			var suffixLen int
			if strings.HasPrefix(rem, "RCE") {
				suffixLen = 3
			} else if strings.HasPrefix(rem, "MARK") {
				suffixLen = 4
			} else {
				continue
			}
			end := midStart + midLen + suffixLen
			if end == len(s) || !isASCIIAlnum(s[end]) {
				return true
			}
		}
	}
	return false
}

// classifyWebAttackClasses classifies bounded HTTP request target and Authorization header
// inputs into the 7-bit web attack class bitmask.
func classifyWebAttackClasses(rawPath, authHeader string) uint8 {
	var mask uint8
	if len(authHeader) > 0 && len(authHeader) <= maxWebAttackAuthHeaderBytes && hasUnsecuredAlgNoneJWT(authHeader) {
		mask |= webAttackClassUnsignedJWT
	}
	if rawPath == "" {
		return mask
	}
	bounded := rawPath
	if len(bounded) > maxWebAttackScanBytes {
		bounded = bounded[:maxWebAttackScanBytes]
	}
	if hasUnsecuredAlgNoneJWT(bounded) {
		mask |= webAttackClassUnsignedJWT
	}
	if hasOSProbeTokenString(bounded) || hasOutputDelimiterTokenString(bounded) {
		mask |= webAttackClassCMDi
	}
	mask |= classifyLoweredWebAttackText(strings.ToLower(bounded))

	if _, rawQ, hasQ := strings.Cut(bounded, "?"); hasQ {
		if hasEnforcedQuerySSRF(rawQ) {
			mask |= webAttackClassSSRF
		}
		if strings.ContainsAny(rawQ, "%+") {
			decQ := tolerantQueryUnescape(rawQ)
			if hasUnsecuredAlgNoneJWT(decQ) {
				mask |= webAttackClassUnsignedJWT
			}
			if hasOSProbeTokenString(decQ) || hasOutputDelimiterTokenString(decQ) {
				mask |= webAttackClassCMDi
			}
			mask |= classifyLoweredWebAttackText(strings.ToLower(decQ))
		}
	}
	return mask
}

// classifyWebAttackBodyMap classifies bounded string field values inside a parsed JSON or
// form-urlencoded request body map, excluding opaque multipart file uploads. SSRF is supplied
// exclusively by inspectBodyMapForSSRF so observe-only SSRF verdicts are preserved per URL.
func classifyWebAttackBodyMap(bodyMap map[string]any) uint8 {
	if len(bodyMap) == 0 {
		return 0
	}
	type walkFrame struct {
		key   string
		val   any
		depth int
	}
	keys := make([]string, 0, len(bodyMap))
	for k := range bodyMap {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	queue := make([]walkFrame, 0, len(keys))
	for _, k := range keys {
		queue = append(queue, walkFrame{key: k, val: bodyMap[k], depth: 0})
	}
	var mask uint8
	for head := 0; head < len(queue) && head < maxWebAttackBodyValues; head++ {
		frame := queue[head]
		switch typed := frame.val.(type) {
		case string:
			if typed == "" {
				continue
			}
			val := typed
			if len(val) > maxWebAttackScanBytes {
				val = val[:maxWebAttackScanBytes]
			}
			if hasUnsecuredAlgNoneJWT(val) {
				mask |= webAttackClassUnsignedJWT
			}
			if hasOSProbeShellInvocation(val) || hasOutputDelimiterTokenString(val) {
				mask |= webAttackClassCMDi
			}
			mask |= classifyLoweredWebAttackText(strings.ToLower(val))
		case []string:
			if frame.depth < maxWebAttackBodyDepth {
				for _, item := range typed {
					if len(queue) >= maxWebAttackBodyValues {
						break
					}
					queue = append(queue, walkFrame{key: frame.key, val: item, depth: frame.depth + 1})
				}
			}
		case []any:
			if frame.depth < maxWebAttackBodyDepth {
				for _, item := range typed {
					if len(queue) >= maxWebAttackBodyValues {
						break
					}
					queue = append(queue, walkFrame{key: frame.key, val: item, depth: frame.depth + 1})
				}
			}
		case map[string]any:
			if frame.depth < maxWebAttackBodyDepth {
				subKeys := make([]string, 0, len(typed))
				for k := range typed {
					subKeys = append(subKeys, k)
				}
				slices.Sort(subKeys)
				for _, k := range subKeys {
					if len(queue) >= maxWebAttackBodyValues {
						break
					}
					queue = append(queue, walkFrame{key: k, val: typed[k], depth: frame.depth + 1})
				}
			}
		}
	}
	return mask
}

func webAttackClassNames(mask uint8) []string {
	if mask == 0 {
		return nil
	}
	names := make([]string, 0, numWebAttackClasses)
	if mask&webAttackClassLFI != 0 {
		names = append(names, "lfi")
	}
	if mask&webAttackClassSQLi != 0 {
		names = append(names, "sqli")
	}
	if mask&webAttackClassSSRF != 0 {
		names = append(names, "ssrf")
	}
	if mask&webAttackClassCMDi != 0 {
		names = append(names, "cmdi")
	}
	if mask&webAttackClassXSS != 0 {
		names = append(names, "xss")
	}
	if mask&webAttackClassSSTI != 0 {
		names = append(names, "ssti")
	}
	if mask&webAttackClassUnsignedJWT != 0 {
		names = append(names, "unsigned_jwt")
	}
	return names
}

type webAttackClassEntry struct {
	lastSeen [numWebAttackClasses]int64
}

type webAttackClassStore struct {
	mu         sync.RWMutex
	hasEntries atomic.Bool
	entries    *simplelru.LRU[string, webAttackClassEntry]
	ttl        time.Duration
}

func newWebAttackClassStore(capSize int, ttl time.Duration) *webAttackClassStore {
	entries, err := simplelru.NewLRU[string, webAttackClassEntry](capSize, nil)
	if err != nil {
		panic("newWebAttackClassStore: " + err.Error())
	}
	return &webAttackClassStore{entries: entries, ttl: ttl}
}

func (w *webAttackClassStore) Record(key string, classMask uint8, nowNano int64) (activeCount int, activeMask uint8) {
	if w == nil || key == "" || classMask == 0 {
		return 0, 0
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	ent, _ := w.entries.Get(key)
	evalNow := nowNano
	for i := range numWebAttackClasses {
		if classMask&(uint8(1)<<i) != 0 && nowNano > ent.lastSeen[i] {
			ent.lastSeen[i] = nowNano
		}
		if ent.lastSeen[i] > evalNow {
			evalNow = ent.lastSeen[i]
		}
	}
	cutoff := evalNow - w.ttl.Nanoseconds()
	for i := range numWebAttackClasses {
		if ent.lastSeen[i] > 0 && ent.lastSeen[i] >= cutoff {
			activeMask |= uint8(1) << i
		} else {
			ent.lastSeen[i] = 0
		}
	}
	w.entries.Add(key, ent)
	w.hasEntries.Store(true)
	return bits.OnesCount8(activeMask), activeMask
}

func (w *webAttackClassStore) ActiveCount(key string, nowNano int64) int {
	if w == nil || key == "" || !w.hasEntries.Load() {
		return 0
	}
	w.mu.RLock()
	ent, ok := w.entries.Peek(key)
	w.mu.RUnlock()
	if !ok {
		return 0
	}
	evalNow := nowNano
	for i := range numWebAttackClasses {
		if ent.lastSeen[i] > evalNow {
			evalNow = ent.lastSeen[i]
		}
	}
	cutoff := evalNow - w.ttl.Nanoseconds()
	var activeMask uint8
	for i := range numWebAttackClasses {
		if ent.lastSeen[i] > 0 && ent.lastSeen[i] >= cutoff {
			activeMask |= uint8(1) << i
		}
	}
	return bits.OnesCount8(activeMask)
}

// webAttackCallerKey scopes velocity tracking by (cookie-bound session, host) so distinct
// cookie-bound users behind a shared NAT never pollute each other, falling back to (IP, host)
// for cookieless callers and (session, host) when no client IP is available.
func (s *Server) webAttackCallerKey(rc *RequestContext) string {
	if s == nil || rc == nil {
		return ""
	}
	hostKey := normalizeHost(cmp.Or(rc.Headers[":authority"], rc.Headers["host"]))
	if rc.SessionCookieBound && rc.SessionHash != "" {
		return "sess:" + rc.SessionHash + "|" + hostKey
	}
	if clientIP := s.clientIPForContext(rc); clientIP != "" {
		if ipHash := s.HashIPForDecision(clientIP); ipHash != "" {
			return "ip:" + ipHash + "|" + hostKey
		}
	}
	if rc.SessionHash != "" {
		return "sess:" + rc.SessionHash + "|" + hostKey
	}
	return ""
}

func (s *Server) webAttackVelocityEligible(rc *RequestContext) bool {
	if s == nil || rc == nil || s.webAttackClasses == nil {
		return false
	}
	return !rc.IsStatic && !rc.KYAVerified && !rc.ScannerAllowlisted && !rc.MonitorBypassed && !rc.BypassFurther &&
		!s.isAuthorizedScanner(rc) && !s.isMonitorBypassEligible(rc) &&
		!isCrossOriginRequest(rc) && !isSameOriginSubresourceEmbed(rc)
}

func (s *Server) applyWebAttackClasses(rc *RequestContext, classMask uint8) {
	attackKey := s.webAttackCallerKey(rc)
	if attackKey == "" {
		return
	}
	nowNano := rc.RequestArrivedAt.UnixNano()
	if rc.RequestArrivedAt.IsZero() {
		nowNano = time.Now().UnixNano()
	}
	var (
		cnt        int
		activeMask uint8
	)
	if classMask != 0 {
		cnt, activeMask = s.webAttackClasses.Record(attackKey, classMask, nowNano)
	} else if rc.SessionCookieBound {
		// Only carry prior velocity counts onto clean follow-up requests when bound to a
		// session cookie; cookieless IP-only history requires corroborating evidence on the
		// current request so clean callers behind a shared NAT are never affected.
		cnt = s.webAttackClasses.ActiveCount(attackKey, nowNano)
	} else {
		return
	}
	prevFlagged := rc.MultiClassWebAttackFlagged
	rc.WebAttackClassCount = cnt
	rc.MultiClassWebAttackFlagged = cnt >= multiClassWebAttackThreshold
	if !rc.MultiClassWebAttackFlagged {
		if prevFlagged {
			if rc.MediumSignalCount > 0 {
				rc.MediumSignalCount--
			}
			rc.SeveralSignsFlagged = rc.MediumSignalCount >= severalSignsThreshold
		}
		return
	}
	// Apply multi_class_web_attack strictly per-host onto RequestContext's medium-signal
	// aggregate so a caller flagged on one virtual host cannot elevate several_signs on another.
	prevSeveral := rc.SeveralSignsFlagged
	if !prevFlagged {
		rc.MediumSignalCount++
	}
	if rc.MediumSignalCount >= severalSignsThreshold {
		rc.SeveralSignsFlagged = true
	}
	if classMask == 0 || rc.Telemetry == nil {
		return
	}
	nowSec := float64(nowNano) / 1e9
	var (
		first          bool
		activeMedNames []string
	)
	if rc.SessionHash == "" {
		first, _, _ = rc.Telemetry.recordMediumSignal(mediumSignalMultiClassWebAttack, nowSec)
		if !prevSeveral && rc.SeveralSignsFlagged {
			activeMedNames = rc.Telemetry.activeMediumSignalNames()
		}
	} else {
		sh := rc.Shard
		if sh == nil {
			sh = s.shardFor(rc.SessionHash)
		}
		if sh != nil {
			sh.mu.Lock()
			first, _, _ = rc.Telemetry.recordMediumSignal(mediumSignalMultiClassWebAttack, nowSec)
			if !prevSeveral && rc.SeveralSignsFlagged {
				activeMedNames = rc.Telemetry.activeMediumSignalNames()
			}
			sh.mu.Unlock()
		}
	}
	if first {
		s.incBehavioralSignal(mediumSignalMultiClassWebAttack.String())
		s.logTelemetry(
			rc,
			"multi_class_web_attack_detected",
			slog.Int("defense.web_attack_class_count", cnt),
			slog.String("defense.web_attack_classes", strings.Join(webAttackClassNames(activeMask), ",")),
		)
	}
	if !prevSeveral && rc.SeveralSignsFlagged && first {
		s.incSeveralSignsAlert()
		s.logTelemetry(
			rc,
			"several_signs_detected",
			slog.String("defense.medium_signals", strings.Join(activeMedNames, ",")),
		)
	}
}

// WebAttackVelocityStage tracks rapid pivoting across distinct web vulnerability classes within
// a rolling 60-second window. Running as a post-KYA, post-scanner-allowlist, pre-CEL stage
// ensures KYA-verified or allowlisted callers never pollute velocity counters while exposing
// host-scoped multi_class_web_attack and web_attack_class_count variables to CEL rules.
type WebAttackVelocityStage struct{ srv *Server }

func (s *WebAttackVelocityStage) Name() string { return "web_attack_velocity" }

// Synthetic/reserved-domain form-mailer abuse tracker.
// Detects repeated write submissions carrying RFC 2606/6761 non-routable domains (.invalid,
// .test, .example, example.{com,net,org}), disposable mailbox providers, or synthetic probe
// local-parts (e.g. zzq<alnum>@...) used to turn public registration/contact forms into an
// automated outbound mail relay or account-lockout oracle.
const (
	syntheticFormEmailThreshold   = 3
	syntheticFormEmailWindow      = 10 * time.Minute
	syntheticFormEmailMaxSlots    = 16
	maxSyntheticFormEmailTrackCap = 4096
)

var disposableEmailDomains = [...]string{
	"guerrillamailblock.com",
	"guerrillamail.com",
	"mailinator.com",
	"yopmail.com",
	"tempmail.com",
	"10minutemail.com",
	"sharklasers.com",
	"grr.la",
	"dispostable.com",
	"trashmail.com",
}

func isReservedOrDisposableEmailDomain(domain string) bool {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if d == "" || !strings.ContainsRune(d, '.') {
		return false
	}
	if strings.HasSuffix(d, ".invalid") || strings.HasSuffix(d, ".test") || strings.HasSuffix(d, ".example") {
		return true
	}
	for _, reserved := range [...]string{"example.com", "example.net", "example.org"} {
		if d == reserved || strings.HasSuffix(d, "."+reserved) {
			return true
		}
	}
	for _, disp := range disposableEmailDomains {
		if d == disp || strings.HasSuffix(d, "."+disp) {
			return true
		}
	}
	return false
}

func isSyntheticProbeEmailLocalPart(local string) bool {
	low := strings.ToLower(strings.TrimSpace(local))
	if !strings.HasPrefix(low, "zzq") || len(low) < 5 || len(low) > 15 {
		return false
	}
	tail := low[3:]
	hasDigit := false
	for i := range len(tail) {
		c := tail[i]
		if !isASCIIAlnum(c) {
			return false
		}
		if c >= '0' && c <= '9' {
			hasDigit = true
		}
	}
	return hasDigit
}

func isValidBareEmailLocalPart(local string) bool {
	if len(local) == 0 || len(local) > 64 || local[0] == '.' || local[len(local)-1] == '.' {
		return false
	}
	prevDot := false
	for i := range len(local) {
		c := local[i]
		if c == '.' {
			if prevDot {
				return false
			}
			prevDot = true
			continue
		}
		prevDot = false
		if isASCIIAlnum(c) {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '/', '=', '?', '^', '_', '`', '{', '|', '}', '~':
		default:
			return false
		}
	}
	return true
}

func isValidBareEmailDomain(domain string) bool {
	d := strings.TrimSuffix(domain, ".")
	if len(d) < 3 || len(d) > 253 || !strings.ContainsRune(d, '.') {
		return false
	}
	labels := 0
	var lastLabel string
	for label := range strings.SplitSeq(d, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if !isASCIIAlnum(c) && c != '-' {
				return false
			}
		}
		labels++
		lastLabel = label
	}
	if labels < 2 || len(lastLabel) < 2 {
		return false
	}
	for i := range len(lastLabel) {
		c := lastLabel[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return false
		}
	}
	return true
}

// isSyntheticFormEmailValue reports whether s is a single bare email address using an RFC
// reserved non-routable domain, a known disposable mailbox provider, or a synthetic automated
// probe local-part. URI schemes (e.g. mailto:), display names, and prose strings are rejected.
func isSyntheticFormEmailValue(s string) bool {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) < 5 || len(trimmed) > 254 || strings.ContainsAny(trimmed, " \t\r\n<>\":") {
		return false
	}
	local, domain, ok := strings.Cut(trimmed, "@")
	if !ok || strings.ContainsRune(domain, '@') {
		return false
	}
	if !isValidBareEmailLocalPart(local) || !isValidBareEmailDomain(domain) {
		return false
	}
	return isReservedOrDisposableEmailDomain(domain) || isSyntheticProbeEmailLocalPart(local)
}

const (
	maxMultipartEmailParts     = 32
	maxMultipartEmailPartBytes = 320
)

// rawMultipartHasSyntheticFormEmail inspects bounded non-file text fields of a
// multipart/form-data request body for synthetic/reserved/disposable email addresses without
// reading uploaded file contents.
func rawMultipartHasSyntheticFormEmail(contentType string, rawBody []byte) bool {
	if len(rawBody) == 0 || !isMultipartContentType(contentType) {
		return false
	}
	_, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	boundary := strings.TrimSpace(params["boundary"])
	if boundary == "" {
		return false
	}
	window := rawBody
	if len(window) > maxInspectBodyBytes {
		window = window[:maxInspectBodyBytes]
	}
	mr := multipart.NewReader(bytes.NewReader(window), boundary)
	for range maxMultipartEmailParts {
		part, pErr := mr.NextPart()
		if pErr != nil {
			break
		}
		if part.FormName() == "" || part.FileName() != "" {
			_ = part.Close()
			continue
		}
		val, rErr := io.ReadAll(io.LimitReader(part, maxMultipartEmailPartBytes+1))
		_ = part.Close()
		if rErr != nil {
			continue
		}
		if len(val) <= maxMultipartEmailPartBytes && isSyntheticFormEmailValue(string(val)) {
			return true
		}
	}
	return false
}

func bodyMapHasSyntheticFormEmail(bodyMap map[string]any) bool {
	if len(bodyMap) == 0 {
		return false
	}
	type walkFrame struct {
		val   any
		depth int
	}
	keys := make([]string, 0, len(bodyMap))
	for k := range bodyMap {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	queue := make([]walkFrame, 0, len(keys))
	for _, k := range keys {
		queue = append(queue, walkFrame{val: bodyMap[k], depth: 0})
	}
	for head := 0; head < len(queue) && head < maxWebAttackBodyValues; head++ {
		frame := queue[head]
		switch typed := frame.val.(type) {
		case string:
			if isSyntheticFormEmailValue(typed) {
				return true
			}
		case []string:
			if frame.depth < maxWebAttackBodyDepth {
				for _, item := range typed {
					if len(queue) >= maxWebAttackBodyValues {
						break
					}
					queue = append(queue, walkFrame{val: item, depth: frame.depth + 1})
				}
			}
		case []any:
			if frame.depth < maxWebAttackBodyDepth {
				for _, item := range typed {
					if len(queue) >= maxWebAttackBodyValues {
						break
					}
					queue = append(queue, walkFrame{val: item, depth: frame.depth + 1})
				}
			}
		case map[string]any:
			if frame.depth < maxWebAttackBodyDepth {
				subKeys := make([]string, 0, len(typed))
				for k := range typed {
					subKeys = append(subKeys, k)
				}
				slices.Sort(subKeys)
				for _, k := range subKeys {
					if len(queue) >= maxWebAttackBodyValues {
						break
					}
					queue = append(queue, walkFrame{val: typed[k], depth: frame.depth + 1})
				}
			}
		}
	}
	return false
}

type syntheticFormEmailEntry struct {
	times []int64
}

type syntheticFormEmailStore struct {
	mu         sync.RWMutex
	hasEntries atomic.Bool
	entries    *simplelru.LRU[string, syntheticFormEmailEntry]
	ttl        time.Duration
}

func newSyntheticFormEmailStore(capSize int, ttl time.Duration) *syntheticFormEmailStore {
	entries, err := simplelru.NewLRU[string, syntheticFormEmailEntry](capSize, nil)
	if err != nil {
		panic("newSyntheticFormEmailStore: " + err.Error())
	}
	return &syntheticFormEmailStore{entries: entries, ttl: ttl}
}

func (st *syntheticFormEmailStore) Record(key string, nowNano int64) int {
	if st == nil || key == "" {
		return 0
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	ent, _ := st.entries.Get(key)
	evalNow := nowNano
	for _, ts := range ent.times {
		if ts > evalNow {
			evalNow = ts
		}
	}
	cutoff := evalNow - st.ttl.Nanoseconds()
	kept := make([]int64, 0, min(len(ent.times)+1, syntheticFormEmailMaxSlots+1))
	for _, ts := range ent.times {
		if ts >= cutoff {
			kept = append(kept, ts)
		}
	}
	if nowNano >= cutoff {
		kept = append(kept, nowNano)
		slices.Sort(kept)
		if len(kept) > syntheticFormEmailMaxSlots {
			kept = kept[len(kept)-syntheticFormEmailMaxSlots:]
		}
	}
	st.entries.Add(key, syntheticFormEmailEntry{times: kept})
	st.hasEntries.Store(true)
	return len(kept)
}

func (st *syntheticFormEmailStore) ActiveCount(key string, nowNano int64) int {
	if st == nil || key == "" || !st.hasEntries.Load() {
		return 0
	}
	st.mu.RLock()
	ent, ok := st.entries.Peek(key)
	st.mu.RUnlock()
	if !ok || len(ent.times) == 0 {
		return 0
	}
	evalNow := nowNano
	for _, ts := range ent.times {
		if ts > evalNow {
			evalNow = ts
		}
	}
	cutoff := evalNow - st.ttl.Nanoseconds()
	cnt := 0
	for _, ts := range ent.times {
		if ts >= cutoff {
			cnt++
		}
	}
	return cnt
}

func (s *Server) applySyntheticFormEmail(rc *RequestContext, matched bool) {
	if s == nil || rc == nil || s.syntheticFormEmails == nil {
		return
	}
	callerKey := s.webAttackCallerKey(rc)
	if callerKey == "" {
		return
	}
	nowNano := rc.RequestArrivedAt.UnixNano()
	if rc.RequestArrivedAt.IsZero() {
		nowNano = time.Now().UnixNano()
	}
	var cnt int
	if matched {
		cnt = s.syntheticFormEmails.Record(callerKey, nowNano)
	} else if rc.SessionCookieBound {
		cnt = s.syntheticFormEmails.ActiveCount(callerKey, nowNano)
	} else {
		return
	}
	prevFlagged := rc.SyntheticFormEmailFlagged
	rc.SyntheticFormEmailCount = cnt
	rc.SyntheticFormEmailFlagged = cnt >= syntheticFormEmailThreshold
	if !rc.SyntheticFormEmailFlagged {
		if prevFlagged {
			if rc.MediumSignalCount > 0 {
				rc.MediumSignalCount--
			}
			rc.SeveralSignsFlagged = rc.MediumSignalCount >= severalSignsThreshold
		}
		return
	}
	prevSeveral := rc.SeveralSignsFlagged
	if !prevFlagged {
		rc.MediumSignalCount++
	}
	if rc.MediumSignalCount >= severalSignsThreshold {
		rc.SeveralSignsFlagged = true
	}
	if !matched || rc.Telemetry == nil {
		return
	}
	nowSec := float64(nowNano) / 1e9
	var (
		first          bool
		emitSeveral    bool
		activeMedNames []string
	)
	if rc.SessionHash == "" {
		first, _, _ = rc.Telemetry.recordMediumSignal(mediumSignalSyntheticFormEmail, nowSec)
		if !prevSeveral && rc.SeveralSignsFlagged && !rc.Telemetry.severalSignsAlerted {
			rc.Telemetry.severalSignsAlerted = true
			emitSeveral = true
			activeMedNames = rc.Telemetry.activeMediumSignalNames()
		}
	} else {
		sh := rc.Shard
		if sh == nil {
			sh = s.shardFor(rc.SessionHash)
		}
		if sh != nil {
			sh.mu.Lock()
			first, _, _ = rc.Telemetry.recordMediumSignal(mediumSignalSyntheticFormEmail, nowSec)
			if !prevSeveral && rc.SeveralSignsFlagged && !rc.Telemetry.severalSignsAlerted {
				rc.Telemetry.severalSignsAlerted = true
				emitSeveral = true
				activeMedNames = rc.Telemetry.activeMediumSignalNames()
			}
			sh.mu.Unlock()
		}
	}
	if first {
		s.incBehavioralSignal(mediumSignalSyntheticFormEmail.String())
		s.logTelemetry(
			rc,
			"synthetic_form_email_abuse_detected",
			slog.Int("defense.synthetic_form_email_count", cnt),
		)
	}
	if emitSeveral {
		s.incSeveralSignsAlert()
		s.logTelemetry(
			rc,
			"several_signs_detected",
			slog.String("defense.medium_signals", strings.Join(activeMedNames, ",")),
		)
	}
}

func (s *WebAttackVelocityStage) OnRequestHeaders(rc *RequestContext) Decision {
	if s == nil || s.srv == nil || rc == nil {
		return Decision{Kind: DecisionContinue}
	}
	if rc.KYABodySHA256 != "" {
		rc.webAttackHeaderDeferred = true
		return Decision{Kind: DecisionContinue}
	}
	if !s.srv.webAttackVelocityEligible(rc) {
		return Decision{Kind: DecisionContinue}
	}
	headerMask := classifyWebAttackClasses(rc.RawPath, rc.Headers["authorization"])
	s.srv.applyWebAttackClasses(rc, headerMask)
	s.srv.applySyntheticFormEmail(rc, false)
	return Decision{Kind: DecisionContinue}
}

func (s *WebAttackVelocityStage) OnRequestBody(rc *RequestContext) Decision {
	s.evaluateBody(rc)
	return Decision{Kind: DecisionContinue}
}

func (s *WebAttackVelocityStage) recordTrackedBody(rc *RequestContext) {
	s.evaluateBody(rc)
}

func (s *WebAttackVelocityStage) evaluateBody(rc *RequestContext) {
	if s == nil || s.srv == nil || rc == nil || rc.BodyOversized || !s.srv.webAttackVelocityEligible(rc) {
		return
	}
	var bodyMask uint8
	deferred := rc.webAttackHeaderDeferred
	if deferred {
		rc.webAttackHeaderDeferred = false
		bodyMask |= classifyWebAttackClasses(rc.RawPath, rc.Headers["authorization"])
	}
	prevMulti := rc.MultiClassWebAttackFlagged
	prevSynth := rc.SyntheticFormEmailFlagged
	prevSynthCount := rc.SyntheticFormEmailCount
	isWriteMethod := rc.Method == http.MethodPost || rc.Method == http.MethodPut || rc.Method == http.MethodPatch
	isReadOnlyGraphQL := rc.isReadOnlyGraphQL()
	others := rc.detectorReadings
	for _, rd := range others {
		bodyMask |= classifyWebAttackBodyMap(rd.fields)
	}
	otherEmail := func() bool {
		return slices.ContainsFunc(others, func(rd bodyReading) bool { return bodyMapHasSyntheticFormEmail(rd.fields) })
	}
	if rc.BodyParsed && len(rc.BodyMap) > 0 || len(others) > 0 {
		var strict map[string]any
		if rc.BodyParsed {
			strict = rc.BodyMap
			bodyMask |= classifyWebAttackBodyMap(strict)
		}
		if !rc.syntheticFormEmailChecked && isWriteMethod && !isReadOnlyGraphQL {
			rc.syntheticFormEmailChecked = true
			if bodyMapHasSyntheticFormEmail(strict) || otherEmail() ||
				len(strict) == 0 && rawMultipartHasSyntheticFormEmail(rc.Headers["content-type"], rc.RawBody) {
				s.srv.applySyntheticFormEmail(rc, true)
			} else if deferred {
				s.srv.applySyntheticFormEmail(rc, false)
			}
		} else if deferred {
			s.srv.applySyntheticFormEmail(rc, false)
		}
	} else if !rc.syntheticFormEmailChecked && isWriteMethod && isMultipartContentType(rc.Headers["content-type"]) && len(rc.RawBody) > 0 {
		rc.syntheticFormEmailChecked = true
		if rawMultipartHasSyntheticFormEmail(rc.Headers["content-type"], rc.RawBody) {
			s.srv.applySyntheticFormEmail(rc, true)
		} else if deferred {
			s.srv.applySyntheticFormEmail(rc, false)
		}
	} else if deferred {
		s.srv.applySyntheticFormEmail(rc, false)
	}
	rc.syntheticFormEmailChanged = rc.SyntheticFormEmailFlagged != prevSynth || rc.SyntheticFormEmailCount != prevSynthCount
	if rc.SSRFSuspicious && !rc.SSRFObserveOnly {
		bodyMask |= webAttackClassSSRF
	}
	if rc.UploadSuspicious && !rc.UploadObserveOnly && rc.UploadReason == "webshell_os_probe" {
		bodyMask |= webAttackClassCMDi
	}
	if bodyMask != 0 || deferred {
		s.srv.applyWebAttackClasses(rc, bodyMask)
	}
	if s.srv.asyncStage != nil {
		if !prevMulti && rc.MultiClassWebAttackFlagged {
			s.srv.asyncStage.enqueueBodySignalFollowUp(rc, "web")
		}
		if !prevSynth && rc.SyntheticFormEmailFlagged {
			s.srv.asyncStage.enqueueBodySignalFollowUp(rc, "email")
		}
	}
}
