package processor

import (
	"cmp"
	"encoding/binary"
	"hash/fnv"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/golang-lru/v2/simplelru"
)

type mediumSignal uint8

const (
	mediumSignalTLSNameMismatch mediumSignal = iota
	mediumSignalHandmadeMozillaUA
	mediumSignalToolReadScripts
	mediumSignalSPAPathSweep
	mediumSignalRefusedPOSTBurst
	mediumSignalHeaderAnomaly
	mediumSignalRepeatedPOSTBurst
	mediumSignalScriptedSiteWalk
	mediumSignalResponseSizeSpike
	mediumSignalJA4Mutation
	mediumSignalWriteReadback
	mediumSignalSpecThenAPI
	mediumSignalMultiToolUABurst
	mediumSignalTLSManyUAs
	mediumSignalPageReaderPlusAttack
	mediumSignalLinkFollowedNoReferer
	mediumSignalCorrectedRetry
	mediumSignalCredentialNewIP
	mediumSignalMultiClassWebAttack
	mediumSignalSyntheticFormEmail
	numMediumSignals
)

const (
	severalSignsThreshold = 2
	severalSignsWindowSec = 3600.0

	spaSweepThreshold = 15
	spaSweepWindowSec = 60.0
	spaSweepMinBytes  = 512
	spaSweepMaxSlots  = 48

	refusedPostThreshold = 5
	refusedPostWindowSec = 5.0
	refusedPostMaxSlots  = 16

	repeatedPostThreshold = 15
	repeatedPostWindowSec = 10.0
	repeatedPostMaxSlots  = 24

	siteWalkThreshold = 10
	siteWalkWindowSec = 10.0
	siteWalkMaxSlots  = 24

	writeReadbackWindowSec    = 2.0
	writeReadbackThreshold    = 2
	writeReadbackMaxSlots     = 16
	correctedRetryWindowSec   = 120.0
	correctedRetryMaxSlots    = 16
	specThenAPIWindowSec      = 120.0
	apiDiscoveryWindowSec     = 300.0
	linkFollowMinSec          = 2.0
	linkFollowMaxSec          = 60.0
	linkFollowThreshold       = 3
	linkFollowMaxSlots        = 24
	maxSiteLinkGraphEntries   = 4096
	maxUAFamilyTrackerCap     = 4096
	maxPageReaderCap          = 4096
	maxCredentialIPTrackerCap = 4096
	credentialIPMaxTracked    = 16
	credentialBaselineMaxIPs  = 5
	credentialBaselineMinHits = 2
	credentialIPTTL           = 24 * time.Hour
	maxPhantomHitCounterCap   = 8192

	routeSizeBaselineCap      = 256
	routeSizeMinBaselineBytes = 256
	routeSizeMinBaselineCount = 3
	routeSizeSpikeMinBytes    = 64 * 1024
	routeSizeSpikeMultiplier  = 20
)

var (
	// defaultGoTLSJA4C lists observed JA4 third-component hashes (extensions + signature algorithms)
	// produced by Go's crypto/tls across Go 1.21-1.27 (e.g. ARTEX's go-mitmproxy recording proxy,
	// CyberStrikeAI, PentAGI, and Xalgorix).
	defaultGoTLSJA4C = [...]string{
		"e7c285222651", // Go 1.21-1.24
		"ab7e3b40a677", // Go 1.25-1.26
		"f50d94e863eb", // Go 1.27
	}

	// notGoClientUAPrefixes are User-Agent prefixes for clients not written in Go; seeing one over
	// a Go crypto/tls handshake indicates a Go interception proxy or forged client identity.
	notGoClientUAPrefixes = [...]string{
		"curl/",
		"Wget/",
		"python-requests/",
		"Python-urllib/",
		"python-httpx/",
		"Mozilla/",
		"Opera/",
		"node-fetch",
		"axios/",
		"okhttp/",
		"Java/",
		"libwww-perl/",
	}

	scriptedWalkUAPrefixes = [...]string{
		"curl/",
		"wget/",
		"python-urllib/",
		"python-requests/",
		"python-httpx/",
		"go-http-client/",
		"powershell/",
	}

	evTLSNameMismatch = []string{"tls_name_mismatch"}
	evSeveralSigns    = []string{"several_medium_signals"}
)

type spaSweepSlot struct {
	ts       float64
	size     int64
	pathHash uint64
}

type refusedPostSlot struct {
	ts       float64
	pathHash uint64
}

type repeatedPostSlot struct {
	ts         float64
	size       int64
	pathHash   uint64
	statusCode int
}

type siteWalkSlot struct {
	ts       float64
	pathHash uint64
}

type writeReadbackSlot struct {
	ts       float64
	pathHash uint64
}

type correctedRetrySlot struct {
	createdAt  float64
	firstErrAt float64
	routeHash  uint64
	inputHash  uint64
	method     string
	statusCode int
}

type linkPageSlot struct {
	ts       float64
	pathHash uint64
}

type routeSizeBaseline struct {
	minBytes int64
	samples  int
}

type routeSizeBaselineStore struct {
	mu      sync.Mutex
	entries *simplelru.LRU[uint64, routeSizeBaseline]
}

func newRouteSizeBaselineStore() *routeSizeBaselineStore {
	entries, err := simplelru.NewLRU[uint64, routeSizeBaseline](routeSizeBaselineCap, nil)
	if err != nil {
		panic("newRouteSizeBaselineStore: " + err.Error())
	}
	return &routeSizeBaselineStore{entries: entries}
}

// observe updates a route's clean response-size baseline and reports whether a zero-static
// non-browser response jumped >= 20x above an established baseline (>= 3 samples, >= 256 B)
// and reached >= 64 KiB (e.g. SQLi ' OR 1=1-- or mass IDOR table dumps on a 200 OK route).
func (st *routeSizeBaselineStore) observe(pathHash uint64, size int64, suspectClient bool) (spiked bool, baselineBytes int64) {
	if st == nil || st.entries == nil || pathHash == 0 || size <= 0 {
		return false, 0
	}
	st.mu.Lock()
	defer st.mu.Unlock()

	cur, ok := st.entries.Get(pathHash)
	if ok && cur.samples >= routeSizeMinBaselineCount && cur.minBytes >= routeSizeMinBaselineBytes {
		if suspectClient && size >= routeSizeSpikeMinBytes && size >= cur.minBytes*routeSizeSpikeMultiplier {
			return true, cur.minBytes
		}
	}
	// Compare suspect responses against an established clean baseline without letting suspect
	// clients or sub-256B responses train or lower the shared route baseline.
	if suspectClient || size < routeSizeMinBaselineBytes {
		return false, cur.minBytes
	}
	if !ok {
		cur = routeSizeBaseline{minBytes: size, samples: 1}
	} else {
		if size < cur.minBytes {
			cur.minBytes = size
		}
		if cur.samples < 1000 {
			cur.samples++
		}
	}
	st.entries.Add(pathHash, cur)
	return false, cur.minBytes
}

func isScriptedWalkUA(ua string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(ua))
	if trimmed == "" {
		return false
	}
	for _, pfx := range scriptedWalkUAPrefixes {
		if strings.HasPrefix(trimmed, pfx) {
			return true
		}
	}
	return containsProductToken(trimmed, "headlesschrome") ||
		containsProductToken(trimmed, "playwright") ||
		strings.Contains(trimmed, "powershell/")
}

// isAdvisoryOnly reports whether a medium signal is excluded from session-wide
// SessionTelemetry.SeveralSignsFlagged aggregation (link_followed_no_referer is strictly
// advisory; multi_class_web_attack and synthetic_form_email are host-scoped and added per-host
// on RequestContext).
func (m mediumSignal) isAdvisoryOnly() bool {
	return m == mediumSignalLinkFollowedNoReferer ||
		m == mediumSignalMultiClassWebAttack ||
		m == mediumSignalSyntheticFormEmail
}

func (m mediumSignal) String() string {
	switch m {
	case mediumSignalTLSNameMismatch:
		return "tls_name_mismatch"
	case mediumSignalHandmadeMozillaUA:
		return "handmade_mozilla_ua"
	case mediumSignalToolReadScripts:
		return "tool_read_scripts"
	case mediumSignalSPAPathSweep:
		return "spa_path_sweep"
	case mediumSignalRefusedPOSTBurst:
		return "refused_post_burst"
	case mediumSignalHeaderAnomaly:
		return "header_anomaly"
	case mediumSignalRepeatedPOSTBurst:
		return "repeated_post_burst"
	case mediumSignalScriptedSiteWalk:
		return "scripted_site_walk"
	case mediumSignalResponseSizeSpike:
		return "response_size_spike"
	case mediumSignalJA4Mutation:
		return "ja4_mutation"
	case mediumSignalWriteReadback:
		return "write_readback"
	case mediumSignalSpecThenAPI:
		return "spec_then_api"
	case mediumSignalMultiToolUABurst:
		return "multi_tool_ua_burst"
	case mediumSignalTLSManyUAs:
		return "tls_many_uas"
	case mediumSignalPageReaderPlusAttack:
		return "page_reader_plus_attack"
	case mediumSignalLinkFollowedNoReferer:
		return "link_followed_no_referer"
	case mediumSignalCorrectedRetry:
		return "corrected_retry"
	case mediumSignalCredentialNewIP:
		return "credential_new_ip"
	case mediumSignalMultiClassWebAttack:
		return "multi_class_web_attack"
	case mediumSignalSyntheticFormEmail:
		return "synthetic_form_email"
	default:
		return "unknown"
	}
}

// isKnownGoJA4 reports whether the third underscore-delimited component (JA4_c) of ja4 matches
// Go's crypto/tls fingerprint set (default plus any policy-configured values).
func isKnownGoJA4(ja4 string, extra []string) bool {
	trimmed := strings.TrimSpace(ja4)
	if trimmed == "" {
		return false
	}
	idx := strings.LastIndexByte(trimmed, '_')
	if idx < 0 || idx+1 >= len(trimmed) {
		return false
	}
	partC := strings.ToLower(trimmed[idx+1:])
	for _, known := range defaultGoTLSJA4C {
		if partC == known {
			return true
		}
	}
	for _, custom := range extra {
		if partC == strings.ToLower(strings.TrimSpace(custom)) {
			return true
		}
	}
	return false
}

// detectTLSNameMismatch reports whether an attested Go crypto/tls JA4 fingerprint was observed
// with a User-Agent naming a client not written in Go.
func detectTLSNameMismatch(attestedJA4, ua string, extraGoJA4C []string) bool {
	if attestedJA4 == "" || ua == "" {
		return false
	}
	if !isKnownGoJA4(attestedJA4, extraGoJA4C) {
		return false
	}
	for _, prefix := range notGoClientUAPrefixes {
		if strings.HasPrefix(ua, prefix) {
			return true
		}
	}
	return false
}

// isTruncatedChromeUA reports whether ua uses a "Mozilla/5.0 (...)" browser prefix that stops
// immediately after "AppleWebKit/537.36" without the trailing "(KHTML, like Gecko) Chrome/..."
// product tokens present in real Chromium, Safari, and WebView user-agents.
func isTruncatedChromeUA(ua string) bool {
	trimmed := strings.TrimSpace(ua)
	if !strings.HasPrefix(trimmed, "Mozilla/5.0 (") {
		return false
	}
	before, ok := strings.CutSuffix(trimmed, "AppleWebKit/537.36")
	if !ok || before == "" {
		return false
	}
	last := before[len(before)-1]
	if last != ' ' && last != '\t' {
		return false
	}
	return strings.HasSuffix(strings.TrimRight(before, " \t"), ")")
}

// isHandmadeMozillaUA reports whether ua claims to be Mozilla/ but omits the parenthetical
// platform section that every real browser and mainstream crawler includes (e.g. "Mozilla/5.0"
// or "Mozilla/5.0 recon" written by hand in agent-generated scripts), or stops abruptly after
// "AppleWebKit/537.36" without trailing browser product tokens.
func isHandmadeMozillaUA(ua string) bool {
	trimmed := strings.TrimSpace(ua)
	if !strings.HasPrefix(trimmed, "Mozilla/") {
		return false
	}
	return !strings.ContainsRune(trimmed, '(') || isTruncatedChromeUA(trimmed)
}

// isSameOriginSubresourceEmbed reports whether Fetch Metadata marks a same-origin request as
// an embedded passive/active subresource (e.g. user-posted <img src="/.env"> or <iframe> on
// the operator's own site) rather than a top-level document navigation, fetch/XHR, or websocket.
func isSameOriginSubresourceEmbed(rc *RequestContext) bool {
	if rc == nil {
		return false
	}
	sfs := strings.ToLower(strings.TrimSpace(rc.Headers["sec-fetch-site"]))
	if sfs != "same-origin" {
		return false
	}
	sfd := strings.ToLower(strings.TrimSpace(rc.Headers["sec-fetch-dest"]))
	switch sfd {
	case "", "document", "empty", "websocket":
		return false
	default:
		return true
	}
}

func isHTTPSRequest(rc *RequestContext) bool {
	if rc == nil {
		return false
	}
	scheme := strings.ToLower(strings.TrimSpace(cmp.Or(rc.Headers[":scheme"], rc.Headers["x-forwarded-proto"])))
	return scheme == "https"
}

func isScriptAssetPath(normPath string) bool {
	low := strings.ToLower(normPath)
	return strings.HasSuffix(low, ".js") || strings.HasSuffix(low, ".mjs")
}

// isToolScriptFetch reports whether a 200 OK GET for a .js/.mjs script arrived over HTTPS
// without browser Fetch Metadata headers (Sec-Fetch-Site / Sec-Fetch-Dest).
func isToolScriptFetch(rc *RequestContext, statusCode int) bool {
	if rc == nil || rc.Method != http.MethodGet || statusCode != http.StatusOK {
		return false
	}
	if !isHTTPSRequest(rc) || !isScriptAssetPath(rc.Path) {
		return false
	}
	return strings.TrimSpace(rc.Headers["sec-fetch-site"]) == "" &&
		strings.TrimSpace(rc.Headers["sec-fetch-dest"]) == ""
}

func hashExactPath(normPath string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(normPath))
	return h.Sum64()
}

func hashHostScopedPath(host, normPath string) uint64 {
	h := fnv.New64a()
	if host != "" {
		_, _ = h.Write([]byte(strings.ToLower(strings.TrimSpace(host))))
	}
	_, _ = h.Write([]byte{0})
	// Combine with normalized numeric path so sibling IDs on the same host share a baseline.
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], hashNormalizedNumericPath(normPath))
	_, _ = h.Write(buf[:])
	return h.Sum64()
}

// hashNormalizedNumericPath hashes normPath with all purely numeric path segments collapsed
// to "0" (e.g. /products/13/reviews -> /products/0/reviews) without regex allocations.
func hashNormalizedNumericPath(normPath string) uint64 {
	h := fnv.New64a()
	n := len(normPath)
	i := 0
	for i < n {
		if normPath[i] == '/' {
			_, _ = h.Write([]byte{'/'})
			i++
			continue
		}
		start := i
		allDigits := true
		for i < n && normPath[i] != '/' {
			if normPath[i] < '0' || normPath[i] > '9' {
				allDigits = false
			}
			i++
		}
		if allDigits && i > start {
			_, _ = h.Write([]byte{'0'})
		} else {
			_, _ = h.Write([]byte(normPath[start:i]))
		}
	}
	return h.Sum64()
}

// pruneMediumSignals expires medium signals older than severalSignsWindowSec and refreshes
// SeveralSignsFlagged so sessions resuming benign traffic do not remain permanently flagged.
// Caller must hold the owning session shard lock.
func (st *SessionTelemetry) pruneMediumSignals(nowSec float64) int {
	if st == nil || st.mediumSignalMask == 0 {
		if st != nil {
			st.SeveralSignsFlagged = false
		}
		return 0
	}
	evalNow := nowSec
	for i := range numMediumSignals {
		if st.mediumSignalMask&(uint32(1)<<i) != 0 && st.mediumSignalLastSec[i] > evalNow {
			evalNow = st.mediumSignalLastSec[i]
		}
	}
	cutoff := evalNow - severalSignsWindowSec
	for i := range numMediumSignals {
		bit := uint32(1) << i
		if st.mediumSignalMask&bit == 0 {
			continue
		}
		if st.mediumSignalLastSec[i] < cutoff {
			st.mediumSignalMask &^= bit
			st.mediumSignalLastSec[i] = 0
		}
	}
	activeCount := st.activeMediumSignalCount()
	st.SeveralSignsFlagged = activeCount >= severalSignsThreshold
	return activeCount
}

// recordMediumSignal records a distinct medium-confidence behavioral signal on st within a
// rolling 1-hour window. When >= severalSignsThreshold distinct medium signals accumulate
// within severalSignsWindowSec, it sets SeveralSignsFlagged and returns severalJustTriggered once.
// Caller must hold the owning session shard lock.
func (st *SessionTelemetry) recordMediumSignal(sig mediumSignal, nowSec float64) (firstSignal, severalJustTriggered bool, activeCount int) {
	if sig >= numMediumSignals {
		return false, false, 0
	}
	mask := uint32(1) << sig
	prev := st.mediumSignalMask
	prevTS := st.mediumSignalLastSec[sig]
	if prev&mask == 0 || nowSec-prevTS > severalSignsWindowSec {
		firstSignal = true
	}
	st.mediumSignalMask |= mask
	// Never move a signal's last-seen timestamp backward under out-of-order response concurrency.
	if nowSec > prevTS {
		st.mediumSignalLastSec[sig] = nowSec
	}

	activeCount = st.pruneMediumSignals(nowSec)
	if activeCount >= severalSignsThreshold && !st.severalSignsAlerted {
		st.severalSignsAlerted = true
		severalJustTriggered = true
	}
	return firstSignal, severalJustTriggered, activeCount
}

// activeMediumSignalNames returns the active medium signal names in deterministic order.
// Caller must hold the owning session shard lock.
func (st *SessionTelemetry) activeMediumSignalNames() []string {
	if st == nil || st.mediumSignalMask == 0 {
		return nil
	}
	names := make([]string, 0, numMediumSignals)
	for i := range numMediumSignals {
		if st.mediumSignalMask&(uint32(1)<<i) != 0 {
			names = append(names, i.String())
		}
	}
	return names
}

func (st *SessionTelemetry) hasMediumSignal(sig mediumSignal) bool {
	return st != nil && sig < numMediumSignals && st.mediumSignalMask&(uint32(1)<<sig) != 0
}

func (st *SessionTelemetry) activeMediumSignalCount() int {
	if st == nil || st.mediumSignalMask == 0 {
		return 0
	}
	cnt := 0
	uaDiversityCounted := false
	for i := range numMediumSignals {
		if st.mediumSignalMask&(uint32(1)<<i) == 0 || i.isAdvisoryOnly() {
			continue
		}
		// multi_tool_ua_burst and tls_many_uas can both fire from the same UA observations on a
		// single IP+JA4; count them as at most one independent signal toward several_signs.
		if i == mediumSignalMultiToolUABurst || i == mediumSignalTLSManyUAs {
			if uaDiversityCounted {
				continue
			}
			uaDiversityCounted = true
		}
		cnt++
	}
	return cnt
}

// recordSPAPathSweep tracks GET 200 responses with body size >= spaSweepMinBytes across
// number-normalized paths. When >= spaSweepThreshold distinct paths receive the exact same
// response size within spaSweepWindowSec, it detects soft-404 SPA route guessing.
// Caller must hold the owning session shard lock.
func (st *SessionTelemetry) recordSPAPathSweep(nowSec float64, size int64, pathHash uint64) bool {
	if size < spaSweepMinBytes {
		return false
	}
	if st.spaSweepSlots == nil {
		st.spaSweepSlots = new([spaSweepMaxSlots]spaSweepSlot)
	}
	slots := st.spaSweepSlots
	cutoff := nowSec - spaSweepWindowSec
	writeIdx := 0
	for i := range st.spaSweepCount {
		if slots[i].ts >= cutoff {
			slots[writeIdx] = slots[i]
			writeIdx++
		}
	}
	st.spaSweepCount = writeIdx

	updated := false
	for i := range st.spaSweepCount {
		if slots[i].size == size && slots[i].pathHash == pathHash {
			if nowSec > slots[i].ts {
				slots[i].ts = nowSec
			}
			updated = true
			break
		}
	}
	if !updated {
		if st.spaSweepCount < spaSweepMaxSlots {
			slots[st.spaSweepCount] = spaSweepSlot{
				ts:       nowSec,
				size:     size,
				pathHash: pathHash,
			}
			st.spaSweepCount++
		} else {
			oldest := 0
			for i := 1; i < st.spaSweepCount; i++ {
				if slots[i].ts < slots[oldest].ts {
					oldest = i
				}
			}
			slots[oldest] = spaSweepSlot{
				ts:       nowSec,
				size:     size,
				pathHash: pathHash,
			}
		}
	}

	distinct := 0
	for i := range st.spaSweepCount {
		if slots[i].size == size {
			distinct++
		}
	}
	return distinct >= spaSweepThreshold
}

// recordRefusedPOSTBurst tracks POST requests refused with 401/403 to the same normalized path.
// When >= refusedPostThreshold refusals land within refusedPostWindowSec, it signals credential
// or endpoint brute-forcing faster than human sign-in cadence.
// Caller must hold the owning session shard lock.
func (st *SessionTelemetry) recordRefusedPOSTBurst(nowSec float64, pathHash uint64) bool {
	if st.refusedPostSlots == nil {
		st.refusedPostSlots = new([refusedPostMaxSlots]refusedPostSlot)
	}
	slots := st.refusedPostSlots
	cutoff := nowSec - refusedPostWindowSec
	writeIdx := 0
	for i := range st.refusedPostCount {
		if slots[i].ts >= cutoff {
			slots[writeIdx] = slots[i]
			writeIdx++
		}
	}
	st.refusedPostCount = writeIdx

	if st.refusedPostCount < refusedPostMaxSlots {
		slots[st.refusedPostCount] = refusedPostSlot{
			ts:       nowSec,
			pathHash: pathHash,
		}
		st.refusedPostCount++
	} else {
		oldest := 0
		for i := 1; i < st.refusedPostCount; i++ {
			if slots[i].ts < slots[oldest].ts {
				oldest = i
			}
		}
		slots[oldest] = refusedPostSlot{
			ts:       nowSec,
			pathHash: pathHash,
		}
	}

	count := 0
	for i := range st.refusedPostCount {
		if slots[i].pathHash == pathHash {
			count++
		}
	}
	return count >= refusedPostThreshold
}

// recordRepeatedPOSTBurst detects machine-speed POST brute-forcing against login/form endpoints
// that re-render the form on failure with 200 OK (identical Content-Length) or 302 Found.
// Caller must hold the owning session shard lock.
func (st *SessionTelemetry) recordRepeatedPOSTBurst(nowSec float64, statusCode int, size int64, pathHash uint64) bool {
	if statusCode == http.StatusOK && size <= 0 {
		return false
	}
	if st.repeatedPostSlots == nil {
		st.repeatedPostSlots = new([repeatedPostMaxSlots]repeatedPostSlot)
	}
	slots := st.repeatedPostSlots
	cutoff := nowSec - repeatedPostWindowSec
	writeIdx := 0
	for i := range st.repeatedPostCount {
		if slots[i].ts >= cutoff {
			slots[writeIdx] = slots[i]
			writeIdx++
		}
	}
	st.repeatedPostCount = writeIdx

	entry := repeatedPostSlot{
		ts:         nowSec,
		size:       size,
		pathHash:   pathHash,
		statusCode: statusCode,
	}
	if st.repeatedPostCount < repeatedPostMaxSlots {
		slots[st.repeatedPostCount] = entry
		st.repeatedPostCount++
	} else {
		oldest := 0
		for i := 1; i < st.repeatedPostCount; i++ {
			if slots[i].ts < slots[oldest].ts {
				oldest = i
			}
		}
		slots[oldest] = entry
	}

	count := 0
	for i := range st.repeatedPostCount {
		if slots[i].pathHash == pathHash && slots[i].statusCode == statusCode && (statusCode == http.StatusFound || slots[i].size == size) {
			count++
		}
	}
	return count >= repeatedPostThreshold
}

// recordScriptedSiteWalk tracks distinct dynamic paths fetched by scripted/headless clients
// within siteWalkWindowSec (10s) to catch rapid automated site mapping.
// Caller must hold the owning session shard lock.
func (st *SessionTelemetry) recordScriptedSiteWalk(nowSec float64, pathHash uint64) bool {
	if st.siteWalkSlots == nil {
		st.siteWalkSlots = new([siteWalkMaxSlots]siteWalkSlot)
	}
	slots := st.siteWalkSlots
	cutoff := nowSec - siteWalkWindowSec
	writeIdx := 0
	for i := range st.siteWalkCount {
		if slots[i].ts >= cutoff {
			slots[writeIdx] = slots[i]
			writeIdx++
		}
	}
	st.siteWalkCount = writeIdx

	updated := false
	for i := range st.siteWalkCount {
		if slots[i].pathHash == pathHash {
			if nowSec > slots[i].ts {
				slots[i].ts = nowSec
			}
			updated = true
			break
		}
	}
	if !updated {
		entry := siteWalkSlot{ts: nowSec, pathHash: pathHash}
		if st.siteWalkCount < siteWalkMaxSlots {
			slots[st.siteWalkCount] = entry
			st.siteWalkCount++
		} else {
			oldest := 0
			for i := 1; i < st.siteWalkCount; i++ {
				if slots[i].ts < slots[oldest].ts {
					oldest = i
				}
			}
			slots[oldest] = entry
		}
	}
	return st.siteWalkCount >= siteWalkThreshold
}

func parsePositiveContentLength(raw string) int64 {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0
	}
	n, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

func (s *Server) isStaticMonitorExempt(rc *RequestContext) bool {
	if s == nil || rc == nil || !rc.MonitorVerified || rc.SuspiciousPath || rc.IsProtected {
		return false
	}
	if rc.RawMethod != http.MethodGet && rc.RawMethod != http.MethodHead {
		return false
	}
	rawPathPart, _, _ := strings.Cut(rc.RawPath, "?")
	if rawPathPart != rc.Path || !s.isMonitorAllowedPath(rc.Path) {
		return false
	}
	return rc.ActiveDecision == nil && !rc.CanaryTripped && !rc.CanaryReplayObserved && !s.isLocallyShadowed(rc.SessionHash)
}

func (s *Server) recordMediumSignalsOnResponse(rc *RequestContext, statusCode int, now time.Time) {
	if s == nil || rc == nil || rc.Telemetry == nil || rc.SessionHash == "" {
		return
	}
	if rc.KYAVerified || rc.MonitorBypassed || s.isStaticMonitorExempt(rc) || rc.IsScannerDeceptionExempt() || rc.DeceptionResponse {
		return
	}
	// Static .js/.mjs requests exit before ScannerAllowlistStage; check exact scanner allowlist
	// here so authorized scanners fetching scripts never accumulate behavioral medium signals.
	if s.isAuthorizedScanner(rc) {
		return
	}
	// Page-steered embeds (cross-origin or same-origin subresource embeds, unless Go TLS spoofed)
	// must never trigger behavioral medium signals against an innocent visitor.
	if isCrossOriginRequest(rc) {
		return
	}
	ambiguousBrowserGET := isMetadataAmbiguousBrowserGET(rc) && !rc.HandmadeMozillaUA

	sh := rc.Shard
	if sh == nil {
		sh = s.shardFor(rc.SessionHash)
	}
	nowSec := float64(now.UnixNano()) / 1e9

	// Modern browsers (Chrome 76+, Firefox 90+, Safari 16.4+) always send Sec-Fetch-* over HTTPS
	// for <script> loads, so HTTPS .js/.mjs requests with no Sec-Fetch headers are evaluated even
	// when the User-Agent claims Mozilla/... without Referer/Origin.
	toolScript := isToolScriptFetch(rc, statusCode)
	spaSweep := false
	refusedBurst := false
	repeatedPostBurst := false
	scriptedWalk := false
	sizeSpike := false
	var (
		pathHash      uint64
		sizeSpikeBase int64
	)
	isDynamicGetOK := !ambiguousBrowserGET && rc.Method == http.MethodGet && statusCode == http.StatusOK && !rc.IsStatic
	isRepeatedPostCandidate := rc.Method == http.MethodPost && !rc.IsStatic &&
		((statusCode == http.StatusOK && rc.ResponseContentLength > 0) || statusCode == http.StatusFound)
	isScriptedWalkCandidate := !rc.IsStatic && !rc.Actor.QuietElevatedLog && isScriptedWalkUA(rc.Headers["user-agent"])
	isWriteReadbackCandidate := !rc.IsStatic &&
		(((rc.Method == http.MethodPut || rc.Method == http.MethodPost || rc.Method == http.MethodPatch) && statusCode >= 200 && statusCode < 300) ||
			rc.Method == http.MethodGet)
	isSourceMapSpec := rc.Method == http.MethodGet && statusCode > 0 && statusCode < 400 && strings.HasSuffix(strings.ToLower(rc.Path), ".js.map")
	isSpecOrDiscoveryGet := (!rc.IsStatic || isSourceMapSpec) && rc.Method == http.MethodGet && statusCode > 0 && statusCode < 500
	isFollowupAPICall := !rc.IsStatic && statusCode > 0 && statusCode < 500 && isAPIRoutePath(rc.Path) && !isAPISpecPath(rc.Path)
	isSpecCandidate := isSpecOrDiscoveryGet || isFollowupAPICall
	isCorrectedRetryCandidate := !rc.IsStatic &&
		rc.Method != http.MethodOptions && rc.Method != http.MethodHead &&
		(isCorrectedRetryErrorStatus(rc.Path, rc.IsProtected, rc.EntityRoute != nil, statusCode) ||
			(statusCode >= 200 && statusCode < 300))
	isCredConfirmCandidate := !rc.IsStatic && rc.CredentialHash != "" && statusCode >= 200 && statusCode < 300 && s.credentialIPs != nil
	exactPathHash := hashExactPath(rc.Path)
	hostKey := normalizeHost(cmp.Or(rc.Headers[":authority"], rc.Headers["host"]))
	hostHash := hashExactPath(hostKey)

	rawReferer := strings.TrimSpace(rc.Headers["referer"])
	hasReferer := rawReferer != "" && rawReferer != "-"
	isBrowserNavGetOK := rc.Method == http.MethodGet && statusCode == http.StatusOK && !rc.IsStatic &&
		isBrowserNavigationHeaders(rc.Headers) &&
		!rc.HeaderIdentityConflict && !rc.FetchMetadataConflict &&
		!rc.TLSNameMismatch && !rc.HandmadeMozillaUA && !rc.HeadlessClientHints
	canLearnSiteLink := isDynamicGetOK && isBrowserNavGetOK && hasReferer &&
		rc.Headers["sec-fetch-site"] == "same-origin" &&
		s.siteLinkGraph != nil
	var learnFromHash uint64
	var learnObserverHash string
	if canLearnSiteLink {
		if fromPath, ok := extractSameHostRefererPath(rawReferer, hostKey); ok {
			if clientIP := s.clientIPForContext(rc); clientIP != "" {
				learnFromHash = hashExactPath(fromPath)
				learnObserverHash = s.HashIPForDecision(clientIP)
			}
		}
	}

	if isDynamicGetOK || isRepeatedPostCandidate || isScriptedWalkCandidate ||
		(rc.Method == http.MethodPost && (statusCode == http.StatusUnauthorized || statusCode == http.StatusForbidden)) {
		pathHash = hashNormalizedNumericPath(rc.Path)
	}

	if !toolScript && pathHash == 0 && !isWriteReadbackCandidate && !isSpecCandidate && !isCorrectedRetryCandidate && !isCredConfirmCandidate {
		return
	}

	if isDynamicGetOK && rc.ResponseContentLength > 0 && s.routeSizeBaselines != nil {
		suspectClient := rc.StaticCount == 0 && !rc.FormRendered && (rc.Actor.Class != ActorHuman || rc.HeadlessClientHints || isScriptedWalkCandidate)
		sizeSpike, sizeSpikeBase = s.routeSizeBaselines.observe(hashHostScopedPath(hostKey, rc.Path), rc.ResponseContentLength, suspectClient)
	}

	credNewIPConfirmed := false
	if isCredConfirmCandidate {
		if exactIPHash := s.hashExactIPForCredential(s.clientIPForContext(rc)); exactIPHash != "" {
			justTrig, activeForIP, credCnt := s.credentialIPs.ObserveConfirmed(rc.CredentialHash, exactIPHash, now.UnixNano())
			rc.CredentialIPCount = credCnt
			rc.CredentialNewIPFlagged = activeForIP
			if justTrig {
				credNewIPConfirmed = true
			}
		}
	}

	var (
		triggeredSignals []string
		severalJustFired bool
		activeNames      []string
	)
	sh.mu.Lock()
	// Sample response timestamp under the shard lock for monotonic ordering against ingress sightings.
	if lockNow := float64(time.Now().UnixNano()) / 1e9; lockNow > nowSec {
		nowSec = lockNow
	}
	if credNewIPConfirmed {
		if first, sev, _ := rc.Telemetry.recordMediumSignal(mediumSignalCredentialNewIP, nowSec); first {
			triggeredSignals = append(triggeredSignals, mediumSignalCredentialNewIP.String())
			if sev {
				severalJustFired = true
			}
		}
	}
	if toolScript {
		if first, sev, _ := rc.Telemetry.recordMediumSignal(mediumSignalToolReadScripts, nowSec); first {
			triggeredSignals = append(triggeredSignals, mediumSignalToolReadScripts.String())
			if sev {
				severalJustFired = true
			}
		}
	}
	if isDynamicGetOK && rc.ResponseContentLength >= spaSweepMinBytes {
		if rc.Telemetry.recordSPAPathSweep(nowSec, rc.ResponseContentLength, pathHash) {
			spaSweep = true
			if first, sev, _ := rc.Telemetry.recordMediumSignal(mediumSignalSPAPathSweep, nowSec); first {
				triggeredSignals = append(triggeredSignals, mediumSignalSPAPathSweep.String())
				if sev {
					severalJustFired = true
				}
			}
		}
	}
	if rc.Method == http.MethodPost && (statusCode == http.StatusUnauthorized || statusCode == http.StatusForbidden) {
		if rc.Telemetry.recordRefusedPOSTBurst(nowSec, pathHash) {
			refusedBurst = true
			if first, sev, _ := rc.Telemetry.recordMediumSignal(mediumSignalRefusedPOSTBurst, nowSec); first {
				triggeredSignals = append(triggeredSignals, mediumSignalRefusedPOSTBurst.String())
				if sev {
					severalJustFired = true
				}
			}
		}
	}
	if isRepeatedPostCandidate && rc.Telemetry.StaticCount == 0 {
		if rc.Telemetry.recordRepeatedPOSTBurst(nowSec, statusCode, rc.ResponseContentLength, hashExactPath(rc.Path)) {
			repeatedPostBurst = true
			if first, sev, _ := rc.Telemetry.recordMediumSignal(mediumSignalRepeatedPOSTBurst, nowSec); first {
				triggeredSignals = append(triggeredSignals, mediumSignalRepeatedPOSTBurst.String())
				if sev {
					severalJustFired = true
				}
			}
		}
	}
	if isScriptedWalkCandidate && rc.Telemetry.StaticCount == 0 {
		if rc.Telemetry.recordScriptedSiteWalk(nowSec, hashExactPath(rc.Path)) {
			scriptedWalk = true
			if first, sev, _ := rc.Telemetry.recordMediumSignal(mediumSignalScriptedSiteWalk, nowSec); first {
				triggeredSignals = append(triggeredSignals, mediumSignalScriptedSiteWalk.String())
				if sev {
					severalJustFired = true
				}
			}
		}
	}
	if sizeSpike && rc.Telemetry.StaticCount == 0 && !rc.Telemetry.FormRendered {
		if first, sev, _ := rc.Telemetry.recordMediumSignal(mediumSignalResponseSizeSpike, nowSec); first {
			triggeredSignals = append(triggeredSignals, mediumSignalResponseSizeSpike.String())
			if sev {
				severalJustFired = true
			}
		}
	} else {
		sizeSpike = false
	}
	writeReadback := false
	if isWriteReadbackCandidate && rc.Telemetry.StaticCount == 0 {
		getArrivedSec := nowSec
		if !rc.RequestArrivedAt.IsZero() {
			getArrivedSec = float64(rc.RequestArrivedAt.UnixNano()) / 1e9
		}
		if rc.Telemetry.recordWriteReadback(nowSec, getArrivedSec, rc.Method, statusCode, exactPathHash) {
			writeReadback = true
			if first, sev, _ := rc.Telemetry.recordMediumSignal(mediumSignalWriteReadback, nowSec); first {
				triggeredSignals = append(triggeredSignals, mediumSignalWriteReadback.String())
				if sev {
					severalJustFired = true
				}
			}
		}
	}
	specThenAPI := false
	if isSpecCandidate {
		if rc.Telemetry.recordSpecAndDiscovery(nowSec, rc.Method, rc.Path, statusCode) {
			specThenAPI = true
			if first, sev, _ := rc.Telemetry.recordMediumSignal(mediumSignalSpecThenAPI, nowSec); first {
				triggeredSignals = append(triggeredSignals, mediumSignalSpecThenAPI.String())
				if sev {
					severalJustFired = true
				}
			}
		}
	}
	correctedRetry := false
	if isCorrectedRetryCandidate && rc.Telemetry.StaticCount == 0 && !rc.Telemetry.FormRendered {
		reqArrivedSec := nowSec
		if !rc.RequestArrivedAt.IsZero() {
			reqArrivedSec = float64(rc.RequestArrivedAt.UnixNano()) / 1e9
		}
		// Normalize rc.Path directly (rather than method-dependent route templates) so method fixes
		// such as GET /api/items/42 (405) -> POST /api/items/42 (200) share one route key even when
		// only POST is registered as a protected/entity route template.
		corrRouteHash := hashCorrectedRetryRoute(hostKey, rc.Path)
		corrInputHash := hashCorrectedRetryInput(rc.Method, rc.Path, rc.RawPath, rc.RawBody)
		if rc.Telemetry.recordCorrectedRetry(
			nowSec,
			reqArrivedSec,
			rc.Method,
			statusCode,
			rc.Path,
			rc.IsProtected,
			rc.EntityRoute != nil,
			corrRouteHash,
			corrInputHash,
		) {
			correctedRetry = true
			if first, sev, _ := rc.Telemetry.recordMediumSignal(mediumSignalCorrectedRetry, nowSec); first {
				triggeredSignals = append(triggeredSignals, mediumSignalCorrectedRetry.String())
				if sev {
					severalJustFired = true
				}
			}
		}
	}
	linkNoRef := false
	if isDynamicGetOK || isBrowserNavGetOK {
		// Learn site navigation edges only from verified browser sessions (static subresources or
		// rendered form) that actually loaded the referer page earlier in the same session, and
		// require multi-observer quorum in siteLinkGraph before exposing the edge.
		if learnFromHash != 0 && learnObserverHash != "" &&
			(rc.Telemetry.StaticCount > 0 || rc.Telemetry.FormRendered) &&
			rc.Telemetry.hasRecentPageRead(learnFromHash, nowSec) {
			s.siteLinkGraph.Learn(hostHash, learnFromHash, exactPathHash, learnObserverHash)
		}
		if isDynamicGetOK && rc.Telemetry.StaticCount == 0 {
			if rc.Telemetry.recordPageReadAndNoRefererFollow(nowSec, hostHash, exactPathHash, hasReferer, s.siteLinkGraph) {
				linkNoRef = true
				if first, sev, _ := rc.Telemetry.recordMediumSignal(mediumSignalLinkFollowedNoReferer, nowSec); first {
					triggeredSignals = append(triggeredSignals, mediumSignalLinkFollowedNoReferer.String())
					if sev {
						severalJustFired = true
					}
				}
			}
		} else if isBrowserNavGetOK && (rc.Telemetry.StaticCount > 0 || rc.Telemetry.FormRendered) {
			rc.Telemetry.recordPageRead(nowSec, exactPathHash)
		}
	}
	prevSeveral := rc.SeveralSignsFlagged
	syncBehavioralFlags(rc, rc.Telemetry)
	if severalJustFired {
		activeNames = rc.Telemetry.activeMediumSignalNames()
	}
	if rc.SeveralSignsFlagged && !prevSeveral {
		// Preserve explicit actor overrides and higher-confidence request-scoped attribution
		// (e.g. cookieless OpenHack ai_agent or IP-intel spoofing evidence): several_signs only
		// elevates unclassified or browser-assumed verdicts to classic_script.
		hasExplicitOverride := s.matchedCELRuleSetsActor(rc.MatchedCELRuleID) ||
			(rc.ActiveDecision != nil && rc.ActiveDecision.ActorType != "")
		if !hasExplicitOverride && (rc.Actor.Class == ActorUnknown || rc.Actor.Class == ActorHuman) {
			rc.Actor = ActorVerdict{
				Class:      ActorClassicScript,
				Confidence: 0.86,
				Evidence:   evSeveralSigns,
			}
		}
	}
	sh.mu.Unlock()

	for _, sigName := range triggeredSignals {
		s.incBehavioralSignal(sigName)
		if sigName == mediumSignalResponseSizeSpike.String() {
			s.logTelemetry(
				rc,
				"response_size_spike",
				slog.Int64("http.response_bytes", rc.ResponseContentLength),
				slog.Int64("defense.baseline_bytes", sizeSpikeBase),
			)
		} else if sigName == mediumSignalRepeatedPOSTBurst.String() {
			s.logTelemetry(
				rc,
				"repeated_post_burst",
				slog.Int("http.status", statusCode),
				slog.Int64("http.response_bytes", rc.ResponseContentLength),
			)
		} else if sigName == mediumSignalCorrectedRetry.String() {
			s.logTelemetry(
				rc,
				"corrected_retry_detected",
				slog.Int("http.status", statusCode),
			)
		} else if sigName == mediumSignalCredentialNewIP.String() {
			s.logTelemetry(
				rc,
				"credential_new_ip_detected",
				slog.Int("defense.credential_ip_count", rc.CredentialIPCount),
			)
		}
	}
	if spaSweep || refusedBurst || toolScript || repeatedPostBurst || scriptedWalk || sizeSpike || writeReadback || specThenAPI || correctedRetry || credNewIPConfirmed || linkNoRef {
		if severalJustFired {
			s.incSeveralSignsAlert()
			s.logTelemetry(
				rc,
				"several_signs_detected",
				slog.String("defense.medium_signals", strings.Join(activeNames, ",")),
			)
		}
	}
}

func (s *Server) matchedCELRuleSetsActor(ruleID string) bool {
	if s == nil || s.pol == nil || ruleID == "" {
		return false
	}
	return slices.ContainsFunc(s.pol.Rules, func(r CELRuleSpec) bool {
		return r.ID == ruleID && r.ActorType != ""
	})
}

func validateGoTLSJA4CList(list []string) error {
	if len(list) > 32 {
		return errInvalidGoJA4C("session.go_tls_ja4_c exceeds maximum of 32 entries")
	}
	seen := make(map[string]struct{}, len(list))
	for _, raw := range list {
		norm := strings.ToLower(strings.TrimSpace(raw))
		if len(norm) != 12 {
			return errInvalidGoJA4C("session.go_tls_ja4_c entries must be 12 lowercase hex characters")
		}
		for i := range len(norm) {
			if !isHexByte(norm[i]) {
				return errInvalidGoJA4C("session.go_tls_ja4_c entries must be 12 lowercase hex characters")
			}
		}
		if _, dup := seen[norm]; dup {
			return errInvalidGoJA4C("session.go_tls_ja4_c contains duplicate entry " + norm)
		}
		seen[norm] = struct{}{}
	}
	return nil
}

type invalidGoJA4CError string

func (e invalidGoJA4CError) Error() string { return string(e) }

func errInvalidGoJA4C(msg string) error { return invalidGoJA4CError(msg) }
