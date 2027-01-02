// Package policylearn learns an application's shape from observed traffic and proposes a
// Chicane policy for the operator to review.
package policylearn

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Memory bounds.
const (
	maxCookies          = 64
	maxCookieCandidates = 8
	maxCookiesPerReq    = 32
	maxCookieValueScan  = 4096
	maxWrites           = 256
	maxServed           = 4096
	maxProbes           = 1024
	maxHosts            = 32
	maxDistinct         = 32
	maxPageSizes        = 64
	maxSPAEvidence      = 8
	servedFilterBits    = 1 << 21 // 256 KiB
	maxWriteBodyBytes   = 64 << 10
	shortCookieValue    = 8
)

// Observation is one request and the response the origin gave it. The learner copies only
// what it keeps and never retains the slices or strings it is given.
type Observation struct {
	Method         string
	Host           string
	Path           string // normalized path without query string
	SuspiciousPath bool
	ClientIP       string
	UserAgent      string
	Cookie         string
	Authorization  bool
	APIKey         bool
	ReqContentType string
	ReqLength      int64
	FromOwnPage    bool // the browser followed a link on this same site
	Status         int
	SetCookies     []string
	RespType       string
	RespLength     int64
}

type distinctSet struct{ v []uint64 }

func (d *distinctSet) add(h uint64) {
	if len(d.v) >= maxDistinct || slices.Contains(d.v, h) {
		return
	}
	d.v = append(d.v, h)
}

func (d *distinctSet) merge(o distinctSet) {
	for _, h := range o.v {
		d.add(h)
	}
}

func (d distinctSet) len() int { return len(d.v) }

func (d distinctSet) clone() distinctSet { return distinctSet{v: slices.Clone(d.v)} }

func countDistinct(n int, one, many string) string {
	if n >= maxDistinct {
		return strconv.Itoa(maxDistinct) + "+ " + many
	}
	return count(int64(n), one, many)
}

func count(n int64, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.FormatInt(n, 10) + " " + many
}

type writeStat struct {
	method, path string
	requests     int64
	clients      distinctSet
	oversized    bool
	upload       bool
	stream       bool
	graphql      bool
}

type servedStat struct {
	requests int64
	ok       bool  // answered 2xx or 3xx at least once
	page     bool  // GET 200 with HTML
	readable bool  // GET 200 with a type that can carry a breadcrumb
	htmlOnly bool  // every success was a 200 HTML page
	size     int64 // length of the last HTML page
}

type probeStat struct {
	path      string
	kind      decoyKind
	requests  int64
	forbidden int64
	linked    int64
	clients   distinctSet
}

type pageSizeStat struct {
	paths distinctSet
}

// Learner accumulates bounded statistics about observed traffic.
type Learner struct {
	now     func() time.Time
	started time.Time
	salt    []byte
	macPool sync.Pool

	mu          sync.Mutex
	requests    int64
	successes   int64
	notFound    int64
	cookies     map[string]*cookieStat
	writes      map[string]*writeStat
	served      map[string]*servedStat
	servedExtra []uint64 // bloom filter of served paths once the map is full
	probes      map[string]*probeStat
	hosts       map[string]int64
	totalWrites int64
	authWrites  int64
	keyWrites   int64
	spaHits     map[string]int64 // file probes answered with HTML, and its length
	pageSizes   map[int64]*pageSizeStat
	overflow    bool
	watched     map[string]bool // paths the generator may use, always tracked exactly
}

// NewLearner returns an empty learner with a fresh random salt.
func NewLearner() *Learner {
	salt := make([]byte, 32)
	_, _ = rand.Read(salt)
	return &Learner{
		now:       time.Now,
		started:   time.Now(),
		salt:      salt,
		macPool:   sync.Pool{New: func() any { return hmac.New(sha256.New, salt) }},
		cookies:   map[string]*cookieStat{},
		writes:    map[string]*writeStat{},
		served:    map[string]*servedStat{},
		probes:    map[string]*probeStat{},
		hosts:     map[string]int64{},
		spaHits:   map[string]int64{},
		pageSizes: map[int64]*pageSizeStat{},
		watched:   map[string]bool{},
	}
}

func (l *Learner) digest(domain string, parts ...string) uint64 {
	mac, ok := l.macPool.Get().(hash.Hash)
	if !ok {
		mac = hmac.New(sha256.New, l.salt)
	}
	defer l.macPool.Put(mac)
	mac.Reset()
	mac.Write([]byte(domain))
	for _, p := range parts {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(p)))
		mac.Write(n[:])
		mac.Write([]byte(p))
	}
	var sum [sha256.Size]byte
	return binary.BigEndian.Uint64(mac.Sum(sum[:0]))
}

func isWrite(m string) bool {
	switch m {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

func mediaType(ct string) string {
	mt, _, _ := strings.Cut(ct, ";")
	return strings.ToLower(strings.TrimSpace(mt))
}

type seenCookie struct {
	name     string
	value    uint64
	short    bool
	set      bool
	httpOnly bool
}

func (l *Learner) parseCookies(o *Observation, dst []seenCookie) []seenCookie {
	n := 0
	for seg := range strings.SplitSeq(o.Cookie, ";") {
		if n >= maxCookiesPerReq {
			break
		}
		n++
		name, val, ok := strings.Cut(strings.TrimSpace(seg), "=")
		name = strings.TrimSpace(name)
		val = strings.Trim(strings.TrimSpace(val), `"`)
		if !ok || val == "" || !trackableCookie(name) {
			continue
		}
		dst = append(dst, l.seen(name, val))
	}
	for i, line := range o.SetCookies {
		if i >= maxCookiesPerReq {
			break
		}
		c, err := http.ParseSetCookie(line)
		if err != nil || c.Value == "" || c.MaxAge < 0 || !trackableCookie(c.Name) {
			continue
		}
		if !c.Expires.IsZero() && c.Expires.Before(l.now()) {
			continue
		}
		sc := l.seen(c.Name, c.Value)
		sc.set, sc.httpOnly = true, c.HttpOnly
		dst = append(dst, sc)
	}
	return dst
}

func trackableCookie(name string) bool {
	if !validCookieName(name) {
		return false
	}
	base := cookieBase(name)
	if excludedCookie(base) {
		return false
	}
	if _, known := knownFramework(base); !known && containsUUID(name) {
		return false
	}
	return true
}

func (l *Learner) seen(name, val string) seenCookie {
	v := val
	if len(v) > maxCookieValueScan {
		v = v[:maxCookieValueScan]
	}
	return seenCookie{name: name, value: l.digest("cookie", v), short: len(val) < shortCookieValue}
}

// Observe records one exchange. It is safe for concurrent use.
func (l *Learner) Observe(o Observation) {
	success := o.Status >= 200 && o.Status < 400
	write := isWrite(o.Method)
	respType := mediaType(o.RespType)

	var buf [8]seenCookie
	var cookies []seenCookie
	var client uint64
	haveClient := false
	if success {
		client, haveClient = l.digest("client", o.ClientIP, o.UserAgent), true
		cookies = l.parseCookies(&o, buf[:0])
	}

	tmpl, masked, pathOK := templatePath(o.Path)

	// Classify misses outside the lock.
	var kind decoyKind
	probe := false
	probePath := o.Path
	if (o.Status == http.StatusNotFound || o.Status == http.StatusForbidden) && pathOK && !masked && !o.SuspiciousPath {
		low := strings.ToLower(o.Path)
		kind = scannerKind(low)
		if kind == kindGitLog {
			if cfg := gitConfigFor(o.Path, low); cfg != "" {
				probePath, kind = cfg, kindGit
			}
		}
		switch {
		case o.Status == http.StatusForbidden:
			// A 403 usually guards a real route. Only hidden files are commonly refused outright.
			probe = kind != "" && isHiddenPath(low)
		case kind != "" || !isOrdinaryMiss(low):
			probe = true
		}
		if probe && !haveClient {
			client = l.digest("client", o.ClientIP, o.UserAgent)
		}
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	l.requests++

	if success {
		l.successes++
		l.recordHost(o.Host)
		sentCookie := false
		for _, c := range cookies {
			l.recordCookie(c, client, write)
			if !c.set {
				sentCookie = true
			}
		}
		if write {
			l.totalWrites++
			if !sentCookie {
				switch {
				case o.Authorization:
					l.authWrites++
				case o.APIKey:
					l.keyWrites++
				}
			}
		}
	}
	if o.Status == http.StatusNotFound {
		l.notFound++
	}

	if probe {
		l.recordProbe(probePath, kind, client, o.Status == http.StatusForbidden, o.FromOwnPage)
		return
	}
	if o.Status == http.StatusNotFound {
		return
	}
	// Every other answer suggests the route exists, so no decoy may take it.
	if !pathOK {
		return
	}
	if o.SuspiciousPath {
		if success {
			l.recordServed(tmpl, &o, success, respType)
		}
		return
	}
	l.recordServed(tmpl, &o, success, respType)
	if success && o.Status == http.StatusOK && o.Method == http.MethodGet && respType == "text/html" {
		l.recordPage(tmpl, o.RespLength, masked)
	}
	if success && write {
		l.recordWrite(tmpl, &o, client, respType)
	}
}

func (l *Learner) recordHost(raw string) {
	h := normalizeHost(raw)
	if h == "" {
		return
	}
	if _, ok := l.hosts[h]; !ok && len(l.hosts) >= maxHosts {
		return
	}
	l.hosts[h]++
}

// normalizeHost returns a lowercase hostname the policy schema accepts, or "".
func normalizeHost(raw string) string {
	h := strings.TrimSpace(raw)
	if h == "" || len(h) > 260 {
		return ""
	}
	if host, port, err := net.SplitHostPort(h); err == nil {
		if _, perr := strconv.ParseUint(port, 10, 16); perr != nil {
			return ""
		}
		h = host
	}
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if !validHost(h) {
		return ""
	}
	return h
}

// validHost reports whether h is a lowercase literal hostname or IPv4 address.
func validHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for label := range strings.SplitSeq(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			if c := label[i]; !isLower(c) && !isDigit(c) && c != '-' {
				return false
			}
		}
	}
	return true
}

func (l *Learner) recordCookie(c seenCookie, client uint64, write bool) {
	st := l.cookies[c.name]
	if st == nil {
		base := cookieBase(c.name)
		if len(l.cookies) >= maxCookies && !l.evictCookie(base, c.set) {
			l.overflow = true
			return
		}
		// Clone so the stored name doesn't keep the whole header alive.
		name := strings.Clone(c.name)
		st = &cookieStat{name: name, base: cookieBase(name), short: true}
		l.cookies[st.name] = st
	}
	if c.set {
		st.set++
		st.httpOnly = st.httpOnly || c.httpOnly
	} else {
		st.sent++
		if write {
			st.onWrites++
		}
	}
	st.short = st.short && c.short
	st.values.add(c.value)
	st.clients.add(client)
}

// evictCookie makes room for a stronger candidate so that junk cookie names sent by one
// client cannot crowd out the real session cookie.
func (l *Learner) evictCookie(base string, set bool) bool {
	_, known := knownFramework(base)
	if !known && !set && cookieHint(base) < 35 {
		return false
	}
	var weakest *cookieStat
	for _, c := range l.cookies {
		if _, k := knownFramework(c.base); k || c.set > 0 {
			continue
		}
		if !known && !set && cookieHint(c.base) >= 35 {
			continue
		}
		if weakest == nil || c.score() < weakest.score() {
			weakest = c
		}
	}
	if weakest == nil {
		return false
	}
	delete(l.cookies, weakest.name)
	return true
}

func (l *Learner) recordServed(tmpl string, o *Observation, success bool, respType string) {
	st := l.served[tmpl]
	if st == nil {
		if len(l.served) >= maxServed && !l.watched[tmpl] {
			l.overflow = true
			l.markExtra(tmpl)
			return
		}
		st = &servedStat{htmlOnly: true}
		l.served[strings.Clone(tmpl)] = st
	}
	st.requests++
	if !success {
		st.htmlOnly = false
		return
	}
	st.ok = true
	html := o.Status == http.StatusOK && respType == "text/html"
	if !html && o.Status != http.StatusNotModified {
		st.htmlOnly = false
	} else {
		st.size = o.RespLength
	}
	if o.Method == http.MethodGet && o.Status == http.StatusOK {
		st.page = st.page || html
		switch respType {
		case "text/html", "application/xhtml+xml", "application/json", "text/plain":
			st.readable = true
		}
	}
}

// markExtra remembers a served path in a fixed-size bloom filter. A false positive only
// withholds a decoy.
func (l *Learner) markExtra(tmpl string) {
	if l.servedExtra == nil {
		l.servedExtra = make([]uint64, servedFilterBits/64)
	}
	for _, bit := range l.filterBits(tmpl) {
		l.servedExtra[bit/64] |= 1 << (bit % 64)
	}
}

func (l *Learner) filterBits(tmpl string) [4]uint64 {
	a, b := l.digest("served-a", tmpl), l.digest("served-b", tmpl)|1
	var out [4]uint64
	for i := range out {
		out[i] = (a + uint64(i)*b) % servedFilterBits
	}
	return out
}

func (l *Learner) recordPage(tmpl string, size int64, masked bool) {
	if !masked && len(l.spaHits) < maxSPAEvidence {
		low := strings.ToLower(tmpl)
		if isFileProbe(low) {
			l.spaHits[low] = size
		}
	}
	if size < 256 {
		return
	}
	ps := l.pageSizes[size]
	if ps == nil {
		if len(l.pageSizes) >= maxPageSizes {
			return
		}
		ps = &pageSizeStat{}
		l.pageSizes[size] = ps
	}
	ps.paths.add(l.digest("page", tmpl))
}

// isFileProbe reports scanner targets for files that no app answers with an HTML page.
func isFileProbe(low string) bool {
	switch scannerKind(low) {
	case kindEnv, kindGit, kindGitLog, kindDump, kindYAML:
		return true
	case kindConfig, kindSpec, kindBackup:
		e := ext(low)
		return e != "" && e != ".html" && e != ".htm" || strings.Contains(low, "/.git")
	}
	return false
}

func (l *Learner) recordWrite(tmpl string, o *Observation, client uint64, respType string) {
	key := o.Method + " " + tmpl
	st := l.writes[key]
	if st == nil {
		if len(l.writes) >= maxWrites {
			l.overflow = true
			return
		}
		st = &writeStat{method: strings.Clone(o.Method), path: strings.Clone(tmpl), graphql: o.Method == http.MethodPost && isGraphQLPath(tmpl)}
		l.writes[key] = st
	}
	st.requests++
	st.clients.add(client)
	reqType := mediaType(o.ReqContentType)
	if o.ReqLength > maxWriteBodyBytes {
		st.oversized = true
	}
	switch {
	case strings.HasPrefix(reqType, "multipart/"), reqType == "application/octet-stream",
		strings.HasPrefix(reqType, "image/"), strings.HasPrefix(reqType, "video/"),
		strings.HasPrefix(reqType, "audio/"), reqType == "application/zip",
		reqType == "application/pdf", reqType == "application/gzip",
		reqType == "application/offset+octet-stream":
		st.upload = true
	case strings.HasPrefix(reqType, "application/grpc"), reqType == "application/x-ndjson":
		st.stream = true
	case reqType == "application/graphql" || strings.HasPrefix(respType, "application/graphql"):
		st.graphql = o.Method == http.MethodPost
	}
	switch respType {
	case "text/event-stream", "application/x-ndjson", "application/stream+json", "application/jsonl":
		st.stream = true
	}
	if strings.HasPrefix(respType, "application/grpc") || strings.HasPrefix(respType, "multipart/x-mixed-replace") {
		st.stream = true
	}
}

func (l *Learner) recordProbe(p string, kind decoyKind, client uint64, forbidden, linked bool) {
	st := l.probes[p]
	if st == nil {
		if len(l.probes) >= maxProbes && !l.evictProbe(kind) {
			l.overflow = true
			return
		}
		st = &probeStat{path: strings.Clone(p), kind: kind}
		l.probes[st.path] = st
	}
	st.requests++
	if forbidden {
		st.forbidden++
	}
	if linked {
		st.linked++
	}
	st.clients.add(client)
}

// evictProbe frees a slot held by a path seen once, sampling a few random entries.
func (l *Learner) evictProbe(kind decoyKind) bool {
	n := 0
	for k, st := range l.probes {
		if st.requests == 1 && (st.kind == "" || kind != "") {
			delete(l.probes, k)
			return true
		}
		if n++; n >= 16 {
			break
		}
	}
	return false
}
