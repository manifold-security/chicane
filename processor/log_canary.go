package processor

import (
	"bufio"
	"cmp"
	"compress/gzip"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v4"
)

const (
	logCanaryRealAfter     = 3
	logCanaryAnyPathThresh = 5
	logCanaryMaxAnswers    = 4
	defaultLogCanaryCount  = 6
	defaultTopLevelCount   = 2
	defaultCanaryScriptDir = "/_chunks"
)

var (
	logCanaryLures = [][2]string{
		{"backup", "backups"},
		{"export", "exports"},
		{"token", "tokens"},
		{"secret", "secrets"},
		{"key", "keys"},
		{"audit", "audits"},
		{"dump", "dumps"},
		{"credential", "credentials"},
		{"invoice", "invoices"},
		{"report", "reports"},
	}
	logCanaryTopLevelLures = []string{"backup", "backups", "dump", "secret", "secrets"}
	webpackChunkNames      = []string{"admin", "backoffice", "console", "internal", "settings"}

	reCanaryWordSeg   = regexp.MustCompile(`^[A-Za-z][A-Za-z-]*$`)
	reCanaryParentSeg = regexp.MustCompile(`^(?:[A-Za-z][A-Za-z-]*|v[0-9]+)$`)
	reCamelBoundary   = regexp.MustCompile(`([a-z])([A-Z])`)
	reCombinedLog     = regexp.MustCompile(`^\S+ \S+ \S+ \[[^\]]+\] "[A-Z]+ ((?:[^"\\]|\\.)*?) HTTP/[0-9.]+" (\d{3}) (\d+|-)`)
)

// LogCanaryOptions configures log-derived canary route and fake webpack chunk generation.
type LogCanaryOptions struct {
	Secret            string   // >=16-char HMAC seed so two deployments never share routes or chunk IDs
	AccessLogs        []string // nginx/Apache combined or JSONL access logs (plain or .gz)
	RealPaths         []string // optional explicit public real paths (modeled and eligible for public route script)
	AvoidPaths        []string // additional paths that no canary may collide with
	LeaveOut          []string // sensitive path prefixes (e.g. /admin, /internal) omitted from imitation and script
	Count             int      // number of API/site-modeled canary routes (default 6)
	TopLevelCount     int      // number of root wordlist lures not named in the script (default 2)
	ScriptDir         string   // directory prefix for the canary script and fake webpack chunk (default /_chunks)
	IgnoreSPACatchAll bool     // opt-in: release 200 OK >=512B responses identical across >=5 paths as reusable SPA catch-all filler
}

// LogCanaryBundle holds the generated site-native canary routes, webpack fake chunk lure,
// browser-inert JS route script, safe robots.txt line, and a ready-to-import Chicane pack YAML.
type LogCanaryBundle struct {
	ScriptPath         string   `json:"script_path"`
	ScriptBody         string   `json:"script_body"`
	Routes             []string `json:"routes"`
	TopLevelRoutes     []string `json:"top_level_routes"`
	WebpackChunkID     int      `json:"webpack_chunk_id"`
	WebpackChunkPaths  []string `json:"webpack_chunk_paths"`
	WebpackChunkBody   string   `json:"webpack_chunk_body"`
	NamedRealPaths     []string `json:"named_real_paths"`
	RobotsDisallowLine string   `json:"robots_disallow_line"`
	PackYAML           string   `json:"pack_yaml"`
}

type logAnswerKey struct {
	status   int
	bytesOut int64
}

// LogPathAnalyzer learns which paths a site genuinely serves vs. SPA catch-all filler responses
// from streaming access logs without holding the log in memory.
type LogPathAnalyzer struct {
	times          map[string]int
	answers        map[string]map[logAnswerKey]struct{}
	byAns          map[logAnswerKey]map[string]struct{}
	has304         map[string]struct{}
	answerOverflow map[string]struct{}
	deniedPaths    map[string]struct{}
}

// NewLogPathAnalyzer initializes a streaming path analyzer.
func NewLogPathAnalyzer() *LogPathAnalyzer {
	return &LogPathAnalyzer{
		times:          map[string]int{},
		answers:        map[string]map[logAnswerKey]struct{}{},
		byAns:          map[logAnswerKey]map[string]struct{}{},
		has304:         map[string]struct{}{},
		answerOverflow: map[string]struct{}{},
		deniedPaths:    map[string]struct{}{},
	}
}

// Add records a single observed HTTP response path, status, and response byte size.
// Route-specific auth/method/validation error responses (400, 401, 403, 405, 409, 415, 422, 429)
// are recorded for collision avoidance and excluded from public route modeling.
func (a *LogPathAnalyzer) Add(rawPath string, status int, bytesOut int64) {
	norm, susp := normalizePath(rawPath)
	if susp || norm == "" || !strings.HasPrefix(norm, "/") {
		return
	}
	switch status {
	case 400, 401, 403, 405, 409, 415, 422, 429:
		a.deniedPaths[norm] = struct{}{}
		return
	}
	if status < 200 || status >= 400 {
		return
	}
	a.times[norm]++
	if status == 304 {
		a.has304[norm] = struct{}{}
	}
	ans := logAnswerKey{status: status, bytesOut: bytesOut}
	ansSet := a.answers[norm]
	if ansSet == nil {
		ansSet = map[logAnswerKey]struct{}{}
		a.answers[norm] = ansSet
	}
	if _, already := ansSet[ans]; !already {
		if len(ansSet) < logCanaryMaxAnswers {
			ansSet[ans] = struct{}{}
		} else {
			a.answerOverflow[norm] = struct{}{}
		}
	}
	// Only 200 OK HTML/document-sized bodies (>= spaSweepMinBytes) are candidates for SPA
	// catch-all fallback classification; 204 No Content and small API responses stay reserved.
	if status == 200 && bytesOut >= spaSweepMinBytes {
		pathSet := a.byAns[ans]
		if pathSet == nil {
			pathSet = map[string]struct{}{}
			a.byAns[ans] = pathSet
		}
		if len(pathSet) < logCanaryAnyPathThresh {
			pathSet[strings.ToLower(norm)] = struct{}{}
		}
	}
}

// RealPaths returns public paths answered at least 3 times (excluding any path that ever
// returned 401/403/405 so staff/restricted routes are never published in the public JS).
func (a *LogPathAnalyzer) RealPaths() []string {
	out := make([]string, 0, len(a.times))
	for p, count := range a.times {
		if count >= logCanaryRealAfter {
			if _, restricted := a.deniedPaths[p]; restricted {
				continue
			}
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out
}

// InUsePaths returns every path observed with a 2xx/3xx or route-specific error response,
// conservatively reserving all observed paths by default.
func (a *LogPathAnalyzer) InUsePaths() []string {
	return a.InUsePathsWithOptions(false)
}

// InUsePathsWithOptions returns observed paths reserved against canary collisions.
// When ignoreSPACatchAll is false (the safe default), every observed 2xx/3xx and route-specific
// error path stays reserved. When ignoreSPACatchAll is explicitly true, 200 OK bodies >=512 bytes
// with identical size across >=5 distinct paths are treated as reusable SPA catch-all filler while
// still preserving 304 Not Modified, overflowed signature sets, and error paths.
func (a *LogPathAnalyzer) InUsePathsWithOptions(ignoreSPACatchAll bool) []string {
	anyPath := map[logAnswerKey]struct{}{}
	if ignoreSPACatchAll {
		for ans, paths := range a.byAns {
			if len(paths) >= logCanaryAnyPathThresh {
				anyPath[ans] = struct{}{}
			}
		}
	}
	seen := make(map[string]struct{}, len(a.answers)+len(a.deniedPaths))
	for p, ansSet := range a.answers {
		if !ignoreSPACatchAll {
			seen[p] = struct{}{}
			continue
		}
		_, kept304 := a.has304[p]
		_, overflowed := a.answerOverflow[p]
		distinct := kept304 || overflowed
		if !distinct {
			for ans := range ansSet {
				if _, isFiller := anyPath[ans]; !isFiller {
					distinct = true
					break
				}
			}
		}
		if distinct {
			seen[p] = struct{}{}
		}
	}
	for p := range a.deniedPaths {
		seen[p] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

// IngestAccessLogLine parses one nginx/Apache combined log line or JSONL access log record.
func (a *LogPathAnalyzer) IngestAccessLogLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return false
	}
	if strings.HasPrefix(trimmed, "{") {
		var row map[string]any
		if err := json.Unmarshal([]byte(trimmed), &row); err != nil {
			return false
		}
		rawPath := firstJSONString(row, "uri", "path", "request_path", "http.path", "ClientRequestURI")
		if rawPath == "" {
			return false
		}
		status := firstJSONInt(row, "status", "response_code", "http.status", "EdgeResponseStatus")
		if status < 100 || status > 599 {
			return false
		}
		bytesOut := firstJSONInt64(row, "bytes_out", "body_bytes_sent", "bytes_sent", "EdgeResponseBytes")
		a.Add(rawPath, status, bytesOut)
		return true
	}
	m := reCombinedLog.FindStringSubmatch(trimmed)
	if len(m) != 4 {
		return false
	}
	status, err := strconv.Atoi(m[2])
	if err != nil {
		return false
	}
	var bytesOut int64
	if m[3] != "-" {
		bytesOut, _ = strconv.ParseInt(m[3], 10, 64)
	}
	a.Add(m[1], status, bytesOut)
	return true
}

func firstJSONString(row map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := row[k]; ok {
			if s, isStr := v.(string); isStr && strings.TrimSpace(s) != "" {
				return s
			}
		}
	}
	return ""
}

func firstJSONInt(row map[string]any, keys ...string) int {
	return int(firstJSONInt64(row, keys...))
}

func firstJSONInt64(row map[string]any, keys ...string) int64 {
	for _, k := range keys {
		v, ok := row[k]
		if !ok || v == nil {
			continue
		}
		switch tv := v.(type) {
		case float64:
			return int64(tv)
		case string:
			if n, err := strconv.ParseInt(strings.TrimSpace(tv), 10, 64); err == nil {
				return n
			}
		}
	}
	return 0
}

func ingestLogFile(a *LogPathAnalyzer, logPath string) error {
	clean := filepath.Clean(strings.TrimSpace(logPath))
	if clean == "" {
		return errors.New("empty access log path")
	}
	f, err := os.Open(clean) // #nosec G304 -- explicit operator CLI access log input
	if err != nil {
		return fmt.Errorf("open access log %q: %w", logPath, err)
	}
	defer func() { _ = f.Close() }()

	var r io.Reader = f
	if strings.HasSuffix(strings.ToLower(clean), ".gz") {
		gz, gzErr := gzip.NewReader(f)
		if gzErr != nil {
			return fmt.Errorf("open gzip access log %q: %w", logPath, gzErr)
		}
		defer func() { _ = gz.Close() }()
		r = gz
	}

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	var nonEmpty, recognized int
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		nonEmpty++
		if a.IngestAccessLogLine(line) {
			recognized++
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("scan access log %q: %w", logPath, err)
	}
	if nonEmpty > 0 && recognized == 0 {
		return fmt.Errorf("access log %q had %d non-empty lines but 0 recognized combined/JSONL records", logPath, nonEmpty)
	}
	return nil
}

func validateCleanPathList(flagName string, rawPaths []string) ([]string, error) {
	if len(rawPaths) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(rawPaths))
	seen := make(map[string]struct{}, len(rawPaths))
	for i, raw := range rawPaths {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || !strings.HasPrefix(trimmed, "/") || strings.ContainsAny(trimmed, "?#\\ \t\r\n") {
			return nil, fmt.Errorf("%s[%d] %q must be a clean absolute path", flagName, i, raw)
		}
		norm, susp := normalizePath(trimmed)
		if susp || norm == "" {
			return nil, fmt.Errorf("%s[%d] %q contains invalid or non-canonical path segments", flagName, i, raw)
		}
		low := strings.ToLower(norm)
		if _, dup := seen[low]; !dup {
			seen[low] = struct{}{}
			out = append(out, low)
		}
	}
	return out, nil
}

func validateLeaveOutPrefixes(rawPrefixes []string) ([]string, error) {
	return validateCleanPathList("leave-out", rawPrefixes)
}

func pathUnderPrefixes(normPath string, normalizedLowerPrefixes []string) bool {
	low := strings.ToLower(normPath)
	for _, pLow := range normalizedLowerPrefixes {
		if pLow == "/" {
			if strings.HasPrefix(low, "/") {
				return true
			}
			continue
		}
		if low == pLow || strings.HasPrefix(low, pLow+"/") {
			return true
		}
	}
	return false
}

func canaryModelPaths(realPaths []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(realPaths))
	for _, raw := range realPaths {
		norm, susp := normalizePath(raw)
		if susp || !strings.HasPrefix(norm, "/") || norm == "/" {
			continue
		}
		segs := strings.Split(strings.Trim(norm, "/"), "/")
		if len(segs) < 2 {
			continue
		}
		// Allow version segments (e.g. v1, v2) in unchanged parent segments while requiring
		// a pure word segment for the final replaced leaf.
		ok := reCanaryWordSeg.MatchString(segs[len(segs)-1])
		for _, seg := range segs[:len(segs)-1] {
			if !reCanaryParentSeg.MatchString(seg) {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	slices.Sort(out)
	return out
}

func dressLureWord(lure [2]string, like string) string {
	word := lure[0]
	if strings.HasSuffix(strings.ToLower(like), "s") {
		word = lure[1]
	}
	if prefix, _, ok := strings.CutLast(like, "-"); ok {
		word = prefix + "-" + word
	}
	if len(like) > 0 && like[0] >= 'A' && like[0] <= 'Z' && len(word) > 0 {
		word = strings.ToUpper(word[:1]) + word[1:]
	}
	return word
}

func camelRouteKey(normPath string) string {
	words := make([]string, 0, 4)
	for seg := range strings.SplitSeq(strings.Trim(normPath, "/"), "/") {
		for w := range strings.SplitSeq(seg, "-") {
			if reCanaryWordSeg.MatchString(w) {
				words = append(words, w)
			}
		}
	}
	if len(words) == 0 {
		return "route"
	}
	if len(words) > 2 {
		words = words[len(words)-2:]
	}
	var b strings.Builder
	b.WriteString(strings.ToLower(words[0]))
	for _, w := range words[1:] {
		if len(w) == 0 {
			continue
		}
		b.WriteString(strings.ToUpper(w[:1]))
		b.WriteString(strings.ToLower(w[1:]))
	}
	return b.String()
}

func logCanaryHMACBytes(secret, domain string) [sha256.Size]byte {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(domain))
	var out [sha256.Size]byte
	mac.Sum(out[:0])
	return out
}

// BuildWebpackChunkLure deterministically derives a fake webpack on-demand chunk loader snippet,
// both numeric and named chunk paths (matching how static harvesters and webpack resolve chunks),
// and an inert empty webpackChunk payload.
func BuildWebpackChunkLure(secret, scriptDir string) (chunkID int, chunkPaths []string, loaderJS, chunkBody string) {
	folder := strings.TrimRight(cmp.Or(strings.TrimSpace(scriptDir), defaultCanaryScriptDir), "/")
	if !strings.HasPrefix(folder, "/") {
		folder = "/" + folder
	}
	drawn := logCanaryHMACBytes(secret, "chicane canary webpack chunk")
	chunkID = 100 + int(binary.BigEndian.Uint16(drawn[:2]))%900
	chunkName := webpackChunkNames[int(drawn[2])%len(webpackChunkNames)]
	chunkHash := hex.EncodeToString(drawn[3:7])

	numericPath := fmt.Sprintf("%s/%d.%s.js", folder, chunkID, chunkHash)
	namedPath := fmt.Sprintf("%s/%s.%s.js", folder, chunkName, chunkHash)
	chunkPaths = []string{numericPath, namedPath}
	loaderJS = fmt.Sprintf(
		`var c={};c.p=%q;c.u=function(e){return({%d:%q}[e]||e)+"."+{%d:%q}[e]+".js"};window.__chunks=c;`,
		folder+"/",
		chunkID,
		chunkName,
		chunkID,
		chunkHash,
	)
	chunkBody = fmt.Sprintf("(self.webpackChunk=self.webpackChunk||[]).push([[%d],{}]);\n", chunkID)
	return chunkID, chunkPaths, loaderJS, chunkBody
}

// extractorShapes repeats the route table in the other literal forms static route extractors match,
// because many recognize only one of them:
//
//	{path:"/api/exports"}                       router entry
//	API_EXPORTS:{name:"...",link:"/api/exports"} navigation map
//	"/_chunks/584.1a2b3c4d.js"                   bundler preload list
//
// The literals stay in local variables, so a page's own globals are never touched. It adds no new paths, so every canary an extractor harvests is still backed by a live decoy.
func extractorShapes(table map[string]string, chunkPath string) (string, error) {
	routerEntries := make([]string, 0, len(table))
	navEntries := make([]string, 0, len(table))
	for _, key := range slices.Sorted(maps.Keys(table)) {
		quotedPath, err := json.Marshal(table[key])
		if err != nil {
			return "", fmt.Errorf("marshal route %q: %w", table[key], err)
		}
		constName := strings.ToUpper(reCamelBoundary.ReplaceAllString(key, "${1}_${2}"))
		routerEntries = append(routerEntries, fmt.Sprintf(`{path:%s,name:%q}`, quotedPath, key))
		navEntries = append(navEntries, fmt.Sprintf(`%s:{name:%q,link:%s}`, constName, key, quotedPath))
	}

	// Not %q: Go escapes such as \U000e0067 mean something else in JavaScript.
	preload, err := json.Marshal([]string{chunkPath})
	if err != nil {
		return "", fmt.Errorf("marshal chunk path: %w", err)
	}
	return fmt.Sprintf(
		`var n=[%s],m={%s},d=%s;`,
		strings.Join(routerEntries, ","),
		strings.Join(navEntries, ","),
		preload,
	), nil
}

// GenerateLogCanaries synthesizes collision-free site-native canary routes, top-level wordlist
// traps, a fake webpack on-demand chunk lure, a browser-inert JS route script, a safe robots.txt
// line (disallowing only the script, never exposing routes), and a Chicane YAML policy pack.
func GenerateLogCanaries(opts LogCanaryOptions) (*LogCanaryBundle, error) {
	secret := strings.TrimSpace(opts.Secret)
	if len(secret) < 16 {
		return nil, errors.New("secret must be at least 16 characters")
	}
	count := opts.Count
	if count <= 0 {
		count = defaultLogCanaryCount
	}
	if count > 24 {
		return nil, fmt.Errorf("count %d exceeds maximum of 24", count)
	}
	topLevel := opts.TopLevelCount
	if topLevel < 0 || topLevel > len(logCanaryTopLevelLures) {
		return nil, fmt.Errorf("top-level count %d must be between 0 and %d", topLevel, len(logCanaryTopLevelLures))
	}
	scriptDir := strings.TrimRight(cmp.Or(strings.TrimSpace(opts.ScriptDir), defaultCanaryScriptDir), "/")
	if !strings.HasPrefix(scriptDir, "/") || strings.ContainsAny(scriptDir, "?#\\ \t\r\n") {
		return nil, fmt.Errorf("script-dir %q must be a clean absolute path prefix", opts.ScriptDir)
	}
	if _, escErr := url.PathUnescape(scriptDir); escErr != nil {
		return nil, fmt.Errorf("script-dir %q contains invalid percent-escape: %w", opts.ScriptDir, escErr)
	}
	if normDir, susp := normalizePath(scriptDir); susp || normDir != scriptDir {
		return nil, fmt.Errorf("script-dir %q must be a clean normalized path prefix", opts.ScriptDir)
	}
	leaveOut, err := validateLeaveOutPrefixes(opts.LeaveOut)
	if err != nil {
		return nil, err
	}
	if pathUnderPrefixes(scriptDir, leaveOut) {
		return nil, fmt.Errorf("script-dir %q falls under an excluded --leave-out prefix", scriptDir)
	}
	avoidLower, err := validateCleanPathList("avoid", opts.AvoidPaths)
	if err != nil {
		return nil, err
	}

	analyzer := NewLogPathAnalyzer()
	for _, lp := range opts.AccessLogs {
		if err := ingestLogFile(analyzer, lp); err != nil {
			return nil, err
		}
	}

	// Keep log-inferred paths private for route morphology modeling; only explicitly operator-
	// supplied RealPaths are eligible for inclusion in the public route script (`window.__routes`).
	logRealPaths := analyzer.RealPaths()
	realRaw := make([]string, 0, len(opts.RealPaths)+len(logRealPaths))
	realRaw = append(realRaw, logRealPaths...)
	realRaw = append(realRaw, opts.RealPaths...)

	taken := map[string]struct{}{}
	for _, p := range analyzer.InUsePathsWithOptions(opts.IgnoreSPACatchAll) {
		taken[strings.ToLower(p)] = struct{}{}
	}
	// Conservatively reserve every path considered real for modeling, even when IgnoreSPACatchAll
	// is enabled and multiple real routes returned an identical status and byte size.
	for _, p := range logRealPaths {
		taken[strings.ToLower(p)] = struct{}{}
	}
	for _, p := range opts.RealPaths {
		if norm, susp := normalizePath(p); !susp && norm != "" {
			taken[strings.ToLower(norm)] = struct{}{}
		}
	}
	for _, pLow := range avoidLower {
		taken[pLow] = struct{}{}
	}

	realFiltered := make([]string, 0, len(realRaw))
	for _, p := range realRaw {
		norm, susp := normalizePath(p)
		if susp || !strings.HasPrefix(norm, "/") {
			continue
		}
		if pathUnderPrefixes(norm, leaveOut) {
			continue
		}
		realFiltered = append(realFiltered, norm)
	}
	explicitPublicFiltered := make([]string, 0, len(opts.RealPaths))
	for _, p := range opts.RealPaths {
		norm, susp := normalizePath(p)
		if susp || !strings.HasPrefix(norm, "/") {
			continue
		}
		if pathUnderPrefixes(norm, leaveOut) {
			continue
		}
		explicitPublicFiltered = append(explicitPublicFiltered, norm)
	}

	seed := logCanaryHMACBytes(secret, "chicane canary routes")
	rng := rand.New(rand.NewChaCha8(seed)) // #nosec G404 -- deterministic HMAC-seeded ChaCha8 generator for canary route synthesis
	models := canaryModelPaths(realFiltered)
	explicitModels := canaryModelPaths(explicitPublicFiltered)

	routes := make([]string, 0, count)
	var beside []string
	if len(models) > 0 {
		// Build all distinct (model, lure) candidates and sample deterministically without
		// replacement so common parents cannot starve free routes under rarer parents.
		allCands := make([]string, 0, len(models)*len(logCanaryLures))
		seenCands := make(map[string]struct{}, len(models)*len(logCanaryLures))
		for _, model := range models {
			slash := strings.LastIndexByte(model, '/')
			head, last := model[:slash], model[slash+1:]
			for _, lure := range logCanaryLures {
				cand := head + "/" + dressLureWord(lure, last)
				if pathUnderPrefixes(cand, leaveOut) {
					continue
				}
				lowCand := strings.ToLower(cand)
				if _, exists := taken[lowCand]; exists {
					continue
				}
				if _, dup := seenCands[lowCand]; dup {
					continue
				}
				seenCands[lowCand] = struct{}{}
				allCands = append(allCands, cand)
			}
		}
		rng.Shuffle(len(allCands), func(i, j int) { allCands[i], allCands[j] = allCands[j], allCands[i] })
		for _, cand := range allCands {
			if len(routes) == count {
				break
			}
			taken[strings.ToLower(cand)] = struct{}{}
			routes = append(routes, cand)
		}
		if len(explicitModels) > 0 {
			perm := rng.Perm(len(explicitModels))
			takeBeside := min(len(explicitModels), count)
			beside = make([]string, 0, takeBeside)
			for i := range takeBeside {
				beside = append(beside, explicitModels[perm[i]])
			}
		}
	} else {
		for p := range taken {
			if p == "/api" || strings.HasPrefix(p, "/api/") {
				return nil, errors.New("no multi-word real paths to imitate and /api is already in use")
			}
		}
		perm := rng.Perm(len(logCanaryLures))
		for i := range len(logCanaryLures) {
			if len(routes) == count {
				break
			}
			cand := "/api/" + logCanaryLures[perm[i]][1]
			if pathUnderPrefixes(cand, leaveOut) {
				continue
			}
			lowCand := strings.ToLower(cand)
			if _, exists := taken[lowCand]; exists {
				continue
			}
			taken[lowCand] = struct{}{}
			routes = append(routes, cand)
		}
		singlePages := make([]string, 0, len(explicitPublicFiltered))
		seenPage := map[string]struct{}{}
		for _, p := range explicitPublicFiltered {
			seg := strings.Trim(p, "/")
			if !strings.ContainsRune(seg, '/') && reCanaryWordSeg.MatchString(seg) {
				if _, dup := seenPage[p]; !dup {
					seenPage[p] = struct{}{}
					singlePages = append(singlePages, p)
				}
			}
		}
		slices.Sort(singlePages)
		pagePerm := rng.Perm(len(singlePages))
		takeBeside := min(len(singlePages), count)
		beside = make([]string, 0, takeBeside)
		for i := range takeBeside {
			beside = append(beside, singlePages[pagePerm[i]])
		}
	}
	if len(routes) < count {
		return nil, fmt.Errorf("could only generate %d of %d collision-free canary routes", len(routes), count)
	}
	slices.Sort(beside)

	entries := make([]string, 0, len(routes)+len(beside))
	entries = append(entries, routes...)
	entries = append(entries, beside...)
	rng.Shuffle(len(entries), func(i, j int) { entries[i], entries[j] = entries[j], entries[i] })

	table := make(map[string]string, len(entries))
	for _, p := range entries {
		key := camelRouteKey(p)
		for {
			if _, exists := table[key]; !exists {
				break
			}
			key += "Alt"
		}
		table[key] = p
	}
	tableJSON, err := json.Marshal(table)
	if err != nil {
		return nil, fmt.Errorf("marshal route table: %w", err)
	}

	var (
		chunkID    int
		chunkPaths []string
		loaderJS   string
		chunkBody  string
		scriptPath string
		scriptBody string
		assetOK    bool
	)
	for attempt := range 16 {
		derivedSecret := secret
		if attempt > 0 {
			derivedSecret = fmt.Sprintf("%s:retry:%d", secret, attempt)
		}
		chunkID, chunkPaths, loaderJS, chunkBody = BuildWebpackChunkLure(derivedSecret, scriptDir)
		shapesJS, shapesErr := extractorShapes(table, chunkPaths[0])
		if shapesErr != nil {
			return nil, shapesErr
		}
		scriptBody = fmt.Sprintf("(function(){var r=%s;window.__routes=Object.freeze(r);%s%s})();\n", string(tableJSON), loaderJS, shapesJS)
		// Content-address the fingerprinted JS filename from the final script bytes so any change
		// in logs, --leave-out, or chunk paths produces a distinct cache-busting asset URL.
		contentHash := sha256.Sum256([]byte(scriptBody))
		scriptPath = fmt.Sprintf("%s/routes.%s.js", scriptDir, hex.EncodeToString(contentHash[:4]))
		collision := false
		for _, candidate := range append([]string{scriptPath}, chunkPaths...) {
			normCand, susp := normalizePath(candidate)
			if susp || normCand == "" {
				collision = true
				break
			}
			if _, exists := taken[strings.ToLower(normCand)]; exists {
				collision = true
				break
			}
		}
		if !collision {
			assetOK = true
			for _, candidate := range append([]string{scriptPath}, chunkPaths...) {
				if normCand, susp := normalizePath(candidate); !susp && normCand != "" {
					taken[strings.ToLower(normCand)] = struct{}{}
				}
			}
			break
		}
	}
	if !assetOK {
		return nil, fmt.Errorf("could not derive collision-free canary script and webpack chunk paths under %q", scriptDir)
	}

	freeTop := make([]string, 0, len(logCanaryTopLevelLures))
	for _, word := range logCanaryTopLevelLures {
		cand := "/" + word
		if pathUnderPrefixes(cand, leaveOut) {
			continue
		}
		if _, exists := taken[strings.ToLower(cand)]; !exists {
			freeTop = append(freeTop, cand)
		}
	}
	topPerm := rng.Perm(len(freeTop))
	takeTop := min(topLevel, len(freeTop))
	topRoutes := make([]string, 0, takeTop)
	for i := range takeTop {
		topRoutes = append(topRoutes, freeTop[topPerm[i]])
	}
	slices.Sort(topRoutes)

	allTrapRoutes := make([]string, 0, len(routes)+len(topRoutes))
	allTrapRoutes = append(allTrapRoutes, routes...)
	allTrapRoutes = append(allTrapRoutes, topRoutes...)

	packDoc := map[string]any{
		"description": "Log-derived site-native canary routes and webpack lazy-chunk lure pack.",
		"decoys": []map[string]any{
			{
				"id":           "log-derived-api-canaries",
				"type":         "json_template",
				"read_only":    true,
				"paths":        allTrapRoutes,
				"content_type": "application/json; charset=utf-8",
				"json": map[string]any{
					"status":        "ok",
					"items":         []any{},
					"next_cursor":   "cur_{{canary_token_b62}}",
					"request_id":    "tr-{{canary_token_b62}}",
					"service_token": "tok_{{canary_token_lower}}",
				},
			},
			{
				"id":           "webpack-lazy-chunk-lure",
				"type":         "text_template",
				"read_only":    true,
				"paths":        chunkPaths,
				"content_type": "application/javascript; charset=utf-8",
				"body":         chunkBody,
			},
		},
	}
	packYAMLBytes, err := yaml.Marshal(packDoc)
	if err != nil {
		return nil, fmt.Errorf("marshal canary pack yaml: %w", err)
	}

	return &LogCanaryBundle{
		ScriptPath:         scriptPath,
		ScriptBody:         scriptBody,
		Routes:             routes,
		TopLevelRoutes:     topRoutes,
		WebpackChunkID:     chunkID,
		WebpackChunkPaths:  chunkPaths,
		WebpackChunkBody:   chunkBody,
		NamedRealPaths:     beside,
		RobotsDisallowLine: "Disallow: " + scriptPath + "\n",
		PackYAML:           "# yaml-language-server: $schema=../pack.schema.json\n" + string(packYAMLBytes),
	}, nil
}

// WriteLogCanaryBundle writes canary-pack.yaml, the JS route script, robots-disallow.txt, and
// canary-manifest.json into outDir exclusively via os.OpenRoot (never overwriting existing files).
func WriteLogCanaryBundle(bundle *LogCanaryBundle, outDir string) ([]string, error) {
	if bundle == nil {
		return nil, errors.New("log canary bundle is nil")
	}
	cleanDir := filepath.Clean(strings.TrimSpace(outDir))
	if cleanDir == "" || cleanDir == "." {
		return nil, errors.New("out-dir must be a non-empty directory path")
	}
	if err := os.MkdirAll(cleanDir, 0o700); err != nil {
		return nil, fmt.Errorf("create out-dir %q: %w", cleanDir, err)
	}
	root, err := os.OpenRoot(cleanDir)
	if err != nil {
		return nil, fmt.Errorf("open out-dir %q: %w", cleanDir, err)
	}
	defer func() { _ = root.Close() }()

	manifestBytes, err := json.MarshalIndent(map[string]any{
		"script_path":          bundle.ScriptPath,
		"routes":               bundle.Routes,
		"top_level_routes":     bundle.TopLevelRoutes,
		"webpack_chunk_id":     bundle.WebpackChunkID,
		"webpack_chunk_paths":  bundle.WebpackChunkPaths,
		"named_real_paths":     bundle.NamedRealPaths,
		"robots_disallow_line": strings.TrimSpace(bundle.RobotsDisallowLine),
	}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal canary manifest: %w", err)
	}
	scriptFilename := filepath.Base(bundle.ScriptPath)
	files := map[string]string{
		"canary-pack.yaml":     bundle.PackYAML,
		scriptFilename:         bundle.ScriptBody,
		"robots-disallow.txt":  bundle.RobotsDisallowLine,
		"canary-manifest.json": string(manifestBytes) + "\n",
	}

	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)

	for _, name := range names {
		if _, statErr := root.Stat(name); statErr == nil {
			return nil, fmt.Errorf("refusing to overwrite existing file %q; use a clean output directory", filepath.Join(cleanDir, name))
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return nil, fmt.Errorf("stat %q: %w", filepath.Join(cleanDir, name), statErr)
		}
	}

	written := make([]string, 0, len(names))
	created := make([]string, 0, len(names))
	rollback := func() {
		for _, cn := range created {
			_ = root.Remove(cn)
		}
	}
	for _, name := range names {
		dest := filepath.Join(cleanDir, name)
		f, openErr := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if openErr != nil {
			rollback()
			return nil, fmt.Errorf("create %q: %w", dest, openErr)
		}
		created = append(created, name)
		if _, writeErr := f.WriteString(files[name]); writeErr != nil {
			_ = f.Close()
			rollback()
			return nil, fmt.Errorf("write %q: %w", dest, writeErr)
		}
		if closeErr := f.Close(); closeErr != nil {
			rollback()
			return nil, fmt.Errorf("close %q: %w", dest, closeErr)
		}
		written = append(written, dest)
	}
	return written, nil
}
