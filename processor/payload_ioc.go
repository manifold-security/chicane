package processor

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/hashicorp/golang-lru/v2/simplelru"
)

const (
	maxPayloadIOCScanBytes         = 64 << 10
	maxPayloadIOCLayerBytes        = 64 << 10
	maxPayloadIOCTotalDecodedBytes = 128 << 10
	maxPayloadIOCDecodeOps         = 24
	maxPayloadIOCLayers            = 3
	maxPayloadIOCsPerKind          = 16
	maxTrackedPayloadIOCs          = 2048
	defaultPayloadIOCTTL           = 24 * time.Hour
	walletMiningContextSpan        = 160
)

var (
	rePayloadURL        = regexp.MustCompile(`(?i)\b(?:https?|ftp|stratum\+tcp|stratum\+ssl)://(?:\[[0-9a-fA-F:]+\]|[^\s"'<>\\)\]}]{2,256})(?::\d{1,5})?(?:/[^\s"'<>\\)\]}]{0,256})?`)
	rePayloadIPPort     = regexp.MustCompile(`\b((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?\b`)
	rePayloadBase64Run  = regexp.MustCompile(`[A-Za-z0-9+/]{32,}={0,2}`)
	rePayloadPSEncCmd   = regexp.MustCompile(`(?i)(?:-e(?:nc(?:odedcommand)?)?)\s+["']?([A-Za-z0-9+/]{24,}={0,2})["']?`)
	reWalletMonero      = regexp.MustCompile(`\b[48][1-9A-HJ-NP-Za-km-z]{94}(?:[1-9A-HJ-NP-Za-km-z]{11})?\b`)
	reWalletBTCBech32   = regexp.MustCompile(`\bbc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{25,60}\b`)
	reWalletBTCLegacy   = regexp.MustCompile(`\b[13][1-9A-HJ-NP-Za-km-z]{25,34}\b`)
	reWalletETH         = regexp.MustCompile(`\b0x[0-9a-fA-F]{40}\b`)
	reMiningContextHint = regexp.MustCompile(`(?i)\b(?:stratum|xmrig|pool|mining|miner|ethash|randomx|monero|donate-level|wallet)\b`)
	reDownloadCmdHint   = regexp.MustCompile(`(?i)\b(?:curl|wget|invoke-webrequest|invoke-restmethod|certutil|bitsadmin|downloadstring|downloadfile)\b`)
)

// benignIOCDomains lists common infrastructure, package, and XML schema hosts excluded from
// attacker callback URL IOC feeds so script dependencies never pollute threat intelligence.
var benignIOCDomains = map[string]struct{}{
	"github.com":                {},
	"raw.githubusercontent.com": {},
	"npmjs.org":                 {},
	"registry.npmjs.org":        {},
	"pypi.org":                  {},
	"files.pythonhosted.org":    {},
	"golang.org":                {},
	"proxy.golang.org":          {},
	"ubuntu.com":                {},
	"debian.org":                {},
	"microsoft.com":             {},
	"schemas.microsoft.com":     {},
	"schemas.xmlsoap.org":       {},
	"w3.org":                    {},
	"www.w3.org":                {},
	"cloudflare.com":            {},
	"1.1.1.1":                   {},
	"8.8.8.8":                   {},
	"api.ipify.org":             {},
	"ifconfig.me":               {},
	"icanhazip.com":             {},
	"localhost":                 {},
}

// PayloadIOCReport holds read-only, zero-execution threat intelligence extracted from a flagged
// uploaded file, webshell, or exploit request body. Raw attacker bytes are never retained.
type PayloadIOCReport struct {
	SHA256           string    `json:"sha256"`
	Size             int       `json:"size"`
	ScriptKind       string    `json:"script_kind,omitempty"`
	DecodedLayers    int       `json:"decoded_layers,omitempty"`
	URLs             []string  `json:"urls,omitempty"`
	IPs              []string  `json:"ips,omitempty"`
	Wallets          []string  `json:"wallets,omitempty"`
	AttackTechniques []string  `json:"attack_techniques,omitempty"`
	Policy           string    `json:"policy,omitempty"`
	FirstSeen        time.Time `json:"first_seen"`
	LastSeen         time.Time `json:"last_seen"`
	Count            int64     `json:"count"`
}

type payloadIOCStore struct {
	mu      sync.Mutex
	entries *simplelru.LRU[string, *PayloadIOCReport]
}

func newPayloadIOCStore() *payloadIOCStore {
	lru, err := simplelru.NewLRU[string, *PayloadIOCReport](maxTrackedPayloadIOCs, nil)
	if err != nil {
		panic("newPayloadIOCStore: " + err.Error())
	}
	return &payloadIOCStore{entries: lru}
}

func (st *payloadIOCStore) Record(rep PayloadIOCReport, now time.Time) {
	if st == nil || rep.SHA256 == "" {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if cur, ok := st.entries.Get(rep.SHA256); ok {
		cur.LastSeen = now
		cur.Count++
		for _, u := range rep.URLs {
			cur.URLs = appendBoundedUnique(cur.URLs, u, maxPayloadIOCsPerKind)
		}
		for _, ip := range rep.IPs {
			cur.IPs = appendBoundedUnique(cur.IPs, ip, maxPayloadIOCsPerKind)
		}
		for _, w := range rep.Wallets {
			cur.Wallets = appendBoundedUnique(cur.Wallets, w, maxPayloadIOCsPerKind)
		}
		for _, t := range rep.AttackTechniques {
			cur.AttackTechniques = appendBoundedUnique(cur.AttackTechniques, t, maxPayloadIOCsPerKind)
		}
		return
	}
	cp := rep
	cp.FirstSeen = now
	cp.LastSeen = now
	cp.Count = 1
	st.entries.Add(rep.SHA256, &cp)
}

func (st *payloadIOCStore) Snapshot(now time.Time) []PayloadIOCReport {
	if st == nil {
		return nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	keys := st.entries.Keys()
	out := make([]PayloadIOCReport, 0, len(keys))
	for _, k := range keys {
		rep, ok := st.entries.Peek(k)
		if !ok || rep == nil || now.Sub(rep.LastSeen) > defaultPayloadIOCTTL {
			continue
		}
		cp := *rep
		cp.URLs = slices.Clone(rep.URLs)
		cp.IPs = slices.Clone(rep.IPs)
		cp.Wallets = slices.Clone(rep.Wallets)
		cp.AttackTechniques = slices.Clone(rep.AttackTechniques)
		out = append(out, cp)
	}
	return out
}

// InspectPayloadIOCs performs bounded, zero-execution static IOC extraction across up to 3
// encoded layers (PowerShell UTF-16LE -EncodedCommand, base64, zlib/deflate, percent-encoding)
// without storing or executing attacker bytes.
func InspectPayloadIOCs(raw []byte, filename, personaDomain string) PayloadIOCReport {
	sum := sha256.Sum256(raw)
	rep := PayloadIOCReport{
		SHA256:     hex.EncodeToString(sum[:]),
		Size:       len(raw),
		ScriptKind: detectPayloadScriptKind(filename, raw),
	}
	if len(raw) == 0 {
		return rep
	}
	scan := raw
	if len(scan) > maxPayloadIOCScanBytes {
		scan = scan[:maxPayloadIOCScanBytes]
	}

	texts := make([]string, 0, maxPayloadIOCLayers+1)
	if !bytes.ContainsRune(scan, 0) {
		texts = append(texts, string(scan))
	} else {
		texts = append(texts, extractPrintableASCIIRuns(scan))
	}

	layers := decodePayloadLayers(texts[0], maxPayloadIOCLayers)
	rep.DecodedLayers = len(layers)
	texts = append(texts, layers...)

	combined := strings.Join(texts, "\n")
	normPersona := strings.ToLower(strings.TrimSpace(personaDomain))

	// Extract callback URLs (origin + path only; strip credentials, query, fragment).
	for _, rawU := range rePayloadURL.FindAllString(combined, -1) {
		if len(rep.URLs) >= maxPayloadIOCsPerKind {
			break
		}
		cleaned, ok := sanitizeExtractedCallbackURL(rawU, normPersona)
		if ok {
			rep.URLs = appendBoundedUnique(rep.URLs, cleaned, maxPayloadIOCsPerKind)
		}
	}

	// Extract external IPv4 addresses (optionally with port), skipping private/reserved ranges.
	for _, m := range rePayloadIPPort.FindAllStringSubmatch(combined, -1) {
		if len(rep.IPs) >= maxPayloadIOCsPerKind {
			break
		}
		addr, err := netip.ParseAddr(m[1])
		if err != nil || !isPublicRoutableAddr(addr) {
			continue
		}
		entry := addr.String()
		if m[2] != "" {
			entry += ":" + m[2]
		}
		rep.IPs = appendBoundedUnique(rep.IPs, entry, maxPayloadIOCsPerKind)
	}

	// Extract crypto-miner wallet addresses (checking context around each match span).
	for _, w := range reWalletMonero.FindAllString(combined, maxPayloadIOCsPerKind) {
		rep.Wallets = appendBoundedUnique(rep.Wallets, "xmr:"+w, maxPayloadIOCsPerKind)
	}
	for _, w := range reWalletBTCBech32.FindAllString(combined, maxPayloadIOCsPerKind) {
		rep.Wallets = appendBoundedUnique(rep.Wallets, "btc:"+w, maxPayloadIOCsPerKind)
	}
	for _, loc := range reWalletBTCLegacy.FindAllStringIndex(combined, -1) {
		if len(rep.Wallets) >= maxPayloadIOCsPerKind {
			break
		}
		if hasMiningContextAtSpan(combined, loc[0], loc[1]) {
			rep.Wallets = appendBoundedUnique(rep.Wallets, "btc:"+combined[loc[0]:loc[1]], maxPayloadIOCsPerKind)
		}
	}
	for _, loc := range reWalletETH.FindAllStringIndex(combined, -1) {
		if len(rep.Wallets) >= maxPayloadIOCsPerKind {
			break
		}
		if hasMiningContextAtSpan(combined, loc[0], loc[1]) {
			rep.Wallets = appendBoundedUnique(rep.Wallets, "eth:"+combined[loc[0]:loc[1]], maxPayloadIOCsPerKind)
		}
	}

	rep.AttackTechniques = classifyPayloadAttackTechniques(rep.ScriptKind, combined, len(rep.Wallets) > 0)
	return rep
}

func detectPayloadScriptKind(filename string, raw []byte) string {
	ext := strings.ToLower(path.Ext(strings.ReplaceAll(strings.TrimSpace(filename), `\`, "/")))
	switch ext {
	case ".ps1", ".psm1", ".psd1":
		return "powershell"
	case ".bat", ".cmd":
		return "batch"
	case ".sh", ".bash", ".zsh":
		return "shell"
	case ".php", ".phtml", ".php5", ".ashx", ".aspx", ".asmx", ".jsp", ".jspx":
		return "webshell"
	case ".js", ".mjs", ".cjs":
		return "javascript"
	case ".py":
		return "python"
	case ".vbs", ".hta":
		return "wsh"
	}
	trim := bytes.TrimSpace(raw)
	switch {
	case bytes.HasPrefix(trim, []byte("#!")):
		return "shebang"
	case bytes.HasPrefix(trim, []byte("<?php")) || bytes.HasPrefix(trim, []byte("<%@")):
		return "webshell"
	case bytes.HasPrefix(trim, []byte("\x7fELF")):
		return "elf"
	case bytes.HasPrefix(trim, []byte("MZ")):
		return "pe"
	}
	return ""
}

func extractPrintableASCIIRuns(raw []byte) string {
	var b strings.Builder
	var cur []byte
	flush := func() {
		if len(cur) >= 6 {
			b.Write(cur)
			b.WriteByte('\n')
		}
		cur = cur[:0]
	}
	for _, ch := range raw {
		if ch >= 0x20 && ch <= 0x7e {
			cur = append(cur, ch)
		} else {
			flush()
		}
	}
	flush()
	return b.String()
}

func decodePayloadLayers(initial string, maxLayers int) []string {
	var out []string
	seen := map[string]struct{}{initial: {}}
	frontier := []string{initial}
	decodeOps := 0
	totalDecodedBytes := 0

	tryAdd := func(candidate string, next *[]string) bool {
		if candidate == "" || totalDecodedBytes >= maxPayloadIOCTotalDecodedBytes {
			return false
		}
		rem := maxPayloadIOCTotalDecodedBytes - totalDecodedBytes
		if len(candidate) > rem {
			candidate = candidate[:rem]
		}
		if _, dup := seen[candidate]; dup {
			return false
		}
		seen[candidate] = struct{}{}
		totalDecodedBytes += len(candidate)
		out = append(out, candidate)
		*next = append(*next, candidate)
		return true
	}

	for layer := 0; layer < maxLayers && len(frontier) > 0 && decodeOps < maxPayloadIOCDecodeOps && totalDecodedBytes < maxPayloadIOCTotalDecodedBytes; layer++ {
		var next []string
		for _, src := range frontier {
			if decodeOps >= maxPayloadIOCDecodeOps || totalDecodedBytes >= maxPayloadIOCTotalDecodedBytes {
				break
			}
			// 1. Percent-decoded layer when dense escapes exist.
			if strings.Count(src, "%") >= 6 {
				decodeOps++
				if dec, err := url.QueryUnescape(src); err == nil && dec != src && isMostlyPrintableText(dec) {
					if len(dec) > maxPayloadIOCLayerBytes {
						dec = dec[:maxPayloadIOCLayerBytes]
					}
					tryAdd(dec, &next)
				}
			}
			// 2. PowerShell -EncodedCommand (UTF-16LE base64).
			for _, m := range rePayloadPSEncCmd.FindAllStringSubmatch(src, 4) {
				if decodeOps >= maxPayloadIOCDecodeOps || totalDecodedBytes >= maxPayloadIOCTotalDecodedBytes {
					break
				}
				if len(m[1]) > 4096 {
					continue
				}
				decodeOps++
				if dec, ok := decodeUTF16LEBase64(m[1]); ok {
					tryAdd(dec, &next)
				}
			}
			// 3. Base64 text or zlib/deflate-compressed stages.
			for _, b64 := range rePayloadBase64Run.FindAllString(src, 8) {
				if decodeOps >= maxPayloadIOCDecodeOps || totalDecodedBytes >= maxPayloadIOCTotalDecodedBytes {
					break
				}
				if len(b64) > 4096 {
					continue
				}
				decodeOps++
				decoded, err := base64.StdEncoding.DecodeString(b64)
				if err != nil || len(decoded) < 12 {
					continue
				}
				if len(decoded) > maxPayloadIOCLayerBytes {
					decoded = decoded[:maxPayloadIOCLayerBytes]
				}
				candidate := ""
				if isMostlyPrintableText(string(decoded)) {
					candidate = string(decoded)
				} else if u16, ok := decodeUTF16LEBytes(decoded); ok {
					candidate = u16
				} else if inf, ok := inflateBounded(decoded, min(maxPayloadIOCLayerBytes, maxPayloadIOCTotalDecodedBytes-totalDecodedBytes)); ok && isMostlyPrintableText(inf) {
					candidate = inf
				}
				tryAdd(candidate, &next)
			}
		}
		frontier = next
	}
	return out
}

func decodeUTF16LEBase64(b64 string) (string, bool) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", false
	}
	return decodeUTF16LEBytes(raw)
}

func decodeUTF16LEBytes(raw []byte) (string, bool) {
	if len(raw) < 8 || len(raw)%2 != 0 {
		return "", false
	}
	var b strings.Builder
	b.Grow(len(raw) / 2)
	printable := 0
	total := len(raw) / 2
	for i := 0; i < len(raw); i += 2 {
		u := binary.LittleEndian.Uint16(raw[i : i+2])
		if u == 0 || u > 0x7e {
			continue
		}
		ch := byte(u)
		if (ch >= 0x20 && ch <= 0x7e) || ch == '\n' || ch == '\r' || ch == '\t' {
			printable++
			b.WriteByte(ch)
		}
	}
	if total == 0 || printable*100/total < 80 {
		return "", false
	}
	return b.String(), true
}

func inflateBounded(raw []byte, limit int) (string, bool) {
	if len(raw) < 4 {
		return "", false
	}
	if zr, err := zlib.NewReader(bytes.NewReader(raw)); err == nil {
		defer func() { _ = zr.Close() }()
		if out, rErr := io.ReadAll(io.LimitReader(zr, int64(limit))); rErr == nil && len(out) >= 12 {
			return string(out), true
		}
	}
	fr := flate.NewReader(bytes.NewReader(raw))
	defer func() { _ = fr.Close() }()
	if out, rErr := io.ReadAll(io.LimitReader(fr, int64(limit))); rErr == nil && len(out) >= 12 {
		return string(out), true
	}
	return "", false
}

func isMostlyPrintableText(s string) bool {
	if len(s) < 8 || !utf8.ValidString(s) {
		return false
	}
	printable := 0
	for i := range len(s) {
		b := s[i]
		if (b >= 0x20 && b <= 0x7e) || b == '\n' || b == '\r' || b == '\t' {
			printable++
		}
	}
	return printable*100/len(s) >= 85
}

func sanitizeExtractedCallbackURL(rawU, personaDomain string) (string, bool) {
	trimmed := strings.TrimRight(strings.TrimSpace(rawU), ".,;:)'\"`")
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return "", false
	}
	if _, benign := benignIOCDomains[host]; benign {
		return "", false
	}
	if personaDomain != "" && (host == personaDomain || strings.HasSuffix(host, "."+personaDomain)) {
		return "", false
	}
	if strings.HasSuffix(host, ".example") || strings.HasSuffix(host, ".example.com") ||
		strings.HasSuffix(host, ".invalid") || strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".test") {
		return "", false
	}
	if addr, ipErr := netip.ParseAddr(host); ipErr == nil && !isPublicRoutableAddr(addr) {
		return "", false
	}
	// Strip userinfo, query, and fragment while preserving percent-encoding in the URL path
	// so encoded delimiters (%3F, %23, %5C) never become raw delimiters in telemetry or STIX.
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	if u.Path == "/" && u.RawPath == "" {
		u.Path = ""
	}
	return u.String(), true
}

func isPublicRoutableAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.WithZone("").Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	// Exclude CGNAT, "this network", benchmarking, IETF documentation, and reserved IPv4/IPv6 ranges.
	for _, pfx := range []string{
		"0.0.0.0/8",
		"100.64.0.0/10",
		"192.0.2.0/24",
		"198.18.0.0/15",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"240.0.0.0/4",
		"2001:db8::/32",
	} {
		if p, err := netip.ParsePrefix(pfx); err == nil && p.Contains(addr) {
			return false
		}
	}
	return true
}

func hasMiningContextAtSpan(text string, start, end int) bool {
	lo := max(0, start-walletMiningContextSpan)
	hi := min(len(text), end+walletMiningContextSpan)
	return reMiningContextHint.MatchString(text[lo:hi])
}

func classifyPayloadAttackTechniques(scriptKind, text string, hasWallet bool) []string {
	var out []string
	out = append(out, "T1190")
	switch scriptKind {
	case "webshell":
		out = append(out, "T1505.003")
	case "powershell":
		out = append(out, "T1059.001")
	case "batch":
		out = append(out, "T1059.003")
	case "shell", "shebang":
		out = append(out, "T1059.004")
	case "javascript":
		out = append(out, "T1059.007")
	case "wsh":
		out = append(out, "T1218.005")
	}
	if reDownloadCmdHint.MatchString(text) {
		out = appendBoundedUnique(out, "T1105", maxPayloadIOCsPerKind)
	}
	if hasWallet || reMiningContextHint.MatchString(text) {
		out = appendBoundedUnique(out, "T1496", maxPayloadIOCsPerKind)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// PayloadIOCSnapshot aggregates bounded zero-execution payload IOC reports across all Router policies.
func (r *Router) PayloadIOCSnapshot() []PayloadIOCReport {
	if r == nil {
		return nil
	}
	now := time.Now().UTC()
	var out []PayloadIOCReport
	for _, srv := range r.servers {
		if srv == nil || srv.payloadIOCs == nil {
			continue
		}
		out = append(out, srv.payloadIOCs.Snapshot(now)...)
	}
	return out
}
