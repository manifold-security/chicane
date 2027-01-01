package processor

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"strings"
)

var (
	canaryGHPPlaceholder      = []byte("{{canary_ghp}}")
	canaryNPMPlaceholder      = []byte("{{canary_npm}}")
	canaryStripePlaceholder   = []byte("{{canary_stripe}}")
	canaryGitLabPlaceholder   = []byte("{{canary_gitlab}}")
	canaryGooglePlaceholder   = []byte("{{canary_google}}")
	canarySlackPlaceholder    = []byte("{{canary_slack}}")
	canarySendGridPlaceholder = []byte("{{canary_sendgrid}}")
)

type providerCanarySpec struct {
	placeholder []byte
	domainTag   string
	format      func(s *Server, bareHex, domainTag string) string
}

var providerCanarySpecs = []providerCanarySpec{
	{canaryGHPPlaceholder, "canary:ghp", (*Server).formatProviderCanaryGHP},
	{canaryNPMPlaceholder, "canary:npm", (*Server).formatProviderCanaryNPM},
	{canaryStripePlaceholder, "canary:stripe", (*Server).formatProviderCanaryStripe},
	{canaryGitLabPlaceholder, "canary:gitlab", (*Server).formatProviderCanaryGitLab},
	{canaryGooglePlaceholder, "canary:google", (*Server).formatProviderCanaryGoogle},
	{canarySlackPlaceholder, "canary:slack", (*Server).formatProviderCanarySlack},
	{canarySendGridPlaceholder, "canary:sendgrid", (*Server).formatProviderCanarySendGrid},
}

func hasAnyProviderCanaryPlaceholder(tmpl []byte) bool {
	if !bytes.Contains(tmpl, []byte("{{canary_")) {
		return false
	}
	for _, spec := range providerCanarySpecs {
		if bytes.Contains(tmpl, spec.placeholder) {
			return true
		}
	}
	return false
}

// derivedB62 deterministically derives n Base62 characters from keyed HMAC output so every
// non-canary prefix/filler byte in a synthetic provider token is uniform and session-bound.
func (s *Server) derivedB62(domain, seed string, n int) string {
	out := make([]byte, n)
	var block [32]byte
	for i := range n {
		if i%32 == 0 {
			block = s.hmacBytes(domain, []byte(seed+"#"+string(rune('0'+i/32))))
		}
		out[i] = opaqueB62Alphabet[int(block[i%32])%len(opaqueB62Alphabet)]
	}
	return string(out)
}

func (s *Server) derivedDigits(domain, seed string, n int) string {
	out := make([]byte, n)
	block := s.hmacBytes(domain, []byte(seed))
	for i := range n {
		d := int(block[i%len(block)]) % 10
		if i == 0 && d == 0 {
			d = 1
		}
		out[i] = byte('0' + d)
	}
	return string(out)
}

func encodeCRC32Base62(body string) string {
	sum := crc32.ChecksumIEEE([]byte(body))
	var dst [6]byte
	encodeB62Fixed6(uint64(sum), dst[:])
	return string(dst[:])
}

func verifyCRC32Base62(body, got string) bool {
	if len(got) != 6 {
		return false
	}
	return encodeCRC32Base62(body) == got
}

// formatProviderCanaryGHP formats a 40-char GitHub classic PAT (ghp_ + 30 Base62 + 6-char IEEE
// CRC32 Base62 checksum) carrying the 20-char keyed opaque Base62 canary seal at bytes [10:30].
func (s *Server) formatProviderCanaryGHP(bareHex, domainTag string) string {
	core := s.encodeOpaqueB62Canary(bareHex, domainTag, false)
	if len(core) != canaryOpaqueB62Len {
		return "ghp_" + bareHex
	}
	body30 := s.derivedB62("canary:prov:ghp", bareHex, 10) + core
	return "ghp_" + body30 + encodeCRC32Base62(body30)
}

// formatProviderCanaryNPM formats a 40-char npm access token (npm_ + 30 Base62 + 6-char IEEE
// CRC32 Base62 checksum) carrying the 20-char keyed opaque Base62 canary seal at bytes [10:30].
func (s *Server) formatProviderCanaryNPM(bareHex, domainTag string) string {
	core := s.encodeOpaqueB62Canary(bareHex, domainTag, false)
	if len(core) != canaryOpaqueB62Len {
		return "npm_" + bareHex
	}
	body30 := s.derivedB62("canary:prov:npm", bareHex, 10) + core
	return "npm_" + body30 + encodeCRC32Base62(body30)
}

// formatProviderCanaryStripe formats a 32-char Stripe live secret key (sk_live_ + 24 Base62)
// carrying the 20-char keyed opaque Base62 canary seal at the tail.
func (s *Server) formatProviderCanaryStripe(bareHex, domainTag string) string {
	core := s.encodeOpaqueB62Canary(bareHex, domainTag, false)
	if len(core) != canaryOpaqueB62Len {
		return "sk_live_" + bareHex
	}
	return "sk_live_" + s.derivedB62("canary:prov:stripe", bareHex, 4) + core
}

// formatProviderCanaryGitLab formats a 26-char GitLab PAT (glpat- + 20 Base62).
func (s *Server) formatProviderCanaryGitLab(bareHex, domainTag string) string {
	core := s.encodeOpaqueB62Canary(bareHex, domainTag, false)
	if len(core) != canaryOpaqueB62Len {
		return "glpat-" + bareHex
	}
	return "glpat-" + core
}

// formatProviderCanaryGoogle formats a 39-char Google API key (AIzaSy + 33 chars)
// carrying the 20-char keyed opaque Base62 canary seal at bytes [13:33].
func (s *Server) formatProviderCanaryGoogle(bareHex, domainTag string) string {
	core := s.encodeOpaqueB62Canary(bareHex, domainTag, false)
	if len(core) != canaryOpaqueB62Len {
		return "AIzaSy" + bareHex
	}
	return "AIzaSy" + s.derivedB62("canary:prov:google", bareHex, 13) + core
}

// formatProviderCanarySlack formats a Slack bot token (xoxb-<12d>-<13d>-<24b62>)
// carrying the 20-char keyed opaque Base62 canary seal at the tail.
func (s *Server) formatProviderCanarySlack(bareHex, domainTag string) string {
	core := s.encodeOpaqueB62Canary(bareHex, domainTag, false)
	if len(core) != canaryOpaqueB62Len {
		return "xoxb-100000000000-2000000000000-" + bareHex
	}
	p1 := s.derivedDigits("canary:prov:slack:1", bareHex, 12)
	p2 := s.derivedDigits("canary:prov:slack:2", bareHex, 13)
	return "xoxb-" + p1 + "-" + p2 + "-" + s.derivedB62("canary:prov:slack:3", bareHex, 4) + core
}

// formatProviderCanarySendGrid formats a SendGrid API key (SG.<22b62>.<43b62>)
// carrying the 20-char keyed opaque Base62 canary seal at the tail.
func (s *Server) formatProviderCanarySendGrid(bareHex, domainTag string) string {
	core := s.encodeOpaqueB62Canary(bareHex, domainTag, false)
	if len(core) != canaryOpaqueB62Len {
		return "SG." + bareHex + "." + bareHex
	}
	keyID := s.derivedB62("canary:prov:sg:id", bareHex, 22)
	secHead := s.derivedB62("canary:prov:sg:sec", bareHex, 23)
	return "SG." + keyID + "." + secHead + core
}

// extractProviderCanaries scans raw for realistic checksum-valid synthetic provider tokens
// (ghp_, npm_, sk_live_, AIzaSy, xoxb-, SG.) and decodes their embedded 20-char keyed Base62
// canary segments under the same bounded check budget and memo table as extractOpaqueB62Canaries.
// (glpat-<20b62> is already handled automatically by extractOpaqueB62Canaries.)
func (s *Server) extractProviderCanaries(
	raw string,
	source canarySource,
	checks *int,
	limit int,
	memo *map[string]string,
	emit func(tok string, source canarySource, isUUID bool),
) {
	if s == nil || len(raw) < 26 {
		return
	}
	tryCore := func(seg string) {
		if len(seg) != canaryOpaqueB62Len {
			return
		}
		if memo != nil && *memo != nil {
			if cachedTok, seen := (*memo)[seg]; seen {
				if cachedTok != "" {
					emit(cachedTok, source, false)
				}
				return
			}
		}
		if checks != nil {
			if *checks >= limit {
				return
			}
			*checks++
		}
		tok, ok := s.decodeOpaqueB62Canary(seg)
		if memo != nil {
			if *memo == nil {
				*memo = make(map[string]string, 8)
			}
			if ok {
				(*memo)[seg] = tok
			} else {
				(*memo)[seg] = ""
			}
		}
		if ok {
			emit(tok, source, false)
		}
	}

	// Scan ghp_ and npm_ (prefix 4 + 30 body + 6 CRC32 = 40 chars).
	for _, pfx := range [...]string{"ghp_", "npm_"} {
		off := 0
		for off < len(raw) {
			idx := strings.Index(raw[off:], pfx)
			if idx < 0 {
				break
			}
			pos := off + idx
			off = pos + len(pfx)
			if pos+40 > len(raw) {
				break
			}
			if pos > 0 && isASCIIAlphaNum(raw[pos-1]) {
				continue
			}
			if pos+40 < len(raw) && isASCIIAlphaNum(raw[pos+40]) {
				continue
			}
			body30 := raw[pos+4 : pos+34]
			chk6 := raw[pos+34 : pos+40]
			if !isAllASCIIAlphaNum(body30) || !isAllASCIIAlphaNum(chk6) {
				continue
			}
			if !verifyCRC32Base62(body30, chk6) {
				continue
			}
			tryCore(body30[10:30])
		}
	}

	// Scan sk_live_ (8 + 24 = 32 chars).
	for off := 0; off < len(raw); {
		idx := strings.Index(raw[off:], "sk_live_")
		if idx < 0 {
			break
		}
		pos := off + idx
		off = pos + 8
		if pos+32 > len(raw) {
			break
		}
		if pos > 0 && isASCIIAlphaNum(raw[pos-1]) {
			continue
		}
		if pos+32 < len(raw) && isASCIIAlphaNum(raw[pos+32]) {
			continue
		}
		tail := raw[pos+8 : pos+32]
		if !isAllASCIIAlphaNum(tail) {
			continue
		}
		tryCore(tail[4:24])
	}

	// Scan AIzaSy (6 + 33 = 39 chars).
	for off := 0; off < len(raw); {
		idx := strings.Index(raw[off:], "AIzaSy")
		if idx < 0 {
			break
		}
		pos := off + idx
		off = pos + 6
		if pos+39 > len(raw) {
			break
		}
		if pos > 0 && isASCIIAlphaNum(raw[pos-1]) {
			continue
		}
		if pos+39 < len(raw) && isASCIIAlphaNum(raw[pos+39]) {
			continue
		}
		core := raw[pos+19 : pos+39]
		if !isAllASCIIAlphaNum(core) {
			continue
		}
		tryCore(core)
	}

	// Scan xoxb-<12d>-<13d>-<24b62> (total 56 chars).
	for off := 0; off < len(raw); {
		idx := strings.Index(raw[off:], "xoxb-")
		if idx < 0 {
			break
		}
		pos := off + idx
		off = pos + 5
		if pos+56 > len(raw) {
			break
		}
		if raw[pos+17] != '-' || raw[pos+31] != '-' {
			continue
		}
		if pos+56 < len(raw) && isASCIIAlphaNum(raw[pos+56]) {
			continue
		}
		tail := raw[pos+32 : pos+56]
		if !isAllASCIIAlphaNum(tail) {
			continue
		}
		tryCore(tail[4:24])
	}

	// Scan SG.<22b62>.<43b62> (total 69 chars).
	for off := 0; off < len(raw); {
		idx := strings.Index(raw[off:], "SG.")
		if idx < 0 {
			break
		}
		pos := off + idx
		off = pos + 3
		if pos+69 > len(raw) {
			break
		}
		if raw[pos+25] != '.' {
			continue
		}
		if pos+69 < len(raw) && isASCIIAlphaNum(raw[pos+69]) {
			continue
		}
		core := raw[pos+49 : pos+69]
		if !isAllASCIIAlphaNum(core) {
			continue
		}
		tryCore(core)
	}
}

func isAllASCIIAlphaNum(s string) bool {
	for i := range len(s) {
		if !isASCIIAlphaNum(s[i]) {
			return false
		}
	}
	return len(s) > 0
}

// Keep binary import used cleanly across build configurations.
var _ = binary.BigEndian
