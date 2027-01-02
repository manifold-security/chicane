package policylearn

import (
	"path"
	"slices"
	"strings"
)

const (
	maxPathLen     = 160
	maxPathSegs    = 10
	maxSegmentLen  = 40
	idPlaceholder  = "{id}"
	maxRawPathScan = 2048
)

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isUpper(c byte) bool { return c >= 'A' && c <= 'Z' }
func isLower(c byte) bool { return c >= 'a' && c <= 'z' }

func isHex(c byte) bool {
	return isDigit(c) || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// safeSegment reports whether seg holds only characters allowed into learned paths.
func safeSegment(seg string) bool {
	if seg == "" || seg == "." || strings.Contains(seg, "..") {
		return false
	}
	for i := range len(seg) {
		c := seg[i]
		if !isAlnum(c) && c != '.' && c != '_' && c != '-' && c != '~' {
			return false
		}
	}
	return true
}

// safePath is the final gate for any learned path written into YAML.
func safePath(p string, allowTemplate bool) bool {
	if p == "/" {
		return true
	}
	if len(p) < 2 || len(p) > maxPathLen || p[0] != '/' {
		return false
	}
	n := 0
	for seg := range strings.SplitSeq(p[1:], "/") {
		n++
		if n > maxPathSegs {
			return false
		}
		if allowTemplate && seg == idPlaceholder {
			continue
		}
		if len(seg) > maxSegmentLen || !safeSegment(seg) {
			return false
		}
	}
	return true
}

func splitPath(p string) []string {
	if p == "/" || p == "" {
		return nil
	}
	return strings.Split(strings.TrimPrefix(p, "/"), "/")
}

func joinPath(segs []string) string {
	return "/" + strings.Join(segs, "/")
}

// templatePath turns a normalized request path into a route template. Segments that look
// like identifiers, emails, tokens or free text become {id}. ok is false when the path is
// too long or too deep to keep.
func templatePath(p string) (tmpl string, masked, ok bool) {
	if p == "/" {
		return "/", false, true
	}
	if len(p) < 2 || p[0] != '/' || len(p) > maxRawPathScan {
		return "", false, false
	}
	segs := strings.Split(p[1:], "/")
	if len(segs) > maxPathSegs {
		return "", false, false
	}
	prev := ""
	for i, seg := range segs {
		if seg == "" {
			return "", false, false
		}
		if !safeSegment(seg) || looksLikeID(seg) || followsSecretSegment(prev, seg) {
			segs[i] = idPlaceholder
			masked = true
		}
		prev = seg
	}
	tmpl = joinPath(segs)
	if len(tmpl) > maxPathLen {
		return "", false, false
	}
	return tmpl, masked, true
}

// followsSecretSegment masks whatever comes after a segment that usually introduces a
// one-time secret, such as /reset-password/<code> or /invite/<code>.
func followsSecretSegment(prev, seg string) bool {
	if prev == "" || len(seg) < 6 {
		return false
	}
	switch strings.ToLower(prev) {
	case "reset", "reset-password", "reset_password", "password-reset", "password_reset",
		"invite", "invites", "invitation", "invitations", "token", "tokens", "verify",
		"verification", "confirm", "confirmation", "activate", "activation", "magic-link",
		"magic_link", "unsubscribe", "share", "shared", "secret", "secrets", "key", "apikey",
		"api-key", "session", "sessions", "otp", "code":
	default:
		return false
	}
	switch strings.ToLower(seg) {
	case "confirm", "accept", "refresh", "revoke", "request", "create", "delete", "resend",
		"verify", "validate", "exchange", "introspect", "current", "rotate", "update",
		"cancel", "complete", "submit", "status", "password", "settings", "generate",
		"search", "active", "logout", "destroy", "remove", "decline", "reject", "approve",
		"redeem", "regenerate", "change", "finish", "check-email", "email", "emails":
		return false
	}
	return true
}

var secretPrefixes = []string{
	"sk_", "pk_", "rk_", "whsec_", "ghp_", "gho_", "ghs_", "ghu_", "github_pat_", "glpat-",
	"xoxb-", "xoxp-", "xoxa-", "eyj", "akia", "asia", "aiza", "shpat_", "npm_", "cus_",
	"usr_", "user_", "org_", "acct_", "sess_", "tok_", "ord_", "inv_", "sub_", "pi_", "ch_",
}

func looksLikeID(seg string) bool {
	if len(seg) > maxSegmentLen {
		return true
	}
	if isVersion(seg) {
		return false
	}
	digits, upper, lower, hexOnly := 0, 0, 0, true
	for i := range len(seg) {
		c := seg[i]
		switch {
		case isDigit(c):
			digits++
		case isUpper(c):
			upper++
		case isLower(c):
			lower++
		}
		if !isHex(c) {
			hexOnly = false
		}
	}
	letters := upper + lower
	if letters == 0 {
		// Pure numbers, dates, phone numbers, IP addresses.
		return true
	}
	if hexOnly && (len(seg) >= 16 || len(seg) >= 8 && digits > 0) {
		return true
	}
	if containsUUID(seg) {
		return true
	}
	low := strings.ToLower(seg)
	for _, pre := range secretPrefixes {
		if rest, found := strings.CutPrefix(low, pre); found && len(rest) >= 8 && !strings.Contains(rest, ".") {
			if strings.ContainsAny(rest, "0123456789") || len(rest) >= 16 {
				return true
			}
		}
	}
	if digits >= 6 {
		return true
	}

	// Inspect each word of the segment, split on separators.
	words := strings.FieldsFunc(seg, func(r rune) bool { return r == '-' || r == '_' || r == '.' || r == '~' })
	if slices.ContainsFunc(words, wordLooksRandom) {
		return true
	}
	// Base64url tokens often mix separators with many case and digit changes.
	if len(seg) >= 16 && len(words) > 1 && upper > 0 && lower > 0 && digits > 0 && transitions(seg) >= 6 {
		return true
	}
	return false
}

func wordLooksRandom(w string) bool {
	digits, upper, lower, vowels, run, maxRun, dRun, maxDRun := 0, 0, 0, 0, 0, 0, 0, 0
	hexOnly := true
	for i := range len(w) {
		c := w[i]
		if !isHex(c) {
			hexOnly = false
		}
		if isDigit(c) {
			digits++
			dRun++
			maxDRun = max(maxDRun, dRun)
			run = 0
			continue
		}
		dRun = 0
		if isUpper(c) {
			upper++
		} else if isLower(c) {
			lower++
		}
		switch c | 0x20 {
		case 'a', 'e', 'i', 'o', 'u', 'y':
			vowels++
			run = 0
		default:
			run++
			maxRun = max(maxRun, run)
		}
	}
	n := len(w)
	switch {
	case n > 28:
		return true
	case maxDRun >= 4:
		return true
	case hexOnly && n >= 8 && digits > 0 && digits < n:
		return true
	case n >= 8 && digits >= 3 && transitions(w) >= 4:
		return true
	case n >= 10 && digits >= 2 && transitions(w) >= 3 && (upper > 0 && lower > 0 || vowels*5 < n):
		return true
	case n >= 12 && upper >= 3 && lower >= 3 && transitions(w)*2 >= n:
		return true
	case n >= 10 && digits == 0 && (maxRun >= 7 || vowels*6 < n):
		return true
	case n >= 12 && digits >= 4:
		return true
	}
	return false
}

// transitions counts switches between lowercase, uppercase and digits.
func transitions(s string) int {
	class := func(c byte) int {
		switch {
		case isDigit(c):
			return 1
		case isUpper(c):
			return 2
		case isLower(c):
			return 3
		}
		return 0
	}
	n, prev := 0, 0
	for i := range len(s) {
		c := class(s[i])
		if c != 0 && prev != 0 && c != prev {
			n++
		}
		prev = c
	}
	return n
}

func isVersion(seg string) bool {
	if len(seg) < 2 || len(seg) > 8 || seg[0] != 'v' && seg[0] != 'V' {
		return false
	}
	for i := 1; i < len(seg); i++ {
		if !isDigit(seg[i]) && seg[i] != '.' {
			return false
		}
	}
	return isDigit(seg[1])
}

func containsUUID(s string) bool {
	for i := 0; i+36 <= len(s); i++ {
		if isUUID(s[i : i+36]) {
			return true
		}
	}
	return false
}

func isUUID(s string) bool {
	for i := range 36 {
		switch i {
		case 8, 13, 18, 23:
			if s[i] != '-' {
				return false
			}
		default:
			if !isHex(s[i]) {
				return false
			}
		}
	}
	return true
}

// matchesTemplate reports whether a literal path fits tmpl.
func matchesTemplate(tmpl, p string) bool {
	if tmpl == p {
		return true
	}
	if !strings.Contains(tmpl, idPlaceholder) {
		return false
	}
	a, b := splitPath(tmpl), splitPath(p)
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != idPlaceholder && a[i] != b[i] {
			return false
		}
	}
	return true
}

// pathWords splits a path into lowercase words for keyword checks.
func pathWords(p string) []string {
	return strings.FieldsFunc(strings.ToLower(p), func(r rune) bool {
		return r == '/' || r == '-' || r == '_' || r == '.' || r == '~'
	})
}

func actionName(method, tmpl string) string {
	words := []string{strings.ToLower(method)}
	for _, seg := range splitPath(strings.ToLower(tmpl)) {
		if seg == idPlaceholder {
			continue
		}
		words = append(words, strings.FieldsFunc(seg, func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') })...)
	}
	out := strings.Join(words, "_")
	if len(out) > 48 {
		out = strings.TrimRight(out[:48], "_")
	}
	return out
}

func ext(p string) string {
	return strings.ToLower(path.Ext(p))
}
