package processor

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxResponseBreadcrumbs      = 64
	maxBreadcrumbPaths          = 32
	maxBreadcrumbTargetPathLen  = 256
	maxBreadcrumbQueryMarkerLen = 49
	maxBreadcrumbHiddenTextLen  = 64
	defaultBreadcrumbHiddenText = "Archive index"
	maxBreadcrumbHeaders        = 8
	maxBreadcrumbContentTypes   = 8
	maxBreadcrumbHTMLCommentLen = 256
	maxBreadcrumbRenderedCmtLen = 512
	maxBreadcrumbHTMLBytes      = 256 * 1024 // 256 KiB cap on known-length HTML body injection
)

var targetedCDNCacheHeaders = []string{
	"cdn-cache-control",
	"cloudflare-cdn-cache-control",
	"vercel-cdn-cache-control",
	"surrogate-control",
}

// ResponseBreadcrumbSpec configures passive decoy cues injected into genuine upstream 200 OK GET
// responses. HTTP header cues (link_rel and X-* discovery headers) run in both Envoy ext_proc and
// standalone HTTP proxy modes when upstream response headers are supplied; browser-inert HTML cues
// (html_head_link and html_comment) run on text/html responses in standalone HTTP proxy mode.
type ResponseBreadcrumbSpec struct {
	ID             string            `json:"id"`
	Paths          []string          `json:"paths,omitempty"`
	PathPrefixes   []string          `json:"path_prefixes,omitempty"`
	TargetPath     string            `json:"target_path"`
	QueryMarker    string            `json:"query_marker,omitempty"`
	ContentTypes   []string          `json:"content_types,omitempty"`
	StatusCodes    []int             `json:"status_codes,omitempty"`
	LinkRel        string            `json:"link_rel,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
	HTMLHeadLink   bool              `json:"html_head_link,omitempty"`
	HTMLHiddenLink bool              `json:"html_hidden_link,omitempty"`
	HTMLHiddenText string            `json:"html_hidden_text,omitempty"`
	HTMLComment    string            `json:"html_comment,omitempty"`
}

type breadcrumbPrefix struct {
	prefix          string // e.g. "/docs/" when slashTerminated, "/docs" otherwise
	trimmed         string // "/docs" (without trailing slash, except "/")
	slashTerminated bool
}

type compiledBreadcrumb struct {
	id              string
	exactPaths      map[string]struct{}
	prefixes        []breadcrumbPrefix
	targetPath      string // normalized lookup key
	wireTargetPath  string // RFC 3986 percent-encoded origin-relative URI path (+ optional ?query_marker)
	labyrinthOnly   bool
	contentTypes    map[string]struct{} // nil uses defaultBreadcrumbContentTypes
	statusCodes     map[int]struct{}    // nil defaults strictly to 200 OK
	linkValue       string
	headers         []deceptionHeaderKV
	htmlHeadLink    []byte
	htmlHeadComment []byte
	htmlBodySnippet []byte
}

var defaultBreadcrumbContentTypes = map[string]struct{}{
	"text/html":             {},
	"application/xhtml+xml": {},
	"application/json":      {},
	"text/plain":            {},
}

func isAllowedBreadcrumbLinkRel(rel string) bool {
	// Strictly restricted to RFC 8288 / HTML metadata relation types that browsers NEVER prefetch,
	// execute, or apply as stylesheets (blocking preload, prefetch, prerender, modulepreload,
	// stylesheet, icon, manifest, dns-prefetch, preconnect).
	switch rel {
	case "alternate", "service-desc", "service-doc", "describedby":
		return true
	default:
		return false
	}
}

// isForbiddenBreadcrumbHeader restricts custom breadcrumb headers strictly to non-browser-control
// X-* discovery headers so policies can never inject Content-Security-Policy, Permissions-Policy,
// Cross-Origin-*, Referrer-Policy, X-Frame-Options, or internal guard headers onto genuine pages.
func isForbiddenBreadcrumbHeader(lower string) bool {
	if !strings.HasPrefix(lower, "x-") || len(lower) < 3 {
		return true
	}
	for _, pfx := range []string{
		"x-forwarded-",
		"x-defense-",
		"x-decoy-",
		"x-chicane-",
		"x-kya-",
		"x-guard-",
		"x-envoy-",
	} {
		if strings.HasPrefix(lower, pfx) {
			return true
		}
	}
	switch lower {
	case "x-frame-options", "x-xss-protection", "x-content-type-options",
		"x-permitted-cross-domain-policies", "x-dns-prefetch-control", "x-download-options",
		"x-robots-tag", "x-next-cursor", "x-schema-contract", "x-real-ip", "x-ua-compatible":
		return true
	default:
		return isForbiddenDeceptionHeader(lower)
	}
}

func isBreadcrumbCacheControlKey(lower string) bool {
	if lower == "cache-control" {
		return true
	}
	return slices.Contains(targetedCDNCacheHeaders, lower)
}

func isValidBreadcrumbID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for i := range len(id) {
		c := id[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func isValidBreadcrumbTargetPath(p string) bool {
	if p == "" || len(p) > maxBreadcrumbTargetPathLen || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") {
		return false
	}
	for i := range len(p) {
		c := p[i]
		if c <= 0x20 || c > 0x7e {
			return false
		}
		switch c {
		case '?', '#', '\\', '"', '\'', '<', '>', '{', '}', '`':
			return false
		}
	}
	return true
}

func canonicalWireTargetPath(tpNorm string) (string, bool) {
	escaped := (&url.URL{Path: tpNorm}).EscapedPath()
	if !isValidBreadcrumbTargetPath(escaped) {
		return "", false
	}
	return escaped, true
}

func isValidBreadcrumbQueryMarker(q string) bool {
	if len(q) < 3 || len(q) > maxBreadcrumbQueryMarkerLen {
		return false
	}
	k, v, ok := strings.Cut(q, "=")
	if !ok || len(k) == 0 || len(k) > 16 || len(v) == 0 || len(v) > 32 {
		return false
	}
	if k[0] < 'a' || k[0] > 'z' {
		return false
	}
	for i := 1; i < len(k); i++ {
		c := k[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return false
		}
	}
	for i := range len(v) {
		c := v[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func isValidBreadcrumbHiddenText(s string) bool {
	if s == "" || s != strings.TrimSpace(s) || utf8.RuneCountInString(s) > maxBreadcrumbHiddenTextLen {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if c < 0x20 || c > 0x7e || c == '<' || c == '>' || c == '&' || c == '"' || c == '\'' {
			return false
		}
	}
	return true
}

func isValidBreadcrumbComment(s string) bool {
	if s == "" || s != strings.TrimSpace(s) || utf8.RuneCountInString(s) > maxBreadcrumbHTMLCommentLen {
		return false
	}
	if strings.Contains(s, "--") {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if c < 0x20 || c > 0x7e || c == '<' || c == '>' {
			return false
		}
	}
	return true
}

func hasCleanTrailingSlash(raw string, suspicious bool) bool {
	if suspicious {
		return false
	}
	noQuery, _, _ := strings.Cut(raw, "?")
	return len(noQuery) > 1 && strings.HasSuffix(noQuery, "/")
}

func normalizeBreadcrumbPrefix(raw string) (breadcrumbPrefix, bool) {
	slashTerm := len(raw) > 1 && strings.HasSuffix(raw, "/")
	norm, suspicious := normalizePath(raw)
	if suspicious || norm == "" {
		return breadcrumbPrefix{}, false
	}
	if norm == "/" {
		return breadcrumbPrefix{prefix: "/", trimmed: "/", slashTerminated: true}, true
	}
	pref := norm
	if slashTerm {
		pref = norm + "/"
	}
	return breadcrumbPrefix{prefix: pref, trimmed: norm, slashTerminated: slashTerm}, true
}

func validateResponseBreadcrumbs(
	p *PolicySubset,
	decoyPathOwner map[string]string,
	entryDecoyTypeByPath map[string]string,
	secondaryDecoyPaths map[string]string,
	intentProbeCallbacks map[string]string,
	hasLabyrinthDecoy bool,
) error {
	if len(p.ResponseBreadcrumbs) == 0 {
		return nil
	}
	if p.DecoyVHost.Enabled {
		return errors.New("decoy_vhost.enabled is a zero-upstream honeypot mode and cannot declare response_breadcrumbs")
	}
	if len(p.ResponseBreadcrumbs) > maxResponseBreadcrumbs {
		return fmt.Errorf("response_breadcrumbs count %d exceeds maximum of %d", len(p.ResponseBreadcrumbs), maxResponseBreadcrumbs)
	}
	var implicitLabyrinthHops map[string]struct{}
	if !hasLabyrinthDecoy {
		implicitLabyrinthHops = make(map[string]struct{}, len(defaultWasterHopPaths))
		for _, hp := range defaultWasterHopPaths {
			norm, _ := normalizePath(hp)
			implicitLabyrinthHops[norm] = struct{}{}
		}
	}
	cdnProofMintNorm := ""
	if p.Session.CDNFormProof.Enabled {
		cdnProofMintNorm, _ = normalizePath(cmp.Or(strings.TrimSpace(p.Session.CDNFormProof.MintPath), defaultCDNProofMintPath))
	}
	var egReserved map[string]struct{}
	if p.EntityGraph.Enabled {
		egPrefix := strings.ToLower(cmp.Or(strings.TrimSpace(p.EntityGraph.HeaderPrefix), defaultEntityHeaderPrefix))
		egReserved = map[string]struct{}{
			egPrefix + "-hold":   {},
			egPrefix + "-reason": {},
			egPrefix + "-tx":     {},
		}
	}
	seenIDs := make(map[string]struct{}, len(p.ResponseBreadcrumbs))
	for i, b := range p.ResponseBreadcrumbs {
		if !isValidBreadcrumbID(b.ID) {
			return fmt.Errorf("response_breadcrumbs[%d].id %q must match ^[A-Za-z0-9_-]{1,64}$", i, b.ID)
		}
		if _, dup := seenIDs[b.ID]; dup {
			return fmt.Errorf("response_breadcrumbs[%d] duplicate id %q", i, b.ID)
		}
		seenIDs[b.ID] = struct{}{}

		if len(b.Paths) > maxBreadcrumbPaths {
			return fmt.Errorf("response_breadcrumbs[%d] (%q) paths count %d exceeds maximum of %d", i, b.ID, len(b.Paths), maxBreadcrumbPaths)
		}
		if len(b.PathPrefixes) > maxBreadcrumbPaths {
			return fmt.Errorf("response_breadcrumbs[%d] (%q) path_prefixes count %d exceeds maximum of %d", i, b.ID, len(b.PathPrefixes), maxBreadcrumbPaths)
		}
		if len(b.Paths)+len(b.PathPrefixes) == 0 {
			return fmt.Errorf("response_breadcrumbs[%d] (%q) must specify at least one paths or path_prefixes entry", i, b.ID)
		}

		seenExact := make(map[string]struct{}, len(b.Paths))
		for j, rawPath := range b.Paths {
			if !strings.HasPrefix(rawPath, "/") || strings.ContainsAny(rawPath, "?#\\ \t\r\n") {
				return fmt.Errorf("response_breadcrumbs[%d] (%q) paths[%d] %q must start with '/' and omit query strings, fragments, backslashes, and whitespace", i, b.ID, j, rawPath)
			}
			norm, suspicious := normalizePath(rawPath)
			if suspicious || hasDotPathSegment(rawPath) {
				return fmt.Errorf("response_breadcrumbs[%d] (%q) paths[%d] %q must be a normalized path without traversal or double-slash segments", i, b.ID, j, rawPath)
			}
			if _, dup := seenExact[norm]; dup {
				return fmt.Errorf("response_breadcrumbs[%d] (%q) paths[%d] %q is duplicated", i, b.ID, j, norm)
			}
			seenExact[norm] = struct{}{}
			if owner, isDecoy := decoyPathOwner[norm]; isDecoy {
				return fmt.Errorf("response_breadcrumbs[%d] (%q) paths[%d] %q collides with decoy %q", i, b.ID, j, norm, owner)
			}
			if _, isImplicitHop := implicitLabyrinthHops[norm]; isImplicitHop {
				return fmt.Errorf("response_breadcrumbs[%d] (%q) paths[%d] %q collides with implicit paginated_labyrinth hop path", i, b.ID, j, norm)
			}
			if cdnProofMintNorm != "" && norm == cdnProofMintNorm {
				return fmt.Errorf("response_breadcrumbs[%d] (%q) paths[%d] %q collides with session.cdn_form_proof.mint_path %q", i, b.ID, j, norm, cdnProofMintNorm)
			}
			for _, sp := range p.Routing.StaticPrefixes {
				if strings.HasPrefix(norm, sp) {
					return fmt.Errorf("response_breadcrumbs[%d] (%q) paths[%d] %q is shadowed by routing.static_prefixes entry %q", i, b.ID, j, norm, sp)
				}
			}
		}

		seenPref := make(map[string]struct{}, len(b.PathPrefixes))
		for j, rawPref := range b.PathPrefixes {
			if !strings.HasPrefix(rawPref, "/") || strings.ContainsAny(rawPref, "?#\\ \t\r\n") {
				return fmt.Errorf("response_breadcrumbs[%d] (%q) path_prefixes[%d] %q must start with '/' and omit query strings, fragments, backslashes, and whitespace", i, b.ID, j, rawPref)
			}
			if hasDotPathSegment(rawPref) {
				return fmt.Errorf("response_breadcrumbs[%d] (%q) path_prefixes[%d] %q must not contain dot segments", i, b.ID, j, rawPref)
			}
			bp, ok := normalizeBreadcrumbPrefix(rawPref)
			if !ok {
				return fmt.Errorf("response_breadcrumbs[%d] (%q) path_prefixes[%d] %q must be a clean path prefix", i, b.ID, j, rawPref)
			}
			if _, dup := seenPref[bp.prefix]; dup {
				return fmt.Errorf("response_breadcrumbs[%d] (%q) path_prefixes[%d] %q is duplicated", i, b.ID, j, bp.prefix)
			}
			seenPref[bp.prefix] = struct{}{}
			for _, sp := range p.Routing.StaticPrefixes {
				if strings.HasPrefix(bp.prefix, sp) || strings.HasPrefix(bp.trimmed, sp) {
					return fmt.Errorf("response_breadcrumbs[%d] (%q) path_prefixes[%d] %q is shadowed by routing.static_prefixes entry %q", i, b.ID, j, rawPref, sp)
				}
			}
		}

		if !isValidBreadcrumbTargetPath(b.TargetPath) {
			return fmt.Errorf("response_breadcrumbs[%d] (%q) target_path %q must start with a single '/' and contain 1..%d safe ASCII URL path characters (no query, fragment, quotes, angle brackets, braces, backslashes, or whitespace)", i, b.ID, b.TargetPath, maxBreadcrumbTargetPathLen)
		}
		unescapedTP, err := url.PathUnescape(b.TargetPath)
		if err != nil {
			return fmt.Errorf("response_breadcrumbs[%d] (%q) target_path %q contains an invalid percent-escape: %w", i, b.ID, b.TargetPath, err)
		}
		if hasDotPathSegment(b.TargetPath) || hasDotPathSegment(unescapedTP) {
			return fmt.Errorf("response_breadcrumbs[%d] (%q) target_path %q must not contain dot segments", i, b.ID, b.TargetPath)
		}
		tpNorm, tpSusp := normalizePath(b.TargetPath)
		if tpSusp || strings.ContainsAny(tpNorm, "?#\\") {
			return fmt.Errorf("response_breadcrumbs[%d] (%q) target_path %q must normalize cleanly without query, fragment, or traversal delimiters", i, b.ID, b.TargetPath)
		}
		wireTarget, wireOK := canonicalWireTargetPath(tpNorm)
		if !wireOK {
			return fmt.Errorf("response_breadcrumbs[%d] (%q) target_path %q exceeds %d bytes or contains unsafe characters when URL-escaped", i, b.ID, b.TargetPath, maxBreadcrumbTargetPathLen)
		}
		if b.QueryMarker != "" {
			if !isValidBreadcrumbQueryMarker(b.QueryMarker) {
				return fmt.Errorf("response_breadcrumbs[%d] (%q) query_marker %q must match ^[a-z][a-z0-9_-]{0,15}=[A-Za-z0-9_-]{1,32}$", i, b.ID, b.QueryMarker)
			}
			wireTarget += "?" + b.QueryMarker
		}
		if _, shadowedByImplicit := implicitLabyrinthHops[tpNorm]; shadowedByImplicit {
			return fmt.Errorf("response_breadcrumbs[%d] (%q) target_path %q is shadowed by implicit paginated_labyrinth hop path in shadow mode", i, b.ID, b.TargetPath)
		}
		if cbOwner, isCB := intentProbeCallbacks[tpNorm]; isCB {
			return fmt.Errorf("response_breadcrumbs[%d] (%q) target_path %q references intent_probe callback_path on decoy %q; point target_path to one of its bait paths", i, b.ID, b.TargetPath, cbOwner)
		}
		if secOwner, isSec := secondaryDecoyPaths[tpNorm]; isSec {
			return fmt.Errorf("response_breadcrumbs[%d] (%q) target_path %q references a secondary credential-gated path on decoy %q; point target_path to one of its primary entry paths", i, b.ID, b.TargetPath, secOwner)
		}
		if _, isEntry := entryDecoyTypeByPath[tpNorm]; !isEntry {
			if owner, exists := decoyPathOwner[tpNorm]; exists {
				return fmt.Errorf("response_breadcrumbs[%d] (%q) target_path %q references stateful_shadow_crud decoy %q, which only activates for already-shadowed sessions; point target_path to an entry decoy", i, b.ID, b.TargetPath, owner)
			}
			return fmt.Errorf("response_breadcrumbs[%d] (%q) target_path %q does not match any configured decoy path in this policy", i, b.ID, b.TargetPath)
		}

		hasHeaderCue := b.LinkRel != "" || len(b.Headers) > 0
		hasHTMLCue := b.HTMLHeadLink || b.HTMLHiddenLink || b.HTMLComment != ""
		if !hasHeaderCue && !hasHTMLCue {
			return fmt.Errorf("response_breadcrumbs[%d] (%q) must enable at least one cue: link_rel, headers, html_head_link, html_hidden_link, or html_comment", i, b.ID)
		}
		if b.HTMLHiddenText != "" {
			if !b.HTMLHiddenLink {
				return fmt.Errorf("response_breadcrumbs[%d] (%q) html_hidden_text requires html_hidden_link: true", i, b.ID)
			}
			if !isValidBreadcrumbHiddenText(b.HTMLHiddenText) {
				return fmt.Errorf("response_breadcrumbs[%d] (%q) html_hidden_text must be 1..%d trimmed printable ASCII chars without HTML special characters", i, b.ID, maxBreadcrumbHiddenTextLen)
			}
		}

		if b.LinkRel != "" && !isAllowedBreadcrumbLinkRel(b.LinkRel) {
			return fmt.Errorf("response_breadcrumbs[%d] (%q) link_rel %q must be one of \"alternate\", \"service-desc\", \"service-doc\", \"describedby\"", i, b.ID, b.LinkRel)
		}

		if len(b.Headers) > maxBreadcrumbHeaders {
			return fmt.Errorf("response_breadcrumbs[%d] (%q) headers count %d exceeds maximum of %d", i, b.ID, len(b.Headers), maxBreadcrumbHeaders)
		}
		seenHdrs := make(map[string]string, len(b.Headers))
		for k, v := range b.Headers {
			if !isValidDeceptionHeaderName(k) {
				return fmt.Errorf("response_breadcrumbs[%d] (%q) headers key %q must match ^[A-Za-z][A-Za-z0-9-]{0,63}$", i, b.ID, k)
			}
			lower := strings.ToLower(k)
			if lower == "link" {
				return fmt.Errorf("response_breadcrumbs[%d] (%q) headers key %q is not allowed in headers; configure link_rel instead", i, b.ID, k)
			}
			if !strings.HasPrefix(lower, "x-") || len(lower) < 3 {
				return fmt.Errorf("response_breadcrumbs[%d] (%q) headers key %q must be a custom X-* discovery header (standard browser/HTTP headers are forbidden; use link_rel for Link)", i, b.ID, k)
			}
			if isForbiddenBreadcrumbHeader(lower) {
				return fmt.Errorf("response_breadcrumbs[%d] (%q) headers key %q is forbidden (browser security control, forwarding, or internal prefix)", i, b.ID, k)
			}
			if _, reserved := egReserved[lower]; reserved {
				return fmt.Errorf("response_breadcrumbs[%d] (%q) headers key %q conflicts with reserved entity_graph hold header", i, b.ID, k)
			}
			if prev, dup := seenHdrs[lower]; dup {
				return fmt.Errorf("response_breadcrumbs[%d] (%q) headers contains duplicate header %q (collides with %q)", i, b.ID, k, prev)
			}
			seenHdrs[lower] = k
			if !isValidDeceptionHeaderValue(v) {
				return fmt.Errorf("response_breadcrumbs[%d] (%q) headers[%q] must be a trimmed non-empty printable ASCII value up to %d bytes", i, b.ID, k, maxDeceptionHeaderValueLen)
			}
			rendered := strings.ReplaceAll(v, "{{target_path}}", wireTarget)
			if !isValidDeceptionHeaderValue(rendered) {
				return fmt.Errorf("response_breadcrumbs[%d] (%q) headers[%q] exceeds %d printable ASCII bytes after {{target_path}} substitution", i, b.ID, k, maxDeceptionHeaderValueLen)
			}
		}

		if b.HTMLComment != "" {
			if !isValidBreadcrumbComment(b.HTMLComment) {
				return fmt.Errorf("response_breadcrumbs[%d] (%q) html_comment must be 1..%d trimmed printable ASCII characters and must not contain \"--\", \"<\", or \">\"", i, b.ID, maxBreadcrumbHTMLCommentLen)
			}
			renderedComment := strings.ReplaceAll(b.HTMLComment, "{{target_path}}", wireTarget)
			if len(renderedComment) > maxBreadcrumbRenderedCmtLen || strings.Contains(renderedComment, "--") || strings.ContainsAny(renderedComment, "<>") {
				return fmt.Errorf("response_breadcrumbs[%d] (%q) html_comment is invalid or exceeds %d bytes after {{target_path}} substitution", i, b.ID, maxBreadcrumbRenderedCmtLen)
			}
		}

		if b.ContentTypes != nil {
			if len(b.ContentTypes) == 0 || len(b.ContentTypes) > maxBreadcrumbContentTypes {
				return fmt.Errorf("response_breadcrumbs[%d] (%q) content_types must contain 1..%d MIME types", i, b.ID, maxBreadcrumbContentTypes)
			}
			ctSet := make(map[string]struct{}, len(b.ContentTypes))
			for j, rawCT := range b.ContentTypes {
				if rawCT != strings.TrimSpace(rawCT) || rawCT == "" || len(rawCT) > 128 || strings.ContainsAny(rawCT, "; \t\r\n") {
					return fmt.Errorf("response_breadcrumbs[%d] (%q) content_types[%d] %q must be a bare lowercase MIME type like text/html", i, b.ID, j, rawCT)
				}
				mediaType, params, mErr := mime.ParseMediaType(rawCT)
				if mErr != nil || len(params) > 0 || !strings.Contains(mediaType, "/") || mediaType != rawCT {
					return fmt.Errorf("response_breadcrumbs[%d] (%q) content_types[%d] %q must be a bare lowercase MIME type like text/html", i, b.ID, j, rawCT)
				}
				if _, dup := ctSet[mediaType]; dup {
					return fmt.Errorf("response_breadcrumbs[%d] (%q) content_types contains duplicate MIME type %q", i, b.ID, mediaType)
				}
				ctSet[mediaType] = struct{}{}
			}
			if hasHTMLCue && !hasHeaderCue {
				if _, hasHTML := ctSet["text/html"]; !hasHTML {
					return fmt.Errorf("response_breadcrumbs[%d] (%q) configures HTML-only cues so content_types must include text/html", i, b.ID)
				}
			}
		}
		if b.StatusCodes != nil {
			if len(b.StatusCodes) == 0 {
				return fmt.Errorf("response_breadcrumbs[%d] (%q) status_codes must contain 1..4 status codes when specified (omit to default to [200])", i, b.ID)
			}
			if len(b.StatusCodes) > 4 {
				return fmt.Errorf("response_breadcrumbs[%d] (%q) status_codes count %d exceeds maximum of 4", i, b.ID, len(b.StatusCodes))
			}
			seenSC := make(map[int]struct{}, len(b.StatusCodes))
			hasNon200 := false
			for j, code := range b.StatusCodes {
				switch code {
				case http.StatusOK, http.StatusBadRequest, http.StatusNotFound, http.StatusUnprocessableEntity:
					if code != http.StatusOK {
						hasNon200 = true
					}
				default:
					return fmt.Errorf("response_breadcrumbs[%d] (%q) status_codes[%d] %d must be one of 200, 400, 404, 422", i, b.ID, j, code)
				}
				if _, dup := seenSC[code]; dup {
					return fmt.Errorf("response_breadcrumbs[%d] (%q) status_codes contains duplicate status %d", i, b.ID, code)
				}
				seenSC[code] = struct{}{}
			}
			if hasNon200 && !hasHeaderCue {
				return fmt.Errorf("response_breadcrumbs[%d] (%q) uses non-200 status_codes without link_rel or headers (error-status breadcrumbs are header-only)", i, b.ID)
			}
		}
	}
	return nil
}

// validateResponseBreadcrumbsYAMLValue enforces strict YAML !!str / !!bool scalar types BEFORE
// json.Marshal so non-string YAML tags (e.g. !!binary, !!timestamp) are rejected consistently.
func validateResponseBreadcrumbsYAMLValue(raw any) error {
	list, ok := raw.([]any)
	if !ok {
		return errors.New("response_breadcrumbs must be a list, not null or scalar")
	}
	for i, item := range list {
		m, isMap := item.(map[string]any)
		if !isMap {
			return fmt.Errorf("response_breadcrumbs[%d] must be an object", i)
		}
		for _, strKey := range []string{"id", "target_path", "query_marker", "link_rel", "html_hidden_text", "html_comment"} {
			if v, exists := m[strKey]; exists {
				if _, isStr := v.(string); !isStr {
					return fmt.Errorf("response_breadcrumbs[%d].%s must be a string", i, strKey)
				}
			}
		}
		for _, boolKey := range []string{"html_head_link", "html_hidden_link"} {
			if v, exists := m[boolKey]; exists {
				if _, isBool := v.(bool); !isBool {
					return fmt.Errorf("response_breadcrumbs[%d].%s must be a boolean", i, boolKey)
				}
			}
		}
		for _, listKey := range []string{"paths", "path_prefixes", "content_types"} {
			if rawSeq, exists := m[listKey]; exists {
				seq, isSeq := rawSeq.([]any)
				if !isSeq {
					return fmt.Errorf("response_breadcrumbs[%d].%s must be a list of strings", i, listKey)
				}
				for j, el := range seq {
					if _, isStr := el.(string); !isStr {
						return fmt.Errorf("response_breadcrumbs[%d].%s[%d] must be a string", i, listKey, j)
					}
				}
			}
		}
		if rawSC, hasSC := m["status_codes"]; hasSC {
			seq, isSeq := rawSC.([]any)
			if !isSeq || len(seq) == 0 {
				return fmt.Errorf("response_breadcrumbs[%d].status_codes must be a non-empty list of integers", i)
			}
			for j, el := range seq {
				switch el.(type) {
				case int, int64, uint64:
				default:
					return fmt.Errorf("response_breadcrumbs[%d].status_codes[%d] must be an integer", i, j)
				}
			}
		}
		if hdrsRaw, hasHdrs := m["headers"]; hasHdrs {
			hdrMap, isHMap := hdrsRaw.(map[string]any)
			if !isHMap {
				return fmt.Errorf("response_breadcrumbs[%d].headers must be a map of strings", i)
			}
			for k, v := range hdrMap {
				if _, isStr := v.(string); !isStr {
					return fmt.Errorf("response_breadcrumbs[%d].headers.%s must be a string", i, k)
				}
			}
		}
	}
	return nil
}

func validateResponseBreadcrumbsRawJSON(top map[string]json.RawMessage, scope string) error {
	rawList, ok := top["response_breadcrumbs"]
	if !ok {
		return nil
	}
	if string(bytes.TrimSpace(rawList)) == "null" {
		return fmt.Errorf("%s response_breadcrumbs must be a list, not null", scope)
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(rawList, &entries); err != nil {
		return fmt.Errorf("decode %s response_breadcrumbs: %w", scope, err)
	}
	for i, rawEntry := range entries {
		if string(bytes.TrimSpace(rawEntry)) == "null" {
			return fmt.Errorf("%s response_breadcrumbs[%d] must be an object, not null", scope, i)
		}
		entryScope := fmt.Sprintf("%s response_breadcrumbs[%d]", scope, i)
		fields, err := validateExactKeys(rawEntry, allowedResponseBreadcrumbKeys, entryScope)
		if err != nil {
			return err
		}
		for fk, fv := range fields {
			trimmed := string(bytes.TrimSpace(fv))
			if trimmed == "null" {
				return fmt.Errorf("%s.%s must not be null", entryScope, fk)
			}
			switch fk {
			case "paths", "path_prefixes", "content_types":
				var listElems []json.RawMessage
				if decErr := json.Unmarshal(fv, &listElems); decErr != nil {
					return fmt.Errorf("decode %s.%s: %w", entryScope, fk, decErr)
				}
				for j, el := range listElems {
					if string(bytes.TrimSpace(el)) == "null" {
						return fmt.Errorf("%s.%s[%d] must be a string, not null", entryScope, fk, j)
					}
				}
			case "status_codes":
				var scElems []json.RawMessage
				if decErr := json.Unmarshal(fv, &scElems); decErr != nil {
					return fmt.Errorf("decode %s.status_codes: %w", entryScope, decErr)
				}
				if len(scElems) == 0 {
					return fmt.Errorf("%s.status_codes must contain at least one status code", entryScope)
				}
				for j, el := range scElems {
					var sc int
					if decErr := json.Unmarshal(el, &sc); decErr != nil {
						return fmt.Errorf("%s.status_codes[%d] must be an integer", entryScope, j)
					}
				}
			case "headers":
				var hdrMap map[string]*string
				if decErr := json.Unmarshal(fv, &hdrMap); decErr != nil {
					return fmt.Errorf("%s.headers must be a map of strings: %w", entryScope, decErr)
				}
				for hk, hv := range hdrMap {
					if hv == nil {
						return fmt.Errorf("%s.headers.%s must be a string, not null", entryScope, hk)
					}
				}
			}
		}
	}
	return nil
}

func compileResponseBreadcrumbs(pol *PolicySubset) ([]compiledBreadcrumb, bool) {
	if pol == nil || len(pol.ResponseBreadcrumbs) == 0 || pol.DecoyVHost.Enabled {
		return nil, false
	}
	labyrinthOnlyByPath := make(map[string]bool)
	for _, d := range pol.Decoys {
		isLab := d.Type == "paginated_labyrinth"
		for _, p := range d.Paths {
			norm, _ := normalizePath(p)
			labyrinthOnlyByPath[norm] = isLab
		}
		if isLab {
			for _, hp := range d.labyrinthHopPaths() {
				norm, _ := normalizePath(hp)
				if _, exists := labyrinthOnlyByPath[norm]; !exists {
					labyrinthOnlyByPath[norm] = true
				}
			}
		}
	}

	out := make([]compiledBreadcrumb, 0, len(pol.ResponseBreadcrumbs))
	anyHTML := false
	for _, b := range pol.ResponseBreadcrumbs {
		tpNorm, _ := normalizePath(b.TargetPath)
		wireTarget, wireOK := canonicalWireTargetPath(tpNorm)
		if !wireOK {
			continue
		}
		if b.QueryMarker != "" && isValidBreadcrumbQueryMarker(b.QueryMarker) {
			wireTarget += "?" + b.QueryMarker
		}
		cb := compiledBreadcrumb{
			id:             b.ID,
			targetPath:     tpNorm,
			wireTargetPath: wireTarget,
			labyrinthOnly:  labyrinthOnlyByPath[tpNorm],
		}
		if len(b.Paths) > 0 {
			cb.exactPaths = make(map[string]struct{}, len(b.Paths))
			for _, p := range b.Paths {
				norm, _ := normalizePath(p)
				cb.exactPaths[norm] = struct{}{}
			}
		}
		if len(b.PathPrefixes) > 0 {
			cb.prefixes = make([]breadcrumbPrefix, 0, len(b.PathPrefixes))
			for _, rawPref := range b.PathPrefixes {
				if bp, ok := normalizeBreadcrumbPrefix(rawPref); ok {
					cb.prefixes = append(cb.prefixes, bp)
				}
			}
		}
		if len(b.ContentTypes) > 0 {
			cb.contentTypes = make(map[string]struct{}, len(b.ContentTypes))
			for _, ct := range b.ContentTypes {
				cb.contentTypes[strings.ToLower(strings.TrimSpace(ct))] = struct{}{}
			}
		}
		if len(b.StatusCodes) > 0 {
			cb.statusCodes = make(map[int]struct{}, len(b.StatusCodes))
			for _, sc := range b.StatusCodes {
				cb.statusCodes[sc] = struct{}{}
			}
		}
		if b.LinkRel != "" && isAllowedBreadcrumbLinkRel(b.LinkRel) {
			cb.linkValue = fmt.Sprintf("<%s>; rel=%q; type=\"application/json\"", wireTarget, b.LinkRel)
		}
		if len(b.Headers) > 0 {
			cb.headers = make([]deceptionHeaderKV, 0, len(b.Headers))
			for k, v := range b.Headers {
				lower := strings.ToLower(k)
				if !isValidDeceptionHeaderName(k) || isForbiddenBreadcrumbHeader(lower) {
					continue
				}
				rendered := strings.ReplaceAll(v, "{{target_path}}", wireTarget)
				if !isValidDeceptionHeaderValue(rendered) {
					continue
				}
				cb.headers = append(cb.headers, deceptionHeaderKV{key: lower, val: rendered})
			}
			slices.SortFunc(cb.headers, func(a, b deceptionHeaderKV) int {
				return cmp.Compare(a.key, b.key)
			})
		}

		if b.HTMLHeadLink {
			htmlRel := cmp.Or(b.LinkRel, "alternate")
			if isAllowedBreadcrumbLinkRel(htmlRel) {
				var linkSnip strings.Builder
				linkSnip.WriteString(`<link rel="`)
				linkSnip.WriteString(html.EscapeString(htmlRel))
				linkSnip.WriteString(`" type="application/json" href="`)
				linkSnip.WriteString(html.EscapeString(wireTarget))
				linkSnip.WriteString(`">`)
				cb.htmlHeadLink = []byte(linkSnip.String())
				anyHTML = true
			}
		}
		if b.HTMLComment != "" && isValidBreadcrumbComment(b.HTMLComment) {
			renderedCmt := strings.ReplaceAll(b.HTMLComment, "{{target_path}}", wireTarget)
			if len(renderedCmt) <= maxBreadcrumbRenderedCmtLen && !strings.Contains(renderedCmt, "--") && !strings.ContainsAny(renderedCmt, "<>") {
				cb.htmlHeadComment = []byte("<!-- " + renderedCmt + " -->")
				anyHTML = true
			}
		}
		if b.HTMLHiddenLink {
			linkText := cmp.Or(b.HTMLHiddenText, defaultBreadcrumbHiddenText)
			if isValidBreadcrumbHiddenText(linkText) {
				var bodySnip strings.Builder
				bodySnip.WriteString(`<a href="`)
				bodySnip.WriteString(html.EscapeString(wireTarget))
				bodySnip.WriteString(`" hidden rel="nofollow" aria-hidden="true" tabindex="-1">`)
				bodySnip.WriteString(html.EscapeString(linkText))
				bodySnip.WriteString(`</a>`)
				cb.htmlBodySnippet = []byte(bodySnip.String())
				anyHTML = true
			}
		}
		out = append(out, cb)
	}
	return out, anyHTML
}

func (b *compiledBreadcrumb) matchesPath(normPath string, pathTrailingSlash bool) bool {
	if _, ok := b.exactPaths[normPath]; ok {
		return true
	}
	for _, bp := range b.prefixes {
		if bp.slashTerminated {
			if bp.prefix == "/" || strings.HasPrefix(normPath, bp.prefix) || (normPath == bp.trimmed && pathTrailingSlash) {
				return true
			}
			continue
		}
		if normPath == bp.prefix || strings.HasPrefix(normPath, bp.prefix+"/") {
			return true
		}
	}
	return false
}

func (b *compiledBreadcrumb) matchesContentType(mediaType string) bool {
	if b.contentTypes != nil {
		if mediaType == "" {
			return false
		}
		_, ok := b.contentTypes[mediaType]
		return ok
	}
	if mediaType == "" {
		return true
	}
	_, ok := defaultBreadcrumbContentTypes[mediaType]
	return ok
}

func parseBareMediaType(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if semi := strings.IndexByte(s, ';'); semi >= 0 {
		s = strings.TrimSpace(s[:semi])
	}
	return strings.ToLower(s)
}

// isASCIICompatibleTextHTMLContentType strictly restricts HTML body injection to valid RFC 9110
// text/html media types with an ASCII-compatible character encoding (failing closed on malformed
// Content-Type headers or application/xhtml+xml).
func isASCIICompatibleTextHTMLContentType(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	mediaType, params, err := mime.ParseMediaType(s)
	if err != nil || !strings.EqualFold(mediaType, "text/html") {
		return false
	}
	charset := strings.ToLower(strings.TrimSpace(params["charset"]))
	switch charset {
	case "", "utf-8", "utf8", "us-ascii", "ascii", "iso-8859-1", "latin1", "windows-1252":
		return true
	default:
		return false
	}
}

// parseSingleContentEncoding inspects all Content-Encoding header lines as a single coding list,
// returning ("", true) for identity/empty, ("gzip", true) for single-layer gzip, and ("", false)
// for unsupported or stacked encodings (e.g. "gzip, gzip" or "br").
func parseSingleContentEncoding(values []string) (string, bool) {
	coding := ""
	for _, line := range values {
		for part := range strings.SplitSeq(line, ",") {
			tok := strings.ToLower(strings.TrimSpace(part))
			if tok == "" || tok == "identity" {
				continue
			}
			if coding != "" || tok != "gzip" {
				return "", false
			}
			coding = "gzip"
		}
	}
	return coding, true
}

func hasLikelyAssetExtension(normPath string) bool {
	switch strings.ToLower(path.Ext(normPath)) {
	case ".js", ".mjs", ".cjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".webp",
		".avif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".pdf", ".zip",
		".gz", ".tgz", ".br", ".zst", ".wasm", ".mp4", ".webm", ".mp3", ".wav":
		return true
	default:
		return false
	}
}

type cacheControlSummary struct {
	noStore            bool
	unqualifiedPrivate bool
	noTransform        bool
	publicOrSMaxAge    bool
}

// parseCacheControlSummary parses RFC 9111 §5.2 Cache-Control header lines with quoted-string
// handling so commas inside quoted values never spoof directives and qualified `private="field"`
// is never mistaken for full-response `private`.
func parseCacheControlSummary(values []string) cacheControlSummary {
	var sum cacheControlSummary
	for _, line := range values {
		i := 0
		n := len(line)
		for i < n {
			for i < n && (line[i] == ' ' || line[i] == '\t' || line[i] == ',') {
				i++
			}
			if i >= n {
				break
			}
			tokStart := i
			for i < n && line[i] != '=' && line[i] != ',' && line[i] != ' ' && line[i] != '\t' {
				i++
			}
			name := strings.ToLower(line[tokStart:i])
			for i < n && (line[i] == ' ' || line[i] == '\t') {
				i++
			}
			hasVal := false
			if i < n && line[i] == '=' {
				hasVal = true
				i++
				for i < n && (line[i] == ' ' || line[i] == '\t') {
					i++
				}
				if i < n && line[i] == '"' {
					i++
					for i < n {
						if line[i] == '\\' && i+1 < n {
							i += 2
							continue
						}
						if line[i] == '"' {
							i++
							break
						}
						i++
					}
				} else {
					for i < n && line[i] != ',' && line[i] != ' ' && line[i] != '\t' {
						i++
					}
				}
			}
			for i < n && line[i] != ',' {
				i++
			}
			switch name {
			case "no-store":
				if !hasVal {
					sum.noStore = true
				}
			case "private":
				if !hasVal {
					sum.unqualifiedPrivate = true
				}
			case "no-transform":
				if !hasVal {
					sum.noTransform = true
				}
			case "public", "s-maxage":
				sum.publicOrSMaxAge = true
			}
		}
	}
	return sum
}

func (sum cacheControlSummary) restrictsSharedCache() bool {
	if sum.noStore {
		return true
	}
	return sum.unqualifiedPrivate && !sum.publicOrSMaxAge
}

func isolatedCacheControlValue(noTransform bool) string {
	if noTransform {
		return "private, no-store, no-transform"
	}
	return "private, no-store"
}

// isolatedSurrogateControlValue replaces storage directives on Surrogate-Control with no-store
// while preserving non-cache capability tokens such as content="ESI/1.0".
func isolatedSurrogateControlValue(values []string) string {
	var preserved []string
	for _, line := range values {
		i := 0
		n := len(line)
		for i < n {
			for i < n && (line[i] == ' ' || line[i] == '\t' || line[i] == ',') {
				i++
			}
			if i >= n {
				break
			}
			dirStart := i
			for i < n && line[i] != '=' && line[i] != ',' && line[i] != ' ' && line[i] != '\t' {
				i++
			}
			name := strings.ToLower(line[dirStart:i])
			for i < n && (line[i] == ' ' || line[i] == '\t') {
				i++
			}
			if i < n && line[i] == '=' {
				i++
				for i < n && (line[i] == ' ' || line[i] == '\t') {
					i++
				}
				if i < n && line[i] == '"' {
					i++
					for i < n {
						if line[i] == '\\' && i+1 < n {
							i += 2
							continue
						}
						if line[i] == '"' {
							i++
							break
						}
						i++
					}
				} else {
					for i < n && line[i] != ',' && line[i] != ' ' && line[i] != '\t' {
						i++
					}
				}
			}
			dirEnd := i
			for i < n && line[i] != ',' {
				i++
			}
			if name == "content" {
				preserved = append(preserved, strings.TrimSpace(line[dirStart:dirEnd]))
			}
		}
	}
	if len(preserved) == 0 {
		return "no-store"
	}
	return "no-store, " + strings.Join(preserved, ", ")
}

func (s *Server) isBreadcrumbBaseRouteCandidate(rc *RequestContext) bool {
	if s == nil || rc == nil || len(s.breadcrumbs) == 0 || !rc.Mode.DecoysEnabled() {
		return false
	}
	if rc.SuspiciousPath || rc.StaticFastPath {
		return false
	}
	return rc.Method == http.MethodGet && cmp.Or(rc.RawMethod, rc.Method) == http.MethodGet
}

func (s *Server) isBreadcrumbCallerExempt(rc *RequestContext) bool {
	return rc.BypassFurther || rc.KYAVerified || rc.MonitorBypassed || rc.IsScannerDeceptionExempt()
}

func (s *Server) isBreadcrumbEligibleRequest(rc *RequestContext) bool {
	return s.isBreadcrumbBaseRouteCandidate(rc) && !s.isBreadcrumbCallerExempt(rc)
}

func (s *Server) markHTMLBreadcrumbEligibility(rc *RequestContext) {
	if !s.hasHTMLBreadcrumbs || !s.isBreadcrumbEligibleRequest(rc) {
		return
	}
	if strings.TrimSpace(rc.Headers["range"]) != "" || hasLikelyAssetExtension(rc.Path) {
		return
	}
	if parseCacheControlSummary([]string{rc.Headers["cache-control"]}).noTransform {
		return
	}
	for i := range s.breadcrumbs {
		b := &s.breadcrumbs[i]
		if (len(b.htmlHeadLink) == 0 && len(b.htmlHeadComment) == 0 && len(b.htmlBodySnippet) == 0) || (b.labyrinthOnly && !rc.Mode.labyrinthsEnabled()) || !b.matchesStatus(http.StatusOK) {
			continue
		}
		if b.matchesPath(rc.Path, rc.PathTrailingSlash) {
			rc.HasHTMLBreadcrumbs = true
			return
		}
	}
}

func (b *compiledBreadcrumb) matchesStatus(statusCode int) bool {
	if len(b.statusCodes) == 0 {
		return statusCode == http.StatusOK
	}
	_, ok := b.statusCodes[statusCode]
	return ok
}

// ResponseBreadcrumbStage emits configured HTTP Link and X-* discovery headers on genuine
// upstream GET responses (default 200 OK, or opt-in 400/404/422 via status_codes) when upstream
// response header metadata is present (Envoy ext_proc and standalone HTTP proxy modes via
// EvaluateHTTPResponseWithHeadersContext), while preventing shared downstream and CDN caches from
// replaying decorated or caller-exempted variants across differing caller identities.
type ResponseBreadcrumbStage struct{ srv *Server }

func (s *ResponseBreadcrumbStage) Name() string { return "response_breadcrumbs" }

func (s *ResponseBreadcrumbStage) OnResponseHeaders(rc *RequestContext) map[string]string {
	if s == nil || s.srv == nil || !rc.ResponseHeadersPresent || !s.srv.isBreadcrumbBaseRouteCandidate(rc) {
		return nil
	}
	if rc.DeceptionResponse || rc.EntityHoldBlocked || rc.mutationStaged() {
		return nil
	}
	switch rc.ResponseStatusCode {
	case http.StatusOK, http.StatusBadRequest, http.StatusNotFound, http.StatusUnprocessableEntity:
	default:
		return nil
	}
	mediaType := parseBareMediaType(rc.ResponseContentType)
	ccSummary := parseCacheControlSummary(rc.ResponseCacheControl)
	if ccSummary.noTransform {
		rc.ResponseNoTransform = true
	}

	exempt := s.srv.isBreadcrumbCallerExempt(rc)
	routeMatchedSupportedSurface := false
	var (
		out   map[string]string
		links []string
	)
	for i := range s.srv.breadcrumbs {
		b := &s.srv.breadcrumbs[i]
		if b.labyrinthOnly && !rc.Mode.labyrinthsEnabled() {
			continue
		}
		if !b.matchesStatus(rc.ResponseStatusCode) {
			continue
		}
		hasHeaderSurface := b.linkValue != "" || len(b.headers) > 0
		hasHTMLSurface := rc.ResponseStatusCode == http.StatusOK && rc.HTMLBreadcrumbsSupported && (len(b.htmlHeadLink) > 0 || len(b.htmlHeadComment) > 0 || len(b.htmlBodySnippet) > 0) && mediaType == "text/html" && !ccSummary.noTransform
		if !hasHeaderSurface && !hasHTMLSurface {
			continue
		}
		if !b.matchesPath(rc.Path, rc.PathTrailingSlash) || !b.matchesContentType(mediaType) {
			continue
		}
		routeMatchedSupportedSurface = true
		if exempt || !hasHeaderSurface {
			continue
		}
		if b.linkValue != "" && !slices.Contains(links, b.linkValue) {
			links = append(links, b.linkValue)
		}
		for _, kv := range b.headers {
			if _, existsUpstream := rc.UpstreamResponseHeaderSet[kv.key]; existsUpstream {
				continue
			}
			if out == nil {
				out = make(map[string]string, len(b.headers)+2)
			}
			if _, existsLocal := out[kv.key]; !existsLocal {
				out[kv.key] = kv.val
			}
		}
	}
	if len(links) > 0 {
		if out == nil {
			out = make(map[string]string, 2)
		}
		out["link"] = strings.Join(links, ", ")
	}
	headerInjected := len(out) > 0
	if routeMatchedSupportedSurface {
		isoCC := isolatedCacheControlValue(ccSummary.noTransform)
		if !ccSummary.restrictsSharedCache() {
			if out == nil {
				out = make(map[string]string, 2)
			}
			out["cache-control"] = isoCC
		}
		for _, cdnHdr := range targetedCDNCacheHeaders {
			if _, present := rc.UpstreamResponseHeaderSet[cdnHdr]; present {
				if out == nil {
					out = make(map[string]string, 2)
				}
				if cdnHdr == "surrogate-control" {
					out[cdnHdr] = isolatedSurrogateControlValue(rc.ResponseSurrogateControl)
				} else {
					out[cdnHdr] = isoCC
				}
			}
		}
	}
	if headerInjected {
		s.srv.incBreadcrumbInjected("header")
	}
	return out
}

type multiReadCloser struct {
	io.Reader
	io.Closer
}

func hasNonASCIIUTFBOM(buf []byte) bool {
	return bytes.HasPrefix(buf, []byte{0xfe, 0xff}) ||
		bytes.HasPrefix(buf, []byte{0xff, 0xfe}) ||
		bytes.HasPrefix(buf, []byte{0x00, 0x00, 0xfe, 0xff})
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isHTMLWhitespace(b byte) bool {
	switch b {
	case ' ', '\t', '\r', '\n', '\f':
		return true
	default:
		return false
	}
}

func isASCIITagBoundary(b byte) bool {
	return b == '>' || b == '/' || isHTMLWhitespace(b)
}

func isRawTextOrRCDATATag(lowerName string) bool {
	switch lowerName {
	case "script", "style", "title", "textarea", "xmp", "iframe", "noembed", "noframes":
		return true
	default:
		return false
	}
}

// scanStartTagEnd scans an HTML5 start tag from after its tag name to the closing unquoted '>',
// returning (closeIdx, complete). Note: in HTML5 text/html, '/>' never self-closes non-void
// rawtext/RCDATA elements such as <script> or <style>.
func scanStartTagEnd(buf []byte, pos int) (int, bool) {
	i := pos
	for i < len(buf) {
		for i < len(buf) && isHTMLWhitespace(buf[i]) {
			i++
		}
		if i >= len(buf) {
			return -1, false
		}
		if buf[i] == '>' {
			return i, true
		}
		if buf[i] == '/' {
			i++
			if i >= len(buf) {
				return -1, false
			}
			if buf[i] == '>' {
				return i, true
			}
			continue
		}
		for i < len(buf) && buf[i] != '=' && buf[i] != '>' && buf[i] != '/' && !isHTMLWhitespace(buf[i]) {
			i++
		}
		for i < len(buf) && isHTMLWhitespace(buf[i]) {
			i++
		}
		if i >= len(buf) {
			return -1, false
		}
		if buf[i] != '=' {
			continue
		}
		i++
		for i < len(buf) && isHTMLWhitespace(buf[i]) {
			i++
		}
		if i >= len(buf) {
			return -1, false
		}
		switch buf[i] {
		case '"', '\'':
			quote := buf[i]
			i++
			endQ := bytes.IndexByte(buf[i:], quote)
			if endQ < 0 {
				return -1, false
			}
			i += endQ + 1
		default:
			for i < len(buf) && buf[i] != '>' && !isHTMLWhitespace(buf[i]) {
				i++
			}
			if i >= len(buf) {
				return -1, false
			}
		}
	}
	return -1, false
}

// scanEndTagClose scans from after `</name` to the closing '>' (honoring quoted bogus attributes).
func scanEndTagClose(buf []byte, pos int) (int, bool) {
	i := pos
	for i < len(buf) {
		c := buf[i]
		if c == '>' {
			return i, true
		}
		if c == '"' || c == '\'' {
			endQ := bytes.IndexByte(buf[i+1:], c)
			if endQ < 0 {
				return -1, false
			}
			i += 1 + endQ + 1
			continue
		}
		i++
	}
	return -1, false
}

func matchASCIIWordFoldAt(buf []byte, pos int, lowerWord string) bool {
	if pos+len(lowerWord) > len(buf) {
		return false
	}
	for j := range len(lowerWord) {
		c := buf[pos+j]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lowerWord[j] {
			return false
		}
	}
	return true
}

// scanScriptClose implements the WHATWG HTML5 §13.2.5.14-31 script data, script data escaped, and
// script data double-escaped state transitions so `<!-- ... <script> ... </script> ... -->` inside
// inline JavaScript never prematurely terminates <script> scanning.
func scanScriptClose(buf []byte, pos int) (int, bool) {
	const (
		scriptData = iota
		scriptEscaped
		scriptDoubleEscaped
	)
	state := scriptData
	for i := pos; i < len(buf); i++ {
		switch state {
		case scriptData:
			if bytes.HasPrefix(buf[i:], []byte("<!--")) {
				state = scriptEscaped
				i += 3
				continue
			}
			if buf[i] == '<' && i+1 < len(buf) && buf[i+1] == '/' && matchASCIIWordFoldAt(buf, i+2, "script") {
				after := i + 2 + len("script")
				if after < len(buf) && isASCIITagBoundary(buf[after]) {
					endIdx, ok := scanEndTagClose(buf, after)
					if !ok {
						return -1, false
					}
					return endIdx + 1, true
				}
			}
		case scriptEscaped:
			if bytes.HasPrefix(buf[i:], []byte("-->")) {
				state = scriptData
				i += 2
				continue
			}
			if buf[i] == '<' && i+1 < len(buf) {
				if buf[i+1] == '/' && matchASCIIWordFoldAt(buf, i+2, "script") {
					after := i + 2 + len("script")
					if after < len(buf) && isASCIITagBoundary(buf[after]) {
						endIdx, ok := scanEndTagClose(buf, after)
						if !ok {
							return -1, false
						}
						return endIdx + 1, true
					}
				}
				if matchASCIIWordFoldAt(buf, i+1, "script") {
					after := i + 1 + len("script")
					if after < len(buf) && isASCIITagBoundary(buf[after]) {
						state = scriptDoubleEscaped
						i = after
						continue
					}
				}
			}
		case scriptDoubleEscaped:
			if bytes.HasPrefix(buf[i:], []byte("-->")) {
				state = scriptData
				i += 2
				continue
			}
			if buf[i] == '<' && i+1 < len(buf) && buf[i+1] == '/' && matchASCIIWordFoldAt(buf, i+2, "script") {
				after := i + 2 + len("script")
				if after < len(buf) && isASCIITagBoundary(buf[after]) {
					state = scriptEscaped
					i = after
					continue
				}
			}
		}
	}
	return -1, false
}

// scanRawTextClose advances from the start of a rawtext/RCDATA element's content to past its
// matching `</lowerTag ...>` closing tag, returning (-1, false) if the element is still open.
func scanRawTextClose(buf []byte, pos int, lowerTag string) (int, bool) {
	if lowerTag == "script" {
		return scanScriptClose(buf, pos)
	}
	tlen := len(lowerTag)
	for i := pos; i+2+tlen <= len(buf); i++ {
		if buf[i] != '<' || buf[i+1] != '/' {
			continue
		}
		if !matchASCIIWordFoldAt(buf, i+2, lowerTag) {
			continue
		}
		after := i + 2 + tlen
		if after >= len(buf) || !isASCIITagBoundary(buf[after]) {
			continue
		}
		endIdx, ok := scanEndTagClose(buf, after)
		if !ok {
			return -1, false
		}
		return endIdx + 1, true
	}
	return -1, false
}

func isHTMLHeadMetadataTag(lowerName string) bool {
	switch lowerName {
	case "html", "head", "title", "base", "link", "meta", "style", "script", "noscript", "template", "frameset":
		return true
	default:
		return false
	}
}

// scanSafeHTMLInsertionPoints tokenizes an entire HTML5 document (comments, CDATA sections,
// declarations, quoted attributes on standard and dotted custom elements, and rawtext/RCDATA/script
// elements) so literal "</head>" or "</body>" strings never trigger mis-insertion. It reports
// whether any <base> element appears so link injection can be suppressed independently of comments,
// and falls back to an unambiguous </html> closing tag when optional </body> (and/or <body> /
// </head>) is omitted (excluding <frameset> documents).
func scanSafeHTMLInsertionPoints(buf []byte, checkBase bool) (headCloseIdx, bodyCloseIdx int, hasBase bool) {
	headCloseIdx = -1
	bodyCloseIdx = -1
	htmlCloseIdx := -1
	sawBodyOpen := false
	sawBodyContent := false
	sawFrameset := false

	i := 0
	for i < len(buf) {
		lt := bytes.IndexByte(buf[i:], '<')
		if lt < 0 {
			break
		}
		i += lt
		if i+1 >= len(buf) {
			break
		}
		next := buf[i+1]
		if bytes.HasPrefix(buf[i:], []byte("<!--")) {
			if bytes.HasPrefix(buf[i:], []byte("<!-->")) {
				i += 5
				continue
			}
			if bytes.HasPrefix(buf[i:], []byte("<!--->")) {
				i += 6
				continue
			}
			end := bytes.Index(buf[i+4:], []byte("-->"))
			if end < 0 {
				return -1, -1, false
			}
			i += 4 + end + 3
			continue
		}
		if bytes.HasPrefix(buf[i:], []byte("<![CDATA[")) {
			end := bytes.Index(buf[i+9:], []byte("]]>"))
			if end < 0 {
				return -1, -1, false
			}
			i += 9 + end + 3
			continue
		}
		if next == '!' || next == '?' {
			end := bytes.IndexByte(buf[i+2:], '>')
			if end < 0 {
				return -1, -1, false
			}
			i += 2 + end + 1
			continue
		}
		if next == '/' {
			if i+2 >= len(buf) {
				return -1, -1, false
			}
			if !isASCIIAlpha(buf[i+2]) {
				end := bytes.IndexByte(buf[i+2:], '>')
				if end < 0 {
					return -1, -1, false
				}
				i += 2 + end + 1
				continue
			}
			nameStart := i + 2
			nameEnd := nameStart
			for nameEnd < len(buf) && !isASCIITagBoundary(buf[nameEnd]) {
				nameEnd++
			}
			if nameEnd >= len(buf) {
				return -1, -1, false
			}
			closeGt, ok := scanEndTagClose(buf, nameEnd)
			if !ok {
				return -1, -1, false
			}
			tagName := string(bytes.ToLower(buf[nameStart:nameEnd]))
			switch tagName {
			case "head":
				if !sawBodyOpen && headCloseIdx < 0 {
					headCloseIdx = i
				}
			case "body":
				bodyCloseIdx = i
			case "html":
				htmlCloseIdx = i
			}
			i = closeGt + 1
			continue
		}
		if !isASCIIAlpha(next) {
			i++
			continue
		}
		nameStart := i + 1
		nameEnd := nameStart
		for nameEnd < len(buf) && !isASCIITagBoundary(buf[nameEnd]) {
			nameEnd++
		}
		if nameEnd >= len(buf) {
			return -1, -1, false
		}
		tagName := string(bytes.ToLower(buf[nameStart:nameEnd]))
		closeGt, ok := scanStartTagEnd(buf, nameEnd)
		if !ok {
			return -1, -1, false
		}
		if checkBase && tagName == "base" {
			hasBase = true
		}
		switch tagName {
		case "body":
			sawBodyOpen = true
		case "frameset":
			sawFrameset = true
		default:
			if !isHTMLHeadMetadataTag(tagName) {
				sawBodyContent = true
			}
		}
		i = closeGt + 1
		if isRawTextOrRCDATATag(tagName) {
			nextPos, closed := scanRawTextClose(buf, i, tagName)
			if !closed {
				return -1, -1, false
			}
			i = nextPos
		}
	}

	if !sawFrameset && bodyCloseIdx < 0 && htmlCloseIdx >= 0 &&
		(sawBodyOpen || sawBodyContent || (headCloseIdx >= 0 && htmlCloseIdx > headCloseIdx)) {
		bodyCloseIdx = htmlCloseIdx
	}
	return headCloseIdx, bodyCloseIdx, hasBase
}

func applyHTMLBreadcrumbSnippets(buf, headLinkSnippet, headCommentSnippet, bodySnippet []byte) ([]byte, bool) {
	checkBase := len(headLinkSnippet) > 0 || len(bodySnippet) > 0
	headIdx, bodyIdx, hasBase := scanSafeHTMLInsertionPoints(buf, checkBase)
	if hasBase {
		// Suppress URL-bearing link snippets when <base> is present while preserving independent comments.
		headLinkSnippet = nil
		bodySnippet = nil
	}

	var headSnippet []byte
	switch {
	case len(headLinkSnippet) > 0 && len(headCommentSnippet) > 0:
		headSnippet = make([]byte, 0, len(headLinkSnippet)+len(headCommentSnippet))
		headSnippet = append(headSnippet, headLinkSnippet...)
		headSnippet = append(headSnippet, headCommentSnippet...)
	case len(headLinkSnippet) > 0:
		headSnippet = headLinkSnippet
	case len(headCommentSnippet) > 0:
		headSnippet = headCommentSnippet
	}
	allComments := len(headLinkSnippet) == 0

	effHeadIdx := -1
	if len(headSnippet) > 0 {
		if headIdx >= 0 {
			effHeadIdx = headIdx
		} else if allComments && bodyIdx >= 0 {
			effHeadIdx = bodyIdx
		}
	}
	effBodyIdx := -1
	if len(bodySnippet) > 0 && bodyIdx >= 0 {
		effBodyIdx = bodyIdx
	}

	if effHeadIdx < 0 && effBodyIdx < 0 {
		return nil, false
	}
	if effHeadIdx >= 0 && effBodyIdx >= 0 && effHeadIdx == effBodyIdx {
		mutated := make([]byte, 0, len(buf)+len(headSnippet)+len(bodySnippet))
		mutated = append(mutated, buf[:effHeadIdx]...)
		mutated = append(mutated, headSnippet...)
		mutated = append(mutated, bodySnippet...)
		mutated = append(mutated, buf[effHeadIdx:]...)
		return mutated, true
	}
	if effHeadIdx >= 0 && effBodyIdx > effHeadIdx {
		mutated := make([]byte, 0, len(buf)+len(headSnippet)+len(bodySnippet))
		mutated = append(mutated, buf[:effHeadIdx]...)
		mutated = append(mutated, headSnippet...)
		mutated = append(mutated, buf[effHeadIdx:effBodyIdx]...)
		mutated = append(mutated, bodySnippet...)
		mutated = append(mutated, buf[effBodyIdx:]...)
		return mutated, true
	}
	if effBodyIdx >= 0 && effHeadIdx > effBodyIdx {
		mutated := make([]byte, 0, len(buf)+len(headSnippet)+len(bodySnippet))
		mutated = append(mutated, buf[:effBodyIdx]...)
		mutated = append(mutated, bodySnippet...)
		mutated = append(mutated, buf[effBodyIdx:effHeadIdx]...)
		mutated = append(mutated, headSnippet...)
		mutated = append(mutated, buf[effHeadIdx:]...)
		return mutated, true
	}
	if effHeadIdx >= 0 {
		mutated := make([]byte, 0, len(buf)+len(headSnippet))
		mutated = append(mutated, buf[:effHeadIdx]...)
		mutated = append(mutated, headSnippet...)
		mutated = append(mutated, buf[effHeadIdx:]...)
		return mutated, true
	}
	mutated := make([]byte, 0, len(buf)+len(bodySnippet))
	mutated = append(mutated, buf[:effBodyIdx]...)
	mutated = append(mutated, bodySnippet...)
	mutated = append(mutated, buf[effBodyIdx:]...)
	return mutated, true
}

func firstHeaderValueFold(h http.Header, name string) string {
	if val := h.Get(name); val != "" {
		return val
	}
	for k, vals := range h {
		if strings.EqualFold(k, name) && len(vals) > 0 {
			return vals[0]
		}
	}
	return ""
}

func allHeaderValuesFold(h http.Header, name string) []string {
	var out []string
	for k, vals := range h {
		if strings.EqualFold(k, name) {
			out = append(out, vals...)
		}
	}
	return out
}

func deleteHeaderFold(h http.Header, name string) {
	for k := range h {
		if strings.EqualFold(k, name) {
			delete(h, k)
		}
	}
}

func setCanonicalHeaderFold(h http.Header, canonicalName, val string) {
	deleteHeaderFold(h, canonicalName)
	h.Set(canonicalName, val)
}

func finalizeDecoratedHTMLHeaders(h http.Header) {
	// Remove origin ETag and Last-Modified validators (and disable byte-range resumption) so
	// conditional If-None-Match / If-Range requests never splice or reuse a decorated 200 body
	// after a caller becomes exempt.
	deleteHeaderFold(h, "ETag")
	deleteHeaderFold(h, "Last-Modified")
	setCanonicalHeaderFold(h, "Accept-Ranges", "none")

	ccSum := parseCacheControlSummary(allHeaderValuesFold(h, "Cache-Control"))
	isoCC := isolatedCacheControlValue(ccSum.noTransform)
	if !ccSum.restrictsSharedCache() {
		setCanonicalHeaderFold(h, "Cache-Control", isoCC)
	}
	for _, cdnHdr := range targetedCDNCacheHeaders {
		if firstHeaderValueFold(h, cdnHdr) != "" {
			if cdnHdr == "surrogate-control" {
				setCanonicalHeaderFold(h, cdnHdr, isolatedSurrogateControlValue(allHeaderValuesFold(h, cdnHdr)))
			} else {
				setCanonicalHeaderFold(h, cdnHdr, isoCC)
			}
		}
	}
}

// MaybeInjectHTMLBreadcrumbs injects configured browser-inert HTML <head> link and comment cues
// into known-length (<= 256 KiB) 200 OK text/html GET responses in standalone HTTP proxy mode.
// Unknown-length/streaming responses, trailers, no-transform directives, integrity digests, and
// documents containing <base> elements pass through untouched.
func (s *Server) MaybeInjectHTMLBreadcrumbs(rc *RequestContext, resp *http.Response) error {
	if s == nil || rc == nil || !rc.HasHTMLBreadcrumbs || !s.isBreadcrumbEligibleRequest(rc) || resp == nil || resp.Body == nil || resp.Body == http.NoBody {
		return nil
	}
	if resp.StatusCode != http.StatusOK || rc.DeceptionResponse || rc.EntityHoldBlocked || rc.mutationStaged() || rc.ResponseNoTransform {
		return nil
	}
	if resp.Request != nil {
		if resp.Request.Method != http.MethodGet {
			return nil
		}
		if parseCacheControlSummary(allHeaderValuesFold(resp.Request.Header, "Cache-Control")).noTransform {
			return nil
		}
	}
	if resp.ContentLength < 0 || resp.ContentLength > maxBreadcrumbHTMLBytes {
		return nil
	}
	if len(resp.Trailer) > 0 || strings.TrimSpace(firstHeaderValueFold(resp.Header, "Trailer")) != "" {
		return nil
	}
	if parseCacheControlSummary(allHeaderValuesFold(resp.Header, "Cache-Control")).noTransform {
		return nil
	}
	for _, integrityHdr := range []string{"Content-Range", "Content-MD5", "Digest", "Content-Digest", "Repr-Digest", "Want-Content-Digest", "Want-Repr-Digest"} {
		if strings.TrimSpace(firstHeaderValueFold(resp.Header, integrityHdr)) != "" {
			return nil
		}
	}
	ce, ceOK := parseSingleContentEncoding(allHeaderValuesFold(resp.Header, "Content-Encoding"))
	if !ceOK {
		return nil
	}
	if !isASCIICompatibleTextHTMLContentType(firstHeaderValueFold(resp.Header, "Content-Type")) {
		return nil
	}

	var (
		combinedHeadWithLink bytes.Buffer
		combinedHeadComments bytes.Buffer
		combinedBody         bytes.Buffer
	)
	for i := range s.breadcrumbs {
		b := &s.breadcrumbs[i]
		if (len(b.htmlHeadLink) == 0 && len(b.htmlHeadComment) == 0 && len(b.htmlBodySnippet) == 0) || (b.labyrinthOnly && !rc.Mode.labyrinthsEnabled()) || !b.matchesStatus(http.StatusOK) {
			continue
		}
		if !b.matchesPath(rc.Path, rc.PathTrailingSlash) || !b.matchesContentType("text/html") {
			continue
		}
		if len(b.htmlHeadLink) > 0 {
			// Keep a breadcrumb's head comment coupled to its own head link so <base> suppresses
			// that breadcrumb's head cue atomically (preserving legacy safety-guard semantics),
			// while comment-only breadcrumbs (including those paired with html_hidden_link) survive.
			combinedHeadWithLink.Write(b.htmlHeadLink)
			if len(b.htmlHeadComment) > 0 {
				combinedHeadWithLink.Write(b.htmlHeadComment)
			}
		} else if len(b.htmlHeadComment) > 0 {
			combinedHeadComments.Write(b.htmlHeadComment)
		}
		if len(b.htmlBodySnippet) > 0 {
			combinedBody.Write(b.htmlBodySnippet)
		}
	}
	if combinedHeadWithLink.Len() == 0 && combinedHeadComments.Len() == 0 && combinedBody.Len() == 0 {
		return nil
	}
	headLinkBytes := combinedHeadWithLink.Bytes()
	headCommentBytes := combinedHeadComments.Bytes()
	bodyBytes := combinedBody.Bytes()

	if resp.Header == nil {
		resp.Header = make(http.Header, 2)
	}

	if ce == "gzip" {
		return s.injectGzipHTMLBreadcrumbs(resp, headLinkBytes, headCommentBytes, bodyBytes)
	}
	return s.injectKnownLengthHTMLBreadcrumbs(resp, headLinkBytes, headCommentBytes, bodyBytes)
}

func closeAndDetachBodyOnError(resp *http.Response, body io.Closer) {
	_ = body.Close()
	resp.Body = http.NoBody
}

func (s *Server) injectKnownLengthHTMLBreadcrumbs(resp *http.Response, headLinkSnippet, headCommentSnippet, bodySnippet []byte) error {
	origBody := resp.Body
	buf, err := io.ReadAll(io.LimitReader(origBody, maxBreadcrumbHTMLBytes+1))
	if err != nil {
		closeAndDetachBodyOnError(resp, origBody)
		return fmt.Errorf("read upstream html for breadcrumb injection: %w", err)
	}
	if len(buf) > maxBreadcrumbHTMLBytes {
		resp.Body = &multiReadCloser{Reader: io.MultiReader(bytes.NewReader(buf), origBody), Closer: origBody}
		return nil
	}
	_ = origBody.Close()

	if len(resp.Trailer) > 0 || hasNonASCIIUTFBOM(buf) {
		resp.Body = io.NopCloser(bytes.NewReader(buf))
		return nil
	}
	mutated, ok := applyHTMLBreadcrumbSnippets(buf, headLinkSnippet, headCommentSnippet, bodySnippet)
	if !ok {
		resp.Body = io.NopCloser(bytes.NewReader(buf))
		return nil
	}

	resp.Body = io.NopCloser(bytes.NewReader(mutated))
	resp.ContentLength = int64(len(mutated))
	setCanonicalHeaderFold(resp.Header, "Content-Length", strconv.Itoa(len(mutated)))
	resp.TransferEncoding = nil
	finalizeDecoratedHTMLHeaders(resp.Header)
	s.incBreadcrumbInjected("html")
	return nil
}

func tryRewriteGzipHTML(rawCompressed, headLinkSnippet, headCommentSnippet, bodySnippet []byte) ([]byte, bool) {
	gzReader, err := gzip.NewReader(bytes.NewReader(rawCompressed))
	if err != nil {
		return nil, false
	}
	plainBuf, decErr := io.ReadAll(io.LimitReader(gzReader, maxBreadcrumbHTMLBytes+1))
	_ = gzReader.Close()
	if decErr != nil || len(plainBuf) > maxBreadcrumbHTMLBytes || hasNonASCIIUTFBOM(plainBuf) {
		return nil, false
	}

	mutatedPlain, ok := applyHTMLBreadcrumbSnippets(plainBuf, headLinkSnippet, headCommentSnippet, bodySnippet)
	if !ok {
		return nil, false
	}

	var reGz bytes.Buffer
	gzWriter := gzip.NewWriter(&reGz)
	if _, err := gzWriter.Write(mutatedPlain); err != nil {
		return nil, false
	}
	if err := gzWriter.Close(); err != nil {
		return nil, false
	}
	return reGz.Bytes(), true
}

func (s *Server) injectGzipHTMLBreadcrumbs(resp *http.Response, headLinkSnippet, headCommentSnippet, bodySnippet []byte) error {
	origBody := resp.Body
	rawCompressed, err := io.ReadAll(io.LimitReader(origBody, maxBreadcrumbHTMLBytes+1))
	if err != nil {
		closeAndDetachBodyOnError(resp, origBody)
		return fmt.Errorf("read gzipped upstream html for breadcrumb injection: %w", err)
	}
	if len(rawCompressed) > maxBreadcrumbHTMLBytes {
		resp.Body = &multiReadCloser{Reader: io.MultiReader(bytes.NewReader(rawCompressed), origBody), Closer: origBody}
		return nil
	}
	_ = origBody.Close()
	if len(resp.Trailer) > 0 {
		resp.Body = io.NopCloser(bytes.NewReader(rawCompressed))
		return nil
	}

	rewrittenGz, ok := tryRewriteGzipHTML(rawCompressed, headLinkSnippet, headCommentSnippet, bodySnippet)
	if !ok {
		resp.Body = io.NopCloser(bytes.NewReader(rawCompressed))
		return nil
	}

	resp.Body = io.NopCloser(bytes.NewReader(rewrittenGz))
	resp.ContentLength = int64(len(rewrittenGz))
	setCanonicalHeaderFold(resp.Header, "Content-Length", strconv.Itoa(len(rewrittenGz)))
	resp.TransferEncoding = nil
	finalizeDecoratedHTMLHeaders(resp.Header)
	s.incBreadcrumbInjected("html")
	return nil
}
