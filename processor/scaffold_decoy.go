package processor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"go.yaml.in/yaml/v4"
)

const (
	maxScaffoldHTMLBytes = 512 * 1024 // 512 KiB cap on fetched target HTML
	maxScaffoldRedirects = 5
	scaffoldHTTPTimeout  = 10 * time.Second
)

var (
	reHTMLTitle          = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reMetaTag            = regexp.MustCompile(`(?is)<meta\b[^>]*>`)
	reAttrKV             = regexp.MustCompile(`(?is)([a-zA-Z0-9:_-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>` + "`" + `]+))`)
	reHrefOrSrc          = regexp.MustCompile(`(?is)\b(?:href|src|action)\s*=\s*(?:"([^"]+)"|'([^']+)')`)
	reSafeHexColor       = regexp.MustCompile(`^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$`)
	reNonPolicySlug      = regexp.MustCompile(`[^a-z0-9-]+`)
	reMultiDash          = regexp.MustCompile(`-+`)
	reTagStrip           = regexp.MustCompile(`<[^>]+>`)
	reWhitespaceCollapse = regexp.MustCompile(`\s+`)
)

// SiteFingerprint holds public brand, navigation, and framework cues extracted from a target site
// to synthesize a realistic, zero-tell decoy subdomain policy.
type SiteFingerprint struct {
	SourceURL       string            `json:"source_url,omitempty"`
	SourceHost      string            `json:"source_host,omitempty"`
	SiteName        string            `json:"site_name"`
	Description     string            `json:"description,omitempty"`
	ThemeColor      string            `json:"theme_color,omitempty"`
	Framework       string            `json:"framework"`
	StaticPrefixes  []string          `json:"static_prefixes"`
	APIPrefixes     []string          `json:"api_prefixes"`
	NavLinks        []string          `json:"nav_links,omitempty"`
	OriginHeaders   map[string]string `json:"origin_headers,omitempty"`
	RequestIDHeader string            `json:"request_id_header,omitempty"`
}

// ScaffoldOptions configures site-cloned decoy policy generation.
type ScaffoldOptions struct {
	SourceURL          string
	HTMLContent        string
	ResponseHeaders    http.Header
	DecoyHosts         []string
	PolicyName         string
	SiteName           string
	CrossPolicyTaint   bool
	TaintTargets       []string
	TaintTTLSeconds    int
	IncludeRobotsTraps bool
	AllowPrivate       bool
}

// ScaffoldResult summarizes a generated decoy policy and its verified kill-chain audit score.
type ScaffoldResult struct {
	PolicyName      string          `json:"policy_name"`
	DecoyHosts      []string        `json:"decoy_hosts"`
	CoveragePercent int             `json:"coverage_percent"`
	CoveredPhases   int             `json:"covered_phases"`
	TotalPhases     int             `json:"total_phases"`
	Fingerprint     SiteFingerprint `json:"fingerprint"`
}

var blockedScaffoldPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // RFC 1122 "this host on this network" (routes to loopback on Linux)
	netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 shared/CGNAT address space (also used by some cloud metadata services)
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
	netip.MustParsePrefix("192.88.99.0/24"),  // RFC 7526 deprecated 6to4 relay anycast
	netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),     // Reserved
	netip.MustParsePrefix("::/96"),           // RFC 4291 deprecated IPv4-compatible IPv6
	netip.MustParsePrefix("64:ff9b::/96"),    // RFC 6052 well-known NAT64 prefix
	netip.MustParsePrefix("64:ff9b:1::/48"),  // RFC 8215 local-use NAT64 prefix
	netip.MustParsePrefix("100::/64"),        // IPv6 discard-only
	netip.MustParsePrefix("2001::/32"),       // RFC 4380 Teredo tunneling
	netip.MustParsePrefix("2001:db8::/32"),   // IPv6 documentation
	netip.MustParsePrefix("2002::/16"),       // RFC 3056 6to4 IPv4-embedded IPv6
	netip.MustParsePrefix("fec0::/10"),       // RFC 3879 deprecated IPv6 site-local
}

func isBlockedScaffoldIP(ip netip.Addr) bool {
	if ip.Zone() != "" {
		return true
	}
	ip = ip.Unmap()
	if !ip.IsValid() ||
		ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() {
		return true
	}
	for _, pfx := range blockedScaffoldPrefixes {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

func sanitizeDisplayURL(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "<invalid-url>"
	}
	return (&url.URL{
		Scheme: u.Scheme,
		Host:   u.Host,
		Path:   u.Path,
	}).String()
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	n := 0
	for _, r := range s {
		if n >= maxRunes {
			break
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}

// FetchSiteSnapshot performs an SSRF-hardened GET of rawURL (blocking private/loopback/link-local
// IPs unless allowPrivate is true) and returns the bounded HTML body and response headers.
func FetchSiteSnapshot(ctx context.Context, rawURL string, allowPrivate bool) (string, http.Header, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", nil, errors.New("parse source url: invalid URL syntax")
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", nil, errors.New("source url must use http or https with a host")
	}
	displayURL := sanitizeDisplayURL(rawURL)
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			host, port, splitErr := net.SplitHostPort(addr)
			if splitErr != nil {
				return nil, splitErr
			}
			ips, lookupErr := net.DefaultResolver.LookupNetIP(dctx, "ip", host)
			if lookupErr != nil {
				return nil, lookupErr
			}
			for _, ip := range ips {
				if !allowPrivate && isBlockedScaffoldIP(ip) {
					return nil, fmt.Errorf("refusing to connect to non-public address %s for %q (pass --allow-private to override)", ip, host)
				}
			}
			var lastErr error
			for _, ip := range ips {
				conn, dialErr := dialer.DialContext(dctx, network, net.JoinHostPort(ip.String(), port))
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			if lastErr != nil {
				return nil, fmt.Errorf("failed to dial %s: %w", addr, lastErr)
			}
			return nil, fmt.Errorf("failed to dial %s: no addresses resolved", addr)
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Timeout:   scaffoldHTTPTimeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxScaffoldRedirects {
				return fmt.Errorf("stopped after %d redirects", maxScaffoldRedirects)
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return fmt.Errorf("refusing redirect to scheme %q", req.URL.Scheme)
			}
			// Clear Referer so query parameters on the initial URL never leak across origins.
			req.Header.Del("Referer")
			return nil
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; policy-scaffolder/1.0)")
	req.Header.Set("Accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1")

	resp, err := client.Do(req)
	if err != nil {
		return "", nil, fmt.Errorf("fetch %q: %s", displayURL, sanitizeTransportErr(err))
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", resp.Header, fmt.Errorf("fetch %q returned HTTP %d", displayURL, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxScaffoldHTMLBytes))
	if err != nil {
		return "", resp.Header, fmt.Errorf("read %q: %w", displayURL, err)
	}
	return string(body), resp.Header, nil
}

// ExtractSiteFingerprint parses public HTML and HTTP headers to infer brand name, description,
// theme color, framework, static asset prefixes, and API prefixes.
func ExtractSiteFingerprint(sourceURL, htmlBody string, headers http.Header) SiteFingerprint {
	fp := SiteFingerprint{
		Framework: "generic",
	}
	if strings.TrimSpace(sourceURL) != "" {
		if u, err := url.Parse(strings.TrimSpace(sourceURL)); err == nil && u.Hostname() != "" {
			fp.SourceHost = strings.ToLower(u.Hostname())
			fp.SourceURL = sanitizeDisplayURL(sourceURL)
		}
	}

	if m := reHTMLTitle.FindStringSubmatch(htmlBody); len(m) == 2 {
		cleaned := cleanHTMLText(m[1], maxDecoyVHostSiteNameLen)
		if cleaned != "" {
			fp.SiteName = cleaned
		}
	}

	for _, tag := range reMetaTag.FindAllString(htmlBody, 64) {
		attrs := parseHTMLTagAttrs(tag)
		name := strings.ToLower(attrs["name"])
		prop := strings.ToLower(attrs["property"])
		content := cleanHTMLText(attrs["content"], 180)
		if content == "" {
			continue
		}
		if (prop == "og:site_name" || name == "application-name") && utf8.RuneCountInString(content) <= maxDecoyVHostSiteNameLen {
			fp.SiteName = content
		}
		if (name == "description" || prop == "og:description") && fp.Description == "" {
			fp.Description = content
		}
		if name == "theme-color" && reSafeHexColor.MatchString(content) {
			fp.ThemeColor = content
		}
	}

	if fp.SiteName == "" {
		if fp.SourceHost != "" {
			fp.SiteName = fp.SourceHost
		} else {
			fp.SiteName = defaultDecoyVHostSiteName
		}
	}
	fp.SiteName = truncateRunes(fp.SiteName, maxDecoyVHostSiteNameLen)

	lowerHTML := strings.ToLower(htmlBody)
	poweredBy := ""
	if headers != nil {
		poweredBy = strings.ToLower(headers.Get("X-Powered-By"))
	}
	switch {
	case strings.Contains(lowerHTML, "/_next/static/") || strings.Contains(lowerHTML, "__next_data__") || strings.Contains(poweredBy, "next.js"):
		fp.Framework = "nextjs"
	case strings.Contains(lowerHTML, "/wp-content/") || strings.Contains(lowerHTML, "/wp-includes/"):
		fp.Framework = "wordpress"
	}

	staticSet := make(map[string]struct{})
	apiSet := make(map[string]struct{})
	addStatic := func(p string) {
		if _, ok := staticSet[p]; !ok {
			staticSet[p] = struct{}{}
			fp.StaticPrefixes = append(fp.StaticPrefixes, p)
		}
	}
	addAPI := func(p string) {
		if _, ok := apiSet[p]; !ok {
			apiSet[p] = struct{}{}
			fp.APIPrefixes = append(fp.APIPrefixes, p)
		}
	}

	for _, match := range reHrefOrSrc.FindAllStringSubmatch(htmlBody, 256) {
		raw := match[1]
		if raw == "" {
			raw = match[2]
		}
		raw = strings.TrimSpace(html.UnescapeString(raw))
		if !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
			continue
		}
		pathOnly, _, _ := strings.Cut(raw, "?")
		pathOnly, _, _ = strings.Cut(pathOnly, "#")
		switch {
		case strings.HasPrefix(pathOnly, "/_next/static/"):
			addStatic("/_next/static/")
		case strings.HasPrefix(pathOnly, "/assets/"):
			addStatic("/assets/")
		case strings.HasPrefix(pathOnly, "/static/"):
			addStatic("/static/")
		case strings.HasPrefix(pathOnly, "/api/v2/"):
			addAPI("/api/v2/")
		case strings.HasPrefix(pathOnly, "/api/v1/"):
			addAPI("/api/v1/")
		case strings.HasPrefix(pathOnly, "/api/"):
			addAPI("/api/")
		default:
			if len(fp.NavLinks) < 6 && len(pathOnly) > 1 && len(pathOnly) <= 48 &&
				!strings.ContainsAny(pathOnly, " \t\r\n\\<>\"'") &&
				!strings.HasPrefix(pathOnly, "/.") &&
				!strings.Contains(pathOnly, ".") &&
				!slices.Contains(fp.NavLinks, pathOnly) {
				fp.NavLinks = append(fp.NavLinks, pathOnly)
			}
		}
	}

	if len(fp.StaticPrefixes) == 0 {
		addStatic("/static/")
	}
	if len(fp.APIPrefixes) == 0 {
		addAPI("/api/")
	}
	if headers != nil {
		// Omit Server because Envoy's default server_header_transformation overwrites Server on the wire;
		// only mirror response headers actually observed on the origin and preserved consistently across
		// both Envoy ext_proc and standalone proxy. When no headers were observed, invent nothing.
		safeMirrorHeaders := []string{
			"x-powered-by",
			"x-frame-options",
			"referrer-policy",
			"permissions-policy",
			"x-xss-protection",
			"x-dns-prefetch-control",
		}
		for _, hk := range safeMirrorHeaders {
			var val string
			if hk == "referrer-policy" {
				rawVals := headers.Values(hk)
				parts := make([]string, 0, len(rawVals))
				for _, rv := range rawVals {
					if t := strings.TrimSpace(rv); t != "" {
						parts = append(parts, t)
					}
				}
				val = strings.Join(parts, ", ")
			} else {
				val = strings.TrimSpace(headers.Get(hk))
			}
			if val == "" || !isValidDeceptionHeaderValue(val) {
				continue
			}
			if fp.OriginHeaders == nil {
				fp.OriginHeaders = make(map[string]string, 4)
			}
			fp.OriginHeaders[hk] = val
		}
		for _, rk := range []string{"x-request-id", "x-correlation-id", "x-amzn-requestid"} {
			if strings.TrimSpace(headers.Get(rk)) != "" {
				fp.RequestIDHeader = rk
				break
			}
		}
	}
	return fp
}

func cleanHTMLText(raw string, maxLen int) string {
	stripped := reTagStrip.ReplaceAllString(raw, " ")
	decoded := html.UnescapeString(stripped)
	collapsed := strings.TrimSpace(reWhitespaceCollapse.ReplaceAllString(decoded, " "))
	if maxLen > 0 && utf8.RuneCountInString(collapsed) > maxLen {
		collapsed = truncateRunes(collapsed, maxLen)
	}
	return collapsed
}

func parseHTMLTagAttrs(tag string) map[string]string {
	out := make(map[string]string, 4)
	for _, m := range reAttrKV.FindAllStringSubmatch(tag, 16) {
		k := strings.ToLower(m[1])
		v := m[2]
		if v == "" {
			v = m[3]
		}
		if v == "" {
			v = m[4]
		}
		out[k] = v
	}
	return out
}

func slugifyPolicyName(raw string) string {
	lower := strings.ToLower(strings.TrimSpace(raw))
	slug := reNonPolicySlug.ReplaceAllString(lower, "-")
	slug = reMultiDash.ReplaceAllString(slug, "-")
	slug = strings.Trim(slug, "-")
	if slug == "" {
		return "decoy-subdomain"
	}
	if len(slug) > 48 {
		slug = strings.TrimRight(slug[:48], "-")
	}
	return slug
}

func deriveDecoyHost(sourceHost string) string {
	h := strings.TrimSpace(strings.ToLower(sourceHost))
	h = strings.TrimPrefix(h, "www.")
	if h == "" || !strings.Contains(h, ".") || net.ParseIP(h) != nil {
		return "staging-api.example.com"
	}
	return "staging-api." + h
}

func renderScaffoldLandingHTML(fp SiteFingerprint, siteTitle string) string {
	accent := fp.ThemeColor
	if accent == "" {
		accent = "#111827"
	}
	desc := fp.Description
	if desc == "" {
		desc = "Internal staging portal and service control plane."
	}
	var nav strings.Builder
	for _, l := range fp.NavLinks {
		fmt.Fprintf(&nav, `<a href="%s">%s</a> `, html.EscapeString(l), html.EscapeString(strings.TrimPrefix(l, "/")))
	}
	var b strings.Builder
	b.Grow(1200)
	b.WriteString("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<title>")
	b.WriteString(html.EscapeString(siteTitle))
	b.WriteString("</title>\n<style>body{font-family:system-ui,-apple-system,sans-serif;max-width:560px;margin:56px auto;padding:0 20px;background:#f8fafc;color:#0f172a}header{border-bottom:1px solid #e2e8f0;padding-bottom:12px;margin-bottom:20px}nav a{margin-right:12px;color:")
	b.WriteString(accent)
	b.WriteString(";text-decoration:none;font-size:.86rem}main{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:24px}label{display:block;font-size:.84rem;margin:12px 0 4px}input{width:100%;box-sizing:border-box;padding:9px;border:1px solid #cbd5e1;border-radius:6px}button{margin-top:16px;padding:10px;width:100%;background:")
	b.WriteString(accent)
	b.WriteString(";color:#fff;border:0;border-radius:6px;cursor:pointer}footer{margin-top:18px;font-size:.8rem;color:#64748b}</style>\n</head>\n<body>\n<header><strong>")
	b.WriteString(html.EscapeString(siteTitle))
	b.WriteString("</strong>")
	if nav.Len() > 0 {
		b.WriteString("<nav>")
		b.WriteString(nav.String())
		b.WriteString("</nav>")
	}
	b.WriteString("</header>\n<main>\n<p>")
	b.WriteString(html.EscapeString(desc))
	b.WriteString("</p>\n<p>Environment <code>{{persona_env_id}}</code> · revision <code>{{persona_commit_sha}}</code></p>\n<p>Internal staging interface — programmatic access requires a provisioned service token (request <code>{{persona_request_id}}</code>).</p>\n<footer>API docs: <a href=\"/openapi.json\">OpenAPI</a> · <a href=\"/.well-known/mcp.json\">MCP</a> · <a href=\"/internal/sts/assume\">STS</a></footer>\n</main>\n</body>\n</html>\n")
	return b.String()
}

// ScaffoldDecoyPolicyYAML builds a self-contained, brand-consistent decoy_vhost YAML policy that
// validates cleanly and passes AuditPolicyCoverage at 100% (7/7 kill-chain phases).
func ScaffoldDecoyPolicyYAML(ctx context.Context, opts ScaffoldOptions) ([]byte, *ScaffoldResult, error) {
	htmlBody := opts.HTMLContent
	headers := opts.ResponseHeaders
	if htmlBody == "" && strings.TrimSpace(opts.SourceURL) != "" {
		var err error
		htmlBody, headers, err = FetchSiteSnapshot(ctx, opts.SourceURL, opts.AllowPrivate)
		if err != nil {
			return nil, nil, err
		}
	}

	fp := ExtractSiteFingerprint(opts.SourceURL, htmlBody, headers)
	if custom := strings.TrimSpace(opts.SiteName); custom != "" {
		fp.SiteName = custom
	}
	fp.SiteName = truncateRunes(fp.SiteName, maxDecoyVHostSiteNameLen)

	hosts := make([]string, 0, len(opts.DecoyHosts)+1)
	for i, h := range opts.DecoyHosts {
		nh := normalizeHost(h)
		if nh == "" {
			return nil, nil, fmt.Errorf("decoy host[%d] %q must not be empty", i, h)
		}
		if !slices.Contains(hosts, nh) {
			hosts = append(hosts, nh)
		}
	}
	if len(hosts) == 0 {
		hosts = append(hosts, deriveDecoyHost(fp.SourceHost))
	}

	policyName := strings.TrimSpace(opts.PolicyName)
	if policyName == "" {
		policyName = slugifyPolicyName(fp.SiteName + "-decoy")
	}

	siteTitle := fp.SiteName
	if !strings.Contains(strings.ToLower(siteTitle), "staging") && !strings.Contains(strings.ToLower(siteTitle), "internal") {
		candidate := siteTitle + " — Internal Staging"
		if utf8.RuneCountInString(candidate) <= maxDecoyVHostSiteNameLen {
			siteTitle = candidate
		}
	}

	taintTTL := opts.TaintTTLSeconds
	if opts.CrossPolicyTaint && taintTTL == 0 {
		taintTTL = defaultDecoyVHostTaintTTL
	}
	robotsTrue := true
	serviceSlug := slugifyPolicyName(fp.SiteName)
	landingHTML := renderScaffoldLandingHTML(fp, siteTitle)

	doc := map[string]any{
		"name":        policyName,
		"description": fmt.Sprintf("Auto-scaffolded zero-upstream decoy subdomain for %s.", fp.SiteName),
		"hosts":       hosts,
		"session": map[string]any{
			"cookie_name":      "__Host-stg-sid",
			"trusted_xff_hops": 0,
			"ttl_seconds":      1800,
		},
		"deception_timing": map[string]any{
			"min_ms": 15,
			"max_ms": 45,
		},
		"decoy_vhost": func() map[string]any {
			m := map[string]any{
				"enabled":             true,
				"site_name":           siteTitle,
				"robots_disallow_all": robotsTrue,
				"landing_html":        landingHTML,
				"cross_policy_taint":  opts.CrossPolicyTaint,
			}
			if taintTTL != 0 {
				m["taint_ttl_seconds"] = taintTTL
			}
			if len(opts.TaintTargets) > 0 {
				m["taint_targets"] = opts.TaintTargets
			}
			if opts.IncludeRobotsTraps {
				m["robots_disallow_paths"] = []string{
					"/api/internal/auth/token",
					"/api/v2/internal/backup-unlock",
					"/internal/sts/assume",
					"/internal/mcp",
					"/api/v2/internal/audit-leases",
				}
			}
			return m
		}(),
		"routing": map[string]any{
			"static_prefixes":  fp.StaticPrefixes,
			"api_prefixes":     fp.APIPrefixes,
			"protected_writes": []any{},
		},
		"decoys": []map[string]any{
			{
				"id":           "openapi-recon-bait",
				"type":         "json_template",
				"paths":        []string{"/openapi.json", "/swagger.json"},
				"content_type": "application/json; charset=utf-8",
				"json": map[string]any{
					"openapi": "3.1.0",
					"info": map[string]any{
						"title":   siteTitle + " API",
						"version": "2.4.0-staging",
					},
					"components": map[string]any{
						"securitySchemes": map[string]any{
							"bearerAuth": map[string]any{
								"type":         "http",
								"scheme":       "bearer",
								"bearerFormat": "JWT",
							},
						},
					},
					"paths": map[string]any{
						"/api/internal/auth/token": map[string]any{
							"post": map[string]any{
								"summary": "Exchange service credentials",
								"requestBody": map[string]any{
									"required": true,
									"content": map[string]any{
										"application/json": map[string]any{
											"schema": map[string]any{
												"type": "object",
												"properties": map[string]any{
													"grant_type":    map[string]any{"type": "string", "enum": []string{"password", "client_credentials", "lease_token"}},
													"email":         map[string]any{"type": "string"},
													"password":      map[string]any{"type": "string"},
													"client_id":     map[string]any{"type": "string"},
													"client_secret": map[string]any{"type": "string"},
													"lease_token":   map[string]any{"type": "string"},
												},
											},
										},
									},
								},
								"responses": map[string]any{
									"200": map[string]any{"description": "Short-lived Bearer JWT issued"},
									"400": map[string]any{"description": "Missing required authentication credentials"},
									"401": map[string]any{"description": "Invalid or expired credentials"},
								},
							},
						},
						"/api/v2/graphql": map[string]any{
							"post": map[string]any{
								"summary": "Internal GraphQL gateway",
								"security": []map[string]any{
									{},
									{"bearerAuth": []string{}},
								},
								"requestBody": map[string]any{
									"required": true,
									"content": map[string]any{
										"application/json": map[string]any{
											"schema": map[string]any{
												"type":     "object",
												"required": []string{"query"},
												"properties": map[string]any{
													"query":         map[string]any{"type": "string"},
													"operationName": map[string]any{"type": "string"},
													"variables":     map[string]any{"type": "object"},
												},
											},
										},
									},
								},
								"responses": map[string]any{
									"200": map[string]any{"description": "GraphQL execution result envelope"},
									"400": map[string]any{"description": "GraphQL syntax or parse failure"},
								},
							},
						},
						"/internal/mcp": map[string]any{
							"post": map[string]any{
								"summary": "Internal MCP JSON-RPC tool server",
								"security": []map[string]any{
									{},
									{"bearerAuth": []string{}},
								},
								"requestBody": map[string]any{
									"required": true,
									"content": map[string]any{
										"application/json": map[string]any{
											"schema": map[string]any{
												"type":     "object",
												"required": []string{"jsonrpc", "method"},
												"properties": map[string]any{
													"jsonrpc": map[string]any{"type": "string"},
													"id":      map[string]any{"type": []string{"string", "integer"}},
													"method":  map[string]any{"type": "string"},
													"params":  map[string]any{"type": "object"},
												},
											},
										},
									},
								},
								"responses": map[string]any{
									"200": map[string]any{"description": "JSON-RPC 2.0 response"},
									"202": map[string]any{"description": "Notification accepted"},
									"400": map[string]any{"description": "Invalid JSON-RPC request"},
								},
							},
						},
						"/internal/sts/assume": map[string]any{
							"get": map[string]any{
								"summary": "Temporary backup STS lease",
								"responses": map[string]any{
									"200": map[string]any{"description": "Scoped temporary STS credentials"},
								},
							},
						},
						"/api/v2/internal/audit-leases": map[string]any{
							"get": map[string]any{
								"summary": "Paginated audit lease feed",
								"parameters": []map[string]any{
									{"name": "page", "in": "query", "schema": map[string]any{"type": "integer", "minimum": 1}},
									{"name": "cursor", "in": "query", "schema": map[string]any{"type": "string"}},
								},
								"responses": map[string]any{
									"200": map[string]any{"description": "Paginated audit lease page"},
									"400": map[string]any{"description": "Invalid pagination cursor"},
								},
							},
						},
					},
					"x-build-trace": "oa_{{canary_token}}",
				},
			},
			{
				"id":           "mcp-discovery-bait",
				"type":         "json_template",
				"paths":        []string{"/.well-known/mcp.json", "/mcp.json"},
				"content_type": "application/json; charset=utf-8",
				"json": map[string]any{
					"name":      serviceSlug + "-mcp",
					"endpoint":  "/internal/mcp",
					"transport": "streamable-http",
					"auth": map[string]any{
						"type":           "bearer",
						"required_for":   "privileged_tools",
						"token_endpoint": "/api/internal/auth/token",
					},
					"discovery_etag": "mcpd_{{canary_token}}",
				},
			},
			{
				"id":           "dotenv-secrets-bait",
				"type":         "text_template",
				"paths":        []string{"/.env", "/.env.backup"},
				"content_type": "text/plain; charset=utf-8",
				"body":         fmt.Sprintf("APP_NAME=%s\nAPP_ENV={{persona_env_id}}\nDATABASE_URL=postgres://svc_ro:pg_{{canary_token}}@{{persona_db_host}}:5432/%s\nINTERNAL_AUTH_URL=/api/internal/auth/token\nINTERNAL_STS_URL=/internal/sts/assume\n", serviceSlug, serviceSlug),
			},
			{
				"id":    "backup-unlock-gate",
				"type":  "near_miss_gate",
				"paths": []string{"/api/v2/internal/backup-unlock"},
				"near_miss_gate": map[string]any{
					"token_prefix": "gate_",
					"next_url":     "/api/v2/internal/audit-leases?page=1",
				},
			},
			{
				"id":    "internal-auth-trap",
				"type":  "synthetic_auth_trap",
				"paths": []string{"/api/internal/auth/token"},
				"synthetic_auth": map[string]any{
					"issuer":                    defaultAuthIssuerForDomain(extractPersonaDomain(append(slices.Clone(hosts), fp.SourceHost))),
					"audience":                  serviceSlug + "-admin",
					"token_prefix":              "jwt_",
					"require_minted_credential": true,
					"protected_read_paths":      []string{"/api/internal/admin/session"},
					"next_url":                  "/api/v2/internal/audit-leases?page=1",
				},
			},
			{
				"id":    "internal-graphql-trap",
				"type":  "synthetic_graphql_trap",
				"paths": []string{"/api/v2/graphql"},
				"synthetic_graphql": map[string]any{
					"service_name":    serviceSlug + "-graph",
					"token_prefix":    "gql_",
					"auth_endpoint":   "/api/internal/auth/token",
					"unlock_endpoint": "/api/v2/internal/backup-unlock",
					"next_url":        "/api/v2/internal/audit-leases?page=1",
				},
			},
			{
				"id":    "internal-mcp-trap",
				"type":  "synthetic_mcp_trap",
				"paths": []string{"/internal/mcp"},
				"synthetic_mcp": map[string]any{
					"server_name":     serviceSlug + "-mcp",
					"token_prefix":    "mcp_",
					"auth_endpoint":   "/api/internal/auth/token",
					"unlock_endpoint": "/api/v2/internal/backup-unlock",
					"next_url":        "/api/v2/internal/audit-leases?page=1",
				},
			},
			{
				"id":    "internal-cloud-sts-trap",
				"type":  "synthetic_cloud_trap",
				"paths": []string{"/internal/sts/assume", "/api/v2/cloud/sts-token"},
				"synthetic_cloud": map[string]any{
					"provider":        "aws-sts",
					"role_name":       serviceSlug + "-backup-ro",
					"region":          "us-east-1",
					"token_prefix":    "cld_",
					"presign_paths":   []string{"/internal/storage/presign"},
					"auth_endpoint":   "/api/internal/auth/token",
					"unlock_endpoint": "/api/v2/internal/backup-unlock",
					"next_url":        "/api/v2/internal/audit-leases?page=1",
				},
			},
			{
				"id":    "audit-leases-labyrinth",
				"type":  "paginated_labyrinth",
				"paths": []string{"/api/v2/internal/audit-leases"},
				"labyrinth": map[string]any{
					"hop_paths":          []string{"/api/v2/internal/audit-leases", "/api/v2/internal/snapshots"},
					"page_size":          15,
					"omit_cursor_header": true,
					"id_prefix":          "lease_",
					"key_prefix":         "kms_",
				},
			},
		},
	}
	deceptionHdrs := map[string]any{}
	if len(fp.OriginHeaders) > 0 {
		deceptionHdrs["headers"] = fp.OriginHeaders
	}
	if fp.RequestIDHeader != "" {
		deceptionHdrs["request_id_header"] = fp.RequestIDHeader
	}
	if len(deceptionHdrs) > 0 {
		doc["deception_headers"] = deceptionHdrs
	}

	var buf bytes.Buffer
	buf.WriteString("# yaml-language-server: $schema=./schema.json\n")
	buf.WriteString("# Auto-scaffolded zero-upstream decoy subdomain policy.\n")
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, nil, fmt.Errorf("encode scaffold YAML: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, nil, fmt.Errorf("close YAML encoder: %w", err)
	}
	outBytes := buf.Bytes()

	// Self-verify the emitted policy through the exact strict YAML loader, validator, and coverage audit.
	pol, err := ParsePolicyBytes(outBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("scaffold self-validation failed: %w", err)
	}
	rep := AuditPolicyCoverage(pol)
	return outBytes, &ScaffoldResult{
		PolicyName:      pol.Name,
		DecoyHosts:      pol.Hosts,
		CoveragePercent: rep.CoveragePercent,
		CoveredPhases:   rep.CoveredPhases,
		TotalPhases:     rep.TotalPhases,
		Fingerprint:     fp,
	}, nil
}

// ParsePolicyBytes strictly decodes and validates an in-memory site policy YAML document without imports.
func ParsePolicyBytes(data []byte) (*PolicySubset, error) {
	if len(data) > maxPolicyFileBytes {
		return nil, fmt.Errorf("policy exceeds maximum size of %d bytes", maxPolicyFileBytes)
	}
	var pol PolicySubset
	if err := parsePolicyYAML(data, &pol, false); err != nil {
		return nil, err
	}
	if len(pol.Imports) > 0 {
		return nil, errors.New("in-memory policy parsing does not resolve imports")
	}
	if err := pol.Validate(); err != nil {
		return nil, err
	}
	return &pol, nil
}
