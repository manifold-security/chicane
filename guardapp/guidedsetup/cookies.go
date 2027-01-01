package guidedsetup

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

const (
	maxCookieNameLen = 64
	minCookieScore   = 50
)

// ValidCookieName reports whether name may be used as session.cookie_name.
func ValidCookieName(name string) bool {
	if name == "" || len(name) > maxCookieNameLen {
		return false
	}
	for i := range len(name) {
		c := name[i]
		if !isAlnum(c) && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// knownSessionCookies maps lowercase session cookie names to the framework that sets them.
var knownSessionCookies = map[string]string{
	"sessionid":                        "Django",
	"jsessionid":                       "Java",
	"phpsessid":                        "PHP",
	"connect.sid":                      "Express",
	"express.sid":                      "Express",
	"laravel_session":                  "Laravel",
	"laravel-session":                  "Laravel",
	"_session":                         "Rails",
	"_session_id":                      "Rails",
	"rack.session":                     "Rack",
	"remember_user_token":              "Devise",
	"next-auth.session-token":          "NextAuth",
	"authjs.session-token":             "Auth.js",
	"better-auth.session_token":        "Better Auth",
	"asp.net_sessionid":                "ASP.NET",
	".aspnetcore.session":              "ASP.NET Core",
	".aspnetcore.identity.application": "ASP.NET Core",
	".aspnetcore.cookies":              "ASP.NET Core",
	".aspxauth":                        "ASP.NET",
	"ci_session":                       "CodeIgniter",
	"cakephp":                          "CakePHP",
	"koa.sess":                         "Koa",
	"appsession":                       "Auth0",
	"__session":                        "Firebase or Clerk",
	"auth_session":                     "Lucia",
	"adonis-session":                   "AdonisJS",
	"play_session":                     "Play",
	"keycloak_identity":                "Keycloak",
	"keycloak_session":                 "Keycloak",
	"_oauth2_proxy":                    "OAuth2 Proxy",
	"mod_auth_openidc_session":         "mod_auth_openidc",
	"supabase-auth-token":              "Supabase",
	"wos-session":                      "WorkOS",
	"sails.sid":                        "Sails",
	"remember-me":                      "Spring Security",
	"session":                          "Flask or Spring",
	"session_id":                       "",
	"sid":                              "",
}

var knownSessionPrefixes = []struct{ prefix, framework string }{
	{"wordpress_logged_in_", "WordPress"},
	{"wordpress_sec_", "WordPress"},
	{"next-auth.session-token.", "NextAuth"},
	{"authjs.session-token.", "Auth.js"},
	{"appsession.", "Auth0"},
	{"remember_web_", "Laravel"},
	{"_oauth2_proxy_", "OAuth2 Proxy"},
}

var excludedCookieNames = wordSet(
	// Analytics and advertising.
	"_ga", "_gid", "_gat", "_gcl_au", "_gcl_aw", "_fbp", "_fbc", "fr", "ide", "nid", "muid",
	"_uetsid", "_uetvid", "hubspotutk", "messagesutk", "_hjid", "ajs_anonymous_id",
	"ajs_user_id", "ajs_group_id", "_rdt_uuid", "_ttp", "_tt_enable_cookie", "li_sugr",
	"bcookie", "bscookie", "lidc", "usermatchhistory", "_pin_unauth",
	"_scid", "_sctr", "s_cc", "s_sq", "s_vi", "s_fid", "s_ecid", "mbox",
	"__kla_id", "_derived_epik", "_epik", "ttcsid", "_ym_uid", "_ym_d", "_ym_isad",
	"__stripe_mid", "__stripe_sid",
	"_dd_s", "_dd_s_v2",
	"plausible_ignore", "cto_bundle", "__qca", "_cc_id", "panoramaid",
	"personalization_id", "guest_id", "test_cookie",
	"__gads", "__gpi", "__eoi", "fpid", "fplc", "fpgsid",
	// Consent.
	"cookieconsent", "cookieconsent_status", "cookie_consent", "cookieyes-consent",
	"optanonconsent", "optanonalertboxclosed", "euconsent", "euconsent-v2", "usprivacy",
	"__cmpcc", "__cmpconsent", "didomi_token", "cmplz_consent_mode", "borlabs-cookie",
	"viewed_cookie_policy", "gdpr", "cc_cookie", "osano_consentmanager", "notice_behavior",
	"notice_preferences", "notice_gdpr_prefs", "cmapi_cookie_privacy",
	// CSRF.
	"csrftoken", "csrf", "xsrf-token", "xsrf_token", "_csrf", "csrf_token", "csrf-token",
	"__requestverificationtoken", "crumb", "_gorilla_csrf", "next-auth.csrf-token",
	"authjs.csrf-token", "next-auth.callback-url", "authjs.callback-url",
	"next-auth.pkce.code_verifier", "authjs.pkce.code_verifier", "next-auth.state",
	"authjs.state", "next-auth.nonce", "authjs.nonce",
	// Load balancers and CDNs.
	"awsalb", "awsalbcors", "awsalbtg", "awsalbtgcors", "awselb", "awselbcors",
	"aws-waf-token", "__cf_bm", "cf_clearance", "__cflb", "__cfruid", "_cfuvid",
	"cf_ob_info", "cf_use_ob", "__cfwaitingroom", "_cf_bm", "cf_appsession",
	"cf_authorization", "gclb", "gcp_iap_uid", "arraffinity", "arraffinitysamesite",
	"ak_bmsc", "bm_sv", "bm_sz", "bm_mi", "bm_s", "bm_so", "bm_lso", "_abck", "akavpau_ppsd",
	"reese84", "datadome", "_px", "_px2",
	"_px3", "_pxvid", "_pxhd", "pxcts", "serverid", "route", "routeid", "stickounet",
	"_vercel_jwt", "_vercel_sso_nonce",
	"heroku-session-affinity",
	"__next_preview_data", "__prerender_bypass", "__next_hmr_refresh_hash__",
	"__clerk_db_jwt", "__client_uat", "clerk_active_context", "auth0.is.authenticated",
	"auth0_compat", "did", "did_compat",
	"__cfduid",
	// Preferences.
	"theme", "locale", "lang", "language", "i18next", "i18nextlng", "next_locale",
	"django_language", "timezone", "tz", "currency", "color-scheme", "color_scheme",
	"dark_mode", "darkmode", "sidebar_state", "preferred_language",
	"wordpress_test_cookie", "pll_language", "wp_lang",
)

var excludedCookiePrefixes = []string{
	"_ga_", "_gat_", "_gac_", "_gcl_", "_dc_gtm_", "__utm", "_hj", "__hs", "_pk_", "mtm_",
	"amp_", "amplitude", "mp_", "ph_", "intercom-", "__insp", "_clck", "_clsk", "clsk",
	"_sp_", "ajs_", "rl_", "ab.storage.", "optimizely", "_vwo", "_vis_opt", "amcv_",
	"amcvs_", "kndctr_", "ttcsid", "_uet", "__adroll", "_shopify_", "__obref", "_lc2_",
	"_li_", "drift", "__zlcmid", "crisp-client", "fs_uid", "fs_lua", "_lr_", "mparticle",
	"__ssid", "_mkto_trk", "pardot", "visitor_id", "cebs",
	"_ce.", "sa-user-id", "sbjs_", "_kuid_", "cto_", "_ttp",
	"__cmp", "cmplz_", "cookieyes", "optanon", "didomi", "osano", "cookieconsent",
	"cookie_consent", "borlabs", "klaro", "iubenda", "_iub", "euconsent",
	"awsalb", "awselb", "bigipserver", "f5_", "ts01", "incap_ses_", "visid_incap_",
	"nlbi_", "akavpau", "akaalb", "bm_", "cf_", "__cf", "_cf", "cloudfront-",
	"gcp_iap", "arraffinity", "__uzm", "_px", "sucuri_", "wfwaf-", "citrix_", "nsc_",
	"lb_", "haproxy", "traefik", "_vercel",
	".aspnetcore.antiforgery.", ".aspnetcore.correlation.", ".aspnetcore.openidconnect.nonce.",
	"__requestverificationtoken",
	".aspnetcore.mvc.cookietempdataprovider", ".aspnetcore.culture", "wp-settings",
	"wordpress_test", "woocommerce_items", "woocommerce_cart", "comment_author_",
	"__client_uat", "__clerk_db_jwt", "_legacy_auth0",
	"next-auth.pkce", "authjs.pkce", "__prerender", "__next", "_chicane",
	"pll_", "i18n", "locale", "theme", "lang_",
}

var excludedCookieParts = []string{
	"csrf", "xsrf", "antiforgery", "forgery", "consent", "gdpr", "cookie_policy",
	"cookiepolicy", "cookie-policy", "cookie_notice", "cookienotice", "cookie-notice",
	"cookies_accepted", "cookie_accepted", "accepted_cookies", "accept_cookie",
	"analytics", "tracking", "tracker", "utm_", "campaign", "referr", "affiliate",
	"abtest", "ab_test", "ab-test", "experiment", "variant", "callback-url",
	"callback_url", "code_verifier", "pkce", "nonce", "loadbalanc", "affinity",
	"sticky", "language", "timezone", "preference", "dismiss", "banner", "sidebar",
	"is.authenticated", "is_authenticated", "has_session",
}

// cookieBase strips the __Host- and __Secure- prefixes and lowercases the name.
func cookieBase(name string) string {
	low := strings.ToLower(name)
	for _, p := range []string{"__host-http-", "__host-", "__secure-", "__http-"} {
		low = strings.TrimPrefix(low, p)
	}
	return low
}

func knownFramework(base string) (string, bool) {
	if fw, ok := knownSessionCookies[base]; ok {
		return fw, true
	}
	for _, k := range knownSessionPrefixes {
		if strings.HasPrefix(base, k.prefix) {
			return k.framework, true
		}
	}
	if strings.HasPrefix(base, "sb-") && strings.Contains(base, "-auth-token") {
		return "Supabase", true
	}
	if strings.HasPrefix(base, "cognitoidentityserviceprovider.") && strings.HasSuffix(base, ".idtoken") {
		return "Cognito", true
	}
	if strings.HasPrefix(base, "_") && strings.HasSuffix(base, "_session") && len(base) > len("__session") {
		return "Rails or Phoenix", true
	}
	return "", false
}

func excludedCookie(base string) bool {
	if excludedCookieNames[base] {
		return true
	}
	for _, p := range excludedCookieParts {
		if strings.Contains(base, p) {
			return true
		}
	}
	if _, known := knownSessionCookies[base]; known {
		return false
	}
	for _, p := range excludedCookiePrefixes {
		if strings.HasPrefix(base, p) {
			return true
		}
	}
	return strings.HasSuffix(base, ".sig") || strings.HasSuffix(base, "_sig") ||
		strings.HasSuffix(base, "-legacy") || strings.HasSuffix(base, ".legacy")
}

// cookieHint reports whether a name suggests a session or credential.
func cookieHint(base string) int {
	for _, h := range []string{"sess", "auth", "jwt", "login", "logged", "identity", "remember"} {
		if strings.Contains(base, h) {
			return 40
		}
	}
	for _, w := range strings.FieldsFunc(base, func(r rune) bool { return r == '_' || r == '-' || r == '.' }) {
		switch w {
		case "sid", "ssid", "usid", "jsid", "token", "tok", "access", "refresh", "credential", "creds", "bearer", "sso":
			return 35
		case "user", "uid", "account", "acct", "member", "customer", "key", "ticket", "passport":
			return 15
		}
	}
	if strings.HasSuffix(base, "sid") || strings.HasSuffix(base, "token") {
		return 35
	}
	return 0
}

type cookieStat struct {
	name     string
	base     string
	set      int64 // times the origin set it
	sent     int64 // times clients sent it
	onWrites int64
	httpOnly bool
	short    bool // every value seen was too short to be a session secret
	values   distinctSet
	clients  distinctSet
}

func (c *cookieStat) score() int {
	s := 0
	if _, known := knownFramework(c.base); known {
		s += 100
	} else {
		s += cookieHint(c.base)
	}
	if c.httpOnly {
		s += 30
	}
	if c.set > 0 {
		s += 10
	}
	if c.onWrites > 0 {
		s += 10
	}
	nv, nc := c.values.len(), c.clients.len()
	s += min(nv, 10) * 2
	s += min(nc, 10)
	if nv == 1 && nc >= 3 {
		s -= 60 // one shared value cannot tell visitors apart
	}
	if c.short {
		s -= 60
	}
	return s
}

// plausible reports whether this cookie is good enough to propose without asking.
func (c *cookieStat) plausible() bool {
	if c.score() < minCookieScore || c.short {
		return false
	}
	if c.values.len() == 1 && c.clients.len() >= 3 {
		return false
	}
	if _, known := knownFramework(c.base); known || cookieHint(c.base) >= 35 {
		return true
	}
	// An unfamiliar name needs the origin to have set it HttpOnly with varying values.
	return c.httpOnly && c.set > 0 && c.values.len() >= 2
}

// CookieCandidate is one possible session cookie shown to the operator.
type CookieCandidate struct {
	Name     string `json:"name"`
	Reason   string `json:"reason"`
	Requests int64  `json:"requests"`
	Clients  int    `json:"clients"`
	Values   int    `json:"values"`
	HTTPOnly bool   `json:"http_only"`
	Likely   bool   `json:"likely"`
}

func (c *cookieStat) reason() string {
	var parts []string
	if fw, known := knownFramework(c.base); known {
		if fw != "" {
			parts = append(parts, "Standard "+fw+" session cookie")
		} else {
			parts = append(parts, "Common session cookie name")
		}
	} else if cookieHint(c.base) >= 35 {
		parts = append(parts, "Name looks like a session cookie")
	} else {
		parts = append(parts, "Unfamiliar cookie name")
	}
	if c.httpOnly {
		parts = append(parts, "HttpOnly")
	}
	if c.set > 0 {
		parts = append(parts, "set by your app")
	}
	parts = append(parts, fmt.Sprintf("%s across %s", countDistinct(c.values.len(), "value", "values"), countDistinct(c.clients.len(), "client", "clients")))
	return strings.Join(parts, ", ") + "."
}

func rankCookies(stats map[string]*cookieStat) []CookieCandidate {
	list := make([]*cookieStat, 0, len(stats))
	for _, c := range stats {
		list = append(list, c)
	}
	slices.SortFunc(list, func(a, b *cookieStat) int {
		if pa, pb := a.plausible(), b.plausible(); pa != pb {
			if pa {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(b.score(), a.score()), cmp.Compare(b.sent+b.set, a.sent+a.set), cmp.Compare(a.name, b.name))
	})
	out := make([]CookieCandidate, 0, min(len(list), maxCookieCandidates))
	for _, c := range list[:min(len(list), maxCookieCandidates)] {
		out = append(out, CookieCandidate{
			Name:     c.name,
			Reason:   c.reason(),
			Requests: c.sent + c.set,
			Clients:  c.clients.len(),
			Values:   c.values.len(),
			HTTPOnly: c.httpOnly,
			Likely:   c.plausible(),
		})
	}
	return out
}
