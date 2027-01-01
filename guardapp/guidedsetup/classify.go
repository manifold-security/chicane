package guidedsetup

import (
	"path"
	"slices"
	"strings"
)

func wordSet(words ...string) map[string]bool {
	m := make(map[string]bool, len(words))
	for _, w := range words {
		m[w] = true
	}
	return m
}

type writeRule struct {
	reason   string
	words    map[string]bool
	segments map[string]bool
}

// writeRules lists write routes that are proposed unchecked, in priority order.
var writeRules = []writeRule{
	{
		reason: "Looks like a sign-in or sign-out route.",
		words: wordSet("login", "logout", "logon", "logoff", "signin", "signout", "signup",
			"auth", "authn", "authz", "authenticate", "authentication", "authorize", "oauth",
			"oauth2", "oidc", "saml", "sso", "openid", "register", "registration", "password",
			"passwd", "mfa", "2fa", "totp", "otp", "webauthn", "passkey", "passkeys", "csrf",
			"xsrf", "token", "refresh", "session", "sessions", "jwks", "introspect", "consent",
			"captcha", "recaptcha", "turnstile", "impersonate"),
		segments: wordSet("sign-in", "sign_in", "sign-out", "sign_out", "sign-up", "sign_up",
			"log-in", "log_in", "log-out", "log_out", "magic-link", "magic_link"),
	},
	{
		reason: "Looks like a health check.",
		words: wordSet("health", "healthz", "healthcheck", "readyz", "ready", "readiness",
			"livez", "liveness", "alive", "ping", "pong", "heartbeat", "keepalive"),
		segments: wordSet("keep-alive", "keep_alive", "up"),
	},
	{
		reason: "Looks like a webhook or callback from another service.",
		words: wordSet("webhook", "webhooks", "hook", "hooks", "callback", "callbacks", "ipn",
			"notify", "incoming", "inbound", "acs",
			"stripe", "paypal", "twilio", "sendgrid", "mailgun", "postmark"),
		segments: wordSet("call-back", "web-hook", "web-hooks"),
	},
	{
		reason: "Looks like telemetry or analytics.",
		words: wordSet("telemetry", "analytics", "metrics", "metric", "track", "tracking",
			"tracker", "beacon", "beacons", "collect", "collector", "pixel", "log", "logs",
			"logging", "logger", "event", "events", "stats", "stat", "rum", "vitals", "trace",
			"traces", "tracing", "spans", "csp", "sentry", "errors", "error",
			"pageview", "pageviews", "impression", "impressions", "click", "clicks", "usage",
			"ingest", "ingestion", "otlp", "monitoring", "instrumentation", "gtm",
			"gtag", "mixpanel", "amplitude", "posthog", "plausible", "matomo"),
		segments: wordSet("batch-events", "client-errors", "report-uri"),
	},
	{
		reason: "Looks like a file upload route.",
		words: wordSet("upload", "uploads", "uploader", "uploading", "import", "imports",
			"attachment", "attachments", "file", "files", "media", "image", "images", "avatar",
			"avatars", "photo", "photos", "asset", "assets", "blob", "blobs", "chunk", "chunks",
			"multipart", "presign", "presigned", "storage", "tus", "bulk", "csv", "video",
			"videos"),
		segments: wordSet("direct_uploads"),
	},
	{
		reason: "Looks like a streaming or realtime route.",
		words: wordSet("stream", "streams", "streaming", "sse", "ws", "wss", "websocket",
			"websockets", "socket", "sockets", "sockjs", "cable", "subscribe",
			"realtime", "poll", "polling", "longpoll", "grpc",
			"completions", "broadcast", "broadcasting", "pusher", "signalr", "negotiate"),
		segments: wordSet("socket.io", "event-stream", "eventsource"),
	},
	{
		reason: "Looks like a search or read-only query.",
		words: wordSet("search", "query", "queries", "lookup", "autocomplete", "suggest",
			"suggestions", "typeahead", "filter", "preview", "validate", "validation", "check",
			"estimate", "msearch", "fetch", "exists"),
	},
}

// writeCaution returns a reason to leave a write route unchecked, or "".
func writeCaution(tmpl string) string {
	low := strings.ToLower(tmpl)
	segs := splitPath(low)
	words := pathWords(low)
	for _, r := range writeRules {
		for _, s := range segs {
			if r.segments[s] {
				return r.reason
			}
		}
		for _, w := range words {
			if r.words[w] {
				return r.reason
			}
		}
	}
	for _, w := range words {
		switch {
		case strings.Contains(w, "webhook") || strings.Contains(w, "callback"):
			return writeRules[2].reason
		case strings.Contains(w, "login") || strings.Contains(w, "logout") || strings.Contains(w, "oauth"):
			return writeRules[0].reason
		case strings.Contains(w, "upload"):
			return writeRules[4].reason
		case strings.Contains(w, "telemetry") || strings.Contains(w, "analytics"):
			return writeRules[3].reason
		}
	}
	return ""
}

func isGraphQLPath(tmpl string) bool {
	for _, s := range splitPath(strings.ToLower(tmpl)) {
		if s == "graphql" || s == "gql" || s == "graphql.json" {
			return true
		}
	}
	return false
}

type decoyKind string

const (
	kindEnv      decoyKind = "env"
	kindGit      decoyKind = "git"
	kindGitLog   decoyKind = "gitlog"
	kindBackup   decoyKind = "backup"
	kindDump     decoyKind = "dump"
	kindLogin    decoyKind = "login"
	kindConfig   decoyKind = "config"
	kindYAML     decoyKind = "yaml"
	kindSpec     decoyKind = "spec"
	kindActuator decoyKind = "actuator"
	kindStatus   decoyKind = "status"
	kindAPI      decoyKind = "api"
	kindPage     decoyKind = "page"
)

var kindLabels = map[decoyKind]string{
	kindEnv:      "Fake secrets file",
	kindGit:      "Fake git config",
	kindGitLog:   "Fake git history",
	kindBackup:   "Fake backup listing",
	kindDump:     "Fake database dump",
	kindLogin:    "Fake admin console",
	kindConfig:   "Fake JSON config",
	kindYAML:     "Fake config file",
	kindSpec:     "Fake API description",
	kindActuator: "Fake admin endpoint",
	kindStatus:   "Fake server status page",
	kindAPI:      "Fake API response",
	kindPage:     "Fake internal page",
}

var (
	assetExts = wordSet(".ico", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".svg",
		".bmp", ".tif", ".tiff", ".map", ".css", ".scss", ".less", ".js", ".mjs", ".cjs",
		".jsx", ".ts", ".tsx", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp4", ".webm",
		".mp3", ".wav", ".ogg", ".m4a", ".mov", ".pdf", ".wasm", ".webmanifest", ".rss",
		".atom", ".ics", ".vcf", ".txt", ".xml", ".cur", ".heic", ".m3u8")
	assetDirs = wordSet("static", "assets", "asset", "images", "img", "image", "fonts", "font",
		"css", "js", "media", "icons", "icon", "public", "_next", "_nuxt", "_astro", "dist",
		"build", "cdn-cgi", "cdn", "favicon", "favicons", "node_modules", "@vite", "uploads",
		"wp-content", "wp-includes", "bundles", "packs", "vendor", "scripts", "styles")
	ignoredNames = wordSet("robots.txt", "humans.txt", "ads.txt", "app-ads.txt", "sellers.json",
		"manifest.json", "site.webmanifest", "browserconfig.xml", "crossdomain.xml",
		"clientaccesspolicy.xml", "security.txt", "service-worker.js", "sw.js", "feed", "rss",
		"atom", "index.html", "index.htm", "index.php", "null", "undefined", "nan", "true",
		"false", "health", "healthz", "readyz", "livez", "ping", "metrics", "favicon",
		"apple-touch-icon", "apple-touch-icon-precomposed", "sitemap", "opensearch.xml",
		"assetlinks.json", "apple-app-site-association", "login", "logout", "signin",
		"signup", "register", "search", "home", "about", "contact", "404", "500")
)

// isOrdinaryMiss reports missing paths that browsers and crawlers request all the time.
func isOrdinaryMiss(low string) bool {
	if low == "/" {
		return true
	}
	base := path.Base(low)
	if ignoredNames[base] || assetExts[path.Ext(base)] {
		return true
	}
	if strings.HasPrefix(base, "favicon") || strings.HasPrefix(base, "apple-touch-icon") ||
		strings.HasPrefix(base, "sitemap") || strings.Contains(low, "acme-challenge") ||
		strings.Contains(low, "security.txt") {
		return true
	}
	segs := splitPath(low)
	if segs[0] == ".well-known" || segs[0] == "cdn-cgi" || strings.HasPrefix(segs[0], "_next") {
		return true
	}
	return slices.ContainsFunc(segs[:len(segs)-1], func(s string) bool { return assetDirs[s] })
}

var (
	loginNames = wordSet("wp-login.php", "wp-admin", "xmlrpc.php", "phpmyadmin", "pma",
		"myadmin", "mysqladmin", "adminer", "adminer.php", "administrator", "admin.php",
		"admin.asp", "admin.aspx", "admin.jsp", "login.php", "login.action", "login.jsp",
		"login.asp", "login.aspx", "jmx-console", "web-console", "phpinfo.php", "info.php",
		"shell.php", "eval-stdin.php", "setup.php", "install.php", "telescope", "_ignition",
		"_profiler", "elmah.axd", "trace.axd", "boaform", "hnap1", "cgi-bin", "webshell",
		"cmd.php", "wso.php", "dbadmin", "sqladmin", "websql", "pgadmin", "rockmongo",
		"adminpanel", "admin_area", "webadmin", "solr", "jenkins", "cpanel", "geoserver")
	loginDirs = wordSet("wp-admin", "phpmyadmin", "pma", "myadmin", "mysqladmin", "adminer",
		"administrator", "jmx-console", "web-console", "cgi-bin", "boaform", "telescope",
		"_ignition", "_profiler", "phpunit", "solr", "geoserver", "wp-includes")
	loginPaths = wordSet("/manager/html", "/manager/text", "/host-manager/html", "/admin/login",
		"/admin/config.php", "/debug/default/view", "/owa/auth/logon.aspx", "/ecp/current/exporttool",
		"/user/login", "/admin", "/admin/index.php", "/console", "/jenkins/login")
	envNames = wordSet(".envrc", ".flaskenv", ".git-credentials", ".netrc", ".npmrc", ".pypirc",
		".htpasswd", ".htaccess", ".pgpass", ".my.cnf", ".s3cfg", ".boto", ".dockercfg",
		".bash_history", ".bashrc", ".zsh_history", ".mysql_history", "id_rsa", "id_dsa",
		"id_ecdsa", "id_ed25519", "authorized_keys", "secrets.txt", "secret.txt",
		"credentials.txt", "passwords.txt", "password.txt", ".passwd", "env.txt",
		"env.example", "dotenv", "configuration.php", "config.php", "settings.php",
		"local_settings.py", "settings.py", "config.inc.php", "db.php", "database.php",
		"web.config", ".user.ini", "php.ini", "application.properties", "app.properties",
		"config.inc", "config.ini", "app.ini", "database.ini", "settings.ini", "env.js",
		"aws-exports.js", "config.js")
	envDirs = wordSet(".aws", ".ssh", ".docker", ".kube", ".gnupg", ".azure", ".gcloud")
	gitDirs = wordSet(".git", ".svn", ".hg", ".bzr", ".cvs", ".gitignore", ".gitmodules",
		".gitconfig", ".gitattributes")
	specNames = wordSet("openapi.json", "openapi.yaml", "openapi.yml", "swagger.json",
		"swagger.yaml", "swagger.yml", "swagger-ui", "swagger-ui.html", "swagger", "api-docs",
		"api-docs.json", "apidocs", "swagger-resources", "openapi", "swagger-config",
		"openapi3.json", "api_docs", "api-docs.yaml")
	configNames = wordSet("config.json", "configuration.json", "settings.json", "secrets.json",
		"secret.json", "credentials.json", "creds.json", "env.json", "environment.json",
		"appsettings.json", "app.config.json", "app-config.json", "app_config.json",
		"aws.json", "aws-config.json", "firebase.json", "firebase-config.json",
		"serviceaccount.json", "service-account.json", "service_account.json", "key.json",
		"keyfile.json", "keys.json", "gcp.json", "gcloud.json", "client_secret.json",
		"client_secrets.json", "local.settings.json", "database.json", "db.json", "sftp.json",
		"sftp-config.json", "launchsettings.json", "auth.json", "tokens.json", "token.json",
		"package.json", "composer.json", "parameters.json", "api-keys.json", "apikeys.json",
		"terraform.tfstate", "debug.json", "wp-json")
	yamlNames = wordSet("config.yml", "config.yaml", "configuration.yml", "configuration.yaml",
		"settings.yml", "settings.yaml", "secrets.yml", "secrets.yaml", "credentials.yml",
		"credentials.yaml", "database.yml", "database.yaml", "application.yml",
		"application.yaml", "application-prod.yml", "application-dev.yml", "app.yml",
		"app.yaml", "compose.yml", "compose.yaml", "dockerfile", ".gitlab-ci.yml",
		".travis.yml", "serverless.yml", "serverless.yaml", "kubeconfig", "kubeconfig.yaml",
		"values.yaml", "parameters.yml", "parameters.yaml", "aws.yml", "aws.yaml",
		"config.toml", "secrets.toml", "settings.toml", "config.xml", "configuration.xml",
		"settings.xml", "database.xml", "web.xml", "server.xml", "tomcat-users.xml",
		"jenkinsfile", "vagrantfile", "procfile", "config.cfg", "config.conf", "app.conf",
		"nginx.conf", "httpd.conf", "my.cnf", "redis.conf", "mongod.conf", "storage.yml",
		"env.yaml", "env.yml")
	backupDirs = wordSet("backup", "backups", "bak", "baks", "dump", "dumps", "db_backup",
		"db-backup", "dbbackup", "_backup", ".backup", "site-backup", "www-backup",
		"db-dumps", "sqlbackup", "sql")
	backupWords = []string{"backup", "dump", "bak", "database", "db", "mysql", "sql", "www",
		"htdocs", "site", "web", "public", "html", "archive", "old", "release", "dist", "app",
		"src", "source", "data", "users", "customers", "export", "full", "prod", "latest",
		"master", "root", "home", "admin", "config", "wordpress"}
	statusNames = wordSet("server-status", "server-info", "nginx_status", "nginx-status",
		"stub_status", "fpm-status", "fpm_status", "apc.php", "opcache.php",
		"balancer-manager", "pprof", "_cat", "_nodes", "_cluster", "_all_dbs")
	actuatorRoots = wordSet("heapdump", "threaddump", "jolokia", "configprops", "httptrace",
		"env", "trace", "mappings", "beans")
)

// scannerKind classifies a lowercase path that automated scanners commonly probe.
// It returns "" for anything else.
func scannerKind(low string) decoyKind {
	segs := splitPath(low)
	if len(segs) == 0 || segs[0] == ".well-known" || segs[0] == "cdn-cgi" {
		return ""
	}
	base := segs[len(segs)-1]
	dirs := segs[:len(segs)-1]
	e := path.Ext(base)
	hasDir := func(set map[string]bool) bool {
		return slices.ContainsFunc(dirs, func(s string) bool { return set[s] })
	}

	if gitDirs[base] || hasDir(gitDirs) {
		switch base {
		case "config", ".gitconfig", ".gitmodules", "hgrc":
			return kindGit
		case ".git", ".svn", ".hg", ".bzr", ".cvs":
			return kindBackup
		}
		return kindGitLog
	}
	if base == ".env" || strings.HasPrefix(base, ".env.") || strings.HasPrefix(base, ".env-") ||
		strings.HasPrefix(base, ".env_") || e == ".env" || envDirs[base] || hasDir(envDirs) ||
		strings.HasPrefix(base, "wp-config") || strings.HasPrefix(base, "id_rsa") {
		if e == ".json" {
			return kindConfig
		}
		return kindEnv
	}
	if base == "actuator" || slices.Contains(dirs, "actuator") || len(segs) == 1 && actuatorRoots[base] {
		return kindActuator
	}
	switch e {
	case ".sql", ".dump", ".bak", ".old", ".orig", ".save", ".swp", ".swo", ".backup", ".bkp",
		".sqlite", ".sqlite3", ".db", ".mdb", ".log":
		return kindDump
	case ".zip", ".tar", ".tgz", ".gz", ".bz2", ".xz", ".7z", ".rar", ".war", ".jar":
		if strings.Contains(base, ".sql") || strings.Contains(base, ".dump") {
			return kindDump
		}
		if hasDir(backupDirs) || slices.ContainsFunc(backupWords, func(w string) bool { return strings.Contains(base, w) }) {
			return kindBackup
		}
	case ".pem", ".key", ".p12", ".pfx", ".jks", ".ppk", ".kdbx", ".tfvars":
		return kindEnv
	}
	if strings.HasSuffix(base, "~") {
		return kindDump
	}
	switch {
	case specNames[base] || slices.Contains(dirs, "swagger-ui") || slices.Contains(dirs, "api-docs") || slices.Contains(dirs, "swagger"):
		return kindSpec
	case statusNames[base] || slices.Contains(dirs, "pprof") || low == "/debug/vars":
		return kindStatus
	case configNames[base] || strings.HasPrefix(base, "appsettings.") && e == ".json" || segs[0] == "wp-json":
		return kindConfig
	case yamlNames[base] || strings.HasPrefix(base, "docker-compose"):
		return kindYAML
	case envNames[base] || e == ".ini" || e == ".properties":
		return kindEnv
	case loginPaths[low] || loginNames[base] || hasDir(loginDirs) || strings.HasPrefix(segs[0], "phpmyadmin"):
		return kindLogin
	}
	switch e {
	case ".php", ".php3", ".php4", ".php5", ".php7", ".phtml", ".asp", ".aspx", ".ashx", ".asmx",
		".axd", ".jsp", ".jspx", ".cgi", ".cfm":
		return kindLogin
	}
	if len(segs) <= 2 && backupDirs[base] || hasDir(backupDirs) && len(segs) <= 3 && !assetExts[e] {
		return kindBackup
	}
	return ""
}

// gitConfigFor maps git files that cannot plausibly hold a secret, such as HEAD, to the
// config file of the same repository.
func gitConfigFor(p, low string) string {
	i := strings.Index(low, "/.git/")
	if i < 0 || len(p) != len(low) {
		return ""
	}
	rest := low[i+len("/.git/"):]
	if rest == "head" || rest == "index" || rest == "packed-refs" || rest == "orig_head" || strings.HasPrefix(rest, "refs/") {
		cfg := p[:i+len("/.git/")] + "config"
		if safePath(cfg, false) {
			return cfg
		}
	}
	return ""
}

// isHiddenPath reports paths with a dot-prefixed segment, such as /.env or /app/.git/HEAD.
func isHiddenPath(low string) bool {
	return strings.Contains(low, "/.")
}

// softTargets are scanner targets that real visitors also type by hand. They are
// proposed unchecked.
var softTargets = wordSet("/admin", "/admin/login", "/user/login", "/console", "/env",
	"/trace", "/mappings", "/beans", "/sql", "/dump", "/jenkins", "/solr")

// isSoftTarget reports scanner targets that deserve a second look before use.
func isSoftTarget(low string) bool {
	if softTargets[low] {
		return true
	}
	segs := splitPath(low)
	switch segs[len(segs)-1] {
	case "config.js", "env.js", "settings.json":
		return true
	case "config.json", "swagger", "openapi", "api-docs", "api_docs", "apidocs":
		return len(segs) > 1
	}
	return false
}

// genericKind picks content for a repeatedly probed path that is not a known target.
func genericKind(low string) decoyKind {
	segs := splitPath(low)
	if ext(low) == ".json" || segs[0] == "api" || segs[0] == "rest" || isVersion(segs[0]) ||
		slices.Contains(segs, "api") || slices.Contains(segs, "graphql") {
		return kindAPI
	}
	return kindPage
}
