package processor

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	defaultLiveStealthTimeout = 5 * time.Second
	defaultLiveTimingSamples  = 5
	maxLiveTimingSamples      = 20
	maxLiveProbeBodyBytes     = 64 * 1024
)

var (
	liveSecretAssignRe = regexp.MustCompile(`(?i)["']?([A-Z0-9_-]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|DSN)[A-Z0-9_-]*)["']?\s*[:=]\s*["']?([A-Za-z0-9_./:@+=-]{8,160})["']?`)
	liveURLCredRe      = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://[^\s:@/"']+:([^\s@/"']{6,128})@`)
)

// LiveStealthAuditOptions configures AuditLiveStealth probes against a running HTTP Chicane endpoint.
type LiveStealthAuditOptions struct {
	TargetURL         string
	HostHeader        string
	BenignPath        string
	DecoyPaths        []string
	SessionCookieName string
	TimingSamples     int
	Timeout           time.Duration
	AllowCatchAll     bool
	Client            *http.Client
}

type liveProbeResp struct {
	statusCode int
	headers    http.Header
	body       string
	duration   time.Duration
}

// AuditLiveStealth probes a live Chicane proxy or honeypot origin over HTTP for wire-level
// deception giveaways: exposed admin surfaces, debug header leakage, Server banner mismatch,
// timing side-channels, static non-rotating canary credentials, and unexpected 200 OK nonsense paths.
func AuditLiveStealth(ctx context.Context, opts LiveStealthAuditOptions) (*StealthAuditReport, error) {
	rawTarget := strings.TrimSpace(opts.TargetURL)
	if rawTarget == "" {
		return nil, errors.New("target URL is required")
	}
	parsedTarget, err := url.Parse(rawTarget)
	if err != nil || (parsedTarget.Scheme != "http" && parsedTarget.Scheme != "https") || parsedTarget.Host == "" {
		return nil, errors.New("invalid target URL: must be an origin-only http:// or https:// URL with a host")
	}
	if parsedTarget.User != nil {
		return nil, errors.New("invalid target URL: userinfo credentials are not permitted")
	}
	if (parsedTarget.Path != "" && parsedTarget.Path != "/") || parsedTarget.RawQuery != "" || parsedTarget.Fragment != "" {
		return nil, fmt.Errorf("invalid target URL %s://%s: must be origin-only without a path prefix, query, or fragment", parsedTarget.Scheme, parsedTarget.Host)
	}
	baseURL := parsedTarget.Scheme + "://" + parsedTarget.Host

	benignPath := cmp.Or(strings.TrimSpace(opts.BenignPath), "/contact")
	if !strings.HasPrefix(benignPath, "/") {
		benignPath = "/" + benignPath
	}
	decoyPaths := opts.DecoyPaths
	if len(decoyPaths) == 0 {
		decoyPaths = []string{"/.env", "/.git/config", "/openapi.json"}
	}
	cookieName := cmp.Or(strings.TrimSpace(opts.SessionCookieName), "session_id")
	if !isValidCookieName(cookieName) {
		return nil, fmt.Errorf("invalid session cookie name %q", cookieName)
	}
	samples := opts.TimingSamples
	if samples <= 0 {
		samples = defaultLiveTimingSamples
	}
	if samples > maxLiveTimingSamples {
		samples = maxLiveTimingSamples
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultLiveStealthTimeout
	}
	noRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	var client *http.Client
	if opts.Client == nil {
		client = &http.Client{
			Timeout:       timeout,
			CheckRedirect: noRedirect,
		}
	} else {
		copied := *opts.Client
		copied.CheckRedirect = noRedirect
		if copied.Timeout <= 0 {
			copied.Timeout = timeout
		}
		client = &copied
	}

	rep := &StealthAuditReport{
		Policy: baseURL,
	}
	failedChecks := make(map[string]struct{})
	evaluatedChecks := 0
	markEvaluated := func() {
		evaluatedChecks++
	}
	markSkipped := func(reason string) {
		rep.SkippedSurfaces = append(rep.SkippedSurfaces, reason)
	}
	addFinding := func(check string, sev StealthSeverity, detail string, surfaces []string) {
		failedChecks[check] = struct{}{}
		slices.Sort(surfaces)
		surfaces = slices.Compact(surfaces)
		rep.Findings = append(rep.Findings, StealthFinding{
			Check:    check,
			Severity: sev,
			Detail:   detail,
			Surfaces: surfaces,
		})
		switch sev {
		case StealthSeverityHigh:
			rep.HighCount++
		case StealthSeverityMedium:
			rep.MediumCount++
		case StealthSeverityLow:
			rep.LowCount++
		}
	}

	doGet := func(path, sessionVal, ua string) (liveProbeResp, error) {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+path, nil)
		if reqErr != nil {
			return liveProbeResp{}, reqErr
		}
		if hostHdr := strings.TrimSpace(opts.HostHeader); hostHdr != "" {
			req.Host = hostHdr
		}
		req.Header.Set("User-Agent", cmp.Or(ua, "Mozilla/5.0 (compatible; ChicaneStealthAudit/1.0)"))
		req.Header.Set("Accept", "*/*")
		if sessionVal != "" {
			req.Header.Set("Cookie", cookieName+"="+sessionVal)
		}
		start := time.Now()
		resp, doErr := client.Do(req) // #nosec G107 -- explicit operator-supplied origin-only target URL
		elapsed := time.Since(start)
		if doErr != nil {
			return liveProbeResp{}, doErr
		}
		defer func() { _ = resp.Body.Close() }()
		bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxLiveProbeBodyBytes))
		if readErr != nil {
			return liveProbeResp{}, readErr
		}
		rep.ExchangesChecked++
		return liveProbeResp{
			statusCode: resp.StatusCode,
			headers:    resp.Header.Clone(),
			body:       string(bodyBytes),
			duration:   elapsed,
		}, nil
	}

	// Check 1: verify admin/metrics/UI endpoints are NOT exposed on the public proxy port
	// (including Chicane's own 401/403 admin challenge/disabled responses).
	markEvaluated()
	var exposedAdmin []string
	for _, ap := range []struct {
		path          string
		okMarker      string
		deniedMarkers []string
	}{
		{"/_extproc/stats", "streams_processed", nil},
		{"/_extproc/activity", "replay_edges", []string{"activity_disabled", "EXTPROC_ADMIN_TOKEN"}},
		{"/_extproc/canaries", "canaries", []string{"canary_inventory_disabled", "EXTPROC_ADMIN_TOKEN"}},
		{"/_extproc/intel", "attackers", []string{"intel_export_disabled", "EXTPROC_ADMIN_TOKEN"}},
		{"/taxii2/", "Chicane Threat Intelligence TAXII 2.1 Server", []string{"taxii_disabled", "EXTPROC_ADMIN_TOKEN"}},
		{"/metrics", "extproc_", nil},
		{"/ui", "Chicane Live Defense Topology", nil},
	} {
		pr, probeErr := doGet(ap.path, "", "curl/8.7.1")
		if probeErr != nil {
			return nil, fmt.Errorf("probe %s%s: %w", baseURL, ap.path, probeErr)
		}
		exposed := pr.statusCode == http.StatusOK && strings.Contains(pr.body, ap.okMarker)
		if !exposed && (pr.statusCode == http.StatusUnauthorized || pr.statusCode == http.StatusForbidden) {
			if strings.Contains(pr.headers.Get("Www-Authenticate"), `realm="extproc-admin"`) {
				exposed = true
			} else {
				for _, dm := range ap.deniedMarkers {
					if strings.Contains(pr.body, dm) {
						exposed = true
						break
					}
				}
			}
		}
		if exposed {
			exposedAdmin = append(exposedAdmin, ap.path)
		}
	}
	if len(exposedAdmin) > 0 {
		addFinding("public_admin_surface_exposed", StealthSeverityHigh,
			"admin/telemetry endpoint is reachable on the public proxy listener; bind EXTPROC_ADMIN_ADDR strictly to loopback or an isolated internal network",
			exposedAdmin)
	}

	// Fetch benign baseline and decoy responses.
	benignResp, err := doGet(benignPath, "stealth-benign-1", "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36")
	if err != nil {
		return nil, fmt.Errorf("probe benign baseline %s: %w", benignPath, err)
	}
	benignHealthy := benignResp.statusCode >= 200 && benignResp.statusCode < 300

	type liveDecoyHit struct {
		path string
		resp liveProbeResp
	}
	var (
		debugLeaks   []string
		liveDecoys   []liveDecoyHit
		probedDecoys []liveDecoyHit
	)
	checkDebugHeaders := func(path string, hdrs http.Header) {
		for _, k := range []string{"X-Defense-Action", "X-Defense-Actor-Class", "X-Decoy-Plugin", "X-Defense-Rule-Id"} {
			if hdrs.Get(k) != "" {
				debugLeaks = append(debugLeaks, fmt.Sprintf("%s (%s)", path, k))
			}
		}
	}
	checkDebugHeaders(benignPath, benignResp.headers)

	for _, rawDP := range decoyPaths {
		dp := strings.TrimSpace(rawDP)
		if dp == "" {
			continue
		}
		if !strings.HasPrefix(dp, "/") {
			dp = "/" + dp
		}
		pr, probeErr := doGet(dp, "stealth-probe-a", "python-httpx/0.28")
		if probeErr != nil {
			return nil, fmt.Errorf("probe decoy %s: %w", dp, probeErr)
		}
		checkDebugHeaders(dp, pr.headers)
		probedDecoys = append(probedDecoys, liveDecoyHit{path: dp, resp: pr})
		if pr.statusCode >= 200 && pr.statusCode < 300 {
			liveDecoys = append(liveDecoys, liveDecoyHit{path: dp, resp: pr})
		}
	}

	// Check 2: debug header exposure (always evaluated across baseline + probed decoys).
	markEvaluated()
	if len(debugLeaks) > 0 {
		addFinding("debug_headers_exposed", StealthSeverityHigh,
			"defense diagnostic headers are exposed on HTTP responses (set EXTPROC_DEBUG_HEADERS=false in production)",
			debugLeaks)
	}

	// Check 3: Server header parity between healthy benign origin and synthetic decoy responses.
	if benignHealthy && len(liveDecoys) > 0 {
		markEvaluated()
		benignServer := strings.TrimSpace(benignResp.headers.Get("Server"))
		var serverMismatch []string
		for _, d := range liveDecoys {
			decoyServer := strings.TrimSpace(d.resp.headers.Get("Server"))
			if benignServer != decoyServer {
				serverMismatch = append(serverMismatch, fmt.Sprintf("%s (origin=%q decoy=%q)", d.path, benignServer, decoyServer))
			}
		}
		if len(serverMismatch) > 0 {
			addFinding("server_header_mismatch", StealthSeverityMedium,
				"Server header differs between real origin and decoy responses; set PROXY_SERVER_HEADER to normalize banners",
				serverMismatch)
		}
	} else {
		markSkipped(fmt.Sprintf("server_header_mismatch (benign_status=%d live_decoys=%d)", benignResp.statusCode, len(liveDecoys)))
	}

	// Check 4: timing side-channel across ALL eligible 2xx decoys with comparable status samples.
	if benignHealthy && len(liveDecoys) > 0 && samples >= 2 {
		benignDurs := make([]time.Duration, 0, samples)
		benignDurs = append(benignDurs, benignResp.duration)
		for i := 1; i < samples; i++ {
			bResp, bErr := doGet(benignPath, fmt.Sprintf("stealth-time-b-%d", i), "Mozilla/5.0")
			if bErr != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				continue
			}
			if bResp.statusCode == benignResp.statusCode {
				benignDurs = append(benignDurs, bResp.duration)
			}
		}
		if len(benignDurs) < 2 {
			markSkipped(fmt.Sprintf("timing_side_channel (insufficient comparable benign samples for %s)", benignPath))
		} else {
			bMed := medianDuration(benignDurs)
			evaluatedAnyTiming := false
			var fastDecoys []string
			for _, d := range liveDecoys {
				decoyDurs := make([]time.Duration, 0, samples)
				decoyDurs = append(decoyDurs, d.resp.duration)
				for i := 1; i < samples; i++ {
					dResp, dErr := doGet(d.path, fmt.Sprintf("stealth-time-d-%d", i), "python-httpx/0.28")
					if dErr != nil {
						if ctx.Err() != nil {
							return nil, ctx.Err()
						}
						continue
					}
					if dResp.statusCode == d.resp.statusCode {
						decoyDurs = append(decoyDurs, dResp.duration)
					}
				}
				if len(decoyDurs) < 2 {
					continue
				}
				evaluatedAnyTiming = true
				dMed := medianDuration(decoyDurs)
				if bMed >= 15*time.Millisecond && dMed > 0 && bMed >= dMed*4 {
					fastDecoys = append(fastDecoys, fmt.Sprintf("%s (%s vs %s %s)", d.path, dMed.Round(time.Millisecond), benignPath, bMed.Round(time.Millisecond)))
				}
			}
			if !evaluatedAnyTiming {
				markSkipped("timing_side_channel (insufficient comparable decoy samples)")
			} else {
				markEvaluated()
				if len(fastDecoys) > 0 {
					addFinding("timing_side_channel", StealthSeverityMedium,
						"decoy median latency is >4x faster than benign origin; configure deception_timing to match origin latency",
						fastDecoys)
				}
			}
		}
	} else {
		markSkipped(fmt.Sprintf("timing_side_channel (benign_status=%d live_decoys=%d samples=%d)", benignResp.statusCode, len(liveDecoys), samples))
	}

	// Check 5: per-session canary credential rotation across ALL credential-bearing 2xx decoys.
	var (
		checkedRotation bool
		staticCanaries  []string
	)
	for _, d := range liveDecoys {
		credsA := extractCredentialMap(d.resp.body)
		if len(credsA) == 0 {
			continue
		}
		secondResp, secondErr := doGet(d.path, "stealth-probe-b-distinct", "python-httpx/0.28")
		if secondErr != nil {
			return nil, fmt.Errorf("probe decoy rotation %s: %w", d.path, secondErr)
		}
		if secondResp.statusCode != d.resp.statusCode {
			continue
		}
		credsB := extractCredentialMap(secondResp.body)
		if len(credsB) == 0 {
			continue
		}
		checkedRotation = true
		for k, vA := range credsA {
			if vB, ok := credsB[k]; ok && vA == vB {
				staticCanaries = append(staticCanaries, fmt.Sprintf("%s (%s)", d.path, k))
			}
		}
	}
	if checkedRotation {
		markEvaluated()
		if len(staticCanaries) > 0 {
			addFinding("static_canary_across_sessions", StealthSeverityHigh,
				fmt.Sprintf("decoy returned identical credential values across distinct %s sessions; embed {{canary_token}} and verify --session-cookie matches the policy's session.cookie_name", cookieName),
				staticCanaries)
		}
	} else {
		markSkipped("static_canary_across_sessions (no credential-bearing 2xx decoy responses observed)")
	}

	// Check 6: scan all fetched decoy responses (including deliberate non-2xx error gates) for Base64URL-decoded JWT tells or overt giveaway strings.
	if len(probedDecoys) > 0 {
		markEvaluated()
		var liveTells []string
		for _, d := range probedDecoys {
			flatHdrs := make(map[string]string, len(d.resp.headers))
			for k, vals := range d.resp.headers {
				if len(vals) > 0 {
					flatHdrs[strings.ToLower(k)] = strings.Join(vals, ", ")
				}
			}
			for _, tell := range findHiddenDeceptionTells(d.resp.body, flatHdrs) {
				liveTells = append(liveTells, fmt.Sprintf("%s (%s)", d.path, tell))
			}
		}
		if len(liveTells) > 0 {
			addFinding("live_hidden_deception_tell", StealthSeverityHigh,
				"live decoy response exposes an overt deception tell in decoded JWT claims, response headers, or body",
				liveTells)
		}
	} else {
		markSkipped("live_hidden_deception_tell (no decoy responses fetched)")
	}

	// Check 7: random unconfigured path must not return 200 OK (skipped on catch-all honeypots).
	if !opts.AllowCatchAll {
		markEvaluated()
		var rnd [6]byte
		_, _ = rand.Read(rnd[:])
		nonsensePath := "/_nonexistent_probe_" + hex.EncodeToString(rnd[:])
		nsResp, nsErr := doGet(nonsensePath, "stealth-ns-1", "Mozilla/5.0")
		if nsErr != nil {
			return nil, fmt.Errorf("probe nonsense path %s: %w", nonsensePath, nsErr)
		}
		if nsResp.statusCode == http.StatusOK {
			addFinding("nonsense_path_200_live", StealthSeverityHigh,
				fmt.Sprintf("random unconfigured path %s returned 200 OK; catch-all 200 responses are a strong honeypot giveaway on inline proxies", nonsensePath),
				[]string{nonsensePath})
		}
	} else {
		markSkipped("nonsense_path_200_live (catch-all allowed)")
	}

	rep.TotalChecks = evaluatedChecks
	rep.PassedChecks = max(0, evaluatedChecks-len(failedChecks))
	slices.Sort(rep.SkippedSurfaces)
	return rep, nil
}

func medianDuration(durs []time.Duration) time.Duration {
	if len(durs) == 0 {
		return 0
	}
	cp := slices.Clone(durs)
	slices.Sort(cp)
	return cp[len(cp)/2]
}

func isValidCookieName(name string) bool {
	if name == "" {
		return false
	}
	for i := range len(name) {
		b := name[i]
		if b <= 0x20 || b >= 0x7f {
			return false
		}
		if strings.IndexByte(`()<>@,;:\"/[]?={}`, b) >= 0 {
			return false
		}
	}
	return true
}

func isNonSecretMetadataKey(key string) bool {
	low := strings.ToLower(strings.TrimSpace(key))
	for _, suffix := range []string{
		"url", "uri", "endpoint", "path", "header", "name", "type",
		"issuer", "scope", "prefix", "hint", "label", "description",
		"field", "param", "cookie", "format", "scheme", "alg", "algorithm",
	} {
		if strings.HasSuffix(low, suffix) {
			return true
		}
	}
	return false
}

// extractCredentialMap extracts keyed credential values from KEY=VALUE, JSON secret
// assignments, and embedded URL credentials while ignoring endpoint metadata fields
// (such as OpenAPI OAuth tokenUrl) and plain HTTP(S) URLs without embedded credentials.
func extractCredentialMap(body string) map[string]string {
	out := make(map[string]string, 4)
	for _, m := range liveSecretAssignRe.FindAllStringSubmatch(body, 24) {
		key := strings.ToLower(strings.TrimSpace(m[1]))
		val := strings.TrimSpace(m[2])
		if key == "" || val == "" || isNonSecretMetadataKey(key) {
			continue
		}
		valLow := strings.ToLower(val)
		if (strings.HasPrefix(valLow, "http://") || strings.HasPrefix(valLow, "https://")) && !strings.ContainsRune(val, '@') {
			continue
		}
		if _, exists := out[key]; !exists {
			out[key] = val
		}
	}
	for i, m := range liveURLCredRe.FindAllStringSubmatch(body, 8) {
		val := strings.TrimSpace(m[1])
		if val != "" {
			out[fmt.Sprintf("url_cred_%d", i)] = val
		}
	}
	return out
}
