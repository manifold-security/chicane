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

// LiveStealthAuditOptions configures AuditLiveStealth probes against a running HTTP Chicane endpoint.
type LiveStealthAuditOptions struct {
	TargetURL     string
	HostHeader    string
	BenignPath    string
	DecoyPaths    []string
	TimingSamples int
	Timeout       time.Duration
	AllowCatchAll bool
	Client        *http.Client
}

type liveProbeResp struct {
	statusCode int
	headers    http.Header
	body       string
	duration   time.Duration
}

// AuditLiveStealth probes a live Chicane proxy or honeypot endpoint over HTTP for wire-level
// deception giveaways: exposed admin surfaces, debug header leakage, Server banner mismatch,
// timing side-channels, static non-rotating canaries, and unexpected 200 OK nonsense paths.
func AuditLiveStealth(ctx context.Context, opts LiveStealthAuditOptions) (*StealthAuditReport, error) {
	rawTarget := strings.TrimSpace(opts.TargetURL)
	if rawTarget == "" {
		return nil, errors.New("target URL is required")
	}
	parsedTarget, err := url.Parse(rawTarget)
	if err != nil || (parsedTarget.Scheme != "http" && parsedTarget.Scheme != "https") || parsedTarget.Host == "" {
		return nil, fmt.Errorf("invalid target URL %q: must be http:// or https:// with a host", rawTarget)
	}
	baseURL := strings.TrimRight(parsedTarget.Scheme+"://"+parsedTarget.Host, "/")

	benignPath := cmp.Or(strings.TrimSpace(opts.BenignPath), "/contact")
	if !strings.HasPrefix(benignPath, "/") {
		benignPath = "/" + benignPath
	}
	decoyPaths := opts.DecoyPaths
	if len(decoyPaths) == 0 {
		decoyPaths = []string{"/.env", "/.git/config", "/openapi.json"}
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
	client := opts.Client
	if client == nil {
		client = &http.Client{
			Timeout: timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	totalChecks := 6
	if opts.AllowCatchAll {
		totalChecks--
	}
	rep := &StealthAuditReport{
		Policy:      baseURL,
		TotalChecks: totalChecks,
	}
	failedChecks := make(map[string]struct{})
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

	doGet := func(path, cookieVal, ua string) (liveProbeResp, error) {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+path, nil)
		if reqErr != nil {
			return liveProbeResp{}, reqErr
		}
		if hostHdr := strings.TrimSpace(opts.HostHeader); hostHdr != "" {
			req.Host = hostHdr
		}
		req.Header.Set("User-Agent", cmp.Or(ua, "Mozilla/5.0 (compatible; ChicaneStealthAudit/1.0)"))
		req.Header.Set("Accept", "*/*")
		if cookieVal != "" {
			req.Header.Set("Cookie", cookieVal)
		}
		start := time.Now()
		resp, doErr := client.Do(req) // #nosec G107 -- explicit operator-supplied audit target URL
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

	// Check 1: verify admin/metrics/UI endpoints are NOT exposed on the public proxy port.
	var exposedAdmin []string
	for _, ap := range []struct {
		path   string
		marker string
	}{
		{"/_extproc/stats", "streams_processed"},
		{"/_extproc/activity", "replay_edges"},
		{"/_extproc/canaries", "canaries"},
		{"/metrics", "extproc_"},
		{"/ui", "Chicane Live Defense Topology"},
	} {
		pr, probeErr := doGet(ap.path, "", "curl/8.7.1")
		if probeErr != nil {
			return nil, fmt.Errorf("probe %s%s: %w", baseURL, ap.path, probeErr)
		}
		if pr.statusCode == http.StatusOK && strings.Contains(pr.body, ap.marker) {
			exposedAdmin = append(exposedAdmin, ap.path)
		}
	}
	if len(exposedAdmin) > 0 {
		addFinding("public_admin_surface_exposed", StealthSeverityHigh,
			"admin/telemetry endpoint is reachable on the public proxy listener; bind EXTPROC_ADMIN_ADDR strictly to loopback or an isolated internal network",
			exposedAdmin)
	}

	// Fetch benign baseline and decoy responses.
	benignResp, err := doGet(benignPath, "session_id=stealth-benign-1", "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36")
	if err != nil {
		return nil, fmt.Errorf("probe benign baseline %s: %w", benignPath, err)
	}

	var (
		debugLeaks     []string
		serverMismatch []string
		firstDecoyPath string
		firstDecoyResp liveProbeResp
		hasLiveDecoy   bool
	)
	checkDebugHeaders := func(path string, hdrs http.Header) {
		for _, k := range []string{"X-Defense-Action", "X-Defense-Actor-Class", "X-Decoy-Plugin", "X-Defense-Rule-Id"} {
			if hdrs.Get(k) != "" {
				debugLeaks = append(debugLeaks, fmt.Sprintf("%s (%s)", path, k))
			}
		}
	}
	checkDebugHeaders(benignPath, benignResp.headers)

	benignServer := strings.TrimSpace(benignResp.headers.Get("Server"))
	for _, dp := range decoyPaths {
		if !strings.HasPrefix(dp, "/") {
			dp = "/" + dp
		}
		pr, probeErr := doGet(dp, "session_id=stealth-probe-a", "python-httpx/0.28")
		if probeErr != nil {
			return nil, fmt.Errorf("probe decoy %s: %w", dp, probeErr)
		}
		checkDebugHeaders(dp, pr.headers)
		if pr.statusCode >= 200 && pr.statusCode < 300 {
			if !hasLiveDecoy {
				hasLiveDecoy = true
				firstDecoyPath = dp
				firstDecoyResp = pr
			}
			decoyServer := strings.TrimSpace(pr.headers.Get("Server"))
			if benignServer != decoyServer {
				serverMismatch = append(serverMismatch, fmt.Sprintf("%s (origin=%q decoy=%q)", dp, benignServer, decoyServer))
			}
		}
	}

	// Check 2: debug header exposure.
	if len(debugLeaks) > 0 {
		addFinding("debug_headers_exposed", StealthSeverityHigh,
			"defense diagnostic headers are exposed on HTTP responses (set EXTPROC_DEBUG_HEADERS=false in production)",
			debugLeaks)
	}

	// Check 3: Server header parity between benign origin and synthetic decoy responses.
	if len(serverMismatch) > 0 {
		addFinding("server_header_mismatch", StealthSeverityMedium,
			"Server header differs between real origin and decoy responses; set PROXY_SERVER_HEADER to normalize banners",
			serverMismatch)
	}

	// Check 4: timing side-channel (only meaningful when a live decoy answered 2xx and benign baseline is measurable).
	if hasLiveDecoy && samples >= 2 {
		benignDurs := make([]time.Duration, 0, samples)
		decoyDurs := make([]time.Duration, 0, samples)
		benignDurs = append(benignDurs, benignResp.duration)
		decoyDurs = append(decoyDurs, firstDecoyResp.duration)
		for i := 1; i < samples; i++ {
			bResp, bErr := doGet(benignPath, fmt.Sprintf("session_id=stealth-time-b-%d", i), "Mozilla/5.0")
			if bErr == nil {
				benignDurs = append(benignDurs, bResp.duration)
			}
			dResp, dErr := doGet(firstDecoyPath, fmt.Sprintf("session_id=stealth-time-d-%d", i), "python-httpx/0.28")
			if dErr == nil {
				decoyDurs = append(decoyDurs, dResp.duration)
			}
		}
		bMed := medianDuration(benignDurs)
		dMed := medianDuration(decoyDurs)
		if bMed >= 15*time.Millisecond && dMed > 0 && bMed >= dMed*4 {
			addFinding("timing_side_channel", StealthSeverityMedium,
				fmt.Sprintf("decoy %s median latency (%s) is >4x faster than benign origin %s (%s); configure deception_timing to match origin latency",
					firstDecoyPath, dMed.Round(time.Millisecond), benignPath, bMed.Round(time.Millisecond)),
				[]string{benignPath, firstDecoyPath})
		}
	}

	// Check 5: per-session canary token rotation check across two independent sessions.
	if hasLiveDecoy && looksLikeSecretTemplate(firstDecoyResp.body) {
		secondResp, secondErr := doGet(firstDecoyPath, "session_id=stealth-probe-b-distinct", "python-httpx/0.28")
		if secondErr != nil {
			return nil, fmt.Errorf("probe decoy rotation %s: %w", firstDecoyPath, secondErr)
		}
		if secondResp.statusCode == firstDecoyResp.statusCode && secondResp.body == firstDecoyResp.body && strings.TrimSpace(secondResp.body) != "" {
			addFinding("static_canary_across_sessions", StealthSeverityHigh,
				fmt.Sprintf("decoy %s returned an identical credential payload across two distinct sessions; embed {{canary_token}} for per-session watermarking", firstDecoyPath),
				[]string{firstDecoyPath})
		}
	}

	// Check 6: random unconfigured path must not return 200 OK (skipped on catch-all honeypots).
	if !opts.AllowCatchAll {
		var rnd [6]byte
		_, _ = rand.Read(rnd[:])
		nonsensePath := "/_nonexistent_probe_" + hex.EncodeToString(rnd[:])
		nsResp, nsErr := doGet(nonsensePath, "session_id=stealth-ns-1", "Mozilla/5.0")
		if nsErr != nil {
			return nil, fmt.Errorf("probe nonsense path %s: %w", nonsensePath, nsErr)
		}
		if nsResp.statusCode == http.StatusOK {
			addFinding("nonsense_path_200_live", StealthSeverityHigh,
				fmt.Sprintf("random unconfigured path %s returned 200 OK; catch-all 200 responses are a strong honeypot giveaway on inline proxies", nonsensePath),
				[]string{nonsensePath})
		}
	}

	rep.PassedChecks = max(0, rep.TotalChecks-len(failedChecks))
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

func looksLikeSecretTemplate(body string) bool {
	upper := strings.ToUpper(body)
	for _, needle := range []string{"SECRET", "PASSWORD", "TOKEN", "DATABASE_URL", "API_KEY", "ACCESS_KEY", "PRIVATE_KEY"} {
		if strings.Contains(upper, needle) {
			return true
		}
	}
	return false
}
