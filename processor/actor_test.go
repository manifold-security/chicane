package processor

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSessionTelemetryClassify(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		setup     func(*SessionTelemetry)
		wantClass ActorClass
		minConf   float64
	}{
		{
			name:      "insufficient history returns unknown",
			setup:     func(st *SessionTelemetry) { st.Record(100.0, false, false, "Mozilla/5.0") },
			wantClass: ActorUnknown,
			minConf:   0.50,
		},
		{
			name: "shibboleth model disclosure takes highest precedence",
			setup: func(st *SessionTelemetry) {
				st.DisclosedModel = "glm-5.3-flash"
				st.FormRendered = true
				st.StaticCount = 10
			},
			wantClass: ActorAIAgent,
			minConf:   0.95,
		},
		{
			name: "cross-session watermark bleed without LLM evidence classifies as classic_script",
			setup: func(st *SessionTelemetry) {
				st.WatermarkBleed = true
			},
			wantClass: ActorClassicScript,
			minConf:   0.94,
		},
		{
			name: "cross-session watermark bleed with AI-crawler UA falls through to classic_script 0.94",
			setup: func(st *SessionTelemetry) {
				st.Record(1.0, false, false, "Mozilla/5.0 (compatible; GPTBot/1.0)")
				st.WatermarkBleed = true
			},
			wantClass: ActorClassicScript,
			minConf:   0.94,
		},
		{
			name: "cross-session watermark bleed with script UA falls through to classic_script 0.94",
			setup: func(st *SessionTelemetry) {
				st.Record(1.0, false, false, "python-requests/2.32.0")
				st.WatermarkBleed = true
			},
			wantClass: ActorClassicScript,
			minConf:   0.94,
		},
		{
			name: "cross-session watermark bleed with metronomic cadence excludes ai_agent and stays classic_script 0.94",
			setup: func(st *SessionTelemetry) {
				for i := range 5 {
					st.Record(1.0+float64(i)*2.0, false, false, "Mozilla/5.0")
				}
				st.CanaryTripped = true
				st.WatermarkBleed = true
			},
			wantClass: ActorClassicScript,
			minConf:   0.94,
		},
		{
			name: "cross-session watermark bleed with LLM probe or think-time cadence classifies as ai_agent",
			setup: func(st *SessionTelemetry) {
				st.WatermarkBleed = true
				for _, ts := range []float64{1.0, 2.6, 6.4, 8.5, 15.2} {
					st.Record(ts, false, false, "Mozilla/5.0")
				}
			},
			wantClass: ActorAIAgent,
			minConf:   0.95,
		},
		{
			name: "same-origin canary token replay without LLM cadence classifies as classic_script",
			setup: func(st *SessionTelemetry) {
				st.CanaryTripped = true
				st.CanaryTokenReplayed = true
			},
			wantClass: ActorClassicScript,
			minConf:   0.90,
		},
		{
			name: "canary token replay with LLM think-time cadence classifies as ai_agent",
			setup: func(st *SessionTelemetry) {
				st.Record(1.0, false, false, "Mozilla/5.0")
				st.Record(4.5, false, false, "Mozilla/5.0")
				st.CanaryTripped = true
				st.CanaryTokenReplayed = true
			},
			wantClass: ActorAIAgent,
			minConf:   0.90,
		},
		{
			name: "confirmed blind script replay is not overridden by canary token replay",
			setup: func(st *SessionTelemetry) {
				st.ProbeScriptReplay = true
				st.CanaryTripped = true
				st.CanaryTokenReplayed = true
			},
			wantClass: ActorClassicScript,
			minConf:   0.90,
		},
		{
			name: "curl UA replaying canary token surfaces 0.92 replay verdict over 0.88 script UA",
			setup: func(st *SessionTelemetry) {
				st.Record(1.0, false, false, "curl/8.7.1")
				st.Record(3.5, false, false, "curl/8.7.1")
				st.CanaryTripped = true
				st.CanaryTokenReplayed = true
			},
			wantClass: ActorClassicScript,
			minConf:   0.92,
		},
		{
			name: "metronomic browser-UA script replaying canary token stays classic_script with 0.92 replay evidence",
			setup: func(st *SessionTelemetry) {
				for i := range 5 {
					st.Record(10.0+float64(i)*2.0, false, false, "Mozilla/5.0")
				}
				st.CanaryTripped = true
				st.CanaryTokenReplayed = true
			},
			wantClass: ActorClassicScript,
			minConf:   0.92,
		},
		{
			name: "ARTEX norma UA replaying canary token upgrades to 0.96 ai_agent replay verdict",
			setup: func(st *SessionTelemetry) {
				st.Record(1.0, false, false, "norma/0.4")
				st.CanaryTripped = true
				st.CanaryTokenReplayed = true
			},
			wantClass: ActorAIAgent,
			minConf:   0.96,
		},
		{
			name: "ARTEX enrichment prober User-Agent classifies as ai_agent on first hit",
			setup: func(st *SessionTelemetry) {
				st.Record(1.0, false, false, "artex-enrich/1.0")
			},
			wantClass: ActorAIAgent,
			minConf:   0.90,
		},
		{
			name: "ARTEX norma WebFetch User-Agent classifies as ai_agent on first hit",
			setup: func(st *SessionTelemetry) {
				st.Record(1.0, false, false, "norma/0.4")
			},
			wantClass: ActorAIAgent,
			minConf:   0.90,
		},
		{
			name: "cognitive probe LLM repair confirms ai_agent",
			setup: func(st *SessionTelemetry) {
				st.ProbeLLMConfirmed = true
			},
			wantClass: ActorAIAgent,
			minConf:   0.95,
		},
		{
			name: "cognitive probe blind replay confirms classic_script",
			setup: func(st *SessionTelemetry) {
				st.ProbeScriptReplay = true
			},
			wantClass: ActorClassicScript,
			minConf:   0.90,
		},
		{
			name: "declared script user-agent classifies as classic_script",
			setup: func(st *SessionTelemetry) {
				st.Record(1.0, false, false, "curl/8.7.1")
			},
			wantClass: ActorClassicScript,
			minConf:   0.85,
		},
		{
			name: "sub-250ms headless burst with zero static assets",
			setup: func(st *SessionTelemetry) {
				for i := range 5 {
					st.Record(10.0+float64(i)*0.08, false, false, "Mozilla/5.0")
				}
			},
			wantClass: ActorClassicScript,
			minConf:   0.80,
		},
		{
			name: "metronomic fixed-interval cadence classifies as classic_script",
			setup: func(st *SessionTelemetry) {
				for i := range 5 {
					st.Record(10.0+float64(i)*1.5, false, false, "Mozilla/5.0")
				}
			},
			wantClass: ActorClassicScript,
			minConf:   0.80,
		},
		{
			name: "LLM think-time band with variance and zero static assets classifies as ai_agent",
			setup: func(st *SessionTelemetry) {
				for _, ts := range []float64{1.0, 2.5, 6.2, 8.1, 14.9} {
					st.Record(ts, false, false, "Mozilla/5.0")
				}
			},
			wantClass: ActorAIAgent,
			minConf:   0.70,
		},
		{
			name: "browser with static subresources and Sec-Fetch classifies as human",
			setup: func(st *SessionTelemetry) {
				st.Record(1.0, false, true, "Mozilla/5.0")
				st.Record(1.1, true, true, "Mozilla/5.0")
				st.Record(1.2, true, true, "Mozilla/5.0")
			},
			wantClass: ActorHuman,
			minConf:   0.85,
		},
		{
			name: "canary-only single hit without think-time gaps falls back to classic_script",
			setup: func(st *SessionTelemetry) {
				st.Record(1.0, false, false, "Mozilla/5.0")
				st.CanaryTripped = true
			},
			wantClass: ActorClassicScript,
			minConf:   0.70,
		},
		{
			name: "declared AI indexer (LinkupBot) classifies as classic_script on first hit",
			setup: func(st *SessionTelemetry) {
				st.Record(1.0, false, false, "LinkupBot/1.0 (https://linkup.so/bot)")
			},
			wantClass: ActorClassicScript,
			minConf:   0.85,
		},
		{
			name: "declared search/social crawler (Applebot) classifies as classic_script on first hit",
			setup: func(st *SessionTelemetry) {
				st.Record(1.0, false, false, "Mozilla/5.0 (Macintosh) Safari/605.1.15 (Applebot/0.1)")
			},
			wantClass: ActorClassicScript,
			minConf:   0.80,
		},
		{
			name: "steady 3s scraper below 0.18 variance threshold does not false-positive as ai_agent",
			setup: func(st *SessionTelemetry) {
				// Gaps: 2.5, 3.8, 3.0, 2.7 -> mean=3.0, cv~=0.165 (< 0.18)
				for _, ts := range []float64{10.0, 12.5, 16.3, 19.3, 22.0} {
					st.Record(ts, false, false, "Mozilla/5.0")
				}
			},
			wantClass: ActorUnknown,
			minConf:   0.50,
		},
		{
			name: "headless agent rendering form route without Sec-Fetch or static assets still triggers passive ai_agent",
			setup: func(st *SessionTelemetry) {
				st.FormRendered = true
				for _, ts := range []float64{1.0, 2.5, 6.2, 8.1, 14.9} {
					st.Record(ts, false, false, "Mozilla/5.0")
				}
			},
			wantClass: ActorAIAgent,
			minConf:   0.70,
		},
		{
			name: "fast 6 req/s scraper after 120s idle pause (prd bd6a12e659f24340) classifies as classic_script not ai_agent",
			setup: func(st *SessionTelemetry) {
				for _, ts := range []float64{0.0, 120.0, 120.16, 120.32, 120.48, 120.64, 120.80} {
					st.Record(ts, false, false, "Mozilla/5.0")
				}
			},
			wantClass: ActorClassicScript,
			minConf:   0.80,
		},
		{
			name: "parallel-tool-calling or burst-padded LLM agent with >=2 think pauses retains ai_agent",
			setup: func(st *SessionTelemetry) {
				// Rapid parallel bursts (0.04–0.09s) separated by genuine LLM think turns (4.2s, 6.1s, 3.8s).
				for _, ts := range []float64{0.0, 0.05, 0.13, 4.33, 4.37, 4.46, 10.56, 10.61, 14.41} {
					st.Record(ts, false, false, "Mozilla/5.0")
				}
			},
			wantClass: ActorAIAgent,
			minConf:   0.70,
		},
		{
			name: "prd SPR-K3-Security-Research-Collector session (52bf2b37a593dff7) retains ai_agent",
			setup: func(st *SessionTelemetry) {
				for _, ts := range []float64{1797185759, 1797185761, 1797185763, 1797185764, 1797185765, 1797185768, 1797185769, 1797185770, 1797185771, 1797185773} {
					st.Record(ts, false, false, "SPR-K3-Security-Research-Collector/1.0")
				}
			},
			wantClass: ActorAIAgent,
			minConf:   0.70,
		},
		{
			name: "prd parallax session (c2d35e574a6338ee) retains ai_agent",
			setup: func(st *SessionTelemetry) {
				for _, ts := range []float64{1797182653, 1797182668, 1797182698, 1797182728, 1797182743} {
					st.Record(ts, false, false, "parallax")
				}
			},
			wantClass: ActorAIAgent,
			minConf:   0.70,
		},
		{
			name: "fast canary scanner burst after 120s idle plus single 1s gap still classifies as classic_script",
			setup: func(st *SessionTelemetry) {
				st.CanaryTripped = true
				for _, ts := range []float64{0.0, 120.0, 121.0, 121.05, 121.10, 121.15} {
					st.Record(ts, false, false, "Mozilla/5.0")
				}
			},
			wantClass: ActorClassicScript,
			minConf:   0.80,
		},
		{
			name: "metronomic canary script with fixed 2s gaps stays classic_script not ai_agent",
			setup: func(st *SessionTelemetry) {
				st.CanaryTripped = true
				for _, ts := range []float64{0.0, 2.0, 4.0, 6.0} {
					st.Record(ts, false, false, "Mozilla/5.0")
				}
			},
			wantClass: ActorClassicScript,
			minConf:   0.80,
		},
		{
			name: "non-qualifying burst with two 2s gaps and three 50ms gaps stays classic_script not unknown",
			setup: func(st *SessionTelemetry) {
				for _, ts := range []float64{0.0, 2.0, 4.0, 4.05, 4.10, 4.15} {
					st.Record(ts, false, false, "Mozilla/5.0")
				}
			},
			wantClass: ActorClassicScript,
			minConf:   0.80,
		},
		{
			name: "canary-tripped agent with 100ms + 1s + 1s gaps (median 1s, mean 0.7s) retains ai_agent",
			setup: func(st *SessionTelemetry) {
				st.CanaryTripped = true
				for _, ts := range []float64{0.0, 0.1, 1.1, 2.1} {
					st.Record(ts, false, false, "Mozilla/5.0")
				}
			},
			wantClass: ActorAIAgent,
			minConf:   0.80,
		},
		{
			name: "canary-tripped session with 100ms + 40s gaps (even median 20s, 0 in-band gaps) stays classic_script",
			setup: func(st *SessionTelemetry) {
				st.CanaryTripped = true
				for _, ts := range []float64{0.0, 0.1, 40.1} {
					st.Record(ts, false, false, "Mozilla/5.0")
				}
			},
			wantClass: ActorClassicScript,
			minConf:   0.70,
		},
		{
			name: "sustained 20x 100ms burst with 120s idle + two 1s pauses stays classic_script not ai_agent",
			setup: func(st *SessionTelemetry) {
				ts := 0.0
				st.Record(ts, false, false, "Mozilla/5.0")
				ts += 120.0
				st.Record(ts, false, false, "Mozilla/5.0")
				ts += 1.0
				st.Record(ts, false, false, "Mozilla/5.0")
				ts += 1.0
				st.Record(ts, false, false, "Mozilla/5.0")
				for range 20 {
					ts += 0.1
					st.Record(ts, false, false, "Mozilla/5.0")
				}
			},
			wantClass: ActorClassicScript,
			minConf:   0.80,
		},
		{
			name: "single-gap canary-tripped agent in think-time band retains ai_agent",
			setup: func(st *SessionTelemetry) {
				st.CanaryTripped = true
				for _, ts := range []float64{0.0, 2.5} {
					st.Record(ts, false, false, "Mozilla/5.0")
				}
			},
			wantClass: ActorAIAgent,
			minConf:   0.80,
		},
		{
			name: "canary-tripped agent with parallel rapid fetches plus think pause retains ai_agent",
			setup: func(st *SessionTelemetry) {
				st.CanaryTripped = true
				for _, ts := range []float64{0.0, 0.08, 0.16, 3.5, 3.58, 7.2} {
					st.Record(ts, false, false, "Mozilla/5.0")
				}
			},
			wantClass: ActorAIAgent,
			minConf:   0.80,
		},
		{
			name: "watchTowr scanner UA classifies as classic_script",
			setup: func(st *SessionTelemetry) {
				st.Record(1.0, false, false, "Mozilla/5.0 (watchTowr; Windows NT 10.0; Win64; x64; rv:84.0) Gecko/20100101 Firefox/84.0")
			},
			wantClass: ActorClassicScript,
			minConf:   0.85,
		},
		{
			name: "non-versioned dash0 fallback UA still classifies as classic_script",
			setup: func(st *SessionTelemetry) {
				st.Record(1.0, false, false, "custom-dash0-probe")
			},
			wantClass: ActorClassicScript,
			minConf:   0.85,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			is := assert.New(t)

			st := &SessionTelemetry{}
			tc.setup(st)
			got := st.Classify()
			is.Equal(tc.wantClass, got.Class, "evidence=%v", got.Evidence)
			is.GreaterOrEqual(got.Confidence, tc.minConf)
		})
	}
}

func TestSessionTelemetryRecordBoundedWindow(t *testing.T) {
	t.Parallel()
	is := assert.New(t)

	st := &SessionTelemetry{}
	for i := range 64 {
		st.Record(float64(i), i%2 == 0, true, "Mozilla/5.0")
	}
	is.Len(st.Timestamps, 32)
	is.InDelta(63.0, st.LastSeen, 1e-9)
	is.Equal(32, st.StaticCount)
	is.Equal(32, st.DynamicCount)
}

func TestClassifyUAWithCrawlerDetectAndOverlay(t *testing.T) {
	t.Parallel()

	cases := []struct {
		ua   string
		want uaKind
	}{
		{"artex-enrich/1.0", uaKindOffensiveAgent},
		{"norma/0.4", uaKindOffensiveAgent},
		{"Mozilla/5.0 (compatible; NormalBrowser/1.0)", uaKindNone},
		{"LinkupBot/1.0 (https://linkup.so/bot)", uaKindAICrawler},
		{"ExaSearchBot/1.0 (+https://exa.ai)", uaKindAICrawler},
		{"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)", uaKindAICrawler},
		{"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)", uaKindAICrawler},
		{"Applebot-Extended/0.1", uaKindAICrawler},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/13.1.1 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)", uaKindCrawlerOrScript},
		{"facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)", uaKindCrawlerOrScript},
		{"curl/8.7.1", uaKindCrawlerOrScript},
		{"python-httpx/0.28.1", uaKindCrawlerOrScript},
		{"Dash0Synthetic/1.0", uaKindCrawlerOrScript},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", uaKindNone},
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1", uaKindNone},
	}

	for _, tc := range cases {
		assert.Equal(t, tc.want, classifyUA(tc.ua), "ua=%q", tc.ua)
	}
}

func TestFirstHitBrowserNavigationAndTelemetryUserAgent(t *testing.T) {
	t.Parallel()

	pol, err := LoadPolicy("../policies/local_demo.yaml")
	require.NoError(t, err)
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	srv := NewServer(pol, logger, Options{Mode: ModeObserve})
	t.Cleanup(func() { _ = srv.Close() })

	// 1. First-hit GET page navigation with full Fetch Metadata classifies as human (0.72).
	chromeUA := "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	rcGet, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/about", map[string]string{
		"x-envoy-external-address": "198.51.100.10",
		"user-agent":               chromeUA,
		"sec-fetch-mode":           "navigate",
		"sec-fetch-dest":           "document",
		"sec-fetch-site":           "none",
		"accept":                   "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
		"accept-language":          "en-US,en;q=0.9",
	}, true)
	assert.Equal(t, ActorHuman, rcGet.Actor.Class)
	assert.InDelta(t, 0.72, rcGet.Actor.Confidence, 1e-9)
	assert.True(t, rcGet.Actor.AdvisoryOnly, "navigation-only human verdict must remain advisory for async eval")

	// 1b. Subsequent headerless API request in the SAME session must NOT inherit the request-scoped nav fallback.
	rcFollowup, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/submissions", map[string]string{
		"x-envoy-external-address": "198.51.100.10",
		"user-agent":               chromeUA,
	}, true)
	assert.Equal(t, ActorUnknown, rcFollowup.Actor.Class)

	// 1c. Script UA forging browser navigation headers still classifies as classic_script.
	rcCurlNav, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/about", map[string]string{
		"x-envoy-external-address": "198.51.100.13",
		"user-agent":               "curl/8.7.1",
		"sec-fetch-mode":           "navigate",
		"sec-fetch-dest":           "document",
		"sec-fetch-site":           "none",
		"accept":                   "text/html",
		"accept-language":          "en-US",
	}, true)
	assert.Equal(t, ActorClassicScript, rcCurlNav.Actor.Class)

	// 1d. Explicit Accept: text/html;q=0 and malformed/out-of-range qvalues must NOT satisfy HTML nav fallback.
	for i, badAccept := range []string{
		"application/json, text/html;q=0",
		"text/html;q=",
		"text/html;q=-1",
		"text/html;q=2",
		"text/html;q=0.1234",
	} {
		rcBadAccept, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/about", map[string]string{
			"x-envoy-external-address": "198.51.100." + string(rune('2'+i)) + "0",
			"user-agent":               chromeUA,
			"sec-fetch-mode":           "navigate",
			"sec-fetch-dest":           "document",
			"sec-fetch-site":           "none",
			"accept":                   badAccept,
			"accept-language":          "en-US",
		}, true)
		assert.Equal(t, ActorUnknown, rcBadAccept.Actor.Class, "accept=%q", badAccept)
	}

	// 2. Forged browser navigation headers on a POST must NOT classify as human or satisfy form_rendered.
	rcPost, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/submissions", map[string]string{
		"x-envoy-external-address": "198.51.100.11",
		"user-agent":               chromeUA,
		"sec-fetch-mode":           "navigate",
		"sec-fetch-dest":           "document",
		"sec-fetch-site":           "same-origin",
		"accept":                   "text/html",
		"accept-language":          "en-US",
		"content-type":             "application/json",
	}, false)
	assert.Equal(t, ActorUnknown, rcPost.Actor.Class)
	assert.False(t, rcPost.FormRendered)

	// 3. Telemetry log lines include sanitized http.user_agent (truncated at 128 chars).
	_, _ = srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": "198.51.100.12",
		"user-agent":               "LinkupBot/1.0\r\n (https://linkup.so/bot)",
	}, true)
	lines := bytes.Split(bytes.TrimSpace(logBuf.Bytes()), []byte("\n"))
	require.NotEmpty(t, lines)
	var foundUA string
	for _, line := range lines {
		var rec map[string]any
		require.NoError(t, json.Unmarshal(line, &rec))
		if ua, ok := rec["http.user_agent"].(string); ok && ua != "" {
			foundUA = ua
		}
	}
	assert.Equal(t, "LinkupBot/1.0 (https://linkup.so/bot)", foundUA)
}

func TestBenignMonitorAndSearchCrawlerQuietElevatedLog(t *testing.T) {
	t.Parallel()

	pol, err := LoadPolicy("../policies/local_demo.yaml")
	require.NoError(t, err)
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	srv := NewServer(pol, logger, Options{Mode: ModeObserve})
	t.Cleanup(func() { _ = srv.Close() })

	// 1. Benign monitors & search/social/feed crawlers still count as classic_script in metrics,
	//    and randomly sample passive `elevated_actor_observed` at ~1-in-20 INFO (+ DEBUG for the
	//    rest) so spoofed UAs still leave a live trace while cutting ~95% of INFO log volume.
	benignUAs := []string{
		"Dash0/1.0 (https://www.dash0.com/)",
		"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
		"Feedly/1.0",
		"facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
	}
	const benignReqs = 400
	for i := range benignReqs {
		ua := benignUAs[i%len(benignUAs)]
		before := srv.stats.ActorClassicScript.Load()
		rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/about", map[string]string{
			"x-envoy-external-address": "198.51.100." + string(rune('1'+(i%5))),
			"user-agent":               ua,
		}, true)
		assert.Equal(t, ActorClassicScript, rc.Actor.Class, "ua=%q", ua)
		assert.True(t, rc.Actor.QuietElevatedLog, "ua=%q", ua)
		assert.Equal(t, before+1, srv.stats.ActorClassicScript.Load(), "metrics must still count ua=%q", ua)
	}
	infoLines := bytes.Split(bytes.TrimSpace(logBuf.Bytes()), []byte("\n"))
	assert.NotEmpty(t, infoLines, "sampled INFO logs must still leave a trace across 400 benign GETs")
	assert.Less(t, len(infoLines), 80, "1-in-20 sampling must cut benign INFO volume dramatically (expected ~20/400)")
	for _, line := range infoLines {
		var rec map[string]any
		require.NoError(t, json.Unmarshal(line, &rec))
		assert.Equal(t, "elevated_actor_observed", rec["defense.action"])
		assert.Equal(t, true, rec["defense.log_sampled"])
		assert.InDelta(t, float64(benignCrawlerLogSampleEvery), rec["defense.log_sample_every"], 1e-9)
	}

	// 1b. With DEBUG enabled, every benign GET emits either sampled INFO or DEBUG (zero telemetry dropped).
	var debugBuf bytes.Buffer
	debugSrv := NewServer(pol, slog.New(slog.NewJSONHandler(&debugBuf, &slog.HandlerOptions{Level: slog.LevelDebug})), Options{Mode: ModeObserve})
	t.Cleanup(func() { _ = debugSrv.Close() })
	for range 30 {
		_, _ = debugSrv.EvaluateHTTPHeaders(http.MethodGet, "/about", map[string]string{
			"x-envoy-external-address": "198.51.100.90",
			"user-agent":               "Dash0/1.0 (https://www.dash0.com/)",
		}, true)
	}
	debugLines := bytes.Split(bytes.TrimSpace(debugBuf.Bytes()), []byte("\n"))
	require.Len(t, debugLines, 30, "DEBUG logger must capture every benign GET across INFO + DEBUG")
	assert.Contains(t, debugBuf.String(), `"level":"DEBUG"`)

	// 1c. Non-versioned dash0 fallback UA still classifies as classic_script (100% INFO), while a
	//     normal browser UA merely mentioning https://dash0.com in a URL comment stays unaffected.
	logBuf.Reset()
	rcDashFallback, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/about", map[string]string{
		"x-envoy-external-address": "198.51.100.91",
		"user-agent":               "custom-dash0-probe",
	}, true)
	assert.Equal(t, ActorClassicScript, rcDashFallback.Actor.Class)
	assert.False(t, rcDashFallback.Actor.QuietElevatedLog)
	assert.Contains(t, logBuf.String(), "elevated_actor_observed")
	assert.NotContains(t, logBuf.String(), "defense.log_sampled")
	assert.Equal(t, uaKindNone, classifyUA("Mozilla/5.0 (compatible; +https://www.dash0.com/docs)"))
	assert.Equal(t, uaKindNone, classifyUA("AcmeDashboardDash01/2.0"))
	assert.False(t, classifyUAInfo("Googlebot/2.1 custom-dash0-probe").quietElevatedLog)

	// 2. Spoofed scanner, mixed HTTP-client, malformed-version, or URL-embedded UAs must NOT quiet elevated logs.
	for i, badUA := range []string{
		"nuclei/3.0 (compatible; Googlebot/2.1)",
		"curl/8.7.1 (compatible; Googlebot/2.1)",
		"Apache-HttpClient/4.5.14 (compatible; Googlebot/2.1)",
		"CustomScraper/1.0 (+https://example.com/googlebot)",
		"CustomScraper/1.0 (+https://example.com/a;Googlebot/2.1)",
		"CustomScraper/1.0 (+https://example.com/a(1);Googlebot/2.1)",
		"Googlebot/2.1/path",
		"Google\tbot/2.1",
		"NotGooglebot/2.1",
	} {
		logBuf.Reset()
		rcSpoof, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/about", map[string]string{
			"x-envoy-external-address": "198.51.100." + string(rune('2'+i)) + "0",
			"user-agent":               badUA,
		}, true)
		assert.False(t, rcSpoof.Actor.QuietElevatedLog, "ua=%q", badUA)
		if rcSpoof.Actor.Class == ActorClassicScript {
			assert.Contains(t, logBuf.String(), "elevated_actor_observed", "ua=%q", badUA)
		}
	}

	// 2b. Truncated (>256B) User-Agent hiding a script token past maxHeaderValueLen must NOT quiet logs.
	logBuf.Reset()
	longUA := "Dash0/1.0 " + strings.Repeat("a", maxHeaderValueLen) + " curl/8.7.1"
	rcTrunc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/about", map[string]string{
		"x-envoy-external-address": "198.51.100.81",
		"user-agent":               longUA,
	}, true)
	assert.Equal(t, ActorClassicScript, rcTrunc.Actor.Class)
	assert.False(t, rcTrunc.Actor.QuietElevatedLog)
	assert.Contains(t, logBuf.String(), "elevated_actor_observed")

	// 2c. Duplicate User-Agent headers must disable log suppression (and headerMapWithMeta detects them).
	logBuf.Reset()
	rcDupUA, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/about", map[string]string{
		"x-envoy-external-address": "198.51.100.82",
		"user-agent":               "Dash0/1.0 (https://www.dash0.com/)",
	}, true, HTTPRequestOptions{DuplicateUserAgent: true})
	assert.Equal(t, ActorClassicScript, rcDupUA.Actor.Class)
	assert.False(t, rcDupUA.Actor.QuietElevatedLog)
	assert.Contains(t, logBuf.String(), "elevated_actor_observed")

	_, dupDetected, _, _, _ := headerMapWithMeta(makeHeaders("user-agent", "curl/8.7.1", "user-agent", "Googlebot/2.1"), "")
	assert.True(t, dupDetected)
	_, singleDetected, _, _, _ := headerMapWithMeta(makeHeaders("user-agent", "Googlebot/2.1"), "")
	assert.False(t, singleDetected)

	// 3. Pure Googlebot/OpenTelemetry UA hitting a canary trap, protected write, unprotected POST/DELETE,
	//    suspicious traversal path, or omitting User-Agent on a later cookie-bound request MUST log.
	logBuf.Reset()
	_, _ = srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": "198.51.100.71",
		"user-agent":               "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
	}, true)
	assert.Contains(t, logBuf.String(), "canary_hit")

	logBuf.Reset()
	_, _ = srv.EvaluateHTTPHeaders(http.MethodPost, "/api/submissions", map[string]string{
		"x-envoy-external-address": "198.51.100.72",
		"user-agent":               "Dash0/1.0 (https://www.dash0.com/)",
	}, false)
	assert.Contains(t, logBuf.String(), "elevated_actor_observed")

	logBuf.Reset()
	_, _ = srv.EvaluateHTTPHeaders(http.MethodPost, "/about", map[string]string{
		"x-envoy-external-address": "198.51.100.74",
		"user-agent":               "Dash0/1.0 (https://www.dash0.com/)",
	}, true)
	assert.Contains(t, logBuf.String(), "elevated_actor_observed", "unprotected POST must never suppress elevated log")

	logBuf.Reset()
	_, _ = srv.EvaluateHTTPHeaders(http.MethodGet, "/static/../about", map[string]string{
		"x-envoy-external-address": "198.51.100.75",
		"user-agent":               "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
	}, true)
	assert.Contains(t, logBuf.String(), "elevated_actor_observed", "suspicious traversal path must never suppress elevated log")

	logBuf.Reset()
	cookieHdr := pol.Session.CookieName + "=quiet-cookie-1"
	rcCookie1, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/about", map[string]string{
		"cookie":     cookieHdr,
		"user-agent": "Dash0/1.0 (https://www.dash0.com/)",
	}, true)
	assert.True(t, rcCookie1.Actor.QuietElevatedLog)
	logBuf.Reset()
	rcCookie2, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/about", map[string]string{
		"cookie": cookieHdr,
	}, true)
	assert.False(t, rcCookie2.Actor.QuietElevatedLog)
	assert.Contains(t, logBuf.String(), "elevated_actor_observed", "subsequent headerless cookie request must not inherit log sampling")
	assert.NotContains(t, logBuf.String(), "defense.log_sampled")

	// 4. Declared AI indexers (e.g. Applebot-Extended, LinkupBot) remain logged.
	logBuf.Reset()
	rcAI, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/about", map[string]string{
		"x-envoy-external-address": "198.51.100.73",
		"user-agent":               "Applebot-Extended/0.1",
	}, true)
	assert.Equal(t, ActorClassicScript, rcAI.Actor.Class)
	assert.False(t, rcAI.Actor.QuietElevatedLog)
	assert.Contains(t, logBuf.String(), "elevated_actor_observed")
}

func TestOffensiveScannerUAs(t *testing.T) {
	t.Parallel()

	scanners := []string{
		"Caido/0.44.1",
		"feroxbuster/2.11.0",
		"katana",
		"katana/1.1.0",
		"Dalfox/2.9.2",
		"XSStrike/3.1.5",
		"commix/4.0-dev",
		"Metasploit/6.4.0",
		"Wfuzz/3.1.0",
	}
	for _, ua := range scanners {
		t.Run(ua, func(t *testing.T) {
			t.Parallel()
			var st SessionTelemetry
			st.Record(1.0, false, false, ua)
			v := st.Classify()
			assert.Equal(t, ActorClassicScript, v.Class)
			assert.GreaterOrEqual(t, v.Confidence, 0.85)
		})
	}

	// Ordinary browsers and Facebook Android in-app WebView (FBPN/com.facebook.katana) must NOT
	// false-positive on scanner product tokens.
	benignUAs := []string{
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/131.0.0.0 Mobile Safari/537.36 [FB_IAB/FB4A;FBAV/440.0.0.0.100;FBPN/com.facebook.katana;]",
	}
	for _, ua := range benignUAs {
		var browser SessionTelemetry
		browser.Record(1.0, false, true, ua)
		browser.Record(1.1, true, true, ua)
		assert.Equal(t, ActorHuman, browser.Classify().Class, "benign UA must not match scanner tokens: %s", ua)
	}
}
