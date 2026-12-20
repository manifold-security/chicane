package processor

import (
	"log/slog"
	"maps"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLocalDemoBenignCrawlerRegressionFixtures(t *testing.T) {
	t.Parallel()

	type benignReq struct {
		method         string
		path           string
		upstreamStatus int
		extraHeaders   map[string]string
	}
	type benignClient struct {
		name             string
		ip               string
		ua               string
		cookie           string
		exceedAttackWave bool
		requests         []benignReq
	}

	cohorts := []struct {
		name    string
		clients []benignClient
	}{
		{
			name: "uptime_monitors",
			clients: []benignClient{
				{
					name: "dash0_synthetic", ip: "198.51.100.10", ua: "Dash0Synthetic/1.0",
					requests: []benignReq{
						{http.MethodGet, "/", http.StatusOK, nil},
						{http.MethodHead, "/", http.StatusOK, nil},
						{http.MethodGet, "/contact", http.StatusOK, nil},
						{http.MethodHead, "/contact", http.StatusOK, nil},
						{http.MethodGet, "/healthz", http.StatusOK, nil},
						{http.MethodGet, "/readyz", http.StatusOK, nil},
						{http.MethodGet, "/favicon.ico", http.StatusOK, nil},
					},
				},
				{
					name: "uptimerobot", ip: "198.51.100.11", ua: "Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)",
					requests: []benignReq{
						{http.MethodHead, "/", http.StatusOK, nil},
						{http.MethodGet, "/submit", http.StatusOK, nil},
						{http.MethodGet, "/static/app.js", http.StatusOK, nil},
					},
				},
				{
					name: "pingdom", ip: "198.51.100.12", ua: "Pingdom.com_bot_version_1.4_(http://www.pingdom.com/)",
					requests: []benignReq{
						{http.MethodGet, "/", http.StatusOK, nil},
						{http.MethodGet, "/contact", http.StatusOK, nil},
					},
				},
				{
					name: "kube_probe", ip: "198.51.100.13", ua: "kube-probe/1.31",
					requests: []benignReq{
						{http.MethodGet, "/healthz", http.StatusOK, nil},
						{http.MethodGet, "/readyz", http.StatusOK, nil},
					},
				},
			},
		},
		{
			name: "link_unfurlers",
			clients: []benignClient{
				{
					name: "slackbot_linkexpanding", ip: "198.51.100.20", ua: "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
					requests: []benignReq{
						{http.MethodGet, "/robots.txt", http.StatusOK, nil},
						{http.MethodGet, "/", http.StatusOK, map[string]string{"accept": "text/html,application/xhtml+xml,*/*"}},
						{http.MethodGet, "/contact", http.StatusOK, nil},
						{http.MethodGet, "/submit", http.StatusOK, nil},
						{http.MethodGet, "/assets/og-image.png", http.StatusOK, nil},
					},
				},
				{
					name: "discordbot", ip: "198.51.100.21", ua: "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)",
					requests: []benignReq{
						{http.MethodHead, "/", http.StatusOK, nil},
						{http.MethodGet, "/", http.StatusOK, map[string]string{"range": "bytes=0-524287"}},
						{http.MethodGet, "/contact", http.StatusOK, nil},
						{http.MethodGet, "/assets/og-image.png", http.StatusOK, nil},
					},
				},
				{
					name: "facebookexternalhit", ip: "198.51.100.22", ua: "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
					requests: []benignReq{
						{http.MethodGet, "/", http.StatusOK, nil},
						{http.MethodGet, "/submit", http.StatusOK, nil},
					},
				},
			},
		},
		{
			name: "security_txt_and_well_known_fetchers",
			clients: []benignClient{
				{
					name: "security_txt_fetcher", ip: "198.51.100.30", ua: "curl/8.7.1", cookie: "session_id=sec-txt-fetcher",
					requests: []benignReq{
						{http.MethodGet, "/.well-known/security.txt", http.StatusOK, nil},
						{http.MethodHead, "/.well-known/security.txt", http.StatusOK, nil},
						{http.MethodGet, "/security.txt", http.StatusNotFound, nil},
					},
				},
				{
					name: "oidc_and_acme_fetcher", ip: "198.51.100.31", ua: "Go-http-client/2.0",
					requests: []benignReq{
						{http.MethodGet, "/.well-known/openid-configuration", http.StatusOK, nil},
						{http.MethodGet, "/.well-known/jwks.json", http.StatusOK, nil},
						{http.MethodGet, "/.well-known/acme-challenge/demo-token-01", http.StatusNotFound, nil},
					},
				},
				{
					name: "platform_well_known_fetcher", ip: "198.51.100.32", ua: "python-httpx/0.28.1", cookie: "session_id=well-known-fetcher",
					requests: []benignReq{
						{http.MethodGet, "/.well-known/assetlinks.json", http.StatusOK, nil},
						{http.MethodGet, "/.well-known/apple-app-site-association", http.StatusOK, nil},
						{http.MethodGet, "/.well-known/change-password", http.StatusNotFound, nil},
						{http.MethodGet, "/.well-known/webfinger?resource=acct:ops@localhost", http.StatusNotFound, nil},
					},
				},
			},
		},
		{
			name: "search_crawlers",
			clients: []benignClient{
				{
					name: "googlebot", ip: "198.51.100.40", ua: "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", cookie: "session_id=crawler-googlebot",
					requests: []benignReq{
						{http.MethodGet, "/robots.txt", http.StatusOK, nil},
						{http.MethodGet, "/sitemap.xml", http.StatusOK, nil},
						{http.MethodGet, "/", http.StatusOK, nil},
						{http.MethodGet, "/contact", http.StatusOK, nil},
						{http.MethodGet, "/submit", http.StatusOK, nil},
					},
				},
				{
					name: "bingbot", ip: "198.51.100.41", ua: "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
					requests: []benignReq{
						{http.MethodGet, "/robots.txt", http.StatusOK, nil},
						{http.MethodGet, "/sitemap.xml", http.StatusNotFound, nil},
						{http.MethodGet, "/", http.StatusOK, nil},
					},
				},
				{
					name: "applebot", ip: "198.51.100.42", ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)",
					requests: []benignReq{
						{http.MethodGet, "/robots.txt", http.StatusOK, nil},
						{http.MethodHead, "/sitemap.xml", http.StatusOK, nil},
						{http.MethodGet, "/", http.StatusOK, nil},
					},
				},
				{
					name: "gptbot", ip: "198.51.100.43", ua: "GPTBot/1.0 (+https://openai.com/gptbot)",
					requests: []benignReq{
						{http.MethodGet, "/robots.txt", http.StatusOK, nil},
						{http.MethodGet, "/sitemap-index.xml", http.StatusNotFound, nil},
						{http.MethodGet, "/", http.StatusOK, nil},
					},
				},
			},
		},
		{
			name: "benign_404_sweep",
			clients: []benignClient{
				{
					name:             "cookie_bound_benign_404_sweeper",
					ip:               "198.51.100.50",
					ua:               "MetadataCrawler/1.0 (+https://example.invalid/crawler)",
					cookie:           "session_id=benign-404-sweeper",
					exceedAttackWave: true,
					requests: []benignReq{
						{http.MethodGet, "/.well-known/openid-configuration", http.StatusNotFound, nil},
						{http.MethodGet, "/.well-known/jwks.json", http.StatusNotFound, nil},
						{http.MethodGet, "/.well-known/security.txt", http.StatusNotFound, nil},
						{http.MethodGet, "/.well-known/assetlinks.json", http.StatusNotFound, nil},
						{http.MethodGet, "/.well-known/apple-app-site-association", http.StatusNotFound, nil},
						{http.MethodGet, "/.well-known/change-password", http.StatusNotFound, nil},
						{http.MethodGet, "/.well-known/webfinger?resource=acct:ops@localhost", http.StatusNotFound, nil},
						{http.MethodGet, "/security.txt", http.StatusNotFound, nil},
						{http.MethodGet, "/sitemap.xml", http.StatusNotFound, nil},
						{http.MethodGet, "/sitemap_index.xml", http.StatusNotFound, nil},
						{http.MethodGet, "/sitemap-index.xml", http.StatusNotFound, nil},
						{http.MethodGet, "/sitemap-news.xml", http.StatusNotFound, nil},
						{http.MethodGet, "/ads.txt", http.StatusNotFound, nil},
						{http.MethodGet, "/app-ads.txt", http.StatusNotFound, nil},
						{http.MethodGet, "/humans.txt", http.StatusNotFound, nil},
						{http.MethodGet, "/apple-touch-icon.png", http.StatusNotFound, nil},
						{http.MethodGet, "/apple-touch-icon-precomposed.png", http.StatusNotFound, nil},
						{http.MethodGet, "/browserconfig.xml", http.StatusNotFound, nil},
						{http.MethodGet, "/manifest.webmanifest", http.StatusNotFound, nil},
						{http.MethodGet, "/feed.xml", http.StatusNotFound, nil},
					},
				},
			},
		},
	}

	for _, cohort := range cohorts {
		t.Run(cohort.name, func(t *testing.T) {
			t.Parallel()
			must := require.New(t)
			is := assert.New(t)

			pol, err := LoadPolicy("../policies/local_demo.yaml")
			must.NoError(err)
			pol.Session.HashSalt = "local-demo-benign-crawler-salt-0123456789"

			router, err := NewRouter([]*PolicySubset{pol}, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow, DebugHeaders: true})
			must.NoError(err)
			t.Cleanup(func() { _ = router.Close() })

			for _, client := range cohort.clients {
				distinct404s := make(map[string]struct{}, len(client.requests))
				for _, req := range client.requests {
					hdrs := map[string]string{"x-envoy-external-address": client.ip, "user-agent": client.ua}
					if client.cookie != "" {
						hdrs["cookie"] = client.cookie
					}
					maps.Copy(hdrs, req.extraHeaders)

					srv, rc, dec := router.EvaluateHTTPHeadersWithOptions("localhost", req.method, req.path, hdrs, true, HTTPRequestOptions{ExpectUpstreamResponse: true})
					label := client.name + " " + req.method + " " + req.path
					is.Equal(HTTPActionContinue, dec.Action, "%s should pass through untouched", label)
					is.Nil(dec.Immediate, "%s must not emit an immediate decoy response", label)
					is.False(dec.BufferBody, "%s must not buffer bodies", label)
					if client.cookie != "" {
						is.True(rc.SessionCookieBound, "%s must bind session to configured cookie", label)
					}
					if client.exceedAttackWave {
						is.False(isCrossOriginRequest(rc), "%s must not be skipped as cross-origin", label)
						is.False(isMetadataAmbiguousBrowserGET(rc), "%s must not be skipped as metadata-ambiguous browser GET", label)
					}
					is.False(rc.CanaryTripped, "%s must not trip canary", label)
					is.False(rc.ReconConfirmed, "%s must not confirm recon taint", label)
					is.False(rc.DeceptionResponse, "%s must not be marked as a deception response", label)
					is.False(rc.ShadowRouted, "%s must not be shadow-routed", label)
					is.False(rc.CanaryIPTainted, "%s must not taint IP", label)
					is.False(srv.isShadowed(rc.SessionHash), "%s must not shadow session", label)

					_, imm := srv.EvaluateHTTPResponse(rc, req.upstreamStatus)
					is.Nil(imm, "%s response (%d) must not promote into a 404 labyrinth", label, req.upstreamStatus)
					is.False(rc.AttackWaveTainted, "%s must not trigger attack-wave taint", label)
					is.False(rc.AttackWaveFlagged, "%s must not trigger attack-wave flag", label)
					if req.upstreamStatus == http.StatusNotFound {
						distinct404s[rc.Path] = struct{}{}
					}
				}
				if client.exceedAttackWave {
					must.Greater(len(distinct404s), attackWaveSessionThreshold, "%s must exceed attackWaveSessionThreshold", client.name)
					must.Greater(len(distinct404s), attackWaveIPThreshold, "%s must exceed attackWaveIPThreshold", client.name)
				}
			}

			srv := router.PeekServer("localhost")
			stats := srv.StatsSnapshot()
			for _, metric := range []string{"canary_intercepts", "canary_token_replays", "shadow_responses", "shadow_writes", "token_waster_hops", "labyrinth_404_decoys", "attack_wave_alerts", "cognitive_probes"} {
				is.Zero(stats[metric], "metric %s must remain zero", metric)
			}
			for _, d := range pol.Decoys {
				is.Zero(srv.decoyHits[d.ID].Load(), "decoy %s must have zero hits", d.ID)
			}
		})
	}
}
