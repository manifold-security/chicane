package processor

import (
	"context"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDetectHeaderAnomalies(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		ua           string
		headers      map[string]string
		wantIdentity bool
		wantFetch    bool
		wantHeadless bool
	}{
		{
			name: "benign chrome macos navigation",
			ua:   "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
			headers: map[string]string{
				"sec-ch-ua":          `"Google Chrome";v="131", "Chromium";v="131"`,
				"sec-ch-ua-platform": `"macOS"`,
				"sec-fetch-mode":     "navigate",
				"sec-fetch-dest":     "document",
				"sec-fetch-site":     "same-origin",
				"sec-fetch-user":     "?1",
			},
		},
		{
			name: "benign iphone safari navigation",
			ua:   "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
			headers: map[string]string{
				"sec-fetch-mode": "navigate",
				"sec-fetch-dest": "document",
				"sec-fetch-site": "none",
			},
		},
		{
			name: "firefox ua with chromium client hints",
			ua:   "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:131.0) Gecko/20100101 Firefox/131.0",
			headers: map[string]string{
				"sec-ch-ua": `"Google Chrome";v="131", "Chromium";v="131"`,
			},
			wantIdentity: true,
		},
		{
			name: "windows ua with macos platform hint",
			ua:   "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
			headers: map[string]string{
				"sec-ch-ua-platform": `"macOS"`,
			},
			wantIdentity: true,
		},
		{
			name: "android ua with windows platform hint",
			ua:   "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
			headers: map[string]string{
				"sec-ch-ua-platform": `"Windows"`,
			},
			wantIdentity: true,
		},
		{
			name: "navigate mode claiming image destination",
			ua:   "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
			headers: map[string]string{
				"sec-fetch-mode": "navigate",
				"sec-fetch-dest": "image",
			},
			wantFetch: true,
		},
		{
			name: "cors mode with sec-fetch-user ?1",
			ua:   "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
			headers: map[string]string{
				"sec-fetch-mode": "cors",
				"sec-fetch-user": "?1",
			},
			wantFetch: true,
		},
		{
			name: "headless chrome in client hints",
			ua:   "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
			headers: map[string]string{
				"sec-ch-ua": `"HeadlessChrome";v="131", "Chromium";v="131"`,
			},
			wantHeadless: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := detectHeaderAnomalies(tc.headers, tc.ua)
			assert.Equal(t, tc.wantIdentity, got.identityConflict)
			assert.Equal(t, tc.wantFetch, got.fetchConflict)
			assert.Equal(t, tc.wantHeadless, got.headlessCH)
		})
	}
}

func newIPIntelTestPolicy(name string) *PolicySubset {
	pol := &PolicySubset{
		Name: name,
		Decoys: []DecoySpec{{
			ID:    "env-decoy",
			Type:  "text_template",
			Paths: []string{"/.env"},
			Body:  "API_KEY=CANARY_{{session_hash}}\n",
		}},
	}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "test-salt-ip-intel-at-least-thirty-two-bytes-01"
	return pol
}

func TestHeaderAnomaliesDisqualifyAdvisoryHuman(t *testing.T) {
	t.Parallel()

	pol := newIPIntelTestPolicy("anomaly-test")
	srv := NewServer(pol, nil, Options{Mode: ModeObserve})
	defer func() { _ = srv.Close() }()

	rcBenign, _ := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/landing",
		map[string]string{
			"user-agent":         "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
			"accept":             "text/html,application/xhtml+xml",
			"accept-language":    "en-US,en;q=0.9",
			"sec-ch-ua":          `"Google Chrome";v="131", "Chromium";v="131"`,
			"sec-ch-ua-platform": `"macOS"`,
			"sec-fetch-mode":     "navigate",
			"sec-fetch-dest":     "document",
			"sec-fetch-site":     "none",
		},
		true,
		HTTPRequestOptions{VerifiedClientIP: "198.51.100.10", VerifiedClientIPSet: true},
	)
	assert.Equal(t, ActorHuman, rcBenign.Actor.Class)
	assert.False(t, rcBenign.HeaderIdentityConflict)

	rcConflict, _ := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/landing",
		map[string]string{
			"user-agent":         "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:131.0) Gecko/20100101 Firefox/131.0",
			"accept":             "text/html,application/xhtml+xml",
			"accept-language":    "en-US,en;q=0.9",
			"sec-ch-ua":          `"Google Chrome";v="131", "Chromium";v="131"`,
			"sec-ch-ua-platform": `"macOS"`,
			"sec-fetch-mode":     "navigate",
			"sec-fetch-dest":     "document",
			"sec-fetch-site":     "none",
		},
		true,
		HTTPRequestOptions{VerifiedClientIP: "198.51.100.11", VerifiedClientIPSet: true},
	)
	assert.Equal(t, ActorClassicScript, rcConflict.Actor.Class)
	assert.True(t, rcConflict.HeaderIdentityConflict)
	assert.Contains(t, rcConflict.Actor.Evidence, "header_identity_conflict")
}

func TestParseAndValidatePublicPrefix(t *testing.T) {
	t.Parallel()

	valid := []string{
		"1.1.1.1",
		"8.8.8.0/24",
		"2606:4700:4700::1111",
		"2606:4700::/32",
	}
	for _, raw := range valid {
		pfx, err := ParsePublicPrefixOrAddr(raw, 10, 18)
		require.NoError(t, err, raw)
		assert.True(t, pfx.IsValid())
	}

	invalid := []string{
		"",
		"10.0.0.1",
		"192.168.1.0/24",
		"127.0.0.1",
		"198.51.100.1",   // TEST-NET-2 reserved
		"2001:2::1",      // IPv6 benchmarking (RFC 5180)
		"2001:db8::/32",  // documentation
		"8.0.0.0/8",      // broader than /10
		"8.8.8.1/24",     // unmasked host bits
		"::ffff:8.8.8.8", // IPv4-mapped IPv6
		"fe80::1",        // link-local
	}
	for _, raw := range invalid {
		_, err := ParsePublicPrefixOrAddr(raw, 10, 18)
		require.Error(t, err, "expected rejection for %q", raw)
	}
}

func TestPrefixIPClassifierMatchingExpiryAndAtomicReplace(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	cls, err := NewPrefixIPClassifier("swarm-feed", []PrefixIntelEntry{
		{
			Prefix: netip.MustParsePrefix("45.153.126.223/32"),
			Match: IPIntelMatch{
				Category:   IPIntelCategoryKnownSwarm,
				Group:      "campaign-a",
				Confidence: "high",
				Tags:       []string{"swarm", "campaign-a"},
				ExpiresAt:  now.Add(time.Hour),
			},
		},
		{
			Prefix: netip.MustParsePrefix("91.92.240.238/32"),
			Match: IPIntelMatch{
				Category:  IPIntelCategoryKnownSwarm,
				Group:     "expired-campaign",
				ExpiresAt: now.Add(-time.Minute),
			},
		},
		{
			Prefix: netip.MustParsePrefix("20.15.240.0/24"),
			Match: IPIntelMatch{
				Category: IPIntelCategoryAIProviderEgress,
				Provider: "openai.user",
			},
		},
	})
	require.NoError(t, err)
	assert.Equal(t, 3, cls.EntryCount())

	matches := cls.ClassifyIP(netip.MustParseAddr("45.153.126.223"), now)
	require.Len(t, matches, 1)
	assert.Equal(t, IPIntelCategoryKnownSwarm, matches[0].Category)
	assert.Equal(t, "campaign-a", matches[0].Group)

	// Expired entries are ignored automatically.
	assert.Empty(t, cls.ClassifyIP(netip.MustParseAddr("91.92.240.238"), now))

	// CIDR range match works.
	cidrMatches := cls.ClassifyIP(netip.MustParseAddr("20.15.240.42"), now)
	require.Len(t, cidrMatches, 1)
	assert.Equal(t, IPIntelCategoryAIProviderEgress, cidrMatches[0].Category)
	assert.Equal(t, "openai.user", cidrMatches[0].Provider)

	// Atomic Replace swaps snapshot cleanly.
	require.NoError(t, cls.Replace([]PrefixIntelEntry{
		{
			Prefix: netip.MustParsePrefix("91.92.240.238/32"),
			Match: IPIntelMatch{
				Category:  IPIntelCategoryKnownSwarm,
				Group:     "refreshed-campaign",
				ExpiresAt: now.Add(time.Hour),
			},
		},
	}))
	assert.Equal(t, 1, cls.EntryCount())
	assert.Empty(t, cls.ClassifyIP(netip.MustParseAddr("45.153.126.223"), now))
	refreshed := cls.ClassifyIP(netip.MustParseAddr("91.92.240.238"), now)
	require.Len(t, refreshed, 1)
	assert.Equal(t, "refreshed-campaign", refreshed[0].Group)
}

type closableClassifier struct {
	IPClassifier
	closes atomic.Int32
}

func (c *closableClassifier) Close() error {
	c.closes.Add(1)
	return nil
}

func TestMultiClassifierPrecedenceSpoofedAIUAAndCEL(t *testing.T) {
	t.Parallel()

	swarmCls, err := NewPrefixIPClassifier("swarm", []PrefixIntelEntry{
		{
			Prefix: netip.MustParsePrefix("45.153.126.223/32"),
			Match: IPIntelMatch{
				Category: IPIntelCategoryKnownSwarm,
				Group:    "swarm-cluster-1",
				Tags:     []string{"swarm", "high-risk"},
			},
		},
	})
	require.NoError(t, err)

	providerCls, err := NewPrefixIPClassifier("ai-providers", []PrefixIntelEntry{
		{
			Prefix: netip.MustParsePrefix("20.15.240.0/24"),
			Match: IPIntelMatch{
				Category: IPIntelCategoryAIProviderEgress,
				Provider: "openai.gptbot",
				Tags:     []string{"verified-ai"},
			},
		},
		{
			Prefix: netip.MustParsePrefix("160.79.104.0/23"),
			Match: IPIntelMatch{
				Category: IPIntelCategoryAIProviderEgress,
				Provider: "anthropic.bots",
				Tags:     []string{"verified-ai"},
			},
		},
	})
	require.NoError(t, err)
	providerCls.SetVerifiedAIProviderFamilies(map[string]time.Time{
		"openai":    {},
		"anthropic": {},
	})

	proxyCls := IPClassifierFunc{
		ClassifierName: "proxy-enricher",
		Classify: func(addr netip.Addr, _ time.Time) []IPIntelMatch {
			if addr == netip.MustParseAddr("45.153.126.223") {
				return []IPIntelMatch{{
					Category: IPIntelCategoryProxy,
					Group:    "residential-exit",
					Tags:     []string{"proxy", "high-risk"},
				}}
			}
			return nil
		},
	}

	closable := &closableClassifier{IPClassifier: swarmCls}

	pol := newIPIntelTestPolicy("ip-intel-cel")
	pol.Rules = []CELRuleSpec{
		{
			ID:     "shadow-known-swarm",
			Action: CELActionShadow,
			When:   `ip_intel_known_swarm && "swarm" in ip_intel_tags && ip_intel_group == "swarm-cluster-1"`,
		},
		{
			ID:     "observe-spoofed-ai-ua",
			Action: CELActionObserve,
			When:   `ip_intel_spoofed_ai_ua`,
		},
	}

	srv := NewServer(pol, nil, Options{
		Mode:          ModeShadow,
		IPClassifiers: []IPClassifier{proxyCls, closable, providerCls},
	})

	// 1. Overlapping proxy + known_swarm match: known_swarm takes precedence, tags deduplicated, CEL matches.
	rcSwarm, _ := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/api/data",
		map[string]string{"user-agent": "Mozilla/5.0"},
		true,
		HTTPRequestOptions{VerifiedClientIP: "45.153.126.223", VerifiedClientIPSet: true},
	)
	assert.True(t, rcSwarm.IPIntelKnownSwarm)
	assert.Equal(t, IPIntelCategoryKnownSwarm, rcSwarm.IPIntelCategory)
	assert.Equal(t, "swarm-cluster-1", rcSwarm.IPIntelGroup)
	assert.ElementsMatch(t, []string{"proxy", "high-risk", "swarm"}, rcSwarm.IPIntelTags)
	assert.Equal(t, "shadow-known-swarm", rcSwarm.MatchedCELRuleID)
	assert.Equal(t, CELActionShadow, rcSwarm.MatchedCELAction)

	// 2. Official GPTBot from verified provider CIDR: verified_ai_provider=true, NOT spoofed.
	rcVerifiedAI, _ := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/docs",
		map[string]string{"user-agent": "Mozilla/5.0 AppleWebKit/537.36 (compatible; GPTBot/1.2)"},
		true,
		HTTPRequestOptions{VerifiedClientIP: "20.15.240.12", VerifiedClientIPSet: true},
	)
	assert.True(t, rcVerifiedAI.IPIntelVerifiedAIProvider)
	assert.False(t, rcVerifiedAI.IPIntelSpoofedAIUA)
	assert.Equal(t, IPIntelCategoryAIProviderEgress, rcVerifiedAI.IPIntelCategory)
	assert.Equal(t, "openai.gptbot", rcVerifiedAI.IPIntelProvider)

	// 3. Spoofed GPTBot from random VPS IP: spoofed_ai_ua=true, CEL rule matches, actor evidence updated.
	rcSpoofed, _ := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/docs",
		map[string]string{"user-agent": "Mozilla/5.0 AppleWebKit/537.36 (compatible; GPTBot/1.2)"},
		true,
		HTTPRequestOptions{VerifiedClientIP: "1.1.1.1", VerifiedClientIPSet: true},
	)
	assert.False(t, rcSpoofed.IPIntelVerifiedAIProvider)
	assert.True(t, rcSpoofed.IPIntelSpoofedAIUA)
	assert.Equal(t, ActorClassicScript, rcSpoofed.Actor.Class)
	assert.Contains(t, rcSpoofed.Actor.Evidence, "spoofed_ai_ua")
	assert.Equal(t, "observe-spoofed-ai-ua", rcSpoofed.MatchedCELRuleID)

	// 4. Cross-provider spoofing: GPTBot UA coming from Anthropic's CIDR is caught as spoofed_ai_ua!
	rcCrossSpoof, _ := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/docs",
		map[string]string{"user-agent": "Mozilla/5.0 (compatible; GPTBot/1.2)"},
		true,
		HTTPRequestOptions{VerifiedClientIP: "160.79.104.25", VerifiedClientIPSet: true},
	)
	assert.True(t, rcCrossSpoof.IPIntelVerifiedAIProvider)
	assert.True(t, rcCrossSpoof.IPIntelSpoofedAIUA)
	assert.Contains(t, rcCrossSpoof.Actor.Evidence, "spoofed_ai_ua")

	// 5. Unverified provider family (Perplexity feed not loaded) & unlisted crawler (CCBot) NEVER false-positive!
	rcPerplexityUnsynced, _ := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/docs",
		map[string]string{"user-agent": "Mozilla/5.0 (compatible; PerplexityBot/1.0)"},
		true,
		HTTPRequestOptions{VerifiedClientIP: "1.1.1.1", VerifiedClientIPSet: true},
	)
	assert.False(t, rcPerplexityUnsynced.IPIntelSpoofedAIUA)

	rcCCBot, _ := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/docs",
		map[string]string{"user-agent": "CCBot/2.0 (https://commoncrawl.org/faq/)"},
		true,
		HTTPRequestOptions{VerifiedClientIP: "1.1.1.1", VerifiedClientIPSet: true},
	)
	assert.False(t, rcCCBot.IPIntelSpoofedAIUA)

	// 6. Static fast-path skips evaluateIPIntel so subresource loads do not inflate IP-intel counters.
	pol.Routing.StaticPrefixes = []string{"/static/"}
	srvStatic := NewServer(pol, nil, Options{
		Mode:          ModeShadow,
		IPClassifiers: []IPClassifier{closable},
	})
	defer func() { _ = srvStatic.Close() }()
	rcStatic, _ := srvStatic.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/static/app.js",
		map[string]string{"user-agent": "Mozilla/5.0"},
		true,
		HTTPRequestOptions{VerifiedClientIP: "45.153.126.223", VerifiedClientIPSet: true},
	)
	assert.True(t, rcStatic.StaticFastPath)
	assert.False(t, rcStatic.IPIntelKnownSwarm)
	assert.Equal(t, int64(0), srvStatic.StatsSnapshot()["ip_intel_matches"])

	// 7. Missing VerifiedClientIP fails closed (never trusts unverified X-Forwarded-For).
	rcUnverified, _ := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/api/data",
		map[string]string{
			"user-agent":      "Mozilla/5.0",
			"x-forwarded-for": "45.153.126.223",
		},
		true,
		HTTPRequestOptions{VerifiedClientIP: "", VerifiedClientIPSet: true},
	)
	assert.False(t, rcUnverified.IPIntelKnownSwarm)
	assert.Empty(t, rcUnverified.IPIntelMatches)

	// Stats counters reflect matches & spoofed UA.
	stats := srv.StatsSnapshot()
	assert.Equal(t, int64(3), stats["ip_intel_matches"])
	assert.Equal(t, int64(1), stats["ip_intel_known_swarm"])
	assert.Equal(t, int64(2), stats["ip_intel_verified_ai"])
	assert.Equal(t, int64(2), stats["ip_intel_spoofed_ai_ua"])

	require.NoError(t, srv.Close())
	assert.Equal(t, int32(1), closable.closes.Load())
}

func TestIPIntelWithoutProviderVerifierNeverFlagsSpoofedAIUA(t *testing.T) {
	t.Parallel()

	swarmCls, err := NewPrefixIPClassifier("swarm-only", nil)
	require.NoError(t, err)

	pol := newIPIntelTestPolicy("no-provider-verifier")
	srv := NewServer(pol, nil, Options{
		Mode:          ModeObserve,
		IPClassifiers: []IPClassifier{swarmCls},
	})
	defer func() { _ = srv.Close() }()

	rc, _ := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/docs",
		map[string]string{"user-agent": "GPTBot/1.2"},
		true,
		HTTPRequestOptions{VerifiedClientIP: "1.1.1.1", VerifiedClientIPSet: true},
	)
	assert.False(t, rc.IPIntelSpoofedAIUA)
}

func TestPublishIPDecisionToDecisionStore(t *testing.T) {
	t.Parallel()

	pol := newIPIntelTestPolicy("decision-bus-ioc")
	pol.Routing.ProtectedWrites = []ProtectedWriteSpec{{
		Method: http.MethodPost,
		Path:   "/api/submit",
	}}
	srv := NewServer(pol, nil, Options{Mode: ModeShadow})
	defer func() { _ = srv.Close() }()

	// Reject non-host CIDR, private IP, overflow TTLSeconds, and unsupported actions.
	_, _, err := srv.PublishIPDecision(IPDecisionInput{IP: "8.8.8.0/24", Action: ActionShadow})
	require.Error(t, err)
	_, _, err = srv.PublishIPDecision(IPDecisionInput{IP: "10.0.0.5", Action: ActionShadow})
	require.Error(t, err)
	_, _, err = srv.PublishIPDecision(IPDecisionInput{IP: "45.153.126.223", Action: "block"})
	require.Error(t, err)
	_, _, err = srv.PublishIPDecision(IPDecisionInput{IP: "45.153.126.223", Action: ActionShadow, TTLSeconds: 9223372037})
	require.Error(t, err)
	_, _, err = srv.PublishIPDecision(IPDecisionInput{IP: "45.153.126.223", Action: ActionShadow, TTLSeconds: -10})
	require.Error(t, err)

	// Publish valid /32 swarm IOC into DecisionStore.
	ok, dropped, err := srv.PublishIPDecision(IPDecisionInput{
		IP:         "45.153.126.223/32",
		Action:     ActionShadow,
		ActorType:  ActorAIAgent,
		Reason:     "known_swarm:campaign-alpha",
		Source:     "swarm-intel",
		TTLSeconds: 600,
	})
	require.NoError(t, err)
	assert.True(t, ok)
	assert.False(t, dropped)

	// Subsequent request from that IP matches the active decision on the hot path.
	rc, _ := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/api/data",
		map[string]string{"user-agent": "Mozilla/5.0"},
		true,
		HTTPRequestOptions{
			ClientIP:            "45.153.126.223",
			ClientIPResolved:    true,
			VerifiedClientIP:    "45.153.126.223",
			VerifiedClientIPSet: true,
		},
	)
	require.NotNil(t, rc.ActiveDecision)
	assert.Equal(t, ScopeIP, rc.ActiveDecision.Scope)
	assert.Equal(t, ActionShadow, rc.ActiveDecision.Action)
	assert.Equal(t, "swarm-intel", rc.ActiveDecision.Source)
	assert.Equal(t, ActorAIAgent, rc.Actor.Class)

	// Router-level PublishIPDecision fans out cleanly and deduplicates classifier Close().
	cls := &closableClassifier{IPClassifier: IPClassifierFunc{ClassifierName: "noop"}}
	polA := newIPIntelTestPolicy("site-a")
	polA.Hosts = []string{"a.example.test"}
	polB := newIPIntelTestPolicy("site-b")
	polB.Hosts = []string{"b.example.test"}
	router, err := NewRouter([]*PolicySubset{polA, polB}, nil, Options{
		Mode:          ModeObserve,
		IPClassifiers: []IPClassifier{cls},
	})
	require.NoError(t, err)

	n, droppedN, err := router.PublishIPDecision("", IPDecisionInput{
		IP:         "91.92.240.238",
		Action:     ActionObserve,
		Reason:     "known_swarm",
		TTLSeconds: 300,
	})
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	assert.Equal(t, 0, droppedN)

	_, _, err = router.PublishIPDecision("missing-policy", IPDecisionInput{IP: "91.92.240.238", Action: ActionObserve})
	require.Error(t, err)

	require.NoError(t, router.Close())
	assert.Equal(t, int32(1), cls.closes.Load())
}

func TestCedarEntityGraphIPIntelContext(t *testing.T) {
	t.Parallel()

	cedarPolicy := `
@id("hold-known-swarm-write")
@action("block")
permit(
  principal == Service::"guard",
  action == Action::"hold",
  resource
) when {
  context.ipIntelKnownSwarm && context.ipIntelGroup == "swarm-cluster-1"
};
`
	swarmCls, err := NewPrefixIPClassifier("swarm", []PrefixIntelEntry{
		{
			Prefix: netip.MustParsePrefix("45.153.126.223/32"),
			Match: IPIntelMatch{
				Category: IPIntelCategoryKnownSwarm,
				Group:    "swarm-cluster-1",
			},
		},
	})
	require.NoError(t, err)

	buildPolicy := func(accountless bool) *PolicySubset {
		reqForm := false
		p := newIPIntelTestPolicy("cedar-ip-intel")
		pw := ProtectedWriteSpec{
			Method:            http.MethodPost,
			Path:              "/api/payout",
			Action:            "payout_create",
			RequireFormRender: &reqForm,
			Extract: &EntityExtractSpec{
				Account: &EntityExtractor{From: "header", Name: "x-account-id"},
			},
		}
		if accountless {
			pw.Extract = nil
		}
		p.Routing.ProtectedWrites = []ProtectedWriteSpec{pw}
		p.EntityGraph = EntityGraphConfig{
			Enabled:           true,
			HoldAction:        EntityHoldBlock,
			PublicAccountless: accountless,
		}
		require.NoError(t, p.EntityGraph.AddInlineCedarPolicy("hold-known-swarm", []byte(cedarPolicy)))
		return p
	}

	// Account-bearing policy sees context.ipIntelKnownSwarm == true and holds the write.
	srv := NewServer(buildPolicy(false), nil, Options{
		Mode:          ModeShadow,
		IPClassifiers: []IPClassifier{swarmCls},
	})
	defer func() { _ = srv.Close() }()

	rc, _ := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodPost,
		"/api/payout",
		map[string]string{
			"content-type": "application/json",
			"x-account-id": "acct-42",
		},
		false,
		HTTPRequestOptions{
			Context:             context.Background(),
			VerifiedClientIP:    "45.153.126.223",
			VerifiedClientIPSet: true,
		},
	)
	dec := srv.EvaluateHTTPBody(rc, []byte(`{"amount":100}`), false)
	assert.Equal(t, HTTPActionImmediate, dec.Action)
	assert.True(t, rc.EntityHold)

	// public_accountless policy masks ipIntelKnownSwarm to false in Cedar context for NAT safety.
	srvPublic := NewServer(buildPolicy(true), nil, Options{
		Mode:          ModeShadow,
		IPClassifiers: []IPClassifier{swarmCls},
	})
	defer func() { _ = srvPublic.Close() }()

	rcPub, _ := srvPublic.EvaluateHTTPHeadersWithOptions(
		http.MethodPost,
		"/api/payout",
		map[string]string{"content-type": "application/json"},
		false,
		HTTPRequestOptions{
			Context:             context.Background(),
			VerifiedClientIP:    "45.153.126.223",
			VerifiedClientIPSet: true,
		},
	)
	decPub := srvPublic.EvaluateHTTPBody(rcPub, []byte(`{"amount":100}`), false)
	assert.Equal(t, HTTPActionContinue, decPub.Action)
	assert.False(t, rcPub.EntityHold)
}

func TestVerifiedAIProviderExemptFromSwarmBreadthAndRadixLongestPrefix(t *testing.T) {
	t.Parallel()

	providerCls, err := NewPrefixIPClassifier("providers", []PrefixIntelEntry{
		{
			Prefix: netip.MustParsePrefix("20.15.0.0/16"),
			Match: IPIntelMatch{
				Category: IPIntelCategoryAIProviderEgress,
				Group:    "broad-pool",
				Provider: "openai",
			},
		},
		{
			Prefix: netip.MustParsePrefix("20.15.240.0/24"),
			Match: IPIntelMatch{
				Category: IPIntelCategoryAIProviderEgress,
				Group:    "narrow-pool",
				Provider: "openai.user",
			},
		},
		{
			Prefix: netip.MustParsePrefix("2607:6bc0::/48"),
			Match: IPIntelMatch{
				Category: IPIntelCategoryAIProviderEgress,
				Group:    "v6-pool",
				Provider: "anthropic.agent",
			},
		},
	})
	require.NoError(t, err)

	// Longest prefix (/24) comes before shorter prefix (/16); IPv6 trie resolves cleanly.
	now := time.Now().UTC()
	v4Matches := providerCls.ClassifyIP(netip.MustParseAddr("20.15.240.7"), now)
	require.Len(t, v4Matches, 2)
	assert.Equal(t, "narrow-pool", v4Matches[0].Group)
	assert.Equal(t, "broad-pool", v4Matches[1].Group)

	v6Matches := providerCls.ClassifyIP(netip.MustParseAddr("2607:6bc0::cafe"), now)
	require.Len(t, v6Matches, 1)
	assert.Equal(t, "anthropic.agent", v6Matches[0].Provider)

	// 15 concurrent distinct sessions from verified AI provider egress IP keep recording breadth
	// for policy/entity-graph evaluation while suppressing noisy swarm breadth alert emissions.
	pol := newIPIntelTestPolicy("swarm-exempt")
	srv := NewServer(pol, nil, Options{
		Mode:          ModeObserve,
		IPClassifiers: []IPClassifier{providerCls},
	})
	defer func() { _ = srv.Close() }()

	for i := range 15 {
		_, _ = srv.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/articles",
			map[string]string{
				"cookie":     "sid=user-query-" + string(rune('a'+i)),
				"user-agent": "ChatGPT-User/1.0",
			},
			true,
			HTTPRequestOptions{
				ClientIP:            "20.15.240.7",
				ClientIPResolved:    true,
				VerifiedClientIP:    "20.15.240.7",
				VerifiedClientIPSet: true,
			},
		)
	}
	assert.Equal(t, int64(0), srv.StatsSnapshot()["swarm_breadth_alerts"])
}

func TestOCRRegressionFixes(t *testing.T) {
	t.Parallel()

	// 1. URL-only mention of "gptbot" in unrelated UA must NOT trigger spoofed_ai_ua.
	providerCls, err := NewPrefixIPClassifier("providers", nil)
	require.NoError(t, err)
	require.NoError(t, providerCls.ReplaceWithVerifiedAIProviders([]PrefixIntelEntry{
		{
			Prefix: netip.MustParsePrefix("20.15.240.0/24"),
			Match: IPIntelMatch{
				Category: IPIntelCategoryAIProviderEgress,
				Provider: "openai.gptbot",
				Tags:     []string{"verified"},
			},
		},
	}, map[string]time.Time{"openai": {}}))

	// 2. Non-official proxy match carrying Provider="openai.gptbot" must NOT suppress spoofed_ai_ua,
	//    and expired matches from custom IPClassifierFunc must be filtered out.
	now := time.Now().UTC()
	customCls := IPClassifierFunc{
		ClassifierName: "custom",
		Classify: func(addr netip.Addr, _ time.Time) []IPIntelMatch {
			if addr == netip.MustParseAddr("1.1.1.1") {
				return []IPIntelMatch{
					{
						Category: IPIntelCategoryProxy,
						Provider: "openai.gptbot",
					},
					{
						Category:  IPIntelCategoryAIProviderEgress,
						Provider:  "openai.gptbot",
						ExpiresAt: now.Add(-time.Minute), // expired!
					},
				}
			}
			return nil
		},
	}

	pol := newIPIntelTestPolicy("ocr-regressions")
	srv := NewServer(pol, nil, Options{
		Mode:          ModeObserve,
		IPClassifiers: []IPClassifier{providerCls, customCls},
	})
	defer func() { _ = srv.Close() }()

	rcURLOnly, _ := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/docs",
		map[string]string{"user-agent": "AcmeIndexer/1.0 (+https://example.com/docs/gptbot)"},
		true,
		HTTPRequestOptions{VerifiedClientIP: "1.1.1.1", VerifiedClientIPSet: true},
	)
	assert.False(t, rcURLOnly.IPIntelSpoofedAIUA)

	rcFakeProxy, _ := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/docs",
		map[string]string{"user-agent": "Mozilla/5.0 (compatible; GPTBot/1.2)"},
		true,
		HTTPRequestOptions{VerifiedClientIP: "1.1.1.1", VerifiedClientIPSet: true},
	)
	assert.True(t, rcFakeProxy.IPIntelSpoofedAIUA)
	assert.False(t, rcFakeProxy.IPIntelVerifiedAIProvider)

	// 3. Mutating returned Match.Tags must NOT corrupt the immutable PrefixIPClassifier snapshot.
	m1 := providerCls.ClassifyIP(netip.MustParseAddr("20.15.240.9"), now)
	require.Len(t, m1, 1)
	m1[0].Tags[0] = "mutated"
	m2 := providerCls.ClassifyIP(netip.MustParseAddr("20.15.240.9"), now)
	require.Len(t, m2, 1)
	assert.Equal(t, "verified", m2[0].Tags[0])

	// 4. Contradictory Fetch Metadata still flags FetchMetadataConflict and avoids advisory human
	//    classification without clearing SecFetchCount (which would falsely trip isPassiveLLM).
	rcBadFetch, _ := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/page",
		map[string]string{
			"cookie":         "sid=bad-fetch-sess",
			"sec-fetch-site": "same-origin",
			"sec-fetch-mode": "navigate",
			"sec-fetch-dest": "image",
		},
		true,
		HTTPRequestOptions{VerifiedClientIP: "1.1.1.1", VerifiedClientIPSet: true},
	)
	assert.True(t, rcBadFetch.FetchMetadataConflict)
	assert.Equal(t, 1, rcBadFetch.Telemetry.SecFetchCount)
	assert.Equal(t, ActorClassicScript, rcBadFetch.Actor.Class)

	// 5. Quoted Sec-CH-UA brand matching is exact (no substring false positives).
	rcAcmeBrand, _ := srv.EvaluateHTTPHeadersWithOptions(
		http.MethodGet,
		"/page",
		map[string]string{
			"user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
			"sec-ch-ua":  `"Acme HeadlessChrome";v="131", "Chromium";v="131"`,
		},
		true,
		HTTPRequestOptions{VerifiedClientIP: "1.1.1.1", VerifiedClientIPSet: true},
	)
	assert.False(t, rcAcmeBrand.HeadlessClientHints)
	assert.False(t, rcAcmeBrand.HeaderIdentityConflict)

	// 6. URL mention of another AI token does not shadow a real AI crawler token in the UA.
	assert.Equal(t, "anthropic", classifyUAInfo("ClaudeBot/1.0 (+https://example.com/gptbot)").aiProviderFamily)

	// 7. IANA 2001::/23 special-purpose IPv6 block is rejected by ParsePublicPrefixOrAddr.
	_, err = ParsePublicPrefixOrAddr("2001:100::1", 0, 0)
	require.Error(t, err)

	// 8. Replace preserves previously configured verified AI provider families.
	require.NoError(t, providerCls.Replace([]PrefixIntelEntry{
		{
			Prefix: netip.MustParsePrefix("20.15.240.0/24"),
			Match: IPIntelMatch{
				Category: IPIntelCategoryAIProviderEgress,
				Group:    "provider-pool",
				Provider: "openai.gptbot",
			},
		},
	}))
	assert.True(t, providerCls.VerifiesAIProvider("openai", now))

	// 9. public_accountless Cedar context masks swarm and falls back to non-swarm category/group,
	//    while verified AI provider stats increment even when primary category is known_swarm.
	cedarFallback := `
@id("hold-non-swarm-fallback")
@action("block")
permit(principal == Service::"guard", action == Action::"hold", resource) when {
  !context.ipIntelKnownSwarm &&
  context.ipIntelCategory == "ai_provider_egress" &&
  context.ipIntelGroup == "provider-pool"
};
`
	dualSwarmCls, err := NewPrefixIPClassifier("dual-swarm", []PrefixIntelEntry{{
		Prefix: netip.MustParsePrefix("20.15.240.55/32"),
		Match:  IPIntelMatch{Category: IPIntelCategoryKnownSwarm, Group: "cluster-x"},
	}})
	require.NoError(t, err)
	reqForm := false
	polPub := newIPIntelTestPolicy("pub-mask-fallback")
	polPub.Routing.ProtectedWrites = []ProtectedWriteSpec{{
		Method: http.MethodPost, Path: "/api/apply", Action: "apply", RequireFormRender: &reqForm,
	}}
	polPub.EntityGraph = EntityGraphConfig{Enabled: true, HoldAction: EntityHoldBlock, PublicAccountless: true}
	require.NoError(t, polPub.EntityGraph.AddInlineCedarPolicy("hold-fallback", []byte(cedarFallback)))
	srvPub := NewServer(polPub, nil, Options{Mode: ModeShadow, IPClassifiers: []IPClassifier{dualSwarmCls, providerCls}})
	defer func() { _ = srvPub.Close() }()
	rcPub, _ := srvPub.EvaluateHTTPHeadersWithOptions(
		http.MethodPost, "/api/apply", map[string]string{"content-type": "application/json"}, false,
		HTTPRequestOptions{Context: context.Background(), VerifiedClientIP: "20.15.240.55", VerifiedClientIPSet: true},
	)
	_ = srvPub.EvaluateHTTPBody(rcPub, []byte(`{"x":1}`), false)
	assert.True(t, rcPub.EntityHold)
	assert.NotEmpty(t, rcPub.EntityHoldReason)
	assert.Equal(t, int64(1), srvPub.StatsSnapshot()["ip_intel_verified_ai"])

	// Also verify pure swarm IP (no secondary category) masks category to empty on public_accountless.
	cedarByCategory := `
@id("hold-by-category")
@action("block")
permit(principal == Service::"guard", action == Action::"hold", resource) when {
  context.ipIntelCategory == "known_swarm"
};
`
	swarmCls, err := NewPrefixIPClassifier("swarm", []PrefixIntelEntry{{
		Prefix: netip.MustParsePrefix("45.153.126.223/32"),
		Match:  IPIntelMatch{Category: IPIntelCategoryKnownSwarm, Group: "cluster-x"},
	}})
	require.NoError(t, err)
	polPubPure := newIPIntelTestPolicy("pub-mask-cat")
	polPubPure.Routing.ProtectedWrites = []ProtectedWriteSpec{{
		Method: http.MethodPost, Path: "/api/apply", Action: "apply", RequireFormRender: &reqForm,
	}}
	polPubPure.EntityGraph = EntityGraphConfig{Enabled: true, HoldAction: EntityHoldBlock, PublicAccountless: true}
	require.NoError(t, polPubPure.EntityGraph.AddInlineCedarPolicy("hold-by-cat", []byte(cedarByCategory)))
	srvPubPure := NewServer(polPubPure, nil, Options{Mode: ModeShadow, IPClassifiers: []IPClassifier{swarmCls}})
	defer func() { _ = srvPubPure.Close() }()
	rcPubPure, _ := srvPubPure.EvaluateHTTPHeadersWithOptions(
		http.MethodPost, "/api/apply", map[string]string{"content-type": "application/json"}, false,
		HTTPRequestOptions{Context: context.Background(), VerifiedClientIP: "45.153.126.223", VerifiedClientIPSet: true},
	)
	decPubPure := srvPubPure.EvaluateHTTPBody(rcPubPure, []byte(`{"x":1}`), false)
	assert.Equal(t, HTTPActionContinue, decPubPure.Action)
	assert.False(t, rcPubPure.EntityHold)
}

type collectorIPClassifier struct {
	IPClassifier
	gauge prometheus.Gauge
}

func (c *collectorIPClassifier) Describe(ch chan<- *prometheus.Desc) { c.gauge.Describe(ch) }
func (c *collectorIPClassifier) Collect(ch chan<- prometheus.Metric) { c.gauge.Collect(ch) }

type uncheckedCollectorIPClassifier struct {
	IPClassifier
	gauge prometheus.Gauge
}

func (c *uncheckedCollectorIPClassifier) Describe(chan<- *prometheus.Desc) {}
func (c *uncheckedCollectorIPClassifier) Collect(ch chan<- prometheus.Metric) {
	c.gauge.Collect(ch)
}

func TestIPClassifierPrometheusCollectorRegistration(t *testing.T) {
	t.Parallel()

	g := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "extproc_test_classifier_ready",
		Help: "Test gauge exposed by a custom IPClassifier implementing prometheus.Collector.",
	})
	g.Set(1)
	cls := &collectorIPClassifier{
		IPClassifier: IPClassifierFunc{ClassifierName: "metrics-cls"},
		gauge:        g,
	}

	gu := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "extproc_test_unchecked_classifier_ready",
		Help: "Unchecked collector gauge verifying single registration in multi-policy routers.",
	})
	gu.Set(2)
	uncheckedCls := &uncheckedCollectorIPClassifier{
		IPClassifier: IPClassifierFunc{ClassifierName: "unchecked-cls"},
		gauge:        gu,
	}

	// Multi-policy Router registers shared collectors (including unchecked collectors) exactly once
	// after built-in metrics and serves HTTP 200 on /metrics.
	polA := newIPIntelTestPolicy("metrics-a")
	polA.Hosts = []string{"a.example.test"}
	polB := newIPIntelTestPolicy("metrics-b")
	polB.Hosts = []string{"b.example.test"}
	router, err := NewRouter([]*PolicySubset{polA, polB}, nil, Options{
		Mode:          ModeObserve,
		IPClassifiers: []IPClassifier{cls, uncheckedCls},
	})
	require.NoError(t, err)
	defer func() { _ = router.Close() }()

	out := router.PrometheusMetrics()
	assert.Contains(t, out, "extproc_test_classifier_ready 1")
	assert.Contains(t, out, "extproc_test_unchecked_classifier_ready 2")

	// Standalone NewServer also exposes the collector on its MetricsHandler.
	srv := NewServer(newIPIntelTestPolicy("metrics-single"), nil, Options{
		Mode:          ModeObserve,
		IPClassifiers: []IPClassifier{cls},
	})
	defer func() { _ = srv.Close() }()
	assert.Contains(t, srv.PrometheusMetrics(), "extproc_test_classifier_ready 1")
}

func BenchmarkPrefixIPClassifierRadixTrie3000CIDRs(b *testing.B) {
	entries := make([]PrefixIntelEntry, 0, 3000)
	for i := range 3000 {
		b1 := byte(20 + (i / 256))
		b2 := byte(i % 256)
		pfx := netip.PrefixFrom(netip.AddrFrom4([4]byte{b1, b2, 0, 0}), 24)
		entries = append(entries, PrefixIntelEntry{
			Prefix: pfx,
			Match: IPIntelMatch{
				Category: IPIntelCategoryAIProviderEgress,
				Provider: "openai.user",
			},
		})
	}
	cls, err := NewPrefixIPClassifier("bench", entries)
	require.NoError(b, err)
	target := netip.MustParseAddr("25.128.0.42")
	now := time.Now().UTC()

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_ = cls.ClassifyIP(target, now)
	}
}
