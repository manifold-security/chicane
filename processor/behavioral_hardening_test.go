package processor

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func loadPolicyFromYAML(t *testing.T, yamlDoc string) (*PolicySubset, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "policy.yaml")
	require.NoError(t, os.WriteFile(p, []byte(yamlDoc), 0o600))
	return LoadPolicy(p)
}

func newBehavioralHardeningPolicy(t *testing.T, mutate func(*PolicySubset)) *PolicySubset {
	t.Helper()
	yamlDoc := `
name: behavioral-hardening-test
hosts:
  - shop.example.com
session:
  cookie_name: session_id
  hash_salt: test-salt-must-be-at-least-16-bytes
  trust_ingress_ja4: true
  ipv6_slash64_bucketing: true
routing:
  static_prefixes:
    - /assets/
  protected_writes:
    - method: POST
      path: /api/checkout
decoys:
  - id: dotenv-trap
    type: text_template
    paths:
      - /.env
    content_type: text/plain
    body: "APP_KEY={{canary_token}}\n"
`
	pol, err := loadPolicyFromYAML(t, yamlDoc)
	require.NoError(t, err)
	if mutate != nil {
		mutate(pol)
	}
	require.NoError(t, pol.Validate())
	return pol
}

func TestIPv6Slash64BucketingAndAllowlistOverlap(t *testing.T) {
	t.Parallel()

	t.Run("slash64 enabled buckets hosts in same /64 together", func(t *testing.T) {
		t.Parallel()
		pol := newBehavioralHardeningPolicy(t, func(p *PolicySubset) {
			p.Session.IPv6Slash64Bucketing = true
			p.ScannerAllowlist.CIDRs = []string{"2001:db8:1:2::99/128"}
		})
		srv := NewServer(pol, nil, Options{Mode: ModeShadow})
		t.Cleanup(func() { _ = srv.Close() })

		// Non-allowlisted /64 buckets hosts together; allowlisted /64 stays exact /128 so the
		// allowlisted host (2001:db8:1:2::99) can never inherit bucket taint from a sibling.
		assert.Equal(t, srv.HashIPForDecision("2001:db8:1:4::1"), srv.HashIPForDecision("2001:db8:1:4::beef"))
		assert.NotEqual(t, srv.HashIPForDecision("2001:db8:1:4::1"), srv.HashIPForDecision("2001:db8:1:5::1"))
		assert.NotEqual(t, srv.HashIPForDecision("2001:db8:1:2::1"), srv.HashIPForDecision("2001:db8:1:2::99"))
		// IPv4-mapped IPv6 always unmaps to IPv4.
		assert.Equal(t, srv.HashIPForDecision("::ffff:198.51.100.10"), srv.HashIPForDecision("198.51.100.10"))

		// Cookieless session hash stays exact-host bound so caller-bound form proofs stay isolated.
		h1, bound1 := srv.sessionHashFromCookieOrIP(map[string]string{"user-agent": "curl/8.5.0"}, "2001:db8:1:4::a", true)
		h2, bound2 := srv.sessionHashFromCookieOrIP(map[string]string{"user-agent": "curl/8.5.0"}, "2001:db8:1:4::b", true)
		assert.False(t, bound1)
		assert.False(t, bound2)
		assert.NotEqual(t, h1, h2)

		// Exact /128 allowlist authorizes ONLY the allowlisted host, NEVER sibling addresses in its /64.
		rcAllowed, decAllowed := srv.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/.env",
			map[string]string{"user-agent": "curl/8.5.0"},
			true,
			HTTPRequestOptions{
				ClientIP:            "2001:db8:1:2::99",
				ClientIPResolved:    true,
				VerifiedClientIP:    "2001:db8:1:2::99",
				VerifiedClientIPSet: true,
			},
		)
		assert.True(t, rcAllowed.ScannerAllowlisted)
		assert.Equal(t, HTTPActionBypass, decAllowed.Action)

		rcSibling, decSibling := srv.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/.env",
			map[string]string{"user-agent": "curl/8.5.0"},
			true,
			HTTPRequestOptions{
				ClientIP:            "2001:db8:1:2::1",
				ClientIPResolved:    true,
				VerifiedClientIP:    "2001:db8:1:2::1",
				VerifiedClientIPSet: true,
			},
		)
		assert.False(t, rcSibling.ScannerAllowlisted)
		assert.Equal(t, HTTPActionImmediate, decSibling.Action)

		// PublishIPDecision targets ONLY the exact /128 host (never widens to the /64).
		_, _, pubErr := srv.PublishIPDecision(IPDecisionInput{
			IP:           "2001:db8:1:3::10",
			Action:       ActionShadow,
			Reason:       "exact host block",
			AllowPrivate: true,
		})
		require.NoError(t, pubErr)
		rcExact, _ := srv.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/catalog",
			map[string]string{"user-agent": "curl/8.5.0"},
			true,
			HTTPRequestOptions{ClientIP: "2001:db8:1:3::10", ClientIPResolved: true},
		)
		require.NotNil(t, rcExact.ActiveDecision)
		rcOtherHost, _ := srv.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/catalog",
			map[string]string{"user-agent": "curl/8.5.0"},
			true,
			HTTPRequestOptions{ClientIP: "2001:db8:1:3::11", ClientIPResolved: true},
		)
		assert.Nil(t, rcOtherHost.ActiveDecision)
	})

	t.Run("cookieless IPv6 MCP initialize and tools/list round-trip stays exact-host bound", func(t *testing.T) {
		t.Parallel()
		pol := newBehavioralHardeningPolicy(t, func(p *PolicySubset) {
			p.Session.IPv6Slash64Bucketing = true
			p.Decoys = append(p.Decoys, DecoySpec{
				ID:    "mcp-trap",
				Type:  "synthetic_mcp_trap",
				Paths: []string{"/internal/mcp"},
			})
		})
		srv := NewServer(pol, nil, Options{Mode: ModeShadow})
		t.Cleanup(func() { _ = srv.Close() })

		callRPC := func(ip string, sid string, body string) HTTPDecision {
			hdrs := map[string]string{
				"content-type": "application/json",
				"user-agent":   "python-httpx/0.28.1",
			}
			if sid != "" {
				hdrs["mcp-session-id"] = sid
			}
			rc, decHdr := srv.EvaluateHTTPHeadersWithOptions(
				http.MethodPost,
				"/internal/mcp",
				hdrs,
				false,
				HTTPRequestOptions{ClientIP: ip, ClientIPResolved: true},
			)
			require.True(t, decHdr.BufferBody)
			dec := srv.EvaluateHTTPBody(rc, []byte(body), false)
			require.Equal(t, HTTPActionImmediate, dec.Action)
			return dec
		}

		decInit := callRPC("2001:db8:1:9::1", "", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
		require.Equal(t, http.StatusOK, decInit.Immediate.StatusCode)
		sid := decInit.Immediate.Headers["mcp-session-id"]
		require.NotEmpty(t, sid)

		// Same exact IPv6 host verifies its minted Mcp-Session-Id cleanly.
		decToolsSame := callRPC("2001:db8:1:9::1", sid, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		assert.Equal(t, http.StatusOK, decToolsSame.Immediate.StatusCode)
		assert.Contains(t, string(decToolsSame.Immediate.Body), `"tools"`)

		// Different host in the same /64 must NOT reuse the minted session ID.
		decToolsSibling := callRPC("2001:db8:1:9::2", sid, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		assert.Equal(t, http.StatusNotFound, decToolsSibling.Immediate.StatusCode)
	})

	t.Run("slash64 disabled preserves host /128 isolation", func(t *testing.T) {
		t.Parallel()
		pol := newBehavioralHardeningPolicy(t, func(p *PolicySubset) {
			p.Session.IPv6Slash64Bucketing = false
		})
		srv := NewServer(pol, nil, Options{Mode: ModeShadow})
		t.Cleanup(func() { _ = srv.Close() })

		assert.NotEqual(t, srv.HashIPForDecision("2001:db8:1:2::1"), srv.HashIPForDecision("2001:db8:1:2::2"))
	})
}

func TestARTEXMarksAndAssessmentNote(t *testing.T) {
	t.Parallel()
	pol := newBehavioralHardeningPolicy(t, nil)
	srv := NewServer(pol, nil, Options{Mode: ModeObserve})
	t.Cleanup(func() { _ = srv.Close() })

	tests := []struct {
		name               string
		ua                 string
		wantClass          ActorClass
		wantAssessmentNote bool
	}{
		{
			name:      "artex api-recon skill",
			ua:        "Mozilla/5.0 (spa-api-recon)",
			wantClass: ActorAIAgent,
		},
		{
			name:      "artex api-recon spider",
			ua:        "Mozilla/5.0 (spa-api-recon spider)",
			wantClass: ActorAIAgent,
		},
		{
			name:               "artex announced assessment is advisory-only",
			ua:                 "ARTEX-Assessment/1.0 (engagement=q4-pentest)",
			wantClass:          ActorUnknown,
			wantAssessmentNote: true,
		},
		{
			name:               "artex assessment prefix does not suppress scanner classification",
			ua:                 "ARTEX-Assessment/1.0 nuclei/3.3.0",
			wantClass:          ActorClassicScript,
			wantAssessmentNote: true,
		},
		{
			name:      "doc URL mentioning spa-api-recon is not falsely classified as ai_agent",
			ua:        "MyDocsBot/1.0 (+https://docs.example.com/spa-api-recon)",
			wantClass: ActorClassicScript,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rc, _ := srv.EvaluateHTTPHeadersWithOptions(
				http.MethodGet,
				"/catalog",
				map[string]string{"user-agent": tt.ua},
				true,
				HTTPRequestOptions{ClientIP: "198.51.100.40", ClientIPResolved: true},
			)
			assert.Equal(t, tt.wantClass, rc.Actor.Class)
			assert.Equal(t, tt.wantAssessmentNote, rc.DeclaredAssessment)
		})
	}
}

func TestTLSNameMismatchAndSecFetchHardening(t *testing.T) {
	t.Parallel()
	const goJA4 = "t13d1711h2_5b57614c22b0_ab7e3b40a677"
	const chromeJA4 = "t13d1516h2_8daaf6152771_02713d6af862"

	pol := newBehavioralHardeningPolicy(t, nil)
	srv := NewServer(pol, nil, Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	t.Run("Go JA4 with curl UA raises tls_name_mismatch", func(t *testing.T) {
		rc, _ := srv.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/catalog",
			map[string]string{
				"user-agent": "curl/8.5.0",
				"x-ja4":      goJA4,
			},
			true,
			HTTPRequestOptions{ClientIP: "198.51.100.51", ClientIPResolved: true},
		)
		assert.True(t, rc.AttestedGoJA4)
		assert.True(t, rc.TLSNameMismatch)
		assert.Equal(t, ActorClassicScript, rc.Actor.Class)
	})

	t.Run("Go JA4 with Go-http-client does not mismatch", func(t *testing.T) {
		rc, _ := srv.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/catalog",
			map[string]string{
				"user-agent": "Go-http-client/2.0",
				"x-ja4":      goJA4,
			},
			true,
			HTTPRequestOptions{ClientIP: "198.51.100.52", ClientIPResolved: true},
		)
		assert.True(t, rc.AttestedGoJA4)
		assert.False(t, rc.TLSNameMismatch)
	})

	t.Run("same-origin image embed stays observation-only for real browser", func(t *testing.T) {
		rc, _ := srv.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/.env",
			map[string]string{
				"cookie":         "session_id=victim-same-origin-img",
				"user-agent":     "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
				"sec-fetch-site": "same-origin",
				"sec-fetch-dest": "image",
				"x-ja4":          chromeJA4,
			},
			true,
			HTTPRequestOptions{ClientIP: "198.51.100.53", ClientIPResolved: true},
		)
		assert.False(t, rc.ReconConfirmed)
		assert.False(t, srv.isShadowed(rc.SessionHash))
	})

	t.Run("cross-site image embed stays observation-only even behind a Go TLS proxy while still flagging TLS mismatch", func(t *testing.T) {
		rc, dec := srv.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/.env",
			map[string]string{
				"cookie":         "session_id=go-proxy-cross-site-img",
				"user-agent":     "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
				"sec-fetch-site": "cross-site",
				"sec-fetch-dest": "image",
				"x-ja4":          goJA4,
			},
			true,
			HTTPRequestOptions{ClientIP: "198.51.100.54", ClientIPResolved: true},
		)
		assert.Equal(t, HTTPActionImmediate, dec.Action)
		assert.True(t, rc.TLSNameMismatch)
		assert.False(t, rc.ReconConfirmed)
		assert.False(t, srv.isShadowed(rc.SessionHash))
	})
}

func TestMediumSignalsAndSeveralSignsCombinator(t *testing.T) {
	t.Parallel()
	pol := newBehavioralHardeningPolicy(t, nil)
	srv := NewServer(pol, nil, Options{Mode: ModeObserve})
	t.Cleanup(func() { _ = srv.Close() })

	t.Run("handmade Mozilla UA plus tool script fetch over HTTPS triggers several_signs", func(t *testing.T) {
		cookie := "session_id=mini-custom-script"
		// 1. Bare Mozilla/5.0 alone records one medium signal and stays unknown.
		rc1, _ := srv.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/",
			map[string]string{
				"cookie":     cookie,
				"user-agent": "Mozilla/5.0",
				":scheme":    "https",
			},
			true,
			HTTPRequestOptions{ClientIP: "198.51.100.60", ClientIPResolved: true},
		)
		assert.True(t, rc1.HandmadeMozillaUA)
		assert.False(t, rc1.SeveralSignsFlagged)
		assert.Equal(t, ActorUnknown, rc1.Actor.Class)

		// 2. Fetching a .js bundle over HTTPS without Sec-Fetch-* triggers tool_read_scripts -> several_signs!
		rc2, _ := srv.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/assets/main.js",
			map[string]string{
				"cookie":     cookie,
				"user-agent": "Mozilla/5.0",
				":scheme":    "https",
			},
			true,
			HTTPRequestOptions{ClientIP: "198.51.100.60", ClientIPResolved: true, ExpectUpstreamResponse: true},
		)
		_, _ = srv.EvaluateHTTPResponseWithHeadersContext(t.Context(), rc2, http.StatusOK, http.Header{
			"Content-Type":   []string{"application/javascript"},
			"Content-Length": []string{"12000"},
		})
		assert.True(t, rc2.SeveralSignsFlagged)
		assert.Equal(t, ActorClassicScript, rc2.Actor.Class)
		assert.Equal(t, int64(1), srv.stats.SeveralSignsAlerts.Load())
	})

	t.Run("SPA soft-404 sweep ignores numeric ID variance and catches 15 distinct routes", func(t *testing.T) {
		// Numeric IDs (/products/1..20) normalize to one route and must not trigger.
		for i := 1; i <= 20; i++ {
			rc, _ := srv.EvaluateHTTPHeadersWithOptions(
				http.MethodGet,
				fmt.Sprintf("/products/%d", i),
				map[string]string{
					"cookie":         "session_id=shopper-products",
					"user-agent":     "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
					"sec-fetch-site": "same-origin",
					"sec-fetch-dest": "document",
				},
				true,
				HTTPRequestOptions{ClientIP: "198.51.100.61", ClientIPResolved: true, ExpectUpstreamResponse: true},
			)
			_, _ = srv.EvaluateHTTPResponseWithHeadersContext(t.Context(), rc, http.StatusOK, http.Header{
				"Content-Length": []string{"4096"},
			})
			assert.False(t, rc.SeveralSignsFlagged)
		}

		// Distinct non-numeric SPA routes with identical filler size + 5 refused POSTs -> several_signs.
		cookie := "session_id=spa-fuzzer"
		for i := range spaSweepThreshold {
			rc, _ := srv.EvaluateHTTPHeadersWithOptions(
				http.MethodGet,
				fmt.Sprintf("/guess-route-%c", 'a'+i),
				map[string]string{
					"cookie":     cookie,
					"user-agent": "CustomClient/1.0",
				},
				true,
				HTTPRequestOptions{ClientIP: "198.51.100.62", ClientIPResolved: true, ExpectUpstreamResponse: true},
			)
			_, _ = srv.EvaluateHTTPResponseWithHeadersContext(t.Context(), rc, http.StatusOK, http.Header{
				"Content-Length": []string{"8192"},
			})
		}
		var lastRC *RequestContext
		for range refusedPostThreshold {
			rc, _ := srv.EvaluateHTTPHeadersWithOptions(
				http.MethodPost,
				"/api/login",
				map[string]string{
					"cookie":     cookie,
					"user-agent": "CustomClient/1.0",
				},
				true,
				HTTPRequestOptions{ClientIP: "198.51.100.62", ClientIPResolved: true, ExpectUpstreamResponse: true},
			)
			_, _ = srv.EvaluateHTTPResponseWithHeadersContext(t.Context(), rc, http.StatusUnauthorized, http.Header{})
			lastRC = rc
		}
		require.NotNil(t, lastRC)
		assert.True(t, lastRC.SeveralSignsFlagged)
	})
}

func TestJA4CampaignRotatingProxyWithRegularsSafety(t *testing.T) {
	t.Parallel()
	const curlJA4 = "t13d3112h2_e8f1e7e78f70_b26ce05bbdd6"
	const goJA4 = "t13d1711h2_5b57614c22b0_ab7e3b40a677"

	t.Run("warmup gate skips premature escalation", func(t *testing.T) {
		t.Parallel()
		t0 := time.Unix(1_700_000_000, 0)
		tr := newJA4CampaignTracker(JA4CampaignConfig{
			Enabled:           true,
			MinDistinctIPs:    3,
			WindowSeconds:     60,
			RegularMinSeconds: 1800,
			MaxRegulars:       100,
			TTLSeconds:        3600,
			MaxPerHour:        4,
		}, t0)

		assert.False(t, tr.RecordTainted("ja4_curl", "ip1", t0.Add(5*time.Minute)).escalated)
		assert.False(t, tr.RecordTainted("ja4_curl", "ip2", t0.Add(5*time.Minute+time.Second)).escalated)
		res := tr.RecordTainted("ja4_curl", "ip3", t0.Add(5*time.Minute+2*time.Second))
		assert.False(t, res.escalated)
		assert.Equal(t, "warmup_incomplete", res.skipReason)
	})

	t.Run("commonality cap blocks escalation when > max_regulars clean IPs exist", func(t *testing.T) {
		t.Parallel()
		t0 := time.Unix(1_700_000_000, 0)
		tr := newJA4CampaignTracker(JA4CampaignConfig{
			Enabled:           true,
			MinDistinctIPs:    3,
			WindowSeconds:     60,
			RegularMinSeconds: 60,
			MaxRegulars:       5,
			TTLSeconds:        3600,
			MaxPerHour:        4,
		}, t0)

		for i := range 6 {
			tr.RecordClean("ja4_common", fmt.Sprintf("reg-%d", i), t0)
		}
		tAttack := t0.Add(2 * time.Minute)
		_ = tr.RecordTainted("ja4_common", "atk-1", tAttack)
		_ = tr.RecordTainted("ja4_common", "atk-2", tAttack.Add(time.Second))
		res := tr.RecordTainted("ja4_common", "atk-3", tAttack.Add(2*time.Second))
		assert.False(t, res.escalated)
		assert.Equal(t, "too_common", res.skipReason)
	})

	t.Run("end-to-end rotating-proxy escalation exempts monitor regular and cascades second tool", func(t *testing.T) {
		t.Parallel()
		pol := newBehavioralHardeningPolicy(t, func(p *PolicySubset) {
			p.Session.JA4Campaign = JA4CampaignConfig{
				Enabled:           true,
				Action:            "shadow",
				MinDistinctIPs:    3,
				WindowSeconds:     60,
				RegularMinSeconds: 60,
				MaxRegulars:       10,
				TTLSeconds:        3600,
				MaxPerHour:        4,
			}
		})
		srv := NewServer(pol, nil, Options{Mode: ModeShadow})
		t.Cleanup(func() { _ = srv.Close() })

		// Backdate tracker start & seed monitor regular 2 minutes before attack.
		now := time.Now()
		srv.ja4Campaign.startedAt = now.Add(-10 * time.Minute)
		monitorIP := "198.51.100.10"
		srv.ja4Campaign.RecordClean(srv.HashJA4ForDecision(curlJA4), srv.HashIPForDecision(monitorIP), now.Add(-5*time.Minute))

		// Three rotating attacker IPs hit /.env sharing curlJA4 -> triggers ScopeJA4 shadow escalation.
		for _, atkIP := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"} {
			_, dec := srv.EvaluateHTTPHeadersWithOptions(
				http.MethodGet,
				"/.env",
				map[string]string{"user-agent": "curl/8.5.0", "x-ja4": curlJA4},
				true,
				HTTPRequestOptions{ClientIP: atkIP, ClientIPResolved: true},
			)
			assert.Equal(t, HTTPActionImmediate, dec.Action)
		}
		assert.Equal(t, int64(1), srv.stats.JA4CampaignEscalations.Load())

		// Fourth attacker IP with curlJA4 matches ScopeJA4 ActiveDecision -> shadowed!
		rc4, _ := srv.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/catalog",
			map[string]string{"user-agent": "curl/8.5.0", "x-ja4": curlJA4},
			true,
			HTTPRequestOptions{ClientIP: "203.0.113.4", ClientIPResolved: true},
		)
		require.NotNil(t, rc4.ActiveDecision)
		assert.Equal(t, ScopeJA4, rc4.ActiveDecision.Scope)
		assert.Equal(t, ActionShadow, rc4.ActiveDecision.Action)

		// Monitor regular sharing the exact same curlJA4 is exempted!
		rcMon, _ := srv.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/catalog",
			map[string]string{"user-agent": "curl/8.5.0", "x-ja4": curlJA4},
			true,
			HTTPRequestOptions{ClientIP: monitorIP, ClientIPResolved: true},
		)
		assert.Nil(t, rcMon.ActiveDecision)
		assert.GreaterOrEqual(t, srv.stats.JA4CampaignRegularExemptions.Load(), int64(1))

		// Second-tool cascade: 3 innocent browsers with a different JA4 must NOT cascade.
		const browserJA4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"
		for _, benignIP := range []string{"198.51.100.81", "198.51.100.82", "198.51.100.83"} {
			_, _ = srv.EvaluateHTTPHeadersWithOptions(
				http.MethodGet,
				"/catalog",
				map[string]string{
					"user-agent":     "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
					"sec-fetch-site": "none",
					"sec-fetch-dest": "document",
					"x-ja4":          browserJA4,
				},
				true,
				HTTPRequestOptions{ClientIP: benignIP, ClientIPResolved: true},
			)
		}
		assert.Equal(t, int64(1), srv.stats.JA4CampaignEscalations.Load(), "innocent browsers must not trigger second-tool cascade")

		// Second-tool cascade: generic non-browser monitors/clients without adversarial signals must NOT cascade.
		const monitorJA4 = "t13d1711h2_5b57614c22b0_111111111111"
		for _, monIP := range []string{"198.51.100.91", "198.51.100.92", "198.51.100.93"} {
			_, _ = srv.EvaluateHTTPHeadersWithOptions(
				http.MethodGet,
				"/catalog",
				map[string]string{"user-agent": "Dash0Synthetic/1.0", "x-ja4": monitorJA4},
				true,
				HTTPRequestOptions{ClientIP: monIP, ClientIPResolved: true},
			)
		}
		assert.Equal(t, int64(1), srv.stats.JA4CampaignEscalations.Load(), "benign monitors must not trigger second-tool cascade")

		// Second-tool cascade: 3 new non-regular IPs arriving with an independent adversarial signal
		// (Go crypto/tls JA4 spoofing Mozilla/5.0 -> TLSNameMismatch) while curlJA4 is active -> escalates goJA4!
		for _, atkIP := range []string{"203.0.113.21", "203.0.113.22", "203.0.113.23"} {
			_, _ = srv.EvaluateHTTPHeadersWithOptions(
				http.MethodGet,
				"/catalog",
				map[string]string{"user-agent": "Mozilla/5.0 (X11; Linux x86_64)", "x-ja4": goJA4},
				true,
				HTTPRequestOptions{ClientIP: atkIP, ClientIPResolved: true},
			)
		}
		assert.Equal(t, int64(2), srv.stats.JA4CampaignEscalations.Load())

		// Explicit DecisionStore JA4 labyrinth decision must NOT be downgraded or bypassed by local campaign state.
		explicitJA4Hash := srv.HashJA4ForDecision(goJA4)
		srv.decisions.Publish(ActiveDecision{
			Scope:     ScopeJA4,
			Value:     explicitJA4Hash,
			Action:    ActionLabyrinth,
			ActorType: ActorClassicScript,
			Reason:    "manual operator block",
			Source:    "operator",
			ExpiresAt: time.Now().Add(time.Hour).Unix(),
		}, time.Now())

		rcNextGo, _ := srv.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/catalog",
			map[string]string{"user-agent": "Mozilla/5.0 (X11; Linux x86_64)", "x-ja4": goJA4},
			true,
			HTTPRequestOptions{ClientIP: "203.0.113.24", ClientIPResolved: true},
		)
		require.NotNil(t, rcNextGo.ActiveDecision)
		assert.Equal(t, ScopeJA4, rcNextGo.ActiveDecision.Scope)
		assert.Equal(t, ActionLabyrinth, rcNextGo.ActiveDecision.Action)
		assert.Equal(t, "operator", rcNextGo.ActiveDecision.Source)
	})

	t.Run("existing regulars refresh during freeze, freeze survives LRU eviction, and stale slots reclaim", func(t *testing.T) {
		t.Parallel()
		t0 := time.Unix(1_700_000_000, 0)
		tr := newJA4CampaignTracker(JA4CampaignConfig{
			Enabled:           true,
			MinDistinctIPs:    3,
			WindowSeconds:     60,
			RegularMinSeconds: 60,
			MaxRegulars:       10,
			TTLSeconds:        3600,
			MaxPerHour:        4,
		}, t0)
		tr.maxCleanTrackedCap = 3

		// Seed regular and escalate.
		tr.RecordClean("ja4_a", "reg-1", t0)
		tAtk := t0.Add(2 * time.Minute)
		_ = tr.RecordTainted("ja4_a", "atk-1", tAtk)
		_ = tr.RecordTainted("ja4_a", "atk-2", tAtk.Add(time.Second))
		res := tr.RecordTainted("ja4_a", "atk-3", tAtk.Add(2*time.Second))
		require.True(t, res.escalated)

		// Existing regular refreshes lastSeen during the 24h freeze while new IP is blocked.
		tr.RecordClean("ja4_a", "reg-1", tAtk.Add(12*time.Hour))
		tr.RecordClean("ja4_a", "new-during-freeze", tAtk.Add(12*time.Hour))
		st, ok := tr.byJA4.Get("ja4_a")
		require.True(t, ok)
		assert.Equal(t, tAtk.Add(12*time.Hour), st.cleanSightings["reg-1"].lastSeen)
		_, admitted := st.cleanSightings["new-during-freeze"]
		assert.False(t, admitted)

		// Evict ja4_a from byJA4 LRU; freeze in tr.frozen still blocks new-IP admission!
		tr.byJA4.Remove("ja4_a")
		tr.RecordClean("ja4_a", "new-after-evict", tAtk.Add(13*time.Hour))
		stAfter, ok := tr.byJA4.Get("ja4_a")
		require.True(t, ok)
		_, admittedAfterEvict := stAfter.cleanSightings["new-after-evict"]
		assert.False(t, admittedAfterEvict)

		// Stale baseline slots (>24h idle) are reclaimed when full so new clients are not starved.
		tr.RecordClean("ja4_full", "old-1", t0)
		tr.RecordClean("ja4_full", "old-2", t0.Add(time.Second))
		tr.RecordClean("ja4_full", "old-3", t0.Add(2*time.Second))
		tLater := t0.Add(25 * time.Hour)
		tr.RecordClean("ja4_full", "replacement-1", tLater)
		stFull, ok := tr.byJA4.Get("ja4_full")
		require.True(t, ok)
		_, keptReplacement := stFull.cleanSightings["replacement-1"]
		assert.True(t, keptReplacement)
		assert.Len(t, stFull.cleanSightings, 1)
	})
}

func TestBehavioralPolicyValidationRejectsBadSessionFields(t *testing.T) {
	t.Parallel()
	badYAML := `
name: bad-behavioral-policy
session:
  cookie_name: sid
  go_tls_ja4_c:
    - not-hex
decoys:
  - id: env
    type: text_template
    paths: ["/.env"]
    body: "ok"
`
	_, err := loadPolicyFromYAML(t, badYAML)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "12 lowercase hex")

	badCampaign := `
name: bad-campaign-policy
session:
  cookie_name: sid
  trust_ingress_ja4: true
  ja4_campaign:
    enabled: true
    action: block
decoys:
  - id: env
    type: text_template
    paths: ["/.env"]
    body: "ok"
`
	_, err = loadPolicyFromYAML(t, badCampaign)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "shadow")

	inertCampaign := `
name: inert-campaign-policy
session:
  cookie_name: sid
  ja4_campaign:
    enabled: true
decoys:
  - id: env
    type: text_template
    paths: ["/.env"]
    body: "ok"
`
	_, err = loadPolicyFromYAML(t, inertCampaign)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "trust_ingress_ja4")

	zeroCampaign := `
name: zero-campaign-policy
session:
  cookie_name: sid
  trust_ingress_ja4: true
  ja4_campaign:
    enabled: true
    min_distinct_ips: 0
decoys:
  - id: env
    type: text_template
    paths: ["/.env"]
    body: "ok"
`
	_, err = loadPolicyFromYAML(t, zeroCampaign)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "positive integer")

	nullV6 := `
name: null-v6-policy
session:
  cookie_name: sid
  ipv6_slash64_bucketing: null
decoys:
  - id: env
    type: text_template
    paths: ["/.env"]
    body: "ok"
`
	_, err = loadPolicyFromYAML(t, nullV6)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not null")
}
