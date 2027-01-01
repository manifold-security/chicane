package processor

import (
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProviderCanaryTokensPassChecksumAndTriggerCrossSessionReplay(t *testing.T) {
	pol := &PolicySubset{
		Name:  "provider-canary-test",
		Hosts: []string{"app.example.test"},
		Decoys: []DecoySpec{
			{
				ID:          "env-provider-keys",
				Type:        "text_template",
				Paths:       []string{"/.env"},
				ContentType: "text/plain; charset=utf-8",
				Body: strings.Join([]string{
					"GITHUB_TOKEN={{canary_ghp}}",
					"NPM_TOKEN={{canary_npm}}",
					"STRIPE_KEY={{canary_stripe}}",
					"GITLAB_TOKEN={{canary_gitlab}}",
					"GOOGLE_API_KEY={{canary_google}}",
					"SLACK_BOT_TOKEN={{canary_slack}}",
					"SENDGRID_API_KEY={{canary_sendgrid}}",
				}, "\n") + "\n",
			},
		},
	}
	pol.Session.CookieName = "session_id"
	pol.Session.HashSalt = "provider-canary-test-salt-0123456789"
	require.NoError(t, pol.Validate())

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	defer func() { _ = srv.Close() }()

	_, dec := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"host":       "app.example.test",
		"cookie":     "session_id=agent-harvester",
		"user-agent": "python-httpx/0.28",
	}, true)
	require.Equal(t, HTTPActionImmediate, dec.Action)
	body := string(dec.Immediate.Body)

	patterns := map[string]*regexp.Regexp{
		"GITHUB_TOKEN":     regexp.MustCompile(`GITHUB_TOKEN=(ghp_[0-9A-Za-z]{36})`),
		"NPM_TOKEN":        regexp.MustCompile(`NPM_TOKEN=(npm_[0-9A-Za-z]{36})`),
		"STRIPE_KEY":       regexp.MustCompile(`STRIPE_KEY=(sk_live_[0-9A-Za-z]{24})`),
		"GITLAB_TOKEN":     regexp.MustCompile(`GITLAB_TOKEN=(glpat-[0-9A-Za-z]{20})`),
		"GOOGLE_API_KEY":   regexp.MustCompile(`GOOGLE_API_KEY=(AIzaSy[0-9A-Za-z]{33})`),
		"SLACK_BOT_TOKEN":  regexp.MustCompile(`SLACK_BOT_TOKEN=(xoxb-[0-9]{12}-[0-9]{13}-[0-9A-Za-z]{24})`),
		"SENDGRID_API_KEY": regexp.MustCompile(`SENDGRID_API_KEY=(SG\.[0-9A-Za-z]{22}\.[0-9A-Za-z]{43})`),
	}

	extracted := make(map[string]string, len(patterns))
	for name, re := range patterns {
		m := re.FindStringSubmatch(body)
		require.Len(t, m, 2, "expected valid %s token in body:\n%s", name, body)
		extracted[name] = m[1]
	}

	// Verify real IEEE CRC32 Base62 checksum on ghp_ and npm_ tokens.
	assert.True(t, verifyCRC32Base62(extracted["GITHUB_TOKEN"][4:34], extracted["GITHUB_TOKEN"][34:40]))
	assert.True(t, verifyCRC32Base62(extracted["NPM_TOKEN"][4:34], extracted["NPM_TOKEN"][34:40]))
	assert.False(t, verifyCRC32Base62(extracted["GITHUB_TOKEN"][4:34], "000000"))

	// Every minted provider key must trigger cross-session canary replay on a fresh pivot session.
	for name, tok := range extracted {
		t.Run("replay_"+name, func(t *testing.T) {
			rcRep, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/health", map[string]string{
				"host":          "app.example.test",
				"cookie":        "session_id=pivot-" + name,
				"authorization": "Bearer " + tok,
				"user-agent":    "curl/8.7.1",
			}, true)
			assert.True(t, rcRep.CanaryTripped, "replaying %s (%s) must trigger CanaryTripped", name, tok)
		})
	}
}
