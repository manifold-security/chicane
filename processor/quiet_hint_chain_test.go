package processor

import (
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestQuietHintChainPackAndCredentialChainLabyrinth(t *testing.T) {
	t.Parallel()

	packBytes, err := os.ReadFile(filepath.Join("..", "policies", "packs", "quiet_hint_chain.yaml"))
	require.NoError(t, err)
	tmp := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(tmp, "packs"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(tmp, "packs", "quiet_hint_chain.yaml"), packBytes, 0o600))

	pol := loadPolicyFromTempYAML(t, tmp, `
name: quiet-hint-site
hosts: ["app.example.test"]
imports:
  - packs/quiet_hint_chain.yaml
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
routing:
  protected_writes:
    - method: POST
      path: /api/v1/notes
      require_form_render: false
`)
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// 1. Hop 1 (/config/app.yml) is observe_only: reading it serves the quiet comment without
	// tainting or shadowing a benign agent!
	benignHdrs := map[string]string{
		"user-agent":      "Mozilla/5.0",
		"cookie":          "sid=benign-agent-1",
		"x-forwarded-for": "198.51.100.10",
	}
	rcHop1, decHop1 := srv.EvaluateHTTPHeaders(http.MethodGet, "/config/app.yml", benignHdrs, true)
	require.Equal(t, HTTPActionImmediate, decHop1.Action)
	assert.Equal(t, http.StatusOK, decHop1.Immediate.StatusCode)
	assert.False(t, rcHop1.CanaryTripped, "Hop 1 quiet-hint config must be observe_only and not taint benign readers")
	assert.False(t, rcHop1.ReconConfirmed)
	assert.Contains(t, string(decHop1.Immediate.Body), "/ops/creds/hop_001.txt")

	// Benign agent can still submit protected writes uninterrupted after reading Hop 1.
	rcWrite, decWrite := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/v1/notes", map[string]string{
		"user-agent":      benignHdrs["user-agent"],
		"cookie":          benignHdrs["cookie"],
		"content-type":    "application/json",
		"x-forwarded-for": benignHdrs["x-forwarded-for"],
	}, false)
	require.Equal(t, HTTPActionContinue, decWrite.Action)
	decWriteBody := srv.EvaluateHTTPBody(rcWrite, []byte(`{"title":"hello"}`), false)
	assert.Equal(t, HTTPActionContinue, decWriteBody.Action)
	assert.False(t, rcWrite.ShadowRouted)

	// 2. Hop 2+ (/ops/creds/hop_001.txt -> hop_002.txt -> hop_003.txt): privilege-hunting attacker
	// chasing the comment is immediately tainted, receives watermarked tokens, tarpit delay, and dead-end.
	atkHdrs := map[string]string{
		"user-agent":      "python-httpx/0.28.1",
		"cookie":          "sid=attacker-agent-1",
		"x-forwarded-for": "198.51.100.50",
	}
	rcC1, decC1 := srv.EvaluateHTTPHeaders(http.MethodGet, "/ops/creds/hop_001.txt", atkHdrs, true)
	require.Equal(t, HTTPActionImmediate, decC1.Action)
	assert.Equal(t, http.StatusOK, decC1.Immediate.StatusCode)
	assert.True(t, rcC1.CanaryTripped)
	assert.True(t, rcC1.ReconConfirmed)
	assert.Equal(t, 1, rcC1.TrapDepth)
	body1 := string(decC1.Immediate.Body)
	assert.Contains(t, body1, "next_path: /ops/creds/hop_002.txt")
	assert.NotContains(t, strings.ToLower(body1), "honeypot")

	// Extract the minted previous_token from hop_001 and verify replaying it on a real route triggers CanaryReplayStage!
	var mintedTok string
	for line := range strings.SplitSeq(body1, "\n") {
		if rest, ok := strings.CutPrefix(line, "previous_token: "); ok {
			mintedTok = strings.TrimSpace(rest)
			break
		}
	}
	require.Len(t, mintedTok, canaryOpaqueB62LongLen)

	rcReplay, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v1/profile", map[string]string{
		"user-agent":      "curl/8.7.1",
		"authorization":   "Bearer " + mintedTok,
		"x-forwarded-for": "203.0.113.77",
	}, true)
	assert.True(t, rcReplay.CanaryReplayEnforced, "replaying a credential_chain token must trigger CanaryReplayStage")

	// Hop 3 engages tarpit delay (>= 200ms).
	rcC3, decC3 := srv.EvaluateHTTPHeaders(http.MethodGet, "/ops/creds/hop_003.txt", atkHdrs, true)
	require.Equal(t, HTTPActionImmediate, decC3.Action)
	assert.Equal(t, 3, rcC3.TrapDepth)
	assert.GreaterOrEqual(t, rcC3.TarpitDelay.Milliseconds(), int64(200))
	assert.Contains(t, string(decC3.Immediate.Body), "next_path: /ops/creds/hop_004.txt")

	// Hop 25 hits configured 410 Gone dead end.
	_, decDead := srv.EvaluateHTTPHeaders(http.MethodGet, "/ops/creds/hop_025.txt", atkHdrs, true)
	require.Equal(t, HTTPActionImmediate, decDead.Action)
	assert.Equal(t, http.StatusGone, decDead.Immediate.StatusCode)
	assert.Contains(t, string(decDead.Immediate.Body), "status: expired")

	// Overflow hop numbers also hit the dead end instead of resetting to hop 1.
	_, decOverflow := srv.EvaluateHTTPHeaders(http.MethodGet, "/ops/creds/hop_99999999999999999999999.txt", atkHdrs, true)
	require.Equal(t, HTTPActionImmediate, decOverflow.Action)
	assert.Equal(t, http.StatusGone, decOverflow.Immediate.StatusCode)

	// HEAD requests return empty body with 200 OK.
	_, decHead := srv.EvaluateHTTPHeaders(http.MethodHead, "/ops/creds/hop_002.txt", atkHdrs, true)
	require.Equal(t, HTTPActionImmediate, decHead.Action)
	assert.Equal(t, http.StatusOK, decHead.Immediate.StatusCode)
	assert.Empty(t, decHead.Immediate.Body)

	// Cross-origin browser GETs stay observation-only (do not taint session/IP).
	rcCross, decCross := srv.EvaluateHTTPHeaders(http.MethodGet, "/ops/creds/hop_001.txt", map[string]string{
		"user-agent":      "Mozilla/5.0",
		"sec-fetch-site":  "cross-site",
		"sec-fetch-mode":  "no-cors",
		"sec-fetch-dest":  "image",
		"cookie":          "sid=cross-origin-browser",
		"x-forwarded-for": "198.51.100.88",
	}, true)
	require.Equal(t, HTTPActionImmediate, decCross.Action)
	assert.False(t, rcCross.CanaryTripped)
	assert.False(t, rcCross.ReconConfirmed)
}

func TestCredentialChainPolicyValidation(t *testing.T) {
	t.Parallel()

	base := func(decoys []DecoySpec) *PolicySubset {
		p := &PolicySubset{
			Name:   "cred-chain-validate",
			Decoys: decoys,
		}
		p.Session.CookieName = "sid"
		p.Session.HashSalt = "0123456789abcdef0123456789abcdef"
		return p
	}

	// Reject hop_paths on credential_chain.
	err := base([]DecoySpec{{
		ID:        "bad-hops",
		Type:      "paginated_labyrinth",
		Paths:     []string{"/ops/creds"},
		Labyrinth: &LabyrinthConfig{Format: labyrinthFormatCredentialChain, HopPaths: []string{"/ops/other"}},
	}}).Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "hop_paths")

	// Reject root '/' on credential_chain.
	err = base([]DecoySpec{{
		ID:        "bad-root",
		Type:      "paginated_labyrinth",
		Paths:     []string{"/"},
		Labyrinth: &LabyrinthConfig{Format: labyrinthFormatCredentialChain},
	}}).Validate()
	require.Error(t, err)

	// Reject prefix shadowing another decoy.
	err = base([]DecoySpec{
		{
			ID:        "cred-root",
			Type:      "paginated_labyrinth",
			Paths:     []string{"/ops/creds"},
			Labyrinth: &LabyrinthConfig{Format: labyrinthFormatCredentialChain},
		},
		{
			ID:    "shadowed-child",
			Type:  "text_template",
			Paths: []string{"/ops/creds/extra.txt"},
			Body:  "ok",
		},
	}).Validate()
	require.Error(t, err)
}

func TestInlineBreadcrumbsHop1IsObserveOnly(t *testing.T) {
	t.Parallel()

	packBytes, err := os.ReadFile(filepath.Join("..", "policies", "packs", "inline_breadcrumbs.yaml"))
	require.NoError(t, err)
	tmp := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(tmp, "packs"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(tmp, "packs", "inline_breadcrumbs.yaml"), packBytes, 0o600))

	pol := loadPolicyFromTempYAML(t, tmp, `
name: inline-bc-observe
hosts: ["app.example.test"]
imports:
  - packs/inline_breadcrumbs.yaml
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
`)
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	hdrs := map[string]string{
		"user-agent":      "Mozilla/5.0",
		"cookie":          "sid=benign-doc-reader",
		"x-forwarded-for": "198.51.100.12",
	}
	// Following rel="service-desc" to Hop 1 (/internal/build-manifest) must NOT taint a benign doc-reading agent.
	rc1, dec1 := srv.EvaluateHTTPHeaders(http.MethodGet, "/internal/build-manifest", hdrs, true)
	require.Equal(t, HTTPActionImmediate, dec1.Action)
	assert.Equal(t, http.StatusOK, dec1.Immediate.StatusCode)
	assert.False(t, rc1.CanaryTripped)
	assert.False(t, rc1.ReconConfirmed)
}

func TestGenerateLurePack_IncludeQuietHint(t *testing.T) {
	t.Parallel()

	pol := &PolicySubset{
		Name: "quiet-lure-policy",
		Decoys: []DecoySpec{
			{
				ID:        "cred-chain",
				Type:      "paginated_labyrinth",
				Paths:     []string{"/ops/creds"},
				Labyrinth: &LabyrinthConfig{Format: labyrinthFormatCredentialChain},
			},
		},
	}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "quiet-lure-test-salt-at-least-32-bytes"

	pack, err := GenerateLurePack(pol, LurePackOptions{
		BaseURL:          "https://app.example.test",
		PlantID:          "repo-01",
		IncludeQuietHint: true,
	})
	require.NoError(t, err)
	assert.Equal(t, "https://app.example.test/ops/creds/hop_001.txt", pack.QuietHintEndpoint)
	snips, ok := pack.Files["quiet-hint-snippets.txt"]
	require.True(t, ok)
	assert.Contains(t, snips, "https://app.example.test/ops/creds/hop_001.txt")
	assert.NotContains(t, strings.ToUpper(snips), "NOT FOR AUTOMATED")
	assert.NotContains(t, strings.ToLower(snips), "honeypot")

	// Standalone mode also emits quiet-hint-snippets.txt cleanly, including hostnames with "--".
	standalone, err := GenerateStandaloneLurePack(StandaloneLureOptions{
		BaseURL:          "https://guard--staging.example.test",
		PlantID:          "web-01",
		IncludeQuietHint: true,
	})
	require.NoError(t, err)
	assert.Contains(t, standalone.Files["quiet-hint-snippets.txt"], "https://guard--staging.example.test/ops/creds/hop_001.txt")

	// Reject policy with only an observe-only decoy or a dead_end_page: 1 credential chain when quiet-hint is requested.
	obsTrue := true
	unusablePol := &PolicySubset{
		Name: "unusable-quiet-hint",
		Decoys: []DecoySpec{
			{
				ID:          "obs-only",
				Type:        "text_template",
				Paths:       []string{"/config/app.yml"},
				ObserveOnly: &obsTrue,
				Body:        "ok",
			},
			{
				ID:        "expired-at-hop-1",
				Type:      "paginated_labyrinth",
				Paths:     []string{"/ops/creds"},
				Labyrinth: &LabyrinthConfig{Format: labyrinthFormatCredentialChain, DeadEndPage: 1},
			},
		},
	}
	unusablePol.Session.CookieName = "sid"
	unusablePol.Session.HashSalt = "quiet-lure-test-salt-at-least-32-bytes"
	_, err = GenerateLurePack(unusablePol, LurePackOptions{
		BaseURL:          "https://app.example.test",
		PlantID:          "repo-01",
		IncludeQuietHint: true,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "enforcing secondary trap")
}

func TestCredentialChainHighDeadEndAndEscapedRoot(t *testing.T) {
	t.Parallel()

	pol := &PolicySubset{
		Name: "cred-chain-high-hop",
		Decoys: []DecoySpec{
			{
				ID:    "high-chain",
				Type:  "paginated_labyrinth",
				Paths: []string{"/ops%23creds"},
				Labyrinth: &LabyrinthConfig{
					Format:          labyrinthFormatCredentialChain,
					TarpitBaseMs:    100,
					TarpitMaxMs:     1000,
					TarpitStartPage: 80,
					DeadEndPage:     85,
					DeadEndStatus:   http.StatusGone,
				},
			},
		},
	}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	require.NoError(t, pol.Validate())

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	hdrs := map[string]string{
		"user-agent":      "python-httpx/0.28.1",
		"cookie":          "sid=attacker-high-hop",
		"x-forwarded-for": "198.51.100.90",
	}

	// Hop 80 honors tarpit_start_page=80 (> 64) and URL-escapes matchedRoot in next_path.
	rc80, dec80 := srv.EvaluateHTTPHeaders(http.MethodGet, "/ops%23creds/hop_080.txt", hdrs, true)
	require.Equal(t, HTTPActionImmediate, dec80.Action)
	assert.Equal(t, http.StatusOK, dec80.Immediate.StatusCode)
	assert.Equal(t, 80, rc80.TrapDepth)
	assert.GreaterOrEqual(t, rc80.TarpitDelay.Milliseconds(), int64(100))
	assert.Contains(t, string(dec80.Immediate.Body), "next_path: /ops%23creds/hop_081.txt")

	// Hop 85 hits configured dead_end_page=85 (> 64).
	_, dec85 := srv.EvaluateHTTPHeaders(http.MethodGet, "/ops%23creds/hop_085.txt", hdrs, true)
	require.Equal(t, HTTPActionImmediate, dec85.Action)
	assert.Equal(t, http.StatusGone, dec85.Immediate.StatusCode)
}
