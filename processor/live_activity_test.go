package processor

import (
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLiveActivitySnapshotTracksOriginDecoysReplaysLabyrinthAndShadow(t *testing.T) {
	pol := &PolicySubset{
		Name:  "live-activity-test",
		Hosts: []string{"app.example.test"},
		Decoys: []DecoySpec{
			{
				ID:          "dotenv-canary",
				Type:        "text_template",
				Paths:       []string{"/.env"},
				ContentType: "text/plain; charset=utf-8",
				Body:        "API_KEY=tok_{{canary_token}}\n",
			},
			{
				ID:    "export-labyrinth",
				Type:  "paginated_labyrinth",
				Paths: []string{"/api/v2/internal/export"},
				Labyrinth: &LabyrinthConfig{
					HopPaths:         []string{"/api/v2/internal/export", "/api/v2/internal/audit-feed"},
					PageSize:         5,
					RotateEvery:      2,
					OmitCursorHeader: true,
				},
			},
			{
				ID:                 "shadow-submissions",
				Type:               "stateful_shadow_crud",
				Paths:              []string{"/api/submissions"},
				ConfirmationPrefix: "SUB-",
				PersistFields:      []string{"email", "message"},
				SuccessStatus:      http.StatusCreated,
				SuccessMessage:     "Queued.",
			},
		},
	}
	pol.Session.CookieName = "session_id"
	pol.Session.HashSalt = "live-activity-test-salt-0123456789abcdef"
	pol.Routing.FormRenderRoutes = []string{"/contact"}
	pol.Routing.ProtectedWrites = []ProtectedWriteSpec{
		{Method: http.MethodPost, Path: "/api/submissions", Action: "submit_form"},
	}
	require.NoError(t, pol.Validate())

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	defer func() { _ = srv.Close() }()

	// 1. Benign visitor passes through to real origin (unmatched PII segment must collapse to /*).
	_, decPass := srv.EvaluateHTTPHeaders(http.MethodGet, "/contact", map[string]string{
		"host":       "app.example.test",
		"cookie":     "session_id=human-visitor",
		"user-agent": "Mozilla/5.0",
	}, true)
	require.Equal(t, HTTPActionContinue, decPass.Action)

	_, decUnmatched := srv.EvaluateHTTPHeaders(http.MethodGet, "/users/alice@secret.example/profile", map[string]string{
		"host":       "app.example.test",
		"cookie":     "session_id=human-visitor",
		"user-agent": "Mozilla/5.0",
	}, true)
	require.Equal(t, HTTPActionContinue, decUnmatched.Action)

	// 2. Attacker A probes /.env and receives a watermarked canary token.
	_, decCanary := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"host":       "app.example.test",
		"cookie":     "session_id=attacker-alpha",
		"user-agent": "python-httpx/0.28",
	}, true)
	require.Equal(t, HTTPActionImmediate, decCanary.Action)
	tokMatch := regexp.MustCompile(`tok_([A-Za-z0-9_-]+)`).FindStringSubmatch(string(decCanary.Immediate.Body))
	require.Len(t, tokMatch, 2)
	canaryTok := tokMatch[1]

	// 3. Attacker B replays the stolen token from a different session -> cross-session replay edge.
	_, _ = srv.EvaluateHTTPHeaders(http.MethodGet, "/contact", map[string]string{
		"host":          "app.example.test",
		"cookie":        "session_id=attacker-beta",
		"authorization": "Bearer " + canaryTok,
		"user-agent":    "curl/8.7.1",
	}, true)

	// 4. Attacker A crawls page 2 of the pagination labyrinth.
	_, decLab := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/export?page=2", map[string]string{
		"host":       "app.example.test",
		"cookie":     "session_id=attacker-alpha",
		"user-agent": "python-httpx/0.28",
	}, true)
	require.Equal(t, HTTPActionImmediate, decLab.Action)

	// 5. Attacker A sends a write to /api/submissions -> contained in Shadow CRUD.
	rcWrite, decWriteHdr := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/submissions", map[string]string{
		"host":         "app.example.test",
		"cookie":       "session_id=attacker-alpha",
		"content-type": "application/json",
		"user-agent":   "python-httpx/0.28",
	}, false)
	require.True(t, decWriteHdr.BufferBody)
	decWriteBody := srv.EvaluateHTTPBody(rcWrite, []byte(`{"email":"bot@attacker.test","message":"hi"}`), false)
	require.Equal(t, HTTPActionImmediate, decWriteBody.Action)
	assert.Equal(t, http.StatusCreated, decWriteBody.Immediate.StatusCode)

	snap := srv.LiveActivitySnapshot()
	assert.Equal(t, "shadow", snap.Mode)
	assert.Equal(t, []string{"live-activity-test"}, snap.Policies)
	assert.GreaterOrEqual(t, snap.Summary.OriginPass, int64(2))
	assert.GreaterOrEqual(t, snap.Summary.DecoyHits, int64(1))
	assert.GreaterOrEqual(t, snap.Summary.CanaryReplays, int64(1))
	assert.GreaterOrEqual(t, snap.Summary.ShadowWrites, int64(1))
	assert.GreaterOrEqual(t, snap.Summary.LabyrinthHops, int64(1))
	assert.GreaterOrEqual(t, snap.Summary.OriginMutationsPrevented, int64(1))
	assert.GreaterOrEqual(t, snap.Summary.MaxDepth, 2)
	assert.Positive(t, snap.Summary.EstimatedTokensBurned)
	assert.Zero(t, snap.Summary.DefenderLLMUSD)
	require.Len(t, snap.ReplayEdges, 1)
	assert.NotEqual(t, snap.ReplayEdges[0].FromSession, snap.ReplayEdges[0].ToSession)
	assert.Equal(t, "dotenv-canary", snap.ReplayEdges[0].DecoyID)

	// Each visitor's steps are listed once, in the order they first happened.
	stepsByRequests := map[int64][]VisitorStep{}
	for _, sess := range snap.Sessions {
		stepsByRequests[sess.Requests] = append(stepsByRequests[sess.Requests], sess.Steps...)
	}
	assert.Equal(t, []VisitorStep{StepSecrets, StepEndless, StepWrite}, stepsByRequests[3], "attacker A")
	assert.Empty(t, findUnflagged(t, snap).Steps, "human visitor")

	// Verify zero-PII path canonicalization: arbitrary user email path must never appear in events.
	for _, ev := range snap.Events {
		assert.NotContains(t, ev.Path, "alice@secret.example", "raw unmatched path leaked into live event")
		assert.LessOrEqual(t, len(ev.Session), liveSessionHashLen)
	}
}

func findUnflagged(t *testing.T, snap LiveActivitySnapshot) LiveSessionSummary {
	t.Helper()
	i := slices.IndexFunc(snap.Sessions, func(s LiveSessionSummary) bool { return !s.Tainted })
	require.GreaterOrEqual(t, i, 0)
	return snap.Sessions[i]
}

func TestAddStep(t *testing.T) {
	tests := []struct {
		name   string
		events []LiveActivityEvent
		want   []VisitorStep
	}{
		{
			name: "only flagged visitors get a write step",
			events: []LiveActivityEvent{
				{Category: "origin_pass", Method: http.MethodPost, Path: "/contact"},
			},
		},
		{
			name: "write that reached the app after a decoy",
			events: []LiveActivityEvent{
				{Category: "decoy", Method: http.MethodGet, Path: "/.git/config"},
				{Category: "origin_pass", Method: http.MethodGet, Path: "/"},
				{Category: "origin_pass", Method: http.MethodPost, Path: "/contact"},
			},
			want: []VisitorStep{StepSecrets, StepOriginWrite},
		},
		{
			name: "repeats are listed once",
			events: []LiveActivityEvent{
				{Category: "decoy", Path: "/openapi.json"},
				{Category: "decoy", Path: "/.env"},
				{Category: "decoy", Path: "/swagger.json"},
			},
			want: []VisitorStep{StepDecoy, StepSecrets},
		},
		{
			name: "a padded body is a write, not a reused password",
			events: []LiveActivityEvent{
				{Category: "replay", Action: "watermark_alias_padding_flood", Method: http.MethodPost, Path: "/contact"},
			},
			want: []VisitorStep{StepWrite},
		},
		{
			name: "a copied body that reached the app is one write",
			events: []LiveActivityEvent{
				{Category: "decoy", Method: http.MethodGet, Path: "/.env"},
				{Category: "replay", Action: "watermark_collision", Mode: "observe", Method: http.MethodPost, Path: "/contact"},
				{Category: "origin_pass", Mode: "observe", Method: http.MethodPost, Path: "/contact"},
			},
			want: []VisitorStep{StepSecrets, StepOriginWrite},
		},
		{
			name: "observed labyrinth served no page",
			events: []LiveActivityEvent{
				{Category: "labyrinth", Action: "labyrinth_observed", Path: "/api/v2/internal/export"},
			},
			want: []VisitorStep{StepDecoy},
		},
		{
			name: "reused password, then a fake page",
			events: []LiveActivityEvent{
				{Category: "replay", Action: "canary_token_replay", Method: http.MethodGet, Path: "/contact"},
				{Category: "shadow", Action: "shadow_get_readback", Method: http.MethodGet, Path: "/contact"},
			},
			want: []VisitorStep{StepReplay, StepFakePage},
		},
		{
			name: "fake site, then blocked",
			events: []LiveActivityEvent{
				{Category: "vhost", Path: "/login"},
				{Category: "signal", Path: "/login"},
				{Category: "block", Path: "/login"},
			},
			want: []VisitorStep{StepFakeSite, StepBlocked},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var sess LiveSessionSummary
			for _, ev := range tt.events {
				sess.AddStep(ev)
				sess.Tainted = sess.Tainted || ev.Category != "origin_pass"
			}
			assert.Equal(t, tt.want, sess.Steps)
		})
	}
}

func TestDecoyVHostWildcardSuffixRoutingAndValidation(t *testing.T) {
	realPol := &PolicySubset{
		Name:  "prod-app",
		Hosts: []string{"app.example.test"},
		Decoys: []DecoySpec{
			{ID: "env", Type: "text_template", Paths: []string{"/.env"}, ContentType: "text/plain", Body: "K={{canary_token}}"},
		},
	}
	realPol.Session.CookieName = "sid"
	realPol.Session.HashSalt = "prod-app-salt-0123456789abcdefghij"

	honeypotPol := &PolicySubset{
		Name:  "honeypot-maze",
		Hosts: []string{"trap.example.test"},
		DecoyVHost: DecoyVHostConfig{
			Enabled:        true,
			SiteName:       "Internal Staging Mesh",
			WildcardSuffix: "trap.example.test",
		},
		Decoys: []DecoySpec{
			{ID: "hp-env", Type: "text_template", Paths: []string{"/.env"}, ContentType: "text/plain", Body: "HP={{canary_token}}"},
		},
	}
	honeypotPol.Session.CookieName = "hp_sid"
	honeypotPol.Session.HashSalt = "honeypot-maze-salt-0123456789abcdef"

	require.NoError(t, realPol.Validate())
	require.NoError(t, honeypotPol.Validate())

	router, err := NewRouter([]*PolicySubset{realPol, honeypotPol}, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	require.NoError(t, err)
	defer func() { _ = router.Close() }()

	assert.False(t, router.AllDecoyVHosts())

	// Exact production host wins over everything.
	assert.Equal(t, "prod-app", router.SelectServer("app.example.test").pol.Name)
	// Exact honeypot apex matches honeypot.
	assert.Equal(t, "honeypot-maze", router.SelectServer("trap.example.test").pol.Name)
	// Arbitrary subdomain under wildcard_suffix matches honeypot.
	assert.Equal(t, "honeypot-maze", router.SelectServer("vault-01.trap.example.test").pol.Name)
	assert.Equal(t, "honeypot-maze", router.SelectServer("deep.ci.trap.example.test").pol.Name)

	// Landing HTML on wildcard vhost includes cross-linked sibling subdomain hints.
	_, _, dec := router.EvaluateHTTPHeaders("api-01.trap.example.test", http.MethodGet, "/", map[string]string{
		"host":       "api-01.trap.example.test",
		"user-agent": "Mozilla/5.0",
	}, true)
	require.Equal(t, HTTPActionImmediate, dec.Action)
	require.Equal(t, http.StatusOK, dec.Immediate.StatusCode)
	body := string(dec.Immediate.Body)
	assert.Contains(t, body, "vault.trap.example.test")
	assert.NotContains(t, body, "api-01.trap.example.test/")

	// Standalone single-policy wildcard decoy vhost rejects unrelated hosts with 421.
	soloRouter, err := NewRouter([]*PolicySubset{honeypotPol}, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	require.NoError(t, err)
	defer func() { _ = soloRouter.Close() }()
	assert.True(t, soloRouter.AllDecoyVHosts())

	_, _, decSub := soloRouter.EvaluateHTTPHeaders("db.trap.example.test", http.MethodGet, "/", map[string]string{"host": "db.trap.example.test"}, true)
	require.Equal(t, HTTPActionImmediate, decSub.Action)
	assert.Equal(t, http.StatusOK, decSub.Immediate.StatusCode)

	_, _, decWrong := soloRouter.EvaluateHTTPHeaders("other.evil.test", http.MethodGet, "/", map[string]string{"host": "other.evil.test"}, true)
	require.Equal(t, HTTPActionImmediate, decWrong.Action)
	assert.Equal(t, http.StatusMisdirectedRequest, decWrong.Immediate.StatusCode)

	// Validation rejects wildcard_suffix without decoy_vhost.enabled or bare TLDs.
	badNoEnable := *realPol
	badNoEnable.DecoyVHost.WildcardSuffix = "trap.example.test"
	require.Error(t, badNoEnable.Validate())

	badTLD := *honeypotPol
	badTLD.DecoyVHost.WildcardSuffix = "localhost"
	require.Error(t, badTLD.Validate())

	// ApplyEnvSecretsWithOptions generates ephemeral salt when opted in, while still requiring
	// explicit EXTPROC_CDN_ATTESTATION_SECRET when an edge attestation header is configured.
	ephemeralPol := &PolicySubset{
		Name:  "ephemeral-test",
		Hosts: []string{"127.0.0.1"},
		Decoys: []DecoySpec{
			{ID: "env", Type: "text_template", Paths: []string{"/.env"}, ContentType: "text/plain", Body: "K={{canary_token}}"},
		},
	}
	ephemeralPol.Session.CookieName = "sid"
	require.Error(t, ApplyEnvSecrets(ephemeralPol, ModeShadow, slog.New(slog.DiscardHandler)))
	require.NoError(t, ApplyEnvSecretsWithOptions(ephemeralPol, ModeShadow, slog.New(slog.DiscardHandler), SecretOptions{AllowEphemeralSecrets: true}))
	assert.GreaterOrEqual(t, len(ephemeralPol.Session.HashSalt), minActiveSaltLen)

	// IPv4 literal and numeric-TLD shorthands (e.g. 127.1) must be rejected as wildcard_suffix.
	badIP := *honeypotPol
	badIP.DecoyVHost.WildcardSuffix = "192.168.1.10"
	require.Error(t, badIP.Validate())

	badNumericTLD := *honeypotPol
	badNumericTLD.DecoyVHost.WildcardSuffix = "127.1"
	require.Error(t, badNumericTLD.Validate())
}
