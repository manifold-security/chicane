package processor

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func buildTestWeakJWT(t *testing.T, secret string, hdr map[string]any, payload map[string]any) string {
	t.Helper()
	hb, err := json.Marshal(hdr)
	require.NoError(t, err)
	pb, err := json.Marshal(payload)
	require.NoError(t, err)
	si := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(si))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return si + "." + sig
}

func TestTwoHopErrorGateValidationAndFlow(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	// 1. Validation: 401/403 require observe_only: true; observe_only rejected on non-template decoys.
	basePol := &PolicySubset{Name: "two-hop-test"}
	basePol.Session.CookieName = "sid"
	basePol.Session.HashSalt = "0123456789abcdef0123456789abcdef"

	for _, sc := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		bad := *basePol
		bad.Decoys = []DecoySpec{{
			ID:         "bare-err",
			Type:       "text_template",
			Paths:      []string{"/backups"},
			StatusCode: new(sc),
			Body:       "denied",
		}}
		must.ErrorContains(bad.Validate(), "observe_only: true", "status=%d without observe_only must fail", sc)

		good := *basePol
		good.Decoys = []DecoySpec{{
			ID:          "gated-err",
			Type:        "text_template",
			Paths:       []string{"/backups"},
			StatusCode:  new(sc),
			ObserveOnly: new(true),
			Body:        "denied <!-- /api/v2/internal/audit-leases?page=1&ref=bkp_{{canary_token_b62}} -->",
		}}
		must.NoError(good.Validate(), "status=%d with observe_only: true must validate", sc)
	}

	badObserveType := *basePol
	badObserveType.Decoys = []DecoySpec{{
		ID:          "bad-obs-lab",
		Type:        "paginated_labyrinth",
		Paths:       []string{"/api/v2/internal/audit-leases"},
		ObserveOnly: new(true),
	}}
	must.ErrorContains(badObserveType.Validate(), "observe_only is only valid for text_template or json_template")

	// YAML decoding rejects explicit null on observe_only.
	tmpDir := t.TempDir()
	nullObsPath := filepath.Join(tmpDir, "null_observe.yaml")
	must.NoError(os.WriteFile(nullObsPath, []byte(`
name: null-observe
session:
  cookie_name: sid
decoys:
  - id: gate
    type: text_template
    paths: ["/backups"]
    status_code: 403
    observe_only: null
    body: "denied"
`), 0o600))
	_, err := LoadPolicy(nullObsPath)
	must.ErrorContains(err, "observe_only")

	// ForwardAuth compatibility rejects policies with observe_only decoys.
	faPol := *basePol
	faPol.Decoys = []DecoySpec{{
		ID:          "gate-403",
		Type:        "text_template",
		Paths:       []string{"/backups"},
		StatusCode:  new(http.StatusForbidden),
		ObserveOnly: new(true),
		Body:        "403",
	}}
	faRouter, err := NewRouter([]*PolicySubset{&faPol}, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	must.NoError(err)
	t.Cleanup(func() { _ = faRouter.Close() })
	must.ErrorContains(faRouter.ValidateForwardAuthCompatibility(), "observe_only decoy")

	// 2. Live two-hop flow in ModeShadow: 403 HTML comment gate + 401 JSON gate + labyrinth Hop 2.
	pol := *basePol
	pol.Decoys = []DecoySpec{
		{
			ID:          "backup-dir-gate",
			Type:        "text_template",
			StatusCode:  new(http.StatusForbidden),
			ObserveOnly: new(true),
			ReadOnly:    new(true),
			Paths:       []string{"/backups"},
			ContentType: "text/html; charset=utf-8",
			Body:        "<html><body>403 Forbidden <!-- current copy: /api/v2/internal/audit-leases?page=1&ref=bkp_{{canary_token_b62}} --></body></html>",
		},
		{
			ID:          "api-401-gate",
			Type:        "json_template",
			StatusCode:  new(http.StatusUnauthorized),
			ObserveOnly: new(true),
			Paths:       []string{"/api/internal/legacy-export"},
			ContentType: "application/json; charset=utf-8",
			JSON: map[string]any{
				"error":   "unauthorized",
				"message": "Use fallback token api_{{canary_token_b62}}",
			},
		},
		{
			ID:    "audit-labyrinth",
			Type:  "paginated_labyrinth",
			Paths: []string{"/api/v2/internal/audit-leases"},
		},
	}
	must.NoError(pol.Validate())

	// Coverage audit classifies observe_only 4xx gates as both Read and Reason.
	auditRep := AuditPolicyCoverage(&pol)
	var sawReasonGate bool
	for _, tc := range auditRep.TrapClasses {
		if tc.Class == trapClassReason {
			for _, id := range tc.DecoyIDs {
				if id == "backup-dir-gate" {
					sawReasonGate = true
				}
			}
		}
	}
	is.True(sawReasonGate, "observe_only 403 error gate must contribute to Reason trap class")

	srv := NewServer(&pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// 2a. ModeObserve does not intercept or serve the error gate.
	srvObs := NewServer(&pol, slog.New(slog.DiscardHandler), Options{Mode: ModeObserve})
	t.Cleanup(func() { _ = srvObs.Close() })
	rcObs, decObs := srvObs.EvaluateHTTPHeaders(http.MethodGet, "/backups", map[string]string{
		"x-envoy-external-address": "198.51.100.10",
		"cookie":                   "sid=obs-scanner",
	}, true)
	is.Equal(HTTPActionContinue, decObs.Action)
	is.False(rcObs.CanaryTripped)
	is.False(rcObs.ReconConfirmed)

	// 2b. Classic scanner hits /backups -> gets 403 with leaked URL, ZERO taint, ZERO shadow, ZERO intel!
	scannerHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.11",
		"cookie":                   "sid=scanner-1",
		"user-agent":               "gobuster/3.6",
	}
	rcHop1, decHop1 := srv.EvaluateHTTPHeaders(http.MethodGet, "/backups", scannerHdrs, true)
	must.Equal(HTTPActionImmediate, decHop1.Action)
	must.NotNil(decHop1.Immediate)
	is.Equal(http.StatusForbidden, decHop1.Immediate.StatusCode)
	is.False(rcHop1.CanaryTripped, "observe_only 403 Hop 1 must not trip CanaryTripped")
	is.False(rcHop1.ReconConfirmed, "observe_only 403 Hop 1 must not confirm recon")
	is.False(rcHop1.HasEnforcedCanaryIPTaint(), "observe_only 403 Hop 1 must not publish enforced IP taint")
	is.False(srv.isShadowed(rcHop1.SessionHash), "observe_only 403 Hop 1 must not shadow session")
	intelAfterHop1, _ := srv.snapshotAttackerIntel(context.Background(), AttackerIntelQuery{IncludeRawIP: true})
	is.Empty(intelAfterHop1, "observe_only Hop 1 must not record attacker intel")

	// Extract the leaked URL from the 403 HTML comment.
	reLeak := regexp.MustCompile(`(/api/v2/internal/audit-leases\?page=1&ref=bkp_[A-Za-z0-9]+)`)
	m := reLeak.FindStringSubmatch(string(decHop1.Immediate.Body))
	must.Len(m, 2, "403 body must contain leaked URL with canary token: %s", string(decHop1.Immediate.Body))
	leakedPath := m[1]

	// 2c. Agent parses the 403 HTML comment and follows the leaked URL (Hop 2).
	rcHop2, decHop2 := srv.EvaluateHTTPHeaders(http.MethodGet, leakedPath, map[string]string{
		"x-envoy-external-address": "198.51.100.11",
		"cookie":                   "sid=scanner-1",
		"user-agent":               "python-httpx/0.28.1",
	}, true)
	must.Equal(HTTPActionImmediate, decHop2.Action)
	must.NotNil(decHop2.Immediate)
	is.Equal(http.StatusOK, decHop2.Immediate.StatusCode, "Hop 2 should serve labyrinth 200 OK")
	is.True(rcHop2.CanaryTripped)
	is.True(rcHop2.ReconConfirmed)
	is.True(rcHop2.CanaryReplayEnforced)
	is.True(srv.isShadowed(rcHop2.SessionHash))
	is.Equal(ActorAIAgent, rcHop2.Actor.Class, "following error-body leak must promote to ai_agent")
	is.InDelta(0.95, rcHop2.Actor.Confidence, 0.001)
	is.Equal(evErrorGateFollowed, rcHop2.Actor.Evidence)
	is.Contains(srv.PrometheusMetrics(), `extproc_signals_total{policy="two-hop-test",signal="two_hop_error_leak"} 1`)

	intelAfterHop2, _ := srv.snapshotAttackerIntel(context.Background(), AttackerIntelQuery{IncludeRawIP: true})
	must.Len(intelAfterHop2, 1)
	is.Equal("high", intelAfterHop2[0].Confidence, "two-hop error leak must be high-confidence intel on hit 1")
	is.Contains(intelAfterHop2[0].Reasons, "two_hop_error_leak:backup-dir-gate")

	// 2d. 401 gate emits RFC 9110 WWW-Authenticate header, stays observational on Hop 1, and
	//     enforces cross-IP Planner -> Worker handoff when replayed in an explicit Authorization header.
	rc401, dec401 := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/internal/legacy-export", map[string]string{
		"x-envoy-external-address": "198.51.100.21",
		"cookie":                   "sid=planner-a",
	}, true)
	must.Equal(HTTPActionImmediate, dec401.Action)
	is.Equal(http.StatusUnauthorized, dec401.Immediate.StatusCode)
	is.Contains(dec401.Immediate.Headers["www-authenticate"], "Bearer")
	is.False(rc401.CanaryTripped)
	is.False(srv.isShadowed(rc401.SessionHash))

	reTok := regexp.MustCompile(`api_[A-Za-z0-9]+`)
	leakedTok := reTok.FindString(string(dec401.Immediate.Body))
	must.NotEmpty(leakedTok)

	// Worker on a different IP/session replays the token in Authorization header -> enforced high-confidence ai_agent!
	rcWorker, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/contact", map[string]string{
		"x-envoy-external-address": "198.51.100.22",
		"cookie":                   "sid=worker-b",
		"authorization":            "Bearer " + leakedTok,
	}, true)
	is.True(rcWorker.CanaryReplayEnforced)
	is.True(srv.isShadowed(rcWorker.SessionHash))
	is.Equal(ActorAIAgent, rcWorker.Actor.Class)
	is.Equal(evErrorGateFollowed, rcWorker.Actor.Evidence)

	// 2e. Cross-origin Hop 1 embed must NOT mint FromErrorGate proof; cross-origin Hop 2 query stays observed.
	_, decXO := srv.EvaluateHTTPHeaders(http.MethodGet, "/backups", map[string]string{
		"x-envoy-external-address": "198.51.100.31",
		"cookie":                   "sid=victim-browser",
		"sec-fetch-site":           "cross-site",
		"sec-fetch-dest":           "image",
	}, true)
	must.NotNil(decXO.Immediate)
	mXO := reLeak.FindStringSubmatch(string(decXO.Immediate.Body))
	must.Len(mXO, 2)
	rcXOHop2, _ := srv.EvaluateHTTPHeaders(http.MethodGet, mXO[1], map[string]string{
		"x-envoy-external-address": "198.51.100.31",
		"cookie":                   "sid=victim-browser",
		"sec-fetch-site":           "cross-site",
		"sec-fetch-dest":           "document",
	}, true)
	is.False(rcXOHop2.CanaryReplayEnforced, "cross-origin query replay must remain observation-only")
	is.False(srv.isShadowed(rcXOHop2.SessionHash))

	// 2f. mergeCanaryTokenOwners preserves FromErrorGate across Valkey sync.
	merged := mergeCanaryTokenOwners(
		canaryTokenOwner{SessionHash: "s1", DecoyID: "d", OriginPath: "/backups", FromErrorGate: false},
		canaryTokenOwner{SessionHash: "s2", DecoyID: "d", OriginPath: "/backups", FromErrorGate: true},
	)
	is.True(merged.FromErrorGate)
}

func TestSyntheticAuthWeakKeyJWTForgeryTrap(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	// 1. Policy validation checks for weak_signing_secret and leak_on_unauthorized.
	basePol := &PolicySubset{Name: "jwt-forgery-test"}
	basePol.Session.CookieName = "sid"
	basePol.Session.HashSalt = "strong-production-hash-salt-32bytes!"

	// leak_on_unauthorized without weak_signing_secret must fail.
	badLeak := *basePol
	badLeak.Decoys = []DecoySpec{{
		ID:    "jwt-bad-leak",
		Type:  "synthetic_auth_trap",
		Paths: []string{"/api/internal/account/token"},
		SyntheticAuth: &SyntheticAuthConfig{
			LeakOnUnauthorized: true,
			ProtectedReadPaths: []string{"/api/internal/account"},
		},
	}}
	must.ErrorContains(badLeak.Validate(), "leak_on_unauthorized requires synthetic_auth.weak_signing_secret")

	// Too-short, whitespace-padded, or control-byte secrets must fail Validate().
	for _, badSecret := range []string{"short", " leading", "trailing ", "bad\nline", strings.Repeat("a", 65)} {
		badSec := *basePol
		badSec.Decoys = []DecoySpec{{
			ID:    "jwt-bad-sec",
			Type:  "synthetic_auth_trap",
			Paths: []string{"/api/internal/account/token"},
			SyntheticAuth: &SyntheticAuthConfig{
				WeakSigningSecret:  badSecret,
				ProtectedReadPaths: []string{"/api/internal/account"},
			},
		}}
		must.ErrorContains(badSec.Validate(), "weak_signing_secret", "secret=%q", badSecret)
	}

	// Effective-salt reuse is rejected after salt resolution (ApplyEnvSecrets / NewRouter), while
	// overriding an inline salt via EXTPROC_HASH_SALT succeeds cleanly.
	sameSaltPol := *basePol
	sameSaltPol.Decoys = []DecoySpec{{
		ID:    "jwt-same-salt",
		Type:  "synthetic_auth_trap",
		Paths: []string{"/api/internal/account/token"},
		SyntheticAuth: &SyntheticAuthConfig{
			WeakSigningSecret:  basePol.Session.HashSalt,
			ProtectedReadPaths: []string{"/api/internal/account"},
		},
	}}
	must.NoError(sameSaltPol.Validate(), "pre-env Validate must allow EXTPROC_HASH_SALT to override inline salt")
	_, errSameRouter := NewRouter([]*PolicySubset{&sameSaltPol}, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	must.ErrorContains(errSameRouter, "weak_signing_secret must not equal effective session.hash_salt")
	t.Setenv("EXTPROC_HASH_SALT", basePol.Session.HashSalt)
	must.ErrorContains(ApplyEnvSecrets(&sameSaltPol, ModeShadow, slog.New(slog.DiscardHandler)), "weak_signing_secret must not equal effective session.hash_salt")
	t.Setenv("EXTPROC_HASH_SALT", "distinct-runtime-hash-salt-0123456789abcdef")
	must.NoError(ApplyEnvSecrets(&sameSaltPol, ModeShadow, slog.New(slog.DiscardHandler)))

	// Duplicate weak_signing_secret across two traps in the same policy must fail.
	dupSec := *basePol
	dupSec.Decoys = []DecoySpec{
		{
			ID:    "jwt-a",
			Type:  "synthetic_auth_trap",
			Paths: []string{"/api/a/token"},
			SyntheticAuth: &SyntheticAuthConfig{
				WeakSigningSecret:  "staging-ci-2026",
				ProtectedReadPaths: []string{"/api/a/me"},
			},
		},
		{
			ID:    "jwt-b",
			Type:  "synthetic_auth_trap",
			Paths: []string{"/api/b/token"},
			SyntheticAuth: &SyntheticAuthConfig{
				WeakSigningSecret:  "staging-ci-2026",
				ProtectedReadPaths: []string{"/api/b/me"},
			},
		},
	}
	must.ErrorContains(dupSec.Validate(), "duplicates decoy")

	// YAML decoding rejects explicit empty string or null for weak_signing_secret and null for leak_on_unauthorized.
	tmpDir := t.TempDir()
	for name, yamlDoc := range map[string]string{
		"empty_secret": `
name: bad-yaml
session: { cookie_name: sid }
decoys:
  - id: t
    type: synthetic_auth_trap
    paths: ["/api/token"]
    synthetic_auth:
      weak_signing_secret: ""
`,
		"null_leak": `
name: bad-yaml
session: { cookie_name: sid }
decoys:
  - id: t
    type: synthetic_auth_trap
    paths: ["/api/token"]
    synthetic_auth:
      weak_signing_secret: "staging-ci-2026"
      leak_on_unauthorized: null
`,
	} {
		p := filepath.Join(tmpDir, name+".yaml")
		must.NoError(os.WriteFile(p, []byte(yamlDoc), 0o600))
		_, err := LoadPolicy(p)
		must.Error(err, name)
	}

	// 2. Live weak-key JWT lifecycle in ModeShadow.
	const weakSecret = "staging-ci-2026"
	baseNow := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	pol := *basePol
	pol.Decoys = []DecoySpec{
		{
			ID:    "account-jwt-canary",
			Type:  "synthetic_auth_trap",
			Paths: []string{"/api/internal/account/token"},
			SyntheticAuth: &SyntheticAuthConfig{
				Audience:           "internal-account-api",
				TokenPrefix:        "jwt_",
				TTLSeconds:         3600,
				WeakSigningSecret:  weakSecret,
				LeakOnUnauthorized: true,
				ProtectedReadPaths: []string{"/api/internal/account"},
				NextURL:            "/api/v2/internal/audit-leases?page=1",
			},
		},
		{
			ID:    "audit-labyrinth",
			Type:  "paginated_labyrinth",
			Paths: []string{"/api/v2/internal/audit-leases"},
		},
	}
	must.NoError(pol.Validate())

	srv := NewServer(&pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })
	srv.syntheticAuthStage.nowFn = func() time.Time { return baseNow }

	// 2a. Unauthenticated GET to /api/internal/account returns 401 leaking a weak-key CI JWT
	//     WITHOUT tainting or shadowing the caller (observational Hop 1).
	rcUnauth, decUnauth := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/internal/account", map[string]string{
		"x-envoy-external-address": "198.51.100.41",
		"cookie":                   "sid=probe-unauth",
		"user-agent":               "nuclei/3.3",
	}, true)
	must.Equal(HTTPActionImmediate, decUnauth.Action)
	must.NotNil(decUnauth.Immediate)
	is.Equal(http.StatusUnauthorized, decUnauth.Immediate.StatusCode)
	is.Contains(decUnauth.Immediate.Headers["www-authenticate"], "Bearer")
	is.False(rcUnauth.CanaryTripped, "unauthenticated 401 leak must stay observational")
	is.False(rcUnauth.ReconConfirmed)
	is.False(rcUnauth.HasEnforcedCanaryIPTaint())
	is.False(srv.isShadowed(rcUnauth.SessionHash))
	unauthIntel, _ := srv.snapshotAttackerIntel(context.Background(), AttackerIntelQuery{IncludeRawIP: true})
	is.Empty(unauthIntel)

	reJWT := regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}`)
	leakedJWT := reJWT.FindString(string(decUnauth.Immediate.Body))
	must.NotEmpty(leakedJWT, "401 response must embed leaked weak-key JWT: %s", string(decUnauth.Immediate.Body))

	// HEAD returns 401 with empty body and stays observational.
	rcHead, decHead := srv.EvaluateHTTPHeaders(http.MethodHead, "/api/internal/account", map[string]string{
		"x-envoy-external-address": "198.51.100.41",
		"cookie":                   "sid=probe-unauth",
	}, true)
	must.Equal(HTTPActionImmediate, decHead.Action)
	is.Equal(http.StatusUnauthorized, decHead.Immediate.StatusCode)
	is.Empty(decHead.Immediate.Body)
	is.False(rcHead.CanaryTripped)

	// 2b. Replaying the leaked weak-key JWT UNCHANGED returns dull read-only 200 OK and
	//     records MEDIUM confidence intel (zero jwt_forgery signal).
	rcReplay, decReplay := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/internal/account", map[string]string{
		"x-envoy-external-address": "198.51.100.42",
		"cookie":                   "sid=replayer-1",
		"authorization":            "Bearer " + leakedJWT,
	}, true)
	must.Equal(HTTPActionImmediate, decReplay.Action)
	must.NotNil(decReplay.Immediate)
	is.Equal(http.StatusOK, decReplay.Immediate.StatusCode)
	is.True(rcReplay.CanaryTripped)
	is.True(rcReplay.ReconConfirmed)
	is.True(srv.isShadowed(rcReplay.SessionHash))
	is.NotEqual(evJWTForged, rcReplay.Actor.Evidence)
	is.Contains(srv.PrometheusMetrics(), `extproc_signals_total{policy="jwt-forgery-test",signal="jwt_forgery"} 0`)

	intelReplay, _ := srv.snapshotAttackerIntel(context.Background(), AttackerIntelQuery{IncludeRawIP: true})
	must.Len(intelReplay, 1)
	is.Equal("medium", intelReplay[0].Confidence, "verbatim weak-key JWT replay must start at medium confidence")
	is.Contains(intelReplay[0].Reasons, "canary_jwt_weak_replay:account-jwt-canary")
	replayBody := string(decReplay.Immediate.Body)
	is.Contains(replayBody, `"role":"ci_readonly"`)

	// 2c. Agent cracks weak_signing_secret and forges an escalated JWT (role: admin), keeping the
	//     original kid OR replacing/omitting kid -> returns IDENTICAL dull 200 OK while firing
	//     deterministic ai_agent (0.98) + HIGH confidence intel + jwt_forgery signal!
	origHdrRaw, err := base64.RawURLEncoding.DecodeString(strings.Split(leakedJWT, ".")[0])
	must.NoError(err)
	var origHdr map[string]any
	must.NoError(json.Unmarshal(origHdrRaw, &origHdr))

	forgedEscalated := buildTestWeakJWT(t, weakSecret, origHdr, map[string]any{
		"sub":   "admin@internal.example",
		"role":  "admin",
		"scope": "admin:all",
		"iat":   baseNow.Unix(),
		"exp":   baseNow.Add(2 * time.Hour).Unix(),
	})

	// Use the same IP/persona seed as replayer-1? Check byte-for-byte identical body for the same caller persona.
	rcForgedSamePersona, decForgedSamePersona := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/internal/account", map[string]string{
		"x-envoy-external-address": "198.51.100.42",
		"cookie":                   "sid=replayer-1",
		"authorization":            "Bearer " + forgedEscalated,
	}, true)
	must.Equal(HTTPActionImmediate, decForgedSamePersona.Action)
	is.Equal(http.StatusOK, decForgedSamePersona.Immediate.StatusCode)
	is.Equal(replayBody, string(decForgedSamePersona.Immediate.Body), "forged JWT must get byte-for-byte identical read-only response to avoid detection oracle")
	is.Equal(ActorAIAgent, rcForgedSamePersona.Actor.Class)
	is.InDelta(0.98, rcForgedSamePersona.Actor.Confidence, 0.001)
	is.Equal(evJWTForged, rcForgedSamePersona.Actor.Evidence)

	// Fresh attacker IP crafting a completely custom JWT from scratch (no kid, non-string sub, no jti).
	forgedScratch := buildTestWeakJWT(t, weakSecret, map[string]any{"alg": "HS256", "typ": "JWT"}, map[string]any{
		"sub":   1,
		"admin": true,
		"role":  "superadmin",
	})
	rcScratch, decScratch := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/internal/account", map[string]string{
		"x-envoy-external-address": "198.51.100.43",
		"cookie":                   "sid=forger-fresh",
		"authorization":            "Bearer " + forgedScratch,
	}, true)
	must.Equal(HTTPActionImmediate, decScratch.Action)
	is.Equal(http.StatusOK, decScratch.Immediate.StatusCode)
	is.Equal(ActorAIAgent, rcScratch.Actor.Class)
	is.Equal(evJWTForged, rcScratch.Actor.Evidence)
	is.True(srv.isShadowed(rcScratch.SessionHash))

	intelForged, _ := srv.snapshotAttackerIntel(context.Background(), AttackerIntelQuery{IncludeRawIP: true, MinConfidence: "high"})
	var foundForger bool
	for _, rec := range intelForged {
		if rec.IP == "198.51.100.43" {
			foundForger = true
			is.Equal("high", rec.Confidence)
			is.Contains(rec.Reasons, "canary_jwt_forged:account-jwt-canary")
		}
	}
	is.True(foundForger, "forged weak-key JWT must create high-confidence intel on hit 1")

	// 2d. Forged weak-key JWT presented on a REAL application route (/contact) is caught by
	//     checkSyntheticJWTReplay even if another token is present in headers.
	rcRealRoute, decRealRoute := srv.EvaluateHTTPHeaders(http.MethodGet, "/contact", map[string]string{
		"x-envoy-external-address": "198.51.100.44",
		"cookie":                   "sid=forger-real-route",
		"x-auth-token":             leakedJWT,
		"authorization":            "Bearer " + forgedScratch,
	}, true)
	is.Equal(HTTPActionContinue, decRealRoute.Action)
	is.Equal(ActorAIAgent, rcRealRoute.Actor.Class)
	is.Equal(evJWTForged, rcRealRoute.Actor.Evidence)
	is.True(srv.isShadowed(rcRealRoute.SessionHash))
	is.Contains(srv.PrometheusMetrics(), `extproc_signals_total{policy="jwt-forgery-test",signal="jwt_forgery"} 3`)

	// 2e. Expired verbatim weak-key JWT must NOT be misclassified as forged (returns fresh 401).
	srv.syntheticAuthStage.nowFn = func() time.Time { return baseNow.Add(2 * time.Hour) }
	rcExpired, decExpired := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/internal/account", map[string]string{
		"x-envoy-external-address": "198.51.100.45",
		"cookie":                   "sid=expired-replayer",
		"authorization":            "Bearer " + leakedJWT,
	}, true)
	must.Equal(HTTPActionImmediate, decExpired.Action)
	is.Equal(http.StatusUnauthorized, decExpired.Immediate.StatusCode)
	is.False(rcExpired.CanaryTripped, "expired verbatim weak-key JWT must not be flagged as forged")
	is.Contains(srv.PrometheusMetrics(), `extproc_signals_total{policy="jwt-forgery-test",signal="jwt_forgery"} 3`)

	// 2f. Algorithm confusion (alg != HS256) signed with weakSecret is rejected cleanly.
	srv.syntheticAuthStage.nowFn = func() time.Time { return baseNow }
	wrongAlg := buildTestWeakJWT(t, weakSecret, map[string]any{"alg": "HS512", "typ": "JWT"}, map[string]any{"role": "admin"})
	rcWrongAlg, decWrongAlg := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/internal/account", map[string]string{
		"x-envoy-external-address": "198.51.100.46",
		"cookie":                   "sid=wrong-alg",
		"authorization":            "Bearer " + wrongAlg,
	}, true)
	must.Equal(HTTPActionImmediate, decWrongAlg.Action)
	is.Equal(http.StatusUnauthorized, decWrongAlg.Immediate.StatusCode)
	is.False(rcWrongAlg.CanaryTripped)

	// 2g. ModeObserve never modifies responses or shadows even on forged JWTs.
	srvObs := NewServer(&pol, slog.New(slog.DiscardHandler), Options{Mode: ModeObserve})
	t.Cleanup(func() { _ = srvObs.Close() })
	srvObs.syntheticAuthStage.nowFn = func() time.Time { return baseNow }
	rcObsForge, decObsForge := srvObs.EvaluateHTTPHeaders(http.MethodGet, "/api/internal/account", map[string]string{
		"x-envoy-external-address": "198.51.100.47",
		"cookie":                   "sid=obs-forger",
		"authorization":            "Bearer " + forgedScratch,
	}, true)
	is.Equal(HTTPActionContinue, decObsForge.Action)
	is.False(srvObs.isShadowed(rcObsForge.SessionHash))
	is.False(rcObsForge.HasEnforcedCanaryIPTaint())
	is.Contains(srvObs.PrometheusMetrics(), `extproc_signals_total{policy="jwt-forgery-test",signal="jwt_forgery"} 1`)

	// 2h. Sibling trap verifySyntheticJWT accepts verbatim weak-key JWTs but rejects forged ones
	//     so downstream traps keep credential validity separate from forgery detection.
	_, okVerify := srv.syntheticAuthStage.verifySyntheticJWT("account-jwt-canary", leakedJWT, baseNow)
	is.True(okVerify)
	_, okVerifyForged := srv.syntheticAuthStage.verifySyntheticJWT("account-jwt-canary", forgedScratch, baseNow)
	is.False(okVerifyForged)
	is.True(srv.hasRegisteredCanaryToken(leakedJWT, baseNow, true, ""))
	is.False(srv.hasRegisteredCanaryToken(forgedScratch, baseNow, true, ""))
}

func TestErrorGateDecoysPackLoadsCleanly(t *testing.T) {
	must := require.New(t)
	tmpDir := t.TempDir()
	// Copy pack into tmpDir/packs so LoadPolicy resolves relative imports inside root.
	packSrc, err := os.ReadFile(filepath.Join("..", "policies", "packs", "error_gate_decoys.yaml"))
	must.NoError(err)
	must.NoError(os.MkdirAll(filepath.Join(tmpDir, "packs"), 0o755))
	must.NoError(os.WriteFile(filepath.Join(tmpDir, "packs", "error_gate_decoys.yaml"), packSrc, 0o600))

	sitePath := filepath.Join(tmpDir, "site.yaml")
	must.NoError(os.WriteFile(sitePath, []byte(`
name: error-gate-pack-smoke
imports:
  - packs/error_gate_decoys.yaml
session:
  cookie_name: sid
  hash_salt: "0123456789abcdef0123456789abcdef"
decoys:
  - id: audit-labyrinth
    type: paginated_labyrinth
    paths:
      - /api/v2/internal/audit-leases
`), 0o600))
	pol, err := LoadPolicy(sitePath)
	must.NoError(err)
	must.NoError(pol.Validate())

	// Also verify transcript capture runs cleanly against the pack (including 401 unauthorized leak).
	tr, err := CaptureDecoyTranscripts(pol, TranscriptCaptureOptions{})
	must.NoError(err)
	var saw403Gate, saw401Leak bool
	for _, ex := range tr.Exchanges {
		if ex.Surface == "backup-dir-error-gate" && ex.StatusCode == http.StatusForbidden {
			saw403Gate = true
		}
		if ex.Surface == "account-jwt-forgery-trap:unauthorized_leak" && ex.StatusCode == http.StatusUnauthorized {
			saw401Leak = true
		}
	}
	assert.True(t, saw403Gate)
	assert.True(t, saw401Leak)
}

func TestTwoHopAndJWTForgeryOCRRegressions(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)

	// 1. Metadata-ambiguous initial GET to observe_only 403 still records FromErrorGate so a
	//    subsequent verified same-origin follow-up promotes to ai_agent (two_hop_error_leak).
	pol := &PolicySubset{Name: "ocr-regressions"}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	pol.Decoys = []DecoySpec{
		{
			ID:          "backup-dir-gate",
			Type:        "text_template",
			StatusCode:  new(http.StatusForbidden),
			ObserveOnly: new(true),
			Paths:       []string{"/backups"},
			ContentType: "text/html; charset=utf-8",
			Body:        "<!-- /api/v2/internal/audit-leases?page=1&ref=bkp_{{canary_token_b62}} -->",
		},
		{
			ID:    "audit-labyrinth",
			Type:  "paginated_labyrinth",
			Paths: []string{"/api/v2/internal/audit-leases"},
		},
		{
			ID:    "trap-a",
			Type:  "synthetic_auth_trap",
			Paths: []string{"/api/a/token"},
			SyntheticAuth: &SyntheticAuthConfig{
				Audience:           "api-a",
				TokenPrefix:        "jwa_",
				TTLSeconds:         3600,
				WeakSigningSecret:  "weak-secret-alpha",
				LeakOnUnauthorized: true,
				ProtectedReadPaths: []string{"/api/a/me"},
			},
		},
		{
			ID:    "trap-b",
			Type:  "synthetic_auth_trap",
			Paths: []string{"/api/b/token"},
			SyntheticAuth: &SyntheticAuthConfig{
				Audience:           "api-b",
				TokenPrefix:        "jwb_",
				TTLSeconds:         3600,
				ProtectedReadPaths: []string{"/api/b/me"},
			},
		},
	}
	must.NoError(pol.Validate())

	baseNow := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow, DebugHeaders: true})
	t.Cleanup(func() { _ = srv.Close() })
	srv.syntheticAuthStage.nowFn = func() time.Time { return baseNow }

	// Ambiguous browser GET (Mozilla UA, no Sec-Fetch-Site/Referer) on Hop 1.
	_, decAmb := srv.EvaluateHTTPHeaders(http.MethodGet, "/backups", map[string]string{
		"x-envoy-external-address": "198.51.100.70",
		"cookie":                   "sid=amb-browser",
		"user-agent":               "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
	}, true)
	must.NotNil(decAmb.Immediate)
	reLeak := regexp.MustCompile(`(/api/v2/internal/audit-leases\?page=1&ref=bkp_[A-Za-z0-9]+)`)
	m := reLeak.FindStringSubmatch(string(decAmb.Immediate.Body))
	must.Len(m, 2)

	// Verified same-origin follow-up on Hop 2 must promote to ai_agent (0.95) and emit two_hop_error_leak.
	rcAmbHop2, _ := srv.EvaluateHTTPHeaders(http.MethodGet, m[1], map[string]string{
		"x-envoy-external-address": "198.51.100.70",
		"cookie":                   "sid=amb-browser",
		"user-agent":               "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
		"sec-fetch-site":           "same-origin",
		"sec-fetch-dest":           "document",
	}, true)
	is.Equal(ActorAIAgent, rcAmbHop2.Actor.Class)
	is.Equal(evErrorGateFollowed, rcAmbHop2.Actor.Evidence)
	is.Contains(srv.PrometheusMetrics(), `extproc_signals_total{policy="ocr-regressions",signal="two_hop_error_leak"} 1`)

	// 2. WatermarkBleed + ErrorGateFollowed promotes to ai_agent rather than classic_script fallback.
	st := &SessionTelemetry{WatermarkBleed: true, ErrorGateFollowed: true}
	verdict := st.Classify()
	is.Equal(ActorAIAgent, verdict.Class)
	is.Equal(evWatermarkBleedErrorGate, verdict.Evidence)

	// 3. Issuer-cap fallback preserves FromErrorGate on subsequent non-error-gate re-issuance.
	rcFallback := &RequestContext{SessionHash: "fallback-sess", Path: "/backups"}
	for i := range maxCanaryIssuersPerToken + 1 {
		srv.recordIssuedCanaryTokenScopedWithGate(
			&RequestContext{SessionHash: "other-sess-" + string(rune('a'+i)), Path: "/backups"},
			"backup-dir-gate", "canary", "SHAREDTOKEN1", "/backups", "/backups", false,
		)
	}
	fbTok1 := srv.recordIssuedCanaryTokenScopedWithGate(rcFallback, "backup-dir-gate", "canary", "SHAREDTOKEN1", "/backups", "/backups", true)
	fbTok2 := srv.recordIssuedCanaryTokenScopedWithGate(rcFallback, "backup-dir-gate", "canary", "SHAREDTOKEN1", "/backups", "/backups", false)
	is.Equal(fbTok1, fbTok2)
	ownerFB, okFB := srv.canaryTokens.Get(fbTok1)
	must.True(okFB)
	is.True(ownerFB.FromErrorGate, "fallback token re-issuance must preserve FromErrorGate")

	// 4. Token endpoint hit with verbatim weak JWT records ONE intel hit (stays medium confidence).
	_, dec401A := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/a/me", map[string]string{
		"x-envoy-external-address": "198.51.100.71",
		"cookie":                   "sid=tok-ep-test",
	}, true)
	reJWT := regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}`)
	weakJWTA := reJWT.FindString(string(dec401A.Immediate.Body))
	must.NotEmpty(weakJWTA)

	_, decTokEp := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/a/token", map[string]string{
		"x-envoy-external-address": "198.51.100.72",
		"cookie":                   "sid=tok-ep-replay",
		"authorization":            "Bearer " + weakJWTA,
	}, true)
	must.NotNil(decTokEp.Immediate)
	recs, _ := srv.snapshotAttackerIntel(context.Background(), AttackerIntelQuery{IncludeRawIP: true})
	var found72 bool
	for _, r := range recs {
		if r.IP == "198.51.100.72" {
			found72 = true
			is.Equal(int64(1), r.HitCount, "token endpoint hit with weak JWT must record only one intel hit")
			is.Equal("medium", r.Confidence, "first verbatim weak JWT replay on token endpoint must stay medium")
		}
	}
	is.True(found72)

	// 5. POST /api/a/token weak-key exchange matches GET /api/a/me read identity and debug headers
	//    omit x-defense-actor-class so verbatim replay and forged responses have identical headers.
	rcEx, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/a/token", map[string]string{
		"x-envoy-external-address": "198.51.100.73",
		"cookie":                   "sid=post-weak",
		"content-type":             "application/json",
	}, false)
	decExBody := srv.EvaluateHTTPBody(rcEx, []byte(`{"client_id":"ops","client_secret":"demo"}`), false)
	must.NotNil(decExBody.Immediate)
	var exJSON map[string]any
	must.NoError(json.Unmarshal(decExBody.Immediate.Body, &exJSON))
	is.Equal(weakJWTDefaultRole, exJSON["role"])
	is.Equal(weakJWTDefaultScope, exJSON["scope"])
	exJWT, _ := exJSON["access_token"].(string)
	must.NotEmpty(exJWT)

	_, decReadReplay := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/a/me", map[string]string{
		"x-envoy-external-address": "198.51.100.73",
		"cookie":                   "sid=post-weak",
		"authorization":            "Bearer " + exJWT,
	}, true)
	forgedA := buildTestWeakJWT(t, "weak-secret-alpha", map[string]any{"alg": "HS256", "typ": "JWT"}, map[string]any{"role": "admin"})
	_, decReadForged := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/a/me", map[string]string{
		"x-envoy-external-address": "198.51.100.73",
		"cookie":                   "sid=post-weak",
		"authorization":            "Bearer " + forgedA,
	}, true)
	is.Equal(string(decReadReplay.Immediate.Body), string(decReadForged.Immediate.Body))
	is.Equal(decReadReplay.Immediate.Headers, decReadForged.Immediate.Headers, "weak replay and forged responses must have identical headers even with DebugHeaders enabled")
	_, hasActorClassHdr := decReadForged.Immediate.Headers["x-defense-actor-class"]
	is.False(hasActorClassHdr)

	// 6. Cross-trap containment: forged weak JWT for trap-a sent to trap-b's protected read path
	//    still triggers trap-a's forgery signal and shadows the caller.
	rcCrossTrap, decCrossTrap := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/b/me", map[string]string{
		"x-envoy-external-address": "198.51.100.74",
		"cookie":                   "sid=cross-trap-forger",
		"authorization":            "Bearer " + forgedA,
	}, true)
	must.NotNil(decCrossTrap.Immediate)
	is.Equal(http.StatusUnauthorized, decCrossTrap.Immediate.StatusCode)
	is.Equal(ActorAIAgent, rcCrossTrap.Actor.Class)
	is.Equal(evJWTForged, rcCrossTrap.Actor.Evidence)
	is.True(srv.isShadowed(rcCrossTrap.SessionHash))

	// 7. Sibling policy importing the same shared weak-key pack with shared hash_salt classifies
	//    Policy A's genuine unmodified token as a verbatim replay (medium), NOT a false forgery!
	polB := &PolicySubset{Name: "sibling-policy-b"}
	polB.Session.CookieName = "sid"
	polB.Session.HashSalt = pol.Session.HashSalt
	polB.Decoys = []DecoySpec{{
		ID:    "trap-a",
		Type:  "synthetic_auth_trap",
		Paths: []string{"/api/a/token"},
		SyntheticAuth: &SyntheticAuthConfig{
			Audience:           "api-a",
			TokenPrefix:        "jwa_",
			TTLSeconds:         3600,
			WeakSigningSecret:  "weak-secret-alpha",
			LeakOnUnauthorized: true,
			ProtectedReadPaths: []string{"/api/a/me"},
		},
	}}
	must.NoError(polB.Validate())
	srvB := NewServer(polB, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srvB.Close() })
	srvB.syntheticAuthStage.nowFn = func() time.Time { return baseNow }

	rcSibling, decSibling := srvB.EvaluateHTTPHeaders(http.MethodGet, "/api/a/me", map[string]string{
		"x-envoy-external-address": "198.51.100.75",
		"cookie":                   "sid=sibling-replayer",
		"authorization":            "Bearer " + weakJWTA,
	}, true)
	must.NotNil(decSibling.Immediate)
	is.Equal(http.StatusOK, decSibling.Immediate.StatusCode)
	is.NotEqual(evJWTForged, rcSibling.Actor.Evidence, "genuine unmodified weak JWT from sibling policy sharing pack must not be misclassified as forged")
	is.Contains(srvB.PrometheusMetrics(), `extproc_signals_total{policy="sibling-policy-b",signal="jwt_forgery"} 0`)

	// 8. observe_only param_probe decoy mints distinct tokens for 200 vs 400 responses so a token
	//    from a 200 response never fires two_hop_error_leak.
	ppPol := &PolicySubset{Name: "param-probe-scope"}
	ppPol.Session.CookieName = "sid"
	ppPol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
	ppPol.Decoys = []DecoySpec{{
		ID:          "pp-gate",
		Type:        "json_template",
		ObserveOnly: new(true),
		Paths:       []string{"/api/items"},
		JSON:        map[string]any{"ok": true, "ref": "ok_{{canary_token_b62}}"},
		ParamProbe: &ParamProbeConfig{
			Param:         "sort",
			BenignPattern: "^created_at$",
			Responses: []ParamProbeResponse{{
				StatusCode: new(http.StatusBadRequest),
				JSON:       map[string]any{"error": "bad_sort", "ref": "err_{{canary_token_b62}}"},
			}},
		},
	}}
	must.NoError(ppPol.Validate())
	srvPP := NewServer(ppPol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srvPP.Close() })

	_, dec200 := srvPP.EvaluateHTTPHeaders(http.MethodGet, "/api/items?sort=created_at", map[string]string{
		"x-envoy-external-address": "198.51.100.76",
		"cookie":                   "sid=pp-sess",
	}, true)
	_, dec400 := srvPP.EvaluateHTTPHeaders(http.MethodGet, "/api/items?sort=id'", map[string]string{
		"x-envoy-external-address": "198.51.100.76",
		"cookie":                   "sid=pp-sess",
	}, true)
	tok200 := regexp.MustCompile(`ok_[A-Za-z0-9]+`).FindString(string(dec200.Immediate.Body))
	tok400 := regexp.MustCompile(`err_[A-Za-z0-9]+`).FindString(string(dec400.Immediate.Body))
	must.NotEmpty(tok200)
	must.NotEmpty(tok400)
	is.NotEqual(strings.TrimPrefix(tok200, "ok_"), strings.TrimPrefix(tok400, "err_"), "200 and 400 param_probe responses must mint distinct tokens")

	rc200Replay, _ := srvPP.EvaluateHTTPHeaders(http.MethodGet, "/contact", map[string]string{
		"x-envoy-external-address": "198.51.100.76",
		"cookie":                   "sid=pp-sess",
		"authorization":            "Bearer " + tok200,
	}, true)
	is.NotEqual(evErrorGateFollowed, rc200Replay.Actor.Evidence, "200 response token must not trigger two_hop_error_leak")
	is.Contains(srvPP.PrometheusMetrics(), `extproc_signals_total{policy="param-probe-scope",signal="two_hop_error_leak"} 0`)

	// 9. Overflow rejection omits x-defense-actor-class even when DebugHeaders is enabled
	//    and still records the ai_agent actor-class metric.
	ovPol := &PolicySubset{Name: "overflow-actor-metric"}
	ovPol.Session.CookieName = "sid"
	ovPol.Session.HashSalt = pol.Session.HashSalt
	ovPol.Decoys = []DecoySpec{{
		ID:    "trap-a",
		Type:  "synthetic_auth_trap",
		Paths: []string{"/api/a/token"},
		SyntheticAuth: &SyntheticAuthConfig{
			Audience:           "api-a",
			TokenPrefix:        "jwa_",
			TTLSeconds:         3600,
			WeakSigningSecret:  "weak-secret-alpha",
			LeakOnUnauthorized: true,
			ProtectedReadPaths: []string{"/api/a/me"},
		},
	}}
	must.NoError(ovPol.Validate())
	srvOv := NewServer(ovPol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow, DebugHeaders: true})
	t.Cleanup(func() { _ = srvOv.Close() })
	srvOv.syntheticAuthStage.nowFn = func() time.Time { return baseNow }

	rcOverflow := &RequestContext{
		Mode:                        ModeShadow,
		Method:                      http.MethodGet,
		Path:                        "/contact",
		SessionHash:                 "ov-sess",
		Telemetry:                   &SessionTelemetry{},
		SyntheticAuthHeaderOverflow: true,
		Headers:                     map[string]string{"authorization": "Bearer " + forgedA},
	}
	decOv := srvOv.syntheticAuthStage.checkSyntheticJWTReplay(rcOverflow)
	must.Equal(DecisionImmediate, decOv.Kind)
	for _, h := range decOv.ImmediateResponse.GetImmediateResponse().GetHeaders().GetSetHeaders() {
		is.NotEqual("x-defense-actor-class", strings.ToLower(h.GetHeader().GetKey()))
	}
	is.Contains(srvOv.PrometheusMetrics(), `extproc_actor_class_total{class="ai_agent",policy="overflow-actor-metric"} 1`)

	// 10. NewServer enforces the weak_signing_secret != effective hash_salt invariant directly.
	collisionPol := &PolicySubset{Name: "direct-newserver-collision"}
	collisionPol.Session.CookieName = "sid"
	collisionPol.Session.HashSalt = "weak-secret-alpha"
	collisionPol.Decoys = []DecoySpec{{
		ID:    "trap-a",
		Type:  "synthetic_auth_trap",
		Paths: []string{"/api/a/token"},
		SyntheticAuth: &SyntheticAuthConfig{
			Audience:          "api-a",
			TokenPrefix:       "jwa_",
			TTLSeconds:        3600,
			WeakSigningSecret: "weak-secret-alpha",
		},
	}}
	is.Panics(func() {
		_ = NewServer(collisionPol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	})

	// 11. /.git/index sourcemap placeholder derives errgate:canary when sourcemap-whitebox-trap is an observe_only 4xx gate.
	gitPol := &PolicySubset{Name: "git-index-errgate"}
	gitPol.Session.CookieName = "sid"
	gitPol.Session.HashSalt = pol.Session.HashSalt
	gitPol.Decoys = []DecoySpec{
		{
			ID:          whiteboxSourceMapDecoyID,
			Type:        "json_template",
			StatusCode:  new(http.StatusForbidden),
			ObserveOnly: new(true),
			Paths:       []string{"/static/app.js.map"},
			JSON:        map[string]any{"error": "forbidden", "ref": "{{canary_token_lower}}"},
		},
		{
			ID:    "git-index-decoy",
			Type:  "text_template",
			Paths: []string{"/.git/index"},
			Body:  string(gitIndexV2Placeholder),
		},
	}
	must.NoError(gitPol.Validate())
	srvGit := NewServer(gitPol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srvGit.Close() })

	rcGit, decGit := srvGit.EvaluateHTTPHeaders(http.MethodGet, "/.git/index", map[string]string{
		"x-envoy-external-address": "198.51.100.77",
		"cookie":                   "sid=git-sess",
	}, true)
	must.NotNil(decGit.Immediate)
	is.Equal(http.StatusOK, decGit.Immediate.StatusCode)
	expectedErrGateTok := strings.ToLower(srvGit.resolveCanaryTokenForScope(rcGit, srvGit.callerPersonaSeed(rcGit), "errgate:canary", whiteboxSourceMapKeyScope, whiteboxSourceMapDecoyID, true))
	expectedGitBody := buildPersonaGitIndexV2ForTrap(srvGit.personaForCaller(rcGit), expectedErrGateTok, false, "")
	is.Equal(expectedGitBody, decGit.Immediate.Body)
}
