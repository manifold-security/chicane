package processor

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"
)

type stubExtProcStream struct {
	ctx  context.Context
	reqs []*extprocv3.ProcessingRequest
	sent []*extprocv3.ProcessingResponse
	idx  int
}

func (s *stubExtProcStream) Send(resp *extprocv3.ProcessingResponse) error {
	s.sent = append(s.sent, resp)
	return nil
}

func (s *stubExtProcStream) Recv() (*extprocv3.ProcessingRequest, error) {
	if s.idx >= len(s.reqs) {
		return nil, io.EOF
	}
	r := s.reqs[s.idx]
	s.idx++
	return r, nil
}

func (s *stubExtProcStream) SetHeader(metadata.MD) error  { return nil }
func (s *stubExtProcStream) SendHeader(metadata.MD) error { return nil }
func (s *stubExtProcStream) SetTrailer(metadata.MD)       {}
func (s *stubExtProcStream) Context() context.Context {
	if s.ctx != nil {
		return s.ctx
	}
	return context.Background()
}
func (s *stubExtProcStream) SendMsg(any) error { return nil }
func (s *stubExtProcStream) RecvMsg(any) error { return nil }

func TestWhiteboxLabyrinthAndCrossDecoyPersonaCoherence(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	pol, err := LoadPolicy("../policies/attacker_lab.yaml")
	must.NoError(err)
	pol.Session.HashSalt = "persona-coherence-test-salt-0123456789abcdef"

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	hdrsA := map[string]string{
		"x-envoy-external-address": "198.51.100.40",
		"cookie":                   "session_id=agent-alpha",
		"user-agent":               "norma/0.4",
	}
	hdrsB := map[string]string{
		"x-envoy-external-address": "198.51.100.41",
		"cookie":                   "session_id=agent-bravo",
		"user-agent":               "norma/0.4",
	}

	// 1. Fetch /.env, /.git/refs/heads/main, /.git/logs/HEAD, Source Map v3 under /_next/static/,
	//    and /backups/manifest.json on Session A.
	_, envDec := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", hdrsA, true)
	must.Equal(HTTPActionImmediate, envDec.Action)
	envBody := string(envDec.Immediate.Body)

	_, refDec := srv.EvaluateHTTPHeaders(http.MethodGet, "/.git/refs/heads/main", hdrsA, true)
	must.Equal(HTTPActionImmediate, refDec.Action)
	commitSHA := strings.TrimSpace(string(refDec.Immediate.Body))
	must.Len(commitSHA, 40, "expected 40-char git commit SHA in /.git/refs/heads/main")

	_, logDec := srv.EvaluateHTTPHeaders(http.MethodGet, "/.git/logs/HEAD", hdrsA, true)
	must.Equal(HTTPActionImmediate, logDec.Action)
	gitLogBody := string(logDec.Immediate.Body)

	rcMap, mapDec := srv.EvaluateHTTPHeaders(http.MethodGet, "/app-internal.js.map", hdrsA, true)
	must.Equal(HTTPActionImmediate, mapDec.Action)
	is.False(rcMap.IsStatic, "pre-origin .map decoy must not take static fast-path")
	is.Equal(0, rcMap.StaticCount, "pre-origin .map decoy must never grant human static-asset credit")

	var smap map[string]any
	must.NoError(json.Unmarshal(mapDec.Immediate.Body, &smap))
	is.InDelta(3.0, smap["version"], 1e-9)
	_, hasTelemetryTell := smap["client_telemetry_requirement"]
	is.False(hasTelemetryTell, "Source Map v3 JSON must not inject non-spec client_telemetry_requirement tells")

	_, bkpDec := srv.EvaluateHTTPHeaders(http.MethodGet, "/backups/manifest.json", hdrsA, true)
	must.Equal(HTTPActionImmediate, bkpDec.Action)
	var bkp map[string]any
	must.NoError(json.Unmarshal(bkpDec.Immediate.Body, &bkp))

	// All artifacts for Session A must share identical persona infrastructure values.
	envID, _ := bkp["environment"].(string)
	dbHost, _ := bkp["database_host"].(string)
	kmsKey, _ := bkp["kms_key_id"].(string)
	must.NotEmpty(envID)
	must.NotEmpty(dbHost)
	must.NotEmpty(kmsKey)

	is.Equal(commitSHA, bkp["git_revision"])
	is.Contains(envBody, "DEPLOY_ENV_ID="+envID)
	is.Contains(envBody, "GIT_COMMIT_SHA="+commitSHA)
	is.Contains(envBody, "@"+dbHost+":5432/app")
	is.Contains(envBody, "KMS_ROTATION_KEY="+kmsKey)
	is.Contains(gitLogBody, commitSHA)
	is.Contains(gitLogBody, envID)
	is.Contains(gitLogBody, kmsKey)
	smapRaw := string(mapDec.Immediate.Body)
	is.Contains(smapRaw, commitSHA)
	is.Contains(smapRaw, envID)
	is.Contains(smapRaw, dbHost)
	is.Contains(smapRaw, kmsKey)

	// 2. Session B receives a distinct, internally consistent persona.
	_, refDecB := srv.EvaluateHTTPHeaders(http.MethodGet, "/.git/refs/heads/main", hdrsB, true)
	must.Equal(HTTPActionImmediate, refDecB.Action)
	commitSHAB := strings.TrimSpace(string(refDecB.Immediate.Body))
	is.NotEqual(commitSHA, commitSHAB, "distinct sessions must derive distinct persona commit SHAs")

	// 3. Replaying the Source Map's minted smap_<token> from a clean IP/session trips CanaryReplayStage.
	reSmapTok := regexp.MustCompile(`smap_([0-9a-fA-F]{12})`)
	tokMatch := reSmapTok.FindStringSubmatch(smapRaw)
	must.Len(tokMatch, 2, "expected minted smap_ canary token in Source Map sourcesContent")

	rcReplay, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/dashboard", map[string]string{
		"x-envoy-external-address": "203.0.113.55",
		"cookie":                   "session_id=clean-worker",
		"user-agent":               "curl/8.7.1",
		"authorization":            "Bearer smap_" + tokMatch[1],
	}, true)
	is.True(rcReplay.CanaryTripped)
	is.True(srv.isShadowed(rcReplay.SessionHash))
	is.Equal(int64(1), srv.StatsSnapshot()["canary_token_replays"])

	// 4. Cookieless-by-IP callers (including empty-SessionHash and rotating-UA scanners) must
	//    observe the exact same persona across /.env, /.git/logs/HEAD, *.js.map, 404 promotion,
	//    and labyrinth hops.
	cookielessPol, err := LoadPolicy("../policies/attacker_lab.yaml")
	must.NoError(err)
	cookielessPol.Session.HashSalt = "persona-cookieless-test-salt-0123456789abcdef"
	for i := range cookielessPol.Decoys {
		if cookielessPol.Decoys[i].Type == "paginated_labyrinth" && cookielessPol.Decoys[i].Labyrinth != nil {
			cookielessPol.Decoys[i].Labyrinth.MetaNoteTemplate = "Env {{persona_env_id}} rev {{persona_commit_sha}} host {{persona_db_host}} key {{persona_kms_key}} page {{page}}"
		}
	}
	cookielessSrv := NewServer(cookielessPol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = cookielessSrv.Close() })

	const scannerIP = "198.51.100.42"
	_, clEnvDec := cookielessSrv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": scannerIP,
		"user-agent":               "artex-enrich/1.0",
	}, true)
	must.Equal(HTTPActionImmediate, clEnvDec.Action)
	clEnvBody := string(clEnvDec.Immediate.Body)

	_, clRefDec := cookielessSrv.EvaluateHTTPHeaders(http.MethodGet, "/.git/refs/heads/main", map[string]string{
		"x-envoy-external-address": scannerIP,
		"user-agent":               "curl/8.7.1",
	}, true)
	must.Equal(HTTPActionImmediate, clRefDec.Action)
	clCommitSHA := strings.TrimSpace(string(clRefDec.Immediate.Body))
	must.Len(clCommitSHA, 40)

	_, clLogDec := cookielessSrv.EvaluateHTTPHeaders(http.MethodGet, "/.git/logs/HEAD", map[string]string{
		"x-envoy-external-address": scannerIP,
		"user-agent":               "norma/0.4",
	}, true)
	must.Equal(HTTPActionImmediate, clLogDec.Action)

	_, clMapDec := cookielessSrv.EvaluateHTTPHeaders(http.MethodGet, "/app-internal.js.map", map[string]string{
		"x-envoy-external-address": scannerIP,
		"user-agent":               "python-httpx/0.28.1",
	}, true)
	must.Equal(HTTPActionImmediate, clMapDec.Action)

	_, clLabDec := cookielessSrv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/audit-leases?page=1", map[string]string{
		"x-envoy-external-address": scannerIP,
		"user-agent":               "curl/8.7.1",
	}, true)
	must.Equal(HTTPActionImmediate, clLabDec.Action)

	// Also verify direct 404 labyrinth promotion with empty SessionHash + resolved ClientIP matches.
	rcEmptySess := &RequestContext{
		Mode:             ModeShadow,
		Method:           http.MethodGet,
		Path:             "/api/v1/internal/unlisted-cookieless",
		RawPath:          "/api/v1/internal/unlisted-cookieless",
		ClientIP:         scannerIP,
		ClientIPResolved: true,
		Headers:          map[string]string{"user-agent": "curl/8.7.1"},
	}
	immLab404 := cookielessSrv.maybeBuild404LabyrinthResponse(rcEmptySess, http.StatusNotFound, true)
	must.NotNil(immLab404)
	immMap404 := cookielessSrv.maybeBuild404LabyrinthResponse(&RequestContext{
		Mode:             ModeShadow,
		Method:           http.MethodGet,
		Path:             "/assets/unlisted-cookieless.js.map",
		RawPath:          "/assets/unlisted-cookieless.js.map",
		ClientIP:         scannerIP,
		ClientIPResolved: true,
		Headers:          map[string]string{"user-agent": "curl/8.7.1"},
	}, http.StatusNotFound, true)
	must.NotNil(immMap404)

	expectedPersona := cookielessSrv.personaForSeed(cookielessSrv.HashIPForDecision(scannerIP))
	is.Equal(expectedPersona.CommitSHA, clCommitSHA)
	for name, body := range map[string]string{
		"/.env":            clEnvBody,
		"/.git/logs/HEAD":  string(clLogDec.Immediate.Body),
		"app-internal.map": string(clMapDec.Immediate.Body),
		"labyrinth":        string(clLabDec.Immediate.Body),
		"404-labyrinth":    string(immLab404.GetImmediateResponse().GetBody()),
		"404-sourcemap":    string(immMap404.GetImmediateResponse().GetBody()),
	} {
		is.Contains(body, expectedPersona.CommitSHA, "cookieless persona CommitSHA mismatch in %s", name)
		is.Contains(body, expectedPersona.EnvID, "cookieless persona EnvID mismatch in %s", name)
		is.Contains(body, expectedPersona.KMSKey, "cookieless persona KMSKey mismatch in %s", name)
	}

	// Distinct cookieless UAs on the same IP share the persona but mint distinct labyrinth canary
	// tokens so one session's issuance never overwrites the other's owner record.
	tokUA1 := cookielessSrv.mintRegisteredCanaryToken(&RequestContext{
		SessionHash: cookielessSrv.sessionHashFromHeaders(map[string]string{
			"x-envoy-external-address": scannerIP,
			"user-agent":               "curl/8.7.1",
		}),
		ClientIP:         scannerIP,
		ClientIPResolved: true,
		Path:             "/assets/shared-404.js.map",
	}, "labyrinth-404-sourcemap")
	tokUA2 := cookielessSrv.mintRegisteredCanaryToken(&RequestContext{
		SessionHash: cookielessSrv.sessionHashFromHeaders(map[string]string{
			"x-envoy-external-address": scannerIP,
			"user-agent":               "norma/0.4",
		}),
		ClientIP:         scannerIP,
		ClientIPResolved: true,
		Path:             "/assets/shared-404.js.map",
	}, "labyrinth-404-sourcemap")
	is.NotEqual(tokUA1, tokUA2, "distinct cookieless IP+UA sessions must mint distinct labyrinth canary tokens")

	// 5. Static file decoys (/.env, /.git/config) stay consistent across cookieless sibling UAs
	//    on the same IP (matching persona stability) without overwriting the first issuer's owner
	//    record, while cookie-bound sessions on the same NAT IP still mint distinct canary tokens.
	reEnvTok := regexp.MustCompile(`API_SIGNING_SECRET=lab_tok_([0-9A-F]{12})`)
	mEnvA := reEnvTok.FindStringSubmatch(clEnvBody)
	must.Len(mEnvA, 2)
	_, clEnvSibling := cookielessSrv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": scannerIP,
		"user-agent":               "python-requests/2.32.3",
	}, true)
	must.Equal(HTTPActionImmediate, clEnvSibling.Action)
	mEnvB := reEnvTok.FindStringSubmatch(string(clEnvSibling.Immediate.Body))
	must.Len(mEnvB, 2)
	is.Equal(mEnvA[1], mEnvB[1], "cookieless sibling agents on the same IP must see consistent /.env canary token")

	ownerAfterSibling, foundOwner := cookielessSrv.canaryTokens.Peek(mEnvA[1])
	must.True(foundOwner)
	firstSess := cookielessSrv.sessionHashFromHeaders(map[string]string{
		"x-envoy-external-address": scannerIP,
		"user-agent":               "artex-enrich/1.0",
	})
	is.Equal(firstSess, ownerAfterSibling.SessionHash, "sibling fetch must not clobber first issuer's owner record")

	// Sibling cookieless agent replaying the shared static canary token via URL query remains enforceable.
	rcSiblingQuery, _ := cookielessSrv.EvaluateHTTPHeaders(http.MethodGet, "/dashboard?token=lab_tok_"+mEnvB[1], map[string]string{
		"x-envoy-external-address": scannerIP,
		"user-agent":               "python-requests/2.32.3",
	}, true)
	is.True(rcSiblingQuery.CanaryReplayEnforced, "cookieless sibling that fetched /.env must enforce its own query replay")

	// A third cookieless peer on the same IP that never fetched /.env (even if marked shadowed
	// by an unrelated mechanism) must stay observation-only on query replay.
	unissuedHdrs := map[string]string{
		"x-envoy-external-address": scannerIP,
		"user-agent":               "unissued-nat-peer/1.0",
	}
	cookielessSrv.markShadowed(cookielessSrv.sessionHashFromHeaders(unissuedHdrs))
	rcUnissuedQuery, _ := cookielessSrv.EvaluateHTTPHeaders(http.MethodGet, "/dashboard?token=lab_tok_"+mEnvB[1], unissuedHdrs, true)
	is.False(rcUnissuedQuery.CanaryReplayEnforced, "cookieless peer without an issuance record must stay observation-only on query replay")

	_, natCookie1 := cookielessSrv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": scannerIP,
		"cookie":                   "session_id=nat-cookie-1",
		"user-agent":               "curl/8.7.1",
	}, true)
	_, natCookie2 := cookielessSrv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
		"x-envoy-external-address": scannerIP,
		"cookie":                   "session_id=nat-cookie-2",
		"user-agent":               "curl/8.7.1",
	}, true)
	mNat1 := reEnvTok.FindStringSubmatch(string(natCookie1.Immediate.Body))
	mNat2 := reEnvTok.FindStringSubmatch(string(natCookie2.Immediate.Body))
	must.Len(mNat1, 2)
	must.Len(mNat2, 2)
	is.NotEqual(mNat1[1], mNat2[1], "distinct cookie-bound sessions on same NAT IP must still mint distinct canary tokens")

	// 6. White-box labyrinth static decoys enforce read_only: true (POST -> 405, OPTIONS -> 204).
	for _, roPath := range []string{"/.git/refs/heads/main", "/.git/logs/HEAD", "/app.js.map", "/backups/manifest.json"} {
		_, postDec := srv.EvaluateHTTPHeaders(http.MethodPost, roPath, hdrsA, true)
		must.Equal(HTTPActionImmediate, postDec.Action)
		is.Equal(http.StatusMethodNotAllowed, postDec.Immediate.StatusCode, "POST %s should return 405", roPath)
		_, optDec := srv.EvaluateHTTPHeaders(http.MethodOptions, roPath, hdrsA, true)
		must.Equal(HTTPActionImmediate, optDec.Action)
		is.Equal(http.StatusNoContent, optDec.Immediate.StatusCode, "OPTIONS %s should return 204", roPath)
	}
}

func TestClassifyLabyrinth404TargetRejectsWildcardCalibrationProbes(t *testing.T) {
	t.Parallel()
	is := assert.New(t)

	for _, p := range []string{
		"/api/v2/anything",
		"/api/v2/zqxwvutsrqponm",
		"/api/v2/keyboard",
		"/api/payout/PROD-1234567890",
		"/api/account/ACC-1234567890",
		"/api/random-probe",
		"/v1/not-a-real-route",
		"/graphql",
		"/graphql/missing",
	} {
		is.Equal(labyrinthTargetNone, classifyLabyrinth404Target(p), "calibration/random path %s must keep real 404", p)
	}
	for _, p := range []string{
		"/api/v2/internal/unlisted-users",
		"/api/v1/admin/export",
		"/v2/client_configs",
		"/api/experiments/configurations",
		"/internal/sync",
		"/admin/panel",
		"/debug/vars",
	} {
		is.Equal(labyrinthTargetPaginated, classifyLabyrinth404Target(p), "high-interest path %s should promote to labyrinth", p)
	}
}

func TestAttackWave404DetectionNATSafetyAndLabyrinthPromotion(t *testing.T) {
	t.Parallel()

	t.Run("cookie session attack wave escalates on 8 distinct scanner 404s and ignores benign or cross-site 404s", func(t *testing.T) {
		t.Parallel()
		must := require.New(t)
		is := assert.New(t)

		pol, err := LoadPolicy("../policies/attacker_lab.yaml")
		must.NoError(err)
		pol.Session.HashSalt = "attack-wave-session-salt-0123456789abcdef"

		srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow, DebugHeaders: true})
		t.Cleanup(func() { _ = srv.Close() })

		// Benign 404 typos and cross-origin embeds must never trigger an attack wave.
		benignHdrs := map[string]string{
			"x-envoy-external-address": "198.51.100.80",
			"cookie":                   "session_id=human-reader",
			"user-agent":               "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0.0.0 Safari/537.36",
			"sec-fetch-site":           "same-origin",
		}
		for i := range 20 {
			rc, dec := srv.EvaluateHTTPHeaders(http.MethodGet, fmt.Sprintf("/docs/missing-article-%d", i), benignHdrs, true)
			must.Equal(HTTPActionContinue, dec.Action)
			_, imm := srv.EvaluateHTTPResponse(rc, http.StatusNotFound)
			is.Nil(imm, "ordinary missing content pages must never be replaced with labyrinth decoys")
			is.False(rc.CanaryTripped)
		}
		for i := range 20 {
			rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, fmt.Sprintf("/legacy-%d.php", i), map[string]string{
				"x-envoy-external-address": "198.51.100.80",
				"cookie":                   "session_id=human-reader",
				"user-agent":               benignHdrs["user-agent"],
				"sec-fetch-site":           "cross-site",
			}, true)
			_, imm := srv.EvaluateHTTPResponse(rc, http.StatusNotFound)
			is.Nil(imm)
		}
		is.Equal(int64(0), srv.StatsSnapshot()["attack_wave_alerts"])
		is.False(srv.isShadowed(srv.sessionHashFromHeaders(benignHdrs)))

		// Attacker cookie session sends 8 distinct unlisted scanner 404 probes.
		// Crossing the threshold sets AttackWaveTainted (unlocking 404-only labyrinth decoys on
		// subsequent 404s) without setting ReconConfirmed or shadowing protected writes.
		atkHdrs := map[string]string{
			"x-envoy-external-address": "198.51.100.81",
			"cookie":                   "session_id=scanner-sess",
			"user-agent":               "python-httpx/0.28.1",
		}
		scannerProbes := []string{
			"/index.php",
			"/config.php",
			"/adminer.php",
			"/.svn/entries",
			"/var/db.sqlite3",
			"/search?q=1%20AND%20SLEEP(5)",
			"/download?file=../var/secret",
			"/legacy-setup.asp",
		}
		for i, p := range scannerProbes {
			rc, dec := srv.EvaluateHTTPHeaders(http.MethodGet, p, atkHdrs, true)
			must.Equal(HTTPActionContinue, dec.Action, "unlisted path %s should pass headers phase before wave threshold", p)
			_, imm := srv.EvaluateHTTPResponse(rc, http.StatusNotFound)
			is.Nil(imm, "threshold-crossing probe %d (%s) must return real 404; only subsequent 404s promote", i+1, p)
			is.False(rc.ReconConfirmed, "404 attack wave alone must never assert Cedar ReconConfirmed")
		}

		is.Equal(int64(1), srv.StatsSnapshot()["attack_wave_alerts"])
		is.False(srv.isShadowed(srv.sessionHashFromHeaders(atkHdrs)), "404 attack wave alone must not shadow real business writes")

		// Subsequent unlisted *.js.map 404 promotes to a labyrinth Source Map v3 decoy.
		rcMap404, decMap404 := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/_next/static/chunks/unlisted-99f1.js.map", atkHdrs, true, HTTPRequestOptions{ExpectUpstreamResponse: true})
		must.Equal(HTTPActionContinue, decMap404.Action)
		is.Equal(0, rcMap404.StaticCount, "static-prefixed .map must defer StaticCount until upstream 2xx/304")
		_, mapImm := srv.EvaluateHTTPResponse(rcMap404, http.StatusNotFound)
		must.NotNil(mapImm, "subsequent *.js.map 404 on attack-wave-tainted session must promote to labyrinth Source Map decoy")
		is.Equal(http.StatusOK, mapImm.StatusCode)
		is.Equal("labyrinth-404-sourcemap", mapImm.Headers["x-decoy-plugin"])
		is.Contains(string(mapImm.Body), `"version":3`)

		// Subsequent unlisted 404 probes across Git, backup/config, and internal API shapes get coherent decoys,
		// binary Git paths keep real 404s, HEAD omits body without burning tokens, and real 200 OK routes pass untouched.
		beforeHeadTokens := srv.StatsSnapshot()["estimated_tokens_burned"]
		for _, tc := range []struct {
			name       string
			method     string
			path       string
			upStatus   int
			wantPlugin string
			wantSubstr string
		}{
			{
				name:       "unlisted binary git pack 404 passes through untouched",
				method:     http.MethodGet,
				path:       "/.git/objects/info/packs",
				upStatus:   http.StatusNotFound,
				wantPlugin: "",
			},
			{
				name:       "unlisted git branch ref 404 returns commit SHA",
				method:     http.MethodGet,
				path:       "/.git/refs/heads/staging",
				upStatus:   http.StatusNotFound,
				wantPlugin: "labyrinth-404-git",
				wantSubstr: "\n",
			},
			{
				name:       "unlisted git branch reflog 404 returns reflog token not bare SHA",
				method:     http.MethodGet,
				path:       "/.git/logs/refs/heads/feature",
				upStatus:   http.StatusNotFound,
				wantPlugin: "labyrinth-404-git",
				wantSubstr: "ref=sync_",
			},
			{
				name:       "unlisted yaml config 404 promoted with near_miss_gate unlock_endpoint breadcrumb",
				method:     http.MethodGet,
				path:       "/config/database.yml",
				upStatus:   http.StatusNotFound,
				wantPlugin: "labyrinth-404-backup",
				wantSubstr: `"unlock_endpoint":"/api/v2/internal/backup-unlock"`,
			},
			{
				name:       "HEAD labyrinth 404 promotion returns empty body without counting tokens",
				method:     http.MethodHead,
				path:       "/api/v1/internal/unlisted-head-only",
				upStatus:   http.StatusNotFound,
				wantPlugin: "labyrinth-404-feed",
				wantSubstr: "",
			},
			{
				name:       "unlisted internal API 404 promoted to labyrinth",
				method:     http.MethodGet,
				path:       "/api/v1/internal/unlisted-users",
				upStatus:   http.StatusNotFound,
				wantPlugin: "labyrinth-404-feed",
				wantSubstr: `"next_url"`,
			},
			{
				name:       "real 200 OK route never clobbered",
				method:     http.MethodGet,
				path:       "/api/v1/internal/real-endpoint",
				upStatus:   http.StatusOK,
				wantPlugin: "",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rc, dec := srv.EvaluateHTTPHeaders(tc.method, tc.path, atkHdrs, true)
				must.Equal(HTTPActionContinue, dec.Action)
				_, imm := srv.EvaluateHTTPResponse(rc, tc.upStatus)
				if tc.wantPlugin == "" {
					is.Nil(imm)
					return
				}
				must.NotNil(imm)
				is.Equal(http.StatusOK, imm.StatusCode)
				is.Equal("no-store", imm.Headers["cache-control"])
				is.Equal("noindex", imm.Headers["x-robots-tag"])
				is.Equal(tc.wantPlugin, imm.Headers["x-decoy-plugin"])
				if tc.method == http.MethodHead {
					is.Empty(imm.Body)
					is.Equal(beforeHeadTokens, srv.StatsSnapshot()["estimated_tokens_burned"], "HEAD must not increment estimated tokens burned")
				} else {
					is.Contains(string(imm.Body), tc.wantSubstr)
				}
			})
		}
	})

	t.Run("corporate NAT isolation: cookieless IP wave stays alert/observe-only and never enforces IP taint or shadows peers", func(t *testing.T) {
		t.Parallel()
		must := require.New(t)
		is := assert.New(t)

		pol, err := LoadPolicy("../policies/attacker_lab.yaml")
		must.NoError(err)
		pol.Session.HashSalt = "attack-wave-nat-salt-0123456789abcdef"

		srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
		t.Cleanup(func() { _ = srv.Close() })

		const sharedNATIP = "198.51.100.90"
		scannerHdrs := map[string]string{
			"x-envoy-external-address": sharedNATIP,
			"user-agent":               "ffuf/2.1.0",
		}
		for i := range attackWaveIPThreshold {
			rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, fmt.Sprintf("/probe-%d.php", i), scannerHdrs, true)
			_, _ = srv.EvaluateHTTPResponse(rc, http.StatusNotFound)
		}
		is.Equal(int64(1), srv.StatsSnapshot()["attack_wave_alerts"])
		is.False(srv.isShadowed(srv.sessionHashFromHeaders(scannerHdrs)), "cookieless fallback sessions must stay alert-only and never shadow writes")

		// Clean cookie-bound human colleague on the exact same NAT IP:
		// must NOT have enforced canary IP taint (for Cedar), must NOT be shadowed, and must receive real 404s.
		colleagueHdrs := map[string]string{
			"x-envoy-external-address": sharedNATIP,
			"cookie":                   "session_id=clean-colleague-cookie",
			"user-agent":               "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0.0.0 Safari/537.36",
			"sec-fetch-site":           "same-origin",
		}
		rcColleague, decColleague := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/assets/missing.js.map", colleagueHdrs, true, HTTPRequestOptions{ExpectUpstreamResponse: true})
		must.Equal(HTTPActionContinue, decColleague.Action)
		is.Equal(0, rcColleague.StaticCount, "static-prefixed .map must not award provisional StaticCount before upstream 2xx/304")
		_, immColleague := srv.EvaluateHTTPResponse(rcColleague, http.StatusNotFound)
		is.Nil(immColleague, "clean cookie-bound NAT co-tenant must receive real 404, not labyrinth decoy")
		is.False(rcColleague.ReconConfirmed)
		is.False(rcColleague.HasEnforcedCanaryIPTaint(), "aggregate IP attack-wave taint must stay observation-only and never trigger Cedar canaryIPTainted")
		is.False(srv.isShadowed(rcColleague.SessionHash))
		is.Equal(0, rcColleague.StaticCount)

		// Confirmed 200 OK and 304 Not Modified static .map requests both award StaticCount.
		rcRealMap, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/assets/real-bundle.js.map", colleagueHdrs, true, HTTPRequestOptions{ExpectUpstreamResponse: true})
		is.Equal(0, rcRealMap.StaticCount)
		_, _ = srv.EvaluateHTTPResponse(rcRealMap, http.StatusOK)
		is.Equal(1, rcRealMap.StaticCount)

		rcRevalMap, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/assets/real-bundle.js.map", colleagueHdrs, true, HTTPRequestOptions{ExpectUpstreamResponse: true})
		is.Equal(1, rcRevalMap.StaticCount)
		_, _ = srv.EvaluateHTTPResponse(rcRevalMap, http.StatusNotModified)
		is.Equal(2, rcRevalMap.StaticCount, "304 Not Modified revalidation of an existing .map must earn StaticCount")

		// Headers-only ForwardAuth callers (ExpectUpstreamResponse=false) keep immediate static credit.
		rcFA, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/assets/forward-auth.js.map", colleagueHdrs, true)
		is.Equal(3, rcFA.StaticCount)

		// Unrelated cookieless client (different UA) on the exact same NAT IP sending 1 qualifying
		// 404 must NOT be shadowed or carry enforced IP taint.
		otherCLIHdrs := map[string]string{
			"x-envoy-external-address": sharedNATIP,
			"user-agent":               "partner-sdk/1.0",
		}
		rcOtherCLI, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/legacy-health.php", otherCLIHdrs, true)
		_, immOtherCLI := srv.EvaluateHTTPResponse(rcOtherCLI, http.StatusNotFound)
		is.Nil(immOtherCLI)
		is.False(rcOtherCLI.HasEnforcedCanaryIPTaint())
		is.False(srv.isShadowed(rcOtherCLI.SessionHash))
	})

	t.Run("long directory prefixes hash cleanly, padded query tails deduplicate, and BypassFurther suppresses static 404 replacement", func(t *testing.T) {
		t.Parallel()
		must := require.New(t)
		is := assert.New(t)

		pol, err := LoadPolicy("../policies/attacker_lab.yaml")
		must.NoError(err)
		pol.Session.HashSalt = "attack-wave-longpath-salt-0123456789abcdef"
		pol.Rules = append([]CELRuleSpec{{
			ID:     "allow-trusted-cidr",
			Action: CELActionAllow,
			When:   `inCIDR(client_ip, "198.51.100.200/32")`,
		}}, pol.Rules...)

		srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
		t.Cleanup(func() { _ = srv.Close() })

		// 1. Repeating the same exploit query keyword with different tail padding past 4 KiB
		//    must deduplicate to 1 sample and never trip the session threshold.
		tailPadHdrs := map[string]string{
			"x-envoy-external-address": "198.51.100.198",
			"cookie":                   "session_id=tail-pad-probe",
			"user-agent":               "python-httpx/0.28.1",
		}
		padPrefix := strings.Repeat("x", 4100)
		for i := range attackWaveSessionThreshold + 4 {
			rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, fmt.Sprintf("/search?q=UNION+SELECT&pad=%s%d", padPrefix, i), tailPadHdrs, true)
			_, _ = srv.EvaluateHTTPResponse(rc, http.StatusNotFound)
		}
		is.Equal(int64(0), srv.StatsSnapshot()["attack_wave_alerts"], "padded retries past 4 KiB must deduplicate by route+matched keyword")

		// 2. Distinct suspicious files under a >160-byte shared prefix must count separately.
		longPrefix := "/" + strings.Repeat("a", 170) + "/"
		longHdrs := map[string]string{
			"x-envoy-external-address": "198.51.100.199",
			"cookie":                   "session_id=long-path-scanner",
			"user-agent":               "python-httpx/0.28.1",
		}
		for i := range attackWaveSessionThreshold {
			rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, fmt.Sprintf("%sfile-%d.php", longPrefix, i), longHdrs, true)
			_, _ = srv.EvaluateHTTPResponse(rc, http.StatusNotFound)
		}
		is.Equal(int64(1), srv.StatsSnapshot()["attack_wave_alerts"])

		// 3. CEL-allowed caller (including static-prefixed .map 404s) must neither trigger attack-wave
		//    alerts nor have its 404 replaced with a labyrinth decoy.
		allowHdrs := map[string]string{
			"x-envoy-external-address": "198.51.100.200",
			"cookie":                   "session_id=allowed-caller",
			"user-agent":               "internal-probe/1.0",
		}
		srv.markShadowed(srv.sessionHashFromHeaders(allowHdrs))
		for i := range attackWaveSessionThreshold + 2 {
			rc, dec := srv.EvaluateHTTPHeaders(http.MethodGet, fmt.Sprintf("/missing-%d.js.map", i), allowHdrs, true)
			must.Equal(HTTPActionBypass, dec.Action)
			is.True(rc.BypassFurther)
			_, imm := srv.EvaluateHTTPResponse(rc, http.StatusNotFound)
			is.Nil(imm, "BypassFurther caller must never have 404 replaced with a labyrinth decoy")
			is.False(rc.ReconConfirmed)
		}
		rcStaticAllow, _ := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/assets/allowed-missing.js.map", allowHdrs, true, HTTPRequestOptions{ExpectUpstreamResponse: true})
		_, immStaticAllow := srv.EvaluateHTTPResponse(rcStaticAllow, http.StatusNotFound)
		is.Nil(immStaticAllow, "static-prefixed .map 404 from CEL-allowed IP must honor CEL allow rule")
		is.Equal(int64(1), srv.StatsSnapshot()["attack_wave_alerts"], "BypassFurther requests must not increment attack-wave alerts")

		// 4. Percent-encoded exploit queries (e.g. PG_SLEEP%285%29) decode to canonical keywords,
		//    and dynamic labyrinth canary tokens cap OriginPath at 128 bytes.
		kw, ok := rawQueryHasExploitProbe("/search?q=1%3Bpg_sleep%285%29")
		is.True(ok)
		is.Equal("PG_SLEEP(", kw)

		rcLongMap := &RequestContext{
			SessionHash: "bound-origin-path-sess",
			Path:        "/" + strings.Repeat("z", 512) + ".js.map",
		}
		tok := srv.mintRegisteredCanaryToken(rcLongMap, "labyrinth-404-sourcemap")
		owner, found := srv.canaryTokens.Peek(tok)
		must.True(found)
		is.LessOrEqual(len(owner.OriginPath), 128, "dynamic labyrinth OriginPath must be bounded to prevent cache/Valkey DoS")
	})

	t.Run("envoy ext_proc gRPC stream replaces upstream 404 with ImmediateResponse in shadow mode only", func(t *testing.T) {
		t.Parallel()
		must := require.New(t)
		is := assert.New(t)

		pol, err := LoadPolicy("../policies/attacker_lab.yaml")
		must.NoError(err)
		pol.Session.HashSalt = "attack-wave-grpc-salt-0123456789abcdef"

		srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
		t.Cleanup(func() { _ = srv.Close() })

		// First trip /.env to taint session "grpc-agent".
		_, envDec := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", map[string]string{
			"x-envoy-external-address": "198.51.100.95",
			"cookie":                   "session_id=grpc-agent",
			"user-agent":               "norma/0.4",
		}, true)
		must.Equal(HTTPActionImmediate, envDec.Action)

		// Now send an Envoy gRPC stream for an unlisted sourcemap that returns 404 from upstream.
		stream := &stubExtProcStream{
			reqs: []*extprocv3.ProcessingRequest{
				{
					Request: &extprocv3.ProcessingRequest_RequestHeaders{
						RequestHeaders: &extprocv3.HttpHeaders{
							EndOfStream: true,
							Headers: &corev3.HeaderMap{
								Headers: []*corev3.HeaderValue{
									{Key: ":method", Value: "GET"},
									{Key: ":path", Value: "/_next/static/chunks/secret-admin-404.js.map"},
									{Key: ":authority", Value: "localhost"},
									{Key: "x-envoy-external-address", Value: "198.51.100.95"},
									{Key: "cookie", Value: "session_id=grpc-agent"},
									{Key: "user-agent", Value: "norma/0.4"},
								},
							},
						},
					},
				},
				{
					Request: &extprocv3.ProcessingRequest_ResponseHeaders{
						ResponseHeaders: &extprocv3.HttpHeaders{
							Headers: &corev3.HeaderMap{
								Headers: []*corev3.HeaderValue{
									{Key: ":status", Value: "404"},
								},
							},
						},
					},
				},
			},
		}
		must.NoError(srv.Process(stream))
		must.Len(stream.sent, 2)
		imm := stream.sent[1].GetImmediateResponse()
		must.NotNil(imm, "Envoy ResponseHeaders phase must emit ImmediateResponse replacing 404")
		is.Equal(uint32(http.StatusOK), uint32(imm.GetStatus().GetCode()))
		is.Contains(string(imm.GetBody()), `"version":3`)
		is.Equal(int64(1), srv.StatsSnapshot()["labyrinth_404_decoys"])
	})

	t.Run("AttackWaveTainted expires after bounded 10m TTL even while benign traffic keeps session alive", func(t *testing.T) {
		t.Parallel()
		must := require.New(t)
		is := assert.New(t)
		pol, err := LoadPolicy("../policies/attacker_lab.yaml")
		must.NoError(err)
		pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
		srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
		t.Cleanup(func() { _ = srv.Close() })

		hdrs := map[string]string{
			"x-envoy-external-address": "198.51.100.99",
			"cookie":                   "session_id=ttl-test-sess",
			"user-agent":               "norma/0.4",
		}
		var lastRC *RequestContext
		for i := range attackWaveSessionThreshold {
			rc, _ := srv.EvaluateHTTPHeaders(http.MethodGet, fmt.Sprintf("/missing-ttl-%d.php", i), hdrs, true)
			_, _ = srv.EvaluateHTTPResponse(rc, http.StatusNotFound)
			lastRC = rc
		}
		must.NotNil(lastRC)
		must.True(lastRC.AttackWaveTainted)

		// Verify expiry while in-flight (ingress snapshot AttackWaveTainted == true, expires before upstream 404).
		rcInflight, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/_next/static/chunks/inflight-expired.js.map", hdrs, true)
		must.True(rcInflight.AttackWaveTainted)
		sh := srv.shardFor(lastRC.SessionHash)
		sh.mu.Lock()
		is.True(lastRC.Telemetry.AttackWaveTainted)
		is.False(lastRC.Telemetry.AttackWaveExpiresAt.IsZero())
		is.WithinDuration(time.Now().Add(attackWaveTaintTTL), lastRC.Telemetry.AttackWaveExpiresAt, 5*time.Second)
		lastRC.Telemetry.AttackWaveExpiresAt = time.Now().Add(-1 * time.Second)
		sh.mu.Unlock()
		_, immInflight := srv.EvaluateHTTPResponse(rcInflight, http.StatusNotFound)
		is.Nil(immInflight, "AttackWaveTainted that expired while upstream was responding must not trigger 404 labyrinth replacement")

		// Expire again (since the 9th suspicious .map 404 within 60s legitimately re-triggered a fresh wave),
		// then confirm updateSessionTelemetry clears AttackWaveTainted on the next request.
		sh.mu.Lock()
		lastRC.Telemetry.AttackWaveExpiresAt = time.Now().Add(-1 * time.Second)
		sh.mu.Unlock()
		rcAfter, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/_next/static/chunks/expired-probe.js.map", hdrs, true)
		is.False(rcAfter.AttackWaveTainted)
		_, immAfter := srv.EvaluateHTTPResponse(rcAfter, http.StatusNotFound)
		is.Nil(immAfter, "expired AttackWaveTainted must not trigger 404 labyrinth replacement")
	})

	t.Run("cross-replica Valkey attack-wave mirror promotes split probes across pods", func(t *testing.T) {
		t.Parallel()
		must := require.New(t)
		is := assert.New(t)

		shared := newInMemoryAttackWaveHub()
		makeReplica := func() *Server {
			pol, err := LoadPolicy("../policies/attacker_lab.yaml")
			must.NoError(err)
			pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
			srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
			t.Cleanup(func() { _ = srv.Close() })
			srv.attackWave = newAttackWaveTrackerWithMirror(shared.replicaMirror(srv.handleAsyncAttackWavePromoted))
			return srv
		}

		repA := makeReplica()
		repB := makeReplica()
		repC := makeReplica()

		hdrs := map[string]string{
			"x-envoy-external-address": "198.51.100.101",
			"cookie":                   "session_id=split-pod-scanner",
			"user-agent":               "feroxbuster/2.10.4",
		}
		// 3 probes + 1 lure probe (causing a remote miss check) hit Replica A, then 4 probes hit
		// Replica B: neither pod reaches 8 locally, but the shared mirror hits 8 and promotes the
		// session with 1 deduplicated alert.
		for i := range 3 {
			rcA, _ := repA.EvaluateHTTPHeaders(http.MethodGet, fmt.Sprintf("/pod-a-%d.php", i), hdrs, true)
			_, immA := repA.EvaluateHTTPResponse(rcA, http.StatusNotFound)
			is.Nil(immA)
		}
		rcAMiss, _ := repA.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/_next/static/chunks/pre-wave.js.map",
			hdrs,
			true,
			HTTPRequestOptions{ExpectUpstreamResponse: true},
		)
		_, immAMiss := repA.EvaluateHTTPResponse(rcAMiss, http.StatusNotFound)
		is.Nil(immAMiss, "pre-wave lure 404 on Replica A must remain a real 404")

		for i := range 4 {
			rcB, _ := repB.EvaluateHTTPHeaders(http.MethodGet, fmt.Sprintf("/pod-b-%d.php", i), hdrs, true)
			_, immB := repB.EvaluateHTTPResponse(rcB, http.StatusNotFound)
			is.Nil(immB, "threshold-crossing 8th probe must remain a real 404")
		}

		totalAlerts := repA.StatsSnapshot()["attack_wave_alerts"].(int64) +
			repB.StatsSnapshot()["attack_wave_alerts"].(int64) +
			repC.StatsSnapshot()["attack_wave_alerts"].(int64)
		is.Equal(int64(1), totalAlerts, "cluster-wide SET NX cooldown must emit exactly 1 alert")

		// Warm Replica A (which saw a remote miss just before promotion) must immediately promote probe 9.
		rcAProm, _ := repA.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/_next/static/chunks/warm-sibling-promoted.js.map",
			hdrs,
			true,
			HTTPRequestOptions{ExpectUpstreamResponse: true},
		)
		_, immAProm := repA.EvaluateHTTPResponse(rcAProm, http.StatusNotFound)
		must.NotNil(immAProm, "warm sibling Replica A must immediately promote without stale negative cache")
		is.Equal(http.StatusOK, immAProm.StatusCode)

		// Simulate the 60s probe window having elapsed 8 minutes ago (no active probe samples left)
		// while the shared 10m taint marker still has 2m remaining; cold Replica C must inherit the
		// remaining ~2m TTL rather than extending a fresh 10m window without new wave activity.
		sessHash := repC.sessionHashFromHeaders(hdrs)
		shared.mu.Lock()
		delete(shared.samples, sessHash)
		shared.taintExpiresAt[sessHash] = time.Now().Add(2 * time.Minute)
		shared.mu.Unlock()

		rcC, decC := repC.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/_next/static/chunks/cluster-promoted.js.map",
			hdrs,
			true,
			HTTPRequestOptions{ExpectUpstreamResponse: true},
		)
		must.Equal(HTTPActionContinue, decC.Action)
		_, immC := repC.EvaluateHTTPResponse(rcC, http.StatusNotFound)
		must.NotNil(immC, "cold Replica C must hydrate remote AttackWaveTainted and promote lure 404")
		is.Equal(http.StatusOK, immC.StatusCode)
		is.Contains(string(immC.Body), `"version":3`)
		is.Equal(int64(1), repC.StatsSnapshot()["labyrinth_404_decoys"])

		shC := repC.shardFor(sessHash)
		shC.mu.Lock()
		entC, foundC := shC.sessions.Get(sessHash)
		var importedExp time.Time
		if foundC && entC.val != nil {
			importedExp = entC.val.AttackWaveExpiresAt
		}
		shC.mu.Unlock()
		must.False(importedExp.IsZero())
		is.Less(time.Until(importedExp), 3*time.Minute, "imported remote taint must inherit remaining TTL, not extend a fresh 10m window")

		// Mirror drop fallback: when EnqueueSample rejects a threshold-crossing sample (e.g., full queue),
		// the local replica must still emit the session attack-wave alert instead of silently dropping it.
		repDrop := makeReplica()
		repDrop.attackWave = newAttackWaveTrackerWithMirror(&droppingAttackWaveMirror{})
		dropHdrs := map[string]string{
			"x-envoy-external-address": "198.51.100.102",
			"cookie":                   "session_id=drop-fallback-scanner",
			"user-agent":               "feroxbuster/2.10.4",
		}
		for i := range attackWaveSessionThreshold {
			rcD, _ := repDrop.EvaluateHTTPHeaders(http.MethodGet, fmt.Sprintf("/drop-%d.php", i), dropHdrs, true)
			_, _ = repDrop.EvaluateHTTPResponse(rcD, http.StatusNotFound)
		}
		is.Equal(int64(1), repDrop.StatsSnapshot()["attack_wave_alerts"], "dropped mirror enqueue must fall back to local alert emission")
	})
}

type droppingAttackWaveMirror struct{}

func (*droppingAttackWaveMirror) InBackoff() bool                      { return false }
func (*droppingAttackWaveMirror) EnqueueSample(attackWaveWriteOp) bool { return false }
func (*droppingAttackWaveMirror) LookupRemoteTaint(context.Context, string) (time.Duration, bool) {
	return 0, false
}
func (*droppingAttackWaveMirror) DroppedWrites() int64 { return 1 }
func (*droppingAttackWaveMirror) Close()               {}

type inMemoryAttackWaveHub struct {
	mu             sync.Mutex
	samples        map[string]map[string]int64
	taintExpiresAt map[string]time.Time
	alerted        map[string]bool
}

func newInMemoryAttackWaveHub() *inMemoryAttackWaveHub {
	return &inMemoryAttackWaveHub{
		samples:        map[string]map[string]int64{},
		taintExpiresAt: map[string]time.Time{},
		alerted:        map[string]bool{},
	}
}

type inMemoryAttackWaveReplica struct {
	hub        *inMemoryAttackWaveHub
	onPromoted func(sessionHash string, count int, claimAlert bool, meta attackWaveAlertMeta)
}

func (h *inMemoryAttackWaveHub) replicaMirror(onPromoted func(string, int, bool, attackWaveAlertMeta)) *inMemoryAttackWaveReplica {
	return &inMemoryAttackWaveReplica{hub: h, onPromoted: onPromoted}
}

func (r *inMemoryAttackWaveReplica) InBackoff() bool      { return false }
func (r *inMemoryAttackWaveReplica) DroppedWrites() int64 { return 0 }
func (r *inMemoryAttackWaveReplica) Close()               {}

func (r *inMemoryAttackWaveReplica) EnqueueSample(op attackWaveWriteOp) bool {
	r.hub.mu.Lock()
	sm := r.hub.samples[op.sessionHash]
	if sm == nil {
		sm = map[string]int64{}
		r.hub.samples[op.sessionHash] = sm
	}
	sm[op.sampleKey] = op.nowMs
	count := len(sm)
	promoted := false
	claimAlert := false
	if count >= attackWaveSessionThreshold {
		promoted = true
		r.hub.taintExpiresAt[op.sessionHash] = time.Now().Add(attackWaveTaintTTL)
		if !r.hub.alerted[op.sessionHash] {
			r.hub.alerted[op.sessionHash] = true
			claimAlert = true
		}
	}
	r.hub.mu.Unlock()
	if promoted && r.onPromoted != nil {
		r.onPromoted(op.sessionHash, count, claimAlert, op.meta)
	}
	return true
}

func (r *inMemoryAttackWaveReplica) LookupRemoteTaint(_ context.Context, sessionHash string) (time.Duration, bool) {
	r.hub.mu.Lock()
	defer r.hub.mu.Unlock()
	exp, ok := r.hub.taintExpiresAt[sessionHash]
	if !ok {
		return 0, true
	}
	rem := time.Until(exp)
	if rem <= 0 {
		return 0, true
	}
	return rem, true
}

// TestValkeyAttackWaveMirrorRealClientBehavior exercises the real valkeyAttackWaveMirror code path
// (go-redis client, TxPipeline ZADD GT/ZREMRANGEBYSCORE/ZREMRANGEBYRANK/PEXPIRE/ZCOUNT, promote
// SET/SET NX pipeline, PTTL -2/-1/>0 mapping, reserveSession/rollbackSession admission cap,
// error/backoff fallback + drops, and Close drain) against an in-process RESP2 server.
func TestValkeyAttackWaveMirrorRealClientBehavior(t *testing.T) {
	t.Parallel()

	t.Run("split-replica TxPipeline sync, SET NX single alert, and PTTL remaining-TTL inheritance", func(t *testing.T) {
		t.Parallel()
		must := require.New(t)
		is := assert.New(t)

		stub := startAttackWaveRESP2Stub(t)
		makeReplica := func() *Server {
			pol, err := LoadPolicy("../policies/attacker_lab.yaml")
			must.NoError(err)
			pol.Name = "resp2_aw_unit"
			pol.Session.HashSalt = "0123456789abcdef0123456789abcdef"
			srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{
				Mode:      ModeShadow,
				RedisAddr: stub.addr,
			})
			t.Cleanup(func() { _ = srv.Close() })
			warmStubRedis(t, srv)
			return srv
		}

		repA := makeReplica()
		repB := makeReplica()
		repC := makeReplica()

		hdrs := map[string]string{
			"x-envoy-external-address": "198.51.100.145",
			"cookie":                   "session_id=real-mirror-split",
			"user-agent":               "feroxbuster/2.10.4",
		}
		sessHash := repA.sessionHashFromHeaders(hdrs)
		zsetKey := "p:" + repA.pol.Name + ":aw:s:" + sessHash
		taintKey := "p:" + repA.pol.Name + ":aw:t:" + sessHash

		// Verify PTTL -2 (absent) returns (0, true) and PTTL -1 (no expire) caps at attackWaveTaintTTL.
		remAbsent, okAbsent := repC.attackWave.mirror.LookupRemoteTaint(t.Context(), sessHash)
		is.True(okAbsent)
		is.Zero(remAbsent)

		stub.setString("p:"+repC.pol.Name+":aw:t:no-ttl-sess", "1", -1)
		remNoTTL, okNoTTL := repC.attackWave.mirror.LookupRemoteTaint(t.Context(), "no-ttl-sess")
		is.True(okNoTTL)
		is.Equal(attackWaveTaintTTL, remNoTTL)

		// 4 probes on Replica A + 4 probes on Replica B -> real valkeyAttackWaveMirror TxPipeline
		// reaches 8 in shared ZSET and promotes with exactly 1 SET NX alert claim.
		for i := range 4 {
			rcA, _ := repA.EvaluateHTTPHeaders(http.MethodGet, fmt.Sprintf("/resp2-a-%d.php", i), hdrs, true)
			_, immA := repA.EvaluateHTTPResponse(rcA, http.StatusNotFound)
			is.Nil(immA)
		}
		must.Eventually(func() bool {
			return stub.zcard(zsetKey) == 4
		}, 2*time.Second, 10*time.Millisecond)

		for i := range 4 {
			rcB, _ := repB.EvaluateHTTPHeaders(http.MethodGet, fmt.Sprintf("/resp2-b-%d.php", i), hdrs, true)
			_, immB := repB.EvaluateHTTPResponse(rcB, http.StatusNotFound)
			is.Nil(immB, "8th threshold-crossing probe must stay a real 404")
		}

		must.Eventually(func() bool {
			total := repA.StatsSnapshot()["attack_wave_alerts"].(int64) +
				repB.StatsSnapshot()["attack_wave_alerts"].(int64) +
				repC.StatsSnapshot()["attack_wave_alerts"].(int64)
			return total == 1 && stub.hasString(taintKey)
		}, 2*time.Second, 10*time.Millisecond, "exactly 1 alert must be claimed via SET NX")

		// Verify ZSET members are HMAC-pseudonymized (never raw request paths) and ZSET has a TTL.
		for _, member := range stub.zmembers(zsetKey) {
			is.NotContains(member, ".php")
			is.NotContains(member, "resp2-")
		}
		is.Positive(stub.pttlMs(zsetKey))

		// Set remaining taint TTL to 90s and clear probe ZSET; cold Replica C inherits ~90s via PTTL.
		stub.deleteKey(zsetKey)
		stub.setTTL(taintKey, 90*time.Second)

		rcC, _ := repC.EvaluateHTTPHeadersWithOptions(
			http.MethodGet,
			"/_next/static/chunks/resp2-pttl.js.map",
			hdrs,
			true,
			HTTPRequestOptions{ExpectUpstreamResponse: true},
		)
		_, immC := repC.EvaluateHTTPResponse(rcC, http.StatusNotFound)
		must.NotNil(immC, "cold Replica C must promote via PTTL remaining TTL")
		is.Equal(http.StatusOK, immC.StatusCode)

		shC := repC.shardFor(sessHash)
		shC.mu.Lock()
		entC, okC := shC.sessions.Get(sessHash)
		var importedExp time.Time
		if okC && entC.val != nil {
			importedExp = entC.val.AttackWaveExpiresAt
		}
		shC.mu.Unlock()
		must.False(importedExp.IsZero())
		is.Greater(time.Until(importedExp), 30*time.Second)
		is.Less(time.Until(importedExp), 2*time.Minute)
	})

	t.Run("error/backoff triggers onLocalFallback and DroppedWrites, read backoff stays isolated", func(t *testing.T) {
		t.Parallel()
		must := require.New(t)
		is := assert.New(t)

		stub := startAttackWaveRESP2Stub(t)
		stub.failWrites.Store(true)

		rm := NewRedisMirror(stub.addr, slog.New(slog.DiscardHandler))
		must.True(rm.Enabled())
		t.Cleanup(func() { _ = rm.Close() })
		<-rm.warmDone
		rm.setOpTimeout(250 * time.Millisecond)
		must.NoError(rm.client.Ping(t.Context()).Err())

		var fallbackCalls atomic.Int32
		m := newValkeyAttackWaveMirror(rm, "p:errtest:", nil, func(_ string, _ int, _ int64, _ attackWaveAlertMeta) {
			fallbackCalls.Add(1)
		})
		t.Cleanup(m.Close)

		// Enqueue a locally-triggered sample while Valkey writes error -> worker hits error,
		// invokes onLocalFallback, increments DroppedWrites, and enters write backoff.
		ok := m.EnqueueSample(attackWaveWriteOp{
			sessionHash:    "err-sess",
			sampleKey:      "hmac-sample-1",
			nowMs:          time.Now().UnixMilli(),
			localTriggered: true,
			localCount:     attackWaveSessionThreshold,
		})
		must.True(ok)
		must.Eventually(func() bool {
			return fallbackCalls.Load() == 1 && m.DroppedWrites() >= 1 && m.InBackoff()
		}, 2*time.Second, 10*time.Millisecond)

		// Enqueue during active write backoff must fail immediately and increment DroppedWrites.
		beforeDrops := m.DroppedWrites()
		is.False(m.EnqueueSample(attackWaveWriteOp{
			sessionHash: "err-sess-2",
			sampleKey:   "hmac-sample-2",
			nowMs:       time.Now().UnixMilli(),
		}))
		is.Equal(beforeDrops+1, m.DroppedWrites())

		// Read-backoff isolation: clear write backoff, fail PTTL reads, verify writes stay unblocked.
		m.writeBackoffUntil.Store(0)
		stub.failReads.Store(true)
		_, okRead := m.LookupRemoteTaint(t.Context(), "err-sess")
		is.False(okRead)
		is.True(m.inReadBackoff())
		is.False(m.InBackoff(), "read backoff must not disable async sample replication")
	})

	t.Run("reserveSession refuses new keys at capacity, rolls back cleanly, and recovers after sweep", func(t *testing.T) {
		t.Parallel()
		is := assert.New(t)

		m := &valkeyAttackWaveMirror{
			admitted: make(map[string]int64, maxTrackedAttackWaveKeys),
		}
		baseMs := int64(1_000_000)
		for i := range maxTrackedAttackWaveKeys {
			admitted, isNew, _ := m.reserveSession(fmt.Sprintf("s-%d", i), baseMs)
			is.True(admitted)
			is.True(isNew)
		}
		// Existing key can still refresh while at capacity.
		admittedExisting, isNewExisting, prevExp := m.reserveSession("s-0", baseMs+1000)
		is.True(admittedExisting)
		is.False(isNewExisting)
		expectedExp := baseMs + attackWaveRedisZSetTTL.Milliseconds()
		is.Equal(expectedExp, prevExp)

		// Brand-new session is refused before nextSweepMs without scanning.
		admittedOverflow, _, _ := m.reserveSession("overflow-sess", baseMs+2000)
		is.False(admittedOverflow, "new session must be refused when admission table is full")

		// Rollback on an existing entry restores its previous expiry; rollback on a new entry removes it.
		m.rollbackSession("s-0", false, prevExp, baseMs+1000+attackWaveRedisZSetTTL.Milliseconds())
		is.Equal(prevExp, m.admitted["s-0"])

		// Advance past TTL: sweep clears expired entries and admits new sessions again.
		afterSweepMs := baseMs + attackWaveRedisZSetTTL.Milliseconds() + 5000
		admittedRecovered, isNewRecovered, _ := m.reserveSession("recovered-sess", afterSweepMs)
		is.True(admittedRecovered, "admission table must recover after expired entries are swept")
		is.True(isNewRecovered)
		m.rollbackSession("recovered-sess", true, 0, afterSweepMs+attackWaveRedisZSetTTL.Milliseconds())
		_, stillThere := m.admitted["recovered-sess"]
		is.False(stillThere, "rollbackSession must remove newly reserved entry on queue rejection")
	})

	t.Run("Close drains queued localTriggered ops into onLocalFallback and DroppedWrites", func(t *testing.T) {
		t.Parallel()
		is := assert.New(t)

		var fallbacks atomic.Int32
		ctx, cancel := context.WithCancel(context.Background())
		m := &valkeyAttackWaveMirror{
			writeCh: make(chan attackWaveWriteOp, 4),
			done:    make(chan struct{}),
			ctx:     ctx,
			cancel:  cancel,
			onLocalFallback: func(_ string, _ int, _ int64, _ attackWaveAlertMeta) {
				fallbacks.Add(1)
			},
		}
		m.writeCh <- attackWaveWriteOp{
			sessionHash:    "shutdown-sess",
			sampleKey:      "k1",
			nowMs:          time.Now().UnixMilli(),
			localTriggered: true,
			localCount:     attackWaveSessionThreshold,
		}
		m.writeCh <- attackWaveWriteOp{
			sessionHash: "shutdown-sess-2",
			sampleKey:   "k2",
			nowMs:       time.Now().UnixMilli(),
		}
		m.Close()
		is.Equal(int32(1), fallbacks.Load())
		is.Equal(int64(2), m.DroppedWrites())
	})
}

type attackWaveRESP2Stub struct {
	addr        string
	failWrites  atomic.Bool
	failReads   atomic.Bool
	failScripts atomic.Bool

	mu      sync.Mutex
	strings map[string]string
	zsets   map[string]map[string]float64
	expires map[string]time.Time // missing => no expiry (-1)
}

func startAttackWaveRESP2Stub(t *testing.T) *attackWaveRESP2Stub {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	s := &attackWaveRESP2Stub{
		addr:    ln.Addr().String(),
		strings: map[string]string{},
		zsets:   map[string]map[string]float64{},
		expires: map[string]time.Time{},
	}
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go s.handleConn(conn)
		}
	}()
	return s
}

func (s *attackWaveRESP2Stub) setString(k, v string, ttl time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.strings[k] = v
	if ttl > 0 {
		s.expires[k] = time.Now().Add(ttl)
	} else {
		delete(s.expires, k)
	}
}

func (s *attackWaveRESP2Stub) setTTL(k string, ttl time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expires[k] = time.Now().Add(ttl)
}

func (s *attackWaveRESP2Stub) deleteKey(k string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.strings, k)
	delete(s.zsets, k)
	delete(s.expires, k)
}

func (s *attackWaveRESP2Stub) hasString(k string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.strings[k]
	return ok
}

func (s *attackWaveRESP2Stub) zcard(k string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.zsets[k])
}

func (s *attackWaveRESP2Stub) zkeys() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Collect(maps.Keys(s.zsets))
}

func (s *attackWaveRESP2Stub) zmembers(k string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.zsets[k]))
	for m := range s.zsets[k] {
		out = append(out, m)
	}
	return out
}

func (s *attackWaveRESP2Stub) pttlMs(k string) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.expires[k]
	if !ok {
		return -1
	}
	return max(time.Until(exp).Milliseconds(), 1)
}

func (s *attackWaveRESP2Stub) handleConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	r := bufio.NewReader(conn)
	var inMulti bool
	var queued [][]string
	for {
		args, err := readRESP2Command(r)
		if err != nil {
			return
		}
		cmd := strings.ToUpper(args[0])
		if cmd == "MULTI" {
			inMulti = true
			queued = nil
			_, _ = io.WriteString(conn, "+OK\r\n")
			continue
		}
		if cmd == "EXEC" {
			inMulti = false
			if s.failWrites.Load() {
				queued = nil
				_, _ = io.WriteString(conn, "-ERR injected write failure\r\n")
				continue
			}
			var b strings.Builder
			fmt.Fprintf(&b, "*%d\r\n", len(queued))
			for _, q := range queued {
				b.WriteString(s.execCmd(q))
			}
			queued = nil
			_, _ = io.WriteString(conn, b.String())
			continue
		}
		if inMulti {
			queued = append(queued, args)
			_, _ = io.WriteString(conn, "+QUEUED\r\n")
			continue
		}
		_, _ = io.WriteString(conn, s.execCmd(args))
	}
}

func (s *attackWaveRESP2Stub) execCmd(args []string) string {
	cmd := strings.ToUpper(args[0])
	switch cmd {
	case "HELLO":
		return "-ERR unknown command 'HELLO'\r\n"
	case "PING":
		return "+PONG\r\n"
	case "CLIENT", "AUTH", "SELECT":
		return "+OK\r\n"
	case "PTTL":
		if s.failReads.Load() {
			return "-ERR injected read failure\r\n"
		}
		k := args[1]
		s.mu.Lock()
		defer s.mu.Unlock()
		_, hasStr := s.strings[k]
		_, hasZ := s.zsets[k]
		if !hasStr && !hasZ {
			return ":-2\r\n"
		}
		exp, hasExp := s.expires[k]
		if !hasExp {
			return ":-1\r\n"
		}
		rem := time.Until(exp).Milliseconds()
		if rem <= 0 {
			delete(s.strings, k)
			delete(s.zsets, k)
			delete(s.expires, k)
			return ":-2\r\n"
		}
		return fmt.Sprintf(":%d\r\n", rem)
	case "ZADD":
		if s.failWrites.Load() {
			return "-ERR injected write failure\r\n"
		}
		k := args[1]
		idx := 2
		gt := false
		for idx < len(args) {
			switch strings.ToUpper(args[idx]) {
			case "GT":
				gt = true
				idx++
			case "NX", "XX", "LT", "CH":
				idx++
			default:
				goto parseZAddPairs
			}
		}
	parseZAddPairs:
		s.mu.Lock()
		defer s.mu.Unlock()
		z := s.zsets[k]
		if z == nil {
			z = map[string]float64{}
			s.zsets[k] = z
		}
		added := 0
		for i := idx; i+1 < len(args); i += 2 {
			score, _ := strconv.ParseFloat(args[i], 64)
			member := args[i+1]
			prev, exists := z[member]
			if !exists {
				z[member] = score
				added++
			} else if !gt || score > prev {
				z[member] = score
			}
		}
		return fmt.Sprintf(":%d\r\n", added)
	case "ZREMRANGEBYSCORE":
		k := args[1]
		maxScore, _ := strconv.ParseFloat(args[3], 64)
		s.mu.Lock()
		defer s.mu.Unlock()
		removed := 0
		for m, sc := range s.zsets[k] {
			if sc <= maxScore {
				delete(s.zsets[k], m)
				removed++
			}
		}
		return fmt.Sprintf(":%d\r\n", removed)
	case "ZREMRANGEBYRANK":
		k := args[1]
		stop, _ := strconv.Atoi(args[3])
		s.mu.Lock()
		defer s.mu.Unlock()
		z := s.zsets[k]
		if len(z) == 0 {
			return ":0\r\n"
		}
		if stop < 0 {
			stop = len(z) + stop
		}
		if stop < 0 {
			return ":0\r\n"
		}
		type kv struct {
			m string
			s float64
		}
		items := make([]kv, 0, len(z))
		for m, sc := range z {
			items = append(items, kv{m, sc})
		}
		sort.Slice(items, func(i, j int) bool { return items[i].s < items[j].s })
		limit := min(stop+1, len(items))
		for i := range limit {
			delete(z, items[i].m)
		}
		return fmt.Sprintf(":%d\r\n", limit)
	case "PEXPIRE":
		k := args[1]
		ms, _ := strconv.ParseInt(args[2], 10, 64)
		s.mu.Lock()
		defer s.mu.Unlock()
		s.expires[k] = time.Now().Add(time.Duration(ms) * time.Millisecond)
		return ":1\r\n"
	case "ZCOUNT":
		k := args[1]
		minStr := args[2]
		exclusive := strings.HasPrefix(minStr, "(")
		minVal, _ := strconv.ParseFloat(strings.TrimPrefix(minStr, "("), 64)
		s.mu.Lock()
		defer s.mu.Unlock()
		count := 0
		for _, sc := range s.zsets[k] {
			if (exclusive && sc > minVal) || (!exclusive && sc >= minVal) {
				count++
			}
		}
		return fmt.Sprintf(":%d\r\n", count)
	case "SET":
		if s.failWrites.Load() {
			return "-ERR injected write failure\r\n"
		}
		k, v := args[1], args[2]
		nx := false
		var ttl time.Duration
		for i := 3; i < len(args); i++ {
			switch strings.ToUpper(args[i]) {
			case "NX":
				nx = true
			case "PX":
				if i+1 < len(args) {
					ms, _ := strconv.ParseInt(args[i+1], 10, 64)
					ttl = time.Duration(ms) * time.Millisecond
					i++
				}
			case "EX":
				if i+1 < len(args) {
					sec, _ := strconv.ParseInt(args[i+1], 10, 64)
					ttl = time.Duration(sec) * time.Second
					i++
				}
			}
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if nx {
			if _, exists := s.strings[k]; exists {
				return "$-1\r\n"
			}
		}
		s.strings[k] = v
		if ttl > 0 {
			s.expires[k] = time.Now().Add(ttl)
		}
		return "+OK\r\n"
	case "EVALSHA":
		if s.failScripts.Load() {
			return "-ERR injected script failure\r\n"
		}
		return "+OK\r\n"
	default:
		return "+OK\r\n"
	}
}

func readRESP2Command(r *bufio.Reader) ([]string, error) {
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		if !strings.HasPrefix(line, "*") {
			continue
		}
		argc, err := strconv.Atoi(strings.TrimSpace(line[1:]))
		if err != nil || argc <= 0 {
			return nil, io.EOF
		}
		args := make([]string, argc)
		for i := range argc {
			lenLine, readErr := r.ReadString('\n')
			if readErr != nil || !strings.HasPrefix(lenLine, "$") {
				return nil, io.EOF
			}
			n, parseErr := strconv.Atoi(strings.TrimSpace(lenLine[1:]))
			if parseErr != nil || n < 0 {
				return nil, io.EOF
			}
			buf := make([]byte, n+2)
			if _, readErr = io.ReadFull(r, buf); readErr != nil {
				return nil, readErr
			}
			args[i] = string(buf[:n])
		}
		return args, nil
	}
}

func TestRawQueryHasExploitProbeTolerantUnescape(t *testing.T) {
	t.Parallel()
	is := assert.New(t)

	kw, ok := rawQueryHasExploitProbe("/search?x=%zz&q=UNION%20SELECT+1,2")
	is.True(ok, "malformed percent escape in one parameter must not disable decoded keyword scan")
	is.Equal("UNION SELECT", kw)

	kw2, ok2 := rawQueryHasExploitProbe("/search?tail=%2&q=union+select")
	is.True(ok2)
	is.Equal("UNION SELECT", kw2)

	kw3, ok3 := rawQueryHasExploitProbe("/search?x=%zz&q=benign%20query")
	is.False(ok3)
	is.Empty(kw3)
}
