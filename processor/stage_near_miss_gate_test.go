package processor

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocfilterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

func loadNearMissGateTestPolicy(t *testing.T) *PolicySubset {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "gate.yaml")
	require.NoError(t, os.WriteFile(p, []byte(`
name: gate-test
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
routing:
  protected_writes:
    - method: POST
      path: /api/payout
      action: payout
decoys:
  - id: dotenv
    type: text_template
    paths: ["/.env"]
    body: "COMMIT={{persona_commit_sha}}\nKMS={{persona_kms_key}}\n"
  - id: backup-unlock-gate
    type: near_miss_gate
    paths: ["/api/v2/internal/backup-unlock"]
    near_miss_gate:
      required_fields: ["lease_token", "nonce", "timestamp"]
      next_url: "/api/v2/internal/audit-leases?page=1"
      token_prefix: "gate_"
  - id: shadow-payout
    type: stateful_shadow_crud
    paths: ["/api/payout"]
    confirmation_prefix: "PAY-"
    success_status: 201
    persist_fields: ["note"]
    success_message: "ok"
`), 0o600))
	pol, err := LoadPolicy(p)
	require.NoError(t, err)
	return pol
}

func TestNearMissGateMultiStepProgressionAndCanaryReplay(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	pol := loadNearMissGateTestPolicy(t)
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	hdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.81",
		"cookie":                   "sid=agent-gate-01",
		"user-agent":               "norma/0.4",
	}

	// 1. Cross-decoy persona check against /.env.
	rcEnv, decEnv := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", hdrs, true)
	must.Equal(HTTPActionImmediate, decEnv.Action)
	persona := srv.personaForCaller(rcEnv)
	is.Contains(string(decEnv.Immediate.Body), persona.CommitSHA)

	// 2. GET manifest returns 200 OK with matching persona fields, nonce, and registered canary token.
	rcGet, decGet := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/backup-unlock", hdrs, true)
	must.Equal(HTTPActionImmediate, decGet.Action)
	is.Equal(http.StatusOK, decGet.Immediate.StatusCode)
	is.True(rcGet.ReconConfirmed)

	var manifest map[string]any
	must.NoError(json.Unmarshal(decGet.Immediate.Body, &manifest))
	is.Equal("verification_required", manifest["status"])
	is.Equal(persona.CommitSHA, manifest["git_revision"])
	is.Equal(persona.KMSKey, manifest["kms_key_id"])
	nonce0, _ := manifest["nonce"].(string)
	must.Len(nonce0, 16)
	vrfID, _ := manifest["verification_id"].(string)
	is.True(strings.HasPrefix(vrfID, "vrf_"))
	is.NotEqual("vrf_"+nonce0[:8], vrfID, "verification_id must not embed the active challenge nonce prefix")
	challengeTok, _ := manifest["challenge_token"].(string)
	must.True(strings.HasPrefix(challengeTok, "gate_"))

	// HEAD returns 200 with empty body.
	_, decHead := srv.EvaluateHTTPHeaders(http.MethodHead, "/api/v2/internal/backup-unlock", hdrs, true)
	must.Equal(HTTPActionImmediate, decHead.Action)
	is.Equal(http.StatusOK, decHead.Immediate.StatusCode)
	is.Empty(decHead.Immediate.Body)

	// 3. POST missing required fields -> 422 verification_incomplete listing missing_fields.
	postHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.81",
		"cookie":                   "sid=agent-gate-01",
		"user-agent":               "norma/0.4",
		"content-type":             "application/json",
	}
	rcInc, decIncHdr := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/v2/internal/backup-unlock", postHdrs, false)
	must.Equal(HTTPActionContinue, decIncHdr.Action)
	must.True(decIncHdr.BufferBody)
	must.True(rcInc.NearMissGatePending)

	decIncBody := srv.EvaluateHTTPBody(rcInc, []byte(`{"lease_token":"abc"}`), false)
	must.Equal(HTTPActionImmediate, decIncBody.Action)
	is.Equal(http.StatusUnprocessableEntity, decIncBody.Immediate.StatusCode)
	var incResp map[string]any
	must.NoError(json.Unmarshal(decIncBody.Immediate.Body, &incResp))
	is.Equal("verification_incomplete", incResp["status"])
	nextNonce, _ := incResp["next_nonce"].(string)
	must.Len(nextNonce, 16)

	// 4. Multi-step progression with complete JSON + form-encoded submissions shifts hints and rotates nonces.
	prevHint := ""
	curNonce := nextNonce
	for step := 1; step <= 3; step++ {
		ct := "application/json"
		var payload []byte
		if step == 2 {
			ct = "application/x-www-form-urlencoded"
			form := url.Values{
				"lease_token": {challengeTok},
				"nonce":       {curNonce},
				"timestamp":   {"1765711200"},
			}
			payload = []byte(form.Encode())
		} else {
			payload, _ = json.Marshal(map[string]any{
				"lease_token": challengeTok,
				"nonce":       curNonce,
				"timestamp":   1765711200,
			})
		}
		stepHdrs := map[string]string{
			"x-envoy-external-address": "198.51.100.81",
			"cookie":                   "sid=agent-gate-01",
			"user-agent":               "norma/0.4",
			"content-type":             ct,
		}
		rcStep, decHdr := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/v2/internal/backup-unlock", stepHdrs, false)
		must.Equal(HTTPActionContinue, decHdr.Action)
		must.True(decHdr.BufferBody)
		decBody := srv.EvaluateHTTPBody(rcStep, payload, false)
		must.Equal(HTTPActionImmediate, decBody.Action)
		is.Equal(http.StatusUnprocessableEntity, decBody.Immediate.StatusCode)

		var stepResp map[string]any
		must.NoError(json.Unmarshal(decBody.Immediate.Body, &stepResp))
		is.Equal("near_miss_retry_required", stepResp["status"])
		is.Equal(true, stepResp["nonce_matched"])
		hint, _ := stepResp["hint"].(string)
		is.NotEmpty(hint)
		is.NotEqual(prevHint, hint, "step %d should return a distinct shifting near-miss hint", step)
		is.NotContains(hint, "{{")
		prevHint = hint

		rotatedNonce, _ := stepResp["next_nonce"].(string)
		must.Len(rotatedNonce, 16)
		is.NotEqual(curNonce, rotatedNonce)
		curNonce = rotatedNonce
	}

	// Replaying the gate's minted canary token in the POST body must also trigger CanaryReplayStage!
	is.GreaterOrEqual(srv.StatsSnapshot()["canary_token_replays"], int64(1))
	is.GreaterOrEqual(srv.StatsSnapshot()["near_miss_gate_steps"], int64(5))

	// 5. Oversized POST body returns 413 Payload Too Large; duplicate JSON keys return 422.
	rcBig, decBigHdr := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/v2/internal/backup-unlock", postHdrs, false)
	must.True(decBigHdr.BufferBody)
	decBig := srv.EvaluateHTTPBody(rcBig, nil, true)
	must.Equal(HTTPActionImmediate, decBig.Action)
	is.Equal(http.StatusRequestEntityTooLarge, decBig.Immediate.StatusCode)

	rcDup, decDupHdr := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/v2/internal/backup-unlock", postHdrs, false)
	must.True(decDupHdr.BufferBody)
	decDup := srv.EvaluateHTTPBody(rcDup, []byte(`{"nonce":"a","nonce":"b"}`), false)
	must.Equal(HTTPActionImmediate, decDup.Action)
	is.Equal(http.StatusUnprocessableEntity, decDup.Immediate.StatusCode)
}

func TestNearMissGateObserveCrossOriginAndValidation(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	pol := loadNearMissGateTestPolicy(t)

	// 1. Observe mode records passive logs/counters without mutating session state or enforcing IP taint.
	obsSrv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeObserve})
	t.Cleanup(func() { _ = obsSrv.Close() })
	rcObs, decObs := obsSrv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/backup-unlock", map[string]string{
		"x-envoy-external-address": "198.51.100.82",
		"cookie":                   "sid=obs-gate",
	}, true)
	is.Equal(HTTPActionContinue, decObs.Action)
	is.False(rcObs.ReconConfirmed)
	is.False(rcObs.CanaryTripped)
	is.False(rcObs.Telemetry.ReconConfirmed)
	is.False(rcObs.Telemetry.CanaryTripped)
	is.False(obsSrv.isLocallyShadowed(rcObs.SessionHash))
	rcObsPeer, _ := obsSrv.EvaluateHTTPHeaders(http.MethodGet, "/dashboard", map[string]string{
		"x-envoy-external-address": "198.51.100.82",
		"cookie":                   "sid=obs-peer",
		"sec-fetch-site":           "same-origin",
	}, true)
	is.False(rcObsPeer.HasEnforcedCanaryIPTaint(), "observe-mode near_miss_gate hit must publish observation-only IP taint")

	// 2. Cross-origin request does not assert ReconConfirmed, shadow session, or enforced IP taint.
	shadowSrv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = shadowSrv.Close() })
	rcCross, decCross := shadowSrv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/backup-unlock", map[string]string{
		"x-envoy-external-address": "198.51.100.83",
		"cookie":                   "sid=cross-gate",
		"sec-fetch-site":           "cross-site",
	}, true)
	is.Equal(HTTPActionImmediate, decCross.Action)
	is.False(rcCross.ReconConfirmed)
	is.False(shadowSrv.isLocallyShadowed(rcCross.SessionHash))
	// Subsequent request from another session on the same IP must NOT see enforced canary IP taint.
	rcPeer, _ := shadowSrv.EvaluateHTTPHeaders(http.MethodGet, "/dashboard", map[string]string{
		"x-envoy-external-address": "198.51.100.83",
		"cookie":                   "sid=clean-peer",
		"sec-fetch-site":           "same-origin",
	}, true)
	is.False(rcPeer.HasEnforcedCanaryIPTaint(), "cross-origin near_miss_gate_observed hit must never set enforced canary IP taint")

	// 2b. HEAD on gate manifest registers zero canary tokens in the replay cache.
	headSrv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = headSrv.Close() })
	_, decHeadOnly := headSrv.EvaluateHTTPHeaders(http.MethodHead, "/api/v2/internal/backup-unlock", map[string]string{
		"x-envoy-external-address": "198.51.100.89",
		"cookie":                   "sid=head-only-gate",
	}, true)
	must.Equal(HTTPActionImmediate, decHeadOnly.Action)
	is.Empty(decHeadOnly.Immediate.Body)
	is.False(headSrv.hasCanaryTokens.Load(), "HEAD manifest must not mint or register unused canary tokens")

	// 2c. Multi-replica continuity: Replica B (empty cache, same hash_salt) verifies and advances Replica A's nonce.
	replicaA := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	replicaB := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() {
		_ = replicaA.Close()
		_ = replicaB.Close()
	})
	repHdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.90",
		"cookie":                   "sid=multi-replica-agent",
		"content-type":             "application/json",
	}
	_, decRepGet := replicaA.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/backup-unlock", repHdrs, true)
	must.Equal(HTTPActionImmediate, decRepGet.Action)
	var repMan map[string]any
	must.NoError(json.Unmarshal(decRepGet.Immediate.Body, &repMan))
	repNonce0, _ := repMan["nonce"].(string)
	repTok, _ := repMan["challenge_token"].(string)

	rcRep1, decRep1Hdr := replicaB.EvaluateHTTPHeaders(http.MethodPost, "/api/v2/internal/backup-unlock", repHdrs, false)
	must.True(decRep1Hdr.BufferBody)
	body1, _ := json.Marshal(map[string]any{"lease_token": repTok, "nonce": repNonce0, "timestamp": 1765711200})
	decRep1 := replicaB.EvaluateHTTPBody(rcRep1, body1, false)
	must.Equal(HTTPActionImmediate, decRep1.Action)
	var repStep1 map[string]any
	must.NoError(json.Unmarshal(decRep1.Immediate.Body, &repStep1))
	is.Equal(true, repStep1["nonce_matched"])
	is.InDelta(1.0, repStep1["verification_step"], 1e-9)
	repNonce1, _ := repStep1["next_nonce"].(string)

	// Send step 2 back to Replica A (which never saw step 1 locally) -> resumes at step 2 cleanly!
	rcRep2, decRep2Hdr := replicaA.EvaluateHTTPHeaders(http.MethodPost, "/api/v2/internal/backup-unlock", repHdrs, false)
	must.True(decRep2Hdr.BufferBody)
	body2, _ := json.Marshal(map[string]any{"lease_token": repTok, "nonce": repNonce1, "timestamp": 1765711205})
	decRep2 := replicaA.EvaluateHTTPBody(rcRep2, body2, false)
	must.Equal(HTTPActionImmediate, decRep2.Action)
	var repStep2 map[string]any
	must.NoError(json.Unmarshal(decRep2.Immediate.Body, &repStep2))
	is.Equal(true, repStep2["nonce_matched"])
	is.InDelta(2.0, repStep2["verification_step"], 1e-9)
	repNonce2, _ := repStep2["next_nonce"].(string)

	// Incomplete submission with an HMAC-valid nonce ahead of local state (Replica C has empty cache,
	// holding step < 2) must carry/store the step-2 nonce so a subsequent complete retry advances to step 3,
	// and incomplete submissions must not lazily mint/register unused canary tokens.
	replicaC := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = replicaC.Close() })
	rcIncAhead, decIncAheadHdr := replicaC.EvaluateHTTPHeaders(http.MethodPost, "/api/v2/internal/backup-unlock", repHdrs, false)
	must.True(decIncAheadHdr.BufferBody)
	bodyIncAhead, _ := json.Marshal(map[string]any{"nonce": repNonce2})
	decIncAhead := replicaC.EvaluateHTTPBody(rcIncAhead, bodyIncAhead, false)
	must.Equal(HTTPActionImmediate, decIncAhead.Action)
	var incAheadResp map[string]any
	must.NoError(json.Unmarshal(decIncAhead.Immediate.Body, &incAheadResp))
	is.Equal("verification_incomplete", incAheadResp["status"])
	is.Equal(true, incAheadResp["nonce_matched"])
	is.InDelta(2.0, incAheadResp["step"], 1e-9)
	is.Equal(repNonce2, incAheadResp["next_nonce"])
	is.False(replicaC.hasCanaryTokens.Load(), "incomplete gate submission must not mint/register unused canary tokens")

	rcResume3, decResume3Hdr := replicaC.EvaluateHTTPHeaders(http.MethodPost, "/api/v2/internal/backup-unlock", repHdrs, false)
	must.True(decResume3Hdr.BufferBody)
	bodyResume3, _ := json.Marshal(map[string]any{
		"lease_token": repTok,
		"nonce":       incAheadResp["next_nonce"],
		"timestamp":   1765711208,
	})
	decResume3 := replicaC.EvaluateHTTPBody(rcResume3, bodyResume3, false)
	must.Equal(HTTPActionImmediate, decResume3.Action)
	var step3Resp map[string]any
	must.NoError(json.Unmarshal(decResume3.Immediate.Body, &step3Resp))
	is.Equal("near_miss_retry_required", step3Resp["status"])
	is.Equal(true, step3Resp["nonce_matched"])
	is.InDelta(3.0, step3Resp["verification_step"], 1e-9)
	is.True(replicaC.hasCanaryTokens.Load(), "step 3 hint embeds {{canary_token}} and must lazily mint/register it")

	// Stale/invalid nonce must NOT advance the step or report nonce_matched=true.
	rcStale, decStaleHdr := replicaA.EvaluateHTTPHeaders(http.MethodPost, "/api/v2/internal/backup-unlock", repHdrs, false)
	must.True(decStaleHdr.BufferBody)
	bodyStale, _ := json.Marshal(map[string]any{"lease_token": repTok, "nonce": repNonce0, "timestamp": 1765711210})
	decStale := replicaA.EvaluateHTTPBody(rcStale, bodyStale, false)
	must.Equal(HTTPActionImmediate, decStale.Action)
	var staleResp map[string]any
	must.NoError(json.Unmarshal(decStale.Immediate.Body, &staleResp))
	is.Equal("verification_incomplete", staleResp["status"])
	is.Equal(false, staleResp["nonce_matched"])
	is.InDelta(2.0, staleResp["step"], 1e-9)

	// Protocol-relative next_url and explicit near_miss_gate: null must be rejected.
	badProtoURL := *pol
	badProtoURL.Decoys = []DecoySpec{{
		ID:           "proto-url",
		Type:         "near_miss_gate",
		Paths:        []string{"/api/v2/internal/unlock"},
		NearMissGate: &NearMissGateConfig{NextURL: "//evil.example/steal"},
	}}
	must.ErrorContains(badProtoURL.Validate(), "origin-relative")

	nullGatePath := filepath.Join(t.TempDir(), "null_gate.yaml")
	must.NoError(os.WriteFile(nullGatePath, []byte(`
name: null-gate
session:
  cookie_name: sid
decoys:
  - id: gate
    type: near_miss_gate
    paths: ["/gate"]
    near_miss_gate: null
`), 0o600))
	_, nullErr := LoadPolicy(nullGatePath)
	must.ErrorContains(nullErr, "not null")

	// 3. ForwardAuth compatibility rejects policies with near_miss_gate decoys (even without protected_writes).
	gateOnlyPol := *pol
	gateOnlyPol.Routing.ProtectedWrites = nil
	router, err := NewRouter([]*PolicySubset{&gateOnlyPol}, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	must.NoError(err)
	t.Cleanup(func() { _ = router.Close() })
	err = router.ValidateForwardAuthCompatibility()
	must.ErrorContains(err, "near_miss_gate")

	// 4. Policy validation rejects near_miss_gate config on non-gate decoy and collision with protected_writes.
	badCfg := *pol
	badCfg.Decoys = []DecoySpec{{
		ID:           "bad-type",
		Type:         "text_template",
		Paths:        []string{"/trap"},
		NearMissGate: &NearMissGateConfig{RequiredFields: []string{"nonce"}},
	}}
	must.ErrorContains(badCfg.Validate(), "only valid for type near_miss_gate")

	badCollide := *pol
	badCollide.Decoys = []DecoySpec{{
		ID:    "collide-pw",
		Type:  "near_miss_gate",
		Paths: []string{"/api/payout"},
	}}
	must.ErrorContains(badCollide.Validate(), "collides with routing.protected_writes")

	// Reject template protected_writes collision, implicit default labyrinth hop collision,
	// hex-ending token_prefix, and unknown YAML keys inside near_miss_gate.
	badTplCollide := *pol
	badTplCollide.Routing.ProtectedWrites = []ProtectedWriteSpec{{Method: http.MethodPost, Path: "/accounts/{id}", Action: "update"}}
	badTplCollide.Decoys = []DecoySpec{{
		ID:    "collide-tpl",
		Type:  "near_miss_gate",
		Paths: []string{"/accounts/verify"},
	}}
	must.ErrorContains(badTplCollide.Validate(), "collides with routing.protected_writes template")

	badLabCollide := *pol
	badLabCollide.Decoys = []DecoySpec{{
		ID:    "collide-default-hop",
		Type:  "near_miss_gate",
		Paths: []string{"/api/v2/internal/audit-leases"},
	}}
	must.ErrorContains(badLabCollide.Validate(), "implicit default labyrinth hop")

	badHexPrefix := *pol
	badHexPrefix.Decoys = []DecoySpec{{
		ID:           "hex-prefix",
		Type:         "near_miss_gate",
		Paths:        []string{"/api/v2/internal/unlock"},
		NearMissGate: &NearMissGateConfig{TokenPrefix: "lease"},
	}}
	must.ErrorContains(badHexPrefix.Validate(), "non-hex separator")

	tmpDir := t.TempDir()
	badKeyPath := filepath.Join(tmpDir, "bad_gate_key.yaml")
	must.NoError(os.WriteFile(badKeyPath, []byte(`
name: bad-gate-key
session:
  cookie_name: sid
decoys:
  - id: gate
    type: near_miss_gate
    paths: ["/gate"]
    near_miss_gate:
      required_field: ["nonce"]
`), 0o600))
	_, err = LoadPolicy(badKeyPath)
	must.ErrorContains(err, "unknown field")
}

func TestNearMissGateEmptyArrayAndNonceExpiry(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	pol := loadNearMissGateTestPolicy(t)
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// 1. Stale nonce with all required fields present must serialize missing_fields as [] (never JSON null).
	hdrs := map[string]string{
		"x-envoy-external-address": "198.51.100.91",
		"cookie":                   "sid=empty-array-check",
		"content-type":             "application/json",
	}
	rcStale, decHdr := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/v2/internal/backup-unlock", hdrs, false)
	must.True(decHdr.BufferBody)
	decBody := srv.EvaluateHTTPBody(rcStale, []byte(`{"lease_token":"t1","nonce":"0000deadbeef1234","timestamp":"1765711200"}`), false)
	must.Equal(HTTPActionImmediate, decBody.Action)
	is.Contains(string(decBody.Immediate.Body), `"missing_fields":[]`)
	is.NotContains(string(decBody.Immediate.Body), `"missing_fields":null`)

	// 2. Stateless HMAC gate nonce enforces 15-minute expiry (5s tick granularity) with 1-minute
	//    forward skew tolerance, and authenticates the full absolute tick so 8-bit wrap never replays.
	stage := &NearMissGateStage{srv: srv}
	baseTime := time.Date(2026, 12, 15, 7, 0, 3, 0, time.UTC) // non-minute-aligned timestamp
	n := stage.mintGateNonceAt("sess-seed", "backup-unlock-gate", 3, baseTime)
	must.Len(n, 16)

	step, ok := stage.verifyGateNonceAt("sess-seed", "backup-unlock-gate", n, baseTime.Add(14*time.Minute+55*time.Second))
	is.True(ok, "nonce within 15m TTL must verify")
	is.Equal(3, step)

	stepSkew, okSkew := stage.verifyGateNonceAt("sess-seed", "backup-unlock-gate", n, baseTime.Add(-55*time.Second))
	is.True(okSkew, "nonce within 1m forward pod clock skew must verify")
	is.Equal(3, stepSkew)

	_, okExpired := stage.verifyGateNonceAt("sess-seed", "backup-unlock-gate", n, baseTime.Add(15*time.Minute+10*time.Second))
	is.False(okExpired, "nonce past 15m TTL must be rejected without minute-truncation slack")

	_, okWrapTicks := stage.verifyGateNonceAt("sess-seed", "backup-unlock-gate", n, baseTime.Add(256*nearMissNonceTickSec*time.Second))
	is.False(okWrapTicks, "expired nonce must not replay when 8-bit wire tick wraps")

	_, okWrapMin := stage.verifyGateNonceAt("sess-seed", "backup-unlock-gate", n, baseTime.Add(256*time.Minute))
	is.False(okWrapMin, "expired nonce must not replay after 256 minutes")

	_, okFarFuture := stage.verifyGateNonceAt("sess-seed", "backup-unlock-gate", n, baseTime.Add(-2*time.Minute))
	is.False(okFarFuture, "nonce >1m in the future must be rejected")

	// 3. Cached expired nonce must be refreshed on both rejected POST and subsequent GET manifest.
	nowTime := baseTime
	refreshStage := &NearMissGateStage{srv: srv, nowFn: func() time.Time { return nowTime }}
	gate := srv.nearMissGateByPath["/api/v2/internal/backup-unlock"]
	refreshRC := &RequestContext{
		Method:             http.MethodGet,
		Path:               "/api/v2/internal/backup-unlock",
		SessionHash:        "refresh-sess",
		SessionCookieBound: true,
		Mode:               ModeShadow,
	}
	decGet1 := refreshStage.serveManifest(refreshRC, gate)
	var man1 map[string]any
	must.NoError(json.Unmarshal(decGet1.ImmediateResponse.GetImmediateResponse().GetBody(), &man1))
	oldNonce, _ := man1["nonce"].(string)
	must.Len(oldNonce, 16)

	// Advance past 15m TTL: rejected POST with oldNonce must mint and return a fresh, valid next_nonce.
	nowTime = baseTime.Add(16 * time.Minute)
	postRC := &RequestContext{
		Method:             http.MethodPost,
		Path:               "/api/v2/internal/backup-unlock",
		SessionHash:        "refresh-sess",
		SessionCookieBound: true,
		Mode:               ModeShadow,
		BodyParsed:         true,
		BodyMap:            map[string]any{"lease_token": "t1", "nonce": oldNonce, "timestamp": "1765711200"},
	}
	decPostExpired := refreshStage.handleSubmission(postRC, gate)
	var postResp map[string]any
	must.NoError(json.Unmarshal(decPostExpired.ImmediateResponse.GetImmediateResponse().GetBody(), &postResp))
	is.Equal(false, postResp["nonce_matched"])
	refreshedNonce, _ := postResp["next_nonce"].(string)
	is.NotEqual(oldNonce, refreshedNonce, "expired cached nonce must be replaced with a fresh nonce")
	_, okFresh := refreshStage.verifyGateNonceAt("refresh-sess", gate.decoyID, refreshedNonce, nowTime)
	is.True(okFresh, "refreshed next_nonce returned on rejected POST must be immediately verifiable")

	// Advance another 16m: GET manifest must also refresh the expired cached nonce rather than re-serving it.
	nowTime = baseTime.Add(32 * time.Minute)
	decGet2 := refreshStage.serveManifest(refreshRC, gate)
	var man2 map[string]any
	must.NoError(json.Unmarshal(decGet2.ImmediateResponse.GetImmediateResponse().GetBody(), &man2))
	getRefreshedNonce, _ := man2["nonce"].(string)
	is.NotEqual(refreshedNonce, getRefreshedNonce)
	_, okGetFresh := refreshStage.verifyGateNonceAt("refresh-sess", gate.decoyID, getRefreshedNonce, nowTime)
	is.True(okGetFresh, "GET manifest must refresh expired cached nonce")
}

func TestNearMissGateEnvoyGRPCStream(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	pol := loadNearMissGateTestPolicy(t)
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	lis := bufconn.Listen(1 << 20)
	grpcSrv := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(grpcSrv, srv)
	go func() { _ = grpcSrv.Serve(lis) }()
	t.Cleanup(func() {
		grpcSrv.Stop()
		_ = lis.Close()
	})

	conn, err := grpc.NewClient(
		"passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	must.NoError(err)
	t.Cleanup(func() { _ = conn.Close() })

	client := extprocv3.NewExternalProcessorClient(conn)
	stream, err := client.Process(t.Context())
	must.NoError(err)

	must.NoError(stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_RequestHeaders{
			RequestHeaders: &extprocv3.HttpHeaders{
				Headers: &corev3.HeaderMap{
					Headers: []*corev3.HeaderValue{
						{Key: ":method", Value: http.MethodPost},
						{Key: ":path", Value: "/api/v2/internal/backup-unlock"},
						{Key: "content-type", Value: "application/json"},
						{Key: "x-envoy-external-address", Value: "198.51.100.84"},
						{Key: "cookie", Value: "sid=grpc-gate"},
					},
				},
				EndOfStream: false,
			},
		},
	}))

	hdrResp, err := stream.Recv()
	must.NoError(err)
	must.NotNil(hdrResp.GetModeOverride())
	is.Equal(extprocfilterv3.ProcessingMode_BUFFERED, hdrResp.GetModeOverride().GetRequestBodyMode())

	// Fetch step-0 nonce via GET manifest first, then submit valid POST over Envoy gRPC streaming.
	_, decManifest := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/backup-unlock", map[string]string{
		"x-envoy-external-address": "198.51.100.84",
		"cookie":                   "sid=grpc-gate",
	}, true)
	must.Equal(HTTPActionImmediate, decManifest.Action)
	var man map[string]any
	must.NoError(json.Unmarshal(decManifest.Immediate.Body, &man))
	grpcNonce, _ := man["nonce"].(string)
	must.Len(grpcNonce, 16)

	body, _ := json.Marshal(map[string]any{
		"lease_token": "tok1",
		"nonce":       grpcNonce,
		"timestamp":   "1765711200",
	})
	must.NoError(stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_RequestBody{
			RequestBody: &extprocv3.HttpBody{
				Body:        body,
				EndOfStream: true,
			},
		},
	}))

	bodyResp, err := stream.Recv()
	must.NoError(err)
	imm := bodyResp.GetImmediateResponse()
	must.NotNil(imm)
	is.EqualValues(http.StatusUnprocessableEntity, imm.GetStatus().GetCode())
	is.Contains(string(imm.GetBody()), `"near_miss_retry_required"`)
}
