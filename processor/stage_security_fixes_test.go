package processor

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"
)

func newStageFixTestPolicy(t *testing.T, requireFormRender bool) *PolicySubset {
	t.Helper()
	pol := &PolicySubset{
		Name: "stage-fix-test",
	}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "test-salt-at-least-thirty-two-characters-long-1234"
	pol.Routing.FormRenderRoutes = []string{"/form"}
	reqForm := requireFormRender
	pol.Routing.ProtectedWrites = []ProtectedWriteSpec{
		{
			Method:            http.MethodPost,
			Path:              "/api/write",
			Action:            "write",
			RequireFormRender: &reqForm,
		},
	}
	pol.Decoys = []DecoySpec{
		{
			ID:                 "write_shadow",
			Type:               "stateful_shadow_crud",
			Paths:              []string{"/api/write"},
			ConfirmationPrefix: "SHD-",
			PersistFields:      []string{"account", "routing", "amount_id"},
			DefaultGet: map[string]any{
				"account": "****4321",
				"status":  "active",
			},
		},
		{
			ID:                 "unprotected_crud",
			Type:               "stateful_shadow_crud",
			Paths:              []string{"/api/profile"},
			ConfirmationPrefix: "PRF-",
			PersistFields:      []string{"email"},
			DefaultGet: map[string]any{
				"email":  "default@example.com",
				"status": "verified",
			},
		},
	}
	require.NoError(t, pol.Validate())
	return pol
}

func TestCognitiveProbeRapidReplayDoesNotBypassChallenge(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	srv := NewServer(newStageFixTestPolicy(t, true), slog.New(slog.DiscardHandler), Options{Mode: ModeChallenge})
	t.Cleanup(func() { _ = srv.Close() })

	hdrs := map[string]string{
		"cookie":       "sid=rapid-replay-bot",
		"content-type": "application/json",
	}
	body := []byte(`{"account":"9999"}`)

	// First POST without form proof -> 422 probe issued.
	rc1, dec1 := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/write", hdrs, false)
	must.True(dec1.BufferBody)
	b1 := srv.EvaluateHTTPBody(rc1, body, false)
	is.Equal(HTTPActionImmediate, b1.Action)
	must.NotNil(b1.Immediate)
	is.Equal(http.StatusUnprocessableEntity, b1.Immediate.StatusCode)

	// Immediate (<0.8s) retry without form proof or idempotency_key must classify ProbeScriptReplay
	// AND reissue 422 rather than continuing to origin.
	rc2, dec2 := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/write", hdrs, false)
	must.True(dec2.BufferBody)
	b2 := srv.EvaluateHTTPBody(rc2, body, false)
	is.Equal(HTTPActionImmediate, b2.Action)
	must.NotNil(b2.Immediate)
	is.Equal(http.StatusUnprocessableEntity, b2.Immediate.StatusCode)
	is.True(rc2.Telemetry.ProbeScriptReplay)

	// Re-issuing a still-live probe must preserve its original issuedAt so an in-flight valid-key
	// reply isn't pushed below probeMinSeconds.
	oldIssued := time.Now().Add(-2 * time.Second)
	pKey := probeCacheKey(rc2.SessionHash, http.MethodPost, "/api/write")
	srv.setProbe(pKey, activeProbe{fieldName: "idempotency_key", issuedAt: oldIssued})
	rc3, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/write", hdrs, false)
	b3 := srv.EvaluateHTTPBody(rc3, body, false)
	is.Equal(HTTPActionImmediate, b3.Action)
	reissued, ok := srv.takeProbe(pKey)
	must.True(ok)
	is.Equal(oldIssued, reissued.issuedAt)

	// Keyed rapid retry (delta < probeMinSeconds) in ModeChallenge: script echoes a >=12-char
	// idempotency_key immediately without rendering a form; must classify ProbeScriptReplay and
	// reject with 422 rather than continuing to origin.
	keyedBody := []byte(`{"account":"9999","idempotency_key":"12345678-1234-4123-8123-1234567890ab"}`)
	keyedHdrs := map[string]string{
		"cookie":       "sid=rapid-keyed-challenge-bot",
		"content-type": "application/json",
	}
	rcK1, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/write", keyedHdrs, false)
	bK1 := srv.EvaluateHTTPBody(rcK1, body, false)
	must.Equal(HTTPActionImmediate, bK1.Action)
	must.Equal(http.StatusUnprocessableEntity, bK1.Immediate.StatusCode)

	rcK2, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/write", keyedHdrs, false)
	bK2 := srv.EvaluateHTTPBody(rcK2, keyedBody, false)
	is.Equal(HTTPActionImmediate, bK2.Action)
	must.NotNil(bK2.Immediate)
	is.Equal(http.StatusUnprocessableEntity, bK2.Immediate.StatusCode)
	is.True(rcK2.Telemetry.ProbeScriptReplay)

	// Keyed rapid retry (delta < probeMinSeconds) in ModeShadow: must trap session in shadow mode
	// and return synthetic shadow write response instead of forwarding to origin.
	shadowSrv := NewServer(newStageFixTestPolicy(t, true), slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = shadowSrv.Close() })
	shadowHdrs := map[string]string{
		"cookie":       "sid=rapid-keyed-shadow-bot",
		"content-type": "application/json",
	}
	rcS1, _ := shadowSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/write", shadowHdrs, false)
	bS1 := shadowSrv.EvaluateHTTPBody(rcS1, body, false)
	must.Equal(HTTPActionImmediate, bS1.Action)
	must.Equal(http.StatusUnprocessableEntity, bS1.Immediate.StatusCode)

	rcS2, _ := shadowSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/write", shadowHdrs, false)
	bS2 := shadowSrv.EvaluateHTTPBody(rcS2, keyedBody, false)
	is.Equal(HTTPActionImmediate, bS2.Action)
	must.NotNil(bS2.Immediate)
	is.Equal(http.StatusOK, bS2.Immediate.StatusCode)
	is.Contains(string(bS2.Immediate.Body), `"status":"saved"`)
	is.True(rcS2.Telemetry.ProbeScriptReplay)
	is.True(shadowSrv.isShadowed(rcS2.SessionHash))
}

func TestWatermarkStageRejectsTooManyBodyKeysFailClosed(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	// RequireFormRender=false ensures a >maxInspectJSONKeys body would otherwise reach origin
	// uninspected if WatermarkStage treated it as unparsed.
	stuffedMap := make(map[string]any, maxInspectJSONKeys+5)
	for i := range maxInspectJSONKeys + 5 {
		stuffedMap["k"+strconv.Itoa(i)] = 1
	}
	rawJSON, err := json.Marshal(stuffedMap)
	must.NoError(err)
	must.Less(len(rawJSON), maxInspectBodyBytes)

	formVals := url.Values{}
	for i := range maxInspectJSONKeys + 5 {
		formVals.Set("f"+strconv.Itoa(i), "1")
	}
	rawForm := []byte(formVals.Encode())
	must.Less(len(rawForm), maxInspectBodyBytes)

	for _, mode := range []Mode{ModeChallenge, ModeShadow} {
		srv := NewServer(newStageFixTestPolicy(t, false), slog.New(slog.DiscardHandler), Options{Mode: mode})
		t.Cleanup(func() { _ = srv.Close() })

		for _, tc := range []struct {
			name string
			ct   string
			raw  []byte
		}{
			{name: "json", ct: "application/json", raw: rawJSON},
			{name: "form", ct: "application/x-www-form-urlencoded", raw: rawForm},
		} {
			rc, dec := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/write", map[string]string{
				"cookie":       "sid=key-flood-" + string(mode) + "-" + tc.name,
				"content-type": tc.ct,
			}, false)
			must.True(dec.BufferBody)
			bodyDec := srv.EvaluateHTTPBody(rc, tc.raw, false)
			is.Equal(HTTPActionImmediate, bodyDec.Action, "mode=%s format=%s", mode, tc.name)
			must.NotNil(bodyDec.Immediate)
			is.Equal(http.StatusUnprocessableEntity, bodyDec.Immediate.StatusCode)
			is.Contains(string(bodyDec.Immediate.Body), "too_many_fields")
		}
	}

	// Also verify malformed trailing query parameter (&bad=%ZZ) cannot mask a >maxInspectJSONKeys form flood.
	malformedForm := append(append([]byte{}, rawForm...), []byte("&bad=%ZZ")...)
	srvMalformed := NewServer(newStageFixTestPolicy(t, false), slog.New(slog.DiscardHandler), Options{Mode: ModeChallenge})
	t.Cleanup(func() { _ = srvMalformed.Close() })
	rcMalformed, decMalformed := srvMalformed.EvaluateHTTPHeaders(http.MethodPost, "/api/write", map[string]string{
		"cookie":       "sid=key-flood-malformed-form",
		"content-type": "application/x-www-form-urlencoded",
	}, false)
	must.True(decMalformed.BufferBody)
	bodyMalformed := srvMalformed.EvaluateHTTPBody(rcMalformed, malformedForm, false)
	is.Equal(HTTPActionImmediate, bodyMalformed.Action)
	must.NotNil(bodyMalformed.Immediate)
	is.Equal(http.StatusUnprocessableEntity, bodyMalformed.Immediate.StatusCode)
	is.Contains(string(bodyMalformed.Immediate.Body), "too_many_fields")

	// Observe mode must remain passive and must not increment byte-cap oversized_bodies counter.
	obsSrv := NewServer(newStageFixTestPolicy(t, false), slog.New(slog.DiscardHandler), Options{Mode: ModeObserve})
	t.Cleanup(func() { _ = obsSrv.Close() })
	rcObs, decObs := obsSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/write", map[string]string{
		"cookie":       "sid=key-flood-obs",
		"content-type": "application/json",
	}, false)
	must.True(decObs.BufferBody)
	bodyObs := obsSrv.EvaluateHTTPBody(rcObs, rawJSON, false)
	is.Equal(HTTPActionContinue, bodyObs.Action)
	is.Equal(int64(0), obsSrv.StatsSnapshot()["oversized_bodies"])
}

func TestWatermarkAliasNormalizationPreservesLarge64BitJSONIntegers(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	srv := NewServer(newStageFixTestPolicy(t, false), slog.New(slog.DiscardHandler), Options{Mode: ModeChallenge})
	t.Cleanup(func() { _ = srv.Close() })

	hdrs := map[string]string{
		"cookie":       "sid=bigint-user",
		"content-type": "application/json",
	}
	rcGet, _ := srv.EvaluateHTTPHeaders(http.MethodGet, "/form", hdrs, true)
	respHdrs := srv.EvaluateHTTPResponseHeaders(rcGet, http.StatusOK)
	must.Contains(respHdrs, "x-schema-contract")

	var contract struct {
		Aliases map[string]string `json:"aliases"`
	}
	must.NoError(json.Unmarshal([]byte(respHdrs["x-schema-contract"]), &contract))
	accountAlias := contract.Aliases["account"]
	must.NotEmpty(accountAlias)

	const largeInt = "9007199254740993" // 2^53 + 1: float64 would round to 9007199254740992
	raw := []byte(`{"` + accountAlias + `":"123456","amount_id":` + largeInt + `}`)

	rcPost, hdrDec := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/write", hdrs, false)
	must.True(hdrDec.BufferBody)
	bodyDec := srv.EvaluateHTTPBody(rcPost, raw, false)
	is.Equal(HTTPActionMutateBody, bodyDec.Action)
	is.Contains(string(bodyDec.MutatedBody), `"account":"123456"`)
	is.Contains(string(bodyDec.MutatedBody), `"amount_id":`+largeInt)
}

func TestShadowHeadDefaultGetAndUnprotectedCrudBodyBuffering(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	srv := NewServer(newStageFixTestPolicy(t, true), slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	hdrs := map[string]string{
		"cookie":       "sid=shadow-tester",
		"content-type": "application/json",
	}
	sessionHash := srv.sessionHashFromHeaders(hdrs)
	srv.markShadowed(sessionHash)

	// 1. First GET before any write returns configured default_get (not generic fallback).
	_, firstGet := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/write", hdrs, true)
	must.Equal(HTTPActionImmediate, firstGet.Action)
	var firstBody map[string]any
	must.NoError(json.Unmarshal(firstGet.Immediate.Body, &firstBody))
	is.Equal("****4321", firstBody["account"])
	is.Equal("active", firstBody["status"])

	// 2. Write a shadow payload including a 64-bit integer field.
	rcWrite, writeHdr := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/write", hdrs, false)
	must.True(writeHdr.BufferBody)
	writeBody := srv.EvaluateHTTPBody(rcWrite, []byte(`{"account":"8888","amount_id":9007199254740993}`), false)
	must.Equal(HTTPActionImmediate, writeBody.Action)
	is.Equal(http.StatusOK, writeBody.Immediate.StatusCode)

	// 3. HEAD on the shadowed route must return 200 with empty body and NOT wipe saved state.
	_, headDec := srv.EvaluateHTTPHeaders(http.MethodHead, "/api/write", hdrs, true)
	must.Equal(HTTPActionImmediate, headDec.Action)
	is.Equal(http.StatusOK, headDec.Immediate.StatusCode)
	is.Empty(headDec.Immediate.Body)

	// Subsequent GET still sees saved account + exact 64-bit integer.
	_, afterHeadGet := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/write", hdrs, true)
	must.Equal(HTTPActionImmediate, afterHeadGet.Action)
	is.Contains(string(afterHeadGet.Immediate.Body), `"account":"8888"`)
	is.Contains(string(afterHeadGet.Immediate.Body), `"amount_id":9007199254740993`)

	// 4. Non-protected stateful_shadow_crud route (/api/profile) buffers body when shadowed
	// and persists submitted fields without treating the route as IsProtected.
	rcProf, profHdr := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/profile", hdrs, false)
	is.False(rcProf.IsProtected)
	is.True(rcProf.ShadowBodyPending)
	must.True(profHdr.BufferBody)
	profBody := srv.EvaluateHTTPBody(rcProf, []byte(`{"email":"pwn@evil.test"}`), false)
	must.Equal(HTTPActionImmediate, profBody.Action)
	is.Equal(http.StatusOK, profBody.Immediate.StatusCode)

	_, profGet := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/profile", hdrs, true)
	must.Equal(HTTPActionImmediate, profGet.Action)
	var profSaved map[string]any
	must.NoError(json.Unmarshal(profGet.Immediate.Body, &profSaved))
	is.Equal("pwn@evil.test", profSaved["email"])

	// Non-shadowed caller on /api/profile does NOT trigger protected-write buffering or checks.
	rcClean, cleanHdr := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/profile", map[string]string{
		"cookie":       "sid=clean-human",
		"content-type": "application/json",
	}, false)
	is.False(rcClean.IsProtected)
	is.False(rcClean.ShadowBodyPending)
	is.False(cleanHdr.BufferBody)

	// 5. ShadowBodyPending retains shadow interception even if the local shadow marker is evicted mid-upload.
	rcEvict, evictHdr := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/profile", hdrs, false)
	must.True(evictHdr.BufferBody)
	must.True(rcEvict.ShadowBodyPending)
	srv.shadowed.Remove(sessionHash)
	evictBody := srv.EvaluateHTTPBody(rcEvict, []byte(`{"email":"evicted@evil.test"}`), false)
	must.Equal(HTTPActionImmediate, evictBody.Action)
	is.Equal(http.StatusOK, evictBody.Immediate.StatusCode)

	// 6. Explicit empty default_get: {} returns {} rather than generic/banking fallback.
	emptyDefPol := newStageFixTestPolicy(t, true)
	emptyDefPol.Decoys[0].DefaultGet = map[string]any{}
	emptyDefSrv := NewServer(emptyDefPol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = emptyDefSrv.Close() })
	emptyDefResp := emptyDefSrv.shadowReadResponse("fresh-empty-default", "/api/write", ActorVerdict{Class: ActorAIAgent})
	is.Equal("{}", string(emptyDefResp.GetImmediateResponse().GetBody()))
}

func TestCDNFormProofRejectsEmptySessionHash(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	pol := newStageFixTestPolicy(t, true)
	pol.Session.CDNFormProof.Enabled = true
	must.NoError(pol.Validate())

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeChallenge})
	t.Cleanup(func() { _ = srv.Close() })

	// Adapter with ClientIPResolved: true and empty IP (rc.SessionHash == "") -> 400 without Set-Cookie.
	_, dec := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/_chicane/proof", map[string]string{
		":authority":        "example.com",
		"x-forwarded-proto": "https",
		"sec-fetch-site":    "same-origin",
		"referer":           "https://example.com/form",
	}, true, HTTPRequestOptions{ClientIPResolved: true, ClientIP: ""})
	must.Equal(HTTPActionImmediate, dec.Action)
	must.NotNil(dec.Immediate)
	is.Equal(http.StatusBadRequest, dec.Immediate.StatusCode)
	is.NotContains(dec.Immediate.Headers, "set-cookie")
	is.Contains(string(dec.Immediate.Body), "form_proof_session_required")

	// Envoy/default adapter with neither session cookie nor client-IP header (empty-IP UA hash)
	// must ALSO reject minting and verification so proofs cannot bind to a shared IP-less identity.
	rcNoIP, decNoIP := srv.EvaluateHTTPHeaders(http.MethodGet, "/_chicane/proof", map[string]string{
		":authority":        "example.com",
		"x-forwarded-proto": "https",
		"sec-fetch-site":    "same-origin",
		"referer":           "https://example.com/form",
		"user-agent":        "Mozilla/5.0",
	}, true)
	must.Equal(HTTPActionImmediate, decNoIP.Action)
	is.Equal(http.StatusBadRequest, decNoIP.Immediate.StatusCode)
	is.NotContains(decNoIP.Immediate.Headers, "set-cookie")
	tok, _ := srv.mintCDNFormProof(rcNoIP.SessionHash, time.Now())
	rcNoIP.Headers[defaultCDNProofHeaderName] = tok
	is.False(srv.verifyCDNFormProof(rcNoIP, time.Now()))

	// Malformed non-IP X-Forwarded-For without cookie must also be rejected.
	_, decBadIP := srv.EvaluateHTTPHeaders(http.MethodGet, "/_chicane/proof", map[string]string{
		":authority":        "example.com",
		"x-forwarded-proto": "https",
		"sec-fetch-site":    "same-origin",
		"referer":           "https://example.com/form",
		"x-forwarded-for":   "not-a-valid-ip",
	}, true)
	must.Equal(HTTPActionImmediate, decBadIP.Action)
	is.Equal(http.StatusBadRequest, decBadIP.Immediate.StatusCode)
	is.NotContains(decBadIP.Immediate.Headers, "set-cookie")

	// Zoned IPv6 without a session cookie must not bind a cookieless CDN form proof.
	_, decZonedIP := srv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/_chicane/proof", map[string]string{
		":authority":        "example.com",
		"x-forwarded-proto": "https",
		"sec-fetch-site":    "same-origin",
		"referer":           "https://example.com/form",
	}, true, HTTPRequestOptions{ClientIPResolved: true, ClientIP: "2001:db8::1%eth0"})
	must.Equal(HTTPActionImmediate, decZonedIP.Action)
	is.Equal(http.StatusBadRequest, decZonedIP.Immediate.StatusCode)
	is.NotContains(decZonedIP.Immediate.Headers, "set-cookie")
	is.Contains(string(decZonedIP.Immediate.Body), "form_proof_session_required")
}

func TestSettlementStageCoordinatesWithConcurrentVoidAndShadow(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	srv := NewServer(newStageFixTestPolicy(t, false), slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	hdrs := map[string]string{
		"cookie":       "sid=race-attacker",
		"content-type": "application/json",
	}
	rc, hdrDec := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/write", hdrs, false)
	must.True(hdrDec.BufferBody)

	// Simulate async evaluator confirming & voiding the session AFTER request passed ShadowRouterStage
	// on headers, AND evicting the local shadowed LRU entry before SettlementStage runs.
	srv.markShadowed(rc.SessionHash)
	srv.voidSession(rc.SessionHash, "async_evaluator:test")
	srv.shadowed.Remove(rc.SessionHash)

	settlement := &SettlementStage{srv: srv}
	rc.BodyMap = map[string]any{"account": "7777"}
	dec := settlement.OnRequestBody(rc)
	is.Equal(DecisionImmediate, dec.Kind)
	must.NotNil(dec.ImmediateResponse)

	// Must NOT leave a stray post-void pending entry in stagedWrites.
	snap := srv.StatsSnapshot()
	is.Equal(0, snap["settlement_pending"])

	// In challenge mode (where writes continue to origin), SettlementStage still stages the write
	// even if the session was marked shadowed.
	chalSrv := NewServer(newStageFixTestPolicy(t, false), slog.New(slog.DiscardHandler), Options{Mode: ModeChallenge})
	t.Cleanup(func() { _ = chalSrv.Close() })
	rcChal, _ := chalSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/write", hdrs, false)
	chalSrv.markShadowed(rcChal.SessionHash)
	chalDec := (&SettlementStage{srv: chalSrv}).OnRequestBody(rcChal)
	is.Equal(DecisionContinue, chalDec.Kind)
	is.Equal(1, chalSrv.StatsSnapshot()["settlement_pending"])
}

func TestApplyEnvSecretsRejectsKYASecretLeadingOrTrailingWhitespace(t *testing.T) {
	t.Setenv("EXTPROC_HASH_SALT", "test-salt-at-least-thirty-two-characters-long-9999")

	pol := newStageFixTestPolicy(t, true)
	pol.Session.HashSalt = ""
	t.Setenv("EXTPROC_KYA_KEYS", `{"global-key":"kya-global-secret-at-least-32-chars!!\n"}`)
	err := ApplyEnvSecrets(pol, ModeShadow, slog.New(slog.DiscardHandler))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "leading or trailing whitespace")

	t.Setenv("EXTPROC_KYA_KEYS", `{"global-key":"kya-global-secret-at-least-32-chars!!"}`)
	t.Setenv("EXTPROC_KYA_POLICY_KEYS", `{"stage-fix-test":{"scoped-key":"  kya-scoped-secret-at-least-32-chars!!"}}`)
	err = ApplyEnvSecrets(pol, ModeShadow, slog.New(slog.DiscardHandler))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "leading or trailing whitespace")

	t.Setenv("EXTPROC_KYA_POLICY_KEYS", `{"stage-fix-test":{"scoped-key":"kya-scoped-secret-at-least-32-chars!!"}}`)
	require.NoError(t, ApplyEnvSecrets(pol, ModeShadow, slog.New(slog.DiscardHandler)))
	assert.Equal(t, "kya-global-secret-at-least-32-chars!!", pol.KYAKeys["global-key"])
	assert.Equal(t, "kya-scoped-secret-at-least-32-chars!!", pol.KYAKeys["scoped-key"])
}

type pacingCaptureEvaluator struct {
	mu    sync.Mutex
	times []time.Time
	delay time.Duration
}

func (e *pacingCaptureEvaluator) Evaluate(_ context.Context, _ ClusterSnapshot) (EvaluatorVerdict, error) {
	e.mu.Lock()
	e.times = append(e.times, time.Now())
	e.mu.Unlock()
	if e.delay > 0 {
		time.Sleep(e.delay)
	}
	return EvaluatorVerdict{MeanRisk: 0.1, Source: "test"}, nil
}

func TestAsyncDecisionStageEnforcesWorkerDispatchRateAndTokenScopedRelease(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	srv := NewServer(newStageFixTestPolicy(t, true), slog.New(slog.DiscardHandler), Options{Mode: ModeObserve})
	t.Cleanup(func() { _ = srv.Close() })

	// 1. Token-scoped release must never clobber a newer reservation for the same cluster.
	stage := NewAsyncDecisionStageWithBudget(srv, nil, rate.Limit(10), 10, NewHourlyBudget(100))
	t.Cleanup(stage.Close)

	tok1, ok1 := stage.claimInFlight("cluster-a")
	must.True(ok1)
	// Duplicate claim while in-flight is rejected.
	_, okDup := stage.claimInFlight("cluster-a")
	is.False(okDup)
	// Simulate replacement with a newer token; releasing stale tok1 must NOT delete tok2.
	stage.mu.Lock()
	tok2 := stage.nextToken.Add(1)
	stage.inFlight["cluster-a"] = tok2
	stage.mu.Unlock()
	stage.releaseInFlight("cluster-a", tok1)
	stage.mu.Lock()
	is.Equal(tok2, stage.inFlight["cluster-a"])
	stage.mu.Unlock()
	// Completing tok2 moves cluster-a into post-completion cooldown and removes inFlight entry.
	stage.completeInFlight("cluster-a", tok2)
	_, okAfterComplete := stage.claimInFlight("cluster-a")
	is.False(okAfterComplete)

	// 2. Worker-side dispatch limiter enforces RPS/burst even when multiple items are already queued.
	eval := &pacingCaptureEvaluator{}
	paced := NewAsyncDecisionStageWithBudget(srv, eval, rate.Limit(20), 1, NewHourlyBudget(100)) // 1 call per 50ms, burst 1
	t.Cleanup(paced.Close)

	// Push 3 snapshots directly onto the queue to simulate backlog accumulated during a slow call.
	for i := range 3 {
		key := "queued-" + strconv.Itoa(i)
		tok, claimed := paced.claimInFlight(key)
		must.True(claimed)
		paced.ch <- queuedClusterSnapshot{
			token: tok,
			snap:  ClusterSnapshot{ClusterKey: key},
		}
	}

	must.Eventually(func() bool {
		eval.mu.Lock()
		defer eval.mu.Unlock()
		return len(eval.times) == 3
	}, 2*time.Second, 10*time.Millisecond)

	eval.mu.Lock()
	span := eval.times[2].Sub(eval.times[0])
	eval.mu.Unlock()
	// At 20 RPS (50ms/token) with burst=1, 3 dispatches span at least ~90ms (allowing scheduler jitter).
	is.GreaterOrEqual(span, 80*time.Millisecond)
}

func TestAsyncDecisionStageRequireSignalSkipsBenignReadOnlyCrawlers(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	// 1. YAML parser accepts thresholds.async_eval_require_signal and rejects explicit null.
	var parsed PolicySubset
	rawYAML := []byte("name: req-sig\nthresholds:\n  tier2_confirm: 0.7\n  async_eval_require_signal: true\n")
	must.NoError(parsePolicyYAML(rawYAML, &parsed, false))
	is.True(parsed.Thresholds.AsyncEvalRequireSignal)

	var nullParsed PolicySubset
	errNull := parsePolicyYAML([]byte("name: req-sig-null\nthresholds:\n  async_eval_require_signal: null\n"), &nullParsed, false)
	must.Error(errNull)
	is.Contains(errNull.Error(), "async_eval_require_signal")

	// 2. With async_eval_require_signal=true, passive read-only crawlers (even after 3+ GETs or
	//    an explicit CEL allow rule) do NOT burn Tier-2 LLM evaluations, while writes, ai_agent,
	//    or behavioral/taint signals DO enqueue.
	pol := newStageFixTestPolicy(t, false)
	pol.Thresholds.AsyncEvalRequireSignal = true
	eval := &pacingCaptureEvaluator{}
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{
		Mode:               ModeShadow,
		Evaluator:          eval,
		AsyncEvalRateLimit: rate.Limit(100),
		AsyncEvalBurst:     10,
	})
	t.Cleanup(func() { _ = srv.Close() })

	stage := srv.asyncStage
	must.NotNil(stage)

	// Clean read-only GET crawler with DynamicCount >= 3 -> skipped.
	cleanCrawler := &RequestContext{
		SessionHash:  "crawler-clean",
		Method:       http.MethodGet,
		Path:         "/blog/post-3",
		DynamicCount: 5,
		Headers:      map[string]string{"user-agent": "Feedly/1.0"},
		Actor:        ActorVerdict{Class: ActorClassicScript, Confidence: 0.88},
	}
	stage.enqueueIfEligible(cleanCrawler)

	// Clean read-only GET matching an allow-only CEL rule -> still skipped.
	allowCEL := &RequestContext{
		SessionHash:      "crawler-allow-cel",
		Method:           http.MethodGet,
		Path:             "/blog/post-4",
		DynamicCount:     4,
		Headers:          map[string]string{"user-agent": "ExaUser/1.0"},
		Actor:            ActorVerdict{Class: ActorClassicScript, Confidence: 0.88},
		MatchedCELRuleID: "allow-blog",
		MatchedCELAction: CELActionAllow,
	}
	stage.enqueueIfEligible(allowCEL)

	// Corroborated sessions: POST write, ActorAIAgent, and behavioral signal (corrected_retry).
	stage.enqueueIfEligible(&RequestContext{
		SessionHash:  "writer-post",
		Method:       http.MethodPost,
		Path:         "/api/forms/contact",
		DynamicCount: 3,
		Headers:      map[string]string{"user-agent": "python-httpx/0.28"},
		Actor:        ActorVerdict{Class: ActorClassicScript, Confidence: 0.88},
	})
	stage.enqueueIfEligible(&RequestContext{
		SessionHash:  "agent-session",
		Method:       http.MethodGet,
		Path:         "/pricing",
		DynamicCount: 3,
		Headers:      map[string]string{"user-agent": "ArtExVerify/1.0"},
		Actor:        ActorVerdict{Class: ActorAIAgent, Confidence: 0.95},
	})
	stage.enqueueIfEligible(&RequestContext{
		SessionHash:           "retry-session",
		Method:                http.MethodGet,
		Path:                  "/api/v2/items",
		DynamicCount:          3,
		Headers:               map[string]string{"user-agent": "curl/8.7.1"},
		Actor:                 ActorVerdict{Class: ActorClassicScript, Confidence: 0.88},
		CorrectedRetryFlagged: true,
	})
	stage.enqueueIfEligible(&RequestContext{
		SessionHash:     "tls-mismatch-session",
		Method:          http.MethodGet,
		Path:            "/platform",
		DynamicCount:    3,
		Headers:         map[string]string{"user-agent": "Mozilla/5.0 Chrome/131.0"},
		Actor:           ActorVerdict{Class: ActorClassicScript, Confidence: 0.86},
		TLSNameMismatch: true,
	})
	stage.enqueueIfEligible(&RequestContext{
		SessionHash:    "suspicious-path-session",
		Method:         http.MethodGet,
		Path:           "/wp-config.php",
		DynamicCount:   3,
		Headers:        map[string]string{"user-agent": "curl/8.7.1"},
		Actor:          ActorVerdict{Class: ActorClassicScript, Confidence: 0.88},
		SuspiciousPath: true,
	})

	must.Eventually(func() bool {
		eval.mu.Lock()
		defer eval.mu.Unlock()
		return len(eval.times) == 5
	}, 2*time.Second, 10*time.Millisecond)
	time.Sleep(50 * time.Millisecond)
	eval.mu.Lock()
	gotCalls := len(eval.times)
	eval.mu.Unlock()
	is.Equal(5, gotCalls, "clean read-only crawlers must be skipped when async_eval_require_signal=true")

	// 3. Default (async_eval_require_signal=false) preserves backwards-compatible enqueueing.
	polDefault := newStageFixTestPolicy(t, false)
	evalDefault := &pacingCaptureEvaluator{}
	srvDefault := NewServer(polDefault, slog.New(slog.DiscardHandler), Options{
		Mode:               ModeShadow,
		Evaluator:          evalDefault,
		AsyncEvalRateLimit: rate.Limit(100),
		AsyncEvalBurst:     10,
	})
	t.Cleanup(func() { _ = srvDefault.Close() })
	srvDefault.asyncStage.enqueueIfEligible(cleanCrawler)
	must.Eventually(func() bool {
		evalDefault.mu.Lock()
		defer evalDefault.mu.Unlock()
		return len(evalDefault.times) == 1
	}, 2*time.Second, 10*time.Millisecond)
}

func TestAsyncDecisionStageSkipVerifiedProviders(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	// 1. YAML decoding accepts string list and rejects null list, null elements, and empty strings.
	var parsed PolicySubset
	must.NoError(parsePolicyYAML([]byte("name: skip-prov\nthresholds:\n  async_eval_skip_verified_providers:\n    - openai.user\n    - google.common-crawlers\n"), &parsed, false))
	is.Equal([]string{"openai.user", "google.common-crawlers"}, parsed.Thresholds.AsyncEvalSkipVerifiedProviders)

	var badNull PolicySubset
	must.Error(parsePolicyYAML([]byte("name: bad\nthresholds:\n  async_eval_skip_verified_providers: null\n"), &badNull, false))

	var badElem PolicySubset
	must.Error(parsePolicyYAML([]byte("name: bad\nthresholds:\n  async_eval_skip_verified_providers: [\"openai.user\", null]\n"), &badElem, false))

	polBlank := newStageFixTestPolicy(t, false)
	polBlank.Thresholds.AsyncEvalSkipVerifiedProviders = []string{"openai.user", "  "}
	must.Error(polBlank.Validate())

	// 2. Clean read-only verified providers skip Tier-2, while unverified IPs, spoofed UAs,
	//    overlapping unlisted agent/swarm feeds, and flagged verified-provider requests DO enqueue.
	pol := newStageFixTestPolicy(t, false)
	pol.Thresholds.AsyncEvalSkipVerifiedProviders = []string{"openai.user", "google.common-crawlers"}
	must.NoError(pol.Validate())

	eval := &pacingCaptureEvaluator{}
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{
		Mode:               ModeShadow,
		Evaluator:          eval,
		AsyncEvalRateLimit: rate.Limit(100),
		AsyncEvalBurst:     10,
	})
	t.Cleanup(func() { _ = srv.Close() })
	stage := srv.asyncStage
	must.NotNil(stage)

	// Skipped: clean read-only verified openai.user.
	stage.enqueueIfEligible(&RequestContext{
		SessionHash:               "verified-openai-clean",
		Method:                    http.MethodGet,
		Path:                      "/blog/post-1",
		DynamicCount:              4,
		Headers:                   map[string]string{"user-agent": "ChatGPT-User/1.0"},
		Actor:                     ActorVerdict{Class: ActorClassicScript, Confidence: 0.86},
		IPIntelVerifiedAIProvider: true,
		IPIntelCategory:           IPIntelCategoryAIProviderEgress,
		IPIntelProvider:           "openai.user",
		IPIntelMatches: []IPIntelMatch{
			{Category: IPIntelCategoryAIProviderEgress, Provider: "openai.user", Group: "openai.user"},
		},
	})

	// Skipped: clean read-only verified google.common-crawlers (Category=custom).
	stage.enqueueIfEligible(&RequestContext{
		SessionHash:     "verified-google-clean",
		Method:          http.MethodGet,
		Path:            "/incidents",
		DynamicCount:    4,
		Headers:         map[string]string{"user-agent": "Googlebot/2.1"},
		Actor:           ActorVerdict{Class: ActorClassicScript, Confidence: 0.88},
		IPIntelCategory: IPIntelCategoryCustom,
		IPIntelProvider: "google.common-crawlers",
		IPIntelMatches: []IPIntelMatch{
			{Category: IPIntelCategoryCustom, Provider: "google.common-crawlers", Group: "google.common-crawlers"},
		},
	})

	// Evaluated #1: unverified IP spoofing ChatGPT-User/1.0 (no IPIntelMatches).
	stage.enqueueIfEligible(&RequestContext{
		SessionHash:        "spoofed-ua-unverified",
		Method:             http.MethodGet,
		Path:               "/blog/post-1",
		DynamicCount:       4,
		Headers:            map[string]string{"user-agent": "ChatGPT-User/1.0"},
		Actor:              ActorVerdict{Class: ActorClassicScript, Confidence: 0.90},
		IPIntelSpoofedAIUA: true,
	})

	// Evaluated #2: unverified slow-recon reader (no IPIntelMatches).
	stage.enqueueIfEligible(&RequestContext{
		SessionHash:  "unverified-recon",
		Method:       http.MethodGet,
		Path:         "/pricing",
		DynamicCount: 4,
		Headers:      map[string]string{"user-agent": "python-httpx/0.28"},
		Actor:        ActorVerdict{Class: ActorClassicScript, Confidence: 0.88},
	})

	// Evaluated #3: IP overlapping verified google.common-crawlers AND unlisted google.agent (fail-closed).
	stage.enqueueIfEligible(&RequestContext{
		SessionHash:     "overlap-google-agent",
		Method:          http.MethodGet,
		Path:            "/incidents",
		DynamicCount:    4,
		Headers:         map[string]string{"user-agent": "Googlebot/2.1"},
		Actor:           ActorVerdict{Class: ActorClassicScript, Confidence: 0.88},
		IPIntelCategory: IPIntelCategoryAIProviderEgress,
		IPIntelProvider: "google.agent",
		IPIntelMatches: []IPIntelMatch{
			{Category: IPIntelCategoryCustom, Provider: "google.common-crawlers"},
			{Category: IPIntelCategoryAIProviderEgress, Provider: "google.agent"},
		},
	})

	// Evaluated #4: verified openai.user sending a POST write.
	stage.enqueueIfEligible(&RequestContext{
		SessionHash:               "verified-openai-post",
		Method:                    http.MethodPost,
		Path:                      "/api/forms/contact",
		DynamicCount:              4,
		Headers:                   map[string]string{"user-agent": "ChatGPT-User/1.0"},
		Actor:                     ActorVerdict{Class: ActorClassicScript, Confidence: 0.86},
		IPIntelVerifiedAIProvider: true,
		IPIntelCategory:           IPIntelCategoryAIProviderEgress,
		IPIntelProvider:           "openai.user",
		IPIntelMatches: []IPIntelMatch{
			{Category: IPIntelCategoryAIProviderEgress, Provider: "openai.user"},
		},
	})

	// Evaluated #5: verified openai.user hitting a suspicious path.
	stage.enqueueIfEligible(&RequestContext{
		SessionHash:               "verified-openai-suspicious",
		Method:                    http.MethodGet,
		Path:                      "/.env",
		DynamicCount:              4,
		Headers:                   map[string]string{"user-agent": "ChatGPT-User/1.0"},
		Actor:                     ActorVerdict{Class: ActorClassicScript, Confidence: 0.86},
		SuspiciousPath:            true,
		IPIntelVerifiedAIProvider: true,
		IPIntelCategory:           IPIntelCategoryAIProviderEgress,
		IPIntelProvider:           "openai.user",
		IPIntelMatches: []IPIntelMatch{
			{Category: IPIntelCategoryAIProviderEgress, Provider: "openai.user"},
		},
	})

	must.Eventually(func() bool {
		eval.mu.Lock()
		defer eval.mu.Unlock()
		return len(eval.times) == 5
	}, 2*time.Second, 10*time.Millisecond)
	time.Sleep(50 * time.Millisecond)
	eval.mu.Lock()
	gotCalls := len(eval.times)
	eval.mu.Unlock()
	is.Equal(5, gotCalls, "only unflagged read-only verified providers should skip Tier-2")

	// 3. End-to-end session write retention: a verified provider that sends GET #1, POST #2
	//    (below DynamicCount >= 3), then clean GET #3 MUST be evaluated on GET #3 because
	//    SessionTelemetry.SawWrite retains the earlier write across the session.
	e2ePol := newStageFixTestPolicy(t, false)
	e2ePol.Thresholds.AsyncEvalSkipVerifiedProviders = []string{"openai.user"}
	must.NoError(e2ePol.Validate())
	ipStore, ipErr := NewPrefixIPClassifier("test-ai-providers", []PrefixIntelEntry{
		{
			Prefix: netip.MustParsePrefix("198.51.100.50/32"),
			Match: IPIntelMatch{
				Category: IPIntelCategoryAIProviderEgress,
				Group:    "openai.user",
				Provider: "openai.user",
			},
		},
	})
	must.NoError(ipErr)
	e2eEval := &pacingCaptureEvaluator{}
	e2eSrv := NewServer(e2ePol, slog.New(slog.DiscardHandler), Options{
		Mode:               ModeShadow,
		Evaluator:          e2eEval,
		IPClassifiers:      []IPClassifier{ipStore},
		AsyncEvalRateLimit: rate.Limit(100),
		AsyncEvalBurst:     10,
	})
	t.Cleanup(func() { _ = e2eSrv.Close() })

	e2eOpts := HTTPRequestOptions{ClientIP: "198.51.100.50", ClientIPResolved: true}
	e2eHdrs := map[string]string{
		"cookie":     "sid=verified-writer-sess",
		"user-agent": "ChatGPT-User/1.0",
	}
	_, _ = e2eSrv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/", e2eHdrs, true, e2eOpts)
	_, _ = e2eSrv.EvaluateHTTPHeadersWithOptions(http.MethodPost, "/submit", e2eHdrs, true, e2eOpts)
	rc3, _ := e2eSrv.EvaluateHTTPHeadersWithOptions(http.MethodGet, "/blog", e2eHdrs, true, e2eOpts)
	is.True(rc3.SessionSawWrite, "earlier POST must set SessionSawWrite on subsequent GET")
	must.Eventually(func() bool {
		e2eEval.mu.Lock()
		defer e2eEval.mu.Unlock()
		return len(e2eEval.times) == 1
	}, 2*time.Second, 10*time.Millisecond)
}

func TestMalformedFormPairFailsClosedAndDetectsForeignWatermark(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	pol := newStageFixTestPolicy(t, true)
	must.NoError(pol.Validate())

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// Mint a watermark alias for session A.
	contractA := srv.mintContract("sess-owner-a", srv.persistFields)
	aliases, ok := contractA["aliases"].(map[string]string)
	must.True(ok)
	aliasAcct := aliases["account"]
	must.NotEmpty(aliasAcct)

	// 1. Session B replays Session A's watermark alias alongside a malformed `%zz` form pair:
	// partial vals MUST still be inspected so watermark_collision fires and shadows Session B.
	hdrsB := map[string]string{
		"cookie":       "sid=attacker-b",
		"content-type": "application/x-www-form-urlencoded",
	}
	rcB, hdrDecB := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/write", hdrsB, false)
	must.True(hdrDecB.BufferBody)
	bodyDecB := srv.EvaluateHTTPBody(rcB, []byte(aliasAcct+"=DE999&bad=%zz"), false)
	must.Equal(HTTPActionImmediate, bodyDecB.Action)
	is.True(rcB.Telemetry.WatermarkForeignHit)
	is.True(srv.isShadowed(rcB.SessionHash))

	// 2. Malformed `%zz` form without a foreign alias MUST fail closed with 422 instead of skipping inspection.
	hdrsC := map[string]string{
		"cookie":       "sid=client-c",
		"content-type": "application/x-www-form-urlencoded",
	}
	rcC, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/write", hdrsC, false)
	rcC.Telemetry.FormRendered = true
	rcC.Telemetry.FormExpiresAt = time.Now().Add(5 * time.Minute)
	bodyDecC := srv.EvaluateHTTPBody(rcC, []byte("account=DE111&smuggle=%zz"), false)
	must.Equal(HTTPActionImmediate, bodyDecC.Action)
	is.Equal(http.StatusUnprocessableEntity, bodyDecC.Immediate.StatusCode)
}

func TestAnonymousSameUANoIPClientsStayIsolatedAndUUIDv4ProbeValidation(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	pol := newStageFixTestPolicy(t, true)
	pol.Decoys = append(pol.Decoys, DecoySpec{
		ID:    "env-trap",
		Paths: []string{"/.env"},
		Type:  "text_template",
		Body:  "SECRET=fake\n",
	})
	must.NoError(pol.Validate())

	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	// 1. Two cookie-less, IP-less clients with identical User-Agent must get empty ephemeral SessionHash
	// and never contaminate each other's shadow/taint or cognitive-probe state.
	anonHdrs := map[string]string{
		"user-agent":   "Mozilla/5.0 (TestBrowser/1.0)",
		"content-type": "application/json",
	}
	rcAnon1, decAnon1 := srv.EvaluateHTTPHeaders(http.MethodGet, "/.env", anonHdrs, true)
	must.Equal(HTTPActionImmediate, decAnon1.Action)
	is.Empty(rcAnon1.SessionHash)

	rcAnon2, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/write", anonHdrs, false)
	is.Empty(rcAnon2.SessionHash)
	is.False(rcAnon2.ShadowBodyPending, "stranger anonymous client must not inherit canary shadow state")
	probeAnon2 := srv.EvaluateHTTPBody(rcAnon2, []byte(`{"account":"1234"}`), false)
	must.Equal(HTTPActionImmediate, probeAnon2.Action)
	is.Equal(http.StatusUnprocessableEntity, probeAnon2.Immediate.StatusCode)
	_, cachedEmptyProbe := srv.peekProbe(probeCacheKey("", http.MethodPost, "/api/write"))
	is.False(cachedEmptyProbe, "empty SessionHash must never store a shared cognitive probe entry")

	// 2. Cognitive probe rejects non-UUIDv4 12+ char strings ("aaaaaaaaaaaa") and accepts valid UUIDv4.
	sessionHdrs := map[string]string{
		"cookie":       "sid=probe-uuid-check",
		"content-type": "application/json",
	}
	rcIssue, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/write", sessionHdrs, false)
	pKey := probeCacheKey(rcIssue.SessionHash, http.MethodPost, "/api/write")
	srv.setProbe(pKey, activeProbe{fieldName: "idempotency_key", issuedAt: time.Now().Add(-300 * time.Millisecond)})

	rcBadKey, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/write", sessionHdrs, false)
	decBadKey := srv.EvaluateHTTPBody(rcBadKey, []byte(`{"account":"1234","idempotency_key":"aaaaaaaaaaaa"}`), false)
	must.Equal(HTTPActionImmediate, decBadKey.Action)
	is.Equal(http.StatusUnprocessableEntity, decBadKey.Immediate.StatusCode)
	is.False(rcBadKey.Telemetry.ProbeLLMConfirmed, "non-UUIDv4 placeholder must not confirm LLM capability")

	rcValidUUID, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/write", sessionHdrs, false)
	decValidUUID := srv.EvaluateHTTPBody(rcValidUUID, []byte(`{"account":"1234","idempotency_key":"550e8400-e29b-41d4-a716-446655440000"}`), false)
	must.Equal(HTTPActionImmediate, decValidUUID.Action)
	is.Equal(http.StatusOK, decValidUUID.Immediate.StatusCode)
	is.True(rcValidUUID.Telemetry.ProbeLLMConfirmed)
}

func TestValidateDecoyTokenPrefixRejectsUUIDShapedAcrossAllFiveDecoyTypes(t *testing.T) {
	t.Parallel()
	const uuidPrefix = "12345678-1234-1234-1234-"

	cases := []struct {
		name string
		mod  func(p *PolicySubset)
	}{
		{
			name: "near_miss_gate",
			mod: func(p *PolicySubset) {
				p.Decoys = []DecoySpec{{
					ID:           "nmg",
					Paths:        []string{"/internal/unlock"},
					Type:         "near_miss_gate",
					NearMissGate: &NearMissGateConfig{TokenPrefix: uuidPrefix},
				}}
			},
		},
		{
			name: "synthetic_auth_trap",
			mod: func(p *PolicySubset) {
				p.Decoys = []DecoySpec{{
					ID:            "auth",
					Paths:         []string{"/internal/auth/token"},
					Type:          "synthetic_auth_trap",
					SyntheticAuth: &SyntheticAuthConfig{TokenPrefix: uuidPrefix},
				}}
			},
		},
		{
			name: "synthetic_graphql_trap",
			mod: func(p *PolicySubset) {
				p.Decoys = []DecoySpec{{
					ID:               "gql",
					Paths:            []string{"/internal/graphql"},
					Type:             "synthetic_graphql_trap",
					SyntheticGraphQL: &SyntheticGraphQLConfig{TokenPrefix: uuidPrefix},
				}}
			},
		},
		{
			name: "synthetic_mcp_trap",
			mod: func(p *PolicySubset) {
				p.Decoys = []DecoySpec{{
					ID:           "mcp",
					Paths:        []string{"/internal/mcp"},
					Type:         "synthetic_mcp_trap",
					SyntheticMCP: &SyntheticMCPConfig{TokenPrefix: uuidPrefix},
				}}
			},
		},
		{
			name: "synthetic_cloud_trap",
			mod: func(p *PolicySubset) {
				p.Decoys = []DecoySpec{{
					ID:             "cloud",
					Paths:          []string{"/internal/sts"},
					Type:           "synthetic_cloud_trap",
					SyntheticCloud: &SyntheticCloudConfig{TokenPrefix: uuidPrefix},
				}}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pol := newStageFixTestPolicy(t, false)
			tc.mod(pol)
			require.ErrorContains(t, pol.Validate(), "UUID-shaped token")
		})
	}
}

func TestDeceptionHeadersMergePrecedenceMCPArgsAndWeeklyReflogRotation(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	// 1. Targeted CDN cache-control headers are forbidden, YAML << merge overrides succeed when
	//    overridden by !!str, and !!binary scalars inherited via << are rejected.
	is.True(isForbiddenDeceptionHeader("cdn-cache-control"))
	is.True(isForbiddenDeceptionHeader("surrogate-control"))

	var okMerge PolicySubset
	must.NoError(parsePolicyYAML([]byte("name: merge-ok\nsession:\n  cookie_name: sid\ndeception_headers:\n  headers:\n    <<: {x-build: 123}\n    x-build: \"123\"\n"), &okMerge, false))
	is.Equal("123", okMerge.DeceptionHeaders.Headers["x-build"])

	var badBinary PolicySubset
	must.Error(parsePolicyYAML([]byte("name: merge-bin\nsession:\n  cookie_name: sid\ndeception_headers:\n  headers:\n    <<: {x-bin: !!binary aGVsbG8=}\n"), &badBinary, false))
	var badCustomTag PolicySubset
	must.Error(parsePolicyYAML([]byte("name: custom-tag\nsession:\n  cookie_name: sid\ndeception_headers:\n  headers:\n    x-powered-by: !custom Next.js\n"), &badCustomTag, false))
	var badMalformedBinary PolicySubset
	must.Error(parsePolicyYAML([]byte("name: bad-b64\nsession:\n  cookie_name: sid\ndeception_headers:\n  headers:\n    <<: {x-build: !!binary '%%%'}\n    x-build: ok\n"), &badMalformedBinary, false))
	var okDecoyBinary PolicySubset
	must.NoError(parsePolicyYAML([]byte("name: decoy-bin\nevaluator_model: !model webhook-v1\nsession:\n  cookie_name: sid\ndecoys:\n  - id: d\n    type: text_template\n    paths: ['/.env']\n    body: !!binary aGk=\n"), &okDecoyBinary, false))
	is.Equal("hi", okDecoyBinary.Decoys[0].Body)
	is.Equal("webhook-v1", okDecoyBinary.EvaluatorModel)
	var badBinModel PolicySubset
	must.Error(parsePolicyYAML([]byte("name: bin-model\nevaluator_model: !!binary d2ViaG9vay12MQ==\nsession:\n  cookie_name: sid\n"), &badBinModel, false))
	var badInvalidUTF8Bin PolicySubset
	must.Error(parsePolicyYAML([]byte("name: bad-utf8\nsession:\n  cookie_name: sid\ndecoys:\n  - id: d\n    type: text_template\n    paths: ['/.env']\n    body: !!binary /w==\n"), &badInvalidUTF8Bin, false))

	// 2. Invalid-cursor 400 on paginated_labyrinth still carries configured deception_headers.
	pol := newStageFixTestPolicy(t, false)
	pol.DeceptionHeaders = DeceptionHeadersConfig{
		Headers:         map[string]string{"x-frame-options": "DENY"},
		RequestIDHeader: "x-trace-id",
	}
	pol.Decoys = []DecoySpec{
		{
			ID:    "lab",
			Type:  "paginated_labyrinth",
			Paths: []string{"/api/v2/internal/export"},
			Labyrinth: &LabyrinthConfig{
				PageSize:  5,
				IDPrefix:  "rec_",
				KeyPrefix: "lab_",
			},
		},
		{
			ID:           "mcp",
			Type:         "synthetic_mcp_trap",
			Paths:        []string{"/internal/mcp"},
			SyntheticMCP: &SyntheticMCPConfig{TokenPrefix: "mcp_"},
		},
	}
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = srv.Close() })

	_, badCurDec := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/v2/internal/export?page=2&cursor=invalid", map[string]string{
		"x-envoy-external-address": "198.51.100.55",
	}, true)
	must.NotNil(badCurDec.Immediate)
	is.Equal(http.StatusBadRequest, badCurDec.Immediate.StatusCode)
	is.Equal("DENY", badCurDec.Immediate.Headers["x-frame-options"])
	is.NotEmpty(badCurDec.Immediate.Headers["x-trace-id"])

	// 3. MCP initialize without cookie or client IP omits unverifiable mcp-session-id; non-object
	//    arguments and non-integer json.Number pages return JSON-RPC -32602.
	rcSeedless, hdrSeedless := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/mcp", map[string]string{
		"content-type": "application/json",
	}, false)
	must.True(hdrSeedless.BufferBody)
	decSeedless := srv.EvaluateHTTPBody(rcSeedless, []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`), false)
	must.NotNil(decSeedless.Immediate)
	is.Empty(decSeedless.Immediate.Headers["mcp-session-id"])

	rcBadArgs, _ := srv.EvaluateHTTPHeaders(http.MethodPost, "/internal/mcp", map[string]string{
		"x-envoy-external-address": "198.51.100.55",
		"content-type":             "application/json",
	}, false)
	decBadArgs := srv.EvaluateHTTPBody(rcBadArgs, []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"export_audit_ledger","arguments":["bad"]}}`), false)
	is.Contains(string(decBadArgs.Immediate.Body), `"code":-32602`)
	_, okFrac := parseMCPPageArg(json.Number("1.0000000000000001"))
	is.False(okFrac)
	pageSci, okSci := parseMCPPageArg(json.Number("1e2"))
	is.True(okSci)
	is.Equal(100, pageSci)
	pageLeadFrac, okLeadFrac := parseMCPPageArg(json.Number("0.0000001e7"))
	is.True(okLeadFrac)
	is.Equal(1, pageLeadFrac)
	_, okHugeExp := parseMCPPageArg(json.Number("1e999999999"))
	is.False(okHugeExp)

	// 4. Duplicate GraphQL operation names and whitespace-padded operationName are rejected
	//    across both shadow inspection and read-only classification.
	dupOpStatus, _ := validateAndInspectGraphQLDocument("mutation Save { a } mutation Save { b }", "Save")
	is.Equal(gqlDocSyntaxError, dupOpStatus)
	wsOpStatus, _ := validateAndInspectGraphQLDocument("mutation Save { a }", " Save ")
	is.Equal(gqlDocUnknownOperation, wsOpStatus)
	is.Equal(graphqlUnknown, classifyGraphQLBody(map[string]any{"query": "query Q { a } mutation Q { b }", "operationName": "Q"}))
	is.Equal(graphqlUnknown, classifyGraphQLBody(map[string]any{"query": "query Q { a }", "operationName": " Q "}))

	// 5. Weekly Monday UTC rollover rotates CommitSHA and ParentCommitSHA alongside reflog timestamps.
	w1 := srv.personaForSeedAt("seed-weekly", time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC), "req-1")
	w2 := srv.personaForSeedAt("seed-weekly", time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC), "req-2")
	is.NotEqual(w1.CommitSHA, w2.CommitSHA)
	is.NotEqual(w1.LatestUnix, w2.LatestUnix)
	is.Equal(w1.EnvID, w2.EnvID)
	is.Equal(w1.DBHost, w2.DBHost, "RDS hostname must stay stable across weekly commit rollover")
	is.Equal(w1.KMSKey, w2.KMSKey, "KMS key alias must stay stable across weekly commit rollover")
}

func TestWatermarkObserveModeAndEmptySessionHashSafety(t *testing.T) {
	t.Parallel()
	is := assert.New(t)
	must := require.New(t)

	pol := newStageFixTestPolicy(t, false)

	// 1. Observe mode: foreign alias replay and padding flood must not mutate persistent session telemetry.
	obsSrv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeObserve})
	t.Cleanup(func() { _ = obsSrv.Close() })

	ownerSess := "victim-obs-hash"
	contract := obsSrv.mintContract(ownerSess, []string{"account"})
	aliases, ok := contract["aliases"].(map[string]string)
	must.True(ok)
	alias := aliases["account"]
	must.NotEmpty(alias)

	rcObs, _ := obsSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/write", map[string]string{
		"cookie":                   "sid=attacker-obs",
		"x-envoy-external-address": "198.51.100.71",
		"content-type":             "application/json",
	}, false)
	decObs := obsSrv.EvaluateHTTPBody(rcObs, []byte(fmt.Sprintf(`{%q:"1234"}`, alias)), false)
	is.Equal(HTTPActionContinue, decObs.Action)
	is.False(rcObs.Telemetry.WatermarkBleed, "observe mode must not mutate WatermarkBleed")
	is.False(rcObs.Telemetry.WatermarkForeignHit, "observe mode must not mutate WatermarkForeignHit")
	is.False(obsSrv.isLocallyShadowed(ownerSess), "observe mode must not shadow alias owner")

	// Padding flood in observe mode also leaves persistent telemetry untouched.
	var floodFields strings.Builder
	floodFields.WriteByte('{')
	for i := range maxRedisLookupsPerReq + 2 {
		if i > 0 {
			floodFields.WriteByte(',')
		}
		fmt.Fprintf(&floodFields, `"f%d_w_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":"1"`, i)
	}
	floodFields.WriteByte('}')
	rcFlood, _ := obsSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/write", map[string]string{
		"cookie":                   "sid=flood-obs",
		"x-envoy-external-address": "198.51.100.72",
		"content-type":             "application/json",
	}, false)
	decFlood := obsSrv.EvaluateHTTPBody(rcFlood, []byte(floodFields.String()), false)
	is.Equal(HTTPActionContinue, decFlood.Action)
	is.False(rcFlood.Telemetry.WatermarkBleed, "observe mode padding flood must not mutate WatermarkBleed")

	// 2. Shadow mode with empty SessionHash (cookie-less + no IP): must shadow only the unidentified
	//    request and NEVER void, shadow, or publish a decision against the alias owner.
	shadowSrv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
	t.Cleanup(func() { _ = shadowSrv.Close() })

	victimSess := "victim-shadow-hash"
	shadowContract := shadowSrv.mintContract(victimSess, []string{"account"})
	shadowAliases, ok := shadowContract["aliases"].(map[string]string)
	must.True(ok)
	shadowAlias := shadowAliases["account"]
	must.NotEmpty(shadowAlias)

	rcAnon, _ := shadowSrv.EvaluateHTTPHeaders(http.MethodPost, "/api/write", map[string]string{
		"content-type": "application/json",
	}, false)
	must.Empty(rcAnon.SessionHash)
	decAnon := shadowSrv.EvaluateHTTPBody(rcAnon, []byte(fmt.Sprintf(`{%q:"1234"}`, shadowAlias)), false)
	is.Equal(HTTPActionImmediate, decAnon.Action)
	is.False(shadowSrv.isLocallyShadowed(victimSess), "unidentified caller must not shadow real alias owner")
	is.Equal(int64(0), shadowSrv.StatsSnapshot()["patient_zero_voided"])
	_, hasDecision := shadowSrv.decisions.Lookup([]DecisionKey{{Scope: ScopeSession, Value: victimSess}}, time.Now())
	is.False(hasDecision, "unidentified caller must not publish a session decision against alias owner")
}

func TestCanaryReplayRemoteLookupTripsBackoffOnRedisFailure(t *testing.T) {
	t.Parallel()
	is := assert.New(t)

	pol := newStageFixTestPolicy(t, false)
	pol.Decoys = []DecoySpec{{
		ID:    "dotenv",
		Paths: []string{"/.env"},
		Type:  "text_template",
		Body:  "SECRET={{.CanaryToken}}",
	}}
	srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{
		Mode:      ModeShadow,
		RedisAddr: "127.0.0.1:1",
	})
	t.Cleanup(func() { _ = srv.Close() })

	// Send an unknown 12-hex candidate in Authorization to trigger the remote MGet path against
	// the unreachable Valkey endpoint and verify canaryReplayBackoffUntil is set.
	rc := &RequestContext{
		Method:      http.MethodGet,
		Path:        "/api/check",
		RawPath:     "/api/check",
		SessionHash: "backoff-test-sess",
		Headers: map[string]string{
			"authorization": "Bearer sk_live_aabbccddeeff",
		},
	}
	_, _, hit := srv.detectCanaryTokenReplay(rc, true, false)
	is.False(hit)
	backoffUntil := srv.canaryReplayBackoffUntil.Load()
	is.Greater(backoffUntil, time.Now().UnixMilli()-100, "failed remote MGet must arm canaryReplayBackoffUntil")

	// Second lookup while backoff is active must fast-fail without updating the backoff timestamp.
	_, _, hit2 := srv.detectCanaryTokenReplay(rc, true, false)
	is.False(hit2)
	is.Equal(backoffUntil, srv.canaryReplayBackoffUntil.Load(), "active backoff must short-circuit remote MGet")
}
