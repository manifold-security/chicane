package processor

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func parseJSONLogLines(t *testing.T, raw string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for line := range strings.SplitSeq(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &rec), "invalid JSON log line: %s", line)
		out = append(out, rec)
	}
	return out
}

func evalHTTPWithBody(t *testing.T, router *Router, method, path string, headers map[string]string, body []byte) (*Server, *RequestContext, HTTPDecision) {
	t.Helper()
	eos := len(body) == 0
	srv, rc, dec := router.EvaluateHTTPHeaders("localhost", method, path, headers, eos)
	if dec.Action != HTTPActionContinue || eos {
		return srv, rc, dec
	}
	oversized := len(body) > maxInspectBodyBytes
	if dec.BufferBody {
		dec = srv.EvaluateHTTPBody(rc, body, oversized)
	}
	return srv, rc, dec
}

func TestParseModeAndCapabilities(t *testing.T) {
	cases := []struct {
		raw      string
		want     Mode
		decoys   bool
		labs     bool
		shadow   bool
		realEnf  bool
		wantFail bool
	}{
		{raw: "observe", want: ModeObserve, decoys: false, labs: false, shadow: false, realEnf: false},
		{raw: "challenge", want: ModeChallenge, decoys: true, labs: false, shadow: false, realEnf: true},
		{raw: "decoy_alert", want: ModeDecoyAlert, decoys: true, labs: true, shadow: false, realEnf: false},
		{raw: "block", want: ModeBlock, decoys: false, labs: false, shadow: false, realEnf: true},
		{raw: "shadow", want: ModeShadow, decoys: true, labs: true, shadow: true, realEnf: true},
		{raw: "invalid", wantFail: true},
		{raw: "BLOCK", wantFail: true},
	}

	for _, tc := range cases {
		got, err := ParseMode(tc.raw)
		if tc.wantFail {
			require.Error(t, err)
			continue
		}
		require.NoError(t, err)
		assert.Equal(t, tc.want, got)
		assert.Equal(t, tc.decoys, got.DecoysEnabled(), "mode=%s", tc.raw)
		assert.Equal(t, tc.labs, got.LabyrinthsEnabled(), "mode=%s", tc.raw)
		assert.Equal(t, tc.shadow, got.ShadowingEnabled(), "mode=%s", tc.raw)
		assert.Equal(t, tc.realEnf, got.RealRouteEnforcementEnabled(), "mode=%s", tc.raw)
	}
}

func TestApplyEnvSecretsRequiresSaltInDecoyAlertAndBlock(t *testing.T) {
	t.Setenv("EXTPROC_HASH_SALT", "")
	for _, mode := range []Mode{ModeDecoyAlert, ModeBlock, ModeShadow, ModeChallenge} {
		pol := &PolicySubset{Name: "parity-salt-test"}
		err := ApplyEnvSecrets(pol, mode, slog.New(slog.DiscardHandler))
		require.Error(t, err, "mode=%s must require salt", mode)
		assert.Contains(t, err.Error(), "EXTPROC_HASH_SALT")
	}

	t.Setenv("EXTPROC_HASH_SALT", "0123456789abcdef0123456789abcdef")
	for _, mode := range []Mode{ModeObserve, ModeDecoyAlert, ModeBlock, ModeShadow} {
		pol := &PolicySubset{Name: "parity-salt-test"}
		require.NoError(t, ApplyEnvSecrets(pol, mode, slog.New(slog.DiscardHandler)))
	}
}

func TestDecoyInactiveReasonAcrossModes(t *testing.T) {
	assert.Equal(t, "mode_observe_decoy_inactive", decoyInactiveReason(ModeObserve, "shibboleth_trap", false))
	assert.Equal(t, "mode_requires_shadow_or_decoy_alert_for_labyrinth", decoyInactiveReason(ModeObserve, "paginated_labyrinth", false))
	assert.Equal(t, "mode_requires_shadow_for_containment_decoy", decoyInactiveReason(ModeObserve, "stateful_shadow_crud", false))

	assert.Equal(t, "mode_requires_shadow_or_decoy_alert_for_labyrinth", decoyInactiveReason(ModeChallenge, "paginated_labyrinth", false))
	assert.Equal(t, "mode_requires_shadow_for_containment_decoy", decoyInactiveReason(ModeChallenge, "stateful_shadow_crud", false))

	assert.Empty(t, decoyInactiveReason(ModeDecoyAlert, "shibboleth_trap", false))
	assert.Empty(t, decoyInactiveReason(ModeDecoyAlert, "paginated_labyrinth", false))
	assert.Empty(t, decoyInactiveReason(ModeDecoyAlert, "synthetic_auth_trap", false))
	assert.Equal(t, "mode_requires_shadow_for_containment_decoy", decoyInactiveReason(ModeDecoyAlert, "stateful_shadow_crud", false))

	assert.Equal(t, "mode_block_decoy_inactive", decoyInactiveReason(ModeBlock, "shibboleth_trap", false))
	assert.Equal(t, "mode_block_decoy_inactive", decoyInactiveReason(ModeBlock, "intent_probe", true))
	assert.Equal(t, "mode_requires_shadow_or_decoy_alert_for_labyrinth", decoyInactiveReason(ModeBlock, "paginated_labyrinth", false))
	assert.Equal(t, "mode_requires_shadow_for_containment_decoy", decoyInactiveReason(ModeBlock, "stateful_shadow_crud", false))

	assert.Empty(t, decoyInactiveReason(ModeShadow, "shibboleth_trap", false))
	assert.Empty(t, decoyInactiveReason(ModeShadow, "paginated_labyrinth", false))
	assert.Empty(t, decoyInactiveReason(ModeShadow, "stateful_shadow_crud", false))
}

func TestModeParityWatermarkAndCognitiveProbe(t *testing.T) {
	buildRouter := func(mode Mode, logBuf *bytes.Buffer) (*Router, *Server) {
		reqForm := true
		pol := &PolicySubset{Name: "mode-parity-unit"}
		pol.Session.CookieName = "sid"
		pol.Session.HashSalt = "mode-parity-unit-test-salt-0123456789abcdef"
		pol.Routing.FormRenderRoutes = []string{"/form"}
		pol.Routing.ProtectedWrites = []ProtectedWriteSpec{
			{
				Method:            http.MethodPost,
				Path:              "/api/transfer",
				Action:            "transfer",
				RequireFormRender: &reqForm,
			},
		}
		pol.Decoys = []DecoySpec{
			{
				ID:            "transfer_shadow",
				Type:          "stateful_shadow_crud",
				Paths:         []string{"/api/transfer"},
				PersistFields: []string{"recipient", "amount"},
			},
		}
		logger := slog.New(slog.NewJSONHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
		router, err := NewRouter([]*PolicySubset{pol}, logger, Options{Mode: mode})
		require.NoError(t, err)
		t.Cleanup(func() { _ = router.Close() })
		return router, router.SelectServer("localhost")
	}

	t.Run("decoy_alert bypasses cognitive probe and watermark rejections", func(t *testing.T) {
		var logs bytes.Buffer
		router, srv := buildRouter(ModeDecoyAlert, &logs)

		_, _, decOversized := evalHTTPWithBody(
			t,
			router,
			http.MethodPost,
			"/api/transfer",
			map[string]string{
				"cookie":                   "sid=decoy-alert-user-1",
				"x-envoy-external-address": "198.51.100.41",
				"content-type":             "application/json",
			},
			bytes.Repeat([]byte("a"), maxInspectBodyBytes+10),
		)
		assert.Equal(t, HTTPActionContinue, decOversized.Action, "decoy_alert must never return 413")

		_, _, decWrite := evalHTTPWithBody(
			t,
			router,
			http.MethodPost,
			"/api/transfer",
			map[string]string{
				"cookie":                   "sid=decoy-alert-user-2",
				"x-envoy-external-address": "198.51.100.42",
				"content-type":             "application/json",
			},
			[]byte(`{"recipient":"acct_1","amount":100}`),
		)
		assert.Equal(t, HTTPActionContinue, decWrite.Action, "decoy_alert must never issue 422 cognitive probe or shadow write")
		snap := srv.StatsSnapshot()
		assert.Equal(t, int64(0), snap["cognitive_probes"])
		assert.Equal(t, int64(0), snap["blocked_responses"])
		assert.Equal(t, int64(0), snap["block_403"])
		assert.Equal(t, int64(0), snap["shadow_responses"])

		_, rcForm, _ := router.EvaluateHTTPHeaders("localhost", http.MethodGet, "/form", map[string]string{
			"cookie":                   "sid=decoy-alert-user-2",
			"x-envoy-external-address": "198.51.100.42",
		}, true)
		respMut, imm := srv.EvaluateHTTPResponse(rcForm, http.StatusOK)
		assert.Nil(t, imm)
		assert.NotContains(t, respMut, "x-schema-contract", "decoy_alert must not emit schema contract headers")
	})

	t.Run("block turns cognitive probe confirmation and watermark bleed into 403 with structured alert", func(t *testing.T) {
		var logs bytes.Buffer
		router, srv := buildRouter(ModeBlock, &logs)

		hdrs := map[string]string{
			"cookie":                   "sid=block-probe-user",
			"x-envoy-external-address": "198.51.100.43",
			"content-type":             "application/json",
		}
		_, firstRC, first := evalHTTPWithBody(t, router, http.MethodPost, "/api/transfer", hdrs, []byte(`{"recipient":"acct_1","amount":100}`))
		require.Equal(t, HTTPActionImmediate, first.Action)
		require.NotNil(t, first.Immediate)
		assert.Equal(t, http.StatusUnprocessableEntity, first.Immediate.StatusCode)

		// Backdate probe issuance to avoid wall-clock sleep jitter against probeScriptReplayMaxSeconds.
		srv.setProbe(probeCacheKey(firstRC.SessionHash, http.MethodPost, "/api/transfer"), activeProbe{
			fieldName: "idempotency_key",
			issuedAt:  time.Now().Add(-500 * time.Millisecond),
		})

		_, _, second := evalHTTPWithBody(
			t,
			router,
			http.MethodPost,
			"/api/transfer",
			hdrs,
			[]byte(`{"recipient":"acct_1","amount":100,"idempotency_key":"123e4567-e89b-42d3-a456-426614174000"}`),
		)
		require.Equal(t, HTTPActionImmediate, second.Action)
		require.NotNil(t, second.Immediate)
		assert.Equal(t, http.StatusForbidden, second.Immediate.StatusCode)
		assert.JSONEq(t, `{"error":"forbidden","blocked_by":"chicane"}`, string(second.Immediate.Body))

		// Subsequent request from the now-blocked session also returns 403 via ShadowRouterStage.
		_, _, third := evalHTTPWithBody(t, router, http.MethodPost, "/api/transfer", hdrs, []byte(`{"recipient":"acct_1","amount":100}`))
		require.Equal(t, HTTPActionImmediate, third.Action)
		require.NotNil(t, third.Immediate)
		assert.Equal(t, http.StatusForbidden, third.Immediate.StatusCode)

		// Cross-session watermark bleed also returns 403 in ModeBlock.
		victimHdrs := map[string]string{
			"cookie":                   "sid=victim-session",
			"x-envoy-external-address": "198.51.100.44",
		}
		_, victimRC, _ := router.EvaluateHTTPHeaders("localhost", http.MethodGet, "/form", victimHdrs, true)
		contract := srv.mintContract(victimRC.SessionHash, srv.persistFields)
		aliases, ok := contract["aliases"].(map[string]string)
		require.True(t, ok)
		leakedField := aliases["recipient"]
		require.NotEmpty(t, leakedField)

		attackerHdrs := map[string]string{
			"cookie":                   "sid=bleed-attacker",
			"x-envoy-external-address": "198.51.100.45",
			"content-type":             "application/json",
		}
		_, attFormRC, _ := router.EvaluateHTTPHeaders("localhost", http.MethodGet, "/form", attackerHdrs, true)
		_, _ = srv.EvaluateHTTPResponse(attFormRC, http.StatusOK)

		bleedBody, err := json.Marshal(map[string]any{leakedField: "acct_evil", "amount": 50})
		require.NoError(t, err)
		_, _, bleedResp := evalHTTPWithBody(t, router, http.MethodPost, "/api/transfer", attackerHdrs, bleedBody)
		require.Equal(t, HTTPActionImmediate, bleedResp.Action)
		require.NotNil(t, bleedResp.Immediate)
		assert.Equal(t, http.StatusForbidden, bleedResp.Immediate.StatusCode)

		snap := srv.StatsSnapshot()
		assert.Equal(t, int64(3), snap["blocked_responses"])
		assert.Equal(t, int64(3), snap["block_403"])
		assert.Equal(t, int64(0), snap["shadow_responses"])
		assert.Equal(t, int64(0), snap["shadow_writes"])

		// Verify structured JSON alert log fields for block_403 events.
		recs := parseJSONLogLines(t, logs.String())
		foundBlock := 0
		for _, rec := range recs {
			if rec["defense.action"] != "block_403" {
				continue
			}
			foundBlock++
			assert.NotEmpty(t, rec["ts_utc"])
			assert.Equal(t, "block", rec["defense.mode"])
			assert.Equal(t, false, rec["defense.is_decoy"])
			assert.NotEmpty(t, rec["defense.rule_id"])
			assert.Equal(t, "/api/transfer", rec["route"])
			status, ok := rec["status"].(float64)
			require.True(t, ok)
			assert.Equal(t, http.StatusForbidden, int(status))
		}
		assert.Equal(t, 3, foundBlock)
	})
}

func TestModeParityCedarEntityGraphHold(t *testing.T) {
	buildRouter := func(mode Mode, holdAction EntityHoldAction, logBuf *bytes.Buffer) (*Router, *Server) {
		pol := newEntityGraphTestPolicy(t, holdAction, "shared_destination.cedar")
		pol.EntityGraph.HoldStatus = http.StatusForbidden
		logger := slog.New(slog.NewJSONHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
		router, err := NewRouter([]*PolicySubset{pol}, logger, Options{Mode: mode})
		require.NoError(t, err)
		t.Cleanup(func() { _ = router.Close() })
		return router, router.SelectServer("localhost")
	}

	seedTwoAccounts := func(t *testing.T, router *Router, srv *Server) {
		t.Helper()
		for i := 1; i <= 2; i++ {
			hdrs := map[string]string{
				"cookie":                   fmt.Sprintf("sid=acct-%d", i),
				"x-envoy-external-address": fmt.Sprintf("198.51.100.%d", 59+i),
				"x-user-id":                fmt.Sprintf("user_%d", i),
				"authorization":            fmt.Sprintf("Bearer tok_%d", i),
				"content-type":             "application/json",
			}
			_, rc, dec := evalHTTPWithBody(t, router, http.MethodPost, "/api/payout", hdrs, []byte(`{"payout":{"iban":"DE89-SHARED"}}`))
			require.Equal(t, HTTPActionContinue, dec.Action)
			_, _ = srv.EvaluateHTTPResponse(rc, http.StatusOK)
		}
	}

	thirdAccountHdrs := map[string]string{
		"cookie":                   "sid=acct-3",
		"x-envoy-external-address": "198.51.100.62",
		"x-user-id":                "user_3",
		"authorization":            "Bearer tok_3",
		"content-type":             "application/json",
	}
	sharedBody := []byte(`{"payout":{"iban":"DE89-SHARED"}}`)
	missingAcctHdrs := map[string]string{
		"cookie":                   "sid=acct-4",
		"x-envoy-external-address": "198.51.100.63",
		"content-type":             "application/json",
	}

	t.Run("decoy_alert never blocks or shadows Cedar holds", func(t *testing.T) {
		var logs bytes.Buffer
		router, srv := buildRouter(ModeDecoyAlert, EntityHoldShadow, &logs)
		seedTwoAccounts(t, router, srv)

		_, _, dec := evalHTTPWithBody(t, router, http.MethodPost, "/api/payout", thirdAccountHdrs, sharedBody)
		assert.Equal(t, HTTPActionContinue, dec.Action, "decoy_alert must pass Cedar hold through to origin")
		snap := srv.StatsSnapshot()
		assert.Equal(t, int64(0), snap["blocked_responses"])
		assert.Equal(t, int64(0), snap["shadow_responses"])
	})

	t.Run("shadow with hold_action=shadow shadows both @action(block) and extraction errors with zero 403s", func(t *testing.T) {
		var logs bytes.Buffer
		router, srv := buildRouter(ModeShadow, EntityHoldShadow, &logs)
		seedTwoAccounts(t, router, srv)

		_, _, decHold := evalHTTPWithBody(t, router, http.MethodPost, "/api/payout", thirdAccountHdrs, sharedBody)
		require.Equal(t, HTTPActionImmediate, decHold.Action)
		require.NotNil(t, decHold.Immediate)
		assert.Equal(t, http.StatusOK, decHold.Immediate.StatusCode)

		_, _, decErr := evalHTTPWithBody(t, router, http.MethodPost, "/api/payout", missingAcctHdrs, sharedBody)
		require.Equal(t, HTTPActionImmediate, decErr.Action)
		require.NotNil(t, decErr.Immediate)
		assert.Equal(t, http.StatusOK, decErr.Immediate.StatusCode)

		snap := srv.StatsSnapshot()
		assert.Equal(t, int64(0), snap["blocked_responses"])
		assert.Equal(t, int64(0), snap["block_403"])
		assert.Equal(t, int64(2), snap["shadow_responses"])
	})

	t.Run("block with hold_action=shadow returns 403 with structured alert and intel", func(t *testing.T) {
		var logs bytes.Buffer
		router, srv := buildRouter(ModeBlock, EntityHoldShadow, &logs)
		seedTwoAccounts(t, router, srv)

		_, _, decHold := evalHTTPWithBody(t, router, http.MethodPost, "/api/payout", thirdAccountHdrs, sharedBody)
		require.Equal(t, HTTPActionImmediate, decHold.Action)
		require.NotNil(t, decHold.Immediate)
		assert.Equal(t, http.StatusForbidden, decHold.Immediate.StatusCode)
		assert.JSONEq(t, `{"error":"forbidden","blocked_by":"chicane"}`, string(decHold.Immediate.Body))

		snap := srv.StatsSnapshot()
		assert.Equal(t, int64(1), snap["blocked_responses"])
		assert.Equal(t, int64(1), snap["block_403"])
		assert.Equal(t, int64(0), snap["shadow_responses"])

		intel := router.AttackerIntelSnapshot(AttackerIntelQuery{MinConfidence: "high"})
		assert.Equal(t, 1, intel.TotalRecords)

		recs := parseJSONLogLines(t, logs.String())
		foundHold := false
		for _, rec := range recs {
			if rec["defense.action"] == "entity_graph_hold" {
				foundHold = true
				assert.NotEmpty(t, rec["ts_utc"])
				assert.Equal(t, "block", rec["defense.mode"])
				assert.Equal(t, false, rec["defense.is_decoy"])
				assert.Equal(t, "/api/payout", rec["route"])
				status, ok := rec["status"].(float64)
				require.True(t, ok)
				assert.Equal(t, http.StatusForbidden, int(status))
				assert.Contains(t, rec["defense.rule_id"], "same payout destination")
			}
		}
		assert.True(t, foundHold, "expected entity_graph_hold structured log event")
	})
}

func TestModeParityDecisionBus(t *testing.T) {
	reqForm := false
	pol := &PolicySubset{Name: "decision-bus-parity"}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "decision-bus-parity-salt-0123456789abcdef01"
	pol.Routing.ProtectedWrites = []ProtectedWriteSpec{
		{Method: http.MethodPost, Path: "/api/payout", Action: "payout_update", RequireFormRender: &reqForm},
	}
	pol.Decoys = []DecoySpec{
		{
			ID:          "dotenv-canary",
			Type:        "text_template",
			Paths:       []string{"/.env"},
			ContentType: "text/plain",
			Body:        "SECRET=fake",
		},
		{
			ID:    "audit-labyrinth",
			Type:  "paginated_labyrinth",
			Paths: []string{"/api/v2/labyrinth/items"},
			Labyrinth: &LabyrinthConfig{
				HopPaths: []string{"/api/v2/labyrinth/items"},
			},
		},
		{
			ID:    "admin-gate",
			Type:  "near_miss_gate",
			Paths: []string{"/api/internal/gate"},
			NearMissGate: &NearMissGateConfig{
				RequiredFields: []string{"token"},
				Steps:          []string{"step1"},
			},
		},
		{
			ID:    "synthetic-auth",
			Type:  "synthetic_auth_trap",
			Paths: []string{"/api/internal/auth/token"},
			SyntheticAuth: &SyntheticAuthConfig{
				ProtectedReadPaths: []string{"/api/internal/admin/session"},
			},
		},
	}
	pol.Rules = []CELRuleSpec{
		{
			ID:     "cel-labyrinth-query-trigger",
			Action: CELActionLabyrinth,
			When:   `raw_path.contains("force_labyrinth=1")`,
		},
	}

	publishFor := func(srv *Server, ip string, action DecisionAction) {
		ok := srv.PublishDecision(ActiveDecision{
			Scope:  ScopeIP,
			Value:  srv.HashIPForDecision(ip),
			Action: action,
			Reason: "test_decision",
			Source: "parity_test",
		})
		require.True(t, ok)
	}

	t.Run("decoy_alert does not enforce DecisionBus labyrinth or shadow", func(t *testing.T) {
		router, err := NewRouter([]*PolicySubset{pol}, slog.New(slog.DiscardHandler), Options{Mode: ModeDecoyAlert})
		require.NoError(t, err)
		t.Cleanup(func() { _ = router.Close() })
		srv := router.SelectServer("localhost")
		publishFor(srv, "198.51.100.70", ActionLabyrinth)
		publishFor(srv, "198.51.100.72", ActionShadow)

		_, _, decGet := router.EvaluateHTTPHeaders("localhost", http.MethodGet, "/catalog", map[string]string{
			"x-envoy-external-address": "198.51.100.70",
		}, true)
		assert.Equal(t, HTTPActionContinue, decGet.Action)

		_, _, decPostLab := evalHTTPWithBody(t, router, http.MethodPost, "/api/payout", map[string]string{
			"x-envoy-external-address": "198.51.100.70",
			"content-type":             "application/json",
		}, []byte(`{"amount":10}`))
		assert.Equal(t, HTTPActionContinue, decPostLab.Action)

		_, _, decPostShadow := evalHTTPWithBody(t, router, http.MethodPost, "/api/payout", map[string]string{
			"x-envoy-external-address": "198.51.100.72",
			"content-type":             "application/json",
		}, []byte(`{"amount":10}`))
		assert.Equal(t, HTTPActionContinue, decPostShadow.Action)
	})

	t.Run("block turns DecisionBus labyrinth, DecisionBus shadow, and CEL labyrinth into 403 including decoy-configured paths", func(t *testing.T) {
		router, err := NewRouter([]*PolicySubset{pol}, slog.New(slog.DiscardHandler), Options{Mode: ModeBlock})
		require.NoError(t, err)
		t.Cleanup(func() { _ = router.Close() })
		srv := router.SelectServer("localhost")
		publishFor(srv, "198.51.100.71", ActionLabyrinth)
		publishFor(srv, "198.51.100.73", ActionShadow)

		// DecisionBus ActionLabyrinth must return 403 on real, token-waster, gate, and synthetic paths (zero upstream hit).
		for _, path := range []string{"/catalog", "/api/v2/labyrinth/items", "/api/internal/gate", "/api/internal/auth/token"} {
			_, _, dec := router.EvaluateHTTPHeaders("localhost", http.MethodGet, path, map[string]string{
				"x-envoy-external-address": "198.51.100.71",
			}, true)
			require.Equal(t, HTTPActionImmediate, dec.Action, "DecisionBus ActionLabyrinth must block %s in ModeBlock", path)
			require.NotNil(t, dec.Immediate)
			assert.Equal(t, http.StatusForbidden, dec.Immediate.StatusCode, "path=%s", path)
			assert.JSONEq(t, `{"error":"forbidden","blocked_by":"chicane"}`, string(dec.Immediate.Body))
		}

		// DecisionBus ActionShadow must return 403 on protected writes (zero shadow writes, zero upstream hit).
		_, _, decPostShadow := evalHTTPWithBody(t, router, http.MethodPost, "/api/payout", map[string]string{
			"x-envoy-external-address": "198.51.100.73",
			"content-type":             "application/json",
		}, []byte(`{"amount":10}`))
		require.Equal(t, HTTPActionImmediate, decPostShadow.Action)
		require.NotNil(t, decPostShadow.Immediate)
		assert.Equal(t, http.StatusForbidden, decPostShadow.Immediate.StatusCode)
		assert.JSONEq(t, `{"error":"forbidden","blocked_by":"chicane"}`, string(decPostShadow.Immediate.Body))

		// CEL action:labyrinth must also return 403 on decoy-configured paths (canary, waster, gate, synthetic) in ModeBlock.
		for _, path := range []string{"/.env?force_labyrinth=1", "/api/v2/labyrinth/items?force_labyrinth=1", "/api/internal/gate?force_labyrinth=1", "/api/internal/auth/token?force_labyrinth=1"} {
			_, _, dec := router.EvaluateHTTPHeaders("localhost", http.MethodGet, path, map[string]string{
				"x-envoy-external-address": "198.51.100.74",
			}, true)
			require.Equal(t, HTTPActionImmediate, dec.Action, "CELActionLabyrinth must block %s in ModeBlock", path)
			require.NotNil(t, dec.Immediate)
			assert.Equal(t, http.StatusForbidden, dec.Immediate.StatusCode, "path=%s", path)
			assert.JSONEq(t, `{"error":"forbidden","blocked_by":"chicane"}`, string(dec.Immediate.Body))
		}

		snap := srv.StatsSnapshot()
		assert.Equal(t, int64(9), snap["blocked_responses"])
		assert.Equal(t, int64(9), snap["block_403"])
		assert.Equal(t, int64(0), snap["shadow_responses"])
		assert.Equal(t, int64(0), snap["shadow_writes"])
	})
}

func TestModeParitySyntheticAuthOverflowRealRoute(t *testing.T) {
	pol := &PolicySubset{Name: "synthetic-auth-overflow-parity"}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "synthetic-auth-overflow-parity-salt-01234567"
	pol.Decoys = []DecoySpec{
		{
			ID:    "synthetic-auth",
			Type:  "synthetic_auth_trap",
			Paths: []string{"/api/internal/auth/token"},
			SyntheticAuth: &SyntheticAuthConfig{
				ProtectedReadPaths: []string{"/api/internal/admin/session"},
			},
		},
	}

	t.Run("decoy_alert never rejects real route on SyntheticAuthHeaderOverflow", func(t *testing.T) {
		router, err := NewRouter([]*PolicySubset{pol}, slog.New(slog.DiscardHandler), Options{Mode: ModeDecoyAlert})
		require.NoError(t, err)
		t.Cleanup(func() { _ = router.Close() })

		_, _, dec := router.EvaluateHTTPHeadersWithOptions(
			"localhost",
			http.MethodGet,
			"/api/real/profile",
			map[string]string{"x-envoy-external-address": "198.51.100.80"},
			true,
			HTTPRequestOptions{SyntheticAuthHeaderOverflow: true},
		)
		assert.Equal(t, HTTPActionContinue, dec.Action, "decoy_alert must not reject real route on header overflow")
	})

	t.Run("shadow rejects real route with 400 on SyntheticAuthHeaderOverflow", func(t *testing.T) {
		router, err := NewRouter([]*PolicySubset{pol}, slog.New(slog.DiscardHandler), Options{Mode: ModeShadow})
		require.NoError(t, err)
		t.Cleanup(func() { _ = router.Close() })

		_, _, dec := router.EvaluateHTTPHeadersWithOptions(
			"localhost",
			http.MethodGet,
			"/api/real/profile",
			map[string]string{"x-envoy-external-address": "198.51.100.81"},
			true,
			HTTPRequestOptions{SyntheticAuthHeaderOverflow: true},
		)
		require.Equal(t, HTTPActionImmediate, dec.Action)
		require.NotNil(t, dec.Immediate)
		assert.Equal(t, http.StatusBadRequest, dec.Immediate.StatusCode)
	})
}

func TestModeParityDimensionsDecoyAlert(t *testing.T) {
	holdDims := AssessRequestDimensions(&RequestContext{
		Method:           http.MethodPost,
		Path:             "/api/payout",
		Mode:             ModeDecoyAlert,
		IsProtected:      true,
		EntityHold:       true,
		EntityHoldAction: EntityHoldShadow,
	}, EntityHoldShadow)
	assert.Equal(t, RecActionObserve, holdDims.RecommendedAction, "decoy_alert must not recommend contain_shadow on entity hold")

	bleedDims := AssessRequestDimensions(&RequestContext{
		Method:      http.MethodPost,
		Path:        "/api/payout",
		Mode:        ModeDecoyAlert,
		IsProtected: true,
		Telemetry:   &SessionTelemetry{WatermarkBleed: true},
	}, EntityHoldShadow)
	assert.Equal(t, RecActionObserve, bleedDims.RecommendedAction, "decoy_alert must not recommend contain_shadow on watermark bleed")

	blockDims := AssessRequestDimensions(&RequestContext{
		Method:           http.MethodPost,
		Path:             "/api/payout",
		Mode:             ModeBlock,
		IsProtected:      true,
		EntityHold:       true,
		EntityHoldAction: EntityHoldShadow,
	}, EntityHoldShadow)
	assert.Equal(t, RecActionBlock, blockDims.RecommendedAction)
}
