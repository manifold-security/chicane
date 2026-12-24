package processor

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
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

func TestParseMode(t *testing.T) {
	cases := []struct {
		raw      string
		want     Mode
		decoys   bool
		labs     bool
		keeps    bool
		realEnf  bool
		wantFail bool
	}{
		{raw: "observe", want: ModeObserve, decoys: false, labs: false, keeps: false, realEnf: false},
		{raw: "challenge", want: ModeChallenge, decoys: true, labs: false, keeps: false, realEnf: true},
		{raw: "decoy_alert", want: ModeDecoyAlert, decoys: true, labs: true, keeps: false, realEnf: false},
		{raw: "block", want: ModeBlock, decoys: false, labs: false, keeps: true, realEnf: true},
		{raw: "shadow", want: ModeShadow, decoys: true, labs: true, keeps: true, realEnf: true},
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
		assert.Equal(t, tc.labs, got.labyrinthsEnabled(), "mode=%s", tc.raw)
		assert.Equal(t, tc.keeps, got.keepsFromOrigin(), "mode=%s", tc.raw)
		assert.Equal(t, tc.realEnf, got.enforcesRoutes(), "mode=%s", tc.raw)
	}
}

func TestActiveModesRequireSalt(t *testing.T) {
	t.Setenv("EXTPROC_HASH_SALT", "")
	for _, mode := range []Mode{ModeDecoyAlert, ModeBlock, ModeShadow, ModeChallenge} {
		pol := &PolicySubset{Name: "modes-salt-test"}
		err := ApplyEnvSecrets(pol, mode, slog.New(slog.DiscardHandler))
		require.Error(t, err, "mode=%s must require salt", mode)
		assert.Contains(t, err.Error(), "EXTPROC_HASH_SALT")
	}

	t.Setenv("EXTPROC_HASH_SALT", "0123456789abcdef0123456789abcdef")
	for _, mode := range []Mode{ModeObserve, ModeDecoyAlert, ModeBlock, ModeShadow} {
		pol := &PolicySubset{Name: "modes-salt-test"}
		require.NoError(t, ApplyEnvSecrets(pol, mode, slog.New(slog.DiscardHandler)))
	}
}

func TestModesDecoyInactiveReason(t *testing.T) {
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

func TestModesWatermarkAndProbe(t *testing.T) {
	buildRouter := func(mode Mode, logBuf *bytes.Buffer) (*Router, *Server) {
		reqForm := true
		pol := &PolicySubset{Name: "modes-unit"}
		pol.Session.CookieName = "sid"
		pol.Session.HashSalt = "modes-unit-test-salt-0123456789abcdef"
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
		assert.Equal(t, int64(0), snap["shadow_responses"])

		_, rcForm, _ := router.EvaluateHTTPHeaders("localhost", http.MethodGet, "/form", map[string]string{
			"cookie":                   "sid=decoy-alert-user-2",
			"x-envoy-external-address": "198.51.100.42",
		}, true)
		respMut, imm := srv.EvaluateHTTPResponse(rcForm, http.StatusOK)
		assert.Nil(t, imm)
		assert.NotContains(t, respMut, "x-schema-contract", "decoy_alert must not emit schema contract headers")
	})

	t.Run("block turns cognitive probe confirmation and watermark bleed into 403 and logs the rule", func(t *testing.T) {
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
		assert.JSONEq(t, `{"error":"forbidden"}`, string(second.Immediate.Body))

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
			assert.Equal(t, "block", rec["defense.mode"])
			assert.Equal(t, false, rec["defense.is_decoy"])
			assert.NotEmpty(t, rec["defense.rule_id"])
		}
		assert.Equal(t, 3, foundBlock)
	})
}

func TestModesEntityHold(t *testing.T) {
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
		assert.Equal(t, int64(2), snap["shadow_responses"])
	})

	t.Run("block with hold_action=shadow returns 403 and logs the rule", func(t *testing.T) {
		var logs bytes.Buffer
		router, srv := buildRouter(ModeBlock, EntityHoldShadow, &logs)
		seedTwoAccounts(t, router, srv)

		_, _, decHold := evalHTTPWithBody(t, router, http.MethodPost, "/api/payout", thirdAccountHdrs, sharedBody)
		require.Equal(t, HTTPActionImmediate, decHold.Action)
		require.NotNil(t, decHold.Immediate)
		assert.Equal(t, http.StatusForbidden, decHold.Immediate.StatusCode)
		assert.JSONEq(t, `{"error":"forbidden"}`, string(decHold.Immediate.Body))

		snap := srv.StatsSnapshot()
		assert.Equal(t, int64(1), snap["blocked_responses"])
		assert.Equal(t, int64(0), snap["shadow_responses"])

		// A rule on a real route can hit a real user, so the address is not exported to a WAF.
		assert.Zero(t, router.AttackerIntelSnapshot(AttackerIntelQuery{}).TotalRecords)

		recs := parseJSONLogLines(t, logs.String())
		foundHold := false
		for _, rec := range recs {
			if rec["defense.action"] == "entity_graph_hold" {
				foundHold = true
				assert.Equal(t, "block", rec["defense.mode"])
				assert.Contains(t, rec["defense.rule_id"], "same payout destination")
			}
		}
		assert.True(t, foundHold, "expected entity_graph_hold structured log event")
	})
}

func TestModesDecisionBus(t *testing.T) {
	reqForm := false
	pol := &PolicySubset{Name: "decision-bus-modes"}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "decision-bus-modes-salt-0123456789abcdef01"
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
			Source: "modes_test",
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
			assert.JSONEq(t, `{"error":"forbidden"}`, string(dec.Immediate.Body))
		}

		// DecisionBus ActionShadow must return 403 on protected writes (zero shadow writes, zero upstream hit).
		_, _, decPostShadow := evalHTTPWithBody(t, router, http.MethodPost, "/api/payout", map[string]string{
			"x-envoy-external-address": "198.51.100.73",
			"content-type":             "application/json",
		}, []byte(`{"amount":10}`))
		require.Equal(t, HTTPActionImmediate, decPostShadow.Action)
		require.NotNil(t, decPostShadow.Immediate)
		assert.Equal(t, http.StatusForbidden, decPostShadow.Immediate.StatusCode)
		assert.JSONEq(t, `{"error":"forbidden"}`, string(decPostShadow.Immediate.Body))

		// CEL action:labyrinth must also return 403 on decoy-configured paths (canary, waster, gate, synthetic) in ModeBlock.
		for _, path := range []string{"/.env?force_labyrinth=1", "/api/v2/labyrinth/items?force_labyrinth=1", "/api/internal/gate?force_labyrinth=1", "/api/internal/auth/token?force_labyrinth=1"} {
			_, _, dec := router.EvaluateHTTPHeaders("localhost", http.MethodGet, path, map[string]string{
				"x-envoy-external-address": "198.51.100.74",
			}, true)
			require.Equal(t, HTTPActionImmediate, dec.Action, "CELActionLabyrinth must block %s in ModeBlock", path)
			require.NotNil(t, dec.Immediate)
			assert.Equal(t, http.StatusForbidden, dec.Immediate.StatusCode, "path=%s", path)
			assert.JSONEq(t, `{"error":"forbidden"}`, string(dec.Immediate.Body))
		}

		snap := srv.StatsSnapshot()
		assert.Equal(t, int64(9), snap["blocked_responses"])
		assert.Equal(t, int64(0), snap["shadow_responses"])
		assert.Equal(t, int64(0), snap["shadow_writes"])
	})
}

func TestModesAuthHeaderOverflow(t *testing.T) {
	pol := &PolicySubset{Name: "synthetic-auth-overflow-modes"}
	pol.Session.CookieName = "sid"
	pol.Session.HashSalt = "synthetic-auth-overflow-modes-salt-01234567"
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

func TestModesDimensions(t *testing.T) {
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

const modesPolicy = `
name: modes
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
rules:
  - id: settings-probe
    action: shadow
    quarantine: session
    when: 'method == "POST" && path == "/api/account/settings" && header(headers, "x-probe") != ""'
decoys:
  - id: shadow-settings
    type: stateful_shadow_crud
    paths: ["/api/account/settings"]
    confirmation_prefix: SET-
    persist_fields: ["role"]
  - id: weak-jwt
    type: synthetic_auth_trap
    paths: ["/api/internal/token"]
    synthetic_auth:
      weak_signing_secret: staging-ci-2026
      protected_read_paths: ["/api/internal/account"]
  - id: backups
    type: paginated_labyrinth
    paths: ["/backups/archive"]
    labyrinth:
      format: html_autoindex
      id_prefix: bkp_
`

func newModeServer(t *testing.T, mode Mode, logs io.Writer) *Server {
	t.Helper()
	pol, err := loadPolicyFromYAML(t, modesPolicy)
	require.NoError(t, err)

	srv := NewServer(pol, slog.New(slog.NewJSONHandler(logs, nil)), Options{Mode: mode})
	t.Cleanup(func() { _ = srv.Close() })

	return srv
}

// logLine returns the one logged decision with the given action.
func logLine(t *testing.T, logs, action string) map[string]any {
	t.Helper()
	var found []map[string]any
	for _, rec := range parseJSONLogLines(t, logs) {
		if rec["defense.action"] == action {
			found = append(found, rec)
		}
	}
	require.Len(t, found, 1, "log lines with action %s", action)

	return found[0]
}

// A decoy token planted outside the site is evidence of theft in every mode. Only the modes
// that serve decoys may act on it: block mode acts on rules for real routes alone.
func TestModesDecoyCredentialOnRealRoute(t *testing.T) {
	t.Parallel()
	forged := buildTestWeakJWT(t, "staging-ci-2026", map[string]any{"alg": "HS256", "typ": "JWT"}, map[string]any{"role": "admin"})
	planted := mintLureToken("0123456789abcdef0123456789abcdef", "modes", "wiki-page")

	for _, cred := range []struct{ name, token, action, enforcedAttr string }{
		{"planted token", planted, "canary_token_replay", "defense.canary_enforced"},
		{"forged weak-key JWT", forged, "canary_jwt_forged", "defense.replay_enforced"},
	} {
		for mode, enforced := range map[Mode]bool{ModeObserve: false, ModeBlock: false, ModeDecoyAlert: true, ModeShadow: true} {
			t.Run(cred.name+", "+string(mode), func(t *testing.T) {
				t.Parallel()
				var logs bytes.Buffer
				srv := newModeServer(t, mode, &logs)

				rc, dec := srv.EvaluateHTTPHeaders(http.MethodGet, "/api/account/profile", map[string]string{
					"authorization":            "Bearer " + cred.token,
					"cookie":                   evasionSessionCookie,
					"x-envoy-external-address": evasionClientIP,
				}, true)

				assert.Equal(t, HTTPActionContinue, dec.Action, "the real route still answers")
				line := logLine(t, logs.String(), cred.action)
				assert.Equal(t, enforced, line[cred.enforcedAttr])
				assert.NotEmpty(t, line["defense.rule_id"])
				assert.Equal(t, mode == ModeShadow, srv.isShadowed(rc.SessionHash))
			})
		}
	}
}

// In block mode a quarantined session is refused, whatever its body looks like; in
// decoy_alert mode the rule only reports.
func TestModesQuarantine(t *testing.T) {
	t.Parallel()
	const originStatus = 0
	write := func(srv *Server, cookie, probe string, body []byte, oversized bool) int {
		rc, dec := srv.EvaluateHTTPHeaders(http.MethodPost, "/api/account/settings", map[string]string{
			"cookie":                   cookie,
			"x-probe":                  probe,
			"content-type":             "application/json",
			"x-envoy-external-address": evasionClientIP,
		}, false)
		if dec.Action == HTTPActionContinue && dec.BufferBody {
			dec = srv.EvaluateHTTPBody(rc, body, oversized)
		}
		if dec.Action != HTTPActionImmediate {
			return originStatus
		}

		return dec.Immediate.StatusCode
	}
	const bystander = "sid=evasion-bystander"
	body := []byte(`{"role":"admin"}`)

	t.Run("block", func(t *testing.T) {
		t.Parallel()
		var logs bytes.Buffer
		srv := newModeServer(t, ModeBlock, &logs)

		assert.Equal(t, originStatus, write(srv, evasionSessionCookie, "", body, false), "clean before the rule fires")
		assert.Equal(t, http.StatusForbidden, write(srv, evasionSessionCookie, "1", body, false))
		assert.Equal(t, "settings-probe", logLine(t, logs.String(), actionBlock403)["defense.rule_id"])

		assert.Equal(t, http.StatusForbidden, write(srv, evasionSessionCookie, "", body, false))
		assert.Equal(t, http.StatusForbidden, write(srv, evasionSessionCookie, "", body, true), "oversized")
		assert.Equal(t, http.StatusForbidden, write(srv, evasionSessionCookie, "", []byte(`{"role":"a","role":"b"}`), false), "duplicate key")
		assert.Equal(t, originStatus, write(srv, bystander, "", body, false))
		assert.Zero(t, srv.StatsSnapshot()["shadow_writes"])
	})

	t.Run("decoy_alert", func(t *testing.T) {
		t.Parallel()
		srv := newModeServer(t, ModeDecoyAlert, io.Discard)

		assert.Equal(t, originStatus, write(srv, evasionSessionCookie, "1", body, false))
		assert.Equal(t, originStatus, write(srv, evasionSessionCookie, "", body, false))
	})
}

func TestModesAutoindexLabyrinth(t *testing.T) {
	t.Parallel()
	for mode, served := range map[Mode]bool{ModeObserve: false, ModeChallenge: false, ModeBlock: false, ModeDecoyAlert: true, ModeShadow: true} {
		t.Run(string(mode), func(t *testing.T) {
			t.Parallel()
			srv := newModeServer(t, mode, io.Discard)

			_, dec := srv.EvaluateHTTPHeaders(http.MethodGet, "/backups/archive", stockHeaders(evasionSessionCookie, evasionClientIP), true)

			assert.Equal(t, served, dec.Action == HTTPActionImmediate)
		})
	}
}

// A decoy host has no backend: block mode serves no decoys, yet must not let a request on.
func TestModesDecoyVHost(t *testing.T) {
	t.Parallel()
	const decoyHostPolicy = `
name: staging-decoy
hosts: [staging-api.example.test]
session:
  cookie_name: sid
  hash_salt: 0123456789abcdef0123456789abcdef
decoy_vhost:
  enabled: true
  site_name: "Example Internal Staging"
  robots_disallow_all: true
decoys:
  - id: staging-auth
    type: synthetic_auth_trap
    paths: [/api/internal/auth/token]
    synthetic_auth:
      protected_read_paths: [/api/internal/admin/session]
`
	for _, via := range []adapter{standaloneAdapter, envoyAdapter} {
		for _, tc := range []struct {
			method, path string
			body         []byte
			want         int
		}{
			{http.MethodGet, "/", nil, http.StatusForbidden},
			{http.MethodGet, "/static/app.js", nil, http.StatusForbidden},
			{http.MethodGet, "/api/internal/auth/token", nil, http.StatusForbidden},
			{http.MethodPost, "/api/internal/auth/token", []byte(`{"client_id":"a"}`), http.StatusForbidden},
			{http.MethodPost, "/api/anything", []byte(`{"a":1}`), http.StatusForbidden},
			{http.MethodGet, "/robots.txt", nil, http.StatusOK},
		} {
			t.Run(string(via)+" "+tc.method+" "+tc.path, func(t *testing.T) {
				t.Parallel()
				pol, err := loadPolicyFromYAML(t, decoyHostPolicy)
				require.NoError(t, err)
				srv := NewServer(pol, slog.New(slog.DiscardHandler), Options{Mode: ModeBlock})
				t.Cleanup(func() { _ = srv.Close() })

				got := answeredStatus(t, via, srv, tc.method, tc.path, stockHeaders(evasionSessionCookie, evasionClientIP), tc.body)

				assert.Equal(t, tc.want, got)
				assert.Zero(t, srv.StatsSnapshot()["shadow_responses"])
			})
		}
	}
}

// A refused request is one request: the actor breakdown must count its client once.
func TestModesBlockCountsActorOnce(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, method, path string
		body               []byte
	}{
		{"labyrinth rule", http.MethodGet, "/search?url=http://169.254.169.254/latest/meta-data/", nil},
		{"decoy rule", http.MethodGet, "/search?q='UNION+SELECT+1,2,3--", nil},
		{"shadow rule on a read", http.MethodGet, "/api/account/profile", nil},
		{"shadow rule on a write", http.MethodPost, "/api/account/email", []byte(`{"email":"a@example.test"}`)},
	} {
		for _, via := range []adapter{standaloneAdapter, envoyAdapter} {
			t.Run(tc.name+", "+string(via), func(t *testing.T) {
				t.Parallel()
				srv := NewServer(loadStockPolicy(t, labPolicy), slog.New(slog.DiscardHandler), Options{Mode: ModeBlock})
				t.Cleanup(func() { _ = srv.Close() })
				// An unattested session trips the lab policy's read and write rules.
				hdrs := stockHeaders(labSessionCookie, evasionClientIP)

				require.Equal(t, http.StatusForbidden, answeredStatus(t, via, srv, tc.method, tc.path, hdrs, tc.body))

				var counted int64
				for _, n := range srv.StatsSnapshot()["actor_breakdown"].(map[string]int64) {
					counted += n
				}
				assert.EqualValues(t, 1, counted)
				assert.EqualValues(t, 1, srv.StatsSnapshot()["blocked_responses"])
			})
		}
	}
}
