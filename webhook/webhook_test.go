package webhook

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/manifold-security/chicane/processor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWebhookEvaluatorSecurityRetriesAndModelSwitching(t *testing.T) {
	t.Run("rejects remote plaintext HTTP and query strings while allowing loopback HTTP", func(t *testing.T) {
		_, err := New(Config{BaseURL: "http://scorer.example.com/v1/eval"})
		require.ErrorContains(t, err, "loopback")

		_, err = New(Config{BaseURL: "https://scorer.example.com/v1/eval?token=secret"})
		require.ErrorContains(t, err, "query strings")

		ev, err := New(Config{BaseURL: "http://127.0.0.1:18999/v1/eval"})
		require.NoError(t, err)
		assert.Equal(t, DefaultModel, ev.Model())
	})

	t.Run("handles 200 verdict, 204 acknowledged, opt-in retries with admission gate, and WithModel failover", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := calls.Add(1)
			assert.Equal(t, "Bearer test-token", r.Header.Get("Authorization"))
			assert.NotEmpty(t, r.Header.Get("Idempotency-Key"))
			var req requestPayload
			assert.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			assert.NotContains(t, req.Snapshot.UserAgent, "<")

			switch n {
			case 1:
				w.Header().Set("Retry-After-Ms", "10")
				w.WriteHeader(http.StatusTooManyRequests)
			case 2:
				assert.Equal(t, "policy-override-v2", req.Model)
				w.WriteHeader(http.StatusUnprocessableEntity)
			default:
				assert.Equal(t, "fallback-v1", req.Model)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"mean_risk":0.82,"ai_attribution":0.91,"archetype":"Strix Swarm","rationale":"canary <script> replay"}`))
			}
		}))
		defer srv.Close()

		base, err := New(Config{
			BaseURL:        srv.URL + "/v1/eval",
			Model:          "primary-v1",
			FallbackModels: []string{"fallback-v1"},
			APIKey:         "test-token",
			Timeout:        5 * time.Second,
			MaxRetries:     new(1),
		})
		require.NoError(t, err)

		switched, err := base.WithModel("policy-override-v2")
		require.NoError(t, err)
		withRubrics := switched.(processor.RubricAwareEvaluator).WithRubrics([]string{"check canary taint"})

		var admitted atomic.Int32
		ctx := processor.WithEvalAttemptAdmitter(t.Context(), func(context.Context) error {
			admitted.Add(1)
			return nil
		})
		verdict, err := withRubrics.Evaluate(ctx, processor.ClusterSnapshot{
			ClusterKey:   "sess-1",
			SessionCount: 1,
			UserAgent:    "bot<tag>",
		})
		require.NoError(t, err)
		assert.InDelta(t, 0.82, verdict.MeanRisk, 1e-6)
		assert.InDelta(t, 0.91, verdict.AIAttribution, 1e-6)
		assert.Equal(t, "strix_swarm", verdict.Archetype)
		assert.Equal(t, "fallback-v1", verdict.Model)
		assert.NotContains(t, verdict.Rationale, "<")
		assert.Equal(t, 1, verdict.Retries)
		assert.True(t, verdict.FallbackUsed)
		assert.Equal(t, int32(2), admitted.Load(), "every retry and fallback must pass AdmitAdditionalEvalAttempt")
	})
}

func TestSanitizePromptStringUTF8ByteCap(t *testing.T) {
	t.Parallel()
	assert.Empty(t, SanitizePromptString("hello", 0))
	assert.Equal(t, "ab", SanitizePromptString("ab🔥cd", 3))
	assert.LessOrEqual(t, len(SanitizePromptString("ab🔥cd", 3)), 3)
	assert.Empty(t, SanitizePromptString("🔥", 3))
	assert.Equal(t, "🔥", SanitizePromptString("🔥", 4))
	assert.Equal(t, "ab", SanitizePromptString("<a\x00b>", 4))
}

func TestSanitizeSnapshotPreservesIPIntelAndHeaderAnomalies(t *testing.T) {
	t.Parallel()
	got := SanitizeSnapshot(processor.ClusterSnapshot{
		ClusterKey:                 "sess-ip",
		SessionSawWrite:            true,
		IPIntelCategory:            "known_swarm<x>",
		IPIntelGroup:               "cluster-1\n<tag>",
		IPIntelProvider:            "openai.gptbot",
		IPIntelKnownSwarm:          true,
		IPIntelVerifiedAIProvider:  true,
		IPIntelSpoofedAIUA:         true,
		HeaderIdentityConflict:     true,
		FetchMetadataConflict:      true,
		HeadlessClientHints:        true,
		ClientASN:                  "AS13335\n",
		IdentityBreadthCount:       9,
		ASNBreadthCount:            28,
		ErrorExplorationFlagged:    true,
		ErrorExplorationRetries:    3,
		ErrorExplorationRoutes:     2,
		MultiClassWebAttackFlagged: true,
		WebAttackClassCount:        3,
		SyntheticFormEmailFlagged:  true,
		SyntheticFormEmailCount:    4,
		HeaderOrderFingerprint:     "hf1_abc123<tag>",
		WireUAMismatch:             "host_not_first,no_accept\n",
		BypassRewriteHeader:        "x-original-url<x>",
		PoCVerifierType:            "ssti_arithmetic\n",
		PayloadClusterID:           "cl_p_deadbeef0123",
		PayloadClusterRule:         "payload_blob",
	})
	assert.True(t, got.SessionSawWrite)
	assert.Equal(t, "known_swarmx", got.IPIntelCategory)
	assert.Equal(t, "cluster-1tag", got.IPIntelGroup)
	assert.Equal(t, "openai.gptbot", got.IPIntelProvider)
	assert.True(t, got.IPIntelKnownSwarm)
	assert.True(t, got.IPIntelVerifiedAIProvider)
	assert.True(t, got.IPIntelSpoofedAIUA)
	assert.True(t, got.HeaderIdentityConflict)
	assert.True(t, got.FetchMetadataConflict)
	assert.True(t, got.HeadlessClientHints)
	assert.Equal(t, "AS13335", got.ClientASN)
	assert.Equal(t, 9, got.IdentityBreadthCount)
	assert.Equal(t, 28, got.ASNBreadthCount)
	assert.True(t, got.ErrorExplorationFlagged)
	assert.True(t, got.MultiClassWebAttackFlagged)
	assert.Equal(t, 3, got.WebAttackClassCount)
	assert.True(t, got.SyntheticFormEmailFlagged)
	assert.Equal(t, 4, got.SyntheticFormEmailCount)
	assert.Equal(t, 3, got.ErrorExplorationRetries)
	assert.Equal(t, 2, got.ErrorExplorationRoutes)
	assert.Equal(t, "hf1_abc123tag", got.HeaderOrderFingerprint)
	assert.Equal(t, "host_not_first,no_accept", got.WireUAMismatch)
	assert.Equal(t, "x-original-urlx", got.BypassRewriteHeader)
	assert.Equal(t, "ssti_arithmetic", got.PoCVerifierType)
	assert.Equal(t, "cl_p_deadbeef0123", got.PayloadClusterID)
	assert.Equal(t, "payload_blob", got.PayloadClusterRule)
}
