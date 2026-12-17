package processor

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAssessRequestDimensionsSeparatesAutomationIntentAndIdentity(t *testing.T) {
	t.Parallel()

	t.Run("authorized KYA AI agent on protected write has high automation, confirmed AI, high authz, and allow", func(t *testing.T) {
		rc := &RequestContext{
			Method:      http.MethodPost,
			Path:        "/api/packages/publish",
			IsProtected: true,
			KYAVerified: true,
			Actor:       ActorVerdict{Class: ActorAIAgent, Confidence: 0.99},
		}
		got := AssessRequestDimensions(rc, EntityHoldHeader)
		assert.Equal(t, AssessmentDimensions{
			AutomationLikelihood:    DimHigh,
			AIAttribution:           AIAttribConfirmed,
			AuthorizationConfidence: DimHigh,
			BusinessImpact:          DimCritical,
			CampaignLinkage:         LinkageNone,
			RecommendedAction:       RecActionAllow,
		}, got)
	})

	t.Run("human malicious cross-account payout hold has low automation, no AI attribution, strong linkage, and pending_verification", func(t *testing.T) {
		rc := &RequestContext{
			Method:           http.MethodPost,
			Path:             "/api/payout",
			IsProtected:      true,
			FormRendered:     true,
			EntityHold:       true,
			EntityHoldReason: "At least three accounts used the same payout destination",
			EntityEvent:      &EntityEvent{IsProtected: true, EntityMultiParty: true},
			Actor:            ActorVerdict{Class: ActorHuman, Confidence: 0.88},
		}
		got := AssessRequestDimensions(rc, EntityHoldHeader)
		assert.Equal(t, AssessmentDimensions{
			AutomationLikelihood:    DimLow,
			AIAttribution:           AIAttribNone,
			AuthorizationConfidence: DimLow,
			BusinessImpact:          DimCritical,
			CampaignLinkage:         LinkageStrong,
			RecommendedAction:       RecActionPendingVerification,
		}, got)
	})

	t.Run("cross-session watermark bleed without LLM proof keeps AI attribution unknown while recommending shadow containment", func(t *testing.T) {
		st := &SessionTelemetry{WatermarkBleed: true, WatermarkForeignHit: true}
		actor := st.Classify()
		assert.Equal(t, ActorClassicScript, actor.Class)

		rc := &RequestContext{
			Method:      http.MethodPost,
			Path:        "/api/payout",
			IsProtected: true,
			Telemetry:   st,
			Actor:       actor,
		}
		got := AssessRequestDimensions(rc, EntityHoldHeader)
		assert.Equal(t, AssessmentDimensions{
			AutomationLikelihood:    DimHigh,
			AIAttribution:           AIAttribUnknown,
			AuthorizationConfidence: DimLow,
			BusinessImpact:          DimCritical,
			CampaignLinkage:         LinkageStrong,
			RecommendedAction:       RecActionContainShadow,
		}, got)

		// Single-session padding flood (no foreign alias owner) keeps linkage at weak while still containing.
		floodST := &SessionTelemetry{WatermarkBleed: true, WatermarkForeignHit: false}
		floodGot := AssessRequestDimensions(&RequestContext{
			Method:      http.MethodPost,
			Path:        "/api/payout",
			IsProtected: true,
			Telemetry:   floodST,
			Actor:       floodST.Classify(),
		}, EntityHoldHeader)
		assert.Equal(t, LinkageWeak, floodGot.CampaignLinkage)
		assert.Equal(t, RecActionContainShadow, floodGot.RecommendedAction)
	})

	t.Run("SLSA and trusted CI package release passes with high authorization confidence", func(t *testing.T) {
		rc := &RequestContext{
			Method:      http.MethodPost,
			Path:        "/api/packages/publish",
			IsProtected: true,
			Actor:       ActorVerdict{Class: ActorClassicScript, Confidence: 0.88},
			EntityEvent: &EntityEvent{
				IsProtected:       true,
				ProvenanceTrusted: true,
				SLSAVerified:      true,
				CITrusted:         true,
			},
		}
		got := AssessRequestDimensions(rc, EntityHoldHeader)
		assert.Equal(t, AssessmentDimensions{
			AutomationLikelihood:    DimHigh,
			AIAttribution:           AIAttribUnknown,
			AuthorizationConfidence: DimHigh,
			BusinessImpact:          DimCritical,
			CampaignLinkage:         LinkageNone,
			RecommendedAction:       RecActionAllow,
		}, got)

		// Self-declared model header without cryptographic KYA or active LLM probe stays suspected (never confirmed).
		selfDeclST := &SessionTelemetry{DisclosedModel: "claude-4-sonnet"}
		selfDeclGot := AssessRequestDimensions(&RequestContext{
			Method:      http.MethodGet,
			Path:        "/api/catalog",
			Telemetry:   selfDeclST,
			Actor:       selfDeclST.Classify(),
			IsProtected: false,
		}, EntityHoldHeader)
		assert.Equal(t, AIAttribSuspected, selfDeclGot.AIAttribution)
	})
}

func TestStructuredLogsAndDebugHeadersEmitSeparatedDimensions(t *testing.T) {
	pol, err := LoadPolicy("../policies/package_registry.yaml")
	require.NoError(t, err)

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	srv := NewServer(pol, logger, Options{Mode: ModeChallenge, DebugHeaders: true})
	t.Cleanup(func() { _ = srv.Close() })

	clock := time.UnixMilli(1_700_000_000_000).UTC()
	srv.entityGraph.now = func() time.Time { return clock }

	// Create fresh token then publish unattested -> Cedar header hold in ModeChallenge emits pending_verification.
	runHTTPFlow(t, srv, http.MethodPost, "/api/tokens", map[string]string{
		"x-registry-account":    "maint-dim",
		"x-registry-credential": "tok-dim",
		"content-type":          "application/json",
	}, []byte(`{}`), http.StatusCreated)

	clock = clock.Add(5 * time.Second)
	logBuf.Reset()
	rc, _, _ := runHTTPFlow(t, srv, http.MethodPost, "/api/packages/publish", map[string]string{
		"x-registry-account":    "maint-dim",
		"x-registry-credential": "tok-dim",
		"idempotency-key":       "pub-dim-1",
		"user-agent":            "curl/8.7.1",
		"content-type":          "application/json",
	}, []byte(`{"package":"dim-pkg","version":"1.0.0","artifact_digest":"sha256:111"}`), http.StatusCreated)
	respMuts := srv.EvaluateHTTPResponseHeaders(rc, http.StatusCreated)
	assert.Equal(t, "high", respMuts["x-defense-dim-automation"])
	assert.Equal(t, "unknown", respMuts["x-defense-dim-ai-attribution"])
	assert.Equal(t, "low", respMuts["x-defense-dim-authz-confidence"])
	assert.Equal(t, "critical", respMuts["x-defense-dim-business-impact"])
	assert.Equal(t, "moderate", respMuts["x-defense-dim-campaign-linkage"])
	assert.Equal(t, "pending_verification", respMuts["x-defense-dim-recommended-action"])

	var auditRow map[string]any
	for line := range bytes.SplitSeq(bytes.TrimSpace(logBuf.Bytes()), []byte("\n")) {
		var row map[string]any
		if json.Unmarshal(line, &row) == nil && row["event"] == "entity_graph_audit" {
			auditRow = row
			break
		}
	}
	require.NotNil(t, auditRow)
	assert.Equal(t, "high", auditRow["defense.dim.automation_likelihood"])
	assert.Equal(t, "unknown", auditRow["defense.dim.ai_attribution"])
	assert.Equal(t, "low", auditRow["defense.dim.authorization_confidence"])
	assert.Equal(t, "critical", auditRow["defense.dim.business_impact"])
	assert.Equal(t, "moderate", auditRow["defense.dim.campaign_linkage"])
	assert.Equal(t, "pending_verification", auditRow["defense.dim.recommended_action"])

	// An @action("observe") rule under global holdAction=EntityHoldShadow sets rc.EntityHoldAction=EntityHoldObserve
	// and reports recommended_action="observe" (never contain_shadow or pending_verification).
	obsRuleDims := AssessRequestDimensions(&RequestContext{
		Method:           http.MethodPost,
		Path:             "/api/forms/demo",
		Mode:             ModeShadow,
		IsProtected:      true,
		EntityHold:       true,
		EntityHoldAction: EntityHoldObserve,
	}, EntityHoldShadow)
	assert.Equal(t, RecActionObserve, obsRuleDims.RecommendedAction)
}
