package processor

import (
	"cmp"
	"log/slog"
	"net/http"
	"time"
)

// DimensionLevel represents an ordinal confidence or severity tier for orthogonal assessment axes.
type DimensionLevel string

const (
	DimUnknown  DimensionLevel = "unknown"
	DimNone     DimensionLevel = "none"
	DimLow      DimensionLevel = "low"
	DimMedium   DimensionLevel = "medium"
	DimHigh     DimensionLevel = "high"
	DimCritical DimensionLevel = "critical"
)

// AIAttributionLevel reports advisory-only LLM/agent attribution strictly separated from risk.
type AIAttributionLevel string

const (
	AIAttribUnknown   AIAttributionLevel = "unknown"
	AIAttribNone      AIAttributionLevel = "none"
	AIAttribSuspected AIAttributionLevel = "suspected"
	AIAttribConfirmed AIAttributionLevel = "confirmed"
)

// CampaignLinkageLevel summarizes cross-session / cross-account coordination strength.
type CampaignLinkageLevel string

const (
	LinkageNone     CampaignLinkageLevel = "none"
	LinkageWeak     CampaignLinkageLevel = "weak"
	LinkageModerate CampaignLinkageLevel = "moderate"
	LinkageStrong   CampaignLinkageLevel = "strong"
)

// RecommendedAction expresses the recommended enforcement posture decoupled from ModeObserve.
type RecommendedAction string

const (
	RecActionAllow               RecommendedAction = "allow"
	RecActionObserve             RecommendedAction = "observe"
	RecActionPendingVerification RecommendedAction = "pending_verification"
	RecActionContainShadow       RecommendedAction = "contain_shadow"
	RecActionDivertLabyrinth     RecommendedAction = "divert_labyrinth"
	RecActionBlock               RecommendedAction = "block"
)

// AssessmentDimensions separates automation likelihood, AI attribution, authorization/provenance
// confidence, business impact, cross-session campaign linkage, and recommended action so
// authorized AI agents (KYA / SLSA+CI) pass cleanly and human or scripted abuse is enforced on
// behavioral and entity-graph evidence without circular AI attribution.
type AssessmentDimensions struct {
	AutomationLikelihood    DimensionLevel       `json:"automation_likelihood"`
	AIAttribution           AIAttributionLevel   `json:"ai_attribution"`
	AuthorizationConfidence DimensionLevel       `json:"authorization_confidence"`
	BusinessImpact          DimensionLevel       `json:"business_impact"`
	CampaignLinkage         CampaignLinkageLevel `json:"campaign_linkage"`
	RecommendedAction       RecommendedAction    `json:"recommended_action"`
}

// AssessDimensions computes the six orthogonal assessment dimensions for rc using the server clock.
func (s *Server) AssessDimensions(rc *RequestContext) AssessmentDimensions {
	var holdAction EntityHoldAction
	nowMs := time.Now().UnixMilli()
	if s != nil && s.entityGraph != nil {
		holdAction = s.entityGraph.holdAction
		nowMs = s.entityGraph.nowMs()
	}
	return AssessRequestDimensionsAt(rc, holdAction, nowMs)
}

// AssessRequestDimensions computes the six orthogonal assessment dimensions without heap allocations.
func AssessRequestDimensions(rc *RequestContext, holdAction EntityHoldAction) AssessmentDimensions {
	return AssessRequestDimensionsAt(rc, holdAction, time.Now().UnixMilli())
}

// AssessRequestDimensionsAt computes the six orthogonal assessment dimensions at nowMs.
func AssessRequestDimensionsAt(rc *RequestContext, holdAction EntityHoldAction, nowMs int64) AssessmentDimensions {
	if rc == nil {
		return AssessmentDimensions{
			AutomationLikelihood:    DimUnknown,
			AIAttribution:           AIAttribUnknown,
			AuthorizationConfidence: DimUnknown,
			BusinessImpact:          DimLow,
			CampaignLinkage:         LinkageNone,
			RecommendedAction:       RecActionAllow,
		}
	}

	var probeLLM, probeScript, watermarkBleed, watermarkForeignHit, crossSessCanary bool
	var disclosedModel, disclosedHarness string
	if rc.Shard != nil && rc.Telemetry != nil {
		rc.Shard.mu.Lock()
		st := rc.Telemetry
		probeLLM = st.ProbeLLMConfirmed
		probeScript = st.ProbeScriptReplay
		watermarkBleed = st.WatermarkBleed
		watermarkForeignHit = st.WatermarkForeignHit
		crossSessCanary = st.CanaryTokenCrossSessionHit
		disclosedModel = st.DisclosedModel
		disclosedHarness = st.DisclosedHarness
		rc.Shard.mu.Unlock()
	} else if rc.Telemetry != nil {
		st := rc.Telemetry
		probeLLM = st.ProbeLLMConfirmed
		probeScript = st.ProbeScriptReplay
		watermarkBleed = st.WatermarkBleed
		watermarkForeignHit = st.WatermarkForeignHit
		crossSessCanary = st.CanaryTokenCrossSessionHit
		disclosedModel = st.DisclosedModel
		disclosedHarness = st.DisclosedHarness
	}

	swarmElevated := rc.EffectiveSwarmElevated(nowMs)

	// 1. Automation likelihood
	automation := DimUnknown
	switch {
	case rc.KYAVerified:
		automation = DimHigh
	case rc.Actor.Class == ActorAIAgent:
		automation = DimHigh
	case rc.Actor.Class == ActorClassicScript && rc.Actor.Confidence >= 0.80:
		automation = DimHigh
	case rc.Actor.Class == ActorClassicScript || swarmElevated:
		automation = DimMedium
	case rc.Actor.Class == ActorHuman && !rc.Actor.AdvisoryOnly:
		automation = DimLow
	}

	// 2. AI attribution (strictly advisory; confirmed requires cryptographic KYA or active semantic
	// probe proof; self-declared model/harness headers or UA stay suspected; watermark/script stay unknown/none).
	aiAttrib := AIAttribUnknown
	switch {
	case rc.KYAVerified || probeLLM:
		aiAttrib = AIAttribConfirmed
	case disclosedModel != "" || disclosedHarness != "" || rc.Actor.Class == ActorAIAgent:
		aiAttrib = AIAttribSuspected
	case probeScript || (rc.Actor.Class == ActorHuman && !rc.Actor.AdvisoryOnly):
		aiAttrib = AIAttribNone
	}

	// 3. Authorization & provenance confidence
	// Require trusted-ingress non-body provenance extractors before treating SLSA+CI flags as verified.
	attestedProvenance := rc.EntityEvent != nil &&
		rc.EntityEvent.ProvenanceTrusted &&
		rc.EntityEvent.SLSAVerified &&
		rc.EntityEvent.CITrusted
	shadowContained := rc.ShadowRouted || rc.DecisionRequiresShadow() || rc.ShadowBodyPending || rc.NearMissGatePending || rc.SyntheticAuthPending || rc.SyntheticGraphQLPending || rc.SyntheticMCPPending || rc.SyntheticMCPHandled || rc.SyntheticCloudPending || rc.SyntheticCloudHandled
	compromisedSignal := rc.EntityHold || rc.CanaryTripped || rc.ReconConfirmed || rc.CanaryReplayObserved || watermarkBleed
	missingFormProof := rc.IsProtected && rc.RequireFormRender && !rc.FormRendered
	monitorTrusted := rc.MonitorBypassed && !shadowContained && !compromisedSignal && !rc.CanaryReplayEnforced && rc.ActiveDecision == nil
	authzConf := DimUnknown
	switch {
	case (rc.KYAVerified || monitorTrusted) && !rc.EntityHold:
		authzConf = DimHigh
	case attestedProvenance && !compromisedSignal && !rc.CanaryReplayEnforced && !shadowContained:
		authzConf = DimHigh
	case compromisedSignal || missingFormProof:
		authzConf = DimLow
	case rc.FormRendered:
		authzConf = DimMedium
	}

	// 4. Business impact (protected and tracked mutations take precedence over static prefix matches)
	impact := DimLow
	switch {
	case rc.IsProtected:
		impact = DimCritical
	case rc.EntityRoute != nil && rc.Method != http.MethodGet && rc.Method != http.MethodHead:
		impact = DimHigh
	case rc.IsStatic:
		impact = DimNone
	}

	// 5. Cross-session campaign linkage (padding floods without a foreign alias owner stay weak)
	entityMultiParty := rc.EntityEvent != nil && rc.EntityEvent.EntityMultiParty
	linkage := LinkageNone
	switch {
	case watermarkForeignHit || crossSessCanary ||
		(rc.ActiveDecision != nil && rc.ActiveDecision.Scope != ScopeSession) ||
		(rc.EntityHold && entityMultiParty):
		linkage = LinkageStrong
	case rc.EntityHold || swarmElevated || rc.HasEnforcedCanaryIPTaint() || (rc.IPIntelKnownSwarm && (rc.CanaryTripped || rc.ReconConfirmed)):
		linkage = LinkageModerate
	case rc.CanaryTripped || rc.ReconConfirmed || rc.CanaryReplayObserved || watermarkBleed || rc.IPIntelKnownSwarm:
		linkage = LinkageWeak
	}

	// 6. Recommended action (driven by authorization, impact, and behavioral/campaign abuse — never AI attribution alone)
	labyrinthEligible := !rc.IsProtected && !rc.SyntheticCloudHandled && !rc.SyntheticMCPHandled && (rc.Method == http.MethodGet || rc.Method == http.MethodHead)
	recAction := RecActionAllow
	switch {
	case (rc.KYAVerified || monitorTrusted) && !rc.EntityHold:
		recAction = RecActionAllow
	case rc.EntityHold:
		effHold := cmp.Or(rc.EntityHoldAction, holdAction)
		switch {
		case effHold == EntityHoldObserve || rc.Mode == ModeDecoyAlert:
			recAction = RecActionObserve
		case effHold == EntityHoldBlock || (effHold == EntityHoldShadow && (rc.Mode == ModeChallenge || rc.Mode == ModeBlock)):
			recAction = RecActionBlock
		case effHold == EntityHoldShadow && (rc.Mode == "" || rc.Mode == ModeObserve || rc.Mode.ShadowingEnabled()):
			recAction = RecActionContainShadow
		case effHold == EntityHoldShadow:
			recAction = RecActionObserve
		default:
			recAction = RecActionPendingVerification
		}
	case labyrinthEligible &&
		((rc.ActiveDecision != nil && rc.ActiveDecision.Action == ActionLabyrinth) ||
			rc.MatchedCELAction == CELActionLabyrinth):
		if rc.Mode == ModeBlock {
			recAction = RecActionBlock
		} else {
			recAction = RecActionDivertLabyrinth
		}
	case shadowContained || rc.CanaryReplayEnforced || (watermarkBleed && rc.IsProtected):
		switch {
		case rc.Mode == ModeBlock:
			recAction = RecActionBlock
		case rc.Mode == "" || rc.Mode == ModeObserve || rc.Mode.ShadowingEnabled():
			recAction = RecActionContainShadow
		default:
			recAction = RecActionObserve
		}
	case missingFormProof:
		recAction = RecActionPendingVerification
	case attestedProvenance && !compromisedSignal:
		recAction = RecActionAllow
	case rc.CanaryTripped || rc.ReconConfirmed || watermarkBleed ||
		rc.IPIntelKnownSwarm || rc.IPIntelSpoofedAIUA ||
		rc.MatchedCELAction == CELActionObserve ||
		(rc.ActiveDecision != nil && rc.ActiveDecision.Action == ActionObserve) ||
		rc.Actor.Class == ActorAIAgent || rc.Actor.Class == ActorClassicScript:
		recAction = RecActionObserve
	}

	return AssessmentDimensions{
		AutomationLikelihood:    automation,
		AIAttribution:           aiAttrib,
		AuthorizationConfidence: authzConf,
		BusinessImpact:          impact,
		CampaignLinkage:         linkage,
		RecommendedAction:       recAction,
	}
}

func appendDimensionLogAttrs(attrs []slog.Attr, d AssessmentDimensions) []slog.Attr {
	return append(attrs,
		slog.String("defense.dim.automation_likelihood", string(d.AutomationLikelihood)),
		slog.String("defense.dim.ai_attribution", string(d.AIAttribution)),
		slog.String("defense.dim.authorization_confidence", string(d.AuthorizationConfidence)),
		slog.String("defense.dim.business_impact", string(d.BusinessImpact)),
		slog.String("defense.dim.campaign_linkage", string(d.CampaignLinkage)),
		slog.String("defense.dim.recommended_action", string(d.RecommendedAction)),
	)
}
