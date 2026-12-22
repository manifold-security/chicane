package processor

import (
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/common/types/traits"
	"cel.dev/cel-go/ext"
)

const (
	maxCELRules          = 128
	maxCELExprLen        = 1024
	maxCELCostLimit      = 10_000
	maxPerRequestCELCost = 50_000
	celHeaderMaxName     = 128
)

// CELRuleAction defines the enforcement behavior when a declarative CEL rule matches a request.
//
// Security note: `allow` rules short-circuit subsequent CEL rules and bypass downstream non-canary,
// non-protected stages; key `allow` predicates on non-attacker-controlled signals (such as
// `inCIDR(client_ip, ...)`) rather than spoofable headers like `user_agent`.
type CELRuleAction string

const (
	CELActionAllow     CELRuleAction = "allow"
	CELActionObserve   CELRuleAction = "observe"
	CELActionShadow    CELRuleAction = "shadow"
	CELActionLabyrinth CELRuleAction = "labyrinth"
	CELActionDecoy     CELRuleAction = "decoy"
)

// CELRuleSpec declares a CEL predicate rule inside a YAML site policy or reusable pack.
type CELRuleSpec struct {
	ID        string        `json:"id"`
	Action    CELRuleAction `json:"action"`
	DecoyID   string        `json:"decoy_id,omitempty"`
	ActorType ActorClass    `json:"actor_type,omitempty"`
	When      string        `json:"when"`
}

type compiledCELRule struct {
	spec             CELRuleSpec
	prg              cel.Program
	usesFormRendered bool
}

var getCELEnv = sync.OnceValues(func() (*cel.Env, error) {
	return cel.NewEnv(
		ext.Strings(ext.StringsVersion(1)),
		cel.Variable("method", cel.StringType),
		cel.Variable("path", cel.StringType),
		cel.Variable("raw_path", cel.StringType),
		cel.Variable("host", cel.StringType),
		cel.Variable("client_ip", cel.StringType),
		cel.Variable("user_agent", cel.StringType),
		cel.Variable("content_type", cel.StringType),
		cel.Variable("sec_fetch_site", cel.StringType),
		cel.Variable("headers", cel.MapType(cel.StringType, cel.StringType)),
		cel.Variable("is_protected", cel.BoolType),
		cel.Variable("form_rendered", cel.BoolType),
		cel.Variable("session_cookie_bound", cel.BoolType),
		cel.Variable("canary_tripped", cel.BoolType),
		cel.Variable("static_count", cel.IntType),
		cel.Variable("dynamic_count", cel.IntType),
		cel.Variable("ip_intel_category", cel.StringType),
		cel.Variable("ip_intel_group", cel.StringType),
		cel.Variable("ip_intel_provider", cel.StringType),
		cel.Variable("ip_intel_known_swarm", cel.BoolType),
		cel.Variable("ip_intel_verified_ai_provider", cel.BoolType),
		cel.Variable("ip_intel_spoofed_ai_ua", cel.BoolType),
		cel.Variable("ip_intel_tags", cel.ListType(cel.StringType)),
		cel.Function("inCIDR",
			cel.Overload("in_cidr_string_string",
				[]*cel.Type{cel.StringType, cel.StringType},
				cel.BoolType,
				cel.BinaryBinding(func(lhs, rhs ref.Val) ref.Val {
					ipStr, ok1 := lhs.Value().(string)
					cidrStr, ok2 := rhs.Value().(string)
					if !ok1 || !ok2 {
						return types.False
					}
					addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
					if err != nil {
						return types.False
					}
					prefix, err := netip.ParsePrefix(strings.TrimSpace(cidrStr))
					if err != nil {
						return types.False
					}
					addr = addr.Unmap()
					if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
						prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
					}
					return types.Bool(prefix.Contains(addr))
				}),
			),
		),
		cel.Function("header",
			cel.Overload("header_map_string",
				[]*cel.Type{cel.MapType(cel.StringType, cel.StringType), cel.StringType},
				cel.StringType,
				cel.BinaryBinding(func(lhs, rhs ref.Val) ref.Val {
					name, ok := rhs.Value().(string)
					if !ok || len(name) > celHeaderMaxName {
						return types.String("")
					}
					norm := strings.ToLower(strings.TrimSpace(name))
					if norm == "" {
						return types.String("")
					}
					if hdrMap, isGoMap := lhs.Value().(map[string]string); isGoMap {
						return types.String(hdrMap[norm])
					}
					mapper, isMapper := lhs.(traits.Mapper)
					if !isMapper {
						return types.String("")
					}
					v, found := mapper.Find(types.String(norm))
					if !found {
						return types.String("")
					}
					if s, isStr := v.Value().(string); isStr {
						return types.String(s)
					}
					return types.String("")
				}),
			),
		),
	)
})

// compileCELRules validates and compiles all declarative CEL rules once at policy load time so
// syntax errors, wrong return types, or unknown identifiers fail fast during validate-policy and startup.
func compileCELRules(specs []CELRuleSpec) ([]compiledCELRule, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	if len(specs) > maxCELRules {
		return nil, fmt.Errorf("rules count %d exceeds maximum of %d", len(specs), maxCELRules)
	}
	env, err := getCELEnv()
	if err != nil {
		return nil, fmt.Errorf("init CEL environment: %w", err)
	}
	seenIDs := make(map[string]struct{}, len(specs))
	out := make([]compiledCELRule, 0, len(specs))
	for i, spec := range specs {
		id := strings.TrimSpace(spec.ID)
		if id == "" {
			return nil, fmt.Errorf("rules[%d].id is required", i)
		}
		if id != spec.ID || !isSafeToken(id) {
			return nil, fmt.Errorf("rules[%d].id %q must be a header-safe token without whitespace or control characters", i, spec.ID)
		}
		if _, dup := seenIDs[id]; dup {
			return nil, fmt.Errorf("rules[%d] duplicate rule id %q", i, id)
		}
		seenIDs[id] = struct{}{}
		spec.ID = id

		switch spec.Action {
		case CELActionAllow, CELActionObserve, CELActionShadow, CELActionLabyrinth, CELActionDecoy:
		default:
			return nil, fmt.Errorf("rules[%d] (%q) has unsupported action %q (expected allow, observe, shadow, labyrinth, or decoy)", i, id, spec.Action)
		}
		if spec.Action == CELActionDecoy {
			decoyID := strings.TrimSpace(spec.DecoyID)
			if decoyID == "" {
				return nil, fmt.Errorf("rules[%d] (%q) action %q requires decoy_id", i, id, spec.Action)
			}
			if decoyID != spec.DecoyID || !isSafeToken(decoyID) {
				return nil, fmt.Errorf("rules[%d] (%q) decoy_id %q must be a header-safe token without whitespace or control characters", i, id, spec.DecoyID)
			}
		} else if strings.TrimSpace(spec.DecoyID) != "" {
			return nil, fmt.Errorf("rules[%d] (%q) decoy_id is only valid when action is %q", i, id, CELActionDecoy)
		}
		if spec.ActorType != "" {
			switch spec.ActorType {
			case ActorHuman, ActorClassicScript, ActorAIAgent, ActorUnknown:
			default:
				return nil, fmt.Errorf("rules[%d] (%q) has unsupported actor_type %q", i, id, spec.ActorType)
			}
		}

		expr := strings.TrimSpace(spec.When)
		if expr == "" {
			return nil, fmt.Errorf("rules[%d] (%q) when expression is required", i, id)
		}
		if len(expr) > maxCELExprLen {
			return nil, fmt.Errorf("rules[%d] (%q) when expression exceeds %d bytes", i, id, maxCELExprLen)
		}

		ast, iss := env.Compile(expr)
		if iss != nil && iss.Err() != nil {
			return nil, fmt.Errorf("rules[%d] (%q) compile CEL: %w", i, id, iss.Err())
		}
		if !ast.OutputType().IsExactType(cel.BoolType) {
			return nil, fmt.Errorf("rules[%d] (%q) CEL expression must return bool, got %s", i, id, ast.OutputType())
		}
		prg, err := env.Program(ast, cel.CostTracking(nil), cel.CostLimit(maxCELCostLimit))
		if err != nil {
			return nil, fmt.Errorf("rules[%d] (%q) build CEL program: %w", i, id, err)
		}
		usesFormRendered := false
		for _, refInfo := range ast.NativeRep().ReferenceMap() {
			if refInfo != nil && refInfo.Name == "form_rendered" {
				usesFormRendered = true
				break
			}
		}
		out = append(out, compiledCELRule{
			spec:             spec,
			prg:              prg,
			usesFormRendered: usesFormRendered,
		})
	}
	return out, nil
}

// CELRuleStage evaluates compiled CEL `when:` predicates in declaration order.
// First matching rule wins. Fails open on any unexpected runtime evaluation error.
// Non-protected static assets matching `routing.static_prefixes` take the <5µs static fast-path
// before headerStages run, so CEL rules evaluate dynamic and protected routes only.
type CELRuleStage struct {
	srv              *Server
	waster           *TokenWasterStage
	canary           *CanaryShibbolethStage
	rules            []compiledCELRule
	usesFormRendered bool
}

func NewCELRuleStage(srv *Server, waster *TokenWasterStage, canary *CanaryShibbolethStage, rules []compiledCELRule) *CELRuleStage {
	if len(rules) == 0 {
		return nil
	}
	usesForm := false
	for _, r := range rules {
		if r.usesFormRendered {
			usesForm = true
			break
		}
	}
	return &CELRuleStage{
		srv:              srv,
		waster:           waster,
		canary:           canary,
		rules:            rules,
		usesFormRendered: usesForm,
	}
}

func (s *CELRuleStage) Name() string { return "cel_rules" }

func (s *CELRuleStage) buildVars(rc *RequestContext) map[string]any {
	clientIP := ""
	if rawIP := s.srv.clientIPForContext(rc); rawIP != "" {
		if addr, err := netip.ParseAddr(strings.TrimSpace(rawIP)); err == nil {
			clientIP = addr.Unmap().String()
		}
	}
	host := normalizeHost(rc.Headers[":authority"])
	if host == "" {
		host = normalizeHost(rc.Headers["host"])
	}
	return map[string]any{
		"method":                        rc.Method,
		"path":                          rc.Path,
		"raw_path":                      rc.RawPath,
		"host":                          host,
		"client_ip":                     clientIP,
		"user_agent":                    rc.Headers["user-agent"],
		"content_type":                  rc.Headers["content-type"],
		"sec_fetch_site":                rc.Headers["sec-fetch-site"],
		"headers":                       rc.Headers,
		"is_protected":                  rc.IsProtected,
		"form_rendered":                 rc.FormRendered,
		"session_cookie_bound":          rc.SessionCookieBound,
		"canary_tripped":                rc.CanaryTripped,
		"static_count":                  int64(rc.StaticCount),
		"dynamic_count":                 int64(rc.DynamicCount),
		"ip_intel_category":             string(rc.IPIntelCategory),
		"ip_intel_group":                rc.IPIntelGroup,
		"ip_intel_provider":             rc.IPIntelProvider,
		"ip_intel_known_swarm":          rc.IPIntelKnownSwarm,
		"ip_intel_verified_ai_provider": rc.IPIntelVerifiedAIProvider,
		"ip_intel_spoofed_ai_ua":        rc.IPIntelSpoofedAIUA,
		"ip_intel_tags":                 nonNilStrings(rc.IPIntelTags),
	}
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func (s *CELRuleStage) decoyEligible(rc *RequestContext) bool {
	if rc == nil || rc.IsProtected || s.canary == nil {
		return false
	}
	if s.waster != nil {
		if _, isConfiguredLab := s.waster.profiles[rc.Path]; isConfiguredLab {
			return false
		}
	}
	if _, isCanary := s.srv.canaryByPath[rc.Path]; isCanary {
		return false
	}
	if _, isGate := s.srv.nearMissGateByPath[rc.Path]; isGate || s.srv.isSyntheticAuthPath(rc.Path) || s.srv.handlesSyntheticGraphQL(rc) || s.srv.handlesSyntheticMCP(rc) || s.srv.handlesSyntheticCloud(rc) {
		return false
	}
	if _, isShadowRoute := s.srv.shadowPaths[rc.Path]; isShadowRoute {
		return false
	}
	if s.srv.cdnProof.enabled && rc.Path == s.srv.cdnProof.mintPath {
		return false
	}
	return true
}

func (s *CELRuleStage) evalFirstMatch(rc *RequestContext) (compiledCELRule, bool) {
	if s == nil || len(s.rules) == 0 || rc == nil {
		return compiledCELRule{}, false
	}
	vars := s.buildVars(rc)
	var spentCost uint64
	for _, r := range s.rules {
		// Skip ineligible decoy rules before evaluating/matching so protected writes or dedicated
		// decoy/gate routes still reach subsequent site rules (e.g. shadow-unattested-mutations).
		if r.spec.Action == CELActionDecoy && !s.decoyEligible(rc) {
			continue
		}
		// Reserve a full rule's worst-case cap before running so total per-request cost never exceeds maxPerRequestCELCost.
		if spentCost+maxCELCostLimit > maxPerRequestCELCost {
			s.srv.logger.Debug("cel per-request cost budget exhausted (failing open)", "spent_cost", spentCost, "rule_id", r.spec.ID)
			break
		}
		out, details, err := r.prg.Eval(vars)
		var ruleCost uint64
		if details != nil && details.ActualCost() != nil {
			ruleCost = *details.ActualCost()
		}
		if err != nil {
			category := "eval_error"
			if strings.Contains(err.Error(), "actual cost limit exceeded") {
				category = "cost_limit_exceeded"
				if ruleCost == 0 {
					ruleCost = maxCELCostLimit
				}
			}
			spentCost += ruleCost
			// Never log raw CEL errors, which may echo sensitive request headers or query strings.
			s.srv.logger.Debug("cel rule evaluation error (failing open)", "rule_id", r.spec.ID, "category", category)
			continue
		}
		spentCost += ruleCost
		matched, ok := out.Value().(bool)
		if !ok || !matched {
			continue
		}
		return r, true
	}
	return compiledCELRule{}, false
}

func (s *CELRuleStage) hydrateFormRenderedIfNeeded(rc *RequestContext) {
	if !s.usesFormRendered || rc.FormRendered {
		return
	}
	now := time.Now()
	if s.srv.verifyCDNFormProof(rc, now) {
		rc.FormRendered = true
		return
	}
	if rc.SessionHash == "" {
		return
	}
	if redisExp, ok := s.srv.formExpiryFromRedis(rc.SessionHash, now); ok {
		sh := rc.Shard
		if sh == nil {
			sh = s.srv.shardFor(rc.SessionHash)
		}
		sh.mu.Lock()
		if rc.Telemetry != nil {
			if redisExp.After(rc.Telemetry.FormExpiresAt) {
				rc.Telemetry.FormExpiresAt = redisExp
			}
			rc.Telemetry.FormRendered = true
			rc.FormExpiresAt = rc.Telemetry.FormExpiresAt
		}
		sh.mu.Unlock()
		rc.FormRendered = true
	}
}

func (s *CELRuleStage) allowPermitted(rc *RequestContext) bool {
	if rc.ActiveDecision != nil || rc.KYABodySHA256 != "" || rc.IsProtected {
		return false
	}
	if s.srv.cdnProof.enabled && rc.Path == s.srv.cdnProof.mintPath {
		return false
	}
	if _, isCanary := s.srv.canaryByPath[rc.Path]; isCanary {
		return false
	}
	if _, isGate := s.srv.nearMissGateByPath[rc.Path]; isGate || s.srv.isSyntheticAuthPath(rc.Path) || s.srv.handlesSyntheticGraphQL(rc) || s.srv.handlesSyntheticMCP(rc) || s.srv.handlesSyntheticCloud(rc) {
		return false
	}
	if s.waster != nil {
		if _, isLabyrinthHop := s.waster.profiles[rc.Path]; isLabyrinthHop {
			return false
		}
	}
	if _, isShadowRoute := s.srv.shadowPaths[rc.Path]; isShadowRoute && (rc.Mode == ModeShadow || rc.Mode == ModeBlock) && s.srv.isShadowed(rc.SessionHash) {
		return false
	}
	return true
}

// matchesAllow evaluates CEL rules at ingress (hydrating form_rendered and enforcing the same
// allow-eligibility guards as OnRequestHeaders) without emitting CEL match metrics/logs, so
// static-prefixed .map requests honor CEL allow rules before taking the static fast path.
func (s *CELRuleStage) matchesAllow(rc *RequestContext) bool {
	if s == nil || len(s.rules) == 0 || rc == nil {
		return false
	}
	s.hydrateFormRenderedIfNeeded(rc)
	r, ok := s.evalFirstMatch(rc)
	return ok && r.spec.Action == CELActionAllow && s.allowPermitted(rc)
}

func (s *CELRuleStage) OnRequestHeaders(rc *RequestContext) Decision {
	if s == nil || len(s.rules) == 0 {
		return Decision{Kind: DecisionContinue}
	}
	s.hydrateFormRenderedIfNeeded(rc)

	r, matched := s.evalFirstMatch(rc)
	if !matched {
		return Decision{Kind: DecisionContinue}
	}

	rc.MatchedCELRuleID = r.spec.ID
	rc.MatchedCELAction = r.spec.Action
	if rc.ScannerAllowlisted && (r.spec.Action == CELActionShadow || r.spec.Action == CELActionLabyrinth || r.spec.Action == CELActionDecoy) {
		rc.MatchedCELAction = ""
	}
	if r.spec.ActorType != "" && rc.Actor.Class != ActorAIAgent {
		if rc.Actor.AdvisoryOnly {
			rc.Actor = ActorVerdict{
				Class:      r.spec.ActorType,
				Confidence: 0.90,
				Evidence:   evCELOverride,
			}
		} else {
			rc.Actor.Class = r.spec.ActorType
		}
	}
	s.srv.incCELRuleMatch(r.spec.Action)
	s.srv.logTelemetry(
		rc,
		"cel_rule_matched",
		slog.String("cel.rule_id", r.spec.ID),
		slog.String("cel.action", string(r.spec.Action)),
	)

	switch r.spec.Action {
	case CELActionAllow:
		// Keep allow scoped cleanly: never override active CrowdSec/Valkey decisions,
		// pending KYA body checks, protected-write body enforcement, CDN proof minting,
		// zero-FP canary decoys, registered labyrinth hops, or shadowed sessions on CRUD paths.
		if !s.allowPermitted(rc) {
			return Decision{Kind: DecisionContinue}
		}
		s.srv.recordActorClass(rc.Actor.Class)
		rc.BypassFurther = true
		return Decision{Kind: DecisionBypass}
	case CELActionObserve:
		return Decision{Kind: DecisionContinue}
	case CELActionLabyrinth:
		if (!rc.Mode.LabyrinthsEnabled() && rc.Mode != ModeBlock) || rc.ScannerAllowlisted {
			return Decision{Kind: DecisionContinue}
		}
		if !rc.IsProtected && (rc.Mode == ModeBlock || s.waster != nil) {
			if rc.Mode != ModeBlock {
				if s.waster != nil {
					if _, isConfiguredLab := s.waster.profiles[rc.Path]; isConfiguredLab {
						return Decision{Kind: DecisionContinue}
					}
				}
				if _, isCanary := s.srv.canaryByPath[rc.Path]; isCanary {
					return Decision{Kind: DecisionContinue}
				}
				if _, isGate := s.srv.nearMissGateByPath[rc.Path]; isGate || s.srv.isSyntheticAuthPath(rc.Path) || s.srv.handlesSyntheticGraphQL(rc) || s.srv.handlesSyntheticMCP(rc) || s.srv.handlesSyntheticCloud(rc) {
					return Decision{Kind: DecisionContinue}
				}
			}
			if _, isShadowRoute := s.srv.shadowPaths[rc.Path]; isShadowRoute {
				return Decision{Kind: DecisionContinue}
			}
			if s.srv.cdnProof.enabled && rc.Path == s.srv.cdnProof.mintPath {
				return Decision{Kind: DecisionContinue}
			}
			if rc.Mode == ModeBlock {
				return Decision{
					Kind:              DecisionImmediate,
					ImmediateResponse: s.srv.buildBlock403Response(rc, "block_403", r.spec.ID, "cel_rule_labyrinth_blocked"),
				}
			}
			s.srv.recordActorClass(rc.Actor.Class)
			return s.waster.serveLabyrinth(rc, s.waster.fallback, "cel_rule:"+r.spec.ID)
		}
		return Decision{Kind: DecisionContinue}
	case CELActionDecoy:
		if (!rc.Mode.LabyrinthsEnabled() && rc.Mode != ModeBlock) || rc.ScannerAllowlisted || !s.decoyEligible(rc) {
			return Decision{Kind: DecisionContinue}
		}
		if rc.Mode == ModeBlock {
			return Decision{
				Kind:              DecisionImmediate,
				ImmediateResponse: s.srv.buildBlock403Response(rc, "block_403", r.spec.ID, "cel_rule_decoy_blocked"),
			}
		}
		decoyIdx, ok := s.srv.decoyIndexByID[r.spec.DecoyID]
		if !ok {
			return Decision{Kind: DecisionContinue}
		}
		rc.DeceptionResponse = true
		s.srv.recordActorClass(rc.Actor.Class)
		s.srv.incShadowResponse()
		s.srv.logTelemetry(
			rc,
			"cel_decoy_served",
			slog.String("defense.decoy_id", r.spec.DecoyID),
			slog.String("cel.rule_id", r.spec.ID),
		)
		return Decision{
			Kind:              DecisionImmediate,
			ImmediateResponse: s.canary.buildCanaryResponse(decoyIdx, rc),
		}
	case CELActionShadow:
		return Decision{Kind: DecisionContinue}
	}
	return Decision{Kind: DecisionContinue}
}
