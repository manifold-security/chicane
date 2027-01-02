package processor

import (
	"cmp"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/common/types/traits"
	"cel.dev/cel-go/ext"
	"cel.dev/cel-go/interpreter"
)

const (
	maxCELRules          = 128
	maxCELExprLen        = 1024
	maxCELCostLimit      = 10_000
	maxPerRequestCELCost = 50_000
	celHeaderMaxName     = 128
	celBodyFieldMaxPath  = 256
)

// Bounds of a site policy's max_url_length: the request path plus query, in bytes as forwarded
// to the origin. The default is about what common web servers accept for a request line.
const (
	minURLLengthLimit     = 512
	maxURLLengthLimit     = 65536
	defaultURLLengthLimit = 8192
)

// urlTooLong names the telemetry event and the signal counted for a URL over the limit.
const urlTooLong = "url_too_long"

// CEL variables this stage looks up by name; the rest are declared once in getCELEnv.
const (
	celVarDecodedQuery            = "decoded_query"
	celVarBodyFields              = "body_fields"
	celVarHeaders                 = "headers"
	celVarUserAgent               = "user_agent"
	celVarContentType             = "content_type"
	celVarSecFetchSite            = "sec_fetch_site"
	celVarBypassRewriteHeader     = "bypass_rewrite_header"
	celVarBypassRewriteHeaderName = "bypass_rewrite_header_name"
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
	// Quarantine keeps the client shadowed after the rule fires, so a retry the rule
	// misses is still diverted.
	Quarantine CELQuarantine `json:"quarantine,omitempty"`
	// TaintIP publishes caller IP taint and attacker intelligence when the rule fires
	// (respecting cross-origin, ambiguous-browser, scanner-allowlist, and observe-mode guards).
	TaintIP bool   `json:"taint_ip,omitempty"`
	When    string `json:"when"`
}

// CELQuarantine names what a shadow/decoy/labyrinth rule keeps diverting after it fires.
type CELQuarantine string

const (
	// CELQuarantineSession keeps the matching cookie-bound session shadowed.
	CELQuarantineSession CELQuarantine = "session"
	// CELQuarantineCredential publishes a ScopeCredential shadow decision for the configured credential header.
	CELQuarantineCredential CELQuarantine = "credential"
	// CELQuarantinePhantom publishes same-host ActionPhantom cutoff for the cookie-bound session and/or credential.
	CELQuarantinePhantom CELQuarantine = "phantom"
)

type compiledCELRule struct {
	spec             CELRuleSpec
	prg              cel.Program
	usesFormRendered bool
	headerVars       []string // the variables it reads that hold headers
	usesDecodedQuery bool
	usesBodyFields   bool
	usesBodySignals  bool
}

var celCompileMu sync.Mutex

var getCELEnv = sync.OnceValues(func() (*cel.Env, error) {
	return cel.NewEnv(
		ext.Strings(ext.StringsVersion(1)),
		cel.Variable("method", cel.StringType),
		cel.Variable("path", cel.StringType),
		cel.Variable("raw_path", cel.StringType),
		cel.Variable(celVarDecodedQuery, cel.StringType),
		cel.Variable("host", cel.StringType),
		cel.Variable("client_ip", cel.StringType),
		cel.Variable("user_agent", cel.StringType),
		cel.Variable("content_type", cel.StringType),
		cel.Variable("sec_fetch_site", cel.StringType),
		cel.Variable("headers", cel.MapType(cel.StringType, cel.StringType)),
		cel.Variable(celVarBodyFields, cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("is_protected", cel.BoolType),
		cel.Variable("form_rendered", cel.BoolType),
		cel.Variable("session_cookie_bound", cel.BoolType),
		cel.Variable("has_credential", cel.BoolType),
		cel.Variable("credential_hash", cel.StringType),
		cel.Variable("canary_tripped", cel.BoolType),
		cel.Variable("canary_ip_tainted", cel.BoolType),
		cel.Variable("static_count", cel.IntType),
		cel.Variable("dynamic_count", cel.IntType),
		cel.Variable("ip_intel_category", cel.StringType),
		cel.Variable("ip_intel_group", cel.StringType),
		cel.Variable("ip_intel_provider", cel.StringType),
		cel.Variable("ip_intel_known_swarm", cel.BoolType),
		cel.Variable("ip_intel_verified_ai_provider", cel.BoolType),
		cel.Variable("ip_intel_spoofed_ai_ua", cel.BoolType),
		cel.Variable("ip_intel_tags", cel.ListType(cel.StringType)),
		cel.Variable("ja4_mutations", cel.IntType),
		cel.Variable("ja4_mutated", cel.BoolType),
		cel.Variable("several_signs", cel.BoolType),
		cel.Variable("medium_signal_count", cel.IntType),
		cel.Variable("tls_name_mismatch", cel.BoolType),
		cel.Variable("error_exploration", cel.BoolType),
		cel.Variable("write_readback", cel.BoolType),
		cel.Variable("spec_then_api", cel.BoolType),
		cel.Variable("multi_tool_burst", cel.BoolType),
		cel.Variable("tls_many_uas", cel.BoolType),
		cel.Variable("page_reader_attack", cel.BoolType),
		cel.Variable("link_no_referer", cel.BoolType),
		cel.Variable("corrected_retry", cel.BoolType),
		cel.Variable("credential_new_ip", cel.BoolType),
		cel.Variable("credential_ip_count", cel.IntType),
		cel.Variable("multi_class_web_attack", cel.BoolType),
		cel.Variable("web_attack_class_count", cel.IntType),
		cel.Variable("synthetic_form_email", cel.BoolType),
		cel.Variable("synthetic_form_email_count", cel.IntType),
		cel.Variable("ua_family_count", cel.IntType),
		cel.Variable("bypass_rewrite_header", cel.BoolType),
		cel.Variable("bypass_rewrite_header_name", cel.StringType),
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
					if err != nil || addr.Zone() != "" {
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
		cel.Function("bodyField",
			cel.Overload("body_field_map_string",
				[]*cel.Type{cel.MapType(cel.StringType, cel.DynType), cel.StringType},
				cel.StringType,
				cel.BinaryBinding(func(lhs, rhs ref.Val) ref.Val {
					path, ok := rhs.Value().(string)
					if !ok {
						return types.String("")
					}
					val, found := lookupBodyField(lhs, path)
					if !found {
						return types.String("")
					}
					return types.String(bodyFieldValueToString(val))
				}),
			),
		),
		cel.Function("hasBodyField",
			cel.Overload("has_body_field_map_string",
				[]*cel.Type{cel.MapType(cel.StringType, cel.DynType), cel.StringType},
				cel.BoolType,
				cel.BinaryBinding(func(lhs, rhs ref.Val) ref.Val {
					path, ok := rhs.Value().(string)
					if !ok {
						return types.False
					}
					_, found := lookupBodyField(lhs, path)
					return types.Bool(found)
				}),
			),
		),
	)
})

func lookupBodyField(root any, rawPath string) (any, bool) {
	if rawPath == "" || len(rawPath) > celBodyFieldMaxPath {
		return nil, false
	}
	cur := root
	if rv, isRef := cur.(ref.Val); isRef {
		if m, isGoMap := rv.Value().(map[string]any); isGoMap {
			cur = m
		}
	}
	rest := rawPath
	for range maxInspectJSONDepth {
		seg, next, hasMore := strings.Cut(rest, ".")
		if seg == "" {
			return nil, false
		}
		var (
			val   any
			found bool
		)
		switch typed := cur.(type) {
		case map[string]any:
			val, found = typed[seg]
		case traits.Mapper:
			rv, ok := typed.Find(types.String(seg))
			if ok {
				val, found = rv, true
			}
		case ref.Val:
			if m, isGoMap := typed.Value().(map[string]any); isGoMap {
				val, found = m[seg]
			} else if mapper, isMapper := typed.(traits.Mapper); isMapper {
				rv, ok := mapper.Find(types.String(seg))
				if ok {
					val, found = rv, true
				}
			}
		default:
			return nil, false
		}
		if !found {
			return nil, false
		}
		if !hasMore {
			return val, true
		}
		cur = val
		rest = next
	}
	return nil, false
}

func bodyFieldValueToString(val any) string {
	if val == nil {
		return ""
	}
	if rv, isRef := val.(ref.Val); isRef {
		if rv == types.NullValue {
			return ""
		}
		val = rv.Value()
	}
	switch typed := val.(type) {
	case string:
		return typed
	case bool:
		return strconv.FormatBool(typed)
	case json.Number:
		return typed.String()
	case int:
		return strconv.Itoa(typed)
	case int64:
		return strconv.FormatInt(typed, 10)
	case uint64:
		return strconv.FormatUint(typed, 10)
	case float64:
		return strconv.FormatFloat(typed, 'f', -1, 64)
	case []string:
		if len(typed) > 0 {
			return typed[0]
		}
		return ""
	default:
		return ""
	}
}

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

		if spec.Quarantine != "" {
			switch spec.Action {
			case CELActionShadow, CELActionDecoy, CELActionLabyrinth:
			default:
				return nil, fmt.Errorf("rules[%d] (%q) quarantine is only valid when action is %q, %q, or %q", i, id, CELActionShadow, CELActionDecoy, CELActionLabyrinth)
			}
			switch spec.Quarantine {
			case CELQuarantineSession, CELQuarantineCredential, CELQuarantinePhantom:
			default:
				return nil, fmt.Errorf("rules[%d] (%q) has unsupported quarantine %q (expected %q, %q, or %q)", i, id, spec.Quarantine, CELQuarantineSession, CELQuarantineCredential, CELQuarantinePhantom)
			}
		}
		if spec.TaintIP {
			switch spec.Action {
			case CELActionShadow, CELActionDecoy, CELActionLabyrinth:
			default:
				return nil, fmt.Errorf("rules[%d] (%q) taint_ip is only valid when action is %q, %q, or %q", i, id, CELActionShadow, CELActionDecoy, CELActionLabyrinth)
			}
		}

		expr := strings.TrimSpace(spec.When)
		if expr == "" {
			return nil, fmt.Errorf("rules[%d] (%q) when expression is required", i, id)
		}
		if len(expr) > maxCELExprLen {
			return nil, fmt.Errorf("rules[%d] (%q) when expression exceeds %d bytes", i, id, maxCELExprLen)
		}

		celCompileMu.Lock()
		ast, iss := env.Compile(expr)
		celCompileMu.Unlock()
		if iss != nil && iss.Err() != nil {
			return nil, fmt.Errorf("rules[%d] (%q) compile CEL: %w", i, id, iss.Err())
		}
		if !ast.OutputType().IsExactType(cel.BoolType) {
			return nil, fmt.Errorf("rules[%d] (%q) CEL expression must return bool, got %s", i, id, ast.OutputType())
		}
		celCompileMu.Lock()
		// Compile constant patterns now: matches() would otherwise compile them again for every
		// request, and a broken one would only show up as a rule that never fires.
		prg, err := env.Program(ast, cel.CostTracking(nil), cel.CostLimit(maxCELCostLimit), cel.OptimizeRegex(interpreter.MatchesRegexOptimization))
		celCompileMu.Unlock()
		if err != nil {
			return nil, fmt.Errorf("rules[%d] (%q) build CEL program: %w", i, id, err)
		}
		usesFormRendered, usesDecodedQuery, usesBodyFields, usesBodySignals := false, false, false, false
		var headerVars []string
		for _, refInfo := range ast.NativeRep().ReferenceMap() {
			if refInfo == nil {
				continue
			}
			switch refInfo.Name {
			case "form_rendered":
				usesFormRendered = true
			case celVarDecodedQuery:
				usesDecodedQuery = true
			case celVarBodyFields:
				usesBodyFields = true
			case "synthetic_form_email", "synthetic_form_email_count":
				usesBodySignals = true
			case celVarHeaders, celVarUserAgent, celVarContentType, celVarSecFetchSite, celVarBypassRewriteHeader, celVarBypassRewriteHeaderName:
				headerVars = append(headerVars, refInfo.Name)
			}
		}
		if usesBodyFields && spec.Action == CELActionAllow {
			return nil, fmt.Errorf("rules[%d] (%q) action %q cannot reference %s", i, id, spec.Action, celVarBodyFields)
		}
		out = append(out, compiledCELRule{
			spec:             spec,
			prg:              prg,
			usesFormRendered: usesFormRendered,
			headerVars:       headerVars,
			usesDecodedQuery: usesDecodedQuery,
			usesBodyFields:   usesBodyFields,
			usesBodySignals:  usesBodySignals,
		})
	}
	return out, nil
}

// CELRuleStage evaluates compiled CEL `when:` predicates in declaration order, observe rules
// after all others. First matching rule wins. Fails open on any unexpected runtime evaluation error.
// Non-protected static assets matching `routing.static_prefixes` take the <5µs static fast-path
// before headerStages run, so CEL rules evaluate dynamic and protected routes only. Rules that
// reference `body_fields` run during OnRequestBody on buffered request bodies.
type CELRuleStage struct {
	srv                  *Server
	waster               *TokenWasterStage
	canary               *CanaryShibbolethStage
	rules                []compiledCELRule
	bodyRules            []compiledCELRule
	usesFormRendered     bool
	usesDecodedQuery     bool
	bodyUsesFormRendered bool
	bodyUsesDecodedQuery bool
	hasBodySignals       bool
	maxURLLen            int
}

// celOrder ranks rules for evaluation.
type celOrder int

const (
	celOrderAct     celOrder = iota // the rule acts on the request
	celOrderObserve                 // the rule only records or labels it
)

func (r compiledCELRule) evalOrder() celOrder {
	if r.spec.Action == CELActionObserve {
		return celOrderObserve
	}

	return celOrderAct
}

func NewCELRuleStage(srv *Server, waster *TokenWasterStage, canary *CanaryShibbolethStage, rules []compiledCELRule) *CELRuleStage {
	if len(rules) == 0 {
		return nil
	}
	var headerRules, bodyRules []compiledCELRule
	usesForm, usesDecodedQuery := false, false
	bodyUsesForm, bodyUsesDecodedQuery := false, false
	hasBodySignals := false
	for _, r := range rules {
		hasBodySignals = hasBodySignals || r.usesBodySignals
		if r.usesBodyFields {
			bodyRules = append(bodyRules, r)
			bodyUsesForm = bodyUsesForm || r.usesFormRendered
			bodyUsesDecodedQuery = bodyUsesDecodedQuery || r.usesDecodedQuery
		} else {
			headerRules = append(headerRules, r)
			usesForm = usesForm || r.usesFormRendered
			usesDecodedQuery = usesDecodedQuery || r.usesDecodedQuery
			// Also evaluate non-allow rules referencing body-updated behavioral signals
			// (e.g. synthetic_form_email) during OnRequestBody on protected_writes / shadowed
			// body routes so the threshold-crossing write itself can match immediately.
			if r.usesBodySignals && r.spec.Action != CELActionAllow {
				bodyRules = append(bodyRules, r)
				bodyUsesForm = bodyUsesForm || r.usesFormRendered
				bodyUsesDecodedQuery = bodyUsesDecodedQuery || r.usesDecodedQuery
			}
		}
	}

	// The first match ends evaluation, and an observe rule only records or labels. With observe
	// rules last, a match on one cannot keep another rule from acting.
	slices.SortStableFunc(headerRules, func(a, b compiledCELRule) int {
		return cmp.Compare(a.evalOrder(), b.evalOrder())
	})
	slices.SortStableFunc(bodyRules, func(a, b compiledCELRule) int {
		return cmp.Compare(a.evalOrder(), b.evalOrder())
	})

	return &CELRuleStage{
		srv:                  srv,
		waster:               waster,
		canary:               canary,
		rules:                headerRules,
		bodyRules:            bodyRules,
		usesFormRendered:     usesForm,
		usesDecodedQuery:     usesDecodedQuery,
		bodyUsesFormRendered: bodyUsesForm,
		bodyUsesDecodedQuery: bodyUsesDecodedQuery,
		hasBodySignals:       hasBodySignals,
		maxURLLen:            cmp.Or(srv.pol.MaxURLLength, defaultURLLengthLimit),
	}
}

func (s *CELRuleStage) Name() string { return "cel_rules" }

func (s *CELRuleStage) buildVars(rc *RequestContext) map[string]any {
	return s.buildVarsWithBody(rc, nil, s.usesDecodedQuery)
}

func (s *CELRuleStage) buildVarsWithBody(rc *RequestContext, bodyFields map[string]any, decodeQuery bool) map[string]any {
	clientIP := ""
	if rawIP := s.srv.clientIPForContext(rc); rawIP != "" {
		if addr, err := netip.ParseAddr(strings.TrimSpace(rawIP)); err == nil && addr.Zone() == "" {
			clientIP = addr.Unmap().String()
		}
	}
	host := normalizeHost(rc.Headers[":authority"])
	if host == "" {
		host = normalizeHost(rc.Headers["host"])
	}
	// Decoding allocates, so skip it unless a rule reads the result.
	decoded := ""
	if decodeQuery {
		decoded = decodedQuery(rc.RawPath)
	}
	if bodyFields == nil {
		bodyFields = map[string]any{}
	}
	return map[string]any{
		"method":                        rc.Method,
		"path":                          rc.Path,
		"raw_path":                      rc.RawPath,
		celVarDecodedQuery:              decoded,
		"host":                          host,
		"client_ip":                     clientIP,
		"user_agent":                    rc.Headers["user-agent"],
		"content_type":                  rc.Headers["content-type"],
		"sec_fetch_site":                rc.Headers["sec-fetch-site"],
		"headers":                       rc.Headers,
		celVarBodyFields:                bodyFields,
		"is_protected":                  rc.IsProtected,
		"form_rendered":                 rc.FormRendered,
		"session_cookie_bound":          rc.SessionCookieBound,
		"has_credential":                rc.CredentialHash != "",
		"credential_hash":               rc.CredentialHash,
		"canary_tripped":                rc.CanaryTripped,
		"canary_ip_tainted":             rc.HasEnforcedCanaryIPTaint(),
		"static_count":                  int64(rc.StaticCount),
		"dynamic_count":                 int64(rc.DynamicCount),
		"ip_intel_category":             string(rc.IPIntelCategory),
		"ip_intel_group":                rc.IPIntelGroup,
		"ip_intel_provider":             rc.IPIntelProvider,
		"ip_intel_known_swarm":          rc.IPIntelKnownSwarm,
		"ip_intel_verified_ai_provider": rc.IPIntelVerifiedAIProvider,
		"ip_intel_spoofed_ai_ua":        rc.IPIntelSpoofedAIUA,
		"ip_intel_tags":                 nonNilStrings(rc.IPIntelTags),
		"ja4_mutations":                 int64(rc.JA4Mutations),
		"ja4_mutated":                   rc.JA4Mutations > 0,
		"several_signs":                 rc.SeveralSignsFlagged,
		"medium_signal_count":           int64(rc.MediumSignalCount),
		"tls_name_mismatch":             rc.TLSNameMismatch,
		"error_exploration":             rc.ErrorExplorationFlagged,
		"write_readback":                rc.WriteReadbackFlagged,
		"spec_then_api":                 rc.SpecThenAPIFlagged,
		"multi_tool_burst":              rc.MultiToolBurstFlagged,
		"tls_many_uas":                  rc.TLSManyUAsFlagged,
		"page_reader_attack":            rc.PageReaderAttackFlagged,
		"link_no_referer":               rc.LinkNoRefererFlagged,
		"corrected_retry":               rc.CorrectedRetryFlagged,
		"credential_new_ip":             rc.CredentialNewIPFlagged,
		"credential_ip_count":           int64(rc.CredentialIPCount),
		"multi_class_web_attack":        rc.MultiClassWebAttackFlagged,
		"web_attack_class_count":        int64(rc.WebAttackClassCount),
		"synthetic_form_email":          rc.SyntheticFormEmailFlagged,
		"synthetic_form_email_count":    int64(rc.SyntheticFormEmailCount),
		"ua_family_count":               int64(rc.UAFamilyCount),
		"bypass_rewrite_header":         detectBypassRewriteHeaderWithOptions(rc.Headers, nil, rc.TrustedOriginalURLMetadata) != "",
		"bypass_rewrite_header_name":    detectBypassRewriteHeaderWithOptions(rc.Headers, nil, rc.TrustedOriginalURLMetadata),
	}
}

// repeatedHeaderVars returns the variables for the other readings of a request whose headers
// arrived on several lines: first line wins, then all lines joined ("a, b").
// base already holds the adapters' reading, last line wins. Origins differ on which they act on.
func repeatedHeaderVars(rc *RequestContext, base map[string]any) []map[string]any {
	var first, joined map[string]string
	for name, lines := range rc.RepeatedHeaderLines {
		// The same value on every line reads the same whichever line an origin picks.
		if !slices.ContainsFunc(lines, func(line string) bool { return line != lines[0] }) {
			continue
		}
		// Only a header the adapter passed on as the client sent it has other readings.
		// Withheld headers and values the adapter derived itself stay as they are.
		if last, visible := rc.Headers[name]; !visible || last != lines[len(lines)-1] {
			continue
		}

		if first == nil {
			first, joined = maps.Clone(rc.Headers), maps.Clone(rc.Headers)
		}
		first[name] = lines[0]
		joined[name] = strings.Join(lines, fieldLineSeparator)
	}
	if first == nil {
		return nil
	}

	return []map[string]any{
		withHeaders(base, first, detectBypassRewriteHeaderWithOptions(first, nil, rc.TrustedOriginalURLMetadata)),
		withHeaders(base, joined, detectBypassRewriteHeaderWithOptions(rc.Headers, rc.RepeatedHeaderLines, rc.TrustedOriginalURLMetadata)),
	}
}

// withHeaders copies vars, reading every header variable from headers.
func withHeaders(vars map[string]any, headers map[string]string, bypassRewriteHdr string) map[string]any {
	out := maps.Clone(vars)
	out[celVarHeaders] = headers
	out[celVarUserAgent] = headers["user-agent"]
	out[celVarContentType] = headers["content-type"]
	out[celVarSecFetchSite] = headers["sec-fetch-site"]
	out[celVarBypassRewriteHeader] = bypassRewriteHdr != ""
	out[celVarBypassRewriteHeaderName] = bypassRewriteHdr

	return out
}

// repeatedBodyFieldsLast returns a cloned body_fields map whose repeated form-urlencoded
// slices are replaced with their last element when any key has distinct values across its
// occurrences (e.g. role=member&role=admin). Origins differ on first-vs-last wins.
func repeatedBodyFieldsLast(bodyFields map[string]any) map[string]any {
	if len(bodyFields) == 0 {
		return nil
	}
	var lastMap map[string]any
	for k, v := range bodyFields {
		arr, isSlice := v.([]string)
		if !isSlice || len(arr) < 2 {
			continue
		}
		if !slices.ContainsFunc(arr, func(item string) bool { return item != arr[0] }) {
			continue
		}
		if lastMap == nil {
			lastMap = maps.Clone(bodyFields)
		}
		lastMap[k] = arr[len(arr)-1]
	}
	return lastMap
}

// decodedQuery returns the query string percent-decoded once, as an origin reads it,
// e.g. "/profile?id=acct%2Dadmin" → "id=acct-admin". Copies only when there is an escape.
func decodedQuery(rawPath string) string {
	_, query, _ := strings.Cut(rawPath, "?")
	if !strings.ContainsAny(query, "%+") {
		return query
	}
	return tolerantQueryUnescape(query)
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
		if s.waster.isRegisteredPath(rc.Path) {
			return false
		}
	}
	if s.srv.isCanaryPath(rc.Path) {
		return false
	}
	if _, isGate := s.srv.nearMissGateByPath[rc.Path]; isGate || s.srv.isSyntheticAuthPath(rc.Path) || s.srv.handlesSyntheticGraphQL(rc) || s.srv.handlesSyntheticMCP(rc) || s.srv.handlesSyntheticCloud(rc) || (rc.Mode != ModeBlock && (s.srv.isSyntheticLLMPath(rc.Path) || s.srv.isShibbolethTripwirePath(rc.Path) || s.srv.isCryptoPuzzlePath(rc.Path))) {
		return false
	}
	if _, isShadowRoute, _, childID := s.srv.lookupShadowPath(rc.Path); isShadowRoute && (childID == "" || rc.Mode != ModeBlock) {
		return false
	}
	if s.srv.cdnProof.enabled && rc.Path == s.srv.cdnProof.mintPath {
		return false
	}
	return true
}

func (s *CELRuleStage) evalFirstMatch(rc *RequestContext) (compiledCELRule, bool) {
	var reserve uint64
	if len(s.bodyRules) > 0 && rc != nil && (rc.IsProtected || rc.ShadowBodyPending) {
		reserve = maxCELCostLimit
	}
	return s.evalFirstMatchRules(rc, s.rules, nil, s.usesDecodedQuery, reserve)
}

func (s *CELRuleStage) evalFirstMatchRules(rc *RequestContext, rules []compiledCELRule, bodyFields map[string]any, decodeQuery bool, reserveForBody uint64, otherBodies ...bodyReading) (compiledCELRule, bool) {
	if s == nil || len(rules) == 0 || rc == nil {
		return compiledCELRule{}, false
	}
	current := rc.Actor.Class
	matches := s.matchReadings(rc, rules, bodyFields, decodeQuery, reserveForBody, otherBodies...)
	baseIdx, best := matches[0], s.strictest(rules, matches, current)

	if best == len(rules) {
		return s.withheld(rules, baseIdx, current)
	}
	if best == baseIdx {
		return rules[best], true
	}
	return s.relabeled(rules, best, baseIdx, current), true
}

// matchReadings returns the index of the first rule that matches each reading of the request,
// the adapters' reading first. len(rules) stands for no match, also for a reading the budget
// does not reach: a lenient verdict that could not be confirmed on every reading does not stand.
func (s *CELRuleStage) matchReadings(rc *RequestContext, rules []compiledCELRule, bodyFields map[string]any, decodeQuery bool, reserveForBody uint64, otherBodies ...bodyReading) []int {
	vars := s.buildVarsWithBody(rc, bodyFields, decodeQuery)
	headerReadings := append([]map[string]any{vars}, repeatedHeaderVars(rc, vars)...)
	readings := headerReadings
	if lastBody := repeatedBodyFieldsLast(bodyFields); lastBody != nil {
		readings = make([]map[string]any, 0, len(headerReadings)*2)
		readings = append(readings, headerReadings...)
		for _, hr := range headerReadings {
			alt := maps.Clone(hr)
			alt[celVarBodyFields] = lastBody
			readings = append(readings, alt)
		}
	}
	// Other bodies are read with the adapters' headers, and with the other header readings
	// only when a rule looks at both, to spare the shared budget.
	otherHeaders := headerReadings[:1]
	if len(otherBodies) > 0 && len(headerReadings) > 1 && slices.ContainsFunc(rules, func(r compiledCELRule) bool {
		return r.usesBodyFields && len(r.headerVars) > 0
	}) {
		otherHeaders = headerReadings
	}
	for _, other := range otherBodies {
		bases := otherHeaders
		if other.contentType != "" && len(otherHeaders) > 1 {
			if h, _ := otherHeaders[1][celVarHeaders].(map[string]string); h["content-type"] != other.contentType {
				own := maps.Clone(rc.Headers)
				own["content-type"] = other.contentType
				bases = append(slices.Clone(otherHeaders), withHeaders(vars, own, detectBypassRewriteHeaderWithOptions(own, nil, rc.TrustedOriginalURLMetadata)))
			}
		}
		for _, body := range []map[string]any{other.fields, repeatedBodyFieldsLast(other.fields)} {
			if body == nil {
				continue
			}
			for _, hr := range bases {
				alt := maps.Clone(hr)
				alt[celVarBodyFields] = body
				readings = append(readings, alt)
			}
		}
	}
	current, noMatch := rc.Actor.Class, len(rules)
	matches := slices.Repeat([]int{noMatch}, len(readings))
	spentCost := rc.CELSpentCost
	defer func() {
		rc.CELSpentCost = spentCost
	}()

	phaseBudget := uint64(maxPerRequestCELCost)
	if reserveForBody > 0 && reserveForBody < phaseBudget {
		phaseBudget -= reserveForBody
	}

	// Rules that act get every reading before an observe rule can use up the budget. They run on
	// the adapters' reading first, so the other readings never cost one its turn there.
	for i := range readings {
		if s.firstMatch(rc, rules, readings, matches, i, celOrderAct, &spentCost, phaseBudget) {
			return matches
		}
		// An enforcing verdict cannot be tightened. The adapters' reading may still label it.
		if s.verdict(rules, matches[i], current) == celVerdictEnforce {
			readings = readings[:1]
			break
		}
	}

	// An allow that another reading denies no longer keeps observe rules from the adapters'
	// reading, unless it left a label of its own.
	acted := matches[0]
	if _, labeled := s.withheld(rules, acted, current); !labeled && s.strictest(rules, matches, current) != acted {
		matches[0] = noMatch
	}

	for i := range readings {
		if matches[i] == noMatch && s.firstMatch(rc, rules, readings, matches, i, celOrderObserve, &spentCost, phaseBudget) {
			return matches
		}
	}

	// No observe rule took the allow's place.
	if matches[0] == noMatch {
		matches[0] = acted
	}

	return matches
}

// strictest returns the match with the most restrictive verdict, the earliest among equals.
// Origins differ on which line of a repeated header they act on, so an allow or a vouching
// label holds only if every reading ends in one.
func (s *CELRuleStage) strictest(rules []compiledCELRule, matches []int, current ActorClass) int {
	return slices.MaxFunc(matches, func(a, b int) int {
		return cmp.Compare(s.verdict(rules, a, current), s.verdict(rules, b, current))
	})
}

// vouches reports whether the rule's label would relax this client's class, which spares it
// later scoring: human always does, unknown does unless the client is classed human.
func (r compiledCELRule) vouches(current ActorClass) bool {
	switch r.spec.ActorType {
	case ActorHuman:
		return true
	case ActorUnknown:
		return current != ActorHuman
	}
	return false
}

// relabeled returns the rule at idx, picked through another reading than the adapters', with
// the label the adapters' reading entitles it to. A label that vouches for the client is
// not granted, and the restrictive label (e.g. ai_agent) of the rule the adapters' reading
// matched is kept.
func (s *CELRuleStage) relabeled(rules []compiledCELRule, idx, baseIdx int, current ActorClass) compiledCELRule {
	picked := rules[idx]
	if picked.vouches(current) {
		picked.spec.ActorType = ""
	}
	if baseIdx >= len(rules) {
		return picked
	}

	if base := rules[baseIdx]; base.spec.ActorType != "" && !base.vouches(current) {
		picked.spec.ActorType = base.spec.ActorType
	}
	return picked
}

// withheld returns what is left of the rule the adapters' reading matched once another
// reading has denied its allow: a restrictive label still applies, recorded as an observe
// match. Otherwise nothing is left.
func (s *CELRuleStage) withheld(rules []compiledCELRule, baseIdx int, current ActorClass) (compiledCELRule, bool) {
	if baseIdx >= len(rules) {
		return compiledCELRule{}, false
	}

	base := rules[baseIdx]
	if base.spec.ActorType == "" || base.vouches(current) {
		return compiledCELRule{}, false
	}
	base.spec.Action = CELActionObserve
	return base, true
}

// celVerdict ranks what the first matching rule does to a request, least restrictive first.
type celVerdict int

const (
	celVerdictAllow   celVerdict = iota // exempt from the later stages
	celVerdictVouch                     // recorded, with a label that relaxes the client's class
	celVerdictNone                      // no rule matched
	celVerdictObserve                   // recorded only
	celVerdictEnforce                   // shadow, labyrinth or decoy
)

// verdict ranks the rule at idx for a client of class current; len(rules) stands for no match.
func (s *CELRuleStage) verdict(rules []compiledCELRule, idx int, current ActorClass) celVerdict {
	if idx >= len(rules) {
		return celVerdictNone
	}

	switch rules[idx].spec.Action {
	case CELActionAllow:
		return celVerdictAllow
	case CELActionObserve:
		if rules[idx].vouches(current) {
			return celVerdictVouch
		}
		return celVerdictObserve
	}
	return celVerdictEnforce
}

// readsSame reports whether the rule reads the same values in both readings of a request, e.g.
// one on user_agent when only X-Role is repeated.
func (r compiledCELRule) readsSame(a, b map[string]any) bool {
	if r.usesBodyFields {
		return false
	}
	return !slices.ContainsFunc(r.headerVars, func(name string) bool {
		return name == celVarHeaders || a[name] != b[name]
	})
}

// firstMatch runs the rules of one order against readings[i] and stores the index of the first
// that matches in matches[i]. A rule that reads the same values in the adapters' reading, which
// comes first, keeps its verdict from there and is not run again.
func (s *CELRuleStage) firstMatch(rc *RequestContext, rules []compiledCELRule, readings []map[string]any, matches []int, i int, order celOrder, spentCost *uint64, budgetLimit uint64) (exhausted bool) {
	for idx, r := range rules {
		if r.evalOrder() != order {
			continue
		}
		// Skip ineligible decoy rules before evaluating/matching so protected writes or dedicated
		// decoy/gate routes still reach subsequent site rules (e.g. shadow-unattested-mutations).
		if r.spec.Action == CELActionDecoy && !s.decoyEligible(rc) {
			continue
		}

		settled := i > 0 && idx <= matches[0] && r.readsSame(readings[i], readings[0])
		if settled && idx < matches[0] {
			continue
		}
		if settled {
			matches[i] = idx
			return false
		}

		matched, exhausted := s.evalRule(r, readings[i], spentCost, budgetLimit)
		if exhausted {
			return true
		}
		if matched {
			matches[i] = idx
			return false
		}
	}

	return false
}

// evalRule runs one rule against one reading of the request and charges its cost to the
// per-request budget. exhausted means the budget cannot cover another run: callers fail open.
func (s *CELRuleStage) evalRule(r compiledCELRule, vars map[string]any, spentCost *uint64, budgetLimit uint64) (matched, exhausted bool) {
	// Reserve a full rule's worst-case cap before running so total per-request cost never exceeds budgetLimit.
	if *spentCost+maxCELCostLimit > budgetLimit {
		s.srv.logger.Debug("cel per-request cost budget exhausted (failing open)", "spent_cost", *spentCost, "rule_id", r.spec.ID)
		return false, true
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
		*spentCost += ruleCost
		// Never log raw CEL errors, which may echo sensitive request headers or query strings.
		s.srv.logger.Debug("cel rule evaluation error (failing open)", "rule_id", r.spec.ID, "category", category)
		return false, false
	}
	*spentCost += ruleCost
	matched, _ = out.Value().(bool)

	return matched, false
}

func (s *CELRuleStage) hydrateFormRenderedIfNeeded(rc *RequestContext, needed bool) {
	if !needed || rc.FormRendered {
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
	if s.srv.isCanaryPath(rc.Path) {
		return false
	}
	if _, isGate := s.srv.nearMissGateByPath[rc.Path]; isGate || s.srv.isSyntheticAuthPath(rc.Path) || s.srv.handlesSyntheticGraphQL(rc) || s.srv.handlesSyntheticMCP(rc) || s.srv.handlesSyntheticCloud(rc) || (rc.Mode != ModeBlock && (s.srv.isSyntheticLLMPath(rc.Path) || s.srv.isShibbolethTripwirePath(rc.Path) || s.srv.isCryptoPuzzlePath(rc.Path))) {
		return false
	}
	if s.waster != nil {
		if s.waster.isRegisteredPath(rc.Path) {
			return false
		}
	}
	if _, isShadowRoute, _, _ := s.srv.lookupShadowPath(rc.Path); isShadowRoute && rc.Mode.keepsFromOrigin() && s.srv.isShadowed(rc.SessionHash) {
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
	s.hydrateFormRenderedIfNeeded(rc, s.usesFormRendered)
	r, ok := s.evalFirstMatch(rc)
	return ok && r.spec.Action == CELActionAllow && s.allowPermitted(rc)
}

// overURLLimit counts and logs a URL over the policy's max_url_length, e.g. 8193 bytes against
// the default 8192, and reports whether the rules must leave the request unread. A rule that
// exceeds its cost cap does not match, and that cost grows with the URL, so past the limit
// the rules could no longer answer.
func (s *CELRuleStage) overURLLimit(rc *RequestContext) bool {
	urlLen := len(rc.RawPath)
	if urlLen <= s.maxURLLen {
		return false
	}

	// Counted and logged in every mode, so observe mode shows what shadow and block mode would keep
	// from the rules. The line adds the two lengths, not the URL.
	s.srv.incURLTooLong()
	s.srv.logTelemetry(
		rc,
		urlTooLong,
		slog.Int("http.url_length", urlLen),
		slog.Int("defense.max_url_length", s.maxURLLen),
	)

	// Only shadow and block mode act on a rule for a real route, and an allowlisted scanner
	// always sees the origin: otherwise the rules run as before.
	if !rc.Mode.keepsFromOrigin() || rc.ScannerAllowlisted {
		return false
	}

	// The stages after this one still answer the traps they own; urlLimitStage refuses the rest.
	rc.urlOverLimit = true

	return true
}

func (s *CELRuleStage) OnRequestHeaders(rc *RequestContext) Decision {
	if s == nil || (len(s.rules) == 0 && len(s.bodyRules) == 0) {
		return Decision{Kind: DecisionContinue}
	}
	// Checked first: in shadow and block mode no rule reads a URL over the limit.
	if s.overURLLimit(rc) {
		return Decision{Kind: DecisionContinue}
	}
	if len(s.rules) == 0 {
		return Decision{Kind: DecisionContinue}
	}
	s.hydrateFormRenderedIfNeeded(rc, s.usesFormRendered)

	r, matched := s.evalFirstMatch(rc)
	if !matched {
		return Decision{Kind: DecisionContinue}
	}
	return s.applyMatch(rc, r, false)
}

func (s *CELRuleStage) OnRequestBody(rc *RequestContext) Decision {
	if s == nil || len(s.bodyRules) == 0 || rc == nil {
		return Decision{Kind: DecisionContinue}
	}
	if rc.KYAVerified || rc.BypassFurther || rc.urlOverLimit || rc.BodyOversized {
		return Decision{Kind: DecisionContinue}
	}
	// Preserve an active containment decision from headers; observe-mode or non-shadowing header
	// matches must not block body rules from evaluating or containing the write.
	if rc.ShadowBodyPending || (rc.Mode.keepsFromOrigin() && (rc.MatchedCELAction == CELActionShadow || rc.MatchedCELAction == CELActionLabyrinth)) {
		return Decision{Kind: DecisionContinue}
	}
	s.hydrateFormRenderedIfNeeded(rc, s.bodyUsesFormRendered)

	var bodyFields map[string]any
	if rc.BodyParsed && len(rc.BodyMap) > 0 {
		bodyFields = rc.BodyMap
	}
	// Evaluate body_fields rules unconditionally; only re-evaluate dual-phase body-signal rules
	// when the buffered body actually changed synthetic_form_email / synthetic_form_email_count.
	// Keep the full ordered candidate set intact so an earlier header winner is never removed to
	// promote a lower-priority rule; if the same rule wins again, suppress duplicate side effects.
	var candidates []compiledCELRule
	if rc.syntheticFormEmailChanged {
		candidates = s.bodyRules
	} else {
		for _, cr := range s.bodyRules {
			if cr.usesBodyFields {
				candidates = append(candidates, cr)
			}
		}
	}
	if len(candidates) == 0 {
		return Decision{Kind: DecisionContinue}
	}
	r, matched := s.evalFirstMatchRules(rc, candidates, bodyFields, s.bodyUsesDecodedQuery, 0, rc.bodyReadings...)
	if !matched || r.spec.ID == rc.MatchedCELRuleID {
		return Decision{Kind: DecisionContinue}
	}
	return s.applyMatch(rc, r, true)
}

func (s *CELRuleStage) applyMatch(rc *RequestContext, r compiledCELRule, bodyPhase bool) Decision {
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
	} else if r.spec.ActorType == "" && r.spec.Action != CELActionAllow {
		clearCDNProofAdvisoryHuman(rc)
	}
	s.srv.incCELRuleMatch(r.spec.Action)
	if bodyPhase {
		s.srv.logTelemetry(
			rc,
			"cel_rule_matched",
			slog.String("cel.rule_id", r.spec.ID),
			slog.String("cel.action", string(r.spec.Action)),
			slog.String("cel.phase", "body"),
		)
	} else {
		s.srv.logTelemetry(
			rc,
			"cel_rule_matched",
			slog.String("cel.rule_id", r.spec.ID),
			slog.String("cel.action", string(r.spec.Action)),
		)
	}

	switch r.spec.Action {
	case CELActionAllow:
		// Keep allow scoped cleanly: never override active CrowdSec/Valkey decisions,
		// pending KYA body checks, protected-write body enforcement, CDN proof minting,
		// zero-FP canary decoys, registered labyrinth hops, or shadowed sessions on CRUD paths.
		if bodyPhase || !s.allowPermitted(rc) {
			return Decision{Kind: DecisionContinue}
		}
		s.srv.recordActorClass(rc.Actor.Class)
		rc.BypassFurther = true
		return Decision{Kind: DecisionBypass}
	case CELActionObserve:
		return Decision{Kind: DecisionContinue}
	case CELActionLabyrinth:
		if rc.ScannerAllowlisted {
			return Decision{Kind: DecisionContinue}
		}
		if !rc.Mode.labyrinthsEnabled() && rc.Mode != ModeBlock {
			s.taintIP(rc, r.spec)
			return Decision{Kind: DecisionContinue}
		}
		if rc.Mode == ModeBlock {
			dec := s.blockLabyrinthMatch(rc, r.spec.ID)
			if dec.Kind == DecisionImmediate {
				s.quarantine(rc, r.spec)
				s.taintIP(rc, r.spec)
			}
			return dec
		}
		if !rc.IsProtected && s.waster != nil {
			if s.waster.isRegisteredPath(rc.Path) {
				return Decision{Kind: DecisionContinue}
			}
			if s.srv.isCanaryPath(rc.Path) {
				return Decision{Kind: DecisionContinue}
			}
			if _, isGate := s.srv.nearMissGateByPath[rc.Path]; isGate || s.srv.isCryptoPuzzlePath(rc.Path) || s.srv.isSyntheticAuthPath(rc.Path) || s.srv.handlesSyntheticGraphQL(rc) || s.srv.handlesSyntheticMCP(rc) || s.srv.handlesSyntheticCloud(rc) || s.srv.isSyntheticLLMPath(rc.Path) || s.srv.isShibbolethTripwirePath(rc.Path) {
				return Decision{Kind: DecisionContinue}
			}
			if _, isShadowRoute, _, _ := s.srv.lookupShadowPath(rc.Path); isShadowRoute {
				return Decision{Kind: DecisionContinue}
			}
			if s.srv.cdnProof.enabled && rc.Path == s.srv.cdnProof.mintPath {
				return Decision{Kind: DecisionContinue}
			}
			s.quarantine(rc, r.spec)
			s.taintIP(rc, r.spec)
			s.srv.recordActorClass(rc.Actor.Class)
			return s.waster.serveLabyrinth(rc, s.waster.fallback, "cel_rule:"+r.spec.ID)
		}
		return Decision{Kind: DecisionContinue}
	case CELActionDecoy:
		if rc.ScannerAllowlisted || !s.decoyEligible(rc) {
			return Decision{Kind: DecisionContinue}
		}
		if !rc.Mode.labyrinthsEnabled() && rc.Mode != ModeBlock {
			s.taintIP(rc, r.spec)
			return Decision{Kind: DecisionContinue}
		}
		if rc.Mode == ModeBlock {
			s.quarantine(rc, r.spec)
			s.taintIP(rc, r.spec)
			s.srv.recordActorClass(rc.Actor.Class)
			return s.srv.blockDecision(rc, r.spec.ID, "cel_rule_decoy")
		}
		decoyIdx, ok := s.srv.decoyIndexByID[r.spec.DecoyID]
		if !ok {
			return Decision{Kind: DecisionContinue}
		}
		s.quarantine(rc, r.spec)
		s.taintIP(rc, r.spec)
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
		s.quarantine(rc, r.spec)
		s.taintIP(rc, r.spec)
		if bodyPhase && rc.Mode.keepsFromOrigin() && !rc.ScannerAllowlisted && s.srv.isShadowableRoute(rc.Path, rc.IsProtected) {
			rc.ShadowBodyPending = true
		}
		return Decision{Kind: DecisionContinue}
	}
	return Decision{Kind: DecisionContinue}
}

// blockLabyrinthMatch refuses, in ModeBlock, what a labyrinth rule matched. ShadowRouterStage
// refuses protected and shadow routes itself, and the CDN proof endpoint stays reachable.
func (s *CELRuleStage) blockLabyrinthMatch(rc *RequestContext, ruleID string) Decision {
	_, isShadowRoute, _, _ := s.srv.lookupShadowPath(rc.Path)
	isProofMint := s.srv.cdnProof.enabled && rc.Path == s.srv.cdnProof.mintPath
	if rc.IsProtected || isShadowRoute || isProofMint {
		return Decision{Kind: DecisionContinue}
	}
	s.srv.recordActorClass(rc.Actor.Class)

	return s.srv.blockDecision(rc, ruleID, "cel_rule_labyrinth")
}

// quarantine marks the session or credential shadowed (or cut off via same-host phantom origin)
// when a quarantining rule fires, so follow-up requests that miss the rule remain diverted.
func (s *CELRuleStage) quarantine(rc *RequestContext, spec CELRuleSpec) {
	// MatchedCELAction is cleared for allowlisted scanners; observe mode never enforces.
	if spec.Quarantine == "" || !rc.Mode.keepsFromOrigin() {
		return
	}
	switch rc.MatchedCELAction {
	case CELActionShadow, CELActionDecoy, CELActionLabyrinth:
	default:
		return
	}
	// A signed partner write goes to the origin whatever the rule says.
	if rc.KYABodySHA256 != "" {
		return
	}
	// Another site can make a visitor's browser send the matching request with their cookie,
	// so quarantine under the same proof of origin the canary decoys ask for.
	if isCrossOriginRequest(rc) || isMetadataAmbiguousBrowserGET(rc) {
		return
	}

	hasCookie := rc.SessionCookieBound && rc.SessionHash != ""
	hasCred := rc.CredentialHash != ""
	if (spec.Quarantine == CELQuarantineSession && !hasCookie) ||
		(spec.Quarantine == CELQuarantineCredential && !hasCred) ||
		(spec.Quarantine == CELQuarantinePhantom && !hasCookie && !hasCred) {
		return
	}

	if (rc.MatchedCELAction == CELActionDecoy || rc.MatchedCELAction == CELActionLabyrinth) && rc.Telemetry != nil {
		sh := rc.Shard
		if sh == nil {
			sh = s.srv.shardFor(rc.SessionHash)
		}
		if sh != nil {
			sh.mu.Lock()
			rc.Telemetry.ReconConfirmed = true
			rc.ReconConfirmed = true
			sh.mu.Unlock()
		}
	}

	now := time.Now()
	reason := sanitizeLogValue("cel_quarantine:"+spec.ID, maxDecisionReasonLen)
	switch spec.Quarantine {
	case CELQuarantineSession:
		if s.srv.pol.PhantomOrigin.Enabled && s.srv.pol.PhantomOrigin.AutoOnTaint {
			// Publish ONLY a session-scoped ActionPhantom decision so quarantine: session never
			// widens to a shared service credential carried on the same request.
			ttl := s.srv.pol.PhantomOrigin.effectiveTTL()
			_, _ = s.srv.decisions.PublishPreservingPhantom(ActiveDecision{
				Scope:     ScopeSession,
				Value:     rc.SessionHash,
				Action:    ActionPhantom,
				ActorType: rc.Actor.Class,
				Reason:    reason,
				Source:    "cel_quarantine_session_phantom",
				ExpiresAt: now.Add(ttl).Unix(),
			}, now)
		} else {
			s.srv.markShadowed(rc.SessionHash)
		}
	case CELQuarantineCredential:
		action := ActionShadow
		if s.srv.pol.PhantomOrigin.Enabled && s.srv.pol.PhantomOrigin.AutoOnTaint {
			action = ActionPhantom
		}
		ttl := s.srv.decisions.defaultTTL
		if s.srv.pol.PhantomOrigin.Enabled {
			ttl = s.srv.pol.PhantomOrigin.effectiveTTL()
		}
		_, _ = s.srv.decisions.PublishPreservingPhantom(ActiveDecision{
			Scope:     ScopeCredential,
			Value:     rc.CredentialHash,
			Action:    action,
			ActorType: rc.Actor.Class,
			Reason:    reason,
			Source:    "cel_quarantine",
			ExpiresAt: now.Add(ttl).Unix(),
		}, now)
	case CELQuarantinePhantom:
		if !s.srv.pol.PhantomOrigin.Enabled {
			return
		}
		// Rely on the expiring ActionPhantom decision (via DecisionRequiresShadow) without writing
		// the legacy 30-minute sliding shadow marker so short phantom_origin.ttl_seconds is honored.
		ttl := s.srv.pol.PhantomOrigin.effectiveTTL()
		expUnix := now.Add(ttl).Unix()
		if hasCookie {
			_, _ = s.srv.decisions.PublishPreservingPhantom(ActiveDecision{
				Scope:     ScopeSession,
				Value:     rc.SessionHash,
				Action:    ActionPhantom,
				ActorType: rc.Actor.Class,
				Reason:    reason,
				Source:    "cel_quarantine_phantom",
				ExpiresAt: expUnix,
			}, now)
		}
		if hasCred {
			_, _ = s.srv.decisions.PublishPreservingPhantom(ActiveDecision{
				Scope:     ScopeCredential,
				Value:     rc.CredentialHash,
				Action:    ActionPhantom,
				ActorType: rc.Actor.Class,
				Reason:    reason,
				Source:    "cel_quarantine_phantom",
				ExpiresAt: expUnix,
			}, now)
		}
	}
}

func (s *CELRuleStage) taintIP(rc *RequestContext, spec CELRuleSpec) {
	if !spec.TaintIP || rc == nil || rc.ScannerAllowlisted || rc.KYABodySHA256 != "" {
		return
	}
	crossOrigin := isCrossOriginRequest(rc)
	ambiguousBrowser := !crossOrigin && isMetadataAmbiguousBrowserGET(rc)
	enforce := !crossOrigin && !ambiguousBrowser && rc.Mode != ModeObserve
	reason := "cel_rule:" + spec.ID
	if !enforce {
		reason = "cel_rule_observed:" + spec.ID
	}
	s.srv.publishCanaryIPTaint(rc, reason)
}
