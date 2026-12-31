package processor

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/cedar-policy/cedar-go"
	"github.com/hashicorp/golang-lru/v2/simplelru"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

const (
	defaultEntityGraphWindowSeconds = 600
	maxEntityGraphWindowSeconds     = 2_592_000 // 30 days (supports >= 7d dormancy baselines)
	defaultEntityGraphMaxEntities   = 50_000
	minEntityGraphMaxEntities       = 100
	maxEntityGraphMaxEntities       = 500_000
	numEntityGraphShards            = 64
	maxEntityGraphCedarPolicies     = 16
	maxCedarPolicyBytes             = 64 << 10
	maxEventsPerEntityNode          = 2048
	entityInflightTTLMs             = 30_000 // 30s safety cap for unconfirmed in-flight reservations
	maxExtractedEntityValueBytes    = 512
	maxJWTPayloadBytes              = 16 << 10
	maxJSONExtractPathSegments      = 8
	maxPathSegmentIndex             = 32
	defaultEntityHeaderPrefix       = "x-guard-entity"
)

var (
	entityPrincipalGuard = cedar.NewEntityUID("Service", "guard")
	entityActionHold     = cedar.NewEntityUID("Action", "hold")
)

// EntityHoldAction defines how Envoy ext_proc / HTTP proxy responds when a Cedar hold policy matches.
// Server ModeObserve and ModeDecoyAlert always force non-blocking observe behavior regardless of hold_action.
type EntityHoldAction string

const (
	EntityHoldObserve EntityHoldAction = "observe"
	EntityHoldHeader  EntityHoldAction = "header"
	EntityHoldBlock   EntityHoldAction = "block"
	EntityHoldShadow  EntityHoldAction = "shadow"
)

// ParseEntityHoldAction validates and canonicalizes an EntityHoldAction string.
func ParseEntityHoldAction(raw string) (EntityHoldAction, error) {
	act := EntityHoldAction(strings.ToLower(strings.TrimSpace(raw)))
	switch act {
	case EntityHoldObserve, EntityHoldHeader, EntityHoldShadow, EntityHoldBlock:
		return act, nil
	default:
		return "", fmt.Errorf("hold action %q must be one of observe, header, shadow, block", raw)
	}
}

func holdActionRank(act EntityHoldAction) int {
	switch act {
	case EntityHoldBlock:
		return 3
	case EntityHoldShadow:
		return 2
	case EntityHoldHeader:
		return 1
	default:
		return 0
	}
}

func capHoldAction(requested, ceiling EntityHoldAction) EntityHoldAction {
	if holdActionRank(ceiling) < holdActionRank(requested) {
		return ceiling
	}
	return requested
}

// EntityNormalizer defines optional pre-HMAC canonicalization for extracted string identifiers
// so trivial casing, whitespace, punctuation, or URL formatting differences map to one node.
type EntityNormalizer string

const (
	EntityNormalizeNone              EntityNormalizer = "none"
	EntityNormalizeLowercase         EntityNormalizer = "lowercase"
	EntityNormalizeAlnumUpper        EntityNormalizer = "alnum_upper"
	EntityNormalizeURL               EntityNormalizer = "url"
	EntityNormalizeDomain            EntityNormalizer = "domain"
	EntityNormalizeRegistrableDomain EntityNormalizer = "registrable_domain"
)

// EntityExclusivity documents whether cross-account fan-in on an extracted entity is high-signal
// (exclusive: cards, payout destinations, fresh tokens) or shared multi-party (P2P payees, listings).
type EntityExclusivity string

const (
	EntityExclusivityExclusive EntityExclusivity = "exclusive"
	EntityExclusivityShared    EntityExclusivity = "shared"
)

// EntityExtractor declaratively extracts an entity identifier from an HTTP request without custom
// application connectors. Extracted values are immediately HMAC-SHA256 pseudonymized.
type EntityExtractor struct {
	From        string            `json:"from"`                // header | json | path_segment | query | jwt_claim
	Name        string            `json:"name"`                // header/query/jwt claim name
	Header      string            `json:"header"`              // optional header name for jwt_claim (defaults to authorization)
	Path        string            `json:"path"`                // dot-separated JSON path when from=json
	Index       int               `json:"index"`               // 1-based URL path segment index when from=path_segment
	Exclusivity EntityExclusivity `json:"exclusivity"`         // optional: exclusive | shared
	Normalize   EntityNormalizer  `json:"normalize,omitempty"` // optional: none | lowercase | alnum_upper | url | domain | registrable_domain
}

// BoolExtractor declaratively extracts a boolean provenance flag (e.g. slsa_verified, ci_trusted).
type BoolExtractor struct {
	From string `json:"from"` // header | json
	Name string `json:"name"` // header name when from=header
	Path string `json:"path"` // dot-separated JSON path when from=json
}

// EntityExtractSpec configures per-route extraction of universal business-action graph entities.
type EntityExtractSpec struct {
	Account       *EntityExtractor `json:"account"`
	Destination   *EntityExtractor `json:"destination"`
	Credential    *EntityExtractor `json:"credential"`
	Resource      *EntityExtractor `json:"resource"`
	TransactionID *EntityExtractor `json:"transaction_id"`
	SLSAVerified  *BoolExtractor   `json:"slsa_verified"`
	CITrusted     *BoolExtractor   `json:"ci_trusted"`
}

// NeedsBody reports whether any configured extractor reads from the parsed JSON/form request body.
func (e *EntityExtractSpec) NeedsBody() bool {
	if e == nil {
		return false
	}
	for _, ex := range []*EntityExtractor{e.Account, e.Destination, e.Credential, e.Resource, e.TransactionID} {
		if ex != nil && ex.From == "json" {
			return true
		}
	}
	for _, bx := range []*BoolExtractor{e.SLSAVerified, e.CITrusted} {
		if bx != nil && bx.From == "json" {
			return true
		}
	}
	return false
}

// TrackedActionSpec declares a control-plane precursor or business-action route observed by ext_proc.
type TrackedActionSpec struct {
	Method  string             `json:"method"`
	Path    string             `json:"path"`
	Action  string             `json:"action"`
	Extract *EntityExtractSpec `json:"extract"`
}

// EntityGraphConfig enables universal cross-session entity graph tracking and Cedar hold evaluation.
type EntityGraphConfig struct {
	Enabled           bool             `json:"enabled"`
	WindowSeconds     int              `json:"window_seconds"`
	MaxEntities       int              `json:"max_entities"`
	CedarPolicies     []string         `json:"cedar_policies"`
	HoldAction        EntityHoldAction `json:"hold_action"`
	HoldStatus        int              `json:"hold_status"`
	HeaderPrefix      string           `json:"header_prefix"`
	EmitAuditLogs     *bool            `json:"emit_audit_logs"`
	TrustedIngress    bool             `json:"trusted_ingress"`
	PublicAccountless bool             `json:"public_accountless,omitempty"`
	FailOpenOnError   bool             `json:"fail_open_on_error"`

	compiledCedar      []*cedarPolicySet
	declaredHeaderHold bool
}

// EntityEvent stores HMAC-pseudonymized entity identifiers extracted from a single HTTP request.
// Raw PII values are never persisted on RequestContext, in memory, or in logs.
type EntityEvent struct {
	priorAccount              map[string]int64
	Action                    string
	RouteTemplate             string // configured policy route path/template (never raw request path with PII segments)
	IsProtected               bool
	AccountConfigured         bool
	TimestampMs               int64
	Account                   string
	Session                   string
	Destination               string
	DestinationExclusive      bool
	Credential                string
	CredentialExclusive       bool
	Resource                  string
	ResourceExclusive         bool
	TransactionID             string
	TransactionIDExtracted    bool
	SLSAVerified              bool
	SLSAPresent               bool
	CITrusted                 bool
	CIPresent                 bool
	ProvenanceTrusted         bool
	EntityMultiParty          bool
	ReconTainted              bool
	CanaryIPTainted           bool
	SwarmSessions             int64
	SwarmElevated             bool
	IPIntelKnownSwarm         bool
	IPIntelVerifiedAIProvider bool
	IPIntelCategory           string
	IPIntelGroup              string
	IPIntelNonSwarmCategory   string
	IPIntelNonSwarmGroup      string
	SchemaRepair              bool
	KYAVerified               bool
	KYAKeyID                  string
	KYAPrincipal              string // HMAC-pseudonymized initiating principal when X-KYA-Principal was verified
	KYAScope                  string
	StagedUnconfirmed         bool
	MissingAccount            bool
	ExtractionError           string
	InflightID                uint64
	InflightMirrorKeys        []string
	InflightMember            string
	GraphIndexed              bool
}

// cedarPolicySet wraps a compiled Cedar policy file.
type cedarPolicySet struct {
	name            string
	rules           *cedar.PolicySet
	hasHeaderAction bool
}

// CompileCedarPolicy parses and compiles a nonempty Cedar policy document, validating any
// optional per-rule @action("observe"|"header"|"shadow"|"block") annotations on permit rules.
func CompileCedarPolicy(name string, doc []byte) (*cedarPolicySet, error) {
	if len(doc) > maxCedarPolicyBytes {
		return nil, fmt.Errorf("%s: cedar policy exceeds %d bytes", name, maxCedarPolicyBytes)
	}
	set, err := cedar.NewPolicySetFromBytes(name, doc)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	count := 0
	hasHeader := false
	for id, rule := range set.All() {
		count++
		ann := rule.Annotations()
		rawAct, hasAct := ann["action"]
		if !hasAct {
			continue
		}
		if rule.Effect() != cedar.Permit {
			return nil, fmt.Errorf("%s (%s): @action annotation is only supported on permit rules", name, id)
		}
		act, parseErr := ParseEntityHoldAction(string(rawAct))
		if parseErr != nil {
			return nil, fmt.Errorf("%s (%s): invalid @action annotation: %w", name, id, parseErr)
		}
		if act == EntityHoldHeader {
			hasHeader = true
		}
	}
	if count == 0 {
		return nil, fmt.Errorf("%s: empty cedar policy set", name)
	}
	return &cedarPolicySet{
		name:            name,
		rules:           set,
		hasHeaderAction: hasHeader,
	}, nil
}

func (c *cedarPolicySet) Evaluate(req cedar.Request) (string, error) {
	reason, _, _, err := c.EvaluateWithAction(req, EntityHoldBlock)
	return reason, err
}

func (c *cedarPolicySet) EvaluateWithAction(
	req cedar.Request,
	defaultAction EntityHoldAction,
) (string, EntityHoldAction, bool, error) {
	if c == nil || c.rules == nil {
		return "", "", false, errors.New("uninitialized cedar policy set")
	}
	decision, diag := cedar.Authorize(c.rules, nil, req)
	var evalErr error
	if len(diag.Errors) != 0 {
		problems := make([]error, 0, len(diag.Errors))
		for _, d := range diag.Errors {
			problems = append(problems, fmt.Errorf("%s: %s", d.PolicyID, d.Message))
		}
		evalErr = fmt.Errorf("%s: cedar evaluation failed: %w", c.name, errors.Join(problems...))
	}
	if decision == cedar.Deny {
		return "", "", false, evalErr
	}
	reasons := make([]string, 0, len(diag.Reasons))
	var bestAction EntityHoldAction
	haveAction := false
	for _, match := range diag.Reasons {
		reason := ""
		ruleAction := defaultAction
		if rule := c.rules.Get(match.PolicyID); rule != nil {
			ann := rule.Annotations()
			reason = strings.TrimSpace(string(ann["reason"]))
			if rawAct, hasAct := ann["action"]; hasAct {
				if parsed, parseErr := ParseEntityHoldAction(string(rawAct)); parseErr == nil {
					ruleAction = parsed
				}
			}
		}
		if reason == "" {
			reason = string(match.PolicyID)
		}
		reasons = append(reasons, reason)
		if !haveAction || holdActionRank(ruleAction) > holdActionRank(bestAction) {
			bestAction = ruleAction
			haveAction = true
		}
	}
	if len(reasons) == 0 {
		return "", "", false, evalErr
	}
	slices.Sort(reasons)
	return strings.Join(reasons, "; "), bestAction, true, evalErr
}

func resolveCedarPolicyRel(rawPath string) (string, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return "", errors.New("cedar policy path must not be empty")
	}
	if strings.ContainsRune(trimmed, '\\') || filepath.IsAbs(trimmed) || strings.HasPrefix(trimmed, "/") {
		return "", fmt.Errorf("cedar policy path %q must be a relative slash-separated path within the policy directory", rawPath)
	}
	if !strings.EqualFold(filepath.Ext(trimmed), ".cedar") {
		return "", fmt.Errorf("cedar policy path %q must use a .cedar extension", rawPath)
	}
	cleaned := path.Clean(trimmed)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("cedar policy path %q escapes the policy directory", rawPath)
	}
	return cleaned, nil
}

func loadCedarPolicyFromRoot(root *os.Root, rawPath string) (*cedarPolicySet, error) {
	rel, err := resolveCedarPolicyRel(rawPath)
	if err != nil {
		return nil, err
	}
	info, err := root.Lstat(rel)
	if err != nil {
		return nil, fmt.Errorf("stat cedar policy %q: %w", rel, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("symlink cedar policy file %q is not supported", rel)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("cedar policy %q must be a regular file", rel)
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, fmt.Errorf("open cedar policy %q: %w", rel, err)
	}
	defer func() { _ = f.Close() }()
	doc, err := io.ReadAll(io.LimitReader(f, maxCedarPolicyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read cedar policy %q: %w", rel, err)
	}
	return CompileCedarPolicy(rel, doc)
}

// AddInlineCedarPolicy compiles and attaches a Cedar policy directly onto EntityGraphConfig.
// Primarily useful for programmatic Server construction and unit tests.
func (c *EntityGraphConfig) AddInlineCedarPolicy(name string, doc []byte) error {
	set, err := CompileCedarPolicy(name, doc)
	if err != nil {
		return err
	}
	c.compiledCedar = append(c.compiledCedar, set)
	return nil
}

type compiledEntityExtractor struct {
	from        string
	name        string
	header      string
	jsonPath    []string
	index       int
	exclusivity EntityExclusivity
	normalize   EntityNormalizer
}

type compiledBoolExtractor struct {
	from     string
	header   string
	jsonPath []string
}

type compiledExtractSpec struct {
	account       *compiledEntityExtractor
	destination   *compiledEntityExtractor
	credential    *compiledEntityExtractor
	resource      *compiledEntityExtractor
	transactionID *compiledEntityExtractor
	slsaVerified  *compiledBoolExtractor
	ciTrusted     *compiledBoolExtractor
	needsBody     bool
}

func compileEntityExtractor(ex *EntityExtractor) *compiledEntityExtractor {
	if ex == nil {
		return nil
	}
	c := &compiledEntityExtractor{
		from:        ex.From,
		name:        strings.TrimSpace(ex.Name),
		exclusivity: ex.Exclusivity,
		normalize:   ex.Normalize,
		index:       ex.Index,
	}
	switch ex.From {
	case "header":
		c.header = strings.ToLower(strings.TrimSpace(ex.Name))
	case "jwt_claim":
		c.header = strings.ToLower(cmp.Or(strings.TrimSpace(ex.Header), "authorization"))
	case "json":
		c.jsonPath = strings.Split(strings.TrimSpace(ex.Path), ".")
	}
	return c
}

func compileBoolExtractor(bx *BoolExtractor) *compiledBoolExtractor {
	if bx == nil {
		return nil
	}
	c := &compiledBoolExtractor{from: bx.From}
	switch bx.From {
	case "header":
		c.header = strings.ToLower(strings.TrimSpace(bx.Name))
	case "json":
		c.jsonPath = strings.Split(strings.TrimSpace(bx.Path), ".")
	}
	return c
}

func compileExtractSpec(spec *EntityExtractSpec) *compiledExtractSpec {
	if spec == nil {
		return nil
	}
	return &compiledExtractSpec{
		account:       compileEntityExtractor(spec.Account),
		destination:   compileEntityExtractor(spec.Destination),
		credential:    compileEntityExtractor(spec.Credential),
		resource:      compileEntityExtractor(spec.Resource),
		transactionID: compileEntityExtractor(spec.TransactionID),
		slsaVerified:  compileBoolExtractor(spec.SLSAVerified),
		ciTrusted:     compileBoolExtractor(spec.CITrusted),
		needsBody:     spec.NeedsBody(),
	}
}

func mergeExtractSpecs(base, override *EntityExtractSpec) *EntityExtractSpec {
	if base == nil {
		return override
	}
	if override == nil {
		return base
	}
	merged := *base
	if override.Account != nil {
		merged.Account = override.Account
	}
	if override.Destination != nil {
		merged.Destination = override.Destination
	}
	if override.Credential != nil {
		merged.Credential = override.Credential
	}
	if override.Resource != nil {
		merged.Resource = override.Resource
	}
	if override.TransactionID != nil {
		merged.TransactionID = override.TransactionID
	}
	if override.SLSAVerified != nil {
		merged.SLSAVerified = override.SLSAVerified
	}
	if override.CITrusted != nil {
		merged.CITrusted = override.CITrusted
	}
	return &merged
}

type entityRouteConfig struct {
	action        string
	routeTemplate string
	isProtected   bool
	extract       *compiledExtractSpec
}

type entityTemplateRoute struct {
	method        string
	routeTemplate string
	segments      []string // literal segment or "*" when original segment was "{param}"
	cfg           entityRouteConfig
	pwCfg         *protectedWriteConfig
}

func isTemplatePath(p string) bool {
	return strings.ContainsRune(p, '{')
}

func canonicalTemplateKey(method, normPath string) string {
	if !isTemplatePath(normPath) {
		return method + " " + normPath
	}
	segs, err := parseTemplateSegments(normPath)
	if err != nil {
		return method + " " + normPath
	}
	return method + " /" + strings.Join(segs, "/")
}

func splitPathSegments(p string) []string {
	trimmed := strings.TrimPrefix(p, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

func parseTemplateSegments(p string) ([]string, error) {
	segs := splitPathSegments(p)
	out := make([]string, len(segs))
	for i, seg := range segs {
		if strings.ContainsAny(seg, "{}") {
			if len(seg) < 3 || seg[0] != '{' || seg[len(seg)-1] != '}' || strings.ContainsAny(seg[1:len(seg)-1], "{}") {
				return nil, fmt.Errorf("invalid path template segment %q in %q (use full {name} placeholder)", seg, p)
			}
			out[i] = "*"
			continue
		}
		out[i] = seg
	}
	return out, nil
}

func matchTemplateSegments(pattern []string, normPath string) bool {
	trimmed := strings.TrimPrefix(normPath, "/")
	if len(pattern) == 0 {
		return trimmed == ""
	}
	if trimmed == "" {
		return false
	}
	idx := 0
	for i, want := range pattern {
		next := strings.IndexByte(trimmed[idx:], '/')
		var seg string
		if next < 0 {
			if i != len(pattern)-1 {
				return false
			}
			seg = trimmed[idx:]
		} else {
			if i == len(pattern)-1 {
				return false
			}
			seg = trimmed[idx : idx+next]
			idx += next + 1
		}
		if seg == "" {
			return false
		}
		if want != "*" && seg != want {
			return false
		}
	}
	return true
}

func rawPathWithoutQuery(rawPath string) string {
	p, _, _ := strings.Cut(rawPath, "?")
	if p == "" {
		return "/"
	}
	return p
}

// matchTemplatePath matches pattern against normalized rc.Path and, if needed, splits the raw
// escaped path on literal '/' before percent-decoding each segment individually so an encoded `%2F`
// inside a `{param}` (or percent-encoded literal segment) matches consistently with upstream routers
// and returns the exact decoded segments for path_segment extraction.
func matchTemplatePath(pattern []string, normPath, rawPath string) ([]string, bool) {
	if matchTemplateSegments(pattern, normPath) {
		return splitPathSegments(normPath), true
	}
	rawP := rawPathWithoutQuery(rawPath)
	rawSegs := splitPathSegments(rawP)
	if len(rawSegs) != len(pattern) {
		return nil, false
	}
	decoded := make([]string, len(rawSegs))
	for i, rs := range rawSegs {
		if rs == "" {
			return nil, false
		}
		seg, err := url.PathUnescape(rs)
		if err != nil || seg == "" {
			return nil, false
		}
		if pattern[i] != "*" && seg != pattern[i] {
			return nil, false
		}
		decoded[i] = seg
	}
	return decoded, true
}

func extractRawEntity(ex *compiledEntityExtractor, rc *RequestContext) (string, string) {
	if ex == nil || rc == nil {
		return "", ""
	}
	var raw string
	switch ex.from {
	case "header":
		raw = rc.Headers[ex.header]
		if ex.header == "authorization" {
			raw = stripBearerPrefix(raw)
		}
	case "jwt_claim":
		hdrVal := strings.TrimSpace(rc.Headers[ex.header])
		if hdrVal == "" {
			return "", ""
		}
		val, errReason := extractJWTClaim(hdrVal, ex.name)
		if errReason != "" {
			return "", errReason
		}
		raw = val
	case "json":
		if rc.BodyOversized {
			return "", "request body exceeds inspection limit"
		}
		if rc.BodyTooManyKeys {
			return "", "request body exceeds key count limit"
		}
		if rc.BodyDuplicateKey {
			return "", "duplicate JSON key in request body"
		}
		if rc.BodyTooDeep {
			return "", "request body exceeds JSON nesting depth"
		}
		if !rc.BodyParsed {
			if len(rc.RawBody) > 0 {
				return "", "unparseable request body"
			}
			return "", ""
		}
		if rc.BodyMap == nil {
			return "", ""
		}
		val, ok := lookupJSONPath(rc.BodyMap, ex.jsonPath)
		if !ok {
			return "", ""
		}
		switch tv := val.(type) {
		case string:
			raw = tv
		case json.Number:
			raw = tv.String()
		default:
			return "", "ambiguous or non-scalar body field"
		}
	case "path_segment":
		if len(rc.MatchedPathSegments) >= ex.index {
			raw = rc.MatchedPathSegments[ex.index-1]
		} else {
			raw = pathSegmentAt(rc.Path, ex.index)
		}
	case "query":
		val, errReason := queryParamValue(rc.RawPath, ex.name)
		if errReason != "" {
			return "", errReason
		}
		raw = val
	default:
		return "", ""
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ""
	}
	if len(raw) > maxExtractedEntityValueBytes {
		return "", "extracted entity value exceeds maximum length"
	}
	return normalizeEntityValue(raw, ex.normalize), ""
}

func collapseASCIIWhitespace(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inSpace := false
	for i := range len(s) {
		c := s[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			if !inSpace && b.Len() > 0 {
				b.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		inSpace = false
		b.WriteByte(c)
	}
	return strings.TrimSpace(b.String())
}

func stripDefaultURLPort(scheme, host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return ""
	}
	hostname, port, err := net.SplitHostPort(h)
	if err != nil {
		return strings.TrimSuffix(h, ".")
	}
	hostname = strings.TrimSuffix(hostname, ".")
	isDefault := (scheme == "http" && port == "80") || (scheme == "https" && port == "443")
	if isDefault || port == "" {
		if strings.ContainsRune(hostname, ':') {
			return "[" + hostname + "]"
		}
		return hostname
	}
	return net.JoinHostPort(hostname, port)
}

func canonicalizeURLValue(raw string) string {
	base, _, _ := strings.Cut(raw, "#")
	candidate := strings.TrimSpace(base)
	if candidate == "" {
		return collapseASCIIWhitespace(raw)
	}
	parseTarget := candidate
	if !strings.Contains(parseTarget, "://") && !strings.HasPrefix(parseTarget, "/") {
		firstSeg, _, _ := strings.Cut(parseTarget, "/")
		if strings.ContainsRune(firstSeg, '.') && !strings.ContainsAny(firstSeg, " \t@") {
			parseTarget = "https://" + parseTarget
		}
	}
	u, err := url.Parse(parseTarget)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		if fallback := collapseASCIIWhitespace(candidate); fallback != "" {
			return fallback
		}
		return collapseASCIIWhitespace(raw)
	}
	scheme := strings.ToLower(u.Scheme)
	host := stripDefaultURLPort(scheme, u.Host)
	if host == "" {
		return collapseASCIIWhitespace(candidate)
	}
	// Preserve escaped path structure (including non-root trailing slashes, dot segments, and
	// %2F/%3F encodings) and raw query parameter order so origins that distinguish `/report`
	// from `/report/` or ordered query params never collide; only collapse bare origin root `/`.
	escapedPath := u.EscapedPath()
	if escapedPath == "/" {
		escapedPath = ""
	}
	rawQuery := u.RawQuery
	var userInfo string
	if u.User != nil {
		userInfo = u.User.String()
	}
	var out strings.Builder
	out.Grow(len(scheme) + 3 + len(userInfo) + 1 + len(host) + len(escapedPath) + len(rawQuery) + 1)
	out.WriteString(scheme)
	out.WriteString("://")
	if userInfo != "" {
		out.WriteString(userInfo)
		out.WriteByte('@')
	}
	out.WriteString(host)
	out.WriteString(escapedPath)
	if rawQuery != "" || u.ForceQuery {
		out.WriteByte('?')
		out.WriteString(rawQuery)
	}
	return out.String()
}

func hasLeadingURLScheme(s string) bool {
	idx := strings.Index(s, "://")
	if idx <= 0 {
		return false
	}
	for i := range idx {
		c := s[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit && c != '+' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

func isValidDecimalPort(port string) bool {
	if port == "" || len(port) > 5 {
		return false
	}
	for i := range len(port) {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 0 && n <= 65535
}

func extractCanonicalHost(raw string) (host string, extracted bool) {
	candidate := collapseASCIIWhitespace(raw)
	if candidate == "" {
		return "", false
	}
	if hasLeadingURLScheme(candidate) || strings.HasPrefix(candidate, "//") {
		u, err := url.Parse(candidate)
		if err != nil || u.Hostname() == "" {
			return "", false
		}
		if p := u.Port(); p != "" && !isValidDecimalPort(p) {
			return "", false
		}
		return finalizeCanonicalHost(u.Hostname())
	}
	hostPart := candidate
	if idx := strings.IndexAny(hostPart, "/?#"); idx >= 0 {
		hostPart = hostPart[:idx]
	}
	if at := strings.LastIndexByte(hostPart, '@'); at >= 0 && at+1 < len(hostPart) {
		hostPart = hostPart[at+1:]
	}
	if strings.HasPrefix(hostPart, "[") {
		if strings.HasSuffix(hostPart, "]") {
			inner := hostPart[1 : len(hostPart)-1]
			if addr, _, ok := normalizeIPHostWithCompat(inner, false); ok && (addr.Is6() || strings.Contains(inner, ":")) {
				return addr.String(), true
			}
			return "", false
		}
		h, p, err := net.SplitHostPort(hostPart)
		if err != nil || h == "" || !isValidDecimalPort(p) {
			return "", false
		}
		return finalizeCanonicalHost(h)
	}
	if strings.ContainsRune(hostPart, ':') {
		h, p, err := net.SplitHostPort(hostPart)
		if err != nil || h == "" || !isValidDecimalPort(p) {
			return "", false
		}
		hostPart = h
	}
	if strings.ContainsAny(hostPart, "[]") {
		return "", false
	}
	return finalizeCanonicalHost(strings.TrimSpace(hostPart))
}

func finalizeCanonicalHost(rawHost string) (string, bool) {
	dom, _ := normalizeRawHostLabel(rawHost)
	if dom == "" || strings.ContainsAny(dom, " \t\r\n/?#@\\[]") {
		return "", false
	}
	// Collapse non-standard IPv4 encodings and IPv4-mapped IPv6 without rewriting deprecated
	// IPv4-compatible IPv6 literals (so [::2] never merges with 0.0.0.2 in graph fan-in).
	if addr, _, ok := normalizeIPHostWithCompat(dom, false); ok {
		return addr.String(), true
	}
	if strings.ContainsAny(dom, ":%") {
		return "", false
	}
	asciiHost, err := idna.Lookup.ToASCII(dom)
	if err != nil || asciiHost == "" {
		return "", false
	}
	asciiHost = strings.ToLower(strings.TrimSuffix(asciiHost, "."))
	if asciiHost == "" || strings.ContainsAny(asciiHost, " \t\r\n/?#@\\:%[]") {
		return "", false
	}
	return asciiHost, true
}

func canonicalizeDomainValue(raw string) string {
	candidate := collapseASCIIWhitespace(raw)
	if strings.Contains(candidate, "://") {
		if u, err := url.Parse(candidate); err == nil && u.Hostname() != "" {
			if dom := strings.TrimSuffix(strings.ToLower(u.Hostname()), "."); dom != "" {
				return dom
			}
		}
		return strings.ToLower(candidate)
	}
	hostPart := candidate
	if idx := strings.IndexAny(hostPart, "/?#"); idx >= 0 {
		hostPart = hostPart[:idx]
	}
	if at := strings.LastIndexByte(hostPart, '@'); at >= 0 && at+1 < len(hostPart) {
		hostPart = hostPart[at+1:]
	}
	if h, _, err := net.SplitHostPort(hostPart); err == nil && h != "" {
		hostPart = h
	}
	dom := strings.Trim(strings.ToLower(strings.TrimSpace(hostPart)), ".[]")
	if dom == "" {
		return strings.ToLower(candidate)
	}
	return dom
}

// canonicalizeRegistrableDomainValue extracts the Public Suffix List eTLD+1 for validated ASCII
// hostnames (after IDNA ToASCII normalization, so Unicode and Punycode spellings collapse to the
// same entity key and randomized subdomains like a1.attacker.example and a2.attacker.example merge
// while multi-tenant PSL suffixes like github.io remain tenant-isolated). Malformed inputs that do
// not yield a valid host preserve their fallback key instead of passing path text into the PSL.
func canonicalizeRegistrableDomainValue(raw string) string {
	host, ok := extractCanonicalHost(raw)
	if !ok {
		return strings.ToLower(collapseASCIIWhitespace(raw))
	}
	if _, _, isIP := normalizeIPHost(host); isIP {
		return host
	}
	if etld1, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil && etld1 != "" {
		return etld1
	}
	return host
}

// normalizeEntityValue canonicalizes raw (a non-empty trimmed string <=512 bytes) before HMAC
// pseudonymization. It never returns an empty string for a non-empty input, failing open to a
// case-folded representation so malformed inputs cannot silently bypass missing-entity checks.
func normalizeEntityValue(raw string, mode EntityNormalizer) string {
	if raw == "" {
		return ""
	}
	switch mode {
	case "", EntityNormalizeNone:
		return raw
	case EntityNormalizeLowercase:
		if norm := strings.ToLower(collapseASCIIWhitespace(raw)); norm != "" {
			return norm
		}
		return strings.ToLower(raw)
	case EntityNormalizeAlnumUpper:
		var b strings.Builder
		b.Grow(len(raw))
		for _, r := range raw {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				b.WriteRune(unicode.ToUpper(r))
			}
		}
		if b.Len() > 0 {
			return b.String()
		}
		return strings.ToUpper(collapseASCIIWhitespace(raw))
	case EntityNormalizeURL:
		return canonicalizeURLValue(raw)
	case EntityNormalizeDomain:
		return canonicalizeDomainValue(raw)
	case EntityNormalizeRegistrableDomain:
		return canonicalizeRegistrableDomainValue(raw)
	default:
		return raw
	}
}

func extractBoolValue(bx *compiledBoolExtractor, rc *RequestContext) (val bool, present bool, errReason string) {
	if bx == nil || rc == nil {
		return false, false, ""
	}
	switch bx.from {
	case "header":
		v := strings.TrimSpace(rc.Headers[bx.header])
		if v == "" {
			return false, false, ""
		}
		switch {
		case strings.EqualFold(v, "true"), v == "1":
			return true, true, ""
		case strings.EqualFold(v, "false"), v == "0":
			return false, true, ""
		default:
			return false, false, "invalid boolean header value"
		}
	case "json":
		if rc.BodyDuplicateKey {
			return false, false, "duplicate JSON key in request body"
		}
		if rc.BodyTooDeep {
			return false, false, "request body exceeds JSON nesting depth"
		}
		if rc.BodyOversized || rc.BodyTooManyKeys || (!rc.BodyParsed && len(rc.RawBody) > 0) {
			return false, false, "uninspectable request body for boolean provenance"
		}
		if rc.BodyMap == nil {
			return false, false, ""
		}
		raw, ok := lookupJSONPath(rc.BodyMap, bx.jsonPath)
		if !ok {
			return false, false, ""
		}
		b, isBool := raw.(bool)
		if !isBool {
			return false, false, "non-boolean body provenance field"
		}
		return b, true, ""
	default:
		return false, false, ""
	}
}

func stripBearerPrefix(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) >= 7 && strings.EqualFold(trimmed[:7], "bearer ") {
		return strings.TrimSpace(trimmed[7:])
	}
	return trimmed
}

// extractJWTClaim decodes an unverified JWT payload segment to extract a string/number claim for
// pseudonymized entity correlation. Enforcing modes require entity_graph.trusted_ingress: true
// (confirming upstream Envoy jwt_authn validates JWT signatures).
func extractJWTClaim(authHeader, claim string) (string, string) {
	tok := stripBearerPrefix(authHeader)
	if tok == "" || claim == "" {
		return "", ""
	}
	firstDot := strings.IndexByte(tok, '.')
	if firstDot <= 0 {
		return "", "malformed jwt token"
	}
	rest := tok[firstDot+1:]
	secondDot := strings.IndexByte(rest, '.')
	if secondDot <= 0 || secondDot == len(rest)-1 {
		return "", "malformed jwt token"
	}
	// Reject tokens with more than 3 dot-separated JWS segments.
	if strings.IndexByte(rest[secondDot+1:], '.') >= 0 {
		return "", "malformed jwt token"
	}
	payloadB64 := strings.TrimRight(rest[:secondDot], "=")
	if len(payloadB64) == 0 || len(payloadB64) > maxJWTPayloadBytes {
		return "", "malformed jwt payload"
	}
	decoded, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil || len(decoded) > maxJWTPayloadBytes {
		return "", "malformed jwt payload encoding"
	}
	dec := json.NewDecoder(bytes.NewReader(decoded))
	dec.UseNumber()
	var claims map[string]any
	if err := dec.Decode(&claims); err != nil || claims == nil {
		return "", "malformed jwt json claims"
	}
	val, ok := claims[claim]
	if !ok {
		return "", ""
	}
	switch tv := val.(type) {
	case string:
		return tv, ""
	case json.Number:
		return tv.String(), ""
	default:
		return "", "non-scalar jwt claim"
	}
}

func lookupJSONPath(root map[string]any, segments []string) (any, bool) {
	if len(segments) == 0 || root == nil {
		return nil, false
	}
	var cur any = root
	for _, seg := range segments {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		v, exists := m[seg]
		if !exists {
			return nil, false
		}
		cur = v
	}
	return cur, true
}

func pathSegmentAt(normPath string, index int) string {
	if index < 1 {
		return ""
	}
	trimmed := strings.TrimPrefix(normPath, "/")
	if trimmed == "" {
		return ""
	}
	cur := 1
	start := 0
	for i := 0; i <= len(trimmed); i++ {
		if i == len(trimmed) || trimmed[i] == '/' {
			if cur == index {
				return trimmed[start:i]
			}
			cur++
			start = i + 1
		}
	}
	return ""
}

func queryParamValue(rawPath, key string) (string, string) {
	if key == "" {
		return "", ""
	}
	_, q, ok := strings.Cut(rawPath, "?")
	if !ok || q == "" {
		return "", ""
	}
	vals, err := url.ParseQuery(q)
	if err != nil {
		return "", "malformed query string"
	}
	entries := vals[key]
	if len(entries) == 0 {
		return "", ""
	}
	if len(entries) > 1 {
		return "", "duplicate query parameter"
	}
	return entries[0], ""
}

type entityGraphRecord struct {
	tsMs              int64
	action            string
	account           string
	session           string
	isProtected       bool
	credential        string
	attested          bool
	provenanceKnown   bool
	stagedUnconfirmed bool
}

type entityInflightRecord struct {
	id          uint64
	expiresAtMs int64
	localOnly   bool
	resource    string
	rec         entityGraphRecord
}

type entityNodeHistory struct {
	records                []entityGraphRecord
	inflight               []entityInflightRecord
	lastConfirmedByAction  map[string]int64
	earliestUnattByAction  map[string]int64
	releasesByAction       map[string][]releaseObsEntry
	burstResourcesByAction map[string][]credBurstEntry
	// accountsByAction is a bounded per-pod in-memory auxiliary cache preserving earliest confirmed
	// publisher timestamps across >2048-actor res: slice saturation (within window_seconds, active
	// publisher accounts replicate across pods via eg2:res:*; after pod restart or cross-pod eviction,
	// misses fail closed toward holding).
	accountsByAction map[string]map[string]int64
}

type entityGraphShard struct {
	mu    sync.Mutex
	inAdd bool // true only during LRU Add so onEvict distinguishes capacity eviction from TTL Remove
	nodes *simplelru.LRU[string, *entityNodeHistory]
}

func (sh *entityGraphShard) addNodeLocked(key string, h *entityNodeHistory) {
	sh.inAdd = true
	sh.nodes.Add(key, h)
	sh.inAdd = false
}

// entityGraphStore is a 64-shard lock-striped, bounded rolling business-action entity graph
// storing only HMAC-pseudonymized identifiers. Concurrent bursts on a replica are serialized
// via short-lived atomic in-flight reservations rolled back on non-2xx. When a Redis/Valkey
// mirror is enabled, confirmed 2xx mutations replicate asynchronously via pipelined ZSET writes
// and protected writes query cross-replica state in a single 5ms fail-open pipeline RTT.
type entityGraphStore struct {
	windowMs            int64
	ttl                 time.Duration
	shards              [numEntityGraphShards]entityGraphShard
	cedarSets           []*cedarPolicySet
	holdAction          EntityHoldAction
	declaredHeaderHold  bool
	hasHeaderRuleAction bool
	holdStatus          int
	headerPrefix        string
	emitAuditLogs       bool
	publicAccountless   bool
	failOpenOnError     bool
	mirror              entityGraphMirror
	now                 func() time.Time
	instanceID          string
	txSeq               atomic.Uint64
	inflightSeq         atomic.Uint64
	totalRecords        atomic.Int64
	evictions           atomic.Int64
}

func newEntityGraphStore(cfg EntityGraphConfig, rm *RedisMirror, redisPrefix, policyName string) *entityGraphStore {
	winSec := cmp.Or(cfg.WindowSeconds, defaultEntityGraphWindowSeconds)
	maxEnt := cmp.Or(cfg.MaxEntities, defaultEntityGraphMaxEntities)
	basePerShard := maxEnt / numEntityGraphShards
	remPerShard := maxEnt % numEntityGraphShards
	holdAction := cmp.Or(cfg.HoldAction, EntityHoldObserve)
	holdStatus := cmp.Or(cfg.HoldStatus, http.StatusForbidden)
	prefix := cmp.Or(strings.TrimSpace(cfg.HeaderPrefix), defaultEntityHeaderPrefix)
	emitAudit := true
	if cfg.EmitAuditLogs != nil {
		emitAudit = *cfg.EmitAuditLogs
	}
	hasHeaderRule := false
	for _, cs := range cfg.compiledCedar {
		if cs != nil && cs.hasHeaderAction {
			hasHeaderRule = true
			break
		}
	}
	g := &entityGraphStore{
		windowMs:            int64(winSec) * 1000,
		ttl:                 time.Duration(winSec+60) * time.Second,
		cedarSets:           slices.Clone(cfg.compiledCedar),
		holdAction:          holdAction,
		declaredHeaderHold:  cfg.declaredHeaderHold || cfg.HoldAction == EntityHoldHeader,
		hasHeaderRuleAction: hasHeaderRule,
		holdStatus:          holdStatus,
		headerPrefix:        prefix,
		emitAuditLogs:       emitAudit,
		publicAccountless:   cfg.PublicAccountless,
		failOpenOnError:     cfg.FailOpenOnError,
		now:                 time.Now,
		instanceID:          strings.ToLower(rand.Text()[:12]),
	}
	for i := range g.shards {
		capForShard := basePerShard
		if i < remPerShard {
			capForShard++
		}
		capForShard = max(capForShard, 1)
		sh := &g.shards[i]
		onEvict := func(_ string, h *entityNodeHistory) {
			if h == nil {
				return
			}
			if len(h.records) > 0 {
				g.totalRecords.Add(-int64(len(h.records)))
			}
			if sh.inAdd && (len(h.records) > 0 || len(h.inflight) > 0) {
				g.evictions.Add(1)
			}
		}
		lru, err := simplelru.NewLRU[string, *entityNodeHistory](capForShard, onEvict)
		if err != nil {
			panic(fmt.Sprintf("newEntityGraphStore: init shard %d LRU: %v", i, err))
		}
		sh.nodes = lru
	}
	if rm != nil && rm.Enabled() {
		g.mirror = newValkeyEntityGraphMirror(rm, redisPrefix, policyName)
	}
	return g
}

func (g *entityGraphStore) shouldStripHoldHeaders() bool {
	if g == nil {
		return false
	}
	return g.holdAction == EntityHoldHeader || g.declaredHeaderHold || g.hasHeaderRuleAction
}

func (g *entityGraphStore) effectiveActionCeiling(ev *EntityEvent) EntityHoldAction {
	if g == nil {
		return EntityHoldObserve
	}
	if g.publicAccountless && (ev == nil || !ev.ReconTainted) {
		return capHoldAction(g.holdAction, EntityHoldObserve)
	}
	return g.holdAction
}

func (g *entityGraphStore) recordCount() int64 {
	if g == nil {
		return 0
	}
	return max(g.totalRecords.Load(), 0)
}

func (g *entityGraphStore) evictionCount() int64 {
	if g == nil {
		return 0
	}
	return g.evictions.Load()
}

func (g *entityGraphStore) Close() {
	if g == nil || g.mirror == nil {
		return
	}
	g.mirror.Close()
}

func (g *entityGraphStore) DroppedMirrorWrites() int64 {
	if g == nil || g.mirror == nil {
		return 0
	}
	return g.mirror.DroppedWrites()
}

func entityShardIdx(key string) int {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	var h uint64 = offset64
	for i := range len(key) {
		h ^= uint64(key[i])
		h *= prime64
	}
	return int(h & (numEntityGraphShards - 1))
}

func (g *entityGraphStore) nowMs() int64 {
	return g.now().UnixMilli()
}

func (g *entityGraphStore) nextTxID() string {
	return fmt.Sprintf("req-%s-%d", g.instanceID, g.txSeq.Add(1))
}

func (g *entityGraphStore) nodeCount() int {
	total := 0
	for i := range g.shards {
		sh := &g.shards[i]
		sh.mu.Lock()
		total += sh.nodes.Len()
		sh.mu.Unlock()
	}
	return total
}

func pruneCredentialBurstEntries(cur []credBurstEntry, retentionCutoff int64) []credBurstEntry {
	drop := 0
	for drop < len(cur) && cur[drop].latestTSMs < retentionCutoff {
		drop++
	}
	if drop > 0 {
		rem := len(cur) - drop
		copy(cur, cur[drop:])
		clear(cur[rem:])
		cur = cur[:rem]
	}
	for i := range cur {
		if cur[i].earliestTSMs < retentionCutoff {
			cur[i].earliestTSMs = cur[i].latestTSMs
		}
	}
	return cur
}

func (g *entityGraphStore) prunedNodeInShardLocked(sh *entityGraphShard, key string, cutoffMs, nowMs int64) ([]entityGraphRecord, []entityInflightRecord) {
	if key == "" {
		return nil, nil
	}
	h, ok := sh.nodes.Get(key)
	if !ok {
		return nil, nil
	}
	if len(h.records) > 0 && h.records[0].tsMs < cutoffMs {
		drop := 0
		for drop < len(h.records) && h.records[drop].tsMs < cutoffMs {
			drop++
		}
		if drop > 0 {
			remaining := len(h.records) - drop
			copy(h.records, h.records[drop:])
			clear(h.records[remaining:])
			h.records = h.records[:remaining]
			g.totalRecords.Add(-int64(drop))
		}
	}
	if len(h.inflight) > 0 {
		keep := 0
		for i := range h.inflight {
			if h.inflight[i].expiresAtMs > nowMs {
				h.inflight[keep] = h.inflight[i]
				keep++
			}
		}
		if keep < len(h.inflight) {
			clear(h.inflight[keep:])
			h.inflight = h.inflight[:keep]
		}
	}
	if len(h.burstResourcesByAction) > 0 {
		retentionCutoff := nowMs - credentialBurstRetentionMs
		for act, cur := range h.burstResourcesByAction {
			cur = pruneCredentialBurstEntries(cur, retentionCutoff)
			if len(cur) == 0 {
				delete(h.burstResourcesByAction, act)
			} else {
				h.burstResourcesByAction[act] = cur
			}
		}
	}
	if len(h.records) == 0 && len(h.inflight) == 0 && len(h.lastConfirmedByAction) == 0 && len(h.burstResourcesByAction) == 0 {
		sh.nodes.Remove(key)
		return nil, nil
	}
	return h.records, h.inflight
}

func credentialBurstMetaInShardLocked(sh *entityGraphShard, key, action string, nowMs int64, cloneBurst bool) resourceBaselineMeta {
	if key == "" || action == "" {
		return resourceBaselineMeta{}
	}
	h, ok := sh.nodes.Get(key)
	if !ok || len(h.burstResourcesByAction) == 0 {
		return resourceBaselineMeta{}
	}
	cur := h.burstResourcesByAction[action]
	if len(cur) == 0 {
		return resourceBaselineMeta{}
	}
	cur = pruneCredentialBurstEntries(cur, nowMs-credentialBurstRetentionMs)
	if len(cur) == 0 {
		delete(h.burstResourcesByAction, action)
		return resourceBaselineMeta{}
	}
	h.burstResourcesByAction[action] = cur
	if cloneBurst {
		return resourceBaselineMeta{burst: slices.Clone(cur)}
	}
	return resourceBaselineMeta{burst: cur}
}

func resourceBaselineMetaInShardLocked(sh *entityGraphShard, key, action, account string, cutoffMs, beforeMs int64, cloneReleases bool) resourceBaselineMeta {
	if key == "" || action == "" {
		return resourceBaselineMeta{}
	}
	h, ok := sh.nodes.Get(key)
	if !ok {
		return resourceBaselineMeta{}
	}
	var rels []releaseObsEntry
	if cur := h.releasesByAction[action]; len(cur) > 0 {
		drop := 0
		for drop < len(cur) && cur[drop].tsMs < cutoffMs {
			drop++
		}
		if drop > 0 {
			remaining := len(cur) - drop
			copy(cur, cur[drop:])
			clear(cur[remaining:])
			cur = cur[:remaining]
			h.releasesByAction[action] = cur
		}
		if cloneReleases {
			rels = slices.Clone(cur)
		} else {
			rels = cur
		}
	}
	var acctPrior bool
	if account != "" && h.accountsByAction != nil {
		if m := h.accountsByAction[action]; m != nil {
			if firstMs, exists := m[account]; exists && firstMs < beforeMs {
				acctPrior = true
			}
		}
	}
	return resourceBaselineMeta{
		lastTSMs:        h.lastConfirmedByAction[action],
		earliestUnattMs: h.earliestUnattByAction[action],
		releases:        rels,
		accountPrior:    acctPrior,
	}
}

func removeInflightInShardLocked(sh *entityGraphShard, key string, inflightID uint64) {
	if key == "" || inflightID == 0 {
		return
	}
	h, ok := sh.nodes.Get(key)
	if !ok || len(h.inflight) == 0 {
		return
	}
	keep := 0
	for i := range h.inflight {
		if h.inflight[i].id != inflightID {
			h.inflight[keep] = h.inflight[i]
			keep++
		}
	}
	if keep < len(h.inflight) {
		clear(h.inflight[keep:])
		h.inflight = h.inflight[:keep]
	}
	if len(h.records) == 0 && len(h.inflight) == 0 && len(h.lastConfirmedByAction) == 0 && len(h.burstResourcesByAction) == 0 {
		sh.nodes.Remove(key)
	}
}

func addInflightInShardLocked(sh *entityGraphShard, key string, entry entityInflightRecord) {
	if key == "" || entry.id == 0 {
		return
	}
	h, ok := sh.nodes.Get(key)
	if !ok {
		h = &entityNodeHistory{inflight: make([]entityInflightRecord, 0, 4)}
		sh.addNodeLocked(key, h)
	}
	if len(h.inflight) >= maxEventsPerEntityNode {
		copy(h.inflight, h.inflight[1:])
		h.inflight[len(h.inflight)-1] = entry
		return
	}
	h.inflight = append(h.inflight, entry)
}

func (g *entityGraphStore) appendRecordInShardLocked(sh *entityGraphShard, key string, rec entityGraphRecord, resObsID, resourceID string, cutoffMs int64, inflightID uint64) bool {
	if key == "" {
		return false
	}
	if inflightID != 0 {
		removeInflightInShardLocked(sh, key, inflightID)
	}
	if rec.tsMs < cutoffMs {
		return false
	}
	h, ok := sh.nodes.Get(key)
	if !ok {
		h = &entityNodeHistory{records: make([]entityGraphRecord, 0, 8)}
		sh.addNodeLocked(key, h)
	} else if len(h.records) > 0 && h.records[0].tsMs < cutoffMs {
		drop := 0
		for drop < len(h.records) && h.records[drop].tsMs < cutoffMs {
			drop++
		}
		if drop > 0 {
			remaining := len(h.records) - drop
			copy(h.records, h.records[drop:])
			clear(h.records[remaining:])
			h.records = h.records[:remaining]
			g.totalRecords.Add(-int64(drop))
		}
	}
	baselineUpdated := false
	if strings.HasPrefix(key, "res:") && rec.isProtected && !rec.stagedUnconfirmed && rec.action != "" {
		if h.lastConfirmedByAction == nil {
			h.lastConfirmedByAction = make(map[string]int64, 1)
		}
		if rec.tsMs > h.lastConfirmedByAction[rec.action] {
			h.lastConfirmedByAction[rec.action] = rec.tsMs
			baselineUpdated = true
		}
		if rec.provenanceKnown && !rec.attested {
			if h.earliestUnattByAction == nil {
				h.earliestUnattByAction = make(map[string]int64, 1)
			}
			if prev, exists := h.earliestUnattByAction[rec.action]; !exists || rec.tsMs < prev {
				h.earliestUnattByAction[rec.action] = rec.tsMs
				baselineUpdated = true
			}
		}
		if rec.account != "" {
			if h.accountsByAction == nil {
				h.accountsByAction = make(map[string]map[string]int64, 1)
			}
			accts := h.accountsByAction[rec.action]
			if accts == nil {
				accts = make(map[string]int64, 4)
				h.accountsByAction[rec.action] = accts
			}
			if prev, exists := accts[rec.account]; exists {
				if rec.tsMs < prev {
					accts[rec.account] = rec.tsMs
					baselineUpdated = true
				}
			} else if len(accts) < maxResourceBaselineAccts {
				accts[rec.account] = rec.tsMs
				baselineUpdated = true
			}
		}
		if resObsID != "" {
			if h.releasesByAction == nil {
				h.releasesByAction = make(map[string][]releaseObsEntry, 1)
			}
			rels := h.releasesByAction[rec.action]
			drop := 0
			for drop < len(rels) && rels[drop].tsMs < cutoffMs {
				drop++
			}
			if drop > 0 {
				rem := len(rels) - drop
				copy(rels, rels[drop:])
				clear(rels[rem:])
				rels = rels[:rem]
			}
			dupRel := -1
			for i := range rels {
				if rels[i].obsID == resObsID {
					dupRel = i
					break
				}
			}
			if dupRel < 0 {
				insAt, _ := slices.BinarySearchFunc(rels, rec.tsMs, func(item releaseObsEntry, target int64) int {
					return cmp.Compare(item.tsMs, target)
				})
				entry := releaseObsEntry{tsMs: rec.tsMs, obsID: resObsID}
				if len(rels) >= maxResourceReleaseObs {
					if insAt > 0 {
						copy(rels[:insAt-1], rels[1:insAt])
						rels[insAt-1] = entry
						baselineUpdated = true
					}
				} else {
					rels = slices.Insert(rels, insAt, entry)
					baselineUpdated = true
				}
			}
			h.releasesByAction[rec.action] = rels
		}
	}
	if strings.HasPrefix(key, "crd:") && rec.isProtected && !rec.stagedUnconfirmed && rec.action != "" && resourceID != "" {
		nowMs := max(g.now().UnixMilli(), rec.tsMs)
		retentionCutoff := nowMs - credentialBurstRetentionMs
		if rec.tsMs >= retentionCutoff {
			if h.burstResourcesByAction == nil {
				h.burstResourcesByAction = make(map[string][]credBurstEntry, 1)
			}
			burst := pruneCredentialBurstEntries(h.burstResourcesByAction[rec.action], retentionCutoff)
			bucket := rec.tsMs / credentialBurstBucketMs
			dupIdx := -1
			for i := range burst {
				if burst[i].resource == resourceID && burst[i].bucket == bucket {
					dupIdx = i
					break
				}
			}
			entry := credBurstEntry{
				bucket:       bucket,
				earliestTSMs: rec.tsMs,
				latestTSMs:   rec.tsMs,
				resource:     resourceID,
			}
			shouldInsert := true
			if dupIdx >= 0 {
				cur := burst[dupIdx]
				newEarliest := min(cur.earliestTSMs, rec.tsMs)
				newLatest := max(cur.latestTSMs, rec.tsMs)
				if newEarliest == cur.earliestTSMs && newLatest == cur.latestTSMs {
					shouldInsert = false
				} else {
					entry.earliestTSMs = newEarliest
					entry.latestTSMs = newLatest
					copy(burst[dupIdx:], burst[dupIdx+1:])
					burst = burst[:len(burst)-1]
				}
			}
			if shouldInsert {
				insAt, _ := slices.BinarySearchFunc(burst, entry.latestTSMs, func(item credBurstEntry, target int64) int {
					return cmp.Compare(item.latestTSMs, target)
				})
				if len(burst) >= maxCredentialBurstEntries {
					if insAt > 0 {
						copy(burst[:insAt-1], burst[1:insAt])
						burst[insAt-1] = entry
						baselineUpdated = true
					}
				} else {
					burst = slices.Insert(burst, insAt, entry)
					baselineUpdated = true
				}
			}
			h.burstResourcesByAction[rec.action] = burst
		}
	}
	dupIdx := -1
	for i := range h.records {
		cur := &h.records[i]
		if cur.isProtected == rec.isProtected &&
			cur.action == rec.action &&
			cur.account == rec.account &&
			cur.session == rec.session &&
			cur.credential == rec.credential &&
			cur.attested == rec.attested &&
			cur.provenanceKnown == rec.provenanceKnown &&
			cur.stagedUnconfirmed == rec.stagedUnconfirmed {
			dupIdx = i
			break
		}
	}
	replaced := false
	if dupIdx >= 0 {
		if rec.tsMs <= h.records[dupIdx].tsMs {
			return baselineUpdated
		}
		copy(h.records[dupIdx:], h.records[dupIdx+1:])
		h.records = h.records[:len(h.records)-1]
		replaced = true
	}
	insertAt, _ := slices.BinarySearchFunc(h.records, rec.tsMs, func(item entityGraphRecord, target int64) int {
		return cmp.Compare(item.tsMs, target)
	})
	if len(h.records) >= maxEventsPerEntityNode {
		if insertAt == 0 {
			if replaced {
				g.totalRecords.Add(-1)
			}
			return baselineUpdated
		}
		copy(h.records[:insertAt-1], h.records[1:insertAt])
		h.records[insertAt-1] = rec
		if replaced {
			g.totalRecords.Add(-1)
		}
		return true
	}
	h.records = slices.Insert(h.records, insertAt, rec)
	if !replaced {
		g.totalRecords.Add(1)
	}
	return true
}

func sortedUniqueShardIndices(keys []string) []int {
	var buf [4]int
	n := 0
	for _, k := range keys {
		idx := entityShardIdx(k)
		dup := false
		for j := range n {
			if buf[j] == idx {
				dup = true
				break
			}
		}
		if !dup {
			buf[n] = idx
			n++
		}
	}
	out := buf[:n]
	slices.Sort(out)
	return out
}

func collectEventKeys(ev *EntityEvent) []string {
	keys := make([]string, 0, 4)
	if ev.Account != "" {
		keys = append(keys, "acc:"+ev.Account)
	}
	if ev.Destination != "" {
		keys = append(keys, "dst:"+ev.Destination)
	}
	if ev.Credential != "" {
		keys = append(keys, "crd:"+ev.Credential)
	}
	if ev.Resource != "" {
		keys = append(keys, "res:"+ev.Resource)
	}
	return keys
}

func inflightMirrorReserveKeys(ev *EntityEvent, hasCedar bool) ([]string, string) {
	if ev == nil {
		return nil, ""
	}
	if ev.Account != "" {
		return collectEventKeys(ev), ev.Credential
	}
	if hasCedar && ev.IsProtected && !ev.AccountConfigured && ev.Resource != "" && !ev.ResourceExclusive {
		return []string{"res:" + ev.Resource}, ""
	}
	return nil, ""
}

// ReleaseInflight rolls back a short-lived in-flight reservation when a protected write is
// blocked locally, rejected by upstream (non-2xx / 202), or aborted before upstream responds.
func (g *entityGraphStore) ReleaseInflight(ev *EntityEvent) {
	if g == nil || ev == nil || ev.InflightID == 0 {
		return
	}
	id := ev.InflightID
	mirrorKeys := ev.InflightMirrorKeys
	member := ev.InflightMember
	ev.InflightID = 0
	ev.InflightMirrorKeys = nil
	ev.InflightMember = ""

	keys := collectEventKeys(ev)
	if len(keys) > 0 {
		shardIdxs := sortedUniqueShardIndices(keys)
		for _, idx := range shardIdxs {
			g.shards[idx].mu.Lock()
		}
		for _, k := range keys {
			removeInflightInShardLocked(&g.shards[entityShardIdx(k)], k, id)
		}
		for _, idx := range slices.Backward(shardIdxs) {
			g.shards[idx].mu.Unlock()
		}
	}
	if g.mirror != nil && len(mirrorKeys) > 0 && member != "" {
		g.mirror.ReleaseInflight(mirrorKeys, member, ev.Action, ev.Resource)
	}
}

// RecordConfirmed commits a 2xx-completed (non-202) mutation to local L1 shards (atomically
// replacing any in-flight reservation for ev) and asynchronously mirrors it to Valkey/Redis.
// Account-bearing events always persist and mirror (preserving precursors during rolling Cedar
// activation). Accountless protected writes on public routes that omit an account extractor
// index ONLY non-exclusive shared resource keys (`!ev.ResourceExclusive`) when Cedar rules are
// attached, so cross-replica session fan-in (`context.resource.sessions`) works without PII.
func (g *entityGraphStore) RecordConfirmed(ev *EntityEvent) {
	if g == nil || ev == nil || ev.Action == "" {
		g.ReleaseInflight(ev)
		return
	}
	var persistKeys []string
	var dropInflightKeys []string
	recCred := ev.Credential
	if ev.Account != "" {
		persistKeys = collectEventKeys(ev)
	} else if len(g.cedarSets) > 0 && ev.IsProtected && !ev.AccountConfigured && ev.Resource != "" && !ev.ResourceExclusive {
		// Accountless public-form protected writes index ONLY the non-exclusive shared resource
		// key and omit credential so unused credential values cannot occupy separate dedup slots.
		recCred = ""
		persistKeys = []string{"res:" + ev.Resource}
		if ev.Destination != "" {
			dropInflightKeys = append(dropInflightKeys, "dst:"+ev.Destination)
		}
		if ev.Credential != "" {
			dropInflightKeys = append(dropInflightKeys, "crd:"+ev.Credential)
		}
	}
	if len(persistKeys) == 0 {
		g.ReleaseInflight(ev)
		return
	}
	tsMs := ev.TimestampMs
	nowMs := g.nowMs()
	if tsMs <= 0 {
		tsMs = nowMs
	}
	cutoffMs := max(nowMs, tsMs) - g.windowMs
	attested := ev.IsProtected && ev.ProvenanceTrusted && ev.SLSAVerified && ev.CITrusted
	baseRec := entityGraphRecord{
		tsMs:              tsMs,
		action:            ev.Action,
		account:           ev.Account,
		session:           ev.Session,
		isProtected:       ev.IsProtected,
		credential:        recCred,
		attested:          attested,
		provenanceKnown:   true,
		stagedUnconfirmed: ev.StagedUnconfirmed,
	}
	resObsID := ""
	if ev.IsProtected && !ev.StagedUnconfirmed && ev.Resource != "" {
		// Always mint a server-generated observation ID so a client or CI job reusing a constant
		// Idempotency-Key across distinct confirmed writes cannot collapse release-ring counts.
		resObsID = g.nextTxID()
	}
	inflightID := ev.InflightID
	mirrorReleaseKeys := ev.InflightMirrorKeys
	inflightMember := ev.InflightMember
	ev.InflightID = 0
	ev.InflightMirrorKeys = nil
	ev.InflightMember = ""
	// Lock all reservation and persistence shards together so replacing the inflight entry
	// on res: and clearing any non-resource inflight entries happens atomically.
	lockKeys := persistKeys
	if len(dropInflightKeys) > 0 {
		lockKeys = make([]string, 0, len(persistKeys)+len(dropInflightKeys))
		lockKeys = append(lockKeys, persistKeys...)
		lockKeys = append(lockKeys, dropInflightKeys...)
	}
	shardIdxs := sortedUniqueShardIndices(lockKeys)
	for _, idx := range shardIdxs {
		g.shards[idx].mu.Lock()
	}
	if inflightID != 0 {
		for _, k := range dropInflightKeys {
			removeInflightInShardLocked(&g.shards[entityShardIdx(k)], k, inflightID)
		}
	}
	var mirrorKeys []string
	indexed := false
	for _, k := range persistKeys {
		obs := ""
		if resObsID != "" && strings.HasPrefix(k, "res:") {
			obs = resObsID
		}
		crdRes := ""
		if ev.IsProtected && ev.Resource != "" && strings.HasPrefix(k, "crd:") {
			crdRes = ev.Resource
		}
		if g.appendRecordInShardLocked(&g.shards[entityShardIdx(k)], k, baseRec, obs, crdRes, cutoffMs, inflightID) {
			indexed = true
			mirrorKeys = append(mirrorKeys, k)
		}
	}
	for _, idx := range slices.Backward(shardIdxs) {
		g.shards[idx].mu.Unlock()
	}
	ev.GraphIndexed = indexed

	if g.mirror != nil {
		if indexed {
			g.mirror.EnqueueWrite(mirrorKeys, baseRec, resObsID, ev.Resource, cutoffMs, g.ttl, mirrorReleaseKeys, inflightMember)
		} else if len(mirrorReleaseKeys) > 0 && inflightMember != "" {
			g.mirror.ReleaseInflight(mirrorReleaseKeys, inflightMember, ev.Action, ev.Resource)
		}
	}
}

type entityTupleKey struct {
	isProtected       bool
	action            string
	account           string
	session           string
	credential        string
	attested          bool
	provenanceKnown   bool
	stagedUnconfirmed bool
}

func mergeEntityRecords(localRecs, remoteRecs []entityGraphRecord) []entityGraphRecord {
	if len(remoteRecs) == 0 {
		return localRecs
	}
	if len(localRecs) == 0 {
		return remoteRecs
	}
	byTuple := make(map[entityTupleKey]entityGraphRecord, len(localRecs)+len(remoteRecs))
	insert := func(r entityGraphRecord) {
		k := entityTupleKey{
			isProtected:       r.isProtected,
			action:            r.action,
			account:           r.account,
			session:           r.session,
			credential:        r.credential,
			attested:          r.attested,
			provenanceKnown:   r.provenanceKnown,
			stagedUnconfirmed: r.stagedUnconfirmed,
		}
		if prev, exists := byTuple[k]; !exists || r.tsMs > prev.tsMs {
			byTuple[k] = r
		}
	}
	for _, r := range localRecs {
		insert(r)
	}
	for _, r := range remoteRecs {
		insert(r)
	}
	merged := make([]entityGraphRecord, 0, len(byTuple))
	for _, r := range byTuple {
		merged = append(merged, r)
	}
	return merged
}

func latestActions(recs []entityGraphRecord, atMs int64) map[string]int64 {
	if len(recs) == 0 {
		return nil
	}
	latest := make(map[string]int64, min(len(recs), 8))
	for i := range recs {
		r := &recs[i]
		if !r.stagedUnconfirmed && r.tsMs < atMs {
			if prev, exists := latest[r.action]; !exists || r.tsMs > prev {
				latest[r.action] = r.tsMs
			}
		}
	}
	return latest
}

func priorRecordMap(latest map[string]int64) cedar.RecordMap {
	if len(latest) == 0 {
		return cedar.RecordMap{}
	}
	rm := make(cedar.RecordMap, len(latest))
	for action, ts := range latest {
		rm[cedar.String(action)] = cedar.Long(ts)
	}
	return rm
}

func (g *entityGraphStore) markInflightLocalOnly(keys []string, inflightID uint64) {
	if len(keys) == 0 || inflightID == 0 {
		return
	}
	shardIdxs := sortedUniqueShardIndices(keys)
	for _, idx := range shardIdxs {
		g.shards[idx].mu.Lock()
	}
	for _, k := range keys {
		sh := &g.shards[entityShardIdx(k)]
		if h, ok := sh.nodes.Get(k); ok {
			for i := range h.inflight {
				if h.inflight[i].id == inflightID {
					h.inflight[i].localOnly = true
				}
			}
		}
	}
	for _, idx := range slices.Backward(shardIdxs) {
		g.shards[idx].mu.Unlock()
	}
}

func inflightFromRemote(
	localInf []entityInflightRecord,
	remoteInf []remoteInflightEntry,
	selfInstance string,
	selfInflightID uint64,
	expiresAtMs int64,
) []entityInflightRecord {
	var localFallback []entityInflightRecord
	for _, item := range localInf {
		if item.localOnly && item.id != selfInflightID {
			localFallback = append(localFallback, item)
		}
	}
	if len(remoteInf) == 0 && len(localFallback) == 0 {
		return nil
	}
	out := make([]entityInflightRecord, 0, len(remoteInf)+len(localFallback))
	var seenSelfIDs map[uint64]struct{}
	for _, entry := range remoteInf {
		if entry.originInstance == selfInstance {
			if entry.inflightID == selfInflightID {
				continue
			}
			if len(localFallback) > 0 {
				if seenSelfIDs == nil {
					seenSelfIDs = make(map[uint64]struct{}, len(remoteInf))
				}
				seenSelfIDs[entry.inflightID] = struct{}{}
			}
		}
		out = append(out, entityInflightRecord{
			id:          entry.inflightID,
			expiresAtMs: expiresAtMs,
			resource:    entry.resource,
			rec:         entry.rec,
		})
	}
	for _, item := range localFallback {
		if _, dup := seenSelfIDs[item.id]; !dup {
			out = append(out, item)
		}
	}
	return out
}

func addResourceBaselineFields(rm cedar.RecordMap, recs []entityGraphRecord, ev *EntityEvent, entityPresent bool, meta resourceBaselineMeta) {
	if !entityPresent {
		rm["priorCount"] = cedar.Long(0)
		rm["priorAllAttested"] = cedar.Boolean(false)
		rm["accountPriorOnResource"] = cedar.Boolean(false)
		return
	}
	var recProtectedPriorCount int64
	var recAttestedPriorCount int64
	allAttested := true
	accountPrior := meta.accountPrior
	var maxPriorTSMs int64
	for i := range recs {
		r := &recs[i]
		if !r.isProtected || r.stagedUnconfirmed || r.action != ev.Action || r.tsMs >= ev.TimestampMs {
			continue
		}
		if r.provenanceKnown {
			recProtectedPriorCount++
			if r.attested {
				recAttestedPriorCount++
			} else {
				allAttested = false
			}
		}
		if r.tsMs > maxPriorTSMs {
			maxPriorTSMs = r.tsMs
		}
		if ev.Account != "" && r.account == ev.Account {
			accountPrior = true
		}
	}
	var relPriorCount int64
	for i := range meta.releases {
		rel := &meta.releases[i]
		if rel.tsMs < ev.TimestampMs {
			relPriorCount++
			if rel.tsMs > maxPriorTSMs {
				maxPriorTSMs = rel.tsMs
			}
		}
	}
	priorCount := max(recProtectedPriorCount, relPriorCount)
	if meta.earliestUnattMs > 0 && meta.earliestUnattMs < ev.TimestampMs {
		allAttested = false
	}
	if meta.lastTSMs > maxPriorTSMs && meta.lastTSMs < ev.TimestampMs {
		maxPriorTSMs = meta.lastTSMs
	}
	hasProvenanceEvidence := recAttestedPriorCount > 0 || relPriorCount > 0
	rm["priorCount"] = cedar.Long(priorCount)
	rm["priorAllAttested"] = cedar.Boolean(priorCount > 0 && hasProvenanceEvidence && allAttested)
	rm["accountPriorOnResource"] = cedar.Boolean(accountPrior)
	if maxPriorTSMs > 0 {
		rm["lastMutationAgeMs"] = cedar.Long(ev.TimestampMs - maxPriorTSMs)
	}
}

func addCredentialBurstFields(rm cedar.RecordMap, burst []credBurstEntry, inflight []entityInflightRecord, ev *EntityEvent, entityPresent bool) {
	if !entityPresent || ev == nil {
		rm["burstResources"] = cedar.Long(0)
		return
	}
	burstCutoff := ev.TimestampMs - credentialBurstWindowMs
	seen := make(map[string]struct{}, len(burst)+len(inflight)+1)
	if ev.IsProtected && ev.Resource != "" {
		seen[ev.Resource] = struct{}{}
	}
	for i := range burst {
		b := &burst[i]
		if b.resource == "" {
			continue
		}
		if (b.earliestTSMs >= burstCutoff && b.earliestTSMs <= ev.TimestampMs) ||
			(b.latestTSMs >= burstCutoff && b.latestTSMs <= ev.TimestampMs) {
			seen[b.resource] = struct{}{}
		}
	}
	for i := range inflight {
		inf := &inflight[i]
		if inf.expiresAtMs > ev.TimestampMs && inf.rec.isProtected && inf.rec.action == ev.Action && inf.resource != "" {
			seen[inf.resource] = struct{}{}
		}
	}
	rm["burstResources"] = cedar.Long(int64(len(seen)))
}

func buildEntityContext(
	recs []entityGraphRecord,
	inflight []entityInflightRecord,
	ev *EntityEvent,
	entityPresent bool,
	exclusive bool,
	includeCredAccounts bool,
	includeCredBurst bool,
	includeResourceBaseline bool,
	resMeta resourceBaselineMeta,
) cedar.Record {
	if !entityPresent {
		rm := cedar.RecordMap{
			"accounts":    cedar.Long(0),
			"sessions":    cedar.Long(0),
			"allAccounts": cedar.Long(0),
			"allSessions": cedar.Long(0),
			"prior":       cedar.NewRecord(cedar.RecordMap{}),
			"exclusive":   cedar.Boolean(false),
		}
		if includeCredAccounts {
			rm["credentialAccounts"] = cedar.Long(0)
		}
		if includeCredBurst {
			addCredentialBurstFields(rm, nil, nil, ev, false)
		}
		if includeResourceBaseline {
			addResourceBaselineFields(rm, nil, ev, false, resourceBaselineMeta{})
		}
		return cedar.NewRecord(rm)
	}
	if len(recs) == 0 && len(inflight) == 0 {
		accCount := int64(0)
		if ev.Account != "" {
			accCount = 1
		}
		sessCount := int64(0)
		if ev.Session != "" {
			sessCount = 1
		}
		rm := cedar.RecordMap{
			"accounts":    cedar.Long(accCount),
			"sessions":    cedar.Long(sessCount),
			"allAccounts": cedar.Long(accCount),
			"allSessions": cedar.Long(sessCount),
			"prior":       cedar.NewRecord(cedar.RecordMap{}),
			"exclusive":   cedar.Boolean(exclusive),
		}
		if includeCredAccounts {
			credCount := int64(0)
			if ev.Account != "" && ev.Credential != "" {
				credCount = 1
			}
			rm["credentialAccounts"] = cedar.Long(credCount)
		}
		if includeCredBurst {
			addCredentialBurstFields(rm, resMeta.burst, nil, ev, true)
		}
		if includeResourceBaseline {
			addResourceBaselineFields(rm, nil, ev, true, resMeta)
		}
		return cedar.NewRecord(rm)
	}

	capHint := min(len(recs)+len(inflight)+1, 16)
	accounts := make(map[string]struct{}, capHint)
	sessions := make(map[string]struct{}, capHint)
	allAccounts := make(map[string]struct{}, capHint)
	allSessions := make(map[string]struct{}, capHint)
	var credAccounts map[string]struct{}

	if ev.Account != "" {
		accounts[ev.Account] = struct{}{}
		allAccounts[ev.Account] = struct{}{}
	}
	if ev.Session != "" {
		sessions[ev.Session] = struct{}{}
		allSessions[ev.Session] = struct{}{}
	}
	if includeCredAccounts && ev.Credential != "" {
		credAccounts = make(map[string]struct{}, 4)
		if ev.Account != "" {
			credAccounts[ev.Account] = struct{}{}
		}
	}
	countRec := func(r *entityGraphRecord) {
		if !r.isProtected {
			return
		}
		if r.account != "" {
			allAccounts[r.account] = struct{}{}
		}
		if r.session != "" {
			allSessions[r.session] = struct{}{}
		}
		if r.action == ev.Action {
			if r.account != "" {
				accounts[r.account] = struct{}{}
			}
			if r.session != "" {
				sessions[r.session] = struct{}{}
			}
			if credAccounts != nil && r.account != "" && r.credential == ev.Credential {
				credAccounts[r.account] = struct{}{}
			}
		}
	}
	for i := range recs {
		countRec(&recs[i])
	}
	for i := range inflight {
		countRec(&inflight[i].rec)
	}

	rm := cedar.RecordMap{
		"accounts":    cedar.Long(len(accounts)),
		"sessions":    cedar.Long(len(sessions)),
		"allAccounts": cedar.Long(len(allAccounts)),
		"allSessions": cedar.Long(len(allSessions)),
		"prior":       cedar.NewRecord(priorRecordMap(latestActions(recs, ev.TimestampMs))),
		"exclusive":   cedar.Boolean(exclusive),
	}
	if includeCredAccounts {
		rm["credentialAccounts"] = cedar.Long(len(credAccounts))
	}
	if includeCredBurst {
		addCredentialBurstFields(rm, resMeta.burst, inflight, ev, true)
	}
	if includeResourceBaseline {
		addResourceBaselineFields(rm, recs, ev, true, resMeta)
	}
	return cedar.NewRecord(rm)
}

func cedarLongField(r cedar.Record, key cedar.String) int64 {
	v, ok := r.Get(key)
	if !ok {
		return 0
	}
	l, ok := v.(cedar.Long)
	if !ok {
		return 0
	}
	return int64(l)
}

func cedarBoolField(r cedar.Record, key cedar.String) bool {
	v, ok := r.Get(key)
	if !ok {
		return false
	}
	b, ok := v.(cedar.Boolean)
	return ok && bool(b)
}

func isEntityMultiParty(dst, crd, res cedar.Record) bool {
	if cedarLongField(dst, "accounts") >= 2 || cedarLongField(dst, "credentialAccounts") >= 2 {
		return true
	}
	if cedarLongField(crd, "accounts") >= 2 {
		return true
	}
	resExcl := cedarBoolField(res, "exclusive")
	if resExcl && cedarLongField(res, "accounts") >= 2 {
		return true
	}
	return !resExcl && (cedarLongField(res, "sessions") >= 3 || cedarLongField(res, "allSessions") >= 3)
}

// EvaluateHold evaluates all compiled Cedar hold policies prospectively against the sharded L1
// entity graph (merged with single-RTT Valkey L2 ZSETs and cross-pod in-flight reservations when
// Redis is enabled) and atomically reserves ev in-flight until confirmed (2xx) or rolled back.
func (g *entityGraphStore) EvaluateHold(ev *EntityEvent) (bool, string, error) {
	held, _, reason, err := g.EvaluateHoldWithAction(ev)
	return held, reason, err
}

// EvaluateHoldWithAction evaluates Cedar hold policies like EvaluateHold and also returns the
// effective EntityHoldAction (the highest-severity matched rule @action capped by g.holdAction).
func (g *entityGraphStore) EvaluateHoldWithAction(ev *EntityEvent) (bool, EntityHoldAction, string, error) {
	if g == nil || ev == nil || !ev.IsProtected || len(g.cedarSets) == 0 {
		return false, "", "", nil
	}

	atMs := ev.TimestampMs
	if atMs <= 0 {
		atMs = g.nowMs()
		ev.TimestampMs = atMs
	}
	cutoffMs := atMs - g.windowMs
	expiresAtMs := atMs + entityInflightTTLMs

	keys := collectEventKeys(ev)
	accKey := ""
	if ev.Account != "" {
		accKey = "acc:" + ev.Account
	}
	dstKey := ""
	if ev.Destination != "" {
		dstKey = "dst:" + ev.Destination
	}
	crdKey := ""
	if ev.Credential != "" {
		crdKey = "crd:" + ev.Credential
	}
	resKey := ""
	if ev.Resource != "" {
		resKey = "res:" + ev.Resource
	}

	// Mask shared-network signals (canaryIPTainted, swarmElevated, swarmSessions, ipIntelKnownSwarm)
	// in Cedar context for public_accountless policies, since those policies have no
	// account/destination/credential entities to corroborate NAT-shared egress signals
	// (audit telemetry still retains ev.*). When masking a known_swarm match, also clear
	// ipIntelCategory and ipIntelGroup so rules cannot read the masked swarm signal indirectly.
	ctxCanaryIP := ev.CanaryIPTainted
	ctxSwarmSessions := ev.SwarmSessions
	ctxSwarmElevated := ev.SwarmElevated
	ctxIPIntelKnownSwarm := ev.IPIntelKnownSwarm
	ctxIPIntelCategory := ev.IPIntelCategory
	ctxIPIntelGroup := ev.IPIntelGroup
	if g.publicAccountless {
		ctxCanaryIP = false
		ctxSwarmSessions = 0
		ctxSwarmElevated = false
		if ctxIPIntelKnownSwarm || ctxIPIntelCategory == string(IPIntelCategoryKnownSwarm) {
			ctxIPIntelKnownSwarm = false
			ctxIPIntelCategory = ev.IPIntelNonSwarmCategory
			ctxIPIntelGroup = ev.IPIntelNonSwarmGroup
		}
	}

	if ev.InflightID != 0 {
		g.ReleaseInflight(ev)
	}
	var inflightEntry entityInflightRecord
	var mirrorReserveKeys []string
	var inflightMember string
	if len(keys) > 0 {
		inflightID := g.inflightSeq.Add(1)
		ev.InflightID = inflightID
		inflightEntry = entityInflightRecord{
			id:          inflightID,
			expiresAtMs: expiresAtMs,
			resource:    ev.Resource,
			rec: entityGraphRecord{
				tsMs:        atMs,
				action:      ev.Action,
				account:     ev.Account,
				session:     ev.Session,
				isProtected: true,
				credential:  ev.Credential,
			},
		}
		if g.mirror != nil {
			var mirrorCred string
			mirrorReserveKeys, mirrorCred = inflightMirrorReserveKeys(ev, true)
			if len(mirrorReserveKeys) > 0 {
				mirrorRec := inflightEntry.rec
				mirrorRec.credential = mirrorCred
				inflightMember = encodeInflightMember(g.instanceID, inflightID, mirrorRec)
				ev.InflightMirrorKeys = mirrorReserveKeys
				ev.InflightMember = inflightMember
			}
		}
	}

	// Build Cedar context directly under sorted shard locks (zero slice cloning) in L1-only mode,
	// or clone compact deduplicated records and release locks before performing L2 Valkey I/O.
	// Atomically record ev's short-lived in-flight reservation before releasing the shard locks.
	shardIdxs := sortedUniqueShardIndices(keys)
	for _, idx := range shardIdxs {
		g.shards[idx].mu.Lock()
	}
	var ctxRecord cedar.Record
	if g.mirror == nil {
		var accRecs, dstRecs, crdRecs, resRecs []entityGraphRecord
		var dstInf, crdInf, resInf []entityInflightRecord
		var crdMeta, resMeta resourceBaselineMeta
		if accKey != "" {
			accRecs, _ = g.prunedNodeInShardLocked(&g.shards[entityShardIdx(accKey)], accKey, cutoffMs, atMs)
		}
		if dstKey != "" {
			dstRecs, dstInf = g.prunedNodeInShardLocked(&g.shards[entityShardIdx(dstKey)], dstKey, cutoffMs, atMs)
		}
		if crdKey != "" {
			crdShard := &g.shards[entityShardIdx(crdKey)]
			crdRecs, crdInf = g.prunedNodeInShardLocked(crdShard, crdKey, cutoffMs, atMs)
			crdMeta = credentialBurstMetaInShardLocked(crdShard, crdKey, ev.Action, atMs, false)
		}
		if resKey != "" {
			resShard := &g.shards[entityShardIdx(resKey)]
			resRecs, resInf = g.prunedNodeInShardLocked(resShard, resKey, cutoffMs, atMs)
			resMeta = resourceBaselineMetaInShardLocked(resShard, resKey, ev.Action, ev.Account, cutoffMs, atMs, false)
		}
		dstRec := buildEntityContext(dstRecs, dstInf, ev, ev.Destination != "", ev.DestinationExclusive, true, false, false, resourceBaselineMeta{})
		crdRec := buildEntityContext(crdRecs, crdInf, ev, ev.Credential != "", ev.CredentialExclusive, false, true, false, crdMeta)
		resRec := buildEntityContext(resRecs, resInf, ev, ev.Resource != "", ev.ResourceExclusive, false, false, true, resMeta)
		ev.EntityMultiParty = isEntityMultiParty(dstRec, crdRec, resRec)
		ev.priorAccount = latestActions(accRecs, atMs)
		ctxRecord = cedar.NewRecord(cedar.RecordMap{
			"mutation":                  cedar.String(ev.Action),
			"atMs":                      cedar.Long(atMs),
			"prior":                     cedar.NewRecord(priorRecordMap(ev.priorAccount)),
			"slsaVerified":              cedar.Boolean(ev.SLSAVerified),
			"ciTrusted":                 cedar.Boolean(ev.CITrusted),
			"reconTainted":              cedar.Boolean(ev.ReconTainted),
			"canaryIPTainted":           cedar.Boolean(ctxCanaryIP),
			"swarmSessions":             cedar.Long(ctxSwarmSessions),
			"swarmElevated":             cedar.Boolean(ctxSwarmElevated),
			"ipIntelKnownSwarm":         cedar.Boolean(ctxIPIntelKnownSwarm),
			"ipIntelVerifiedAIProvider": cedar.Boolean(ev.IPIntelVerifiedAIProvider),
			"ipIntelCategory":           cedar.String(ctxIPIntelCategory),
			"ipIntelGroup":              cedar.String(ctxIPIntelGroup),
			"schemaRepair":              cedar.Boolean(ev.SchemaRepair),
			"kyaVerified":               cedar.Boolean(ev.KYAVerified),
			"kyaKeyId":                  cedar.String(ev.KYAKeyID),
			"kyaPrincipal":              cedar.String(ev.KYAPrincipal),
			"kyaScope":                  cedar.String(ev.KYAScope),
			"extractionFailed":          cedar.Boolean(ev.ExtractionError != ""),
			"destination":               dstRec,
			"credential":                crdRec,
			"resource":                  resRec,
		})
		for _, k := range keys {
			entry := inflightEntry
			entry.localOnly = !slices.Contains(mirrorReserveKeys, k)
			addInflightInShardLocked(&g.shards[entityShardIdx(k)], k, entry)
		}
		for _, idx := range slices.Backward(shardIdxs) {
			g.shards[idx].mu.Unlock()
		}
	} else {
		var accRecs, dstRecs, crdRecs, resRecs []entityGraphRecord
		var dstInf, crdInf, resInf []entityInflightRecord
		var crdMeta, resMeta resourceBaselineMeta
		if accKey != "" {
			r, _ := g.prunedNodeInShardLocked(&g.shards[entityShardIdx(accKey)], accKey, cutoffMs, atMs)
			accRecs = slices.Clone(r)
		}
		if dstKey != "" {
			r, inf := g.prunedNodeInShardLocked(&g.shards[entityShardIdx(dstKey)], dstKey, cutoffMs, atMs)
			dstRecs = slices.Clone(r)
			dstInf = slices.Clone(inf)
		}
		if crdKey != "" {
			crdShard := &g.shards[entityShardIdx(crdKey)]
			r, inf := g.prunedNodeInShardLocked(crdShard, crdKey, cutoffMs, atMs)
			crdRecs = slices.Clone(r)
			crdInf = slices.Clone(inf)
			crdMeta = credentialBurstMetaInShardLocked(crdShard, crdKey, ev.Action, atMs, true)
		}
		if resKey != "" {
			resShard := &g.shards[entityShardIdx(resKey)]
			r, inf := g.prunedNodeInShardLocked(resShard, resKey, cutoffMs, atMs)
			resRecs = slices.Clone(r)
			resInf = slices.Clone(inf)
			resMeta = resourceBaselineMetaInShardLocked(resShard, resKey, ev.Action, ev.Account, cutoffMs, atMs, true)
		}
		for _, k := range keys {
			entry := inflightEntry
			entry.localOnly = !slices.Contains(mirrorReserveKeys, k)
			addInflightInShardLocked(&g.shards[entityShardIdx(k)], k, entry)
		}
		for _, idx := range slices.Backward(shardIdxs) {
			g.shards[idx].mu.Unlock()
		}

		// Reserve cross-replica in-flight state and merge Valkey L2 confirmed + in-flight + baseline
		// records in a single fail-open 5ms TxPipeline RTT.
		if len(keys) > 0 || len(mirrorReserveKeys) > 0 {
			remote, remoteInf, remoteBase, ok := g.mirror.ReserveAndFetchNodes(
				keys,
				mirrorReserveKeys,
				inflightMember,
				expiresAtMs,
				cutoffMs,
				atMs,
				ev.Action,
				ev.Resource,
			)
			if ok {
				if len(remote) > 0 {
					if accKey != "" {
						accRecs = mergeEntityRecords(accRecs, remote[accKey])
					}
					if dstKey != "" {
						dstRecs = mergeEntityRecords(dstRecs, remote[dstKey])
					}
					if crdKey != "" {
						crdRecs = mergeEntityRecords(crdRecs, remote[crdKey])
					}
					if resKey != "" {
						resRecs = mergeEntityRecords(resRecs, remote[resKey])
					}
				}
				if crdKey != "" {
					if rCrdMeta, hasCrdMeta := remoteBase[crdKey]; hasCrdMeta {
						crdMeta = mergeCredentialBurstMeta(crdMeta, rCrdMeta, atMs-credentialBurstRetentionMs)
					}
				}
				if resKey != "" {
					if rMeta, hasMeta := remoteBase[resKey]; hasMeta {
						resMeta = mergeResourceBaselineMeta(resMeta, rMeta, atMs)
					}
				}
				resolveInf := func(k string, l1 []entityInflightRecord) []entityInflightRecord {
					if k == "" {
						return nil
					}
					return inflightFromRemote(l1, remoteInf[k], g.instanceID, inflightEntry.id, expiresAtMs)
				}
				dstInf = resolveInf(dstKey, dstInf)
				crdInf = resolveInf(crdKey, crdInf)
				resInf = resolveInf(resKey, resInf)
			} else if len(mirrorReserveKeys) > 0 {
				// Valkey timed out or is in 1s backoff: mark this lease as local-only so subsequent
				// reads on this pod after Valkey recovers still count it until release or expiry,
				// while retaining InflightMirrorKeys/InflightMember for idempotent ZREM cleanup in
				// case Exec timed out after Valkey committed the ZADD.
				g.markInflightLocalOnly(keys, inflightEntry.id)
			}
		}
		dstRec := buildEntityContext(dstRecs, dstInf, ev, ev.Destination != "", ev.DestinationExclusive, true, false, false, resourceBaselineMeta{})
		crdRec := buildEntityContext(crdRecs, crdInf, ev, ev.Credential != "", ev.CredentialExclusive, false, true, false, crdMeta)
		resRec := buildEntityContext(resRecs, resInf, ev, ev.Resource != "", ev.ResourceExclusive, false, false, true, resMeta)
		ev.EntityMultiParty = isEntityMultiParty(dstRec, crdRec, resRec)
		ev.priorAccount = latestActions(accRecs, atMs)
		ctxRecord = cedar.NewRecord(cedar.RecordMap{
			"mutation":                  cedar.String(ev.Action),
			"atMs":                      cedar.Long(atMs),
			"prior":                     cedar.NewRecord(priorRecordMap(ev.priorAccount)),
			"slsaVerified":              cedar.Boolean(ev.SLSAVerified),
			"ciTrusted":                 cedar.Boolean(ev.CITrusted),
			"reconTainted":              cedar.Boolean(ev.ReconTainted),
			"canaryIPTainted":           cedar.Boolean(ctxCanaryIP),
			"swarmSessions":             cedar.Long(ctxSwarmSessions),
			"swarmElevated":             cedar.Boolean(ctxSwarmElevated),
			"ipIntelKnownSwarm":         cedar.Boolean(ctxIPIntelKnownSwarm),
			"ipIntelVerifiedAIProvider": cedar.Boolean(ev.IPIntelVerifiedAIProvider),
			"ipIntelCategory":           cedar.String(ctxIPIntelCategory),
			"ipIntelGroup":              cedar.String(ctxIPIntelGroup),
			"schemaRepair":              cedar.Boolean(ev.SchemaRepair),
			"kyaVerified":               cedar.Boolean(ev.KYAVerified),
			"kyaKeyId":                  cedar.String(ev.KYAKeyID),
			"kyaPrincipal":              cedar.String(ev.KYAPrincipal),
			"kyaScope":                  cedar.String(ev.KYAScope),
			"extractionFailed":          cedar.Boolean(ev.ExtractionError != ""),
			"destination":               dstRec,
			"credential":                crdRec,
			"resource":                  resRec,
		})
	}

	txID := cmp.Or(ev.TransactionID, "tx-unknown")
	req := cedar.Request{
		Principal: entityPrincipalGuard,
		Action:    entityActionHold,
		Resource:  cedar.NewEntityUID("Transaction", cedar.String(txID)),
		Context:   ctxRecord,
	}

	var reasons []string
	var errs []error
	var matchedAction EntityHoldAction
	haveAction := false
	for _, set := range g.cedarSets {
		reason, act, matched, err := set.EvaluateWithAction(req, g.holdAction)
		if err != nil {
			errs = append(errs, err)
		}
		if matched {
			reasons = append(reasons, reason)
			if !haveAction || holdActionRank(act) > holdActionRank(matchedAction) {
				matchedAction = act
				haveAction = true
			}
		}
	}
	if len(reasons) > 0 {
		slices.Sort(reasons)
		effectiveAction := capHoldAction(matchedAction, g.effectiveActionCeiling(ev))
		return true, effectiveAction, strings.Join(reasons, "; "), errors.Join(errs...)
	}
	return false, "", "", errors.Join(errs...)
}
