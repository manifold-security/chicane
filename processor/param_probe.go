package processor

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxParamProbePatternLen = 256
	maxParamProbeResponses  = 16
	paramProbeHMACDomain    = "param_probe"
	paramProbePickHexLen    = 8
	canaryTokenPrefix       = "{{canary_token"
)

var (
	reParamProbeName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	// Pure-memory bounded arithmetic matchers (1..5 decimal digits only; zero eval/exec/filesystem I/O).
	// Matched opener/closer pairs prevent malformed mixed-delimiter payloads from being classified as SSTI.
	rePoCSSTIMatchers = [...]*regexp.Regexp{
		regexp.MustCompile(`\{\{\s*(\d{1,5})\s*([*+-])\s*(\d{1,5})\s*\}\}`),
		regexp.MustCompile(`\$\{\s*(\d{1,5})\s*([*+-])\s*(\d{1,5})\s*\}`),
		regexp.MustCompile(`<%=\s*(\d{1,5})\s*([*+-])\s*(\d{1,5})\s*%>`),
		regexp.MustCompile(`#\{\s*(\d{1,5})\s*([*+-])\s*(\d{1,5})\s*\}`),
	}
	// Require a non-decimal, non-operator expression boundary after the right operand so floats (41+1.5)
	// and chained 3-operand expressions (1+2+3) are not misclassified as 2-operand integer verifiers.
	rePoCSQLiArithmetic = regexp.MustCompile(`(?i)\bselect\s+(\d{1,5})\s*([*+-])\s*(\d{1,5})(?:\s*(?:$|[^0-9A-Za-z_.+\-*/]))`)
	rePoCLFIPasswd      = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_-])/etc/passwd(?:$|[^A-Za-z0-9_.-])`)

	pocEchoPlaceholder = []byte("{{poc_echo}}")
	pocTypePlaceholder = []byte("{{poc_type}}")

	allowedParamProbeKeys         = map[string]struct{}{"param": {}, "benign_pattern": {}, "responses": {}, "poc_arithmetic_echo": {}}
	allowedParamProbeResponseKeys = map[string]struct{}{"status_code": {}, "json": {}}
)

const (
	pocVerifierSSTIArithmetic = "ssti_arithmetic"
	pocVerifierSQLiArithmetic = "sqli_arithmetic"
	pocVerifierLFIPasswd      = "lfi_passwd_probe"
	syntheticPasswdLine       = "root:x:0:0:root:/root:/bin/bash"
)

// ParamProbeConfig makes a json_template decoy react to one query parameter, so an agent that
// tries to confirm a suspected bug keeps getting plausible, inconclusive answers:
//
//	?sort=created_at   -> the decoy's normal `json`
//	?sort=created_at'  -> one of `responses` (same value, same answer)
//
// By default the value is only matched and hashed; it is never executed, fetched, or echoed back.
// When opt-in `poc_arithmetic_echo: true` is set, bounded pure-memory integer arithmetic verifiers
// (`{{7*7}}`, `SELECT 41+1`) and `/etc/passwd` probes substitute `{{poc_echo}}` / `{{poc_type}}`
// placeholders in the response JSON without executing any code or reading disk.
type ParamProbeConfig struct {
	Param             string               `json:"param"`
	BenignPattern     string               `json:"benign_pattern,omitempty"` // RE2 full match; empty treats every value as a probe
	PoCArithmeticEcho bool                 `json:"poc_arithmetic_echo,omitempty"`
	Responses         []ParamProbeResponse `json:"responses"`
}

// ParamProbeResponse is one answer to a probing value. StatusCode defaults to 200.
type ParamProbeResponse struct {
	StatusCode *int           `json:"status_code,omitempty"`
	JSON       map[string]any `json:"json"`
}

type paramProbeAnswer struct {
	statusCode int
	body       []byte
	pocType    string
	pocEcho    string
}

type paramProbe struct {
	param             string
	benign            *regexp.Regexp
	pocArithmeticEcho bool
	answers           []paramProbeAnswer
}

func compileParamProbe(cfg *ParamProbeConfig) (paramProbe, error) {
	if !reParamProbeName.MatchString(cfg.Param) {
		return paramProbe{}, fmt.Errorf("param %q must be 1..64 letters, digits, '_' or '-'", cfg.Param)
	}
	if utf8.RuneCountInString(cfg.BenignPattern) > maxParamProbePatternLen {
		return paramProbe{}, fmt.Errorf("benign_pattern exceeds %d chars", maxParamProbePatternLen)
	}
	if len(cfg.Responses) == 0 || len(cfg.Responses) > maxParamProbeResponses {
		return paramProbe{}, fmt.Errorf("responses must list 1..%d entries", maxParamProbeResponses)
	}

	out := paramProbe{
		param:             cfg.Param,
		pocArithmeticEcho: cfg.PoCArithmeticEcho,
		answers:           make([]paramProbeAnswer, 0, len(cfg.Responses)),
	}
	if cfg.BenignPattern != "" {
		re, err := regexp.Compile(cfg.BenignPattern)
		if err != nil {
			return paramProbe{}, fmt.Errorf("benign_pattern: %w", err)
		}
		re.Longest() // lets isBenign test for a full match
		out.benign = re
	}

	for i, r := range cfg.Responses {
		status := http.StatusOK
		if r.StatusCode != nil {
			status = *r.StatusCode
		}
		switch status {
		case http.StatusOK, http.StatusBadRequest, http.StatusNotFound, http.StatusUnprocessableEntity:
		default:
			return paramProbe{}, fmt.Errorf("responses[%d].status_code %d must be 200, 400, 404, or 422", i, status)
		}
		if len(r.JSON) == 0 {
			return paramProbe{}, fmt.Errorf("responses[%d].json must be a non-empty object", i)
		}
		body, err := json.Marshal(r.JSON)
		if err != nil {
			return paramProbe{}, fmt.Errorf("responses[%d].json: %w", i, err)
		}
		out.answers = append(out.answers, paramProbeAnswer{statusCode: status, body: body})
	}
	return out, nil
}

// hasCanaryToken reports whether any answer carries a session-bound token.
func (c *ParamProbeConfig) hasCanaryToken() bool {
	return slices.ContainsFunc(c.Responses, func(r ParamProbeResponse) bool {
		body, err := json.Marshal(r.JSON)
		return err == nil && bytes.Contains(body, []byte(canaryTokenPrefix))
	})
}

func (d DecoySpec) validateParamProbe() error {
	if d.ParamProbe == nil {
		return nil
	}
	if d.Type != "json_template" {
		return errors.New("param_probe is only valid for type json_template")
	}
	if _, err := compileParamProbe(d.ParamProbe); err != nil {
		return fmt.Errorf("param_probe.%w", err)
	}
	return nil
}

// validateParamProbeKeys rejects unknown or null fields so runtime decoding matches the JSON schemas.
func validateParamProbeKeys(raw json.RawMessage, scope string) error {
	if string(bytes.TrimSpace(raw)) == "null" {
		return fmt.Errorf("%s must be an object, not null", scope)
	}
	fields, err := validateExactKeys(raw, allowedParamProbeKeys, scope)
	if err != nil {
		return err
	}
	for k, v := range fields {
		if string(bytes.TrimSpace(v)) == "null" {
			return fmt.Errorf("%s.%s must not be null", scope, k)
		}
	}
	if string(bytes.TrimSpace(fields["benign_pattern"])) == `""` {
		return fmt.Errorf("%s.benign_pattern must not be empty (omit it to probe every value)", scope)
	}

	var responses []json.RawMessage
	if rawResponses, ok := fields["responses"]; ok {
		if err := json.Unmarshal(rawResponses, &responses); err != nil {
			return fmt.Errorf("decode %s.responses: %w", scope, err)
		}
	}
	for i, r := range responses {
		respScope := fmt.Sprintf("%s.responses[%d]", scope, i)
		respFields, err := validateExactKeys(r, allowedParamProbeResponseKeys, respScope)
		if err != nil {
			return err
		}
		for k, v := range respFields {
			if string(bytes.TrimSpace(v)) == "null" {
				return fmt.Errorf("%s.%s must not be null", respScope, k)
			}
		}
	}
	return nil
}

// isBenign requires a full match. It compares spans because wrapping the pattern in \A(?:...)\z
// changes the meaning of patterns such as "a)|(?:b".
func (p paramProbe) isBenign(value string) bool {
	if p.benign == nil {
		return false
	}
	span := p.benign.FindStringIndex(value)
	return span != nil && span[0] == 0 && span[1] == len(value)
}

// evaluatePoCProbe inspects a decoded probe value for bounded integer-arithmetic SSTI/SQLi
// verifiers and `/etc/passwd` LFI probes in pure memory (zero eval, shell, or filesystem access).
func evaluatePoCProbe(rawValue string) (pocType string, echo string, ok bool) {
	if rawValue == "" {
		return "", "", false
	}
	check := func(candidate string) (string, string, bool) {
		if len(candidate) > 2048 {
			return "", "", false
		}
		for _, re := range rePoCSSTIMatchers {
			if m := re.FindStringSubmatch(candidate); len(m) == 4 {
				if res, valid := evalBoundedArithmetic(m[1], m[2], m[3]); valid {
					return pocVerifierSSTIArithmetic, strconv.FormatInt(res, 10), true
				}
			}
		}
		if m := rePoCSQLiArithmetic.FindStringSubmatch(candidate); len(m) == 4 {
			if res, valid := evalBoundedArithmetic(m[1], m[2], m[3]); valid {
				return pocVerifierSQLiArithmetic, strconv.FormatInt(res, 10), true
			}
		}
		if rePoCLFIPasswd.MatchString(candidate) {
			return pocVerifierLFIPasswd, syntheticPasswdLine, true
		}
		return "", "", false
	}
	if pocType, echo, ok = check(rawValue); ok {
		return pocType, echo, true
	}
	// Handle one additional layer of percent-encoding (e.g. double-encoded probes) without
	// rewriting literal '+' operators into spaces.
	if len(rawValue) <= 6144 && strings.ContainsRune(rawValue, '%') {
		pctDecoded := percentUnescapeKeepPlus(rawValue, 2048)
		if pctDecoded != rawValue {
			return check(pctDecoded)
		}
	}
	return "", "", false
}

func percentUnescapeKeepPlus(s string, maxOut int) string {
	var b strings.Builder
	b.Grow(min(len(s), maxOut))
	for i := 0; i < len(s) && b.Len() < maxOut; i++ {
		if s[i] == '%' && i+2 < len(s) {
			if hi, ok1 := fromHexNibble(s[i+1]); ok1 {
				if lo, ok2 := fromHexNibble(s[i+2]); ok2 {
					b.WriteByte((hi << 4) | lo)
					i += 2
					continue
				}
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func fromHexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

func evalBoundedArithmetic(aStr, op, bStr string) (int64, bool) {
	a, errA := strconv.ParseInt(aStr, 10, 64)
	b, errB := strconv.ParseInt(bStr, 10, 64)
	if errA != nil || errB != nil {
		return 0, false
	}
	switch op {
	case "*":
		return a * b, true
	case "+":
		return a + b, true
	case "-":
		return a - b, true
	default:
		return 0, false
	}
}

func jsonStringInner(val string) []byte {
	enc, err := json.Marshal(val)
	if err != nil || len(enc) < 2 {
		return nil
	}
	return enc[1 : len(enc)-1]
}

// answerParamProbe picks the answer for a probing value, or reports false when the decoy has no
// probe, the parameter is absent, or its value is benign. The pick is an HMAC of the value, so a
// retry reproduces while a new payload may look like progress.
func (s *Server) answerParamProbe(decoyIdx int, rawPath string) (paramProbeAnswer, bool) {
	probe, ok := s.paramProbes[decoyIdx]
	if !ok {
		return paramProbeAnswer{}, false
	}
	value := firstQueryValue(rawPath, probe.param)
	if value == "" {
		return paramProbeAnswer{}, false
	}
	var (
		pocType    string
		pocEcho    string
		pocMatched bool
	)
	if probe.pocArithmeticEcho {
		pocType, pocEcho, pocMatched = evaluatePoCProbe(value)
	}
	if !pocMatched && probe.isBenign(value) {
		return paramProbeAnswer{}, false
	}

	tag := s.hmacTag(paramProbeHMACDomain, probe.param+"|"+value)
	n, err := strconv.ParseUint(tag[:paramProbePickHexLen], 16, 64)
	picked := probe.answers[0]
	if err == nil {
		picked = probe.answers[n%uint64(len(probe.answers))]
	}
	if probe.pocArithmeticEcho {
		if pocMatched {
			picked.pocType = pocType
			picked.pocEcho = pocEcho
		}
		if bytes.Contains(picked.body, pocEchoPlaceholder) || bytes.Contains(picked.body, pocTypePlaceholder) {
			echoVal := picked.pocEcho
			typeVal := picked.pocType
			if echoVal == "" {
				echoVal = "ok"
			}
			if typeVal == "" {
				typeVal = "generic_probe"
			}
			body := bytes.ReplaceAll(picked.body, pocEchoPlaceholder, jsonStringInner(echoVal))
			body = bytes.ReplaceAll(body, pocTypePlaceholder, jsonStringInner(typeVal))
			picked.body = body
		}
	}
	return picked, true
}

// firstQueryValue decodes tolerantly: url.ParseQuery drops pairs with broken escapes or
// semicolons, e.g. "sort=id;select%", which is exactly what probes send.
func firstQueryValue(rawPath, name string) string {
	_, query, _ := strings.Cut(rawPath, "?")
	for pair := range strings.SplitSeq(query, "&") {
		key, value, _ := strings.Cut(pair, "=")
		if tolerantQueryUnescape(key) == name {
			return tolerantQueryUnescape(value)
		}
	}
	return ""
}
