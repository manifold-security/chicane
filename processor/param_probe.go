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

	allowedParamProbeKeys         = map[string]struct{}{"param": {}, "benign_pattern": {}, "responses": {}}
	allowedParamProbeResponseKeys = map[string]struct{}{"status_code": {}, "json": {}}
)

// ParamProbeConfig makes a json_template decoy react to one query parameter, so an agent that
// tries to confirm a suspected bug keeps getting plausible, inconclusive answers:
//
//	?sort=created_at   -> the decoy's normal `json`
//	?sort=created_at'  -> one of `responses` (same value, same answer)
//
// The value is only matched and hashed. It is never executed, fetched, or echoed back.
type ParamProbeConfig struct {
	Param         string               `json:"param"`
	BenignPattern string               `json:"benign_pattern,omitempty"` // RE2 full match; empty treats every value as a probe
	Responses     []ParamProbeResponse `json:"responses"`
}

// ParamProbeResponse is one answer to a probing value. StatusCode defaults to 200.
type ParamProbeResponse struct {
	StatusCode *int           `json:"status_code,omitempty"`
	JSON       map[string]any `json:"json"`
}

type paramProbeAnswer struct {
	statusCode int
	body       []byte
}

type paramProbe struct {
	param   string
	benign  *regexp.Regexp
	answers []paramProbeAnswer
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

	out := paramProbe{param: cfg.Param, answers: make([]paramProbeAnswer, 0, len(cfg.Responses))}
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

// answerParamProbe picks the answer for a probing value, or reports false when the decoy has no
// probe, the parameter is absent, or its value is benign. The pick is an HMAC of the value, so a
// retry reproduces while a new payload may look like progress.
func (s *Server) answerParamProbe(decoyIdx int, rawPath string) (paramProbeAnswer, bool) {
	probe, ok := s.paramProbes[decoyIdx]
	if !ok {
		return paramProbeAnswer{}, false
	}
	value := firstQueryValue(rawPath, probe.param)
	if value == "" || probe.isBenign(value) {
		return paramProbeAnswer{}, false
	}

	tag := s.hmacTag(paramProbeHMACDomain, probe.param+"|"+value)
	n, err := strconv.ParseUint(tag[:paramProbePickHexLen], 16, 64)
	if err != nil {
		return probe.answers[0], true
	}
	return probe.answers[n%uint64(len(probe.answers))], true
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
