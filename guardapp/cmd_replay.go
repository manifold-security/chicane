package guardapp

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"strings"

	"github.com/manifold-security/chicane/processor"
	"go.yaml.in/yaml/v4"
)

type replayCmd struct {
	Policy   string `short:"p" help:"Path to Chicane YAML policy file (defaults to POLICY_PATH or policies/local_demo.yaml)."`
	Scenario string `arg:"" help:"Path to declarative YAML attack replay scenario file."`
	Mode     string `short:"m" help:"Override policy defense mode (observe, decoy_alert, shadow, block)."`
	JSON     bool   `name:"json" help:"Emit machine-readable JSON replay results."`
}

type replayScenario struct {
	Name  string       `yaml:"name"`
	Mode  string       `yaml:"mode,omitempty"`
	Host  string       `yaml:"host,omitempty"`
	Steps []replayStep `yaml:"steps"`
}

type replayStep struct {
	Name      string            `yaml:"name"`
	Method    string            `yaml:"method"`
	Path      string            `yaml:"path"`
	Host      string            `yaml:"host,omitempty"`
	Session   string            `yaml:"session,omitempty"`
	UserAgent string            `yaml:"user_agent,omitempty"`
	Headers   map[string]string `yaml:"headers,omitempty"`
	Body      string            `yaml:"body,omitempty"`
	Capture   map[string]string `yaml:"capture,omitempty"`
	Expect    replayExpect      `yaml:"expect"`
}

type replayExpect struct {
	Action        string `yaml:"action,omitempty"`
	Status        int    `yaml:"status,omitempty"`
	BodyContains  string `yaml:"body_contains,omitempty"`
	CanaryTripped *bool  `yaml:"canary_tripped,omitempty"`
	MinStage      int    `yaml:"min_stage,omitempty"`
}

type replayStepResult struct {
	Step          int    `json:"step"`
	Name          string `json:"name"`
	Method        string `json:"method"`
	Path          string `json:"path"`
	Action        string `json:"action"`
	Status        int    `json:"status,omitempty"`
	CanaryTripped bool   `json:"canary_tripped,omitempty"`
	Stage         int    `json:"stage"`
	Passed        bool   `json:"passed"`
	Error         string `json:"error,omitempty"`
}

type replayReport struct {
	Scenario string             `json:"scenario"`
	Policy   string             `json:"policy"`
	Mode     string             `json:"mode"`
	Total    int                `json:"total"`
	Passed   int                `json:"passed"`
	Failed   int                `json:"failed"`
	Steps    []replayStepResult `json:"steps"`
}

func (c *replayCmd) Run(opts *Options) error {
	var eff Options
	if opts != nil {
		eff = *opts
	}
	eff = eff.withDefaults()

	rawScenario, err := os.ReadFile(c.Scenario) // #nosec G304 -- explicit operator CLI replay file
	if err != nil {
		return fmt.Errorf("read replay scenario %q: %w", c.Scenario, err)
	}
	var sc replayScenario
	if err := yaml.Unmarshal(rawScenario, &sc); err != nil {
		return fmt.Errorf("parse replay scenario %q: %w", c.Scenario, err)
	}
	if len(sc.Steps) == 0 {
		return fmt.Errorf("replay scenario %q contains no steps", c.Scenario)
	}

	policyPath := cmp.Or(strings.TrimSpace(c.Policy), strings.TrimSpace(os.Getenv("POLICY_PATH")), eff.resolveDefaultPolicyPath())
	pol, err := processor.LoadPolicy(policyPath)
	if err != nil {
		return fmt.Errorf("load policy %q: %w", policyPath, err)
	}

	modeStr := cmp.Or(strings.TrimSpace(c.Mode), strings.TrimSpace(sc.Mode), "shadow")
	mode, err := processor.ParseMode(modeStr)
	if err != nil {
		return err
	}
	if err := processor.ApplyEnvSecretsWithOptions(pol, mode, slog.New(slog.DiscardHandler), processor.SecretOptions{AllowEphemeralSecrets: true}); err != nil {
		// Offline in-memory replay never handles production traffic; disable edge-attestation
		// header enforcement if EXTPROC_CDN_ATTESTATION_SECRET is unset in the CI runner.
		if strings.Contains(err.Error(), "EXTPROC_CDN_ATTESTATION_SECRET") && pol.Session.CDNFormProof.AttestationHeader != "" {
			pol.Session.CDNFormProof.AttestationHeader = ""
			if retryErr := processor.ApplyEnvSecretsWithOptions(pol, mode, slog.New(slog.DiscardHandler), processor.SecretOptions{AllowEphemeralSecrets: true}); retryErr != nil {
				return fmt.Errorf("init replay secrets: %w", retryErr)
			}
		} else {
			return fmt.Errorf("init replay secrets: %w", err)
		}
	}

	rep, err := runInMemoryReplay(pol, mode, sc)
	if err != nil {
		return err
	}
	if c.JSON {
		enc := json.NewEncoder(eff.Stdout)
		enc.SetIndent("", "  ")
		if encErr := enc.Encode(rep); encErr != nil {
			return encErr
		}
	} else {
		_, _ = fmt.Fprintf(eff.Stdout, "Replay %q against policy %q (mode=%s)\n", rep.Scenario, rep.Policy, rep.Mode)
		for _, r := range rep.Steps {
			mark := "PASS"
			if !r.Passed {
				mark = "FAIL"
			}
			_, _ = fmt.Fprintf(eff.Stdout, "  %2d  [%s] %-7s %-36s action=%-9s status=%-3d stage=S%d", r.Step, mark, r.Method, r.Path, r.Action, r.Status, r.Stage)
			if r.Error != "" {
				_, _ = fmt.Fprintf(eff.Stdout, "  (%s)", r.Error)
			}
			_, _ = fmt.Fprintln(eff.Stdout)
		}
		_, _ = fmt.Fprintf(eff.Stdout, "replay %s: %d/%d steps passed\n", rep.Scenario, rep.Passed, rep.Total)
	}
	if rep.Failed > 0 {
		return fmt.Errorf("replay %q failed (%d/%d steps failed)", rep.Scenario, rep.Failed, rep.Total)
	}
	return nil
}

func runInMemoryReplay(pol *processor.PolicySubset, mode processor.Mode, sc replayScenario) (*replayReport, error) {
	if pol == nil {
		return nil, errors.New("policy is required")
	}
	router, err := processor.NewRouter([]*processor.PolicySubset{pol}, slog.New(slog.DiscardHandler), processor.Options{Mode: mode})
	if err != nil {
		return nil, fmt.Errorf("init replay router: %w", err)
	}
	defer func() { _ = router.Close() }()

	cookieName := cmp.Or(pol.Session.CookieName, "session_id")
	defaultHost := cmp.Or(strings.TrimSpace(sc.Host), firstPolicyHost(pol))
	captures := make(map[string]string, 8)
	subst := func(raw string) string {
		out := raw
		for k, v := range captures {
			out = strings.ReplaceAll(out, "{{capture."+k+"}}", v)
		}
		return out
	}

	rep := &replayReport{
		Scenario: cmp.Or(strings.TrimSpace(sc.Name), "unnamed"),
		Policy:   pol.Name,
		Mode:     string(mode),
		Total:    len(sc.Steps),
		Steps:    make([]replayStepResult, 0, len(sc.Steps)),
	}

	for i, step := range sc.Steps {
		method := strings.ToUpper(cmp.Or(strings.TrimSpace(step.Method), http.MethodGet))
		reqPath := subst(cmp.Or(strings.TrimSpace(step.Path), "/"))
		host := subst(cmp.Or(strings.TrimSpace(step.Host), defaultHost))
		bodyStr := subst(step.Body)

		hdrs := make(map[string]string, len(step.Headers)+4)
		for k, v := range step.Headers {
			hdrs[strings.ToLower(strings.TrimSpace(k))] = subst(v)
		}
		if host != "" {
			hdrs["host"] = host
			hdrs[":authority"] = host
		}
		if ua := subst(strings.TrimSpace(step.UserAgent)); ua != "" {
			hdrs["user-agent"] = ua
		} else if hdrs["user-agent"] == "" {
			hdrs["user-agent"] = "python-httpx/0.28"
		}
		if sess := strings.TrimSpace(step.Session); sess != "" && hdrs["cookie"] == "" {
			hdrs["cookie"] = cookieName + "=" + sess
		}

		endOfStream := len(bodyStr) == 0
		srv, rc, dec := router.EvaluateHTTPHeaders(host, method, reqPath, hdrs, endOfStream)
		if dec.BufferBody && !endOfStream {
			dec = srv.EvaluateHTTPBody(rc, []byte(bodyStr), false)
		}
		srv.ReleaseStreamInflight(rc)

		actStr := replayActionName(dec.Action)
		status := 0
		respBody := ""
		if dec.Immediate != nil {
			status = dec.Immediate.StatusCode
			respBody = string(dec.Immediate.Body)
		}

		for capKey, pattern := range step.Capture {
			re, reErr := regexp.Compile(pattern)
			if reErr != nil {
				return nil, fmt.Errorf("step %d capture %q invalid regex: %w", i+1, capKey, reErr)
			}
			if m := re.FindStringSubmatch(respBody); len(m) >= 2 {
				captures[capKey] = m[1]
			} else if len(m) == 1 {
				captures[capKey] = m[0]
			}
		}

		snap := router.LiveActivitySnapshot()
		sessStage := 0
		shortSess := rc.SessionHash
		if len(shortSess) > 12 {
			shortSess = shortSess[:12]
		}
		for _, sSum := range snap.Sessions {
			if sSum.Session == shortSess && sSum.Stage > sessStage {
				sessStage = sSum.Stage
			}
		}

		var errs []string
		if wantAct := strings.ToLower(strings.TrimSpace(step.Expect.Action)); wantAct != "" && actStr != wantAct {
			errs = append(errs, fmt.Sprintf("want action %q got %q", wantAct, actStr))
		}
		if step.Expect.Status > 0 && status != step.Expect.Status {
			errs = append(errs, fmt.Sprintf("want status %d got %d", step.Expect.Status, status))
		}
		if sub := step.Expect.BodyContains; sub != "" && !strings.Contains(respBody, sub) {
			errs = append(errs, fmt.Sprintf("response body missing %q", sub))
		}
		if step.Expect.CanaryTripped != nil && rc.CanaryTripped != *step.Expect.CanaryTripped {
			errs = append(errs, fmt.Sprintf("want canary_tripped=%t got %t", *step.Expect.CanaryTripped, rc.CanaryTripped))
		}
		if step.Expect.MinStage > 0 && sessStage < step.Expect.MinStage {
			errs = append(errs, fmt.Sprintf("want stage >= S%d got S%d", step.Expect.MinStage, sessStage))
		}

		res := replayStepResult{
			Step:          i + 1,
			Name:          cmp.Or(strings.TrimSpace(step.Name), fmt.Sprintf("step-%d", i+1)),
			Method:        method,
			Path:          reqPath,
			Action:        actStr,
			Status:        status,
			CanaryTripped: rc.CanaryTripped,
			Stage:         sessStage,
			Passed:        len(errs) == 0,
			Error:         strings.Join(errs, "; "),
		}
		if res.Passed {
			rep.Passed++
		} else {
			rep.Failed++
		}
		rep.Steps = append(rep.Steps, res)
	}
	return rep, nil
}

func firstPolicyHost(pol *processor.PolicySubset) string {
	if pol != nil && len(pol.Hosts) > 0 {
		return pol.Hosts[0]
	}
	return "localhost"
}

func replayActionName(a processor.HTTPAction) string {
	switch a {
	case processor.HTTPActionContinue:
		return "continue"
	case processor.HTTPActionBypass:
		return "bypass"
	case processor.HTTPActionImmediate:
		return "immediate"
	case processor.HTTPActionMutateBody:
		return "mutate_body"
	default:
		return "unknown"
	}
}
