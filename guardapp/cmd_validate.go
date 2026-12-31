package guardapp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/manifold-security/chicane/config"
	"github.com/manifold-security/chicane/internal/secretfile"
	"github.com/manifold-security/chicane/processor"
)

type validatePolicyCmd struct {
	Inputs            routeInputs `embed:""`
	EntityHoldAction  string      `name:"entity-hold-action" help:"Optional entity_graph.hold_action override to validate against (defaults to EXTPROC_ENTITY_HOLD_ACTION when no file paths are passed)."`
	RequireFormRender *bool       `name:"require-form-render" help:"Optional override forcing require_form_render: true across protected_writes (defaults to EXTPROC_REQUIRE_FORM_RENDER when no file paths are passed)."`
	Paths             []string    `arg:"" optional:"" help:"Optional policy file paths to validate (defaults to POLICY_PATH and EXTRA_POLICY_PATHS)."`
}

type healthcheckCmd struct{}

func (c *healthcheckCmd) Run(_ *Options) error {
	hc, err := config.LoadHealthcheck()
	if err != nil {
		return err
	}
	u, err := url.Parse(strings.TrimSpace(hc.URL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid HEALTHCHECK_URL %q", hc.URL)
	}
	ctx, cancel := context.WithTimeout(context.Background(), hc.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return fmt.Errorf("build healthcheck request: %w", err)
	}
	client := &http.Client{Timeout: hc.Timeout}
	resp, err := client.Do(req) // #nosec G107 -- HEALTHCHECK_URL is an explicit operator env var
	if err != nil {
		return fmt.Errorf("healthcheck request failed: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("healthcheck returned status %d", resp.StatusCode)
	}
	return nil
}

func (c *validatePolicyCmd) Run(opts *Options) error {
	var eff Options
	if opts != nil {
		eff = *opts
	}
	eff = eff.withDefaults()
	var primary string
	var extras []string
	override := strings.TrimSpace(c.EntityHoldAction)
	var reqFormOverride bool
	if c.RequireFormRender != nil {
		reqFormOverride = *c.RequireFormRender
	}
	if len(c.Paths) > 0 {
		primary = c.Paths[0]
		extras = c.Paths[1:]
	} else {
		primary = strings.TrimSpace(os.Getenv("POLICY_PATH"))
		if override == "" {
			override = strings.TrimSpace(os.Getenv("EXTPROC_ENTITY_HOLD_ACTION"))
		}
		if c.RequireFormRender == nil {
			if rawRFR := strings.TrimSpace(os.Getenv("EXTPROC_REQUIRE_FORM_RENDER")); rawRFR != "" {
				parsed, err := strconv.ParseBool(rawRFR)
				if err != nil {
					return fmt.Errorf("parse EXTPROC_REQUIRE_FORM_RENDER: %w", err)
				}
				reqFormOverride = parsed
			}
		}
		if rawExtras := strings.TrimSpace(os.Getenv("EXTRA_POLICY_PATHS")); rawExtras != "" {
			for p := range strings.SplitSeq(rawExtras, ",") {
				if trimmed := strings.TrimSpace(p); trimmed != "" {
					extras = append(extras, trimmed)
				}
			}
		}
	}
	policies, err := LoadPolicies(primary, extras, override, reqFormOverride, eff.resolveDefaultPolicyPath())
	if err != nil {
		return err
	}
	envSalt, err := secretfile.Read("EXTPROC_HASH_SALT")
	if err != nil {
		return err
	}
	envSalt = strings.TrimSpace(envSalt)
	for _, pol := range policies {
		effSalt := pol.Session.HashSalt
		if envSalt != "" {
			effSalt = envSalt
		}
		if err := processor.ValidateWeakSigningSecretAgainstSalt(pol, effSalt); err != nil {
			return fmt.Errorf("policy %q: %w", pol.Name, err)
		}
	}
	if c.Inputs.supplied() {
		if len(policies) != 1 {
			return fmt.Errorf("route checks require a single policy, got %d (check each site separately)", len(policies))
		}
		inputs, err := c.Inputs.load()
		if err != nil {
			return err
		}
		terrain, err := processor.MapApplicationTerrain(inputs)
		if err != nil {
			return err
		}
		pol := policies[0]
		report, err := processor.VerifyTerrainDistinguishability(terrain, pol, nil)
		if err != nil {
			return err
		}
		if !report.ZeroOverlap {
			var msg strings.Builder
			fmt.Fprintf(&msg, "policy %q: route collisions=%d", pol.Name, len(report.Collisions))
			const maxShown = 10
			for _, hit := range report.Collisions[:min(maxShown, len(report.Collisions))] {
				fmt.Fprintf(&msg, "\n  %s: %q overlaps %q at %q", hit.MatchKind, hit.RealRoute, hit.DecoyID, hit.DecoyPath)
			}
			if n := len(report.Collisions) - maxShown; n > 0 {
				fmt.Fprintf(&msg, "\n  ... %d more", n)
			}
			return errors.New(msg.String())
		}
		_, _ = fmt.Fprintf(eff.Stdout, "Route check passed (application routes=%d, decoy paths=%d)\n", report.CheckedRealRoutes, report.CheckedDecoyPaths)
	}
	for _, pol := range policies {
		_, _ = fmt.Fprintf(eff.Stdout, "OK: policy %q (%d hosts, %d protected writes, %d decoys)\n",
			pol.Name, len(pol.Hosts), len(pol.Routing.ProtectedWrites), len(pol.Decoys))
	}
	return nil
}
