package guardapp

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/manifold-security/chicane/processor"
)

type scaffoldPolicyCmd struct {
	OpenAPI     string   `name:"openapi" help:"Path to an OpenAPI 3.x or Swagger 2.0 spec file (JSON or YAML) for Phase 1 terrain mapping."`
	RoutesFile  string   `name:"routes" help:"Path to a newline-delimited route manifest file (METHOD /path or /path) for Phase 1 terrain mapping."`
	Route       []string `name:"route" help:"Explicit application route (e.g. 'POST /api/v1/payouts'; repeatable)."`
	Avoid       []string `name:"avoid" help:"Additional path or prefix that generated decoys must never collide with (repeatable)."`
	Hosts       []string `name:"host" help:"Application hostname(s) to bind in the policy (repeatable; defaults to OpenAPI servers host)."`
	PolicyName  string   `name:"policy-name" help:"Explicit YAML policy name override."`
	ServiceName string   `name:"service-name" help:"Explicit service name override."`
	IncludeMCP  bool     `name:"include-mcp" default:"true" negatable:"" help:"Include a chained synthetic_mcp_trap endpoint alongside auth, verification gate, and labyrinth decoys."`
	Format      string   `name:"format" default:"yaml" help:"Output format: yaml or json (json includes terrain map, distinguishability report, and policy YAML)."`
	Out         string   `name:"out" help:"Output file path (writes to stdout when omitted)."`
}

func (c *scaffoldPolicyCmd) Run(opts *Options) error {
	var eff Options
	if opts != nil {
		eff = *opts
	}
	eff = eff.withDefaults()

	format := strings.ToLower(strings.TrimSpace(cmp.Or(c.Format, "yaml")))
	if format != "yaml" && format != "json" {
		return fmt.Errorf("--format %q must be yaml or json", c.Format)
	}

	var openAPIData []byte
	if p := strings.TrimSpace(c.OpenAPI); p != "" {
		absPath, err := filepath.Abs(p)
		if err != nil || slices.Contains(strings.Split(filepath.ToSlash(absPath), "/"), "..") {
			return fmt.Errorf("invalid --openapi path %q", c.OpenAPI)
		}
		raw, err := os.ReadFile(absPath) // #nosec G304 -- explicit operator CLI input path resolved to clean absolute path
		if err != nil {
			return fmt.Errorf("read --openapi %q: %w", c.OpenAPI, err)
		}
		openAPIData = raw
	}

	var manifest string
	if p := strings.TrimSpace(c.RoutesFile); p != "" {
		absPath, err := filepath.Abs(p)
		if err != nil || slices.Contains(strings.Split(filepath.ToSlash(absPath), "/"), "..") {
			return fmt.Errorf("invalid --routes path %q", c.RoutesFile)
		}
		raw, err := os.ReadFile(absPath) // #nosec G304 -- explicit operator CLI input path resolved to clean absolute path
		if err != nil {
			return fmt.Errorf("read --routes %q: %w", c.RoutesFile, err)
		}
		manifest = string(raw)
	}

	if len(openAPIData) == 0 && strings.TrimSpace(manifest) == "" && len(c.Route) == 0 {
		return errors.New("specify at least one of --openapi, --routes, or --route")
	}

	yamlBytes, res, err := processor.ScaffoldPolicyYAML(processor.TerrainScaffoldOptions{
		TerrainMapOptions: processor.TerrainMapOptions{
			OpenAPIData:   openAPIData,
			RouteManifest: manifest,
			Routes:        c.Route,
			Hosts:         c.Hosts,
			PolicyName:    c.PolicyName,
			ServiceName:   c.ServiceName,
		},
		AvoidPaths: c.Avoid,
		IncludeMCP: c.IncludeMCP,
	})
	if err != nil {
		return err
	}

	var outPayload []byte
	if format == "json" {
		res.PolicyYAML = string(yamlBytes)
		encoded, encErr := json.MarshalIndent(res, "", "  ")
		if encErr != nil {
			return encErr
		}
		encoded = append(encoded, '\n')
		outPayload = encoded
	} else {
		outPayload = yamlBytes
	}

	if outPath := strings.TrimSpace(c.Out); outPath != "" {
		if writeErr := writeOwnerOnlyAtomic(outPath, outPayload); writeErr != nil {
			return fmt.Errorf("write scaffolded policy %q: %w", outPath, writeErr)
		}
		_, _ = fmt.Fprintf(eff.Stdout,
			"Wrote terrain-mapped policy %q (hosts=%v, namespace=%s, real_routes=%d, decoy_paths=%d, zero_overlap=%t, coverage=%d/%d %d%%) to %s\n",
			res.PolicyName, res.Hosts, res.DecoyNamespace,
			res.Distinguishability.CheckedRealRoutes, res.Distinguishability.CheckedDecoyPaths,
			res.Distinguishability.ZeroOverlap, res.CoveredPhases, res.TotalPhases, res.CoveragePercent, outPath)
		return nil
	}
	_, err = eff.Stdout.Write(outPayload)
	return err
}
