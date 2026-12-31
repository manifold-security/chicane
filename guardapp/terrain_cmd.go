package guardapp

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/manifold-security/chicane/processor"
)

type routeInputs struct {
	OpenAPI    *string  `name:"openapi" help:"Path to an OpenAPI 3.x or Swagger 2.0 spec file (JSON or YAML)."`
	RoutesFile *string  `name:"routes" help:"Path to a newline-delimited route manifest file (METHOD /path or /path)."`
	Route      []string `name:"route" help:"Explicit application route (e.g. 'POST /api/v1/payouts'; repeatable)."`
}

type scaffoldPolicyCmd struct {
	Inputs      routeInputs `embed:""`
	Avoid       []string    `name:"avoid" help:"Additional path or prefix that generated decoys must never collide with (repeatable)."`
	Hosts       []string    `name:"host" help:"Application hostname(s) to bind in the policy (repeatable; defaults to OpenAPI servers host)."`
	PolicyName  string      `name:"policy-name" help:"Explicit YAML policy name override."`
	ServiceName string      `name:"service-name" help:"Explicit service name override."`
	IncludeMCP  bool        `name:"include-mcp" default:"true" negatable:"" help:"Include a chained synthetic_mcp_trap endpoint alongside auth, verification gate, and labyrinth decoys."`
	Format      string      `name:"format" default:"yaml" help:"Output format: yaml or json (json includes terrain map, distinguishability report, and policy YAML)."`
	Out         string      `name:"out" help:"Output file path (writes to stdout when omitted)."`
}

func (r routeInputs) supplied() bool {
	return r.OpenAPI != nil || r.RoutesFile != nil || len(r.Route) != 0
}

func (r routeInputs) load() (processor.TerrainMapOptions, error) {
	var inputs processor.TerrainMapOptions
	if !r.supplied() {
		return inputs, errors.New("specify at least one of --openapi, --routes, or --route")
	}
	if r.OpenAPI != nil {
		raw, err := readBoundedInputFile(*r.OpenAPI, "--openapi", processor.MaxTerrainSpecBytes)
		if err != nil {
			return inputs, err
		}
		if len(bytes.TrimSpace(raw)) == 0 {
			return inputs, errors.New("--openapi file is empty")
		}
		inputs.OpenAPIData = raw
	}
	if r.RoutesFile != nil {
		raw, err := readBoundedInputFile(*r.RoutesFile, "--routes", processor.MaxTerrainSpecBytes)
		if err != nil {
			return inputs, err
		}
		if len(bytes.TrimSpace(raw)) == 0 {
			return inputs, errors.New("--routes file is empty")
		}
		inputs.RouteManifest = string(raw)
	}
	inputs.Routes = r.Route
	return inputs, nil
}

func readBoundedInputFile(rawPath, flagName string, maxBytes int64) ([]byte, error) {
	absPath, err := filepath.Abs(rawPath)
	if err != nil || slices.Contains(strings.Split(filepath.ToSlash(absPath), "/"), "..") {
		return nil, fmt.Errorf("invalid %s path %q", flagName, rawPath)
	}
	f, err := os.Open(absPath) // #nosec G304 -- explicit operator CLI input path resolved to clean absolute path
	if err != nil {
		return nil, fmt.Errorf("read %s %q: %w", flagName, rawPath, err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s %q: %w", flagName, rawPath, err)
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("%s %q exceeds maximum size of %d bytes", flagName, rawPath, maxBytes)
	}
	return raw, nil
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

	inputs, err := c.Inputs.load()
	if err != nil {
		return err
	}
	inputs.Hosts, inputs.PolicyName, inputs.ServiceName = c.Hosts, c.PolicyName, c.ServiceName
	yamlBytes, res, err := processor.ScaffoldPolicyYAML(processor.TerrainScaffoldOptions{
		TerrainMapOptions: inputs,
		AvoidPaths:        c.Avoid,
		IncludeMCP:        c.IncludeMCP,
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
