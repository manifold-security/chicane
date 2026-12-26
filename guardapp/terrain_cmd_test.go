package guardapp

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/manifold-security/chicane/processor"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestScaffoldPolicyCLI(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	dir := t.TempDir()
	specPath := filepath.Join(dir, "openapi.yaml")
	must.NoError(os.WriteFile(specPath, []byte(`
openapi: 3.1.0
info:
  title: Acme Billing
  version: 1.0.0
servers:
  - url: https://billing.acme.example/api/v1
paths:
  /health:
    get: {}
  /invoices:
    get: {}
    post: {}
  /invoices/{id}:
    delete: {}
`), 0o600))

	outYAML := filepath.Join(dir, "billing.yaml")
	var stdout bytes.Buffer
	err := Run([]string{
		"scaffold-policy",
		"--openapi", specPath,
		"--out", outYAML,
	}, &stdout, Options{})
	must.NoError(err)
	is.Contains(stdout.String(), "zero_overlap=true")

	loaded, err := processor.LoadPolicy(outYAML)
	must.NoError(err)
	is.Equal("acme-billing", loaded.Name)
	is.Equal([]string{"billing.acme.example"}, loaded.Hosts)
	is.Len(loaded.Routing.ProtectedWrites, 2)

	// JSON output mode returns the terrain map, distinguishability report, and YAML text.
	var jsonOut bytes.Buffer
	err = Run([]string{
		"scaffold-policy",
		"--route", "GET /",
		"--route", "POST /api/v1/transfers",
		"--service-name", "Transfers",
		"--format", "json",
	}, &jsonOut, Options{})
	must.NoError(err)
	var res processor.TerrainScaffoldResult
	must.NoError(json.Unmarshal(jsonOut.Bytes(), &res))
	is.True(res.Distinguishability.ZeroOverlap)
	is.NotEmpty(res.PolicyYAML)

	// Missing all inputs fails cleanly.
	var errBuf bytes.Buffer
	err = Run([]string{"scaffold-policy"}, &errBuf, Options{})
	must.Error(err)
	is.Contains(err.Error(), "specify at least one of --openapi, --routes, or --route")

	// Oversized input file is rejected cleanly by the bounded reader.
	bigPath := filepath.Join(dir, "oversized.txt")
	f, createErr := os.Create(bigPath)
	must.NoError(createErr)
	must.NoError(f.Truncate(processor.MaxTerrainSpecBytes + 16))
	must.NoError(f.Close())
	err = Run([]string{"scaffold-policy", "--routes", bigPath}, &errBuf, Options{})
	must.Error(err)
	is.Contains(err.Error(), "exceeds maximum size")
}
