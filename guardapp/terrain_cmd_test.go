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

func TestValidatePolicyRoutes(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	spec := filepath.Join(dir, "spec.yaml")
	manifest := filepath.Join(dir, "routes.txt")
	empty := filepath.Join(dir, "empty.txt")
	require.NoError(t, os.WriteFile(spec, []byte(`
openapi: 3.1.0
servers: [{url: https://api.example.org/api/v2}]
paths:
  /internal/{resource}:
    get: {}
`), 0o600))
	require.NoError(t, os.WriteFile(manifest, []byte("# Public routes\nGET /contact\nPOST /api/submissions\n"), 0o600))
	require.NoError(t, os.WriteFile(empty, nil, 0o600))

	const demo = "../policies/local_demo.yaml"
	const marketing = "../policies/marketing_site.yaml"
	for _, tc := range []struct {
		name string
		args []string
		want []string
	}{
		{"exact", []string{"--route", "GET /openapi.json", demo}, []string{"local-demo-app", "exact", "openapi-internal-spec", "GET /openapi.json"}},
		{"partial template", []string{"--route", "POST /{doc}.json", demo}, []string{"template", "/openapi.json", "/swagger.json"}},
		{"base path and hops", []string{"--openapi", spec, "--routes", manifest, "--route", "/openapi.json", demo}, []string{"GET /api/v2/internal/{resource}", "export-labyrinth", "/api/v2/internal/audit-feed", "openapi-internal-spec"}},
		{"import", []string{"--route", "/wp-login.php", marketing}, []string{"cms-scanner-trap"}},
		{"bounded output", []string{"--route", "/{path}", "--route", "/{path}/{file}", "--route", "/{x}/{y}/{z}", marketing}, []string{"...", "more"}},
		{"ambiguous site", []string{"--route", "/", demo, marketing}, []string{"single policy"}},
		{"empty manifest", []string{"--routes", empty, "--route", "/", demo}, []string{"--routes file is empty"}},
		{"empty spec", []string{"--openapi", empty, "--route", "/", demo}, []string{"--openapi file is empty"}},
		{"invalid method", []string{"--route", "BAD /contact", demo}, []string{"unsupported HTTP method"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			err := Run(append([]string{"validate-policy"}, tc.args...), &out, Options{})
			require.Error(t, err)
			for _, want := range tc.want {
				require.ErrorContains(t, err, want)
			}
			assert.Empty(t, out.String())
		})
	}

	// Legitimate protected writes and intentional shadow CRUD paths are allowed.
	var out bytes.Buffer
	require.NoError(t, Run([]string{"validate-policy", "--routes", manifest, "--route", "/docs", "--route", "/help", demo}, &out, Options{}))
	assert.Contains(t, out.String(), "application routes=4")
	assert.Contains(t, out.String(), "OK: policy")
}
