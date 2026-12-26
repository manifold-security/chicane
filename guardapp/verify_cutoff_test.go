package guardapp

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVerifyCutoffCommandNISTSC26(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	tmpDir := t.TempDir()
	polPath := filepath.Join(tmpDir, "phantom_sc26.yaml")
	polYAML := `
name: sc26-demo
hosts: [files.example.com]
session:
  cookie_name: sid
  credential_header: authorization
scanner_allowlist:
  cidrs: [203.0.113.50/32]
phantom_origin:
  enabled: true
  site_name: "SC-26 Phantom Portal"
  auto_on_taint: true
  ttl_seconds: 1800
routing:
  protected_writes:
    - method: POST
      path: /api/payout
      action: payout
      require_form_render: false
decoys:
  - id: env-bait
    type: text_template
    paths: [/.env]
    content_type: text/plain; charset=utf-8
    body: "SECRET=tok_{{canary_token_lower}}\n"
  - id: payout-shadow
    type: stateful_shadow_crud
    paths: [/api/payout]
    write_methods: [POST]
    confirmation_prefix: SC26-
`
	must.NoError(os.WriteFile(polPath, []byte(polYAML), 0o600))

	var out bytes.Buffer
	err := Run([]string{"verify-cutoff", "--json", polPath}, &out, Options{})
	must.NoError(err)

	var rep CutoffEvidenceReport
	must.NoError(json.Unmarshal(out.Bytes(), &rep))
	is.Equal("NIST SP 800-53 Rev. 5 SC-26 (Decoys)", rep.Control)
	is.True(rep.Passed)
	is.True(rep.PhantomOriginEnabled)
	is.True(rep.CredentialScopeEnabled)
	is.Equal(1, rep.Observe.AttackerOriginWrites)
	is.Equal(1, rep.Observe.AttackerOriginReads)
	is.Equal(0, rep.Shadow.AttackerOriginWrites)
	is.Equal(0, rep.Shadow.AttackerOriginReads)
	is.Equal(0, rep.Shadow.RotatedIPTokenOriginHits)
	is.True(rep.Shadow.RotatedIPCredentialScoped)
	is.Equal(1, rep.Shadow.RotatedIPControlOriginHits)
	is.True(rep.Shadow.BenignOriginReached)
	is.Equal(0, rep.Shadow.BenignCollateral)
	is.True(rep.Shadow.ScannerAllowlistTested)
	is.True(rep.Shadow.ScannerAllowlistBypassed)
	is.GreaterOrEqual(rep.Shadow.PhantomOriginHits, int64(2))
}

func TestVerifyCutoffAvoidsAllowlistOverlapAndHandlesDecoyVHostTaintTargets(t *testing.T) {
	t.Parallel()
	must := require.New(t)
	is := assert.New(t)

	tmpDir := t.TempDir()
	// 1. Scanner allowlist covering 198.51.100.0/24 must still select clean probe IPs outside it.
	polPath := filepath.Join(tmpDir, "allowlist_overlap.yaml")
	polYAML := `
name: sc26-allowlist-overlap
hosts: [files.example.com]
session:
  cookie_name: sid
scanner_allowlist:
  cidrs: [198.51.100.0/24]
phantom_origin:
  enabled: true
  auto_on_taint: true
decoys:
  - id: env-bait
    type: text_template
    paths: [/.env]
    content_type: text/plain; charset=utf-8
    body: "SECRET=tok_{{canary_token_lower}}\n"
`
	must.NoError(os.WriteFile(polPath, []byte(polYAML), 0o600))
	var out bytes.Buffer
	must.NoError(Run([]string{"verify-cutoff", "--json", polPath}, &out, Options{}))
	var rep CutoffEvidenceReport
	must.NoError(json.Unmarshal(out.Bytes(), &rep))
	is.True(rep.Passed)
	is.True(rep.Shadow.DecoyIntercepted)
	is.True(rep.Shadow.ScannerAllowlistBypassed)

	// 2. Decoy vhost with taint_targets verifies unmatched fallback path without failing NewRouter.
	vhostPath := filepath.Join(tmpDir, "decoy_vhost_secondary.yaml")
	vhostYAML := `
name: ops-decoy-secondary
hosts: [ops.example.com]
session:
  cookie_name: ops_sid
decoy_vhost:
  enabled: true
  site_name: "Ops Decoy"
  cross_policy_taint: true
  taint_targets: [prod-main]
decoys:
  - id: env-bait
    type: text_template
    paths: [/.env]
    content_type: text/plain; charset=utf-8
    body: "SECRET=tok_{{canary_token_lower}}\n"
`
	must.NoError(os.WriteFile(vhostPath, []byte(vhostYAML), 0o600))
	out.Reset()
	must.NoError(Run([]string{"verify-cutoff", "--json", vhostPath}, &out, Options{}))
	var vrep CutoffEvidenceReport
	must.NoError(json.Unmarshal(out.Bytes(), &vrep))
	is.True(vrep.Passed)
	is.Equal("/__sc26_unmatched_vhost_probe__", vrep.DecoyPath)
	is.True(vrep.Shadow.DecoyIntercepted)

	// 3. Interception-only policy with no protected write and no phantom cutoff must NOT report PASS.
	noCutPath := filepath.Join(tmpDir, "no_cutoff.yaml")
	noCutYAML := `
name: sc26-no-cutoff
hosts: [files.example.com]
session:
  cookie_name: sid
decoys:
  - id: env-bait
    type: text_template
    paths: [/.env]
    content_type: text/plain; charset=utf-8
    body: "SECRET=tok_{{canary_token_lower}}\n"
`
	must.NoError(os.WriteFile(noCutPath, []byte(noCutYAML), 0o600))
	out.Reset()
	err := Run([]string{"verify-cutoff", "--json", noCutPath}, &out, Options{})
	must.Error(err)
	var nrep CutoffEvidenceReport
	must.NoError(json.Unmarshal(out.Bytes(), &nrep))
	is.False(nrep.Passed)
}
