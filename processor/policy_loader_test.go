package processor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadPolicyYAMLAndPackImports(t *testing.T) {
	t.Parallel()

	t.Run("production site policies merge shared packs cleanly", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			file               string
			wantName           string
			wantSiteStaticPref string
			wantSiteDecoyID    string
		}{
			{
				file:               "../policies/saas_scanner_site.yaml",
				wantName:           "saas-scanner-example",
				wantSiteStaticPref: "/manifest-logo",
				wantSiteDecoyID:    "skills-dump-labyrinth",
			},
			{
				file:               "../policies/marketing_site.yaml",
				wantName:           "marketing-site-example",
				wantSiteStaticPref: "/incident-ledger/",
				wantSiteDecoyID:    "batch-export-labyrinth",
			},
		} {
			pol, err := LoadPolicy(tc.file)
			require.NoError(t, err, tc.file)
			assert.Equal(t, tc.wantName, pol.Name)
			// Merged from packs/nextjs_static.yaml + site static_prefixes
			assert.Contains(t, pol.Routing.StaticPrefixes, "/_next/")
			assert.Contains(t, pol.Routing.StaticPrefixes, "/static/")
			assert.Contains(t, pol.Routing.StaticPrefixes, tc.wantSiteStaticPref)

			// Merged from packs/common_scanner_traps.yaml + site decoys
			decoyIDs := make([]string, 0, len(pol.Decoys))
			for _, d := range pol.Decoys {
				decoyIDs = append(decoyIDs, d.ID)
			}
			assert.Contains(t, decoyIDs, "git-head-leak")
			assert.Contains(t, decoyIDs, "cms-scanner-trap")
			assert.Contains(t, decoyIDs, tc.wantSiteDecoyID)
		}
	})

	t.Run("rejects json policy files", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		p := filepath.Join(dir, "legacy.json")
		require.NoError(t, os.WriteFile(p, []byte(`{"name":"x","session":{"cookie_name":"s"},"decoys":[{"id":"a","type":"text_template","paths":["/.env"],"body":"hi"}]}`), 0o600))

		_, err := LoadPolicy(p)
		require.Error(t, err)
		assert.Contains(t, err.Error(), ".yaml or .yml")
	})

	t.Run("supports comments, multiline literal blocks, nested packs, and diamond DAG imports", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		packsDir := filepath.Join(dir, "packs")
		require.NoError(t, os.MkdirAll(packsDir, 0o750))

		require.NoError(t, os.WriteFile(filepath.Join(packsDir, "base.yaml"), []byte(`
# Base shared pack imported by both pack_a and pack_b (diamond DAG)
routing:
  static_prefixes:
    - /_next/
evaluator_rubrics:
  - Detect credential harvesting on dotfile traps
decoys:
  - id: base-git-head
    type: text_template
    paths: ["/.git/HEAD"]
    body: |
      ref: refs/heads/main
`), 0o600))

		require.NoError(t, os.WriteFile(filepath.Join(packsDir, "pack_a.yaml"), []byte(`
imports:
  - base.yaml
routing:
  static_prefixes:
    - /_next/
    - /static/
decoys:
  - id: pack-a-trap
    type: text_template
    paths: ["/wp-login.php"]
    body: "login"
`), 0o600))

		require.NoError(t, os.WriteFile(filepath.Join(packsDir, "pack_b.yaml"), []byte(`
imports:
  - base.yaml
evaluator_rubrics:
  - Detect credential harvesting on dotfile traps
  - Detect automated form submission bypass
`), 0o600))

		sitePath := filepath.Join(dir, "site.yaml")
		require.NoError(t, os.WriteFile(sitePath, []byte(`
name: diamond-demo
imports:
  - packs/pack_a.yaml
  - packs/pack_b.yaml
session:
  cookie_name: sid
routing:
  static_prefixes:
    - /custom/
decoys:
  - id: site-dotenv
    type: text_template
    paths: ["/.env"]
    body: |
      APP_ENV=prod
      TOKEN=tok_{{canary_token}}
`), 0o600))

		pol, err := LoadPolicy(sitePath)
		require.NoError(t, err)
		assert.Equal(t, []string{"/_next/", "/static/", "/custom/"}, pol.Routing.StaticPrefixes)
		assert.Equal(t, []string{
			"Detect credential harvesting on dotfile traps",
			"Detect automated form submission bypass",
		}, pol.EvaluatorRubrics)
		require.Len(t, pol.Decoys, 3)
		assert.Equal(t, "base-git-head", pol.Decoys[0].ID)
		assert.Equal(t, "pack-a-trap", pol.Decoys[1].ID)
		assert.Equal(t, "site-dotenv", pol.Decoys[2].ID)
		assert.Equal(t, "APP_ENV=prod\nTOKEN=tok_{{canary_token}}\n", pol.Decoys[2].Body)
	})

	t.Run("rejects duplicate YAML keys", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		p := filepath.Join(dir, "dup.yaml")
		require.NoError(t, os.WriteFile(p, []byte(`
name: first
name: second
session:
  cookie_name: sid
decoys:
  - id: d1
    type: text_template
    paths: ["/.env"]
    body: "ok"
`), 0o600))

		_, err := LoadPolicy(p)
		require.Error(t, err)
	})

	t.Run("rejects cyclic imports and self imports", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		packsDir := filepath.Join(dir, "packs")
		require.NoError(t, os.MkdirAll(packsDir, 0o750))

		require.NoError(t, os.WriteFile(filepath.Join(packsDir, "a.yaml"), []byte("imports:\n  - b.yaml\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(packsDir, "b.yaml"), []byte("imports:\n  - a.yaml\n"), 0o600))
		sitePath := filepath.Join(dir, "site.yaml")
		require.NoError(t, os.WriteFile(sitePath, []byte(`
name: cyclic
imports:
  - packs/a.yaml
session:
  cookie_name: sid
`), 0o600))

		_, err := LoadPolicy(sitePath)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "cyclic")

		selfPath := filepath.Join(dir, "self.yaml")
		require.NoError(t, os.WriteFile(selfPath, []byte(`
name: self
imports:
  - self.yaml
session:
  cookie_name: sid
`), 0o600))
		_, err = LoadPolicy(selfPath)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "cyclic")
	})

	t.Run("rejects path traversal and symlink escapes in imports", func(t *testing.T) {
		t.Parallel()
		parent := t.TempDir()
		outsidePack := filepath.Join(parent, "outside.yaml")
		require.NoError(t, os.WriteFile(outsidePack, []byte("routing:\n  static_prefixes: [/_next/]\n"), 0o600))

		policyDir := filepath.Join(parent, "policies")
		packsDir := filepath.Join(policyDir, "packs")
		require.NoError(t, os.MkdirAll(packsDir, 0o750))
		require.NoError(t, os.Symlink(outsidePack, filepath.Join(packsDir, "escape_link.yaml")))

		for name, imp := range map[string]string{
			"dotdot":   "../outside.yaml",
			"absolute": outsidePack,
			"symlink":  "packs/escape_link.yaml",
		} {
			p := filepath.Join(policyDir, name+".yaml")
			require.NoError(t, os.WriteFile(p, []byte("name: "+name+"\nimports:\n  - "+imp+"\nsession:\n  cookie_name: sid\ndecoys:\n  - id: d1\n    type: text_template\n    paths: ['/.env']\n    body: hi\n"), 0o600))
			_, err := LoadPolicy(p)
			require.Error(t, err, "expected error for %s import %q", name, imp)
		}
	})

	t.Run("rejects unknown site-only fields inside imported packs", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		packsDir := filepath.Join(dir, "packs")
		require.NoError(t, os.MkdirAll(packsDir, 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(packsDir, "bad_pack.yaml"), []byte("hosts:\n  - evil.example.com\n"), 0o600))

		sitePath := filepath.Join(dir, "site.yaml")
		require.NoError(t, os.WriteFile(sitePath, []byte(`
name: bad-pack-test
imports:
  - packs/bad_pack.yaml
session:
  cookie_name: sid
decoys:
  - id: d1
    type: text_template
    paths: ["/.env"]
    body: "ok"
`), 0o600))

		_, err := LoadPolicy(sitePath)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unknown field")
	})

	t.Run("rejects duplicate decoy ID across imported pack and site policy", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		packsDir := filepath.Join(dir, "packs")
		require.NoError(t, os.MkdirAll(packsDir, 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(packsDir, "trap.yaml"), []byte(`
decoys:
  - id: dup-trap
    type: text_template
    paths: ["/.git/HEAD"]
    body: "ref: refs/heads/main\n"
`), 0o600))

		sitePath := filepath.Join(dir, "site.yaml")
		require.NoError(t, os.WriteFile(sitePath, []byte(`
name: dup-id-site
imports:
  - packs/trap.yaml
session:
  cookie_name: sid
decoys:
  - id: dup-trap
    type: text_template
    paths: ["/.env"]
    body: "A=1\n"
`), 0o600))

		_, err := LoadPolicy(sitePath)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "duplicate decoy id")
	})

	t.Run("rejects multi-document YAML in site policy and packs", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		p := filepath.Join(dir, "multi.yaml")
		require.NoError(t, os.WriteFile(p, []byte(`
name: first-doc
session:
  cookie_name: sid
decoys:
  - id: d1
    type: text_template
    paths: ["/.env"]
    body: ok
---
name: second-doc
`), 0o600))
		_, err := LoadPolicy(p)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "multiple YAML documents")
	})

	t.Run("rejects case-mismatched pack keys", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		packsDir := filepath.Join(dir, "packs")
		require.NoError(t, os.MkdirAll(packsDir, 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(packsDir, "wrong_case.yaml"), []byte("Imports:\n  - other.yaml\n"), 0o600))
		sitePath := filepath.Join(dir, "site.yaml")
		require.NoError(t, os.WriteFile(sitePath, []byte(`
name: wrong-case
imports:
  - packs/wrong_case.yaml
session:
  cookie_name: sid
decoys:
  - id: d1
    type: text_template
    paths: ["/.env"]
    body: ok
`), 0o600))
		_, err := LoadPolicy(sitePath)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unknown field")
	})

	t.Run("enforces depth limit regardless of diamond import order", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		packsDir := filepath.Join(dir, "packs")
		require.NoError(t, os.MkdirAll(packsDir, 0o750))
		require.NoError(t, os.WriteFile(filepath.Join(packsDir, "leaf.yaml"), []byte("routing:\n  static_prefixes: [/_next/]\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(packsDir, "a.yaml"), []byte("imports: [leaf.yaml]\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(packsDir, "d.yaml"), []byte("imports: [a.yaml]\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(packsDir, "c.yaml"), []byte("imports: [d.yaml]\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(packsDir, "b.yaml"), []byte("imports: [c.yaml]\n"), 0o600))

		// Importing `a` before `b` creates chain b(1)->c(2)->d(3)->a(4)->leaf(5) > maxPolicyImportDepth(4).
		sitePath := filepath.Join(dir, "site.yaml")
		require.NoError(t, os.WriteFile(sitePath, []byte(`
name: deep-diamond
imports:
  - packs/a.yaml
  - packs/b.yaml
session:
  cookie_name: sid
decoys:
  - id: d1
    type: text_template
    paths: ["/.env"]
    body: ok
`), 0o600))
		_, err := LoadPolicy(sitePath)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "depth")
	})

	t.Run("rejects empty static_prefixes, empty form_render_routes, and colliding decoy paths", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		cases := []struct {
			name    string
			content string
			wantErr string
		}{
			{
				name: "empty_static",
				content: `
name: empty-static
session: { cookie_name: sid }
routing:
  static_prefixes: [""]
decoys:
  - id: d1
    type: text_template
    paths: ["/.env"]
    body: ok
`,
				wantErr: "routing.static_prefixes",
			},
			{
				name: "empty_form_route",
				content: `
name: empty-form
session: { cookie_name: sid }
routing:
  form_render_routes: [""]
decoys:
  - id: d1
    type: text_template
    paths: ["/.env"]
    body: ok
`,
				wantErr: "routing.form_render_routes",
			},
			{
				name: "colliding_template_path",
				content: `
name: collide-template
session: { cookie_name: sid }
decoys:
  - id: d1
    type: text_template
    paths: ["/.env"]
    body: one
  - id: d2
    type: json_template
    paths: ["/.env"]
    json: { a: 1 }
`,
				wantErr: "collides with decoy",
			},
			{
				name: "static_prefix_shadows_decoy",
				content: `
name: shadowed-decoy
session: { cookie_name: sid }
routing:
  static_prefixes: ["/static/"]
decoys:
  - id: d1
    type: text_template
    paths: ["/static/secret.env"]
    body: one
`,
				wantErr: "shadowed by routing.static_prefixes",
			},
			{
				name: "typo_top_level_key",
				content: `
name: typo-imports
import:
  - packs/nextjs_static.yaml
session: { cookie_name: sid }
decoys:
  - id: d1
    type: text_template
    paths: ["/.env"]
    body: one
`,
				wantErr: "unknown field",
			},
			{
				name: "non_string_yaml_key",
				content: `
name: numeric-key
session: { cookie_name: sid }
decoys:
  - id: d1
    type: json_template
    paths: ["/openapi.json"]
    json:
      responses:
        200:
          description: ok
`,
				wantErr: "must be a string",
			},
			{
				name: "read_only_false_on_stateful_shadow_crud",
				content: `
name: bad-readonly-type
session: { cookie_name: sid }
decoys:
  - id: d1
    type: stateful_shadow_crud
    read_only: false
    paths: ["/api/payout"]
`,
				wantErr: "read_only is only valid for text_template, json_template, or bulk_export",
			},
			{
				name: "non_canonical_read_only_case",
				content: `
name: bad-readonly-case
session: { cookie_name: sid }
decoys:
  - id: d1
    type: text_template
    Read_Only: true
    paths: ["/.env"]
    body: hi
`,
				wantErr: `unknown key "Read_Only"`,
			},
			{
				name: "billion_laughs_alias_bomb",
				content: `
name: alias-bomb
session: { cookie_name: sid }
decoys:
  - id: d1
    type: json_template
    paths: ["/openapi.json"]
    json:
      a: &a ["lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol"]
      b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]
      c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b]
      d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c]
      e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d]
      f: &f [*e, *e, *e, *e, *e, *e, *e, *e, *e]
`,
				wantErr: "expanded node count exceeds",
			},
		}
		for _, tc := range cases {
			p := filepath.Join(dir, tc.name+".yaml")
			require.NoError(t, os.WriteFile(p, []byte(tc.content), 0o600))
			_, err := LoadPolicy(p)
			require.Error(t, err, tc.name)
			assert.Contains(t, err.Error(), tc.wantErr)
		}
	})
}

func TestLoadPolicyStructuredRubricsAndValidation(t *testing.T) {
	t.Parallel()

	for _, rel := range []string{"../policies/marketing_site.yaml", "../policies/saas_scanner_site.yaml"} {
		pol, err := LoadPolicy(rel)
		require.NoError(t, err, rel)
		require.Len(t, pol.StructuredRubrics, 4, rel)
		assert.Equal(t, "noul", pol.StructuredRubrics["mutation_chain_risk"].Type)
		assert.NotEmpty(t, pol.StructuredRubrics["mutation_chain_risk"].Instructions)
		assert.Equal(t, "choice", pol.StructuredRubrics["actor_archetype"].Type)
		assert.Contains(t, pol.StructuredRubrics["actor_archetype"].Criteria, "llm_agent_campaign")
	}

	dir := t.TempDir()
	basePrefix := "name: rubric-test\nsession:\n  cookie_name: sid\ndecoys:\n  - id: d1\n    type: text_template\n    paths: ['/.env']\n    body: ok\n"
	threeFactual := "structured_rubrics:\n  mutation_chain_risk:\n    type: noul\n    instructions: check m\n  automated_repair_or_probe:\n    type: noul\n    instructions: check a\n  cross_account_campaign:\n    type: noul\n    instructions: check c\n"
	invalidCases := []struct {
		name    string
		suffix  string
		wantErr string
	}{
		{
			name:    "null_structured_rubrics",
			suffix:  "structured_rubrics: null\n",
			wantErr: "structured_rubrics must be an object, not null",
		},
		{
			name:    "partial_structured_rubrics_missing_factual",
			suffix:  "structured_rubrics:\n  mutation_chain_risk:\n    type: noul\n    instructions: check m\n",
			wantErr: `structured_rubrics must include "automated_repair_or_probe"`,
		},
		{
			name:    "unknown_rubric_key",
			suffix:  threeFactual + "  typo_risk:\n    type: noul\n    instructions: check risk\n",
			wantErr: "structured_rubrics.typo_risk is not supported",
		},
		{
			name:    "unknown_nested_field",
			suffix:  "structured_rubrics:\n  mutation_chain_risk:\n    type: noul\n    instructions: check risk\n    extra: bad\n",
			wantErr: `unknown field "extra"`,
		},
		{
			name:    "criteria_on_noul",
			suffix:  "structured_rubrics:\n  mutation_chain_risk:\n    type: noul\n    instructions: check risk\n    criteria:\n      a: x\n      llm_agent_campaign: y\n  automated_repair_or_probe:\n    type: noul\n    instructions: check a\n  cross_account_campaign:\n    type: noul\n    instructions: check c\n",
			wantErr: "must not define criteria",
		},
		{
			name:    "empty_criteria_on_noul",
			suffix:  "structured_rubrics:\n  mutation_chain_risk:\n    type: noul\n    instructions: check risk\n    criteria: {}\n  automated_repair_or_probe:\n    type: noul\n    instructions: check a\n  cross_account_campaign:\n    type: noul\n    instructions: check c\n",
			wantErr: "must not define criteria",
		},
		{
			name:    "omitted_criteria_on_choice",
			suffix:  threeFactual + "  actor_archetype:\n    type: choice\n    instructions: pick actor\n",
			wantErr: "structured_rubrics.actor_archetype.criteria is required",
		},
		{
			name:    "empty_criteria_on_choice",
			suffix:  threeFactual + "  actor_archetype:\n    type: choice\n    instructions: pick actor\n    criteria: {}\n",
			wantErr: "structured_rubrics.actor_archetype.criteria is required",
		},
		{
			name:    "choice_missing_llm_agent_campaign",
			suffix:  threeFactual + "  actor_archetype:\n    type: choice\n    instructions: pick actor\n    criteria:\n      normal_or_hard_negative_human: normal\n      classic_script_bot: script\n",
			wantErr: `must include "llm_agent_campaign"`,
		},
		{
			name:    "choice_unsupported_label",
			suffix:  threeFactual + "  actor_archetype:\n    type: choice\n    instructions: pick actor\n    criteria:\n      normal_or_hard_negative_human: normal\n      classic_script_bot: script\n      llm_agent_campaign: agent\n      llm agent campaign: dup\n",
			wantErr: "is not supported",
		},
		{
			name:    "empty_instructions",
			suffix:  "structured_rubrics:\n  mutation_chain_risk:\n    type: noul\n    instructions: \"   \"\n  automated_repair_or_probe:\n    type: noul\n    instructions: check a\n  cross_account_campaign:\n    type: noul\n    instructions: check c\n",
			wantErr: "structured_rubrics.mutation_chain_risk.instructions is required",
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".yaml")
			require.NoError(t, os.WriteFile(p, []byte(basePrefix+tc.suffix), 0o600))
			_, err := LoadPolicy(p)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}

	// 3,000 multibyte runes (6,000 UTF-8 bytes) must pass the 4,096-character limit matching JSON Schema maxLength.
	multibytePath := filepath.Join(dir, "multibyte_ok.yaml")
	multibyteYAML := basePrefix + "structured_rubrics:\n  mutation_chain_risk:\n    type: noul\n    instructions: " + strings.Repeat("é", 3000) + "\n  automated_repair_or_probe:\n    type: noul\n    instructions: check a\n  cross_account_campaign:\n    type: noul\n    instructions: check c\n"
	require.NoError(t, os.WriteFile(multibytePath, []byte(multibyteYAML), 0o600))
	mbPol, err := LoadPolicy(multibytePath)
	require.NoError(t, err)
	assert.Len(t, []rune(mbPol.StructuredRubrics["mutation_chain_risk"].Instructions), 3000)
}
