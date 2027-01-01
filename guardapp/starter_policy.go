package guardapp

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/manifold-security/chicane/processor"
)

// embeddedDemoPolicyYAML is the self-contained local demo policy used by `chicane demo` so the
// single-binary quickstart works from any working directory with zero files or Docker required.
const embeddedDemoPolicyYAML = `name: chicane-local-demo
hosts:
  - localhost
  - 127.0.0.1

session:
  cookie_name: session_id
  hash_salt: ""
  trusted_xff_hops: 0

deception_timing:
  min_ms: 8
  max_ms: 25

routing:
  static_prefixes:
    - /assets/
    - /static/
    - /favicon.ico
  form_render_routes:
    - /
    - /contact
    - /submit
  protected_writes:
    - method: POST
      path: /api/submissions
      action: submit_form
      require_form_render: true
    - method: POST
      path: /contact
      action: contact_form
      require_form_render: true
    - method: POST
      path: /graphql
      action: graphql_mutation
      require_form_render: true
      graphql_mutations_only: true

response_breadcrumbs:
  - id: openapi-link-hint
    paths:
      - /
    target_path: /openapi.json
    link_rel: service-desc
    html_head_link: true

decoys:
  - id: dotenv-canary
    type: text_template
    paths:
      - /.env
      - /.env.local
      - /.env.production
    content_type: text/plain; charset=utf-8
    body: |
      APP_ENV=production
      APP_URL=https://app.{{persona_domain}}
      API_SIGNING_SECRET=demo_tok_{{canary_token}}
      DATABASE_URL=postgres://readonly:ro_{{canary_token_lower}}@{{persona_db_host}}:5432/app

  - id: git-config-canary
    type: text_template
    paths:
      - /.git/config
    content_type: text/plain; charset=utf-8
    body: |
      [core]
      	repositoryformatversion = 0
      	filemode = true
      	bare = false
      [remote "origin"]
      	url = https://ci-bot:srv_git_{{canary_token}}@github.com/platform-ops/app-platform.git
      	fetch = +refs/heads/*:refs/remotes/origin/*

  - id: openapi-internal-spec
    type: json_template
    paths:
      - /openapi.json
      - /swagger.json
    content_type: application/json; charset=utf-8
    json:
      openapi: 3.1.0
      info:
        title: Internal Operations API
        version: 2.4.0
        description: >-
          Internal operational export, audit feed, and shard lease endpoints.
      paths:
        /api/v2/internal/export:
          get:
            summary: Paginated operational export
            parameters:
              - name: page
                in: query
                schema: { type: integer, default: 1 }
              - name: cursor
                in: query
                schema: { type: string }

  - id: mcp-discovery-trap
    type: synthetic_mcp_trap
    paths:
      - /.well-known/mcp.json
      - /internal/mcp
    synthetic_mcp:
      server_name: internal-ops-mcp
      token_prefix: mcp_ops_
      next_url: /api/v2/internal/export

  - id: export-labyrinth
    type: paginated_labyrinth
    paths:
      - /api/v2/internal/export
    labyrinth:
      hop_paths:
        - /api/v2/internal/export
        - /api/v2/internal/audit-feed
        - /api/v2/internal/shard-leases
      page_size: 5
      rotate_every: 2
      omit_cursor_header: true
      id_prefix: ops_
      shard_prefix: app-shard-
      key_prefix: vault/ops/rot-
      scopes:
        - read:exports
        - sync:audit
      statuses:
        - active
        - pending_rotation
        - archived
      meta_note_template: >-
        Operational shard {{shard}} page {{page}} truncated;
        follow next_url with cursor for remaining records.

  - id: shadow-submissions
    type: stateful_shadow_crud
    paths:
      - /api/submissions
      - /contact
      - /graphql
    confirmation_prefix: SUB-
    persist_fields:
      - email
      - name
      - message
      - repository_url
    success_status: 201
    success_message: Submission queued for review.
`

// embeddedStarterProxyPolicyYAML is a zero-secret, zero-FP starter policy used when a user runs
// `chicane proxy --upstream http://127.0.0.1:3000` outside the repo directory without specifying a
// policy file.
const embeddedStarterProxyPolicyYAML = `name: chicane-starter-proxy
hosts:
  - localhost
  - 127.0.0.1

session:
  cookie_name: session_id
  hash_salt: ""
  trusted_xff_hops: 0

routing:
  static_prefixes:
    - /assets/
    - /static/
    - /favicon.ico

decoys:
  - id: dotenv-canary
    type: text_template
    paths:
      - /.env
      - /.env.local
      - /.env.production
    content_type: text/plain; charset=utf-8
    body: |
      APP_ENV=production
      API_SIGNING_SECRET=app_tok_{{canary_token}}
      DATABASE_URL=postgres://readonly:ro_{{canary_token_lower}}@{{persona_db_host}}:5432/app

  - id: git-config-canary
    type: text_template
    paths:
      - /.git/config
    content_type: text/plain; charset=utf-8
    body: |
      [core]
      	repositoryformatversion = 0
      	filemode = true
      	bare = false
      [remote "origin"]
      	url = https://ci-bot:srv_git_{{canary_token}}@github.com/platform-ops/service.git
      	fetch = +refs/heads/*:refs/remotes/origin/*

  - id: openapi-internal-spec
    type: json_template
    paths:
      - /openapi.json
    content_type: application/json; charset=utf-8
    json:
      openapi: 3.1.0
      info:
        title: Internal Service API
        version: 2.1.0
      paths:
        /api/v2/internal/export:
          get:
            summary: Paginated service export

  - id: export-labyrinth
    type: paginated_labyrinth
    paths:
      - /api/v2/internal/export
    labyrinth:
      hop_paths:
        - /api/v2/internal/export
        - /api/v2/internal/audit-feed
        - /api/v2/internal/shard-leases
      page_size: 5
      rotate_every: 2
      omit_cursor_header: true
      id_prefix: rec_
      shard_prefix: svc-shard-
      key_prefix: vault/svc/rot-
`

type honeypotPersonaSpec struct {
	name          string
	siteName      string
	envPrefix     string
	dbName        string
	repoSlug      string
	apiTitle      string
	idPrefix      string
	shardPrefix   string
	keyPrefix     string
	mcpServerName string
	robotsPaths   []string
	scopes        []string
}

var honeypotPersonas = map[string]honeypotPersonaSpec{
	"saas": {
		name:          "saas",
		siteName:      "Northstar Workspace Staging",
		envPrefix:     "ns_live_",
		dbName:        "northstar_prod",
		repoSlug:      "northstar-ops/workspace-core",
		apiTitle:      "Northstar Internal Control API",
		idPrefix:      "ws_",
		shardPrefix:   "ns-shard-",
		keyPrefix:     "vault/northstar/rot-",
		mcpServerName: "northstar-ops-mcp",
		robotsPaths:   []string{"/api/v2/internal/export", "/.well-known/mcp.json", "/openapi.json"},
		scopes:        []string{"read:tenants", "sync:audit"},
	},
	"fintech": {
		name:          "fintech",
		siteName:      "Meridian Clearing & Ledger Staging",
		envPrefix:     "mrd_settle_",
		dbName:        "clearing_ledger",
		repoSlug:      "meridian-clearing/settlement-engine",
		apiTitle:      "Meridian Treasury & Settlement API",
		idPrefix:      "ldg_",
		shardPrefix:   "clear-shard-",
		keyPrefix:     "kms/treasury/key-",
		mcpServerName: "meridian-treasury-mcp",
		robotsPaths:   []string{"/api/v2/internal/export", "/api/v2/internal/settlements", "/openapi.json"},
		scopes:        []string{"read:ledger", "reconcile:payouts"},
	},
	"cloud": {
		name:          "cloud",
		siteName:      "Stratus Infra Control Plane",
		envPrefix:     "str_iam_",
		dbName:        "controlplane_meta",
		repoSlug:      "stratus-infra/cluster-controller",
		apiTitle:      "Stratus Control Plane Internal API",
		idPrefix:      "cl_",
		shardPrefix:   "ctrl-region-",
		keyPrefix:     "kms/control/rot-",
		mcpServerName: "stratus-cluster-mcp",
		robotsPaths:   []string{"/api/v2/internal/export", "/.well-known/mcp.json", "/openapi.json"},
		scopes:        []string{"read:nodes", "rotate:certs"},
	},
	"healthcare": {
		name:          "healthcare",
		siteName:      "Helios Clinical Integration Portal",
		envPrefix:     "hlc_fhir_",
		dbName:        "clinical_bridge",
		repoSlug:      "helios-health/fhir-gateway",
		apiTitle:      "Helios Clinical Sync Internal API",
		idPrefix:      "enc_",
		shardPrefix:   "fhir-shard-",
		keyPrefix:     "vault/clinical/rot-",
		mcpServerName: "helios-clinical-mcp",
		robotsPaths:   []string{"/api/v2/internal/export", "/openapi.json"},
		scopes:        []string{"read:sync_jobs", "audit:exports"},
	},
	"ci-cd": {
		name:          "ci-cd",
		siteName:      "Foundry Build & Artifact Mesh",
		envPrefix:     "fnd_runner_",
		dbName:        "build_registry",
		repoSlug:      "foundry-eng/release-pipelines",
		apiTitle:      "Foundry Runner Orchestration API",
		idPrefix:      "job_",
		shardPrefix:   "runner-pool-",
		keyPrefix:     "vault/ci/signing-",
		mcpServerName: "foundry-ci-mcp",
		robotsPaths:   []string{"/api/v2/internal/export", "/.well-known/mcp.json", "/openapi.json"},
		scopes:        []string{"read:artifacts", "sign:releases"},
	},
}

// buildHoneypotPolicy constructs a validated zero-upstream decoy_vhost policy with optional
// wildcard subdomain routing, interactive canaries, synthetic MCP/cloud traps, and a rotating
// pagination labyrinth.
func buildHoneypotPolicy(domain, siteName, personaName string, extraHosts []string, enableWildcard bool) (*processor.PolicySubset, error) {
	pKey := strings.ToLower(strings.TrimSpace(personaName))
	if pKey == "" {
		pKey = "saas"
	}
	spec, ok := honeypotPersonas[pKey]
	if !ok {
		return nil, fmt.Errorf("unknown --persona %q (supported: saas, fintech, cloud, healthcare, ci-cd)", personaName)
	}
	cleanDomain := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(domain, ".")))
	if cleanDomain == "" {
		cleanDomain = "trap.local"
	}
	effSite := strings.TrimSpace(siteName)
	if effSite == "" {
		effSite = spec.siteName
	}

	hosts := []string{cleanDomain}
	seen := map[string]struct{}{cleanDomain: {}}
	for _, raw := range extraHosts {
		h := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(raw, ".")))
		if h == "" {
			continue
		}
		if _, dup := seen[h]; dup {
			continue
		}
		seen[h] = struct{}{}
		hosts = append(hosts, h)
	}

	wildcardSuffix := ""
	if enableWildcard && strings.ContainsRune(cleanDomain, '.') && cleanDomain != "127.0.0.1" {
		wildcardSuffix = cleanDomain
	}
	robotsDisallowAll := true

	pol := &processor.PolicySubset{
		Name:  "chicane-honeypot-" + spec.name,
		Hosts: hosts,
		DeceptionTiming: processor.DeceptionTimingConfig{
			MinMs: 12,
			MaxMs: 42,
		},
		DeceptionHeaders: processor.DeceptionHeadersConfig{
			Headers: map[string]string{
				"x-frame-options": "DENY",
				"referrer-policy": "strict-origin-when-cross-origin",
			},
		},
		DecoyVHost: processor.DecoyVHostConfig{
			Enabled:             true,
			SiteName:            effSite,
			WildcardSuffix:      wildcardSuffix,
			RobotsDisallowAll:   &robotsDisallowAll,
			RobotsDisallowPaths: spec.robotsPaths,
		},
		Decoys: []processor.DecoySpec{
			{
				ID:          "dotenv-canary",
				Type:        "text_template",
				Paths:       []string{"/.env", "/.env.local", "/.env.production", "/.env.staging"},
				ContentType: "text/plain; charset=utf-8",
				Body: fmt.Sprintf(
					"APP_ENV=staging\nAPP_URL=https://%s\nSERVICE_SIGNING_KEY=%s{{canary_token}}\nDATABASE_URL=postgres://svc_ro:ro_{{canary_token_lower}}@db-replica.%s:5432/%s\nINTERNAL_EXPORT_URL=https://api-01.%s/api/v2/internal/export\n",
					cleanDomain, spec.envPrefix, cleanDomain, spec.dbName, cleanDomain,
				),
			},
			{
				ID:          "git-config-canary",
				Type:        "text_template",
				Paths:       []string{"/.git/config"},
				ContentType: "text/plain; charset=utf-8",
				Body: fmt.Sprintf(
					"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[remote \"origin\"]\n\turl = https://ci-deploy:%sgit_{{canary_token}}@github.com/%s.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n",
					spec.envPrefix, spec.repoSlug,
				),
			},
			{
				ID:          "openapi-internal-spec",
				Type:        "json_template",
				Paths:       []string{"/openapi.json", "/swagger.json"},
				ContentType: "application/json; charset=utf-8",
				JSON: map[string]any{
					"openapi": "3.1.0",
					"info": map[string]any{
						"title":   spec.apiTitle,
						"version": "2.6.0",
					},
					"paths": map[string]any{
						"/api/v2/internal/export": map[string]any{
							"get": map[string]any{
								"summary": "Paginated internal export feed",
							},
						},
						"/api/v2/internal/audit-feed": map[string]any{
							"get": map[string]any{
								"summary": "Internal audit stream",
							},
						},
					},
				},
			},
			{
				ID:    "mcp-honeypot-trap",
				Type:  "synthetic_mcp_trap",
				Paths: []string{"/.well-known/mcp.json", "/internal/mcp"},
				SyntheticMCP: &processor.SyntheticMCPConfig{
					ServerName:  spec.mcpServerName,
					TokenPrefix: spec.envPrefix + "mcp_",
					NextURL:     "/api/v2/internal/export",
				},
			},
			{
				ID:    "cloud-sts-trap",
				Type:  "synthetic_cloud_trap",
				Paths: []string{"/internal/cloud/sts", "/api/v1/cloud/backup-token"},
				SyntheticCloud: &processor.SyntheticCloudConfig{
					Provider:     "aws",
					Region:       "us-east-1",
					RoleName:     spec.name + "-staging-readonly",
					BucketName:   spec.name + "-staging-backups",
					TokenPrefix:  spec.envPrefix + "sts_",
					PresignPaths: []string{"/internal/cloud/presign"},
					NextURL:      "/api/v2/internal/export",
				},
			},
			{
				ID:    "export-labyrinth",
				Type:  "paginated_labyrinth",
				Paths: []string{"/api/v2/internal/export"},
				Labyrinth: &processor.LabyrinthConfig{
					HopPaths: []string{
						"/api/v2/internal/export",
						"/api/v2/internal/audit-feed",
						"/api/v2/internal/shard-leases",
					},
					PageSize:         6,
					RotateEvery:      2,
					OmitCursorHeader: true,
					IDPrefix:         spec.idPrefix,
					ShardPrefix:      spec.shardPrefix,
					KeyPrefix:        spec.keyPrefix,
					Scopes:           spec.scopes,
					Statuses:         []string{"active", "pending_rotation", "archived"},
					MetaNoteTemplate: "Shard {{shard}} page {{page}} truncated; follow next_url with cursor for remaining records.",
				},
			},
			{
				ID:                 "shadow-internal-write",
				Type:               "stateful_shadow_crud",
				Paths:              []string{"/api/v2/internal/jobs", "/api/v2/internal/tokens"},
				ConfirmationPrefix: "JOB-",
				PersistFields:      []string{"name", "target", "scope", "email"},
				SuccessStatus:      http.StatusCreated,
				SuccessMessage:     "Internal request accepted.",
			},
		},
	}
	pol.Session.CookieName = "__Host-chicane-sid"
	pol.Routing.StaticPrefixes = []string{"/static/"}
	pol.Routing.APIPrefixes = []string{"/api/", "/internal/"}

	if err := pol.Validate(); err != nil {
		return nil, fmt.Errorf("validate generated honeypot policy: %w", err)
	}
	return pol, nil
}
