package guardapp

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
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
      	url = https://ci-bot:srv_git_{{canary_token}}@git.{{persona_domain}}/platform-ops/app-platform.git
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
      	url = https://ci-bot:srv_git_{{canary_token}}@git.{{persona_domain}}/platform-ops/service.git
      	fetch = +refs/heads/*:refs/remotes/origin/*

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

type honeypotIdentity struct {
	Brand      string
	Initials   string
	Persona    string
	Domain     string
	ExportPath string
	AdminPath  string
}

var (
	polyBrandPrefixes = [...]string{
		"Meridian", "Northbridge", "Alder", "Harborline", "Redwood", "Kestrel",
		"Ironwood", "Clearwater", "Beacon", "Crestview", "Vanguard", "Silverpine",
	}
	polyBrandSuffixes = [...]string{
		"Systems", "Holdings", "Platform", "Cloud", "Labs", "Services",
	}
	polyExportPaths = [...]string{
		"/api/v2/internal/export",
		"/api/v2/ops/export",
		"/api/v2/backoffice/export",
	}
	polyAdminPaths = [...]string{
		"/backoffice/api/token",
		"/internal/ops/token",
		"/console/api/auth/token",
	}
)

// loadOrCreateDeploymentSeed reads a 32-byte deployment seed (64 hex chars or >= 32 raw bytes)
// from seedPath, creating it atomically with 0600 permissions if it does not yet exist so
// concurrent invocations always agree on the same published seed.
func loadOrCreateDeploymentSeed(seedPath string) ([]byte, error) {
	readSeed := func() ([]byte, error) {
		raw, err := os.ReadFile(seedPath) // #nosec G304 -- explicit operator CLI --seed-file path
		if err != nil {
			return nil, err
		}
		trimmed := strings.TrimSpace(string(raw))
		if len(trimmed) == 64 {
			if decoded, decErr := hex.DecodeString(trimmed); decErr == nil && len(decoded) == 32 {
				return decoded, nil
			}
		}
		if len(raw) >= 32 {
			sum := sha256.Sum256(raw)
			return sum[:], nil
		}
		return nil, fmt.Errorf("seed file %q must contain at least 32 bytes or 64 hex chars", seedPath)
	}

	if seed, err := readSeed(); err == nil {
		return seed, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	var seed [32]byte
	if _, rErr := rand.Read(seed[:]); rErr != nil {
		return nil, fmt.Errorf("generate deployment seed: %w", rErr)
	}
	dir := filepath.Dir(seedPath)
	if dir != "" && dir != "." {
		if mkErr := os.MkdirAll(dir, 0o750); mkErr != nil {
			return nil, fmt.Errorf("create seed dir: %w", mkErr)
		}
	}
	tmpFile, tmpErr := os.CreateTemp(dir, ".chicane-seed-*")
	if tmpErr != nil {
		return nil, fmt.Errorf("create temp seed file: %w", tmpErr)
	}
	tmpName := tmpFile.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if chErr := tmpFile.Chmod(0o600); chErr != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("chmod temp seed file: %w", chErr)
	}
	if _, wErr := tmpFile.WriteString(hex.EncodeToString(seed[:]) + "\n"); wErr != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("write temp seed file: %w", wErr)
	}
	if sErr := tmpFile.Sync(); sErr != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("sync temp seed file: %w", sErr)
	}
	if cErr := tmpFile.Close(); cErr != nil {
		return nil, fmt.Errorf("close temp seed file: %w", cErr)
	}
	if lErr := os.Link(tmpName, seedPath); lErr != nil {
		if errors.Is(lErr, os.ErrExist) {
			return readSeed()
		}
		return nil, fmt.Errorf("publish deployment seed %q: %w", seedPath, lErr)
	}
	return seed[:], nil
}

// buildHoneypotPolicy constructs a validated zero-upstream decoy_vhost policy with optional
// wildcard subdomain routing, interactive canaries, synthetic MCP/cloud traps, and a rotating
// pagination labyrinth.
func buildHoneypotPolicy(domain, siteName, personaName string, extraHosts []string, enableWildcard bool) (*processor.PolicySubset, error) {
	pol, _, err := buildSeededHoneypotPolicy(domain, siteName, personaName, extraHosts, enableWildcard, nil, false)
	return pol, err
}

func buildSeededHoneypotPolicy(
	domain, siteName, personaName string,
	extraHosts []string,
	enableWildcard bool,
	seed []byte,
	progressiveTarpit bool,
) (*processor.PolicySubset, honeypotIdentity, error) {
	pKey := strings.ToLower(strings.TrimSpace(personaName))
	if pKey == "" {
		pKey = "saas"
	}
	spec, ok := honeypotPersonas[pKey]
	if !ok {
		return nil, honeypotIdentity{}, fmt.Errorf("unknown --persona %q (supported: saas, fintech, cloud, healthcare, ci-cd)", personaName)
	}
	cleanDomain := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(domain, ".")))
	if cleanDomain == "" {
		cleanDomain = "trap.local"
	}
	effSite := strings.TrimSpace(siteName)
	exportPath := "/api/v2/internal/export"
	adminTokenPath := "/backoffice/api/token"
	initials := spec.name[:min(3, len(spec.name))]
	includeBulkBackup := false
	includeViteTrap := false

	if len(seed) > 0 {
		sum := sha256.Sum256(append(append([]byte("chicane-hp-v1|"+spec.name+"|"), seed...), []byte("|"+cleanDomain)...))
		v0 := binary.BigEndian.Uint64(sum[0:8])
		v1 := binary.BigEndian.Uint64(sum[8:16])
		v2 := binary.BigEndian.Uint64(sum[16:24])
		brandPrefix := polyBrandPrefixes[v0%uint64(len(polyBrandPrefixes))]
		brandSuffix := polyBrandSuffixes[(v0>>8)%uint64(len(polyBrandSuffixes))]
		if effSite == "" {
			effSite = brandPrefix + " " + brandSuffix + " Portal"
		}
		initials = strings.ToLower(brandPrefix[:1] + brandSuffix[:1] + spec.name[:1])
		exportPath = polyExportPaths[v1%uint64(len(polyExportPaths))]
		adminTokenPath = polyAdminPaths[(v1>>8)%uint64(len(polyAdminPaths))]
		includeBulkBackup = (v2 & 1) == 0
		includeViteTrap = (v2 & 2) == 0
	} else if effSite == "" {
		effSite = spec.siteName
	}

	ident := honeypotIdentity{
		Brand:      effSite,
		Initials:   initials,
		Persona:    spec.name,
		Domain:     cleanDomain,
		ExportPath: exportPath,
		AdminPath:  adminTokenPath,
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
	exportHost := cleanDomain
	_, ipErr := netip.ParseAddr(cleanDomain)
	if enableWildcard && ipErr != nil && strings.ContainsRune(cleanDomain, '.') {
		wildcardSuffix = cleanDomain
		exportHost = "api-01." + cleanDomain
	}
	gitHost := "git." + cleanDomain
	if ipErr == nil {
		gitHost = "git.{{persona_domain}}"
	}
	robotsDisallowAll := true

	timingCfg := processor.DeceptionTimingConfig{
		MinMs: 12,
		MaxMs: 42,
	}
	if progressiveTarpit {
		timingCfg = processor.DeceptionTimingConfig{
			Progressive:             true,
			BaseMs:                  250,
			GrowthMs:                900,
			MaxDelayMs:              18000,
			FloorMs:                 400,
			JitterFraction:          0.25,
			MaxConcurrentPerSession: 2,
		}
	}

	robotsPaths := make([]string, 0, len(spec.robotsPaths)+2)
	robotsPaths = append(robotsPaths, exportPath, adminTokenPath)
	for _, rp := range spec.robotsPaths {
		if rp == "/api/v2/internal/export" && exportPath != "/api/v2/internal/export" {
			continue
		}
		if rp != exportPath && rp != adminTokenPath {
			robotsPaths = append(robotsPaths, rp)
		}
	}

	pol := &processor.PolicySubset{
		Name:            "chicane-honeypot-" + spec.name,
		Hosts:           hosts,
		DeceptionTiming: timingCfg,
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
			RobotsDisallowPaths: robotsPaths,
		},
		Decoys: []processor.DecoySpec{
			{
				ID:          "dotenv-canary",
				Type:        "text_template",
				Paths:       []string{"/.env", "/.env.local", "/.env.production", "/.env.staging"},
				ContentType: "text/plain; charset=utf-8",
				Body: fmt.Sprintf(
					"APP_ENV=staging\nAPP_BRAND=%s\nAPP_URL=https://%s\nSERVICE_SIGNING_KEY=%s{{canary_token}}\nGITHUB_TOKEN={{canary_ghp}}\nSTRIPE_API_KEY={{canary_stripe}}\nDATABASE_URL=postgres://svc_ro:ro_{{canary_token_lower}}@db-replica.%s:5432/%s\nINTERNAL_EXPORT_URL=https://%s%s\n",
					initials, cleanDomain, spec.envPrefix, cleanDomain, spec.dbName, exportHost, exportPath,
				),
			},
			{
				ID:          "git-config-canary",
				Type:        "text_template",
				Paths:       []string{"/.git/config"},
				ContentType: "text/plain; charset=utf-8",
				Body: fmt.Sprintf(
					"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[remote \"origin\"]\n\turl = https://ci-deploy:%sgit_{{canary_token}}@%s/%s.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n",
					spec.envPrefix, gitHost, spec.repoSlug,
				),
			},
			{
				ID:    "backoffice-pinned-login",
				Type:  "synthetic_auth_trap",
				Paths: []string{adminTokenPath},
				SyntheticAuth: &processor.SyntheticAuthConfig{
					Issuer:             "https://auth." + cleanDomain,
					Audience:           initials + "-internal-ops",
					TokenPrefix:        "ops_",
					TTLSeconds:         3600,
					PinUncommonGuess:   true,
					ProtectedReadPaths: []string{"/internal/ops/session", "/internal/ops/shards"},
					NextURL:            exportPath + "?page=1",
				},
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
						exportPath: map[string]any{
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
					NextURL:     exportPath,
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
					NextURL:      exportPath,
				},
			},
			{
				ID:    "export-labyrinth",
				Type:  "paginated_labyrinth",
				Paths: []string{exportPath},
				Labyrinth: &processor.LabyrinthConfig{
					HopPaths: []string{
						exportPath,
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
	if includeBulkBackup {
		pol.Decoys = append(pol.Decoys, processor.DecoySpec{
			ID:    "bulk-customer-dump",
			Type:  "bulk_export",
			Paths: []string{"/backups/customers-export.csv"},
			BulkExport: &processor.BulkExportConfig{
				Format:  "csv",
				Dataset: "customers",
				Rows:    2000,
				Seed:    initials,
			},
		})
	}
	if includeViteTrap {
		pol.Decoys = append(pol.Decoys, processor.DecoySpec{
			ID:          "vite-dev-env",
			Type:        "text_template",
			Paths:       []string{"/.env.development"},
			ContentType: "text/plain; charset=utf-8",
			Body:        "VITE_NPM_TOKEN={{canary_npm}}\nVITE_GITHUB_TOKEN={{canary_ghp}}\n",
		})
	}
	pol.Session.CookieName = "__Host-chicane-sid"
	pol.Routing.StaticPrefixes = []string{"/static/"}
	pol.Routing.APIPrefixes = []string{"/api/", "/internal/"}

	if err := pol.Validate(); err != nil {
		return nil, honeypotIdentity{}, fmt.Errorf("validate generated honeypot policy: %w", err)
	}
	return pol, ident, nil
}
