# Community decoy packs

Each file in `policies/packs/` is a self-contained YAML pack. Any Chicane site policy can import one with a single line:

```yaml
imports:
  - packs/fintech_ledger_traps.yaml
  - packs/kubernetes_ops_traps.yaml
```

A new pack for a framework or industry you know is a good first pull request. It needs no Go code, and [`policies/pack.schema.json`](../pack.schema.json) validates it automatically.

## Some of the packs

| Pack | What it fakes |
|---|---|
| `fintech_ledger_traps.yaml` | Treasury `.env` files, reconciliation metadata, an endless ledger |
| `kubernetes_ops_traps.yaml` | Helm release values, bootstrap tokens, an endless cluster-ops listing |
| `cicd_runner_traps.yaml` | Runner registration manifests, artifact tokens, an endless CI pipeline list |
| `vite_dev_traps.yaml` | A Vite dev server: `/@vite/client`, `vite.config.js` and `.env.development`, with checksum-valid `{{canary_ghp}}`, `{{canary_npm}}` and `{{canary_stripe}}` tokens |
| `exposed_backups_traps.yaml` | CSV, SQL and JSONL dumps (`bulk_export`), generated on request and never stored, and realistic `403` pages for `web.config` and `trace.axd` |
| `jsonapi_rules_traps.yaml` | A JSON:API directory, a rules-runner manifest (`{{canary_slack}}`, `{{canary_sendgrid}}`) and a login trap that gives each session the same answer (`pin_uncommon_guess`) |
| `model_server_decoys.yaml` | Ollama `/api/tags`, OpenAI `/v1/models` and `/v1/chat/completions`, an A2A agent card (`/.well-known/agent.json`) with a working `/a2a` endpoint, an MCP registry (`/.well-known/mcp-registry.json`) and MCP endpoints (`/.well-known/mcp.json`, `/mcp`) |
| `poc_validation_sink.yaml` | Endpoints where simple template injection, SQL injection and `/etc/passwd` checks appear to work (`poc_arithmetic_echo: true`). Each response contains a canary token |

## Rules for a good pack

1. Only claim paths that real browsers, crawlers and production API clients never request, such as editor backups (`.bak`, `.old`), leaked `.env` variants and internal export endpoints.
2. Put a per-session token in every fake credential, so that Chicane can link replays across sessions and IPs. Use `{{canary_token}}`, `{{canary_token_lower}}` or `{{canary_token_b62}}`, or a checksum-valid provider format (`{{canary_ghp}}`, `{{canary_npm}}`, `{{canary_stripe}}`, `{{canary_gitlab}}`, `{{canary_google}}`, `{{canary_slack}}`, `{{canary_sendgrid}}`).
3. Use `{{persona_domain}}`, `{{persona_db_host}}` and `{{persona_now_rfc3339}}`. Fixed hosts and old dates give a decoy away. `{{persona_domain}}` comes from the first public hostname under `hosts` in the policy that imports the pack. If there is none, Chicane uses `corp.internal`, which is under a reserved TLD, so test with a real hostname. Avoid made-up names on shared hosts such as GitHub or `vault.azure.net`, where someone else may own them.
4. Set `read_only: true` on file and config decoys, so `POST` and `PUT` get a realistic `405 Method Not Allowed`.
5. Check `policies/packs/*.yaml` before you add a path. If your pack can't be combined with another, say so in the comment at the top, as `wordpress_traps.yaml` does for `non_php_stack.yaml`.

## Start from this file

```yaml
# yaml-language-server: $schema=../pack.schema.json
description: Short summary of what stack or vertical this pack targets.

decoys:
  - id: my-stack-config-backup
    type: text_template
    read_only: true
    paths:
      - /config/internal-secrets.env.bak
    content_type: text/plain; charset=utf-8
    body: |
      APP_HOST={{persona_domain}}
      INTERNAL_API_KEY=stk_live_{{canary_token}}
```

## Check your pack before you open a pull request

```bash
# 1. Validate every pack and policy against the JSON Schema:
task validate-policies

# 2. Import your pack into a test policy and look for signs that give it away:
chicane audit-stealth path/to/test-policy.yaml
```
