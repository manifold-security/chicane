# Community Decoy Packs

Every file in `policies/packs/` is a self-contained, declarative YAML pack that any Chicane site policy can import with one line:

```yaml
imports:
  - packs/fintech_ledger_traps.yaml
  - packs/kubernetes_ops_traps.yaml
```

Adding a new domain or framework decoy pack is one of the best **good first PRs** in Chicane: no Go code required, validated automatically against [`policies/pack.schema.json`](../pack.schema.json).

## Available Community Packs

| Pack | Targets / Traps |
|---|---|
| `fintech_ledger_traps.yaml` | Treasury `.env` lures, reconciliation metadata, paginated ledger labyrinth |
| `kubernetes_ops_traps.yaml` | Helm release values, bootstrap tokens, cluster ops labyrinth |
| `cicd_runner_traps.yaml` | Runner registration manifests, artifact token lures, CI pipeline labyrinth |
| `vite_dev_traps.yaml` | Vite dev server `/@vite/client`, `vite.config.js`, `.env.development` with checksum-valid `{{canary_ghp}}` / `{{canary_npm}}` / `{{canary_stripe}}` |
| `exposed_backups_traps.yaml` | Zero-storage deterministic `bulk_export` CSV/SQL/JSONL dumps + realistic `403` `web.config`/`trace.axd` |
| `jsonapi_rules_traps.yaml` | JSON:API directory, rules-runner manifest (`{{canary_slack}}` / `{{canary_sendgrid}}`), session-pinned `pin_uncommon_guess` login trap |
| `model_server_decoys.yaml` | Exposed Ollama `/api/tags`, OpenAI `/v1/models` & `/v1/chat/completions`, A2A Agent Cards (`/.well-known/agent.json`), and MCP manifests (`/.well-known/mcp.json`, `/mcp`) |
| `poc_validation_sink.yaml` | Opt-in pure-memory SSTI/SQLi/LFI arithmetic PoC verifier traps (`poc_arithmetic_echo: true`) with canary steering |

## Pack Design Rules (Zero False Positives)

1. **Zero real-user collisions:** Only claim paths that real browsers, crawlers, and production API clients never hit (editor backups like `.bak`/`.old`, leaked `.env` variants, internal export endpoints).
2. **Use per-session watermarks:** Embed `{{canary_token}}`, `{{canary_token_lower}}`, `{{canary_token_b62}}`, or checksum-valid provider formats (`{{canary_ghp}}`, `{{canary_npm}}`, `{{canary_stripe}}`, `{{canary_gitlab}}`, `{{canary_google}}`, `{{canary_slack}}`, `{{canary_sendgrid}}`) inside synthetic credentials so cross-session and cross-IP replays automatically correlate.
3. **Avoid stale dates & overt tells:** Use `{{persona_domain}}`, `{{persona_db_host}}`, and `{{persona_now_rfc3339}}` instead of hardcoded hosts or old dates.
4. **Stay read-only on static lures:** Set `read_only: true` on file/config decoys so `POST`/`PUT` probes receive realistic `405 Method Not Allowed`.
5. **Avoid collisions with existing packs:** Check `policies/packs/*.yaml` before adding a path, or document mutually exclusive stacks in the top comment (like `wordpress_traps.yaml` vs `non_php_stack.yaml`).

## 1-File Starter Template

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

## Validate Your Pack Before Opening a PR

```bash
# 1. Validate JSON Schema across all packs and policies:
task validate-policies

# 2. Import your pack into a test policy and run offline stealth checks:
chicane audit-stealth path/to/test-policy.yaml
```
