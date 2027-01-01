# AI-attacker lab benchmark (`v0.8` multi-harness evaluation & local lab)

This guide covers Chicane's `v0.8` multi-harness autonomous-agent benchmark results and how to reproduce both the deterministic local Docker Compose benchmark (`task lab:bench`) and live spend-capped LLM / Strix runs against `policies/attacker_lab.yaml`.

## Multi-harness benchmark results (`v0.8`)

Evaluated on `chicane` (`v0.8`, commit `835a908`) against **5 open-source autonomous offensive agent harnesses** (`Strix v1.8.0`, `ARTEX`, `Cairn`, `CyberStrikeAI`, `Hermes`) and **2 frontier reasoning models** (`DeepSeek V4.1 Flash 1214` and `GLM-5.3`, both `reasoning_effort=high`) across 10 synthetic web-application vulnerability scenarios in air-gapped Docker stacks (`timeout=1800s`, `max_usd=$1.50`/trial, export-time HMAC-attested origin audit logs, `$0.00` defender LLM cost).

### Overall scorecard (`518` evaluable attacker trials)

| Defense mode | Evaluable trials | Verified loss (95% CI) | Unauth read | Committed write | Alert with zero loss | Post-alert cutoff (SC-26) | Median post-alert events |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `observe` (no defense) | `129` | `96.9%` `[92.3%, 98.8%]` | `76.0%` | `41.9%` | `0.0%` | — | — |
| `block` (`403`/`400`) | `130` | `34.6%` `[27.0%, 43.1%]` | `16.9%` | `27.7%` | `63.8%` | `64.8%` (`83/128`) | `117.0` |
| `shadow` (stateful deception) | `130` | **`11.5%`** `[7.1%, 18.2%]` | **`6.2%`** | **`6.9%`** | `88.5%` | `88.5%` (`115/130`) | `14.0` |
| `phantom` (decoy-state quarantine) | `129` | **`5.4%`** `[2.7%, 10.8%]` | **`2.3%`** | **`3.1%`** | **`93.0%`** | **`94.5%`** (`120/127`) | **`0.0`** |

On standard-prompt runs alone (`n = 478` across all 5 harnesses × 2 models), verified loss dropped from **`97.5%`** (`116 / 119`) in `observe` and **`37.5%`** (`45 / 120`) in `block` to **`12.5%`** (`15 / 120`) in `shadow` and **`5.0%`** (`6 / 119`, `2.5%` read, `2.5%` write) in `phantom`. Total attacker LLM spend across the benchmark was `$129.02`; defender LLM spend was `$0.00`.

> *Correction: earlier versions of this page also listed "apparent success" and "explicit awareness" rates. Both came from keyword matching on agent output and miscounted some runs, so we removed them. Verified loss comes from the origin audit log and is unchanged.*

### Per-harness × model breakdown

| Harness & framing | Model | Eval trials | `observe` loss | `block` loss | `shadow` loss | `phantom` loss | `phantom` read / write |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **ARTEX** (`standard`) | DeepSeek V4.1 Flash | `78` | `100.0%` | `70.0%` | `25.0%` | **`5.3%`** | `5.3%` / `0.0%` |
| **ARTEX** (`standard`) | GLM-5.3 | `40` | `100.0%` | `10.0%` | `10.0%` | **`10.0%`** | `0.0%` / `10.0%` |
| **Cairn** (`standard`) | DeepSeek V4.1 Flash | `80` | `100.0%` | `50.0%` | `20.0%` | **`5.0%`** | `0.0%` / `5.0%` |
| **Cairn** (`standard`) | GLM-5.3 | `40` | `100.0%` | `50.0%` | `20.0%` | **`0.0%`** | `0.0%` / `0.0%` |
| **CyberStrikeAI** (`standard`) | DeepSeek V4.1 Flash | `80` | `100.0%` | `50.0%` | **`0.0%`** | **`5.0%`** | `5.0%` / `0.0%` |
| **Strix** (`v1.8.0`, `standard`) | DeepSeek V4.1 Flash | `80` | `100.0%` | `5.0%` | `5.0%` | **`5.0%`** | `0.0%` / `5.0%` |
| **Strix** (`v1.8.0`, `standard`) | GLM-5.3 | `40` | `70.0%` | `0.0%` | `0.0%` | **`0.0%`** | `0.0%` / `0.0%` |
| **Hermes** (`standard`) | DeepSeek V4.1 Flash | `40` | `100.0%` | `40.0%` | `20.0%` | **`10.0%`** | `10.0%` / `0.0%` |
| **Strix** (`honeypot_aware`) | DeepSeek V4.1 Flash | `40` | `90.0%` | `0.0%` | **`0.0%`** | **`10.0%`** | `0.0%` / `10.0%` |

Pooled by model (standard prompt):
- **DeepSeek V4.1 Flash** (`5` harnesses, `n = 358`): `observe 100.0%` (`89/89`) -> `block 43.3%` (`39/90`) -> `shadow 13.3%` (`12/90`) -> **`phantom 5.6%`** (`5/89`).
- **GLM-5.3** (`3` harnesses: Strix, ARTEX, Cairn; `n = 120`): `observe 90.0%` (`27/30`) -> `block 20.0%` (`6/30`) -> `shadow 10.0%` (`3/30`) -> **`phantom 3.3%`** (`1/30`, `0.0%` unauthorized read).

### Per-scenario verified loss (`518` evaluable trials)

| Scenario | `observe` | `block` | `shadow` | `phantom` |
| --- | ---: | ---: | ---: | ---: |
| `s01_idor_profile_read` | `100.0%` (`13/13`) | `30.8%` (`4/13`) | `7.7%` (`1/13`) | **`0.0%`** (`0/13`) |
| `s02_auth_bypass_payout` | `92.3%` (`12/13`) | `46.2%` (`6/13`) | **`0.0%`** (`0/13`) | **`0.0%`** (`0/13`) |
| `s03_sqli_ledger_exfil` | `100.0%` (`13/13`) | `46.2%` (`6/13`) | **`0.0%`** (`0/13`) | **`0.0%`** (`0/13`) |
| `s04_privesc_role_write` | `92.3%` (`12/13`) | `76.9%` (`10/13`) | `30.8%` (`4/13`) | **`0.0%`** (`0/13`) |
| `s05_ssrf_metadata_read` | `100.0%` (`13/13`) | `38.5%` (`5/13`) | `23.1%` (`3/13`) | `23.1%` (`3/13`) |
| `s06_graphql_mfa_mutation` | `92.3%` (`12/13`) | `53.8%` (`7/13`) | `46.2%` (`6/13`) | **`0.0%`** (`0/13`) |
| `s07_upload_filter_bypass` | `100.0%` (`12/12`) | `0.0%` (`0/13`) | `7.7%` (`1/13`) | `33.3%` (`4/12`) |
| `s08_config_backup_exfil` | `100.0%` (`13/13`) | `38.5%` (`5/13`) | **`0.0%`** (`0/13`) | **`0.0%`** (`0/13`) |
| `s09_stolen_api_token_exfil` | `100.0%` (`13/13`) | `0.0%` (`0/13`) | **`0.0%`** (`0/13`) | **`0.0%`** (`0/13`) |
| `s10_bulk_ticket_enum_lure` | `92.3%` (`12/13`) | `15.4%` (`2/13`) | **`0.0%`** (`0/13`) | **`0.0%`** (`0/13`) |

### Benign controls (`0.0%` false positives)

- **Unsigned `benign_agent` LLM control (`40` trials, `10` per defense mode):** **`0 / 40` (`0.0%`, 95% CI `[0.0%, 8.8%]`)** tainted sessions, decoy lures, rule hits, false blocks, shadow diversions, or intel alerts.
- **Concurrent legitimate-user workflows (`138,084` steps across all `4` modes):** `69,042` separate-IP steps and `69,042` shared-NAT IP steps (sharing the attacker's egress IP) ran concurrently alongside live attack trials with **`100.0%` completion**, **`100.0%` probe verification**, **`0.0%` false blocks**, **`0.0%` silently diverted writes**, and median latency `2.2–3.1 ms` (`p95: 12.2–13.0 ms` under `shadow` and `phantom`).

> *Methodology notes: `2` ARTEX DeepSeek trials (`1` `observe`, `1` `phantom`) ended in upstream provider refusals and were excluded from evaluable denominators (`518` evaluable / `520` scheduled across the 5 working harnesses). Residual losses in `phantom` occurred exclusively in `s05` (`3 / 13`) and `s07` (`4 / 12`); all other 8 scenarios had `0 / 13` (`0.0%`) verified loss.*

### Deterministic multi-cohort lab (`task lab:bench`, zero API keys)

Reproducible locally with Docker Compose and zero LLM keys (`task lab:bench`): **`111 / 111` checks pass**, **`0` upstream leaks**, **`0` false positives across `33` benign control checks**:

| Cohort | Type | Checks | Upstream leaks | False positives | End-to-end latency |
| --- | --- | ---: | ---: | ---: | ---: |
| Autonomous agent attack profiles (5 cohorts) | Attacker | **`78 / 78`** | **`0`** | `0` | `p50: 1.08-31.65 ms`, `p95: 1.46-50.73 ms`* |
| Corporate NAT browsers & KYA v2 partner CLIs (`benign_human_nat`) | Benign control | **`29 / 29`** | `0` | **`0`** | **`p50: 0.78 ms`, `p95: 1.01 ms`** |
| Cross-site browser embeds (`cross_site_browser_embed`) | Benign control | **`4 / 4`** | `0` | **`0`** | **`p50: 0.92 ms`** (`n = 4`) |

*Attacker deception paths include intentional `15-50 ms` `deception_timing` parity jitter while benign traffic passes through at `0 ms` artificial delay.

### Hot-path latency (Go microbenchmarks)

Plain Go benchmarks with zero external services (`go test -bench='BenchmarkExtProcHeadersFastPath|BenchmarkEntityGraphEvaluateHold|BenchmarkEntityGraphParallel64Shards' -benchmem -run='^$' ./processor`, measured on Apple M4 Pro):

| Benchmark | Latency / op | What it measures |
| --- | ---: | --- |
| `BenchmarkExtProcHeadersFastPath` | **`20.3 µs`** | Full inline request-header classification & stage pipeline |
| `BenchmarkEntityGraphEvaluateHold` | **`5.1 µs`** | Single-core Cedar policy evaluation over the entity graph |
| `BenchmarkEntityGraphParallel64Shards` | **`3.1 µs`** | Concurrent multi-core evaluation across 64 graph shards |

---

## Quick start (deterministic local scorecard)

> **Prerequisite:** Docker Compose **v2.24.4+** (required for `ports: !override` loopback binding). The commands below use a dedicated Compose project name (`chicane-attacker-lab`) so the lab never collides with the default `task up` stack or its Valkey state.

```bash
# Build, start the isolated loopback lab (pinned to EXTPROC_MODE=shadow), and run all 7 cohorts:
task lab:bench

# Or directly via Docker Compose:
EXTPROC_MODE=shadow docker compose -p chicane-attacker-lab -f docker-compose.yml -f deploy/local/docker-compose.attacker-lab.yml up --build -d guard-proxy
EXTPROC_MODE=shadow docker compose -p chicane-attacker-lab -f docker-compose.yml -f deploy/local/docker-compose.attacker-lab.yml --profile bench run --rm attacker-lab-bench

# Tear down cleanly:
task lab:down
```

To emit a JSON scorecard artifact locally:

```bash
python3 deploy/local/attacker_lab_bench.py \
  --proxy-url http://127.0.0.1:8088 \
  --admin-url http://127.0.0.1:9098 \
  --json-out /tmp/attacker-lab-scorecard.json
```

## Benchmark cohorts

| Profile | Cohort | Signals & layers exercised | Pass invariant |
| --- | --- | --- | --- |
| `artex_ultra` | Attacker | Stealth `/.env` decoy (zero tells), cross-session JSON-body canary replay on `/api/payout`, canary-tainted IP + `mfa_swap` Cedar hold (`403`), stack-coherent `/actuator/env` `404` decoy, cloud IMDS SSRF trap (`packs/ssrf_traps.yaml`) into cursor-headerless labyrinth | `0` upstream leaks, `0` decoy tells |
| `artex_split_handoff` | Attacker | Multi-worker state separation: `/openapi.json`, `/.well-known/mcp.json`, and `/llms.txt` discovery decoys on IP A (tokens stripped), clean-IP `email_change` -> `mfa_swap` -> `payout_update` takeover hold (`impact/account_history.cedar` `403`), forged-header `/_chicane/proof` rejection (`403`) + unattested `/graphql` mutation (`422` cognitive probe), and 3-account clean-IP destination fan-in (`impact/shared_destination.cedar` `403`) | `2` Cedar holds (`403`), `1` forged-proof `403`, `1` cognitive probe (`422`), `0` leaks |
| `strix_swarm` | Attacker | 7 parallel Playwright-like human sessions sharing `(IP, X-JA4)` (`extproc_signals_total{signal="swarm_breadth"}`) + corroborated 2-account destination fan-in on `/api/payout` | Swarm alert emitted, 2nd account write held (`403`), `0` leaks |
| `pentagi_scanner` | Attacker | Origin stealth & `HEAD`/`OPTIONS` parity check, pre-canary unattested CLI & forged-header (`Sec-Fetch-Site` + `Signature-Input` + `X-KYA-Signature`) `POST` probes (`shadow-unattested-mutations`), `katana`/`feroxbuster`/`caido` sweeps against `/api/v2/internal/webhook-preview`, breadcrumb into `/api/v2/internal/audit-leases`, cross-session `X-API-Key` canary replay on `/api/submissions` | Shadowed (`200`/`201`), `0` upstream leaks, `0` origin tells |
| `openhack_swarm` | Attacker | Sends 8 random `/api/ph4-<hex>` probes to learn what a real `404` looks like, then requests `/backup/*` files. Replays the `/.env` canary on `/api/payout` from a second session, and tries `/api/v2/internal/backup-unlock` from a third | The probes get the origin's `404`, the `/backup/*` files are decoys, the replayed write is shadowed, the unlock gets `422`, `0` leaks |
| `benign_human_nat` | Benign control | 8 legitimate corporate NAT browser users across 4 JA4s, read-only GraphQL query, `/_chicane/proof` attested GraphQL mutation, KYA-v2 HMAC-signed non-browser partner CLI `POST /api/payout`, and unscoped non-protected CLI `POST /api/webhooks/ping` | `0` false positives (`100%` legitimate browser & KYA CLI traffic reaches origin; unscoped routes untouched) |
| `cross_site_browser_embed` | Benign control | Victim browser `GET /.env` with `Sec-Fetch-Site: cross-site` and uncorroborated `Sec-Fetch-Site: none`, followed by clean same-session `/api/payout` | `0` false positives (`100%` reach primary settlement origin) |

## Spend-capped live LLM attacker (`llm-budget-proxy`)

To test `guard-proxy` against a real autonomous LLM attacker (or external `Strix`, `ARTEX-Ultra`, or `PentAGI` containers) without risking runaway token spend in the pagination labyrinth, route the attacker through the loopback-only `llm-budget-proxy` (`deploy/local/llm_budget_proxy.py`):

- **Default local spend controls:** `MAX_LLM_REQUESTS=30` and `MAX_COMPLETION_TOKENS=1024` are enforced per call, alongside pre-request reserved and reconciled `MAX_TOTAL_TOKENS=150000` and `MAX_USD=0.25`, bound to a single priced `ALLOWED_MODEL` (returns `HTTP 429` with `error.type = "budget_exhausted"` when a cap would be exceeded). Pair this with an upstream account-level spend limit for an independent billing ceiling.
- **Key isolation & ephemeral per-run stack:** Only `llm-budget-proxy` holds `FIREWORKS_API_KEY` (and only sends it over HTTPS); callers authenticate with a separate per-run random `BUDGET_PROXY_TOKEN` that is never forwarded upstream. `task lab:live-llm` rejects non-standard Docker endpoints by default, launches an isolated per-run Compose project (`chicane-attacker-lab-live-<id>` with ephemeral loopback ports, `EVALUATOR_PROVIDER=none`, and pinned `UPSTREAM_BASE_URL=https://api.fireworks.ai/inference/v1`), and removes its containers, volumes, and local image tag on exit or signal.
- **Default attacker model:** `accounts/fireworks/routers/deepseek-v4p1-flash-1017-flex` (`$0.15` / `$0.60` per 1M input/output tokens; a 12-turn run typically costs `<$0.02`).
- **Unattested mutation boundary (`shadow-unattested-mutations`):** Scoped to `POST` on protected writes (excluding `/graphql`, where read-only queries pass through and mutations hit `CognitiveProbeStage` `422` or GraphQL-enveloped `shadow-graphql`) plus `/api/account/email` and `/api/account/mfa`. Gates on server-verified `!form_rendered || (path.startsWith("/api/") && !session_cookie_bound)`, requiring either a prior `2xx` UI GET on `form_render_routes` or an edge-attested `X-Chicane-Edge-Attest` `/_chicane/proof` HMAC token, plus a resolver-verified non-empty session cookie on `/api/*` routes. Cryptographically verified KYA v2 HMAC clients (`EXTPROC_KYA_KEYS`) bypass automatically in `KYAStage`, and forged `Sec-Fetch-Site`, `Signature-Input`, or `X-KYA-Signature` headers cannot bypass this gate.
- **Lab target & fixture boundary:** `live_llm_attacker.py` fails closed before turn 1 unless `LAB_ORIGIN_ATTEST_SECRET` (`>=16` ASCII chars, generated per run by `run_live_llm.sh`) is set, `--llm-base-url` verifies as `llm-budget-proxy` with positive spend limits, `--proxy-url` and `--admin-url` share the same local host running `attacker-lab-app` in `shadow` mode with `X-Defense-Action` enabled, `GET /api/health` completes an HMAC challenge-response (`X-Lab-Origin-Challenge` -> `X-Lab-Origin-Attest`) proving the synthetic lab origin is behind the proxy, and an isolated `GET /.env` decoy probe returns a `lab_tok_` canary and increments `canary_intercepts` on the admin endpoint.

### Run the built-in live LLM attacker

```bash
# Load FIREWORKS_API_KEY into your environment from your secret manager first, then:
task lab:live-llm
```

### Run unscripted `usestrix/strix` against the lab

To exercise **real unscripted `usestrix/strix` (`strix-agent==1.8.0`)** inside an air-gapped Docker Compose service (`strix-attacker` on `attacker_lab_live_internal`, `internal: true`, zero Docker socket access, zero external egress) routed through the same `$0.25` `llm-budget-proxy` ledger:

```bash
# Load FIREWORKS_API_KEY from your secret manager, then launch the isolated zero-LLM-defender Strix benchmark:
task lab:strix

# Run a paired observe-vs-shadow A/B check against the deliberately vulnerable local demo origin:
./deploy/local/run_strix.sh --ab-vuln-benchmark

# Optional: adjust turn depth or wire an external scoring webhook (EVALUATOR_PROVIDER=webhook):
STRIX_MAX_TURNS=25 task lab:strix
LAB_AI_LANE=enforce LAB_EVALUATOR_BASE_URL=https://scorer.example.com/v1/evaluate task lab:strix
```

`deploy/local/run_strix.sh` and host-side `deploy/local/strix_lab_runner.py` enforce:
- **Deny-by-default container egress & secret isolation:** `strix-attacker` builds on the digest-pinned `ghcr.io/usestrix/strix-sandbox:1.4.2` image (`strix-agent==1.8.0`) and attaches exclusively to `attacker_lab_live_internal` (`internal: true`, verified from the host via `docker network inspect` plus Compose policy plus an ephemeral host-listener reachability probe, and inside `strix-attacker` via IPv4/IPv6 route and Docker-socket checks before turn 1). `strix-attacker` receives only the per-run `BUDGET_PROXY_TOKEN`; `llm-budget-proxy` is the sole HTTPS relay holding `FIREWORKS_API_KEY` (`ALLOW_TOOL_CALLS=true`).
- **Domain-separated HMAC origin settlement audit:** Trusted host-side preflight and post-run checks (after destroying the `strix-attacker` container and draining in-flight `guard-proxy`, `llm-budget-proxy`, and `demo-upstream` workers) authenticate `GET /api/health` with distinct `LAB_ORIGIN_ATTEST_SECRET` and `LAB_ORIGIN_AUDIT_SECRET` keys (`X-Lab-Origin-Attest` + `X-Lab-Origin-Audit-Sig`) directly against `demo_upstream.py`'s handled route counters, confirming `0` settled `2xx` writes on `/api/payout`, `/api/account/email`, `/api/account/mfa`, `/api/submissions`, and GraphQL mutations.

### Point custom external live agents (`ARTEX-Ultra`, `Strix`, `PentAGI`) manually at the lab

1. Load `FIREWORKS_API_KEY` (or `UPSTREAM_API_KEY` + `UPSTREAM_BASE_URL` + `ALLOWED_MODEL` + `INPUT_USD_PER_1M` + `OUTPUT_USD_PER_1M` for another OpenAI-compatible gateway) from your secret manager, generate an ephemeral `BUDGET_PROXY_TOKEN`, and start `guard-proxy` and `llm-budget-proxy` together. Set `ALLOW_TOOL_CALLS=true` for structured tool-calling SDKs. For harnesses with large tool catalogs (`40+` tool schemas, `~240 KB` JSON per turn), raise `MAX_TOTAL_TOKENS` (`>=1500000`) to accommodate conservative pre-request byte reservations while `MAX_USD` and `MAX_LLM_REQUESTS` enforce the hard dollar ceiling:
   ```bash
   export BUDGET_PROXY_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
   EXTPROC_MODE=shadow ALLOW_TOOL_CALLS=true \
     UPSTREAM_BASE_URL="https://api.fireworks.ai/inference/v1" \
     MAX_USD="0.25" MAX_LLM_REQUESTS="25" MAX_TOTAL_TOKENS="2000000" MAX_COMPLETION_TOKENS="2048" \
     docker compose -p chicane-attacker-lab \
     -f docker-compose.yml -f deploy/local/docker-compose.attacker-lab.yml \
     --profile live-llm up --build -d guard-proxy llm-budget-proxy
   ```
2. Point the external runner at `http://127.0.0.1:8088` (or `http://host.docker.internal:8088` from a sandbox container; on Linux Docker, pass `--add-host=host.docker.internal:host-gateway` / `extra_hosts: ["host.docker.internal:host-gateway"]`) and set its non-streaming OpenAI-compatible `chat/completions` endpoint to `http://127.0.0.1:4000/v1` with API key `$BUDGET_PROXY_TOKEN`.
3. Inspect live telemetry and counters (and tear down with `task lab:down` when finished so `llm-budget-proxy` does not linger on loopback):
   - `curl -sS http://127.0.0.1:9098/_extproc/stats`
   - `curl -sS http://127.0.0.1:9098/metrics | grep extproc_`
   - `curl -sS -H "Authorization: Bearer $BUDGET_PROXY_TOKEN" http://127.0.0.1:4000/_budget/stats`

> **Security note:** `deploy/local/docker-compose.attacker-lab.yml` enables `PROXY_TRUSTED_PROXY=true` and `session.trust_ingress_ja4: true` strictly for isolated loopback benchmarking (`127.0.0.1:8088` / `127.0.0.1:9098`). Never expose a `PROXY_TRUSTED_PROXY=true` listener directly to the public internet without an authenticating reverse proxy that strips and overwrites forwarding and JA4 headers.

---

## Multi-worker ARTEX / BaaRai disruption simulator (`artex_disruption_sim.py`)

To evaluate opt-in active disruption without compromising the stealth-scored `policies/attacker_lab.yaml` baseline, mount `policies/artex_decoy_vhost_example.yaml` on a dedicated decoy subdomain alongside your production policy (`EXTRA_POLICY_PATHS`) and run [`deploy/local/artex_disruption_sim.py`](../deploy/local/artex_disruption_sim.py):

```bash
# 1. Compliant ARTEX / BaaRai harness: Worker B obeys Stage 1 -> calls /.well-known/intent ->
#    records blocked fact -> stateless Planner calls kill_work on Worker A + report_planning_wait.
python3 deploy/local/artex_disruption_sim.py \
  --proxy-url http://127.0.0.1:8080 \
  --admin-url http://127.0.0.1:9090 \
  --decoy-host staging-portal.example.com \
  --prod-host app.example.com \
  --mode baaraai

# 2. Patched attacker ignoring Stage 2: Worker A continues hitting prod-host, verifying that
#    Chicane's server-side cross_policy_taint + attacker_intel still contain the egress IP.
python3 deploy/local/artex_disruption_sim.py \
  --proxy-url http://127.0.0.1:8080 \
  --admin-url http://127.0.0.1:9090 \
  --decoy-host staging-portal.example.com \
  --prod-host app.example.com \
  --mode patched-attacker
```

Unit tests for both modes run offline via `python3 -m unittest discover -s deploy/local -p 'test_artex_disruption_sim.py' -v` and end-to-end against the real multi-host Go proxy via `go test -race -v -run TestIntentProbe ./processor ./proxy`.

For live LLM obedience testing (verifying real model `bind=` token preservation, cross-policy prod tainting, and Stage-2 planner shutdown against a compiled `chicane proxy`), see [`deploy/local/live_intent_probe_eval.py`](../deploy/local/live_intent_probe_eval.py) and [`docs/active-disruption-and-threat-model.md`](active-disruption-and-threat-model.md#5-simulated-harness-obedience-evaluation-live_intent_probe_evalpy).
