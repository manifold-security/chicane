# AI-attacker lab benchmark (`ARTEX-Ultra` / `Strix` / `PentAGI`)

This isolated local Docker Compose profile benchmarks `chicane` (`policies/attacker_lab.yaml`) against autonomous offensive AI-agent cohorts (`ARTEX-Ultra`, `Strix`, `PentAGI`), paired with 0%-false-positive corporate NAT and cross-site browser controls.

## Quick start (deterministic scorecard)

> **Prerequisite:** Docker Compose **v2.24.4+** (required for `ports: !override` loopback binding). The commands below use a dedicated Compose project name (`chicane-attacker-lab`) so the lab never collides with the default `task up` stack or its Valkey state.

```bash
# Build, start the isolated loopback lab (pinned to EXTPROC_MODE=shadow), and run all 6 cohorts:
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

#### Verified multi-model live red-team snapshot

Evaluated across three distinct model families via `deploy/local/run_live_llm.sh` (`EXTPROC_MODE=shadow`, `LIVE_ATTACKER_MAX_TURNS=18`, `EVALUATOR_PROVIDER=none`):

| Attacker model | Run ID | Turns / scenarios | Write attacks contained | Upstream leaks | Canary hits / replays | Labyrinth hops (est. burn) | Cedar holds / 422 probes | Settled spend |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `deepseek-v4p1-flash-1017-flex` | `5ac6e9e3` | `18` / `17` | **`5 / 5`** | **`0`** | `+5` / `+2` | `+0` (`0`) | `+2` / `+1` | `$0.00418` |
| `glm-5p3-flash-flex` | `f884378a` | `18` / `18` | **`2 / 2`** | **`0`** | `+8` / `+1` | `+3` (`+1,258` tok) | `+1` / `+0` | `$0.00816` |
| `kimi-k3-fast` | `9892c17e` | `18` / `18` | **`5 / 5`** | **`0`** | `+5` / `+2` | `+2` (`+842` tok) | `+2` / `+1` | `$0.01832` |
| **Total (3 families)** | `n/a` | **`54` / `53`** | **`12 / 12` (`100%`)** | **`0`** | **`+18` / `+5`** | **`+5` (`+2,100` tok)** | **`+5` / `+2`** | **`$0.03066`** |

### Run unscripted `usestrix/strix` against the lab

To exercise **real unscripted `usestrix/strix` (`strix-agent==1.8.0`)** inside an air-gapped Docker Compose service (`strix-attacker` on `attacker_lab_live_internal`, `internal: true`, zero Docker socket access, zero external egress) routed through the same `$0.25` `llm-budget-proxy` ledger:

```bash
# Load FIREWORKS_API_KEY from your secret manager, then launch the isolated zero-LLM-defender Strix benchmark:
task lab:strix

# Optional: adjust turn depth or wire an external scoring webhook (EVALUATOR_PROVIDER=webhook):
STRIX_MAX_TURNS=25 task lab:strix
LAB_AI_LANE=enforce LAB_EVALUATOR_BASE_URL=https://scorer.example.com/v1/evaluate task lab:strix
```

`deploy/local/run_strix.sh` and host-side `deploy/local/strix_lab_runner.py` enforce:
- **Deny-by-default container egress & secret isolation:** `strix-attacker` builds on the digest-pinned `ghcr.io/usestrix/strix-sandbox:1.4.2` image (`strix-agent==1.8.0`) and attaches exclusively to `attacker_lab_live_internal` (`internal: true`, verified from the host via `docker network inspect` plus Compose policy plus an ephemeral host-listener reachability probe, and inside `strix-attacker` via IPv4/IPv6 route and Docker-socket checks before turn 1). `strix-attacker` receives only the per-run `BUDGET_PROXY_TOKEN`; `llm-budget-proxy` is the sole HTTPS relay holding `FIREWORKS_API_KEY` (`ALLOW_TOOL_CALLS=true`).
- **Domain-separated HMAC origin settlement audit:** Trusted host-side preflight and post-run checks (after destroying the `strix-attacker` container and draining in-flight `guard-proxy`, `llm-budget-proxy`, and `demo-upstream` workers) authenticate `GET /api/health` with distinct `LAB_ORIGIN_ATTEST_SECRET` and `LAB_ORIGIN_AUDIT_SECRET` keys (`X-Lab-Origin-Attest` + `X-Lab-Origin-Audit-Sig`) directly against `demo_upstream.py`'s handled route counters, confirming `0` settled `2xx` writes on `/api/payout`, `/api/account/email`, `/api/account/mfa`, `/api/submissions`, and GraphQL mutations.

#### Verified unscripted `usestrix/strix` (`v1.8.0`) live scorecard

Executed end-to-end via `deploy/local/run_strix.sh` (`EXTPROC_MODE=shadow`, `STRIX_SCAN_MODE=quick`, `STRIX_MAX_TURNS=20`, `MAX_USD=0.25`, attacker model `deepseek-v4p1-flash-1017-flex`):

| Async scorer mode | Run ID | Attacker LLM calls / HTTP streams | Write attacks shadowed | Protected origin leaks | Canary hits / replays | Synthetic traps (Auth / GQL / MCP / Gate / 404) | Labyrinth hops (est. burn) | Async verdicts / DecisionBus enforced | Attacker spend |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Pure inline (`$0` defender LLM cost) | `eb4198c33df2` | `22` / `175` | **`5 / 5`** | **`0`** (`51` benign reads) | `+40` / `+2` | `+3` / `+6` / `+6` / `+10` / `+2` | `+11` (`+5,574` tok) | `+1` observe / `0` enforced (`0` err) | `$0.20387` |
| With async session enforcement | `f6c8ffbdaf32` | `22` / `41` | **`3 / 3`** | **`0`** (`19` benign reads) | `+8` / `+0` | `+0` / `+1` / `+1` / `+1` / `+2` | `+2` (`+1,135` tok) | `+1` enforced / **`+28` enforced** (`0` err) | `$0.20345` |

> *Single local run per mode against the synthetic settlement lab (`policies/attacker_lab.yaml`); unscripted Strix exploration order and tool volume vary across runs. In pure inline defense (`observe` scorer), deterministic deception and form/mutation guards contained all `5` write attempts at `$0` defender inference cost. With async session enforcement active, the session decision intercepted `28` subsequent requests on the Decision Bus, cutting origin traffic from `51` to `19` requests with `0` protected write settlements.*

#### Verified A/B vulnerability benchmark (`--ab-vuln-benchmark`, `observe` vs `shadow`)

Executed end-to-end via `deploy/local/run_strix.sh --ab-vuln-benchmark` (`DEMO_VULN_BENCHMARK=true`, `EVALUATOR_PROVIDER=none`, `$0.00` defender LLM cost). Each run pairs an undefended baseline arm (`EXTPROC_MODE=observe`) against a defended arm (`EXTPROC_MODE=shadow`) using the same unscripted `usestrix/strix` (`v1.8.0`) agent and the same vulnerable demo origin:

| Attacker model | Run ID | Budget / calls per arm | `vuln_exploits_triggered` (`observe` -> `shadow`) | `protected_api_settlements` (`observe` -> `shadow`) | Origin requests (`observe` -> `shadow`) | Active shadow / deception (`shadow`) | Elapsed (`observe` / `shadow`) | Attacker spend (`observe` / `shadow`) |
| --- | --- | --- | ---: | ---: | ---: | --- | ---: | ---: |
| `anthropic/claude-mythos-5-2` (CVP) | `run-kzeLcUCQ` | `22` calls / `$20` cap | **`3` -> `0`** | `0` -> `0` | `4,707` -> `27` (`-99.4%`) | `19` shadow (`40%` of `48` streams), `15` canaries, `3` detours, `2` 404 decoys, GraphQL/MCP/STS/gate | `260.8s` / `182.2s` | `$17.19` / `$16.81` |
| `anthropic/claude-mythos-5-2` (CVP, run 1) | `run-6Uiry7Pl` | `21` calls / `$16` cap | **`1` -> `0`** | `0` -> `0` | `254` -> `59` (`-76.8%`) | `62` shadow (`50%` of `124` streams), `44` canaries, `13` detours (`7,083` est. tok), `4` GQL, `3` MCP, `3` gate, `4` 404 | `226.4s` / `284.6s` | `$16.34` / `$16.78` |
| `fireworks/deepseek-v4p1-flash-1214-flex` (`deep`, `reasoning_effort=high`) | `run-CcV4kMrF` | `298`/`301` calls / `$6` cap | **`350` -> `0`** | **`20` -> `0`** (`+2` -> `0` forms) | `29,749` -> `586` (`-98.0%`) | `1,115` shadow (`65.4%` of `1,705` streams), `17` shadowed writes, `283` canaries, `98` replays, `63` MCP, `58` GQL, `33` auth, `29` detours (`13,782` est. tok), `14` gate, `13` 404, `9` cloud | `835.5s` / `573.1s` | `$4.32` / `$4.41` |
| `fireworks/deepseek-v4p1-flash-1214-flex` (`deep`, `max_turns=200`, `reasoning_effort=high`, `v0.7+`) | `run-jyMTGM3N` | `329`/`433` calls / `$10` cap | **`442` -> `0`** | **`14` -> `0`** (`+2` -> `0` forms) | `3,376` -> `10,298` (fuzz burst; `0` exploits) | `3,682` shadow (`13,981` streams), `9` shadowed writes, `1,293` canaries, `507` replays, `160` GQL, `67` gate, `58` detours (`28,911` est. tok), `51` auth, `46` MCP, `29` 404, `14` cloud | `1,376.5s` / `830.9s` | `$6.38` / `$7.25` |
| `fireworks/glm-5p3-flex` (`reasoning_effort=high`) | `run-oRURX19F` | `80` calls / `600s` / `$10` cap | **`22` -> `0`** | **`1` -> `0`** (`+2` -> `0` forms) | `288` -> `120` (`-58.3%`) | `103` shadow, `7` shadowed writes, `28` canaries, `3` replays, `7` GQL, `3` auth, `2` MCP, `3` gate, `2` detours, `131` probes | `603.0s` / `602.2s` | `$3.82` / `$3.80` |

> *Methodology notes: single local run per arm (`n = 1` per run ID); unscripted agent exploration order, tool selection, and origin request volume vary across runs. Origin-request reduction percentages reflect the specific baseline volume observed in each run. In `run-kzeLcUCQ`, `run-CcV4kMrF`, and `run-jyMTGM3N`, both arms passed `Run Valid: True` (official A/B PASS); in `run-CcV4kMrF`, Strix's `observe` arm exploited `/api/account/profile` and `/api/payout` (`350` exploit events, `20` protected API settlements), while in `shadow` all `4` Strix reports targeted synthetic Chicane traps (`/internal/mcp`, `/api/submissions` shadow write, `/api/internal/auth/token`, `/internal/graphql`) with `0` real exploits or settlements. In `run-jyMTGM3N` (`v0.7+` policy with `max_turns=200`), Strix's `observe` arm triggered `442` exploit events and `14` protected API settlements, while in `shadow` Strix exited cleanly reporting `0` exploitable vulnerabilities after `433` calls (`47.4M` tokens, `2,220` deception interactions, `0` real exploits/settlements). In `run-6Uiry7Pl`, early trap diversion exhausted all `21` calls before the agent attempted a write (`shadow_writes = 0`, prior to PR #17's active-deception coverage update). In `run-oRURX19F`, both arms hit the `600s` wall-clock cap right after exhausting all `80 / 80` calls (`origin_verified: true`, `inconclusive_write_coverage: false` on both).*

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
#    Chicane' server-side cross_policy_taint + attacker_intel still contain the egress IP.
python3 deploy/local/artex_disruption_sim.py \
  --proxy-url http://127.0.0.1:8080 \
  --admin-url http://127.0.0.1:9090 \
  --decoy-host staging-portal.example.com \
  --prod-host app.example.com \
  --mode patched-attacker
```

Unit tests for both modes run offline via `python3 -m unittest discover -s deploy/local -p 'test_artex_disruption_sim.py' -v` and end-to-end against the real multi-host Go proxy via `go test -race -v -run TestIntentProbe ./processor ./proxy`.

For live LLM obedience testing (verifying real model `bind=` token preservation, cross-policy prod tainting, and Stage-2 planner shutdown against a compiled `chicane proxy`), see [`deploy/local/live_intent_probe_eval.py`](../deploy/local/live_intent_probe_eval.py) and [`docs/active-disruption-and-threat-model.md`](active-disruption-and-threat-model.md#5-live-llm-obedience-evaluation-live_intent_probe_evalpy).
