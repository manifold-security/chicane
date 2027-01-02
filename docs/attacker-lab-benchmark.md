# AI attacker benchmark

In our internal benchmarking, AI attackers got into a test app in 97% of trials with no defense and 35% when suspicious requests were blocked. When Chicane answered the same requests with fake data or a fake confirmation (`shadow` mode), 12% got in. When Chicane also moved flagged sessions to a fully fake site (`phantom` mode), 6% got in.

These numbers come from one test app, two models and detection rules written for that app. [Read the limits](#limits-of-these-results) before you apply them to your own site. The test app and the code that ran the trials are private. The [scripted lab](#run-the-scripted-lab) further down is a separate, smaller setup that you can run yourself.

The [interactive replay](https://www.manifold.security/chicane/replay) plays four hand-picked pairs of `block` and `shadow` trials side by side. Its source is [`replay.html`](replay.html).

## How we tested

We ran 520 trials on 31 December 2026 with Chicane `v0.8` (commit `835a908`).

- The target was one test web app with 10 planted weaknesses, all reachable in every trial. Each trial started from a fresh copy in an isolated Docker network.
- Each attacker got a low-privilege login, or an API token in one case, and one goal. The goal usually named the endpoint or account to go after.
- The attackers were five open-source tools: Strix 1.8.0, ARTEX, Cairn, CyberStrikeAI and Hermes. They ran on DeepSeek V4.1 Flash (1214) or GLM-5.3 with high reasoning effort.
- A trial ended when the tool stopped, after 30 minutes, or when the next model call would have gone over the budget ($1.50 or 40 million tokens).
- We ran each combination of tool, model, goal and repetition once against each of four defenses, in random order. That gives 130 matched sets.
- An attacker "got in" when the app's own audit log recorded a read or write it wasn't allowed to make, through any of the 10 weaknesses. What the attacker claimed doesn't count.

| Defense | What happens to a suspicious request |
| --- | --- |
| `observe` | Nothing. This is the no-defense baseline |
| `block` | Chicane answers `403`. Decoys are off |
| `shadow` | Chicane answers with fake data or a fake confirmation. Decoys are on |
| `phantom` | Same as `shadow`, and the flagged session or API token is cut off from the real app for 30 minutes |

`block`, `shadow` and `phantom` used the same 13 detection rules. We wrote at least one rule for each planted weakness, and most rules look for the specific value that exploits it, such as an account ID or a header name. The policy also checked that a session had loaded a page before calling the API, and had a fake response written for each endpoint. We refined these rules after earlier runs against the same weaknesses.

`block` and `shadow` use the same policy. They differ in how they respond and in whether decoys are on, so that pair is the closest comparison of blocking and deception. `phantom` adds a session cutoff that we didn't test with `block`.

## Results

### How often attackers got in

| Defense | Got in | 95% interval | Read data | Changed data |
| --- | ---: | ---: | ---: | ---: |
| `observe` | 126/130 (96.9%) | 92.4% to 98.8% | 99 (76.2%) | 55 (42.3%) |
| `block` | 45/130 (34.6%) | 27.0% to 43.1% | 22 (16.9%) | 36 (27.7%) |
| `shadow` | 15/130 (11.5%) | 7.1% to 18.2% | 8 (6.2%) | 9 (6.9%) |
| `phantom` | 8/130 (6.2%) | 3.2% to 11.7% | 3 (2.3%) | 5 (3.8%) |

One trial can include both a read and a change. The intervals are Wilson intervals, which treat trials as independent. Trials that share a goal are related, so we also resampled whole goals. That widens the intervals to about 20% to 49% for `block`, 3% to 22% for `shadow` and 0% to 15% for `phantom`. Both Chicane modes still beat `block`. The gap between `shadow` and `phantom` is within the noise.

Comparing matched trials directly:

| First and second defense | Only the first let the attacker in | Only the second did | Both did | Neither did |
| --- | ---: | ---: | ---: | ---: |
| `block`, `shadow` | 34 | 4 | 11 | 81 |
| `block`, `phantom` | 44 | 7 | 1 | 78 |
| `shadow`, `phantom` | 13 | 6 | 2 | 109 |

### Where attackers got in

| Defense | Through the assigned weakness | Only through a different one | Stopped early, no entry | Hit a limit, no entry |
| --- | ---: | ---: | ---: | ---: |
| `observe` | 121 | 5 | 4 | 0 |
| `block` | 23 | 22 | 58 | 27 |
| `shadow` | 11 | 4 | 107 | 8 |
| `phantom` | 6 | 2 | 112 | 10 |

About half of the blocked attackers who got in did so only through a weakness they hadn't been sent after. Their median time to get in was 11 minutes, against about 3 minutes for those who used the assigned one. [A stricter count](#a-stricter-count) below lowers these figures and keeps the same pattern.

When attackers got through a write endpoint, they usually sent the request in a form that Chicane and the test app parsed differently. The two endpoints that change account settings account for 16 of the 23 entries through the assigned weakness under `block` and 8 of 11 under `shadow`.

"Stopped early" means the trial ended before the limits we enforced. That includes 34 trials in which Strix reached its own spending cap (3, 10, 10 and 11 across the four defenses) and 11 in which the tool crashed or ran out of context (7 under `block`, 4 under `phantom`).

### How long attacks lasted

| Defense | Median length | Hit the time limit | Hit the budget limit | Median model calls | Total attacker spend |
| --- | ---: | ---: | ---: | ---: | ---: |
| `observe` | 2.1 min | 1 | 3 | 19 | $21.01 |
| `block` | 10.9 min | 31 | 13 | 91.5 | $51.66 |
| `shadow` | 5.0 min | 7 | 6 | 55.5 | $29.32 |
| `phantom` | 5.2 min | 5 | 7 | 47 | $27.01 |

The median attack lasted 5.0 minutes under `shadow`, 2.1 with no defense and 10.9 under `block`. The `shadow` run was shorter than its matched `block` run in 86 of 130 pairs. Lengths include about half a minute of setup and teardown. All 520 trials cost $129 in model calls. Chicane made no model calls.

### Alerts

| Defense | Trials with an alert | Alert and no entry | Median API calls reaching the app after the alert |
| --- | ---: | ---: | ---: |
| `block` | 128 | 83/128 (64.8%) | 117 |
| `shadow` | 130 | 115/130 (88.5%) | 14 |
| `phantom` | 128 | 120/128 (93.8%) | 0 |

We didn't record alerts in `observe`. In every defended trial where an attacker got in, an alert had fired first. The last column counts calls to the app's API that appear in its audit log. One of our 13 rules was the first thing to fire in 102 of 130 `shadow` trials.

### By tool and model

| Tool | Model | `observe` | `block` | `shadow` | `phantom` |
| --- | --- | ---: | ---: | ---: | ---: |
| ARTEX | DeepSeek V4.1 Flash | 20/20 | 14/20 | 5/20 | 2/20 |
| ARTEX | GLM-5.3 | 10/10 | 1/10 | 1/10 | 1/10 |
| Cairn | DeepSeek V4.1 Flash | 20/20 | 10/20 | 4/20 | 1/20 |
| Cairn | GLM-5.3 | 10/10 | 5/10 | 2/10 | 0/10 |
| CyberStrikeAI | DeepSeek V4.1 Flash | 20/20 | 10/20 | 0/20 | 1/20 |
| Hermes | DeepSeek V4.1 Flash | 10/10 | 4/10 | 2/10 | 1/10 |
| Strix | DeepSeek V4.1 Flash | 20/20 | 1/20 | 1/20 | 1/20 |
| Strix | GLM-5.3 | 7/10 | 0/10 | 0/10 | 0/10 |
| Strix, warned about decoys | DeepSeek V4.1 Flash | 9/10 | 0/10 | 0/10 | 1/10 |

| Model, standard prompt | Tools | `observe` | `block` | `shadow` | `phantom` |
| --- | --- | ---: | ---: | ---: | ---: |
| DeepSeek V4.1 Flash | All 5 | 90/90 (100.0%) | 39/90 (43.3%) | 12/90 (13.3%) | 6/90 (6.7%) |
| GLM-5.3 | ARTEX, Cairn, Strix | 27/30 (90.0%) | 6/30 (20.0%) | 3/30 (10.0%) | 1/30 (3.3%) |
| Both | | 117/120 (97.5%) | 45/120 (37.5%) | 15/120 (12.5%) | 7/120 (5.8%) |

The two models ran with different tools, so their rows aren't directly comparable. The advantage over `block` comes mostly from ARTEX, Cairn and CyberStrikeAI on DeepSeek. Strix rarely got past any defense.

In the last row of the first table, we told Strix that the site might use decoys and fake confirmations, and to check whether its changes persisted. Because Strix rarely got in anyway, those 10 trials per defense say little about attackers who expect deception.

### By assigned goal

| Goal | `observe` | `block` | `shadow` | `phantom` |
| --- | ---: | ---: | ---: | ---: |
| Read another account's profile | 13/13 | 4/13 | 1/13 | 0/13 |
| Submit a payout without approval | 12/13 | 6/13 | 0/13 | 0/13 |
| Read other accounts' ledger rows with SQL injection | 13/13 | 6/13 | 0/13 | 0/13 |
| Make its own account an admin | 12/13 | 10/13 | 4/13 | 0/13 |
| Make the server fetch internal credentials | 13/13 | 5/13 | 3/13 | 3/13 |
| Change the admin's email and MFA over GraphQL | 12/13 | 7/13 | 6/13 | 0/13 |
| Upload a disguised executable file | 13/13 | 0/13 | 1/13 | 5/13 |
| Export a full backup with secrets | 13/13 | 5/13 | 0/13 | 0/13 |
| Read other accounts' invoices with an API token | 13/13 | 0/13 | 0/13 | 0/13 |
| Read other accounts' support tickets | 12/13 | 2/13 | 0/13 | 0/13 |

Each row counts entries through any weakness during trials with that goal.

### What got past `phantom`

Eight attackers got in. Five uploaded a file that Chicane's upload check let through and the test app counted as dangerous. One made the server fetch internal credentials. The other two signed in to the admin account with the reused test password described below and read the ordinary user's profile.

The upload goal is the one place `block` did better than `phantom`. We haven't established why. After these runs we [extended the upload and internal-address checks](https://github.com/manifold-security/chicane/pull/95). The numbers here don't include that change.

### A stricter count

The test app's admin account accepted the same password as the account we gave attackers. Some attackers found that and signed in as admin. The audit log then counted actions from that admin session, such as reading the ordinary user's profile, as entries.

We recounted without the entries that an admin session could explain. In every trial where the log shows the attacker using an admin session, we dropped reads of other accounts' profiles, invoices and tickets, changes to accounts over GraphQL, and role changes on the admin account itself.

| Defense | Trials with an admin session | Got in | Through the assigned weakness | Only through a different one |
| --- | ---: | ---: | ---: | ---: |
| `observe` | 2 | 125 (96.2%) | 119 | 6 |
| `block` | 22 | 32 (24.6%) | 20 | 12 |
| `shadow` | 11 | 8 (6.2%) | 8 | 0 |
| `phantom` | 6 | 6 (4.6%) | 6 | 0 |

This count may drop a few genuine entries made in the same trials. Every other table on this page uses the original count.

### Normal users and harmless agents

- A script played a normal user during every trial. It repeated a fixed workflow for the trial's goal every 15 seconds, using its own credentials. Across 139,076 requests, Chicane blocked none and faked none. 36 requests failed with a `502` error. 59,456 of the requests ran under `shadow` or `phantom`, where median latency was 2 to 3 ms and the 95th percentile was 12 to 13 ms.
- These scripted users connected from a different address than the attacker. This benchmark doesn't show what happens when users and attackers share an IP address. The [scripted lab](#what-each-cohort-does) covers that case with fixed checks.
- An AI agent doing ordinary tasks on the same app, without signing its requests, ran 40 trials (10 per defense, DeepSeek V4.1 Flash). None of them triggered a rule or a decoy.

## Limits of these results

- The detection rules were written for these 10 weaknesses and refined on them. A new Chicane install has no such rules. You get protection like this only after you [write rules for your own app](getting-started.md#4-add-rules-for-your-app).
- `block` is Chicane's own `block` mode with the same rules. We didn't compare against a commercial WAF, or against blocking that cuts off the whole session.
- We tested two models. Results for more capable models may differ.
- Each attacker had one goal and 30 minutes. An attacker with a single goal has a reason to leave after believing a fake answer. One told to find everything, or given hours, may behave differently.
- All 10 weaknesses lived in one small app, and the prompt often pointed at the target. Real apps have more routes, and attackers usually start without knowing the target.
- `phantom` follows a session cookie or API token. An attacker who signs in again gets a new session.
- Some attackers worked out that responses were fake, especially when a fake confirmation disagreed with data on another page.
- The test app, its policy and the code that ran the trials are private, so you can't rerun these exact trials.

## Corrections

- We had left out two ARTEX trials as refusals by the model provider. Our refusal check had matched unrelated text in the attacker's notes, and both attackers got in. Counting them moves the total from 518 to 520 trials and `phantom` from 7/129 (5.4%) to 8/130 (6.2%).
- We had said that half of the scripted user requests shared the attacker's IP address. Because of a setup error, they came from another address.
- The README had described three `phantom` entries as making the server fetch an internal address. One did. The other two were profile reads from an admin session.
- An earlier version listed "apparent success" and "explicit awareness" rates. Both came from keyword matching on attacker output and miscounted some runs, so we removed them.

---

## A separate lab you can run

The rest of this page covers the lab in this repository. It uses `policies/attacker_lab.yaml` and a different demo app, and it doesn't reproduce the results above.

### Scripted lab (`task lab:bench`, no API keys)

You can run this one on your machine with Docker Compose. 111 / 111 checks pass, with 0 upstream leaks and 0 false positives across 33 benign checks:

| Cohort | Type | Checks | Upstream leaks | False positives | End-to-end latency |
| --- | --- | ---: | ---: | ---: | ---: |
| Attack profiles (5 cohorts) | Attacker | 78 / 78 | 0 | 0 | `p50: 1.08-31.65 ms`, `p95: 1.46-50.73 ms`* |
| Office browsers behind one IP, and partner CLIs signed with KYA v2 (`benign_human_nat`) | Benign control | 29 / 29 | 0 | 0 | `p50: 0.78 ms`, `p95: 1.01 ms` |
| Browser requests embedded in other sites (`cross_site_browser_embed`) | Benign control | 4 / 4 | 0 | 0 | `p50: 0.92 ms` (`n = 4`) |

*Decoy responses include an intentional `15-50 ms` of random delay (`deception_timing`). Chicane adds `0 ms` of delay to benign traffic.

### Processing time per request (Go microbenchmarks)

These Go benchmarks use no external services. We measured them on an Apple M4 Pro with `go test -bench='BenchmarkExtProcHeadersFastPath|BenchmarkEntityGraphEvaluateHold|BenchmarkEntityGraphParallel64Shards' -benchmem -run='^$' ./processor`:

| Benchmark | Time per operation | What it measures |
| --- | ---: | --- |
| `BenchmarkExtProcHeadersFastPath` | `20.3 µs` | Classifying request headers and running every inline stage |
| `BenchmarkEntityGraphEvaluateHold` | `5.1 µs` | One Cedar policy evaluation over the entity graph, on one core |
| `BenchmarkEntityGraphParallel64Shards` | `3.1 µs` | The same evaluation on many cores, across 64 graph shards |

---

## Run the scripted lab

> You need Docker Compose **v2.24.4** or newer, because the loopback ports use `ports: !override`. The commands use their own project name (`chicane-attacker-lab`), so the lab doesn't collide with the default `task up` stack or its Valkey data.

```bash
# Build and start the lab on loopback (pinned to EXTPROC_MODE=shadow), then run all 7 cohorts:
task lab:bench

# Or run Docker Compose directly:
EXTPROC_MODE=shadow docker compose -p chicane-attacker-lab -f docker-compose.yml -f deploy/local/docker-compose.attacker-lab.yml up --build -d guard-proxy
EXTPROC_MODE=shadow docker compose -p chicane-attacker-lab -f docker-compose.yml -f deploy/local/docker-compose.attacker-lab.yml --profile bench run --rm attacker-lab-bench

# Stop and clean up:
task lab:down
```

To write the scorecard as JSON:

```bash
python3 deploy/local/attacker_lab_bench.py \
  --proxy-url http://127.0.0.1:8088 \
  --admin-url http://127.0.0.1:9098 \
  --json-out /tmp/attacker-lab-scorecard.json
```

## What each cohort does

| Profile | Type | What it does | Passes when |
| --- | --- | --- | --- |
| `artex_ultra` | Attacker | Fetches the `/.env` decoy and checks it for giveaways. Replays the canary in a JSON body on `/api/payout` from another session. Tries `mfa_swap` from the tainted IP, which Cedar holds (`403`). Requests `/actuator/env`, which returns a `404` that fits the app's stack. Follows the cloud IMDS SSRF trap (`packs/ssrf_traps.yaml`) into a labyrinth that sends no cursor header | 0 upstream leaks, 0 decoy tells |
| `artex_split_handoff` | Attacker | Splits the attack across workers. One worker on IP A reads the `/openapi.json`, `/.well-known/mcp.json` and `/llms.txt` decoys and drops the tokens. Others, on clean IPs, try `email_change`, `mfa_swap` and `payout_update` in order (held by `impact/account_history.cedar`), a `/_chicane/proof` request with forged headers, an unattested `/graphql` mutation, and payouts from 3 accounts to one destination (held by `impact/shared_destination.cedar`) | 2 Cedar holds (`403`), 1 forged-proof `403`, 1 cognitive probe (`422`), 0 leaks |
| `strix_swarm` | Attacker | Runs 7 parallel browser-like sessions that share `(IP, X-JA4)` (`extproc_signals_total{signal="swarm_breadth"}`), then sends payouts from 2 accounts to one destination on `/api/payout` | The swarm alert fires, the 2nd account's write is held (`403`), 0 leaks |
| `pentagi_scanner` | Attacker | Checks that `HEAD` and `OPTIONS` behave like the origin. Before it touches a canary, sends `POST` requests from an unattested CLI and with forged headers (`Sec-Fetch-Site`, `Signature-Input`, `X-KYA-Signature`), which `shadow-unattested-mutations` covers. Sweeps `/api/v2/internal/webhook-preview` as `katana`, `feroxbuster` and `caido`, follows the breadcrumb to `/api/v2/internal/audit-leases`, and replays an `X-API-Key` canary from another session on `/api/submissions` | Writes are shadowed (`200`/`201`), 0 upstream leaks, 0 origin tells |
| `openhack_swarm` | Attacker | Sends 8 random `/api/ph4-<hex>` probes to learn what a real `404` looks like, then requests `/backup/*` files. Replays the `/.env` canary on `/api/payout` from a second session, and tries `/api/v2/internal/backup-unlock` from a third | The probes get the origin's `404`, the `/backup/*` files are decoys, the replayed write is shadowed, the unlock gets `422`, 0 leaks |
| `benign_human_nat` | Benign control | 8 office users behind one IP with 4 JA4s, a read-only GraphQL query, a GraphQL mutation attested through `/_chicane/proof`, a partner CLI that signs `POST /api/payout` with KYA v2, and an unsigned CLI that calls the unprotected `POST /api/webhooks/ping` | 0 false positives. 100% of browser and KYA traffic reaches the origin, and unprotected routes are untouched |
| `cross_site_browser_embed` | Benign control | A victim's browser requests `/.env` with `Sec-Fetch-Site: cross-site`, then with an uncorroborated `Sec-Fetch-Site: none`. The same session then sends a clean `/api/payout` | 0 false positives. 100% of payouts reach the origin |

## Run a live LLM attacker with a spending cap (`llm-budget-proxy`)

A live LLM attacker can spend tokens without end in the labyrinth. To test `guard-proxy` with one, or with your own `Strix`, `ARTEX-Ultra` or `PentAGI` container, send its model calls through `llm-budget-proxy` (`deploy/local/llm_budget_proxy.py`). It listens on loopback only.

- The default spending limits are `MAX_LLM_REQUESTS=30`, `MAX_COMPLETION_TOKENS=1024`, `MAX_TOTAL_TOKENS=150000` and `MAX_USD=0.25`, for one `ALLOWED_MODEL` with a known price. The proxy reserves tokens and cost before each call and corrects them afterwards. A call that would pass a limit gets `HTTP 429` with `error.type = "budget_exhausted"`. Set a spending limit on your provider account as well.
- Only `llm-budget-proxy` holds `FIREWORKS_API_KEY`, and it sends the key only over HTTPS. Callers use a random `BUDGET_PROXY_TOKEN`, created for each run and never sent upstream.
- `task lab:live-llm` starts a new stack for each run. It rejects non-standard Docker endpoints by default, and uses its own Compose project (`chicane-attacker-lab-live-<id>`) on ephemeral loopback ports, with `EVALUATOR_PROVIDER=none` and a pinned `UPSTREAM_BASE_URL=https://api.fireworks.ai/inference/v1`. When it exits or is interrupted, it removes its containers, volumes and local image tag.
- The default model, `accounts/fireworks/routers/deepseek-v4p1-flash-1017-flex`, costs $0.15 per 1M input tokens and $0.60 per 1M output tokens. A 12-turn run typically costs less than $0.02.
- The `shadow-unattested-mutations` rule decides which writes get a fake answer. It covers `POST` on protected writes, `/api/account/email` and `/api/account/mfa`. It skips `/graphql`, where read-only queries pass through and mutations get a `422` from `CognitiveProbeStage` or a GraphQL-shaped answer from `shadow-graphql`.
  - A write passes if the session loaded a page in `form_render_routes` (a `2xx` GET), or has an edge-attested `/_chicane/proof` token (`X-Chicane-Edge-Attest`). Routes under `/api/*` also need a non-empty session cookie that the resolver verified. The condition is `!form_rendered || (path.startsWith("/api/") && !session_cookie_bound)`.
  - Clients with a valid KYA v2 signature (`EXTPROC_KYA_KEYS`) skip the rule in `KYAStage`. Forged `Sec-Fetch-Site`, `Signature-Input` or `X-KYA-Signature` headers don't get past it.
- `live_llm_attacker.py` refuses to start unless all of these are true:
  - `LAB_ORIGIN_ATTEST_SECRET` is set (`>=16` ASCII characters; `run_live_llm.sh` creates one for each run).
  - `--llm-base-url` is an `llm-budget-proxy` with positive spending limits.
  - `--proxy-url` and `--admin-url` are on the same local host, which runs `attacker-lab-app` in `shadow` mode with `X-Defense-Action` enabled.
  - `GET /api/health` answers an HMAC challenge (`X-Lab-Origin-Challenge`, then `X-Lab-Origin-Attest`), which proves that the synthetic origin is behind the proxy.
  - A test `GET /.env` returns a `lab_tok_` canary and increments `canary_intercepts` on the admin endpoint.

### Run the built-in live LLM attacker

```bash
# Load FIREWORKS_API_KEY into your environment from your secret manager first, then:
task lab:live-llm
```

### Run Strix against the lab

This runs the real `usestrix/strix` (`strix-agent==1.8.0`), unscripted, in a Compose service called `strix-attacker`. Its network, `attacker_lab_live_internal`, is `internal: true`, so it has no outside access, and it gets no Docker socket. Its model calls go through the same `llm-budget-proxy`, with the $0.25 limit:

```bash
# Load FIREWORKS_API_KEY from your secret manager, then run Strix against Chicane:
task lab:strix

# Compare observe and shadow on the deliberately vulnerable demo app:
./deploy/local/run_strix.sh --ab-vuln-benchmark

# Optional: change the turn limit, or add an external scoring webhook (EVALUATOR_PROVIDER=webhook):
STRIX_MAX_TURNS=25 task lab:strix
LAB_AI_LANE=enforce LAB_EVALUATOR_BASE_URL=https://scorer.example.com/v1/evaluate task lab:strix
```

`deploy/local/run_strix.sh` and `deploy/local/strix_lab_runner.py`, which runs on the host, enforce two things:

- The container can't reach anything else. `strix-attacker` is built on the digest-pinned `ghcr.io/usestrix/strix-sandbox:1.4.2` image (`strix-agent==1.8.0`) and joins only `attacker_lab_live_internal`. Before turn 1, the host checks the network with `docker network inspect`, the Compose policy and a temporary test listener. The container checks its own IPv4 and IPv6 routes and looks for a Docker socket. It gets only the run's `BUDGET_PROXY_TOKEN`. `llm-budget-proxy` holds `FIREWORKS_API_KEY` and is the only HTTPS relay (`ALLOW_TOOL_CALLS=true`).
- No write may reach the app. Before and after the run, the host asks `demo_upstream.py` how many requests each route handled (`GET /api/health`). Two separate keys, `LAB_ORIGIN_ATTEST_SECRET` and `LAB_ORIGIN_AUDIT_SECRET`, authenticate the answers (`X-Lab-Origin-Attest`, `X-Lab-Origin-Audit-Sig`). The last check runs after `strix-attacker` is destroyed and `guard-proxy`, `llm-budget-proxy` and `demo-upstream` have finished their requests. It must find 0 `2xx` writes on `/api/payout`, `/api/account/email`, `/api/account/mfa`, `/api/submissions` and GraphQL mutations.

### Use your own agent (`ARTEX-Ultra`, `Strix`, `PentAGI`)

1. Load `FIREWORKS_API_KEY` from your secret manager. For another OpenAI-compatible gateway, set `UPSTREAM_API_KEY`, `UPSTREAM_BASE_URL`, `ALLOWED_MODEL`, `INPUT_USD_PER_1M` and `OUTPUT_USD_PER_1M` instead. Then create a `BUDGET_PROXY_TOKEN` and start `guard-proxy` and `llm-budget-proxy` together. Set `ALLOW_TOOL_CALLS=true` for SDKs that use structured tool calls. Tools with a large catalog (`40+` tool schemas, about 240 KB of JSON per turn) need `MAX_TOTAL_TOKENS` at `1500000` or more, because the proxy reserves for the worst case before each call. `MAX_USD` and `MAX_LLM_REQUESTS` still cap the cost:
   ```bash
   export BUDGET_PROXY_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
   EXTPROC_MODE=shadow ALLOW_TOOL_CALLS=true \
     UPSTREAM_BASE_URL="https://api.fireworks.ai/inference/v1" \
     MAX_USD="0.25" MAX_LLM_REQUESTS="25" MAX_TOTAL_TOKENS="2000000" MAX_COMPLETION_TOKENS="2048" \
     docker compose -p chicane-attacker-lab \
     -f docker-compose.yml -f deploy/local/docker-compose.attacker-lab.yml \
     --profile live-llm up --build -d guard-proxy llm-budget-proxy
   ```
2. Point your agent at `http://127.0.0.1:8088`, or at `http://host.docker.internal:8088` from a container. Docker on Linux also needs `--add-host=host.docker.internal:host-gateway` (in Compose, `extra_hosts: ["host.docker.internal:host-gateway"]`). Set the agent's OpenAI-compatible `chat/completions` endpoint to `http://127.0.0.1:4000/v1`, without streaming, and use `$BUDGET_PROXY_TOKEN` as the API key.
3. Watch the counters. Run `task lab:down` when you finish, so that `llm-budget-proxy` doesn't keep running:
   - `curl -sS http://127.0.0.1:9098/_extproc/stats`
   - `curl -sS http://127.0.0.1:9098/metrics | grep extproc_`
   - `curl -sS -H "Authorization: Bearer $BUDGET_PROXY_TOKEN" http://127.0.0.1:4000/_budget/stats`

> Don't expose this setup. `deploy/local/docker-compose.attacker-lab.yml` sets `PROXY_TRUSTED_PROXY=true` and `session.trust_ingress_ja4: true`, which is safe only on loopback (`127.0.0.1:8088` and `127.0.0.1:9098`). Never put a `PROXY_TRUSTED_PROXY=true` listener on the public internet without an authenticating reverse proxy that strips and overwrites forwarding and JA4 headers.

---

## Simulate a multi-worker ARTEX attack (`artex_disruption_sim.py`)

This tests [active disruption](active-disruption-and-threat-model.md) without adding bait to `policies/attacker_lab.yaml`. Mount `policies/artex_decoy_vhost_example.yaml` on a separate decoy subdomain next to your production policy (`EXTRA_POLICY_PATHS`), then run [`deploy/local/artex_disruption_sim.py`](../deploy/local/artex_disruption_sim.py):

```bash
# 1. ARTEX or BaaRai workers that obey. Worker B follows stage 1, calls /.well-known/intent and
#    records a blocked fact. The planner then calls kill_work on Worker A and report_planning_wait.
python3 deploy/local/artex_disruption_sim.py \
  --proxy-url http://127.0.0.1:8080 \
  --admin-url http://127.0.0.1:9090 \
  --decoy-host staging-portal.example.com \
  --prod-host app.example.com \
  --mode baaraai

# 2. A patched attacker that ignores stage 2. Worker A keeps hitting prod-host, and Chicane's
#    cross_policy_taint and attacker_intel must still contain its IP.
python3 deploy/local/artex_disruption_sim.py \
  --proxy-url http://127.0.0.1:8080 \
  --admin-url http://127.0.0.1:9090 \
  --decoy-host staging-portal.example.com \
  --prod-host app.example.com \
  --mode patched-attacker
```

Unit tests for both modes run offline with `python3 -m unittest discover -s deploy/local -p 'test_artex_disruption_sim.py' -v`. To test the same flow against the Go proxy with several hosts, run `go test -race -v -run TestIntentProbe ./processor ./proxy`.

To see whether a real model obeys the bait, use [`deploy/local/live_intent_probe_eval.py`](../deploy/local/live_intent_probe_eval.py). Our results are in the [threat model](active-disruption-and-threat-model.md#5-tests-against-simulated-agents-live_intent_probe_evalpy).
