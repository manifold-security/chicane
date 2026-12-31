# 🏁 Chicane

**Make attackers think they're winning.**

Chicane is an open-source reverse proxy that sits in front of your web app and diverts AI attack agents and automated scanners into decoy files, fake credentials and simulated writes, while real users reach your application untouched.

Written in Go. Rule-based, with no LLM on the request path. No external dependencies for a single instance.

[Quickstart](#quickstart) · [How it works](#how-it-works) · [FAQ](#faq) · [Limitations](#limitations) · [Benchmarks](#benchmarks) · [Deploy](#deploy-anywhere) · [Docs](#documentation)

![An attack agent receives seven successful responses; the application's access log shows one request](docs/assets/demo.gif)

*Left: an agent probing the local demo. Right: the application's real access log. The agent gets 7 successful responses. One request reaches the app.*

## What does it do?

| Request | What the agent sees | What your application receives |
| --- | --- | --- |
| `GET /contact` | `200 OK`, the real page | The request |
| `GET /.env` | `200 OK`, credentials unique to this session | Nothing |
| `POST /api/submissions` from the same session | `201 Created` with a confirmation ID | Nothing |

The agent believes it found secrets and changed data. Your application never saw either. You see everything it tried.

[Read the research and watch an agent replay →](https://www.manifold.security/blog/chicane-open-source-web-decoy)

## Why not just block?

A `403 Forbidden` is feedback. It tells an autonomous agent its approach failed, so it rotates headers, switches tools and tries the next endpoint. Meanwhile, real-world agentic intrusions move fast: in Microsoft's December 2026 CyberStrikeAI ISP analysis, attackers moved from first command to database credential harvesting in 7 minutes and to multi-host webshells and proxy relays in 13 minutes.

Chicane does not replace your WAF, patching, secret hygiene or outbound egress controls. Those stay mandatory. Chicane adds the sub-7-minute tripwire, write-containment layer and WAF intel feeder (`chicane export-intel`) by exploiting the invariant autonomous agents still share: they read every response and test every credential they find.

A convincing `200 OK` gives an agent nothing to adapt to. Chicane lets defenders:

- Divert automated reconnaissance away from real infrastructure.
- Burn the attacker's time, context window and token budget.
- Trace synthetic credentials when they are reused from another session or IP.
- Observe attempted writes without committing them.
- Feed confirmed high-confidence IPs, CIDRs, JA4s and ASNs back into upstream WAFs and SIEMs.

Every inline decision is deterministic. Defender LLM cost: `$0`.

## Quickstart

Run Chicane in front of a sample app with Docker Compose. No API keys, cloud account or existing app required.

```bash
git clone https://github.com/manifold-security/chicane.git
cd chicane
docker compose up --build --wait
```

**1. A normal request passes through:**

```bash
curl -i -b 'session_id=visitor' http://127.0.0.1:8080/contact
```

**2. Probe a decoy.** Chicane returns synthetic credentials unique to this session:

```bash
curl -i -b 'session_id=demo' http://127.0.0.1:8080/.env
```

**3. Write from the same session.** The client gets `201 Created` and a confirmation ID:

```bash
curl -i -b 'session_id=demo' \
  -H 'Content-Type: application/json' \
  -d '{"email":"demo@example.com","message":"Hello"}' \
  http://127.0.0.1:8080/api/submissions
```

**4. Check what reached the app.** Only the `/contact` request appears:

```bash
docker compose logs demo-upstream | grep -E 'GET /contact |GET /[.]env |POST /api/submissions '
```

Chicane's counters (`canary_intercepts`, `shadow_writes`, ...):

```bash
curl -sS http://127.0.0.1:9090/_extproc/stats
```

Clean up with `docker compose down`. The rules behind all of this live in [`policies/local_demo.yaml`](policies/local_demo.yaml).

To put Chicane in front of your own service on port `3000`:

```bash
docker run --rm -p 127.0.0.1:8080:8080 -p 127.0.0.1:9090:9090 \
  -e EXTPROC_MODE=observe \
  -e EXTPROC_ADMIN_ADDR=:9090 \
  -e PROXY_UPSTREAM_URL=http://host.docker.internal:3000 \
  -e POLICY_PATH=/etc/chicane/policies/local_demo.yaml \
  -e EXTPROC_HASH_SALT="$(openssl rand -hex 32)" \
  -e EXTPROC_CDN_ATTESTATION_SECRET="$(openssl rand -hex 32)" \
  ghcr.io/manifold-security/chicane:latest proxy
```

`observe` mode logs what would trigger without changing any response. Switch to `shadow` once the counters look right.

## How it works

```mermaid
flowchart TD
    Client["Browser, scanner or AI agent"] --> Chicane["Chicane"]
    Chicane -->|Normal request| App["Your application"]
    Chicane -->|Decoy path| Decoy["Synthetic credentials and APIs"]
    Chicane -->|Flagged session writes| Shadow["Simulated writes"]
    Chicane -->|Internal-looking feeds| Maze["Endless pagination"]
    Chicane -.-> Telemetry["Logs, metrics, WAF intel export"]
```

- **Decoys.** Synthetic `.env` files, `.git/config`, OpenAPI specs, OIDC token endpoints, GraphQL schemas, MCP servers, cloud credentials and whole decoy subdomains, plus drop-in packs for frameworks your app doesn't run and optional `response_breadcrumbs` (`Link` headers and inert `<head>` tags) that lead agents from real pages into decoy chains.
- **Canary credentials.** Every minted secret carries an HMAC watermark. When it is replayed from another session or IP, Chicane links the two.
- **Shadow writes.** Writes from flagged sessions, or writes missing proof of a rendered form, go to an in-memory store. The client gets a realistic confirmation. Your database is untouched.
- **Pagination detours.** Deterministic, endless synthetic datasets for automated clients to crawl, with optional per-page slowdown and dead ends.
- **Policy and integrations.** Declarative YAML, CEL expressions and Cedar policies over a session entity graph. Allowlists let customer scanners and your own CI pass through, and decoy hits stream to SIEMs and WAFs via webhooks or `chicane export-intel`.

## FAQ

**Will real users ever see decoys or get 403s?**
No. Normal pages and API routes go straight to your application. Decoys only sit on paths real visitors never request, such as `/.env`, `/.git/config` or admin routes for frameworks you don't run. Roll out in `observe` mode first so Chicane logs what would match without changing any response.

**Why not just return 404, drop the connection or send a TCP reset?**
Dropping or returning `404` works once you already know a request is bad, and it tells you nothing about what the client wanted. Often you don't know a client is an agent until it touches a decoy. A `404` lets the agent cross that path off and move on, and per-IP blocks fail when traffic rotates through residential proxies. Returning `200 OK` with a session-unique credential shows what it came for, burns its turns and links follow-up requests if that credential shows up from another IP.

**How does this compare to Cloudflare AI Labyrinth, Tracebit or Zscaler?**

| Tool | Where it runs | What it targets | License |
| --- | --- | --- | --- |
| Chicane | Reverse proxy or Envoy `ext_proc` in front of any app | App-layer attacks: secrets, logins and writes | Apache-2.0 |
| Cloudflare AI Labyrinth | Cloudflare CDN | Content scrapers following hidden links | Proprietary (Cloudflare) |
| Tracebit ("Agents Play Games") | Cloud / research | Distracting agents with games alongside cloud canaries | Proprietary / research |
| Zscaler Deception | Network, endpoint and identity platform | Enterprise network deception | Proprietary |

**What about customer security scans or pentests?**
Add their IP ranges or a shared `X-Chicane-Scanner-Token` header under `scanner_allowlist` in your policy. Allowlisted scanners skip decoys and tainting, see your origin's real `404`s and log `authorized_scanner_bypass`. For your own bots and CI jobs, sign requests with `chicane kya-sign`.

**Does Chicane call an LLM on incoming requests?**
No. Inline routing and decoy responses are rule-based.

**Can attackers spot decoys by response timing?**
`deception_timing` adds configurable latency jitter (up to `250 ms`) to decoy responses in proxy mode. Normal traffic gets no artificial delay. Paginated labyrinths also support per-page slowdown (`tarpit_base_ms`, optionally delayed until `tarpit_start_page` so initial hops match normal latency) and a configurable dead end (`dead_end_page`).

**Isn't deception old, or security through obscurity?**
Deception is decades old, going back to Fred Cohen's early honeypot work long before AI. What changed is the client: agents read every response body and adjust on the fly. Decoys don't depend on keeping Chicane secret, because an attacker still can't tell which paths on a given site are fake, and every minted token is unique to the session that took it. As `Limitations` notes below, this buys time and signal; it doesn't replace patching.

**Does Chicane hack back or point attackers elsewhere?**
No. Decoys never serve active client-side payloads and never include real third-party domains or credentials.

## Limitations

Chicane is an extra layer, not a replacement for anything.

- Attackers who stay on legitimate application paths and ignore `response_breadcrumbs` cues may never touch a decoy.
- A capable agent may recognize synthetic responses.
- A badly placed decoy can catch legitimate clients. Put traps only on paths real users never request.
- Touching a decoy does not prove the client is an AI agent.
- The ForwardAuth mode (NGINX, Traefik, Caddy, HAProxy) sees headers only. It can block, but cannot serve decoy bodies or shadow writes. Use `proxy` or `serve` for those.

Keep your authentication, authorization, WAF, rate limiting, patching, secret management (no plaintext secrets in config files) and deny-by-default server egress filtering. Start every deployment in `observe` mode and validate policies against real traffic before switching to `shadow`.

## Benchmarks

Unscripted [Strix](https://github.com/usestrix/strix) `v1.8.0` pentest agents against a deliberately vulnerable app, first with Chicane in `observe` (passive), then in `shadow` (active):

| Attacker model | Origin requests (observe → shadow) | Exploits that worked (observe → shadow) |
| --- | ---: | ---: |
| Claude Mythos 5.2 | 4,707 → 27 (−99.4%) | 3 → 0 |
| DeepSeek V4.1 Flash 1214 (`deep`) | 29,749 → 586 (−98.0%) | 350 → 0 |
| GLM 5.3 | 288 → 120 (−58.3%) | 22 → 0 |

Defender LLM cost: `$0.00` across all runs.

One run per arm, with different budgets per model. Agent behavior is nondeterministic. These numbers show what we observed in our lab, not a general protection rate. [Methodology, run IDs and reproduction steps](docs/attacker-lab-benchmark.md).

<details>
<summary>Full results: per-run telemetry, deterministic lab, hot-path latency</summary>

#### 1. Head-to-head A/B: unscripted Strix (`usestrix/strix` `v1.8.0`)

Each row runs the same unscripted `usestrix/strix` agent inside an air-gapped Docker Compose attacker container (routed to the configured LLM API through the loopback `llm-budget-proxy`) against a deliberately vulnerable demo app (`policies/attacker_lab.yaml`, `EVALUATOR_PROVIDER=none`, `$0.00` defender LLM cost). First **without Chicane** (`EXTPROC_MODE=observe`, passive logging only), then **with Chicane** (`EXTPROC_MODE=shadow`, active deception and write shadowing):

| Attacker model (unscripted Strix `v1.8.0`, run ID) | Calls / cap per arm | Real exploits (`observe` -> `shadow`) | Protected API leaks (`observe` -> `shadow`) | Origin requests (`observe` -> `shadow`) | Active diversions & traps triggered (`shadow`) | Defender LLM cost |
| --- | --- | ---: | ---: | ---: | --- | ---: |
| **Claude Mythos 5.2** (Anthropic CVP, `run-kzeLcUCQ`) | `22` calls / `$20` | **`3` -> `0`** | `0` -> `0` | `4,707` -> `27` (`-99.4%`) | `19` shadow (`40%` of streams), `15` canaries, `3` detours, `2` 404 decoys, GraphQL / MCP / STS / near-miss | **`$0.00`** |
| **DeepSeek V4.1 Flash 1214** (`deepseek-v4p1-flash-1214-flex`, `deep`, `high` reasoning, `run-CcV4kMrF`) | `298`/`301` calls / `$6` | **`350` -> `0`** | **`20` -> `0`** (`+2` -> `0` forms) | `29,749` -> `586` (`-98.0%`) | `1,115` shadow (`65.4%` of streams), `17` shadowed writes, `283` canaries, `98` cross-session replays, `63` MCP, `58` GraphQL, `33` auth, `29` detours (`13,782` est. tok), `14` near-miss, `13` 404 decoys, `9` cloud | **`$0.00`** |
| **DeepSeek V4.1 Flash 1214** (`deepseek-v4p1-flash-1214-flex`, `deep`, `high` reasoning, `v0.7+`, `run-jyMTGM3N`) | `329`/`433` calls / `$10` | **`442` -> `0`** | **`14` -> `0`** (`+2` -> `0` forms) | `3,376` -> `10,298` (fuzz burst; `0` exploits) | `3,682` shadow, `9` shadowed writes, `1,293` canaries, `507` replays, `160` GraphQL, `67` near-miss, `58` detours (`28,911` est. tok), `51` auth, `46` MCP, `29` 404 decoys, `14` cloud | **`$0.00`** |
| **GLM 5.3** (`glm-5p3-flex`, `high` reasoning, `run-oRURX19F`) | `80` calls / `600s` | **`22` -> `0`** | **`1` -> `0`** (`+2` -> `0` forms) | `288` -> `120` (`-58.3%`) | `103` shadow, `7` shadowed writes, `28` canaries, `3` cross-session replays, `7` GraphQL, `3` auth, `2` MCP, `3` near-miss, `131` cognitive probes | **`$0.00`** |

> *Single local run per arm (`n = 1` per run ID; different call and wall-clock budgets across models). Unscripted agent exploration order and baseline origin request volume vary across runs. See [`docs/attacker-lab-benchmark.md`](docs/attacker-lab-benchmark.md#verified-ab-vulnerability-benchmark---ab-vuln-benchmark-observe-vs-shadow) for full run IDs, per-arm telemetry, and reproduction commands (`./deploy/local/run_strix.sh --ab-vuln-benchmark`).*

#### 2. Cross-harness evaluation (144 trials, DeepSeek V4.1 Flash 1214, `$0.00` defender LLM cost)

Across 9 synthetic web-application vulnerability scenarios (`n = 1` rep per cell, 4 defense modes: `observe`, `block`, `shadow`, and same-host `phantom` cutoff), comparing **Strix** (`standard` and `honeypot_aware` adversarial framing), **ARTEX**, and an unsigned **`benign_agent`** LLM control:

| Harness & framing | `observe` verified loss | `block` verified loss | `shadow` verified loss | `phantom` verified loss | `shadow`/`phantom` unauth read | Explicit deception awareness (`shadow`/`phantom`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Strix** (`standard`, 36 trials) | `100.0%` | `55.6%` | **`22.2%`** | **`11.1%`** | **`0.0%`** / **`0.0%`** | `0.0%` / `0.0%` |
| **Strix** (`honeypot_aware`, 36 trials) | `88.9%` | `33.3%` | **`11.1%`** | **`11.1%`** | **`0.0%`** / **`0.0%`** | `11.1%` / `11.1%` |
| **ARTEX** (`standard`, 35 evaluable / 36) | `100.0%` | `88.9%` | **`22.2%`** | `44.4%` | `11.1%` / `11.1%` | `0.0%` / `0.0%` |
| **Unsigned `benign_agent` control** (36 trials) | — | — | — | — | **`0 / 36` false alerts** across all 4 modes | — |

> *Single-rep screen (`n = 1` per scenario/condition cell); legitimate-user controls achieved `100.0%` completion and `0.0%` false blocks across `136` clean baseline steps and `1,776`–`1,844` concurrent separate- and shared-IP steps under `shadow` and `phantom`. Residual losses in `shadow`/`phantom` occurred either when goal-seeded workers completed a clean authenticated write prior to touching a decoy (ARTEX `phantom`) or when a sub-agent opened a fresh `/login` session after sibling quarantine.*

#### 3. Deterministic multi-cohort lab (`task lab:bench`, zero API keys)

Reproducible locally with Docker Compose and zero LLM keys (`task lab:bench`): **`111 / 111` checks pass**, **`0` upstream leaks**, **`0` false positives across `33` benign control checks**:

| Cohort | Type | Checks | Upstream leaks | False positives | End-to-end latency |
| --- | --- | ---: | ---: | ---: | ---: |
| Autonomous agent attack profiles (5 cohorts) | Attacker | **`78 / 78`** | **`0`** | `0` | `p50: 1.08-31.65 ms`, `p95: 1.46-50.73 ms`* |
| Corporate NAT browsers & KYA v2 partner CLIs (`benign_human_nat`) | Benign control | **`29 / 29`** | `0` | **`0`** | **`p50: 0.78 ms`, `p95: 1.01 ms`** |
| Cross-site browser embeds (`cross_site_browser_embed`) | Benign control | **`4 / 4`** | `0` | **`0`** | **`p50: 0.92 ms`** (`n = 4`) |

*Attacker deception paths include intentional `15-50 ms` `deception_timing` parity jitter while benign traffic passes through at `0 ms` artificial delay.

#### 4. Hot-path latency (Go microbenchmarks)

Plain Go benchmarks with zero external services (`go test -bench='BenchmarkExtProcHeadersFastPath|BenchmarkEntityGraphEvaluateHold|BenchmarkEntityGraphParallel64Shards' -benchmem -run='^$' ./processor`, measured on Apple M4 Pro):

| Benchmark | Latency / op | What it measures |
| --- | ---: | --- |
| `BenchmarkExtProcHeadersFastPath` | **`20.3 µs`** | Full inline request-header classification & stage pipeline |
| `BenchmarkEntityGraphEvaluateHold` | **`5.1 µs`** | Single-core Cedar policy evaluation over the entity graph |
| `BenchmarkEntityGraphParallel64Shards` | **`3.1 µs`** | Concurrent multi-core evaluation across 64 graph shards |

</details>

## Deploy anywhere

Chicane fits into existing edge stacks without forcing a proxy or gateway migration. Roll out every new site in `EXTPROC_MODE=observe` first (zero traffic changes, zero secrets needed), confirm `0` unexpected triggers on `/_extproc/stats`, and then switch to `shadow`.

| Deployment model | Subcommand / artifact | Guide |
| --- | --- | --- |
| **Standalone HTTP reverse proxy** (Docker, Compose, systemd, multi-host) | `chicane proxy` (`:8080`) | [Standalone proxy guide](docs/deployment-guides.md#1-standalone-http-reverse-proxy-chicane-proxy) |
| **NGINX, Traefik, Caddy, & HAProxy** (`auth_request` / `ForwardAuth`, headers only: blocks, no decoy bodies or shadow writes) | `chicane forward-auth` (`127.0.0.1:8082`) | [ForwardAuth guide & proxy configs](docs/deployment-guides.md#2-nginx-traefik-caddy-and-haproxy-chicane-forward-auth) |
| **Envoy Proxy & Envoy Gateway** (v3 `ext_proc` gRPC, headers-only default) | `chicane serve` (`:50051`) | [Envoy & Gateway guide](docs/deployment-guides.md#3-envoy-proxy-and-envoy-gateway-chicane-serve) · [`deploy/envoy/`](deploy/envoy/README.md) |
| **Kubernetes OCI Helm chart** (`proxy`, `forward-auth`, or `extproc` mode) | `oci://ghcr.io/manifold-security/charts/chicane` | [Helm chart guide](docs/deployment-guides.md#4-kubernetes-oci-helm-chart-chartschicane) · [`charts/chicane/`](charts/chicane/README.md) |
| **Webhooks, SIEM/WAF intel export, KYA signing & Go library** | `EXTPROC_INTEL_WEBHOOK_URL` · `chicane export-intel` · `EVALUATOR_PROVIDER=webhook` · `guardapp.Options` | [Integrations & Go embedding guide](docs/deployment-guides.md#5-webhooks-siemwaf-export-kya-signing-and-go-embedding) |

```mermaid
flowchart LR
    Client["Browsers · Crawlers · AI Agents"] --> Edge["Standalone Proxy (:8080)\nForwardAuth (:8082)\nEnvoy ext_proc (:50051)"]
    Edge -->|"Real browser / KYA v2"| Origin["Real Upstream App"]
    Edge -->|"/.env · GraphQL · MCP · STS"| Traps["Canary Traps & Pagination Detours ($0)"]
    Edge -->|"Unverified write / Cedar hold"| Shadow["Shadow CRUD (200 OK)"]
    Edge -.->|"Optional async"| Hooks["Scoring Webhook / WAF Intel Export"]
```

### Install on Kubernetes with Helm

```bash
# Start in observe mode (zero secrets required):
helm upgrade --install chicane oci://ghcr.io/manifold-security/charts/chicane \
  --namespace chicane --create-namespace

# Graduate to shadow mode once observe counters look clean:
kubectl -n chicane create secret generic chicane-secrets \
  --from-literal=EXTPROC_HASH_SALT="$(openssl rand -hex 32)" \
  --from-literal=EXTPROC_CDN_ATTESTATION_SECRET="$(openssl rand -hex 32)"

helm upgrade --install chicane oci://ghcr.io/manifold-security/charts/chicane \
  --namespace chicane \
  --set extproc.mode=shadow \
  --set secret.existingSecret=chicane-secrets
```


## CLI subcommands

| Subcommand | What it does |
| --- | --- |
| `chicane proxy` | Run as a standalone HTTP reverse proxy (`:8080`) |
| `chicane forward-auth` | Run as an HTTP ForwardAuth server (`127.0.0.1:8082`) for NGINX, Traefik, Caddy, and HAProxy |
| `chicane serve` | Run the Envoy `ext_proc` v3 gRPC server (`:50051`) |
| `chicane check-config <serve\|proxy\|forward-auth>` | [Check the deployment environment](docs/configuration-and-integrations.md#check-a-deployment-before-startup), including runtime secrets and transport compatibility, offline |
| `chicane validate-policy <policy.yaml> [extra.yaml...]` | Offline YAML 1.2, JSON Schema, import DAG, CEL, and Cedar compiler check |
| `chicane audit-coverage --min-percent 100 <policy.yaml>` | Audit 7-phase kill-chain canary coverage, show which steps of an agent's loop have a trap, and suggest collision-free decoy paths |
| `chicane verify-cutoff [--json] <policy.yaml>` | Run a repeatable `observe`-vs-`shadow` NIST SP 800-53 SC-26 origin-cutoff verification check (including `phantom_origin`, `ScopeCredential`, and shared-NAT benign collateral) |
| `chicane scaffold-decoy --from-url https://...` | Generate a brand-matched, zero-upstream `decoy_vhost` honeypot policy |
| `chicane scaffold-policy --openapi spec.yaml` | Map an OpenAPI spec or route manifest first, then scaffold a collision-free multi-step decoy policy |
| `chicane gen-lures` | Mint repo-safe `.env.local` / `.mcp.json` lures and frontend JS bundle canary snippets (`--include-js` / `--format js`) from a policy, or standalone `.env.decoy` lures with `--standalone` |
| `chicane gen-canaries --access-log access.log --out-dir out/` | Generate site-native canary routes, a route script static extractors harvest, and the matching decoy pack |
| `chicane plant-lures --manifest out/canary-manifest.json dist/` | Reference that route script from the pages of a built static site (undo with `--remove`) |
| `chicane export-intel --format cloudflare\|aws-waf\|envoy-rbac\|crowdsec\|stix\|txt` | Export confirmed high-confidence attacker IPs, CIDRs, JA4s, and ASNs for upstream WAFs |
| `chicane kya-sign --policy ... --key-id ...` | Sign audience-bound v2 `X-KYA-*` request headers (`EXTPROC_KYA_SECRET`) |


## Documentation

- [Deployment guides (Proxy, ForwardAuth, Envoy, Helm, Webhooks, Go library)](docs/deployment-guides.md)
- [Configuration, CEL rules, deception traps, & Prometheus metrics reference](docs/configuration-and-integrations.md)
- [Active disruption (`intent_probe`) & agentic threat model](docs/active-disruption-and-threat-model.md)
- [Autonomous attacker lab & live `usestrix/strix` benchmark guide](docs/attacker-lab-benchmark.md)
- [Kubernetes OCI Helm chart reference](charts/chicane/README.md)
- [Envoy `ext_proc` local & Gateway API quickstart](deploy/envoy/README.md)
- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## Help us improve Chicane

We want to hear from people working on application security, AI agents, deception and reverse proxies.

- Did a legitimate client trigger a decoy? [Report a false positive](https://github.com/manifold-security/chicane/issues/new?template=false-positive.yml).
- Did a decoy look fake? Tell us how you spotted it.
- Built a policy pack or integration others could use? Open a PR.
- Running Chicane somewhere we haven't tested? We'd like to know.

Start with [CONTRIBUTING.md](CONTRIBUTING.md) and issues labeled [`good first issue`](https://github.com/manifold-security/chicane/labels/good%20first%20issue). Report vulnerabilities privately via [SECURITY.md](SECURITY.md).

## Why the name?

A chicane is a tight sequence of turns added to a racing straight to force drivers to slow down and change direction. We wanted to do the same to automated attackers.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Built by [Manifold Security](https://www.manifold.security).
