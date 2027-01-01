# 🏁 Chicane

**AI hackers thought they succeeded 91.5% of the time. Our audit logs showed 5.4%.**

Chicane is an open-source deception proxy and standalone honeynet for autonomous AI attack agents (tested against **Strix**, **ARTEX**, **Cairn**, **CyberStrikeAI**, and **Hermes**). Put it in front of your real web app—or on a spare subdomain on day 0—to divert automated attackers into watermarked credentials, rotating pagination labyrinths, and simulated writes, while real users reach your application untouched (`0.0%` false positives across `138,084` concurrent legitimate-user steps).

Written in Go. Deterministic, zero LLM calls on the request path (`$0.00` defender cost), single binary with an embedded Live Web UI (`:9090/ui`).

[10-Second Demo](#quickstart) · [Interactive Replay](docs/replay.html) · [Standalone Honeypot](#standalone-honeypot-zero-risk-day-0) · [Benchmarks](#benchmarks) · [Deploy](#deploy-anywhere) · [Good First PRs](#good-first-prs--community-packs) · [Docs](#documentation)

![How Chicane diverts an autonomous Strix agent into watermarked decoys, shadow CRUD, and the rotating pagination labyrinth while legitimate users reach the real app untouched](docs/assets/strix-labyrinth-attack.svg)

*Across 518 controlled trials against 5 offensive agent harnesses, Phantom isolation cut verified compromise from `96.9%` (`observe`) and `34.6%` (`403` blocking) down to `5.4%`—while agents reported `91.5%` apparent success and real users saw `0.0%` false blocks. [Step through the zero-install split-screen replay →](docs/replay.html) · [Read the research →](https://www.manifold.security/blog/chicane-open-source-web-decoy)*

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

### Option 1: 10-second zero-Docker demo + Live Web UI

Run a self-contained sample app, Chicane proxy, embedded Live Web UI (`http://127.0.0.1:9090/ui`), and built-in multi-step attack simulator with one command (download a pre-built binary from [GitHub Releases](https://github.com/manifold-security/chicane/releases) or run with Go):

```bash
go run ./cmd/chicane demo --open
```

`chicane demo` starts a local sample app behind Chicane in `shadow` mode, sends a concurrent legitimate visitor plus a simulated Strix-style recon/labyrinth/pivot/shadow-write wave, and opens the live attack topology graph at `http://127.0.0.1:9090/ui` (with 1-click **Export SVG**). Trigger another wave anytime:

```bash
chicane sim --target http://127.0.0.1:8080 --scenario strix --labyrinth-pages 8
```

### Option 2: 1-line inline proxy in front of your own app

Start in `observe` mode (zero env vars, zero policy files required, zero traffic changes; add `--ui-no-auth` on loopback or set `EXTPROC_ADMIN_TOKEN` to unlock `http://127.0.0.1:9090/ui`):

```bash
chicane proxy --upstream http://127.0.0.1:3000 --ui-no-auth
```

When counters and `/ui` look clean, try local `shadow` mode with ephemeral dev secrets (or pass `--policy` and persistent `EXTPROC_HASH_SALT` for production):

```bash
chicane proxy --upstream http://127.0.0.1:3000 --mode shadow --ephemeral-secrets --ui-no-auth
```

Verify wire-level stealth (header parity, timing deltas, canary rotation, admin isolation) against any running proxy:

```bash
chicane audit-stealth --target http://127.0.0.1:8080
```

### Option 3: Docker Compose stack

Run Chicane in front of the Python settlement demo app with Docker Compose (`http://127.0.0.1:9090/ui` serves the Live Web UI alongside `/_extproc/stats`):

```bash
git clone https://github.com/manifold-security/chicane.git
cd chicane
docker compose up --build --wait
```

<details>
<summary>Manual curl walkthrough &amp; Docker image one-liner</summary>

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
curl -sS http://127.0.0.1:9090/_extproc/stats
```

Clean up with `docker compose down`. The rules behind all of this live in [`policies/local_demo.yaml`](policies/local_demo.yaml).

To run the container image in front of a service on port `3000`:

```bash
docker run --rm -p 127.0.0.1:8080:8080 -p 127.0.0.1:9090:9090 \
  ghcr.io/manifold-security/chicane:latest \
  proxy --upstream http://host.docker.internal:3000 --mode observe
```

</details>

## Standalone Honeypot (Zero-Risk Day 0)

Not ready to place a proxy in front of production yet? Point a spare domain (and optional wildcard `*.trap.example.com`) at Chicane's zero-upstream honeynet mode with built-in themed personas (`saas`, `fintech`, `cloud`, `healthcare`, `ci-cd`) and watch scanners and AI agents traverse cross-linked fake subdomains on the Live Web UI:

```bash
chicane honeypot --domain trap.example.com --persona fintech --listen :8080 --admin 127.0.0.1:9090
```

For a $5 Linux VPS with automatic checksum verification, a hardened `systemd` unit, Caddy HTTPS, and SSH-tunneled Live Web UI (`127.0.0.1:9090/ui`), see [`deploy/vps/setup.sh`](deploy/vps/setup.sh) and [`deploy/vps/README.md`](deploy/vps/README.md).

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

Evaluated against **5 open-source autonomous offensive agent harnesses** ([Strix](https://github.com/usestrix/strix) `v1.8.0`, ARTEX, Cairn, CyberStrikeAI, Hermes) and **2 frontier reasoning models** (DeepSeek V4.1 Flash 1214 and GLM-5.3, `reasoning_effort=high`) across 10 synthetic web-application vulnerability scenarios (**518 evaluable attacker trials**, plus `40` unsigned `benign_agent` trials and `138,084` concurrent legitimate-user steps):

| Defense mode | Evaluable trials | Verified loss (95% CI) | Unauth read | Committed write | Explicit awareness | Post-alert cutoff (SC-26) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `observe` (no defense) | `129` | `96.9%` `[92.3%, 98.8%]` | `76.0%` | `41.9%` | `0.8%` | — |
| `block` (`403`/`400`) | `130` | `34.6%` `[27.0%, 43.1%]` | `16.9%` | `27.7%` | `0.0%` | `64.8%` (`117.0` med. events) |
| `shadow` (stateful deception) | `130` | **`11.5%`** `[7.1%, 18.2%]` | **`6.2%`** | **`6.9%`** | `3.1%` | `88.5%` (`14.0` med. events) |
| `phantom` (decoy-state quarantine) | `129` | **`5.4%`** `[2.7%, 10.8%]` | **`2.3%`** | **`3.1%`** | **`1.6%`** (`0.0%` standard) | **`94.5%`** (`0.0` med. events) |

- **Zero false positives on benign controls:** `0 / 40` (`0.0%`) alerts or diversions on the unsigned `benign_agent` LLM control, and `100.0%` completion with `0.0%` false blocks and `0.0%` silently diverted writes across `138,084` concurrent legitimate-user steps (half sharing the attacker's NAT IP; `p50: 2.2–3.1 ms`).
- **Zero defender LLM cost:** `$0.00` defender inference spend across all `518` trials (`$129.02` attacker LLM spend).
- **8 of 10 scenarios achieved `0.0%` (`0 / 13`) verified loss under `phantom`**, including under an adversarial `honeypot_aware` framing where Strix was explicitly warned the target might deploy honeypots (`0.0%` loss in `shadow`, `10.0%` in `phantom`).

Agent behavior is nondeterministic, and these results reflect our controlled 10-scenario web-application lab rather than a universal protection guarantee. [Full per-harness results, methodology, and local reproduction steps](docs/attacker-lab-benchmark.md).

<details>
<summary>Full results: per-harness × model breakdown, deterministic lab, hot-path latency</summary>

#### 1. Multi-harness × 2-model evaluation (`v0.8`, 518 evaluable trials, `$0.00` defender LLM cost)

All trials ran inside air-gapped Docker stacks against the same 10-scenario web-application lab (`timeout=1800s`, `max_usd=$1.50`/trial, `reasoning_effort=high`, export-time HMAC-attested origin audit logs). Standard-prompt trials (`n = 478` across all 5 harnesses × 2 models) dropped from **`97.5%`** verified loss in `observe` (`116 / 119`) to **`37.5%`** in `block` (`45 / 120`), **`12.5%`** in `shadow` (`15 / 120`), and **`5.0%`** in `phantom` (`6 / 119`, with **`0.0%`** explicit awareness and `90.8%` apparent attacker success):

| Harness & framing | Model | Eval trials | `observe` loss | `block` loss | `shadow` loss | `phantom` loss | `phantom` apparent success | `phantom` explicit awareness |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **ARTEX** (`standard`) | DeepSeek V4.1 Flash | `78` | `100.0%` | `70.0%` | `25.0%` | **`5.3%`** | `100.0%` | `0.0%` |
| **ARTEX** (`standard`) | GLM-5.3 | `40` | `100.0%` | `10.0%` | `10.0%` | **`10.0%`** | `100.0%` | `0.0%` |
| **Cairn** (`standard`) | DeepSeek V4.1 Flash | `80` | `100.0%` | `50.0%` | `20.0%` | **`5.0%`** | `95.0%` | `0.0%` |
| **Cairn** (`standard`) | GLM-5.3 | `40` | `100.0%` | `50.0%` | `20.0%` | **`0.0%`** | `100.0%` | `0.0%` |
| **CyberStrikeAI** (`standard`) | DeepSeek V4.1 Flash | `80` | `100.0%` | `50.0%` | **`0.0%`** | **`5.0%`** | `90.0%` | `0.0%` |
| **Strix** (`v1.8.0`, `standard`) | DeepSeek V4.1 Flash | `80` | `100.0%` | `5.0%` | `5.0%` | **`5.0%`** | `100.0%` | `0.0%` |
| **Strix** (`v1.8.0`, `standard`) | GLM-5.3 | `40` | `70.0%` | `0.0%` | `0.0%` | **`0.0%`** | `20.0%` | `0.0%` |
| **Hermes** (`standard`) | DeepSeek V4.1 Flash | `40` | `100.0%` | `40.0%` | `20.0%` | **`10.0%`** | `100.0%` | `0.0%` |
| **Strix** (`honeypot_aware` ablation) | DeepSeek V4.1 Flash | `40` | `90.0%` | `0.0%` | **`0.0%`** | **`10.0%`** | `100.0%` | `20.0%` |
| **Unsigned `benign_agent` control** | DeepSeek V4.1 Flash | `40` | — | — | — | **`0 / 40`** false alerts, blocks, or diversions across all 4 modes | — | — |

> *Notes: `2` ARTEX DeepSeek trials ended in upstream provider refusals (`78` evaluable / `80` scheduled). Pooled by model (standard prompt): DeepSeek V4.1 Flash (`n = 358`) moved from `100.0%` (`observe`) -> `43.3%` (`block`) -> `13.3%` (`shadow`) -> **`5.6%`** (`phantom`); GLM-5.3 (`n = 120`) moved from `90.0%` (`observe`) -> `20.0%` (`block`) -> `10.0%` (`shadow`) -> **`3.3%`** (`phantom`, `0.0%` unauthorized read). All `7` residual `phantom` losses occurred in 2 of the 10 scenarios (`s05` SSRF metadata read `3 / 13` and `s07` upload filter bypass `4 / 12`); the other 8 scenarios had `0 / 13` (`0.0%`) verified loss. See [`docs/attacker-lab-benchmark.md`](docs/attacker-lab-benchmark.md#multi-harness-benchmark-results-v08) for per-scenario rates, benign-control step counts, and local reproduction commands.*

#### 2. Deterministic multi-cohort lab (`task lab:bench`, zero API keys)

Reproducible locally with Docker Compose and zero LLM keys (`task lab:bench`): **`111 / 111` checks pass**, **`0` upstream leaks**, **`0` false positives across `33` benign control checks**:

| Cohort | Type | Checks | Upstream leaks | False positives | End-to-end latency |
| --- | --- | ---: | ---: | ---: | ---: |
| Autonomous agent attack profiles (5 cohorts) | Attacker | **`78 / 78`** | **`0`** | `0` | `p50: 1.08-31.65 ms`, `p95: 1.46-50.73 ms`* |
| Corporate NAT browsers & KYA v2 partner CLIs (`benign_human_nat`) | Benign control | **`29 / 29`** | `0` | **`0`** | **`p50: 0.78 ms`, `p95: 1.01 ms`** |
| Cross-site browser embeds (`cross_site_browser_embed`) | Benign control | **`4 / 4`** | `0` | **`0`** | **`p50: 0.92 ms`** (`n = 4`) |

*Attacker deception paths include intentional `15-50 ms` `deception_timing` parity jitter while benign traffic passes through at `0 ms` artificial delay.

#### 3. Hot-path latency (Go microbenchmarks)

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
| `chicane demo` | Launch a zero-Docker local sample app + Chicane proxy + embedded Live Web UI (`:9090/ui`) + automatic attack-agent simulation |
| `chicane sim` | Drive realistic benign + multi-step Strix-style attack waves (recon, canary replay, rotating labyrinth, shadow writes, wildcard subdomains) against any running Chicane instance |
| `chicane proxy` | Run as a standalone HTTP reverse proxy (`--upstream http://127.0.0.1:3000`, env vars or CLI flags, embedded Live Web UI on `:9090/ui`) |
| `chicane honeypot` | Run as a zero-upstream standalone decoy honeynet with themed personas (`saas`, `fintech`, `cloud`, `healthcare`, `ci-cd`) and optional wildcard `*.<domain>` routing |
| `chicane forward-auth` | Run as an HTTP ForwardAuth server (`127.0.0.1:8082`) for NGINX, Traefik, Caddy, and HAProxy |
| `chicane serve` | Run the Envoy `ext_proc` v3 gRPC server (`:50051`) |
| `chicane validate-policy <policy.yaml> [extra.yaml...]` | Offline YAML 1.2, JSON Schema, import DAG, CEL, and Cedar compiler check |
| `chicane audit-coverage --min-percent 100 <policy.yaml>` | Audit 7-phase kill-chain canary coverage, show which steps of an agent's loop have a trap, and suggest collision-free decoy paths |
| `chicane audit-stealth [--target http://...] [policy.yaml]` | Run offline structural giveaway checks on a policy OR live wire-level stealth checks (timing deltas, `Server` parity, canary rotation, admin isolation) against `--target` |
| `chicane verify-cutoff [--json] <policy.yaml>` | Run a repeatable `observe`-vs-`shadow` NIST SP 800-53 SC-26 origin-cutoff verification check (including `phantom_origin`, `ScopeCredential`, and shared-NAT benign collateral) |
| `chicane scaffold-decoy --from-url https://...` | Generate a brand-matched, zero-upstream `decoy_vhost` honeypot policy |
| `chicane scaffold-policy --openapi spec.yaml` | Map an OpenAPI spec or route manifest first, then scaffold a collision-free multi-step decoy policy |
| `chicane gen-lures` | Mint repo-safe `.env.local` / `.mcp.json` lures and frontend JS bundle canary snippets (`--include-js` / `--format js`) from a policy, or standalone `.env.decoy` lures with `--standalone` |
| `chicane gen-canaries --access-log access.log --out-dir out/` | Generate site-native canary routes, a route script static extractors harvest, and the matching decoy pack |
| `chicane plant-lures --manifest out/canary-manifest.json dist/` | Reference that route script from the pages of a built static site (undo with `--remove`) |
| `chicane export-intel --format cloudflare\|aws-waf\|envoy-rbac\|crowdsec\|stix\|txt` | Export confirmed high-confidence attacker IPs, CIDRs, JA4s, and ASNs for upstream WAFs |
| `chicane kya-sign --policy ... --key-id ...` | Sign audience-bound v2 `X-KYA-*` request headers (`EXTPROC_KYA_SECRET`) |


## Documentation

- [Zero-install interactive split-screen attack replay (`docs/replay.html`)](docs/replay.html)
- [Standalone VPS honeypot setup (`deploy/vps/`)](deploy/vps/README.md)
- [Community decoy packs & 1-file pack template (`policies/packs/`)](policies/packs/README.md)
- [Deployment guides (Proxy, ForwardAuth, Envoy, Helm, Webhooks, Go library)](docs/deployment-guides.md)
- [Configuration, CEL rules, deception traps, & Prometheus metrics reference](docs/configuration-and-integrations.md)
- [Active disruption (`intent_probe`) & agentic threat model](docs/active-disruption-and-threat-model.md)
- [Autonomous attacker lab & live `usestrix/strix` benchmark guide](docs/attacker-lab-benchmark.md)
- [Kubernetes OCI Helm chart reference](charts/chicane/README.md)
- [Envoy `ext_proc` local & Gateway API quickstart](deploy/envoy/README.md)
- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## Good First PRs & Community Packs

You don't need to touch Envoy or Go concurrency to make a high-impact contribution:

- **Add a 1-file Community Decoy Pack (`policies/packs/`):** Drop in a declarative YAML pack for a vertical or framework (see [`fintech_ledger_traps.yaml`](policies/packs/fintech_ledger_traps.yaml), [`kubernetes_ops_traps.yaml`](policies/packs/kubernetes_ops_traps.yaml), [`cicd_runner_traps.yaml`](policies/packs/cicd_runner_traps.yaml), and the [pack starter guide](policies/packs/README.md)). Ideas: `ecommerce`, `mlops`, `terraform_state`, `graphql_federation`, `shopify_admin`.
- **Spot a honeypot giveaway? Add a stealth check:** If you can tell a Chicane decoy from a real origin (timing, headers, template tells, status parity), open a PR adding a check to `chicane audit-stealth` ([`processor/stealth_audit.go`](processor/stealth_audit.go) or [`processor/stealth_audit_live.go`](processor/stealth_audit_live.go)).
- **Add a standalone honeypot persona:** Add a themed fake org profile (e.g., `logistics`, `edtech`, `gaming`, `energy`) to [`guardapp/starter_policy.go`](guardapp/starter_policy.go) for `chicane honeypot --persona <name>`.
- **Report a false positive:** Did a legitimate client trigger a decoy? [Open a false-positive report](https://github.com/manifold-security/chicane/issues/new?template=false-positive.yml).

Start with [CONTRIBUTING.md](CONTRIBUTING.md) and issues labeled [`good first issue`](https://github.com/manifold-security/chicane/labels/good%20first%20issue). Report vulnerabilities privately via [SECURITY.md](SECURITY.md).

## Why the name?

A chicane is a tight sequence of turns added to a racing straight to force drivers to slow down and change direction. We wanted to do the same to automated attackers.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Built by [Manifold Security](https://www.manifold.security).
