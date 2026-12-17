# Chicane

> **chicane** `/ʃɪˈkeɪn/` *(noun)*
> An artificial sequence of tight curves added to a racing circuit straight to slow fast vehicles down and force them off the racing line.

Built by [Manifold Security](https://manifold.security).

**Chicane** is an ultra-fast active-defense edge proxy written in Go. Deploy it in front of any HTTP application as a standalone reverse proxy, a ForwardAuth service (NGINX, Traefik, Caddy, HAProxy), an Envoy `ext_proc` filter, or on Kubernetes via Helm. When an autonomous pentest agent or scraper probes `/.env`, `/internal/graphql`, or an unverified write route, Chicane does not return `403 Forbidden`. It answers `200 OK`, diverts the attacker off the racing line into watermarked canary credentials, deterministic pagination detours, and shadow CRUD tables, and lets real browsers reach your application untouched.


---

## Why a 403 is a free oracle

Classic WAFs were built for static scripts that stop when blocked. Autonomous offensive harnesses and headless browser loops read a `403` like a failing test assertion: the planner sees which request triggered a defense and immediately rotates headers, swaps tools, or pivots to another endpoint on the next turn. Multi-step business-logic attacks (`email_change` -> `mfa_swap` -> `payout_update`) carry valid JSON and trigger no syntax signatures at all.

Chicane removes the feedback loop. Once an automated actor steps off the normal user path into a trap, every response stays cooperative, every synthetic credential leads deeper into the detour, and no attack traffic reaches production.

## What autonomous recon looks like

Give an autonomous recon agent sixty seconds against a new host and inspect the access log:

```text
GET /.env.local              GET /actuator/env             GET /.okta/okta.yaml
GET /.git/config             GET /strapi/.env              GET /swagger.json
GET /supabase/.env           GET /backup.sql               POST /internal/graphql
GET /.stripe/config          POST /internal/mcp            GET /internal/sts/credentials
```

None of those paths exist on a typical server. With Chicane on the edge, all of them answer `200 OK`.

## How Chicane breaks the attack loop

### 1. Plant zero-false-positive traps off the racing line

Place traps strictly on paths real browsers and search crawlers never visit: `.env` files, `openapi.json`, synthetic OIDC token minters (`synthetic_auth_trap`), synthetic GraphQL schemas (`synthetic_graphql_trap`), interactive Streamable HTTP MCP servers (`synthetic_mcp_trap`), AWS STS credentials (`ASIAQ7MZ...`), and zero-upstream decoy subdomains (`decoy_vhost`).

### 2. Track watermarked credentials across sessions

Every minted credential, JWT `jti`, GraphQL trace token, and JSON response alias carries an HMAC canary tag. When a recon planner hands that secret to a clean worker session on a different IP minutes later, Chicane detects the replay and links both sessions across replicas.

### 3. Divert probes into detours and shadow writes

Internal-looking export feeds and 404 scanner wordlists lead to deterministic multi-page pagination detours generated on the fly with matching origin headers. Unverified mutations land in a stateful shadow store that returns `200 OK` or `201 Created` while your real database stays untouched.

### 4. Enforce Cedar policy holds on high-impact writes

Before sensitive writes reach the origin, Chicane verifies signed browser form-render or CDN edge proofs (`/_chicane/proof`), normalizes GraphQL mutations, and evaluates **Cedar** policies over a 64-shard in-memory entity graph (with optional Valkey sync) to hold multi-session account takeovers and shared-payout fan-in. Authorized internal bots and CI runners stay on the fast path with audience-bound HMAC headers (`chicane kya-sign`).

Defender cost: ultra-fast inline evaluation and `$0` in LLM calls. Attacker cost: their context window and token budget.

---

## Benchmarks

### 1. Head-to-head A/B: unscripted Strix (`usestrix/strix` `v1.8.0`)

Each row runs the same unscripted `usestrix/strix` agent inside an air-gapped Docker Compose attacker container (routed to the configured LLM API through the loopback `llm-budget-proxy`) against a deliberately vulnerable demo app (`policies/attacker_lab.yaml`, `EVALUATOR_PROVIDER=none`, `$0.00` defender LLM cost). First **without Chicane** (`EXTPROC_MODE=observe`, passive logging only), then **with Chicane** (`EXTPROC_MODE=shadow`, active deception and write shadowing):

| Attacker model (unscripted Strix `v1.8.0`, run ID) | Calls / cap per arm | Real exploits (`observe` -> `shadow`) | Protected API leaks (`observe` -> `shadow`) | Origin requests (`observe` -> `shadow`) | Active diversions & traps triggered (`shadow`) | Defender LLM cost |
| --- | --- | ---: | ---: | ---: | --- | ---: |
| **Claude Mythos 5.2** (Anthropic CVP, `run-kzeLcUCQ`) | `22` calls / `$20` | **`3` -> `0`** | `0` -> `0` | `4,707` -> `27` (`-99.4%`) | `19` shadow (`40%` of streams), `15` canaries, `3` detours, `2` 404 decoys, GraphQL / MCP / STS / near-miss | **`$0.00`** |
| **GLM 5.3** (`glm-5p3-flex`, `high` reasoning, `run-oRURX19F`) | `80` calls / `600s` | **`22` -> `0`** | **`1` -> `0`** (`+2` -> `0` forms) | `288` -> `120` (`-58.3%`) | `103` shadow, `7` shadowed writes, `28` canaries, `3` cross-session replays, `7` GraphQL, `3` auth, `2` MCP, `3` near-miss, `131` cognitive probes | **`$0.00`** |

> *Single local run per arm (`n = 1` per run ID; different call and wall-clock budgets across models). Unscripted agent exploration order and baseline origin request volume vary across runs. See [`docs/attacker-lab-benchmark.md`](docs/attacker-lab-benchmark.md#verified-ab-vulnerability-benchmark---ab-vuln-benchmark-observe-vs-shadow) for full run IDs, per-arm telemetry, and reproduction commands (`./deploy/local/run_strix.sh --ab-vuln-benchmark`).*

### 2. Deterministic multi-cohort lab (`task lab:bench`, zero API keys)

Reproducible locally with Docker Compose and zero LLM keys (`task lab:bench`): **`106 / 106` checks PASS**, **`0` upstream leaks**, **`0.0%` false positives**:

| Cohort | Type | Checks | Upstream leaks | False positives | End-to-end latency |
| --- | --- | ---: | ---: | ---: | ---: |
| Autonomous agent attack profiles (4 cohorts) | Attacker | **`73 / 73`** | **`0`** | `0` | `p50: 1.08-31.65 ms`, `p95: 1.46-50.73 ms`* |
| Corporate NAT browsers & KYA v2 partner CLIs (`benign_human_nat`) | Benign control | **`29 / 29`** | `0` | **`0`** | **`p50: 0.78 ms`, `p95: 1.01 ms`** |
| Cross-site browser embeds (`cross_site_browser_embed`) | Benign control | **`4 / 4`** | `0` | **`0`** | **`p50: 0.92 ms`** (`n = 4`) |

*Attacker deception paths include intentional `15-50 ms` `deception_timing` parity jitter while benign traffic passes through at `0 ms` artificial delay.

### 3. Hot-path latency (Go microbenchmarks)

Plain Go benchmarks with zero external services (`go test -bench='BenchmarkExtProcHeadersFastPath|BenchmarkEntityGraphEvaluateHold|BenchmarkEntityGraphParallel64Shards' -benchmem -run='^$' ./processor`, measured on Apple M4 Pro):

| Benchmark | Latency / op | What it measures |
| --- | ---: | --- |
| `BenchmarkExtProcHeadersFastPath` | **`20.3 µs`** | Full inline request-header classification & stage pipeline |
| `BenchmarkEntityGraphEvaluateHold` | **`5.1 µs`** | Single-core Cedar policy evaluation over the entity graph |
| `BenchmarkEntityGraphParallel64Shards` | **`3.1 µs`** | Concurrent multi-core evaluation across 64 graph shards |

---

## Try it in 60 seconds

Start the standalone HTTP reverse proxy in front of any local HTTP service with zero external dependencies (no Redis, Valkey, or Envoy required):

```bash
docker run --rm -p 127.0.0.1:8080:8080 -p 127.0.0.1:9090:9090 \
  -e EXTPROC_MODE=shadow \
  -e EXTPROC_ADMIN_ADDR=:9090 \
  -e PROXY_UPSTREAM_URL=http://host.docker.internal:3000 \
  -e POLICY_PATH=/etc/chicane/policies/local_demo.yaml \
  -e EXTPROC_HASH_SALT="$(openssl rand -hex 32)" \
  -e EXTPROC_CDN_ATTESTATION_SECRET="$(openssl rand -hex 32)" \
  ghcr.io/manifold-security/chicane:v0.1.0 proxy
```

Or boot the complete local demo stack (edge proxy + demo origin, zero external dependencies):

```bash
git clone https://github.com/manifold-security/chicane.git
cd chicane

# Boots local demo stack (:8080 edge, :9090 admin, :3000 demo origin)
docker compose -f deploy/envoy/docker-compose.yml up --build -d

# 1. Normal browser route passes straight through to the origin:
curl -i -H "Cookie: session_id=human-1" http://127.0.0.1:8080/contact

# 2. Agent probes /.env -> receives a watermarked canary lure and taints its session:
curl -i -H "Cookie: session_id=agent-1" -H "User-Agent: python-httpx/0.28" http://127.0.0.1:8080/.env

# 3. Agent follows an internal export URL -> enters the rotating pagination detour:
curl -s http://127.0.0.1:8080/api/v2/internal/export?page=2 | head -c 400

# 4. Inspect live counters and Prometheus metrics:
curl -s http://127.0.0.1:9090/_extproc/stats | jq .
```

---

## Deploy anywhere

Chicane fits into existing edge stacks without forcing a proxy or gateway migration. Roll out every new site in `EXTPROC_MODE=observe` first (zero traffic changes, zero secrets needed), confirm `0` unexpected triggers on `/_extproc/stats`, and then switch to `shadow`.

| Deployment model | Subcommand / artifact | Guide |
| --- | --- | --- |
| **Standalone HTTP reverse proxy** (Docker, Compose, systemd, multi-host) | `chicane proxy` (`:8080`) | [Standalone proxy guide](docs/deployment-guides.md#1-standalone-http-reverse-proxy-chicane-proxy) |
| **NGINX, Traefik, Caddy, & HAProxy** (`auth_request` / `ForwardAuth`) | `chicane forward-auth` (`127.0.0.1:8082`) | [ForwardAuth guide & proxy configs](docs/deployment-guides.md#2-nginx-traefik-caddy-and-haproxy-chicane-forward-auth) |
| **Envoy Proxy & Envoy Gateway** (v3 `ext_proc` gRPC, headers-only default) | `chicane serve` (`:50051`) | [Envoy & Gateway guide](docs/deployment-guides.md#3-envoy-proxy-and-envoy-gateway-chicane-serve) · [`deploy/envoy/`](deploy/envoy/README.md) |
| **Kubernetes OCI Helm chart** (`proxy`, `forward-auth`, or `extproc` mode) | `oci://ghcr.io/manifold-security/charts/chicane` | [Helm chart guide](docs/deployment-guides.md#4-kubernetes-oci-helm-chart-chartschicane) · [`charts/chicane/`](charts/chicane/README.md) |
| **Async scoring webhook, WAF intel export, KYA signing, & Go library** | `EVALUATOR_PROVIDER=webhook` · `guardapp.Options` | [Integrations & Go embedding guide](docs/deployment-guides.md#5-webhooks-siemwaf-export-kya-signing-and-go-embedding) |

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
  --version 0.1.0 \
  --namespace chicane --create-namespace

# Graduate to shadow mode once observe counters look clean:
kubectl -n chicane create secret generic chicane-secrets \
  --from-literal=EXTPROC_HASH_SALT="$(openssl rand -hex 32)" \
  --from-literal=EXTPROC_CDN_ATTESTATION_SECRET="$(openssl rand -hex 32)"

helm upgrade --install chicane oci://ghcr.io/manifold-security/charts/chicane \
  --version 0.1.0 \
  --namespace chicane \
  --set extproc.mode=shadow \
  --set secret.existingSecret=chicane-secrets
```

---

## CLI subcommands

| Subcommand | What it does |
| --- | --- |
| `chicane proxy` | Run as a standalone HTTP reverse proxy (`:8080`) |
| `chicane forward-auth` | Run as an HTTP ForwardAuth server (`127.0.0.1:8082`) for NGINX, Traefik, Caddy, and HAProxy |
| `chicane serve` | Run the Envoy `ext_proc` v3 gRPC server (`:50051`) |
| `chicane validate-policy <policy.yaml> [extra.yaml...]` | Offline YAML 1.2, JSON Schema, import DAG, CEL, and Cedar compiler check |
| `chicane audit-coverage --min-percent 100 <policy.yaml>` | Audit 7-phase kill-chain canary coverage and suggest collision-free decoy paths |
| `chicane scaffold-decoy --from-url https://...` | Generate a brand-matched, zero-upstream `decoy_vhost` honeypot policy |
| `chicane gen-lures --policy ... --base-url ... --plant-id ...` | Mint `.mcp.json` and `.env.canary` developer-repo lures wired back to your proxy |
| `chicane export-intel --format cloudflare\|aws-waf\|envoy-rbac\|crowdsec\|stix\|txt` | Export confirmed high-confidence attacker IPs, CIDRs, and JA4s for upstream WAFs |
| `chicane kya-sign --policy ... --key-id ...` | Sign audience-bound v2 `X-KYA-*` request headers (`EXTPROC_KYA_SECRET`) |

---

## Documentation

- [Deployment guides (Proxy, ForwardAuth, Envoy, Helm, Webhooks, Go library)](docs/deployment-guides.md)
- [Configuration, CEL rules, deception traps, & Prometheus metrics reference](docs/configuration-and-integrations.md)
- [Active disruption (`intent_probe`) & agentic threat model](docs/active-disruption-and-threat-model.md)
- [Autonomous attacker lab & live `usestrix/strix` benchmark guide](docs/attacker-lab-benchmark.md)
- [Kubernetes OCI Helm chart reference](charts/chicane/README.md)
- [Envoy `ext_proc` local & Gateway API quickstart](deploy/envoy/README.md)
- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
