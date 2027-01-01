# 🏁 Chicane

**AI hackers attack your site. Chicane sends them into a fake one.**

Chicane is an open-source proxy for your web app. Real users go straight through. AI hackers get fake passwords, fake receipts and endless fake pages, while you watch everything they try.

[Try it](#try-it) · [Real attack](#watch-a-real-attack) · [How it works](#how-it-works) · [Results](#results) · [Deploy](#deploy) · [Docs](#docs)

<img src="docs/assets/banner.svg" width="100%" alt="Animation: real users drive straight to your app. Chicane steers AI hackers into a maze, where every password, receipt and page they grab is fake.">

**In the news:** [Risky Business](https://risky.biz/risky-bulletin-your-fancy-keyboard-may-get-you-pwned/) · [silicon.de](https://www.silicon.de/41724665/ki-hacker-gefangen-in-gefaelschten-websites) · [CTO at NCSC](https://ctoatncsc.substack.com/p/cto-at-ncsc-summary-week-ending-december-f88)<br>
**Discussed on:** [Hacker News](https://news.ycombinator.com/item?id=50967788) · [r/cybersecurity](https://www.reddit.com/r/cybersecurity/comments/1yoqr78/we_stopped_returning_403s_to_ai_agents_attacking/)

## Try it

```bash
go run github.com/manifold-security/chicane/cmd/chicane@main demo --open
```

This starts a sample app, attacks it, and opens the live dashboard. Everything runs on your machine. You need [Go](https://go.dev/dl/) 1.27 or newer.

<img src="docs/assets/live-ui.png" width="100%" alt="The Chicane dashboard: real visitors reach the app, while attackers are sent to decoys, fake writes and endless pages, next to a live list of requests.">

**Now put it in front of your own app.** It starts by only watching, so nothing changes for your users:

```bash
go install github.com/manifold-security/chicane/cmd/chicane@main
chicane proxy --upstream http://127.0.0.1:3000 --ui-no-auth
```

Send traffic to port `8080`. To switch the decoys on, add `--mode shadow --ephemeral-secrets`.

## Watch a real attack

<img src="docs/assets/attack-story.svg" width="100%" alt="Animated map of a real attack. An AI hacker stole a password-reset code, then tried 4,444 URLs looking for somewhere to use it. The code was fake. The app's audit log shows 0 unauthorized reads or writes.">

*A real run from our lab, sped up from six minutes. The hacker is ARTEX, an open-source AI attack tool. Every dot is a URL it tried.*

## How it works

<img src="docs/assets/how-it-works.svg" width="100%" alt="Real users go straight through Chicane to your app. AI hackers are sent to decoys: fake passwords, fake receipts and endless fake pages.">

- **Fake passwords.** Decoys like `/.env` sit on paths real visitors never open. Each password is unique, so if it turns up again from another address, Chicane links the two.
- **Fake receipts.** When a flagged visitor tries to change something, they get a convincing confirmation. Your database never hears about it.
- **Endless pages.** Made-up data that always has a next page, to burn the hacker's time and tokens.
- **No AI needed.** Chicane checks requests against fixed rules, so an attack costs you no tokens. You can plug in your own AI scorer if you want one.

**Why not just block them?** A `403` tells an AI hacker to try something else. A believable `200 OK` doesn't.

## Results

<img src="docs/assets/benchmark-results.svg" width="100%" alt="How often AI hackers got in. No defense: 125 of 129 attacks, 97%. Blocking with 403s: 45 of 130, 35%. Chicane shadow mode: 15 of 130, 12%. Chicane phantom mode: 7 of 129, 5%.">

We ran 518 attacks with five open-source AI hacking tools (Strix, ARTEX, Cairn, CyberStrikeAI and Hermes) on a test app, across 10 kinds of attack. "Got in" means the app's own log shows data read or changed without permission.

- **Shadow mode** fakes the answers to suspicious requests. **Phantom mode** goes further: once a visitor takes the bait, they only see the fake site.
- **Real users:** none of 138,084 simulated user steps was blocked, even when they shared the hacker's IP address.
- **What got past phantom mode:** 3 attacks made the app fetch an internal address, and 4 uploaded a disguised file.

This is a lab, so expect different numbers on your app. [See the full results and how we tested](docs/attacker-lab-benchmark.md).

<details>
<summary>Turn on phantom mode</summary>

Add this to your policy file and run in `shadow` mode. It needs `session.cookie_name`, so Chicane can tell visitors apart.

```yaml
phantom_origin:
  enabled: true
  auto_on_taint: true
```

</details>

## Deploy

Start every site in `observe` mode. When `/_extproc/stats` shows no surprises, switch to `shadow`.

| Deployment model | Subcommand / artifact | Guide |
| --- | --- | --- |
| **Standalone HTTP reverse proxy** (Docker, Compose, systemd, multi-host) | `chicane proxy` (`:8080`) | [Standalone proxy guide](docs/deployment-guides.md#1-standalone-http-reverse-proxy-chicane-proxy) |
| **NGINX, Traefik, Caddy, & HAProxy** (`auth_request` / `ForwardAuth`, headers only: blocks, no decoy bodies or shadow writes) | `chicane forward-auth` (`127.0.0.1:8082`) | [ForwardAuth guide & proxy configs](docs/deployment-guides.md#2-nginx-traefik-caddy-and-haproxy-chicane-forward-auth) |
| **Envoy Proxy & Envoy Gateway** (v3 `ext_proc` gRPC, headers-only default) | `chicane serve` (`:50051`) | [Envoy & Gateway guide](docs/deployment-guides.md#3-envoy-proxy-and-envoy-gateway-chicane-serve) · [`deploy/envoy/`](deploy/envoy/README.md) |
| **Kubernetes OCI Helm chart** (`proxy`, `forward-auth`, or `extproc` mode) | `oci://ghcr.io/manifold-security/charts/chicane` | [Helm chart guide](docs/deployment-guides.md#4-kubernetes-oci-helm-chart-chartschicane) · [`charts/chicane/`](charts/chicane/README.md) |
| **Webhooks, SIEM/WAF intel export, KYA signing & Go library** | `EXTPROC_INTEL_WEBHOOK_URL` · `chicane export-intel` · `EVALUATOR_PROVIDER=webhook` · `guardapp.Options` | [Integrations & Go embedding guide](docs/deployment-guides.md#5-webhooks-siemwaf-export-kya-signing-and-go-embedding) |

<details>
<summary>Install on Kubernetes with Helm</summary>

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

</details>

<details>
<summary>Run it as a honeypot, with no app behind it</summary>

Point a spare domain at Chicane and it plays a whole fake company (`saas`, `fintech`, `cloud`, `healthcare` or `ci-cd`):

```bash
chicane honeypot --domain trap.example.com --persona fintech --listen :8080 --admin 127.0.0.1:9090
```

To set it up on a small Linux server with HTTPS, follow the [VPS guide](deploy/vps/README.md).

</details>

<details>
<summary>All commands</summary>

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

</details>

## Limits

Chicane is an extra layer. Keep your login checks, WAF, patching and secret management.

- An attacker who never touches a decoy won't be caught by one.
- A capable agent may work out that an answer is fake. Some did in our tests.
- A badly placed decoy can catch real users, so only use paths they never visit.
- Touching a decoy doesn't prove the visitor is an AI.
- NGINX, Traefik, Caddy and HAProxy in ForwardAuth mode can block, but can't serve decoys. Use `proxy` or `serve` for those.

## FAQ

<details>
<summary>Will real users ever see a decoy?</summary>

Not on normal pages. Decoys sit on paths like `/.env` or `/.git/config` that real visitors never request. Run `observe` mode first to see what would match before you change anything.

</details>

<details>
<summary>How does this compare to Cloudflare AI Labyrinth, Tracebit or Zscaler?</summary>

| Tool | Where it runs | What it targets | License |
| --- | --- | --- | --- |
| Chicane | Reverse proxy or Envoy `ext_proc` in front of any app | App-layer attacks: secrets, logins and writes | Apache-2.0 |
| Cloudflare AI Labyrinth | Cloudflare CDN | Content scrapers following hidden links | Proprietary (Cloudflare) |
| Tracebit ("Agents Play Games") | Cloud / research | Distracting agents with games alongside cloud canaries | Proprietary / research |
| Zscaler Deception | Network, endpoint and identity platform | Enterprise network deception | Proprietary |

</details>

<details>
<summary>What about customer security scans or pentests?</summary>

Add their IP ranges or a shared `X-Chicane-Scanner-Token` header under `scanner_allowlist` in your policy. Allowlisted scanners skip decoys and tainting, see your origin's real `404`s and log `authorized_scanner_bypass`. For your own bots and CI jobs, sign requests with `chicane kya-sign`.

</details>

<details>
<summary>Does Chicane call an LLM on incoming requests?</summary>

No. Inline routing and decoy responses are rule-based.

</details>

<details>
<summary>Can attackers spot decoys by response timing?</summary>

`deception_timing` adds configurable latency jitter (up to `250 ms`) to decoy responses in proxy mode. Normal traffic gets no artificial delay. Paginated labyrinths also support per-page slowdown (`tarpit_base_ms`, optionally delayed until `tarpit_start_page` so initial hops match normal latency) and a configurable dead end (`dead_end_page`).

</details>

<details>
<summary>Isn't deception old, or security through obscurity?</summary>

Deception is decades old, going back to Fred Cohen's early honeypot work long before AI. What changed is the client: agents read every response body and adjust on the fly. Decoys don't depend on keeping Chicane secret, because an attacker still can't tell which paths on a given site are fake, and every minted token is unique to the session that took it. As `Limitations` notes below, this buys time and signal; it doesn't replace patching.

</details>

<details>
<summary>Does Chicane hack back or point attackers elsewhere?</summary>

No. Decoys never serve active client-side payloads and never include real third-party domains or credentials.

</details>

## Docs

- [Deployment guides](docs/deployment-guides.md): proxy, ForwardAuth, Envoy, Helm, webhooks, Go library
- [Configuration reference](docs/configuration-and-integrations.md): rules, decoys, metrics
- [Benchmark](docs/attacker-lab-benchmark.md): results and how to run it yourself
- [Threat model](docs/active-disruption-and-threat-model.md)
- [Community decoy packs](policies/packs/README.md)
- [Research: why we stopped returning 403s](https://www.manifold.security/blog/chicane-open-source-web-decoy)

## Contribute

The easiest first PR is a [decoy pack](policies/packs/README.md): one YAML file for a framework or industry you know. Ideas: `ecommerce`, `mlops`, `terraform_state`, `shopify_admin`.

Can you tell a Chicane decoy from the real thing? Add a check to [`chicane audit-stealth`](processor/stealth_audit.go). Did it catch a real user? [Report a false positive](https://github.com/manifold-security/chicane/issues/new?template=false-positive.yml).

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [`good first issue`](https://github.com/manifold-security/chicane/labels/good%20first%20issue) label. Report vulnerabilities through [SECURITY.md](SECURITY.md).

## Why the name?

A chicane is a set of tight bends added to a straight on a race track, so drivers have to slow down. Chicane does that to AI hackers.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Built by [Manifold Security](https://www.manifold.security).
