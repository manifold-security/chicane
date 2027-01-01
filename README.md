# Chicane

**AI hackers attack your site. Chicane sends them into a fake one.**

Chicane is an open-source proxy for your web app. Real users go straight through. AI hackers get fake passwords, fake receipts and endless fake pages, while you watch everything they try.

[Try it](#try-it) · [Real attack](#watch-a-real-attack) · [How it works](#how-it-works) · [Results](#results) · [Deploy](#deploy) · [Docs](#docs)

<img src="docs/assets/banner.svg" width="100%" alt="Animation: real users drive straight to your app. Chicane steers AI hackers into a maze, where every password, receipt and page they grab is fake.">

**In the news:** [Help Net Security](https://www.helpnetsecurity.com/2026/12/31/chicane-open-source-deception-proxy-ai-attackers/) · [Risky Business](https://risky.biz/risky-bulletin-your-fancy-keyboard-may-get-you-pwned/) · [silicon.de](https://www.silicon.de/41724665/ki-hacker-gefangen-in-gefaelschten-websites) · [CTO at NCSC](https://ctoatncsc.substack.com/p/cto-at-ncsc-summary-week-ending-december-f88)<br>
**Discussed on:** [Hacker News](https://news.ycombinator.com/item?id=50967788) · [r/cybersecurity](https://www.reddit.com/r/cybersecurity/comments/1yoqr78/we_stopped_returning_403s_to_ai_agents_attacking/)

## Try it

Everything here runs on your machine. You need [Go](https://go.dev/dl/) 1.27 or newer.

### 1. See who is probing your site

Your access log already knows. Point Chicane at it, with nothing to install on your server:

```bash
go run github.com/manifold-security/chicane/cmd/chicane@main check-log --open access.log
```

<img src="docs/assets/check-log.svg" width="100%" alt="Terminal animation on a sample log. Out of 102 visitors, 4 asked for a decoy. One of them asked for /.env and /.git/config, got a login to work on the third try, then changed a user.">

You get every visitor who went for a decoy like `/.env`, and what they did next. It reads NGINX, Apache and Cloudflare logs, and your log never leaves your machine. You can also start with our [sample log](https://raw.githubusercontent.com/manifold-security/chicane/main/docs/samples/access.log). [How to read the report](docs/deployment-guides.md#check-your-logs-first-chicane-check-log)

### 2. Watch Chicane trap an attack

```bash
go run github.com/manifold-security/chicane/cmd/chicane@main demo --open --loop
```

This starts a sample app, keeps attacking it, and opens the live dashboard.

<img src="docs/assets/live-ui.png" width="100%" alt="The Chicane dashboard. It says 18 of 24 requests were trapped. Two visitors go straight to the app. Four flagged scripts go around a bend into decoys, endless pages and fake receipts.">

### 3. Put it in front of your app

It starts by only watching, so nothing changes for your users:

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

- Decoys like `/.env` sit on paths real visitors never open, and hand out fake passwords. Each password is unique, so if it turns up again from another address, Chicane links the two.
- When a flagged visitor tries to change something, they get a convincing confirmation. Nothing reaches your database.
- Chicane invents data that always has one more page. Every page costs the hacker time and tokens.
- Chicane checks requests against fixed rules, so an attack costs you no AI tokens. You can plug in your own AI scorer if you want one.

Blocking tells an AI hacker to try something else. A `403` is a clear signal, and a believable `200 OK` isn't.

## Results

<img src="docs/assets/benchmark-results.svg" width="100%" alt="How often AI hackers got in. No defense: 125 of 129 attacks, 97%. Blocking with 403s: 45 of 130, 35%. Chicane shadow mode: 15 of 130, 12%. Chicane phantom mode: 7 of 129, 5%.">

We ran 518 attacks with five open-source AI hacking tools (Strix, ARTEX, Cairn, CyberStrikeAI and Hermes) on a test app, across 10 kinds of attack. "Got in" means the app's own log shows data read or changed without permission.

- Shadow mode fakes the answers to suspicious requests. Phantom mode goes further. Once a visitor takes the bait, they only see the fake site.
- Chicane blocked none of the 138,084 simulated user steps, even when users shared the hacker's IP address.
- Seven attacks got past phantom mode. Three made the app fetch an internal address, and four uploaded a disguised file.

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

Start every site in `observe` mode. Check `/_extproc/stats` for rules that match real users. If there are none, switch to `shadow`.

| Where you run it | Command | Guide |
| --- | --- | --- |
| Standalone HTTP reverse proxy (Docker, Compose, systemd, several hosts) | `chicane proxy` (`:8080`) | [Standalone proxy guide](docs/deployment-guides.md#1-standalone-http-reverse-proxy-chicane-proxy) |
| NGINX, Traefik, Caddy and HAProxy (`auth_request` / `ForwardAuth`). Sees only headers, so it can block but can't serve decoys | `chicane forward-auth` (`127.0.0.1:8082`) | [ForwardAuth guide and proxy configs](docs/deployment-guides.md#2-nginx-traefik-caddy-and-haproxy-chicane-forward-auth) |
| Envoy Proxy and Envoy Gateway (v3 `ext_proc` gRPC) | `chicane serve` (`:50051`) | [Envoy and Gateway guide](docs/deployment-guides.md#3-envoy-proxy-and-envoy-gateway-chicane-serve) · [`deploy/envoy/`](deploy/envoy/README.md) |
| Kubernetes, with the Helm chart (`proxy`, `forward-auth` or `extproc` mode) | `oci://ghcr.io/manifold-security/charts/chicane` | [Helm chart guide](docs/deployment-guides.md#4-kubernetes-oci-helm-chart-chartschicane) · [`charts/chicane/`](charts/chicane/README.md) |
| Vercel, Next.js, Cloudflare Workers and Node.js apps. Only suspicious paths go to Chicane, so real pages add `0 ms` | `--relay-addr` (`POST /_extproc/relay`) | [Vercel and hosted platforms guide](docs/deploy-vercel.md) · [`deploy/vercel/`](deploy/vercel/README.md) · [`deploy/cloudflare/`](deploy/cloudflare/README.md) |
| Webhooks, TAXII 2.1, STIX and WAF export, signed requests, Go library | `GET /taxii2/` · `EXTPROC_INTEL_WEBHOOK_URL` · `chicane export-intel` · `chicane replay` | [Integrations and Go guide](docs/deployment-guides.md#5-webhooks-siemwaf-export-kya-signing-and-go-embedding) |

<details>
<summary>Install on Kubernetes with Helm</summary>

```bash
# Start in observe mode (no secrets needed):
helm upgrade --install chicane oci://ghcr.io/manifold-security/charts/chicane \
  --namespace chicane --create-namespace

# Switch to shadow mode when no rule matches real users:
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

Point a spare domain at Chicane and it pretends to be a company (`saas`, `fintech`, `cloud`, `healthcare` or `ci-cd`):

```bash
chicane honeypot --domain trap.example.com --persona fintech --listen :8080 --admin 127.0.0.1:9090
```

To set it up on a small Linux server with HTTPS, follow the [VPS guide](deploy/vps/README.md).

</details>

<details>
<summary>All commands</summary>

| Subcommand | What it does |
| --- | --- |
| `chicane demo` | Start a sample app, the proxy and the dashboard (`:9090/ui`), then attack the app. Does not need Docker |
| `chicane sim` | Send normal traffic and multi-step attacks to a running Chicane instance |
| `chicane proxy` | Run as an HTTP reverse proxy in front of `--upstream`, with the dashboard on `:9090/ui` |
| `chicane check-log access.log` | Show who asked for a decoy in an NGINX, Apache or Cloudflare log, and what they did next. Runs offline |
| `chicane honeypot` | Run as a fake company with no app behind it. Can also answer for every `*.<domain>` |
| `chicane forward-auth` | Run as an HTTP ForwardAuth server (`127.0.0.1:8082`) for NGINX, Traefik, Caddy, and HAProxy |
| `chicane serve` | Run the Envoy `ext_proc` v3 gRPC server (`:50051`) |
| `chicane validate-policy <policy.yaml> [extra.yaml...]` | Check a policy offline: YAML, schema, imports, CEL and Cedar |
| `chicane audit-coverage --min-percent 100 <policy.yaml>` | Show which steps of an attack have a decoy, and suggest decoy paths that don't clash with your routes |
| `chicane audit-stealth [--target http://...] [policy.yaml]` | Look for signs that give a decoy away, either in a policy file or on a live `--target` (timing, `Server` header, repeated canaries, exposed admin paths) |
| `chicane verify-cutoff [--json] <policy.yaml>` | Compare `observe` and `shadow` to prove that flagged visitors stop reaching your app and users on the same IP still do (NIST SP 800-53 SC-26) |
| `chicane scaffold-decoy --from-url https://...` | Generate a honeypot policy (`decoy_vhost`) that looks like the site at that URL |
| `chicane scaffold-policy --openapi spec.yaml` | Generate a decoy policy that doesn't clash with the routes in an OpenAPI spec or route list |
| `chicane gen-lures` | Create fake `.env.local` and `.mcp.json` files that are safe to commit. `--include-js` adds snippets for frontend bundles, and `--standalone` creates `.env.decoy` without a policy |
| `chicane gen-canaries --access-log access.log --out-dir out/` | Generate decoy routes that look like your site's own, a script that exposes them to scanners, and the matching decoy pack |
| `chicane plant-lures --manifest out/canary-manifest.json dist/` | Add that script to the pages of a built static site. `--remove` undoes it |
| `chicane export-intel --format cloudflare\|aws-waf\|envoy-rbac\|crowdsec\|stix\|txt` | Export confirmed attacker IPs, CIDRs, JA4s and ASNs for your WAF |
| `chicane kya-sign --policy ... --key-id ...` | Sign requests from your own bots with v2 `X-KYA-*` headers (`EXTPROC_KYA_SECRET`), so they skip decoys |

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

No. Fixed rules route each request and choose the decoy response.

</details>

<details>
<summary>Can an attacker spot decoys by response timing?</summary>

`deception_timing` adds bounded latency to decoy responses in proxy mode, while normal traffic gets `0 ms`. You can use flat jitter (`min_ms`/`max_ms`, up to `250 ms`), realistic per-endpoint classes (`endpoint_aware: true` — fast for `/.env`, slower for auth and LLM routes), or depth-scaled progressive pacing (`progressive: true`, capped below `24 s` so agents wait rather than disconnect). Endless pages can also slow down page by page (`tarpit_base_ms`), start at normal speed (`tarpit_start_page`) and stop at a page you choose (`dead_end_page`).

</details>

<details>
<summary>Can an attacker expose Chicane by submitting a write and reading it back?</summary>

Not on routes backed by `stateful_shadow_crud`. When a flagged session creates or edits a record, Chicane stores that change per session in Valkey/Redis and serves it back on subsequent `GET` readbacks. The attacker sees their own change persist while your real database stays untouched.

</details>

<details>
<summary>Does a decoy hit actually alert someone and protect my real app?</summary>

Yes. Every confirmed hit logs structured OpenTelemetry JSON (`defense.is_decoy=true`, `defense.rule_id`), increments Prometheus counters, serves TAXII 2.1 feeds (`/taxii2/`), and pushes HMAC-signed alerts to `EXTPROC_INTEL_WEBHOOK_URL` for Slack, PagerDuty or your SIEM. With `cross_policy_taint`, a hit on a standalone decoy subdomain immediately shadows or blocks that visitor on your real production policies too.

</details>

<details>
<summary>Can an AI agent with a real built-in browser bypass Chicane?</summary>

Using a real Chromium browser removes naive User-Agent and JavaScript tells, but Chicane does not depend on them alone. `protected_writes`, `entity_graph` Cedar invariants (e.g. account-history and shared-destination rules), `stateful_shadow_crud`, `canary_replay` tokens, wire header-order fingerprints and `ja4_campaign` all apply to real-browser sessions without blocking normal users.

</details>

<details>
<summary>Can an attacker flood the decoys and take down the proxy?</summary>

No. Every expensive path has a hard cap and sheds load cleanly: at most `256` delayed responses and `64` slow-drip streams per policy, per-session concurrency limits (`max_concurrent_per_session`), bounded LRU session tables, a `4 MiB` cap on generated `bulk_export` responses, and `failure_mode_allow: true` in Envoy `ext_proc` mode so real users keep flowing even under flood.

</details>

<details>
<summary>Isn't deception old, or security through obscurity?</summary>

Deception is decades old and goes back to Fred Cohen's early honeypot work. What changed is the attacker. AI agents read every response and adjust to it.

Decoys still work when the attacker knows you run Chicane. They can't tell which paths on your site are fake, and every fake token is unique to the session that took it. Deception slows attackers down and shows you what they want. It doesn't replace patching.

</details>

<details>
<summary>Does Chicane hack back or point attackers elsewhere?</summary>

No. Decoys don't run code on the visitor's machine, and never include real third-party domains or credentials.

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
