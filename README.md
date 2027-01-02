# Chicane

**Blocked attackers find another way in. Chicane gives them a fake one.**

Chicane is an open-source proxy for your web app. Real users go straight through. When an AI attacker tries something suspicious, Chicane answers with believable fake data or a fake confirmation and logs what the attacker tried.

[Real attack](#the-same-attack-twice) · [Try it](#try-it) · [Set it up](#3-put-it-in-front-of-your-app) · [Results](#results) · [How it works](#how-it-works) · [Docs](#docs)

<img src="docs/assets/banner.svg" width="100%" alt="Animation: real users drive straight to your app. Chicane steers AI hackers into a maze, where every password, receipt and page they grab is fake.">

**In the news:** [Help Net Security](https://www.helpnetsecurity.com/2026/12/31/chicane-open-source-deception-proxy-ai-attackers/) · [Risky Business](https://risky.biz/risky-bulletin-your-fancy-keyboard-may-get-you-pwned/) · [silicon.de](https://www.silicon.de/41724665/ki-hacker-gefangen-in-gefaelschten-websites) · [CTO at NCSC](https://ctoatncsc.substack.com/p/cto-at-ncsc-summary-week-ending-december-f88)<br>
**Discussed on:** [Hacker News](https://news.ycombinator.com/item?id=50967788) · [r/cybersecurity](https://www.reddit.com/r/cybersecurity/comments/1yoqr78/we_stopped_returning_403s_to_ai_agents_attacking/)

## The same attack twice

<a href="https://www.manifold.security/chicane/replay"><img src="docs/assets/paired-attack.svg" width="640" alt="Animated replay of one AI attacker that ran twice with the goal of reading the admin's profile. Blocked with 403 errors, it kept trying for 30 minutes and got in somewhere else, changing the admin's account and making itself admin. With Chicane shadow mode, it believed a fake profile and stopped after about 8 minutes without getting in."></a>

*Two recorded runs of ARTEX, an open-source AI attack tool, from our lab. Both had the same goal and faced the same detection rules.*

[**Watch the interactive replay**](https://www.manifold.security/chicane/replay). It has four pairs of runs with the attacker's own notes, including one where Chicane failed.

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

Install Chicane and start it in front of your app. It begins in `observe` mode, which changes nothing for your users:

```bash
go install github.com/manifold-security/chicane/cmd/chicane@main
chicane proxy --upstream http://127.0.0.1:3000 --learn chicane-policy.yaml
```

1. Send traffic to port `8080` and use your app normally.
2. Press Ctrl-C. `chicane-policy.yaml` now holds your session cookie, the routes worth protecting and decoys for paths scanners probe. Review it.
3. Add a few rules for requests your own frontend never sends.
4. Restart with that policy in `shadow` mode.

The [getting started guide](docs/getting-started.md) walks through each step, including a complete example policy, phantom mode and running behind an HTTPS proxy.

## Results

<img src="docs/assets/benchmark-results.svg" width="100%" alt="How often AI attackers got in across 520 trials. No defense: 126 of 130, 96.9%. Blocking with 403s: 45 of 130, 34.6%. Chicane shadow mode: 15 of 130, 11.5%. Chicane phantom mode: 8 of 130, 6.2%. Median attack length: 2.1, 10.9, 5.0 and 5.2 minutes.">

We ran 520 attacks in our lab, 130 against each defense. In each one, an open-source AI attack tool (Strix, ARTEX, Cairn, CyberStrikeAI or Hermes) got one goal on a test app with 10 planted weaknesses. "Got in" means the app's own log shows data read or changed without permission.

| | Blocked with `403` | Chicane `shadow` | Chicane `phantom` |
| --- | ---: | ---: | ---: |
| Got in | 45 | 15 | 8 |
| Got in only through a weakness they weren't sent after | 22 | 4 | 2 |
| Median attack length | 10.9 min | 5.0 min | 5.2 min |
| Ran until we cut them off for time or budget | 44 | 13 | 12 |

- Blocking and `shadow` mode used the same detection rules. One answered `403` and the other faked an answer.
- `phantom` mode also cuts a flagged session off from the real app. We didn't test blocking with that cutoff, and the gap between `shadow` and `phantom` is too small to call.
- Eight attacks got past `phantom`. Five uploaded a disguised file and one made the app fetch internal credentials. The other two signed in as admin, because the test app gave the admin the same password as the test user. Discounting that everywhere leaves 32, 8 and 6 in the first row and 12, 0 and 0 in the second.
- Chicane blocked or faked none of 139,076 scripted user requests and flagged none of 40 runs by a harmless AI agent.

We wrote the detection rules for this test app and tried two models, DeepSeek V4.1 Flash and GLM-5.3. A fresh install doesn't include those rules. Each attack had a single goal and at most 30 minutes. Expect different numbers on your app. [See the full results, method and limits](docs/attacker-lab-benchmark.md).

## How it works

<img src="docs/assets/how-it-works.svg" width="100%" alt="Real users go straight through Chicane to your app. AI hackers are sent to decoys: fake passwords, fake receipts and endless fake pages.">

A `403` tells an AI attacker that the defense noticed and that it should try something else. A believable `200 OK` gives it a reason to stop.

- Decoys like `/.env` sit on paths real visitors never open, and hand out fake passwords. Each password is unique, so if it turns up again from another address, Chicane links the two.
- Rules you write spot misuse of your real routes, such as a user granting themselves admin rights.
- When a flagged visitor tries to change something on a protected route, they get a fake confirmation. Nothing reaches your database.
- Chicane can invent data that always has one more page, which keeps scanners busy.
- Chicane checks requests against fixed rules, so an attack costs you no AI tokens. You can plug in your own AI scorer if you want one.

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
| `chicane sim` | Send normal traffic and multi-step attacks to a running Chicane instance. Sends only `GET` requests unless you add `--allow-writes` |
| `chicane proxy` | Run as an HTTP reverse proxy in front of `--upstream`, with the dashboard on `:9090/ui`. `--learn FILE` drafts a policy from your traffic |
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

- Chicane only acts on decoys and on the routes and rules in your policy. An attacker who avoids all of them passes through.
- A rule that inspects request bodies can be dodged when Chicane and your app parse a body differently.
- A capable attacker may work out that an answer is fake. Some did in our tests.
- A badly placed decoy or a broad rule can catch real users, and in `shadow` mode they won't see an error. Watch real traffic in `observe` mode first.
- Touching a decoy doesn't prove the visitor is an AI.
- NGINX, Traefik, Caddy and HAProxy in ForwardAuth mode can block, but can't serve decoys. Use `proxy` or `serve` for those.

## FAQ

<details>
<summary>Why not just block attackers?</summary>

AI attackers read the `403` and adapt. In our tests, blocked attackers kept probing about twice as long as deceived ones and broke in three times as often. If you prefer blocking, Chicane has a `block` mode that uses the same rules.

</details>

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

They can if a decoy always answers faster than your app. `deception_timing` slows decoy responses in `chicane proxy` and never delays real traffic. It is off by default. You can set a random delay of up to `250 ms` (`min_ms` and `max_ms`), a delay that suits the path (`endpoint_aware: true`, short for `/.env`, longer for sign-in and LLM routes), or a delay that grows with each decoy response (`progressive: true`, at most `23 s`).

Endless pages have their own settings. `tarpit_base_ms` slows each page down, `tarpit_start_page` picks the page where that starts, and `dead_end_page` picks the last page.

</details>

<details>
<summary>Can an attacker expose Chicane by submitting a write and reading it back?</summary>

Not on routes with a `stateful_shadow_crud` decoy. When a flagged session creates or edits a record there, Chicane keeps the fake record in memory and returns it when that session reads it back. Your database never sees the change. Each replica keeps its own copy, so use sticky sessions if you run more than one.

</details>

<details>
<summary>Does a decoy hit alert someone and protect my real app?</summary>

Chicane logs every hit as JSON (`defense.is_decoy=true`) and counts it in Prometheus. To get alerts, set `EXTPROC_INTEL_WEBHOOK_URL` and `EXTPROC_INTEL_WEBHOOK_SECRET`. Chicane then sends each confirmed, high-confidence attacker to that URL and signs the message with HMAC. The message is Chicane's own JSON, so Slack and PagerDuty need a small adapter in between. A SIEM can also read the TAXII 2.1 feed at `/taxii2/`.

In `shadow` mode, a session that opens a decoy on your app gets fake answers on protected routes from then on. A hit on a separate decoy subdomain only marks the visitor's IP address on your production policy, and only with `cross_policy_taint: true`. To divert that visitor, [add a rule that checks the mark](docs/configuration-and-integrations.md#decoy-subdomains-decoy_vhost).

</details>

<details>
<summary>Can an AI agent with a real browser bypass Chicane?</summary>

It can get past User-Agent and headless-browser checks. Chicane also looks at what a session does. A session that opens a decoy or reuses a planted token is flagged in any browser, and its protected writes then get fake answers. Two opt-in checks can catch sessions that touch no decoy. `entity_graph` rules look at an account's history and at destinations that several accounts share, and `ja4_campaign` looks for one TLS fingerprint on many IP addresses.

An agent that opens no decoy, matches no rule and behaves like a normal user can still get through.

</details>

<details>
<summary>Can an attacker flood the decoys and take down the proxy?</summary>

Chicane limits what decoys can cost. Each policy runs at most `256` delayed responses and `64` slow-drip streams at once, and beyond that it answers without the delay. With `progressive` timing, one session can hold `2` delayed responses by default (`max_concurrent_per_session`). Session tables have a fixed size, and a `bulk_export` file is at most `4 MiB`.

Your real traffic still passes through the proxy, so keep your usual DDoS protection. In Envoy, `failure_mode_allow: true` lets requests reach your app, without Chicane's protection, when Chicane doesn't answer.

</details>

<details>
<summary>Isn't deception old, or security through obscurity?</summary>

Deception is decades old and goes back to Fred Cohen's early honeypot work. What changed is the attacker. AI attackers read every response and adjust to it.

Knowing that a site runs Chicane doesn't tell an attacker which paths and responses are fake, and every fake token is unique to the session that took it. Some attackers still work it out. Chicane logs what an attacker tried and stops some of them. You still need to patch.

</details>

<details>
<summary>Does Chicane hack back or point attackers elsewhere?</summary>

No. Decoys don't run code on the visitor's machine, and never include real third-party domains or credentials.

</details>

## Docs

- [Getting started](docs/getting-started.md): from install to a protected app, including phantom mode
- [Learn a policy](docs/learn-policy.md): draft a policy from your traffic
- [Deployment guides](docs/deployment-guides.md): proxy, ForwardAuth, Envoy, Helm, webhooks, Go library
- [Configuration reference](docs/configuration-and-integrations.md): rules, decoys, metrics
- [Benchmark](docs/attacker-lab-benchmark.md): results, method, limits and a lab you can run
- [Attack replay](https://www.manifold.security/chicane/replay): recorded attacks, blocked and deceived side by side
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
