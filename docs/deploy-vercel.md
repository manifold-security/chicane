# Deploying Chicane with Vercel, Next.js, and PaaS Apps

Vercel hosts your frontend and serverless functions on an edge CDN where you do not control an Envoy sidecar or custom reverse proxy. Chicane supports **four zero-proxy integration patterns** so real users incur **0 ms overhead** while autonomous AI attackers probing your Vercel deployment get lured into watermarked canaries, Shadow CRUD, and pagination labyrinths.

## Architecture: Why a Tiny Companion Backend?

Chicane's stateful deception engine (cross-session HMAC canary correlation, Shadow CRUD, progressive sub-24s tarpitting, Live Attack Topology UI, and TAXII 2.1 threat feed) runs best as a tiny persistent Go container (`~30 MB` RAM) on **Fly.io**, **Railway**, **Google Cloud Run**, **Render**, or a **$5 VPS**.

Your Vercel app never runs Go and never proxies real traffic through Chicane. Instead:

```text
  Real user  --> GET /pricing       --> Vercel serves directly (0 ms added, 0 Edge calls)
  AI scanner --> GET /.env          --> Vercel Edge Middleware signs visitor IP (Web Crypto HMAC)
                                         --> POST https://relay.yourdomain.com/_extproc/relay
                                         <-- 200 OK watermarked canary .env / labyrinth / shadow write
  Unknown 404 (benign typo)         --> Relay returns {"result":"miss"} --> Vercel native 404
```

> **Security boundary:** Chicane's dedicated `--relay-addr` listener exposes **only** `POST /_extproc/relay` (authenticated with constant-time HMAC-SHA256 + 60s replay window + optional `EXTPROC_RELAY_ALLOWED_CIDRS`) and `GET /healthz`. The admin UI (`:9090/ui`), `/_extproc/intel`, and `/taxii2/` stay strictly bound to `127.0.0.1:9090` (accessible over `fly proxy 9090:9090` or SSH tunnel).

---

## Step 1: Launch the Chicane Companion Relay (2 Minutes)

### Option 1A — Fly.io (Recommended for Vercel users)

First edit `deploy/vercel/fly.toml` and replace `your-app.vercel.app` in `--domain` with your actual Vercel hostname (add `--extra-host yourdomain.com` for any custom domains routed through `middleware.ts`), then deploy from the repository root:

```bash
# From the root of this repository:
fly launch --no-deploy --config deploy/vercel/fly.toml

# Generate persistent secrets (save EXTPROC_RELAY_SECRET for Vercel Step 2):
RELAY_SECRET="$(openssl rand -hex 32)"
echo "Save for Vercel CHICANE_RELAY_SECRET: $RELAY_SECRET"

fly secrets set \
  EXTPROC_HASH_SALT="$(openssl rand -hex 32)" \
  EXTPROC_ADMIN_TOKEN="$(openssl rand -hex 24)" \
  EXTPROC_RELAY_SECRET="$RELAY_SECRET"

fly deploy --config deploy/vercel/fly.toml
```

View your Live Attack Topology UI anytime via WireGuard tunnel (zero public admin exposure):

```bash
fly proxy 9090:9090 -a chicane-vercel-relay
# Open http://127.0.0.1:9090/ui and paste EXTPROC_ADMIN_TOKEN
```

### Option 1B — $5 Linux VPS (or Railway / Render / Cloud Run)

Run the single Chicane binary with `--relay-addr 127.0.0.1:8443` behind Caddy/NGINX TLS (exposing only `POST /_extproc/relay`):

```bash
export EXTPROC_HASH_SALT="$(openssl rand -hex 32)"
export EXTPROC_ADMIN_TOKEN="$(openssl rand -hex 24)"
export EXTPROC_RELAY_SECRET="$(openssl rand -hex 32)"

chicane honeypot \
  --domain myapp.vercel.app \
  --persona saas \
  --seed-file /etc/chicane/deploy.seed \
  --listen 127.0.0.1:8080 \
  --admin 127.0.0.1:9090 \
  --relay-addr 127.0.0.1:8443 \
  --mode shadow
```

---

## Step 2: Connect Your Vercel, Express, or Cloudflare App

Choose **Pattern A** (Next.js / Vercel Edge Middleware — preserves real attacker IP with HMAC signing and supports full cross-session canary correlation), **Pattern B** (Zero-code `vercel.json` Rewrites — works for static sites, Astro, SvelteKit, and Vite SPAs), **Pattern C** (Cloudflare Workers — [`deploy/cloudflare/worker.ts`](../deploy/cloudflare/worker.ts) forwards real routes straight to origin and relays only true origin `404` route misses using authoritative `CF-Connecting-IP`), or **Pattern D** (Node/Express/Hono 404 Route-Miss Middleware, [`deploy/vercel/express-relay.mjs`](../deploy/vercel/express-relay.mjs)).

> **Kubernetes / Helm relay option:** You can also expose Chicane's dedicated relay port directly from the bundled Helm chart by setting `relay.enabled=true`, `relay.port=8443`, and supplying `EXTPROC_RELAY_SECRET` via `relay.secretRef.name` or `secret`.

### Pattern A — Next.js / Vercel Edge Middleware (`deploy/vercel/middleware.ts`)

1. Copy [`deploy/vercel/middleware.ts`](../deploy/vercel/middleware.ts) into your Next.js repository as `middleware.ts` (or `src/middleware.ts`). It has **zero npm dependencies** and uses native Web Crypto (`crypto.subtle`).
2. Add two Environment Variables in **Vercel Project Settings → Environment Variables** (Production & Preview):
   - `CHICANE_RELAY_URL` = `https://<your-chicane-relay-host>/_extproc/relay`
   - `CHICANE_RELAY_SECRET` = `<same 64-char hex secret from Step 1>`
   - `CHICANE_SITE_NAME` = `my-vercel-app` *(optional)*
3. Deploy to Vercel (`vercel --prod` or push to Git).

Why it is safe for production traffic:
- **Reserve only unused paths in `config.matcher`:** Next.js Middleware runs *before* application route resolution, so `config.matcher` must list only dedicated trap paths your app does not serve (`/.env`, `/.git/*`, `/api/v2/internal/*`, `/backups/*`, `/@vite/*`, `/wp-login.php`, etc. — do **not** add `/openapi.json` or `/jsonapi/*` if your app serves them). Real pages and `/_next/static/*` never invoke middleware (`0 ms` overhead). For post-route-resolution 404 interception, use `deploy/vercel/express-relay.mjs` or a Next.js App Router catch-all handler.
- Requests whose User-Agent names `Googlebot`, `Bingbot`, `Applebot` or `DuckDuckBot` bypass the relay. This is a name check, not verification. Same-origin navigations on non-bait routes bypass it too.
- Strict `800 ms` end-to-end budget (covering both incremental bounded `16 KiB` body reading and the relay `fetch()`) fails open cleanly so an unreachable relay or slow upload never causes 5xx errors on Vercel. (Progressive tarpitting is intended for direct `chicane proxy`/`honeypot` listeners rather than short-timeout Edge relays.)

### Pattern B — Zero-Code Static / Any-Framework `vercel.json` Rewrites

For static sites or frameworks without Edge Middleware, merge [`deploy/vercel/vercel.json`](../deploy/vercel/vercel.json) into your `vercel.json` and point the destinations at your Chicane honeypot host (`https://trap.yourdomain.com`):

```json
{
  "rewrites": [
    { "source": "/.env", "destination": "https://trap.yourdomain.com/.env" },
    { "source": "/.git/:path*", "destination": "https://trap.yourdomain.com/.git/:path*" },
    { "source": "/openapi.json", "destination": "https://trap.yourdomain.com/openapi.json" },
    { "source": "/api/v2/internal/:path*", "destination": "https://trap.yourdomain.com/api/v2/internal/:path*" },
    { "source": "/backups/:path*", "destination": "https://trap.yourdomain.com/backups/:path*" }
  ]
}
```

> Note: Vercel rewrites proxy the request from Vercel's edge; use **Pattern A (`middleware.ts`)** whenever you want authenticated per-visitor IP attribution, Shadow CRUD isolation, and TAXII 2.1 attacker IP feeds without fronting Vercel's shared egress IPs.

### Pattern D — Express / Connect / Hono 404 Route-Miss Relay (Render, Heroku, Railway, Node VPS)

For Node.js (>= 18) web apps where you cannot place Envoy or a reverse proxy in front of the process, mount [`deploy/vercel/express-relay.mjs`](../deploy/vercel/express-relay.mjs) right before your final 404 handler:

```js
import { chicaneRouteMissRelay } from "./express-relay.mjs";

// ...all legitimate application routes above...

app.use(
  chicaneRouteMissRelay({
    relayUrl: process.env.CHICANE_RELAY_URL,
    relaySecret: process.env.CHICANE_RELAY_SECRET,
    site: "acme-node-api",
    excludePaths: ["/healthz"],
  }),
);
```

Authenticated users (`req.user` / `Authorization`), browser same-origin navigation (`Sec-Fetch-Site`), and requests that name one of those crawlers get your native 404 immediately; scanner probes and bait paths stream Chicane's synthetic decoys transparently with no redirect.

---

## Step 3: Verify Live Stealth & Watch Attackers

```bash
# 1. Verify your Vercel deployment serves per-session rotating canaries on /.env
curl -sS https://your-app.vercel.app/.env

# 2. Run wire-level live stealth QA against your Vercel app
chicane audit-stealth \
  --target https://your-app.vercel.app \
  --benign-path / \
  --decoy-path /.env \
  --decoy-path /openapi.json

# 3. Open the Live Attack Topology dashboard via tunnel
fly proxy 9090:9090 -a chicane-vercel-relay
# -> http://127.0.0.1:9090/ui
```
