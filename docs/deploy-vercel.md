# Deploy on Vercel, Next.js and other hosted platforms

On Vercel you can't put Envoy or a reverse proxy in front of your app. Instead, you run Chicane as a small separate service, and your app asks it only about requests that look like attacks. Real pages never go through Chicane, so they get no added latency.

## How it works

Canary links across sessions, fake writes, the live dashboard and the TAXII 2.1 feed all need a process that stays up. So Chicane runs as one Go container (about 30 MB of RAM) on Fly.io, Railway, Google Cloud Run, Render or a $5 VPS.

Your app doesn't run Go. Each kind of request takes a different path:

```text
  Real user  --> GET /pricing       --> Vercel serves it directly (0 ms added, no Edge call)
  AI scanner --> GET /.env          --> Vercel Edge Middleware signs visitor IP (Web Crypto HMAC)
                                         --> POST https://relay.yourdomain.com/_extproc/relay
                                         <-- 200 OK with a fake .env, endless page or fake write
  Mistyped URL                      --> Relay returns {"result":"miss"} --> Vercel's own 404
```

> The `--relay-addr` listener serves only `POST /_extproc/relay` and `GET /healthz`. A relay request needs a valid HMAC-SHA256 signature, checked in constant time, with a timestamp from the last 60 seconds. `EXTPROC_RELAY_ALLOWED_CIDRS` can also limit who may call it. The admin UI (`:9090/ui`), `/_extproc/intel` and `/taxii2/` are on a separate admin port that is never public. Reach it with `fly proxy 9090:9090` or an SSH tunnel.

---

## Step 1: Start the Chicane relay

### Option 1: Fly.io (recommended for Vercel)

In `deploy/vercel/fly.toml`, replace `your-app.vercel.app` in `--domain` with your Vercel hostname. Add `--extra-host yourdomain.com` for each custom domain that goes through `middleware.ts`. Then deploy from the repository root:

```bash
# From the root of this repository:
fly launch --no-deploy --config deploy/vercel/fly.toml

# Create secrets that persist (you need EXTPROC_RELAY_SECRET again in step 2):
RELAY_SECRET="$(openssl rand -hex 32)"
echo "Save for Vercel CHICANE_RELAY_SECRET: $RELAY_SECRET"

fly secrets set \
  EXTPROC_HASH_SALT="$(openssl rand -hex 32)" \
  EXTPROC_ADMIN_TOKEN="$(openssl rand -hex 24)" \
  EXTPROC_RELAY_SECRET="$RELAY_SECRET"

fly deploy --config deploy/vercel/fly.toml
```

Open the dashboard through a WireGuard tunnel. The admin port listens only on your Fly organization's private network. Other apps there can read `/metrics` and `/_extproc/stats` without a token. The dashboard's data, attacker intel and TAXII feed need `EXTPROC_ADMIN_TOKEN`:

```bash
fly proxy 9090:9090 -a chicane-vercel-relay
# Open http://127.0.0.1:9090/ui and paste EXTPROC_ADMIN_TOKEN
```

### Option 2: a Linux VPS, Railway, Render or Cloud Run

Run the binary with `--relay-addr 127.0.0.1:8443` behind Caddy or NGINX with TLS, and expose only `POST /_extproc/relay`:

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

## Step 2: Connect your app

| Your app | Use | How |
| --- | --- | --- |
| Next.js, or anything that runs Vercel Edge Middleware | [Pattern A](#pattern-a-vercel-edge-middleware-deployvercelmiddlewarets) | Signs each visitor's IP with HMAC, so Chicane can link canaries across sessions |
| Static sites, Astro, SvelteKit and Vite SPAs on Vercel | [Pattern B](#pattern-b-verceljson-rewrites) | Rewrites in `vercel.json`, with no code |
| Sites behind Cloudflare | [Pattern C](#pattern-c-cloudflare-workers) | A Worker that relays only your origin's real `404`s |
| Express, Connect or Hono | [Pattern D](#pattern-d-express-connect-or-hono) | A handler just before your `404` |

On Kubernetes, the Helm chart can expose the relay port. Set `relay.enabled=true` and `relay.port=8443`, and pass `EXTPROC_RELAY_SECRET` through `relay.secretRef.name` or `secret`.

### Pattern A: Vercel Edge Middleware (`deploy/vercel/middleware.ts`)

1. Copy [`deploy/vercel/middleware.ts`](../deploy/vercel/middleware.ts) into your Next.js repository as `middleware.ts` or `src/middleware.ts`. It has no npm dependencies and uses the built-in Web Crypto API (`crypto.subtle`).
2. In **Vercel Project Settings > Environment Variables**, add these for Production and Preview:
   - `CHICANE_RELAY_URL` = `https://<your-chicane-relay-host>/_extproc/relay`
   - `CHICANE_RELAY_SECRET` = `<the 64-character hex secret from step 1>`
   - `CHICANE_SITE_NAME` = `my-vercel-app` *(optional)*
3. Deploy to Vercel (`vercel --prod` or push to Git).

What keeps this safe in production:

- List only unused paths in `config.matcher`. Next.js runs middleware *before* it resolves routes, so a matched path can get a decoy even if your app serves it. Use paths your app doesn't have, such as `/.env`, `/.git/*`, `/api/v2/internal/*`, `/backups/*`, `/@vite/*` or `/wp-login.php`. Do **not** add `/openapi.json` or `/jsonapi/*` if your app serves them. Real pages and `/_next/static/*` never run the middleware. To catch 404s after routing, use `deploy/vercel/express-relay.mjs` or a catch-all handler in the Next.js App Router.
- Any request whose User-Agent names `Googlebot`, `Bingbot`, `Applebot` or `DuckDuckBot` skips the relay. This is only a name check, so a scanner can claim it too. Same-origin requests also skip the relay, except on bait paths.
- The middleware fails open. Reading the body (up to 16 KiB) and calling the relay share one 800 ms budget. If the relay is down or an upload is slow, your app answers as usual, with no 5xx error from Vercel. Progressive slowdown needs more time than that, so use it only on direct `chicane proxy` and `honeypot` listeners.

### Pattern B: `vercel.json` rewrites

Merge [`deploy/vercel/vercel.json`](../deploy/vercel/vercel.json) into your `vercel.json`, and point the destinations at your Chicane honeypot host (`https://trap.yourdomain.com`). Leave out any path your app serves, such as `/openapi.json`:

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

With rewrites, every request reaches Chicane from Vercel's shared IPs. Use Pattern A if you need each visitor's IP, fake writes kept separate per visitor, or attacker IPs in the TAXII 2.1 feed.

### Pattern C: Cloudflare Workers

[`deploy/cloudflare/worker.ts`](../deploy/cloudflare/worker.ts) sends each request to your origin first and relays only real `404`s to Chicane. It takes the visitor's IP from `CF-Connecting-IP`. Follow the [setup steps](../deploy/cloudflare/README.md).

### Pattern D: Express, Connect or Hono

This is for Node.js 18 or newer on Render, Heroku, Railway or a VPS. Mount [`deploy/vercel/express-relay.mjs`](../deploy/vercel/express-relay.mjs) just before your final 404 handler:

```js
import { chicaneRouteMissRelay } from "./express-relay.mjs";

// ...your app's routes above...

app.use(
  chicaneRouteMissRelay({
    relayUrl: process.env.CHICANE_RELAY_URL,
    relaySecret: process.env.CHICANE_RELAY_SECRET,
    site: "acme-node-api",
    excludePaths: ["/healthz"],
  }),
);
```

On paths that aren't bait, signed-in users (`req.user` or an `Authorization` header) and browser requests (`Sec-Fetch-Site`) get your own 404. Requests that name one of the crawlers listed under Pattern A get it on every path. Other requests go to Chicane, and a decoy comes back without a redirect.

---

## Step 3: Check that it works

```bash
# 1. /.env should return a fake secret that changes for each session
curl -sS https://your-app.vercel.app/.env

# 2. Look for signs that give the decoys away
chicane audit-stealth \
  --target https://your-app.vercel.app \
  --benign-path / \
  --decoy-path /.env \
  --decoy-path /openapi.json

# 3. Open the dashboard through the tunnel
fly proxy 9090:9090 -a chicane-vercel-relay
# -> http://127.0.0.1:9090/ui
```
