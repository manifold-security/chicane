# Chicane Cloudflare Worker 404 Route-Miss Relay

Zero-dependency Cloudflare Worker that forwards normal requests straight to your origin and relays **only true origin `404` route misses** (plus any paths you explicitly reserve in `CHICANE_RESERVED_PREFIXES`) to Chicane's HMAC-authenticated `POST /_extproc/relay` listener (`--relay-addr`).

## Quick Start

1. Run a companion Chicane relay (Fly.io, Cloud Run, Kubernetes via Helm `relay.enabled=true`, or a $5 VPS) with `EXTPROC_RELAY_SECRET` (>= 32 chars).
2. Configure Worker secrets and deploy:
   ```bash
   cd deploy/cloudflare
   wrangler secret put CHICANE_RELAY_URL     # https://relay.yourdomain.com/_extproc/relay
   wrangler secret put CHICANE_RELAY_SECRET  # >= 32-char shared secret
   wrangler deploy
   ```
3. Attach the Worker route to your Cloudflare zone (`yourdomain.com/*`).

## Safety Guarantees

- Uses Cloudflare's authoritative `CF-Connecting-IP` header (cannot be spoofed by client `X-Forwarded-For`).
- Real origin routes (200/301/302/401/403/etc.) never invoke the relay unless explicitly listed in `CHICANE_RESERVED_PREFIXES`.
- Verified search crawlers (`Googlebot`/`Bingbot`/`Applebot`/`DuckDuckBot`) and same-origin human navigations on non-reserved 404s bypass automatically.
- `800 ms` end-to-end budget (non-blocking `16 KiB` body cap + `64 KiB` UTF-8 envelope fallback) fails open cleanly to your origin's native `404`.
- Supports binary decoy responses (such as compressed `/.git/objects/` loose objects) via `body_base64`.
