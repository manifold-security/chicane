# Cloudflare Worker for Chicane

This Worker sends normal requests straight to your origin. It relays only your origin's real `404`s to Chicane (`POST /_extproc/relay` on `--relay-addr`, signed with HMAC), plus any paths you list in `CHICANE_RESERVED_PREFIXES`. It has no dependencies.

## Set it up

1. Run a Chicane relay with an `EXTPROC_RELAY_SECRET` of at least 32 characters. It can run on Fly.io, Cloud Run, a $5 VPS, or Kubernetes (Helm `relay.enabled=true`).
2. Set the Worker's secrets and deploy it:
   ```bash
   cd deploy/cloudflare
   wrangler secret put CHICANE_RELAY_URL     # https://relay.yourdomain.com/_extproc/relay
   wrangler secret put CHICANE_RELAY_SECRET  # >= 32-char shared secret
   wrangler deploy
   ```
3. Attach the Worker route to your Cloudflare zone (`yourdomain.com/*`).

## What to expect

- The visitor's IP comes from Cloudflare's `CF-Connecting-IP` header. A client can't fake it with `X-Forwarded-For`.
- Responses other than `404` (`200`, `301`, `302`, `401`, `403` and so on) never reach the relay, unless you list the path in `CHICANE_RESERVED_PREFIXES`.
- Requests whose User-Agent names `Googlebot`, `Bingbot`, `Applebot` or `DuckDuckBot` skip the relay on every path. This is only a name check, so a scanner can claim it too.
- Same-origin requests that get a `404` also skip the relay, except on reserved paths.
- The relay has 800 ms to answer. After that, or on any error, visitors get your origin's own response.
- For a `404`, the relay gets the path without its query string, and no body. For paths in `CHICANE_RESERVED_PREFIXES` it also gets the query and a `POST`, `PUT` or `PATCH` body of up to 16 KiB. The Worker leaves out larger bodies.
- Binary decoys, such as compressed `/.git/objects/` files, arrive through `body_base64`.
