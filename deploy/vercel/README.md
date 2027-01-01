# Vercel & PaaS Deployment Templates

Ready-to-use files for protecting **Vercel**, **Next.js**, **Astro/SvelteKit/static**, and **Node.js (Express/Connect/Hono)** applications without putting a reverse proxy in front of your real traffic.

- [`middleware.ts`](middleware.ts) — Zero-dependency Next.js / Vercel Edge Middleware using native Web Crypto HMAC-SHA256 (`0 ms` impact on real app routes; strict `800 ms` fail-open).
- [`vercel.json`](vercel.json) — Zero-code Vercel rewrites template for static sites and non-middleware deployments.
- [`express-relay.mjs`](express-relay.mjs) — Zero-dependency Node.js (>= 18) Express / Connect / Hono 404 route-miss relay middleware.
- [`fly.toml`](fly.toml) — Fly.io config for the companion Chicane backend exposing only `--relay-addr 0.0.0.0:8443` while keeping `:9090/ui` loopback-only.

See the full walkthrough in [`docs/deploy-vercel.md`](../../docs/deploy-vercel.md).
