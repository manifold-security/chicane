# Files for Vercel and Node.js apps

These connect a Vercel, Next.js, static or Node.js app to a Chicane relay, without a reverse proxy in front of your real traffic. The [full walkthrough](../../docs/deploy-vercel.md) explains each one.

- [`middleware.ts`](middleware.ts): Next.js and Vercel Edge Middleware. It signs requests with the built-in Web Crypto API and has no dependencies. Real routes never run it, and it fails open after 800 ms.
- [`vercel.json`](vercel.json): rewrites for static sites and apps without middleware. No code needed.
- [`express-relay.mjs`](express-relay.mjs): a 404 handler for Express, Connect and Hono on Node.js 18 or newer. It has no dependencies.
- [`fly.toml`](fly.toml): runs the Chicane relay on Fly.io. Only `--relay-addr 0.0.0.0:8443` is public. The dashboard (`:9090/ui`) listens on your private Fly network.
