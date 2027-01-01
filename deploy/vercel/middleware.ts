/**
 * Chicane Vercel Edge Middleware (zero dependencies, native Web Crypto HMAC-SHA256).
 *
 * Drop this file at `middleware.ts` (Next.js App Router / Pages Router) or `src/middleware.ts`
 * and configure two Vercel Environment Variables:
 *   - CHICANE_RELAY_URL    (e.g. https://relay.yourdomain.com/_extproc/relay)
 *   - CHICANE_RELAY_SECRET (>= 32-char shared secret matching EXTPROC_RELAY_SECRET on Chicane)
 *   - CHICANE_SITE_NAME    (optional, e.g. "acme-web"; defaults to "vercel-app")
 *
 * Real application routes and static assets are excluded by `config.matcher`, so legitimate
 * visitors incur 0ms overhead and zero Edge invocations. Any relay error or timeout (>800ms)
 * fails open cleanly to your app's native response.
 */

const RELAY_TIMEOUT_MS = 800;
const MAX_RELAY_BODY_BYTES = 32 * 1024;

const VERIFIED_SEARCH_BOT_RE = /\b(?:Googlebot|Bingbot|Applebot|DuckDuckBot)\//i;

// Known high-signal bait prefixes that should always be evaluated even if a scanner spoofs
// browser Fetch Metadata or Referer headers.
const BAIT_PATH_PREFIXES = [
  "/.env",
  "/.git/",
  "/.well-known/mcp.json",
  "/openapi.json",
  "/swagger.json",
  "/api/v2/internal/",
  "/backoffice/api/",
  "/backups/",
  "/@vite/",
  "/@fs/",
  "/vite.config.",
  "/jsonapi/",
  "/web.config",
  "/trace.axd",
  "/elmah.axd",
  "/wp-login.php",
];

function isBaitPath(pathname: string): boolean {
  const lower = pathname.toLowerCase();
  return BAIT_PATH_PREFIXES.some((pfx) => lower === pfx || lower.startsWith(pfx));
}

function extractClientIP(request: Request): string {
  const xff = request.headers.get("x-forwarded-for");
  if (xff) {
    const first = xff.split(",")[0]?.trim();
    if (first) return first;
  }
  return request.headers.get("x-real-ip")?.trim() || "";
}

async function hmacSHA256Hex(secret: string, message: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function middleware(request: Request): Promise<Response | undefined> {
  const relayURL = process.env.CHICANE_RELAY_URL?.trim();
  const relaySecret = process.env.CHICANE_RELAY_SECRET?.trim();
  if (!relayURL || !relaySecret) {
    return undefined;
  }

  const url = new URL(request.url);
  const pathname = url.pathname;
  const bait = isBaitPath(pathname);

  // Skip verified search crawlers and real-user same-origin navigations on non-bait paths.
  const ua = request.headers.get("user-agent") || "";
  if (VERIFIED_SEARCH_BOT_RE.test(ua)) {
    return undefined;
  }
  if (!bait) {
    if (request.headers.get("sec-fetch-site") === "same-origin") {
      return undefined;
    }
    const referer = request.headers.get("referer");
    if (referer) {
      try {
        if (new URL(referer).host === url.host) {
          return undefined;
        }
      } catch {
        // Ignore malformed referer.
      }
    }
  }

  const clientIP = extractClientIP(request);
  if (!clientIP) {
    return undefined;
  }

  let bodyText = "";
  const method = request.method.toUpperCase();
  if (method === "POST" || method === "PUT" || method === "PATCH") {
    try {
      const buf = await request.clone().text();
      if (buf.length <= MAX_RELAY_BODY_BYTES) {
        bodyText = buf;
      }
    } catch {
      // Fail open on body read errors.
    }
  }

  // Never forward application credentials by default; opt in via CHICANE_FORWARD_AUTH_HEADERS=true
  // only when all matched paths are dedicated decoy routes that never receive real user tokens.
  const forwardAuth = process.env.CHICANE_FORWARD_AUTH_HEADERS === "true";
  const headerAllowlist = forwardAuth
    ? ["accept", "content-type", "authorization", "x-api-key", "x-auth-token"]
    : ["accept", "content-type"];
  const forwardHeaders: Record<string, string> = {};
  for (const name of headerAllowlist) {
    const val = request.headers.get(name);
    if (val) forwardHeaders[name] = val;
  }

  const payload = JSON.stringify({
    site: (process.env.CHICANE_SITE_NAME || "vercel-app").trim().toLowerCase(),
    method,
    path: pathname + url.search,
    host: url.host,
    client_ip: clientIP,
    user_agent: ua,
    headers: forwardHeaders,
    body: bodyText,
  });

  const ts = Math.floor(Date.now() / 1000).toString();
  const sig = await hmacSHA256Hex(relaySecret, `v1:${ts}:${payload}`);

  try {
    const resp = await fetch(relayURL, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-chicane-relay-auth": `v1;ts=${ts};sig=${sig}`,
      },
      body: payload,
      signal: AbortSignal.timeout(RELAY_TIMEOUT_MS),
    });
    if (!resp.ok) {
      return undefined;
    }
    const data = (await resp.json()) as {
      result?: string;
      status?: number;
      headers?: Record<string, string>;
      body?: string;
    };
    if (data.result !== "hit") {
      return undefined;
    }
    const outHeaders = new Headers(data.headers || {});
    outHeaders.set("cache-control", "no-store");
    return new Response(method === "HEAD" ? null : data.body || "", {
      status: data.status || 200,
      headers: outHeaders,
    });
  } catch {
    // Always fail open so an unreachable relay never disrupts Vercel traffic.
    return undefined;
  }
}

export const config = {
  matcher: [
    "/.env",
    "/.env.:path*",
    "/.git/:path*",
    "/.well-known/mcp.json",
    "/openapi.json",
    "/swagger.json",
    "/api/v2/internal/:path*",
    "/backoffice/api/:path*",
    "/backups/:path*",
    "/@vite/:path*",
    "/@fs/:path*",
    "/vite.config.:ext*",
    "/jsonapi/:path*",
    "/web.config",
    "/trace.axd",
    "/elmah.axd",
    "/wp-login.php",
  ],
};
