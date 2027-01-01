/**
 * Chicane Vercel Edge Middleware (zero dependencies, native Web Crypto HMAC-SHA256).
 *
 * IMPORTANT: Next.js Middleware runs BEFORE application route resolution. List ONLY dedicated
 * trap/unused paths in `config.matcher` that your Next.js application never serves (never add
 * real endpoints such as `/openapi.json` or `/jsonapi/*` if your app serves them). For catch-all
 * post-route-resolution 404 interception on Node.js/Express/Hono, use `express-relay.mjs`.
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
// Keep raw body <= 16 KiB UTF-8 so JSON escaping + metadata stay comfortably under the 64 KiB relay cap.
const MAX_RELAY_BODY_BYTES = 16 * 1024;
const MAX_RELAY_ENVELOPE_BYTES = 64 * 1024;

const VERIFIED_SEARCH_BOT_RE = /\b(?:Googlebot|Bingbot|Applebot|DuckDuckBot)\//i;

// Dedicated trap prefixes reserved exclusively for decoy interception (verify none collide
// with real routes in your Next.js app before deploying).
const BAIT_PATH_PREFIXES = [
  "/.env",
  "/.git/",
  "/.well-known/mcp.json",
  "/api/v2/internal/",
  "/backoffice/api/",
  "/backups/",
  "/@vite/",
  "/@fs/",
  "/vite.config.",
  "/web.config",
  "/trace.axd",
  "/elmah.axd",
  "/wp-login.php",
  "/xmlrpc.php",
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

async function readBoundedBodyText(request: Request, maxBytes: number, deadlineMs: number): Promise<string> {
  const body = request.clone().body;
  if (!body) return "";
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const remaining = deadlineMs - Date.now();
      if (remaining <= 0) {
        void reader.cancel().catch(() => {});
        return "";
      }
      let timer: ReturnType<typeof setTimeout> | undefined;
      const readRes = await Promise.race([
        reader.read(),
        new Promise<{ done: true; value: undefined; timedOut: true }>((resolve) => {
          timer = setTimeout(() => resolve({ done: true, value: undefined, timedOut: true }), remaining);
        }),
      ]);
      if (timer !== undefined) clearTimeout(timer);
      if ("timedOut" in readRes && readRes.timedOut) {
        void reader.cancel().catch(() => {});
        return "";
      }
      if (readRes.done) break;
      const chunk = readRes.value;
      if (!chunk || chunk.byteLength === 0) continue;
      if (total + chunk.byteLength > maxBytes) {
        void reader.cancel().catch(() => {});
        return "";
      }
      chunks.push(chunk);
      total += chunk.byteLength;
    }
  } catch {
    void reader.cancel().catch(() => {});
    return "";
  }
  if (total === 0) return "";
  const merged = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    merged.set(c, off);
    off += c.byteLength;
  }
  return new TextDecoder("utf-8", { fatal: false }).decode(merged);
}

function decodeBase64Bytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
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

  const deadlineMs = Date.now() + RELAY_TIMEOUT_MS;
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
    bodyText = await readBoundedBodyText(request, MAX_RELAY_BODY_BYTES, deadlineMs);
  }

  const remainingMs = deadlineMs - Date.now();
  if (remainingMs <= 25) {
    return undefined;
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

  const baseEnvelope = {
    site: (process.env.CHICANE_SITE_NAME || "vercel-app").trim().toLowerCase(),
    method,
    path: pathname + url.search,
    host: url.host,
    client_ip: clientIP,
    user_agent: ua,
    headers: forwardHeaders,
    body: bodyText,
  };
  const enc = new TextEncoder();
  let payload = JSON.stringify(baseEnvelope);
  if (enc.encode(payload).byteLength > MAX_RELAY_ENVELOPE_BYTES) {
    // Drop oversized body rather than triggering 413 so header/path traps still evaluate.
    payload = JSON.stringify({ ...baseEnvelope, body: "" });
    if (enc.encode(payload).byteLength > MAX_RELAY_ENVELOPE_BYTES) {
      return undefined;
    }
  }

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
      signal: AbortSignal.timeout(remainingMs),
    });
    if (!resp.ok) {
      return undefined;
    }
    const data = (await resp.json()) as {
      result?: string;
      status?: number;
      headers?: Record<string, string>;
      body?: string;
      body_base64?: string;
    };
    if (data.result !== "hit") {
      return undefined;
    }
    const status = data.status || 200;
    const outHeaders = new Headers(data.headers || {});
    outHeaders.set("cache-control", "no-store");
    let outBody: BodyInit | null = null;
    if (method !== "HEAD" && status !== 204 && status !== 205 && status !== 304) {
      outBody = data.body_base64 ? decodeBase64Bytes(data.body_base64) : data.body || "";
    }
    return new Response(outBody, {
      status,
      headers: outHeaders,
    });
  } catch {
    // Always fail open so an unreachable relay never disrupts Vercel traffic.
    return undefined;
  }
}

// Reserve ONLY paths your Next.js application does NOT serve.
export const config = {
  matcher: [
    "/.env",
    "/.env.:path*",
    "/.git/:path*",
    "/.well-known/mcp.json",
    "/api/v2/internal/:path*",
    "/backoffice/api/:path*",
    "/backups/:path*",
    "/@vite/:path*",
    "/@fs/:path*",
    "/vite.config.:ext*",
    "/web.config",
    "/trace.axd",
    "/elmah.axd",
    "/wp-login.php",
    "/xmlrpc.php",
  ],
};
