/**
 * Chicane Cloudflare Worker 404 Route-Miss Relay (zero dependencies, native Web Crypto HMAC-SHA256).
 *
 * Unlike pre-routing middleware, a Cloudflare Worker running in front of your origin can inspect
 * the origin response first: real routes (200/301/302/401/403/etc.) pass straight through with
 * zero deception risk and zero request body cloning/buffering. Only true origin 404 misses
 * (relayed metadata-only: pathname only, no query string, no request body) or explicitly
 * configured reserved trap prefixes in CHICANE_RESERVED_PREFIXES are signed and relayed to
 * Chicane's `POST /_extproc/relay`.
 *
 * Configure Worker Secrets / Vars via `wrangler secret put`:
 *   - CHICANE_RELAY_URL         (https://relay.yourdomain.com/_extproc/relay; HTTPS required)
 *   - CHICANE_RELAY_SECRET      (>= 32-char shared secret matching EXTPROC_RELAY_SECRET)
 *   - CHICANE_SITE_NAME         (optional, e.g. "acme-cf"; defaults to "cloudflare-app")
 *   - CHICANE_RESERVED_PREFIXES (optional comma-separated trap prefixes, e.g. "/.env,/.git/")
 *   - CHICANE_FORWARD_AUTH_HEADERS ("true" only if reserved trap routes never carry real user tokens)
 */

export interface Env {
  CHICANE_RELAY_URL?: string;
  CHICANE_RELAY_SECRET?: string;
  CHICANE_SITE_NAME?: string;
  CHICANE_RESERVED_PREFIXES?: string;
  CHICANE_FORWARD_AUTH_HEADERS?: string;
}

const RELAY_TIMEOUT_MS = 800;
const MAX_RELAY_BODY_BYTES = 16 * 1024;
const MAX_RELAY_ENVELOPE_BYTES = 64 * 1024;
const NULL_BODY_STATUSES = new Set([204, 205, 304]);

// Matches the crawler check in ../vercel/middleware.ts.
const SEARCH_BOT_RE = /\b(?:Googlebot|Bingbot|Applebot|DuckDuckBot)\//i;

function isAllowedRelayURL(raw: string): boolean {
  try {
    const u = new URL(raw);
    if (u.protocol === "https:") return true;
    // Allow plaintext loopback strictly for local tests.
    return (
      u.protocol === "http:" &&
      (u.hostname === "127.0.0.1" || u.hostname === "localhost" || u.hostname === "[::1]")
    );
  } catch {
    return false;
  }
}

function parseReservedPrefixes(raw?: string): string[] {
  if (!raw) return [];
  return raw
    .split(",")
    .map((p) => p.trim().toLowerCase())
    .filter((p) => p.startsWith("/"));
}

function matchesReservedPrefix(pathname: string, prefixes: string[]): boolean {
  if (prefixes.length === 0) return false;
  const lower = pathname.toLowerCase();
  return prefixes.some((pfx) => lower === pfx || lower.startsWith(pfx));
}

function extractClientIP(request: Request): string {
  // Require Cloudflare's authoritative CF-Connecting-IP header (never fall back to spoofable XFF).
  return request.headers.get("cf-connecting-ip")?.trim() || "";
}

async function readBoundedBodyText(request: Request, maxBytes: number, deadlineMs: number): Promise<string> {
  const body = request.body;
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

async function relayToChicane(
  request: Request,
  env: Env,
  isReservedTrap: boolean,
  bodyClone?: Request,
): Promise<Response | null> {
  const relayURL = env.CHICANE_RELAY_URL?.trim();
  const relaySecret = env.CHICANE_RELAY_SECRET?.trim();
  if (!relayURL || !relaySecret || !isAllowedRelayURL(relayURL)) return null;

  const clientIP = extractClientIP(request);
  if (!clientIP) return null;

  const deadlineMs = Date.now() + RELAY_TIMEOUT_MS;
  const url = new URL(request.url);
  const method = request.method.toUpperCase();
  const ua = request.headers.get("user-agent") || "";

  // Origin-first 404 misses stay strictly metadata-only (pathname only, empty body, no auth headers)
  // so missing signed URLs or legitimate API 404s never disclose query secrets or request payloads.
  let bodyText = "";
  if (isReservedTrap && (method === "POST" || method === "PUT" || method === "PATCH") && bodyClone) {
    bodyText = await readBoundedBodyText(bodyClone, MAX_RELAY_BODY_BYTES, deadlineMs);
  }

  const remainingMs = deadlineMs - Date.now();
  if (remainingMs <= 25) return null;

  const forwardAuth = isReservedTrap && env.CHICANE_FORWARD_AUTH_HEADERS === "true";
  const headerAllowlist = forwardAuth
    ? ["accept", "content-type", "authorization", "x-api-key", "x-auth-token"]
    : ["accept", "content-type"];
  const forwardHeaders: Record<string, string> = {};
  for (const name of headerAllowlist) {
    const val = request.headers.get(name);
    if (val) forwardHeaders[name] = val;
  }

  const baseEnvelope = {
    site: (env.CHICANE_SITE_NAME || "cloudflare-app").trim().toLowerCase(),
    method,
    path: isReservedTrap ? url.pathname + url.search : url.pathname,
    host: url.host,
    client_ip: clientIP,
    user_agent: ua,
    headers: forwardHeaders,
    body: bodyText,
  };
  const enc = new TextEncoder();
  let payload = JSON.stringify(baseEnvelope);
  if (enc.encode(payload).byteLength > MAX_RELAY_ENVELOPE_BYTES) {
    payload = JSON.stringify({ ...baseEnvelope, body: "" });
    if (enc.encode(payload).byteLength > MAX_RELAY_ENVELOPE_BYTES) return null;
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
      redirect: "error",
      signal: AbortSignal.timeout(remainingMs),
    });
    if (!resp.ok) return null;
    const data = (await resp.json()) as {
      result?: string;
      status?: number;
      headers?: Record<string, string>;
      body?: string;
      body_base64?: string;
    };
    if (data.result !== "hit") return null;

    const status = data.status || 200;
    const outHeaders = new Headers(data.headers || {});
    outHeaders.set("cache-control", "no-store");
    let outBody: BodyInit | null = null;
    if (method !== "HEAD" && !NULL_BODY_STATUSES.has(status)) {
      outBody = data.body_base64 ? decodeBase64Bytes(data.body_base64) : data.body || "";
    }
    return new Response(outBody, { status, headers: outHeaders });
  } catch {
    return null;
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    // Search crawlers always get the origin's own response, so decoys never end up in search results.
    if (SEARCH_BOT_RE.test(request.headers.get("user-agent") || "")) {
      return fetch(request);
    }

    const url = new URL(request.url);
    const reservedPrefixes = parseReservedPrefixes(env.CHICANE_RESERVED_PREFIXES);
    const isReserved = matchesReservedPrefix(url.pathname, reservedPrefixes);

    // Optional fast-path: intercept explicitly reserved trap prefixes without hitting origin.
    if (isReserved) {
      const method = request.method.toUpperCase();
      const bodyClone =
        method === "POST" || method === "PUT" || method === "PATCH" ? request.clone() : undefined;
      const hit = await relayToChicane(request, env, true, bodyClone);
      if (hit) return hit;
      return fetch(request);
    }

    // Default safe path: forward directly to origin without cloning/buffering the request body;
    // only relay true origin 404 route misses (metadata-only).
    const originResp = await fetch(request);
    if (originResp.status !== 404) {
      return originResp;
    }

    // Skip same-origin human navigations on non-reserved 404s.
    if (request.headers.get("sec-fetch-site") === "same-origin") {
      return originResp;
    }
    const referer = request.headers.get("referer");
    if (referer) {
      try {
        if (new URL(referer).host === url.host) {
          return originResp;
        }
      } catch {
        // Ignore malformed referer.
      }
    }

    const hit = await relayToChicane(request, env, false);
    return hit ?? originResp;
  },
};
