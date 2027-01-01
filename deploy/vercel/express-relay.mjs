/**
 * Chicane 404 Route-Miss Relay Middleware for Node.js >= 18 (Express / Connect / Hono).
 * Zero npm dependencies; uses built-in node:crypto and fetch().
 *
 * Mount AFTER all legitimate app routes (right before your final 404 handler):
 *
 *   import { chicaneRouteMissRelay } from "./express-relay.mjs";
 *   app.use(chicaneRouteMissRelay({
 *     relayUrl: process.env.CHICANE_RELAY_URL,
 *     relaySecret: process.env.CHICANE_RELAY_SECRET,
 *     site: "acme-node-api",
 *   }));
 */

import { createHmac } from "node:crypto";

const VERIFIED_BOT_RE = /\b(?:Googlebot|Bingbot|Applebot|DuckDuckBot)\//i;

const BAIT_PREFIXES = [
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
];

function isBaitPath(pathname) {
  const lower = pathname.toLowerCase();
  return BAIT_PREFIXES.some((p) => lower === p || lower.startsWith(p));
}

function readClientIP(req, trustProxy) {
  if (trustProxy && typeof req.ip === "string" && req.ip.trim() !== "") {
    const ip = req.ip.trim();
    return ip.startsWith("::ffff:") ? ip.slice(7) : ip;
  }
  const ra = req.socket?.remoteAddress || "";
  return ra.startsWith("::ffff:") ? ra.slice(7) : ra;
}

export function chicaneRouteMissRelay(options = {}) {
  const relayUrl = (options.relayUrl || process.env.CHICANE_RELAY_URL || "").trim();
  const relaySecret = (options.relaySecret || process.env.CHICANE_RELAY_SECRET || "").trim();
  const site = (options.site || process.env.CHICANE_SITE_NAME || "node-app").trim().toLowerCase();
  const timeoutMs = Number(options.timeoutMs || 800);
  const trustProxy = Boolean(options.trustProxy);
  const forwardAuthHeaders = Boolean(options.forwardAuthHeaders);
  const excludePaths = new Set(options.excludePaths || []);
  const isRealUser = typeof options.isRealUser === "function" ? options.isRealUser : (req) => Boolean(req.user || req.isAuthenticated?.());

  return async function chicaneRelayMiddleware(req, res, next) {
    if (!relayUrl || !relaySecret) {
      return next();
    }

    const rawUrl = req.originalUrl || req.url || "/";
    const pathname = rawUrl.split("?")[0] || "/";
    if (excludePaths.has(pathname)) {
      return next();
    }

    const ua = String(req.headers["user-agent"] || "");
    if (VERIFIED_BOT_RE.test(ua)) {
      return next();
    }

    const bait = isBaitPath(pathname);
    if (!bait) {
      if (isRealUser(req) || req.headers["authorization"] || req.headers["sec-fetch-site"]) {
        return next();
      }
      const referer = String(req.headers["referer"] || "");
      const host = String(req.headers["host"] || "");
      if (referer && host) {
        try {
          if (new URL(referer).host === host) {
            return next();
          }
        } catch {
          // Ignore malformed referer.
        }
      }
    }

    const clientIP = readClientIP(req, trustProxy);
    if (!clientIP) {
      return next();
    }

    // Never forward application credentials by default; opt in via forwardAuthHeaders only
    // for isolated decoy routes that never carry legitimate user bearer tokens.
    const allowedHeaders = forwardAuthHeaders
      ? ["accept", "content-type", "authorization", "x-api-key", "x-auth-token"]
      : ["accept", "content-type"];
    const forwardHeaders = {};
    for (const h of allowedHeaders) {
      const v = req.headers[h];
      if (typeof v === "string" && v !== "") {
        forwardHeaders[h] = v;
      }
    }

    let bodyText = "";
    if (req.body !== undefined && req.body !== null) {
      bodyText = typeof req.body === "string" ? req.body : JSON.stringify(req.body);
      if (Buffer.byteLength(bodyText, "utf8") > 16384) {
        bodyText = "";
      }
    }

    const baseEnvelope = {
      site,
      method: (req.method || "GET").toUpperCase(),
      path: rawUrl,
      host: String(req.headers["host"] || ""),
      client_ip: clientIP,
      user_agent: ua,
      headers: forwardHeaders,
      body: bodyText,
    };
    let payload = JSON.stringify(baseEnvelope);
    if (Buffer.byteLength(payload, "utf8") > 65536) {
      payload = JSON.stringify({ ...baseEnvelope, body: "" });
      if (Buffer.byteLength(payload, "utf8") > 65536) {
        return next();
      }
    }

    const ts = Math.floor(Date.now() / 1000).toString();
    const sig = createHmac("sha256", relaySecret).update(`v1:${ts}:${payload}`).digest("hex");

    try {
      const resp = await fetch(relayUrl, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-chicane-relay-auth": `v1;ts=${ts};sig=${sig}`,
        },
        body: payload,
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!resp.ok) {
        return next();
      }
      const data = await resp.json();
      if (data?.result !== "hit") {
        return next();
      }
      for (const [k, v] of Object.entries(data.headers || {})) {
        res.setHeader(k, v);
      }
      res.setHeader("cache-control", "no-store");
      res.status(data.status || 200);
      if ((req.method || "GET").toUpperCase() === "HEAD") {
        return res.end();
      }
      if (typeof data.body_base64 === "string" && data.body_base64 !== "") {
        return res.send(Buffer.from(data.body_base64, "base64"));
      }
      return res.send(data.body || "");
    } catch {
      return next();
    }
  };
}
