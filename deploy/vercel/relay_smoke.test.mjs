/**
 * Zero-dependency Node.js smoke tests for Chicane's Vercel, Express, and Cloudflare Worker
 * HMAC-signed 404 relay templates. Run with:
 *
 *   node --test deploy/vercel/relay_smoke.test.mjs
 */

import assert from "node:assert/strict";
import { createHmac, timingSafeEqual } from "node:crypto";
import { readFile } from "node:fs/promises";
import http from "node:http";
import { after, before, describe, test } from "node:test";

import { chicaneRouteMissRelay } from "./express-relay.mjs";
import { middleware as vercelMiddleware } from "./middleware.ts";
import cfWorker from "../cloudflare/worker.ts";

const TEST_SECRET = "0123456789abcdef0123456789abcdef0123456789abcdef";

function verifyRelayAuthHeader(authHeader, secret, rawBody) {
  if (!authHeader) return false;
  const tokens = authHeader.split(";").map((s) => s.trim());
  if (tokens[0] !== "v1") return false;
  const parts = Object.fromEntries(
    tokens
      .slice(1)
      .filter((kv) => kv.includes("="))
      .map((kv) => {
        const idx = kv.indexOf("=");
        return [kv.slice(0, idx), kv.slice(idx + 1)];
      }),
  );
  if (!parts.ts || !parts.sig) return false;
  const want = createHmac("sha256", secret)
    .update(`v1:${parts.ts}:${rawBody}`)
    .digest("hex");
  const a = Buffer.from(want, "utf8");
  const b = Buffer.from(parts.sig, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

describe("Chicane PaaS relay templates (Vercel, Express, Cloudflare)", () => {
  let relayServer;
  let relayUrl;
  let originServer;
  let originUrl;
  const capturedPayloads = [];

  before(async () => {
    relayServer = http.createServer((req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const raw = Buffer.concat(chunks).toString("utf8");
        assert.ok(
          verifyRelayAuthHeader(req.headers["x-chicane-relay-auth"], TEST_SECRET, raw),
          "relay request must carry valid v1 HMAC-SHA256 signature",
        );
        const body = JSON.parse(raw);
        capturedPayloads.push(body);

        if (body.path === "/.env") {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              result: "hit",
              status: 200,
              headers: { "content-type": "text/plain; charset=utf-8" },
              body: "GITHUB_TOKEN=ghp_mockcanary1234567890\n",
            }),
          );
          return;
        }
        if (body.path === "/.git/objects/ab/cdef0123456789") {
          // Non-UTF-8 binary payload (zlib header + raw bytes) encoded as body_base64.
          const bin = Buffer.from([0x78, 0x9c, 0xff, 0x00, 0xfe, 0x42]);
          res.writeHead(200, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              result: "hit",
              status: 200,
              headers: { "content-type": "application/octet-stream" },
              body_base64: bin.toString("base64"),
            }),
          );
          return;
        }
        if (body.path === "/api/v2/internal/echo-body") {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              result: "hit",
              status: 200,
              headers: { "content-type": "application/json" },
              body: JSON.stringify({
                bodyLen: body.body.length,
                hasAuth: Boolean(body.headers?.authorization),
              }),
            }),
          );
          return;
        }
        if (body.path === "/options-204") {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              result: "hit",
              status: 204,
              headers: { allow: "GET, HEAD, OPTIONS" },
              body: "",
            }),
          );
          return;
        }
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ result: "miss" }));
      });
    });

    await new Promise((resolve) => relayServer.listen(0, "127.0.0.1", resolve));
    relayUrl = `http://127.0.0.1:${relayServer.address().port}/_extproc/relay`;

    originServer = http.createServer((req, res) => {
      if (req.url === "/real-page") {
        res.writeHead(200, { "content-type": "text/plain" });
        res.end("real-origin-ok");
        return;
      }
      res.writeHead(404, { "content-type": "text/plain" });
      res.end("origin-404");
    });
    await new Promise((resolve) => originServer.listen(0, "127.0.0.1", resolve));
    originUrl = `http://127.0.0.1:${originServer.address().port}`;
  });

  after(async () => {
    await Promise.all([
      new Promise((r) => relayServer.close(r)),
      new Promise((r) => originServer.close(r)),
    ]);
  });

  test("Vercel middleware signs hits, decodes body_base64, omits auth headers, and drops oversized body", async () => {
    const prevUrl = process.env.CHICANE_RELAY_URL;
    const prevSec = process.env.CHICANE_RELAY_SECRET;
    const prevSite = process.env.CHICANE_SITE_NAME;
    process.env.CHICANE_RELAY_URL = relayUrl;
    process.env.CHICANE_RELAY_SECRET = TEST_SECRET;
    process.env.CHICANE_SITE_NAME = "vercel-smoke";
    try {
      // 1. Text decoy hit
      const envResp = await vercelMiddleware(
        new Request("https://app.example.test/.env", {
          headers: {
            "x-forwarded-for": "45.33.32.156",
            "user-agent": "python-httpx/0.28",
          },
        }),
      );
      assert.ok(envResp instanceof Response);
      assert.equal(envResp.status, 200);
      assert.match(await envResp.text(), /GITHUB_TOKEN=ghp_/);

      // 2. Binary body_base64 response (compressed git object)
      const binResp = await vercelMiddleware(
        new Request("https://app.example.test/.git/objects/ab/cdef0123456789", {
          headers: { "x-forwarded-for": "45.33.32.156", "user-agent": "curl/8.7" },
        }),
      );
      assert.ok(binResp instanceof Response);
      const binBuf = Buffer.from(await binResp.arrayBuffer());
      assert.deepEqual(binBuf, Buffer.from([0x78, 0x9c, 0xff, 0x00, 0xfe, 0x42]));

      // 3. Oversized body (> 16 KiB) still evaluates headers & never forwards Authorization by default
      const bigResp = await vercelMiddleware(
        new Request("https://app.example.test/api/v2/internal/echo-body", {
          method: "POST",
          headers: {
            "x-forwarded-for": "45.33.32.156",
            "user-agent": "curl/8.7",
            authorization: "Bearer real-user-secret",
            "content-type": "text/plain",
          },
          body: "A".repeat(20 * 1024),
        }),
      );
      assert.ok(bigResp instanceof Response);
      assert.deepEqual(await bigResp.json(), { bodyLen: 0, hasAuth: false });

      // 4. Verified Googlebot skips middleware cleanly
      const botResp = await vercelMiddleware(
        new Request("https://app.example.test/.env", {
          headers: {
            "x-forwarded-for": "66.249.66.1",
            "user-agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
          },
        }),
      );
      assert.equal(botResp, undefined);
    } finally {
      process.env.CHICANE_RELAY_URL = prevUrl ?? "";
      process.env.CHICANE_RELAY_SECRET = prevSec ?? "";
      process.env.CHICANE_SITE_NAME = prevSite ?? "";
    }
  });

  test("Express route-miss middleware relays text/binary hits and calls next() on miss", async () => {
    const mw = chicaneRouteMissRelay({
      relayUrl,
      relaySecret: TEST_SECRET,
      site: "express-smoke",
      trustProxy: true,
    });

    const invoke = (req) =>
      new Promise((resolve) => {
        const headers = {};
        let statusCode = 200;
        const res = {
          setHeader: (k, v) => {
            headers[k.toLowerCase()] = v;
          },
          status: (s) => {
            statusCode = s;
            return res;
          },
          send: (payload) => resolve({ calledNext: false, statusCode, headers, payload }),
          end: () => resolve({ calledNext: false, statusCode, headers, payload: null }),
        };
        mw(req, res, () => resolve({ calledNext: true }));
      });

    const hit = await invoke({
      method: "GET",
      originalUrl: "/.git/objects/ab/cdef0123456789",
      ip: "45.33.32.156",
      headers: { host: "api.example.test", "user-agent": "curl/8.7" },
    });
    assert.equal(hit.calledNext, false);
    assert.equal(hit.statusCode, 200);
    assert.deepEqual(hit.payload, Buffer.from([0x78, 0x9c, 0xff, 0x00, 0xfe, 0x42]));

    const miss = await invoke({
      method: "GET",
      originalUrl: "/totally-unknown-404",
      ip: "45.33.32.156",
      headers: { host: "api.example.test", "user-agent": "curl/8.7" },
    });
    assert.equal(miss.calledNext, true);
  });

  test("Cloudflare Worker passes real 200 origin routes through and relays only 404 misses with CF-Connecting-IP", async () => {
    const env = {
      CHICANE_RELAY_URL: relayUrl,
      CHICANE_RELAY_SECRET: TEST_SECRET,
      CHICANE_SITE_NAME: "cf-smoke",
    };

    // Real origin 200 passes untouched without calling relay
    const beforeCount = capturedPayloads.length;
    const realResp = await cfWorker.fetch(
      new Request(`${originUrl}/real-page`, {
        headers: { "cf-connecting-ip": "45.33.32.156", "user-agent": "curl/8.7" },
      }),
      env,
    );
    assert.equal(realResp.status, 200);
    assert.equal(await realResp.text(), "real-origin-ok");
    assert.equal(capturedPayloads.length, beforeCount, "real 200 must never invoke relay");

    // Origin 404 on /.env?token=secret relays metadata-only (strips query string & body!)
    const decoyResp = await cfWorker.fetch(
      new Request(`${originUrl}/.env?token=should-not-leak`, {
        method: "POST",
        headers: {
          "cf-connecting-ip": "45.33.32.156",
          "x-forwarded-for": "1.2.3.4",
          "user-agent": "python-httpx/0.28",
        },
        body: "sensitive-user-payload",
      }),
      env,
    );
    assert.equal(decoyResp.status, 200);
    assert.match(await decoyResp.text(), /GITHUB_TOKEN=ghp_/);
    assert.equal(capturedPayloads.at(-1).client_ip, "45.33.32.156");
    assert.equal(capturedPayloads.at(-1).path, "/.env");
    assert.equal(capturedPayloads.at(-1).body, "");

    // 204 No Content relay hit constructs a valid null-body Response
    const noContentResp = await cfWorker.fetch(
      new Request(`${originUrl}/options-204`, {
        headers: { "cf-connecting-ip": "45.33.32.156", "user-agent": "curl/8.7" },
      }),
      env,
    );
    assert.equal(noContentResp.status, 204);

    // Missing CF-Connecting-IP refuses to trust spoofed X-Forwarded-For
    const beforeSpoof = capturedPayloads.length;
    const spoofResp = await cfWorker.fetch(
      new Request(`${originUrl}/.env`, {
        headers: { "x-forwarded-for": "45.33.32.156", "user-agent": "curl/8.7" },
      }),
      env,
    );
    assert.equal(spoofResp.status, 404);
    assert.equal(capturedPayloads.length, beforeSpoof);

    // Origin 404 miss returns native origin 404
    const missResp = await cfWorker.fetch(
      new Request(`${originUrl}/missing-page`, {
        headers: { "cf-connecting-ip": "45.33.32.156", "user-agent": "curl/8.7" },
      }),
      env,
    );
    assert.equal(missResp.status, 404);
    assert.equal(await missResp.text(), "origin-404");

    // Search crawlers get the origin's own 404, on reserved paths too, so decoys are never indexed
    const beforeCrawler = capturedPayloads.length;
    for (const crawlerEnv of [env, { ...env, CHICANE_RESERVED_PREFIXES: "/.env" }]) {
      const crawlerResp = await cfWorker.fetch(
        new Request(`${originUrl}/.env`, {
          headers: {
            "cf-connecting-ip": "66.249.66.1",
            "user-agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
          },
        }),
        crawlerEnv,
      );
      assert.equal(crawlerResp.status, 404);
      assert.equal(await crawlerResp.text(), "origin-404");
    }
    assert.equal(capturedPayloads.length, beforeCrawler);
  });

  test("fly.toml binds the admin port to the private network address that fly proxy connects to", async () => {
    const flyConfig = await readFile(new URL("./fly.toml", import.meta.url), "utf8");
    assert.match(flyConfig, / --admin fly-local-6pn:9090 /);
  });
});
