import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";
import test from "node:test";
import { performance } from "node:perf_hooks";
import { loadConfig } from "../server/config.mjs";
import { createRateLimiter } from "../server/hardening.mjs";
import { createServer } from "../server/index.mjs";
import { parseSseStream } from "../server/sse.mjs";

function invokeInProcess(server, { method = "GET", url = "/", headers = {}, body = null }) {
  return new Promise((resolve) => {
    const req = new PassThrough();
    req.method = method;
    req.url = url;
    req.headers = { host: "localhost:3000", ...headers };
    req.socket = { remoteAddress: "127.0.0.1" };
    req.complete = true;

    const chunks = [];
    const resHeaders = {};
    const res = new EventEmitter();
    res.statusCode = 200;
    res.headersSent = false;
    res.writableEnded = false;
    res.destroyed = false;
    res.setHeader = (k, v) => {
      resHeaders[k.toLowerCase()] = v;
    };
    res.getHeader = (k) => resHeaders[k.toLowerCase()];
    res.flushHeaders = () => {
      res.headersSent = true;
    };
    res.write = (chunk) => {
      res.headersSent = true;
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
      return true;
    };
    res.end = (chunk) => {
      if (chunk !== undefined && chunk !== null) res.write(chunk);
      res.headersSent = true;
      res.writableEnded = true;
      res.emit("finish");
      res.emit("close");
      resolve({
        status: res.statusCode,
        headers: resHeaders,
        body: Buffer.concat(chunks).toString("utf8"),
      });
    };

    server.emit("request", req, res);
    if (body !== null) {
      req.write(body);
    }
    req.end();
  });
}

test("regression: parseSseStream preserves frames when CRLF splits across chunk boundaries", async () => {
  const chunks = [
    Buffer.from("event: receive-message\r"),
    Buffer.from('\ndata: {"content":"Hello CRLF","resources":[],"isComplete":true}\r\n\r\n'),
    Buffer.from("event: error\r"),
    Buffer.from('\ndata: {"message":"Specific upstream error"}\r\n\r\n'),
  ];

  const frames = [];
  for await (const frame of parseSseStream(chunks)) {
    frames.push(frame);
  }

  assert.equal(frames.length, 2);
  assert.deepEqual(frames[0], {
    event: "receive-message",
    data: '{"content":"Hello CRLF","resources":[],"isComplete":true}',
  });
  assert.deepEqual(frames[1], {
    event: "error",
    data: '{"message":"Specific upstream error"}',
  });
});

test("regression: proxy redacts KS_API_KEY if echoed in upstream 400, 402, SSE error, or end-session errors", async () => {
  const secretKey = "ks_live_test_key_secret_xyz";
  const config = loadConfig({
    KS_MOCK_MODE: "false",
    KS_API_KEY: secretKey,
    KS_BOT_ID: "bot-alpha",
    KS_BASE_URL: "https://spaces.sprinklenet.com/api",
  });

  const errorScenarios = [
    {
      name: "400 chat error",
      method: "POST",
      url: "/api/chat",
      body: JSON.stringify({ session_id: "sess-redact-400", text: "hello" }),
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            success: false,
            message: `Bad request with ${secretKey}`,
            errors: [{ field: "auth", message: `Rejected ${secretKey}` }],
          }),
          { status: 400, headers: { "content-type": "application/json" } },
        ),
    },
    {
      name: "402 billing error",
      method: "POST",
      url: "/api/chat",
      body: JSON.stringify({ session_id: "sess-redact-402", text: "hello" }),
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            success: false,
            message: "Usage limit reached",
            text: { content: `Limit reached for ${secretKey}` },
          }),
          { status: 402, headers: { "content-type": "application/json" } },
        ),
    },
    {
      name: "SSE event: error frame",
      method: "POST",
      url: "/api/chat",
      body: JSON.stringify({ session_id: "sess-redact-sse", text: "hello" }),
      fetchImpl: async () => {
        const payload = Buffer.from(
          `event: error\ndata: ${JSON.stringify({ message: `Upstream error for ${secretKey}` })}\n\n`,
        );
        const stream = new ReadableStream({
          start(controller) {
            controller.enqueue(payload);
            controller.close();
          },
        });
        return new Response(stream, {
          status: 200,
          headers: { "content-type": "text/event-stream; charset=utf-8" },
        });
      },
    },
    {
      name: "400 end-session error",
      method: "POST",
      url: "/api/sessions/sess-redact-end/end",
      body: null,
      fetchImpl: async () =>
        new Response(
          JSON.stringify({ success: false, message: `Already ended for ${secretKey}` }),
          { status: 400, headers: { "content-type": "application/json" } },
        ),
    },
  ];

  for (const scenario of errorScenarios) {
    const server = createServer(config, {
      fetchImpl: scenario.fetchImpl,
      auditLogger: { log() {} },
    });
    const resp = await invokeInProcess(server, {
      method: scenario.method,
      url: scenario.url,
      headers: { "content-type": "application/json" },
      body: scenario.body,
    });
    assert.equal(
      resp.body.includes(secretKey),
      false,
      `${scenario.name} leaked KS_API_KEY in response body: ${resp.body}`,
    );
  }
});

test("regression: rate limiter avoids O(N * maxEntries) CPU exhaustion under spoofed X-Forwarded-For flood", () => {
  const maxEntries = 10000;
  const limiter = createRateLimiter({
    max: 30,
    windowMs: 60000,
    trustProxy: true,
    maxEntries,
  });

  const t0 = performance.now();
  for (let i = 0; i < 20000; i += 1) {
    limiter.check(
      {
        headers: { "x-forwarded-for": `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}` },
        socket: { remoteAddress: "127.0.0.1" },
      },
      null,
    );
  }
  const elapsedMs = performance.now() - t0;

  assert.ok(limiter.size() <= maxEntries, `Expected map size <= ${maxEntries}, got ${limiter.size()}`);
  assert.ok(
    elapsedMs < 200,
    `Expected 20000 spoofed XFF checks to finish in < 200ms (O(1) amortized), took ${elapsedMs.toFixed(1)}ms`,
  );
});
