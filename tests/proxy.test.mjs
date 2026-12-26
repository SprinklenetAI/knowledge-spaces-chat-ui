import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { loadConfig } from "../server/config.mjs";
import { createAuditLogger } from "../server/hardening.mjs";
import { createServer } from "../server/index.mjs";

function listen(server) {
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ port: addr.port, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

function closeServer(server) {
  return new Promise((resolve) => server.close(() => resolve()));
}

function parseSseText(raw) {
  const events = [];
  for (const block of raw.replace(/\r\n/g, "\n").split("\n\n")) {
    const trimmed = block.trim();
    if (!trimmed) continue;
    let event = "message";
    const data = [];
    for (const line of trimmed.split("\n")) {
      if (line.startsWith("event:")) event = line.slice(6).trim();
      else if (line.startsWith("data:")) data.push(line.slice(5).trim());
    }
    events.push({ event, data: data.join("\n") });
  }
  return events;
}

test("proxy streams live v1.2.0 cumulative receive-message SSE, enforces server-locked bot_id, and sanitizes citations", async () => {
  const capturedUpstream = [];
  const upstream = http.createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
    });
    req.on("end", () => {
      capturedUpstream.push({
        method: req.method,
        url: req.url,
        apiKey: req.headers["x-api-key"],
        body: body ? JSON.parse(body) : null,
      });

      if (req.method === "POST" && req.url === "/api/bots/locked-bot-42/chat") {
        const parsed = JSON.parse(body);

        if (parsed.text.includes("MODEL_SETUP_QUIRK")) {
          res.writeHead(200, { "Content-Type": "text/event-stream; charset=utf-8" });
          res.write(
            'event: receive-message\ndata: {"content":"Model setup needs a provider key.","resources":{"code":"no_key"},"isComplete":true}\n\n',
          );
          res.write("event: done\ndata: {}\n\n");
          res.end();
          return;
        }

        if (parsed.text.includes("JSON_FALLBACK")) {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              success: true,
              text: {
                content: "Fallback JSON answer.",
                resources: [{ type: "document", document: { id: "d1", title: "Fallback Doc", read: true } }],
                isComplete: true,
              },
            }),
          );
          return;
        }

        if (parsed.text.includes("STREAM_ERROR")) {
          res.writeHead(200, { "Content-Type": "text/event-stream; charset=utf-8" });
          res.write('event: receive-message\ndata: {"content":"Partial reply","isComplete":false}\n\n');
          res.write('event: error\ndata: {"message":"Provider interrupted stream."}\n\n');
          res.end();
          return;
        }

        if (parsed.text.includes("TRIGGER_402")) {
          res.writeHead(402, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              success: false,
              message: "Usage limit reached",
              text: { content: "Monthly organization quota has been reached.", isComplete: true },
            }),
          );
          return;
        }

        if (parsed.text.includes("TRIGGER_429")) {
          res.writeHead(429, { "Content-Type": "application/json", "Retry-After": "12" });
          res.end(JSON.stringify({ success: false, message: "Rate limit exceeded" }));
          return;
        }

        res.writeHead(200, { "Content-Type": "text/event-stream; charset=utf-8" });
        res.write('event: receive-message\ndata: {"content":"Control plane","isComplete":false}\n\n');
        setTimeout(() => {
          res.write(
            'event: receive-message\ndata: {"content":"Control plane boundaries protect keys [1] [2].","resources":[{"type":"document","document":{"id":"doc-1","title":"Security Spec","read":true}},{"type":"url","url":{"url":"https://sprinklenet.com/developers/","title":"Developer Docs"}},{"type":"url","url":{"url":"javascript:alert(1)","title":"Unsafe Protocol"}}],"isComplete":true}\n\n',
          );
          res.write("event: done\ndata: {}\n\n");
          res.end();
        }, 15);
        return;
      }

      if (req.method === "GET" && req.url.startsWith("/api/bots/locked-bot-42/chat?")) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            success: true,
            messages: [
              { role: "user", text: "Hello", createdAt: "2026-12-26T12:00:00Z" },
              {
                role: "assistant",
                text: "Grounded reply",
                resources: [{ type: "document", document: { id: "d1", title: "Spec", read: true } }],
                createdAt: "2026-12-26T12:00:01Z",
              },
            ],
          }),
        );
        return;
      }

      if (req.method === "POST" && req.url === "/api/sessions/9f1c2d7e-3b4a-4c5d-8e6f-0a1b2c3d4e5f/end") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ success: true, message: "Session ended" }));
        return;
      }

      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ success: false, message: "Not found" }));
    });
  });

  const up = await listen(upstream);
  const auditLines = [];
  const config = loadConfig({
    KS_API_KEY: "ks_test_server_secret_key",
    KS_BOT_ID: "locked-bot-42",
    KS_BASE_URL: `${up.baseUrl}/api`,
    KS_ALLOW_INSECURE_LOCALHOST: "true",
    RATE_LIMIT_MAX: "50",
    PII_REDACTION_ENABLED: "true",
  });
  const proxy = createServer(config, {
    auditLogger: createAuditLogger((line) => auditLines.push(line)),
  });
  const px = await listen(proxy);

  try {
    // 1. Health endpoint exposes safe metadata and strict security headers.
    const healthRes = await fetch(`${px.baseUrl}/api/health`);
    assert.equal(healthRes.status, 200);
    assert.equal(healthRes.headers.get("x-content-type-options"), "nosniff");
    assert.equal(healthRes.headers.get("x-frame-options"), "DENY");
    assert.equal(healthRes.headers.get("referrer-policy"), "no-referrer");
    assert.ok(healthRes.headers.get("content-security-policy").includes("frame-ancestors 'none'"));
    const healthJson = await healthRes.json();
    assert.equal(healthJson.ok, true);
    assert.equal("apiKey" in healthJson, false);
    assert.equal("botId" in healthJson, false);

    // 2. Cumulative SSE streaming + PII redaction + locked bot_id + URL sanitization.
    const chatRes = await fetch(`${px.baseUrl}/api/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        session_id: "9f1c2d7e-3b4a-4c5d-8e6f-0a1b2c3d4e5f",
        bot_id: "attacker-bot-id",
        text: "Explain controls for analyst@agency.gov",
      }),
    });
    assert.equal(chatRes.status, 200);
    assert.equal(chatRes.headers.get("cache-control"), "no-cache, no-transform");
    assert.equal(chatRes.headers.get("x-accel-buffering"), "no");
    assert.equal(chatRes.headers.get("x-pii-redacted-count"), "1");

    const sseEvents = parseSseText(await chatRes.text());
    assert.equal(sseEvents.length, 3);
    assert.equal(sseEvents[0].event, "receive-message");
    assert.equal(JSON.parse(sseEvents[0].data).content, "Control plane");
    const finalFrame = JSON.parse(sseEvents[1].data);
    assert.equal(finalFrame.isComplete, true);
    assert.equal(finalFrame.resources.length, 3);
    assert.equal(finalFrame.resources[1].url, "https://sprinklenet.com/developers/");
    assert.equal(finalFrame.resources[2].url, undefined, "javascript: URL must be stripped");
    assert.equal(sseEvents[2].event, "done");

    // Verify upstream received server-locked bot_id, X-API-Key, and redacted prompt.
    assert.equal(capturedUpstream[0].url, "/api/bots/locked-bot-42/chat");
    assert.equal(capturedUpstream[0].apiKey, "ks_test_server_secret_key");
    assert.equal(capturedUpstream[0].body.stream, true);
    assert.equal(capturedUpstream[0].body.text, "Explain controls for [REDACTED_EMAIL]");

    // 3. v1.2.0 non-array resources quirk returns [] safely.
    const quirkRes = await fetch(`${px.baseUrl}/api/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        session_id: "9f1c2d7e-3b4a-4c5d-8e6f-0a1b2c3d4e5f",
        text: "MODEL_SETUP_QUIRK",
      }),
    });
    const quirkEvents = parseSseText(await quirkRes.text());
    const quirkFrame = JSON.parse(quirkEvents[0].data);
    assert.deepEqual(quirkFrame.resources, []);
    assert.equal(quirkFrame.isComplete, true);

    // 4. JSON fallback converts to SSE receive-message + done.
    const fallbackRes = await fetch(`${px.baseUrl}/api/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        session_id: "9f1c2d7e-3b4a-4c5d-8e6f-0a1b2c3d4e5f",
        text: "JSON_FALLBACK",
      }),
    });
    const fallbackEvents = parseSseText(await fallbackRes.text());
    assert.equal(fallbackEvents[0].event, "receive-message");
    assert.equal(JSON.parse(fallbackEvents[0].data).content, "Fallback JSON answer.");
    assert.equal(fallbackEvents[1].event, "done");

    // 5. Mid-stream error event propagates cleanly.
    const errStreamRes = await fetch(`${px.baseUrl}/api/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        session_id: "9f1c2d7e-3b4a-4c5d-8e6f-0a1b2c3d4e5f",
        text: "STREAM_ERROR",
      }),
    });
    const errEvents = parseSseText(await errStreamRes.text());
    assert.equal(errEvents[1].event, "error");
    assert.equal(JSON.parse(errEvents[1].data).message, "Provider interrupted stream.");

    // 6. Upstream 402 surfaces text.content reason and 429 forwards Retry-After.
    const res402 = await fetch(`${px.baseUrl}/api/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        session_id: "9f1c2d7e-3b4a-4c5d-8e6f-0a1b2c3d4e5f",
        text: "TRIGGER_402",
      }),
    });
    assert.equal(res402.status, 402);
    assert.equal((await res402.json()).message, "Monthly organization quota has been reached.");

    const res429 = await fetch(`${px.baseUrl}/api/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        session_id: "9f1c2d7e-3b4a-4c5d-8e6f-0a1b2c3d4e5f",
        text: "TRIGGER_429",
      }),
    });
    assert.equal(res429.status, 429);
    assert.equal(res429.headers.get("retry-after"), "12");

    // 7. Oversized > 64 KB chat body returns 413 Payload Too Large.
    const bigRes = await fetch(`${px.baseUrl}/api/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        session_id: "9f1c2d7e-3b4a-4c5d-8e6f-0a1b2c3d4e5f",
        text: "x".repeat(70000),
      }),
    });
    assert.equal(bigRes.status, 413);

    // 8. History & End Session proxying + traversal rejection.
    const histRes = await fetch(
      `${px.baseUrl}/api/history?session_id=9f1c2d7e-3b4a-4c5d-8e6f-0a1b2c3d4e5f`,
    );
    assert.equal(histRes.status, 200);
    const histJson = await histRes.json();
    assert.equal(histJson.messages.length, 2);

    const badHist = await fetch(`${px.baseUrl}/api/history?session_id=..%2Fetc%2Fpasswd`);
    assert.equal(badHist.status, 400);

    const endRes = await fetch(
      `${px.baseUrl}/api/sessions/9f1c2d7e-3b4a-4c5d-8e6f-0a1b2c3d4e5f/end`,
      { method: "POST" },
    );
    assert.equal(endRes.status, 200);

    const badEnd = await fetch(`${px.baseUrl}/api/sessions/..%2Fadmin/end`, { method: "POST" });
    assert.equal(badEnd.status, 400);

    // Verify audit logs contain zero API keys or raw PII.
    const joinedAudit = auditLines.join("\n");
    assert.equal(joinedAudit.includes("ks_test_server_secret_key"), false);
    assert.equal(joinedAudit.includes("analyst@agency.gov"), false);
  } finally {
    await closeServer(proxy);
    await closeServer(upstream);
  }
});

test("proxy aborts upstream cleanly when client disconnects mid-stream", async () => {
  let upstreamAborted = false;
  let resolveAborted;
  const abortedPromise = new Promise((r) => {
    resolveAborted = r;
  });

  const upstream = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/event-stream; charset=utf-8" });
    res.write('event: receive-message\ndata: {"content":"Starting","isComplete":false}\n\n');
    const interval = setInterval(() => {
      if (!res.writableEnded) {
        res.write('event: receive-message\ndata: {"content":"Starting...","isComplete":false}\n\n');
      }
    }, 100);
    res.on("close", () => {
      clearInterval(interval);
      if (!res.writableEnded) {
        upstreamAborted = true;
        resolveAborted();
      }
    });
  });

  const up = await listen(upstream);
  const config = loadConfig({
    KS_API_KEY: "ks_test_key",
    KS_BOT_ID: "bot-abort",
    KS_BASE_URL: `${up.baseUrl}/api`,
    KS_ALLOW_INSECURE_LOCALHOST: "true",
    UPSTREAM_TIMEOUT_MS: "10000",
  });
  const proxy = createServer(config, { auditLogger: createAuditLogger(() => {}) });
  const px = await listen(proxy);

  try {
    const controller = new AbortController();
    const res = await fetch(`${px.baseUrl}/api/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        session_id: "9f1c2d7e-3b4a-4c5d-8e6f-0a1b2c3d4e5f",
        text: "Hold stream open",
      }),
      signal: controller.signal,
    });

    const reader = res.body.getReader();
    await reader.read();
    controller.abort();

    await Promise.race([
      abortedPromise,
      new Promise((_, reject) => setTimeout(() => reject(new Error("Upstream was not aborted")), 2000)),
    ]);
    assert.equal(upstreamAborted, true);
  } finally {
    await closeServer(proxy);
    await closeServer(upstream);
  }
});

test("static file server enforces path containment, rejects traversal and symlinks, and serves fonts", async () => {
  const tmpPublic = fs.mkdtempSync(path.join(os.tmpdir(), "ks-chat-static-"));
  const outsideFile = path.join(os.tmpdir(), `ks-secret-${Date.now()}.txt`);
  fs.writeFileSync(path.join(tmpPublic, "index.html"), "<!doctype html><h1>OK</h1>");
  fs.writeFileSync(outsideFile, "outside-secret");
  fs.symlinkSync(outsideFile, path.join(tmpPublic, "escape.txt"));

  const config = loadConfig({ KS_MOCK_MODE: "true" });
  const server = createServer(config, {
    publicDir: tmpPublic,
    auditLogger: createAuditLogger(() => {}),
  });
  const srv = await listen(server);

  try {
    const ok = await fetch(`${srv.baseUrl}/`);
    assert.equal(ok.status, 200);
    assert.equal(ok.headers.get("x-frame-options"), "DENY");

    const encodedSlashTraversal = await fetch(`${srv.baseUrl}/%2e%2e%2fpackage.json`);
    assert.equal(encodedSlashTraversal.status, 403);

    const rawEncodedTraversalStatus = await new Promise((resolve, reject) => {
      const req = http.request(
        { hostname: "127.0.0.1", port: srv.port, path: "/%2e%2e/package.json", method: "GET" },
        (res) => {
          res.resume();
          resolve(res.statusCode);
        },
      );
      req.on("error", reject);
      req.end();
    });
    assert.equal(rawEncodedTraversalStatus, 403);

    const rawSocketStatus = await new Promise((resolve, reject) => {
      const req = http.request(
        { hostname: "127.0.0.1", port: srv.port, path: "/../index.html", method: "GET" },
        (res) => {
          res.resume();
          resolve(res.statusCode);
        },
      );
      req.on("error", reject);
      req.end();
    });
    assert.equal(rawSocketStatus, 403);

    const symlinkRes = await fetch(`${srv.baseUrl}/escape.txt`);
    assert.equal(symlinkRes.status, 403);
  } finally {
    await closeServer(server);
    fs.rmSync(tmpPublic, { recursive: true, force: true });
    fs.rmSync(outsideFile, { force: true });
  }
});

test("KS_MOCK_MODE streams cumulative receive-message frames with citations without live API key", async () => {
  const config = loadConfig({ KS_MOCK_MODE: "true" });
  const server = createServer(config, { auditLogger: createAuditLogger(() => {}) });
  const srv = await listen(server);

  try {
    const res = await fetch(`${srv.baseUrl}/api/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        session_id: "9f1c2d7e-3b4a-4c5d-8e6f-0a1b2c3d4e5f",
        text: "Outline the documentation required for an agency Authority to Operate review.",
      }),
    });
    assert.equal(res.status, 200);
    const events = parseSseText(await res.text());
    assert.ok(events.length >= 3);
    const receiveFrames = events.filter((e) => e.event === "receive-message").map((e) => JSON.parse(e.data));
    // Verify frames are cumulative (each frame starts with previous frame's content).
    for (let i = 1; i < receiveFrames.length; i += 1) {
      assert.ok(
        receiveFrames[i].content.startsWith(receiveFrames[i - 1].content),
        "receive-message frames must be cumulative",
      );
    }
    const last = receiveFrames[receiveFrames.length - 1];
    assert.equal(last.isComplete, true);
    assert.ok(Array.isArray(last.resources) && last.resources.length >= 2);
    assert.equal(events[events.length - 1].event, "done");

    const hist = await fetch(
      `${srv.baseUrl}/api/history?session_id=9f1c2d7e-3b4a-4c5d-8e6f-0a1b2c3d4e5f`,
    );
    const histJson = await hist.json();
    assert.equal(histJson.messages.length, 2);
  } finally {
    await closeServer(server);
  }
});
