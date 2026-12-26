import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { loadConfig, loadDotEnv } from "./config.mjs";
import {
  HttpError,
  createAuditLogger,
  createRateLimiter,
  hashIdentifier,
  readJsonBody,
  redactPii,
  redactSecretFromText,
  validateChatPayload,
  validateOrigin,
  validateSessionId,
} from "./hardening.mjs";
import { normalizeResources, proxyChatStream, streamMockChat } from "./sse.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_PUBLIC_DIR = path.resolve(__dirname, "..", "public");

const CONTENT_SECURITY_POLICY =
  "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'";

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".woff2": "font/woff2",
  ".svg": "image/svg+xml",
  ".json": "application/json; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
  ".ico": "image/x-icon",
};

function applySecurityHeaders(res) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
  res.setHeader("Content-Security-Policy", CONTENT_SECURITY_POLICY);
}

function sendJson(res, status, payload, extraHeaders = {}) {
  if (res.writableEnded) return;
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  for (const [k, v] of Object.entries(extraHeaders)) {
    if (v !== undefined && v !== null) res.setHeader(k, String(v));
  }
  res.end(JSON.stringify(payload));
}

async function serveStatic(req, res, pathname, publicDir) {
  if (req.method !== "GET" && req.method !== "HEAD") {
    sendJson(res, 405, { success: false, message: "Method not allowed." });
    return 405;
  }

  const rawPath = String(req.url || "/").split("?")[0].split("#")[0];
  if (
    rawPath.includes("..") ||
    rawPath.includes("\\") ||
    rawPath.includes("\0") ||
    /%2e%2e/i.test(rawPath) ||
    /%5c/i.test(rawPath) ||
    /%00/i.test(rawPath)
  ) {
    sendJson(res, 403, { success: false, message: "Forbidden." });
    return 403;
  }

  let decoded;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    sendJson(res, 400, { success: false, message: "Invalid request path." });
    return 400;
  }

  if (decoded.includes("\0") || decoded.includes("\\")) {
    sendJson(res, 403, { success: false, message: "Forbidden." });
    return 403;
  }

  const normalizedRel = decoded === "/" ? "index.html" : decoded.replace(/^\/+/, "");
  const segments = normalizedRel.split("/");
  for (const seg of segments) {
    if (!seg || seg === "." || seg === ".." || seg.startsWith(".")) {
      sendJson(res, 403, { success: false, message: "Forbidden." });
      return 403;
    }
  }

  const resolvedRoot = path.resolve(publicDir);
  const candidatePath = path.resolve(resolvedRoot, normalizedRel);

  if (candidatePath !== resolvedRoot && !candidatePath.startsWith(`${resolvedRoot}${path.sep}`)) {
    sendJson(res, 403, { success: false, message: "Forbidden." });
    return 403;
  }

  let lstat;
  try {
    lstat = await fsp.lstat(candidatePath);
  } catch {
    sendJson(res, 404, { success: false, message: "Not found." });
    return 404;
  }

  if (lstat.isSymbolicLink() || !lstat.isFile()) {
    sendJson(res, 403, { success: false, message: "Forbidden." });
    return 403;
  }

  let realRoot;
  let realFile;
  try {
    realRoot = await fsp.realpath(resolvedRoot);
    realFile = await fsp.realpath(candidatePath);
  } catch {
    sendJson(res, 404, { success: false, message: "Not found." });
    return 404;
  }

  if (!realFile.startsWith(`${realRoot}${path.sep}`)) {
    sendJson(res, 403, { success: false, message: "Forbidden." });
    return 403;
  }

  const ext = path.extname(realFile).toLowerCase();
  const mime = MIME_TYPES[ext] || "application/octet-stream";

  res.statusCode = 200;
  res.setHeader("Content-Type", mime);
  res.setHeader("Content-Length", String(lstat.size));
  if (ext === ".woff2") {
    res.setHeader("Cache-Control", "public, max-age=31536000, immutable");
  } else {
    res.setHeader("Cache-Control", "no-cache");
  }

  if (req.method === "HEAD") {
    res.end();
    return 200;
  }

  await new Promise((resolve, reject) => {
    const stream = fs.createReadStream(realFile);
    stream.on("error", reject);
    stream.on("end", resolve);
    stream.pipe(res);
  }).catch(() => {
    if (!res.headersSent) {
      sendJson(res, 500, { success: false, message: "Unable to read static asset." });
    } else if (!res.writableEnded) {
      res.end();
    }
  });

  return 200;
}

export function createServer(config, options = {}) {
  const publicDir = options.publicDir ? path.resolve(options.publicDir) : DEFAULT_PUBLIC_DIR;
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const auditLogger = options.auditLogger || createAuditLogger();
  const rateLimiter =
    options.rateLimiter ||
    createRateLimiter({
      max: config.rateLimitMax,
      windowMs: config.rateLimitWindowMs,
      trustProxy: config.trustProxy,
      maxEntries: config.rateLimitMaxKeys,
    });
  const mockHistoryStore = new Map();
  const mockEndedSessions = new Set();

  const server = http.createServer(async (req, res) => {
    const startedAt = Date.now();
    const requestId = crypto.randomUUID().slice(0, 8);
    applySecurityHeaders(res);

    // Inspect raw request path before WHATWG URL normalization collapses traversal segments.
    const rawPathOnly = String(req.url || "/").split("?")[0].split("#")[0];
    if (
      !rawPathOnly.startsWith("/api/") &&
      (rawPathOnly.includes("..") ||
        rawPathOnly.includes("\\") ||
        rawPathOnly.includes("\0") ||
        /%2e%2e/i.test(rawPathOnly) ||
        /%5c/i.test(rawPathOnly) ||
        /%00/i.test(rawPathOnly))
    ) {
      sendJson(res, 403, { success: false, message: "Forbidden." });
      auditLogger.log("static_error", {
        requestId,
        method: req.method,
        path: rawPathOnly.slice(0, 120),
        status: 403,
        durationMs: Date.now() - startedAt,
      });
      return;
    }

    let urlObj;
    try {
      urlObj = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
    } catch {
      sendJson(res, 400, { success: false, message: "Invalid request URL." });
      return;
    }

    const pathname = urlObj.pathname;

    // Static assets (non-/api paths)
    if (!pathname.startsWith("/api/")) {
      const status = await serveStatic(req, res, pathname, publicDir);
      if (status >= 400) {
        auditLogger.log("static_error", {
          requestId,
          method: req.method,
          path: pathname,
          status,
          durationMs: Date.now() - startedAt,
        });
      }
      return;
    }

    // Origin & CORS allowlist checks for API endpoints
    const originResult = validateOrigin(req, res, config.allowedOrigins);
    if (originResult.handled) {
      return;
    }
    if (!originResult.allowed) {
      sendJson(res, 403, { success: false, message: "Origin not allowed." });
      auditLogger.log("origin_rejected", {
        requestId,
        method: req.method,
        path: pathname,
        status: 403,
        durationMs: Date.now() - startedAt,
      });
      return;
    }

    // GET /api/health
    if (pathname === "/api/health") {
      if (req.method !== "GET") {
        sendJson(res, 405, { success: false, message: "Method not allowed." });
        return;
      }
      sendJson(res, 200, {
        ok: true,
        mode: config.mockMode ? "mock" : "live",
        title: config.botTitle,
        scope: config.botScope,
        maxPromptChars: config.maxPromptChars,
        piiRedactionEnabled: config.piiRedactionEnabled,
      });
      return;
    }

    // Rate limiting for stateful API endpoints
    const limitResult = rateLimiter.check(req, res);
    if (!limitResult.allowed) {
      sendJson(res, 429, {
        success: false,
        message: "Rate limit exceeded. Wait before sending another request.",
      });
      auditLogger.log("rate_limited", {
        requestId,
        method: req.method,
        path: pathname,
        status: 429,
        retryAfterSeconds: limitResult.retryAfterSeconds,
        durationMs: Date.now() - startedAt,
      });
      return;
    }

    // POST /api/chat
    if (pathname === "/api/chat") {
      if (req.method !== "POST") {
        sendJson(res, 405, { success: false, message: "Method not allowed." });
        return;
      }

      let rawBody;
      let payload;
      try {
        rawBody = await readJsonBody(req, config.maxBodyBytes);
        payload = validateChatPayload(rawBody, { maxPromptChars: config.maxPromptChars });
      } catch (err) {
        if (err instanceof HttpError) {
          const responseBody = { success: false, message: err.message };
          if (err.extra?.errors) responseBody.errors = err.extra.errors;
          sendJson(res, err.status, responseBody);
          auditLogger.log("chat_rejected", {
            requestId,
            method: req.method,
            path: pathname,
            status: err.status,
            errorCode: err.code,
            durationMs: Date.now() - startedAt,
          });
          return;
        }
        sendJson(res, 400, { success: false, message: "Invalid chat request." });
        return;
      }

      let redactionsCount = 0;
      let redactionCategories = [];
      let dispatchText = payload.text;

      if (config.piiRedactionEnabled) {
        const redacted = redactPii(payload.text);
        dispatchText = redacted.redactedText;
        redactionsCount = redacted.redactionsCount;
        redactionCategories = redacted.categories;
      }

      const extraHeaders = {};
      if (redactionsCount > 0) {
        extraHeaders["X-PII-Redacted-Count"] = String(redactionsCount);
        extraHeaders["X-PII-Redacted-Categories"] = redactionCategories.join(",");
      }

      const dispatchPayload = {
        ...payload,
        text: dispatchText,
      };

      const sessionHash = hashIdentifier(payload.session_id);

      let outcome;
      if (config.mockMode) {
        outcome = await streamMockChat({
          req,
          res,
          text: dispatchText,
          sessionId: payload.session_id,
          extraHeaders,
          mockHistoryStore,
        });
      } else {
        outcome = await proxyChatStream({
          req,
          res,
          config,
          payload: dispatchPayload,
          extraHeaders,
          fetchImpl,
        });
      }

      auditLogger.log("chat_completed", {
        requestId,
        method: req.method,
        path: pathname,
        status: outcome.status ?? (outcome.ok ? 200 : 500),
        sessionHash,
        redactionsCount,
        redactionCategories,
        aborted: Boolean(outcome.aborted),
        errorCode: outcome.errorCode || null,
        durationMs: Date.now() - startedAt,
      });
      return;
    }

    // GET /api/history?session_id=...
    if (pathname === "/api/history") {
      if (req.method !== "GET") {
        sendJson(res, 405, { success: false, message: "Method not allowed." });
        return;
      }

      const rawSessionId = urlObj.searchParams.get("session_id");
      const check = validateSessionId(rawSessionId);
      if (!check.ok) {
        sendJson(res, 400, {
          success: false,
          message: "Validation failed.",
          errors: [{ field: "session_id", message: check.reason }],
        });
        return;
      }

      if (config.mockMode) {
        const messages = mockHistoryStore.get(check.value) || [];
        sendJson(res, 200, { success: true, messages });
        return;
      }

      const controller = new AbortController();
      const timeoutHandle = setTimeout(() => controller.abort(), config.upstreamTimeoutMs);
      try {
        const targetUrl = `${config.baseUrl}/bots/${encodeURIComponent(config.botId)}/chat?session_id=${encodeURIComponent(check.value)}`;
        const upstreamRes = await fetchImpl(targetUrl, {
          method: "GET",
          headers: {
            Accept: "application/json",
            "X-API-Key": config.apiKey,
          },
          signal: controller.signal,
          redirect: "error",
        });

        const retryAfter = upstreamRes.headers.get("retry-after");
        if (!upstreamRes.ok) {
          let upstreamErrJson = null;
          try {
            upstreamErrJson = await upstreamRes.json();
          } catch {
            upstreamErrJson = null;
          }
          const errHeaders = retryAfter ? { "Retry-After": retryAfter } : {};
          const rawMsg =
            upstreamRes.status === 400 && typeof upstreamErrJson?.message === "string"
              ? upstreamErrJson.message
              : upstreamRes.status === 404
                ? "Session history not found."
                : upstreamRes.status === 429
                  ? "Upstream rate limit exceeded. Wait before retrying."
                  : "Unable to load conversation history.";
          const errPayload = {
            success: false,
            message: redactSecretFromText(rawMsg, config.apiKey),
          };
          if (upstreamRes.status === 400 && Array.isArray(upstreamErrJson?.errors)) {
            errPayload.errors = upstreamErrJson.errors
              .filter((e) => e && typeof e.field === "string" && typeof e.message === "string")
              .map((e) => ({
                field: redactSecretFromText(e.field, config.apiKey),
                message: redactSecretFromText(e.message, config.apiKey),
              }));
          }
          sendJson(res, upstreamRes.status, errPayload, errHeaders);
          return;
        }

        const data = await upstreamRes.json();
        const rawMessages = Array.isArray(data?.messages) ? data.messages : [];
        const safeMessages = rawMessages.map((m) => ({
          role: m?.role === "user" ? "user" : "assistant",
          text: typeof m?.text === "string" ? m.text : "",
          resources: normalizeResources(m?.resources),
          createdAt: typeof m?.createdAt === "string" ? m.createdAt : undefined,
        }));

        sendJson(res, 200, { success: true, messages: safeMessages });
        auditLogger.log("history_fetched", {
          requestId,
          method: req.method,
          path: pathname,
          status: 200,
          sessionHash: hashIdentifier(check.value),
          messageCount: safeMessages.length,
          durationMs: Date.now() - startedAt,
        });
      } catch (err) {
        const isAbort = err && err.name === "AbortError";
        sendJson(res, isAbort ? 504 : 502, {
          success: false,
          message: isAbort
            ? "Upstream request timed out while loading history."
            : "Unable to reach the Knowledge Spaces API.",
        });
      } finally {
        clearTimeout(timeoutHandle);
      }
      return;
    }

    // POST /api/sessions/:id/end
    const endMatch = /^\/api\/sessions\/([^/]+)\/end$/.exec(pathname);
    if (endMatch) {
      if (req.method !== "POST") {
        sendJson(res, 405, { success: false, message: "Method not allowed." });
        return;
      }

      let decodedId;
      try {
        decodedId = decodeURIComponent(endMatch[1]);
      } catch {
        sendJson(res, 400, {
          success: false,
          message: "Validation failed.",
          errors: [{ field: "session_id", message: "Invalid URL encoding in session_id." }],
        });
        return;
      }

      const check = validateSessionId(decodedId);
      if (!check.ok) {
        sendJson(res, 400, {
          success: false,
          message: "Validation failed.",
          errors: [{ field: "session_id", message: check.reason }],
        });
        return;
      }

      if (config.mockMode) {
        if (mockEndedSessions.has(check.value)) {
          sendJson(res, 400, { success: false, message: "Session has already ended." });
          return;
        }
        while (mockEndedSessions.size >= 500) {
          const oldest = mockEndedSessions.values().next().value;
          if (oldest === undefined) break;
          mockEndedSessions.delete(oldest);
        }
        mockEndedSessions.add(check.value);
        sendJson(res, 200, { success: true, message: "Session ended." });
        return;
      }

      const controller = new AbortController();
      const timeoutHandle = setTimeout(() => controller.abort(), config.upstreamTimeoutMs);
      try {
        const targetUrl = `${config.baseUrl}/sessions/${encodeURIComponent(check.value)}/end`;
        const upstreamRes = await fetchImpl(targetUrl, {
          method: "POST",
          headers: {
            Accept: "application/json",
            "X-API-Key": config.apiKey,
          },
          signal: controller.signal,
          redirect: "error",
        });

        let upstreamJson = null;
        try {
          upstreamJson = await upstreamRes.json();
        } catch {
          upstreamJson = null;
        }

        const retryAfter = upstreamRes.headers.get("retry-after");
        if (!upstreamRes.ok) {
          const errHeaders = retryAfter ? { "Retry-After": retryAfter } : {};
          const rawMsg =
            upstreamRes.status === 400 && typeof upstreamJson?.message === "string"
              ? upstreamJson.message
              : upstreamRes.status === 404
                ? "Session not found."
                : upstreamRes.status === 429
                  ? "Upstream rate limit exceeded. Wait before retrying."
                  : "Unable to end session.";
          const errPayload = {
            success: false,
            message: redactSecretFromText(rawMsg, config.apiKey),
          };
          if (upstreamRes.status === 400 && Array.isArray(upstreamJson?.errors)) {
            errPayload.errors = upstreamJson.errors
              .filter((e) => e && typeof e.field === "string" && typeof e.message === "string")
              .map((e) => ({
                field: redactSecretFromText(e.field, config.apiKey),
                message: redactSecretFromText(e.message, config.apiKey),
              }));
          }
          sendJson(res, upstreamRes.status, errPayload, errHeaders);
          return;
        }

        sendJson(res, 200, {
          success: true,
          message:
            typeof upstreamJson?.message === "string"
              ? redactSecretFromText(upstreamJson.message, config.apiKey)
              : "Session ended.",
        });
        auditLogger.log("session_ended", {
          requestId,
          method: req.method,
          path: "/api/sessions/:id/end",
          status: 200,
          sessionHash: hashIdentifier(check.value),
          durationMs: Date.now() - startedAt,
        });
      } catch (err) {
        const isAbort = err && err.name === "AbortError";
        sendJson(res, isAbort ? 504 : 502, {
          success: false,
          message: isAbort
            ? "Upstream request timed out while ending session."
            : "Unable to reach the Knowledge Spaces API.",
        });
      } finally {
        clearTimeout(timeoutHandle);
      }
      return;
    }

    sendJson(res, 404, { success: false, message: "Endpoint not found." });
  });

  server.requestTimeout = Math.max(config.upstreamTimeoutMs + 10000, 45000);
  server.headersTimeout = 15000;
  return server;
}

const isDirectRun =
  process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isDirectRun) {
  loadDotEnv();
  const config = loadConfig(process.env);
  const logger = createAuditLogger();
  const server = createServer(config, { auditLogger: logger });
  server.listen(config.port, config.host, () => {
    logger.log("server_started", {
      host: config.host,
      port: config.port,
      mode: config.mockMode ? "mock" : "live",
      piiRedactionEnabled: config.piiRedactionEnabled,
    });
  });

  const shutdown = () => {
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 3000).unref();
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}
