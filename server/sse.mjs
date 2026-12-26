import { redactSecretFromText } from "./hardening.mjs";

export function sanitizeCitationUrl(rawUrl) {
  if (typeof rawUrl !== "string") return null;
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      return parsed.href;
    }
    return null;
  } catch {
    return null;
  }
}

export function normalizeResources(rawResources) {
  // OpenAPI v1.2.0: when model setup prevents an answer, resources may be omitted or a non-array object.
  if (!Array.isArray(rawResources)) {
    return [];
  }

  const normalized = [];
  for (let i = 0; i < rawResources.length; i += 1) {
    const item = rawResources[i];
    if (!item || typeof item !== "object") continue;

    if (item.type === "document" || (item.document && typeof item.document === "object")) {
      const doc = item.document && typeof item.document === "object" ? item.document : {};
      const title =
        typeof doc.title === "string" && doc.title.trim()
          ? doc.title.trim()
          : typeof item.title === "string" && item.title.trim()
            ? item.title.trim()
            : `Document ${normalized.length + 1}`;
      normalized.push({
        type: "document",
        id: typeof doc.id === "string" && doc.id.trim() ? doc.id.trim() : `doc-${normalized.length + 1}`,
        title,
        read: typeof doc.read === "boolean" ? doc.read : undefined,
      });
      continue;
    }

    if (item.type === "url" || (item.url && typeof item.url === "object")) {
      const urlObj = item.url && typeof item.url === "object" ? item.url : {};
      const safeHref = sanitizeCitationUrl(urlObj.url ?? item.href);
      const title =
        typeof urlObj.title === "string" && urlObj.title.trim()
          ? urlObj.title.trim()
          : safeHref || `Web Source ${normalized.length + 1}`;
      const entry = {
        type: "url",
        id: `url-${normalized.length + 1}`,
        title,
      };
      if (safeHref) {
        entry.url = safeHref;
      }
      const safeFavicon = sanitizeCitationUrl(urlObj.favicon);
      if (safeFavicon) {
        entry.favicon = safeFavicon;
      }
      normalized.push(entry);
    }
  }

  return normalized;
}

export function writeSseHeaders(res, extraHeaders = {}) {
  res.statusCode = 200;
  res.setHeader("Content-Type", "text/event-stream; charset=utf-8");
  res.setHeader("Cache-Control", "no-cache, no-transform");
  res.setHeader("Connection", "keep-alive");
  res.setHeader("X-Accel-Buffering", "no");
  for (const [k, v] of Object.entries(extraHeaders)) {
    if (v !== undefined && v !== null) {
      res.setHeader(k, String(v));
    }
  }
  if (typeof res.flushHeaders === "function") {
    res.flushHeaders();
  }
}

export function writeSseEvent(res, eventName, dataObj) {
  if (res.writableEnded || res.destroyed) return false;
  const payload = typeof dataObj === "string" ? dataObj : JSON.stringify(dataObj);
  res.write(`event: ${eventName}\ndata: ${payload}\n\n`);
  return true;
}

function parseSseBlock(rawBlock) {
  let eventName = "message";
  const dataLines = [];

  for (const line of rawBlock.split("\n")) {
    if (!line || line.startsWith(":")) continue;
    const colon = line.indexOf(":");
    let field;
    let value;
    if (colon === -1) {
      field = line;
      value = "";
    } else {
      field = line.slice(0, colon);
      value = line.slice(colon + 1);
      if (value.startsWith(" ")) value = value.slice(1);
    }
    if (field === "event") {
      eventName = value.trim() || "message";
    } else if (field === "data") {
      dataLines.push(value);
    }
  }

  if (dataLines.length === 0 && eventName === "message") {
    return null;
  }

  return {
    event: eventName,
    data: dataLines.join("\n"),
  };
}

export async function* parseSseStream(bodyStream) {
  const decoder = new TextDecoder("utf-8");
  let buffer = "";

  for await (const chunk of bodyStream) {
    buffer += decoder.decode(chunk, { stream: true });
    // Preserve a trailing CR so CRLF split across chunk boundaries never breaks into \n\n.
    buffer = buffer.replace(/\r\n/g, "\n").replace(/\r(?!$)/g, "\n");

    let sepIndex;
    while ((sepIndex = buffer.indexOf("\n\n")) !== -1) {
      const rawBlock = buffer.slice(0, sepIndex);
      buffer = buffer.slice(sepIndex + 2);
      const parsed = parseSseBlock(rawBlock);
      if (parsed) yield parsed;
    }
  }

  buffer += decoder.decode();
  buffer = buffer.replace(/\r\n/g, "\n").replace(/\r/g, "\n");

  let sepIndex;
  while ((sepIndex = buffer.indexOf("\n\n")) !== -1) {
    const rawBlock = buffer.slice(0, sepIndex);
    buffer = buffer.slice(sepIndex + 2);
    const parsed = parseSseBlock(rawBlock);
    if (parsed) yield parsed;
  }

  const trailing = buffer.trim();
  if (trailing) {
    const parsed = parseSseBlock(trailing);
    if (parsed) yield parsed;
  }
}

function buildMockResponse(promptText) {
  const q = String(promptText || "").toLowerCase();

  if (q.includes("ato") || q.includes("authority to operate") || q.includes("federal")) {
    return {
      text:
        "An Authority to Operate review requires three verified artifact groups before production deployment [1]. " +
        "First, document the system boundary, data flows, and encryption controls across ingress, retrieval, and model inference endpoints [1]. " +
        "Second, attach continuous audit logging and access-control evidence confirming that API keys remain scoped to server-side proxies [2]. " +
        "Third, publish model continuity and fallback procedures aligned with agency procurement standards [3].",
      resources: [
        {
          type: "document",
          document: {
            id: "doc-ato-boundary-01",
            title: "Federal AI Acquisition and ATO Playbook",
            read: true,
          },
        },
        {
          type: "document",
          document: {
            id: "doc-control-plane-02",
            title: "Enterprise AI Control Plane Specification",
            read: true,
          },
        },
        {
          type: "url",
          url: {
            url: "https://sprinklenet.com/developers/",
            title: "Knowledge Spaces Developer Documentation",
          },
        },
      ],
    };
  }

  if (q.includes("retention") || q.includes("ended") || q.includes("deleted") || q.includes("session")) {
    return {
      text:
        "Knowledge Spaces separates session lifecycle closure from permanent erasure so compliance teams can retain audit history without losing deletion controls [1]. " +
        "Calling POST /sessions/{session_id}/end marks the conversation ended while retaining the transcript for audit review, and repeating the call on an ended session returns HTTP 400 [1]. " +
        "Calling DELETE /sessions/{session_id} permanently removes both the session record and its stored messages, returning messages_deleted in the confirmation payload [2].",
      resources: [
        {
          type: "document",
          document: {
            id: "doc-openapi-v120",
            title: "Knowledge Spaces Public API Contract v1.2.0",
            read: true,
          },
        },
        {
          type: "url",
          url: {
            url: "https://github.com/SprinklenetAI/knowledge-spaces-api-docs",
            title: "Sprinklenet Knowledge Spaces API Docs Repository",
          },
        },
      ],
    };
  }

  return {
    text:
      "A governed enterprise AI control plane enforces three runtime boundaries on every user turn [1]. " +
      "Organization API keys and bot identifiers remain strictly server-side so browser clients cannot redirect prompts across workspaces [1]. " +
      "Ingress middleware validates session identifiers, applies per-IP sliding-window rate limits, enforces raw payload size caps, and redacts sensitive patterns before upstream dispatch [2]. " +
      "Every streamed response preserves cumulative server frames alongside verifiable document and web citations for independent review [3].",
    resources: [
      {
        type: "document",
        document: {
          id: "doc-control-plane-spec",
          title: "Enterprise AI Control Plane Specification",
          read: true,
        },
      },
      {
        type: "document",
        document: {
          id: "doc-guardrails-matrix",
          title: "Agentic AI Guardrails and Audit Trail Matrix",
          read: true,
        },
      },
      {
        type: "url",
        url: {
          url: "https://sprinklenet.com/developers/",
          title: "Sprinklenet Knowledge Spaces Developer Platform",
        },
      },
    ],
  };
}

function delay(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(Object.assign(new Error("Aborted"), { name: "AbortError" }));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(Object.assign(new Error("Aborted"), { name: "AbortError" }));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

export async function streamMockChat({ req, res, text, sessionId, extraHeaders = {}, mockHistoryStore = null }) {
  const controller = new AbortController();
  const abortStream = () => {
    if (!controller.signal.aborted) {
      controller.abort();
    }
  };
  req.on("aborted", abortStream);
  res.on("close", () => {
    if (!res.writableEnded) abortStream();
  });

  const mock = buildMockResponse(text);
  const normalizedResources = normalizeResources(mock.resources);
  const words = mock.text.split(" ");
  const chunkSize = 8;

  writeSseHeaders(res, extraHeaders);

  try {
    let accumulated = "";
    for (let i = 0; i < words.length; i += chunkSize) {
      if (controller.signal.aborted || res.writableEnded) return { ok: false, aborted: true };
      const slice = words.slice(i, i + chunkSize).join(" ");
      accumulated = accumulated ? `${accumulated} ${slice}` : slice;
      const isLast = i + chunkSize >= words.length;
      const framePayload = {
        content: accumulated,
        isComplete: isLast,
      };
      if (isLast) {
        framePayload.resources = normalizedResources;
      }
      writeSseEvent(res, "receive-message", framePayload);
      if (!isLast) {
        await delay(25, controller.signal);
      }
    }

    if (mockHistoryStore) {
      const history = mockHistoryStore.get(sessionId) || [];
      const nowIso = new Date().toISOString();
      history.push({ role: "user", text, session_id: sessionId, createdAt: nowIso });
      history.push({
        role: "assistant",
        text: mock.text,
        session_id: sessionId,
        resources: normalizedResources,
        createdAt: nowIso,
      });
      mockHistoryStore.delete(sessionId);
      while (mockHistoryStore.size >= 500) {
        const oldestKey = mockHistoryStore.keys().next().value;
        if (oldestKey === undefined) break;
        mockHistoryStore.delete(oldestKey);
      }
      mockHistoryStore.set(sessionId, history.slice(-10));
    }

    writeSseEvent(res, "done", {});
    if (!res.writableEnded) res.end();
    return { ok: true, aborted: false };
  } catch (err) {
    if (err && err.name === "AbortError") {
      if (!res.writableEnded) res.end();
      return { ok: false, aborted: true };
    }
    writeSseEvent(res, "error", { message: "Mock stream interrupted." });
    if (!res.writableEnded) res.end();
    return { ok: false, aborted: false, errorCode: "MOCK_STREAM_ERROR" };
  }
}

async function extractUpstreamError(upstreamRes, apiKey = "") {
  const status = upstreamRes.status;
  let parsed = null;
  try {
    parsed = await upstreamRes.json();
  } catch {
    parsed = null;
  }

  let message = "Upstream chat request failed.";
  if (status === 402 && parsed?.text?.content && typeof parsed.text.content === "string") {
    message = parsed.text.content;
  } else if (status === 400 && parsed?.message && typeof parsed.message === "string") {
    message = parsed.message;
  } else if (status === 401) {
    message = "Upstream API authentication failed.";
  } else if (status === 404) {
    message = "Configured bot or session was not found.";
  } else if (status === 429) {
    message = "Upstream rate limit exceeded. Wait before retrying.";
  } else if (status >= 500) {
    message = "Knowledge Spaces service is temporarily unavailable.";
  }

  const out = {
    status,
    body: {
      success: false,
      message: redactSecretFromText(message, apiKey),
    },
    retryAfter: upstreamRes.headers.get("retry-after"),
  };

  if (status === 400 && Array.isArray(parsed?.errors)) {
    out.body.errors = parsed.errors
      .filter((e) => e && typeof e.field === "string" && typeof e.message === "string")
      .map((e) => ({
        field: redactSecretFromText(e.field, apiKey),
        message: redactSecretFromText(e.message, apiKey),
      }));
  }

  return out;
}

export async function proxyChatStream({
  req,
  res,
  config,
  payload,
  extraHeaders = {},
  fetchImpl = globalThis.fetch,
}) {
  const controller = new AbortController();
  let timedOut = false;
  let clientAborted = false;

  const abortUpstream = (reason) => {
    if (reason === "client") clientAborted = true;
    if (reason === "timeout") timedOut = true;
    if (!controller.signal.aborted) {
      controller.abort();
    }
  };

  const onReqAborted = () => abortUpstream("client");
  const onReqClose = () => {
    if (!req.complete && !res.writableEnded) {
      abortUpstream("client");
    }
  };
  const onResClose = () => {
    if (!res.writableEnded) {
      abortUpstream("client");
    }
  };

  req.on("aborted", onReqAborted);
  req.on("close", onReqClose);
  res.on("close", onResClose);

  const timeoutHandle = setTimeout(() => {
    abortUpstream("timeout");
  }, config.upstreamTimeoutMs);

  const targetUrl = `${config.baseUrl}/bots/${encodeURIComponent(config.botId)}/chat`;
  const upstreamBody = {
    session_id: payload.session_id,
    text: payload.text,
    stream: true,
  };
  if (payload.context !== undefined) {
    upstreamBody.context = payload.context;
  }

  try {
    const upstreamRes = await fetchImpl(targetUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "text/event-stream, application/json",
        "X-API-Key": config.apiKey,
      },
      body: JSON.stringify(upstreamBody),
      signal: controller.signal,
      redirect: "error",
    });

    if (!upstreamRes.ok) {
      const upstreamErr = await extractUpstreamError(upstreamRes, config.apiKey);
      res.statusCode = upstreamErr.status;
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      if (upstreamErr.retryAfter) {
        res.setHeader("Retry-After", upstreamErr.retryAfter);
      }
      for (const [k, v] of Object.entries(extraHeaders)) {
        if (v !== undefined && v !== null) res.setHeader(k, String(v));
      }
      res.end(JSON.stringify(upstreamErr.body));
      return { ok: false, status: upstreamErr.status, errorCode: `UPSTREAM_${upstreamErr.status}` };
    }

    const contentType = (upstreamRes.headers.get("content-type") || "").toLowerCase();
    writeSseHeaders(res, extraHeaders);

    if (contentType.includes("text/event-stream") && upstreamRes.body) {
      let sawDone = false;
      for await (const frame of parseSseStream(upstreamRes.body)) {
        if (clientAborted || res.writableEnded) {
          return { ok: false, status: 499, aborted: true };
        }

        if (frame.event === "done" || frame.data === "[DONE]") {
          sawDone = true;
          writeSseEvent(res, "done", {});
          break;
        }

        if (frame.event === "error") {
          let errMsg = "Upstream stream reported an error.";
          try {
            const parsedErr = JSON.parse(frame.data);
            if (parsedErr && typeof parsedErr.message === "string" && parsedErr.message.trim()) {
              errMsg = parsedErr.message.trim();
            }
          } catch {
            // Keep generic error message.
          }
          writeSseEvent(res, "error", { message: redactSecretFromText(errMsg, config.apiKey) });
          if (!res.writableEnded) res.end();
          return { ok: false, status: 200, errorCode: "UPSTREAM_SSE_ERROR" };
        }

        if (frame.event === "receive-message" || frame.event === "message") {
          let parsed;
          try {
            parsed = JSON.parse(frame.data);
          } catch {
            continue;
          }
          if (!parsed || typeof parsed !== "object") continue;

          const content =
            typeof parsed.content === "string"
              ? parsed.content
              : typeof parsed.text === "string"
                ? parsed.text
                : "";
          const isComplete = Boolean(parsed.isComplete);
          const outFrame = {
            content,
            isComplete,
          };
          if (Object.prototype.hasOwnProperty.call(parsed, "resources")) {
            outFrame.resources = normalizeResources(parsed.resources);
          }

          writeSseEvent(res, "receive-message", outFrame);
        }
      }

      if (!sawDone && !res.writableEnded) {
        writeSseEvent(res, "done", {});
      }
      if (!res.writableEnded) res.end();
      return { ok: true, status: 200 };
    }

    // JSON fallback when upstream responds with application/json instead of SSE.
    const jsonData = await upstreamRes.json();
    let content = "";
    let resources = [];
    let isComplete = true;

    if (jsonData && typeof jsonData.text === "object" && jsonData.text !== null) {
      content = typeof jsonData.text.content === "string" ? jsonData.text.content : "";
      resources = normalizeResources(jsonData.text.resources);
      isComplete = jsonData.text.isComplete !== undefined ? Boolean(jsonData.text.isComplete) : true;
    } else if (jsonData && typeof jsonData.text === "string") {
      content = jsonData.text;
    } else if (jsonData && typeof jsonData.content === "string") {
      content = jsonData.content;
      resources = normalizeResources(jsonData.resources);
    }

    writeSseEvent(res, "receive-message", {
      content,
      resources,
      isComplete,
    });
    writeSseEvent(res, "done", {});
    if (!res.writableEnded) res.end();
    return { ok: true, status: 200 };
  } catch (err) {
    if (clientAborted) {
      if (!res.writableEnded) res.end();
      return { ok: false, status: 499, aborted: true };
    }

    const message = timedOut
      ? "Upstream request timed out before completion."
      : "Unable to reach the Knowledge Spaces API.";
    const status = timedOut ? 504 : 502;

    if (res.headersSent) {
      writeSseEvent(res, "error", { message });
      if (!res.writableEnded) res.end();
    } else {
      res.statusCode = status;
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      res.end(JSON.stringify({ success: false, message }));
    }
    return { ok: false, status, errorCode: timedOut ? "UPSTREAM_TIMEOUT" : "UPSTREAM_NETWORK_ERROR" };
  } finally {
    clearTimeout(timeoutHandle);
    req.removeListener("aborted", onReqAborted);
    req.removeListener("close", onReqClose);
    res.removeListener("close", onResClose);
  }
}
