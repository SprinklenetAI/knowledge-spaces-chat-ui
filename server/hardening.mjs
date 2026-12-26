import crypto from "node:crypto";

export class HttpError extends Error {
  constructor(status, code, message, extra = {}) {
    super(message);
    this.name = "HttpError";
    this.status = status;
    this.code = code;
    this.extra = extra;
  }
}

export function validateSessionId(value) {
  if (typeof value !== "string") {
    return { ok: false, reason: "session_id must be a string." };
  }
  if (value.length < 1 || value.length > 100) {
    return { ok: false, reason: "session_id must be between 1 and 100 characters." };
  }
  if (value !== value.trim()) {
    return { ok: false, reason: "session_id must not have leading or trailing whitespace." };
  }
  if (value === "." || value === ".." || value.includes("..")) {
    return { ok: false, reason: "session_id must not contain path traversal segments." };
  }
  if (/[\\/\0\s?#%]/.test(value) || /[\u0000-\u001f\u007f]/.test(value)) {
    return { ok: false, reason: "session_id contains disallowed characters." };
  }
  return { ok: true, value };
}

export function validateBotId(value) {
  if (typeof value !== "string") {
    return { ok: false, reason: "bot_id must be a string." };
  }
  if (value.length < 1 || value.length > 128) {
    return { ok: false, reason: "bot_id must be between 1 and 128 characters." };
  }
  if (value !== value.trim()) {
    return { ok: false, reason: "bot_id must not have leading or trailing whitespace." };
  }
  if (value === "." || value === ".." || value.includes("..")) {
    return { ok: false, reason: "bot_id must not contain path traversal segments." };
  }
  if (/[\\/\0\s?#%]/.test(value) || /[\u0000-\u001f\u007f]/.test(value)) {
    return { ok: false, reason: "bot_id contains disallowed characters." };
  }
  return { ok: true, value };
}

export function validateChatPayload(body, { maxPromptChars = 4000 } = {}) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new HttpError(400, "VALIDATION_FAILED", "Request body must be a JSON object.", {
      errors: [{ field: "body", message: "Request body must be a JSON object." }],
    });
  }

  const errors = [];
  const cap = Math.min(Math.max(1, maxPromptChars), 10000);

  const sessionCheck = validateSessionId(body.session_id);
  if (!sessionCheck.ok) {
    errors.push({ field: "session_id", message: sessionCheck.reason });
  }

  if (typeof body.text !== "string") {
    errors.push({ field: "text", message: "Message text is required." });
  } else {
    const trimmed = body.text.trim();
    if (trimmed.length === 0) {
      errors.push({ field: "text", message: "Message text must not be blank." });
    } else if (body.text.length > cap) {
      errors.push({ field: "text", message: `Message text exceeds ${cap} characters.` });
    }
  }

  let cleanContext;
  if (body.context !== undefined && body.context !== null) {
    if (typeof body.context === "string") {
      if (body.context.length > 16000) {
        errors.push({ field: "context", message: "Context string exceeds 16000 characters." });
      } else {
        cleanContext = body.context;
      }
    } else if (typeof body.context === "object" && !Array.isArray(body.context)) {
      cleanContext = body.context;
    } else {
      errors.push({ field: "context", message: "Context must be a string or JSON object." });
    }
  }

  if (errors.length > 0) {
    throw new HttpError(400, "VALIDATION_FAILED", "Validation failed.", { errors });
  }

  // Server locks bot_id via environment configuration; any client-supplied bot_id is ignored.
  const payload = {
    session_id: sessionCheck.value,
    text: body.text,
  };
  if (cleanContext !== undefined) {
    payload.context = cleanContext;
  }
  return payload;
}

export function extractClientIp(req, { trustProxy = false } = {}) {
  if (trustProxy) {
    const forwarded = req.headers?.["x-forwarded-for"];
    if (typeof forwarded === "string" && forwarded.trim()) {
      const first = forwarded.split(",")[0].trim();
      if (first) return first;
    }
  }
  return req.socket?.remoteAddress || "unknown";
}

export function createRateLimiter({
  max = 30,
  windowMs = 60000,
  trustProxy = false,
  maxEntries = 10000,
  now = () => Date.now(),
} = {}) {
  const buckets = new Map();
  const sweepIntervalMs = Math.min(windowMs, 1000);
  let lastSweep = now();

  function pruneExpired(currentTime) {
    const cutoff = currentTime - windowMs;
    for (const [ip, hits] of buckets.entries()) {
      while (hits.length > 0 && hits[0] <= cutoff) {
        hits.shift();
      }
      if (hits.length === 0) {
        buckets.delete(ip);
      }
    }
    lastSweep = currentTime;
  }

  function evictOverflow() {
    while (buckets.size >= maxEntries) {
      const oldestKey = buckets.keys().next().value;
      if (oldestKey === undefined) break;
      buckets.delete(oldestKey);
    }
  }

  return {
    check(req, res) {
      const currentTime = now();
      if (currentTime - lastSweep >= sweepIntervalMs) {
        pruneExpired(currentTime);
      }

      const clientIp = extractClientIp(req, { trustProxy });
      let hits = buckets.get(clientIp);
      const cutoff = currentTime - windowMs;

      if (hits) {
        while (hits.length > 0 && hits[0] <= cutoff) {
          hits.shift();
        }
        // Refresh insertion order for O(1) LRU eviction behavior.
        buckets.delete(clientIp);
        if (hits.length > 0) {
          buckets.set(clientIp, hits);
        } else {
          hits = undefined;
        }
      }

      if (!hits) {
        if (buckets.size >= maxEntries) {
          evictOverflow();
        }
        hits = [];
        buckets.set(clientIp, hits);
      }

      if (hits.length >= max) {
        const oldestHit = hits[0] ?? currentTime;
        const retryAfterSeconds = Math.max(1, Math.ceil((oldestHit + windowMs - currentTime) / 1000));
        if (res && typeof res.setHeader === "function") {
          res.setHeader("RateLimit-Limit", String(max));
          res.setHeader("RateLimit-Remaining", "0");
          res.setHeader("RateLimit-Reset", String(retryAfterSeconds));
          res.setHeader("Retry-After", String(retryAfterSeconds));
        }
        return {
          allowed: false,
          limit: max,
          remaining: 0,
          resetSeconds: retryAfterSeconds,
          retryAfterSeconds,
          clientIp,
        };
      }

      hits.push(currentTime);
      const remaining = Math.max(0, max - hits.length);
      const oldestHit = hits[0] ?? currentTime;
      const resetSeconds = Math.max(1, Math.ceil((oldestHit + windowMs - currentTime) / 1000));

      if (res && typeof res.setHeader === "function") {
        res.setHeader("RateLimit-Limit", String(max));
        res.setHeader("RateLimit-Remaining", String(remaining));
        res.setHeader("RateLimit-Reset", String(resetSeconds));
      }

      return {
        allowed: true,
        limit: max,
        remaining,
        resetSeconds,
        retryAfterSeconds: 0,
        clientIp,
      };
    },
    size() {
      return buckets.size;
    },
    reset() {
      buckets.clear();
    },
  };
}

export function validateOrigin(req, res, allowedOrigins = []) {
  const originHeader = req.headers?.origin;
  res.setHeader("Vary", "Origin");

  if (!originHeader) {
    if (req.method === "OPTIONS") {
      res.statusCode = 204;
      res.end();
      return { allowed: true, handled: true, origin: null };
    }
    return { allowed: true, handled: false, origin: null };
  }

  let normalizedOrigin;
  try {
    const parsed = new URL(originHeader);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error("Unsupported protocol");
    }
    normalizedOrigin = parsed.origin;
  } catch {
    return { allowed: false, handled: false, origin: null };
  }

  const hostHeader = typeof req.headers?.host === "string" ? req.headers.host.trim() : "";
  const isSameOrigin =
    Boolean(hostHeader) &&
    (normalizedOrigin === `http://${hostHeader}` || normalizedOrigin === `https://${hostHeader}`);

  const inAllowlist = allowedOrigins.includes(normalizedOrigin);
  const allowed = inAllowlist || (allowedOrigins.length === 0 && isSameOrigin) || isSameOrigin;

  if (!allowed) {
    if (req.method === "OPTIONS") {
      res.statusCode = 403;
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      res.end(JSON.stringify({ success: false, message: "Origin not allowed." }));
      return { allowed: false, handled: true, origin: normalizedOrigin };
    }
    return { allowed: false, handled: false, origin: normalizedOrigin };
  }

  if (inAllowlist || isSameOrigin) {
    res.setHeader("Access-Control-Allow-Origin", normalizedOrigin);
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type");
    res.setHeader("Access-Control-Max-Age", "600");
  }

  if (req.method === "OPTIONS") {
    res.statusCode = 204;
    res.end();
    return { allowed: true, handled: true, origin: normalizedOrigin };
  }

  return { allowed: true, handled: false, origin: normalizedOrigin };
}

export async function readJsonBody(req, maxBytes = 65536) {
  const declaredLength = req.headers?.["content-length"];
  if (declaredLength !== undefined) {
    const parsedLength = Number.parseInt(String(declaredLength), 10);
    if (Number.isFinite(parsedLength) && parsedLength > maxBytes) {
      throw new HttpError(413, "PAYLOAD_TOO_LARGE", `Request body exceeds ${maxBytes} bytes.`);
    }
  }

  const chunks = [];
  let totalBytes = 0;

  return new Promise((resolve, reject) => {
    let settled = false;

    const finishError = (err) => {
      if (settled) return;
      settled = true;
      req.removeListener("data", onData);
      req.removeListener("end", onEnd);
      req.removeListener("error", onError);
      req.resume();
      reject(err);
    };

    const onData = (chunk) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      totalBytes += buf.length;
      if (totalBytes > maxBytes) {
        finishError(new HttpError(413, "PAYLOAD_TOO_LARGE", `Request body exceeds ${maxBytes} bytes.`));
        return;
      }
      chunks.push(buf);
    };

    const onEnd = () => {
      if (settled) return;
      settled = true;
      if (totalBytes === 0) {
        resolve({});
        return;
      }
      const rawText = Buffer.concat(chunks, totalBytes).toString("utf8");
      try {
        const parsed = JSON.parse(rawText);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          reject(new HttpError(400, "INVALID_JSON", "Request body must be a JSON object."));
          return;
        }
        resolve(parsed);
      } catch {
        reject(new HttpError(400, "INVALID_JSON", "Malformed JSON request body."));
      }
    };

    const onError = () => {
      finishError(new HttpError(400, "BODY_READ_ERROR", "Unable to read request body."));
    };

    req.on("data", onData);
    req.on("end", onEnd);
    req.on("error", onError);
  });
}

function luhnCheck(digits) {
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let doubleDigit = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let n = digits.charCodeAt(i) - 48;
    if (n < 0 || n > 9) return false;
    if (doubleDigit) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    doubleDigit = !doubleDigit;
  }
  return sum % 10 === 0;
}

// Linear-time patterns with explicit alphanumeric/hyphen boundaries so UUIDs and contract IDs are never corrupted.
const SSN_DASH_RE = /(?<![0-9A-Za-z-])\d{3}-\d{2}-\d{4}(?![0-9A-Za-z-])/g;
const SSN_SPACE_RE = /(?<![0-9A-Za-z-])\d{3} \d{2} \d{4}(?![0-9A-Za-z-])/g;
const CARD_RE =
  /(?<![0-9A-Za-z-])(?:\d{4}(?:[ -]\d{4}){2,3}|\d{4}[ -]\d{6}[ -]\d{5}|\d{13,19})(?![0-9A-Za-z-])/g;
const EMAIL_RE =
  /(?<![0-9A-Za-z._%+-])[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,6}(?![0-9A-Za-z_%+-]|\.[A-Za-z0-9])/g;
const PHONE_US_RE =
  /(?<![0-9A-Za-z-])(?:\+?1[ .-]?)?(?:\(\d{3}\)[ .-]?|\d{3}[ .-])\d{3}[ .-]\d{4}(?![0-9A-Za-z-])/g;
const PHONE_INTL_RE =
  /(?<![0-9A-Za-z-])\+[1-9]\d{0,2}[ .-]\d{2,4}[ .-]\d{3,4}[ .-]\d{3,4}(?![0-9A-Za-z-])/g;

export function redactPii(input) {
  if (typeof input !== "string" || input.length === 0) {
    return { redactedText: typeof input === "string" ? input : "", redactionsCount: 0, categories: [] };
  }

  let text = input;
  let redactionsCount = 0;
  const categories = new Set();

  text = text.replace(SSN_DASH_RE, () => {
    redactionsCount += 1;
    categories.add("ssn");
    return "[REDACTED_SSN]";
  });

  text = text.replace(SSN_SPACE_RE, () => {
    redactionsCount += 1;
    categories.add("ssn");
    return "[REDACTED_SSN]";
  });

  text = text.replace(CARD_RE, (match) => {
    const digits = match.replace(/[^0-9]/g, "");
    if (!luhnCheck(digits)) return match;
    redactionsCount += 1;
    categories.add("card");
    return "[REDACTED_CARD]";
  });

  text = text.replace(EMAIL_RE, (match) => {
    const lastDot = match.lastIndexOf(".");
    const tld = lastDot >= 0 ? match.slice(lastDot + 1) : "";
    if (!/^[A-Za-z]{2,24}$/.test(tld)) return match;
    redactionsCount += 1;
    categories.add("email");
    return "[REDACTED_EMAIL]";
  });

  text = text.replace(PHONE_US_RE, () => {
    redactionsCount += 1;
    categories.add("phone");
    return "[REDACTED_PHONE]";
  });

  text = text.replace(PHONE_INTL_RE, () => {
    redactionsCount += 1;
    categories.add("phone");
    return "[REDACTED_PHONE]";
  });

  return {
    redactedText: text,
    redactionsCount,
    categories: Array.from(categories),
  };
}

export function hashIdentifier(value) {
  if (typeof value !== "string" || !value) return null;
  return crypto.createHash("sha256").update(value).digest("hex").slice(0, 12);
}

export function redactSecretFromText(text, secret) {
  if (typeof text !== "string" || !text) return "";
  if (typeof secret !== "string" || !secret) return text;
  let safe = text.split(secret).join("[REDACTED_KEY]");
  const encoded = encodeURIComponent(secret);
  if (encoded && encoded !== secret) {
    safe = safe.split(encoded).join("[REDACTED_KEY]");
  }
  return safe;
}

const SENSITIVE_AUDIT_KEYS = new Set([
  "apiKey",
  "api_key",
  "authorization",
  "x-api-key",
  "text",
  "prompt",
  "content",
  "body",
  "rawSessionId",
  "session_id",
  "email",
  "phone",
  "ssn",
]);

export function createAuditLogger(writer = (line) => process.stdout.write(`${line}\n`)) {
  return {
    log(event, fields = {}) {
      const record = {
        ts: new Date().toISOString(),
        event: String(event),
      };
      for (const [key, value] of Object.entries(fields)) {
        if (SENSITIVE_AUDIT_KEYS.has(key) || SENSITIVE_AUDIT_KEYS.has(key.toLowerCase())) {
          continue;
        }
        if (value !== undefined) {
          record[key] = value;
        }
      }
      writer(JSON.stringify(record));
    },
  };
}
