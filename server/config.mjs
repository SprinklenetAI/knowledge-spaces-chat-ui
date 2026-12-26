import fs from "node:fs";
import path from "node:path";
import { validateBotId } from "./hardening.mjs";

const DEFAULT_BASE_URL = "https://spaces.sprinklenet.com/api";
const LOCALHOST_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);

export class ConfigError extends Error {
  constructor(message) {
    super(message);
    this.name = "ConfigError";
  }
}

export function loadDotEnv(filePath = path.resolve(process.cwd(), ".env"), targetEnv = process.env) {
  if (!fs.existsSync(filePath)) return;
  const content = fs.readFileSync(filePath, "utf8");
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const eqIdx = line.indexOf("=");
    if (eqIdx <= 0) continue;
    const key = line.slice(0, eqIdx).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
    if (Object.prototype.hasOwnProperty.call(targetEnv, key) && targetEnv[key] !== undefined) {
      continue;
    }
    let val = line.slice(eqIdx + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"') && val.length >= 2) ||
      (val.startsWith("'") && val.endsWith("'") && val.length >= 2)
    ) {
      val = val.slice(1, -1);
    }
    targetEnv[key] = val;
  }
}

function parseBool(raw, defaultValue) {
  if (raw === undefined || raw === null || String(raw).trim() === "") return defaultValue;
  const normalized = String(raw).trim().toLowerCase();
  if (normalized === "true" || normalized === "1" || normalized === "yes") return true;
  if (normalized === "false" || normalized === "0" || normalized === "no") return false;
  throw new ConfigError(`Invalid boolean value: ${raw}`);
}

function parsePositiveInt(raw, name, defaultValue, { min = 1, max = Number.MAX_SAFE_INTEGER } = {}) {
  if (raw === undefined || raw === null || String(raw).trim() === "") return defaultValue;
  const trimmed = String(raw).trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new ConfigError(`${name} must be an integer.`);
  }
  const num = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(num) || num < min || num > max) {
    throw new ConfigError(`${name} must be between ${min} and ${max}.`);
  }
  return num;
}

export function validateBaseUrl(rawUrl, { allowInsecureLocalhost = false } = {}) {
  const input = String(rawUrl || DEFAULT_BASE_URL).trim();
  let parsed;
  try {
    parsed = new URL(input);
  } catch {
    throw new ConfigError("KS_BASE_URL must be a valid URL.");
  }

  if (parsed.username || parsed.password) {
    throw new ConfigError("KS_BASE_URL must not contain embedded credentials.");
  }
  if (parsed.search || parsed.hash) {
    throw new ConfigError("KS_BASE_URL must not contain a query string or fragment.");
  }

  const host = parsed.hostname.toLowerCase();
  if (parsed.protocol === "https:") {
    // Allowed everywhere.
  } else if (parsed.protocol === "http:" && allowInsecureLocalhost && LOCALHOST_HOSTS.has(host)) {
    // Explicitly opted in for local testing only.
  } else {
    throw new ConfigError(
      "KS_BASE_URL must use https: (set KS_ALLOW_INSECURE_LOCALHOST=true only for localhost testing).",
    );
  }

  const cleanPath = parsed.pathname.replace(/\/+$/, "");
  return `${parsed.origin}${cleanPath}`;
}

function parseAllowedOrigins(raw) {
  if (!raw || !String(raw).trim()) return [];
  const origins = [];
  for (const part of String(raw).split(",")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    let parsed;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new ConfigError(`ALLOWED_ORIGINS contains an invalid origin: ${trimmed}`);
    }
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      throw new ConfigError(`ALLOWED_ORIGINS must use http: or https:: ${trimmed}`);
    }
    if (parsed.pathname !== "/" || parsed.search || parsed.hash) {
      throw new ConfigError(`ALLOWED_ORIGINS entries must be bare origins without paths: ${trimmed}`);
    }
    if (!origins.includes(parsed.origin)) {
      origins.push(parsed.origin);
    }
  }
  return origins;
}

export function loadConfig(env = process.env) {
  const mockMode = parseBool(env.KS_MOCK_MODE, false);
  const allowInsecureLocalhost = parseBool(env.KS_ALLOW_INSECURE_LOCALHOST, false);
  const baseUrl = validateBaseUrl(env.KS_BASE_URL || DEFAULT_BASE_URL, { allowInsecureLocalhost });

  const apiKey = typeof env.KS_API_KEY === "string" ? env.KS_API_KEY.trim() : "";
  const botId = typeof env.KS_BOT_ID === "string" ? env.KS_BOT_ID.trim() : "";

  if (!mockMode) {
    if (!apiKey) {
      throw new ConfigError("KS_API_KEY is required when KS_MOCK_MODE is false.");
    }
    if (!botId) {
      throw new ConfigError("KS_BOT_ID is required when KS_MOCK_MODE is false.");
    }
    const botCheck = validateBotId(botId);
    if (!botCheck.ok) {
      throw new ConfigError(`KS_BOT_ID is invalid: ${botCheck.reason}`);
    }
  } else if (botId) {
    const botCheck = validateBotId(botId);
    if (!botCheck.ok) {
      throw new ConfigError(`KS_BOT_ID is invalid: ${botCheck.reason}`);
    }
  }

  const host = typeof env.HOST === "string" && env.HOST.trim() ? env.HOST.trim() : "127.0.0.1";
  const port = parsePositiveInt(env.PORT, "PORT", 3000, { min: 0, max: 65535 });
  const trustProxy = parseBool(env.TRUST_PROXY, false);
  const rateLimitMax = parsePositiveInt(env.RATE_LIMIT_MAX, "RATE_LIMIT_MAX", 30, { min: 1, max: 10000 });
  const rateLimitWindowMs = parsePositiveInt(env.RATE_LIMIT_WINDOW_MS, "RATE_LIMIT_WINDOW_MS", 60000, {
    min: 1000,
    max: 3600000,
  });
  const rateLimitMaxKeys = parsePositiveInt(env.RATE_LIMIT_MAX_KEYS, "RATE_LIMIT_MAX_KEYS", 10000, {
    min: 10,
    max: 200000,
  });
  const rawMaxPrompt = parsePositiveInt(env.MAX_PROMPT_CHARS, "MAX_PROMPT_CHARS", 4000, { min: 1, max: 100000 });
  const maxPromptChars = Math.min(rawMaxPrompt, 10000);
  const maxBodyBytes = parsePositiveInt(env.MAX_BODY_BYTES, "MAX_BODY_BYTES", 65536, {
    min: 1024,
    max: 1048576,
  });
  const upstreamTimeoutMs = parsePositiveInt(env.UPSTREAM_TIMEOUT_MS, "UPSTREAM_TIMEOUT_MS", 30000, {
    min: 1000,
    max: 300000,
  });
  const piiRedactionEnabled = parseBool(env.PII_REDACTION_ENABLED, true);
  const allowedOrigins = parseAllowedOrigins(env.ALLOWED_ORIGINS);

  const botTitle =
    typeof env.BOT_TITLE === "string" && env.BOT_TITLE.trim()
      ? env.BOT_TITLE.trim().slice(0, 80)
      : "Knowledge Spaces";
  const botScope =
    typeof env.BOT_SCOPE === "string" && env.BOT_SCOPE.trim()
      ? env.BOT_SCOPE.trim().slice(0, 80)
      : "Governed Assistant";

  return Object.freeze({
    apiKey,
    botId: botId || "mock-bot",
    baseUrl,
    allowInsecureLocalhost,
    host,
    port,
    allowedOrigins: Object.freeze(allowedOrigins),
    trustProxy,
    rateLimitMax,
    rateLimitWindowMs,
    rateLimitMaxKeys,
    maxPromptChars,
    maxBodyBytes,
    upstreamTimeoutMs,
    piiRedactionEnabled,
    mockMode,
    botTitle,
    botScope,
  });
}
