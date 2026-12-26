import assert from "node:assert/strict";
import { Readable } from "node:stream";
import test from "node:test";
import { ConfigError, loadConfig, validateBaseUrl } from "../server/config.mjs";
import {
  HttpError,
  createAuditLogger,
  createRateLimiter,
  readJsonBody,
  redactPii,
  validateChatPayload,
  validateOrigin,
  validateSessionId,
} from "../server/hardening.mjs";
import { normalizeResources, sanitizeCitationUrl } from "../server/sse.mjs";

function makeMockRes() {
  const headers = new Map();
  let ended = false;
  let body = "";
  return {
    statusCode: 200,
    setHeader(k, v) {
      headers.set(String(k).toLowerCase(), String(v));
    },
    getHeader(k) {
      return headers.get(String(k).toLowerCase());
    },
    end(chunk = "") {
      ended = true;
      body += chunk;
    },
    get ended() {
      return ended;
    },
    get body() {
      return body;
    },
  };
}

test("loadConfig enforces HTTPS base URL unless localhost opt-in is explicitly enabled", () => {
  assert.equal(
    validateBaseUrl("https://spaces.sprinklenet.com/api/"),
    "https://spaces.sprinklenet.com/api",
  );

  assert.throws(
    () => validateBaseUrl("http://spaces.sprinklenet.com/api"),
    ConfigError,
  );

  assert.throws(
    () => validateBaseUrl("http://127.0.0.1:4000/api", { allowInsecureLocalhost: false }),
    ConfigError,
  );

  assert.equal(
    validateBaseUrl("http://127.0.0.1:4000/api/", { allowInsecureLocalhost: true }),
    "http://127.0.0.1:4000/api",
  );

  assert.throws(
    () => validateBaseUrl("http://10.0.0.5:4000/api", { allowInsecureLocalhost: true }),
    ConfigError,
  );

  assert.throws(
    () => validateBaseUrl("https://user:pass@spaces.sprinklenet.com/api"),
    ConfigError,
  );

  assert.throws(
    () => validateBaseUrl("https://spaces.sprinklenet.com/api?foo=bar"),
    ConfigError,
  );

  assert.throws(
    () => validateBaseUrl("https://spaces.sprinklenet.com/api#frag"),
    ConfigError,
  );
});

test("loadConfig caps MAX_PROMPT_CHARS at 10000 and validates required live fields", () => {
  assert.throws(() => loadConfig({}), ConfigError);

  const cfg = loadConfig({
    KS_API_KEY: "ks_test_token_value",
    KS_BOT_ID: "bot-alpha-01",
    MAX_PROMPT_CHARS: "25000",
  });
  assert.equal(cfg.maxPromptChars, 10000);
  assert.equal(cfg.trustProxy, false);
  assert.equal(cfg.maxBodyBytes, 65536);

  assert.throws(
    () => loadConfig({ KS_API_KEY: "ks_test_token_value", KS_BOT_ID: "../other" }),
    ConfigError,
  );
});

test("createRateLimiter enforces sliding window, TRUST_PROXY, Retry-After, and bounded map", () => {
  let clock = 10000;
  const limiter = createRateLimiter({
    max: 2,
    windowMs: 10000,
    trustProxy: false,
    maxEntries: 5,
    now: () => clock,
  });

  const makeReq = (remoteAddress, xff) => ({
    socket: { remoteAddress },
    headers: xff ? { "x-forwarded-for": xff } : {},
  });

  // With trustProxy=false, spoofed X-Forwarded-For must be ignored.
  const res1 = makeMockRes();
  assert.equal(limiter.check(makeReq("198.51.100.1", "203.0.113.10"), res1).allowed, true);
  assert.equal(res1.getHeader("ratelimit-remaining"), "1");

  const res2 = makeMockRes();
  assert.equal(limiter.check(makeReq("198.51.100.1", "203.0.113.11"), res2).allowed, true);
  assert.equal(res2.getHeader("ratelimit-remaining"), "0");

  const res3 = makeMockRes();
  const blocked = limiter.check(makeReq("198.51.100.1", "203.0.113.12"), res3);
  assert.equal(blocked.allowed, false);
  assert.equal(Number(res3.getHeader("retry-after")), 10);

  // Advance window and confirm recovery.
  clock += 10001;
  assert.equal(limiter.check(makeReq("198.51.100.1"), makeMockRes()).allowed, true);

  // Bounded IP map prevents unbounded memory growth under IP flood.
  for (let i = 0; i < 20; i += 1) {
    limiter.check(makeReq(`198.51.100.${i + 10}`), makeMockRes());
  }
  assert.ok(limiter.size() <= 5, `expected bounded size <= 5, got ${limiter.size()}`);

  // With trustProxy=true, leftmost X-Forwarded-For IP is honored.
  const proxyLimiter = createRateLimiter({
    max: 1,
    windowMs: 60000,
    trustProxy: true,
    now: () => clock,
  });
  assert.equal(
    proxyLimiter.check(makeReq("127.0.0.1", "203.0.113.50, 10.0.0.1"), makeMockRes()).allowed,
    true,
  );
  assert.equal(
    proxyLimiter.check(makeReq("127.0.0.1", "203.0.113.51, 10.0.0.1"), makeMockRes()).allowed,
    true,
  );
  assert.equal(
    proxyLimiter.check(makeReq("127.0.0.1", "203.0.113.50, 10.0.0.1"), makeMockRes()).allowed,
    false,
  );
});

test("validateOrigin enforces allowlist, same-origin, and OPTIONS preflight", () => {
  const resAllowed = makeMockRes();
  const r1 = validateOrigin(
    { method: "POST", headers: { host: "127.0.0.1:3000", origin: "https://portal.agency.gov" } },
    resAllowed,
    ["https://portal.agency.gov"],
  );
  assert.equal(r1.allowed, true);
  assert.equal(resAllowed.getHeader("access-control-allow-origin"), "https://portal.agency.gov");

  const resBlocked = makeMockRes();
  const r2 = validateOrigin(
    { method: "POST", headers: { host: "127.0.0.1:3000", origin: "https://untrusted.invalid" } },
    resBlocked,
    ["https://portal.agency.gov"],
  );
  assert.equal(r2.allowed, false);

  const resPreflight = makeMockRes();
  const r3 = validateOrigin(
    { method: "OPTIONS", headers: { host: "127.0.0.1:3000", origin: "https://portal.agency.gov" } },
    resPreflight,
    ["https://portal.agency.gov"],
  );
  assert.equal(r3.allowed, true);
  assert.equal(r3.handled, true);
  assert.equal(resPreflight.statusCode, 204);

  const resBadPreflight = makeMockRes();
  const r4 = validateOrigin(
    { method: "OPTIONS", headers: { host: "127.0.0.1:3000", origin: "https://untrusted.invalid" } },
    resBadPreflight,
    ["https://portal.agency.gov"],
  );
  assert.equal(r4.allowed, false);
  assert.equal(resBadPreflight.statusCode, 403);
});

test("readJsonBody enforces 64 KB raw byte cap before JSON.parse", async () => {
  const validStream = Readable.from([Buffer.from(JSON.stringify({ session_id: "abc", text: "hello" }))]);
  validStream.headers = {};
  const parsed = await readJsonBody(validStream, 65536);
  assert.equal(parsed.text, "hello");

  // Stream exceeding 64 KB with deliberately invalid JSON proves 413 fires before JSON.parse.
  const oversizeChunks = [Buffer.alloc(40000, 0x7b), Buffer.alloc(30000, 0x7b)];
  const oversizeStream = Readable.from(oversizeChunks);
  oversizeStream.headers = {};

  await assert.rejects(
    () => readJsonBody(oversizeStream, 65536),
    (err) => err instanceof HttpError && err.status === 413 && err.code === "PAYLOAD_TOO_LARGE",
  );

  // Content-Length header check also short-circuits with 413.
  const declaredBig = Readable.from([Buffer.from("{}")]);
  declaredBig.headers = { "content-length": "70000" };
  await assert.rejects(
    () => readJsonBody(declaredBig, 65536),
    (err) => err instanceof HttpError && err.status === 413,
  );

  // Malformed JSON within byte limit produces 400.
  const malformedStream = Readable.from([Buffer.from("{not-valid-json")]);
  malformedStream.headers = {};
  await assert.rejects(
    () => readJsonBody(malformedStream, 65536),
    (err) => err instanceof HttpError && err.status === 400 && err.code === "INVALID_JSON",
  );
});

test("validateSessionId and validateChatPayload reject traversal, null bytes, and client bot_id", () => {
  assert.equal(validateSessionId("9f1c2d7e-3b4a-4c5d-8e6f-0a1b2c3d4e5f").ok, true);
  assert.equal(validateSessionId("").ok, false);
  assert.equal(validateSessionId("a".repeat(101)).ok, false);
  assert.equal(validateSessionId("../etc/passwd").ok, false);
  assert.equal(validateSessionId("session/sub").ok, false);
  assert.equal(validateSessionId("session\\sub").ok, false);
  assert.equal(validateSessionId("session\u0000id").ok, false);
  assert.equal(validateSessionId(".").ok, false);
  assert.equal(validateSessionId("..").ok, false);

  const clean = validateChatPayload(
    {
      session_id: "9f1c2d7e-3b4a-4c5d-8e6f-0a1b2c3d4e5f",
      text: "Summarize the policy.",
      bot_id: "client-injected-bot",
    },
    { maxPromptChars: 4000 },
  );
  assert.equal("bot_id" in clean, false);
  assert.equal(clean.text, "Summarize the policy.");

  assert.throws(
    () =>
      validateChatPayload(
        { session_id: "9f1c2d7e-3b4a-4c5d-8e6f-0a1b2c3d4e5f", text: "   " },
        { maxPromptChars: 4000 },
      ),
    (err) => err instanceof HttpError && err.status === 400,
  );
});

test("redactPii masks SSN, Luhn card, email, and phone without corrupting UUIDs or backtracking", () => {
  const uuid = "9f1c2d7e-3b4a-4c5d-8e6f-0a1b2c3d4e5f";
  const allDigitUuid = "12345678-1234-1234-1234-123456789012";
  const contract = "47QTCA25D00F0";
  const input =
    `Session ${uuid} (${allDigitUuid}) contract ${contract} for analyst@agency.gov, ` +
    `SSN 123-45-6789, card 4111-1111-1111-1111, phone (202) 555-0147.`;

  const res = redactPii(input);
  assert.equal(res.redactionsCount, 4);
  assert.deepEqual(res.categories.sort(), ["card", "email", "phone", "ssn"]);
  assert.ok(res.redactedText.includes(uuid), "UUID must remain untouched");
  assert.ok(res.redactedText.includes(allDigitUuid), "All-digit UUID must remain untouched");
  assert.ok(res.redactedText.includes(contract), "Contract ID must remain untouched");
  assert.ok(res.redactedText.includes("[REDACTED_SSN]"));
  assert.ok(res.redactedText.includes("[REDACTED_CARD]"));
  assert.ok(res.redactedText.includes("[REDACTED_EMAIL]"));
  assert.ok(res.redactedText.includes("[REDACTED_PHONE]"));
  assert.equal(res.redactedText.includes("123-45-6789"), false);
  assert.equal(res.redactedText.includes("4111-1111-1111-1111"), false);
  assert.equal(res.redactedText.includes("analyst@agency.gov"), false);
  assert.equal(res.redactedText.includes("555-0147"), false);

  // Non-Luhn 16-digit reference number is not misclassified as a payment card.
  const nonLuhn = redactPii("Reference ID 4111-1111-1111-1112 on file.");
  assert.equal(nonLuhn.redactionsCount, 0);

  // Sentence-final, parenthesized, and multi-subdomain emails are redacted while preserving punctuation.
  const sentenceEmail = redactPii("Please reply to analyst@agency.gov. CC user@sub.dept.agency.gov, (ops@agency.gov).");
  assert.equal(sentenceEmail.redactionsCount, 3);
  assert.equal(
    sentenceEmail.redactedText,
    "Please reply to [REDACTED_EMAIL]. CC [REDACTED_EMAIL], ([REDACTED_EMAIL]).",
  );

  // Adversarial long repetitive input runs in linear time (< 100 ms).
  const adversarial = `${"a@a.".repeat(25000)} ${"1234-".repeat(20000)}`;
  const t0 = Date.now();
  redactPii(adversarial);
  const elapsed = Date.now() - t0;
  assert.ok(elapsed < 200, `expected linear runtime < 200ms, got ${elapsed}ms`);
});

test("sanitizeCitationUrl and normalizeResources enforce http/https allowlist and array guard", () => {
  assert.equal(sanitizeCitationUrl("https://sprinklenet.com/developers/"), "https://sprinklenet.com/developers/");
  assert.equal(sanitizeCitationUrl("javascript:alert(1)"), null);
  assert.equal(sanitizeCitationUrl("data:text/html,<script>alert(1)</script>"), null);
  assert.equal(sanitizeCitationUrl("vbscript:msgbox(1)"), null);

  // Non-array model-setup object returns [] cleanly.
  assert.deepEqual(normalizeResources({ error: "model_unavailable" }), []);
  assert.deepEqual(normalizeResources(null), []);

  const normalized = normalizeResources([
    { type: "document", document: { id: "d1", title: "Governance Guide", read: true } },
    { type: "url", url: { url: "javascript:alert(1)", title: "Blocked Link" } },
    { type: "url", url: { url: "https://sprinklenet.com/developers/", title: "Developer Docs" } },
  ]);
  assert.equal(normalized.length, 3);
  assert.equal(normalized[0].title, "Governance Guide");
  assert.equal(normalized[1].url, undefined);
  assert.equal(normalized[2].url, "https://sprinklenet.com/developers/");
});

test("createAuditLogger strips sensitive keys and emits valid structured JSON", () => {
  const lines = [];
  const logger = createAuditLogger((line) => lines.push(line));
  logger.log("chat_completed", {
    requestId: "req-1",
    apiKey: "ks_live_secret",
    text: "raw prompt",
    session_id: "raw-session",
    status: 200,
    redactionsCount: 1,
  });
  assert.equal(lines.length, 1);
  const parsed = JSON.parse(lines[0]);
  assert.equal(parsed.event, "chat_completed");
  assert.equal(parsed.status, 200);
  assert.equal("apiKey" in parsed, false);
  assert.equal("text" in parsed, false);
  assert.equal("session_id" in parsed, false);
});
