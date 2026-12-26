# Knowledge Spaces Chat UI

A zero-dependency streaming chat web interface and hardened Node.js server proxy for the [Sprinklenet Knowledge Spaces](https://sprinklenet.com/developers/) public HTTP API (OpenAPI v1.2.0).

This starter kit keeps organization API keys and bot identifiers strictly on the server, streams cumulative Server-Sent Events (`event: receive-message`) into a desktop split-pane and mobile drawer interface with inline citations, and includes exportable HTTP hardening middleware for public-facing deployments.

## Key Capabilities

- **Zero runtime dependencies:** Runs directly on Node.js `>= 22.13.0` using built-in `node:http`, `node:fs`, `node:crypto`, and Web Fetch APIs.
- **Live OpenAPI v1.2.0 SSE support:** Streams `POST /bots/{bot_id}/chat` with `"stream": true`, replaces displayed text cleanly on each cumulative `receive-message` frame to prevent duplicated output, guards non-array `resources` responses returned during model-setup errors, handles `done` and `error` events, and falls back gracefully to JSON responses.
- **Server-locked credentials and bot routing:** Browser requests never supply `X-API-Key` or `bot_id`; both remain locked in server environment variables.
- **Exportable hardening middleware (`server/hardening.mjs`):**
  - Sliding-window per-IP rate limiting with a bounded, pruned map and `Retry-After` responses (`X-Forwarded-For` is ignored unless `TRUST_PROXY=true`).
  - Strict `Origin` and CORS allowlist enforcement with `OPTIONS` preflight handling.
  - Streaming raw byte body cap (`64 KB` default) that rejects oversized payloads with `413 Payload Too Large` before `JSON.parse`.
  - Path traversal and null-byte validation for `session_id` and `bot_id` before upstream URL encoding.
  - Linear-time PII redaction middleware masking SSN, Luhn-validated payment cards, email addresses, and phone numbers without backtracking or UUID corruption.
  - Structured JSON audit logging that excludes API keys, raw prompts, and raw session identifiers.
- **Institutional UI with self-hosted typography:** Light and Dark themes persisted in `localStorage` with `prefers-color-scheme` detection, self-hosted SIL OFL 1.1 `Public Sans` and `IBM Plex Mono` fonts (zero external CDN requests), strict Content Security Policy headers, safe DOM construction without `innerHTML`, and `http:`/`https:` URL allowlisting on citations.

## Quickstart

### 1. Run Locally in Mock Streaming Mode

Verify the streaming interface, citation rail, mobile drawer, and theme toggle immediately without an API key:

```bash
KS_MOCK_MODE=true npm start
```

Open `http://127.0.0.1:3000` in your browser.

### 2. Connect to Your Knowledge Spaces Bot

Copy `.env.example` to `.env` and populate your server-side credentials from Account Settings in the Knowledge Spaces console:

```bash
cp .env.example .env
```

Set `KS_API_KEY` and `KS_BOT_ID` in `.env` (leave `KS_MOCK_MODE=false`), then launch the server:

```bash
npm start
```

## Configuration Reference

| Variable | Default | Description |
|---|---|---|
| `KS_API_KEY` | Required (live mode) | Organization API Key sent upstream as `X-API-Key`. Never exposed to browsers. |
| `KS_BOT_ID` | Required (live mode) | Server-locked Knowledge Spaces bot identifier. |
| `KS_BASE_URL` | `https://spaces.sprinklenet.com/api` | Knowledge Spaces API base URL. Enforces `https:` without credentials, queries, or fragments. |
| `KS_ALLOW_INSECURE_LOCALHOST` | `false` | Permits `http://localhost` or `http://127.0.0.1` for local mock upstream tests only. |
| `HOST` | `127.0.0.1` | Bind interface for the Node.js HTTP server. |
| `PORT` | `3000` | Listen port for the HTTP server. |
| `BOT_TITLE` | `Knowledge Spaces` | Console header title shown in the browser. |
| `BOT_SCOPE` | `Governed Assistant` | Secondary header label shown on desktop viewports. |
| `ALLOWED_ORIGINS` | Empty (same-origin) | Comma-separated list of permitted browser origins for CORS access. |
| `TRUST_PROXY` | `false` | Set to `true` only behind a trusted reverse proxy that overwrites `X-Forwarded-For`. |
| `RATE_LIMIT_MAX` | `30` | Maximum API requests per IP inside `RATE_LIMIT_WINDOW_MS`. |
| `RATE_LIMIT_WINDOW_MS` | `60000` | Sliding rate-limit window in milliseconds. |
| `MAX_PROMPT_CHARS` | `4000` | Maximum prompt characters per turn (capped at `10000` per OpenAPI v1.2.0). |
| `MAX_BODY_BYTES` | `65536` | Hard raw byte limit enforced while reading request streams (`413` on overflow). |
| `UPSTREAM_TIMEOUT_MS` | `30000` | Timeout in milliseconds for upstream API calls before aborting. |
| `PII_REDACTION_ENABLED` | `true` | Enables pre-dispatch linear-time PII masking before forwarding prompts upstream. |
| `KS_MOCK_MODE` | `false` | Streams deterministic local v1.2.0 `receive-message` frames with citations for offline testing. |

## API Routes Exposed by the Proxy

- `GET /api/health` returns non-sensitive UI metadata (`ok`, `mode`, `title`, `scope`, `maxPromptChars`, `piiRedactionEnabled`).
- `POST /api/chat` validates the payload, optionally redacts PII, and proxies `POST /bots/{bot_id}/chat` as `text/event-stream` (`Cache-Control: no-cache, no-transform`, `X-Accel-Buffering: no`).
- `GET /api/history?session_id=...` validates `session_id` and returns recent conversation messages from `GET /bots/{bot_id}/chat?session_id=...`.
- `POST /api/sessions/:id/end` validates `:id` and marks the session ended via `POST /sessions/{session_id}/end` while retaining the transcript.

## Testing and Verification

Run the built-in Node test suite and repository hygiene verification:

```bash
npm test
npm run verify:clean
```

## Sprinklenet Open-Source Ecosystem

This repository is part of the Sprinklenet open-source developer portfolio built around Knowledge Spaces:

- [Knowledge Spaces API Docs](https://github.com/SprinklenetAI/knowledge-spaces-api-docs): OpenAPI v1.2.0 specification, endpoint documentation, and streaming reference code.
- [Knowledge Spaces SDK](https://github.com/SprinklenetAI/knowledge-spaces-sdk): Zero-dependency TypeScript and Python clients for all seven public API endpoints.
- [Knowledge Spaces MCP](https://github.com/SprinklenetAI/knowledge-spaces-mcp): Model Context Protocol server connecting Claude Desktop, Cursor, and coding agents to governed bots.
- [Knowledge Spaces Connectors](https://github.com/SprinklenetAI/knowledge-spaces-connectors): Public TypeScript connector contracts and reference public-data adapters.
- [Enterprise AI Governance Toolkits](https://github.com/SprinklenetAI/enterprise-ai-governance-toolkits): Ungated CSV, XLSX, and Markdown governance workbooks for federal and enterprise teams.
- [Merlin Open Core](https://github.com/SprinklenetAI/merlin-open-core): Open-core AI use-case intake, risk management, and monitoring console.

## About Sprinklenet and Procurement

[Sprinklenet](https://sprinklenet.com) builds Knowledge Spaces, a governed enterprise AI platform and control layer for regulated commercial and public-sector organizations. Federal agencies can procure Sprinklenet AI services through GSA Multiple Award Schedule (MAS) contract `47QTCA25D00F0` (SINs `54151S`, `541611`, and `OLM`).

- Developer portal: [sprinklenet.com/developers/](https://sprinklenet.com/developers/)
- Governance guides: [sprinklenet.com/governance/](https://sprinklenet.com/governance/)
- Contact: `801 Brickell Ave, Miami, FL 33131` | `+1.305.684.3725`

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](./LICENSE) and [NOTICE](./NOTICE) for full terms, Knowledge Spaces commercial platform separation notice, and SIL Open Font License 1.1 attributions.
