(() => {
const THEME_STORAGE_KEY = "ks-chat-theme";
const SESSION_STORAGE_KEY = "ks-chat-session-id";

const els = {
  html: document.documentElement,
  botTitle: document.getElementById("bot-title"),
  botScope: document.getElementById("bot-scope"),
  mobileSourcesBtn: document.getElementById("mobile-sources-btn"),
  mobileSourcesCount: document.getElementById("mobile-sources-count"),
  newSessionBtn: document.getElementById("new-session-btn"),
  themeToggleBtn: document.getElementById("theme-toggle-btn"),
  themeIconMoon: document.getElementById("theme-icon-moon"),
  themeIconSun: document.getElementById("theme-icon-sun"),
  themeLabel: document.getElementById("theme-label"),
  messageScroll: document.getElementById("message-scroll"),
  starterView: document.getElementById("starter-view"),
  messageList: document.getElementById("message-list"),
  statusBanner: document.getElementById("status-banner"),
  statusBannerText: document.getElementById("status-banner-text"),
  statusDismissBtn: document.getElementById("status-dismiss-btn"),
  chatForm: document.getElementById("chat-form"),
  promptInput: document.getElementById("prompt-input"),
  sessionMeta: document.getElementById("session-meta"),
  charCount: document.getElementById("char-count"),
  stopBtn: document.getElementById("stop-btn"),
  sendBtn: document.getElementById("send-btn"),
  drawerBackdrop: document.getElementById("drawer-backdrop"),
  sourcesRail: document.getElementById("sources-rail"),
  closeSourcesBtn: document.getElementById("close-sources-btn"),
  sourcesCount: document.getElementById("sources-count"),
  sourcesEmpty: document.getElementById("sources-empty"),
  sourcesList: document.getElementById("sources-list"),
};

const state = {
  sessionId: "",
  maxPromptChars: 4000,
  isStreaming: false,
  abortController: null,
  hasMessages: false,
  activeResources: [],
  selectedSourceIndex: null,
};

function generateSessionId() {
  if (window.crypto && typeof window.crypto.randomUUID === "function") {
    return window.crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  window.crypto.getRandomValues(bytes);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function isSafeHttpUrl(rawUrl) {
  if (typeof rawUrl !== "string") return false;
  const trimmed = rawUrl.trim();
  if (!trimmed) return false;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === "https:" || parsed.protocol === "http:";
  } catch {
    return false;
  }
}

function formatClockTime(dateInput = new Date()) {
  const d = dateInput instanceof Date ? dateInput : new Date(dateInput);
  if (Number.isNaN(d.getTime())) return "";
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function applyTheme(theme) {
  const next = theme === "dark" ? "dark" : "light";
  els.html.setAttribute("data-theme", next);
  const isDark = next === "dark";
  els.themeToggleBtn.setAttribute("aria-pressed", String(isDark));
  els.themeToggleBtn.setAttribute("aria-label", isDark ? "Switch to light theme" : "Switch to dark theme");
  els.themeLabel.textContent = isDark ? "Light" : "Dark";
  if (isDark) {
    els.themeIconMoon.setAttribute("hidden", "");
    els.themeIconSun.removeAttribute("hidden");
  } else {
    els.themeIconMoon.removeAttribute("hidden");
    els.themeIconSun.setAttribute("hidden", "");
  }
}

function initTheme() {
  let stored = null;
  try {
    stored = window.localStorage.getItem(THEME_STORAGE_KEY);
  } catch {
    stored = null;
  }
  if (stored === "light" || stored === "dark") {
    applyTheme(stored);
    return;
  }
  const prefersDark =
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-color-scheme: dark)").matches;
  applyTheme(prefersDark ? "dark" : "light");
}

function toggleTheme() {
  const current = els.html.getAttribute("data-theme");
  const next = current === "dark" ? "light" : "dark";
  applyTheme(next);
  try {
    window.localStorage.setItem(THEME_STORAGE_KEY, next);
  } catch {
    // Ignore storage quota or privacy-mode failures.
  }
}

function setSessionId(id) {
  state.sessionId = id;
  els.sessionMeta.textContent = `Session ${id.slice(0, 8)}`;
  try {
    window.sessionStorage.setItem(SESSION_STORAGE_KEY, id);
  } catch {
    // Ignore storage errors.
  }
}

function initSessionId() {
  let existing = null;
  try {
    existing = window.sessionStorage.getItem(SESSION_STORAGE_KEY);
  } catch {
    existing = null;
  }
  if (existing && /^[A-Za-z0-9_-]{8,100}$/.test(existing)) {
    setSessionId(existing);
    return true;
  }
  setSessionId(generateSessionId());
  return false;
}

function showError(message) {
  els.statusBannerText.textContent = message;
  els.statusBanner.hidden = false;
}

function clearError() {
  els.statusBanner.hidden = true;
  els.statusBannerText.textContent = "";
}

function updateCharCounter() {
  const len = els.promptInput.value.length;
  els.charCount.textContent = `${len} / ${state.maxPromptChars}`;
}

function autoResizeTextarea() {
  els.promptInput.style.height = "auto";
  const nextHeight = Math.min(els.promptInput.scrollHeight, 168);
  els.promptInput.style.height = `${Math.max(48, nextHeight)}px`;
}

function setStreamingUi(active) {
  state.isStreaming = active;
  els.stopBtn.hidden = !active;
  els.sendBtn.hidden = active;
  els.promptInput.disabled = active;
  els.newSessionBtn.disabled = active;
}

function isMobileViewport() {
  return window.matchMedia("(max-width: 960px)").matches;
}

function openSourcesDrawer() {
  if (!isMobileViewport()) return;
  els.sourcesRail.classList.add("is-open");
  els.sourcesRail.setAttribute("role", "dialog");
  els.sourcesRail.setAttribute("aria-modal", "true");
  els.drawerBackdrop.hidden = false;
  els.mobileSourcesBtn.setAttribute("aria-expanded", "true");
  els.closeSourcesBtn.focus();
}

function closeSourcesDrawer() {
  els.sourcesRail.classList.remove("is-open");
  els.sourcesRail.removeAttribute("role");
  els.sourcesRail.removeAttribute("aria-modal");
  els.drawerBackdrop.hidden = true;
  els.mobileSourcesBtn.setAttribute("aria-expanded", "false");
}

function selectSource(oneBasedIndex, { scroll = true, openDrawer = false } = {}) {
  const idx = Number(oneBasedIndex);
  if (!Number.isInteger(idx) || idx < 1 || idx > state.activeResources.length) return;
  state.selectedSourceIndex = idx;

  const cards = els.sourcesList.querySelectorAll(".source-card");
  let targetCard = null;
  for (const card of cards) {
    const cardIdx = Number(card.dataset.sourceIndex);
    const active = cardIdx === idx;
    card.classList.toggle("is-active", active);
    card.setAttribute("aria-current", active ? "true" : "false");
    if (active) targetCard = card;
  }

  if (openDrawer && isMobileViewport()) {
    openSourcesDrawer();
  }

  if (scroll && targetCard) {
    targetCard.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }
}

function createExternalArrowSvg() {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("width", "12");
  svg.setAttribute("height", "12");
  svg.setAttribute("viewBox", "0 0 12 12");
  svg.setAttribute("fill", "none");
  svg.setAttribute("aria-hidden", "true");
  const path = document.createElementNS(ns, "path");
  path.setAttribute("d", "M3.5 8.5L8.5 3.5M4.5 3.5H8.5V7.5");
  path.setAttribute("stroke", "currentColor");
  path.setAttribute("stroke-width", "1.4");
  path.setAttribute("stroke-linecap", "square");
  svg.appendChild(path);
  return svg;
}

function renderSourcesRail(resources) {
  const safeList = Array.isArray(resources) ? resources : [];
  state.activeResources = safeList;
  state.selectedSourceIndex = null;

  const countText = String(safeList.length);
  els.sourcesCount.textContent = countText;
  els.mobileSourcesCount.textContent = countText;

  els.sourcesList.replaceChildren();

  if (safeList.length === 0) {
    els.sourcesEmpty.hidden = false;
    els.sourcesList.hidden = true;
    return;
  }

  els.sourcesEmpty.hidden = true;
  els.sourcesList.hidden = false;

  safeList.forEach((res, i) => {
    const idx = i + 1;
    const li = document.createElement("li");
    li.id = `source-${idx}`;
    li.className = "source-card";
    li.dataset.sourceIndex = String(idx);
    li.tabIndex = 0;

    const top = document.createElement("div");
    top.className = "source-card-top";

    const indexEl = document.createElement("span");
    indexEl.className = "source-index";
    indexEl.textContent = `[${idx}]`;

    const kindEl = document.createElement("span");
    kindEl.className = "source-kind";
    kindEl.textContent = res.type === "url" ? "Web" : "Document";

    top.append(indexEl, kindEl);

    const titleEl = document.createElement("h3");
    titleEl.className = "source-title";
    titleEl.textContent = typeof res.title === "string" && res.title ? res.title : `Source ${idx}`;

    li.append(top, titleEl);

    if (res.type === "url" && isSafeHttpUrl(res.url)) {
      const link = document.createElement("a");
      link.className = "source-link";
      link.href = res.url;
      link.target = "_blank";
      link.rel = "noopener noreferrer";

      let displayUrl = res.url;
      try {
        const parsed = new URL(res.url);
        displayUrl = `${parsed.host}${parsed.pathname === "/" ? "" : parsed.pathname}`;
      } catch {
        displayUrl = res.url;
      }

      const labelSpan = document.createElement("span");
      labelSpan.textContent = displayUrl;
      link.append(labelSpan, createExternalArrowSvg());
      link.addEventListener("click", (evt) => {
        evt.stopPropagation();
      });
      li.appendChild(link);
    } else if (res.id) {
      const idEl = document.createElement("p");
      idEl.className = "source-meta-id";
      idEl.textContent = res.id;
      li.appendChild(idEl);
    }

    li.addEventListener("click", () => selectSource(idx, { scroll: false }));
    li.addEventListener("keydown", (evt) => {
      if (evt.key === "Enter" || evt.key === " ") {
        evt.preventDefault();
        selectSource(idx, { scroll: false });
      }
    });

    els.sourcesList.appendChild(li);
  });
}

// Safe DOM builder: converts plain text with inline [1] citation references and code spans via DOM nodes only.
function appendInlineContent(container, text, resources) {
  const tokenRe = /(\[\d{1,2}\]|`[^`\n]+`)/g;
  let lastIndex = 0;
  let match;

  while ((match = tokenRe.exec(text)) !== null) {
    if (match.index > lastIndex) {
      container.appendChild(document.createTextNode(text.slice(lastIndex, match.index)));
    }
    const token = match[0];
    if (token.startsWith("`") && token.endsWith("`")) {
      const codeEl = document.createElement("code");
      codeEl.textContent = token.slice(1, -1);
      container.appendChild(codeEl);
    } else {
      const num = Number.parseInt(token.slice(1, -1), 10);
      const citeLink = document.createElement("a");
      citeLink.className = "cite-link-inline";
      citeLink.href = `#source-${num}`;
      citeLink.dataset.citeIndex = String(num);
      citeLink.textContent = `[${num}]`;
      citeLink.setAttribute("aria-label", `Inspect source ${num}`);
      citeLink.addEventListener("click", (evt) => {
        evt.preventDefault();
        if (Array.isArray(resources) && resources.length > 0) {
          renderSourcesRail(resources);
        }
        selectSource(num, { scroll: true, openDrawer: true });
      });
      container.appendChild(citeLink);
    }
    lastIndex = tokenRe.lastIndex;
  }

  if (lastIndex < text.length) {
    container.appendChild(document.createTextNode(text.slice(lastIndex)));
  }
}

function renderFormattedText(bodyEl, text, resources, { streaming = false } = {}) {
  bodyEl.replaceChildren();
  const blocks = String(text || "").split(/\n{2,}/);
  let lastBlockNode = null;

  for (const rawBlock of blocks) {
    const trimmed = rawBlock.trim();
    if (!trimmed) continue;

    const lines = trimmed.split("\n");
    const isBulletList = lines.every((line) => /^[-*]\s+/.test(line.trim()));

    if (isBulletList) {
      const ul = document.createElement("ul");
      for (const line of lines) {
        const li = document.createElement("li");
        appendInlineContent(li, line.trim().replace(/^[-*]\s+/, ""), resources);
        ul.appendChild(li);
      }
      bodyEl.appendChild(ul);
      lastBlockNode = ul.lastElementChild;
    } else {
      const p = document.createElement("p");
      lines.forEach((line, idx) => {
        if (idx > 0) p.appendChild(document.createElement("br"));
        appendInlineContent(p, line, resources);
      });
      bodyEl.appendChild(p);
      lastBlockNode = p;
    }
  }

  if (streaming) {
    const cursor = document.createElement("span");
    cursor.className = "stream-cursor";
    cursor.setAttribute("aria-hidden", "true");
    if (lastBlockNode) {
      lastBlockNode.appendChild(cursor);
    } else {
      const p = document.createElement("p");
      p.appendChild(cursor);
      bodyEl.appendChild(p);
    }
  }
}

function ensureThreadVisible() {
  if (!state.hasMessages) {
    state.hasMessages = true;
    els.starterView.hidden = true;
    els.messageList.hidden = false;
  }
}

function scrollThreadToBottom() {
  els.messageScroll.scrollTop = els.messageScroll.scrollHeight;
}

function appendUserTurn(text, timestamp = new Date()) {
  ensureThreadVisible();
  const article = document.createElement("article");
  article.className = "turn turn-user";

  const header = document.createElement("div");
  header.className = "turn-header";

  const role = document.createElement("span");
  role.className = "turn-role";
  role.textContent = "You";

  const time = document.createElement("span");
  time.className = "turn-time";
  time.textContent = formatClockTime(timestamp);

  header.append(role, time);

  const body = document.createElement("div");
  body.className = "turn-body";
  body.textContent = text;

  article.append(header, body);
  els.messageList.appendChild(article);
  scrollThreadToBottom();
  return article;
}

function attachRedactionNote(turnEl, count) {
  if (!turnEl || count <= 0) return;
  const note = document.createElement("div");
  note.className = "turn-note";
  note.textContent =
    count === 1
      ? "1 sensitive pattern redacted before dispatch."
      : `${count} sensitive patterns redacted before dispatch.`;
  turnEl.appendChild(note);
}

function createAssistantTurn(timestamp = new Date()) {
  ensureThreadVisible();
  const article = document.createElement("article");
  article.className = "turn turn-assistant";

  const header = document.createElement("div");
  header.className = "turn-header";

  const role = document.createElement("span");
  role.className = "turn-role";
  role.textContent = "Assistant";

  const time = document.createElement("span");
  time.className = "turn-time";
  time.textContent = formatClockTime(timestamp);

  header.append(role, time);

  const body = document.createElement("div");
  body.className = "turn-body";

  const citationsBar = document.createElement("div");
  citationsBar.className = "turn-citations-bar";
  citationsBar.hidden = true;

  article.append(header, body, citationsBar);
  els.messageList.appendChild(article);
  scrollThreadToBottom();

  return {
    article,
    body,
    citationsBar,
    update(content, resources, streaming) {
      renderFormattedText(body, content, resources, { streaming });
      scrollThreadToBottom();
    },
    setCitations(resources) {
      const safe = Array.isArray(resources) ? resources : [];
      citationsBar.replaceChildren();
      if (safe.length === 0) {
        citationsBar.hidden = true;
        return;
      }

      const trigger = document.createElement("button");
      trigger.type = "button";
      trigger.className = "cite-drawer-trigger";

      const label = document.createElement("span");
      label.textContent = safe.length === 1 ? "Inspect 1 cited source" : `Inspect ${safe.length} cited sources`;

      const meta = document.createElement("span");
      meta.className = "cite-drawer-trigger-meta";
      meta.textContent = "Open";

      trigger.append(label, meta);
      trigger.addEventListener("click", () => {
        renderSourcesRail(safe);
        selectSource(1, { scroll: true, openDrawer: true });
      });

      citationsBar.appendChild(trigger);
      citationsBar.hidden = false;
      scrollThreadToBottom();
    },
  };
}

function parseSseEventBlock(rawBlock) {
  let eventName = "message";
  const dataLines = [];
  for (const line of rawBlock.split("\n")) {
    if (!line || line.startsWith(":")) continue;
    const colon = line.indexOf(":");
    const field = colon === -1 ? line : line.slice(0, colon);
    let value = colon === -1 ? "" : line.slice(colon + 1);
    if (value.startsWith(" ")) value = value.slice(1);
    if (field === "event") eventName = value.trim() || "message";
    if (field === "data") dataLines.push(value);
  }
  if (dataLines.length === 0 && eventName === "message") return null;
  return { event: eventName, data: dataLines.join("\n") };
}

async function sendPrompt(rawText) {
  const text = String(rawText || "").trim();
  if (!text || state.isStreaming) return;
  if (text.length > state.maxPromptChars) {
    showError(`Message exceeds the ${state.maxPromptChars}-character limit.`);
    return;
  }

  clearError();
  els.promptInput.value = "";
  updateCharCounter();
  autoResizeTextarea();

  const userTurnEl = appendUserTurn(text);
  const assistantTurn = createAssistantTurn();
  assistantTurn.update("", [], true);

  const controller = new AbortController();
  state.abortController = controller;
  setStreamingUi(true);

  let latestContent = "";
  let latestResources = [];

  try {
    const response = await fetch("./api/chat", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "text/event-stream",
      },
      body: JSON.stringify({
        session_id: state.sessionId,
        text,
      }),
      signal: controller.signal,
    });

    const redactedCount = Number.parseInt(response.headers.get("X-PII-Redacted-Count") || "0", 10);
    if (Number.isFinite(redactedCount) && redactedCount > 0) {
      attachRedactionNote(userTurnEl, redactedCount);
    }

    if (!response.ok) {
      let errMsg = `Request failed with status ${response.status}.`;
      try {
        const errJson = await response.json();
        if (errJson && typeof errJson.message === "string" && errJson.message.trim()) {
          errMsg = errJson.message.trim();
        }
      } catch {
        // Keep generic status error.
      }
      assistantTurn.article.remove();
      showError(errMsg);
      return;
    }

    if (!response.body) {
      assistantTurn.article.remove();
      showError("Empty response stream received from server.");
      return;
    }

    const reader = response.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let buffer = "";

    const handleSseBlock = (rawBlock) => {
      const parsed = parseSseEventBlock(rawBlock);
      if (!parsed) return;

      if (parsed.event === "done" || parsed.data === "[DONE]") {
        return;
      }

      if (parsed.event === "error") {
        let errMsg = "The response stream ended with an error.";
        try {
          const errObj = JSON.parse(parsed.data);
          if (errObj && typeof errObj.message === "string" && errObj.message.trim()) {
            errMsg = errObj.message.trim();
          }
        } catch {
          // Keep default stream error copy.
        }
        showError(errMsg);
        return;
      }

      if (parsed.event === "receive-message" || parsed.event === "message") {
        let frame;
        try {
          frame = JSON.parse(parsed.data);
        } catch {
          return;
        }
        if (!frame || typeof frame !== "object") return;

        // Live v1.2.0 receive-message frames carry cumulative content: replace displayed text cleanly.
        if (typeof frame.content === "string") {
          latestContent = frame.content;
        }
        // Preserve prior citations when later frames omit resources.
        if (Array.isArray(frame.resources) && (frame.resources.length > 0 || latestResources.length === 0)) {
          latestResources = frame.resources;
        }
        const isComplete = Boolean(frame.isComplete);
        assistantTurn.update(latestContent, latestResources, !isComplete);
        if (latestResources.length > 0) {
          renderSourcesRail(latestResources);
          assistantTurn.setCitations(latestResources);
        }
      }
    };

    const drainBuffer = () => {
      let sepIndex;
      while ((sepIndex = buffer.indexOf("\n\n")) !== -1) {
        const rawBlock = buffer.slice(0, sepIndex);
        buffer = buffer.slice(sepIndex + 2);
        handleSseBlock(rawBlock);
      }
    };

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      // Preserve a trailing CR across chunk boundaries so split CRLF never becomes \n\n.
      buffer = buffer.replace(/\r\n/g, "\n").replace(/\r(?!$)/g, "\n");
      drainBuffer();
    }

    // Flush trailing UTF-8 bytes and any final buffered SSE frame without a trailing blank line.
    buffer += decoder.decode();
    buffer = buffer.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
    drainBuffer();
    const trailingBlock = buffer.trim();
    if (trailingBlock) {
      handleSseBlock(trailingBlock);
    }

    assistantTurn.update(latestContent || "No response text was returned.", latestResources, false);
    if (latestResources.length > 0) {
      renderSourcesRail(latestResources);
      assistantTurn.setCitations(latestResources);
    }
  } catch (err) {
    if (err && err.name === "AbortError") {
      if (latestContent) {
        assistantTurn.update(latestContent, latestResources, false);
        const note = document.createElement("div");
        note.className = "turn-note";
        note.textContent = "Streaming stopped by user.";
        assistantTurn.article.appendChild(note);
      } else {
        assistantTurn.article.remove();
      }
    } else {
      assistantTurn.article.remove();
      showError("Unable to reach the chat server. Verify the server is running and try again.");
    }
  } finally {
    state.abortController = null;
    setStreamingUi(false);
    els.promptInput.focus();
  }
}

async function startNewSession() {
  if (state.isStreaming) return;
  clearError();
  closeSourcesDrawer();

  const previousSessionId = state.sessionId;
  if (state.hasMessages && previousSessionId) {
    fetch(`./api/sessions/${encodeURIComponent(previousSessionId)}/end`, {
      method: "POST",
    }).catch(() => {});
  }

  state.hasMessages = false;
  els.messageList.replaceChildren();
  els.messageList.hidden = true;
  els.starterView.hidden = false;
  renderSourcesRail([]);
  setSessionId(generateSessionId());
  els.promptInput.focus();
}

async function loadHealth() {
  try {
    const res = await fetch("./api/health", { headers: { Accept: "application/json" } });
    if (!res.ok) return;
    const data = await res.json();
    if (typeof data.title === "string" && data.title.trim()) {
      els.botTitle.textContent = data.title.trim();
      document.title = data.title.trim();
    }
    if (typeof data.scope === "string" && data.scope.trim()) {
      els.botScope.textContent = data.scope.trim();
    }
    if (Number.isInteger(data.maxPromptChars) && data.maxPromptChars > 0) {
      state.maxPromptChars = data.maxPromptChars;
      els.promptInput.maxLength = data.maxPromptChars;
      updateCharCounter();
    }
  } catch {
    // Keep defaults if health metadata is unavailable during static preview.
  }
}

async function loadExistingHistory() {
  if (!state.sessionId) return;
  try {
    const res = await fetch(`./api/history?session_id=${encodeURIComponent(state.sessionId)}`, {
      headers: { Accept: "application/json" },
    });
    if (!res.ok) return;
    const data = await res.json();
    const messages = Array.isArray(data?.messages) ? data.messages : [];
    if (messages.length === 0) return;

    let lastResources = [];
    for (const msg of messages) {
      if (msg.role === "user") {
        appendUserTurn(msg.text || "", msg.createdAt || new Date());
      } else {
        const turn = createAssistantTurn(msg.createdAt || new Date());
        const resources = Array.isArray(msg.resources) ? msg.resources : [];
        turn.update(msg.text || "", resources, false);
        if (resources.length > 0) {
          turn.setCitations(resources);
          lastResources = resources;
        }
      }
    }
    if (lastResources.length > 0) {
      renderSourcesRail(lastResources);
    }
  } catch {
    // Ignore unavailable history on initial page load.
  }
}

function wireEvents() {
  els.themeToggleBtn.addEventListener("click", toggleTheme);
  els.newSessionBtn.addEventListener("click", startNewSession);
  els.statusDismissBtn.addEventListener("click", clearError);

  els.mobileSourcesBtn.addEventListener("click", openSourcesDrawer);
  els.closeSourcesBtn.addEventListener("click", closeSourcesDrawer);
  els.drawerBackdrop.addEventListener("click", closeSourcesDrawer);

  document.addEventListener("keydown", (evt) => {
    if (evt.key === "Escape" && els.sourcesRail.classList.contains("is-open")) {
      closeSourcesDrawer();
      els.mobileSourcesBtn.focus();
    }
  });

  els.stopBtn.addEventListener("click", () => {
    if (state.abortController) {
      state.abortController.abort();
    }
  });

  els.promptInput.addEventListener("input", () => {
    updateCharCounter();
    autoResizeTextarea();
  });

  els.promptInput.addEventListener("keydown", (evt) => {
    if (evt.key === "Enter" && !evt.shiftKey && !evt.isComposing) {
      evt.preventDefault();
      sendPrompt(els.promptInput.value);
    }
  });

  els.chatForm.addEventListener("submit", (evt) => {
    evt.preventDefault();
    sendPrompt(els.promptInput.value);
  });

  for (const starterBtn of document.querySelectorAll(".starter-row")) {
    starterBtn.addEventListener("click", () => {
      const prompt = starterBtn.dataset.prompt || "";
      if (prompt) sendPrompt(prompt);
    });
  }
}

initTheme();
const restoredSession = initSessionId();
updateCharCounter();
wireEvents();
if (window.location.protocol !== "file:") {
  loadHealth();
  if (restoredSession) {
    loadExistingHistory();
  }
}
})();
