export const AASA_PATH = "/.well-known/apple-app-site-association";
export const ENROLL_PATH = "/enroll";
export const ENROLL_SCRIPT_PATH = "/enroll.js";
export const AASA_APP_ID = "SS32K87LM9.earth.dialtone.tasks";
export const TESTFLIGHT_URL = "https://testflight.apple.com/";

export const AASA_PAYLOAD = {
  applinks: {
    details: [
      {
        appIDs: [AASA_APP_ID],
        components: [
          {
            "/": ENROLL_PATH,
            comment: "Dialtone Tasks enrollment",
          },
        ],
      },
    ],
  },
} as const;

const AASA_JSON = JSON.stringify(AASA_PAYLOAD);

export function handleEnrollRoute(
  request: Request,
  securityHeaders: Record<string, string>,
): Response | null {
  const url = new URL(request.url);
  const pathname = url.pathname;

  if (pathname === AASA_PATH) {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return methodNotAllowed(securityHeaders, "application/json");
    }
    const headers = new Headers(securityHeaders);
    headers.set("Content-Type", "application/json");
    headers.set("Cache-Control", "public, max-age=300");
    return new Response(request.method === "HEAD" ? null : AASA_JSON, {
      status: 200,
      headers,
    });
  }

  if (pathname === ENROLL_PATH || pathname === `${ENROLL_PATH}/`) {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return methodNotAllowed(securityHeaders, "text/plain; charset=utf-8");
    }
    const headers = new Headers(securityHeaders);
    headers.set("Content-Type", "text/html; charset=utf-8");
    headers.set("Cache-Control", "no-store");
    return new Response(request.method === "HEAD" ? null : renderEnrollHtml(), {
      status: 200,
      headers,
    });
  }

  if (pathname === ENROLL_SCRIPT_PATH) {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return methodNotAllowed(securityHeaders, "text/plain; charset=utf-8");
    }
    const headers = new Headers(securityHeaders);
    headers.set("Content-Type", "application/javascript; charset=utf-8");
    headers.set("Cache-Control", "no-store");
    return new Response(
      request.method === "HEAD" ? null : renderEnrollScript(),
      {
        status: 200,
        headers,
      },
    );
  }

  return null;
}

function methodNotAllowed(
  securityHeaders: Record<string, string>,
  contentType: string,
): Response {
  const headers = new Headers(securityHeaders);
  headers.set("Allow", "GET, HEAD");
  headers.set("Content-Type", contentType);
  headers.set("Cache-Control", "no-store");
  const body =
    contentType === "application/json"
      ? JSON.stringify({ error: "Method not allowed" })
      : "Method Not Allowed";
  return new Response(body, { status: 405, headers });
}

function renderEnrollHtml(): string {
  return `<!doctype html>
<html lang="en" data-theme="dark">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <meta name="color-scheme" content="dark" />
    <meta name="theme-color" content="#111111" />
    <meta name="referrer" content="no-referrer" />
    <link rel="icon" href="/favicon.svg" type="image/svg+xml" />
    <title>Enroll - Dialtone Tasks</title>
    <style>
      :root {
        color-scheme: dark;
        --bg: #111111;
        --panel: #191919;
        --border: #2e2e2e;
        --text: #ececec;
        --muted: #9c9c9c;
        --accent: #f4f4f4;
        --accent-ink: #111111;
        font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace;
      }
      * {
        box-sizing: border-box;
      }
      body {
        margin: 0;
        min-height: 100vh;
        background: var(--bg);
        color: var(--text);
        display: grid;
        place-items: center;
        padding: 20px;
      }
      main {
        width: 100%;
        max-width: 440px;
        background: var(--panel);
        border: 1px solid var(--border);
        border-radius: 10px;
        padding: 24px;
      }
      .kicker {
        margin: 0 0 6px;
        font-size: 0.72rem;
        letter-spacing: 0.12em;
        text-transform: uppercase;
        color: var(--muted);
      }
      h1 {
        margin: 0 0 10px;
        font-size: 1.35rem;
        letter-spacing: 0.02em;
      }
      p {
        margin: 0 0 14px;
        color: var(--muted);
        font-size: 0.88rem;
        line-height: 1.5;
      }
      .meta {
        margin: 0 0 16px;
        font-size: 0.82rem;
        color: var(--text);
      }
      .actions {
        display: grid;
        gap: 10px;
        margin: 16px 0;
      }
      .btn {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        width: 100%;
        padding: 12px 14px;
        border-radius: 8px;
        border: 1px solid var(--border);
        text-decoration: none;
        font: inherit;
        font-size: 0.9rem;
        font-weight: 600;
        cursor: pointer;
      }
      .btn.primary {
        background: var(--accent);
        color: var(--accent-ink);
        border-color: var(--accent);
      }
      .btn.secondary {
        background: transparent;
        color: var(--text);
      }
      .code-box {
        margin: 18px 0;
        padding: 14px;
        border: 1px solid var(--border);
        border-radius: 8px;
        background: #141414;
      }
      .code-label {
        display: block;
        margin-bottom: 6px;
        font-size: 0.72rem;
        letter-spacing: 0.1em;
        text-transform: uppercase;
        color: var(--muted);
      }
      .code-value {
        display: block;
        font-size: 1.45rem;
        letter-spacing: 0.18em;
        color: var(--text);
        margin-bottom: 8px;
        word-break: break-all;
      }
      .code-hint {
        margin: 0 0 10px;
        font-size: 0.8rem;
        color: var(--muted);
      }
      .privacy {
        margin: 16px 0 0;
        padding-top: 14px;
        border-top: 1px solid var(--border);
        font-size: 0.76rem;
        color: var(--muted);
      }
    </style>
  </head>
  <body>
    <main>
      <p class="kicker">DIALTONE // EARTH</p>
      <h1>Enroll Dialtone Tasks</h1>
      <p id="enroll-status">
        Open your enrollment link on your iPhone to connect Dialtone Tasks.
      </p>
      <p id="enroll-meta" class="meta" hidden></p>

      <div class="actions">
        <a
          id="testflight-link"
          class="btn primary"
          href="${TESTFLIGHT_URL}"
          rel="noopener noreferrer"
        >
          Install first (TestFlight)
        </a>
        <a id="open-in-tasks" class="btn secondary" href="dialtonetasks://enroll">
          Open in Tasks
        </a>
      </div>
      <p class="code-hint">
        New phone? Tap Install first to get Dialtone Tasks from TestFlight, then tap the Join link in your email again to sign in automatically.
      </p>

      <section class="code-box" aria-labelledby="code-label">
        <span id="code-label" class="code-label">8-Character Fallback Code</span>
        <code id="enroll-code" class="code-value">--------</code>
        <p id="enroll-code-hint" class="code-hint">
          If the button does not open the app, enter the 8-character code from your enrollment email in Dialtone Tasks.
        </p>
        <button id="copy-code-btn" type="button" class="btn secondary" hidden>
          Copy 8-char code
        </button>
      </section>

      <p class="privacy">
        Your enrollment invite stays in the URL fragment in this browser and is never sent to dialtone.earth.
      </p>
    </main>
    <script src="${ENROLL_SCRIPT_PATH}" defer></script>
  </body>
</html>`;
}

function renderEnrollScript(): string {
  return `(function () {
  "use strict";

  var INVITE_PREFIX = "dialtone-mobile-invite-v1:";
  var DEEP_LINK_BASE = "dialtonetasks://enroll";
  var currentCode = "";

  function decodeBase64UrlToUtf8(input) {
    if (typeof input !== "string" || input.length === 0) return null;
    var normalized = input.replace(/-/g, "+").replace(/_/g, "/");
    var pad = (4 - (normalized.length % 4)) % 4;
    if (pad > 0) normalized += "===".slice(0, pad);
    try {
      var binary = atob(normalized);
      var bytes = new Uint8Array(binary.length);
      for (var i = 0; i < binary.length; i += 1) {
        bytes[i] = binary.charCodeAt(i);
      }
      return new TextDecoder().decode(bytes);
    } catch (_err) {
      return null;
    }
  }

  function normalizeFallbackCode(raw) {
    if (typeof raw !== "string") return "";
    var cleaned = raw.replace(/[^0-9A-Za-z]/g, "").toUpperCase();
    if (/^[0-9A-HJKMNP-TV-Z]{8}$/.test(cleaned)) {
      return cleaned;
    }
    return "";
  }

  function parseInvitePayload(inviteRaw) {
    if (typeof inviteRaw !== "string") return null;
    if (inviteRaw.indexOf(INVITE_PREFIX) !== 0) return null;
    var encoded = inviteRaw.slice(INVITE_PREFIX.length);
    var jsonText = decodeBase64UrlToUtf8(encoded);
    if (!jsonText) return null;
    try {
      var parsed = JSON.parse(jsonText);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return parsed;
      }
    } catch (_err) {
      return null;
    }
    return null;
  }

  function formatExpiry(expiresAt) {
    var sec = 0;
    if (typeof expiresAt === "number" && expiresAt > 0) {
      sec = expiresAt;
    } else if (typeof expiresAt === "string" && expiresAt.length > 0) {
      var parsedMs = Date.parse(expiresAt);
      if (parsedMs > 0) sec = Math.floor(parsedMs / 1000);
    }
    if (!sec) return "";
    var remaining = sec - Math.floor(Date.now() / 1000);
    if (remaining <= 0) return "Invite expired";
    var mins = Math.ceil(remaining / 60);
    return "Expires in ~" + mins + " min";
  }

  function applyFragment() {
    var rawHash = (window.location && typeof window.location.hash === "string")
      ? window.location.hash
      : "";
    var openBtn = document.getElementById("open-in-tasks");
    var codeEl = document.getElementById("enroll-code");
    var codeHintEl = document.getElementById("enroll-code-hint");
    var statusEl = document.getElementById("enroll-status");
    var metaEl = document.getElementById("enroll-meta");
    var copyBtn = document.getElementById("copy-code-btn");

    if (openBtn) {
      var targetHref = rawHash.length > 1 ? DEEP_LINK_BASE + rawHash : DEEP_LINK_BASE;
      openBtn.setAttribute("href", targetHref);
    }

    var hashBody = rawHash.charAt(0) === "#" ? rawHash.slice(1) : rawHash;
    var inviteRaw = "";
    var codeRaw = "";

    if (hashBody.indexOf(INVITE_PREFIX) === 0) {
      inviteRaw = hashBody;
    } else if (hashBody.length > 0) {
      var params = new URLSearchParams(hashBody);
      inviteRaw = params.get("i") || "";
      codeRaw = params.get("c") || params.get("code") || "";
    }

    var payload = parseInvitePayload(inviteRaw);
    var code = normalizeFallbackCode(codeRaw);
    if (!code && payload) {
      code = normalizeFallbackCode(payload.code || payload.fallback_code || "");
    }
    currentCode = code;

    if (codeEl) {
      codeEl.textContent = code || "--------";
    }
    if (copyBtn) {
      copyBtn.hidden = !code;
    }
    if (codeHintEl) {
      codeHintEl.textContent = code
        ? "Enter this 8-character code in Dialtone Tasks if the Open in Tasks button does not launch the app."
        : "Use the 8-character fallback code from your enrollment email in Dialtone Tasks if the button does not launch the app.";
    }

    if (statusEl) {
      if (inviteRaw || code) {
        statusEl.textContent =
          "Invite loaded locally in your browser. Tap Open in Tasks to finish enrolling.";
      } else {
        statusEl.textContent =
          "Open your enrollment link on your iPhone to connect Dialtone Tasks.";
      }
    }

    if (metaEl) {
      var parts = [];
      if (payload) {
        var devName = payload.phone_name || payload.device_name || payload.name || "";
        if (typeof devName === "string" && devName.length > 0) {
          parts.push("Device: " + devName);
        }
        var expRaw = payload.expires_at_ms
          ? Math.floor(payload.expires_at_ms / 1000)
          : payload.expires_at;
        var expLabel = formatExpiry(expRaw);
        if (expLabel) {
          parts.push(expLabel);
        }
      }
      if (parts.length > 0) {
        metaEl.textContent = parts.join(" | ");
        metaEl.hidden = false;
      } else {
        metaEl.textContent = "";
        metaEl.hidden = true;
      }
    }
  }

  function wireCopyButton() {
    var copyBtn = document.getElementById("copy-code-btn");
    if (!copyBtn) return;
    copyBtn.addEventListener("click", function () {
      if (!currentCode) return;
      if (navigator && navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        navigator.clipboard.writeText(currentCode);
        copyBtn.textContent = "Copied";
      }
    });
  }

  function init() {
    wireCopyButton();
    applyFragment();
    if (window && typeof window.addEventListener === "function") {
      window.addEventListener("hashchange", applyFragment);
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
`;
}
