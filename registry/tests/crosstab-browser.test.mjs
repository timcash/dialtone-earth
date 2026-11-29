import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { CdpClient, findChromeBinary, sleep } from "../scripts/cdp-session.mjs";
import { handleGatewayRequest } from "../worker/gateway.ts";

function createMemoryKv() {
  const store = new Map();
  return {
    async get(key) {
      return store.has(key) ? store.get(key) : null;
    },
    async put(key, value) {
      store.set(key, value);
    },
    async delete(key) {
      store.delete(key);
    },
  };
}

async function startLocalAuthServer() {
  const kv = createMemoryKv();
  const capturedEmails = [];
  const env = {
    DIALTONE_AUTH_TOKENS: kv,
    SESSION_SIGNING_KEY: "0123456789abcdef0123456789abcdef",
    MAGIC_LINK_ALLOWLIST: JSON.stringify({
      "127.0.0.1": ["owner@example.test"],
    }),
    MESH_ORIGINS_MAP: JSON.stringify({
      "127.0.0.1": ["http://127.0.0.1:9999"],
    }),
    ASSETS: {
      async fetch(req) {
        const u = new URL(req.url);
        if (u.pathname === "/auth-globe.js") {
          return new Response("", {
            status: 200,
            headers: { "Content-Type": "application/javascript; charset=utf-8" },
          });
        }
        if (u.pathname === "/favicon.svg") {
          return new Response("<svg xmlns='http://www.w3.org/2000/svg'/>", {
            status: 200,
            headers: { "Content-Type": "image/svg+xml" },
          });
        }
        return new Response(
          `<!doctype html><html><head><title>Signed In App</title></head><body><main id="app-root"><h1>DIALTONE APP</h1></main></body></html>`,
          {
            status: 200,
            headers: { "Content-Type": "text/html; charset=utf-8" },
          },
        );
      },
    },
  };

  const deps = {
    sendEmail: async (payload) => {
      capturedEmails.push(payload);
    },
  };

  const server = http.createServer(async (req, res) => {
    try {
      const origin = `http://127.0.0.1:${server.address().port}`;
      const url = new URL(req.url || "/", origin);
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (Array.isArray(v)) {
          for (const item of v) headers.append(k, item);
        } else if (typeof v === "string") {
          headers.set(k, v);
        }
      }
      let body;
      if (req.method !== "GET" && req.method !== "HEAD") {
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        body = Buffer.concat(chunks);
      }
      const webReq = new Request(url.toString(), {
        method: req.method,
        headers,
        body,
      });
      const webResp = await handleGatewayRequest(webReq, env, deps);
      const setCookies =
        typeof webResp.headers.getSetCookie === "function"
          ? webResp.headers.getSetCookie()
          : [];
      for (const [k, v] of webResp.headers.entries()) {
        if (k.toLowerCase() === "set-cookie") continue;
        res.setHeader(k, v);
      }
      if (setCookies.length > 0) {
        res.setHeader("Set-Cookie", setCookies);
      }
      res.statusCode = webResp.status;
      const buf = Buffer.from(await webResp.arrayBuffer());
      res.end(buf);
    } catch (err) {
      res.statusCode = 500;
      res.end(err instanceof Error ? err.message : String(err));
    }
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  return {
    origin: `http://127.0.0.1:${port}`,
    capturedEmails,
    close: () =>
      new Promise((resolve) => {
        if (typeof server.closeAllConnections === "function") {
          server.closeAllConnections();
        }
        server.close(() => resolve());
      }),
  };
}

async function pickFreePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.unref();
    s.on("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const addr = s.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      s.close(() => resolve(port));
    });
  });
}

async function launchHeadlessChrome(initialUrl) {
  const chromeBin = findChromeBinary();
  const profileDir = mkdtempSync(join(tmpdir(), "gb49-dialtone-cdp-"));
  const port = await pickFreePort();
  const proc = spawn(
    chromeBin,
    [
      "--headless=new",
      "--disable-gpu",
      "--no-first-run",
      "--no-default-browser-check",
      "--remote-debugging-address=127.0.0.1",
      `--remote-debugging-port=${port}`,
      `--user-data-dir=${profileDir}`,
      initialUrl,
    ],
    { stdio: "ignore", windowsHide: true },
  );

  const cdpBase = `http://127.0.0.1:${port}`;
  let tab1Target = null;
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline) {
    try {
      const resp = await fetch(`${cdpBase}/json/list`, {
        signal: AbortSignal.timeout(1_500),
      });
      if (resp.ok) {
        const list = await resp.json();
        tab1Target = list.find((t) => t.type === "page" && t.webSocketDebuggerUrl);
        if (tab1Target) break;
      }
    } catch {
      // Chrome still starting
    }
    await sleep(150);
  }
  assert.ok(tab1Target, "Chrome did not expose an initial page target");

  return {
    cdpBase,
    tab1Target,
    async openNewTab(url) {
      const resp = await fetch(
        `${cdpBase}/json/new?${encodeURIComponent(url)}`,
        { method: "PUT" },
      );
      if (resp.ok) {
        return resp.json();
      }
      const fallback = await fetch(`${cdpBase}/json/new?${encodeURIComponent(url)}`);
      assert.ok(fallback.ok, `failed to open new tab: HTTP ${fallback.status}`);
      return fallback.json();
    },
    async closeTarget(targetId) {
      await fetch(`${cdpBase}/json/close/${encodeURIComponent(targetId)}`).catch(() => {});
    },
    async cleanup() {
      try {
        const verResp = await fetch(`${cdpBase}/json/version`, {
          signal: AbortSignal.timeout(1_000),
        });
        if (verResp.ok) {
          const ver = await verResp.json();
          if (ver.webSocketDebuggerUrl) {
            const browserClient = new CdpClient(ver.webSocketDebuggerUrl, {
              headed: false,
              saveScreenshots: false,
            });
            await Promise.race([
              browserClient.send("Browser.close").catch(() => {}),
              sleep(500),
            ]);
            browserClient.disconnect();
          }
        }
      } catch {
        // ignore
      }
      try {
        proc.kill();
      } catch {
        // ignore
      }
      proc.unref();
      await sleep(300);
      try {
        rmSync(profileDir, { recursive: true, force: true });
      } catch {
        // ignore Windows temp lock cleanup error
      }
    },
  };
}

function attachCloseGuard(client) {
  let closed = false;
  client.ws.addEventListener("close", () => {
    closed = true;
    for (const [, { reject }] of client.pending) {
      reject(new Error("CDP target closed"));
    }
    client.pending.clear();
  });
  return {
    isClosed: () => closed,
    async evalSafe(expr, timeoutMs = 2_000) {
      if (closed) throw new Error("CDP target closed");
      return Promise.race([
        client.eval(expr),
        sleep(timeoutMs).then(() => {
          throw new Error("CDP eval timed out");
        }),
      ]);
    },
  };
}

function extractVerifyUrl(emailPayload) {
  const m = emailPayload.text.match(/http:\/\/127\.0\.0\.1:\d+\/auth\/verify\?token=([^\s]+)/);
  assert.ok(m, "captured email must contain verify URL");
  return m[0];
}

test("two-tab browser E2E: clicking link in Tab 2 logs in Tab 1 without reload while Tab 2 shows close notice", async () => {
  const srv = await startLocalAuthServer();
  const chrome = await launchHeadlessChrome(`${srv.origin}/login`);
  const tab1 = new CdpClient(chrome.tab1Target.webSocketDebuggerUrl, {
    targetOrigin: srv.origin,
    headed: false,
    saveScreenshots: false,
  });
  let tab2 = null;
  try {
    await tab1.send("Page.enable");
    await tab1.send("Runtime.enable");
    await tab1.waitFor("login email input", `Boolean(document.querySelector('input[name="email"]'))`, 10_000);

    // Submit email in Tab 1
    await tab1.eval(`(() => {
      const input = document.querySelector('input[name="email"]');
      input.value = "owner@example.test";
      document.querySelector('button[type="submit"]').click();
      return true;
    })()`);

    await tab1.waitFor(
      "waiting status banner in Tab 1",
      `Boolean(document.querySelector('[data-auth-state="waiting"]'))`,
      10_000,
    );
    assert.equal(srv.capturedEmails.length, 1, "fake mailer should capture 1 magic-link email");
    const verifyUrl = extractVerifyUrl(srv.capturedEmails[0]);

    // Open captured link in Tab 2 (same Chrome browser profile -> shares HttpOnly claim cookie & BroadcastChannel)
    // Open via about:blank -> Page.navigate so Tab 2 has history (like a link opened from an external mail app)
    // and we can directly inspect the rendered "You're signed in. You can close this tab." confirmation.
    const tab2Target = await chrome.openNewTab("about:blank");
    tab2 = new CdpClient(tab2Target.webSocketDebuggerUrl, {
      targetOrigin: srv.origin,
      headed: false,
      saveScreenshots: false,
    });
    const tab2Guard = attachCloseGuard(tab2);
    await tab2.send("Page.enable").catch(() => {});
    await tab2.send("Runtime.enable").catch(() => {});
    await tab2.send("Page.navigate", { url: verifyUrl });

    // Tab 1 MUST automatically advance to signed-in "/" without user reload
    await tab1.waitFor(
      "Tab 1 navigated to signed-in app root",
      `window.location.pathname === "/" && Boolean(document.getElementById("app-root"))`,
      10_000,
    );

    const meTab1 = await tab1.eval(`fetch("/api/auth/me").then(r => r.json())`);
    assert.equal(meTab1.signed_in, true);
    assert.equal(meTab1.subject, "owner@example.test");

    // Tab 2 MUST show signed-in confirmation (or self-close after displaying it)
    // and MUST NOT become the main session page ("/")
    const deadline = Date.now() + 8_000;
    let tab2Confirmed = false;
    while (Date.now() < deadline) {
      if (tab2Guard.isClosed()) {
        tab2Confirmed = true;
        break;
      }
      try {
        const snap = await tab2Guard.evalSafe(`(() => ({
          path: window.location.pathname,
          text: document.querySelector('[data-auth-state="signed-in-other-tab"]')?.textContent || "",
          hasAppRoot: Boolean(document.getElementById("app-root"))
        }))()`, 1_000);
        assert.equal(snap.hasAppRoot, false, "Tab 2 must not become the main session page");
        if (snap.path === "/auth/verify" && /you're signed in\.\s*you can close this tab/i.test(snap.text)) {
          tab2Confirmed = true;
          break;
        }
      } catch {
        if (tab2Guard.isClosed()) {
          tab2Confirmed = true;
          break;
        }
      }
      await sleep(150);
    }
    assert.equal(tab2Confirmed, true, "Tab 2 must show close confirmation or close itself");
    assert.deepEqual(tab1.exceptions, []);
    assert.deepEqual(tab2.exceptions, []);
  } finally {
    if (tab2) tab2.disconnect();
    tab1.disconnect();
    await chrome.cleanup();
    await srv.close();
  }
});

test("original-tab-closed fallback: clicking link in Tab 2 signs in Tab 2 after fallback window", async () => {
  const srv = await startLocalAuthServer();
  const chrome = await launchHeadlessChrome(`${srv.origin}/login`);
  const tab1 = new CdpClient(chrome.tab1Target.webSocketDebuggerUrl, {
    targetOrigin: srv.origin,
    headed: false,
    saveScreenshots: false,
  });
  let tab2 = null;
  try {
    await tab1.send("Page.enable");
    await tab1.send("Runtime.enable");
    await tab1.waitFor("login email input", `Boolean(document.querySelector('input[name="email"]'))`, 10_000);

    await tab1.eval(`(() => {
      const input = document.querySelector('input[name="email"]');
      input.value = "owner@example.test";
      document.querySelector('button[type="submit"]').click();
      return true;
    })()`);

    await tab1.waitFor(
      "waiting status banner in Tab 1",
      `Boolean(document.querySelector('[data-auth-state="waiting"]'))`,
      10_000,
    );
    assert.equal(srv.capturedEmails.length, 1);
    const verifyUrl = extractVerifyUrl(srv.capturedEmails[0]);

    // Open Tab 2 on about:blank first so closing Tab 1 doesn't exit Chrome, then close Tab 1
    const tab2Target = await chrome.openNewTab("about:blank");
    tab1.disconnect();
    await chrome.closeTarget(chrome.tab1Target.id);
    await sleep(300);

    tab2 = new CdpClient(tab2Target.webSocketDebuggerUrl, {
      targetOrigin: srv.origin,
      headed: false,
      saveScreenshots: false,
    });
    await tab2.send("Page.enable");
    await tab2.send("Runtime.enable");
    await tab2.send("Page.navigate", { url: verifyUrl });

    // Original tab is closed -> after fallback window, Tab 2 claims session and advances to "/"
    await tab2.waitFor(
      "Tab 2 fallback signed-in app root",
      `window.location.pathname === "/" && Boolean(document.getElementById("app-root"))`,
      12_000,
    );

    const meTab2 = await tab2.eval(`fetch("/api/auth/me").then(r => r.json())`);
    assert.equal(meTab2.signed_in, true);
    assert.equal(meTab2.subject, "owner@example.test");
    assert.deepEqual(tab2.exceptions, []);
  } finally {
    if (tab2) tab2.disconnect();
    tab1.disconnect();
    await chrome.cleanup();
    await srv.close();
  }
});
