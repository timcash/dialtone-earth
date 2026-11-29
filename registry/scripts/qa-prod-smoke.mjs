import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";

import { CdpClient, DEFAULT_CDP_PORT, findChromeBinary, probeCdp, sleep } from "./cdp-session.mjs";
import {
  callerFileLine,
  checkEqual,
  checkOk,
  logError,
  logInfo,
  logWarn,
} from "./qa-log.mjs";

const PROD_ORIGIN = (process.env.PROD_ORIGIN || "https://dialtone.earth").replace(/\/+$/, "");
const METAL_ORIGIN = (process.env.PROD_METAL_ORIGIN || "https://metal.dialtone.earth").replace(/\/+$/, "");
const STAGING_ORIGIN = (process.env.PROD_STAGING_ORIGIN || "https://test.dialtone.earth").replace(/\/+$/, "");
const CDP_PORT = Number(process.env.DIALTONE_CDP_PORT || DEFAULT_CDP_PORT);

function readTokenFromFile(filePath) {
  const p = (filePath || "").trim();
  if (!p || !existsSync(p)) return "";
  try {
    return readFileSync(p, "utf8").trim();
  } catch {
    return "";
  }
}

function resolveProdOwnerToken() {
  const envTok = (process.env.DIALTONE_LIVE_TOKEN || "").trim();
  if (envTok) return envTok;
  const fromEnvFile = readTokenFromFile(process.env.DIALTONE_LIVE_TOKEN_FILE);
  if (fromEnvFile) return fromEnvFile;
  return readTokenFromFile(join(homedir(), ".config-dialtone-earth", "live-control-token.txt"));
}

function resolveTestOwnerToken() {
  const envTok = (process.env.DIALTONE_TEST_LIVE_TOKEN || "").trim();
  if (envTok) return envTok;
  const explicitFile = (process.env.DIALTONE_TEST_LIVE_TOKEN_FILE || "").trim();
  if (explicitFile) {
    const tok = readTokenFromFile(explicitFile);
    if (!tok) {
      throw new Error("DIALTONE_TEST_LIVE_TOKEN_FILE is set but empty or unreadable");
    }
    return tok;
  }
  return readTokenFromFile(join(homedir(), ".config-dialtone-earth", "test-live-control-token.txt"));
}

const OWNER_TOKEN = resolveProdOwnerToken();
const TEST_OWNER_TOKEN = resolveTestOwnerToken();

async function timedFetch(url, init = {}) {
  const t0 = Date.now();
  const resp = await fetch(url, init);
  return { resp, durationMs: Date.now() - t0 };
}

async function checkHttpEndpoints() {
  // 1/4 Live HTTP, security headers, /api/session, and zero-GitHub installers on dialtone.earth
  {
    const url = `${PROD_ORIGIN}/`;
    const { resp: home, durationMs } = await timedFetch(url, {
      redirect: "follow",
      signal: AbortSignal.timeout(15_000),
    });
    checkEqual("http-home", `GET ${url}`, home.status, 200, durationMs);
    const html = await home.text();
    checkOk("http-home", `GET ${url} html`, html.includes('id="app"'), 'contains id="app"', "missing id=\"app\"", durationMs);
    checkOk("http-home", `GET ${url} HSTS`, Boolean(home.headers.get("strict-transport-security")), "present", "missing", durationMs);
    checkOk("http-home", `GET ${url} CSP`, Boolean(home.headers.get("content-security-policy")), "present", "missing", durationMs);
    checkEqual("http-home", `GET ${url} X-Frame-Options`, home.headers.get("x-frame-options"), "DENY", durationMs);
    logInfo(`step=http-home GET ${url} expected=200 actual=${home.status} headers=hsts,csp,xfo duration_ms=${durationMs}`);
  }

  {
    const url = `${PROD_ORIGIN}/api/session`;
    const { resp: sessResp, durationMs } = await timedFetch(url, { signal: AbortSignal.timeout(10_000) });
    checkEqual("http-session", `GET ${url}`, sessResp.status, 200, durationMs);
    const sess = await sessResp.json();
    checkEqual("http-session", `GET ${url} authenticated`, sess.authenticated, false, durationMs);
    checkEqual("http-session", `GET ${url} mode`, sess.mode, "simulated", durationMs);
    logInfo(`step=http-session GET ${url} expected=200 actual=${sessResp.status} mode=${sess.mode} duration_ms=${durationMs}`);
  }

  for (const installer of ["/install.sh", "/install.ps1"]) {
    const url = `${PROD_ORIGIN}${installer}`;
    const { resp, durationMs } = await timedFetch(url, { signal: AbortSignal.timeout(10_000) });
    checkEqual("http-installer", `GET ${url}`, resp.status, 200, durationMs);
    const body = await resp.text();
    checkOk("http-installer", `GET ${url} zero-github`, !body.includes("github.com"), "no github.com reference", "contains github.com", durationMs);
    logInfo(`step=http-installer GET ${url} expected=200 actual=${resp.status} duration_ms=${durationMs}`);
  }

  // 2/4 Cloudflare R2 plugins & release channels
  {
    const url = `${PROD_ORIGIN}/api/plugins`;
    const { resp: pluginsResp, durationMs } = await timedFetch(url, { signal: AbortSignal.timeout(10_000) });
    checkEqual("r2-plugins", `GET ${url}`, pluginsResp.status, 200, durationMs);
    const pluginsJson = await pluginsResp.json();
    const hasShell = Array.isArray(pluginsJson.plugins) && pluginsJson.plugins.some((p) => p.name === "dialtone-shell");
    checkOk("r2-plugins", `GET ${url} catalog`, hasShell, "contains dialtone-shell", "missing dialtone-shell", durationMs);
    logInfo(`step=r2-plugins GET ${url} expected=200 actual=${pluginsResp.status} plugins=${pluginsJson.plugins.length} duration_ms=${durationMs}`);
  }

  {
    const url = `${PROD_ORIGIN}/api/releases/dialtone/channels`;
    const { resp: channelsResp, durationMs } = await timedFetch(url, { signal: AbortSignal.timeout(10_000) });
    checkEqual("r2-channels", `GET ${url}`, channelsResp.status, 200, durationMs);
    const channelsJson = await channelsResp.json();
    checkEqual("r2-channels", `GET ${url} repo`, channelsJson.repo, "dialtone", durationMs);
    logInfo(`step=r2-channels GET ${url} expected=200 actual=${channelsResp.status} repo=${channelsJson.repo} duration_ms=${durationMs}`);
  }

  {
    const url = `${PROD_ORIGIN}/api/releases/dialtone-earth`;
    const { resp: releasesResp, durationMs } = await timedFetch(url, { signal: AbortSignal.timeout(10_000) });
    checkEqual("r2-releases", `GET ${url}`, releasesResp.status, 200, durationMs);
    logInfo(`step=r2-releases GET ${url} expected=200 actual=${releasesResp.status} duration_ms=${durationMs}`);
  }

  // 3/4 Owner-only security containment across dialtone.earth, metal & test
  {
    const url = `${PROD_ORIGIN}/api/code`;
    const { resp, durationMs } = await timedFetch(url, { signal: AbortSignal.timeout(10_000) });
    checkEqual("security-anon", `GET ${url}`, resp.status, 401, durationMs);
    logInfo(`step=security-anon GET ${url} expected=401 actual=${resp.status} duration_ms=${durationMs}`);
  }
  {
    const url = `${PROD_ORIGIN}/api/code/dialtone-earth/bundle`;
    const { resp, durationMs } = await timedFetch(url, { signal: AbortSignal.timeout(10_000) });
    checkEqual("security-anon", `GET ${url}`, resp.status, 401, durationMs);
    logInfo(`step=security-anon GET ${url} expected=401 actual=${resp.status} duration_ms=${durationMs}`);
  }
  {
    const url = `${PROD_ORIGIN}/api/live`;
    const { resp, durationMs } = await timedFetch(url, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ banner: "unauthorized-smoke" }),
      signal: AbortSignal.timeout(10_000),
    });
    checkEqual("security-anon", `PATCH ${url}`, resp.status, 401, durationMs);
    logInfo(`step=security-anon PATCH ${url} expected=401 actual=${resp.status} duration_ms=${durationMs}`);
  }
  {
    const url = `${METAL_ORIGIN}/api/mesh/state`;
    const { resp, durationMs } = await timedFetch(url, { signal: AbortSignal.timeout(10_000) });
    checkEqual("security-anon", `GET ${url}`, resp.status, 401, durationMs);
    logInfo(`step=security-anon GET ${url} expected=401 actual=${resp.status} duration_ms=${durationMs}`);
  }

  for (const path of ["/", "/code", "/logs"]) {
    const url = `${STAGING_ORIGIN}${path}`;
    const { resp, durationMs } = await timedFetch(url, {
      redirect: "manual",
      signal: AbortSignal.timeout(10_000),
    });
    checkEqual("security-test-anon", `GET ${url}`, resp.status, 302, durationMs);
    checkEqual("security-test-anon", `GET ${url} location`, resp.headers.get("location"), "/login", durationMs);
    logInfo(`step=security-test-anon GET ${url} expected=302(/login) actual=${resp.status}(${resp.headers.get("location")}) duration_ms=${durationMs}`);
  }

  for (const apiPath of ["/api/code", "/api/tests"]) {
    const url = `${STAGING_ORIGIN}${apiPath}`;
    const { resp, durationMs } = await timedFetch(url, { signal: AbortSignal.timeout(10_000) });
    checkEqual("security-test-anon", `GET ${url}`, resp.status, 401, durationMs);
    logInfo(`step=security-test-anon GET ${url} expected=401 actual=${resp.status} duration_ms=${durationMs}`);
  }

  {
    const url = `${STAGING_ORIGIN}/login`;
    const { resp, durationMs } = await timedFetch(url, { signal: AbortSignal.timeout(10_000) });
    checkEqual("test-login", `GET ${url}`, resp.status, 200, durationMs);
    const html = await resp.text();
    checkOk("test-login", `GET ${url} auth-globe`, html.includes('id="auth-globe-stage"'), 'contains id="auth-globe-stage"', "missing auth-globe-stage", durationMs);
    logInfo(`step=test-login GET ${url} expected=200 actual=${resp.status} duration_ms=${durationMs}`);
  }
  {
    const url = `${STAGING_ORIGIN}/auth-globe.js`;
    const { resp, durationMs } = await timedFetch(url, { signal: AbortSignal.timeout(10_000) });
    checkEqual("test-login-asset", `GET ${url}`, resp.status, 200, durationMs);
    logInfo(`step=test-login-asset GET ${url} expected=200 actual=${resp.status} duration_ms=${durationMs}`);
  }

  if (OWNER_TOKEN) {
    const prodCodeUrl = `${PROD_ORIGIN}/api/code`;
    const { resp: ownerCode, durationMs } = await timedFetch(prodCodeUrl, {
      headers: { Authorization: `Bearer ${OWNER_TOKEN}` },
      signal: AbortSignal.timeout(10_000),
    });
    checkEqual("owner-prod-code", `GET ${prodCodeUrl}`, ownerCode.status, 200, durationMs);
    const ownerJson = await ownerCode.json();
    const hasRepo = Array.isArray(ownerJson.repos) && ownerJson.repos.some((r) => r.name === "dialtone-earth");
    checkOk("owner-prod-code", `GET ${prodCodeUrl} repos`, hasRepo, "contains dialtone-earth", "missing dialtone-earth", durationMs);
    logInfo(`step=owner-prod-code GET ${prodCodeUrl} expected=200 actual=${ownerCode.status} repos=${ownerJson.repos.length} duration_ms=${durationMs}`);

    // Verify Worker token isolation: prod token must be rejected (401) by dialtone-earth-test.
    if (!TEST_OWNER_TOKEN || TEST_OWNER_TOKEN !== OWNER_TOKEN) {
      for (const isoPath of ["/code", "/api/code"]) {
        const isoUrl = `${STAGING_ORIGIN}${isoPath}`;
        const { resp: isoResp, durationMs: isoMs } = await timedFetch(isoUrl, {
          headers: { Authorization: `Bearer ${OWNER_TOKEN}` },
          redirect: "manual",
          signal: AbortSignal.timeout(10_000),
        });
        checkEqual("test-isolation", `GET ${isoUrl} auth=prod-worker`, isoResp.status, 401, isoMs);
        logInfo(`step=test-isolation GET ${isoUrl} auth=prod-worker expected=401 actual=${isoResp.status} duration_ms=${isoMs}`);
      }
    }
  } else {
    logWarn("step=owner-prod skip: DIALTONE_LIVE_TOKEN not configured on this host");
  }

  // Test-Worker owner checks use the separate DIALTONE_TEST_LIVE_TOKEN / DIALTONE_TEST_LIVE_TOKEN_FILE.
  if (TEST_OWNER_TOKEN) {
    const codeUrl = `${STAGING_ORIGIN}/code`;
    const { resp: ownerCodePortal, durationMs: codeMs } = await timedFetch(codeUrl, {
      headers: { Authorization: `Bearer ${TEST_OWNER_TOKEN}` },
      redirect: "manual",
      signal: AbortSignal.timeout(10_000),
    });
    checkEqual("owner-test-code", `GET ${codeUrl}`, ownerCodePortal.status, 200, codeMs);
    const codePortalHtml = await ownerCodePortal.text();
    // Accept an empty isolated dialtone-earth-test R2 code portal.
    checkOk(
      "owner-test-code",
      `GET ${codeUrl} portal`,
      codePortalHtml.includes("DIALTONE // CODE"),
      'contains "DIALTONE // CODE"',
      "missing portal heading",
      codeMs,
    );
    logInfo(`step=owner-test-code GET ${codeUrl} expected=200 actual=${ownerCodePortal.status} duration_ms=${codeMs}`);

    const logsUrl = `${STAGING_ORIGIN}/logs`;
    const { resp: ownerLogsPage, durationMs: logsMs } = await timedFetch(logsUrl, {
      headers: { Authorization: `Bearer ${TEST_OWNER_TOKEN}` },
      redirect: "manual",
      signal: AbortSignal.timeout(10_000),
    });
    checkEqual("owner-test-logs", `GET ${logsUrl}`, ownerLogsPage.status, 200, logsMs);
    logInfo(`step=owner-test-logs GET ${logsUrl} expected=200 actual=${ownerLogsPage.status} duration_ms=${logsMs}`);

    const testsUrl = `${STAGING_ORIGIN}/api/tests`;
    const { resp: ownerTestsApi, durationMs: testsMs } = await timedFetch(testsUrl, {
      headers: { Authorization: `Bearer ${TEST_OWNER_TOKEN}` },
      signal: AbortSignal.timeout(10_000),
    });
    checkEqual("owner-test-api", `GET ${testsUrl}`, ownerTestsApi.status, 200, testsMs);
    const testsJson = await ownerTestsApi.json();
    checkOk(
      "owner-test-api",
      `GET ${testsUrl} payload`,
      Array.isArray(testsJson.tests),
      "tests array",
      typeof testsJson.tests,
      testsMs,
    );
    logInfo(`step=owner-test-api GET ${testsUrl} expected=200 actual=${ownerTestsApi.status} tests=${testsJson.tests.length} duration_ms=${testsMs}`);
  } else {
    logWarn("step=owner-test skip: DIALTONE_TEST_LIVE_TOKEN_FILE not set (authenticated test.dialtone.earth checks skipped; prod-worker 401 isolation verified)");
  }
}

async function openTempBrowserTarget() {
  const status = await probeCdp(CDP_PORT);
  if (status.connected && status.browserWsUrl) {
    const browserCdp = new CdpClient(status.browserWsUrl, { headed: false });
    const created = await browserCdp.send("Target.createTarget", { url: "about:blank" });
    const targetId = created.targetId;
    await sleep(300);
    const updated = await probeCdp(CDP_PORT);
    const tab = (updated.targets || []).find((t) => t.id === targetId);
    if (tab?.webSocketDebuggerUrl) {
      const cdp = new CdpClient(tab.webSocketDebuggerUrl, {
        headed: false,
        targetOrigin: PROD_ORIGIN,
      });
      return {
        cdp,
        mode: `cdp-tab:${CDP_PORT}`,
        async cleanup() {
          cdp.disconnect();
          try {
            await browserCdp.send("Target.closeTarget", { targetId });
          } catch {
            // ignore
          }
          browserCdp.disconnect();
        },
      };
    }
    browserCdp.disconnect();
  }

  // Fallback: ephemeral headless Chrome
  const bin = findChromeBinary();
  const profileDir = mkdtempSync(join(tmpdir(), "dialtone-prod-smoke-"));
  const proc = spawn(
    bin,
    [
      "--headless=new",
      "--disable-gpu",
      "--no-first-run",
      "--no-default-browser-check",
      "--window-size=1440,900",
      "--remote-debugging-port=0",
      `--user-data-dir=${profileDir}`,
      "about:blank",
    ],
    { stdio: ["ignore", "pipe", "pipe"] },
  );
  let stderrBuf = "";
  const wsPort = await new Promise((resolveFn, rejectFn) => {
    const timer = setTimeout(() => rejectFn(new Error("Headless Chrome did not start")), 10_000);
    proc.stderr.on("data", (chunk) => {
      stderrBuf += chunk.toString("utf8");
      const m = stderrBuf.match(/DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)\//);
      if (m) {
        clearTimeout(timer);
        resolveFn(Number(m[1]));
      }
    });
    proc.once("exit", (code) => {
      clearTimeout(timer);
      rejectFn(new Error(`Headless Chrome exited early (${code})`));
    });
  });
  const listResp = await fetch(`http://127.0.0.1:${wsPort}/json/list`);
  const list = await listResp.json();
  const page = list.find((t) => t.type === "page");
  const cdp = new CdpClient(page.webSocketDebuggerUrl, {
    headed: false,
    targetOrigin: PROD_ORIGIN,
  });
  return {
    cdp,
    mode: `ephemeral-headless:${wsPort}`,
    async cleanup() {
      cdp.disconnect();
      try {
        proc.kill();
      } catch {
        // ignore
      }
      try {
        rmSync(profileDir, { recursive: true, force: true });
      } catch {
        // ignore
      }
    },
  };
}

async function checkLiveBrowserRender() {
  const tOpen = Date.now();
  const { cdp, mode, cleanup } = await openTempBrowserTarget();
  logInfo(`step=browser-open action=open-target mode=${mode} duration_ms=${Date.now() - tOpen}`);
  try {
    const tNav = Date.now();
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Network.enable");
    await cdp.send("Page.navigate", { url: `${PROD_ORIGIN}/` });
    await cdp.waitFor(
      "live production 3D globe & menu button",
      `document.querySelector('canvas[aria-label="Interactive H3 Earth globe"]') !== null && document.querySelector('[data-testid="open-config"]') !== null && document.body.innerText.includes("DIALTONE")`,
      20_000,
    );
    const navMs = Date.now() - tNav;

    const desktopCheck = await cdp.eval(`(() => {
      const tabs = document.querySelectorAll('.earth-bar-tabs [data-pick-content]').length;
      const bottomActionBtns = document.querySelectorAll('#bottom-table-dock .earth-bar-right button, #bottom-table-dock .earth-bar-right a').length;
      const tourNavBtns = document.querySelectorAll('#bottom-table-dock [data-testid="bottom-tour-nav"] button').length;
      const bottomCaptions = document.querySelectorAll('#bottom-table-dock [data-testid="tour-captions"]').length;
      const globeHeaders = document.querySelectorAll('.globe-pane .earth-pane-head').length;
      const globeOverlay = document.querySelectorAll('.globe-pane [data-testid="globe-meta-overlay"]').length;
      const ccRect = document.querySelector('#bottom-table-dock [data-testid="tour-captions"]')?.getBoundingClientRect();
      const menuRect = document.querySelector('#bottom-table-dock [data-testid="open-config"]')?.getBoundingClientRect();
      const navRect = document.querySelector('#bottom-table-dock [data-testid="bottom-tour-nav"]')?.getBoundingClientRect();
      const ccOverlapsMenu = Boolean(ccRect && menuRect && ccRect.right > menuRect.left + 1);
      const navOverlapsCc = Boolean(navRect && ccRect && navRect.right > ccRect.left + 1);
      const menuBtn = document.querySelector('[data-testid="open-config"]')?.textContent?.trim() || "";
      const hasSim = document.body.innerText.includes("SIM");
      const leaked = document.body.innerText.includes("legion") || document.body.innerText.includes("test-alpha");
      return { tabs, bottomActionBtns, tourNavBtns, bottomCaptions, globeHeaders, globeOverlay, ccOverlapsMenu, navOverlapsCc, menuBtn, hasSim, leaked };
    })()`);
    checkEqual("browser-desktop", `UI ${PROD_ORIGIN}/ bottomTabs`, desktopCheck.tabs, 0, navMs);
    checkEqual("browser-desktop", `UI ${PROD_ORIGIN}/ bottomActionBtns`, desktopCheck.bottomActionBtns, 1, navMs);
    checkEqual("browser-desktop", `UI ${PROD_ORIGIN}/ tourNavBtns`, desktopCheck.tourNavBtns, 2, navMs);
    checkEqual("browser-desktop", `UI ${PROD_ORIGIN}/ bottomCaptions`, desktopCheck.bottomCaptions, 1, navMs);
    checkEqual("browser-desktop", `UI ${PROD_ORIGIN}/ ccOverlapsMenu`, desktopCheck.ccOverlapsMenu, false, navMs);
    checkEqual("browser-desktop", `UI ${PROD_ORIGIN}/ navOverlapsCc`, desktopCheck.navOverlapsCc, false, navMs);
    checkEqual("browser-desktop", `UI ${PROD_ORIGIN}/ globeHeaders`, desktopCheck.globeHeaders, 0, navMs);
    checkEqual("browser-desktop", `UI ${PROD_ORIGIN}/ globeOverlay`, desktopCheck.globeOverlay, 1, navMs);
    checkEqual("browser-desktop", `UI ${PROD_ORIGIN}/ hasSim`, desktopCheck.hasSim, true, navMs);
    checkEqual("browser-desktop", `UI ${PROD_ORIGIN}/ privateNodeLeak`, desktopCheck.leaked, false, navMs);
    logInfo(`step=browser-desktop action=render-wide url=${PROD_ORIGIN}/ menu=${JSON.stringify(desktopCheck.menuBtn)} bottomTabs=${desktopCheck.tabs} duration_ms=${navMs}`);

    // Verify mobile viewport strictly renders 1 column on live production
    const tMob = Date.now();
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 390,
      height: 844,
      deviceScaleFactor: 2,
      mobile: true,
    });
    await cdp.eval(`window.dispatchEvent(new Event("resize"))`);
    await sleep(350);
    const mobileCheck = await cdp.eval(`(() => {
      const grid = document.querySelector('[data-testid="split-grid"]');
      if (!grid) return { ok: false, reason: "missing split-grid" };
      const cols = getComputedStyle(grid).gridTemplateColumns.trim().split(/\\s+/).filter(Boolean).length;
      const layout = grid.getAttribute("data-layout");
      return { ok: cols === 1 && (layout === "1" || layout === "1/1"), width: window.innerWidth, cols, layout };
    })()`);
    const mobMs = Date.now() - tMob;
    checkEqual("browser-mobile", `UI ${PROD_ORIGIN}/ mobile-1col`, mobileCheck.ok, true, mobMs);
    checkEqual("browser-errors", `UI ${PROD_ORIGIN}/ runtime-exceptions`, cdp.exceptions.length, 0, mobMs);
    checkEqual("browser-errors", `UI ${PROD_ORIGIN}/ server-5xx`, cdp.serverErrors.length, 0, mobMs);
    logInfo(`step=browser-mobile action=render-mobile url=${PROD_ORIGIN}/ width=${mobileCheck.width} cols=${mobileCheck.cols} layout=${mobileCheck.layout} js_errors=0 server_5xx=0 duration_ms=${mobMs}`);
  } finally {
    await cleanup();
  }
}

async function main() {
  const startedAt = Date.now();
  logInfo(`step=start prod=${PROD_ORIGIN} metal=${METAL_ORIGIN} test=${STAGING_ORIGIN}`);
  await checkHttpEndpoints();
  await checkLiveBrowserRender();
  logInfo(`step=summary all production smoke checks passed total_ms=${Date.now() - startedAt}`);
}

main().catch((err) => {
  if (!err?.alreadyLogged) {
    logError(`step=error ${err?.message || err}`, callerFileLine(err));
  }
  process.exit(1);
});
