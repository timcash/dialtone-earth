import { execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join, resolve } from "node:path";

import {
  CdpClient,
  DEFAULT_CDP_PORT,
  DEFAULT_DASHBOARD_URL,
  DEFAULT_TARGET_ORIGIN,
  connectAppSession,
  findChromeBinary,
  findDialtoneBinary,
  tryReadLatestMagicLinkUrl,
  runDialtone,
  sleep,
} from "./cdp-session.mjs";
import {
  SKIP_EXIT_CODE,
  SkipTestError,
  callerFileLine,
  checkEqual,
  checkOk,
  logError,
  logInfo,
  logWarn,
} from "./qa-log.mjs";

const RAW_ARGS = process.argv.slice(2);
const ARGS = new Set(RAW_ARGS);
function argValue(flagName) {
  const idx = RAW_ARGS.indexOf(flagName);
  return idx >= 0 && idx + 1 < RAW_ARGS.length ? RAW_ARGS[idx + 1] : null;
}

const STEP = argValue("--step") || process.env.QA_STEP || "all";
const DEMO = ARGS.has("--demo") || process.env.QA_DEMO === "1";
const REUSE_CDP =
  ARGS.has("--reuse") ||
  process.env.DIALTONE_CDP_REUSE === "1" ||
  STEP !== "all";
const HEADED =
  REUSE_CDP ||
  DEMO ||
  ARGS.has("--headed") ||
  process.env.QA_HEADED === "1" ||
  process.env.DIALTONE_BROWSER_HEADED === "1";
const OPEN_DEVTOOLS =
  ARGS.has("--devtools") || process.env.QA_DEVTOOLS === "1";
const KEEP_SIGNED_IN =
  ARGS.has("--keep-signed-in") || process.env.QA_KEEP_SIGNED_IN === "1";
const CDP_PORT = Number(argValue("--cdp-port") || process.env.DIALTONE_CDP_PORT || DEFAULT_CDP_PORT);
const DASHBOARD_URL = argValue("--dashboard") || process.env.DIALTONE_DASHBOARD_URL || DEFAULT_DASHBOARD_URL;
const STEP_MS = Number(
  process.env.QA_STEP_MS ?? (DEMO ? 1_400 : HEADED ? 600 : 0),
);
const KEEP_OPEN_MS = Number(
  process.env.QA_KEEP_OPEN_MS ?? (DEMO ? 2_500 : HEADED ? 800 : 0),
);

const TARGET_ORIGIN = (
  argValue("--origin") || process.env.QA_ORIGIN || DEFAULT_TARGET_ORIGIN
).replace(/\/+$/, "");
const IS_STAGING_TEST =
  TARGET_ORIGIN.startsWith("http://127.0.0.1:") ||
  TARGET_ORIGIN.startsWith("http://localhost:") ||
  TARGET_ORIGIN.includes("test-channel");
const NETWORK_LABEL = IS_STAGING_TEST ? "test" : "metal";
const PRIMARY_NODE = IS_STAGING_TEST ? "test-alpha" : "legion";
const PEER_NODE = IS_STAGING_TEST ? "test-beta" : "vm-us";
const CAMERA_TARGET_NODE = IS_STAGING_TEST ? "test-beta" : "vm-asia";
const DIALTONE_LISTEN_ARG = IS_STAGING_TEST ? ["--listen", "127.0.0.1:8798"] : [];
const DIALTONE_ENV = IS_STAGING_TEST
  ? { DIALTONE_STATE_DIR: process.env.DIALTONE_TEST_STATE_DIR || join(homedir(), ".dialtone-test-alpha") }
  : null;
const QA_EMAIL = (
  process.env.QA_EMAIL ||
  (IS_STAGING_TEST ? "timcash@gmail.com" : "test@dialtone.earth")
)
  .trim()
  .toLowerCase();
const POLL_TIMEOUT_MS = Number(process.env.QA_POLL_TIMEOUT_MS || 45_000);
const SAVE_SCREENSHOTS = process.env.QA_SCREENSHOTS !== "0";
const SCREENSHOT_DIR = resolve(
  process.env.QA_SCREENSHOT_DIR || join(process.cwd(), "..", "logs", "live-demo-frames"),
);

function hasGmailCli() {
  const gmailCmd = process.env.QA_GMAIL_CMD || "gmail";
  try {
    const finder = process.platform === "win32" ? "where.exe" : "which";
    execFileSync(finder, [gmailCmd], {
      stdio: "ignore",
      timeout: 3_000,
    });
    return true;
  } catch {
    return false;
  }
}

function tryAgentSiteLogin(targetOrigin, wsPort) {
  let host = "";
  try {
    host = new URL(targetOrigin).hostname;
  } catch {
    return { ok: false, reason: "invalid target origin" };
  }
  const authCmd = process.env.QA_AUTH_CMD || "auth";
  const cdpUrl = `http://127.0.0.1:${wsPort}`;
  try {
    const out = execFileSync(
      authCmd,
      ["site", "login", "--site", host, "--cdp", cdpUrl, "--json"],
      {
        encoding: "utf8",
        timeout: 15_000,
        stdio: ["ignore", "pipe", "pipe"],
      },
    );
    const parsed = JSON.parse(String(out || "{}").trim() || "{}");
    const ok = Boolean(
      parsed.status === "signed_in" ||
        parsed.ok ||
        parsed.signed_in ||
        parsed.authenticated,
    );
    if (!ok) {
      return { ok: false, reason: String(parsed.error || "agent login returned not signed in") };
    }
    return {
      ok: true,
      host,
      via: String(parsed.via || "agent"),
      subject: String(parsed.subject || "").trim().toLowerCase(),
      node: String(parsed.node || "").trim(),
    };
  } catch (err) {
    const detail = String(err?.stderr || err?.message || err).trim().split(/\r?\n/)[0] || "auth CLI unavailable";
    return { ok: false, reason: detail };
  }
}

async function openBrowser() {
  if (REUSE_CDP) {
    const session = await connectAppSession({
      port: CDP_PORT,
      targetOrigin: TARGET_ORIGIN,
      dashboardUrl: DASHBOARD_URL,
      headless: !HEADED,
      stepMs: STEP_MS,
      saveScreenshots: SAVE_SCREENSHOTS,
      screenshotDir: SCREENSHOT_DIR,
    });
    return {
      cdp: session.cdp,
      wsPort: session.port,
      reused: session.reused,
      cleanup() {
        // Persistent mode: only disconnect the CDP WebSocket so Chrome stays open!
        session.cdp.disconnect();
      },
    };
  }

  // Legacy ephemeral Chrome launch (standalone headless CI)
  const bin = findChromeBinary();
  const profileDir = mkdtempSync(join(tmpdir(), "dialtone-earth-cdp-"));
  const flags = [
    ...(HEADED ? ["--new-window", "--window-position=60,30"] : ["--headless=new", "--disable-gpu"]),
    ...(HEADED && OPEN_DEVTOOLS ? ["--auto-open-devtools-for-tabs"] : []),
    "--no-first-run",
    "--no-default-browser-check",
    "--window-size=1440,980",
    "--remote-debugging-port=0",
    `--user-data-dir=${profileDir}`,
    "about:blank",
  ];
  const proc = spawn(bin, flags, { stdio: ["ignore", "pipe", "pipe"] });

  let stderrBuf = "";
  const wsPort = await new Promise((resolveFn, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`Chrome DevTools did not start within 10s: ${stderrBuf}`));
    }, 10_000);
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
      reject(new Error(`Chrome exited early with code ${code}: ${stderrBuf}`));
    });
  });

  const targetsResp = await fetch(`http://127.0.0.1:${wsPort}/json/list`);
  const targets = await targetsResp.json();
  const pageTarget = targets.find((t) => t.type === "page" && t.webSocketDebuggerUrl);
  checkOk("browser-open", "CDP page target", Boolean(pageTarget), "page target present", "none found");

  const cdp = new CdpClient(pageTarget.webSocketDebuggerUrl, {
    targetOrigin: TARGET_ORIGIN,
    headed: HEADED,
    stepMs: STEP_MS,
    saveScreenshots: SAVE_SCREENSHOTS,
    screenshotDir: SCREENSHOT_DIR,
  });
  await cdp.send("Page.enable");
  await cdp.send("Runtime.enable");
  await cdp.send("Network.enable");
  if (HEADED) {
    await cdp.send("Page.bringToFront");
  }
  return {
    cdp,
    wsPort,
    reused: false,
    cleanup() {
      cdp.disconnect();
      try {
        proc.kill();
      } catch {
        // ignore
      }
      try {
        rmSync(profileDir, { recursive: true, force: true });
      } catch {
        // ignore brief Windows lock
      }
    },
  };
}

async function isSignedInLive(cdp) {
  try {
    return await cdp.eval(`(() => {
      if (!location.href.startsWith(${JSON.stringify(TARGET_ORIGIN)})) return false;
      const t = document.body?.innerText || "";
      return location.pathname === "/" &&
        t.includes("LIVE") &&
        t.includes(${JSON.stringify(NETWORK_LABEL)}) &&
        document.querySelector('[data-testid="live-badge"]') !== null;
    })()`);
  } catch {
    return false;
  }
}

async function getAuthMe(cdp) {
  try {
    return await cdp.eval(`(async () => {
      try {
        const r = await fetch("/api/auth/me", { cache: "no-store" });
        if (!r.ok) return { signed_in: false, status: r.status };
        const d = await r.json();
        return {
          signed_in: Boolean(d && d.signed_in),
          subject: typeof d?.subject === "string" ? d.subject.trim().toLowerCase() : "",
          via: typeof d?.via === "string" ? d.via : "",
          status: r.status,
        };
      } catch {
        return { signed_in: false, status: 0 };
      }
    })()`);
  } catch {
    return { signed_in: false, status: 0 };
  }
}

async function probeMeshOriginStatus(cdp) {
  try {
    return await cdp.eval(`(async () => {
      try {
        const r = await fetch("/api/mesh/state", { cache: "no-store" });
        return r.status;
      } catch {
        return 0;
      }
    })()`);
  } catch {
    return 0;
  }
}

async function getSignedInEmail(cdp) {
  const me = await getAuthMe(cdp);
  if (me?.signed_in && me.subject) return me.subject;
  return QA_EMAIL;
}

async function dismissOverlays(cdp) {
  try {
    await cdp.eval(`(() => {
      const cfgDone = document.querySelector('#config-page:not([hidden]) [data-testid="config-done"]');
      if (cfgDone) cfgDone.click();
      const camDone = document.querySelector('#camera-page:not([hidden]) [data-testid="camera-done"]');
      if (camDone) camDone.click();
      return true;
    })()`);
  } catch {
    // ignore
  }
}

async function waitForHydratedLiveApp(cdp) {
  await cdp.waitFor(
    `authenticated LIVE ${NETWORK_LABEL} mode with real nodes`,
    `location.pathname === "/" && document.body.innerText.includes("LIVE") && document.body.innerText.includes(${JSON.stringify(NETWORK_LABEL)}) && document.querySelector('[data-testid="live-badge"]') !== null && (document.body.innerText.includes(${JSON.stringify(PRIMARY_NODE)}) || document.body.innerText.includes(${JSON.stringify(PEER_NODE)}))`,
    20_000,
  );
  const liveDomText = await cdp.eval(`document.body.innerText`);
  checkOk(
    "02-live-hydrated",
    `UI ${TARGET_ORIGIN}/ sim-isolation`,
    !liveDomText.includes("sim-atlas"),
    "no sim-atlas in live mode",
    "sim-atlas visible",
  );
  if (cdp.mirror) {
    try {
      await cdp.mirror.send("Page.navigate", { url: `${TARGET_ORIGIN}/#mobile-preview` });
    } catch {
      // best-effort mobile live sync
    }
  }
  await cdp.captureFrame("02-live-hydrated");
}

async function performAgentSelfSignIn(cdp, wsPort) {
  const t0 = Date.now();
  await cdp.showBanner("02 GB-43 agent self sign-in");
  const agentRes = tryAgentSiteLogin(TARGET_ORIGIN, wsPort);
  const dur = Date.now() - t0;
  if (!agentRes.ok) {
    logWarn(`step=02-agent-login action=auth-site-login url=${TARGET_ORIGIN}/api/auth/agent-login status=unavailable reason=${agentRes.reason} duration_ms=${dur}`);
    return false;
  }
  logInfo(`step=02-agent-login action=auth-site-login url=${TARGET_ORIGIN}/api/auth/agent-login via=${agentRes.via} status=ok duration_ms=${dur}`);
  const tNav = Date.now();
  await cdp.send("Page.navigate", { url: `${TARGET_ORIGIN}/` });
  await cdp.waitFor(
    "landing page ready after agent login",
    `document.querySelector('[data-testid="live-badge"]') !== null || document.querySelector('[data-testid="simulated-badge"]') !== null`,
    15_000,
  );
  const meshStatus = await probeMeshOriginStatus(cdp);
  if (meshStatus >= 500) {
    throw new SkipTestError(
      `signed in via GB-43 agent-login, but ${TARGET_ORIGIN}/api/mesh/state returned HTTP ${meshStatus} (enrolled mesh origin unavailable)`,
    );
  }
  await waitForHydratedLiveApp(cdp);
  logInfo(`step=02-live-hydrated action=navigate url=${TARGET_ORIGIN}/ mode=LIVE duration_ms=${Date.now() - tNav}`);
  return true;
}

async function performMagicLinkLogin(cdp, wsPort) {
  const tLoginUi = Date.now();
  await cdp.showBanner("02 Sign-in page check");
  const onTarget = await cdp.eval(`location.href.startsWith(${JSON.stringify(TARGET_ORIGIN)})`);
  if (!onTarget) {
    await cdp.send("Page.navigate", { url: `${TARGET_ORIGIN}/` });
    await cdp.waitFor(
      "target origin loaded",
      `location.href.startsWith(${JSON.stringify(TARGET_ORIGIN)})`,
      15_000,
    );
  }
  // If Chrome already holds a valid session cookie, verify mesh origin reachability
  // before trying to open /login (which redirects signed-in users back to /).
  const existingAuth = await getAuthMe(cdp);
  if (existingAuth.signed_in) {
    const meshStatus = await probeMeshOriginStatus(cdp);
    if (meshStatus >= 500) {
      throw new SkipTestError(
        `signed in (${existingAuth.via || "session"}), but ${TARGET_ORIGIN}/api/mesh/state returned HTTP ${meshStatus} (enrolled mesh origin unavailable)`,
      );
    }
    await cdp.send("Page.navigate", { url: `${TARGET_ORIGIN}/` });
    await waitForHydratedLiveApp(cdp);
    return existingAuth.via || "session";
  }
  const alreadyAtLogin = await cdp.eval(`location.pathname === "/login"`);
  if (!alreadyAtLogin) {
    await cdp.openConfigMenu();
    await cdp.click('#config-page:not([hidden]) [href="/login"]', "sign in link");
  }
  await cdp.waitFor(
    "grayscale login email input",
    `location.pathname === "/login" && document.querySelector('input[name="email"]') !== null`,
  );
  logInfo(`step=02-login-page action=open-login url=${TARGET_ORIGIN}/login duration_ms=${Date.now() - tLoginUi}`);

  // Against remote hosts, if no local gmail reader is installed, use GB-43 agent self sign-in
  // (or cleanly skip if unavailable) instead of waiting 2 minutes for manual email click.
  if (!IS_STAGING_TEST && !hasGmailCli()) {
    logInfo("step=02-mail-check action=probe-gmail status=not-on-path fallback=agent-login");
    if (await performAgentSelfSignIn(cdp, wsPort)) {
      return "agent";
    }
    if (process.env.QA_MANUAL_LOGIN !== "1") {
      throw new SkipTestError("no mail reader for magic link on this host and agent-login unavailable");
    }
  }

  await sleep(1_100);
  const tSubmit = Date.now();
  const requestStartedSec = Math.floor(Date.now() / 1000);
  await cdp.typeInto('input[name="email"]', QA_EMAIL);
  await cdp.captureFrame("02-grayscale-login");
  await sleep(Math.min(350, STEP_MS));
  await cdp.click('button[type="submit"]', "Send sign-in link button");
  await cdp.waitFor(
    "magic-link sent confirmation",
    `location.search.includes("sent=1") && document.body.innerText.toLowerCase().includes("check your email")`,
  );
  logInfo(`step=02-magic-link-request action=submit-login-form url=${TARGET_ORIGIN}/login duration_ms=${Date.now() - tSubmit}`);
  await cdp.showBanner("02 Waiting for single-use magic-link email...");

  let verifyUrl = null;
  let lastAuthError = "";
  const tPoll = Date.now();
  let deadline = Date.now() + POLL_TIMEOUT_MS;
  while (Date.now() < deadline) {
    if (await isSignedInLive(cdp)) {
      await cdp.captureFrame("02-live-hydrated");
      return "magic-link";
    }
    if (IS_STAGING_TEST) {
      try {
        const stagingLinkResp = await fetch(`${TARGET_ORIGIN}/api/staging-test/last-magic-link`, {
          cache: "no-store",
        });
        if (stagingLinkResp.ok) {
          const data = await stagingLinkResp.json();
          if (data?.url && String(data.to || "").toLowerCase() === QA_EMAIL) {
            verifyUrl = data.url;
            break;
          }
        }
      } catch {
        // retry shortly
      }
      await sleep(250);
      continue;
    }
    const mailRes = tryReadLatestMagicLinkUrl(requestStartedSec, {
      targetOrigin: TARGET_ORIGIN,
      qaEmail: QA_EMAIL,
    });
    if (mailRes.url) {
      verifyUrl = mailRes.url;
      break;
    }
    if (mailRes.authError) {
      lastAuthError = mailRes.authError.split(/\r?\n/)[0];
      logWarn(`step=02-mail-read action=gmail-read status=error reason=${lastAuthError} fallback=agent-login`);
      if (await performAgentSelfSignIn(cdp, wsPort)) {
        return "agent";
      }
      if (process.env.QA_MANUAL_LOGIN !== "1") {
        throw new SkipTestError("no mail reader for magic link on this host and agent-login unavailable");
      }
      deadline = Math.max(deadline, Date.now() + 120_000);
      await cdp.showBanner("02 Waiting for manual magic-link click in Chrome");
    }
    await sleep(2_500);
  }
  if (!verifyUrl) {
    if (await isSignedInLive(cdp)) {
      await cdp.captureFrame("02-live-hydrated");
      return "magic-link";
    }
    throw new Error(
      `step=02-mail-read url=${TARGET_ORIGIN}/auth/verify expected=magic-link-received actual=timeout${lastAuthError ? `(${lastAuthError})` : ""} duration_ms=${Date.now() - tPoll}`,
    );
  }

  const verifyToken = new URL(verifyUrl).searchParams.get("token") || "";
  const tVerify = Date.now();
  await cdp.send("Page.navigate", { url: verifyUrl });
  await cdp.waitFor(
    "verify confirmation form",
    `document.querySelector('form button[type="submit"]') !== null && document.body.innerText.includes(${JSON.stringify(QA_EMAIL)})`,
  );
  await cdp.showBanner("02 Confirming single-use magic link & testing replay 401");
  await sleep(Math.min(500, STEP_MS));
  await cdp.click('form button[type="submit"]', "Continue sign-in button");
  await waitForHydratedLiveApp(cdp);
  logInfo(`step=02-magic-link-verify action=confirm-verify-form url=${TARGET_ORIGIN}/auth/verify duration_ms=${Date.now() - tVerify}`);

  const tReplay = Date.now();
  const replayResp = await fetch(`${TARGET_ORIGIN}/api/auth/verify`, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
    },
    body: `token=${encodeURIComponent(verifyToken)}`,
  });
  const replayMs = Date.now() - tReplay;
  checkEqual("02-replay-check", `POST ${TARGET_ORIGIN}/api/auth/verify`, replayResp.status, 401, replayMs);
  logInfo(`step=02-replay-check POST ${TARGET_ORIGIN}/api/auth/verify expected=401 actual=${replayResp.status} duration_ms=${replayMs}`);
  return "magic-link";
}

async function ensureSignedIn(cdp, wsPort = CDP_PORT, allowLogin = false) {
  await dismissOverlays(cdp);
  if (await isSignedInLive(cdp)) {
    return true;
  }
  await cdp.send("Page.navigate", { url: `${TARGET_ORIGIN}/` });
  await cdp.waitFor(
    "landing page ready",
    `document.querySelector('[data-testid="live-badge"]') !== null || document.querySelector('[data-testid="simulated-badge"]') !== null`,
    15_000,
  );
  if (await isSignedInLive(cdp)) {
    return true;
  }
  if (!allowLogin) {
    const auth = await getAuthMe(cdp);
    if (auth.signed_in) {
      const meshStatus = await probeMeshOriginStatus(cdp);
      if (meshStatus >= 500) {
        throw new SkipTestError(
          `depends on TestBrowser02 sign-in (enrolled mesh origin returned HTTP ${meshStatus})`,
        );
      }
    }
    throw new SkipTestError("depends on TestBrowser02 sign-in");
  }
  await performMagicLinkLogin(cdp, wsPort);
  return false;
}

function assertNoBrowserErrors(cdp) {
  checkOk(
    "browser-runtime",
    `UI ${TARGET_ORIGIN}/ runtime-exceptions`,
    cdp.exceptions.length === 0,
    "0",
    `${cdp.exceptions.length}(${cdp.exceptions.slice(0, 2).join("; ")})`,
  );
  checkOk(
    "browser-network",
    `UI ${TARGET_ORIGIN}/ server-5xx`,
    cdp.serverErrors.length === 0,
    "0",
    `${cdp.serverErrors.length}(${cdp.serverErrors.slice(0, 3).join("; ")})`,
  );
}

// ---------------------------------------------------------------------------
// Individual Synced Steps (each reconnectable & independently runnable)
// ---------------------------------------------------------------------------

async function step01SignedOut(cdp) {
  const protectedRoutes = [
    "/api/mesh/state",
    "/api/mesh/users",
    "/api/mesh/tests",
    "/api/mesh/shell/sessions",
  ];
  for (const route of protectedRoutes) {
    const url = `${TARGET_ORIGIN}${route}`;
    const t0 = Date.now();
    const resp = await fetch(url);
    const dur = Date.now() - t0;
    checkEqual("01-default-deny", `GET ${url}`, resp.status, 401, dur);
    logInfo(`step=01-default-deny GET ${url} expected=401 actual=${resp.status} duration_ms=${dur}`);
  }

  await dismissOverlays(cdp);
  if (KEEP_SIGNED_IN && process.env.QA_FORCE_RELOGIN !== "1") {
    const onTarget = await cdp.eval(`location.href.startsWith(${JSON.stringify(TARGET_ORIGIN)})`);
    if (!onTarget) {
      await cdp.send("Page.navigate", { url: `${TARGET_ORIGIN}/` });
      await cdp.waitFor(
        `initial ${NETWORK_LABEL} page load`,
        `document.querySelector('[data-testid="live-badge"]') !== null || document.querySelector('[data-testid="simulated-badge"]') !== null`,
        15_000,
      );
    }
  }
  if (KEEP_SIGNED_IN && process.env.QA_FORCE_RELOGIN !== "1" && (await isSignedInLive(cdp))) {
    const tHud = Date.now();
    await cdp.send("Page.reload", { ignoreCache: true });
    await cdp.waitFor(
      `reloaded LIVE ${NETWORK_LABEL} app`,
      `document.body.innerText.includes("LIVE") && document.querySelector('[data-testid="live-badge"]') !== null`,
      15_000,
    );
    if (cdp.mirror) {
      try {
        await cdp.mirror.send("Page.reload", { ignoreCache: true });
      } catch {
        // best-effort mobile reload
      }
    }
    const layoutCheck = await cdp.eval(`(() => {
      const globeHeaders = document.querySelectorAll('.globe-pane .earth-pane-head').length;
      const globeMeta = document.querySelectorAll('.globe-pane [data-testid="globe-meta-overlay"]').length;
      const bottomActionBtns = document.querySelectorAll('#bottom-table-dock .earth-bar-right button, #bottom-table-dock .earth-bar-right a').length;
      const bottomCaptions = document.querySelectorAll('#bottom-table-dock [data-testid="tour-captions"]').length;
      const ccRect = document.querySelector('#bottom-table-dock [data-testid="tour-captions"]')?.getBoundingClientRect();
      const menuRect = document.querySelector('#bottom-table-dock [data-testid="open-config"]')?.getBoundingClientRect();
      const navRect = document.querySelector('#bottom-table-dock [data-testid="bottom-tour-nav"]')?.getBoundingClientRect();
      const ccOverlapsMenu = Boolean(ccRect && menuRect && ccRect.right > menuRect.left + 1);
      const navOverlapsCc = Boolean(navRect && ccRect && navRect.right > ccRect.left + 1);
      return { globeHeaders, globeMeta, bottomActionBtns, bottomCaptions, ccOverlapsMenu, navOverlapsCc };
    })()`);
    const hudMs = Date.now() - tHud;
    checkEqual("01-hud-check", `UI ${TARGET_ORIGIN}/ globeHeaders`, layoutCheck.globeHeaders, 0, hudMs);
    checkEqual("01-hud-check", `UI ${TARGET_ORIGIN}/ globeMeta`, layoutCheck.globeMeta, 1, hudMs);
    checkEqual("01-hud-check", `UI ${TARGET_ORIGIN}/ bottomActionBtns`, layoutCheck.bottomActionBtns, 1, hudMs);
    checkEqual("01-hud-check", `UI ${TARGET_ORIGIN}/ bottomCaptions`, layoutCheck.bottomCaptions, 1, hudMs);
    checkEqual("01-hud-check", `UI ${TARGET_ORIGIN}/ ccOverlapsMenu`, layoutCheck.ccOverlapsMenu, false, hudMs);
    checkEqual("01-hud-check", `UI ${TARGET_ORIGIN}/ navOverlapsCc`, layoutCheck.navOverlapsCc, false, hudMs);

    const tHome = Date.now();
    const anonHome = await fetch(`${TARGET_ORIGIN}/`);
    const homeMs = Date.now() - tHome;
    checkEqual("01-anon-home", `GET ${TARGET_ORIGIN}/`, anonHome.status, 200, homeMs);
    const anonHtml = await anonHome.text();
    checkOk("01-anon-home", `GET ${TARGET_ORIGIN}/ node-leak`, !anonHtml.includes("vm-asia"), "no private node in signed-out HTML", "node leaked", homeMs);
    await cdp.showBanner(`01 Signed-out 401 checks + clean HUD passed (LIVE ${NETWORK_LABEL})`);
    logInfo(`step=01-hud-check action=reload-and-verify-hud url=${TARGET_ORIGIN}/ network=${NETWORK_LABEL} duration_ms=${hudMs}`);
    await sleep(Math.min(400, STEP_MS));
    return;
  }

  const tSim = Date.now();
  const existingSession = (await isSignedInLive(cdp)) || (await getAuthMe(cdp)).signed_in;
  if (existingSession) {
    await cdp.showBanner("01 Signing out existing session to verify SIM containment");
    await cdp.send("Page.navigate", { url: `${TARGET_ORIGIN}/auth/logout` });
    await sleep(300);
    // Clear any 5xx emitted while the previous signed-in page was open before logout.
    cdp.serverErrors.length = 0;
  }
  await cdp.send("Page.navigate", { url: `${TARGET_ORIGIN}/` });
  await cdp.waitFor(
    "signed-out simulated mode with 3D globe",
    `document.body.innerText.includes("SIM") && document.querySelector('[data-testid="simulated-badge"]') !== null && document.querySelector('canvas[aria-label="Interactive H3 Earth globe"]') !== null`,
    15_000,
  );
  await cdp.showBanner("01 Signed-out SIM containment & zoomed-out 3D H3 globe");
  const signedOutText = await cdp.eval(`document.body.innerText`);
  const simMs = Date.now() - tSim;
  checkOk("01-sim-containment", `UI ${TARGET_ORIGIN}/ primary-node-leak`, !signedOutText.includes(PRIMARY_NODE), `no ${NETWORK_LABEL} primary node`, "node leaked", simMs);
  checkOk("01-sim-containment", `UI ${TARGET_ORIGIN}/ peer-node-leak`, !signedOutText.includes(PEER_NODE), `no ${NETWORK_LABEL} peer node`, "peer leaked", simMs);
  await cdp.captureFrame("01-signed-out-sim");
  logInfo(`step=01-sim-containment action=verify-sim-globe url=${TARGET_ORIGIN}/ network=${NETWORK_LABEL} leaks=0 duration_ms=${simMs}`);
  await sleep(STEP_MS);
}

async function step02Login(cdp, wsPort) {
  const t0 = Date.now();
  await dismissOverlays(cdp);
  const alreadyLive = (await isSignedInLive(cdp)) && process.env.QA_FORCE_RELOGIN !== "1";
  if (alreadyLive) {
    await cdp.showBanner(`02 Reusing authenticated LIVE ${NETWORK_LABEL} session in persistent Chrome`);
    const liveDomText = await cdp.eval(`document.body.innerText`);
    const dur = Date.now() - t0;
    checkOk("02-reuse", `UI ${TARGET_ORIGIN}/ sim-isolation`, !liveDomText.includes("sim-atlas"), "no sim-atlas", "sim-atlas visible", dur);
    logInfo(`step=02-reuse action=reuse-live-session url=${TARGET_ORIGIN}/ network=${NETWORK_LABEL} duration_ms=${dur}`);
    await sleep(Math.min(450, STEP_MS));
    return;
  }
  const method = await performMagicLinkLogin(cdp, wsPort);
  await cdp.showBanner(`02 LIVE ${NETWORK_LABEL} mesh hydrated (${method})`);
  logInfo(`step=02-login action=sign-in url=${TARGET_ORIGIN}/ method=${method} network=${NETWORK_LABEL} duration_ms=${Date.now() - t0}`);
  await sleep(STEP_MS);
}

async function step03GlobeAndPaths(cdp, wsPort) {
  await ensureSignedIn(cdp, wsPort);
  const tGlobe = Date.now();
  await cdp.showBanner("03 Query-driven 3D globe: BASE NODES ONLY vs H3+ARCS & LAN/DIR paths");
  const alreadyBaseOnly = await cdp.eval(
    `Boolean(document.querySelector('[data-testid="globe-layer-legend"]')?.textContent?.includes("BASE NODES ONLY"))`,
  );
  if (!alreadyBaseOnly) {
    await cdp.openConfigMenu();
    await cdp.click('#config-page:not([hidden]) [data-testid="cfg-pane-0"]', "pane #1 globe slot");
    await cdp.click('#config-page:not([hidden]) [data-testid="toggle-fullscreen"]', "full button in menu");
  }
  const baseLegend = await cdp.waitFor(
    "globe fullscreen legend BASE NODES ONLY",
    `(() => { const el = document.querySelector('[data-testid="globe-layer-legend"]'); return el && el.textContent.includes("BASE NODES ONLY") ? el.textContent.trim() : null; })()`,
  );
  await cdp.captureFrame("03-globe-base-nodes-only");
  await sleep(Math.min(600, STEP_MS));
  await cdp.openConfigMenu();
  await cdp.click('#config-page:not([hidden]) [data-testid="toggle-fullscreen"]', "split button in menu");
  const queryLegend = await cdp.waitFor(
    "globe split legend with H3 or ARCS",
    `(() => { const el = document.querySelector('[data-testid="globe-layer-legend"]'); return el && (el.textContent.includes("H3:") || el.textContent.includes("ARCS:")) ? el.textContent.trim() : null; })()`,
  );
  await cdp.spotlight('[data-testid="globe-layer-legend"]', "DEMO: Query-Driven H3 + RTT Arcs", 500);
  logInfo(`step=03-globe-toggle action=toggle-fullscreen-split url=${TARGET_ORIGIN}/ base=${JSON.stringify(baseLegend)} split=${JSON.stringify(queryLegend)} duration_ms=${Date.now() - tGlobe}`);

  const tHosts = Date.now();
  await cdp.ensureQueryTab("hosts");
  await cdp.pickBottomTab("hosts", `${NETWORK_LABEL} hosts tab`);
  const hostsText = await cdp.waitFor(
    `live ${NETWORK_LABEL} hosts with LAN/DIR/RLY path badges`,
    `(() => { const t = document.body.innerText; return (t.includes(${JSON.stringify(PRIMARY_NODE)}) && t.includes(${JSON.stringify(PEER_NODE)}) && (t.includes("LAN") || t.includes("DIR") || t.includes("RLY") || t.includes("LOC") || t.includes("LOCAL"))) ? t : null; })()`,
    15_000,
  );
  const hostsMs = Date.now() - tHosts;
  checkOk("03-hosts-table", `UI ${TARGET_ORIGIN}/ hosts-ram`, !hostsText.includes("0.0/0 GB"), "RAM % shown", "0.0/0 GB shown", hostsMs);
  await cdp.spotlight('[data-testid="query-pane-1"]', `DEMO: Live ${NETWORK_LABEL} Fleet RTT + Paths`, 550);
  await cdp.captureFrame("03-live-hosts-rtt");
  logInfo(`step=03-hosts-table action=pick-hosts-tab url=${TARGET_ORIGIN}/ network=${NETWORK_LABEL} duration_ms=${hostsMs}`);
  await sleep(STEP_MS);
}

async function step04ShellRedaction(cdp, wsPort) {
  await ensureSignedIn(cdp, wsPort);
  const dtBin = findDialtoneBinary();
  if (!dtBin) {
    throw new SkipTestError("local dialtone binary not found on host");
  }
  const demoShellSession = `qa-live-${randomBytes(3).toString("hex")}`;
  const synthSecret = "ghp_SYNTHETIC0123456789abcdef0123456789";
  const t0 = Date.now();
  try {
    await cdp.showBanner(`04 Live dialtone-shell (${demoShellSession}) & [REDACTED] check`);
    runDialtone(dtBin, ["shell", "new", demoShellSession, "--node", PRIMARY_NODE, ...DIALTONE_LISTEN_ARG], 20_000, DIALTONE_ENV);
    runDialtone(
      dtBin,
      [
        "shell",
        "send",
        demoShellSession,
        "--node",
        PRIMARY_NODE,
        ...DIALTONE_LISTEN_ARG,
        "--",
        `Write-Output "QA_SHELL_OK token=${synthSecret}"`,
      ],
      20_000,
      DIALTONE_ENV,
    );
    const shellCheck = await cdp.waitFor(
      "live dialtone-shell session via /api/mesh/shell/sessions with redaction",
      `(async () => {
        const r = await fetch("/api/mesh/shell/sessions", { cache: "no-store" });
        if (!r.ok) return null;
        const raw = await r.text();
        if (!raw.includes(${JSON.stringify(demoShellSession)})) return null;
        return { leaked: raw.includes(${JSON.stringify(synthSecret)}), redacted: raw.includes("[REDACTED]"), len: raw.length };
      })()`,
      15_000,
    );
    const dur = Date.now() - t0;
    checkEqual("04-shell-redaction", `GET ${TARGET_ORIGIN}/api/mesh/shell/sessions leaked`, shellCheck.leaked, false, dur);
    logInfo(`step=04-shell-redaction action=shell-send-and-fetch url=${TARGET_ORIGIN}/api/mesh/shell/sessions session=${demoShellSession} leaked=false redacted=${shellCheck.redacted} duration_ms=${dur}`);
  } finally {
    try {
      runDialtone(dtBin, ["shell", "kill", demoShellSession, "--node", PRIMARY_NODE, ...DIALTONE_LISTEN_ARG], 10_000, DIALTONE_ENV);
    } catch {
      // best-effort cleanup
    }
  }
}

async function step05HostAndUsers(cdp, wsPort) {
  await ensureSignedIn(cdp, wsPort);
  const activeEmail = await getSignedInEmail(cdp);
  const tHost = Date.now();
  await cdp.showBanner("05 Single-host drill-down & edge users presence");
  await cdp.ensureQueryTab("hosts");
  await cdp.pickBottomTab("hosts", `${NETWORK_LABEL} hosts tab`);
  await cdp.click(`[data-select-host="${PRIMARY_NODE}"]`, "select primary host row");
  await cdp.ensureQueryTab("host");
  await cdp.pickBottomTab("host", `${NETWORK_LABEL} host tab`);
  await cdp.waitFor(
    `${NETWORK_LABEL} host detail`,
    `document.body.innerText.includes(${JSON.stringify(PRIMARY_NODE)}) && document.body.innerText.includes("blobs") && document.body.innerText.includes("compute")`,
    15_000,
  );
  await cdp.captureFrame("05-live-host-detail");
  logInfo(`step=05-host-detail action=select-host-tab url=${TARGET_ORIGIN}/ network=${NETWORK_LABEL} duration_ms=${Date.now() - tHost}`);

  const tUsers = Date.now();
  await cdp.ensureQueryTab("users");
  await cdp.pickBottomTab("users", `${NETWORK_LABEL} users tab`);
  await cdp.waitFor(
    "live signed-in user presence row",
    `document.body.innerText.includes(${JSON.stringify(activeEmail)}) && document.body.innerText.includes("active")`,
    15_000,
  );
  await cdp.captureFrame("05-live-users-presence");
  logInfo(`step=05-users-presence action=pick-users-tab url=${TARGET_ORIGIN}/ status=active duration_ms=${Date.now() - tUsers}`);
  await sleep(STEP_MS);
}

async function step06TestsAndLogs(cdp, wsPort) {
  await ensureSignedIn(cdp, wsPort);
  const t0 = Date.now();
  await cdp.showBanner("06 Live test dashboard stream & immutable run log");
  await cdp.ensureQueryTab("tests");
  await cdp.pickBottomTab("tests", "metal tests tab");
  const hasLiveTests = await cdp.waitFor(
    "metal tests pane loaded",
    `document.body.innerText.includes("TEST") && (document.querySelector('[data-open-log]') !== null || document.body.innerText.includes("No test runs"))`,
    15_000,
  );
  checkOk("06-tests-pane", `UI ${TARGET_ORIGIN}/ tests-pane`, Boolean(hasLiveTests), "loaded", "missing", Date.now() - t0);
  const openedLog = await cdp.eval(`(() => {
    const row = document.querySelector('[data-open-log]');
    if (!row) return false;
    row.click();
    return row.getAttribute('data-open-log');
  })()`);
  if (openedLog) {
    await cdp.waitFor(
      "structured test run log rendered",
      `document.body.innerText.includes("LOG") || document.body.innerText.includes("go run")`,
      15_000,
    );
    await cdp.captureFrame("06-live-metal-test-log");
    logInfo(`step=06-tests-and-logs action=open-test-log url=${TARGET_ORIGIN}/ test_id=${String(openedLog).slice(0, 12)} duration_ms=${Date.now() - t0}`);
  } else {
    logInfo(`step=06-tests-and-logs action=load-tests-pane url=${TARGET_ORIGIN}/ runs=0 duration_ms=${Date.now() - t0}`);
  }
  await sleep(STEP_MS);
}

async function step07Tiling2x2AndKv(cdp, wsPort) {
  await ensureSignedIn(cdp, wsPort);
  const activeEmail = await getSignedInEmail(cdp);
  const t0 = Date.now();
  await cdp.showBanner("07 Config: 2x2 split (Globe + Hosts[fast] + Plugins + Users) -> CF KV");
  await cdp.ensureQueryTab("hosts");
  await cdp.ensureQueryTab("plugins");
  await cdp.ensureQueryTab("users");
  await cdp.click('[data-testid="open-config"]', "config button");
  await cdp.waitFor("config page open", `document.querySelector('[data-testid="layout-2x2"]') !== null`);
  await cdp.click('[data-testid="layout-2x2"]', "2x2 layout button");
  await sleep(Math.min(350, STEP_MS));

  await cdp.click('[data-testid="cfg-pane-0"]', "pane #1 slot");
  await cdp.click('[data-testid="cfg-assign-globe"]', "assign 3D H3 GLOBE");

  await cdp.click('[data-testid="cfg-pane-1"]', "pane #2 slot");
  await cdp.eval(`(() => {
    const rows = Array.from(document.querySelectorAll('[data-testid="cfg-query-table"] tbody tr'));
    const hostRow = rows.find((r) => /\\bhosts\\b/i.test(r.querySelector('.cfg-q-name')?.textContent || ''));
    if (!hostRow) return false;
    hostRow.querySelector('[data-cfg-assign]')?.click();
    hostRow.querySelector('[data-cfg-rate$=":fast"]')?.click();
    return true;
  })()`);

  await cdp.click('[data-testid="cfg-pane-2"]', "pane #3 slot");
  await cdp.eval(`(() => {
    const rows = Array.from(document.querySelectorAll('[data-testid="cfg-query-table"] tbody tr'));
    const row = rows.find((r) => /\\bplugins\\b/i.test(r.querySelector('.cfg-q-name')?.textContent || ''));
    row?.querySelector('[data-cfg-assign]')?.click();
    return Boolean(row);
  })()`);

  await cdp.click('[data-testid="cfg-pane-3"]', "pane #4 slot");
  await cdp.eval(`(() => {
    const rows = Array.from(document.querySelectorAll('[data-testid="cfg-query-table"] tbody tr'));
    const row = rows.find((r) => /\\busers\\b/i.test(r.querySelector('.cfg-q-name')?.textContent || ''));
    row?.querySelector('[data-cfg-assign]')?.click();
    return Boolean(row);
  })()`);

  await cdp.waitFor("Cloudflare KV save", `document.body.innerText.includes("CF SAVED")`, 10_000);
  await cdp.captureFrame("07-config-2x2-cf-saved");
  await sleep(Math.min(500, STEP_MS));
  await cdp.click('[data-testid="config-done"]', "config done button");
  await cdp.waitFor(
    "2x2 split active with live hosts (fast), shell plugin, and active users",
    `document.querySelector('[data-testid="split-grid"]')?.getAttribute("data-layout") === "2x2" && document.body.innerText.includes("shell") && document.body.innerText.includes("fast") && document.body.innerText.includes(${JSON.stringify(activeEmail)})`,
    15_000,
  );
  await cdp.spotlight('[data-testid="split-grid"]', "WIDE: 2x2 - MOBILE: 1-COL", 600);
  if (cdp.mirror) {
    const tMob = Date.now();
    const mobileCheck = await cdp.mirror.eval(`(() => {
      const grid = document.querySelector('[data-testid="split-grid"]');
      if (!grid) return { ok: false, reason: "missing split-grid" };
      const cols = getComputedStyle(grid).gridTemplateColumns.trim().split(/\\s+/).filter(Boolean).length;
      const layout = grid.getAttribute("data-layout");
      return { ok: cols === 1 && (layout === "1" || layout === "1/1"), width: window.innerWidth, cols, layout };
    })()`);
    const mobMs = Date.now() - tMob;
    checkEqual("07-mobile-layout", `UI ${TARGET_ORIGIN}/#mobile-preview mobile-1col`, Boolean(mobileCheck?.ok), true, mobMs);
    logInfo(`step=07-mobile-layout action=verify-mobile-1col url=${TARGET_ORIGIN}/#mobile-preview width=${mobileCheck.width} cols=${mobileCheck.cols} layout=${mobileCheck.layout} duration_ms=${mobMs}`);
  }
  await cdp.captureFrame("07-live-metal-2x2-workspace");
  logInfo(`step=07-tiling-2x2-kv action=configure-2x2-and-save-kv url=${TARGET_ORIGIN}/ layout=2x2 duration_ms=${Date.now() - t0}`);
  await sleep(STEP_MS);
}

async function step08CameraTsAndReload(cdp, wsPort) {
  await ensureSignedIn(cdp, wsPort);
  const tCam = Date.now();
  await cdp.showBanner("08 Camera Studio: custom TS + hard reload KV restore");
  await cdp.openConfigMenu();
  await cdp.click('#config-page:not([hidden]) [data-testid="open-camera"]', "camera button in menu");
  await cdp.waitFor(
    "camera studio open with syntax highlight",
    `document.querySelector('#camera-page:not([hidden]) [data-testid="cam-preset-highest-p95"]') !== null && document.querySelectorAll('#camera-page:not([hidden]) [data-testid="camera-ts-highlight"] .tok-kw').length > 0`,
  );
  await cdp.click('#camera-page:not([hidden]) [data-testid="cam-preset-highest-cpu"]', "highest CPU preset");
  await sleep(Math.min(350, STEP_MS));
  await cdp.click('#camera-page:not([hidden]) [data-testid="cam-preset-highest-p95"]', "highest p95 preset");
  await sleep(Math.min(350, STEP_MS));

  const customTsPolicy = [
    `// Custom ${NETWORK_LABEL} policy: track ${CAMERA_TARGET_NODE}`,
    `const target = ctx.nodes.find((n) => n.name === ${JSON.stringify(CAMERA_TARGET_NODE)}) ?? ctx.nodes[0];`,
    `return {`,
    `  lat: target.lat,`,
    `  lng: target.lng,`,
    `  distance: 235,`,
    `  node: target.name,`,
    `  reason: "${NETWORK_LABEL} target",`,
    `};`,
  ].join("\n");
  await cdp.typeInto('[data-testid="camera-ts-editor"]', customTsPolicy, "Custom TS Camera Policy");
  const customCamStatus = await cdp.waitFor(
    `custom TypeScript policy targeting ${CAMERA_TARGET_NODE}`,
    `(() => { const el = document.querySelector('[data-testid="cam-status"]'); return el && el.textContent.includes(${JSON.stringify(CAMERA_TARGET_NODE)}) ? el.textContent.trim() : null; })()`,
  );
  await cdp.spotlight('[data-testid="cam-status"]', `LIVE EVAL: ${customCamStatus}`, 500);
  await cdp.captureFrame("08-camera-studio-custom-ts");
  await sleep(Math.min(450, STEP_MS));
  await cdp.click('[data-testid="apply-camera-ts"]', "apply custom TypeScript policy");
  await cdp.click('[data-testid="camera-done"]', "camera done button");
  await cdp.waitFor(
    "custom TS camera policy applied on main view",
    `document.body.innerText.includes(${JSON.stringify(`CAM: ${CAMERA_TARGET_NODE}`)})`,
    10_000,
  );
  logInfo(`step=08-camera-apply action=apply-camera-ts url=${TARGET_ORIGIN}/ duration_ms=${Date.now() - tCam}`);
  await sleep(IS_STAGING_TEST ? 1_400 : 2_200);

  const tReload = Date.now();
  await cdp.showBanner("08 Hard reload -> verifying KV restores 2x2 + custom camera");
  await cdp.send("Page.reload", { ignoreCache: true });
  await cdp.waitFor(
    `reloaded LIVE ${NETWORK_LABEL} 2x2 layout & custom camera policy restored from KV`,
    `document.body.innerText.includes("LIVE") && document.body.innerText.includes(${JSON.stringify(`CAM: ${CAMERA_TARGET_NODE}`)})`,
    20_000,
  );
  await cdp.captureFrame("08-live-after-reload");
  logInfo(`step=08-kv-reload action=hard-reload-restore url=${TARGET_ORIGIN}/ network=${NETWORK_LABEL} duration_ms=${Date.now() - tReload}`);
  await sleep(STEP_MS);
}

async function step09SignOut(cdp, wsPort) {
  const t0 = Date.now();
  if (KEEP_SIGNED_IN) {
    await ensureSignedIn(cdp, wsPort);
    await cdp.clearOverlays();
    logInfo(`step=09-keep-signed-in action=clear-overlays url=${TARGET_ORIGIN}/ network=${NETWORK_LABEL} duration_ms=${Date.now() - t0}`);
    return;
  }
  await dismissOverlays(cdp);
  if (await isSignedInLive(cdp)) {
    await cdp.showBanner("09 Signing out -> verifying clean return to SIM mode");
    await cdp.openConfigMenu();
    await cdp.click('#config-page:not([hidden]) [href="/auth/logout"]', "sign out link");
  }
  await cdp.waitFor(
    "signed-out SIM mode after logout",
    `document.body.innerText.includes("SIM") && document.querySelector('[data-testid="simulated-badge"]') !== null && !document.body.innerText.includes(${JSON.stringify(PRIMARY_NODE)})`,
    15_000,
  );
  await cdp.showBanner(`09 ALL ISOLATED ${NETWORK_LABEL.toUpperCase()} BROWSER CAPABILITIES VERIFIED!`);
  await sleep(Math.min(800, KEEP_OPEN_MS));
  logInfo(`step=09-sign-out action=logout-to-sim url=${TARGET_ORIGIN}/auth/logout network=${NETWORK_LABEL} leaks=0 duration_ms=${Date.now() - t0}`);
}

const STEPS = {
  "01-signed-out": step01SignedOut,
  "02-login": step02Login,
  "03-globe-and-paths": step03GlobeAndPaths,
  "04-shell-redaction": step04ShellRedaction,
  "05-host-and-users": step05HostAndUsers,
  "06-tests-and-logs": step06TestsAndLogs,
  "07-tiling-2x2-kv": step07Tiling2x2AndKv,
  "08-camera-ts-reload": step08CameraTsAndReload,
  "09-sign-out": step09SignOut,
};

const STARTED_AT = Date.now();

async function main() {
  const modeLabel = REUSE_CDP
    ? `persistent-cdp:${CDP_PORT}`
    : DEMO
      ? "guided-demo"
      : HEADED
        ? "headed"
        : "headless";
  logInfo(`step=start mode=${modeLabel} target_step=${STEP} url=${TARGET_ORIGIN}`);

  const tOpen = Date.now();
  const { cdp, wsPort, reused, cleanup } = await openBrowser();
  logInfo(`step=cdp-connect action=${reused ? "reconnect" : "launch"} url=http://127.0.0.1:${wsPort} duration_ms=${Date.now() - tOpen}`);

  try {
    if (STEP === "all") {
      for (const fn of Object.values(STEPS)) {
        await fn(cdp, wsPort);
      }
      assertNoBrowserErrors(cdp);
      logInfo(`step=summary status=ok target_step=all total_ms=${Date.now() - STARTED_AT}`);
    } else {
      const fn = STEPS[STEP];
      if (!fn) {
        throw new Error(`Unknown --step "${STEP}". Valid steps: ${Object.keys(STEPS).join(", ")}`);
      }
      await fn(cdp, wsPort);
      assertNoBrowserErrors(cdp);
      logInfo(`step=summary status=ok target_step=${STEP} total_ms=${Date.now() - STARTED_AT}`);
    }
  } finally {
    cleanup();
  }
}

main().catch((err) => {
  const totalMs = Date.now() - STARTED_AT;
  if (err instanceof SkipTestError) {
    logWarn(`skip: ${err.reason} total_ms=${totalMs}`, err.fileLine);
    process.exit(SKIP_EXIT_CODE);
  }
  if (!err?.alreadyLogged) {
    logError(`step=${STEP} ${err?.message || err} total_ms=${totalMs}`, callerFileLine(err));
  }
  process.exit(1);
});
