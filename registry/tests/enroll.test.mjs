import assert from "node:assert/strict";
import test from "node:test";
import vm from "node:vm";
import { handleGatewayRequest, SECURITY_HEADERS } from "../worker/gateway.ts";

const EXPECTED_AASA_BODY =
  '{"applinks":{"details":[{"appIDs":["SS32K87LM9.earth.dialtone.tasks"],"components":[{"/":"/enroll","comment":"Dialtone Tasks enrollment"}]}]}}';

function encodeBase64Url(obj) {
  return Buffer.from(JSON.stringify(obj), "utf8")
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function createFakeDom(initialHash) {
  const elements = new Map();
  const makeEl = (id, attrs = {}) => {
    const listeners = new Map();
    const el = {
      id,
      textContent: "",
      hidden: false,
      attributes: new Map(Object.entries(attrs)),
      setAttribute(k, v) {
        this.attributes.set(k, String(v));
      },
      getAttribute(k) {
        return this.attributes.has(k) ? this.attributes.get(k) : null;
      },
      addEventListener(type, fn) {
        if (!listeners.has(type)) listeners.set(type, []);
        listeners.get(type).push(fn);
      },
      dispatch(type) {
        for (const fn of listeners.get(type) ?? []) {
          fn({ preventDefault() {} });
        }
      },
    };
    elements.set(id, el);
    return el;
  };

  makeEl("open-in-tasks", { href: "dialtonetasks://enroll" });
  makeEl("enroll-code");
  makeEl("enroll-code-hint");
  makeEl("enroll-status");
  makeEl("enroll-meta");
  makeEl("copy-code-btn");
  makeEl("testflight-link", { href: "https://testflight.apple.com/" });

  const windowListeners = new Map();
  const networkCalls = [];
  const consoleCalls = [];
  let copiedText = null;

  const locationObj = {
    href: `https://dialtone.earth/enroll${initialHash}`,
    pathname: "/enroll",
    search: "",
    hash: initialHash,
  };

  const sandbox = {
    URLSearchParams,
    TextDecoder,
    atob: (s) => Buffer.from(s, "base64").toString("binary"),
    Date,
    Math,
    JSON,
    RegExp,
    Error,
    decodeURIComponent,
    encodeURIComponent,
    fetch: (...args) => {
      networkCalls.push({ kind: "fetch", args });
      throw new Error("enroll.js must never call fetch()");
    },
    XMLHttpRequest: class ForbiddenXHR {
      constructor() {
        networkCalls.push({ kind: "xhr" });
        throw new Error("enroll.js must never use XMLHttpRequest");
      }
    },
    WebSocket: class ForbiddenWS {
      constructor() {
        networkCalls.push({ kind: "ws" });
        throw new Error("enroll.js must never open a WebSocket");
      }
    },
    navigator: {
      sendBeacon: (...args) => {
        networkCalls.push({ kind: "beacon", args });
        throw new Error("enroll.js must never call navigator.sendBeacon()");
      },
      clipboard: {
        writeText: async (text) => {
          copiedText = text;
        },
      },
    },
    console: {
      log: (...args) => consoleCalls.push(["log", ...args]),
      info: (...args) => consoleCalls.push(["info", ...args]),
      warn: (...args) => consoleCalls.push(["warn", ...args]),
      error: (...args) => consoleCalls.push(["error", ...args]),
    },
    document: {
      readyState: "complete",
      getElementById: (id) => elements.get(id) ?? null,
      addEventListener: () => {},
    },
    window: null,
    location: locationObj,
  };
  sandbox.window = {
    location: locationObj,
    addEventListener(type, fn) {
      if (!windowListeners.has(type)) windowListeners.set(type, []);
      windowListeners.get(type).push(fn);
    },
    dispatch(type) {
      for (const fn of windowListeners.get(type) ?? []) fn();
    },
  };
  sandbox.self = sandbox.window;
  sandbox.globalThis = sandbox;

  return {
    sandbox,
    elements,
    networkCalls,
    consoleCalls,
    getCopiedText: () => copiedText,
  };
}

test("GET and HEAD /.well-known/apple-app-site-association return exact AASA JSON with 200 and no redirect", async () => {
  const getResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/.well-known/apple-app-site-association"),
    {},
  );
  assert.equal(getResp.status, 200);
  assert.equal(getResp.headers.get("Location"), null);
  assert.equal(getResp.headers.get("Content-Type"), "application/json");
  assert.equal(
    getResp.headers.get("X-Content-Type-Options"),
    SECURITY_HEADERS["X-Content-Type-Options"],
  );
  assert.equal(
    getResp.headers.get("Strict-Transport-Security"),
    SECURITY_HEADERS["Strict-Transport-Security"],
  );
  const text = await getResp.text();
  assert.equal(text, EXPECTED_AASA_BODY);
  assert.deepEqual(JSON.parse(text), {
    applinks: {
      details: [
        {
          appIDs: ["SS32K87LM9.earth.dialtone.tasks"],
          components: [
            {
              "/": "/enroll",
              comment: "Dialtone Tasks enrollment",
            },
          ],
        },
      ],
    },
  });

  const headResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/.well-known/apple-app-site-association", {
      method: "HEAD",
    }),
    {},
  );
  assert.equal(headResp.status, 200);
  assert.equal(headResp.headers.get("Content-Type"), "application/json");
  assert.equal(await headResp.text(), "");

  const postResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/.well-known/apple-app-site-association", {
      method: "POST",
    }),
    {},
  );
  assert.equal(postResp.status, 405);
  assert.equal(postResp.headers.get("Allow"), "GET, HEAD");
});

test("GET /enroll serves CSP-safe static fallback page with no inline script, Open in Tasks button, 8-char code slot, and TestFlight link", async () => {
  const resp = await handleGatewayRequest(
    new Request("https://dialtone.earth/enroll"),
    {},
  );
  assert.equal(resp.status, 200);
  assert.equal(resp.headers.get("Location"), null);
  assert.match(resp.headers.get("Content-Type") ?? "", /^text\/html\b/i);

  for (const [header, expected] of Object.entries(SECURITY_HEADERS)) {
    assert.equal(
      resp.headers.get(header),
      expected,
      `/enroll response missing or mismatched security header ${header}`,
    );
  }

  const html = await resp.text();
  // CSP forbids inline scripts: script-src 'self' https://static.cloudflareinsights.com
  const scriptTags = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
  assert.equal(scriptTags.length, 1, "expected exactly one external script tag");
  const [, attrs, inlineBody] = scriptTags[0];
  assert.match(attrs, /\bsrc=["']\/enroll\.js["']/i);
  assert.equal(inlineBody.trim(), "", "inline script body must be empty");
  assert.doesNotMatch(
    html,
    /\son[a-z]+\s*=/i,
    "HTML must not contain inline event handler attributes",
  );

  // Required UI controls
  assert.match(html, /id=["']open-in-tasks["']/);
  assert.match(html, /href=["']dialtonetasks:\/\/enroll["']/);
  assert.match(html, /Open in Tasks/);
  assert.match(html, /id=["']enroll-code["']/);
  assert.match(html, /id=["']testflight-link["']/);
  assert.match(html, /https:\/\/testflight\.apple\.com\//);

  const headResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/enroll", { method: "HEAD" }),
    {},
  );
  assert.equal(headResp.status, 200);
  assert.equal(await headResp.text(), "");
});

test("GET /enroll.js reads invite and 8-char code from URL fragment only, preserves fragment on dialtonetasks://enroll, and makes zero network requests", async () => {
  const scriptResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/enroll.js"),
    {},
  );
  assert.equal(scriptResp.status, 200);
  assert.match(
    scriptResp.headers.get("Content-Type") ?? "",
    /^application\/javascript\b/i,
  );
  const scriptSource = await scriptResp.text();

  // Verify script does not reference network APIs at all
  assert.doesNotMatch(scriptSource, /\bfetch\s*\(/);
  assert.doesNotMatch(scriptSource, /\bXMLHttpRequest\b/);
  assert.doesNotMatch(scriptSource, /\bsendBeacon\b/);
  assert.doesNotMatch(scriptSource, /\bWebSocket\b/);

  // Case 1: invite with explicit &c= 8-char fallback code in fragment
  const syntheticPayload = {
    schema: "dialtone-mobile-invite-v1",
    role: "mobile",
    device_name: "demo-phone",
    expires_at: Math.floor(Date.now() / 1000) + 600,
  };
  const syntheticCode = "A2B3C4D5";
  const hashWithCode = `#i=dialtone-mobile-invite-v1:${encodeBase64Url(syntheticPayload)}&c=${syntheticCode}`;
  const env1 = createFakeDom(hashWithCode);
  vm.runInNewContext(scriptSource, env1.sandbox);

  assert.equal(
    env1.elements.get("open-in-tasks").getAttribute("href"),
    `dialtonetasks://enroll${hashWithCode}`,
  );
  assert.equal(env1.elements.get("enroll-code").textContent, syntheticCode);
  assert.equal(env1.elements.get("copy-code-btn").hidden, false);
  assert.match(env1.elements.get("enroll-meta").textContent, /demo-phone/);
  assert.equal(env1.networkCalls.length, 0);
  assert.equal(env1.consoleCalls.length, 0);

  // Copy button copies the 8-char code locally without any network call
  env1.elements.get("copy-code-btn").dispatch("click");
  assert.equal(env1.getCopiedText(), syntheticCode);
  assert.equal(env1.networkCalls.length, 0);

  // Case 2: code embedded inside decoded invite payload JSON
  const payloadWithCode = {
    schema: "dialtone-mobile-invite-v1",
    role: "mobile",
    device_name: "demo-phone-2",
    code: "F6G7H8J9",
    expires_at: Math.floor(Date.now() / 1000) + 300,
  };
  const hashEmbedded = `#i=dialtone-mobile-invite-v1:${encodeBase64Url(payloadWithCode)}`;
  const env2 = createFakeDom(hashEmbedded);
  vm.runInNewContext(scriptSource, env2.sandbox);

  assert.equal(
    env2.elements.get("open-in-tasks").getAttribute("href"),
    `dialtonetasks://enroll${hashEmbedded}`,
  );
  assert.equal(env2.elements.get("enroll-code").textContent, "F6G7H8J9");
  assert.equal(env2.networkCalls.length, 0);
  assert.equal(env2.consoleCalls.length, 0);

  // Case 3: invite fragment without code still preserves fragment and makes zero network requests
  const hashInviteOnly = `#i=dialtone-mobile-invite-v1:${encodeBase64Url(syntheticPayload)}`;
  const env3 = createFakeDom(hashInviteOnly);
  vm.runInNewContext(scriptSource, env3.sandbox);

  assert.equal(
    env3.elements.get("open-in-tasks").getAttribute("href"),
    `dialtonetasks://enroll${hashInviteOnly}`,
  );
  assert.equal(env3.elements.get("copy-code-btn").hidden, true);
  assert.match(env3.elements.get("enroll-code-hint").textContent, /email/i);
  assert.equal(env3.networkCalls.length, 0);
  assert.equal(env3.consoleCalls.length, 0);
});

test("AASA and /enroll routes never access KV, R2, ASSETS, or env vars and never log fragments", async () => {
  const accessedProps = [];
  const forbiddenEnv = new Proxy(
    {},
    {
      get(_target, prop) {
        accessedProps.push(String(prop));
        throw new Error(`Unexpected env access: ${String(prop)}`);
      },
      set(_target, prop) {
        accessedProps.push(`set:${String(prop)}`);
        throw new Error(`Unexpected env mutation: ${String(prop)}`);
      },
    },
  );

  const logs = [];
  const origLog = console.log;
  const origInfo = console.info;
  const origWarn = console.warn;
  const origError = console.error;
  console.log = (...args) => logs.push(args.join(" "));
  console.info = (...args) => logs.push(args.join(" "));
  console.warn = (...args) => logs.push(args.join(" "));
  console.error = (...args) => logs.push(args.join(" "));

  try {
    for (const path of [
      "/.well-known/apple-app-site-association",
      "/enroll",
      "/enroll.js",
    ]) {
      const resp = await handleGatewayRequest(
        new Request(`https://dialtone.earth${path}`),
        forbiddenEnv,
      );
      assert.equal(resp.status, 200, `${path} should succeed with empty/forbidden env`);
    }
  } finally {
    console.log = origLog;
    console.info = origInfo;
    console.warn = origWarn;
    console.error = origError;
  }

  assert.deepEqual(accessedProps, []);
  assert.deepEqual(logs, []);
});

test("existing routes remain unchanged alongside AASA and /enroll", async () => {
  let assetFetchedPath = null;
  const assets = {
    async fetch(req) {
      assetFetchedPath = new URL(req.url).pathname;
      return new Response("<html>ok</html>", {
        status: 200,
        headers: { "Content-Type": "text/html; charset=utf-8" },
      });
    },
  };

  const healthResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/health"),
    { ASSETS: assets },
  );
  assert.equal(healthResp.status, 200);
  const health = await healthResp.json();
  assert.equal(health.ok, true);
  assert.equal(health.service, "dialtone-earth");

  const rootResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/"),
    { ASSETS: assets },
  );
  assert.equal(rootResp.status, 200);
  assert.equal(assetFetchedPath, "/");
});
