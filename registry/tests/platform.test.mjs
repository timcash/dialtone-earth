import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";

import { handleGatewayRequest } from "../worker/gateway.ts";

function createMemoryKv() {
  const store = new Map();
  return {
    store,
    async get(key) {
      return store.has(key) ? store.get(key) : null;
    },
    async put(key, value) {
      store.set(key, String(value));
    },
    async delete(key) {
      store.delete(key);
    },
  };
}

function createMemoryR2() {
  const store = new Map();
  return {
    store,
    async get(key) {
      const entry = store.get(key);
      if (!entry) return null;
      return {
        body: entry.buf,
        size: entry.buf.byteLength,
        httpMetadata: entry.httpMetadata,
        customMetadata: entry.customMetadata,
        async arrayBuffer() {
          return entry.buf.slice(0);
        },
        async text() {
          return new TextDecoder().decode(entry.buf);
        },
      };
    },
    async put(key, value, options = {}) {
      let buf;
      if (value instanceof ArrayBuffer) {
        buf = new Uint8Array(value.slice(0));
      } else if (ArrayBuffer.isView(value)) {
        buf = new Uint8Array(value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength));
      } else if (typeof value === "string") {
        buf = new TextEncoder().encode(value);
      } else {
        buf = new Uint8Array(0);
      }
      store.set(key, {
        buf,
        httpMetadata: options.httpMetadata || {},
        customMetadata: options.customMetadata || {},
      });
    },
    async delete(key) {
      store.delete(key);
    },
  };
}

async function loginViaMagicLink(origin, email, env, nowSec) {
  const sentEmails = [];
  const deps = {
    nowSec: () => nowSec,
    sendEmail: async (payload) => {
      sentEmails.push(payload);
    },
  };
  const reqResp = await handleGatewayRequest(
    new Request(`${origin}/api/auth/request-link`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
      body: `email=${encodeURIComponent(email)}`,
    }),
    env,
    deps,
  );
  assert.equal(reqResp.status, 200);
  if (sentEmails.length === 0) return { sent: false, cookie: null };
  const match = String(sentEmails[0].text || "").match(/\/auth\/verify\?token=([A-Za-z0-9._~%-]+)/);
  assert.ok(match, "magic link token missing");
  const token = decodeURIComponent(match[1]);
  const verifyResp = await handleGatewayRequest(
    new Request(`${origin}/api/auth/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
      body: `token=${encodeURIComponent(token)}`,
    }),
    env,
    deps,
  );
  assert.equal(verifyResp.status, 200);
  const cookie = (verifyResp.headers.get("Set-Cookie") || "").split(";")[0];
  return { sent: true, cookie };
}

function makeEnv() {
  return {
    DIALTONE_AUTH_TOKENS: createMemoryKv(),
    DIALTONE_REGISTRY: createMemoryR2(),
    SESSION_SIGNING_KEY: "super-secret-signing-key-for-platform-e2e-tests-256bit",
    LIVE_CONTROL_TOKEN: "owner-platform-bearer-token-2026",
    OWNER_EMAIL: "timcash@gmail.com",
    MESH_ORIGIN_TOKEN: "cloud-vm-origin-secret-token-9999",
    MESH_ORIGINS_MAP: JSON.stringify({
      "metal.dialtone.earth": ["https://vm-us-origin.dialtone.earth"],
    }),
    MAGIC_LINK_FROM: "login@dialtone.earth",
    MAGIC_LINK_ALLOWLIST: JSON.stringify({
      "dialtone.earth": ["timcash@gmail.com"],
      "test.dialtone.earth": ["timcash@gmail.com"],
    }),
    ASSETS: {
      async fetch(req) {
        const u = new URL(req.url);
        if (u.pathname === "/index.html" || u.pathname === "/") {
          return new Response('<html><div id="app">static-assets-v0</div></html>', {
            status: 200,
            headers: { "Content-Type": "text/html; charset=utf-8" },
          });
        }
        return new Response("not found", { status: 404 });
      },
    },
  };
}

test("RBAC end-to-end: /dialtone/admin superuser vs /metal/admin scoped channel admin vs /metal live viewer", async () => {
  const nowSec = 1_795_800_000;
  const env = makeEnv();
  const ownerAuth = { Authorization: "Bearer owner-platform-bearer-token-2026" };
  const deps = {
    nowSec: () => nowSec,
    fetchImpl: async (target) => {
      if (String(target) === "https://vm-us-origin.dialtone.earth/api/mesh") {
        return new Response(
          JSON.stringify({ self_node: "vm-us", nodes: [{ node: "vm-us", online: true }] }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response("not found", { status: 404 });
    },
  };

  // 1. Anonymous GET /metal and /metal/admin and /dialtone/admin redirect to /login?next=...
  for (const p of ["/metal", "/metal/admin", "/dialtone/admin", "/dialtone/deployments"]) {
    const r = await handleGatewayRequest(new Request(`https://dialtone.earth${p}`), env, deps);
    assert.equal(r.status, 302, `${p} anonymous must 302`);
    assert.equal(r.headers.get("Location"), `/login?next=${encodeURIComponent(p)}`);
  }

  // 2. Owner adds bob@example.com as site superuser in /dialtone/admin (with test_access=true)
  const addBob = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/admin/dialtone/members", {
      method: "POST",
      headers: { ...ownerAuth, "Content-Type": "application/json" },
      body: JSON.stringify({ email: "bob@example.com", role: "admin", test_access: true }),
    }),
    env,
    deps,
  );
  assert.equal(addBob.status, 200);

  // 3. Owner adds alice@example.com as scoped admin in /metal/admin, and carol@example.com as viewer in /metal/admin
  for (const [email, role] of [
    ["alice@example.com", "admin"],
    ["carol@example.com", "viewer"],
  ]) {
    const res = await handleGatewayRequest(
      new Request("https://dialtone.earth/api/admin/metal/members", {
        method: "POST",
        headers: { ...ownerAuth, "Content-Type": "application/json" },
        body: JSON.stringify({ email, role }),
      }),
      env,
      deps,
    );
    assert.equal(res.status, 200);
  }

  // 4. Carol (metal viewer ONLY) signs in via magic link (auto-allowed via KV RBAC!)
  const carolLogin = await loginViaMagicLink("https://dialtone.earth", "carol@example.com", env, nowSec);
  assert.equal(carolLogin.sent, true, "carol added via /metal/admin must receive magic link on dialtone.earth");
  const carolCookie = { Cookie: carolLogin.cookie };

  // Carol CAN view https://dialtone.earth/metal + /api/session?channel=metal + /api/channels/metal/mesh/state
  const carolMetalPage = await handleGatewayRequest(new Request("https://dialtone.earth/metal", { headers: carolCookie }), env, deps);
  assert.equal(carolMetalPage.status, 200);
  assert.equal(carolMetalPage.headers.get("X-Dialtone-Channel"), "metal");

  const carolSess = await handleGatewayRequest(new Request("https://dialtone.earth/api/session?channel=metal", { headers: carolCookie }), env, deps);
  assert.equal(carolSess.status, 200);
  const carolSessJson = await carolSess.json();
  assert.equal(carolSessJson.mode, "live");
  assert.equal(carolSessJson.api_prefix, "/api/channels/metal/mesh");

  const carolMesh = await handleGatewayRequest(new Request("https://dialtone.earth/api/channels/metal/mesh/state", { headers: carolCookie }), env, deps);
  assert.equal(carolMesh.status, 200);
  assert.match(await carolMesh.text(), /vm-us/);

  // Carol is STRICTLY blocked (403) from /metal/admin, /dialtone/admin, /dialtone/deployments
  for (const forbidden of ["/metal/admin", "/dialtone/admin", "/dialtone/deployments"]) {
    const resp = await handleGatewayRequest(new Request(`https://dialtone.earth${forbidden}`, { headers: carolCookie }), env, deps);
    assert.equal(resp.status, 403, `carol (metal viewer) must get 403 on ${forbidden}`);
  }

  // 5. Alice (scoped /metal/admin) CAN access /metal/admin, CANNOT access /dialtone/admin!
  const aliceLogin = await loginViaMagicLink("https://dialtone.earth", "alice@example.com", env, nowSec + 5);
  assert.equal(aliceLogin.sent, true);
  const aliceCookie = { Cookie: aliceLogin.cookie };
  const aliceMetalAdmin = await handleGatewayRequest(new Request("https://dialtone.earth/metal/admin", { headers: aliceCookie }), env, deps);
  assert.equal(aliceMetalAdmin.status, 200);
  const aliceSuperAdmin = await handleGatewayRequest(new Request("https://dialtone.earth/dialtone/admin", { headers: aliceCookie }), env, deps);
  assert.equal(aliceSuperAdmin.status, 403, "scoped /metal/admin must NOT access /dialtone/admin");

  // 6. Bob (superuser in /dialtone/admin) CAN access /metal, /metal/admin, /dialtone/admin, AND test.dialtone.earth!
  const bobLogin = await loginViaMagicLink("https://dialtone.earth", "bob@example.com", env, nowSec + 10);
  assert.equal(bobLogin.sent, true);
  const bobCookie = { Cookie: bobLogin.cookie };
  for (const allowed of ["/metal", "/metal/admin", "/dialtone/admin", "/dialtone/deployments"]) {
    const resp = await handleGatewayRequest(new Request(`https://dialtone.earth${allowed}`, { headers: bobCookie }), env, deps);
    assert.equal(resp.status, 200, `bob (superuser) must access ${allowed}`);
  }
  const bobTestLogin = await loginViaMagicLink("https://test.dialtone.earth", "bob@example.com", env, nowSec + 12);
  assert.equal(bobTestLogin.sent, true, "bob with test_access=true must be able to sign into test.dialtone.earth");
});

test("PKCE CLI auth, device revocation, and TEST/MAIN content-addressed lanes with atomic promote + rollback", async () => {
  const nowSec = 1_795_810_000;
  const env = makeEnv();
  const sentEmails = [];
  const deps = {
    nowSec: () => nowSec,
    sendEmail: async (payload) => sentEmails.push(payload),
  };

  // 1. Bootstrap scripts served cleanly
  const shResp = await handleGatewayRequest(new Request("https://dialtone.earth/dialtone/code/install.sh"), env, deps);
  assert.equal(shResp.status, 200);
  assert.match(await shResp.text(), /api\/cli\/auth\/start/);

  // 2. PKCE start -> verify -> poll
  const verifier = "a".repeat(64);
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const startResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/cli/auth/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "timcash@gmail.com", code_challenge: challenge, device_name: "laptop-1" }),
    }),
    env,
    deps,
  );
  assert.equal(startResp.status, 200);
  const { state } = await startResp.json();
  assert.equal(sentEmails.length, 1);

  // Confirm via /auth/cli-verify
  const approveResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/auth/cli-verify", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ state }),
    }),
    env,
    deps,
  );
  assert.equal(approveResp.status, 200);

  // Wrong verifier -> 401
  const badPoll = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/cli/auth/poll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ state, code_verifier: "wrong-verifier" }),
    }),
    env,
    deps,
  );
  assert.equal(badPoll.status, 401);

  // Valid verifier -> mints scoped dtcli_ token
  const okPoll = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/cli/auth/poll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ state, code_verifier: verifier }),
    }),
    env,
    deps,
  );
  assert.equal(okPoll.status, 200);
  const pollJson = await okPoll.json();
  assert.equal(pollJson.status, "approved");
  assert.ok(pollJson.token.startsWith("dtcli_"));
  const cliAuth = { Authorization: `Bearer ${pollJson.token}` };

  // 3. Push rev 1 and rev 2 via content-addressed R2 blobs -> promote -> rollback to rev 1
  const uploadHtml = async (html) => {
    const sha = createHash("sha256").update(html).digest("hex");
    const chk = await handleGatewayRequest(
      new Request("https://dialtone.earth/api/lanes/blobs/check", {
        method: "POST",
        headers: { ...cliAuth, "Content-Type": "application/json" },
        body: JSON.stringify({ hashes: [sha] }),
      }),
      env,
      deps,
    );
    assert.equal(chk.status, 200);
    const put = await handleGatewayRequest(
      new Request(`https://dialtone.earth/api/lanes/blobs/${sha}`, {
        method: "PUT",
        headers: { ...cliAuth, "Content-Type": "text/html; charset=utf-8" },
        body: html,
      }),
      env,
      deps,
    );
    assert.equal(put.status, 200);
    const pub = await handleGatewayRequest(
      new Request("https://dialtone.earth/api/lanes/test", {
        method: "POST",
        headers: { ...cliAuth, "Content-Type": "application/json" },
        body: JSON.stringify({
          message: "preview",
          files: { "/index.html": { sha256: sha, content_type: "text/html; charset=utf-8", bytes: html.length } },
        }),
      }),
      env,
      deps,
    );
    assert.equal(pub.status, 200);
  };

  await uploadHtml("<html><div id=\"app\">rev-one</div></html>");
  // Before promote, MAIN still serves static-assets-v0!
  const beforePromote = await handleGatewayRequest(new Request("https://dialtone.earth/"), env, deps);
  assert.match(await beforePromote.text(), /static-assets-v0/);

  // Promote rev 1 -> MAIN serves rev-one!
  const p1 = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/lanes/promote", {
      method: "POST",
      headers: { ...cliAuth, "Content-Type": "application/json" },
      body: JSON.stringify({ message: "Ship rev 1" }),
    }),
    env,
    deps,
  );
  assert.equal(p1.status, 200);
  const afterP1 = await handleGatewayRequest(new Request("https://dialtone.earth/"), env, deps);
  assert.match(await afterP1.text(), /rev-one/);

  // Push + promote rev 2 -> rollback to rev 1 -> MAIN serves rev-one again!
  await uploadHtml("<html><div id=\"app\">rev-two</div></html>");
  await handleGatewayRequest(
    new Request("https://dialtone.earth/api/lanes/promote", {
      method: "POST",
      headers: { ...cliAuth, "Content-Type": "application/json" },
      body: JSON.stringify({ message: "Ship rev 2" }),
    }),
    env,
    deps,
  );
  const afterP2 = await handleGatewayRequest(new Request("https://dialtone.earth/"), env, deps);
  assert.match(await afterP2.text(), /rev-two/);

  const rb = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/lanes/rollback", {
      method: "POST",
      headers: { ...cliAuth, "Content-Type": "application/json" },
      body: JSON.stringify({ rev: 1 }),
    }),
    env,
    deps,
  );
  assert.equal(rb.status, 200);
  const afterRb = await handleGatewayRequest(new Request("https://dialtone.earth/"), env, deps);
  assert.match(await afterRb.text(), /rev-one/);

  // 4. Scoped PKCE CLI token can push & download /api/code/dialtone-earth directly (100% zero GitHub, zero static token)
  const fakeBundle = new TextEncoder().encode("# v2 git bundle\n");
  const codePushResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/code/dialtone-earth/push", {
      method: "PUT",
      headers: {
        ...cliAuth,
        "Content-Type": "application/octet-stream",
        "X-Dialtone-Branch": "main",
        "X-Dialtone-Sha": "1234567890abcdef1234567890abcdef12345678",
        "X-Dialtone-Subject": "Zero-GitHub PKCE push test",
      },
      body: fakeBundle,
    }),
    env,
    deps,
  );
  assert.equal(codePushResp.status, 200);
  const bundleGetResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/code/dialtone-earth/bundle?branch=main", {
      headers: cliAuth,
    }),
    env,
    deps,
  );
  assert.equal(bundleGetResp.status, 200);

  // 5. Global CLI device revocation from /dialtone/admin immediately invalidates token
  const revResp = await handleGatewayRequest(
    new Request(`https://dialtone.earth/api/admin/dialtone/devices?device_id=${encodeURIComponent(pollJson.device_id)}`, {
      method: "DELETE",
      headers: { Authorization: "Bearer owner-platform-bearer-token-2026" },
    }),
    env,
    deps,
  );
  assert.equal(revResp.status, 200);
  const afterRevoke = await handleGatewayRequest(new Request("https://dialtone.earth/api/cli/auth/whoami", { headers: cliAuth }), env, deps);
  assert.equal(afterRevoke.status, 401);
});

test("Admin, deployments, and logs pages render mobile-first stacked cards and 44px touch targets", async () => {
  const env = makeEnv();
  const deps = { nowSec: () => 1764500000 };
  const ownerAuth = { Authorization: "Bearer owner-platform-bearer-token-2026" };

  for (const path of ["/dialtone/admin", "/metal/admin", "/dialtone/deployments", "/metal/logs"]) {
    const resp = await handleGatewayRequest(new Request(`https://dialtone.earth${path}`, { headers: ownerAuth }), env, deps);
    assert.equal(resp.status, 200, `expected 200 for ${path}`);
    const html = await resp.text();
    assert.match(html, /viewport-fit=cover/, `${path} should include viewport-fit=cover`);
    assert.match(html, /@media \(max-width: 760px\)/, `${path} should include mobile media query`);
    assert.match(html, /table\.mobile-cards/, `${path} should include mobile card-table CSS`);
    assert.match(html, /min-height:44px/, `${path} should enforce 44px mobile touch targets`);
    assert.match(html, /font-size:16px/, `${path} should enforce 16px mobile inputs to prevent iOS zoom`);
    assert.match(html, /class="mobile-cards"/, `${path} should tag tables with mobile-cards`);
  }

  const adminHtml = await (
    await handleGatewayRequest(new Request("https://dialtone.earth/dialtone/admin", { headers: ownerAuth }), env, deps)
  ).text();
  assert.match(adminHtml, /data-label="EMAIL"/);
  assert.match(adminHtml, /data-label="CHANNEL"/);
  assert.match(adminHtml, /inputmode="email"/);
});
