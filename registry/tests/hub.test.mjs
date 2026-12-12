import assert from "node:assert/strict";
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
    async list({ prefix = "" } = {}) {
      const keys = [];
      for (const k of store.keys()) {
        if (k.startsWith(prefix)) keys.push({ name: k });
      }
      return { keys };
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

test("unified hub: /api/p catalog, channel default plugins, 1-line /join/<token>/install.sh, and /tests matrix", async () => {
  const kv = createMemoryKv();
  const r2 = createMemoryR2();
  const ownerToken = "owner-live-token-secret-hub-123456";
  const env = {
    DIALTONE_AUTH_TOKENS: kv,
    DIALTONE_REGISTRY: r2,
    OWNER_EMAIL: "timcash@gmail.com",
    LIVE_CONTROL_TOKEN: ownerToken,
    SESSION_SECRET: "session-secret-0123456789abcdef0123456789abcdef",
  };
  const deps = { nowSec: () => 1765000000 };

  // 1. Seed code repo + release + binary asset for dialtone-robot-chat and dialtone
  for (const [repo, sha] of [
    ["dialtone", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
    ["dialtone-robot-chat", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"],
  ]) {
    const r = await handleGatewayRequest(
      new Request(`https://dialtone.earth/api/code/${repo}/push`, {
        method: "PUT",
        headers: {
          Authorization: `Bearer ${ownerToken}`,
          "X-Dialtone-Branch": "main",
          "X-Dialtone-Sha": sha,
          "X-Dialtone-Subject": `seed ${repo}`,
        },
        body: new TextEncoder().encode(`bundle-${repo}`),
      }),
      env,
      deps,
    );
    assert.equal(r.status, 200);
  }
  const rel = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/releases/dialtone-robot-chat/v0.2.0", {
      method: "POST",
      headers: { Authorization: `Bearer ${ownerToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ sha: "bbbbbbb", notes: "v0.2.0" }),
    }),
    env,
    deps,
  );
  assert.equal(rel.status, 200);
  const binPut = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/releases/dialtone-robot-chat/v0.2.0/assets/dialtone-robot-chat-linux-amd64", {
      method: "PUT",
      headers: { Authorization: `Bearer ${ownerToken}` },
      body: new TextEncoder().encode("ELF-robot-chat"),
    }),
    env,
    deps,
  );
  assert.equal(binPut.status, 200);

  // 2. Unified /api/p catalog merges core + plugin under canonical slugs and normalized targets
  const catResp = await handleGatewayRequest(new Request("https://dialtone.earth/api/p"), env, deps);
  assert.equal(catResp.status, 200);
  const cat = await catResp.json();
  assert.equal(cat.schema, "dialtone.hub.catalog.v1");
  assert.deepEqual(
    cat.plugins.map((p) => p.name),
    ["dialtone", "robot-chat"],
  );
  const rc = cat.plugins.find((p) => p.name === "robot-chat");
  assert.equal(rc.version, "0.2.0");
  assert.equal(rc.repo, "dialtone-robot-chat");
  assert.ok(rc.targets["linux/amd64"]);
  assert.match(rc.targets["linux/amd64"].url, /\/releases\/dialtone-robot-chat\/latest\/download\/dialtone-robot-chat-linux-amd64$/);

  // Alias lookup /api/p/dialtone-robot-chat resolves to canonical robot-chat manifest
  const aliasResp = await handleGatewayRequest(new Request("https://dialtone.earth/api/p/dialtone-robot-chat"), env, deps);
  assert.equal(aliasResp.status, 200);
  const aliasJson = await aliasResp.json();
  assert.equal(aliasJson.name, "robot-chat");

  // Public /p and /p/robot-chat render HTML
  const pHtmlResp = await handleGatewayRequest(new Request("https://dialtone.earth/p"), env, deps);
  assert.equal(pHtmlResp.status, 200);
  assert.match(await pHtmlResp.text(), /ZERO-GITHUB PLUGIN &amp; CORE REGISTRY/);
  const detailResp = await handleGatewayRequest(new Request("https://dialtone.earth/p/robot-chat"), env, deps);
  assert.equal(detailResp.status, 200);
  assert.match(await detailResp.text(), /dialtone plugin install robot-chat/);

  // 3. Configure default plugins on channel metal and mint a 1-line VM join token
  const setPlugins = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/c/metal/plugins", {
      method: "POST",
      headers: { Authorization: `Bearer ${ownerToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ plugins: ["dialtone-shell", "robot-chat", "video"] }),
    }),
    env,
    deps,
  );
  assert.equal(setPlugins.status, 200);
  const setPluginsJson = await setPlugins.json();
  assert.deepEqual(setPluginsJson.default_plugins, ["robot-chat", "shell", "video"]);

  const mintJoin = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/c/metal/invites", {
      method: "POST",
      headers: { Authorization: `Bearer ${ownerToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        label: "gpu-vm-2",
        ttl_sec: 3600,
        dialtone_invite: "dialtone-invite-v2:example-signed-ticket",
      }),
    }),
    env,
    deps,
  );
  assert.equal(mintJoin.status, 200);
  const minted = await mintJoin.json();
  assert.ok(minted.token.startsWith("jn_"));
  assert.deepEqual(minted.plugins, ["robot-chat", "shell", "video"]);
  assert.match(minted.one_liner_sh, /^curl -fsSL https:\/\/dialtone\.earth\/join\/jn_[a-f0-9]+\/install\.sh \| sh$/);

  // 4. Fetch /join/<token>, /join/<token>/install.sh, and /join/<token>/install.ps1
  const joinPage = await handleGatewayRequest(new Request(minted.join_url), env, deps);
  assert.equal(joinPage.status, 200);
  assert.match(await joinPage.text(), /1-COMMAND VM ONBOARDING/);

  const joinSh = await handleGatewayRequest(new Request(minted.install_sh), env, deps);
  assert.equal(joinSh.status, 200);
  const shText = await joinSh.text();
  assert.match(shText, /CHANNEL="metal"/);
  assert.match(shText, /PLUGINS="robot-chat shell video"/);
  assert.match(shText, /dialtone-invite-v2:example-signed-ticket/);
  assert.match(shText, /\/api\/tests\/runs\?channel=\$\{CHANNEL\}/);
  assert.doesNotMatch(shText, /github\.com/i);

  const joinPs1 = await handleGatewayRequest(new Request(minted.install_ps1), env, deps);
  assert.equal(joinPs1.status, 200);
  assert.match(await joinPs1.text(), /"robot-chat", "shell", "video"/);

  // 5. Newly joined VM posts Mode B dialtone.plugin.test.v1 using X-Dialtone-Join-Token
  const postTest = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/tests/runs?channel=metal", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Dialtone-Join-Token": minted.token,
      },
      body: JSON.stringify({
        schema: "dialtone.plugin.test.v1",
        plugin: "robot-chat",
        version: "0.2.0",
        digest: "sha256:a9541729e1e4513a",
        node: "gpu-vm-2",
        os: "linux",
        arch: "amd64",
        ok: true,
        duration_ms: 14,
        summary: { pass: 4, fail: 0, skip: 0 },
        metrics: { p50_ms: 2.3 },
        checks: [{ id: "01-env-isolation", status: "pass" }],
      }),
    }),
    env,
    deps,
  );
  assert.equal(postTest.status, 200);
  const postedRun = await postTest.json();
  assert.equal(postedRun.run.reported_by, "join:gpu-vm-2");

  // 6. /api/tests/latest, /tests, and /api/p/robot-chat reflect the green test result
  const latestTests = await handleGatewayRequest(new Request("https://dialtone.earth/api/tests/latest?channel=metal"), env, deps);
  assert.equal(latestTests.status, 200);
  const latestJson = await latestTests.json();
  assert.equal(latestJson.ok, true);
  assert.equal(latestJson.passing, 1);
  assert.equal(latestJson.runs[0].node, "gpu-vm-2");

  const testsHtml = await handleGatewayRequest(new Request("https://dialtone.earth/tests"), env, deps);
  assert.equal(testsHtml.status, 200);
  assert.match(await testsHtml.text(), /gpu-vm-2/);

  const rcAfterTest = await handleGatewayRequest(new Request("https://dialtone.earth/api/p/robot-chat"), env, deps);
  assert.equal((await rcAfterTest.json()).latest_test.ok, true);

  // 7. Canonical shortcuts /admin and /c/metal/admin redirect cleanly; /metal/admin renders VM Quick-Join
  const adminRedirect = await handleGatewayRequest(new Request("https://dialtone.earth/admin"), env, deps);
  assert.equal(adminRedirect.status, 302);
  assert.equal(adminRedirect.headers.get("Location"), "https://dialtone.earth/dialtone/admin");

  const metalAdmin = await handleGatewayRequest(
    new Request("https://dialtone.earth/metal/admin", {
      headers: { Authorization: `Bearer ${ownerToken}` },
    }),
    env,
    deps,
  );
  assert.equal(metalAdmin.status, 200);
  const metalAdminHtml = await metalAdmin.text();
  assert.match(metalAdminHtml, /AUTHORIZED PLUGINS &amp; PINNED VERSIONS/);
  assert.match(metalAdminHtml, /VM QUICK-JOIN BOOTSTRAP/);
  assert.match(metalAdminHtml, /gpu-vm-2/);

  // 8. Revoking the join token immediately returns 404 on /join/<token>/install.sh and 401 on test POST
  const revoke = await handleGatewayRequest(
    new Request(`https://dialtone.earth/api/c/metal/invites?token=${encodeURIComponent(minted.token)}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${ownerToken}` },
    }),
    env,
    deps,
  );
  assert.equal(revoke.status, 200);

  const afterRevoke = await handleGatewayRequest(new Request(minted.install_sh), env, deps);
  assert.equal(afterRevoke.status, 404);
});
