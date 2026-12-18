import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { handleGatewayRequest } from "../worker/gateway.ts";

function makeMemoryKv() {
  const map = new Map();
  return {
    async get(key) {
      return map.has(key) ? map.get(key) : null;
    },
    async put(key, value) {
      map.set(key, String(value));
    },
    async delete(key) {
      map.delete(key);
    },
    async list({ prefix = "" } = {}) {
      const keys = [];
      for (const name of map.keys()) {
        if (name.startsWith(prefix)) keys.push({ name });
      }
      return { keys, list_complete: true };
    },
  };
}

function sha256B64u(input) {
  return createHash("sha256").update(input).digest("base64url");
}

async function loginCliUser(env, email, deviceName = "test-cli") {
  const verifier = "verifier_" + email.replace(/[^a-z0-9]/gi, "_") + "_0123456789abcdef0123456789";
  const challenge = sha256B64u(verifier);
  let verifyState = "";
  const startResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/cli/auth/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, code_challenge: challenge, device_name: deviceName }),
    }),
    env,
    {
      sendEmail: async (payload) => {
        const m = /state=([a-f0-9]+)/.exec(payload.text || "");
        if (m) verifyState = m[1];
      },
    },
  );
  assert.equal(startResp.status, 200);
  const startJson = await startResp.json();
  assert.ok(verifyState || startJson.state);

  const confirmResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/auth/cli-verify", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ state: verifyState || startJson.state }),
    }),
    env,
  );
  assert.equal(confirmResp.status, 200);

  const pollResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/cli/auth/poll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ state: startJson.state, code_verifier: verifier }),
    }),
    env,
  );
  assert.equal(pollResp.status, 200);
  const pollJson = await pollResp.json();
  assert.equal(pollJson.status, "approved");
  assert.ok(pollJson.token.startsWith("dtcli_"));
  return pollJson.token;
}

test("Superuser creates channel + per-channel admin + global plugin pages; channel admin manages scoped users & version-pinned plugins", async () => {
  const kv = makeMemoryKv();
  const env = {
    DIALTONE_AUTH_TOKENS: kv,
    OWNER_EMAIL: "timcash@gmail.com",
    SESSION_SIGNING_SECRET: "test-session-secret-0123456789abcdef",
    LIVE_CONTROL_TOKEN: "owner-live-token-xyz",
  };
  const ownerAuth = { Authorization: "Bearer owner-live-token-xyz" };

  // 1. Superuser creates channel `factory` and assigns `alice@example.com` as admin for ONLY `factory`.
  const createCh = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/admin/dialtone/channels", {
      method: "POST",
      headers: { ...ownerAuth, "Content-Type": "application/json" },
      body: JSON.stringify({
        slug: "factory",
        label: "Factory Floor Cell",
        admin_email: "alice@example.com",
      }),
    }),
    env,
  );
  assert.equal(createCh.status, 200);
  const createdChJson = await createCh.json();
  assert.equal(createdChJson.channel.slug, "factory");
  assert.equal(createdChJson.channel.members["alice@example.com"].role, "admin");

  // 2. Superuser creates a global plugin page `lidar` (v1.2.3) via /api/admin/dialtone/plugins.
  const createPlugin = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/admin/dialtone/plugins", {
      method: "POST",
      headers: { ...ownerAuth, "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "lidar",
        version: "1.2.3",
        description: "3D LiDAR point cloud bridge",
        owner_email: "lidar-dev@example.com",
      }),
    }),
    env,
  );
  assert.equal(createPlugin.status, 200);
  const pluginJson = await createPlugin.json();
  assert.equal(pluginJson.page_url, "https://dialtone.earth/p/lidar");

  // Verify public plugin page /p/lidar and /api/p/lidar serve immediately.
  const pPage = await handleGatewayRequest(new Request("https://dialtone.earth/p/lidar"), env);
  assert.equal(pPage.status, 200);
  const pHtml = await pPage.text();
  assert.match(pHtml, /3D LiDAR point cloud bridge/);
  assert.match(pHtml, /1\.2\.3/);

  const pApi = await handleGatewayRequest(new Request("https://dialtone.earth/api/p/lidar"), env);
  assert.equal(pApi.status, 200);
  const pManifest = await pApi.json();
  assert.equal(pManifest.name, "lidar");
  assert.equal(pManifest.version, "1.2.3");

  // 3. Superuser /dialtone/admin renders database tables for Channels and Plugins.
  const superAdminPage = await handleGatewayRequest(
    new Request("https://dialtone.earth/dialtone/admin", { headers: ownerAuth }),
    env,
  );
  assert.equal(superAdminPage.status, 200);
  const superHtml = await superAdminPage.text();
  assert.match(superHtml, /id="channels-table"/);
  assert.match(superHtml, /id="plugins-table"/);
  assert.match(superHtml, /factory/);
  assert.match(superHtml, /alice@example\.com/);
  assert.match(superHtml, /lidar/);

  // 4. Alice signs in via PKCE and acts as channel admin for `factory` ONLY.
  const aliceToken = await loginCliUser(env, "alice@example.com", "alice-laptop");
  const aliceAuth = { Authorization: `Bearer ${aliceToken}` };

  // Alice CAN open /factory/admin and see Authorized Plugins & Members tables.
  const factoryAdminResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/factory/admin", { headers: aliceAuth }),
    env,
  );
  assert.equal(factoryAdminResp.status, 200);
  const factoryHtml = await factoryAdminResp.text();
  assert.match(factoryHtml, /FACTORY ADMIN/);
  assert.match(factoryHtml, /id="channel-plugins-table"/);
  assert.match(factoryHtml, /id="authorize-plugin-form"/);
  assert.doesNotMatch(factoryHtml, /id="channels-table"/);
  assert.doesNotMatch(factoryHtml, /id="plugins-table"/);

  // Alice CAN add `bob@example.com` as viewer on `factory`.
  const addBob = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/admin/factory/members", {
      method: "POST",
      headers: { ...aliceAuth, "Content-Type": "application/json" },
      body: JSON.stringify({ email: "bob@example.com", role: "viewer" }),
    }),
    env,
  );
  assert.equal(addBob.status, 200);

  // Alice authorizes `lidar` pinned to `1.2.3` (auto-install) and `robot-chat` pinned to `0.2.0` (manual).
  const pinLidar = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/c/factory/plugins", {
      method: "POST",
      headers: { ...aliceAuth, "Content-Type": "application/json" },
      body: JSON.stringify({ plugin: "lidar", version: "1.2.3", default_install: true }),
    }),
    env,
  );
  assert.equal(pinLidar.status, 200);
  const pinLidarJson = await pinLidar.json();
  assert.equal(pinLidarJson.authorization.version, "1.2.3");
  assert.deepEqual(pinLidarJson.default_plugins, ["lidar"]);

  const pinRobot = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/c/factory/plugins", {
      method: "POST",
      headers: { ...aliceAuth, "Content-Type": "application/json" },
      body: JSON.stringify({ plugin: "robot-chat", version: "v0.2.0", default_install: false }),
    }),
    env,
  );
  assert.equal(pinRobot.status, 200);
  const pinRobotJson = await pinRobot.json();
  assert.equal(pinRobotJson.authorization.version, "0.2.0");
  assert.equal(pinRobotJson.authorized_plugins.length, 2);

  // Alice mints a VM join link -> install.sh pins `lidar` to exact `download/v1.2.3/`.
  const mintJoin = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/c/factory/invites", {
      method: "POST",
      headers: { ...aliceAuth, "Content-Type": "application/json" },
      body: JSON.stringify({ label: "factory-jetson-1", ttl_sec: 3600 }),
    }),
    env,
  );
  assert.equal(mintJoin.status, 200);
  const joinJson = await mintJoin.json();
  assert.equal(joinJson.plugin_versions.lidar, "1.2.3");

  const installShResp = await handleGatewayRequest(
    new Request(`https://dialtone.earth/join/${joinJson.token}/install.sh`),
    env,
  );
  assert.equal(installShResp.status, 200);
  const installSh = await installShResp.text();
  assert.match(installSh, /releases\/dialtone-lidar\/download\/v1\.2\.3\/dialtone-lidar-/);

  // Alice revokes `robot-chat` from `factory`.
  const revokeRobot = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/c/factory/plugins?plugin=robot-chat", {
      method: "DELETE",
      headers: aliceAuth,
    }),
    env,
  );
  assert.equal(revokeRobot.status, 200);
  const revokeJson = await revokeRobot.json();
  assert.equal(revokeJson.authorized_plugins.length, 1);

  // 5. Alice is STRICTLY FORBIDDEN from superuser or other channels (`metal`).
  for (const [method, url, body] of [
    ["GET", "https://dialtone.earth/dialtone/admin", null],
    ["POST", "https://dialtone.earth/api/admin/dialtone/channels", { slug: "rogue" }],
    ["POST", "https://dialtone.earth/api/admin/dialtone/plugins", { name: "rogue", version: "0.1.0" }],
    ["GET", "https://dialtone.earth/metal/admin", null],
    ["POST", "https://dialtone.earth/api/c/metal/plugins", { plugin: "lidar", version: "1.2.3" }],
  ]) {
    const resp = await handleGatewayRequest(
      new Request(url, {
        method,
        headers: { ...aliceAuth, ...(body ? { "Content-Type": "application/json" } : {}) },
        body: body ? JSON.stringify(body) : undefined,
      }),
      env,
    );
    assert.equal(resp.status, 403, `Expected 403 for alice on ${method} ${url}, got ${resp.status}`);
  }

  // 5b. Primary superuser (timcash@gmail.com) is permanent admin on every created channel and cannot be removed or demoted.
  const delOwnerOnFactory = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/admin/factory/members?email=timcash%40gmail.com", {
      method: "DELETE",
      headers: aliceAuth,
    }),
    env,
  );
  assert.equal(delOwnerOnFactory.status, 400);

  const demoteOwnerOnFactory = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/admin/factory/members", {
      method: "POST",
      headers: { ...aliceAuth, "Content-Type": "application/json" },
      body: JSON.stringify({ email: "timcash@gmail.com", role: "viewer" }),
    }),
    env,
  );
  assert.equal(demoteOwnerOnFactory.status, 400);

  // 6. Superuser deletes `lidar` plugin page cleanly.
  const delPlugin = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/admin/dialtone/plugins?name=lidar", {
      method: "DELETE",
      headers: ownerAuth,
    }),
    env,
  );
  assert.equal(delPlugin.status, 200);
  assert.equal((await delPlugin.json()).deleted, true);

  const goneResp = await handleGatewayRequest(new Request("https://dialtone.earth/api/p/lidar"), env);
  assert.equal(goneResp.status, 404);
});
