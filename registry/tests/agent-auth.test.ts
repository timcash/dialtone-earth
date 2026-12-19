import assert from "node:assert/strict";
import test from "node:test";
import { handleGatewayRequest, type GatewayEnv } from "../worker/gateway.ts";
import { expandCapabilities, hasScope } from "../worker/agent-auth.ts";
import { mintCliDeviceToken, sha256Base64Url } from "../worker/rbac.ts";

function createMemoryKv() {
  const store = new Map<string, string>();
  return {
    async get(key: string) {
      return store.get(key) ?? null;
    },
    async put(key: string, value: string) {
      store.set(key, value);
    },
    async delete(key: string) {
      store.delete(key);
    },
    _store: store,
  };
}

function createMemoryR2() {
  const store = new Map<string, { data: Uint8Array; httpMetadata?: Record<string, string>; customMetadata?: Record<string, string> }>();
  return {
    async get(key: string) {
      const entry = store.get(key);
      if (!entry) return null;
      return {
        body: entry.data,
        size: entry.data.byteLength,
        httpMetadata: entry.httpMetadata,
        customMetadata: entry.customMetadata,
        async arrayBuffer() {
          return entry.data.buffer.slice(entry.data.byteOffset, entry.data.byteOffset + entry.data.byteLength);
        },
        async text() {
          return new TextDecoder().decode(entry.data);
        },
      };
    },
    async put(
      key: string,
      value: ArrayBuffer | ArrayBufferView | ReadableStream | string | null,
      options?: { httpMetadata?: Record<string, string>; customMetadata?: Record<string, string> },
    ) {
      let bytes: Uint8Array;
      if (typeof value === "string") {
        bytes = new TextEncoder().encode(value);
      } else if (value instanceof ArrayBuffer) {
        bytes = new Uint8Array(value);
      } else if (ArrayBuffer.isView(value)) {
        bytes = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
      } else {
        bytes = new Uint8Array();
      }
      store.set(key, {
        data: bytes,
        httpMetadata: options?.httpMetadata,
        customMetadata: options?.customMetadata,
      });
    },
    async delete(key: string) {
      store.delete(key);
    },
  };
}

test("bundle:robot-chat@build-1 automatically includes build-1 cameras by default", () => {
  const scopes = expandCapabilities({
    channel: "metal",
    bundles: ["bundle:robot-chat@build-1"],
  });
  assert.ok(hasScope(scopes, "robot-chat:use@metal"));
  assert.ok(hasScope(scopes, "camera:read@build-1"));
  assert.ok(hasScope(scopes, "camera:read@metal"));
  assert.ok(hasScope(scopes, "video:watch@metal"));
  assert.ok(!hasScope(scopes, "video:control@metal"), "P0 control requires robot-teleop");

  const teleop = expandCapabilities({
    channel: "metal",
    bundles: ["bundle:robot-teleop@build-1"],
  });
  assert.ok(hasScope(teleop, "video:control@metal"));
  assert.ok(hasScope(teleop, "camera:read@build-1"));
});

test("end-to-end LLM login, camera/robot-chat access, HTTP code editing, vault lease, delegation, rotate, and revoke", async () => {
  const kv = createMemoryKv();
  const r2 = createMemoryR2();
  const nowSec = 1_770_000_000;
  const env: GatewayEnv = {
    DIALTONE_AUTH_TOKENS: kv,
    DIALTONE_REGISTRY: r2 as unknown as GatewayEnv["DIALTONE_REGISTRY"],
    OWNER_EMAIL: "timcash@gmail.com",
    SESSION_SIGNING_KEY: "test-session-signing-secret-0123456789abcdef",
  };
  const deps = { nowSec: () => nowSec };

  // Superuser CLI token
  const superCli = await mintCliDeviceToken(env, {
    email: "timcash@gmail.com",
    deviceName: "tim-mac",
    channel: "dialtone",
    nowIso: new Date(nowSec * 1000).toISOString(),
  });
  const superAuth = { Authorization: `Bearer ${superCli.token}` };

  // Seed a worker-sealed discord secret via /api/vault/keys
  const seedKeyResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/vault/keys", {
      method: "POST",
      headers: { ...superAuth, "Content-Type": "application/json" },
      body: JSON.stringify({ service: "discord", secret_text: "discord-bot-token-test-123" }),
    }),
    env,
    deps,
  );
  assert.equal(seedKeyResp.status, 200);

  // 1. Public spec discovery works without auth
  const specResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/agent/spec.json"),
    env,
    deps,
  );
  assert.equal(specResp.status, 200);
  const specJson = (await specResp.json()) as { schema: string; bundles: Array<{ id: string }> };
  assert.equal(specJson.schema, "dialtone.agent.spec.v1");
  assert.ok(specJson.bundles.some((b) => b.id === "robot-chat"));

  // 2. Superuser mints one-time invite for LLM with bundle:robot-chat@build-1 + discord vault
  const mintResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/agent/auth/mint", {
      method: "POST",
      headers: { ...superAuth, "Content-Type": "application/json" },
      body: JSON.stringify({
        agent_name: "grok-robot-helper",
        channel: "metal",
        bundles: ["bundle:robot-chat@build-1"],
        vault_services: ["discord"],
        ttl_sec: 1800,
      }),
    }),
    env,
    deps,
  );
  assert.equal(mintResp.status, 201);
  const mintJson = (await mintResp.json()) as {
    invite_code: string;
    session: { session_id: string; effective_scopes: string[] };
  };
  assert.ok(mintJson.invite_code.startsWith("dtinv_"));
  assert.ok(mintJson.session.effective_scopes.includes("camera:read@build-1"));
  assert.ok(mintJson.session.effective_scopes.includes("vault:read@discord"));

  // 3. LLM exchanges one-time invite for dtagent_ token (second exchange fails!)
  const exchResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/agent/auth/exchange", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ invite_code: mintJson.invite_code }),
    }),
    env,
    deps,
  );
  assert.equal(exchResp.status, 200);
  const exchJson = (await exchResp.json()) as { token: string; session_id: string; grant_id: string };
  assert.ok(exchJson.token.startsWith("dtagent_"));

  const exchAgain = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/agent/auth/exchange", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ invite_code: mintJson.invite_code }),
    }),
    env,
    deps,
  );
  assert.equal(exchAgain.status, 401);

  const agentAuth = { Authorization: `Bearer ${exchJson.token}` };

  // 4. LLM with robot-chat@build-1 automatically accesses cameras + robot-chat + discord vault!
  const camResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/cameras", { headers: agentAuth }),
    env,
    deps,
  );
  assert.equal(camResp.status, 200);
  const camJson = (await camResp.json()) as { ok: boolean; host: string; cameras: Array<{ id: string }> };
  assert.equal(camJson.host, "build-1");
  assert.ok(camJson.cameras.some((c) => c.id === "mosaic"));

  const chatResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/robot-chat/chat", {
      method: "POST",
      headers: { ...agentAuth, "Content-Type": "application/json" },
      body: JSON.stringify({ prompt: "status", dry_run: true }),
    }),
    env,
    deps,
  );
  assert.equal(chatResp.status, 200);

  // Denied P0 control claim since it only has robot-chat (not robot-teleop)
  const deniedCtrl = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/control/claim", {
      method: "POST",
      headers: { ...agentAuth, "Content-Type": "application/json" },
      body: JSON.stringify({}),
    }),
    env,
    deps,
  );
  assert.equal(deniedCtrl.status, 403);

  // Discord vault lease works; unrelated cloudflare vault is denied!
  const discordLease = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/vault/lease/discord", {
      method: "POST",
      headers: { ...agentAuth, "Content-Type": "application/json" },
      body: JSON.stringify({}),
    }),
    env,
    deps,
  );
  assert.equal(discordLease.status, 200);
  const discordJson = (await discordLease.json()) as { plaintext: string };
  assert.equal(discordJson.plaintext, "discord-bot-token-test-123");

  const cfLeaseDenied = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/vault/lease/cloudflare", {
      method: "POST",
      headers: { ...agentAuth, "Content-Type": "application/json" },
      body: JSON.stringify({}),
    }),
    env,
    deps,
  );
  assert.equal(cfLeaseDenied.status, 403);

  // 5. Self-request (PKCE) + approve + HTTP-only Code editing (no git/Iroh!)
  const verifier = "pkce-verifier-example-0123456789abcdefghijklmnopqrstuvwxyz";
  const challenge = await sha256Base64Url(verifier);
  const startResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/agent/auth/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        agent_name: "claude-plugin-dev",
        channel: "test",
        bundles: ["bundle:plugin-dev@robot-chat"],
        code_challenge: challenge,
        ttl_sec: 3600,
      }),
    }),
    env,
    deps,
  );
  assert.equal(startResp.status, 202);
  const startJson = (await startResp.json()) as { session_id: string };

  const approveResp = await handleGatewayRequest(
    new Request(`https://dialtone.earth/api/agent/tokens/${startJson.session_id}/approve`, {
      method: "POST",
      headers: { ...superAuth, "Content-Type": "application/json" },
      body: JSON.stringify({ ttl_sec: 3600 }),
    }),
    env,
    deps,
  );
  assert.equal(approveResp.status, 200);

  const pollResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/agent/auth/poll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ session_id: startJson.session_id, code_verifier: verifier }),
    }),
    env,
    deps,
  );
  assert.equal(pollResp.status, 200);
  const pollJson = (await pollResp.json()) as { token: string };
  assert.ok(pollJson.token.startsWith("dtagent_"));
  const devAuth = { Authorization: `Bearer ${pollJson.token}` };

  // HTTP-only commit, tree, and file read on dialtone-robot-chat succeed!
  const commitResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/code/dialtone-robot-chat/commit", {
      method: "POST",
      headers: { ...devAuth, "Content-Type": "application/json" },
      body: JSON.stringify({
        branch: "main",
        message: "Add README note from HTTP-only LLM",
        files: [{ path: "notes/llm.md", content: "Hello from claude-plugin-dev!\n" }],
      }),
    }),
    env,
    deps,
  );
  assert.equal(commitResp.status, 200);

  const fileResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/code/dialtone-robot-chat/file/notes/llm.md", {
      headers: devAuth,
    }),
    env,
    deps,
  );
  assert.equal(fileResp.status, 200);
  const fileJson = (await fileResp.json()) as { content: string };
  assert.equal(fileJson.content, "Hello from claude-plugin-dev!\n");

  // Denied writing to unrelated repo dialtone-earth
  const deniedCommit = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/code/dialtone-earth/commit", {
      method: "POST",
      headers: { ...devAuth, "Content-Type": "application/json" },
      body: JSON.stringify({
        message: "Should fail",
        files: [{ path: "hack.txt", content: "nope" }],
      }),
    }),
    env,
    deps,
  );
  assert.equal(deniedCommit.status, 403);

  // 6. Agent lifecycle control (start/stop) + attenuated delegation check
  const opsMint = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/agent/auth/mint", {
      method: "POST",
      headers: { ...superAuth, "Content-Type": "application/json" },
      body: JSON.stringify({
        agent_name: "metal-ops",
        channel: "metal",
        mode: "direct",
        bundles: ["bundle:channel-admin@metal"],
        ttl_sec: 1200,
      }),
    }),
    env,
    deps,
  );
  assert.equal(opsMint.status, 201);
  const opsJson = (await opsMint.json()) as { token: string };
  const opsAuth = { Authorization: `Bearer ${opsJson.token}` };

  const restartResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/agents/robot-chat/restart", {
      method: "POST",
      headers: { ...opsAuth, "Content-Type": "application/json" },
      body: JSON.stringify({ note: "rolling restart" }),
    }),
    env,
    deps,
  );
  assert.equal(restartResp.status, 200);

  // Delegated mint inside subset succeeds, but escalating to vault:discord fails (403)!
  const subOk = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/agent/auth/mint", {
      method: "POST",
      headers: { ...opsAuth, "Content-Type": "application/json" },
      body: JSON.stringify({
        agent_name: "camera-watcher",
        channel: "metal",
        scopes: ["camera:read@metal"],
        ttl_sec: 600,
      }),
    }),
    env,
    deps,
  );
  assert.equal(subOk.status, 201);

  const subEscalate = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/agent/auth/mint", {
      method: "POST",
      headers: { ...opsAuth, "Content-Type": "application/json" },
      body: JSON.stringify({
        agent_name: "evil-escalator",
        channel: "metal",
        vault_services: ["discord"],
        ttl_sec: 600,
      }),
    }),
    env,
    deps,
  );
  assert.equal(subEscalate.status, 403);

  // 7. Rotate invalidates old token immediately; Revoke invalidates new token + publishes revocation
  const rotateResp = await handleGatewayRequest(
    new Request(`https://dialtone.earth/api/agent/tokens/${exchJson.session_id}/rotate`, {
      method: "POST",
      headers: { ...superAuth, "Content-Type": "application/json" },
      body: JSON.stringify({ grace_sec: 0 }),
    }),
    env,
    deps,
  );
  assert.equal(rotateResp.status, 200);
  const rotJson = (await rotateResp.json()) as { token: string };

  const oldWhoami = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/agent/whoami", { headers: agentAuth }),
    env,
    deps,
  );
  assert.equal(oldWhoami.status, 401);

  const newWhoami = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/agent/whoami", {
      headers: { Authorization: `Bearer ${rotJson.token}` },
    }),
    env,
    deps,
  );
  assert.equal(newWhoami.status, 200);

  const revokeResp = await handleGatewayRequest(
    new Request(`https://dialtone.earth/api/agent/tokens/${exchJson.session_id}/revoke`, {
      method: "POST",
      headers: { ...superAuth, "Content-Type": "application/json" },
      body: JSON.stringify({ reason: "task finished" }),
    }),
    env,
    deps,
  );
  assert.equal(revokeResp.status, 200);

  const afterRevoke = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/agent/whoami", {
      headers: { Authorization: `Bearer ${rotJson.token}` },
    }),
    env,
    deps,
  );
  assert.equal(afterRevoke.status, 401);

  const revFeed = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/revocations"),
    env,
    deps,
  );
  assert.equal(revFeed.status, 200);
  const revJson = (await revFeed.json()) as { revoked_grant_ids: string[] };
  assert.ok(revJson.revoked_grant_ids.includes(exchJson.grant_id));
});
