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

function pkceChallenge(verifier) {
  return createHash("sha256").update(verifier).digest("base64url");
}

async function signInCli(env, deps, email, verifier) {
  const start = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/cli/auth/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email,
        code_challenge: pkceChallenge(verifier),
        device_name: "test-devbox",
      }),
    }),
    env,
    deps,
  );
  assert.equal(start.status, 200);
  const { state } = await start.json();

  const verify = await handleGatewayRequest(
    new Request("https://dialtone.earth/auth/cli-verify", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ state }),
    }),
    env,
    deps,
  );
  assert.equal(verify.status, 200);

  const poll = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/cli/auth/poll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ state, code_verifier: verifier }),
    }),
    env,
    deps,
  );
  assert.equal(poll.status, 200);
  return poll.json();
}

test("per-plugin email invite RBAC hosts dialtone + plugins with zero GitHub and enforces scoped read/write/revoke", async () => {
  const kv = createMemoryKv();
  const r2 = createMemoryR2();
  const sentEmails = [];
  const ownerToken = "owner-live-token-secret-9876543210";
  const env = {
    DIALTONE_AUTH_TOKENS: kv,
    DIALTONE_REGISTRY: r2,
    OWNER_EMAIL: "timcash@gmail.com",
    LIVE_CONTROL_TOKEN: ownerToken,
    SESSION_SECRET: "session-secret-0123456789abcdef0123456789abcdef",
  };
  const deps = {
    nowSec: () => 1765000000,
    sendEmail: async (payload) => {
      sentEmails.push(payload);
      return { ok: true };
    },
  };

  // 1. Superuser pushes dialtone + two plugins to dialtone.earth R2
  for (const [repo, sha] of [
    ["dialtone", "1111111111111111111111111111111111111111"],
    ["dialtone-video", "2222222222222222222222222222222222222222"],
    ["dialtone-robot-chat", "3333333333333333333333333333333333333333"],
  ]) {
    const pushResp = await handleGatewayRequest(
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
    assert.equal(pushResp.status, 200);
  }

  // 2. Superuser invites alice@example.com with write access ONLY to dialtone-video + dialtone-robot-chat
  const inviteAlice = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/admin/dialtone/repos", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${ownerToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        email: "alice@example.com",
        repos: ["dialtone-video", "dialtone-robot-chat"],
        role: "write",
        send_invite: true,
      }),
    }),
    env,
    deps,
  );
  assert.equal(inviteAlice.status, 200);
  const inviteAliceBody = await inviteAlice.json();
  assert.equal(inviteAliceBody.ok, true);
  assert.equal(inviteAliceBody.invite_sent, true);
  assert.equal(sentEmails.length, 1);
  assert.equal(sentEmails[0].to, "alice@example.com");
  assert.match(sentEmails[0].text, /dialtone-video/);
  assert.match(sentEmails[0].text, /dialtone-robot-chat/);
  assert.match(sentEmails[0].text, /dialtone-earth auth login alice@example\.com/);
  assert.doesNotMatch(sentEmails[0].text, /github\.com/i);

  // 3. Superuser invites bob@example.com with read-only access to dialtone
  const inviteBob = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/admin/dialtone/repos", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${ownerToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        email: "bob@example.com",
        repos: ["dialtone"],
        role: "read",
        send_invite: false,
      }),
    }),
    env,
    deps,
  );
  assert.equal(inviteBob.status, 200);

  // 4. Superuser /dialtone/admin page renders hosted repos + collaborator permissions + invite form
  const adminPage = await handleGatewayRequest(
    new Request("https://dialtone.earth/dialtone/admin", {
      headers: { Authorization: `Bearer ${ownerToken}` },
    }),
    env,
    deps,
  );
  assert.equal(adminPage.status, 200);
  const adminHtml = await adminPage.text();
  assert.match(adminHtml, /HOSTED CODE &amp; PLUGIN REPOSITORIES/);
  assert.match(adminHtml, /dialtone-video/);
  assert.match(adminHtml, /alice@example\.com/);
  assert.match(adminHtml, /repo-invite-form/);

  // 5. Alice signs in via PKCE email flow (zero channel membership required!)
  const aliceAuth = await signInCli(env, deps, "alice@example.com", "alice-pkce-verifier-0123456789abcdef");
  assert.equal(aliceAuth.status, "approved");
  assert.ok(aliceAuth.token.startsWith("dtcli_"));
  assert.deepEqual(aliceAuth.repos, [
    { repo: "dialtone-robot-chat", role: "write" },
    { repo: "dialtone-video", role: "write" },
  ]);

  // 6. Alice sees ONLY dialtone-robot-chat and dialtone-video in /api/code (NOT dialtone)
  const aliceList = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/code", {
      headers: { Authorization: `Bearer ${aliceAuth.token}` },
    }),
    env,
    deps,
  );
  assert.equal(aliceList.status, 200);
  const aliceListJson = await aliceList.json();
  assert.deepEqual(
    aliceListJson.repos.map((r) => r.name),
    ["dialtone-robot-chat", "dialtone-video"],
  );

  // 7. Alice CAN push dialtone-video, release dialtone-video, and publish plugin robot-chat
  const alicePushOk = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/code/dialtone-video/push", {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${aliceAuth.token}`,
        "X-Dialtone-Branch": "main",
        "X-Dialtone-Sha": "4444444444444444444444444444444444444444",
        "X-Dialtone-Subject": "alice video fix",
      },
      body: new TextEncoder().encode("bundle-alice-video"),
    }),
    env,
    deps,
  );
  assert.equal(alicePushOk.status, 200);
  const alicePushJson = await alicePushOk.json();
  assert.equal(alicePushJson.pushed_by, "alice@example.com");

  const alicePluginOk = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/plugins/robot-chat", {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${aliceAuth.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ version: "0.2.1", repo: "dialtone-robot-chat", description: "alice update" }),
    }),
    env,
    deps,
  );
  assert.equal(alicePluginOk.status, 200);

  // 8. Alice gets 403 on dialtone (read, push, release, plugin)
  for (const req of [
    new Request("https://dialtone.earth/api/code/dialtone", {
      headers: { Authorization: `Bearer ${aliceAuth.token}` },
    }),
    new Request("https://dialtone.earth/api/code/dialtone/bundle", {
      headers: { Authorization: `Bearer ${aliceAuth.token}` },
    }),
    new Request("https://dialtone.earth/api/code/dialtone/push", {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${aliceAuth.token}`,
        "X-Dialtone-Branch": "main",
        "X-Dialtone-Sha": "5555555555555555555555555555555555555555",
      },
      body: new TextEncoder().encode("denied"),
    }),
    new Request("https://dialtone.earth/api/releases/dialtone/v0.9.9", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${aliceAuth.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ sha: "5555555" }),
    }),
  ]) {
    const resp = await handleGatewayRequest(req, env, deps);
    assert.equal(resp.status, 403, `expected 403 for ${req.method} ${req.url}`);
  }

  // 9. Bob (read-only on dialtone) CAN download bundle, CANNOT push
  const bobAuth = await signInCli(env, deps, "bob@example.com", "bob-pkce-verifier-0123456789abcdef");
  const bobBundle = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/code/dialtone/bundle", {
      headers: { Authorization: `Bearer ${bobAuth.token}` },
    }),
    env,
    deps,
  );
  assert.equal(bobBundle.status, 200);

  const bobPushDenied = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/code/dialtone/push", {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${bobAuth.token}`,
        "X-Dialtone-Branch": "main",
        "X-Dialtone-Sha": "6666666666666666666666666666666666666666",
      },
      body: new TextEncoder().encode("denied"),
    }),
    env,
    deps,
  );
  assert.equal(bobPushDenied.status, 403);

  // 10. Superuser revokes Alice's access to dialtone-video -> immediate 403
  const revoke = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/admin/dialtone/repos?email=alice@example.com&repo=dialtone-video", {
      method: "DELETE",
      headers: { Authorization: `Bearer ${ownerToken}` },
    }),
    env,
    deps,
  );
  assert.equal(revoke.status, 200);

  const aliceAfterRevoke = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/code/dialtone-video", {
      headers: { Authorization: `Bearer ${aliceAuth.token}` },
    }),
    env,
    deps,
  );
  assert.equal(aliceAfterRevoke.status, 403);

  // Alice still retains dialtone-robot-chat
  const aliceStillHasRobotChat = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/code/dialtone-robot-chat", {
      headers: { Authorization: `Bearer ${aliceAuth.token}` },
    }),
    env,
    deps,
  );
  assert.equal(aliceStillHasRobotChat.status, 200);
});
