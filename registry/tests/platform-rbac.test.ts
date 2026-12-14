import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";

import { handleGatewayRequest } from "../worker/gateway.ts";
import {
  canDeployFleet,
  canPublishCorePlugin,
  canReadRepo,
  canWriteRepo,
  loadRbacState,
} from "../worker/rbac.ts";

function createMemoryKv() {
  const store = new Map<string, string>();
  return {
    store,
    async get(key: string) {
      return store.has(key) ? store.get(key)! : null;
    },
    async put(key: string, value: string) {
      store.set(key, String(value));
    },
    async delete(key: string) {
      store.delete(key);
    },
  };
}

function pkceChallenge(verifier: string): string {
  return createHash("sha256").update(verifier).digest("base64url");
}

async function signInCli(
  env: Record<string, unknown>,
  deps: { sendEmail: (payload: { to: string; text: string }) => Promise<void> },
  email: string,
  verifier: string,
  sent: Array<{ to: string; text: string }>,
): Promise<string> {
  const start = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/cli/auth/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email,
        code_challenge: pkceChallenge(verifier),
        device_name: "rbac-test-host",
      }),
    }),
    env as never,
    deps as never,
  );
  assert.equal(start.status, 200, await start.clone().text());
  const startData = (await start.json()) as { state: string };

  const approve = await handleGatewayRequest(
    new Request("https://dialtone.earth/auth/cli-verify", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ state: startData.state }),
    }),
    env as never,
    deps as never,
  );
  assert.equal(approve.status, 200);

  const poll = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/cli/auth/poll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ state: startData.state, code_verifier: verifier }),
    }),
    env as never,
    deps as never,
  );
  assert.equal(poll.status, 200);
  const pollData = (await poll.json()) as { token: string };
  assert.ok(pollData.token);
  return pollData.token;
}

test("dialtone.earth Platform RBAC enforces core:dialtone/video/assembler/plugins, plugin_publish, fleet_deploy, and immediate revocation", async () => {
  const kv = createMemoryKv();
  const sent: Array<{ to: string; text: string }> = [];
  const env = {
    DIALTONE_AUTH_TOKENS: kv,
    OWNER_EMAIL: "timcash@gmail.com",
    SESSION_SIGNING_KEY: "test-platform-rbac-signing-key-32bytes",
    MAGIC_LINK_ALLOWLIST: "dialtone.earth=timcash@gmail.com",
  };
  const deps = {
    sendEmail: async (payload: { to: string; text: string }) => {
      sent.push(payload);
    },
  };

  // 1. Unauthenticated requests fail closed with 401
  assert.equal(
    (await handleGatewayRequest(new Request("https://dialtone.earth/api/platform/rbac/whoami"), env as never, deps as never)).status,
    401,
  );
  assert.equal(
    (await handleGatewayRequest(new Request("https://dialtone.earth/api/admin/platform-rbac"), env as never, deps as never)).status,
    401,
  );

  // 2. Superuser signs in and grants scoped platform RBAC to sdk-dev@example.com
  const adminToken = await signInCli(env, deps, "timcash@gmail.com", "verifier-admin-1234567890", sent);
  const adminHdr = { Authorization: `Bearer ${adminToken}`, "Content-Type": "application/json" };

  const grantRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/admin/platform-rbac", {
      method: "POST",
      headers: adminHdr,
      body: JSON.stringify({
        email: "sdk-dev@example.com",
        scopes: {
          "core:dialtone": "none",
          "core:video": "read",
          "core:assembler": "write",
          "core:plugins": "read",
        },
        plugin_publish: "build_verify",
        fleet_deploy: "none",
        note: "Assembler SDK & read-only video engineer",
      }),
    }),
    env as never,
    deps as never,
  );
  assert.equal(grantRes.status, 200);
  const grantData = (await grantRes.json()) as {
    ok: boolean;
    grant: { scopes: Record<string, string>; plugin_publish: string; fleet_deploy: string };
    effective_repos: Array<{ repo: string; role: string }>;
  };
  assert.equal(grantData.ok, true);
  assert.equal(grantData.grant.scopes["core:assembler"], "write");
  assert.equal(grantData.grant.scopes["core:video"], "read");
  assert.ok(grantData.effective_repos.some((r) => r.repo === "assembler" && r.role === "write"));
  assert.ok(grantData.effective_repos.some((r) => r.repo === "dialtone-video" && r.role === "read"));

  // Verify exact repo & deploy enforcement in RBAC engine
  const state = await loadRbacState(env as never);
  assert.equal(canWriteRepo(env as never, state, "sdk-dev@example.com", "assembler"), true);
  assert.equal(canWriteRepo(env as never, state, "sdk-dev@example.com", "dialtone-assembler"), true);
  assert.equal(canReadRepo(env as never, state, "sdk-dev@example.com", "dialtone-video"), true);
  assert.equal(canWriteRepo(env as never, state, "sdk-dev@example.com", "dialtone-video"), false);
  assert.equal(canReadRepo(env as never, state, "sdk-dev@example.com", "dialtone"), false);
  assert.equal(canReadRepo(env as never, state, "sdk-dev@example.com", "dialtone-robot-chat"), true);
  assert.equal(canPublishCorePlugin(env as never, state, "sdk-dev@example.com", "build_verify"), true);
  assert.equal(canPublishCorePlugin(env as never, state, "sdk-dev@example.com", "deploy_prod"), false);
  assert.equal(canDeployFleet(env as never, state, "sdk-dev@example.com", "deploy_staging"), false);

  // 3. sdk-dev@example.com can sign in and inspect their own platform scopes via /api/platform/rbac/whoami
  const devToken = await signInCli(env, deps, "sdk-dev@example.com", "verifier-dev-1234567890", sent);
  const devHdr = { Authorization: `Bearer ${devToken}`, "Content-Type": "application/json" };

  const whoamiRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/platform/rbac/whoami", { headers: devHdr }),
    env as never,
    deps as never,
  );
  assert.equal(whoamiRes.status, 200);
  const whoami = (await whoamiRes.json()) as {
    is_superuser: boolean;
    scopes: Record<string, string>;
    plugin_publish: string;
    fleet_deploy: string;
  };
  assert.equal(whoami.is_superuser, false);
  assert.equal(whoami.scopes["core:assembler"], "write");
  assert.equal(whoami.scopes["core:dialtone"], "none");
  assert.equal(whoami.plugin_publish, "build_verify");
  assert.equal(whoami.fleet_deploy, "none");

  // 4. Non-superuser is strictly blocked (403) from admin platform RBAC mutation & listing
  assert.equal(
    (await handleGatewayRequest(new Request("https://dialtone.earth/api/admin/platform-rbac", { headers: devHdr }), env as never, deps as never)).status,
    403,
  );
  assert.equal(
    (
      await handleGatewayRequest(
        new Request("https://dialtone.earth/api/admin/platform-rbac", {
          method: "POST",
          headers: devHdr,
          body: JSON.stringify({ email: "sdk-dev@example.com", fleet_deploy: "deploy_prod" }),
        }),
        env as never,
        deps as never,
      )
    ).status,
    403,
  );

  // 5. Superuser revokes sdk-dev@example.com -> immediate zero scopes
  const revRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/admin/platform-rbac/sdk-dev%40example.com", {
      method: "DELETE",
      headers: adminHdr,
    }),
    env as never,
    deps as never,
  );
  assert.equal(revRes.status, 200);
  assert.equal(((await revRes.json()) as { revoked: boolean }).revoked, true);

  const afterRev = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/platform/rbac/whoami", { headers: devHdr }),
    env as never,
    deps as never,
  );
  assert.equal(afterRev.status, 200);
  const afterData = (await afterRev.json()) as { scopes: Record<string, string>; repos: unknown[] };
  assert.equal(afterData.scopes["core:assembler"], "none");
  assert.equal(afterData.scopes["core:video"], "none");
  assert.equal(afterData.repos.length, 0);
});
