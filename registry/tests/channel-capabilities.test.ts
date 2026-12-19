import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { handleGatewayRequest } from "../worker/gateway.ts";

class MemoryKV {
  store = new Map<string, string>();
  async get(k: string) { return this.store.get(k) ?? null; }
  async put(k: string, v: string) { this.store.set(k, String(v)); }
  async delete(k: string) { this.store.delete(k); }
  async list(opts?: { prefix?: string }) {
    const keys = [...this.store.keys()]
      .filter((k) => !opts?.prefix || k.startsWith(opts.prefix))
      .map((name) => ({ name }));
    return { keys, list_complete: true };
  }
}

function pkceChallenge(verifier: string): string {
  return createHash("sha256").update(verifier).digest("base64url");
}

async function signInCli(env: Record<string, unknown>, deps: Record<string, unknown>, email: string) {
  const verifier = "build-cap-test-verifier-0123456789abcdef0123456789abcdef";
  const start = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/cli/auth/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, code_challenge: pkceChallenge(verifier), device_name: "cap-test" }),
    }),
    env as never,
    deps as never,
  );
  assert.equal(start.status, 200);
  const startJson = (await start.json()) as { state: string };

  const approve = await handleGatewayRequest(
    new Request("https://dialtone.earth/auth/cli-verify", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ state: startJson.state }),
    }),
    env as never,
    deps as never,
  );
  assert.equal(approve.status, 200);

  const poll = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/cli/auth/poll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ state: startJson.state, code_verifier: verifier }),
    }),
    env as never,
    deps as never,
  );
  assert.equal(poll.status, 200);
  const pollJson = (await poll.json()) as { token: string };
  assert.ok(pollJson.token, "CLI token issued");
  return pollJson.token;
}

test("channel /api/channels/metal/capabilities stores and resolves capability-to-host pointers", async () => {
  const kv = new MemoryKV();
  const env = {
    DIALTONE_AUTH_TOKENS: kv,
    OWNER_EMAIL: "timcash@gmail.com",
    SESSION_SECRET: "test-secret-0123456789abcdef0123456789abcdef",
  };
  const deps = {
    nowSec: () => 1797250000,
    sendMagicLink: async () => ({ sent: true }),
  };

  // Unauthenticated GET must fail closed (401)
  const unauth = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/capabilities"),
    env as never,
    deps as never,
  );
  assert.equal(unauth.status, 401);

  const ownerTok = await signInCli(env, deps, "timcash@gmail.com");

  // Register rosie (iOS/macOS) and legion (UE 5.8/Win64)
  const pRosie = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/capabilities", {
      method: "POST",
      headers: { Authorization: `Bearer ${ownerTok}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        node: "rosie",
        os: "darwin",
        arch: "arm64",
        cpu_cores: 12,
        offers: [
          { capability: "build:ios", plugin: "build", endpoint: "dialtone://rosie/build", summary: "Xcode iOS builder", max_jobs: 2, priority: 10 },
          { capability: "build:rust", plugin: "build", endpoint: "dialtone://rosie/build", summary: "macOS Rust builder", max_jobs: 2, priority: 5 },
        ],
      }),
    }),
    env as never,
    deps as never,
  );
  assert.equal(pRosie.status, 200);

  const pLegion = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/capabilities", {
      method: "POST",
      headers: { Authorization: `Bearer ${ownerTok}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        node: "legion",
        os: "windows",
        arch: "amd64",
        cpu_cores: 16,
        offers: [
          { capability: "build:unreal-5.8", plugin: "build", endpoint: "dialtone://legion/build", summary: "UE 5.8 Win64/Quest/SteamDeck", max_jobs: 2, priority: 10 },
          { capability: "build:rust", plugin: "build", endpoint: "dialtone://legion/build", summary: "Win64 Rust builder", max_jobs: 4, priority: 20 },
        ],
      }),
    }),
    env as never,
    deps as never,
  );
  assert.equal(pLegion.status, 200);

  const getAll = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/capabilities", {
      headers: { Authorization: `Bearer ${ownerTok}` },
    }),
    env as never,
    deps as never,
  );
  assert.equal(getAll.status, 200);
  const body = (await getAll.json()) as {
    capability_hosts: Record<string, Array<{ node: string; priority: number }>>;
    hosts: Array<{ node: string }>;
  };
  assert.equal(body.hosts.length, 2);
  assert.equal(body.capability_hosts["build:ios"][0].node, "rosie");
  assert.equal(body.capability_hosts["build:unreal-5.8"][0].node, "legion");
  assert.equal(body.capability_hosts["build:rust"][0].node, "legion");
  assert.equal(body.capability_hosts["build:rust"][1].node, "rosie");

  // Delete rosie removes it cleanly
  const del = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/capabilities?node=rosie", {
      method: "DELETE",
      headers: { Authorization: `Bearer ${ownerTok}` },
    }),
    env as never,
    deps as never,
  );
  assert.equal(del.status, 200);
  const afterDel = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/capabilities?cap=build:ios", {
      headers: { Authorization: `Bearer ${ownerTok}` },
    }),
    env as never,
    deps as never,
  );
  const afterJson = (await afterDel.json()) as { capability_hosts: Record<string, unknown[]> };
  assert.equal(afterJson.capability_hosts["build:ios"], undefined);
});
