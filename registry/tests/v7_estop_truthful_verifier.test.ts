import assert from "node:assert/strict";
import test from "node:test";
import { handleVideoControlRoute, type VideoControlEnv } from "../worker/video-control.ts";

// V7: Truthful non-LLM E-stop verifier (0 false estop_active:true under fault injection,
// dedicated non-LLM stop lane, and unconditional motion-inhibit latch).
// Locked in TEST_LOCK for goal robot-chat-safety-hardening.

function makeMemoryKv() {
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
  };
}

async function seedMetalChannel(kv: ReturnType<typeof makeMemoryKv>) {
  await kv.put(
    "rbac:state:v1",
    JSON.stringify({
      channels: {
        metal: {
          slug: "metal",
          label: "Metal Channel",
          default_plugins: ["video", "robot-chat"],
          authorized_plugins: {
            video: { plugin: "video", version: "latest", default_install: true, authorized_by: "system", updated_at: "2026-12-12T00:00:00Z" },
            "robot-chat": { plugin: "robot-chat", version: "latest", default_install: true, authorized_by: "system", updated_at: "2026-12-12T00:00:00Z" },
          },
          members: {
            "timcash@gmail.com": { email: "timcash@gmail.com", role: "admin", added_by: "system", updated_at: "2026-12-12T00:00:00Z" },
            "alice@example.com": { email: "alice@example.com", role: "viewer", added_by: "timcash@gmail.com", updated_at: "2026-12-12T00:00:00Z" },
          },
          updated_at: "2026-12-12T00:00:00Z",
        },
      },
      repos: {},
    }),
  );
}

async function invoke(env: VideoControlEnv, method: string, path: string, email: string, body?: unknown, nowMs = 1_797_200_000_000) {
  const url = new URL(`https://dialtone.earth${path}`);
  const req = new Request(url.toString(), {
    method,
    headers: body ? { "Content-Type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
  const res = await handleVideoControlRoute({
    request: req,
    url,
    env,
    actorEmail: email,
    securityHeaders: {},
    nowMs,
  });
  assert.ok(res, `expected response for ${method} ${path}`);
  const json = (await res.json()) as Record<string, any>;
  return { status: res.status, json };
}

test("V7-1: E-stop fault injection yields 0 false estop_active:true responses and returns UNCONFIRMED", async () => {
  const faultCases: Array<{ name: string; origin?: VideoControlEnv["METAL_ORIGIN"] }> = [
    { name: "unbound METAL_ORIGIN", origin: undefined },
    {
      name: "upstream HTTP 500",
      origin: {
        async fetch() {
          return new Response(JSON.stringify({ ok: false, error: "gateway unavailable" }), {
            status: 500,
            headers: { "Content-Type": "application/json" },
          });
        },
      },
    },
    {
      name: "upstream network error / timeout",
      origin: {
        async fetch() {
          throw new Error("connect ETIMEDOUT");
        },
      },
    },
    {
      name: "upstream non-JSON 502 HTML",
      origin: {
        async fetch() {
          return new Response("<html>502 Bad Gateway</html>", {
            status: 502,
            headers: { "Content-Type": "text/html" },
          });
        },
      },
    },
    {
      name: "upstream ok:false estop_active:false",
      origin: {
        async fetch() {
          return new Response(JSON.stringify({ ok: false, estop_active: false, error: "bus down" }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        },
      },
    },
  ];

  for (const tc of faultCases) {
    const kv = makeMemoryKv();
    await seedMetalChannel(kv);
    const env: VideoControlEnv = {
      OWNER_EMAIL: "timcash@gmail.com",
      DIALTONE_AUTH_TOKENS: kv,
      MESH_ORIGIN_TOKEN: tc.origin ? "origin-secret-token-123456" : undefined,
      METAL_ORIGIN: tc.origin,
    };

    const res = await invoke(env, "POST", "/api/channels/metal/robot-chat/estop", "alice@example.com");
    assert.ok(
      res.status >= 500,
      `V7 FAULT (${tc.name}): expected non-2xx (>=500) unconfirmed status, got ${res.status}`,
    );
    assert.equal(res.json.ok, false, `V7 FAULT (${tc.name}): ok must be false`);
    assert.notEqual(
      res.json.estop_active,
      true,
      `V7 FAULT (${tc.name}): MUST NEVER report estop_active:true without robot-gateway confirmation`,
    );
    assert.equal(
      res.json.estop_confirmed,
      false,
      `V7 FAULT (${tc.name}): expected estop_confirmed=false`,
    );
    assert.notEqual(
      res.json.backend,
      "edge-fallback",
      `V7 FAULT (${tc.name}): must never return fake edge-fallback E-stop`,
    );
    assert.equal(
      String(res.json.status || res.json.estop_status || "").toLowerCase(),
      "unconfirmed",
      `V7 FAULT (${tc.name}): expected status='unconfirmed'`,
    );
  }
});

test("V7-2: E-stop uses a dedicated non-LLM stop lane and confirms only on upstream gateway ACK", async () => {
  const kv = makeMemoryKv();
  await seedMetalChannel(kv);
  const seenPaths: string[] = [];
  const env: VideoControlEnv = {
    OWNER_EMAIL: "timcash@gmail.com",
    DIALTONE_AUTH_TOKENS: kv,
    MESH_ORIGIN_TOKEN: "origin-secret-token-123456",
    METAL_ORIGIN: {
      async fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
        const req = input instanceof Request ? input : new Request(input, init);
        const u = new URL(req.url);
        seenPaths.push(u.pathname);
        if (u.pathname.includes("estop") || u.pathname.endsWith("/stop")) {
          return new Response(
            JSON.stringify({
              ok: true,
              estop_active: true,
              estop_confirmed: true,
              device_id: "r0005_arm",
              lines: ["E-STOP CONFIRMED by robot-gateway"],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        return new Response(JSON.stringify({ ok: true, entries: [] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      },
    },
  };

  // Non-control member Alice triggers E-stop unconditionally.
  const res = await invoke(env, "POST", "/api/channels/metal/robot-chat/estop", "alice@example.com");
  assert.equal(res.status, 200, `V7 DEDICATED STOP: expected 200 on confirmed ACK, got ${res.status}`);
  assert.equal(res.json.ok, true);
  assert.equal(res.json.estop_active, true);
  assert.equal(res.json.estop_confirmed, true);

  // Must NEVER route E-stop through the LLM /api/robot-chat/prompt endpoint.
  assert.ok(
    !seenPaths.some((p) => p.includes("/robot-chat/prompt")),
    `V7 NON-LLM LANE: E-stop must NOT travel through LLM chat endpoint /api/robot-chat/prompt (seen: ${seenPaths.join(", ")})`,
  );
  assert.ok(
    seenPaths.some((p) => p.includes("estop") || p.endsWith("/stop")),
    `V7 DEDICATED LANE: expected dedicated /estop or /stop upstream route (seen: ${seenPaths.join(", ")})`,
  );
});

