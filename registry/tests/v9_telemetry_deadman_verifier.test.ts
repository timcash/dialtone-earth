import assert from "node:assert/strict";
import test from "node:test";
import { handleVideoControlRoute, type VideoControlEnv } from "../worker/video-control.ts";

// V9: Zero fabricated 6-zero joints on missing/incomplete telemetry, stale-telemetry
// motion inhibit, and bounded operator heartbeat deadman (<=500ms on active motion).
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

async function invoke(env: VideoControlEnv, method: string, path: string, email: string, body?: unknown, nowMs = 1_797_200_300_000) {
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

test("V9-1: missing, errored, or incomplete telemetry NEVER fabricates [0,0,0,0,0,0] joints", async () => {
  const badCases: Array<{ name: string; origin?: VideoControlEnv["METAL_ORIGIN"] }> = [
    { name: "unbound METAL_ORIGIN", origin: undefined },
    {
      name: "upstream HTTP 503",
      origin: {
        async fetch() {
          return new Response("unavailable", { status: 503 });
        },
      },
    },
    {
      name: "truncated 3-axis actual_rad",
      origin: {
        async fetch() {
          return new Response(JSON.stringify({ ok: true, connected: true, actual_rad: [0.1, 0.2, 0.3] }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        },
      },
    },
    {
      name: "non-finite null axis entry",
      origin: {
        async fetch() {
          return new Response(JSON.stringify({ ok: true, connected: true, actual_rad: [0.1, null, 0.3, 0, 0, 0] }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        },
      },
    },
  ];

  for (const tc of badCases) {
    const kv = makeMemoryKv();
    await seedMetalChannel(kv);
    const env: VideoControlEnv = {
      OWNER_EMAIL: "timcash@gmail.com",
      DIALTONE_AUTH_TOKENS: kv,
      MESH_ORIGIN_TOKEN: tc.origin ? "origin-secret-token-123456" : undefined,
      METAL_ORIGIN: tc.origin,
    };

    const res = await invoke(env, "GET", "/api/channels/metal/robot-chat/telemetry", "timcash@gmail.com");
    const joints = res.json.actual_rad;
    const isZeroFabrication =
      Array.isArray(joints) && joints.length === 6 && joints.every((v: unknown) => v === 0);
    assert.equal(
      isZeroFabrication,
      false,
      `V9 ZERO-JOINT FABRICATION (${tc.name}): must NEVER synthesize [0,0,0,0,0,0] on missing/invalid telemetry`,
    );
    assert.equal(
      res.json.telemetry_valid,
      false,
      `V9 VALIDITY (${tc.name}): expected telemetry_valid=false`,
    );
    assert.equal(
      res.json.connected,
      false,
      `V9 CONNECTED (${tc.name}): expected connected=false`,
    );
  }
});

test("V9-2 & V9-3: stale telemetry (>500ms) and expired operator heartbeat (>500ms deadman) inhibit live motion", async () => {
  const kv = makeMemoryKv();
  await seedMetalChannel(kv);
  const t0 = 1_797_200_400_000;
  let telemetryTsIso = new Date(t0 - 2000).toISOString(); // 2000ms stale!
  let upstreamMotionCalls = 0;

  const env: VideoControlEnv = {
    OWNER_EMAIL: "timcash@gmail.com",
    DIALTONE_AUTH_TOKENS: kv,
    MESH_ORIGIN_TOKEN: "origin-secret-token-123456",
    METAL_ORIGIN: {
      async fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
        const req = input instanceof Request ? input : new Request(input, init);
        const u = new URL(req.url);
        if (u.pathname === "/api/robot-chat/telemetry") {
          return new Response(
            JSON.stringify({
              ok: true,
              connected: true,
              actual_rad: [0.1, -0.2, 0.3, 0, 0.1, 0],
              drives_enabled: true,
              all_op_enabled: true,
              estop_active: false,
              source_timestamp: telemetryTsIso,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        if (u.pathname === "/api/robot-chat/prompt") {
          upstreamMotionCalls++;
          return new Response(JSON.stringify({ ok: true, lines: ["moved"] }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
        return new Response(JSON.stringify({ ok: true, entries: [] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      },
    },
  };

  // Claim P0 lease at t0 with fresh video governor.
  await invoke(env, "POST", "/api/channels/metal/control/claim", "timcash@gmail.com", { device: "tim-iphone" }, t0);
  await kv.put(
    "channel:video:gov:v1:metal",
    JSON.stringify({
      host: "build-1",
      shed_level: 1,
      shed_label: "L1",
      p0_active: true,
      p0_holder: "timcash@gmail.com",
      p0_rtt_ms: 22,
      p0_fps: 30,
      age_ms: 30,
      measured: true,
      wan_tx_mbps: 2.0,
      wan_cap_mbps: 8.0,
      watchers_count: 0,
      relay_active: true,
      relay_rendition: "video/mosaic-low",
      updated_at: new Date(t0 - 20).toISOString(),
    }),
  );

  // 1. Stale telemetry (>500ms) surfaces stale:true and inhibits live motion.
  const tel = await invoke(env, "GET", "/api/channels/metal/robot-chat/telemetry", "timcash@gmail.com", undefined, t0);
  assert.equal(tel.json.source_timestamp, telemetryTsIso, "V9 SOURCE TS: must preserve upstream source_timestamp");
  assert.equal(tel.json.stale, true, "V9 STALE TELEMETRY: 2000ms-old telemetry must set stale=true");

  const staleMove = await invoke(
    env,
    "POST",
    "/api/channels/metal/robot-chat/chat",
    "timcash@gmail.com",
    { prompt: "move j1 +2", target: "jetson-13", dry_run: false },
    t0 + 50,
  );
  assert.ok(
    staleMove.status === 409 || staleMove.status === 503,
    `V9 STALE INHIBIT: live motion must be rejected when telemetry is stale (>500ms), got ${staleMove.status}`,
  );
  assert.equal(upstreamMotionCalls, 0);

  // 2. Refresh telemetry to fresh, but let operator control heartbeat go silent for 650ms (>500ms deadman).
  const tDeadman = t0 + 650;
  telemetryTsIso = new Date(tDeadman - 20).toISOString();
  const deadmanMove = await invoke(
    env,
    "POST",
    "/api/channels/metal/robot-chat/chat",
    "timcash@gmail.com",
    { prompt: "move j1 +2", target: "jetson-13", dry_run: false },
    tDeadman,
  );
  assert.ok(
    deadmanMove.status === 403 || deadmanMove.status === 409 || deadmanMove.status === 503,
    `V9 DEADMAN: live motion after 650ms heartbeat silence (>500ms deadman) must be rejected, got ${deadmanMove.status}`,
  );
  assert.equal(upstreamMotionCalls, 0, "V9 DEADMAN: expired heartbeat must never dispatch live motion upstream");
});

