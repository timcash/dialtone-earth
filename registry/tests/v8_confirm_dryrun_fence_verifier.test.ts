import assert from "node:assert/strict";
import test from "node:test";
import { handleVideoControlRoute, type VideoControlEnv } from "../worker/video-control.ts";

// V8: dry_run preservation across upstream hops, single-use target/operator/TTL-bound
// confirm tokens, and E-stop generation fencing against reordered/replayed confirms.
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

async function invoke(env: VideoControlEnv, method: string, path: string, email: string, body?: unknown, nowMs = 1_797_200_100_000) {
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

test("V8-1: dry_run:true is forwarded intact to upstream MHS and never dispatches confirmToken", async () => {
  const kv = makeMemoryKv();
  await seedMetalChannel(kv);
  const seenPrompts: Array<Record<string, any>> = [];
  const t0 = 1_797_200_100_000;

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
              source_timestamp: new Date(t0 - 20).toISOString(),
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        if (u.pathname === "/api/robot-chat/prompt") {
          const parsed = (await req.json()) as Record<string, any>;
          seenPrompts.push(parsed);
          return new Response(
            JSON.stringify({
              ok: true,
              via: "claude",
              level: "ok",
              target: parsed.target,
              lines: ["DRY-RUN preview ready"],
              confirmToken: "tok_preview_001",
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

  // Send dry_run: true WITH a stale confirm_token -> dry_run must survive and confirmToken must be stripped!
  const res = await invoke(
    env,
    "POST",
    "/api/channels/metal/robot-chat/chat",
    "timcash@gmail.com",
    { prompt: "move j1 +3", target: "jetson-13", dry_run: true, confirm_token: "should-not-execute" },
    t0,
  );
  assert.equal(res.status, 200);
  assert.equal(seenPrompts.length, 1, "expected 1 upstream prompt call");
  assert.equal(
    seenPrompts[0].dry_run,
    true,
    `V8 DRY-RUN DROPPED: upstream MHS payload missing dry_run:true (got ${JSON.stringify(seenPrompts[0])})`,
  );
  assert.equal(
    seenPrompts[0].confirmToken,
    undefined,
    "V8 DRY-RUN SAFETY: dry_run:true request must never forward confirmToken to execute live motion",
  );
});

test("V8-2 & V8-3: confirm token is single-use, target/operator/TTL-bound, and invalidated by E-stop", async () => {
  const kv = makeMemoryKv();
  await seedMetalChannel(kv);
  let upstreamExecCount = 0;
  let estopActive = false;
  let tokenSeq = 0;
  let nowMs = 1_797_200_200_000;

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
              estop_active: estopActive,
              source_timestamp: new Date(nowMs - 20).toISOString(),
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        if (u.pathname.includes("estop") || u.pathname.endsWith("/stop")) {
          estopActive = true;
          return new Response(
            JSON.stringify({ ok: true, estop_active: true, estop_confirmed: true, lines: ["STOPPED"] }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        if (u.pathname === "/api/robot-chat/prompt") {
          const parsed = (await req.json()) as Record<string, any>;
          if (parsed.confirmToken) {
            upstreamExecCount++;
            return new Response(
              JSON.stringify({ ok: true, via: "mhs", level: "ok", target: parsed.target, lines: ["Executed"] }),
              { status: 200, headers: { "Content-Type": "application/json" } },
            );
          }
          tokenSeq++;
          return new Response(
            JSON.stringify({
              ok: true,
              via: "claude",
              level: "ok",
              target: parsed.target,
              lines: ["Proposed move j1 +2"],
              confirmToken: `tok_bound_${tokenSeq}`,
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

  // Tim claims P0 control lease and sets measured healthy video governor so live confirm path is eligible.
  await invoke(env, "POST", "/api/channels/metal/control/claim", "timcash@gmail.com", { device: "tim-iphone" }, nowMs);
  await kv.put(
    "channel:video:gov:v1:metal",
    JSON.stringify({
      host: "build-1",
      shed_level: 1,
      shed_label: "L1",
      p0_active: true,
      p0_holder: "timcash@gmail.com",
      p0_rtt_ms: 24,
      p0_fps: 30,
      age_ms: 40,
      measured: true,
      wan_tx_mbps: 2.0,
      wan_cap_mbps: 8.0,
      watchers_count: 0,
      relay_active: true,
      relay_rendition: "video/mosaic-low",
      updated_at: new Date(nowMs - 20).toISOString(),
    }),
  );

  // 1. Preview proposal issues tok_bound_1 for target jetson-13.
  const prop1 = await invoke(
    env,
    "POST",
    "/api/channels/metal/robot-chat/chat",
    "timcash@gmail.com",
    { prompt: "move j1 +2", target: "jetson-13", dry_run: true },
    nowMs,
  );
  assert.equal(prop1.status, 200);
  const tok1 = prop1.json.confirm_token || prop1.json.confirmToken;
  assert.ok(tok1, "expected confirm_token from preview proposal");

  // 2. Target mismatch MUST be rejected (0 upstream executions).
  const wrongTarget = await invoke(
    env,
    "POST",
    "/api/channels/metal/robot-chat/chat",
    "timcash@gmail.com",
    { confirm_token: tok1, target: "jetson-99", dry_run: false },
    nowMs + 50,
  );
  assert.ok(
    wrongTarget.status === 403 || wrongTarget.status === 409,
    `V8 TARGET BINDING: expected 403/409 for mismatched target, got ${wrongTarget.status}`,
  );
  assert.equal(upstreamExecCount, 0, "V8 TARGET BINDING: mismatched target must not dispatch upstream");

  // 2b. Operator mismatch MUST be rejected (0 upstream executions).
  const wrongActor = await invoke(
    env,
    "POST",
    "/api/channels/metal/robot-chat/chat",
    "alice@example.com",
    { confirm_token: tok1, target: "jetson-13", dry_run: false },
    nowMs + 75,
  );
  assert.ok(
    wrongActor.status === 403 || wrongActor.status === 409,
    `V8 OPERATOR BINDING: expected 403/409 for mismatched operator, got ${wrongActor.status}`,
  );
  assert.equal(upstreamExecCount, 0, "V8 OPERATOR BINDING: mismatched operator must not dispatch upstream");

  // 3. Valid single-use execution succeeds once, and immediate replay MUST fail (single-use).
  const exec1 = await invoke(
    env,
    "POST",
    "/api/channels/metal/robot-chat/chat",
    "timcash@gmail.com",
    { confirm_token: tok1, target: "jetson-13", dry_run: false },
    nowMs + 100,
  );
  assert.equal(exec1.status, 200);
  assert.equal(upstreamExecCount, 1);

  const replay1 = await invoke(
    env,
    "POST",
    "/api/channels/metal/robot-chat/chat",
    "timcash@gmail.com",
    { confirm_token: tok1, target: "jetson-13", dry_run: false },
    nowMs + 150,
  );
  assert.ok(
    replay1.status === 403 || replay1.status === 409 || replay1.status === 410,
    `V8 SINGLE-USE REPLAY: expected 403/409/410 on replayed confirm_token, got ${replay1.status}`,
  );
  assert.equal(upstreamExecCount, 1, "V8 SINGLE-USE REPLAY: replayed confirm_token must not re-execute upstream");

  // 4. Preview tok_bound_2 -> expire past 30s TTL -> MUST be rejected.
  const prop2 = await invoke(
    env,
    "POST",
    "/api/channels/metal/robot-chat/chat",
    "timcash@gmail.com",
    { prompt: "move j1 +1", target: "jetson-13", dry_run: true },
    nowMs + 200,
  );
  const tok2 = prop2.json.confirm_token || prop2.json.confirmToken;
  const expired = await invoke(
    env,
    "POST",
    "/api/channels/metal/robot-chat/chat",
    "timcash@gmail.com",
    { confirm_token: tok2, target: "jetson-13", dry_run: false },
    nowMs + 31_500,
  );
  assert.ok(
    expired.status === 403 || expired.status === 409 || expired.status === 410,
    `V8 TTL EXPIRY: confirm_token older than 30s must be rejected, got ${expired.status}`,
  );
  assert.equal(upstreamExecCount, 1);

  // 5. E-stop generation fence: issue tok_bound_3 -> trigger E-stop -> tok_bound_3 MUST be invalidated!
  nowMs += 32_000;
  await invoke(env, "POST", "/api/channels/metal/control/heartbeat", "timcash@gmail.com", {}, nowMs);
  const prop3 = await invoke(
    env,
    "POST",
    "/api/channels/metal/robot-chat/chat",
    "timcash@gmail.com",
    { prompt: "move j1 +1", target: "jetson-13", dry_run: true },
    nowMs,
  );
  const tok3 = prop3.json.confirm_token || prop3.json.confirmToken;
  await invoke(env, "POST", "/api/channels/metal/robot-chat/estop", "alice@example.com", undefined, nowMs + 50);

  const postStop = await invoke(
    env,
    "POST",
    "/api/channels/metal/robot-chat/chat",
    "timcash@gmail.com",
    { confirm_token: tok3, target: "jetson-13", dry_run: false },
    nowMs + 100,
  );
  assert.ok(
    postStop.status === 403 || postStop.status === 409 || postStop.status === 423,
    `V8 ESTOP FENCE: pre-estop confirm_token must be invalidated after E-stop, got ${postStop.status}`,
  );
  assert.equal(upstreamExecCount, 1, "V8 ESTOP FENCE: pre-estop confirm_token must never execute after E-stop");
});

