import assert from "node:assert/strict";
import test from "node:test";
import { buildVideoRouteTicket, handleVideoControlRoute, type VideoControlEnv } from "../worker/video-control.ts";

// V10: Measured video RTT/age (zero hardcoded p0_rtt_ms=26), frozen-video (>250ms)
// motion inhibit, and watcher shedding + IDR recovery signaling under load.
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

async function invoke(env: VideoControlEnv, method: string, path: string, email: string, body?: unknown, nowMs = 1_797_200_500_000) {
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

test("V10-1: default video governor NEVER fabricates hardcoded p0_rtt_ms=26 when unmeasured", async () => {
  const kv = makeMemoryKv();
  await seedMetalChannel(kv);
  const env: VideoControlEnv = {
    OWNER_EMAIL: "timcash@gmail.com",
    DIALTONE_AUTH_TOKENS: kv,
  };

  // Claim P0 lease WITHOUT writing any real measured governor telemetry into KV.
  const claim = await invoke(env, "POST", "/api/channels/metal/control/claim", "timcash@gmail.com", { device: "tim-iphone" });
  assert.equal(claim.status, 200);

  const gov = claim.json.governor || claim.json.video_ticket?.governor;
  assert.ok(gov, "expected governor object in claim/ticket response");
  assert.notEqual(
    gov.p0_rtt_ms,
    26,
    "V10 HARDCODED RTT: default unmeasured governor MUST NOT fabricate p0_rtt_ms=26",
  );
  assert.equal(
    gov.p0_rtt_ms ?? null,
    null,
    `V10 UNMEASURED RTT: expected null/undefined p0_rtt_ms when no telemetry has been measured, got ${gov.p0_rtt_ms}`,
  );
  assert.equal(gov.measured, false, "V10 UNMEASURED FLAG: expected measured=false when governor has no live sample");
});

test("V10-2 & V10-3: frozen video (>250ms age_ms) inhibits live motion; high watcher load sheds watchers & signals IDR recovery", async () => {
  const kv = makeMemoryKv();
  await seedMetalChannel(kv);
  const t0 = 1_797_200_600_000;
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
              source_timestamp: new Date(t0 - 15).toISOString(),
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

  await invoke(env, "POST", "/api/channels/metal/control/claim", "timcash@gmail.com", { device: "tim-iphone" }, t0);

  // Inject frozen video (age_ms=420 > 250ms) and congested watcher load (shed_level=2, watchers_count=12).
  const congestedGov = {
    host: "build-1",
    shed_level: 2 as const,
    shed_label: "L2",
    p0_active: true,
    p0_holder: "timcash@gmail.com",
    p0_rtt_ms: 41,
    p0_fps: 30,
    age_ms: 420,
    measured: true,
    wan_tx_mbps: 7.4,
    wan_cap_mbps: 8.0,
    watchers_count: 12,
    relay_active: true,
    relay_rendition: "video/mosaic-low",
    updated_at: new Date(t0 - 20).toISOString(),
  };
  await kv.put("channel:video:gov:v1:metal", JSON.stringify(congestedGov));

  // 1. State surfaces video_stale=true and real measured age_ms=420 / p0_rtt_ms=41.
  const state = await invoke(env, "GET", "/api/channels/metal/robot-chat/state", "timcash@gmail.com", undefined, t0);
  assert.equal(state.status, 200);
  assert.equal(state.json.video_stale, true, "V10 FROZEN VIDEO: age_ms=420 (>250ms) must set video_stale=true");
  assert.equal(state.json.video_ticket.governor.p0_rtt_ms, 41);

  // 2. Frozen video (>250ms) MUST inhibit live motion (dry_run: false).
  const frozenMove = await invoke(
    env,
    "POST",
    "/api/channels/metal/robot-chat/chat",
    "timcash@gmail.com",
    { prompt: "move j1 +2", target: "jetson-13", dry_run: false },
    t0 + 20,
  );
  assert.ok(
    frozenMove.status === 409 || frozenMove.status === 503,
    `V10 FROZEN VIDEO INHIBIT: live motion must be rejected when video age_ms > 250ms, got ${frozenMove.status}`,
  );
  assert.equal(upstreamMotionCalls, 0);

  // 3. Under watcher congestion (shed_level >= 2), audience watcher is shed to Cloudflare MoQ Relay with idr_recovery=true.
  const watcherTicket = buildVideoRouteTicket({
    channel: "metal",
    viewerEmail: "alice@example.com",
    lease: {
      channel: "metal",
      holder_email: "timcash@gmail.com",
      holder_name: "Tim",
      holder_role: "admin",
      lease_id: "lease_v10",
      claimed_at: new Date(t0).toISOString(),
      last_heartbeat_at: new Date(t0).toISOString(),
      expires_at: new Date(t0 + 60_000).toISOString(),
      ttl_sec: 60,
      heartbeat_timeout_sec: 1,
    },
    governor: congestedGov as any,
    hostNode: "build-1",
    relayUrl: "https://relay.cloudflare.mediaoverquic.com",
    nowMs: t0,
  }) as Record<string, any>;

  assert.equal(watcherTicket.priority_rank, 2);
  assert.equal(watcherTicket.route, "cloudflare_moq_relay");
  assert.equal(
    watcherTicket.idr_recovery,
    true,
    "V10 WATCHER SHEDDING: shed_level >= 2 must signal idr_recovery=true on shed tickets",
  );
});

