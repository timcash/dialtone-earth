import assert from "node:assert/strict";
import test from "node:test";
import { handleVideoControlRoute, type VideoControlEnv } from "../worker/video-control.ts";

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

function makeEnv(): VideoControlEnv {
  return {
    OWNER_EMAIL: "timcash@gmail.com",
    DIALTONE_AUTH_TOKENS: makeMemoryKv(),
  };
}

test("P0 control lease preempts watchers onto Cloudflare MoQ Relay and gates live robot-chat motion", async () => {
  const env = makeEnv();
  const kv = env.DIALTONE_AUTH_TOKENS!;

  // Add a non-superuser operator alice@example.com to metal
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

  const call = async (method: string, path: string, email: string, body?: unknown) => {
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
      nowMs: 1_797_100_000_000,
    });
    assert.ok(res, `expected response for ${path}`);
    return { status: res.status, json: (await res.json()) as Record<string, any> };
  };

  // 1. Live motion without P0 control lease is refused (403), while dry-run works (200)
  const deniedLive = await call("POST", "/api/channels/metal/robot-chat/chat", "alice@example.com", {
    prompt: "move j1 +2",
    dry_run: false,
  });
  assert.equal(deniedLive.status, 403);
  assert.equal(deniedLive.json.ok, false);

  const okDry = await call("POST", "/api/channels/metal/robot-chat/chat", "alice@example.com", {
    prompt: "move j1 +2",
    dry_run: true,
  });
  assert.equal(okDry.status, 200);
  assert.equal(okDry.json.ok, true);
  assert.match(okDry.json.message.summary, /DRY-RUN/);

  // 2. Tim claims P0 control lease -> gets P0 Direct P2P 1080p video ticket
  const claim = await call("POST", "/api/channels/metal/control/claim", "timcash@gmail.com", {
    device: "tim-iphone-13",
  });
  assert.equal(claim.status, 200);
  assert.equal(claim.json.video_ticket.priority_rank, 0);
  assert.equal(claim.json.video_ticket.tier, "control");
  assert.equal(claim.json.video_ticket.route, "direct_p2p");
  assert.equal(claim.json.video_ticket.max_resolution, "1080p");

  // 3. While Tim holds P0 control, Alice requesting video ticket is routed to Cloudflare MoQ Relay on mosaic-low
  const aliceTicket = await call("GET", "/api/channels/metal/video/ticket", "alice@example.com");
  assert.equal(aliceTicket.status, 200);
  assert.equal(aliceTicket.json.priority_rank, 2);
  assert.equal(aliceTicket.json.tier, "audience");
  assert.equal(aliceTicket.json.route, "cloudflare_moq_relay");
  assert.equal(aliceTicket.json.default_track, "video/mosaic-low");

  // 4. Alice cannot steal P0 control while Tim holds it (409 Conflict)
  const conflict = await call("POST", "/api/channels/metal/control/claim", "alice@example.com", {});
  assert.equal(conflict.status, 409);

  // 5. Tim CAN send live motion command within ±15 deg bounds, and clamp rejects >15 deg
  const okLive = await call("POST", "/api/channels/metal/robot-chat/chat", "timcash@gmail.com", {
    prompt: "move j1 +2",
    dry_run: false,
  });
  assert.equal(okLive.status, 200);
  assert.equal(okLive.json.ok, true);
  assert.match(okLive.json.message.summary, /P0 CONTROL/);

  const clamped = await call("POST", "/api/channels/metal/robot-chat/chat", "timcash@gmail.com", {
    prompt: "move j1 +45",
    dry_run: false,
  });
  assert.equal(clamped.status, 400);
  assert.match(clamped.json.message.summary, /Safety clamp/);

  // 6. Any channel member (even without P0 control) can ALWAYS trigger E-STOP
  const estop = await call("POST", "/api/channels/metal/robot-chat/estop", "alice@example.com");
  assert.equal(estop.status, 200);
  assert.equal(estop.json.estop_active, true);

  // 7. Channels without robot-chat enabled return 403
  const disabledCh = await call("GET", "/api/channels/test/robot-chat/state", "timcash@gmail.com");
  assert.equal(disabledCh.status, 403);
});

test("robot-chat proxies live Claude + MHS feed and prompts through METAL_ORIGIN", async () => {
  const kv = makeMemoryKv();
  const seenCalls: Array<{ method: string; url: string; auth: string | null; body?: any }> = [];
  const feed: Array<{ seq: number; ts: string; target: string; source: string; level: string; text: string }> = [
    {
      seq: 1,
      ts: "2026-12-13T01:00:00Z",
      target: "jetson-13",
      source: "web",
      level: "info",
      text: "r0005_arm connected (6 axes, wkc 18/18)",
    },
  ];
  const env = {
    DIALTONE_AUTH_TOKENS: kv,
    OWNER_EMAIL: "timcash@gmail.com",
    MESH_ORIGIN_TOKEN: "origin-secret-token-123456",
    METAL_ORIGIN: {
      async fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
        const req = input instanceof Request ? input : new Request(input, init);
        const url = new URL(req.url);
        const auth = req.headers.get("Authorization");
        let parsedBody: any = undefined;
        if (req.method === "POST") {
          parsedBody = await req.json();
        }
        seenCalls.push({ method: req.method, url: url.pathname + url.search, auth, body: parsedBody });
        if (url.pathname === "/api/robot-chat/history") {
          return new Response(
            JSON.stringify({
              ok: true,
              backend: "build-1:mhs+claude",
              target: "jetson-13",
              busy: false,
              busySource: null,
              entries: feed,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        if (url.pathname === "/api/robot-chat/prompt") {
          feed.push(
            {
              seq: feed.length + 1,
              ts: "2026-12-13T01:01:00Z",
              target: "jetson-13",
              source: parsedBody.source || "ios",
              level: "cmd",
              text: parsedBody.prompt || "confirm",
            },
            {
              seq: feed.length + 2,
              ts: "2026-12-13T01:01:01Z",
              target: "jetson-13",
              source: parsedBody.source || "ios",
              level: "ok",
              text: "r0005_arm: drives_enabled=false estop=false wkc=18/18",
            },
          );
          return new Response(
            JSON.stringify({
              ok: true,
              backend: "build-1:mhs+claude",
              target: "jetson-13",
              deviceId: "r0005_arm",
              via: "claude",
              level: "ok",
              lines: ["r0005_arm: drives_enabled=false estop=false wkc=18/18"],
              confirmToken: parsedBody.prompt === "enable" ? "cfm_test_123" : undefined,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        return new Response("not found", { status: 404 });
      },
    },
  };

  const stateUrl = new URL("https://dialtone.earth/api/channels/metal/robot-chat/state");
  const stateRes = await handleVideoControlRoute({
    request: new Request(stateUrl.toString(), { method: "GET" }),
    url: stateUrl,
    env: env as any,
    actorEmail: "timcash@gmail.com",
    securityHeaders: {},
    nowMs: 1_797_100_000_000,
  });
  assert.ok(stateRes);
  assert.equal(stateRes.status, 200);
  const stateJson = (await stateRes.json()) as any;
  assert.equal(stateJson.backend, "build-1:mhs+claude");
  assert.equal(stateJson.feed_entries.length, 1);
  assert.equal(seenCalls[0].auth, "Bearer origin-secret-token-123456");

  const chatUrl = new URL("https://dialtone.earth/api/channels/metal/robot-chat/chat");
  const chatRes = await handleVideoControlRoute({
    request: new Request(chatUrl.toString(), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ prompt: "enable", source: "ios" }),
    }),
    url: chatUrl,
    env: env as any,
    actorEmail: "timcash@gmail.com",
    securityHeaders: {},
    nowMs: 1_797_100_000_000,
  });
  assert.ok(chatRes);
  assert.equal(chatRes.status, 200);
  const chatJson = (await chatRes.json()) as any;
  assert.equal(chatJson.backend, "build-1:mhs+claude");
  assert.equal(chatJson.via, "claude");
  assert.equal(chatJson.confirm_token, "cfm_test_123");
  assert.equal(chatJson.feed_entries.length, 3);
});

