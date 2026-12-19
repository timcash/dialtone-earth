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

  // 6. Any channel member (even without P0 control) can ALWAYS trigger E-STOP,
  // and without a live robot-gateway ACK it latches local inhibit and fails closed (503 unconfirmed).
  const estop = await call("POST", "/api/channels/metal/robot-chat/estop", "alice@example.com");
  assert.equal(estop.status, 503);
  assert.equal(estop.json.ok, false);
  assert.equal(estop.json.estop_active, false);
  assert.equal(estop.json.estop_confirmed, false);
  assert.equal(estop.json.local_motion_inhibit, true);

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

test("channel diagnostic logs ingest, redact tokens, filter by component/level, and record video failures", async () => {
  const kv = makeMemoryKv();
  const env = {
    DIALTONE_AUTH_TOKENS: kv,
    OWNER_EMAIL: "timcash@gmail.com",
  };
  const postUrl = new URL("https://dialtone.earth/api/channels/metal/logs");
  const postRes = await handleVideoControlRoute({
    request: new Request(postUrl.toString(), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        level: "error",
        source: "ios-b23",
        component: "video",
        http_status: 502,
        code: "FRAME_DECODE_FAIL",
        message: "Video failed with Bearer secret_abc123 and dtcli_xyz999",
      }),
    }),
    url: postUrl,
    env: env as any,
    actorEmail: "timcash@gmail.com",
    securityHeaders: {},
    nowMs: 1_797_100_000_000,
  });
  assert.ok(postRes);
  assert.equal(postRes.status, 200);

  const getUrl = new URL("https://dialtone.earth/api/channels/metal/logs?level=error&component=video");
  const getRes = await handleVideoControlRoute({
    request: new Request(getUrl.toString(), { method: "GET" }),
    url: getUrl,
    env: env as any,
    actorEmail: "timcash@gmail.com",
    securityHeaders: {},
    nowMs: 1_797_100_001_000,
  });
  assert.ok(getRes);
  assert.equal(getRes.status, 200);
  const json = (await getRes.json()) as any;
  assert.equal(json.count, 1);
  assert.equal(json.entries[0].component, "video");
  assert.equal(json.entries[0].http_status, 502);
  assert.doesNotMatch(json.entries[0].message, /secret_abc123|dtcli_xyz999/);
  assert.match(json.entries[0].message, /\[REDACTED\]/);
});

test("iOS 1-tap OTA upload, latest, manifest.plist, and Dialtone.ipa capability token gating", async () => {
  const { handleIosOtaRoute } = await import("../worker/ios-ota.ts");
  const kv = makeMemoryKv();
  const r2Store = new Map<string, Uint8Array>();
  const r2 = {
    async put(key: string, value: ArrayBuffer | Uint8Array) {
      r2Store.set(key, value instanceof Uint8Array ? new Uint8Array(value) : new Uint8Array(value));
    },
    async get(key: string) {
      const b = r2Store.get(key);
      if (!b) return null;
      return {
        async arrayBuffer() {
          return b.slice().buffer;
        },
      };
    },
  };
  const env = {
    DIALTONE_AUTH_TOKENS: kv,
    DIALTONE_REGISTRY: r2,
    OWNER_EMAIL: "timcash@gmail.com",
  };
  const fakeIpa = new Uint8Array(2048);
  fakeIpa[0] = 0x50;
  fakeIpa[1] = 0x4b;

  const upUrl = new URL("https://dialtone.earth/api/ios/ota/upload");
  const upRes = await handleIosOtaRoute({
    request: new Request(upUrl.toString(), {
      method: "PUT",
      headers: {
        "X-Dialtone-Build": "23",
        "X-Dialtone-Version": "2.0.0",
        "X-Dialtone-Notes": "Live video fix + dialtone logs + OTA",
      },
      body: fakeIpa,
    }),
    url: upUrl,
    env: env as any,
    actorEmail: "timcash@gmail.com",
    securityHeaders: {},
  });
  assert.ok(upRes);
  assert.equal(upRes.status, 200);
  const upJson = (await upRes.json()) as any;
  assert.equal(upJson.build_number, 23);
  assert.match(upJson.install_url, /^itms-services:\/\/\?action=download-manifest&url=/);

  const badManifest = await handleIosOtaRoute({
    request: new Request("https://dialtone.earth/api/ios/ota/manifest.plist?tok=wrong"),
    url: new URL("https://dialtone.earth/api/ios/ota/manifest.plist?tok=wrong"),
    env: env as any,
    actorEmail: "",
    securityHeaders: {},
  });
  assert.equal(badManifest?.status, 403);

  const manifestUrl = new URL(upJson.manifest_url);
  const okManifest = await handleIosOtaRoute({
    request: new Request(manifestUrl.toString()),
    url: manifestUrl,
    env: env as any,
    actorEmail: "",
    securityHeaders: {},
  });
  assert.equal(okManifest?.status, 200);
  const plist = await okManifest!.text();
  assert.match(plist, /earth\.dialtone\.tasks/);
  assert.match(plist, /2\.0\.0\.23/);

  const tok = manifestUrl.searchParams.get("tok")!;
  const ipaUrl = new URL(`https://dialtone.earth/api/ios/ota/Dialtone.ipa?tok=${tok}`);
  const okIpa = await handleIosOtaRoute({
    request: new Request(ipaUrl.toString()),
    url: ipaUrl,
    env: env as any,
    actorEmail: "",
    securityHeaders: {},
  });
  assert.equal(okIpa?.status, 200);
  const gotBytes = new Uint8Array(await okIpa!.arrayBuffer());
  assert.equal(gotBytes.byteLength, 2048);
});

test("robot-chat/telemetry proxies live r0005_arm joints and logs upstream errors", async () => {
  const kv = makeMemoryKv();
  const envBase: any = {
    DIALTONE_AUTH_TOKENS: kv,
    OWNER_EMAIL: "timcash@gmail.com",
    MESH_ORIGIN_TOKEN: "test-origin-secret",
    METAL_ORIGIN: {
      fetch: async (req: Request) => {
        assert.match(req.url, /\/api\/robot-chat\/telemetry$/);
        return new Response(
          JSON.stringify({
            ok: true,
            connected: true,
            device_id: "r0005_arm",
            actual_rad: [0.1, -0.2, 0.3, -0.4, 0.5, -0.6],
            drives_enabled: true,
            all_op_enabled: true,
            estop_active: false,
            wkc: 18,
            axes: [
              { name: "J1", al_state: "OP", err: 0, actual_rad: 0.1, actual_deg: 5.73 },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      },
    },
  };

  const url = new URL("https://dialtone.earth/api/channels/metal/robot-chat/telemetry");
  const res = await handleVideoControlRoute({
    request: new Request(url.toString(), { method: "GET" }),
    url,
    env: envBase,
    actorEmail: "timcash@gmail.com",
    securityHeaders: {},
  });
  assert.ok(res);
  assert.equal(res.status, 200);
  const body = (await res.json()) as any;
  assert.equal(body.ok, true);
  assert.equal(body.connected, true);
  assert.equal(body.device_id, "r0005_arm");
  assert.deepEqual(body.actual_rad, [0.1, -0.2, 0.3, -0.4, 0.5, -0.6]);
  assert.equal(body.wkc, 18);

  // Offline / upstream 502 fallback returns zero pose and writes a warning log
  const errEnv = {
    ...envBase,
    METAL_ORIGIN: {
      fetch: async () => new Response("bad gateway", { status: 502 }),
    },
  };
  const fallbackRes = await handleVideoControlRoute({
    request: new Request(url.toString(), { method: "GET" }),
    url,
    env: errEnv,
    actorEmail: "timcash@gmail.com",
    securityHeaders: {},
  });
  assert.equal(fallbackRes?.status, 200);
  const fallbackBody = (await fallbackRes!.json()) as any;
  assert.equal(fallbackBody.connected, false);
  assert.equal(fallbackBody.actual_rad, null);
  assert.equal(fallbackBody.telemetry_valid, false);
});

test("F1/V7b: chat-path estop/e-stop/stop/halt delegates to truthful non-LLM E-stop handler (zero false acks)", async () => {
  const prompts = ["estop", "e-stop", "stop", "halt", "emergency stop"];

  // 1. Fault injection (unbound METAL_ORIGIN and HTTP 500 upstream) -> NEVER returns estop_active:true or edge-fallback
  for (const prompt of prompts) {
    for (const hasOrigin of [false, true]) {
      const kv = makeMemoryKv();
      const seenPaths: string[] = [];
      const env = {
        DIALTONE_AUTH_TOKENS: kv,
        OWNER_EMAIL: "timcash@gmail.com",
        ...(hasOrigin
          ? {
              MESH_ORIGIN_TOKEN: "origin-secret-token-123456",
              METAL_ORIGIN: {
                fetch: async (input: RequestInfo | URL, init?: RequestInit) => {
                  const req = input instanceof Request ? input : new Request(input, init);
                  seenPaths.push(new URL(req.url).pathname);
                  return new Response(JSON.stringify({ ok: false, error: "gateway down" }), {
                    status: 500,
                    headers: { "Content-Type": "application/json" },
                  });
                },
              },
            }
          : {}),
      };
      const url = new URL("https://dialtone.earth/api/channels/metal/robot-chat/chat");
      const res = await handleVideoControlRoute({
        request: new Request(url.toString(), {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ prompt, dry_run: true }),
        }),
        url,
        env,
        actorEmail: "timcash@gmail.com",
        securityHeaders: {},
      });
      assert.ok(res);
      const body = (await res!.json()) as any;
      assert.ok(res!.status >= 500, `chat prompt '${prompt}' (origin=${hasOrigin}) must fail closed >=500, got ${res!.status}`);
      assert.equal(body.ok, false);
      assert.equal(body.estop_active, false);
      assert.equal(body.estop_confirmed, false);
      assert.equal(body.local_motion_inhibit, true);
      assert.equal(body.status, "unconfirmed");
      assert.notEqual(body.backend, "edge-fallback");
      assert.ok(!seenPaths.some((p) => p.includes("/robot-chat/prompt")), `must never hit LLM prompt lane (seen: ${seenPaths.join(",")})`);
    }
  }

  // 2. Confirmed upstream ACK via dedicated /api/robot-chat/estop lane -> HTTP 200 confirmed
  const kv = makeMemoryKv();
  const seenPaths: string[] = [];
  const env = {
    DIALTONE_AUTH_TOKENS: kv,
    OWNER_EMAIL: "timcash@gmail.com",
    MESH_ORIGIN_TOKEN: "origin-secret-token-123456",
    METAL_ORIGIN: {
      fetch: async (input: RequestInfo | URL, init?: RequestInit) => {
        const req = input instanceof Request ? input : new Request(input, init);
        const p = new URL(req.url).pathname;
        seenPaths.push(p);
        if (p.includes("/robot-chat/estop")) {
          return new Response(
            JSON.stringify({ ok: true, estop_active: true, estop_confirmed: true, device_id: "r0005_arm" }),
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
  const url = new URL("https://dialtone.earth/api/channels/metal/robot-chat/chat");
  const res = await handleVideoControlRoute({
    request: new Request(url.toString(), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ prompt: "stop" }),
    }),
    url,
    env,
    actorEmail: "timcash@gmail.com",
    securityHeaders: {},
  });
  assert.equal(res?.status, 200);
  const body = (await res!.json()) as any;
  assert.equal(body.ok, true);
  assert.equal(body.estop_active, true);
  assert.equal(body.estop_confirmed, true);
  assert.equal(body.status, "confirmed");
  assert.ok(seenPaths.some((p) => p.includes("/robot-chat/estop")), "must call dedicated /robot-chat/estop");
  assert.ok(!seenPaths.some((p) => p.includes("/robot-chat/prompt")), "must never call LLM /robot-chat/prompt");
});



