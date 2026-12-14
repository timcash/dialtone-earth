import test from "node:test";
import assert from "node:assert/strict";
import { handleGatewayRequest } from "../worker/gateway.ts";

function makeKv() {
  const store = new Map();
  return {
    async get(key) {
      return store.has(key) ? store.get(key) : null;
    },
    async put(key, value) {
      store.set(key, value);
    },
    async delete(key) {
      store.delete(key);
    },
    async list(opts) {
      const prefix = opts?.prefix ?? "";
      return {
        keys: Array.from(store.keys())
          .filter((k) => k.startsWith(prefix))
          .map((name) => ({ name })),
      };
    },
  };
}

function makeR2() {
  const store = new Map();
  return {
    async get(key) {
      if (!store.has(key)) return null;
      const body = store.get(key);
      return {
        body,
        size: body.byteLength,
        async text() {
          return new TextDecoder().decode(body);
        },
        async arrayBuffer() {
          return body.buffer.slice(body.byteOffset, body.byteOffset + body.byteLength);
        },
      };
    },
    async put(key, value) {
      const bytes =
        value instanceof Uint8Array
          ? value
          : typeof value === "string"
            ? new TextEncoder().encode(value)
            : new Uint8Array(value);
      store.set(key, bytes);
    },
  };
}

test("lazy-loaded channel logs API supports host/plugin/user/kind/level filters, sorting, facets, cursor pagination, and secret redaction", async () => {
  const kv = makeKv();
  const env = {
    OWNER_EMAIL: "timcash@gmail.com",
    LIVE_CONTROL_TOKEN: "owner-secret-token-12345678",
    DIALTONE_AUTH_TOKENS: kv,
  };
  const auth = {
    Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}`,
    "Content-Type": "application/json",
  };

  // Seed structured logs from multiple hosts, plugins, and users (including secret redaction check)
  const postRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/logs", {
      method: "POST",
      headers: auth,
      body: JSON.stringify({
        entries: [
          {
            ts: "2026-12-13T10:00:00.000Z",
            level: "info",
            kind: "install",
            host: "build-1",
            plugin: "robot-chat",
            user: "timcash@gmail.com",
            code: "PLUGIN_INSTALLED",
            message: "Installed robot-chat v1.2.0",
          },
          {
            ts: "2026-12-13T10:01:00.000Z",
            level: "error",
            kind: "error",
            host: "ios-b29",
            plugin: "dialtone-video",
            user: "julian@advancedmetalresearch.com",
            code: "CAM_TIMEOUT",
            message: "Camera timeout Bearer supersecret123 dialtone-invite-v2:secretblob",
          },
          {
            ts: "2026-12-13T10:02:00.000Z",
            level: "warn",
            kind: "event",
            host: "rosie",
            plugin: "dialtone-autoscreen",
            user: "timcash@gmail.com",
            code: "SCREEN_RETRY",
            message: "Retrying iPhone screenshot capture",
          },
          {
            ts: "2026-12-13T10:03:00.000Z",
            level: "info",
            kind: "install",
            host: "ios-b29",
            plugin: "dialtone-ios",
            user: "itunesstored",
            code: "OTA_IPA_SERVED",
            message: "Downloaded Build 29 IPA",
          },
        ],
      }),
    }),
    env,
  );
  assert.equal(postRes.status, 200);
  const posted = await postRes.json();
  assert.equal(posted.accepted, 4);

  // Page 1 (limit=2, newest first) + facets
  const p1Res = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/logs?limit=2&sort=ts_desc", {
      headers: { Authorization: auth.Authorization },
    }),
    env,
  );
  assert.equal(p1Res.status, 200);
  const p1 = await p1Res.json();
  assert.equal(p1.total, 4);
  assert.equal(p1.matched, 4);
  assert.equal(p1.count, 2);
  assert.equal(p1.has_more, true);
  assert.equal(p1.next_cursor, "2");
  assert.equal(p1.entries[0].code, "OTA_IPA_SERVED");
  assert.deepEqual(p1.facets.hosts, ["build-1", "ios-b29", "rosie"]);
  assert.deepEqual(p1.facets.plugins, ["dialtone-autoscreen", "dialtone-ios", "dialtone-video", "robot-chat"]);

  // Page 2 using next_cursor
  const p2Res = await handleGatewayRequest(
    new Request(`https://dialtone.earth/api/channels/metal/logs?limit=2&cursor=${p1.next_cursor}&include_facets=0`, {
      headers: { Authorization: auth.Authorization },
    }),
    env,
  );
  const p2 = await p2Res.json();
  assert.equal(p2.count, 2);
  assert.equal(p2.has_more, false);
  assert.equal(p2.next_cursor, null);
  assert.equal(p2.facets, undefined);

  // Secret redaction verified on error entry
  const errEntry = p2.entries.find((e) => e.code === "CAM_TIMEOUT");
  assert.ok(errEntry);
  assert.doesNotMatch(errEntry.message, /supersecret123|secretblob/);
  assert.match(errEntry.message, /Bearer \[REDACTED\]/);
  assert.match(errEntry.message, /dialtone-invite-v2:\[REDACTED\]/);

  // Filter by host + plugin
  const hostPluginRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/logs?host=ios-b29&plugin=dialtone-ios", {
      headers: { Authorization: auth.Authorization },
    }),
    env,
  );
  const hostPlugin = await hostPluginRes.json();
  assert.equal(hostPlugin.matched, 1);
  assert.equal(hostPlugin.entries[0].user, "itunesstored");

  // Filter by user + kind
  const userKindRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/logs?user=timcash&kind=install", {
      headers: { Authorization: auth.Authorization },
    }),
    env,
  );
  const userKind = await userKindRes.json();
  assert.equal(userKind.matched, 1);
  assert.equal(userKind.entries[0].plugin, "robot-chat");

  // Sort by severity (error first)
  const sevRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/logs?sort=level_desc", {
      headers: { Authorization: auth.Authorization },
    }),
    env,
  );
  const sev = await sevRes.json();
  assert.equal(sev.entries[0].level, "error");
  assert.equal(sev.entries[1].level, "warn");
});

test("iOS OTA manifest.plist includes a fresh cache-busting attempt nonce and logs OTA_UPLOADED", async () => {
  const kv = makeKv();
  const r2 = makeR2();
  const env = {
    OWNER_EMAIL: "timcash@gmail.com",
    LIVE_CONTROL_TOKEN: "owner-secret-token-12345678",
    DIALTONE_AUTH_TOKENS: kv,
    DIALTONE_REGISTRY: r2,
  };
  const fakeIpa = new Uint8Array(2048);
  fakeIpa.set([80, 75, 3, 4], 0);
  const upRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/ios/ota/upload", {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}`,
        "X-Dialtone-Build": "29",
        "X-Dialtone-Version": "2.0.0",
        "X-Dialtone-Bundle-Id": "earth.dialtone.tasks.dev",
        "X-Dialtone-Notes": "Build 29 lazy logs",
      },
      body: fakeIpa,
    }),
    env,
  );
  assert.equal(upRes.status, 200);
  const up = await upRes.json();

  const m1 = await (await handleGatewayRequest(new Request(up.manifest_url), env)).text();
  const m2 = await (await handleGatewayRequest(new Request(up.manifest_url), env)).text();
  const a1 = m1.match(/attempt=([a-f0-9]+)/)?.[1];
  const a2 = m2.match(/attempt=([a-f0-9]+)/)?.[1];
  assert.ok(a1 && a2, "manifest IPA URL must include attempt nonce");
  assert.notEqual(a1, a2, "each manifest fetch should bust itunesstored IPA cache with a new attempt nonce");

  // Verify OTA_UPLOADED + OTA_MANIFEST_SERVED were recorded in metal channel logs
  const logsRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/logs?plugin=dialtone-ios&kind=install", {
      headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}` },
    }),
    env,
  );
  const logs = await logsRes.json();
  assert.ok(logs.entries.some((e) => e.code === "OTA_UPLOADED"));
  assert.ok(logs.entries.some((e) => e.code === "OTA_MANIFEST_SERVED"));
});

test("iOS OTA supports attempt correlation, HEAD Content-Length, HTTP 206 Range downloads, and full structured logs", async () => {
  const kv = makeKv();
  const r2 = makeR2();
  const env = {
    OWNER_EMAIL: "timcash@gmail.com",
    LIVE_CONTROL_TOKEN: "owner-secret-token-12345678",
    DIALTONE_AUTH_TOKENS: kv,
    DIALTONE_REGISTRY: r2,
  };
  const fakeIpa = new Uint8Array(4096);
  for (let i = 0; i < fakeIpa.length; i++) fakeIpa[i] = i & 0xff;
  fakeIpa.set([80, 75, 3, 4], 0);

  const upRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/ios/ota/upload", {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}`,
        "X-Dialtone-Build": "33",
        "X-Dialtone-Version": "2.0.0",
        "X-Dialtone-Bundle-Id": "earth.dialtone.tasks.dev",
        "X-Dialtone-Notes": "Build 33 OTA watchdog",
      },
      body: fakeIpa,
    }),
    env,
  );
  assert.equal(upRes.status, 200);

  // 1. /latest?attempt=ota_abc12345 threads attempt into manifest_url & install_url
  const latestRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/ios/ota/latest?attempt=ota_abc12345", {
      headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}` },
    }),
    env,
  );
  assert.equal(latestRes.status, 200);
  const latest = await latestRes.json();
  assert.equal(latest.attempt_id, "ota_abc12345");
  assert.match(latest.manifest_url, /attempt=ota_abc12345/);

  // 2. Manifest HEAD + GET preserve client attempt prefix and append cache-busting nonce
  const mHead = await handleGatewayRequest(new Request(latest.manifest_url, { method: "HEAD" }), env);
  assert.equal(mHead.status, 200);
  assert.ok(Number(mHead.headers.get("Content-Length")) > 100);

  const mGet = await handleGatewayRequest(
    new Request(latest.manifest_url, { headers: { "User-Agent": "itunesstored/1.0" } }),
    env,
  );
  assert.equal(mGet.status, 200);
  const plist = await mGet.text();
  const ipaUrlMatch = plist.match(/<string>(https:\/\/dialtone\.earth\/api\/ios\/ota\/Dialtone\.ipa[^<]+)<\/string>/);
  assert.ok(ipaUrlMatch, "plist must contain IPA URL");
  const ipaUrl = ipaUrlMatch[1].replace(/&amp;/g, "&");
  assert.match(ipaUrl, /attempt=ota_abc12345_[0-9a-f]{8}/);

  // 3. IPA HEAD reports Accept-Ranges + exact Content-Length
  const ipaHead = await handleGatewayRequest(
    new Request(ipaUrl, { method: "HEAD", headers: { "User-Agent": "itunesstored/1.0" } }),
    env,
  );
  assert.equal(ipaHead.status, 200);
  assert.equal(ipaHead.headers.get("Accept-Ranges"), "bytes");
  assert.equal(ipaHead.headers.get("Content-Length"), "4096");

  // 4. IPA Range request returns 206 Partial Content + Content-Range + exact slice
  const range1 = await handleGatewayRequest(
    new Request(ipaUrl, { headers: { Range: "bytes=0-511", "User-Agent": "itunesstored/1.0" } }),
    env,
  );
  assert.equal(range1.status, 206);
  assert.equal(range1.headers.get("Content-Range"), "bytes 0-511/4096");
  assert.equal((await range1.arrayBuffer()).byteLength, 512);

  // Final tail Range marks last_ipa_at & last_ipa_attempt in /status
  const rangeTail = await handleGatewayRequest(
    new Request(ipaUrl, { headers: { Range: "bytes=512-4095", "User-Agent": "itunesstored/1.0" } }),
    env,
  );
  assert.equal(rangeTail.status, 206);
  assert.equal((await rangeTail.arrayBuffer()).byteLength, 3584);

  // Invalid range returns 416
  const badRange = await handleGatewayRequest(
    new Request(ipaUrl, { headers: { Range: "bytes=9999-10000" } }),
    env,
  );
  assert.equal(badRange.status, 416);

  // 5. /api/ios/ota/status exposes correlated manifest & IPA attempts
  const stRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/ios/ota/status", {
      headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}` },
    }),
    env,
  );
  const st = await stRes.json();
  assert.equal(st.last_manifest_attempt, "ota_abc12345");
  assert.match(st.last_ipa_attempt, /^ota_abc12345_/);
  assert.equal(st.last_ipa_build, 33);
  assert.equal(st.last_ipa_status, 206);

  // 6. All server OTA telemetry codes recorded in #metal logs
  const logs = await (
    await handleGatewayRequest(
      new Request("https://dialtone.earth/api/channels/metal/logs?plugin=dialtone-ios&limit=30", {
        headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}` },
      }),
      env,
    )
  ).json();
  const codes = new Set(logs.entries.map((e) => e.code));
  for (const expected of ["OTA_UPLOADED", "OTA_MANIFEST_HEAD", "OTA_MANIFEST_SERVED", "OTA_IPA_HEAD", "OTA_IPA_RANGE"]) {
    assert.ok(codes.has(expected), `expected ${expected} in #metal logs`);
  }
});

