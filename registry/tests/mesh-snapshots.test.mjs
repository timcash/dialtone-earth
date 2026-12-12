import assert from "node:assert/strict";
import { createHash, createHmac, randomBytes } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";

import { handleGatewayRequest } from "../worker/gateway.ts";
import {
  MESH_INGEST_MAX_BYTES,
  MESH_SNAPSHOT_SCHEMA,
  MeshChannelDO,
  meshCanonicalString,
} from "../worker/mesh-snapshots.ts";

// --- fakes -------------------------------------------------------------------

/** ctx.storage.sql backed by real SQLite (node:sqlite), matching the DO SqlStorage exec API. */
function fakeSqlStorage() {
  const db = new DatabaseSync(":memory:");
  return {
    exec(query, ...bindings) {
      const stmt = db.prepare(query);
      const isRead = /^\s*SELECT/i.test(query);
      const rows = isRead ? stmt.all(...bindings) : (stmt.run(...bindings), []);
      return { toArray: () => rows.map((r) => ({ ...r })) };
    },
  };
}

function fakeDoNamespace() {
  const objects = new Map();
  const ns = {
    objects,
    idFromName(name) {
      return `id:${name}`;
    },
    get(id) {
      if (!objects.has(id)) {
        objects.set(id, new MeshChannelDO({ storage: { sql: fakeSqlStorage() } }, {}));
      }
      const obj = objects.get(id);
      return {
        fetch(input, init) {
          const req = input instanceof Request ? input : new Request(input, init);
          return obj.fetch(req);
        },
      };
    },
  };
  return ns;
}

function memoryKv() {
  const store = new Map();
  return {
    async get(k) {
      return store.has(k) ? store.get(k) : null;
    },
    async put(k, v) {
      store.set(k, String(v));
    },
    async delete(k) {
      store.delete(k);
    },
  };
}

const VM_US_KEY = "vm-us-ingest-key-" + "x".repeat(40);
const VM_EU_KEY = "vm-eu-ingest-key-" + "y".repeat(40);
const OWNER = { Authorization: "Bearer owner-platform-bearer-token-2026" };

function makeEnv(overrides = {}) {
  return {
    DIALTONE_AUTH_TOKENS: memoryKv(),
    SESSION_SIGNING_KEY: "super-secret-signing-key-for-mesh-snapshot-tests-256bit",
    LIVE_CONTROL_TOKEN: "owner-platform-bearer-token-2026",
    OWNER_EMAIL: "timcash@gmail.com",
    MESH_ORIGIN_TOKEN: "cloud-vm-origin-secret-token-9999",
    MESH_ORIGINS_MAP: JSON.stringify({ "metal.dialtone.earth": ["https://vm-us-origin.dialtone.earth"] }),
    MESH_CHANNEL: fakeDoNamespace(),
    MESH_INGEST_KEYS: JSON.stringify({
      "vm-us": { key: VM_US_KEY, channels: ["metal"] },
      "vm-eu": { key: VM_EU_KEY, channels: ["metal"] },
    }),
    ...overrides,
  };
}

function sha(s) {
  return createHash("sha256").update(s).digest("hex");
}

function signedIngest({
  node = "vm-us",
  key = VM_US_KEY,
  channel = "metal",
  nowSec,
  generatedAt,
  snapshots = {},
  unchanged = {},
  nonce = randomBytes(16).toString("hex"),
  rawBody,
  tamper,
  tsOverride,
}) {
  const hashes = {};
  for (const [k, v] of Object.entries(snapshots)) hashes[k] = sha(JSON.stringify(v));
  const body =
    rawBody ??
    JSON.stringify({
      schema: MESH_SNAPSHOT_SCHEMA,
      node,
      generated_at: generatedAt ?? nowSec * 1000,
      snapshots,
      hashes,
      unchanged,
    });
  const ts = String(tsOverride ?? nowSec);
  const sig = createHmac("sha256", key).update(meshCanonicalString(channel, node, ts, nonce, sha(body))).digest("hex");
  const headers = {
    "Content-Type": "application/json",
    "X-Dialtone-Node": node,
    "X-Dialtone-Timestamp": ts,
    "X-Dialtone-Nonce": nonce,
    "X-Dialtone-Signature": `v1=${tamper ? sig.replace(/^./, (c) => (c === "a" ? "b" : "a")) : sig}`,
  };
  return {
    nonce,
    hashes,
    request: () =>
      new Request(`https://dialtone.earth/api/channels/${channel}/mesh/ingest`, { method: "POST", headers, body }),
  };
}

function originCounter(payloadByPath = {}) {
  const calls = [];
  return {
    calls,
    fetchImpl: async (target) => {
      const u = new URL(String(target));
      calls.push(u.pathname + u.search);
      const p = payloadByPath[u.pathname];
      if (p === undefined) return new Response("down", { status: 503 });
      return new Response(JSON.stringify(p), { status: 200, headers: { "Content-Type": "application/json" } });
    },
  };
}

const STATE = { self_node: "vm-us", nodes: [{ node: "vm-us", online: true }, { node: "vm-eu", online: true }] };

// --- auth ----------------------------------------------------------------------

test("ingest auth: valid signature stores; missing, bad, unknown-node, wrong-channel and expired are rejected", async () => {
  const nowSec = 1_795_800_000;
  const env = makeEnv();
  const deps = { nowSec: () => nowSec };

  const ok = signedIngest({ nowSec, snapshots: { state: STATE } });
  const r = await handleGatewayRequest(ok.request(), env, deps);
  assert.equal(r.status, 200, await r.clone().text());
  assert.equal((await r.json()).stored, 1);

  // missing signature headers
  const missing = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/mesh/ingest", { method: "POST", body: "{}" }),
    env,
    deps,
  );
  assert.equal(missing.status, 401);

  // bad signature
  const bad = signedIngest({ nowSec, snapshots: { state: STATE }, tamper: true });
  assert.equal((await handleGatewayRequest(bad.request(), env, deps)).status, 401);

  // signed with the wrong node's key
  const wrongKey = signedIngest({ nowSec, node: "vm-us", key: VM_EU_KEY, snapshots: { state: STATE } });
  assert.equal((await handleGatewayRequest(wrongKey.request(), env, deps)).status, 401);

  // unknown / revoked node
  const unknown = signedIngest({ nowSec, node: "legion", key: VM_US_KEY, snapshots: { state: STATE } });
  assert.equal((await handleGatewayRequest(unknown.request(), env, deps)).status, 401);

  // key not valid for this channel
  const otherChannel = signedIngest({ nowSec, channel: "atlas", snapshots: { state: STATE } });
  assert.equal((await handleGatewayRequest(otherChannel.request(), env, deps)).status, 403);

  // timestamp outside the 300s replay window
  const old = signedIngest({ nowSec, tsOverride: nowSec - 301, snapshots: { state: STATE } });
  assert.equal((await handleGatewayRequest(old.request(), env, deps)).status, 401);

  // LIVE_CONTROL_TOKEN is NOT an ingest credential
  const ownerTry = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/mesh/ingest", {
      method: "POST",
      headers: { ...OWNER, "Content-Type": "application/json" },
      body: JSON.stringify({ schema: MESH_SNAPSHOT_SCHEMA, node: "vm-us", generated_at: nowSec * 1000, snapshots: { state: STATE } }),
    }),
    env,
    deps,
  );
  assert.equal(ownerTry.status, 401);

  // GET on ingest is not allowed
  const get = await handleGatewayRequest(new Request("https://dialtone.earth/api/channels/metal/mesh/ingest", { headers: OWNER }), env, deps);
  assert.equal(get.status, 405);
});

test("ingest replay: the same signed request is accepted once then rejected with 409", async () => {
  const nowSec = 1_795_800_000;
  const env = makeEnv();
  const deps = { nowSec: () => nowSec };
  const signed = signedIngest({ nowSec, snapshots: { state: STATE } });
  assert.equal((await handleGatewayRequest(signed.request(), env, deps)).status, 200);
  const replay = await handleGatewayRequest(signed.request(), env, { nowSec: () => nowSec + 5 });
  assert.equal(replay.status, 409);
});

test("ingest unconfigured: no DO binding or no keys returns 503", async () => {
  const nowSec = 1_795_800_000;
  const signed = signedIngest({ nowSec, snapshots: { state: STATE } });
  const noDo = await handleGatewayRequest(signed.request(), makeEnv({ MESH_CHANNEL: undefined }), { nowSec: () => nowSec });
  assert.equal(noDo.status, 503);
  const noKeys = await handleGatewayRequest(signed.request(), makeEnv({ MESH_INGEST_KEYS: undefined }), { nowSec: () => nowSec });
  assert.equal(noKeys.status, 503);
});

// --- schema + size caps ---------------------------------------------------------

test("ingest schema validation and size caps", async () => {
  const nowSec = 1_795_800_000;
  const env = makeEnv();
  const deps = { nowSec: () => nowSec };

  const badKey = signedIngest({ nowSec, snapshots: { "../secrets": { a: 1 } } });
  assert.equal((await handleGatewayRequest(badKey.request(), env, deps)).status, 400);

  const blobs = signedIngest({ nowSec, snapshots: { blobs: { a: 1 } } });
  assert.equal((await handleGatewayRequest(blobs.request(), env, deps)).status, 400, "blobs are not snapshot-able");

  const scalar = signedIngest({ nowSec, snapshots: { state: "nope" } });
  assert.equal((await handleGatewayRequest(scalar.request(), env, deps)).status, 400);

  const wrongSchema = signedIngest({
    nowSec,
    rawBody: JSON.stringify({ schema: "v0", node: "vm-us", generated_at: nowSec * 1000, snapshots: { state: STATE } }),
  });
  assert.equal((await handleGatewayRequest(wrongSchema.request(), env, deps)).status, 400);

  const nodeMismatch = signedIngest({
    nowSec,
    rawBody: JSON.stringify({ schema: MESH_SNAPSHOT_SCHEMA, node: "vm-eu", generated_at: nowSec * 1000, snapshots: { state: STATE }, hashes: { state: sha(JSON.stringify(STATE)) } }),
  });
  assert.equal((await handleGatewayRequest(nodeMismatch.request(), env, deps)).status, 400);

  const future = signedIngest({ nowSec, generatedAt: nowSec * 1000 + 120_000, snapshots: { state: STATE } });
  assert.equal((await handleGatewayRequest(future.request(), env, deps)).status, 400);

  const notJson = signedIngest({ nowSec, rawBody: "not json" });
  assert.equal((await handleGatewayRequest(notJson.request(), env, deps)).status, 400);

  // per-snapshot cap (512 KiB)
  const big = signedIngest({ nowSec, snapshots: { processes: { blob: "a".repeat(600 * 1024) } } });
  assert.equal((await handleGatewayRequest(big.request(), env, deps)).status, 413);

  // whole-body cap (1 MiB)
  const huge = signedIngest({ nowSec, rawBody: " ".repeat(MESH_INGEST_MAX_BYTES + 10) });
  assert.equal((await handleGatewayRequest(huge.request(), env, deps)).status, 413);

  // too many keys
  const many = {};
  for (let i = 0; i < 70; i += 1) many[`details/node${i}`] = { i };
  const tooMany = signedIngest({ nowSec, snapshots: many });
  assert.equal((await handleGatewayRequest(tooMany.request(), env, deps)).status, 413);
});

// --- redaction ---------------------------------------------------------------------

test("redaction: shell sessions are redacted at ingest (DO path) and on the tunnel fallback path", async () => {
  const nowSec = 1_795_800_000;
  const env = makeEnv();
  const sessions = {
    sessions: [
      {
        id: "s1",
        last_command: "curl -H 'Authorization: Bearer abcdefghijklmnop1234' https://x",
        last_output: "export API_TOKEN=supersecretvalue123 && ghp_ABCDEFGHIJKLMNOPQRSTUVWX",
      },
    ],
  };
  const signed = signedIngest({ nowSec, snapshots: { "shell/sessions": sessions } });
  assert.equal((await handleGatewayRequest(signed.request(), env, { nowSec: () => nowSec })).status, 200);

  const viaDo = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/mesh/shell/sessions", { headers: OWNER }),
    env,
    { nowSec: () => nowSec + 1, fetchImpl: async () => assert.fail("fresh DO read must not touch the tunnel") },
  );
  assert.equal(viaDo.status, 200);
  assert.equal(viaDo.headers.get("X-Dialtone-Snapshot"), "do");
  const text = await viaDo.text();
  assert.doesNotMatch(text, /abcdefghijklmnop1234|supersecretvalue123|ghp_ABCDEFGHIJKLMNOPQRSTUVWX/);
  assert.match(text, /REDACTED/);

  // Tunnel fallback (empty DO) is redacted too.
  const origin = originCounter({ "/api/shell/sessions": sessions });
  const viaTunnel = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/mesh/shell/sessions", { headers: OWNER }),
    makeEnv(),
    { nowSec: () => nowSec, fetchImpl: origin.fetchImpl },
  );
  assert.equal(viaTunnel.status, 200);
  assert.equal(origin.calls.length, 1);
  const t2 = await viaTunnel.text();
  assert.doesNotMatch(t2, /abcdefghijklmnop1234|supersecretvalue123/);
});

// --- staleness + fallback -------------------------------------------------------------

test("reads: fresh DO serves with zero tunnel fetches; >30s stale falls back to tunnel; tunnel down serves stale:true", async () => {
  const nowSec = 1_795_800_000;
  const env = makeEnv();
  const signed = signedIngest({ nowSec, snapshots: { state: STATE, probe: { ok: true } } });
  assert.equal((await handleGatewayRequest(signed.request(), env, { nowSec: () => nowSec })).status, 200);

  // fresh (10s): DO only, identical shape, no probe side effect on the node
  const o1 = originCounter({ "/api/mesh": { self_node: "tunnel" } });
  const fresh = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/mesh/state", { headers: OWNER }),
    env,
    { nowSec: () => nowSec + 10, fetchImpl: o1.fetchImpl },
  );
  assert.equal(fresh.status, 200);
  assert.deepEqual(await fresh.json(), STATE);
  assert.equal(fresh.headers.get("X-Dialtone-Snapshot-Node"), "vm-us");
  const probe = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/mesh/probe", { headers: OWNER }),
    env,
    { nowSec: () => nowSec + 10, fetchImpl: o1.fetchImpl },
  );
  assert.deepEqual(await probe.json(), { ok: true });
  assert.equal(o1.calls.length, 0, "fresh snapshot reads (incl. probe) must not hit the tunnel");

  // stale (31s) + tunnel up: tunnel response wins
  const o2 = originCounter({ "/api/mesh": { self_node: "tunnel" } });
  const viaTunnel = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/mesh/state", { headers: OWNER }),
    env,
    { nowSec: () => nowSec + 31, fetchImpl: o2.fetchImpl },
  );
  assert.deepEqual(await viaTunnel.json(), { self_node: "tunnel" });
  assert.equal(viaTunnel.headers.get("X-Dialtone-Snapshot"), null);
  assert.equal(o2.calls.length, 1);

  // stale + tunnel down: last snapshot with stale:true
  const o3 = originCounter({});
  const stale = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/mesh/state", { headers: OWNER }),
    env,
    { nowSec: () => nowSec + 120, fetchImpl: o3.fetchImpl },
  );
  assert.equal(stale.status, 200);
  assert.equal(stale.headers.get("X-Dialtone-Snapshot"), "do-stale");
  assert.deepEqual(await stale.json(), { ...STATE, stale: true });

  // stale + no origins configured at all: still served stale (no tunnel needed)
  const noOrigins = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/mesh/state", { headers: OWNER }),
    { ...env, MESH_ORIGINS_MAP: undefined },
    { nowSec: () => nowSec + 120, fetchImpl: async () => assert.fail("no origins") },
  );
  assert.equal(noOrigins.status, 200);
  assert.equal((await noOrigins.json()).stale, true);

  // empty DO + no origins: unchanged 503
  const empty = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/mesh/plugins", { headers: OWNER }),
    { ...makeEnv(), MESH_ORIGINS_MAP: undefined },
    { nowSec: () => nowSec },
  );
  assert.equal(empty.status, 503);

  // unauthenticated reads never reach the DO data
  const anon = await handleGatewayRequest(new Request("https://dialtone.earth/api/channels/metal/mesh/state"), env, { nowSec: () => nowSec });
  assert.equal(anon.status, 401);
});

test("reads: newest generated_at across nodes wins; older pushes are ignored; unchanged touches keep data fresh", async () => {
  const nowSec = 1_795_800_000;
  const env = makeEnv();
  const deps = (s) => ({ nowSec: () => s, fetchImpl: async () => new Response("down", { status: 503 }) });

  const a = signedIngest({ nowSec, node: "vm-us", key: VM_US_KEY, generatedAt: nowSec * 1000, snapshots: { state: { from: "vm-us" } } });
  assert.equal((await handleGatewayRequest(a.request(), env, deps(nowSec))).status, 200);
  const b = signedIngest({ nowSec, node: "vm-eu", key: VM_EU_KEY, generatedAt: nowSec * 1000 + 2000, snapshots: { state: { from: "vm-eu" } } });
  assert.equal((await handleGatewayRequest(b.request(), env, deps(nowSec))).status, 200);
  const read = async (s) =>
    handleGatewayRequest(new Request("https://dialtone.earth/api/channels/metal/mesh/state", { headers: OWNER }), env, deps(s));
  assert.deepEqual(await (await read(nowSec + 3)).json(), { from: "vm-eu" });

  // out-of-order older push from vm-eu is ignored
  const older = signedIngest({ nowSec, node: "vm-eu", key: VM_EU_KEY, generatedAt: nowSec * 1000 + 1000, snapshots: { state: { from: "vm-eu-old" } } });
  const olderResp = await handleGatewayRequest(older.request(), env, deps(nowSec + 3));
  assert.equal((await olderResp.json()).ignored_older, 1);
  assert.deepEqual(await (await read(nowSec + 4)).json(), { from: "vm-eu" });

  // touch with matching hash refreshes freshness without resending the body
  const hash = sha(JSON.stringify({ from: "vm-us" }));
  const touch = signedIngest({ nowSec: nowSec + 25, node: "vm-us", key: VM_US_KEY, unchanged: { state: hash } });
  const tr = await (await handleGatewayRequest(touch.request(), env, deps(nowSec + 25))).json();
  assert.equal(tr.touched, 1);
  const r = await read(nowSec + 40);
  assert.equal(r.headers.get("X-Dialtone-Snapshot"), "do", "touched snapshot is fresh");
  assert.deepEqual(await r.json(), { from: "vm-us" });

  // touch with a wrong hash is reported back so the publisher resends the body
  const badTouch = signedIngest({ nowSec: nowSec + 26, node: "vm-us", key: VM_US_KEY, unchanged: { state: "0".repeat(64) } });
  const btr = await (await handleGatewayRequest(badTouch.request(), env, deps(nowSec + 26))).json();
  assert.deepEqual(btr.touch_missed, ["state"]);
});

test("host gateway (metal.dialtone.earth /api/mesh/*) and /api/mesh/users read DO snapshots first", async () => {
  const nowSec = 1_795_800_000;
  const env = makeEnv({
    ACCESS_TEAM_DOMAIN: "https://team.cloudflareaccess.com",
    ACCESS_AUD_MAP: JSON.stringify({ "metal.dialtone.earth": "aud-metal" }),
  });
  const signed = signedIngest({
    nowSec,
    snapshots: {
      state: STATE,
      "details/vm-eu": { node: "vm-eu", detail: true },
      "shell/sessions": { sessions: [] },
      "full-state": { node: "vm-us", events: [] },
    },
  });
  assert.equal((await handleGatewayRequest(signed.request(), env, { nowSec: () => nowSec })).status, 200);
  const origin = originCounter({});
  const deps = {
    nowSec: () => nowSec + 5,
    fetchImpl: origin.fetchImpl,
    verifyJwt: async () => ({ valid: true, subject: "timcash@gmail.com" }),
  };
  const hdr = { "Cf-Access-Jwt-Assertion": "a.b.c" };
  const st = await handleGatewayRequest(new Request("https://metal.dialtone.earth/api/mesh/state", { headers: hdr }), env, deps);
  assert.equal(st.status, 200);
  assert.deepEqual(await st.json(), STATE);
  const det = await handleGatewayRequest(new Request("https://metal.dialtone.earth/api/mesh/details?node_id=vm-eu", { headers: hdr }), env, deps);
  assert.deepEqual(await det.json(), { node: "vm-eu", detail: true });
  const users = await handleGatewayRequest(new Request("https://metal.dialtone.earth/api/mesh/users", { headers: hdr }), env, deps);
  assert.equal(users.status, 200);
  assert.ok(Array.isArray((await users.json()).shell_audit_log));
  assert.equal(origin.calls.length, 0, "fresh DO snapshots mean zero tunnel fetches");
});

test("snapshot-status lists keys, nodes and freshness without bodies (viewer auth required)", async () => {
  const nowSec = 1_795_800_000;
  const env = makeEnv();
  const signed = signedIngest({ nowSec, snapshots: { state: STATE } });
  await handleGatewayRequest(signed.request(), env, { nowSec: () => nowSec });
  const r = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/mesh/snapshot-status", { headers: OWNER }),
    env,
    { nowSec: () => nowSec + 3 },
  );
  assert.equal(r.status, 200);
  const body = await r.json();
  assert.equal(body.configured, true);
  assert.equal(body.ingest_keys_configured, 2);
  assert.equal(body.snapshots.length, 1);
  assert.equal(body.snapshots[0].node, "vm-us");
  assert.equal(body.snapshots[0].fresh, true);
  assert.equal(JSON.stringify(body).includes("vm-eu\":"), false);
  assert.equal(JSON.stringify(body).includes(VM_US_KEY), false, "keys never leak");
  const anon = await handleGatewayRequest(new Request("https://dialtone.earth/api/channels/metal/mesh/snapshot-status"), env, { nowSec: () => nowSec });
  assert.equal(anon.status, 401);
});

test("signature vector matches the Go publisher (mesh_publish_test.go)", async () => {
  const { hmacSha256Hex, sha256Hex } = await import("../worker/mesh-snapshots.ts");
  const canon = meshCanonicalString("metal", "vm-us", "1795800000", "00112233445566778899aabbccddeeff", await sha256Hex('{"a":1}'));
  assert.equal(await hmacSha256Hex("k".repeat(40), canon), "848f274872406cdc0faf46a45ca9380afebe07fbc742bd6b359491450c7f9083");
});

test("kill switch MESH_SNAPSHOTS_DISABLED=1: ingest 503 and reads go straight to the tunnel", async () => {
  const nowSec = 1_795_800_000;
  const env = makeEnv();
  const signed = signedIngest({ nowSec, snapshots: { state: STATE } });
  assert.equal((await handleGatewayRequest(signed.request(), env, { nowSec: () => nowSec })).status, 200);
  const off = { ...env, MESH_SNAPSHOTS_DISABLED: "1" };
  const again = signedIngest({ nowSec, snapshots: { state: STATE } });
  assert.equal((await handleGatewayRequest(again.request(), off, { nowSec: () => nowSec })).status, 503);
  const origin = originCounter({ "/api/mesh": { self_node: "tunnel" } });
  const r = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/mesh/state", { headers: OWNER }),
    off,
    { nowSec: () => nowSec + 1, fetchImpl: origin.fetchImpl },
  );
  assert.deepEqual(await r.json(), { self_node: "tunnel" });
  assert.equal(origin.calls.length, 1);
});
