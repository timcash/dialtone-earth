import assert from "node:assert/strict";
import test from "node:test";

import { handleGatewayRequest } from "../worker/gateway.ts";
import { runScheduledHttpDiagnostics } from "../worker/diagnostics.ts";

function createMemoryKv() {
  const store = new Map();
  return {
    store,
    async get(key) {
      return store.has(key) ? store.get(key) : null;
    },
    async put(key, value) {
      store.set(key, value);
    },
    async delete(key) {
      store.delete(key);
    },
  };
}

function createMemoryR2() {
  const store = new Map();
  return {
    store,
    async get(key) {
      const entry = store.get(key);
      if (!entry) return null;
      return {
        body: entry.buf,
        size: entry.buf.byteLength,
        httpMetadata: entry.httpMetadata,
        customMetadata: entry.customMetadata,
        async arrayBuffer() {
          return entry.buf.slice(0);
        },
        async text() {
          return new TextDecoder().decode(entry.buf);
        },
      };
    },
    async put(key, value, options = {}) {
      let buf;
      if (value instanceof ArrayBuffer) {
        buf = new Uint8Array(value.slice(0));
      } else if (ArrayBuffer.isView(value)) {
        buf = new Uint8Array(value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength));
      } else if (typeof value === "string") {
        buf = new TextEncoder().encode(value);
      } else {
        buf = new Uint8Array(0);
      }
      store.set(key, {
        buf,
        httpMetadata: options.httpMetadata || {},
        customMetadata: options.customMetadata || {},
      });
    },
    async delete(key) {
      store.delete(key);
    },
  };
}

function makeEnv(kv, r2) {
  return {
    DIALTONE_AUTH_TOKENS: kv,
    DIALTONE_REGISTRY: r2,
    SESSION_SIGNING_KEY: "super-secret-signing-key-for-diagnostics-worker-tests",
    LIVE_CONTROL_TOKEN: "owner-cli-bearer-secret-token-2026",
    OWNER_EMAIL: "timcash@gmail.com",
    MESH_ORIGIN_TOKEN: "staging-origin-secret-token-1234",
    MESH_ORIGINS_MAP: JSON.stringify({
      "test.dialtone.earth": "https://staging-origin.example",
    }),
    ACCESS_TEAM_DOMAIN: "https://oakleon.cloudflareaccess.com",
    ACCESS_AUD_MAP: JSON.stringify({
      "test.dialtone.earth": "aud-test-staging-123",
    }),
  };
}

test("test.dialtone.earth /diagnostics is owner-only, persists runs/logs in R2+KV, and renders DAG + history", async () => {
  const nowSec = 1_795_600_000;
  const kv = createMemoryKv();
  const r2 = createMemoryR2();
  const env = makeEnv(kv, r2);
  const deps = {
    nowSec: () => nowSec,
    fetchImpl: async () => new Response("fallback", { status: 404 }),
    verifyJwt: async (jwt) => {
      if (jwt === "cf-jwt-intruder") return { valid: true, subject: "intruder@example.com" };
      return { valid: false, reason: "invalid" };
    },
  };
  const ownerAuth = { Authorization: "Bearer owner-cli-bearer-secret-token-2026" };

  // 1. Anonymous and non-owner requests are blocked.
  const anonPage = await handleGatewayRequest(new Request("https://test.dialtone.earth/diagnostics"), env, deps);
  assert.equal(anonPage.status, 302);
  assert.equal(anonPage.headers.get("Location"), "/login");

  const anonApi = await handleGatewayRequest(new Request("https://test.dialtone.earth/api/diagnostics/latest"), env, deps);
  assert.equal(anonApi.status, 401);

  const anonPost = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/api/diagnostics/runs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ report: { loop_id: "unauth" } }),
    }),
    env,
    deps,
  );
  assert.equal(anonPost.status, 401);

  const intruderPage = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/diagnostics", {
      headers: { "Cf-Access-Jwt-Assertion": "cf-jwt-intruder" },
    }),
    env,
    deps,
  );
  assert.equal(intruderPage.status, 403);

  // 2. Owner publishes loop 1 with checks + logs.
  const testId1 = "1".repeat(32);
  const testId2 = "2".repeat(32);
  const loop1Payload = {
    report: {
      schema_version: 1,
      loop_id: "20261126-220000Z-aaaa11",
      source: "cli",
      runner_node: "rosie",
      interval: "10m0s",
      started_at: "2026-11-26T22:00:00Z",
      ended_at: "2026-11-26T22:00:04Z",
      duration_ms: 4000,
      status: "fail",
      summary: { total: 2, passed: 1, failed: 1, skipped: 0 },
      screenshots_url: "/screenshots/",
      checks: [
        {
          check_id: "mesh.local.probe",
          test_id: testId1,
          category: "metal",
          title: "Local mesh probe",
          depends_on: [],
          status: "pass",
          duration_ms: 120,
          summary: "3/3 checks ok",
        },
        {
          check_id: "mesh.node.grok-bot-metal",
          test_id: testId2,
          category: "metal",
          title: "Peer grok-bot-metal",
          depends_on: ["mesh.local.probe"],
          status: "fail",
          duration_ms: 1500,
          summary: "peer offline",
          error: "timeout",
          task_id: "t-fake-1",
        },
      ],
    },
    logs: {
      [testId1]: {
        record: {
          "test-id": testId1,
          name: "mesh.local.probe",
          title: "Local mesh probe",
          status: "pass",
          elapsed: "0.120",
          timestamp: "2026-11-26T22:00:00Z",
        },
        log: "2026-11-26T22:00:00.000Z [PASS ] diag | mesh.local.probe ok\n",
      },
    },
  };

  const post1 = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/api/diagnostics/runs", {
      method: "POST",
      headers: { ...ownerAuth, "Content-Type": "application/json" },
      body: JSON.stringify(loop1Payload),
    }),
    env,
    deps,
  );
  assert.equal(post1.status, 200);
  assert.equal(r2.store.has("diag/runs/20261126-220000Z-aaaa11.json"), true);
  assert.equal(r2.store.has(`diag/logs/${testId1}.log`), true);

  // 3. Owner GET /diagnostics HTML renders DAG, statuses, test-id log link, screenshot link, history.
  const page = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/diagnostics", { headers: ownerAuth }),
    env,
    deps,
  );
  assert.equal(page.status, 200);
  const html = await page.text();
  assert.match(html, /mesh\.local\.probe/);
  assert.match(html, /mesh\.node\.grok-bot-metal/);
  assert.match(html, new RegExp(`/logs/\\?test-id=${testId1}`));
  assert.match(html, /\/screenshots\//);
  assert.match(html, /\/diagnostics\/runs\/20261126-220000Z-aaaa11/);
  assert.equal(html.includes("\u2014"), false, "HTML must not contain em-dashes");

  // 4. Per-loop page & JSON APIs & /api/test-runs/<test-id> integration.
  const runPage = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/diagnostics/runs/20261126-220000Z-aaaa11", { headers: ownerAuth }),
    env,
    deps,
  );
  assert.equal(runPage.status, 200);
  assert.match(await runPage.text(), /20261126-220000Z-aaaa11/);

  const latestApi = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/api/diagnostics/latest", { headers: ownerAuth }),
    env,
    deps,
  );
  assert.equal(latestApi.status, 200);
  const latestJson = await latestApi.json();
  assert.equal(latestJson.loop_id, "20261126-220000Z-aaaa11");

  const histApi = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/api/diagnostics/history", { headers: ownerAuth }),
    env,
    deps,
  );
  assert.equal(histApi.status, 200);
  const histJson = await histApi.json();
  assert.equal(histJson.history.length, 1);

  const testRunApi = await handleGatewayRequest(
    new Request(`https://test.dialtone.earth/api/test-runs/${testId1}`, { headers: ownerAuth }),
    env,
    deps,
  );
  assert.equal(testRunApi.status, 200);
  const testRunJson = await testRunApi.json();
  assert.match(testRunJson.run.log, /mesh\.local\.probe ok/);
});

test("scheduled HTTP-only diagnostics cron runs read-only GET checks and persists to R2+KV", async () => {
  const kv = createMemoryKv();
  const r2 = createMemoryR2();
  const env = makeEnv(kv, r2);

  const fakeFetch = async (url) => {
    const u = String(url);
    if (u === "https://dialtone.earth/") {
      return new Response('<html><div id="app"></div></html>', {
        status: 200,
        headers: {
          "strict-transport-security": "max-age=31536000",
          "content-security-policy": "default-src 'self'",
          "x-frame-options": "DENY",
        },
      });
    }
    if (u === "https://dialtone.earth/api/session") {
      return new Response(JSON.stringify({ authenticated: false, mode: "simulated" }), { status: 200 });
    }
    if (u === "https://dialtone.earth/api/plugins") {
      return new Response(JSON.stringify({ plugins: [{ name: "dialtone-shell" }] }), { status: 200 });
    }
    if (u === "https://dialtone.earth/api/live") {
      return new Response(JSON.stringify({ revision: 1 }), { status: 200 });
    }
    if (u === "https://dialtone.earth/api/bootstrap/health") {
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }
    if (u === "https://dialtone.earth/releases/dialtone/latest") {
      return new Response(null, {
        status: 302,
        headers: { Location: "https://dialtone.earth/releases/dialtone/tag/v0.6.6" },
      });
    }
    if (u === "https://dialtone.earth/api/vault/services" || u === "https://dialtone.earth/api/grants/active") {
      return new Response(JSON.stringify({ error: "auth required" }), { status: 401 });
    }
    if (u === "https://test.dialtone.earth/api/grants/pubkey") {
      return new Response(JSON.stringify({ pubkey: `ed25519:${"a".repeat(64)}` }), { status: 200 });
    }
    if (u === "https://metal.dialtone.earth/") {
      return new Response('<html><div id="app"></div></html>', { status: 200 });
    }
    if (u === "https://metal.dialtone.earth/api/mesh/state") {
      return new Response(JSON.stringify({ error: "auth required" }), { status: 401 });
    }
    if (u === "https://test.dialtone.earth/" || u === "https://test.dialtone.earth/code" || u === "https://test.dialtone.earth/logs") {
      return new Response(null, { status: 302, headers: { Location: "/login" } });
    }
    if (u === "https://test.dialtone.earth/api/code" || u === "https://test.dialtone.earth/api/tests") {
      return new Response(JSON.stringify({ error: "auth required" }), { status: 401 });
    }
    if (u === "https://test.dialtone.earth/login") {
      return new Response('<html><div id="auth-globe-stage"></div></html>', { status: 200 });
    }
    return new Response("not found", { status: 404 });
  };

  const report = await runScheduledHttpDiagnostics(env, {
    fetchImpl: fakeFetch,
    nowMs: () => 1_795_600_000_000,
  });
  assert.equal(report.source, "cron");
  assert.equal(report.status, "pass");
  assert.ok(report.summary.passed >= 10, `expected >= 10 passing cron checks, got ${report.summary.passed}`);
  assert.ok(r2.store.has(`diag/runs/${report.loop_id}.json`));
  assert.ok(kv.store.has("diag:latest"));
  assert.ok(kv.store.has("diag:history"));

  // Verify Cloudflare Edge fallback serves /, /logs, /api/tests, and /api/pipeline cleanly
  // with zero workstation or VM origins reachable!
  const ownerAuth = { Authorization: "Bearer owner-cli-bearer-secret-token-2026" };
  const unreachableDeps = {
    nowSec: () => 1_795_600_050,
    fetchImpl: async () => {
      throw new Error("origin unreachable");
    },
    verifyJwt: async () => ({ valid: false, reason: "invalid" }),
  };

  const edgeHome = await handleGatewayRequest(new Request("https://test.dialtone.earth/", { headers: ownerAuth }), env, unreachableDeps);
  assert.equal(edgeHome.status, 200);
  const edgeHomeHtml = await edgeHome.text();
  assert.match(edgeHomeHtml, /TEST\.DIALTONE\.EARTH \/\/ CLOUD E2E/);
  assert.match(edgeHomeHtml, /Run End-to-End Tests/);
  assert.match(edgeHomeHtml, /prog-track/);

  const edgeTests = await handleGatewayRequest(new Request("https://test.dialtone.earth/api/tests", { headers: ownerAuth }), env, unreachableDeps);
  assert.equal(edgeTests.status, 200);
  const edgeTestsJson = await edgeTests.json();
  assert.equal(edgeTestsJson.mode, "cloudflare-edge-fallback");
  assert.ok(edgeTestsJson.tests.length >= 13);

  const edgeLogs = await handleGatewayRequest(new Request("https://test.dialtone.earth/logs", { headers: ownerAuth }), env, unreachableDeps);
  assert.equal(edgeLogs.status, 200);
  assert.match(await edgeLogs.text(), /Edge Diagnostic Logs/);

  // Verify POST /api/tests/run executes end-to-end directly on Cloudflare Edge when no workstation/VM origin responds!
  const edgeRunResp = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/api/tests/run?target=edge", {
      method: "POST",
      headers: ownerAuth,
    }),
    env,
    {
      nowSec: () => 1_795_600_055,
      fetchImpl: fakeFetch,
      verifyJwt: async () => ({ valid: false, reason: "invalid" }),
    },
  );
  assert.equal(edgeRunResp.status, 200);
  const edgeRunJson = await edgeRunResp.json();
  assert.equal(edgeRunJson.ok, true);
  assert.equal(edgeRunJson.mode, "cloudflare-edge");
  assert.ok(edgeRunJson.summary.passed >= 13, `expected >= 13 passing cloud-edge E2E checks, got ${JSON.stringify(edgeRunJson.summary)}`);

  // Verify STAGING_ORIGIN (legion VPC tunnel) dead -> automatic failover to direct HTTPS GCP VM origin!
  const multiVmEnv = {
    ...env,
    STAGING_ORIGIN: {
      fetch: async () => {
        throw new Error("legion vpc tunnel offline");
      },
    },
    MESH_ORIGINS_MAP: JSON.stringify({
      "test.dialtone.earth": [
        "https://vm-us-origin.dialtone.earth",
        "https://vm-eu-origin.dialtone.earth",
      ],
    }),
  };
  const failoverDeps = {
    nowSec: () => 1_795_600_060,
    fetchImpl: async (target) => {
      if (String(target).startsWith("https://vm-us-origin.dialtone.earth")) {
        return new Response("bad gateway", { status: 502 });
      }
      return new Response("<html>vm-eu-cloud-origin-ok</html>", {
        status: 200,
        headers: { "Content-Type": "text/html; charset=utf-8" },
      });
    },
    verifyJwt: async () => ({ valid: false, reason: "invalid" }),
  };
  const failoverResp = await handleGatewayRequest(new Request("https://test.dialtone.earth/", { headers: ownerAuth }), multiVmEnv, failoverDeps);
  assert.equal(failoverResp.status, 200);
  assert.match(await failoverResp.text(), /vm-eu-cloud-origin-ok/);
});

test("diagnostics page groups checks by category and displays pending-migration distinctly without counting as failure", async () => {
  const kv = createMemoryKv();
  const r2 = createMemoryR2();
  const env = makeEnv(kv, r2);
  const deps = {
    nowSec: () => 1_795_700_000,
    fetchImpl: async () => new Response("fallback", { status: 404 }),
    verifyJwt: async () => ({ valid: false, reason: "invalid" }),
  };
  const ownerAuth = { Authorization: "Bearer owner-cli-bearer-secret-token-2026" };

  const tid1 = "a".repeat(32);
  const tid2 = "b".repeat(32);
  const tid3 = "c".repeat(32);
  const payload = {
    report: {
      schema_version: 1,
      loop_id: "20261127-150000Z-cov01",
      source: "cli",
      runner_node: "legion",
      interval: "10m0s",
      started_at: "2026-11-27T15:00:00Z",
      ended_at: "2026-11-27T15:00:03Z",
      duration_ms: 3000,
      status: "pass",
      summary: { total: 3, passed: 1, failed: 0, skipped: 1, pending: 1 },
      screenshots_url: "/screenshots/",
      checks: [
        {
          check_id: "version.task.node.rosie",
          test_id: tid1,
          category: "versions",
          title: "dialtone-task version on rosie",
          depends_on: [],
          status: "pass",
          duration_ms: 45,
          summary: "v0.4.0",
        },
        {
          check_id: "migration.dialtone.v060",
          test_id: tid2,
          category: "migration",
          title: "dialtone v0.6.0 migration readiness",
          depends_on: [],
          status: "pending",
          skip_reason: "pending migration: 0/7 nodes on v0.6.0",
          duration_ms: 5,
          summary: "pending migration: 0/7 nodes on v0.6.0",
        },
        {
          check_id: "gb35.api.channels",
          test_id: tid3,
          category: "gb35",
          title: "GET /api/channels responds",
          depends_on: ["migration.dialtone.v060"],
          status: "skipped",
          skip_reason: "skip: awaits migration",
          duration_ms: 0,
          summary: "skip: awaits migration",
        },
      ],
    },
  };

  const postResp = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/api/diagnostics/runs", {
      method: "POST",
      headers: { ...ownerAuth, "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
    env,
    deps,
  );
  assert.equal(postResp.status, 200);

  const page = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/diagnostics", { headers: ownerAuth }),
    env,
    deps,
  );
  assert.equal(page.status, 200);
  const html = await page.text();
  assert.match(html, /st-pending/, "pending-migration badge class must be rendered distinctly");
  assert.match(html, /node-pending/, "pending-migration DAG node class must be rendered distinctly");
  assert.match(html, /1 pending/, "summary totals must display pending count");
  assert.match(html, /data-category-group="versions"/, "checks must be grouped by category");
  assert.match(html, /data-category-group="migration"/, "migration category group must be present");
  assert.match(html, /data-category-group="gb35"/, "gb35 category group must be present");
  assert.equal(html.includes("\u2014"), false, "HTML must not contain em-dashes");
});

test("scheduled cron edge.metal_origin.capabilities detects replica build SHA drift", async () => {
  const kv = createMemoryKv();
  const r2 = createMemoryR2();
  const builds = ["aaa111222333444555", "bbb999888777666555", "aaa111222333444555"];
  const nodes = ["vm-us", "vm-eu", "vm-asia"];
  let idx = 0;
  const env = {
    ...makeEnv(kv, r2),
    MESH_ORIGIN_TOKEN: "mesh-origin-test-token-123456",
    METAL_ORIGIN: {
      async fetch() {
        const i = idx++;
        return new Response(
          JSON.stringify({
            ok: true,
            node: nodes[i % nodes.length],
            build_sha256: builds[i % builds.length],
            routes: ["/api/origin/capabilities", "/api/origin/invite", "/api/mesh"],
            invite_max_ttl_sec: 600,
            mesh_ok: true,
          }),
          {
            status: 200,
            headers: {
              "Content-Type": "application/json",
              "X-Dialtone-Origin-Node": nodes[i % nodes.length],
            },
          },
        );
      },
    },
  };
  const fakeFetch = async () =>
    new Response('<html><div id="app"></div></html>', {
      status: 200,
      headers: {
        "strict-transport-security": "max-age=31536000",
        "content-security-policy": "default-src 'self'",
        "x-frame-options": "DENY",
        "x-content-type-options": "nosniff",
      },
    });
  const report = await runScheduledHttpDiagnostics(env, { fetchImpl: fakeFetch });
  const capCheck = report.checks.find((c) => c.check_id === "edge.metal_origin.capabilities");
  assert.ok(capCheck, "expected edge.metal_origin.capabilities check");
  assert.equal(capCheck.status, "fail");
  assert.match(capCheck.error || "", /build_sha256 drift detected/);
});

test("http.dialtone.releases_latest uses redirect=manual and edge.grants.channel_lease_sweeper flags expired leases once", async () => {
  const store = new Map();
  const kv = {
    store,
    async get(k) {
      return store.has(k) ? store.get(k) : null;
    },
    async put(k, v) {
      store.set(k, v);
    },
    async delete(k) {
      store.delete(k);
    },
    async list({ prefix = "" } = {}) {
      const keys = [];
      for (const name of store.keys()) {
        if (name.startsWith(prefix)) keys.push({ name });
      }
      return { keys, list_complete: true };
    },
  };
  const r2 = createMemoryR2();
  const env = makeEnv(kv, r2);
  const nowMs = Date.parse("2026-12-18T20:00:00Z");

  // Seed one active and one expired temporary #metal channel lease
  await kv.put(
    "channel_lease:metal:aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff66667777888899990000",
    JSON.stringify({
      grant_id: "gr_expired_1",
      node_id: "aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff66667777888899990000",
      node_name: "temp-worker-expired",
      channel: "metal",
      approved_by: "timcash@gmail.com",
      expires_at: "2026-12-18T19:00:00Z",
    }),
  );
  await kv.put(
    "channel_lease:metal:1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff",
    JSON.stringify({
      grant_id: "gr_active_1",
      node_id: "1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff",
      node_name: "temp-worker-active",
      channel: "metal",
      approved_by: "timcash@gmail.com",
      expires_at: "2026-12-18T22:00:00Z",
    }),
  );

  let sawManualForReleasesLatest = false;
  const fakeFetch = async (url, init) => {
    const u = String(url);
    if (u === "https://dialtone.earth/releases/dialtone/latest") {
      sawManualForReleasesLatest = init?.redirect === "manual";
      return new Response(null, {
        status: 302,
        headers: { Location: "https://dialtone.earth/releases/dialtone/tag/v0.6.12" },
      });
    }
    return new Response('<html><div id="app"></div></html>', {
      status: 200,
      headers: {
        "strict-transport-security": "max-age=31536000",
        "content-security-policy": "default-src 'self'",
        "x-frame-options": "DENY",
        "x-content-type-options": "nosniff",
      },
    });
  };

  const report1 = await runScheduledHttpDiagnostics(env, { fetchImpl: fakeFetch, nowMs: () => nowMs });
  assert.equal(sawManualForReleasesLatest, true, "http.dialtone.releases_latest must use redirect=manual");
  const relCheck = report1.checks.find((c) => c.check_id === "http.dialtone.releases_latest");
  assert.equal(relCheck?.status, "pass");

  const sweep1 = report1.checks.find((c) => c.check_id === "edge.grants.channel_lease_sweeper");
  assert.equal(sweep1?.status, "pass");
  assert.equal(sweep1?.details?.checked, 2);
  assert.equal(sweep1?.details?.active, 1);
  assert.equal(sweep1?.details?.expired, 1);
  assert.equal(sweep1?.details?.newly_flagged, 1);

  // Second tick does not double-flag the same expired lease
  const report2 = await runScheduledHttpDiagnostics(env, { fetchImpl: fakeFetch, nowMs: () => nowMs + 600_000 });
  const sweep2 = report2.checks.find((c) => c.check_id === "edge.grants.channel_lease_sweeper");
  assert.equal(sweep2?.details?.expired, 1);
  assert.equal(sweep2?.details?.newly_flagged, 0);
});

