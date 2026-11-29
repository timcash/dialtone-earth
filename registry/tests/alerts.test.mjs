import assert from "node:assert/strict";
import test from "node:test";

import { handleGatewayRequest } from "../worker/gateway.ts";
import { runScheduledHttpDiagnostics } from "../worker/diagnostics.ts";
import { ALERT_INCIDENT_KV_KEY } from "../worker/alerts.ts";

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

function makeHealthyFetch() {
  return async (url) => {
    const u = String(url);
    if (u === "https://dialtone.earth/") {
      return new Response('<html><div id="app"></div></html>', {
        status: 200,
        headers: { "strict-transport-security": "max-age=31536000" },
      });
    }
    if (u === "https://dialtone.earth/api/session") {
      return new Response(JSON.stringify({ authenticated: false, mode: "simulated" }), { status: 200 });
    }
    if (u === "https://dialtone.earth/api/plugins") {
      return new Response(JSON.stringify({ plugins: [{ name: "dialtone-shell" }] }), { status: 200 });
    }
    if (u === "https://dialtone.earth/api/live") {
      return new Response(JSON.stringify({ revision: 4 }), { status: 200 });
    }
    if (u === "https://metal.dialtone.earth/") {
      return new Response('<html><div id="app"></div></html>', { status: 200 });
    }
    if (u === "https://metal.dialtone.earth/api/mesh/state") {
      return new Response(JSON.stringify({ error: "Sign-in required" }), { status: 401 });
    }
    if (u === "https://test.dialtone.earth/") {
      return new Response(null, { status: 302, headers: { Location: "/login" } });
    }
    if (u === "https://test.dialtone.earth/api/health") {
      return new Response(JSON.stringify({ ok: true, service: "dialtone-earth" }), { status: 200 });
    }
    return new Response("not found", { status: 404 });
  };
}

function makeStagingVpc(opts = {}) {
  return {
    async fetch(url, init = {}) {
      const u = String(url);
      const auth = new Headers(init.headers).get("Authorization");
      if (auth !== "Bearer origin-secret-token-123456") {
        return new Response(JSON.stringify({ error: "Unauthorized" }), { status: 401 });
      }
      if (opts.failMetal && u.endsWith("/api/mesh")) {
        return new Response(JSON.stringify({ error: "origin down" }), { status: 502 });
      }
      if (u.endsWith("/api/mesh")) {
        return new Response(JSON.stringify({ self_node: "legion", nodes: [{ node: "legion" }, { node: "rosie" }] }), { status: 200 });
      }
      if (u.endsWith("/api/probe")) {
        return new Response(
          JSON.stringify({
            node: "legion",
            probe: {
              passed_count: 3,
              total_count: 3,
              checks: [
                { code: "MSH", ok: true },
                { code: "NBR", ok: true },
                { code: "BEAT", ok: true },
              ],
            },
          }),
          { status: 200 },
        );
      }
      if (u.endsWith("/__staging/api/health")) {
        return new Response(JSON.stringify({ ok: true, service: "dialtone-earth-ui" }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    },
  };
}

test("public /api/health, /healthz, /favicon.ico fallback, and CSP Cloudflare beacon allowlist work on all hosts", async () => {
  const env = {
    ASSETS: {
      async fetch(req) {
        const p = new URL(req.url).pathname;
        if (p === "/favicon.svg") {
          return new Response("<svg></svg>", {
            status: 200,
            headers: { "Content-Type": "image/svg+xml" },
          });
        }
        return new Response("404", { status: 404, headers: { "Content-Type": "text/html" } });
      },
    },
  };

  for (const host of ["dialtone.earth", "metal.dialtone.earth", "test.dialtone.earth"]) {
    for (const path of ["/api/health", "/healthz"]) {
      const resp = await handleGatewayRequest(new Request(`https://${host}${path}`), env, {
        nowSec: () => 1_795_900_000,
      });
      assert.equal(resp.status, 200, `GET https://${host}${path} must return 200`);
      assert.match(resp.headers.get("Content-Type") || "", /application\/json/);
      const csp = resp.headers.get("Content-Security-Policy") || "";
      assert.ok(csp.includes("https://static.cloudflareinsights.com"), `CSP on ${host} must allow CF beacon script`);
      assert.ok(csp.includes("https://cloudflareinsights.com"), `CSP on ${host} must allow CF beacon connect`);
      const body = await resp.json();
      assert.equal(body.ok, true);
      assert.equal(body.host, host);
    }

    const fav = await handleGatewayRequest(new Request(`https://${host}/favicon.ico`), env);
    assert.equal(fav.status, 200, `GET https://${host}/favicon.ico must serve favicon.svg instead of 404`);
    assert.equal(fav.headers.get("Content-Type"), "image/svg+xml");
  }
});

test("scheduled diagnostics checks metal origin via STAGING_ORIGIN, deduplicates alerts, and sends one recovery email", async () => {
  const kv = createMemoryKv();
  const r2 = createMemoryR2();
  const sentEmails = [];
  const env = {
    DIALTONE_AUTH_TOKENS: kv,
    DIALTONE_REGISTRY: r2,
    OWNER_EMAIL: "timcash@gmail.com",
    MAGIC_LINK_FROM: "login@loopclimber.com",
    ALERT_WORKER_ENABLED: "true",
    MESH_ORIGIN_TOKEN: "origin-secret-token-123456",
    MESH_ORIGINS_MAP: JSON.stringify({ "test.dialtone.earth": "http://127.0.0.1:8790" }),
    STAGING_ORIGIN: makeStagingVpc({ failMetal: false }),
    SEND_EMAIL: {
      async send(msg) {
        sentEmails.push(msg);
        return { messageId: `cf-msg-${sentEmails.length}` };
      },
    },
  };

  // 1. All checks pass (including metal.origin.mesh, metal.origin.probe, test.origin.health) -> 0 emails.
  const pass1 = await runScheduledHttpDiagnostics(env, {
    fetchImpl: makeHealthyFetch(),
    nowMs: () => 1_795_900_000_000,
  });
  assert.equal(pass1.status, "pass");
  assert.ok(pass1.checks.some((c) => c.check_id === "metal.origin.mesh" && c.status === "pass"));
  assert.ok(pass1.checks.some((c) => c.check_id === "metal.origin.probe" && c.status === "pass"));
  assert.ok(pass1.checks.some((c) => c.check_id === "test.origin.health" && c.status === "pass"));
  assert.equal(pass1.alert?.action, "none");
  assert.equal(sentEmails.length, 0);

  // 2. Metal origin fails -> 1 alert email sent to timcash@gmail.com.
  env.STAGING_ORIGIN = makeStagingVpc({ failMetal: true });
  const fail1 = await runScheduledHttpDiagnostics(env, {
    fetchImpl: makeHealthyFetch(),
    nowMs: () => 1_795_900_600_000,
  });
  assert.equal(fail1.status, "fail");
  assert.equal(fail1.alert?.action, "alert_sent");
  assert.equal(fail1.alert?.sent, true);
  assert.equal(fail1.alert?.message_id, "cf-msg-1");
  assert.equal(sentEmails.length, 1);
  assert.equal(sentEmails[0].to, "timcash@gmail.com");
  assert.equal(sentEmails[0].from.email, "login@loopclimber.com");
  assert.match(sentEmails[0].subject, /\[ALERT\].*metal\.origin\.mesh/);
  assert.match(sentEmails[0].text, /https:\/\/test\.dialtone\.earth\/diagnostics\/runs\//);
  assert.match(sentEmails[0].text, /https:\/\/test\.dialtone\.earth\/logs\/\?test-id=/);
  assert.equal(sentEmails[0].text.includes("origin-secret-token-123456"), false);

  // 3. Second failure during same incident -> deduped (still 1 email total).
  const fail2 = await runScheduledHttpDiagnostics(env, {
    fetchImpl: makeHealthyFetch(),
    nowMs: () => 1_795_901_200_000,
  });
  assert.equal(fail2.status, "fail");
  assert.equal(fail2.alert?.action, "deduped");
  assert.equal(fail2.alert?.sent, false);
  assert.equal(fail2.alert?.incident_id, fail1.alert?.incident_id);
  assert.equal(sentEmails.length, 1);

  // 4. Recovery -> 1 recovery email sent, incident closed in KV.
  env.STAGING_ORIGIN = makeStagingVpc({ failMetal: false });
  const rec = await runScheduledHttpDiagnostics(env, {
    fetchImpl: makeHealthyFetch(),
    nowMs: () => 1_795_901_800_000,
  });
  assert.equal(rec.status, "pass");
  assert.equal(rec.alert?.action, "recovery_sent");
  assert.equal(rec.alert?.sent, true);
  assert.equal(rec.alert?.message_id, "cf-msg-2");
  assert.equal(sentEmails.length, 2);
  assert.match(sentEmails[1].subject, /\[RECOVERED\]/);
  const stored = JSON.parse(kv.store.get(ALERT_INCIDENT_KV_KEY));
  assert.equal(stored.status, "ok");
  assert.equal(stored.consecutive_failures, 0);
});

test("owner-only POST /api/diagnostics/alert-test supports --force-fail dedupe and reset", async () => {
  const kv = createMemoryKv();
  const r2 = createMemoryR2();
  const sentEmails = [];
  const env = {
    DIALTONE_AUTH_TOKENS: kv,
    DIALTONE_REGISTRY: r2,
    LIVE_CONTROL_TOKEN: "owner-bearer-token-999999",
    OWNER_EMAIL: "timcash@gmail.com",
    MAGIC_LINK_FROM: "login@loopclimber.com",
    ALERT_WORKER_ENABLED: "true",
  };
  const deps = {
    nowSec: () => 1_795_905_000,
    fetchImpl: makeHealthyFetch(),
    sendEmail: async (msg) => {
      sentEmails.push(msg);
      return { messageId: `test-forced-${sentEmails.length}` };
    },
  };
  const ownerAuth = {
    Authorization: "Bearer owner-bearer-token-999999",
    "Content-Type": "application/json",
  };

  // Anonymous blocked
  const anon = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/api/diagnostics/alert-test", { method: "POST" }),
    env,
    deps,
  );
  assert.equal(anon.status, 401);

  // 1st force_fail -> sends 1 alert email
  const r1 = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/api/diagnostics/alert-test", {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ force_fail: true, reason: "GB-55 forced alert check" }),
    }),
    env,
    deps,
  );
  assert.equal(r1.status, 200);
  const j1 = await r1.json();
  assert.equal(j1.action, "alert_sent");
  assert.equal(j1.sent, true);
  assert.equal(j1.message_id, "test-forced-1");
  assert.equal(sentEmails.length, 1);

  // 2nd force_fail -> deduped, sends 0 emails
  const r2Resp = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/api/diagnostics/alert-test", {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ force_fail: true, reason: "GB-55 forced alert check 2" }),
    }),
    env,
    deps,
  );
  assert.equal(r2Resp.status, 200);
  const j2 = await r2Resp.json();
  assert.equal(j2.action, "deduped");
  assert.equal(j2.sent, false);
  assert.equal(j2.incident_id, j1.incident_id);
  assert.equal(sentEmails.length, 1);

  // GET /api/diagnostics/alert-status reflects active incident
  const stResp = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/api/diagnostics/alert-status", {
      headers: { Authorization: ownerAuth.Authorization },
    }),
    env,
    deps,
  );
  assert.equal(stResp.status, 200);
  const stJson = await stResp.json();
  assert.equal(stJson.state.status, "failing");
  assert.equal(stJson.state.consecutive_failures, 2);
});
