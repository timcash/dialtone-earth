import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { handleGatewayRequest } from "../worker/gateway.ts";

function makeMemoryKv() {
  const map = new Map();
  return {
    async get(key) {
      return map.has(key) ? map.get(key) : null;
    },
    async put(key, value) {
      map.set(key, String(value));
    },
    async delete(key) {
      map.delete(key);
    },
    async list({ prefix = "" } = {}) {
      const keys = [];
      for (const name of map.keys()) {
        if (name.startsWith(prefix)) keys.push({ name });
      }
      return { keys, list_complete: true };
    },
  };
}

function sha256B64u(input) {
  return createHash("sha256").update(input).digest("base64url");
}

async function generateApnsTestKeyPem() {
  const kp = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey));
  let bin = "";
  for (const b of pkcs8) bin += String.fromCharCode(b);
  const b64 = btoa(bin).replace(/(.{64})/g, "$1\n");
  return `-----BEGIN PRIVATE KEY-----\n${b64}\n-----END PRIVATE KEY-----`;
}

test("iOS push notifications & in-app approvals work end-to-end without email", async () => {
  const kv = makeMemoryKv();
  const apnsPem = await generateApnsTestKeyPem();
  const env = {
    DIALTONE_AUTH_TOKENS: kv,
    OWNER_EMAIL: "timcash@gmail.com",
    SESSION_SIGNING_SECRET: "test-session-secret-0123456789abcdef",
    LIVE_CONTROL_TOKEN: "owner-live-token-xyz",
    APNS_KEY_P8: apnsPem,
    APNS_KEY_ID: "TESTKEY123",
    APNS_TEAM_ID: "SS32K87LM9",
    APNS_BUNDLE_ID: "earth.dialtone.tasks",
  };

  const sentEmails = [];
  const apnsRequests = [];
  let apnsStatus = 200;
  let apnsRespBody = "";

  const deps = {
    sendEmail: async (payload) => {
      sentEmails.push(payload);
    },
    fetchImpl: async (url, init) => {
      apnsRequests.push({ url: String(url), headers: init?.headers, body: init?.body ? JSON.parse(String(init.body)) : null });
      return new Response(apnsRespBody, { status: apnsStatus });
    },
  };

  // 1. Owner mints a 1-tap iOS pairing link from /admin.
  const pairResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/admin/ios/pair-link", {
      method: "POST",
      headers: {
        Authorization: "Bearer owner-live-token-xyz",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ device_name: "tim-iphone-17-pro" }),
    }),
    env,
    deps,
  );
  assert.equal(pairResp.status, 200);
  const pairJson = await pairResp.json();
  assert.ok(pairJson.pair_url.startsWith("dialtone://pair?"));
  assert.ok(pairJson.token.startsWith("dtcli_"));
  const iosAuth = { Authorization: `Bearer ${pairJson.token}` };

  // 2. iOS app registers its APNs token with prefer_app_only: true.
  const apnsToken = "a".repeat(64);
  const regResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/push/register", {
      method: "POST",
      headers: { ...iosAuth, "Content-Type": "application/json" },
      body: JSON.stringify({
        apns_token: apnsToken,
        device_name: "Tim iPhone",
        environment: "production",
        bundle_id: "earth.dialtone.tasks",
        prefer_app_only: true,
      }),
    }),
    env,
    deps,
  );
  assert.equal(regResp.status, 200);
  const regJson = await regResp.json();
  assert.equal(regJson.apns_configured, true);
  assert.equal(regJson.device.prefer_app_only, true);

  // 3. A VM requests a temporary grant -> APNs push fires AND ZERO email is sent!
  const verifier = "grant_verifier_0123456789abcdef0123456789abcdef";
  const reqResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/request", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        node_id: "0123456789abcdef0123456789abcdef",
        node_name: "vm-us",
        channel: "metal",
        grant_type: "admin_exec",
        scope: "deploy:dialtone-earth",
        reason: "Deploy live Worker update",
        ttl_sec: 900,
        code_challenge: sha256B64u(verifier),
      }),
    }),
    env,
    deps,
  );
  assert.equal(reqResp.status, 200);
  const reqJson = await reqResp.json();
  assert.equal(reqJson.push_sent, 1);
  assert.equal(reqJson.email_sent, false);
  assert.equal(sentEmails.length, 0, "Email should be skipped when iOS push delivered and prefer_app_only is enabled");

  assert.equal(apnsRequests.length, 1);
  assert.equal(apnsRequests[0].url, `https://api.push.apple.com/3/device/${apnsToken}`);
  assert.ok(apnsRequests[0].headers.authorization.startsWith("bearer "));
  assert.equal(apnsRequests[0].headers["apns-topic"], "earth.dialtone.tasks");
  assert.equal(apnsRequests[0].body.aps.category, "DIALTONE_APPROVAL");
  assert.equal(apnsRequests[0].body.aps["interruption-level"], "time-sensitive");
  assert.equal(apnsRequests[0].body.dialtone.grant_id, reqJson.grant_id);

  // 4. iOS app fetches GET /api/grants/pending and sees the waiting request.
  const pendingResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/pending", { headers: iosAuth }),
    env,
    deps,
  );
  assert.equal(pendingResp.status, 200);
  const pendingJson = await pendingResp.json();
  assert.equal(pendingJson.pending_count, 1);
  assert.equal(pendingJson.grants.length, 1);
  assert.equal(pendingJson.grants[0].grant_id, reqJson.grant_id);
  assert.equal(pendingJson.grants[0].node_name, "vm-us");

  // 5. iOS app taps Approve (POST /api/grants/decide) directly — no email link needed!
  const decideResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/decide", {
      method: "POST",
      headers: { ...iosAuth, "Content-Type": "application/json" },
      body: JSON.stringify({ grant_id: reqJson.grant_id, decision: "approve", ttl_sec: 600 }),
    }),
    env,
    deps,
  );
  assert.equal(decideResp.status, 200);
  const decideJson = await decideResp.json();
  assert.equal(decideJson.status, "approved");
  assert.equal(decideJson.approved_by, "timcash@gmail.com");

  // 6. Waiting VM polls /api/grants/poll and immediately picks up the approved grant!
  const pollResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/poll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ grant_id: reqJson.grant_id, code_verifier: verifier }),
    }),
    env,
    deps,
  );
  assert.equal(pollResp.status, 200);
  const pollJson = await pollResp.json();
  assert.equal(pollJson.status, "approved");
  assert.equal(pollJson.grant_id, reqJson.grant_id);

  // 7. Pending queue is now empty.
  const pendingAfter = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/pending", { headers: iosAuth }),
    env,
    deps,
  );
  assert.equal((await pendingAfter.json()).pending_count, 0);

  // 8. CLI login also pushes to iOS app (0 emails!) and approves in-app via /api/cli/auth/decide.
  const cliVerifier = "cli_verifier_0123456789abcdef0123456789abcdef";
  const cliStart = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/cli/auth/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "timcash@gmail.com",
        code_challenge: sha256B64u(cliVerifier),
        device_name: "rosie-cli",
      }),
    }),
    env,
    deps,
  );
  assert.equal(cliStart.status, 200);
  const cliStartJson = await cliStart.json();
  assert.equal(sentEmails.length, 0, "CLI login should skip email when iOS push succeeds");
  assert.equal(apnsRequests.length, 2);
  assert.equal(apnsRequests[1].body.dialtone.kind, "cli_login");

  const pendingCli = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/pending", { headers: iosAuth }),
    env,
    deps,
  );
  const pendingCliJson = await pendingCli.json();
  assert.equal(pendingCliJson.cli_logins.length, 1);
  assert.equal(pendingCliJson.cli_logins[0].state, cliStartJson.state);

  const decideCli = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/cli/auth/decide", {
      method: "POST",
      headers: { ...iosAuth, "Content-Type": "application/json" },
      body: JSON.stringify({ state: cliStartJson.state, decision: "approve" }),
    }),
    env,
    deps,
  );
  assert.equal(decideCli.status, 200);

  const cliPoll = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/cli/auth/poll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ state: cliStartJson.state, code_verifier: cliVerifier }),
    }),
    env,
    deps,
  );
  assert.equal(cliPoll.status, 200);
  assert.equal((await cliPoll.json()).status, "approved");

  // 9. Stale APNs token returning 410 Unregistered gets pruned automatically & falls back to email.
  apnsStatus = 410;
  apnsRespBody = JSON.stringify({ reason: "Unregistered" });
  const req2 = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/request", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        node_id: "0123456789abcdef0123456789abcdef",
        node_name: "vm-us",
        channel: "metal",
        grant_type: "admin_exec",
        scope: "deploy:fallback",
        ttl_sec: 300,
        code_challenge: sha256B64u("fallback_verifier_0123456789abcdef0123456789"),
      }),
    }),
    env,
    deps,
  );
  assert.equal(req2.status, 200);
  const req2Json = await req2.json();
  assert.equal(req2Json.push_sent, 0);
  assert.equal(req2Json.email_sent, true);
  assert.equal(sentEmails.length, 1);

  const devicesAfterPrune = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/push/devices", { headers: iosAuth }),
    env,
    deps,
  );
  assert.equal((await devicesAfterPrune.json()).devices.length, 0);
});

test("approval push deduplicates multiple builds/tokens on same iPhone and never loses grants under KV eventual consistency", async () => {
  const map = new Map();
  let hideGrantIdOnce = null;
  const kv = {
    async get(key) {
      if (hideGrantIdOnce && key.endsWith(`:${hideGrantIdOnce}`) && !key.includes("pending")) {
        hideGrantIdOnce = null;
        return null; // Simulate Cloudflare KV eventual-consistency transient miss right after write
      }
      return map.has(key) ? map.get(key) : null;
    },
    async put(key, value) {
      map.set(key, String(value));
    },
    async delete(key) {
      map.delete(key);
    },
    async list({ prefix = "" } = {}) {
      const keys = [];
      for (const name of map.keys()) {
        if (name.startsWith(prefix)) keys.push({ name });
      }
      return { keys, list_complete: true };
    },
  };

  const apnsPem = await generateApnsTestKeyPem();
  const env = {
    DIALTONE_AUTH_TOKENS: kv,
    OWNER_EMAIL: "timcash@gmail.com",
    SESSION_SIGNING_SECRET: "test-session-secret-0123456789abcdef",
    LIVE_CONTROL_TOKEN: "owner-live-token-xyz",
    APNS_KEY_P8: apnsPem,
    APNS_KEY_ID: "TESTKEY123",
    APNS_TEAM_ID: "SS32K87LM9",
    APNS_BUNDLE_ID: "earth.dialtone.tasks",
  };
  const apnsRequests = [];
  const deps = {
    sendEmail: async () => {},
    fetchImpl: async (url, init) => {
      apnsRequests.push({
        url: String(url),
        headers: init?.headers || {},
        body: init?.body ? JSON.parse(String(init.body)) : null,
      });
      return new Response("", { status: 200 });
    },
  };

  const pairResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/admin/ios/pair-link", {
      method: "POST",
      headers: { Authorization: "Bearer owner-live-token-xyz", "Content-Type": "application/json" },
      body: JSON.stringify({ device_name: "iphone" }),
    }),
    env,
    deps,
  );
  const { token } = await pairResp.json();
  const iosAuth = { Authorization: `Bearer ${token}` };

  // 1. Reinstalling Dialtone Dev 3 times on same "iphone" must replace old tokens (never pile up 3 entries).
  for (const ch of ["1", "2", "3"]) {
    const r = await handleGatewayRequest(
      new Request("https://dialtone.earth/api/push/register", {
        method: "POST",
        headers: { ...iosAuth, "Content-Type": "application/json" },
        body: JSON.stringify({
          apns_token: ch.repeat(64),
          device_name: "iphone",
          environment: "production",
          bundle_id: "earth.dialtone.tasks.dev",
          prefer_app_only: true,
        }),
      }),
      env,
      deps,
    );
    assert.equal(r.status, 200);
  }
  // Also register TestFlight bundle on the same "iphone" (two apps installed on one physical phone).
  await handleGatewayRequest(
    new Request("https://dialtone.earth/api/push/register", {
      method: "POST",
      headers: { ...iosAuth, "Content-Type": "application/json" },
      body: JSON.stringify({
        apns_token: "9".repeat(64),
        device_name: "iphone",
        environment: "production",
        bundle_id: "earth.dialtone.tasks",
        prefer_app_only: true,
      }),
    }),
    env,
    deps,
  );

  const devsJson = await (
    await handleGatewayRequest(new Request("https://dialtone.earth/api/push/devices", { headers: iosAuth }), env, deps)
  ).json();
  assert.equal(devsJson.devices.length, 2, "Reinstalls on same bundle should replace stale tokens, leaving 1 per bundle");

  // 2. Request a grant -> must send EXACTLY ONE push notification (not 2!) with apns-collapse-id.
  const req1 = await (
    await handleGatewayRequest(
      new Request("https://dialtone.earth/api/grants/request", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          node_id: "11111111111111111111111111111111",
          node_name: "codex-vm",
          channel: "metal",
          grant_type: "channel_join",
          scope: "channel:metal",
          ttl_sec: 900,
          code_challenge: sha256B64u("v1_0123456789abcdef0123456789abcdef"),
        }),
      }),
      env,
      deps,
    )
  ).json();
  assert.equal(req1.push_attempted, 1, "Same physical iPhone must receive exactly 1 approval push");
  assert.equal(req1.push_sent, 1);
  assert.equal(apnsRequests.length, 1);
  assert.equal(apnsRequests[0].headers["apns-collapse-id"], `grant:${req1.grant_id}`);

  // 3. Request a second grant concurrently & simulate KV eventual consistency miss on first poll.
  const req2 = await (
    await handleGatewayRequest(
      new Request("https://dialtone.earth/api/grants/request", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          node_id: "22222222222222222222222222222222",
          node_name: "grok-bot-metal",
          channel: "metal",
          grant_type: "channel_join",
          scope: "channel:metal",
          ttl_sec: 900,
          code_challenge: sha256B64u("v2_0123456789abcdef0123456789abcdef"),
        }),
      }),
      env,
      deps,
    )
  ).json();

  // Simulate KV eventual consistency hiding req2 on the first poll right after APNs arrives:
  hideGrantIdOnce = req2.grant_id;
  const poll1 = await (
    await handleGatewayRequest(new Request("https://dialtone.earth/api/grants/pending", { headers: iosAuth }), env, deps)
  ).json();
  assert.equal(poll1.grants.length, 1, "First poll sees req1 while req2 is transiently invisible");

  // Next poll MUST STILL see BOTH req1 and req2 (transient miss must NOT have pruned req2!).
  const poll2 = await (
    await handleGatewayRequest(new Request("https://dialtone.earth/api/grants/pending", { headers: iosAuth }), env, deps)
  ).json();
  assert.equal(poll2.grants.length, 2, "Both pending grants must survive transient KV miss");
  const ids = new Set(poll2.grants.map((g) => g.grant_id));
  assert.ok(ids.has(req1.grant_id));
  assert.ok(ids.has(req2.grant_id));
});
