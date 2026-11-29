import assert from "node:assert/strict";
import test from "node:test";
import { handleGatewayRequest } from "../worker/gateway.ts";

function createMemoryKv() {
  const store = new Map();
  const ttls = new Map();
  return {
    store,
    ttls,
    async get(key) {
      return store.has(key) ? store.get(key) : null;
    },
    async put(key, value, options) {
      store.set(key, value);
      if (options?.expirationTtl !== undefined) {
        ttls.set(key, options.expirationTtl);
      }
    },
    async delete(key) {
      store.delete(key);
      ttls.delete(key);
    },
  };
}

function bytesToBase64(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

async function makeThrowawayNodeKey() {
  const keyPair = await crypto.subtle.generateKey(
    { name: "Ed25519" },
    true,
    ["sign", "verify"],
  );
  const rawPub = new Uint8Array(
    await crypto.subtle.exportKey("raw", keyPair.publicKey),
  );
  return {
    privateKey: keyPair.privateKey,
    publicKeyB64: bytesToBase64(rawPub),
  };
}

async function signChallenge(privateKey, { host, node, ts, nonce }) {
  const msg = `agent-login-v1|${host}|${node}|${ts}|${nonce}`;
  const sigBuf = await crypto.subtle.sign(
    "Ed25519",
    privateKey,
    new TextEncoder().encode(msg),
  );
  return bytesToBase64(new Uint8Array(sigBuf));
}

test("POST /api/auth/agent-login returns 404 when AGENT_LOGIN_KEYS is unset or empty", async () => {
  const baseEnv = {
    DIALTONE_AUTH_TOKENS: createMemoryKv(),
    SESSION_SIGNING_KEY: "0123456789abcdef0123456789abcdef",
    MAGIC_LINK_ALLOWLIST: JSON.stringify({
      "test.dialtone.earth": ["owner@example.test"],
    }),
  };

  for (const agentKeys of [undefined, "", "   ", "{}"]) {
    const env = agentKeys === undefined ? baseEnv : { ...baseEnv, AGENT_LOGIN_KEYS: agentKeys };
    const resp = await handleGatewayRequest(
      new Request("https://test.dialtone.earth/api/auth/agent-login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          node: "rosie",
          host: "test.dialtone.earth",
          ts: 1_800_000_000,
          nonce: "nonce12345678",
          sig: "AAAA",
        }),
      }),
      env,
      { nowSec: () => 1_800_000_000 },
    );
    assert.equal(resp.status, 404, `expected 404 for AGENT_LOGIN_KEYS=${JSON.stringify(agentKeys)}`);
  }
});

test("POST /api/auth/agent-login issues dialtone_session cookie and GET /api/auth/me returns signed_in true", async () => {
  const kv = createMemoryKv();
  const key = await makeThrowawayNodeKey();
  const now = 1_800_000_000;
  const host = "test.dialtone.earth";
  const node = "rosie";
  const nonce = "a1b2c3d4e5f6g7h8";

  const env = {
    DIALTONE_AUTH_TOKENS: kv,
    SESSION_SIGNING_KEY: "0123456789abcdef0123456789abcdef",
    MAGIC_LINK_ALLOWLIST: JSON.stringify({
      [host]: ["owner@example.test", "second@example.test"],
    }),
    MESH_ORIGINS_MAP: JSON.stringify({
      [host]: ["https://origin-test.example.test"],
    }),
    AGENT_LOGIN_KEYS: JSON.stringify({
      [node]: key.publicKeyB64,
    }),
    // test.dialtone.earth is owner-only staging; the owner is the allowlisted agent subject.
    OWNER_EMAIL: "owner@example.test",
  };
  // test.dialtone.earth is owner-only staging: once the owner gate passes, /api/* is
  // proxied to the enrolled test-dashboard origin. Stub that origin here.
  const proxied = [];
  const fetchImpl = async (url, init = {}) => {
    const owner = new Headers(init.headers).get("X-Dialtone-Staging-Owner");
    proxied.push({ url: String(url), owner });
    return new Response(JSON.stringify({ authenticated: true, subject: owner }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };
  const deps = { nowSec: () => now, fetchImpl };

  // Unauthenticated /api/auth/me returns signed_in: false
  const unauthMe = await handleGatewayRequest(
    new Request(`https://${host}/api/auth/me`),
    env,
    deps,
  );
  assert.equal(unauthMe.status, 200);
  const unauthBody = await unauthMe.json();
  assert.equal(unauthBody.signed_in, false);

  const sig = await signChallenge(key.privateKey, { host, node, ts: now, nonce });
  const loginResp = await handleGatewayRequest(
    new Request(`https://${host}/api/auth/agent-login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ node, host, ts: now, nonce, sig }),
    }),
    env,
    deps,
  );

  assert.equal(loginResp.status, 200);
  const setCookie = loginResp.headers.get("Set-Cookie") ?? "";
  assert.ok(setCookie.startsWith("dialtone_session="), `missing dialtone_session cookie: ${setCookie}`);
  assert.ok(setCookie.includes("HttpOnly"));
  assert.ok(setCookie.includes("Secure"));
  assert.ok(setCookie.includes("SameSite=Lax"));

  const loginBody = await loginResp.json();
  assert.equal(loginBody.signed_in, true);
  assert.equal(loginBody.subject, "owner@example.test");
  assert.equal(loginBody.host, host);
  assert.equal(loginBody.node, node);
  assert.equal(loginBody.via, "agent");
  assert.ok(
    typeof loginBody.session_id === "string" && loginBody.session_id.startsWith(`agent-${node}`),
    `expected session_id starting with agent-${node}, got ${loginBody.session_id}`,
  );

  // Nonce stored in KV under agent-nonce:<nonce> with a short TTL
  assert.ok(kv.store.has(`agent-nonce:${nonce}`), "expected agent-nonce:<nonce> in KV");
  const ttl = kv.ttls.get(`agent-nonce:${nonce}`);
  assert.ok(typeof ttl === "number" && ttl >= 60 && ttl <= 300, `unexpected nonce TTL: ${ttl}`);

  const cookiePair = setCookie.split(";")[0];

  // GET /api/auth/me with cookie returns 200 with signed_in true
  const meResp = await handleGatewayRequest(
    new Request(`https://${host}/api/auth/me`, {
      headers: { Cookie: cookiePair },
    }),
    env,
    deps,
  );
  assert.equal(meResp.status, 200);
  const meBody = await meResp.json();
  assert.equal(meBody.signed_in, true);
  assert.equal(meBody.subject, "owner@example.test");
  assert.equal(meBody.via, "agent");

  // GET /api/session also accepts the cookie and preserves agent-<node> session_id
  const sessResp = await handleGatewayRequest(
    new Request(`https://${host}/api/session`, {
      headers: { Cookie: cookiePair },
    }),
    env,
    deps,
  );
  assert.equal(sessResp.status, 200);
  const sessBody = await sessResp.json();
  assert.equal(sessBody.authenticated, true);
  assert.equal(sessBody.subject, "owner@example.test");
  assert.equal(proxied.length, 1);
  assert.ok(proxied[0].url.endsWith("/__staging/api/session"), proxied[0].url);
  assert.equal(proxied[0].owner, "owner@example.test");
});

test("POST /api/auth/agent-login rejects unknown node, wrong signature, different host, stale ts, and reused nonce with 401", async () => {
  const kv = createMemoryKv();
  const key = await makeThrowawayNodeKey();
  const otherKey = await makeThrowawayNodeKey();
  const now = 1_800_000_000;
  const host = "test.dialtone.earth";
  const node = "rosie";

  const env = {
    DIALTONE_AUTH_TOKENS: kv,
    SESSION_SIGNING_KEY: "0123456789abcdef0123456789abcdef",
    MAGIC_LINK_ALLOWLIST: JSON.stringify({
      [host]: ["owner@example.test"],
    }),
    AGENT_LOGIN_KEYS: JSON.stringify({
      [node]: key.publicKeyB64,
    }),
    // test.dialtone.earth is owner-only staging; the owner is the allowlisted agent subject.
    OWNER_EMAIL: "owner@example.test",
  };
  const deps = { nowSec: () => now };

  const postLogin = (payload, reqHost = host) =>
    handleGatewayRequest(
      new Request(`https://${reqHost}/api/auth/agent-login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      }),
      env,
      deps,
    );

  // 1. Unknown node -> 401
  {
    const nonce = "nonce-unknown-01";
    const sig = await signChallenge(key.privateKey, { host, node: "rogue", ts: now, nonce });
    const resp = await postLogin({ node: "rogue", host, ts: now, nonce, sig });
    assert.equal(resp.status, 401, "unknown node must return 401");
  }

  // 2. Wrong signature -> 401
  {
    const nonce = "nonce-badsig-001";
    const sig = await signChallenge(otherKey.privateKey, { host, node, ts: now, nonce });
    const resp = await postLogin({ node, host, ts: now, nonce, sig });
    assert.equal(resp.status, 401, "wrong signature must return 401");
  }

  // 3. Different host -> 401
  {
    const nonce = "nonce-wronghost1";
    const sig = await signChallenge(key.privateKey, {
      host: "other.dialtone.earth",
      node,
      ts: now,
      nonce,
    });
    const resp = await postLogin({
      node,
      host: "other.dialtone.earth",
      ts: now,
      nonce,
      sig,
    });
    assert.equal(resp.status, 401, "different host must return 401");
  }

  // 4. Timestamp older than 60 seconds -> 401
  {
    const nonce = "nonce-oldts-0001";
    const oldTs = now - 61;
    const sig = await signChallenge(key.privateKey, { host, node, ts: oldTs, nonce });
    const resp = await postLogin({ node, host, ts: oldTs, nonce, sig });
    assert.equal(resp.status, 401, "timestamp older than 60s must return 401");
  }

  // 5. Timestamp more than 60 seconds in the future -> 401
  {
    const nonce = "nonce-future-001";
    const futureTs = now + 61;
    const sig = await signChallenge(key.privateKey, { host, node, ts: futureTs, nonce });
    const resp = await postLogin({ node, host, ts: futureTs, nonce, sig });
    assert.equal(resp.status, 401, "timestamp >60s in future must return 401");
  }

  // 6. Reused nonce -> first succeeds (200), second fails (401)
  {
    const nonce = "nonce-replay-001";
    const sig = await signChallenge(key.privateKey, { host, node, ts: now, nonce });
    const first = await postLogin({ node, host, ts: now, nonce, sig });
    assert.equal(first.status, 200, "first use of nonce should succeed");
    const second = await postLogin({ node, host, ts: now, nonce, sig });
    assert.equal(second.status, 401, "reused nonce must return 401");
  }
});
