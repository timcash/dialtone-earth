import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";
import { handleGatewayRequest } from "../worker/gateway.ts";

function makeInMemoryKv() {
  const store = new Map();
  return {
    store,
    async get(key, type) {
      const val = store.get(key);
      if (val === undefined) return null;
      if (type === "json") return JSON.parse(val);
      return val;
    },
    async put(key, value) {
      store.set(key, String(value));
    },
    async delete(key) {
      store.delete(key);
    },
  };
}

function makeEd25519Node(nodeName) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const spki = publicKey.export({ type: "spki", format: "der" });
  // Raw 32-byte Ed25519 public key is the last 32 bytes of SPKI DER (44 bytes total).
  const rawPub = spki.subarray(spki.length - 32);
  const endpointId = rawPub.toString("hex");
  return {
    nodeName,
    endpointId,
    signHex(message) {
      return crypto.sign(null, Buffer.from(message, "utf8"), privateKey).toString("hex");
    },
  };
}

function encodeBase64Url(obj) {
  return Buffer.from(JSON.stringify(obj), "utf8")
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function makePeerAnnouncePayload(node, channelId, ipAddrs, relayUrls, updatedAtMs) {
  const msg = `dialtone-bootstrap-peer-v1\n${node.endpointId}\n${node.nodeName}\n${channelId}\n${updatedAtMs}\n${ipAddrs.join(",")}\n${relayUrls.join(",")}`;
  return {
    endpoint_id: node.endpointId,
    node_name: node.nodeName,
    channel_id: channelId,
    ip_addrs: ipAddrs,
    relay_urls: relayUrls,
    updated_at_ms: updatedAtMs,
    signature: node.signHex(msg),
  };
}

function makeSignedInviteToken(issuer, opts) {
  const {
    nonce = crypto.randomBytes(16).toString("hex"),
    phoneName = "tim-iphone",
    channelId = "default",
    issuedAtMs = Date.now(),
    expiresAtMs = Date.now() + 86_400_000,
    peers = [],
    mac = crypto.randomBytes(32).toString("hex"),
  } = opts;
  const sigMsg = `dialtone-mobile-invite-v1\n${nonce}\n${phoneName}\n${channelId}\n${issuedAtMs}\n${expiresAtMs}\n${issuer.endpointId}\n${mac}`;
  const invite = {
    schema: "dialtone.mobile.invite.v1",
    nonce,
    phone_name: phoneName,
    channel_id: channelId,
    issued_at_ms: issuedAtMs,
    expires_at_ms: expiresAtMs,
    issuer_node: issuer.nodeName,
    issuer_endpoint_id: issuer.endpointId,
    peers,
    mac,
    issuer_sig: issuer.signHex(sigMsg),
  };
  return {
    invite,
    token: `dialtone-mobile-invite-v1:${encodeBase64Url(invite)}`,
  };
}

test("bootstrap uses dedicated BOOTSTRAP_KV and refuses to reuse DIALTONE_AUTH_TOKENS", async () => {
  const authKv = makeInMemoryKv();
  const env = {
    DIALTONE_AUTH_TOKENS: authKv,
  };
  const healthResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/bootstrap/health"),
    env,
  );
  assert.equal(healthResp.status, 200);
  const health = await healthResp.json();
  assert.equal(health.storage_bound, false);

  const peersResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/bootstrap/peers?channel=default"),
    env,
  );
  assert.equal(peersResp.status, 503);
  assert.equal(authKv.store.size, 0);
});

test("bootstrap publishes signed peers, redeems single-use invite while rosie METAL_ORIGIN is offline, enforces expiry/replay/revoke, and stores zero tasks or mesh keys", async () => {
  const kv = makeInMemoryKv();
  const nowMs = Date.now();
  const env = {
    BOOTSTRAP_KV: kv,
    // Deliberately make METAL_ORIGIN throw to prove bootstrap has zero dependency on rosie!
    METAL_ORIGIN: {
      async fetch() {
        throw new Error("rosie METAL_ORIGIN must never be called by bootstrap");
      },
    },
  };

  const rosie = makeEd25519Node("rosie");
  const legion = makeEd25519Node("legion");
  const build1 = makeEd25519Node("build-1");
  const phone1 = makeEd25519Node("tim-iphone");
  const phone2 = makeEd25519Node("attacker-iphone");

  // 1. Health endpoint works with no rosie tunnel.
  const healthResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/bootstrap/health"),
    env,
  );
  assert.equal(healthResp.status, 200);
  const health = await healthResp.json();
  assert.equal(health.ok, true);
  assert.equal(health.stores_tasks, false);
  assert.equal(health.stores_mesh_key, false);

  // 2. Publish 3 full nodes with real Ed25519 signatures.
  for (const [node, ip] of [
    [rosie, "192.168.1.212:41001"],
    [legion, "192.168.1.50:41002"],
    [build1, "192.168.50.27:41003"],
  ]) {
    const body = makePeerAnnouncePayload(
      node,
      "default",
      [ip],
      ["https://usw1-1.relay.n0.iroh.link./"],
      nowMs,
    );
    const resp = await handleGatewayRequest(
      new Request("https://dialtone.earth/api/bootstrap/peers", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      }),
      env,
    );
    assert.equal(resp.status, 200, `peer publish failed for ${node.nodeName}`);
  }

  // 3. Tampered signature is rejected with 401.
  const badBody = makePeerAnnouncePayload(rosie, "default", ["1.2.3.4:9999"], [], nowMs);
  badBody.node_name = "spoofed";
  const badResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/bootstrap/peers", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(badBody),
    }),
    env,
  );
  assert.equal(badResp.status, 401);

  // 4. Reject forbidden mesh_key or tasks fields (Test #6).
  const secretAttempt = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/bootstrap/peers", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        ...makePeerAnnouncePayload(rosie, "default", ["1.2.3.4:1"], [], nowMs),
        mesh_key: "deadbeef".repeat(8),
      }),
    }),
    env,
  );
  assert.equal(secretAttempt.status, 400);

  // 5. GET /api/bootstrap/peers returns all 3 peers while METAL_ORIGIN is offline.
  const peersResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/bootstrap/peers?channel=default"),
    env,
  );
  assert.equal(peersResp.status, 200);
  const peersJson = await peersResp.json();
  assert.equal(peersJson.peers.length, 3);
  const names = peersJson.peers.map((p) => p.node_name).sort();
  assert.deepEqual(names, ["build-1", "legion", "rosie"]);

  // 6. Phone redeems a single-use invite minted by legion.
  const { token, invite } = makeSignedInviteToken(legion, {
    phoneName: "tim-iphone",
    channelId: "default",
    issuedAtMs: nowMs,
    expiresAtMs: nowMs + 86_400_000,
    peers: [],
  });
  const redeemResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/bootstrap/redeem", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        invite: token,
        phone_endpoint_id: phone1.endpointId,
      }),
    }),
    env,
  );
  assert.equal(redeemResp.status, 200);
  const redeemed = await redeemResp.json();
  assert.equal(redeemed.ok, true);
  assert.equal(redeemed.phone_name, "tim-iphone");
  assert.equal(redeemed.peers.length, 3);
  assert.ok(!redeemed.peers.some((p) => p.endpoint_id === phone1.endpointId));

  // 7. Replaying same nonce from a second phone is rejected with 409 Conflict.
  const replayResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/bootstrap/redeem", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        invite: token,
        phone_endpoint_id: phone2.endpointId,
      }),
    }),
    env,
  );
  assert.equal(replayResp.status, 409);

  // 8. Expired invite is rejected with 410 Gone.
  const expired = makeSignedInviteToken(rosie, {
    phoneName: "old-iphone",
    channelId: "default",
    issuedAtMs: nowMs - 10_000,
    expiresAtMs: nowMs - 1_000,
  });
  const expResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/bootstrap/redeem", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        invite: expired.token,
        phone_endpoint_id: phone2.endpointId,
      }),
    }),
    env,
  );
  assert.equal(expResp.status, 410);

  // 9. Verify KV NEVER stores task contents, mesh_key, phone_mac_key, invite.mac, or issuer_sig!
  for (const [k, v] of kv.store.entries()) {
    assert.ok(!v.includes("mesh_key"), `KV key ${k} leaked mesh_key`);
    assert.ok(!v.includes("phone_mac_key"), `KV key ${k} leaked phone_mac_key`);
    assert.ok(!v.includes(invite.mac), `KV key ${k} stored invite mac`);
    assert.ok(!v.includes(invite.issuer_sig), `KV key ${k} stored issuer_sig`);
    assert.ok(!v.includes("task_contents"), `KV key ${k} stored tasks`);
  }

  // 10. Revoke from a different full node (build-1) works and is visible in GET /api/bootstrap/phones.
  const revokedAtMs = Date.now();
  const revMsg = `dialtone-bootstrap-revoke-v1\n${redeemed.phone_id}\ndefault\n${revokedAtMs}\n${build1.endpointId}`;
  const revResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/bootstrap/revoke", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        phone_id: redeemed.phone_id,
        channel_id: "default",
        revoked_at_ms: revokedAtMs,
        issuer_endpoint_id: build1.endpointId,
        signature: build1.signHex(revMsg),
      }),
    }),
    env,
  );
  assert.equal(revResp.status, 200);

  const phonesResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/bootstrap/phones?channel=default"),
    env,
  );
  assert.equal(phonesResp.status, 200);
  const phonesData = await phonesResp.json();
  const target = phonesData.phones.find((p) => p.phone_id === redeemed.phone_id);
  assert.ok(target);
  assert.equal(target.revoked, true);
});

test("GET /enroll displays Install first linking to TestFlight and explains tapping Join again after install", async () => {
  const resp = await handleGatewayRequest(
    new Request("https://dialtone.earth/enroll"),
    {},
  );
  assert.equal(resp.status, 200);
  const html = await resp.text();
  assert.match(html, /Install first/i);
  assert.match(html, /id=["']testflight-link["']/);
  assert.match(html, /https:\/\/testflight\.apple\.com\//);
  assert.match(html, /tap.*Join.*again|Open in Tasks/i);
});
