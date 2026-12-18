import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { handleGatewayRequest } from "../worker/gateway.ts";
import { canonicalGrantLeaseMessage } from "../worker/grants.ts";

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
    _store: store,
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
    async delete(key) {
      store.delete(key);
    },
  };
}

function b64u(buf) {
  return Buffer.from(buf).toString("base64url");
}

function sha256B64u(str) {
  return crypto.createHash("sha256").update(str).digest("base64url");
}

async function openAuthBox1(privKey, peerPubRaw, boxBytes) {
  const magic = Buffer.from("AUTHBOX1\n");
  assert.deepEqual(Buffer.from(boxBytes.slice(0, magic.length)), magic);
  const ephPubRaw = boxBytes.slice(magic.length, magic.length + 32);
  const nonce = boxBytes.slice(magic.length + 32, magic.length + 44);
  const ct = boxBytes.slice(magic.length + 44);
  const ephPubKey = await crypto.webcrypto.subtle.importKey(
    "raw",
    ephPubRaw,
    { name: "X25519" },
    false,
    [],
  );
  const shared = new Uint8Array(
    await crypto.webcrypto.subtle.deriveBits({ name: "X25519", public: ephPubKey }, privKey, 256),
  );
  const salt = new Uint8Array(64);
  salt.set(ephPubRaw, 0);
  salt.set(peerPubRaw, 32);
  const hkdfBase = await crypto.webcrypto.subtle.importKey("raw", shared, "HKDF", false, [
    "deriveKey",
  ]);
  const aesKey = await crypto.webcrypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt,
      info: new TextEncoder().encode("timcash-authbox-v1"),
    },
    hkdfBase,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );
  const plain = await crypto.webcrypto.subtle.decrypt(
    { name: "AES-GCM", iv: nonce, additionalData: new TextEncoder().encode("AUTHBOX1") },
    aesKey,
    ct,
  );
  return new TextDecoder().decode(plain);
}

test("1-tap confirmation email grant flow mints signed Ed25519 lease + AUTHBOX1 GCP token and purges on pickup", async () => {
  const kv = makeKv();
  const leaseSeed = crypto.randomBytes(32);
  const { privateKey: rsaPriv } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const rsaPem = rsaPriv.export({ type: "pkcs8", format: "pem" }).toString();

  const x25519 = await crypto.webcrypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const vmPubRaw = new Uint8Array(await crypto.webcrypto.subtle.exportKey("raw", x25519.publicKey));
  const vmAuthPub = `authpub1_${b64u(vmPubRaw)}`;

  const emails = [];
  const env = {
    OWNER_EMAIL: "timcash@gmail.com",
    LIVE_CONTROL_TOKEN: "owner-secret-token-12345678",
    DIALTONE_AUTH_TOKENS: kv,
    LEASE_SIGNING_KEY: `ed25519sec_${b64u(leaseSeed)}`,
    GCP_MINTER_SA_JSON: JSON.stringify({
      client_email: "minter@amr-test.iam.gserviceaccount.com",
      private_key: rsaPem,
      token_uri: "https://oauth2.googleapis.com/token",
    }),
    GCP_MINTER_TARGET_MAP: JSON.stringify({
      "gcp:974113796451:youtube-publish": {
        service_account: "youtube-pub@amr-974113796451.iam.gserviceaccount.com",
        scopes: ["https://www.googleapis.com/auth/youtube.upload"],
      },
    }),
  };

  const mockFetch = async (input) => {
    const u = String(input);
    if (u === "https://oauth2.googleapis.com/token") {
      return new Response(JSON.stringify({ access_token: "minter-parent-tok" }), { status: 200 });
    }
    if (u.includes(":generateAccessToken")) {
      return new Response(
        JSON.stringify({
          accessToken: "ya29.ephemeral-short-lived-token",
          expireTime: "2026-12-11T23:00:00Z",
        }),
        { status: 200 },
      );
    }
    throw new Error(`unexpected fetch: ${u}`);
  };

  const deps = {
    sendEmail: async (payload) => emails.push(payload),
    fetchImpl: mockFetch,
    nowSec: () => 1797026000,
  };

  // 1. VM requests temporary GCP grant
  const verifier = crypto.randomBytes(32).toString("hex");
  const challenge = sha256B64u(verifier);
  const nodeId = "a".repeat(64);
  const reqResp = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/api/grants/request", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        node_id: nodeId,
        node_name: "vm-ephemeral-1",
        channel: "metal",
        grant_type: "gcp_token",
        scope: "gcp:974113796451:youtube-publish",
        reason: "publish AMR test video",
        ttl_sec: 1800,
        code_challenge: challenge,
        x25519_pubkey: vmAuthPub,
      }),
    }),
    env,
    deps,
  );
  assert.equal(reqResp.status, 200);
  const reqJson = await reqResp.json();
  assert.equal(reqJson.status, "pending");
  assert.equal(emails.length, 1);
  assert.equal(emails[0].to, "timcash@gmail.com");

  const linkMatch = emails[0].text.match(/https:\/\/test\.dialtone\.earth\/auth\/grant\?token=([a-f0-9]+)/);
  assert.ok(linkMatch, "email should contain review URL");
  const clickToken = linkMatch[1];
  assert.equal(
    await kv.get(`grant:click:${clickToken}`),
    null,
    "plaintext click token must never be stored directly as a KV key",
  );
  const expectedClickHash = crypto.createHash("sha256").update(clickToken).digest("hex");
  assert.equal(await kv.get(`grant:click:${expectedClickHash}`), reqJson.grant_id);

  // 2. Link scanner (HEAD / preview bot) is rejected and does NOT approve
  const headResp = await handleGatewayRequest(
    new Request(`https://test.dialtone.earth/auth/grant?token=${clickToken}`, { method: "HEAD" }),
    env,
    deps,
  );
  assert.equal(headResp.status, 403);

  const botResp = await handleGatewayRequest(
    new Request(`https://test.dialtone.earth/auth/grant?token=${clickToken}`, {
      method: "GET",
      headers: { "User-Agent": "Slackbot-LinkExpanding 1.0" },
    }),
    env,
    deps,
  );
  assert.equal(botResp.status, 403);

  // 3. Human GET shows confirmation page (does NOT auto-approve!)
  const getPage = await handleGatewayRequest(
    new Request(`https://test.dialtone.earth/auth/grant?token=${clickToken}`, {
      method: "GET",
      headers: { "User-Agent": "Mozilla/5.0" },
    }),
    env,
    deps,
  );
  assert.equal(getPage.status, 200);
  const pageHtml = await getPage.text();
  assert.match(pageHtml, /Approve \(30m\)/);
  assert.match(pageHtml, /vm-ephemeral-1/);
  assert.match(pageHtml, /gcp:974113796451:youtube-publish/);

  // Poll is still pending after GET
  const pollPending = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/api/grants/poll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ grant_id: reqJson.grant_id, code_verifier: verifier }),
    }),
    env,
    deps,
  );
  assert.equal((await pollPending.json()).status, "pending");

  // 4. Human taps Approve (POST)
  const postApprove = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/auth/grant", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", "User-Agent": "Mozilla/5.0" },
      body: new URLSearchParams({ token: clickToken, decision: "approve" }).toString(),
    }),
    env,
    deps,
  );
  assert.equal(postApprove.status, 200);

  // Replay of burned click token fails
  const replayApprove = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/auth/grant", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", "User-Agent": "Mozilla/5.0" },
      body: new URLSearchParams({ token: clickToken, decision: "approve" }).toString(),
    }),
    env,
    deps,
  );
  assert.equal(replayApprove.status, 400);

  // 5. Wrong PKCE verifier is rejected
  const badPoll = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/api/grants/poll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ grant_id: reqJson.grant_id, code_verifier: "0".repeat(64) }),
    }),
    env,
    deps,
  );
  assert.equal(badPoll.status, 401);

  // 6. Valid PKCE poll returns signed Ed25519 lease + AUTHBOX1 sealed token and deletes KV
  const pollOk = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/api/grants/poll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ grant_id: reqJson.grant_id, code_verifier: verifier }),
    }),
    env,
    deps,
  );
  assert.equal(pollOk.status, 200);
  const grantData = await pollOk.json();
  assert.equal(grantData.status, "approved");
  assert.ok(grantData.lease?.signature);
  assert.ok(grantData.sealed_payload_b64);

  // Verify Ed25519 signature offline against /api/grants/pubkey
  const pkResp = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/api/grants/pubkey"),
    env,
    deps,
  );
  const { pubkey } = await pkResp.json();
  assert.equal(pubkey, grantData.lease.approver_pubkey);
  const pubHex = pubkey.replace(/^ed25519:/, "");
  const spkiPrefix = Buffer.from("302a300506032b6570032100", "hex");
  const spki = Buffer.concat([spkiPrefix, Buffer.from(pubHex, "hex")]);
  const verKey = await crypto.webcrypto.subtle.importKey("spki", spki, { name: "Ed25519" }, false, [
    "verify",
  ]);
  const { signature, ...unsigned } = grantData.lease;
  const sigValid = await crypto.webcrypto.subtle.verify(
    { name: "Ed25519" },
    verKey,
    Buffer.from(signature, "hex"),
    new TextEncoder().encode(canonicalGrantLeaseMessage(unsigned)),
  );
  assert.equal(sigValid, true);

  // Decrypt AUTHBOX1 payload with VM's ephemeral X25519 private key
  const decrypted = JSON.parse(
    await openAuthBox1(x25519.privateKey, vmPubRaw, Buffer.from(grantData.sealed_payload_b64, "base64")),
  );
  assert.equal(decrypted.access_token, "ya29.ephemeral-short-lived-token");
  assert.equal(decrypted.target_sa, "youtube-pub@amr-974113796451.iam.gserviceaccount.com");

  // Second poll returns 404 (one-shot KV purge!)
  const secondPoll = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/api/grants/poll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ grant_id: reqJson.grant_id, code_verifier: verifier }),
    }),
    env,
    deps,
  );
  assert.equal(secondPoll.status, 404);

  // 7. Superuser revokes node -> future requests from that node fail closed with 403
  const revokeResp = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/api/grants/revoke", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ channel: "metal", node_id: nodeId }),
    }),
    env,
    deps,
  );
  assert.equal(revokeResp.status, 200);

  const blockedResp = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/api/grants/request", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        node_id: nodeId,
        node_name: "vm-ephemeral-1",
        channel: "metal",
        grant_type: "channel_join",
        scope: "channel:metal",
        ttl_sec: 600,
        code_challenge: challenge,
      }),
    }),
    env,
    deps,
  );
  assert.equal(blockedResp.status, 403);
});

test("/releases/<repo>/latest and channel/test/latest redirect 302 to /tag/<tag> for dialtone install.sh", async () => {
  const kv = makeKv();
  const r2 = makeR2();
  const env = {
    OWNER_EMAIL: "timcash@gmail.com",
    LIVE_CONTROL_TOKEN: "owner-secret-token-12345678",
    DIALTONE_AUTH_TOKENS: kv,
    DIALTONE_REGISTRY: r2,
  };

  // Publish release v0.6.7 (latest) and stage v0.6.8-rc.1 on channel/test
  const pub1 = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/releases/dialtone/v0.6.7", {
      method: "PUT",
      headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}`, "Content-Type": "application/json" },
      body: JSON.stringify({ assets: [] }),
    }),
    env,
  );
  assert.equal(pub1.status, 200);

  const pub2 = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/releases/dialtone/v0.6.8-rc.1", {
      method: "PUT",
      headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}`, "Content-Type": "application/json" },
      body: JSON.stringify({ assets: [], prerelease: true }),
    }),
    env,
  );
  assert.equal(pub2.status, 200);

  const setLatest = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/releases/dialtone/channel/latest", {
      method: "PUT",
      headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}`, "Content-Type": "application/json" },
      body: JSON.stringify({ tag: "v0.6.7" }),
    }),
    env,
  );
  assert.equal(setLatest.status, 200);

  const chSet = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/releases/dialtone/channel/test", {
      method: "PUT",
      headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}`, "Content-Type": "application/json" },
      body: JSON.stringify({ tag: "v0.6.8-rc.1" }),
    }),
    env,
  );
  assert.equal(chSet.status, 200);

  const latestRedir = await handleGatewayRequest(
    new Request("https://dialtone.earth/releases/dialtone/latest"),
    env,
  );
  assert.equal(latestRedir.status, 302);
  assert.equal(
    latestRedir.headers.get("Location"),
    "https://dialtone.earth/releases/dialtone/tag/v0.6.7",
  );

  const testRedir = await handleGatewayRequest(
    new Request("https://dialtone.earth/releases/dialtone/channel/test/latest"),
    env,
  );
  assert.equal(testRedir.status, 302);
  assert.equal(
    testRedir.headers.get("Location"),
    "https://dialtone.earth/releases/dialtone/channel/test/tag/v0.6.8-rc.1",
  );
});

test("cf_token mints <=1h Cloudflare child token sealed with AUTHBOX1 and appears on /metal/admin", async () => {
  const kv = makeKv();
  const x25519 = await crypto.webcrypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const vmPubRaw = new Uint8Array(await crypto.webcrypto.subtle.exportKey("raw", x25519.publicKey));
  const vmAuthPub = `authpub1_${b64u(vmPubRaw)}`;
  const emails = [];
  let cfPayloadSeen = null;

  const env = {
    OWNER_EMAIL: "timcash@gmail.com",
    LIVE_CONTROL_TOKEN: "owner-secret-token-12345678",
    DIALTONE_AUTH_TOKENS: kv,
    CF_MINTER_PARENT_TOKEN: "cf-parent-edit-tokens-only",
    CF_MINTER_POLICY_MAP: JSON.stringify({
      "cf:dialtone-earth-test": {
        name: "dialtone-earth-test-staging",
        policies: [{ effect: "allow", resources: { "com.cloudflare.api.account.*": "*" } }],
      },
    }),
  };

  const deps = {
    sendEmail: async (p) => emails.push(p),
    nowSec: () => 1797027000,
    fetchImpl: async (input, init) => {
      assert.equal(String(input), "https://api.cloudflare.com/client/v4/user/tokens");
      cfPayloadSeen = JSON.parse(String(init?.body || "{}"));
      return new Response(
        JSON.stringify({
          success: true,
          result: {
            id: "cf_tok_12345",
            value: "cf_child_ephemeral_token_value",
            expires_on: cfPayloadSeen.expires_on,
          },
        }),
        { status: 200 },
      );
    },
  };

  const verifier = crypto.randomBytes(32).toString("hex");
  const challenge = sha256B64u(verifier);
  const reqResp = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/api/grants/request", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        node_id: "b".repeat(64),
        node_name: "cloud-agent",
        channel: "metal",
        grant_type: "cf_token",
        scope: "cf:dialtone-earth-test",
        ttl_sec: 1800,
        code_challenge: challenge,
        x25519_pubkey: vmAuthPub,
      }),
    }),
    env,
    deps,
  );
  assert.equal(reqResp.status, 200);
  const { grant_id } = await reqResp.json();
  const clickToken = emails[0].text.match(/token=([a-f0-9]+)/)[1];

  const approveResp = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/auth/grant", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", "User-Agent": "Mozilla/5.0" },
      body: new URLSearchParams({ token: clickToken, decision: "approve" }).toString(),
    }),
    env,
    deps,
  );
  assert.equal(approveResp.status, 200);
  assert.ok(cfPayloadSeen?.expires_on, "CF child token must include expires_on");

  // /metal/admin renders the active grant + Revoke Node button
  const adminPage = await handleGatewayRequest(
    new Request("https://dialtone.earth/metal/admin", {
      headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}` },
    }),
    env,
    deps,
  );
  assert.equal(adminPage.status, 200);
  const adminHtml = await adminPage.text();
  assert.match(adminHtml, /TEMPORARY GRANTS &amp; NODE LOCKOUT/);
  assert.match(adminHtml, /cf:dialtone-earth-test/);
  assert.match(adminHtml, /Revoke Node/);

  // Poll returns AUTHBOX1-sealed CF child token and VM decrypts it cleanly
  const pollResp = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/api/grants/poll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ grant_id, code_verifier: verifier }),
    }),
    env,
    deps,
  );
  assert.equal(pollResp.status, 200);
  const data = await pollResp.json();
  const decrypted = JSON.parse(
    await openAuthBox1(x25519.privateKey, vmPubRaw, Buffer.from(data.sealed_payload_b64, "base64")),
  );
  assert.equal(decrypted.access_token, "cf_child_ephemeral_token_value");
  assert.equal(decrypted.token_id, "cf_tok_12345");
});

test("test.dialtone.earth renders /metal/admin directly and falls back to Edge UI on Cloudflare error 1003", async () => {
  const kv = makeKv();
  const env = {
    OWNER_EMAIL: "timcash@gmail.com",
    LIVE_CONTROL_TOKEN: "owner-secret-token-12345678",
    DIALTONE_AUTH_TOKENS: kv,
    MESH_ORIGINS_MAP: JSON.stringify({
      "test.dialtone.earth": "http://203.0.113.10:8790",
    }),
  };
  const deps = {
    nowSec: () => 1_780_000_100,
    fetchImpl: async () =>
      new Response("error code: 1003", {
        status: 403,
        headers: { "Content-Type": "text/plain" },
      }),
  };

  const stagingHome = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/", {
      headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}` },
    }),
    env,
    deps,
  );
  assert.equal(stagingHome.status, 200);
  const homeHtml = await stagingHome.text();
  assert.doesNotMatch(homeHtml, /error code: 1003/);

  const stagingAdmin = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/metal/admin", {
      headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}` },
    }),
    env,
    deps,
  );
  assert.equal(stagingAdmin.status, 200);
  const adminHtml = await stagingAdmin.text();
  assert.match(adminHtml, /TEMPORARY GRANTS &amp; NODE LOCKOUT/);
});

test("R2 encrypted vault, vault_box 1-tap AUTHBOX1 delivery, admin_lease v1 signing, and /releases/dialtone/install.sh", async () => {
  const kv = makeKv();
  const r2 = makeR2();
  const edSeed = crypto.randomBytes(32);
  const emails = [];
  const env = {
    OWNER_EMAIL: "timcash@gmail.com",
    LIVE_CONTROL_TOKEN: "owner-secret-token-12345678",
    DIALTONE_AUTH_TOKENS: kv,
    DIALTONE_REGISTRY: r2,
    LEASE_SIGNING_KEY: `ed25519sec_${b64u(edSeed)}`,
  };
  const deps = {
    nowSec: () => 1_780_000_200,
    sendEmail: async (msg) => {
      emails.push(msg);
    },
  };

  // 1. Unauthenticated vault access is rejected (401)
  const unauthPut = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/vault/blobs/openai", {
      method: "PUT",
      body: new Uint8Array([1, 2, 3]),
    }),
    env,
    deps,
  );
  assert.equal(unauthPut.status, 401);

  // 2. Superuser uploads client-side encrypted blob to R2 vault
  const clientCiphertext = Buffer.from("AUTHBOX1-CLIENT-ENCRYPTED-OPENAI-PAYLOAD");
  const putVault = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/vault/blobs/openai", {
      method: "PUT",
      headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}` },
      body: clientCiphertext,
    }),
    env,
    deps,
  );
  assert.equal(putVault.status, 200);
  const listVault = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/vault/services", {
      headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}` },
    }),
    env,
    deps,
  );
  assert.equal(listVault.status, 200);
  const listData = await listVault.json();
  assert.equal(listData.services.length, 1);
  assert.equal(listData.services[0].service, "openai");

  // 3. VM requests vault_box via 1-tap email -> Worker seals R2 blob with AUTHBOX1 -> VM decrypts exact bytes
  const x25519 = await crypto.webcrypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const vmPubRaw = new Uint8Array(await crypto.webcrypto.subtle.exportKey("raw", x25519.publicKey));
  const verifier = crypto.randomBytes(32).toString("hex");
  const challenge = b64u(crypto.createHash("sha256").update(verifier).digest());
  const nodeId = "c".repeat(64);
  const reqVault = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/request", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        node_id: nodeId,
        node_name: "vm-vault-test",
        channel: "metal",
        grant_type: "vault_box",
        scope: "vault:openai",
        ttl_sec: 300,
        code_challenge: challenge,
        x25519_pubkey: `authpub1_${b64u(vmPubRaw)}`,
      }),
    }),
    env,
    deps,
  );
  assert.equal(reqVault.status, 200);
  const { grant_id: vaultGrantId } = await reqVault.json();
  const vaultClick = emails[0].text.match(/token=([a-f0-9]+)/)[1];
  const approveVault = await handleGatewayRequest(
    new Request("https://dialtone.earth/auth/grant", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", "User-Agent": "Mozilla/5.0" },
      body: new URLSearchParams({ token: vaultClick, decision: "approve" }).toString(),
    }),
    env,
    deps,
  );
  assert.equal(approveVault.status, 200);
  const pollVault = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/poll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ grant_id: vaultGrantId, code_verifier: verifier }),
    }),
    env,
    deps,
  );
  assert.equal(pollVault.status, 200);
  const vaultResp = await pollVault.json();
  const decryptedVault = await openAuthBox1(
    x25519.privateKey,
    vmPubRaw,
    Buffer.from(vaultResp.sealed_payload_b64, "base64"),
  );
  assert.equal(decryptedVault, clientCiphertext.toString("utf8"));

  // 4. admin_exec grant returns Ed25519-signed dialtone.admin.lease.v1
  const cmdHash = crypto.createHash("sha256").update("systemctl restart foo").digest("hex");
  const reqAdmin = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/request", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        node_id: nodeId,
        node_name: "vm-vault-test",
        channel: "metal",
        grant_type: "admin_exec",
        scope: "admin:vm-us:exec",
        target: "vm-us",
        action: "exec",
        mode: "once",
        cmd_sha256: cmdHash,
        ttl_sec: 300,
        code_challenge: challenge,
      }),
    }),
    env,
    deps,
  );
  assert.equal(reqAdmin.status, 200);
  const { grant_id: adminGrantId } = await reqAdmin.json();
  const adminClick = emails[1].text.match(/token=([a-f0-9]+)/)[1];
  const approveAdmin = await handleGatewayRequest(
    new Request("https://dialtone.earth/auth/grant", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", "User-Agent": "Mozilla/5.0" },
      body: new URLSearchParams({ token: adminClick, decision: "approve" }).toString(),
    }),
    env,
    deps,
  );
  assert.equal(approveAdmin.status, 200);
  const pollAdmin = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/poll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ grant_id: adminGrantId, code_verifier: verifier }),
    }),
    env,
    deps,
  );
  assert.equal(pollAdmin.status, 200);
  const adminResp = await pollAdmin.json();
  assert.equal(adminResp.admin_lease.schema, "dialtone.admin.lease.v1");
  assert.equal(adminResp.admin_lease.target, "vm-us");
  assert.equal(adminResp.admin_lease.cmd_sha256, cmdHash);
  assert.ok(adminResp.admin_lease.signature.length > 40);

  // 5. /releases/dialtone/install.sh serves directly from R2
  await r2.put("releases/dialtone/install.sh", new TextEncoder().encode("#!/bin/sh\necho dialtone\n"));
  const instResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/releases/dialtone/install.sh"),
    env,
    deps,
  );
  assert.equal(instResp.status, 200);
  assert.match(await instResp.text(), /echo dialtone/);
});

test("GET /join + channel_join requested_keys sends Email + iOS pending approval and delivers one-shot minted invite", async () => {
  const { execFileSync } = await import("node:child_process");
  const kv = makeKv();
  const edSeed = crypto.randomBytes(32);
  const emails = [];
  const originCalls = [];
  const fakeInvite = "dialtone-invite-v2:eyJjaGFubmVsIjoibWV0YWwiLCJ0ZXN0IjoxfQ";
  const env = {
    OWNER_EMAIL: "timcash@gmail.com",
    LIVE_CONTROL_TOKEN: "owner-secret-token-12345678",
    DIALTONE_AUTH_TOKENS: kv,
    LEASE_SIGNING_KEY: `ed25519sec_${b64u(edSeed)}`,
    MESH_ORIGIN_TOKEN: "mesh-origin-secret-token-9999",
    METAL_ORIGIN_URL: "http://127.0.0.1:8795",
    METAL_ORIGIN: {
      fetch: async (input, init) => {
        const reqUrl = typeof input === "string" ? input : input.url;
        const auth = init?.headers instanceof Headers ? init.headers.get("Authorization") : init?.headers?.Authorization;
        originCalls.push({ reqUrl, auth });
        return new Response(
          JSON.stringify({ ok: true, channel: "metal", invite: fakeInvite, expires_at_unix: 1_780_086_400 }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      },
    },
  };
  const deps = {
    nowSec: () => 1_780_000_500,
    sendEmail: async (msg) => {
      emails.push(msg);
    },
  };

  // 1. GET /join returns valid POSIX shell script with zero secrets and handles pretty-printed JSON
  const joinRes = await handleGatewayRequest(new Request("https://dialtone.earth/join"), env, deps);
  assert.equal(joinRes.status, 200);
  const script = await joinRes.text();
  assert.match(script, /^#!\/usr\/bin\/env sh/);
  assert.match(script, /v0\.6\.11/);
  assert.match(script, /json_get\(\)/);
  assert.match(script, /is_channel_active_with_peers\(\)/);
  assert.match(script, /dialtone-invite-v2:\*/);
  assert.doesNotMatch(script, /dialtone-invite-v2:ey/);
  // Syntax check with /bin/sh -n
  execFileSync("sh", ["-n"], { input: script });

  // 2. Cloud VM submits channel_join with requested_keys (default notify="both")
  const verifier = crypto.randomBytes(32).toString("hex");
  const challenge = b64u(crypto.createHash("sha256").update(verifier).digest());
  const reqRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/request", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        node_id: "d".repeat(64),
        node_name: "codex-vm-9",
        channel: "metal",
        grant_type: "channel_join",
        scope: "channel:metal",
        requested_keys: ["metal-invite", "robot-chat", "cameras"],
        reason: "Codex cloud VM joining metal",
        ttl_sec: 86400,
        code_challenge: challenge,
      }),
    }),
    env,
    deps,
  );
  assert.equal(reqRes.status, 200);
  const reqData = await reqRes.json();
  assert.equal(reqData.email_sent, true);
  assert.equal(emails.length, 1);
  assert.match(emails[0].subject, /metal-invite, robot-chat, cameras/);
  assert.match(emails[0].text, /Requested Keys: metal-invite, robot-chat, cameras/);
  assert.match(emails[0].html, /metal-invite/);
  assert.match(emails[0].html, /robot-chat/);
  assert.match(emails[0].html, /cameras/);

  // 3. Pending queue (used by Dialtone iOS app) shows requested_keys
  const pendingRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/pending", {
      headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}` },
    }),
    env,
    deps,
  );
  assert.equal(pendingRes.status, 200);
  const pendingData = await pendingRes.json();
  assert.equal(pendingData.grants.length, 1);
  assert.deepEqual(pendingData.grants[0].requested_keys, ["metal-invite", "robot-chat", "cameras"]);
  assert.match(pendingData.grants[0].scope, /metal-invite, robot-chat, cameras/);

  // 4. Confirm page displays requested keys badges
  const clickToken = emails[0].text.match(/token=([a-f0-9]+)/)[1];
  const confirmPage = await handleGatewayRequest(
    new Request(`https://dialtone.earth/auth/grant?token=${clickToken}`, {
      headers: { "User-Agent": "Mozilla/5.0" },
    }),
    env,
    deps,
  );
  assert.equal(confirmPage.status, 200);
  const confirmHtml = await confirmPage.text();
  assert.match(confirmHtml, /Requested Keys/);
  assert.match(confirmHtml, /robot-chat/);

  // 5. Tim taps Approve via Dialtone iOS app (/api/grants/decide) -> mints invite from METAL_ORIGIN
  const decideRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/decide", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ grant_id: reqData.grant_id, decision: "approve" }),
    }),
    env,
    deps,
  );
  assert.equal(decideRes.status, 200);
  assert.equal(originCalls.length, 1);
  assert.equal(originCalls[0].reqUrl, "http://127.0.0.1:8795/api/origin/invite?channel=metal&ttl=10m");
  assert.equal(originCalls[0].auth, "Bearer mesh-origin-secret-token-9999");

  // 6. VM polls with PKCE verifier -> gets one-shot join_invite, then immediately purged
  const poll1 = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/poll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ grant_id: reqData.grant_id, code_verifier: verifier }),
    }),
    env,
    deps,
  );
  assert.equal(poll1.status, 200);
  const pollData = await poll1.json();
  assert.equal(pollData.status, "approved");
  assert.equal(pollData.join_invite, fakeInvite);
  assert.deepEqual(pollData.requested_keys, ["metal-invite", "robot-chat", "cameras"]);

  const poll2 = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/poll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ grant_id: reqData.grant_id, code_verifier: verifier }),
    }),
    env,
    deps,
  );
  assert.equal(poll2.status, 404);
});

test("channel_join approval fails closed (HTTP 502, stays pending) if METAL_ORIGIN cannot mint a valid invite, and /join script enforces strict flags + checksum + --invite-file", async () => {
  const kv = makeKv();
  const leaseSeed = crypto.randomBytes(32);
  let originShouldFail = true;
  const fakeInvite = "dialtone-invite-v2:eyJjaGFubmVsIjoibWV0YWwiLCJub25jZSI6InJlY292ZXJlZCJ9";

  const env = {
    OWNER_EMAIL: "timcash@gmail.com",
    LIVE_CONTROL_TOKEN: "owner-secret-token-12345678",
    DIALTONE_AUTH_TOKENS: kv,
    LEASE_SIGNING_KEY: `ed25519sec_${b64u(leaseSeed)}`,
    METAL_ORIGIN: {
      async fetch() {
        if (originShouldFail) {
          return new Response(JSON.stringify({ error: "origin dialtone unreachable" }), { status: 502 });
        }
        return new Response(JSON.stringify({ ok: true, channel: "metal", invite: fakeInvite }), { status: 200 });
      },
    },
    MESH_ORIGIN_TOKEN: "mesh-origin-secret-token-9999",
  };
  const deps = {
    sendEmail: async () => {},
    nowSec: () => 1797200000,
  };

  // Verify hardened /join script content
  const joinRes = await handleGatewayRequest(new Request("https://dialtone.earth/join"), env, deps);
  assert.equal(joinRes.status, 200);
  const joinScript = await joinRes.text();
  assert.match(joinScript, /Unknown argument/);
  assert.match(joinScript, /--invite-file/);
  assert.match(joinScript, /sha256/);
  assert.match(joinScript, /json_redacted_summary/);

  const verifier = crypto.randomBytes(32).toString("hex");
  const challenge = sha256B64u(verifier);
  const reqRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/request", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        node_id: "c".repeat(64),
        node_name: "grok-bot-metal",
        channel: "metal",
        grant_type: "channel_join",
        scope: "channel:metal",
        requested_keys: ["metal-invite"],
        ttl_sec: 86400,
        code_challenge: challenge,
      }),
    }),
    env,
    deps,
  );
  assert.equal(reqRes.status, 200);
  const reqData = await reqRes.json();
  // Pending TTL matches /join's 15-minute window (900s)
  assert.equal(reqData.expires_in_sec, 900);

  // First approve attempt while origin is failing -> must fail with 502 and keep grant pending!
  const failDecide = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/decide", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ grant_id: reqData.grant_id, decision: "approve" }),
    }),
    env,
    deps,
  );
  assert.equal(failDecide.status, 502);

  // Poll must still see pending (never "approved" without join_invite!)
  const stillPending = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/poll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ grant_id: reqData.grant_id, code_verifier: verifier }),
    }),
    env,
    deps,
  );
  assert.equal(stillPending.status, 200);
  assert.equal((await stillPending.json()).status, "pending");

  // Once origin recovers, retrying approve succeeds and delivers join_invite
  originShouldFail = false;
  const okDecide = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/decide", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ grant_id: reqData.grant_id, decision: "approve" }),
    }),
    env,
    deps,
  );
  assert.equal(okDecide.status, 200);

  const pollOk = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/poll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ grant_id: reqData.grant_id, code_verifier: verifier }),
    }),
    env,
    deps,
  );
  assert.equal(pollOk.status, 200);
  const pollJson = await pollOk.json();
  assert.equal(pollJson.status, "approved");
  assert.equal(pollJson.join_invite, fakeInvite);
});

test("channel_join approval retries stale 404 replica and sends signed HMAC approval headers", async () => {
  const kv = makeKv();
  const edSeed = crypto.randomBytes(32);
  const fakeInvite = "dialtone-invite-v2:eyJjaGFubmVsIjoibWV0YWwiLCJyZXRyeSI6dHJ1ZX0";
  let attempts = 0;
  let capturedHeaders = null;
  const env = {
    OWNER_EMAIL: "timcash@gmail.com",
    SESSION_SIGNING_KEY: "test-signing-key-retry-1234567890",
    LIVE_CONTROL_TOKEN: "test-live-control-token-retry-1234",
    GRANT_SIGNING_ED25519_SEED_B64: edSeed.toString("base64"),
    DIALTONE_AUTH_TOKENS: kv,
    MESH_ORIGIN_TOKEN: "mesh-origin-hmac-secret-9999",
    METAL_ORIGIN: {
      async fetch(_reqUrl, init) {
        attempts++;
        capturedHeaders = new Headers(init?.headers || {});
        if (attempts === 1) {
          return new Response(JSON.stringify({ error: "Route not allowlisted" }), {
            status: 404,
            headers: {
              "Content-Type": "application/json",
              "X-Dialtone-Origin-Node": "vm-eu",
            },
          });
        }
        return new Response(
          JSON.stringify({ ok: true, invite: fakeInvite, origin_node: "vm-us" }),
          {
            status: 200,
            headers: {
              "Content-Type": "application/json",
              "X-Dialtone-Origin-Node": "vm-us",
            },
          },
        );
      },
    },
  };
  const deps = {
    nowMs: () => 1_776_000_000_000,
    sendEmail: async () => {},
  };

  const verifier = crypto.randomBytes(32).toString("hex");
  const challenge = b64u(crypto.createHash("sha256").update(verifier).digest());
  const reqRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/request", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        node_id: "e".repeat(64),
        node_name: "retry-agent-1",
        channel: "metal",
        grant_type: "channel_join",
        scope: "channel:metal",
        ttl_sec: 86400,
        code_challenge: challenge,
      }),
    }),
    env,
    deps,
  );
  assert.equal(reqRes.status, 200);
  const reqData = await reqRes.json();

  const decideRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/decide", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ grant_id: reqData.grant_id, decision: "approve" }),
    }),
    env,
    deps,
  );
  assert.equal(decideRes.status, 200);
  assert.equal(attempts, 2);
  assert.equal(capturedHeaders.get("x-dialtone-grant-id"), reqData.grant_id);
  assert.equal(capturedHeaders.get("x-dialtone-approver"), "timcash@gmail.com");
  assert.equal(capturedHeaders.get("x-dialtone-target-node"), "e".repeat(64));
  const sig = capturedHeaders.get("x-dialtone-invite-sig") || "";
  assert.match(sig, /^[a-f0-9]{64}$/);
  const leaseRaw = await kv.get(`channel_lease:metal:${"e".repeat(64)}`);
  assert.ok(leaseRaw, "expected channel_lease KV entry to be written");
});



