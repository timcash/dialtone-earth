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

function makeMemoryR2() {
  const store = new Map();
  return {
    store,
    async put(key, value, opts = {}) {
      const bytes =
        value instanceof Uint8Array
          ? new Uint8Array(value)
          : value instanceof ArrayBuffer
            ? new Uint8Array(value)
            : new TextEncoder().encode(String(value));
      store.set(key, { bytes, customMetadata: opts.customMetadata || {} });
    },
    async get(key) {
      const item = store.get(key);
      if (!item) return null;
      return {
        customMetadata: item.customMetadata,
        async arrayBuffer() {
          return item.bytes.slice().buffer;
        },
        async text() {
          return new TextDecoder().decode(item.bytes);
        },
      };
    },
    async delete(key) {
      store.delete(key);
    },
  };
}

function sha256B64u(input) {
  return createHash("sha256").update(input).digest("base64url");
}

function makeTestLeaseSigningKey() {
  const seed = new Uint8Array(32);
  for (let i = 0; i < 32; i++) seed[i] = (i * 13 + 7) & 0xff;
  return "ed25519sec_" + Buffer.from(seed).toString("base64url");
}

test("Superuser timcash@gmail.com can add, rotate, roll back, cancel, and delete secret keys and signing keys via UI APIs", async () => {
  const kv = makeMemoryKv();
  const r2 = makeMemoryR2();
  const env = {
    DIALTONE_AUTH_TOKENS: kv,
    DIALTONE_REGISTRY: r2,
    OWNER_EMAIL: "timcash@gmail.com",
    SESSION_SIGNING_KEY: "test-session-secret-0123456789abcdef0123456789",
    LIVE_CONTROL_TOKEN: "owner-live-token-xyz",
    LEASE_SIGNING_KEY: makeTestLeaseSigningKey(),
  };
  const ownerAuth = { Authorization: "Bearer owner-live-token-xyz" };

  // 1. Add secret key v1 via /api/vault/keys (sealed at rest with AES-256-GCM; never plaintext in R2).
  const addV1 = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/vault/keys", {
      method: "POST",
      headers: { ...ownerAuth, "Content-Type": "application/json" },
      body: JSON.stringify({
        service: "cloudflare",
        secret_text: "SUPER_SECRET_CF_TOKEN_V1",
        note: "initial rollout",
      }),
    }),
    env,
  );
  assert.equal(addV1.status, 200);
  const v1 = await addV1.json();
  assert.equal(v1.active_version, 1);
  assert.equal(v1.status, "active");
  const rawStored = r2.store.get("vault/cloudflare.bin");
  assert.ok(rawStored, "Live vault blob must exist in R2");
  assert.ok(
    new TextDecoder().decode(rawStored.bytes).startsWith("DTVAULT1"),
    "Plaintext secret uploaded from UI must be sealed with AES-256-GCM at rest",
  );
  assert.ok(!new TextDecoder().decode(rawStored.bytes).includes("SUPER_SECRET_CF_TOKEN_V1"));

  // 2. Roll out v2 (keeping v1 superseded for safe rollback).
  const addV2 = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/vault/keys", {
      method: "POST",
      headers: { ...ownerAuth, "Content-Type": "application/json" },
      body: JSON.stringify({
        service: "cloudflare",
        secret_text: "SUPER_SECRET_CF_TOKEN_V2",
        note: "quarterly rotation",
        cancel_previous: false,
      }),
    }),
    env,
  );
  assert.equal(addV2.status, 200);
  const v2 = await addV2.json();
  assert.equal(v2.active_version, 2);
  assert.notEqual(v2.sha256, v1.sha256);

  // 3. Roll back to v1 -> live sha256 matches v1!
  const rb1 = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/vault/rollback", {
      method: "POST",
      headers: { ...ownerAuth, "Content-Type": "application/json" },
      body: JSON.stringify({ service: "cloudflare", version: 1 }),
    }),
    env,
  );
  assert.equal(rb1.status, 200);
  const rb1Json = await rb1.json();
  assert.equal(rb1Json.active_version, 1);
  assert.equal(rb1Json.sha256, v1.sha256);

  // 4. Roll out v3 with cancel_previous: true -> v1 is cancelled and cannot be rolled back to!
  const addV3 = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/vault/keys", {
      method: "POST",
      headers: { ...ownerAuth, "Content-Type": "application/json" },
      body: JSON.stringify({
        service: "cloudflare",
        secret_text: "SUPER_SECRET_CF_TOKEN_V3",
        note: "emergency cancel v1",
        cancel_previous: true,
      }),
    }),
    env,
  );
  assert.equal(addV3.status, 200);
  const v3 = await addV3.json();
  assert.equal(v3.active_version, 3);
  assert.equal(r2.store.has("vault/cloudflare/v1.bin"), false, "Cancelled v1 R2 blob should be deleted");

  const rbCancelled = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/vault/rollback", {
      method: "POST",
      headers: { ...ownerAuth, "Content-Type": "application/json" },
      body: JSON.stringify({ service: "cloudflare", version: 1 }),
    }),
    env,
  );
  assert.equal(rbCancelled.status, 409);

  // 5. Cancel all remaining previous versions (v2).
  const cancelOld = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/vault/revoke", {
      method: "POST",
      headers: { ...ownerAuth, "Content-Type": "application/json" },
      body: JSON.stringify({ service: "cloudflare", revoke_all_previous: true }),
    }),
    env,
  );
  assert.equal(cancelOld.status, 200);
  const cancelOldJson = await cancelOld.json();
  assert.deepEqual(cancelOldJson.revoked_versions, [2]);
  assert.equal(r2.store.has("vault/cloudflare/v2.bin"), false);

  // 5b. Superuser can unseal worker-sealed secrets directly from Cloudflare (zero vm-us/rosie dependency).
  const unauthRead = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/vault/keys/cloudflare"),
    env,
  );
  assert.equal(unauthRead.status, 401);

  const readV3 = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/vault/keys/cloudflare", { headers: ownerAuth }),
    env,
  );
  assert.equal(readV3.status, 200);
  const readV3Json = await readV3.json();
  assert.equal(readV3Json.ok, true);
  assert.equal(readV3Json.format, "worker-sealed-aes256gcm");
  assert.equal(readV3Json.version, 3);
  assert.equal(readV3Json.plaintext, "SUPER_SECRET_CF_TOKEN_V3");

  const postUnsealV3 = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/vault/keys/cloudflare/unseal", {
      method: "POST",
      headers: { ...ownerAuth, "Content-Type": "application/json" },
      body: JSON.stringify({}),
    }),
    env,
  );
  assert.equal(postUnsealV3.status, 200);
  const postUnsealJson = await postUnsealV3.json();
  assert.equal(postUnsealJson.plaintext, "SUPER_SECRET_CF_TOKEN_V3");

  // 6. Superuser admin HTML renders #vault-keys-table & #signing-keys-table WITHOUT leaking any secret text.
  const adminResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/dialtone/admin", { headers: ownerAuth }),
    env,
  );
  assert.equal(adminResp.status, 200);
  const adminHtml = await adminResp.text();
  assert.match(adminHtml, /id="vault-keys-table"/);
  assert.match(adminHtml, /id="vault-key-form"/);
  assert.match(adminHtml, /id="signing-keys-table"/);
  assert.match(adminHtml, /cloudflare/);
  assert.match(adminHtml, /v3/);
  assert.doesNotMatch(adminHtml, /SUPER_SECRET_CF_TOKEN/);
  assert.match(adminResp.headers.get("Content-Security-Policy") || "", /frame-ancestors 'none'/);

  // 7. Ed25519 Signing Keyring: rotate (keep old), rollback, rotate & cancel old.
  const pub0 = await (await handleGatewayRequest(new Request("https://dialtone.earth/api/grants/pubkey"), env)).json();
  assert.equal(pub0.kid, "env-primary");

  const rot1 = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/vault/signing-keys/rotate", {
      method: "POST",
      headers: { ...ownerAuth, "Content-Type": "application/json" },
      body: JSON.stringify({ note: "rollout sk2", cancel_old: false }),
    }),
    env,
  );
  assert.equal(rot1.status, 200);
  const rot1Json = await rot1.json();
  assert.ok(rot1Json.active.kid.startsWith("sk_"));
  assert.equal(rot1Json.keys.length, 2);

  const pub1 = await (await handleGatewayRequest(new Request("https://dialtone.earth/api/grants/pubkey"), env)).json();
  assert.equal(pub1.kid, rot1Json.active.kid);
  assert.equal(pub1.valid_pubkeys.length, 2);

  // Roll back to env-primary
  const skRb = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/vault/signing-keys/rollback", {
      method: "POST",
      headers: { ...ownerAuth, "Content-Type": "application/json" },
      body: JSON.stringify({ kid: "env-primary" }),
    }),
    env,
  );
  assert.equal(skRb.status, 200);
  const pubRb = await (await handleGatewayRequest(new Request("https://dialtone.earth/api/grants/pubkey"), env)).json();
  assert.equal(pubRb.kid, "env-primary");

  // Roll out new key AND cancel all old keys immediately
  const rot2 = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/vault/signing-keys/rotate", {
      method: "POST",
      headers: { ...ownerAuth, "Content-Type": "application/json" },
      body: JSON.stringify({ note: "cancel old keys", cancel_old: true }),
    }),
    env,
  );
  assert.equal(rot2.status, 200);
  const pub2 = await (await handleGatewayRequest(new Request("https://dialtone.earth/api/grants/pubkey"), env)).json();
  assert.equal(pub2.valid_pubkeys.length, 1);
  assert.ok(pub2.revoked_kids.includes("env-primary"));
  assert.ok(pub2.revoked_kids.includes(rot1Json.active.kid));

  // Attempting to roll back to a cancelled signing key fails closed with 409.
  const badSkRb = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/vault/signing-keys/rollback", {
      method: "POST",
      headers: { ...ownerAuth, "Content-Type": "application/json" },
      body: JSON.stringify({ kid: rot1Json.active.kid }),
    }),
    env,
  );
  assert.equal(badSkRb.status, 409);

  // 8. Delete vault key completely.
  const delResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/vault/blobs/cloudflare", {
      method: "DELETE",
      headers: ownerAuth,
    }),
    env,
  );
  assert.equal(delResp.status, 200);
  assert.equal(r2.store.has("vault/cloudflare.bin"), false);
  const listAfter = await (
    await handleGatewayRequest(new Request("https://dialtone.earth/api/vault/services", { headers: ownerAuth }), env)
  ).json();
  assert.equal(listAfter.services.length, 0);

  // 9. Anonymous / non-superuser cannot touch vault or signing keys.
  const unauth = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/vault/signing-keys/rotate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ cancel_old: true }),
    }),
    env,
  );
  assert.equal(unauth.status, 401);
});

test("test.dialtone.earth serves structured capabilities test table and optional Live UI Preview panel with spotlight highlighting", async () => {
  const kv = makeMemoryKv();
  const r2 = makeMemoryR2();
  const env = {
    DIALTONE_AUTH_TOKENS: kv,
    DIALTONE_REGISTRY: r2,
    OWNER_EMAIL: "timcash@gmail.com",
    SESSION_SIGNING_SECRET: "test-session-secret-0123456789abcdef0123456789",
    LIVE_CONTROL_TOKEN: "owner-live-token-xyz",
    LEASE_SIGNING_KEY: makeTestLeaseSigningKey(),
  };
  const ownerAuth = { Authorization: "Bearer owner-live-token-xyz" };

  // 1. test.dialtone.earth/ renders capability test table + optional Live UI Preview panel + highlighter.
  const dashResp = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/", { headers: ownerAuth }),
    env,
  );
  assert.equal(dashResp.status, 200);
  const dashHtml = await dashResp.text();
  assert.match(dashHtml, /id="capability-tests-table"/);
  assert.match(dashHtml, /id="ui-preview-panel"/);
  assert.match(dashHtml, /id="ui-preview-frame"/);
  assert.match(dashHtml, /id="toggle-ui-panel-btn"/);
  assert.match(dashHtml, /id="run-ui-walkthrough-btn"/);
  assert.match(dashHtml, /dt-test-spotlight-el/);
  assert.match(dashHtml, /ui\.superuser\.vault_keys/);
  assert.match(dashHtml, /ui\.superuser\.signing_keyring/);
  assert.match(dashHtml, /ui\.superuser\.ios_approvals/);
  assert.match(dashHtml, /ui\.channel\.version_pinned_plugins/);
  assert.match(dashResp.headers.get("Content-Security-Policy") || "", /frame-src 'self'/);

  // 2. Every UI page inspected by the workbench loads cleanly on test.dialtone.earth with SAMEORIGIN framing & required selectors.
  const expectedPages = [
    {
      path: "/dialtone/admin",
      selectors: [
        'id="channels-table"',
        'id="plugins-table"',
        'id="vault-keys-section"',
        'id="vault-keys-table"',
        'id="vault-key-form"',
        'id="signing-keys-section"',
        'id="signing-keys-table"',
        'id="sk-rotate-keep-btn"',
        'id="sk-rotate-cancel-btn"',
        'id="ios-approver-section"',
        'id="pair-ios-btn"',
        'id="repo-invite-form"',
      ],
    },
    {
      path: "/metal/admin",
      selectors: [
        'id="channel-plugins-table"',
        'id="authorize-plugin-form"',
        'id="mint-join-form"',
      ],
    },
    { path: "/p", selectors: ['class="grid"'] },
    { path: "/tests", selectors: ["<table"] },
  ];

  for (const page of expectedPages) {
    const resp = await handleGatewayRequest(
      new Request(`https://test.dialtone.earth${page.path}`, { headers: ownerAuth }),
      env,
    );
    assert.equal(resp.status, 200, `Expected 200 on test.dialtone.earth${page.path}`);
    assert.equal(resp.headers.get("X-Frame-Options"), "SAMEORIGIN", `Expected SAMEORIGIN on test.dialtone.earth${page.path}`);
    assert.match(resp.headers.get("Content-Security-Policy") || "", /frame-ancestors 'self'/);
    const html = await resp.text();
    for (const sel of page.selectors) {
      assert.ok(html.includes(sel), `Expected ${page.path} to contain ${sel}`);
    }
  }

  // 3. Canonical JSON API for Web + iOS test workbench symmetry: GET /api/tests/capabilities
  const capsResp = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/api/tests/capabilities", { headers: ownerAuth }),
    env,
  );
  assert.equal(capsResp.status, 200);
  const capsJson = await capsResp.json();
  assert.equal(capsJson.ok, true);
  assert.ok(Array.isArray(capsJson.capabilities) && capsJson.capabilities.length >= 10);
  assert.ok(capsJson.capabilities.some((c) => c.id === "ui.superuser.vault_keys"));
  assert.ok(capsJson.capabilities.some((c) => c.id === "ui.superuser.signing_keyring"));
  assert.ok(capsJson.capabilities.some((c) => c.id === "ui.channel.version_pinned_plugins"));
});
