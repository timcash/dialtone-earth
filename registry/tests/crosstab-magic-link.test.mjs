import assert from "node:assert/strict";
import test from "node:test";
import { CLAIM_COOKIE_NAME, SESSION_COOKIE_NAME } from "../worker/auth.ts";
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

function getSetCookies(resp) {
  if (typeof resp.headers.getSetCookie === "function") {
    return resp.headers.getSetCookie();
  }
  const single = resp.headers.get("Set-Cookie");
  return single ? [single] : [];
}

function findCookie(resp, name) {
  const prefix = `${name}=`;
  return getSetCookies(resp).find((c) => c.startsWith(prefix)) ?? "";
}

function cookiePair(setCookieHeader) {
  return setCookieHeader.split(";")[0];
}

function extractVerifyToken(emailText) {
  const m = emailText.match(/\/auth\/verify\?token=([^\s]+)/);
  assert.ok(m, "expected verify link in email");
  return decodeURIComponent(m[1]);
}

function makeEnv(kv, host = "metal.dialtone.earth") {
  return {
    DIALTONE_AUTH_TOKENS: kv,
    SESSION_SIGNING_KEY: "0123456789abcdef0123456789abcdef",
    MAGIC_LINK_ALLOWLIST: JSON.stringify({
      [host]: ["owner@example.test"],
    }),
    MESH_ORIGINS_MAP: JSON.stringify({
      [host]: ["https://origin-metal.example.test"],
    }),
  };
}

test("cross-tab pending login: claim-once, wrong-browser rejected, claim hash stored, status leaks nothing", async () => {
  const kv = createMemoryKv();
  const emails = [];
  let now = 1_800_000_000;
  const host = "metal.dialtone.earth";
  const env = makeEnv(kv, host);
  const deps = {
    nowSec: () => now,
    sendEmail: async (payload) => emails.push(payload),
  };

  // 1. Browser A submits email
  const reqResp = await handleGatewayRequest(
    new Request(`https://${host}/api/auth/request-link`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({ email: "owner@example.test" }),
    }),
    env,
    deps,
  );
  assert.equal(reqResp.status, 200);
  const reqBody = await reqResp.json();
  assert.equal(reqBody.ok, true);
  assert.match(reqBody.pending_id, /^[a-f0-9]{32}$/);
  const pendingId = reqBody.pending_id;

  const claimSetCookie = findCookie(reqResp, CLAIM_COOKIE_NAME);
  assert.ok(claimSetCookie, "must set HttpOnly claim cookie");
  assert.ok(claimSetCookie.includes("HttpOnly"));
  assert.ok(claimSetCookie.includes("SameSite=Lax"));
  assert.ok(claimSetCookie.includes("Secure"));
  const claimPair = cookiePair(claimSetCookie);
  const claimSecret = claimPair.split(".")[1];
  assert.ok(claimSecret && claimSecret.length >= 64);

  // Server must store only the hash of claimSecret, NEVER the raw claimSecret
  const storedPendingRaw = kv.store.get(`pending:${pendingId}`);
  assert.ok(storedPendingRaw, "pending record must exist in KV");
  assert.ok(!storedPendingRaw.includes(claimSecret), "raw claim secret must never be stored server-side");
  const storedPending = JSON.parse(storedPendingRaw);
  assert.match(storedPending.claim_hash, /^[a-f0-9]{64}$/);

  // 2. Status endpoint reveals ONLY { status: "pending" }
  const st1 = await handleGatewayRequest(
    new Request(`https://${host}/api/auth/pending/${pendingId}`),
    env,
    deps,
  );
  assert.equal(st1.status, 200);
  const st1Body = await st1.json();
  assert.deepEqual(st1Body, { status: "pending" });

  // Claiming before approval fails with 409
  const earlyClaim = await handleGatewayRequest(
    new Request(`https://${host}/api/auth/pending/${pendingId}/claim`, {
      method: "POST",
      headers: { Cookie: claimPair, Accept: "application/json" },
    }),
    env,
    deps,
  );
  assert.equal(earlyClaim.status, 409);

  // 3. Same browser clicks magic link (Tab 2): approves pending record WITHOUT setting session cookie
  assert.equal(emails.length, 1);
  const token = extractVerifyToken(emails[0].text);
  const verifyResp = await handleGatewayRequest(
    new Request(`https://${host}/api/auth/verify`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        Cookie: claimPair,
      },
      body: JSON.stringify({ token, crosstab: "1" }),
    }),
    env,
    deps,
  );
  assert.equal(verifyResp.status, 200);
  const verifyBody = await verifyResp.json();
  assert.equal(verifyBody.ok, true);
  assert.equal(verifyBody.mode, "approved");
  assert.equal(verifyBody.pending_id, pendingId);
  assert.equal(findCookie(verifyResp, SESSION_COOKIE_NAME), "", "approve step must not set session cookie on Tab 2");

  // Status endpoint now reveals ONLY { status: "approved" }
  const st2 = await handleGatewayRequest(
    new Request(`https://${host}/api/auth/pending/${pendingId}`),
    env,
    deps,
  );
  assert.deepEqual(await st2.json(), { status: "approved" });

  // 4. Wrong browser (missing cookie OR forged claim secret) MUST be rejected with 403
  const noCookieClaim = await handleGatewayRequest(
    new Request(`https://${host}/api/auth/pending/${pendingId}/claim`, {
      method: "POST",
      headers: { Accept: "application/json" },
    }),
    env,
    deps,
  );
  assert.equal(noCookieClaim.status, 403);
  assert.equal(findCookie(noCookieClaim, SESSION_COOKIE_NAME), "");

  const wrongCookieClaim = await handleGatewayRequest(
    new Request(`https://${host}/api/auth/pending/${pendingId}/claim`, {
      method: "POST",
      headers: {
        Cookie: `${CLAIM_COOKIE_NAME}=${pendingId}.${"f".repeat(64)}`,
        Accept: "application/json",
      },
    }),
    env,
    deps,
  );
  assert.equal(wrongCookieClaim.status, 403);
  assert.equal(findCookie(wrongCookieClaim, SESSION_COOKIE_NAME), "");

  // Status is still approved for the legitimate browser after failed wrong-browser attempts
  const stStillApproved = await handleGatewayRequest(
    new Request(`https://${host}/api/auth/pending/${pendingId}`),
    env,
    deps,
  );
  assert.deepEqual(await stStillApproved.json(), { status: "approved" });

  // 5. Original browser claims once -> 200 + dialtone_session cookie + clears claim cookie
  const goodClaim = await handleGatewayRequest(
    new Request(`https://${host}/api/auth/pending/${pendingId}/claim`, {
      method: "POST",
      headers: { Cookie: claimPair, Accept: "application/json" },
    }),
    env,
    deps,
  );
  assert.equal(goodClaim.status, 200);
  const goodBody = await goodClaim.json();
  assert.equal(goodBody.authenticated, true);
  assert.equal(goodBody.subject, "owner@example.test");
  const sessionSetCookie = findCookie(goodClaim, SESSION_COOKIE_NAME);
  assert.ok(sessionSetCookie.startsWith(`${SESSION_COOKIE_NAME}=`));
  assert.ok(sessionSetCookie.includes("HttpOnly"));
  assert.ok(sessionSetCookie.includes("Secure"));
  const clearClaimSetCookie = findCookie(goodClaim, CLAIM_COOKIE_NAME);
  assert.ok(clearClaimSetCookie.includes("Max-Age=0"));

  // /api/auth/me confirms session cookie works
  const meResp = await handleGatewayRequest(
    new Request(`https://${host}/api/auth/me`, {
      headers: { Cookie: cookiePair(sessionSetCookie) },
    }),
    env,
    deps,
  );
  const meBody = await meResp.json();
  assert.equal(meBody.signed_in, true);
  assert.equal(meBody.subject, "owner@example.test");

  // 6. Claim-once: second claim MUST fail (409) and status MUST report expired
  const secondClaim = await handleGatewayRequest(
    new Request(`https://${host}/api/auth/pending/${pendingId}/claim`, {
      method: "POST",
      headers: { Cookie: claimPair, Accept: "application/json" },
    }),
    env,
    deps,
  );
  assert.equal(secondClaim.status, 409);
  assert.equal(findCookie(secondClaim, SESSION_COOKIE_NAME), "");

  const stAfterClaim = await handleGatewayRequest(
    new Request(`https://${host}/api/auth/pending/${pendingId}`),
    env,
    deps,
  );
  assert.deepEqual(await stAfterClaim.json(), { status: "expired" });
});

test("cross-tab pending login expires after 10 minutes", async () => {
  const kv = createMemoryKv();
  const emails = [];
  let now = 1_800_000_000;
  const host = "metal.dialtone.earth";
  const env = makeEnv(kv, host);
  const deps = {
    nowSec: () => now,
    sendEmail: async (payload) => emails.push(payload),
  };

  const reqResp = await handleGatewayRequest(
    new Request(`https://${host}/api/auth/request-link`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ email: "owner@example.test" }),
    }),
    env,
    deps,
  );
  const { pending_id: pendingId } = await reqResp.json();
  const claimPair = cookiePair(findCookie(reqResp, CLAIM_COOKIE_NAME));
  const token = extractVerifyToken(emails[0].text);

  // Approve before expiry
  const approveResp = await handleGatewayRequest(
    new Request(`https://${host}/api/auth/verify`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        Cookie: claimPair,
      },
      body: JSON.stringify({ token, crosstab: "1" }),
    }),
    env,
    deps,
  );
  assert.equal(approveResp.status, 200);

  // Advance past 600s TTL
  now += 601;

  const stExpired = await handleGatewayRequest(
    new Request(`https://${host}/api/auth/pending/${pendingId}`),
    env,
    deps,
  );
  assert.deepEqual(await stExpired.json(), { status: "expired" });

  const claimExpired = await handleGatewayRequest(
    new Request(`https://${host}/api/auth/pending/${pendingId}/claim`, {
      method: "POST",
      headers: { Cookie: claimPair, Accept: "application/json" },
    }),
    env,
    deps,
  );
  assert.equal(claimExpired.status, 410);
  assert.equal(findCookie(claimExpired, SESSION_COOKIE_NAME), "");
});

test("other-device fallback (no claim cookie) signs in directly and invalidates pending record", async () => {
  const kv = createMemoryKv();
  const emails = [];
  const now = 1_800_000_000;
  const host = "metal.dialtone.earth";
  const env = makeEnv(kv, host);
  const deps = {
    nowSec: () => now,
    sendEmail: async (payload) => emails.push(payload),
  };

  // Browser A requests link
  const reqResp = await handleGatewayRequest(
    new Request(`https://${host}/api/auth/request-link`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ email: "owner@example.test" }),
    }),
    env,
    deps,
  );
  const { pending_id: pendingId } = await reqResp.json();
  const claimPairA = cookiePair(findCookie(reqResp, CLAIM_COOKIE_NAME));
  const token = extractVerifyToken(emails[0].text);

  // Browser B (other device, NO claim cookie) clicks link -> direct sign-in
  const verifyB = await handleGatewayRequest(
    new Request(`https://${host}/api/auth/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ token, crosstab: "1" }),
    }),
    env,
    deps,
  );
  assert.equal(verifyB.status, 200);
  const verifyBBody = await verifyB.json();
  assert.equal(verifyBBody.mode, "direct");
  assert.equal(verifyBBody.authenticated, true);
  assert.ok(findCookie(verifyB, SESSION_COOKIE_NAME).startsWith(`${SESSION_COOKIE_NAME}=`));

  // Browser A's pending record is now invalidated (cannot mint a second session)
  const stA = await handleGatewayRequest(
    new Request(`https://${host}/api/auth/pending/${pendingId}`),
    env,
    deps,
  );
  assert.deepEqual(await stA.json(), { status: "expired" });

  const claimA = await handleGatewayRequest(
    new Request(`https://${host}/api/auth/pending/${pendingId}/claim`, {
      method: "POST",
      headers: { Cookie: claimPairA, Accept: "application/json" },
    }),
    env,
    deps,
  );
  assert.equal(claimA.status, 410);
});

test("localhost claim cookie omits Secure flag and unauthorized email stays non-enumerable", async () => {
  const kv = createMemoryKv();
  const emails = [];
  const now = 1_800_000_000;
  const host = "127.0.0.1";
  const env = makeEnv(kv, host);
  const deps = {
    nowSec: () => now,
    sendEmail: async (payload) => emails.push(payload),
  };

  const resp = await handleGatewayRequest(
    new Request("http://127.0.0.1:8787/api/auth/request-link", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ email: "stranger@example.test" }),
    }),
    env,
    deps,
  );
  assert.equal(resp.status, 200);
  assert.equal(emails.length, 0);
  const { pending_id: pendingId } = await resp.json();
  const claimSetCookie = findCookie(resp, CLAIM_COOKIE_NAME);
  assert.ok(claimSetCookie.includes("HttpOnly"));
  assert.ok(!claimSetCookie.includes("Secure"), "localhost HTTP cookie must omit Secure");

  const st = await handleGatewayRequest(
    new Request(`http://127.0.0.1:8787/api/auth/pending/${pendingId}`),
    env,
    deps,
  );
  assert.deepEqual(await st.json(), { status: "pending" });

  const claimDecoy = await handleGatewayRequest(
    new Request(`http://127.0.0.1:8787/api/auth/pending/${pendingId}/claim`, {
      method: "POST",
      headers: { Cookie: cookiePair(claimSetCookie), Accept: "application/json" },
    }),
    env,
    deps,
  );
  assert.equal(claimDecoy.status, 403);
});
