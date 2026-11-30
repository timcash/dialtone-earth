import type { KvNamespaceBinding } from "./auth.ts";

export interface BootstrapEnv {
  /** Dedicated KV namespace for mobile bootstrap state (peers, nonces, phone records). Never reuses DIALTONE_AUTH_TOKENS. */
  BOOTSTRAP_KV?: KvNamespaceBinding;
}

async function kvGetJson<T>(kv: KvNamespaceBinding, key: string): Promise<T | null> {
  const raw = await kv.get(key);
  if (raw === null || raw === undefined) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

export interface BootstrapPeerRecord {
  endpoint_id: string;
  node_name: string;
  channel_id: string;
  ip_addrs: string[];
  relay_urls: string[];
  updated_at_ms: number;
}

export interface BootstrapPhoneRecord {
  phone_id: string;
  phone_name: string;
  phone_endpoint_id: string;
  origin_nonce: string;
  channel_id: string;
  issuer_node: string;
  issuer_endpoint_id: string;
  enrolled_at_ms: number;
  revoked: boolean;
  revoked_at_ms?: number;
  revoked_by?: string;
}

interface NonceRecord {
  nonce: string;
  phone_id: string;
  phone_endpoint_id: string;
  redeemed_at_ms: number;
}

interface DecodedInvite {
  schema: string;
  nonce: string;
  phone_name: string;
  channel_id: string;
  issued_at_ms: number;
  expires_at_ms: number;
  issuer_node: string;
  issuer_endpoint_id: string;
  peers?: Array<{
    endpoint_id: string;
    node_name: string;
    ip_addrs?: string[];
    relay_urls?: string[];
  }>;
  mac: string;
  issuer_sig: string;
}

const INVITE_PREFIX = "dialtone-mobile-invite-v1:";
const INVITE_SCHEMA = "dialtone.mobile.invite.v1";
const MAX_CLOCK_DRIFT_MS = 5 * 60 * 1000;
const HEX_64_RE = /^[0-9a-f]{64}$/i;
const HEX_128_RE = /^[0-9a-f]{128}$/i;
const SAFE_ID_RE = /^[a-zA-Z0-9._-]{1,80}$/;

const FORBIDDEN_FIELDS = new Set([
  "mesh_key",
  "meshKey",
  "phone_mac_key",
  "phoneMacKey",
  "secret_key",
  "secretKey",
  "tasks",
  "task_contents",
  "taskContents",
  "entries",
  "crdt_entries",
]);

// ASN.1 SPKI DER prefix for raw 32-byte Ed25519 public key (RFC 8410).
const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);

export async function handleBootstrapRoute(
  request: Request,
  env: BootstrapEnv,
  securityHeaders: Record<string, string>,
): Promise<Response | null> {
  const url = new URL(request.url);
  const path = url.pathname;
  if (!path.startsWith("/api/bootstrap/")) {
    return null;
  }

  if (path === "/api/bootstrap/health") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonResponse({ error: "method not allowed" }, 405, securityHeaders);
    }
    const channel = sanitizeChannel(url.searchParams.get("channel"));
    const peers = env.BOOTSTRAP_KV
      ? await listPeers(env.BOOTSTRAP_KV, channel)
      : [];
    return jsonResponse(
      {
        ok: true,
        service: "dialtone-earth-bootstrap",
        channel_id: channel,
        peer_count: peers.length,
        storage_bound: Boolean(env.BOOTSTRAP_KV),
        stores_tasks: false,
        stores_mesh_key: false,
      },
      200,
      securityHeaders,
      request.method === "HEAD",
    );
  }

  const kv = env.BOOTSTRAP_KV;
  if (!kv) {
    return jsonResponse(
      { error: "bootstrap storage unavailable" },
      503,
      securityHeaders,
    );
  }

  if (path === "/api/bootstrap/peers") {
    if (request.method === "GET") {
      const channel = sanitizeChannel(url.searchParams.get("channel"));
      const peers = await listPeers(kv, channel);
      const phones = await listPhones(kv, channel);
      const phoneEndpoints = new Set(phones.map((p) => p.phone_endpoint_id));
      const fullPeers = peers.filter((p) => !phoneEndpoints.has(p.endpoint_id));
      return jsonResponse(
        { ok: true, channel_id: channel, peers: fullPeers },
        200,
        securityHeaders,
      );
    }
    if (request.method === "POST") {
      return handlePublishPeer(request, kv, securityHeaders);
    }
    return jsonResponse({ error: "method not allowed" }, 405, securityHeaders);
  }

  if (path === "/api/bootstrap/redeem") {
    if (request.method !== "POST") {
      return jsonResponse({ error: "method not allowed" }, 405, securityHeaders);
    }
    return handleRedeemInvite(request, kv, securityHeaders);
  }

  if (path === "/api/bootstrap/revoke") {
    if (request.method !== "POST") {
      return jsonResponse({ error: "method not allowed" }, 405, securityHeaders);
    }
    return handleRevokePhone(request, kv, securityHeaders);
  }

  if (path === "/api/bootstrap/phones") {
    if (request.method !== "GET") {
      return jsonResponse({ error: "method not allowed" }, 405, securityHeaders);
    }
    const channel = sanitizeChannel(url.searchParams.get("channel"));
    const phones = await listPhones(kv, channel);
    return jsonResponse(
      { ok: true, channel_id: channel, phones },
      200,
      securityHeaders,
    );
  }

  return jsonResponse({ error: "bootstrap route not found" }, 404, securityHeaders);
}

async function handlePublishPeer(
  request: Request,
  kv: KvNamespaceBinding,
  securityHeaders: Record<string, string>,
): Promise<Response> {
  const parsed = await parseCheckedJsonBody(request);
  if ("error" in parsed) {
    return jsonResponse({ error: parsed.error }, 400, securityHeaders);
  }
  const body = parsed.data;
  const endpointId = asString(body.endpoint_id).toLowerCase();
  const nodeName = asString(body.node_name).trim();
  const channelId = sanitizeChannel(asString(body.channel_id));
  const ipAddrs = asStringArray(body.ip_addrs, 8);
  const relayUrls = asStringArray(body.relay_urls, 4);
  const updatedAtMs = asNumber(body.updated_at_ms);
  const signature = asString(body.signature).toLowerCase();

  if (!HEX_64_RE.test(endpointId) || !nodeName || !HEX_128_RE.test(signature)) {
    return jsonResponse({ error: "invalid peer announcement fields" }, 400, securityHeaders);
  }
  const nowMs = Date.now();
  if (Math.abs(nowMs - updatedAtMs) > MAX_CLOCK_DRIFT_MS) {
    return jsonResponse({ error: "peer announcement timestamp outside drift window" }, 400, securityHeaders);
  }

  const msg = `dialtone-bootstrap-peer-v1\n${endpointId}\n${nodeName}\n${channelId}\n${updatedAtMs}\n${ipAddrs.join(",")}\n${relayUrls.join(",")}`;
  const valid = await verifyEd25519Hex(endpointId, msg, signature);
  if (!valid) {
    return jsonResponse({ error: "invalid peer signature" }, 401, securityHeaders);
  }

  const record: BootstrapPeerRecord = {
    endpoint_id: endpointId,
    node_name: nodeName,
    channel_id: channelId,
    ip_addrs: ipAddrs,
    relay_urls: relayUrls,
    updated_at_ms: updatedAtMs,
  };
  await kv.put(peerKey(channelId, endpointId), JSON.stringify(record));
  await addToIndex(kv, peerIndexKey(channelId), endpointId);

  return jsonResponse({ ok: true, peer: record }, 200, securityHeaders);
}

async function handleRedeemInvite(
  request: Request,
  kv: KvNamespaceBinding,
  securityHeaders: Record<string, string>,
): Promise<Response> {
  const parsed = await parseCheckedJsonBody(request);
  if ("error" in parsed) {
    return jsonResponse({ error: parsed.error }, 400, securityHeaders);
  }
  const body = parsed.data;
  const rawInvite = asString(body.invite).trim();
  const phoneEndpointId = asString(body.phone_endpoint_id).trim().toLowerCase();
  if (!rawInvite || !HEX_64_RE.test(phoneEndpointId)) {
    return jsonResponse({ error: "invite and valid phone_endpoint_id required" }, 400, securityHeaders);
  }

  const invite = decodeInviteToken(rawInvite);
  if (!invite) {
    return jsonResponse({ error: "malformed invite token" }, 400, securityHeaders);
  }
  if (containsForbiddenKeys(invite)) {
    return jsonResponse({ error: "forbidden secret or task fields in invite" }, 400, securityHeaders);
  }

  const channelId = sanitizeChannel(invite.channel_id);
  const nowMs = Date.now();
  if (nowMs > invite.expires_at_ms) {
    return jsonResponse({ error: "invite expired" }, 410, securityHeaders);
  }

  // Issuer must be a published full node on this channel.
  const issuerId = invite.issuer_endpoint_id.toLowerCase();
  const publishedIssuer = await kvGetJson<BootstrapPeerRecord>(kv, peerKey(channelId, issuerId));
  if (!publishedIssuer) {
    return jsonResponse({ error: "invite issuer is not a registered full node" }, 401, securityHeaders);
  }

  // Verify issuer Ed25519 signature over canonical invite message.
  const sigMsg = `dialtone-mobile-invite-v1\n${invite.nonce}\n${invite.phone_name}\n${channelId}\n${invite.issued_at_ms}\n${invite.expires_at_ms}\n${issuerId}\n${invite.mac}`;
  const sigOk = await verifyEd25519Hex(issuerId, sigMsg, invite.issuer_sig.toLowerCase());
  if (!sigOk) {
    return jsonResponse({ error: "invalid invite signature" }, 401, securityHeaders);
  }

  // Single-use nonce check.
  const nKey = nonceKey(channelId, invite.nonce);
  const existingNonce = await kvGetJson<NonceRecord>(kv, nKey);
  if (existingNonce && existingNonce.phone_endpoint_id !== phoneEndpointId) {
    return jsonResponse({ error: "invite nonce already used" }, 409, securityHeaders);
  }

  const phoneId = await derivePhoneId(invite.nonce, phoneEndpointId);
  const pKey = phoneKey(channelId, phoneId);
  const existingPhone = await kvGetJson<BootstrapPhoneRecord>(kv, pKey);
  if (existingPhone && existingPhone.revoked) {
    return jsonResponse({ error: "phone revoked" }, 403, securityHeaders);
  }

  // Burn nonce and persist ONLY non-secret enrollment metadata (never mac, issuer_sig, mesh_key, or tasks).
  if (!existingNonce) {
    const nonceRec: NonceRecord = {
      nonce: invite.nonce,
      phone_id: phoneId,
      phone_endpoint_id: phoneEndpointId,
      redeemed_at_ms: nowMs,
    };
    await kv.put(nKey, JSON.stringify(nonceRec));
  }

  if (!existingPhone) {
    const phoneRec: BootstrapPhoneRecord = {
      phone_id: phoneId,
      phone_name: invite.phone_name,
      phone_endpoint_id: phoneEndpointId,
      origin_nonce: invite.nonce,
      channel_id: channelId,
      issuer_node: invite.issuer_node,
      issuer_endpoint_id: issuerId,
      enrolled_at_ms: nowMs,
      revoked: false,
    };
    await kv.put(pKey, JSON.stringify(phoneRec));
    await addToIndex(kv, phoneIndexKey(channelId), phoneId);
  }

  const publishedPeers = await listPeers(kv, channelId);
  const mergedPeers = mergePeers(publishedPeers, invite.peers ?? [], phoneEndpointId);

  return jsonResponse(
    {
      ok: true,
      phone_id: phoneId,
      phone_name: invite.phone_name,
      channel_id: channelId,
      enrolled_at_ms: existingPhone?.enrolled_at_ms ?? nowMs,
      peers: mergedPeers,
    },
    200,
    securityHeaders,
  );
}

async function handleRevokePhone(
  request: Request,
  kv: KvNamespaceBinding,
  securityHeaders: Record<string, string>,
): Promise<Response> {
  const parsed = await parseCheckedJsonBody(request);
  if ("error" in parsed) {
    return jsonResponse({ error: parsed.error }, 400, securityHeaders);
  }
  const body = parsed.data;
  const phoneId = asString(body.phone_id).trim();
  const channelId = sanitizeChannel(asString(body.channel_id));
  const revokedAtMs = asNumber(body.revoked_at_ms);
  const issuerEndpointId = asString(body.issuer_endpoint_id).trim().toLowerCase();
  const signature = asString(body.signature).trim().toLowerCase();

  if (!SAFE_ID_RE.test(phoneId) || !HEX_64_RE.test(issuerEndpointId) || !HEX_128_RE.test(signature)) {
    return jsonResponse({ error: "invalid revoke payload" }, 400, securityHeaders);
  }
  const publishedIssuer = await kvGetJson<BootstrapPeerRecord>(kv, peerKey(channelId, issuerEndpointId));
  if (!publishedIssuer) {
    return jsonResponse({ error: "revoking node is not a registered full node" }, 401, securityHeaders);
  }
  const msg = `dialtone-bootstrap-revoke-v1\n${phoneId}\n${channelId}\n${revokedAtMs}\n${issuerEndpointId}`;
  const sigOk = await verifyEd25519Hex(issuerEndpointId, msg, signature);
  if (!sigOk) {
    return jsonResponse({ error: "invalid revoke signature" }, 401, securityHeaders);
  }

  const pKey = phoneKey(channelId, phoneId);
  const existing = await kvGetJson<BootstrapPhoneRecord>(kv, pKey);
  if (!existing) {
    return jsonResponse({ error: "phone not found" }, 404, securityHeaders);
  }
  const updated: BootstrapPhoneRecord = {
    ...existing,
    revoked: true,
    revoked_at_ms: revokedAtMs,
    revoked_by: issuerEndpointId,
  };
  await kv.put(pKey, JSON.stringify(updated));
  return jsonResponse({ ok: true, phone: updated }, 200, securityHeaders);
}

function peerKey(channelId: string, endpointId: string): string {
  return `bootstrap:peer:${channelId}:${endpointId}`;
}
function peerIndexKey(channelId: string): string {
  return `bootstrap:peer_index:${channelId}`;
}
function nonceKey(channelId: string, nonce: string): string {
  return `bootstrap:nonce:${channelId}:${nonce}`;
}
function phoneKey(channelId: string, phoneId: string): string {
  return `bootstrap:phone:${channelId}:${phoneId}`;
}
function phoneIndexKey(channelId: string): string {
  return `bootstrap:phone_index:${channelId}`;
}

async function addToIndex(kv: KvNamespaceBinding, key: string, id: string): Promise<void> {
  const raw = await kvGetJson<string[]>(kv, key);
  const set = new Set<string>(Array.isArray(raw) ? raw : []);
  if (!set.has(id)) {
    set.add(id);
    await kv.put(key, JSON.stringify([...set].sort()));
  }
}

async function listPeers(kv: KvNamespaceBinding, channelId: string): Promise<BootstrapPeerRecord[]> {
  const ids = await kvGetJson<string[]>(kv, peerIndexKey(channelId));
  if (!Array.isArray(ids)) return [];
  const out: BootstrapPeerRecord[] = [];
  for (const id of ids) {
    const rec = await kvGetJson<BootstrapPeerRecord>(kv, peerKey(channelId, id));
    if (rec && rec.endpoint_id) {
      out.push(rec);
    }
  }
  return out;
}

async function listPhones(kv: KvNamespaceBinding, channelId: string): Promise<BootstrapPhoneRecord[]> {
  const ids = await kvGetJson<string[]>(kv, phoneIndexKey(channelId));
  if (!Array.isArray(ids)) return [];
  const out: BootstrapPhoneRecord[] = [];
  for (const id of ids) {
    const rec = await kvGetJson<BootstrapPhoneRecord>(kv, phoneKey(channelId, id));
    if (rec && rec.phone_id) {
      out.push(rec);
    }
  }
  return out;
}

function mergePeers(
  published: BootstrapPeerRecord[],
  invitePeers: NonNullable<DecodedInvite["peers"]>,
  phoneEndpointId: string,
): BootstrapPeerRecord[] {
  const byId = new Map<string, BootstrapPeerRecord>();
  for (const p of published) {
    if (p.endpoint_id && p.endpoint_id !== phoneEndpointId) {
      byId.set(p.endpoint_id, p);
    }
  }
  for (const p of invitePeers) {
    if (!p?.endpoint_id || p.endpoint_id === phoneEndpointId || byId.has(p.endpoint_id)) {
      continue;
    }
    byId.set(p.endpoint_id, {
      endpoint_id: p.endpoint_id,
      node_name: p.node_name || "mesh-peer",
      channel_id: "default",
      ip_addrs: Array.isArray(p.ip_addrs) ? p.ip_addrs : [],
      relay_urls: Array.isArray(p.relay_urls) ? p.relay_urls : [],
      updated_at_ms: 0,
    });
  }
  return [...byId.values()];
}

function sanitizeChannel(raw: string | null | undefined): string {
  const s = (raw ?? "").trim();
  if (!s || !SAFE_ID_RE.test(s)) return "default";
  return s;
}

function decodeInviteToken(raw: string): DecodedInvite | null {
  if (!raw.startsWith(INVITE_PREFIX)) return null;
  const encoded = raw.slice(INVITE_PREFIX.length);
  const bytes = decodeBase64Url(encoded);
  if (!bytes) return null;
  try {
    const text = new TextDecoder().decode(bytes);
    const obj = JSON.parse(text) as DecodedInvite;
    if (!obj || typeof obj !== "object" || obj.schema !== INVITE_SCHEMA) return null;
    if (
      typeof obj.nonce !== "string" ||
      obj.nonce.length < 16 ||
      typeof obj.phone_name !== "string" ||
      !obj.phone_name.trim() ||
      typeof obj.issuer_endpoint_id !== "string" ||
      !HEX_64_RE.test(obj.issuer_endpoint_id) ||
      typeof obj.mac !== "string" ||
      !HEX_64_RE.test(obj.mac) ||
      typeof obj.issuer_sig !== "string" ||
      !HEX_128_RE.test(obj.issuer_sig) ||
      typeof obj.issued_at_ms !== "number" ||
      typeof obj.expires_at_ms !== "number"
    ) {
      return null;
    }
    return obj;
  } catch {
    return null;
  }
}

function decodeBase64Url(input: string): Uint8Array | null {
  if (!input) return null;
  let norm = input.replace(/-/g, "+").replace(/_/g, "/");
  const pad = (4 - (norm.length % 4)) % 4;
  if (pad > 0) norm += "===".slice(0, pad);
  try {
    const bin = atob(norm);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

async function verifyEd25519Hex(
  pubHex: string,
  message: string,
  sigHex: string,
): Promise<boolean> {
  const pubBytes = hexToBytes(pubHex);
  const sigBytes = hexToBytes(sigHex);
  if (!pubBytes || pubBytes.length !== 32 || !sigBytes || sigBytes.length !== 64) {
    return false;
  }
  const spki = new Uint8Array(ED25519_SPKI_PREFIX.length + pubBytes.length);
  spki.set(ED25519_SPKI_PREFIX, 0);
  spki.set(pubBytes, ED25519_SPKI_PREFIX.length);
  try {
    const key = await crypto.subtle.importKey(
      "spki",
      spki,
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    return await crypto.subtle.verify(
      "Ed25519",
      key,
      sigBytes,
      new TextEncoder().encode(message),
    );
  } catch {
    return false;
  }
}

async function derivePhoneId(nonce: string, phoneEndpointId: string): Promise<string> {
  const data = new TextEncoder().encode(`dialtone-bootstrap-phone-id-v1:${nonce}:${phoneEndpointId}`);
  const digest = await crypto.subtle.digest("SHA-256", data);
  const hex = [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return `ph-${hex.slice(0, 16)}`;
}

function hexToBytes(hex: string): Uint8Array<ArrayBuffer> | null {
  if (hex.length % 2 !== 0) return null;
  const buf = new ArrayBuffer(hex.length / 2);
  const out = new Uint8Array(buf);
  for (let i = 0; i < out.length; i += 1) {
    const b = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(b)) return null;
    out[i] = b;
  }
  return out;
}

async function parseCheckedJsonBody(
  request: Request,
): Promise<{ data: Record<string, unknown> } | { error: string }> {
  let raw: unknown;
  try {
    raw = await request.json();
  } catch {
    return { error: "invalid JSON body" };
  }
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { error: "JSON object required" };
  }
  if (containsForbiddenKeys(raw)) {
    return { error: "bootstrap rejects mesh keys and task contents" };
  }
  return { data: raw as Record<string, unknown> };
}

function containsForbiddenKeys(val: unknown): boolean {
  if (!val || typeof val !== "object") return false;
  if (Array.isArray(val)) {
    return val.some((item) => containsForbiddenKeys(item));
  }
  for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
    if (FORBIDDEN_FIELDS.has(k)) return true;
    if (v && typeof v === "object" && containsForbiddenKeys(v)) return true;
  }
  return false;
}

function asString(v: unknown): string {
  return typeof v === "string" ? v : "";
}

function asNumber(v: unknown): number {
  return typeof v === "number" && Number.isFinite(v) ? v : 0;
}

function asStringArray(v: unknown, max: number): string[] {
  if (!Array.isArray(v)) return [];
  const out: string[] = [];
  for (const item of v) {
    if (typeof item === "string" && item.trim()) {
      out.push(item.trim());
      if (out.length >= max) break;
    }
  }
  return out;
}

function jsonResponse(
  payload: unknown,
  status: number,
  securityHeaders: Record<string, string>,
  headOnly = false,
): Response {
  const headers = new Headers(securityHeaders);
  headers.set("Content-Type", "application/json; charset=utf-8");
  headers.set("Cache-Control", "no-store");
  return new Response(headOnly ? null : JSON.stringify(payload), { status, headers });
}
