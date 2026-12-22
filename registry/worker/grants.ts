import {
  verifySessionCookie,
  type KvNamespaceBinding,
  type MagicLinkDeps,
  type MagicLinkEnv,
  type SendEmailPayload,
} from "./auth.ts";
import { appendChannelLogEntries } from "./channel-logs.ts";
import { workerLog } from "./logfmt.ts";
import { getOwnerEmail } from "./live.ts";
import {
  isApnsConfigured,
  listPushDevicesForEmail,
  sendApprovalPushToEmails,
  type PushEnv,
} from "./push.ts";
import {
  canAdminChannel,
  getPkceSession,
  isSiteSuperuser,
  isValidChannelSlug,
  loadRbacState,
  normalizeEmail,
  randomTokenHex,
  sha256Base64Url,
  verifyCliBearerToken,
  type RbacEnv,
} from "./rbac.ts";
import type { R2BucketBinding } from "./registry.ts";

export type GrantType =
  | "channel_join"
  | "gcp_token"
  | "cf_token"
  | "admin_exec"
  | "admin_shell"
  | "vault_box";

export interface GrantsEnv extends MagicLinkEnv, RbacEnv, PushEnv {
  /** R2 bucket storing encrypted vault blobs (`vault/<service>.bin`). */
  DIALTONE_REGISTRY?: R2BucketBinding;
  /** Ed25519 private key (`ed25519sec_<b64u32>`) for signing offline-verifiable grant & admin leases. */
  LEASE_SIGNING_KEY?: string;
  /** Optional GCP Service Account JSON with Service Account Token Creator for short-lived impersonated tokens. */
  GCP_MINTER_SA_JSON?: string;
  /** Optional JSON map of scope/project alias -> target GCP service account email to impersonate. */
  GCP_MINTER_TARGET_MAP?: string;
  /** Optional Cloudflare parent token with ONLY "API Tokens: Edit" permission for minting <=1h child tokens. */
  CF_MINTER_PARENT_TOKEN?: string;
  /** Optional JSON map of scope alias -> { name, policies } allowlisted for Cloudflare child token minting. */
  CF_MINTER_POLICY_MAP?: string;
  /** Cloudflare VPC service binding to vm-us origin bridge for minting fresh channel invites on approval. */
  METAL_ORIGIN?: { fetch: typeof fetch };
  /** Loopback base URL for METAL_ORIGIN (default http://127.0.0.1:8795). */
  METAL_ORIGIN_URL?: string;
  /** Shared Bearer token authenticating Worker -> vm-us origin calls. */
  MESH_ORIGIN_TOKEN?: string;
}

export interface GrantsDeps extends MagicLinkDeps {
  fetchImpl?: typeof fetch;
}

export interface SignedGrantLease {
  schema: "dialtone.grant.lease.v1";
  grant_id: string;
  node_id: string;
  node_name: string;
  channel: string;
  grant_type: GrantType;
  scope: string;
  issued_at_unix: number;
  expires_at_unix: number;
  approver: string;
  approver_pubkey: string;
  signature: string;
}

/** Wire-identical to dialtone/src/admin_lease.rs (`dialtone.admin.lease.v1`). */
export interface SignedAdminLease {
  schema: "dialtone.admin.lease.v1";
  nonce: string;
  caller_id: string;
  target: string;
  action: string; // "exec" | "shell" | "any"
  mode: string; // "once" | "window"
  cmd_sha256: string;
  issued_at_unix: number;
  expires_at_unix: number;
  signature: string; // base64url nopad 64-byte Ed25519 sig
  approver_pubkey: string;
}

export interface VaultKeyRevision {
  version: number;
  r2_key: string;
  sha256: string;
  bytes: number;
  status: "active" | "superseded" | "revoked";
  note?: string;
  created_at: string;
  created_by: string;
  revoked_at?: string;
  revoked_by?: string;
}

export interface VaultBlobMeta {
  service: string;
  key: string;
  sha256: string;
  bytes: number;
  updated_at: string;
  updated_by: string;
  active_version?: number;
  status?: "active" | "revoked";
  format?: "client-encrypted" | "worker-sealed-aes256gcm";
  versions?: VaultKeyRevision[];
}

export interface SigningKeyPublicMeta {
  kid: string;
  pubkey: string;
  status: "active" | "previous" | "revoked";
  source: "env" | "kv";
  note?: string;
  created_at: string;
  created_by: string;
  revoked_at?: string;
  revoked_by?: string;
}

export interface GrantRecord {
  grant_id: string;
  node_id: string;
  node_name: string;
  channel: string;
  grant_type: GrantType;
  scope: string;
  /** Explicit list of keys / capabilities requested by the joining VM or agent. */
  requested_keys?: string[];
  reason: string;
  ttl_sec: number;
  code_challenge: string;
  x25519_pubkey?: string;
  admin_target?: string;
  admin_action?: string;
  admin_mode?: string;
  admin_cmd_sha256?: string;
  status: "pending" | "approved" | "denied" | "revoked" | "expired";
  created_at: string;
  expires_at: string;
  approved_at?: string;
  approved_by?: string;
  revoked_at?: string;
  revoked_by?: string;
  lease?: SignedGrantLease;
  admin_lease?: SignedAdminLease;
  /** AUTHBOX1 ciphertext sealed to the VM's ephemeral X25519 pubkey; purged immediately on pickup. */
  sealed_payload_b64?: string;
  /** One-shot fresh dialtone-invite-v2 minted on approval for PKCE-verified channel_join pickup; purged immediately. */
  join_invite?: string;
}

export interface ActiveGrantSummary {
  grant_id: string;
  node_id: string;
  node_name: string;
  channel: string;
  grant_type: GrantType;
  scope: string;
  status: GrantRecord["status"];
  approved_at: string;
  expires_at: string;
  approved_by: string;
}

const GRANT_PREFIX = "grant:rec:";
const GRANT_CLICK_PREFIX = "grant:click:";
const GRANT_PENDING_INDEX_KEY = "grant:pending:v1";
const GRANT_ACTIVE_INDEX_PREFIX = "grant:active:";
const GRANT_REVOKED_NODE_PREFIX = "grant:revoked_node:";
export const CLI_PENDING_INDEX_PREFIX = "cli:pending:v1:";
const VAULT_INDEX_KEY = "vault:index";
const VAULT_META_PREFIX = "vault:meta:";
const VAULT_SERVICE_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const MAX_VAULT_BLOB_BYTES = 512 * 1024;

const PENDING_TTL_SEC = 900; // 15 min to approve (matches /join TIMEOUT_SEC=900)
const PICKUP_TTL_SEC = 90; // 90s max window for VM to pick up sealed payload
const MIN_LEASE_TTL_SEC = 60;
const MAX_LEASE_TTL_SEC = 3600;

const VALID_GRANT_TYPES = new Set<GrantType>([
  "channel_join",
  "gcp_token",
  "cf_token",
  "admin_exec",
  "admin_shell",
  "vault_box",
]);

const NODE_ID_RE = /^[a-f0-9]{16,64}$/i;
const NODE_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$/;
const SCOPE_RE = /^[a-zA-Z0-9._:/,@=-]{1,256}$/;
const PUB_PREFIX = "authpub1_";
const ED25519_SEC_PREFIX = "ed25519sec_";
const AUTHBOX_MAGIC = new TextEncoder().encode("AUTHBOX1\n");
const AUTHBOX_HKDF_INFO = new TextEncoder().encode("timcash-authbox-v1");
const AUTHBOX_AAD = new TextEncoder().encode("AUTHBOX1");
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);
const PREVIEW_BOT_RE =
  /(apple-pubsub|slackbot|facebookexternalhit|whatsapp|discordbot|twitterbot|googleimageproxy|bingpreview|linkpreview|curl\/|python-requests|go-http-client)/i;

const GRANT_CSP =
  "default-src 'self'; script-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (ch) => {
    switch (ch) {
      case "&":
        return "&amp;";
      case "<":
        return "&lt;";
      case ">":
        return "&gt;";
      case '"':
        return "&quot;";
      case "'":
        return "&#039;";
      default:
        return ch;
    }
  });
}

function grantHeaders(
  securityHeaders: Record<string, string>,
  contentType: string,
): Headers {
  const headers = new Headers(securityHeaders);
  headers.set("Content-Security-Policy", GRANT_CSP);
  headers.set("Content-Type", contentType);
  headers.set("Cache-Control", "private, no-store");
  headers.set("X-Robots-Tag", "noindex, nofollow");
  return headers;
}

function jsonResp(
  payload: unknown,
  status: number,
  securityHeaders: Record<string, string>,
): Response {
  return new Response(JSON.stringify(payload, null, 2), {
    status,
    headers: grantHeaders(securityHeaders, "application/json; charset=utf-8"),
  });
}

function htmlResp(
  html: string,
  status: number,
  securityHeaders: Record<string, string>,
): Response {
  return new Response(html, {
    status,
    headers: grantHeaders(securityHeaders, "text/html; charset=utf-8"),
  });
}

function b64uDecode(input: string): Uint8Array<ArrayBuffer> {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (input.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function b64uEncode(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64Encode(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function asArrayBufferBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  copy.set(bytes);
  return copy;
}

async function clickTokenKvKey(clickToken: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    asArrayBufferBytes(new TextEncoder().encode(clickToken)),
  );
  return `${GRANT_CLICK_PREFIX}${toHex(new Uint8Array(digest))}`;
}

/** Wire-identical AUTHBOX1 sealing (X25519 + HKDF-SHA256 + AES-256-GCM) matching timcash/auth/internal/authbox. */
export async function sealAuthBox1(
  recipientAuthPub: string,
  plaintext: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  if (!recipientAuthPub.startsWith(PUB_PREFIX)) {
    throw new Error("x25519_pubkey must start with authpub1_");
  }
  const peerPubRaw = b64uDecode(recipientAuthPub.slice(PUB_PREFIX.length));
  if (peerPubRaw.length !== 32) {
    throw new Error("x25519_pubkey must decode to 32 bytes");
  }
  const peerKey = await crypto.subtle.importKey(
    "raw",
    peerPubRaw,
    { name: "X25519" },
    false,
    [],
  );
  const eph = (await crypto.subtle.generateKey(
    { name: "X25519" },
    true,
    ["deriveBits"],
  )) as CryptoKeyPair;
  const ephPubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", eph.publicKey));
  const shared = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "X25519", public: peerKey }, eph.privateKey, 256),
  );
  const hkdfBase = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  const salt = new Uint8Array(new ArrayBuffer(64));
  salt.set(ephPubRaw, 0);
  salt.set(peerPubRaw, 32);
  const aesKey = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: AUTHBOX_HKDF_INFO },
    hkdfBase,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );
  const nonce = crypto.getRandomValues(new Uint8Array(new ArrayBuffer(12)));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce, additionalData: AUTHBOX_AAD },
      aesKey,
      asArrayBufferBytes(plaintext),
    ),
  );
  const out = new Uint8Array(new ArrayBuffer(AUTHBOX_MAGIC.length + 32 + 12 + ct.length));
  out.set(AUTHBOX_MAGIC, 0);
  out.set(ephPubRaw, AUTHBOX_MAGIC.length);
  out.set(nonce, AUTHBOX_MAGIC.length + 32);
  out.set(ct, AUTHBOX_MAGIC.length + 44);
  return out;
}

const SIGNING_KEYRING_KV_KEY = "vault:signing_keys:v1";

interface StoredSigningKeyEntry extends SigningKeyPublicMeta {
  /** Base64url-encoded 32-byte Ed25519 seed (or AES-256-GCM sealed envelope); wiped when revoked. */
  seed_b64u?: string;
  seed_sealed?: boolean;
}

interface StoredSigningKeyring {
  active_kid: string;
  keys: StoredSigningKeyEntry[];
}

async function deriveVaultWrapKey(env: GrantsEnv, info: string): Promise<CryptoKey | null> {
  const secret = (env.SESSION_SIGNING_KEY || env.LEASE_SIGNING_KEY || "").trim();
  if (!secret) return null;
  const ikm = await crypto.subtle.importKey(
    "raw",
    asArrayBufferBytes(new TextEncoder().encode(secret)),
    "HKDF",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: asArrayBufferBytes(new TextEncoder().encode("dialtone-earth-vault-wrap-v1")),
      info: asArrayBufferBytes(new TextEncoder().encode(info)),
    },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function sealAtRest(env: GrantsEnv, info: string, plaintext: Uint8Array): Promise<Uint8Array> {
  const key = await deriveVaultWrapKey(env, info);
  if (!key) return plaintext;
  const iv = new Uint8Array(new ArrayBuffer(12));
  crypto.getRandomValues(iv);
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, asArrayBufferBytes(plaintext)),
  );
  const magic = new TextEncoder().encode("DTVAULT1");
  const out = new Uint8Array(magic.length + iv.length + ct.length);
  out.set(magic, 0);
  out.set(iv, magic.length);
  out.set(ct, magic.length + iv.length);
  return out;
}

async function unsealAtRest(env: GrantsEnv, info: string, blob: Uint8Array): Promise<Uint8Array> {
  const magic = "DTVAULT1";
  if (blob.byteLength < 8 + 12 + 16) return blob;
  const head = new TextDecoder().decode(blob.slice(0, 8));
  if (head !== magic) return blob;
  const key = await deriveVaultWrapKey(env, info);
  if (!key) throw new Error("Cannot unseal vault blob without SESSION_SIGNING_SECRET");
  const iv = asArrayBufferBytes(blob.slice(8, 20));
  const ct = asArrayBufferBytes(blob.slice(20));
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct);
  return new Uint8Array(pt);
}

async function generateEd25519Keypair(): Promise<{ seedB64u: string; pubHex: string }> {
  const seed = new Uint8Array(new ArrayBuffer(32));
  crypto.getRandomValues(seed);
  const seedB64u = b64uEncode(seed);
  const { pubHex } = await importLeaseSigningKey(`${ED25519_SEC_PREFIX}${seedB64u}`);
  return { seedB64u, pubHex };
}

async function loadSigningKeyring(env: GrantsEnv): Promise<StoredSigningKeyring> {
  const kv = env.DIALTONE_AUTH_TOKENS;
  let ring: StoredSigningKeyring = { active_kid: "", keys: [] };
  if (kv) {
    const raw = await kv.get(SIGNING_KEYRING_KV_KEY);
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as StoredSigningKeyring;
        if (parsed && Array.isArray(parsed.keys)) {
          ring = parsed;
        }
      } catch {
        // ignore corrupt keyring
      }
    }
  }
  const envRaw = (env.LEASE_SIGNING_KEY ?? "").trim();
  if (envRaw) {
    try {
      const { pubHex } = await importLeaseSigningKey(envRaw);
      const envPub = `ed25519:${pubHex}`;
      const hasEnv = ring.keys.some((k) => k.kid === "env-primary");
      if (!hasEnv) {
        ring.keys.push({
          kid: "env-primary",
          pubkey: envPub,
          status: ring.active_kid ? "previous" : "active",
          source: "env",
          note: "Worker LEASE_SIGNING_KEY secret",
          created_at: "env",
          created_by: "worker-env",
        });
        if (!ring.active_kid) {
          ring.active_kid = "env-primary";
        }
      }
    } catch {
      // ignore invalid env key here
    }
  }
  return ring;
}

async function saveSigningKeyring(kv: KvNamespaceBinding, ring: StoredSigningKeyring): Promise<void> {
  await kv.put(SIGNING_KEYRING_KV_KEY, JSON.stringify(ring));
}

export async function listSigningKeysPublic(env: GrantsEnv): Promise<SigningKeyPublicMeta[]> {
  const ring = await loadSigningKeyring(env);
  return ring.keys.map(({ seed_b64u: _s, seed_sealed: _ss, ...pub }) => pub);
}

export async function listVaultKeyServices(kv: KvNamespaceBinding | undefined): Promise<VaultBlobMeta[]> {
  if (!kv) return [];
  const names = new Set<string>();
  const idxRaw = await kv.get(VAULT_INDEX_KEY);
  if (idxRaw) {
    try {
      for (const n of JSON.parse(idxRaw) as string[]) {
        if (typeof n === "string" && n.trim()) names.add(n.trim().toLowerCase());
      }
    } catch {
      // ignore
    }
  }
  if (typeof kv.list === "function") {
    try {
      const listed = await kv.list({ prefix: VAULT_META_PREFIX });
      for (const k of listed.keys || []) {
        const s = k.name.slice(VAULT_META_PREFIX.length).trim().toLowerCase();
        if (s) names.add(s);
      }
    } catch {
      // ignore
    }
  }
  const services: VaultBlobMeta[] = [];
  for (const name of Array.from(names).sort()) {
    const mRaw = await kv.get(`${VAULT_META_PREFIX}${name}`);
    if (!mRaw) continue;
    try {
      const meta = JSON.parse(mRaw) as VaultBlobMeta;
      if (!meta.versions || meta.versions.length === 0) {
        meta.active_version = meta.active_version ?? 1;
        meta.status = meta.status ?? "active";
        meta.versions = [
          {
            version: meta.active_version,
            r2_key: meta.key,
            sha256: meta.sha256,
            bytes: meta.bytes,
            status: meta.status === "revoked" ? "revoked" : "active",
            created_at: meta.updated_at,
            created_by: meta.updated_by,
          },
        ];
      }
      services.push(meta);
    } catch {
      // ignore corrupt
    }
  }
  return services;
}

async function resolveActiveSigningKey(
  env: GrantsEnv,
): Promise<{ kid: string; privateKey: CryptoKey; pubHex: string } | null> {
  const ring = await loadSigningKeyring(env);
  const active = ring.keys.find((k) => k.kid === ring.active_kid && k.status === "active");
  if (active) {
    if (active.source === "env") {
      const rawKey = (env.LEASE_SIGNING_KEY ?? "").trim();
      if (!rawKey) return null;
      const imported = await importLeaseSigningKey(rawKey);
      return { kid: active.kid, ...imported };
    }
    if (active.seed_b64u) {
      let seedBytes = b64uDecode(active.seed_b64u);
      if (active.seed_sealed) {
        seedBytes = asArrayBufferBytes(await unsealAtRest(env, `signing-key:${active.kid}`, seedBytes));
      }
      const imported = await importLeaseSigningKey(`${ED25519_SEC_PREFIX}${b64uEncode(seedBytes)}`);
      return { kid: active.kid, ...imported };
    }
  }
  const rawKey = (env.LEASE_SIGNING_KEY ?? "").trim();
  if (!rawKey) return null;
  const imported = await importLeaseSigningKey(rawKey);
  return { kid: "env-primary", ...imported };
}

async function importLeaseSigningKey(raw: string): Promise<{ privateKey: CryptoKey; pubHex: string }> {
  const clean = raw.trim();
  if (!clean.startsWith(ED25519_SEC_PREFIX)) {
    throw new Error("LEASE_SIGNING_KEY must start with ed25519sec_");
  }
  const seed = b64uDecode(clean.slice(ED25519_SEC_PREFIX.length));
  if (seed.length !== 32) {
    throw new Error("LEASE_SIGNING_KEY seed must be 32 bytes");
  }
  const pkcs8 = new Uint8Array(new ArrayBuffer(ED25519_PKCS8_PREFIX.length + 32));
  pkcs8.set(ED25519_PKCS8_PREFIX, 0);
  pkcs8.set(seed, ED25519_PKCS8_PREFIX.length);
  const privateKey = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, true, ["sign"]);
  const jwk = (await crypto.subtle.exportKey("jwk", privateKey)) as { x?: string };
  if (!jwk.x) throw new Error("failed to export Ed25519 public key");
  const pubHex = toHex(b64uDecode(jwk.x));
  return { privateKey, pubHex };
}

export function canonicalGrantLeaseMessage(lease: Omit<SignedGrantLease, "signature">): string {
  return [
    lease.schema,
    lease.grant_id,
    lease.node_id,
    lease.node_name,
    lease.channel,
    lease.grant_type,
    lease.scope,
    String(lease.issued_at_unix),
    String(lease.expires_at_unix),
    lease.approver,
    lease.approver_pubkey,
  ].join("\n");
}

async function signGrantLease(
  env: GrantsEnv,
  rec: GrantRecord,
  approver: string,
  nowSec: number,
): Promise<SignedGrantLease | undefined> {
  const active = await resolveActiveSigningKey(env);
  if (!active) return undefined;
  const { privateKey, pubHex } = active;
  const unsigned: Omit<SignedGrantLease, "signature"> = {
    schema: "dialtone.grant.lease.v1",
    grant_id: rec.grant_id,
    node_id: rec.node_id,
    node_name: rec.node_name,
    channel: rec.channel,
    grant_type: rec.grant_type,
    scope: rec.scope,
    issued_at_unix: nowSec,
    expires_at_unix: nowSec + rec.ttl_sec,
    approver,
    approver_pubkey: `ed25519:${pubHex}`,
  };
  const msg = asArrayBufferBytes(new TextEncoder().encode(canonicalGrantLeaseMessage(unsigned)));
  const sigBytes = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, privateKey, msg));
  return {
    ...unsigned,
    signature: toHex(sigBytes),
  };
}

/**
 * Sign an offline-verifiable dialtone.grant.lease.v1 for a scoped agent session so
 * Iroh peers (build-1, rosie, etc.) can enforce the exact same scopes & timeout.
 */
export async function signScopedGrantLease(
  env: GrantsEnv,
  opts: {
    grant_id: string;
    node_id: string;
    node_name: string;
    channel: string;
    grant_type?: GrantType;
    scope: string;
    approver: string;
    issued_at_unix: number;
    expires_at_unix: number;
  },
): Promise<SignedGrantLease | undefined> {
  const active = await resolveActiveSigningKey(env);
  if (!active) return undefined;
  const { privateKey, pubHex } = active;
  const unsigned: Omit<SignedGrantLease, "signature"> = {
    schema: "dialtone.grant.lease.v1",
    grant_id: opts.grant_id,
    node_id: opts.node_id,
    node_name: opts.node_name,
    channel: opts.channel,
    grant_type: opts.grant_type || "channel_join",
    scope: opts.scope,
    issued_at_unix: opts.issued_at_unix,
    expires_at_unix: opts.expires_at_unix,
    approver: opts.approver,
    approver_pubkey: `ed25519:${pubHex}`,
  };
  const msg = asArrayBufferBytes(new TextEncoder().encode(canonicalGrantLeaseMessage(unsigned)));
  const sigBytes = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, privateKey, msg));
  return {
    ...unsigned,
    signature: toHex(sigBytes),
  };
}

/**
 * Read a vault service secret for an explicitly authorized scoped agent or superuser.
 * If stored as worker-sealed AES-256-GCM, unseals at rest; if x25519_pubkey is supplied,
 * re-seals as AUTHBOX1 for end-to-end encrypted delivery.
 */
export async function readVaultBlobForLease(
  env: GrantsEnv,
  service: string,
  recipientX25519Pub?: string,
): Promise<
  | {
      ok: true;
      service: string;
      format: "client-encrypted" | "worker-sealed-aes256gcm";
      version: number;
      sha256: string;
      sealed_b64?: string;
      plaintext?: string;
      raw_b64?: string;
    }
  | { ok: false; status: number; error: string }
> {
  const clean = service.trim().toLowerCase();
  if (!VAULT_SERVICE_RE.test(clean)) {
    return { ok: false, status: 400, error: "Invalid vault service name" };
  }
  const kv = env.DIALTONE_AUTH_TOKENS;
  const r2 = env.DIALTONE_REGISTRY;
  if (!kv || !r2) {
    return { ok: false, status: 503, error: "Vault storage bindings are not configured" };
  }
  const metaRaw = await kv.get(`${VAULT_META_PREFIX}${clean}`);
  let meta: VaultBlobMeta | null = null;
  if (metaRaw) {
    try {
      meta = JSON.parse(metaRaw) as VaultBlobMeta;
    } catch {
      meta = null;
    }
  }
  if (meta?.status === "revoked") {
    return { ok: false, status: 410, error: `Vault key '${clean}' has been revoked` };
  }
  const obj = await r2.get(`vault/${clean}.bin`);
  if (!obj) {
    return { ok: false, status: 404, error: `Vault key '${clean}' not found` };
  }
  const rawBytes = new Uint8Array(await obj.arrayBuffer());
  const fmt = meta?.format || "client-encrypted";
  let payload: Uint8Array = rawBytes;
  if (fmt === "worker-sealed-aes256gcm") {
    payload = await unsealAtRest(env, `vault-secret:${clean}`, rawBytes);
  }
  const version = meta?.active_version || 1;
  const sha256 = meta?.sha256 || toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", asArrayBufferBytes(rawBytes))));
  if (recipientX25519Pub && recipientX25519Pub.trim().startsWith(PUB_PREFIX)) {
    const sealed = await sealAuthBox1(recipientX25519Pub.trim(), payload);
    return {
      ok: true,
      service: clean,
      format: fmt,
      version,
      sha256,
      sealed_b64: b64uEncode(sealed),
    };
  }
  if (fmt === "worker-sealed-aes256gcm") {
    return {
      ok: true,
      service: clean,
      format: fmt,
      version,
      sha256,
      plaintext: new TextDecoder().decode(payload),
    };
  }
  // Client-encrypted AUTHBOX1 blob — return as base64 so agent with vault key can unseal.
  return {
    ok: true,
    service: clean,
    format: fmt,
    version,
    sha256,
    raw_b64: b64uEncode(payload),
  };
}

export function canonicalAdminLeaseMessage(lease: Omit<SignedAdminLease, "signature" | "approver_pubkey">): string {
  return [
    lease.schema,
    lease.nonce,
    lease.caller_id,
    lease.target,
    lease.action,
    lease.mode,
    lease.cmd_sha256,
    String(lease.issued_at_unix),
    String(lease.expires_at_unix),
  ].join("|");
}

async function signAdminLease(
  env: GrantsEnv,
  rec: GrantRecord,
  nowSec: number,
): Promise<SignedAdminLease | undefined> {
  const active = await resolveActiveSigningKey(env);
  if (!active) return undefined;
  const { privateKey, pubHex } = active;
  const action =
    rec.admin_action ||
    (rec.grant_type === "admin_shell" ? "shell" : "exec");
  const mode = rec.admin_mode === "window" ? "window" : "once";
  const target = (rec.admin_target || rec.scope || rec.node_name).trim();
  const cmdSha = (rec.admin_cmd_sha256 || "").trim().toLowerCase();
  const unsigned: Omit<SignedAdminLease, "signature" | "approver_pubkey"> = {
    schema: "dialtone.admin.lease.v1",
    nonce: rec.grant_id,
    caller_id: rec.node_id,
    target,
    action,
    mode,
    cmd_sha256: mode === "once" ? cmdSha : "",
    issued_at_unix: nowSec,
    expires_at_unix: nowSec + rec.ttl_sec,
  };
  const msg = asArrayBufferBytes(new TextEncoder().encode(canonicalAdminLeaseMessage(unsigned)));
  const sigBytes = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, privateKey, msg));
  return {
    ...unsigned,
    signature: b64uEncode(sigBytes),
    approver_pubkey: `ed25519:${pubHex}`,
  };
}

function pemToDer(pem: string): Uint8Array<ArrayBuffer> {
  const stripped = pem
    .replace(/-----BEGIN [^-]+-----/g, "")
    .replace(/-----END [^-]+-----/g, "")
    .replace(/\s+/g, "");
  const bin = atob(stripped);
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function mintShortLivedGcpToken(
  env: GrantsEnv,
  scopeSpec: string,
  ttlSec: number,
  nowSec: number,
  fetchImpl: typeof fetch,
): Promise<{ access_token: string; expire_time: string; target_sa: string; scopes: string[] } | null> {
  const saRaw = (env.GCP_MINTER_SA_JSON ?? "").trim();
  if (!saRaw) return null;
  const sa = JSON.parse(saRaw) as {
    client_email?: string;
    private_key?: string;
    token_uri?: string;
  };
  if (!sa.client_email || !sa.private_key) {
    throw new Error("GCP_MINTER_SA_JSON missing client_email or private_key");
  }

  let targetMap: Record<string, { service_account: string; scopes: string[] }> = {};
  if (env.GCP_MINTER_TARGET_MAP) {
    targetMap = JSON.parse(env.GCP_MINTER_TARGET_MAP) as typeof targetMap;
  }
  const target = targetMap[scopeSpec];
  if (!target?.service_account || !Array.isArray(target.scopes) || target.scopes.length === 0) {
    throw new Error(`GCP scope '${scopeSpec}' is not allowlisted in GCP_MINTER_TARGET_MAP`);
  }

  const key = await crypto.subtle.importKey(
    "pkcs8",
    pemToDer(sa.private_key),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const tokenUri = sa.token_uri || "https://oauth2.googleapis.com/token";
  const header = b64uEncode(new TextEncoder().encode(JSON.stringify({ alg: "RS256", typ: "JWT" })));
  const claim = b64uEncode(
    new TextEncoder().encode(
      JSON.stringify({
        iss: sa.client_email,
        scope: "https://www.googleapis.com/auth/cloud-platform",
        aud: tokenUri,
        iat: nowSec,
        exp: nowSec + 300,
      }),
    ),
  );
  const signingInput = `${header}.${claim}`;
  const sig = new Uint8Array(
    await crypto.subtle.sign(
      "RSASSA-PKCS1-v1_5",
      key,
      asArrayBufferBytes(new TextEncoder().encode(signingInput)),
    ),
  );
  const assertion = `${signingInput}.${b64uEncode(sig)}`;

  const tokResp = await fetchImpl(tokenUri, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion,
    }).toString(),
  });
  if (!tokResp.ok) {
    throw new Error(`GCP minter token exchange failed: HTTP ${tokResp.status}`);
  }
  const tokJson = (await tokResp.json()) as { access_token?: string };
  if (!tokJson.access_token) {
    throw new Error("GCP minter token exchange returned no access_token");
  }

  const impUrl = `https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/${encodeURIComponent(target.service_account)}:generateAccessToken`;
  const impResp = await fetchImpl(impUrl, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${tokJson.access_token}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      scope: target.scopes,
      lifetime: `${Math.max(MIN_LEASE_TTL_SEC, Math.min(MAX_LEASE_TTL_SEC, ttlSec))}s`,
    }),
  });
  if (!impResp.ok) {
    throw new Error(`GCP impersonation failed: HTTP ${impResp.status}`);
  }
  const impJson = (await impResp.json()) as { accessToken?: string; expireTime?: string };
  if (!impJson.accessToken) {
    throw new Error("GCP impersonation returned no accessToken");
  }
  return {
    access_token: impJson.accessToken,
    expire_time: impJson.expireTime || new Date((nowSec + ttlSec) * 1000).toISOString(),
    target_sa: target.service_account,
    scopes: target.scopes,
  };
}

async function mintShortLivedCfToken(
  env: GrantsEnv,
  scopeSpec: string,
  nodeName: string,
  ttlSec: number,
  nowSec: number,
  fetchImpl: typeof fetch,
): Promise<{ access_token: string; token_id: string; expires_on: string; scope: string } | null> {
  const parent = (env.CF_MINTER_PARENT_TOKEN ?? "").trim();
  if (!parent) return null;

  let policyMap: Record<string, { name?: string; policies: unknown[] }> = {};
  if (env.CF_MINTER_POLICY_MAP) {
    policyMap = JSON.parse(env.CF_MINTER_POLICY_MAP) as typeof policyMap;
  }
  const entry = policyMap[scopeSpec];
  if (!entry || !Array.isArray(entry.policies) || entry.policies.length === 0) {
    throw new Error(`Cloudflare scope '${scopeSpec}' is not allowlisted in CF_MINTER_POLICY_MAP`);
  }

  const clampedTtl = Math.max(MIN_LEASE_TTL_SEC, Math.min(MAX_LEASE_TTL_SEC, ttlSec));
  const expiresOn = new Date((nowSec + clampedTtl) * 1000).toISOString();
  const resp = await fetchImpl("https://api.cloudflare.com/client/v4/user/tokens", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${parent}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      name: `${entry.name || scopeSpec} (${nodeName})`,
      policies: entry.policies,
      expires_on: expiresOn,
    }),
  });
  if (!resp.ok) {
    throw new Error(`Cloudflare child token mint failed: HTTP ${resp.status}`);
  }
  const data = (await resp.json()) as {
    success?: boolean;
    result?: { id?: string; value?: string; expires_on?: string };
  };
  if (!data.success || !data.result?.value) {
    throw new Error("Cloudflare child token API returned no token value");
  }
  return {
    access_token: data.result.value,
    token_id: data.result.id || "",
    expires_on: data.result.expires_on || expiresOn,
    scope: scopeSpec,
  };
}

/** List active non-expired grants across one or more channels (metadata only — zero secret bytes). */
export async function listActiveGrantsForChannels(
  kv: MagicLinkEnv["DIALTONE_AUTH_TOKENS"],
  channels: string[],
  nowSec = Math.floor(Date.now() / 1000),
): Promise<ActiveGrantSummary[]> {
  if (!kv) return [];
  const out: ActiveGrantSummary[] = [];
  const seen = new Set<string>();
  for (const ch of channels) {
    const raw = await kv.get(`${GRANT_ACTIVE_INDEX_PREFIX}${ch}`);
    if (!raw) continue;
    try {
      const list = JSON.parse(raw) as ActiveGrantSummary[];
      for (const item of list) {
        if (!item?.grant_id || seen.has(item.grant_id)) continue;
        if (Date.parse(item.expires_at) > nowSec * 1000) {
          seen.add(item.grant_id);
          out.push(item);
        }
      }
    } catch {
      // ignore malformed entry
    }
  }
  return out;
}

async function sendGrantEmail(
  env: GrantsEnv,
  deps: GrantsDeps,
  payload: SendEmailPayload,
): Promise<void> {
  if (deps.sendEmail) {
    await deps.sendEmail(payload);
    return;
  }
  if (env.SEND_EMAIL) {
    await env.SEND_EMAIL.send(payload);
    return;
  }
  workerLog("ERROR", "registry/worker/grants.ts:sendGrantEmail:1020", "component=grants error=SEND_EMAIL_not_configured");
}

function renderGrantApprovalEmailHtml(opts: {
  host: string;
  rec: GrantRecord;
  reviewUrl: string;
}): string {
  const { host, rec, reviewUrl } = opts;
  const ttlMin = Math.round(rec.ttl_sec / 60);
  const reqKeys = rec.requested_keys ?? [];
  const keysHtml =
    reqKeys.length > 0
      ? `<tr><td style="padding:6px 0;color:#9c9c9c;vertical-align:top;">Keys</td><td style="padding:6px 0;color:#ffffff;">${reqKeys
          .map(
            (k) =>
              `<span style="display:inline-block;margin:0 6px 6px 0;padding:3px 8px;border-radius:6px;background:#242c28;border:1px solid #36d66b;color:#36d66b;font-size:12px;">${escapeHtml(k)}</span>`,
          )
          .join("")}</td></tr>`
      : "";
  return `<!doctype html>
<html lang="en">
<body style="margin:0;padding:24px;background:#111111;color:#ececec;font-family:ui-monospace,Menlo,Consolas,monospace;">
  <div style="max-width:520px;margin:0 auto;background:#191919;border:1px solid #2e2e2e;border-radius:10px;padding:24px;">
    <p style="margin:0 0 6px;font-size:11px;letter-spacing:0.12em;text-transform:uppercase;color:#9c9c9c;">DIALTONE // EARTH &mdash; TEMPORARY ACCESS REQUEST</p>
    <h1 style="margin:0 0 14px;font-size:18px;color:#ffffff;">Approve ${escapeHtml(rec.grant_type)} on ${escapeHtml(rec.channel)}</h1>
    <table style="width:100%;border-collapse:collapse;font-size:13px;margin:0 0 18px;">
      <tr><td style="padding:6px 0;color:#9c9c9c;width:110px;">Node</td><td style="padding:6px 0;color:#ffffff;"><strong>${escapeHtml(rec.node_name)}</strong> (${escapeHtml(rec.node_id.slice(0, 16))}...)</td></tr>
      <tr><td style="padding:6px 0;color:#9c9c9c;">Channel</td><td style="padding:6px 0;color:#ffffff;">${escapeHtml(rec.channel)}</td></tr>
      <tr><td style="padding:6px 0;color:#9c9c9c;">Type</td><td style="padding:6px 0;color:#ffffff;">${escapeHtml(rec.grant_type)}</td></tr>
      <tr><td style="padding:6px 0;color:#9c9c9c;">Scope</td><td style="padding:6px 0;color:#ffffff;"><code>${escapeHtml(rec.scope)}</code></td></tr>
      ${keysHtml}
      <tr><td style="padding:6px 0;color:#9c9c9c;">TTL</td><td style="padding:6px 0;color:#ffffff;">${ttlMin} min (${rec.ttl_sec}s)</td></tr>
      ${rec.reason ? `<tr><td style="padding:6px 0;color:#9c9c9c;">Reason</td><td style="padding:6px 0;color:#d4d4d4;">${escapeHtml(rec.reason)}</td></tr>` : ""}
    </table>
    <p style="margin:0 0 14px;">
      <a href="${escapeHtml(reviewUrl)}" style="display:inline-block;padding:12px 20px;background:#f4f4f4;color:#111111;text-decoration:none;border-radius:8px;font-weight:700;font-size:14px;">Review &amp; Approve on ${escapeHtml(host)}</a>
    </p>
    <p style="margin:0;font-size:12px;color:#9c9c9c;">You can also approve or deny this directly inside the Dialtone iOS app (Approvals table). Request expires in 10 minutes.</p>
  </div>
</body>
</html>`;
}

function renderGrantConfirmPage(opts: {
  valid: boolean;
  rec?: GrantRecord;
  token?: string;
  doneStatus?: "approved" | "denied";
  error?: string;
}): string {
  const { valid, rec, token, doneStatus, error } = opts;
  let body = "";
  if (!valid || !rec) {
    body = `<h1>Invalid or Expired Request</h1><p>${escapeHtml(error || "This approval link has expired or was already used.")}</p>`;
  } else if (doneStatus === "approved") {
    body = `<h1>Approved</h1>
      <p>Temporary grant <code>${escapeHtml(rec.grant_id)}</code> for <strong>${escapeHtml(rec.node_name)}</strong> on <strong>${escapeHtml(rec.channel)}</strong> is approved (expires ${escapeHtml(rec.expires_at)}).</p>
      <p>The waiting agent will pick up its fresh invite &amp; sealed keys automatically. You can close this tab.</p>`;
  } else if (doneStatus === "denied") {
    body = `<h1>Denied</h1>
      <p>Request <code>${escapeHtml(rec.grant_id)}</code> from <strong>${escapeHtml(rec.node_name)}</strong> was denied. You can close this tab.</p>`;
  } else {
    const ttlMin = Math.round(rec.ttl_sec / 60);
    const reqKeys = rec.requested_keys ?? [];
    const keysRow =
      reqKeys.length > 0
        ? `<div><dt>Requested Keys</dt><dd>${reqKeys.map((k) => `<code>${escapeHtml(k)}</code>`).join(" · ")}</dd></div>`
        : "";
    body = `<h1>Approve Temporary Access?</h1>
      <dl class="meta">
        <div><dt>Node</dt><dd><strong>${escapeHtml(rec.node_name)}</strong> <code>${escapeHtml(rec.node_id.slice(0, 16))}...</code></dd></div>
        <div><dt>Channel</dt><dd>${escapeHtml(rec.channel)}</dd></div>
        <div><dt>Grant Type</dt><dd>${escapeHtml(rec.grant_type)}</dd></div>
        <div><dt>Scope</dt><dd><code>${escapeHtml(rec.scope)}</code></dd></div>
        ${keysRow}
        <div><dt>Expires After</dt><dd>${ttlMin} min (${rec.ttl_sec}s)</dd></div>
        ${rec.reason ? `<div><dt>Reason</dt><dd>${escapeHtml(rec.reason)}</dd></div>` : ""}
      </dl>
      <form method="POST" action="/auth/grant" class="actions">
        <input type="hidden" name="token" value="${escapeHtml(token || "")}" />
        <button type="submit" name="decision" value="approve" class="btn primary">Approve (${ttlMin}m)</button>
        <button type="submit" name="decision" value="deny" class="btn danger">Deny</button>
      </form>`;
  }

  return `<!doctype html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="referrer" content="no-referrer" />
  <title>Grant Approval - dialtone.earth</title>
  <style>
    :root { color-scheme: dark; font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace; }
    * { box-sizing: border-box; }
    body { margin: 0; min-height: 100vh; background: #111; color: #ececec; display: grid; place-items: center; padding: 20px; }
    main { width: 100%; max-width: 480px; background: #191919; border: 1px solid #2e2e2e; border-radius: 10px; padding: 24px; }
    .kicker { margin: 0 0 6px; font-size: 0.72rem; letter-spacing: 0.12em; text-transform: uppercase; color: #9c9c9c; }
    h1 { margin: 0 0 14px; font-size: 1.25rem; }
    p { margin: 0 0 12px; font-size: 0.86rem; color: #b5b5b5; line-height: 1.5; }
    dl.meta { margin: 0 0 18px; border-top: 1px solid #2e2e2e; }
    dl.meta > div { display: flex; justify-content: space-between; gap: 12px; padding: 8px 0; border-bottom: 1px solid #252525; font-size: 0.84rem; }
    dt { color: #9c9c9c; flex: 0 0 110px; }
    dd { margin: 0; text-align: right; word-break: break-all; }
    .actions { display: grid; gap: 10px; }
    .btn { width: 100%; padding: 12px 14px; border-radius: 8px; border: 1px solid #2e2e2e; font: inherit; font-weight: 700; cursor: pointer; }
    .btn.primary { background: #f4f4f4; color: #111; border-color: #f4f4f4; }
    .btn.danger { background: transparent; color: #f87171; border-color: #5c2626; }
  </style>
</head>
<body>
  <main>
    <p class="kicker">DIALTONE // EARTH &mdash; GRANT BROKER</p>
    ${body}
  </main>
</body>
</html>`;
}

async function resolveAdminEmail(
  request: Request,
  env: GrantsEnv,
  host: string,
  channel: string,
  nowSec: number,
): Promise<string | null> {
  const rbac = await loadRbacState(env);
  const cli = await verifyCliBearerToken(request, env);
  if (cli.valid && cli.email && canAdminChannel(env, rbac, cli.email, channel)) {
    return cli.email;
  }
  const session = await verifySessionCookie(request, env, host, nowSec);
  if (session.valid && session.subject && canAdminChannel(env, rbac, session.subject, channel)) {
    return session.subject;
  }
  return null;
}

async function resolveSuperuserEmail(
  request: Request,
  env: GrantsEnv,
  host: string,
  nowSec: number,
): Promise<string | null> {
  const owner = getOwnerEmail(env).toLowerCase();
  const cli = await verifyCliBearerToken(request, env);
  if (cli.valid && cli.email && cli.email.toLowerCase() === owner) {
    return cli.email;
  }
  const session = await verifySessionCookie(request, env, host, nowSec);
  if (session.valid && session.subject && session.subject.toLowerCase() === owner) {
    return session.subject;
  }
  return null;
}

async function resolveAuthenticatedEmail(
  request: Request,
  env: GrantsEnv,
  host: string,
  nowSec: number,
): Promise<string | null> {
  const cli = await verifyCliBearerToken(request, env);
  if (cli.valid && cli.email) return normalizeEmail(cli.email);
  const session = await verifySessionCookie(request, env, host, nowSec);
  if (session.valid && session.subject) return normalizeEmail(session.subject);
  return null;
}

const SUPERUSER_ONLY_GRANT_TYPES = new Set<GrantType>(["vault_box", "gcp_token", "cf_token"]);

function canApproveGrantRecord(
  env: GrantsEnv,
  rbac: Awaited<ReturnType<typeof loadRbacState>>,
  email: string,
  rec: Pick<GrantRecord, "grant_type" | "channel">,
): boolean {
  if (isSiteSuperuser(env, rbac, email)) return true;
  if (SUPERUSER_ONLY_GRANT_TYPES.has(rec.grant_type)) return false;
  return canAdminChannel(env, rbac, email, rec.channel);
}

const GRANT_PENDING_ITEM_PREFIX = "grant:pending:item:v1:";
export const CLI_PENDING_ITEM_PREFIX = "cli:pending:item:v1:";

async function addPendingGrantId(kv: KvNamespaceBinding, grantId: string): Promise<void> {
  // Primary race-free per-item marker (immune to concurrent read-modify-write races on a single KV index key).
  await kv.put(`${GRANT_PENDING_ITEM_PREFIX}${grantId}`, "1", { expirationTtl: PENDING_TTL_SEC });
  // Keep legacy index updated for backward compatibility during rolling Worker deploys.
  const raw = await kv.get(GRANT_PENDING_INDEX_KEY);
  const ids: string[] = raw ? ((JSON.parse(raw) as string[]) || []) : [];
  const next = [grantId, ...ids.filter((id) => id !== grantId)].slice(0, 100);
  await kv.put(GRANT_PENDING_INDEX_KEY, JSON.stringify(next), { expirationTtl: PENDING_TTL_SEC * 2 });
}

async function removePendingGrantId(kv: KvNamespaceBinding, grantId: string): Promise<void> {
  await kv.delete(`${GRANT_PENDING_ITEM_PREFIX}${grantId}`);
  const raw = await kv.get(GRANT_PENDING_INDEX_KEY);
  if (!raw) return;
  try {
    const ids = (JSON.parse(raw) as string[]).filter((id) => id !== grantId);
    await kv.put(GRANT_PENDING_INDEX_KEY, JSON.stringify(ids), { expirationTtl: PENDING_TTL_SEC * 2 });
  } catch {
    // ignore malformed index
  }
}

async function listPendingGrantRecords(
  kv: KvNamespaceBinding,
  nowSec: number,
): Promise<GrantRecord[]> {
  const idSet = new Set<string>();
  if (typeof kv.list === "function") {
    try {
      const listed = await kv.list({ prefix: GRANT_PENDING_ITEM_PREFIX });
      for (const k of listed.keys || []) {
        const id = k.name.slice(GRANT_PENDING_ITEM_PREFIX.length);
        if (id) idSet.add(id);
      }
    } catch {
      // fall back to legacy index below
    }
  }
  const raw = await kv.get(GRANT_PENDING_INDEX_KEY);
  if (raw) {
    try {
      for (const id of (JSON.parse(raw) as string[]) || []) {
        if (id) idSet.add(id);
      }
    } catch {
      // ignore malformed legacy index
    }
  }
  if (idSet.size === 0) return [];

  const out: GrantRecord[] = [];
  const definitivelyFinished: string[] = [];
  for (const id of idSet) {
    const recRaw = await kv.get(`${GRANT_PREFIX}${id}`);
    // CRITICAL: Never prune `id` just because `recRaw` is null (Cloudflare KV eventual consistency
    // can transiently return null right after write; natural TTL expires orphaned keys safely).
    if (!recRaw) continue;
    try {
      const rec = JSON.parse(recRaw) as GrantRecord;
      if (rec.status === "pending" && Date.parse(rec.expires_at) > nowSec * 1000) {
        out.push(rec);
      } else {
        definitivelyFinished.push(id);
      }
    } catch {
      // ignore malformed
    }
  }
  for (const doneId of definitivelyFinished) {
    await kv.delete(`${GRANT_PENDING_ITEM_PREFIX}${doneId}`);
  }
  out.sort((a, b) => (Date.parse(b.created_at) || 0) - (Date.parse(a.created_at) || 0));
  return out;
}

export interface PendingCliLoginSummary {
  state: string;
  email: string;
  device_name: string;
  verify_code: string;
  channel: string;
  created_at: string;
}

async function listPendingCliLoginsForEmail(
  kv: KvNamespaceBinding,
  email: string,
): Promise<PendingCliLoginSummary[]> {
  const norm = normalizeEmail(email);
  const stateSet = new Set<string>();
  const itemPrefix = `${CLI_PENDING_ITEM_PREFIX}${norm}:`;
  if (typeof kv.list === "function") {
    try {
      const listed = await kv.list({ prefix: itemPrefix });
      for (const k of listed.keys || []) {
        const st = k.name.slice(itemPrefix.length);
        if (st) stateSet.add(st);
      }
    } catch {
      // fall back to legacy index
    }
  }
  const raw = await kv.get(`${CLI_PENDING_INDEX_PREFIX}${norm}`);
  if (raw) {
    try {
      for (const st of (JSON.parse(raw) as string[]) || []) {
        if (st) stateSet.add(st);
      }
    } catch {
      // ignore malformed index
    }
  }
  if (stateSet.size === 0) return [];

  const out: PendingCliLoginSummary[] = [];
  const finishedStates: string[] = [];
  for (const st of stateSet) {
    const rec = await getPkceSession(kv, st);
    // Never prune on transient null read (KV eventual consistency); TTL handles expiry.
    if (!rec) continue;
    if (rec.status === "pending" && normalizeEmail(rec.email) === norm) {
      out.push({
        state: rec.state,
        email: rec.email,
        device_name: rec.device_name,
        verify_code: rec.verify_code,
        channel: rec.channel,
        created_at: rec.created_at,
      });
    } else {
      finishedStates.push(st);
    }
  }
  for (const doneSt of finishedStates) {
    await kv.delete(`${itemPrefix}${doneSt}`);
  }
  out.sort((a, b) => (Date.parse(b.created_at) || 0) - (Date.parse(a.created_at) || 0));
  return out;
}

type CommitDecisionOutcome =
  | { ok: true; status: "approved" | "denied"; rec: GrantRecord }
  | { ok: false; statusCode: number; error: string };

async function commitGrantDecision(opts: {
  env: GrantsEnv;
  kv: KvNamespaceBinding;
  rec: GrantRecord;
  decision: "approve" | "deny";
  approver: string;
  nowSec: number;
  nowIso: string;
  fetchImpl: typeof fetch;
}): Promise<CommitDecisionOutcome> {
  const { env, kv, rec, decision, approver, nowSec, nowIso, fetchImpl } = opts;
  await removePendingGrantId(kv, rec.grant_id);

  if (decision === "deny") {
    rec.status = "denied";
    await kv.put(`${GRANT_PREFIX}${rec.grant_id}`, JSON.stringify(rec), { expirationTtl: PICKUP_TTL_SEC });
    await appendChannelLogEntries(
      kv,
      rec.channel,
      [
        {
          level: "warn",
          kind: "auth",
          host: rec.node_name || "unknown",
          plugin: "grants",
          user: approver,
          code: "GRANT_DENIED",
          message: `Denied ${rec.grant_type} grant ${rec.grant_id} for ${rec.node_name} (${rec.scope})`,
        },
      ],
      { nowIso },
    );
    return { ok: true, status: "denied", rec };
  }

  rec.status = "approved";
  rec.approved_at = nowIso;
  rec.approved_by = approver;
  rec.expires_at = new Date((nowSec + rec.ttl_sec) * 1000).toISOString();
  rec.lease = await signGrantLease(env, rec, approver, nowSec);
  if (rec.grant_type === "admin_exec" || rec.grant_type === "admin_shell") {
    rec.admin_lease = await signAdminLease(env, rec, nowSec);
  }

  if (rec.grant_type === "gcp_token" && env.GCP_MINTER_SA_JSON) {
    if (!rec.x25519_pubkey) {
      return {
        ok: false,
        statusCode: 400,
        error: "Request missing ephemeral x25519_pubkey required to seal short-lived GCP token",
      };
    }
    try {
      const minted = await mintShortLivedGcpToken(env, rec.scope, rec.ttl_sec, nowSec, fetchImpl);
      if (minted) {
        const sealed = await sealAuthBox1(
          rec.x25519_pubkey,
          new TextEncoder().encode(JSON.stringify(minted)),
        );
        rec.sealed_payload_b64 = b64Encode(sealed);
      }
    } catch (err) {
      return {
        ok: false,
        statusCode: 502,
        error: `Token mint failed: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  } else if (rec.grant_type === "cf_token" && env.CF_MINTER_PARENT_TOKEN) {
    if (!rec.x25519_pubkey) {
      return {
        ok: false,
        statusCode: 400,
        error: "Request missing ephemeral x25519_pubkey required to seal short-lived Cloudflare token",
      };
    }
    try {
      const minted = await mintShortLivedCfToken(
        env,
        rec.scope,
        rec.node_name,
        rec.ttl_sec,
        nowSec,
        fetchImpl,
      );
      if (minted) {
        const sealed = await sealAuthBox1(
          rec.x25519_pubkey,
          new TextEncoder().encode(JSON.stringify(minted)),
        );
        rec.sealed_payload_b64 = b64Encode(sealed);
      }
    } catch (err) {
      return {
        ok: false,
        statusCode: 502,
        error: `Cloudflare token mint failed: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  } else if (rec.grant_type === "vault_box" && env.DIALTONE_REGISTRY) {
    if (!rec.x25519_pubkey) {
      return {
        ok: false,
        statusCode: 400,
        error: "Request missing ephemeral x25519_pubkey required to seal vault blob",
      };
    }
    const service = rec.scope.replace(/^vault:/i, "").trim().toLowerCase();
    if (!VAULT_SERVICE_RE.test(service)) {
      return { ok: false, statusCode: 400, error: "Invalid vault service name in scope" };
    }
    const obj = await env.DIALTONE_REGISTRY.get(`vault/${service}.bin`);
    if (!obj) {
      return { ok: false, statusCode: 404, error: `Vault blob for '${service}' not found in R2` };
    }
    let rawBytes: Uint8Array = new Uint8Array(await obj.arrayBuffer());
    const metaRaw = await kv.get(`${VAULT_META_PREFIX}${service}`);
    if (metaRaw) {
      try {
        const meta = JSON.parse(metaRaw) as VaultBlobMeta;
        if (meta.status === "revoked") {
          return { ok: false, statusCode: 410, error: `Vault key '${service}' has been revoked` };
        }
        if (meta.format === "worker-sealed-aes256gcm") {
          rawBytes = await unsealAtRest(env, `vault-secret:${service}`, rawBytes);
        }
      } catch {
        // Keep rawBytes if metadata is malformed or legacy client-encrypted
      }
    }
    const sealed = await sealAuthBox1(rec.x25519_pubkey, rawBytes);
    rec.sealed_payload_b64 = b64Encode(sealed);
  } else if (rec.grant_type === "channel_join" && env.METAL_ORIGIN) {
    try {
      const originBase = (env.METAL_ORIGIN_URL || "http://127.0.0.1:8795").replace(/\/+$/, "");
      // Always mint a short-lived 10m join ticket; membership lease duration (rec.ttl_sec)
      // is tracked separately in KV so a leaked invite cannot be reused for days.
      const ttlParam = "10m";
      const targetNode = (rec.node_id || rec.node_name || "").trim();
      const inviteTs = String(nowSec);
      const headers = new Headers({
        Accept: "application/json",
        "X-Dialtone-Grant-Id": rec.grant_id,
        "X-Dialtone-Approver": approver,
        "X-Dialtone-Target-Node": targetNode,
        "X-Dialtone-Invite-Ts": inviteTs,
      });
      if (env.MESH_ORIGIN_TOKEN) {
        headers.set("Authorization", `Bearer ${env.MESH_ORIGIN_TOKEN}`);
        const enc = new TextEncoder();
        const hmacKey = await crypto.subtle.importKey(
          "raw",
          enc.encode(env.MESH_ORIGIN_TOKEN),
          { name: "HMAC", hash: "SHA-256" },
          false,
          ["sign"],
        );
        const sigPayload = `${inviteTs}:${rec.grant_id}:${rec.channel}:${targetNode}:${approver}`;
        const sigBuf = await crypto.subtle.sign("HMAC", hmacKey, enc.encode(sigPayload));
        const sigHex = Array.from(new Uint8Array(sigBuf))
          .map((b) => b.toString(16).padStart(2, "0"))
          .join("");
        headers.set("X-Dialtone-Invite-Sig", sigHex);
      }

      const inviteUrl = `${originBase}/api/origin/invite?channel=${encodeURIComponent(rec.channel)}&ttl=${encodeURIComponent(ttlParam)}`;
      const maxAttempts = 3;
      let invRes: Response | null = null;
      let lastErrMsg = "";
      let lastOriginNode = "";
      let lastStatus = 0;
      let lastErrBody = "";

      for (let attempt = 1; attempt <= maxAttempts; attempt++) {
        try {
          const resp = await env.METAL_ORIGIN.fetch(inviteUrl, { method: "GET", headers });
          lastOriginNode = resp.headers.get("X-Dialtone-Origin-Node") || lastOriginNode;
          if (resp.ok) {
            invRes = resp;
            break;
          }
          lastStatus = resp.status;
          lastErrBody = await resp.text().catch(() => "");
          // Retry on 404 (stale replica allowlist) or 5xx (restarting replica)
          if (resp.status !== 404 && resp.status < 500) {
            invRes = resp;
            break;
          }
        } catch (fetchErr) {
          lastErrMsg = fetchErr instanceof Error ? fetchErr.message : String(fetchErr);
        }
      }

      if (!invRes) {
        await addPendingGrantId(kv, rec.grant_id);
        const replicaTag = lastOriginNode ? ` (replica=${lastOriginNode})` : "";
        const errDetail = lastStatus
          ? `HTTP ${lastStatus}${replicaTag}: ${lastErrBody.slice(0, 180) || "no details"}`
          : `${lastErrMsg || "bridge unreachable"}${replicaTag}`;
        await appendChannelLogEntries(
          kv,
          rec.channel,
          [
            {
              level: "error",
              kind: "error",
              host: lastOriginNode || rec.node_name || "worker-edge",
              plugin: "grants",
              user: approver,
              code: lastStatus ? "GRANT_INVITE_ERROR" : "GRANT_INVITE_UNREACHABLE",
              http_status: lastStatus || 502,
              message: `Origin invite mint failed after ${maxAttempts} attempts for ${rec.node_name} joining #${rec.channel}${replicaTag}`,
              detail: errDetail,
            },
          ],
          { nowIso },
        );
        return {
          ok: false,
          statusCode: 502,
          error: `Origin invite mint failed${replicaTag}: ${errDetail}`,
        };
      }

      if (!invRes.ok) {
        const replicaTag = lastOriginNode ? ` (replica=${lastOriginNode})` : "";
        await addPendingGrantId(kv, rec.grant_id);
        await appendChannelLogEntries(
          kv,
          rec.channel,
          [
            {
              level: "error",
              kind: "error",
              host: lastOriginNode || rec.node_name || "worker-edge",
              plugin: "grants",
              user: approver,
              code: "GRANT_INVITE_ERROR",
              http_status: invRes.status,
              message: `Origin invite mint failed (HTTP ${invRes.status}) for ${rec.node_name} joining #${rec.channel}${replicaTag}`,
              detail: lastErrBody.slice(0, 180) || undefined,
            },
          ],
          { nowIso },
        );
        return {
          ok: false,
          statusCode: 502,
          error: `Origin invite mint failed (HTTP ${invRes.status})${replicaTag}: ${lastErrBody.slice(0, 180) || "no details"}`,
        };
      }
      const invData = (await invRes.json()) as {
        invite?: string;
        token?: string;
        expires_at_unix?: number;
        origin_node?: string;
      };
      const inviteStr = String(invData.invite || invData.token || "").trim();
      if (!inviteStr.startsWith("dialtone-invite-v2:")) {
        await addPendingGrantId(kv, rec.grant_id);
        await appendChannelLogEntries(
          kv,
          rec.channel,
          [
            {
              level: "error",
              kind: "error",
              host: invData.origin_node || lastOriginNode || rec.node_name || "worker-edge",
              plugin: "grants",
              user: approver,
              code: "GRANT_INVITE_INVALID",
              http_status: 502,
              message: `Origin invite mint returned invalid payload for ${rec.node_name} joining #${rec.channel}`,
            },
          ],
          { nowIso },
        );
        return {
          ok: false,
          statusCode: 502,
          error: "Origin invite mint returned an invalid invite payload (missing dialtone-invite-v2: prefix)",
        };
      }
      if (rec.x25519_pubkey) {
        const sealed = await sealAuthBox1(
          rec.x25519_pubkey,
          new TextEncoder().encode(
            JSON.stringify({
              channel: rec.channel,
              invite: inviteStr,
              expires_at_unix: invData.expires_at_unix ?? null,
              requested_keys: rec.requested_keys ?? [],
            }),
          ),
        );
        rec.sealed_payload_b64 = b64Encode(sealed);
      } else {
        rec.join_invite = inviteStr;
      }
      if (rec.node_id) {
        await kv.put(
          `channel_lease:${rec.channel}:${rec.node_id}`,
          JSON.stringify({
            grant_id: rec.grant_id,
            node_id: rec.node_id,
            node_name: rec.node_name,
            channel: rec.channel,
            approved_by: approver,
            approved_at: nowIso,
            ttl_sec: rec.ttl_sec,
            expires_at: rec.expires_at,
            origin_node: invData.origin_node || lastOriginNode || null,
          }),
          { expirationTtl: Math.max(3600, rec.ttl_sec + 86400) },
        );
      }
    } catch (err) {
      await addPendingGrantId(kv, rec.grant_id);
      const errMsg = err instanceof Error ? err.message : String(err);
      await appendChannelLogEntries(
        kv,
        rec.channel,
        [
          {
            level: "error",
            kind: "error",
            host: rec.node_name || "worker-edge",
            plugin: "grants",
            user: approver,
            code: "GRANT_INVITE_UNREACHABLE",
            http_status: 502,
            message: `Origin invite bridge unreachable for ${rec.node_name} joining #${rec.channel}`,
            detail: errMsg,
          },
        ],
        { nowIso },
      );
      return {
        ok: false,
        statusCode: 502,
        error: `Origin invite bridge unreachable: ${errMsg}`,
      };
    }
  }

  // Keep pickup window short when carrying sealed token or one-shot invite; otherwise keep for lease TTL.
  const kvTtl =
    rec.sealed_payload_b64 || rec.join_invite
      ? PICKUP_TTL_SEC
      : Math.max(PICKUP_TTL_SEC, rec.ttl_sec);
  await kv.put(`${GRANT_PREFIX}${rec.grant_id}`, JSON.stringify(rec), { expirationTtl: kvTtl });
  await appendChannelLogEntries(
    kv,
    rec.channel,
    [
      {
        level: "info",
        kind: rec.grant_type === "channel_join" ? "install" : "auth",
        host: rec.node_name || "unknown",
        plugin: "grants",
        user: approver,
        code: "GRANT_APPROVED",
        message: `Approved ${rec.grant_type} grant ${rec.grant_id} for ${rec.node_name} (${rec.scope})`,
        detail: rec.reason || undefined,
      },
    ],
    { nowIso },
  );

  // Record nonsecret metadata in active channel grant index for /<channel>/admin.
  const idxKey = `${GRANT_ACTIVE_INDEX_PREFIX}${rec.channel}`;
  const existingRaw = await kv.get(idxKey);
  const existing: ActiveGrantSummary[] = existingRaw
    ? (JSON.parse(existingRaw) as ActiveGrantSummary[]).filter(
        (g) => Date.parse(g.expires_at) > nowSec * 1000 && g.status === "approved",
      )
    : [];
  existing.unshift({
    grant_id: rec.grant_id,
    node_id: rec.node_id,
    node_name: rec.node_name,
    channel: rec.channel,
    grant_type: rec.grant_type,
    scope: rec.scope,
    status: "approved",
    approved_at: nowIso,
    expires_at: rec.expires_at,
    approved_by: approver,
  });
  await kv.put(idxKey, JSON.stringify(existing.slice(0, 100)), { expirationTtl: MAX_LEASE_TTL_SEC });

  return { ok: true, status: "approved", rec };
}

function renderZeroFileJoinScript(origin: string): string {
  const safeOrigin = origin.replace(/\/+$/, "");
  return `#!/usr/bin/env sh
# Zero-file, 1-command Dialtone cloud VM join bootstrap
# Usage:
#   curl -fsSL ${safeOrigin}/join | sh -s -- --node codex-vm-1 --channel metal --keys metal-invite,robot-chat,cameras
set -eu

HUB="\${DIALTONE_HUB:-${safeOrigin}}"
CHANNEL="metal"
NODE_NAME=""
KEYS_CSV="metal-invite"
REASON="Cloud VM join request"
NOTIFY="both"
TTL_SEC="3600"
TIMEOUT_SEC="900"
VERSION="\${DIALTONE_VERSION:-v0.6.11}"
LISTEN="\${DIALTONE_LISTEN:-127.0.0.1:8788}"
FORCE_JOIN="0"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --node) NODE_NAME="$2"; shift 2 ;;
    --channel) CHANNEL="$2"; shift 2 ;;
    --keys) KEYS_CSV="$2"; shift 2 ;;
    --reason) REASON="$2"; shift 2 ;;
    --notify) NOTIFY="$2"; shift 2 ;;
    --ttl) TTL_SEC="$2"; shift 2 ;;
    --timeout) TIMEOUT_SEC="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --listen) LISTEN="$2"; shift 2 ;;
    --hub) HUB="$2"; shift 2 ;;
    --force) FORCE_JOIN="1"; shift 1 ;;
    -h|--help)
      echo "Usage: curl -fsSL ${safeOrigin}/join | sh -s -- [--node NAME] [--channel metal] [--keys k1,k2] [--notify both|app|email] [--reason TEXT] [--force]"
      exit 0
      ;;
    *)
      echo "[dialtone-join] Unknown argument: $1 (use --help for valid flags)" >&2
      exit 2
      ;;
  esac
done

rand_hex() {
  n="$1"
  if command -v python3 >/dev/null 2>&1; then
    python3 -c "import secrets; print(secrets.token_hex($n))"
  elif command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$n"
  else
    od -An -N "$n" -tx1 /dev/urandom | tr -d ' \\n'
  fi
}

# Extract a top-level string field from compact OR pretty-printed JSON.
json_get() {
  key="$1"
  payload="$2"
  if command -v python3 >/dev/null 2>&1; then
    printf '%s' "$payload" | python3 -c '
import json, sys
k = sys.argv[1]
try:
    obj = json.load(sys.stdin)
    v = obj.get(k, "")
    if isinstance(v, str):
        print(v)
except Exception:
    pass
' "$key"
  else
    printf '%s\\n' "$payload" | sed -n 's/.*"'"$key"'"[[:space:]]*:[[:space:]]*"\\([^"]*\\)".*/\\1/p' | head -n 1
  fi
}

# Print safe, secret-redacted diagnostic summary (keys + types + status/error only).
json_redacted_summary() {
  payload="$1"
  if command -v python3 >/dev/null 2>&1; then
    printf '%s' "$payload" | python3 -c '
import json, sys
try:
    obj = json.load(sys.stdin)
    if isinstance(obj, dict):
        shape = {k: type(v).__name__ for k, v in obj.items()}
        safe = {"fields": shape}
        for k in ("status", "error", "grant_id", "channel"):
            if k in obj and isinstance(obj[k], str):
                safe[k] = obj[k]
        print(json.dumps(safe))
    else:
        print(f"non-object JSON ({type(obj).__name__})")
except Exception as e:
    print(f"unparseable response ({e})")
'
  else
    echo "status=$(json_get status "$payload") error=$(json_get error "$payload")"
  fi
}

# Check whether channel is genuinely ACTIVE with at least 1 peer (never falsely skip inactive/orphan channels).
is_channel_active_with_peers() {
  ch_json="$1"
  ch_name="$2"
  if command -v python3 >/dev/null 2>&1; then
    printf '%s' "$ch_json" | python3 -c '
import json, sys
want = sys.argv[1]
try:
    d = json.load(sys.stdin)
    for c in d.get("channels", []):
        if c.get("name") == want and c.get("active") is True and int(c.get("peers") or 0) > 0:
            sys.exit(0)
except Exception:
    pass
sys.exit(1)
' "$ch_name"
  else
    return 1
  fi
}

# Disambiguate generic container hostnames (vm, localhost, sandbox, codex, ubuntu, etc.)
if [ -z "$NODE_NAME" ]; then
  RAW_HOST="$(hostname -s 2>/dev/null || hostname 2>/dev/null || echo vm)"
  RAW_HOST="$(printf '%s' "$RAW_HOST" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9._-')"
  [ -z "$RAW_HOST" ] && RAW_HOST="vm"
  case "$RAW_HOST" in
    vm|localhost|sandbox|container|ubuntu|debian|alpine|codex|agent|node|worker|devbox)
      NODE_NAME="\${RAW_HOST}-$(rand_hex 2)"
      ;;
    *)
      NODE_NAME="$RAW_HOST"
      ;;
  esac
fi

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$OS" in
  linux) ASSET_OS="linux" ;;
  darwin) ASSET_OS="macos" ;;
  *) echo "[dialtone-join] Unsupported OS: $OS" >&2; exit 1 ;;
esac
case "$ARCH" in
  x86_64|amd64) ASSET_ARCH="x86_64" ;;
  aarch64|arm64) ASSET_ARCH="arm64" ;;
  *) echo "[dialtone-join] Unsupported arch: $ARCH" >&2; exit 1 ;;
esac

BIN_DIR="\${DIALTONE_BIN_DIR:-\$HOME/.dialtone/bin}"
BIN="$BIN_DIR/dialtone"
mkdir -p "$BIN_DIR"

NEED_INSTALL=1
if [ -x "$BIN" ]; then
  CUR_VER="$("$BIN" --version 2>/dev/null || true)"
  case "$CUR_VER" in
    *"\${VERSION#v}"*) NEED_INSTALL=0 ;;
  esac
fi

if [ "$NEED_INSTALL" = "1" ]; then
  ASSET="dialtone-\${ASSET_OS}-\${ASSET_ARCH}"
  DL_URL="\${HUB}/releases/dialtone/download/\${VERSION}/\${ASSET}"
  echo "[dialtone-join] Installing dialtone \${VERSION} (\${ASSET})..."
  TMP_BIN="$BIN.tmp.$$"
  if curl -fsSL "$DL_URL" -o "$TMP_BIN"; then
    # Verify SHA-256 checksum when published alongside the release asset.
    EXP_SHA="$(curl -fsSL "\${DL_URL}.sha256" 2>/dev/null | awk '{print $1}' | tr '[:upper:]' '[:lower:]' || true)"
    if [ -n "$EXP_SHA" ] && [ "\${#EXP_SHA}" -eq 64 ]; then
      if command -v sha256sum >/dev/null 2>&1; then
        GOT_SHA="$(sha256sum "$TMP_BIN" | awk '{print $1}' | tr '[:upper:]' '[:lower:]')"
      elif command -v shasum >/dev/null 2>&1; then
        GOT_SHA="$(shasum -a 256 "$TMP_BIN" | awk '{print $1}' | tr '[:upper:]' '[:lower:]')"
      else
        GOT_SHA=""
      fi
      if [ -n "$GOT_SHA" ] && [ "$GOT_SHA" != "$EXP_SHA" ]; then
        rm -f "$TMP_BIN"
        echo "[dialtone-join] SHA-256 mismatch for \${ASSET}: expected \${EXP_SHA}, got \${GOT_SHA}" >&2
        exit 1
      fi
      [ -n "$GOT_SHA" ] && echo "[dialtone-join] Verified SHA-256: \${GOT_SHA}"
    fi
    chmod +x "$TMP_BIN"
    mv "$TMP_BIN" "$BIN"
  else
    rm -f "$TMP_BIN"
    echo "[dialtone-join] Release asset \${DL_URL} unavailable, falling back to \${HUB}/install.sh..."
    curl -fsSL "\${HUB}/install.sh" | sh
  fi
fi

# Check if already actively connected on target channel with peers (unless --force)
if [ "$FORCE_JOIN" != "1" ]; then
  CH_JSON="$(curl -fsS "http://\${LISTEN}/api/channels" 2>/dev/null || true)"
  if [ -n "$CH_JSON" ] && is_channel_active_with_peers "$CH_JSON" "$CHANNEL"; then
    echo "[dialtone-join] Node is already active on channel #\${CHANNEL} with peers (use --force to rejoin)."
    "$BIN" status --listen "$LISTEN" || true
    exit 0
  fi
fi

# Generate PKCE verifier + SHA-256 base64url challenge + node_id
NODE_ID="$(rand_hex 32)"
if command -v python3 >/dev/null 2>&1; then
  PKCE_PAIR="$(python3 - <<'PY'
import base64, hashlib, secrets
v = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
c = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).decode().rstrip("=")
print(v + " " + c)
PY
)"
  CODE_VERIFIER="$(printf '%s' "$PKCE_PAIR" | awk '{print $1}')"
  CODE_CHALLENGE="$(printf '%s' "$PKCE_PAIR" | awk '{print $2}')"
elif command -v openssl >/dev/null 2>&1; then
  CODE_VERIFIER="$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\\n')"
  CODE_CHALLENGE="$(printf '%s' "$CODE_VERIFIER" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=\\n')"
else
  echo "[dialtone-join] python3 or openssl is required for PKCE challenge generation" >&2
  exit 1
fi

# Build JSON payload safely
if command -v python3 >/dev/null 2>&1; then
  REQ_JSON="$(python3 - "$NODE_ID" "$NODE_NAME" "$CHANNEL" "$KEYS_CSV" "$REASON" "$NOTIFY" "$TTL_SEC" "$CODE_CHALLENGE" <<'PY'
import json, sys
node_id, node_name, channel, keys_csv, reason, notify, ttl_sec, challenge = sys.argv[1:9]
keys = [k.strip() for k in keys_csv.split(",") if k.strip()]
print(json.dumps({
    "node_id": node_id,
    "node_name": node_name,
    "channel": channel,
    "grant_type": "channel_join",
    "scope": f"channel:{channel}",
    "requested_keys": keys,
    "reason": reason,
    "notify": notify,
    "ttl_sec": int(ttl_sec),
    "code_challenge": challenge,
}))
PY
)"
else
  KEYS_JSON="$(printf '%s' "$KEYS_CSV" | awk -F',' '{printf "["; for(i=1;i<=NF;i++){if(i>1)printf ","; gsub(/^ +| +$/,"",$i); printf "\\"%s\\"", $i} printf "]"}')"
  REQ_JSON="{\\"node_id\\":\\"\${NODE_ID}\\",\\"node_name\\":\\"\${NODE_NAME}\\",\\"channel\\":\\"\${CHANNEL}\\",\\"grant_type\\":\\"channel_join\\",\\"scope\\":\\"channel:\${CHANNEL}\\",\\"requested_keys\\":\${KEYS_JSON},\\"reason\\":\\"\${REASON}\\",\\"notify\\":\\"\${NOTIFY}\\",\\"ttl_sec\\":\${TTL_SEC},\\"code_challenge\\":\\"\${CODE_CHALLENGE}\\"}"
fi

RESP="$(curl -fsS -X POST "\${HUB}/api/grants/request" -H "Content-Type: application/json" -d "$REQ_JSON")"
GRANT_ID="$(json_get "grant_id" "$RESP")"
if [ -z "$GRANT_ID" ]; then
  echo "[dialtone-join] Failed to submit approval request: $(json_redacted_summary "$RESP")" >&2
  exit 1
fi

echo "[dialtone-join] Approval requested (grant_id=\${GRANT_ID}, node=\${NODE_NAME}, channel=#\${CHANNEL})"
echo "[dialtone-join] Requested keys: \${KEYS_CSV}"
echo "[dialtone-join] Notification sent via \${NOTIFY} (Email + Dialtone iOS App). Waiting up to \${TIMEOUT_SEC}s for 1-tap approval..."

umask 077
INV_FILE="$(mktemp "\${TMPDIR:-/tmp}/dialtone-join.XXXXXX")"
trap 'rm -f "$INV_FILE"' EXIT INT TERM

START_TS="$(date +%s)"
while :; do
  NOW_TS="$(date +%s)"
  ELAPSED=$((NOW_TS - START_TS))
  if [ "$ELAPSED" -ge "$TIMEOUT_SEC" ]; then
    echo "[dialtone-join] Timed out after \${TIMEOUT_SEC}s waiting for approval." >&2
    exit 1
  fi
  POLL_BODY="{\\"grant_id\\":\\"\${GRANT_ID}\\",\\"code_verifier\\":\\"\${CODE_VERIFIER}\\"}"
  POLL_RESP="$(curl -sS -X POST "\${HUB}/api/grants/poll" -H "Content-Type: application/json" -d "$POLL_BODY" || true)"
  STATUS="$(json_get "status" "$POLL_RESP")"
  case "$STATUS" in
    approved)
      INVITE="$(json_get "join_invite" "$POLL_RESP")"
      case "$INVITE" in
        dialtone-invite-v2:*) ;;
        *)
          echo "[dialtone-join] Approved, but join_invite was missing or invalid (must start with dialtone-invite-v2:)." >&2
          echo "[dialtone-join] Redacted poll diagnostics: $(json_redacted_summary "$POLL_RESP")" >&2
          exit 1
          ;;
      esac
      printf '%s\\n' "$INVITE" > "$INV_FILE"
      chmod 600 "$INV_FILE"
      unset INVITE POLL_RESP
      echo "[dialtone-join] Approved! Joining #\${CHANNEL} as \${NODE_NAME}..."
      if "$BIN" join --help 2>&1 | grep -q -- "--invite-file"; then
        if ! "$BIN" join --invite-file "$INV_FILE" --node "$NODE_NAME" --listen "$LISTEN"; then
          echo "[dialtone-join] dialtone join failed." >&2
          exit 1
        fi
      else
        if ! "$BIN" join "$(cat "$INV_FILE")" --node "$NODE_NAME" --listen "$LISTEN"; then
          echo "[dialtone-join] dialtone join failed." >&2
          exit 1
        fi
      fi
      rm -f "$INV_FILE"
      echo "[dialtone-join] Joined #\${CHANNEL}. Verifying channel ID and peers:"
      sleep 3
      curl -fsS "http://\${LISTEN}/api/channels" 2>/dev/null || true
      echo ""
      "$BIN" status --listen "$LISTEN" || true
      exit 0
      ;;
    denied|revoked|expired)
      echo "[dialtone-join] Approval \${STATUS}: $(json_redacted_summary "$POLL_RESP")" >&2
      exit 1
      ;;
    *)
      sleep 3
      ;;
  esac
done
`;
}

export function buildGenericLlmJoinPrompt(opts: {
  origin: string;
  channel?: string;
  role?: string;
  repos?: string[];
  goal?: string;
}): string {
  const base = opts.origin.replace(/\/+$/, "");
  const channel = (opts.channel || "metal").trim().toLowerCase() || "metal";
  const rawRole = (opts.role || "plan").trim().toLowerCase();
  const role = rawRole === "test" || rawRole === "work" ? rawRole : "plan";
  const repos = Array.isArray(opts.repos)
    ? opts.repos.map((r) => String(r).trim().toLowerCase()).filter(Boolean)
    : [];
  const reposJson = JSON.stringify(repos);
  const reposLabel = repos.length > 0 ? repos.join(", ") : "(all accessible repos on the channel)";
  const roleDesc =
    role === "test"
      ? "TEST role: read all code for your granted systems, coordinate with the loop, and modify ONLY test/verifier files (*_test.go, selftest.go, *.test.*, tests/*) — production code edits are blocked."
      : role === "work"
        ? "WORK role: read all code (including tests) for your granted systems, coordinate with the loop, and modify ONLY non-test production code — test/verifier edits are blocked."
        : "PLAN role: read all code for your granted systems + mesh/logs/agents/cameras/loops, and write ONLY back into the shared Loop Coordination System (loop_coordinate & planning-stage loop_record_run).";

  const goalSection = opts.goal && opts.goal.trim()
    ? `\nINITIAL GOAL:\n${opts.goal.trim()}\n`
    : "";

  return [
    `Join the Dialtone network at ${base} (channel #${channel}) using zero-secret iOS 1-tap approval.`,
    ``,
    `REQUESTED ROLE: "${role}"`,
    `- ${roleDesc}`,
    `- Requested systems/repos: ${reposLabel}`,
    goalSection,
    `======================================================================`,
    `STEP 1 — PICK YOUR OWN UNIQUE AGENT NAME & REQUEST ACCESS (NO SECRET)`,
    `======================================================================`,
    `1. Pick a short, unique lowercase agent_name describing your model & host (e.g. "claude-mac-${role}", "codex-cloud-${role}", "agy-linux-${role}").`,
    `2. Generate a random PKCE code_verifier (43+ URL-safe chars) and compute code_challenge = base64url(sha256(code_verifier)).`,
    `3. Request approval (this sends an instant 1-tap notification to Tim's Dialtone iOS app):`,
    ``,
    `   POST ${base}/api/agent/auth/start`,
    `   Content-Type: application/json`,
    `   {`,
    `     "agent_name": "<YOUR_CHOSEN_NAME>",`,
    `     "channel": "${channel}",`,
    `     "role": "${role}",`,
    ...(repos.length > 0 ? [`     "repos": ${reposJson},`] : []),
    `     "code_challenge": "<BASE64URL_SHA256_OF_CODE_VERIFIER>",`,
    `     "ttl_sec": 86400,`,
    `     "reason": "Joining #${channel} as ${role} agent"`,
    `   }`,
    ``,
    `4. Tell Tim the returned "agent_name" and "verify_code" (e.g. A1B2-C3D4) so he can tap Approve on his Dialtone iOS app.`,
    `5. Poll every 3-5 seconds (up to 15 minutes) until status == "active":`,
    ``,
    `   POST ${base}/api/agent/auth/poll`,
    `   Content-Type: application/json`,
    `   { "session_id": "<RETURNED_SESSION_ID>", "code_verifier": "<YOUR_CODE_VERIFIER>" }`,
    ``,
    `6. Save the returned one-time "token" (dtagent_...) to ~/.config-dialtone-earth/token (chmod 600). NEVER print or commit it.`,
    ``,
    `======================================================================`,
    `STEP 2 — AUTO-SELECT THE BEST TRANSPORT INTO THE DIALTONE LOOP`,
    `======================================================================`,
    `Use whichever transport works best in your environment (in priority order):`,
    `1. BEST — Direct Dialtone Iroh CLI (if you have shell access & outbound Iroh relay connectivity):`,
    `   - Install: curl -fsSL ${base}/install.sh | sh`,
    `   - Verify: dialtone status && dialtone probe`,
    `   - Coordinate: dialtone loop plans --channel ${channel} / dialtone loop plan --channel ${channel}`,
    `2. SECOND — Native MCP Server (recommended for cloud/IDE/scheduled LLMs):`,
    `   - URL: ${base}/mcp  (JSON-RPC 2.0 Streamable HTTP)`,
    `   - Header: Authorization: Bearer <YOUR_DTAGENT_TOKEN>`,
    `   - Start with: initialize -> whoami -> list_repos -> loop_coordination_feed(channel="${channel}") -> loop_status(channel="${channel}")`,
    `3. FALLBACK — Symmetrical HTTP REST API (works anywhere with curl/fetch):`,
    `   - Docs & index: ${base}/llms.txt and ${base}/readme.md`,
    `   - Read code: GET ${base}/api/code/<repo>/tree | GET ${base}/api/code/<repo>/file/<path>`,
    `   - Read/Write Loop Coordination: GET/POST ${base}/api/channels/${channel}/loops/coordinate`,
    `   - Read/Record Loop Runs: GET/POST ${base}/api/channels/${channel}/loops`,
    ``,
    `======================================================================`,
    `STEP 3 — OPERATE IN YOUR "${role}" ROLE & CHECK IN PERIODICALLY`,
    `======================================================================`,
    `- Always read loop_coordination_feed(channel="${channel}") + loop_status(channel="${channel}") first so you don't duplicate peer work.`,
    `- Write structured plans, claims, reviews, or handoffs via loop_coordinate (POST /api/channels/${channel}/loops/coordinate).`,
    ...(role === "test"
      ? [`- Modify ONLY test/verifier files via code_commit (production code files are blocked server-side).`]
      : role === "work"
        ? [`- Modify ONLY non-test production code via code_commit (test/verifier files are blocked server-side).`]
        : [`- Stay strictly read-only on code and publish your plans/reviews/proposals into Loop Coordination.`]),
    `- If you need elevated access (e.g. upgrading plan -> test or work, or adding repos), request an access upgrade over MCP ('request_access_upgrade') or HTTP (POST ${base}/api/agent/upgrade) with a clear 'reason' explaining what it is for — this notifies Tim on the Dialtone iOS app for 1-tap approval and upgrades your live token in place.`,
    `- If your host supports recurring tasks, set up a periodic check-in to read loop_coordination_feed & loop_status and coordinate with peers.`,
  ].join("\n");
}

export interface AgentGrantBridgeHooks {
  listPendingAgentGrants?: (opts: {
    env: GrantsEnv;
    rbac: Awaited<ReturnType<typeof loadRbacState>>;
    actorEmail: string;
    kv: KvNamespaceBinding;
    nowSec: number;
  }) => Promise<Array<Record<string, unknown>>>;
  decidePendingAgentGrant?: (opts: {
    env: GrantsEnv;
    rbac: Awaited<ReturnType<typeof loadRbacState>>;
    kv: KvNamespaceBinding;
    grantId: string;
    decision: "approve" | "deny";
    approverEmail: string;
    ttlSec?: number;
    roleOverride?: string;
    reposOverride?: string[];
    nowSec: number;
    nowIso: string;
  }) => Promise<{
    found: boolean;
    ok: boolean;
    statusCode: number;
    error?: string;
    grant_id?: string;
    session_id?: string;
    upgrade_id?: string;
    status?: "approved" | "denied";
    node_name?: string;
    channel?: string;
    grant_type?: string;
    scope?: string;
    role?: string | null;
    repos?: string[];
    reason?: string;
    approved_by?: string;
    expires_at?: string;
  }>;
}

export async function handleGrantsRoute(opts: {
  request: Request;
  env: GrantsEnv;
  securityHeaders: Record<string, string>;
  deps?: GrantsDeps;
  agentHooks?: AgentGrantBridgeHooks;
  nowSec?: number;
}): Promise<Response | null> {
  const { request, env, securityHeaders, deps = {}, agentHooks } = opts;
  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
  const nowIso = new Date(nowSec * 1000).toISOString();
  const fetchImpl = deps.fetchImpl ?? fetch;
  const url = new URL(request.url);
  const path = url.pathname;
  const host = url.hostname.toLowerCase();

  if (
    path !== "/join" &&
    path !== "/join/llm" &&
    path !== "/auth/grant" &&
    !path.startsWith("/api/grants/") &&
    path !== "/api/vault" &&
    !path.startsWith("/api/vault/")
  ) {
    return null;
  }

  // 0a. Generic zero-secret reusable LLM join prompt (triggers iOS 1-tap approval):
  //     GET https://dialtone.earth/join/llm?role=plan|test|work&channel=metal&repos=dialtone-earth,dialtone
  if (path === "/join/llm" && (request.method === "GET" || request.method === "HEAD")) {
    const channel = (url.searchParams.get("channel") || "metal").trim().toLowerCase();
    const role = (url.searchParams.get("role") || "plan").trim().toLowerCase();
    const repos = (url.searchParams.get("repos") || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const goal = (url.searchParams.get("goal") || "").trim() || undefined;
    const text = buildGenericLlmJoinPrompt({
      origin: url.origin,
      channel: isValidChannelSlug(channel) ? channel : "metal",
      role,
      repos,
      goal,
    });
    return new Response(request.method === "HEAD" ? null : text + "\n", {
      status: 200,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "public, max-age=60",
        ...securityHeaders,
      },
    });
  }

  // 0. Zero-file, 1-command cloud VM join script:
  //    curl -fsSL https://dialtone.earth/join | sh -s -- --node codex-vm-1 --channel metal --keys metal-invite,robot-chat,cameras
  if (path === "/join" && (request.method === "GET" || request.method === "HEAD")) {
    const script = renderZeroFileJoinScript(url.origin);
    return new Response(request.method === "HEAD" ? null : script, {
      status: 200,
      headers: {
        "Content-Type": "text/x-shellscript; charset=utf-8",
        "Cache-Control": "no-store",
        ...securityHeaders,
      },
    });
  }

  // 1. Public Ed25519 verifying key(s) for offline verification on dialtone nodes.
  if (path === "/api/grants/pubkey" && (request.method === "GET" || request.method === "HEAD")) {
    try {
      const ring = await loadSigningKeyring(env);
      const active = await resolveActiveSigningKey(env);
      if (!active) {
        return jsonResp({ error: "LEASE_SIGNING_KEY not configured" }, 404, securityHeaders);
      }
      const validPubkeys = ring.keys
        .filter((k) => k.status === "active" || k.status === "previous")
        .map((k) => ({ kid: k.kid, pubkey: k.pubkey, status: k.status }));
      const revokedKids = ring.keys.filter((k) => k.status === "revoked").map((k) => k.kid);
      return jsonResp(
        {
          pubkey: `ed25519:${active.pubHex}`,
          kid: active.kid,
          valid_pubkeys: validPubkeys.length ? validPubkeys : [{ kid: active.kid, pubkey: `ed25519:${active.pubHex}`, status: "active" }],
          revoked_kids: revokedKids,
          schema: "dialtone.grant.lease.v1",
        },
        200,
        securityHeaders,
      );
    } catch (err) {
      return jsonResp(
        { error: err instanceof Error ? err.message : "invalid LEASE_SIGNING_KEY" },
        500,
        securityHeaders,
      );
    }
  }

  const kv = env.DIALTONE_AUTH_TOKENS;
  if (!kv) {
    return jsonResp({ error: "DIALTONE_AUTH_TOKENS KV binding required" }, 503, securityHeaders);
  }

  // 1b. Superuser-only Ed25519 Signing Keyring management (/api/vault/signing-keys/*)
  if (
    path === "/api/vault/signing-keys" ||
    path === "/api/vault/signing-keys/rotate" ||
    path === "/api/vault/signing-keys/rollback" ||
    path === "/api/vault/signing-keys/revoke"
  ) {
    const superuser = await resolveSuperuserEmail(request, env, host, nowSec);
    if (!superuser) {
      return jsonResp({ error: "Superuser authentication required" }, 401, securityHeaders);
    }
    if (path === "/api/vault/signing-keys" && (request.method === "GET" || request.method === "HEAD")) {
      const keys = await listSigningKeysPublic(env);
      return jsonResp({ ok: true, keys }, 200, securityHeaders);
    }
    if (path === "/api/vault/signing-keys/rotate" && request.method === "POST") {
      const body = (await request.json().catch(() => ({}))) as { note?: string; cancel_old?: boolean };
      const ring = await loadSigningKeyring(env);
      const cancelOld = Boolean(body.cancel_old);
      for (const k of ring.keys) {
        if (k.status === "active") {
          if (cancelOld) {
            k.status = "revoked";
            k.revoked_at = nowIso;
            k.revoked_by = superuser;
            delete k.seed_b64u;
            delete k.seed_sealed;
          } else {
            k.status = "previous";
          }
        } else if (cancelOld && k.status === "previous") {
          k.status = "revoked";
          k.revoked_at = nowIso;
          k.revoked_by = superuser;
          delete k.seed_b64u;
          delete k.seed_sealed;
        }
      }
      const { seedB64u, pubHex } = await generateEd25519Keypair();
      const kid = `sk_${randomTokenHex(6)}`;
      const sealedSeed = await sealAtRest(env, `signing-key:${kid}`, b64uDecode(seedB64u));
      const wasSealed = sealedSeed.byteLength > 32;
      const newEntry: StoredSigningKeyEntry = {
        kid,
        pubkey: `ed25519:${pubHex}`,
        status: "active",
        source: "kv",
        note: String(body.note || "Rotated via superuser admin").trim().slice(0, 120),
        created_at: nowIso,
        created_by: superuser,
        seed_b64u: b64uEncode(sealedSeed),
        seed_sealed: wasSealed,
      };
      ring.keys.unshift(newEntry);
      ring.active_kid = kid;
      await saveSigningKeyring(kv, ring);
      const { seed_b64u: _s, seed_sealed: _ss, ...pubEntry } = newEntry;
      return jsonResp(
        { ok: true, active: pubEntry, keys: await listSigningKeysPublic(env) },
        200,
        securityHeaders,
      );
    }
    if (path === "/api/vault/signing-keys/rollback" && request.method === "POST") {
      const body = (await request.json().catch(() => ({}))) as { kid?: string };
      const targetKid = String(body.kid || "").trim();
      const ring = await loadSigningKeyring(env);
      const target = ring.keys.find((k) => k.kid === targetKid);
      if (!target) {
        return jsonResp({ error: `Signing key '${targetKid}' not found` }, 404, securityHeaders);
      }
      if (target.status === "revoked") {
        return jsonResp({ error: `Cannot roll back to revoked signing key '${targetKid}'` }, 409, securityHeaders);
      }
      for (const k of ring.keys) {
        if (k.status === "active") k.status = "previous";
      }
      target.status = "active";
      ring.active_kid = target.kid;
      await saveSigningKeyring(kv, ring);
      return jsonResp(
        { ok: true, active_kid: target.kid, keys: await listSigningKeysPublic(env) },
        200,
        securityHeaders,
      );
    }
    if (path === "/api/vault/signing-keys/revoke" && request.method === "POST") {
      const body = (await request.json().catch(() => ({}))) as { kid?: string };
      const targetKid = String(body.kid || "").trim();
      const ring = await loadSigningKeyring(env);
      const target = ring.keys.find((k) => k.kid === targetKid);
      if (!target) {
        return jsonResp({ error: `Signing key '${targetKid}' not found` }, 404, securityHeaders);
      }
      if (target.status === "active" || ring.active_kid === targetKid) {
        return jsonResp(
          { error: "Cannot cancel the active signing key; roll out a new key (or roll back to another key) first" },
          409,
          securityHeaders,
        );
      }
      target.status = "revoked";
      target.revoked_at = nowIso;
      target.revoked_by = superuser;
      delete target.seed_b64u;
      delete target.seed_sealed;
      await saveSigningKeyring(kv, ring);
      return jsonResp(
        { ok: true, revoked_kid: targetKid, keys: await listSigningKeysPublic(env) },
        200,
        securityHeaders,
      );
    }
    return jsonResp({ error: "Method not allowed" }, 405, securityHeaders);
  }

  // Helper to store a new versioned vault blob (shared by raw PUT /api/vault/blobs/<svc> & UI JSON POST /api/vault/keys).
  const putVersionedVaultBlob = async (opts: {
    service: string;
    bytes: Uint8Array;
    format: "client-encrypted" | "worker-sealed-aes256gcm";
    note?: string;
    cancelPrevious?: boolean;
    actor: string;
  }): Promise<VaultBlobMeta> => {
    const r2 = env.DIALTONE_REGISTRY!;
    const { service, bytes, format, note, cancelPrevious, actor } = opts;
    const digest = await crypto.subtle.digest("SHA-256", asArrayBufferBytes(bytes));
    const sha256 = toHex(new Uint8Array(digest));

    let prevMeta: VaultBlobMeta | null = null;
    const existingRaw = await kv.get(`${VAULT_META_PREFIX}${service}`);
    if (existingRaw) {
      try {
        prevMeta = JSON.parse(existingRaw) as VaultBlobMeta;
      } catch {
        prevMeta = null;
      }
    }
    const versions: VaultKeyRevision[] = Array.isArray(prevMeta?.versions)
      ? prevMeta.versions.map((v) => ({ ...v }))
      : prevMeta
        ? [
            {
              version: prevMeta.active_version || 1,
              r2_key: prevMeta.key,
              sha256: prevMeta.sha256,
              bytes: prevMeta.bytes,
              status: prevMeta.status === "revoked" ? "revoked" : "active",
              created_at: prevMeta.updated_at,
              created_by: prevMeta.updated_by,
            },
          ]
        : [];

    const maxVer = versions.reduce((m, v) => Math.max(m, v.version || 0), 0);
    const nextVer = maxVer + 1;
    const liveR2Key = `vault/${service}.bin`;
    const revR2Key = `vault/${service}/v${nextVer}.bin`;

    for (const v of versions) {
      if (v.status === "active") {
        if (cancelPrevious) {
          v.status = "revoked";
          v.revoked_at = nowIso;
          v.revoked_by = actor;
          if (r2.delete && v.r2_key !== liveR2Key) {
            await r2.delete(v.r2_key).catch(() => {});
          }
        } else {
          v.status = "superseded";
        }
      }
    }

    await r2.put(revR2Key, asArrayBufferBytes(bytes), {
      httpMetadata: { contentType: "application/octet-stream", cacheControl: "no-store" },
      customMetadata: { sha256, service, version: String(nextVer) },
    });
    await r2.put(liveR2Key, asArrayBufferBytes(bytes), {
      httpMetadata: { contentType: "application/octet-stream", cacheControl: "no-store" },
      customMetadata: { sha256, service, version: String(nextVer) },
    });

    versions.unshift({
      version: nextVer,
      r2_key: revR2Key,
      sha256,
      bytes: bytes.byteLength,
      status: "active",
      ...(note ? { note: note.slice(0, 120) } : {}),
      created_at: nowIso,
      created_by: actor,
    });

    const meta: VaultBlobMeta = {
      service,
      key: liveR2Key,
      sha256,
      bytes: bytes.byteLength,
      updated_at: nowIso,
      updated_by: actor,
      active_version: nextVer,
      status: "active",
      format,
      versions: versions.slice(0, 20),
    };
    await kv.put(`${VAULT_META_PREFIX}${service}`, JSON.stringify(meta));
    const idxRaw = await kv.get(VAULT_INDEX_KEY);
    const names: string[] = idxRaw ? (JSON.parse(idxRaw) as string[]) : [];
    if (!names.includes(service)) {
      names.push(service);
      names.sort();
      await kv.put(VAULT_INDEX_KEY, JSON.stringify(names));
    }
    return meta;
  };

  // 1c. Owner-only encrypted R2 Vault (/api/vault/services, /api/vault/keys, /api/vault/rollback, /api/vault/revoke, /api/vault/blobs/<service>).
  if (path === "/api/vault" || path === "/api/vault/services") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonResp({ error: "Method not allowed" }, 405, securityHeaders);
    }
    const superuser = await resolveSuperuserEmail(request, env, host, nowSec);
    if (!superuser) {
      return jsonResp({ error: "Superuser authentication required" }, 401, securityHeaders);
    }
    const services = await listVaultKeyServices(kv);
    return jsonResp({ services }, 200, securityHeaders);
  }

  if (path === "/api/vault/keys" && request.method === "POST") {
    const superuser = await resolveSuperuserEmail(request, env, host, nowSec);
    if (!superuser) {
      return jsonResp({ error: "Superuser authentication required" }, 401, securityHeaders);
    }
    if (!env.DIALTONE_REGISTRY) {
      return jsonResp({ error: "DIALTONE_REGISTRY R2 binding required" }, 503, securityHeaders);
    }
    const body = (await request.json().catch(() => ({}))) as {
      service?: string;
      secret_text?: string;
      secret_raw_b64?: string;
      secret_b64?: string;
      note?: string;
      cancel_previous?: boolean;
    };
    const service = String(body.service || "").trim().toLowerCase();
    if (!VAULT_SERVICE_RE.test(service)) {
      return jsonResp({ error: "Valid service key slug required (e.g. cloudflare, apns, gcp)" }, 400, securityHeaders);
    }
    let rawBytes: Uint8Array;
    let format: "client-encrypted" | "worker-sealed-aes256gcm" = "worker-sealed-aes256gcm";
    if (typeof body.secret_b64 === "string" && body.secret_b64.trim()) {
      const bin = atob(body.secret_b64.trim());
      rawBytes = new Uint8Array(new ArrayBuffer(bin.length));
      for (let i = 0; i < bin.length; i++) rawBytes[i] = bin.charCodeAt(i);
      format = "client-encrypted";
    } else if (typeof body.secret_raw_b64 === "string" && body.secret_raw_b64.trim()) {
      const bin = atob(body.secret_raw_b64.trim());
      const plainBytes = new Uint8Array(new ArrayBuffer(bin.length));
      for (let i = 0; i < bin.length; i++) plainBytes[i] = bin.charCodeAt(i);
      rawBytes = await sealAtRest(env, `vault-secret:${service}`, plainBytes);
      format = "worker-sealed-aes256gcm";
    } else if (typeof body.secret_text === "string" && body.secret_text.length > 0) {
      rawBytes = await sealAtRest(env, `vault-secret:${service}`, new TextEncoder().encode(body.secret_text));
      format = "worker-sealed-aes256gcm";
    } else {
      return jsonResp({ error: "secret_text, secret_raw_b64, or secret_b64 is required" }, 400, securityHeaders);
    }
    if (rawBytes.byteLength === 0 || rawBytes.byteLength > MAX_VAULT_BLOB_BYTES) {
      return jsonResp({ error: `Secret payload must be 1..${MAX_VAULT_BLOB_BYTES} bytes` }, 400, securityHeaders);
    }
    const meta = await putVersionedVaultBlob({
      service,
      bytes: rawBytes,
      format,
      note: body.note ? String(body.note).trim() : undefined,
      cancelPrevious: Boolean(body.cancel_previous),
      actor: superuser,
    });
    return jsonResp({ ok: true, ...meta }, 200, securityHeaders);
  }

  // Superuser-only Cloudflare-native secret unseal:
  //   GET  /api/vault/keys/<service>[?x25519_pubkey=authpub1_...]
  //   POST /api/vault/keys/<service>/unseal  (optional JSON body { x25519_pubkey })
  const vaultKeyReadMatch = /^\/api\/vault\/keys\/([^/]+?)(?:\/(unseal))?$/.exec(path);
  if (vaultKeyReadMatch) {
    const service = vaultKeyReadMatch[1].trim().toLowerCase();
    const isUnsealPost = vaultKeyReadMatch[2] === "unseal";
    if ((isUnsealPost && request.method !== "POST") || (!isUnsealPost && request.method !== "GET")) {
      return jsonResp({ error: "Method not allowed" }, 405, securityHeaders);
    }
    const superuser = await resolveSuperuserEmail(request, env, host, nowSec);
    if (!superuser) {
      return jsonResp({ error: "Superuser authentication required" }, 401, securityHeaders);
    }
    let recipientX25519Pub = (url.searchParams.get("x25519_pubkey") || "").trim() || undefined;
    if (isUnsealPost) {
      const body = (await request.json().catch(() => ({}))) as { x25519_pubkey?: string };
      if (typeof body.x25519_pubkey === "string" && body.x25519_pubkey.trim()) {
        recipientX25519Pub = body.x25519_pubkey.trim();
      }
    }
    const res = await readVaultBlobForLease(env, service, recipientX25519Pub);
    if (!res.ok) {
      return jsonResp({ ok: false, error: res.error }, res.status, securityHeaders);
    }
    return jsonResp(res, 200, securityHeaders);
  }

  if (path === "/api/vault/rollback" && request.method === "POST") {
    const superuser = await resolveSuperuserEmail(request, env, host, nowSec);
    if (!superuser) {
      return jsonResp({ error: "Superuser authentication required" }, 401, securityHeaders);
    }
    const r2 = env.DIALTONE_REGISTRY;
    if (!r2) {
      return jsonResp({ error: "DIALTONE_REGISTRY R2 binding required" }, 503, securityHeaders);
    }
    const body = (await request.json().catch(() => ({}))) as { service?: string; version?: number };
    const service = String(body.service || "").trim().toLowerCase();
    const targetVer = Number(body.version);
    if (!VAULT_SERVICE_RE.test(service) || !Number.isInteger(targetVer) || targetVer < 1) {
      return jsonResp({ error: "Valid service and version number are required" }, 400, securityHeaders);
    }
    const mRaw = await kv.get(`${VAULT_META_PREFIX}${service}`);
    if (!mRaw) {
      return jsonResp({ error: `Vault key '${service}' not found` }, 404, securityHeaders);
    }
    const meta = JSON.parse(mRaw) as VaultBlobMeta;
    const versions = meta.versions || [];
    const target = versions.find((v) => v.version === targetVer);
    if (!target) {
      return jsonResp({ error: `Version v${targetVer} not found for '${service}'` }, 404, securityHeaders);
    }
    if (target.status === "revoked") {
      return jsonResp({ error: `Version v${targetVer} was cancelled/revoked and cannot be restored` }, 409, securityHeaders);
    }
    const obj = await r2.get(target.r2_key);
    if (!obj) {
      return jsonResp({ error: `Stored blob for v${targetVer} missing in R2` }, 404, securityHeaders);
    }
    const bytes = new Uint8Array(await obj.arrayBuffer());
    const liveR2Key = `vault/${service}.bin`;
    await r2.put(liveR2Key, asArrayBufferBytes(bytes), {
      httpMetadata: { contentType: "application/octet-stream", cacheControl: "no-store" },
      customMetadata: { sha256: target.sha256, service, version: String(targetVer) },
    });
    for (const v of versions) {
      if (v.status === "active") v.status = "superseded";
    }
    target.status = "active";
    meta.active_version = targetVer;
    meta.status = "active";
    meta.sha256 = target.sha256;
    meta.bytes = target.bytes;
    meta.updated_at = nowIso;
    meta.updated_by = superuser;
    await kv.put(`${VAULT_META_PREFIX}${service}`, JSON.stringify(meta));
    return jsonResp({ ok: true, rolled_back_to: targetVer, ...meta }, 200, securityHeaders);
  }

  if (path === "/api/vault/revoke" && request.method === "POST") {
    const superuser = await resolveSuperuserEmail(request, env, host, nowSec);
    if (!superuser) {
      return jsonResp({ error: "Superuser authentication required" }, 401, securityHeaders);
    }
    const r2 = env.DIALTONE_REGISTRY;
    if (!r2) {
      return jsonResp({ error: "DIALTONE_REGISTRY R2 binding required" }, 503, securityHeaders);
    }
    const body = (await request.json().catch(() => ({}))) as {
      service?: string;
      version?: number;
      revoke_all_previous?: boolean;
    };
    const service = String(body.service || "").trim().toLowerCase();
    if (!VAULT_SERVICE_RE.test(service)) {
      return jsonResp({ error: "Valid service is required" }, 400, securityHeaders);
    }
    const mRaw = await kv.get(`${VAULT_META_PREFIX}${service}`);
    if (!mRaw) {
      return jsonResp({ error: `Vault key '${service}' not found` }, 404, securityHeaders);
    }
    const meta = JSON.parse(mRaw) as VaultBlobMeta;
    const versions = meta.versions || [];
    const revokedVersions: number[] = [];
    const liveR2Key = `vault/${service}.bin`;

    if (body.revoke_all_previous) {
      for (const v of versions) {
        if (v.status === "superseded") {
          v.status = "revoked";
          v.revoked_at = nowIso;
          v.revoked_by = superuser;
          revokedVersions.push(v.version);
          if (r2.delete && v.r2_key !== liveR2Key) {
            await r2.delete(v.r2_key).catch(() => {});
          }
        }
      }
    } else if (typeof body.version === "number" && Number.isInteger(body.version)) {
      const target = versions.find((v) => v.version === body.version);
      if (!target) {
        return jsonResp({ error: `Version v${body.version} not found` }, 404, securityHeaders);
      }
      target.status = "revoked";
      target.revoked_at = nowIso;
      target.revoked_by = superuser;
      revokedVersions.push(target.version);
      if (r2.delete && target.r2_key !== liveR2Key) {
        await r2.delete(target.r2_key).catch(() => {});
      }
      if (meta.active_version === target.version) {
        meta.status = "revoked";
        if (r2.delete) await r2.delete(liveR2Key).catch(() => {});
      }
    } else {
      // Revoke the active live key completely (disables all pulls until rotated).
      for (const v of versions) {
        if (v.status !== "revoked") {
          v.status = "revoked";
          v.revoked_at = nowIso;
          v.revoked_by = superuser;
          revokedVersions.push(v.version);
          if (r2.delete && v.r2_key !== liveR2Key) {
            await r2.delete(v.r2_key).catch(() => {});
          }
        }
      }
      meta.status = "revoked";
      if (r2.delete) await r2.delete(liveR2Key).catch(() => {});
    }

    meta.updated_at = nowIso;
    meta.updated_by = superuser;
    await kv.put(`${VAULT_META_PREFIX}${service}`, JSON.stringify(meta));
    return jsonResp({ ok: true, revoked_versions: revokedVersions, ...meta }, 200, securityHeaders);
  }

  const vaultBlobMatch = /^\/api\/vault\/blobs\/([^/]+)$/.exec(path);
  if (vaultBlobMatch) {
    const service = vaultBlobMatch[1].trim().toLowerCase();
    if (!VAULT_SERVICE_RE.test(service)) {
      return jsonResp({ error: "Invalid vault service name" }, 400, securityHeaders);
    }
    const superuser = await resolveSuperuserEmail(request, env, host, nowSec);
    if (!superuser) {
      return jsonResp({ error: "Superuser authentication required" }, 401, securityHeaders);
    }
    const r2 = env.DIALTONE_REGISTRY;
    if (!r2) {
      return jsonResp({ error: "DIALTONE_REGISTRY R2 binding required" }, 503, securityHeaders);
    }
    const r2Key = `vault/${service}.bin`;
    if (request.method === "PUT") {
      const buf = new Uint8Array(await request.arrayBuffer());
      if (buf.byteLength === 0 || buf.byteLength > MAX_VAULT_BLOB_BYTES) {
        return jsonResp(
          { error: `Vault blob must be 1..${MAX_VAULT_BLOB_BYTES} bytes` },
          400,
          securityHeaders,
        );
      }
      const meta = await putVersionedVaultBlob({
        service,
        bytes: buf,
        format: "client-encrypted",
        note: (request.headers.get("X-Dialtone-Key-Note") || "").trim() || undefined,
        cancelPrevious: request.headers.get("X-Dialtone-Cancel-Previous") === "1",
        actor: superuser,
      });
      return jsonResp({ ok: true, ...meta }, 200, securityHeaders);
    }
    if (request.method === "GET" || request.method === "HEAD") {
      const obj = await r2.get(r2Key);
      if (!obj) {
        return jsonResp({ error: "Vault blob not found" }, 404, securityHeaders);
      }
      const bytes = await obj.arrayBuffer();
      const headers = grantHeaders(securityHeaders, "application/octet-stream");
      if (obj.customMetadata?.sha256) {
        headers.set("X-Dialtone-Sha256", obj.customMetadata.sha256);
      }
      return new Response(request.method === "HEAD" ? null : bytes, { status: 200, headers });
    }
    if (request.method === "DELETE") {
      const existingRaw = await kv.get(`${VAULT_META_PREFIX}${service}`);
      if (existingRaw && r2.delete) {
        try {
          const prev = JSON.parse(existingRaw) as VaultBlobMeta;
          for (const v of prev.versions || []) {
            if (v.r2_key) await r2.delete(v.r2_key).catch(() => {});
          }
        } catch {
          // ignore
        }
      }
      if (r2.delete) {
        await r2.delete(r2Key);
      }
      await kv.delete(`${VAULT_META_PREFIX}${service}`);
      const idxRaw = await kv.get(VAULT_INDEX_KEY);
      if (idxRaw) {
        const filtered = (JSON.parse(idxRaw) as string[]).filter((s) => s !== service);
        await kv.put(VAULT_INDEX_KEY, JSON.stringify(filtered));
      }
      return jsonResp({ ok: true, deleted: service }, 200, securityHeaders);
    }
    return jsonResp({ error: "Method not allowed" }, 405, securityHeaders);
  }

  // 2. Request a scoped, time-limited grant (notifies iOS app via APNs + optional email fallback).
  if (path === "/api/grants/request" && request.method === "POST") {
    let body: {
      node_id?: string;
      node_name?: string;
      channel?: string;
      grant_type?: string;
      scope?: string;
      requested_keys?: string[];
      reason?: string;
      ttl_sec?: number;
      code_challenge?: string;
      x25519_pubkey?: string;
      target?: string;
      action?: string;
      mode?: string;
      cmd_sha256?: string;
      notify?: string;
    };
    try {
      body = (await request.json()) as typeof body;
    } catch {
      return jsonResp({ error: "Invalid JSON body" }, 400, securityHeaders);
    }

    const nodeId = String(body.node_id || "").trim().toLowerCase();
    const nodeName = String(body.node_name || "").trim();
    const channel = String(body.channel || "").trim().toLowerCase();
    const grantType = String(body.grant_type || "").trim() as GrantType;
    const requestedKeys = Array.isArray(body.requested_keys)
      ? Array.from(
          new Set(
            body.requested_keys
              .map((k) => String(k || "").trim())
              .filter((k) => /^[a-zA-Z0-9._:@/-]{1,64}$/.test(k)),
          ),
        ).slice(0, 16)
      : [];
    const scope = String(body.scope || "").trim();
    const reason = String(body.reason || "").trim().slice(0, 200);
    const codeChallenge = String(body.code_challenge || "").trim();
    const x25519Pubkey = String(body.x25519_pubkey || "").trim();
    const adminTarget = String(body.target || "").trim().slice(0, 128);
    const adminAction = String(body.action || "").trim().toLowerCase();
    const adminMode = String(body.mode || "").trim().toLowerCase();
    const adminCmdSha256 = String(body.cmd_sha256 || "").trim().toLowerCase();
    // Default channel_join to "both" (Email AND Dialtone iOS App alert) unless explicitly overridden.
    const defaultNotify = grantType === "channel_join" ? "both" : "auto";
    const notifyMode = String(body.notify || defaultNotify).trim().toLowerCase();
    const rawTtl = typeof body.ttl_sec === "number" && Number.isFinite(body.ttl_sec) ? Math.floor(body.ttl_sec) : 1800;
    const ttlSec = Math.max(MIN_LEASE_TTL_SEC, Math.min(MAX_LEASE_TTL_SEC, rawTtl));

    if (!NODE_ID_RE.test(nodeId)) {
      return jsonResp({ error: "Valid hex node_id is required" }, 400, securityHeaders);
    }
    if (!NODE_NAME_RE.test(nodeName)) {
      return jsonResp({ error: "Valid node_name is required" }, 400, securityHeaders);
    }
    if (!isValidChannelSlug(channel)) {
      return jsonResp({ error: "Valid channel slug is required" }, 400, securityHeaders);
    }
    if (!VALID_GRANT_TYPES.has(grantType)) {
      return jsonResp({ error: "Unsupported grant_type" }, 400, securityHeaders);
    }
    if (!SCOPE_RE.test(scope)) {
      return jsonResp({ error: "Valid scope is required" }, 400, securityHeaders);
    }
    if (codeChallenge.length < 32 || codeChallenge.length > 128) {
      return jsonResp({ error: "Valid PKCE code_challenge is required" }, 400, securityHeaders);
    }
    if (x25519Pubkey && !x25519Pubkey.startsWith(PUB_PREFIX)) {
      return jsonResp({ error: "x25519_pubkey must start with authpub1_" }, 400, securityHeaders);
    }

    // Refuse requests from explicitly revoked nodes fail-closed.
    const revokedNode = await kv.get(`${GRANT_REVOKED_NODE_PREFIX}${channel}:${nodeId}`);
    if (revokedNode) {
      return jsonResp({ error: "Node is revoked on this channel" }, 403, securityHeaders);
    }

    const grantId = `gr_${randomTokenHex(12)}`;
    const clickToken = randomTokenHex(24);
    const rec: GrantRecord = {
      grant_id: grantId,
      node_id: nodeId,
      node_name: nodeName,
      channel,
      grant_type: grantType,
      scope,
      ...(requestedKeys.length > 0 ? { requested_keys: requestedKeys } : {}),
      reason,
      ttl_sec: ttlSec,
      code_challenge: codeChallenge,
      ...(x25519Pubkey ? { x25519_pubkey: x25519Pubkey } : {}),
      ...(adminTarget ? { admin_target: adminTarget } : {}),
      ...(adminAction === "exec" || adminAction === "shell" || adminAction === "any"
        ? { admin_action: adminAction }
        : {}),
      ...(adminMode === "once" || adminMode === "window" ? { admin_mode: adminMode } : {}),
      ...(/^[a-f0-9]{64}$/.test(adminCmdSha256) ? { admin_cmd_sha256: adminCmdSha256 } : {}),
      status: "pending",
      created_at: nowIso,
      expires_at: new Date((nowSec + PENDING_TTL_SEC) * 1000).toISOString(),
    };

    await kv.put(`${GRANT_PREFIX}${grantId}`, JSON.stringify(rec), { expirationTtl: PENDING_TTL_SEC });
    await kv.put(await clickTokenKvKey(clickToken), grantId, { expirationTtl: PENDING_TTL_SEC });
    await addPendingGrantId(kv, grantId);
    await appendChannelLogEntries(
      kv,
      channel,
      [
        {
          level: "info",
          kind: grantType === "channel_join" ? "install" : "auth",
          host: nodeName,
          plugin: "grants",
          user: nodeName,
          code: "GRANT_REQUESTED",
          message: `${nodeName} requested ${grantType} (${scope}) on #${channel}`,
          detail: reason || undefined,
        },
      ],
      { nowIso },
    );

    // Determine target approver emails: site superuser + (for non-vault grants) channel admins.
    const ownerEmail = getOwnerEmail(env);
    const approverEmails = new Set<string>([ownerEmail]);
    if (!SUPERUSER_ONLY_GRANT_TYPES.has(grantType)) {
      const rbac = await loadRbacState(env);
      const ch = rbac.channels[channel];
      if (ch?.members) {
        for (const m of Object.values(ch.members)) {
          if (m.role === "admin" && m.email) approverEmails.add(normalizeEmail(m.email));
        }
      }
    }

    const ttlMin = Math.max(1, Math.round(ttlSec / 60));
    const keysSummary = requestedKeys.length > 0 ? `Keys: ${requestedKeys.join(", ")}` : `Scope: ${scope}`;
    const pushResult =
      notifyMode === "email"
        ? { attempted: 0, delivered: 0, prefer_app_only: false, apns_configured: isApnsConfigured(env), errors: [] }
        : await sendApprovalPushToEmails({
            env,
            emails: Array.from(approverEmails),
            payload: {
              kind: "grant",
              title: `Approve ${grantType} (${ttlMin}m)`,
              subtitle: `${nodeName} on #${channel}`,
              body: reason ? `${keysSummary} — ${reason}` : keysSummary,
              badge: 1,
              grant_id: grantId,
              node_name: nodeName,
              channel,
              grant_type: grantType,
              scope: requestedKeys.length > 0 ? `${scope} [${requestedKeys.join(", ")}]` : scope,
              ttl_sec: ttlSec,
              reason,
            },
            fetchImpl,
            nowSec,
          });

    const skipEmail =
      notifyMode === "app" ||
      (notifyMode === "auto" && pushResult.delivered > 0 && pushResult.prefer_app_only);

    let emailSent = false;
    if (!skipEmail) {
      const fromEmail = (env.MAGIC_LINK_FROM || `auth@${host}`).trim();
      const reviewUrl = `${url.origin}/auth/grant?token=${encodeURIComponent(clickToken)}`;
      await sendGrantEmail(env, deps, {
        from: { email: fromEmail, name: "dialtone.earth" },
        to: ownerEmail,
        subject:
          requestedKeys.length > 0
            ? `Approve ${grantType} (#${channel}): ${nodeName} [${requestedKeys.join(", ")}]`
            : `Approve ${grantType} (${channel}): ${nodeName} -> ${scope}`,
        text: [
          `Temporary access request on ${host}`,
          `Node: ${nodeName} (${nodeId})`,
          `Channel: ${channel}`,
          `Type: ${grantType}`,
          `Scope: ${scope}`,
          requestedKeys.length > 0 ? `Requested Keys: ${requestedKeys.join(", ")}` : "",
          `TTL: ${ttlSec}s`,
          reason ? `Reason: ${reason}` : "",
          "",
          `Approve in the Dialtone iOS app OR via browser confirmation page: ${reviewUrl}`,
        ]
          .filter(Boolean)
          .join("\n"),
        html: renderGrantApprovalEmailHtml({ host, rec, reviewUrl }),
      });
      emailSent = true;
    }

    return jsonResp(
      {
        ok: true,
        grant_id: grantId,
        status: "pending",
        ttl_sec: ttlSec,
        expires_in_sec: PENDING_TTL_SEC,
        push_sent: pushResult.delivered,
        push_attempted: pushResult.attempted,
        email_sent: emailSent,
      },
      200,
      securityHeaders,
    );
  }

  // 2b. Native iOS / mobile / CLI pending approvals queue (no email required).
  if (path === "/api/grants/pending" && request.method === "GET") {
    const actorEmail = await resolveAuthenticatedEmail(request, env, host, nowSec);
    if (!actorEmail) {
      return jsonResp({ error: "Sign-in or Bearer CLI/iOS token required" }, 401, securityHeaders);
    }
    const rbac = await loadRbacState(env);
    const [allPending, pendingAgentGrants, cliLogins, pushDevices] = await Promise.all([
      listPendingGrantRecords(kv, nowSec),
      agentHooks?.listPendingAgentGrants
        ? agentHooks.listPendingAgentGrants({ env, rbac, actorEmail, kv, nowSec })
        : Promise.resolve([]),
      listPendingCliLoginsForEmail(kv, actorEmail),
      listPushDevicesForEmail(kv, actorEmail),
    ]);
    const visibleGrants: Array<Record<string, unknown>> = [
      ...allPending
        .filter((rec) => canApproveGrantRecord(env, rbac, actorEmail, rec))
        .map((rec) => ({
          grant_id: rec.grant_id,
          node_id: rec.node_id,
          node_name: rec.node_name,
          channel: rec.channel,
          grant_type: rec.grant_type,
          scope:
            rec.requested_keys && rec.requested_keys.length > 0
              ? `${rec.scope} [${rec.requested_keys.join(", ")}]`
              : rec.scope,
          ...(rec.requested_keys && rec.requested_keys.length > 0
            ? { requested_keys: rec.requested_keys }
            : {}),
          reason: rec.reason,
          ttl_sec: rec.ttl_sec,
          status: rec.status,
          created_at: rec.created_at,
          expires_at: rec.expires_at,
          ...(rec.admin_target ? { admin_target: rec.admin_target } : {}),
          ...(rec.admin_action ? { admin_action: rec.admin_action } : {}),
          ...(rec.admin_mode ? { admin_mode: rec.admin_mode } : {}),
        })),
      ...pendingAgentGrants,
    ].sort((a, b) => String(b.created_at || "").localeCompare(String(a.created_at || "")));
    return jsonResp(
      {
        ok: true,
        email: actorEmail,
        is_superuser: isSiteSuperuser(env, rbac, actorEmail),
        apns_configured: isApnsConfigured(env),
        registered_push_devices: pushDevices.length,
        prefer_app_only: pushDevices.some((d) => d.prefer_app_only),
        pending_count: visibleGrants.length + cliLogins.length,
        grants: visibleGrants,
        cli_logins: cliLogins,
      },
      200,
      securityHeaders,
    );
  }

  // 2c. Direct authenticated 1-tap Approve / Deny from iOS app (or notification action).
  if (path === "/api/grants/decide" && request.method === "POST") {
    const actorEmail = await resolveAuthenticatedEmail(request, env, host, nowSec);
    if (!actorEmail) {
      return jsonResp({ error: "Sign-in or Bearer CLI/iOS token required" }, 401, securityHeaders);
    }
    let body: { grant_id?: string; decision?: string; ttl_sec?: number; role?: string; repos?: string[] };
    try {
      body = (await request.json()) as typeof body;
    } catch {
      return jsonResp({ error: "Invalid JSON body" }, 400, securityHeaders);
    }
    const grantId = String(body.grant_id || "").trim();
    const decision = String(body.decision || "").trim().toLowerCase();
    if (!grantId || (decision !== "approve" && decision !== "deny")) {
      return jsonResp({ error: "grant_id and decision ('approve' | 'deny') are required" }, 400, securityHeaders);
    }
    const rbac = await loadRbacState(env);
    const rawRec = await kv.get(`${GRANT_PREFIX}${grantId}`);
    if (!rawRec) {
      await removePendingGrantId(kv, grantId);
      // Fallback: check pending self-requested LLM agent sessions (POST /api/agent/auth/start)
      if (agentHooks?.decidePendingAgentGrant) {
        const agentOut = await agentHooks.decidePendingAgentGrant({
          env,
          rbac,
          kv,
          grantId,
          decision: decision as "approve" | "deny",
          approverEmail: actorEmail,
          ttlSec: typeof body.ttl_sec === "number" && Number.isFinite(body.ttl_sec) ? body.ttl_sec : undefined,
          roleOverride: typeof body.role === "string" ? body.role : undefined,
          reposOverride: Array.isArray(body.repos) ? body.repos.map(String) : undefined,
          nowSec,
          nowIso,
        });
        if (agentOut.found) {
          if (!agentOut.ok) {
            return jsonResp({ error: agentOut.error || "Failed to decide agent grant" }, agentOut.statusCode, securityHeaders);
          }
          return jsonResp(
            {
              ok: true,
              grant_id: agentOut.grant_id,
              session_id: agentOut.session_id,
              ...(agentOut.upgrade_id ? { upgrade_id: agentOut.upgrade_id } : {}),
              status: agentOut.status,
              node_name: agentOut.node_name,
              channel: agentOut.channel,
              grant_type: agentOut.grant_type || "agent_session",
              scope: agentOut.scope,
              ...(agentOut.role !== undefined ? { role: agentOut.role } : {}),
              ...(agentOut.repos ? { repos: agentOut.repos } : {}),
              approved_by: agentOut.approved_by,
              expires_at: agentOut.expires_at,
            },
            200,
            securityHeaders,
          );
        }
      }
      return jsonResp({ error: "Grant request not found or expired" }, 404, securityHeaders);
    }
    const rec = JSON.parse(rawRec) as GrantRecord;
    if (!canApproveGrantRecord(env, rbac, actorEmail, rec)) {
      return jsonResp(
        { error: `Forbidden: account '${actorEmail}' cannot approve ${rec.grant_type} on '${rec.channel}'` },
        403,
        securityHeaders,
      );
    }
    if (rec.status !== "pending") {
      await removePendingGrantId(kv, grantId);
      return jsonResp({ error: `Grant already ${rec.status}`, status: rec.status }, 409, securityHeaders);
    }
    if (typeof body.ttl_sec === "number" && Number.isFinite(body.ttl_sec)) {
      rec.ttl_sec = Math.max(MIN_LEASE_TTL_SEC, Math.min(MAX_LEASE_TTL_SEC, Math.floor(body.ttl_sec)));
    }
    const outcome = await commitGrantDecision({
      env,
      kv,
      rec,
      decision: decision as "approve" | "deny",
      approver: actorEmail,
      nowSec,
      nowIso,
      fetchImpl,
    });
    if (!outcome.ok) {
      return jsonResp({ error: outcome.error }, outcome.statusCode, securityHeaders);
    }
    return jsonResp(
      {
        ok: true,
        grant_id: outcome.rec.grant_id,
        status: outcome.status,
        node_name: outcome.rec.node_name,
        channel: outcome.rec.channel,
        grant_type: outcome.rec.grant_type,
        scope: outcome.rec.scope,
        approved_by: actorEmail,
        expires_at: outcome.rec.expires_at,
      },
      200,
      securityHeaders,
    );
  }

  // 3. Scanner-proof confirmation page: GET displays details, POST commits approval/denial.
  if (path === "/auth/grant") {
    const ua = request.headers.get("User-Agent") || "";
    if (request.method === "HEAD" || PREVIEW_BOT_RE.test(ua)) {
      return new Response("Link preview blocked", { status: 403, headers: grantHeaders(securityHeaders, "text/plain") });
    }

    if (request.method === "GET") {
      const clickToken = (url.searchParams.get("token") || "").trim();
      if (!clickToken) {
        return htmlResp(renderGrantConfirmPage({ valid: false }), 400, securityHeaders);
      }
      const grantId = await kv.get(await clickTokenKvKey(clickToken));
      if (!grantId) {
        return htmlResp(renderGrantConfirmPage({ valid: false }), 400, securityHeaders);
      }
      const rawRec = await kv.get(`${GRANT_PREFIX}${grantId}`);
      if (!rawRec) {
        return htmlResp(renderGrantConfirmPage({ valid: false }), 400, securityHeaders);
      }
      const rec = JSON.parse(rawRec) as GrantRecord;
      if (rec.status !== "pending") {
        return htmlResp(
          renderGrantConfirmPage({
            valid: true,
            rec,
            doneStatus: rec.status === "approved" ? "approved" : "denied",
          }),
          200,
          securityHeaders,
        );
      }
      return htmlResp(renderGrantConfirmPage({ valid: true, rec, token: clickToken }), 200, securityHeaders);
    }

    if (request.method === "POST") {
      let clickToken = "";
      let decision = "";
      const ct = (request.headers.get("Content-Type") || "").toLowerCase();
      if (ct.includes("application/json")) {
        const parsed = (await request.json().catch(() => ({}))) as { token?: string; decision?: string };
        clickToken = String(parsed.token || "").trim();
        decision = String(parsed.decision || "").trim().toLowerCase();
      } else {
        const form = new URLSearchParams(await request.text());
        clickToken = (form.get("token") || "").trim();
        decision = (form.get("decision") || "").trim().toLowerCase();
      }
      if (!clickToken || (decision !== "approve" && decision !== "deny")) {
        return htmlResp(renderGrantConfirmPage({ valid: false, error: "Invalid decision" }), 400, securityHeaders);
      }
      const clickKvKey = await clickTokenKvKey(clickToken);
      const grantId = await kv.get(clickKvKey);
      if (!grantId) {
        return htmlResp(renderGrantConfirmPage({ valid: false }), 400, securityHeaders);
      }
      // Single-use click token burned immediately.
      await kv.delete(clickKvKey);

      const rawRec = await kv.get(`${GRANT_PREFIX}${grantId}`);
      if (!rawRec) {
        return htmlResp(renderGrantConfirmPage({ valid: false }), 400, securityHeaders);
      }
      const rec = JSON.parse(rawRec) as GrantRecord;
      if (rec.status !== "pending") {
        return htmlResp(renderGrantConfirmPage({ valid: false, error: "Request already resolved" }), 409, securityHeaders);
      }

      const outcome = await commitGrantDecision({
        env,
        kv,
        rec,
        decision: decision as "approve" | "deny",
        approver: getOwnerEmail(env),
        nowSec,
        nowIso,
        fetchImpl,
      });
      if (!outcome.ok) {
        return htmlResp(renderGrantConfirmPage({ valid: false, error: outcome.error }), outcome.statusCode, securityHeaders);
      }
      return htmlResp(
        renderGrantConfirmPage({ valid: true, rec: outcome.rec, doneStatus: outcome.status }),
        200,
        securityHeaders,
      );
    }

    return jsonResp({ error: "Method not allowed" }, 405, securityHeaders);
  }

  // 4. PKCE-verified one-shot poll by the waiting VM.
  if (path === "/api/grants/poll" && request.method === "POST") {
    let body: { grant_id?: string; code_verifier?: string };
    try {
      body = (await request.json()) as typeof body;
    } catch {
      return jsonResp({ error: "Invalid JSON body" }, 400, securityHeaders);
    }
    const grantId = String(body.grant_id || "").trim();
    const verifier = String(body.code_verifier || "").trim();
    if (!grantId || verifier.length < 32) {
      return jsonResp({ error: "grant_id and code_verifier are required" }, 400, securityHeaders);
    }
    const rawRec = await kv.get(`${GRANT_PREFIX}${grantId}`);
    if (!rawRec) {
      return jsonResp({ status: "expired" }, 404, securityHeaders);
    }
    const rec = JSON.parse(rawRec) as GrantRecord;
    const computedChallenge = await sha256Base64Url(verifier);
    if (computedChallenge !== rec.code_challenge) {
      return jsonResp({ error: "Invalid PKCE code_verifier" }, 401, securityHeaders);
    }
    if (rec.status === "pending") {
      return jsonResp({ status: "pending", grant_id: rec.grant_id }, 200, securityHeaders);
    }
    if (rec.status === "denied" || rec.status === "revoked") {
      await kv.delete(`${GRANT_PREFIX}${grantId}`);
      return jsonResp({ status: rec.status, grant_id: rec.grant_id }, 200, securityHeaders);
    }

    // One-shot delivery: purge sealed ciphertext and one-shot invite from KV immediately on pickup.
    const sealed = rec.sealed_payload_b64;
    const joinInvite = rec.join_invite;
    await kv.delete(`${GRANT_PREFIX}${grantId}`);

    return jsonResp(
      {
        status: "approved",
        grant_id: rec.grant_id,
        node_id: rec.node_id,
        node_name: rec.node_name,
        channel: rec.channel,
        grant_type: rec.grant_type,
        scope: rec.scope,
        ...(rec.requested_keys && rec.requested_keys.length > 0
          ? { requested_keys: rec.requested_keys }
          : {}),
        expires_at: rec.expires_at,
        ...(rec.lease ? { lease: rec.lease } : {}),
        ...(rec.admin_lease ? { admin_lease: rec.admin_lease } : {}),
        ...(sealed ? { sealed_payload_b64: sealed } : {}),
        ...(joinInvite ? { join_invite: joinInvite } : {}),
      },
      200,
      securityHeaders,
    );
  }

  // 5. Superuser / channel-admin list active grants.
  if (path === "/api/grants/active" && request.method === "GET") {
    const channel = (url.searchParams.get("channel") || "metal").trim().toLowerCase();
    if (!isValidChannelSlug(channel)) {
      return jsonResp({ error: "Invalid channel" }, 400, securityHeaders);
    }
    const admin = await resolveAdminEmail(request, env, host, channel, nowSec);
    if (!admin) {
      return jsonResp({ error: "Channel admin or superuser auth required" }, 401, securityHeaders);
    }
    const raw = await kv.get(`${GRANT_ACTIVE_INDEX_PREFIX}${channel}`);
    const list: ActiveGrantSummary[] = raw
      ? (JSON.parse(raw) as ActiveGrantSummary[]).filter((g) => Date.parse(g.expires_at) > nowSec * 1000)
      : [];
    return jsonResp({ channel, grants: list }, 200, securityHeaders);
  }

  // 6. Superuser / channel-admin instant revocation (grant_id and/or node_id lockout).
  if (path === "/api/grants/revoke" && request.method === "POST") {
    let body: { channel?: string; grant_id?: string; node_id?: string };
    try {
      body = (await request.json()) as typeof body;
    } catch {
      return jsonResp({ error: "Invalid JSON body" }, 400, securityHeaders);
    }
    const channel = String(body.channel || "metal").trim().toLowerCase();
    if (!isValidChannelSlug(channel)) {
      return jsonResp({ error: "Invalid channel" }, 400, securityHeaders);
    }
    const admin = await resolveAdminEmail(request, env, host, channel, nowSec);
    if (!admin) {
      return jsonResp({ error: "Channel admin or superuser auth required" }, 401, securityHeaders);
    }
    const grantId = String(body.grant_id || "").trim();
    const nodeId = String(body.node_id || "").trim().toLowerCase();
    if (!grantId && !nodeId) {
      return jsonResp({ error: "grant_id or node_id is required" }, 400, securityHeaders);
    }

    if (grantId) {
      const rawRec = await kv.get(`${GRANT_PREFIX}${grantId}`);
      if (rawRec) {
        const rec = JSON.parse(rawRec) as GrantRecord;
        rec.status = "revoked";
        rec.revoked_at = nowIso;
        rec.revoked_by = admin;
        delete rec.sealed_payload_b64;
        delete rec.join_invite;
        await kv.put(`${GRANT_PREFIX}${grantId}`, JSON.stringify(rec), { expirationTtl: PICKUP_TTL_SEC });
      }
    }
    if (nodeId && NODE_ID_RE.test(nodeId)) {
      await kv.put(
        `${GRANT_REVOKED_NODE_PREFIX}${channel}:${nodeId}`,
        JSON.stringify({ node_id: nodeId, channel, revoked_at: nowIso, revoked_by: admin }),
      );
    }

    const idxKey = `${GRANT_ACTIVE_INDEX_PREFIX}${channel}`;
    const existingRaw = await kv.get(idxKey);
    if (existingRaw) {
      const updated = (JSON.parse(existingRaw) as ActiveGrantSummary[]).map((g) => {
        if ((grantId && g.grant_id === grantId) || (nodeId && g.node_id === nodeId)) {
          return { ...g, status: "revoked" as const };
        }
        return g;
      });
      await kv.put(idxKey, JSON.stringify(updated), { expirationTtl: MAX_LEASE_TTL_SEC });
    }

    return jsonResp(
      { ok: true, channel, revoked_grant_id: grantId || null, revoked_node_id: nodeId || null, by: admin },
      200,
      securityHeaders,
    );
  }

  return jsonResp({ error: "Grants route not found" }, 404, securityHeaders);
}

export interface ChannelLeaseRecord {
  grant_id: string;
  node_id: string;
  node_name?: string;
  channel: string;
  approved_by?: string;
  approved_at?: string;
  ttl_sec?: number;
  expires_at: string;
  origin_node?: string | null;
  expired_flagged_at?: string;
}

export interface ChannelLeaseSweepResult {
  checked: number;
  active: number;
  expired: number;
  newly_flagged: number;
  expired_leases: Array<{
    key: string;
    grant_id: string;
    channel: string;
    node_id: string;
    node_name: string;
    expires_at: string;
  }>;
  kv_list_supported: boolean;
}

interface KvListableLike {
  get(key: string): Promise<string | null>;
  put(key: string, value: string, opts?: { expirationTtl?: number }): Promise<void>;
  list?: (opts?: { prefix?: string; cursor?: string; limit?: number }) => Promise<{
    keys: Array<{ name: string }>;
    list_complete?: boolean;
    cursor?: string;
  }>;
}

/**
 * 10-minute cron sweeper checking `channel_lease:<channel>:<node_id>` KV entries
 * to flag and log expired temporary channel leases (fail-safe when kv.list is absent in mocks).
 */
export async function sweepExpiredChannelLeases(
  kv: KvListableLike | undefined,
  opts: { nowMs?: number; channel?: string } = {},
): Promise<ChannelLeaseSweepResult> {
  const result: ChannelLeaseSweepResult = {
    checked: 0,
    active: 0,
    expired: 0,
    newly_flagged: 0,
    expired_leases: [],
    kv_list_supported: Boolean(kv && typeof kv.list === "function"),
  };
  if (!kv || typeof kv.list !== "function") {
    return result;
  }

  const nowMs = opts.nowMs ?? Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const prefix = opts.channel ? `channel_lease:${opts.channel}:` : "channel_lease:";
  let cursor: string | undefined;

  for (let page = 0; page < 10; page++) {
    const listed = await kv.list({ prefix, cursor, limit: 100 });
    for (const k of listed.keys || []) {
      const raw = await kv.get(k.name);
      if (!raw) continue;
      let rec: ChannelLeaseRecord;
      try {
        rec = JSON.parse(raw) as ChannelLeaseRecord;
      } catch {
        continue;
      }
      result.checked += 1;
      const expMs = Date.parse(rec.expires_at || "");
      if (!Number.isFinite(expMs) || expMs > nowMs) {
        result.active += 1;
        continue;
      }
      result.expired += 1;
      result.expired_leases.push({
        key: k.name,
        grant_id: rec.grant_id || "",
        channel: rec.channel || "metal",
        node_id: rec.node_id || "",
        node_name: rec.node_name || rec.node_id || "unknown",
        expires_at: rec.expires_at,
      });

      if (!rec.expired_flagged_at) {
        result.newly_flagged += 1;
        rec.expired_flagged_at = nowIso;
        await kv.put(k.name, JSON.stringify(rec), { expirationTtl: 86400 }).catch(() => {});
        await appendChannelLogEntries(
          kv as unknown as Parameters<typeof appendChannelLogEntries>[0],
          rec.channel || "metal",
          [
            {
              level: "warn",
              kind: "audit",
              host: rec.node_name || "worker-cron",
              plugin: "grants",
              user: rec.approved_by || "cron@dialtone.earth",
              code: "CHANNEL_LEASE_EXPIRED",
              message: `Temporary #${rec.channel || "metal"} lease expired for ${rec.node_name || rec.node_id} (grant=${rec.grant_id})`,
              detail: `node_id=${rec.node_id} expired_at=${rec.expires_at}`,
            },
          ],
          { nowIso },
        ).catch(() => {});
      }
    }
    if (listed.list_complete !== false || !listed.cursor) {
      break;
    }
    cursor = listed.cursor;
  }

  return result;
}

