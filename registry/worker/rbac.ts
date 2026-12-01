import type { KvNamespaceBinding, MagicLinkEnv } from "./auth.ts";
import { parseAllowlistMap } from "./auth.ts";
import { getOwnerEmail } from "./live.ts";

export type RbacRole = "admin" | "editor" | "viewer";

export interface RbacMember {
  email: string;
  role: RbacRole;
  test_access?: boolean;
  added_by: string;
  updated_at: string;
}

export interface RbacChannel {
  slug: string;
  label: string;
  origins?: string[];
  members: Record<string, RbacMember>;
  updated_at: string;
}

export interface RbacState {
  channels: Record<string, RbacChannel>;
}

export interface CliDeviceRecord {
  device_id: string;
  token_hash: string;
  email: string;
  device_name: string;
  channel: string;
  created_at: string;
  last_used_at?: string;
}

export interface CliPkceRecord {
  state: string;
  email: string;
  code_challenge: string;
  verify_code: string;
  device_name: string;
  channel: string;
  status: "pending" | "approved";
  created_at: string;
  approved_at?: string;
}

export interface CliTokenIdentity {
  valid: boolean;
  email: string;
  isSuperuser: boolean;
  role: RbacRole;
  testAccess: boolean;
  channels: string[];
  deviceId: string;
  via: "cli-token" | "live-control-token" | "none";
}

export interface RbacEnv extends MagicLinkEnv {
  OWNER_EMAIL?: string;
  LIVE_CONTROL_TOKEN?: string;
}

export const SUPERUSER_CHANNEL = "dialtone";
const RBAC_STATE_KV_KEY = "rbac:state:v1";
const CLI_DEVICES_KV_KEY = "cli:devices:v1";
const CLI_TOKEN_PREFIX = "cli:token:";
const CLI_PKCE_PREFIX = "cli:pkce:";

const CHANNEL_SLUG_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const RESERVED_TOP_SLUGS = new Set([
  "api",
  "assets",
  "auth",
  "code",
  "diagnostics",
  "enroll",
  "favicon.ico",
  "favicon.svg",
  "install.ps1",
  "install.sh",
  "land.h3.json",
  "login",
  "logs",
  "networks",
  "releases",
  "screenshots",
]);

export function isValidChannelSlug(slug: string): boolean {
  const clean = slug.trim().toLowerCase();
  return CHANNEL_SLUG_RE.test(clean) && !RESERVED_TOP_SLUGS.has(clean);
}

export function normalizeEmail(raw: string): string {
  return raw.trim().toLowerCase();
}

export function isValidEmail(raw: string): boolean {
  return EMAIL_RE.test(normalizeEmail(raw));
}

export function isValidRole(raw: string): raw is RbacRole {
  return raw === "admin" || raw === "editor" || raw === "viewer";
}

function defaultRbacState(env: RbacEnv): RbacState {
  const owner = getOwnerEmail(env);
  const nowIso = new Date().toISOString();
  return {
    channels: {
      [SUPERUSER_CHANNEL]: {
        slug: SUPERUSER_CHANNEL,
        label: "Dialtone Site Superuser",
        members: {
          [owner]: {
            email: owner,
            role: "admin",
            test_access: true,
            added_by: "system",
            updated_at: nowIso,
          },
        },
        updated_at: nowIso,
      },
      metal: {
        slug: "metal",
        label: "Metal Channel",
        members: {
          [owner]: {
            email: owner,
            role: "admin",
            added_by: "system",
            updated_at: nowIso,
          },
        },
        updated_at: nowIso,
      },
    },
  };
}

export async function loadRbacState(env: RbacEnv): Promise<RbacState> {
  const fallback = defaultRbacState(env);
  const kv = env.DIALTONE_AUTH_TOKENS;
  if (!kv) return fallback;
  const raw = await kv.get(RBAC_STATE_KV_KEY);
  if (!raw) return fallback;
  try {
    const parsed = JSON.parse(raw) as Partial<RbacState>;
    const channels: Record<string, RbacChannel> = {
      ...fallback.channels,
      ...(parsed.channels || {}),
    };
    // Always keep owner guaranteed in superuser channel so owner can never be locked out.
    const owner = getOwnerEmail(env);
    const superCh = channels[SUPERUSER_CHANNEL] || fallback.channels[SUPERUSER_CHANNEL];
    superCh.members = {
      ...(superCh.members || {}),
      [owner]: {
        email: owner,
        role: "admin",
        test_access: true,
        added_by: superCh.members?.[owner]?.added_by || "system",
        updated_at: superCh.members?.[owner]?.updated_at || fallback.channels[SUPERUSER_CHANNEL].updated_at,
      },
    };
    channels[SUPERUSER_CHANNEL] = superCh;
    return { channels };
  } catch {
    return fallback;
  }
}

export async function saveRbacState(
  env: RbacEnv,
  state: RbacState,
): Promise<void> {
  const kv = env.DIALTONE_AUTH_TOKENS;
  if (!kv) {
    throw new Error("DIALTONE_AUTH_TOKENS KV binding is required");
  }
  await kv.put(RBAC_STATE_KV_KEY, JSON.stringify(state));
}

export function isSiteSuperuser(
  env: RbacEnv,
  state: RbacState,
  email: string,
): boolean {
  const clean = normalizeEmail(email);
  if (!clean) return false;
  if (clean === getOwnerEmail(env)) return true;
  const member = state.channels[SUPERUSER_CHANNEL]?.members?.[clean];
  return member?.role === "admin";
}

export function canEditPlatform(
  env: RbacEnv,
  state: RbacState,
  email: string,
): boolean {
  const clean = normalizeEmail(email);
  if (!clean) return false;
  if (isSiteSuperuser(env, state, clean)) return true;
  const role = state.channels[SUPERUSER_CHANNEL]?.members?.[clean]?.role;
  return role === "admin" || role === "editor";
}

export function hasTestWorkbenchAccess(
  env: RbacEnv,
  state: RbacState,
  email: string,
): boolean {
  const clean = normalizeEmail(email);
  if (!clean) return false;
  if (isSiteSuperuser(env, state, clean)) return true;
  const member = state.channels[SUPERUSER_CHANNEL]?.members?.[clean];
  return Boolean(member && member.test_access === true);
}

export function canViewChannel(
  env: RbacEnv,
  state: RbacState,
  email: string,
  channel: string,
): boolean {
  const clean = normalizeEmail(email);
  const slug = channel.trim().toLowerCase();
  if (!clean || !slug) return false;
  if (isSiteSuperuser(env, state, clean)) return true;
  if (state.channels[slug]?.members?.[clean]) return true;
  if (slug === "metal") {
    const legacy = parseAllowlistMap(env.MAGIC_LINK_ALLOWLIST)["metal.dialtone.earth"] ?? [];
    if (legacy.includes(clean)) return true;
  }
  return false;
}

export function canAdminChannel(
  env: RbacEnv,
  state: RbacState,
  email: string,
  channel: string,
): boolean {
  const clean = normalizeEmail(email);
  const slug = channel.trim().toLowerCase();
  if (!clean || !slug) return false;
  if (isSiteSuperuser(env, state, clean)) return true;
  if (slug === SUPERUSER_CHANNEL) return false;
  return state.channels[slug]?.members?.[clean]?.role === "admin";
}

export function listUserChannels(
  env: RbacEnv,
  state: RbacState,
  email: string,
): string[] {
  const clean = normalizeEmail(email);
  if (!clean) return [];
  const out: string[] = [];
  for (const slug of Object.keys(state.channels).sort()) {
    if (canViewChannel(env, state, clean, slug)) {
      out.push(slug);
    }
  }
  return out;
}

export async function isEmailAllowedForHostViaRbac(
  env: RbacEnv,
  host: string,
  email: string,
): Promise<boolean> {
  const clean = normalizeEmail(email);
  if (!clean) return false;
  // Fast path: if RBAC KV state hasn't been customized yet, do NOT widen static allowlists
  // beyond existing env.MAGIC_LINK_ALLOWLIST rules for non-owner users.
  const kv = env.DIALTONE_AUTH_TOKENS;
  if (!kv) return false;
  const raw = await kv.get(RBAC_STATE_KV_KEY);
  if (!raw) return false;

  const state = await loadRbacState(env);
  const h = host.trim().toLowerCase();
  if (h === "test.dialtone.earth") {
    return hasTestWorkbenchAccess(env, state, clean);
  }
  if (h === "metal.dialtone.earth") {
    return canViewChannel(env, state, clean, "metal");
  }
  // On dialtone.earth (or localhost), any user explicitly added to /dialtone/admin or any /<channel>/admin can sign in.
  for (const ch of Object.values(state.channels)) {
    if (ch.members?.[clean]) return true;
  }
  return false;
}

function constantTimeEqual(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  const maxLen = Math.max(ab.length, bb.length);
  let diff = ab.length ^ bb.length;
  for (let i = 0; i < maxLen; i += 1) {
    diff |= (ab[i] ?? 0) ^ (bb[i] ?? 0);
  }
  return diff === 0;
}

export async function sha256HexString(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function sha256Base64Url(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  const bytes = new Uint8Array(digest);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function randomTokenHex(byteLen: number): string {
  const buf = new Uint8Array(byteLen);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function loadCliDevices(kv: KvNamespaceBinding | undefined): Promise<CliDeviceRecord[]> {
  if (!kv) return [];
  const raw = await kv.get(CLI_DEVICES_KV_KEY);
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as CliDeviceRecord[]) : [];
  } catch {
    return [];
  }
}

export async function saveCliDevices(
  kv: KvNamespaceBinding,
  devices: CliDeviceRecord[],
): Promise<void> {
  await kv.put(CLI_DEVICES_KV_KEY, JSON.stringify(devices));
}

export async function putPkceSession(
  kv: KvNamespaceBinding,
  record: CliPkceRecord,
): Promise<void> {
  await kv.put(CLI_PKCE_PREFIX + record.state, JSON.stringify(record), {
    expirationTtl: 600,
  });
}

export async function getPkceSession(
  kv: KvNamespaceBinding | undefined,
  state: string,
): Promise<CliPkceRecord | null> {
  if (!kv || !state) return null;
  const raw = await kv.get(CLI_PKCE_PREFIX + state);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as CliPkceRecord;
  } catch {
    return null;
  }
}

export async function deletePkceSession(
  kv: KvNamespaceBinding,
  state: string,
): Promise<void> {
  await kv.delete(CLI_PKCE_PREFIX + state);
}

export async function mintCliDeviceToken(
  env: RbacEnv,
  opts: { email: string; deviceName: string; channel: string; nowIso: string },
): Promise<{ token: string; device: CliDeviceRecord }> {
  const kv = env.DIALTONE_AUTH_TOKENS;
  if (!kv) throw new Error("DIALTONE_AUTH_TOKENS KV binding is required");
  const token = `dtcli_${randomTokenHex(24)}`;
  const tokenHash = await sha256HexString(token);
  const device: CliDeviceRecord = {
    device_id: `dev-${randomTokenHex(6)}`,
    token_hash: tokenHash,
    email: normalizeEmail(opts.email),
    device_name: opts.deviceName.trim().slice(0, 64) || "cli-device",
    channel: opts.channel.trim().toLowerCase() || SUPERUSER_CHANNEL,
    created_at: opts.nowIso,
    last_used_at: opts.nowIso,
  };
  await kv.put(CLI_TOKEN_PREFIX + tokenHash, JSON.stringify(device));
  const devices = await loadCliDevices(kv);
  devices.unshift(device);
  await saveCliDevices(kv, devices.slice(0, 200));
  return { token, device };
}

export async function revokeCliDeviceById(
  env: RbacEnv,
  deviceId: string,
): Promise<boolean> {
  const kv = env.DIALTONE_AUTH_TOKENS;
  if (!kv) return false;
  const devices = await loadCliDevices(kv);
  const target = devices.find((d) => d.device_id === deviceId);
  if (!target) return false;
  await kv.delete(CLI_TOKEN_PREFIX + target.token_hash);
  await saveCliDevices(
    kv,
    devices.filter((d) => d.device_id !== deviceId),
  );
  return true;
}

export async function revokeCliDeviceByToken(
  env: RbacEnv,
  rawToken: string,
): Promise<boolean> {
  const kv = env.DIALTONE_AUTH_TOKENS;
  if (!kv || !rawToken.startsWith("dtcli_")) return false;
  const tokenHash = await sha256HexString(rawToken);
  await kv.delete(CLI_TOKEN_PREFIX + tokenHash);
  const devices = await loadCliDevices(kv);
  const filtered = devices.filter((d) => d.token_hash !== tokenHash);
  if (filtered.length !== devices.length) {
    await saveCliDevices(kv, filtered);
    return true;
  }
  return false;
}

export async function verifyCliBearerToken(
  request: Request,
  env: RbacEnv,
): Promise<CliTokenIdentity> {
  const invalid: CliTokenIdentity = {
    valid: false,
    email: "",
    isSuperuser: false,
    role: "viewer",
    testAccess: false,
    channels: [],
    deviceId: "",
    via: "none",
  };
  const auth = (request.headers.get("Authorization") ?? "").trim();
  if (!auth.toLowerCase().startsWith("bearer ")) {
    return invalid;
  }
  const provided = auth.slice(7).trim();
  if (!provided) return invalid;

  const state = await loadRbacState(env);

  // 1. Legacy/owner LIVE_CONTROL_TOKEN acts as site superuser.
  const expectedLive = (env.LIVE_CONTROL_TOKEN ?? "").trim();
  if (expectedLive && constantTimeEqual(provided, expectedLive)) {
    const owner = getOwnerEmail(env);
    return {
      valid: true,
      email: owner,
      isSuperuser: true,
      role: "admin",
      testAccess: true,
      channels: listUserChannels(env, state, owner),
      deviceId: "owner-live-token",
      via: "live-control-token",
    };
  }

  // 2. Scoped PKCE CLI device token (dtcli_...).
  if (!provided.startsWith("dtcli_") || !env.DIALTONE_AUTH_TOKENS) {
    return invalid;
  }
  const tokenHash = await sha256HexString(provided);
  const raw = await env.DIALTONE_AUTH_TOKENS.get(CLI_TOKEN_PREFIX + tokenHash);
  if (!raw) return invalid;
  try {
    const rec = JSON.parse(raw) as CliDeviceRecord;
    const email = normalizeEmail(rec.email);
    const isSuper = isSiteSuperuser(env, state, email);
    const role: RbacRole = isSuper
      ? "admin"
      : state.channels[SUPERUSER_CHANNEL]?.members?.[email]?.role ||
        state.channels[rec.channel]?.members?.[email]?.role ||
        "viewer";
    return {
      valid: true,
      email,
      isSuperuser: isSuper,
      role,
      testAccess: hasTestWorkbenchAccess(env, state, email),
      channels: listUserChannels(env, state, email),
      deviceId: rec.device_id,
      via: "cli-token",
    };
  } catch {
    return invalid;
  }
}
