import { verifySessionCookie, type KvNamespaceBinding, type MagicLinkEnv } from "./auth.ts";
import {
  isValidEmail,
  normalizeEmail,
  randomTokenHex,
  verifyCliBearerToken,
  type RbacEnv,
} from "./rbac.ts";

export interface PushEnv extends MagicLinkEnv, RbacEnv {
  /** Apple APNs .p8 private key (PEM or raw base64 PKCS#8 P-256). */
  APNS_KEY_P8?: string;
  /** 10-char Apple APNs Key ID (e.g. AB12CD34EF). */
  APNS_KEY_ID?: string;
  /** 10-char Apple Developer Team ID (defaults to SS32K87LM9). */
  APNS_TEAM_ID?: string;
  /** Default iOS bundle ID / apns-topic (defaults to earth.dialtone.tasks). */
  APNS_BUNDLE_ID?: string;
  /** Default APNs environment: "production" (TestFlight/App Store) or "sandbox" (Xcode debug). */
  APNS_ENV?: string;
}

export interface RegisteredPushDevice {
  device_id: string;
  email: string;
  device_name: string;
  apns_token: string;
  environment: "production" | "sandbox";
  bundle_id: string;
  prefer_app_only: boolean;
  created_at: string;
  updated_at: string;
}

export interface ApprovalPushPayload {
  kind: "grant" | "cli_login" | "test" | "update";
  title: string;
  subtitle?: string;
  body: string;
  badge?: number;
  url?: string;
  grant_id?: string;
  state?: string;
  node_name?: string;
  channel?: string;
  grant_type?: string;
  scope?: string;
  ttl_sec?: number;
  reason?: string;
  verify_code?: string;
}

export interface PushDispatchResult {
  attempted: number;
  delivered: number;
  prefer_app_only: boolean;
  apns_configured: boolean;
  errors: string[];
}

const PUSH_DEVICES_PREFIX = "push:devices:v1:";
const DEFAULT_TEAM_ID = "SS32K87LM9";
const DEFAULT_BUNDLE_ID = "earth.dialtone.tasks";
const APNS_TOKEN_RE = /^[a-f0-9]{32,256}$/i;
const BUNDLE_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9.-]{2,127}$/;

const PUSH_CSP =
  "default-src 'none'; frame-ancestors 'none'";

function jsonResp(
  payload: unknown,
  status: number,
  securityHeaders: Record<string, string>,
): Response {
  const headers = new Headers(securityHeaders);
  headers.set("Content-Security-Policy", PUSH_CSP);
  headers.set("Content-Type", "application/json; charset=utf-8");
  headers.set("Cache-Control", "private, no-store");
  headers.set("X-Robots-Tag", "noindex, nofollow");
  return new Response(JSON.stringify(payload, null, 2), { status, headers });
}

function b64uEncode(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64uEncodeJson(obj: unknown): string {
  return b64uEncode(new TextEncoder().encode(JSON.stringify(obj)));
}

function decodePemPkcs8(raw: string): Uint8Array<ArrayBuffer> {
  const cleaned = raw
    .replace(/-----BEGIN [A-Z ]+-----/g, "")
    .replace(/-----END [A-Z ]+-----/g, "")
    .replace(/\s+/g, "");
  const bin = atob(cleaned);
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/**
 * Convert an ASN.1 DER ECDSA signature (if returned by a runtime) to raw IEEE P1363 64-byte (r || s),
 * or return as-is if already 64 bytes (Web Crypto standard in Cloudflare Workers & Node 22).
 */
function ensureP256RawSignature(sig: Uint8Array): Uint8Array {
  if (sig.byteLength === 64) return sig;
  if (sig.byteLength < 8 || sig[0] !== 0x30) {
    throw new Error(`Unexpected ES256 signature length (${sig.byteLength})`);
  }
  let offset = 2;
  if (sig[1] & 0x80) offset = 2 + (sig[1] & 0x7f);
  if (sig[offset] !== 0x02) throw new Error("Invalid DER ECDSA signature (r)");
  const rLen = sig[offset + 1];
  const rBytes = sig.slice(offset + 2, offset + 2 + rLen);
  offset += 2 + rLen;
  if (sig[offset] !== 0x02) throw new Error("Invalid DER ECDSA signature (s)");
  const sLen = sig[offset + 1];
  const sBytes = sig.slice(offset + 2, offset + 2 + sLen);

  const out = new Uint8Array(64);
  const copyTrimmed = (src: Uint8Array, destOffset: number) => {
    const trimmed = src.length > 32 ? src.slice(src.length - 32) : src;
    out.set(trimmed, destOffset + (32 - trimmed.length));
  };
  copyTrimmed(rBytes, 0);
  copyTrimmed(sBytes, 32);
  return out;
}

export function isApnsConfigured(env: PushEnv): boolean {
  return Boolean((env.APNS_KEY_P8 || "").trim() && (env.APNS_KEY_ID || "").trim());
}

export async function signApnsJwt(
  env: PushEnv,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<string> {
  const keyP8 = (env.APNS_KEY_P8 || "").trim();
  const keyId = (env.APNS_KEY_ID || "").trim();
  const teamId = (env.APNS_TEAM_ID || DEFAULT_TEAM_ID).trim();
  if (!keyP8 || !keyId) {
    throw new Error("APNS_KEY_P8 and APNS_KEY_ID are required for APNs");
  }
  const pkcs8 = decodePemPkcs8(keyP8);
  const privateKey = await crypto.subtle.importKey(
    "pkcs8",
    pkcs8,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
  const header = b64uEncodeJson({ alg: "ES256", kid: keyId });
  const claims = b64uEncodeJson({ iss: teamId, iat: nowSec });
  const signingInput = `${header}.${claims}`;
  const sigBuf = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    privateKey,
    new TextEncoder().encode(signingInput),
  );
  const rawSig = ensureP256RawSignature(new Uint8Array(sigBuf));
  return `${signingInput}.${b64uEncode(rawSig)}`;
}

export async function listPushDevicesForEmail(
  kv: KvNamespaceBinding | undefined,
  email: string,
): Promise<RegisteredPushDevice[]> {
  if (!kv) return [];
  const norm = normalizeEmail(email);
  if (!norm) return [];
  const raw = await kv.get(`${PUSH_DEVICES_PREFIX}${norm}`);
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw) as RegisteredPushDevice[];
    return Array.isArray(parsed) ? parsed.filter((d) => d && typeof d.apns_token === "string") : [];
  } catch {
    return [];
  }
}

async function savePushDevicesForEmail(
  kv: KvNamespaceBinding,
  email: string,
  devices: RegisteredPushDevice[],
): Promise<void> {
  const norm = normalizeEmail(email);
  await kv.put(`${PUSH_DEVICES_PREFIX}${norm}`, JSON.stringify(devices.slice(0, 20)));
}

export async function upsertPushDevice(
  kv: KvNamespaceBinding,
  input: {
    email: string;
    device_id?: string;
    device_name: string;
    apns_token: string;
    environment: "production" | "sandbox";
    bundle_id: string;
    prefer_app_only: boolean;
    nowIso: string;
  },
): Promise<RegisteredPushDevice> {
  const email = normalizeEmail(input.email);
  const token = input.apns_token.trim().toLowerCase();
  const existing = await listPushDevicesForEmail(kv, email);
  const cleanDeviceName = input.device_name.trim().slice(0, 64) || "iPhone";
  const normDeviceName = cleanDeviceName.toLowerCase();
  const match = existing.find(
    (d) =>
      (input.device_id && d.device_id === input.device_id) ||
      d.apns_token.toLowerCase() === token ||
      (d.device_name.trim().toLowerCase() === normDeviceName &&
        d.bundle_id === input.bundle_id &&
        d.environment === input.environment),
  );
  const rec: RegisteredPushDevice = {
    device_id: match?.device_id || input.device_id || `ios_${randomTokenHex(8)}`,
    email,
    device_name: cleanDeviceName,
    apns_token: token,
    environment: input.environment,
    bundle_id: input.bundle_id,
    prefer_app_only: input.prefer_app_only,
    created_at: match?.created_at || input.nowIso,
    updated_at: input.nowIso,
  };
  const filtered = existing.filter(
    (d) =>
      d.device_id !== rec.device_id &&
      d.apns_token.toLowerCase() !== token &&
      !(
        d.device_name.trim().toLowerCase() === normDeviceName &&
        d.bundle_id === input.bundle_id &&
        d.environment === input.environment
      ),
  );
  filtered.unshift(rec);
  await savePushDevicesForEmail(kv, email, filtered);
  return rec;
}

export async function removePushDevice(
  kv: KvNamespaceBinding,
  email: string,
  deviceIdOrToken: string,
): Promise<boolean> {
  const existing = await listPushDevicesForEmail(kv, email);
  const needle = deviceIdOrToken.trim().toLowerCase();
  const next = existing.filter(
    (d) => d.device_id.toLowerCase() !== needle && d.apns_token.toLowerCase() !== needle,
  );
  if (next.length === existing.length) return false;
  await savePushDevicesForEmail(kv, email, next);
  return true;
}

/**
 * Deduplicate registered devices so a single physical phone with multiple builds
 * (e.g. TestFlight earth.dialtone.tasks + OTA earth.dialtone.tasks.dev, or old sandbox + prod)
 * receives at most ONE approval notification per physical device (picking the most recently active registration).
 */
function selectTargetPushDevices(
  devices: RegisteredPushDevice[],
  kind: ApprovalPushPayload["kind"],
): RegisteredPushDevice[] {
  // First deduplicate exact tokens and (email, device_name, bundle_id, environment), keeping newest updated_at.
  const sorted = [...devices].sort(
    (a, b) => (Date.parse(b.updated_at || b.created_at || "0") || 0) - (Date.parse(a.updated_at || a.created_at || "0") || 0),
  );
  const seenTokens = new Set<string>();
  const deduped: RegisteredPushDevice[] = [];
  for (const d of sorted) {
    const tok = d.apns_token.trim().toLowerCase();
    if (!tok || seenTokens.has(tok)) continue;
    seenTokens.add(tok);
    deduped.push(d);
  }
  if (kind === "update") {
    // For update announcements, collapse by (email, device_name, bundle_id) so each installed app build gets at most 1 push.
    const seenApp = new Set<string>();
    return deduped.filter((d) => {
      const k = `${normalizeEmail(d.email)}|${d.device_name.trim().toLowerCase()}|${d.bundle_id}`;
      if (seenApp.has(k)) return false;
      seenApp.add(k);
      return true;
    });
  }
  // For approvals (grant / cli_login / test), send at most ONE push per (email, physical device_name)
  // preferring the most recently active production registration over stale sandbox tokens.
  const bestByDevice = new Map<string, RegisteredPushDevice>();
  for (const d of deduped) {
    const key = `${normalizeEmail(d.email)}|${d.device_name.trim().toLowerCase() || d.device_id}`;
    const prev = bestByDevice.get(key);
    if (!prev) {
      bestByDevice.set(key, d);
      continue;
    }
    if (prev.environment === "sandbox" && d.environment === "production") {
      bestByDevice.set(key, d);
    }
  }
  return Array.from(bestByDevice.values());
}

/**
 * Send time-sensitive interactive APNs notifications to all registered iOS devices
 * owned by the specified approver email(s). Auto-prunes dead APNs tokens (HTTP 410 / BadDeviceToken).
 */
export async function sendApprovalPushToEmails(opts: {
  env: PushEnv;
  emails: string[];
  payload: ApprovalPushPayload;
  fetchImpl?: typeof fetch;
  nowSec?: number;
}): Promise<PushDispatchResult> {
  const { env, payload } = opts;
  const fetchImpl = opts.fetchImpl ?? fetch;
  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
  const kv = env.DIALTONE_AUTH_TOKENS;
  const configured = isApnsConfigured(env);

  const uniqueEmails = Array.from(
    new Set(opts.emails.map((e) => normalizeEmail(e)).filter((e) => isValidEmail(e))),
  );
  const rawDevices: RegisteredPushDevice[] = [];
  for (const em of uniqueEmails) {
    const devs = await listPushDevicesForEmail(kv, em);
    rawDevices.push(...devs);
  }
  const allDevices = selectTargetPushDevices(rawDevices, payload.kind);

  const anyPreferAppOnly = allDevices.some((d) => d.prefer_app_only);
  if (allDevices.length === 0 || !configured) {
    return {
      attempted: allDevices.length,
      delivered: 0,
      prefer_app_only: anyPreferAppOnly,
      apns_configured: configured,
      errors: configured ? [] : ["APNs key not configured on Worker (iOS app will still poll /api/grants/pending)"],
    };
  }

  let jwt: string;
  try {
    jwt = await signApnsJwt(env, nowSec);
  } catch (err) {
    return {
      attempted: allDevices.length,
      delivered: 0,
      prefer_app_only: anyPreferAppOnly,
      apns_configured: configured,
      errors: [err instanceof Error ? err.message : String(err)],
    };
  }

  const collapseId = payload.grant_id
    ? `grant:${payload.grant_id}`.slice(0, 64)
    : payload.state
      ? `cli:${payload.state}`.slice(0, 64)
      : payload.kind === "update"
        ? `update:${payload.title}`.slice(0, 64)
        : undefined;

  const apnsBody = JSON.stringify({
    aps: {
      alert: {
        title: payload.title,
        ...(payload.subtitle ? { subtitle: payload.subtitle } : {}),
        body: payload.body,
      },
      sound: "default",
      ...(typeof payload.badge === "number" ? { badge: payload.badge } : {}),
      category: payload.kind === "update" ? "DIALTONE_UPDATE" : "DIALTONE_APPROVAL",
      "interruption-level": "time-sensitive",
      "mutable-content": 1,
      "content-available": 1,
    },
    dialtone: {
      kind: payload.kind,
      ...(payload.url ? { url: payload.url } : {}),
      ...(payload.grant_id ? { grant_id: payload.grant_id } : {}),
      ...(payload.state ? { state: payload.state } : {}),
      ...(payload.node_name ? { node_name: payload.node_name } : {}),
      ...(payload.channel ? { channel: payload.channel } : {}),
      ...(payload.grant_type ? { grant_type: payload.grant_type } : {}),
      ...(payload.scope ? { scope: payload.scope } : {}),
      ...(typeof payload.ttl_sec === "number" ? { ttl_sec: payload.ttl_sec } : {}),
      ...(payload.reason ? { reason: payload.reason } : {}),
      ...(payload.verify_code ? { verify_code: payload.verify_code } : {}),
    },
  });

  let delivered = 0;
  let deliveredPrefersAppOnly = false;
  const errors: string[] = [];

  for (const dev of allDevices) {
    const apnsHost =
      dev.environment === "sandbox" ? "api.sandbox.push.apple.com" : "api.push.apple.com";
    const endpoint = `https://${apnsHost}/3/device/${encodeURIComponent(dev.apns_token)}`;
    try {
      const resp = await fetchImpl(endpoint, {
        method: "POST",
        headers: {
          authorization: `bearer ${jwt}`,
          "apns-topic": dev.bundle_id || env.APNS_BUNDLE_ID || DEFAULT_BUNDLE_ID,
          "apns-push-type": "alert",
          "apns-priority": "10",
          "apns-expiration": String(nowSec + 600),
          ...(collapseId ? { "apns-collapse-id": collapseId } : {}),
          "content-type": "application/json",
        },
        body: apnsBody,
      });
      if (resp.ok) {
        delivered += 1;
        if (dev.prefer_app_only) deliveredPrefersAppOnly = true;
      } else {
        const errText = await resp.text().catch(() => "");
        errors.push(`${dev.device_id}: HTTP ${resp.status} ${errText.slice(0, 120)}`);
        if (
          kv &&
          (resp.status === 410 ||
            errText.includes("Unregistered") ||
            errText.includes("BadDeviceToken"))
        ) {
          await removePushDevice(kv, dev.email, dev.device_id);
        }
      }
    } catch (err) {
      errors.push(`${dev.device_id}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  return {
    attempted: allDevices.length,
    delivered,
    prefer_app_only: deliveredPrefersAppOnly,
    apns_configured: configured,
    errors,
  };
}

async function resolvePushActorEmail(
  request: Request,
  env: PushEnv,
  host: string,
  nowSec: number,
): Promise<string | null> {
  const cli = await verifyCliBearerToken(request, env);
  if (cli.valid && cli.email) return normalizeEmail(cli.email);
  const session = await verifySessionCookie(request, env, host, nowSec);
  if (session.valid && session.subject) return normalizeEmail(session.subject);
  return null;
}

export async function handlePushRoute(opts: {
  request: Request;
  env: PushEnv;
  securityHeaders: Record<string, string>;
  fetchImpl?: typeof fetch;
  nowSec?: number;
}): Promise<Response | null> {
  const { request, env, securityHeaders } = opts;
  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
  const nowIso = new Date(nowSec * 1000).toISOString();
  const url = new URL(request.url);
  const path = url.pathname;
  const host = url.hostname.toLowerCase();

  if (
    path !== "/api/push/register" &&
    path !== "/api/push/devices" &&
    path !== "/api/push/test" &&
    path !== "/api/push/send"
  ) {
    return null;
  }

  const kv = env.DIALTONE_AUTH_TOKENS;
  if (!kv) {
    return jsonResp({ error: "DIALTONE_AUTH_TOKENS KV binding required" }, 503, securityHeaders);
  }

  const email = await resolvePushActorEmail(request, env, host, nowSec);
  if (!email) {
    return jsonResp({ error: "Sign-in or Bearer CLI/iOS token required" }, 401, securityHeaders);
  }

  if (path === "/api/push/devices" && request.method === "GET") {
    const devices = await listPushDevicesForEmail(kv, email);
    return jsonResp(
      {
        ok: true,
        email,
        apns_configured: isApnsConfigured(env),
        devices: devices.map((d) => ({
          device_id: d.device_id,
          device_name: d.device_name,
          environment: d.environment,
          bundle_id: d.bundle_id,
          prefer_app_only: d.prefer_app_only,
          token_preview: `${d.apns_token.slice(0, 8)}...${d.apns_token.slice(-6)}`,
          created_at: d.created_at,
          updated_at: d.updated_at,
        })),
      },
      200,
      securityHeaders,
    );
  }

  if (path === "/api/push/register" && (request.method === "POST" || request.method === "PUT")) {
    const body = (await request.json().catch(() => ({}))) as {
      apns_token?: string;
      device_id?: string;
      device_name?: string;
      environment?: string;
      bundle_id?: string;
      prefer_app_only?: boolean;
    };
    const token = String(body.apns_token || "").trim().toLowerCase().replace(/[^a-f0-9]/g, "");
    if (!APNS_TOKEN_RE.test(token)) {
      return jsonResp({ error: "Valid hex apns_token (32..256 hex chars) is required" }, 400, securityHeaders);
    }
    const rawEnv = String(body.environment || env.APNS_ENV || "production").trim().toLowerCase();
    const environment: "production" | "sandbox" = rawEnv === "sandbox" ? "sandbox" : "production";
    const bundleId = String(body.bundle_id || env.APNS_BUNDLE_ID || DEFAULT_BUNDLE_ID).trim();
    if (!BUNDLE_ID_RE.test(bundleId)) {
      return jsonResp({ error: "Invalid bundle_id" }, 400, securityHeaders);
    }
    const device = await upsertPushDevice(kv, {
      email,
      device_id: body.device_id ? String(body.device_id).trim().slice(0, 48) : undefined,
      device_name: String(body.device_name || "iPhone").trim().slice(0, 64),
      apns_token: token,
      environment,
      bundle_id: bundleId,
      prefer_app_only: body.prefer_app_only !== false,
      nowIso,
    });
    return jsonResp(
      {
        ok: true,
        apns_configured: isApnsConfigured(env),
        device: {
          device_id: device.device_id,
          device_name: device.device_name,
          environment: device.environment,
          bundle_id: device.bundle_id,
          prefer_app_only: device.prefer_app_only,
          updated_at: device.updated_at,
        },
      },
      200,
      securityHeaders,
    );
  }

  if (path === "/api/push/register" && request.method === "DELETE") {
    const target = (url.searchParams.get("device_id") || url.searchParams.get("apns_token") || "").trim();
    if (!target) {
      return jsonResp({ error: "device_id or apns_token query param required" }, 400, securityHeaders);
    }
    const removed = await removePushDevice(kv, email, target);
    return jsonResp({ ok: true, removed }, 200, securityHeaders);
  }

  if (path === "/api/push/test" && request.method === "POST") {
    const result = await sendApprovalPushToEmails({
      env,
      emails: [email],
      payload: {
        kind: "test",
        title: "Dialtone Approvals Ready",
        subtitle: host,
        body: `Push notifications are active for ${email}. Future approvals can be tapped right here.`,
      },
      fetchImpl: opts.fetchImpl,
      nowSec,
    });
    return jsonResp({ ok: true, ...result }, 200, securityHeaders);
  }

  if (path === "/api/push/send" && request.method === "POST") {
    const body = (await request.json().catch(() => ({}))) as {
      title?: string;
      subtitle?: string;
      body?: string;
      kind?: string;
      url?: string;
      badge?: number;
      emails?: string[];
    };
    const title = String(body.title || "").trim().slice(0, 120);
    const msgBody = String(body.body || "").trim().slice(0, 400);
    if (!title || !msgBody) {
      return jsonResp({ error: "title and body are required" }, 400, securityHeaders);
    }
    const subtitle = body.subtitle ? String(body.subtitle).trim().slice(0, 120) : host;
    const rawKind = String(body.kind || "update").trim().toLowerCase();
    const kind: ApprovalPushPayload["kind"] =
      rawKind === "grant" || rawKind === "cli_login" || rawKind === "test" ? rawKind : "update";
    const pushUrl = body.url ? String(body.url).trim().slice(0, 512) : undefined;
    const targetEmails =
      Array.isArray(body.emails) && body.emails.length > 0 && email === "timcash@gmail.com"
        ? body.emails.map((e) => normalizeEmail(String(e))).filter((e) => isValidEmail(e))
        : [email];
    const result = await sendApprovalPushToEmails({
      env,
      emails: targetEmails.length > 0 ? targetEmails : [email],
      payload: {
        kind,
        title,
        subtitle,
        body: msgBody,
        ...(typeof body.badge === "number" ? { badge: body.badge } : {}),
        ...(pushUrl ? { url: pushUrl } : {}),
      },
      fetchImpl: opts.fetchImpl,
      nowSec,
    });
    return jsonResp({ ok: true, ...result }, 200, securityHeaders);
  }

  return jsonResp({ error: "Method not allowed" }, 405, securityHeaders);
}
