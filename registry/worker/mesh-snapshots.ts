/**
 * Durable Object mesh snapshots (phase one of tunnel independence).
 *
 * Mesh nodes running `dialtone-earth cloud serve --publish-mesh <interval>` push the same
 * read-only JSON the Worker used to fetch through the METAL_ORIGIN tunnel to
 * POST /api/channels/<channel>/mesh/ingest, signed with a per-node HMAC key
 * (secret MESH_INGEST_KEYS; never LIVE_CONTROL_TOKEN). One SQLite-backed MeshChannelDO per
 * channel keeps the latest snapshot per endpoint per node; reads take the newest one.
 *
 * Reads serve the DO first and fall back to the tunnel when the DO is empty or older than
 * MESH_SNAPSHOT_FRESH_MS. If the tunnel also fails, the old snapshot is served with
 * `stale: true` (same response shape otherwise).
 */
import { redactText } from "./redact.ts";

export const MESH_SNAPSHOT_SCHEMA = "dialtone.mesh.snapshot.v1";
export const MESH_SIGNATURE_PREFIX = "dialtone-mesh-ingest-v1";
export const MESH_SNAPSHOT_FRESH_MS = 30_000;
export const MESH_INGEST_WINDOW_SEC = 300;
export const MESH_INGEST_MAX_BYTES = 1024 * 1024;
export const MESH_SNAPSHOT_MAX_BYTES = 512 * 1024;
export const MESH_INGEST_MAX_ITEMS = 64;
export const MESH_INGEST_FUTURE_SKEW_MS = 60_000;
const MIN_INGEST_KEY_LEN = 32;

const NODE_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/;
const NONCE_RE = /^[a-f0-9]{32,64}$/;
const SAFE_NODE_ID_RE = /^[a-zA-Z0-9_-]{1,128}$/;
const HASH_RE = /^[a-f0-9]{64}$/;

/** Endpoints that may be published as snapshots (GET-only, read-only data). */
export const MESH_SNAPSHOT_KEYS: ReadonlySet<string> = new Set([
  "state",
  "full-state",
  "details",
  "plugins",
  "shell/sessions",
  "processes",
  "probe",
  "net",
  "links",
  "tests",
]);

export interface DurableObjectStubLike {
  fetch(input: Request | string, init?: RequestInit): Promise<Response>;
}

export interface DurableObjectNamespaceLike {
  idFromName(name: string): unknown;
  get(id: unknown): DurableObjectStubLike;
}

export interface MeshSnapshotEnv {
  /** Durable Object namespace binding for MeshChannelDO (one object per channel). */
  MESH_CHANNEL?: DurableObjectNamespaceLike;
  /** Secret JSON map: {"<node>": {"key": "<>=32 chars>", "channels": ["metal"]}}. */
  MESH_INGEST_KEYS?: string;
  /** Kill switch (secret, settable without a deploy via `mesh snapshots off`): "1" = tunnel-only. */
  MESH_SNAPSHOTS_DISABLED?: string;
}

export function meshSnapshotsDisabled(env: MeshSnapshotEnv): boolean {
  return (env.MESH_SNAPSHOTS_DISABLED ?? "").trim() === "1";
}

export function isValidSnapshotKey(key: string): boolean {
  if (MESH_SNAPSHOT_KEYS.has(key)) return true;
  if (key.startsWith("details/")) {
    return SAFE_NODE_ID_RE.test(key.slice("details/".length));
  }
  return false;
}

/** Maps a channel-route sub path (e.g. "state", "details") + query to a snapshot key. */
export function snapshotKeyForSubRoute(subRoute: string, search: URLSearchParams): string | null {
  if (!MESH_SNAPSHOT_KEYS.has(subRoute)) return null;
  if (subRoute === "details") {
    const nodeId = search.get("node_id") || "";
    if (nodeId && SAFE_NODE_ID_RE.test(nodeId)) return `details/${nodeId}`;
    return "details";
  }
  return subRoute;
}

/** Maps a host gateway path (/api/mesh/<x>) to a snapshot key. */
export function snapshotKeyForGatewayPath(pathname: string, search: URLSearchParams): string | null {
  const prefix = "/api/mesh/";
  if (!pathname.startsWith(prefix)) return null;
  return snapshotKeyForSubRoute(pathname.slice(prefix.length), search);
}

// ---------------------------------------------------------------------------
// Redaction (applied at ingest; the publisher redacts too)
// ---------------------------------------------------------------------------

/** Recursively redacts secrets from every string value, preserving the JSON shape. */
export function deepRedact(value: unknown, depth = 0): unknown {
  if (depth > 32) return null;
  if (typeof value === "string") return redactText(value);
  if (Array.isArray(value)) return value.map((v) => deepRedact(v, depth + 1));
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = deepRedact(v, depth + 1);
    }
    return out;
  }
  return value;
}

// ---------------------------------------------------------------------------
// HMAC helpers
// ---------------------------------------------------------------------------

function toHex(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

export async function sha256Hex(data: Uint8Array | string): Promise<string> {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
  return toHex(await crypto.subtle.digest("SHA-256", bytes as BufferSource));
}

export function meshCanonicalString(
  channel: string,
  node: string,
  ts: string,
  nonce: string,
  bodySha256Hex: string,
): string {
  return [MESH_SIGNATURE_PREFIX, channel, node, ts, nonce, bodySha256Hex].join("\n");
}

export async function hmacSha256Hex(key: string, message: string): Promise<string> {
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(key),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return toHex(await crypto.subtle.sign("HMAC", cryptoKey, new TextEncoder().encode(message)));
}

function constantTimeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length || a.length === 0) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

interface IngestKeyEntry {
  key: string;
  channels: string[];
}

export function parseIngestKeys(raw: string | undefined): Record<string, IngestKeyEntry> {
  if (!raw) return {};
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    const out: Record<string, IngestKeyEntry> = {};
    for (const [node, v] of Object.entries(parsed as Record<string, unknown>)) {
      if (!NODE_RE.test(node) || !v || typeof v !== "object" || Array.isArray(v)) continue;
      const entry = v as { key?: unknown; channels?: unknown };
      if (typeof entry.key !== "string" || entry.key.length < MIN_INGEST_KEY_LEN) continue;
      const channels = Array.isArray(entry.channels)
        ? entry.channels.filter((c): c is string => typeof c === "string" && c.length > 0)
        : [];
      if (channels.length === 0) continue;
      out[node] = { key: entry.key, channels };
    }
    return out;
  } catch {
    return {};
  }
}

// ---------------------------------------------------------------------------
// Ingest route
// ---------------------------------------------------------------------------

function json(payload: unknown, status: number, securityHeaders: Record<string, string>): Response {
  const headers = new Headers(securityHeaders);
  headers.set("Content-Type", "application/json; charset=utf-8");
  headers.set("Cache-Control", "private, no-store");
  return new Response(JSON.stringify(payload), { status, headers });
}

async function readBodyCapped(request: Request, max: number): Promise<Uint8Array | null> {
  const declared = Number(request.headers.get("Content-Length") || "");
  if (Number.isFinite(declared) && declared > max) return null;
  if (!request.body) return new Uint8Array(0);
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) {
      try {
        await reader.cancel();
      } catch {
        // ignore
      }
      return null;
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

export interface IngestItem {
  key: string;
  body: string;
  hash: string;
}

export interface IngestTouch {
  key: string;
  hash: string;
}

export interface MeshIngestArgs {
  request: Request;
  env: MeshSnapshotEnv;
  channel: string;
  securityHeaders: Record<string, string>;
  nowMs: number;
}

/**
 * POST /api/channels/<channel>/mesh/ingest
 * Headers: X-Dialtone-Node, X-Dialtone-Timestamp (unix seconds), X-Dialtone-Nonce (32-64 hex),
 * X-Dialtone-Signature: v1=<hex HMAC-SHA256(key, canonical)>, where canonical is
 * "dialtone-mesh-ingest-v1\n<channel>\n<node>\n<ts>\n<nonce>\n<sha256 hex of body>".
 * Body: {schema, node, generated_at (unix ms), snapshots: {<key>: <json>}, hashes: {<key>: <sha256>},
 *        unchanged: {<key>: <sha256>}} where "unchanged" refreshes generated_at without resending.
 */
export async function handleMeshIngest({
  request,
  env,
  channel,
  securityHeaders,
  nowMs,
}: MeshIngestArgs): Promise<Response> {
  if (request.method !== "POST") {
    return json({ error: "Method not allowed; ingest is POST-only" }, 405, securityHeaders);
  }
  const keys = parseIngestKeys(env.MESH_INGEST_KEYS);
  if (!env.MESH_CHANNEL || Object.keys(keys).length === 0 || meshSnapshotsDisabled(env)) {
    return json({ error: "Mesh snapshot ingest is not configured" }, 503, securityHeaders);
  }
  const node = (request.headers.get("X-Dialtone-Node") || "").trim();
  const ts = (request.headers.get("X-Dialtone-Timestamp") || "").trim();
  const nonce = (request.headers.get("X-Dialtone-Nonce") || "").trim().toLowerCase();
  const sigHeader = (request.headers.get("X-Dialtone-Signature") || "").trim();
  if (!node || !ts || !nonce || !sigHeader) {
    return json({ error: "Missing signature headers" }, 401, securityHeaders);
  }
  const entry = NODE_RE.test(node) ? keys[node] : undefined;
  if (!entry) {
    return json({ error: "Unknown or revoked node" }, 401, securityHeaders);
  }
  if (!entry.channels.includes(channel) && !entry.channels.includes("*")) {
    return json({ error: "Node key not valid for this channel" }, 403, securityHeaders);
  }
  if (!/^\d{9,12}$/.test(ts) || !NONCE_RE.test(nonce) || !sigHeader.startsWith("v1=")) {
    return json({ error: "Malformed signature headers" }, 401, securityHeaders);
  }
  const tsSec = Number(ts);
  if (Math.abs(nowMs / 1000 - tsSec) > MESH_INGEST_WINDOW_SEC) {
    return json({ error: "Timestamp outside replay window" }, 401, securityHeaders);
  }
  const bodyBytes = await readBodyCapped(request, MESH_INGEST_MAX_BYTES);
  if (!bodyBytes) {
    return json({ error: `Body exceeds ${MESH_INGEST_MAX_BYTES} bytes` }, 413, securityHeaders);
  }
  const expected = await hmacSha256Hex(
    entry.key,
    meshCanonicalString(channel, node, ts, nonce, await sha256Hex(bodyBytes)),
  );
  if (!constantTimeEqualHex(sigHeader.slice(3).toLowerCase(), expected)) {
    return json({ error: "Bad signature" }, 401, securityHeaders);
  }

  // --- schema validation ---
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(bodyBytes));
  } catch {
    return json({ error: "Body must be JSON" }, 400, securityHeaders);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return json({ error: "Body must be a JSON object" }, 400, securityHeaders);
  }
  const doc = parsed as Record<string, unknown>;
  if (doc.schema !== MESH_SNAPSHOT_SCHEMA) {
    return json({ error: `schema must be ${MESH_SNAPSHOT_SCHEMA}` }, 400, securityHeaders);
  }
  if (doc.node !== node) {
    return json({ error: "Body node does not match signed node" }, 400, securityHeaders);
  }
  const generatedAt = doc.generated_at;
  if (typeof generatedAt !== "number" || !Number.isFinite(generatedAt) || generatedAt <= 0) {
    return json({ error: "generated_at must be unix milliseconds" }, 400, securityHeaders);
  }
  if (generatedAt > nowMs + MESH_INGEST_FUTURE_SKEW_MS || generatedAt < nowMs - MESH_INGEST_WINDOW_SEC * 1000) {
    return json({ error: "generated_at outside accepted window" }, 400, securityHeaders);
  }
  const snapshots = doc.snapshots ?? {};
  const unchanged = doc.unchanged ?? {};
  const hashes = doc.hashes ?? {};
  if (typeof hashes !== "object" || Array.isArray(hashes)) {
    return json({ error: "hashes must be an object" }, 400, securityHeaders);
  }
  if (typeof snapshots !== "object" || Array.isArray(snapshots) || typeof unchanged !== "object" || Array.isArray(unchanged)) {
    return json({ error: "snapshots and unchanged must be objects" }, 400, securityHeaders);
  }
  const snapEntries = Object.entries(snapshots as Record<string, unknown>);
  const touchEntries = Object.entries(unchanged as Record<string, unknown>);
  if (snapEntries.length + touchEntries.length === 0) {
    return json({ error: "Nothing to ingest" }, 400, securityHeaders);
  }
  if (snapEntries.length + touchEntries.length > MESH_INGEST_MAX_ITEMS) {
    return json({ error: `At most ${MESH_INGEST_MAX_ITEMS} snapshot keys per request` }, 413, securityHeaders);
  }
  const items: IngestItem[] = [];
  for (const [key, value] of snapEntries) {
    if (!isValidSnapshotKey(key)) {
      return json({ error: `Snapshot key not allowlisted: ${key.slice(0, 64)}` }, 400, securityHeaders);
    }
    if (value === null || typeof value !== "object") {
      return json({ error: `Snapshot ${key} must be a JSON object or array` }, 400, securityHeaders);
    }
    const body = JSON.stringify(deepRedact(value));
    if (body.length > MESH_SNAPSHOT_MAX_BYTES) {
      return json({ error: `Snapshot ${key} exceeds ${MESH_SNAPSHOT_MAX_BYTES} bytes` }, 413, securityHeaders);
    }
    // The publisher's own content hash; later "unchanged" touches must present the same hash.
    const publisherHash = (hashes as Record<string, unknown>)[key];
    if (typeof publisherHash !== "string" || !HASH_RE.test(publisherHash)) {
      return json({ error: `hashes.${key.slice(0, 64)} must be a sha256 hex string` }, 400, securityHeaders);
    }
    items.push({ key, body, hash: publisherHash });
  }
  const touches: IngestTouch[] = [];
  for (const [key, hash] of touchEntries) {
    if (!isValidSnapshotKey(key) || typeof hash !== "string" || !HASH_RE.test(hash)) {
      return json({ error: `Invalid unchanged entry: ${key.slice(0, 64)}` }, 400, securityHeaders);
    }
    touches.push({ key, hash });
  }

  const stub = env.MESH_CHANNEL.get(env.MESH_CHANNEL.idFromName(channel));
  const doResp = await stub.fetch("https://mesh-channel.do/ingest", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ channel, node, nonce, ts: tsSec, now_ms: nowMs, generated_at: generatedAt, items, touches }),
  });
  const result = (await doResp.json().catch(() => ({}))) as Record<string, unknown>;
  return json(result, doResp.status, securityHeaders);
}

// ---------------------------------------------------------------------------
// Reads
// ---------------------------------------------------------------------------

export interface MeshSnapshotRecord {
  key: string;
  body: string;
  generated_at: number;
  received_at: number;
  source_node: string;
}

export async function readMeshSnapshot(
  env: MeshSnapshotEnv,
  channel: string,
  key: string,
): Promise<MeshSnapshotRecord | null> {
  if (!env.MESH_CHANNEL || !isValidSnapshotKey(key) || meshSnapshotsDisabled(env)) return null;
  try {
    const stub = env.MESH_CHANNEL.get(env.MESH_CHANNEL.idFromName(channel));
    const resp = await stub.fetch(`https://mesh-channel.do/read?key=${encodeURIComponent(key)}`);
    if (!resp.ok) return null;
    const rec = (await resp.json()) as Partial<MeshSnapshotRecord> & { found?: boolean };
    if (!rec.found || typeof rec.body !== "string" || typeof rec.generated_at !== "number") return null;
    return {
      key,
      body: rec.body,
      generated_at: rec.generated_at,
      received_at: typeof rec.received_at === "number" ? rec.received_at : rec.generated_at,
      source_node: typeof rec.source_node === "string" ? rec.source_node : "",
    };
  } catch {
    return null;
  }
}

export function snapshotAgeMs(rec: MeshSnapshotRecord, nowMs: number): number {
  return Math.max(0, nowMs - rec.generated_at);
}

export function snapshotResponse(
  rec: MeshSnapshotRecord,
  nowMs: number,
  stale: boolean,
  securityHeaders: Record<string, string>,
): Response {
  let bodyText = rec.body;
  if (stale) {
    try {
      const parsed: unknown = JSON.parse(rec.body);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        bodyText = JSON.stringify({ ...(parsed as Record<string, unknown>), stale: true });
      }
    } catch {
      // keep original body
    }
  }
  const headers = new Headers(securityHeaders);
  headers.set("Content-Type", "application/json; charset=utf-8");
  headers.set("Cache-Control", "private, no-store");
  headers.set("X-Dialtone-Snapshot", stale ? "do-stale" : "do");
  headers.set("X-Dialtone-Snapshot-Node", rec.source_node);
  headers.set("X-Dialtone-Snapshot-Generated-At", new Date(rec.generated_at).toISOString());
  headers.set("X-Dialtone-Snapshot-Age-Ms", String(snapshotAgeMs(rec, nowMs)));
  return new Response(bodyText, { status: 200, headers });
}

export interface ServeMeshReadArgs {
  env: MeshSnapshotEnv;
  channel: string;
  key: string | null;
  nowMs: number;
  securityHeaders: Record<string, string>;
  /** Tunnel/origin fetch; null when no origin is configured. */
  viaOrigin: (() => Promise<Response>) | null;
  /** Response to return when there is neither a snapshot nor an origin. */
  noOrigin: () => Response;
}

/** DO-first read with tunnel fallback; stale snapshot only when the tunnel fails too. */
export async function serveMeshRead(args: ServeMeshReadArgs): Promise<Response> {
  const { env, channel, key, nowMs, securityHeaders, viaOrigin, noOrigin } = args;
  const rec = key ? await readMeshSnapshot(env, channel, key) : null;
  if (rec && snapshotAgeMs(rec, nowMs) <= MESH_SNAPSHOT_FRESH_MS) {
    return snapshotResponse(rec, nowMs, false, securityHeaders);
  }
  let originResp: Response | null = null;
  if (viaOrigin) {
    try {
      originResp = await viaOrigin();
    } catch {
      originResp = null;
    }
    if (originResp && originResp.ok) return originResp;
  }
  if (rec) return snapshotResponse(rec, nowMs, true, securityHeaders);
  return originResp ?? noOrigin();
}

/** Same as serveMeshRead but returns parsed JSON objects (used by /api/mesh/users). */
export async function readMeshJson(
  env: MeshSnapshotEnv,
  channel: string,
  key: string,
  nowMs: number,
  viaOrigin: (() => Promise<Record<string, unknown> | null>) | null,
): Promise<Record<string, unknown> | null> {
  const rec = await readMeshSnapshot(env, channel, key);
  const parse = (r: MeshSnapshotRecord): Record<string, unknown> | null => {
    try {
      const v: unknown = JSON.parse(r.body);
      return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
    } catch {
      return null;
    }
  };
  if (rec && snapshotAgeMs(rec, nowMs) <= MESH_SNAPSHOT_FRESH_MS) return parse(rec);
  const fromOrigin = viaOrigin ? await viaOrigin().catch(() => null) : null;
  if (fromOrigin) return fromOrigin;
  return rec ? parse(rec) : null;
}

export async function readMeshSnapshotStatus(
  env: MeshSnapshotEnv,
  channel: string,
  nowMs: number,
): Promise<Record<string, unknown>> {
  if (!env.MESH_CHANNEL || meshSnapshotsDisabled(env)) {
    return { channel, configured: false, disabled: meshSnapshotsDisabled(env), snapshots: [] };
  }
  const stub = env.MESH_CHANNEL.get(env.MESH_CHANNEL.idFromName(channel));
  const resp = await stub.fetch("https://mesh-channel.do/status");
  const body = (await resp.json().catch(() => ({}))) as { snapshots?: Array<Record<string, unknown>> };
  const snapshots = (body.snapshots ?? []).map((s) => {
    const gen = typeof s.generated_at === "number" ? s.generated_at : 0;
    const age = Math.max(0, nowMs - gen);
    return {
      ...s,
      generated_at: gen ? new Date(gen).toISOString() : null,
      received_at: typeof s.received_at === "number" ? new Date(s.received_at).toISOString() : null,
      age_ms: age,
      fresh: age <= MESH_SNAPSHOT_FRESH_MS,
    };
  });
  return {
    channel,
    configured: true,
    fresh_window_ms: MESH_SNAPSHOT_FRESH_MS,
    ingest_keys_configured: Object.keys(parseIngestKeys(env.MESH_INGEST_KEYS)).length,
    snapshots,
  };
}

// ---------------------------------------------------------------------------
// Durable Object
// ---------------------------------------------------------------------------

interface SqlCursorLike {
  toArray(): Array<Record<string, unknown>>;
}

interface SqlStorageLike {
  exec(query: string, ...bindings: unknown[]): SqlCursorLike;
}

interface DurableObjectStateLike {
  storage: { sql: SqlStorageLike };
}

/**
 * SQLite-backed Durable Object; one instance per channel (idFromName(channel)).
 * Internal API (only reachable through the Worker binding):
 *   POST /ingest  {node, nonce, ts, now_ms, generated_at, items[], touches[]}
 *   GET  /read?key=<snapshot key>   newest snapshot across nodes
 *   GET  /status                    per key/node metadata, no bodies
 */
export class MeshChannelDO {
  private sql: SqlStorageLike;

  constructor(ctx: DurableObjectStateLike, _env?: unknown) {
    this.sql = ctx.storage.sql;
    this.sql.exec(
      `CREATE TABLE IF NOT EXISTS snapshots (
        key TEXT NOT NULL,
        node TEXT NOT NULL,
        body TEXT NOT NULL,
        hash TEXT NOT NULL,
        generated_at INTEGER NOT NULL,
        received_at INTEGER NOT NULL,
        PRIMARY KEY (key, node)
      )`,
    );
    this.sql.exec(
      `CREATE TABLE IF NOT EXISTS nonces (
        node TEXT NOT NULL,
        nonce TEXT NOT NULL,
        ts INTEGER NOT NULL,
        PRIMARY KEY (node, nonce)
      )`,
    );
    this.sql.exec(
      `CREATE TABLE IF NOT EXISTS agent_pickups (
        session_id TEXT PRIMARY KEY,
        status TEXT NOT NULL,
        pickup_token TEXT,
        token_hash TEXT,
        session_json TEXT NOT NULL,
        collected_at INTEGER,
        expires_at INTEGER NOT NULL
      )`,
    );
    this.sql.exec("CREATE INDEX IF NOT EXISTS idx_agent_pickups_token_hash ON agent_pickups(token_hash)");
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const respond = (payload: unknown, status = 200) =>
      new Response(JSON.stringify(payload), {
        status,
        headers: { "Content-Type": "application/json" },
      });
    if (url.pathname === "/agent-pickup/put" && request.method === "POST") {
      const body = (await request.json()) as {
        session_id: string;
        status: string;
        pickup_token?: string | null;
        preserve_pickup?: boolean;
        token_hash?: string | null;
        session_json: string;
        expires_at: number;
        now_sec?: number;
      };
      const sid = String(body.session_id || "").trim();
      if (!sid) return respond({ ok: false, error: "session_id required" }, 400);
      const nowSec = Number(body.now_sec || Math.floor(Date.now() / 1000));
      const expiresAt = Number(body.expires_at || nowSec + 86400);
      const tokenVal = typeof body.pickup_token === "string" && body.pickup_token.length > 0 ? body.pickup_token : null;
      const hashVal = typeof body.token_hash === "string" && body.token_hash.length > 0 ? body.token_hash : null;
      this.sql.exec("DELETE FROM agent_pickups WHERE expires_at <= ?", nowSec - 3600);
      if (body.preserve_pickup) {
        this.sql.exec(
          `INSERT INTO agent_pickups (session_id, status, pickup_token, token_hash, session_json, collected_at, expires_at)
           VALUES (?, ?, ?, ?, ?, NULL, ?)
           ON CONFLICT(session_id) DO UPDATE SET
             status = excluded.status,
             token_hash = excluded.token_hash,
             session_json = excluded.session_json,
             expires_at = excluded.expires_at`,
          sid,
          String(body.status || "active"),
          tokenVal,
          hashVal,
          String(body.session_json || "{}"),
          expiresAt,
        );
      } else {
        this.sql.exec(
          `INSERT INTO agent_pickups (session_id, status, pickup_token, token_hash, session_json, collected_at, expires_at)
           VALUES (?, ?, ?, ?, ?, NULL, ?)
           ON CONFLICT(session_id) DO UPDATE SET
             status = excluded.status,
             pickup_token = excluded.pickup_token,
             token_hash = excluded.token_hash,
             session_json = excluded.session_json,
             collected_at = CASE WHEN excluded.pickup_token IS NOT NULL THEN NULL ELSE agent_pickups.collected_at END,
             expires_at = excluded.expires_at`,
          sid,
          String(body.status || "active"),
          tokenVal,
          hashVal,
          String(body.session_json || "{}"),
          expiresAt,
        );
      }
      return respond({ ok: true, session_id: sid });
    }
    if (url.pathname === "/agent-pickup/collect" && request.method === "POST") {
      const body = (await request.json()) as { session_id?: string; now_sec?: number };
      const sid = String(body.session_id || "").trim();
      if (!sid) return respond({ found: false });
      const nowSec = Number(body.now_sec || Math.floor(Date.now() / 1000));
      const rows = this.sql
        .exec(
          "SELECT status, pickup_token, session_json, collected_at, expires_at FROM agent_pickups WHERE session_id = ? LIMIT 1",
          sid,
        )
        .toArray();
      if (rows.length === 0) return respond({ found: false });
      const r = rows[0];
      const status = String(r.status || "");
      const sessionJson = String(r.session_json || "{}");
      const rawTok = r.pickup_token === null || r.pickup_token === undefined ? "" : String(r.pickup_token);
      if (status !== "active") {
        return respond({ found: true, status, token: null, already_collected: false, session_json: sessionJson });
      }
      if (rawTok) {
        this.sql.exec(
          "UPDATE agent_pickups SET pickup_token = NULL, collected_at = ? WHERE session_id = ?",
          nowSec,
          sid,
        );
        return respond({
          found: true,
          status: "active",
          token: rawTok,
          already_collected: false,
          session_json: sessionJson,
        });
      }
      return respond({
        found: true,
        status: "active",
        token: null,
        already_collected: true,
        session_json: sessionJson,
      });
    }
    if (url.pathname === "/agent-pickup/session" && request.method === "GET") {
      const sid = (url.searchParams.get("session_id") || "").trim();
      if (!sid) return respond({ found: false });
      const rows = this.sql
        .exec("SELECT status, session_json, expires_at FROM agent_pickups WHERE session_id = ? LIMIT 1", sid)
        .toArray();
      if (rows.length === 0) return respond({ found: false });
      const r = rows[0];
      return respond({
        found: true,
        status: String(r.status || ""),
        session_json: String(r.session_json || "{}"),
        expires_at: Number(r.expires_at || 0),
      });
    }
    if (url.pathname === "/agent-pickup/by-token" && request.method === "GET") {
      const hash = (url.searchParams.get("hash") || "").trim();
      if (!hash) return respond({ found: false });
      const rows = this.sql
        .exec(
          "SELECT session_id, status, session_json, expires_at FROM agent_pickups WHERE token_hash = ? LIMIT 1",
          hash,
        )
        .toArray();
      if (rows.length === 0) return respond({ found: false });
      const r = rows[0];
      return respond({
        found: true,
        session_id: String(r.session_id || ""),
        status: String(r.status || ""),
        session_json: String(r.session_json || "{}"),
        expires_at: Number(r.expires_at || 0),
      });
    }
    if (url.pathname === "/ingest" && request.method === "POST") {
      const body = (await request.json()) as {
        node: string;
        nonce: string;
        ts: number;
        now_ms: number;
        generated_at: number;
        items: IngestItem[];
        touches: IngestTouch[];
      };
      return respond(...this.ingest(body));
    }
    if (url.pathname === "/read" && request.method === "GET") {
      const key = url.searchParams.get("key") || "";
      const rows = this.sql
        .exec(
          "SELECT body, generated_at, received_at, node FROM snapshots WHERE key = ? ORDER BY generated_at DESC, received_at DESC LIMIT 1",
          key,
        )
        .toArray();
      if (rows.length === 0) return respond({ found: false });
      const r = rows[0];
      return respond({
        found: true,
        body: String(r.body),
        generated_at: Number(r.generated_at),
        received_at: Number(r.received_at),
        source_node: String(r.node),
      });
    }
    if (url.pathname === "/status" && request.method === "GET") {
      const rows = this.sql
        .exec("SELECT key, node, generated_at, received_at, length(body) AS bytes FROM snapshots ORDER BY key, node")
        .toArray();
      return respond({
        snapshots: rows.map((r) => ({
          key: String(r.key),
          node: String(r.node),
          generated_at: Number(r.generated_at),
          received_at: Number(r.received_at),
          bytes: Number(r.bytes),
        })),
      });
    }
    return respond({ error: "not found" }, 404);
  }

  private ingest(body: {
    node: string;
    nonce: string;
    ts: number;
    now_ms: number;
    generated_at: number;
    items: IngestItem[];
    touches: IngestTouch[];
  }): [Record<string, unknown>, number] {
    const nowMs = Number(body.now_ms) || Date.now();
    // Purge nonces older than twice the replay window; then enforce one-time use.
    this.sql.exec("DELETE FROM nonces WHERE ts < ?", Math.floor(nowMs / 1000) - 2 * MESH_INGEST_WINDOW_SEC);
    const seen = this.sql
      .exec("SELECT 1 AS hit FROM nonces WHERE node = ? AND nonce = ?", body.node, body.nonce)
      .toArray();
    if (seen.length > 0) {
      return [{ error: "Replayed nonce" }, 409];
    }
    this.sql.exec("INSERT INTO nonces (node, nonce, ts) VALUES (?, ?, ?)", body.node, body.nonce, body.ts);

    let stored = 0;
    let touched = 0;
    let ignoredOlder = 0;
    const touchMissed: string[] = [];
    for (const item of body.items || []) {
      const prev = this.sql
        .exec("SELECT generated_at FROM snapshots WHERE key = ? AND node = ?", item.key, body.node)
        .toArray();
      if (prev.length > 0 && Number(prev[0].generated_at) > body.generated_at) {
        ignoredOlder += 1;
        continue;
      }
      this.sql.exec(
        `INSERT INTO snapshots (key, node, body, hash, generated_at, received_at) VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(key, node) DO UPDATE SET body = excluded.body, hash = excluded.hash,
           generated_at = excluded.generated_at, received_at = excluded.received_at`,
        item.key,
        body.node,
        item.body,
        item.hash,
        body.generated_at,
        nowMs,
      );
      stored += 1;
    }
    for (const t of body.touches || []) {
      const prev = this.sql
        .exec("SELECT hash, generated_at FROM snapshots WHERE key = ? AND node = ?", t.key, body.node)
        .toArray();
      if (prev.length === 0 || String(prev[0].hash) !== t.hash) {
        touchMissed.push(t.key);
        continue;
      }
      if (Number(prev[0].generated_at) > body.generated_at) {
        ignoredOlder += 1;
        continue;
      }
      this.sql.exec(
        "UPDATE snapshots SET generated_at = ?, received_at = ? WHERE key = ? AND node = ?",
        body.generated_at,
        nowMs,
        t.key,
        body.node,
      );
      touched += 1;
    }
    // touch_missed tells the publisher to resend full bodies for those keys.
    return [{ ok: true, stored, touched, ignored_older: ignoredOlder, touch_missed: touchMissed }, 200];
  }
}
