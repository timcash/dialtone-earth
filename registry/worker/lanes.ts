import type { KvNamespaceBinding } from "./auth.ts";
import type { R2BucketBinding } from "./registry.ts";

export interface LanesEnv {
  DIALTONE_AUTH_TOKENS?: KvNamespaceBinding;
  DIALTONE_REGISTRY?: R2BucketBinding;
}

export interface LaneFileEntry {
  sha256: string;
  content_type: string;
  bytes: number;
}

export interface LaneManifest {
  rev: number;
  lane: "main" | "test";
  message: string;
  author: string;
  git_sha?: string;
  created_at: string;
  files: Record<string, LaneFileEntry>;
}

export interface LaneRevisionSummary {
  rev: number;
  message: string;
  author: string;
  git_sha?: string;
  created_at: string;
  file_count: number;
  source_lane: string;
}

const KV_LANE_MAIN = "lanes:main:v1";
const KV_LANE_TEST = "lanes:test:v1";
const KV_LANE_REVISIONS = "lanes:revisions:v1";
const R2_BLOB_PREFIX = "lanes/blobs/";
const R2_REV_PREFIX = "lanes/revisions/";
const SHA256_RE = /^[a-f0-9]{64}$/i;

function guessContentType(path: string): string {
  const lower = path.toLowerCase();
  if (lower.endsWith(".html")) return "text/html; charset=utf-8";
  if (lower.endsWith(".js") || lower.endsWith(".mjs")) return "application/javascript; charset=utf-8";
  if (lower.endsWith(".css")) return "text/css; charset=utf-8";
  if (lower.endsWith(".json")) return "application/json; charset=utf-8";
  if (lower.endsWith(".svg")) return "image/svg+xml";
  if (lower.endsWith(".png")) return "image/png";
  if (lower.endsWith(".ico")) return "image/x-icon";
  if (lower.endsWith(".sh") || lower.endsWith(".ps1") || lower.endsWith(".txt")) {
    return "text/plain; charset=utf-8";
  }
  return "application/octet-stream";
}

function normalizeAssetPath(raw: string): string | null {
  const trimmed = raw.trim().replace(/\\/g, "/");
  if (!trimmed || trimmed.includes("..")) return null;
  const withSlash = trimmed.startsWith("/") ? trimmed : "/" + trimmed;
  return withSlash.replace(/\/{2,}/g, "/");
}

export async function readLaneManifest(
  kv: KvNamespaceBinding | undefined,
  lane: "main" | "test",
): Promise<LaneManifest | null> {
  if (!kv) return null;
  const raw = await kv.get(lane === "main" ? KV_LANE_MAIN : KV_LANE_TEST);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as LaneManifest;
  } catch {
    return null;
  }
}

export async function readLaneRevisions(
  kv: KvNamespaceBinding | undefined,
): Promise<LaneRevisionSummary[]> {
  if (!kv) return [];
  const raw = await kv.get(KV_LANE_REVISIONS);
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as LaneRevisionSummary[]) : [];
  } catch {
    return [];
  }
}

async function readRevisionSnapshot(
  env: LanesEnv,
  rev: number,
): Promise<LaneManifest | null> {
  if (!env.DIALTONE_REGISTRY) return null;
  const obj = await env.DIALTONE_REGISTRY.get(`${R2_REV_PREFIX}rev-${rev}.json`);
  if (!obj) return null;
  try {
    const text =
      typeof obj.text === "function"
        ? await obj.text()
        : new TextDecoder().decode(await obj.arrayBuffer());
    return JSON.parse(text) as LaneManifest;
  } catch {
    return null;
  }
}

function laneHeaders(
  securityHeaders: Record<string, string>,
  contentType: string,
  cacheControl = "private, no-store",
): Headers {
  const h = new Headers(securityHeaders);
  h.set("Content-Type", contentType);
  h.set("Cache-Control", cacheControl);
  return h;
}

function jsonResp(
  payload: unknown,
  status: number,
  securityHeaders: Record<string, string>,
): Response {
  return new Response(JSON.stringify(payload, null, 2), {
    status,
    headers: laneHeaders(securityHeaders, "application/json; charset=utf-8"),
  });
}

export async function handleLanesApi(
  request: Request,
  env: LanesEnv,
  actorEmail: string,
  securityHeaders: Record<string, string>,
  nowSec: number,
): Promise<Response | null> {
  const url = new URL(request.url);
  const path = url.pathname;
  const kv = env.DIALTONE_AUTH_TOKENS;
  const r2 = env.DIALTONE_REGISTRY;
  const nowIso = new Date(nowSec * 1000).toISOString();

  if (path === "/api/lanes/status" && request.method === "GET") {
    const [main, test, revisions] = await Promise.all([
      readLaneManifest(kv, "main"),
      readLaneManifest(kv, "test"),
      readLaneRevisions(kv),
    ]);
    const mainJson = main ? JSON.stringify(main.files) : "";
    const testJson = test ? JSON.stringify(test.files) : "";
    return jsonResp(
      {
        main,
        test,
        revisions,
        has_unpromoted_changes: Boolean(test && testJson !== mainJson),
      },
      200,
      securityHeaders,
    );
  }

  if (path === "/api/lanes/blobs/check" && request.method === "POST") {
    if (!r2) {
      return jsonResp({ error: "DIALTONE_REGISTRY R2 binding required" }, 503, securityHeaders);
    }
    let body: { hashes?: string[] };
    try {
      body = (await request.json()) as { hashes?: string[] };
    } catch {
      return jsonResp({ error: "Invalid JSON body" }, 400, securityHeaders);
    }
    const hashes = Array.isArray(body.hashes) ? body.hashes : [];
    const missing: string[] = [];
    for (const rawHash of hashes) {
      const h = String(rawHash || "").trim().toLowerCase();
      if (!SHA256_RE.test(h)) continue;
      const existing = await r2.get(R2_BLOB_PREFIX + h);
      if (!existing) {
        missing.push(h);
      }
    }
    return jsonResp({ missing, checked: hashes.length }, 200, securityHeaders);
  }

  if (path.startsWith("/api/lanes/blobs/") && request.method === "PUT") {
    if (!r2) {
      return jsonResp({ error: "DIALTONE_REGISTRY R2 binding required" }, 503, securityHeaders);
    }
    const sha = path.slice("/api/lanes/blobs/".length).trim().toLowerCase();
    if (!SHA256_RE.test(sha)) {
      return jsonResp({ error: "Invalid SHA-256 blob hash" }, 400, securityHeaders);
    }
    const buf = await request.arrayBuffer();
    const actualDigest = await crypto.subtle.digest("SHA-256", buf);
    const actualHex = Array.from(new Uint8Array(actualDigest))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    if (actualHex !== sha) {
      return jsonResp(
        { error: `SHA-256 mismatch: expected ${sha}, got ${actualHex}` },
        400,
        securityHeaders,
      );
    }
    const ct = request.headers.get("Content-Type") || "application/octet-stream";
    await r2.put(R2_BLOB_PREFIX + sha, buf, {
      httpMetadata: { contentType: ct, cacheControl: "public, max-age=31536000, immutable" },
      customMetadata: { sha256: sha, uploaded_by: actorEmail },
    });
    return jsonResp({ ok: true, sha256: sha, bytes: buf.byteLength }, 200, securityHeaders);
  }

  if (path === "/api/lanes/test" && request.method === "POST") {
    if (!kv || !r2) {
      return jsonResp({ error: "KV and R2 bindings required" }, 503, securityHeaders);
    }
    let body: {
      message?: string;
      git_sha?: string;
      files?: Record<string, { sha256: string; content_type?: string; bytes?: number }>;
    };
    try {
      body = (await request.json()) as typeof body;
    } catch {
      return jsonResp({ error: "Invalid JSON body" }, 400, securityHeaders);
    }
    const rawFiles = body.files || {};
    const sanitized: Record<string, LaneFileEntry> = {};
    for (const [k, v] of Object.entries(rawFiles)) {
      const norm = normalizeAssetPath(k);
      const sha = String(v?.sha256 || "").trim().toLowerCase();
      if (!norm || !SHA256_RE.test(sha)) {
        return jsonResp({ error: `Invalid file entry for ${k}` }, 400, securityHeaders);
      }
      sanitized[norm] = {
        sha256: sha,
        content_type: v.content_type || guessContentType(norm),
        bytes: Number(v.bytes) || 0,
      };
    }
    if (Object.keys(sanitized).length === 0) {
      return jsonResp({ error: "At least one file entry is required for TEST lane" }, 400, securityHeaders);
    }
    const prevTest = await readLaneManifest(kv, "test");
    const nextManifest: LaneManifest = {
      rev: (prevTest?.rev || 0) + 1,
      lane: "test",
      message: String(body.message || "TEST preview update").trim().slice(0, 200),
      author: actorEmail,
      git_sha: body.git_sha ? String(body.git_sha).trim().slice(0, 64) : undefined,
      created_at: nowIso,
      files: sanitized,
    };
    await kv.put(KV_LANE_TEST, JSON.stringify(nextManifest));
    return jsonResp({ ok: true, lane: "test", manifest: nextManifest }, 200, securityHeaders);
  }

  if (path === "/api/lanes/promote" && request.method === "POST") {
    if (!kv || !r2) {
      return jsonResp({ error: "KV and R2 bindings required" }, 503, securityHeaders);
    }
    let body: { message?: string; discard?: boolean; git_sha?: string } = {};
    try {
      body = (await request.json()) as typeof body;
    } catch {
      body = {};
    }
    const currentMain = await readLaneManifest(kv, "main");
    if (body.discard) {
      if (currentMain) {
        await kv.put(KV_LANE_TEST, JSON.stringify({ ...currentMain, lane: "test" }));
      } else {
        await kv.delete(KV_LANE_TEST);
      }
      return jsonResp({ ok: true, discarded: true, main: currentMain }, 200, securityHeaders);
    }

    const currentTest = await readLaneManifest(kv, "test");
    if (!currentTest) {
      return jsonResp({ error: "No TEST lane build staged to promote" }, 400, securityHeaders);
    }

    const revisions = await readLaneRevisions(kv);
    const maxRev = revisions.reduce((acc, r) => Math.max(acc, r.rev), currentMain?.rev || 0);
    const nextRev = maxRev + 1;
    const promoted: LaneManifest = {
      rev: nextRev,
      lane: "main",
      message: String(body.message || currentTest.message || `Promote rev ${nextRev}`).trim().slice(0, 200),
      author: actorEmail,
      git_sha: body.git_sha ? String(body.git_sha).trim().slice(0, 64) : currentTest.git_sha,
      created_at: nowIso,
      files: currentTest.files,
    };
    await r2.put(`${R2_REV_PREFIX}rev-${nextRev}.json`, JSON.stringify(promoted, null, 2), {
      httpMetadata: { contentType: "application/json; charset=utf-8", cacheControl: "private, no-store" },
    });
    await kv.put(KV_LANE_MAIN, JSON.stringify(promoted));
    await kv.put(KV_LANE_TEST, JSON.stringify({ ...promoted, lane: "test" }));

    const nextSummary: LaneRevisionSummary = {
      rev: nextRev,
      message: promoted.message,
      author: actorEmail,
      git_sha: promoted.git_sha,
      created_at: nowIso,
      file_count: Object.keys(promoted.files).length,
      source_lane: "test",
    };
    const merged = [nextSummary, ...revisions.filter((r) => r.rev !== nextRev)].slice(0, 100);
    await kv.put(KV_LANE_REVISIONS, JSON.stringify(merged));
    return jsonResp({ ok: true, promoted, rev: nextRev }, 200, securityHeaders);
  }

  if (path === "/api/lanes/rollback" && request.method === "POST") {
    if (!kv || !r2) {
      return jsonResp({ error: "KV and R2 bindings required" }, 503, securityHeaders);
    }
    let body: { rev?: number };
    try {
      body = (await request.json()) as { rev?: number };
    } catch {
      return jsonResp({ error: "Invalid JSON body" }, 400, securityHeaders);
    }
    const targetRev = Number(body.rev);
    if (!Number.isInteger(targetRev) || targetRev < 1) {
      return jsonResp({ error: "Valid integer rev >= 1 is required" }, 400, securityHeaders);
    }
    const snap = await readRevisionSnapshot(env, targetRev);
    if (!snap) {
      return jsonResp({ error: `Revision ${targetRev} not found` }, 404, securityHeaders);
    }
    const active: LaneManifest = {
      ...snap,
      lane: "main",
    };
    await kv.put(KV_LANE_MAIN, JSON.stringify(active));
    return jsonResp({ ok: true, active_rev: targetRev, main: active }, 200, securityHeaders);
  }

  return null;
}

export async function tryServeLaneAsset(
  request: Request,
  env: LanesEnv,
  lane: "main" | "test",
  assetPathOverride: string | null,
  securityHeaders: Record<string, string>,
): Promise<Response | null> {
  if (request.method !== "GET" && request.method !== "HEAD") return null;
  if (!env.DIALTONE_AUTH_TOKENS || !env.DIALTONE_REGISTRY) return null;
  const manifest = await readLaneManifest(env.DIALTONE_AUTH_TOKENS, lane);
  if (!manifest) return null;

  const url = new URL(request.url);
  const rawPath = assetPathOverride ?? url.pathname;
  const lookup = rawPath === "/" || rawPath === "" ? "/index.html" : rawPath;
  const entry = manifest.files[lookup];
  if (!entry) return null;

  const obj = await env.DIALTONE_REGISTRY.get(R2_BLOB_PREFIX + entry.sha256);
  if (!obj) return null;
  const cache = lookup.startsWith("/assets/")
    ? "public, max-age=31536000, immutable"
    : "private, no-store";
  const headers = laneHeaders(
    securityHeaders,
    entry.content_type || obj.httpMetadata?.contentType || guessContentType(lookup),
    cache,
  );
  headers.set("X-Dialtone-Lane", `${lane}:rev-${manifest.rev}`);
  return new Response(request.method === "HEAD" ? null : (obj.body as BodyInit), {
    status: 200,
    headers,
  });
}
