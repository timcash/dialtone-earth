import type { KvNamespaceBinding } from "./auth.ts";
import { appendChannelLogEntries } from "./channel-logs.ts";
import { isSiteSuperuser, loadRbacState, normalizeEmail, type RbacEnv } from "./rbac.ts";
import type { R2BucketBinding } from "./registry.ts";

export interface IosOtaRecord {
  build_number: number;
  version: string;
  bundle_id: string;
  title: string;
  notes: string;
  r2_key: string;
  sha256: string;
  bytes: number;
  download_token: string;
  updated_at: string;
  updated_by: string;
}

export interface IosOtaEnv extends RbacEnv {
  DIALTONE_AUTH_TOKENS?: KvNamespaceBinding;
  DIALTONE_REGISTRY?: R2BucketBinding;
}

const OTA_LATEST_KV_KEY = "ios:ota:latest:v1";

function jsonResp(
  body: unknown,
  status: number,
  securityHeaders: Record<string, string>,
): Response {
  return new Response(JSON.stringify(body, null, 2) + "\n", {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...securityHeaders,
    },
  });
}

function randomTokenHex(bytes = 24): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function sha256Hex(buf: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", buf);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

function constantTimeEqual(a: string, b: string): boolean {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function escapeXml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

export function buildOtaManifestPlist(opts: {
  ipaUrl: string;
  bundleId: string;
  version: string;
  buildNumber: number;
  title: string;
}): string {
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>items</key>
  <array>
    <dict>
      <key>assets</key>
      <array>
        <dict>
          <key>kind</key>
          <string>software-package</string>
          <key>url</key>
          <string>${escapeXml(opts.ipaUrl)}</string>
        </dict>
      </array>
      <key>metadata</key>
      <dict>
        <key>bundle-identifier</key>
        <string>${escapeXml(opts.bundleId)}</string>
        <key>bundle-version</key>
        <string>${escapeXml(`${opts.version}.${opts.buildNumber}`)}</string>
        <key>kind</key>
        <string>software</string>
        <key>title</key>
        <string>${escapeXml(opts.title)}</string>
      </dict>
    </dict>
  </array>
</dict>
</plist>
`;
}

/**
 * Handles 1-tap Ad-Hoc Over-The-Air (OTA) iOS app self-updates directly from dialtone.earth R2:
 *   PUT /api/ios/ota/upload                  (superuser only: uploads signed Ad-Hoc Dialtone.ipa)
 *   GET /api/ios/ota/latest                  (authenticated user: returns latest build + itms-services:// install_url)
 *   GET /api/ios/ota/manifest.plist?tok=...  (iOS itunesstored: capability-token-gated OTA manifest)
 *   GET /api/ios/ota/Dialtone.ipa?tok=...    (iOS itunesstored: capability-token-gated signed IPA)
 */
export async function handleIosOtaRoute(opts: {
  request: Request;
  url: URL;
  env: IosOtaEnv;
  actorEmail: string;
  securityHeaders: Record<string, string>;
  nowMs?: number;
}): Promise<Response | null> {
  const { request, url, env, securityHeaders } = opts;
  const path = url.pathname;
  if (!path.startsWith("/api/ios/ota/")) return null;

  const kv = env.DIALTONE_AUTH_TOKENS;
  const r2 = env.DIALTONE_REGISTRY;
  const email = normalizeEmail(opts.actorEmail || "");
  const rbac = email ? await loadRbacState(env) : undefined;
  const isSuper = Boolean(email && rbac) && isSiteSuperuser(env, rbac!, email);
  const nowIso = new Date(opts.nowMs ?? Date.now()).toISOString();

  // Helper to read latest OTA record
  const loadLatest = async (): Promise<IosOtaRecord | null> => {
    if (!kv) return null;
    const raw = await kv.get(OTA_LATEST_KV_KEY);
    if (!raw) return null;
    try {
      return JSON.parse(raw) as IosOtaRecord;
    } catch {
      return null;
    }
  };

  // 1. PUT /api/ios/ota/upload — Superuser uploads signed Ad-Hoc Dialtone.ipa to Cloudflare R2
  if (path === "/api/ios/ota/upload" && request.method === "PUT") {
    if (!isSuper) {
      return jsonResp({ ok: false, error: "Superuser authentication required" }, email ? 403 : 401, securityHeaders);
    }
    if (!kv || !r2) {
      return jsonResp({ ok: false, error: "KV and R2 bindings required" }, 503, securityHeaders);
    }
    const buildNum = Number(request.headers.get("X-Dialtone-Build") || url.searchParams.get("build") || "0");
    if (!Number.isInteger(buildNum) || buildNum < 1 || buildNum > 1_000_000) {
      return jsonResp({ ok: false, error: "Valid X-Dialtone-Build integer header is required" }, 400, securityHeaders);
    }
    const version = (request.headers.get("X-Dialtone-Version") || "2.0.0").trim().slice(0, 32) || "2.0.0";
    const bundleId = (request.headers.get("X-Dialtone-Bundle-Id") || "earth.dialtone.tasks").trim().slice(0, 96);
    const title = (request.headers.get("X-Dialtone-Title") || "Dialtone").trim().slice(0, 64) || "Dialtone";
    const notes = (request.headers.get("X-Dialtone-Notes") || `Dialtone Build ${buildNum}`).trim().slice(0, 300);

    const buf = await request.arrayBuffer();
    if (buf.byteLength < 1024 || buf.byteLength > 100 * 1024 * 1024) {
      return jsonResp({ ok: false, error: "IPA payload must be between 1KB and 100MB" }, 400, securityHeaders);
    }
    const sha = await sha256Hex(buf);
    const r2Key = `ios/ota/Dialtone-b${buildNum}.ipa`;
    await r2.put(r2Key, buf, {
      httpMetadata: { contentType: "application/octet-stream", cacheControl: "no-store" },
      customMetadata: {
        build_number: String(buildNum),
        version,
        bundle_id: bundleId,
        sha256: sha,
        uploaded_by: email,
      },
    });

    const prev = await loadLatest();
    const rotate = (request.headers.get("X-Dialtone-Rotate-Token") || "").trim() === "1";
    const downloadToken = !rotate && prev?.download_token ? prev.download_token : randomTokenHex(24);
    const record: IosOtaRecord = {
      build_number: buildNum,
      version,
      bundle_id: bundleId,
      title,
      notes,
      r2_key: r2Key,
      sha256: sha,
      bytes: buf.byteLength,
      download_token: downloadToken,
      updated_at: nowIso,
      updated_by: email,
    };
    await kv.put(OTA_LATEST_KV_KEY, JSON.stringify(record));
    await appendChannelLogEntries(
      kv,
      "metal",
      [
        {
          level: "info",
          kind: "install",
          host: "worker-ota",
          plugin: "dialtone-ios",
          user: email,
          code: "OTA_UPLOADED",
          message: `Published iOS OTA ${record.bundle_id} Build ${record.build_number} (${(record.bytes / 1024 / 1024).toFixed(1)} MB)`,
          detail: record.notes || undefined,
          http_status: 200,
        },
      ],
      { nowIso },
    );

    const manifestUrl = `${url.origin}/api/ios/ota/manifest.plist?tok=${encodeURIComponent(downloadToken)}`;
    const installUrl = `itms-services://?action=download-manifest&url=${encodeURIComponent(manifestUrl)}`;
    return jsonResp(
      {
        ok: true,
        build_number: record.build_number,
        version: record.version,
        bundle_id: record.bundle_id,
        notes: record.notes,
        bytes: record.bytes,
        sha256: record.sha256,
        updated_at: record.updated_at,
        manifest_url: manifestUrl,
        install_url: installUrl,
      },
      200,
      securityHeaders,
    );
  }

  // 2. GET /api/ios/ota/latest — Authenticated Dialtone user checks for newer OTA build
  if (path === "/api/ios/ota/latest" && (request.method === "GET" || request.method === "HEAD")) {
    if (!email) {
      return jsonResp({ ok: false, error: "Sign-in required" }, 401, securityHeaders);
    }
    const rec = await loadLatest();
    if (!rec) {
      return jsonResp({ ok: true, available: false, build_number: 0 }, 200, securityHeaders);
    }
    const rawAttempt = (url.searchParams.get("attempt") || "").trim();
    const clientAttempt = /^[a-z0-9_-]{3,32}$/i.test(rawAttempt) ? rawAttempt : "";
    const attemptQuery = clientAttempt ? `&attempt=${encodeURIComponent(clientAttempt)}` : "";
    const manifestUrl = `${url.origin}/api/ios/ota/manifest.plist?tok=${encodeURIComponent(rec.download_token)}&b=${rec.build_number}${attemptQuery}`;
    const installUrl = `itms-services://?action=download-manifest&url=${encodeURIComponent(manifestUrl)}`;
    return jsonResp(
      {
        ok: true,
        available: true,
        build_number: rec.build_number,
        version: rec.version,
        bundle_id: rec.bundle_id,
        title: rec.title,
        notes: rec.notes,
        bytes: rec.bytes,
        sha256: rec.sha256,
        updated_at: rec.updated_at,
        ...(clientAttempt ? { attempt_id: clientAttempt } : {}),
        manifest_url: manifestUrl,
        install_url: installUrl,
      },
      200,
      securityHeaders,
    );
  }

  // 2b. GET /api/ios/ota/install — 1-tap Safari install page for authenticated Dialtone users
  if (path === "/api/ios/ota/install" && (request.method === "GET" || request.method === "HEAD")) {
    if (!email) {
      return new Response(null, {
        status: 302,
        headers: { Location: "/login?next=%2Fapi%2Fios%2Fota%2Finstall", ...securityHeaders },
      });
    }
    const rec = await loadLatest();
    if (!rec) {
      return new Response(
        `<!doctype html><html><body style="background:#0c0c0c;color:#fff;font-family:ui-monospace,monospace;padding:32px"><h2>No OTA build uploaded yet</h2></body></html>`,
        { status: 404, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", ...securityHeaders } },
      );
    }
    const safariAttempt = `safari_${randomTokenHex(4)}`;
    const manifestUrl = `${url.origin}/api/ios/ota/manifest.plist?tok=${encodeURIComponent(rec.download_token)}&b=${rec.build_number}&attempt=${encodeURIComponent(safariAttempt)}`;
    const installUrl = `itms-services://?action=download-manifest&url=${encodeURIComponent(manifestUrl)}`;
    const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Install Dialtone Build ${rec.build_number}</title>
<style>
  body { margin:0; background:#0b0d10; color:#f2f5f7; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; display:flex; min-height:100vh; align-items:center; justify-content:center; padding:24px; }
  .card { max-width:420px; width:100%; background:#14181f; border:1px solid #2b3240; border-radius:16px; padding:24px; text-align:center; }
  h1 { font-size:20px; margin:0 0 8px; }
  p { font-size:13px; color:#9aa4b2; line-height:1.5; margin:0 0 18px; }
  .btn { display:block; background:#38e089; color:#06110a; text-decoration:none; font-weight:800; font-size:16px; padding:18px 20px; border-radius:12px; }
  .meta { margin-top:14px; font-size:11px; color:#778294; }
</style>
</head>
<body>
  <div class="card">
    <h1>Dialtone iOS · Build ${rec.build_number}</h1>
    <p>${escapeXml(rec.notes)}</p>
    <a class="btn" href="${escapeXml(installUrl)}">INSTALL BUILD ${rec.build_number} (1-TAP OTA)</a>
    <div class="meta">v${escapeXml(rec.version)} · ${Math.round(rec.bytes / 1024 / 1024 * 10) / 10} MB · Zero TestFlight · ${escapeXml(email)}</div>
  </div>
</body>
</html>`;
    return new Response(request.method === "HEAD" ? null : html, {
      status: 200,
      headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", ...securityHeaders },
    });
  }

  const OTA_PROGRESS_KV_KEY = "ios:ota:progress:v1";

  interface IosOtaProgress {
    last_manifest_at?: string;
    last_manifest_build?: number;
    last_manifest_attempt?: string;
    last_ipa_at?: string;
    last_ipa_build?: number;
    last_ipa_bytes?: number;
    last_ipa_attempt?: string;
    last_ipa_status?: number;
    last_error?: string;
    last_error_at?: string;
  }

  const loadProgress = async (): Promise<IosOtaProgress> => {
    if (!kv) return {};
    const raw = await kv.get(OTA_PROGRESS_KV_KEY);
    if (!raw) return {};
    try {
      return (JSON.parse(raw) as IosOtaProgress) || {};
    } catch {
      return {};
    }
  };

  const recordOtaEvent = async (
    patch: Partial<IosOtaProgress>,
    logItem?: { level: "info" | "warn" | "error"; code: string; message: string; detail?: string; http_status?: number },
  ): Promise<void> => {
    if (!kv) return;
    const prev = await loadProgress();
    const next: IosOtaProgress = { ...prev, ...patch };
    await kv.put(OTA_PROGRESS_KV_KEY, JSON.stringify(next), { expirationTtl: 86400 });
    if (logItem) {
      await appendChannelLogEntries(
        kv,
        "metal",
        [
          {
            level: logItem.level,
            kind: logItem.level === "error" ? "error" : "install",
            host: "worker-ota",
            plugin: "dialtone-ios",
            user: email || "itunesstored",
            code: logItem.code,
            message: logItem.message,
            detail: logItem.detail,
            http_status: logItem.http_status,
          },
        ],
        { nowIso },
      );
    }
  };

  // 2c. GET /api/ios/ota/status — Live server-observed OTA download progress for the iOS Update Mode overlay
  if (path === "/api/ios/ota/status" && (request.method === "GET" || request.method === "HEAD")) {
    if (!email) {
      return jsonResp({ ok: false, error: "Sign-in required" }, 401, securityHeaders);
    }
    const [rec, prog] = await Promise.all([loadLatest(), loadProgress()]);
    return jsonResp(
      {
        ok: true,
        build_number: rec?.build_number ?? 0,
        bundle_id: rec?.bundle_id ?? "earth.dialtone.tasks.dev",
        title: rec?.title ?? "Dialtone Dev",
        ipa_bytes: rec?.bytes ?? 0,
        last_manifest_at: prog.last_manifest_at ?? null,
        last_manifest_build: prog.last_manifest_build ?? 0,
        last_manifest_attempt: prog.last_manifest_attempt ?? null,
        last_ipa_at: prog.last_ipa_at ?? null,
        last_ipa_build: prog.last_ipa_build ?? 0,
        last_ipa_bytes: prog.last_ipa_bytes ?? 0,
        last_ipa_attempt: prog.last_ipa_attempt ?? null,
        last_ipa_status: prog.last_ipa_status ?? 0,
        last_error: prog.last_error ?? null,
        last_error_at: prog.last_error_at ?? null,
        server_now: nowIso,
      },
      200,
      securityHeaders,
    );
  }

  // 3. GET /api/ios/ota/manifest.plist?tok=<download_token> — Fetched by iOS itunesstored
  if (path === "/api/ios/ota/manifest.plist" && (request.method === "GET" || request.method === "HEAD")) {
    const rec = await loadLatest();
    const tok = (url.searchParams.get("tok") || "").trim();
    const rawAttempt = (url.searchParams.get("attempt") || "").trim();
    const safeClientAttempt = /^[a-z0-9_-]{3,48}$/i.test(rawAttempt) ? rawAttempt : "";
    const ua = (request.headers.get("User-Agent") || "unknown").slice(0, 80);
    if (!rec || !constantTimeEqual(tok, rec.download_token)) {
      await recordOtaEvent(
        { last_error: "manifest_token_mismatch", last_error_at: nowIso },
        {
          level: "warn",
          code: "OTA_MANIFEST_403",
          message: `iOS OTA manifest.plist rejected (invalid/stale token${safeClientAttempt ? `, attempt=${safeClientAttempt}` : ""})`,
          detail: `ua=${ua}`,
          http_status: 403,
        },
      );
      return jsonResp({ ok: false, error: "Invalid or expired OTA manifest token" }, 403, securityHeaders);
    }
    // Unique attempt nonce prevents iOS itunesstored from skipping re-download on retry while preserving client attempt correlation.
    const nonce = randomTokenHex(4);
    const attemptTag = safeClientAttempt ? `${safeClientAttempt}_${nonce}` : nonce;
    const ipaUrl = `${url.origin}/api/ios/ota/Dialtone.ipa?tok=${encodeURIComponent(rec.download_token)}&b=${rec.build_number}&attempt=${encodeURIComponent(attemptTag)}`;
    const plist = buildOtaManifestPlist({
      ipaUrl,
      bundleId: rec.bundle_id,
      version: rec.version,
      buildNumber: rec.build_number,
      title: rec.title,
    });
    const plistBytes = new TextEncoder().encode(plist);
    if (request.method === "GET") {
      await recordOtaEvent(
        {
          last_manifest_at: nowIso,
          last_manifest_build: rec.build_number,
          last_manifest_attempt: safeClientAttempt || attemptTag,
          last_error: undefined,
        },
        {
          level: "info",
          code: "OTA_MANIFEST_SERVED",
          message: `Served manifest.plist for ${rec.bundle_id} Build ${rec.build_number} to iOS (attempt=${safeClientAttempt || attemptTag})`,
          detail: `ua=${ua}`,
          http_status: 200,
        },
      );
    } else {
      await recordOtaEvent(
        {},
        {
          level: "info",
          code: "OTA_MANIFEST_HEAD",
          message: `HEAD manifest.plist for ${rec.bundle_id} Build ${rec.build_number} (attempt=${safeClientAttempt || attemptTag})`,
          detail: `ua=${ua}`,
          http_status: 200,
        },
      );
    }
    return new Response(request.method === "HEAD" ? null : plistBytes, {
      status: 200,
      headers: {
        "Content-Type": "application/xml; charset=utf-8",
        "Content-Length": String(plistBytes.byteLength),
        "Cache-Control": "no-store",
        ...securityHeaders,
      },
    });
  }

  // 4. GET/HEAD /api/ios/ota/Dialtone.ipa?tok=<download_token> — Streamed by iOS itunesstored (with HTTP Range support)
  if (path === "/api/ios/ota/Dialtone.ipa" && (request.method === "GET" || request.method === "HEAD")) {
    const rec = await loadLatest();
    const tok = (url.searchParams.get("tok") || "").trim();
    const rawAttempt = (url.searchParams.get("attempt") || "").trim();
    const safeAttempt = /^[a-z0-9_-]{3,64}$/i.test(rawAttempt) ? rawAttempt : "none";
    const ua = (request.headers.get("User-Agent") || "unknown").slice(0, 80);
    if (!rec || !constantTimeEqual(tok, rec.download_token)) {
      await recordOtaEvent(
        { last_error: "ipa_token_mismatch", last_error_at: nowIso },
        {
          level: "warn",
          code: "OTA_IPA_403",
          message: `iOS OTA Dialtone.ipa rejected (invalid/stale token, attempt=${safeAttempt})`,
          detail: `ua=${ua}`,
          http_status: 403,
        },
      );
      return jsonResp({ ok: false, error: "Invalid or expired OTA IPA token" }, 403, securityHeaders);
    }
    if (!r2) {
      return jsonResp({ ok: false, error: "R2 binding required" }, 503, securityHeaders);
    }
    const obj = await r2.get(rec.r2_key);
    if (!obj) {
      await recordOtaEvent(
        { last_error: "ipa_missing_r2", last_error_at: nowIso },
        {
          level: "error",
          code: "OTA_IPA_404",
          message: `OTA IPA missing in R2 for Build ${rec.build_number} (attempt=${safeAttempt})`,
          detail: `ua=${ua}`,
          http_status: 404,
        },
      );
      return jsonResp({ ok: false, error: "OTA IPA object missing in R2" }, 404, securityHeaders);
    }

    const baseHeaders: Record<string, string> = {
      "Content-Type": "application/octet-stream",
      "Content-Disposition": `attachment; filename="Dialtone-b${rec.build_number}.ipa"`,
      "Accept-Ranges": "bytes",
      "Cache-Control": "no-store",
      "X-Dialtone-Build": String(rec.build_number),
      "X-Dialtone-Sha256": rec.sha256,
      ...securityHeaders,
    };

    if (request.method === "HEAD") {
      await recordOtaEvent(
        {},
        {
          level: "info",
          code: "OTA_IPA_HEAD",
          message: `HEAD Dialtone.ipa (${(rec.bytes / 1024 / 1024).toFixed(1)} MB) for ${rec.bundle_id} Build ${rec.build_number} (attempt=${safeAttempt})`,
          detail: `ua=${ua}`,
          http_status: 200,
        },
      );
      return new Response(null, {
        status: 200,
        headers: {
          ...baseHeaders,
          "Content-Length": String(rec.bytes),
        },
      });
    }

    const buf = await obj.arrayBuffer();
    const total = buf.byteLength;
    const rangeHeader = (request.headers.get("Range") || "").trim();
    if (rangeHeader) {
      const m = /^bytes=(\d*)-(\d*)$/i.exec(rangeHeader);
      if (!m || (!m[1] && !m[2])) {
        await recordOtaEvent(
          { last_error: "ipa_invalid_range", last_error_at: nowIso },
          {
            level: "warn",
            code: "OTA_IPA_416",
            message: `Invalid Range '${rangeHeader}' for Build ${rec.build_number} (attempt=${safeAttempt})`,
            detail: `ua=${ua}`,
            http_status: 416,
          },
        );
        return new Response(null, {
          status: 416,
          headers: { ...baseHeaders, "Content-Range": `bytes */${total}` },
        });
      }
      let start = 0;
      let end = total - 1;
      if (!m[1] && m[2]) {
        const suffix = Number(m[2]);
        start = Math.max(0, total - suffix);
      } else {
        start = Number(m[1]);
        end = m[2] ? Math.min(total - 1, Number(m[2])) : total - 1;
      }
      if (start < 0 || start >= total || end < start) {
        return new Response(null, {
          status: 416,
          headers: { ...baseHeaders, "Content-Range": `bytes */${total}` },
        });
      }
      const slice = buf.slice(start, end + 1);
      const isTail = end >= total - 1;
      await recordOtaEvent(
        {
          ...(isTail ? { last_ipa_at: nowIso, last_ipa_build: rec.build_number, last_ipa_bytes: total, last_ipa_attempt: safeAttempt, last_ipa_status: 206, last_error: undefined } : {}),
        },
        {
          level: "info",
          code: "OTA_IPA_RANGE",
          message: `Served Range ${start}-${end}/${total} (${slice.byteLength} B) for ${rec.bundle_id} Build ${rec.build_number} (attempt=${safeAttempt})`,
          detail: `ua=${ua}`,
          http_status: 206,
        },
      );
      return new Response(slice, {
        status: 206,
        headers: {
          ...baseHeaders,
          "Content-Range": `bytes ${start}-${end}/${total}`,
          "Content-Length": String(slice.byteLength),
        },
      });
    }

    await recordOtaEvent(
      {
        last_ipa_at: nowIso,
        last_ipa_build: rec.build_number,
        last_ipa_bytes: total,
        last_ipa_attempt: safeAttempt,
        last_ipa_status: 200,
        last_error: undefined,
      },
      {
        level: "info",
        code: "OTA_IPA_SERVED",
        message: `Streamed Dialtone.ipa (${(total / 1024 / 1024).toFixed(1)} MB) for ${rec.bundle_id} Build ${rec.build_number} to iOS (attempt=${safeAttempt})`,
        detail: `ua=${ua}`,
        http_status: 200,
      },
    );
    return new Response(buf, {
      status: 200,
      headers: {
        ...baseHeaders,
        "Content-Length": String(total),
      },
    });
  }

  return jsonResp({ ok: false, error: "Method not allowed" }, 405, securityHeaders);
}
