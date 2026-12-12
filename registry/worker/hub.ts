import { verifySessionCookie, type KvNamespaceBinding } from "./auth.ts";
import { isPublicLiveHost } from "./live.ts";
import {
  canAdminChannel,
  canEditPlatform,
  hasAnyRepoAccess,
  isSiteSuperuser,
  isValidChannelSlug,
  isValidEmail,
  loadRbacState,
  normalizeEmail,
  randomTokenHex,
  saveRbacState,
  verifyCliBearerToken,
  type ChannelPluginAuth,
} from "./rbac.ts";
import {
  deleteHostedPluginRecord,
  listHostedCodeRepos,
  listHostedPluginNames,
  readHostedPluginRecord,
  readLatestReleaseForRepo,
  upsertHostedPluginRecord,
  type PublicPluginRecord,
  type StoredReleaseRecord,
  type StoredRepoRecord,
} from "./registry.ts";
import type { GatewayEnv } from "./gateway.ts";

const HUB_JOIN_PREFIX = "hub:join:v1:";
const HUB_JOIN_INDEX_PREFIX = "hub:join:index:v1:";
const HUB_TESTS_LATEST_KEY = "hub:tests:latest:v1";
const HUB_TESTS_HISTORY_KEY = "hub:tests:history:v1";

const PLUGIN_SLUG_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const JOIN_TOKEN_RE = /^jn_[a-f0-9]{16,64}$/;
const PIN_VERSION_RE = /^(?:latest|v?[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9][A-Za-z0-9.-]*)?)$/;

export function normalizePluginVersion(raw: string): string {
  const clean = raw.trim().toLowerCase();
  if (!clean || clean === "latest") return "latest";
  return clean.startsWith("v") ? clean.slice(1) : clean;
}

export function isValidPluginVersion(raw: string): boolean {
  return PIN_VERSION_RE.test(raw.trim());
}

export interface NormalizedTargetAsset {
  asset: string;
  sha256: string;
  bytes: number;
  url: string;
  checksum_url: string;
}

export interface PluginTestCheckSummary {
  id: string;
  name?: string;
  status: string;
  duration_ms?: number;
  detail?: string;
}

export interface StoredPluginTestRun {
  run_id: string;
  schema: string;
  plugin: string;
  version: string;
  digest: string;
  node: string;
  channel: string;
  os: string;
  arch: string;
  ok: boolean;
  duration_ms: number;
  p50_ms?: number;
  pass: number;
  fail: number;
  skip: number;
  reported_by: string;
  recorded_at: string;
  checks?: PluginTestCheckSummary[];
}

export interface UnifiedPluginManifest {
  schema: "dialtone.plugin.manifest.v1";
  name: string;
  repo: string;
  kind: "core" | "plugin";
  version: string;
  description: string;
  default_branch: string;
  head_sha: string;
  head_subject: string;
  updated_at: string;
  iroh_ticket: string;
  blake3_hash: string;
  blob_digest: string;
  install_sh: string;
  install_ps1: string;
  code_bundle_url: string;
  targets: Record<string, NormalizedTargetAsset>;
  latest_test: StoredPluginTestRun | null;
}

export interface ChannelJoinTokenRecord {
  token: string;
  channel: string;
  label: string;
  plugins: string[];
  /** Optional map of plugin slug -> pinned version ("0.2.0" or "latest"). */
  plugin_versions?: Record<string, string>;
  dialtone_invite?: string;
  node_name?: string;
  created_by: string;
  created_at: string;
  expires_at: string;
  expires_unix: number;
}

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

function cleanText(value: unknown, maxLen: number): string {
  if (typeof value !== "string") return "";
  return value
    .replace(/[\u0000-\u001f\u007f]+/g, " ")
    .trim()
    .slice(0, maxLen);
}

function hubHeaders(
  securityHeaders: Record<string, string>,
  contentType: string,
  allowSameOriginFrame = false,
): Headers {
  const h = new Headers(securityHeaders);
  h.set("Content-Type", contentType);
  h.set("Cache-Control", "no-store");
  if (contentType.startsWith("text/html")) {
    const fa = allowSameOriginFrame ? "frame-ancestors 'self'" : "frame-ancestors 'none'";
    h.set(
      "Content-Security-Policy",
      `default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; ${fa}`,
    );
    if (allowSameOriginFrame) {
      h.set("X-Frame-Options", "SAMEORIGIN");
    }
  }
  return h;
}

function jsonResp(
  payload: unknown,
  status: number,
  securityHeaders: Record<string, string>,
): Response {
  return new Response(JSON.stringify(payload, null, 2), {
    status,
    headers: hubHeaders(securityHeaders, "application/json; charset=utf-8"),
  });
}

function htmlResp(
  html: string,
  status: number,
  securityHeaders: Record<string, string>,
  allowSameOriginFrame = false,
): Response {
  return new Response(html, {
    status,
    headers: hubHeaders(securityHeaders, "text/html; charset=utf-8", allowSameOriginFrame),
  });
}

function textResp(
  text: string,
  status: number,
  securityHeaders: Record<string, string>,
): Response {
  return new Response(text, {
    status,
    headers: hubHeaders(securityHeaders, "text/plain; charset=utf-8"),
  });
}

async function readKvJson<T>(
  kv: KvNamespaceBinding | undefined,
  key: string,
): Promise<T | null> {
  if (!kv) return null;
  const raw = await kv.get(key);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

/**
 * Canonical plugin slug: "dialtone" stays "dialtone"; "dialtone-<x>" becomes "<x>".
 */
export function canonicalPluginSlug(raw: string): string {
  const clean = raw.trim().toLowerCase();
  if (!clean) return "";
  if (clean === "dialtone") return "dialtone";
  if (clean.startsWith("dialtone-") && clean.length > "dialtone-".length) {
    return clean.slice("dialtone-".length);
  }
  return clean;
}

export function canonicalRepoSlug(pluginSlug: string): string {
  const clean = canonicalPluginSlug(pluginSlug);
  if (!clean) return "";
  return clean === "dialtone" ? "dialtone" : `dialtone-${clean}`;
}

function normalizeTargetKeyFromAsset(assetName: string): string | null {
  const lower = assetName.toLowerCase();
  if (lower.endsWith(".sha256") || lower.endsWith(".json") || lower === "install.sh" || lower === "install.ps1") {
    return null;
  }
  if ((lower.includes("darwin-arm64") || lower.includes("macos-arm64")) && !lower.endsWith(".exe")) {
    return "darwin/arm64";
  }
  if ((lower.includes("darwin-amd64") || lower.includes("macos-x86_64") || lower.includes("darwin-x86_64")) && !lower.endsWith(".exe")) {
    return "darwin/amd64";
  }
  if ((lower.includes("linux-amd64") || lower.includes("linux-x86_64")) && !lower.endsWith(".exe")) {
    return "linux/amd64";
  }
  if ((lower.includes("linux-arm64") || lower.includes("linux-aarch64")) && !lower.endsWith(".exe")) {
    return "linux/arm64";
  }
  if (lower.includes("windows-amd64") || lower.includes("windows-x86_64")) {
    return "windows/amd64";
  }
  return null;
}

function collectNormalizedTargets(
  origin: string,
  repoSlug: string,
  pluginRec: PublicPluginRecord | null,
  releaseRec: StoredReleaseRecord | null,
): Record<string, NormalizedTargetAsset> {
  const targets: Record<string, NormalizedTargetAsset> = {};

  // Prefer release assets (canonical versioned /releases/<repo>/latest/download/<asset>)
  if (releaseRec?.assets) {
    for (const [assetName, meta] of Object.entries(releaseRec.assets)) {
      const targetKey = normalizeTargetKeyFromAsset(assetName);
      if (!targetKey) continue;
      targets[targetKey] = {
        asset: assetName,
        sha256: meta.sha256 || "",
        bytes: meta.bytes || 0,
        url: `${origin}/releases/${encodeURIComponent(repoSlug)}/latest/download/${encodeURIComponent(assetName)}`,
        checksum_url: `${origin}/releases/${encodeURIComponent(repoSlug)}/latest/download/${encodeURIComponent(assetName)}.sha256`,
      };
    }
  }

  // Merge plugin registry assets for any target not already filled by releases
  if (pluginRec?.assets) {
    for (const [assetName, meta] of Object.entries(pluginRec.assets)) {
      const targetKey = normalizeTargetKeyFromAsset(assetName);
      if (!targetKey || targets[targetKey]) continue;
      targets[targetKey] = {
        asset: assetName,
        sha256: meta.sha256 || "",
        bytes: meta.bytes || 0,
        url: `${origin}/api/plugins/${encodeURIComponent(pluginRec.name)}/download/${encodeURIComponent(assetName)}`,
        checksum_url: `${origin}/api/plugins/${encodeURIComponent(pluginRec.name)}/download/${encodeURIComponent(assetName)}.sha256`,
      };
    }
  }
  return targets;
}

export async function listLatestPluginTests(
  kv: KvNamespaceBinding | undefined,
): Promise<StoredPluginTestRun[]> {
  const map = (await readKvJson<Record<string, StoredPluginTestRun>>(kv, HUB_TESTS_LATEST_KEY)) ?? {};
  return Object.values(map).sort((a, b) => b.recorded_at.localeCompare(a.recorded_at));
}

export async function buildUnifiedCatalog(
  kv: KvNamespaceBinding | undefined,
  origin: string,
): Promise<UnifiedPluginManifest[]> {
  const [codeRepos, pluginNames, latestTests] = await Promise.all([
    listHostedCodeRepos(kv),
    listHostedPluginNames(kv),
    listLatestPluginTests(kv),
  ]);

  const codeBySlug = new Map<string, StoredRepoRecord>();
  for (const r of codeRepos) {
    const slug = canonicalPluginSlug(r.name);
    if (slug) codeBySlug.set(slug, r);
  }

  const pluginRecords = await Promise.all(
    pluginNames.map(async (rawName) => ({
      rawName,
      rec: await readHostedPluginRecord(kv, rawName),
    })),
  );
  const pluginBySlug = new Map<string, PublicPluginRecord>();
  for (const { rawName, rec } of pluginRecords) {
    if (!rec) continue;
    const slug = canonicalPluginSlug(rawName);
    if (!slug) continue;
    const prev = pluginBySlug.get(slug);
    // Prefer unprefixed canonical record or the newer record with assets
    const prevAssets = prev ? Object.keys(prev.assets || {}).length : -1;
    const curAssets = Object.keys(rec.assets || {}).length;
    if (!prev || curAssets > prevAssets || (curAssets === prevAssets && rec.updated_at > prev.updated_at)) {
      pluginBySlug.set(slug, rec);
    }
  }

  const latestTestBySlug = new Map<string, StoredPluginTestRun>();
  for (const t of latestTests) {
    const slug = canonicalPluginSlug(t.plugin);
    if (slug && !latestTestBySlug.has(slug)) {
      latestTestBySlug.set(slug, t);
    }
  }

  const allSlugs = Array.from(new Set([...codeBySlug.keys(), ...pluginBySlug.keys()])).sort((a, b) => {
    if (a === "dialtone") return -1;
    if (b === "dialtone") return 1;
    return a.localeCompare(b);
  });

  const manifests = await Promise.all(
    allSlugs.map(async (slug): Promise<UnifiedPluginManifest> => {
      const codeRec = codeBySlug.get(slug) ?? null;
      const pluginRec = pluginBySlug.get(slug) ?? null;
      const repoSlug = codeRec?.name || (pluginRec?.repo ? canonicalRepoSlug(pluginRec.repo) : canonicalRepoSlug(slug));
      const releaseRec = await readLatestReleaseForRepo(kv, repoSlug);
      const targets = collectNormalizedTargets(origin, repoSlug, pluginRec, releaseRec);
      const version =
        (releaseRec?.tag ? releaseRec.tag.replace(/^v/, "") : "") ||
        pluginRec?.version ||
        (codeRec?.tags?.[codeRec.tags.length - 1]?.replace(/^v/, "") ?? "") ||
        "0.0.0";
      const updatedAt = [codeRec?.updated_at, pluginRec?.updated_at, releaseRec?.updated_at]
        .filter((x): x is string => Boolean(x))
        .sort()
        .pop() || "";

      return {
        schema: "dialtone.plugin.manifest.v1",
        name: slug,
        repo: repoSlug,
        kind: slug === "dialtone" ? "core" : "plugin",
        version,
        description:
          pluginRec?.description ||
          codeRec?.head_subject ||
          (slug === "dialtone" ? "Core Dialtone Iroh mesh daemon & CLI" : `Dialtone ${slug} plugin`),
        default_branch: codeRec?.default_branch || "main",
        head_sha: codeRec?.head_sha || releaseRec?.sha || "",
        head_subject: codeRec?.head_subject || "",
        updated_at: updatedAt,
        iroh_ticket: pluginRec?.iroh_ticket || "",
        blake3_hash: pluginRec?.blake3_hash || "",
        blob_digest: pluginRec?.blob_digest || "",
        install_sh:
          slug === "dialtone"
            ? `${origin}/install.sh`
            : `${origin}/releases/${encodeURIComponent(repoSlug)}/install.sh`,
        install_ps1:
          slug === "dialtone"
            ? `${origin}/install.ps1`
            : `${origin}/releases/${encodeURIComponent(repoSlug)}/install.ps1`,
        code_bundle_url: `${origin}/api/code/${encodeURIComponent(repoSlug)}/bundle`,
        targets,
        latest_test: latestTestBySlug.get(slug) ?? null,
      };
    }),
  );

  return manifests;
}

export async function listActiveJoinTokensForChannel(
  kv: KvNamespaceBinding | undefined,
  channel: string,
  nowSec: number,
): Promise<ChannelJoinTokenRecord[]> {
  if (!kv) return [];
  const tokens = (await readKvJson<string[]>(kv, HUB_JOIN_INDEX_PREFIX + channel)) ?? [];
  const recs = await Promise.all(
    tokens.map((t) => readKvJson<ChannelJoinTokenRecord>(kv, HUB_JOIN_PREFIX + t)),
  );
  return recs
    .filter((r): r is ChannelJoinTokenRecord => r !== null && r.expires_unix > nowSec)
    .sort((a, b) => b.created_at.localeCompare(a.created_at));
}

function renderJoinInstallSh(origin: string, rec: ChannelJoinTokenRecord): string {
  const pluginsList = rec.plugins.map((p) => p.replace(/[^a-z0-9-]/g, "")).filter(Boolean).join(" ");
  const versions = rec.plugin_versions || {};
  const installBlocks = rec.plugins
    .map((rawP) => {
      const p = rawP.replace(/[^a-z0-9-]/g, "");
      if (!p) return "";
      const ver = normalizePluginVersion(versions[p] || "latest");
      const relPath = ver === "latest" ? "latest/download" : `download/v${ver}`;
      const pinNote = ver === "latest" ? "latest" : `v${ver}`;
      return `echo "[dialtone]   -> installing plugin '${p}' (${pinNote}) ..."
if [ "${ver}" = "latest" ] && "$DT_BIN" plugin install "${p}" 2>/dev/null; then
  echo "[dialtone]      installed '${p}' via dialtone daemon"
else
  TMPF="$(mktemp)"
  DL_URL="\${ORIGIN}/releases/dialtone-${p}/${relPath}/dialtone-${p}-\${OS}-\${ARCH}"
  if curl -fsSL -A "dialtone-join/1.0" "$DL_URL" -o "$TMPF" 2>/dev/null; then
    chmod +x "$TMPF"
    "$DT_BIN" plugin install "${p}" --file "$TMPF" || true
  else
    echo "[dialtone]      warning: binary for ${p}@${pinNote} ($TARGET) not yet published at $DL_URL"
  fi
  rm -f "$TMPF"
fi`;
    })
    .filter(Boolean)
    .join("\n");
  const inviteLine = rec.dialtone_invite
    ? `  "$DT_BIN" join '${rec.dialtone_invite.replace(/'/g, "'\\''")}'`
    : `  echo "[dialtone] No channel invite ticket attached; run: dialtone join <invite-or-secret> --channel ${rec.channel}"`;
  const nodeFlag = rec.node_name ? ` --node '${rec.node_name.replace(/'/g, "'\\''")}'` : "";
  return `#!/usr/bin/env sh
# One-command zero-GitHub VM onboarding for channel '${rec.channel}' (${rec.label || rec.token})
# Expires: ${rec.expires_at}
set -eu

ORIGIN="${origin}"
CHANNEL="${rec.channel}"
JOIN_TOKEN="${rec.token}"
PLUGINS="${pluginsList}"
DT_BIN="\${HOME}/.dialtone/bin/dialtone"

echo "[dialtone] 1/4 Installing dialtone core from \${ORIGIN}/releases/dialtone/install.sh ..."
curl -fsSL -A "dialtone-join/1.0" "\${ORIGIN}/releases/dialtone/install.sh" | sh
if [ ! -x "$DT_BIN" ] && command -v dialtone >/dev/null 2>&1; then
  DT_BIN="$(command -v dialtone)"
fi

echo "[dialtone] 2/4 Joining channel \${CHANNEL} ..."
if [ -x "$DT_BIN" ]; then
${inviteLine}${nodeFlag ? "" : ""}
fi

echo "[dialtone] 3/4 Installing authorized channel plugins (\${PLUGINS:-none}) ..."
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')"
TARGET="\${OS}/\${ARCH}"
${installBlocks || 'echo "[dialtone]   (no default plugins configured for this channel)"'}

echo "[dialtone] 4/4 Running Mode B plugin self-tests and reporting to \${ORIGIN}/api/tests/runs ..."
for P in $PLUGINS; do
  [ -z "$P" ] && continue
  TEST_JSON="$("$DT_BIN" "$P" test --json --runs 1 2>/dev/null || true)"
  if [ -n "$TEST_JSON" ]; then
    printf '%s' "$TEST_JSON" | curl -fsSL -X POST "\${ORIGIN}/api/tests/runs?channel=\${CHANNEL}" \
      -H "Content-Type: application/json" \
      -H "X-Dialtone-Join-Token: \${JOIN_TOKEN}" \
      --data-binary @- >/dev/null 2>&1 || true
  fi
done

echo "[dialtone] Ready on channel \${CHANNEL}! View live status at \${ORIGIN}/c/\${CHANNEL} and tests at \${ORIGIN}/tests"
`;
}

function renderJoinInstallPs1(origin: string, rec: ChannelJoinTokenRecord): string {
  const pluginsArr = rec.plugins
    .map((p) => p.replace(/[^a-z0-9-]/g, ""))
    .filter(Boolean)
    .map((p) => `"${p}"`)
    .join(", ");
  const versions = rec.plugin_versions || {};
  const versionMapEntries = rec.plugins
    .map((rawP) => {
      const p = rawP.replace(/[^a-z0-9-]/g, "");
      if (!p) return "";
      const ver = normalizePluginVersion(versions[p] || "latest");
      return `"${p}" = "${ver}"`;
    })
    .filter(Boolean)
    .join("; ");
  const inviteEsc = (rec.dialtone_invite || "").replace(/'/g, "''");
  return `# One-command zero-GitHub Windows onboarding for channel '${rec.channel}' (${rec.label || rec.token})
# Expires: ${rec.expires_at}
$ErrorActionPreference = "Stop"
$Origin = "${origin}"
$Channel = "${rec.channel}"
$JoinToken = "${rec.token}"
$Plugins = @(${pluginsArr})
$PluginVersions = @{ ${versionMapEntries} }
$DtBin = Join-Path $HOME ".dialtone\\bin\\dialtone.exe"

Write-Host "[dialtone] 1/4 Installing dialtone core from $Origin/releases/dialtone/install.ps1 ..."
irm "$Origin/releases/dialtone/install.ps1" | iex

Write-Host "[dialtone] 2/4 Joining channel $Channel ..."
${inviteEsc ? `& $DtBin join '${inviteEsc}'` : `Write-Host "[dialtone] No channel invite attached; run: dialtone join <invite> --channel $Channel"`}

Write-Host "[dialtone] 3/4 Installing authorized channel plugins ..."
foreach ($P in $Plugins) {
  $ver = $PluginVersions[$P]
  if (-not $ver) { $ver = "latest" }
  $relPath = if ($ver -eq "latest") { "latest/download" } else { "download/v$ver" }
  if ($ver -eq "latest") {
    try { & $DtBin plugin install $P; continue } catch {}
  }
  $tmp = Join-Path ([System.IO.Path]::GetTempPath()) "dialtone-$P-windows-amd64.exe"
  $dlUrl = "$Origin/releases/dialtone-$P/$relPath/dialtone-$P-windows-amd64.exe"
  Invoke-WebRequest -UseBasicParsing -Uri $dlUrl -OutFile $tmp
  & $DtBin plugin install $P --file $tmp
  Remove-Item -Force $tmp -ErrorAction SilentlyContinue
}

Write-Host "[dialtone] 4/4 Running Mode B self-tests ..."
foreach ($P in $Plugins) {
  $json = (& $DtBin $P test --json --runs 1 2>$null) -join "\`n"
  if ($json) {
    try {
      Invoke-RestMethod -Method Post -Uri "$Origin/api/tests/runs?channel=$Channel" \`
        -Headers @{ "X-Dialtone-Join-Token" = $JoinToken } \`
        -ContentType "application/json" -Body $json | Out-Null
    } catch {}
  }
}
Write-Host "[dialtone] Ready on channel $Channel! Visit $Origin/c/$Channel and $Origin/tests"
`;
}

const HUB_CSS = `
:root{--bg:#090909;--panel:#111;--line:#262626;--ink:#f3f3f3;--muted:#8e8e8e;--ok:#36d66b;--bad:#ef4136}
*{box-sizing:border-box}
html,body{margin:0;min-height:100%;background:var(--bg);color:var(--ink);font-family:ui-monospace,"SF Mono",Menlo,Consolas,monospace}
header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;padding:12px 16px;border-bottom:1px solid var(--line);background:#0d0d0d;position:sticky;top:0;z-index:5}
nav{display:flex;flex-wrap:wrap;gap:8px}
a.chip{display:inline-flex;align-items:center;padding:6px 10px;border:1px solid #3c3c3c;background:#161616;color:var(--ink);text-decoration:none;font-size:12px}
a.chip:hover{border-color:#fff}
a.chip.hi{background:#fff;color:#000;border-color:#fff;font-weight:700}
main{max-width:1160px;margin:0 auto;padding:18px 16px 44px;display:flex;flex-direction:column;gap:16px}
.card{background:var(--panel);border:1px solid var(--line);padding:16px}
h1,h2{margin:0 0 8px;font-size:16px;letter-spacing:0.05em}
.muted{color:var(--muted);font-size:12px}
.pill{display:inline-block;padding:2px 7px;font-size:11px;border:1px solid #3c3c3c}
.pill.ok{color:var(--ok);border-color:rgba(54,214,107,0.5)}
.pill.bad{color:var(--bad);border-color:rgba(239,65,54,0.6)}
table{width:100%;border-collapse:collapse;font-size:12px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-size:11px;letter-spacing:0.05em}
pre{background:#050505;border:1px solid var(--line);padding:10px 12px;overflow-x:auto;font-size:12px;margin:8px 0 0}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(310px,1fr));gap:12px}
`;

function renderCatalogHtml(origin: string, items: UnifiedPluginManifest[]): string {
  const cards = items
    .map((p) => {
      const targetKeys = Object.keys(p.targets).sort();
      const testBadge = p.latest_test
        ? p.latest_test.ok
          ? `<span class="pill ok">TEST PASS (${escapeHtml(p.latest_test.node)})</span>`
          : `<span class="pill bad">TEST FAIL (${escapeHtml(p.latest_test.node)})</span>`
        : `<span class="pill">NO TEST YET</span>`;
      return `<article class="card">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:6px;">
          <strong><a style="color:#fff;text-decoration:none" href="/p/${encodeURIComponent(p.name)}">${escapeHtml(p.name)}</a></strong>
          <span class="pill">${escapeHtml(p.kind.toUpperCase())} v${escapeHtml(p.version)}</span>
        </div>
        <p class="muted" style="margin:0 0 10px">${escapeHtml(p.description)}</p>
        <div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:10px">
          ${testBadge}
          <span class="pill">HEAD ${escapeHtml((p.head_sha || "-").slice(0, 8))}</span>
          <span class="pill">${targetKeys.length} OS binaries</span>
        </div>
        <div style="display:flex;flex-wrap:wrap;gap:6px">
          <a class="chip hi" href="/p/${encodeURIComponent(p.name)}">Details &amp; Install</a>
          <a class="chip" href="/api/p/${encodeURIComponent(p.name)}">manifest.json</a>
        </div>
      </article>`;
    })
    .join("\n");

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Plugins &amp; Core | dialtone.earth</title><style>${HUB_CSS}</style></head><body>
<header>
  <strong>DIALTONE.EARTH // PLUGINS &amp; CODE (${items.length})</strong>
  <nav>
    <a class="chip" href="/">Home</a>
    <a class="chip hi" href="/p">Plugins</a>
    <a class="chip" href="/tests">Tests</a>
    <a class="chip" href="/dialtone/code">Code</a>
    <a class="chip" href="/admin">Admin</a>
  </nav>
</header>
<main>
  <section class="card">
    <h2>ZERO-GITHUB PLUGIN &amp; CORE REGISTRY</h2>
    <p class="muted">Every Dialtone binary, plugin, source git bundle, and Mode B self-test is hosted directly on <code>${escapeHtml(origin)}</code> and distributed peer-to-peer over Iroh.</p>
    <pre><code>curl -fsSL ${escapeHtml(origin)}/install.sh | sh
dialtone plugin install robot-chat</code></pre>
  </section>
  <div class="grid">${cards || '<p class="muted">No plugins published yet.</p>'}</div>
</main></body></html>`;
}

function renderPluginDetailHtml(origin: string, p: UnifiedPluginManifest): string {
  const targetRows = Object.entries(p.targets)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(
      ([target, asset]) => `<tr>
        <td><code>${escapeHtml(target)}</code></td>
        <td><code>${escapeHtml(asset.asset)}</code></td>
        <td><code>${escapeHtml(asset.sha256.slice(0, 16))}...</code></td>
        <td>${Math.round(asset.bytes / 1024)} KB</td>
        <td><a class="chip" href="${escapeHtml(asset.url)}">Download</a> <a class="chip" href="${escapeHtml(asset.checksum_url)}">.sha256</a></td>
      </tr>`,
    )
    .join("");
  const testInfo = p.latest_test
    ? `<p><span class="pill ${p.latest_test.ok ? "ok" : "bad"}">${p.latest_test.ok ? "PASS" : "FAIL"}</span> node=<code>${escapeHtml(p.latest_test.node)}</code> (${escapeHtml(p.latest_test.os)}/${escapeHtml(p.latest_test.arch)}) pass=${p.latest_test.pass} fail=${p.latest_test.fail} p50=${p.latest_test.p50_ms ?? 0}ms at ${escapeHtml(p.latest_test.recorded_at)}</p>`
    : `<p class="muted">No Mode B self-test reported yet. Run <code>dialtone ${escapeHtml(p.name)} test --json</code> and POST to <code>/api/tests/runs</code>.</p>`;

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(p.name)} | dialtone.earth</title><style>${HUB_CSS}</style></head><body>
<header>
  <strong>DIALTONE.EARTH // ${escapeHtml(p.name.toUpperCase())} (v${escapeHtml(p.version)})</strong>
  <nav>
    <a class="chip" href="/p">All Plugins</a>
    <a class="chip" href="/api/p/${encodeURIComponent(p.name)}">manifest.json</a>
    <a class="chip" href="/tests">Tests</a>
    <a class="chip" href="/admin">Admin</a>
  </nav>
</header>
<main>
  <section class="card">
    <h2>${escapeHtml(p.name)} <span class="pill">${escapeHtml(p.repo)}</span> <span class="pill ok">HEAD ${escapeHtml((p.head_sha || "-").slice(0, 10))}</span></h2>
    <p class="muted">${escapeHtml(p.description)}</p>
    <pre><code># Install via Dialtone mesh (or direct HTTPS installer)
${p.kind === "core" ? `curl -fsSL ${escapeHtml(p.install_sh)} | sh` : `dialtone plugin install ${escapeHtml(p.name)}\ncurl -fsSL ${escapeHtml(p.install_sh)} | sh`}

# Clone &amp; contribute (zero GitHub — request write access in /admin)
dialtone-earth code clone --repo ${escapeHtml(p.repo)} --url ${escapeHtml(origin)}
dialtone-earth code push --repo ${escapeHtml(p.repo)} --url ${escapeHtml(origin)}</code></pre>
  </section>
  <section class="card">
    <h2>PREBUILT BINARIES &amp; SHA-256 CHECKSUMS</h2>
    <table>
      <thead><tr><th>TARGET</th><th>ASSET</th><th>SHA-256</th><th>SIZE</th><th>DOWNLOAD</th></tr></thead>
      <tbody>${targetRows || '<tr><td colspan="5" class="muted">Source hosted in /api/code; binaries not yet published.</td></tr>'}</tbody>
    </table>
  </section>
  <section class="card">
    <h2>LATEST MODE B SELF-TEST</h2>
    ${testInfo}
  </section>
</main></body></html>`;
}

function renderTestsMatrixHtml(
  origin: string,
  runs: StoredPluginTestRun[],
  channelFilter: string,
): string {
  const filtered = channelFilter
    ? runs.filter((r) => r.channel === channelFilter)
    : runs;
  const passing = filtered.filter((r) => r.ok).length;
  const failing = filtered.length - passing;
  const rows = filtered
    .map(
      (r) => `<tr>
        <td><a style="color:#fff" href="/p/${encodeURIComponent(canonicalPluginSlug(r.plugin))}"><code>${escapeHtml(r.plugin)}</code></a></td>
        <td><span class="pill ${r.ok ? "ok" : "bad"}">${r.ok ? "PASS" : "FAIL"}</span></td>
        <td><code>${escapeHtml(r.node)}</code></td>
        <td><code>${escapeHtml(r.channel || "metal")}</code></td>
        <td><code>${escapeHtml(r.os)}/${escapeHtml(r.arch)}</code></td>
        <td>${r.pass}/${r.pass + r.fail}${r.skip ? ` (${r.skip} skip)` : ""}</td>
        <td>${r.p50_ms != null ? `${r.p50_ms.toFixed(1)} ms` : `${r.duration_ms} ms`}</td>
        <td><code>${escapeHtml((r.digest || "-").slice(0, 18))}</code></td>
        <td class="muted">${escapeHtml(r.recorded_at)}</td>
      </tr>`,
    )
    .join("");

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Test Matrix | dialtone.earth</title><style>${HUB_CSS}</style></head><body>
<header>
  <strong>DIALTONE.EARTH // LIVE TEST MATRIX${channelFilter ? ` (${escapeHtml(channelFilter.toUpperCase())})` : ""}</strong>
  <nav>
    <a class="chip" href="/">Home</a>
    <a class="chip" href="/p">Plugins</a>
    <a class="chip hi" href="/tests">Tests</a>
    <a class="chip" href="/api/tests/latest">api/tests/latest</a>
    <a class="chip" href="/admin">Admin</a>
  </nav>
</header>
<main>
  <section class="card">
    <h2>SUMMARY: <span class="pill ok">${passing} PASS</span> <span class="pill ${failing > 0 ? "bad" : ""}">${failing} FAIL</span></h2>
    <p class="muted">Aggregates Mode B <code>dialtone.plugin.test.v1</code> reports posted by nodes, VMs, and CI directly to <code>${escapeHtml(origin)}/api/tests/runs</code>.</p>
    <table>
      <thead><tr><th>PLUGIN</th><th>STATUS</th><th>NODE</th><th>CHANNEL</th><th>OS/ARCH</th><th>CHECKS</th><th>LATENCY</th><th>DIGEST</th><th>RECORDED</th></tr></thead>
      <tbody>${rows || '<tr><td colspan="9" class="muted">No plugin test runs reported yet.</td></tr>'}</tbody>
    </table>
  </section>
</main></body></html>`;
}

function renderJoinPageHtml(origin: string, rec: ChannelJoinTokenRecord): string {
  const shUrl = `${origin}/join/${encodeURIComponent(rec.token)}/install.sh`;
  const ps1Url = `${origin}/join/${encodeURIComponent(rec.token)}/install.ps1`;
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Join ${escapeHtml(rec.channel)} | dialtone.earth</title><style>${HUB_CSS}</style></head><body>
<header>
  <strong>DIALTONE.EARTH // JOIN CHANNEL ${escapeHtml(rec.channel.toUpperCase())}</strong>
  <nav><a class="chip" href="/p">Plugins</a><a class="chip" href="/tests">Tests</a><a class="chip" href="/admin">Admin</a></nav>
</header>
<main>
  <section class="card">
    <h2>1-COMMAND VM ONBOARDING (${escapeHtml(rec.label || rec.channel)})</h2>
    <p class="muted">Installs <code>dialtone</code>, joins <code>${escapeHtml(rec.channel)}</code>, installs default plugins (${escapeHtml(rec.plugins.join(", ") || "none")}), and reports Mode B self-tests. Expires <code>${escapeHtml(rec.expires_at)}</code>.</p>
    <p><strong>Linux / macOS:</strong></p>
    <pre><code>curl -fsSL ${escapeHtml(shUrl)} | sh</code></pre>
    <p style="margin-top:12px"><strong>Windows PowerShell:</strong></p>
    <pre><code>irm ${escapeHtml(ps1Url)} | iex</code></pre>
  </section>
</main></body></html>`;
}

async function resolveHubActor(
  request: Request,
  env: GatewayEnv,
  host: string,
  nowSec: number,
): Promise<{ authenticated: boolean; email: string }> {
  const authHeader = (request.headers.get("Authorization") ?? "").trim();
  if (authHeader.toLowerCase().startsWith("bearer ")) {
    const cli = await verifyCliBearerToken(request, env);
    if (cli.valid && cli.email) {
      return { authenticated: true, email: normalizeEmail(cli.email) };
    }
    return { authenticated: false, email: "" };
  }
  const session = await verifySessionCookie(request, env, host, nowSec);
  if (session.valid && session.subject) {
    return { authenticated: true, email: normalizeEmail(session.subject) };
  }
  return { authenticated: false, email: "" };
}

export async function handleHubRoute(opts: {
  request: Request;
  env: GatewayEnv;
  securityHeaders: Record<string, string>;
  nowSec: number;
}): Promise<Response | null> {
  const { request, env, securityHeaders, nowSec } = opts;
  const url = new URL(request.url);
  const host = url.hostname.toLowerCase();
  const path = url.pathname;
  const kv = env.DIALTONE_AUTH_TOKENS;
  const nowIso = new Date(nowSec * 1000).toISOString();

  if (!isPublicLiveHost(host) && host !== "test.dialtone.earth") {
    return null;
  }

  // --- 1. Canonical shortcuts: /admin and /c/<channel>/* ---
  if (path === "/admin" || path === "/admin/") {
    return Response.redirect(`${url.origin}/dialtone/admin`, 302);
  }
  const cTestsMatch = /^\/c\/([a-z0-9][a-z0-9-]{0,31})\/tests\/?$/.exec(path);
  if (cTestsMatch && (request.method === "GET" || request.method === "HEAD")) {
    const runs = await listLatestPluginTests(kv);
    return htmlResp(renderTestsMatrixHtml(url.origin, runs, cTestsMatch[1]), 200, securityHeaders, host === "test.dialtone.earth");
  }
  const cAdminMatch = /^\/c\/([a-z0-9][a-z0-9-]{0,31})\/admin\/?$/.exec(path);
  if (cAdminMatch && (request.method === "GET" || request.method === "HEAD")) {
    return Response.redirect(`${url.origin}/${encodeURIComponent(cAdminMatch[1])}/admin`, 302);
  }
  const cLiveMatch = /^\/c\/([a-z0-9][a-z0-9-]{0,31})\/?$/.exec(path);
  if (cLiveMatch && (request.method === "GET" || request.method === "HEAD")) {
    return Response.redirect(`${url.origin}/${encodeURIComponent(cLiveMatch[1])}`, 302);
  }

  // --- 2. Unified Plugin & Code Catalog: /api/p, /api/p/<name>, /p, /p/<name> ---
  if (path === "/api/p" && (request.method === "GET" || request.method === "HEAD")) {
    const items = await buildUnifiedCatalog(kv, url.origin);
    return jsonResp(
      {
        schema: "dialtone.hub.catalog.v1",
        origin: url.origin,
        count: items.length,
        plugins: items,
      },
      200,
      securityHeaders,
    );
  }
  const apiPluginMatch = /^\/api\/p\/([a-z0-9][a-z0-9-]{0,63})$/.exec(path);
  if (apiPluginMatch && (request.method === "GET" || request.method === "HEAD")) {
    const targetSlug = canonicalPluginSlug(apiPluginMatch[1]);
    const items = await buildUnifiedCatalog(kv, url.origin);
    const found = items.find((p) => p.name === targetSlug || p.repo === apiPluginMatch[1].toLowerCase());
    if (!found) {
      return jsonResp({ error: `Plugin '${apiPluginMatch[1]}' not found` }, 404, securityHeaders);
    }
    return jsonResp(found, 200, securityHeaders);
  }
  if ((path === "/p" || path === "/p/") && (request.method === "GET" || request.method === "HEAD")) {
    const items = await buildUnifiedCatalog(kv, url.origin);
    return htmlResp(renderCatalogHtml(url.origin, items), 200, securityHeaders, host === "test.dialtone.earth");
  }
  const uiPluginMatch = /^\/p\/([a-z0-9][a-z0-9-]{0,63})\/?$/.exec(path);
  if (uiPluginMatch && (request.method === "GET" || request.method === "HEAD")) {
    const targetSlug = canonicalPluginSlug(uiPluginMatch[1]);
    const items = await buildUnifiedCatalog(kv, url.origin);
    const found = items.find((p) => p.name === targetSlug || p.repo === uiPluginMatch[1].toLowerCase());
    if (!found) {
      return htmlResp(
        `<!doctype html><html><body style="background:#090909;color:#fff;font-family:monospace;padding:32px"><h2>404 Plugin Not Found</h2><p>Plugin <code>${escapeHtml(uiPluginMatch[1])}</code> is not published yet. <a style="color:#fff" href="/p">View all plugins</a></p></body></html>`,
        404,
        securityHeaders,
        host === "test.dialtone.earth",
      );
    }
    return htmlResp(renderPluginDetailHtml(url.origin, found), 200, securityHeaders, host === "test.dialtone.earth");
  }

  // --- 2b. Superuser Plugin Page Registry CRUD (/api/admin/dialtone/plugins) ---
  if (path === "/api/admin/dialtone/plugins") {
    const rbac = await loadRbacState(env);
    const actor = await resolveHubActor(request, env, host, nowSec);
    if (!actor.authenticated) {
      return jsonResp({ error: "Sign-in required" }, 401, securityHeaders);
    }
    if (!isSiteSuperuser(env, rbac, actor.email)) {
      return jsonResp({ error: "Forbidden: site superuser required to manage global plugin pages" }, 403, securityHeaders);
    }
    if (!kv) {
      return jsonResp({ error: "DIALTONE_AUTH_TOKENS KV binding required" }, 503, securityHeaders);
    }
    if (request.method === "GET") {
      const items = await buildUnifiedCatalog(kv, url.origin);
      return jsonResp({ ok: true, count: items.length, plugins: items }, 200, securityHeaders);
    }
    if (request.method === "POST" || request.method === "PUT") {
      const body = (await request.json().catch(() => ({}))) as {
        name?: string;
        version?: string;
        description?: string;
        repo?: string;
        owner_email?: string;
      };
      const slug = canonicalPluginSlug(String(body.name || ""));
      if (!slug || !PLUGIN_SLUG_RE.test(slug)) {
        return jsonResp({ error: "Valid plugin slug required (lowercase a-z, 0-9, hyphen)" }, 400, securityHeaders);
      }
      const rawVer = String(body.version || "0.1.0").trim();
      if (!isValidPluginVersion(rawVer)) {
        return jsonResp({ error: "Valid semver version required (e.g. 0.1.0)" }, 400, securityHeaders);
      }
      const version = normalizePluginVersion(rawVer) === "latest" ? "0.1.0" : normalizePluginVersion(rawVer);
      const existing = await readHostedPluginRecord(kv, slug);
      const repoSlug = cleanText(body.repo || existing?.repo || canonicalRepoSlug(slug), 80).toLowerCase();
      const record: PublicPluginRecord = {
        name: slug,
        version,
        description: cleanText(body.description ?? existing?.description ?? `Dialtone ${slug} plugin`, 280),
        kind: slug === "dialtone" ? "core" : existing?.kind || "blob-binary",
        protocols: existing?.protocols || [],
        repo: repoSlug,
        iroh_ticket: existing?.iroh_ticket || "",
        blake3_hash: existing?.blake3_hash || "",
        blob_digest: existing?.blob_digest || "",
        bytes: existing?.bytes || 0,
        updated_at: nowIso,
        assets: existing?.assets || {},
      };
      await upsertHostedPluginRecord(kv, record);

      const ownerEmail = normalizeEmail(String(body.owner_email || ""));
      if (ownerEmail && isValidEmail(ownerEmail)) {
        rbac.repos = rbac.repos || {};
        rbac.repos[repoSlug] = rbac.repos[repoSlug] || {};
        rbac.repos[repoSlug][ownerEmail] = {
          email: ownerEmail,
          repo: repoSlug,
          role: "admin",
          added_by: actor.email,
          updated_at: nowIso,
        };
        await saveRbacState(env, rbac);
      }
      return jsonResp(
        {
          ok: true,
          plugin: record,
          page_url: `${url.origin}/p/${encodeURIComponent(slug)}`,
          manifest_url: `${url.origin}/api/p/${encodeURIComponent(slug)}`,
        },
        200,
        securityHeaders,
      );
    }
    if (request.method === "DELETE") {
      const slug = canonicalPluginSlug(url.searchParams.get("name") || "");
      if (!slug || !PLUGIN_SLUG_RE.test(slug)) {
        return jsonResp({ error: "Valid name query param required" }, 400, securityHeaders);
      }
      const deleted = await deleteHostedPluginRecord(kv, slug);
      return jsonResp({ ok: true, name: slug, deleted }, 200, securityHeaders);
    }
  }

  // --- 3. Channel Authorized Plugins (Version-Pinned) & 1-Line VM Join Tokens (/api/c/<ch>/plugins, /api/c/<ch>/invites) ---
  const chPluginsMatch = /^\/api\/c\/([a-z0-9][a-z0-9-]{0,31})\/plugins$/.exec(path);
  if (chPluginsMatch) {
    const slug = chPluginsMatch[1];
    if (!isValidChannelSlug(slug)) {
      return jsonResp({ error: "Invalid channel slug" }, 400, securityHeaders);
    }
    const rbac = await loadRbacState(env);
    const actor = await resolveHubActor(request, env, host, nowSec);
    if (!actor.authenticated) {
      return jsonResp({ error: "Sign-in required" }, 401, securityHeaders);
    }
    if (!canAdminChannel(env, rbac, actor.email, slug)) {
      return jsonResp({ error: `Forbidden: admin role for channel '${slug}' required` }, 403, securityHeaders);
    }
    const ch = rbac.channels[slug];
    if (!ch) {
      return jsonResp({ error: `Channel '${slug}' not found` }, 404, securityHeaders);
    }
    const syncDefaultPlugins = () => {
      const authMap = ch.authorized_plugins || {};
      ch.default_plugins = Object.values(authMap)
        .filter((p) => p.default_install)
        .map((p) => p.plugin)
        .sort();
    };
    const listAuthorized = (): ChannelPluginAuth[] => {
      const authMap = ch.authorized_plugins || {};
      const out = new Map<string, ChannelPluginAuth>();
      for (const p of ch.default_plugins || []) {
        const clean = canonicalPluginSlug(p);
        if (clean) {
          out.set(clean, {
            plugin: clean,
            version: "latest",
            default_install: true,
            authorized_by: "channel",
            updated_at: ch.updated_at,
          });
        }
      }
      for (const [k, v] of Object.entries(authMap)) {
        const clean = canonicalPluginSlug(v?.plugin || k);
        if (clean) out.set(clean, { ...v, plugin: clean });
      }
      return Array.from(out.values()).sort((a, b) => a.plugin.localeCompare(b.plugin));
    };

    if (request.method === "GET") {
      const authorized = listAuthorized();
      return jsonResp(
        {
          channel: slug,
          authorized_plugins: authorized,
          default_plugins: authorized.filter((p) => p.default_install).map((p) => p.plugin),
        },
        200,
        securityHeaders,
      );
    }
    if (request.method === "POST" || request.method === "PUT") {
      const body = (await request.json().catch(() => ({}))) as {
        plugin?: string;
        version?: string;
        default_install?: boolean;
        plugins?: string[];
      };
      ch.authorized_plugins = ch.authorized_plugins || {};

      // Single-plugin version-pinned authorization mode
      if (typeof body.plugin === "string" && body.plugin.trim() !== "") {
        const pluginSlug = canonicalPluginSlug(body.plugin);
        if (!pluginSlug || pluginSlug === "dialtone" || !PLUGIN_SLUG_RE.test(pluginSlug)) {
          return jsonResp({ error: "Valid plugin slug required" }, 400, securityHeaders);
        }
        const rawVer = String(body.version || "latest").trim();
        if (!isValidPluginVersion(rawVer)) {
          return jsonResp({ error: "Valid version required (e.g. 'latest' or '0.2.0')" }, 400, securityHeaders);
        }
        const pinnedVersion = normalizePluginVersion(rawVer);
        const rec: ChannelPluginAuth = {
          plugin: pluginSlug,
          version: pinnedVersion,
          default_install: body.default_install !== false,
          authorized_by: actor.email,
          updated_at: nowIso,
        };
        ch.authorized_plugins[pluginSlug] = rec;
        syncDefaultPlugins();
        ch.updated_at = nowIso;
        await saveRbacState(env, rbac);
        return jsonResp(
          {
            ok: true,
            channel: slug,
            authorization: rec,
            authorized_plugins: listAuthorized(),
            default_plugins: ch.default_plugins || [],
          },
          200,
          securityHeaders,
        );
      }

      // Backwards-compatible bulk default plugins update mode
      const rawList = Array.isArray(body.plugins) ? body.plugins : [];
      const cleaned = Array.from(
        new Set(
          rawList
            .map((p) => canonicalPluginSlug(String(p || "")))
            .filter((p) => p && p !== "dialtone" && PLUGIN_SLUG_RE.test(p)),
        ),
      ).sort();
      const cleanedSet = new Set(cleaned);
      // Mark plugins in list as authorized + default_install=true (preserving any pinned version),
      // and clear default_install on unlisted ones.
      for (const existing of Object.values(ch.authorized_plugins)) {
        if (!cleanedSet.has(existing.plugin)) {
          existing.default_install = false;
        }
      }
      for (const p of cleaned) {
        const prev = ch.authorized_plugins[p];
        ch.authorized_plugins[p] = {
          plugin: p,
          version: prev?.version || "latest",
          default_install: true,
          authorized_by: actor.email,
          updated_at: nowIso,
        };
      }
      ch.default_plugins = cleaned;
      ch.updated_at = nowIso;
      await saveRbacState(env, rbac);
      return jsonResp(
        {
          ok: true,
          channel: slug,
          authorized_plugins: listAuthorized(),
          default_plugins: cleaned,
        },
        200,
        securityHeaders,
      );
    }
    if (request.method === "DELETE") {
      const pluginSlug = canonicalPluginSlug(url.searchParams.get("plugin") || "");
      if (!pluginSlug || !PLUGIN_SLUG_RE.test(pluginSlug)) {
        return jsonResp({ error: "Valid plugin query param required" }, 400, securityHeaders);
      }
      if (ch.authorized_plugins && ch.authorized_plugins[pluginSlug]) {
        delete ch.authorized_plugins[pluginSlug];
      }
      ch.default_plugins = (ch.default_plugins || []).filter((p) => canonicalPluginSlug(p) !== pluginSlug);
      ch.updated_at = nowIso;
      await saveRbacState(env, rbac);
      return jsonResp(
        {
          ok: true,
          channel: slug,
          revoked: pluginSlug,
          authorized_plugins: listAuthorized(),
          default_plugins: ch.default_plugins,
        },
        200,
        securityHeaders,
      );
    }
  }

  const chInvitesMatch = /^\/api\/c\/([a-z0-9][a-z0-9-]{0,31})\/invites$/.exec(path);
  if (chInvitesMatch) {
    const slug = chInvitesMatch[1];
    if (!isValidChannelSlug(slug)) {
      return jsonResp({ error: "Invalid channel slug" }, 400, securityHeaders);
    }
    const rbac = await loadRbacState(env);
    const actor = await resolveHubActor(request, env, host, nowSec);
    if (!actor.authenticated) {
      return jsonResp({ error: "Sign-in required" }, 401, securityHeaders);
    }
    if (!canAdminChannel(env, rbac, actor.email, slug)) {
      return jsonResp({ error: `Forbidden: admin role for channel '${slug}' required` }, 403, securityHeaders);
    }
    const ch = rbac.channels[slug];
    if (!ch) {
      return jsonResp({ error: `Channel '${slug}' not found` }, 404, securityHeaders);
    }
    if (!kv) {
      return jsonResp({ error: "DIALTONE_AUTH_TOKENS KV binding required" }, 503, securityHeaders);
    }

    if (request.method === "GET") {
      const invites = await listActiveJoinTokensForChannel(kv, slug, nowSec);
      return jsonResp(
        {
          channel: slug,
          invites: invites.map(({ dialtone_invite: _secret, ...rest }) => ({
            ...rest,
            has_invite_ticket: Boolean(_secret),
            join_url: `${url.origin}/join/${rest.token}`,
            install_sh: `${url.origin}/join/${rest.token}/install.sh`,
            install_ps1: `${url.origin}/join/${rest.token}/install.ps1`,
          })),
        },
        200,
        securityHeaders,
      );
    }

    if (request.method === "POST") {
      const body = (await request.json().catch(() => ({}))) as {
        label?: string;
        ttl_sec?: number;
        plugins?: string[];
        dialtone_invite?: string;
        node_name?: string;
      };
      const ttlRaw = Number(body.ttl_sec || 3600);
      const ttlSec = Math.max(300, Math.min(7 * 86400, Number.isFinite(ttlRaw) ? Math.floor(ttlRaw) : 3600));
      const requestedPlugins = Array.isArray(body.plugins) ? body.plugins : ch.default_plugins || [];
      const plugins = Array.from(
        new Set(
          requestedPlugins
            .map((p) => canonicalPluginSlug(String(p || "")))
            .filter((p) => p && p !== "dialtone" && PLUGIN_SLUG_RE.test(p)),
        ),
      );
      const pluginVersions: Record<string, string> = {};
      for (const p of plugins) {
        const pinned = ch.authorized_plugins?.[p]?.version;
        pluginVersions[p] = pinned ? normalizePluginVersion(pinned) : "latest";
      }
      const token = `jn_${randomTokenHex(16)}`;
      const expiresUnix = nowSec + ttlSec;
      const rec: ChannelJoinTokenRecord = {
        token,
        channel: slug,
        label: cleanText(body.label || `${slug}-vm`, 64) || `${slug}-vm`,
        plugins,
        plugin_versions: pluginVersions,
        ...(body.dialtone_invite ? { dialtone_invite: String(body.dialtone_invite).trim().slice(0, 2048) } : {}),
        ...(body.node_name ? { node_name: cleanText(body.node_name, 64) } : {}),
        created_by: actor.email,
        created_at: nowIso,
        expires_at: new Date(expiresUnix * 1000).toISOString(),
        expires_unix: expiresUnix,
      };
      await kv.put(HUB_JOIN_PREFIX + token, JSON.stringify(rec), { expirationTtl: ttlSec });
      const idx = (await readKvJson<string[]>(kv, HUB_JOIN_INDEX_PREFIX + slug)) ?? [];
      await kv.put(HUB_JOIN_INDEX_PREFIX + slug, JSON.stringify([token, ...idx.filter((x) => x !== token)].slice(0, 50)));

      const installSh = `${url.origin}/join/${token}/install.sh`;
      const installPs1 = `${url.origin}/join/${token}/install.ps1`;
      return jsonResp(
        {
          ok: true,
          token,
          channel: slug,
          label: rec.label,
          plugins,
          plugin_versions: pluginVersions,
          expires_at: rec.expires_at,
          join_url: `${url.origin}/join/${token}`,
          install_sh: installSh,
          install_ps1: installPs1,
          one_liner_sh: `curl -fsSL ${installSh} | sh`,
          one_liner_ps1: `irm ${installPs1} | iex`,
        },
        200,
        securityHeaders,
      );
    }

    if (request.method === "DELETE") {
      const token = (url.searchParams.get("token") || "").trim();
      if (!JOIN_TOKEN_RE.test(token)) {
        return jsonResp({ error: "Valid token query param required" }, 400, securityHeaders);
      }
      await kv.delete(HUB_JOIN_PREFIX + token);
      const idx = (await readKvJson<string[]>(kv, HUB_JOIN_INDEX_PREFIX + slug)) ?? [];
      await kv.put(HUB_JOIN_INDEX_PREFIX + slug, JSON.stringify(idx.filter((x) => x !== token)));
      return jsonResp({ ok: true, revoked: token }, 200, securityHeaders);
    }
  }

  // --- 4. Public Tokenized VM Join Scripts: /join/<token>, /join/<token>/install.{sh,ps1} ---
  const joinMatch = /^\/join\/(jn_[a-f0-9]{16,64})(?:\/(install\.(?:sh|ps1)))?\/?$/.exec(path);
  if (joinMatch && (request.method === "GET" || request.method === "HEAD")) {
    const token = joinMatch[1];
    const scriptName = joinMatch[2] || "";
    const rec = await readKvJson<ChannelJoinTokenRecord>(kv, HUB_JOIN_PREFIX + token);
    if (!rec || rec.expires_unix <= nowSec) {
      if (scriptName) {
        return textResp("# Join token invalid or expired\nexit 1\n", 404, securityHeaders);
      }
      return htmlResp(
        `<!doctype html><html><body style="background:#090909;color:#fff;font-family:monospace;padding:32px"><h2>Join Link Expired</h2><p>This VM join link has expired or been revoked. Mint a fresh link in <a style="color:#fff" href="/admin">/admin</a>.</p></body></html>`,
        404,
        securityHeaders,
      );
    }
    if (scriptName === "install.sh") {
      return textResp(renderJoinInstallSh(url.origin, rec), 200, securityHeaders);
    }
    if (scriptName === "install.ps1") {
      return textResp(renderJoinInstallPs1(url.origin, rec), 200, securityHeaders);
    }
    return htmlResp(renderJoinPageHtml(url.origin, rec), 200, securityHeaders);
  }

  // --- 5. Unified Plugin & Mesh Test Telemetry: POST /api/tests/runs, GET /api/tests/latest, GET /tests ---
  if (path === "/api/tests/runs" && request.method === "POST") {
    if (!kv) {
      return jsonResp({ error: "DIALTONE_AUTH_TOKENS KV binding required" }, 503, securityHeaders);
    }
    let reportedBy = "";
    let defaultChannel = cleanText(url.searchParams.get("channel") || "metal", 32).toLowerCase() || "metal";
    const joinTok = (request.headers.get("X-Dialtone-Join-Token") || "").trim();
    if (joinTok && JOIN_TOKEN_RE.test(joinTok)) {
      const jrec = await readKvJson<ChannelJoinTokenRecord>(kv, HUB_JOIN_PREFIX + joinTok);
      if (jrec && jrec.expires_unix > nowSec) {
        reportedBy = `join:${jrec.label}`;
        defaultChannel = jrec.channel;
      }
    }
    if (!reportedBy) {
      const actor = await resolveHubActor(request, env, host, nowSec);
      if (!actor.authenticated) {
        return jsonResp({ error: "Authentication or valid X-Dialtone-Join-Token required" }, 401, securityHeaders);
      }
      const rbac = await loadRbacState(env);
      if (
        !isSiteSuperuser(env, rbac, actor.email) &&
        !canEditPlatform(env, rbac, actor.email) &&
        !hasAnyRepoAccess(env, rbac, actor.email)
      ) {
        return jsonResp({ error: "Forbidden: contributor or superuser access required to post test runs" }, 403, securityHeaders);
      }
      reportedBy = actor.email;
    }

    const body = (await request.json().catch(() => null)) as Record<string, unknown> | null;
    if (!body || typeof body !== "object") {
      return jsonResp({ error: "Valid JSON test report required" }, 400, securityHeaders);
    }
    const plugin = canonicalPluginSlug(cleanText(body.plugin, 64));
    if (!plugin || !PLUGIN_SLUG_RE.test(plugin)) {
      return jsonResp({ error: "Valid 'plugin' name required" }, 400, securityHeaders);
    }
    const summaryObj = (body.summary && typeof body.summary === "object" ? body.summary : {}) as Record<string, unknown>;
    const metricsObj = (body.metrics && typeof body.metrics === "object" ? body.metrics : {}) as Record<string, unknown>;
    const rawChecks = Array.isArray(body.checks) ? body.checks : [];
    const checks: PluginTestCheckSummary[] = rawChecks.slice(0, 32).map((c) => {
      const obj = (c && typeof c === "object" ? c : {}) as Record<string, unknown>;
      return {
        id: cleanText(obj.id, 64),
        name: cleanText(obj.name, 120),
        status: cleanText(obj.status, 16),
        ...(typeof obj.duration_ms === "number" ? { duration_ms: obj.duration_ms } : {}),
        ...(obj.detail ? { detail: cleanText(obj.detail, 240) } : {}),
      };
    });
    const run: StoredPluginTestRun = {
      run_id: `tr_${randomTokenHex(8)}`,
      schema: cleanText(body.schema || "dialtone.plugin.test.v1", 64),
      plugin,
      version: cleanText(body.version || "0.0.0", 40),
      digest: cleanText(body.digest || "", 96),
      node: cleanText(body.node || "unknown", 64) || "unknown",
      channel: cleanText(body.channel || defaultChannel, 32).toLowerCase() || defaultChannel,
      os: cleanText(body.os || "unknown", 24),
      arch: cleanText(body.arch || "unknown", 24),
      ok: Boolean(body.ok),
      duration_ms: typeof body.duration_ms === "number" && Number.isFinite(body.duration_ms) ? Math.max(0, Math.round(body.duration_ms)) : 0,
      ...(typeof metricsObj.p50_ms === "number" && Number.isFinite(metricsObj.p50_ms) ? { p50_ms: metricsObj.p50_ms } : {}),
      pass: typeof summaryObj.pass === "number" ? Math.max(0, Math.floor(summaryObj.pass)) : checks.filter((c) => c.status === "pass").length,
      fail: typeof summaryObj.fail === "number" ? Math.max(0, Math.floor(summaryObj.fail)) : checks.filter((c) => c.status === "fail").length,
      skip: typeof summaryObj.skip === "number" ? Math.max(0, Math.floor(summaryObj.skip)) : checks.filter((c) => c.status === "skip").length,
      reported_by: reportedBy,
      recorded_at: nowIso,
      checks,
    };

    const latestMap = (await readKvJson<Record<string, StoredPluginTestRun>>(kv, HUB_TESTS_LATEST_KEY)) ?? {};
    const slotKey = `${run.plugin}@${run.node}@${run.os}/${run.arch}`;
    latestMap[slotKey] = run;
    // Cap latest map to 200 most recent slots
    const entries = Object.entries(latestMap)
      .sort(([, a], [, b]) => b.recorded_at.localeCompare(a.recorded_at))
      .slice(0, 200);
    await kv.put(HUB_TESTS_LATEST_KEY, JSON.stringify(Object.fromEntries(entries)));

    const history = (await readKvJson<StoredPluginTestRun[]>(kv, HUB_TESTS_HISTORY_KEY)) ?? [];
    await kv.put(HUB_TESTS_HISTORY_KEY, JSON.stringify([run, ...history].slice(0, 100)));

    return jsonResp({ ok: true, run }, 200, securityHeaders);
  }

  if (path === "/api/tests/latest" && (request.method === "GET" || request.method === "HEAD")) {
    const pluginFilter = canonicalPluginSlug(url.searchParams.get("plugin") || "");
    const channelFilter = (url.searchParams.get("channel") || "").trim().toLowerCase();
    let runs = await listLatestPluginTests(kv);
    if (pluginFilter) runs = runs.filter((r) => canonicalPluginSlug(r.plugin) === pluginFilter);
    if (channelFilter) runs = runs.filter((r) => r.channel === channelFilter);
    const passing = runs.filter((r) => r.ok).length;
    return jsonResp(
      {
        schema: "dialtone.hub.tests.v1",
        ok: runs.every((r) => r.ok),
        total: runs.length,
        passing,
        failing: runs.length - passing,
        runs,
      },
      200,
      securityHeaders,
    );
  }

  if ((path === "/tests" || path === "/tests/") && (request.method === "GET" || request.method === "HEAD")) {
    const channelFilter = (url.searchParams.get("channel") || "").trim().toLowerCase();
    const runs = await listLatestPluginTests(kv);
    return htmlResp(renderTestsMatrixHtml(url.origin, runs, channelFilter), 200, securityHeaders, host === "test.dialtone.earth");
  }

  return null;
}
