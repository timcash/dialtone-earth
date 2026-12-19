import {
  parseDeliveryMap,
  verifySessionCookie,
  type SendEmailPayload,
} from "./auth.ts";
import { getOwnerEmail } from "./live.ts";
import {
  CLI_PENDING_INDEX_PREFIX,
  CLI_PENDING_ITEM_PREFIX,
  listActiveGrantsForChannels,
  listSigningKeysPublic,
  listVaultKeyServices,
  type ActiveGrantSummary,
  type SigningKeyPublicMeta,
  type VaultBlobMeta,
} from "./grants.ts";
import {
  isApnsConfigured,
  listPushDevicesForEmail,
  sendApprovalPushToEmails,
} from "./push.ts";
import {
  buildUnifiedCatalog,
  listActiveJoinTokensForChannel,
  type ChannelJoinTokenRecord,
  type UnifiedPluginManifest,
} from "./hub.ts";
import {
  handleLanesApi,
  readLaneManifest,
  readLaneRevisions,
  tryServeLaneAsset,
} from "./lanes.ts";
import {
  canAdminChannel,
  canAdminRepo,
  canEditPlatform,
  canViewChannel,
  deletePkceSession,
  getEffectivePlatformGrant,
  getPkceSession,
  hasAnyRepoAccess,
  hasTestWorkbenchAccess,
  isSiteSuperuser,
  isValidChannelSlug,
  isValidEmail,
  isValidPlatformCodeLevel,
  isValidPlatformDeployLevel,
  isValidRepoPermissionTarget,
  isValidRepoRole,
  isValidRole,
  listUserChannels,
  listUserRepos,
  loadCliDevices,
  loadRbacState,
  mintCliDeviceToken,
  normalizeEmail,
  normalizeRepoTarget,
  PLATFORM_SCOPE_KEYS,
  putPkceSession,
  randomTokenHex,
  revokeCliDeviceById,
  revokeCliDeviceByToken,
  revokePlatformGrantInState,
  saveRbacState,
  sha256Base64Url,
  SUPERUSER_CHANNEL,
  upsertPlatformGrantInState,
  verifyCliBearerToken,
  type ChannelPluginAuth,
  type PlatformCodeLevel,
  type PlatformDeployLevel,
  type PlatformRbacGrant,
  type PlatformScopeKey,
  type RbacChannel,
  type RbacRole,
  type RbacState,
  type RepoPermission,
  type RepoRole,
} from "./rbac.ts";
import {
  handleRegistryRoute,
  listHostedCodeRepos,
  listHostedPluginNames,
  renderOwnerCodePortal,
  type StoredRepoRecord,
} from "./registry.ts";
import {
  deepRedact,
  handleMeshIngest,
  readMeshSnapshotStatus,
  serveMeshRead,
  snapshotKeyForSubRoute,
} from "./mesh-snapshots.ts";
import type { GatewayDeps, GatewayEnv } from "./gateway.ts";

const PLATFORM_CSP =
  "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

const SAFE_TEST_ID_RE = /^[a-f0-9]{32}$/;
const SAFE_NODE_ID_RE = /^[a-zA-Z0-9_-]{1,128}$/;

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

function platformHeaders(
  securityHeaders: Record<string, string>,
  contentType: string,
  allowSameOriginFrame = false,
): Headers {
  const headers = new Headers(securityHeaders);
  headers.set(
    "Content-Security-Policy",
    allowSameOriginFrame
      ? PLATFORM_CSP.replace("frame-ancestors 'none'", "frame-ancestors 'self'")
      : PLATFORM_CSP,
  );
  if (allowSameOriginFrame) {
    headers.set("X-Frame-Options", "SAMEORIGIN");
  }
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
    headers: platformHeaders(securityHeaders, "application/json; charset=utf-8"),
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
    headers: platformHeaders(securityHeaders, "text/html; charset=utf-8", allowSameOriginFrame),
  });
}

function redirectToLogin(
  nextPath: string,
  securityHeaders: Record<string, string>,
): Response {
  const headers = platformHeaders(securityHeaders, "text/plain; charset=utf-8");
  headers.set("Location", `/login?next=${encodeURIComponent(nextPath)}`);
  return new Response(null, { status: 302, headers });
}

interface PlatformIdentity {
  authenticated: boolean;
  email: string;
  via: "session" | "cli-token" | "live-control-token" | "none";
  deviceId: string;
  isSuperuser: boolean;
  canEdit: boolean;
  testAccess: boolean;
  channels: string[];
}

async function resolvePlatformIdentity(
  request: Request,
  env: GatewayEnv,
  host: string,
  state: RbacState,
  nowSec: number,
): Promise<PlatformIdentity> {
  const anon: PlatformIdentity = {
    authenticated: false,
    email: "",
    via: "none",
    deviceId: "",
    isSuperuser: false,
    canEdit: false,
    testAccess: false,
    channels: [],
  };

  // 1. Bearer CLI device token (dtcli_...) or owner LIVE_CONTROL_TOKEN
  const cli = await verifyCliBearerToken(request, env);
  if (cli.valid && cli.email) {
    return {
      authenticated: true,
      email: cli.email,
      via: cli.via === "live-control-token" ? "live-control-token" : "cli-token",
      deviceId: cli.deviceId,
      isSuperuser: cli.isSuperuser,
      canEdit: canEditPlatform(env, state, cli.email),
      testAccess: cli.testAccess,
      channels: cli.channels,
    };
  }

  // 2. Signed magic-link session cookie for this host
  const session = await verifySessionCookie(request, env, host, nowSec);
  if (session.valid && session.subject) {
    const email = normalizeEmail(session.subject);
    return {
      authenticated: true,
      email,
      via: "session",
      deviceId: session.sessionId || "",
      isSuperuser: isSiteSuperuser(env, state, email),
      canEdit: canEditPlatform(env, state, email),
      testAccess: hasTestWorkbenchAccess(env, state, email),
      channels: listUserChannels(env, state, email),
    };
  }

  return anon;
}

async function sendPlatformEmail(
  env: GatewayEnv,
  deps: GatewayDeps,
  payload: SendEmailPayload,
): Promise<boolean> {
  if (deps.sendEmail) {
    await deps.sendEmail(payload);
    return true;
  }
  if (env.SEND_EMAIL) {
    await env.SEND_EMAIL.send(payload);
    return true;
  }
  return false;
}

function renderOneCommandBootstrapSh(origin: string): string {
  return `#!/usr/bin/env sh
set -eu
ORIGIN="${origin}"
EMAIL="\${DIALTONE_EMAIL:-}"
if [ -z "$EMAIL" ]; then
  printf "Enter your dialtone.earth email: "
  read -r EMAIL
fi
if [ -z "$EMAIL" ]; then
  echo "error: set DIALTONE_EMAIL=you@example.com before running" >&2
  exit 1
fi
VERIFIER=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \\n')
CHALLENGE=$(printf "%s" "$VERIFIER" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')
DEVICE=$(hostname 2>/dev/null || echo "dev-machine")
START=$(curl -fsSL -X POST "$ORIGIN/api/cli/auth/start" -H "Content-Type: application/json" \\
  -d "{\\"email\\":\\"$EMAIL\\",\\"code_challenge\\":\\"$CHALLENGE\\",\\"device_name\\":\\"$DEVICE\\"}")
STATE=$(printf "%s" "$START" | sed -n 's/.*"state":"\\([^"]*\\)".*/\\1/p')
CODE=$(printf "%s" "$START" | sed -n 's/.*"verify_code":"\\([^"]*\\)".*/\\1/p')
echo "dialtone.earth CLI sign-in started."
echo "Verification code: $CODE"
echo "Check your email ($EMAIL) and click 'Confirm & Sign In CLI'..."
TOKEN=""
i=0
while [ $i -lt 120 ]; do
  sleep 2
  POLL=$(curl -fsSL -X POST "$ORIGIN/api/cli/auth/poll" -H "Content-Type: application/json" \\
    -d "{\\"state\\":\\"$STATE\\",\\"code_verifier\\":\\"$VERIFIER\\"}" 2>/dev/null || true)
  case "$POLL" in
    *'"status":"approved"'*)
      TOKEN=$(printf "%s" "$POLL" | sed -n 's/.*"token":"\\([^"]*\\)".*/\\1/p')
      break
      ;;
  esac
  i=$((i + 1))
done
if [ -z "$TOKEN" ]; then
  echo "error: timed out waiting for CLI sign-in approval" >&2
  exit 1
fi
mkdir -p "$HOME/.config-dialtone-earth"
printf "%s\\n" "$TOKEN" > "$HOME/.config-dialtone-earth/token"
chmod 600 "$HOME/.config-dialtone-earth/token"
echo "Signed in! Downloading git bundle from $ORIGIN/dialtone/code/bundle..."
TMP_BUNDLE=$(mktemp)
trap 'rm -f "$TMP_BUNDLE"' EXIT
curl -fsSL -H "Authorization: Bearer $TOKEN" "$ORIGIN/dialtone/code/bundle" -o "$TMP_BUNDLE"
TARGET_DIR="\${DIALTONE_CLONE_DIR:-dialtone-earth}"
git clone "$TMP_BUNDLE" "$TARGET_DIR"
git -C "$TARGET_DIR" remote remove origin 2>/dev/null || true
git -C "$TARGET_DIR" config dialtone.origin "$ORIGIN"
git -C "$TARGET_DIR" config dialtone.repo "dialtone-earth"
mkdir -p "$TARGET_DIR/.dialtone-earth"
printf "%s\\n" "$TOKEN" > "$TARGET_DIR/.dialtone-earth/token"
chmod 600 "$TARGET_DIR/.dialtone-earth/token"
echo "Bootstrapping Go + tsgo + esbuild inside ./$TARGET_DIR/.tools/ (zero Node/npm/pnpm/Wrangler)..."
(cd "$TARGET_DIR" && ./dialtone-earth.sh install)
echo "Ready in ./$TARGET_DIR - run: cd $TARGET_DIR && ./dialtone-earth.sh auth whoami"
`;
}

function renderOneCommandBootstrapPs1(origin: string): string {
  return `$ErrorActionPreference = "Stop"
$Origin = "${origin}"
$Email = $env:DIALTONE_EMAIL
if (-not $Email) { $Email = Read-Host "Enter your dialtone.earth email" }
if (-not $Email) { throw "Set DIALTONE_EMAIL before running" }
$bytes = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$verifier = ($bytes | ForEach-Object { $_.ToString("x2") }) -join ""
$sha = [System.Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($verifier))
$challenge = [Convert]::ToBase64String($sha).Replace("+","-").Replace("/","_").TrimEnd("=")
$start = Invoke-RestMethod -Method Post "$Origin/api/cli/auth/start" -ContentType "application/json" -Body (@{ email=$Email; code_challenge=$challenge; device_name=$env:COMPUTERNAME } | ConvertTo-Json)
Write-Host "dialtone.earth CLI sign-in started. Verification code: $($start.verify_code)"
Write-Host "Check your email ($Email) and click 'Confirm & Sign In CLI'..."
$token = $null
for ($i = 0; $i -lt 120; $i++) {
  Start-Sleep -Seconds 2
  try {
    $poll = Invoke-RestMethod -Method Post "$Origin/api/cli/auth/poll" -ContentType "application/json" -Body (@{ state=$start.state; code_verifier=$verifier } | ConvertTo-Json)
    if ($poll.status -eq "approved" -and $poll.token) { $token = $poll.token; break }
  } catch {}
}
if (-not $token) { throw "Timed out waiting for CLI sign-in approval" }
$cfgDir = Join-Path $env:USERPROFILE ".config-dialtone-earth"
New-Item -ItemType Directory -Force -Path $cfgDir | Out-Null
[IO.File]::WriteAllText((Join-Path $cfgDir "token"), "$token\`n")
$tmp = Join-Path $env:TEMP "dialtone-earth.bundle"
Invoke-WebRequest "$Origin/dialtone/code/bundle" -Headers @{ Authorization = "Bearer $token" } -OutFile $tmp
$target = if ($env:DIALTONE_CLONE_DIR) { $env:DIALTONE_CLONE_DIR } else { "dialtone-earth" }
git clone $tmp $target
Remove-Item $tmp -Force
git -C $target remote remove origin 2>$null
git -C $target config dialtone.origin $Origin
git -C $target config dialtone.repo "dialtone-earth"
New-Item -ItemType Directory -Force -Path (Join-Path $target ".dialtone-earth") | Out-Null
[IO.File]::WriteAllText((Join-Path $target ".dialtone-earth\\token"), "$token\`n")
Write-Host "Ready in .\\$target — run: cd $target; .\\dialtone-earth.ps1 auth whoami"
`;
}

function renderCliVerifyPage(opts: {
  valid: boolean;
  done?: boolean;
  email?: string;
  deviceName?: string;
  verifyCode?: string;
  state?: string;
}): string {
  const body = opts.done
    ? `<h2>CLI SIGNED IN</h2><p>Device <code>${escapeHtml(opts.deviceName || "")}</code> for <strong>${escapeHtml(opts.email || "")}</strong> is now authorized. You can close this tab and return to your terminal.</p>`
    : opts.valid
      ? `<h2>CONFIRM CLI SIGN-IN</h2>
         <p>Account: <strong>${escapeHtml(opts.email || "")}</strong></p>
         <p>Device: <code>${escapeHtml(opts.deviceName || "")}</code></p>
         <p>Verification code: <strong class="code">${escapeHtml(opts.verifyCode || "")}</strong></p>
         <form method="POST" action="/auth/cli-verify">
           <input type="hidden" name="state" value="${escapeHtml(opts.state || "")}" />
           <button type="submit">Confirm &amp; Sign In CLI</button>
         </form>`
      : `<h2>INVALID OR EXPIRED LINK</h2><p class="muted">This CLI sign-in request has expired or was already used. Re-run <code>dialtone-earth auth login</code> in your terminal.</p>`;
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CLI Sign-In | dialtone.earth</title>
<style>
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0c0c0c;color:#fff;font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.card{max-width:460px;width:92vw;background:#131313;border:1px solid #2c2c2c;padding:24px}
.code{font-size:20px;letter-spacing:0.14em;padding:4px 8px;border:1px solid #fff;display:inline-block}
button{margin-top:14px;width:100%;padding:11px;background:#fff;color:#000;border:1px solid #fff;font:inherit;font-weight:700;cursor:pointer}
.muted{color:#9a9a9a}
</style></head><body><main class="card"><div><strong>DIALTONE.EARTH // CLI AUTH</strong></div>${body}</main></body></html>`;
}

const PLATFORM_RESPONSIVE_CSS = `
:root{--bg:#0c0c0c;--panel:#131313;--fg:#fff;--muted:#9a9a9a;--line:#2c2c2c;--ok:#2fd065;--err:#ef4136}
*{box-sizing:border-box}
html,body{margin:0;padding:0;background:var(--bg);color:var(--fg);font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;overflow-x:hidden;-webkit-text-size-adjust:100%}
header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:10px 14px;padding:12px max(16px,env(safe-area-inset-right)) 12px max(16px,env(safe-area-inset-left));border-bottom:1px solid var(--line);background:#080808}
.brand-bar{display:flex;flex-wrap:wrap;align-items:baseline;gap:6px 10px;min-width:0;max-width:100%}
.brand-meta{color:var(--muted);font-size:12px;overflow-wrap:anywhere}
nav{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
nav .link{display:inline-flex;align-items:center;min-height:36px;padding:6px 10px;border:1px solid var(--line);background:#121212;color:#fff;text-decoration:none;white-space:nowrap}
nav .link:hover,nav .link:focus-visible{border-color:#fff;background:#1d1d1d;outline:none}
main{max-width:1320px;margin:0 auto;padding:16px max(16px,env(safe-area-inset-right)) calc(92px + env(safe-area-inset-bottom)) max(16px,env(safe-area-inset-left));display:flex;flex-direction:column;gap:14px}
.dt-bottom-bar{position:fixed;left:0;right:0;bottom:0;z-index:80;min-height:72px;padding:10px max(16px,env(safe-area-inset-right)) calc(10px + env(safe-area-inset-bottom)) max(16px,env(safe-area-inset-left));background:#080808;border-top:1px solid var(--line);display:flex;align-items:center;justify-content:flex-end;gap:10px}
.dt-bbar-btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;min-height:52px;min-width:98px;padding:0 16px;border-radius:14px;border:1px solid var(--line);background:#141922;color:#fff;text-decoration:none;font-weight:700;font-size:14px;white-space:nowrap}
.dt-bbar-btn:hover,.dt-bbar-btn.is-active{border-color:var(--ok);background:rgba(47,208,101,0.16)}
.dt-bbar-dot{width:9px;height:9px;border-radius:999px;background:var(--ok);display:inline-block}
.card{background:var(--panel);border:1px solid var(--line);padding:14px 16px;min-width:0}
h2{margin:0 0 10px;font-size:14px;letter-spacing:0.05em}
.table-wrap{width:100%;overflow-x:auto;-webkit-overflow-scrolling:touch}
table{width:100%;border-collapse:collapse;font-size:12px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:middle;overflow-wrap:anywhere}
th{color:var(--muted);background:#0f0f0f;white-space:nowrap}
.inline-form{display:flex;flex-wrap:wrap;gap:8px;margin-top:12px;align-items:center}
.check-row{display:inline-flex;align-items:center;gap:8px;min-height:40px;padding:4px 8px;border:1px solid var(--line);background:#0d0d0d;cursor:pointer}
.check-row input[type=checkbox]{width:18px;height:18px;margin:0;accent-color:#fff}
input:not([type=checkbox]),select,textarea{background:#090909;color:#fff;border:1px solid var(--line);padding:8px 10px;min-height:40px;font:inherit;max-width:100%}
textarea{width:100%;min-height:76px;resize:vertical}
button{background:#fff;color:#000;border:1px solid #fff;padding:8px 14px;min-height:40px;font:inherit;font-weight:700;cursor:pointer;touch-action:manipulation}
button.secondary{background:#181818;color:#fff;border-color:#555;font-weight:400}
pre{background:#090909;border:1px solid var(--line);padding:12px;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;font-size:12px}
.link{color:#fff;text-decoration:underline;overflow-wrap:anywhere}
.muted{color:var(--muted)} .ok{color:var(--ok)}
#msg{color:var(--ok);min-height:18px;font-size:12px;overflow-wrap:anywhere}
@media (max-width: 760px){
  header{flex-direction:column;align-items:stretch;padding:12px max(12px,env(safe-area-inset-right)) 12px max(12px,env(safe-area-inset-left))}
  nav{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:6px}
  nav .link{justify-content:center;min-height:44px;font-size:12px}
  main{padding:12px max(12px,env(safe-area-inset-right)) calc(92px + env(safe-area-inset-bottom)) max(12px,env(safe-area-inset-left));gap:12px}
  .dt-bbar-btn{min-width:82px;padding:0 12px;font-size:13px}
  .card{padding:12px}
  .inline-form{flex-direction:column;align-items:stretch;gap:10px}
  input:not([type=checkbox]),select,textarea,button,.check-row{width:100%;min-height:44px;font-size:16px}
  button{padding:10px 14px}
  table.mobile-cards thead{display:none}
  table.mobile-cards,table.mobile-cards tbody{display:block;width:100%}
  table.mobile-cards tr{display:block;border:1px solid var(--line);background:#0f0f0f;padding:8px 10px;margin-bottom:10px}
  table.mobile-cards tr.empty-row{padding:12px;text-align:center}
  table.mobile-cards tr:last-child{margin-bottom:0}
  table.mobile-cards td{display:flex;justify-content:space-between;align-items:flex-start;gap:10px;padding:6px 0;border-bottom:1px solid #1e1e1e;font-size:13px;text-align:right}
  table.mobile-cards td:last-child{border-bottom:none;padding-bottom:2px}
  table.mobile-cards td[data-label]::before{content:attr(data-label);color:var(--muted);font-size:11px;letter-spacing:0.04em;text-align:left;flex:0 0 auto;padding-top:2px}
  table.mobile-cards td.action-cell{display:block;padding-top:10px;text-align:left}
  table.mobile-cards td.action-cell::before{display:none}
  table.mobile-cards td.empty-cell{display:block;text-align:left;border-bottom:none}
  table.mobile-cards td.empty-cell::before{display:none}
}
`;

function renderPlatformBottomBar(channel: string, email: string): string {
  const ch = channel || "metal";
  const userLabel = email ? email.split("@")[0] : "Sign In";
  return `<footer class="dt-bottom-bar" aria-label="Workspace bottom bar">
  <a class="dt-bbar-btn" href="/${encodeURIComponent(ch)}"><span class="dt-bbar-dot"></span><span>#${escapeHtml(ch)}</span></a>
  <a class="dt-bbar-btn" href="/dialtone/admin"><span>${escapeHtml(userLabel)}</span></a>
  <a class="dt-bbar-btn is-active" href="/"><span>Menu</span></a>
</footer>`;
}

function renderAdminHtml(opts: {
  channel: RbacChannel;
  isSuperuserPage: boolean;
  allChannels: RbacChannel[];
  catalog: UnifiedPluginManifest[];
  channelAuthorizedPlugins: ChannelPluginAuth[];
  devices: Array<{ device_id: string; email: string; device_name: string; channel: string; created_at: string }>;
  pushDevices: Array<{ device_id: string; device_name: string; environment: string; prefer_app_only: boolean; updated_at: string }>;
  apnsConfigured: boolean;
  vaultKeys: VaultBlobMeta[];
  signingKeys: SigningKeyPublicMeta[];
  grants: ActiveGrantSummary[];
  hostedRepos: StoredRepoRecord[];
  hostedPlugins: string[];
  repoPermissions: RepoPermission[];
  platformGrants?: PlatformRbacGrant[];
  joinTokens: ChannelJoinTokenRecord[];
  origin: string;
  actorEmail: string;
}): string {
  const slug = opts.channel.slug;
  const members = Object.values(opts.channel.members || {}).sort((a, b) => a.email.localeCompare(b.email));
  const memberRows = members
    .map((m) => {
      const testCol = opts.isSuperuserPage
        ? `<td data-label="TEST ACCESS">${m.test_access ? "YES" : "no"}</td>`
        : "";
      return `<tr>
        <td data-label="EMAIL"><code>${escapeHtml(m.email)}</code></td>
        <td data-label="ROLE"><strong>${escapeHtml(m.role.toUpperCase())}</strong></td>
        ${testCol}
        <td data-label="ADDED BY" class="muted">${escapeHtml(m.added_by)}</td>
        <td class="action-cell"><button class="rm-member secondary" data-email="${escapeHtml(m.email)}">Remove</button></td>
      </tr>`;
    })
    .join("");

  const grantRows = opts.grants
    .map(
      (g) => `<tr>
      <td data-label="NODE"><strong>${escapeHtml(g.node_name)}</strong> <code class="muted">${escapeHtml(g.node_id.slice(0, 12))}...</code></td>
      <td data-label="CHANNEL"><code>${escapeHtml(g.channel)}</code></td>
      <td data-label="TYPE">${escapeHtml(g.grant_type)}</td>
      <td data-label="SCOPE"><code>${escapeHtml(g.scope)}</code></td>
      <td data-label="EXPIRES" class="muted">${escapeHtml(g.expires_at)}</td>
      <td class="action-cell"><button class="rm-grant secondary" data-grant-id="${escapeHtml(g.grant_id)}" data-node-id="${escapeHtml(g.node_id)}" data-channel="${escapeHtml(g.channel)}">${g.status === "revoked" ? "Revoked" : "Revoke Node"}</button></td>
    </tr>`,
    )
    .join("");

  const deviceRows = opts.devices
    .map(
      (d) => `<tr>
        <td data-label="DEVICE ID"><code>${escapeHtml(d.device_id)}</code></td>
        <td data-label="EMAIL"><code>${escapeHtml(d.email)}</code></td>
        <td data-label="DEVICE">${escapeHtml(d.device_name)}</td>
        <td data-label="CHANNEL"><code>${escapeHtml(d.channel)}</code></td>
        <td data-label="CREATED" class="muted">${escapeHtml(d.created_at)}</td>
        <td class="action-cell"><button class="rm-device secondary" data-id="${escapeHtml(d.device_id)}">Revoke</button></td>
      </tr>`,
    )
    .join("");

  const permsByRepo = new Map<string, number>();
  for (const p of opts.repoPermissions) {
    permsByRepo.set(p.repo, (permsByRepo.get(p.repo) || 0) + 1);
  }
  const selectableRepoSlugs = Array.from(
    new Set([
      ...opts.hostedRepos.map((r) => r.name),
      ...opts.hostedPlugins.map((p) => (p.startsWith("dialtone-") || p === "dialtone" ? p : `dialtone-${p}`)),
      ...opts.repoPermissions.map((p) => p.repo).filter((r) => r !== "*"),
    ]),
  ).sort();

  const hostedRepoRows = opts.hostedRepos
    .map((r) => {
      const collabCount = permsByRepo.get(r.name) || 0;
      return `<tr>
        <td data-label="REPO / PLUGIN"><code>${escapeHtml(r.name)}</code></td>
        <td data-label="BRANCH">${escapeHtml(r.default_branch || "main")}</td>
        <td data-label="HEAD"><code>${escapeHtml((r.head_sha || "").slice(0, 10) || "-")}</code></td>
        <td data-label="COLLABORATORS">${collabCount}</td>
        <td data-label="UPDATED" class="muted">${escapeHtml(r.updated_at || "")}</td>
        <td class="action-cell"><a class="link" href="/dialtone/code">Open Code</a></td>
      </tr>`;
    })
    .join("");

  const repoPermRows = opts.repoPermissions
    .map(
      (p) => `<tr>
        <td data-label="EMAIL"><code>${escapeHtml(p.email)}</code></td>
        <td data-label="REPO / PLUGIN"><code>${escapeHtml(p.repo === "*" ? "* (all repos & plugins)" : p.repo)}</code></td>
        <td data-label="PERMISSION"><strong>${escapeHtml(p.role.toUpperCase())}</strong></td>
        <td data-label="ADDED BY" class="muted">${escapeHtml(p.added_by)}</td>
        <td class="action-cell"><button class="rm-repo-perm secondary" data-email="${escapeHtml(p.email)}" data-repo="${escapeHtml(p.repo)}">Revoke</button></td>
      </tr>`,
    )
    .join("");

  const repoCheckboxes = [
    `<label class="check-row"><input type="checkbox" name="repo_choice" value="*" /> <code>* (all repos &amp; plugins)</code></label>`,
    ...selectableRepoSlugs.map(
      (r) =>
        `<label class="check-row"><input type="checkbox" name="repo_choice" value="${escapeHtml(r)}" /> <code>${escapeHtml(r)}</code></label>`,
    ),
  ].join("");

  const reposAccessSection = opts.isSuperuserPage
    ? `<section class="card">
        <h2>HOSTED CODE &amp; PLUGIN REPOSITORIES (ZERO-GITHUB)</h2>
        <p class="muted">All Dialtone core &amp; plugin git repositories hosted on <code>dialtone.earth</code>. Invite collaborators by email below and grant scoped <code>read</code>, <code>write</code>, or <code>admin</code> access per plugin.</p>
        <div class="table-wrap">
        <table class="mobile-cards">
          <thead><tr><th>REPO / PLUGIN</th><th>BRANCH</th><th>HEAD</th><th>COLLABORATORS</th><th>UPDATED</th><th>CODE</th></tr></thead>
          <tbody>${hostedRepoRows || '<tr class="empty-row"><td colspan="6" class="muted empty-cell">No hosted repositories yet. Push with <code>dialtone-earth code push --repo dialtone</code>.</td></tr>'}</tbody>
        </table>
        </div>
        <h3 style="margin:14px 0 6px;font-size:12px;letter-spacing:0.06em;">COLLABORATOR PERMISSIONS</h3>
        <div class="table-wrap">
        <table class="mobile-cards">
          <thead><tr><th>EMAIL</th><th>REPO / PLUGIN</th><th>PERMISSION</th><th>ADDED BY</th><th>ACTION</th></tr></thead>
          <tbody>${repoPermRows || '<tr class="empty-row"><td colspan="5" class="muted empty-cell">Only site superusers currently have repository access. Invite collaborators below.</td></tr>'}</tbody>
        </table>
        </div>
        <h3 style="margin:14px 0 6px;font-size:12px;letter-spacing:0.06em;">INVITE BY EMAIL &amp; ASSIGN PLUGIN PERMISSIONS</h3>
        <form id="repo-invite-form">
          <div class="inline-form">
            <input name="email" type="email" inputmode="email" autocomplete="email" autocapitalize="none" placeholder="collaborator@example.com" required />
            <select name="role" aria-label="Repository permission">
              <option value="write" selected>write (clone, pull, push &amp; publish plugin)</option>
              <option value="read">read (clone &amp; pull only)</option>
              <option value="admin">admin (write + manage plugin collaborators)</option>
            </select>
            <input name="custom_repos" autocapitalize="none" autocorrect="off" placeholder="extra repo slugs (comma-separated, optional)" />
          </div>
          <div class="inline-form" style="margin-top:8px;">${repoCheckboxes}</div>
          <div class="inline-form" style="margin-top:10px;">
            <label class="check-row"><input type="checkbox" name="send_invite" checked /> <span>Send email invitation with 1-tap login &amp; clone/push instructions</span></label>
            <button type="submit">Invite &amp; Assign Permissions</button>
          </div>
        </form>
      </section>`
    : "";

  const llmInviteSection = `<section class="card">
    <h2>INVITE USER / LLM TO MCP &amp; DIALTONE LOOP (<code>/${escapeHtml(slug)}</code>)</h2>
    <p class="muted">Mint a single-use scoped <code>dtinv_...</code> invite with role <strong><code>plan</code></strong> (read + loop coordination only), <strong><code>test</code></strong> (read all code + modify tests only + loop coordination), or <strong><code>work</code></strong> (read all code + modify production code only + loop coordination) scoped to the listed systems/repos.</p>
    <form id="llm-invite-form">
      <div class="inline-form">
        <input name="email" type="email" inputmode="email" autocomplete="email" autocapitalize="none" placeholder="recipient@example.com (optional — emails prompt)" />
        <input name="agent_name" autocapitalize="none" autocorrect="off" placeholder="agent name (e.g. qa-shell-agent)" />
        <input name="repos" autocapitalize="none" autocorrect="off" placeholder="systems/repos (e.g. dialtone-earth,dialtone,dialtone-shell,dialtone-agent)" />
      </div>
      <div class="inline-form" style="margin-top:8px;">
        <select name="role" aria-label="Loop Role">
          <option value="plan" selected>plan — Read all code &amp; telemetry, write ONLY loop coordination</option>
          <option value="test">test — Read all code, modify TESTS ONLY + loop coordination</option>
          <option value="work">work — Read all code, modify PRODUCTION CODE ONLY + loop coordination</option>
          <option value="full">full — Custom scopes / full execution (no role guard)</option>
        </select>
        <select name="bundle" aria-label="Capability bundle">
          <option value="" selected>Auto-derive scopes from Role + Repos</option>
          <option value="bundle:plan@metal">bundle:plan@metal</option>
          <option value="bundle:test@metal">bundle:test@metal</option>
          <option value="bundle:work@metal">bundle:work@metal</option>
          <option value="bundle:plugin-dev@robot-chat">bundle:plugin-dev@robot-chat</option>
          <option value="bundle:robot-chat@build-1">bundle:robot-chat@build-1</option>
          <option value="bundle:agent-ops@build-1">bundle:agent-ops@build-1</option>
          <option value="bundle:dialtone-core">bundle:dialtone-core</option>
        </select>
        <input name="goal" placeholder="Optional Dialtone Loop goal (e.g. fps>=30 && leaks==0)" />
      </div>
      <div class="inline-form" style="margin-top:10px;">
        <label class="check-row"><input type="checkbox" name="send_email" checked /> <span>Email onboarding prompt to recipient</span></label>
        <button type="submit">Generate &amp; Email LLM Invite</button>
      </div>
    </form>
    <pre id="llm-invite-result" style="display:none;margin-top:12px;white-space:pre-wrap;background:#04070d;border:1px solid #1e293b;border-radius:8px;padding:12px;font-size:12px;max-height:320px;overflow:auto;"></pre>
  </section>`;

  const catalogPluginsOnly = opts.catalog.filter((p) => p.name !== "dialtone");
  const catalogOptionHtml = catalogPluginsOnly
    .map(
      (p) =>
        `<option value="${escapeHtml(p.name)}" data-version="${escapeHtml(p.version || "latest")}">${escapeHtml(p.name)} (${escapeHtml(p.version ? "v" + p.version : "latest")})</option>`,
    )
    .join("");

  const authorizedPluginRows = opts.channelAuthorizedPlugins
    .map(
      (ap) => `<tr>
        <td data-label="PLUGIN"><a class="link" href="/p/${encodeURIComponent(ap.plugin)}"><code>${escapeHtml(ap.plugin)}</code></a></td>
        <td data-label="PINNED VERSION"><code>${escapeHtml(ap.version === "latest" ? "latest" : "v" + ap.version)}</code></td>
        <td data-label="AUTO-INSTALL ON JOIN">${ap.default_install ? '<span class="ok">YES</span>' : '<span class="muted">manual</span>'}</td>
        <td data-label="AUTHORIZED BY" class="muted">${escapeHtml(ap.authorized_by)}</td>
        <td data-label="UPDATED" class="muted">${escapeHtml(ap.updated_at)}</td>
        <td class="action-cell"><button class="rm-auth-plugin secondary" data-plugin="${escapeHtml(ap.plugin)}">Revoke</button></td>
      </tr>`,
    )
    .join("");

  const channelPluginsSection = `<section class="card">
    <h2>AUTHORIZED PLUGINS &amp; PINNED VERSIONS (<code>/${escapeHtml(slug)}</code>)</h2>
    <p class="muted">Channel admins control which plugins and exact versions are authorized on <code>${escapeHtml(slug)}</code>. Global plugin pages are managed separately by the site superuser.</p>
    <div class="table-wrap">
    <table class="mobile-cards" id="channel-plugins-table">
      <thead><tr><th>PLUGIN</th><th>PINNED VERSION</th><th>AUTO-INSTALL ON JOIN</th><th>AUTHORIZED BY</th><th>UPDATED</th><th>ACTION</th></tr></thead>
      <tbody>${authorizedPluginRows || '<tr class="empty-row"><td colspan="6" class="muted empty-cell">No plugins authorized on this channel yet. Authorize a plugin below.</td></tr>'}</tbody>
    </table>
    </div>
    <form id="authorize-plugin-form" class="inline-form">
      <select name="plugin_select" id="authorize-plugin-select" aria-label="Catalog plugin">
        <option value="">-- select plugin --</option>
        ${catalogOptionHtml}
      </select>
      <input name="plugin_custom" autocapitalize="none" autocorrect="off" placeholder="or custom plugin slug" />
      <input name="version" id="authorize-plugin-version" autocapitalize="none" autocorrect="off" value="latest" placeholder="0.2.0 or latest" required />
      <label class="check-row"><input type="checkbox" name="default_install" checked /> <span>Auto-install on VM join</span></label>
      <button type="submit">Authorize Plugin Version</button>
    </form>
  </section>`;

  const joinTokenRows = opts.joinTokens
    .map((j) => {
      const pluginSummary = j.plugins.length
        ? j.plugins
            .map((p) => {
              const pv = j.plugin_versions?.[p];
              return pv && pv !== "latest" ? `${p}@${pv}` : p;
            })
            .join(", ")
        : "none";
      return `<tr>
        <td data-label="LABEL"><strong>${escapeHtml(j.label)}</strong></td>
        <td data-label="PLUGINS"><code>${escapeHtml(pluginSummary)}</code></td>
        <td data-label="1-LINE INSTALL"><code>curl -fsSL ${escapeHtml(opts.origin)}/join/${escapeHtml(j.token)}/install.sh | sh</code></td>
        <td data-label="EXPIRES" class="muted">${escapeHtml(j.expires_at)}</td>
        <td class="action-cell"><a class="link" href="/join/${encodeURIComponent(j.token)}">Open</a> <button class="rm-join-token secondary" data-token="${escapeHtml(j.token)}">Revoke</button></td>
      </tr>`;
    })
    .join("");

  const vmQuickJoinSection = `<section class="card">
    <h2>VM QUICK-JOIN BOOTSTRAP (<code>/${escapeHtml(slug)}</code>)</h2>
    <p class="muted">Mint a 1-line zero-GitHub bootstrap link that installs <code>dialtone</code> plus every version-pinned auto-install plugin authorized above.</p>
    <form id="mint-join-form" class="inline-form" style="margin-bottom:12px;">
      <input name="label" autocapitalize="none" autocorrect="off" placeholder="VM label (e.g. gpu-vm-2)" />
      <input name="dialtone_invite" autocapitalize="none" autocorrect="off" placeholder="optional dialtone-invite-v2:... ticket" />
      <select name="ttl_sec" aria-label="TTL">
        <option value="3600" selected>1 hour</option>
        <option value="86400">24 hours</option>
        <option value="604800">7 days</option>
      </select>
      <button type="submit">Mint 1-Line VM Join Link</button>
    </form>
    <pre id="join-result" style="display:none;"></pre>
    <div class="table-wrap">
    <table class="mobile-cards">
      <thead><tr><th>LABEL</th><th>PLUGINS</th><th>1-LINE INSTALL</th><th>EXPIRES</th><th>ACTION</th></tr></thead>
      <tbody>${joinTokenRows || '<tr class="empty-row"><td colspan="5" class="muted empty-cell">No active VM join links. Mint one above to onboard a new VM in one command.</td></tr>'}</tbody>
    </table>
    </div>
  </section>`;

  const channelsTableRows = opts.allChannels
    .map((c) => {
      const chMembers = Object.values(c.members || {});
      const admins = chMembers.filter((m) => m.role === "admin").map((m) => m.email);
      const authCount = Object.keys(c.authorized_plugins || {}).length || (c.default_plugins || []).length;
      const liveHref = c.slug === SUPERUSER_CHANNEL ? "/" : `/${encodeURIComponent(c.slug)}`;
      const liveLabel = c.slug === SUPERUSER_CHANNEL ? "/" : `/${c.slug}`;
      return `<tr>
        <td data-label="CHANNEL"><code>${escapeHtml(c.slug)}</code></td>
        <td data-label="LABEL">${escapeHtml(c.label)}</td>
        <td data-label="CHANNEL ADMINS"><code>${escapeHtml(admins.join(", ") || "owner")}</code></td>
        <td data-label="MEMBERS">${chMembers.length}</td>
        <td data-label="PLUGINS">${authCount}</td>
        <td data-label="UPDATED" class="muted">${escapeHtml((c.updated_at || "").slice(0, 19).replace("T", " "))}</td>
        <td data-label="PAGES"><a class="link" href="${liveHref}">${escapeHtml(liveLabel)}</a> · <a class="link" href="/${encodeURIComponent(c.slug)}/admin">Admin</a> · <a class="link" href="/c/${encodeURIComponent(c.slug)}/tests">Tests</a> · <a class="link" href="/${encodeURIComponent(c.slug)}/logs">Logs</a></td>
        <td class="action-cell">
          <form class="assign-ch-admin-form" data-channel="${escapeHtml(c.slug)}" style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
            <input name="email" type="email" placeholder="admin@example.com" style="min-width:150px;padding:6px 8px;" required />
            <button type="submit" class="secondary" style="padding:6px 10px;">Set Admin</button>
          </form>
        </td>
      </tr>`;
    })
    .join("");

  const channelsSection = opts.isSuperuserPage
    ? `<section class="card">
        <h2>CHANNELS DATABASE (SITE SUPERUSER)</h2>
        <p class="muted">Create channels and assign per-channel admins who manage only their channel's users and version-pinned plugins at <code>/&lt;channel&gt;/admin</code>.</p>
        <div class="table-wrap">
        <table class="mobile-cards" id="channels-table">
          <thead><tr><th>CHANNEL</th><th>LABEL</th><th>CHANNEL ADMINS</th><th>MEMBERS</th><th>PLUGINS</th><th>UPDATED</th><th>PAGES</th><th>ASSIGN ADMIN</th></tr></thead>
          <tbody>${channelsTableRows}</tbody>
        </table>
        </div>
        <form id="create-channel-form" class="inline-form">
          <input name="slug" placeholder="channel-slug (e.g. factory)" autocapitalize="none" autocorrect="off" required />
          <input name="label" placeholder="Channel display label" />
          <input name="admin_email" type="email" inputmode="email" autocapitalize="none" placeholder="channel-admin@example.com (optional)" />
          <button type="submit">Create Channel</button>
        </form>
      </section>`
    : "";

  const pluginDbRows = opts.catalog
    .map((p) => {
      const targetCount = Object.keys(p.targets || {}).length;
      const testBadge = p.latest_test
        ? p.latest_test.ok
          ? `<span class="ok">PASS (${p.latest_test.pass}/${p.latest_test.pass + p.latest_test.fail})</span>`
          : `<span class="err">FAIL (${p.latest_test.pass}/${p.latest_test.pass + p.latest_test.fail})</span>`
        : `<span class="muted">-</span>`;
      return `<tr>
        <td data-label="PLUGIN"><a class="link" href="/p/${encodeURIComponent(p.name)}"><code>${escapeHtml(p.name)}</code></a></td>
        <td data-label="REPO"><code>${escapeHtml(p.repo)}</code></td>
        <td data-label="VERSION"><code>${escapeHtml(p.version ? "v" + p.version : "-")}</code></td>
        <td data-label="DESCRIPTION" class="muted">${escapeHtml(p.description || "-")}</td>
        <td data-label="BINARIES">${targetCount} OS</td>
        <td data-label="HEAD"><code>${escapeHtml(p.head_sha ? p.head_sha.slice(0, 8) : "-")}</code></td>
        <td data-label="TEST">${testBadge}</td>
        <td data-label="PAGE"><a class="link" href="/p/${encodeURIComponent(p.name)}">/p/${escapeHtml(p.name)}</a></td>
        <td class="action-cell">${p.name === "dialtone" ? '<span class="muted">core</span>' : `<button class="rm-plugin-page secondary" data-name="${escapeHtml(p.name)}">Delete</button>`}</td>
      </tr>`;
    })
    .join("");

  const pluginsDatabaseSection = opts.isSuperuserPage
    ? `<section class="card">
        <h2>PLUGINS DATABASE (SITE SUPERUSER)</h2>
        <p class="muted">Global plugin pages hosted at <code>/p/&lt;plugin&gt;</code> &amp; <code>/api/p/&lt;plugin&gt;</code>. Channels authorize specific versions independently on their own <code>/&lt;channel&gt;/admin</code> page.</p>
        <div class="table-wrap">
        <table class="mobile-cards" id="plugins-table">
          <thead><tr><th>PLUGIN</th><th>REPO</th><th>VERSION</th><th>DESCRIPTION</th><th>BINARIES</th><th>HEAD</th><th>TEST</th><th>PAGE</th><th>ACTION</th></tr></thead>
          <tbody>${pluginDbRows || '<tr class="empty-row"><td colspan="9" class="muted empty-cell">No plugin pages yet. Create one below.</td></tr>'}</tbody>
        </table>
        </div>
        <form id="create-plugin-form" class="inline-form">
          <input name="name" placeholder="plugin slug (e.g. lidar)" autocapitalize="none" autocorrect="off" required />
          <input name="version" placeholder="version (e.g. 0.1.0)" value="0.1.0" autocapitalize="none" autocorrect="off" required />
          <input name="description" placeholder="Short description for /p/<plugin>" style="min-width:220px;" />
          <input name="repo" placeholder="repo slug (optional, default dialtone-<slug>)" autocapitalize="none" autocorrect="off" />
          <input name="owner_email" type="email" inputmode="email" autocapitalize="none" placeholder="repo admin email (optional)" />
          <button type="submit">Create / Update Plugin Page</button>
        </form>
      </section>`
    : "";

  const vaultKeyRows = opts.vaultKeys
    .map((vk) => {
      const revs = vk.versions || [];
      const activeVer = vk.active_version || 1;
      const isRevoked = vk.status === "revoked";
      const rollbackCandidates = revs.filter((r) => r.status === "superseded");
      const revSummary = revs
        .map((r) => {
          const tag = r.status === "active" ? "ACTIVE" : r.status === "revoked" ? "CANCELLED" : "prev";
          return `v${r.version}:${tag}`;
        })
        .join(", ");
      const rollbackCtrl = rollbackCandidates.length
        ? `<select class="vault-rb-ver" data-service="${escapeHtml(vk.service)}" style="padding:5px 6px;min-width:68px;">${rollbackCandidates
            .map((r) => `<option value="${r.version}">v${r.version}</option>`)
            .join("")}</select><button type="button" class="vault-rb-btn secondary" data-service="${escapeHtml(vk.service)}" style="padding:5px 8px;">Rollback</button>`
        : "";
      const cancelPrevBtn = rollbackCandidates.length
        ? `<button type="button" class="vault-cancel-old secondary" data-service="${escapeHtml(vk.service)}" style="padding:5px 8px;">Cancel Old</button>`
        : "";
      return `<tr>
        <td data-label="SERVICE"><code>${escapeHtml(vk.service)}</code></td>
        <td data-label="ACTIVE REV"><strong>v${activeVer}</strong></td>
        <td data-label="STATUS">${isRevoked ? '<span class="err">CANCELLED</span>' : '<span class="ok">ACTIVE</span>'}</td>
        <td data-label="SHA-256"><code>${escapeHtml((vk.sha256 || "").slice(0, 12) || "-")}</code></td>
        <td data-label="SIZE">${vk.bytes} B</td>
        <td data-label="REVISIONS" class="muted"><code>${escapeHtml(revSummary || "v1:ACTIVE")}</code></td>
        <td data-label="UPDATED" class="muted">${escapeHtml((vk.updated_at || "").slice(0, 19).replace("T", " "))}</td>
        <td class="action-cell" style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
          ${rollbackCtrl}
          ${cancelPrevBtn}
          ${isRevoked ? "" : `<button type="button" class="vault-revoke-all secondary" data-service="${escapeHtml(vk.service)}" style="padding:5px 8px;">Cancel Key</button>`}
          <button type="button" class="vault-del-btn secondary" data-service="${escapeHtml(vk.service)}" style="padding:5px 8px;">Delete</button>
        </td>
      </tr>`;
    })
    .join("");

  const signingKeyRows = opts.signingKeys
    .map((sk) => {
      const badge =
        sk.status === "active"
          ? '<span class="ok">ACTIVE</span>'
          : sk.status === "revoked"
            ? '<span class="err">CANCELLED</span>'
            : '<span class="muted">PREVIOUS</span>';
      const actions =
        sk.status === "previous"
          ? `<button type="button" class="sk-rb-btn secondary" data-kid="${escapeHtml(sk.kid)}" style="padding:5px 8px;">Rollback</button> <button type="button" class="sk-revoke-btn secondary" data-kid="${escapeHtml(sk.kid)}" style="padding:5px 8px;">Cancel Key</button>`
          : sk.status === "active"
            ? '<span class="muted">signing leases</span>'
            : '<span class="muted">revoked</span>';
      return `<tr>
        <td data-label="KEY ID"><code>${escapeHtml(sk.kid)}</code></td>
        <td data-label="PUBLIC KEY"><code>${escapeHtml(sk.pubkey.slice(0, 28))}...</code></td>
        <td data-label="STATUS">${badge}</td>
        <td data-label="NOTE" class="muted">${escapeHtml(sk.note || sk.source)}</td>
        <td data-label="CREATED" class="muted">${escapeHtml((sk.created_at || "").slice(0, 19).replace("T", " "))}</td>
        <td class="action-cell">${actions}</td>
      </tr>`;
    })
    .join("");

  const secretKeysSection = opts.isSuperuserPage
    ? `<section class="card" id="vault-keys-section">
        <h2>SECRET KEYS &amp; ENCRYPTED VAULT (SUPERUSER: ${escapeHtml(opts.actorEmail)})</h2>
        <p class="muted">Add, remove, rotate (roll out new version), roll back to a prior version, or cancel old secret keys. Secrets are sealed with AES-256-GCM at rest in R2 and never returned in page HTML.</p>
        <div class="table-wrap">
        <table class="mobile-cards" id="vault-keys-table">
          <thead><tr><th>SERVICE</th><th>ACTIVE REV</th><th>STATUS</th><th>SHA-256</th><th>SIZE</th><th>REVISIONS</th><th>UPDATED</th><th>ACTIONS</th></tr></thead>
          <tbody>${vaultKeyRows || '<tr class="empty-row"><td colspan="8" class="muted empty-cell">No secret keys stored yet. Add or rotate a secret key below.</td></tr>'}</tbody>
        </table>
        </div>
        <form id="vault-key-form" class="inline-form">
          <input name="service" placeholder="key name (e.g. cloudflare, apns, gcp)" autocapitalize="none" autocorrect="off" required />
          <input name="secret_text" type="password" autocomplete="new-password" placeholder="secret value (sealed at rest in R2)" required style="min-width:220px;" />
          <input name="note" placeholder="revision note (optional)" />
          <label class="check-row"><input type="checkbox" name="cancel_previous" /> <span>Cancel previous revision immediately</span></label>
          <button type="submit">Add / Roll Out New Key</button>
        </form>
      </section>
      <section class="card" id="signing-keys-section">
        <h2>SIGNING KEYRING — ROLL OUT / ROLL BACK / CANCEL OLD KEYS</h2>
        <p class="muted">Ed25519 keyring used to sign temporary access &amp; admin leases (<code>/api/grants/pubkey</code>). Roll out a new key safely, roll back if needed, or cancel old keys to lock them out.</p>
        <div class="inline-form" style="margin-bottom:10px;">
          <input id="sk-note-input" placeholder="rotation reason (optional)" />
          <button id="sk-rotate-keep-btn" type="button">Roll Out New Key (Keep Previous)</button>
          <button id="sk-rotate-cancel-btn" type="button" class="secondary">Roll Out &amp; Cancel Old Keys</button>
        </div>
        <div class="table-wrap">
        <table class="mobile-cards" id="signing-keys-table">
          <thead><tr><th>KEY ID</th><th>PUBLIC KEY</th><th>STATUS</th><th>NOTE</th><th>CREATED</th><th>ACTIONS</th></tr></thead>
          <tbody>${signingKeyRows || '<tr class="empty-row"><td colspan="6" class="muted empty-cell">No signing keys initialized yet. Click "Roll Out New Key" above to create one.</td></tr>'}</tbody>
        </table>
        </div>
      </section>`
    : "";

  const originsList = (opts.channel.origins || []).join("\n");

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>${escapeHtml(slug)} Admin | dialtone.earth</title>
<style>${PLATFORM_RESPONSIVE_CSS}</style></head><body>
<header>
  <div class="brand-bar"><strong>DIALTONE.EARTH // ${escapeHtml(slug.toUpperCase())} ADMIN</strong> <span class="brand-meta">(${opts.isSuperuserPage ? "SITE SUPERUSER" : "SCOPED CHANNEL ADMIN"} | ${escapeHtml(opts.actorEmail)})</span></div>
  <nav>
    ${slug === SUPERUSER_CHANNEL ? '<a class="link" href="/">Home</a>' : `<a class="link" href="/${encodeURIComponent(slug)}">Live /${escapeHtml(slug)}</a>`}
    <a class="link" href="/p">Plugins</a>
    <a class="link" href="/tests">Tests</a>
    <a class="link" href="/${encodeURIComponent(slug)}/logs">Logs</a>
    ${opts.isSuperuserPage ? '<a class="link" href="/dialtone/code">Code</a><a class="link" href="/dialtone/deployments">Deployments</a><a class="link" href="https://test.dialtone.earth/">Test Workbench</a>' : '<a class="link" href="/admin">Superuser Admin</a>'}
    <a class="link" href="/auth/logout">Sign out</a>
  </nav>
</header>
<main>
  <div id="msg" role="status" aria-live="polite"></div>
  ${channelsSection}
  ${pluginsDatabaseSection}
  ${secretKeysSection}
  <section class="card" id="members-section">
    <h2>${escapeHtml(slug.toUpperCase())} MEMBERS &amp; ROLES</h2>
    <div class="table-wrap">
    <table class="mobile-cards">
      <thead><tr><th>EMAIL</th><th>ROLE</th>${opts.isSuperuserPage ? "<th>TEST.DIALTONE.EARTH</th>" : ""}<th>ADDED BY</th><th>ACTION</th></tr></thead>
      <tbody>${memberRows || '<tr class="empty-row"><td colspan="5" class="muted empty-cell">No members yet.</td></tr>'}</tbody>
    </table>
    </div>
    <form id="add-member-form" class="inline-form">
      <input name="email" type="email" inputmode="email" autocomplete="email" autocapitalize="none" placeholder="user@example.com" required />
      <select name="role" aria-label="Role">
        <option value="viewer">viewer</option>
        <option value="editor">editor</option>
        <option value="admin">admin</option>
      </select>
      ${opts.isSuperuserPage ? '<label class="check-row"><input type="checkbox" name="test_access" checked /> <span>test.dialtone.earth access</span></label>' : ""}
      <button type="submit">Add / Update Member</button>
    </form>
  </section>
  ${channelPluginsSection}
  ${vmQuickJoinSection}
  ${opts.isSuperuserPage ? (() => {
    const pGrants = opts.platformGrants || [];
    const pRows = pGrants.map((g) => `<tr>
      <td data-label="EMAIL"><strong>${escapeHtml(g.email)}</strong>${g.note ? `<div class="muted" style="font-size:11px">${escapeHtml(g.note)}</div>` : ""}</td>
      <td data-label="CORE:DIALTONE"><code>${escapeHtml(g.scopes["core:dialtone"])}</code></td>
      <td data-label="CORE:VIDEO"><code>${escapeHtml(g.scopes["core:video"])}</code></td>
      <td data-label="CORE:ASSEMBLER"><code>${escapeHtml(g.scopes["core:assembler"])}</code></td>
      <td data-label="CORE:PLUGINS"><code>${escapeHtml(g.scopes["core:plugins"])}</code></td>
      <td data-label="PLUGIN PUBLISH"><code>${escapeHtml(g.plugin_publish)}</code></td>
      <td data-label="FLEET DEPLOY"><code>${escapeHtml(g.fleet_deploy)}</code></td>
      <td class="action-cell"><button class="rm-platform-rbac secondary" data-email="${escapeHtml(g.email)}">Revoke</button></td>
    </tr>`).join("");
    const codeOpts = `<option value="none">none</option><option value="read">read</option><option value="write">write</option><option value="promote">promote</option>`;
    const depOpts = `<option value="none">none</option><option value="build_verify">build_verify</option><option value="deploy_staging">deploy_staging</option><option value="deploy_prod">deploy_prod</option>`;
    return `<section class="card" id="platform-rbac-section">
      <h2>PLATFORM RBAC: CORE OS, ASSEMBLER SDK, VIDEO &amp; PLUGINS</h2>
      <p class="muted">Grant least-privilege scopes across Dialtone OS (<code>core:dialtone</code>), Smart Video (<code>core:video</code>), Assembler Engine &amp; SDK (<code>core:assembler</code>), and Core Plugins (<code>core:plugins</code>) plus <code>plugin_publish</code> &amp; <code>fleet_deploy</code>. White-label client app RBAC (e.g. <code>amr.tools</code>) is managed separately in each client site's <code>/admin</code>.</p>
      <div class="table-wrap">
      <table class="mobile-cards">
        <thead><tr><th>EMAIL</th><th>CORE:DIALTONE</th><th>CORE:VIDEO</th><th>CORE:ASSEMBLER</th><th>CORE:PLUGINS</th><th>PLUGIN PUBLISH</th><th>FLEET DEPLOY</th><th>ACTION</th></tr></thead>
        <tbody>${pRows || '<tr class="empty-row"><td colspan="8" class="muted empty-cell">Only site superusers currently hold platform scopes. Grant scoped access below.</td></tr>'}</tbody>
      </table>
      </div>
      <form id="platform-rbac-form" class="inline-form" style="flex-wrap:wrap;gap:8px;margin-top:10px;">
        <input name="email" type="email" inputmode="email" autocapitalize="none" placeholder="engineer@example.com" required />
        <label class="check-row"><span>dialtone</span><select name="core_dialtone">${codeOpts}</select></label>
        <label class="check-row"><span>video</span><select name="core_video">${codeOpts}</select></label>
        <label class="check-row"><span>assembler</span><select name="core_assembler">${codeOpts}</select></label>
        <label class="check-row"><span>plugins</span><select name="core_plugins">${codeOpts}</select></label>
        <label class="check-row"><span>publish</span><select name="plugin_publish">${depOpts}</select></label>
        <label class="check-row"><span>fleet</span><select name="fleet_deploy">${depOpts}</select></label>
        <input name="note" placeholder="note (optional)" style="min-width:140px;" />
        <button type="submit">Save Platform RBAC</button>
      </form>
    </section>`;
  })() : ""}
  ${reposAccessSection}
  ${llmInviteSection}
  <section class="card">
    <h2>CHANNEL CLOUD ORIGINS (GOOGLE VMs / TUNNELS)</h2>
    <p class="muted">One HTTPS origin URL per line (optional; overrides or extends MESH_ORIGINS_MAP for <code>/${escapeHtml(slug)}</code>).</p>
    <form id="origins-form">
      <textarea name="origins" autocapitalize="none" autocorrect="off" placeholder="https://vm-us-origin.dialtone.earth">${escapeHtml(originsList)}</textarea>
      <div class="inline-form"><button type="submit">Save Channel Origins</button></div>
    </form>
  </section>
  <section class="card" id="temporary-grants-section">
    <h2>TEMPORARY GRANTS &amp; NODE LOCKOUT (${opts.isSuperuserPage ? "GLOBAL" : "CHANNEL SCOPED"})</h2>
    <p class="muted">Active time-limited cloud/channel grants approved via iOS app or 1-tap email. Clicking Revoke locks out the node immediately.</p>
    <div class="table-wrap">
    <table class="mobile-cards">
      <thead><tr><th>NODE</th><th>CHANNEL</th><th>TYPE</th><th>SCOPE</th><th>EXPIRES</th><th>ACTION</th></tr></thead>
      <tbody>${grantRows || '<tr class="empty-row"><td colspan="6" class="muted empty-cell">No active temporary grants.</td></tr>'}</tbody>
    </table>
    </div>
  </section>
  <section class="card" id="ios-approver-section">
    <h2>IOS APPROVER APP &amp; PUSH NOTIFICATIONS</h2>
    <p class="muted">Approve grants and CLI logins straight from the Dialtone iOS app without email. APNs remote push: <strong>${opts.apnsConfigured ? '<span class="ok">CONFIGURED</span>' : '<span class="muted">IN-APP / LOCAL POLLING (add APNS_KEY_P8 + APNS_KEY_ID for remote lock-screen push)</span>'}</strong></p>
    <div class="inline-form" style="margin-bottom:10px;">
      <button id="pair-ios-btn" type="button">Pair Dialtone iOS App (1-Tap Link)</button>
      <button id="test-ios-push-btn" type="button" class="secondary">Send Test Push</button>
    </div>
    <div id="ios-pair-out" style="display:none;margin-bottom:10px;"></div>
    <div class="table-wrap">
    <table class="mobile-cards">
      <thead><tr><th>DEVICE</th><th>ENV</th><th>SKIP EMAIL</th><th>UPDATED</th><th>ACTION</th></tr></thead>
      <tbody>${
        opts.pushDevices
          .map(
            (d) => `<tr>
              <td data-label="DEVICE"><strong>${escapeHtml(d.device_name)}</strong> <code class="muted">${escapeHtml(d.device_id)}</code></td>
              <td data-label="ENV"><code>${escapeHtml(d.environment)}</code></td>
              <td data-label="SKIP EMAIL">${d.prefer_app_only ? '<span class="ok">APP ONLY</span>' : "app + email"}</td>
              <td data-label="UPDATED" class="muted">${escapeHtml(d.updated_at)}</td>
              <td class="action-cell"><button class="rm-push-device secondary" data-id="${escapeHtml(d.device_id)}">Unregister</button></td>
            </tr>`,
          )
          .join("") || '<tr class="empty-row"><td colspan="5" class="muted empty-cell">No iOS push devices registered yet. Tap "Pair Dialtone iOS App" above from your iPhone.</td></tr>'
      }</tbody>
    </table>
    </div>
  </section>
  <section class="card">
    <h2>CLI &amp; MOBILE DEVICES (${opts.isSuperuserPage ? "GLOBAL" : "CHANNEL SCOPED"})</h2>
    <div class="table-wrap">
    <table class="mobile-cards">
      <thead><tr><th>DEVICE ID</th><th>EMAIL</th><th>DEVICE NAME</th><th>CHANNEL</th><th>CREATED</th><th>ACTION</th></tr></thead>
      <tbody>${deviceRows || '<tr class="empty-row"><td colspan="6" class="muted empty-cell">No active CLI/mobile tokens.</td></tr>'}</tbody>
    </table>
    </div>
  </section>
</main>
<script>
(() => {
  const slug = ${JSON.stringify(slug)};
  const msg = document.getElementById('msg');
  const postJson = async (url, method, body, reload = true) => {
    const r = await fetch(url, { method, headers: { 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) { msg.style.color = '#ef4136'; msg.textContent = d.error || ('HTTP ' + r.status); return null; }
    if (reload) location.reload();
    return d;
  };
  document.getElementById('vault-key-form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    postJson('/api/vault/keys', 'POST', {
      service: fd.get('service'),
      secret_text: fd.get('secret_text'),
      note: fd.get('note') || undefined,
      cancel_previous: fd.get('cancel_previous') === 'on',
    });
  });
  document.querySelectorAll('.vault-rb-btn').forEach((b) => {
    b.addEventListener('click', () => {
      const svc = b.dataset.service;
      const sel = document.querySelector('.vault-rb-ver[data-service="' + CSS.escape(svc) + '"]');
      if (!sel) return;
      postJson('/api/vault/rollback', 'POST', { service: svc, version: Number(sel.value) });
    });
  });
  document.querySelectorAll('.vault-cancel-old').forEach((b) => {
    b.addEventListener('click', () => postJson('/api/vault/revoke', 'POST', { service: b.dataset.service, revoke_all_previous: true }));
  });
  document.querySelectorAll('.vault-revoke-all').forEach((b) => {
    b.addEventListener('click', () => postJson('/api/vault/revoke', 'POST', { service: b.dataset.service }));
  });
  document.querySelectorAll('.vault-del-btn').forEach((b) => {
    b.addEventListener('click', () => postJson('/api/vault/blobs/' + encodeURIComponent(b.dataset.service), 'DELETE'));
  });
  document.getElementById('sk-rotate-keep-btn')?.addEventListener('click', () => {
    const note = document.getElementById('sk-note-input')?.value || undefined;
    postJson('/api/vault/signing-keys/rotate', 'POST', { note, cancel_old: false });
  });
  document.getElementById('sk-rotate-cancel-btn')?.addEventListener('click', () => {
    const note = document.getElementById('sk-note-input')?.value || undefined;
    postJson('/api/vault/signing-keys/rotate', 'POST', { note, cancel_old: true });
  });
  document.querySelectorAll('.sk-rb-btn').forEach((b) => {
    b.addEventListener('click', () => postJson('/api/vault/signing-keys/rollback', 'POST', { kid: b.dataset.kid }));
  });
  document.querySelectorAll('.sk-revoke-btn').forEach((b) => {
    b.addEventListener('click', () => postJson('/api/vault/signing-keys/revoke', 'POST', { kid: b.dataset.kid }));
  });
  document.getElementById('pair-ios-btn')?.addEventListener('click', async () => {
    const res = await postJson('/api/admin/ios/pair-link', 'POST', { device_name: 'iphone-approver', channel: slug }, false);
    if (res && res.pair_url) {
      const box = document.getElementById('ios-pair-out');
      box.style.display = 'block';
      box.innerHTML = '<p style="margin:0 0 6px;"><a class="link" href="' + res.pair_url.replace(/"/g, '&quot;') + '"><strong>Open in Dialtone iOS App (1-Tap Pair)</strong></a></p><pre>' + res.pair_url.replace(/</g, '&lt;') + '</pre>';
      msg.style.color = '#44f58f';
      msg.textContent = 'Minted iOS pairing link (device ' + res.device_id + '). Open it on your iPhone.';
    }
  });
  document.getElementById('test-ios-push-btn')?.addEventListener('click', async () => {
    const res = await postJson('/api/push/test', 'POST', {}, false);
    if (res) {
      msg.style.color = res.delivered > 0 ? '#44f58f' : '#f5a623';
      msg.textContent = 'Push test: delivered ' + res.delivered + '/' + res.attempted + (res.errors?.length ? ' (' + res.errors[0] + ')' : '');
    }
  });
  document.querySelectorAll('.rm-push-device').forEach((b) => {
    b.addEventListener('click', () => postJson('/api/push/register?device_id=' + encodeURIComponent(b.dataset.id), 'DELETE'));
  });
  document.getElementById('add-member-form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    postJson('/api/admin/' + encodeURIComponent(slug) + '/members', 'POST', {
      email: fd.get('email'),
      role: fd.get('role'),
      test_access: fd.get('test_access') === 'on',
    });
  });
  document.querySelectorAll('.rm-member').forEach((b) => {
    b.addEventListener('click', () => postJson('/api/admin/' + encodeURIComponent(slug) + '/members?email=' + encodeURIComponent(b.dataset.email), 'DELETE'));
  });
  document.getElementById('authorize-plugin-select')?.addEventListener('change', (e) => {
    const opt = e.target.selectedOptions?.[0];
    const verInput = document.getElementById('authorize-plugin-version');
    if (opt && opt.dataset.version && verInput) {
      verInput.value = opt.dataset.version;
    }
  });
  document.getElementById('authorize-plugin-form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const plugin = String(fd.get('plugin_custom') || fd.get('plugin_select') || '').trim();
    if (!plugin) {
      msg.style.color = '#ef4136';
      msg.textContent = 'Select a plugin or enter a plugin slug.';
      return;
    }
    postJson('/api/c/' + encodeURIComponent(slug) + '/plugins', 'POST', {
      plugin,
      version: String(fd.get('version') || 'latest').trim(),
      default_install: fd.get('default_install') === 'on',
    });
  });
  document.querySelectorAll('.rm-auth-plugin').forEach((b) => {
    b.addEventListener('click', () => postJson('/api/c/' + encodeURIComponent(slug) + '/plugins?plugin=' + encodeURIComponent(b.dataset.plugin), 'DELETE'));
  });
  document.getElementById('mint-join-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const res = await postJson('/api/c/' + encodeURIComponent(slug) + '/invites', 'POST', {
      label: fd.get('label'),
      dialtone_invite: fd.get('dialtone_invite') || undefined,
      ttl_sec: Number(fd.get('ttl_sec') || 3600),
    }, false);
    if (res && res.one_liner_sh) {
      const box = document.getElementById('join-result');
      box.style.display = 'block';
      box.textContent = '# Linux / macOS:\n' + res.one_liner_sh + '\n\n# Windows PowerShell:\n' + res.one_liner_ps1;
      msg.style.color = '#44f58f';
      msg.textContent = 'Minted VM join link (' + res.token + ') — refresh page to see it in table.';
    }
  });
  document.querySelectorAll('.rm-join-token').forEach((b) => {
    b.addEventListener('click', () => postJson('/api/c/' + encodeURIComponent(slug) + '/invites?token=' + encodeURIComponent(b.dataset.token), 'DELETE'));
  });
  document.getElementById('llm-invite-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const form = e.target;
    const fd = new FormData(form);
    const repos = String(fd.get('repos') || '').split(',').map((s) => s.trim()).filter(Boolean);
    const bundle = String(fd.get('bundle') || '').trim();
    const chosenRole = String(fd.get('role') || 'plan').trim();
    const targetChannel = slug === 'dialtone' ? 'metal' : slug;
    const res = await postJson('/api/admin/llm-invite', 'POST', {
      email: String(fd.get('email') || '').trim() || undefined,
      agent_name: String(fd.get('agent_name') || '').trim() || undefined,
      channel: targetChannel,
      repos,
      ...(chosenRole === 'full' ? { planning_only: false, repo_role: 'write' } : { role: chosenRole }),
      bundles: bundle ? [bundle] : [],
      goal: String(fd.get('goal') || '').trim() || undefined,
      send_email: fd.get('send_email') === 'on',
    }, true);
    if (res && res.llm_prompt) {
      const box = document.getElementById('llm-invite-result');
      box.style.display = 'block';
      box.textContent = res.llm_prompt;
      msg.style.color = '#44f58f';
      msg.textContent = 'Minted LLM invite (' + res.invite_code + ', role=' + chosenRole + ')' + (res.email_sent ? ' and emailed onboarding prompt!' : ' — copy prompt below.');
    }
  });
  document.getElementById('repo-invite-form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    const form = e.target;
    const fd = new FormData(form);
    const chosen = Array.from(form.querySelectorAll('input[name="repo_choice"]:checked')).map((el) => el.value);
    const custom = String(fd.get('custom_repos') || '').split(',').map((s) => s.trim()).filter(Boolean);
    const repos = Array.from(new Set([...chosen, ...custom]));
    if (repos.length === 0) {
      msg.style.color = '#ef4136';
      msg.textContent = 'Select at least one repository or plugin (or enter a repo slug).';
      return;
    }
    postJson('/api/admin/dialtone/repos', 'POST', {
      email: fd.get('email'),
      role: fd.get('role'),
      repos,
      send_invite: fd.get('send_invite') === 'on',
    });
  });
  document.querySelectorAll('.rm-repo-perm').forEach((b) => {
    b.addEventListener('click', () => postJson('/api/admin/dialtone/repos?email=' + encodeURIComponent(b.dataset.email) + '&repo=' + encodeURIComponent(b.dataset.repo), 'DELETE'));
  });
  document.getElementById('platform-rbac-form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    postJson('/api/admin/platform-rbac', 'POST', {
      email: fd.get('email'),
      scopes: {
        'core:dialtone': fd.get('core_dialtone'),
        'core:video': fd.get('core_video'),
        'core:assembler': fd.get('core_assembler'),
        'core:plugins': fd.get('core_plugins'),
      },
      plugin_publish: fd.get('plugin_publish'),
      fleet_deploy: fd.get('fleet_deploy'),
      note: fd.get('note') || '',
    });
  });
  document.querySelectorAll('.rm-platform-rbac').forEach((b) => {
    b.addEventListener('click', () => postJson('/api/admin/platform-rbac?email=' + encodeURIComponent(b.dataset.email), 'DELETE'));
  });
  document.querySelectorAll('.rm-grant').forEach((b) => {
    b.addEventListener('click', () => postJson('/api/grants/revoke', 'POST', {
      channel: b.dataset.channel || slug,
      grant_id: b.dataset.grantId,
      node_id: b.dataset.nodeId,
    }));
  });
  document.querySelectorAll('.rm-device').forEach((b) => {
    b.addEventListener('click', () => postJson('/api/admin/' + encodeURIComponent(slug) + '/devices?device_id=' + encodeURIComponent(b.dataset.id), 'DELETE'));
  });
  document.getElementById('origins-form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    const raw = String(new FormData(e.target).get('origins') || '');
    const origins = raw.split(/\\r?\\n/).map((s) => s.trim()).filter(Boolean);
    postJson('/api/admin/' + encodeURIComponent(slug) + '/origins', 'POST', { origins });
  });
  document.getElementById('create-channel-form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    postJson('/api/admin/dialtone/channels', 'POST', {
      slug: fd.get('slug'),
      label: fd.get('label'),
      admin_email: fd.get('admin_email') || undefined,
    });
  });
  document.querySelectorAll('.assign-ch-admin-form').forEach((f) => {
    f.addEventListener('submit', (e) => {
      e.preventDefault();
      const ch = f.dataset.channel;
      const fd = new FormData(f);
      postJson('/api/admin/' + encodeURIComponent(ch) + '/members', 'POST', {
        email: fd.get('email'),
        role: 'admin',
      });
    });
  });
  document.getElementById('create-plugin-form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    postJson('/api/admin/dialtone/plugins', 'POST', {
      name: fd.get('name'),
      version: fd.get('version'),
      description: fd.get('description'),
      repo: fd.get('repo') || undefined,
      owner_email: fd.get('owner_email') || undefined,
    });
  });
  document.querySelectorAll('.rm-plugin-page').forEach((b) => {
    b.addEventListener('click', () => postJson('/api/admin/dialtone/plugins?name=' + encodeURIComponent(b.dataset.name), 'DELETE'));
  });
})();
</script>
${renderPlatformBottomBar(opts.channel.slug, opts.actorEmail)}
</body></html>`;
}

function renderDeploymentsHtml(opts: {
  main: { rev: number; message: string; author: string; created_at: string; git_sha?: string } | null;
  test: { rev: number; message: string; author: string; created_at: string; git_sha?: string } | null;
  revisions: Array<{ rev: number; message: string; author: string; git_sha?: string; created_at: string; file_count: number }>;
  actorEmail: string;
}): string {
  const rows = opts.revisions
    .map((r) => {
      const isActive = opts.main && opts.main.rev === r.rev;
      return `<tr>
        <td data-label="REV"><strong>rev ${r.rev}</strong> ${isActive ? '<span class="ok">[ACTIVE MAIN]</span>' : ""}</td>
        <td data-label="MESSAGE">${escapeHtml(r.message)}</td>
        <td data-label="GIT SHA"><code>${escapeHtml(r.git_sha || "-")}</code></td>
        <td data-label="AUTHOR">${escapeHtml(r.author)}</td>
        <td data-label="CREATED" class="muted">${escapeHtml(r.created_at)}</td>
        <td data-label="FILES">${r.file_count}</td>
        <td class="action-cell"><button class="rb-btn ${isActive ? "secondary" : ""}" data-rev="${r.rev}">${isActive ? "Active" : "Switch to rev " + r.rev}</button></td>
      </tr>`;
    })
    .join("");
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>Deployments | dialtone.earth</title>
<style>${PLATFORM_RESPONSIVE_CSS}</style></head><body>
<header>
  <div class="brand-bar"><strong>DIALTONE.EARTH // DEPLOYMENTS</strong> <span class="brand-meta">(${escapeHtml(opts.actorEmail)})</span></div>
  <nav><a class="link" href="/">Home</a><a class="link" href="/dialtone/admin">Admin</a><a class="link" href="/dialtone/code">Code</a><a class="link" href="/dialtone/logs">Logs</a><a class="link" href="https://test.dialtone.earth/">Test Workbench</a></nav>
</header>
<main>
  <section class="card">
    <div><strong>ACTIVE MAIN:</strong> ${opts.main ? `rev ${opts.main.rev} (${escapeHtml(opts.main.message)})` : "Worker static assets (no R2 lane promoted yet)"}</div>
    <div style="margin-top:6px"><strong>STAGED TEST:</strong> ${opts.test ? `test rev ${opts.test.rev} (${escapeHtml(opts.test.message)})` : "Matches MAIN"}</div>
    <div class="inline-form">
      <button id="promote-btn" type="button">Promote TEST -&gt; MAIN</button>
      <button id="discard-btn" class="secondary" type="button">Discard TEST Preview</button>
    </div>
  </section>
  <section class="card">
    <h2>REVISIONS (ROLLBACK / ROLL-FORWARD)</h2>
    <div class="table-wrap">
    <table class="mobile-cards">
      <thead><tr><th>REV</th><th>MESSAGE</th><th>GIT SHA</th><th>AUTHOR</th><th>CREATED</th><th>FILES</th><th>ACTION</th></tr></thead>
      <tbody>${rows || '<tr class="empty-row"><td colspan="7" class="muted empty-cell">No promoted revisions yet. Run <code>./dialtone-earth.sh push --test "msg"</code> then <code>./dialtone-earth.sh promote "msg"</code>.</td></tr>'}</tbody>
    </table>
    </div>
  </section>
</main>
<script>
(() => {
  const call = async (url, body) => {
    const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    if (r.ok) location.reload();
  };
  document.getElementById('promote-btn')?.addEventListener('click', () => call('/api/lanes/promote', { message: 'Promoted from /dialtone/deployments' }));
  document.getElementById('discard-btn')?.addEventListener('click', () => call('/api/lanes/promote', { discard: true }));
  document.querySelectorAll('.rb-btn').forEach((b) => b.addEventListener('click', () => call('/api/lanes/rollback', { rev: Number(b.dataset.rev) })));
})();
</script>
${renderPlatformBottomBar("dialtone", opts.actorEmail)}
</body></html>`;
}

function renderScopedLogsHtml(opts: {
  channel: string;
  actorEmail: string;
  checks: Array<{ check_id: string; status: string; duration_ms: number; test_id: string }>;
  singleLog?: { testId: string; text: string };
}): string {
  const chEnc = encodeURIComponent(opts.channel);
  const liveLogsSection = opts.singleLog
    ? ""
    : `<section class="card" id="live-logs-card">
  <h2>${escapeHtml(opts.channel.toUpperCase())} LIVE LOGS (LAZY-LOADED)</h2>
  <p class="muted">Installs, errors, and events across hosts, plugins, and users. Queries lazily in pages of 30.</p>
  <div style="display:flex;flex-wrap:wrap;gap:8px;margin:10px 0">
    <input id="log-q" type="search" placeholder="Search message, code, detail..." style="flex:1 1 200px;min-height:44px;padding:8px 10px;background:#111;color:#fff;border:1px solid #333;border-radius:8px;font-family:monospace">
    <select id="log-host" style="min-height:44px;padding:8px;background:#111;color:#fff;border:1px solid #333;border-radius:8px;font-family:monospace"><option value="">All Hosts</option></select>
    <select id="log-plugin" style="min-height:44px;padding:8px;background:#111;color:#fff;border:1px solid #333;border-radius:8px;font-family:monospace"><option value="">All Plugins</option></select>
    <select id="log-user" style="min-height:44px;padding:8px;background:#111;color:#fff;border:1px solid #333;border-radius:8px;font-family:monospace"><option value="">All Users</option></select>
    <select id="log-level" style="min-height:44px;padding:8px;background:#111;color:#fff;border:1px solid #333;border-radius:8px;font-family:monospace">
      <option value="">All Levels</option><option value="error">ERROR</option><option value="warn">WARN</option><option value="info">INFO</option><option value="debug">DEBUG</option>
    </select>
    <select id="log-kind" style="min-height:44px;padding:8px;background:#111;color:#fff;border:1px solid #333;border-radius:8px;font-family:monospace">
      <option value="">All Kinds</option><option value="install">INSTALL</option><option value="error">ERROR</option><option value="event">EVENT</option><option value="auth">AUTH</option><option value="plugin">PLUGIN</option><option value="video">VIDEO</option>
    </select>
    <select id="log-sort" style="min-height:44px;padding:8px;background:#111;color:#fff;border:1px solid #333;border-radius:8px;font-family:monospace">
      <option value="ts_desc">Newest First</option><option value="ts_asc">Oldest First</option><option value="level_desc">Severity</option><option value="host_asc">Host A-Z</option><option value="plugin_asc">Plugin A-Z</option><option value="user_asc">User A-Z</option>
    </select>
    <label style="display:inline-flex;align-items:center;gap:6px;min-height:44px;padding:0 10px;border:1px solid #333;border-radius:8px;font-size:12px"><input id="log-mesh" type="checkbox"> Include Mesh</label>
    <button id="log-refresh" type="button" class="btn" style="min-height:44px">Query</button>
  </div>
  <div id="log-meta" class="muted" style="font-size:12px;margin-bottom:8px">Loading...</div>
  <div class="table-wrap"><table class="mobile-cards"><thead><tr><th>TIME</th><th>LVL / KIND</th><th>HOST</th><th>PLUGIN</th><th>USER</th><th>MESSAGE</th></tr></thead><tbody id="log-tbody"><tr><td colspan="6" class="muted">Querying logs...</td></tr></tbody></table></div>
  <div style="margin-top:10px;display:flex;gap:8px;align-items:center">
    <button id="log-more" type="button" class="btn" style="min-height:44px;display:none">Load More</button>
  </div>
</section>
<script>
(function(){
  const apiBase = "/api/channels/${chEnc}/logs";
  const qEl = document.getElementById("log-q");
  const hostEl = document.getElementById("log-host");
  const pluginEl = document.getElementById("log-plugin");
  const userEl = document.getElementById("log-user");
  const levelEl = document.getElementById("log-level");
  const kindEl = document.getElementById("log-kind");
  const sortEl = document.getElementById("log-sort");
  const meshEl = document.getElementById("log-mesh");
  const metaEl = document.getElementById("log-meta");
  const tbody = document.getElementById("log-tbody");
  const moreBtn = document.getElementById("log-more");
  const refreshBtn = document.getElementById("log-refresh");
  let nextCursor = null;
  let loaded = [];
  function esc(s){return String(s||"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");}
  function syncSelect(el, label, values){
    const cur = el.value;
    el.innerHTML = '<option value="">' + label + '</option>' + (values||[]).map(v => '<option value="' + esc(v) + '">' + esc(v) + '</option>').join("");
    if (cur) el.value = cur;
  }
  function renderRows(){
    if (!loaded.length){
      tbody.innerHTML = '<tr class="empty-row"><td colspan="6" class="muted empty-cell">No matching logs.</td></tr>';
      return;
    }
    tbody.innerHTML = loaded.map(e => {
      const lvlColor = e.level === "error" ? "#ff6b6b" : (e.level === "warn" ? "#ffd166" : "#4ade80");
      const detail = e.detail ? '<div class="muted" style="font-size:11px;margin-top:2px">' + esc(e.detail) + '</div>' : '';
      const code = e.code ? '<code style="margin-right:6px">' + esc(e.code) + '</code>' : '';
      return '<tr>' +
        '<td data-label="TIME"><code>' + esc((e.ts||"").replace("T"," ").slice(0,19)) + '</code></td>' +
        '<td data-label="LVL / KIND"><strong style="color:' + lvlColor + '">' + esc((e.level||"info").toUpperCase()) + '</strong> <span class="muted">' + esc((e.kind||"event").toUpperCase()) + '</span></td>' +
        '<td data-label="HOST"><code>' + esc(e.host || e.source) + '</code></td>' +
        '<td data-label="PLUGIN"><code>' + esc(e.plugin || e.component) + '</code></td>' +
        '<td data-label="USER">' + esc(e.user || e.actor || "system") + '</td>' +
        '<td data-label="MESSAGE">' + code + esc(e.message) + detail + '</td>' +
      '</tr>';
    }).join("");
  }
  async function fetchPage(append){
    const p = new URLSearchParams();
    p.set("limit", "30");
    p.set("sort", sortEl.value || "ts_desc");
    p.set("include_facets", append ? "0" : "1");
    if (append && nextCursor) p.set("cursor", nextCursor);
    if (qEl.value.trim()) p.set("q", qEl.value.trim());
    if (hostEl.value) p.set("host", hostEl.value);
    if (pluginEl.value) p.set("plugin", pluginEl.value);
    if (userEl.value) p.set("user", userEl.value);
    if (levelEl.value) p.set("level", levelEl.value);
    if (kindEl.value) p.set("kind", kindEl.value);
    if (meshEl.checked) p.set("include_mesh", "1");
    metaEl.textContent = "Querying...";
    const r = await fetch(apiBase + "?" + p.toString(), { credentials: "same-origin" });
    if (!r.ok){ metaEl.textContent = "Query failed (HTTP " + r.status + ")"; return; }
    const d = await r.json();
    if (!append && d.facets){
      syncSelect(hostEl, "All Hosts", d.facets.hosts);
      syncSelect(pluginEl, "All Plugins", d.facets.plugins);
      syncSelect(userEl, "All Users", d.facets.users);
    }
    loaded = append ? loaded.concat(d.entries || []) : (d.entries || []);
    nextCursor = d.next_cursor || null;
    moreBtn.style.display = d.has_more ? "inline-block" : "none";
    metaEl.textContent = "Showing " + loaded.length + " of " + d.matched + " matched (" + d.total + " total in #${escapeHtml(opts.channel)})";
    renderRows();
  }
  [hostEl, pluginEl, userEl, levelEl, kindEl, sortEl, meshEl].forEach(el => el.addEventListener("change", () => fetchPage(false)));
  refreshBtn.addEventListener("click", () => fetchPage(false));
  moreBtn.addEventListener("click", () => fetchPage(true));
  let t = null;
  qEl.addEventListener("input", () => { clearTimeout(t); t = setTimeout(() => fetchPage(false), 250); });
  fetchPage(false);
})();
</script>`;

  const body = opts.singleLog
    ? `<section class="card"><h2>LOG // ${escapeHtml(opts.singleLog.testId)}</h2><p><a class="link" href="/${chEnc}/logs">All logs</a></p><pre>${escapeHtml(opts.singleLog.text)}</pre></section>`
    : `${liveLogsSection}<section class="card"><h2>${escapeHtml(opts.channel.toUpperCase())} TEST RUNS</h2><div class="table-wrap"><table class="mobile-cards"><thead><tr><th>STATUS</th><th>CHECK</th><th>DURATION</th><th>LOG</th></tr></thead><tbody>${
        opts.checks
          .map(
            (c) => `<tr><td data-label="STATUS">${escapeHtml(c.status.toUpperCase())}</td><td data-label="CHECK"><code>${escapeHtml(c.check_id)}</code></td><td data-label="DURATION">${c.duration_ms}ms</td><td data-label="LOG"><a class="link" href="/${chEnc}/logs/${encodeURIComponent(c.test_id)}"><code>${escapeHtml(c.test_id.slice(0, 12))}</code></a></td></tr>`,
          )
          .join("") || '<tr class="empty-row"><td colspan="4" class="muted empty-cell">No test logs stored in R2 yet.</td></tr>'
      }</tbody></table></div></section>`;
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>${escapeHtml(opts.channel)} Logs | dialtone.earth</title>
<style>${PLATFORM_RESPONSIVE_CSS}</style></head><body>
<header><div class="brand-bar"><strong>DIALTONE.EARTH // ${escapeHtml(opts.channel.toUpperCase())} LOGS</strong> <span class="brand-meta">(${escapeHtml(opts.actorEmail)})</span></div>
<nav><a class="link" href="/${chEnc}/admin">Admin</a><a class="link" href="/dialtone/code">Code</a><a class="link" href="/dialtone/deployments">Deployments</a></nav></header>
<main>${body}</main>
${renderPlatformBottomBar(opts.channel, opts.actorEmail)}
</body></html>`;
}

function parseOriginsForChannel(
  env: GatewayEnv,
  state: RbacState,
  channel: string,
): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  const add = (u: string) => {
    const clean = u.trim().replace(/\/+$/, "");
    if (clean && !seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
    }
  };
  for (const u of state.channels[channel]?.origins || []) {
    add(u);
  }
  if (env.MESH_ORIGINS_MAP) {
    try {
      const parsed = JSON.parse(env.MESH_ORIGINS_MAP) as Record<string, unknown>;
      const val = parsed[`${channel}.dialtone.earth`] ?? parsed[channel];
      const items = Array.isArray(val) ? val : typeof val === "string" ? [val] : [];
      for (const item of items) {
        if (typeof item === "string") add(item);
      }
    } catch {
      // ignore malformed JSON
    }
  }
  if (channel === "metal" && env.METAL_ORIGIN) {
    add(env.METAL_ORIGIN_URL || "http://127.0.0.1:8795");
  }
  return out;
}

const CHANNEL_MESH_ALLOWED_PATHS: Record<string, string> = {
  state: "/api/mesh",
  "full-state": "/api/state",
  details: "/api/details",
  plugins: "/api/plugins",
  "shell/sessions": "/api/shell/sessions",
  blobs: "/api/blob",
  processes: "/api/processes",
  probe: "/api/probe",
  net: "/api/net",
  links: "/api/links",
  tests: "/api/tests",
};

/** Tunnel/origin read for /api/channels/<ch>/mesh/* (failover across origins; VPC first for metal). */
async function fetchChannelOrigins(
  env: GatewayEnv,
  chSlug: string,
  origins: string[],
  upstreamPath: string,
  headers: Headers,
  fetchImpl: typeof fetch,
  securityHeaders: Record<string, string>,
): Promise<Response> {
  for (const origin of origins) {
    const attempts: Array<typeof fetch> = [];
    if (chSlug === "metal" && env.METAL_ORIGIN && origin === (env.METAL_ORIGIN_URL || "http://127.0.0.1:8795")) {
      attempts.push((input, init) => env.METAL_ORIGIN!.fetch(input, init));
    }
    attempts.push(fetchImpl);
    for (const fetcher of attempts) {
      try {
        const resp = await fetcher(`${origin}${upstreamPath}`, { method: "GET", headers });
        if (resp.ok) {
          const outHeaders = platformHeaders(
            securityHeaders,
            resp.headers.get("Content-Type") || "application/json; charset=utf-8",
          );
          if (upstreamPath === "/api/shell/sessions") {
            // Redact shell transcripts on the tunnel path too (same policy as DO snapshots).
            try {
              const parsed: unknown = await resp.json();
              return new Response(JSON.stringify(deepRedact(parsed)), { status: resp.status, headers: outHeaders });
            } catch {
              continue;
            }
          }
          return new Response(resp.body, { status: resp.status, headers: outHeaders });
        }
      } catch {
        // failover to next origin
      }
    }
  }
  return jsonResp({ error: `All origins for channel '${chSlug}' are unreachable` }, 502, securityHeaders);
}

export interface PlatformRouteArgs {
  request: Request;
  env: GatewayEnv;
  securityHeaders: Record<string, string>;
  deps: GatewayDeps;
  fetchImpl: typeof fetch;
  nowSec: number;
}

export async function handlePlatformRoute({
  request,
  env,
  securityHeaders,
  deps,
  fetchImpl,
  nowSec,
}: PlatformRouteArgs): Promise<Response | null> {
  const url = new URL(request.url);
  const host = url.hostname.toLowerCase();
  const path = url.pathname;
  const kv = env.DIALTONE_AUTH_TOKENS;
  const r2 = env.DIALTONE_REGISTRY;
  const nowIso = new Date(nowSec * 1000).toISOString();

  // --- 1. Public one-command PKCE bootstrap installers ---
  if (path === "/dialtone/code/install.sh" && (request.method === "GET" || request.method === "HEAD")) {
    return new Response(request.method === "HEAD" ? null : renderOneCommandBootstrapSh(url.origin), {
      status: 200,
      headers: platformHeaders(securityHeaders, "text/plain; charset=utf-8"),
    });
  }
  if (path === "/dialtone/code/install.ps1" && (request.method === "GET" || request.method === "HEAD")) {
    return new Response(request.method === "HEAD" ? null : renderOneCommandBootstrapPs1(url.origin), {
      status: 200,
      headers: platformHeaders(securityHeaders, "text/plain; charset=utf-8"),
    });
  }

  // --- 2. PKCE One-Click CLI Auth Flow ---
  if (path === "/api/cli/auth/start" && request.method === "POST") {
    if (!kv) {
      return jsonResp({ error: "DIALTONE_AUTH_TOKENS KV binding required" }, 503, securityHeaders);
    }
    let body: { email?: string; code_challenge?: string; device_name?: string; channel?: string };
    try {
      body = (await request.json()) as typeof body;
    } catch {
      return jsonResp({ error: "Invalid JSON body" }, 400, securityHeaders);
    }
    const email = normalizeEmail(String(body.email || ""));
    const challenge = String(body.code_challenge || "").trim();
    const deviceName = String(body.device_name || "cli-device").trim().slice(0, 64) || "cli-device";
    const channel = String(body.channel || SUPERUSER_CHANNEL).trim().toLowerCase();
    if (!isValidEmail(email) || challenge.length < 32) {
      return jsonResp({ error: "Valid email and PKCE code_challenge are required" }, 400, securityHeaders);
    }

    const state = randomTokenHex(16);
    const verifyCode = "DT-" + randomTokenHex(2).toUpperCase();
    const rbac = await loadRbacState(env);
    const allowed =
      isSiteSuperuser(env, rbac, email) ||
      canViewChannel(env, rbac, email, channel) ||
      Object.values(rbac.channels).some((ch) => Boolean(ch.members?.[email])) ||
      hasAnyRepoAccess(env, rbac, email);

    if (allowed) {
      await putPkceSession(kv, {
        state,
        email,
        code_challenge: challenge,
        verify_code: verifyCode,
        device_name: deviceName,
        channel,
        status: "pending",
        created_at: nowIso,
      });
      await kv.put(`${CLI_PENDING_ITEM_PREFIX}${email}:${state}`, "1", { expirationTtl: 600 });
      const pendKey = `${CLI_PENDING_INDEX_PREFIX}${email}`;
      const existingPendRaw = await kv.get(pendKey);
      const existingPend: string[] = existingPendRaw ? ((JSON.parse(existingPendRaw) as string[]) || []) : [];
      await kv.put(pendKey, JSON.stringify([state, ...existingPend.filter((s) => s !== state)].slice(0, 20)), {
        expirationTtl: 600,
      });

      const pushRes = await sendApprovalPushToEmails({
        env,
        emails: [email],
        payload: {
          kind: "cli_login",
          title: `Approve CLI Sign-In (${verifyCode})`,
          subtitle: `${deviceName} on ${host}`,
          body: `Tap Approve to sign in ${email} on ${deviceName}.`,
          badge: 1,
          state,
          verify_code: verifyCode,
          node_name: deviceName,
          channel,
        },
        fetchImpl,
        nowSec,
      });

      if (!(pushRes.delivered > 0 && pushRes.prefer_app_only)) {
        const verifyUrl = `${url.origin}/auth/cli-verify?state=${encodeURIComponent(state)}`;
        const deliveryMap = parseDeliveryMap(env.MAGIC_LINK_DELIVERY_MAP);
        const deliverTo = deliveryMap[email] || email;
        const fromAddr = (env.MAGIC_LINK_FROM || `login@${host}`).trim();
        await sendPlatformEmail(env, deps, {
          from: { email: fromAddr, name: "dialtone.earth CLI" },
          to: deliverTo,
          subject: `Sign in CLI (${verifyCode}) on ${host}`,
          text: `Confirm CLI sign-in for ${email} on device ${deviceName}.\n\nVerification code: ${verifyCode}\n\nApprove in the Dialtone iOS app OR click: ${verifyUrl}\n`,
          html: `<p>Confirm CLI sign-in for <strong>${escapeHtml(email)}</strong> on device <code>${escapeHtml(deviceName)}</code>.</p><p>Verification code: <strong>${escapeHtml(verifyCode)}</strong></p><p><a href="${escapeHtml(verifyUrl)}">Confirm &amp; Sign In CLI</a></p>`,
        });
      }
    }
    // Never reveal allowlist membership on unknown emails.
    return jsonResp({ ok: true, state, verify_code: verifyCode, expires_in_sec: 600 }, 200, securityHeaders);
  }

  if (path === "/api/cli/auth/decide" && request.method === "POST") {
    if (!kv) {
      return jsonResp({ error: "DIALTONE_AUTH_TOKENS KV binding required" }, 503, securityHeaders);
    }
    const rbac = await loadRbacState(env);
    const ident = await resolvePlatformIdentity(request, env, host, rbac, nowSec);
    if (!ident.authenticated) {
      return jsonResp({ error: "Sign-in or Bearer CLI/iOS token required" }, 401, securityHeaders);
    }
    const body = (await request.json().catch(() => ({}))) as { state?: string; decision?: string };
    const stateParam = String(body.state || "").trim();
    const decision = String(body.decision || "").trim().toLowerCase();
    if (!stateParam || (decision !== "approve" && decision !== "deny")) {
      return jsonResp({ error: "state and decision ('approve' | 'deny') are required" }, 400, securityHeaders);
    }
    const rec = await getPkceSession(kv, stateParam);
    if (!rec) {
      return jsonResp({ error: "CLI sign-in request not found or expired" }, 404, securityHeaders);
    }
    if (normalizeEmail(rec.email) !== ident.email && !ident.isSuperuser) {
      return jsonResp({ error: "Forbidden: cannot decide CLI sign-in for another account" }, 403, securityHeaders);
    }
    await kv.delete(`${CLI_PENDING_ITEM_PREFIX}${normalizeEmail(rec.email)}:${stateParam}`);
    const pendKey = `${CLI_PENDING_INDEX_PREFIX}${normalizeEmail(rec.email)}`;
    const existingPendRaw = await kv.get(pendKey);
    if (existingPendRaw) {
      const next = (JSON.parse(existingPendRaw) as string[]).filter((s) => s !== stateParam);
      await kv.put(pendKey, JSON.stringify(next), { expirationTtl: 600 });
    }
    if (decision === "deny") {
      await deletePkceSession(kv, stateParam);
      return jsonResp({ ok: true, state: stateParam, status: "denied" }, 200, securityHeaders);
    }
    rec.status = "approved";
    rec.approved_at = nowIso;
    await putPkceSession(kv, rec);
    return jsonResp(
      { ok: true, state: stateParam, status: "approved", email: rec.email, device_name: rec.device_name },
      200,
      securityHeaders,
    );
  }

  if (path === "/api/admin/ios/pair-link" && request.method === "POST") {
    if (!kv) {
      return jsonResp({ error: "DIALTONE_AUTH_TOKENS KV binding required" }, 503, securityHeaders);
    }
    const rbac = await loadRbacState(env);
    const ident = await resolvePlatformIdentity(request, env, host, rbac, nowSec);
    if (!ident.authenticated) {
      return jsonResp({ error: "Sign-in required" }, 401, securityHeaders);
    }
    const body = (await request.json().catch(() => ({}))) as { device_name?: string; channel?: string };
    const deviceName = String(body.device_name || "ios-approver").trim().slice(0, 64) || "ios-approver";
    const channel = String(body.channel || SUPERUSER_CHANNEL).trim().toLowerCase();
    const { token, device } = await mintCliDeviceToken(env, {
      email: ident.email,
      deviceName,
      channel: isValidChannelSlug(channel) ? channel : SUPERUSER_CHANNEL,
      nowIso,
    });
    const pairUrl =
      `dialtone://pair?host=${encodeURIComponent(url.origin)}` +
      `&email=${encodeURIComponent(ident.email)}` +
      `&token=${encodeURIComponent(token)}`;
    return jsonResp(
      {
        ok: true,
        device_id: device.device_id,
        email: ident.email,
        pair_url: pairUrl,
        token,
      },
      200,
      securityHeaders,
    );
  }

  if (path === "/api/admin/email" && request.method === "POST") {
    const rbac = await loadRbacState(env);
    const ident = await resolvePlatformIdentity(request, env, host, rbac, nowSec);
    if (!ident.authenticated) {
      return jsonResp({ error: "Sign-in required" }, 401, securityHeaders);
    }
    if (!ident.isSuperuser) {
      return jsonResp({ error: "Superuser access required" }, 403, securityHeaders);
    }
    const body = (await request.json().catch(() => ({}))) as {
      to?: string;
      subject?: string;
      text?: string;
      html?: string;
    };
    const to = normalizeEmail(String(body.to || ""));
    const subject = String(body.subject || "").trim().slice(0, 200);
    const text = String(body.text || "").trim().slice(0, 32000);
    const html = typeof body.html === "string" && body.html.trim() ? body.html.trim().slice(0, 64000) : undefined;
    if (!isValidEmail(to)) {
      return jsonResp({ ok: false, error: "Valid recipient 'to' email is required" }, 400, securityHeaders);
    }
    if (!subject || !text) {
      return jsonResp({ ok: false, error: "'subject' and 'text' are required" }, 400, securityHeaders);
    }
    const from = (env.MAGIC_LINK_FROM || "login@dialtone.earth").trim();
    const sent = await sendPlatformEmail(env, deps, {
      from,
      to,
      subject,
      text,
      html,
    });
    if (!sent) {
      return jsonResp({ ok: false, error: "SEND_EMAIL binding not configured" }, 503, securityHeaders);
    }
    return jsonResp({ ok: true, sent: true, to, subject, by: ident.email }, 200, securityHeaders);
  }

  if (path === "/auth/cli-verify") {
    if (request.method === "GET" || request.method === "HEAD") {
      const stateParam = (url.searchParams.get("state") || "").trim();
      const rec = await getPkceSession(kv, stateParam);
      if (!rec) {
        return htmlResp(renderCliVerifyPage({ valid: false }), 400, securityHeaders);
      }
      return htmlResp(
        renderCliVerifyPage({
          valid: true,
          done: rec.status === "approved",
          email: rec.email,
          deviceName: rec.device_name,
          verifyCode: rec.verify_code,
          state: rec.state,
        }),
        200,
        securityHeaders,
      );
    }
    if (request.method === "POST") {
      if (!kv) {
        return jsonResp({ error: "KV binding required" }, 503, securityHeaders);
      }
      let stateParam = "";
      const ct = (request.headers.get("Content-Type") || "").toLowerCase();
      if (ct.includes("application/json")) {
        const parsed = (await request.json().catch(() => ({}))) as { state?: string };
        stateParam = String(parsed.state || "").trim();
      } else {
        const form = new URLSearchParams(await request.text());
        stateParam = (form.get("state") || "").trim();
      }
      const rec = await getPkceSession(kv, stateParam);
      if (!rec) {
        return htmlResp(renderCliVerifyPage({ valid: false }), 400, securityHeaders);
      }
      rec.status = "approved";
      rec.approved_at = nowIso;
      await putPkceSession(kv, rec);
      if ((request.headers.get("Accept") || "").includes("application/json")) {
        return jsonResp({ ok: true, status: "approved", email: rec.email }, 200, securityHeaders);
      }
      return htmlResp(
        renderCliVerifyPage({
          valid: true,
          done: true,
          email: rec.email,
          deviceName: rec.device_name,
        }),
        200,
        securityHeaders,
      );
    }
  }

  if (path === "/api/cli/auth/poll" && request.method === "POST") {
    if (!kv) {
      return jsonResp({ error: "KV binding required" }, 503, securityHeaders);
    }
    let body: { state?: string; code_verifier?: string };
    try {
      body = (await request.json()) as typeof body;
    } catch {
      return jsonResp({ error: "Invalid JSON body" }, 400, securityHeaders);
    }
    const stateParam = String(body.state || "").trim();
    const verifier = String(body.code_verifier || "").trim();
    const rec = await getPkceSession(kv, stateParam);
    if (!rec) {
      return jsonResp({ status: "expired" }, 404, securityHeaders);
    }
    const computedChallenge = await sha256Base64Url(verifier);
    if (computedChallenge !== rec.code_challenge) {
      return jsonResp({ error: "Invalid PKCE code_verifier" }, 401, securityHeaders);
    }
    if (rec.status !== "approved") {
      return jsonResp({ status: "pending" }, 200, securityHeaders);
    }
    await deletePkceSession(kv, stateParam);
    const { token, device } = await mintCliDeviceToken(env, {
      email: rec.email,
      deviceName: rec.device_name,
      channel: rec.channel,
      nowIso,
    });
    const rbac = await loadRbacState(env);
    return jsonResp(
      {
        status: "approved",
        token,
        email: device.email,
        device_id: device.device_id,
        is_superuser: isSiteSuperuser(env, rbac, device.email),
        test_access: hasTestWorkbenchAccess(env, rbac, device.email),
        channels: listUserChannels(env, rbac, device.email),
        repos: listUserRepos(env, rbac, device.email),
      },
      200,
      securityHeaders,
    );
  }

  if (path === "/api/cli/auth/whoami" && request.method === "GET") {
    const rbac = await loadRbacState(env);
    const ident = await resolvePlatformIdentity(request, env, host, rbac, nowSec);
    if (!ident.authenticated) {
      return jsonResp({ authenticated: false, error: "Sign-in required" }, 401, securityHeaders);
    }
    return jsonResp(
      {
        authenticated: true,
        email: ident.email,
        via: ident.via,
        device_id: ident.deviceId,
        is_superuser: ident.isSuperuser,
        can_edit: ident.canEdit,
        test_access: ident.testAccess,
        channels: ident.channels,
        repos: listUserRepos(env, rbac, ident.email),
      },
      200,
      securityHeaders,
    );
  }

  if (path === "/api/cli/auth/logout" && request.method === "POST") {
    const auth = (request.headers.get("Authorization") ?? "").trim();
    if (!auth.toLowerCase().startsWith("bearer ")) {
      return jsonResp({ error: "Bearer CLI token required" }, 401, securityHeaders);
    }
    const revoked = await revokeCliDeviceByToken(env, auth.slice(7).trim());
    return jsonResp({ ok: true, revoked }, 200, securityHeaders);
  }

  // --- 3. TEST / MAIN Lane APIs (/api/lanes/*) ---
  if (path.startsWith("/api/lanes/")) {
    const rbac = await loadRbacState(env);
    const ident = await resolvePlatformIdentity(request, env, host, rbac, nowSec);
    if (!ident.authenticated) {
      return jsonResp({ error: "Sign-in required" }, 401, securityHeaders);
    }
    if (!ident.canEdit) {
      return jsonResp(
        { error: "Forbidden: editor or site superuser role in /dialtone/admin required" },
        403,
        securityHeaders,
      );
    }
    return handleLanesApi(request, env, ident.email, securityHeaders, nowSec);
  }

  // --- 3b. Platform RBAC APIs (/api/platform/rbac/whoami, /api/admin/platform-rbac) ---
  if (path === "/api/platform/rbac/whoami" && request.method === "GET") {
    const rbac = await loadRbacState(env);
    const ident = await resolvePlatformIdentity(request, env, host, rbac, nowSec);
    if (!ident.authenticated) {
      return jsonResp({ ok: false, error: "Sign-in required" }, 401, securityHeaders);
    }
    const effective = getEffectivePlatformGrant(env, rbac, ident.email);
    return jsonResp(
      {
        ok: true,
        ...effective,
        repos: listUserRepos(env, rbac, ident.email),
        channels: listUserChannels(env, rbac, ident.email),
      },
      200,
      securityHeaders,
    );
  }

  if (path === "/api/admin/platform-rbac" || path.startsWith("/api/admin/platform-rbac/")) {
    const rbac = await loadRbacState(env);
    const ident = await resolvePlatformIdentity(request, env, host, rbac, nowSec);
    if (!ident.authenticated) {
      return jsonResp({ ok: false, error: "Sign-in required" }, 401, securityHeaders);
    }
    if (!ident.isSuperuser) {
      return jsonResp({ ok: false, error: "Forbidden: site superuser required for platform RBAC" }, 403, securityHeaders);
    }
    if (request.method === "GET") {
      const grants = Object.values(rbac.platform_grants || {}).sort((a, b) => a.email.localeCompare(b.email));
      return jsonResp(
        {
          ok: true,
          scope_keys: PLATFORM_SCOPE_KEYS,
          code_levels: ["none", "read", "write", "promote"],
          deploy_levels: ["none", "build_verify", "deploy_staging", "deploy_prod"],
          grants,
        },
        200,
        securityHeaders,
      );
    }
    if (request.method === "POST") {
      const body = (await request.json().catch(() => ({}))) as {
        email?: string;
        scopes?: Record<string, string>;
        plugin_publish?: string;
        fleet_deploy?: string;
        note?: string;
      };
      const targetEmail = normalizeEmail(String(body.email || ""));
      if (!isValidEmail(targetEmail)) {
        return jsonResp({ ok: false, error: "Valid email is required" }, 400, securityHeaders);
      }
      const scopesIn: Partial<Record<PlatformScopeKey, PlatformCodeLevel>> = {};
      if (body.scopes && typeof body.scopes === "object") {
        for (const key of PLATFORM_SCOPE_KEYS) {
          if (body.scopes[key] !== undefined) {
            const lvl = String(body.scopes[key]).trim().toLowerCase();
            if (!isValidPlatformCodeLevel(lvl)) {
              return jsonResp({ ok: false, error: `Invalid level for ${key}: ${lvl}` }, 400, securityHeaders);
            }
            scopesIn[key] = lvl;
          }
        }
      }
      let pluginPublish: PlatformDeployLevel | undefined;
      if (body.plugin_publish !== undefined) {
        const lvl = String(body.plugin_publish).trim().toLowerCase();
        if (!isValidPlatformDeployLevel(lvl)) {
          return jsonResp({ ok: false, error: `Invalid plugin_publish level: ${lvl}` }, 400, securityHeaders);
        }
        pluginPublish = lvl;
      }
      let fleetDeploy: PlatformDeployLevel | undefined;
      if (body.fleet_deploy !== undefined) {
        const lvl = String(body.fleet_deploy).trim().toLowerCase();
        if (!isValidPlatformDeployLevel(lvl)) {
          return jsonResp({ ok: false, error: `Invalid fleet_deploy level: ${lvl}` }, 400, securityHeaders);
        }
        fleetDeploy = lvl;
      }
      const grant = upsertPlatformGrantInState(rbac, ident.email, {
        email: targetEmail,
        scopes: scopesIn,
        plugin_publish: pluginPublish,
        fleet_deploy: fleetDeploy,
        note: typeof body.note === "string" ? body.note : undefined,
      });
      await saveRbacState(env, rbac);
      return jsonResp(
        {
          ok: true,
          grant,
          effective_repos: listUserRepos(env, rbac, targetEmail),
        },
        200,
        securityHeaders,
      );
    }
    if (request.method === "DELETE") {
      const suffix = path.startsWith("/api/admin/platform-rbac/")
        ? decodeURIComponent(path.slice("/api/admin/platform-rbac/".length))
        : "";
      const targetEmail = normalizeEmail(suffix || url.searchParams.get("email") || "");
      if (!isValidEmail(targetEmail)) {
        return jsonResp({ ok: false, error: "Valid email is required" }, 400, securityHeaders);
      }
      const revoked = revokePlatformGrantInState(rbac, targetEmail);
      if (revoked) {
        await saveRbacState(env, rbac);
      }
      return jsonResp({ ok: true, email: targetEmail, revoked }, 200, securityHeaders);
    }
    return jsonResp({ ok: false, error: "Method not allowed" }, 405, securityHeaders);
  }

  // --- 4. Admin APIs (/api/admin/<channel>/*) ---
  const adminApiMatch = /^\/api\/admin\/([a-z0-9][a-z0-9-]{0,31})\/(members|origins|devices|channels|repos)$/.exec(path);
  if (adminApiMatch) {
    const targetSlug = adminApiMatch[1];
    const resource = adminApiMatch[2];
    const rbac = await loadRbacState(env);
    const ident = await resolvePlatformIdentity(request, env, host, rbac, nowSec);
    if (!ident.authenticated) {
      return jsonResp({ error: "Sign-in required" }, 401, securityHeaders);
    }

    if (resource === "repos") {
      if (targetSlug !== SUPERUSER_CHANNEL) {
        return jsonResp({ error: "Repository permissions are managed via /api/admin/dialtone/repos" }, 400, securityHeaders);
      }
      const repoMap = rbac.repos || {};
      const flattenPerms = (): RepoPermission[] => {
        const out: RepoPermission[] = [];
        for (const [repoSlug, members] of Object.entries(repoMap)) {
          for (const perm of Object.values(members || {})) {
            out.push({ ...perm, repo: repoSlug });
          }
        }
        return out.sort((a, b) => a.email.localeCompare(b.email) || a.repo.localeCompare(b.repo));
      };

      if (request.method === "GET") {
        if (!ident.isSuperuser && !Object.keys(repoMap).some((r) => canAdminRepo(env, rbac, ident.email, r))) {
          return jsonResp({ error: "Forbidden: site superuser or repository admin required" }, 403, securityHeaders);
        }
        const [hostedRepos, hostedPlugins] = await Promise.all([
          listHostedCodeRepos(kv),
          listHostedPluginNames(kv),
        ]);
        const allPerms = flattenPerms();
        const visiblePerms = ident.isSuperuser
          ? allPerms
          : allPerms.filter((p) => canAdminRepo(env, rbac, ident.email, p.repo));
        const visibleRepos = ident.isSuperuser
          ? hostedRepos
          : hostedRepos.filter((r) => canAdminRepo(env, rbac, ident.email, r.name));
        return jsonResp(
          {
            repos: visibleRepos.map((r) => ({
              name: r.name,
              default_branch: r.default_branch,
              head_sha: r.head_sha,
              head_subject: r.head_subject,
              updated_at: r.updated_at,
              tags: r.tags,
            })),
            plugins: hostedPlugins,
            permissions: visiblePerms,
          },
          200,
          securityHeaders,
        );
      }

      if (request.method === "POST") {
        const body = (await request.json().catch(() => ({}))) as {
          email?: string;
          repo?: string;
          repos?: string[];
          role?: string;
          send_invite?: boolean;
        };
        const memberEmail = normalizeEmail(String(body.email || ""));
        const role = String(body.role || "write").trim().toLowerCase();
        const rawRepos = Array.isArray(body.repos)
          ? body.repos
          : body.repo
            ? [body.repo]
            : [];
        const targets = Array.from(
          new Set(rawRepos.map((r) => normalizeRepoTarget(String(r || ""))).filter(Boolean)),
        );
        if (!isValidEmail(memberEmail) || !isValidRepoRole(role) || targets.length === 0) {
          return jsonResp(
            { error: "Valid email, role (read|write|admin), and at least one repo/plugin slug are required" },
            400,
            securityHeaders,
          );
        }
        for (const t of targets) {
          if (!isValidRepoPermissionTarget(t)) {
            return jsonResp({ error: `Invalid repository/plugin target: ${t}` }, 400, securityHeaders);
          }
          if (!ident.isSuperuser && (t === "*" || !canAdminRepo(env, rbac, ident.email, t))) {
            return jsonResp(
              { error: `Forbidden: admin permission on '${t}' or site superuser required` },
              403,
              securityHeaders,
            );
          }
        }
        rbac.repos = rbac.repos || {};
        const sendInvite = body.send_invite !== false;
        const granted: RepoPermission[] = [];
        for (const t of targets) {
          rbac.repos[t] = rbac.repos[t] || {};
          const rec: RepoPermission = {
            email: memberEmail,
            repo: t,
            role: role as RepoRole,
            added_by: ident.email,
            updated_at: nowIso,
            ...(sendInvite ? { invited_at: nowIso } : {}),
          };
          rbac.repos[t][memberEmail] = rec;
          granted.push(rec);
        }
        await saveRbacState(env, rbac);

        let inviteSent = false;
        if (sendInvite) {
          const deliveryMap = parseDeliveryMap(env.MAGIC_LINK_DELIVERY_MAP);
          const deliverTo = deliveryMap[memberEmail] || memberEmail;
          const fromAddr = (env.MAGIC_LINK_FROM || `login@${host}`).trim();
          const repoLabel = targets.map((t) => (t === "*" ? "all dialtone.earth repos & plugins" : t)).join(", ");
          const firstRepo = targets.find((t) => t !== "*") || "dialtone";
          const codePortalUrl = `${url.origin}/dialtone/code`;
          const pushHint =
            role === "write" || role === "admin"
              ? `\n  dialtone-earth code push --repo ${firstRepo} --url ${url.origin}`
              : "";
          inviteSent = await sendPlatformEmail(env, deps, {
            from: { email: fromAddr, name: "dialtone.earth" },
            to: deliverTo,
            subject: `You were invited to ${repoLabel} on ${host} (${role})`,
            text:
              `${ident.email} granted ${memberEmail} '${role}' access to ${repoLabel} on ${host} (zero GitHub required).\n\n` +
              `1. Open the code portal in your browser (sign in with your email): ${codePortalUrl}\n` +
              `2. Or sign in and work from your CLI:\n` +
              `  dialtone-earth auth login ${memberEmail}\n` +
              `  dialtone-earth code clone --repo ${firstRepo} --url ${url.origin}${pushHint}\n`,
            html:
              `<p><strong>${escapeHtml(ident.email)}</strong> granted <strong>${escapeHtml(memberEmail)}</strong> ` +
              `<code>${escapeHtml(role.toUpperCase())}</code> access to <code>${escapeHtml(repoLabel)}</code> on <strong>${escapeHtml(host)}</strong>.</p>` +
              `<p><a href="${escapeHtml(codePortalUrl)}">Open Hosted Code Portal (${escapeHtml(codePortalUrl)})</a></p>` +
              `<pre>dialtone-earth auth login ${escapeHtml(memberEmail)}\ndialtone-earth code clone --repo ${escapeHtml(firstRepo)} --url ${escapeHtml(url.origin)}${escapeHtml(pushHint)}</pre>`,
          });
        }
        return jsonResp(
          { ok: true, email: memberEmail, role, repos: targets, permissions: granted, invite_sent: inviteSent },
          200,
          securityHeaders,
        );
      }

      if (request.method === "DELETE") {
        const memberEmail = normalizeEmail(url.searchParams.get("email") || "");
        const repoParam = normalizeRepoTarget(url.searchParams.get("repo") || "");
        if (!isValidEmail(memberEmail)) {
          return jsonResp({ error: "Valid email query param required" }, 400, securityHeaders);
        }
        rbac.repos = rbac.repos || {};
        const removed: string[] = [];
        if (repoParam && repoParam !== "all") {
          if (!ident.isSuperuser && !canAdminRepo(env, rbac, ident.email, repoParam)) {
            return jsonResp(
              { error: `Forbidden: admin permission on '${repoParam}' or site superuser required` },
              403,
              securityHeaders,
            );
          }
          if (rbac.repos[repoParam]?.[memberEmail]) {
            delete rbac.repos[repoParam][memberEmail];
            if (Object.keys(rbac.repos[repoParam]).length === 0) {
              delete rbac.repos[repoParam];
            }
            removed.push(repoParam);
          }
        } else {
          if (!ident.isSuperuser) {
            return jsonResp({ error: "Forbidden: site superuser required to revoke all repos" }, 403, securityHeaders);
          }
          for (const repoSlug of Object.keys(rbac.repos)) {
            if (rbac.repos[repoSlug]?.[memberEmail]) {
              delete rbac.repos[repoSlug][memberEmail];
              if (Object.keys(rbac.repos[repoSlug]).length === 0) {
                delete rbac.repos[repoSlug];
              }
              removed.push(repoSlug);
            }
          }
        }
        await saveRbacState(env, rbac);
        return jsonResp({ ok: true, email: memberEmail, removed }, 200, securityHeaders);
      }
    }

    if (!canAdminChannel(env, rbac, ident.email, targetSlug)) {
      return jsonResp(
        { error: `Forbidden: admin role in /${targetSlug}/admin or /dialtone/admin superuser required` },
        403,
        securityHeaders,
      );
    }

    if (resource === "channels") {
      if (targetSlug !== SUPERUSER_CHANNEL || !ident.isSuperuser) {
        return jsonResp({ error: "Forbidden: site superuser required" }, 403, securityHeaders);
      }
      if (request.method === "GET") {
        return jsonResp({ channels: Object.values(rbac.channels) }, 200, securityHeaders);
      }
      if (request.method === "POST") {
        const body = (await request.json().catch(() => ({}))) as {
          slug?: string;
          label?: string;
          admin_email?: string;
        };
        const newSlug = String(body.slug || "").trim().toLowerCase();
        if (!isValidChannelSlug(newSlug)) {
          return jsonResp({ error: `Invalid or reserved channel slug: ${newSlug}` }, 400, securityHeaders);
        }
        const rawAdminEmail = String(body.admin_email || "").trim();
        const adminEmail = rawAdminEmail ? normalizeEmail(rawAdminEmail) : "";
        if (rawAdminEmail && !isValidEmail(adminEmail)) {
          return jsonResp({ error: `Invalid channel admin email: ${rawAdminEmail}` }, 400, securityHeaders);
        }
        const primaryOwner = getOwnerEmail(env);
        let changed = false;
        if (!rbac.channels[newSlug]) {
          rbac.channels[newSlug] = {
            slug: newSlug,
            label: String(body.label || `${newSlug} channel`).trim().slice(0, 80),
            members: {
              [primaryOwner]: {
                email: primaryOwner,
                role: "admin",
                added_by: "system",
                updated_at: nowIso,
              },
              [ident.email]: {
                email: ident.email,
                role: "admin",
                added_by: ident.email,
                updated_at: nowIso,
              },
            },
            updated_at: nowIso,
          };
          changed = true;
        } else {
          if (body.label && String(body.label).trim()) {
            rbac.channels[newSlug].label = String(body.label).trim().slice(0, 80);
            rbac.channels[newSlug].updated_at = nowIso;
            changed = true;
          }
          if (rbac.channels[newSlug].members[primaryOwner]?.role !== "admin") {
            rbac.channels[newSlug].members[primaryOwner] = {
              email: primaryOwner,
              role: "admin",
              added_by: "system",
              updated_at: nowIso,
            };
            rbac.channels[newSlug].updated_at = nowIso;
            changed = true;
          }
        }
        if (adminEmail) {
          rbac.channels[newSlug].members[adminEmail] = {
            email: adminEmail,
            role: "admin",
            added_by: ident.email,
            updated_at: nowIso,
          };
          rbac.channels[newSlug].updated_at = nowIso;
          changed = true;
        }
        if (changed) {
          await saveRbacState(env, rbac);
        }
        return jsonResp({ ok: true, channel: rbac.channels[newSlug] }, 200, securityHeaders);
      }
    }

    const ch = rbac.channels[targetSlug];
    if (!ch) {
      return jsonResp({ error: `Channel ${targetSlug} not found` }, 404, securityHeaders);
    }

    if (resource === "members") {
      if (request.method === "GET") {
        return jsonResp({ channel: targetSlug, members: Object.values(ch.members || {}) }, 200, securityHeaders);
      }
      if (request.method === "POST") {
        const body = (await request.json().catch(() => ({}))) as {
          email?: string;
          role?: string;
          test_access?: boolean;
        };
        const memberEmail = normalizeEmail(String(body.email || ""));
        const role = String(body.role || "viewer").trim().toLowerCase();
        if (!isValidEmail(memberEmail) || !isValidRole(role)) {
          return jsonResp({ error: "Valid email and role (admin|editor|viewer) required" }, 400, securityHeaders);
        }
        if (memberEmail === getOwnerEmail(env) && role !== "admin") {
          return jsonResp(
            { error: `Cannot demote primary superuser ${getOwnerEmail(env)} on /${targetSlug}` },
            400,
            securityHeaders,
          );
        }
        ch.members[memberEmail] = {
          email: memberEmail,
          role: role as RbacRole,
          ...(targetSlug === SUPERUSER_CHANNEL ? { test_access: Boolean(body.test_access) } : {}),
          added_by: ident.email,
          updated_at: nowIso,
        };
        ch.updated_at = nowIso;
        await saveRbacState(env, rbac);
        return jsonResp({ ok: true, member: ch.members[memberEmail] }, 200, securityHeaders);
      }
      if (request.method === "DELETE") {
        const memberEmail = normalizeEmail(url.searchParams.get("email") || "");
        if (!memberEmail) {
          return jsonResp({ error: "email query param required" }, 400, securityHeaders);
        }
        if (memberEmail === getOwnerEmail(env)) {
          return jsonResp(
            { error: `Cannot remove primary superuser ${getOwnerEmail(env)} from /${targetSlug}` },
            400,
            securityHeaders,
          );
        }
        delete ch.members[memberEmail];
        ch.updated_at = nowIso;
        await saveRbacState(env, rbac);
        return jsonResp({ ok: true, removed: memberEmail }, 200, securityHeaders);
      }
    }

    if (resource === "origins" && request.method === "POST") {
      const body = (await request.json().catch(() => ({}))) as { origins?: string[] };
      const origins = Array.isArray(body.origins)
        ? body.origins
            .map((x) => String(x || "").trim().replace(/\/+$/, ""))
            .filter((x) => x.startsWith("https://") || x.startsWith("http://127.0.0.1:"))
        : [];
      ch.origins = Array.from(new Set(origins));
      ch.updated_at = nowIso;
      await saveRbacState(env, rbac);
      return jsonResp({ ok: true, channel: targetSlug, origins: ch.origins }, 200, securityHeaders);
    }

    if (resource === "devices") {
      const allDevices = await loadCliDevices(kv);
      const visible =
        targetSlug === SUPERUSER_CHANNEL
          ? allDevices
          : allDevices.filter((d) => d.channel === targetSlug || Boolean(ch.members?.[d.email]));
      if (request.method === "GET") {
        return jsonResp(
          {
            devices: visible.map(({ token_hash: _ignored, ...rest }) => rest),
          },
          200,
          securityHeaders,
        );
      }
      if (request.method === "DELETE") {
        const devId = (url.searchParams.get("device_id") || "").trim();
        if (!devId || !visible.some((d) => d.device_id === devId)) {
          return jsonResp({ error: "Device not found in this scope" }, 404, securityHeaders);
        }
        const ok = await revokeCliDeviceById(env, devId);
        return jsonResp({ ok, device_id: devId }, 200, securityHeaders);
      }
    }
  }

  // --- 4b. Channel Capability-to-Host Pointer Directory (/api/channels/<channel>/capabilities) ---
  const chCapMatch = /^\/api\/channels\/([a-z0-9][a-z0-9-]{0,31})\/capabilities$/.exec(path);
  if (chCapMatch) {
    const chSlug = chCapMatch[1];
    const rbac = await loadRbacState(env);
    const ident = await resolvePlatformIdentity(request, env, host, rbac, nowSec);
    if (!ident.authenticated) {
      return jsonResp({ error: "Sign-in required" }, 401, securityHeaders);
    }
    const kv = env.DIALTONE_AUTH_TOKENS;
    const kvKey = `channel:capabilities:v1:${chSlug}`;
    type StoredOffer = {
      capability: string;
      plugin?: string;
      endpoint?: string;
      summary?: string;
      max_jobs?: number;
      priority?: number;
      metadata?: Record<string, string>;
    };
    type StoredHostCaps = {
      node: string;
      os: string;
      arch: string;
      cpu_cores?: number;
      toolchains?: Record<string, string>;
      offers: StoredOffer[];
      updated_at_unix: number;
      registered_by: string;
    };
    const loadHosts = async (): Promise<Record<string, StoredHostCaps>> => {
      if (!kv) return {};
      const raw = await kv.get(kvKey);
      if (!raw) return {};
      try {
        const parsed = JSON.parse(raw) as Record<string, StoredHostCaps>;
        return parsed && typeof parsed === "object" ? parsed : {};
      } catch {
        return {};
      }
    };
    const buildDir = (hostsMap: Record<string, StoredHostCaps>, filterCap: string) => {
      const dir: Record<string, Array<Record<string, unknown>>> = {};
      for (const h of Object.values(hostsMap)) {
        for (const o of h.offers || []) {
          const cap = String(o.capability || "").trim().toLowerCase();
          if (!cap) continue;
          if (filterCap && cap !== filterCap && !cap.startsWith(`${filterCap}:`)) continue;
          if (!dir[cap]) dir[cap] = [];
          dir[cap].push({
            capability: cap,
            node: h.node,
            os: h.os,
            arch: h.arch,
            plugin: o.plugin || "build",
            endpoint: o.endpoint || `dialtone://${h.node}/build`,
            summary: o.summary || "",
            max_jobs: Number(o.max_jobs || 0),
            priority: Number(o.priority || 0),
            metadata: o.metadata || {},
            updated_at_unix: h.updated_at_unix,
            source: "dialtone-earth",
          });
        }
      }
      for (const cap of Object.keys(dir)) {
        dir[cap].sort(
          (a, b) =>
            Number(b.priority || 0) - Number(a.priority || 0) ||
            String(a.node || "").localeCompare(String(b.node || "")),
        );
      }
      return dir;
    };

    if (request.method === "GET") {
      if (!canViewChannel(env, rbac, ident.email, chSlug)) {
        return jsonResp({ error: `Forbidden: access to /${chSlug} required` }, 403, securityHeaders);
      }
      const hostsMap = await loadHosts();
      const filterCap = (url.searchParams.get("cap") || url.searchParams.get("capability") || "")
        .trim()
        .toLowerCase();
      return jsonResp(
        {
          schema: "dialtone.capabilities.v1",
          channel: chSlug,
          hosts: Object.values(hostsMap).sort((a, b) => a.node.localeCompare(b.node)),
          capability_hosts: buildDir(hostsMap, filterCap),
        },
        200,
        securityHeaders,
      );
    }

    if (request.method === "POST") {
      if (!ident.isSuperuser && !ident.canEdit && !canAdminChannel(env, rbac, ident.email, chSlug)) {
        return jsonResp({ error: "Forbidden: channel admin or superuser required to register build hosts" }, 403, securityHeaders);
      }
      const body = (await request.json().catch(() => null)) as Record<string, unknown> | null;
      const node = String(body?.node || "").trim().toLowerCase();
      if (!node || !/^[a-z0-9][a-z0-9._-]{0,63}$/.test(node)) {
        return jsonResp({ error: "Invalid or missing node name" }, 400, securityHeaders);
      }
      const rawOffers = Array.isArray(body?.offers) ? (body.offers as StoredOffer[]) : [];
      const cleanOffers: StoredOffer[] = [];
      for (const o of rawOffers) {
        const cap = String(o?.capability || "").trim().toLowerCase();
        if (!cap || !/^[a-z0-9:._-]{1,80}$/.test(cap)) continue;
        cleanOffers.push({
          capability: cap,
          plugin: String(o.plugin || "build").slice(0, 40),
          endpoint: String(o.endpoint || `dialtone://${node}/build`).slice(0, 200),
          summary: String(o.summary || "").slice(0, 240),
          max_jobs: Number.isFinite(Number(o.max_jobs)) ? Math.max(0, Math.min(128, Math.floor(Number(o.max_jobs)))) : 2,
          priority: Number.isFinite(Number(o.priority)) ? Math.max(-1000, Math.min(1000, Math.floor(Number(o.priority)))) : 10,
          metadata: o.metadata && typeof o.metadata === "object" ? o.metadata : {},
        });
      }
      const hostsMap = await loadHosts();
      const replace = body?.replace !== false;
      const existing = hostsMap[node];
      const mergedOffers = replace || !existing ? cleanOffers : [...existing.offers.filter((e) => !cleanOffers.some((c) => c.capability === e.capability)), ...cleanOffers];
      hostsMap[node] = {
        node,
        os: String(body?.os || existing?.os || "").slice(0, 32),
        arch: String(body?.arch || existing?.arch || "").slice(0, 32),
        cpu_cores: Number(body?.cpu_cores || existing?.cpu_cores || 0),
        toolchains: (body?.toolchains && typeof body.toolchains === "object" ? body.toolchains : existing?.toolchains || {}) as Record<string, string>,
        offers: mergedOffers,
        updated_at_unix: nowSec,
        registered_by: ident.email,
      };
      if (kv) {
        await kv.put(kvKey, JSON.stringify(hostsMap));
      }
      return jsonResp(
        {
          ok: true,
          channel: chSlug,
          node,
          offers_count: mergedOffers.length,
          capability_hosts: buildDir(hostsMap, ""),
        },
        200,
        securityHeaders,
      );
    }

    if (request.method === "DELETE") {
      if (!ident.isSuperuser && !ident.canEdit && !canAdminChannel(env, rbac, ident.email, chSlug)) {
        return jsonResp({ error: "Forbidden: channel admin or superuser required" }, 403, securityHeaders);
      }
      const node = (url.searchParams.get("node") || "").trim().toLowerCase();
      if (!node) {
        return jsonResp({ error: "node query param required" }, 400, securityHeaders);
      }
      const hostsMap = await loadHosts();
      const existed = Boolean(hostsMap[node]);
      delete hostsMap[node];
      if (kv) {
        await kv.put(kvKey, JSON.stringify(hostsMap));
      }
      return jsonResp({ ok: true, channel: chSlug, node, removed: existed }, 200, securityHeaders);
    }

    return jsonResp({ error: "Method not allowed" }, 405, securityHeaders);
  }

  // --- 5. Scoped Channel Mesh Gateway API (/api/channels/<channel>/mesh/*) ---
  const chMeshMatch = /^\/api\/channels\/([a-z0-9][a-z0-9-]{0,31})\/mesh\/(.+)$/.exec(path);
  if (chMeshMatch && chMeshMatch[2] === "ingest") {
    // Machine-to-machine snapshot push from mesh nodes (per-node HMAC; no user session).
    return handleMeshIngest({
      request,
      env,
      channel: chMeshMatch[1],
      securityHeaders: Object.fromEntries(platformHeaders(securityHeaders, "application/json; charset=utf-8")),
      nowMs: nowSec * 1000,
    });
  }
  if (chMeshMatch) {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonResp({ error: "Method not allowed; channel mesh gateway is read-only" }, 405, securityHeaders);
    }
    const chSlug = chMeshMatch[1];
    const subRoute = chMeshMatch[2];
    const rbac = await loadRbacState(env);
    const ident = await resolvePlatformIdentity(request, env, host, rbac, nowSec);
    if (!ident.authenticated) {
      return jsonResp({ error: "Sign-in required" }, 401, securityHeaders);
    }
    if (!canViewChannel(env, rbac, ident.email, chSlug)) {
      return jsonResp(
        {
          error: `Forbidden: access to /${chSlug} requires membership via /${chSlug}/admin or /dialtone/admin`,
        },
        403,
        securityHeaders,
      );
    }
    if (subRoute === "snapshot-status") {
      const status = await readMeshSnapshotStatus(env, chSlug, nowSec * 1000);
      return jsonResp(status, 200, securityHeaders);
    }
    let upstreamPath = CHANNEL_MESH_ALLOWED_PATHS[subRoute];
    if (!upstreamPath) {
      const trMatch = /^test-runs\/([a-f0-9]{32})(\/log)?$/.exec(subRoute);
      if (trMatch) {
        upstreamPath = `/api/test-runs/${trMatch[1]}${trMatch[2] || ""}`;
      }
    }
    if (!upstreamPath) {
      return jsonResp({ error: "Unknown channel mesh endpoint" }, 404, securityHeaders);
    }
    if (upstreamPath === "/api/details") {
      const nodeId = url.searchParams.get("node_id") || "";
      if (SAFE_NODE_ID_RE.test(nodeId)) {
        upstreamPath = `/api/details?node_id=${encodeURIComponent(nodeId)}`;
      }
    }
    const origins = parseOriginsForChannel(env, rbac, chSlug);
    const headers = new Headers({ Accept: "application/json" });
    const originToken = (env.MESH_ORIGIN_TOKEN ?? "").trim();
    if (originToken) headers.set("Authorization", `Bearer ${originToken}`);
    const resolvedUpstreamPath = upstreamPath;
    // DO snapshot first (fresh <= 30s), then the tunnel/origin, then a stale snapshot.
    return serveMeshRead({
      env,
      channel: chSlug,
      key: snapshotKeyForSubRoute(subRoute, url.searchParams),
      nowMs: nowSec * 1000,
      securityHeaders: Object.fromEntries(platformHeaders(securityHeaders, "application/json; charset=utf-8")),
      viaOrigin:
        origins.length === 0
          ? null
          : () => fetchChannelOrigins(env, chSlug, origins, resolvedUpstreamPath, headers, fetchImpl, securityHeaders),
      noOrigin: () =>
        jsonResp(
          { error: `No cloud origins enrolled for channel '${chSlug}' (configure in /${chSlug}/admin)` },
          503,
          securityHeaders,
        ),
    });
  }

  // --- 6. /dialtone/code, /dialtone/code/bundle, /dialtone/code/manifest.json ---
  if (
    path === "/dialtone/code" ||
    path === "/dialtone/code/" ||
    path === "/dialtone/code/bundle" ||
    path === "/dialtone/code/manifest.json"
  ) {
    const rbac = await loadRbacState(env);
    const ident = await resolvePlatformIdentity(request, env, host, rbac, nowSec);
    if (!ident.authenticated) {
      if (path === "/dialtone/code/bundle" || path === "/dialtone/code/manifest.json") {
        return jsonResp({ error: "Sign-in required" }, 401, securityHeaders);
      }
      return redirectToLogin(path, securityHeaders);
    }
    if (!ident.isSuperuser && !ident.canEdit && !hasAnyRepoAccess(env, rbac, ident.email)) {
      return jsonResp({ error: "Forbidden: repository access via /dialtone/admin required" }, 403, securityHeaders);
    }
    if (path === "/dialtone/code" || path === "/dialtone/code/") {
      return renderOwnerCodePortal(env, host, ident.email, securityHeaders);
    }
    const targetApi =
      path === "/dialtone/code/bundle"
        ? `${url.origin}/api/code/dialtone-earth/bundle${url.search}`
        : `${url.origin}/api/code/dialtone-earth`;
    const proxyReq = new Request(targetApi, {
      method: request.method,
      headers: request.headers,
    });
    return handleRegistryRoute(proxyReq, env, securityHeaders, nowSec);
  }

  // --- 7. /dialtone/deployments ---
  if (path === "/dialtone/deployments" || path === "/dialtone/deployments/") {
    const rbac = await loadRbacState(env);
    const ident = await resolvePlatformIdentity(request, env, host, rbac, nowSec);
    if (!ident.authenticated) {
      return redirectToLogin(path, securityHeaders);
    }
    if (!ident.canEdit) {
      return htmlResp(
        `<!doctype html><html><body style="background:#0c0c0c;color:#fff;font-family:monospace;padding:32px"><h2>403 Forbidden</h2><p>Deployments require editor or superuser access in <a style="color:#fff" href="/dialtone/admin">/dialtone/admin</a>.</p></body></html>`,
        403,
        securityHeaders,
      );
    }
    const [main, test, revisions] = await Promise.all([
      readLaneManifest(kv, "main"),
      readLaneManifest(kv, "test"),
      readLaneRevisions(kv),
    ]);
    return htmlResp(
      renderDeploymentsHtml({ main, test, revisions, actorEmail: ident.email }),
      200,
      securityHeaders,
    );
  }

  // --- 8. /<channel>/admin (includes /dialtone/admin and /metal/admin) ---
  const adminPageMatch = /^\/([a-z0-9][a-z0-9-]{0,31})\/admin\/?$/.exec(path);
  if (adminPageMatch && (request.method === "GET" || request.method === "HEAD")) {
    const slug = adminPageMatch[1];
    if (!isValidChannelSlug(slug)) return null;
    const rbac = await loadRbacState(env);
    const ident = await resolvePlatformIdentity(request, env, host, rbac, nowSec);
    if (!ident.authenticated) {
      return redirectToLogin(path, securityHeaders);
    }
    if (!canAdminChannel(env, rbac, ident.email, slug)) {
      return htmlResp(
        `<!doctype html><html><body style="background:#0c0c0c;color:#fff;font-family:monospace;padding:32px"><h2>403 Forbidden</h2><p>Account <code>${escapeHtml(ident.email)}</code> is not an admin of <code>/${escapeHtml(slug)}</code>. Ask a <code>/${escapeHtml(slug)}/admin</code> or <code>/dialtone/admin</code> superuser to grant access.</p></body></html>`,
        403,
        securityHeaders,
      );
    }
    const ch = rbac.channels[slug];
    if (!ch) {
      return htmlResp(
        `<!doctype html><html><body style="background:#0c0c0c;color:#fff;font-family:monospace;padding:32px"><h2>404 Channel Not Found</h2><p>Create channel <code>${escapeHtml(slug)}</code> from <a style="color:#fff" href="/dialtone/admin">/dialtone/admin</a>.</p></body></html>`,
        404,
        securityHeaders,
      );
    }
    const isSuperPage = slug === SUPERUSER_CHANNEL;
    const allDevices = await loadCliDevices(kv);
    const visibleDevices = isSuperPage
      ? allDevices
      : allDevices.filter((d) => d.channel === slug || Boolean(ch.members?.[d.email]));
    const allChannels = Object.values(rbac.channels).sort((a, b) => a.slug.localeCompare(b.slug));
    const grantChannels = isSuperPage ? allChannels.map((c) => c.slug) : [slug];
    const [activeGrants, hostedRepos, hostedPlugins, joinTokens, catalog, pushDevices, vaultKeys, signingKeys] = await Promise.all([
      listActiveGrantsForChannels(kv, grantChannels, nowSec),
      isSuperPage ? listHostedCodeRepos(kv) : Promise.resolve([]),
      isSuperPage ? listHostedPluginNames(kv) : Promise.resolve([]),
      listActiveJoinTokensForChannel(kv, slug, nowSec),
      buildUnifiedCatalog(kv, url.origin),
      listPushDevicesForEmail(kv, ident.email),
      isSuperPage ? listVaultKeyServices(kv) : Promise.resolve([]),
      isSuperPage ? listSigningKeysPublic(env) : Promise.resolve([]),
    ]);
    const authPluginsMap = new Map<string, ChannelPluginAuth>();
    for (const p of ch.default_plugins || []) {
      const clean = p.trim().toLowerCase().replace(/^dialtone-/, "");
      if (clean) {
        authPluginsMap.set(clean, {
          plugin: clean,
          version: "latest",
          default_install: true,
          authorized_by: "channel",
          updated_at: ch.updated_at,
        });
      }
    }
    for (const [k, v] of Object.entries(ch.authorized_plugins || {})) {
      const clean = (v?.plugin || k).trim().toLowerCase().replace(/^dialtone-/, "");
      if (clean) authPluginsMap.set(clean, { ...v, plugin: clean });
    }
    const channelAuthorizedPlugins = Array.from(authPluginsMap.values()).sort((a, b) =>
      a.plugin.localeCompare(b.plugin),
    );
    const repoPermissions: RepoPermission[] = [];
    if (isSuperPage) {
      for (const [repoSlug, members] of Object.entries(rbac.repos || {})) {
        for (const perm of Object.values(members || {})) {
          repoPermissions.push({ ...perm, repo: repoSlug });
        }
      }
      repoPermissions.sort((a, b) => a.email.localeCompare(b.email) || a.repo.localeCompare(b.repo));
    }
    return htmlResp(
      renderAdminHtml({
        channel: ch,
        isSuperuserPage: isSuperPage,
        allChannels,
        catalog,
        channelAuthorizedPlugins,
        devices: visibleDevices,
        pushDevices,
        apnsConfigured: isApnsConfigured(env),
        vaultKeys,
        signingKeys,
        grants: activeGrants,
        hostedRepos,
        hostedPlugins,
        repoPermissions,
        platformGrants: isSuperPage
          ? Object.values(rbac.platform_grants || {}).sort((a, b) => a.email.localeCompare(b.email))
          : [],
        joinTokens,
        origin: url.origin,
        actorEmail: ident.email,
      }),
      200,
      securityHeaders,
      host === "test.dialtone.earth",
    );
  }

  // --- 9. /<channel>/logs and /<channel>/logs/<test-id> ---
  const logsPageMatch = /^\/([a-z0-9][a-z0-9-]{0,31})\/logs(?:\/([a-f0-9]{32}))?\/?$/.exec(path);
  if (logsPageMatch && (request.method === "GET" || request.method === "HEAD")) {
    const slug = logsPageMatch[1];
    const testId = logsPageMatch[2] || "";
    if (!isValidChannelSlug(slug)) return null;
    const rbac = await loadRbacState(env);
    const ident = await resolvePlatformIdentity(request, env, host, rbac, nowSec);
    if (!ident.authenticated) {
      return redirectToLogin(path, securityHeaders);
    }
    if (!canViewChannel(env, rbac, ident.email, slug)) {
      return htmlResp(
        `<!doctype html><html><body style="background:#0c0c0c;color:#fff;font-family:monospace;padding:32px"><h2>403 Forbidden</h2><p>No access to <code>/${escapeHtml(slug)}/logs</code>.</p></body></html>`,
        403,
        securityHeaders,
      );
    }
    if (testId && SAFE_TEST_ID_RE.test(testId) && r2) {
      const obj = await r2.get(`diag/logs/${testId}.log`);
      const text = obj
        ? typeof obj.text === "function"
          ? await obj.text()
          : new TextDecoder().decode(await obj.arrayBuffer())
        : `No stored log found for ${testId}.`;
      return htmlResp(
        renderScopedLogsHtml({
          channel: slug,
          actorEmail: ident.email,
          checks: [],
          singleLog: { testId, text },
        }),
        200,
        securityHeaders,
      );
    }
    let checks: Array<{ check_id: string; status: string; duration_ms: number; test_id: string }> = [];
    if (kv) {
      const latestRaw = await kv.get("diag:latest");
      if (latestRaw) {
        try {
          const parsed = JSON.parse(latestRaw) as { checks?: typeof checks };
          if (Array.isArray(parsed.checks)) checks = parsed.checks;
        } catch {
          // ignore
        }
      }
    }
    return htmlResp(
      renderScopedLogsHtml({ channel: slug, actorEmail: ident.email, checks }),
      200,
      securityHeaders,
    );
  }

  // --- 9b. Channel-Hosted Assembler Plugin Web App (/<channel>/assembler/* & upload API) ---
  const assemblerUploadMatch = /^\/api\/channels\/([a-z0-9][a-z0-9-]{0,31})\/assembler\/assets\/(.+)$/.exec(path);
  if (assemblerUploadMatch && request.method === "PUT") {
    const slug = assemblerUploadMatch[1];
    let relPath = "";
    try {
      relPath = decodeURIComponent(assemblerUploadMatch[2]).replace(/^\/+/, "");
    } catch {
      return jsonResp({ ok: false, error: "Invalid asset path encoding" }, 400, securityHeaders);
    }
    if (
      !isValidChannelSlug(slug) ||
      !relPath ||
      relPath.length > 240 ||
      relPath.includes("..") ||
      relPath.includes("\\") ||
      /[\x00-\x1f]/.test(relPath)
    ) {
      return jsonResp({ ok: false, error: "Invalid channel or asset path" }, 400, securityHeaders);
    }
    const rbac = await loadRbacState(env);
    const ident = await resolvePlatformIdentity(request, env, host, rbac, nowSec);
    if (!ident.authenticated) {
      return jsonResp({ ok: false, error: "Sign-in required" }, 401, securityHeaders);
    }
    if (!ident.isSuperuser && !canAdminChannel(env, rbac, ident.email, slug)) {
      return jsonResp(
        { ok: false, error: `Forbidden: channel admin or superuser required for /${slug}/assembler` },
        403,
        securityHeaders,
      );
    }
    if (!r2) {
      return jsonResp({ ok: false, error: "DIALTONE_REGISTRY R2 binding not configured" }, 503, securityHeaders);
    }
    const buf = await request.arrayBuffer();
    const contentType = (() => {
      const lower = relPath.toLowerCase();
      if (lower.endsWith(".html")) return "text/html; charset=utf-8";
      if (lower.endsWith(".js") || lower.endsWith(".mjs")) return "application/javascript; charset=utf-8";
      if (lower.endsWith(".css")) return "text/css; charset=utf-8";
      if (lower.endsWith(".wasm")) return "application/wasm";
      if (lower.endsWith(".json")) return "application/json; charset=utf-8";
      if (lower.endsWith(".svg")) return "image/svg+xml";
      if (lower.endsWith(".png")) return "image/png";
      if (lower.endsWith(".jpg") || lower.endsWith(".jpeg")) return "image/jpeg";
      if (lower.endsWith(".webp")) return "image/webp";
      if (lower.endsWith(".ico")) return "image/x-icon";
      if (lower.endsWith(".woff2")) return "font/woff2";
      if (lower.endsWith(".txt") || lower.endsWith(".md")) return "text/plain; charset=utf-8";
      return request.headers.get("Content-Type") || "application/octet-stream";
    })();
    const r2Key = `channels/${slug}/assembler/${relPath}`;
    await r2.put(r2Key, buf, {
      httpMetadata: { contentType },
      customMetadata: {
        channel: slug,
        plugin: "assembler",
        uploaded_by: ident.email,
        updated_at: nowIso,
      },
    });
    if (relPath === "index.html" && kv) {
      await kv.put(
        `channel:assembler:v1:${slug}`,
        JSON.stringify({
          channel: slug,
          plugin: "assembler",
          url: `${url.origin}/${slug}/assembler/`,
          updated_at: nowIso,
          updated_by: ident.email,
        }),
      );
    }
    return jsonResp(
      {
        ok: true,
        channel: slug,
        path: relPath,
        key: r2Key,
        bytes: buf.byteLength,
        content_type: contentType,
        url: `${url.origin}/${slug}/assembler/${relPath === "index.html" ? "" : relPath}`,
      },
      200,
      securityHeaders,
    );
  }

  const assemblerPageMatch = /^\/([a-z0-9][a-z0-9-]{0,31})\/assembler(?:\/(.*))?$/.exec(path);
  if (assemblerPageMatch && (request.method === "GET" || request.method === "HEAD")) {
    const slug = assemblerPageMatch[1];
    const hasTrailing = path.length > `/${slug}/assembler`.length;
    const rawRest = (assemblerPageMatch[2] || "").replace(/^\/+/, "");
    if (!isValidChannelSlug(slug) || slug === SUPERUSER_CHANNEL) return null;

    const rbac = await loadRbacState(env);
    if (!rbac.channels[slug]) return null;

    const ident = await resolvePlatformIdentity(request, env, host, rbac, nowSec);
    if (!ident.authenticated) {
      if (!rawRest || rawRest.startsWith("slide/") || rawRest.startsWith("slides/") || !rawRest.includes(".")) {
        return redirectToLogin(hasTrailing ? path : `/${slug}/assembler/`, securityHeaders);
      }
      return jsonResp({ ok: false, error: "Sign-in required" }, 401, securityHeaders);
    }
    if (!canViewChannel(env, rbac, ident.email, slug)) {
      return htmlResp(
        `<!doctype html><html><body style="background:#0c0c0c;color:#fff;font-family:monospace;padding:32px"><h2>403 Access Required for /${escapeHtml(slug)}/assembler</h2><p>Signed in as <code>${escapeHtml(ident.email)}</code>, which is not a member of channel <code>#${escapeHtml(slug)}</code>.</p><p>Request access to <code>#${escapeHtml(slug)}</code> via <a style="color:#38bdf8" href="/join">/join</a> or ask a channel admin to add you at <code>/${escapeHtml(slug)}/admin</code>.</p><p><a style="color:#fff" href="/">Return to dialtone.earth</a> | <a style="color:#fff" href="/auth/logout">Sign out</a></p></body></html>`,
        403,
        securityHeaders,
      );
    }
    // Canonicalize /<channel>/assembler -> /<channel>/assembler/ so relative asset URLs resolve cleanly.
    if (!hasTrailing) {
      return new Response(null, {
        status: 302,
        headers: {
          ...securityHeaders,
          Location: `/${slug}/assembler/${url.search || ""}`,
          "Cache-Control": "no-store",
        },
      });
    }
    if (!r2) {
      return htmlResp(
        `<!doctype html><html><body style="background:#0c0c0c;color:#fff;font-family:monospace;padding:32px"><h2>503 Storage Unavailable</h2><p>DIALTONE_REGISTRY R2 binding is not configured.</p></body></html>`,
        503,
        securityHeaders,
      );
    }

    const isSpaRoute =
      !rawRest ||
      rawRest === "index.html" ||
      rawRest.startsWith("slide/") ||
      rawRest.startsWith("slides/") ||
      !rawRest.split("/").pop()?.includes(".");
    const relPath = isSpaRoute ? "index.html" : rawRest;
    if (relPath.includes("..") || relPath.includes("\\") || /[\x00-\x1f]/.test(relPath)) {
      return new Response("Bad Request", { status: 400, headers: securityHeaders });
    }

    let obj = await r2.get(`channels/${slug}/assembler/${relPath}`);
    if (!obj) {
      obj = await r2.get(`plugins/assembler/web/${relPath}`);
    }
    if (!obj) {
      if (isSpaRoute) {
        return htmlResp(
          `<!doctype html><html><body style="background:#0c0c0c;color:#fff;font-family:monospace;padding:32px"><h2>Assembler not published on #${escapeHtml(slug)} yet</h2><p>Publish the Assembler web bundle to <code>PUT /api/channels/${escapeHtml(slug)}/assembler/assets/index.html</code>.</p></body></html>`,
          503,
          securityHeaders,
        );
      }
      return new Response("Not Found", { status: 404, headers: securityHeaders });
    }

    const body = request.method === "HEAD" ? null : await obj.arrayBuffer();
    const contentType =
      obj.httpMetadata?.contentType ||
      (relPath.endsWith(".html")
        ? "text/html; charset=utf-8"
        : relPath.endsWith(".js") || relPath.endsWith(".mjs")
          ? "application/javascript; charset=utf-8"
          : relPath.endsWith(".css")
            ? "text/css; charset=utf-8"
            : relPath.endsWith(".wasm")
              ? "application/wasm"
              : relPath.endsWith(".json")
                ? "application/json; charset=utf-8"
                : relPath.endsWith(".svg")
                  ? "image/svg+xml"
                  : relPath.endsWith(".png")
                    ? "image/png"
                    : "application/octet-stream");

    const headers = new Headers(securityHeaders);
    headers.set("Content-Type", contentType);
    headers.set("X-Dialtone-Channel", slug);
    headers.set("X-Dialtone-Plugin", "assembler");
    if (isSpaRoute) {
      headers.set("Cache-Control", "private, no-store");
      headers.set(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; worker-src 'self' blob:; connect-src 'self'; font-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
      );
    } else {
      headers.set("Cache-Control", "private, max-age=300");
    }
    return new Response(body, { status: 200, headers });
  }

  // --- 10. Scoped Channel Live View (/<channel>, e.g. https://dialtone.earth/metal) ---
  const channelViewMatch = /^\/([a-z0-9][a-z0-9-]{0,31})\/?$/.exec(path);
  if (
    channelViewMatch &&
    (request.method === "GET" || request.method === "HEAD") &&
    host !== "test.dialtone.earth"
  ) {
    const slug = channelViewMatch[1];
    if (!isValidChannelSlug(slug) || slug === SUPERUSER_CHANNEL) {
      return null;
    }
    const rbac = await loadRbacState(env);
    if (!rbac.channels[slug]) {
      return null;
    }
    const ident = await resolvePlatformIdentity(request, env, host, rbac, nowSec);
    if (!ident.authenticated) {
      return redirectToLogin(`/${slug}`, securityHeaders);
    }
    if (!canViewChannel(env, rbac, ident.email, slug)) {
      return htmlResp(
        `<!doctype html><html><body style="background:#0c0c0c;color:#fff;font-family:monospace;padding:32px"><h2>403 Access Required for /${escapeHtml(slug)}</h2><p>Signed in as <code>${escapeHtml(ident.email)}</code>, which does not have access to channel <code>${escapeHtml(slug)}</code>.</p><p>Grant access via <code>/${escapeHtml(slug)}/admin</code> or site superuser <code>/dialtone/admin</code>.</p><p><a style="color:#fff" href="/">Return to dialtone.earth</a> | <a style="color:#fff" href="/auth/logout">Sign out</a></p></body></html>`,
        403,
        securityHeaders,
      );
    }
    // Authorized: serve the live 3D H3 globe web app (prefer R2 MAIN lane if promoted, else ASSETS /index.html).
    const laneResp = await tryServeLaneAsset(request, env, "main", "/index.html", securityHeaders);
    if (laneResp) {
      const h = new Headers(laneResp.headers);
      h.set("X-Dialtone-Channel", slug);
      return new Response(laneResp.body, { status: laneResp.status, headers: h });
    }
    if (env.ASSETS) {
      const indexReq = new Request(`${url.origin}/index.html`, { method: request.method });
      const assetResp = await env.ASSETS.fetch(indexReq);
      const h = new Headers(assetResp.headers);
      for (const [k, v] of Object.entries(securityHeaders)) h.set(k, v);
      h.set("Cache-Control", "private, no-store");
      h.set("X-Dialtone-Channel", slug);
      return new Response(assetResp.body, { status: assetResp.status, headers: h });
    }
    return htmlResp(
      `<!doctype html><html><head><title>${escapeHtml(slug)} | dialtone.earth</title></head><body><div id="app" data-channel="${escapeHtml(slug)}"></div></body></html>`,
      200,
      securityHeaders,
    );
  }

  return null;
}
