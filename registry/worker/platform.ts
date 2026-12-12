import {
  parseDeliveryMap,
  verifySessionCookie,
  type SendEmailPayload,
} from "./auth.ts";
import { getOwnerEmail } from "./live.ts";
import { listActiveGrantsForChannels, type ActiveGrantSummary } from "./grants.ts";
import {
  handleLanesApi,
  readLaneManifest,
  readLaneRevisions,
  tryServeLaneAsset,
} from "./lanes.ts";
import {
  canAdminChannel,
  canEditPlatform,
  canViewChannel,
  deletePkceSession,
  getPkceSession,
  hasTestWorkbenchAccess,
  isSiteSuperuser,
  isValidChannelSlug,
  isValidEmail,
  isValidRole,
  listUserChannels,
  loadCliDevices,
  loadRbacState,
  mintCliDeviceToken,
  normalizeEmail,
  putPkceSession,
  randomTokenHex,
  revokeCliDeviceById,
  revokeCliDeviceByToken,
  saveRbacState,
  sha256Base64Url,
  SUPERUSER_CHANNEL,
  verifyCliBearerToken,
  type RbacChannel,
  type RbacRole,
  type RbacState,
} from "./rbac.ts";
import { handleRegistryRoute, renderOwnerCodePortal } from "./registry.ts";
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
): Headers {
  const headers = new Headers(securityHeaders);
  headers.set("Content-Security-Policy", PLATFORM_CSP);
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
): Response {
  return new Response(html, {
    status,
    headers: platformHeaders(securityHeaders, "text/html; charset=utf-8"),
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
): Promise<void> {
  if (deps.sendEmail) {
    await deps.sendEmail(payload);
    return;
  }
  if (env.SEND_EMAIL) {
    await env.SEND_EMAIL.send(payload);
  }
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
main{max-width:1320px;margin:0 auto;padding:16px max(16px,env(safe-area-inset-right)) max(48px,env(safe-area-inset-bottom)) max(16px,env(safe-area-inset-left));display:flex;flex-direction:column;gap:14px}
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
  main{padding:12px max(12px,env(safe-area-inset-right)) max(44px,env(safe-area-inset-bottom)) max(12px,env(safe-area-inset-left));gap:12px}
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

function renderAdminHtml(opts: {
  channel: RbacChannel;
  isSuperuserPage: boolean;
  allChannels: RbacChannel[];
  devices: Array<{ device_id: string; email: string; device_name: string; channel: string; created_at: string }>;
  grants: ActiveGrantSummary[];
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

  const channelsSection = opts.isSuperuserPage
    ? `<section class="card">
        <h2>ALL CHANNELS (SITE SUPERUSER)</h2>
        <div class="table-wrap">
        <table class="mobile-cards">
          <thead><tr><th>CHANNEL</th><th>MEMBERS</th><th>LIVE VIEW</th><th>SCOPED ADMIN</th><th>LOGS</th></tr></thead>
          <tbody>${opts.allChannels
            .map(
              (c) => `<tr>
                <td data-label="CHANNEL"><code>${escapeHtml(c.slug)}</code> (${escapeHtml(c.label)})</td>
                <td data-label="MEMBERS">${Object.keys(c.members || {}).length}</td>
                <td data-label="LIVE VIEW">${c.slug === SUPERUSER_CHANNEL ? '<a class="link" href="/">/</a>' : `<a class="link" href="/${encodeURIComponent(c.slug)}">/${escapeHtml(c.slug)}</a>`}</td>
                <td data-label="SCOPED ADMIN"><a class="link" href="/${encodeURIComponent(c.slug)}/admin">/${escapeHtml(c.slug)}/admin</a></td>
                <td data-label="LOGS"><a class="link" href="/${encodeURIComponent(c.slug)}/logs">/${escapeHtml(c.slug)}/logs</a></td>
              </tr>`,
            )
            .join("")}</tbody>
        </table>
        </div>
        <form id="create-channel-form" class="inline-form">
          <input name="slug" placeholder="new-channel-slug" autocapitalize="none" autocorrect="off" required />
          <input name="label" placeholder="Channel display label" />
          <button type="submit">Create Channel</button>
        </form>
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
    <a class="link" href="/${encodeURIComponent(slug)}/logs">Logs</a>
    ${opts.isSuperuserPage ? '<a class="link" href="/dialtone/code">Code</a><a class="link" href="/dialtone/deployments">Deployments</a><a class="link" href="https://test.dialtone.earth/">Test Workbench</a>' : '<a class="link" href="/dialtone/admin">Superuser Admin</a>'}
    <a class="link" href="/auth/logout">Sign out</a>
  </nav>
</header>
<main>
  <div id="msg" role="status" aria-live="polite"></div>
  <section class="card">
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
  ${channelsSection}
  <section class="card">
    <h2>CHANNEL CLOUD ORIGINS (GOOGLE VMs / TUNNELS)</h2>
    <p class="muted">One HTTPS origin URL per line (optional; overrides or extends MESH_ORIGINS_MAP for <code>/${escapeHtml(slug)}</code>).</p>
    <form id="origins-form">
      <textarea name="origins" autocapitalize="none" autocorrect="off" placeholder="https://vm-us-origin.dialtone.earth">${escapeHtml(originsList)}</textarea>
      <div class="inline-form"><button type="submit">Save Channel Origins</button></div>
    </form>
  </section>
  <section class="card">
    <h2>TEMPORARY GRANTS &amp; NODE LOCKOUT (${opts.isSuperuserPage ? "GLOBAL" : "CHANNEL SCOPED"})</h2>
    <p class="muted">Active time-limited cloud/channel grants approved via 1-tap email. Clicking Revoke locks out the node immediately.</p>
    <div class="table-wrap">
    <table class="mobile-cards">
      <thead><tr><th>NODE</th><th>CHANNEL</th><th>TYPE</th><th>SCOPE</th><th>EXPIRES</th><th>ACTION</th></tr></thead>
      <tbody>${grantRows || '<tr class="empty-row"><td colspan="6" class="muted empty-cell">No active temporary grants.</td></tr>'}</tbody>
    </table>
    </div>
  </section>
  <section class="card">
    <h2>CLI DEVICES (${opts.isSuperuserPage ? "GLOBAL" : "CHANNEL SCOPED"})</h2>
    <div class="table-wrap">
    <table class="mobile-cards">
      <thead><tr><th>DEVICE ID</th><th>EMAIL</th><th>DEVICE NAME</th><th>CHANNEL</th><th>CREATED</th><th>ACTION</th></tr></thead>
      <tbody>${deviceRows || '<tr class="empty-row"><td colspan="6" class="muted empty-cell">No active CLI tokens.</td></tr>'}</tbody>
    </table>
    </div>
  </section>
</main>
<script>
(() => {
  const slug = ${JSON.stringify(slug)};
  const msg = document.getElementById('msg');
  const postJson = async (url, method, body) => {
    const r = await fetch(url, { method, headers: { 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) { msg.style.color = '#ef4136'; msg.textContent = d.error || ('HTTP ' + r.status); return false; }
    location.reload();
    return true;
  };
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
    postJson('/api/admin/dialtone/channels', 'POST', { slug: fd.get('slug'), label: fd.get('label') });
  });
})();
</script>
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
</body></html>`;
}

function renderScopedLogsHtml(opts: {
  channel: string;
  actorEmail: string;
  checks: Array<{ check_id: string; status: string; duration_ms: number; test_id: string }>;
  singleLog?: { testId: string; text: string };
}): string {
  const body = opts.singleLog
    ? `<section class="card"><h2>LOG // ${escapeHtml(opts.singleLog.testId)}</h2><p><a class="link" href="/${encodeURIComponent(opts.channel)}/logs">All logs</a></p><pre>${escapeHtml(opts.singleLog.text)}</pre></section>`
    : `<section class="card"><h2>${escapeHtml(opts.channel.toUpperCase())} LOGS &amp; TEST RUNS</h2><div class="table-wrap"><table class="mobile-cards"><thead><tr><th>STATUS</th><th>CHECK</th><th>DURATION</th><th>LOG</th></tr></thead><tbody>${
        opts.checks
          .map(
            (c) => `<tr><td data-label="STATUS">${escapeHtml(c.status.toUpperCase())}</td><td data-label="CHECK"><code>${escapeHtml(c.check_id)}</code></td><td data-label="DURATION">${c.duration_ms}ms</td><td data-label="LOG"><a class="link" href="/${encodeURIComponent(opts.channel)}/logs/${encodeURIComponent(c.test_id)}"><code>${escapeHtml(c.test_id.slice(0, 12))}</code></a></td></tr>`,
          )
          .join("") || '<tr class="empty-row"><td colspan="4" class="muted empty-cell">No test logs stored in R2 yet.</td></tr>'
      }</tbody></table></div></section>`;
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>${escapeHtml(opts.channel)} Logs | dialtone.earth</title>
<style>${PLATFORM_RESPONSIVE_CSS}</style></head><body>
<header><div class="brand-bar"><strong>DIALTONE.EARTH // ${escapeHtml(opts.channel.toUpperCase())} LOGS</strong> <span class="brand-meta">(${escapeHtml(opts.actorEmail)})</span></div>
<nav><a class="link" href="/${encodeURIComponent(opts.channel)}/admin">Admin</a><a class="link" href="/dialtone/code">Code</a><a class="link" href="/dialtone/deployments">Deployments</a></nav></header>
<main>${body}</main></body></html>`;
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
      Object.values(rbac.channels).some((ch) => Boolean(ch.members?.[email]));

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
      const verifyUrl = `${url.origin}/auth/cli-verify?state=${encodeURIComponent(state)}`;
      const deliveryMap = parseDeliveryMap(env.MAGIC_LINK_DELIVERY_MAP);
      const deliverTo = deliveryMap[email] || email;
      const fromAddr = (env.MAGIC_LINK_FROM || `login@${host}`).trim();
      await sendPlatformEmail(env, deps, {
        from: { email: fromAddr, name: "dialtone.earth CLI" },
        to: deliverTo,
        subject: `Sign in CLI (${verifyCode}) on ${host}`,
        text: `Confirm CLI sign-in for ${email} on device ${deviceName}.\n\nVerification code: ${verifyCode}\n\nClick to confirm: ${verifyUrl}\n`,
        html: `<p>Confirm CLI sign-in for <strong>${escapeHtml(email)}</strong> on device <code>${escapeHtml(deviceName)}</code>.</p><p>Verification code: <strong>${escapeHtml(verifyCode)}</strong></p><p><a href="${escapeHtml(verifyUrl)}">Confirm &amp; Sign In CLI</a></p>`,
      });
    }
    // Never reveal allowlist membership on unknown emails.
    return jsonResp({ ok: true, state, verify_code: verifyCode, expires_in_sec: 600 }, 200, securityHeaders);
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

  // --- 4. Admin APIs (/api/admin/<channel>/*) ---
  const adminApiMatch = /^\/api\/admin\/([a-z0-9][a-z0-9-]{0,31})\/(members|origins|devices|channels)$/.exec(path);
  if (adminApiMatch) {
    const targetSlug = adminApiMatch[1];
    const resource = adminApiMatch[2];
    const rbac = await loadRbacState(env);
    const ident = await resolvePlatformIdentity(request, env, host, rbac, nowSec);
    if (!ident.authenticated) {
      return jsonResp({ error: "Sign-in required" }, 401, securityHeaders);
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
        const body = (await request.json().catch(() => ({}))) as { slug?: string; label?: string };
        const newSlug = String(body.slug || "").trim().toLowerCase();
        if (!isValidChannelSlug(newSlug)) {
          return jsonResp({ error: `Invalid or reserved channel slug: ${newSlug}` }, 400, securityHeaders);
        }
        if (!rbac.channels[newSlug]) {
          rbac.channels[newSlug] = {
            slug: newSlug,
            label: String(body.label || `${newSlug} channel`).trim().slice(0, 80),
            members: {
              [ident.email]: {
                email: ident.email,
                role: "admin",
                added_by: ident.email,
                updated_at: nowIso,
              },
            },
            updated_at: nowIso,
          };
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
        if (targetSlug === SUPERUSER_CHANNEL && memberEmail === getOwnerEmail(env)) {
          return jsonResp({ error: "Cannot remove primary OWNER_EMAIL from /dialtone/admin" }, 400, securityHeaders);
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
    if (!ident.isSuperuser && !ident.canEdit) {
      return jsonResp({ error: "Forbidden: /dialtone/admin editor or admin role required" }, 403, securityHeaders);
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
      headers: {
        Authorization: `Bearer ${(env.LIVE_CONTROL_TOKEN ?? "").trim()}`,
      },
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
    const allDevices = await loadCliDevices(kv);
    const visibleDevices =
      slug === SUPERUSER_CHANNEL
        ? allDevices
        : allDevices.filter((d) => d.channel === slug || Boolean(ch.members?.[d.email]));
    const allChannels = Object.values(rbac.channels).sort((a, b) => a.slug.localeCompare(b.slug));
    const grantChannels = slug === SUPERUSER_CHANNEL ? allChannels.map((c) => c.slug) : [slug];
    const activeGrants = await listActiveGrantsForChannels(kv, grantChannels, nowSec);
    return htmlResp(
      renderAdminHtml({
        channel: ch,
        isSuperuserPage: slug === SUPERUSER_CHANNEL,
        allChannels,
        devices: visibleDevices,
        grants: activeGrants,
        actorEmail: ident.email,
      }),
      200,
      securityHeaders,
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
