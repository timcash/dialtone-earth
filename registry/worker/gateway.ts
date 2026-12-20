import {
  actorVisibleChannels,
  decidePendingAgentGrantByGrantId,
  handleAgentAuthRoute,
  listAgentSessions,
  listPendingAgentGrantsForEmail,
  resolveUnifiedActor,
} from "./agent-auth.ts";
import {
  handleAuthRoute,
  isMagicLinkEnabledForHost,
  verifySessionCookie,
  type MagicLinkDeps,
  type MagicLinkEnv,
} from "./auth.ts";
import { handleBootstrapRoute, type BootstrapEnv } from "./bootstrap.ts";
import { handleDocsRoute } from "./docs.ts";
import { handleEnrollRoute } from "./enroll.ts";
import { handleGrantsRoute, type GrantsEnv } from "./grants.ts";
import { handleGraphRoute } from "./graph.ts";
import { handleHubRoute } from "./hub.ts";
import { handleLiveRoute, type LiveControlEnv } from "./live.ts";
import { tryServeLaneAsset } from "./lanes.ts";
import {
  decidePendingLoopPromoteGrantByGrantId,
  listPendingLoopPromoteGrantsForEmail,
} from "./loop-fsm.ts";
import {
  handleLoopsAndInviteRoute,
  promoteGoalFromApprovedGrant,
  recordChannelLoopCoordination,
} from "./loops.ts";
import { handleMcpRoute } from "./mcp.ts";
import { handlePlatformRoute } from "./platform.ts";
import { handlePushRoute } from "./push.ts";
import {
  SUPERUSER_CHANNEL,
  TEST_CHANNEL,
  canAdminChannel,
  canViewChannel,
  hasTestWorkbenchAccess,
  isSiteSuperuser,
  listUserChannels,
  loadRbacState,
  verifyCliBearerToken,
} from "./rbac.ts";
import { handleRegistryRoute, type RegistryEnv } from "./registry.ts";
import { handleStagingRoute } from "./staging.ts";
import { handleUserUiConfigRoute } from "./user-config.ts";
import {
  handleVideoControlRoute,
  listChannelEnabledPlugins,
  type VideoControlEnv,
} from "./video-control.ts";
import { handleIosOtaRoute, type IosOtaEnv } from "./ios-ota.ts";
import {
  buildRedactedShellAuditLog,
  listNetworkPresence,
  normalizePresenceNode,
  normalizePresenceView,
  recordUserPresence,
} from "./presence.ts";
import { redactText } from "./redact.ts";
import {
  readMeshJson,
  serveMeshRead,
  snapshotKeyForGatewayPath,
  type MeshSnapshotEnv,
} from "./mesh-snapshots.ts";

export interface AssetFetcher {
  fetch(request: Request): Promise<Response>;
}

export interface GatewayEnv extends MagicLinkEnv, LiveControlEnv, RegistryEnv, BootstrapEnv, GrantsEnv, MeshSnapshotEnv {
  ASSETS?: AssetFetcher;
  /** Optional Workers VPC service binding that reaches the test.dialtone.earth dashboard origin through a Cloudflare Tunnel (no public hostname). */
  STAGING_ORIGIN?: { fetch: typeof fetch };
  /** Optional Workers VPC service binding for metal.dialtone.earth origin. */
  METAL_ORIGIN?: { fetch: typeof fetch };
  /** Optional loopback URL for METAL_ORIGIN VPC service (default: http://127.0.0.1:8795). */
  METAL_ORIGIN_URL?: string;
  /** Cloudflare Access team domain, e.g. "https://myteam.cloudflareaccess.com" */
  ACCESS_TEAM_DOMAIN?: string;
  /** JSON map of exact hostname -> Cloudflare Access application audience ID */
  ACCESS_AUD_MAP?: string;
  /** JSON map of exact hostname -> enrolled Dialtone v0.5.5 origin URL(s) */
  MESH_ORIGINS_MAP?: string;
  /** Optional origin URL serving timcash/template /api/tests & /api/test-runs */
  TEST_DASHBOARD_ORIGIN?: string;
  /** Optional bearer token sent to enrolled Dialtone origin API */
  MESH_ORIGIN_TOKEN?: string;
  /** Optional explicit login/logout paths exposed to the UI */
  ACCESS_LOGIN_URL?: string;
  ACCESS_LOGOUT_URL?: string;
}

export interface AccessVerificationResult {
  valid: boolean;
  subject?: string;
  sessionId?: string;
  reason?: string;
}

export interface GatewayDeps extends MagicLinkDeps {
  fetchImpl?: typeof fetch;
  verifyJwt?: (
    token: string,
    expectedAudience: string,
    teamDomain: string,
    fetchImpl: typeof fetch,
  ) => Promise<AccessVerificationResult>;
}

export const SECURITY_HEADERS: Record<string, string> = {
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "Content-Security-Policy":
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'",
};

/** Read-only allowlist mapping gateway routes to real Dialtone v0.5.5 + template endpoints. */
const ALLOWED_MESH_ROUTES: Record<string, string> = {
  "/api/mesh/state": "/api/mesh",
  "/api/mesh/full-state": "/api/state",
  "/api/mesh/details": "/api/details",
  "/api/mesh/plugins": "/api/plugins",
  "/api/mesh/shell/sessions": "/api/shell/sessions",
  "/api/mesh/blobs": "/api/blob",
  "/api/mesh/processes": "/api/processes",
  "/api/mesh/probe": "/api/probe",
  "/api/mesh/net": "/api/net",
  "/api/mesh/links": "/api/links",
  "/api/mesh/tests": "/api/tests",
};

const TEST_RUN_ROUTE_RE =
  /^\/api\/mesh\/test-runs\/([a-f0-9]{32})(\/log)?$/;

export async function handleGatewayRequest(
  request: Request,
  env: GatewayEnv,
  deps: GatewayDeps = {},
): Promise<Response> {
  const fetchImpl = deps.fetchImpl ?? fetch;
  const verifyJwt = deps.verifyJwt ?? verifyCloudflareAccessJwt;
  const url = new URL(request.url);
  const host = url.hostname.toLowerCase();

  const docsResp = handleDocsRoute({
    request,
    securityHeaders: SECURITY_HEADERS,
  });
  if (docsResp) {
    return docsResp;
  }

  if (url.pathname === "/graph" || url.pathname.startsWith("/graph/")) {
    const graphResp = await handleGraphRoute({
      request,
      env,
      securityHeaders: SECURITY_HEADERS,
      nowSec: deps.nowSec ? deps.nowSec() : undefined,
    });
    if (graphResp) {
      return graphResp;
    }
  }

  if (url.pathname === "/mcp" || url.pathname === "/mcp/") {
    const mcpResp = await handleMcpRoute({
      request,
      env,
      deps,
      fetchImpl,
      verifyAccessSubject: async () => {
        const audMap = parseStringMap(env.ACCESS_AUD_MAP);
        const expectedAud = audMap[host] ?? "";
        const teamDomain = (env.ACCESS_TEAM_DOMAIN ?? "").trim().replace(/\/+$/, "");
        const assertion = extractAccessAssertion(request);
        if (!assertion || !expectedAud || !teamDomain) return null;
        const verified = await verifyJwt(assertion, expectedAud, teamDomain, fetchImpl);
        return verified.valid && verified.subject ? verified.subject : null;
      },
      securityHeaders: SECURITY_HEADERS,
      nowSec: deps.nowSec ? deps.nowSec() : undefined,
    });
    if (mcpResp) {
      return mcpResp;
    }
  }

  if (
    url.pathname === "/api/admin/llm-invite" ||
    /^\/api\/channels\/[a-z0-9][a-z0-9-]{0,31}\/loops(\/(coordinate|next|transition))?$/.test(url.pathname)
  ) {
    const loopInviteResp = await handleLoopsAndInviteRoute({
      request,
      env,
      deps,
      securityHeaders: SECURITY_HEADERS,
      nowSec: deps.nowSec ? deps.nowSec() : undefined,
    });
    if (loopInviteResp) {
      return loopInviteResp;
    }
  }

  if (url.pathname.startsWith("/api/push/")) {
    const pushResp = await handlePushRoute({
      request,
      env,
      securityHeaders: SECURITY_HEADERS,
      fetchImpl,
      nowSec: deps.nowSec ? deps.nowSec() : undefined,
    });
    if (pushResp) {
      return pushResp;
    }
  }

  if (
    url.pathname === "/api/agent" ||
    url.pathname.startsWith("/api/agent/") ||
    url.pathname.startsWith("/api/vault/lease/") ||
    url.pathname === "/api/grants/revocations"
  ) {
    const agentResp = await handleAgentAuthRoute({
      request,
      env,
      securityHeaders: SECURITY_HEADERS,
      fetchImpl,
      sendEmail: deps.sendEmail,
      nowSec: deps.nowSec ? deps.nowSec() : undefined,
      onUpgradeRequested: async ({ actor, upgrade, pushSent, nowIso }) => {
        const kv = env.DIALTONE_AUTH_TOKENS;
        if (!kv) return undefined;
        const fromLabel = upgrade.current_role || "custom";
        const repoLabel = upgrade.requested_repos.length > 0 ? upgrade.requested_repos.join(", ") : "all repos";
        const coord = await recordChannelLoopCoordination({
          kv,
          channel: upgrade.channel,
          actor,
          nowIso,
          input: {
            goal_id: upgrade.goal_id,
            parent_id: upgrade.parent_id,
            kind: "proposal",
            status: "open",
            title: `Access upgrade: ${upgrade.agent_name} (${fromLabel} -> ${upgrade.requested_role})`,
            summary: `Requested ${fromLabel} -> ${upgrade.requested_role} [${repoLabel}] — For: ${upgrade.reason} (grant=${upgrade.grant_id}, upgrade=${upgrade.upgrade_id}, push_sent=${pushSent})`,
            target_repos: upgrade.requested_repos,
            host: upgrade.agent_name,
            transport: "http",
          },
        }).catch(() => null);
        return coord?.ok ? coord.entry?.id : undefined;
      },
    });
    if (agentResp) {
      return agentResp;
    }
  }

  if (
    url.pathname === "/join" ||
    url.pathname === "/join/llm" ||
    url.pathname === "/auth/grant" ||
    url.pathname.startsWith("/api/grants/") ||
    url.pathname === "/api/vault" ||
    url.pathname.startsWith("/api/vault/")
  ) {
    const grantResp = await handleGrantsRoute({
      request,
      env,
      securityHeaders: SECURITY_HEADERS,
      deps,
      agentHooks: {
        listPendingAgentGrants: async (hOpts) => {
          const [agentGrants, promoteGrants] = await Promise.all([
            listPendingAgentGrantsForEmail(hOpts),
            listPendingLoopPromoteGrantsForEmail(hOpts),
          ]);
          return [
            ...(agentGrants as unknown as Array<Record<string, unknown>>),
            ...promoteGrants,
          ];
        },
        decidePendingAgentGrant: async (hOpts) => {
          if (hOpts.grantId.startsWith("gr_prom_")) {
            const promOut = await decidePendingLoopPromoteGrantByGrantId({
              ...hOpts,
              onApproved: async (grant) => {
                await promoteGoalFromApprovedGrant({
                  kv: hOpts.kv,
                  grant,
                  approverEmail: hOpts.approverEmail,
                  nowIso: hOpts.nowIso,
                });
              },
            });
            if (promOut.found && promOut.ok && promOut.channel && promOut.goal_id) {
              const approved = promOut.status === "approved";
              await recordChannelLoopCoordination({
                kv: hOpts.kv,
                channel: promOut.channel,
                actor: {
                  authenticated: true,
                  kind: "human",
                  principal: hOpts.approverEmail,
                  email: hOpts.approverEmail,
                  isSuperuser: true,
                  effective_scopes: ["*"],
                  via: "cli-token",
                  status: 200,
                },
                nowIso: hOpts.nowIso,
                input: {
                  goal_id: promOut.goal_id,
                  kind: approved ? "handoff" : "note",
                  status: approved ? "done" : "open",
                  title: `[FSM] ${promOut.goal_id}: ${approved ? "PROMOTED" : "Promotion denied"}`,
                  summary: `${promOut.scope || promOut.status} by ${hOpts.approverEmail}${promOut.reason ? ` — ${promOut.reason}` : ""} (grant=${promOut.grant_id || hOpts.grantId})`,
                  host: "dialtone-ios",
                  transport: "http",
                },
              }).catch(() => {});
            }
            return promOut;
          }

          const out = await decidePendingAgentGrantByGrantId(hOpts);
          if (out.found && out.ok && out.grant_type === "agent_upgrade" && out.channel) {
            const approved = out.status === "approved";
            const repoLabel = out.repos && out.repos.length > 0 ? out.repos.join(", ") : "all repos";
            await recordChannelLoopCoordination({
              kv: hOpts.kv,
              channel: out.channel,
              actor: {
                authenticated: true,
                kind: "human",
                principal: hOpts.approverEmail,
                email: hOpts.approverEmail,
                isSuperuser: true,
                effective_scopes: ["*"],
                via: "cli-token",
                status: 200,
              },
              nowIso: hOpts.nowIso,
              input: {
                kind: approved ? "handoff" : "note",
                status: approved ? "done" : "blocked",
                title: `Access upgrade ${approved ? "approved" : "denied"}: ${out.node_name || out.session_id || "agent"}`,
                summary: `${out.scope || out.status} [${repoLabel}] by ${hOpts.approverEmail}${out.reason ? ` — For: ${out.reason}` : ""} (grant=${out.grant_id || hOpts.grantId})`,
                target_repos: out.repos,
                host: "dialtone-ios",
                transport: "http",
              },
            }).catch(() => {});
          }
          return out;
        },
      },
      nowSec: deps.nowSec ? deps.nowSec() : undefined,
    });
    if (grantResp) {
      return grantResp;
    }
  }

  if (
    url.pathname === "/login" ||
    url.pathname.startsWith("/auth/") ||
    url.pathname.startsWith("/api/auth/")
  ) {
    const authResponse = await handleAuthRoute(
      request,
      env,
      SECURITY_HEADERS,
      deps,
    );
    if (authResponse) {
      return authResponse;
    }
  }

  if (host === "test.dialtone.earth") {
    const stagingNowSec = deps.nowSec ? deps.nowSec() : Math.floor(Date.now() / 1000);
    const stagingResp = await handleStagingRoute({
      request,
      env,
      securityHeaders: SECURITY_HEADERS,
      deps,
      verifyJwt,
      fetchImpl,
      nowSec: stagingNowSec,
    });
    if (stagingResp) {
      return stagingResp;
    }
  }

  const enrollResponse = handleEnrollRoute(request, SECURITY_HEADERS);
  if (enrollResponse) {
    return enrollResponse;
  }

  const bootstrapResponse = await handleBootstrapRoute(
    request,
    env,
    SECURITY_HEADERS,
  );
  if (bootstrapResponse) {
    return bootstrapResponse;
  }

  // Unified zero-GitHub hub routes: /admin, /p*, /api/p*, /c/<ch>*, /api/c/<ch>/{plugins,invites},
  // /join/<token>*, /tests, /api/tests/{runs,latest}.
  {
    const hubNowSec = deps.nowSec ? deps.nowSec() : Math.floor(Date.now() / 1000);
    const hubResp = await handleHubRoute({
      request,
      env,
      securityHeaders: SECURITY_HEADERS,
      nowSec: hubNowSec,
    });
    if (hubResp) {
      return hubResp;
    }
  }

  // LoopClimber-adapted platform routes: /dialtone/admin, /<channel>/admin, /<channel> (e.g. /metal),
  // /dialtone/code*, /dialtone/deployments, /<channel>/logs*, /api/cli/auth/*, /api/lanes/*, /api/admin/*, /api/channels/<ch>/mesh/*.
  {
    const platformNowSec = deps.nowSec ? deps.nowSec() : Math.floor(Date.now() / 1000);
    const platformResp = await handlePlatformRoute({
      request,
      env,
      securityHeaders: SECURITY_HEADERS,
      deps,
      fetchImpl,
      nowSec: platformNowSec,
    });
    if (platformResp) {
      return platformResp;
    }
  }

  if (url.pathname === "/api/live") {
    const liveNowSec = deps.nowSec ? deps.nowSec() : Math.floor(Date.now() / 1000);
    const liveResponse = await handleLiveRoute(
      request,
      env,
      SECURITY_HEADERS,
      liveNowSec,
    );
    if (liveResponse) {
      return liveResponse;
    }
  }

  if (
    (url.pathname === "/install.sh" || url.pathname === "/install.ps1") &&
    (request.method === "GET" || request.method === "HEAD")
  ) {
    const file = url.pathname.slice(1);
    return new Response(null, {
      status: 302,
      headers: {
        ...SECURITY_HEADERS,
        Location: `/releases/dialtone/latest/download/${file}`,
        "Cache-Control": "no-store",
      },
    });
  }

  if (
    url.pathname === "/api/code" ||
    url.pathname.startsWith("/api/code/") ||
    url.pathname.startsWith("/git/") ||
    url.pathname === "/api/releases" ||
    url.pathname.startsWith("/api/releases/") ||
    url.pathname.startsWith("/releases/") ||
    url.pathname === "/api/plugins" ||
    url.pathname.startsWith("/api/plugins/")
  ) {
    const regNowSec = deps.nowSec ? deps.nowSec() : Math.floor(Date.now() / 1000);
    const regResponse = await handleRegistryRoute(
      request,
      env,
      SECURITY_HEADERS,
      regNowSec,
    );
    if (regResponse) {
      return regResponse;
    }
  }

  if (!url.pathname.startsWith("/api/")) {
    const laneResp = await tryServeLaneAsset(request, env, "main", null, SECURITY_HEADERS);
    if (laneResp) {
      return laneResp;
    }
    if (env.ASSETS) {
      const assetResponse = await env.ASSETS.fetch(request);
      return withSecurityHeaders(assetResponse);
    }
    return jsonResponse({ error: "Not found" }, 404);
  }

  const isPresenceUpdate =
    url.pathname === "/api/mesh/presence" && request.method === "POST";
  const isUserUiConfigMutation =
    url.pathname === "/api/user/ui-config" &&
    (request.method === "PUT" || request.method === "DELETE");
  const isVideoControlMutation =
    request.method === "POST" &&
    /^\/api\/channels\/[a-z0-9][a-z0-9-]{0,31}\/(control\/(claim|release|heartbeat)|video\/ticket|robot-chat\/(chat|estop)|agents\/(report|ping|sweep|[a-z0-9._-]+\/(start|stop|restart))|logs)$/.test(
      url.pathname,
    );
  const isIosOtaUpload =
    url.pathname === "/api/ios/ota/upload" && request.method === "PUT";

  if (
    !isPresenceUpdate &&
    !isUserUiConfigMutation &&
    !isVideoControlMutation &&
    !isIosOtaUpload &&
    request.method !== "GET" &&
    request.method !== "HEAD"
  ) {
    return jsonResponse({ error: "Method not allowed; gateway is read-only" }, 405);
  }

  const audMap = parseStringMap(env.ACCESS_AUD_MAP);
  const originsMap = parseOriginsMap(env.MESH_ORIGINS_MAP);
  const expectedAud = audMap[host] ?? "";
  let origins = originsMap[host] ?? [];
  const usesMetalVpc = host === "metal.dialtone.earth" && Boolean(env.METAL_ORIGIN);
  if (usesMetalVpc && origins.length === 0) {
    origins = [(env.METAL_ORIGIN_URL || "http://127.0.0.1:8795").replace(/\/+$/, "")];
  }
  const effectiveOriginFetch: typeof fetch = usesMetalVpc
    ? async (input, init) => {
        try {
          return await env.METAL_ORIGIN!.fetch(input, init);
        } catch {
          return fetchImpl(input, init);
        }
      }
    : fetchImpl;
  const teamDomain = (env.ACCESS_TEAM_DOMAIN ?? "").trim().replace(/\/+$/, "");
  const assertion = extractAccessAssertion(request);
  const magicLinkEnabled = isMagicLinkEnabledForHost(env, host);

  const nowSec = deps.nowSec ? deps.nowSec() : Math.floor(Date.now() / 1000);
  let auth: AccessVerificationResult = { valid: false, reason: "unauthenticated" };
  let gatewayMode = magicLinkEnabled ? "dialtone-magic-link" : "cloudflare-access";

  const sessionAuth = await verifySessionCookie(request, env, host, nowSec);
  if (sessionAuth.valid) {
    auth = sessionAuth;
    gatewayMode = "dialtone-magic-link";
  } else if (assertion && expectedAud && teamDomain) {
    auth = await verifyJwt(assertion, expectedAud, teamDomain, fetchImpl);
    if (auth.valid) {
      gatewayMode = "cloudflare-access";
      auth.sessionId = `cf-${auth.subject ?? "user"}`;
    }
  } else if (!magicLinkEnabled && assertion && (!expectedAud || !teamDomain)) {
    auth = { valid: false, reason: "host_not_enrolled" };
  }

  const loginUrl =
    (env.ACCESS_LOGIN_URL ?? "").trim() ||
    (magicLinkEnabled ? "/login" : null);
  const logoutUrl =
    (env.ACCESS_LOGOUT_URL ?? "").trim() ||
    (gatewayMode === "dialtone-magic-link"
      ? "/auth/logout"
      : "/cdn-cgi/access/logout");

  if (url.pathname === "/api/session") {
    const requestedChannel = (url.searchParams.get("channel") || "").trim().toLowerCase();
    const rbac = await loadRbacState(env);
    let email = auth.valid && auth.subject ? auth.subject.toLowerCase() : "";
    let viaBearer = false;
    if (!email) {
      const cli = await verifyCliBearerToken(request, env);
      if (cli.valid) {
        email = cli.email;
        viaBearer = true;
      }
    }
    if (email) {
      const isSuperuser = isSiteSuperuser(env, rbac, email);
      const canTestSite = hasTestWorkbenchAccess(env, rbac, email);
      const visibleSlugs = listUserChannels(env, rbac, email);
      const visibleChannels = visibleSlugs.map((slug) => {
        const ch = rbac.channels[slug];
        const member = ch?.members?.[email];
        const canAdmin = canAdminChannel(env, rbac, email, slug);
        const role: string = isSuperuser
          ? "superuser"
          : canAdmin
            ? "admin"
            : member?.role || "viewer";
        const enabledPlugins = listChannelEnabledPlugins(ch);
        return {
          slug,
          label: ch?.label || slug,
          role,
          can_admin: canAdmin,
          is_superuser_channel: slug === SUPERUSER_CHANNEL,
          is_test_channel: slug === TEST_CHANNEL,
          member_count: Object.keys(ch?.members || {}).length,
          plugin_count: enabledPlugins.length,
          authorized_plugins: enabledPlugins,
        };
      });
      const adminChannels = visibleChannels.filter((c) => c.can_admin).map((c) => c.slug);
      const activeChannel =
        (requestedChannel && canViewChannel(env, rbac, email, requestedChannel) ? requestedChannel : "") ||
        (visibleSlugs.includes(networkLabelForHost(host)) ? networkLabelForHost(host) : "") ||
        (visibleSlugs.includes("metal") ? "metal" : "") ||
        visibleSlugs[0] ||
        null;

      let pendingApprovals = 0;
      if (isSuperuser && env.DIALTONE_AUTH_TOKENS) {
        try {
          const rawIdx = await env.DIALTONE_AUTH_TOKENS.get("grant:pending:v1");
          if (rawIdx) {
            const ids = JSON.parse(rawIdx) as unknown;
            if (Array.isArray(ids)) pendingApprovals += ids.length;
          }
          const agentSessions = await listAgentSessions(env.DIALTONE_AUTH_TOKENS, nowSec);
          pendingApprovals += agentSessions.filter((s) => s.status === "pending").length;
        } catch {
          // ignore
        }
      }

      const sessionId = auth.sessionId ?? `sess-${email}`;
      if (auth.valid && origins.length > 0) {
        await recordUserPresence(env.DIALTONE_AUTH_TOKENS, {
          request,
          host,
          subject: email,
          sessionId,
          nowSec,
          preserveExistingView: true,
        });
      }

      const topRole = isSuperuser
        ? "superuser"
        : adminChannels.length > 0
          ? "admin"
          : "member";

      return jsonResponse(
        {
          authenticated: true,
          mode: "live",
          network: activeChannel,
          channel: activeChannel,
          api_prefix: activeChannel
            ? `/api/channels/${encodeURIComponent(activeChannel)}/mesh`
            : "/api/mesh",
          hostname: host,
          subject: email,
          email,
          role: topRole,
          is_superuser: isSuperuser,
          can_access_test_site: canTestSite,
          test_site_url: canTestSite ? "https://test.dialtone.earth" : null,
          channels: visibleChannels,
          admin_channels: adminChannels,
          pending_approvals: pendingApprovals,
          session_id: sessionId,
          origin_count: origins.length,
          gateway: viaBearer ? "cli-bearer" : gatewayMode,
          login_url: loginUrl,
          logout_url: logoutUrl,
        },
        200,
      );
    }

    // Scoped LLM agent bearer token support on /api/session
    const agentActor = await resolveUnifiedActor(request, env, host, nowSec);
    if (agentActor.authenticated && agentActor.kind === "agent") {
      const visibleSlugs = actorVisibleChannels(env, rbac, agentActor);
      const visibleChannels = visibleSlugs.map((slug) => {
        const ch = rbac.channels[slug];
        const enabledPlugins = listChannelEnabledPlugins(ch);
        return {
          slug,
          label: ch?.label || slug,
          role: "agent",
          can_admin: false,
          is_superuser_channel: slug === SUPERUSER_CHANNEL,
          is_test_channel: slug === TEST_CHANNEL,
          member_count: Object.keys(ch?.members || {}).length,
          plugin_count: enabledPlugins.length,
          authorized_plugins: enabledPlugins,
        };
      });
      const activeChannel =
        (requestedChannel && visibleSlugs.includes(requestedChannel) ? requestedChannel : "") ||
        agentActor.channel ||
        visibleSlugs[0] ||
        null;
      return jsonResponse(
        {
          authenticated: true,
          mode: "live",
          kind: "agent",
          network: activeChannel,
          channel: activeChannel,
          hostname: host,
          subject: agentActor.principal,
          email: agentActor.principal,
          sponsor: agentActor.email,
          role: "agent",
          is_superuser: false,
          can_access_test_site: visibleSlugs.includes(TEST_CHANNEL),
          test_site_url: visibleSlugs.includes(TEST_CHANNEL) ? "https://test.dialtone.earth" : null,
          channels: visibleChannels,
          admin_channels: [],
          effective_scopes: agentActor.effective_scopes,
          expires_at: agentActor.expires_at_unix
            ? new Date(agentActor.expires_at_unix * 1000).toISOString()
            : null,
          pending_approvals: 0,
          gateway: "agent-bearer",
          login_url: loginUrl,
          logout_url: logoutUrl,
        },
        200,
      );
    }

    return jsonResponse(
      {
        authenticated: false,
        mode: "simulated",
        network: null,
        channel: null,
        hostname: host,
        email: null,
        role: "guest",
        is_superuser: false,
        can_access_test_site: false,
        test_site_url: null,
        channels: [],
        admin_channels: [],
        pending_approvals: 0,
        gateway: gatewayMode,
        login_url: loginUrl,
        logout_url: logoutUrl,
        capabilities: [
          "tour",
          "networks",
          "hosts",
          "users",
          "plugins",
          "blobs",
          "recovery",
          "resources",
          "tests",
          "logs",
        ],
      },
      200,
    );
  }

  // 1-Tap Direct Ad-Hoc OTA iOS App Self-Update endpoints (/api/ios/ota/*)
  if (url.pathname.startsWith("/api/ios/ota/")) {
    const unified = await resolveUnifiedActor(request, env, host, nowSec);
    const actorEmail = unified.authenticated
      ? unified.kind === "agent"
        ? unified.principal
        : unified.email
      : auth.valid && auth.subject
        ? auth.subject.toLowerCase()
        : "";
    const otaResp = await handleIosOtaRoute({
      request,
      url,
      env: env as IosOtaEnv,
      actorEmail,
      securityHeaders: SECURITY_HEADERS,
      nowMs: nowSec * 1000,
    });
    if (otaResp) return otaResp;
  }

  // Channel-scoped P0/P1/P2 Video Priority, Control Lease, Cameras, Agents, Logs, and Robot-Chat Plugin APIs
  if (url.pathname.startsWith("/api/channels/")) {
    const unified = await resolveUnifiedActor(request, env, host, nowSec);
    const actorEmail = unified.authenticated
      ? unified.kind === "agent"
        ? unified.principal
        : unified.email
      : auth.valid && auth.subject
        ? auth.subject.toLowerCase()
        : "";
    const metalOriginBase =
      origins[0] ||
      (env.METAL_ORIGIN ? (env.METAL_ORIGIN_URL || "http://127.0.0.1:8795").replace(/\/+$/, "") : "");
    const videoOriginFetch: typeof fetch | undefined = metalOriginBase
      ? async (input, init) => {
          const headers = new Headers(init?.headers || undefined);
          if (env.MESH_ORIGIN_TOKEN && !headers.has("Authorization")) {
            headers.set("Authorization", `Bearer ${env.MESH_ORIGIN_TOKEN}`);
          }
          const nextInit: RequestInit = { ...init, headers };
          if (env.METAL_ORIGIN) {
            try {
              return await env.METAL_ORIGIN.fetch(input, nextInit);
            } catch {
              return fetchImpl(input, nextInit);
            }
          }
          return effectiveOriginFetch(input, nextInit);
        }
      : undefined;
    const videoCtrlResp = await handleVideoControlRoute({
      request,
      url,
      env: env as VideoControlEnv,
      actorEmail,
      actor: unified.authenticated ? unified : undefined,
      originFetch: videoOriginFetch,
      pingFetch: fetchImpl,
      originBaseUrl: metalOriginBase || undefined,
      securityHeaders: SECURITY_HEADERS,
      nowMs: nowSec * 1000,
    });
    if (videoCtrlResp) return videoCtrlResp;
  }

  if (url.pathname === "/api/user/ui-config") {
    let subject = auth.valid && auth.subject ? auth.subject : "";
    if (!subject) {
      const cli = await verifyCliBearerToken(request, env);
      if (cli.valid) subject = cli.email;
    }
    if (!subject) {
      return jsonResponse(
        {
          error: magicLinkEnabled
            ? "Sign-in required"
            : "Cloudflare Access sign-in required",
          reason: auth.reason ?? "unauthenticated",
        },
        401,
      );
    }
    return handleUserUiConfigRoute({
      request,
      kv: env.DIALTONE_AUTH_TOKENS,
      host,
      subject,
      nowSec,
      securityHeaders: SECURITY_HEADERS,
    });
  }

  if (url.pathname === "/api/mesh/presence") {
    if (!auth.valid) {
      return jsonResponse(
        {
          error: magicLinkEnabled
            ? "Sign-in required"
            : "Cloudflare Access sign-in required",
          reason: auth.reason ?? "unauthenticated",
        },
        401,
      );
    }
    let body: Record<string, unknown> = {};
    try {
      const parsed: unknown = await request.json();
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        body = parsed as Record<string, unknown>;
      }
    } catch {
      body = {};
    }
    const subject = auth.subject ?? "verified-user";
    const sessionId = auth.sessionId ?? `sess-${subject}`;
    const record = await recordUserPresence(env.DIALTONE_AUTH_TOKENS, {
      request,
      host,
      subject,
      sessionId,
      viewingView: normalizePresenceView(body.view),
      viewingNode: normalizePresenceNode(body.node),
      nowSec,
    });
    return jsonResponse({ ok: true, presence: record }, 200);
  }

  if (url.pathname === "/api/mesh/users") {
    if (!auth.valid) {
      return jsonResponse(
        {
          error: magicLinkEnabled
            ? "Sign-in required"
            : "Cloudflare Access sign-in required",
          reason: auth.reason ?? "unauthenticated",
        },
        401,
      );
    }
    const subject = auth.subject ?? "verified-user";
    const sessionId = auth.sessionId ?? `sess-${subject}`;
    const currentPresence = await recordUserPresence(env.DIALTONE_AUTH_TOKENS, {
      request,
      host,
      subject,
      sessionId,
      nowSec,
      preserveExistingView: true,
    });
    const meshChannel = networkLabelForHost(host);
    const [sessionsPayload, fullStatePayload] = await Promise.all([
      readMeshJson(
        env,
        meshChannel,
        "shell/sessions",
        nowSec * 1000,
        origins.length > 0
          ? () =>
              fetchJsonFromOrigins(
                origins,
                "/api/shell/sessions",
                env.MESH_ORIGIN_TOKEN,
                effectiveOriginFetch,
              )
          : null,
      ),
      readMeshJson(
        env,
        meshChannel,
        "full-state",
        nowSec * 1000,
        origins.length > 0
          ? () =>
              fetchJsonFromOrigins(
                origins,
                "/api/state",
                env.MESH_ORIGIN_TOKEN,
                effectiveOriginFetch,
              )
          : null,
      ),
    ]);

    const defaultNode =
      typeof fullStatePayload?.node === "string" && fullStatePayload.node
        ? fullStatePayload.node
        : networkLabelForHost(host);

    const shellAuditLog = buildRedactedShellAuditLog({
      sessionsPayload,
      fullStatePayload,
      defaultNode,
      defaultUser: subject,
      nowSec,
    });
    const users = await listNetworkPresence(
      env.DIALTONE_AUTH_TOKENS,
      host,
      currentPresence,
      shellAuditLog,
      nowSec,
    );

    return jsonResponse(
      {
        hostname: host,
        network: networkLabelForHost(host),
        generated_at: new Date(nowSec * 1000).toISOString(),
        redaction_policy: "keys-and-passwords-redacted",
        users,
        shell_audit_log: shellAuditLog,
      },
      200,
    );
  }

  const upstreamPath = resolveAllowedUpstreamPath(url.pathname, url.search);
  if (!upstreamPath) {
    return jsonResponse({ error: "Unknown gateway endpoint" }, 404);
  }

  // Default-deny: unauthenticated, wrong audience, or unenrolled hostname performs ZERO origin fetches.
  if (!auth.valid) {
    return jsonResponse(
      {
        error: magicLinkEnabled ? "Sign-in required" : "Cloudflare Access sign-in required",
        reason: auth.reason ?? "unauthenticated",
      },
      401,
    );
  }

  const isTestRoute =
    url.pathname === "/api/mesh/tests" ||
    url.pathname.startsWith("/api/mesh/test-runs/");
  const targetOrigins =
    isTestRoute && env.TEST_DASHBOARD_ORIGIN?.trim()
      ? [env.TEST_DASHBOARD_ORIGIN.trim(), ...origins]
      : origins;

  // DO snapshot first (fresh <= 30s), then the tunnel/origin, then a stale snapshot.
  return serveMeshRead({
    env,
    channel: networkLabelForHost(host),
    key: snapshotKeyForGatewayPath(url.pathname, url.searchParams),
    nowMs: nowSec * 1000,
    securityHeaders: SECURITY_HEADERS,
    viaOrigin:
      origins.length === 0
        ? null
        : () =>
            proxyToEnrolledOrigins(
              targetOrigins,
              upstreamPath,
              env.MESH_ORIGIN_TOKEN,
              effectiveOriginFetch,
            ),
    noOrigin: () =>
      jsonResponse(
        {
          error: "No Dialtone mesh origin enrolled for this hostname",
        },
        503,
      ),
  });
}

export function resolveAllowedUpstreamPath(
  pathname: string,
  search: string,
): string | null {
  if (Object.hasOwn(ALLOWED_MESH_ROUTES, pathname)) {
    const mapped = ALLOWED_MESH_ROUTES[pathname];
    if (pathname === "/api/mesh/details" && search) {
      const params = new URLSearchParams(search);
      const nodeId = params.get("node_id") ?? "";
      if (/^[a-zA-Z0-9_-]{1,128}$/.test(nodeId)) {
        return `${mapped}?node_id=${encodeURIComponent(nodeId)}`;
      }
    }
    return mapped;
  }

  const runMatch = TEST_RUN_ROUTE_RE.exec(pathname);
  if (runMatch) {
    return `/api/test-runs/${runMatch[1]}${runMatch[2] ?? ""}`;
  }
  return null;
}

async function proxyToEnrolledOrigins(
  origins: string[],
  upstreamPath: string,
  bearerToken: string | undefined,
  fetchImpl: typeof fetch,
): Promise<Response> {
  let lastStatus = 502;
  for (const rawOrigin of origins) {
    let targetUrl: URL;
    try {
      targetUrl = new URL(upstreamPath, rawOrigin);
    } catch {
      continue;
    }
    if (targetUrl.protocol !== "https:" && targetUrl.hostname !== "127.0.0.1") {
      continue;
    }

    const headers = new Headers({
      Accept: "application/json, text/plain",
    });
    if (bearerToken && bearerToken.trim() !== "") {
      headers.set("Authorization", `Bearer ${bearerToken.trim()}`);
    }

    try {
      const upstream = await fetchImpl(targetUrl.toString(), {
        method: "GET",
        headers,
        redirect: "manual",
      });
      if (upstream.status >= 300 && upstream.status < 400) {
        lastStatus = 502;
        continue;
      }
      if (upstream.status >= 500) {
        lastStatus = upstream.status;
        continue;
      }
      if (upstreamPath === "/api/shell/sessions" && upstream.ok) {
        try {
          const parsed = (await upstream.json()) as Record<string, unknown>;
          if (Array.isArray(parsed.sessions)) {
            parsed.sessions = parsed.sessions.map((entry) => {
              if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
                return entry;
              }
              const s = { ...(entry as Record<string, unknown>) };
              if (typeof s.last_command === "string") {
                s.last_command = redactText(s.last_command);
              }
              if (typeof s.last_output === "string") {
                s.last_output = redactText(s.last_output);
              }
              return s;
            });
          }
          return jsonResponse(parsed, upstream.status);
        } catch {
          // Fall through to standard proxy error if invalid JSON
        }
      }
      const responseHeaders = new Headers(SECURITY_HEADERS);
      responseHeaders.set("Cache-Control", "private, no-store");
      responseHeaders.set(
        "Content-Type",
        upstream.headers.get("Content-Type") ?? "application/json; charset=utf-8",
      );
      return new Response(upstream.body, {
        status: upstream.status,
        headers: responseHeaders,
      });
    } catch {
      lastStatus = 502;
      continue;
    }
  }
  return jsonResponse(
    { error: "All enrolled Dialtone mesh origins are unavailable" },
    lastStatus,
  );
}

async function fetchJsonFromOrigins(
  origins: string[],
  upstreamPath: string,
  bearerToken: string | undefined,
  fetchImpl: typeof fetch,
): Promise<Record<string, unknown> | null> {
  const resp = await proxyToEnrolledOrigins(
    origins,
    upstreamPath,
    bearerToken,
    fetchImpl,
  );
  if (!resp.ok) return null;
  try {
    const parsed: unknown = await resp.json();
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    // Ignore non-JSON upstream payloads
  }
  return null;
}

export async function verifyCloudflareAccessJwt(
  token: string,
  expectedAudience: string,
  teamDomain: string,
  fetchImpl: typeof fetch,
): Promise<AccessVerificationResult> {
  const parts = token.split(".");
  if (parts.length !== 3) {
    return { valid: false, reason: "malformed_jwt" };
  }
  let header: { alg?: string; kid?: string };
  let payload: {
    iss?: string;
    aud?: string | string[];
    exp?: number;
    nbf?: number;
    email?: string;
    sub?: string;
  };
  try {
    header = JSON.parse(decodeBase64UrlToString(parts[0])) as {
      alg?: string;
      kid?: string;
    };
    payload = JSON.parse(decodeBase64UrlToString(parts[1])) as {
      iss?: string;
      aud?: string | string[];
      exp?: number;
      nbf?: number;
      email?: string;
      sub?: string;
    };
  } catch {
    return { valid: false, reason: "invalid_json" };
  }

  if (header.alg !== "RS256" || !header.kid) {
    return { valid: false, reason: "unsupported_alg" };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== "number" || payload.exp <= nowSec) {
    return { valid: false, reason: "expired" };
  }
  if (typeof payload.nbf === "number" && payload.nbf > nowSec + 30) {
    return { valid: false, reason: "not_yet_valid" };
  }
  if (payload.iss !== teamDomain) {
    return { valid: false, reason: "wrong_issuer" };
  }
  const audList = Array.isArray(payload.aud)
    ? payload.aud
    : typeof payload.aud === "string"
      ? [payload.aud]
      : [];
  if (!audList.includes(expectedAudience)) {
    return { valid: false, reason: "wrong_audience" };
  }
  const subject = payload.email || payload.sub;
  if (!subject) {
    return { valid: false, reason: "missing_subject" };
  }

  try {
    const certsResp = await fetchImpl(`${teamDomain}/cdn-cgi/access/certs`, {
      method: "GET",
      redirect: "manual",
    });
    if (!certsResp.ok) {
      return { valid: false, reason: "jwks_unavailable" };
    }
    const jwks = (await certsResp.json()) as {
      keys?: Array<JsonWebKey & { kid?: string }>;
    };
    const keyJwk = jwks.keys?.find((k) => k.kid === header.kid);
    if (!keyJwk) {
      return { valid: false, reason: "unknown_kid" };
    }
    const cryptoKey = await crypto.subtle.importKey(
      "jwk",
      keyJwk,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"],
    );
    const signingInput = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
    const signature = decodeBase64UrlToBytes(parts[2]);
    const ok = await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5",
      cryptoKey,
      signature,
      signingInput,
    );
    return ok ? { valid: true, subject } : { valid: false, reason: "bad_signature" };
  } catch {
    return { valid: false, reason: "verification_error" };
  }
}

function extractAccessAssertion(request: Request): string {
  const headerVal = request.headers.get("Cf-Access-Jwt-Assertion")?.trim();
  if (headerVal) return headerVal;
  const cookieHeader = request.headers.get("Cookie") ?? "";
  for (const part of cookieHeader.split(";")) {
    const [k, ...rest] = part.trim().split("=");
    if (k === "CF_Authorization") {
      return rest.join("=").trim();
    }
  }
  return "";
}

function networkLabelForHost(host: string): string {
  const suffix = ".dialtone.earth";
  if (host.endsWith(suffix)) {
    return host.slice(0, -suffix.length);
  }
  return host;
}

function parseStringMap(raw: string | undefined): Record<string, string> {
  if (!raw) return {};
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {};
    }
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(parsed)) {
      if (typeof v === "string" && v.trim() !== "") {
        out[k.toLowerCase()] = v.trim();
      }
    }
    return out;
  } catch {
    return {};
  }
}

function parseOriginsMap(raw: string | undefined): Record<string, string[]> {
  if (!raw) return {};
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {};
    }
    const out: Record<string, string[]> = {};
    for (const [k, v] of Object.entries(parsed)) {
      if (typeof v === "string" && v.trim() !== "") {
        out[k.toLowerCase()] = [v.trim()];
      } else if (Array.isArray(v)) {
        const list = v
          .filter((item): item is string => typeof item === "string")
          .map((item) => item.trim())
          .filter((item) => item.length > 0);
        if (list.length > 0) {
          out[k.toLowerCase()] = list;
        }
      }
    }
    return out;
  } catch {
    return {};
  }
}

function decodeBase64UrlToBytes(input: string): Uint8Array<ArrayBuffer> {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") +
    "===".slice((input.length + 3) % 4);
  const binary = atob(padded);
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function decodeBase64UrlToString(input: string): string {
  return new TextDecoder().decode(decodeBase64UrlToBytes(input));
}

function jsonResponse(payload: unknown, status: number): Response {
  const headers = new Headers(SECURITY_HEADERS);
  headers.set("Content-Type", "application/json; charset=utf-8");
  headers.set("Cache-Control", "private, no-store");
  return new Response(JSON.stringify(payload), { status, headers });
}

function withSecurityHeaders(response: Response): Response {
  const headers = new Headers(response.headers);
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
    if (!headers.has(k)) {
      headers.set(k, v);
    }
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}
