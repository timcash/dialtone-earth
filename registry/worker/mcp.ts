import {
  actorCanReadRepo,
  actorCanWriteRepo,
  actorHasScope,
  actorVisibleChannels,
  listAgentSessions,
  listRevocations,
  resolveUnifiedActor,
  type UnifiedActor,
} from "./agent-auth.ts";
import {
  appendChannelLogEntries,
  filterSortPaginateLogs,
  loadChannelLogs,
  type ChannelLogInput,
} from "./channel-logs.ts";
import { buildLlmsTxt, buildReadmeMarkdown } from "./docs.ts";
import type { GatewayEnv } from "./gateway.ts";
import {
  listActiveGrantsForChannels,
  listSigningKeysPublic,
  listVaultKeyServices,
} from "./grants.ts";
import {
  deepRedact,
  readMeshJson,
  readMeshSnapshotStatus,
} from "./mesh-snapshots.ts";
import {
  SUPERUSER_CHANNEL,
  canAdminChannel,
  isValidChannelSlug,
  loadRbacState,
  type RbacState,
} from "./rbac.ts";
import {
  listHostedCodeRepos,
  listHostedPluginNames,
  readHostedPluginRecord,
  readLatestReleaseForRepo,
} from "./registry.ts";

const MCP_PROTOCOL_VERSION = "2025-03-26";
const MCP_SERVER_INFO = {
  name: "dialtone-earth-mcp",
  version: "1.0.0",
};

interface McpToolDef {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

const BASE_TOOLS: McpToolDef[] = [
  {
    name: "whoami",
    description:
      "Inspect your verified dialtone.earth identity, principal kind (human or agent), superuser status, visible channels, administered channels, and effective RBAC scopes.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "get_readme",
    description:
      "Read canonical dialtone.earth documentation (overview, mcp, cli, logs, plugins, assembler, or auth).",
    inputSchema: {
      type: "object",
      properties: {
        topic: {
          type: "string",
          enum: ["overview", "mcp", "cli", "logs", "plugins", "assembler", "auth"],
          description: "Documentation section to retrieve (default: overview)",
        },
      },
    },
  },
  {
    name: "list_channels",
    description:
      "List Dialtone channels you have explicit access control for, including authorized plugin versions and default plugins. Full member lists are included only for channels you administer.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "get_channel_mesh",
    description:
      "Read the latest redacted mesh snapshot (live peers, beats, and probe health) for a channel you have access to.",
    inputSchema: {
      type: "object",
      properties: {
        channel: {
          type: "string",
          description: "Channel slug (e.g. metal, test)",
        },
      },
      required: ["channel"],
    },
  },
  {
    name: "list_plugins",
    description:
      "List authorized plugins for a channel you can access (or all visible channels) along with hosted plugin catalog metadata.",
    inputSchema: {
      type: "object",
      properties: {
        channel: {
          type: "string",
          description: "Optional channel slug to filter authorized plugins",
        },
      },
    },
  },
  {
    name: "query_logs",
    description:
      "Query centralized lazy-loaded Dialtone logs for an authorized channel with host, plugin, user, level, kind, substring search, sorting, facets, and cursor pagination.",
    inputSchema: {
      type: "object",
      properties: {
        channel: { type: "string", description: "Channel slug (default: first visible channel, e.g. metal)" },
        host: { type: "string", description: "Optional host filter (CSV supported)" },
        plugin: { type: "string", description: "Optional plugin filter (CSV supported)" },
        user: { type: "string", description: "Optional user/actor filter (CSV supported)" },
        level: { type: "string", description: "Optional level filter (debug|info|warn|error)" },
        kind: { type: "string", description: "Optional kind filter (install|error|event|auth|plugin|video|system)" },
        q: { type: "string", description: "Optional full-text substring search" },
        since: { type: "string", description: "Optional ISO-8601 lower timestamp bound" },
        sort: {
          type: "string",
          enum: ["ts_desc", "ts_asc", "level_desc", "host_asc", "plugin_asc", "user_asc"],
          description: "Sort order (default: ts_desc)",
        },
        limit: { type: "integer", minimum: 1, maximum: 100, description: "Page size (default: 30)" },
        cursor: { type: "string", description: "Pagination offset cursor from previous response" },
        include_facets: { type: "boolean", description: "Include host/plugin/user/kind/level facets (default: true)" },
      },
    },
  },
  {
    name: "emit_log",
    description:
      "Emit a structured, secret-redacted coordination or event log entry to an authorized channel. Requires channel admin/editor role or an active approved agent token on that channel. Caller identity is stamped automatically.",
    inputSchema: {
      type: "object",
      properties: {
        channel: { type: "string", description: "Target channel slug (e.g. metal)" },
        message: { type: "string", description: "Aligned event or coordination log message" },
        level: { type: "string", enum: ["debug", "info", "warn", "error"], description: "Log severity (default: info)" },
        kind: {
          type: "string",
          enum: ["install", "error", "event", "auth", "plugin", "video", "system"],
          description: "Structured log category (default: event)",
        },
        plugin: { type: "string", description: "Plugin or component name (default: mcp)" },
        host: { type: "string", description: "Originating host or agent node name (default: mcp-client)" },
        code: { type: "string", description: "Short machine-readable event code (e.g. COORD_TICK, BUILD_PASS)" },
        detail: { type: "string", description: "Optional extra detail text (secret-redacted)" },
      },
      required: ["channel", "message"],
    },
  },
  {
    name: "list_repos",
    description:
      "List canonical Cloudflare R2 code repositories you have explicit read or write RBAC permission for, including bundle download endpoints and latest release tags.",
    inputSchema: { type: "object", properties: {} },
  },
];

const ADMIN_TOOLS: McpToolDef[] = [
  {
    name: "list_grants_and_sessions",
    description:
      "Audit active channel grants, agent sessions, and recent revocations across channels you administer (metadata only, zero secrets).",
    inputSchema: {
      type: "object",
      properties: {
        channel: { type: "string", description: "Optional channel slug filter" },
      },
    },
  },
];

const SUPERUSER_TOOLS: McpToolDef[] = [
  {
    name: "list_keys_metadata",
    description:
      "Superuser-only: inspect non-secret signing key and vault service metadata (key IDs, versions, rotation timestamps — never returns raw secret values).",
    inputSchema: { type: "object", properties: {} },
  },
];

interface AuthorizedMcpContext {
  actor: UnifiedActor;
  rbac: RbacState;
  visibleChannels: string[];
  adminChannels: string[];
  origin: string;
}

function mcpCorsHeaders(securityHeaders: Record<string, string>): Record<string, string> {
  return {
    ...securityHeaders,
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, Mcp-Session-Id, Accept",
    "Cache-Control": "private, no-store",
  };
}

function mcpJsonResp(
  payload: unknown,
  status: number,
  securityHeaders: Record<string, string>,
  extraHeaders: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(payload, null, 2) + "\n", {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...mcpCorsHeaders(securityHeaders),
      ...extraHeaders,
    },
  });
}

function rpcResult(
  id: unknown,
  result: unknown,
  securityHeaders: Record<string, string>,
): Response {
  return mcpJsonResp({ jsonrpc: "2.0", id: id ?? null, result }, 200, securityHeaders);
}

function rpcError(
  id: unknown,
  code: number,
  message: string,
  securityHeaders: Record<string, string>,
  httpStatus = 200,
  data?: unknown,
  extraHeaders: Record<string, string> = {},
): Response {
  return mcpJsonResp(
    {
      jsonrpc: "2.0",
      id: id ?? null,
      error: data !== undefined ? { code, message, data } : { code, message },
    },
    httpStatus,
    securityHeaders,
    extraHeaders,
  );
}

function toolOk(data: unknown): {
  content: Array<{ type: "text"; text: string }>;
  structuredContent?: unknown;
} {
  const text = typeof data === "string" ? data : JSON.stringify(data, null, 2);
  return {
    content: [{ type: "text", text }],
    ...(typeof data === "object" && data !== null ? { structuredContent: data } : {}),
  };
}

function toolErr(message: string): {
  isError: true;
  content: Array<{ type: "text"; text: string }>;
} {
  return {
    isError: true,
    content: [{ type: "text", text: message }],
  };
}

function actorCanEmitLog(
  env: GatewayEnv,
  ctx: AuthorizedMcpContext,
  channel: string,
): { allowed: boolean; reason?: string } {
  if (!ctx.visibleChannels.includes(channel) && !ctx.actor.isSuperuser) {
    return { allowed: false, reason: `Forbidden: no access to channel '${channel}'` };
  }
  if (ctx.actor.isSuperuser) return { allowed: true };
  if (ctx.actor.kind === "human") {
    if (canAdminChannel(env, ctx.rbac, ctx.actor.email, channel)) {
      return { allowed: true };
    }
    const role = ctx.rbac.channels[channel]?.members?.[ctx.actor.email.toLowerCase()]?.role;
    if (role === "admin" || role === "editor") {
      return { allowed: true };
    }
    return {
      allowed: false,
      reason: `Forbidden: channel admin or editor role required to emit logs on #${channel} (your role is '${role || "none"}')`,
    };
  }
  // Approved scoped agent token on this channel
  const hasChannelScope =
    actorHasScope(ctx.actor, `channel:read@${channel}`) ||
    actorHasScope(ctx.actor, `agent:control@${channel}`) ||
    actorHasScope(ctx.actor, `agent:read@${channel}`) ||
    actorHasScope(ctx.actor, `robot-chat:use@${channel}`);
  if (!hasChannelScope) {
    return { allowed: false, reason: `Forbidden: agent lacks scope on channel '${channel}'` };
  }
  return { allowed: true };
}

function visibleToolsForContext(ctx: AuthorizedMcpContext): McpToolDef[] {
  const tools = [...BASE_TOOLS];
  if (ctx.actor.isSuperuser || ctx.adminChannels.length > 0) {
    tools.push(...ADMIN_TOOLS);
  }
  if (ctx.actor.isSuperuser) {
    tools.push(...SUPERUSER_TOOLS);
  }
  return tools;
}

function visibleResourcesForContext(ctx: AuthorizedMcpContext) {
  const resources: Array<{
    uri: string;
    name: string;
    description: string;
    mimeType: string;
  }> = [
    {
      uri: "dialtone://readme",
      name: "dialtone.earth README",
      description: "Canonical engineering guide for dialtone.earth, Dialtone CLI, plugins, logs, and MCP.",
      mimeType: "text/markdown",
    },
    {
      uri: "dialtone://llms.txt",
      name: "dialtone.earth llms.txt",
      description: "Compact LLM index of dialtone.earth endpoints and capabilities.",
      mimeType: "text/plain",
    },
  ];
  for (const ch of ctx.visibleChannels) {
    resources.push({
      uri: `dialtone://channels/${ch}/logs`,
      name: `#${ch} recent channel logs`,
      description: `Latest 25 structured logs for channel #${ch}.`,
      mimeType: "application/json",
    });
  }
  return resources;
}

async function authorizeMcpCaller(
  request: Request,
  env: GatewayEnv,
  host: string,
  nowSec: number,
  securityHeaders: Record<string, string>,
  rpcId: unknown,
): Promise<{ ctx?: AuthorizedMcpContext; errorResponse?: Response }> {
  const url = new URL(request.url);
  const origin = `${url.protocol}//${url.host}`.replace(/\/+$/, "");
  const actor = await resolveUnifiedActor(request, env, host, nowSec);

  if (!actor.authenticated) {
    return {
      errorResponse: rpcError(
        rpcId,
        -32001,
        actor.error ||
          "Authentication required: only users and agents granted access control on dialtone.earth may use /mcp.",
        securityHeaders,
        401,
        { docs: `${origin}/readme`, llms: `${origin}/llms.txt` },
        { "WWW-Authenticate": `Bearer realm="dialtone.earth"` },
      ),
    };
  }

  const rbac = await loadRbacState(env);
  const visibleChannels = actorVisibleChannels(env, rbac, actor);
  const adminChannels =
    actor.kind === "human"
      ? visibleChannels.filter((ch) => canAdminChannel(env, rbac, actor.email, ch))
      : visibleChannels.filter((ch) => actorHasScope(actor, `channel:admin@${ch}`));

  // Strictly enforce explicit RBAC access control:
  // Caller must be superuser, have access to at least one channel, OR hold explicit non-empty RBAC scopes (e.g. repo or approved agent grant).
  const hasExplicitAccess =
    actor.isSuperuser ||
    visibleChannels.length > 0 ||
    actor.effective_scopes.length > 0;

  if (!hasExplicitAccess) {
    return {
      errorResponse: rpcError(
        rpcId,
        -32003,
        "Forbidden: your account has not been granted access control on dialtone.earth. Ask the site superuser to assign channel, repo, or agent access.",
        securityHeaders,
        403,
        { principal: actor.principal, docs: `${origin}/readme` },
      ),
    };
  }

  return {
    ctx: {
      actor,
      rbac,
      visibleChannels,
      adminChannels,
      origin,
    },
  };
}

async function executeMcpTool(
  name: string,
  args: Record<string, unknown>,
  ctx: AuthorizedMcpContext,
  env: GatewayEnv,
  nowSec: number,
): Promise<{
  isError?: true;
  content: Array<{ type: "text"; text: string }>;
  structuredContent?: unknown;
}> {
  const kv = env.DIALTONE_AUTH_TOKENS;

  switch (name) {
    case "whoami": {
      return toolOk({
        principal: ctx.actor.principal,
        email: ctx.actor.email,
        kind: ctx.actor.kind,
        via: ctx.actor.via,
        is_superuser: ctx.actor.isSuperuser,
        visible_channels: ctx.visibleChannels,
        admin_channels: ctx.adminChannels,
        effective_scopes: ctx.actor.effective_scopes,
        ...(ctx.actor.agent_name ? { agent_name: ctx.actor.agent_name } : {}),
        ...(ctx.actor.session_id ? { session_id: ctx.actor.session_id } : {}),
        ...(ctx.actor.expires_at_unix ? { expires_at_unix: ctx.actor.expires_at_unix } : {}),
      });
    }

    case "get_readme": {
      const topic = typeof args.topic === "string" ? args.topic : "overview";
      return toolOk(buildReadmeMarkdown(ctx.origin, topic));
    }

    case "list_channels": {
      const channels = ctx.visibleChannels
        .map((slug) => {
          const ch = ctx.rbac.channels[slug];
          if (!ch) return null;
          const isAdmin = ctx.actor.isSuperuser || ctx.adminChannels.includes(slug);
          return {
            slug: ch.slug,
            label: ch.label,
            is_admin: isAdmin,
            default_plugins: ch.default_plugins || [],
            authorized_plugins: ch.authorized_plugins || {},
            member_count: Object.keys(ch.members || {}).length,
            ...(isAdmin ? { members: Object.values(ch.members || {}) } : {}),
            updated_at: ch.updated_at,
          };
        })
        .filter(Boolean);
      return toolOk({ count: channels.length, channels });
    }

    case "get_channel_mesh": {
      const channel = String(args.channel || "").trim().toLowerCase();
      if (!channel || !isValidChannelSlug(channel)) {
        return toolErr("Invalid channel slug.");
      }
      if (!ctx.actor.isSuperuser && !ctx.visibleChannels.includes(channel)) {
        return toolErr(`Forbidden: you do not have access to channel '${channel}'.`);
      }
      const [status, meshData, probeData] = await Promise.all([
        readMeshSnapshotStatus(env, channel, nowSec * 1000).catch(() => null),
        readMeshJson(env, channel, "state", nowSec * 1000, null).catch(() => null),
        readMeshJson(env, channel, "probe", nowSec * 1000, null).catch(() => null),
      ]);
      return toolOk({
        channel,
        snapshot_status: status ? deepRedact(status) : null,
        mesh: meshData ? deepRedact(meshData) : null,
        probe: probeData ? deepRedact(probeData) : null,
      });
    }

    case "list_plugins": {
      const requestedChannel =
        typeof args.channel === "string" && args.channel.trim()
          ? args.channel.trim().toLowerCase()
          : "";
      if (requestedChannel) {
        if (!ctx.actor.isSuperuser && !ctx.visibleChannels.includes(requestedChannel)) {
          return toolErr(`Forbidden: you do not have access to channel '${requestedChannel}'.`);
        }
      }
      const targetChannels = requestedChannel ? [requestedChannel] : ctx.visibleChannels;
      const byChannel: Record<string, unknown> = {};
      for (const ch of targetChannels) {
        const rec = ctx.rbac.channels[ch];
        if (!rec) continue;
        byChannel[ch] = {
          default_plugins: rec.default_plugins || [],
          authorized_plugins: rec.authorized_plugins || {},
        };
      }
      const hostedNames = await listHostedPluginNames(kv);
      const hostedRecords = (
        await Promise.all(hostedNames.map((n) => readHostedPluginRecord(kv, n)))
      ).filter(Boolean);
      return toolOk({
        channels: byChannel,
        hosted_plugins: hostedRecords,
      });
    }

    case "query_logs": {
      const defaultChannel =
        ctx.visibleChannels.includes("metal")
          ? "metal"
          : ctx.visibleChannels.find((c) => c !== SUPERUSER_CHANNEL) || ctx.visibleChannels[0] || "";
      const channel = String(args.channel || defaultChannel).trim().toLowerCase();
      if (!channel || !isValidChannelSlug(channel)) {
        return toolErr("No valid accessible channel specified.");
      }
      if (!ctx.actor.isSuperuser && !ctx.visibleChannels.includes(channel)) {
        return toolErr(`Forbidden: you do not have access to logs for channel '${channel}'.`);
      }
      const all = await loadChannelLogs(kv, channel);
      const sp = new URLSearchParams();
      if (typeof args.host === "string" && args.host) sp.set("host", args.host);
      if (typeof args.plugin === "string" && args.plugin) sp.set("plugin", args.plugin);
      if (typeof args.user === "string" && args.user) sp.set("user", args.user);
      if (typeof args.level === "string" && args.level) sp.set("level", args.level);
      if (typeof args.kind === "string" && args.kind) sp.set("kind", args.kind);
      if (typeof args.q === "string" && args.q) sp.set("q", args.q);
      if (typeof args.since === "string" && args.since) sp.set("since", args.since);
      if (typeof args.sort === "string" && args.sort) sp.set("sort", args.sort);
      if (typeof args.limit === "number" && Number.isFinite(args.limit)) {
        sp.set("limit", String(Math.trunc(args.limit)));
      }
      if (typeof args.cursor === "string" && args.cursor) sp.set("cursor", args.cursor);
      if (args.include_facets === false) sp.set("include_facets", "0");
      return toolOk(filterSortPaginateLogs({ channel, all, searchParams: sp }));
    }

    case "emit_log": {
      const channel = String(args.channel || "").trim().toLowerCase();
      const message = String(args.message || "").trim();
      if (!channel || !isValidChannelSlug(channel)) {
        return toolErr("Valid channel slug is required.");
      }
      if (!message) {
        return toolErr("Non-empty message is required.");
      }
      const perm = actorCanEmitLog(env, ctx, channel);
      if (!perm.allowed) {
        return toolErr(perm.reason || `Forbidden on channel '${channel}'.`);
      }
      const item: ChannelLogInput = {
        message,
        level: typeof args.level === "string" ? args.level : "info",
        kind: typeof args.kind === "string" ? args.kind : "event",
        plugin: typeof args.plugin === "string" && args.plugin.trim() ? args.plugin.trim() : "mcp",
        host:
          typeof args.host === "string" && args.host.trim()
            ? args.host.trim()
            : ctx.actor.agent_name || "mcp-client",
        // Always stamp verified principal so callers cannot spoof another user.
        user: ctx.actor.principal,
        ...(typeof args.code === "string" && args.code.trim() ? { code: args.code.trim() } : {}),
        ...(typeof args.detail === "string" && args.detail.trim() ? { detail: args.detail.trim() } : {}),
      };
      const added = await appendChannelLogEntries(kv, channel, [item], {
        host: item.host,
        plugin: item.plugin,
        user: ctx.actor.principal,
        nowIso: new Date(nowSec * 1000).toISOString(),
      });
      return toolOk({
        ok: true,
        channel,
        accepted: added.length,
        entry: added[0] ?? null,
      });
    }

    case "list_repos": {
      const allRepos = await listHostedCodeRepos(kv);
      const allowed = allRepos.filter((r) => actorCanReadRepo(env, ctx.rbac, ctx.actor, r.name));
      const enriched = await Promise.all(
        allowed.map(async (r) => {
          const latest = await readLatestReleaseForRepo(kv, r.name).catch(() => null);
          return {
            name: r.name,
            default_branch: r.default_branch,
            can_write: actorCanWriteRepo(env, ctx.rbac, ctx.actor, r.name),
            updated_at: r.updated_at,
            latest_release: latest ? { tag: latest.tag, sha: latest.sha, created_at: latest.created_at } : null,
            bundle_url: `${ctx.origin}/api/code/${encodeURIComponent(r.name)}/bundle?branch=${encodeURIComponent(r.default_branch || "main")}`,
            push_url: `${ctx.origin}/api/code/${encodeURIComponent(r.name)}/push`,
          };
        }),
      );
      return toolOk({ count: enriched.length, repos: enriched });
    }

    case "list_grants_and_sessions": {
      if (!ctx.actor.isSuperuser && ctx.adminChannels.length === 0) {
        return toolErr("Forbidden: channel admin or superuser access required to inspect grants and sessions.");
      }
      const reqChannel =
        typeof args.channel === "string" && args.channel.trim()
          ? args.channel.trim().toLowerCase()
          : "";
      let scopeChannels = ctx.actor.isSuperuser ? Object.keys(ctx.rbac.channels) : ctx.adminChannels;
      if (reqChannel) {
        if (!ctx.actor.isSuperuser && !ctx.adminChannels.includes(reqChannel)) {
          return toolErr(`Forbidden: you are not an admin of channel '${reqChannel}'.`);
        }
        scopeChannels = [reqChannel];
      }
      const [activeGrants, allSessions, allRevocations] = await Promise.all([
        listActiveGrantsForChannels(kv, scopeChannels, nowSec),
        listAgentSessions(kv, nowSec),
        listRevocations(kv),
      ]);
      const channelSet = new Set(scopeChannels);
      const filteredSessions = allSessions
        .filter((s) => (reqChannel ? s.channel === reqChannel : ctx.actor.isSuperuser || channelSet.has(s.channel)))
        .map((s) => ({
          session_id: s.session_id,
          grant_id: s.grant_id,
          principal: s.principal,
          agent_name: s.agent_name,
          channel: s.channel,
          sponsor: s.sponsor,
          status: s.status,
          effective_scopes: s.effective_scopes,
          created_at: s.created_at,
          expires_at: s.expires_at,
          revoked_at: s.revoked_at,
        }));
      const filteredRevocations = allRevocations.filter(
        (r) => ctx.actor.isSuperuser || channelSet.has(r.channel),
      );
      return toolOk({
        channels: scopeChannels,
        active_grants: activeGrants,
        agent_sessions: filteredSessions,
        recent_revocations: filteredRevocations.slice(0, 30),
      });
    }

    case "list_keys_metadata": {
      if (!ctx.actor.isSuperuser) {
        return toolErr("Forbidden: superuser access required to inspect signing keys and vault metadata.");
      }
      const [signingKeys, vaultServices] = await Promise.all([
        listSigningKeysPublic(env),
        listVaultKeyServices(kv),
      ]);
      return toolOk({
        note: "Metadata only — secret bytes are never exposed via MCP.",
        signing_keys: signingKeys,
        vault_services: vaultServices,
      });
    }

    default:
      return toolErr(`Unknown tool: ${name}`);
  }
}

export async function handleMcpRoute(opts: {
  request: Request;
  env: GatewayEnv;
  securityHeaders: Record<string, string>;
  nowSec?: number;
}): Promise<Response | null> {
  const { request, env, securityHeaders } = opts;
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  if (path !== "/mcp") {
    return null;
  }

  if (request.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: mcpCorsHeaders(securityHeaders),
    });
  }

  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
  const host = url.hostname.toLowerCase();

  if (request.method === "GET") {
    const auth = await authorizeMcpCaller(request, env, host, nowSec, securityHeaders, null);
    if (auth.errorResponse) return auth.errorResponse;
    const ctx = auth.ctx!;
    const accept = (request.headers.get("Accept") || "").toLowerCase();
    if (accept.includes("text/event-stream") && !accept.includes("application/json")) {
      return mcpJsonResp(
        { ok: false, error: "Server-initiated SSE stream not supported; send JSON-RPC POST requests to /mcp." },
        405,
        securityHeaders,
        { Allow: "GET, POST, OPTIONS" },
      );
    }
    return mcpJsonResp(
      {
        ok: true,
        server: MCP_SERVER_INFO,
        protocolVersion: MCP_PROTOCOL_VERSION,
        principal: ctx.actor.principal,
        is_superuser: ctx.actor.isSuperuser,
        visible_channels: ctx.visibleChannels,
        tools: visibleToolsForContext(ctx).map((t) => t.name),
        docs: `${ctx.origin}/readme`,
        llms: `${ctx.origin}/llms.txt`,
      },
      200,
      securityHeaders,
    );
  }

  if (request.method !== "POST") {
    return mcpJsonResp(
      { ok: false, error: "Method not allowed" },
      405,
      securityHeaders,
      { Allow: "GET, POST, OPTIONS" },
    );
  }

  let body: {
    jsonrpc?: string;
    id?: unknown;
    method?: string;
    params?: Record<string, unknown>;
  };
  try {
    body = (await request.json()) as typeof body;
  } catch {
    // Still require auth before revealing detailed parse state or leaking anything.
    const auth = await authorizeMcpCaller(request, env, host, nowSec, securityHeaders, null);
    if (auth.errorResponse) return auth.errorResponse;
    return rpcError(null, -32700, "Parse error: invalid JSON body", securityHeaders, 400);
  }

  const rpcId = body?.id ?? null;

  // Enforce authentication + explicit RBAC BEFORE handling ANY MCP method.
  const auth = await authorizeMcpCaller(request, env, host, nowSec, securityHeaders, rpcId);
  if (auth.errorResponse) return auth.errorResponse;
  const ctx = auth.ctx!;

  if (!body || body.jsonrpc !== "2.0" || typeof body.method !== "string") {
    return rpcError(rpcId, -32600, "Invalid Request: expected JSON-RPC 2.0 object with method", securityHeaders, 400);
  }

  const method = body.method;
  const params = (body.params && typeof body.params === "object" ? body.params : {}) as Record<string, unknown>;

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return new Response(null, { status: 202, headers: mcpCorsHeaders(securityHeaders) });
  }

  if (method === "initialize") {
    return rpcResult(
      rpcId,
      {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: {
          tools: { listChanged: false },
          resources: { listChanged: false, subscribe: false },
        },
        serverInfo: MCP_SERVER_INFO,
        instructions: `Authenticated as ${ctx.actor.principal} (${ctx.actor.isSuperuser ? "superuser" : ctx.actor.kind}). Visible channels: ${ctx.visibleChannels.join(", ") || "none"}. Use query_logs / emit_log for metal coordination and get_readme for full docs.`,
      },
      securityHeaders,
    );
  }

  if (method === "ping") {
    return rpcResult(rpcId, { ok: true, ts: new Date(nowSec * 1000).toISOString() }, securityHeaders);
  }

  if (method === "tools/list") {
    return rpcResult(rpcId, { tools: visibleToolsForContext(ctx) }, securityHeaders);
  }

  if (method === "tools/call") {
    const toolName = typeof params.name === "string" ? params.name : "";
    const toolArgs =
      params.arguments && typeof params.arguments === "object"
        ? (params.arguments as Record<string, unknown>)
        : {};
    if (!toolName) {
      return rpcError(rpcId, -32602, "Invalid params: tools/call requires 'name'", securityHeaders);
    }
    const result = await executeMcpTool(toolName, toolArgs, ctx, env, nowSec);
    return rpcResult(rpcId, result, securityHeaders);
  }

  if (method === "resources/list") {
    return rpcResult(rpcId, { resources: visibleResourcesForContext(ctx) }, securityHeaders);
  }

  if (method === "resources/read") {
    const uri = typeof params.uri === "string" ? params.uri.trim() : "";
    if (!uri) {
      return rpcError(rpcId, -32602, "Invalid params: resources/read requires 'uri'", securityHeaders);
    }
    if (uri === "dialtone://readme") {
      return rpcResult(
        rpcId,
        {
          contents: [
            {
              uri,
              mimeType: "text/markdown",
              text: buildReadmeMarkdown(ctx.origin, "overview"),
            },
          ],
        },
        securityHeaders,
      );
    }
    if (uri === "dialtone://llms.txt") {
      return rpcResult(
        rpcId,
        {
          contents: [
            {
              uri,
              mimeType: "text/plain",
              text: buildLlmsTxt(ctx.origin),
            },
          ],
        },
        securityHeaders,
      );
    }
    const chLogsMatch = uri.match(/^dialtone:\/\/channels\/([a-z0-9][a-z0-9-]{0,31})\/logs$/);
    if (chLogsMatch) {
      const ch = chLogsMatch[1];
      if (!ctx.actor.isSuperuser && !ctx.visibleChannels.includes(ch)) {
        return rpcError(rpcId, -32003, `Forbidden: no access to channel '${ch}'`, securityHeaders, 403);
      }
      const all = await loadChannelLogs(env.DIALTONE_AUTH_TOKENS, ch);
      const sp = new URLSearchParams({ limit: "25", sort: "ts_desc" });
      const res = filterSortPaginateLogs({ channel: ch, all, searchParams: sp });
      return rpcResult(
        rpcId,
        {
          contents: [
            {
              uri,
              mimeType: "application/json",
              text: JSON.stringify(res, null, 2),
            },
          ],
        },
        securityHeaders,
      );
    }
    return rpcError(rpcId, -32002, `Resource not found: ${uri}`, securityHeaders);
  }

  return rpcError(rpcId, -32601, `Method not found: ${method}`, securityHeaders);
}
