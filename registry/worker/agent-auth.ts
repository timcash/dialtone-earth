import { verifySessionCookie, type KvNamespaceBinding } from "./auth.ts";
import {
  readVaultBlobForLease,
  signScopedGrantLease,
  type GrantsEnv,
  type SignedGrantLease,
} from "./grants.ts";
import { getOwnerEmail } from "./live.ts";
import { sendApprovalPushToEmails } from "./push.ts";
import {
  SUPERUSER_CHANNEL,
  TEST_CHANNEL,
  canAdminChannel,
  canReadRepo,
  canWriteRepo,
  isSiteSuperuser,
  isValidChannelSlug,
  listUserChannels,
  loadRbacState,
  randomTokenHex,
  repoAliasCandidates,
  sha256Base64Url,
  sha256HexString,
  verifyCliBearerToken,
  type RbacEnv,
  type RbacState,
} from "./rbac.ts";

export interface AgentAuthEnv extends GrantsEnv {
  DIALTONE_AUTH_TOKENS?: KvNamespaceBinding;
}

export type AgentSessionStatus = "pending" | "active" | "denied" | "revoked" | "expired";

export interface AgentSessionRecord {
  session_id: string;
  grant_id: string;
  principal: string; // e.g. "agent:grok-bot"
  agent_name: string;
  channel: string;
  sponsor: string; // email or principal who created/approved
  requested_bundles: string[];
  requested_scopes: string[];
  effective_scopes: string[];
  vault_services: string[];
  reason: string;
  node_id: string;
  x25519_pubkey?: string;
  code_challenge?: string;
  verify_code?: string;
  status: AgentSessionStatus;
  ttl_sec: number;
  created_at: string;
  approved_at?: string;
  approved_by?: string;
  expires_at: string;
  expires_at_unix: number;
  rotated_at?: string;
  rotation_count: number;
  revoked_at?: string;
  revoked_by?: string;
  token_hash?: string;
  prev_token_hash?: string;
  invite_hash?: string;
  /** One-time pickup token for PKCE /poll flow; cleared immediately on first pickup. */
  pickup_token?: string;
  /** Role/policy tags such as ["planning"] (planning-only; execution disabled). */
  tags?: string[];
  lease?: SignedGrantLease;
}

export interface AgentTokenIdentity {
  valid: boolean;
  reason?: string;
  session_id: string;
  grant_id: string;
  principal: string;
  agent_name: string;
  channel: string;
  sponsor: string;
  bundles: string[];
  effective_scopes: string[];
  tags?: string[];
  expires_at: string;
  expires_at_unix: number;
  ttl_remaining_sec: number;
  lease?: SignedGrantLease;
}

export interface UnifiedActor {
  authenticated: boolean;
  kind: "human" | "agent" | "none";
  principal: string; // email for human, "agent:<name>" for agent
  email: string; // human email or sponsor email for audit
  agent_name?: string;
  session_id?: string;
  grant_id?: string;
  channel?: string;
  isSuperuser: boolean;
  effective_scopes: string[];
  tags?: string[];
  expires_at_unix?: number;
  via: "cookie" | "cli-token" | "agent-token" | "live-control-token" | "none";
  status: number;
  error?: string;
}

export interface RevocationEntry {
  grant_id: string;
  session_id: string;
  principal: string;
  channel: string;
  revoked_at: string;
  revoked_by: string;
  reason?: string;
}

export interface BundleDefinition {
  id: string;
  label: string;
  description: string;
  example: string;
  default_target: string;
  implies_description: string[];
}

export const AGENT_TOKEN_PREFIX = "dtagent_";
export const AGENT_INVITE_PREFIX = "dtinv_";
const AGENT_TOKEN_KV_PREFIX = "agent:token:v1:";
const AGENT_INVITE_KV_PREFIX = "agent:invite:v1:";
const AGENT_SESSION_KV_PREFIX = "agent:session:v1:";
const AGENT_SESSIONS_INDEX_KEY = "agent:sessions:index:v1";
const AGENT_REVOCATIONS_KEY = "agent:revocations:v1";

const DEFAULT_TTL_SEC = 3600; // 1h
const MIN_TTL_SEC = 60; // 1m
const MAX_TTL_SEC = 86400 * 14; // 14d
const DEFAULT_INVITE_TTL_SEC = 900; // 15m
const MAX_SESSIONS_INDEX = 200;
const MAX_REVOCATIONS = 200;

const AGENT_NAME_RE = /^[a-z0-9][a-z0-9._-]{0,47}$/;
const SCOPE_RE = /^(\*|[a-z][a-z0-9-]{0,31}:(\*|[a-z][a-z0-9-]{0,31})(?:@(\*|[a-z0-9][a-z0-9._-]{0,63}))?)$/;

export const BUILTIN_BUNDLES: BundleDefinition[] = [
  {
    id: "robot-chat",
    label: "Robot Chat + Cameras",
    description: "Use robot-chat on a channel/node with automatic camera & video access by default.",
    example: "bundle:robot-chat@build-1",
    default_target: "build-1",
    implies_description: [
      "channel:read@metal",
      "robot-chat:use@metal",
      "camera:read@<target> (cameras enabled by default)",
      "camera:read@metal",
      "video:watch@metal",
      "agent:read@<target>",
    ],
  },
  {
    id: "robot-teleop",
    label: "Robot Teleop (P0 Control + Cameras)",
    description: "Everything in robot-chat plus P0 exclusive control lease & fastest direct video frames.",
    example: "bundle:robot-teleop@build-1",
    default_target: "build-1",
    implies_description: [
      "All bundle:robot-chat@<target> scopes",
      "video:control@metal (P0 teleop priority)",
    ],
  },
  {
    id: "plugin-dev",
    label: "Plugin Developer",
    description: "Read, edit, commit, and push code for a plugin plus access to the #test channel.",
    example: "bundle:plugin-dev@robot-chat",
    default_target: "robot-chat",
    implies_description: [
      "code:read@dialtone-<plugin> & code:write@dialtone-<plugin>",
      "channel:read@test",
      "test:run@test",
    ],
  },
  {
    id: "agent-ops",
    label: "Agent & Process Operator",
    description: "Inspect logs, cameras, and start/stop/restart agents on a node or channel.",
    example: "bundle:agent-ops@build-1",
    default_target: "build-1",
    implies_description: [
      "channel:read@metal",
      "agent:read@<target>",
      "agent:control@<target>",
      "camera:read@<target>",
    ],
  },
  {
    id: "channel-admin",
    label: "Channel Admin",
    description: "Full admin for a single channel: users, plugins, agents, cameras, and delegated token management.",
    example: "bundle:channel-admin@metal",
    default_target: "metal",
    implies_description: [
      "channel:read@<ch> & channel:admin@<ch>",
      "user:admin@<ch>",
      "plugin:authorize@<ch>",
      "agent:read@<ch> & agent:control@<ch>",
      "camera:read@<ch> & video:watch@<ch>",
      "token:manage@<ch>",
    ],
  },
  {
    id: "dialtone-core",
    label: "Dialtone Core Developer",
    description: "Read and push code to dialtone and dialtone-earth plus #test access.",
    example: "bundle:dialtone-core",
    default_target: "dialtone",
    implies_description: [
      "code:read@dialtone & code:write@dialtone",
      "code:read@dialtone-earth & code:write@dialtone-earth",
      "channel:read@test & test:run@test",
    ],
  },
  {
    id: "planner",
    label: "Planning & Research Only (No Execution)",
    description: "Read-only code, logs, mesh, loops, cameras, and planning notes — strictly zero code writes, deploys, or agent/robot execution.",
    example: "bundle:planner@metal",
    default_target: "metal",
    implies_description: [
      "channel:read@<ch>",
      "code:read@* (read-only code inspection)",
      "agent:read@<ch> & camera:read@<ch>",
      "tag: planning (blocks code_commit, control_agent, robot_chat_send, vault)",
    ],
  },
];

export function normalizeAgentTags(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const out = new Set<string>();
  for (const item of raw) {
    const clean = String(item || "")
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9._-]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 32);
    if (clean) out.add(clean);
  }
  return Array.from(out).sort();
}

const EXECUTION_SCOPE_PREFIXES = [
  "code:write@",
  "agent:control@",
  "robot-chat:use@",
  "video:control@",
  "channel:admin@",
  "user:admin@",
  "plugin:authorize@",
  "token:manage@",
  "vault:",
];

export function stripExecutionScopes(scopes: string[]): string[] {
  return scopes.filter((s) => {
    const clean = s.trim().toLowerCase();
    if (!clean || clean === "*") return false;
    return !EXECUTION_SCOPE_PREFIXES.some((prefix) => clean.startsWith(prefix));
  });
}

export function isPlanningOnlyActor(actor: UnifiedActor): boolean {
  if (actor.isSuperuser) return false;
  return Boolean(actor.tags?.includes("planning"));
}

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

export function normalizeAgentName(raw: string): string {
  const clean = raw
    .trim()
    .toLowerCase()
    .replace(/^agent:/, "")
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48);
  return AGENT_NAME_RE.test(clean) ? clean : "";
}

export function normalizeScope(raw: string): string {
  return raw.trim().toLowerCase();
}

export function isValidScope(raw: string): boolean {
  const clean = normalizeScope(raw);
  return Boolean(clean) && SCOPE_RE.test(clean);
}

export function clampTtlSec(raw: unknown, fallback = DEFAULT_TTL_SEC): number {
  const n = typeof raw === "number" ? raw : Number(raw);
  if (!Number.isFinite(n) || n <= 0) return fallback;
  return Math.max(MIN_TTL_SEC, Math.min(MAX_TTL_SEC, Math.floor(n)));
}

/**
 * Expands bundles (e.g. `bundle:robot-chat@build-1`), raw scopes, and vault services
 * into a deduplicated canonical capability list.
 *
 * Key invariant: granting access to `robot-chat` on `build-1` (or `metal`) ALWAYS
 * includes `camera:read@build-1`, `camera:read@metal`, and `video:watch@metal` by
 * default unless explicitly listed in `excludeScopes`.
 */
export function expandCapabilities(opts: {
  channel?: string;
  bundles?: string[];
  scopes?: string[];
  vaultServices?: string[];
  excludeScopes?: string[];
}): string[] {
  const channel = (opts.channel || "metal").trim().toLowerCase() || "metal";
  const out = new Set<string>();
  const add = (s: string) => {
    const clean = normalizeScope(s);
    if (isValidScope(clean)) out.add(clean);
  };

  const expandOneBundle = (rawBundle: string) => {
    const clean = rawBundle.trim().toLowerCase().replace(/^bundle:/, "");
    if (!clean) return;
    const atIdx = clean.indexOf("@");
    const name = atIdx >= 0 ? clean.slice(0, atIdx) : clean;
    const target = atIdx >= 0 ? clean.slice(atIdx + 1) : "";

    if (name === "robot-chat" || name === "robot-teleop") {
      const node = target && target !== channel ? target : "build-1";
      const ch = target && isValidChannelSlug(target) && target !== "build-1" && target !== "rosie" ? target : channel;
      add(`channel:read@${ch}`);
      add(`robot-chat:use@${ch}`);
      add(`camera:read@${node}`);
      add(`camera:read@${ch}`);
      add(`video:watch@${ch}`);
      add(`agent:read@${node}`);
      add(`agent:read@${ch}`);
      if (name === "robot-teleop") {
        add(`video:control@${ch}`);
      }
      return;
    }

    if (name === "plugin-dev") {
      const plugin = target || "robot-chat";
      for (const alias of repoAliasCandidates(plugin)) {
        add(`code:read@${alias}`);
        add(`code:write@${alias}`);
      }
      add(`channel:read@${TEST_CHANNEL}`);
      add(`test:run@${TEST_CHANNEL}`);
      return;
    }

    if (name === "agent-ops") {
      const node = target || channel;
      add(`channel:read@${channel}`);
      add(`agent:read@${node}`);
      add(`agent:control@${node}`);
      add(`camera:read@${node}`);
      if (node !== channel) {
        add(`agent:read@${channel}`);
        add(`camera:read@${channel}`);
      }
      return;
    }

    if (name === "channel-admin") {
      const ch = target || channel;
      add(`channel:read@${ch}`);
      add(`channel:admin@${ch}`);
      add(`user:admin@${ch}`);
      add(`plugin:authorize@${ch}`);
      add(`agent:read@${ch}`);
      add(`agent:control@${ch}`);
      add(`camera:read@${ch}`);
      add(`video:watch@${ch}`);
      add(`video:control@${ch}`);
      add(`robot-chat:use@${ch}`);
      add(`token:manage@${ch}`);
      return;
    }

    if (name === "dialtone-core") {
      add("code:read@dialtone");
      add("code:write@dialtone");
      add("code:read@dialtone-earth");
      add("code:write@dialtone-earth");
      add(`channel:read@${TEST_CHANNEL}`);
      add(`test:run@${TEST_CHANNEL}`);
      return;
    }

    if (name === "planner") {
      const ch = target && isValidChannelSlug(target) ? target : channel;
      add(`channel:read@${ch}`);
      add("code:read@*");
      add(`agent:read@${ch}`);
      add(`camera:read@${ch}`);
      add(`video:watch@${ch}`);
      return;
    }
  };

  for (const b of opts.bundles || []) {
    expandOneBundle(b);
  }

  for (const s of opts.scopes || []) {
    const clean = normalizeScope(s);
    if (!clean) continue;
    if (clean.startsWith("bundle:")) {
      expandOneBundle(clean);
      continue;
    }
    if (isValidScope(clean)) {
      add(clean);
      // Automatic default implications for raw scopes too!
      if (clean.startsWith("robot-chat:use@") || clean.startsWith("plugin:robot-chat@")) {
        const tgt = clean.split("@")[1] || channel;
        const node = tgt === channel ? "build-1" : tgt;
        add(`channel:read@${channel}`);
        add(`robot-chat:use@${channel}`);
        add(`camera:read@${node}`);
        add(`camera:read@${channel}`);
        add(`video:watch@${channel}`);
      } else if (clean.startsWith("video:control@")) {
        const tgt = clean.split("@")[1] || channel;
        add(`video:watch@${tgt}`);
        add(`camera:read@${tgt}`);
      } else if (clean.startsWith("code:write@")) {
        const tgt = clean.split("@")[1] || "*";
        add(`code:read@${tgt}`);
      } else if (clean.startsWith("agent:control@")) {
        const tgt = clean.split("@")[1] || channel;
        add(`agent:read@${tgt}`);
      } else if (clean.startsWith("channel:admin@")) {
        const tgt = clean.split("@")[1] || channel;
        add(`channel:read@${tgt}`);
      }
    }
  }

  for (const svc of opts.vaultServices || []) {
    const cleanSvc = svc.trim().toLowerCase();
    if (/^[a-z0-9][a-z0-9._-]{0,47}$/.test(cleanSvc)) {
      add(`vault:read@${cleanSvc}`);
    }
  }

  if (out.size > 0 && isValidChannelSlug(channel)) {
    // Any channel-scoped session gets channel:read unless excluded.
    const hasNonTest = Array.from(out).some((s) => s.endsWith(`@${channel}`));
    if (hasNonTest) add(`channel:read@${channel}`);
  }

  const excluded = new Set((opts.excludeScopes || []).map(normalizeScope));
  for (const ex of excluded) {
    out.delete(ex);
  }

  return Array.from(out).sort();
}

function parseScopeParts(scope: string): { domain: string; action: string; target: string } | null {
  const clean = normalizeScope(scope);
  if (clean === "*") return { domain: "*", action: "*", target: "*" };
  const colonIdx = clean.indexOf(":");
  if (colonIdx <= 0) return null;
  const domain = clean.slice(0, colonIdx);
  const rest = clean.slice(colonIdx + 1);
  const atIdx = rest.indexOf("@");
  const action = atIdx >= 0 ? rest.slice(0, atIdx) : rest;
  const target = atIdx >= 0 ? rest.slice(atIdx + 1) : "*";
  return { domain, action, target };
}

/**
 * Checks whether `heldScopes` authorizes `requiredScope` (with wildcard + repo alias support).
 */
export function hasScope(heldScopes: string[], requiredScope: string): boolean {
  const req = parseScopeParts(requiredScope);
  if (!req) return false;

  const targetCandidates =
    req.domain === "code" || req.domain === "plugin"
      ? new Set(repoAliasCandidates(req.target))
      : new Set([req.target]);

  for (const heldRaw of heldScopes) {
    const held = parseScopeParts(heldRaw);
    if (!held) continue;
    if (held.domain === "*") return true;
    if (held.domain !== req.domain) continue;
    if (held.action !== "*" && held.action !== req.action) {
      // Write implies read; admin implies all actions in same domain.
      if (!(held.action === "admin" || (held.action === "write" && req.action === "read"))) {
        continue;
      }
    }
    if (held.target === "*") return true;
    if (targetCandidates.has(held.target)) return true;
  }
  return false;
}

export function extractBearerToken(request: Request): string {
  const authHeader = (request.headers.get("Authorization") || "").trim();
  if (!authHeader.toLowerCase().startsWith("bearer ")) return "";
  return authHeader.slice(7).trim();
}

export async function verifyAgentBearerToken(
  request: Request,
  env: AgentAuthEnv,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<AgentTokenIdentity> {
  const empty: AgentTokenIdentity = {
    valid: false,
    session_id: "",
    grant_id: "",
    principal: "",
    agent_name: "",
    channel: "",
    sponsor: "",
    bundles: [],
    effective_scopes: [],
    expires_at: "",
    expires_at_unix: 0,
    ttl_remaining_sec: 0,
  };
  const kv = env.DIALTONE_AUTH_TOKENS;
  if (!kv) return { ...empty, reason: "kv_unavailable" };

  const token = extractBearerToken(request);
  if (!token.startsWith(AGENT_TOKEN_PREFIX)) {
    return { ...empty, reason: "not_agent_token" };
  }

  const hash = await sha256HexString(token);
  const sessionId = await kv.get(`${AGENT_TOKEN_KV_PREFIX}${hash}`);
  if (!sessionId) {
    return { ...empty, reason: "invalid_or_revoked" };
  }

  const raw = await kv.get(`${AGENT_SESSION_KV_PREFIX}${sessionId}`);
  if (!raw) {
    return { ...empty, reason: "session_not_found" };
  }

  let rec: AgentSessionRecord;
  try {
    rec = JSON.parse(raw) as AgentSessionRecord;
  } catch {
    return { ...empty, reason: "session_corrupt" };
  }

  if (rec.status !== "active") {
    return { ...empty, reason: `session_${rec.status}` };
  }
  if (rec.expires_at_unix <= nowSec) {
    return { ...empty, reason: "session_expired" };
  }
  if (rec.token_hash !== hash && rec.prev_token_hash !== hash) {
    return { ...empty, reason: "token_rotated" };
  }

  const tags = normalizeAgentTags(rec.tags);
  const scopes = tags.includes("planning")
    ? stripExecutionScopes(rec.effective_scopes)
    : rec.effective_scopes;

  return {
    valid: true,
    session_id: rec.session_id,
    grant_id: rec.grant_id,
    principal: rec.principal,
    agent_name: rec.agent_name,
    channel: rec.channel,
    sponsor: rec.sponsor,
    bundles: rec.requested_bundles,
    effective_scopes: scopes,
    tags,
    expires_at: rec.expires_at,
    expires_at_unix: rec.expires_at_unix,
    ttl_remaining_sec: Math.max(0, rec.expires_at_unix - nowSec),
    lease: rec.lease,
  };
}

/**
 * Derives canonical scopes for a human RBAC user so humans and scoped agents
 * pass through the exact same capability checks.
 */
export function deriveHumanScopes(env: RbacEnv, rbac: RbacState, email: string): string[] {
  if (isSiteSuperuser(env, rbac, email)) {
    return ["*"];
  }
  const scopes = new Set<string>();
  for (const slug of listUserChannels(env, rbac, email)) {
    scopes.add(`channel:read@${slug}`);
    scopes.add(`camera:read@${slug}`);
    scopes.add(`video:watch@${slug}`);
    scopes.add(`agent:read@${slug}`);
    if (slug === "metal") {
      scopes.add("camera:read@build-1");
      scopes.add("agent:read@build-1");
    }
    const ch = rbac.channels[slug];
    const member = ch?.members?.[email];
    const isAdmin = canAdminChannel(env, rbac, email, slug);
    if (isAdmin || member?.role === "editor") {
      scopes.add(`robot-chat:use@${slug}`);
      scopes.add(`video:control@${slug}`);
    }
    if (isAdmin) {
      scopes.add(`channel:admin@${slug}`);
      scopes.add(`user:admin@${slug}`);
      scopes.add(`plugin:authorize@${slug}`);
      scopes.add(`agent:control@${slug}`);
      scopes.add(`token:manage@${slug}`);
      if (slug === "metal") {
        scopes.add("agent:control@build-1");
      }
    }
  }
  // Repo permissions
  for (const [repo, members] of Object.entries(rbac.repos || {})) {
    const perm = members?.[email];
    if (!perm) continue;
    scopes.add(`code:read@${repo}`);
    if (perm.role === "write" || perm.role === "admin") {
      scopes.add(`code:write@${repo}`);
      scopes.add(`plugin:publish@${repo}`);
    }
  }
  return Array.from(scopes).sort();
}

/**
 * Resolves ANY caller — browser cookie, `dtcli_` CLI/iOS device token, or `dtagent_`
 * scoped LLM token — into one symmetrical UnifiedActor.
 */
export async function resolveUnifiedActor(
  request: Request,
  env: AgentAuthEnv,
  host: string,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<UnifiedActor> {
  const bearer = extractBearerToken(request);

  // 1. Scoped Agent Token (dtagent_...)
  if (bearer.startsWith(AGENT_TOKEN_PREFIX)) {
    const agent = await verifyAgentBearerToken(request, env, nowSec);
    if (!agent.valid) {
      return {
        authenticated: false,
        kind: "none",
        principal: "",
        email: "",
        isSuperuser: false,
        effective_scopes: [],
        via: "none",
        status: 401,
        error: `Agent token rejected (${agent.reason || "unauthorized"})`,
      };
    }
    return {
      authenticated: true,
      kind: "agent",
      principal: agent.principal,
      email: agent.sponsor,
      agent_name: agent.agent_name,
      session_id: agent.session_id,
      grant_id: agent.grant_id,
      channel: agent.channel,
      isSuperuser: false,
      effective_scopes: agent.effective_scopes,
      tags: agent.tags || [],
      expires_at_unix: agent.expires_at_unix,
      via: "agent-token",
      status: 200,
    };
  }

  // 2. Human CLI / iOS Device Token (dtcli_... or LIVE_CONTROL_TOKEN)
  if (bearer) {
    const cli = await verifyCliBearerToken(request, env);
    if (cli.valid) {
      const rbac = await loadRbacState(env);
      const isSuper = isSiteSuperuser(env, rbac, cli.email);
      return {
        authenticated: true,
        kind: "human",
        principal: cli.email,
        email: cli.email,
        isSuperuser: isSuper,
        effective_scopes: deriveHumanScopes(env, rbac, cli.email),
        via: cli.via === "live-control-token" ? "live-control-token" : "cli-token",
        status: 200,
      };
    }
    return {
      authenticated: false,
      kind: "none",
      principal: "",
      email: "",
      isSuperuser: false,
      effective_scopes: [],
      via: "none",
      status: 401,
      error: "Invalid bearer token",
    };
  }

  // 3. Human Browser Session Cookie
  const session = await verifySessionCookie(request, env, host, nowSec);
  if (session.valid && session.subject) {
    const email = session.subject.toLowerCase();
    const rbac = await loadRbacState(env);
    const isSuper = isSiteSuperuser(env, rbac, email);
    return {
      authenticated: true,
      kind: "human",
      principal: email,
      email,
      isSuperuser: isSuper,
      effective_scopes: deriveHumanScopes(env, rbac, email),
      via: "cookie",
      status: 200,
    };
  }

  return {
    authenticated: false,
    kind: "none",
    principal: "",
    email: "",
    isSuperuser: false,
    effective_scopes: [],
    via: "none",
    status: 401,
    error: "Authentication required",
  };
}

export function actorHasScope(actor: UnifiedActor, requiredScope: string): boolean {
  if (!actor.authenticated) return false;
  if (actor.isSuperuser) return true;
  return hasScope(actor.effective_scopes, requiredScope);
}

/**
 * Checks whether an actor is authorized to manage (approve/mint/extend/rotate/revoke)
 * a target set of scopes on a channel — strictly enforcing attenuated delegation so
 * no agent or channel admin can ever escalate privileges.
 */
export function canActorManageTargetScopes(
  actor: UnifiedActor,
  rbac: RbacState,
  env: RbacEnv,
  channel: string,
  targetScopes: string[],
  targetExpiresAtUnix?: number,
): { allowed: boolean; reason?: string } {
  if (!actor.authenticated) {
    return { allowed: false, reason: "Sign-in required" };
  }
  if (actor.isSuperuser) {
    return { allowed: true };
  }
  if (targetScopes.includes("*")) {
    return { allowed: false, reason: "Only the site superuser can grant wildcard '*' access" };
  }

  // Vault secrets require superuser OR an agent explicitly holding BOTH token:manage AND the exact vault scope.
  const hasVault = targetScopes.some((s) => s.startsWith("vault:"));
  if (hasVault && actor.kind === "human") {
    return { allowed: false, reason: "Only the site superuser can grant vault secret access" };
  }

  // Must hold token:manage on the channel (or be channel admin for humans).
  const canManage =
    actorHasScope(actor, `token:manage@${channel}`) ||
    (actor.kind === "human" && canAdminChannel(env, rbac, actor.email, channel));
  if (!canManage) {
    return {
      allowed: false,
      reason: `Requires superuser, channel admin, or token:manage@${channel}`,
    };
  }

  // Attenuated delegation: every granted scope must be held by the granter!
  for (const scope of targetScopes) {
    if (!actorHasScope(actor, scope)) {
      return {
        allowed: false,
        reason: `Cannot delegate scope '${scope}' that you do not hold`,
      };
    }
  }

  // Agents cannot mint tokens that outlive their own token.
  if (
    actor.kind === "agent" &&
    actor.expires_at_unix &&
    targetExpiresAtUnix &&
    targetExpiresAtUnix > actor.expires_at_unix
  ) {
    return {
      allowed: false,
      reason: "Delegated agent token cannot expire after your own token",
    };
  }

  return { allowed: true };
}

export function actorVisibleChannels(
  env: RbacEnv,
  rbac: RbacState,
  actor: UnifiedActor,
): string[] {
  if (!actor.authenticated) return [];
  if (actor.kind === "human") {
    return listUserChannels(env, rbac, actor.email);
  }
  const slugs = new Set<string>();
  for (const slug of Object.keys(rbac.channels)) {
    if (slug === SUPERUSER_CHANNEL && !actorHasScope(actor, `channel:read@${SUPERUSER_CHANNEL}`)) {
      continue;
    }
    if (
      actorHasScope(actor, `channel:read@${slug}`) ||
      actorHasScope(actor, `robot-chat:use@${slug}`) ||
      actorHasScope(actor, `camera:read@${slug}`) ||
      actorHasScope(actor, `agent:read@${slug}`)
    ) {
      slugs.add(slug);
    }
  }
  return Array.from(slugs).sort();
}

export function actorCanReadRepo(
  env: RbacEnv,
  rbac: RbacState,
  actor: UnifiedActor,
  repo: string,
): boolean {
  if (!actor.authenticated) return false;
  if (actor.isSuperuser) return true;
  if (actor.kind === "human") return canReadRepo(env, rbac, actor.email, repo);
  return actorHasScope(actor, `code:read@${repo}`);
}

export function actorCanWriteRepo(
  env: RbacEnv,
  rbac: RbacState,
  actor: UnifiedActor,
  repo: string,
): boolean {
  if (!actor.authenticated) return false;
  if (actor.isSuperuser) return true;
  if (actor.kind === "human") return canWriteRepo(env, rbac, actor.email, repo);
  return actorHasScope(actor, `code:write@${repo}`);
}

async function loadSessionIndex(kv: KvNamespaceBinding): Promise<string[]> {
  const raw = await kv.get(AGENT_SESSIONS_INDEX_KEY);
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

async function saveSession(kv: KvNamespaceBinding, rec: AgentSessionRecord): Promise<void> {
  await kv.put(`${AGENT_SESSION_KV_PREFIX}${rec.session_id}`, JSON.stringify(rec));
  const ids = await loadSessionIndex(kv);
  const next = [rec.session_id, ...ids.filter((id) => id !== rec.session_id)].slice(0, MAX_SESSIONS_INDEX);
  await kv.put(AGENT_SESSIONS_INDEX_KEY, JSON.stringify(next));
}

async function loadSession(kv: KvNamespaceBinding, sessionId: string): Promise<AgentSessionRecord | null> {
  if (!sessionId) return null;
  const raw = await kv.get(`${AGENT_SESSION_KV_PREFIX}${sessionId}`);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as AgentSessionRecord;
  } catch {
    return null;
  }
}

export async function listAgentSessions(
  kv: KvNamespaceBinding | undefined,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<AgentSessionRecord[]> {
  if (!kv) return [];
  const ids = await loadSessionIndex(kv);
  const out: AgentSessionRecord[] = [];
  for (const id of ids) {
    const rec = await loadSession(kv, id);
    if (!rec) continue;
    if (rec.status === "active" && rec.expires_at_unix <= nowSec) {
      rec.status = "expired";
    }
    out.push(rec);
  }
  return out;
}

async function recordRevocation(kv: KvNamespaceBinding, entry: RevocationEntry): Promise<void> {
  const raw = await kv.get(AGENT_REVOCATIONS_KEY);
  let list: RevocationEntry[] = [];
  if (raw) {
    try {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) list = parsed as RevocationEntry[];
    } catch {
      list = [];
    }
  }
  list.unshift(entry);
  await kv.put(AGENT_REVOCATIONS_KEY, JSON.stringify(list.slice(0, MAX_REVOCATIONS)));
}

export async function listRevocations(kv: KvNamespaceBinding | undefined): Promise<RevocationEntry[]> {
  if (!kv) return [];
  const raw = await kv.get(AGENT_REVOCATIONS_KEY);
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as RevocationEntry[]) : [];
  } catch {
    return [];
  }
}

function sanitizeSessionForResponse(rec: AgentSessionRecord, nowSec: number) {
  const effectiveStatus: AgentSessionStatus =
    rec.status === "active" && rec.expires_at_unix <= nowSec ? "expired" : rec.status;
  return {
    session_id: rec.session_id,
    grant_id: rec.grant_id,
    principal: rec.principal,
    agent_name: rec.agent_name,
    channel: rec.channel,
    sponsor: rec.sponsor,
    requested_bundles: rec.requested_bundles,
    requested_scopes: rec.requested_scopes,
    effective_scopes: rec.effective_scopes,
    tags: rec.tags || [],
    vault_services: rec.vault_services,
    reason: rec.reason,
    node_id: rec.node_id,
    verify_code: rec.status === "pending" ? rec.verify_code : undefined,
    status: effectiveStatus,
    ttl_sec: rec.ttl_sec,
    ttl_remaining_sec: effectiveStatus === "active" ? Math.max(0, rec.expires_at_unix - nowSec) : 0,
    created_at: rec.created_at,
    approved_at: rec.approved_at,
    approved_by: rec.approved_by,
    expires_at: rec.expires_at,
    expires_at_unix: rec.expires_at_unix,
    rotated_at: rec.rotated_at,
    rotation_count: rec.rotation_count,
    revoked_at: rec.revoked_at,
    revoked_by: rec.revoked_by,
    has_invite: Boolean(rec.invite_hash),
    has_lease: Boolean(rec.lease),
  };
}

function buildAgentSpec(origin: string) {
  return {
    schema: "dialtone.agent.spec.v1",
    hub: origin,
    description:
      "Symmetrical Dialtone Earth HTTP & Iroh capability API for LLMs and agents. Works with curl/HTTP alone OR via the dialtone CLI over Iroh.",
    auth_flows: {
      self_request: {
        start: `POST ${origin}/api/agent/auth/start`,
        poll: `POST ${origin}/api/agent/auth/poll`,
      },
      invite_exchange: {
        mint: `POST ${origin}/api/agent/auth/mint`,
        exchange: `POST ${origin}/api/agent/auth/exchange`,
      },
      whoami: `GET ${origin}/api/agent/whoami`,
    },
    token_management: {
      list: `GET ${origin}/api/agent/tokens`,
      approve: `POST ${origin}/api/agent/tokens/<session_id>/approve`,
      deny: `POST ${origin}/api/agent/tokens/<session_id>/deny`,
      extend: `POST ${origin}/api/agent/tokens/<session_id>/extend`,
      rotate: `POST ${origin}/api/agent/tokens/<session_id>/rotate`,
      revoke: `POST ${origin}/api/agent/tokens/<session_id>/revoke`,
      revocations: `GET ${origin}/api/agent/revocations`,
    },
    bundles: BUILTIN_BUNDLES,
    endpoints: {
      code_http_no_git: [
        "GET /api/code",
        "GET /api/code/<repo>/tree",
        "GET /api/code/<repo>/file/<path>",
        "POST /api/code/<repo>/commit",
        "GET /api/code/<repo>/bundle",
        "PUT /api/code/<repo>/push",
      ],
      cameras_and_video: [
        "GET /api/channels/<ch>/cameras",
        "GET /api/channels/<ch>/cameras/<cam_id>/frame.jpg",
        "GET /api/channels/<ch>/video/ticket",
        "POST /api/channels/<ch>/control/claim",
        "POST /api/channels/<ch>/control/release",
      ],
      robot_chat: [
        "GET /api/channels/<ch>/robot-chat/state",
        "POST /api/channels/<ch>/robot-chat/chat",
        "POST /api/channels/<ch>/robot-chat/estop",
      ],
      agents: [
        "GET /api/channels/<ch>/agents",
        "POST /api/channels/<ch>/agents/<agent_id>/start",
        "POST /api/channels/<ch>/agents/<agent_id>/stop",
        "POST /api/channels/<ch>/agents/<agent_id>/restart",
        "GET /api/channels/<ch>/agents/<agent_id>/logs",
      ],
      vault: ["POST /api/vault/lease/<service>"],
    },
  };
}

export async function handleAgentAuthRoute(opts: {
  request: Request;
  env: AgentAuthEnv;
  securityHeaders: Record<string, string>;
  fetchImpl?: typeof fetch;
  nowSec?: number;
}): Promise<Response | null> {
  const { request, env, securityHeaders } = opts;
  const url = new URL(request.url);
  const path = url.pathname;
  const host = url.hostname.toLowerCase();
  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
  const nowIso = new Date(nowSec * 1000).toISOString();

  const isAgentRoute = path === "/api/agent" || path.startsWith("/api/agent/");
  const isVaultLease = /^\/api\/vault\/lease\/([a-z0-9][a-z0-9._-]{0,47})$/.exec(path);
  const isGrantsRevocations = path === "/api/grants/revocations";

  if (!isAgentRoute && !isVaultLease && !isGrantsRevocations) {
    return null;
  }

  const kv = env.DIALTONE_AUTH_TOKENS;

  // 1. Public discovery spec: GET /api/agent/spec.json
  if ((path === "/api/agent/spec.json" || path === "/api/agent") && (request.method === "GET" || request.method === "HEAD")) {
    return jsonResp(buildAgentSpec(url.origin), 200, securityHeaders);
  }

  // 2. Public revocation feed for Iroh peers: GET /api/agent/revocations or /api/grants/revocations
  if ((path === "/api/agent/revocations" || isGrantsRevocations) && (request.method === "GET" || request.method === "HEAD")) {
    const revocations = await listRevocations(kv);
    return jsonResp(
      {
        schema: "dialtone.revocations.v1",
        updated_at: nowIso,
        count: revocations.length,
        revoked_grant_ids: revocations.map((r) => r.grant_id),
        revocations,
      },
      200,
      securityHeaders,
    );
  }

  // 3. GET /api/agent/whoami
  if (path === "/api/agent/whoami" && (request.method === "GET" || request.method === "HEAD")) {
    const actor = await resolveUnifiedActor(request, env, host, nowSec);
    if (!actor.authenticated) {
      return jsonResp(
        {
          authenticated: false,
          error: actor.error || "Sign-in required",
          spec_url: `${url.origin}/api/agent/spec.json`,
        },
        401,
        securityHeaders,
      );
    }
    const rbac = await loadRbacState(env);
    const channels = actorVisibleChannels(env, rbac, actor);
    let lease: SignedGrantLease | undefined;
    if (actor.kind === "agent" && kv && actor.session_id) {
      const rec = await loadSession(kv, actor.session_id);
      lease = rec?.lease;
    }
    return jsonResp(
      {
        authenticated: true,
        kind: actor.kind,
        principal: actor.principal,
        email: actor.email,
        agent_name: actor.agent_name || null,
        session_id: actor.session_id || null,
        grant_id: actor.grant_id || null,
        channel: actor.channel || channels[0] || null,
        channels,
        is_superuser: actor.isSuperuser,
        effective_scopes: actor.effective_scopes,
        expires_at: actor.expires_at_unix ? new Date(actor.expires_at_unix * 1000).toISOString() : null,
        ttl_remaining_sec: actor.expires_at_unix ? Math.max(0, actor.expires_at_unix - nowSec) : null,
        via: actor.via,
        lease: lease || null,
        spec_url: `${url.origin}/api/agent/spec.json`,
      },
      200,
      securityHeaders,
    );
  }

  // 4. Scoped Vault Secret Lease: POST /api/vault/lease/<service>
  if (isVaultLease) {
    if (request.method !== "POST" && request.method !== "GET") {
      return jsonResp({ error: "Method not allowed" }, 405, securityHeaders);
    }
    const service = isVaultLease[1].toLowerCase();
    const actor = await resolveUnifiedActor(request, env, host, nowSec);
    if (!actor.authenticated) {
      return jsonResp({ error: actor.error || "Sign-in required" }, 401, securityHeaders);
    }
    if (!actorHasScope(actor, `vault:read@${service}`)) {
      return jsonResp(
        {
          error: `Forbidden: requires scope 'vault:read@${service}'`,
          held_scopes: actor.effective_scopes,
        },
        403,
        securityHeaders,
      );
    }
    const body =
      request.method === "POST"
        ? ((await request.json().catch(() => ({}))) as { x25519_pubkey?: string })
        : {};
    const leased = await readVaultBlobForLease(env, service, body.x25519_pubkey);
    if (!leased.ok) {
      return jsonResp({ error: leased.error }, leased.status, securityHeaders);
    }
    return jsonResp(
      {
        ok: true,
        schema: "dialtone.vault.lease.v1",
        service: leased.service,
        principal: actor.principal,
        version: leased.version,
        format: leased.format,
        sha256: leased.sha256,
        issued_at: nowIso,
        expires_at: actor.expires_at_unix ? new Date(actor.expires_at_unix * 1000).toISOString() : null,
        ...(leased.sealed_b64 ? { sealed_b64: leased.sealed_b64 } : {}),
        ...(leased.plaintext !== undefined ? { plaintext: leased.plaintext } : {}),
        ...(leased.raw_b64 ? { raw_b64: leased.raw_b64 } : {}),
      },
      200,
      securityHeaders,
    );
  }

  if (!kv) {
    return jsonResp({ error: "DIALTONE_AUTH_TOKENS KV binding is not configured" }, 503, securityHeaders);
  }

  // 5. Self-requested LLM auth start: POST /api/agent/auth/start
  if (path === "/api/agent/auth/start" && request.method === "POST") {
    const body = (await request.json().catch(() => ({}))) as {
      agent_name?: string;
      channel?: string;
      bundles?: string[];
      scopes?: string[];
      vault_services?: string[];
      ttl_sec?: number;
      reason?: string;
      code_challenge?: string;
      node_id?: string;
      x25519_pubkey?: string;
    };
    const agentName = normalizeAgentName(body.agent_name || "");
    if (!agentName) {
      return jsonResp(
        { error: "agent_name is required (lowercase alphanumeric, '-', '_', '.', max 48 chars)" },
        400,
        securityHeaders,
      );
    }
    const channel = (body.channel || "metal").trim().toLowerCase();
    if (!isValidChannelSlug(channel)) {
      return jsonResp({ error: "Invalid channel slug" }, 400, securityHeaders);
    }
    const bundles = Array.isArray(body.bundles) ? body.bundles.map((b) => String(b).trim()).filter(Boolean) : [];
    const reqScopes = Array.isArray(body.scopes) ? body.scopes.map((s) => String(s).trim()).filter(Boolean) : [];
    const vaultServices = Array.isArray(body.vault_services)
      ? body.vault_services.map((v) => String(v).trim().toLowerCase()).filter(Boolean)
      : [];

    const effectiveScopes = expandCapabilities({
      channel,
      bundles,
      scopes: reqScopes,
      vaultServices,
    });
    if (effectiveScopes.length === 0) {
      effectiveScopes.push(`channel:read@${channel}`);
    }

    const ttlSec = clampTtlSec(body.ttl_sec, DEFAULT_TTL_SEC);
    const sessionId = `ag_${randomTokenHex(10)}`;
    const grantId = `gr_${randomTokenHex(12)}`;
    const verifyCode = `${randomTokenHex(2).toUpperCase()}-${randomTokenHex(2).toUpperCase()}`;

    const rec: AgentSessionRecord = {
      session_id: sessionId,
      grant_id: grantId,
      principal: `agent:${agentName}`,
      agent_name: agentName,
      channel,
      sponsor: "pending",
      requested_bundles: bundles,
      requested_scopes: reqScopes,
      effective_scopes: effectiveScopes,
      vault_services: vaultServices,
      reason: String(body.reason || "").trim().slice(0, 240),
      node_id: String(body.node_id || `http-${agentName}`).trim().slice(0, 96),
      x25519_pubkey: body.x25519_pubkey?.trim() || undefined,
      code_challenge: body.code_challenge?.trim() || undefined,
      verify_code: verifyCode,
      status: "pending",
      ttl_sec: ttlSec,
      created_at: nowIso,
      expires_at: new Date((nowSec + 600) * 1000).toISOString(),
      expires_at_unix: nowSec + 600,
      rotation_count: 0,
    };

    await saveSession(kv, rec);

    // Notify superuser / channel admins via iOS push if configured.
    try {
      const owner = getOwnerEmail(env);
      await sendApprovalPushToEmails({
        env,
        emails: [owner],
        payload: {
          kind: "grant",
          title: `LLM Login Request: ${rec.principal}`,
          body: `#${channel} · ${bundles.length ? bundles.join(", ") : effectiveScopes.slice(0, 3).join(", ")} · code ${verifyCode}`,
          grant_id: grantId,
          node_name: agentName,
          channel,
          grant_type: "agent_session",
          scope: effectiveScopes.join(","),
          ttl_sec: ttlSec,
          reason: rec.reason,
          verify_code: verifyCode,
        },
        fetchImpl: opts.fetchImpl,
      });
    } catch {
      // Non-fatal push failure
    }

    return jsonResp(
      {
        ok: true,
        session_id: sessionId,
        grant_id: grantId,
        principal: rec.principal,
        channel,
        verify_code: verifyCode,
        status: "pending",
        ttl_sec: ttlSec,
        expanded_scopes: effectiveScopes,
        poll_url: `${url.origin}/api/agent/auth/poll`,
        approve_url: `${url.origin}/api/agent/tokens/${sessionId}/approve`,
        admin_url: `${url.origin}/dialtone/admin`,
      },
      202,
      securityHeaders,
    );
  }

  // 6. Poll self-requested auth: POST /api/agent/auth/poll
  if (path === "/api/agent/auth/poll" && request.method === "POST") {
    const body = (await request.json().catch(() => ({}))) as {
      session_id?: string;
      code_verifier?: string;
    };
    const rec = await loadSession(kv, String(body.session_id || "").trim());
    if (!rec) {
      return jsonResp({ error: "Agent auth session not found" }, 404, securityHeaders);
    }
    if (rec.code_challenge) {
      const verifier = String(body.code_verifier || "").trim();
      if (!verifier) {
        return jsonResp({ error: "code_verifier is required" }, 400, securityHeaders);
      }
      const computed = await sha256Base64Url(verifier);
      if (computed !== rec.code_challenge) {
        return jsonResp({ error: "PKCE code_verifier mismatch" }, 403, securityHeaders);
      }
    }
    if (rec.status === "pending") {
      if (rec.expires_at_unix <= nowSec) {
        rec.status = "expired";
        await saveSession(kv, rec);
        return jsonResp({ status: "expired", session_id: rec.session_id }, 410, securityHeaders);
      }
      return jsonResp(
        {
          status: "pending",
          session_id: rec.session_id,
          verify_code: rec.verify_code,
          expanded_scopes: rec.effective_scopes,
        },
        202,
        securityHeaders,
      );
    }
    if (rec.status === "denied" || rec.status === "revoked" || rec.status === "expired") {
      return jsonResp({ status: rec.status, session_id: rec.session_id }, 403, securityHeaders);
    }

    // Active! Return one-time pickup_token if still unclaimed.
    const pickup = rec.pickup_token;
    if (pickup) {
      delete rec.pickup_token;
      await saveSession(kv, rec);
    }
    return jsonResp(
      {
        ok: true,
        status: "active",
        session_id: rec.session_id,
        grant_id: rec.grant_id,
        principal: rec.principal,
        channel: rec.channel,
        effective_scopes: rec.effective_scopes,
        expires_at: rec.expires_at,
        ttl_remaining_sec: Math.max(0, rec.expires_at_unix - nowSec),
        ...(pickup ? { token: pickup } : { token_already_collected: true }),
        lease: rec.lease || null,
        spec_url: `${url.origin}/api/agent/spec.json`,
      },
      200,
      securityHeaders,
    );
  }

  // 7. Admin/Authorized Agent mints invite or direct scoped token: POST /api/agent/auth/mint
  if (path === "/api/agent/auth/mint" && request.method === "POST") {
    const actor = await resolveUnifiedActor(request, env, host, nowSec);
    if (!actor.authenticated) {
      return jsonResp({ error: actor.error || "Sign-in required" }, 401, securityHeaders);
    }
    const body = (await request.json().catch(() => ({}))) as {
      agent_name?: string;
      channel?: string;
      bundles?: string[];
      scopes?: string[];
      vault_services?: string[];
      exclude_scopes?: string[];
      ttl_sec?: number;
      invite_ttl_sec?: number;
      mode?: "invite" | "direct";
      tags?: string[];
      reason?: string;
      node_id?: string;
    };
    const agentName = normalizeAgentName(body.agent_name || "");
    if (!agentName) {
      return jsonResp({ error: "agent_name is required (e.g. 'claude-coder', 'grok-bot')" }, 400, securityHeaders);
    }
    const channel = (body.channel || actor.channel || "metal").trim().toLowerCase();
    if (!isValidChannelSlug(channel)) {
      return jsonResp({ error: "Invalid channel slug" }, 400, securityHeaders);
    }
    const bundles = Array.isArray(body.bundles) ? body.bundles.map((b) => String(b).trim()).filter(Boolean) : [];
    const reqScopes = Array.isArray(body.scopes) ? body.scopes.map((s) => String(s).trim()).filter(Boolean) : [];
    const vaultServices = Array.isArray(body.vault_services)
      ? body.vault_services.map((v) => String(v).trim().toLowerCase()).filter(Boolean)
      : [];
    const excludeScopes = Array.isArray(body.exclude_scopes)
      ? body.exclude_scopes.map((s) => String(s).trim())
      : [];
    const tagSet = new Set<string>(normalizeAgentTags(body.tags));
    if (bundles.some((b) => b.toLowerCase().startsWith("bundle:planner") || b.toLowerCase() === "planner")) {
      tagSet.add("planning");
    }
    const tags = Array.from(tagSet).sort();

    let effectiveScopes = expandCapabilities({
      channel,
      bundles,
      scopes: reqScopes,
      vaultServices: tags.includes("planning") ? [] : vaultServices,
      excludeScopes,
    });
    if (tags.includes("planning")) {
      effectiveScopes = stripExecutionScopes(effectiveScopes);
      if (!effectiveScopes.includes(`channel:read@${channel}`)) {
        effectiveScopes = [...effectiveScopes, `channel:read@${channel}`].sort();
      }
    }
    if (effectiveScopes.length === 0) {
      return jsonResp({ error: "Specify at least one bundle, scope, or vault_service" }, 400, securityHeaders);
    }

    const ttlSec = clampTtlSec(body.ttl_sec, DEFAULT_TTL_SEC);
    const expiresAtUnix = nowSec + ttlSec;
    const rbac = await loadRbacState(env);
    const perm = canActorManageTargetScopes(actor, rbac, env, channel, effectiveScopes, expiresAtUnix);
    if (!perm.allowed) {
      return jsonResp({ error: perm.reason || "Forbidden" }, 403, securityHeaders);
    }

    const mode = body.mode === "direct" ? "direct" : "invite";
    const sessionId = `ag_${randomTokenHex(10)}`;
    const grantId = `gr_${randomTokenHex(12)}`;
    const nodeId = String(body.node_id || `agent-${agentName}`).trim().slice(0, 96);

    const lease = await signScopedGrantLease(env, {
      grant_id: grantId,
      node_id: nodeId,
      node_name: agentName,
      channel,
      scope: effectiveScopes.join(","),
      approver: actor.principal,
      issued_at_unix: nowSec,
      expires_at_unix: expiresAtUnix,
    });

    const rec: AgentSessionRecord = {
      session_id: sessionId,
      grant_id: grantId,
      principal: `agent:${agentName}`,
      agent_name: agentName,
      channel,
      sponsor: actor.principal,
      requested_bundles: bundles,
      requested_scopes: reqScopes,
      effective_scopes: effectiveScopes,
      tags,
      vault_services: tags.includes("planning") ? [] : vaultServices,
      reason: String(body.reason || `Minted by ${actor.principal}`).trim().slice(0, 240),
      node_id: nodeId,
      status: mode === "direct" ? "active" : "pending",
      ttl_sec: ttlSec,
      created_at: nowIso,
      approved_at: nowIso,
      approved_by: actor.principal,
      expires_at: new Date(expiresAtUnix * 1000).toISOString(),
      expires_at_unix: expiresAtUnix,
      rotation_count: 0,
      lease,
    };

    if (mode === "direct") {
      const token = `${AGENT_TOKEN_PREFIX}${randomTokenHex(24)}`;
      const tokenHash = await sha256HexString(token);
      rec.token_hash = tokenHash;
      await kv.put(`${AGENT_TOKEN_KV_PREFIX}${tokenHash}`, sessionId, { expirationTtl: ttlSec });
      await saveSession(kv, rec);
      return jsonResp(
        {
          ok: true,
          mode: "direct",
          token,
          session: sanitizeSessionForResponse(rec, nowSec),
          lease: lease || null,
          spec_url: `${url.origin}/api/agent/spec.json`,
        },
        201,
        securityHeaders,
      );
    }

    // One-time invite exchange code (dtinv_...)
    const inviteCode = `${AGENT_INVITE_PREFIX}${randomTokenHex(16)}`;
    const inviteHash = await sha256HexString(inviteCode);
    const inviteTtl = clampTtlSec(body.invite_ttl_sec, DEFAULT_INVITE_TTL_SEC);
    rec.invite_hash = inviteHash;
    await kv.put(`${AGENT_INVITE_KV_PREFIX}${inviteHash}`, sessionId, { expirationTtl: inviteTtl });
    await saveSession(kv, rec);

    return jsonResp(
      {
        ok: true,
        mode: "invite",
        invite_code: inviteCode,
        invite_expires_at: new Date((nowSec + inviteTtl) * 1000).toISOString(),
        exchange_url: `${url.origin}/api/agent/auth/exchange`,
        session: sanitizeSessionForResponse(rec, nowSec),
        prompt_snippet: `Exchange your one-time Dialtone agent invite via: curl -sS -X POST ${url.origin}/api/agent/auth/exchange -H 'Content-Type: application/json' -d '{"invite_code":"${inviteCode}"}' (then use Authorization: Bearer <token> and inspect ${url.origin}/api/agent/spec.json)`,
      },
      201,
      securityHeaders,
    );
  }

  // 8. Exchange one-time invite code: POST /api/agent/auth/exchange
  if (path === "/api/agent/auth/exchange" && request.method === "POST") {
    const body = (await request.json().catch(() => ({}))) as {
      invite_code?: string;
      node_id?: string;
      x25519_pubkey?: string;
    };
    const inviteCode = String(body.invite_code || "").trim();
    if (!inviteCode.startsWith(AGENT_INVITE_PREFIX)) {
      return jsonResp({ error: "Valid dtinv_ invite_code is required" }, 400, securityHeaders);
    }
    const inviteHash = await sha256HexString(inviteCode);
    const sessionId = await kv.get(`${AGENT_INVITE_KV_PREFIX}${inviteHash}`);
    if (!sessionId) {
      return jsonResp({ error: "Invite code is invalid, expired, or already used" }, 401, securityHeaders);
    }
    const rec = await loadSession(kv, sessionId);
    if (!rec || rec.status === "revoked" || rec.status === "denied") {
      await kv.delete(`${AGENT_INVITE_KV_PREFIX}${inviteHash}`);
      return jsonResp({ error: "Invite session has been revoked" }, 403, securityHeaders);
    }

    // One-time burn of invite code
    await kv.delete(`${AGENT_INVITE_KV_PREFIX}${inviteHash}`);
    delete rec.invite_hash;

    const expiresAtUnix = nowSec + rec.ttl_sec;
    rec.status = "active";
    rec.expires_at_unix = expiresAtUnix;
    rec.expires_at = new Date(expiresAtUnix * 1000).toISOString();
    if (body.node_id) rec.node_id = String(body.node_id).trim().slice(0, 96);
    if (body.x25519_pubkey) rec.x25519_pubkey = String(body.x25519_pubkey).trim();

    const token = `${AGENT_TOKEN_PREFIX}${randomTokenHex(24)}`;
    const tokenHash = await sha256HexString(token);
    rec.token_hash = tokenHash;
    rec.lease = await signScopedGrantLease(env, {
      grant_id: rec.grant_id,
      node_id: rec.node_id,
      node_name: rec.agent_name,
      channel: rec.channel,
      scope: rec.effective_scopes.join(","),
      approver: rec.approved_by || rec.sponsor,
      issued_at_unix: nowSec,
      expires_at_unix: expiresAtUnix,
    });

    await kv.put(`${AGENT_TOKEN_KV_PREFIX}${tokenHash}`, sessionId, { expirationTtl: rec.ttl_sec });
    await saveSession(kv, rec);

    return jsonResp(
      {
        ok: true,
        token,
        session_id: rec.session_id,
        grant_id: rec.grant_id,
        principal: rec.principal,
        channel: rec.channel,
        effective_scopes: rec.effective_scopes,
        expires_at: rec.expires_at,
        ttl_sec: rec.ttl_sec,
        lease: rec.lease || null,
        spec_url: `${url.origin}/api/agent/spec.json`,
      },
      200,
      securityHeaders,
    );
  }

  // 9. List agent tokens & pending requests: GET /api/agent/tokens
  if (path === "/api/agent/tokens" && (request.method === "GET" || request.method === "HEAD")) {
    const actor = await resolveUnifiedActor(request, env, host, nowSec);
    if (!actor.authenticated) {
      return jsonResp({ error: actor.error || "Sign-in required" }, 401, securityHeaders);
    }
    const rbac = await loadRbacState(env);
    const channelFilter = (url.searchParams.get("channel") || "").trim().toLowerCase();
    const all = await listAgentSessions(kv, nowSec);
    const visible = all.filter((rec) => {
      if (channelFilter && rec.channel !== channelFilter) return false;
      if (actor.isSuperuser) return true;
      if (actor.kind === "human" && canAdminChannel(env, rbac, actor.email, rec.channel)) return true;
      if (actorHasScope(actor, `token:manage@${rec.channel}`) || actorHasScope(actor, `agent:read@${rec.channel}`)) {
        return true;
      }
      return rec.session_id === actor.session_id || rec.sponsor === actor.principal;
    });
    return jsonResp(
      {
        ok: true,
        count: visible.length,
        pending_count: visible.filter((r) => r.status === "pending").length,
        active_count: visible.filter((r) => r.status === "active" && r.expires_at_unix > nowSec).length,
        bundles: BUILTIN_BUNDLES,
        tokens: visible.map((r) => sanitizeSessionForResponse(r, nowSec)),
      },
      200,
      securityHeaders,
    );
  }

  // 10. Session Lifecycle Mutations: /api/agent/tokens/<id>/{approve,deny,extend,rotate,revoke,tag}
  const actionMatch = /^\/api\/agent\/tokens\/(ag_[a-f0-9]+)\/(approve|deny|extend|rotate|revoke|tag)$/.exec(path);
  if (actionMatch && request.method === "POST") {
    const sessionId = actionMatch[1];
    const action = actionMatch[2];
    const actor = await resolveUnifiedActor(request, env, host, nowSec);
    if (!actor.authenticated) {
      return jsonResp({ error: actor.error || "Sign-in required" }, 401, securityHeaders);
    }
    const rec = await loadSession(kv, sessionId);
    if (!rec) {
      return jsonResp({ error: `Agent session '${sessionId}' not found` }, 404, securityHeaders);
    }
    const rbac = await loadRbacState(env);
    const body = (await request.json().catch(() => ({}))) as {
      ttl_sec?: number;
      add_sec?: number;
      grace_sec?: number;
      scopes?: string[];
      exclude_scopes?: string[];
      tags?: string[];
      reason?: string;
    };

    if (action === "tag") {
      const canManage =
        actor.isSuperuser ||
        (actor.kind === "human" && canAdminChannel(env, rbac, actor.email, rec.channel)) ||
        actorHasScope(actor, `token:manage@${rec.channel}`);
      if (!canManage) {
        return jsonResp({ error: `Forbidden: requires superuser or channel admin on #${rec.channel}` }, 403, securityHeaders);
      }
      const nextTags = normalizeAgentTags(body.tags);
      rec.tags = nextTags;
      if (nextTags.includes("planning")) {
        rec.effective_scopes = stripExecutionScopes(rec.effective_scopes);
        rec.vault_services = [];
        if (!rec.effective_scopes.includes(`channel:read@${rec.channel}`)) {
          rec.effective_scopes = [...rec.effective_scopes, `channel:read@${rec.channel}`].sort();
        }
      }
      if (body.reason && body.reason.trim()) {
        rec.reason = body.reason.trim().slice(0, 240);
      }
      rec.lease = await signScopedGrantLease(env, {
        grant_id: rec.grant_id,
        node_id: rec.node_id,
        node_name: rec.agent_name,
        channel: rec.channel,
        scope: rec.effective_scopes.join(","),
        approver: actor.principal,
        issued_at_unix: nowSec,
        expires_at_unix: rec.expires_at_unix,
      });
      await saveSession(kv, rec);
      return jsonResp(
        {
          ok: true,
          action: "tag",
          session: sanitizeSessionForResponse(rec, nowSec),
        },
        200,
        securityHeaders,
      );
    }

    if (action === "approve") {
      if (rec.status !== "pending") {
        return jsonResp({ error: `Cannot approve session in state '${rec.status}'` }, 409, securityHeaders);
      }
      const nextScopes = Array.isArray(body.scopes) && body.scopes.length > 0
        ? expandCapabilities({
            channel: rec.channel,
            scopes: body.scopes,
            excludeScopes: body.exclude_scopes,
          })
        : expandCapabilities({
            channel: rec.channel,
            scopes: rec.effective_scopes,
            excludeScopes: body.exclude_scopes,
          });
      const ttlSec = clampTtlSec(body.ttl_sec, rec.ttl_sec);
      const expiresAtUnix = nowSec + ttlSec;
      const perm = canActorManageTargetScopes(actor, rbac, env, rec.channel, nextScopes, expiresAtUnix);
      if (!perm.allowed) {
        return jsonResp({ error: perm.reason || "Forbidden" }, 403, securityHeaders);
      }

      const token = `${AGENT_TOKEN_PREFIX}${randomTokenHex(24)}`;
      const tokenHash = await sha256HexString(token);

      rec.effective_scopes = nextScopes;
      rec.ttl_sec = ttlSec;
      rec.status = "active";
      rec.sponsor = actor.principal;
      rec.approved_at = nowIso;
      rec.approved_by = actor.principal;
      rec.expires_at_unix = expiresAtUnix;
      rec.expires_at = new Date(expiresAtUnix * 1000).toISOString();
      rec.token_hash = tokenHash;
      rec.pickup_token = token;
      rec.lease = await signScopedGrantLease(env, {
        grant_id: rec.grant_id,
        node_id: rec.node_id,
        node_name: rec.agent_name,
        channel: rec.channel,
        scope: nextScopes.join(","),
        approver: actor.principal,
        issued_at_unix: nowSec,
        expires_at_unix: expiresAtUnix,
      });

      await kv.put(`${AGENT_TOKEN_KV_PREFIX}${tokenHash}`, sessionId, { expirationTtl: ttlSec });
      await saveSession(kv, rec);
      return jsonResp(
        {
          ok: true,
          action: "approved",
          session: sanitizeSessionForResponse(rec, nowSec),
        },
        200,
        securityHeaders,
      );
    }

    if (action === "deny") {
      const perm = canActorManageTargetScopes(actor, rbac, env, rec.channel, rec.effective_scopes);
      if (!perm.allowed) {
        return jsonResp({ error: perm.reason || "Forbidden" }, 403, securityHeaders);
      }
      rec.status = "denied";
      rec.revoked_at = nowIso;
      rec.revoked_by = actor.principal;
      delete rec.pickup_token;
      await saveSession(kv, rec);
      return jsonResp({ ok: true, action: "denied", session: sanitizeSessionForResponse(rec, nowSec) }, 200, securityHeaders);
    }

    if (action === "extend") {
      if (rec.status !== "active") {
        return jsonResp({ error: `Cannot extend session in state '${rec.status}'` }, 409, securityHeaders);
      }
      const nextTtl =
        typeof body.add_sec === "number" && body.add_sec > 0
          ? clampTtlSec(Math.max(0, rec.expires_at_unix - nowSec) + body.add_sec)
          : clampTtlSec(body.ttl_sec, DEFAULT_TTL_SEC);
      const nextExpiresUnix = nowSec + nextTtl;
      const perm = canActorManageTargetScopes(actor, rbac, env, rec.channel, rec.effective_scopes, nextExpiresUnix);
      if (!perm.allowed) {
        return jsonResp({ error: perm.reason || "Forbidden" }, 403, securityHeaders);
      }
      rec.ttl_sec = nextTtl;
      rec.expires_at_unix = nextExpiresUnix;
      rec.expires_at = new Date(nextExpiresUnix * 1000).toISOString();
      rec.lease = await signScopedGrantLease(env, {
        grant_id: rec.grant_id,
        node_id: rec.node_id,
        node_name: rec.agent_name,
        channel: rec.channel,
        scope: rec.effective_scopes.join(","),
        approver: actor.principal,
        issued_at_unix: nowSec,
        expires_at_unix: nextExpiresUnix,
      });
      if (rec.token_hash) {
        await kv.put(`${AGENT_TOKEN_KV_PREFIX}${rec.token_hash}`, sessionId, { expirationTtl: nextTtl });
      }
      await saveSession(kv, rec);
      return jsonResp(
        {
          ok: true,
          action: "extended",
          session: sanitizeSessionForResponse(rec, nowSec),
          lease: rec.lease || null,
        },
        200,
        securityHeaders,
      );
    }

    if (action === "rotate") {
      if (rec.status !== "active") {
        return jsonResp({ error: `Cannot rotate session in state '${rec.status}'` }, 409, securityHeaders);
      }
      // Allow self-rotation by the active agent OR by an authorized manager!
      const isSelf = actor.kind === "agent" && actor.session_id === rec.session_id;
      if (!isSelf) {
        const perm = canActorManageTargetScopes(actor, rbac, env, rec.channel, rec.effective_scopes);
        if (!perm.allowed) {
          return jsonResp({ error: perm.reason || "Forbidden" }, 403, securityHeaders);
        }
      }
      const remaining = Math.max(MIN_TTL_SEC, rec.expires_at_unix - nowSec);
      const nextTtl = body.ttl_sec ? clampTtlSec(body.ttl_sec, remaining) : remaining;
      const nextExpiresUnix = nowSec + nextTtl;
      if (actor.kind === "agent" && actor.expires_at_unix && nextExpiresUnix > actor.expires_at_unix) {
        return jsonResp({ error: "Cannot extend expiration past caller token timeout" }, 403, securityHeaders);
      }

      const oldHash = rec.token_hash;
      const graceSec = Math.max(0, Math.min(300, Math.floor(Number(body.grace_sec || 0))));
      if (oldHash) {
        if (graceSec > 0) {
          rec.prev_token_hash = oldHash;
          await kv.put(`${AGENT_TOKEN_KV_PREFIX}${oldHash}`, sessionId, { expirationTtl: Math.max(60, graceSec) });
        } else {
          delete rec.prev_token_hash;
          await kv.delete(`${AGENT_TOKEN_KV_PREFIX}${oldHash}`);
        }
      }

      const newToken = `${AGENT_TOKEN_PREFIX}${randomTokenHex(24)}`;
      const newHash = await sha256HexString(newToken);
      rec.token_hash = newHash;
      rec.rotated_at = nowIso;
      rec.rotation_count = (rec.rotation_count || 0) + 1;
      rec.ttl_sec = nextTtl;
      rec.expires_at_unix = nextExpiresUnix;
      rec.expires_at = new Date(nextExpiresUnix * 1000).toISOString();
      rec.lease = await signScopedGrantLease(env, {
        grant_id: rec.grant_id,
        node_id: rec.node_id,
        node_name: rec.agent_name,
        channel: rec.channel,
        scope: rec.effective_scopes.join(","),
        approver: actor.principal,
        issued_at_unix: nowSec,
        expires_at_unix: nextExpiresUnix,
      });

      await kv.put(`${AGENT_TOKEN_KV_PREFIX}${newHash}`, sessionId, { expirationTtl: nextTtl });
      await saveSession(kv, rec);

      return jsonResp(
        {
          ok: true,
          action: "rotated",
          token: newToken,
          grace_sec: graceSec,
          session: sanitizeSessionForResponse(rec, nowSec),
          lease: rec.lease || null,
        },
        200,
        securityHeaders,
      );
    }

    if (action === "revoke") {
      const isSelf = actor.kind === "agent" && actor.session_id === rec.session_id;
      if (!isSelf) {
        const perm = canActorManageTargetScopes(actor, rbac, env, rec.channel, rec.effective_scopes);
        if (!perm.allowed) {
          return jsonResp({ error: perm.reason || "Forbidden" }, 403, securityHeaders);
        }
      }
      if (rec.token_hash) await kv.delete(`${AGENT_TOKEN_KV_PREFIX}${rec.token_hash}`);
      if (rec.prev_token_hash) await kv.delete(`${AGENT_TOKEN_KV_PREFIX}${rec.prev_token_hash}`);
      if (rec.invite_hash) await kv.delete(`${AGENT_INVITE_KV_PREFIX}${rec.invite_hash}`);
      delete rec.token_hash;
      delete rec.prev_token_hash;
      delete rec.invite_hash;
      delete rec.pickup_token;
      rec.status = "revoked";
      rec.revoked_at = nowIso;
      rec.revoked_by = actor.principal;
      await saveSession(kv, rec);
      await recordRevocation(kv, {
        grant_id: rec.grant_id,
        session_id: rec.session_id,
        principal: rec.principal,
        channel: rec.channel,
        revoked_at: nowIso,
        revoked_by: actor.principal,
        reason: body.reason?.trim() || undefined,
      });
      return jsonResp(
        {
          ok: true,
          action: "revoked",
          revoked_grant_id: rec.grant_id,
          session: sanitizeSessionForResponse(rec, nowSec),
        },
        200,
        securityHeaders,
      );
    }
  }

  return null;
}
