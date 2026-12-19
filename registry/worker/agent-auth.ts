import { verifySessionCookie, type KvNamespaceBinding, type SendEmailPayload } from "./auth.ts";
import { appendChannelLogEntries } from "./channel-logs.ts";
import {
  readVaultBlobForLease,
  signScopedGrantLease,
  type GrantsEnv,
  type SignedGrantLease,
} from "./grants.ts";
import { getOwnerEmail } from "./live.ts";
import type { DurableObjectNamespaceLike } from "./mesh-snapshots.ts";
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
  MESH_CHANNEL?: DurableObjectNamespaceLike;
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
  /** Last authenticated API/MCP/ping activity timestamp (used for stale agent cleanup; never revokes token). */
  last_seen_at?: string;
  last_seen_unix?: number;
  last_ping_at?: string;
  ping_ok?: boolean;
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
const AGENT_PICKUP_KV_PREFIX = "agent:pickup:v1:";
const AGENT_PICKUP_DO_NAME = "__agent_auth_pickups__";
const AGENT_GRANT_TO_SESSION_PREFIX = "agent:grant-to-session:v1:";
const AGENT_SESSIONS_INDEX_KEY = "agent:sessions:index:v1";
const AGENT_UPGRADE_KV_PREFIX = "agent:upgrade:v1:";
const AGENT_GRANT_TO_UPGRADE_PREFIX = "agent:grant-to-upgrade:v1:";
const AGENT_UPGRADES_INDEX_KEY = "agent:upgrades:index:v1";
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
    id: "plan",
    label: "Plan Role (Read Code & Telemetry, Write Loop Coordination Only)",
    description:
      "Read all code for granted systems (or all repos), mesh, logs, agents, cameras, and loops — write ONLY back into the shared loop coordination system (zero code or test edits).",
    example: "bundle:plan@metal",
    default_target: "metal",
    implies_description: [
      "channel:read@* & loop:read@* & code:read@* (or granted repos)",
      "agent:read@* & camera:read@* & video:watch@*",
      "loop:plan@<ch> (write ONLY into loop coordination & planning stages)",
      "role: plan (blocks code_commit, control_agent, robot_chat_send, raw logs POST, vault)",
    ],
  },
  {
    id: "test",
    label: "Test Role (Read All Code, Modify Tests Only + Loop Coordination)",
    description:
      "Read all code for each granted system, coordinate with the loop, and modify ONLY test/verifier files (*_test.go, selftest.go, *.test.ts, tests/*, etc.) — cannot modify production code.",
    example: "bundle:test@metal",
    default_target: "metal",
    implies_description: [
      "code:read@<repos> (read all code & tests for granted systems)",
      "code:write-tests@<repos> (modify ONLY test/verifier files; production code blocked)",
      "loop:read@<ch> & loop:plan@<ch> & loop:test@<ch> (loop coordination & verifier lock)",
      "role: test (blocks production code edits, control_agent, robot_chat_send, vault)",
    ],
  },
  {
    id: "work",
    label: "Work Role (Read All Code, Modify Production Code Only + Loop Coordination)",
    description:
      "Read all code (including tests) for each granted system, coordinate with the loop, and modify ONLY non-test production code — cannot modify or weaken test/verifier files.",
    example: "bundle:work@metal",
    default_target: "metal",
    implies_description: [
      "code:read@<repos> (read all code & tests for granted systems)",
      "code:write-work@<repos> (modify ONLY non-test production code; test files blocked)",
      "loop:read@<ch> & loop:plan@<ch> & loop:work@<ch> (loop coordination & adapt/simplify/speed runs)",
      "role: work (blocks test/verifier edits, loop promote, control_agent, robot_chat_send, vault)",
    ],
  },
];

export type AgentLoopRole = "plan" | "test" | "work";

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

export function normalizeLoopRole(raw: unknown): AgentLoopRole | null {
  const clean = String(raw || "").trim().toLowerCase();
  if (clean === "plan" || clean === "planning" || clean === "planner") return "plan";
  if (clean === "test" || clean === "testing" || clean === "tester" || clean === "qa") return "test";
  if (clean === "work" || clean === "worker" || clean === "coder" || clean === "impl") return "work";
  return null;
}

export function roleFromTags(tags?: string[]): AgentLoopRole | null {
  if (!Array.isArray(tags) || tags.length === 0) return null;
  const set = new Set(tags.map((t) => String(t || "").trim().toLowerCase()));
  // Most restrictive wins if multiple tags were ever combined accidentally.
  if (set.has("plan") || set.has("planning")) return "plan";
  if (set.has("test") || set.has("testing")) return "test";
  if (set.has("work") || set.has("worker")) return "work";
  return null;
}

export function hasPlanTag(tags?: string[]): boolean {
  return roleFromTags(tags) === "plan";
}

/**
 * Deterministic classifier separating test/verifier files from production source code.
 * Enforced server-side on every file in POST /api/code/<repo>/commit and MCP code_commit:
 *   - 'test' role may ONLY modify paths where isTestFilePath(path) === true.
 *   - 'work' role may ONLY modify paths where isTestFilePath(path) === false.
 */
export function isTestFilePath(rawPath: string): boolean {
  const p = String(rawPath || "").replace(/\\/g, "/").replace(/^\/+/, "").trim().toLowerCase();
  if (!p) return false;
  if (/(^|\/)(tests?|__tests__|e2e|spec|specs|verifiers?|fixtures|testdata)\//.test(p)) {
    return true;
  }
  if (/_test\.go$/.test(p) || /(^|\/)selftest(_[^/]+)?\.go$/.test(p)) {
    return true;
  }
  if (/\.(test|spec)\.(ts|tsx|js|jsx|mjs|cjs)$/.test(p)) {
    return true;
  }
  if (/(^|\/)test_[^/]+\.py$/.test(p) || /_test\.py$/.test(p) || /(^|\/)conftest\.py$/.test(p)) {
    return true;
  }
  if (/_test\.(rs|swift|sh|ps1)$/.test(p) || /(^|\/)tests\.rs$/.test(p)) {
    return true;
  }
  return false;
}

const EXECUTION_SCOPE_PREFIXES = [
  "code:write@",
  "code:write-tests@",
  "code:write-work@",
  "agent:control@",
  "robot-chat:use@",
  "video:control@",
  "channel:admin@",
  "user:admin@",
  "plugin:authorize@",
  "plugin:publish@",
  "token:manage@",
  "test:run@",
  "loop:promote@",
  "loop:write@",
  "loop:test@",
  "loop:work@",
  "logs:write@",
  "vault:",
];

export function stripExecutionScopes(scopes: string[]): string[] {
  return scopes.filter((s) => {
    const clean = s.trim().toLowerCase();
    if (!clean || clean === "*") return false;
    return !EXECUTION_SCOPE_PREFIXES.some((prefix) => clean.startsWith(prefix));
  });
}

function normalizeRepoTargets(repos?: string[]): string[] {
  if (!Array.isArray(repos)) return [];
  const out = new Set<string>();
  for (const r of repos) {
    const clean = String(r || "").trim().toLowerCase();
    if (clean) out.add(clean);
  }
  return Array.from(out).sort();
}

export function buildRoleScopes(opts: {
  role: AgentLoopRole;
  channel: string;
  repos?: string[];
  existingScopes?: string[];
  allowWildcardRead?: boolean;
}): string[] {
  const ch = (opts.channel || "metal").trim().toLowerCase() || "metal";
  const allowWildcardRead = opts.allowWildcardRead !== false;
  const baseRead = stripExecutionScopes(opts.existingScopes || []);
  const out = new Set<string>(baseRead);

  // Extract any previously granted repo names so tagging an existing session preserves its repo set.
  const inferredRepos = new Set<string>(normalizeRepoTargets(opts.repos));
  if (inferredRepos.size === 0) {
    for (const s of opts.existingScopes || []) {
      const m = /^code:(?:read|write|write-tests|write-work)@([^*\s]+)$/.exec(s.trim().toLowerCase());
      if (m && m[1]) inferredRepos.add(m[1]);
    }
  }

  out.add(`channel:read@${ch}`);
  out.add(`loop:read@${ch}`);
  out.add(`loop:plan@${ch}`);
  if (allowWildcardRead) {
    out.add("channel:read@*");
    out.add("agent:read@*");
    out.add("camera:read@*");
    out.add("video:watch@*");
    out.add("loop:read@*");
  } else {
    out.add(`agent:read@${ch}`);
    out.add(`camera:read@${ch}`);
    out.add(`video:watch@${ch}`);
  }

  const repoTargets = Array.from(inferredRepos).sort();
  if (repoTargets.length > 0) {
    // Scope read (and role-appropriate write) strictly to the granted systems/repos.
    // Remove code:read@* if explicit repos were specified so repo boundaries stay crisp.
    if (opts.repos && opts.repos.length > 0) {
      out.delete("code:read@*");
    }
    for (const r of repoTargets) {
      out.add(`code:read@${r}`);
      if (opts.role === "test") out.add(`code:write-tests@${r}`);
      if (opts.role === "work") out.add(`code:write-work@${r}`);
    }
  } else if (allowWildcardRead) {
    out.add("code:read@*");
    if (opts.role === "test") out.add("code:write-tests@*");
    if (opts.role === "work") out.add("code:write-work@*");
  }

  if (opts.role === "test") {
    out.add(`loop:test@${ch}`);
  } else if (opts.role === "work") {
    out.add(`loop:work@${ch}`);
  }

  return Array.from(out).sort();
}

export function buildPlanScopes(channel: string, existingScopes: string[] = []): string[] {
  return buildRoleScopes({ role: "plan", channel, existingScopes, allowWildcardRead: true });
}

export function resolveAgentLoopRole(actor: UnifiedActor): AgentLoopRole | null {
  if (!actor.authenticated || actor.isSuperuser) return null;
  const fromTags = roleFromTags(actor.tags);
  if (fromTags) return fromTags;
  if (actor.kind !== "agent") return null;
  const hasFullWrite = actor.effective_scopes.some((s) => s === "*" || s.startsWith("code:write@"));
  if (hasFullWrite) return null;
  const hasTestWrite = actor.effective_scopes.some((s) => s.startsWith("code:write-tests@") || s.startsWith("loop:test@"));
  const hasWorkWrite = actor.effective_scopes.some((s) => s.startsWith("code:write-work@") || s.startsWith("loop:work@"));
  if (hasTestWrite && !hasWorkWrite) return "test";
  if (hasWorkWrite && !hasTestWrite) return "work";
  if (actor.effective_scopes.some((s) => s.startsWith("loop:plan@"))) {
    const hasAnyExec = actor.effective_scopes.some((s) =>
      EXECUTION_SCOPE_PREFIXES.some((p) => s.startsWith(p)),
    );
    if (!hasAnyExec) return "plan";
  }
  return null;
}

export function isPlanOnlyActor(actor: UnifiedActor): boolean {
  return resolveAgentLoopRole(actor) === "plan";
}

export function isPlanningOnlyActor(actor: UnifiedActor): boolean {
  return isPlanOnlyActor(actor);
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

    if (name === "plan" || name === "planner" || name === "test" || name === "tester" || name === "work" || name === "worker") {
      const ch = target === "*" ? "*" : target && isValidChannelSlug(target) ? target : channel;
      const role: AgentLoopRole =
        name === "test" || name === "tester" ? "test" : name === "work" || name === "worker" ? "work" : "plan";
      add("channel:read@*");
      if (ch !== "*") add(`channel:read@${ch}`);
      add("code:read@*");
      add("agent:read@*");
      add("camera:read@*");
      add("video:watch@*");
      add("loop:read@*");
      add(`loop:plan@${ch}`);
      if (role === "test") {
        add(`loop:test@${ch}`);
        add("code:write-tests@*");
      } else if (role === "work") {
        add(`loop:work@${ch}`);
        add("code:write-work@*");
      }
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
      } else if (
        clean.startsWith("code:write@") ||
        clean.startsWith("code:write-tests@") ||
        clean.startsWith("code:write-work@")
      ) {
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

export async function touchAgentSessionActivity(
  kv: KvNamespaceBinding | undefined,
  sessionId: string,
  nowSec = Math.floor(Date.now() / 1000),
  opts?: { force?: boolean; ping?: boolean; minWriteIntervalSec?: number },
): Promise<AgentSessionRecord | null> {
  if (!kv || !sessionId) return null;
  const raw = await kv.get(`${AGENT_SESSION_KV_PREFIX}${sessionId}`);
  if (!raw) return null;
  let rec: AgentSessionRecord;
  try {
    rec = JSON.parse(raw) as AgentSessionRecord;
  } catch {
    return null;
  }
  const minInterval = opts?.minWriteIntervalSec ?? 30;
  const shouldWrite =
    Boolean(opts?.force) ||
    Boolean(opts?.ping) ||
    !rec.last_seen_unix ||
    nowSec - rec.last_seen_unix >= minInterval;
  if (!shouldWrite) return rec;

  const iso = new Date(nowSec * 1000).toISOString();
  rec.last_seen_unix = nowSec;
  rec.last_seen_at = iso;
  if (opts?.ping) {
    rec.last_ping_at = iso;
    rec.ping_ok = true;
  }
  try {
    await kv.put(`${AGENT_SESSION_KV_PREFIX}${sessionId}`, JSON.stringify(rec));
  } catch {
    // Best-effort liveness update; never fail authenticated requests
  }
  return rec;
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
  let sessionId = await kv.get(`${AGENT_TOKEN_KV_PREFIX}${hash}`);
  let rec: AgentSessionRecord | null = null;
  if (!sessionId) {
    const doRec = await readAgentSessionByTokenHashFromDo(env, hash);
    if (doRec && doRec.status === "active" && (doRec.token_hash === hash || doRec.prev_token_hash === hash)) {
      sessionId = doRec.session_id;
      rec = doRec;
    } else {
      return { ...empty, reason: "invalid_or_revoked" };
    }
  }

  if (!rec) {
    const raw = await kv.get(`${AGENT_SESSION_KV_PREFIX}${sessionId}`);
    if (raw) {
      try {
        rec = JSON.parse(raw) as AgentSessionRecord;
      } catch {
        return { ...empty, reason: "session_corrupt" };
      }
    }
    if (!rec || rec.status === "pending") {
      const doRec = await readAgentSessionFromDo(env, sessionId);
      if (doRec) rec = doRec;
    }
  }
  if (!rec) {
    return { ...empty, reason: "session_not_found" };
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

  // Refresh live activity timestamp (debounced to 30s) so active LLMs stay visible and returning LLMs reappear automatically.
  await touchAgentSessionActivity(kv, rec.session_id, nowSec);

  const tags = normalizeAgentTags(rec.tags);
  const tagRole = roleFromTags(tags);
  const scopes = tagRole
    ? buildRoleScopes({
        role: tagRole,
        channel: rec.channel,
        existingScopes: rec.effective_scopes,
        allowWildcardRead: rec.effective_scopes.includes("channel:read@*") || rec.effective_scopes.includes("code:read@*"),
      })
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
    scopes.add(`loop:read@${slug}`);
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
      scopes.add(`loop:plan@${slug}`);
      scopes.add(`loop:write@${slug}`);
    }
    if (isAdmin) {
      scopes.add(`channel:admin@${slug}`);
      scopes.add(`user:admin@${slug}`);
      scopes.add(`plugin:authorize@${slug}`);
      scopes.add(`agent:control@${slug}`);
      scopes.add(`token:manage@${slug}`);
      scopes.add(`loop:promote@${slug}`);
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
  const hasExplicitSuperChannel =
    actor.effective_scopes.includes("*") ||
    actor.effective_scopes.includes(`channel:read@${SUPERUSER_CHANNEL}`);
  const slugs = new Set<string>();
  for (const slug of Object.keys(rbac.channels)) {
    if (slug === SUPERUSER_CHANNEL && !hasExplicitSuperChannel) {
      continue;
    }
    if (
      actorHasScope(actor, `channel:read@${slug}`) ||
      actorHasScope(actor, `loop:read@${slug}`) ||
      actorHasScope(actor, `loop:plan@${slug}`) ||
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
  const role = resolveAgentLoopRole(actor);
  if (role === "plan") return false;
  if (role === "test") {
    return actorHasScope(actor, `code:write-tests@${repo}`) || actorHasScope(actor, `code:write@${repo}`);
  }
  if (role === "work") {
    return actorHasScope(actor, `code:write-work@${repo}`) || actorHasScope(actor, `code:write@${repo}`);
  }
  if (actor.kind === "human") return canWriteRepo(env, rbac, actor.email, repo);
  return actorHasScope(actor, `code:write@${repo}`);
}

export function actorCanWriteRepoFile(
  env: RbacEnv,
  rbac: RbacState,
  actor: UnifiedActor,
  repo: string,
  relPath: string,
): { allowed: boolean; reason?: string } {
  if (!actor.authenticated) {
    return { allowed: false, reason: "Authentication required" };
  }
  if (actor.isSuperuser) {
    return { allowed: true };
  }
  const role = resolveAgentLoopRole(actor);
  if (role === "plan") {
    return {
      allowed: false,
      reason: `Forbidden: role 'plan' is read-only for code and may only write into loop coordination (attempted to modify '${relPath}' in '${repo}').`,
    };
  }
  if (role === "test") {
    const canWriteTests =
      actorHasScope(actor, `code:write-tests@${repo}`) || actorHasScope(actor, `code:write@${repo}`);
    if (!canWriteTests) {
      return {
        allowed: false,
        reason: `Forbidden: test role lacks write permission on repo '${repo}' (requires code:write-tests@${repo}).`,
      };
    }
    if (!isTestFilePath(relPath)) {
      return {
        allowed: false,
        reason: `Forbidden: role 'test' may ONLY modify test/verifier files — cannot modify production code file '${relPath}' in '${repo}'.`,
      };
    }
    return { allowed: true };
  }
  if (role === "work") {
    const canWriteWork =
      actorHasScope(actor, `code:write-work@${repo}`) || actorHasScope(actor, `code:write@${repo}`);
    if (!canWriteWork) {
      return {
        allowed: false,
        reason: `Forbidden: work role lacks write permission on repo '${repo}' (requires code:write-work@${repo}).`,
      };
    }
    if (isTestFilePath(relPath)) {
      return {
        allowed: false,
        reason: `Forbidden: role 'work' may ONLY modify production code — cannot modify or weaken test/verifier file '${relPath}' in '${repo}'.`,
      };
    }
    return { allowed: true };
  }
  if (!actorCanWriteRepo(env, rbac, actor, repo)) {
    return {
      allowed: false,
      reason: `Forbidden: write permission on '${repo}' required (scope: code:write@${repo})`,
    };
  }
  return { allowed: true };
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

function getAgentPickupStub(env: AgentAuthEnv) {
  if (!env.MESH_CHANNEL) return null;
  try {
    const id = env.MESH_CHANNEL.idFromName(AGENT_PICKUP_DO_NAME);
    return env.MESH_CHANNEL.get(id);
  } catch {
    return null;
  }
}

function sanitizeSessionForStorage(rec: AgentSessionRecord): AgentSessionRecord {
  const copy: AgentSessionRecord = { ...rec };
  delete copy.pickup_token;
  return copy;
}

/**
 * Atomically stores a newly minted one-time pickup token + active session in both:
 *   1. Strongly-consistent MeshChannelDO SQLite (`agent_pickups`), so `/api/agent/auth/poll`
 *      and `/api/agent/whoami` work immediately across PoPs with zero KV propagation lag.
 *   2. Dedicated KV key `agent:pickup:v1:<sessionId>` (never read while pending, so never
 *      negatively cached by Cloudflare KV) as a fallback when MESH_CHANNEL is unavailable.
 */
async function storeAgentPickup(
  env: AgentAuthEnv,
  kv: KvNamespaceBinding,
  rec: AgentSessionRecord,
  token: string,
  nowSec: number,
): Promise<void> {
  const sanitized = sanitizeSessionForStorage(rec);
  const pickupTtl = Math.min(3600, Math.max(600, rec.ttl_sec || 600));
  await kv.put(`${AGENT_PICKUP_KV_PREFIX}${rec.session_id}`, token, { expirationTtl: pickupTtl });
  const stub = getAgentPickupStub(env);
  if (!stub) return;
  try {
    await stub.fetch("https://mesh-do/agent-pickup/put", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        session_id: rec.session_id,
        status: rec.status,
        pickup_token: token,
        preserve_pickup: false,
        token_hash: rec.status === "active" ? rec.token_hash || null : null,
        session_json: JSON.stringify(sanitized),
        expires_at: rec.expires_at_unix,
        now_sec: nowSec,
      }),
    });
  } catch {
    // Fallback to dedicated KV key if DO is temporarily unavailable.
  }
}

/** Clears any uncollected pickup token and updates session status/hash in DO + KV. */
async function clearAgentPickup(
  env: AgentAuthEnv,
  kv: KvNamespaceBinding,
  rec: AgentSessionRecord,
  nowSec: number,
): Promise<void> {
  await kv.delete(`${AGENT_PICKUP_KV_PREFIX}${rec.session_id}`).catch(() => {});
  const stub = getAgentPickupStub(env);
  if (!stub) return;
  try {
    await stub.fetch("https://mesh-do/agent-pickup/put", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        session_id: rec.session_id,
        status: rec.status,
        pickup_token: null,
        preserve_pickup: false,
        token_hash: rec.status === "active" ? rec.token_hash || null : null,
        session_json: JSON.stringify(sanitizeSessionForStorage(rec)),
        expires_at: rec.expires_at_unix,
        now_sec: nowSec,
      }),
    });
  } catch {
    // Best-effort sync.
  }
}

/** Updates session metadata (e.g. extend / role upgrade) in DO without disturbing an uncollected pickup token. */
async function syncAgentSessionToDo(env: AgentAuthEnv, rec: AgentSessionRecord, nowSec: number): Promise<void> {
  const stub = getAgentPickupStub(env);
  if (!stub) return;
  try {
    await stub.fetch("https://mesh-do/agent-pickup/put", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        session_id: rec.session_id,
        status: rec.status,
        pickup_token: null,
        preserve_pickup: true,
        token_hash: rec.status === "active" ? rec.token_hash || null : null,
        session_json: JSON.stringify(sanitizeSessionForStorage(rec)),
        expires_at: rec.expires_at_unix,
        now_sec: nowSec,
      }),
    });
  } catch {
    // Best-effort sync.
  }
}

async function collectAgentPickupFromDo(
  env: AgentAuthEnv,
  sessionId: string,
  nowSec: number,
): Promise<{
  found: boolean;
  status?: AgentSessionStatus;
  token?: string | null;
  already_collected?: boolean;
  session?: AgentSessionRecord | null;
} | null> {
  const stub = getAgentPickupStub(env);
  if (!stub || !sessionId) return null;
  try {
    const resp = await stub.fetch("https://mesh-do/agent-pickup/collect", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ session_id: sessionId, now_sec: nowSec }),
    });
    if (!resp.ok) return null;
    const data = (await resp.json()) as {
      found?: boolean;
      status?: AgentSessionStatus;
      token?: string | null;
      already_collected?: boolean;
      session_json?: string;
    };
    if (!data.found) return { found: false };
    let parsedSession: AgentSessionRecord | null = null;
    if (data.session_json) {
      try {
        parsedSession = JSON.parse(data.session_json) as AgentSessionRecord;
      } catch {
        parsedSession = null;
      }
    }
    return {
      found: true,
      status: data.status,
      token: data.token ?? null,
      already_collected: Boolean(data.already_collected),
      session: parsedSession,
    };
  } catch {
    return null;
  }
}

async function readAgentSessionFromDo(env: AgentAuthEnv, sessionId: string): Promise<AgentSessionRecord | null> {
  const stub = getAgentPickupStub(env);
  if (!stub || !sessionId) return null;
  try {
    const resp = await stub.fetch(
      `https://mesh-do/agent-pickup/session?session_id=${encodeURIComponent(sessionId)}`,
      { method: "GET" },
    );
    if (!resp.ok) return null;
    const data = (await resp.json()) as { found?: boolean; session_json?: string };
    if (!data.found || !data.session_json) return null;
    return JSON.parse(data.session_json) as AgentSessionRecord;
  } catch {
    return null;
  }
}

async function readAgentSessionByTokenHashFromDo(env: AgentAuthEnv, hash: string): Promise<AgentSessionRecord | null> {
  const stub = getAgentPickupStub(env);
  if (!stub || !hash) return null;
  try {
    const resp = await stub.fetch(`https://mesh-do/agent-pickup/by-token?hash=${encodeURIComponent(hash)}`, {
      method: "GET",
    });
    if (!resp.ok) return null;
    const data = (await resp.json()) as { found?: boolean; session_json?: string };
    if (!data.found || !data.session_json) return null;
    return JSON.parse(data.session_json) as AgentSessionRecord;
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

const AGENT_EMAIL_APPROVE_PREFIX = "agent:email-approve:";

interface AgentEmailApproveRecord {
  grant_id: string;
  session_id: string;
  approver_email: string;
  agent_name: string;
  channel: string;
  role: string;
  verify_code: string;
  created_at: string;
}

function escapeAgentHtml(raw: string): string {
  return String(raw)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function renderAgentEmailDecisionHtml(opts: {
  title: string;
  badge: string;
  isError?: boolean;
  summary: string;
  details: Array<[string, string]>;
  origin: string;
}): string {
  const accent = opts.isError ? "#ef4444" : "#ffffff";
  const rows = opts.details
    .map(
      ([k, v]) =>
        `<tr><td style="padding:6px 0;color:#8a8a8e;width:110px;">${escapeAgentHtml(k)}</td><td style="padding:6px 0;color:#ffffff;">${escapeAgentHtml(v)}</td></tr>`,
    )
    .join("");
  return `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeAgentHtml(opts.title)} — dialtone.earth</title></head>
<body style="margin:0;padding:24px;background:#000000;color:#ffffff;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;">
  <div style="max-width:520px;margin:28px auto;background:#0a0a0c;border:1px solid ${opts.isError ? "#7f1d1d" : "#27272a"};border-radius:8px;padding:24px;">
    <div style="display:inline-block;padding:3px 8px;border-radius:4px;font-size:11px;font-weight:700;letter-spacing:0.1em;background:${opts.isError ? "#3b0a0a" : "#ffffff"};color:${opts.isError ? "#fca5a5" : "#000000"};margin-bottom:14px;">${escapeAgentHtml(opts.badge)}</div>
    <h1 style="margin:0 0 10px;font-size:18px;color:${accent};">${escapeAgentHtml(opts.title)}</h1>
    <p style="margin:0 0 18px;font-size:13px;line-height:1.5;color:#a1a1aa;">${escapeAgentHtml(opts.summary)}</p>
    <table style="width:100%;border-collapse:collapse;font-size:12.5px;margin:0 0 20px;border-top:1px solid #1f1f23;border-bottom:1px solid #1f1f23;">${rows}</table>
    <a href="${escapeAgentHtml(opts.origin)}/graph" style="display:inline-block;padding:10px 16px;background:#ffffff;color:#000000;text-decoration:none;border-radius:5px;font-weight:700;font-size:12.5px;">Open Dialtone Graph →</a>
  </div>
</body>
</html>`;
}

function renderAgentApprovalEmailHtml(opts: {
  host: string;
  agentName: string;
  principal: string;
  channel: string;
  roleLabel: string;
  repoSummary: string;
  ttlMin: number;
  verifyCode: string;
  reason: string;
  approveUrl: string;
  denyUrl: string;
}): string {
  return `<!doctype html>
<html lang="en">
<body style="margin:0;padding:24px;background:#000000;color:#ffffff;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;">
  <div style="max-width:540px;margin:0 auto;background:#0a0a0c;border:1px solid #27272a;border-radius:8px;padding:24px;">
    <p style="margin:0 0 6px;font-size:11px;letter-spacing:0.12em;text-transform:uppercase;color:#8a8a8e;">DIALTONE // EARTH — 1-CLICK AGENT APPROVAL</p>
    <h1 style="margin:0 0 14px;font-size:18px;color:#ffffff;">Approve ${escapeAgentHtml(opts.agentName)} on #${escapeAgentHtml(opts.channel)}</h1>
    <table style="width:100%;border-collapse:collapse;font-size:13px;margin:0 0 20px;border-top:1px solid #1f1f23;border-bottom:1px solid #1f1f23;">
      <tr><td style="padding:7px 0;color:#8a8a8e;width:110px;">Agent</td><td style="padding:7px 0;color:#ffffff;"><strong>${escapeAgentHtml(opts.principal)}</strong></td></tr>
      <tr><td style="padding:7px 0;color:#8a8a8e;">Channel</td><td style="padding:7px 0;color:#ffffff;">#${escapeAgentHtml(opts.channel)}</td></tr>
      <tr><td style="padding:7px 0;color:#8a8a8e;">Role</td><td style="padding:7px 0;color:#ffffff;">${escapeAgentHtml(opts.roleLabel)} (${escapeAgentHtml(opts.repoSummary)})</td></tr>
      <tr><td style="padding:7px 0;color:#8a8a8e;">Verify Code</td><td style="padding:7px 0;color:#ffffff;"><strong>${escapeAgentHtml(opts.verifyCode)}</strong></td></tr>
      <tr><td style="padding:7px 0;color:#8a8a8e;">TTL</td><td style="padding:7px 0;color:#ffffff;">${opts.ttlMin} min</td></tr>
      <tr><td style="padding:7px 0;color:#8a8a8e;">Reason</td><td style="padding:7px 0;color:#d4d4d8;">${escapeAgentHtml(opts.reason)}</td></tr>
    </table>
    <p style="margin:0 0 16px;">
      <a href="${escapeAgentHtml(opts.approveUrl)}" style="display:inline-block;padding:12px 22px;background:#ffffff;color:#000000;text-decoration:none;border-radius:6px;font-weight:700;font-size:14px;margin-right:10px;">Approve Access (1 Click)</a>
      <a href="${escapeAgentHtml(opts.denyUrl)}" style="display:inline-block;padding:12px 18px;background:#18181b;color:#fca5a5;border:1px solid #7f1d1d;text-decoration:none;border-radius:6px;font-weight:700;font-size:13px;">Deny</a>
    </p>
    <p style="margin:0;font-size:11.5px;color:#8a8a8e;">Single-use link expires in 15 minutes. You can also approve in the Dialtone iOS app (AUTH tab) on ${escapeAgentHtml(opts.host)}.</p>
  </div>
</body>
</html>`;
}

export async function handleAgentAuthRoute(opts: {
  request: Request;
  env: AgentAuthEnv;
  securityHeaders: Record<string, string>;
  fetchImpl?: typeof fetch;
  sendEmail?: (payload: SendEmailPayload) => Promise<unknown>;
  nowSec?: number;
  onUpgradeRequested?: (opts: {
    actor: UnifiedActor;
    upgrade: AgentUpgradeRequestRecord;
    pushSent: number;
    nowIso: string;
  }) => Promise<string | undefined>;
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

  // 0. 1-Click Email Approval / Denial: GET or POST /api/agent/auth/email-decide?token=...&decision=approve|deny
  if (path === "/api/agent/auth/email-decide" && (request.method === "GET" || request.method === "POST" || request.method === "HEAD")) {
    const ua = request.headers.get("user-agent") || "";
    if (request.method === "HEAD" || /Slackbot|Twitterbot|facebookexternalhit|WhatsApp|Discordbot|LinkedInBot/i.test(ua)) {
      return new Response(null, { status: 200, headers: securityHeaders });
    }
    const htmlHeaders = {
      ...securityHeaders,
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
    };
    if (!kv) {
      return new Response(
        renderAgentEmailDecisionHtml({
          title: "Auth storage unavailable",
          badge: "ERROR",
          isError: true,
          summary: "DIALTONE_AUTH_TOKENS KV binding is not configured.",
          details: [],
          origin: url.origin,
        }),
        { status: 503, headers: htmlHeaders },
      );
    }
    const rawToken = (url.searchParams.get("token") || "").trim();
    const decisionParam = (url.searchParams.get("decision") || "approve").trim().toLowerCase();
    const decision: "approve" | "deny" = decisionParam === "deny" ? "deny" : "approve";
    if (!rawToken || rawToken.length < 16) {
      return new Response(
        renderAgentEmailDecisionHtml({
          title: "Missing approval token",
          badge: "INVALID LINK",
          isError: true,
          summary: "This 1-click approval link is incomplete.",
          details: [],
          origin: url.origin,
        }),
        { status: 400, headers: htmlHeaders },
      );
    }
    const tokenHash = await sha256HexString(rawToken);
    const kvKey = `${AGENT_EMAIL_APPROVE_PREFIX}${tokenHash}`;
    const rawRec = await kv.get(kvKey);
    if (!rawRec) {
      return new Response(
        renderAgentEmailDecisionHtml({
          title: "Link already used or expired",
          badge: "EXPIRED",
          isError: true,
          summary: "This 1-click email link was already used or has expired (15 min limit).",
          details: [],
          origin: url.origin,
        }),
        { status: 410, headers: htmlHeaders },
      );
    }
    await kv.delete(kvKey).catch(() => {});
    let emailRec: AgentEmailApproveRecord;
    try {
      emailRec = JSON.parse(rawRec) as AgentEmailApproveRecord;
    } catch {
      return new Response(
        renderAgentEmailDecisionHtml({
          title: "Corrupt approval link",
          badge: "ERROR",
          isError: true,
          summary: "Could not parse approval record.",
          details: [],
          origin: url.origin,
        }),
        { status: 400, headers: htmlHeaders },
      );
    }
    const rbac = await loadRbacState(env);
    const result = await decidePendingAgentGrantByGrantId({
      env,
      rbac,
      kv,
      grantId: emailRec.grant_id,
      decision,
      approverEmail: emailRec.approver_email,
      nowSec,
      nowIso,
    });
    if (!result.found || !result.ok) {
      return new Response(
        renderAgentEmailDecisionHtml({
          title: result.error || "Request already decided",
          badge: "NOT PENDING",
          isError: true,
          summary: "This agent request was already approved, denied, or expired.",
          details: [
            ["Agent", emailRec.agent_name],
            ["Channel", `#${emailRec.channel}`],
            ["Code", emailRec.verify_code],
          ],
          origin: url.origin,
        }),
        { status: result.statusCode || 409, headers: htmlHeaders },
      );
    }
    const approved = decision === "approve";
    return new Response(
      renderAgentEmailDecisionHtml({
        title: approved ? `Approved ${emailRec.agent_name}` : `Denied ${emailRec.agent_name}`,
        badge: approved ? "APPROVED · 1-CLICK" : "DENIED",
        isError: !approved,
        summary: approved
          ? "The agent's poll call has been unlocked with a scoped Bearer token for dialtone.earth & Dialtone Graph. You can close this tab."
          : "The agent join request was denied and no token was issued.",
        details: [
          ["Agent", emailRec.agent_name],
          ["Channel", `#${emailRec.channel}`],
          ["Role", emailRec.role],
          ["Verify Code", emailRec.verify_code],
          ["Approver", emailRec.approver_email],
          ["Expires", result.expires_at || "—"],
        ],
        origin: url.origin,
      }),
      { status: 200, headers: htmlHeaders },
    );
  }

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
      if (!lease) {
        const doRec = await readAgentSessionFromDo(env, actor.session_id);
        lease = doRec?.lease;
      }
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

  // 3b. Access Control Upgrade Requests: POST /api/agent/upgrade & GET /api/agent/upgrade/<upgrade_id>
  if (path === "/api/agent/upgrade" && request.method === "POST") {
    const actor = await resolveUnifiedActor(request, env, host, nowSec);
    if (!actor.authenticated || actor.kind !== "agent" || !actor.session_id) {
      return jsonResp(
        { ok: false, error: "Authenticated agent bearer token (dtagent_...) is required to request an access upgrade" },
        401,
        securityHeaders,
      );
    }
    if (!kv) {
      return jsonResp({ ok: false, error: "KV storage required" }, 503, securityHeaders);
    }
    const body = (await request.json().catch(() => ({}))) as {
      requested_role?: string;
      role?: string;
      repos?: string[];
      requested_repos?: string[];
      reason?: string;
      goal_id?: string;
      parent_id?: string;
      channel?: string;
      ttl_sec?: number;
    };
    const requestedRole = normalizeLoopRole(body.requested_role || body.role);
    if (!requestedRole) {
      return jsonResp(
        { ok: false, error: "requested_role is required (must be 'plan', 'test', or 'work')" },
        400,
        securityHeaders,
      );
    }
    const reason = String(body.reason || "").trim().slice(0, 360);
    if (!reason) {
      return jsonResp(
        { ok: false, error: "reason is required so the owner sees what the access upgrade is for" },
        400,
        securityHeaders,
      );
    }
    const rawRepos = Array.isArray(body.requested_repos)
      ? body.requested_repos
      : Array.isArray(body.repos)
        ? body.repos
        : [];
    const result = await createAgentUpgradeRequest({
      env,
      kv,
      sessionId: actor.session_id,
      requestedRole,
      requestedRepos: rawRepos.map(String),
      reason,
      goalId: typeof body.goal_id === "string" ? body.goal_id.trim() : undefined,
      parentId: typeof body.parent_id === "string" ? body.parent_id.trim() : undefined,
      ttlSec: typeof body.ttl_sec === "number" && Number.isFinite(body.ttl_sec) ? body.ttl_sec : undefined,
      nowSec,
      fetchImpl: opts.fetchImpl,
    });
    if (!result.ok) {
      return jsonResp({ ok: false, error: result.error }, result.statusCode, securityHeaders);
    }
    const coordinationId = opts.onUpgradeRequested
      ? await opts.onUpgradeRequested({
          actor,
          upgrade: result.upgrade!,
          pushSent: result.pushSent,
          nowIso,
        }).catch(() => undefined)
      : undefined;
    return jsonResp(
      {
        ok: true,
        upgrade: result.upgrade,
        grant_id: result.upgrade!.grant_id,
        upgrade_id: result.upgrade!.upgrade_id,
        status: result.upgrade!.status,
        push_sent: result.pushSent,
        push_attempted: result.pushAttempted,
        ...(coordinationId ? { coordination_id: coordinationId } : {}),
        poll_url: `${url.origin}/api/agent/upgrade/${result.upgrade!.upgrade_id}`,
        message: "Access upgrade requested. Owner notified via Dialtone iOS push alert and Approvals panel; once approved your existing bearer token upgrades automatically.",
      },
      202,
      securityHeaders,
    );
  }

  const upgradeGetMatch = /^\/api\/agent\/upgrade\/([a-z0-9_-]+)$/.exec(path);
  if (upgradeGetMatch && (request.method === "GET" || request.method === "HEAD")) {
    const actor = await resolveUnifiedActor(request, env, host, nowSec);
    if (!actor.authenticated) {
      return jsonResp({ ok: false, error: "Sign-in required" }, 401, securityHeaders);
    }
    if (!kv) {
      return jsonResp({ ok: false, error: "KV storage required" }, 503, securityHeaders);
    }
    const upg = await getAgentUpgradeRequest(kv, upgradeGetMatch[1], nowSec);
    if (!upg) {
      return jsonResp({ ok: false, error: "Upgrade request not found" }, 404, securityHeaders);
    }
    if (actor.kind === "agent" && actor.session_id !== upg.session_id) {
      return jsonResp({ ok: false, error: "Forbidden: cannot inspect another agent's upgrade request" }, 403, securityHeaders);
    }
    return jsonResp({ ok: true, upgrade: upg }, 200, securityHeaders);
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

  // 5. Self-requested LLM auth start: POST /api/agent/auth/start (generic zero-secret join -> iOS 1-tap approval)
  if (path === "/api/agent/auth/start" && request.method === "POST") {
    const body = (await request.json().catch(() => ({}))) as {
      agent_name?: string;
      channel?: string;
      role?: string;
      repos?: string[];
      tags?: string[];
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
    const reqRepos = Array.isArray(body.repos) ? body.repos.map((r) => String(r).trim().toLowerCase()).filter(Boolean) : [];
    const vaultServices = Array.isArray(body.vault_services)
      ? body.vault_services.map((v) => String(v).trim().toLowerCase()).filter(Boolean)
      : [];

    const tagSet = new Set<string>(normalizeAgentTags(body.tags));
    const explicitRole = normalizeLoopRole(body.role);
    const bundleRole: AgentLoopRole | null = (() => {
      for (const b of bundles) {
        const r = normalizeLoopRole(b.toLowerCase().replace(/^bundle:/, "").split("@")[0]);
        if (r) return r;
      }
      return null;
    })();
    const tagRole = roleFromTags(Array.from(tagSet));
    // If no explicit bundles/scopes/vault_services were passed, default self-join requests to 'plan' role.
    const loopRole: AgentLoopRole | null =
      explicitRole ||
      bundleRole ||
      tagRole ||
      (bundles.length === 0 && reqScopes.length === 0 && vaultServices.length === 0 ? "plan" : null);

    if (loopRole) {
      tagSet.delete("planning");
      tagSet.delete("plan");
      tagSet.delete("test");
      tagSet.delete("work");
      tagSet.add(loopRole);
    }
    const tags = Array.from(tagSet).sort();

    let effectiveScopes = expandCapabilities({
      channel,
      bundles,
      scopes: reqScopes,
      vaultServices: loopRole ? [] : vaultServices,
    });
    if (loopRole) {
      effectiveScopes = buildRoleScopes({
        role: loopRole,
        channel,
        repos: reqRepos.length > 0 ? reqRepos : undefined,
        existingScopes: effectiveScopes,
        allowWildcardRead: true,
      });
    }
    if (effectiveScopes.length === 0) {
      effectiveScopes.push(`channel:read@${channel}`);
    }

    const ttlSec = clampTtlSec(body.ttl_sec, loopRole ? 86400 : DEFAULT_TTL_SEC);
    const pendingWindowSec = 900; // 15 minutes to approve on Dialtone iOS app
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
      tags,
      vault_services: loopRole ? [] : vaultServices,
      reason:
        String(body.reason || "").trim().slice(0, 240) ||
        (loopRole
          ? `LLM self-join request (role=${loopRole}${reqRepos.length ? `, repos=${reqRepos.join(",")}` : ""})`
          : `LLM self-join request (${agentName})`),
      node_id: String(body.node_id || `llm-${agentName}`).trim().slice(0, 96),
      x25519_pubkey: body.x25519_pubkey?.trim() || undefined,
      code_challenge: body.code_challenge?.trim() || undefined,
      verify_code: verifyCode,
      status: "pending",
      ttl_sec: ttlSec,
      created_at: nowIso,
      expires_at: new Date((nowSec + pendingWindowSec) * 1000).toISOString(),
      expires_at_unix: nowSec + pendingWindowSec,
      rotation_count: 0,
    };

    await saveSession(kv, rec);
    await kv.put(`${AGENT_GRANT_TO_SESSION_PREFIX}${grantId}`, sessionId, {
      expirationTtl: pendingWindowSec,
    });

    const roleLabel = loopRole || "custom";
    const repoSummary = reqRepos.length > 0 ? reqRepos.join(", ") : "all repos";

    // Notify superuser via Dialtone iOS push notification AND 1-click approval email.
    const owner = getOwnerEmail(env);
    let pushSent = 0;
    let pushAttempted = 0;
    try {
      const pushRes = await sendApprovalPushToEmails({
        env,
        emails: [owner],
        payload: {
          kind: "grant",
          title: `LLM Join (${roleLabel}): ${agentName}`,
          body: `#${channel} · role=${roleLabel} · ${repoSummary} · code ${verifyCode}`,
          grant_id: grantId,
          node_name: agentName,
          channel,
          grant_type: "agent_session",
          scope: `role=${roleLabel} (${repoSummary})`,
          ttl_sec: ttlSec,
          reason: rec.reason,
          verify_code: verifyCode,
        },
        fetchImpl: opts.fetchImpl,
      });
      pushSent = pushRes.delivered;
      pushAttempted = pushRes.attempted;
    } catch {
      // Non-fatal push failure
    }

    let emailSent = false;
    try {
      const emailToken = randomTokenHex(24);
      const emailTokenHash = await sha256HexString(emailToken);
      const emailRec: AgentEmailApproveRecord = {
        grant_id: grantId,
        session_id: sessionId,
        approver_email: owner,
        agent_name: agentName,
        channel,
        role: roleLabel,
        verify_code: verifyCode,
        created_at: nowIso,
      };
      await kv.put(`${AGENT_EMAIL_APPROVE_PREFIX}${emailTokenHash}`, JSON.stringify(emailRec), {
        expirationTtl: pendingWindowSec,
      });
      const emailApproveUrl = `${url.origin}/api/agent/auth/email-decide?token=${encodeURIComponent(emailToken)}&decision=approve`;
      const emailDenyUrl = `${url.origin}/api/agent/auth/email-decide?token=${encodeURIComponent(emailToken)}&decision=deny`;
      const fromEmail = (env.MAGIC_LINK_FROM || `auth@${host}`).trim();
      const ttlMin = Math.max(1, Math.round(ttlSec / 60));
      const emailPayload: SendEmailPayload = {
        from: { email: fromEmail, name: "dialtone.earth" },
        to: owner,
        subject: `Approve ${agentName} on #${channel} (1-click · code ${verifyCode})`,
        text: [
          `1-Click Agent Approval on ${host}`,
          ``,
          `Agent:       ${rec.principal}`,
          `Channel:     #${channel}`,
          `Role:        ${roleLabel} (${repoSummary})`,
          `Verify Code: ${verifyCode}`,
          `TTL:         ${ttlMin} min`,
          `Reason:      ${rec.reason}`,
          ``,
          `APPROVE (1 CLICK):`,
          emailApproveUrl,
          ``,
          `DENY:`,
          emailDenyUrl,
          ``,
          `Expires in 15 minutes. You can also approve inside the Dialtone iOS app (AUTH tab).`,
        ].join("\n"),
        html: renderAgentApprovalEmailHtml({
          host,
          agentName,
          principal: rec.principal,
          channel,
          roleLabel,
          repoSummary,
          ttlMin,
          verifyCode,
          reason: rec.reason,
          approveUrl: emailApproveUrl,
          denyUrl: emailDenyUrl,
        }),
      };
      if (opts.sendEmail) {
        await opts.sendEmail(emailPayload);
        emailSent = true;
      } else if (env.SEND_EMAIL) {
        await env.SEND_EMAIL.send(emailPayload);
        emailSent = true;
      }
    } catch {
      // Non-fatal email failure
    }

    await appendChannelLogEntries(
      kv,
      channel,
      [
        {
          level: "info",
          kind: "auth",
          host: rec.node_id,
          plugin: "auth",
          user: rec.principal,
          code: "AGENT_AUTH_REQUESTED",
          message: `Pending LLM join request: ${rec.principal} role=${roleLabel} repos=[${repoSummary}] code=${verifyCode} (grant=${grantId}, push_sent=${pushSent}, email_sent=${emailSent})`,
        },
      ],
      { host: rec.node_id, plugin: "auth", user: rec.principal, nowIso },
    );

    return jsonResp(
      {
        ok: true,
        session_id: sessionId,
        grant_id: grantId,
        principal: rec.principal,
        agent_name: agentName,
        channel,
        role: loopRole,
        tags,
        repos: reqRepos,
        verify_code: verifyCode,
        status: "pending",
        ttl_sec: ttlSec,
        pending_expires_in_sec: pendingWindowSec,
        push_sent: pushSent,
        push_attempted: pushAttempted,
        email_sent: emailSent,
        expanded_scopes: effectiveScopes,
        poll_url: `${url.origin}/api/agent/auth/poll`,
        mcp_url: `${url.origin}/mcp`,
        graph_mcp_url: `${url.origin}/graph/mcp`,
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
    const sessionId = String(body.session_id || "").trim();
    let rec = await loadSession(kv, sessionId);
    if (!rec && sessionId) {
      rec = await readAgentSessionFromDo(env, sessionId);
    }
    if (!rec) {
      return jsonResp({ error: "Agent auth session not found" }, 404, securityHeaders);
    }
    // Validate PKCE code_verifier BEFORE touching DO/KV pickup state so a wrong verifier never consumes the token.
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

    const pickupKey = `${AGENT_PICKUP_KV_PREFIX}${rec.session_id}`;

    // Strongly-consistent DO check FIRST: avoids 25-60s Cloudflare KV edge cache lag
    // (repeated 3s polls pin status:"pending" in KV edge cache) and makes one-time pickup atomic.
    const doPickup = await collectAgentPickupFromDo(env, rec.session_id, nowSec);
    if (doPickup && doPickup.found) {
      const activeRec = doPickup.session || rec;
      const status = doPickup.status || activeRec.status;
      if (status === "denied" || status === "revoked" || status === "expired") {
        return jsonResp({ status, session_id: activeRec.session_id }, 403, securityHeaders);
      }
      if (status === "active") {
        if (activeRec.expires_at_unix <= nowSec) {
          return jsonResp({ status: "expired", session_id: activeRec.session_id }, 403, securityHeaders);
        }
        const pickup = doPickup.token || "";
        if (pickup) {
          await kv.delete(pickupKey).catch(() => {});
        }
        await appendChannelLogEntries(
          kv,
          activeRec.channel,
          [
            {
              level: pickup ? "info" : "warn",
              kind: "auth",
              host: activeRec.node_id,
              plugin: "auth",
              user: activeRec.principal,
              code: pickup ? "AGENT_AUTH_TOKEN_COLLECTED" : "AGENT_AUTH_TOKEN_ALREADY_COLLECTED",
              message: pickup
                ? `Agent ${activeRec.principal} collected one-time bearer token via DO pickup (session=${activeRec.session_id}, grant=${activeRec.grant_id})`
                : `Agent ${activeRec.principal} polled already-collected session via DO (session=${activeRec.session_id}, grant=${activeRec.grant_id})`,
            },
          ],
          { host: activeRec.node_id, plugin: "auth", user: activeRec.principal, nowIso },
        ).catch(() => {});
        return jsonResp(
          {
            ok: true,
            status: "active",
            session_id: activeRec.session_id,
            grant_id: activeRec.grant_id,
            principal: activeRec.principal,
            channel: activeRec.channel,
            effective_scopes: activeRec.effective_scopes,
            expires_at: activeRec.expires_at,
            ttl_remaining_sec: Math.max(0, activeRec.expires_at_unix - nowSec),
            ...(pickup ? { token: pickup } : { token_already_collected: true }),
            lease: activeRec.lease || null,
            spec_url: `${url.origin}/api/agent/spec.json`,
          },
          200,
          securityHeaders,
        );
      }
    }

    // Fallback path (KV-only test environments without MESH_CHANNEL, or legacy pre-DO sessions).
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

    // Active in KV! Read dedicated pickup key (never read while pending) with legacy fallback.
    const dedicatedPickup = await kv.get(pickupKey);
    const pickup = dedicatedPickup || rec.pickup_token || "";
    if (dedicatedPickup) {
      await kv.delete(pickupKey).catch(() => {});
    }
    if (rec.pickup_token) {
      delete rec.pickup_token;
      await saveSession(kv, rec);
    }
    await appendChannelLogEntries(
      kv,
      rec.channel,
      [
        {
          level: pickup ? "info" : "warn",
          kind: "auth",
          host: rec.node_id,
          plugin: "auth",
          user: rec.principal,
          code: pickup ? "AGENT_AUTH_TOKEN_COLLECTED" : "AGENT_AUTH_TOKEN_ALREADY_COLLECTED",
          message: pickup
            ? `Agent ${rec.principal} collected one-time bearer token via KV pickup (session=${rec.session_id}, grant=${rec.grant_id})`
            : `Agent ${rec.principal} polled already-collected session via KV (session=${rec.session_id}, grant=${rec.grant_id})`,
        },
      ],
      { host: rec.node_id, plugin: "auth", user: rec.principal, nowIso },
    ).catch(() => {});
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
      role?: string;
      repos?: string[];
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
    const reqRepos = Array.isArray(body.repos) ? body.repos.map((r) => String(r).trim().toLowerCase()).filter(Boolean) : [];
    const vaultServices = Array.isArray(body.vault_services)
      ? body.vault_services.map((v) => String(v).trim().toLowerCase()).filter(Boolean)
      : [];
    const excludeScopes = Array.isArray(body.exclude_scopes)
      ? body.exclude_scopes.map((s) => String(s).trim())
      : [];
    const tagSet = new Set<string>(normalizeAgentTags(body.tags));
    const explicitRole = normalizeLoopRole(body.role);
    const bundleRole: AgentLoopRole | null = (() => {
      for (const b of bundles) {
        const clean = b.toLowerCase().replace(/^bundle:/, "").split("@")[0];
        const r = normalizeLoopRole(clean);
        if (r) return r;
      }
      return null;
    })();
    const loopRole = explicitRole || bundleRole || roleFromTags(Array.from(tagSet));
    if (loopRole) {
      tagSet.delete("planning");
      tagSet.delete("plan");
      tagSet.delete("test");
      tagSet.delete("work");
      tagSet.add(loopRole);
    }
    const tags = Array.from(tagSet).sort();

    let effectiveScopes = expandCapabilities({
      channel,
      bundles,
      scopes: reqScopes,
      vaultServices: loopRole ? [] : vaultServices,
      excludeScopes,
    });
    if (loopRole) {
      effectiveScopes = buildRoleScopes({
        role: loopRole,
        channel,
        repos: reqRepos.length > 0 ? reqRepos : undefined,
        existingScopes: effectiveScopes,
        allowWildcardRead: actor.isSuperuser,
      });
    }
    if (effectiveScopes.length === 0) {
      return jsonResp({ error: "Specify at least one bundle, scope, role, or vault_service" }, 400, securityHeaders);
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
      vault_services: loopRole ? [] : vaultServices,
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
      role?: string;
      repos?: string[];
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
      const nextTagSet = new Set<string>(normalizeAgentTags(body.tags));
      const explicitRole = normalizeLoopRole(body.role);
      const nextRole = explicitRole || roleFromTags(Array.from(nextTagSet));
      if (nextRole) {
        nextTagSet.delete("planning");
        nextTagSet.delete("plan");
        nextTagSet.delete("test");
        nextTagSet.delete("work");
        nextTagSet.add(nextRole);
      }
      const nextTags = Array.from(nextTagSet).sort();
      rec.tags = nextTags;
      if (nextRole) {
        rec.vault_services = [];
        const reqRepos = Array.isArray(body.repos)
          ? body.repos.map((r) => String(r).trim().toLowerCase()).filter(Boolean)
          : undefined;
        rec.effective_scopes = buildRoleScopes({
          role: nextRole,
          channel: rec.channel,
          repos: reqRepos && reqRepos.length > 0 ? reqRepos : undefined,
          existingScopes: rec.effective_scopes,
          allowWildcardRead: actor.isSuperuser,
        });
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
      delete rec.pickup_token;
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
      await storeAgentPickup(env, kv, rec, token, nowSec);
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
      await clearAgentPickup(env, kv, rec, nowSec);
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
      await syncAgentSessionToDo(env, rec, nowSec);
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
      delete rec.pickup_token;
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
      await clearAgentPickup(env, kv, rec, nowSec);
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
      await clearAgentPickup(env, kv, rec, nowSec);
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

export interface PendingAgentGrantView {
  grant_id: string;
  session_id: string;
  upgrade_id?: string;
  node_id: string;
  node_name: string;
  channel: string;
  grant_type: "agent_session" | "agent_upgrade";
  scope: string;
  requested_keys: string[];
  reason: string;
  ttl_sec: number;
  status: "pending";
  created_at: string;
  expires_at: string;
  role: AgentLoopRole | null;
  current_role?: AgentLoopRole | null;
  tags: string[];
  verify_code?: string;
  goal_id?: string;
}

export interface AgentUpgradeRequestRecord {
  upgrade_id: string;
  grant_id: string;
  session_id: string;
  principal: string;
  agent_name: string;
  node_id: string;
  channel: string;
  current_role: AgentLoopRole | null;
  requested_role: AgentLoopRole;
  current_repos: string[];
  requested_repos: string[];
  effective_scopes_preview: string[];
  reason: string;
  goal_id?: string;
  parent_id?: string;
  ttl_sec: number;
  status: "pending" | "approved" | "denied" | "expired";
  created_at: string;
  expires_at: string;
  expires_at_unix: number;
  decided_at?: string;
  decided_by?: string;
}

async function loadUpgradeIndex(kv: KvNamespaceBinding): Promise<string[]> {
  const raw = await kv.get(AGENT_UPGRADES_INDEX_KEY);
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

async function saveUpgradeRequest(kv: KvNamespaceBinding, rec: AgentUpgradeRequestRecord): Promise<void> {
  await kv.put(`${AGENT_UPGRADE_KV_PREFIX}${rec.upgrade_id}`, JSON.stringify(rec));
  const idx = await loadUpgradeIndex(kv);
  const next = [rec.upgrade_id, ...idx.filter((id) => id !== rec.upgrade_id)].slice(0, 120);
  await kv.put(AGENT_UPGRADES_INDEX_KEY, JSON.stringify(next));
}

export async function getAgentUpgradeRequest(
  kv: KvNamespaceBinding | undefined,
  upgradeId: string,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<AgentUpgradeRequestRecord | null> {
  if (!kv || !upgradeId) return null;
  const raw = await kv.get(`${AGENT_UPGRADE_KV_PREFIX}${upgradeId}`);
  if (!raw) return null;
  try {
    const rec = JSON.parse(raw) as AgentUpgradeRequestRecord;
    if (rec.status === "pending" && rec.expires_at_unix <= nowSec) {
      rec.status = "expired";
    }
    return rec;
  } catch {
    return null;
  }
}

export async function listAgentUpgradeRequests(
  kv: KvNamespaceBinding | undefined,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<AgentUpgradeRequestRecord[]> {
  if (!kv) return [];
  const ids = await loadUpgradeIndex(kv);
  const out: AgentUpgradeRequestRecord[] = [];
  for (const id of ids) {
    const rec = await getAgentUpgradeRequest(kv, id, nowSec);
    if (rec) out.push(rec);
  }
  return out;
}

export async function createAgentUpgradeRequest(opts: {
  env: AgentAuthEnv;
  kv: KvNamespaceBinding;
  sessionId: string;
  requestedRole: AgentLoopRole;
  requestedRepos?: string[];
  reason: string;
  goalId?: string;
  parentId?: string;
  ttlSec?: number;
  nowSec?: number;
  fetchImpl?: typeof fetch;
}): Promise<{
  ok: boolean;
  statusCode: number;
  error?: string;
  upgrade?: AgentUpgradeRequestRecord;
  pushSent: number;
  pushAttempted: number;
}> {
  const { env, kv, sessionId, requestedRole } = opts;
  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
  const nowIso = new Date(nowSec * 1000).toISOString();
  const session = await loadSession(kv, sessionId);
  if (!session || session.status !== "active" || session.expires_at_unix <= nowSec) {
    return {
      ok: false,
      statusCode: 404,
      error: "Active agent session not found or expired",
      pushSent: 0,
      pushAttempted: 0,
    };
  }
  const cleanReason = String(opts.reason || "").trim().slice(0, 360);
  if (!cleanReason) {
    return {
      ok: false,
      statusCode: 400,
      error: "reason is required so the owner knows what this access upgrade is for",
      pushSent: 0,
      pushAttempted: 0,
    };
  }
  const currentRole = roleFromTags(session.tags);
  const currentRepos = extractRepoListFromScopes(session.effective_scopes);
  const cleanRequestedRepos = Array.from(
    new Set(
      (opts.requestedRepos || [])
        .map((r) => String(r).trim().toLowerCase())
        .filter((r) => /^[a-z0-9][a-z0-9._-]{0,63}$/.test(r)),
    ),
  ).sort();
  const mergedRepos =
    cleanRequestedRepos.length > 0
      ? Array.from(new Set([...currentRepos, ...cleanRequestedRepos])).sort()
      : currentRepos;

  const previewScopes = buildRoleScopes({
    role: requestedRole,
    channel: session.channel,
    repos: mergedRepos.length > 0 ? mergedRepos : undefined,
    existingScopes: session.effective_scopes,
    allowWildcardRead:
      mergedRepos.length === 0 &&
      (session.effective_scopes.includes("code:read@*") || session.effective_scopes.includes("channel:read@*")),
  });

  const pendingWindowSec = 900; // 15m approval window
  const remainingSessionTtl = Math.max(MIN_TTL_SEC, session.expires_at_unix - nowSec);
  const ttlSec = clampTtlSec(opts.ttlSec ?? Math.max(remainingSessionTtl, 14400), 14400);
  const upgradeId = `upg_${randomTokenHex(10)}`;
  const grantId = `gr_upg_${randomTokenHex(10)}`;
  const rec: AgentUpgradeRequestRecord = {
    upgrade_id: upgradeId,
    grant_id: grantId,
    session_id: session.session_id,
    principal: session.principal,
    agent_name: session.agent_name,
    node_id: session.node_id,
    channel: session.channel,
    current_role: currentRole,
    requested_role: requestedRole,
    current_repos: currentRepos,
    requested_repos: cleanRequestedRepos.length > 0 ? cleanRequestedRepos : mergedRepos,
    effective_scopes_preview: previewScopes,
    reason: cleanReason,
    ...(opts.goalId ? { goal_id: opts.goalId.slice(0, 80) } : {}),
    ...(opts.parentId ? { parent_id: opts.parentId.slice(0, 64) } : {}),
    ttl_sec: ttlSec,
    status: "pending",
    created_at: nowIso,
    expires_at: new Date((nowSec + pendingWindowSec) * 1000).toISOString(),
    expires_at_unix: nowSec + pendingWindowSec,
  };

  await saveUpgradeRequest(kv, rec);
  await kv.put(`${AGENT_GRANT_TO_UPGRADE_PREFIX}${grantId}`, upgradeId, {
    expirationTtl: pendingWindowSec,
  });

  const fromLabel = currentRole || "custom";
  const repoLabel = rec.requested_repos.length > 0 ? rec.requested_repos.join(", ") : "all repos";
  const scopeSummary = `UPGRADE ${fromLabel} → ${requestedRole} [${repoLabel}]`;

  // Send immediate APNs push notification to owner + channel admins on Dialtone iOS!
  let pushSent = 0;
  let pushAttempted = 0;
  try {
    const rbac = await loadRbacState(env);
    const recipients = new Set<string>([getOwnerEmail(env)]);
    const chMembers = rbac.channels[session.channel]?.members || {};
    for (const [mEmail, mRec] of Object.entries(chMembers)) {
      if (mRec.role === "admin") recipients.add(mEmail);
    }
    const pushRes = await sendApprovalPushToEmails({
      env,
      emails: Array.from(recipients),
      payload: {
        kind: "grant",
        title: `Access Upgrade: ${session.agent_name}`,
        subtitle: `#${session.channel} · ${fromLabel} → ${requestedRole} [${repoLabel}]`,
        body: `For: ${cleanReason}`,
        grant_id: grantId,
        node_name: session.agent_name,
        channel: session.channel,
        grant_type: "agent_upgrade",
        scope: scopeSummary,
        ttl_sec: ttlSec,
        reason: cleanReason,
      },
      fetchImpl: opts.fetchImpl,
      nowSec,
    });
    pushSent = pushRes.delivered;
    pushAttempted = pushRes.attempted;
  } catch {
    // Non-fatal push failure (iOS Approvals panel still receives it via /api/grants/pending)
  }

  await appendChannelLogEntries(
    kv,
    session.channel,
    [
      {
        level: "info",
        kind: "auth",
        host: session.node_id,
        plugin: "auth",
        user: session.principal,
        code: "AGENT_UPGRADE_REQUESTED",
        message: `Access upgrade requested by ${session.agent_name}: ${fromLabel} -> ${requestedRole} [${repoLabel}] — ${cleanReason} (grant=${grantId}, push_sent=${pushSent})`,
      },
    ],
    { host: session.node_id, plugin: "auth", user: session.principal, nowIso },
  );

  return {
    ok: true,
    statusCode: 202,
    upgrade: rec,
    pushSent,
    pushAttempted,
  };
}

function buildHumanUnifiedActor(env: RbacEnv, rbac: RbacState, email: string): UnifiedActor {
  const clean = email.trim().toLowerCase();
  const isSuper = isSiteSuperuser(env, rbac, clean);
  return {
    authenticated: Boolean(clean),
    kind: "human",
    principal: clean,
    email: clean,
    isSuperuser: isSuper,
    effective_scopes: clean ? deriveHumanScopes(env, rbac, clean) : [],
    via: "cli-token",
    status: clean ? 200 : 401,
  };
}

function extractRepoListFromScopes(scopes: string[]): string[] {
  const out = new Set<string>();
  for (const s of scopes) {
    const m = /^code:(?:read|write|write-tests|write-work)@([^*\s]+)$/.exec(s.trim().toLowerCase());
    if (m && m[1]) out.add(m[1]);
  }
  return Array.from(out).sort();
}

export async function listPendingAgentGrantsForEmail(opts: {
  env: AgentAuthEnv;
  rbac: RbacState;
  actorEmail: string;
  kv: KvNamespaceBinding;
  nowSec: number;
}): Promise<PendingAgentGrantView[]> {
  const { env, rbac, actorEmail, kv, nowSec } = opts;
  const actor = buildHumanUnifiedActor(env, rbac, actorEmail);
  const all = await listAgentSessions(kv, nowSec);
  const out: PendingAgentGrantView[] = [];
  for (const rec of all) {
    if (rec.status !== "pending") continue;
    // Only self-requested LLM joins (sponsor === "pending") appear in the 1-tap iOS approval queue;
    // admin-minted dtinv_... invites already have a sponsor and are exchanged directly.
    if (rec.sponsor !== "pending") continue;
    if (rec.expires_at_unix <= nowSec) continue;
    const perm = canActorManageTargetScopes(actor, rbac, env, rec.channel, rec.effective_scopes);
    if (!perm.allowed) continue;

    const role = roleFromTags(rec.tags);
    const repos = extractRepoListFromScopes(rec.effective_scopes);
    const repoLabel = repos.length > 0 ? repos.join(", ") : rec.effective_scopes.includes("code:read@*") ? "all repos" : "";
    const requestedKeys = role
      ? [`role:${role}`, ...(repos.length > 0 ? repos : ["all-repos"])]
      : rec.requested_bundles.length > 0
        ? rec.requested_bundles
        : rec.effective_scopes.slice(0, 6);
    const scopeSummary = role
      ? `role=${role}${repoLabel ? ` [${repoLabel}]` : ""}${rec.verify_code ? ` · code ${rec.verify_code}` : ""}`
      : `${rec.effective_scopes.slice(0, 4).join(", ")}${rec.verify_code ? ` · code ${rec.verify_code}` : ""}`;

    out.push({
      grant_id: rec.grant_id,
      session_id: rec.session_id,
      node_id: rec.node_id,
      node_name: rec.agent_name,
      channel: rec.channel,
      grant_type: "agent_session",
      scope: scopeSummary,
      requested_keys: requestedKeys,
      reason: rec.reason || `LLM join request (${rec.principal})`,
      ttl_sec: rec.ttl_sec,
      status: "pending",
      created_at: rec.created_at,
      expires_at: rec.expires_at,
      role,
      tags: rec.tags || [],
      ...(rec.verify_code ? { verify_code: rec.verify_code } : {}),
    });
  }

  // Also include pending Access Control Upgrade requests from live agents on the Loop!
  const upgrades = await listAgentUpgradeRequests(kv, nowSec);
  for (const upg of upgrades) {
    if (upg.status !== "pending") continue;
    if (upg.expires_at_unix <= nowSec) continue;
    const perm = canActorManageTargetScopes(actor, rbac, env, upg.channel, upg.effective_scopes_preview);
    if (!perm.allowed) continue;

    const fromLabel = upg.current_role || "custom";
    const repoLabel = upg.requested_repos.length > 0 ? upg.requested_repos.join(", ") : "all repos";
    const requestedKeys = [
      `upgrade:${fromLabel}->${upg.requested_role}`,
      ...(upg.requested_repos.length > 0 ? upg.requested_repos : ["all-repos"]),
    ];
    out.push({
      grant_id: upg.grant_id,
      session_id: upg.session_id,
      upgrade_id: upg.upgrade_id,
      node_id: upg.node_id,
      node_name: upg.agent_name,
      channel: upg.channel,
      grant_type: "agent_upgrade",
      scope: `UPGRADE ${fromLabel} → ${upg.requested_role} [${repoLabel}]`,
      requested_keys: requestedKeys,
      reason: upg.reason,
      ttl_sec: upg.ttl_sec,
      status: "pending",
      created_at: upg.created_at,
      expires_at: upg.expires_at,
      role: upg.requested_role,
      current_role: upg.current_role,
      tags: [upg.requested_role],
      ...(upg.goal_id ? { goal_id: upg.goal_id } : {}),
    });
  }

  return out;
}

export async function decidePendingAgentGrantByGrantId(opts: {
  env: AgentAuthEnv;
  rbac: RbacState;
  kv: KvNamespaceBinding;
  grantId: string;
  decision: "approve" | "deny";
  approverEmail: string;
  ttlSec?: number;
  roleOverride?: string;
  reposOverride?: string[];
  nowSec: number;
  nowIso: string;
}): Promise<{
  found: boolean;
  ok: boolean;
  statusCode: number;
  error?: string;
  grant_id?: string;
  session_id?: string;
  upgrade_id?: string;
  status?: "approved" | "denied";
  node_name?: string;
  channel?: string;
  grant_type?: "agent_session" | "agent_upgrade";
  scope?: string;
  role?: AgentLoopRole | null;
  repos?: string[];
  reason?: string;
  approved_by?: string;
  expires_at?: string;
}> {
  const { env, rbac, kv, grantId, decision, approverEmail, nowSec, nowIso } = opts;

  // 1. Check if this grant_id is a pending Access Control Upgrade request (gr_upg_...)
  let upgradeId = await kv.get(`${AGENT_GRANT_TO_UPGRADE_PREFIX}${grantId}`);
  if (!upgradeId && grantId.startsWith("gr_upg_")) {
    const allUpg = await listAgentUpgradeRequests(kv, nowSec);
    const hit = allUpg.find((u) => u.grant_id === grantId);
    if (hit) upgradeId = hit.upgrade_id;
  }
  if (upgradeId) {
    const upg = await getAgentUpgradeRequest(kv, upgradeId, nowSec);
    if (!upg) {
      await kv.delete(`${AGENT_GRANT_TO_UPGRADE_PREFIX}${grantId}`).catch(() => {});
      return { found: false, ok: false, statusCode: 404, error: "Upgrade request not found" };
    }
    if (upg.status !== "pending") {
      await kv.delete(`${AGENT_GRANT_TO_UPGRADE_PREFIX}${grantId}`).catch(() => {});
      return { found: true, ok: false, statusCode: 409, error: `Upgrade request already ${upg.status}` };
    }
    if (upg.expires_at_unix <= nowSec) {
      upg.status = "expired";
      await saveUpgradeRequest(kv, upg);
      await kv.delete(`${AGENT_GRANT_TO_UPGRADE_PREFIX}${grantId}`).catch(() => {});
      return { found: true, ok: false, statusCode: 410, error: "Upgrade request expired" };
    }

    const session = await loadSession(kv, upg.session_id);
    if (!session || session.status !== "active") {
      await kv.delete(`${AGENT_GRANT_TO_UPGRADE_PREFIX}${grantId}`).catch(() => {});
      return { found: true, ok: false, statusCode: 410, error: "Target agent session is no longer active" };
    }

    const actor = buildHumanUnifiedActor(env, rbac, approverEmail);
    const finalRole: AgentLoopRole = normalizeLoopRole(opts.roleOverride) || upg.requested_role;
    const finalRepos =
      opts.reposOverride && opts.reposOverride.length > 0
        ? Array.from(new Set(opts.reposOverride.map((r) => r.trim().toLowerCase()).filter(Boolean))).sort()
        : Array.from(new Set([...upg.current_repos, ...upg.requested_repos])).sort();

    const nextScopes = buildRoleScopes({
      role: finalRole,
      channel: session.channel,
      repos: finalRepos.length > 0 ? finalRepos : undefined,
      existingScopes: session.effective_scopes,
      allowWildcardRead: actor.isSuperuser && finalRepos.length === 0,
    });
    const nextTtl = opts.ttlSec ? clampTtlSec(opts.ttlSec, upg.ttl_sec) : upg.ttl_sec;
    const nextExpiresUnix = Math.max(session.expires_at_unix, nowSec + nextTtl);

    const perm = canActorManageTargetScopes(actor, rbac, env, session.channel, nextScopes, nextExpiresUnix);
    if (!perm.allowed) {
      return { found: true, ok: false, statusCode: 403, error: perm.reason || "Forbidden" };
    }

    await kv.delete(`${AGENT_GRANT_TO_UPGRADE_PREFIX}${grantId}`).catch(() => {});

    if (decision === "deny") {
      upg.status = "denied";
      upg.decided_at = nowIso;
      upg.decided_by = actor.principal;
      await saveUpgradeRequest(kv, upg);
      await appendChannelLogEntries(
        kv,
        session.channel,
        [
          {
            level: "warn",
            kind: "auth",
            host: session.node_id,
            plugin: "auth",
            user: actor.principal,
            code: "AGENT_UPGRADE_DENIED",
            message: `Denied access upgrade for ${session.agent_name} (${upg.current_role || "custom"} -> ${upg.requested_role}) — ${upg.reason}`,
          },
        ],
        { host: session.node_id, plugin: "auth", user: actor.principal, nowIso },
      );
      return {
        found: true,
        ok: true,
        statusCode: 200,
        grant_id: upg.grant_id,
        session_id: session.session_id,
        upgrade_id: upg.upgrade_id,
        status: "denied",
        node_name: session.agent_name,
        channel: session.channel,
        grant_type: "agent_upgrade",
        scope: `DENIED ${upg.current_role || "custom"} → ${upg.requested_role}`,
        role: upg.current_role,
        repos: upg.current_repos,
        reason: upg.reason,
        approved_by: actor.principal,
        expires_at: session.expires_at,
      };
    }

    // Approve: upgrade live AgentSessionRecord in place so the existing bearer token works immediately!
    const nextTags = Array.from(
      new Set([
        ...(session.tags || []).filter((t) => t !== "plan" && t !== "planning" && t !== "test" && t !== "work"),
        finalRole,
      ]),
    ).sort();
    session.tags = nextTags;
    session.effective_scopes = nextScopes;
    session.expires_at_unix = nextExpiresUnix;
    session.expires_at = new Date(nextExpiresUnix * 1000).toISOString();
    session.last_seen_unix = nowSec;
    session.last_seen_at = nowIso;
    session.lease = await signScopedGrantLease(env, {
      grant_id: upg.grant_id,
      node_id: session.node_id,
      node_name: session.agent_name,
      channel: session.channel,
      scope: nextScopes.join(","),
      approver: actor.principal,
      issued_at_unix: nowSec,
      expires_at_unix: nextExpiresUnix,
    });
    await syncAgentSessionToDo(env, session, nowSec);
    await saveSession(kv, session);

    upg.status = "approved";
    upg.decided_at = nowIso;
    upg.decided_by = actor.principal;
    await saveUpgradeRequest(kv, upg);

    const repoSummary = finalRepos.length > 0 ? finalRepos.join(", ") : "all repos";
    await appendChannelLogEntries(
      kv,
      session.channel,
      [
        {
          level: "info",
          kind: "auth",
          host: session.node_id,
          plugin: "auth",
          user: actor.principal,
          code: "AGENT_UPGRADE_APPROVED",
          message: `Approved access upgrade for ${session.agent_name}: ${upg.current_role || "custom"} -> ${finalRole} [${repoSummary}] — ${upg.reason}`,
        },
      ],
      { host: session.node_id, plugin: "auth", user: actor.principal, nowIso },
    );

    return {
      found: true,
      ok: true,
      statusCode: 200,
      grant_id: upg.grant_id,
      session_id: session.session_id,
      upgrade_id: upg.upgrade_id,
      status: "approved",
      node_name: session.agent_name,
      channel: session.channel,
      grant_type: "agent_upgrade",
      scope: `UPGRADED ${upg.current_role || "custom"} → ${finalRole} [${repoSummary}]`,
      role: finalRole,
      repos: finalRepos,
      reason: upg.reason,
      approved_by: actor.principal,
      expires_at: session.expires_at,
    };
  }

  // 2. Otherwise check pending initial LLM join sessions (gr_...)
  let sessionId = await kv.get(`${AGENT_GRANT_TO_SESSION_PREFIX}${grantId}`);
  if (!sessionId) {
    const all = await listAgentSessions(kv, nowSec);
    const hit = all.find((s) => s.grant_id === grantId);
    if (hit) sessionId = hit.session_id;
  }
  if (!sessionId) {
    return { found: false, ok: false, statusCode: 404, error: "Grant request not found or expired" };
  }
  const rec = await loadSession(kv, sessionId);
  if (!rec) {
    await kv.delete(`${AGENT_GRANT_TO_SESSION_PREFIX}${grantId}`).catch(() => {});
    return { found: false, ok: false, statusCode: 404, error: "Agent session not found" };
  }
  if (rec.status !== "pending") {
    await kv.delete(`${AGENT_GRANT_TO_SESSION_PREFIX}${grantId}`).catch(() => {});
    return { found: true, ok: false, statusCode: 409, error: `Grant already ${rec.status}` };
  }
  if (rec.expires_at_unix <= nowSec) {
    rec.status = "expired";
    await clearAgentPickup(env, kv, rec, nowSec);
    await saveSession(kv, rec);
    await kv.delete(`${AGENT_GRANT_TO_SESSION_PREFIX}${grantId}`).catch(() => {});
    return { found: true, ok: false, statusCode: 410, error: "Agent join request expired" };
  }

  const actor = buildHumanUnifiedActor(env, rbac, approverEmail);
  const overrideRole = normalizeLoopRole(opts.roleOverride);
  let nextTags = normalizeAgentTags(rec.tags);
  let nextScopes = rec.effective_scopes;
  if (overrideRole) {
    nextTags = Array.from(
      new Set([...nextTags.filter((t) => t !== "plan" && t !== "planning" && t !== "test" && t !== "work"), overrideRole]),
    ).sort();
    nextScopes = buildRoleScopes({
      role: overrideRole,
      channel: rec.channel,
      repos: opts.reposOverride && opts.reposOverride.length > 0 ? opts.reposOverride : undefined,
      existingScopes: rec.effective_scopes,
      allowWildcardRead: actor.isSuperuser,
    });
  } else {
    const existingRole = roleFromTags(nextTags);
    if (existingRole && !actor.isSuperuser) {
      nextScopes = buildRoleScopes({
        role: existingRole,
        channel: rec.channel,
        existingScopes: rec.effective_scopes,
        allowWildcardRead: false,
      });
    }
  }

  const nextTtl = opts.ttlSec ? clampTtlSec(opts.ttlSec, rec.ttl_sec) : rec.ttl_sec;
  const expiresAtUnix = nowSec + nextTtl;
  const perm = canActorManageTargetScopes(actor, rbac, env, rec.channel, nextScopes, expiresAtUnix);
  if (!perm.allowed) {
    return { found: true, ok: false, statusCode: 403, error: perm.reason || "Forbidden" };
  }

  await kv.delete(`${AGENT_GRANT_TO_SESSION_PREFIX}${grantId}`).catch(() => {});

  if (decision === "deny") {
    rec.status = "denied";
    rec.revoked_at = nowIso;
    rec.revoked_by = actor.principal;
    delete rec.pickup_token;
    await clearAgentPickup(env, kv, rec, nowSec);
    await saveSession(kv, rec);
    await appendChannelLogEntries(
      kv,
      rec.channel,
      [
        {
          level: "warn",
          kind: "auth",
          host: rec.node_id,
          plugin: "auth",
          user: actor.principal,
          code: "AGENT_AUTH_DENIED",
          message: `Denied LLM join request for ${rec.principal} on #${rec.channel} (grant=${grantId})`,
        },
      ],
      { host: rec.node_id, plugin: "auth", user: actor.principal, nowIso },
    );
    return {
      found: true,
      ok: true,
      statusCode: 200,
      grant_id: rec.grant_id,
      session_id: rec.session_id,
      status: "denied",
      node_name: rec.agent_name,
      channel: rec.channel,
      grant_type: "agent_session",
      scope: nextScopes.join(","),
      approved_by: actor.principal,
      expires_at: rec.expires_at,
    };
  }

  const token = `${AGENT_TOKEN_PREFIX}${randomTokenHex(24)}`;
  const tokenHash = await sha256HexString(token);
  rec.tags = nextTags;
  rec.effective_scopes = nextScopes;
  rec.ttl_sec = nextTtl;
  rec.status = "active";
  rec.sponsor = actor.principal;
  rec.approved_at = nowIso;
  rec.approved_by = actor.principal;
  rec.last_seen_unix = nowSec;
  rec.last_seen_at = nowIso;
  rec.expires_at_unix = expiresAtUnix;
  rec.expires_at = new Date(expiresAtUnix * 1000).toISOString();
  rec.token_hash = tokenHash;
  delete rec.pickup_token;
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

  await kv.put(`${AGENT_TOKEN_KV_PREFIX}${tokenHash}`, rec.session_id, { expirationTtl: nextTtl });
  await storeAgentPickup(env, kv, rec, token, nowSec);
  await saveSession(kv, rec);
  await appendChannelLogEntries(
    kv,
    rec.channel,
    [
      {
        level: "info",
        kind: "auth",
        host: rec.node_id,
        plugin: "auth",
        user: actor.principal,
        code: "AGENT_AUTH_APPROVED",
        message: `Approved LLM join request for ${rec.principal} (tags=[${nextTags.join(",")}]) on #${rec.channel} via iOS/app 1-tap approval (grant=${grantId})`,
      },
    ],
    { host: rec.node_id, plugin: "auth", user: actor.principal, nowIso },
  );

  return {
    found: true,
    ok: true,
    statusCode: 200,
    grant_id: rec.grant_id,
    session_id: rec.session_id,
    status: "approved",
    node_name: rec.agent_name,
    channel: rec.channel,
    grant_type: "agent_session",
    scope: nextScopes.join(","),
    approved_by: actor.principal,
    expires_at: rec.expires_at,
  };
}

