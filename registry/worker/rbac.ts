import type { KvNamespaceBinding, MagicLinkEnv } from "./auth.ts";
import { parseAllowlistMap } from "./auth.ts";
import { getOwnerEmail } from "./live.ts";

export type RbacRole = "admin" | "editor" | "viewer";
export type RepoRole = "admin" | "write" | "read";
export type PlatformCodeLevel = "none" | "read" | "write" | "promote";
export type PlatformDeployLevel = "none" | "build_verify" | "deploy_staging" | "deploy_prod";
export type PlatformScopeKey = "core:dialtone" | "core:video" | "core:assembler" | "core:plugins";

export interface PlatformRbacGrant {
  email: string;
  scopes: Record<PlatformScopeKey, PlatformCodeLevel>;
  plugin_publish: PlatformDeployLevel;
  fleet_deploy: PlatformDeployLevel;
  added_by: string;
  updated_at: string;
  note?: string;
}

export interface RbacMember {
  email: string;
  role: RbacRole;
  test_access?: boolean;
  added_by: string;
  updated_at: string;
}

export interface RepoPermission {
  email: string;
  repo: string;
  role: RepoRole;
  added_by: string;
  updated_at: string;
  invited_at?: string;
}

export interface ChannelPluginAuth {
  plugin: string;
  version: string;
  default_install: boolean;
  authorized_by: string;
  updated_at: string;
}

export interface RbacChannel {
  slug: string;
  label: string;
  origins?: string[];
  default_plugins?: string[];
  /** Per-channel authorized plugins with pinned version ("0.2.0" or "latest"). */
  authorized_plugins?: Record<string, ChannelPluginAuth>;
  members: Record<string, RbacMember>;
  updated_at: string;
}

export interface RbacState {
  channels: Record<string, RbacChannel>;
  /** Per-repo/plugin collaborator permissions: repo slug (or "*") -> email -> RepoPermission. */
  repos?: Record<string, Record<string, RepoPermission>>;
  /** Platform capability scopes (core:dialtone, core:video, core:assembler, core:plugins, plugin_publish, fleet_deploy). */
  platform_grants?: Record<string, PlatformRbacGrant>;
}

export interface CliDeviceRecord {
  device_id: string;
  token_hash: string;
  email: string;
  device_name: string;
  channel: string;
  created_at: string;
  last_used_at?: string;
}

export interface CliPkceRecord {
  state: string;
  email: string;
  code_challenge: string;
  verify_code: string;
  device_name: string;
  channel: string;
  status: "pending" | "approved";
  created_at: string;
  approved_at?: string;
}

export interface CliTokenIdentity {
  valid: boolean;
  email: string;
  isSuperuser: boolean;
  role: RbacRole;
  testAccess: boolean;
  channels: string[];
  deviceId: string;
  via: "cli-token" | "live-control-token" | "none";
}

export interface RbacEnv extends MagicLinkEnv {
  OWNER_EMAIL?: string;
  LIVE_CONTROL_TOKEN?: string;
}

export const SUPERUSER_CHANNEL = "dialtone";
export const TEST_CHANNEL = "test";
const RBAC_STATE_KV_KEY = "rbac:state:v1";
const CLI_DEVICES_KV_KEY = "cli:devices:v1";
const CLI_TOKEN_PREFIX = "cli:token:";
const CLI_PKCE_PREFIX = "cli:pkce:";

const CHANNEL_SLUG_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const RESERVED_TOP_SLUGS = new Set([
  "admin",
  "api",
  "assets",
  "auth",
  "c",
  "code",
  "diagnostics",
  "enroll",
  "favicon.ico",
  "favicon.svg",
  "install.ps1",
  "install.sh",
  "join",
  "land.h3.json",
  "llms-full.txt",
  "llms.txt",
  "login",
  "logs",
  "mcp",
  "networks",
  "p",
  "readme",
  "readme.md",
  "releases",
  "screenshots",
  "tests",
]);

export function isValidChannelSlug(slug: string): boolean {
  const clean = slug.trim().toLowerCase();
  return CHANNEL_SLUG_RE.test(clean) && !RESERVED_TOP_SLUGS.has(clean);
}

export function normalizeEmail(raw: string): string {
  return raw.trim().toLowerCase();
}

export function isValidEmail(raw: string): boolean {
  return EMAIL_RE.test(normalizeEmail(raw));
}

export function isValidRole(raw: string): raw is RbacRole {
  return raw === "admin" || raw === "editor" || raw === "viewer";
}

const REPO_PERM_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;

export function normalizeRepoTarget(raw: string): string {
  const clean = raw.trim().toLowerCase();
  if (clean === "*") return "*";
  return clean;
}

export function isValidRepoPermissionTarget(raw: string): boolean {
  const clean = normalizeRepoTarget(raw);
  return clean === "*" || REPO_PERM_RE.test(clean);
}

export function isValidRepoRole(raw: string): raw is RepoRole {
  return raw === "admin" || raw === "write" || raw === "read";
}

function repoRoleRank(role: RepoRole | null): number {
  if (role === "admin") return 3;
  if (role === "write") return 2;
  if (role === "read") return 1;
  return 0;
}

function maxRepoRole(a: RepoRole | null, b: RepoRole | null): RepoRole | null {
  return repoRoleRank(a) >= repoRoleRank(b) ? a : b;
}

/**
 * Resolve repo/plugin aliases so a grant on "dialtone-robot-chat" also authorizes
 * plugin "robot-chat" (and vice-versa), while keeping "dialtone" distinct.
 */
export function repoAliasCandidates(target: string): string[] {
  const clean = normalizeRepoTarget(target);
  if (!clean || clean === "*") return ["*"];
  const out = new Set<string>([clean]);
  if (clean.startsWith("dialtone-") && clean.length > "dialtone-".length) {
    out.add(clean.slice("dialtone-".length));
  } else if (clean !== "dialtone") {
    out.add(`dialtone-${clean}`);
  }
  return Array.from(out);
}

function defaultRbacState(env: RbacEnv): RbacState {
  const owner = getOwnerEmail(env);
  const nowIso = new Date().toISOString();
  return {
    channels: {
      [SUPERUSER_CHANNEL]: {
        slug: SUPERUSER_CHANNEL,
        label: "Dialtone Site Superuser",
        members: {
          [owner]: {
            email: owner,
            role: "admin",
            test_access: true,
            added_by: "system",
            updated_at: nowIso,
          },
        },
        updated_at: nowIso,
      },
      metal: {
        slug: "metal",
        label: "Metal Channel",
        default_plugins: ["video", "robot-chat"],
        authorized_plugins: {
          video: {
            plugin: "video",
            version: "latest",
            default_install: true,
            authorized_by: "system",
            updated_at: nowIso,
          },
          "robot-chat": {
            plugin: "robot-chat",
            version: "latest",
            default_install: true,
            authorized_by: "system",
            updated_at: nowIso,
          },
        },
        members: {
          [owner]: {
            email: owner,
            role: "admin",
            added_by: "system",
            updated_at: nowIso,
          },
        },
        updated_at: nowIso,
      },
      [TEST_CHANNEL]: {
        slug: TEST_CHANNEL,
        label: "Dialtone Test Channel",
        members: {
          [owner]: {
            email: owner,
            role: "admin",
            test_access: true,
            added_by: "system",
            updated_at: nowIso,
          },
        },
        updated_at: nowIso,
      },
    },
    repos: {},
    platform_grants: {},
  };
}

export const PLATFORM_SCOPE_KEYS: PlatformScopeKey[] = [
  "core:dialtone",
  "core:video",
  "core:assembler",
  "core:plugins",
];

export function isValidPlatformCodeLevel(raw: string): raw is PlatformCodeLevel {
  return raw === "none" || raw === "read" || raw === "write" || raw === "promote";
}

export function isValidPlatformDeployLevel(raw: string): raw is PlatformDeployLevel {
  return raw === "none" || raw === "build_verify" || raw === "deploy_staging" || raw === "deploy_prod";
}

function platformCodeLevelToRepoRole(level: PlatformCodeLevel): RepoRole | null {
  if (level === "promote") return "admin";
  if (level === "write") return "write";
  if (level === "read") return "read";
  return null;
}

function platformDeployRank(level: PlatformDeployLevel): number {
  if (level === "deploy_prod") return 3;
  if (level === "deploy_staging") return 2;
  if (level === "build_verify") return 1;
  return 0;
}

export function platformScopeForRepo(repo: string): PlatformScopeKey | null {
  const clean = normalizeRepoTarget(repo);
  if (!clean || clean === "*") return null;
  if (clean === "dialtone-video" || clean === "video") return "core:video";
  if (clean === "assembler" || clean === "dialtone-assembler") return "core:assembler";
  if (
    clean === "dialtone" ||
    clean === "dialtone-earth" ||
    clean === "dialtone-shell" ||
    clean === "dialtone-loop" ||
    clean === "dialtone-agent" ||
    clean === "net"
  ) {
    return "core:dialtone";
  }
  if (clean.startsWith("dialtone-") || clean === "robot-chat" || clean === "autoscreen" || clean === "template") {
    return "core:plugins";
  }
  return null;
}

export async function loadRbacState(env: RbacEnv): Promise<RbacState> {
  const fallback = defaultRbacState(env);
  const kv = env.DIALTONE_AUTH_TOKENS;
  if (!kv) return fallback;
  const raw = await kv.get(RBAC_STATE_KV_KEY);
  if (!raw) return fallback;
  try {
    const parsed = JSON.parse(raw) as Partial<RbacState>;
    const channels: Record<string, RbacChannel> = {
      ...fallback.channels,
      ...(parsed.channels || {}),
    };
    const repos: Record<string, Record<string, RepoPermission>> = {};
    if (parsed.repos && typeof parsed.repos === "object") {
      for (const [repoKey, members] of Object.entries(parsed.repos)) {
        const normRepo = normalizeRepoTarget(repoKey);
        if (!isValidRepoPermissionTarget(normRepo) || !members || typeof members !== "object") {
          continue;
        }
        const cleanedMembers: Record<string, RepoPermission> = {};
        for (const [emailKey, perm] of Object.entries(members)) {
          const normEmail = normalizeEmail(perm?.email || emailKey);
          if (!isValidEmail(normEmail) || !isValidRepoRole(String(perm?.role || ""))) {
            continue;
          }
          cleanedMembers[normEmail] = {
            email: normEmail,
            repo: normRepo,
            role: perm.role,
            added_by: String(perm.added_by || "system"),
            updated_at: String(perm.updated_at || fallback.channels[SUPERUSER_CHANNEL].updated_at),
            ...(perm.invited_at ? { invited_at: String(perm.invited_at) } : {}),
          };
        }
        if (Object.keys(cleanedMembers).length > 0) {
          repos[normRepo] = cleanedMembers;
        }
      }
    }
    const platform_grants: Record<string, PlatformRbacGrant> = {};
    if (parsed.platform_grants && typeof parsed.platform_grants === "object") {
      for (const [emailKey, rawGrant] of Object.entries(parsed.platform_grants)) {
        const normEmail = normalizeEmail(rawGrant?.email || emailKey);
        if (!isValidEmail(normEmail) || !rawGrant || typeof rawGrant !== "object") continue;
        const scopes: Record<PlatformScopeKey, PlatformCodeLevel> = {
          "core:dialtone": isValidPlatformCodeLevel(String(rawGrant.scopes?.["core:dialtone"] || ""))
            ? rawGrant.scopes!["core:dialtone"]
            : "none",
          "core:video": isValidPlatformCodeLevel(String(rawGrant.scopes?.["core:video"] || ""))
            ? rawGrant.scopes!["core:video"]
            : "none",
          "core:assembler": isValidPlatformCodeLevel(String(rawGrant.scopes?.["core:assembler"] || ""))
            ? rawGrant.scopes!["core:assembler"]
            : "none",
          "core:plugins": isValidPlatformCodeLevel(String(rawGrant.scopes?.["core:plugins"] || ""))
            ? rawGrant.scopes!["core:plugins"]
            : "none",
        };
        const plugin_publish = isValidPlatformDeployLevel(String(rawGrant.plugin_publish || ""))
          ? rawGrant.plugin_publish
          : "none";
        const fleet_deploy = isValidPlatformDeployLevel(String(rawGrant.fleet_deploy || ""))
          ? rawGrant.fleet_deploy
          : "none";
        platform_grants[normEmail] = {
          email: normEmail,
          scopes,
          plugin_publish,
          fleet_deploy,
          added_by: String(rawGrant.added_by || "system"),
          updated_at: String(rawGrant.updated_at || fallback.channels[SUPERUSER_CHANNEL].updated_at),
          ...(rawGrant.note ? { note: String(rawGrant.note).slice(0, 240) } : {}),
        };
      }
    }
    // Always keep owner guaranteed in superuser & test channels so owner can never be locked out.
    const owner = getOwnerEmail(env);
    const superCh = channels[SUPERUSER_CHANNEL] || fallback.channels[SUPERUSER_CHANNEL];
    superCh.members = {
      ...(superCh.members || {}),
      [owner]: {
        email: owner,
        role: "admin",
        test_access: true,
        added_by: superCh.members?.[owner]?.added_by || "system",
        updated_at: superCh.members?.[owner]?.updated_at || fallback.channels[SUPERUSER_CHANNEL].updated_at,
      },
    };
    channels[SUPERUSER_CHANNEL] = superCh;
    const testCh = channels[TEST_CHANNEL] || fallback.channels[TEST_CHANNEL];
    testCh.members = {
      ...(testCh.members || {}),
      [owner]: {
        email: owner,
        role: "admin",
        test_access: true,
        added_by: testCh.members?.[owner]?.added_by || "system",
        updated_at: testCh.members?.[owner]?.updated_at || fallback.channels[TEST_CHANNEL].updated_at,
      },
    };
    channels[TEST_CHANNEL] = testCh;
    // Ensure metal has default video & robot-chat authorized if not explicitly populated yet.
    const metalCh = channels.metal || fallback.channels.metal;
    if (!metalCh.authorized_plugins || Object.keys(metalCh.authorized_plugins).length === 0) {
      metalCh.authorized_plugins = { ...(fallback.channels.metal.authorized_plugins || {}) };
    }
    if (!metalCh.default_plugins || metalCh.default_plugins.length === 0) {
      metalCh.default_plugins = [...(fallback.channels.metal.default_plugins || [])];
    }
    channels.metal = metalCh;
    return { channels, repos, platform_grants };
  } catch {
    return fallback;
  }
}

export async function saveRbacState(
  env: RbacEnv,
  state: RbacState,
): Promise<void> {
  const kv = env.DIALTONE_AUTH_TOKENS;
  if (!kv) {
    throw new Error("DIALTONE_AUTH_TOKENS KV binding is required");
  }
  await kv.put(RBAC_STATE_KV_KEY, JSON.stringify(state));
}

export function isSiteSuperuser(
  env: RbacEnv,
  state: RbacState,
  email: string,
): boolean {
  const clean = normalizeEmail(email);
  if (!clean) return false;
  if (clean === getOwnerEmail(env)) return true;
  const member = state.channels[SUPERUSER_CHANNEL]?.members?.[clean];
  return member?.role === "admin";
}

export function canEditPlatform(
  env: RbacEnv,
  state: RbacState,
  email: string,
): boolean {
  const clean = normalizeEmail(email);
  if (!clean) return false;
  if (isSiteSuperuser(env, state, clean)) return true;
  const role = state.channels[SUPERUSER_CHANNEL]?.members?.[clean]?.role;
  return role === "admin" || role === "editor";
}

export function hasTestWorkbenchAccess(
  env: RbacEnv,
  state: RbacState,
  email: string,
): boolean {
  const clean = normalizeEmail(email);
  if (!clean) return false;
  if (isSiteSuperuser(env, state, clean)) return true;
  const member = state.channels[SUPERUSER_CHANNEL]?.members?.[clean];
  return Boolean(member && member.test_access === true);
}

export function canViewChannel(
  env: RbacEnv,
  state: RbacState,
  email: string,
  channel: string,
): boolean {
  const clean = normalizeEmail(email);
  const slug = channel.trim().toLowerCase();
  if (!clean || !slug) return false;
  if (isSiteSuperuser(env, state, clean)) return true;
  if (state.channels[slug]?.members?.[clean]) return true;
  if (slug === "metal") {
    const legacy = parseAllowlistMap(env.MAGIC_LINK_ALLOWLIST)["metal.dialtone.earth"] ?? [];
    if (legacy.includes(clean)) return true;
  }
  return false;
}

export function canAdminChannel(
  env: RbacEnv,
  state: RbacState,
  email: string,
  channel: string,
): boolean {
  const clean = normalizeEmail(email);
  const slug = channel.trim().toLowerCase();
  if (!clean || !slug) return false;
  if (isSiteSuperuser(env, state, clean)) return true;
  if (slug === SUPERUSER_CHANNEL) return false;
  return state.channels[slug]?.members?.[clean]?.role === "admin";
}

export function listUserChannels(
  env: RbacEnv,
  state: RbacState,
  email: string,
): string[] {
  const clean = normalizeEmail(email);
  if (!clean) return [];
  const out: string[] = [];
  for (const slug of Object.keys(state.channels).sort()) {
    if (canViewChannel(env, state, clean, slug)) {
      out.push(slug);
    }
  }
  return out;
}

export function getRepoRole(
  env: RbacEnv,
  state: RbacState,
  email: string,
  repo: string,
): RepoRole | null {
  const clean = normalizeEmail(email);
  const target = normalizeRepoTarget(repo);
  if (!clean || !target) return null;
  if (isSiteSuperuser(env, state, clean)) return "admin";

  let best: RepoRole | null = null;
  // Backwards compatibility: /dialtone/admin editors have global write access.
  if (canEditPlatform(env, state, clean)) {
    best = maxRepoRole(best, "write");
  }
  const repoMap = state.repos || {};
  const wildcard = repoMap["*"]?.[clean]?.role ?? null;
  best = maxRepoRole(best, wildcard);

  if (target !== "*") {
    for (const candidate of repoAliasCandidates(target)) {
      const direct = repoMap[candidate]?.[clean]?.role ?? null;
      best = maxRepoRole(best, direct);
    }
    const scopeKey = platformScopeForRepo(target);
    if (scopeKey) {
      const pGrant = state.platform_grants?.[clean];
      if (pGrant) {
        best = maxRepoRole(best, platformCodeLevelToRepoRole(pGrant.scopes[scopeKey]));
      }
    }
  }
  return best;
}

export function getEffectivePlatformGrant(
  env: RbacEnv,
  state: RbacState,
  email: string,
): {
  email: string;
  is_superuser: boolean;
  scopes: Record<PlatformScopeKey, PlatformCodeLevel>;
  plugin_publish: PlatformDeployLevel;
  fleet_deploy: PlatformDeployLevel;
  updated_at?: string;
  added_by?: string;
  note?: string;
} {
  const clean = normalizeEmail(email);
  const isSuper = isSiteSuperuser(env, state, clean);
  if (isSuper) {
    return {
      email: clean,
      is_superuser: true,
      scopes: {
        "core:dialtone": "promote",
        "core:video": "promote",
        "core:assembler": "promote",
        "core:plugins": "promote",
      },
      plugin_publish: "deploy_prod",
      fleet_deploy: "deploy_prod",
      added_by: "system",
    };
  }
  const existing = state.platform_grants?.[clean];
  return {
    email: clean,
    is_superuser: false,
    scopes: existing
      ? { ...existing.scopes }
      : {
          "core:dialtone": "none",
          "core:video": "none",
          "core:assembler": "none",
          "core:plugins": "none",
        },
    plugin_publish: existing?.plugin_publish || "none",
    fleet_deploy: existing?.fleet_deploy || "none",
    updated_at: existing?.updated_at,
    added_by: existing?.added_by,
    note: existing?.note,
  };
}

export function canPublishCorePlugin(
  env: RbacEnv,
  state: RbacState,
  email: string,
  minLevel: PlatformDeployLevel = "build_verify",
): boolean {
  const eff = getEffectivePlatformGrant(env, state, email);
  return platformDeployRank(eff.plugin_publish) >= platformDeployRank(minLevel);
}

export function canDeployFleet(
  env: RbacEnv,
  state: RbacState,
  email: string,
  minLevel: PlatformDeployLevel = "deploy_staging",
): boolean {
  const eff = getEffectivePlatformGrant(env, state, email);
  return platformDeployRank(eff.fleet_deploy) >= platformDeployRank(minLevel);
}

export function upsertPlatformGrantInState(
  state: RbacState,
  actor: string,
  input: {
    email: string;
    scopes?: Partial<Record<PlatformScopeKey, PlatformCodeLevel>>;
    plugin_publish?: PlatformDeployLevel;
    fleet_deploy?: PlatformDeployLevel;
    note?: string;
  },
  nowIso = new Date().toISOString(),
): PlatformRbacGrant {
  const clean = normalizeEmail(input.email);
  if (!isValidEmail(clean)) {
    throw new Error("Valid email required for platform RBAC grant");
  }
  const prev = state.platform_grants?.[clean];
  const scopes: Record<PlatformScopeKey, PlatformCodeLevel> = {
    "core:dialtone": input.scopes?.["core:dialtone"] ?? prev?.scopes["core:dialtone"] ?? "none",
    "core:video": input.scopes?.["core:video"] ?? prev?.scopes["core:video"] ?? "none",
    "core:assembler": input.scopes?.["core:assembler"] ?? prev?.scopes["core:assembler"] ?? "none",
    "core:plugins": input.scopes?.["core:plugins"] ?? prev?.scopes["core:plugins"] ?? "none",
  };
  for (const k of PLATFORM_SCOPE_KEYS) {
    if (!isValidPlatformCodeLevel(scopes[k])) {
      throw new Error(`Invalid level for ${k}: ${scopes[k]}`);
    }
  }
  const plugin_publish = input.plugin_publish ?? prev?.plugin_publish ?? "none";
  const fleet_deploy = input.fleet_deploy ?? prev?.fleet_deploy ?? "none";
  if (!isValidPlatformDeployLevel(plugin_publish)) {
    throw new Error(`Invalid plugin_publish level: ${plugin_publish}`);
  }
  if (!isValidPlatformDeployLevel(fleet_deploy)) {
    throw new Error(`Invalid fleet_deploy level: ${fleet_deploy}`);
  }
  const grant: PlatformRbacGrant = {
    email: clean,
    scopes,
    plugin_publish,
    fleet_deploy,
    added_by: normalizeEmail(actor) || actor,
    updated_at: nowIso,
    ...(input.note !== undefined
      ? (input.note.trim() ? { note: input.note.trim().slice(0, 240) } : {})
      : prev?.note
        ? { note: prev.note }
        : {}),
  };
  if (!state.platform_grants) state.platform_grants = {};
  state.platform_grants[clean] = grant;
  return grant;
}

export function revokePlatformGrantInState(state: RbacState, email: string): boolean {
  const clean = normalizeEmail(email);
  if (!clean || !state.platform_grants || !state.platform_grants[clean]) return false;
  delete state.platform_grants[clean];
  return true;
}

export function canReadRepo(
  env: RbacEnv,
  state: RbacState,
  email: string,
  repo: string,
): boolean {
  return getRepoRole(env, state, email, repo) !== null;
}

export function canWriteRepo(
  env: RbacEnv,
  state: RbacState,
  email: string,
  repo: string,
): boolean {
  const role = getRepoRole(env, state, email, repo);
  return role === "write" || role === "admin";
}

export function canAdminRepo(
  env: RbacEnv,
  state: RbacState,
  email: string,
  repo: string,
): boolean {
  return getRepoRole(env, state, email, repo) === "admin";
}

export function listUserRepos(
  env: RbacEnv,
  state: RbacState,
  email: string,
): Array<{ repo: string; role: RepoRole }> {
  const clean = normalizeEmail(email);
  if (!clean) return [];
  if (isSiteSuperuser(env, state, clean)) {
    return [{ repo: "*", role: "admin" }];
  }
  const merged = new Map<string, RepoRole>();
  if (canEditPlatform(env, state, clean)) {
    merged.set("*", "write");
  }
  const repoMap = state.repos || {};
  for (const [repoKey, members] of Object.entries(repoMap)) {
    const perm = members?.[clean];
    if (!perm) continue;
    const prev = merged.get(repoKey) ?? null;
    const next = maxRepoRole(prev, perm.role);
    if (next) merged.set(repoKey, next);
  }
  const pGrant = state.platform_grants?.[clean];
  if (pGrant) {
    const scopeRepos: Record<PlatformScopeKey, string[]> = {
      "core:dialtone": ["dialtone", "dialtone-earth", "dialtone-shell", "dialtone-loop", "dialtone-agent", "net"],
      "core:video": ["dialtone-video"],
      "core:assembler": ["assembler", "dialtone-assembler"],
      "core:plugins": ["dialtone-robot-chat", "dialtone-autoscreen", "dialtone-template"],
    };
    for (const k of PLATFORM_SCOPE_KEYS) {
      const mapped = platformCodeLevelToRepoRole(pGrant.scopes[k]);
      if (!mapped) continue;
      for (const r of scopeRepos[k]) {
        const next = maxRepoRole(merged.get(r) ?? null, mapped);
        if (next) merged.set(r, next);
      }
    }
  }
  return Array.from(merged.entries())
    .sort(([a], [b]) => (a === "*" ? -1 : b === "*" ? 1 : a.localeCompare(b)))
    .map(([repo, role]) => ({ repo, role }));
}

export function hasAnyRepoAccess(
  env: RbacEnv,
  state: RbacState,
  email: string,
): boolean {
  return listUserRepos(env, state, email).length > 0;
}

export async function isEmailAllowedForHostViaRbac(
  env: RbacEnv,
  host: string,
  email: string,
): Promise<boolean> {
  const clean = normalizeEmail(email);
  if (!clean) return false;
  // Fast path: if RBAC KV state hasn't been customized yet, do NOT widen static allowlists
  // beyond existing env.MAGIC_LINK_ALLOWLIST rules for non-owner users.
  const kv = env.DIALTONE_AUTH_TOKENS;
  if (!kv) return false;
  const raw = await kv.get(RBAC_STATE_KV_KEY);
  if (!raw) return false;

  const state = await loadRbacState(env);
  const h = host.trim().toLowerCase();
  if (h === "test.dialtone.earth") {
    return hasTestWorkbenchAccess(env, state, clean);
  }
  if (h === "metal.dialtone.earth") {
    return canViewChannel(env, state, clean, "metal");
  }
  // On dialtone.earth (or localhost), any user explicitly added to /dialtone/admin,
  // any /<channel>/admin, or granted access to any hosted repo/plugin/platform scope can sign in.
  for (const ch of Object.values(state.channels)) {
    if (ch.members?.[clean]) return true;
  }
  if (state.platform_grants?.[clean]) return true;
  if (hasAnyRepoAccess(env, state, clean)) return true;
  return false;
}

function constantTimeEqual(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  const maxLen = Math.max(ab.length, bb.length);
  let diff = ab.length ^ bb.length;
  for (let i = 0; i < maxLen; i += 1) {
    diff |= (ab[i] ?? 0) ^ (bb[i] ?? 0);
  }
  return diff === 0;
}

export async function sha256HexString(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function sha256Base64Url(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  const bytes = new Uint8Array(digest);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function randomTokenHex(byteLen: number): string {
  const buf = new Uint8Array(byteLen);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function loadCliDevices(kv: KvNamespaceBinding | undefined): Promise<CliDeviceRecord[]> {
  if (!kv) return [];
  const raw = await kv.get(CLI_DEVICES_KV_KEY);
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as CliDeviceRecord[]) : [];
  } catch {
    return [];
  }
}

export async function saveCliDevices(
  kv: KvNamespaceBinding,
  devices: CliDeviceRecord[],
): Promise<void> {
  await kv.put(CLI_DEVICES_KV_KEY, JSON.stringify(devices));
}

export async function putPkceSession(
  kv: KvNamespaceBinding,
  record: CliPkceRecord,
): Promise<void> {
  await kv.put(CLI_PKCE_PREFIX + record.state, JSON.stringify(record), {
    expirationTtl: 600,
  });
}

export async function getPkceSession(
  kv: KvNamespaceBinding | undefined,
  state: string,
): Promise<CliPkceRecord | null> {
  if (!kv || !state) return null;
  const raw = await kv.get(CLI_PKCE_PREFIX + state);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as CliPkceRecord;
  } catch {
    return null;
  }
}

export async function deletePkceSession(
  kv: KvNamespaceBinding,
  state: string,
): Promise<void> {
  await kv.delete(CLI_PKCE_PREFIX + state);
}

export async function mintCliDeviceToken(
  env: RbacEnv,
  opts: { email: string; deviceName: string; channel: string; nowIso: string },
): Promise<{ token: string; device: CliDeviceRecord }> {
  const kv = env.DIALTONE_AUTH_TOKENS;
  if (!kv) throw new Error("DIALTONE_AUTH_TOKENS KV binding is required");
  const token = `dtcli_${randomTokenHex(24)}`;
  const tokenHash = await sha256HexString(token);
  const device: CliDeviceRecord = {
    device_id: `dev-${randomTokenHex(6)}`,
    token_hash: tokenHash,
    email: normalizeEmail(opts.email),
    device_name: opts.deviceName.trim().slice(0, 64) || "cli-device",
    channel: opts.channel.trim().toLowerCase() || SUPERUSER_CHANNEL,
    created_at: opts.nowIso,
    last_used_at: opts.nowIso,
  };
  await kv.put(CLI_TOKEN_PREFIX + tokenHash, JSON.stringify(device));
  const devices = await loadCliDevices(kv);
  devices.unshift(device);
  await saveCliDevices(kv, devices.slice(0, 200));
  return { token, device };
}

export async function revokeCliDeviceById(
  env: RbacEnv,
  deviceId: string,
): Promise<boolean> {
  const kv = env.DIALTONE_AUTH_TOKENS;
  if (!kv) return false;
  const devices = await loadCliDevices(kv);
  const target = devices.find((d) => d.device_id === deviceId);
  if (!target) return false;
  await kv.delete(CLI_TOKEN_PREFIX + target.token_hash);
  await saveCliDevices(
    kv,
    devices.filter((d) => d.device_id !== deviceId),
  );
  return true;
}

export async function revokeCliDeviceByToken(
  env: RbacEnv,
  rawToken: string,
): Promise<boolean> {
  const kv = env.DIALTONE_AUTH_TOKENS;
  if (!kv || !rawToken.startsWith("dtcli_")) return false;
  const tokenHash = await sha256HexString(rawToken);
  await kv.delete(CLI_TOKEN_PREFIX + tokenHash);
  const devices = await loadCliDevices(kv);
  const filtered = devices.filter((d) => d.token_hash !== tokenHash);
  if (filtered.length !== devices.length) {
    await saveCliDevices(kv, filtered);
    return true;
  }
  return false;
}

export async function verifyCliBearerToken(
  request: Request,
  env: RbacEnv,
  fetchImpl: typeof fetch = fetch,
): Promise<CliTokenIdentity> {
  const invalid: CliTokenIdentity = {
    valid: false,
    email: "",
    isSuperuser: false,
    role: "viewer",
    testAccess: false,
    channels: [],
    deviceId: "",
    via: "none",
  };
  const auth = (request.headers.get("Authorization") ?? "").trim();
  if (!auth.toLowerCase().startsWith("bearer ")) {
    return invalid;
  }
  const provided = auth.slice(7).trim();
  if (!provided) return invalid;

  const state = await loadRbacState(env);

  // 1. Legacy/owner LIVE_CONTROL_TOKEN acts as site superuser.
  const expectedLive = (env.LIVE_CONTROL_TOKEN ?? "").trim();
  if (expectedLive && constantTimeEqual(provided, expectedLive)) {
    const owner = getOwnerEmail(env);
    return {
      valid: true,
      email: owner,
      isSuperuser: true,
      role: "admin",
      testAccess: true,
      channels: listUserChannels(env, state, owner),
      deviceId: "owner-live-token",
      via: "live-control-token",
    };
  }

  // 2. Scoped PKCE CLI device token (dtcli_...).
  if (!provided.startsWith("dtcli_") || !env.DIALTONE_AUTH_TOKENS) {
    return invalid;
  }
  const tokenHash = await sha256HexString(provided);
  const raw = await env.DIALTONE_AUTH_TOKENS.get(CLI_TOKEN_PREFIX + tokenHash);
  if (!raw) {
    // test.dialtone.earth runs on an isolated KV namespace; allow valid dialtone.earth-issued
    // superuser/test-access dtcli_ tokens so one iOS/CLI pairing works seamlessly on both hosts.
    let reqHost = "";
    try {
      reqHost = new URL(request.url).hostname.toLowerCase();
    } catch {
      reqHost = "";
    }
    if (reqHost === "test.dialtone.earth" && provided.length >= 24) {
      try {
        const whoamiResp = await fetchImpl("https://dialtone.earth/api/cli/auth/whoami", {
          method: "GET",
          headers: { Authorization: `Bearer ${provided}`, Accept: "application/json" },
        });
        if (whoamiResp.ok) {
          const whoami = (await whoamiResp.json()) as {
            authenticated?: boolean;
            email?: string;
            device_id?: string;
            is_superuser?: boolean;
            test_access?: boolean;
            channels?: string[];
          };
          const email = normalizeEmail(String(whoami.email || ""));
          const owner = getOwnerEmail(env);
          if (whoami.authenticated && email && (whoami.is_superuser || whoami.test_access || email === owner)) {
            const isSuper = Boolean(whoami.is_superuser || email === owner);
            return {
              valid: true,
              email,
              isSuperuser: isSuper,
              role: isSuper ? "admin" : "editor",
              testAccess: true,
              channels: Array.isArray(whoami.channels) && whoami.channels.length > 0
                ? whoami.channels
                : listUserChannels(env, state, email),
              deviceId: String(whoami.device_id || "federated-prod-cli"),
              via: "cli-token",
            };
          }
        }
      } catch {
        // fail closed
      }
    }
    return invalid;
  }
  try {
    const rec = JSON.parse(raw) as CliDeviceRecord;
    const email = normalizeEmail(rec.email);
    const isSuper = isSiteSuperuser(env, state, email);
    const role: RbacRole = isSuper
      ? "admin"
      : state.channels[SUPERUSER_CHANNEL]?.members?.[email]?.role ||
        state.channels[rec.channel]?.members?.[email]?.role ||
        "viewer";
    return {
      valid: true,
      email,
      isSuperuser: isSuper,
      role,
      testAccess: hasTestWorkbenchAccess(env, state, email),
      channels: listUserChannels(env, state, email),
      deviceId: rec.device_id,
      via: "cli-token",
    };
  } catch {
    return invalid;
  }
}
