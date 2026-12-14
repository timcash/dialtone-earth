import type { AgentLoopRole, UnifiedActor } from "./agent-auth.ts";
import type { KvNamespaceBinding } from "./auth.ts";
import { appendChannelLogEntries, sanitizeLogText } from "./channel-logs.ts";
import { getOwnerEmail } from "./live.ts";
import { sendApprovalPushToEmails, type PushEnv } from "./push.ts";
import { canAdminChannel, isSiteSuperuser, loadRbacState, type RbacEnv, type RbacState } from "./rbac.ts";

export type LoopGoalState = "plan" | "test_lock" | "work" | "verify" | "compare" | "promoted";

export const LOOP_FSM_STATES: readonly LoopGoalState[] = [
  "plan",
  "test_lock",
  "work",
  "verify",
  "compare",
  "promoted",
] as const;

export interface LoopStateTransitionRecord {
  from: LoopGoalState;
  to: LoopGoalState;
  at: string;
  by: string;
  role: string;
  reason: string;
}

export interface LoopClaimLease {
  actor: string;
  role: string;
  repo: string;
  claimed_at: string;
  expires_at: string;
  expires_at_unix: number;
  note?: string;
}

export interface LoopVerificationReceipt {
  commit_sha: string;
  verifier_sha256: string;
  verified_by: string;
  verified_role: string;
  ok: boolean;
  p50_ms?: number;
  p95_ms?: number;
  loc?: number;
  fps?: number;
  leaks?: number;
  metric_value?: number;
  verified_at: string;
  summary: string;
}

export interface LoopGoalFsmFields {
  state?: LoopGoalState;
  fsm_managed?: boolean;
  state_history?: LoopStateTransitionRecord[];
  active_claims?: Record<string, LoopClaimLease>;
  verifier_locked_at?: string;
  verifier_locked_by?: string;
  verifier_commit_sha?: string;
  pending_verify_commits?: string[];
  verified_commits?: Record<string, LoopVerificationReceipt>;
  promoted_commit_sha?: string;
  promoted_at?: string;
  promoted_by?: string;
  last_state_change_at?: string;
}

export interface LoopGoalLike extends LoopGoalFsmFields {
  id: string;
  channel: string;
  plugin: string;
  repo: string;
  metric: string;
  verifier_sha256: string;
  verifier_files: string[];
  stage: string;
  created_at: string;
  updated_at: string;
  created_by: string;
  candidates: Array<{
    id: string;
    stage: string;
    ok: boolean;
    commit_sha?: string;
    promoted?: boolean;
    p95_ms?: number;
    loc?: number;
  }>;
}

export interface LoopGuidance {
  goal_id: string;
  repo: string;
  metric: string;
  state: LoopGoalState;
  state_index: number;
  required_role: "plan" | "test" | "work" | "human";
  verifier_locked: boolean;
  verifier_sha256: string;
  active_claims: LoopClaimLease[];
  unverified_commits: string[];
  verified_commit_count: number;
  promoted_commit_sha: string | null;
  allowed_next_actions: string[];
  blockers: string[];
  next_instruction: string;
}

export interface PendingLoopPromoteGrant {
  grant_id: string;
  channel: string;
  goal_id: string;
  repo: string;
  commit_sha: string;
  verifier_sha256: string;
  requested_by: string;
  requested_role: string;
  reason: string;
  metrics_summary: string;
  status: "pending" | "approved" | "denied" | "expired";
  created_at: string;
  expires_at: string;
  expires_at_unix: number;
  decided_at?: string;
  decided_by?: string;
}

const LOOP_READ_SYNC_PREFIX = "loop:sync:v1:";
const LOOP_PROMOTE_GRANT_PREFIX = "loop:promote:grant:v1:";
const LOOP_PROMOTE_INDEX_KEY = "loop:promote:index:v1";
const DEFAULT_CLAIM_TTL_SEC = 1800; // 30m claim lease
const MAX_CLAIM_TTL_SEC = 7200; // 2h max claim lease
const PROMOTE_WINDOW_SEC = 1800; // 30m approval window

function randomHex(bytes = 8): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function normalizeGoalState(raw: unknown): LoopGoalState | null {
  const s = String(raw || "").trim().toLowerCase();
  if (
    s === "plan" ||
    s === "test_lock" ||
    s === "work" ||
    s === "verify" ||
    s === "compare" ||
    s === "promoted"
  ) {
    return s;
  }
  return null;
}

/**
 * Infers the canonical FSM state for any goal (including legacy goals created before FSM rollout).
 */
export function deriveGoalState(goal: LoopGoalLike): LoopGoalState {
  if (goal.state && normalizeGoalState(goal.state)) {
    return goal.state;
  }
  if (goal.promoted_commit_sha || goal.stage === "promote" || goal.candidates.some((c) => c.promoted)) {
    return "promoted";
  }
  const verifiedCount = Object.values(goal.verified_commits || {}).filter((v) => v.ok).length;
  if (verifiedCount > 0 || goal.stage === "compare") {
    return goal.verifier_sha256 ? "compare" : "plan";
  }
  if ((goal.pending_verify_commits || []).length > 0) {
    return "verify";
  }
  if (goal.verifier_sha256) {
    return "work";
  }
  if (goal.stage === "init" && goal.verifier_files.length > 0) {
    return "test_lock";
  }
  return "plan";
}

export function pruneExpiredClaims(
  claims: Record<string, LoopClaimLease> | undefined,
  nowSec: number,
): Record<string, LoopClaimLease> {
  const out: Record<string, LoopClaimLease> = {};
  for (const [k, lease] of Object.entries(claims || {})) {
    if (lease && lease.expires_at_unix > nowSec) {
      out[k] = lease;
    }
  }
  return out;
}

export function computeGoalGuidance(
  goal: LoopGoalLike,
  callerRole: AgentLoopRole | "human" | "execute",
  callerPrincipal: string,
  nowSec: number,
): LoopGuidance {
  const state = deriveGoalState(goal);
  const stateIndex = LOOP_FSM_STATES.indexOf(state);
  const claimsMap = pruneExpiredClaims(goal.active_claims, nowSec);
  const activeClaims = Object.values(claimsMap);
  const verifiedEntries = Object.values(goal.verified_commits || {});
  const verifiedPassing = verifiedEntries.filter((v) => v.ok);
  const verifiedShas = new Set(verifiedEntries.map((v) => v.commit_sha));
  const unverifiedCommits = (goal.pending_verify_commits || []).filter((sha) => !verifiedShas.has(sha));
  const verifierLocked = Boolean(goal.verifier_sha256);

  const blockers: string[] = [];
  const allowed: string[] = [];
  let requiredRole: "plan" | "test" | "work" | "human" = "plan";
  let nextInstruction = "";

  const myClaim = activeClaims.find(
    (c) => c.actor.toLowerCase() === callerPrincipal.toLowerCase(),
  );
  const otherClaimOnRepo = activeClaims.find(
    (c) =>
      (c.repo === goal.repo || c.repo === "*") &&
      c.actor.toLowerCase() !== callerPrincipal.toLowerCase(),
  );

  switch (state) {
    case "plan": {
      requiredRole = "plan";
      allowed.push("loop_coordinate(kind='plan'|'proposal'|'review')");
      if (callerRole === "plan" || callerRole === "human" || callerRole === "execute") {
        allowed.push(`loop_transition(action='ready_for_test', goal_id='${goal.id}')`);
        nextInstruction = `Publish or review the concrete plan & metric for '${goal.id}' via loop_coordinate, then advance to test_lock via loop_transition(action='ready_for_test', goal_id='${goal.id}').`;
      } else {
        blockers.push("Goal is still in 'plan' stage awaiting plan sign-off.");
        nextInstruction = `Wait for plan sign-off or review '${goal.id}' via loop_coordinate until state advances to 'test_lock'.`;
      }
      break;
    }
    case "test_lock": {
      requiredRole = "test";
      if (!verifierLocked) {
        blockers.push("verifier_sha256 is not locked yet.");
      }
      if (callerRole === "test" || callerRole === "human" || callerRole === "execute") {
        if (!myClaim && !otherClaimOnRepo) {
          allowed.push(`loop_transition(action='claim', goal_id='${goal.id}', repo='${goal.repo}')`);
        }
        allowed.push(`code_commit(repo='${goal.repo}', goal_id='${goal.id}', files=[test_files...])`);
        allowed.push(`loop_transition(action='lock_verifier', goal_id='${goal.id}', verifier_files=[...])`);
        nextInstruction = `Write/update the verifier tests for '${goal.id}' via code_commit(goal_id='${goal.id}') and lock verifier_sha256 via loop_transition(action='lock_verifier', goal_id='${goal.id}').`;
      } else if (callerRole === "plan") {
        allowed.push(`request_access_upgrade(requested_role='test', repos=['${goal.repo}'], goal_id='${goal.id}', reason='...')`);
        blockers.push("Requires 'test' role to commit and lock the verifier.");
        nextInstruction = `Goal '${goal.id}' needs a 'test' agent to lock the verifier. Call request_access_upgrade(requested_role='test', repos=['${goal.repo}'], goal_id='${goal.id}', reason=...) if you can write & lock the tests.`;
      } else {
        blockers.push("Goal is in 'test_lock' — production commits are blocked until verifier_sha256 is locked.");
        nextInstruction = `Wait for a 'test' agent to lock verifier_sha256 on '${goal.id}' before starting 'work'.`;
      }
      break;
    }
    case "work": {
      requiredRole = "work";
      if (otherClaimOnRepo) {
        blockers.push(`Repo '${goal.repo}' is currently claimed by ${otherClaimOnRepo.actor} until ${otherClaimOnRepo.expires_at}.`);
      }
      if (callerRole === "work" || callerRole === "human" || callerRole === "execute") {
        if (!myClaim && !otherClaimOnRepo) {
          allowed.push(`loop_transition(action='claim', goal_id='${goal.id}', repo='${goal.repo}')`);
          nextInstruction = `Claim '${goal.repo}' for '${goal.id}' via loop_transition(action='claim', goal_id='${goal.id}', repo='${goal.repo}'), then commit production code via code_commit(goal_id='${goal.id}') and record adapt/simplify/speed runs.`;
        } else if (!otherClaimOnRepo) {
          allowed.push(`code_commit(repo='${goal.repo}', goal_id='${goal.id}', files=[prod_files...])`);
          allowed.push(`loop_record_run(goal_id='${goal.id}', stage='adapt'|'simplify'|'speed', verifier_sha256='${goal.verifier_sha256}')`);
          nextInstruction = `You hold the claim on '${goal.repo}'. Commit production changes with code_commit(goal_id='${goal.id}') — that automatically queues your commit for independent verification.`;
        } else {
          nextInstruction = `Repo '${goal.repo}' is claimed by ${otherClaimOnRepo.actor}; pick another goal/repo or wait for lease expiry.`;
        }
      } else if (callerRole === "plan" || callerRole === "test") {
        allowed.push(`request_access_upgrade(requested_role='work', repos=['${goal.repo}'], goal_id='${goal.id}', reason='...')`);
        blockers.push("Requires 'work' role to modify production code.");
        nextInstruction = `Verifier is locked (${goal.verifier_sha256.slice(0, 12)}). Goal '${goal.id}' is ready for 'work' — request upgrade via request_access_upgrade(requested_role='work', repos=['${goal.repo}'], goal_id='${goal.id}', reason=...) if needed.`;
      }
      break;
    }
    case "verify": {
      requiredRole = "test";
      if (unverifiedCommits.length === 0) {
        blockers.push("Awaiting verification receipt for latest candidate.");
      }
      if (callerRole === "test" || callerRole === "human" || callerRole === "execute") {
        const nextSha = unverifiedCommits[unverifiedCommits.length - 1] || "HEAD";
        allowed.push(
          `loop_transition(action='verify', goal_id='${goal.id}', commit_sha='${nextSha}', verifier_sha256='${goal.verifier_sha256}', ok=true|false)`,
        );
        nextInstruction = `Independently run the locked verifier (${goal.verifier_sha256.slice(0, 12)}) against commit '${nextSha}' and post the attestation via loop_transition(action='verify', goal_id='${goal.id}', commit_sha='${nextSha}', verifier_sha256='${goal.verifier_sha256}', ok=...).`;
      } else if (callerRole === "work") {
        blockers.push("Work agents cannot self-verify their own commits; awaiting independent 'test' attestation.");
        allowed.push(`code_commit(repo='${goal.repo}', goal_id='${goal.id}', files=[...])`);
        nextInstruction = `Commit(s) [${unverifiedCommits.join(", ")}] are queued for independent 'test' verification. Wait for attestation or push a follow-up fix if needed.`;
      } else {
        allowed.push(`request_access_upgrade(requested_role='test', repos=['${goal.repo}'], goal_id='${goal.id}', reason='...')`);
        nextInstruction = `Commit(s) [${unverifiedCommits.join(", ")}] need independent 'test' verification on '${goal.id}'.`;
      }
      break;
    }
    case "compare": {
      requiredRole = "human";
      const winner = verifiedPassing[verifiedPassing.length - 1];
      if (callerRole === "human") {
        allowed.push(`loop_transition(action='promote', goal_id='${goal.id}', commit_sha='${winner?.commit_sha || ""}')`);
        nextInstruction = `Verified passing candidate '${winner?.commit_sha || "latest"}' is ready for promotion. Approve via loop_transition(action='promote') or 1-tap Approve in Dialtone iOS.`;
      } else {
        allowed.push(
          `loop_transition(action='request_promote', goal_id='${goal.id}', commit_sha='${winner?.commit_sha || ""}', reason='...')`,
        );
        if (callerRole === "work") {
          allowed.push(`loop_record_run(goal_id='${goal.id}', stage='simplify'|'speed', verifier_sha256='${goal.verifier_sha256}')`);
        }
        nextInstruction = `Goal '${goal.id}' has ${verifiedPassing.length} independently verified passing candidate(s). Run simplify/speed to beat the Pareto frontier or call loop_transition(action='request_promote', goal_id='${goal.id}', commit_sha='${winner?.commit_sha || ""}', reason='...') to send a 1-tap Promote card to Tim's iPhone.`;
      }
      break;
    }
    case "promoted": {
      requiredRole = "human";
      nextInstruction = `Goal '${goal.id}' is PROMOTED (commit=${goal.promoted_commit_sha || "main"}). Start a new goal via loop_transition(action='init_goal') for the next improvement.`;
      break;
    }
  }

  return {
    goal_id: goal.id,
    repo: goal.repo,
    metric: goal.metric,
    state,
    state_index: stateIndex,
    required_role: requiredRole,
    verifier_locked: verifierLocked,
    verifier_sha256: goal.verifier_sha256,
    active_claims: activeClaims,
    unverified_commits: unverifiedCommits,
    verified_commit_count: verifiedPassing.length,
    promoted_commit_sha: goal.promoted_commit_sha || null,
    allowed_next_actions: allowed,
    blockers,
    next_instruction: nextInstruction,
  };
}

/**
 * Records that an agent session has read the latest Loop state on a channel.
 * Used to enforce read-before-write sync on FSM goals.
 */
export async function recordAgentLoopReadSync(
  kv: KvNamespaceBinding | undefined,
  actor: UnifiedActor,
  channel: string,
  nowIso: string,
): Promise<void> {
  if (!kv || actor.kind !== "agent" || !actor.session_id) return;
  await kv
    .put(`${LOOP_READ_SYNC_PREFIX}${actor.session_id}:${channel}`, nowIso, { expirationTtl: 86400 })
    .catch(() => {});
}

export async function checkAgentLoopReadSync(
  kv: KvNamespaceBinding | undefined,
  actor: UnifiedActor,
  channel: string,
  lastStateChangeAt?: string,
): Promise<{ synced: boolean; lastReadAt: string | null }> {
  if (!kv || actor.kind !== "agent" || !actor.session_id || !lastStateChangeAt) {
    return { synced: true, lastReadAt: null };
  }
  const lastReadAt = await kv.get(`${LOOP_READ_SYNC_PREFIX}${actor.session_id}:${channel}`);
  if (!lastReadAt) {
    return { synced: false, lastReadAt: null };
  }
  return { synced: lastReadAt >= lastStateChangeAt, lastReadAt };
}

export function clampClaimTtlSec(raw?: number): number {
  if (typeof raw !== "number" || !Number.isFinite(raw)) return DEFAULT_CLAIM_TTL_SEC;
  return Math.max(300, Math.min(MAX_CLAIM_TTL_SEC, Math.floor(raw)));
}

export async function sha256HexString(text: string): Promise<string> {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Validates whether a `test` or `work` agent is permitted by the Loop State Machine
 * to commit files to `repo` under `goal_id`.
 */
export function validateCommitAgainstGoalFsm(opts: {
  goal: LoopGoalLike;
  actor: UnifiedActor;
  role: AgentLoopRole;
  repo: string;
  paths: string[];
  nowSec: number;
}): { allowed: boolean; status: number; error?: string; guidance?: LoopGuidance } {
  const { goal, actor, role, repo, paths, nowSec } = opts;
  const state = deriveGoalState(goal);
  const guidance = computeGoalGuidance(goal, role, actor.principal, nowSec);
  const claims = pruneExpiredClaims(goal.active_claims, nowSec);

  if (state === "promoted") {
    return {
      allowed: false,
      status: 409,
      error: `Loop state machine violation: goal '${goal.id}' is already 'promoted'. Open a new goal via loop_transition(action='init_goal') instead.`,
      guidance,
    };
  }

  // Check exclusive claim lease conflict on this repo
  const repoClaim = claims[repo] || claims["*"];
  if (repoClaim && repoClaim.actor.toLowerCase() !== actor.principal.toLowerCase()) {
    return {
      allowed: false,
      status: 409,
      error: `Loop claim conflict: repo '${repo}' on goal '${goal.id}' is currently claimed by '${repoClaim.actor}' until ${repoClaim.expires_at}. Wait for release/expiry or coordinate via loop_coordinate.`,
      guidance,
    };
  }

  if (role === "plan") {
    return {
      allowed: false,
      status: 403,
      error: `Loop state machine violation: role 'plan' cannot commit code on goal '${goal.id}'. Request an upgrade via request_access_upgrade if needed.`,
      guidance,
    };
  }

  if (role === "test") {
    if (goal.verifier_sha256 && state !== "plan" && state !== "test_lock") {
      // Once verifier is locked, check if any edited file is in locked verifier_files
      const lockedSet = new Set((goal.verifier_files || []).map((f) => f.trim().replace(/^\/+/, "")));
      const touchedLocked =
        lockedSet.size === 0 || paths.some((p) => lockedSet.has(p.trim().replace(/^\/+/, "")));
      if (touchedLocked) {
        return {
          allowed: false,
          status: 409,
          error: `Loop verifier lock violation: goal '${goal.id}' already locked verifier_sha256=${goal.verifier_sha256.slice(0, 12)} (state='${state}'). Ask the owner to run loop_transition(action='unlock_verifier') before modifying locked verifier files.`,
          guidance,
        };
      }
    }
    return { allowed: true, status: 200, guidance };
  }

  // role === "work"
  if (!goal.verifier_sha256) {
    return {
      allowed: false,
      status: 409,
      error: `Loop state machine violation: goal '${goal.id}' is in state '${state}' with NO locked verifier_sha256. A 'test' agent (or owner) must lock the verifier via loop_transition(action='lock_verifier', goal_id='${goal.id}') before 'work' can commit production code.`,
      guidance,
    };
  }
  if (state !== "work" && state !== "verify" && state !== "compare") {
    return {
      allowed: false,
      status: 409,
      error: `Loop state machine violation: goal '${goal.id}' is in state '${state}' — 'work' commits are only allowed in state 'work' (or 'verify'/'compare' for follow-up candidates).`,
      guidance,
    };
  }
  if (!repoClaim) {
    return {
      allowed: false,
      status: 409,
      error: `Loop claim required: before committing production code to '${repo}' for goal '${goal.id}', acquire a claim lease via loop_transition(action='claim', goal_id='${goal.id}', repo='${repo}').`,
      guidance,
    };
  }
  return { allowed: true, status: 200, guidance };
}

// ============================================================================
// 1-Tap iOS Approvals Bridge for Loop Stage Promotions (`grant_type: "loop_promote"`)
// ============================================================================

async function loadPromoteIndex(kv: KvNamespaceBinding): Promise<string[]> {
  const raw = await kv.get(LOOP_PROMOTE_INDEX_KEY);
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

async function savePromoteGrant(kv: KvNamespaceBinding, rec: PendingLoopPromoteGrant): Promise<void> {
  await kv.put(`${LOOP_PROMOTE_GRANT_PREFIX}${rec.grant_id}`, JSON.stringify(rec), {
    expirationTtl: 86400,
  });
  const ids = await loadPromoteIndex(kv);
  const next = [rec.grant_id, ...ids.filter((id) => id !== rec.grant_id)].slice(0, 60);
  await kv.put(LOOP_PROMOTE_INDEX_KEY, JSON.stringify(next));
}

export async function createLoopPromoteGrant(opts: {
  env: RbacEnv & PushEnv;
  kv: KvNamespaceBinding;
  channel: string;
  goal: LoopGoalLike;
  commitSha: string;
  actor: UnifiedActor;
  actorRole: string;
  reason: string;
  metricsSummary: string;
  nowSec: number;
  nowIso: string;
  fetchImpl?: typeof fetch;
}): Promise<{ grant: PendingLoopPromoteGrant; pushSent: number; pushAttempted: number }> {
  const { env, kv, channel, goal, commitSha, actor, actorRole, reason, metricsSummary, nowSec, nowIso } = opts;
  const grantId = `gr_prom_${randomHex(8)}`;
  const rec: PendingLoopPromoteGrant = {
    grant_id: grantId,
    channel,
    goal_id: goal.id,
    repo: goal.repo,
    commit_sha: commitSha,
    verifier_sha256: goal.verifier_sha256,
    requested_by: actor.principal,
    requested_role: actorRole,
    reason: sanitizeLogText(reason || `Promote verified commit ${commitSha} for goal ${goal.id}`, 320),
    metrics_summary: sanitizeLogText(metricsSummary, 200),
    status: "pending",
    created_at: nowIso,
    expires_at: new Date((nowSec + PROMOTE_WINDOW_SEC) * 1000).toISOString(),
    expires_at_unix: nowSec + PROMOTE_WINDOW_SEC,
  };
  await savePromoteGrant(kv, rec);

  let pushSent = 0;
  let pushAttempted = 0;
  try {
    const rbac = await loadRbacState(env);
    const recipients = new Set<string>([getOwnerEmail(env)]);
    const chMembers = rbac.channels[channel]?.members || {};
    for (const [mEmail, mRec] of Object.entries(chMembers)) {
      if (mRec.role === "admin") recipients.add(mEmail);
    }
    const pushRes = await sendApprovalPushToEmails({
      env,
      emails: Array.from(recipients),
      payload: {
        kind: "grant",
        title: `Loop Promote: ${goal.id}`,
        subtitle: `#${channel} · ${goal.repo}@${commitSha.slice(0, 10)}${metricsSummary ? ` · ${metricsSummary}` : ""}`,
        body: `For: ${rec.reason}`,
        grant_id: grantId,
        node_name: actor.agent_name || actor.principal,
        channel,
        grant_type: "loop_promote",
        scope: `PROMOTE ${goal.id} (${goal.repo}@${commitSha.slice(0, 10)})`,
        ttl_sec: PROMOTE_WINDOW_SEC,
        reason: rec.reason,
      },
      fetchImpl: opts.fetchImpl,
      nowSec,
    });
    pushSent = pushRes.delivered;
    pushAttempted = pushRes.attempted;
  } catch {
    // Non-fatal push failure; Approvals panel still reads /api/grants/pending
  }

  await appendChannelLogEntries(
    kv,
    channel,
    [
      {
        level: "info",
        kind: "event",
        host: actor.agent_name || "loop-fsm",
        plugin: "loop",
        user: actor.principal,
        code: "LOOP_PROMOTE_REQUESTED",
        message: `Requested promotion for goal '${goal.id}' (${goal.repo}@${commitSha.slice(0, 10)}) — ${rec.reason} (grant=${grantId}, push_sent=${pushSent})`,
      },
    ],
    { host: actor.agent_name || "loop-fsm", plugin: "loop", user: actor.principal, nowIso },
  );

  return { grant: rec, pushSent, pushAttempted };
}

export async function listPendingLoopPromoteGrantsForEmail(opts: {
  env: RbacEnv;
  rbac: RbacState;
  actorEmail: string;
  kv: KvNamespaceBinding;
  nowSec: number;
}): Promise<Array<Record<string, unknown>>> {
  const { env, rbac, actorEmail, kv, nowSec } = opts;
  const ids = await loadPromoteIndex(kv);
  const out: Array<Record<string, unknown>> = [];
  for (const id of ids) {
    const raw = await kv.get(`${LOOP_PROMOTE_GRANT_PREFIX}${id}`);
    if (!raw) continue;
    let rec: PendingLoopPromoteGrant;
    try {
      rec = JSON.parse(raw) as PendingLoopPromoteGrant;
    } catch {
      continue;
    }
    if (rec.status !== "pending" || rec.expires_at_unix <= nowSec) continue;
    if (!isSiteSuperuser(env, rbac, actorEmail) && !canAdminChannel(env, rbac, actorEmail, rec.channel)) {
      continue;
    }
    out.push({
      grant_id: rec.grant_id,
      node_id: `goal:${rec.goal_id}`,
      node_name: rec.goal_id,
      channel: rec.channel,
      grant_type: "loop_promote",
      scope: `PROMOTE ${rec.repo}@${rec.commit_sha.slice(0, 10)}${rec.metrics_summary ? ` · ${rec.metrics_summary}` : ""}`,
      requested_keys: [
        `goal:${rec.goal_id}`,
        `repo:${rec.repo}`,
        `commit:${rec.commit_sha.slice(0, 10)}`,
        ...(rec.verifier_sha256 ? [`verifier:${rec.verifier_sha256.slice(0, 10)}`] : []),
      ],
      reason: rec.reason,
      ttl_sec: Math.max(60, rec.expires_at_unix - nowSec),
      status: "pending",
      created_at: rec.created_at,
      expires_at: rec.expires_at,
      goal_id: rec.goal_id,
      commit_sha: rec.commit_sha,
    });
  }
  return out;
}

export async function decidePendingLoopPromoteGrantByGrantId(opts: {
  env: RbacEnv;
  rbac: RbacState;
  kv: KvNamespaceBinding;
  grantId: string;
  decision: "approve" | "deny";
  approverEmail: string;
  nowSec: number;
  nowIso: string;
  onApproved?: (grant: PendingLoopPromoteGrant) => Promise<void>;
}): Promise<{
  found: boolean;
  ok: boolean;
  statusCode: number;
  error?: string;
  grant_id?: string;
  status?: "approved" | "denied";
  node_name?: string;
  channel?: string;
  grant_type?: string;
  scope?: string;
  reason?: string;
  approved_by?: string;
  expires_at?: string;
  goal_id?: string;
  commit_sha?: string;
}> {
  const { env, rbac, kv, grantId, decision, approverEmail, nowSec, nowIso } = opts;
  if (!grantId.startsWith("gr_prom_")) {
    return { found: false, ok: false, statusCode: 404 };
  }
  const raw = await kv.get(`${LOOP_PROMOTE_GRANT_PREFIX}${grantId}`);
  if (!raw) {
    return { found: false, ok: false, statusCode: 404, error: "Loop promote grant not found" };
  }
  let rec: PendingLoopPromoteGrant;
  try {
    rec = JSON.parse(raw) as PendingLoopPromoteGrant;
  } catch {
    return { found: false, ok: false, statusCode: 404 };
  }
  if (!isSiteSuperuser(env, rbac, approverEmail) && !canAdminChannel(env, rbac, approverEmail, rec.channel)) {
    return { found: true, ok: false, statusCode: 403, error: "Forbidden: channel admin or superuser required" };
  }
  if (rec.status !== "pending") {
    return { found: true, ok: false, statusCode: 409, error: `Loop promote grant already ${rec.status}` };
  }
  if (rec.expires_at_unix <= nowSec) {
    rec.status = "expired";
    await savePromoteGrant(kv, rec);
    return { found: true, ok: false, statusCode: 410, error: "Loop promote grant expired" };
  }

  rec.status = decision === "approve" ? "approved" : "denied";
  rec.decided_at = nowIso;
  rec.decided_by = approverEmail;
  await savePromoteGrant(kv, rec);

  if (decision === "approve" && opts.onApproved) {
    await opts.onApproved(rec);
  }

  await appendChannelLogEntries(
    kv,
    rec.channel,
    [
      {
        level: decision === "approve" ? "info" : "warn",
        kind: "event",
        host: "dialtone-ios",
        plugin: "loop",
        user: approverEmail,
        code: decision === "approve" ? "LOOP_PROMOTE_APPROVED" : "LOOP_PROMOTE_DENIED",
        message: `${decision === "approve" ? "Approved" : "Denied"} promotion for goal '${rec.goal_id}' (${rec.repo}@${rec.commit_sha.slice(0, 10)})`,
      },
    ],
    { host: "dialtone-ios", plugin: "loop", user: approverEmail, nowIso },
  );

  return {
    found: true,
    ok: true,
    statusCode: 200,
    grant_id: rec.grant_id,
    status: rec.status,
    node_name: rec.goal_id,
    channel: rec.channel,
    grant_type: "loop_promote",
    scope: `${decision === "approve" ? "PROMOTED" : "DENIED"} ${rec.repo}@${rec.commit_sha.slice(0, 10)}`,
    reason: rec.reason,
    approved_by: approverEmail,
    expires_at: rec.expires_at,
    goal_id: rec.goal_id,
    commit_sha: rec.commit_sha,
  };
}
