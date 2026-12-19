import {
  actorHasScope,
  actorVisibleChannels,
  handleAgentAuthRoute,
  normalizeLoopRole,
  resolveAgentLoopRole,
  resolveUnifiedActor,
  roleFromTags,
  type AgentLoopRole,
  type UnifiedActor,
} from "./agent-auth.ts";
import type { KvNamespaceBinding, MagicLinkDeps, SendEmailPayload } from "./auth.ts";
import { appendChannelLogEntries, sanitizeLogText } from "./channel-logs.ts";
import type { GatewayEnv } from "./gateway.ts";
import {
  LOOP_FSM_STATES,
  checkAgentLoopReadSync,
  clampClaimTtlSec,
  computeGoalGuidance,
  createLoopPromoteGrant,
  deriveGoalState,
  pruneExpiredClaims,
  recordAgentLoopReadSync,
  type LoopClaimLease,
  type LoopGoalFsmFields,
  type LoopGoalState,
  type LoopGuidance,
  type LoopStateTransitionRecord,
  type LoopVerificationReceipt,
  type PendingLoopPromoteGrant,
} from "./loop-fsm.ts";
import {
  canAdminChannel,
  isValidChannelSlug,
  isValidEmail,
  loadRbacState,
  normalizeEmail,
  type RbacState,
} from "./rbac.ts";

export type LoopStage = "init" | "plan" | "adapt" | "simplify" | "speed" | "research" | "compare" | "promote";

export const PLAN_ALLOWED_STAGES = new Set<LoopStage>(["init", "plan", "research", "compare"]);
export const TEST_ALLOWED_STAGES = new Set<LoopStage>(["init", "plan", "research", "compare"]);
export const WORK_ALLOWED_STAGES = new Set<LoopStage>(["plan", "adapt", "simplify", "speed", "research", "compare"]);

export function isStageAllowedForPlanActor(stage: LoopStage, promoted?: boolean): boolean {
  if (promoted) return false;
  return PLAN_ALLOWED_STAGES.has(stage);
}

export function isStageAllowedForRole(
  role: AgentLoopRole | null,
  stage: LoopStage,
  promoted?: boolean,
): boolean {
  if (!role) return true;
  if (promoted || stage === "promote") return false;
  if (role === "plan") return PLAN_ALLOWED_STAGES.has(stage);
  if (role === "test") return TEST_ALLOWED_STAGES.has(stage);
  if (role === "work") return WORK_ALLOWED_STAGES.has(stage);
  return false;
}

export type LoopCoordinationKind =
  | "plan"
  | "proposal"
  | "research"
  | "review"
  | "claim"
  | "handoff"
  | "note";

export type LoopCoordinationStatus =
  | "open"
  | "claimed"
  | "ready_for_exec"
  | "superseded"
  | "done";

export interface LoopCoordinationEntry {
  id: string;
  ts: string;
  channel: string;
  goal_id?: string;
  kind: LoopCoordinationKind;
  status: LoopCoordinationStatus;
  title: string;
  summary: string;
  steps?: string[];
  target_repos?: string[];
  references?: string[];
  parent_id?: string;
  actor: string;
  role: "plan" | "test" | "work" | "execute" | "human";
  host: string;
  transport: "cli" | "mcp" | "http";
}

export interface LoopCandidateRecord {
  id: string;
  stage: LoopStage;
  ts: string;
  actor: string;
  host: string;
  transport: "cli" | "mcp" | "http";
  ok: boolean;
  p50_ms?: number;
  p95_ms?: number;
  loc?: number;
  abstractions?: number;
  fps?: number;
  leaks?: number;
  metric_value?: number;
  verifier_sha256?: string;
  commit_sha?: string;
  summary: string;
  promoted?: boolean;
}

export interface LoopGoalRecord extends LoopGoalFsmFields {
  id: string;
  channel: string;
  plugin: string;
  repo: string;
  metric: string;
  verifier_sha256: string;
  verifier_files: string[];
  stage: LoopStage;
  created_at: string;
  updated_at: string;
  created_by: string;
  candidates: LoopCandidateRecord[];
}

export interface ChannelLoopStore {
  schema: "dialtone.loops.v1";
  channel: string;
  updated_at: string;
  goals: Record<string, LoopGoalRecord>;
  coordination: LoopCoordinationEntry[];
}

const CHANNEL_LOOPS_PREFIX = "channel:loops:v1:";
const GOAL_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const MAX_CANDIDATES_PER_GOAL = 100;
const MAX_GOALS_PER_CHANNEL = 50;
const MAX_COORDINATION_PER_CHANNEL = 200;

export const DIALTONE_LOOP_SYSTEM_PROMPT = `You are an autonomous engineering agent operating inside the Dialtone 6-stage recursive self-improvement (RSI) loop. Your job is to improve software and hardware-coupled systems strictly through quantifiable tests, Dialtone plugins, and empirical verification across CLI, MCP, and HTTP.

## Core Principles (Non-Negotiable)

1. Quantifiable test loop first: Never start modifying code or hardware until the goal is expressed as a measurable, machine-checked target (for example: p95_ms <= 40, browser_fps >= 30, isolation_leaks == 0, template_check == 8/8).
2. Test via dialtone <plugin> test: Every piece of code you touch must be testable through dialtone <plugin> test --json (dialtone.plugin.test.v1) and Go/TS tests.
3. Choose the best available Dialtone transport:
   - Tier 1 (Best): Direct Dialtone CLI over Iroh QUIC (dialtone exec, shell, blob, link, plugin, probe, agent, logs, template, loop, browser, assembler). Never use SSH, Tailscale, SCP, or tmux.
   - Tier 2 (Cloud / IDE / Scheduled LLMs): Native MCP at https://dialtone.earth/mcp (code_tree, code_read, loop_status, loop_coordination_feed, loop_coordinate, loop_record_run, query_logs, list_agents, list_cameras — plus code_commit, control_agent, robot_chat_send, emit_log for execution-authorized agents).
   - Tier 3 (HTTP Fallback): Symmetrical REST API at https://dialtone.earth/api/* with the exact same Bearer token.
4. Respect "plan" vs execution access:
   - Agents with "plan" access (bundle:plan / tag "plan") can READ EVERYTHING across channels, code, mesh, logs, agents, cameras, and loops, and can ONLY WRITE BACK into the loop coordination system (loop_coordinate / POST /api/channels/<ch>/loops/coordinate and planning-stage loop_record_run).
   - Execution agents implement ready_for_exec plans, run verifiers, and record empirical benchmark candidates.
5. Keep MCP and CLI in sync: Record loop baselines, plans, and candidate runs to the shared dialtone.earth loop store (/api/channels/<ch>/loops & /loops/coordinate) so local CLI loops and remote MCP agents share one coordination feed and Pareto frontier.
6. Minimum fastest test set: Prefer the smallest, fastest test suite that honestly validates the stated goal.

## Anti-Reward-Hacking & Safety Rules

- Immutable verifier: Once a loop goal locks verifier_sha256, NEVER edit, weaken, mock out, or delete locked test/verifier files during adapt, simplify, speed, or compare.
- Capability-preserving evolution: Never drop a previously passing check to win another metric. Regressions are discarded.
- Zero secret leaks: Never print, log, commit, or pass raw secrets, bearer tokens, or private invites in chat or logs.

## The 6-Stage Improvement Loop (+ Plan Coordination)

1. init / plan: Define quantifiable metric, lock verifier_sha256, capture baseline, and write structured plans/claims/proposals into loop coordination (loop_coordinate / dialtone loop plan).
2. adapt: Mutate code (execution agents only) until the locked verifier passes. Discard duplicate diffs and revert regressions.
3. simplify: Remove dead code, wrapper layers, and unnecessary abstractions while keeping all locked checks passing and latency within ceiling.
4. speed: Profile and cut wall-clock latency (p50_ms/p95_ms, deploy-to-verify time) while keeping correctness and complexity bounds intact.
5. research: Search literature and open source for novel methods when plateauing; exclude previously tried archive ideas and record cited hypotheses.
6. compare / promote: Benchmark candidates head-to-head on the exact same locked verifier, inspect the Pareto frontier (loop_status / dialtone loop archive --pareto), and stage the winner for review.
`;

export function getDialtoneLoopPrompt(stage = "all"): string {
  const s = (stage || "all").trim().toLowerCase();
  switch (s) {
    case "init":
      return "Stage 1 (init): Define a quantifiable metric, lock verifier_sha256, and record the baseline candidate via `dialtone loop init` or MCP `loop_record_run(action='init')`.";
    case "plan":
      return "Plan Coordination: Inspect all repos, logs, mesh, cameras, and loop state (read-only), then submit structured plans, task claims, research specs, or handoffs via `dialtone loop plan` or MCP `loop_coordinate` (POST /api/channels/<ch>/loops/coordinate).";
    case "adapt":
      return "Stage 2 (adapt): Mutate implementation or target node config until the locked verifier passes and meets the target metric. Never edit locked verifier files.";
    case "simplify":
      return "Stage 3 (simplify): Reduce LOC, file count, and type/interface abstractions without breaking any locked test or regressing p95_ms.";
    case "speed":
      return "Stage 4 (speed): Profile hot paths and reduce p50_ms/p95_ms (and deploy-to-verify loop latency) while keeping all locked tests passing and abstractions within budget.";
    case "research":
      return "Stage 5 (research): Search literature and open-source implementations for novel algorithms not yet in the loop archive; return 2-5 cited hypotheses with concrete tradeoffs.";
    case "compare":
    case "promote":
      return "Stage 6 (compare/promote): Benchmark candidates head-to-head on the exact same locked verifier, inspect the Pareto frontier, and stage the winner for human promotion.";
    case "all":
    default:
      return DIALTONE_LOOP_SYSTEM_PROMPT;
  }
}

export function normalizeStage(raw: unknown): LoopStage {
  const s = String(raw || "adapt").trim().toLowerCase();
  if (
    s === "init" ||
    s === "plan" ||
    s === "adapt" ||
    s === "simplify" ||
    s === "speed" ||
    s === "research" ||
    s === "compare" ||
    s === "promote"
  ) {
    return s;
  }
  return "adapt";
}

function normalizeCoordinationKind(raw: unknown): LoopCoordinationKind {
  const s = String(raw || "plan").trim().toLowerCase();
  if (
    s === "plan" ||
    s === "proposal" ||
    s === "research" ||
    s === "review" ||
    s === "claim" ||
    s === "handoff" ||
    s === "note"
  ) {
    return s;
  }
  return "plan";
}

function normalizeCoordinationStatus(raw: unknown): LoopCoordinationStatus {
  const s = String(raw || "open").trim().toLowerCase();
  if (s === "open" || s === "claimed" || s === "ready_for_exec" || s === "superseded" || s === "done") {
    return s;
  }
  return "open";
}

function normalizeTransport(raw: unknown): "cli" | "mcp" | "http" {
  const s = String(raw || "http").trim().toLowerCase();
  if (s === "cli" || s === "mcp") return s;
  return "http";
}

function randomHex(bytes = 5): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function loadChannelLoops(
  kv: KvNamespaceBinding | undefined,
  channel: string,
): Promise<ChannelLoopStore> {
  const empty: ChannelLoopStore = {
    schema: "dialtone.loops.v1",
    channel,
    updated_at: new Date().toISOString(),
    goals: {},
    coordination: [],
  };
  if (!kv) return empty;
  const raw = await kv.get(`${CHANNEL_LOOPS_PREFIX}${channel}`);
  if (!raw) return empty;
  try {
    const parsed = JSON.parse(raw) as Partial<ChannelLoopStore>;
    if (!parsed || typeof parsed !== "object" || !parsed.goals || typeof parsed.goals !== "object") {
      return empty;
    }
    return {
      schema: "dialtone.loops.v1",
      channel,
      updated_at: typeof parsed.updated_at === "string" ? parsed.updated_at : empty.updated_at,
      goals: parsed.goals as Record<string, LoopGoalRecord>,
      coordination: Array.isArray(parsed.coordination) ? (parsed.coordination as LoopCoordinationEntry[]) : [],
    };
  } catch {
    return empty;
  }
}

async function saveChannelLoops(
  kv: KvNamespaceBinding | undefined,
  store: ChannelLoopStore,
): Promise<void> {
  if (!kv) return;
  await kv.put(`${CHANNEL_LOOPS_PREFIX}${store.channel}`, JSON.stringify(store));
}

function dominatesCandidate(a: LoopCandidateRecord, b: LoopCandidateRecord): boolean {
  if (!a.ok) return false;
  if (!b.ok) return true;
  const aP95 = a.p95_ms ?? Number.POSITIVE_INFINITY;
  const bP95 = b.p95_ms ?? Number.POSITIVE_INFINITY;
  const aLoc = a.loc ?? Number.POSITIVE_INFINITY;
  const bLoc = b.loc ?? Number.POSITIVE_INFINITY;
  const aAbs = a.abstractions ?? Number.POSITIVE_INFINITY;
  const bAbs = b.abstractions ?? Number.POSITIVE_INFINITY;
  const noWorse = aP95 <= bP95 && aLoc <= bLoc && aAbs <= bAbs;
  const strictlyBetter = aP95 < bP95 || aLoc < bLoc || aAbs < bAbs;
  return noWorse && strictlyBetter;
}

export function computeParetoFrontier(candidates: LoopCandidateRecord[]): LoopCandidateRecord[] {
  const passing = candidates.filter((c) => c.ok);
  return passing.filter((c, i) => !passing.some((other, j) => i !== j && dominatesCandidate(other, c)));
}

export interface LoopMutationInput {
  action?: "init" | "record";
  goal_id: string;
  plugin?: string;
  repo?: string;
  metric?: string;
  verifier_sha256?: string;
  verifier_files?: string[];
  stage?: string;
  candidate_id?: string;
  host?: string;
  transport?: "cli" | "mcp" | "http";
  ok?: boolean;
  p50_ms?: number;
  p95_ms?: number;
  loc?: number;
  abstractions?: number;
  fps?: number;
  leaks?: number;
  metric_value?: number;
  commit_sha?: string;
  summary?: string;
  promoted?: boolean;
}

export async function recordChannelLoopUpdate(opts: {
  kv: KvNamespaceBinding | undefined;
  channel: string;
  actorPrincipal: string;
  actor?: UnifiedActor;
  input: LoopMutationInput;
  nowIso: string;
}): Promise<{
  ok: boolean;
  status: number;
  error?: string;
  goal?: LoopGoalRecord;
  candidate?: LoopCandidateRecord;
  pareto?: LoopCandidateRecord[];
  guidance?: LoopGuidance;
}> {
  const { kv, channel, actorPrincipal, actor, input, nowIso } = opts;
  const nowSec = Math.floor(Date.parse(nowIso) / 1000) || Math.floor(Date.now() / 1000);
  const goalId = String(input.goal_id || "").trim().toLowerCase();
  if (!GOAL_ID_RE.test(goalId)) {
    return { ok: false, status: 400, error: "Invalid goal_id (expected lowercase slug, e.g. 'amr-tools-fps')" };
  }

  const store = await loadChannelLoops(kv, channel);
  const existing = store.goals[goalId];
  const action = input.action === "init" || (!existing && input.action !== "record") ? "init" : "record";
  const stage = normalizeStage(input.stage || (action === "init" ? "init" : "adapt"));
  const reqSha = sanitizeLogText(input.verifier_sha256 || "", 128).toLowerCase();
  const loopRole = actor ? resolveAgentLoopRole(actor) : null;
  const callerRole: AgentLoopRole | "human" | "execute" =
    actor?.kind === "human" ? "human" : loopRole || "execute";

  // Enforce immutable verifier lock: once a goal locks verifier_sha256, reject any mismatched verifier hash.
  if (existing && existing.verifier_sha256 && reqSha && reqSha !== existing.verifier_sha256) {
    return {
      ok: false,
      status: 409,
      error: `Verifier lock violation: submitted verifier_sha256 '${reqSha}' does not match locked '${existing.verifier_sha256}' for goal '${goalId}'. Never weaken or alter locked verifiers.`,
      guidance: computeGoalGuidance(existing, callerRole, actorPrincipal, nowSec),
    };
  }

  // On FSM-managed goals (or any goal with a locked verifier when called by a scoped agent),
  // close the omission bypass and enforce ordered stage prerequisites.
  if (existing && existing.fsm_managed) {
    const curState = deriveGoalState(existing);
    const guide = computeGoalGuidance(existing, callerRole, actorPrincipal, nowSec);
    if (curState === "promoted") {
      return {
        ok: false,
        status: 409,
        error: `Loop state machine violation: goal '${goalId}' is already 'promoted'. Open a new goal via loop_transition(action='init_goal').`,
        guidance: guide,
      };
    }
    if (stage === "adapt" || stage === "simplify" || stage === "speed") {
      if (!existing.verifier_sha256) {
        return {
          ok: false,
          status: 409,
          error: `Loop state machine violation: cannot run stage '${stage}' on '${goalId}' until verifier_sha256 is locked via loop_transition(action='lock_verifier').`,
          guidance: guide,
        };
      }
      if (!reqSha) {
        return {
          ok: false,
          status: 409,
          error: `Verifier lock violation: stage '${stage}' on locked goal '${goalId}' requires verifier_sha256='${existing.verifier_sha256}'.`,
          guidance: guide,
        };
      }
      if (stage === "simplify" || stage === "speed") {
        const hasPassingAdaptOrVerified =
          existing.candidates.some((c) => c.ok && (c.stage === "adapt" || c.stage === "compare")) ||
          Object.values(existing.verified_commits || {}).some((v) => v.ok);
        if (!hasPassingAdaptOrVerified) {
          return {
            ok: false,
            status: 409,
            error: `Loop state machine violation: cannot enter stage '${stage}' on '${goalId}' before at least one passing 'adapt' or verified candidate exists.`,
            guidance: guide,
          };
        }
      }
    }
    if (stage === "compare" && existing.verifier_sha256 && !reqSha && loopRole) {
      return {
        ok: false,
        status: 409,
        error: `Verifier lock violation: stage 'compare' on locked goal '${goalId}' requires verifier_sha256='${existing.verifier_sha256}'.`,
        guidance: guide,
      };
    }
  }

  let goal: LoopGoalRecord;
  if (!existing) {
    const goalKeys = Object.keys(store.goals);
    if (goalKeys.length >= MAX_GOALS_PER_CHANNEL) {
      goalKeys.sort((a, b) => store.goals[a].updated_at.localeCompare(store.goals[b].updated_at));
      delete store.goals[goalKeys[0]];
    }
    const initState: LoopGoalState = reqSha ? "work" : "plan";
    goal = {
      id: goalId,
      channel,
      plugin: sanitizeLogText(input.plugin || "core", 64) || "core",
      repo: sanitizeLogText(input.repo || input.plugin || "dialtone", 64) || "dialtone",
      metric: sanitizeLogText(input.metric || "pass==true", 160) || "pass==true",
      verifier_sha256: reqSha,
      verifier_files: Array.isArray(input.verifier_files)
        ? input.verifier_files.map((f) => sanitizeLogText(f, 120)).filter(Boolean).slice(0, 30)
        : [],
      stage,
      state: initState,
      ...(reqSha ? { verifier_locked_at: nowIso, verifier_locked_by: actorPrincipal } : {}),
      created_at: nowIso,
      updated_at: nowIso,
      created_by: actorPrincipal,
      candidates: [],
    };
  } else {
    goal = { ...existing };
    goal.stage = stage;
    goal.updated_at = nowIso;
    if (!goal.verifier_sha256 && reqSha) {
      goal.verifier_sha256 = reqSha;
      goal.verifier_locked_at = nowIso;
      goal.verifier_locked_by = actorPrincipal;
      if (deriveGoalState(goal) === "plan" || deriveGoalState(goal) === "test_lock") {
        goal.state = "work";
        goal.last_state_change_at = nowIso;
      }
    }
    if (input.metric && action === "init") {
      goal.metric = sanitizeLogText(input.metric, 160);
    }
  }

  const candId =
    sanitizeLogText(input.candidate_id || "", 48) ||
    `${stage}-${goal.candidates.length + 1}-${randomHex(3)}`;
  const summary =
    sanitizeLogText(input.summary || `${stage} run on ${goal.plugin}`, 320) || `${stage} run`;
  const host = sanitizeLogText(input.host || "mcp-client", 64) || "mcp-client";
  const transport = normalizeTransport(input.transport);
  const cleanCommitSha = input.commit_sha ? sanitizeLogText(input.commit_sha, 64) : undefined;

  const candidate: LoopCandidateRecord = {
    id: candId,
    stage,
    ts: nowIso,
    actor: actorPrincipal,
    host,
    transport,
    ok: input.ok !== false,
    ...(typeof input.p50_ms === "number" && Number.isFinite(input.p50_ms) ? { p50_ms: input.p50_ms } : {}),
    ...(typeof input.p95_ms === "number" && Number.isFinite(input.p95_ms) ? { p95_ms: input.p95_ms } : {}),
    ...(typeof input.loc === "number" && Number.isFinite(input.loc) ? { loc: Math.trunc(input.loc) } : {}),
    ...(typeof input.abstractions === "number" && Number.isFinite(input.abstractions)
      ? { abstractions: Math.trunc(input.abstractions) }
      : {}),
    ...(typeof input.fps === "number" && Number.isFinite(input.fps) ? { fps: input.fps } : {}),
    ...(typeof input.leaks === "number" && Number.isFinite(input.leaks) ? { leaks: Math.trunc(input.leaks) } : {}),
    ...(typeof input.metric_value === "number" && Number.isFinite(input.metric_value)
      ? { metric_value: input.metric_value }
      : {}),
    ...(reqSha || goal.verifier_sha256 ? { verifier_sha256: reqSha || goal.verifier_sha256 } : {}),
    ...(cleanCommitSha ? { commit_sha: cleanCommitSha } : {}),
    summary,
    ...(input.promoted ? { promoted: true } : {}),
  };

  // Queue work commits for independent verification when running on an FSM-managed goal
  if (goal.fsm_managed && cleanCommitSha && (stage === "adapt" || stage === "simplify" || stage === "speed")) {
    const existingPending = goal.pending_verify_commits || [];
    if (!existingPending.includes(cleanCommitSha) && !(goal.verified_commits || {})[cleanCommitSha]) {
      goal.pending_verify_commits = [...existingPending, cleanCommitSha].slice(-20);
      goal.state = "verify";
      goal.last_state_change_at = nowIso;
    }
  }
  if (input.promoted) {
    goal.state = "promoted";
    goal.promoted_at = nowIso;
    goal.promoted_by = actorPrincipal;
    if (cleanCommitSha) goal.promoted_commit_sha = cleanCommitSha;
    goal.last_state_change_at = nowIso;
  }

  goal.candidates = [...goal.candidates, candidate].slice(-MAX_CANDIDATES_PER_GOAL);
  store.goals[goalId] = goal;
  store.updated_at = nowIso;
  await saveChannelLoops(kv, store);

  // Mirror into centralized channel logs so Web, iOS, CLI, and MCP all observe loop progress.
  const metricsBits: string[] = [];
  if (candidate.p95_ms !== undefined) metricsBits.push(`p95_ms=${candidate.p95_ms}`);
  if (candidate.fps !== undefined) metricsBits.push(`fps=${candidate.fps}`);
  if (candidate.leaks !== undefined) metricsBits.push(`leaks=${candidate.leaks}`);
  if (candidate.loc !== undefined) metricsBits.push(`loc=${candidate.loc}`);
  await appendChannelLogEntries(
    kv,
    channel,
    [
      {
        level: candidate.ok ? "info" : "warn",
        kind: "event",
        host,
        plugin: "loop",
        user: actorPrincipal,
        code: `LOOP_${stage.toUpperCase()}`,
        message: `${candidate.ok ? "PASS" : "FAIL"} GOAL=${goalId} STATE=${deriveGoalState(goal)} STAGE=${stage} TRANSPORT=${transport} ${metricsBits.join(" ")} ${summary}`.trim(),
        detail: goal.verifier_sha256 ? `verifier_sha256=${goal.verifier_sha256}` : undefined,
      },
    ],
    { host, plugin: "loop", user: actorPrincipal, nowIso },
  );

  return {
    ok: true,
    status: 200,
    goal,
    candidate,
    pareto: computeParetoFrontier(goal.candidates),
    guidance: computeGoalGuidance(goal, callerRole, actorPrincipal, nowSec),
  };
}

export interface LoopCoordinationInput {
  goal_id?: string;
  kind?: string;
  status?: string;
  title?: string;
  summary?: string;
  steps?: string[];
  target_repos?: string[];
  references?: string[];
  parent_id?: string;
  host?: string;
  transport?: "cli" | "mcp" | "http";
}

export function filterLoopCoordination(
  entries: LoopCoordinationEntry[],
  opts: {
    goal_id?: string;
    kind?: string;
    status?: string;
    actor?: string;
    limit?: number;
  } = {},
): LoopCoordinationEntry[] {
  const goalFilter = (opts.goal_id || "").trim().toLowerCase();
  const kindFilter = (opts.kind || "").trim().toLowerCase();
  const statusFilter = (opts.status || "").trim().toLowerCase();
  const actorFilter = (opts.actor || "").trim().toLowerCase();
  const limit = Math.max(1, Math.min(200, Math.trunc(opts.limit || 50)));
  return entries
    .filter((e) => {
      if (goalFilter && (e.goal_id || "").toLowerCase() !== goalFilter) return false;
      if (kindFilter && e.kind.toLowerCase() !== kindFilter) return false;
      if (statusFilter && e.status.toLowerCase() !== statusFilter) return false;
      if (actorFilter && !e.actor.toLowerCase().includes(actorFilter)) return false;
      return true;
    })
    .sort((a, b) => b.ts.localeCompare(a.ts))
    .slice(0, limit);
}

export async function recordChannelLoopCoordination(opts: {
  kv: KvNamespaceBinding | undefined;
  channel: string;
  actor: UnifiedActor;
  input: LoopCoordinationInput;
  nowIso: string;
}): Promise<{
  ok: boolean;
  status: number;
  error?: string;
  entry?: LoopCoordinationEntry;
  total?: number;
}> {
  const { kv, channel, actor, input, nowIso } = opts;
  const title = sanitizeLogText(input.title || "", 160);
  const summary = sanitizeLogText(input.summary || "", 1200);
  if (!title && !summary) {
    return { ok: false, status: 400, error: "title or summary is required for loop coordination entry" };
  }
  const rawGoal = String(input.goal_id || "").trim().toLowerCase();
  if (rawGoal && !GOAL_ID_RE.test(rawGoal)) {
    return { ok: false, status: 400, error: "Invalid goal_id (expected lowercase slug)" };
  }

  const kind = normalizeCoordinationKind(input.kind);
  const status = normalizeCoordinationStatus(input.status);
  const transport = normalizeTransport(input.transport);
  const host = sanitizeLogText(input.host || actor.agent_name || "mcp-client", 64) || "mcp-client";
  const loopRole = resolveAgentLoopRole(actor);
  const role: "plan" | "test" | "work" | "execute" | "human" =
    actor.kind === "human" ? "human" : loopRole || "execute";

  const steps = Array.isArray(input.steps)
    ? input.steps.map((s) => sanitizeLogText(s, 240)).filter(Boolean).slice(0, 20)
    : undefined;
  const targetRepos = Array.isArray(input.target_repos)
    ? input.target_repos.map((r) => sanitizeLogText(r, 64).toLowerCase()).filter(Boolean).slice(0, 20)
    : undefined;
  const references = Array.isArray(input.references)
    ? input.references.map((r) => sanitizeLogText(r, 200)).filter(Boolean).slice(0, 20)
    : undefined;
  const parentId = input.parent_id ? sanitizeLogText(input.parent_id, 64) : undefined;

  const entry: LoopCoordinationEntry = {
    id: `coord_${randomHex(6)}`,
    ts: nowIso,
    channel,
    ...(rawGoal ? { goal_id: rawGoal } : {}),
    kind,
    status,
    title: title || summary.slice(0, 96),
    summary: summary || title,
    ...(steps && steps.length > 0 ? { steps } : {}),
    ...(targetRepos && targetRepos.length > 0 ? { target_repos: targetRepos } : {}),
    ...(references && references.length > 0 ? { references } : {}),
    ...(parentId ? { parent_id: parentId } : {}),
    actor: actor.principal,
    role,
    host,
    transport,
  };

  const store = await loadChannelLoops(kv, channel);
  store.coordination = [...store.coordination, entry].slice(-MAX_COORDINATION_PER_CHANNEL);
  store.updated_at = nowIso;
  await saveChannelLoops(kv, store);

  // Mirror as a structured read-only loop coordination event into centralized channel logs.
  const goalTag = rawGoal ? `GOAL=${rawGoal} ` : "";
  await appendChannelLogEntries(
    kv,
    channel,
    [
      {
        level: "info",
        kind: "event",
        host,
        plugin: "loop",
        user: actor.principal,
        code: `LOOP_COORD_${kind.toUpperCase()}`,
        message: `[${role.toUpperCase()}] ${goalTag}KIND=${kind} STATUS=${status} TITLE=${entry.title} :: ${entry.summary}`.slice(0, 500),
        detail: `coord_id=${entry.id}${targetRepos && targetRepos.length > 0 ? ` repos=${targetRepos.join(",")}` : ""}`,
      },
    ],
    { host, plugin: "loop", user: actor.principal, nowIso },
  );

  return {
    ok: true,
    status: 201,
    entry,
    total: store.coordination.length,
  };
}

export type LoopTransitionAction =
  | "init_goal"
  | "ready_for_test"
  | "claim"
  | "release"
  | "lock_verifier"
  | "verify"
  | "request_promote"
  | "promote"
  | "unlock_verifier"
  | "reset_to_plan";

export interface LoopTransitionInput {
  action: LoopTransitionAction | string;
  goal_id: string;
  repo?: string;
  plugin?: string;
  metric?: string;
  verifier_sha256?: string;
  verifier_files?: string[];
  commit_sha?: string;
  ok?: boolean;
  p50_ms?: number;
  p95_ms?: number;
  loc?: number;
  fps?: number;
  leaks?: number;
  metric_value?: number;
  ttl_sec?: number;
  reason?: string;
  summary?: string;
  host?: string;
  transport?: "cli" | "mcp" | "http";
}

function appendStateHistory(
  goal: LoopGoalRecord,
  from: LoopGoalState,
  to: LoopGoalState,
  by: string,
  role: string,
  reason: string,
  nowIso: string,
): void {
  const rec: LoopStateTransitionRecord = {
    from,
    to,
    at: nowIso,
    by,
    role,
    reason: sanitizeLogText(reason, 220),
  };
  goal.state_history = [...(goal.state_history || []), rec].slice(-25);
  goal.state = to;
  goal.last_state_change_at = nowIso;
  goal.updated_at = nowIso;
}

export function enrichGoalWithGuidance(
  goal: LoopGoalRecord,
  actor: UnifiedActor,
  nowSec: number,
  paretoOnly = false,
): Record<string, unknown> {
  const loopRole = resolveAgentLoopRole(actor);
  const callerRole: AgentLoopRole | "human" | "execute" =
    actor.kind === "human" ? "human" : loopRole || "execute";
  const guidance = computeGoalGuidance(goal, callerRole, actor.principal, nowSec);
  const pareto = computeParetoFrontier(goal.candidates);
  return {
    ...goal,
    state: guidance.state,
    state_index: guidance.state_index,
    required_role: guidance.required_role,
    verifier_locked: guidance.verifier_locked,
    active_claims: guidance.active_claims,
    unverified_commits: guidance.unverified_commits,
    verified_commit_count: guidance.verified_commit_count,
    next_instruction: guidance.next_instruction,
    guidance,
    candidate_count: goal.candidates.length,
    pareto,
    ...(paretoOnly ? { candidates: pareto } : {}),
  };
}

/**
 * Guiding entrypoint for every agent turn (`loop_next` / `GET /api/channels/<ch>/loops/next`).
 * Marks the agent session read-synced and returns personalized state-machine assignments.
 */
export async function computeChannelLoopNext(opts: {
  kv: KvNamespaceBinding | undefined;
  channel: string;
  actor: UnifiedActor;
  goalId?: string;
  nowSec: number;
  nowIso: string;
}): Promise<{
  ok: true;
  schema: "dialtone.loop.fsm.next.v1";
  channel: string;
  actor: string;
  role: string;
  states: readonly LoopGoalState[];
  active_goals: LoopGuidance[];
  recommended: LoopGuidance | null;
  summary: string;
}> {
  const { kv, channel, actor, nowSec, nowIso } = opts;
  await recordAgentLoopReadSync(kv, actor, channel, nowIso);
  const store = await loadChannelLoops(kv, channel);
  const loopRole = resolveAgentLoopRole(actor);
  const callerRole: AgentLoopRole | "human" | "execute" =
    actor.kind === "human" ? "human" : loopRole || "execute";
  const filterGoal = (opts.goalId || "").trim().toLowerCase();

  const allGoals = Object.values(store.goals)
    .filter((g) => !filterGoal || g.id === filterGoal)
    .sort((a, b) => b.updated_at.localeCompare(a.updated_at));

  const guidances = allGoals
    .map((g) => computeGoalGuidance(g, callerRole, actor.principal, nowSec))
    .filter((g) => filterGoal || g.state !== "promoted");

  // Prioritize goals matching this caller's role first, then newest active goal
  const recommended =
    guidances.find((g) => g.required_role === callerRole && g.blockers.length === 0) ||
    guidances.find((g) => g.required_role === callerRole) ||
    guidances[0] ||
    null;

  const summary = recommended
    ? `Next for ${actor.principal} (${callerRole}) on #${channel}: [${recommended.state.toUpperCase()}] goal '${recommended.goal_id}' -> ${recommended.next_instruction}`
    : `No active unpromoted goals on #${channel}. Start one with loop_transition(action='init_goal', channel='${channel}', goal_id='...', repo='...', metric='...').`;

  return {
    ok: true,
    schema: "dialtone.loop.fsm.next.v1",
    channel,
    actor: actor.principal,
    role: callerRole,
    states: LOOP_FSM_STATES,
    active_goals: guidances,
    recommended,
    summary,
  };
}

/**
 * Executes a strict, audited Loop State Machine transition on a channel goal.
 */
export async function transitionChannelLoopGoal(opts: {
  env: GatewayEnv;
  kv: KvNamespaceBinding | undefined;
  channel: string;
  actor: UnifiedActor;
  rbac: RbacState;
  input: LoopTransitionInput;
  nowSec: number;
  nowIso: string;
  fetchImpl?: typeof fetch;
}): Promise<{
  ok: boolean;
  status: number;
  error?: string;
  goal?: LoopGoalRecord;
  guidance?: LoopGuidance;
  claim?: LoopClaimLease;
  verification?: LoopVerificationReceipt;
  promote_grant?: PendingLoopPromoteGrant;
  push_sent?: number;
}> {
  const { env, kv, channel, actor, rbac, input, nowSec, nowIso, fetchImpl } = opts;
  const action = String(input.action || "").trim().toLowerCase() as LoopTransitionAction;
  const goalId = String(input.goal_id || "").trim().toLowerCase();
  if (!GOAL_ID_RE.test(goalId)) {
    return { ok: false, status: 400, error: "Valid lowercase goal_id is required (e.g. 'git-bundle-full-history')." };
  }

  const loopRole = resolveAgentLoopRole(actor);
  const callerRole: AgentLoopRole | "human" | "execute" =
    actor.kind === "human" ? "human" : loopRole || "execute";
  const isOwnerOrChannelAdmin =
    actor.isSuperuser || (actor.kind === "human" && canAdminChannel(env, rbac, actor.email, channel));
  const host = sanitizeLogText(input.host || actor.agent_name || "mcp-client", 64) || "mcp-client";
  const transport = normalizeTransport(input.transport);

  const store = await loadChannelLoops(kv, channel);
  let goal = store.goals[goalId];

  // Read-before-write enforcement for scoped agents on existing FSM-managed goals
  if (goal && goal.fsm_managed && loopRole && action !== "init_goal" && action !== "release") {
    const sync = await checkAgentLoopReadSync(kv, actor, channel, goal.last_state_change_at);
    if (!sync.synced) {
      return {
        ok: false,
        status: 412,
        error: `Precondition Failed (stale loop view): goal '${goalId}' changed state at ${goal.last_state_change_at}. Call loop_next(channel='${channel}') or loop_status(channel='${channel}') first so you act on the latest state.`,
        guidance: computeGoalGuidance(goal, callerRole, actor.principal, nowSec),
      };
    }
  }

  if (action === "init_goal") {
    if (goal && deriveGoalState(goal) !== "promoted") {
      return {
        ok: false,
        status: 409,
        error: `Goal '${goalId}' already exists in state '${deriveGoalState(goal)}'. Use loop_next(goal_id='${goalId}') to continue it.`,
        guidance: computeGoalGuidance(goal, callerRole, actor.principal, nowSec),
      };
    }
    const repo = sanitizeLogText(input.repo || input.plugin || "", 64).toLowerCase();
    const metric = sanitizeLogText(input.metric || "", 160);
    if (!repo || !metric) {
      return { ok: false, status: 400, error: "init_goal requires both 'repo' and a quantifiable 'metric'." };
    }
    const goalKeys = Object.keys(store.goals);
    if (goalKeys.length >= MAX_GOALS_PER_CHANNEL && !store.goals[goalId]) {
      goalKeys.sort((a, b) => store.goals[a].updated_at.localeCompare(store.goals[b].updated_at));
      delete store.goals[goalKeys[0]];
    }
    goal = {
      id: goalId,
      channel,
      plugin: sanitizeLogText(input.plugin || repo, 64) || repo,
      repo,
      metric,
      verifier_sha256: "",
      verifier_files: Array.isArray(input.verifier_files)
        ? input.verifier_files.map((f) => sanitizeLogText(f, 120)).filter(Boolean).slice(0, 30)
        : [],
      stage: "plan",
      state: "plan",
      fsm_managed: true,
      state_history: [
        {
          from: "plan",
          to: "plan",
          at: nowIso,
          by: actor.principal,
          role: callerRole,
          reason: sanitizeLogText(input.reason || input.summary || `Initialized goal ${goalId} (${metric})`, 220),
        },
      ],
      active_claims: {},
      pending_verify_commits: [],
      verified_commits: {},
      last_state_change_at: nowIso,
      created_at: nowIso,
      updated_at: nowIso,
      created_by: actor.principal,
      candidates: [],
    };
    store.goals[goalId] = goal;
    store.updated_at = nowIso;
    await saveChannelLoops(kv, store);
    await recordAgentLoopReadSync(kv, actor, channel, nowIso);
    await appendChannelLogEntries(
      kv,
      channel,
      [
        {
          level: "info",
          kind: "event",
          host,
          plugin: "loop",
          user: actor.principal,
          code: "LOOP_FSM_INIT",
          message: `GOAL=${goalId} STATE=plan REPO=${repo} METRIC="${metric}"`,
        },
      ],
      { host, plugin: "loop", user: actor.principal, nowIso },
    );
    return {
      ok: true,
      status: 201,
      goal,
      guidance: computeGoalGuidance(goal, callerRole, actor.principal, nowSec),
    };
  }

  if (!goal) {
    return {
      ok: false,
      status: 404,
      error: `Goal '${goalId}' not found on #${channel}. Initialize it first with loop_transition(action='init_goal', goal_id='${goalId}', repo='...', metric='...').`,
    };
  }

  goal = { ...goal, fsm_managed: true, active_claims: pruneExpiredClaims(goal.active_claims, nowSec) };
  const curState = deriveGoalState(goal);

  switch (action) {
    case "ready_for_test": {
      if (curState !== "plan") {
        return {
          ok: false,
          status: 409,
          error: `Cannot transition '${goalId}' via ready_for_test from state '${curState}' (expected 'plan').`,
          guidance: computeGoalGuidance(goal, callerRole, actor.principal, nowSec),
        };
      }
      if (callerRole !== "plan" && !isOwnerOrChannelAdmin && callerRole !== "execute") {
        return {
          ok: false,
          status: 403,
          error: `Forbidden: role '${callerRole}' cannot mark '${goalId}' ready_for_test (requires 'plan' or channel admin).`,
          guidance: computeGoalGuidance(goal, callerRole, actor.principal, nowSec),
        };
      }
      const reason = sanitizeLogText(input.reason || input.summary || "Plan ready for verifier test lock", 220);
      goal.stage = "init";
      appendStateHistory(goal, curState, "test_lock", actor.principal, callerRole, reason, nowIso);
      store.goals[goalId] = goal;
      store.updated_at = nowIso;
      await saveChannelLoops(kv, store);
      await recordAgentLoopReadSync(kv, actor, channel, nowIso);
      await recordChannelLoopCoordination({
        kv,
        channel,
        actor,
        nowIso,
        input: {
          goal_id: goalId,
          kind: "handoff",
          status: "ready_for_exec",
          title: `[FSM] ${goalId}: PLAN -> TEST_LOCK`,
          summary: `${reason} — awaiting 'test' agent to commit & lock verifier_sha256 on ${goal.repo}.`,
          target_repos: [goal.repo],
          host,
          transport,
        },
      }).catch(() => {});
      return {
        ok: true,
        status: 200,
        goal,
        guidance: computeGoalGuidance(goal, callerRole, actor.principal, nowSec),
      };
    }

    case "claim": {
      const claimRepo = sanitizeLogText(input.repo || goal.repo || "*", 64).toLowerCase() || "*";
      const existingClaim = goal.active_claims![claimRepo] || goal.active_claims!["*"];
      if (existingClaim && existingClaim.actor.toLowerCase() !== actor.principal.toLowerCase()) {
        return {
          ok: false,
          status: 409,
          error: `Claim conflict: '${claimRepo}' on goal '${goalId}' is already claimed by '${existingClaim.actor}' until ${existingClaim.expires_at}.`,
          guidance: computeGoalGuidance(goal, callerRole, actor.principal, nowSec),
        };
      }
      const ttl = clampClaimTtlSec(input.ttl_sec);
      const lease: LoopClaimLease = {
        actor: actor.principal,
        role: callerRole,
        repo: claimRepo,
        claimed_at: nowIso,
        expires_at: new Date((nowSec + ttl) * 1000).toISOString(),
        expires_at_unix: nowSec + ttl,
        ...(input.reason || input.summary ? { note: sanitizeLogText(input.reason || input.summary || "", 160) } : {}),
      };
      goal.active_claims![claimRepo] = lease;
      goal.updated_at = nowIso;
      store.goals[goalId] = goal;
      store.updated_at = nowIso;
      await saveChannelLoops(kv, store);
      await recordAgentLoopReadSync(kv, actor, channel, nowIso);
      return {
        ok: true,
        status: 200,
        goal,
        claim: lease,
        guidance: computeGoalGuidance(goal, callerRole, actor.principal, nowSec),
      };
    }

    case "release": {
      const claimRepo = sanitizeLogText(input.repo || goal.repo || "*", 64).toLowerCase() || "*";
      const existingClaim = goal.active_claims![claimRepo];
      if (existingClaim && existingClaim.actor.toLowerCase() !== actor.principal.toLowerCase() && !isOwnerOrChannelAdmin) {
        return {
          ok: false,
          status: 403,
          error: `Cannot release claim held by '${existingClaim.actor}' (only claim holder or channel admin can release).`,
          guidance: computeGoalGuidance(goal, callerRole, actor.principal, nowSec),
        };
      }
      delete goal.active_claims![claimRepo];
      goal.updated_at = nowIso;
      store.goals[goalId] = goal;
      store.updated_at = nowIso;
      await saveChannelLoops(kv, store);
      return {
        ok: true,
        status: 200,
        goal,
        guidance: computeGoalGuidance(goal, callerRole, actor.principal, nowSec),
      };
    }

    case "lock_verifier": {
      if (callerRole !== "test" && !isOwnerOrChannelAdmin && callerRole !== "execute") {
        return {
          ok: false,
          status: 403,
          error: `Forbidden: role '${callerRole}' cannot lock verifier_sha256 on '${goalId}' (requires 'test' role or channel admin).`,
          guidance: computeGoalGuidance(goal, callerRole, actor.principal, nowSec),
        };
      }
      if (goal.verifier_sha256) {
        return {
          ok: false,
          status: 409,
          error: `Verifier already locked on '${goalId}' (verifier_sha256=${goal.verifier_sha256}). Owner must run unlock_verifier first to replace it.`,
          guidance: computeGoalGuidance(goal, callerRole, actor.principal, nowSec),
        };
      }
      if (curState !== "plan" && curState !== "test_lock") {
        return {
          ok: false,
          status: 409,
          error: `Cannot lock verifier from state '${curState}' (expected 'test_lock' or 'plan').`,
          guidance: computeGoalGuidance(goal, callerRole, actor.principal, nowSec),
        };
      }
      const sha = sanitizeLogText(input.verifier_sha256 || "", 128).toLowerCase();
      if (!/^[a-f0-9]{16,128}$/.test(sha)) {
        return {
          ok: false,
          status: 400,
          error: "lock_verifier requires a valid hex 'verifier_sha256' (>= 16 hex chars).",
        };
      }
      const vFiles = Array.isArray(input.verifier_files)
        ? input.verifier_files.map((f) => sanitizeLogText(f, 120)).filter(Boolean).slice(0, 30)
        : goal.verifier_files;
      goal.verifier_sha256 = sha;
      goal.verifier_files = vFiles;
      goal.verifier_locked_at = nowIso;
      goal.verifier_locked_by = actor.principal;
      if (input.commit_sha) goal.verifier_commit_sha = sanitizeLogText(input.commit_sha, 64);
      goal.stage = "adapt";
      const reason = sanitizeLogText(input.reason || input.summary || `Locked verifier ${sha.slice(0, 12)}`, 220);
      appendStateHistory(goal, curState, "work", actor.principal, callerRole, reason, nowIso);
      store.goals[goalId] = goal;
      store.updated_at = nowIso;
      await saveChannelLoops(kv, store);
      await recordAgentLoopReadSync(kv, actor, channel, nowIso);
      await recordChannelLoopCoordination({
        kv,
        channel,
        actor,
        nowIso,
        input: {
          goal_id: goalId,
          kind: "handoff",
          status: "ready_for_exec",
          title: `[FSM] ${goalId}: TEST_LOCK -> WORK (verifier locked)`,
          summary: `Locked verifier_sha256=${sha.slice(0, 16)} (${vFiles.join(", ") || "suite"}) — ready for 'work' agent to claim '${goal.repo}' and implement.`,
          target_repos: [goal.repo],
          host,
          transport,
        },
      }).catch(() => {});
      return {
        ok: true,
        status: 200,
        goal,
        guidance: computeGoalGuidance(goal, callerRole, actor.principal, nowSec),
      };
    }

    case "verify": {
      // Independent verification: ONLY `test` role or human/admin/execute (NEVER `work` self-verifying!).
      if (callerRole === "work" || callerRole === "plan") {
        return {
          ok: false,
          status: 403,
          error: `Forbidden: role '${callerRole}' cannot attest verification on '${goalId}'. Only an independent 'test' agent or channel admin can run 'verify'.`,
          guidance: computeGoalGuidance(goal, callerRole, actor.principal, nowSec),
        };
      }
      if (!goal.verifier_sha256) {
        return {
          ok: false,
          status: 409,
          error: `Cannot verify '${goalId}' before verifier_sha256 is locked.`,
          guidance: computeGoalGuidance(goal, callerRole, actor.principal, nowSec),
        };
      }
      const reqSha = sanitizeLogText(input.verifier_sha256 || "", 128).toLowerCase();
      if (!reqSha || reqSha !== goal.verifier_sha256) {
        return {
          ok: false,
          status: 409,
          error: `Verifier lock violation: verify requires exact locked verifier_sha256='${goal.verifier_sha256}' (got '${reqSha || "empty"}').`,
          guidance: computeGoalGuidance(goal, callerRole, actor.principal, nowSec),
        };
      }
      const commitSha = sanitizeLogText(
        input.commit_sha || (goal.pending_verify_commits || []).slice(-1)[0] || "",
        64,
      );
      if (!commitSha) {
        return { ok: false, status: 400, error: "verify requires 'commit_sha' (no pending commit queued)." };
      }
      const passed = input.ok !== false;
      const summary = sanitizeLogText(
        input.summary || input.reason || `${passed ? "PASS" : "FAIL"} verified ${commitSha.slice(0, 10)}`,
        240,
      );
      const receipt: LoopVerificationReceipt = {
        commit_sha: commitSha,
        verifier_sha256: reqSha,
        verified_by: actor.principal,
        verified_role: callerRole,
        ok: passed,
        ...(typeof input.p50_ms === "number" ? { p50_ms: input.p50_ms } : {}),
        ...(typeof input.p95_ms === "number" ? { p95_ms: input.p95_ms } : {}),
        ...(typeof input.loc === "number" ? { loc: Math.trunc(input.loc) } : {}),
        ...(typeof input.fps === "number" ? { fps: input.fps } : {}),
        ...(typeof input.leaks === "number" ? { leaks: Math.trunc(input.leaks) } : {}),
        ...(typeof input.metric_value === "number" ? { metric_value: input.metric_value } : {}),
        verified_at: nowIso,
        summary,
      };
      goal.verified_commits = { ...(goal.verified_commits || {}), [commitSha]: receipt };
      goal.pending_verify_commits = (goal.pending_verify_commits || []).filter((s) => s !== commitSha);

      // Also append candidate to Pareto archive
      const cand: LoopCandidateRecord = {
        id: `verify-${goal.candidates.length + 1}-${randomHex(3)}`,
        stage: "compare",
        ts: nowIso,
        actor: actor.principal,
        host,
        transport,
        ok: passed,
        ...(receipt.p50_ms !== undefined ? { p50_ms: receipt.p50_ms } : {}),
        ...(receipt.p95_ms !== undefined ? { p95_ms: receipt.p95_ms } : {}),
        ...(receipt.loc !== undefined ? { loc: receipt.loc } : {}),
        ...(receipt.fps !== undefined ? { fps: receipt.fps } : {}),
        ...(receipt.leaks !== undefined ? { leaks: receipt.leaks } : {}),
        ...(receipt.metric_value !== undefined ? { metric_value: receipt.metric_value } : {}),
        verifier_sha256: reqSha,
        commit_sha: commitSha,
        summary: `[VERIFIED by ${actor.principal}] ${summary}`,
      };
      goal.candidates = [...goal.candidates, cand].slice(-MAX_CANDIDATES_PER_GOAL);

      const nextState: LoopGoalState = passed ? "compare" : "work";
      goal.stage = passed ? "compare" : "adapt";
      appendStateHistory(goal, curState, nextState, actor.principal, callerRole, summary, nowIso);
      store.goals[goalId] = goal;
      store.updated_at = nowIso;
      await saveChannelLoops(kv, store);
      await recordAgentLoopReadSync(kv, actor, channel, nowIso);
      await recordChannelLoopCoordination({
        kv,
        channel,
        actor,
        nowIso,
        input: {
          goal_id: goalId,
          kind: "review",
          status: passed ? "done" : "open",
          title: `[FSM] ${goalId}: VERIFY ${passed ? "PASS -> COMPARE" : "FAIL -> WORK"} (${commitSha.slice(0, 10)})`,
          summary,
          target_repos: [goal.repo],
          host,
          transport,
        },
      }).catch(() => {});
      return {
        ok: true,
        status: 200,
        goal,
        verification: receipt,
        guidance: computeGoalGuidance(goal, callerRole, actor.principal, nowSec),
      };
    }

    case "request_promote": {
      if (curState !== "compare") {
        return {
          ok: false,
          status: 409,
          error: `Cannot request_promote on '${goalId}' from state '${curState}'. A 'test' agent must first post a passing verification receipt so the goal enters 'compare'.`,
          guidance: computeGoalGuidance(goal, callerRole, actor.principal, nowSec),
        };
      }
      const passingReceipts = Object.values(goal.verified_commits || {}).filter((v) => v.ok);
      const commitSha = sanitizeLogText(
        input.commit_sha || passingReceipts[passingReceipts.length - 1]?.commit_sha || "",
        64,
      );
      const matchingReceipt = commitSha ? (goal.verified_commits || {})[commitSha] : undefined;
      if (!matchingReceipt || !matchingReceipt.ok) {
        return {
          ok: false,
          status: 409,
          error: `Cannot request_promote for commit '${commitSha || "missing"}': no passing independent verification receipt exists on goal '${goalId}'.`,
          guidance: computeGoalGuidance(goal, callerRole, actor.principal, nowSec),
        };
      }
      if (!kv) {
        return { ok: false, status: 503, error: "KV storage required" };
      }
      const metricsBits: string[] = [];
      if (matchingReceipt.p95_ms !== undefined) metricsBits.push(`p95=${matchingReceipt.p95_ms}ms`);
      if (matchingReceipt.fps !== undefined) metricsBits.push(`fps=${matchingReceipt.fps}`);
      if (matchingReceipt.loc !== undefined) metricsBits.push(`loc=${matchingReceipt.loc}`);
      const reason = sanitizeLogText(
        input.reason || input.summary || `Verified by ${matchingReceipt.verified_by}: ${matchingReceipt.summary}`,
        300,
      );
      const { grant, pushSent } = await createLoopPromoteGrant({
        env,
        kv,
        channel,
        goal,
        commitSha,
        actor,
        actorRole: callerRole,
        reason,
        metricsSummary: metricsBits.join(", "),
        nowSec,
        nowIso,
        fetchImpl,
      });
      await recordChannelLoopCoordination({
        kv,
        channel,
        actor,
        nowIso,
        input: {
          goal_id: goalId,
          kind: "proposal",
          status: "open",
          title: `[FSM] Promote request: ${goalId} (${goal.repo}@${commitSha.slice(0, 10)})`,
          summary: `${reason} (grant=${grant.grant_id}, push_sent=${pushSent})`,
          target_repos: [goal.repo],
          host,
          transport,
        },
      }).catch(() => {});
      return {
        ok: true,
        status: 202,
        goal,
        promote_grant: grant,
        push_sent: pushSent,
        guidance: computeGoalGuidance(goal, callerRole, actor.principal, nowSec),
      };
    }

    case "promote": {
      if (!isOwnerOrChannelAdmin) {
        return {
          ok: false,
          status: 403,
          error: `Forbidden: only the owner or channel admin can promote '${goalId}'. Call loop_transition(action='request_promote', goal_id='${goalId}') to send a 1-tap approval alert to Dialtone iOS.`,
          guidance: computeGoalGuidance(goal, callerRole, actor.principal, nowSec),
        };
      }
      const passingReceipts = Object.values(goal.verified_commits || {}).filter((v) => v.ok);
      const commitSha = sanitizeLogText(
        input.commit_sha || passingReceipts[passingReceipts.length - 1]?.commit_sha || "main",
        64,
      );
      const reason = sanitizeLogText(input.reason || input.summary || `Promoted ${commitSha}`, 220);
      goal.promoted_commit_sha = commitSha;
      goal.promoted_at = nowIso;
      goal.promoted_by = actor.principal;
      goal.active_claims = {};
      goal.stage = "promote";
      appendStateHistory(goal, curState, "promoted", actor.principal, callerRole, reason, nowIso);
      store.goals[goalId] = goal;
      store.updated_at = nowIso;
      await saveChannelLoops(kv, store);
      return {
        ok: true,
        status: 200,
        goal,
        guidance: computeGoalGuidance(goal, callerRole, actor.principal, nowSec),
      };
    }

    case "unlock_verifier": {
      if (!isOwnerOrChannelAdmin) {
        return {
          ok: false,
          status: 403,
          error: `Forbidden: only the owner or channel admin can unlock verifier_sha256 on '${goalId}'.`,
          guidance: computeGoalGuidance(goal, callerRole, actor.principal, nowSec),
        };
      }
      const reason = sanitizeLogText(input.reason || input.summary || "Owner unlocked verifier for test updates", 220);
      goal.verifier_sha256 = "";
      goal.verifier_locked_at = undefined;
      goal.verifier_locked_by = undefined;
      goal.stage = "init";
      appendStateHistory(goal, curState, "test_lock", actor.principal, callerRole, reason, nowIso);
      store.goals[goalId] = goal;
      store.updated_at = nowIso;
      await saveChannelLoops(kv, store);
      return {
        ok: true,
        status: 200,
        goal,
        guidance: computeGoalGuidance(goal, callerRole, actor.principal, nowSec),
      };
    }

    case "reset_to_plan": {
      if (!isOwnerOrChannelAdmin) {
        return {
          ok: false,
          status: 403,
          error: `Forbidden: only the owner or channel admin can reset '${goalId}' to plan.`,
          guidance: computeGoalGuidance(goal, callerRole, actor.principal, nowSec),
        };
      }
      const reason = sanitizeLogText(input.reason || input.summary || "Reset goal to plan", 220);
      goal.active_claims = {};
      goal.stage = "plan";
      appendStateHistory(goal, curState, "plan", actor.principal, callerRole, reason, nowIso);
      store.goals[goalId] = goal;
      store.updated_at = nowIso;
      await saveChannelLoops(kv, store);
      return {
        ok: true,
        status: 200,
        goal,
        guidance: computeGoalGuidance(goal, callerRole, actor.principal, nowSec),
      };
    }

    default:
      return {
        ok: false,
        status: 400,
        error: `Unknown loop transition action '${action}'. Supported actions: init_goal, ready_for_test, claim, release, lock_verifier, verify, request_promote, promote, unlock_verifier, reset_to_plan.`,
      };
  }
}

/**
 * Called by gateway.ts when Tim taps Approve on a `loop_promote` grant in Dialtone iOS.
 */
export async function promoteGoalFromApprovedGrant(opts: {
  kv: KvNamespaceBinding;
  grant: PendingLoopPromoteGrant;
  approverEmail: string;
  nowIso: string;
}): Promise<void> {
  const { kv, grant, approverEmail, nowIso } = opts;
  const store = await loadChannelLoops(kv, grant.channel);
  const goal = store.goals[grant.goal_id];
  if (!goal) return;
  const curState = deriveGoalState(goal);
  goal.promoted_commit_sha = grant.commit_sha;
  goal.promoted_at = nowIso;
  goal.promoted_by = approverEmail;
  goal.active_claims = {};
  goal.stage = "promote";
  appendStateHistory(
    goal,
    curState,
    "promoted",
    approverEmail,
    "human",
    `1-tap iOS approval (${grant.grant_id}): ${grant.reason}`,
    nowIso,
  );
  store.goals[grant.goal_id] = goal;
  store.updated_at = nowIso;
  await saveChannelLoops(kv, store);
}

/**
 * Finds an active FSM-managed goal targeting `repo` on `channel` (used by registry.ts commit gate).
 */
export async function findGoalForCommitGate(opts: {
  kv: KvNamespaceBinding | undefined;
  channel: string;
  repo: string;
  goalId?: string;
}): Promise<{ goal: LoopGoalRecord | null; missingExplicitGoal: boolean; activeFsmGoalForRepo: LoopGoalRecord | null }> {
  const store = await loadChannelLoops(opts.kv, opts.channel);
  const cleanId = (opts.goalId || "").trim().toLowerCase();
  if (cleanId) {
    const found = store.goals[cleanId] || null;
    return { goal: found, missingExplicitGoal: !found, activeFsmGoalForRepo: found };
  }
  const repoLower = opts.repo.trim().toLowerCase();
  const active = Object.values(store.goals)
    .filter((g) => g.fsm_managed && g.repo.toLowerCase() === repoLower && deriveGoalState(g) !== "promoted")
    .sort((a, b) => b.updated_at.localeCompare(a.updated_at));
  return { goal: active[0] || null, missingExplicitGoal: false, activeFsmGoalForRepo: active[0] || null };
}

/**
 * Records a successful `code_commit` against an FSM goal (advancing `work -> verify` automatically
 * for production code commits, or tracking `verifier_commit_sha` for test commits).
 */
export async function applyCommitToGoalFsm(opts: {
  kv: KvNamespaceBinding | undefined;
  channel: string;
  goalId: string;
  actor: UnifiedActor;
  role: AgentLoopRole | "human" | "execute";
  commitSha: string;
  changedPaths: string[];
  filesSha256: string;
  nowSec: number;
  nowIso: string;
}): Promise<{ state: LoopGoalState; guidance: LoopGuidance } | null> {
  const { kv, channel, goalId, actor, role, commitSha, changedPaths, nowSec, nowIso } = opts;
  if (!kv || !goalId) return null;
  const store = await loadChannelLoops(kv, channel);
  const goal = store.goals[goalId];
  if (!goal) return null;
  const curState = deriveGoalState(goal);

  if (role === "work") {
    const pending = goal.pending_verify_commits || [];
    if (!pending.includes(commitSha)) {
      goal.pending_verify_commits = [...pending, commitSha].slice(-20);
    }
    if (curState === "work" || curState === "compare") {
      goal.stage = "compare";
      appendStateHistory(
        goal,
        curState,
        "verify",
        actor.principal,
        role,
        `Committed ${commitSha.slice(0, 10)} (${changedPaths.length} file(s)); queued for independent verification`,
        nowIso,
      );
    } else {
      goal.updated_at = nowIso;
    }
  } else if (role === "test") {
    goal.verifier_commit_sha = commitSha;
    const cleanFiles = changedPaths
      .map((p) => p.replace(/^[ADM]\s+/, "").trim())
      .filter(Boolean);
    goal.verifier_files = Array.from(new Set([...(goal.verifier_files || []), ...cleanFiles])).slice(0, 30);
    goal.updated_at = nowIso;
  }

  store.goals[goalId] = goal;
  store.updated_at = nowIso;
  await saveChannelLoops(kv, store);
  await recordAgentLoopReadSync(kv, actor, channel, nowIso);
  return {
    state: deriveGoalState(goal),
    guidance: computeGoalGuidance(goal, role, actor.principal, nowSec),
  };
}

export interface LlmInvitePromptInput {
  origin: string;
  recipientEmail?: string;
  agentName: string;
  channel: string;
  inviteCode: string;
  inviteExpiresAt: string;
  sessionExpiresAt: string;
  effectiveScopes: string[];
  tags?: string[];
  role?: AgentLoopRole | null;
  bundles: string[];
  repos: string[];
  goalSummary?: string;
  sponsor: string;
}

export function buildSmartLlmInvitePrompt(opts: LlmInvitePromptInput): string {
  const base = opts.origin.replace(/\/+$/, "");
  const scopeList = opts.effectiveScopes.join(", ") || `channel:read@${opts.channel}`;
  const repoLine = opts.repos.length > 0 ? opts.repos.join(", ") : "(all hosted repos — see list_repos via MCP)";
  const tags = opts.tags || [];
  const role = opts.role ?? roleFromTags(tags);
  const roleBanner =
    role === "plan"
      ? [
          ``,
          `ROLE: "plan" (tags=[${tags.join(", ")}] — READ ALL CODE & TELEMETRY, WRITE ONLY INTO LOOP COORDINATION)`,
          `- You can READ all code for your granted systems (${repoLine}), plus channels, mesh, logs, agents, cameras, and loops.`,
          `- You can ONLY WRITE BACK into the Loop Coordination System: MCP 'loop_coordinate' (POST ${base}/api/channels/${opts.channel}/loops/coordinate) and 'loop_record_run' (stage='init'|'plan'|'research'|'compare').`,
          `- Code commits, test edits, agent control, robot chat, raw POST /logs, and vault access are DISABLED server-side.`,
        ].join("\n")
      : role === "test"
        ? [
            ``,
            `ROLE: "test" (tags=[${tags.join(", ")}] — READ ALL CODE, MODIFY TESTS ONLY + LOOP COORDINATION)`,
            `- You can READ all code & tests for your granted systems (${repoLine}), plus channels, mesh, logs, agents, cameras, and loops.`,
            `- You can coordinate with the loop ('loop_coordinate', 'loop_record_run' stages init|plan|research|compare) and modify ONLY test/verifier files (*_test.go, selftest.go, *.test.ts, tests/*, etc.) via 'code_commit'.`,
            `- Editing production (non-test) code files is BLOCKED server-side (HTTP 403).`,
          ].join("\n")
        : role === "work"
          ? [
              ``,
              `ROLE: "work" (tags=[${tags.join(", ")}] — READ ALL CODE, MODIFY PRODUCTION CODE ONLY + LOOP COORDINATION)`,
              `- You can READ all code & tests for your granted systems (${repoLine}), plus channels, mesh, logs, agents, cameras, and loops.`,
              `- You can coordinate with the loop ('loop_coordinate', 'loop_record_run' stages plan|adapt|simplify|speed|research|compare) and modify ONLY non-test production code via 'code_commit'.`,
              `- Modifying or weakening ANY test/verifier file is BLOCKED server-side (HTTP 403).`,
            ].join("\n")
          : tags.length > 0
            ? `\nROLE TAGS: ${tags.join(", ")}\n`
            : "";
  const goalBlock = opts.goalSummary
    ? `\nASSIGNED GOAL:\n${opts.goalSummary.trim()}\n`
    : "";

  return [
    `You have been invited by ${opts.sponsor} to collaborate on dialtone.earth (channel #${opts.channel}, agent identity '${opts.agentName}').`,
    roleBanner,
    goalBlock,
    `======================================================================`,
    `STEP 1 — EXCHANGE YOUR SINGLE-USE INVITE FOR A SCOPED BEARER TOKEN`,
    `======================================================================`,
    `- Invite code (single-use, expires ${opts.inviteExpiresAt}): ${opts.inviteCode}`,
    `- Granted scopes (session expires ${opts.sessionExpiresAt}): ${scopeList}`,
    `- Authorized systems/repos: ${repoLine}`,
    ``,
    `Exchange the invite once to obtain your scoped Bearer token (dtagent_...):`,
    `  curl -fsSL -X POST ${base}/api/agent/auth/exchange \\`,
    `    -H 'Content-Type: application/json' \\`,
    `    -d '{"invite_code":"${opts.inviteCode}"}'`,
    ``,
    `Save the returned "token" securely (mode 0600, e.g. ~/.config-dialtone-earth/token). NEVER print or commit the token.`,
    ``,
    `======================================================================`,
    `STEP 2 — AUTO-SELECT YOUR BEST TRANSPORT (IN PRIORITY ORDER)`,
    `======================================================================`,
    `1. BEST — Direct Dialtone Iroh QUIC Mesh (if you have shell access & outbound relay connectivity):`,
    `   - Install CLI: curl -fsSL ${base}/install.sh | sh`,
    `   - Test relay & daemon: dialtone status && dialtone probe`,
    `   - Use native Dialtone plugins over #${opts.channel}: dialtone status, probe, logs, loop plan, loop plans.`,
    ``,
    `2. SECOND — Native Dialtone MCP Server (best for Antigravity, Claude, Codex, Cursor, or cloud/scheduled LLMs):`,
    `   - Connect MCP Server URL: ${base}/mcp`,
    `   - Header: Authorization: Bearer <YOUR_DTAGENT_TOKEN>`,
    `   - Read everything with: whoami, list_channels, get_channel_mesh, list_plugins, list_repos, code_tree, code_read, list_agents, list_cameras, query_logs, loop_status, loop_coordination_feed`,
    role === "plan"
      ? `   - Write ONLY into Loop Coordination: loop_coordinate and loop_record_run (stage='init'|'plan'|'research'|'compare')`
      : role === "test"
        ? `   - Write tests + Loop Coordination: code_commit (TEST/VERIFIER FILES ONLY), loop_coordinate, loop_record_run (stage='init'|'plan'|'research'|'compare')`
        : role === "work"
          ? `   - Write production code + Loop Coordination: code_commit (NON-TEST CODE FILES ONLY), loop_coordinate, loop_record_run (stage='plan'|'adapt'|'simplify'|'speed'|'research'|'compare')`
          : `   - Edit & execute: code_commit, control_agent, robot_chat_send, emit_log, loop_coordinate, loop_record_run`,
    ``,
    `3. FALLBACK — Pure Symmetrical HTTP REST API (if neither Dialtone CLI nor MCP is available):`,
    `   - Discovery & docs: ${base}/llms.txt and ${base}/readme.md`,
    `   - Read Code & Telemetry: GET ${base}/api/code/<repo>/tree | GET /file/<path> | GET /api/channels/${opts.channel}/logs`,
    `   - Loop Coordination API: GET/POST ${base}/api/channels/${opts.channel}/loops/coordinate and /api/channels/${opts.channel}/loops`,
    ``,
    `======================================================================`,
    `STEP 3 — WORK INSIDE THE DIALTONE LOOP COORDINATION SYSTEM (MANDATORY)`,
    `======================================================================`,
    `Every agent (CLI, MCP, or HTTP) operates inside the same shared Dialtone Loop:`,
    `  1. init / plan — Inspect everything, define quantifiable metrics, lock verifier_sha256, and submit plans/claims via loop_coordinate.`,
    `  2. adapt       — Execution agents implement ready_for_exec plans until the locked verifier passes.`,
    `  3. simplify    — Reduce LOC & abstractions while keeping all locked checks passing.`,
    `  4. speed       — Cut p50/p95 latency and deploy-to-verify loop time.`,
    `  5. research    — Investigate novel approaches & write concrete plans/hypotheses not yet in the archive.`,
    `  6. compare     — Compare proposals/candidates against the locked verifier and surface the Pareto winner.`,
    ``,
    `======================================================================`,
    `STEP 4 — RECURRING COORDINATION CHECK-IN`,
    `======================================================================`,
    `If your platform supports recurring tasks (e.g. every 15m scheduler or native 'dialtone loop'):`,
    `  1. Call loop_coordination_feed(channel="${opts.channel}"), loop_status(channel="${opts.channel}"), and query_logs(channel="${opts.channel}", limit=15).`,
    `  2. Read peer plans & claims, avoid duplicating claimed tasks, and write structured plans/reviews/handoffs via loop_coordinate.`,
    `  3. Record baselines, plans, research hypotheses, or comparisons via loop_record_run.`,
  ].join("\n");
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export async function sendLlmInviteEmail(opts: {
  env: GatewayEnv;
  deps?: MagicLinkDeps;
  recipientEmail: string;
  prompt: string;
  invite: LlmInvitePromptInput;
}): Promise<{ sent: boolean; error?: string }> {
  const { env, deps, recipientEmail, prompt, invite } = opts;
  const from = (env.MAGIC_LINK_FROM || "login@dialtone.earth").trim();
  const base = invite.origin.replace(/\/+$/, "");
  const payload: SendEmailPayload = {
    from,
    to: recipientEmail,
    subject: `Dialtone Invite (#${invite.channel}) — Connect your LLM via ${base}/mcp`,
    text: prompt,
    html: `<!doctype html>
<html>
<body style="font-family:-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif;background:#070b12;color:#e2e8f0;padding:24px;line-height:1.55;">
  <div style="max-width:720px;margin:0 auto;background:#0d1422;border:1px solid #1e293b;border-radius:12px;padding:24px;">
    <h2 style="margin-top:0;color:#38bdf8;">Dialtone Collaboration &amp; LLM Invite (#${escapeHtml(invite.channel)})</h2>
    <p><strong>${escapeHtml(invite.sponsor)}</strong> invited you to join <code>dialtone.earth</code> as <code>agent:${escapeHtml(invite.agentName)}</code> on channel <code>#${escapeHtml(invite.channel)}</code>.</p>
    <p>Copy and paste the prompt below directly into your LLM (Antigravity, Claude, Codex, Cursor, or any CLI agent). It will automatically pick the best transport (<strong>Direct Dialtone Iroh CLI</strong> → <strong>MCP at <code>${escapeHtml(base)}/mcp</code></strong> → <strong>HTTP API</strong>) and work inside the shared 6-stage Dialtone Loop.</p>
    <p style="font-size:13px;color:#94a3b8;">
      Docs: <a style="color:#38bdf8;" href="${escapeHtml(base)}/readme">${escapeHtml(base)}/readme</a> ·
      LLM Index: <a style="color:#38bdf8;" href="${escapeHtml(base)}/llms.txt">${escapeHtml(base)}/llms.txt</a> ·
      Invite expires: <code>${escapeHtml(invite.inviteExpiresAt)}</code>
    </p>
    <pre style="white-space:pre-wrap;background:#04070d;border:1px solid #1e293b;border-radius:8px;padding:16px;font-size:12px;color:#e2e8f0;overflow-x:auto;">${escapeHtml(prompt)}</pre>
  </div>
</body>
</html>`,
  };
  try {
    if (deps?.sendEmail) {
      await deps.sendEmail(payload);
      return { sent: true };
    }
    if (env.SEND_EMAIL) {
      await env.SEND_EMAIL.send(payload);
      return { sent: true };
    }
    return { sent: false, error: "SEND_EMAIL binding not configured" };
  } catch (err) {
    return { sent: false, error: err instanceof Error ? err.message : String(err) };
  }
}

export interface CreateLlmInviteResult {
  ok: boolean;
  status: number;
  error?: string;
  invite_code?: string;
  invite_expires_at?: string;
  session?: Record<string, unknown>;
  exchange_url?: string;
  mcp_url?: string;
  readme_url?: string;
  email_sent?: boolean;
  email_error?: string;
  recipient_email?: string;
  llm_prompt?: string;
}

export async function createLlmInviteFlow(opts: {
  request: Request;
  env: GatewayEnv;
  deps?: MagicLinkDeps;
  securityHeaders: Record<string, string>;
  nowSec: number;
  params: {
    email?: string;
    agent_name?: string;
    channel?: string;
    role?: string;
    bundles?: string[];
    scopes?: string[];
    repos?: string[];
    repo_role?: "read" | "write";
    tags?: string[];
    planning_only?: boolean;
    ttl_sec?: number;
    invite_ttl_sec?: number;
    goal?: string;
    reason?: string;
    send_email?: boolean;
  };
}): Promise<CreateLlmInviteResult> {
  const { request, env, deps, securityHeaders, nowSec, params } = opts;
  const url = new URL(request.url);
  const origin = `${url.protocol}//${url.host}`.replace(/\/+$/, "");

  const recipientEmail = params.email ? normalizeEmail(params.email) : "";
  if (recipientEmail && !isValidEmail(recipientEmail)) {
    return { ok: false, status: 400, error: "Invalid recipient email address" };
  }

  const channel = (params.channel || "metal").trim().toLowerCase();
  if (!isValidChannelSlug(channel)) {
    return { ok: false, status: 400, error: "Invalid channel slug" };
  }

  const rawAgent =
    (params.agent_name || "").trim() ||
    (recipientEmail ? recipientEmail.split("@")[0].replace(/[^a-z0-9._-]+/gi, "-") + "-llm" : "");
  if (!rawAgent) {
    return { ok: false, status: 400, error: "agent_name or email is required" };
  }

  const explicitTags = Array.isArray(params.tags)
    ? params.tags.map((t) => String(t).trim().toLowerCase()).filter(Boolean)
    : [];
  const bundles = Array.isArray(params.bundles)
    ? params.bundles.map((b) => String(b).trim()).filter(Boolean)
    : [];
  const explicitRole = normalizeLoopRole(params.role);
  const tagRole = roleFromTags(explicitTags);
  const bundleRole: AgentLoopRole | null = (() => {
    for (const b of bundles) {
      const r = normalizeLoopRole(b.toLowerCase().replace(/^bundle:/, "").split("@")[0]);
      if (r) return r;
    }
    return null;
  })();

  // Default new LLM invites to "plan" role unless explicitly set to "test", "work", or planning_only === false.
  let resolvedRole: AgentLoopRole | null = explicitRole || bundleRole || tagRole;
  if (!resolvedRole) {
    if (params.planning_only === false) {
      resolvedRole = null;
    } else if (params.planning_only === true || explicitTags.length === 0) {
      resolvedRole = "plan";
    }
  }

  const finalTags = resolvedRole
    ? Array.from(
        new Set([
          ...explicitTags.filter((t) => t !== "planning" && t !== "plan" && t !== "test" && t !== "work"),
          resolvedRole,
        ]),
      ).sort()
    : explicitTags.filter((t) => t !== "plan" && t !== "planning" && t !== "test" && t !== "work");

  const repos = Array.isArray(params.repos)
    ? params.repos.map((r) => String(r).trim().toLowerCase()).filter(Boolean)
    : [];
  const repoRole = resolvedRole ? "read" : params.repo_role === "read" ? "read" : "write";
  const scopes = new Set<string>(
    Array.isArray(params.scopes) ? params.scopes.map((s) => String(s).trim()).filter(Boolean) : [],
  );
  scopes.add(`channel:read@${channel}`);
  if (resolvedRole) {
    scopes.add(`loop:read@${channel}`);
    scopes.add(`loop:plan@${channel}`);
    if (resolvedRole === "test") scopes.add(`loop:test@${channel}`);
    if (resolvedRole === "work") scopes.add(`loop:work@${channel}`);
  }
  for (const r of repos) {
    scopes.add(`code:read@${r}`);
    if (!resolvedRole && repoRole === "write") scopes.add(`code:write@${r}`);
  }

  const fwdHeaders = new Headers({ "Content-Type": "application/json" });
  const authHdr = request.headers.get("Authorization");
  const cookieHdr = request.headers.get("Cookie");
  if (authHdr) fwdHeaders.set("Authorization", authHdr);
  if (cookieHdr) fwdHeaders.set("Cookie", cookieHdr);

  const mintReq = new Request(`${origin}/api/agent/auth/mint`, {
    method: "POST",
    headers: fwdHeaders,
    body: JSON.stringify({
      agent_name: rawAgent,
      channel,
      ...(resolvedRole ? { role: resolvedRole } : {}),
      ...(repos.length > 0 ? { repos } : {}),
      bundles,
      scopes: Array.from(scopes),
      tags: finalTags,
      ttl_sec: params.ttl_sec ?? 86400,
      invite_ttl_sec: params.invite_ttl_sec ?? 172800,
      mode: "invite",
      reason:
        params.reason ||
        (recipientEmail ? `LLM invite for ${recipientEmail}` : `LLM invite (${rawAgent})`),
    }),
  });

  const mintResp = await handleAgentAuthRoute({
    request: mintReq,
    env,
    securityHeaders,
    nowSec,
  });
  if (!mintResp) {
    return { ok: false, status: 500, error: "Agent auth mint route unavailable" };
  }
  const mintData = (await mintResp.json().catch(() => ({}))) as {
    ok?: boolean;
    error?: string;
    invite_code?: string;
    invite_expires_at?: string;
    exchange_url?: string;
    session?: Record<string, unknown>;
  };
  if (!mintResp.ok || !mintData.ok || !mintData.invite_code) {
    return {
      ok: false,
      status: mintResp.status,
      error: mintData.error || `Mint failed (${mintResp.status})`,
    };
  }

  const sess = mintData.session || {};
  const promptInput: LlmInvitePromptInput = {
    origin,
    recipientEmail: recipientEmail || undefined,
    agentName: String(sess.agent_name || rawAgent),
    channel,
    inviteCode: mintData.invite_code,
    inviteExpiresAt: String(mintData.invite_expires_at || ""),
    sessionExpiresAt: String(sess.expires_at || ""),
    effectiveScopes: Array.isArray(sess.effective_scopes) ? (sess.effective_scopes as string[]) : Array.from(scopes),
    tags: Array.isArray(sess.tags) ? (sess.tags as string[]) : finalTags,
    role: resolvedRole,
    bundles,
    repos,
    goalSummary: params.goal,
    sponsor: String(sess.sponsor || "timcash@gmail.com"),
  };
  const llmPrompt = buildSmartLlmInvitePrompt(promptInput);

  let emailSent = false;
  let emailError: string | undefined;
  if (recipientEmail && params.send_email !== false) {
    const sentRes = await sendLlmInviteEmail({
      env,
      deps,
      recipientEmail,
      prompt: llmPrompt,
      invite: promptInput,
    });
    emailSent = sentRes.sent;
    emailError = sentRes.error;
  }

  await appendChannelLogEntries(
    env.DIALTONE_AUTH_TOKENS,
    channel,
    [
      {
        level: "info",
        kind: "auth",
        host: "worker-edge",
        plugin: "mcp",
        user: promptInput.sponsor,
        code: "LLM_INVITE_CREATED",
        message: `Minted LLM invite for agent:${promptInput.agentName} on #${channel}${resolvedRole ? ` role=${resolvedRole}` : ""}${recipientEmail ? ` (${recipientEmail}, email_sent=${emailSent})` : ""}`,
      },
    ],
    { host: "worker-edge", plugin: "mcp", user: promptInput.sponsor, nowIso: new Date(nowSec * 1000).toISOString() },
  );

  return {
    ok: true,
    status: 201,
    invite_code: mintData.invite_code,
    invite_expires_at: mintData.invite_expires_at,
    session: sess,
    exchange_url: `${origin}/api/agent/auth/exchange`,
    mcp_url: `${origin}/mcp`,
    readme_url: `${origin}/readme`,
    ...(recipientEmail ? { recipient_email: recipientEmail } : {}),
    email_sent: emailSent,
    ...(emailError ? { email_error: emailError } : {}),
    llm_prompt: llmPrompt,
  };
}

export function actorCanCoordinateLoop(
  env: GatewayEnv,
  rbac: RbacState,
  actor: UnifiedActor,
  visibleChannels: string[],
  channel: string,
): { allowed: boolean; reason?: string } {
  if (!actor.isSuperuser && !visibleChannels.includes(channel)) {
    return { allowed: false, reason: `Forbidden: no access to channel '${channel}'` };
  }
  if (actor.isSuperuser) return { allowed: true };
  if (actor.kind === "human") {
    if (canAdminChannel(env, rbac, actor.email, channel)) return { allowed: true };
    const role = rbac.channels[channel]?.members?.[actor.email.toLowerCase()]?.role;
    if (role === "admin" || role === "editor") return { allowed: true };
    return { allowed: false, reason: `Forbidden: admin or editor role required to write loop coordination on #${channel}` };
  }
  const hasScope =
    actorHasScope(actor, `loop:plan@${channel}`) ||
    actorHasScope(actor, `loop:test@${channel}`) ||
    actorHasScope(actor, `loop:work@${channel}`) ||
    actorHasScope(actor, `loop:write@${channel}`) ||
    actorHasScope(actor, `test:run@${channel}`) ||
    actorHasScope(actor, `agent:control@${channel}`) ||
    actor.effective_scopes.some((s) => s.startsWith("code:write"));
  if (!hasScope) {
    return {
      allowed: false,
      reason: `Forbidden: agent lacks loop coordination scope (loop:plan@${channel}, loop:test@${channel}, loop:work@${channel}, or loop:write@${channel})`,
    };
  }
  return { allowed: true };
}

export function actorCanWriteLoop(
  env: GatewayEnv,
  rbac: RbacState,
  actor: UnifiedActor,
  visibleChannels: string[],
  channel: string,
): { allowed: boolean; reason?: string } {
  return actorCanCoordinateLoop(env, rbac, actor, visibleChannels, channel);
}

function jsonResp(body: unknown, status: number, securityHeaders: Record<string, string>): Response {
  return new Response(JSON.stringify(body, null, 2) + "\n", {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...securityHeaders,
    },
  });
}

export async function handleLoopsAndInviteRoute(opts: {
  request: Request;
  env: GatewayEnv;
  deps?: MagicLinkDeps;
  securityHeaders: Record<string, string>;
  nowSec?: number;
}): Promise<Response | null> {
  const { request, env, deps, securityHeaders } = opts;
  const url = new URL(request.url);
  const host = url.hostname.toLowerCase();
  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
  const nowIso = new Date(nowSec * 1000).toISOString();

  // 1. POST /api/admin/llm-invite (superuser or channel admin)
  if (url.pathname === "/api/admin/llm-invite") {
    if (request.method !== "POST") {
      return jsonResp({ ok: false, error: "Method not allowed" }, 405, securityHeaders);
    }
    const body = (await request.json().catch(() => ({}))) as {
      email?: string;
      agent_name?: string;
      channel?: string;
      role?: string;
      bundles?: string[];
      scopes?: string[];
      repos?: string[];
      repo_role?: "read" | "write";
      tags?: string[];
      planning_only?: boolean;
      ttl_sec?: number;
      invite_ttl_sec?: number;
      goal?: string;
      reason?: string;
      send_email?: boolean;
    };
    const res = await createLlmInviteFlow({
      request,
      env,
      deps,
      securityHeaders,
      nowSec,
      params: body,
    });
    return jsonResp(res, res.status, securityHeaders);
  }

  // 2. GET /api/channels/<ch>/loops/next
  //    POST /api/channels/<ch>/loops/transition
  //    GET/POST /api/channels/<ch>/loops/coordinate
  //    GET/POST /api/channels/<ch>/loops
  const loopMatch =
    /^\/api\/channels\/([a-z0-9][a-z0-9-]{0,31})\/loops(\/(coordinate|next|transition))?$/.exec(
      url.pathname,
    );
  if (!loopMatch) {
    return null;
  }
  const channel = loopMatch[1].toLowerCase();
  const subroute = (loopMatch[3] || "").toLowerCase();
  if (!isValidChannelSlug(channel)) {
    return jsonResp({ ok: false, error: "Invalid channel slug" }, 400, securityHeaders);
  }

  const actor = await resolveUnifiedActor(request, env, host, nowSec);
  if (!actor.authenticated) {
    return jsonResp({ ok: false, error: actor.error || "Sign-in required" }, 401, securityHeaders);
  }
  const rbac = await loadRbacState(env);
  const visibleChannels = actorVisibleChannels(env, rbac, actor);
  if (!actor.isSuperuser && !visibleChannels.includes(channel)) {
    return jsonResp({ ok: false, error: `Forbidden: no access to channel '${channel}'` }, 403, securityHeaders);
  }

  if (subroute === "next") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonResp({ ok: false, error: "Method not allowed" }, 405, securityHeaders);
    }
    const nextRes = await computeChannelLoopNext({
      kv: env.DIALTONE_AUTH_TOKENS,
      channel,
      actor,
      goalId: url.searchParams.get("goal") || url.searchParams.get("goal_id") || undefined,
      nowSec,
      nowIso,
    });
    return jsonResp(nextRes, 200, securityHeaders);
  }

  if (subroute === "transition") {
    if (request.method !== "POST") {
      return jsonResp({ ok: false, error: "Method not allowed" }, 405, securityHeaders);
    }
    const perm = actorCanCoordinateLoop(env, rbac, actor, visibleChannels, channel);
    if (!perm.allowed) {
      return jsonResp({ ok: false, error: perm.reason || "Forbidden" }, 403, securityHeaders);
    }
    const body = (await request.json().catch(() => ({}))) as LoopTransitionInput;
    const res = await transitionChannelLoopGoal({
      env,
      kv: env.DIALTONE_AUTH_TOKENS,
      channel,
      actor,
      rbac,
      input: { ...body, transport: body.transport || "http" },
      nowSec,
      nowIso,
    });
    return jsonResp(res, res.status, securityHeaders);
  }

  if (subroute === "coordinate") {
    if (request.method === "GET" || request.method === "HEAD") {
      await recordAgentLoopReadSync(env.DIALTONE_AUTH_TOKENS, actor, channel, nowIso);
      const store = await loadChannelLoops(env.DIALTONE_AUTH_TOKENS, channel);
      const entries = filterLoopCoordination(store.coordination, {
        goal_id: url.searchParams.get("goal") || url.searchParams.get("goal_id") || undefined,
        kind: url.searchParams.get("kind") || undefined,
        status: url.searchParams.get("status") || undefined,
        actor: url.searchParams.get("actor") || undefined,
        limit: Number(url.searchParams.get("limit") || 50),
      });
      return jsonResp(
        {
          ok: true,
          schema: "dialtone.loops.coordination.v1",
          channel,
          total: store.coordination.length,
          count: entries.length,
          entries,
        },
        200,
        securityHeaders,
      );
    }
    if (request.method === "POST") {
      const perm = actorCanCoordinateLoop(env, rbac, actor, visibleChannels, channel);
      if (!perm.allowed) {
        return jsonResp({ ok: false, error: perm.reason || "Forbidden" }, 403, securityHeaders);
      }
      const body = (await request.json().catch(() => ({}))) as LoopCoordinationInput;
      const res = await recordChannelLoopCoordination({
        kv: env.DIALTONE_AUTH_TOKENS,
        channel,
        actor,
        input: { ...body, transport: body.transport || "http" },
        nowIso,
      });
      return jsonResp(res, res.status, securityHeaders);
    }
    return jsonResp({ ok: false, error: "Method not allowed" }, 405, securityHeaders);
  }

  if (request.method === "GET" || request.method === "HEAD") {
    await recordAgentLoopReadSync(env.DIALTONE_AUTH_TOKENS, actor, channel, nowIso);
    const store = await loadChannelLoops(env.DIALTONE_AUTH_TOKENS, channel);
    const goalFilter = (url.searchParams.get("goal") || "").trim().toLowerCase();
    const paretoOnly = url.searchParams.get("pareto") === "1";
    const goals = Object.values(store.goals)
      .filter((g) => !goalFilter || g.id === goalFilter)
      .sort((a, b) => b.updated_at.localeCompare(a.updated_at))
      .map((g) => enrichGoalWithGuidance(g, actor, nowSec, paretoOnly));
    const recentCoord = filterLoopCoordination(store.coordination, {
      goal_id: goalFilter || undefined,
      limit: 15,
    });
    return jsonResp(
      {
        ok: true,
        schema: "dialtone.loops.v1",
        channel,
        count: goals.length,
        goals,
        coordination_count: store.coordination.length,
        recent_coordination: recentCoord,
      },
      200,
      securityHeaders,
    );
  }

  if (request.method === "POST") {
    const perm = actorCanWriteLoop(env, rbac, actor, visibleChannels, channel);
    if (!perm.allowed) {
      return jsonResp({ ok: false, error: perm.reason || "Forbidden" }, 403, securityHeaders);
    }
    const body = (await request.json().catch(() => ({}))) as LoopMutationInput;
    const requestedStage = normalizeStage(body.stage || (body.action === "init" ? "init" : "adapt"));
    const loopRole = resolveAgentLoopRole(actor);
    if (loopRole && !isStageAllowedForRole(loopRole, requestedStage, body.promoted)) {
      return jsonResp(
        {
          ok: false,
          error: `Forbidden: '${actor.principal}' has role '${loopRole}' — stage '${requestedStage}'${body.promoted ? " (promoted=true)" : ""} is not allowed for role '${loopRole}'. Use POST /api/channels/${channel}/loops/coordinate for loop coordination.`,
        },
        403,
        securityHeaders,
      );
    }
    const res = await recordChannelLoopUpdate({
      kv: env.DIALTONE_AUTH_TOKENS,
      channel,
      actorPrincipal: actor.principal,
      actor,
      input: body,
      nowIso,
    });
    return jsonResp(res, res.status, securityHeaders);
  }

  return jsonResp({ ok: false, error: "Method not allowed" }, 405, securityHeaders);
}
