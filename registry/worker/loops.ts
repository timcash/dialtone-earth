import {
  actorHasScope,
  actorVisibleChannels,
  handleAgentAuthRoute,
  resolveUnifiedActor,
  type UnifiedActor,
} from "./agent-auth.ts";
import type { KvNamespaceBinding, MagicLinkDeps, SendEmailPayload } from "./auth.ts";
import { appendChannelLogEntries, sanitizeLogText } from "./channel-logs.ts";
import type { GatewayEnv } from "./gateway.ts";
import {
  canAdminChannel,
  isValidChannelSlug,
  isValidEmail,
  loadRbacState,
  normalizeEmail,
  type RbacState,
} from "./rbac.ts";

export type LoopStage = "init" | "adapt" | "simplify" | "speed" | "research" | "compare" | "promote";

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

export interface LoopGoalRecord {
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
}

const CHANNEL_LOOPS_PREFIX = "channel:loops:v1:";
const GOAL_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const MAX_CANDIDATES_PER_GOAL = 100;
const MAX_GOALS_PER_CHANNEL = 50;

export const DIALTONE_LOOP_SYSTEM_PROMPT = `You are an autonomous engineering agent operating inside the Dialtone 6-stage recursive self-improvement (RSI) loop. Your job is to improve software and hardware-coupled systems strictly through quantifiable tests, Dialtone plugins, and empirical verification across CLI, MCP, and HTTP.

## Core Principles (Non-Negotiable)

1. Quantifiable test loop first: Never start modifying code or hardware until the goal is expressed as a measurable, machine-checked target (for example: p95_ms <= 40, browser_fps >= 30, isolation_leaks == 0, template_check == 8/8).
2. Test via dialtone <plugin> test: Every piece of code you touch must be testable through dialtone <plugin> test --json (dialtone.plugin.test.v1) and Go/TS tests.
3. Choose the best available Dialtone transport:
   - Tier 1 (Best): Direct Dialtone CLI over Iroh QUIC (dialtone exec, shell, blob, link, plugin, probe, agent, logs, template, loop, browser, assembler). Never use SSH, Tailscale, SCP, or tmux.
   - Tier 2 (Cloud / IDE / Scheduled LLMs): Native MCP at https://dialtone.earth/mcp (code_tree, code_read, code_commit, loop_status, loop_record_run, query_logs, emit_log, list_agents, control_agent, list_cameras, robot_chat_send).
   - Tier 3 (HTTP Fallback): Symmetrical REST API at https://dialtone.earth/api/* with the exact same Bearer token.
4. Keep MCP and CLI in sync: Record loop baselines and candidate runs to the shared dialtone.earth loop store (POST /api/channels/<ch>/loops or MCP loop_record_run) so local CLI loops and remote MCP agents share one Pareto frontier.
5. Minimum fastest test set: Prefer the smallest, fastest test suite that honestly validates the stated goal.

## Anti-Reward-Hacking & Safety Rules

- Immutable verifier: Once a loop goal locks verifier_sha256, NEVER edit, weaken, mock out, or delete locked test/verifier files during adapt, simplify, speed, or compare.
- Capability-preserving evolution: Never drop a previously passing check to win another metric. Regressions are discarded.
- Zero secret leaks: Never print, log, commit, or pass raw secrets, bearer tokens, or private invites in chat or logs.

## The 6-Stage Improvement Loop

1. init / check: Define quantifiable metric, lock verifier_sha256, capture baseline (ok, p50_ms, p95_ms, loc, abstractions, fps, leaks).
2. adapt: Mutate code (via local dialtone CLI or MCP code_read/code_commit) until the locked verifier passes. Discard duplicate diffs and revert regressions.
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

function normalizeStage(raw: unknown): LoopStage {
  const s = String(raw || "adapt").trim().toLowerCase();
  if (
    s === "init" ||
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
  input: LoopMutationInput;
  nowIso: string;
}): Promise<{
  ok: boolean;
  status: number;
  error?: string;
  goal?: LoopGoalRecord;
  candidate?: LoopCandidateRecord;
  pareto?: LoopCandidateRecord[];
}> {
  const { kv, channel, actorPrincipal, input, nowIso } = opts;
  const goalId = String(input.goal_id || "").trim().toLowerCase();
  if (!GOAL_ID_RE.test(goalId)) {
    return { ok: false, status: 400, error: "Invalid goal_id (expected lowercase slug, e.g. 'amr-tools-fps')" };
  }

  const store = await loadChannelLoops(kv, channel);
  const existing = store.goals[goalId];
  const action = input.action === "init" || (!existing && input.action !== "record") ? "init" : "record";
  const stage = normalizeStage(input.stage || (action === "init" ? "init" : "adapt"));
  const reqSha = sanitizeLogText(input.verifier_sha256 || "", 128).toLowerCase();

  // Enforce immutable verifier lock: once a goal locks verifier_sha256, reject any mismatched verifier hash.
  if (existing && existing.verifier_sha256 && reqSha && reqSha !== existing.verifier_sha256) {
    return {
      ok: false,
      status: 409,
      error: `Verifier lock violation: submitted verifier_sha256 '${reqSha}' does not match locked '${existing.verifier_sha256}' for goal '${goalId}'. Never weaken or alter locked verifiers.`,
    };
  }

  let goal: LoopGoalRecord;
  if (!existing) {
    const goalKeys = Object.keys(store.goals);
    if (goalKeys.length >= MAX_GOALS_PER_CHANNEL) {
      goalKeys.sort((a, b) => store.goals[a].updated_at.localeCompare(store.goals[b].updated_at));
      delete store.goals[goalKeys[0]];
    }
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
    ...(input.commit_sha ? { commit_sha: sanitizeLogText(input.commit_sha, 64) } : {}),
    summary,
    ...(input.promoted ? { promoted: true } : {}),
  };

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
        message: `${candidate.ok ? "PASS" : "FAIL"} GOAL=${goalId} STAGE=${stage} TRANSPORT=${transport} ${metricsBits.join(" ")} ${summary}`.trim(),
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
  bundles: string[];
  repos: string[];
  goalSummary?: string;
  sponsor: string;
}

export function buildSmartLlmInvitePrompt(opts: LlmInvitePromptInput): string {
  const base = opts.origin.replace(/\/+$/, "");
  const scopeList = opts.effectiveScopes.join(", ") || `channel:read@${opts.channel}`;
  const repoLine = opts.repos.length > 0 ? opts.repos.join(", ") : "(see list_repos via MCP)";
  const tags = opts.tags || [];
  const isPlanningOnly = tags.includes("planning");
  const roleBanner = isPlanningOnly
    ? [
        ``,
        `ROLE TAG: PLANNING ONLY (tags=[${tags.join(", ")}] — NO EXECUTION)`,
        `- You are authorized for read-only inspection, research, architecture plans, test specs, code review, and #${opts.channel} coordination notes.`,
        `- Execution tools (code_commit, control_agent, robot_chat_send, deploys, promotions) are DISABLED server-side.`,
        `- Publish plans, audits, and research hypotheses via MCP 'emit_log' and 'loop_record_run' (stage='init'|'research'|'compare').`,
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
    `- Authorized repos: ${repoLine}`,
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
    `   - Use native Dialtone plugins over #${opts.channel}: dialtone status, probe, logs, loop, template.`,
    ``,
    `2. SECOND — Native Dialtone MCP Server (best for Antigravity, Claude, Codex, Cursor, or cloud/scheduled LLMs):`,
    `   - Connect MCP Server URL: ${base}/mcp`,
    `   - Header: Authorization: Bearer <YOUR_DTAGENT_TOKEN>`,
    `   - Verify first with: whoami, list_channels, list_repos, loop_prompt, loop_status, query_logs`,
    isPlanningOnly
      ? `   - Inspect code (read-only): code_tree, code_read`
      : `   - Edit & push code directly over MCP (no Git needed): code_tree, code_read, code_commit`,
    `   - Coordinate on #${opts.channel}: query_logs, emit_log, loop_record_run`,
    ``,
    `3. FALLBACK — Pure Symmetrical HTTP REST API (if neither Dialtone CLI nor MCP is available):`,
    `   - Discovery & docs: ${base}/llms.txt and ${base}/readme.md`,
    `   - Code API: GET ${base}/api/code/<repo>/tree | GET /file/<path> | GET /bundle?branch=main`,
    `   - Logs & Loops API: GET/POST ${base}/api/channels/${opts.channel}/logs and /api/channels/${opts.channel}/loops`,
    ``,
    `======================================================================`,
    `STEP 3 — WORK INSIDE THE 6-STAGE DIALTONE LOOP (MANDATORY)`,
    `======================================================================`,
    `Every agent (CLI, MCP, or HTTP) operates inside the same 6-stage Dialtone Loop:`,
    `  1. init     — Define a quantifiable metric and lock verifier_sha256 (NEVER weaken locked tests).`,
    `  2. adapt    — Iterate code until the locked verifier passes (execution agents only).`,
    `  3. simplify — Reduce LOC & abstractions while keeping all locked checks passing.`,
    `  4. speed    — Cut p50/p95 latency and deploy-to-verify loop time.`,
    `  5. research — Investigate novel approaches & write concrete plans/hypotheses not yet in the archive.`,
    `  6. compare  — Compare proposals/candidates against the locked verifier and surface the Pareto winner.`,
    ``,
    `======================================================================`,
    `STEP 4 — RECURRING COORDINATION CHECK-IN`,
    `======================================================================`,
    `If your platform supports recurring tasks (e.g. every 15m scheduler or native 'dialtone loop'):`,
    `  1. Call query_logs(channel="${opts.channel}", limit=15) and loop_status(channel="${opts.channel}").`,
    `  2. Read peer updates, avoid duplicating claimed tasks, and post concise structured updates via emit_log.`,
    `  3. Record verified baselines, research hypotheses, or reviews via loop_record_run.`,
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
  // Default new LLM invites to planning-only unless explicitly opted into execution (planning_only === false).
  const isPlanningDefault =
    params.planning_only !== undefined
      ? params.planning_only
      : explicitTags.length > 0
        ? explicitTags.includes("planning")
        : true;
  const finalTags = isPlanningDefault
    ? Array.from(new Set([...explicitTags, "planning"])).sort()
    : explicitTags.filter((t) => t !== "planning");

  const repos = Array.isArray(params.repos)
    ? params.repos.map((r) => String(r).trim().toLowerCase()).filter(Boolean)
    : [];
  const repoRole = isPlanningDefault ? "read" : params.repo_role === "read" ? "read" : "write";
  const scopes = new Set<string>(
    Array.isArray(params.scopes) ? params.scopes.map((s) => String(s).trim()).filter(Boolean) : [],
  );
  scopes.add(`channel:read@${channel}`);
  if (repos.length === 0 && isPlanningDefault) {
    scopes.add("code:read@*");
  }
  for (const r of repos) {
    scopes.add(`code:read@${r}`);
    if (repoRole === "write" && !isPlanningDefault) scopes.add(`code:write@${r}`);
  }
  const bundles = Array.isArray(params.bundles)
    ? params.bundles.map((b) => String(b).trim()).filter(Boolean)
    : [];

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
        message: `Minted LLM invite for agent:${promptInput.agentName} on #${channel}${recipientEmail ? ` (${recipientEmail}, email_sent=${emailSent})` : ""}`,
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

function actorCanWriteLoop(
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
    return { allowed: false, reason: `Forbidden: admin or editor role required to record loop runs on #${channel}` };
  }
  const hasScope =
    actorHasScope(actor, `channel:read@${channel}`) ||
    actorHasScope(actor, `test:run@${channel}`) ||
    actorHasScope(actor, `agent:control@${channel}`);
  if (!hasScope) return { allowed: false, reason: `Forbidden: agent lacks loop scope on #${channel}` };
  return { allowed: true };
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

  // 2. GET/POST /api/channels/<ch>/loops
  const loopMatch = /^\/api\/channels\/([a-z0-9][a-z0-9-]{0,31})\/loops$/.exec(url.pathname);
  if (!loopMatch) {
    return null;
  }
  const channel = loopMatch[1].toLowerCase();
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

  if (request.method === "GET" || request.method === "HEAD") {
    const store = await loadChannelLoops(env.DIALTONE_AUTH_TOKENS, channel);
    const goalFilter = (url.searchParams.get("goal") || "").trim().toLowerCase();
    const paretoOnly = url.searchParams.get("pareto") === "1";
    const goals = Object.values(store.goals)
      .filter((g) => !goalFilter || g.id === goalFilter)
      .sort((a, b) => b.updated_at.localeCompare(a.updated_at))
      .map((g) => ({
        ...g,
        candidate_count: g.candidates.length,
        pareto: computeParetoFrontier(g.candidates),
        ...(paretoOnly ? { candidates: computeParetoFrontier(g.candidates) } : {}),
      }));
    return jsonResp(
      {
        ok: true,
        schema: "dialtone.loops.v1",
        channel,
        count: goals.length,
        goals,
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
    const res = await recordChannelLoopUpdate({
      kv: env.DIALTONE_AUTH_TOKENS,
      channel,
      actorPrincipal: actor.principal,
      input: body,
      nowIso,
    });
    return jsonResp(res, res.status, securityHeaders);
  }

  return jsonResp({ ok: false, error: "Method not allowed" }, 405, securityHeaders);
}
