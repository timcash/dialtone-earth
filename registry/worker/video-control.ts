import {
  actorHasScope,
  listAgentSessions,
  resolveAgentLoopRole,
  roleFromTags,
  touchAgentSessionActivity,
  type UnifiedActor,
} from "./agent-auth.ts";
import type { KvNamespaceBinding } from "./auth.ts";
import {
  appendChannelLogEntries,
  filterSortPaginateLogs,
  loadChannelLogs as loadStoredChannelLogs,
  normalizeStoredLogRecord,
  type ChannelLogInput,
  type ChannelLogRecord,
} from "./channel-logs.ts";
import {
  canViewChannel,
  isSiteSuperuser,
  loadRbacState,
  normalizeEmail,
  type RbacChannel,
  type RbacEnv,
  type RbacState,
} from "./rbac.ts";

export type { ChannelLogRecord };

export type VideoPriorityTier = "control" | "operator" | "audience";
export type VideoRouteMode = "direct_p2p" | "direct_p2p_or_relay" | "cloudflare_moq_relay";
export type GovernorShedLevel = 0 | 1 | 2 | 3;

export interface ChannelControlLease {
  lease_id: string;
  channel: string;
  holder_email: string;
  holder_device: string;
  holder_node?: string;
  tier: "control";
  claimed_at: string;
  heartbeat_at: string;
  expires_at: string;
  heartbeat_timeout_sec: number;
  reason?: string;
}

export interface VideoGovernorSnapshot {
  host: string;
  shed_level: GovernorShedLevel;
  shed_label: string;
  p0_active: boolean;
  p0_holder?: string;
  p0_rtt_ms?: number | null;
  p0_fps?: number | null;
  age_ms?: number | null;
  measured?: boolean;
  wan_tx_mbps?: number;
  wan_cap_mbps?: number;
  watchers_count: number;
  relay_active: boolean;
  relay_rendition: string;
  updated_at: string;
}

export interface MoqTrackSpec {
  track: string;
  kind: "video" | "data";
  codec: string;
  width?: number;
  height?: number;
  fps?: number;
  target_kbps?: number;
  demand_driven: boolean;
  min_tier: VideoPriorityTier;
  description: string;
}

export interface VideoRouteTicket {
  ok: true;
  schema: "dialtone.video.ticket.v1";
  channel: string;
  issued_at: string;
  expires_at: string;
  viewer_email: string;
  priority_rank: 0 | 1 | 2;
  tier: VideoPriorityTier;
  route: VideoRouteMode;
  control_lease_id?: string;
  control_holder?: string | null;
  shed_watchers_on_pressure: boolean;
  idr_recovery: boolean;
  default_track: string;
  max_resolution: string;
  direct: {
    protocol: "iroh-live/moq-v1";
    legacy_alpn: "dialtone/video/1";
    host_node: string;
    allowed: boolean;
  };
  relay: {
    provider: "cloudflare-moq";
    relay_url: string;
    broadcast_path: string;
    enabled: boolean;
  };
  catalog: MoqTrackSpec[];
  governor: VideoGovernorSnapshot;
}

export interface RobotChatMessageRecord {
  id: string;
  ts: string;
  channel: string;
  sender_email: string;
  sender_role: string;
  prompt: string;
  dry_run: boolean;
  had_control: boolean;
  ok: boolean;
  action: string;
  summary: string;
  safety_note?: string;
  error?: string;
}

export interface MhsChatFeedEntry {
  seq: number;
  ts: string;
  target: string;
  source: string;
  clientId?: string;
  level: "cmd" | "ok" | "info" | "warn" | "err" | string;
  text: string;
}

export interface VideoControlEnv extends RbacEnv {
  CLOUDFLARE_MOQ_RELAY_URL?: string;
  METAL_VIDEO_HOST_NODE?: string;
  METAL_ORIGIN?: { fetch: typeof fetch };
  METAL_ORIGIN_URL?: string;
  MESH_ORIGIN_TOKEN?: string;
}

const CONTROL_LEASE_PREFIX = "channel:control:lease:v1:";
const VIDEO_GOV_PREFIX = "channel:video:gov:v1:";
const ROBOT_CHAT_LOG_PREFIX = "channel:robotchat:log:v1:";
const ROBOT_ESTOP_PREFIX = "channel:robotchat:estop:v1:";
const ROBOT_ESTOP_GEN_PREFIX = "channel:robotchat:estop_gen:v1:";
const ROBOT_CONFIRM_PREFIX = "channel:robotchat:confirm:v1:";
const MAX_CHAT_HISTORY = 50;
const DEFAULT_LEASE_TTL_SEC = 900;
const MAX_LEASE_TTL_SEC = 3600;
const DEFAULT_HEARTBEAT_TIMEOUT_SEC = 180;
const MAX_VIDEO_FRAME_AGE_MS = 250;
const MAX_TELEMETRY_AGE_MS = 500;
const MAX_OPERATOR_DEADMAN_MS = 500;
const CONFIRM_TOKEN_TTL_MS = 30_000;
const DEFAULT_MOQ_RELAY_URL = "https://relay.cloudflare.mediaoverquic.com";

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

function randomHex(bytes: number): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function isPluginEnabledOnChannel(
  ch: RbacChannel | undefined,
  pluginName: string,
): boolean {
  if (!ch) return false;
  const target = pluginName.trim().toLowerCase();
  if (ch.authorized_plugins && Object.prototype.hasOwnProperty.call(ch.authorized_plugins, target)) {
    return true;
  }
  if (Array.isArray(ch.default_plugins)) {
    return ch.default_plugins.some((p) => p.trim().toLowerCase() === target);
  }
  return false;
}

export function listChannelEnabledPlugins(ch: RbacChannel | undefined): string[] {
  if (!ch) return [];
  const set = new Set<string>();
  for (const k of Object.keys(ch.authorized_plugins || {})) {
    const clean = k.trim().toLowerCase();
    if (clean) set.add(clean);
  }
  for (const p of ch.default_plugins || []) {
    const clean = p.trim().toLowerCase();
    if (clean) set.add(clean);
  }
  return Array.from(set).sort();
}

export function defaultMoqCatalog(): MoqTrackSpec[] {
  const tracks: MoqTrackSpec[] = [
    {
      track: "video/mosaic-low",
      kind: "video",
      codec: "h264",
      width: 640,
      height: 360,
      fps: 6,
      target_kbps: 260,
      demand_driven: true,
      min_tier: "audience",
      description: "Composited multi-camera overview strip (minimal bandwidth default)",
    },
  ];
  for (let cam = 0; cam < 5; cam++) {
    tracks.push(
      {
        track: `video/cam-${cam}/360p`,
        kind: "video",
        codec: "h264",
        width: 640,
        height: 360,
        fps: 15,
        target_kbps: 380,
        demand_driven: true,
        min_tier: "audience",
        description: `Camera ${cam} low-bandwidth H.264 stream`,
      },
      {
        track: `video/cam-${cam}/720p`,
        kind: "video",
        codec: "h264",
        width: 1280,
        height: 720,
        fps: 20,
        target_kbps: 1800,
        demand_driven: true,
        min_tier: "operator",
        description: `Camera ${cam} HD NVENC H.264 stream (on-demand)`,
      },
      {
        track: `video/cam-${cam}/1080p`,
        kind: "video",
        codec: "h264",
        width: 1920,
        height: 1080,
        fps: 30,
        target_kbps: 4200,
        demand_driven: true,
        min_tier: "control",
        description: `Camera ${cam} Full-HD ultra-low-latency P0 teleop stream`,
      },
    );
  }
  tracks.push(
    {
      track: "data/tags",
      kind: "data",
      codec: "json",
      fps: 4,
      target_kbps: 16,
      demand_driven: true,
      min_tier: "audience",
      description: "Server-side AprilTag 36h11 6-DoF pose stream",
    },
    {
      track: "data/telemetry",
      kind: "data",
      codec: "json",
      fps: 1,
      target_kbps: 8,
      demand_driven: true,
      min_tier: "audience",
      description: "Live 1-way latency, FPS, and stability governor telemetry",
    },
  );
  return tracks;
}

function shedLabelFor(level: GovernorShedLevel): string {
  switch (level) {
    case 0:
      return "healthy";
    case 1:
      return "guarded-control";
    case 2:
      return "shedding-watchers";
    case 3:
      return "teleop-survival";
  }
}

async function loadActiveLease(
  kv: KvNamespaceBinding | undefined,
  channel: string,
  nowMs: number,
): Promise<ChannelControlLease | null> {
  if (!kv) return null;
  const raw = await kv.get(`${CONTROL_LEASE_PREFIX}${channel}`);
  if (!raw) return null;
  try {
    const lease = JSON.parse(raw) as ChannelControlLease;
    const expMs = Date.parse(lease.expires_at);
    if (!Number.isFinite(expMs) || expMs <= nowMs) {
      return null;
    }
    return lease;
  } catch {
    return null;
  }
}

async function loadGovernor(
  kv: KvNamespaceBinding | undefined,
  channel: string,
  lease: ChannelControlLease | null,
  hostNode: string,
  nowIso: string,
): Promise<VideoGovernorSnapshot> {
  if (kv) {
    const raw = await kv.get(`${VIDEO_GOV_PREFIX}${channel}`);
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as VideoGovernorSnapshot;
        const measured =
          typeof parsed.measured === "boolean"
            ? parsed.measured
            : typeof parsed.p0_rtt_ms === "number" && Number.isFinite(parsed.p0_rtt_ms);
        return {
          ...parsed,
          p0_active: Boolean(lease),
          p0_holder: lease?.holder_email,
          p0_rtt_ms:
            measured && typeof parsed.p0_rtt_ms === "number" && Number.isFinite(parsed.p0_rtt_ms)
              ? parsed.p0_rtt_ms
              : null,
          p0_fps:
            measured && typeof parsed.p0_fps === "number" && Number.isFinite(parsed.p0_fps)
              ? parsed.p0_fps
              : null,
          age_ms:
            typeof parsed.age_ms === "number" && Number.isFinite(parsed.age_ms)
              ? parsed.age_ms
              : null,
          measured,
        };
      } catch {
        // fall through to unmeasured default
      }
    }
  }
  const shedLevel: GovernorShedLevel = lease ? 1 : 0;
  return {
    host: hostNode,
    shed_level: shedLevel,
    shed_label: shedLabelFor(shedLevel),
    p0_active: Boolean(lease),
    p0_holder: lease?.holder_email,
    p0_rtt_ms: null,
    p0_fps: null,
    age_ms: null,
    measured: false,
    wan_tx_mbps: lease ? 1.8 : 0.0,
    wan_cap_mbps: 8.0,
    watchers_count: 0,
    relay_active: Boolean(lease),
    relay_rendition: lease ? "video/mosaic-low" : "dormant",
    updated_at: nowIso,
  };
}

function isVideoGovernorStale(gov: VideoGovernorSnapshot): boolean {
  return (
    typeof gov.age_ms === "number" &&
    Number.isFinite(gov.age_ms) &&
    gov.age_ms > MAX_VIDEO_FRAME_AGE_MS
  );
}

function isValidSixAxisJointArray(arr: unknown): arr is number[] {
  return (
    Array.isArray(arr) &&
    arr.length === 6 &&
    arr.every((v) => typeof v === "number" && Number.isFinite(v))
  );
}

function isReadOnlyChatPrompt(rawPrompt: string): boolean {
  const lower = rawPrompt.trim().toLowerCase();
  if (!lower) return false;
  return (
    lower === "ping" ||
    lower === "status" ||
    lower === "health" ||
    lower === "help" ||
    lower.startsWith("cam") ||
    lower.includes("video") ||
    lower.includes("mosaic") ||
    lower.includes("tag") ||
    lower.includes("april")
  );
}

export function buildVideoRouteTicket(opts: {
  channel: string;
  viewerEmail: string;
  lease: ChannelControlLease | null;
  governor: VideoGovernorSnapshot;
  hostNode: string;
  relayUrl: string;
  nowMs: number;
}): VideoRouteTicket {
  const isControlHolder =
    opts.lease !== null &&
    normalizeEmail(opts.lease.holder_email) === normalizeEmail(opts.viewerEmail);

  const issuedAt = new Date(opts.nowMs).toISOString();
  const expiresAt = new Date(opts.nowMs + 15 * 60 * 1000).toISOString();

  let priorityRank: 0 | 1 | 2;
  let tier: VideoPriorityTier;
  let route: VideoRouteMode;
  let defaultTrack: string;
  let maxResolution: string;
  let directAllowed: boolean;

  if (isControlHolder) {
    priorityRank = 0;
    tier = "control";
    route = "direct_p2p";
    defaultTrack = "video/cam-0/720p";
    maxResolution = "1080p";
    directAllowed = true;
  } else if (opts.lease !== null || opts.governor.watchers_count >= 3) {
    // When a control operator holds P0 (or >2 watchers), offload watchers to Cloudflare MoQ Relay
    priorityRank = 2;
    tier = "audience";
    route = "cloudflare_moq_relay";
    defaultTrack = "video/mosaic-low";
    maxResolution = opts.governor.shed_level >= 2 ? "mosaic-low" : "360p";
    directAllowed = false;
  } else {
    priorityRank = 1;
    tier = "operator";
    route = "direct_p2p_or_relay";
    defaultTrack = "video/mosaic-low";
    maxResolution = "720p";
    directAllowed = true;
  }

  return {
    ok: true,
    schema: "dialtone.video.ticket.v1",
    channel: opts.channel,
    issued_at: issuedAt,
    expires_at: expiresAt,
    viewer_email: opts.viewerEmail,
    priority_rank: priorityRank,
    tier,
    route,
    ...(isControlHolder && opts.lease ? { control_lease_id: opts.lease.lease_id } : {}),
    control_holder: opts.lease?.holder_email ?? null,
    shed_watchers_on_pressure: true,
    idr_recovery: opts.governor.shed_level >= 2,
    default_track: defaultTrack,
    max_resolution: maxResolution,
    direct: {
      protocol: "iroh-live/moq-v1",
      legacy_alpn: "dialtone/video/1",
      host_node: opts.hostNode,
      allowed: directAllowed,
    },
    relay: {
      provider: "cloudflare-moq",
      relay_url: opts.relayUrl,
      broadcast_path: `dialtone/${opts.channel}/${opts.hostNode}/video`,
      enabled: true,
    },
    catalog: defaultMoqCatalog(),
    governor: opts.governor,
  };
}

interface EvaluatedChatCommand {
  ok: boolean;
  mutating: boolean;
  action: string;
  summary: string;
  safetyNote?: string;
}

/**
 * Safe deterministic planner matching `robot-chat`'s safety bounds:
 * read-only queries (`status`, `ping`, `cameras`, `tags`, `help`) and `estop`
 * work immediately; motion commands (`move`, `jog`, `home`, `pick`, `place`)
 * require dry_run=true OR an active P0 control lease held by the caller.
 */
export function evaluateRobotChatPrompt(
  rawPrompt: string,
  opts: {
    channel: string;
    hostNode: string;
    dryRun: boolean;
    hasControl: boolean;
    estopActive: boolean;
  },
): EvaluatedChatCommand {
  const prompt = rawPrompt.trim();
  const lower = prompt.toLowerCase();

  if (!prompt) {
    return { ok: false, mutating: false, action: "empty", summary: "Prompt cannot be empty." };
  }
  if (lower === "estop" || lower === "e-stop" || lower === "stop" || lower === "halt") {
    return {
      ok: true,
      mutating: false,
      action: "estop",
      summary: `E-STOP engaged on #${opts.channel} (${opts.hostNode}). All motion halted.`,
      safetyNote: "Emergency stop always allowed for any channel member.",
    };
  }
  if (lower === "reset estop" || lower === "clear estop" || lower === "resume") {
    if (!opts.hasControl) {
      return {
        ok: false,
        mutating: true,
        action: "clear-estop",
        summary: "Take Control (P0) before clearing E-STOP.",
      };
    }
    return {
      ok: true,
      mutating: true,
      action: "clear-estop",
      summary: `E-STOP cleared on #${opts.channel} by P0 control operator.`,
    };
  }
  if (lower === "ping") {
    return {
      ok: true,
      mutating: false,
      action: "ping",
      summary: `pong · #${opts.channel} robot-chat online (video host=${opts.hostNode}, estop=${opts.estopActive ? "ENGAGED" : "clear"})`,
    };
  }
  if (lower === "status" || lower === "health") {
    return {
      ok: true,
      mutating: false,
      action: "status",
      summary: `#${opts.channel} · robot-chat ready · video=${opts.hostNode} (MoQ/iroh-live P0/P1/P2) · estop=${opts.estopActive ? "ENGAGED" : "clear"} · mode=${opts.dryRun ? "dry-run" : opts.hasControl ? "P0-live" : "read-only"}`,
    };
  }
  if (lower.startsWith("cam") || lower.includes("video") || lower.includes("mosaic")) {
    return {
      ok: true,
      mutating: false,
      action: "cameras",
      summary: `5 cameras on ${opts.hostNode} (cam-0..cam-4 + mosaic-low). ${opts.hasControl ? "P0 Control locked: Direct Iroh QUIC up to 1080p." : "Watcher mode: mosaic-low default (tap Take Control for P0 direct P2P)."}`,
    };
  }
  if (lower.includes("tag") || lower.includes("april")) {
    return {
      ok: true,
      mutating: false,
      action: "tags",
      summary: `AprilTag 36h11 6-DoF tracking active on ${opts.hostNode} (data/tags @ 4 Hz over MoQ).`,
    };
  }
  if (lower === "help") {
    return {
      ok: true,
      mutating: false,
      action: "help",
      summary: "Commands: status | ping | cameras | tags | move j1 +2 | home | estop | reset estop",
    };
  }

  // Motion / actuator commands
  const moveMatch = /^(move|jog)\s+j([1-6])\s+([+-]?\d+(?:\.\d+)?)\s*(deg)?$/i.exec(prompt);
  if (moveMatch) {
    const joint = Number(moveMatch[2]);
    const delta = Number(moveMatch[3]);
    if (!Number.isFinite(delta) || Math.abs(delta) > 15) {
      return {
        ok: false,
        mutating: true,
        action: `move-j${joint}`,
        summary: `Safety clamp rejected J${joint} delta ${delta}° (max ±15° per command).`,
        safetyNote: "Enforced robot-chat joint step limit (±15 deg).",
      };
    }
    if (opts.estopActive && !opts.dryRun) {
      return {
        ok: false,
        mutating: true,
        action: `move-j${joint}`,
        summary: "Motion blocked: E-STOP is engaged. Clear E-STOP or use dry-run.",
      };
    }
    if (opts.dryRun) {
      return {
        ok: true,
        mutating: true,
        action: `dry-run:move-j${joint}`,
        summary: `[DRY-RUN] Planned safe joint step: J${joint} ${delta >= 0 ? "+" : ""}${delta}° on #${opts.channel} (no physical motion).`,
        safetyNote: "Dry-run validated against safety bounds.",
      };
    }
    if (!opts.hasControl) {
      return {
        ok: false,
        mutating: true,
        action: `move-j${joint}`,
        summary: "Take Control (P0) first before sending live robot motion commands.",
        safetyNote: "Single-holder P0 control lease required for live motion.",
      };
    }
    return {
      ok: true,
      mutating: true,
      action: `live:move-j${joint}`,
      summary: `[P0 CONTROL] Dispatched joint command J${joint} ${delta >= 0 ? "+" : ""}${delta}° to #${opts.channel} robot-gw.`,
      safetyNote: "Authorized by active P0 control lease.",
    };
  }

  if (lower === "home" || lower.startsWith("pick") || lower.startsWith("place") || lower.startsWith("move")) {
    if (opts.dryRun) {
      return {
        ok: true,
        mutating: true,
        action: "dry-run:plan",
        summary: `[DRY-RUN] Parsed robot-chat plan for "${prompt}" on #${opts.channel} (no physical motion).`,
      };
    }
    if (!opts.hasControl) {
      return {
        ok: false,
        mutating: true,
        action: "denied-no-control",
        summary: "Take Control (P0) first to execute live robot-chat actions.",
      };
    }
    if (opts.estopActive) {
      return {
        ok: false,
        mutating: true,
        action: "blocked-estop",
        summary: "Motion blocked while E-STOP is engaged.",
      };
    }
    return {
      ok: true,
      mutating: true,
      action: "live:dispatch",
      summary: `[P0 CONTROL] Dispatched "${prompt}" to #${opts.channel} robot-chat.`,
    };
  }

  // General chat / inspection message
  return {
    ok: true,
    mutating: false,
    action: "chat",
    summary: `[#${opts.channel} robot-chat] Received "${prompt}". Use 'status', 'cameras', 'tags', 'move j1 +2', or 'estop'.`,
  };
}

const CHANNEL_AGENT_OPS_PREFIX = "channel:agents:ops:v1:";
const CHANNEL_AGENT_SWEEP_PREFIX = "channel:agents:sweep:v1:";

/** Running dialtone-agent/plugin processes without a ping/heartbeat older than this are marked stale/offline and dropped until they ping back. */
export const AGENT_PROCESS_STALE_SEC = 300; // 5 minutes (dialtone-agent heartbeats every 60s)
/** Prompt-started LLMs without MCP/HTTP activity or agent_ping older than this are marked stale and dropped until they come back online. */
export const AGENT_LLM_STALE_SEC = 900; // 15 minutes
/** Completed/failed dialtone-agent runs age out of the default live list after this window. */
export const AGENT_DONE_RETAIN_SEC = 900; // 15 minutes

interface ManagedAgentProcess {
  agent_id: string;
  name?: string;
  node: string;
  kind: "plugin" | "daemon" | "llm" | "dialtone-agent";
  source?: "dialtone-agent" | "prompt" | "plugin";
  role?: string;
  repos?: string[];
  cli?: string;
  model?: string;
  prompt?: string;
  run_id?: string;
  pid?: number;
  started_at?: string;
  status: "running" | "stopped" | "restarting" | "pending" | "completed" | "failed" | "offline" | "stale";
  desired_state: "running" | "stopped";
  updated_at: string;
  updated_by: string;
  last_seen_at?: string;
  last_ping_at?: string;
  ping_ok?: boolean;
  ping_rtt_ms?: number;
  ping_url?: string;
  missed_pings?: number;
  stale?: boolean;
  last_action?: string;
  last_note?: string;
}

interface AgentSweepMeta {
  swept_at: string;
  live_count: number;
  stale_count: number;
  dropped_count: number;
  origin_reachable?: boolean;
}

function parseIsoToUnixSec(raw: string | undefined | null): number {
  if (!raw) return 0;
  const ms = Date.parse(raw);
  return Number.isFinite(ms) ? Math.floor(ms / 1000) : 0;
}

function extractReposFromScopes(scopes: string[]): string[] {
  const out = new Set<string>();
  for (const sc of scopes) {
    const m = /^code:(?:read|write|write-tests|write-work)@([^*\s]+)$/.exec(sc.trim().toLowerCase());
    if (m && m[1]) out.add(m[1]);
  }
  if (out.size === 0 && scopes.includes("code:read@*")) out.add("*");
  return Array.from(out).sort();
}

async function loadStoredManagedAgents(
  kv: KvNamespaceBinding | undefined,
  channel: string,
): Promise<Record<string, ManagedAgentProcess>> {
  const map: Record<string, ManagedAgentProcess> = {};
  if (!kv) return map;
  const raw = await kv.get(`${CHANNEL_AGENT_OPS_PREFIX}${channel}`);
  if (!raw) return map;
  try {
    const parsed = JSON.parse(raw) as Record<string, ManagedAgentProcess>;
    if (parsed && typeof parsed === "object") {
      Object.assign(map, parsed);
    }
  } catch {
    // ignore malformed KV entry
  }
  return map;
}

async function pingUrlWithTimeout(
  targetUrl: string,
  fetchFn: typeof fetch,
  headers?: HeadersInit,
  timeoutMs = 2800,
): Promise<{ ok: boolean; rttMs: number; status: number; body?: unknown }> {
  const start = Date.now();
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  try {
    const resp = await fetchFn(targetUrl, {
      method: "GET",
      headers,
      signal: ac.signal,
    });
    const rttMs = Math.max(1, Date.now() - start);
    let body: unknown = undefined;
    try {
      const ct = resp.headers.get("Content-Type") || "";
      if (ct.includes("application/json")) {
        body = await resp.json();
      }
    } catch {
      // ignore non-json body
    }
    return { ok: resp.ok, rttMs, status: resp.status, body };
  } catch {
    return { ok: false, rttMs: Math.max(1, Date.now() - start), status: 0 };
  } finally {
    clearTimeout(timer);
  }
}

export interface ChannelAgentsViewResult {
  agents: Array<Record<string, unknown>>;
  dropped: Array<{ agent_id: string; name: string; source: string; reason: string; last_seen_at?: string }>;
  live_count: number;
  stale_count: number;
  last_sweep_at?: string;
}

export async function listChannelAgentsWithLiveness(opts: {
  kv: KvNamespaceBinding | undefined;
  channel: string;
  nowSec: number;
  includeStale?: boolean;
  includeInactive?: boolean;
  processStaleSec?: number;
  llmStaleSec?: number;
  doneRetainSec?: number;
}): Promise<ChannelAgentsViewResult> {
  const { kv, channel, nowSec } = opts;
  const includeStale = Boolean(opts.includeStale || opts.includeInactive);
  const processStaleSec = opts.processStaleSec ?? AGENT_PROCESS_STALE_SEC;
  const llmStaleSec = opts.llmStaleSec ?? AGENT_LLM_STALE_SEC;
  const doneRetainSec = opts.doneRetainSec ?? AGENT_DONE_RETAIN_SEC;

  const managed = await loadStoredManagedAgents(kv, channel);
  const sessions = (await listAgentSessions(kv, nowSec)).filter(
    (s) => s.channel === channel && (opts.includeInactive || s.status === "active" || s.status === "pending"),
  );

  let lastSweepAt: string | undefined;
  if (kv) {
    const rawMeta = await kv.get(`${CHANNEL_AGENT_SWEEP_PREFIX}${channel}`);
    if (rawMeta) {
      try {
        lastSweepAt = (JSON.parse(rawMeta) as AgentSweepMeta).swept_at;
      } catch {
        // ignore
      }
    }
  }

  const agents: Array<Record<string, unknown>> = [];
  const dropped: ChannelAgentsViewResult["dropped"] = [];

  for (const m of Object.values(managed)) {
    const name = m.name || m.agent_id;
    const source = m.source || (m.kind === "plugin" ? "plugin" : "dialtone-agent");
    const lastSeenAt = m.last_ping_at || m.last_seen_at || m.updated_at || m.started_at || "";
    const lastSeenSec = parseIsoToUnixSec(lastSeenAt);
    const ageSec = lastSeenSec > 0 ? Math.max(0, nowSec - lastSeenSec) : Number.MAX_SAFE_INTEGER;

    let isStale = Boolean(m.stale) || m.status === "offline" || m.status === "stale" || m.status === "stopped" || m.ping_ok === false;
    let staleReason = "";

    if (m.status === "offline" || m.ping_ok === false) {
      isStale = true;
      staleReason = "ping_unreachable";
    } else if (m.status === "stopped") {
      isStale = true;
      staleReason = "stopped";
    } else if (m.status === "running" || m.status === "restarting") {
      if (ageSec > processStaleSec) {
        isStale = true;
        staleReason = `no_ping_${ageSec}s`;
      }
    } else if (m.status === "completed" || m.status === "failed") {
      if (ageSec > doneRetainSec) {
        isStale = true;
        staleReason = `finished_${ageSec}s_ago`;
      }
    }

    const row: Record<string, unknown> = {
      ...m,
      name,
      source,
      status: isStale && m.status === "running" ? "stale" : m.status,
      last_seen_at: lastSeenAt || undefined,
      stale: isStale,
    };

    if (isStale) {
      dropped.push({
        agent_id: m.agent_id,
        name,
        source,
        reason: staleReason || "stale",
        last_seen_at: lastSeenAt || undefined,
      });
      if (includeStale) agents.push(row);
    } else {
      agents.push(row);
    }
  }

  for (const s of sessions) {
    const role = roleFromTags(s.tags) || "exec";
    const repos = extractReposFromScopes(s.effective_scopes);
    const lastSeenIso = s.last_seen_at || s.last_ping_at || s.rotated_at || s.approved_at || s.created_at;
    const lastSeenSec = s.last_seen_unix || parseIsoToUnixSec(lastSeenIso);
    const ageSec = lastSeenSec > 0 ? Math.max(0, nowSec - lastSeenSec) : Number.MAX_SAFE_INTEGER;
    const isPending = s.status === "pending";
    const isActive = s.status === "active";
    const isStale = isActive && ageSec > llmStaleSec;

    const row: Record<string, unknown> = {
      agent_id: s.session_id,
      name: s.agent_name,
      principal: s.principal,
      node: s.node_id,
      kind: "llm" as const,
      source: "prompt" as const,
      role,
      tags: s.tags || [],
      repos,
      verify_code: s.verify_code || "",
      reason: s.reason || "",
      status: isStale ? "stale" : isActive ? "running" : s.status,
      desired_state: isActive && !isStale ? "running" : "stopped",
      effective_scopes: s.effective_scopes,
      expires_at: s.expires_at,
      started_at: s.created_at,
      updated_at: lastSeenIso,
      last_seen_at: lastSeenIso,
      last_ping_at: s.last_ping_at || lastSeenIso,
      ping_ok: isPending ? undefined : !isStale,
      stale: isStale,
      updated_by: s.approved_by || s.sponsor,
    };

    if (isStale) {
      dropped.push({
        agent_id: s.session_id,
        name: s.agent_name,
        source: "prompt",
        reason: `idle_${ageSec}s`,
        last_seen_at: lastSeenIso,
      });
      if (includeStale) agents.push(row);
    } else {
      agents.push(row);
    }
  }

  return {
    agents,
    dropped,
    live_count: agents.filter((a) => !a.stale).length,
    stale_count: dropped.length,
    last_sweep_at: lastSweepAt,
  };
}

/**
 * Actively attempts to ping tracked agents (via ping_url and/or METAL_ORIGIN),
 * marks unreachable or expired-heartbeat agents offline/stale so they are dropped
 * from the live list, and automatically restores any agent that responds again.
 */
export async function runChannelAgentsSweep(opts: {
  env: VideoControlEnv;
  channel: string;
  actorEmail?: string;
  nowMs?: number;
  fetchImpl?: typeof fetch;
  processStaleSec?: number;
  llmStaleSec?: number;
}): Promise<{
  ok: boolean;
  channel: string;
  swept_at: string;
  live_count: number;
  stale_count: number;
  dropped_count: number;
  origin_reachable: boolean;
  agents: Array<Record<string, unknown>>;
  dropped: ChannelAgentsViewResult["dropped"];
}> {
  const { env, channel } = opts;
  const kv = env.DIALTONE_AUTH_TOKENS;
  const nowMs = opts.nowMs ?? Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const nowIso = new Date(nowMs).toISOString();
  const processStaleSec = opts.processStaleSec ?? AGENT_PROCESS_STALE_SEC;
  const llmStaleSec = opts.llmStaleSec ?? AGENT_LLM_STALE_SEC;
  const fetchFn: typeof fetch = opts.fetchImpl ?? fetch;

  const managed = await loadStoredManagedAgents(kv, channel);
  const onlinePeerMap = new Map<string, { online: boolean; rttMs?: number; missed?: number }>();
  let originReachable = false;

  // 1. Attempt live Dialtone origin ping (for #metal) to verify real host reachability & origin-backed services.
  if (channel === "metal" && env.METAL_ORIGIN) {
    const originBase = (env.METAL_ORIGIN_URL || "http://127.0.0.1:8795").replace(/\/+$/, "");
    const headers: Record<string, string> = { Accept: "application/json" };
    if (env.MESH_ORIGIN_TOKEN) headers.Authorization = `Bearer ${env.MESH_ORIGIN_TOKEN}`;

    const originPing = await pingUrlWithTimeout(
      `${originBase}/api/origin/state`,
      (input, init) => env.METAL_ORIGIN!.fetch(input, init),
      headers,
      2500,
    );
    originReachable = originPing.ok;
    if (originPing.ok && originPing.body && typeof originPing.body === "object") {
      const payload = originPing.body as {
        peers?: Array<{
          node?: string;
          name?: string;
          online?: boolean;
          min_rtt_ms?: number;
          rtt_ms?: number;
          presence?: { missed_heartbeats?: number };
        }>;
      };
      for (const p of payload.peers || []) {
        const key = String(p.node || p.name || "").trim().toLowerCase();
        if (!key) continue;
        const missed = typeof p.presence?.missed_heartbeats === "number" ? p.presence.missed_heartbeats : 0;
        const online = p.online !== false && missed < 3;
        onlinePeerMap.set(key, {
          online,
          rttMs: typeof p.min_rtt_ms === "number" ? p.min_rtt_ms : p.rtt_ms,
          missed,
        });
      }
    }

    // Actively probe robot-chat / mhs on build-1 via METAL_ORIGIN: show ONLY if ping succeeds!
    const mhsPing = await pingUrlWithTimeout(
      `${originBase}/api/mhs/state`,
      (input, init) => env.METAL_ORIGIN!.fetch(input, init),
      headers,
      2500,
    );
    if (mhsPing.ok) {
      const prev = managed["robot-chat"];
      managed["robot-chat"] = {
        ...(prev || {
          agent_id: "robot-chat",
          name: "robot-chat",
          node: (env.METAL_VIDEO_HOST_NODE || "build-1").trim(),
          kind: "plugin" as const,
          source: "plugin" as const,
          desired_state: "running" as const,
          updated_by: opts.actorEmail || "sweep",
        }),
        status: "running",
        desired_state: "running",
        updated_at: nowIso,
        last_seen_at: nowIso,
        last_ping_at: nowIso,
        ping_ok: true,
        ping_rtt_ms: mhsPing.rttMs,
        missed_pings: 0,
        stale: false,
      };
    } else if (managed["robot-chat"]) {
      managed["robot-chat"] = {
        ...managed["robot-chat"],
        status: "offline",
        last_ping_at: nowIso,
        ping_ok: false,
        ping_rtt_ms: mhsPing.rttMs,
        missed_pings: (managed["robot-chat"].missed_pings || 0) + 1,
        stale: true,
      };
    }
  }

  // 2. Actively ping every stored managed/reported agent with a ping_url, or verify heartbeat/peer reachability.
  let mutated = false;
  for (const [id, rec] of Object.entries(managed)) {
    if (id === "robot-chat" && env.METAL_ORIGIN && channel === "metal") {
      mutated = true;
      continue;
    }

    if (rec.ping_url && /^https?:\/\//i.test(rec.ping_url)) {
      const res = await pingUrlWithTimeout(rec.ping_url, fetchFn, { Accept: "application/json" }, 2500);
      mutated = true;
      if (res.ok) {
        managed[id] = {
          ...rec,
          status: "running",
          last_seen_at: nowIso,
          last_ping_at: nowIso,
          updated_at: nowIso,
          ping_ok: true,
          ping_rtt_ms: res.rttMs,
          missed_pings: 0,
          stale: false,
        };
      } else {
        managed[id] = {
          ...rec,
          status: "offline",
          last_ping_at: nowIso,
          ping_ok: false,
          ping_rtt_ms: res.rttMs,
          missed_pings: (rec.missed_pings || 0) + 1,
          stale: true,
        };
      }
      continue;
    }

    // Cross-check host peer liveness if origin gave us a live peer table.
    const hostKey = (rec.node || "").trim().toLowerCase();
    const peerState = hostKey ? onlinePeerMap.get(hostKey) : undefined;
    if (peerState && !peerState.online && rec.status === "running") {
      managed[id] = {
        ...rec,
        status: "offline",
        last_ping_at: nowIso,
        ping_ok: false,
        missed_pings: (rec.missed_pings || 0) + 1,
        stale: true,
      };
      mutated = true;
      continue;
    }

    // Check heartbeat age for running dialtone-agent / plugin records.
    if (rec.status === "running" || rec.status === "restarting") {
      const lastSeenSec = parseIsoToUnixSec(rec.last_ping_at || rec.last_seen_at || rec.updated_at || rec.started_at);
      const ageSec = lastSeenSec > 0 ? Math.max(0, nowSec - lastSeenSec) : Number.MAX_SAFE_INTEGER;
      if (ageSec > processStaleSec) {
        managed[id] = {
          ...rec,
          status: "stale",
          last_ping_at: nowIso,
          ping_ok: false,
          missed_pings: (rec.missed_pings || 0) + 1,
          stale: true,
        };
        mutated = true;
      }
    }
  }

  // Prune offline/stale/completed entries older than 7 days so KV never grows unbounded.
  for (const [id, rec] of Object.entries(managed)) {
    const lastSec = parseIsoToUnixSec(rec.last_seen_at || rec.updated_at || rec.started_at);
    if (rec.status !== "running" && lastSec > 0 && nowSec - lastSec > 7 * 86400) {
      delete managed[id];
      mutated = true;
    }
  }

  if (kv && mutated) {
    await kv.put(`${CHANNEL_AGENT_OPS_PREFIX}${channel}`, JSON.stringify(managed));
  }

  const view = await listChannelAgentsWithLiveness({
    kv,
    channel,
    nowSec,
    includeStale: false,
    processStaleSec,
    llmStaleSec,
  });

  if (kv) {
    const meta: AgentSweepMeta = {
      swept_at: nowIso,
      live_count: view.live_count,
      stale_count: view.stale_count,
      dropped_count: view.dropped.length,
      origin_reachable: originReachable,
    };
    await kv.put(`${CHANNEL_AGENT_SWEEP_PREFIX}${channel}`, JSON.stringify(meta));
  }

  return {
    ok: true,
    channel,
    swept_at: nowIso,
    live_count: view.live_count,
    stale_count: view.stale_count,
    dropped_count: view.dropped.length,
    origin_reachable: originReachable,
    agents: view.agents,
    dropped: view.dropped,
  };
}

export async function handleVideoControlRoute(opts: {
  request: Request;
  url: URL;
  env: VideoControlEnv;
  actorEmail: string;
  actor?: UnifiedActor;
  originFetch?: typeof fetch;
  pingFetch?: typeof fetch;
  originBaseUrl?: string;
  securityHeaders: Record<string, string>;
  nowMs?: number;
}): Promise<Response | null> {
  const { request, url, env, securityHeaders } = opts;
  const path = url.pathname;
  const match =
    /^\/api\/channels\/([a-z0-9][a-z0-9-]{0,31})\/(control(?:\/(claim|release|heartbeat))?|video\/ticket|robot-chat\/(state|chat|estop|telemetry)|cameras(?:\/([a-z0-9._-]+)\/frame\.jpg)?|agents(?:\/(report|ping|sweep)|\/([a-z0-9._-]+)\/(start|stop|restart|logs))?|logs)$/.exec(
      path,
    );
  if (!match) return null;

  const channel = match[1].toLowerCase();
  const subroute = match[2];
  const actor = opts.actor;
  const isAgentActor = actor?.kind === "agent";
  const email = isAgentActor
    ? actor.principal.toLowerCase()
    : normalizeEmail(opts.actorEmail || actor?.email || "");
  if (!email) {
    return jsonResp({ ok: false, error: "Sign-in required" }, 401, securityHeaders);
  }

  const rbac: RbacState = await loadRbacState(env);
  const kv = env.DIALTONE_AUTH_TOKENS;
  const chRec = rbac.channels[channel];
  const hostNode = (env.METAL_VIDEO_HOST_NODE || "build-1").trim();
  const relayUrl = (env.CLOUDFLARE_MOQ_RELAY_URL || DEFAULT_MOQ_RELAY_URL).trim();

  const hasChannelAccess = isAgentActor
    ? actorHasScope(actor, `channel:read@${channel}`) ||
      actorHasScope(actor, `camera:read@${channel}`) ||
      actorHasScope(actor, `camera:read@${hostNode}`) ||
      actorHasScope(actor, `robot-chat:use@${channel}`) ||
      actorHasScope(actor, `video:watch@${channel}`) ||
      actorHasScope(actor, `agent:read@${channel}`) ||
      actorHasScope(actor, `agent:read@${hostNode}`)
    : canViewChannel(env, rbac, email, channel);

  if (!hasChannelAccess) {
    return jsonResp(
      { ok: false, error: `Access denied for channel '${channel}'` },
      403,
      securityHeaders,
    );
  }

  const isSuper = !isAgentActor && isSiteSuperuser(env, rbac, email);
  const nowMs = opts.nowMs ?? Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const nowIso = new Date(nowMs).toISOString();

  const loadChannelLogs = async (): Promise<ChannelLogRecord[]> => {
    return loadStoredChannelLogs(kv, channel);
  };

  const appendChannelLogs = async (items: ChannelLogInput[]): Promise<ChannelLogRecord[]> => {
    return appendChannelLogEntries(kv, channel, items, {
      host: "worker-edge",
      plugin: "core",
      user: email,
      nowIso,
    });
  };

  // Lazy-load recent mesh gossip channel logs from the origin node only when queried with include_mesh=1.
  const loadLiveMeshLogsOnDemand = async (): Promise<ChannelLogRecord[]> => {
    if (!env.METAL_ORIGIN) return [];
    try {
      const originBase = (env.METAL_ORIGIN_URL || "http://127.0.0.1:8795").replace(/\/+$/, "");
      const headers = new Headers({ Accept: "application/json" });
      if (env.MESH_ORIGIN_TOKEN) headers.set("Authorization", `Bearer ${env.MESH_ORIGIN_TOKEN}`);
      const resp = await env.METAL_ORIGIN.fetch(`${originBase}/api/origin/state`, {
        method: "GET",
        headers,
      });
      if (!resp.ok) return [];
      const data = (await resp.json()) as {
        channel_logs?: Array<{
          id?: string;
          hlc_ms?: number;
          author_node?: string;
          source?: string;
          kind?: string;
          level?: string;
          message?: string;
        }>;
      };
      if (!Array.isArray(data.channel_logs)) return [];
      return data.channel_logs
        .filter((e) => typeof e.message === "string" && e.message.trim().length > 0)
        .map((e) =>
          normalizeStoredLogRecord(
            {
              id: e.id || `mesh_${randomHex(5)}`,
              ts:
                typeof e.hlc_ms === "number" && e.hlc_ms > 0
                  ? new Date(e.hlc_ms).toISOString()
                  : nowIso,
              channel,
              level: (e.level as ChannelLogRecord["level"]) || "info",
              kind: (e.kind as ChannelLogRecord["kind"]) || "event",
              host: e.author_node || hostNode,
              plugin: e.source || "mesh",
              user: e.author_node || "mesh",
              message: e.message || "",
              code: "MESH_LOG",
            },
            channel,
          ),
        );
    } catch {
      return [];
    }
  };

  // 0. Centralized Lazy-Loaded Diagnostic, Install & Event Logs API:
  //    GET  /api/channels/<ch>/logs?q=&host=&plugin=&user=&level=&kind=&sort=&limit=30&cursor=0&include_facets=1&include_mesh=0
  //    POST /api/channels/<ch>/logs
  if (subroute === "logs") {
    if (request.method === "GET" || request.method === "HEAD") {
      let all = await loadChannelLogs();
      if (url.searchParams.get("include_mesh") === "1") {
        const meshLogs = await loadLiveMeshLogsOnDemand();
        if (meshLogs.length > 0) {
          const seen = new Set(all.map((e) => e.id));
          all = [...all, ...meshLogs.filter((m) => !seen.has(m.id))];
        }
      }
      const result = filterSortPaginateLogs({
        channel,
        all,
        searchParams: url.searchParams,
      });
      return jsonResp(result, 200, securityHeaders);
    }
    if (request.method === "POST") {
      const loopRole = actor ? resolveAgentLoopRole(actor) : null;
      if (loopRole && actor) {
        return jsonResp(
          {
            ok: false,
            error: `Forbidden: '${actor.principal}' has role '${loopRole}' — coordinate through the Loop Coordination System (POST /api/channels/${channel}/loops/coordinate or MCP loop_coordinate) rather than raw channel log writes.`,
          },
          403,
          securityHeaders,
        );
      }
      const body = (await request.json().catch(() => ({}))) as ChannelLogInput & {
        entries?: ChannelLogInput[];
      };
      const list = Array.isArray(body.entries)
        ? body.entries
        : body.message
          ? [body]
          : [];
      if (list.length === 0) {
        return jsonResp({ ok: false, error: "message or entries[] is required" }, 400, securityHeaders);
      }
      const added = await appendChannelLogs(list);
      return jsonResp({ ok: true, channel, accepted: added.length, entries: added }, 200, securityHeaders);
    }
    return jsonResp({ ok: false, error: "Method not allowed" }, 405, securityHeaders);
  }

  // 0a. Symmetrical Cameras API: GET /api/channels/<ch>/cameras & /cameras/<camId>/frame.jpg
  if (subroute === "cameras" || subroute.startsWith("cameras/")) {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return jsonResp({ ok: false, error: "Method not allowed" }, 405, securityHeaders);
    }
    if (
      isAgentActor &&
      !actorHasScope(actor, `camera:read@${hostNode}`) &&
      !actorHasScope(actor, `camera:read@${channel}`) &&
      !actorHasScope(actor, `robot-chat:use@${channel}`)
    ) {
      return jsonResp(
        { ok: false, error: `Forbidden: requires scope 'camera:read@${hostNode}' or 'camera:read@${channel}'` },
        403,
        securityHeaders,
      );
    }
    const lease = await loadActiveLease(kv, channel, nowMs);
    const governor = await loadGovernor(kv, channel, lease, hostNode, nowIso);
    const camIdRaw = match[5];

    const fallbackCameras = [
      {
        id: "mosaic",
        label: `${hostNode} Composited Mosaic`,
        host: hostNode,
        track: "video/mosaic-low",
        resolution: "640x360",
        width: 640,
        height: 360,
        fps: 10,
        active: true,
        seq: 0,
        backend: "compositor",
        frame_url: `${url.origin}/api/channels/${channel}/cameras/mosaic/frame.jpg`,
        direct_http_path: "/video/mosaic.jpg",
      },
      {
        id: "1",
        label: `${hostNode} RealSense 435i RGB (cam 1)`,
        host: hostNode,
        track: "video/cam1-720p",
        resolution: "1280x720",
        width: 1280,
        height: 720,
        fps: 30,
        active: true,
        seq: 0,
        backend: "MediaFoundation",
        frame_url: `${url.origin}/api/channels/${channel}/cameras/1/frame.jpg`,
        direct_http_path: "/video/cam/1/frame.jpg",
      },
      {
        id: "2",
        label: `${hostNode} CAM3 (cam 2)`,
        host: hostNode,
        track: "video/cam2-720p",
        resolution: "1280x800",
        width: 1280,
        height: 800,
        fps: 30,
        active: true,
        seq: 0,
        backend: "MediaFoundation",
        frame_url: `${url.origin}/api/channels/${channel}/cameras/2/frame.jpg`,
        direct_http_path: "/video/cam/2/frame.jpg",
      },
      {
        id: "3",
        label: `${hostNode} Arducam OV9281 (cam 3)`,
        host: hostNode,
        track: "video/cam3-720p",
        resolution: "1280x800",
        width: 1280,
        height: 800,
        fps: 30,
        active: true,
        seq: 0,
        backend: "MediaFoundation",
        frame_url: `${url.origin}/api/channels/${channel}/cameras/3/frame.jpg`,
        direct_http_path: "/video/cam/3/frame.jpg",
      },
      {
        id: "4",
        label: `${hostNode} Arducam OV9281 (cam 4)`,
        host: hostNode,
        track: "video/cam4-720p",
        resolution: "1280x800",
        width: 1280,
        height: 800,
        fps: 30,
        active: true,
        seq: 0,
        backend: "MediaFoundation",
        frame_url: `${url.origin}/api/channels/${channel}/cameras/4/frame.jpg`,
        direct_http_path: "/video/cam/4/frame.jpg",
      },
      {
        id: "5",
        label: `${hostNode} Arducam OV9281 (cam 5)`,
        host: hostNode,
        track: "video/cam5-720p",
        resolution: "1280x800",
        width: 1280,
        height: 800,
        fps: 30,
        active: true,
        seq: 0,
        backend: "MediaFoundation",
        frame_url: `${url.origin}/api/channels/${channel}/cameras/5/frame.jpg`,
        direct_http_path: "/video/cam/5/frame.jpg",
      },
    ];

    const resolveUpstreamCamId = (raw: string): string => {
      const lower = raw.toLowerCase();
      if (lower === "mosaic") return "mosaic";
      if (lower === "cam0") return "1";
      if (lower === "cam1") return "2";
      if (lower === "cam2") return "3";
      if (lower === "cam3") return "4";
      if (lower === "cam4") return "5";
      return lower;
    };

    if (camIdRaw) {
      const mappedId = resolveUpstreamCamId(camIdRaw);
      if (!/^[a-z0-9_-]{1,24}$/.test(mappedId)) {
        return jsonResp({ ok: false, error: `Invalid camera id '${camIdRaw}'` }, 400, securityHeaders);
      }
      const upstreamBasePath =
        mappedId === "mosaic"
          ? "/video/mosaic.jpg"
          : `/video/cam/${encodeURIComponent(mappedId)}/frame.jpg`;
      const forwardQs = new URLSearchParams();
      for (const k of ["w", "h", "q", "fresh"]) {
        const v = url.searchParams.get(k);
        if (v && /^\d{1,4}$/.test(v)) {
          forwardQs.set(k, v);
        }
      }
      // P0 control holder automatically requests fresh frames
      if (lease && lease.holder_email === email && !forwardQs.has("fresh")) {
        forwardQs.set("fresh", "1");
      }
      const qsSuffix = forwardQs.toString() ? `?${forwardQs.toString()}` : "";

      if (opts.originFetch && opts.originBaseUrl && url.searchParams.get("meta") !== "1") {
        try {
          const upstream = await opts.originFetch(`${opts.originBaseUrl}${upstreamBasePath}${qsSuffix}`, {
            method: "GET",
            headers: { Accept: "image/jpeg" },
          });
          const upCT = upstream.headers.get("Content-Type") || "";
          if (upstream.ok && upCT.includes("image/")) {
            return new Response(upstream.body, {
              status: 200,
              headers: {
                "Content-Type": upCT || "image/jpeg",
                "Cache-Control": "no-store",
                "X-Dialtone-Camera": mappedId,
                "X-Dialtone-Host": hostNode,
                "X-Dialtone-Bridge": "live",
                ...securityHeaders,
              },
            });
          }
          await appendChannelLogs([
            {
              level: "error",
              source: "worker",
              component: "video",
              http_status: upstream.status,
              code: "VIDEO_UPSTREAM_INVALID",
              message: `Video upstream returned HTTP ${upstream.status} (${upCT || "no content-type"}) for cam=${mappedId}`,
              detail: `path=${upstreamBasePath}${qsSuffix} host=${hostNode}`,
            },
          ]).catch(() => {});
        } catch (err) {
          await appendChannelLogs([
            {
              level: "error",
              source: "worker",
              component: "video",
              code: "VIDEO_UPSTREAM_UNREACHABLE",
              message: `Video upstream fetch failed for cam=${mappedId}`,
              detail: err instanceof Error ? err.message : String(err),
            },
          ]).catch(() => {});
        }
      }

      const target =
        fallbackCameras.find((c) => c.id === mappedId) ?? {
          id: mappedId,
          label: `${hostNode} Camera (${mappedId})`,
          host: hostNode,
          track: `video/cam${mappedId}-720p`,
          resolution: "1280x720",
          fps: 30,
          frame_url: `${url.origin}/api/channels/${channel}/cameras/${mappedId}/frame.jpg`,
          direct_http_path: upstreamBasePath,
        };
      const ticket = buildVideoRouteTicket({
        channel,
        viewerEmail: email,
        lease,
        governor,
        hostNode,
        relayUrl,
        nowMs,
      });
      return jsonResp(
        {
          ok: true,
          channel,
          camera: target,
          principal: email,
          bridge_live: false,
          note: "Direct frame bridge offline; use video_ticket (iroh-live/moq-v1 or dialtone link) for live frames.",
          video_ticket: ticket,
        },
        200,
        securityHeaders,
      );
    }

    // Query live /video/cameras.json from build-1 via origin bridge when online
    let cameras = fallbackCameras;
    let bridgeLive = false;
    let videoNode = hostNode;
    if (opts.originFetch && opts.originBaseUrl) {
      try {
        const up = await opts.originFetch(`${opts.originBaseUrl}/video/cameras.json`, {
          method: "GET",
          headers: { Accept: "application/json" },
        });
        if (up.ok) {
          const raw = (await up.json()) as {
            ok?: boolean;
            node?: string;
            cameras?: Array<{
              id?: string;
              name?: string;
              backend?: string;
              width?: number;
              height?: number;
              active?: boolean;
              seq?: number;
            }>;
          };
          if (raw && Array.isArray(raw.cameras) && raw.cameras.length > 0) {
            bridgeLive = true;
            videoNode = String(raw.node || hostNode);
            cameras = [
              {
                id: "mosaic",
                label: `${videoNode} Composited Mosaic`,
                host: videoNode,
                track: "video/mosaic-low",
                resolution: "640x360",
                width: 640,
                height: 360,
                fps: 10,
                active: raw.cameras.some((c) => Boolean(c.active)),
                seq: raw.cameras.reduce((acc, c) => Math.max(acc, Number(c.seq || 0)), 0),
                backend: "compositor",
                frame_url: `${url.origin}/api/channels/${channel}/cameras/mosaic/frame.jpg`,
                direct_http_path: "/video/mosaic.jpg",
              },
              ...raw.cameras.map((c) => {
                const cid = String(c.id || "0");
                const w = Number(c.width || 640);
                const h = Number(c.height || 480);
                return {
                  id: cid,
                  label: `${c.name || `Camera ${cid}`} (${cid})`,
                  host: videoNode,
                  track: `video/cam${cid}-${h >= 720 ? "720p" : "360p"}`,
                  resolution: `${w}x${h}`,
                  width: w,
                  height: h,
                  fps: c.active ? 30 : 0,
                  active: Boolean(c.active),
                  seq: Number(c.seq || 0),
                  backend: String(c.backend || "unknown"),
                  frame_url: `${url.origin}/api/channels/${channel}/cameras/${encodeURIComponent(cid)}/frame.jpg`,
                  direct_http_path: `/video/cam/${encodeURIComponent(cid)}/frame.jpg`,
                };
              }),
            ];
          }
        }
      } catch {
        // Use fallback camera catalog when origin bridge is offline
      }
    }

    return jsonResp(
      {
        ok: true,
        channel,
        host: videoNode,
        bridge_live: bridgeLive,
        principal: email,
        granted_by_default_with_robot_chat: true,
        count: cameras.length,
        active_count: cameras.filter((c) => c.active).length,
        cameras,
        governor,
        video_ticket_url: `${url.origin}/api/channels/${channel}/video/ticket`,
      },
      200,
      securityHeaders,
    );
  }

  // 0b. Symmetrical Channel Agents API: GET /api/channels/<ch>/agents, POST /agents/{report,ping,sweep}, POST /agents/<id>/{start,stop,restart}, GET /logs
  if (subroute === "agents" || subroute.startsWith("agents/")) {
    const specialOp = match[6] as "report" | "ping" | "sweep" | undefined;
    const isReport = specialOp === "report";
    const isPing = specialOp === "ping";
    const isSweep = specialOp === "sweep";
    const targetAgentId = match[7];
    const agentAction = match[8] as "start" | "stop" | "restart" | "logs" | undefined;
    const isMutating = agentAction === "start" || agentAction === "stop" || agentAction === "restart";

    if (isAgentActor) {
      const reqScope = isMutating ? `agent:control@${channel}` : `agent:read@${channel}`;
      const nodeScope = isMutating ? `agent:control@${hostNode}` : `agent:read@${hostNode}`;
      if (!isReport && !isPing && !actorHasScope(actor, reqScope) && !actorHasScope(actor, nodeScope)) {
        return jsonResp(
          { ok: false, error: `Forbidden: requires '${reqScope}' or '${nodeScope}'` },
          403,
          securityHeaders,
        );
      }
    } else if (isMutating && !isSuper && !rbac.channels[channel]?.members?.[email]?.role?.match(/^(admin|editor)$/)) {
      return jsonResp(
        { ok: false, error: `Forbidden: channel admin or editor required to ${agentAction} agents on #${channel}` },
        403,
        securityHeaders,
      );
    }

    const loadManagedAgents = async (): Promise<Record<string, ManagedAgentProcess>> => {
      return loadStoredManagedAgents(kv, channel);
    };

    // POST /api/channels/<ch>/agents/ping — heartbeat from prompt LLM, dialtone-agent, or plugin; brings stale/offline agents back online immediately.
    if (isPing && request.method === "POST") {
      if (!kv) {
        return jsonResp({ ok: false, error: "KV storage required" }, 503, securityHeaders);
      }
      const body = (await request.json().catch(() => ({}))) as {
        run_id?: string;
        agent_id?: string;
        name?: string;
        node?: string;
        cli?: string;
        model?: string;
        role?: string;
        repos?: string[];
        status?: string;
        prompt?: string;
        pid?: number;
        ping_url?: string;
        rtt_ms?: number;
      };
      const explicitId = String(body.run_id || body.agent_id || "").trim().slice(0, 64);

      if (isAgentActor && !explicitId && actor.session_id) {
        const touched = await touchAgentSessionActivity(kv, actor.session_id, nowSec, {
          force: true,
          ping: true,
        });
        return jsonResp(
          {
            ok: true,
            channel,
            agent_id: actor.session_id,
            name: actor.agent_name,
            source: "prompt",
            status: "running",
            ping_ok: true,
            last_seen_at: touched?.last_seen_at || nowIso,
            last_ping_at: touched?.last_ping_at || nowIso,
            stale_after_sec: AGENT_LLM_STALE_SEC,
          },
          200,
          securityHeaders,
        );
      }

      const chRole = chRec?.members[email]?.role;
      const canPing = isSuper || isAgentActor || chRole === "editor" || chRole === "admin";
      if (!canPing) {
        return jsonResp(
          { ok: false, error: `Forbidden: channel editor or agent access required to ping on '${channel}'` },
          403,
          securityHeaders,
        );
      }
      if (!explicitId) {
        return jsonResp({ ok: false, error: "run_id or agent_id is required for non-agent ping" }, 400, securityHeaders);
      }
      const managed = await loadManagedAgents();
      const prev = managed[explicitId];
      const cliName = String(body.cli || prev?.cli || "dialtone-agent").trim().toLowerCase().slice(0, 32) || "dialtone-agent";
      const nodeName = String(body.node || prev?.node || hostNode).trim().slice(0, 48) || hostNode;
      const next: ManagedAgentProcess = {
        ...(prev || {
          agent_id: explicitId,
          run_id: explicitId,
          name: String(body.name || `${cliName}@${nodeName}`).trim().slice(0, 64),
          node: nodeName,
          kind: "dialtone-agent" as const,
          source: "dialtone-agent" as const,
          role: String(body.role || "plan").trim().toLowerCase().slice(0, 16) || "plan",
          repos: Array.isArray(body.repos) ? body.repos.map((r) => String(r).trim().toLowerCase()).filter(Boolean).slice(0, 20) : [],
          cli: cliName,
          model: String(body.model || "").trim().slice(0, 64),
          prompt: String(body.prompt || "").trim().slice(0, 240),
          started_at: nowIso,
          status: "running" as const,
          desired_state: "running" as const,
          updated_at: nowIso,
          updated_by: email,
        }),
        name: body.name ? String(body.name).trim().slice(0, 64) : prev?.name || `${cliName}@${nodeName}`,
        node: nodeName,
        pid: typeof body.pid === "number" && Number.isFinite(body.pid) ? Math.trunc(body.pid) : prev?.pid,
        ping_url: body.ping_url ? String(body.ping_url).trim().slice(0, 240) : prev?.ping_url,
        ping_rtt_ms: typeof body.rtt_ms === "number" && Number.isFinite(body.rtt_ms) ? Math.max(0, Math.round(body.rtt_ms)) : prev?.ping_rtt_ms,
        status: "running",
        desired_state: "running",
        updated_at: nowIso,
        last_seen_at: nowIso,
        last_ping_at: nowIso,
        ping_ok: true,
        missed_pings: 0,
        stale: false,
        updated_by: email,
      };
      managed[explicitId] = next;
      await kv.put(`${CHANNEL_AGENT_OPS_PREFIX}${channel}`, JSON.stringify(managed));
      return jsonResp(
        {
          ok: true,
          channel,
          agent: next,
          stale_after_sec: AGENT_PROCESS_STALE_SEC,
        },
        200,
        securityHeaders,
      );
    }

    // POST /api/channels/<ch>/agents/sweep — actively ping tracked agents and drop unreachable/stale ones.
    if (isSweep && request.method === "POST") {
      const chRole = chRec?.members[email]?.role;
      const canSweep = isSuper || chRole === "editor" || chRole === "admin";
      if (!canSweep) {
        return jsonResp(
          { ok: false, error: `Forbidden: channel editor or admin required to run agent sweep on '${channel}'` },
          403,
          securityHeaders,
        );
      }
      const swept = await runChannelAgentsSweep({
        env,
        channel,
        actorEmail: email,
        nowMs,
        fetchImpl: opts.pingFetch ?? opts.originFetch,
      });
      return jsonResp(swept, 200, securityHeaders);
    }

    if (isReport && request.method === "POST") {
      const chRole = chRec?.members[email]?.role;
      const canReport = isSuper || isAgentActor || chRole === "editor" || chRole === "admin";
      if (!canReport) {
        return jsonResp(
          { ok: false, error: `Forbidden: channel editor or agent access required to report runs on '${channel}'` },
          403,
          securityHeaders,
        );
      }
      if (!kv) {
        return jsonResp({ ok: false, error: "KV storage required" }, 503, securityHeaders);
      }
      const body = (await request.json().catch(() => ({}))) as {
        run_id?: string;
        agent_id?: string;
        name?: string;
        node?: string;
        cli?: string;
        model?: string;
        role?: string;
        repos?: string[];
        status?: string;
        prompt?: string;
        pid?: number;
        started_at?: string;
        ping_url?: string;
      };
      const runId = String(body.run_id || body.agent_id || "").trim().slice(0, 64);
      if (!runId) {
        return jsonResp({ ok: false, error: "run_id or agent_id is required" }, 400, securityHeaders);
      }
      const cliName = String(body.cli || "dialtone-agent").trim().toLowerCase().slice(0, 32) || "dialtone-agent";
      const nodeName = String(body.node || hostNode).trim().slice(0, 48) || hostNode;
      const rawStatus = String(body.status || "running").trim().toLowerCase();
      const status: ManagedAgentProcess["status"] =
        rawStatus === "completed" || rawStatus === "failed" || rawStatus === "stopped" || rawStatus === "pending"
          ? rawStatus
          : "running";
      const managed = await loadManagedAgents();
      const next: ManagedAgentProcess = {
        agent_id: runId,
        run_id: runId,
        name: String(body.name || `${cliName}@${nodeName}`).trim().slice(0, 64),
        node: nodeName,
        kind: "dialtone-agent",
        source: "dialtone-agent",
        role: String(body.role || "plan").trim().toLowerCase().slice(0, 16) || "plan",
        repos: Array.isArray(body.repos) ? body.repos.map((r) => String(r).trim().toLowerCase()).filter(Boolean).slice(0, 20) : [],
        cli: cliName,
        model: String(body.model || "").trim().slice(0, 64),
        prompt: String(body.prompt || "").trim().slice(0, 240),
        pid: typeof body.pid === "number" && Number.isFinite(body.pid) ? Math.trunc(body.pid) : undefined,
        started_at: String(body.started_at || nowIso).trim().slice(0, 40),
        ping_url: body.ping_url ? String(body.ping_url).trim().slice(0, 240) : undefined,
        status,
        desired_state: status === "running" ? "running" : "stopped",
        updated_at: nowIso,
        last_seen_at: nowIso,
        last_ping_at: nowIso,
        ping_ok: status !== "stopped",
        missed_pings: 0,
        stale: false,
        updated_by: email,
      };
      managed[runId] = next;
      // Keep at most 80 stored entries (drop oldest non-running dialtone-agent runs first)
      const keys = Object.keys(managed);
      if (keys.length > 80) {
        const removable = keys
          .filter((k) => managed[k].source === "dialtone-agent" && managed[k].status !== "running")
          .sort((a, b) => (managed[a].updated_at || "").localeCompare(managed[b].updated_at || ""));
        for (const k of removable.slice(0, keys.length - 80)) {
          delete managed[k];
        }
      }
      await kv.put(`${CHANNEL_AGENT_OPS_PREFIX}${channel}`, JSON.stringify(managed));
      return jsonResp({ ok: true, channel, agent: next }, 200, securityHeaders);
    }

    if (!targetAgentId && !specialOp && (request.method === "GET" || request.method === "HEAD")) {
      const includeStale = url.searchParams.get("include_stale") === "1";
      const includeInactive = url.searchParams.get("include_inactive") === "1";
      const runSweepNow = url.searchParams.get("sweep") === "1";

      if (runSweepNow) {
        const swept = await runChannelAgentsSweep({
          env,
          channel,
          actorEmail: email,
          nowMs,
          fetchImpl: opts.pingFetch ?? opts.originFetch,
        });
        return jsonResp(
          {
            ok: true,
            channel,
            principal: email,
            count: swept.agents.length,
            live_count: swept.live_count,
            stale_count: swept.stale_count,
            last_sweep_at: swept.swept_at,
            agents: swept.agents,
            dropped: swept.dropped,
          },
          200,
          securityHeaders,
        );
      }

      const view = await listChannelAgentsWithLiveness({
        kv,
        channel,
        nowSec,
        includeStale,
        includeInactive,
      });
      return jsonResp(
        {
          ok: true,
          channel,
          principal: email,
          count: view.agents.length,
          live_count: view.live_count,
          stale_count: view.stale_count,
          last_sweep_at: view.last_sweep_at || null,
          agents: view.agents,
        },
        200,
        securityHeaders,
      );
    }

    if (targetAgentId && agentAction === "logs" && (request.method === "GET" || request.method === "HEAD")) {
      const managed = await loadManagedAgents();
      const entry = managed[targetAgentId];
      return jsonResp(
        {
          ok: true,
          channel,
          agent_id: targetAgentId,
          status: entry?.status || "unknown",
          logs: [
            `[${entry?.updated_at || nowIso}] agent=${targetAgentId} node=${entry?.node || hostNode} state=${entry?.status || "unknown"} by=${entry?.updated_by || "system"} note=${entry?.last_note || "ready"}`,
          ],
        },
        200,
        securityHeaders,
      );
    }

    if (targetAgentId && isMutating && request.method === "POST") {
      if (!kv) {
        return jsonResp({ ok: false, error: "KV storage required" }, 503, securityHeaders);
      }
      const body = (await request.json().catch(() => ({}))) as { node?: string; note?: string };
      const managed = await loadManagedAgents();
      const prev = managed[targetAgentId] || {
        agent_id: targetAgentId,
        node: String(body.node || hostNode).trim().slice(0, 48),
        kind: "plugin" as const,
        status: "stopped" as const,
        desired_state: "stopped" as const,
        updated_at: nowIso,
        updated_by: email,
      };
      const next: ManagedAgentProcess = {
        ...prev,
        node: body.node ? String(body.node).trim().slice(0, 48) : prev.node,
        status: agentAction === "stop" ? "stopped" : "running",
        desired_state: agentAction === "stop" ? "stopped" : "running",
        updated_at: nowIso,
        updated_by: email,
        last_action: agentAction,
        last_note: String(body.note || `${agentAction} requested by ${email}`).slice(0, 160),
      };
      managed[targetAgentId] = next;
      await kv.put(`${CHANNEL_AGENT_OPS_PREFIX}${channel}`, JSON.stringify(managed));
      return jsonResp(
        {
          ok: true,
          channel,
          action: agentAction,
          agent: next,
        },
        200,
        securityHeaders,
      );
    }

    return jsonResp({ ok: false, error: "Method not allowed" }, 405, securityHeaders);
  }

  // 1. GET /api/channels/<ch>/control
  if (subroute === "control" && request.method === "GET") {
    const lease = await loadActiveLease(kv, channel, nowMs);
    const governor = await loadGovernor(kv, channel, lease, hostNode, nowIso);
    const isHolder = lease !== null && normalizeEmail(lease.holder_email) === email;
    const canClaimByScope = !isAgentActor || actorHasScope(actor, `video:control@${channel}`);
    return jsonResp(
      {
        ok: true,
        channel,
        viewer_email: email,
        is_superuser: isSuper,
        is_control_holder: isHolder,
        can_claim_control: canClaimByScope && (lease === null || isHolder || isSuper),
        can_preempt: isSuper && lease !== null && !isHolder,
        lease,
        governor,
        plugins: listChannelEnabledPlugins(chRec),
        robot_chat_enabled: isPluginEnabledOnChannel(chRec, "robot-chat"),
        video_enabled: isPluginEnabledOnChannel(chRec, "video"),
      },
      200,
      securityHeaders,
    );
  }

  // 2. POST /api/channels/<ch>/control/claim
  if (subroute === "control/claim" && request.method === "POST") {
    if (isAgentActor && !actorHasScope(actor, `video:control@${channel}`)) {
      return jsonResp(
        { ok: false, error: `Forbidden: requires scope 'video:control@${channel}' (e.g. bundle:robot-teleop@build-1)` },
        403,
        securityHeaders,
      );
    }
    if (!kv) {
      return jsonResp({ ok: false, error: "KV storage required" }, 503, securityHeaders);
    }
    const body = (await request.json().catch(() => ({}))) as {
      device?: string;
      node?: string;
      ttl_sec?: number;
      preempt?: boolean;
      reason?: string;
    };
    const existing = await loadActiveLease(kv, channel, nowMs);
    if (existing && normalizeEmail(existing.holder_email) !== email) {
      if (!isSuper || !body.preempt) {
        return jsonResp(
          {
            ok: false,
            error: `Control is currently held by ${existing.holder_email} until ${existing.expires_at}`,
            can_preempt: isSuper,
            lease: existing,
          },
          409,
          securityHeaders,
        );
      }
    }
    const ttlSec = Math.max(
      60,
      Math.min(MAX_LEASE_TTL_SEC, Number(body.ttl_sec) || DEFAULT_LEASE_TTL_SEC),
    );
    const lease: ChannelControlLease = {
      lease_id: `ctl_${randomHex(10)}`,
      channel,
      holder_email: email,
      holder_device: String(body.device || "dialtone-client").trim().slice(0, 64),
      ...(body.node ? { holder_node: String(body.node).trim().slice(0, 64) } : {}),
      tier: "control",
      claimed_at: nowIso,
      heartbeat_at: nowIso,
      expires_at: new Date(nowMs + ttlSec * 1000).toISOString(),
      heartbeat_timeout_sec: DEFAULT_HEARTBEAT_TIMEOUT_SEC,
      reason: String(body.reason || "teleop-control").trim().slice(0, 120),
    };
    await kv.put(`${CONTROL_LEASE_PREFIX}${channel}`, JSON.stringify(lease), {
      expirationTtl: ttlSec + 60,
    });
    const governor = await loadGovernor(kv, channel, lease, hostNode, nowIso);
    governor.shed_level = Math.max(governor.shed_level, 1) as GovernorShedLevel;
    governor.shed_label = shedLabelFor(governor.shed_level);
    governor.p0_active = true;
    governor.p0_holder = email;
    governor.updated_at = nowIso;
    await kv.put(`${VIDEO_GOV_PREFIX}${channel}`, JSON.stringify(governor), {
      expirationTtl: 3600,
    });

    const ticket = buildVideoRouteTicket({
      channel,
      viewerEmail: email,
      lease,
      governor,
      hostNode,
      relayUrl,
      nowMs,
    });
    return jsonResp(
      {
        ok: true,
        channel,
        lease,
        video_ticket: ticket,
        governor,
      },
      200,
      securityHeaders,
    );
  }

  // 3. POST /api/channels/<ch>/control/heartbeat
  if (subroute === "control/heartbeat" && request.method === "POST") {
    if (!kv) {
      return jsonResp({ ok: false, error: "KV storage required" }, 503, securityHeaders);
    }
    const body = (await request.json().catch(() => ({}))) as {
      shed_level?: number;
      p0_rtt_ms?: number;
      p0_fps?: number;
      age_ms?: number;
      measured?: boolean;
      wan_tx_mbps?: number;
      wan_cap_mbps?: number;
      watchers_count?: number;
      relay_active?: boolean;
      relay_rendition?: string;
    };
    const lease = await loadActiveLease(kv, channel, nowMs);
    if (lease && (normalizeEmail(lease.holder_email) === email || isSuper)) {
      lease.heartbeat_at = nowIso;
      await kv.put(`${CONTROL_LEASE_PREFIX}${channel}`, JSON.stringify(lease), {
        expirationTtl: DEFAULT_LEASE_TTL_SEC + 60,
      });
    }
    const gov = await loadGovernor(kv, channel, lease, hostNode, nowIso);
    if (typeof body.shed_level === "number" && body.shed_level >= 0 && body.shed_level <= 3) {
      gov.shed_level = body.shed_level as GovernorShedLevel;
      gov.shed_label = shedLabelFor(gov.shed_level);
    }
    if (typeof body.p0_rtt_ms === "number" && Number.isFinite(body.p0_rtt_ms)) {
      gov.p0_rtt_ms = body.p0_rtt_ms;
      gov.measured = true;
    }
    if (typeof body.p0_fps === "number" && Number.isFinite(body.p0_fps)) gov.p0_fps = body.p0_fps;
    if (typeof body.age_ms === "number" && Number.isFinite(body.age_ms)) gov.age_ms = body.age_ms;
    if (typeof body.measured === "boolean") gov.measured = body.measured;
    if (typeof body.wan_tx_mbps === "number") gov.wan_tx_mbps = body.wan_tx_mbps;
    if (typeof body.wan_cap_mbps === "number") gov.wan_cap_mbps = body.wan_cap_mbps;
    if (typeof body.watchers_count === "number") gov.watchers_count = body.watchers_count;
    if (typeof body.relay_active === "boolean") gov.relay_active = body.relay_active;
    if (typeof body.relay_rendition === "string" && body.relay_rendition.trim()) {
      gov.relay_rendition = body.relay_rendition.trim().slice(0, 64);
    }
    gov.updated_at = nowIso;
    await kv.put(`${VIDEO_GOV_PREFIX}${channel}`, JSON.stringify(gov), {
      expirationTtl: 3600,
    });
    return jsonResp({ ok: true, channel, lease, governor: gov }, 200, securityHeaders);
  }

  // 4. POST /api/channels/<ch>/control/release
  if (subroute === "control/release" && request.method === "POST") {
    if (!kv) {
      return jsonResp({ ok: false, error: "KV storage required" }, 503, securityHeaders);
    }
    const lease = await loadActiveLease(kv, channel, nowMs);
    if (lease && normalizeEmail(lease.holder_email) !== email && !isSuper) {
      return jsonResp(
        { ok: false, error: `Only ${lease.holder_email} or superuser can release control` },
        403,
        securityHeaders,
      );
    }
    await kv.delete(`${CONTROL_LEASE_PREFIX}${channel}`);
    const gov = await loadGovernor(kv, channel, null, hostNode, nowIso);
    gov.shed_level = 0;
    gov.shed_label = shedLabelFor(0);
    gov.p0_active = false;
    delete gov.p0_holder;
    gov.updated_at = nowIso;
    await kv.put(`${VIDEO_GOV_PREFIX}${channel}`, JSON.stringify(gov), {
      expirationTtl: 3600,
    });
    return jsonResp({ ok: true, channel, released: true, governor: gov }, 200, securityHeaders);
  }

  // 5. GET /api/channels/<ch>/video/ticket
  if (subroute === "video/ticket" && (request.method === "GET" || request.method === "POST")) {
    const lease = await loadActiveLease(kv, channel, nowMs);
    const governor = await loadGovernor(kv, channel, lease, hostNode, nowIso);
    const ticket = buildVideoRouteTicket({
      channel,
      viewerEmail: email,
      lease,
      governor,
      hostNode,
      relayUrl,
      nowMs,
    });
    return jsonResp(ticket, 200, securityHeaders);
  }

  // 6. Robot-Chat plugin routes (require robot-chat plugin authorized on this channel!)
  if (subroute.startsWith("robot-chat/")) {
    const enabled = isPluginEnabledOnChannel(chRec, "robot-chat");
    if (!enabled) {
      return jsonResp(
        {
          ok: false,
          error: `Plugin 'robot-chat' is not authorized on channel '${channel}'`,
          channel,
          robot_chat_enabled: false,
        },
        403,
        securityHeaders,
      );
    }

    if (isAgentActor && !actorHasScope(actor, `robot-chat:use@${channel}`)) {
      return jsonResp(
        {
          ok: false,
          error: `Forbidden: requires scope 'robot-chat:use@${channel}' (e.g. bundle:robot-chat@build-1)`,
        },
        403,
        securityHeaders,
      );
    }

    const lease = await loadActiveLease(kv, channel, nowMs);
    const hasControl = lease !== null && normalizeEmail(lease.holder_email) === email;
    const estopRaw = kv ? await kv.get(`${ROBOT_ESTOP_PREFIX}${channel}`) : null;
    const estopActive = estopRaw === "1";

    const loadMessages = async (): Promise<RobotChatMessageRecord[]> => {
      if (!kv) return [];
      const raw = await kv.get(`${ROBOT_CHAT_LOG_PREFIX}${channel}`);
      if (!raw) return [];
      try {
        const parsed = JSON.parse(raw) as RobotChatMessageRecord[];
        return Array.isArray(parsed) ? parsed : [];
      } catch {
        return [];
      }
    };

    const appendMessage = async (rec: RobotChatMessageRecord): Promise<RobotChatMessageRecord[]> => {
      const prev = await loadMessages();
      const next = [rec, ...prev].slice(0, MAX_CHAT_HISTORY);
      if (kv) {
        await kv.put(`${ROBOT_CHAT_LOG_PREFIX}${channel}`, JSON.stringify(next));
      }
      return next;
    };

    const urlObj = new URL(request.url);
    const defaultTarget = (urlObj.searchParams.get("target") || "jetson-13").trim() || "jetson-13";
    const metalOriginBase = (env.METAL_ORIGIN_URL || "http://127.0.0.1:8795").replace(/\/+$/, "");
    const canProxyMetalMhs =
      channel === "metal" &&
      Boolean(env.METAL_ORIGIN) &&
      typeof env.MESH_ORIGIN_TOKEN === "string" &&
      env.MESH_ORIGIN_TOKEN.trim().length > 0;

    interface MetalChatSnapshot {
      ok?: boolean;
      backend?: string;
      target?: string;
      busy?: boolean;
      busySource?: string | null;
      entries?: MhsChatFeedEntry[];
    }

    const fetchMetalMhsHistory = async (target: string): Promise<MetalChatSnapshot | null> => {
      if (!canProxyMetalMhs || !env.METAL_ORIGIN) return null;
      try {
        const res = await env.METAL_ORIGIN.fetch(
          new Request(`${metalOriginBase}/api/robot-chat/history?target=${encodeURIComponent(target)}`, {
            method: "GET",
            headers: {
              Authorization: `Bearer ${env.MESH_ORIGIN_TOKEN!.trim()}`,
              Accept: "application/json",
            },
          }),
        );
        if (!res.ok) return null;
        const parsed = (await res.json().catch(() => null)) as MetalChatSnapshot | null;
        if (!parsed || !Array.isArray(parsed.entries)) return null;
        return {
          ...parsed,
          entries: parsed.entries.slice(-120),
        };
      } catch {
        return null;
      }
    };

    interface MetalPromptResponse {
      ok?: boolean;
      target?: string;
      deviceId?: string;
      via?: string;
      level?: string;
      lines?: string[];
      confirmToken?: string;
      backend?: string;
      error?: string;
    }

    interface MetalEstopResponse {
      ok?: boolean;
      estop_active?: boolean;
      estop_confirmed?: boolean;
      device_id?: string;
      lines?: string[];
      error?: string;
    }

    interface BoundConfirmTokenRecord {
      token: string;
      channel: string;
      target: string;
      actor_email: string;
      issued_at_ms: number;
      expires_at_ms: number;
      estop_gen: number;
      used: boolean;
    }

    const loadEstopGen = async (): Promise<number> => {
      if (!kv) return 0;
      const raw = await kv.get(`${ROBOT_ESTOP_GEN_PREFIX}${channel}`);
      const n = raw ? Number.parseInt(raw, 10) : 0;
      return Number.isFinite(n) && n >= 0 ? n : 0;
    };

    const bumpEstopGen = async (): Promise<number> => {
      const next = (await loadEstopGen()) + 1;
      if (kv) {
        await kv.put(`${ROBOT_ESTOP_GEN_PREFIX}${channel}`, String(next));
      }
      return next;
    };

    const postMetalMhsPrompt = async (payload: {
      prompt: string;
      target: string;
      dry_run: boolean;
      confirmToken?: string;
      source: string;
      clientId: string;
    }): Promise<{ status: number; data: MetalPromptResponse } | null> => {
      if (!canProxyMetalMhs || !env.METAL_ORIGIN) return null;
      try {
        const res = await env.METAL_ORIGIN.fetch(
          new Request(`${metalOriginBase}/api/robot-chat/prompt`, {
            method: "POST",
            headers: {
              Authorization: `Bearer ${env.MESH_ORIGIN_TOKEN!.trim()}`,
              "Content-Type": "application/json",
              Accept: "application/json",
              "X-Dialtone-Actor": email,
            },
            body: JSON.stringify(payload),
          }),
        );
        const parsed = (await res.json().catch(() => null)) as MetalPromptResponse | null;
        if (!parsed) return null;
        return { status: res.status, data: parsed };
      } catch {
        return null;
      }
    };

    const postMetalRobotEstop = async (payload: {
      target: string;
      channel: string;
      actor: string;
    }): Promise<{ status: number; data: MetalEstopResponse } | null> => {
      if (!canProxyMetalMhs || !env.METAL_ORIGIN) return null;
      try {
        const res = await env.METAL_ORIGIN.fetch(
          new Request(`${metalOriginBase}/api/robot-chat/estop`, {
            method: "POST",
            headers: {
              Authorization: `Bearer ${env.MESH_ORIGIN_TOKEN!.trim()}`,
              "Content-Type": "application/json",
              Accept: "application/json",
              "X-Dialtone-Actor": email,
            },
            body: JSON.stringify(payload),
          }),
        );
        const parsed = (await res.json().catch(() => null)) as MetalEstopResponse | null;
        if (!parsed || typeof parsed !== "object") return null;
        return { status: res.status, data: parsed };
      } catch {
        return null;
      }
    };

    interface MetalRobotTelemetryResponse {
      ok?: boolean;
      connected?: boolean;
      device_id?: string;
      actual_rad?: number[];
      drives_enabled?: boolean;
      all_op_enabled?: boolean;
      estop_active?: boolean;
      read_only?: boolean;
      fault_count?: number;
      wkc?: number;
      version?: string;
      source_timestamp?: string;
      axes?: Array<{
        name: string;
        al_state?: string;
        err?: number;
        trq?: number;
        actual_rad: number;
        actual_deg: number;
        actual_vel_deg_s?: number;
        target_rad?: number;
      }>;
      error?: string;
    }

    const fetchMetalRobotTelemetry = async (): Promise<MetalRobotTelemetryResponse | null> => {
      if (!canProxyMetalMhs || !env.METAL_ORIGIN) return null;
      try {
        const res = await env.METAL_ORIGIN.fetch(
          new Request(`${metalOriginBase}/api/robot-chat/telemetry`, {
            method: "GET",
            headers: {
              Authorization: `Bearer ${env.MESH_ORIGIN_TOKEN!.trim()}`,
              Accept: "application/json",
            },
          }),
        );
        if (!res.ok) {
          await appendChannelLogs([
            {
              level: "warn",
              source: "worker",
              component: "robot-telemetry",
              message: `Origin robot-chat/telemetry returned HTTP ${res.status}`,
              http_status: res.status,
              detail: metalOriginBase,
            },
          ]);
          return null;
        }
        const parsed = (await res.json().catch(() => null)) as MetalRobotTelemetryResponse | null;
        if (!parsed || parsed.ok === false || !isValidSixAxisJointArray(parsed.actual_rad)) {
          return null;
        }
        return parsed;
      } catch (err) {
        await appendChannelLogs([
          {
            level: "error",
            source: "worker",
            component: "robot-telemetry",
            message: `Origin robot-chat/telemetry fetch failed: ${err instanceof Error ? err.message : String(err)}`,
            detail: metalOriginBase,
          },
        ]);
        return null;
      }
    };

    const evaluateTelemetryFreshness = (snap: MetalRobotTelemetryResponse | null) => {
      if (!snap || !isValidSixAxisJointArray(snap.actual_rad)) {
        return {
          valid: false,
          stale: true,
          sourceTimestamp: null as string | null,
          ageMs: null as number | null,
        };
      }
      const sourceTimestamp =
        typeof snap.source_timestamp === "string" && snap.source_timestamp.trim()
          ? snap.source_timestamp.trim()
          : null;
      const parsedTs = sourceTimestamp ? Date.parse(sourceTimestamp) : NaN;
      const ageMs = Number.isFinite(parsedTs) ? Math.max(0, nowMs - parsedTs) : null;
      const stale = ageMs === null ? true : ageMs > MAX_TELEMETRY_AGE_MS;
      return {
        valid: true,
        stale,
        sourceTimestamp,
        ageMs,
      };
    };

    if (subroute === "robot-chat/telemetry" && request.method === "GET") {
      const snap = await fetchMetalRobotTelemetry();
      const freshness = evaluateTelemetryFreshness(snap);
      if (snap && freshness.valid) {
        return jsonResp(
          {
            ok: true,
            channel,
            connected: snap.connected !== false,
            telemetry_valid: true,
            stale: freshness.stale,
            source_timestamp: freshness.sourceTimestamp,
            age_ms: freshness.ageMs,
            device_id: snap.device_id || "r0005_arm",
            actual_rad: snap.actual_rad,
            drives_enabled: Boolean(snap.drives_enabled),
            all_op_enabled: Boolean(snap.all_op_enabled),
            estop_active: Boolean(snap.estop_active) || estopActive,
            read_only: Boolean(snap.read_only),
            fault_count: Number(snap.fault_count || 0),
            wkc: Number(snap.wkc || 0),
            version: snap.version || "",
            axes: Array.isArray(snap.axes) ? snap.axes : [],
            timestamp: nowIso,
          },
          200,
          securityHeaders,
        );
      }
      return jsonResp(
        {
          ok: true,
          channel,
          connected: false,
          telemetry_valid: false,
          stale: true,
          source_timestamp: null,
          age_ms: null,
          device_id: "r0005_arm",
          actual_rad: null,
          drives_enabled: false,
          all_op_enabled: false,
          estop_active: estopActive,
          read_only: true,
          fault_count: 0,
          wkc: 0,
          version: "",
          axes: [],
          timestamp: nowIso,
        },
        200,
        securityHeaders,
      );
    }

    if (subroute === "robot-chat/state" && request.method === "GET") {
      const governor = await loadGovernor(kv, channel, lease, hostNode, nowIso);
      const videoStale = isVideoGovernorStale(governor);
      const ticket = buildVideoRouteTicket({
        channel,
        viewerEmail: email,
        lease,
        governor,
        hostNode,
        relayUrl,
        nowMs,
      });
      const [messages, mhsSnap] = await Promise.all([
        loadMessages(),
        fetchMetalMhsHistory(defaultTarget),
      ]);
      return jsonResp(
        {
          ok: true,
          channel,
          plugin: "robot-chat",
          enabled: true,
          backend: mhsSnap ? mhsSnap.backend || "build-1:mhs+claude" : "edge-fallback",
          target: mhsSnap?.target || defaultTarget,
          busy: Boolean(mhsSnap?.busy),
          busy_source: mhsSnap?.busySource ?? null,
          feed_entries: mhsSnap?.entries ?? [],
          viewer_email: email,
          is_superuser: isSuper,
          has_control: hasControl,
          control_lease: lease,
          estop_active: estopActive,
          video_stale: videoStale,
          video_ticket: ticket,
          messages,
        },
        200,
        securityHeaders,
      );
    }

    const executeTruthfulRobotEstop = async (
      targetOverride?: string,
      promptLabel = "estop",
    ): Promise<Response> => {
      const estopTarget = targetOverride || defaultTarget;
      // Unconditionally latch local motion-inhibit and advance E-stop generation fence
      // so all previously issued confirm tokens are invalidated even if upstream is unreachable.
      if (kv) {
        await kv.put(`${ROBOT_ESTOP_PREFIX}${channel}`, "1");
      }
      const estopGen = await bumpEstopGen();

      // Dedicated non-LLM stop lane: never route E-stop through /api/robot-chat/prompt.
      const upstream = await postMetalRobotEstop({
        target: estopTarget,
        channel,
        actor: email,
      });
      const confirmed =
        upstream !== null &&
        upstream.status >= 200 &&
        upstream.status < 300 &&
        upstream.data.ok === true &&
        upstream.data.estop_active === true &&
        upstream.data.estop_confirmed !== false;

      if (!confirmed) {
        const errMsg =
          upstream?.data?.error ||
          "E-STOP UNCONFIRMED: robot-gateway did not acknowledge emergency stop (local motion-inhibit latched).";
        const rec: RobotChatMessageRecord = {
          id: `rc_${randomHex(6)}`,
          ts: nowIso,
          channel,
          sender_email: email,
          sender_role: isSuper ? "superuser" : "member",
          prompt: promptLabel,
          dry_run: false,
          had_control: hasControl,
          ok: false,
          action: "estop-unconfirmed",
          summary: errMsg,
          safety_note: "Local motion-inhibit latched; robot-gateway ACK required for confirmed E-STOP.",
          error: errMsg,
        };
        const messages = await appendMessage(rec);
        const failStatus = upstream === null ? 503 : 502;
        return jsonResp(
          {
            ok: false,
            channel,
            backend: "metal-gateway-unconfirmed",
            target: estopTarget,
            status: "unconfirmed",
            estop_status: "unconfirmed",
            estop_active: false,
            estop_confirmed: false,
            local_motion_inhibit: true,
            estop_gen: estopGen,
            error: errMsg,
            lines: [errMsg],
            feed_entries: [],
            busy: false,
            message: rec,
            messages,
          },
          failStatus,
          securityHeaders,
        );
      }

      const mhsSnap = await fetchMetalMhsHistory(estopTarget);
      const summary =
        upstream.data.lines && upstream.data.lines.length > 0
          ? upstream.data.lines.join("\n")
          : `E-STOP CONFIRMED on #${channel} (${hostNode}) by ${email}.`;
      const rec: RobotChatMessageRecord = {
        id: `rc_${randomHex(6)}`,
        ts: nowIso,
        channel,
        sender_email: email,
        sender_role: isSuper ? "superuser" : "member",
        prompt: promptLabel,
        dry_run: false,
        had_control: hasControl,
        ok: true,
        action: "estop",
        summary,
        safety_note: "Emergency stop confirmed by robot-gateway.",
      };
      const messages = await appendMessage(rec);
      return jsonResp(
        {
          ok: true,
          channel,
          backend: "build-1:robot-gateway",
          target: estopTarget,
          status: "confirmed",
          estop_status: "confirmed",
          estop_active: true,
          estop_confirmed: true,
          local_motion_inhibit: true,
          estop_gen: estopGen,
          device_id: upstream.data.device_id || "r0005_arm",
          lines: upstream.data.lines ?? [summary],
          feed_entries: mhsSnap?.entries ?? [],
          busy: Boolean(mhsSnap?.busy),
          message: rec,
          messages,
        },
        200,
        securityHeaders,
      );
    };

    if (subroute === "robot-chat/estop" && request.method === "POST") {
      return executeTruthfulRobotEstop(defaultTarget, "estop");
    }

    if (subroute === "robot-chat/chat" && request.method === "POST") {
      const body = (await request.json().catch(() => ({}))) as {
        prompt?: string;
        target?: string;
        confirm_token?: string;
        confirmToken?: string;
        source?: string;
        client_id?: string;
        clientId?: string;
        dry_run?: boolean;
      };
      const prompt = String(body.prompt || "").trim().slice(0, 2000);
      const target = String(body.target || defaultTarget).trim() || "jetson-13";
      const rawConfirmToken = String(body.confirm_token || body.confirmToken || "").trim().slice(0, 128);
      const source = String(body.source || "ios").trim().slice(0, 32) || "ios";
      const clientId = String(body.client_id || body.clientId || email).trim().slice(0, 120) || email;
      const dryRun = body.dry_run === true;
      // V8-1: dry_run:true must never dispatch a confirmToken to execute live motion.
      const effectiveConfirmToken = dryRun ? "" : rawConfirmToken;

      if (!prompt && !rawConfirmToken) {
        return jsonResp({ ok: false, error: "prompt or confirm_token is required" }, 400, securityHeaders);
      }

      const lowerPromptTrim = prompt.toLowerCase();
      const isEstopPrompt =
        lowerPromptTrim === "estop" ||
        lowerPromptTrim === "e-stop" ||
        lowerPromptTrim === "stop" ||
        lowerPromptTrim === "halt" ||
        lowerPromptTrim === "emergency stop";
      // F1 (P0): Chat-path E-stop prompts MUST delegate directly to the truthful non-LLM
      // /robot-chat/estop handler — never through postMetalMhsPrompt or edge-fallback.
      if (isEstopPrompt) {
        return executeTruthfulRobotEstop(target, prompt);
      }
      const isLiveMotion =
        !dryRun &&
        (Boolean(effectiveConfirmToken) || (body.dry_run === false && !isReadOnlyChatPrompt(prompt)));

      // V8-2 & V8-3: Validate bound single-use confirm token before any upstream execution.
      let boundTokenKey: string | null = null;
      let boundTokenRec: BoundConfirmTokenRecord | null = null;
      if (effectiveConfirmToken) {
        if (!kv) {
          return jsonResp({ ok: false, error: "KV storage required to verify confirm_token" }, 503, securityHeaders);
        }
        boundTokenKey = `${ROBOT_CONFIRM_PREFIX}${channel}:${effectiveConfirmToken}`;
        const rawTok = await kv.get(boundTokenKey);
        if (!rawTok) {
          return jsonResp(
            { ok: false, error: "confirm_token is unknown, expired, or already consumed" },
            410,
            securityHeaders,
          );
        }
        try {
          boundTokenRec = JSON.parse(rawTok) as BoundConfirmTokenRecord;
        } catch {
          return jsonResp({ ok: false, error: "confirm_token record is invalid" }, 410, securityHeaders);
        }
        if (boundTokenRec.used) {
          return jsonResp(
            { ok: false, error: "confirm_token has already been used (single-use)" },
            410,
            securityHeaders,
          );
        }
        if (boundTokenRec.target !== target) {
          return jsonResp(
            {
              ok: false,
              error: `confirm_token target mismatch (issued for '${boundTokenRec.target}', got '${target}')`,
            },
            403,
            securityHeaders,
          );
        }
        if (normalizeEmail(boundTokenRec.actor_email) !== email) {
          return jsonResp(
            { ok: false, error: "confirm_token operator mismatch" },
            403,
            securityHeaders,
          );
        }
        if (nowMs > boundTokenRec.expires_at_ms) {
          return jsonResp(
            { ok: false, error: "confirm_token expired (>30s TTL)" },
            410,
            securityHeaders,
          );
        }
        const currentEstopGen = await loadEstopGen();
        if (boundTokenRec.estop_gen !== currentEstopGen || estopActive) {
          return jsonResp(
            { ok: false, error: "confirm_token invalidated by E-STOP generation fence" },
            409,
            securityHeaders,
          );
        }
      }

      if (effectiveConfirmToken && !hasControl && !isSuper) {
        return jsonResp(
          {
            ok: false,
            error: "Take Control (P0) before confirming a live robot action.",
          },
          403,
          securityHeaders,
        );
      }

      // Live Claude + MHS backend on build-1 via Cloudflare METAL_ORIGIN tunnel.
      if (canProxyMetalMhs) {
        if (isLiveMotion) {
          if (!hasControl || !lease) {
            return jsonResp(
              { ok: false, error: "Take Control (P0) first before sending live robot motion commands." },
              403,
              securityHeaders,
            );
          }
          if (estopActive) {
            return jsonResp(
              { ok: false, error: "Live motion inhibited: E-STOP is active." },
              409,
              securityHeaders,
            );
          }
          // V9-3: Bounded operator heartbeat deadman (<=500ms on active motion).
          const hbSource =
            lease.heartbeat_at ||
            (lease as unknown as { last_heartbeat_at?: string }).last_heartbeat_at ||
            lease.claimed_at;
          const heartbeatMs = Date.parse(hbSource);
          if (!Number.isFinite(heartbeatMs) || nowMs - heartbeatMs > MAX_OPERATOR_DEADMAN_MS) {
            return jsonResp(
              {
                ok: false,
                error: `Live motion inhibited: operator heartbeat deadman expired (>${MAX_OPERATOR_DEADMAN_MS}ms).`,
                deadman_expired: true,
              },
              409,
              securityHeaders,
            );
          }
          // V10-2: Frozen video (>250ms age_ms) inhibits live motion.
          const governor = await loadGovernor(kv, channel, lease, hostNode, nowIso);
          if (isVideoGovernorStale(governor)) {
            return jsonResp(
              {
                ok: false,
                error: `Live motion inhibited: video stream is frozen/stale (${governor.age_ms}ms > ${MAX_VIDEO_FRAME_AGE_MS}ms).`,
                video_stale: true,
                age_ms: governor.age_ms,
              },
              503,
              securityHeaders,
            );
          }
          // V9-2: Stale or invalid telemetry (>500ms) inhibits live motion.
          const telSnap = await fetchMetalRobotTelemetry();
          const telFreshness = evaluateTelemetryFreshness(telSnap);
          if (!telFreshness.valid || telFreshness.stale) {
            return jsonResp(
              {
                ok: false,
                error: `Live motion inhibited: robot telemetry is unavailable or stale (>${MAX_TELEMETRY_AGE_MS}ms).`,
                telemetry_valid: telFreshness.valid,
                stale: telFreshness.stale,
                age_ms: telFreshness.ageMs,
              },
              503,
              securityHeaders,
            );
          }
          if (telSnap?.estop_active) {
            return jsonResp(
              { ok: false, error: "Live motion inhibited: robot-gateway reports E-STOP active." },
              409,
              securityHeaders,
            );
          }
        }

        // Consume single-use confirm token immediately prior to upstream dispatch.
        if (effectiveConfirmToken && boundTokenKey && boundTokenRec && kv) {
          boundTokenRec.used = true;
          await kv.put(boundTokenKey, JSON.stringify(boundTokenRec), {
            expirationTtl: 120,
          });
        }

        const upstream = await postMetalMhsPrompt({
          prompt,
          target,
          dry_run: dryRun,
          confirmToken: effectiveConfirmToken || undefined,
          source,
          clientId,
        });
        if (upstream) {
          const data = upstream.data;
          const lines = Array.isArray(data.lines)
            ? data.lines.map((l) => String(l))
            : data.error
              ? [String(data.error)]
              : [];
          const ok = data.ok !== false && upstream.status < 400;
          const via = String(data.via || "claude");
          const level = String(data.level || (ok ? "ok" : "err"));
          const nextConfirmToken = typeof data.confirmToken === "string" && data.confirmToken ? data.confirmToken : null;
          if (effectiveConfirmToken && lines.some((l) => l.includes("clear_estop"))) {
            if (kv) await kv.delete(`${ROBOT_ESTOP_PREFIX}${channel}`);
          }
          if (ok && nextConfirmToken && kv) {
            const currentEstopGen = await loadEstopGen();
            const tokenRec: BoundConfirmTokenRecord = {
              token: nextConfirmToken,
              channel,
              target: data.target || target,
              actor_email: email,
              issued_at_ms: nowMs,
              expires_at_ms: nowMs + CONFIRM_TOKEN_TTL_MS,
              estop_gen: currentEstopGen,
              used: false,
            };
            await kv.put(`${ROBOT_CONFIRM_PREFIX}${channel}:${nextConfirmToken}`, JSON.stringify(tokenRec), {
              expirationTtl: 120,
            });
          }
          const summary = lines.join("\n") || (ok ? "OK" : "Backend returned an error");
          const rec: RobotChatMessageRecord = {
            id: `rc_${randomHex(6)}`,
            ts: nowIso,
            channel,
            sender_email: email,
            sender_role: isSuper ? "superuser" : hasControl ? "control" : "member",
            prompt: prompt || (effectiveConfirmToken ? "confirm" : ""),
            dry_run: dryRun,
            had_control: hasControl,
            ok,
            action: via,
            summary,
            ...(nextConfirmToken ? { safety_note: "Awaiting operator confirmation before executing action." } : {}),
            ...(!ok ? { error: summary } : {}),
          };
          const [messages, mhsSnap] = await Promise.all([
            appendMessage(rec),
            fetchMetalMhsHistory(target),
          ]);
          return jsonResp(
            {
              ok,
              channel,
              backend: data.backend || "build-1:mhs+claude",
              target: data.target || target,
              device_id: data.deviceId || "r0005_arm",
              via,
              level,
              lines,
              confirm_token: nextConfirmToken,
              busy: Boolean(mhsSnap?.busy),
              busy_source: mhsSnap?.busySource ?? null,
              feed_entries: mhsSnap?.entries ?? [],
              has_control: hasControl,
              estop_active: estopActive,
              message: rec,
              messages,
            },
            ok ? 200 : upstream.status >= 400 && upstream.status < 500 ? upstream.status : 502,
            securityHeaders,
          );
        }
      }

      // Offline / non-metal deterministic fallback.
      const fallbackDryRun = body.dry_run !== false;
      const evalRes = evaluateRobotChatPrompt(prompt, {
        channel,
        hostNode,
        dryRun: fallbackDryRun,
        hasControl,
        estopActive,
      });
      if (evalRes.action === "estop") {
        return executeTruthfulRobotEstop(target, prompt);
      }
      if (evalRes.action === "clear-estop" && evalRes.ok && kv) {
        await kv.delete(`${ROBOT_ESTOP_PREFIX}${channel}`);
      }
      const rec: RobotChatMessageRecord = {
        id: `rc_${randomHex(6)}`,
        ts: nowIso,
        channel,
        sender_email: email,
        sender_role: isSuper ? "superuser" : hasControl ? "control" : "member",
        prompt,
        dry_run: fallbackDryRun,
        had_control: hasControl,
        ok: evalRes.ok,
        action: evalRes.action,
        summary: evalRes.summary,
        ...(evalRes.safetyNote ? { safety_note: evalRes.safetyNote } : {}),
        ...(!evalRes.ok ? { error: evalRes.summary } : {}),
      };
      const messages = await appendMessage(rec);
      return jsonResp(
        {
          ok: evalRes.ok,
          channel,
          backend: "edge-fallback",
          target,
          lines: [evalRes.summary],
          confirm_token: null,
          busy: false,
          feed_entries: [],
          has_control: hasControl,
          estop_active: evalRes.action === "clear-estop" && evalRes.ok ? false : estopActive,
          message: rec,
          messages,
        },
        evalRes.ok ? 200 : evalRes.action === "denied-no-control" || evalRes.summary.includes("Take Control") ? 403 : 400,
        securityHeaders,
      );
    }
  }

  return jsonResp({ ok: false, error: "Method not allowed" }, 405, securityHeaders);
}

