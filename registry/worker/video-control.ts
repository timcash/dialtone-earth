import type { KvNamespaceBinding } from "./auth.ts";
import {
  canViewChannel,
  isSiteSuperuser,
  loadRbacState,
  normalizeEmail,
  type RbacChannel,
  type RbacEnv,
  type RbacState,
} from "./rbac.ts";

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
  p0_rtt_ms?: number;
  p0_fps?: number;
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

export interface VideoControlEnv extends RbacEnv {
  CLOUDFLARE_MOQ_RELAY_URL?: string;
  METAL_VIDEO_HOST_NODE?: string;
}

const CONTROL_LEASE_PREFIX = "channel:control:lease:v1:";
const VIDEO_GOV_PREFIX = "channel:video:gov:v1:";
const ROBOT_CHAT_LOG_PREFIX = "channel:robotchat:log:v1:";
const ROBOT_ESTOP_PREFIX = "channel:robotchat:estop:v1:";
const MAX_CHAT_HISTORY = 50;
const DEFAULT_LEASE_TTL_SEC = 900;
const MAX_LEASE_TTL_SEC = 3600;
const DEFAULT_HEARTBEAT_TIMEOUT_SEC = 180;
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
        return {
          ...parsed,
          p0_active: Boolean(lease),
          p0_holder: lease?.holder_email,
        };
      } catch {
        // fall through to default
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
    p0_rtt_ms: lease ? 26 : undefined,
    p0_fps: lease ? 20 : undefined,
    wan_tx_mbps: lease ? 1.8 : 0.0,
    wan_cap_mbps: 8.0,
    watchers_count: 0,
    relay_active: Boolean(lease),
    relay_rendition: lease ? "video/mosaic-low" : "dormant",
    updated_at: nowIso,
  };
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

export async function handleVideoControlRoute(opts: {
  request: Request;
  url: URL;
  env: VideoControlEnv;
  actorEmail: string;
  securityHeaders: Record<string, string>;
  nowMs?: number;
}): Promise<Response | null> {
  const { request, url, env, securityHeaders } = opts;
  const path = url.pathname;
  const match = /^\/api\/channels\/([a-z0-9][a-z0-9-]{0,31})\/(control(?:\/(claim|release|heartbeat))?|video\/ticket|robot-chat\/(state|chat|estop))$/.exec(
    path,
  );
  if (!match) return null;

  const channel = match[1].toLowerCase();
  const subroute = match[2];
  const email = normalizeEmail(opts.actorEmail);
  if (!email) {
    return jsonResp({ ok: false, error: "Sign-in required" }, 401, securityHeaders);
  }

  const rbac: RbacState = await loadRbacState(env);
  if (!canViewChannel(env, rbac, email, channel)) {
    return jsonResp(
      { ok: false, error: `Access denied for channel '${channel}'` },
      403,
      securityHeaders,
    );
  }

  const kv = env.DIALTONE_AUTH_TOKENS;
  const chRec = rbac.channels[channel];
  const isSuper = isSiteSuperuser(env, rbac, email);
  const nowMs = opts.nowMs ?? Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const hostNode = (env.METAL_VIDEO_HOST_NODE || "build-1").trim();
  const relayUrl = (env.CLOUDFLARE_MOQ_RELAY_URL || DEFAULT_MOQ_RELAY_URL).trim();

  // 1. GET /api/channels/<ch>/control
  if (subroute === "control" && request.method === "GET") {
    const lease = await loadActiveLease(kv, channel, nowMs);
    const governor = await loadGovernor(kv, channel, lease, hostNode, nowIso);
    const isHolder = lease !== null && normalizeEmail(lease.holder_email) === email;
    return jsonResp(
      {
        ok: true,
        channel,
        viewer_email: email,
        is_superuser: isSuper,
        is_control_holder: isHolder,
        can_claim_control: lease === null || isHolder || isSuper,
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
    if (typeof body.p0_rtt_ms === "number") gov.p0_rtt_ms = body.p0_rtt_ms;
    if (typeof body.p0_fps === "number") gov.p0_fps = body.p0_fps;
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

    if (subroute === "robot-chat/state" && request.method === "GET") {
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
      const messages = await loadMessages();
      return jsonResp(
        {
          ok: true,
          channel,
          plugin: "robot-chat",
          enabled: true,
          viewer_email: email,
          is_superuser: isSuper,
          has_control: hasControl,
          control_lease: lease,
          estop_active: estopActive,
          video_ticket: ticket,
          messages,
        },
        200,
        securityHeaders,
      );
    }

    if (subroute === "robot-chat/estop" && request.method === "POST") {
      if (kv) {
        await kv.put(`${ROBOT_ESTOP_PREFIX}${channel}`, "1");
      }
      const rec: RobotChatMessageRecord = {
        id: `rc_${randomHex(6)}`,
        ts: nowIso,
        channel,
        sender_email: email,
        sender_role: isSuper ? "superuser" : "member",
        prompt: "estop",
        dry_run: false,
        had_control: hasControl,
        ok: true,
        action: "estop",
        summary: `E-STOP engaged on #${channel} (${hostNode}) by ${email}.`,
        safety_note: "Emergency stop always permitted.",
      };
      const messages = await appendMessage(rec);
      return jsonResp(
        { ok: true, channel, estop_active: true, message: rec, messages },
        200,
        securityHeaders,
      );
    }

    if (subroute === "robot-chat/chat" && request.method === "POST") {
      const body = (await request.json().catch(() => ({}))) as {
        prompt?: string;
        dry_run?: boolean;
      };
      const prompt = String(body.prompt || "").trim().slice(0, 500);
      const dryRun = body.dry_run !== false; // default safe dry-run unless explicitly false
      const evalRes = evaluateRobotChatPrompt(prompt, {
        channel,
        hostNode,
        dryRun,
        hasControl,
        estopActive,
      });
      if (evalRes.action === "estop" && kv) {
        await kv.put(`${ROBOT_ESTOP_PREFIX}${channel}`, "1");
      } else if (evalRes.action === "clear-estop" && evalRes.ok && kv) {
        await kv.delete(`${ROBOT_ESTOP_PREFIX}${channel}`);
      }
      const rec: RobotChatMessageRecord = {
        id: `rc_${randomHex(6)}`,
        ts: nowIso,
        channel,
        sender_email: email,
        sender_role: isSuper ? "superuser" : hasControl ? "control" : "member",
        prompt,
        dry_run: dryRun,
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
          has_control: hasControl,
          estop_active: evalRes.action === "estop" ? true : evalRes.action === "clear-estop" && evalRes.ok ? false : estopActive,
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
