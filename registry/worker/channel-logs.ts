import type { KvNamespaceBinding } from "./auth.ts";

export type ChannelLogLevel = "debug" | "info" | "warn" | "error";
export type ChannelLogKind = "install" | "error" | "event" | "auth" | "plugin" | "video" | "system";
export type ChannelLogSort =
  | "ts_desc"
  | "ts_asc"
  | "level_desc"
  | "host_asc"
  | "plugin_asc"
  | "user_asc";

export interface ChannelLogRecord {
  id: string;
  ts: string;
  channel: string;
  level: ChannelLogLevel;
  kind: ChannelLogKind;
  host: string;
  plugin: string;
  /** Backward-compatible alias for host */
  source: string;
  /** Backward-compatible alias for plugin */
  component: string;
  user: string;
  /** Backward-compatible alias for user */
  actor?: string;
  message: string;
  http_status?: number;
  code?: string;
  detail?: string;
  file?: string;
  func?: string;
  line?: number;
}

export interface ChannelLogInput {
  level?: string;
  kind?: string;
  host?: string;
  plugin?: string;
  source?: string;
  component?: string;
  user?: string;
  actor?: string;
  message?: string;
  http_status?: number;
  code?: string;
  detail?: string;
  file?: string;
  func?: string;
  line?: number;
  ts?: string;
}

export interface ChannelLogFacets {
  hosts: string[];
  plugins: string[];
  users: string[];
  kinds: ChannelLogKind[];
  levels: ChannelLogLevel[];
}

export interface ChannelLogQueryResult {
  ok: true;
  channel: string;
  total: number;
  matched: number;
  count: number;
  offset: number;
  limit: number;
  has_more: boolean;
  next_cursor: string | null;
  sort: ChannelLogSort;
  facets?: ChannelLogFacets;
  entries: ChannelLogRecord[];
}

export const CHANNEL_LOGS_PREFIX = "channel:logs:v1:";
export const MAX_CHANNEL_LOGS = 500;

function randomHex(bytes = 6): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function sanitizeLogText(raw: unknown, maxLen: number): string {
  const s = String(raw ?? "")
    .replace(/Bearer\s+[A-Za-z0-9._~+/-]+=*/gi, "Bearer [REDACTED]")
    .replace(/\b(?:dtcli|dtagent|dtinv|dtgrp|amr_inv)_[A-Za-z0-9._-]+/g, "[REDACTED_TOKEN]")
    .replace(/\b(?:authsec1|ed25519sec)_[A-Za-z0-9._-]+/g, "[REDACTED_KEY]")
    .replace(/dialtone-invite-v2:[A-Za-z0-9._+/=-]+/g, "dialtone-invite-v2:[REDACTED]")
    .replace(/tok=[A-Za-z0-9._-]+/gi, "tok=[REDACTED]")
    .trim();
  return s.length > maxLen ? s.slice(0, maxLen) : s;
}

export function normalizeLogLevel(raw: unknown): ChannelLogLevel {
  const lvl = String(raw || "info").trim().toLowerCase();
  if (lvl === "error" || lvl === "err" || lvl === "fatal") return "error";
  if (lvl === "warn" || lvl === "warning") return "warn";
  if (lvl === "debug" || lvl === "trace") return "debug";
  return "info";
}

export function inferLogKind(
  rawKind: unknown,
  level: ChannelLogLevel,
  plugin: string,
  code?: string,
): ChannelLogKind {
  const k = String(rawKind || "").trim().toLowerCase();
  if (
    k === "install" ||
    k === "error" ||
    k === "event" ||
    k === "auth" ||
    k === "plugin" ||
    k === "video" ||
    k === "system"
  ) {
    return k;
  }
  const c = (code || "").toUpperCase();
  const p = plugin.toLowerCase();
  if (c.startsWith("OTA_") || c.includes("INSTALL") || c.includes("UPDATE") || c.includes("RELEASE") || p === "ota") {
    return level === "error" ? "error" : "install";
  }
  if (c.startsWith("GRANT_") || c.startsWith("AUTH_") || c.includes("LOGIN") || c.includes("APPROV") || p === "grants" || p === "auth") {
    return level === "error" ? "error" : "auth";
  }
  if (p.includes("video") || p.includes("camera") || c.startsWith("VIDEO_") || c.startsWith("CAM_")) {
    return level === "error" ? "error" : "video";
  }
  if (p.includes("plugin") || p.includes("robot") || p.includes("autoscreen") || p.includes("shell") || c.startsWith("PLUGIN_")) {
    return level === "error" ? "error" : "plugin";
  }
  if (level === "error") return "error";
  return "event";
}

export function normalizeStoredLogRecord(raw: Partial<ChannelLogRecord>, fallbackChannel: string): ChannelLogRecord {
  const level = normalizeLogLevel(raw.level);
  const host = sanitizeLogText(raw.host || raw.source || "unknown", 64) || "unknown";
  const plugin = sanitizeLogText(raw.plugin || raw.component || "core", 64) || "core";
  const user = sanitizeLogText(raw.user || raw.actor || "system", 80) || "system";
  const code = raw.code ? sanitizeLogText(raw.code, 64) : undefined;
  const kind = inferLogKind(raw.kind, level, plugin, code);
  return {
    id: sanitizeLogText(raw.id || `log_${randomHex(6)}`, 48) || `log_${randomHex(6)}`,
    ts: typeof raw.ts === "string" && raw.ts.trim() ? raw.ts.trim() : new Date().toISOString(),
    channel: sanitizeLogText(raw.channel || fallbackChannel, 48) || fallbackChannel,
    level,
    kind,
    host,
    plugin,
    source: host,
    component: plugin,
    user,
    actor: user,
    message: sanitizeLogText(raw.message || "", 400),
    ...(typeof raw.http_status === "number" && Number.isFinite(raw.http_status)
      ? { http_status: Math.trunc(raw.http_status) }
      : {}),
    ...(code ? { code } : {}),
    ...(raw.detail ? { detail: sanitizeLogText(raw.detail, 500) } : {}),
  };
}

export async function loadChannelLogs(
  kv: KvNamespaceBinding | undefined,
  channel: string,
): Promise<ChannelLogRecord[]> {
  if (!kv) return [];
  const raw = await kv.get(`${CHANNEL_LOGS_PREFIX}${channel}`);
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw) as Array<Partial<ChannelLogRecord>>;
    if (!Array.isArray(parsed)) return [];
    return parsed
      .map((item) => normalizeStoredLogRecord(item, channel))
      .filter((item) => item.message.length > 0);
  } catch {
    return [];
  }
}

export async function appendChannelLogEntries(
  kv: KvNamespaceBinding | undefined,
  channel: string,
  items: ChannelLogInput[],
  defaults?: {
    host?: string;
    plugin?: string;
    user?: string;
    kind?: ChannelLogKind;
    nowIso?: string;
  },
): Promise<ChannelLogRecord[]> {
  if (!kv || items.length === 0) return [];
  const safeChannel = sanitizeLogText(channel || "metal", 32).toLowerCase() || "metal";
  const nowIso = defaults?.nowIso || new Date().toISOString();
  const prev = await loadChannelLogs(kv, safeChannel);
  const added: ChannelLogRecord[] = [];
  for (const item of items.slice(0, 30)) {
    const msg = sanitizeLogText(item.message, 400);
    if (!msg) continue;
    const level = normalizeLogLevel(item.level);
    const host = sanitizeLogText(item.host || item.source || defaults?.host || "worker-edge", 64) || "worker-edge";
    const plugin = sanitizeLogText(item.plugin || item.component || defaults?.plugin || "core", 64) || "core";
    const user = sanitizeLogText(item.user || item.actor || defaults?.user || "system", 80) || "system";
    const code = item.code ? sanitizeLogText(item.code, 64) : undefined;
    const kind = inferLogKind(item.kind || defaults?.kind, level, plugin, code);
    const rec: ChannelLogRecord = {
      id: `log_${randomHex(6)}`,
      ts: typeof item.ts === "string" && item.ts.trim() ? item.ts.trim() : nowIso,
      channel: safeChannel,
      level,
      kind,
      host,
      plugin,
      source: host,
      component: plugin,
      user,
      actor: user,
      message: msg,
      ...(typeof item.http_status === "number" && Number.isFinite(item.http_status)
        ? { http_status: Math.trunc(item.http_status) }
        : {}),
      ...(code ? { code } : {}),
      ...(item.detail ? { detail: sanitizeLogText(item.detail, 500) } : {}),
    };
    added.push(rec);
  }
  if (added.length === 0) return [];
  const next = [...added.reverse(), ...prev].slice(0, MAX_CHANNEL_LOGS);
  try {
    await kv.put(`${CHANNEL_LOGS_PREFIX}${safeChannel}`, JSON.stringify(next));
  } catch {
    // Best-effort log persistence should never break primary requests.
  }
  return added;
}

const LEVEL_RANK: Record<ChannelLogLevel, number> = {
  error: 4,
  warn: 3,
  info: 2,
  debug: 1,
};

export function normalizeSort(raw: string | null): ChannelLogSort {
  const s = (raw || "").trim().toLowerCase();
  if (s === "ts_asc" || s === "oldest") return "ts_asc";
  if (s === "level_desc" || s === "severity") return "level_desc";
  if (s === "host_asc" || s === "host") return "host_asc";
  if (s === "plugin_asc" || s === "plugin") return "plugin_asc";
  if (s === "user_asc" || s === "user") return "user_asc";
  return "ts_desc";
}

function parseCsvFilter(raw: string | null): string[] {
  if (!raw) return [];
  return raw
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
}

export function buildFacets(all: ChannelLogRecord[]): ChannelLogFacets {
  const hosts = new Set<string>();
  const plugins = new Set<string>();
  const users = new Set<string>();
  const kinds = new Set<ChannelLogKind>();
  const levels = new Set<ChannelLogLevel>();
  for (const e of all) {
    if (e.host) hosts.add(e.host);
    if (e.plugin) plugins.add(e.plugin);
    if (e.user) users.add(e.user);
    kinds.add(e.kind);
    levels.add(e.level);
  }
  const levelOrder: ChannelLogLevel[] = ["error", "warn", "info", "debug"];
  return {
    hosts: Array.from(hosts).sort((a, b) => a.localeCompare(b)),
    plugins: Array.from(plugins).sort((a, b) => a.localeCompare(b)),
    users: Array.from(users).sort((a, b) => a.localeCompare(b)),
    kinds: Array.from(kinds).sort((a, b) => a.localeCompare(b)) as ChannelLogKind[],
    levels: levelOrder.filter((l) => levels.has(l)),
  };
}

export function filterSortPaginateLogs(opts: {
  channel: string;
  all: ChannelLogRecord[];
  searchParams: URLSearchParams;
}): ChannelLogQueryResult {
  const { channel, all, searchParams } = opts;
  const q = (searchParams.get("q") || "").trim().toLowerCase();
  const hostFilters = parseCsvFilter(searchParams.get("host") || searchParams.get("source"));
  const pluginFilters = parseCsvFilter(searchParams.get("plugin") || searchParams.get("component"));
  const userFilters = parseCsvFilter(searchParams.get("user") || searchParams.get("actor"));
  const levelFilters = parseCsvFilter(searchParams.get("level"));
  const kindFilters = parseCsvFilter(searchParams.get("kind"));
  const since = (searchParams.get("since") || "").trim();
  const sort = normalizeSort(searchParams.get("sort"));
  const includeFacets = searchParams.get("include_facets") !== "0";

  const limitRaw = Number(searchParams.get("limit") || "30");
  const limit = Math.max(1, Math.min(100, Number.isFinite(limitRaw) ? Math.trunc(limitRaw) : 30));
  const offsetRaw = Number(searchParams.get("cursor") ?? searchParams.get("offset") ?? "0");
  const offset = Math.max(0, Number.isFinite(offsetRaw) ? Math.trunc(offsetRaw) : 0);

  const filtered = all.filter((e) => {
    if (levelFilters.length > 0 && !levelFilters.includes(e.level.toLowerCase())) return false;
    if (kindFilters.length > 0 && !kindFilters.includes(e.kind.toLowerCase())) return false;
    if (
      hostFilters.length > 0 &&
      !hostFilters.some((h) => e.host.toLowerCase().includes(h) || e.source.toLowerCase().includes(h))
    ) {
      return false;
    }
    if (
      pluginFilters.length > 0 &&
      !pluginFilters.some((p) => e.plugin.toLowerCase().includes(p) || e.component.toLowerCase().includes(p))
    ) {
      return false;
    }
    if (
      userFilters.length > 0 &&
      !userFilters.some((u) => e.user.toLowerCase().includes(u) || (e.actor || "").toLowerCase().includes(u))
    ) {
      return false;
    }
    if (since && e.ts < since) return false;
    if (q) {
      const hay = `${e.message} ${e.code || ""} ${e.detail || ""} ${e.host} ${e.plugin} ${e.user} ${e.kind} ${e.level}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  filtered.sort((a, b) => {
    switch (sort) {
      case "ts_asc":
        return a.ts.localeCompare(b.ts);
      case "level_desc": {
        const diff = (LEVEL_RANK[b.level] || 0) - (LEVEL_RANK[a.level] || 0);
        return diff !== 0 ? diff : b.ts.localeCompare(a.ts);
      }
      case "host_asc": {
        const diff = a.host.localeCompare(b.host);
        return diff !== 0 ? diff : b.ts.localeCompare(a.ts);
      }
      case "plugin_asc": {
        const diff = a.plugin.localeCompare(b.plugin);
        return diff !== 0 ? diff : b.ts.localeCompare(a.ts);
      }
      case "user_asc": {
        const diff = a.user.localeCompare(b.user);
        return diff !== 0 ? diff : b.ts.localeCompare(a.ts);
      }
      case "ts_desc":
      default:
        return b.ts.localeCompare(a.ts);
    }
  });

  const page = filtered.slice(offset, offset + limit);
  const nextOffset = offset + page.length;
  const hasMore = nextOffset < filtered.length;

  return {
    ok: true,
    channel,
    total: all.length,
    matched: filtered.length,
    count: page.length,
    offset,
    limit,
    has_more: hasMore,
    next_cursor: hasMore ? String(nextOffset) : null,
    sort,
    ...(includeFacets ? { facets: buildFacets(all) } : {}),
    entries: page,
  };
}
