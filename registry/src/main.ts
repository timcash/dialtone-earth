import "./hud.css";
import { aggregateNetwork } from "./aggregates";
import {
  buildCameraContext,
  CAMERA_PRESETS,
  evaluateCameraPolicy,
  highlightTypeScript,
  type PolicyEvalResult,
} from "./camera-policy";
import {
  buildQueryDrivenGlobeLayers,
  type GlobeQueryLayers,
} from "./h3-geodata";
import { adaptLiveMeshToNetwork } from "./live-adapter";
import {
  computeAdaptivePollMs,
  formatCadenceLabel,
  liveEndpointForQuery,
  type TableQuery,
} from "./mesh-cadence";
import {
  bestEffortIntervalMs,
  createCustomQuery,
  createDefaultQuerySet,
  defaultSourceForKind,
  GLOBE_PANE_ID,
  normalizePaneAssignments,
  resolveEffectiveLayout,
  SPLIT_LAYOUTS,
  tickSimulatedQuery,
  type LayoutPreference,
  type QuerySource,
  type RateTier,
  type SavedQuery,
  type SplitLayout,
} from "./query-workspace";
import {
  SIMULATED_NETWORKS,
  SIMULATED_TOUR_STEPS,
  summarizeSystemResources,
  type MeshHost,
  type MeshNetwork,
  type SimTestRun,
  type TourStep,
  type TourView,
} from "./simulation";
import type { OverviewGlobeController } from "./overview-globe";

type SessionChannelInfo = {
  slug: string;
  label: string;
  role: string;
  can_admin: boolean;
  is_superuser_channel: boolean;
  is_test_channel: boolean;
  member_count: number;
  plugin_count: number;
  authorized_plugins?: string[];
};

type RobotChatStatePayload = {
  ok: boolean;
  channel: string;
  enabled: boolean;
  has_control: boolean;
  estop_active: boolean;
  control_lease?: { lease_id: string; holder_email: string; expires_at: string } | null;
  video_ticket?: {
    tier: string;
    priority_rank: number;
    route: string;
    default_track: string;
    max_resolution: string;
    governor?: { host: string; shed_label: string; p0_active: boolean };
  } | null;
  messages: Array<{
    id: string;
    ts: string;
    sender_email: string;
    prompt: string;
    dry_run: boolean;
    had_control: boolean;
    ok: boolean;
    action: string;
    summary: string;
  }>;
  error?: string;
};

type SessionInfo = {
  authenticated: boolean;
  mode: "live" | "simulated";
  network: string | null;
  hostname?: string;
  subject?: string;
  email?: string | null;
  role?: string;
  is_superuser?: boolean;
  can_access_test_site?: boolean;
  test_site_url?: string | null;
  channels?: SessionChannelInfo[];
  admin_channels?: string[];
  pending_approvals?: number;
  origin_count?: number;
  gateway?: string;
  api_prefix?: string | null;
  channel?: string | null;
  login_url?: string | null;
  logout_url?: string | null;
};

type LiveSiteState = {
  revision: number;
  updated_at: string | null;
  updated_by: string | null;
  title: string | null;
  badge: string | null;
  banner: string | null;
  headline: string | null;
  subline: string | null;
  theme: "light" | "dark" | null;
  view: TourView | null;
  network: string | null;
  tour_playing: boolean | null;
  fullscreen: boolean | null;
};

type PersistedConfigPayload = {
  version: 2;
  layout: LayoutPreference;
  paneContents: string[];
  queries: Array<{
    id: string;
    label: string;
    kind: TableQuery;
    source: QuerySource;
    networkSlug: string;
    rate: RateTier;
  }>;
  cameraPolicyCode: string;
  theme?: "dark" | "light";
};

type AppState = {
  session: SessionInfo;
  liveSite: LiveSiteState | null;
  liveEtag: string | null;
  networks: MeshNetwork[];
  tourSteps: TourStep[];
  queries: SavedQuery[];
  layoutPref: LayoutPreference;
  /** Each entry is "globe" or a SavedQuery.id */
  paneContents: string[];
  activePaneIndex: number;
  maximizedPaneIndex: number | null;
  globeShowR3: boolean;
  globeShowShellS2: boolean;
  globeShowGraph: boolean;
  configOpen: boolean;
  profileOpen: boolean;
  robotChatOpen: boolean;
  robotChatChannel: string;
  robotChatDryRun: boolean;
  robotChatTrack: string;
  robotChatTopMode: "split" | "3d" | "video";
  robotChatCamId: string;
  robotChatCameras: Array<{ id: string; label: string; active?: boolean; resolution?: string }>;
  robotChatBanner: string | null;
  robotChatError: string | null;
  robotChatData: RobotChatStatePayload | null;
  agentAccessOpen: boolean;
  agentTokens: Array<{
    session_id: string;
    principal: string;
    agent_name: string;
    channel: string;
    status: string;
    effective_scopes: string[];
    expires_at: string;
    ttl_remaining_sec: number;
    verify_code?: string;
    rotation_count: number;
  }>;
  agentBanner: string | null;
  agentError: string | null;
  agentMintedSnippet: string | null;
  cameraOpen: boolean;
  cameraPolicyCode: string;
  cameraDraftCode: string;
  cameraResult: PolicyEvalResult;
  cameraDraftResult: PolicyEvalResult;
  configSyncLabel: string;
  networkSlug: string;
  hostName: string;
  testId: string;
  tourPlaying: boolean;
  tourCaptionsVisible: boolean;
  tourStepIndex: number;
  liveError: string | null;
  loadedLogCache: Record<string, SimTestRun>;
  unchangedStreak: number;
  notModifiedCount: number;
  currentPollMs: number | null;
  lastMeshHash: string | null;
  liveRawCache: Record<string, Record<string, unknown> | null>;
};

const TOUR_INTERVAL_MS = 6_500;
const PRESENCE_INTERVAL_MS = 30_000;
const QUERY_SCHEDULER_TICK_MS = 1_000;
const LOCAL_UI_CONFIG_KEY = "dialtone.uiConfig.v2";

const appElement = document.querySelector<HTMLDivElement>("#app");
if (!appElement) throw new Error("Missing app root");
const app: HTMLDivElement = appElement;

const initialQueries = createDefaultQuerySet(SIMULATED_NETWORKS);

const state: AppState = {
  session: {
    authenticated: false,
    mode: "simulated",
    network: null,
    gateway: "cloudflare-access",
    channels: [],
    admin_channels: [],
    is_superuser: false,
    can_access_test_site: false,
    pending_approvals: 0,
  },
  liveSite: null,
  liveEtag: null,
  networks: SIMULATED_NETWORKS,
  tourSteps: SIMULATED_TOUR_STEPS,
  queries: initialQueries,
  layoutPref: "auto",
  paneContents: [GLOBE_PANE_ID, initialQueries[0].id],
  activePaneIndex: 0,
  maximizedPaneIndex: null,
  globeShowR3: true,
  globeShowShellS2: true,
  globeShowGraph: true,
  configOpen: false,
  profileOpen: false,
  robotChatOpen: false,
  robotChatChannel: "metal",
  robotChatDryRun: true,
  robotChatTrack: "video/mosaic-low",
  robotChatTopMode: "split",
  robotChatCamId: "mosaic",
  robotChatCameras: [
    { id: "mosaic", label: "Mosaic", active: true, resolution: "640x360" },
    { id: "1", label: "Cam 1", active: true, resolution: "1280x720" },
    { id: "2", label: "Cam 2", active: true, resolution: "1280x800" },
    { id: "3", label: "Cam 3", active: true, resolution: "1280x800" },
    { id: "4", label: "Cam 4", active: true, resolution: "1280x800" },
    { id: "5", label: "Cam 5", active: true, resolution: "1280x800" },
  ],
  robotChatBanner: null,
  robotChatError: null,
  robotChatData: null,
  agentAccessOpen: false,
  agentTokens: [],
  agentBanner: null,
  agentError: null,
  agentMintedSnippet: null,
  cameraOpen: false,
  cameraPolicyCode: CAMERA_PRESETS[0].code,
  cameraDraftCode: CAMERA_PRESETS[0].code,
  cameraResult: { ok: true, target: null },
  cameraDraftResult: { ok: true, target: null },
  configSyncLabel: "LOCAL",
  networkSlug: SIMULATED_NETWORKS[0].slug,
  hostName: SIMULATED_NETWORKS[0].hosts[0].name,
  testId:
    SIMULATED_NETWORKS[0].tests[4]?.testId ??
    SIMULATED_NETWORKS[0].tests[0].testId,
  tourPlaying: true,
  tourCaptionsVisible: true,
  tourStepIndex: 0,
  liveError: null,
  loadedLogCache: {},
  unchangedStreak: 0,
  notModifiedCount: 0,
  currentPollMs: 2_000,
  lastMeshHash: null,
  liveRawCache: {},
};

let globeStageEl: HTMLDivElement | null = null;
let globeController: OverviewGlobeController | null = null;
let tourTimer: number | null = null;
let presenceTimer: number | null = null;
let adaptivePollTimer: number | null = null;
let querySchedulerTimer: number | null = null;
let saveConfigTimer: number | null = null;
let schedulerTickSeq = 0;
let lastEffectiveLayout: SplitLayout = currentEffectiveLayout();

void boot();

function currentEffectiveLayout(): SplitLayout {
  if (state.maximizedPaneIndex !== null) return "1";
  return resolveEffectiveLayout(state.layoutPref, window.innerWidth);
}

const RESERVED_PATH_SEGMENTS = new Set([
  "api",
  "assets",
  "auth",
  "code",
  "diagnostics",
  "login",
  "logs",
  "networks",
  "releases",
  "screenshots",
]);

function detectPathChannel(): string | null {
  const m = /^\/([a-z0-9][a-z0-9-]{0,31})\/?$/.exec(window.location.pathname);
  if (!m) return null;
  const slug = m[1];
  if (RESERVED_PATH_SEGMENTS.has(slug)) return null;
  return slug;
}

function resolveLiveEndpoint(canonicalPath: string): string {
  const prefix = (state.session.api_prefix || "/api/mesh").replace(/\/+$/, "");
  if (canonicalPath.startsWith("/api/mesh/")) {
    return `${prefix}/${canonicalPath.slice("/api/mesh/".length)}`;
  }
  return canonicalPath;
}

async function boot(): Promise<void> {
  const pathChannel = detectPathChannel();
  if (window.location.pathname !== "/" && !pathChannel) {
    renderNotFound();
    return;
  }

  state.session = await detectSession(pathChannel);
  if (state.session.authenticated && state.session.mode === "live") {
    state.tourPlaying = false;
    state.tourCaptionsVisible = false;
    await syncLiveEndpointForKind("networks", true);
    state.queries = createDefaultQuerySet(state.networks);
    state.paneContents = [GLOBE_PANE_ID, state.queries[0].id];
    const restoredCloud = await loadUserConfigFromCloudflare();
    if (!restoredCloud) {
      loadUserConfigFromLocalStorage();
      state.configSyncLabel = "CF READY";
    }
  } else {
    loadUserConfigFromLocalStorage();
    await syncPublicLiveControl(true);
  }

  mountShell();
  renderAll();

  if (globeStageEl) {
    const { mountOverviewGlobe } = await import("./overview-globe");
    globeController = await mountOverviewGlobe(
      globeStageEl,
      currentGlobeLayers(),
    );
    syncGlobeFocus();
    renderAll();
  }

  window.addEventListener("resize", () => {
    const next = currentEffectiveLayout();
    if (next !== lastEffectiveLayout) {
      lastEffectiveLayout = next;
      renderAll();
    }
  });

  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      clearAdaptivePollTimer();
      state.currentPollMs = null;
      renderAll();
    } else {
      state.unchangedStreak = 0;
      void runAdaptiveMeshTick();
    }
  });

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      if (state.cameraOpen) {
        state.cameraOpen = false;
        renderAll();
      } else if (state.configOpen) {
        state.configOpen = false;
        renderAll();
      } else if (state.maximizedPaneIndex !== null) {
        state.maximizedPaneIndex = null;
        renderAll();
      }
    }
  });

  startTourTimer();
  startPresenceHeartbeat();
  scheduleNextAdaptivePoll();
  startBestEffortQueryScheduler();
}

/* ===== Cloudflare KV + localStorage UI Config Persistence ===== */

function buildPersistedConfig(): PersistedConfigPayload {
  const theme =
    document.documentElement.dataset.theme === "light" ? "light" : "dark";
  return {
    version: 2,
    layout: state.layoutPref,
    paneContents: [...state.paneContents],
    queries: state.queries.map((q) => ({
      id: q.id,
      label: q.label,
      kind: q.kind,
      source: q.source,
      networkSlug: q.networkSlug,
      rate: q.rate,
    })),
    cameraPolicyCode: state.cameraPolicyCode,
    theme,
  };
}

function hydrateFromPersistedConfig(raw: unknown): boolean {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return false;
  const obj = raw as Partial<PersistedConfigPayload>;
  if (obj.version !== 2) return false;

  const validLayouts = new Set<LayoutPreference>([
    "auto",
    "1",
    "1|1",
    "1/1",
    "1|2",
    "2x2",
  ]);
  if (typeof obj.layout === "string" && validLayouts.has(obj.layout as LayoutPreference)) {
    state.layoutPref = obj.layout as LayoutPreference;
  }

  if (Array.isArray(obj.queries) && obj.queries.length > 0) {
    const now = Date.now();
    const restored: SavedQuery[] = [];
    for (const q of obj.queries) {
      if (!q || typeof q !== "object" || !q.id || !q.kind) continue;
      restored.push({
        id: String(q.id),
        label: String(q.label || `${q.networkSlug}:${q.kind}`),
        kind: q.kind,
        source: q.source === "cloudflare" ? "cloudflare" : "channel",
        networkSlug: String(q.networkSlug || state.networks[0]?.slug || "sim-atlas"),
        rate:
          q.rate === "base" || q.rate === "slow" || q.rate === "med" || q.rate === "fast"
            ? q.rate
            : "med",
        ticks: 0,
        deltas: 0,
        notModified: 0,
        unchangedStreak: 0,
        lastUpdatedAt: null,
        estBytesPerSec: 0,
        nextDueAtMs: now,
      });
    }
    if (restored.length > 0) {
      state.queries = restored;
    }
  }

  if (Array.isArray(obj.paneContents) && obj.paneContents.length > 0) {
    state.paneContents = obj.paneContents.map(String);
  }

  if (typeof obj.cameraPolicyCode === "string" && obj.cameraPolicyCode.trim()) {
    state.cameraPolicyCode = obj.cameraPolicyCode;
    state.cameraDraftCode = obj.cameraPolicyCode;
  }

  if (obj.theme === "light" || obj.theme === "dark") {
    document.documentElement.dataset.theme = obj.theme;
  }

  return true;
}

function loadUserConfigFromLocalStorage(): boolean {
  try {
    const raw = window.localStorage.getItem(LOCAL_UI_CONFIG_KEY);
    if (!raw) return false;
    return hydrateFromPersistedConfig(JSON.parse(raw));
  } catch {
    return false;
  }
}

async function loadUserConfigFromCloudflare(): Promise<boolean> {
  if (!state.session.authenticated) return false;
  try {
    const resp = await fetch("/api/user/ui-config", {
      cache: "no-store",
      signal: AbortSignal.timeout(5_000),
    });
    if (!resp.ok) return false;
    const payload = (await resp.json()) as {
      saved?: boolean;
      config?: unknown;
    };
    if (payload.saved && payload.config) {
      const ok = hydrateFromPersistedConfig(payload.config);
      if (ok) {
        state.configSyncLabel = "CF RESTORED";
        return true;
      }
    }
  } catch {
    // non-fatal fallback
  }
  return false;
}

function persistUserConfig(): void {
  const payload = buildPersistedConfig();
  try {
    window.localStorage.setItem(LOCAL_UI_CONFIG_KEY, JSON.stringify(payload));
  } catch {
    // ignore localStorage quota errors
  }

  if (!state.session.authenticated) {
    state.configSyncLabel = "LOCAL SAVED";
    return;
  }

  state.configSyncLabel = "CF SAVING…";
  if (saveConfigTimer !== null) {
    window.clearTimeout(saveConfigTimer);
  }
  saveConfigTimer = window.setTimeout(() => {
    void fetch("/api/user/ui-config", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      cache: "no-store",
      body: JSON.stringify(payload),
    })
      .then((res) => {
        state.configSyncLabel = res.ok ? "CF SAVED" : "CF SAVE ERR";
        if (!state.configOpen && !state.cameraOpen) renderAll();
      })
      .catch(() => {
        state.configSyncLabel = "CF OFFLINE";
      });
  }, 300);
}

/* ===== Pane & Query Helpers ===== */

function getQueryById(id: string | undefined): SavedQuery {
  return state.queries.find((q) => q.id === id) ?? state.queries[0];
}

function visiblePaneContents(): string[] {
  const eff = resolveEffectiveLayout(state.layoutPref, window.innerWidth);
  const normalized = normalizePaneAssignments(
    state.paneContents,
    state.queries,
    eff,
  );
  if (
    state.maximizedPaneIndex !== null &&
    state.maximizedPaneIndex >= 0 &&
    state.maximizedPaneIndex < normalized.length
  ) {
    return [normalized[state.maximizedPaneIndex]];
  }
  return normalized;
}

function visibleQueryObjects(): SavedQuery[] {
  const contents = visiblePaneContents();
  const seen = new Set<string>();
  const out: SavedQuery[] = [];
  for (const id of contents) {
    if (id === GLOBE_PANE_ID || seen.has(id)) continue;
    const q = state.queries.find((item) => item.id === id);
    if (q) {
      seen.add(q.id);
      out.push(q);
    }
  }
  return out;
}

function currentGlobeLayers(): GlobeQueryLayers {
  return buildQueryDrivenGlobeLayers(
    state.networks,
    visibleQueryObjects(),
    state.hostName,
    !state.session.authenticated,
  );
}

function ensureQueryForKind(kind: TableQuery, networkSlug?: string): SavedQuery {
  const targetNet = networkSlug || state.networkSlug;
  const exact = state.queries.find(
    (q) => q.kind === kind && (kind === "networks" || q.networkSlug === targetNet),
  );
  if (exact) return exact;
  const byKind = state.queries.find((q) => q.kind === kind);
  if (byKind) {
    if (networkSlug) byKind.networkSlug = networkSlug;
    return byKind;
  }
  const created = createCustomQuery(state.queries, {
    kind,
    source: defaultSourceForKind(kind),
    networkSlug: targetNet,
    rate: "med",
  });
  state.queries.push(created);
  return created;
}

function assignContentToPane(paneIndex: number, contentId: string): void {
  const eff = resolveEffectiveLayout(state.layoutPref, window.innerWidth);
  state.paneContents = normalizePaneAssignments(
    state.paneContents,
    state.queries,
    eff,
  );
  const idx = Math.min(
    Math.max(0, paneIndex),
    Math.max(0, state.paneContents.length - 1),
  );
  state.paneContents[idx] = contentId;
  if (contentId !== GLOBE_PANE_ID) {
    const q = getQueryById(contentId);
    state.networkSlug = q.networkSlug;
    const net = networkBySlug(q.networkSlug);
    if (!net.hosts.some((h) => h.name === state.hostName)) {
      state.hostName = net.hosts[0]?.name ?? "";
    }
    if (!net.tests.some((t) => t.testId === state.testId)) {
      state.testId = net.tests[0]?.testId ?? "";
    }
    q.nextDueAtMs = Date.now();
  }
  persistUserConfig();
}

/** Pick the active pane if it's a table pane, or the first non-globe pane, else pane 0. */
function targetQueryPaneIndex(): number {
  const eff = resolveEffectiveLayout(state.layoutPref, window.innerWidth);
  const normalized = normalizePaneAssignments(
    state.paneContents,
    state.queries,
    eff,
  );
  if (
    state.activePaneIndex >= 0 &&
    state.activePaneIndex < normalized.length &&
    normalized[state.activePaneIndex] !== GLOBE_PANE_ID
  ) {
    return state.activePaneIndex;
  }
  const firstTableIdx = normalized.findIndex((c) => c !== GLOBE_PANE_ID);
  if (firstTableIdx >= 0) return firstTableIdx;
  return state.activePaneIndex < normalized.length ? state.activePaneIndex : 0;
}

function startBestEffortQueryScheduler(): void {
  if (querySchedulerTimer !== null) {
    window.clearInterval(querySchedulerTimer);
    querySchedulerTimer = null;
  }
  querySchedulerTimer = window.setInterval(() => {
    if (document.hidden) return;
    const visible = visibleQueryObjects();
    const visibleIds = new Set(visible.map((q) => q.id));
    for (const q of state.queries) {
      if (!visibleIds.has(q.id)) {
        q.estBytesPerSec = 0;
      }
    }
    if (visible.length === 0) return;

    const nowMs = Date.now();
    let anyTouched = false;
    for (const q of visible) {
      if (nowMs < q.nextDueAtMs) continue;
      schedulerTickSeq += 1;
      if (state.session.authenticated) {
        void syncSingleLiveQuery(q).then((changed) => {
          if (changed) {
            syncGlobeFocus();
            renderAll();
          }
        });
      } else {
        tickSimulatedQuery(q, state.networks, nowMs, schedulerTickSeq);
      }
      const nextMs =
        bestEffortIntervalMs(q.rate, q.unchangedStreak, document.hidden) ??
        30_000;
      q.nextDueAtMs = nowMs + nextMs;
      anyTouched = true;
    }

    if (anyTouched && !state.configOpen && !state.cameraOpen) {
      syncGlobeFocus();
      renderAll();
    }
  }, QUERY_SCHEDULER_TICK_MS);
}

/* ===== Session, Live Mesh & Public Live-Control Sync ===== */

async function detectSession(pathChannel: string | null = null): Promise<SessionInfo> {
  try {
    const sessionUrl = pathChannel
      ? `/api/session?channel=${encodeURIComponent(pathChannel)}`
      : "/api/session";
    const response = await fetch(sessionUrl, {
      cache: "no-store",
      signal: AbortSignal.timeout(4_000),
    });
    if (response.ok) {
      const payload = (await response.json()) as Partial<SessionInfo>;
      if (typeof payload.authenticated === "boolean") {
        return {
          authenticated: payload.authenticated,
          mode: payload.authenticated ? "live" : "simulated",
          network: payload.network ?? pathChannel ?? null,
          channel: payload.channel ?? pathChannel ?? null,
          api_prefix: payload.api_prefix ?? null,
          hostname: payload.hostname,
          subject: payload.subject,
          email: payload.email ?? payload.subject ?? null,
          role: payload.role ?? (payload.is_superuser ? "superuser" : "member"),
          is_superuser: Boolean(payload.is_superuser),
          can_access_test_site: Boolean(payload.can_access_test_site),
          test_site_url: payload.test_site_url ?? null,
          channels: Array.isArray(payload.channels) ? payload.channels : [],
          admin_channels: Array.isArray(payload.admin_channels) ? payload.admin_channels : [],
          pending_approvals: typeof payload.pending_approvals === "number" ? payload.pending_approvals : 0,
          origin_count: payload.origin_count,
          gateway: payload.gateway ?? "cloudflare-access",
          login_url: payload.login_url ?? null,
          logout_url: payload.logout_url ?? "/cdn-cgi/access/logout",
        };
      }
    }
  } catch {
    // Offline or static preview
  }
  return {
    authenticated: false,
    mode: "simulated",
    network: null,
    gateway: "cloudflare-access",
    channels: [],
    admin_channels: [],
    is_superuser: false,
    can_access_test_site: false,
    pending_approvals: 0,
  };
}

function viewToQueryKind(view: TourView, networkTab?: string): TableQuery {
  switch (view) {
    case "overview":
      return "networks";
    case "network":
      if (networkTab === "plugins") return "plugins";
      if (networkTab === "recovery") return "recovery";
      return "hosts";
    case "host":
      return "host";
    case "users":
      return "users";
    case "tests":
      return "tests";
    case "log":
      return "log";
  }
}

function queryToPresenceView(query: TableQuery): TourView {
  switch (query) {
    case "networks":
      return "overview";
    case "hosts":
    case "agents":
    case "plugins":
    case "recovery":
      return "network";
    case "host":
      return "host";
    case "users":
      return "users";
    case "tests":
      return "tests";
    case "log":
      return "log";
  }
}

async function syncSingleLiveQuery(q: SavedQuery): Promise<boolean> {
  if (!state.session.authenticated || state.session.mode !== "live") {
    return false;
  }
  q.ticks += 1;
  const changed = await syncLiveEndpointForKind(q.kind, false);
  if (changed) {
    q.deltas += 1;
    q.unchangedStreak = 0;
    q.lastUpdatedAt = new Date().toISOString().slice(11, 19) + "Z";
    q.estBytesPerSec = 140;
  } else {
    q.notModified += 1;
    q.unchangedStreak += 1;
    q.estBytesPerSec = 8;
  }
  return changed;
}

async function syncLiveEndpointForKind(
  kind: TableQuery,
  initial: boolean,
): Promise<boolean> {
  if (!state.session.authenticated || state.session.mode !== "live") {
    return false;
  }

  if (kind === "log" && state.testId && /^[a-f0-9]{32}$/.test(state.testId)) {
    if (state.loadedLogCache[state.testId]) return false;
    const payload = await fetchOptionalJson(resolveLiveEndpoint(`/api/mesh/test-runs/${state.testId}`));
    const run =
      payload?.run && typeof payload.run === "object"
        ? (payload.run as Record<string, unknown>)
        : null;
    if (!run) return false;
    state.loadedLogCache[state.testId] = {
      testId: state.testId,
      name: typeof run.name === "string" ? run.name : state.testId,
      title: typeof run.title === "string" ? run.title : state.testId,
      status:
        run.status === "pass" ||
        run.status === "fail" ||
        run.status === "running" ||
        run.status === "skip"
          ? run.status
          : "pass",
      elapsed: typeof run.elapsed === "string" ? run.elapsed : "0.00",
      timestamp: typeof run.timestamp === "string" ? run.timestamp : "none",
      completedAt:
        typeof run.completed_at === "string" ? run.completed_at : "",
      command:
        typeof run.command === "string"
          ? run.command
          : `go run . test --filter "^${String(run.name ?? "")}$"`,
      artifact:
        typeof run.artifact === "string"
          ? run.artifact
          : `logs/${state.testId}.log`,
      log: typeof run.log === "string" ? run.log : "(empty log)",
    };
    return true;
  }

  const endpoint = liveEndpointForQuery(kind, state.testId);
  if (!endpoint) return false;
  if (endpoint !== "/api/mesh/state" && !state.liveRawCache["/api/mesh/state"]) {
    const meshBootstrap = await fetchOptionalJson(resolveLiveEndpoint("/api/mesh/state"));
    if (meshBootstrap) {
      state.liveRawCache["/api/mesh/state"] = meshBootstrap;
    }
  }
  const payload = await fetchOptionalJson(resolveLiveEndpoint(endpoint));
  if (!payload) {
    if (initial && !state.liveRawCache["/api/mesh/state"]) {
      state.liveError = `Authenticated session active, but ${endpoint} did not respond.`;
    }
    return false;
  }

  state.liveError = null;
  const serialized = JSON.stringify(payload);
  const changed = serialized !== state.lastMeshHash;
  state.lastMeshHash = serialized;
  state.liveRawCache[endpoint] = payload;

  const meshPayload =
    state.liveRawCache["/api/mesh/state"] ??
    (endpoint === "/api/mesh/state"
      ? payload
      : {
          nodes: [],
          mesh_config: { channel: state.session.network ?? "live" },
        });

  const adapted = adaptLiveMeshToNetwork({
    hostname: state.session.hostname || window.location.hostname,
    networkName: state.session.network ?? undefined,
    currentUser: state.session.subject,
    mesh: meshPayload,
    plugins: state.liveRawCache["/api/mesh/plugins"] ?? null,
    sessions: state.liveRawCache["/api/mesh/shell/sessions"] ?? null,
    processes: state.liveRawCache["/api/mesh/processes"] ?? null,
    probe: state.liveRawCache["/api/mesh/probe"] ?? null,
    fullState: state.liveRawCache["/api/mesh/full-state"] ?? null,
    tests: state.liveRawCache["/api/mesh/tests"] ?? null,
    users: state.liveRawCache["/api/mesh/users"] ?? null,
  });

  state.networks = [adapted];
  state.networkSlug = adapted.slug;
  if (!adapted.hosts.some((h) => h.name === state.hostName)) {
    state.hostName = adapted.hosts[0]?.name ?? "";
  }
  if (!adapted.tests.some((t) => t.testId === state.testId)) {
    state.testId = adapted.tests[0]?.testId ?? "";
  }
  state.tourSteps = buildLiveTourSteps(adapted);
  return changed;
}

async function syncPublicLiveControl(initial = false): Promise<boolean> {
  if (state.session.authenticated) return false;
  try {
    const headers: Record<string, string> = {};
    if (state.liveEtag) headers["If-None-Match"] = state.liveEtag;
    const response = await fetch("/api/live", {
      headers,
      cache: "no-store",
      signal: AbortSignal.timeout(4_000),
    });
    if (response.status === 304) {
      state.notModifiedCount += 1;
      return false;
    }
    if (!response.ok) return false;
    const etag = response.headers.get("ETag");
    if (etag) state.liveEtag = etag;
    const payload = (await response.json()) as Record<string, unknown>;
    if (!payload || typeof payload.revision !== "number") return false;
    const next: LiveSiteState = {
      revision: Math.floor(payload.revision),
      updated_at:
        typeof payload.updated_at === "string" ? payload.updated_at : null,
      updated_by:
        typeof payload.updated_by === "string" ? payload.updated_by : null,
      title: typeof payload.title === "string" ? payload.title : null,
      badge: typeof payload.badge === "string" ? payload.badge : null,
      banner: typeof payload.banner === "string" ? payload.banner : null,
      headline: typeof payload.headline === "string" ? payload.headline : null,
      subline: typeof payload.subline === "string" ? payload.subline : null,
      theme:
        payload.theme === "light" || payload.theme === "dark"
          ? payload.theme
          : null,
      view:
        payload.view === "overview" ||
        payload.view === "network" ||
        payload.view === "host" ||
        payload.view === "users" ||
        payload.view === "tests" ||
        payload.view === "log"
          ? payload.view
          : null,
      network: typeof payload.network === "string" ? payload.network : null,
      tour_playing:
        typeof payload.tour_playing === "boolean" ? payload.tour_playing : null,
      fullscreen:
        typeof payload.fullscreen === "boolean" ? payload.fullscreen : null,
    };

    const changed =
      state.liveSite === null || state.liveSite.revision !== next.revision;
    if (!changed) return false;

    state.liveSite = next;
    applyLiveSiteState(next, initial);
    return true;
  } catch {
    return false;
  }
}

function applyLiveSiteState(live: LiveSiteState, initial: boolean): void {
  if (live.theme) {
    document.documentElement.dataset.theme =
      live.theme === "light" ? "light" : "dark";
  }
  if (live.title) {
    document.title = `${live.title} — dialtone.earth`;
  } else if (!state.session.authenticated) {
    document.title = "dialtone.earth — simulated system tour";
  }
  if (live.network) {
    const matched = state.networks.find((n) => n.slug === live.network);
    if (matched) {
      state.networkSlug = matched.slug;
      state.hostName = matched.hosts[0]?.name ?? "";
      state.testId = matched.tests[0]?.testId ?? "";
    }
  }
  if (live.view) {
    const q = ensureQueryForKind(
      viewToQueryKind(live.view),
      live.network ?? undefined,
    );
    const idx = targetQueryPaneIndex();
    state.paneContents[idx] = q.id;
  }
  if (typeof live.tour_playing === "boolean") {
    state.tourPlaying = live.tour_playing;
    state.tourCaptionsVisible = live.tour_playing;
    if (!initial) {
      if (state.tourPlaying) startTourTimer();
      else clearTourTimer();
    }
  }
  if (typeof live.fullscreen === "boolean") {
    state.maximizedPaneIndex = live.fullscreen ? targetQueryPaneIndex() : null;
  }
  if (!initial) {
    renderAll();
    syncGlobeFocus();
  }
}

function clearAdaptivePollTimer(): void {
  if (adaptivePollTimer !== null) {
    window.clearTimeout(adaptivePollTimer);
    adaptivePollTimer = null;
  }
}

function scheduleNextAdaptivePoll(): void {
  clearAdaptivePollTimer();
  const nextMs = computeAdaptivePollMs({
    unchangedStreak: state.unchangedStreak,
    hidden: document.hidden,
  });
  state.currentPollMs = nextMs;
  if (nextMs === null) return;
  adaptivePollTimer = window.setTimeout(() => {
    void runAdaptiveMeshTick();
  }, nextMs);
}

async function runAdaptiveMeshTick(): Promise<void> {
  if (document.hidden) {
    state.currentPollMs = null;
    return;
  }
  const visibleQs = visibleQueryObjects();
  const changed = state.session.authenticated
    ? await syncLiveEndpointForKind(visibleQs[0]?.kind ?? "networks", false)
    : await syncPublicLiveControl(false);
  if (changed) state.unchangedStreak = 0;
  else state.unchangedStreak += 1;
  scheduleNextAdaptivePoll();
  if (!state.configOpen && !state.cameraOpen) renderAll();
}

async function reportLivePresence(): Promise<void> {
  if (!state.session.authenticated || state.session.mode !== "live") return;
  const visibleQs = visibleQueryObjects();
  const activeKind = visibleQs[0]?.kind ?? "networks";
  try {
    await fetch("/api/mesh/presence", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      cache: "no-store",
      body: JSON.stringify({
        view: queryToPresenceView(activeKind),
        node: activeKind === "networks" ? null : state.hostName || null,
      }),
    });
  } catch {
    // Non-blocking heartbeat
  }
}

function startPresenceHeartbeat(): void {
  if (presenceTimer !== null) {
    window.clearInterval(presenceTimer);
    presenceTimer = null;
  }
  if (!state.session.authenticated || state.session.mode !== "live") return;
  void reportLivePresence();
  presenceTimer = window.setInterval(() => {
    if (document.hidden) return;
    void reportLivePresence();
  }, PRESENCE_INTERVAL_MS);
}

async function fetchOptionalJson(
  path: string,
): Promise<Record<string, unknown> | null> {
  try {
    const response = await fetch(path, {
      cache: "no-store",
      signal: AbortSignal.timeout(6_000),
    });
    if (!response.ok) return null;
    const parsed: unknown = await response.json();
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

function buildLiveTourSteps(net: MeshNetwork): TourStep[] {
  const firstHost = net.hosts[0]?.name ?? null;
  const firstTestId = net.tests[0]?.testId;
  return [
    {
      id: "live-overview",
      label: "LIVE OVERVIEW",
      view: "overview",
      networkSlug: net.slug,
      hostName: null,
      headline: `Live mesh ${net.slug} (${net.hosts.length} peers)`,
      caption: `Saved layouts persist in Cloudflare KV across sessions.`,
    },
    {
      id: "live-hosts",
      label: "LIVE HOSTS",
      view: "network",
      networkSlug: net.slug,
      hostName: null,
      networkTab: "hosts",
      headline: `Live peers on ${net.slug}`,
      caption: `Active Dialtone channel query for peer OS/arch, CPU/RAM, RTTs, and probes.`,
    },
    {
      id: "live-host",
      label: "LIVE HOST",
      view: "host",
      networkSlug: net.slug,
      hostName: firstHost,
      headline: `Inspecting host ${firstHost ?? "origin"}`,
      caption: `Single-host telemetry, blob store, and dialtone/shell/1 sessions.`,
    },
    ...(firstTestId
      ? [
          {
            id: "live-log",
            label: "LIVE LOG",
            view: "log" as const,
            networkSlug: net.slug,
            hostName: null,
            testId: firstTestId,
            headline: `Immutable log ${firstTestId.slice(0, 10)}`,
            caption: `Cached once per test-id for zero repeat bandwidth.`,
          },
        ]
      : []),
  ];
}

/* ===== Persistent Full-App Shell & WebGL Reparenting ===== */

function mountShell(): void {
  document.title = state.session.authenticated
    ? `dialtone.earth — live ${state.networkSlug} mesh`
    : state.liveSite?.title
      ? `${state.liveSite.title} — dialtone.earth`
      : "dialtone.earth — simulated system tour";

  app.innerHTML = `
    <main class="hud-shell app-wm-shell">
      <div class="globe-parking" id="globe-parking" hidden></div>
      <section class="app-window-grid earth-split-grid" id="app-window-grid" data-testid="split-grid"></section>
      <section class="config-page" id="config-page" aria-label="Menu and workspace configuration" data-testid="config-page" hidden></section>
      <section class="config-page profile-page" id="profile-page" aria-label="User profile and identity" data-testid="profile-page" hidden></section>
      <section class="config-page robot-chat-page" id="robot-chat-page" aria-label="Robot Chat and P0 Video Control" data-testid="robot-chat-page" hidden></section>
      <section class="config-page agent-access-page" id="agent-access-page" aria-label="LLM Agent Access and Scoped Tokens" data-testid="agent-access-page" hidden></section>
      <section class="config-page camera-page" id="camera-page" aria-label="Camera TypeScript studio" data-testid="camera-page" hidden></section>
      <footer class="app-bottom-bar" id="bottom-table-dock" aria-label="Workspace bottom bar"></footer>
    </main>
  `;

  globeStageEl = document.createElement("div");
  globeStageEl.className = "globe-stage";
  const parking = app.querySelector<HTMLElement>("#globe-parking");
  parking?.appendChild(globeStageEl);
}

function networkBySlug(slug: string): MeshNetwork {
  return state.networks.find((n) => n.slug === slug) ?? state.networks[0];
}

function activeHost(net: MeshNetwork): MeshHost | null {
  return net.hosts.find((h) => h.name === state.hostName) ?? net.hosts[0] ?? null;
}

function activeTestRun(net: MeshNetwork): SimTestRun | null {
  const fromCache = state.loadedLogCache[state.testId];
  if (fromCache) return fromCache;
  return (
    net.tests.find((t) => t.testId === state.testId) ?? net.tests[0] ?? null
  );
}

function renderAll(): void {
  const baseEff = resolveEffectiveLayout(state.layoutPref, window.innerWidth);
  state.paneContents = normalizePaneAssignments(
    state.paneContents,
    state.queries,
    baseEff,
  );
  if (state.activePaneIndex >= state.paneContents.length) {
    state.activePaneIndex = 0;
  }
  if (
    state.maximizedPaneIndex !== null &&
    state.maximizedPaneIndex >= state.paneContents.length
  ) {
    state.maximizedPaneIndex = null;
  }
  lastEffectiveLayout = currentEffectiveLayout();

  const shell = app.querySelector<HTMLElement>(".hud-shell");
  if (shell) {
    shell.classList.toggle(
      "is-config-open",
      state.configOpen || state.profileOpen || state.robotChatOpen || state.agentAccessOpen || state.cameraOpen,
    );
  }

  // Park live WebGL globe before rebuilding window DOM so canvas is NEVER destroyed
  const parking = app.querySelector<HTMLElement>("#globe-parking");
  if (globeStageEl && parking && globeStageEl.parentElement !== parking) {
    parking.appendChild(globeStageEl);
  }

  renderWindowGrid();
  renderConfigPage();
  renderProfilePage();
  renderRobotChatPage();
  renderAgentAccessPage();
  renderCameraPage();
  renderBottomBar();
  bindInteractions();
  globeController?.syncQueryLayers(currentGlobeLayers());
}

function renderWindowGrid(): void {
  const gridEl = app.querySelector<HTMLElement>("#app-window-grid");
  if (!gridEl) return;

  const effectiveLayout = currentEffectiveLayout();
  gridEl.dataset.layout = effectiveLayout;

  const visibleSlots: Array<{ originalIndex: number; contentId: string }> =
    state.maximizedPaneIndex !== null
      ? [
          {
            originalIndex: state.maximizedPaneIndex,
            contentId: state.paneContents[state.maximizedPaneIndex],
          },
        ]
      : state.paneContents.map((contentId, idx) => ({
          originalIndex: idx,
          contentId,
        }));

  gridEl.innerHTML = visibleSlots
    .map(({ originalIndex, contentId }) =>
      contentId === GLOBE_PANE_ID
        ? renderGlobePane(originalIndex)
        : renderQueryPane(getQueryById(contentId), originalIndex),
    )
    .join("");

  // Reparent the live Three.js WebGL globe into the first visible globe pane
  const globeMount = gridEl.querySelector<HTMLElement>(".globe-pane-mount");
  if (globeMount && globeStageEl) {
    globeMount.appendChild(globeStageEl);
  }
}

function buildGlobeStatusMetadata(): {
  brand: string;
  statusPill: string;
  trafficSummary: string;
  camBadge: string;
  authAction: string;
} {
  const summary = summarizeSystemResources(state.networks);
  const primaryNet = networkBySlug(state.networkSlug);
  const isLive = state.session.authenticated && !primaryNet.simulated;
  const liveCtrl = !isLive ? state.liveSite : null;

  const brand = liveCtrl?.title || "dialtone // earth";
  const statusPill = isLive
    ? `<span class="tbl-pill is-live" data-testid="live-badge">LIVE · ${escapeHtml(primaryNet.slug)}</span>`
    : liveCtrl?.badge
      ? `<span class="tbl-pill is-live" data-testid="live-cli-badge">${escapeHtml(liveCtrl.badge)}</span>`
      : `<span class="tbl-pill is-sim" data-testid="simulated-badge">SIM · ${summary.onlineNodes}/${summary.totalNodes}</span>`;

  const visibleQs = visibleQueryObjects();
  const totalBps = visibleQs.reduce((acc, q) => acc + q.estBytesPerSec, 0);
  const baseCadence = formatCadenceLabel(
    state.currentPollMs,
    state.unchangedStreak,
    state.notModifiedCount,
  );
  const trafficSummary =
    visibleQs.length === 0
      ? `BASE ONLY · 0 B/s · ${baseCadence}`
      : `${visibleQs.length} ACTIVE · ${totalBps} B/s · ${baseCadence}`;

  const camBadge =
    state.cameraResult.ok && state.cameraResult.target
      ? `CAM: ${state.cameraResult.target.node ?? `${state.cameraResult.target.lat.toFixed(1)}°,${state.cameraResult.target.lng.toFixed(1)}°`}${state.cameraResult.target.reason ? ` (${state.cameraResult.target.reason})` : ""}`
      : "CAM: free";

  const authAction = isLive
    ? `<a class="tbl-chip" data-testid="auth-logout" href="${escapeHtml(state.session.logout_url || "/cdn-cgi/access/logout")}">sign out</a>`
    : state.session.login_url
      ? `<a class="tbl-chip" data-testid="auth-login" href="${escapeHtml(state.session.login_url)}">sign in</a>`
      : "";

  return { brand, statusPill, trafficSummary, camBadge, authAction };
}

function renderGlobePane(paneIndex: number): string {
  const focused = paneIndex === state.activePaneIndex ? "is-focused" : "";
  const layers = currentGlobeLayers();
  const { brand, statusPill, trafficSummary, camBadge } = buildGlobeStatusMetadata();

  return `
    <div class="earth-pane globe-pane ${focused}" data-pane-index="${paneIndex}" data-testid="query-pane-${paneIndex}" data-pane-type="globe">
      <div class="globe-pane-body">
        <div class="globe-pane-mount" data-testid="globe-pane-mount"></div>
        <aside class="globe-meta-overlay" data-testid="globe-meta-overlay" aria-label="3D globe telemetry">
          <div class="globe-meta-brand-row">
            <a class="tbl-brand" href="/">${escapeHtml(brand)}</a>
            ${statusPill}
          </div>
          <div class="globe-meta-line is-ch" data-testid="globe-layer-legend" title="${escapeHtml(layers.legendTooltip)}">${escapeHtml(layers.legend)}</div>
          <div class="globe-meta-line" data-testid="mesh-cadence">${escapeHtml(trafficSummary)}</div>
          <div class="globe-meta-line" data-testid="camera-readout">${escapeHtml(camBadge)}</div>
        </aside>
      </div>
    </div>
  `;
}

function renderQueryPane(query: SavedQuery, paneIndex: number): string {
  const net = networkBySlug(query.networkSlug);
  const host = activeHost(net);
  const testRun = activeTestRun(net);
  const { columns, rowsHtml } = buildSingleQueryTable(query, net, host, testRun);
  const focused = paneIndex === state.activePaneIndex ? "is-focused" : "";
  const sourceTag = query.source === "cloudflare" ? "CF GATEWAY" : "DIALTONE CH";
  const statsText = `${query.rate} · ${query.estBytesPerSec} B/s · Δ${query.deltas} · ${query.notModified}×304${query.lastUpdatedAt ? ` · ${query.lastUpdatedAt}` : ""}`;

  return `
    <div class="earth-pane ${focused}" data-pane-index="${paneIndex}" data-testid="query-pane-${paneIndex}" data-pane-type="query">
      <div class="earth-pane-head">
        <div class="pane-head-left">
          <span class="pane-num">#${paneIndex + 1}</span>
          <strong class="pane-title">${escapeHtml(query.label)}</strong>
          <span class="pane-source ${query.source === "cloudflare" ? "is-cf" : "is-ch"}">${sourceTag}</span>
        </div>
        <div class="pane-head-right">
          <span class="pane-stats">${escapeHtml(statsText)}</span>
        </div>
      </div>
      <div class="earth-table-scroll">
        <table class="earth-table" data-testid="${paneIndex === 0 ? "earth-table" : `earth-table-${paneIndex}`}">
          <thead>
            <tr>${columns.map((c) => `<th>${escapeHtml(c)}</th>`).join("")}</tr>
          </thead>
          <tbody>
            ${rowsHtml}
          </tbody>
        </table>
      </div>
    </div>
  `;
}

function renderFullscreenTourCaptionsHtml(testId: string): string {
  const tourStep = state.tourSteps[state.tourStepIndex] ?? state.tourSteps[0];
  if (!state.tourCaptionsVisible || !tourStep) return "";
  const liveCtrl = !state.session.authenticated ? state.liveSite : null;
  return `<div class="cfg-tour-cc" data-testid="${testId}" aria-live="polite">
    <div class="cfg-cc-top">
      <span class="cc-kicker">CC · TOUR ${state.tourStepIndex + 1}/${state.tourSteps.length} · ${escapeHtml(tourStep.label)}</span>
      <strong class="cfg-cc-headline">${escapeHtml(liveCtrl?.headline || tourStep.headline)}</strong>
      <span class="cc-controls">
        <button type="button" class="tbl-chip" data-action="prev-step" title="Previous tour step">◀</button>
        <button type="button" class="tbl-chip ${state.tourPlaying ? "is-active" : ""}" data-action="toggle-tour" aria-pressed="${state.tourPlaying}">${state.tourPlaying ? "⏸ tour" : "▶ tour"}</button>
        <button type="button" class="tbl-chip" data-action="next-step" title="Next tour step">▶</button>
      </span>
    </div>
    <div class="cfg-cc-body">${escapeHtml(liveCtrl?.subline || tourStep.caption)}</div>
  </div>`;
}

function buildLineNumbers(code: string): string {
  const count = Math.max(1, code.split("\n").length);
  return Array.from({ length: count }, (_, idx) => String(idx + 1)).join("\n");
}

function formatCameraStatus(result: PolicyEvalResult): { cls: string; text: string } {
  if (!result.ok) {
    return {
      cls: "cfg-cam-err",
      text: `ERROR: ${result.error ?? "Invalid TypeScript policy"}`,
    };
  }
  if (result.target) {
    return {
      cls: "cfg-cam-ok",
      text: `TARGET: ${result.target.node ?? "custom"} (${result.target.lat.toFixed(2)}°, ${result.target.lng.toFixed(2)}°)${result.target.reason ? ` · ${result.target.reason}` : ""}`,
    };
  }
  return { cls: "c-dim", text: "TARGET: null (free orbit)" };
}

function renderCameraPage(): void {
  const camEl = app.querySelector<HTMLElement>("#camera-page");
  if (!camEl) return;
  if (!state.cameraOpen) {
    camEl.innerHTML = "";
    camEl.hidden = true;
    return;
  }

  const ctx = buildCameraContext(
    state.networks,
    state.networkSlug,
    performance.now() / 1000,
  );
  state.cameraDraftResult = evaluateCameraPolicy(state.cameraDraftCode, ctx);
  const status = formatCameraStatus(state.cameraDraftResult);
  const isDirty = state.cameraDraftCode.trim() !== state.cameraPolicyCode.trim();

  const exampleCards = CAMERA_PRESETS.map((p) => {
    const isSelected = state.cameraDraftCode.trim() === p.code.trim();
    const isApplied = state.cameraPolicyCode.trim() === p.code.trim();
    return `<button type="button" class="cam-example-card ${isSelected ? "is-active" : ""}" data-cam-preset="${escapeHtml(p.id)}" data-testid="cam-preset-${escapeHtml(p.id)}">
      <span class="cam-ex-top">
        <strong>${escapeHtml(p.label)}</strong>
        ${isApplied ? `<span class="cam-ex-live">ACTIVE</span>` : ""}
      </span>
      <span class="cam-ex-desc">${escapeHtml(p.description)}</span>
    </button>`;
  }).join("");

  const liveNodeRows = ctx.nodes
    .map((n) => {
      const isTarget =
        state.cameraDraftResult.ok &&
        state.cameraDraftResult.target?.node === n.name;
      return `<tr class="${isTarget ? "is-selected" : ""}">
        <td class="c-strong">${isTarget ? "● " : ""}${escapeHtml(n.name)}</td>
        <td>${n.cpu}%</td>
        <td>${n.mem}%</td>
        <td>${n.rttP95}ms</td>
        <td>${n.gpu > 0 ? `${n.gpu}%` : "—"}</td>
      </tr>`;
    })
    .join("");

  const captionsHtml = renderFullscreenTourCaptionsHtml("camera-tour-captions");

  camEl.hidden = false;
  camEl.innerHTML = `
    <div class="cfg-frame cam-studio-frame">
      ${captionsHtml}
      <header class="cfg-header">
        <div class="earth-bar-left">
          <span class="tbl-brand">CAMERA // TYPESCRIPT GEOLOCATION STUDIO</span>
          <span class="${status.cls}" id="camera-status-pill" data-testid="cam-status">${escapeHtml(status.text)}</span>
        </div>
        <div class="earth-bar-right">
          <button type="button" class="tbl-chip" data-action="open-config">window config</button>
          <button type="button" class="tbl-chip is-active" data-action="apply-camera-ts" data-testid="apply-camera-ts">${isDirty ? "apply* (Ctrl+Enter)" : "apply (Ctrl+Enter)"}</button>
          <button type="button" class="tbl-chip" data-action="close-camera" data-testid="camera-done">done</button>
        </div>
      </header>

      <div class="cam-studio-grid">
        <aside class="cam-sidebar">
          <div class="cfg-section">
            <div class="cfg-section-title">PREFILLED EXAMPLES (1-CLICK LOAD &amp; APPLY)</div>
            <div class="cam-example-list">${exampleCards}</div>
          </div>
          <div class="cfg-section">
            <div class="cfg-section-title">LIVE ctx.nodes SNAPSHOT</div>
            <div class="cfg-table-wrap">
              <table class="earth-table cam-ref-table">
                <thead>
                  <tr><th>NODE</th><th>CPU</th><th>MEM</th><th>p95</th><th>GPU</th></tr>
                </thead>
                <tbody>${liveNodeRows}</tbody>
              </table>
            </div>
          </div>
        </aside>

        <section class="cam-editor-pane">
          <div class="cam-sig-bar">
            <span>ctx.nodes: { name, network, lat, lng, online, cpu, mem, disk, gpu, load1m, rttMs, rttP95, cores, blobs }</span>
            <span>helpers: maxBy, minBy, p95, avg, centroid, Math</span>
          </div>
          <div class="code-ide" data-testid="code-ide">
            <pre class="code-gutter" id="camera-ts-gutter" aria-hidden="true">${buildLineNumbers(state.cameraDraftCode)}</pre>
            <div class="code-surface">
              <pre class="code-pre" id="camera-ts-pre" aria-hidden="true"><code id="camera-ts-highlight" data-testid="camera-ts-highlight">${highlightTypeScript(state.cameraDraftCode)}</code></pre>
              <textarea class="code-textarea" id="camera-ts-editor" data-testid="camera-ts-editor" spellcheck="false" autocomplete="off" autocorrect="off" autocapitalize="off">${escapeHtml(state.cameraDraftCode)}</textarea>
            </div>
          </div>
        </section>
      </div>
    </div>
  `;
}

function renderConfigPage(): void {
  const cfgEl = app.querySelector<HTMLElement>("#config-page");
  if (!cfgEl) return;
  if (!state.configOpen) {
    cfgEl.innerHTML = "";
    cfgEl.hidden = true;
    return;
  }

  const resolvedEff = resolveEffectiveLayout(state.layoutPref, window.innerWidth);
  const autoCard = `<button type="button" class="cfg-layout-card ${state.layoutPref === "auto" ? "is-active" : ""}" data-layout-btn="auto" data-testid="layout-auto" title="Auto: Left/Right on wide displays, Top/Bottom on mobile">
    <span class="cfg-wireframe" data-layout="${resolvedEff}"><i></i><i></i></span>
    <span class="cfg-layout-label">auto (${resolvedEff})</span>
  </button>`;

  const layoutCards =
    autoCard +
    SPLIT_LAYOUTS.map((item) => {
      const active = state.layoutPref === item.id ? "is-active" : "";
      const cells = Array.from({ length: item.panes }, () => `<i></i>`).join("");
      return `<button type="button" class="cfg-layout-card ${active}" data-layout-btn="${item.id}" data-testid="layout-${item.id.replace(/[^a-z0-9]/gi, "_")}" title="${escapeHtml(item.title)}">
        <span class="cfg-wireframe" data-layout="${item.id}">${cells}</span>
        <span class="cfg-layout-label">${escapeHtml(item.label)}</span>
      </button>`;
    }).join("");

  const paneSlots = state.paneContents
    .map((contentId, idx) => {
      const selected = idx === state.activePaneIndex ? "is-active" : "";
      if (contentId === GLOBE_PANE_ID) {
        return `<button type="button" class="cfg-pane-slot ${selected}" data-cfg-pane="${idx}" data-testid="cfg-pane-${idx}">
          <span class="cfg-slot-top">PANE #${idx + 1} · VISUAL PANEL</span>
          <strong class="cfg-slot-name">3D H3 GLOBE</strong>
          <span class="cfg-slot-sub">query-driven H3 tiles + measured RTT arcs</span>
        </button>`;
      }
      const q = getQueryById(contentId);
      const src = q.source === "cloudflare" ? "CF GATEWAY" : "DIALTONE CH";
      return `<button type="button" class="cfg-pane-slot ${selected}" data-cfg-pane="${idx}" data-testid="cfg-pane-${idx}">
        <span class="cfg-slot-top">PANE #${idx + 1} · ${src} · ${escapeHtml(q.rate.toUpperCase())}</span>
        <strong class="cfg-slot-name">${escapeHtml(q.label)}</strong>
        <span class="cfg-slot-sub">${escapeHtml(q.kind)} · ${escapeHtml(q.networkSlug)}</span>
      </button>`;
    })
    .join("");

  const globeAssignedToActive =
    state.paneContents[state.activePaneIndex] === GLOBE_PANE_ID;
  const globeInAnyPane = state.paneContents.includes(GLOBE_PANE_ID);

  const globeRow = `<tr>
    <td>
      <button type="button" class="tbl-chip ${globeAssignedToActive ? "is-active" : globeInAnyPane ? "is-shown" : ""}" data-cfg-assign="${GLOBE_PANE_ID}" data-testid="cfg-assign-globe">${globeAssignedToActive ? `● #${state.activePaneIndex + 1}` : `set #${state.activePaneIndex + 1}`}</button>
      <span class="c-strong cfg-q-name">3D H3 GLOBE</span>
    </td>
    <td><span class="pane-source is-ch">VISUAL</span></td>
    <td class="c-dim">all networks</td>
    <td class="c-dim">camera policy driven</td>
    <td></td>
  </tr>`;

  const rateList: RateTier[] = ["base", "slow", "med", "fast"];
  const rateLabels: Record<RateTier, string> = {
    base: "base 30s",
    slow: "slow 10s",
    med: "med 4s",
    fast: "fast 1.5s",
  };

  const queryRows =
    globeRow +
    state.queries
      .map((q) => {
        const assignedToActive =
          state.paneContents[state.activePaneIndex] === q.id;
        const inAnyPane = state.paneContents.includes(q.id);
        const sourceBtns = (["channel", "cloudflare"] as QuerySource[])
          .map(
            (src) =>
              `<button type="button" class="tbl-chip ${q.source === src ? "is-active" : ""}" data-cfg-source="${escapeHtml(q.id)}:${src}">${src === "cloudflare" ? "cf" : "ch"}</button>`,
          )
          .join("");
        const netBtns = state.networks
          .map(
            (n) =>
              `<button type="button" class="tbl-chip ${q.networkSlug === n.slug ? "is-active" : ""}" data-cfg-net="${escapeHtml(q.id)}:${escapeHtml(n.slug)}">${escapeHtml(n.slug.replace(/^sim-/, ""))}</button>`,
          )
          .join("");
        const rateBtns = rateList
          .map(
            (r) =>
              `<button type="button" class="tbl-chip ${q.rate === r ? "is-active" : ""}" data-cfg-rate="${escapeHtml(q.id)}:${r}" data-testid="rate-${escapeHtml(q.id)}-${r}">${rateLabels[r]}</button>`,
          )
          .join("");
        const rmBtn =
          state.queries.length > 1
            ? `<button type="button" class="tbl-chip" data-remove-query="${escapeHtml(q.id)}" title="Remove query">×</button>`
            : "";
        return `<tr>
          <td>
            <button type="button" class="tbl-chip ${assignedToActive ? "is-active" : inAnyPane ? "is-shown" : ""}" data-cfg-assign="${escapeHtml(q.id)}" data-testid="cfg-assign-${escapeHtml(q.id)}">${assignedToActive ? `● #${state.activePaneIndex + 1}` : `set #${state.activePaneIndex + 1}`}</button>
            <span class="c-strong cfg-q-name">${escapeHtml(q.label)}</span>
          </td>
          <td><span class="cfg-btn-row">${sourceBtns}</span></td>
          <td><span class="cfg-btn-row">${netBtns}</span></td>
          <td><span class="cfg-btn-row">${rateBtns}</span></td>
          <td>${rmBtn}</td>
        </tr>`;
      })
      .join("");

  const addKinds: TableQuery[] = [
    "networks",
    "hosts",
    "agents",
    "log",
    "plugins",
    "users",
    "recovery",
    "tests",
  ];
  const addButtons = addKinds
    .map(
      (kind) =>
        `<button type="button" class="tbl-chip" data-cfg-add="${kind}" data-testid="cfg-add-${kind}">+ ${kind}</button>`,
    )
    .join("");

  const saveLabel = state.session.authenticated
    ? `CLOUDFLARE KV · ${state.configSyncLabel}`
    : `BROWSER STORAGE · ${state.configSyncLabel} (SIGN IN TO SYNC VIA CLOUDFLARE)`;

  const cfgCaptionsHtml = renderFullscreenTourCaptionsHtml("config-tour-captions");
  const isMax = state.maximizedPaneIndex !== null;

  const userChannels = state.session.channels ?? [];
  const activeChannelSlug = (state.session.channel || state.networkSlug || "metal").toLowerCase();
  const channelButtonsHtml =
    userChannels.length > 0
      ? userChannels
          .map((ch) => {
            const isCurrent = ch.slug === activeChannelSlug;
            const roleTag = ch.is_superuser_channel
              ? "SUPERUSER"
              : ch.is_test_channel
                ? "TEST"
                : ch.role.toUpperCase();
            return `<a class="big-tile-btn ${isCurrent ? "is-active" : ""}" href="/${encodeURIComponent(ch.slug)}" data-testid="menu-channel-${escapeHtml(ch.slug)}">
              <span class="big-tile-title"># ${escapeHtml(ch.slug)}</span>
              <span class="big-tile-sub">${escapeHtml(roleTag)} · ${ch.member_count} users</span>
            </a>`;
          })
          .join("")
      : `<a class="big-tile-btn" href="${escapeHtml(state.session.login_url || "/login")}" data-testid="menu-signin-channel">
          <span class="big-tile-title">Sign In to Load Your Channels</span>
          <span class="big-tile-sub">Signed-in user determines visible channels</span>
        </a>`;

  const testSiteCardHtml = state.session.can_access_test_site
    ? `<a class="big-tile-btn is-accent" href="https://test.dialtone.earth/" data-testid="menu-test-site">
        <span class="big-tile-title">test.dialtone.earth</span>
        <span class="big-tile-sub">Superuser Test Workbench &amp; UI Spotlight</span>
      </a>`
    : "";

  const activeChObj = userChannels.find((c) => c.slug === activeChannelSlug);
  const robotChatAvailable = Boolean(
    activeChObj?.authorized_plugins?.includes("robot-chat") ||
      (state.session.authenticated && activeChannelSlug === "metal"),
  );
  const robotChatTileHtml = robotChatAvailable
    ? `<button type="button" class="big-tile-btn is-active" data-action="open-robot-chat" data-channel="${escapeHtml(activeChannelSlug)}" data-testid="menu-plugin-robot-chat">
        <span class="big-tile-title">Robot Chat (#${escapeHtml(activeChannelSlug)})</span>
        <span class="big-tile-sub">P0 Video Control + Robot Chat Plugin</span>
      </button>`
    : "";

  const llmAccessTileHtml = state.session.authenticated
    ? `<button type="button" class="big-tile-btn is-accent" data-action="open-agent-access" data-testid="menu-llm-access">
        <span class="big-tile-title">LLM Access &amp; Tokens</span>
        <span class="big-tile-sub">Mint invites, approve, timeout, rotate &amp; revoke</span>
      </button>`
    : "";

  const quickTableLinksHtml =
    robotChatTileHtml +
    llmAccessTileHtml +
    `<a class="big-tile-btn" href="/graph" data-testid="menu-link-graph">
      <span class="big-tile-title">Dialtone Graph</span>
      <span class="big-tile-sub">R3 · S2 Shell · DAG Inspector</span>
    </a>` +
    [
      { kind: "hosts" as TableQuery, label: "Peers", sub: "Mesh nodes & RTT" },
      { kind: "agents" as TableQuery, label: "Agents", sub: "Active agents table" },
      { kind: "log" as TableQuery, label: "Logs", sub: "Live & test logs table" },
      { kind: "plugins" as TableQuery, label: "Plugins", sub: "Channel plugins" },
      { kind: "users" as TableQuery, label: "Users", sub: "Channel members" },
      { kind: "tests" as TableQuery, label: "Tests", sub: "Test runs table" },
    ]
      .map(
        (item) => `<button type="button" class="big-tile-btn" data-quick-table="${item.kind}" data-testid="menu-table-${item.kind}">
        <span class="big-tile-title">${item.label}</span>
        <span class="big-tile-sub">${item.sub}</span>
      </button>`,
      )
      .join("");

  const controlLinksHtml = state.session.is_superuser
    ? `
      <a class="big-tile-btn" href="/dialtone/admin" data-testid="menu-link-admin">
        <span class="big-tile-title">Admin &amp; Approvals${(state.session.pending_approvals ?? 0) > 0 ? ` (${state.session.pending_approvals})` : ""}</span>
        <span class="big-tile-sub">Channels, plugins, approvals &amp; keys</span>
      </a>
      <a class="big-tile-btn" href="/dialtone/admin#vault-keys-table" data-testid="menu-link-keys">
        <span class="big-tile-title">Secret Keys</span>
        <span class="big-tile-sub">Rotate, rollback &amp; cancel old keys</span>
      </a>
      <a class="big-tile-btn" href="/dialtone/code" data-testid="menu-link-code">
        <span class="big-tile-title">Code</span>
        <span class="big-tile-sub">Hosted git repos on dialtone.earth</span>
      </a>
    `
    : (state.session.admin_channels ?? []).length > 0
      ? `<a class="big-tile-btn" href="/${encodeURIComponent(state.session.admin_channels![0])}/admin" data-testid="menu-link-ch-admin">
          <span class="big-tile-title">${escapeHtml(state.session.admin_channels![0])} Admin</span>
          <span class="big-tile-sub">Manage channel users &amp; plugins</span>
        </a>`
      : "";

  const globeLayerBtnsHtml = `
    <button type="button" class="tbl-chip big-btn ${state.globeShowR3 ? "is-active" : ""}" data-globe-layer="r3" data-testid="menu-globe-r3">R3 Cube: ${state.globeShowR3 ? "ON" : "OFF"}</button>
    <button type="button" class="tbl-chip big-btn ${state.globeShowShellS2 ? "is-active" : ""}" data-globe-layer="s2" data-testid="menu-globe-s2">S2 Shell: ${state.globeShowShellS2 ? "ON" : "OFF"}</button>
    <button type="button" class="tbl-chip big-btn ${state.globeShowGraph ? "is-active" : ""}" data-globe-layer="graph" data-testid="menu-globe-graph">Dialtone Graph: ${state.globeShowGraph ? "ON" : "OFF"}</button>
  `;

  cfgEl.hidden = false;
  cfgEl.innerHTML = `
    <div class="cfg-frame">
      ${cfgCaptionsHtml}
      <header class="cfg-header">
        <div class="earth-bar-left">
          <span class="tbl-brand">MENU</span>
          <span class="tbl-cadence" data-testid="config-sync-status">${escapeHtml(saveLabel)}</span>
        </div>
        <div class="earth-bar-right">
          <button type="button" class="tbl-chip big-btn ${isMax ? "is-active" : ""}" data-action="toggle-fullscreen" data-testid="toggle-fullscreen" aria-pressed="${isMax}">${isMax ? "Split" : "Full"}</button>
          <button type="button" class="tbl-chip big-btn ${state.cameraOpen ? "is-active" : ""}" data-action="open-camera" data-testid="open-camera">Camera</button>
          <button type="button" class="tbl-chip big-btn" data-cfg-reset="1" data-testid="cfg-reset">Reset</button>
          <button type="button" class="tbl-chip big-btn is-active" data-action="close-config" data-testid="config-done">Done</button>
        </div>
      </header>

      <div class="cfg-body">
        <section class="cfg-section">
          <div class="cfg-section-title">1. CHANNELS (VISIBLE TO ${escapeHtml(state.session.email || "GUEST")})</div>
          <div class="big-tile-grid">${channelButtonsHtml}${testSiteCardHtml}</div>
        </section>

        <section class="cfg-section">
          <div class="cfg-section-title">2. TABLES &amp; PANELS (OPENS IN PANE #${state.activePaneIndex + 1})</div>
          <div class="big-tile-grid">${quickTableLinksHtml}${controlLinksHtml}</div>
        </section>

        <section class="cfg-section">
          <div class="cfg-section-title">3. 3D GLOBE LAYERS (R3 · S2 · DIALTONE GRAPH)</div>
          <div class="cfg-layout-row">${globeLayerBtnsHtml}</div>
        </section>

        <section class="cfg-section">
          <div class="cfg-section-title">4. WINDOW LAYOUT (AUTO = LEFT/RIGHT WIDE · TOP/BOTTOM MOBILE)</div>
          <div class="cfg-layout-row">${layoutCards}</div>
        </section>

        <section class="cfg-section">
          <div class="cfg-section-head">
            <span class="cfg-section-title">5. PANE MAP — TAP A PANE (#${state.activePaneIndex + 1} SELECTED), THEN ASSIGN OR SWAP</span>
            <button type="button" class="tbl-chip big-btn" data-action="swap-panes" data-testid="menu-swap-panes">Swap Panes</button>
          </div>
          <div class="cfg-pane-map" data-layout="${resolvedEff}" data-testid="cfg-pane-map">${paneSlots}</div>
        </section>

        <section class="cfg-section">
          <div class="cfg-section-head">
            <span class="cfg-section-title">6. PANEL &amp; QUERY CONFIG</span>
            <span class="cfg-btn-row">${addButtons}</span>
          </div>
          <div class="cfg-table-wrap">
            <table class="earth-table" data-testid="cfg-query-table">
              <thead>
                <tr>
                  <th>PANEL / QUERY (SET IN #${state.activePaneIndex + 1})</th>
                  <th>SOURCE</th>
                  <th>NETWORK</th>
                  <th>BEST-EFFORT RATE</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                ${queryRows}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </div>
  `;
}

async function refreshAgentTokens(): Promise<void> {
  if (!state.session.authenticated) return;
  try {
    const resp = await fetch("/api/agent/tokens", { cache: "no-store" });
    const data = (await resp.json().catch(() => ({}))) as {
      ok?: boolean;
      tokens?: AppState["agentTokens"];
      error?: string;
    };
    if (resp.ok && Array.isArray(data.tokens)) {
      state.agentTokens = data.tokens;
      state.agentError = null;
    } else {
      state.agentError = data.error || `HTTP ${resp.status}`;
    }
  } catch (err) {
    state.agentError = err instanceof Error ? err.message : "Failed to load LLM tokens";
  }
  renderAll();
}

async function mutateAgentToken(
  sessionId: string,
  action: "approve" | "deny" | "extend" | "rotate" | "revoke",
  payload: Record<string, unknown> = {},
): Promise<void> {
  try {
    const resp = await fetch(`/api/agent/tokens/${encodeURIComponent(sessionId)}/${action}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = (await resp.json().catch(() => ({}))) as {
      ok?: boolean;
      token?: string;
      error?: string;
    };
    if (resp.ok) {
      state.agentError = null;
      state.agentBanner = data.token
        ? `Rotated ${sessionId} — new token issued (copy once): ${data.token}`
        : `Session ${sessionId}: ${action} succeeded.`;
    } else {
      state.agentError = data.error || `HTTP ${resp.status}`;
    }
  } catch (err) {
    state.agentError = err instanceof Error ? err.message : `Action ${action} failed`;
  }
  await refreshAgentTokens();
}

async function mintAgentInvite(opts: {
  agentName: string;
  channel: string;
  bundle: string;
  vaultService: string;
  ttlSec: number;
}): Promise<void> {
  try {
    const body: Record<string, unknown> = {
      agent_name: opts.agentName.trim() || "llm-helper",
      channel: opts.channel || "metal",
      bundles: opts.bundle ? [opts.bundle] : [],
      ttl_sec: opts.ttlSec || 3600,
      mode: "invite",
    };
    if (opts.vaultService.trim()) {
      body.vault_services = [opts.vaultService.trim().toLowerCase()];
    }
    const resp = await fetch("/api/agent/auth/mint", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = (await resp.json().catch(() => ({}))) as {
      ok?: boolean;
      invite_code?: string;
      prompt_snippet?: string;
      error?: string;
    };
    if (resp.ok) {
      state.agentError = null;
      state.agentBanner = `Minted one-time invite ${data.invite_code || ""}`;
      state.agentMintedSnippet = data.prompt_snippet || data.invite_code || null;
    } else {
      state.agentError = data.error || `HTTP ${resp.status}`;
    }
  } catch (err) {
    state.agentError = err instanceof Error ? err.message : "Mint failed";
  }
  await refreshAgentTokens();
}

function renderAgentAccessPage(): void {
  const el = app.querySelector<HTMLElement>("#agent-access-page");
  if (!el) return;
  if (!state.agentAccessOpen) {
    el.innerHTML = "";
    el.hidden = true;
    return;
  }

  const activeCh = state.session.channel || "metal";
  const rowsHtml =
    state.agentTokens.length > 0
      ? state.agentTokens
          .map((t) => {
            const ttlMin = Math.max(0, Math.round((t.ttl_remaining_sec || 0) / 60));
            const statusClass =
              t.status === "active"
                ? "is-live"
                : t.status === "pending"
                  ? "is-warn"
                  : "is-sim";
            const actionsHtml =
              t.status === "pending"
                ? `<button type="button" class="tbl-chip big-btn is-active" data-agent-action="approve" data-session-id="${escapeHtml(t.session_id)}">Approve</button>
                   <button type="button" class="tbl-chip big-btn" data-agent-action="deny" data-session-id="${escapeHtml(t.session_id)}">Deny</button>`
                : t.status === "active"
                  ? `<button type="button" class="tbl-chip big-btn" data-agent-action="extend" data-session-id="${escapeHtml(t.session_id)}">+1h</button>
                     <button type="button" class="tbl-chip big-btn" data-agent-action="rotate" data-session-id="${escapeHtml(t.session_id)}">Rotate</button>
                     <button type="button" class="tbl-chip big-btn" data-agent-action="revoke" data-session-id="${escapeHtml(t.session_id)}">Revoke</button>`
                  : `<span class="c-dim">${escapeHtml(t.status)}</span>`;
            return `<tr>
              <td class="c-strong">${escapeHtml(t.principal)}<div class="c-dim">${escapeHtml(t.session_id)}</div></td>
              <td>#${escapeHtml(t.channel)}</td>
              <td><span class="tbl-pill ${statusClass}">${escapeHtml(t.status.toUpperCase())}</span>${t.verify_code ? ` <span class="c-dim">${escapeHtml(t.verify_code)}</span>` : ""}</td>
              <td class="c-mono-line">${escapeHtml(t.effective_scopes.join(", "))}</td>
              <td>${t.status === "active" ? `${ttlMin}m left` : escapeHtml(t.expires_at.slice(0, 19))}</td>
              <td><div class="pane-head-right">${actionsHtml}</div></td>
            </tr>`;
          })
          .join("")
      : `<tr><td colspan="6" class="c-dim">No LLM sessions yet — mint a one-time invite below or let an LLM call POST /api/agent/auth/start.</td></tr>`;

  el.hidden = false;
  el.innerHTML = `
    <div class="cfg-frame">
      <div class="cfg-header">
        <div class="pane-head-left">
          <span class="pane-title">LLM ACCESS &amp; SCOPED TOKENS</span>
          <span class="pane-source is-ch">SYMMETRICAL HTTP + IROH</span>
        </div>
        <div class="pane-head-right">
          <button type="button" class="tbl-chip big-btn" data-action="agent-refresh">Refresh</button>
          <button type="button" class="tbl-chip big-btn is-active" data-action="close-agent-access">Done</button>
        </div>
      </div>

      <div class="cfg-body">
        ${state.agentBanner ? `<div class="tbl-banner-bar is-live">${escapeHtml(state.agentBanner)}</div>` : ""}
        ${state.agentError ? `<div class="tbl-banner-bar is-warn">${escapeHtml(state.agentError)}</div>` : ""}
        ${state.agentMintedSnippet ? `<div class="profile-identity-card"><div class="cfg-section-title">ONE-TIME PROMPT SNIPPET (PASTE INTO ANY LLM)</div><pre class="c-mono-line" style="margin-top:8px;user-select:all;">${escapeHtml(state.agentMintedSnippet)}</pre></div>` : ""}

        <section class="cfg-section">
          <div class="cfg-section-title">1. MINT SCOPED LLM INVITE (AUTO-EXPANDS CAPABILITIES)</div>
          <form id="agent-mint-form" class="cfg-layout-row" style="gap:10px;align-items:stretch;">
            <input type="text" name="agent_name" value="llm-worker" placeholder="agent name" class="tbl-chip big-btn" style="min-width:170px;text-align:left;" />
            <select name="channel" class="tbl-chip big-btn">
              <option value="metal" ${activeCh === "metal" ? "selected" : ""}>#metal</option>
              <option value="test" ${activeCh === "test" ? "selected" : ""}>#test</option>
              <option value="dialtone" ${activeCh === "dialtone" ? "selected" : ""}>#dialtone</option>
            </select>
            <select name="bundle" class="tbl-chip big-btn">
              <option value="bundle:robot-chat@build-1">robot-chat@build-1 (+ cameras)</option>
              <option value="bundle:robot-teleop@build-1">robot-teleop@build-1 (P0 + cameras)</option>
              <option value="bundle:plugin-dev@robot-chat">plugin-dev@robot-chat (HTTP code + #test)</option>
              <option value="bundle:agent-ops@build-1">agent-ops@build-1 (start/stop + cameras)</option>
              <option value="bundle:channel-admin@metal">channel-admin@metal</option>
              <option value="bundle:dialtone-core">dialtone-core (dialtone + dialtone-earth)</option>
            </select>
            <input type="text" name="vault_service" placeholder="optional vault key (e.g. discord)" class="tbl-chip big-btn" style="min-width:210px;text-align:left;" />
            <select name="ttl_sec" class="tbl-chip big-btn">
              <option value="900">15m</option>
              <option value="3600" selected>1h</option>
              <option value="14400">4h</option>
              <option value="86400">24h</option>
            </select>
            <button type="submit" class="tbl-chip big-btn is-active">Mint Invite</button>
          </form>
        </section>

        <section class="cfg-section">
          <div class="cfg-section-title">2. ACTIVE &amp; PENDING LLM SESSIONS TABLE</div>
          <div class="cfg-table-wrap">
            <table class="earth-table" data-testid="agent-tokens-table">
              <thead>
                <tr>
                  <th>PRINCIPAL</th>
                  <th>CHANNEL</th>
                  <th>STATUS</th>
                  <th>EFFECTIVE SCOPES</th>
                  <th>TIMEOUT</th>
                  <th>ACTIONS</th>
                </tr>
              </thead>
              <tbody>${rowsHtml}</tbody>
            </table>
          </div>
        </section>
      </div>
    </div>
  `;
}

function renderProfilePage(): void {
  const profEl = app.querySelector<HTMLElement>("#profile-page");
  if (!profEl) return;
  if (!state.profileOpen) {
    profEl.innerHTML = "";
    profEl.hidden = true;
    return;
  }

  const email = state.session.email || state.session.subject || "";
  const isAuthed = state.session.authenticated && Boolean(email);
  const roleLabel = state.session.is_superuser
    ? "SUPERUSER"
    : (state.session.role || (isAuthed ? "MEMBER" : "GUEST")).toUpperCase();
  const channels = state.session.channels ?? [];
  const pending = state.session.pending_approvals ?? 0;

  const channelListHtml =
    channels.length > 0
      ? channels
          .map(
            (ch) => `<a class="big-tile-btn ${ch.slug === state.session.channel ? "is-active" : ""}" href="/${encodeURIComponent(ch.slug)}" data-testid="profile-channel-${escapeHtml(ch.slug)}">
              <span class="big-tile-title"># ${escapeHtml(ch.slug)}</span>
              <span class="big-tile-sub">${escapeHtml(ch.label)} · ${escapeHtml(ch.role.toUpperCase())}</span>
            </a>`,
          )
          .join("")
      : `<div class="c-dim">Sign in to view your authorized channels.</div>`;

  const testLinkHtml = state.session.can_access_test_site
    ? `<a class="big-tile-btn is-accent" href="https://test.dialtone.earth/" data-testid="profile-test-site">
        <span class="big-tile-title">test.dialtone.earth</span>
        <span class="big-tile-sub">Superuser Test Workbench</span>
      </a>`
    : "";

  const authButtonsHtml = isAuthed
    ? `
      ${pending > 0 ? `<a class="big-tile-btn is-warn" href="/dialtone/admin#approvals" data-testid="profile-approvals">
        <span class="big-tile-title">Pending Approvals (${pending})</span>
        <span class="big-tile-sub">Review &amp; approve agent requests</span>
      </a>` : ""}
      <a class="big-tile-btn" href="${escapeHtml(state.session.login_url || "/login")}" data-testid="profile-switch-user">
        <span class="big-tile-title">Switch User</span>
        <span class="big-tile-sub">Sign in with another email</span>
      </a>
      <a class="big-tile-btn" href="${escapeHtml(state.session.logout_url || "/auth/logout")}" data-testid="auth-logout">
        <span class="big-tile-title">Sign Out</span>
        <span class="big-tile-sub">End session for ${escapeHtml(email)}</span>
      </a>
    `
    : `
      <a class="big-tile-btn is-active" href="${escapeHtml(state.session.login_url || "/login")}" data-testid="auth-login">
        <span class="big-tile-title">Sign In with Email</span>
        <span class="big-tile-sub">Magic link determines your channels &amp; permissions</span>
      </a>
    `;

  profEl.hidden = false;
  profEl.innerHTML = `
    <div class="cfg-frame">
      <header class="cfg-header">
        <div class="earth-bar-left">
          <span class="tbl-brand">USER PROFILE</span>
          <span class="tbl-pill ${state.session.is_superuser ? "is-live" : ""}">${escapeHtml(roleLabel)}</span>
        </div>
        <div class="earth-bar-right">
          <button type="button" class="tbl-chip big-btn is-active" data-action="close-profile" data-testid="profile-done">Done</button>
        </div>
      </header>

      <div class="cfg-body">
        <section class="cfg-section">
          <div class="cfg-section-title">IDENTITY</div>
          <div class="profile-identity-card">
            <div class="profile-identity-email">${escapeHtml(isAuthed ? email : "Not signed in (Simulated Preview)")}</div>
            <div class="profile-identity-meta">Role: ${escapeHtml(roleLabel)} · Channels visible: ${channels.length}${state.session.can_access_test_site ? " · test.dialtone.earth enabled" : ""}</div>
          </div>
          <div class="big-tile-grid" style="margin-top:12px;">${authButtonsHtml}</div>
        </section>

        <section class="cfg-section">
          <div class="cfg-section-title">YOUR CHANNELS</div>
          <div class="big-tile-grid">${channelListHtml}${testLinkHtml}</div>
        </section>
      </div>
    </div>
  `;
}

let rcVideoTimer: number | null = null;
let rcVideoObjectUrl: string | null = null;
let rcVideoInFlight = false;

function stopRobotChatVideoPoller(): void {
  if (rcVideoTimer !== null) {
    window.clearTimeout(rcVideoTimer);
    rcVideoTimer = null;
  }
  if (rcVideoObjectUrl) {
    URL.revokeObjectURL(rcVideoObjectUrl);
    rcVideoObjectUrl = null;
  }
  rcVideoInFlight = false;
}

function scheduleRobotChatVideoPoll(): void {
  if (!state.robotChatOpen || state.robotChatTopMode === "3d") {
    stopRobotChatVideoPoller();
    return;
  }
  if (rcVideoTimer !== null) {
    window.clearTimeout(rcVideoTimer);
    rcVideoTimer = null;
  }
  const hasControl = Boolean(state.robotChatData?.has_control);
  const delayMs = hasControl ? 280 : 850;
  rcVideoTimer = window.setTimeout(() => {
    void pollRobotChatVideoFrame();
  }, delayMs);
}

async function pollRobotChatVideoFrame(): Promise<void> {
  if (!state.robotChatOpen || state.robotChatTopMode === "3d" || rcVideoInFlight) return;
  rcVideoInFlight = true;
  const img = app.querySelector<HTMLImageElement>("#rc-live-video-img");
  const metaEl = app.querySelector<HTMLElement>("#rc-live-video-meta");
  const ch = encodeURIComponent(state.robotChatChannel || "metal");
  const camId = encodeURIComponent(state.robotChatCamId || "mosaic");
  const t0 = performance.now();
  try {
    const res = await fetch(
      `/api/channels/${ch}/cameras/${camId}/frame.jpg?_t=${Date.now()}`,
      { cache: "no-store" },
    );
    const ct = (res.headers.get("Content-Type") || "").toLowerCase();
    if (res.ok && ct.includes("image/")) {
      const blob = await res.blob();
      const nextUrl = URL.createObjectURL(blob);
      if (img) {
        img.src = nextUrl;
        img.style.display = "block";
      }
      if (rcVideoObjectUrl) {
        URL.revokeObjectURL(rcVideoObjectUrl);
      }
      rcVideoObjectUrl = nextUrl;
      const ms = Math.max(1, Math.round(performance.now() - t0));
      const kb = Math.max(1, Math.round(blob.size / 1024));
      if (metaEl) {
        metaEl.textContent = `LIVE · ${state.robotChatCamId.toUpperCase()} · ${kb} KB · ${ms}ms`;
      }
    } else if (metaEl) {
      metaEl.textContent = `STANDBY · ${state.robotChatCamId.toUpperCase()} (HTTP ${res.status})`;
    }
  } catch {
    if (metaEl) {
      metaEl.textContent = `RECONNECTING · ${state.robotChatCamId.toUpperCase()}`;
    }
  } finally {
    rcVideoInFlight = false;
    scheduleRobotChatVideoPoll();
  }
}

function drawRobot3DStage(): void {
  const canvas = app.querySelector<HTMLCanvasElement>("#rc-robot-3d-canvas");
  if (!canvas) return;
  const rect = canvas.getBoundingClientRect();
  const w = Math.max(240, Math.round(rect.width || 360));
  const h = Math.max(160, Math.round(rect.height || 220));
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  canvas.width = w * dpr;
  canvas.height = h * dpr;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;
  ctx.scale(dpr, dpr);

  const hasControl = Boolean(state.robotChatData?.has_control);
  const estop = Boolean(state.robotChatData?.estop_active);
  const accent = estop ? "#ef4444" : hasControl ? "#36d66b" : "#e5e7eb";

  ctx.fillStyle = "#0b0d10";
  ctx.fillRect(0, 0, w, h);

  // Subtle R^3 ground perspective grid
  ctx.strokeStyle = "rgba(255,255,255,0.10)";
  ctx.lineWidth = 1;
  const horizonY = h * 0.72;
  for (let i = -4; i <= 4; i += 1) {
    ctx.beginPath();
    ctx.moveTo(w * 0.5 + i * 24, horizonY - 18);
    ctx.lineTo(w * 0.5 + i * 56, h - 8);
    ctx.stroke();
  }
  for (let row = 0; row < 4; row += 1) {
    const y = horizonY - 14 + row * 16;
    ctx.beginPath();
    ctx.moveTo(w * 0.16, y);
    ctx.lineTo(w * 0.84, y);
    ctx.stroke();
  }

  // 6-DOF robot arm kinematic wireframe
  const baseX = w * 0.5;
  const baseY = h * 0.76;
  const j1 = { x: baseX, y: baseY - 22 };
  const j2 = { x: baseX - 38, y: baseY - 72 };
  const j3 = { x: baseX + 22, y: baseY - 116 };
  const ee = { x: baseX + 68, y: baseY - 96 };

  ctx.strokeStyle = accent;
  ctx.lineWidth = 4;
  ctx.lineCap = "round";
  ctx.lineJoin = "round";
  ctx.beginPath();
  ctx.moveTo(baseX - 28, baseY);
  ctx.lineTo(baseX + 28, baseY);
  ctx.moveTo(baseX, baseY);
  ctx.lineTo(j1.x, j1.y);
  ctx.lineTo(j2.x, j2.y);
  ctx.lineTo(j3.x, j3.y);
  ctx.lineTo(ee.x, ee.y);
  ctx.stroke();

  const joints = [
    { p: j1, label: "J1" },
    { p: j2, label: "J2" },
    { p: j3, label: "J3" },
    { p: ee, label: "EE" },
  ];
  for (const j of joints) {
    ctx.fillStyle = "#0b0d10";
    ctx.beginPath();
    ctx.arc(j.p.x, j.p.y, 6, 0, Math.PI * 2);
    ctx.fill();
    ctx.strokeStyle = accent;
    ctx.lineWidth = 2;
    ctx.stroke();
    ctx.fillStyle = "rgba(255,255,255,0.72)";
    ctx.font = "600 10px ui-monospace, monospace";
    ctx.fillText(j.label, j.p.x + 9, j.p.y + 3);
  }
}

async function refreshRobotChat(channel = state.robotChatChannel): Promise<void> {
  state.robotChatChannel = channel;
  try {
    const [stateRes, camRes] = await Promise.all([
      fetch(`/api/channels/${encodeURIComponent(channel)}/robot-chat/state`, {
        cache: "no-store",
      }),
      fetch(`/api/channels/${encodeURIComponent(channel)}/cameras`, {
        cache: "no-store",
      }).catch(() => null),
    ]);
    const payload = (await stateRes.json()) as RobotChatStatePayload;
    if (!stateRes.ok) {
      state.robotChatError = payload.error || `HTTP ${stateRes.status}`;
    } else {
      state.robotChatData = payload;
      state.robotChatError = null;
      if (payload.video_ticket?.default_track && !state.robotChatTrack) {
        state.robotChatTrack = payload.video_ticket.default_track;
      }
    }
    if (camRes && camRes.ok) {
      const camData = (await camRes.json()) as {
        cameras?: Array<{ id?: string; label?: string; active?: boolean; resolution?: string }>;
      };
      if (Array.isArray(camData.cameras) && camData.cameras.length > 0) {
        state.robotChatCameras = camData.cameras
          .filter((c) => Boolean(c.id))
          .map((c) => ({
            id: String(c.id),
            label: c.id === "mosaic" ? "Mosaic" : `Cam ${c.id}`,
            active: c.active,
            resolution: c.resolution,
          }));
      }
    }
  } catch (err) {
    state.robotChatError = String(err);
  }
  renderAll();
}

async function postRobotChatAction(path: string, body: Record<string, unknown>): Promise<void> {
  state.robotChatError = null;
  state.robotChatBanner = null;
  try {
    const res = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const payload = (await res.json()) as Record<string, any>;
    if (!res.ok || payload.ok === false) {
      state.robotChatError = String(payload.error || payload.message?.summary || `HTTP ${res.status}`);
    } else {
      state.robotChatBanner = String(
        payload.message?.summary ||
          (payload.lease ? "P0 Control active · Direct Iroh P2P unlocked" : payload.released ? "Released P0 control" : "OK"),
      );
    }
  } catch (err) {
    state.robotChatError = String(err);
  }
  await refreshRobotChat(state.robotChatChannel);
}

function renderRobotChatPage(): void {
  const rcEl = app.querySelector<HTMLElement>("#robot-chat-page");
  if (!rcEl) return;
  if (!state.robotChatOpen) {
    stopRobotChatVideoPoller();
    rcEl.innerHTML = "";
    rcEl.hidden = true;
    return;
  }

  const ch = state.robotChatChannel || "metal";
  const d = state.robotChatData;
  const hasControl = Boolean(d?.has_control);
  const estopActive = Boolean(d?.estop_active);
  const topMode = state.robotChatTopMode;

  const camBtnsHtml = state.robotChatCameras
    .filter((c) => c.id === "mosaic" || c.active !== false)
    .map((c) => {
      const active = state.robotChatCamId === c.id;
      return `<button type="button" class="tbl-chip ${active ? "is-active" : ""}" data-rc-cam="${escapeHtml(c.id)}" style="min-height:36px;">${escapeHtml(c.label)}</button>`;
    })
    .join("");

  const msgs = d?.messages ?? [];
  const chatBubblesHtml =
    msgs
      .slice()
      .reverse()
      .map(
        (m) => `
        <div style="display:flex;flex-direction:column;gap:4px;padding:10px 12px;border:1px solid var(--border);border-radius:10px;background:rgba(20,24,30,.72);">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;font-size:11px;color:var(--muted);">
            <span><b>${escapeHtml(m.sender_email)}</b> · ${escapeHtml(m.had_control ? "P0 CONTROL" : m.dry_run ? "DRY-RUN" : "WATCHER")}</span>
            <span>${escapeHtml(m.ts.slice(11, 19))}</span>
          </div>
          <div style="font-size:14px;font-weight:700;color:var(--text);">&gt; ${escapeHtml(m.prompt)}</div>
          <div style="font-size:13px;color:${m.ok ? "#36d66b" : "#ff6b6b"};">${escapeHtml(m.summary)}</div>
        </div>`,
      )
      .join("") ||
    `<div style="padding:14px;color:var(--muted);font-size:13px;">Ready on #${escapeHtml(ch)}. Try: status, cameras, tags, or move j1 +2.</div>`;

  const show3D = topMode === "3d" || topMode === "split";
  const showVideo = topMode === "video" || topMode === "split";
  const topCols = show3D && showVideo ? "repeat(auto-fit, minmax(260px, 1fr))" : "1fr";

  rcEl.hidden = false;
  rcEl.innerHTML = `
    <div class="cfg-frame" style="display:flex;flex-direction:column;height:100%;">
      <header class="cfg-header">
        <div class="earth-bar-left">
          <span class="tbl-brand">ROBOT CHAT · #${escapeHtml(ch.toUpperCase())}</span>
          <span class="tbl-pill ${hasControl ? "is-live" : ""}">${escapeHtml(hasControl ? "P0 CONTROL" : "WATCHER")}</span>
          ${estopActive ? '<span class="tbl-pill is-warn">ESTOP ENGAGED</span>' : ""}
        </div>
        <div class="earth-bar-right" style="gap:6px;flex-wrap:wrap;">
          <button type="button" class="tbl-chip ${topMode === "3d" ? "is-active" : ""}" data-rc-top-mode="3d">3D</button>
          <button type="button" class="tbl-chip ${topMode === "video" ? "is-active" : ""}" data-rc-top-mode="video">Video</button>
          <button type="button" class="tbl-chip ${topMode === "split" ? "is-active" : ""}" data-rc-top-mode="split">3D + Video</button>
          <button type="button" class="tbl-chip" data-action="rc-refresh">Refresh</button>
          <button type="button" class="tbl-chip is-active" data-action="close-robot-chat" data-testid="robot-chat-done">Done</button>
        </div>
      </header>

      <div style="flex:1;min-height:0;display:grid;grid-template-rows:minmax(220px, 46%) minmax(240px, 54%);gap:10px;padding:10px;">
        <!-- TOP PANEL: 3D View (R^3) and/or Live Camera Video (build-1) -->
        <div style="display:grid;grid-template-columns:${topCols};gap:10px;min-height:0;">
          ${
            show3D
              ? `<section style="position:relative;border:1px solid var(--border);border-radius:12px;overflow:hidden;background:#0b0d10;min-height:180px;" data-testid="rc-panel-3d">
                  <canvas id="rc-robot-3d-canvas" style="width:100%;height:100%;display:block;"></canvas>
                  <div style="position:absolute;top:10px;left:10px;padding:6px 10px;border-radius:8px;background:rgba(11,13,16,0.78);border:1px solid var(--border);pointer-events:none;">
                    <div style="font-size:12px;font-weight:800;letter-spacing:.08em;">ROBOT 3D (R³)</div>
                    <div style="font-size:11px;color:var(--muted);">#${escapeHtml(ch)} · jetson-13 · ${escapeHtml(hasControl ? "P0 CONTROL" : state.robotChatDryRun ? "DRY-RUN" : "WATCHER")}</div>
                  </div>
                </section>`
              : ""
          }
          ${
            showVideo
              ? `<section style="position:relative;border:1px solid var(--border);border-radius:12px;overflow:hidden;background:#050608;display:flex;flex-direction:column;min-height:180px;" data-testid="rc-panel-video">
                  <div style="flex:1;min-height:0;position:relative;display:flex;align-items:center;justify-content:center;background:#000;">
                    <img id="rc-live-video-img" alt="build-1 live camera feed" style="width:100%;height:100%;object-fit:contain;display:none;" />
                    <div style="position:absolute;top:10px;left:10px;padding:6px 10px;border-radius:8px;background:rgba(11,13,16,0.78);border:1px solid var(--border);pointer-events:none;">
                      <div style="font-size:12px;font-weight:800;letter-spacing:.08em;">LIVE VIDEO · BUILD-1</div>
                      <div id="rc-live-video-meta" style="font-size:11px;color:#36d66b;">CONNECTING · ${escapeHtml(state.robotChatCamId.toUpperCase())}</div>
                    </div>
                  </div>
                  <div style="display:flex;gap:6px;padding:6px 8px;overflow-x:auto;border-top:1px solid var(--border);background:rgba(12,15,20,0.95);">${camBtnsHtml}</div>
                </section>`
              : ""
          }
        </div>

        <!-- BOTTOM PANEL: Dedicated Interactive Chat Panel -->
        <section style="display:flex;flex-direction:column;min-height:0;border:1px solid var(--border);border-radius:12px;background:rgba(10,13,18,0.94);overflow:hidden;" data-testid="rc-panel-chat">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;padding:8px 12px;border-bottom:1px solid var(--border);flex-wrap:wrap;">
            <span style="font-size:12px;font-weight:800;letter-spacing:.08em;">CHAT · ROBOT-CHAT (#${escapeHtml(ch.toUpperCase())})</span>
            <div style="display:flex;gap:6px;flex-wrap:wrap;">
              <button type="button" class="tbl-chip ${hasControl ? "is-warn" : "is-active"}" data-action="${hasControl ? "rc-release" : "rc-claim"}" data-testid="rc-control-btn">${hasControl ? "Release P0" : "Take Control (P0)"}</button>
              <button type="button" class="tbl-chip ${state.robotChatDryRun ? "is-active" : "is-warn"}" data-action="rc-toggle-dryrun" data-testid="rc-dryrun-btn">${state.robotChatDryRun ? "Dry-Run" : "Live P0"}</button>
              <button type="button" class="tbl-chip is-warn" data-action="rc-estop" data-testid="rc-estop-btn">E-STOP</button>
            </div>
          </div>

          ${state.robotChatBanner ? `<div class="tbl-banner-bar is-live" style="margin:6px 10px 0;">${escapeHtml(state.robotChatBanner)}</div>` : ""}
          ${state.robotChatError ? `<div class="tbl-banner-bar is-warn" style="margin:6px 10px 0;">${escapeHtml(state.robotChatError)}</div>` : ""}

          <div style="flex:1;min-height:0;overflow-y:auto;padding:10px;display:flex;flex-direction:column;gap:8px;" data-testid="rc-chat-stream">
            ${chatBubblesHtml}
          </div>

          <div style="padding:8px 10px;border-top:1px solid var(--border);display:flex;flex-direction:column;gap:8px;background:rgba(14,18,24,0.96);">
            <div style="display:flex;gap:6px;flex-wrap:wrap;">
              <button type="button" class="tbl-chip" data-rc-quick="status">status</button>
              <button type="button" class="tbl-chip" data-rc-quick="cameras">cameras</button>
              <button type="button" class="tbl-chip" data-rc-quick="tags">tags</button>
              <button type="button" class="tbl-chip" data-rc-quick="move j1 +2">move j1 +2</button>
            </div>
            <form id="rc-chat-form" style="display:flex;gap:8px;">
              <input id="rc-chat-input" type="text" placeholder="Message robot-chat on #${escapeHtml(ch)} (e.g. status, cameras, move j1 +2)..." style="flex:1;min-width:160px;min-height:46px;padding:0 12px;border-radius:10px;border:1px solid var(--border);background:rgba(8,11,16,.95);color:var(--text);font-family:inherit;font-size:14px;" />
              <button type="submit" class="tbl-chip big-btn is-active" style="min-height:46px;min-width:86px;" data-testid="rc-send-btn">Send</button>
            </form>
          </div>
        </section>
      </div>
    </div>
  `;

  if (show3D) {
    window.requestAnimationFrame(() => drawRobot3DStage());
  }
  if (showVideo) {
    void pollRobotChatVideoFrame();
  } else {
    stopRobotChatVideoPoller();
  }
}

function renderBottomBar(): void {
  const dockEl = app.querySelector<HTMLElement>("#bottom-table-dock");
  if (!dockEl) return;

  const primaryNet = networkBySlug(state.networkSlug);
  const isLive = state.session.authenticated && !primaryNet.simulated;
  const liveCtrl = !isLive ? state.liveSite : null;
  const step = state.tourSteps[state.tourStepIndex] ?? state.tourSteps[0];
  const inTourMode = state.tourSteps.length > 1 && (!isLive || state.tourPlaying);

  const liveBannerBar = state.liveError
    ? `<div class="tbl-banner-bar is-warn">${escapeHtml(state.liveError)}</div>`
    : liveCtrl?.banner
      ? `<div class="tbl-banner-bar is-live" data-testid="live-cli-banner"><strong>REV #${liveCtrl.revision}</strong> ${escapeHtml(liveCtrl.banner)}</div>`
      : "";

  const tourNavHtml = inTourMode
    ? `<div class="bottom-tour-nav" data-testid="bottom-tour-nav">
        <button type="button" class="tbl-chip big-nav-btn" data-action="prev-step" data-testid="tour-prev" title="Previous tour step" aria-label="Previous tour step">◀</button>
        <button type="button" class="tbl-chip big-nav-btn" data-action="next-step" data-testid="tour-next" title="Next tour step" aria-label="Next tour step">▶</button>
      </div>`
    : "";

  const ccKicker = step
    ? `CC ${state.tourStepIndex + 1}/${state.tourSteps.length}`
    : isLive
      ? `LIVE · ${primaryNet.slug}`
      : "CC";
  const ccHeadline = liveCtrl?.headline || step?.headline || primaryNet.slug;
  const ccBody = liveCtrl?.subline || step?.caption || "";

  const activeCh = state.session.channel || primaryNet.slug || "metal";
  const email = state.session.email || state.session.subject || "";
  const isAuthed = state.session.authenticated && Boolean(email);
  const initial = isAuthed ? email.charAt(0).toUpperCase() : "?";
  const userLabel = isAuthed ? email.split("@")[0] : "Sign In";
  const roleBadge = state.session.is_superuser
    ? `<span class="profile-role-dot is-super" title="Superuser"></span>`
    : isAuthed
      ? `<span class="profile-role-dot is-user" title="Signed in"></span>`
      : "";
  const pending = state.session.pending_approvals ?? 0;
  const pendingBadge =
    pending > 0
      ? `<span class="profile-pending-badge" data-testid="profile-pending-badge">${pending}</span>`
      : "";

  dockEl.innerHTML = `
    <div class="earth-table-frame">
      ${liveBannerBar}
      <div class="earth-table-bar">
        ${tourNavHtml}
        <div class="bottom-cc" id="tour-captions" data-testid="tour-captions" aria-live="polite">
          <span class="bottom-cc-kicker">${escapeHtml(ccKicker)}</span>
          <span class="bottom-cc-text">
            <strong class="bottom-cc-headline">${escapeHtml(ccHeadline)}</strong>${ccBody ? `<span class="bottom-cc-sep"> — </span><span class="bottom-cc-body">${escapeHtml(ccBody)}</span>` : ""}
          </span>
        </div>
        <div class="earth-bar-right bottom-chrome-controls" data-testid="bottom-chrome-controls">
          <button type="button" class="bottom-chrome-btn bottom-channel-btn ${state.configOpen ? "is-active" : ""}" data-action="open-channel-picker" data-testid="bottom-channel-btn" aria-label="Active Channel">
            <span class="channel-live-dot"></span>
            <span>#${escapeHtml(activeCh)}</span>
          </button>
          <button type="button" class="user-profile-fab ${state.profileOpen ? "is-active" : ""}" data-action="open-profile" data-testid="user-profile-btn" aria-label="User Profile">
            <span class="profile-avatar">${escapeHtml(initial)}</span>
            <span class="profile-label">${escapeHtml(userLabel)}</span>
            ${roleBadge}
            ${pendingBadge}
          </button>
          <button type="button" class="tbl-chip corner-menu-btn ${state.configOpen ? "is-active" : ""}" data-action="open-config" data-testid="open-config" aria-label="Menu">Menu</button>
        </div>
      </div>
    </div>
  `;
}

function buildSingleQueryTable(
  query: SavedQuery,
  net: MeshNetwork,
  host: MeshHost | null,
  testRun: SimTestRun | null,
): { columns: string[]; rowsHtml: string } {
  if (query.kind === "networks") {
    const rowsHtml = state.networks
      .map((n) => {
        const agg = aggregateNetwork(n.snapshot);
        const online = n.hosts.filter((h) => h.online).length;
        const pass = n.tests.filter((t) => t.status === "pass").length;
        const selected = n.slug === state.networkSlug ? "is-selected" : "";
        return `<tr class="is-clickable ${selected}" data-select-network="${escapeHtml(n.slug)}">
          <td class="c-strong"><span class="tbl-dot ${online === n.hosts.length ? "is-low" : "is-med"}"></span>${escapeHtml(n.slug)}</td>
          <td>${online}/${n.hosts.length}</td>
          <td>${escapeHtml(agg.cpu)}</td>
          <td>${escapeHtml(agg.memory)}</td>
          <td>${escapeHtml(agg.gpuMemory)}</td>
          <td>${n.blobStore.objects} (${Math.round(n.blobStore.totalBytes / 1_000_000)} MB)</td>
          <td>${pass}/${n.tests.length} pass</td>
        </tr>`;
      })
      .join("");
    return {
      columns: ["NETWORK", "NODES", "CPU", "RAM", "GPU", "BLOBS", "TESTS"],
      rowsHtml,
    };
  }

  if (query.kind === "hosts") {
    const rowsHtml =
      net.hosts
        .map((h) => {
          const cpuPct = h.stats.cpu_percent ?? 0;
          const memPct = h.stats.mem_percent ?? 0;
          const loadClass =
            Math.max(cpuPct, memPct) >= 80
              ? "is-high"
              : Math.max(cpuPct, memPct) >= 55
                ? "is-med"
                : "is-low";
          const selected = h.name === state.hostName ? "is-selected" : "";
          const pathTag =
            h.path_mode === "lan"
              ? " LAN"
              : h.path_mode === "direct"
                ? " DIR"
                : h.path_mode === "relay"
                  ? " RLY"
                  : "";
          const rtt =
            typeof h.rtt_ms === "number" && h.rtt_ms > 0
              ? `${h.rtt_ms.toFixed(1)} ms${pathTag}`
              : "local";
          const cores = h.stats.cpu_cores ?? 0;
          const cpuCell = cores > 0 ? `${cpuPct.toFixed(0)}% (${cores}c)` : `${cpuPct.toFixed(0)}%`;
          const memTotalBytes = h.stats.mem_total_bytes ?? 0;
          const ramCell =
            memTotalBytes > 0
              ? `${((h.stats.mem_used_bytes ?? 0) / 1e9).toFixed(1)}/${(memTotalBytes / 1e9).toFixed(0)} GB`
              : `${memPct.toFixed(0)}%`;
          return `<tr class="is-clickable ${selected}" data-select-host="${escapeHtml(h.name)}" data-host-net="${escapeHtml(net.slug)}">
            <td class="c-strong"><span class="tbl-dot ${loadClass}"></span>${escapeHtml(h.name)}</td>
            <td>${escapeHtml(h.os)}/${escapeHtml(h.arch)}</td>
            <td>${cpuCell}</td>
            <td>${ramCell}</td>
            <td>${escapeHtml(rtt)}</td>
            <td>${h.blobStore.objects}</td>
            <td>${escapeHtml(h.probeSummary)}</td>
          </tr>`;
        })
        .join("") ||
      `<tr><td colspan="7" class="c-dim">No hosts reported in ${escapeHtml(net.slug)}.</td></tr>`;
    return {
      columns: ["HOST", "OS/ARCH", "CPU", "RAM", "RTT", "BLOBS", "PROBES"],
      rowsHtml,
    };
  }

  if (query.kind === "host" && host) {
    const cpuPct = (host.stats.cpu_percent ?? 0).toFixed(1);
    const cores = host.stats.cpu_cores ?? 0;
    const load1m = (host.stats.load_avg_1m ?? 0).toFixed(2);
    const memTotalBytes = host.stats.mem_total_bytes ?? 0;
    const ramSummary =
      memTotalBytes > 0
        ? `RAM ${((host.stats.mem_used_bytes ?? 0) / 1e9).toFixed(1)}/${(memTotalBytes / 1e9).toFixed(0)} GB`
        : `RAM ${(host.stats.mem_percent ?? 0).toFixed(0)}%`;
    const diskTotalBytes = host.stats.disk_total_bytes ?? 0;
    const diskSummary =
      diskTotalBytes > 0
        ? `DISK ${((host.stats.disk_used_bytes ?? 0) / 1e9).toFixed(0)}/${(diskTotalBytes / 1e9).toFixed(0)} GB`
        : `DISK ${(host.stats.disk_percent ?? 0).toFixed(0)}%`;
    const gpuTotalBytes = host.stats.gpu_mem_total_bytes ?? 0;
    const gpuSummary =
      gpuTotalBytes > 0
        ? ` · GPU ${host.gpuName ?? "VRAM"} (${((host.stats.gpu_mem_used_bytes ?? 0) / 1e9).toFixed(1)}/${(gpuTotalBytes / 1e9).toFixed(0)} GB)`
        : "";
    const cpuSummary =
      cores > 0
        ? `CPU ${cpuPct}% (${cores}c, load ${load1m})`
        : `CPU ${cpuPct}% (load ${load1m})`;
    const blobMb = (host.blobStore.totalBytes / 1e6).toFixed(1);
    const rows: Array<[string, string, string]> = [
      [
        "host",
        `${host.name} (${host.os}/${host.arch})`,
        `v${host.version} · ${host.relay_region} · ${host.probeSummary}`,
      ],
      [
        "compute",
        cpuSummary,
        `${ramSummary} · ${diskSummary}${gpuSummary}`,
      ],
      [
        "blobs",
        `${host.blobStore.objects} objects (${blobMb} MB)`,
        host.blobStore.recentTransfer || "content-addressed iroh-blobs store",
      ],
      ...host.processes.map(
        (p): [string, string, string] => [
          `proc:${p.name}`,
          `${p.status} (pid=${p.pid}, restarts=${p.restarts})`,
          p.digest,
        ],
      ),
      ...host.sessions.map(
        (s): [string, string, string] => [
          `shell:${s.name}`,
          `${s.shell} · ${s.status} · ${s.cwd}`,
          `$ ${s.lastCommand}`,
        ],
      ),
    ];
    return {
      columns: ["RESOURCE", "STATE", "DETAIL"],
      rowsHtml: rows
        .map(
          ([k, v, detail]) => `<tr>
            <td class="c-strong">${escapeHtml(k)}</td>
            <td>${escapeHtml(v)}</td>
            <td class="c-dim">${escapeHtml(detail)}</td>
          </tr>`,
        )
        .join(""),
    };
  }

  if (query.kind === "agents") {
    const rows: Array<{ name: string; node: string; state: string; task: string; online: boolean }> = [];
    for (const h of net.hosts) {
      const pluginsList = h.plugins ?? [];
      if (pluginsList.length > 0) {
        for (const p of pluginsList) {
          rows.push({
            name: `${h.name}/${p}`,
            node: h.name,
            state: h.online ? "active" : "offline",
            task: `${h.os}/${h.arch} · ${(h.stats.cpu_percent ?? 0).toFixed(0)}% CPU`,
            online: h.online,
          });
        }
      } else {
        rows.push({
          name: `${h.name}/dialtone`,
          node: h.name,
          state: h.online ? "active" : "offline",
          task: `${h.os}/${h.arch} · ${h.role || "peer"}`,
          online: h.online,
        });
      }
    }
    const rowsHtml =
      rows
        .map(
          (a) => `<tr class="is-clickable" data-select-host="${escapeHtml(a.node)}" data-host-net="${escapeHtml(net.slug)}">
            <td class="c-strong"><span class="tbl-dot ${a.online ? "is-low" : "is-high"}"></span>${escapeHtml(a.name)}</td>
            <td>${escapeHtml(a.node)}</td>
            <td>${escapeHtml(a.state.toUpperCase())}</td>
            <td class="c-dim">${escapeHtml(a.task)}</td>
          </tr>`,
        )
        .join("") ||
      `<tr><td colspan="4" class="c-dim">No agents reported on ${escapeHtml(net.slug)}.</td></tr>`;
    return {
      columns: ["AGENT", "NODE", "STATUS", "RUNTIME / TASK"],
      rowsHtml,
    };
  }

  if (query.kind === "plugins") {
    const rowsHtml =
      net.plugins
        .map(
          (p) => `<tr>
          <td class="c-strong"><span class="tbl-dot ${p.status === "deployed" ? "is-low" : "is-med"}"></span>${escapeHtml(p.name)}</td>
          <td>v${escapeHtml(p.version)}</td>
          <td>${escapeHtml(p.protocol)}</td>
          <td>${escapeHtml(p.runtime)}</td>
          <td>${(p.sizeBytes / 1024).toFixed(0)} KB</td>
          <td>${escapeHtml(p.status)}</td>
        </tr>`,
        )
        .join("") ||
      `<tr><td colspan="6" class="c-dim">No plugins deployed on ${escapeHtml(net.slug)}.</td></tr>`;
    return {
      columns: ["PLUGIN", "VER", "PROTOCOL", "RUNTIME", "SIZE", "STATUS"],
      rowsHtml,
    };
  }

  if (query.kind === "recovery") {
    const rowsHtml =
      net.recoveryEvents
        .map(
          (ev) => `<tr>
          <td class="c-strong">${escapeHtml(ev.host)}</td>
          <td><span class="tbl-dot ${ev.stage === "verified" ? "is-low" : "is-med"}"></span>${escapeHtml(ev.stage)}</td>
          <td>${escapeHtml(ev.trigger)}</td>
          <td>${escapeHtml(ev.action)}</td>
          <td>${ev.recoveryMs} ms</td>
          <td class="c-dim">${escapeHtml(ev.probeAfter)}</td>
        </tr>`,
        )
        .join("") ||
      `<tr><td colspan="6" class="c-dim">No recovery events recorded on ${escapeHtml(net.slug)}.</td></tr>`;
    return {
      columns: ["HOST", "STAGE", "TRIGGER", "ACTION", "RECOVERY", "PROBE"],
      rowsHtml,
    };
  }

  if (query.kind === "users") {
    const rowsHtml =
      net.users
        .map((u) => {
          const locs = u.locations
            .map((l) => `${l.location} [${l.viewingNode || l.viewingView}]`)
            .join("; ");
          return `<tr>
            <td class="c-strong"><span class="tbl-dot ${u.status === "active" ? "is-low" : "is-med"}"></span>${escapeHtml(u.email)}</td>
            <td>${escapeHtml(u.role)}</td>
            <td>${escapeHtml(u.status)}</td>
            <td>${escapeHtml(locs || "—")}</td>
            <td>${escapeHtml(u.shellNodes.join(", ") || "—")}</td>
          </tr>`;
        })
        .join("") ||
      `<tr><td colspan="5" class="c-dim">No active users on ${escapeHtml(net.slug)}.</td></tr>`;
    return {
      columns: ["USER", "ROLE", "STATUS", "LOCATIONS / VIEW", "SHELL NODES"],
      rowsHtml,
    };
  }

  if (query.kind === "tests") {
    const rowsHtml =
      net.tests
        .map((t) => {
          const dot =
            t.status === "pass"
              ? "is-low"
              : t.status === "fail"
                ? "is-high"
                : "is-med";
          const selected = t.testId === state.testId ? "is-selected" : "";
          return `<tr class="is-clickable ${selected}" data-open-log="${escapeHtml(t.testId)}" data-log-net="${escapeHtml(net.slug)}">
            <td class="c-strong"><span class="tbl-dot ${dot}"></span>${escapeHtml(t.title)}</td>
            <td>${escapeHtml(t.status.toUpperCase())}</td>
            <td>${escapeHtml(t.elapsed)}s</td>
            <td class="c-dim">${escapeHtml(t.timestamp)}</td>
            <td class="c-dim">${escapeHtml(t.testId.slice(0, 12))}…</td>
          </tr>`;
        })
        .join("") ||
      `<tr><td colspan="5" class="c-dim">No test runs recorded on ${escapeHtml(net.slug)}.</td></tr>`;
    return {
      columns: ["TEST", "STATUS", "ELAPSED", "TIMESTAMP", "ID"],
      rowsHtml,
    };
  }

  if (!testRun) {
    return {
      columns: ["#", "OUTPUT"],
      rowsHtml: `<tr><td colspan="2" class="c-dim">Select a test run to inspect its immutable log.</td></tr>`,
    };
  }
  const lines = [
    `$ ${testRun.command}   [${testRun.status.toUpperCase()} · ${testRun.elapsed}s · ${testRun.artifact}]`,
    ...testRun.log.split(/\r?\n/),
  ];
  return {
    columns: ["#", `LOG · ${testRun.title}`],
    rowsHtml: lines
      .map(
        (line, idx) => `<tr>
          <td class="c-dim">${idx + 1}</td>
          <td class="c-mono-line">${escapeHtml(line)}</td>
        </tr>`,
      )
      .join(""),
  };
}

function bindInteractions(): void {
  // Bottom-right Channel switcher button -> opens Menu / Channel section
  app
    .querySelectorAll<HTMLButtonElement>('[data-action="open-channel-picker"]')
    .forEach((btn) => {
      btn.addEventListener("click", () => {
        state.profileOpen = false;
        state.cameraOpen = false;
        state.robotChatOpen = false;
        state.agentAccessOpen = false;
        state.configOpen = !state.configOpen;
        renderAll();
      });
    });

  // Bottom-right User Profile open / close
  app
    .querySelectorAll<HTMLButtonElement>('[data-action="open-profile"]')
    .forEach((btn) => {
      btn.addEventListener("click", () => {
        state.configOpen = false;
        state.cameraOpen = false;
        state.robotChatOpen = false;
        state.agentAccessOpen = false;
        state.profileOpen = !state.profileOpen;
        renderAll();
      });
    });

  app
    .querySelector<HTMLButtonElement>('[data-action="close-profile"]')
    ?.addEventListener("click", () => {
      state.profileOpen = false;
      renderAll();
    });

  // LLM Agent Access & Scoped Tokens panel handlers
  app
    .querySelectorAll<HTMLButtonElement>('[data-action="open-agent-access"]')
    .forEach((btn) => {
      btn.addEventListener("click", () => {
        state.configOpen = false;
        state.profileOpen = false;
        state.cameraOpen = false;
        state.robotChatOpen = false;
        state.agentAccessOpen = true;
        renderAll();
        void refreshAgentTokens();
      });
    });

  app
    .querySelector<HTMLButtonElement>('[data-action="close-agent-access"]')
    ?.addEventListener("click", () => {
      state.agentAccessOpen = false;
      renderAll();
    });

  app
    .querySelector<HTMLButtonElement>('[data-action="agent-refresh"]')
    ?.addEventListener("click", () => {
      void refreshAgentTokens();
    });

  app
    .querySelectorAll<HTMLButtonElement>('[data-agent-action]')
    .forEach((btn) => {
      btn.addEventListener("click", () => {
        const sid = btn.dataset.sessionId || "";
        const act = btn.dataset.agentAction as "approve" | "deny" | "extend" | "rotate" | "revoke";
        if (!sid || !act) return;
        const payload = act === "extend" ? { add_sec: 3600 } : {};
        void mutateAgentToken(sid, act, payload);
      });
    });

  app
    .querySelector<HTMLFormElement>("#agent-mint-form")
    ?.addEventListener("submit", (e) => {
      e.preventDefault();
      const form = e.currentTarget as HTMLFormElement;
      const fd = new FormData(form);
      void mintAgentInvite({
        agentName: String(fd.get("agent_name") || "llm-worker"),
        channel: String(fd.get("channel") || "metal"),
        bundle: String(fd.get("bundle") || "bundle:robot-chat@build-1"),
        vaultService: String(fd.get("vault_service") || ""),
        ttlSec: Number(fd.get("ttl_sec") || 3600),
      });
    });

  // Channel Robot-Chat plugin panel handlers
  app
    .querySelectorAll<HTMLButtonElement>('[data-action="open-robot-chat"]')
    .forEach((btn) => {
      btn.addEventListener("click", () => {
        const ch = btn.dataset.channel || state.session.channel || "metal";
        state.configOpen = false;
        state.profileOpen = false;
        state.cameraOpen = false;
        state.agentAccessOpen = false;
        state.robotChatOpen = true;
        state.robotChatChannel = ch;
        renderAll();
        void refreshRobotChat(ch);
      });
    });

  app
    .querySelector<HTMLButtonElement>('[data-action="close-robot-chat"]')
    ?.addEventListener("click", () => {
      state.robotChatOpen = false;
      renderAll();
    });

  app
    .querySelector<HTMLButtonElement>('[data-action="rc-refresh"]')
    ?.addEventListener("click", () => {
      void refreshRobotChat(state.robotChatChannel);
    });

  app
    .querySelector<HTMLButtonElement>('[data-action="rc-claim"]')
    ?.addEventListener("click", () => {
      const ch = encodeURIComponent(state.robotChatChannel || "metal");
      void postRobotChatAction(`/api/channels/${ch}/control/claim`, {
        device: "dialtone-web",
        preempt: Boolean(state.session.is_superuser),
        reason: "web-robot-chat-teleop",
      });
    });

  app
    .querySelector<HTMLButtonElement>('[data-action="rc-release"]')
    ?.addEventListener("click", () => {
      const ch = encodeURIComponent(state.robotChatChannel || "metal");
      void postRobotChatAction(`/api/channels/${ch}/control/release`, {});
    });

  app
    .querySelector<HTMLButtonElement>('[data-action="rc-estop"]')
    ?.addEventListener("click", () => {
      const ch = encodeURIComponent(state.robotChatChannel || "metal");
      void postRobotChatAction(`/api/channels/${ch}/robot-chat/estop`, {});
    });

  app
    .querySelector<HTMLButtonElement>('[data-action="rc-toggle-dryrun"]')
    ?.addEventListener("click", () => {
      state.robotChatDryRun = !state.robotChatDryRun;
      renderAll();
    });

  app.querySelectorAll<HTMLButtonElement>("[data-rc-top-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const m = btn.dataset.rcTopMode as "split" | "3d" | "video" | undefined;
      if (!m) return;
      state.robotChatTopMode = m;
      renderAll();
    });
  });

  app.querySelectorAll<HTMLButtonElement>("[data-rc-cam]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const cid = btn.dataset.rcCam;
      if (!cid) return;
      state.robotChatCamId = cid;
      renderAll();
    });
  });

  app.querySelectorAll<HTMLButtonElement>("[data-rc-track]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const tr = btn.dataset.rcTrack;
      if (!tr) return;
      state.robotChatTrack = tr;
      renderAll();
    });
  });

  app.querySelectorAll<HTMLButtonElement>("[data-rc-quick]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const prompt = btn.dataset.rcQuick || "";
      if (!prompt) return;
      const ch = encodeURIComponent(state.robotChatChannel || "metal");
      void postRobotChatAction(`/api/channels/${ch}/robot-chat/chat`, {
        prompt,
        dry_run: state.robotChatDryRun,
      });
    });
  });

  app
    .querySelector<HTMLFormElement>("#rc-chat-form")
    ?.addEventListener("submit", (event) => {
      event.preventDefault();
      const input = app.querySelector<HTMLInputElement>("#rc-chat-input");
      const prompt = (input?.value || "").trim();
      if (!prompt) return;
      if (input) input.value = "";
      const ch = encodeURIComponent(state.robotChatChannel || "metal");
      void postRobotChatAction(`/api/channels/${ch}/robot-chat/chat`, {
        prompt,
        dry_run: state.robotChatDryRun,
      });
    });

  // Menu quick table tiles (large finger-friendly buttons)
  app.querySelectorAll<HTMLButtonElement>("[data-quick-table]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const kind = btn.dataset.quickTable as TableQuery | undefined;
      if (!kind) return;
      exitTour();
      const q = ensureQueryForKind(kind, state.networkSlug);
      const paneIdx = targetQueryPaneIndex();
      state.activePaneIndex = paneIdx;
      assignContentToPane(paneIdx, q.id);
      state.configOpen = false;
      renderAll();
      syncGlobeFocus();
    });
  });

  // Bottom bar panel / query chips
  app.querySelectorAll<HTMLButtonElement>("[data-pick-content]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const id = btn.dataset.pickContent;
      if (!id) return;
      if (id === GLOBE_PANE_ID) {
        assignContentToPane(state.activePaneIndex, GLOBE_PANE_ID);
      } else {
        exitTour();
        const paneIdx = targetQueryPaneIndex();
        state.activePaneIndex = paneIdx;
        assignContentToPane(paneIdx, id);
      }
      renderAll();
      syncGlobeFocus();
      void reportLivePresence();
    });
  });

  // Per-pane full / split maximize toggle
  app.querySelectorAll<HTMLButtonElement>("[data-max-pane]").forEach((btn) => {
    btn.addEventListener("click", (event) => {
      event.stopPropagation();
      const idx = Number(btn.dataset.maxPane ?? 0);
      state.activePaneIndex = idx;
      state.maximizedPaneIndex = state.maximizedPaneIndex === idx ? null : idx;
      renderAll();
    });
  });

  app
    .querySelector<HTMLButtonElement>('[data-action="toggle-fullscreen"]')
    ?.addEventListener("click", () => {
      state.maximizedPaneIndex =
        state.maximizedPaneIndex !== null ? null : state.activePaneIndex;
      state.configOpen = false;
      renderAll();
    });

  // Menu: toggle unified 3D globe layers (R3 Cube, S2 Shell, Dialtone Graph)
  app.querySelectorAll<HTMLButtonElement>("[data-globe-layer]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const layer = btn.dataset.globeLayer;
      if (layer === "r3") state.globeShowR3 = !state.globeShowR3;
      if (layer === "s2") state.globeShowShellS2 = !state.globeShowShellS2;
      if (layer === "graph") state.globeShowGraph = !state.globeShowGraph;
      globeController?.setR3S2Layers({
        showR3: state.globeShowR3,
        showShellS2: state.globeShowShellS2,
        showGraph: state.globeShowGraph,
      });
      renderAll();
    });
  });

  // Menu: 1-click pane swap (rotates pane assignments cleanly)
  app
    .querySelector<HTMLButtonElement>('[data-action="swap-panes"]')
    ?.addEventListener("click", () => {
      if (state.paneContents.length >= 2) {
        const first = state.paneContents[0];
        state.paneContents = [...state.paneContents.slice(1), first];
        persistUserConfig();
        renderAll();
        syncGlobeFocus();
      }
    });

  // Open / close visual Config Page & Fullscreen Camera Studio
  app
    .querySelectorAll<HTMLButtonElement>('[data-action="open-config"]')
    .forEach((btn) => {
      btn.addEventListener("click", () => {
        state.cameraOpen = false;
        state.profileOpen = false;
        state.robotChatOpen = false;
        state.agentAccessOpen = false;
        state.configOpen = !state.configOpen;
        renderAll();
      });
    });

  app
    .querySelector<HTMLButtonElement>('[data-action="close-config"]')
    ?.addEventListener("click", () => {
      state.configOpen = false;
      for (const q of visibleQueryObjects()) {
        q.nextDueAtMs = Date.now();
      }
      renderAll();
      syncGlobeFocus();
    });

  app
    .querySelectorAll<HTMLButtonElement>('[data-action="open-camera"]')
    .forEach((btn) => {
      btn.addEventListener("click", () => {
        state.configOpen = false;
        state.cameraOpen = !state.cameraOpen;
        if (state.cameraOpen) {
          state.cameraDraftCode = state.cameraPolicyCode;
        }
        renderAll();
      });
    });

  app
    .querySelector<HTMLButtonElement>('[data-action="close-camera"]')
    ?.addEventListener("click", () => {
      state.cameraOpen = false;
      renderAll();
      syncGlobeFocus();
    });

  // Config Page: single-button visual layout cards
  app.querySelectorAll<HTMLButtonElement>("[data-layout-btn]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const nextPref = btn.dataset.layoutBtn as LayoutPreference | undefined;
      if (!nextPref) return;
      state.layoutPref = nextPref;
      state.maximizedPaneIndex = null;
      const eff = resolveEffectiveLayout(state.layoutPref, window.innerWidth);
      state.paneContents = normalizePaneAssignments(
        state.paneContents,
        state.queries,
        eff,
      );
      if (state.activePaneIndex >= state.paneContents.length) {
        state.activePaneIndex = 0;
      }
      persistUserConfig();
      renderAll();
    });
  });

  // Config Page: click a visual pane slot in the pane map
  app.querySelectorAll<HTMLButtonElement>("[data-cfg-pane]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.activePaneIndex = Number(btn.dataset.cfgPane ?? 0);
      renderAll();
    });
  });

  // Config Page: assign globe or query to active pane in 1 click
  app.querySelectorAll<HTMLButtonElement>("[data-cfg-assign]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const id = btn.dataset.cfgAssign;
      if (!id) return;
      assignContentToPane(state.activePaneIndex, id);
      renderAll();
    });
  });

  // Config Page: 1-click source toggle
  app.querySelectorAll<HTMLButtonElement>("[data-cfg-source]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const raw = btn.dataset.cfgSource || "";
      const sep = raw.lastIndexOf(":");
      if (sep < 0) return;
      const q = getQueryById(raw.slice(0, sep));
      q.source = raw.slice(sep + 1) as QuerySource;
      persistUserConfig();
      renderAll();
    });
  });

  // Config Page: 1-click network toggle
  app.querySelectorAll<HTMLButtonElement>("[data-cfg-net]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const raw = btn.dataset.cfgNet || "";
      const sep = raw.lastIndexOf(":");
      if (sep < 0) return;
      const q = getQueryById(raw.slice(0, sep));
      q.networkSlug = raw.slice(sep + 1);
      q.nextDueAtMs = Date.now();
      persistUserConfig();
      renderAll();
    });
  });

  // Config Page: 1-click best-effort rate toggle
  app.querySelectorAll<HTMLButtonElement>("[data-cfg-rate]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const raw = btn.dataset.cfgRate || "";
      const sep = raw.lastIndexOf(":");
      if (sep < 0) return;
      const q = getQueryById(raw.slice(0, sep));
      q.rate = raw.slice(sep + 1) as RateTier;
      q.unchangedStreak = 0;
      q.nextDueAtMs = Date.now();
      persistUserConfig();
      renderAll();
    });
  });

  // Config Page: 1-click add preset query
  app.querySelectorAll<HTMLButtonElement>("[data-cfg-add]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const kind = (btn.dataset.cfgAdd || "hosts") as TableQuery;
      const created = createCustomQuery(state.queries, {
        kind,
        source: defaultSourceForKind(kind),
        networkSlug: state.networkSlug,
        rate: "med",
      });
      state.queries.push(created);
      assignContentToPane(state.activePaneIndex, created.id);
      renderAll();
    });
  });

  // Config Page: remove query
  app.querySelectorAll<HTMLButtonElement>("[data-remove-query]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const removeId = btn.dataset.removeQuery;
      if (!removeId || state.queries.length <= 1) return;
      state.queries = state.queries.filter((q) => q.id !== removeId);
      const eff = resolveEffectiveLayout(state.layoutPref, window.innerWidth);
      state.paneContents = normalizePaneAssignments(
        state.paneContents,
        state.queries,
        eff,
      );
      persistUserConfig();
      renderAll();
    });
  });

  // Config Page: 1-click TypeScript camera policy presets
  app.querySelectorAll<HTMLButtonElement>("[data-cam-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const preset = CAMERA_PRESETS.find((p) => p.id === btn.dataset.camPreset);
      if (!preset) return;
      state.cameraDraftCode = preset.code;
      applyCameraPolicyCode(preset.code);
      renderAll();
    });
  });

  // Camera Studio: syntax-highlighted TypeScript editor (live highlight + scroll sync + Tab + Ctrl+Enter)
  const tsEditor = app.querySelector<HTMLTextAreaElement>("#camera-ts-editor");
  const tsHighlight = app.querySelector<HTMLElement>("#camera-ts-highlight");
  const tsPre = app.querySelector<HTMLElement>("#camera-ts-pre");
  const tsGutter = app.querySelector<HTMLElement>("#camera-ts-gutter");
  const statusPill = app.querySelector<HTMLElement>("#camera-status-pill");
  if (tsEditor) {
    const syncEditorLayers = () => {
      const code = tsEditor.value;
      state.cameraDraftCode = code;
      if (tsHighlight) {
        tsHighlight.innerHTML = highlightTypeScript(code);
      }
      if (tsGutter) {
        tsGutter.textContent = buildLineNumbers(code);
      }
      const ctx = buildCameraContext(
        state.networks,
        state.networkSlug,
        performance.now() / 1000,
      );
      state.cameraDraftResult = evaluateCameraPolicy(code, ctx);
      if (statusPill) {
        const fmt = formatCameraStatus(state.cameraDraftResult);
        statusPill.className = fmt.cls;
        statusPill.textContent = fmt.text;
      }
    };
    tsEditor.addEventListener("input", syncEditorLayers);
    tsEditor.addEventListener("scroll", () => {
      if (tsPre) {
        tsPre.scrollTop = tsEditor.scrollTop;
        tsPre.scrollLeft = tsEditor.scrollLeft;
      }
      if (tsGutter) {
        tsGutter.scrollTop = tsEditor.scrollTop;
      }
    });
    tsEditor.addEventListener("keydown", (event) => {
      if (event.key === "Tab") {
        event.preventDefault();
        const start = tsEditor.selectionStart;
        const end = tsEditor.selectionEnd;
        tsEditor.value =
          tsEditor.value.slice(0, start) + "  " + tsEditor.value.slice(end);
        tsEditor.selectionStart = tsEditor.selectionEnd = start + 2;
        syncEditorLayers();
        return;
      }
      if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
        event.preventDefault();
        state.cameraDraftCode = tsEditor.value;
        applyCameraPolicyCode(tsEditor.value);
        renderAll();
      }
    });
  }

  app
    .querySelector<HTMLButtonElement>('[data-action="apply-camera-ts"]')
    ?.addEventListener("click", () => {
      const code = tsEditor ? tsEditor.value : state.cameraDraftCode;
      state.cameraDraftCode = code;
      applyCameraPolicyCode(code);
      renderAll();
    });

  // Config Page: reset defaults
  app
    .querySelector<HTMLButtonElement>("[data-cfg-reset]")
    ?.addEventListener("click", () => {
      state.queries = createDefaultQuerySet(state.networks);
      state.layoutPref = "auto";
      state.maximizedPaneIndex = null;
      state.paneContents = [GLOBE_PANE_ID, state.queries[0].id];
      state.activePaneIndex = 0;
      state.cameraDraftCode = CAMERA_PRESETS[0].code;
      applyCameraPolicyCode(CAMERA_PRESETS[0].code);
      try {
        window.localStorage.removeItem(LOCAL_UI_CONFIG_KEY);
      } catch {
        // ignore
      }
      if (state.session.authenticated) {
        void fetch("/api/user/ui-config", { method: "DELETE" });
        state.configSyncLabel = "CF RESET";
      } else {
        state.configSyncLabel = "LOCAL RESET";
      }
      renderAll();
    });

  // Focus live pane on click
  app.querySelectorAll<HTMLElement>("[data-pane-index]").forEach((pane) => {
    pane.addEventListener("mousedown", () => {
      const idx = Number(pane.dataset.paneIndex ?? 0);
      if (idx !== state.activePaneIndex) {
        state.activePaneIndex = idx;
        const contentId = state.paneContents[idx];
        if (contentId && contentId !== GLOBE_PANE_ID) {
          state.networkSlug = getQueryById(contentId).networkSlug;
        }
        renderAll();
        syncGlobeFocus();
      }
    });
  });

  // Row drill-downs inside query tables
  app
    .querySelectorAll<HTMLElement>("[data-select-network]")
    .forEach((row) => {
      row.addEventListener("click", () => {
        const slug = row.dataset.selectNetwork;
        if (!slug) return;
        exitTour();
        state.networkSlug = slug;
        const q = ensureQueryForKind("hosts", slug);
        const idx = targetQueryPaneIndex();
        state.activePaneIndex = idx;
        assignContentToPane(idx, q.id);
        renderAll();
        syncGlobeFocus();
      });
    });

  app.querySelectorAll<HTMLElement>("[data-select-host]").forEach((row) => {
    row.addEventListener("click", () => {
      const hostName = row.dataset.selectHost;
      const netSlug = row.dataset.hostNet || state.networkSlug;
      if (!hostName) return;
      exitTour();
      state.networkSlug = netSlug;
      state.hostName = hostName;
      const q = ensureQueryForKind("host", netSlug);
      const idx = targetQueryPaneIndex();
      state.activePaneIndex = idx;
      assignContentToPane(idx, q.id);
      renderAll();
      syncGlobeFocus();
      void reportLivePresence();
    });
  });

  app.querySelectorAll<HTMLElement>("[data-open-log]").forEach((row) => {
    row.addEventListener("click", () => {
      const id = row.dataset.openLog;
      const netSlug = row.dataset.logNet || state.networkSlug;
      if (!id) return;
      exitTour();
      state.networkSlug = netSlug;
      state.testId = id;
      const q = ensureQueryForKind("log", netSlug);
      const idx = targetQueryPaneIndex();
      state.activePaneIndex = idx;
      assignContentToPane(idx, q.id);
      renderAll();
    });
  });

  // Tour controls (inside globe panel and config closed-caption bar)
  app
    .querySelectorAll<HTMLButtonElement>('[data-action="prev-step"]')
    .forEach((btn) => {
      btn.addEventListener("click", () => {
        const nextIdx =
          (state.tourStepIndex - 1 + state.tourSteps.length) %
          state.tourSteps.length;
        applyTourStep(nextIdx, false);
      });
    });

  app
    .querySelectorAll<HTMLButtonElement>('[data-action="next-step"]')
    .forEach((btn) => {
      btn.addEventListener("click", () => {
        const nextIdx = (state.tourStepIndex + 1) % state.tourSteps.length;
        applyTourStep(nextIdx, false);
      });
    });

  app
    .querySelectorAll<HTMLButtonElement>('[data-action="toggle-tour"]')
    .forEach((btn) => {
      btn.addEventListener("click", () => {
        state.tourPlaying = !state.tourPlaying;
        state.tourCaptionsVisible = state.tourPlaying;
        if (state.tourPlaying) startTourTimer();
        else clearTourTimer();
        renderAll();
      });
    });
}

function applyTourStep(index: number, keepPlaying: boolean): void {
  const step = state.tourSteps[index];
  if (!step) return;
  state.tourStepIndex = index;
  state.tourCaptionsVisible = true;
  const kind = viewToQueryKind(step.view, step.networkTab);
  if (step.networkSlug) {
    state.networkSlug = step.networkSlug;
    const net = networkBySlug(step.networkSlug);
    state.hostName = step.hostName ?? net.hosts[0]?.name ?? "";
    state.testId = step.testId ?? net.tests[0]?.testId ?? "";
  }
  const q = ensureQueryForKind(kind, step.networkSlug ?? undefined);
  const idx = targetQueryPaneIndex();
  if (state.paneContents[idx] !== GLOBE_PANE_ID) {
    state.paneContents[idx] = q.id;
  }
  if (!keepPlaying) {
    state.tourPlaying = false;
    clearTourTimer();
  }
  renderAll();
  syncGlobeFocus();
}

function applyCameraPolicyCode(code: string): void {
  const ctx = buildCameraContext(
    state.networks,
    state.networkSlug,
    performance.now() / 1000,
  );
  const result = evaluateCameraPolicy(code, ctx);
  state.cameraResult = result;
  if (result.ok) {
    state.cameraPolicyCode = code;
    persistUserConfig();
    globeController?.setCameraTarget(result.target);
  }
}

function syncGlobeFocus(): void {
  globeController?.syncQueryLayers(currentGlobeLayers());
  const ctx = buildCameraContext(
    state.networks,
    state.networkSlug,
    performance.now() / 1000,
  );
  const result = evaluateCameraPolicy(state.cameraPolicyCode, ctx);
  state.cameraResult = result;
  if (result.ok) {
    globeController?.setCameraTarget(result.target);
  }
}

function startTourTimer(): void {
  clearTourTimer();
  if (!state.tourPlaying) return;
  tourTimer = window.setInterval(() => {
    if (!state.tourPlaying || document.hidden) return;
    const nextIdx = (state.tourStepIndex + 1) % state.tourSteps.length;
    applyTourStep(nextIdx, true);
  }, TOUR_INTERVAL_MS);
}

function clearTourTimer(): void {
  if (tourTimer !== null) {
    window.clearInterval(tourTimer);
    tourTimer = null;
  }
}

function exitTour(): void {
  state.tourPlaying = false;
  state.tourCaptionsVisible = false;
  clearTourTimer();
}

function renderNotFound(): void {
  document.title = "404 — dialtone.earth";
  app.innerHTML = `
    <main class="hud-shell error-page">
      <section class="terminal-overlay">
        <a class="hud-brand" href="/">dialtone // earth</a>
        <h1>404 // NOT FOUND</h1>
        <a class="text-link" href="/">[ ESC ] RETURN TO DIALTONE.EARTH</a>
      </section>
    </main>
  `;
}

function escapeHtml(value: string): string {
  return value.replace(
    /[&<>"']/g,
    (character) =>
      ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#039;",
      })[character] ?? character,
  );
}
