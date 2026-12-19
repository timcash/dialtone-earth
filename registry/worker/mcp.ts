import {
  actorCanReadRepo,
  actorCanWriteRepo,
  actorHasScope,
  actorVisibleChannels,
  createAgentUpgradeRequest,
  deriveHumanScopes,
  handleAgentAuthRoute,
  isPlanOnlyActor,
  listAgentSessions,
  listRevocations,
  normalizeLoopRole,
  resolveAgentLoopRole,
  resolveUnifiedActor,
  touchAgentSessionActivity,
  type AgentLoopRole,
  type UnifiedActor,
} from "./agent-auth.ts";
import type { MagicLinkDeps } from "./auth.ts";
import {
  appendChannelLogEntries,
  filterSortPaginateLogs,
  loadChannelLogs,
  type ChannelLogInput,
} from "./channel-logs.ts";
import { buildLlmsTxt, buildReadmeMarkdown } from "./docs.ts";
import type { GatewayEnv } from "./gateway.ts";
import {
  listActiveGrantsForChannels,
  listSigningKeysPublic,
  listVaultKeyServices,
} from "./grants.ts";
import { recordAgentLoopReadSync } from "./loop-fsm.ts";
import {
  actorCanCoordinateLoop,
  computeChannelLoopNext,
  computeParetoFrontier,
  createLlmInviteFlow,
  enrichGoalWithGuidance,
  filterLoopCoordination,
  getDialtoneLoopPrompt,
  isStageAllowedForRole,
  loadChannelLoops,
  normalizeStage,
  recordChannelLoopCoordination,
  recordChannelLoopUpdate,
  transitionChannelLoopGoal,
  type LoopCoordinationInput,
  type LoopMutationInput,
  type LoopTransitionInput,
} from "./loops.ts";
import {
  deepRedact,
  readMeshJson,
  readMeshSnapshotStatus,
} from "./mesh-snapshots.ts";
import {
  SUPERUSER_CHANNEL,
  canAdminChannel,
  isSiteSuperuser,
  isValidChannelSlug,
  loadRbacState,
  type RbacState,
} from "./rbac.ts";
import {
  handleRegistryRoute,
  listHostedCodeRepos,
  listHostedPluginNames,
  readHostedPluginRecord,
  readLatestReleaseForRepo,
} from "./registry.ts";
import {
  handleVideoControlRoute,
  type VideoControlEnv,
} from "./video-control.ts";

const MCP_PROTOCOL_VERSION = "2025-03-26";
const MCP_SERVER_INFO = {
  name: "dialtone-earth-mcp",
  version: "1.3.0",
};

interface McpToolDef {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

/**
 * Symmetrical parity registry mapping every MCP tool to its exact CLI & HTTP REST counterpart.
 * Tested in tests/mcp-docs.test.mjs so MCP and dialtone-earth CLI never drift.
 */
export const MCP_TOOL_CLI_PARITY_MAP: Record<
  string,
  { cli: string; http: string; tier: "base" | "admin" | "superuser" }
> = {
  whoami: { cli: "dialtone-earth agent whoami", http: "GET /api/agent/whoami", tier: "base" },
  agent_ping: { cli: "dialtone-earth agent ping", http: "POST /api/channels/<ch>/agents/ping", tier: "base" },
  request_access_upgrade: { cli: "dialtone-earth agent upgrade", http: "POST /api/agent/upgrade", tier: "base" },
  get_readme: { cli: "dialtone-earth help", http: "GET /readme.md", tier: "base" },
  loop_prompt: { cli: "dialtone loop prompt", http: "GET /readme?topic=loop", tier: "base" },
  list_channels: { cli: "dialtone channel list", http: "GET /api/agent/whoami", tier: "base" },
  get_channel_mesh: { cli: "dialtone-earth mesh preview", http: "GET /api/channels/<ch>/mesh/state", tier: "base" },
  list_plugins: { cli: "dialtone-earth plugins list", http: "GET /api/plugins", tier: "base" },
  query_logs: { cli: "dialtone-earth logs", http: "GET /api/channels/<ch>/logs", tier: "base" },
  emit_log: { cli: "dialtone-earth logs (POST)", http: "POST /api/channels/<ch>/logs", tier: "base" },
  loop_next: { cli: "dialtone loop next", http: "GET /api/channels/<ch>/loops/next", tier: "base" },
  loop_transition: { cli: "dialtone loop transition", http: "POST /api/channels/<ch>/loops/transition", tier: "base" },
  loop_status: { cli: "dialtone loop archive --pareto", http: "GET /api/channels/<ch>/loops", tier: "base" },
  loop_coordination_feed: { cli: "dialtone loop plans", http: "GET /api/channels/<ch>/loops/coordinate", tier: "base" },
  loop_coordinate: { cli: "dialtone loop plan", http: "POST /api/channels/<ch>/loops/coordinate", tier: "base" },
  loop_record_run: { cli: "dialtone loop init|plan|adapt|simplify|speed|research|compare", http: "POST /api/channels/<ch>/loops", tier: "base" },
  list_repos: { cli: "dialtone-earth code list", http: "GET /api/code", tier: "base" },
  code_tree: { cli: "dialtone-earth agent code tree <repo>", http: "GET /api/code/<repo>/tree", tier: "base" },
  code_read: { cli: "dialtone-earth agent code read <repo> <path>", http: "GET /api/code/<repo>/file/<path>", tier: "base" },
  code_commit: { cli: "dialtone-earth agent code commit <repo>", http: "POST /api/code/<repo>/commit", tier: "base" },
  list_agents: { cli: "dialtone-earth agent ls", http: "GET /api/channels/<ch>/agents", tier: "base" },
  control_agent: { cli: "dialtone-earth agent start|stop|restart <id>", http: "POST /api/channels/<ch>/agents/<id>/<action>", tier: "base" },
  list_cameras: { cli: "dialtone-earth agent cameras", http: "GET /api/channels/<ch>/cameras", tier: "base" },
  robot_chat_send: { cli: "dialtone robot-chat", http: "POST /api/channels/<ch>/robot-chat/chat", tier: "base" },
  list_grants_and_sessions: { cli: "dialtone-earth agent ls", http: "GET /api/agent/tokens", tier: "admin" },
  create_llm_invite: { cli: "dialtone-earth agent mint --mode invite", http: "POST /api/admin/llm-invite", tier: "admin" },
  approve_session: { cli: "dialtone-earth agent approve <id>", http: "POST /api/agent/tokens/<id>/approve", tier: "admin" },
  deny_session: { cli: "dialtone-earth agent deny <id>", http: "POST /api/agent/tokens/<id>/deny", tier: "admin" },
  rotate_session: { cli: "dialtone-earth agent rotate <id>", http: "POST /api/agent/tokens/<id>/rotate", tier: "admin" },
  revoke_session: { cli: "dialtone-earth agent revoke <id>", http: "POST /api/agent/tokens/<id>/revoke", tier: "admin" },
  tag_session: { cli: "dialtone-earth agent tag <id>", http: "POST /api/agent/tokens/<id>/tag", tier: "admin" },
  list_keys_metadata: { cli: "dialtone-earth auth status", http: "GET /api/vault/services", tier: "superuser" },
};

const BASE_TOOLS: McpToolDef[] = [
  {
    name: "whoami",
    description:
      "Inspect your verified dialtone.earth identity, principal kind (human or agent), access level (superuser, execute, or plan), tags, visible channels, administered channels, and effective RBAC scopes.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "agent_ping",
    description:
      "Send a liveness heartbeat ping so this agent stays visible in the Dialtone live Agents table (and immediately reappears if previously dropped as stale/idle).",
    inputSchema: {
      type: "object",
      properties: {
        channel: { type: "string", description: "Channel slug (default: metal)" },
      },
    },
  },
  {
    name: "request_access_upgrade",
    description:
      "Request an access control upgrade for this agent session over the Loop (e.g. upgrading role plan -> test or work, or adding target repos). Sends an immediate push notification + 1-tap approval card to the owner on Dialtone iOS showing what the upgrade is for, and records a proposal in the channel Loop Coordination feed. Once approved, your existing bearer token upgrades in place.",
    inputSchema: {
      type: "object",
      properties: {
        requested_role: {
          type: "string",
          enum: ["plan", "test", "work"],
          description: "Target role requested ('plan', 'test', or 'work').",
        },
        repos: {
          type: "array",
          items: { type: "string" },
          description: "Optional list of repo slugs to include in the upgraded access (e.g. ['dialtone-earth', 'dialtone']).",
        },
        reason: {
          type: "string",
          description: "Clear, concise explanation of what this access upgrade is for (shown directly in the Dialtone iOS push notification and Approvals card).",
        },
        goal_id: { type: "string", description: "Optional Loop goal_id this upgrade supports." },
        parent_id: { type: "string", description: "Optional parent Loop coordination entry ID." },
        ttl_sec: { type: "integer", description: "Optional requested lease duration in seconds (default: preserves or extends to 4h)." },
      },
      required: ["requested_role", "reason"],
    },
  },
  {
    name: "get_readme",
    description:
      "Read canonical dialtone.earth documentation (overview, mcp, loop, cli, logs, plugins, assembler, or auth).",
    inputSchema: {
      type: "object",
      properties: {
        topic: {
          type: "string",
          enum: ["overview", "mcp", "loop", "cli", "logs", "plugins", "assembler", "auth"],
          description: "Documentation section to retrieve (default: overview)",
        },
      },
    },
  },
  {
    name: "loop_prompt",
    description:
      "Return the mandatory 6-stage Dialtone Loop (init/plan -> adapt -> simplify -> speed -> research -> compare/promote) system prompt and anti-reward-hacking rules shared across CLI and MCP.",
    inputSchema: {
      type: "object",
      properties: {
        stage: {
          type: "string",
          enum: ["all", "init", "plan", "adapt", "simplify", "speed", "research", "compare", "promote"],
          description: "Optional specific loop stage (default: all)",
        },
      },
    },
  },
  {
    name: "list_channels",
    description:
      "List Dialtone channels you have explicit access control for, including authorized plugin versions and default plugins. Full member lists are included only for channels you administer.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "get_channel_mesh",
    description:
      "Read the latest redacted mesh snapshot (live peers, beats, and probe health) for a channel you have access to.",
    inputSchema: {
      type: "object",
      properties: {
        channel: { type: "string", description: "Channel slug (e.g. metal, test)" },
      },
      required: ["channel"],
    },
  },
  {
    name: "list_plugins",
    description:
      "List authorized plugins for a channel you can access (or all visible channels) along with hosted plugin catalog metadata.",
    inputSchema: {
      type: "object",
      properties: {
        channel: { type: "string", description: "Optional channel slug to filter authorized plugins" },
      },
    },
  },
  {
    name: "query_logs",
    description:
      "Query centralized lazy-loaded Dialtone logs for an authorized channel with host, plugin, user, level, kind, substring search, sorting, facets, and cursor pagination.",
    inputSchema: {
      type: "object",
      properties: {
        channel: { type: "string", description: "Channel slug (default: first visible channel, e.g. metal)" },
        host: { type: "string", description: "Optional host filter (CSV supported)" },
        plugin: { type: "string", description: "Optional plugin filter (CSV supported)" },
        user: { type: "string", description: "Optional user/actor filter (CSV supported)" },
        level: { type: "string", description: "Optional level filter (debug|info|warn|error)" },
        kind: { type: "string", description: "Optional kind filter (install|error|event|auth|plugin|video|system)" },
        q: { type: "string", description: "Optional full-text substring search" },
        since: { type: "string", description: "Optional ISO-8601 lower timestamp bound" },
        sort: {
          type: "string",
          enum: ["ts_desc", "ts_asc", "level_desc", "host_asc", "plugin_asc", "user_asc"],
          description: "Sort order (default: ts_desc)",
        },
        limit: { type: "integer", minimum: 1, maximum: 100, description: "Page size (default: 30)" },
        cursor: { type: "string", description: "Pagination offset cursor from previous response" },
        include_facets: { type: "boolean", description: "Include host/plugin/user/kind/level facets (default: true)" },
      },
    },
  },
  {
    name: "emit_log",
    description:
      "Emit a structured, secret-redacted coordination or event log entry to an authorized channel. Requires channel admin/editor role or an active approved agent token on that channel. Caller identity is stamped automatically.",
    inputSchema: {
      type: "object",
      properties: {
        channel: { type: "string", description: "Target channel slug (e.g. metal)" },
        message: { type: "string", description: "Aligned event or coordination log message" },
        level: { type: "string", enum: ["debug", "info", "warn", "error"], description: "Log severity (default: info)" },
        kind: {
          type: "string",
          enum: ["install", "error", "event", "auth", "plugin", "video", "system"],
          description: "Structured log category (default: event)",
        },
        plugin: { type: "string", description: "Plugin or component name (default: mcp)" },
        host: { type: "string", description: "Originating host or agent node name (default: mcp-client)" },
        code: { type: "string", description: "Short machine-readable event code (e.g. COORD_TICK, BUILD_PASS)" },
        detail: { type: "string", description: "Optional extra detail text (secret-redacted)" },
      },
      required: ["channel", "message"],
    },
  },
  {
    name: "loop_next",
    description:
      "Guiding state-machine entrypoint for every turn (mirrors `dialtone loop next` / `GET /api/channels/<ch>/loops/next`). Marks this agent read-synced for stale-write protection (`412`) and returns personalized guidance for active goals: current state (`plan|test_lock|work|verify|compare|promoted`), required role, active claims, unverified commits, blockers, allowed next actions, and exact next instruction.",
    inputSchema: {
      type: "object",
      properties: {
        channel: { type: "string", description: "Channel slug (default: metal or first visible channel)" },
        goal_id: { type: "string", description: "Optional specific loop goal ID filter" },
      },
    },
  },
  {
    name: "loop_transition",
    description:
      "Execute a server-enforced 6-state Dialtone Loop State Machine transition (`PLAN -> TEST_LOCK -> WORK -> VERIFY -> COMPARE -> PROMOTED`) (mirrors `dialtone loop transition` / `POST /api/channels/<ch>/loops/transition`). Enforces read-before-write sync (`412`), exclusive repo claim leases (`409`), role gates, immutable verifier lock, independent `test` verification, and 1-tap iOS `LOOP PROMOTE` approval alerts.",
    inputSchema: {
      type: "object",
      properties: {
        channel: { type: "string", description: "Channel slug (e.g. metal)" },
        goal_id: { type: "string", description: "Lowercase goal slug (e.g. git-bundle-full-history)" },
        action: {
          type: "string",
          enum: [
            "init_goal",
            "ready_for_test",
            "claim",
            "release",
            "lock_verifier",
            "verify",
            "request_promote",
            "promote",
            "unlock_verifier",
            "reset_to_plan",
          ],
          description: "State-machine transition action to perform",
        },
        repo: { type: "string", description: "Target repo slug (required for init_goal; optional for claim/release)" },
        plugin: { type: "string", description: "Optional plugin slug (defaults to repo)" },
        metric: { type: "string", description: "Quantifiable success metric (required for init_goal)" },
        verifier_sha256: { type: "string", description: "SHA-256 hash of verifier test files (required for lock_verifier; validated on verify)" },
        verifier_files: {
          type: "array",
          items: { type: "string" },
          description: "List of verifier test file paths to lock against edits",
        },
        commit_sha: { type: "string", description: "Candidate commit SHA (for verify, request_promote, promote)" },
        ok: { type: "boolean", description: "Verification outcome for action='verify' (true advances verify->compare; false returns verify->work)" },
        p50_ms: { type: "number", description: "Optional p50 latency in ms (for verify)" },
        p95_ms: { type: "number", description: "Optional p95 latency in ms (for verify)" },
        loc: { type: "integer", description: "Optional LOC count (for verify)" },
        fps: { type: "number", description: "Optional FPS metric (for verify)" },
        leaks: { type: "integer", description: "Optional white-label leak count (for verify)" },
        metric_value: { type: "number", description: "Optional primary numeric metric (for verify)" },
        ttl_sec: { type: "integer", description: "Optional claim lease TTL in seconds (default 1800 / 30m, max 7200)" },
        reason: { type: "string", description: "Concise reason or verification summary" },
        summary: { type: "string", description: "Alias for reason" },
        host: { type: "string", description: "Originating host or agent name" },
      },
      required: ["channel", "goal_id", "action"],
    },
  },
  {
    name: "loop_status",
    description:
      "Inspect active 6-state Dialtone Loop goals, FSM state & guidance, locked verifier_sha256, active claims, candidate runs, recent loop coordination entries, and the computed Pareto frontier on an authorized channel (shared between CLI and MCP).",
    inputSchema: {
      type: "object",
      properties: {
        channel: { type: "string", description: "Channel slug (default: metal or first visible channel)" },
        goal_id: { type: "string", description: "Optional specific loop goal ID filter" },
        pareto_only: { type: "boolean", description: "If true, return only Pareto-optimal candidates per goal" },
      },
    },
  },
  {
    name: "loop_coordination_feed",
    description:
      "Read structured plans, proposals, research specs, reviews, task claims, and handoffs from the shared Dialtone Loop Coordination System (mirrors `dialtone loop plans` / `GET /api/channels/<ch>/loops/coordinate`).",
    inputSchema: {
      type: "object",
      properties: {
        channel: { type: "string", description: "Channel slug (default: metal or first visible channel)" },
        goal_id: { type: "string", description: "Optional loop goal ID filter" },
        kind: {
          type: "string",
          enum: ["plan", "proposal", "research", "review", "claim", "handoff", "note"],
          description: "Optional coordination entry type filter",
        },
        status: {
          type: "string",
          enum: ["open", "claimed", "ready_for_exec", "superseded", "done"],
          description: "Optional status filter",
        },
        actor: { type: "string", description: "Optional author/principal substring filter" },
        limit: { type: "integer", minimum: 1, maximum: 200, description: "Max entries to return (default: 50)" },
      },
    },
  },
  {
    name: "loop_coordinate",
    description:
      "Write a structured plan, proposal, research hypothesis, code review, task claim, or execution handoff into the shared Dialtone Loop Coordination System (mirrors `dialtone loop plan` / `POST /api/channels/<ch>/loops/coordinate`). This is the primary write target for 'plan'-access agents.",
    inputSchema: {
      type: "object",
      properties: {
        channel: { type: "string", description: "Target channel slug (e.g. metal)" },
        goal_id: { type: "string", description: "Optional associated loop goal slug" },
        kind: {
          type: "string",
          enum: ["plan", "proposal", "research", "review", "claim", "handoff", "note"],
          description: "Coordination entry kind (default: plan)",
        },
        status: {
          type: "string",
          enum: ["open", "claimed", "ready_for_exec", "superseded", "done"],
          description: "Lifecycle status (default: open)",
        },
        title: { type: "string", description: "Concise plan/proposal title" },
        summary: { type: "string", description: "Detailed plan, findings, or handoff notes" },
        steps: {
          type: "array",
          items: { type: "string" },
          description: "Ordered concrete steps for execution or review",
        },
        target_repos: {
          type: "array",
          items: { type: "string" },
          description: "Target repository slugs affected by this plan",
        },
        references: {
          type: "array",
          items: { type: "string" },
          description: "File paths, commit SHAs, log IDs, or URLs cited by this plan",
        },
        parent_id: { type: "string", description: "Optional parent coord_... entry ID when replying/superseding" },
        host: { type: "string", description: "Originating host or agent node name" },
      },
      required: ["channel", "title", "summary"],
    },
  },
  {
    name: "loop_record_run",
    description:
      "Initialize a locked Dialtone Loop goal (action='init') or record a candidate run (action='record') to the shared channel loop store & Pareto frontier. Rejects mismatched verifier_sha256. Agents with 'plan' access may only record stages 'init', 'plan', 'research', or 'compare' (never adapt/simplify/speed/promote).",
    inputSchema: {
      type: "object",
      properties: {
        channel: { type: "string", description: "Channel slug (e.g. metal, test)" },
        action: { type: "string", enum: ["init", "record"], description: "Initialize goal or record candidate run" },
        goal_id: { type: "string", description: "Lowercase goal slug (e.g. amr-tools-fps)" },
        plugin: { type: "string", description: "Target plugin or repo name (e.g. browser, assembler)" },
        repo: { type: "string", description: "Target repository slug" },
        metric: { type: "string", description: "Quantifiable target expression (e.g. fps>=30 && leaks==0)" },
        verifier_sha256: { type: "string", description: "Locked SHA-256 of verifier test files" },
        verifier_files: { type: "array", items: { type: "string" }, description: "Locked verifier file paths" },
        stage: {
          type: "string",
          enum: ["init", "plan", "adapt", "simplify", "speed", "research", "compare", "promote"],
          description: "Current loop phase ('plan' access allows init, plan, research, compare)",
        },
        candidate_id: { type: "string", description: "Optional candidate identifier" },
        host: { type: "string", description: "Node/host where verification ran" },
        ok: { type: "boolean", description: "Whether all locked verifier checks passed" },
        p50_ms: { type: "number", description: "Median wall-clock duration in ms" },
        p95_ms: { type: "number", description: "p95 wall-clock duration in ms" },
        loc: { type: "integer", description: "Lines of code" },
        abstractions: { type: "integer", description: "Type/interface abstraction count" },
        fps: { type: "number", description: "Measured render FPS (if applicable)" },
        leaks: { type: "integer", description: "Measured white-label isolation leaks (if applicable)" },
        metric_value: { type: "number", description: "Primary numeric metric value" },
        commit_sha: { type: "string", description: "Git or R2 commit SHA" },
        summary: { type: "string", description: "Concise empirical summary of what changed and verified" },
        promoted: { type: "boolean", description: "True when marking a Pareto winner as promoted" },
      },
      required: ["channel", "goal_id"],
    },
  },
  {
    name: "list_repos",
    description:
      "List canonical Cloudflare R2 code repositories you have explicit read or write RBAC permission for, including bundle download endpoints and latest release tags.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "code_tree",
    description:
      "List files in a canonical dialtone.earth R2 code repository over MCP (mirrors `dialtone-earth agent code tree <repo>`, enforces code:read@<repo>).",
    inputSchema: {
      type: "object",
      properties: {
        repo: { type: "string", description: "Repository slug (e.g. dialtone-earth, dialtone-robot-chat)" },
        branch: { type: "string", description: "Branch name (default: main)" },
      },
      required: ["repo"],
    },
  },
  {
    name: "code_read",
    description:
      "Read a source file directly from a canonical dialtone.earth R2 code repository over MCP (mirrors `dialtone-earth agent code read`, enforces code:read@<repo>).",
    inputSchema: {
      type: "object",
      properties: {
        repo: { type: "string", description: "Repository slug" },
        path: { type: "string", description: "Relative file path within repo (e.g. src/main.go)" },
        branch: { type: "string", description: "Branch name (default: main)" },
      },
      required: ["repo", "path"],
    },
  },
  {
    name: "code_commit",
    description:
      "Commit file edits or deletions directly to a canonical dialtone.earth R2 code repository over MCP without needing local Git (mirrors `dialtone-earth agent code commit`, enforces code:write@<repo>, role boundaries, and Loop State Machine verifier lock + claim lease).",
    inputSchema: {
      type: "object",
      properties: {
        repo: { type: "string", description: "Repository slug" },
        branch: { type: "string", description: "Branch name (default: main)" },
        message: { type: "string", description: "Commit message" },
        goal_id: { type: "string", description: "Optional Loop goal_id to bind this commit to (auto-advances work -> verify or tracks verifier_files for test)" },
        channel: { type: "string", description: "Optional Loop channel slug (default: agent channel or metal)" },
        files: {
          type: "array",
          description: "Array of file updates or deletions",
          items: {
            type: "object",
            properties: {
              path: { type: "string" },
              content: { type: "string" },
              delete: { type: "boolean" },
            },
            required: ["path"],
          },
        },
      },
      required: ["repo", "message", "files"],
    },
  },
  {
    name: "list_agents",
    description:
      "List running agents and active sessions on an authorized channel (mirrors `GET /api/channels/<ch>/agents`).",
    inputSchema: {
      type: "object",
      properties: {
        channel: { type: "string", description: "Channel slug (e.g. metal)" },
      },
      required: ["channel"],
    },
  },
  {
    name: "control_agent",
    description:
      "Start, stop, or restart an agent on an authorized channel (mirrors `dialtone-earth agent start|stop|restart`, enforces agent:control@<ch> or channel admin/editor).",
    inputSchema: {
      type: "object",
      properties: {
        channel: { type: "string", description: "Channel slug (e.g. metal)" },
        agent_id: { type: "string", description: "Target agent identifier" },
        action: { type: "string", enum: ["start", "stop", "restart"], description: "Lifecycle action" },
      },
      required: ["channel", "agent_id", "action"],
    },
  },
  {
    name: "list_cameras",
    description:
      "List cameras and adaptive video streams available on an authorized channel (mirrors `dialtone-earth agent cameras`, enforces camera:read@<ch>).",
    inputSchema: {
      type: "object",
      properties: {
        channel: { type: "string", description: "Channel slug (e.g. metal)" },
      },
      required: ["channel"],
    },
  },
  {
    name: "robot_chat_send",
    description:
      "Send a prompt/message to robot-chat on an authorized channel (mirrors `POST /api/channels/<ch>/robot-chat/chat`, enforces robot-chat:use@<ch>).",
    inputSchema: {
      type: "object",
      properties: {
        channel: { type: "string", description: "Channel slug (e.g. metal)" },
        message: { type: "string", description: "Chat prompt or command for robot-chat" },
      },
      required: ["channel", "message"],
    },
  },
];

const ADMIN_TOOLS: McpToolDef[] = [
  {
    name: "list_grants_and_sessions",
    description:
      "Audit active channel grants, agent sessions, and recent revocations across channels you administer (metadata only, zero secrets).",
    inputSchema: {
      type: "object",
      properties: {
        channel: { type: "string", description: "Optional channel slug filter" },
      },
    },
  },
  {
    name: "create_llm_invite",
    description:
      "Superuser or channel-admin: mint a single-use scoped dtinv_... invite with role 'plan' (read + loop coordination only), 'test' (read all code + modify tests only + loop coordination), or 'work' (read all code + modify production code only + loop coordination) scoped to repos[], email the recipient, and return the onboarding prompt.",
    inputSchema: {
      type: "object",
      properties: {
        email: { type: "string", description: "Recipient email address (optional; if set and send_email!=false, emails the invite prompt)" },
        agent_name: { type: "string", description: "Agent identifier (e.g. partner-codex, qa-agent, work-agent)" },
        channel: { type: "string", description: "Channel slug to grant (default: metal)" },
        role: {
          type: "string",
          enum: ["plan", "test", "work"],
          description: "Scoped loop role: 'plan' (default: read + loop coordination only), 'test' (read all code + modify tests only + loop coordination), or 'work' (read all code + modify production code only + loop coordination)",
        },
        bundles: {
          type: "array",
          items: { type: "string" },
          description: "Optional capability bundles (e.g. bundle:plan@metal, bundle:test@metal, bundle:work@metal, bundle:plugin-dev@robot-chat)",
        },
        scopes: { type: "array", items: { type: "string" }, description: "Optional explicit scopes" },
        repos: {
          type: "array",
          items: { type: "string" },
          description: "System/repo slugs this agent gets access to (e.g. ['dialtone-earth', 'dialtone', 'dialtone-shell', 'dialtone-agent'])",
        },
        repo_role: { type: "string", enum: ["read", "write"], description: "Legacy permission level when role is unset and planning_only=false" },
        tags: { type: "array", items: { type: "string" }, description: "Role tags (default: ['plan'])" },
        planning_only: { type: "boolean", description: "Legacy shortcut for role='plan' (default: true unless role='test'|'work' or planning_only=false)" },
        ttl_sec: { type: "integer", description: "Session TTL in seconds after exchange (default: 86400)" },
        invite_ttl_sec: { type: "integer", description: "Invite expiration TTL in seconds (default: 172800 / 48h)" },
        goal: { type: "string", description: "Optional initial task or quantifiable Dialtone Loop goal to include in the prompt" },
        reason: { type: "string", description: "Audit reason" },
        send_email: { type: "boolean", description: "Send onboarding email when email is provided (default: true)" },
      },
    },
  },
  {
    name: "approve_session",
    description: "Approve a pending agent session on a channel you administer (mirrors `dialtone-earth agent approve <id>`).",
    inputSchema: {
      type: "object",
      properties: {
        session_id: { type: "string", description: "Session ID (ag_...)" },
        ttl_sec: { type: "integer", description: "Optional override TTL in seconds" },
      },
      required: ["session_id"],
    },
  },
  {
    name: "deny_session",
    description: "Deny a pending agent session on a channel you administer (mirrors `dialtone-earth agent deny <id>`).",
    inputSchema: {
      type: "object",
      properties: {
        session_id: { type: "string", description: "Session ID (ag_...)" },
        reason: { type: "string", description: "Optional denial reason" },
      },
      required: ["session_id"],
    },
  },
  {
    name: "rotate_session",
    description: "Rotate the bearer token for an active agent session on a channel you administer (mirrors `dialtone-earth agent rotate <id>`).",
    inputSchema: {
      type: "object",
      properties: {
        session_id: { type: "string", description: "Session ID (ag_...)" },
      },
      required: ["session_id"],
    },
  },
  {
    name: "revoke_session",
    description: "Immediately revoke an agent session on a channel you administer (mirrors `dialtone-earth agent revoke <id>`).",
    inputSchema: {
      type: "object",
      properties: {
        session_id: { type: "string", description: "Session ID (ag_...)" },
        reason: { type: "string", description: "Optional revocation reason" },
      },
      required: ["session_id"],
    },
  },
  {
    name: "tag_session",
    description:
      "Update role ('plan', 'test', or 'work'), repos[], and tags on a live or pending agent session without revoking its token.",
    inputSchema: {
      type: "object",
      properties: {
        session_id: { type: "string", description: "Session ID (ag_...)" },
        role: { type: "string", enum: ["plan", "test", "work"], description: "Loop role to assign ('plan', 'test', or 'work')" },
        repos: {
          type: "array",
          items: { type: "string" },
          description: "Optional repo/system allowlist (e.g. ['dialtone-earth', 'dialtone', 'dialtone-shell', 'dialtone-agent'])",
        },
        tags: { type: "array", items: { type: "string" }, description: "Role tags (e.g. ['plan'], ['test'], or ['work'])" },
        reason: { type: "string", description: "Optional audit reason" },
      },
      required: ["session_id"],
    },
  },
];

const SUPERUSER_TOOLS: McpToolDef[] = [
  {
    name: "list_keys_metadata",
    description:
      "Superuser-only: inspect non-secret signing key and vault service metadata (key IDs, versions, rotation timestamps — never returns raw secret values).",
    inputSchema: { type: "object", properties: {} },
  },
];

interface AuthorizedMcpContext {
  actor: UnifiedActor;
  rbac: RbacState;
  visibleChannels: string[];
  adminChannels: string[];
  origin: string;
  request: Request;
}

function mcpCorsHeaders(securityHeaders: Record<string, string>): Record<string, string> {
  return {
    ...securityHeaders,
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, Mcp-Session-Id, Accept",
    "Cache-Control": "private, no-store",
  };
}

function mcpJsonResp(
  payload: unknown,
  status: number,
  securityHeaders: Record<string, string>,
  extraHeaders: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(payload, null, 2) + "\n", {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...mcpCorsHeaders(securityHeaders),
      ...extraHeaders,
    },
  });
}

function rpcResult(
  id: unknown,
  result: unknown,
  securityHeaders: Record<string, string>,
): Response {
  return mcpJsonResp({ jsonrpc: "2.0", id: id ?? null, result }, 200, securityHeaders);
}

function rpcError(
  id: unknown,
  code: number,
  message: string,
  securityHeaders: Record<string, string>,
  httpStatus = 200,
  data?: unknown,
  extraHeaders: Record<string, string> = {},
): Response {
  return mcpJsonResp(
    {
      jsonrpc: "2.0",
      id: id ?? null,
      error: data !== undefined ? { code, message, data } : { code, message },
    },
    httpStatus,
    securityHeaders,
    extraHeaders,
  );
}

function toolOk(data: unknown): {
  content: Array<{ type: "text"; text: string }>;
  structuredContent?: unknown;
} {
  const text = typeof data === "string" ? data : JSON.stringify(data, null, 2);
  return {
    content: [{ type: "text", text }],
    ...(typeof data === "object" && data !== null ? { structuredContent: data } : {}),
  };
}

function toolErr(message: string): {
  isError: true;
  content: Array<{ type: "text"; text: string }>;
} {
  return {
    isError: true,
    content: [{ type: "text", text: message }],
  };
}

function actorCanEmitLog(
  env: GatewayEnv,
  ctx: AuthorizedMcpContext,
  channel: string,
): { allowed: boolean; reason?: string } {
  if (!ctx.visibleChannels.includes(channel) && !ctx.actor.isSuperuser) {
    return { allowed: false, reason: `Forbidden: no access to channel '${channel}'` };
  }
  if (ctx.actor.isSuperuser) return { allowed: true };
  if (ctx.actor.kind === "human") {
    if (canAdminChannel(env, ctx.rbac, ctx.actor.email, channel)) {
      return { allowed: true };
    }
    const role = ctx.rbac.channels[channel]?.members?.[ctx.actor.email.toLowerCase()]?.role;
    if (role === "admin" || role === "editor") {
      return { allowed: true };
    }
    return {
      allowed: false,
      reason: `Forbidden: channel admin or editor role required on #${channel} (your role is '${role || "none"}')`,
    };
  }
  const hasChannelScope =
    actorHasScope(ctx.actor, `channel:read@${channel}`) ||
    actorHasScope(ctx.actor, `agent:control@${channel}`) ||
    actorHasScope(ctx.actor, `agent:read@${channel}`) ||
    actorHasScope(ctx.actor, `robot-chat:use@${channel}`);
  if (!hasChannelScope) {
    return { allowed: false, reason: `Forbidden: agent lacks scope on channel '${channel}'` };
  }
  return { allowed: true };
}

function forwardedAuthHeaders(req: Request, contentType?: string): Headers {
  const h = new Headers({ Accept: "application/json" });
  if (contentType) h.set("Content-Type", contentType);
  const auth = req.headers.get("Authorization");
  const cookie = req.headers.get("Cookie");
  if (auth) h.set("Authorization", auth);
  if (cookie) h.set("Cookie", cookie);
  return h;
}

async function unwrapSubResponse(resp: Response | null, fallbackErr: string) {
  if (!resp) return toolErr(fallbackErr);
  const ct = (resp.headers.get("Content-Type") || "").toLowerCase();
  if (ct.includes("application/json")) {
    const parsed = (await resp.json().catch(() => null)) as Record<string, unknown> | null;
    if (!resp.ok) {
      const msg =
        (parsed && typeof parsed.error === "string" && parsed.error) ||
        `${fallbackErr} (HTTP ${resp.status})`;
      return toolErr(msg);
    }
    return toolOk(parsed ?? { ok: true });
  }
  const text = await resp.text();
  if (!resp.ok) {
    return toolErr(text.trim() || `${fallbackErr} (HTTP ${resp.status})`);
  }
  return toolOk(text);
}

const PLAN_ROLE_BLOCKED_TOOLS = new Set(["code_commit", "control_agent", "robot_chat_send", "emit_log"]);
const TEST_OR_WORK_ROLE_BLOCKED_TOOLS = new Set(["control_agent", "robot_chat_send", "emit_log"]);

function isToolBlockedForRole(role: AgentLoopRole | null, toolName: string): boolean {
  if (!role) return false;
  if (role === "plan") return PLAN_ROLE_BLOCKED_TOOLS.has(toolName);
  return TEST_OR_WORK_ROLE_BLOCKED_TOOLS.has(toolName);
}

function visibleToolsForContext(ctx: AuthorizedMcpContext): McpToolDef[] {
  const role = resolveAgentLoopRole(ctx.actor);
  const tools = role
    ? BASE_TOOLS.filter((t) => !isToolBlockedForRole(role, t.name))
    : [...BASE_TOOLS];
  if (!role && (ctx.actor.isSuperuser || ctx.adminChannels.length > 0)) {
    tools.push(...ADMIN_TOOLS);
  }
  if (ctx.actor.isSuperuser) {
    tools.push(...SUPERUSER_TOOLS);
  }
  return tools;
}

function visibleResourcesForContext(ctx: AuthorizedMcpContext) {
  const resources: Array<{
    uri: string;
    name: string;
    description: string;
    mimeType: string;
  }> = [
    {
      uri: "dialtone://readme",
      name: "dialtone.earth README",
      description: "Canonical engineering guide for dialtone.earth, Dialtone CLI, plugins, logs, loop, and MCP.",
      mimeType: "text/markdown",
    },
    {
      uri: "dialtone://llms.txt",
      name: "dialtone.earth llms.txt",
      description: "Compact LLM index of dialtone.earth endpoints and capabilities.",
      mimeType: "text/plain",
    },
    {
      uri: "dialtone://loop-prompt",
      name: "Dialtone 6-Stage Loop System Prompt",
      description: "Canonical 6-stage recursive self-improvement loop rules shared by CLI and MCP agents.",
      mimeType: "text/markdown",
    },
  ];
  for (const ch of ctx.visibleChannels) {
    resources.push(
      {
        uri: `dialtone://channels/${ch}/logs`,
        name: `#${ch} recent channel logs`,
        description: `Latest 25 structured logs for channel #${ch}.`,
        mimeType: "application/json",
      },
      {
        uri: `dialtone://channels/${ch}/loops`,
        name: `#${ch} Dialtone Loop goals & Pareto frontier`,
        description: `Active 6-stage Dialtone Loop goals and Pareto-optimal runs on #${ch}.`,
        mimeType: "application/json",
      },
      {
        uri: `dialtone://channels/${ch}/coordination`,
        name: `#${ch} Dialtone Loop Coordination Feed`,
        description: `Structured plans, proposals, claims, test specs, and handoffs on #${ch}.`,
        mimeType: "application/json",
      },
    );
  }
  return resources;
}

function wantsHtmlBrowserView(request: Request): boolean {
  const accept = (request.headers.get("Accept") || "").toLowerCase();
  return accept.includes("text/html");
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function renderMcpForbiddenHtml(origin: string, principal: string): string {
  const hostLabel = origin.replace(/^https?:\/\//, "");
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>dialtone.earth/mcp — Access Restricted</title>
  <style>
    :root { color-scheme: dark; }
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif; color: #e2e8f0; background: #070b12; line-height: 1.6; }
    main { max-width: 680px; margin: 56px auto; padding: 28px 32px; background: #0d1422; border: 1px solid #1e293b; border-radius: 12px; }
    h1 { margin-top: 0; font-size: 22px; color: #f87171; }
    code { font-family: "JetBrains Mono", "SF Mono", Menlo, monospace; background: #1e293b; padding: 2px 6px; border-radius: 4px; color: #7dd3fc; }
    .links { display: flex; gap: 10px; flex-wrap: wrap; margin-top: 20px; }
    .pill { padding: 8px 14px; border: 1px solid #334155; border-radius: 6px; color: #e2e8f0; text-decoration: none; font-weight: 700; font-size: 13px; background: #0f172a; }
    .pill:hover { border-color: #38bdf8; color: #38bdf8; }
  </style>
</head>
<body>
  <main>
    <h1>Access Restricted — ${escapeHtml(hostLabel)} / mcp</h1>
    <p>Signed in as <code>${escapeHtml(principal)}</code>, but this account has not been granted Dialtone channel, repository, or agent access control yet.</p>
    <p>Ask the site superuser (<code>timcash@gmail.com</code>) or a channel admin to grant you access or send you an LLM invite from <code>/dialtone/admin</code>.</p>
    <div class="links">
      <a class="pill" href="/readme">Read /readme</a>
      <a class="pill" href="/llms.txt">View /llms.txt</a>
      <a class="pill" href="/auth/logout">Sign Out</a>
      <a class="pill" href="/">Home</a>
    </div>
  </main>
</body>
</html>`;
}

function renderMcpConsoleHtml(ctx: AuthorizedMcpContext): string {
  const hostLabel = ctx.origin.replace(/^https?:\/\//, "");
  const tools = visibleToolsForContext(ctx);
  const resources = visibleResourcesForContext(ctx);
  const roleLabel = ctx.actor.isSuperuser ? "SUPERUSER" : ctx.actor.kind.toUpperCase();
  const mcpConfigJson = JSON.stringify(
    {
      mcpServers: {
        "dialtone-earth": {
          serverUrl: `${ctx.origin}/mcp`,
          headers: {
            Authorization: "Bearer <YOUR_DTCLI_OR_DTAGENT_TOKEN>",
          },
        },
      },
    },
    null,
    2,
  );
  const toolRows = tools
    .map((t) => {
      const parity = MCP_TOOL_CLI_PARITY_MAP[t.name];
      const tier = parity?.tier || "base";
      return `<tr>
        <td><code>${escapeHtml(t.name)}</code></td>
        <td><span class="badge badge-${escapeHtml(tier)}">${escapeHtml(tier)}</span></td>
        <td><code>${escapeHtml(parity?.cli || "")}</code></td>
        <td><code>${escapeHtml(parity?.http || "")}</code></td>
        <td>${escapeHtml(t.description)}</td>
      </tr>`;
    })
    .join("\n");
  const resourceRows = resources
    .map(
      (r) => `<tr>
        <td><code>${escapeHtml(r.uri)}</code></td>
        <td><code>${escapeHtml(r.mimeType)}</code></td>
        <td>${escapeHtml(r.description)}</td>
      </tr>`,
    )
    .join("\n");

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>dialtone.earth/mcp — Access-Controlled MCP Console</title>
  <style>
    :root { color-scheme: dark; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif; color: #e2e8f0; background: #070b12; line-height: 1.6; }
    .topbar { position: sticky; top: 0; z-index: 10; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; padding: 12px 24px; background: rgba(7,11,18,0.92); border-bottom: 1px solid #1e293b; backdrop-filter: blur(8px); font-family: "JetBrains Mono", "SF Mono", Menlo, monospace; font-size: 12px; }
    .topbar .brand { font-weight: 800; letter-spacing: 0.06em; color: #38bdf8; text-decoration: none; }
    .topbar .links { display: flex; flex-wrap: wrap; gap: 8px; }
    .pill { padding: 6px 11px; border: 1px solid #334155; border-radius: 6px; color: #e2e8f0; text-decoration: none; font-weight: 700; background: #0f172a; }
    .pill:hover { border-color: #38bdf8; color: #38bdf8; }
    .pill.primary { background: #0284c7; border-color: #0284c7; color: #ffffff; }
    main { max-width: 1120px; margin: 24px auto 72px; padding: 0 20px; display: grid; gap: 20px; }
    .card { padding: 22px 26px; background: #0d1422; border: 1px solid #1e293b; border-radius: 12px; }
    h1 { margin: 0 0 8px; font-size: 24px; color: #f8fafc; }
    h2 { margin: 0 0 12px; font-size: 15px; letter-spacing: 0.06em; text-transform: uppercase; color: #38bdf8; font-family: "JetBrains Mono", "SF Mono", Menlo, monospace; }
    .meta { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 10px; font-family: "JetBrains Mono", "SF Mono", Menlo, monospace; font-size: 12px; }
    .chip { padding: 4px 10px; border-radius: 999px; background: #0f172a; border: 1px solid #334155; color: #cbd5e1; }
    .chip.ok { border-color: #16a34a; color: #4ade80; }
    code { font-family: "JetBrains Mono", "SF Mono", Menlo, monospace; font-size: 12px; background: #1e293b; padding: 2px 5px; border-radius: 4px; color: #7dd3fc; }
    pre { overflow-x: auto; padding: 14px 16px; background: #04070d; border: 1px solid #1e293b; border-radius: 8px; font-size: 12.5px; line-height: 1.5; margin: 10px 0 0; }
    pre code { background: transparent; padding: 0; color: #e2e8f0; }
    .tbl-wrap { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid #1e293b; vertical-align: top; }
    th { color: #94a3b8; font-family: "JetBrains Mono", "SF Mono", Menlo, monospace; font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; background: rgba(15,23,42,0.7); }
    .badge { display: inline-block; padding: 2px 7px; border-radius: 999px; font-family: "JetBrains Mono", "SF Mono", Menlo, monospace; font-size: 11px; font-weight: 700; text-transform: uppercase; }
    .badge-base { background: rgba(56,189,248,0.14); color: #38bdf8; }
    .badge-admin { background: rgba(250,204,21,0.14); color: #facc15; }
    .badge-superuser { background: rgba(244,114,182,0.16); color: #f472b6; }
  </style>
</head>
<body>
  <header class="topbar">
    <a class="brand" href="/">${escapeHtml(hostLabel)} / mcp (${escapeHtml(MCP_SERVER_INFO.version)})</a>
    <nav class="links">
      ${ctx.actor.isSuperuser ? '<a class="pill primary" href="/dialtone/admin">Superuser Admin &amp; Invites</a>' : ""}
      <a class="pill" href="/metal/assembler/">Metal Assembler</a>
      <a class="pill" href="/metal/logs">Metal Logs</a>
      <a class="pill" href="/readme">/readme</a>
      <a class="pill" href="/llms.txt">/llms.txt</a>
      <a class="pill" href="/">Open Dialtone</a>
    </nav>
  </header>
  <main>
    <section class="card">
      <h1>Dialtone Access-Controlled MCP Server</h1>
      <p style="margin:0;color:#94a3b8;">Streamable HTTP JSON-RPC 2.0 endpoint (<code>POST ${escapeHtml(ctx.origin)}/mcp</code>, protocol <code>${escapeHtml(MCP_PROTOCOL_VERSION)}</code>) — locked strictly to users and LLM agents granted RBAC access control on <code>dialtone.earth</code>.</p>
      <div class="meta">
        <span class="chip ok">AUTHENTICATED: ${escapeHtml(ctx.actor.principal)}</span>
        <span class="chip">ROLE: ${escapeHtml(roleLabel)}</span>
        <span class="chip">VIA: ${escapeHtml(ctx.actor.via)}</span>
        <span class="chip">CHANNELS: ${escapeHtml(ctx.visibleChannels.join(", ") || "none")}</span>
        <span class="chip">TOOLS: ${tools.length}</span>
      </div>
    </section>

    <section class="card">
      <h2>Connect Any MCP Client</h2>
      <p style="margin:0;color:#94a3b8;">Use your <code>dtcli_...</code> token or mint a scoped collaborator/LLM <code>dtinv_...</code> email invite from <a style="color:#38bdf8;" href="/dialtone/admin">/dialtone/admin</a>.</p>
      <pre><code>${escapeHtml(mcpConfigJson)}</code></pre>
    </section>

    <section class="card">
      <h2>Authorized MCP Tools &amp; CLI / HTTP Parity (${tools.length})</h2>
      <div class="tbl-wrap">
        <table>
          <thead><tr><th>Tool</th><th>Tier</th><th>CLI Counterpart</th><th>HTTP Counterpart</th><th>Description</th></tr></thead>
          <tbody>${toolRows}</tbody>
        </table>
      </div>
    </section>

    <section class="card">
      <h2>Accessible MCP Resources (${resources.length})</h2>
      <div class="tbl-wrap">
        <table>
          <thead><tr><th>Resource URI</th><th>MIME</th><th>Description</th></tr></thead>
          <tbody>${resourceRows}</tbody>
        </table>
      </div>
    </section>
  </main>
</body>
</html>`;
}

async function authorizeMcpCaller(
  request: Request,
  env: GatewayEnv,
  host: string,
  nowSec: number,
  securityHeaders: Record<string, string>,
  rpcId: unknown,
  verifyAccessSubject?: () => Promise<string | null>,
): Promise<{
  ctx?: AuthorizedMcpContext;
  errorResponse?: Response;
  unauthenticated?: boolean;
  forbiddenPrincipal?: string;
}> {
  const url = new URL(request.url);
  const origin = `${url.protocol}//${url.host}`.replace(/\/+$/, "");
  let actor = await resolveUnifiedActor(request, env, host, nowSec);

  // Also honor verified Cloudflare Access browser JWT sessions (e.g. timcash@gmail.com in Chrome).
  if (!actor.authenticated && verifyAccessSubject) {
    const cfEmail = await verifyAccessSubject().catch(() => null);
    if (cfEmail) {
      const normEmail = cfEmail.trim().toLowerCase();
      const rbacForCf = await loadRbacState(env);
      const isSuper = isSiteSuperuser(env, rbacForCf, normEmail);
      actor = {
        authenticated: true,
        kind: "human",
        principal: normEmail,
        email: normEmail,
        isSuperuser: isSuper,
        effective_scopes: deriveHumanScopes(env, rbacForCf, normEmail),
        via: "cookie",
        status: 200,
      };
    }
  }

  if (!actor.authenticated) {
    return {
      unauthenticated: true,
      errorResponse: rpcError(
        rpcId,
        -32001,
        actor.error ||
          "Authentication required: only users and agents granted access control on dialtone.earth may use /mcp.",
        securityHeaders,
        401,
        { docs: `${origin}/readme`, llms: `${origin}/llms.txt` },
        { "WWW-Authenticate": `Bearer realm="dialtone.earth"` },
      ),
    };
  }

  const rbac = await loadRbacState(env);
  const visibleChannels = actorVisibleChannels(env, rbac, actor);
  const adminChannels =
    actor.kind === "human"
      ? visibleChannels.filter((ch) => canAdminChannel(env, rbac, actor.email, ch))
      : visibleChannels.filter((ch) => actorHasScope(actor, `channel:admin@${ch}`));

  // Strictly enforce explicit RBAC access control:
  // Caller must be superuser, have access to at least one channel, OR hold explicit non-empty RBAC scopes.
  const hasExplicitAccess =
    actor.isSuperuser ||
    visibleChannels.length > 0 ||
    actor.effective_scopes.length > 0;

  if (!hasExplicitAccess) {
    return {
      forbiddenPrincipal: actor.principal,
      errorResponse: rpcError(
        rpcId,
        -32003,
        "Forbidden: your account has not been granted access control on dialtone.earth. Ask the site superuser to assign channel, repo, or agent access.",
        securityHeaders,
        403,
        { principal: actor.principal, docs: `${origin}/readme` },
      ),
    };
  }

  return {
    ctx: {
      actor,
      rbac,
      visibleChannels,
      adminChannels,
      origin,
      request,
    },
  };
}

function defaultVisibleChannel(ctx: AuthorizedMcpContext): string {
  if (ctx.visibleChannels.includes("metal")) return "metal";
  return ctx.visibleChannels.find((c) => c !== SUPERUSER_CHANNEL) || ctx.visibleChannels[0] || "";
}

async function executeMcpTool(
  name: string,
  args: Record<string, unknown>,
  ctx: AuthorizedMcpContext,
  env: GatewayEnv,
  securityHeaders: Record<string, string>,
  nowSec: number,
  deps?: MagicLinkDeps,
  fetchImpl: typeof fetch = fetch,
): Promise<{
  isError?: true;
  content: Array<{ type: "text"; text: string }>;
  structuredContent?: unknown;
}> {
  const kv = env.DIALTONE_AUTH_TOKENS;
  const nowIso = new Date(nowSec * 1000).toISOString();

  const callVideoControl = async (method: string, subPath: string, body?: unknown) => {
    const fullUrl = new URL(`${ctx.origin}${subPath}`);
    const req = new Request(fullUrl.toString(), {
      method,
      headers: forwardedAuthHeaders(ctx.request, body !== undefined ? "application/json" : undefined),
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
    const metalOriginBase = (env.METAL_ORIGIN_URL || "http://127.0.0.1:8795").replace(/\/+$/, "");
    const originFetch: typeof fetch = env.METAL_ORIGIN
      ? async (input, init) => {
          try {
            return await env.METAL_ORIGIN!.fetch(input, init);
          } catch {
            return fetchImpl(input, init);
          }
        }
      : fetchImpl;
    const resp = await handleVideoControlRoute({
      request: req,
      url: fullUrl,
      env: env as VideoControlEnv,
      actorEmail: ctx.actor.email || ctx.actor.principal,
      actor: ctx.actor,
      originFetch,
      originBaseUrl: metalOriginBase,
      securityHeaders,
      nowMs: nowSec * 1000,
    });
    return unwrapSubResponse(resp, `Channel route failed: ${subPath}`);
  };

  const actorLoopRole = resolveAgentLoopRole(ctx.actor);
  if (isToolBlockedForRole(actorLoopRole, name)) {
    return toolErr(
      `Forbidden: session '${ctx.actor.principal}' has role '${actorLoopRole}' — tool '${name}' is disabled. Use 'loop_coordinate' and allowed 'loop_record_run' stages${actorLoopRole === "test" ? " (plus 'code_commit' on test/verifier files only)" : actorLoopRole === "work" ? " (plus 'code_commit' on non-test production code only)" : ""} instead.`,
    );
  }

  switch (name) {
    case "whoami": {
      return toolOk({
        principal: ctx.actor.principal,
        email: ctx.actor.email,
        kind: ctx.actor.kind,
        via: ctx.actor.via,
        is_superuser: ctx.actor.isSuperuser,
        role: actorLoopRole || (ctx.actor.isSuperuser ? "superuser" : "execute"),
        planning_only: isPlanOnlyActor(ctx.actor),
        tags: ctx.actor.tags || [],
        visible_channels: ctx.visibleChannels,
        admin_channels: ctx.adminChannels,
        effective_scopes: ctx.actor.effective_scopes,
        ...(ctx.actor.agent_name ? { agent_name: ctx.actor.agent_name } : {}),
        ...(ctx.actor.session_id ? { session_id: ctx.actor.session_id } : {}),
        ...(ctx.actor.expires_at_unix ? { expires_at_unix: ctx.actor.expires_at_unix } : {}),
      });
    }

    case "agent_ping": {
      const ch = typeof args.channel === "string" && args.channel.trim() ? args.channel.trim().toLowerCase() : ctx.actor.channel || "metal";
      const nowIso = new Date(nowSec * 1000).toISOString();
      if (ctx.actor.kind === "agent" && ctx.actor.session_id) {
        const touched = await touchAgentSessionActivity(env.DIALTONE_AUTH_TOKENS, ctx.actor.session_id, nowSec, {
          force: true,
          ping: true,
        });
        return toolOk({
          ok: true,
          channel: ch,
          agent_id: ctx.actor.session_id,
          agent_name: ctx.actor.agent_name || ctx.actor.principal,
          status: "running",
          ping_ok: true,
          last_seen_at: touched?.last_seen_at || nowIso,
          last_ping_at: touched?.last_ping_at || nowIso,
          stale_after_sec: 900,
        });
      }
      return toolOk({
        ok: true,
        channel: ch,
        principal: ctx.actor.principal,
        ping_ok: true,
        last_ping_at: nowIso,
      });
    }

    case "request_access_upgrade": {
      if (ctx.actor.kind !== "agent" || !ctx.actor.session_id) {
        return toolErr("Only authenticated agent sessions (dtagent_...) can request an access control upgrade.");
      }
      if (!kv) {
        return toolErr("KV storage required for access upgrade requests.");
      }
      const requestedRole = normalizeLoopRole(args.requested_role ?? args.role);
      if (!requestedRole) {
        return toolErr("requested_role is required (must be 'plan', 'test', or 'work').");
      }
      const reason = typeof args.reason === "string" ? args.reason.trim().slice(0, 360) : "";
      if (!reason) {
        return toolErr("reason is required so the owner sees what this access upgrade is for.");
      }
      const rawRepos = Array.isArray(args.repos)
        ? args.repos.map(String)
        : Array.isArray(args.requested_repos)
          ? args.requested_repos.map(String)
          : [];
      const goalId = typeof args.goal_id === "string" && args.goal_id.trim() ? args.goal_id.trim() : undefined;
      const parentId = typeof args.parent_id === "string" && args.parent_id.trim() ? args.parent_id.trim() : undefined;
      const ttlSec = typeof args.ttl_sec === "number" && Number.isFinite(args.ttl_sec) ? args.ttl_sec : undefined;

      const result = await createAgentUpgradeRequest({
        env,
        kv,
        sessionId: ctx.actor.session_id,
        requestedRole,
        requestedRepos: rawRepos,
        reason,
        goalId,
        parentId,
        ttlSec,
        nowSec,
        fetchImpl,
      });
      if (!result.ok || !result.upgrade) {
        return toolErr(result.error || `Failed to create access upgrade request (${result.statusCode})`);
      }

      const upg = result.upgrade;
      const fromLabel = upg.current_role || "custom";
      const repoLabel = upg.requested_repos.length > 0 ? upg.requested_repos.join(", ") : "all repos";
      const coordRes = await recordChannelLoopCoordination({
        kv,
        channel: upg.channel,
        actor: ctx.actor,
        nowIso,
        input: {
          goal_id: upg.goal_id,
          parent_id: upg.parent_id,
          kind: "proposal",
          status: "open",
          title: `Access upgrade: ${upg.agent_name} (${fromLabel} -> ${upg.requested_role})`,
          summary: `Requested ${fromLabel} -> ${upg.requested_role} [${repoLabel}] — For: ${upg.reason} (grant=${upg.grant_id}, upgrade=${upg.upgrade_id}, push_sent=${result.pushSent})`,
          target_repos: upg.requested_repos,
          host: upg.agent_name,
          transport: "mcp",
        },
      }).catch(() => null);

      return toolOk({
        ok: true,
        upgrade_id: upg.upgrade_id,
        grant_id: upg.grant_id,
        status: upg.status,
        channel: upg.channel,
        agent_name: upg.agent_name,
        current_role: upg.current_role,
        requested_role: upg.requested_role,
        requested_repos: upg.requested_repos,
        reason: upg.reason,
        push_sent: result.pushSent,
        push_attempted: result.pushAttempted,
        ...(coordRes?.ok && coordRes.entry?.id ? { coordination_id: coordRes.entry.id } : {}),
        poll_url: `${ctx.origin}/api/agent/upgrade/${upg.upgrade_id}`,
        expires_at: upg.expires_at,
        next_step:
          "Owner notified on Dialtone iOS (push alert + Approvals panel) and recorded in the channel Loop feed. Once approved, your existing bearer token upgrades in place — call whoami or poll poll_url to confirm.",
      });
    }

    case "get_readme": {
      const topic = typeof args.topic === "string" ? args.topic : "overview";
      return toolOk(buildReadmeMarkdown(ctx.origin, topic));
    }

    case "loop_prompt": {
      const stage = typeof args.stage === "string" ? args.stage : "all";
      return toolOk(getDialtoneLoopPrompt(stage));
    }

    case "list_channels": {
      const channels = ctx.visibleChannels
        .map((slug) => {
          const ch = ctx.rbac.channels[slug];
          if (!ch) return null;
          const isAdmin = ctx.actor.isSuperuser || ctx.adminChannels.includes(slug);
          return {
            slug: ch.slug,
            label: ch.label,
            is_admin: isAdmin,
            default_plugins: ch.default_plugins || [],
            authorized_plugins: ch.authorized_plugins || {},
            member_count: Object.keys(ch.members || {}).length,
            ...(isAdmin ? { members: Object.values(ch.members || {}) } : {}),
            updated_at: ch.updated_at,
          };
        })
        .filter(Boolean);
      return toolOk({ count: channels.length, channels });
    }

    case "get_channel_mesh": {
      const channel = String(args.channel || "").trim().toLowerCase();
      if (!channel || !isValidChannelSlug(channel)) {
        return toolErr("Invalid channel slug.");
      }
      if (!ctx.actor.isSuperuser && !ctx.visibleChannels.includes(channel)) {
        return toolErr(`Forbidden: you do not have access to channel '${channel}'.`);
      }
      const [status, meshData, probeData] = await Promise.all([
        readMeshSnapshotStatus(env, channel, nowSec * 1000).catch(() => null),
        readMeshJson(env, channel, "state", nowSec * 1000, null).catch(() => null),
        readMeshJson(env, channel, "probe", nowSec * 1000, null).catch(() => null),
      ]);
      return toolOk({
        channel,
        snapshot_status: status ? deepRedact(status) : null,
        mesh: meshData ? deepRedact(meshData) : null,
        probe: probeData ? deepRedact(probeData) : null,
      });
    }

    case "list_plugins": {
      const requestedChannel =
        typeof args.channel === "string" && args.channel.trim()
          ? args.channel.trim().toLowerCase()
          : "";
      if (requestedChannel) {
        if (!ctx.actor.isSuperuser && !ctx.visibleChannels.includes(requestedChannel)) {
          return toolErr(`Forbidden: you do not have access to channel '${requestedChannel}'.`);
        }
      }
      const targetChannels = requestedChannel ? [requestedChannel] : ctx.visibleChannels;
      const byChannel: Record<string, unknown> = {};
      for (const ch of targetChannels) {
        const rec = ctx.rbac.channels[ch];
        if (!rec) continue;
        byChannel[ch] = {
          default_plugins: rec.default_plugins || [],
          authorized_plugins: rec.authorized_plugins || {},
        };
      }
      const hostedNames = await listHostedPluginNames(kv);
      const hostedRecords = (
        await Promise.all(hostedNames.map((n) => readHostedPluginRecord(kv, n)))
      ).filter(Boolean);
      return toolOk({
        channels: byChannel,
        hosted_plugins: hostedRecords,
      });
    }

    case "query_logs": {
      const channel = String(args.channel || defaultVisibleChannel(ctx)).trim().toLowerCase();
      if (!channel || !isValidChannelSlug(channel)) {
        return toolErr("No valid accessible channel specified.");
      }
      if (!ctx.actor.isSuperuser && !ctx.visibleChannels.includes(channel)) {
        return toolErr(`Forbidden: you do not have access to logs for channel '${channel}'.`);
      }
      const all = await loadChannelLogs(kv, channel);
      const sp = new URLSearchParams();
      if (typeof args.host === "string" && args.host) sp.set("host", args.host);
      if (typeof args.plugin === "string" && args.plugin) sp.set("plugin", args.plugin);
      if (typeof args.user === "string" && args.user) sp.set("user", args.user);
      if (typeof args.level === "string" && args.level) sp.set("level", args.level);
      if (typeof args.kind === "string" && args.kind) sp.set("kind", args.kind);
      if (typeof args.q === "string" && args.q) sp.set("q", args.q);
      if (typeof args.since === "string" && args.since) sp.set("since", args.since);
      if (typeof args.sort === "string" && args.sort) sp.set("sort", args.sort);
      if (typeof args.limit === "number" && Number.isFinite(args.limit)) {
        sp.set("limit", String(Math.trunc(args.limit)));
      }
      if (typeof args.cursor === "string" && args.cursor) sp.set("cursor", args.cursor);
      if (args.include_facets === false) sp.set("include_facets", "0");
      return toolOk(filterSortPaginateLogs({ channel, all, searchParams: sp }));
    }

    case "emit_log": {
      const channel = String(args.channel || "").trim().toLowerCase();
      const message = String(args.message || "").trim();
      if (!channel || !isValidChannelSlug(channel)) {
        return toolErr("Valid channel slug is required.");
      }
      if (!message) {
        return toolErr("Non-empty message is required.");
      }
      const perm = actorCanEmitLog(env, ctx, channel);
      if (!perm.allowed) {
        return toolErr(perm.reason || `Forbidden on channel '${channel}'.`);
      }
      const item: ChannelLogInput = {
        message,
        level: typeof args.level === "string" ? args.level : "info",
        kind: typeof args.kind === "string" ? args.kind : "event",
        plugin: typeof args.plugin === "string" && args.plugin.trim() ? args.plugin.trim() : "mcp",
        host:
          typeof args.host === "string" && args.host.trim()
            ? args.host.trim()
            : ctx.actor.agent_name || "mcp-client",
        user: ctx.actor.principal,
        ...(typeof args.code === "string" && args.code.trim() ? { code: args.code.trim() } : {}),
        ...(typeof args.detail === "string" && args.detail.trim() ? { detail: args.detail.trim() } : {}),
      };
      const added = await appendChannelLogEntries(kv, channel, [item], {
        host: item.host,
        plugin: item.plugin,
        user: ctx.actor.principal,
        nowIso,
      });
      return toolOk({
        ok: true,
        channel,
        accepted: added.length,
        entry: added[0] ?? null,
      });
    }

    case "loop_next": {
      const channel = String(args.channel || defaultVisibleChannel(ctx)).trim().toLowerCase();
      if (!channel || !isValidChannelSlug(channel)) {
        return toolErr("No valid accessible channel specified.");
      }
      if (!ctx.actor.isSuperuser && !ctx.visibleChannels.includes(channel)) {
        return toolErr(`Forbidden: you do not have access to loops on channel '${channel}'.`);
      }
      const res = await computeChannelLoopNext({
        kv,
        channel,
        actor: ctx.actor,
        goalId: typeof args.goal_id === "string" ? args.goal_id : undefined,
        nowSec,
        nowIso,
      });
      return toolOk(res);
    }

    case "loop_transition": {
      const channel = String(args.channel || "").trim().toLowerCase();
      if (!channel || !isValidChannelSlug(channel)) {
        return toolErr("Valid channel slug is required.");
      }
      const perm = actorCanCoordinateLoop(env, ctx.rbac, ctx.actor, ctx.visibleChannels, channel);
      if (!perm.allowed) {
        return toolErr(perm.reason || `Forbidden on channel '${channel}'.`);
      }
      const input: LoopTransitionInput = {
        goal_id: String(args.goal_id || ""),
        action: String(args.action || "") as LoopTransitionInput["action"],
        repo: typeof args.repo === "string" ? args.repo : undefined,
        plugin: typeof args.plugin === "string" ? args.plugin : undefined,
        metric: typeof args.metric === "string" ? args.metric : undefined,
        verifier_sha256: typeof args.verifier_sha256 === "string" ? args.verifier_sha256 : undefined,
        verifier_files: Array.isArray(args.verifier_files)
          ? args.verifier_files.map((v) => String(v))
          : undefined,
        commit_sha: typeof args.commit_sha === "string" ? args.commit_sha : undefined,
        ok: typeof args.ok === "boolean" ? args.ok : undefined,
        p50_ms: typeof args.p50_ms === "number" ? args.p50_ms : undefined,
        p95_ms: typeof args.p95_ms === "number" ? args.p95_ms : undefined,
        loc: typeof args.loc === "number" ? args.loc : undefined,
        fps: typeof args.fps === "number" ? args.fps : undefined,
        leaks: typeof args.leaks === "number" ? args.leaks : undefined,
        metric_value: typeof args.metric_value === "number" ? args.metric_value : undefined,
        ttl_sec: typeof args.ttl_sec === "number" ? args.ttl_sec : undefined,
        reason: typeof args.reason === "string" ? args.reason : undefined,
        summary: typeof args.summary === "string" ? args.summary : undefined,
        host: typeof args.host === "string" ? args.host : ctx.actor.agent_name || "mcp-client",
        transport: "mcp",
      };
      const res = await transitionChannelLoopGoal({
        env,
        kv,
        channel,
        actor: ctx.actor,
        rbac: ctx.rbac,
        input,
        nowSec,
        nowIso,
        fetchImpl,
      });
      if (!res.ok) {
        const extra = res.guidance ? ` | Next: ${res.guidance.next_instruction}` : "";
        return toolErr(`${res.error || `Transition failed (${res.status})`}${extra}`);
      }
      return toolOk(res);
    }

    case "loop_status": {
      const channel = String(args.channel || defaultVisibleChannel(ctx)).trim().toLowerCase();
      if (!channel || !isValidChannelSlug(channel)) {
        return toolErr("No valid accessible channel specified.");
      }
      if (!ctx.actor.isSuperuser && !ctx.visibleChannels.includes(channel)) {
        return toolErr(`Forbidden: you do not have access to loops on channel '${channel}'.`);
      }
      await recordAgentLoopReadSync(kv, ctx.actor, channel, nowIso);
      const store = await loadChannelLoops(kv, channel);
      const goalFilter = typeof args.goal_id === "string" ? args.goal_id.trim().toLowerCase() : "";
      const paretoOnly = args.pareto_only === true;
      const goals = Object.values(store.goals)
        .filter((g) => !goalFilter || g.id === goalFilter)
        .sort((a, b) => b.updated_at.localeCompare(a.updated_at))
        .map((g) => enrichGoalWithGuidance(g, ctx.actor, nowSec, paretoOnly));
      const recentCoord = filterLoopCoordination(store.coordination, {
        goal_id: goalFilter || undefined,
        limit: 15,
      });
      return toolOk({
        ok: true,
        schema: "dialtone.loops.v1",
        channel,
        count: goals.length,
        goals,
        coordination_count: store.coordination.length,
        recent_coordination: recentCoord,
      });
    }

    case "loop_coordination_feed": {
      const channel = String(args.channel || defaultVisibleChannel(ctx)).trim().toLowerCase();
      if (!channel || !isValidChannelSlug(channel)) {
        return toolErr("No valid accessible channel specified.");
      }
      if (!ctx.actor.isSuperuser && !ctx.visibleChannels.includes(channel)) {
        return toolErr(`Forbidden: you do not have access to loop coordination on channel '${channel}'.`);
      }
      await recordAgentLoopReadSync(kv, ctx.actor, channel, nowIso);
      const store = await loadChannelLoops(kv, channel);
      const entries = filterLoopCoordination(store.coordination, {
        goal_id: typeof args.goal_id === "string" ? args.goal_id : undefined,
        kind: typeof args.kind === "string" ? args.kind : undefined,
        status: typeof args.status === "string" ? args.status : undefined,
        actor: typeof args.actor === "string" ? args.actor : undefined,
        limit: typeof args.limit === "number" ? args.limit : 50,
      });
      return toolOk({
        ok: true,
        schema: "dialtone.loops.coordination.v1",
        channel,
        total: store.coordination.length,
        count: entries.length,
        entries,
      });
    }

    case "loop_coordinate": {
      const channel = String(args.channel || "").trim().toLowerCase();
      if (!channel || !isValidChannelSlug(channel)) {
        return toolErr("Valid channel slug is required.");
      }
      const perm = actorCanCoordinateLoop(env, ctx.rbac, ctx.actor, ctx.visibleChannels, channel);
      if (!perm.allowed) {
        return toolErr(perm.reason || `Forbidden on channel '${channel}'.`);
      }
      const input: LoopCoordinationInput = {
        goal_id: typeof args.goal_id === "string" ? args.goal_id : undefined,
        kind: typeof args.kind === "string" ? args.kind : "plan",
        status: typeof args.status === "string" ? args.status : "open",
        title: typeof args.title === "string" ? args.title : undefined,
        summary: typeof args.summary === "string" ? args.summary : undefined,
        steps: Array.isArray(args.steps) ? args.steps.map(String) : undefined,
        target_repos: Array.isArray(args.target_repos) ? args.target_repos.map(String) : undefined,
        references: Array.isArray(args.references) ? args.references.map(String) : undefined,
        parent_id: typeof args.parent_id === "string" ? args.parent_id : undefined,
        host: typeof args.host === "string" ? args.host : ctx.actor.agent_name || "mcp-client",
        transport: "mcp",
      };
      const res = await recordChannelLoopCoordination({
        kv,
        channel,
        actor: ctx.actor,
        input,
        nowIso,
      });
      if (!res.ok) {
        return toolErr(res.error || `Failed to write loop coordination (${res.status})`);
      }
      return toolOk(res);
    }

    case "loop_record_run": {
      const channel = String(args.channel || "").trim().toLowerCase();
      if (!channel || !isValidChannelSlug(channel)) {
        return toolErr("Valid channel slug is required.");
      }
      const perm = actorCanCoordinateLoop(env, ctx.rbac, ctx.actor, ctx.visibleChannels, channel);
      if (!perm.allowed) {
        return toolErr(perm.reason || `Forbidden on channel '${channel}'.`);
      }
      const requestedStage = normalizeStage(args.stage || (args.action === "init" ? "init" : "adapt"));
      if (actorLoopRole && !isStageAllowedForRole(actorLoopRole, requestedStage, args.promoted === true)) {
        return toolErr(
          `Forbidden: session '${ctx.actor.principal}' has role '${actorLoopRole}' — stage '${requestedStage}'${args.promoted === true ? " (promoted=true)" : ""} is not allowed for role '${actorLoopRole}'.`,
        );
      }
      const input: LoopMutationInput = {
        action: args.action === "init" ? "init" : "record",
        goal_id: String(args.goal_id || ""),
        plugin: typeof args.plugin === "string" ? args.plugin : undefined,
        repo: typeof args.repo === "string" ? args.repo : undefined,
        metric: typeof args.metric === "string" ? args.metric : undefined,
        verifier_sha256: typeof args.verifier_sha256 === "string" ? args.verifier_sha256 : undefined,
        verifier_files: Array.isArray(args.verifier_files)
          ? args.verifier_files.map((v) => String(v))
          : undefined,
        stage: typeof args.stage === "string" ? args.stage : undefined,
        candidate_id: typeof args.candidate_id === "string" ? args.candidate_id : undefined,
        host: typeof args.host === "string" ? args.host : ctx.actor.agent_name || "mcp-client",
        transport: "mcp",
        ok: typeof args.ok === "boolean" ? args.ok : true,
        p50_ms: typeof args.p50_ms === "number" ? args.p50_ms : undefined,
        p95_ms: typeof args.p95_ms === "number" ? args.p95_ms : undefined,
        loc: typeof args.loc === "number" ? args.loc : undefined,
        abstractions: typeof args.abstractions === "number" ? args.abstractions : undefined,
        fps: typeof args.fps === "number" ? args.fps : undefined,
        leaks: typeof args.leaks === "number" ? args.leaks : undefined,
        metric_value: typeof args.metric_value === "number" ? args.metric_value : undefined,
        commit_sha: typeof args.commit_sha === "string" ? args.commit_sha : undefined,
        summary: typeof args.summary === "string" ? args.summary : undefined,
        promoted: args.promoted === true,
      };
      const res = await recordChannelLoopUpdate({
        kv,
        channel,
        actorPrincipal: ctx.actor.principal,
        actor: ctx.actor,
        input,
        nowIso,
      });
      if (!res.ok) {
        return toolErr(res.error || `Failed to record loop run (${res.status})`);
      }
      return toolOk(res);
    }

    case "list_repos": {
      const allRepos = await listHostedCodeRepos(kv);
      const allowed = allRepos.filter((r) => actorCanReadRepo(env, ctx.rbac, ctx.actor, r.name));
      const enriched = await Promise.all(
        allowed.map(async (r) => {
          const latest = await readLatestReleaseForRepo(kv, r.name).catch(() => null);
          const canWrite = actorCanWriteRepo(env, ctx.rbac, ctx.actor, r.name);
          const writeMode = !canWrite
            ? "read_only"
            : actorLoopRole === "test"
              ? "tests_only"
              : actorLoopRole === "work"
                ? "code_only"
                : "full";
          return {
            name: r.name,
            default_branch: r.default_branch,
            can_write: canWrite,
            write_mode: writeMode,
            updated_at: r.updated_at,
            latest_release: latest ? { tag: latest.tag, sha: latest.sha, created_at: latest.created_at } : null,
            bundle_url: `${ctx.origin}/api/code/${encodeURIComponent(r.name)}/bundle?branch=${encodeURIComponent(r.default_branch || "main")}`,
            tree_url: `${ctx.origin}/api/code/${encodeURIComponent(r.name)}/tree?branch=${encodeURIComponent(r.default_branch || "main")}`,
            commit_url: `${ctx.origin}/api/code/${encodeURIComponent(r.name)}/commit`,
          };
        }),
      );
      return toolOk({ count: enriched.length, repos: enriched });
    }

    case "code_tree": {
      const repo = String(args.repo || "").trim();
      const branch = typeof args.branch === "string" && args.branch.trim() ? args.branch.trim() : "main";
      if (!repo) return toolErr("repo is required.");
      const req = new Request(
        `${ctx.origin}/api/code/${encodeURIComponent(repo)}/tree?branch=${encodeURIComponent(branch)}`,
        { method: "GET", headers: forwardedAuthHeaders(ctx.request) },
      );
      const resp = await handleRegistryRoute(req, env, securityHeaders, nowSec);
      return unwrapSubResponse(resp, "code_tree failed");
    }

    case "code_read": {
      const repo = String(args.repo || "").trim();
      const relPath = String(args.path || "").trim().replace(/^\/+/, "");
      const branch = typeof args.branch === "string" && args.branch.trim() ? args.branch.trim() : "main";
      if (!repo || !relPath) return toolErr("repo and path are required.");
      const encodedPath = relPath.split("/").map(encodeURIComponent).join("/");
      const req = new Request(
        `${ctx.origin}/api/code/${encodeURIComponent(repo)}/file/${encodedPath}?branch=${encodeURIComponent(branch)}`,
        { method: "GET", headers: forwardedAuthHeaders(ctx.request) },
      );
      const resp = await handleRegistryRoute(req, env, securityHeaders, nowSec);
      return unwrapSubResponse(resp, "code_read failed");
    }

    case "code_commit": {
      const repo = String(args.repo || "").trim();
      const branch = typeof args.branch === "string" && args.branch.trim() ? args.branch.trim() : "main";
      const message = String(args.message || "").trim();
      const files = Array.isArray(args.files) ? args.files : [];
      const goalId = typeof args.goal_id === "string" && args.goal_id.trim() ? args.goal_id.trim().toLowerCase() : undefined;
      const channel = typeof args.channel === "string" && args.channel.trim() ? args.channel.trim().toLowerCase() : undefined;
      if (!repo || !message || files.length === 0) {
        return toolErr("repo, message, and non-empty files[] are required.");
      }
      const req = new Request(`${ctx.origin}/api/code/${encodeURIComponent(repo)}/commit`, {
        method: "POST",
        headers: forwardedAuthHeaders(ctx.request, "application/json"),
        body: JSON.stringify({
          branch,
          message,
          files,
          ...(goalId ? { goal_id: goalId } : {}),
          ...(channel ? { channel } : {}),
        }),
      });
      const resp = await handleRegistryRoute(req, env, securityHeaders, nowSec);
      return unwrapSubResponse(resp, "code_commit failed");
    }

    case "list_agents": {
      const channel = String(args.channel || defaultVisibleChannel(ctx)).trim().toLowerCase();
      if (!channel || !isValidChannelSlug(channel)) return toolErr("Valid channel slug is required.");
      return callVideoControl("GET", `/api/channels/${encodeURIComponent(channel)}/agents`);
    }

    case "control_agent": {
      const channel = String(args.channel || "").trim().toLowerCase();
      const agentId = String(args.agent_id || "").trim();
      const action = String(args.action || "").trim().toLowerCase();
      if (!channel || !isValidChannelSlug(channel) || !agentId) {
        return toolErr("Valid channel and agent_id are required.");
      }
      if (action !== "start" && action !== "stop" && action !== "restart") {
        return toolErr("action must be 'start', 'stop', or 'restart'.");
      }
      return callVideoControl(
        "POST",
        `/api/channels/${encodeURIComponent(channel)}/agents/${encodeURIComponent(agentId)}/${action}`,
        {},
      );
    }

    case "list_cameras": {
      const channel = String(args.channel || defaultVisibleChannel(ctx)).trim().toLowerCase();
      if (!channel || !isValidChannelSlug(channel)) return toolErr("Valid channel slug is required.");
      return callVideoControl("GET", `/api/channels/${encodeURIComponent(channel)}/cameras`);
    }

    case "robot_chat_send": {
      const channel = String(args.channel || "").trim().toLowerCase();
      const message = String(args.message || "").trim();
      if (!channel || !isValidChannelSlug(channel) || !message) {
        return toolErr("Valid channel and non-empty message are required.");
      }
      return callVideoControl("POST", `/api/channels/${encodeURIComponent(channel)}/robot-chat/chat`, {
        message,
        prompt: message,
      });
    }

    case "list_grants_and_sessions": {
      if (!ctx.actor.isSuperuser && ctx.adminChannels.length === 0) {
        return toolErr("Forbidden: channel admin or superuser access required to inspect grants and sessions.");
      }
      const reqChannel =
        typeof args.channel === "string" && args.channel.trim()
          ? args.channel.trim().toLowerCase()
          : "";
      let scopeChannels = ctx.actor.isSuperuser ? Object.keys(ctx.rbac.channels) : ctx.adminChannels;
      if (reqChannel) {
        if (!ctx.actor.isSuperuser && !ctx.adminChannels.includes(reqChannel)) {
          return toolErr(`Forbidden: you are not an admin of channel '${reqChannel}'.`);
        }
        scopeChannels = [reqChannel];
      }
      const [activeGrants, allSessions, allRevocations] = await Promise.all([
        listActiveGrantsForChannels(kv, scopeChannels, nowSec),
        listAgentSessions(kv, nowSec),
        listRevocations(kv),
      ]);
      const channelSet = new Set(scopeChannels);
      const filteredSessions = allSessions
        .filter((s) => (reqChannel ? s.channel === reqChannel : ctx.actor.isSuperuser || channelSet.has(s.channel)))
        .map((s) => ({
          session_id: s.session_id,
          grant_id: s.grant_id,
          principal: s.principal,
          agent_name: s.agent_name,
          channel: s.channel,
          sponsor: s.sponsor,
          status: s.status,
          tags: s.tags || [],
          effective_scopes: s.effective_scopes,
          created_at: s.created_at,
          expires_at: s.expires_at,
          revoked_at: s.revoked_at,
        }));
      const filteredRevocations = allRevocations.filter(
        (r) => ctx.actor.isSuperuser || channelSet.has(r.channel),
      );
      return toolOk({
        channels: scopeChannels,
        active_grants: activeGrants,
        agent_sessions: filteredSessions,
        recent_revocations: filteredRevocations.slice(0, 30),
      });
    }

    case "create_llm_invite": {
      if (!ctx.actor.isSuperuser && ctx.adminChannels.length === 0) {
        return toolErr("Forbidden: superuser or channel admin access required to create LLM invites.");
      }
      const res = await createLlmInviteFlow({
        request: ctx.request,
        env,
        deps,
        securityHeaders,
        nowSec,
        params: {
          email: typeof args.email === "string" ? args.email : undefined,
          agent_name: typeof args.agent_name === "string" ? args.agent_name : undefined,
          channel: typeof args.channel === "string" ? args.channel : ctx.adminChannels[0] || "metal",
          role: typeof args.role === "string" ? args.role : undefined,
          bundles: Array.isArray(args.bundles) ? args.bundles.map(String) : undefined,
          scopes: Array.isArray(args.scopes) ? args.scopes.map(String) : undefined,
          repos: Array.isArray(args.repos) ? args.repos.map(String) : undefined,
          repo_role: args.repo_role === "read" ? "read" : "write",
          tags: Array.isArray(args.tags) ? args.tags.map(String) : undefined,
          planning_only: typeof args.planning_only === "boolean" ? args.planning_only : undefined,
          ttl_sec: typeof args.ttl_sec === "number" ? args.ttl_sec : undefined,
          invite_ttl_sec: typeof args.invite_ttl_sec === "number" ? args.invite_ttl_sec : undefined,
          goal: typeof args.goal === "string" ? args.goal : undefined,
          reason: typeof args.reason === "string" ? args.reason : undefined,
          send_email: typeof args.send_email === "boolean" ? args.send_email : true,
        },
      });
      if (!res.ok) {
        return toolErr(res.error || `create_llm_invite failed (${res.status})`);
      }
      return toolOk(res);
    }

    case "approve_session":
    case "deny_session":
    case "rotate_session":
    case "revoke_session":
    case "tag_session": {
      if (!ctx.actor.isSuperuser && ctx.adminChannels.length === 0) {
        return toolErr(`Forbidden: channel admin or superuser access required for ${name}.`);
      }
      const sessionId = String(args.session_id || "").trim();
      if (!/^ag_[a-f0-9]+$/.test(sessionId)) {
        return toolErr("Valid session_id (ag_...) is required.");
      }
      const action = name.replace("_session", "");
      const bodyPayload: Record<string, unknown> = {};
      if (typeof args.ttl_sec === "number") bodyPayload.ttl_sec = args.ttl_sec;
      if (typeof args.reason === "string" && args.reason.trim()) bodyPayload.reason = args.reason.trim();
      if (action === "tag") {
        bodyPayload.tags = Array.isArray(args.tags) ? args.tags.map(String) : [];
        if (typeof args.role === "string" && args.role.trim()) bodyPayload.role = args.role.trim();
        if (Array.isArray(args.repos)) bodyPayload.repos = args.repos.map(String);
      }
      const req = new Request(`${ctx.origin}/api/agent/tokens/${sessionId}/${action}`, {
        method: "POST",
        headers: forwardedAuthHeaders(ctx.request, "application/json"),
        body: JSON.stringify(bodyPayload),
      });
      const resp = await handleAgentAuthRoute({
        request: req,
        env,
        securityHeaders,
        fetchImpl,
        nowSec,
      });
      return unwrapSubResponse(resp, `${name} failed`);
    }

    case "list_keys_metadata": {
      if (!ctx.actor.isSuperuser) {
        return toolErr("Forbidden: superuser access required to inspect signing keys and vault metadata.");
      }
      const [signingKeys, vaultServices] = await Promise.all([
        listSigningKeysPublic(env),
        listVaultKeyServices(kv),
      ]);
      return toolOk({
        note: "Metadata only — secret bytes are never exposed via MCP.",
        signing_keys: signingKeys,
        vault_services: vaultServices,
      });
    }

    default:
      return toolErr(`Unknown tool: ${name}`);
  }
}

export async function handleMcpRoute(opts: {
  request: Request;
  env: GatewayEnv;
  deps?: MagicLinkDeps;
  fetchImpl?: typeof fetch;
  verifyAccessSubject?: () => Promise<string | null>;
  securityHeaders: Record<string, string>;
  nowSec?: number;
}): Promise<Response | null> {
  const { request, env, deps, fetchImpl, verifyAccessSubject, securityHeaders } = opts;
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  if (path !== "/mcp") {
    return null;
  }

  if (request.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: mcpCorsHeaders(securityHeaders),
    });
  }

  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
  const host = url.hostname.toLowerCase();
  const origin = `${url.protocol}//${url.host}`.replace(/\/+$/, "");

  if (request.method === "GET") {
    const auth = await authorizeMcpCaller(
      request,
      env,
      host,
      nowSec,
      securityHeaders,
      null,
      verifyAccessSubject,
    );
    const isBrowser = wantsHtmlBrowserView(request);
    if (auth.errorResponse) {
      if (isBrowser && auth.unauthenticated) {
        const headers = new Headers(securityHeaders);
        headers.set("Location", "/login?next=%2Fmcp");
        headers.set("Cache-Control", "private, no-store");
        return new Response(null, { status: 302, headers });
      }
      if (isBrowser && auth.forbiddenPrincipal) {
        return new Response(renderMcpForbiddenHtml(origin, auth.forbiddenPrincipal), {
          status: 403,
          headers: {
            "Content-Type": "text/html; charset=utf-8",
            "Cache-Control": "private, no-store",
            ...securityHeaders,
          },
        });
      }
      return auth.errorResponse;
    }
    const ctx = auth.ctx!;
    if (isBrowser) {
      return new Response(renderMcpConsoleHtml(ctx), {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "private, no-store",
          Vary: "Accept, Cookie",
          ...securityHeaders,
        },
      });
    }
    const accept = (request.headers.get("Accept") || "").toLowerCase();
    if (accept.includes("text/event-stream") && !accept.includes("application/json")) {
      return mcpJsonResp(
        { ok: false, error: "Server-initiated SSE stream not supported; send JSON-RPC POST requests to /mcp." },
        405,
        securityHeaders,
        { Allow: "GET, POST, OPTIONS" },
      );
    }
    return mcpJsonResp(
      {
        ok: true,
        server: MCP_SERVER_INFO,
        protocolVersion: MCP_PROTOCOL_VERSION,
        principal: ctx.actor.principal,
        is_superuser: ctx.actor.isSuperuser,
        visible_channels: ctx.visibleChannels,
        tools: visibleToolsForContext(ctx).map((t) => t.name),
        docs: `${ctx.origin}/readme`,
        llms: `${ctx.origin}/llms.txt`,
      },
      200,
      securityHeaders,
    );
  }

  if (request.method !== "POST") {
    return mcpJsonResp(
      { ok: false, error: "Method not allowed" },
      405,
      securityHeaders,
      { Allow: "GET, POST, OPTIONS" },
    );
  }

  let body: {
    jsonrpc?: string;
    id?: unknown;
    method?: string;
    params?: Record<string, unknown>;
  };
  try {
    body = (await request.json()) as typeof body;
  } catch {
    const auth = await authorizeMcpCaller(
      request,
      env,
      host,
      nowSec,
      securityHeaders,
      null,
      verifyAccessSubject,
    );
    if (auth.errorResponse) return auth.errorResponse;
    return rpcError(null, -32700, "Parse error: invalid JSON body", securityHeaders, 400);
  }

  const rpcId = body?.id ?? null;

  // Enforce authentication + explicit RBAC BEFORE handling ANY MCP method.
  const auth = await authorizeMcpCaller(
    request,
    env,
    host,
    nowSec,
    securityHeaders,
    rpcId,
    verifyAccessSubject,
  );
  if (auth.errorResponse) return auth.errorResponse;
  const ctx = auth.ctx!;

  if (!body || body.jsonrpc !== "2.0" || typeof body.method !== "string") {
    return rpcError(rpcId, -32600, "Invalid Request: expected JSON-RPC 2.0 object with method", securityHeaders, 400);
  }

  const method = body.method;
  const params = (body.params && typeof body.params === "object" ? body.params : {}) as Record<string, unknown>;

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return new Response(null, { status: 202, headers: mcpCorsHeaders(securityHeaders) });
  }

  if (method === "initialize") {
    const loopRole = resolveAgentLoopRole(ctx.actor);
    const roleNotice =
      loopRole === "plan"
        ? "ROLE: PLAN (READ ALL CODE & TELEMETRY, WRITE ONLY INTO LOOP COORDINATION). Code/test commits, agent control, robot chat, and raw channel log writes are disabled. Start with 'loop_next', initialize goals via 'loop_transition(action=init_goal)', coordinate via 'loop_coordinate', and hand off via 'loop_transition(action=ready_for_test)'."
        : loopRole === "test"
          ? "ROLE: TEST (READ ALL CODE, MODIFY TEST/VERIFIER FILES ONLY + INDEPENDENT VERIFICATION). Start with 'loop_next', commit immutable verifier tests via 'code_commit(goal_id=...)', lock them via 'loop_transition(action=lock_verifier)', and independently verify 'work' commits via 'loop_transition(action=verify)'."
          : loopRole === "work"
            ? "ROLE: WORK (READ ALL CODE, MODIFY PRODUCTION CODE ONLY AFTER VERIFIER LOCK + CLAIM LEASE). Start with 'loop_next', acquire an exclusive lease via 'loop_transition(action=claim)', then commit production code via 'code_commit(goal_id=...)' (auto-queues for independent verification in VERIFY)."
            : "Start with 'loop_next', edit code with 'code_tree'/'code_read'/'code_commit', and drive the 6-state FSM via 'loop_transition' + 'loop_coordinate' + 'loop_record_run'.";
    return rpcResult(
      rpcId,
      {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: {
          tools: { listChanged: false },
          resources: { listChanged: false, subscribe: false },
        },
        serverInfo: MCP_SERVER_INFO,
        instructions: [
          `Authenticated as ${ctx.actor.principal} (${ctx.actor.isSuperuser ? "superuser" : loopRole || ctx.actor.kind}${ctx.actor.tags?.length ? `, tags=${ctx.actor.tags.join(",")}` : ""}).`,
          `Visible channels: ${ctx.visibleChannels.join(", ") || "none"}.`,
          `MANDATORY WORKFLOW (Dialtone Loop 6-State FSM): PLAN -> TEST_LOCK -> WORK -> VERIFY -> COMPARE -> PROMOTED. Always call 'loop_next' FIRST on every turn to read-sync (prevents 412 stale writes) and follow its returned 'next_instruction'.`,
          roleNotice,
          `ACCESS UPGRADES: Whenever you need a higher role (plan -> test or work) or additional repos, call request_access_upgrade(requested_role, repos, reason) with a clear explanation of what it is for — this sends an immediate Dialtone iOS approval notification and upgrades your live token in place once approved.`,
          `PROMOTION GATE: Only the owner promotes winners — call loop_transition(action='request_promote') to send a 1-tap LOOP PROMOTE approval alert to Dialtone iOS.`,
        ].join(" "),
      },
      securityHeaders,
    );
  }

  if (method === "ping") {
    return rpcResult(rpcId, { ok: true, ts: new Date(nowSec * 1000).toISOString() }, securityHeaders);
  }

  if (method === "tools/list") {
    return rpcResult(rpcId, { tools: visibleToolsForContext(ctx) }, securityHeaders);
  }

  if (method === "tools/call") {
    const toolName = typeof params.name === "string" ? params.name : "";
    const toolArgs =
      params.arguments && typeof params.arguments === "object"
        ? (params.arguments as Record<string, unknown>)
        : {};
    if (!toolName) {
      return rpcError(rpcId, -32602, "Invalid params: tools/call requires 'name'", securityHeaders);
    }
    const result = await executeMcpTool(
      toolName,
      toolArgs,
      ctx,
      env,
      securityHeaders,
      nowSec,
      deps,
      fetchImpl,
    );
    return rpcResult(rpcId, result, securityHeaders);
  }

  if (method === "resources/list") {
    return rpcResult(rpcId, { resources: visibleResourcesForContext(ctx) }, securityHeaders);
  }

  if (method === "resources/read") {
    const uri = typeof params.uri === "string" ? params.uri.trim() : "";
    if (!uri) {
      return rpcError(rpcId, -32602, "Invalid params: resources/read requires 'uri'", securityHeaders);
    }
    if (uri === "dialtone://readme") {
      return rpcResult(
        rpcId,
        { contents: [{ uri, mimeType: "text/markdown", text: buildReadmeMarkdown(ctx.origin, "overview") }] },
        securityHeaders,
      );
    }
    if (uri === "dialtone://llms.txt") {
      return rpcResult(
        rpcId,
        { contents: [{ uri, mimeType: "text/plain", text: buildLlmsTxt(ctx.origin) }] },
        securityHeaders,
      );
    }
    if (uri === "dialtone://loop-prompt") {
      return rpcResult(
        rpcId,
        { contents: [{ uri, mimeType: "text/markdown", text: getDialtoneLoopPrompt("all") }] },
        securityHeaders,
      );
    }
    const chLogsMatch = uri.match(/^dialtone:\/\/channels\/([a-z0-9][a-z0-9-]{0,31})\/logs$/);
    if (chLogsMatch) {
      const ch = chLogsMatch[1];
      if (!ctx.actor.isSuperuser && !ctx.visibleChannels.includes(ch)) {
        return rpcError(rpcId, -32003, `Forbidden: no access to channel '${ch}'`, securityHeaders, 403);
      }
      const all = await loadChannelLogs(env.DIALTONE_AUTH_TOKENS, ch);
      const sp = new URLSearchParams({ limit: "25", sort: "ts_desc" });
      const res = filterSortPaginateLogs({ channel: ch, all, searchParams: sp });
      return rpcResult(
        rpcId,
        { contents: [{ uri, mimeType: "application/json", text: JSON.stringify(res, null, 2) }] },
        securityHeaders,
      );
    }
    const chCoordMatch = uri.match(/^dialtone:\/\/channels\/([a-z0-9][a-z0-9-]{0,31})\/coordination$/);
    if (chCoordMatch) {
      const ch = chCoordMatch[1];
      if (!ctx.actor.isSuperuser && !ctx.visibleChannels.includes(ch)) {
        return rpcError(rpcId, -32003, `Forbidden: no access to channel '${ch}'`, securityHeaders, 403);
      }
      const store = await loadChannelLoops(env.DIALTONE_AUTH_TOKENS, ch);
      const entries = filterLoopCoordination(store.coordination, { limit: 50 });
      return rpcResult(
        rpcId,
        {
          contents: [
            {
              uri,
              mimeType: "application/json",
              text: JSON.stringify(
                { ok: true, schema: "dialtone.loops.coordination.v1", channel: ch, total: store.coordination.length, count: entries.length, entries },
                null,
                2,
              ),
            },
          ],
        },
        securityHeaders,
      );
    }
    const chLoopsMatch = uri.match(/^dialtone:\/\/channels\/([a-z0-9][a-z0-9-]{0,31})\/loops$/);
    if (chLoopsMatch) {
      const ch = chLoopsMatch[1];
      if (!ctx.actor.isSuperuser && !ctx.visibleChannels.includes(ch)) {
        return rpcError(rpcId, -32003, `Forbidden: no access to channel '${ch}'`, securityHeaders, 403);
      }
      const store = await loadChannelLoops(env.DIALTONE_AUTH_TOKENS, ch);
      const goals = Object.values(store.goals).map((g) => ({
        ...g,
        pareto: computeParetoFrontier(g.candidates),
      }));
      return rpcResult(
        rpcId,
        {
          contents: [
            {
              uri,
              mimeType: "application/json",
              text: JSON.stringify(
                {
                  ok: true,
                  channel: ch,
                  count: goals.length,
                  goals,
                  coordination_count: store.coordination.length,
                  recent_coordination: filterLoopCoordination(store.coordination, { limit: 15 }),
                },
                null,
                2,
              ),
            },
          ],
        },
        securityHeaders,
      );
    }
    return rpcError(rpcId, -32002, `Resource not found: ${uri}`, securityHeaders);
  }

  return rpcError(rpcId, -32601, `Method not found: ${method}`, securityHeaders);
}
