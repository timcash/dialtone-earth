export interface DocsRouteOptions {
  request: Request;
  securityHeaders: Record<string, string>;
}

const DOCS_VERSION = "2026-12-13";

function cleanOrigin(request: Request): string {
  const url = new URL(request.url);
  return `${url.protocol}//${url.host}`.replace(/\/+$/, "");
}

export function buildLlmsTxt(origin: string): string {
  const base = origin.replace(/\/+$/, "");
  return [
    "# dialtone.earth",
    "",
    "> Dialtone control plane, zero-GitHub canonical code & binary registry, access-controlled MCP server, centralized lazy-loaded channel logs, and symmetrical Web + iOS + CLI platform for Iroh QUIC meshes.",
    "",
    "## Docs & Discovery",
    `- [Full Engineering Guide (/readme)](${base}/readme): Complete architecture, CLI, plugin, logging, access-control, and MCP handbook`,
    `- [Raw Markdown Guide (/readme.md)](${base}/readme.md): Machine-readable Markdown version of /readme`,
    `- [Full LLM Context (/llms-full.txt)](${base}/llms-full.txt): Single-file plain-text reference for LLMs`,
    `- [Access-Controlled MCP Server (/mcp)](${base}/mcp): Streamable HTTP JSON-RPC 2.0 MCP endpoint (requires granted RBAC Bearer token or session)`,
    "",
    "## Core Concepts",
    "- **Dialtone (`dialtone` CLI, Rust, Iroh 1.5 QUIC/Relay):** Single-binary P2P mesh daemon (`127.0.0.1:8788`), Ed25519 + Argon2id v2 identity keys, BLAKE3 streaming blobs, signed channel manifests, and real-time streaming `exec`, `shell`, `blob`, `link`, and `channel log`.",
    "- **Channels & Strict RBAC:** Every user and LLM agent only sees channels, plugins, logs, and code repos explicitly granted by the site superuser or delegated channel admins.",
    "- **1-Tap Approval Grants (Zero Invite Files):** New nodes and agents enroll via Email + Dialtone iOS APNs approval grants (`/join`, `/api/agent/request`) with expiring, rotatable, revocable scoped leases.",
    "- **Aligned Stdout Logs & Lazy Centralized Logs:** Core binaries emit `<RFC3339> <LEVEL> <file>:<fn>:<line> <message>`; plugins emit structured JSONL to local disk, local daemon, and `POST/GET /api/channels/<ch>/logs` with host/plugin/user/level/kind/q filters, sorting, facets, and cursor pagination.",
    "- **Plugin Ecosystem:** Standalone verified `blob-binary` plugins (`template`, `shell`, `logs`, `loop`, `browser`, `assembler`, `autoscreen`, `video`, `robot-chat`) checked with `dialtone template check` and distributed across peers with `dialtone plugin share`.",
    "- **Assembler-First Multi-Target UI:** White-labeled Cloudflare sites (`amr.tools`, `buildrobots.us`, `dialtone.earth`, `loopclimber.com`, `deployrobotic.com`) with strict per-site slide isolation plus declarative App-Store-safe Slide IR for Unreal Engine 5.8 (Meta Quest, Steam Deck, iOS).",
    "",
    "## Access Control & Full Parity on `/mcp`",
    `- Endpoint: \`${base}/mcp\` (HTTP POST JSON-RPC 2.0, MCP protocol \`2025-03-26\`).`,
    "- Strictly access-controlled: unauthenticated requests receive `401 Unauthorized`; authenticated accounts without granted channel, repo, or agent access receive `403 Forbidden`.",
    "- Supported credentials: `Authorization: Bearer <dtcli_... | dtagent_...>` (or signed session cookie). Single-use `dtinv_...` invites exchange at `POST /api/agent/auth/exchange`.",
    "- **Smart 3-Tier Transport Selection:** Invited LLMs pick the best available path: (1) Direct Dialtone Iroh QUIC CLI (`dialtone`), (2) Native MCP (`https://dialtone.earth/mcp`), or (3) Symmetrical HTTP REST (`https://dialtone.earth/api/*`).",
    "- **Server-Enforced 6-State Dialtone Loop State Machine + `plan` / `test` / `work` Roles:** Every goal progresses strictly through `PLAN -> TEST_LOCK -> WORK -> VERIFY -> COMPARE -> PROMOTED` with SHA-256 locked verifiers, exclusive 30m repo claim leases, read-before-write sync (`412`), independent `test` verification, hard `code_commit` gates, and 1-tap iOS `LOOP PROMOTE` approvals (`/api/channels/<ch>/loops/next`, `/loops/transition`, `/loops`, `/loops/coordinate`).",
    "  - **`plan` role (`bundle:plan`):** Read all code for granted systems + mesh/logs/agents/cameras/loops; write ONLY into loop coordination (`loop_coordinate`, `loop_transition(init_goal|ready_for_test)`, planning-stage `loop_record_run`).",
    "  - **`test` role (`bundle:test`):** Read all code for granted systems + loop coordination; modify ONLY test/verifier files (`*_test.go`, `selftest.go`, `*.test.ts`, `tests/*`, etc.), lock `verifier_sha256`, and independently verify `work` commits.",
    "  - **`work` role (`bundle:work`):** Read all code (including tests) for granted systems + loop coordination; claim repo lease and modify ONLY production code once `verifier_sha256` is locked — test/verifier edits blocked.",
    "- **32 Least-Privilege Tools (kept in 1-to-1 sync with `dialtone-earth` & `dialtone loop` CLI):** `whoami`, `agent_ping`, `request_access_upgrade`, `get_readme`, `loop_prompt`, `list_channels`, `get_channel_mesh`, `list_plugins`, `query_logs`, `emit_log`, `loop_next`, `loop_transition`, `loop_status`, `loop_coordination_feed`, `loop_coordinate`, `loop_record_run`, `list_repos`, `code_tree`, `code_read`, `code_commit`, `list_agents`, `control_agent`, `list_cameras`, `robot_chat_send`, plus admin tools (`list_grants_and_sessions`, `create_llm_invite`, `approve_session`, `deny_session`, `rotate_session`, `revoke_session`, `tag_session`) and superuser metadata-only `list_keys_metadata`.",
    "",
    "## Canonical Endpoints",
    `- Install Dialtone CLI: \`curl -fsSL ${base}/install.sh | sh\` (Windows: \`irm ${base}/install.ps1 | iex\`)`,
    `- Canonical Code API (RBAC + per-file \`test\`/\`work\` + Loop FSM commit gate): \`GET ${base}/api/code/<repo>/tree\`, \`GET /file/<path>\`, \`POST /commit\`, \`GET /bundle?branch=main\`, \`PUT /push\``,
    `- Centralized lazy logs & Loop State Machine (RBAC): \`GET/POST ${base}/api/channels/<channel>/logs\`, \`GET ${base}/api/channels/<channel>/loops/next\`, \`POST ${base}/api/channels/<channel>/loops/transition\`, \`GET/POST ${base}/api/channels/<channel>/loops\`, & \`GET/POST ${base}/api/channels/<channel>/loops/coordinate\``,
    `- Generic zero-secret LLM join prompt (triggers Dialtone iOS 1-tap approval): \`GET ${base}/join/llm?role=plan|test|work&channel=metal&repos=...\` -> \`POST /api/agent/auth/start\` -> \`POST /api/agent/auth/poll\``,
    `- Live access-control upgrade requests (triggers Dialtone iOS push alert + 1-tap approval): MCP \`request_access_upgrade\` or \`POST ${base}/api/agent/upgrade\` (upgrades live \`dtagent_...\` token in place)`,
    `- Smart LLM email invites (superuser/channel admin): \`POST ${base}/api/admin/llm-invite\` & \`POST /api/agent/auth/exchange\``,
    `- Sign in: \`${base}/login\``,
    "",
  ].join("\n");
}

export function buildReadmeMarkdown(origin: string, topic = "overview"): string {
  const base = origin.replace(/\/+$/, "");
  const cleanTopic = (topic || "overview").trim().toLowerCase();

  const sections: Record<string, string> = {
    mcp: [
      `## Access-Controlled MCP Server (\`${base}/mcp\`)`,
      "",
      "`dialtone.earth` hosts a native **Model Context Protocol (MCP)** Streamable HTTP server (`JSON-RPC 2.0`, protocol `2025-03-26`) so authorized engineers and LLMs can inspect channels, coordinate via the Dialtone Loop, and work across canonical repos from any MCP client — including unattended scheduled cloud turns.",
      "",
      "### Strict Access Control Policy (`plan` | `test` | `work`)",
      "- **No anonymous MCP access:** Every request to `/mcp` is verified through `resolveUnifiedActor` + `dialtone.earth` RBAC before any MCP method (`initialize`, `tools/list`, `tools/call`, `resources/*`) executes.",
      "- **401 Unauthorized:** Missing, expired, revoked, or invalid credentials.",
      "- **403 Forbidden:** Authenticated account without explicit channel, repo, or approved agent access — OR a scoped role attempting to cross its file/tool boundary.",
      "- **Three Scoped Loop Roles (per-repo / per-system):**",
      "  - **`plan`:** Reads all code for granted systems (e.g. `dialtone-earth`, `dialtone`, `dialtone-shell`, `dialtone-agent`) + mesh/logs/agents/cameras/loops; writes **ONLY** into loop coordination (`loop_coordinate`, `loop_transition`, planning-stage `loop_record_run`).",
      "  - **`test`:** Reads all code for granted systems + coordinates with the loop; modifies **ONLY test/verifier files** (`*_test.go`, `selftest.go`, `*.test.ts`, `tests/*`, etc.), locks `verifier_sha256`, and runs independent `verify` — production code edits return `403`.",
      "  - **`work`:** Reads all code (including tests) for granted systems + coordinates with the loop; claims a repo lease and modifies **ONLY non-test production code** once the verifier is locked — modifying or weakening any test file returns `403`.",
      "  - **Live Upgrades over the Loop:** Any active agent can call `request_access_upgrade` (`POST /api/agent/upgrade`) with `requested_role`, optional `repos[]`, and `reason` explaining what it is for — sending an immediate push alert to the owner on Dialtone iOS and posting a proposal to `#<ch>` Loop Coordination; 1-tap Approve upgrades the agent's live token in place.",
      "",
      "### Connecting an MCP Client",
      "Obtain a human CLI token (`dtcli_...`) via `dialtone auth login` / `/dialtone/admin` or an approved scoped agent token (`dtagent_...`) via 1-tap approval, then configure your MCP client:",
      "",
      "```json",
      JSON.stringify(
        {
          mcpServers: {
            "dialtone-earth": {
              serverUrl: `${base}/mcp`,
              headers: {
                Authorization: "Bearer <YOUR_DTCLI_OR_DTAGENT_TOKEN>",
              },
            },
          },
        },
        null,
        2,
      ),
      "```",
      "",
      "### MCP Tools & CLI/HTTP Parity (32 Tools)",
      "| Tool | Access Required | CLI / HTTP Counterpart | Purpose |",
      "| --- | --- | --- | --- |",
      "| `whoami` | Any granted user/agent | `dialtone-earth agent whoami` / `GET /api/agent/whoami` | Verified identity, role (`plan`/`test`/`work`), channels, and scopes |",
      "| `agent_ping` | Any granted user/agent | `dialtone-earth agent ping` / `POST /api/channels/<ch>/agents/ping` | Send liveness heartbeat so agent stays active in the live Agents table |",
      "| `request_access_upgrade` | Any active agent (`plan`/`test`/`work`) | `dialtone-earth agent upgrade` / `POST /api/agent/upgrade` | Request role/repo upgrade over the Loop with a reason; sends immediate iOS push + 1-tap approval card |",
      "| `get_readme` | Any granted user/agent | `dialtone-earth help` / `GET /readme.md` | Canonical docs by topic (`overview`, `mcp`, `loop`, `cli`, `logs`, `plugins`, `assembler`, `auth`) |",
      "| `loop_prompt` | Any granted user/agent | `dialtone loop prompt` | Mandatory 6-stage Dialtone Loop rules & anti-reward-hacking prompt |",
      "| `list_channels` | Any granted user/agent | `dialtone channel list` | List only channels visible to the caller |",
      "| `get_channel_mesh` | Channel visibility | `dialtone-earth mesh preview` | Read redacted mesh snapshot (peers, beats, probe) |",
      "| `list_plugins` | Any granted user/agent | `dialtone-earth plugins list` | Channel-authorized plugin versions & hosted catalog |",
      "| `query_logs` | Channel visibility | `dialtone-earth logs` / `GET /api/channels/<ch>/logs` | Lazy-paginated filter/sort over centralized logs |",
      "| `emit_log` | Non-role channel `admin`/`editor` or exec agent | `POST /api/channels/<ch>/logs` | Emit secret-redacted aligned operational logs |",
      "| `loop_next` | Channel visibility | `dialtone loop next` / `GET /api/channels/<ch>/loops/next` | Guiding state-machine entrypoint: marks read-sync and returns your exact next allowed action, blockers, and required role |",
      "| `loop_transition` | `loop:plan@<ch>` / `test` / `work` / admin | `dialtone loop transition` / `POST /api/channels/<ch>/loops/transition` | Execute enforced FSM transitions (`init_goal`, `ready_for_test`, `claim`, `release`, `lock_verifier`, `verify`, `request_promote`, `promote`, `unlock_verifier`, `reset_to_plan`) |",
      "| `loop_status` | Channel visibility | `dialtone loop archive --pareto` / `GET /api/channels/<ch>/loops` | Inspect loop goals, FSM state, locked `verifier_sha256`, active claims, Pareto frontier, and recent coordination |",
      "| `loop_coordination_feed` | Channel visibility | `dialtone loop plans` / `GET /api/channels/<ch>/loops/coordinate` | Read/filter structured plans, proposals, claims, test specs, and handoffs |",
      "| `loop_coordinate` | `loop:plan@<ch>` / `test` / `work` / admin | `dialtone loop plan` / `POST /api/channels/<ch>/loops/coordinate` | Write structured plans, claims, research, reviews, or handoffs into loop coordination |",
      "| `loop_record_run` | Role-checked (`plan`/`test`: init/plan/research/compare; `work`: adapt/simplify/speed) | `dialtone loop init|plan|adapt|simplify|speed|research|compare` / `POST /api/channels/<ch>/loops` | Record verified benchmark runs (requires exact locked `verifier_sha256` & valid FSM stage) |",
      "| `list_repos` | Repo `read`/`write` or superuser | `dialtone-earth code list` / `GET /api/code` | List canonical R2 code repos & per-repo `write_mode` (`read_only`/`tests_only`/`code_only`/`full`) |",
      "| `code_tree` | `code:read@<repo>` | `dialtone-earth agent code tree <repo>` / `GET /api/code/<repo>/tree` | List full tracked file tree at canonical branch HEAD (`<branch>.tar.gz` + subsequent MCP commits) |",
      "| `code_read` | `code:read@<repo>` | `dialtone-earth agent code read <repo> <path>` / `GET /api/code/<repo>/file/<path>` | Read any tracked file from canonical branch HEAD (`<branch>.tar.gz` or subsequent MCP commit) |",
      "| `code_commit` | `code:write@<repo>` / `code:write-tests@<repo>` (`test`) / `code:write-work@<repo>` (`work`) | `dialtone-earth agent code commit <repo>` / `POST /api/code/<repo>/commit` | Atomically commit role- & FSM-validated file edits/deletes directly to R2 (enforces locked verifier + claim lease) |",
      "| `list_agents` | `agent:read@<ch>` or member | `dialtone-earth agent ls` / `GET /api/channels/<ch>/agents` | List running channel agents & sessions |",
      "| `control_agent` | `agent:control@<ch>` or admin/editor | `dialtone-earth agent start|stop|restart <id>` | Start, stop, or restart an agent on the channel |",
      "| `list_cameras` | `camera:read@<ch>` or member | `dialtone-earth agent cameras` / `GET /api/channels/<ch>/cameras` | List cameras & video streams on the channel |",
      "| `robot_chat_send` | `robot-chat:use@<ch>` or member | `dialtone robot-chat` / `POST /api/channels/<ch>/robot-chat/chat` | Send prompt/command to robot-chat |",
      "| `list_grants_and_sessions` | Channel admin or superuser | `dialtone-earth agent ls` / `GET /api/agent/tokens` | Audit active grants, agent sessions, and revocations |",
      "| `create_llm_invite` | Channel admin or superuser | `dialtone-earth agent mint --mode invite` / `POST /api/admin/llm-invite` | Mint single-use `dtinv_...` with `role` (`plan`/`test`/`work`) + `repos[]`, email collaborator |",
      "| `approve_session` / `deny_session` / `rotate_session` / `revoke_session` / `tag_session` | Channel admin or superuser | `dialtone-earth agent approve|deny|rotate|revoke|tag <id>` | Manage agent session lifecycle & live role/repo assignment |",
      "| `list_keys_metadata` | Superuser only | `dialtone-earth auth status` / `GET /api/vault/services` | Non-secret signing key & vault metadata only |",
      "",
      "### MCP Resources",
      "- `dialtone://readme` — Full canonical `/readme` engineering guide",
      "- `dialtone://llms.txt` — Compact `/llms.txt` directory",
      "- `dialtone://loop-prompt` — Mandatory 6-stage Dialtone Loop system prompt",
      "- `dialtone://channels/<channel>/logs` — Latest 25 centralized logs for any visible channel",
      "- `dialtone://channels/<channel>/loops` — Active Dialtone Loop goals & Pareto frontier for any visible channel",
      "- `dialtone://channels/<channel>/coordination` — Structured Loop Coordination feed (`plan`/`test`/`work` plans, claims, handoffs)",
    ].join("\n"),

    loop: [
      "## Server-Enforced 6-State Dialtone Loop State Machine (CLI + MCP + HTTP)",
      "",
      "Every human and LLM agent — whether running locally via `dialtone loop` on `metal` or remotely via `https://dialtone.earth/mcp` — is guided and enforced by the **6-state Dialtone Loop FSM** (`PLAN -> TEST_LOCK -> WORK -> VERIFY -> COMPARE -> PROMOTED`):",
      "",
      "1. **`PLAN` (`plan` role):** Call `loop_next`, inspect repos/logs, initialize the goal (`loop_transition(action='init_goal')`) with a quantifiable metric, coordinate via `loop_coordinate`, and advance via `loop_transition(action='ready_for_test')`.",
      "2. **`TEST_LOCK` (`test` role):** Commit immutable verifier tests (`code_commit` with `goal_id`, test files only) and lock the hash via `loop_transition(action='lock_verifier', verifier_sha256=...)`. Once locked, verifier files are write-protected unless the owner runs `unlock_verifier`.",
      "3. **`WORK` (`work` role):** Acquire an exclusive 30m claim lease (`loop_transition(action='claim', repo=...)`) and commit production code (`code_commit` with `goal_id`) — test files and unclaimed/unlocked commits are rejected with `409`. Production commits automatically queue the SHA into `VERIFY`.",
      "4. **`VERIFY` (`test` role / owner only):** Independent verification (`loop_transition(action='verify', commit_sha=..., ok=true|false, verifier_sha256=...)`) — `work` agents cannot self-verify their own commits. Passing advances to `COMPARE`; failing returns to `WORK`.",
      "5. **`COMPARE` (`plan` / `test` / `work`):** Run `simplify` / `speed` / `compare` benchmarks against the exact locked `verifier_sha256`, then call `loop_transition(action='request_promote')` to send an immediate 1-tap `LOOP PROMOTE` push alert + Approvals card to Dialtone iOS.",
      "6. **`PROMOTED` (owner 1-tap iOS approval):** Approving `gr_prom_...` in Dialtone iOS transitions the goal to `PROMOTED`, clears active leases, and records the handoff in `#<ch>`.",
      "",
      "### Smart 3-Tier Transport Selection for Invited LLMs",
      "Superuser / channel-admin email invites (`POST /api/admin/llm-invite` or MCP `create_llm_invite`) send a ready-to-paste prompt with a single-use `dtinv_...` code that instructs the remote LLM to exchange once (`POST /api/agent/auth/exchange`) and automatically select:",
      "1. **Tier 1 (Best):** Direct `dialtone` CLI over Iroh QUIC (`dialtone exec`, `shell`, `blob`, `loop`, `browser`, `assembler`).",
      "2. **Tier 2 (Cloud / IDE / Scheduled LLMs):** Native MCP at `https://dialtone.earth/mcp` with `Authorization: Bearer <dtagent_...>`.",
      "3. **Tier 3 (HTTP Fallback):** Symmetrical REST API at `https://dialtone.earth/api/*`.",
    ].join("\n"),

    cli: [
      "## Dialtone CLI & Mesh Runtime (`metal` First)",
      "",
      "Dialtone is a single-binary Rust daemon (`iroh 1.5` QUIC + Relay, Ed25519 + Argon2id v2 keys, BLAKE3 streaming blobs) listening locally on `http://127.0.0.1:8788`. Across enrolled peers, Dialtone replaces SSH, SCP, tmux, Tailscale, and OS package managers:",
      "",
      "```sh",
      `# Install Dialtone CLI from dialtone.earth`,
      `curl -fsSL ${base}/install.sh | sh`,
      "",
      "# Check mesh health & live peer beats",
      "dialtone status",
      "dialtone probe",
      "",
      "# Streaming remote command execution (< 1s TTFB)",
      "dialtone exec --node <peer> --bash -- 'hostname && uname -a'",
      "",
      "# Persistent PTY shell sessions across peers",
      "dialtone shell new work --node <peer> --shell bash",
      "dialtone shell send work --node <peer> -- 'git status'",
      "",
      "# BLAKE3-verified file transfers & TCP/UDP port tunneling",
      "dialtone blob share ./artifact.tar.gz",
      "dialtone blob pull 'iroh-blobs://ticket/...' --out ./artifact.tar.gz",
      "dialtone link export dev --tcp 127.0.0.1:5174",
      "dialtone link import <peer>/dev --tcp 127.0.0.1:15174",
      "```",
    ].join("\n"),

    logs: [
      "## Aligned Stdout Log Format & Centralized Lazy Logs",
      "",
      "### 1. Core Stdout Format (`dialtone::logfmt`)",
      "Every core log line uses space-delimited, column-aligned fields verified by `streaming_format_verifier.rs`:",
      "",
      "```text",
      "<RFC3339_TIMESTAMP_WITH_OFFSET> <LEVEL> <file_path>:<parent_fn>:<line> <message>",
      "2026-12-13T18:38:31Z INFO src/exec.rs:run_local_sync:487 streaming chunk sent",
      "```",
      "",
      "### 2. Three-Sink Plugin Event Logging (`eventlog.go`)",
      "Every Dialtone plugin writes structured `install | error | event | auth | plugin | video | system` records to:",
      "1. Local JSONL ring (`~/.dialtone/logs/<plugin>.jsonl`)",
      "2. Local daemon channel log (`POST http://127.0.0.1:8788/api/channel/log`)",
      `3. Centralized \`dialtone.earth\` logs (\`POST ${base}/api/channels/<channel>/logs\`) with automatic secret redaction.`,
      "",
      "### 3. Lazy-Loaded Query, Filter & Sort API",
      "Web (`/<channel>/logs`), the Dialtone iOS Logs panel, CLI plugins, and the `query_logs` MCP tool all share the same paginated endpoint:",
      "",
      "```sh",
      `GET ${base}/api/channels/<channel>/logs?limit=30&cursor=0&host=&plugin=&user=&level=&kind=&q=&sort=ts_desc&include_facets=1`,
      "```",
    ].join("\n"),

    plugins: [
      "## Dialtone Plugin Ecosystem & Canonical Code Registry",
      "",
      "All operational tooling is packaged as verified `blob-binary` plugins authorized per channel via signed Ed25519 manifests (`dialtone channel manifest allow <plugin>`) and audited with `dialtone template check` (8/8 checks: stdlib-only Go/Rust wrapper, Mode A repo tests, Mode B hermetic `dialtone.plugin.test.v1` self-test, 100% `dialtone.earth`-native installers):",
      "",
      "| Plugin | Purpose |",
      "| --- | --- |",
      "| `dialtone-template` | Plugin scaffolding (`dialtone template new`) and 8-check compliance auditor (`dialtone template check`) |",
      "| `dialtone-shell` | Built-in persistent PTY session protocol across Windows, macOS, and Linux peers |",
      "| `dialtone-logs` | Cross-fleet agent & OS log discovery, streaming, and redacted capture (`dialtone logs`) |",
      "| `dialtone-loop` | Repeatable sectioned test & coordination loop runner |",
      "| `dialtone-browser` | Isolated, low-memory CDP browser (headless + chromeless fullscreen, zero personal Chrome access) |",
      "| `dialtone-assembler` | White-labeled Cloudflare site builds (0 cross-site leaks) + Unreal Engine 5.8 exporter & test loops |",
      "| `dialtone-autoscreen` | Screen capture, macOS popup/keychain diagnostics, and physical iOS/Xcode automation over `metal` |",
      "| `dialtone-video` | Adaptive P0 teleop + Cloudflare fallback video routing over Iroh |",
      "| `dialtone-robot-chat` | Symmetrical Web & iOS robot control + chat plugin with automatic camera access |",
      "",
      "### Canonical Code Bundles (Cloudflare R2)",
      "Cloudflare R2 on `dialtone.earth` is the canonical Git bundle & binary release host (with GitHub mirrors kept as backup):",
      "",
      "```sh",
      `curl -fsSL -H "Authorization: Bearer $TOK" "${base}/api/code/<repo>/bundle?branch=main" -o /tmp/<repo>.bundle`,
      "git clone /tmp/<repo>.bundle ./<repo>",
      "```",
    ].join("\n"),

    assembler: [
      "## Assembler-First Multi-Target UI (Cloudflare Web + Unreal Engine)",
      "",
      "All web and device UIs converge on **`assembler`** as the single source of truth:",
      "- **White-Labeled Cloudflare Websites:** `amr.tools`, `buildrobots.us`, `dialtone.earth`, `loopclimber.com`, and `deployrobotic.com` share one UI/style engine with strict build-time slide allowlists (`verify-isolation` enforces 0 cross-site leaks).",
      "- **Declarative, App-Store-Safe Slide IR:** Slides describe parametric geometry primitives (`box`, `cylinder`, `ring`, `sphere`, `cone`, `torus`), transforms, animation stages, DAG topology, and panel layouts as pure data — never downloaded executable code (compliant with Apple App Store Guideline 2.5.2).",
      "- **Unreal Engine 5.8 Targets:** `dialtone assembler unreal export|loop` converts isolated Assembler UI & declarative slides to Unreal Engine 5.8 modules for **Meta Quest** (passthrough floor projection), **Steam Deck** (Vulkan Linux handheld HUD), and **iOS** (Metal touch panels).",
      "- **Fast Verification Loops:** Every site and device deployment is validated via chromeless fullscreen `dialtone browser loop` runs and Unreal build/deploy loops reporting aligned logs straight to `dialtone.earth`.",
    ].join("\n"),

    auth: [
      "## Auth, RBAC, 1-Tap Approvals & Vault Security",
      "",
      "- **Role Hierarchy:** Site superuser (`timcash@gmail.com`) manages channels, channel admins, global plugins, canonical repos, and encrypted vault keys. Channel admins manage members, channel plugin versions, and delegated agent grants strictly within their channel (attenuated delegation prevents privilege escalation).",
      "- **1-Tap Approval Flow:** New nodes and LLM agents request scoped access (`POST /api/agent/request` or `/join`), triggering Email + iOS APNs notifications with exact requested scopes and TTL. Approving issues an expiring, rotatable, revocable `dtagent_...` token or `AUTHBOX1`-sealed lease.",
      "- **Secret Hygiene:** All bearer tokens, keys, and invite tokens are redacted automatically in logs (`sanitizeLogText`). MCP tools never return raw secret values.",
    ].join("\n"),
  };

  if (cleanTopic !== "overview" && sections[cleanTopic]) {
    return [
      `# dialtone.earth Documentation — ${cleanTopic.toUpperCase()}`,
      "",
      `> Canonical URL: ${base}/readme | Raw Markdown: ${base}/readme.md | LLM Index: ${base}/llms.txt | MCP: ${base}/mcp`,
      "",
      sections[cleanTopic],
      "",
    ].join("\n");
  }

  return [
    "# dialtone.earth — Dialtone Control Plane, Plugin Mesh & MCP Guide",
    "",
    `> Updated: ${DOCS_VERSION} · Canonical: \`${base}/readme\` · Raw: \`${base}/readme.md\` · LLM Index: \`${base}/llms.txt\` · MCP: \`${base}/mcp\` (RBAC access-controlled)`,
    "",
    "**dialtone.earth** is the Cloudflare-hosted control plane, canonical Git/release registry, RBAC authority, and symmetrical Web + iOS + CLI + MCP interface for **Dialtone** peer-to-peer Iroh QUIC meshes.",
    "",
    "---",
    "",
    sections.mcp,
    "",
    "---",
    "",
    sections.loop,
    "",
    "---",
    "",
    sections.cli,
    "",
    "---",
    "",
    sections.logs,
    "",
    "---",
    "",
    sections.plugins,
    "",
    "---",
    "",
    sections.assembler,
    "",
    "---",
    "",
    sections.auth,
    "",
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

function renderInlineMarkdown(line: string): string {
  // Split on inline code spans first so code content stays literal.
  const parts = line.split(/(`[^`]+`)/g);
  return parts
    .map((part) => {
      if (part.startsWith("`") && part.endsWith("`") && part.length >= 2) {
        return `<code>${escapeHtml(part.slice(1, -1))}</code>`;
      }
      let out = escapeHtml(part);
      out = out.replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+|\/[^\s)]*)\)/g, '<a href="$2">$1</a>');
      out = out.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
      return out;
    })
    .join("");
}

function renderMarkdownToHtml(markdown: string): string {
  const lines = markdown.replace(/\r\n/g, "\n").split("\n");
  const blocks: string[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];

    if (line.trim() === "") {
      i++;
      continue;
    }

    // Fenced code block
    if (line.startsWith("```")) {
      const lang = escapeHtml(line.slice(3).trim());
      i++;
      const codeLines: string[] = [];
      while (i < lines.length && !lines[i].startsWith("```")) {
        codeLines.push(lines[i]);
        i++;
      }
      if (i < lines.length) i++;
      blocks.push(
        `<pre><code${lang ? ` class="lang-${lang}"` : ""}>${escapeHtml(codeLines.join("\n"))}</code></pre>`,
      );
      continue;
    }

    // Horizontal rule
    if (/^-{3,}$/.test(line.trim())) {
      blocks.push("<hr>");
      i++;
      continue;
    }

    // Headings
    const heading = line.match(/^(#{1,3})\s+(.+)$/);
    if (heading) {
      const level = heading[1].length;
      blocks.push(`<h${level}>${renderInlineMarkdown(heading[2])}</h${level}>`);
      i++;
      continue;
    }

    // Blockquote
    if (line.startsWith("> ")) {
      const quoteLines: string[] = [];
      while (i < lines.length && lines[i].startsWith("> ")) {
        quoteLines.push(renderInlineMarkdown(lines[i].slice(2)));
        i++;
      }
      blocks.push(`<blockquote>${quoteLines.join("<br>")}</blockquote>`);
      continue;
    }

    // Markdown pipe table
    if (line.includes("|") && i + 1 < lines.length && /^\s*\|?[\s:-]+\|[\s|:-]*$/.test(lines[i + 1])) {
      const parseCells = (row: string) =>
        row
          .trim()
          .replace(/^\|/, "")
          .replace(/\|$/, "")
          .split("|")
          .map((c) => renderInlineMarkdown(c.trim()));
      const headers = parseCells(line);
      i += 2;
      const bodyRows: string[][] = [];
      while (i < lines.length && lines[i].includes("|") && lines[i].trim() !== "") {
        bodyRows.push(parseCells(lines[i]));
        i++;
      }
      const thead = `<thead><tr>${headers.map((h) => `<th>${h}</th>`).join("")}</tr></thead>`;
      const tbody = `<tbody>${bodyRows.map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join("")}</tr>`).join("")}</tbody>`;
      blocks.push(`<div class="tbl-wrap"><table>${thead}${tbody}</table></div>`);
      continue;
    }

    // Unordered list
    if (/^[-*]\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^[-*]\s+/.test(lines[i])) {
        items.push(`<li>${renderInlineMarkdown(lines[i].replace(/^[-*]\s+/, ""))}</li>`);
        i++;
      }
      blocks.push(`<ul>${items.join("")}</ul>`);
      continue;
    }

    // Ordered list
    if (/^\d+\.\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\d+\.\s+/.test(lines[i])) {
        items.push(`<li>${renderInlineMarkdown(lines[i].replace(/^\d+\.\s+/, ""))}</li>`);
        i++;
      }
      blocks.push(`<ol>${items.join("")}</ol>`);
      continue;
    }

    // Paragraph
    const para: string[] = [];
    while (
      i < lines.length &&
      lines[i].trim() !== "" &&
      !lines[i].startsWith("#") &&
      !lines[i].startsWith("```") &&
      !lines[i].startsWith("> ") &&
      !/^[-*]\s+/.test(lines[i]) &&
      !/^\d+\.\s+/.test(lines[i]) &&
      !/^-{3,}$/.test(lines[i].trim())
    ) {
      para.push(renderInlineMarkdown(lines[i]));
      i++;
    }
    blocks.push(`<p>${para.join(" ")}</p>`);
  }

  return blocks.join("\n");
}

function renderReadmeHtmlPage(origin: string, markdown: string): string {
  const bodyHtml = renderMarkdownToHtml(markdown);
  const hostLabel = origin.replace(/^https?:\/\//, "");
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>dialtone.earth/readme — Dialtone Control Plane &amp; MCP Guide</title>
  <style>
    :root { color-scheme: dark; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif; color: #e2e8f0; background: #070b12; line-height: 1.64; }
    .topbar { position: sticky; top: 0; z-index: 10; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; padding: 12px 24px; background: rgba(7,11,18,0.92); border-bottom: 1px solid #1e293b; backdrop-filter: blur(8px); font-family: "JetBrains Mono", "SF Mono", Menlo, monospace; font-size: 12px; }
    .topbar .brand { font-weight: 800; letter-spacing: 0.06em; color: #38bdf8; text-decoration: none; }
    .topbar .links { display: flex; flex-wrap: wrap; gap: 8px; }
    .topbar .pill { padding: 6px 11px; border: 1px solid #334155; border-radius: 6px; color: #e2e8f0; text-decoration: none; font-weight: 700; background: #0f172a; }
    .topbar .pill:hover { border-color: #38bdf8; color: #38bdf8; }
    .topbar .pill.primary { background: #0284c7; border-color: #0284c7; color: #ffffff; }
    main { max-width: 960px; margin: 28px auto 72px; padding: 32px 36px; background: #0d1422; border: 1px solid #1e293b; border-radius: 12px; box-shadow: 0 12px 36px rgba(0,0,0,0.45); }
    h1 { margin-top: 0; font-size: 28px; letter-spacing: -0.02em; color: #f8fafc; }
    h2 { margin-top: 34px; padding-bottom: 6px; border-bottom: 1px solid #1e293b; font-size: 20px; color: #f1f5f9; }
    h3 { margin-top: 22px; font-size: 15px; color: #38bdf8; font-family: "JetBrains Mono", "SF Mono", Menlo, monospace; }
    blockquote { margin: 14px 0; padding: 12px 16px; border-left: 4px solid #38bdf8; background: rgba(56,189,248,0.08); color: #bae6fd; border-radius: 0 6px 6px 0; }
    code { font-family: "JetBrains Mono", "SF Mono", Menlo, monospace; font-size: 0.88em; background: #1e293b; padding: 2px 6px; border-radius: 4px; color: #7dd3fc; }
    pre { overflow-x: auto; padding: 14px 16px; background: #04070d; color: #e2e8f0; border: 1px solid #1e293b; border-radius: 8px; font-size: 12.5px; line-height: 1.5; }
    pre code { background: transparent; color: inherit; padding: 0; }
    a { color: #38bdf8; text-decoration: none; font-weight: 600; }
    a:hover { text-decoration: underline; }
    ul, ol { padding-left: 22px; }
    li { margin: 5px 0; }
    hr { border: 0; border-top: 1px solid #1e293b; margin: 26px 0; }
    .tbl-wrap { overflow-x: auto; margin: 14px 0 22px; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 9px 11px; border-bottom: 1px solid #1e293b; vertical-align: top; }
    th { color: #94a3b8; font-family: "JetBrains Mono", "SF Mono", Menlo, monospace; font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.04em; background: rgba(15,23,42,0.7); }
    @media (max-width: 680px) { main { margin: 12px; padding: 20px 18px; } }
  </style>
</head>
<body>
  <header class="topbar">
    <a class="brand" href="/">${escapeHtml(hostLabel)} / readme</a>
    <nav class="links">
      <a class="pill" href="/llms.txt">llms.txt</a>
      <a class="pill" href="/readme.md">raw readme.md</a>
      <a class="pill" href="/llms-full.txt">llms-full.txt</a>
      <a class="pill" href="/login">Sign In</a>
      <a class="pill primary" href="/">Open Dialtone</a>
    </nav>
  </header>
  <main>${bodyHtml}</main>
</body>
</html>`;
}

function wantsMarkdown(request: Request, url: URL): boolean {
  if (url.searchParams.get("raw") === "1" || url.searchParams.get("format") === "md") {
    return true;
  }
  const accept = (request.headers.get("Accept") || "").toLowerCase();
  if (!accept) return false;
  if (accept.includes("text/markdown") || accept.includes("text/plain")) {
    return !accept.includes("text/html");
  }
  return false;
}

export function handleDocsRoute({
  request,
  securityHeaders,
}: DocsRouteOptions): Response | null {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";

  if (
    path !== "/llms.txt" &&
    path !== "/llms-full.txt" &&
    path !== "/readme" &&
    path !== "/readme.md"
  ) {
    return null;
  }

  if (request.method !== "GET" && request.method !== "HEAD") {
    return new Response(JSON.stringify({ ok: false, error: "Method not allowed" }) + "\n", {
      status: 405,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        Allow: "GET, HEAD",
        ...securityHeaders,
      },
    });
  }

  const origin = cleanOrigin(request);

  if (path === "/llms.txt") {
    const text = buildLlmsTxt(origin);
    return new Response(request.method === "HEAD" ? null : text, {
      status: 200,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "public, max-age=300",
        ...securityHeaders,
      },
    });
  }

  if (path === "/llms-full.txt") {
    const text = buildReadmeMarkdown(origin, "overview");
    return new Response(request.method === "HEAD" ? null : text, {
      status: 200,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "public, max-age=300",
        ...securityHeaders,
      },
    });
  }

  const topic = url.searchParams.get("topic") || "overview";
  const markdown = buildReadmeMarkdown(origin, topic);

  if (path === "/readme.md" || wantsMarkdown(request, url)) {
    return new Response(request.method === "HEAD" ? null : markdown, {
      status: 200,
      headers: {
        "Content-Type": "text/markdown; charset=utf-8",
        "Cache-Control": "public, max-age=300",
        Vary: "Accept",
        ...securityHeaders,
      },
    });
  }

  const html = renderReadmeHtmlPage(origin, markdown);
  return new Response(request.method === "HEAD" ? null : html, {
    status: 200,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "public, max-age=300",
      Vary: "Accept",
      ...securityHeaders,
    },
  });
}
