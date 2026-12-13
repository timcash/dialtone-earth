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
    "## Access Control for `/mcp`",
    `- Endpoint: \`${base}/mcp\` (HTTP POST JSON-RPC 2.0, MCP protocol \`2025-03-26\`).`,
    "- Strictly access-controlled: unauthenticated requests receive `401 Unauthorized`; authenticated accounts without granted channel, repo, or agent access receive `403 Forbidden`.",
    "- Supported credentials: `Authorization: Bearer <dtcli_... | dtagent_...>` or signed `dialtone.earth` session cookie.",
    "- Tools (least-privilege filtered by RBAC): `whoami`, `get_readme`, `list_channels`, `get_channel_mesh`, `list_plugins`, `query_logs`, `emit_log`, `list_repos`, `list_grants_and_sessions` (channel admin/superuser), `list_keys_metadata` (superuser metadata only, never secrets).",
    "",
    "## Canonical Endpoints",
    `- Install Dialtone CLI: \`curl -fsSL ${base}/install.sh | sh\` (Windows: \`irm ${base}/install.ps1 | iex\`)`,
    `- Canonical Git bundles (RBAC): \`GET ${base}/api/code/<repo>/bundle?branch=main\` & \`PUT ${base}/api/code/<repo>/push\``,
    `- Centralized lazy logs (RBAC): \`GET/POST ${base}/api/channels/<channel>/logs\``,
    `- Scoped agent auth (RBAC): \`${base}/api/agent/*\``,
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
      "`dialtone.earth` hosts a native **Model Context Protocol (MCP)** Streamable HTTP server (`JSON-RPC 2.0`, protocol `2025-03-26`) so authorized engineers and LLMs can inspect channels, query or emit coordination logs, inspect plugins/mesh snapshots, and verify canonical repos from any MCP client — including unattended scheduled cloud turns.",
      "",
      "### Strict Access Control Policy",
      "- **No anonymous MCP access:** Every request to `/mcp` is verified through `resolveUnifiedActor` + `dialtone.earth` RBAC before any MCP method (`initialize`, `tools/list`, `tools/call`, `resources/*`) executes.",
      "- **401 Unauthorized:** Missing, expired, revoked, or invalid credentials.",
      "- **403 Forbidden:** Authenticated account that has **not** been explicitly granted channel access, repo access, or an active approved agent scope by the site superuser or a delegated channel admin.",
      "- **Least-privilege tool & data scoping:** Every tool filters channels, logs, repos, grants, and plugins to the exact permissions held by the caller. Secret values are **never** returned over MCP.",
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
      "### MCP Tools & RBAC Requirements",
      "| Tool | Access Required | Purpose |",
      "| --- | --- | --- |",
      "| `whoami` | Any granted user/agent | Return verified principal, role, visible channels, and effective scopes |",
      "| `get_readme` | Any granted user/agent | Retrieve canonical docs by topic (`overview`, `mcp`, `cli`, `logs`, `plugins`, `assembler`, `auth`) |",
      "| `list_channels` | Any granted user/agent | List only channels visible to the caller (member lists shown to channel admins/superuser) |",
      "| `get_channel_mesh` | Channel visibility | Read latest redacted mesh snapshot (peers, beats, probe health) for an authorized channel |",
      "| `list_plugins` | Any granted user/agent | List channel-authorized plugin versions and hosted plugin catalog records |",
      "| `query_logs` | Channel visibility | Lazy-paginated query over centralized channel logs (`host`, `plugin`, `user`, `level`, `kind`, `q`, `sort`, `limit`, `cursor`) |",
      "| `emit_log` | Channel `admin`/`editor` or approved agent | Emit structured aligned coordination/event logs stamped with verified caller principal |",
      "| `list_repos` | Repo `read`/`write` or superuser | List canonical R2 code repositories the caller is authorized to read/push |",
      "| `list_grants_and_sessions` | Channel admin or superuser | Audit active grants, agent sessions, and revocations for administered channels (zero secrets) |",
      "| `list_keys_metadata` | Superuser only | Inspect non-secret signing key and vault service metadata (never secret bytes) |",
      "",
      "### MCP Resources",
      "- `dialtone://readme` — Full canonical `/readme` engineering guide",
      "- `dialtone://llms.txt` — Compact `/llms.txt` directory",
      "- `dialtone://channels/<channel>/logs` — Latest 25 centralized logs for any channel visible to the caller",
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
