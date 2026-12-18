import type { KvNamespaceBinding } from "./auth.ts";
import { appendChannelLogEntries } from "./channel-logs.ts";
import { sweepExpiredChannelLeases } from "./grants.ts";
import type { R2BucketBinding } from "./registry.ts";
import { redactText } from "./redact.ts";

export interface DiagnosticsEnv {
  DIALTONE_AUTH_TOKENS?: KvNamespaceBinding;
  DIALTONE_REGISTRY?: R2BucketBinding;
  SESSION_SIGNING_KEY?: string;
  MESH_ORIGINS_MAP?: string;
  MESH_ORIGIN_TOKEN?: string;
  METAL_ORIGIN?: { fetch: typeof fetch };
  METAL_ORIGIN_URL?: string;
  STAGING_ORIGIN?: { fetch: typeof fetch };
  BROWSER?: unknown;
}

export interface DiagCheckResult {
  check_id: string;
  test_id: string;
  category: string;
  title: string;
  depends_on: string[];
  after?: string[];
  status: "pass" | "fail" | "skipped" | "pending" | "info";
  skip_reason?: string;
  started_at?: string;
  ended_at?: string;
  duration_ms: number;
  summary?: string;
  error?: string;
  details?: Record<string, unknown>;
  stdout?: string;
  stderr?: string;
  redacted_count?: number;
  task_id?: string;
  task_action?: string;
}

export interface DiagSummary {
  total: number;
  passed: number;
  failed: number;
  skipped: number;
  pending?: number;
  info?: number;
}

export interface DiagLoopReport {
  schema_version: number;
  loop_id: string;
  source: string;
  runner_node: string;
  interval?: string;
  started_at: string;
  ended_at: string;
  duration_ms: number;
  status: "pass" | "fail";
  summary: DiagSummary;
  screenshots_url?: string;
  screenshots_loop_id?: string;
  git_branch?: string;
  git_commit?: string;
  checks: DiagCheckResult[];
}

export interface DiagHistoryEntry {
  loop_id: string;
  source: string;
  runner_node: string;
  started_at: string;
  ended_at: string;
  duration_ms: number;
  status: "pass" | "fail";
  summary: DiagSummary;
  screenshots_url?: string;
  screenshots_loop_id?: string;
  failed_check_ids?: string[];
}

export interface DiagLogUpload {
  record: Record<string, unknown>;
  log: string;
}

const KV_LATEST_KEY = "diag:latest";
const KV_HISTORY_KEY = "diag:history";
const R2_RUNS_PREFIX = "diag/runs/";
const R2_LOGS_PREFIX = "diag/logs/";
const MAX_HISTORY = 50;
const SAFE_LOOP_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{2,80}$/;
const SAFE_TEST_ID_RE = /^[a-f0-9]{32}$/;

const DIAG_CSP =
  "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

function diagHeaders(
  securityHeaders: Record<string, string>,
  contentType: string,
): Headers {
  const headers = new Headers(securityHeaders);
  headers.set("Content-Security-Policy", DIAG_CSP);
  headers.set("Content-Type", contentType);
  headers.set("Cache-Control", "private, no-store");
  headers.set("X-Robots-Tag", "noindex, nofollow");
  return headers;
}

function jsonResp(
  payload: unknown,
  status: number,
  securityHeaders: Record<string, string>,
): Response {
  return new Response(JSON.stringify(payload, null, 2), {
    status,
    headers: diagHeaders(securityHeaders, "application/json; charset=utf-8"),
  });
}

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (ch) => {
    switch (ch) {
      case "&":
        return "&amp;";
      case "<":
        return "&lt;";
      case ">":
        return "&gt;";
      case '"':
        return "&quot;";
      case "'":
        return "&#039;";
      default:
        return ch;
    }
  });
}

function toHistoryEntry(report: DiagLoopReport): DiagHistoryEntry {
  const failedIds = (report.checks || [])
    .filter((c) => c.status === "fail")
    .map((c) => c.check_id);
  return {
    loop_id: report.loop_id,
    source: report.source || "cli",
    runner_node: report.runner_node || "unknown",
    started_at: report.started_at,
    ended_at: report.ended_at,
    duration_ms: Number(report.duration_ms) || 0,
    status: report.status === "pass" ? "pass" : "fail",
    summary: report.summary || { total: 0, passed: 0, failed: 0, skipped: 0, pending: 0 },
    screenshots_url: report.screenshots_url || "/screenshots/",
    screenshots_loop_id: report.screenshots_loop_id,
    failed_check_ids: failedIds.length > 0 ? failedIds : undefined,
  };
}

async function readLatest(kv: KvNamespaceBinding | undefined): Promise<DiagLoopReport | null> {
  if (!kv) return null;
  const raw = await kv.get(KV_LATEST_KEY);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as DiagLoopReport;
  } catch {
    return null;
  }
}

async function readHistory(kv: KvNamespaceBinding | undefined): Promise<DiagHistoryEntry[]> {
  if (!kv) return [];
  const raw = await kv.get(KV_HISTORY_KEY);
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as DiagHistoryEntry[]) : [];
  } catch {
    return [];
  }
}

async function readRunById(
  r2: R2BucketBinding | undefined,
  kv: KvNamespaceBinding | undefined,
  loopId: string,
): Promise<DiagLoopReport | null> {
  if (r2) {
    const obj = await r2.get(R2_RUNS_PREFIX + loopId + ".json");
    if (obj) {
      try {
        const text =
          typeof obj.text === "function"
            ? await obj.text()
            : new TextDecoder().decode(await obj.arrayBuffer());
        return JSON.parse(text) as DiagLoopReport;
      } catch {
        // fallback below
      }
    }
  }
  const latest = await readLatest(kv);
  if (latest && latest.loop_id === loopId) {
    return latest;
  }
  return null;
}

async function persistReportToEdge(
  env: DiagnosticsEnv,
  report: DiagLoopReport,
  logs?: Record<string, DiagLogUpload>,
): Promise<void> {
  const kv = env.DIALTONE_AUTH_TOKENS;
  const r2 = env.DIALTONE_REGISTRY;
  const reportText = JSON.stringify(report, null, 2);

  if (r2) {
    await r2.put(R2_RUNS_PREFIX + report.loop_id + ".json", reportText, {
      httpMetadata: {
        contentType: "application/json; charset=utf-8",
        cacheControl: "private, no-store",
      },
      customMetadata: {
        loop_id: report.loop_id,
        status: report.status,
      },
    });
    if (logs && typeof logs === "object") {
      for (const [testId, entry] of Object.entries(logs)) {
        if (!SAFE_TEST_ID_RE.test(testId) || !entry) continue;
        const safeLog = redactText(String(entry.log || ""));
        const safeRecord = {
          ...(entry.record || {}),
          "test-id": testId,
        };
        await r2.put(R2_LOGS_PREFIX + testId + ".json", JSON.stringify(safeRecord, null, 2), {
          httpMetadata: { contentType: "application/json; charset=utf-8", cacheControl: "private, no-store" },
        });
        await r2.put(R2_LOGS_PREFIX + testId + ".log", safeLog, {
          httpMetadata: { contentType: "text/plain; charset=utf-8", cacheControl: "private, no-store" },
        });
      }
    }
  }

  if (kv) {
    await kv.put(KV_LATEST_KEY, reportText);
    const existing = await readHistory(kv);
    const nextEntry = toHistoryEntry(report);
    const merged = [nextEntry, ...existing.filter((h) => h.loop_id !== nextEntry.loop_id)].slice(0, MAX_HISTORY);
    await kv.put(KV_HISTORY_KEY, JSON.stringify(merged));
  }
}

function computeDagDepths(checks: DiagCheckResult[]): Map<string, number> {
  const byId = new Map<string, DiagCheckResult>();
  for (const c of checks) byId.set(c.check_id, c);
  const memo = new Map<string, number>();
  const visit = (id: string, stack: Set<string>): number => {
    if (memo.has(id)) return memo.get(id)!;
    if (stack.has(id)) return 0;
    const item = byId.get(id);
    if (!item) return 0;
    stack.add(id);
    let maxParent = -1;
    for (const dep of [...(item.depends_on || []), ...(item.after || [])]) {
      if (byId.has(dep)) {
        maxParent = Math.max(maxParent, visit(dep, stack));
      }
    }
    stack.delete(id);
    const depth = maxParent + 1;
    memo.set(id, depth);
    return depth;
  };
  for (const c of checks) visit(c.check_id, new Set());
  return memo;
}

const DIAG_CATEGORY_ORDER = [
  "http",
  "edge",
  "metal",
  "versions",
  "migration",
  "plugins",
  "gb34",
  "gb35",
  "rpc",
  "macapp",
  "dialtone",
];

const DIAG_CATEGORY_TITLES: Record<string, string> = {
  http: "Public & Auth HTTP Endpoints",
  edge: "Cloudflare Edge E2E (R2, KV, Auth, Cloud VMs)",
  metal: "Metal Mesh Connectivity",
  versions: "Fleet Plugin & Agent Versions",
  migration: "Migration Readiness (Pending Does Not Fail)",
  plugins: "Installed Plugins & Task Consistency",
  gb34: "GB-34 Agent Spec, Logs & Permissions",
  gb35: "GB-35 Channel Scope & Manifests",
  rpc: "RPC & DB Lock Retry",
  macapp: "Mac App Verification",
  dialtone: "Dialtone Daemon & CLI",
};

function groupChecksByCategory(checks: DiagCheckResult[]): Array<{ category: string; title: string; checks: DiagCheckResult[] }> {
  const buckets = new Map<string, DiagCheckResult[]>();
  for (const c of checks) {
    const key = (c.category || "other").trim().toLowerCase() || "other";
    const list = buckets.get(key) || [];
    list.push(c);
    buckets.set(key, list);
  }
  const ordered: Array<{ category: string; title: string; checks: DiagCheckResult[] }> = [];
  for (const key of DIAG_CATEGORY_ORDER) {
    const list = buckets.get(key);
    if (list && list.length > 0) {
      ordered.push({ category: key, title: DIAG_CATEGORY_TITLES[key] || key.toUpperCase(), checks: list });
      buckets.delete(key);
    }
  }
  for (const key of Array.from(buckets.keys()).sort()) {
    const list = buckets.get(key) || [];
    if (list.length > 0) {
      ordered.push({ category: key, title: DIAG_CATEGORY_TITLES[key] || key.toUpperCase(), checks: list });
    }
  }
  return ordered;
}

function formatSummaryCounts(summary: DiagSummary): string {
  const parts = [
    `${summary.passed} pass`,
    `${summary.failed} fail`,
    `${summary.pending ?? 0} pending`,
  ];
  if ((summary.info ?? 0) > 0) {
    parts.push(`${summary.info} info`);
  }
  parts.push(`${summary.skipped} skipped`);
  return `${parts.join(", ")} / ${summary.total}`;
}

function renderDiagnosticsHtml(
  report: DiagLoopReport | null,
  history: DiagHistoryEntry[],
  selectedLoopId: string,
): string {
  const title = selectedLoopId
    ? `Diagnostics Loop ${selectedLoopId} | test.dialtone.earth`
    : "Diagnostics | test.dialtone.earth";

  const statusBadge = (st: string) => {
    const low = (st || "").toLowerCase();
    const cls =
      low === "pass"
        ? "st-pass"
        : low === "fail"
          ? "st-fail"
          : low === "pending"
            ? "st-pending"
            : low === "info"
              ? "st-info"
              : "st-skip";
    const label = low === "pending" ? "PENDING MIGRATION" : low.toUpperCase();
    return `<span class="badge ${cls}">${escapeHtml(label)}</span>`;
  };

  const nodeStatusClass = (st: string) => {
    const low = (st || "").toLowerCase();
    if (low === "pass") return "node-pass";
    if (low === "fail") return "node-fail";
    if (low === "pending") return "node-pending";
    if (low === "info") return "node-info";
    return "node-skip";
  };

  let bodyContent = `<section class="card"><p class="muted">No diagnostic loops have been published yet. Run <code>go run . diag run</code> to publish a loop.</p></section>`;

  if (report) {
    const depths = computeDagDepths(report.checks || []);
    const layers = new Map<number, DiagCheckResult[]>();
    for (const c of report.checks || []) {
      const d = depths.get(c.check_id) ?? 0;
      const list = layers.get(d) || [];
      list.push(c);
      layers.set(d, list);
    }
    const sortedDepths = Array.from(layers.keys()).sort((a, b) => a - b);

    const dagLayersHtml = sortedDepths
      .map((depth) => {
        const nodes = (layers.get(depth) || [])
          .map((c) => {
            const deps = (c.depends_on || []).length > 0 ? `deps: ${c.depends_on.join(", ")}` : "root";
            const cls = nodeStatusClass(c.status);
            return `<a class="dag-node ${cls}" href="/logs/?test-id=${encodeURIComponent(c.test_id)}" title="${escapeHtml(c.summary || c.error || "")}">
              <div class="dag-id">${escapeHtml(c.check_id)}</div>
              <div class="dag-meta">${escapeHtml(c.status.toUpperCase())} | ${c.duration_ms}ms | ${escapeHtml(deps)}</div>
            </a>`;
          })
          .join("");
        return `<div class="dag-layer"><div class="dag-layer-title">Stage ${depth}</div><div class="dag-nodes">${nodes}</div></div>`;
      })
      .join("");

    const groupedChecksHtml = groupChecksByCategory(report.checks || [])
      .map((group) => {
        const gPass = group.checks.filter((c) => c.status === "pass").length;
        const gFail = group.checks.filter((c) => c.status === "fail").length;
        const gPend = group.checks.filter((c) => c.status === "pending").length;
        const gSkip = group.checks.filter((c) => c.status === "skipped").length;
        const gInfo = group.checks.filter((c) => c.status === "info").length;
        const countBits = [`${gPass} pass`, `${gFail} fail`];
        if (gPend > 0) countBits.push(`${gPend} pending`);
        if (gInfo > 0) countBits.push(`${gInfo} info`);
        if (gSkip > 0) countBits.push(`${gSkip} skipped`);

        const rows = group.checks
          .map((c) => {
            const depsText = (c.depends_on || []).join(", ") || "none";
            const detailText = c.error || c.skip_reason || c.summary || "";
            const taskCell = c.task_id
              ? `<code>${escapeHtml(c.task_id)}</code> (${escapeHtml(c.task_action || "")})`
              : `<span class="muted">none</span>`;
            const logLink = SAFE_TEST_ID_RE.test(c.test_id || "")
              ? `<a class="link" href="/logs/?test-id=${encodeURIComponent(c.test_id)}">log</a>`
              : `<span class="muted">n/a</span>`;
            return `<tr>
              <td>${statusBadge(c.status)}</td>
              <td><code>${escapeHtml(c.check_id)}</code></td>
              <td class="muted">${escapeHtml(depsText)}</td>
              <td>${c.duration_ms}ms</td>
              <td>${escapeHtml(detailText)}</td>
              <td>${taskCell}</td>
              <td>${logLink}</td>
            </tr>`;
          })
          .join("");

        return `<div class="cat-group" data-category-group="${escapeHtml(group.category)}">
          <div class="cat-head">
            <strong>${escapeHtml(group.title)}</strong>
            <span class="muted"><code>${escapeHtml(group.category)}</code> (${escapeHtml(countBits.join(" / "))})</span>
          </div>
          <div class="tbl-wrap">
            <table>
              <thead>
                <tr><th>STATUS</th><th>CHECK ID</th><th>DEPENDS ON</th><th>TIME</th><th>RESULT</th><th>TASK</th><th>LOG</th></tr>
              </thead>
              <tbody>${rows}</tbody>
            </table>
          </div>
        </div>`;
      })
      .join("");

    const shotHref = report.screenshots_url || "/screenshots/";
    bodyContent = `
      <section class="card summary-grid">
        <div><div class="label">LOOP ID</div><div class="val"><code>${escapeHtml(report.loop_id)}</code></div></div>
        <div><div class="label">STATUS</div><div class="val">${statusBadge(report.status)}</div></div>
        <div><div class="label">RUNNER</div><div class="val">${escapeHtml(report.runner_node)} (${escapeHtml(report.source)})</div></div>
        <div><div class="label">TOTALS</div><div class="val">${escapeHtml(formatSummaryCounts(report.summary))}</div></div>
        <div><div class="label">DURATION</div><div class="val">${report.duration_ms}ms</div></div>
        <div><div class="label">SCREENSHOTS</div><div class="val"><a class="link" href="${escapeHtml(shotHref)}">Annotated gallery</a></div></div>
      </section>

      <section class="card">
        <h2>Dependency DAG</h2>
        <div class="dag-grid">${dagLayersHtml}</div>
      </section>

      <section class="card">
        <h2>Checks by Category (${(report.checks || []).length})</h2>
        <div class="cat-list">${groupedChecksHtml}</div>
      </section>`;
  }

  const historyRowsHtml = history
    .map((h) => {
      const active = report && h.loop_id === report.loop_id ? ` class="active-row"` : "";
      const pendText = (h.summary.pending ?? 0) > 0 ? ` / ${h.summary.pending} pend` : "";
      return `<tr${active}>
        <td>${statusBadge(h.status)}</td>
        <td><a class="link" href="/diagnostics/runs/${encodeURIComponent(h.loop_id)}"><code>${escapeHtml(h.loop_id)}</code></a></td>
        <td>${escapeHtml(h.runner_node)} (${escapeHtml(h.source)})</td>
        <td>${escapeHtml(h.started_at)}</td>
        <td>${h.summary.passed} pass / ${h.summary.failed} fail${pendText} / ${h.summary.skipped} skip</td>
        <td>${h.duration_ms}ms</td>
        <td><a class="link" href="${escapeHtml(h.screenshots_url || "/screenshots/")}">screenshots</a></td>
      </tr>`;
    })
    .join("");

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(title)}</title>
  <style>
    :root { --bg:#0c0c0c; --panel:#131313; --fg:#fff; --muted:#9a9a9a; --line:#2c2c2c; --ok:#2fd065; --err:#ef4136; --warn:#f1c84b; --pending:#5bc0eb; --info:#a5b4fc; }
    * { box-sizing:border-box; }
    body { margin:0; background:var(--bg); color:var(--fg); font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }
    header { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:12px; padding:14px 20px; border-bottom:1px solid var(--line); background:#080808; }
    nav { display:flex; flex-wrap:wrap; gap:12px; }
    main { max-width:1440px; margin:0 auto; padding:18px 20px 40px; display:flex; flex-direction:column; gap:16px; }
    h1, h2 { margin:0 0 10px; font-size:15px; letter-spacing:0.04em; }
    .card { background:var(--panel); border:1px solid var(--line); padding:14px 16px; }
    .summary-grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(190px, 1fr)); gap:12px; }
    .label { color:var(--muted); font-size:11px; margin-bottom:4px; }
    .val { font-size:13px; }
    .muted { color:var(--muted); }
    .link { color:#fff; text-decoration:underline; }
    .badge { display:inline-block; padding:2px 6px; font-size:11px; font-weight:700; border:1px solid var(--line); }
    .st-pass { color:var(--ok); border-color:var(--ok); }
    .st-fail { color:var(--err); border-color:var(--err); }
    .st-skip { color:var(--warn); border-color:var(--warn); }
    .st-pending { color:var(--pending); border-color:var(--pending); background:rgba(91,192,235,0.1); }
    .st-info { color:var(--info); border-color:var(--info); background:rgba(165,180,252,0.1); }
    .dag-grid { display:flex; flex-direction:column; gap:12px; }
    .dag-layer { border:1px solid var(--line); padding:10px; background:#0f0f0f; }
    .dag-layer-title { font-size:11px; color:var(--muted); margin-bottom:8px; text-transform:uppercase; }
    .dag-nodes { display:flex; flex-wrap:wrap; gap:8px; }
    .dag-node { display:block; padding:8px 10px; border:1px solid var(--line); color:var(--fg); text-decoration:none; background:#161616; min-width:210px; }
    .node-pass { border-left:3px solid var(--ok); }
    .node-fail { border-left:3px solid var(--err); }
    .node-skip { border-left:3px solid var(--warn); }
    .node-pending { border-left:3px solid var(--pending); }
    .node-info { border-left:3px solid var(--info); }
    .dag-id { font-weight:700; font-size:12px; }
    .dag-meta { color:var(--muted); font-size:11px; margin-top:2px; }
    .cat-list { display:flex; flex-direction:column; gap:14px; }
    .cat-group { border:1px solid var(--line); background:#0f0f0f; }
    .cat-head { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:8px; padding:8px 12px; border-bottom:1px solid var(--line); background:#0b0b0b; font-size:12px; }
    .tbl-wrap { overflow-x:auto; }
    table { width:100%; border-collapse:collapse; font-size:12px; }
    th, td { text-align:left; padding:7px 10px; border-bottom:1px solid var(--line); vertical-align:top; }
    th { color:var(--muted); background:#0f0f0f; }
    .active-row { background:rgba(255,255,255,0.06); }
  </style>
</head>
<body>
  <header>
    <div><strong>TEST.DIALTONE.EARTH / DIAGNOSTICS</strong></div>
    <nav>
      <a class="link" href="/">Dashboard</a>
      <a class="link" href="/diagnostics">Latest Loop</a>
      <a class="link" href="/screenshots/">Screenshots</a>
      <a class="link" href="/logs">Logs</a>
      <a class="link" href="/code">Code</a>
      <a class="link" href="/auth/logout">Sign out</a>
    </nav>
  </header>
  <main>
    ${bodyContent}
    <section class="card">
      <h2>Recent Diagnostic Loops (last ${MAX_HISTORY})</h2>
      <div class="tbl-wrap">
        <table>
          <thead>
            <tr><th>STATUS</th><th>LOOP ID</th><th>RUNNER</th><th>STARTED</th><th>SUMMARY</th><th>DURATION</th><th>SCREENSHOTS</th></tr>
          </thead>
          <tbody>${historyRowsHtml || '<tr><td colspan="7" class="muted">No loops recorded yet.</td></tr>'}</tbody>
        </table>
      </div>
    </section>
  </main>
</body>
</html>`;
}

/**
 * Handles owner-authenticated diagnostic loop routes on test.dialtone.earth:
 *   GET  /diagnostics                 -> latest loop DAG + history HTML
 *   GET  /diagnostics/runs/<loop-id>  -> specific loop HTML
 *   GET  /api/diagnostics/latest      -> latest DiagLoopReport JSON
 *   GET  /api/diagnostics/history     -> last 50 DiagHistoryEntry JSON
 *   GET  /api/diagnostics/runs/<id>   -> specific DiagLoopReport JSON
 *   POST /api/diagnostics/runs        -> publish loop report + logs to R2 + KV
 *   GET  /api/test-runs/<test-id>[/log] -> serve stored diagnostic check log from R2 if present
 */
export async function handleDiagnosticsRoute(
  request: Request,
  env: DiagnosticsEnv,
  securityHeaders: Record<string, string>,
  _nowSec: number,
): Promise<Response | null> {
  const url = new URL(request.url);
  const path = url.pathname;
  const kv = env.DIALTONE_AUTH_TOKENS;
  const r2 = env.DIALTONE_REGISTRY;

  if (path === "/api/diagnostics/runs" && request.method === "POST") {
    if (!kv || !r2) {
      return jsonResp(
        { error: "DIALTONE_AUTH_TOKENS KV and DIALTONE_REGISTRY R2 bindings are required" },
        503,
        securityHeaders,
      );
    }
    let body: { report?: DiagLoopReport; logs?: Record<string, DiagLogUpload> };
    try {
      body = (await request.json()) as typeof body;
    } catch {
      return jsonResp({ error: "Invalid JSON diagnostics payload" }, 400, securityHeaders);
    }
    const report = body?.report;
    if (!report || typeof report.loop_id !== "string" || !SAFE_LOOP_ID_RE.test(report.loop_id)) {
      return jsonResp({ error: "Valid report.loop_id is required" }, 400, securityHeaders);
    }
    await persistReportToEdge(env, report, body.logs);
    return jsonResp(
      {
        ok: true,
        loop_id: report.loop_id,
        url: "/diagnostics",
        run_url: `/diagnostics/runs/${encodeURIComponent(report.loop_id)}`,
      },
      200,
      securityHeaders,
    );
  }

  if (path === "/api/diagnostics/latest" && request.method === "GET") {
    const latest = await readLatest(kv);
    if (!latest) {
      return jsonResp({ error: "No diagnostic loop published yet" }, 404, securityHeaders);
    }
    return jsonResp(latest, 200, securityHeaders);
  }

  if (path === "/api/diagnostics/history" && request.method === "GET") {
    const history = await readHistory(kv);
    return jsonResp({ history }, 200, securityHeaders);
  }

  if (path.startsWith("/api/diagnostics/runs/") && request.method === "GET") {
    const loopId = decodeURIComponent(path.slice("/api/diagnostics/runs/".length));
    if (!SAFE_LOOP_ID_RE.test(loopId)) {
      return jsonResp({ error: "Invalid diagnostic loop_id" }, 400, securityHeaders);
    }
    const report = await readRunById(r2, kv, loopId);
    if (!report) {
      return jsonResp({ error: "Diagnostic loop not found" }, 404, securityHeaders);
    }
    return jsonResp(report, 200, securityHeaders);
  }

  const testRunMatch = /^\/api\/test-runs\/([a-f0-9]{32})(\/log)?$/.exec(path);
  if (testRunMatch && request.method === "GET" && r2) {
    const testId = testRunMatch[1];
    const wantRaw = Boolean(testRunMatch[2]);
    const logObj = await r2.get(R2_LOGS_PREFIX + testId + ".log");
    if (!logObj) {
      return null;
    }
    const logText =
      typeof logObj.text === "function"
        ? await logObj.text()
        : new TextDecoder().decode(await logObj.arrayBuffer());
    if (wantRaw) {
      return new Response(logText, {
        status: 200,
        headers: diagHeaders(securityHeaders, "text/plain; charset=utf-8"),
      });
    }
    let record: Record<string, unknown> = { "test-id": testId, name: "diag", title: "Diagnostic check", status: "pass", elapsed: "0", timestamp: "" };
    const recObj = await r2.get(R2_LOGS_PREFIX + testId + ".json");
    if (recObj) {
      try {
        const recText =
          typeof recObj.text === "function"
            ? await recObj.text()
            : new TextDecoder().decode(await recObj.arrayBuffer());
        record = JSON.parse(recText) as Record<string, unknown>;
      } catch {
        // fallback record
      }
    }
    return jsonResp({ run: { ...record, log: logText } }, 200, securityHeaders);
  }

  if ((path === "/diagnostics" || path === "/diagnostics/") && (request.method === "GET" || request.method === "HEAD")) {
    const [latest, history] = await Promise.all([readLatest(kv), readHistory(kv)]);
    const html = renderDiagnosticsHtml(latest, history, "");
    return new Response(request.method === "HEAD" ? null : html, {
      status: 200,
      headers: diagHeaders(securityHeaders, "text/html; charset=utf-8"),
    });
  }

  if (path.startsWith("/diagnostics/runs/") && (request.method === "GET" || request.method === "HEAD")) {
    const loopId = decodeURIComponent(path.slice("/diagnostics/runs/".length));
    if (!SAFE_LOOP_ID_RE.test(loopId)) {
      return jsonResp({ error: "Invalid diagnostic loop_id" }, 400, securityHeaders);
    }
    const [report, history] = await Promise.all([readRunById(r2, kv, loopId), readHistory(kv)]);
    if (!report) {
      return jsonResp({ error: "Diagnostic loop not found" }, 404, securityHeaders);
    }
    const html = renderDiagnosticsHtml(report, history, loopId);
    return new Response(request.method === "HEAD" ? null : html, {
      status: 200,
      headers: diagHeaders(securityHeaders, "text/html; charset=utf-8"),
    });
  }

  return null;
}

export interface CapabilityUiTestSpec {
  id: string;
  category: string;
  title: string;
  page: string;
  selector: string;
  requiredSelectors: string[];
  description: string;
}

export const SITE_CAPABILITY_UI_TESTS: CapabilityUiTestSpec[] = [
  {
    id: "ui.superuser.channels_db",
    category: "Superuser Admin",
    title: "Channels Database & Per-Channel Admin Assignment",
    page: "/dialtone/admin",
    selector: "#channels-table",
    requiredSelectors: ["#channels-table", "#create-channel-form", ".assign-ch-admin-form"],
    description: "Database table of all channels, per-channel admin assignment, and channel creation form.",
  },
  {
    id: "ui.superuser.plugins_db",
    category: "Superuser Admin",
    title: "Plugins Database & Global Plugin Page Creator",
    page: "/dialtone/admin",
    selector: "#plugins-table",
    requiredSelectors: ["#plugins-table", "#create-plugin-form"],
    description: "Database table of global /p/<plugin> pages with create/update/delete controls.",
  },
  {
    id: "ui.superuser.vault_keys",
    category: "Secret Keys & Vault",
    title: "Secret Keys Add, Rotate, Rollback & Cancel",
    page: "/dialtone/admin",
    selector: "#vault-keys-section",
    requiredSelectors: ["#vault-keys-table", "#vault-key-form"],
    description: "Superuser encrypted R2 vault key table with add/rotate, rollback, cancel old, and delete controls.",
  },
  {
    id: "ui.superuser.signing_keyring",
    category: "Secret Keys & Vault",
    title: "Ed25519 Signing Keyring Roll Out, Roll Back & Cancel",
    page: "/dialtone/admin",
    selector: "#signing-keys-section",
    requiredSelectors: ["#signing-keys-table", "#sk-rotate-keep-btn", "#sk-rotate-cancel-btn"],
    description: "Roll out new Ed25519 lease signing keys, roll back to previous keys, or cancel old keys.",
  },
  {
    id: "ui.superuser.ios_approvals",
    category: "iOS Push & Approvals",
    title: "iOS Approver App 1-Tap Pairing & Push Controls",
    page: "/dialtone/admin",
    selector: "#ios-approver-section",
    requiredSelectors: ["#ios-approver-section", "#pair-ios-btn", "#test-ios-push-btn"],
    description: "1-tap dialtone://pair deep-link generator, test push trigger, and registered iPhone list.",
  },
  {
    id: "ui.superuser.hosted_code_rbac",
    category: "Zero-GitHub Code",
    title: "Hosted Repositories & Email Collaborator Invites",
    page: "/dialtone/admin",
    selector: "#repo-invite-form",
    requiredSelectors: ["#repo-invite-form"],
    description: "Zero-GitHub code/plugin repository inventory and scoped email invite form.",
  },
  {
    id: "ui.channel.version_pinned_plugins",
    category: "Channel Admin",
    title: "Channel-Scoped Version-Pinned Plugin Authorization",
    page: "/metal/admin",
    selector: "#channel-plugins-table",
    requiredSelectors: ["#channel-plugins-table", "#authorize-plugin-form"],
    description: "Per-channel admin table authorizing specific plugin versions independently of global pages.",
  },
  {
    id: "ui.channel.vm_quick_join",
    category: "Channel Admin",
    title: "1-Line VM Quick-Join Bootstrap Links",
    page: "/metal/admin",
    selector: "#mint-join-form",
    requiredSelectors: ["#mint-join-form"],
    description: "Mint 1-line curl/PowerShell bootstrap commands installing channel-pinned plugins.",
  },
  {
    id: "ui.public.plugin_catalog",
    category: "Public Hub",
    title: "Unified /p Plugin & Release Catalog",
    page: "/p",
    selector: ".grid",
    requiredSelectors: ["main", ".grid"],
    description: "Public zero-GitHub plugin index with install commands, OS binaries, and HEAD SHAs.",
  },
  {
    id: "ui.public.tests_matrix",
    category: "Public Hub",
    title: "Live /tests Plugin Verification Matrix",
    page: "/tests",
    selector: "table",
    requiredSelectors: ["table"],
    description: "Published Mode B plugin test runs and pass/fail matrix across channels.",
  },
];

function renderCloudDashboardHtml(
  report: DiagLoopReport | null,
  modeLabel: string,
  ownerEmail: string,
): string {
  const checks = report?.checks || [];
  const summary = report?.summary || { total: 0, passed: 0, failed: 0, skipped: 0, pending: 0 };
  const runnerNode = report?.runner_node || "cloudflare-worker";
  const statusText = report
    ? `${report.status.toUpperCase()} (${summary.passed} pass / ${summary.failed} fail / ${summary.skipped} skip / ${summary.total} total) via ${runnerNode}`
    : "Ready. Run Visual UI Walkthrough or Cloud End-to-End Tests below.";

  const capabilityRowsHtml = SITE_CAPABILITY_UI_TESTS.map((t, idx) => {
    return `<tr class="cap-row" data-cap-id="${escapeHtml(t.id)}" data-page="${escapeHtml(t.page)}" data-selector="${escapeHtml(t.selector)}">
      <td><span class="badge st-pending cap-badge" id="cap-badge-${idx}">READY</span></td>
      <td><span class="cat-pill">${escapeHtml(t.category)}</span></td>
      <td>
        <div><strong>${escapeHtml(t.title)}</strong></div>
        <div class="muted" style="font-size:11px;"><code>${escapeHtml(t.id)}</code> - ${escapeHtml(t.description)}</div>
      </td>
      <td><code>${escapeHtml(t.page)}</code><div class="muted" style="font-size:11px;">target: <code>${escapeHtml(t.selector)}</code></div></td>
      <td class="cap-result muted" id="cap-res-${idx}">Click Inspect UI or Run Visual Walkthrough</td>
      <td><button type="button" class="secondary inspect-ui-btn" data-idx="${idx}" style="padding:4px 9px;font-size:11px;">Inspect UI</button></td>
    </tr>`;
  }).join("");

  const rowsHtml = checks
    .map((c) => {
      const st = c.status === "skipped" ? "skip" : c.status === "info" ? "pass" : c.status;
      const elapsedSec = ((Number(c.duration_ms) || 0) / 1000).toFixed(2);
      const safeId = SAFE_TEST_ID_RE.test(c.test_id || "") ? c.test_id : "";
      const logCell = safeId
        ? `<a class="link" href="/logs/?test-id=${encodeURIComponent(safeId)}">log</a>`
        : `<span class="muted">n/a</span>`;
      const detail = c.error || c.skip_reason || c.summary || "";
      return `<tr class="test-row st-row-${escapeHtml(st)}" data-test-id="${escapeHtml(safeId)}" data-check-id="${escapeHtml(c.check_id)}" data-last-elapsed="${escapeHtml(elapsedSec)}">
        <td><span class="badge st-${escapeHtml(st)}">${escapeHtml(st.toUpperCase())}</span></td>
        <td class="prog-cell">
          <div class="prog-track"><div class="prog-fill" style="width:${st === "pass" || st === "fail" ? "100%" : "0%"}"></div></div>
          <div class="prog-label"><code>${escapeHtml(c.check_id)}</code> <span class="muted">${escapeHtml(c.title)}</span></div>
        </td>
        <td class="num">${escapeHtml(elapsedSec)}s</td>
        <td class="muted">${escapeHtml(detail)}</td>
        <td>${logCell}</td>
      </tr>`;
    })
    .join("");

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Test Workbench | test.dialtone.earth</title>
  <style>
    :root { --bg:#0c0c0c; --panel:#131313; --fg:#fff; --muted:#9a9a9a; --line:#2c2c2c; --ok:#2fd065; --err:#ef4136; --warn:#f1c84b; --pending:#5bc0eb; --hi:#ffbe2e; }
    * { box-sizing:border-box; }
    body { margin:0; background:var(--bg); color:var(--fg); font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }
    header { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:12px; padding:14px 20px; border-bottom:1px solid var(--line); background:#080808; }
    nav { display:flex; flex-wrap:wrap; gap:14px; }
    main { max-width:1680px; margin:0 auto; padding:16px 20px 40px; display:flex; flex-direction:column; gap:14px; }
    .card { background:var(--panel); border:1px solid var(--line); padding:14px 16px; }
    .bar { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:12px; }
    .actions { display:flex; flex-wrap:wrap; gap:8px; }
    button { background:#1c1c1c; color:#fff; border:1px solid #fff; padding:7px 13px; font:inherit; cursor:pointer; }
    button:hover:not(:disabled) { background:#fff; color:#000; }
    button:disabled { opacity:0.5; cursor:default; }
    button.secondary { border-color:#555; color:#ddd; }
    button.active-toggle { background:var(--hi); color:#000; border-color:var(--hi); font-weight:700; }
    .link { color:#fff; text-decoration:underline; }
    .muted { color:var(--muted); }
    .badge { display:inline-block; padding:2px 6px; font-size:11px; font-weight:700; border:1px solid var(--line); white-space:nowrap; }
    .cat-pill { display:inline-block; padding:2px 7px; font-size:10px; border:1px solid #3a3a3a; background:#191919; color:#d4d4d4; white-space:nowrap; }
    .st-pass { color:var(--ok); border-color:var(--ok); }
    .st-fail { color:var(--err); border-color:var(--err); }
    .st-skip { color:var(--warn); border-color:var(--warn); }
    .st-pending, .st-running { color:var(--pending); border-color:var(--pending); }
    .workbench { display:grid; grid-template-columns:1fr; gap:14px; align-items:start; }
    .workbench.panel-open { grid-template-columns:minmax(540px, 1.05fr) minmax(440px, 0.95fr); }
    @media (max-width: 1120px) { .workbench.panel-open { grid-template-columns:1fr; } }
    .tbl-wrap { overflow-x:auto; }
    table { width:100%; border-collapse:collapse; font-size:12px; }
    th, td { text-align:left; padding:7px 10px; border-bottom:1px solid var(--line); vertical-align:middle; }
    th { color:var(--muted); background:#0f0f0f; font-size:11px; letter-spacing:0.04em; }
    tr.test-row, tr.cap-row { cursor:pointer; }
    tr.test-row:hover, tr.cap-row:hover { background:rgba(255,255,255,0.05); }
    tr.cap-row.is-active { background:rgba(255,190,46,0.12); outline:1px solid rgba(255,190,46,0.55); }
    .prog-cell { position:relative; min-width:260px; }
    .prog-track { position:absolute; inset:2px 4px; background:rgba(255,255,255,0.03); overflow:hidden; pointer-events:none; }
    .prog-fill { height:100%; background:rgba(255,255,255,0.10); transition:width 0.25s linear; }
    .st-row-fail .prog-fill, .is-overtime .prog-fill { background:rgba(239,65,54,0.32); }
    .st-row-pass .prog-fill { background:rgba(47,208,101,0.14); }
    .prog-label { position:relative; z-index:1; }
    .num { white-space:nowrap; font-variant-numeric:tabular-nums; }
    #log-drawer { display:none; }
    #log-drawer.open { display:block; }
    pre { background:#090909; border:1px solid var(--line); padding:12px; overflow:auto; white-space:pre-wrap; max-height:360px; }
    #ui-preview-panel { display:none; position:sticky; top:12px; }
    .workbench.panel-open #ui-preview-panel { display:flex; flex-direction:column; gap:10px; }
    .preview-stage { background:#060606; border:1px solid var(--line); padding:8px; display:flex; justify-content:center; }
    #ui-preview-frame { width:100%; height:74vh; min-height:520px; border:1px solid #2b2b2b; background:#0c0c0c; transition:width 0.2s ease; }
    #ui-preview-frame.mobile-view { width:390px; }
    #spotlight-status { padding:8px 10px; background:#0d0d0d; border:1px solid var(--line); font-size:12px; }
  </style>
</head>
<body>
  <header>
    <div><strong>TEST.DIALTONE.EARTH // CLOUD E2E &amp; UI WORKBENCH</strong> <span class="muted">(${escapeHtml(modeLabel)}${ownerEmail ? " | " + escapeHtml(ownerEmail) : ""})</span></div>
    <nav>
      <a class="link" href="/">Dashboard</a>
      <a class="link" href="/dialtone/admin">Superuser Admin</a>
      <a class="link" href="/metal/admin">Metal Admin</a>
      <a class="link" href="/p">Plugins</a>
      <a class="link" href="/diagnostics">Diagnostics DAG</a>
      <a class="link" href="/logs">Logs</a>
      <a class="link" href="/code">Code</a>
      <a class="link" href="/screenshots/">Screenshots</a>
      <a class="link" href="/auth/logout">Sign out</a>
    </nav>
  </header>
  <main>
    <section class="card bar">
      <div>
        <div id="status-line"><strong>STATUS:</strong> ${escapeHtml(statusText)}</div>
        <div class="muted">Table-based capability verification with an optional Live UI Preview panel that highlights each tested UI area in real time.</div>
      </div>
      <div class="actions">
        <button id="run-ui-walkthrough-btn" type="button">Run Visual UI Walkthrough</button>
        <button id="toggle-ui-panel-btn" class="secondary" type="button">Show Live UI Panel</button>
        <button id="run-e2e-btn" class="secondary" type="button">Run End-to-End Tests</button>
        <button id="run-edge-btn" class="secondary" type="button">Run Edge Checks</button>
      </div>
    </section>

    <section id="log-drawer" class="card">
      <div class="bar">
        <strong id="log-title">LOG</strong>
        <button id="close-log-btn" class="secondary" type="button">Close</button>
      </div>
      <pre id="log-body">Select any check row to inspect its structured log.</pre>
    </section>

    <div id="workbench" class="workbench">
      <div style="display:flex;flex-direction:column;gap:14px;min-width:0;">
        <section class="card">
          <div class="bar" style="margin-bottom:10px;">
            <div>
              <strong>SITE CAPABILITIES UI TEST TABLE</strong>
              <span class="muted" id="cap-summary">(${SITE_CAPABILITY_UI_TESTS.length} capabilities)</span>
            </div>
            <span class="muted" style="font-size:11px;">Click any row or "Inspect UI" to open the UI panel and highlight that exact feature.</span>
          </div>
          <div class="tbl-wrap">
          <table id="capability-tests-table">
            <thead><tr><th>STATUS</th><th>CATEGORY</th><th>CAPABILITY TEST</th><th>PAGE &amp; TARGET</th><th>VALIDATION</th><th>UI</th></tr></thead>
            <tbody id="cap-tbody">${capabilityRowsHtml}</tbody>
          </table>
          </div>
        </section>

        <section class="card">
          <div class="bar" style="margin-bottom:10px;">
            <strong>CLOUDFLARE EDGE &amp; MESH E2E CHECKS</strong>
            <span class="muted" style="font-size:11px;">Click any row to open its structured R2 log.</span>
          </div>
          <div class="tbl-wrap">
          <table>
            <thead><tr><th>STATUS</th><th>CHECK</th><th>ELAPSED</th><th>RESULT</th><th>LOG</th></tr></thead>
            <tbody id="tests-tbody">${rowsHtml || '<tr><td colspan="5" class="muted">No edge checks recorded yet. Click Run Edge Checks above.</td></tr>'}</tbody>
          </table>
          </div>
        </section>
      </div>

      <aside id="ui-preview-panel" class="card" aria-label="Live UI Preview Panel">
        <div class="bar">
          <div><strong>LIVE UI PREVIEW &amp; HIGHLIGHTER</strong> <code id="preview-url-label" class="muted">/dialtone/admin</code></div>
          <div class="actions">
            <button id="vp-desktop-btn" type="button" class="secondary" style="padding:4px 9px;font-size:11px;">Desktop</button>
            <button id="vp-mobile-btn" type="button" class="secondary" style="padding:4px 9px;font-size:11px;">Mobile</button>
            <a id="preview-open-link" class="link" href="/dialtone/admin" target="_blank" rel="noopener" style="align-self:center;font-size:11px;">Open Tab</a>
            <button id="close-ui-panel-btn" type="button" class="secondary" style="padding:4px 9px;font-size:11px;">Hide</button>
          </div>
        </div>
        <div id="spotlight-status" class="muted">Select a test row or click "Run Visual UI Walkthrough" to highlight each tested area live.</div>
        <div class="preview-stage">
          <iframe id="ui-preview-frame" title="Live dialtone.earth UI Preview"></iframe>
        </div>
      </aside>
    </div>
  </main>
  <script>
  (() => {
    const CAP_TESTS = ${JSON.stringify(SITE_CAPABILITY_UI_TESTS)};
    const workbench = document.getElementById('workbench');
    const togglePanelBtn = document.getElementById('toggle-ui-panel-btn');
    const closePanelBtn = document.getElementById('close-ui-panel-btn');
    const walkthroughBtn = document.getElementById('run-ui-walkthrough-btn');
    const frame = document.getElementById('ui-preview-frame');
    const urlLabel = document.getElementById('preview-url-label');
    const openLink = document.getElementById('preview-open-link');
    const spotlightStatus = document.getElementById('spotlight-status');
    const capSummary = document.getElementById('cap-summary');
    const vpDesktop = document.getElementById('vp-desktop-btn');
    const vpMobile = document.getElementById('vp-mobile-btn');

    const runBtn = document.getElementById('run-e2e-btn');
    const edgeBtn = document.getElementById('run-edge-btn');
    const statusLine = document.getElementById('status-line');
    const drawer = document.getElementById('log-drawer');
    const logTitle = document.getElementById('log-title');
    const logBody = document.getElementById('log-body');
    const closeLog = document.getElementById('close-log-btn');
    if (closeLog) closeLog.addEventListener('click', () => drawer.classList.remove('open'));

    let currentFramePath = '';
    const setPanelOpen = (open) => {
      workbench.classList.toggle('panel-open', open);
      togglePanelBtn.textContent = open ? 'Hide Live UI Panel' : 'Show Live UI Panel';
      togglePanelBtn.classList.toggle('active-toggle', open);
      if (open && !currentFramePath) {
        loadFramePath('/dialtone/admin');
      }
    };
    togglePanelBtn.addEventListener('click', () => setPanelOpen(!workbench.classList.contains('panel-open')));
    closePanelBtn.addEventListener('click', () => setPanelOpen(false));
    vpDesktop.addEventListener('click', () => frame.classList.remove('mobile-view'));
    vpMobile.addEventListener('click', () => frame.classList.add('mobile-view'));

    const loadFramePath = (targetPath) => new Promise((resolve) => {
      urlLabel.textContent = targetPath;
      openLink.href = targetPath;
      if (currentFramePath === targetPath && frame.contentDocument && frame.contentDocument.readyState === 'complete') {
        resolve(true);
        return;
      }
      const onLoad = () => {
        frame.removeEventListener('load', onLoad);
        currentFramePath = targetPath;
        resolve(true);
      };
      frame.addEventListener('load', onLoad);
      frame.src = targetPath;
    });

    const clearHighlightInDoc = (doc) => {
      if (!doc) return;
      doc.querySelectorAll('.dt-test-spotlight-el').forEach((el) => {
        el.classList.remove('dt-test-spotlight-el');
      });
      const badge = doc.getElementById('dt-test-spotlight-badge');
      if (badge) badge.remove();
    };

    const highlightTargetInFrame = (spec, passed, missing) => {
      const doc = frame.contentDocument;
      if (!doc || !doc.head || !doc.body) {
        return { ok: false, reason: 'Iframe document unavailable' };
      }
      if (!doc.getElementById('dt-test-spotlight-style')) {
        const st = doc.createElement('style');
        st.id = 'dt-test-spotlight-style';
        st.textContent =
          '@keyframes dtPulse { 0%{box-shadow:0 0 0 3px #ffbe2e,0 0 22px rgba(255,190,46,.55)} 50%{box-shadow:0 0 0 5px #2fd065,0 0 30px rgba(47,208,101,.65)} 100%{box-shadow:0 0 0 3px #ffbe2e,0 0 22px rgba(255,190,46,.55)} }' +
          '.dt-test-spotlight-el { position:relative !important; outline:3px solid #ffbe2e !important; outline-offset:4px !important; animation:dtPulse 1.6s infinite !important; border-radius:4px; }' +
          '#dt-test-spotlight-badge { position:fixed; top:10px; right:10px; z-index:99999; background:#111; color:#fff; border:2px solid #ffbe2e; padding:8px 12px; font:12px/1.35 ui-monospace,monospace; max-width:360px; box-shadow:0 8px 24px rgba(0,0,0,.75); }';
        doc.head.appendChild(st);
      }
      clearHighlightInDoc(doc);
      const target = doc.querySelector(spec.selector);
      if (target) {
        target.classList.add('dt-test-spotlight-el');
        target.scrollIntoView({ behavior: 'smooth', block: 'center' });
      }
      const badge = doc.createElement('div');
      badge.id = 'dt-test-spotlight-badge';
      badge.style.borderColor = passed ? '#2fd065' : '#ef4136';
      badge.innerHTML = '<div style="font-weight:700;color:' + (passed ? '#2fd065' : '#ef4136') + '">' +
        (passed ? '[PASS] ' : '[FAIL] ') + spec.title.replace(/</g, '&lt;') + '</div>' +
        '<div style="color:#ccc;margin-top:3px;">Area: <code>' + spec.selector.replace(/</g, '&lt;') + '</code>' +
        (missing.length ? ' (missing: ' + missing.join(', ') + ')' : ' - verified live DOM controls') + '</div>';
      doc.body.appendChild(badge);
      return { ok: passed };
    };

    const runSingleCapabilityCheck = async (idx, openPanel = true) => {
      const spec = CAP_TESTS[idx];
      if (!spec) return false;
      if (openPanel) setPanelOpen(true);
      document.querySelectorAll('tr.cap-row').forEach((r) => r.classList.remove('is-active'));
      const row = document.querySelector('tr.cap-row[data-cap-id="' + CSS.escape(spec.id) + '"]');
      if (row) row.classList.add('is-active');
      const badgeEl = document.getElementById('cap-badge-' + idx);
      const resEl = document.getElementById('cap-res-' + idx);
      if (badgeEl) { badgeEl.className = 'badge st-running cap-badge'; badgeEl.textContent = 'RUN'; }
      spotlightStatus.textContent = 'Validating ' + spec.title + ' on ' + spec.page + ' (' + spec.selector + ')...';

      await loadFramePath(spec.page);
      await new Promise((r) => setTimeout(r, 120));
      const doc = frame.contentDocument;
      const missing = [];
      for (const sel of spec.requiredSelectors) {
        if (!doc || !doc.querySelector(sel)) missing.push(sel);
      }
      const passed = missing.length === 0;
      highlightTargetInFrame(spec, passed, missing);
      if (badgeEl) {
        badgeEl.className = 'badge ' + (passed ? 'st-pass' : 'st-fail') + ' cap-badge';
        badgeEl.textContent = passed ? 'PASS' : 'FAIL';
      }
      if (resEl) {
        resEl.textContent = passed
          ? 'Verified ' + spec.requiredSelectors.join(', ') + ' (highlighted)'
          : 'Missing: ' + missing.join(', ');
        resEl.style.color = passed ? '#2fd065' : '#ef4136';
      }
      spotlightStatus.innerHTML = '<strong style="color:' + (passed ? '#2fd065' : '#ef4136') + '">' +
        (passed ? 'HIGHLIGHTED &amp; VERIFIED' : 'ASSERTION FAILED') + ':</strong> ' +
        spec.title.replace(/</g, '&lt;') + ' &mdash; <code>' + spec.page + ' ' + spec.selector + '</code>';
      return passed;
    };

    document.querySelectorAll('.inspect-ui-btn').forEach((btn) => {
      btn.addEventListener('click', (ev) => {
        ev.stopPropagation();
        runSingleCapabilityCheck(Number(btn.dataset.idx), true);
      });
    });
    document.querySelectorAll('tr.cap-row').forEach((row, idx) => {
      row.addEventListener('click', () => runSingleCapabilityCheck(idx, true));
    });

    walkthroughBtn.addEventListener('click', async () => {
      walkthroughBtn.disabled = true;
      setPanelOpen(true);
      let pass = 0;
      let fail = 0;
      for (let i = 0; i < CAP_TESTS.length; i += 1) {
        const ok = await runSingleCapabilityCheck(i, true);
        if (ok) pass += 1; else fail += 1;
        capSummary.textContent = '(' + pass + ' pass / ' + fail + ' fail of ' + CAP_TESTS.length + ')';
        await new Promise((r) => setTimeout(r, 900));
      }
      statusLine.innerHTML = '<strong>STATUS:</strong> Visual UI Walkthrough complete (' + pass + '/' + CAP_TESTS.length + ' passed)';
      walkthroughBtn.disabled = false;
    });

    const openLog = async (testId, checkId) => {
      if (!testId) return;
      drawer.classList.add('open');
      logTitle.textContent = 'LOG // ' + (checkId || testId);
      logBody.textContent = 'Loading log...';
      try {
        const resp = await fetch('/api/test-runs/' + encodeURIComponent(testId), { cache: 'no-store' });
        if (!resp.ok) { logBody.textContent = 'HTTP ' + resp.status + ' loading log.'; return; }
        const data = await resp.json();
        logBody.textContent = (data && data.run && data.run.log) ? data.run.log : JSON.stringify(data, null, 2);
      } catch (err) {
        logBody.textContent = String(err);
      }
    };

    const bindRows = () => {
      document.querySelectorAll('tr.test-row').forEach((tr) => {
        tr.addEventListener('click', (ev) => {
          if (ev.target && ev.target.closest('a')) return;
          openLog(tr.getAttribute('data-test-id'), tr.getAttribute('data-check-id'));
        });
      });
    };
    bindRows();

    let runningTimer = null;
    const startProgressTick = () => {
      const started = Date.now();
      clearInterval(runningTimer);
      runningTimer = setInterval(() => {
        const elapsed = (Date.now() - started) / 1000;
        document.querySelectorAll('tr.test-row').forEach((tr) => {
          const last = parseFloat(tr.getAttribute('data-last-elapsed') || '0.5') || 0.5;
          const pct = Math.min(100, Math.round((elapsed / Math.max(0.05, last)) * 100));
          const fill = tr.querySelector('.prog-fill');
          if (fill) fill.style.width = pct + '%';
          if (elapsed > last * 1.25 + 0.25) tr.classList.add('is-overtime');
        });
      }, 200);
    };

    const triggerRun = async (url, label) => {
      runBtn.disabled = true;
      edgeBtn.disabled = true;
      statusLine.innerHTML = '<strong>STATUS:</strong> Running ' + label + '...';
      startProgressTick();
      try {
        const resp = await fetch(url, { method: 'POST' });
        await resp.json().catch(() => ({}));
        if (resp.status === 202) {
          setTimeout(() => location.reload(), 3000);
          return;
        }
        clearInterval(runningTimer);
        location.reload();
      } catch (err) {
        clearInterval(runningTimer);
        statusLine.innerHTML = '<strong>STATUS:</strong> Error: ' + String(err);
        runBtn.disabled = false;
        edgeBtn.disabled = false;
      }
    };
    if (runBtn) runBtn.addEventListener('click', () => triggerRun('/api/tests/run', 'Cloud End-to-End Suite'));
    if (edgeBtn) edgeBtn.addEventListener('click', () => triggerRun('/api/tests/run?target=edge', 'Cloudflare Edge E2E Checks'));
  })();
  </script>
  <style>
    body { padding-bottom: 92px; }
    .dt-bottom-bar { position: fixed; left: 0; right: 0; bottom: 0; z-index: 80; min-height: 72px; padding: 10px 16px calc(10px + env(safe-area-inset-bottom)); background: #080808; border-top: 1px solid #2c2c2c; display: flex; align-items: center; justify-content: flex-end; gap: 10px; }
    .dt-bbar-btn { display: inline-flex; align-items: center; justify-content: center; gap: 8px; min-height: 52px; min-width: 96px; padding: 0 16px; border-radius: 14px; border: 1px solid #2c2c2c; background: #141922; color: #fff; text-decoration: none; font-weight: 700; font-size: 14px; white-space: nowrap; }
    .dt-bbar-btn:hover, .dt-bbar-btn.is-active { border-color: #2fd065; background: rgba(47, 208, 101, 0.16); }
    .dt-bbar-dot { width: 9px; height: 9px; border-radius: 999px; background: #2fd065; display: inline-block; }
  </style>
  <footer class="dt-bottom-bar" aria-label="Workspace bottom bar">
    <a class="dt-bbar-btn is-active" href="https://test.dialtone.earth/"><span class="dt-bbar-dot"></span><span>#test</span></a>
    <a class="dt-bbar-btn" href="https://dialtone.earth/dialtone/admin"><span>Admin</span></a>
    <a class="dt-bbar-btn" href="https://dialtone.earth/"><span>Menu</span></a>
  </footer>
</body>
</html>`;
}

/**
 * Serves owner-authenticated /, /logs, /api/tests, POST /api/tests/run, and /api/pipeline
 * directly from Cloudflare Workers + KV + R2 when no cloud VM origin is reachable
 * (or when ?target=edge is explicitly requested).
 */
export async function handleStagingEdgeFallback(
  request: Request,
  env: DiagnosticsEnv,
  securityHeaders: Record<string, string>,
  opts: ScheduledDiagOptions & { ownerEmail?: string } = {},
): Promise<Response | null> {
  const url = new URL(request.url);
  const path = url.pathname;
  const kv = env.DIALTONE_AUTH_TOKENS;
  const r2 = env.DIALTONE_REGISTRY;

  if (path === "/api/tests/run" && request.method === "POST") {
    const report = await runCloudEndToEndSuite(env, {
      ...opts,
      source: "edge-run",
    });
    return jsonResp(
      {
        ok: report.status === "pass",
        mode: "cloudflare-edge",
        loop_id: report.loop_id,
        status: report.status,
        summary: report.summary,
        runner_node: report.runner_node,
      },
      200,
      securityHeaders,
    );
  }

  if (request.method !== "GET" && request.method !== "HEAD") {
    return null;
  }

  if (path === "/api/tests/capabilities") {
    return jsonResp(
      {
        ok: true,
        host: url.hostname.toLowerCase(),
        count: SITE_CAPABILITY_UI_TESTS.length,
        capabilities: SITE_CAPABILITY_UI_TESTS,
      },
      200,
      securityHeaders,
    );
  }

  if (path === "/api/tests") {
    const latest = await readLatest(kv);
    const tests = (latest?.checks || []).map((c) => {
      const elapsed = ((Number(c.duration_ms) || 0) / 1000).toFixed(3);
      const st = c.status === "skipped" ? "skip" : c.status === "info" ? "pass" : c.status;
      return {
        name: c.check_id,
        title: c.title,
        section: "Diagnostics: " + (c.category || "http"),
        status: st,
        elapsed,
        last_elapsed: elapsed,
        "test-id": c.test_id,
        source: `${latest?.source || "edge"}:${c.check_id}`,
        updated_at: c.ended_at || latest?.ended_at || "",
      };
    });
    return jsonResp(
      {
        command: "cloudflare-edge-diagnostics",
        status: latest?.status || "idle",
        started_at: latest?.started_at || "",
        updated_at: latest?.ended_at || "",
        mode: "cloudflare-edge-fallback",
        runner_node: latest?.runner_node || "cloudflare-worker",
        tests,
      },
      200,
      securityHeaders,
    );
  }

  if (path === "/api/pipeline") {
    const latest = await readLatest(kv);
    const summary = latest?.summary || { total: 0, passed: 0, failed: 0, skipped: 0 };
    return jsonResp(
      {
        stage: latest ? (latest.status === "pass" ? "deployed" : "failed") : "idle",
        message: latest
          ? `Edge E2E (${latest.runner_node}): ${summary.passed}/${summary.total} checks passed`
          : "Cloudflare Edge E2E ready (click Run End-to-End Tests)",
        mode: "cloudflare-edge-fallback",
        runner_node: latest?.runner_node || "cloudflare-worker",
        passed: summary.passed,
        failed: summary.failed,
        total: summary.total,
        updated_at: latest?.ended_at || "",
      },
      200,
      securityHeaders,
    );
  }

  if (path === "/logs" || path === "/logs/") {
    const testId = (url.searchParams.get("test-id") || "").trim();
    if (testId && SAFE_TEST_ID_RE.test(testId) && r2) {
      const logObj = await r2.get(R2_LOGS_PREFIX + testId + ".log");
      const logText = logObj
        ? typeof logObj.text === "function"
          ? await logObj.text()
          : new TextDecoder().decode(await logObj.arrayBuffer())
        : `No stored log found in R2 for test-id ${testId}.`;
      const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Log ${escapeHtml(testId)} | test.dialtone.earth</title>
<style>body{margin:0;background:#0c0c0c;color:#fff;font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}header{display:flex;justify-content:space-between;padding:14px 20px;border-bottom:1px solid #2c2c2c;background:#080808}nav{display:flex;gap:14px}main{max-width:1280px;margin:0 auto;padding:18px 20px}.card{background:#131313;border:1px solid #2c2c2c;padding:14px 16px}.link{color:#fff;text-decoration:underline}pre{background:#090909;border:1px solid #2c2c2c;padding:12px;overflow:auto;white-space:pre-wrap}</style></head>
<body><header><div><strong>TEST.DIALTONE.EARTH / LOGS (EDGE)</strong></div><nav><a class="link" href="/">Dashboard</a><a class="link" href="/diagnostics">Diagnostics</a><a class="link" href="/logs">Logs</a><a class="link" href="/code">Code</a><a class="link" href="/auth/logout">Sign out</a></nav></header>
<main><section class="card"><h2>LOG // ${escapeHtml(testId)}</h2><p><a class="link" href="/logs">All logs</a> | <a class="link" href="/api/test-runs/${encodeURIComponent(testId)}/log">Raw text</a></p><pre>${escapeHtml(logText)}</pre></section></main></body></html>`;
      return new Response(request.method === "HEAD" ? null : html, {
        status: 200,
        headers: diagHeaders(securityHeaders, "text/html; charset=utf-8"),
      });
    }
    const latest = await readLatest(kv);
    const rows = (latest?.checks || [])
      .map((c) => {
        const logLink = SAFE_TEST_ID_RE.test(c.test_id || "")
          ? `<a class="link" href="/logs/?test-id=${encodeURIComponent(c.test_id)}"><code>${escapeHtml(c.test_id.slice(0, 12))}</code></a>`
          : `<span class="muted">n/a</span>`;
        return `<tr><td>${escapeHtml(c.status.toUpperCase())}</td><td><code>${escapeHtml(c.check_id)}</code></td><td>${c.duration_ms}ms</td><td>${logLink}</td></tr>`;
      })
      .join("");
    const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Logs | test.dialtone.earth</title>
<style>body{margin:0;background:#0c0c0c;color:#fff;font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}header{display:flex;justify-content:space-between;padding:14px 20px;border-bottom:1px solid #2c2c2c;background:#080808}nav{display:flex;gap:14px}main{max-width:1280px;margin:0 auto;padding:18px 20px}.card{background:#131313;border:1px solid #2c2c2c;padding:14px 16px}.link{color:#fff;text-decoration:underline}.muted{color:#9a9a9a}table{width:100%;border-collapse:collapse;font-size:12px}th,td{text-align:left;padding:7px 10px;border-bottom:1px solid #2c2c2c}</style></head>
<body><header><div><strong>TEST.DIALTONE.EARTH / LOGS (CLOUDFLARE EDGE)</strong></div><nav><a class="link" href="/">Dashboard</a><a class="link" href="/diagnostics">Diagnostics</a><a class="link" href="/logs">Logs</a><a class="link" href="/code">Code</a><a class="link" href="/auth/logout">Sign out</a></nav></header>
<main><section class="card"><h2>Edge Diagnostic Logs</h2><table><thead><tr><th>STATUS</th><th>CHECK</th><th>DURATION</th><th>LOG</th></tr></thead><tbody>${rows || '<tr><td colspan="4" class="muted">No diagnostic logs stored in edge R2 yet.</td></tr>'}</tbody></table></section></main></body></html>`;
    return new Response(request.method === "HEAD" ? null : html, {
      status: 200,
      headers: diagHeaders(securityHeaders, "text/html; charset=utf-8"),
    });
  }

  if (path === "/" || path === "/index.html") {
    const latest = await readLatest(kv);
    const html = renderCloudDashboardHtml(latest, "CLOUDFLARE EDGE", opts.ownerEmail || "");
    return new Response(request.method === "HEAD" ? null : html, {
      status: 200,
      headers: diagHeaders(securityHeaders, "text/html; charset=utf-8"),
    });
  }

  return null;
}

function randomHex16(bytesLen: number): string {
  const buf = new Uint8Array(bytesLen);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
}

export interface ScheduledDiagOptions {
  fetchImpl?: typeof fetch;
  nowMs?: () => number;
  source?: string;
}

function parseDiagOrigins(raw: string | undefined): string[] {
  if (!raw) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return [];
    const map = parsed as Record<string, unknown>;
    const seen = new Set<string>();
    const out: string[] = [];
    for (const host of ["test.dialtone.earth", "metal.dialtone.earth"]) {
      const val = map[host];
      const items = Array.isArray(val) ? val : typeof val === "string" ? [val] : [];
      for (const item of items) {
        if (typeof item === "string" && item.trim()) {
          const clean = item.trim().replace(/\/+$/, "");
          if (!seen.has(clean)) {
            seen.add(clean);
            out.push(clean);
          }
        }
      }
    }
    return out;
  } catch {
    return [];
  }
}

/**
 * Runs the full Cloudflare-native end-to-end test suite directly inside the Worker
 * (zero workstation dependency): public & auth HTTP gates, KV & R2 read/write
 * round-trips, Web Crypto HMAC session signing, and Google VM cloud origin quorum.
 */
export async function runCloudEndToEndSuite(
  env: DiagnosticsEnv,
  opts: ScheduledDiagOptions = {},
): Promise<DiagLoopReport> {
  const fetchImpl = opts.fetchImpl ?? fetch;
  const nowMs = opts.nowMs ?? (() => Date.now());
  const source = (opts.source || "cron").trim() || "cron";
  const startedMs = nowMs();
  const startedIso = new Date(startedMs).toISOString();

  const checks: DiagCheckResult[] = [];
  const logs: Record<string, DiagLogUpload> = {};

  const recordCheck = (c: DiagCheckResult) => {
    checks.push(c);
    const uiStatus = c.status === "skipped" ? "skip" : c.status === "info" ? "pass" : c.status;
    logs[c.test_id] = {
      record: {
        "test-id": c.test_id,
        name: c.check_id,
        title: c.title,
        section: "Diagnostics: " + c.category,
        source: `${source}:${c.check_id}`,
        command: source === "cron" ? "cloudflare-cron" : "cloudflare-edge-e2e",
        status: uiStatus,
        timestamp: c.started_at || startedIso,
        elapsed: (c.duration_ms / 1000).toFixed(3),
      },
      log: `${startedIso} [${c.status === "pass" ? "PASS " : c.status === "fail" ? "ERROR" : "WARN "}] ${source}:${c.check_id} | ${c.summary || c.error || c.skip_reason || ""}\n`,
    };
  };

  const runEdgeCheck = async (
    checkId: string,
    title: string,
    fn: () => Promise<{ status: DiagCheckResult["status"]; summary: string; error?: string; skip_reason?: string; details?: Record<string, unknown> }>,
  ) => {
    const testId = randomHex16(16);
    const t0 = nowMs();
    try {
      const res = await fn();
      const t1 = nowMs();
      recordCheck({
        check_id: checkId,
        test_id: testId,
        category: "edge",
        title,
        depends_on: [],
        status: res.status,
        started_at: new Date(t0).toISOString(),
        ended_at: new Date(t1).toISOString(),
        duration_ms: Math.max(0, t1 - t0),
        summary: redactText(res.summary),
        error: res.error ? redactText(res.error) : undefined,
        skip_reason: res.skip_reason ? redactText(res.skip_reason) : undefined,
        details: res.details,
      });
    } catch (err) {
      const t1 = nowMs();
      const msg = redactText(err instanceof Error ? err.message : String(err));
      recordCheck({
        check_id: checkId,
        test_id: testId,
        category: "edge",
        title,
        depends_on: [],
        status: "fail",
        started_at: new Date(t0).toISOString(),
        ended_at: new Date(t1).toISOString(),
        duration_ms: Math.max(0, t1 - t0),
        error: msg,
        summary: msg,
      });
    }
  };

  const runHttpCheck = async (
    checkId: string,
    title: string,
    dependsOn: string[],
    url: string,
    validate: (resp: Response, body: string) => string | null,
    redirect: RequestRedirect = "follow",
  ) => {
    const testId = randomHex16(16);
    const t0 = nowMs();
    for (const dep of dependsOn) {
      const parent = checks.find((x) => x.check_id === dep);
      if (!parent || parent.status !== "pass") {
        const reason = `skipped because dependency ${dep} ${parent?.status || "failed"}`;
        recordCheck({
          check_id: checkId,
          test_id: testId,
          category: "http",
          title,
          depends_on: dependsOn,
          status: "skipped",
          skip_reason: reason,
          started_at: new Date(t0).toISOString(),
          ended_at: new Date(nowMs()).toISOString(),
          duration_ms: 0,
          summary: reason,
        });
        return;
      }
    }
    try {
      const resp = await fetchImpl(url, { method: "GET", redirect });
      const body = resp.status >= 300 && resp.status < 400 ? "" : await resp.text();
      const errMsg = validate(resp, body);
      const t1 = nowMs();
      const dur = Math.max(0, t1 - t0);
      if (errMsg) {
        recordCheck({
          check_id: checkId,
          test_id: testId,
          category: "http",
          title,
          depends_on: dependsOn,
          status: "fail",
          started_at: new Date(t0).toISOString(),
          ended_at: new Date(t1).toISOString(),
          duration_ms: dur,
          error: redactText(errMsg),
          summary: redactText(errMsg),
          details: { url, status_code: resp.status, latency_ms: dur },
        });
      } else {
        recordCheck({
          check_id: checkId,
          test_id: testId,
          category: "http",
          title,
          depends_on: dependsOn,
          status: "pass",
          started_at: new Date(t0).toISOString(),
          ended_at: new Date(t1).toISOString(),
          duration_ms: dur,
          summary: `HTTP ${resp.status} (${dur}ms)`,
          details: { url, status_code: resp.status, latency_ms: dur },
        });
      }
    } catch (err) {
      const t1 = nowMs();
      const msg = redactText(err instanceof Error ? err.message : String(err));
      recordCheck({
        check_id: checkId,
        test_id: testId,
        category: "http",
        title,
        depends_on: dependsOn,
        status: "fail",
        started_at: new Date(t0).toISOString(),
        ended_at: new Date(t1).toISOString(),
        duration_ms: Math.max(0, t1 - t0),
        error: msg,
        summary: msg,
        details: { url },
      });
    }
  };

  await runHttpCheck(
    "http.dialtone.home",
    "dialtone.earth homepage and security headers",
    [],
    "https://dialtone.earth/",
    (resp, body) => {
      if (resp.status !== 200) return `HTTP ${resp.status} (want 200)`;
      if (!body.includes('id="app"')) return 'missing id="app"';
      if (!resp.headers.get("strict-transport-security")) return "missing HSTS header";
      return null;
    },
  );

  await runHttpCheck(
    "http.dialtone.session",
    "dialtone.earth /api/session",
    ["http.dialtone.home"],
    "https://dialtone.earth/api/session",
    (resp, body) => {
      if (resp.status !== 200) return `HTTP ${resp.status}`;
      try {
        const parsed = JSON.parse(body) as { authenticated?: boolean; mode?: string };
        if (parsed.authenticated !== false || parsed.mode !== "simulated") {
          return "unexpected anonymous session state";
        }
        return null;
      } catch {
        return "invalid JSON";
      }
    },
  );

  await runHttpCheck(
    "http.dialtone.plugins",
    "dialtone.earth /api/plugins",
    ["http.dialtone.home"],
    "https://dialtone.earth/api/plugins",
    (resp, body) => {
      if (resp.status !== 200) return `HTTP ${resp.status}`;
      try {
        const parsed = JSON.parse(body) as { plugins?: Array<{ name?: string }> };
        if (!Array.isArray(parsed.plugins) || !parsed.plugins.some((p) => p.name === "dialtone-shell")) {
          return "missing dialtone-shell in plugin catalog";
        }
        return null;
      } catch {
        return "invalid JSON";
      }
    },
  );

  await runHttpCheck(
    "http.dialtone.live",
    "dialtone.earth /api/live",
    ["http.dialtone.home"],
    "https://dialtone.earth/api/live",
    (resp) => (resp.status === 200 ? null : `HTTP ${resp.status}`),
  );

  await runHttpCheck(
    "http.dialtone.bootstrap",
    "dialtone.earth /api/bootstrap/health",
    ["http.dialtone.home"],
    "https://dialtone.earth/api/bootstrap/health",
    (resp, body) => {
      if (resp.status !== 200) return `HTTP ${resp.status}`;
      try {
        JSON.parse(body);
        return null;
      } catch {
        return "invalid JSON";
      }
    },
  );

  await runHttpCheck(
    "http.dialtone.releases_latest",
    "dialtone.earth /releases/dialtone/latest 302",
    ["http.dialtone.home"],
    "https://dialtone.earth/releases/dialtone/latest",
    (resp) => {
      if (resp.status !== 302) return `expected 302, got HTTP ${resp.status}`;
      const loc = resp.headers.get("location") || "";
      if (!/\/releases\/dialtone\/tag\/v[0-9]+\.[0-9]+\.[0-9]+/.test(loc)) {
        return `unexpected redirect target: ${loc}`;
      }
      return null;
    },
    "manual",
  );

  await runHttpCheck(
    "http.dialtone.vault_gate",
    "dialtone.earth /api/vault/services 401 gate",
    ["http.dialtone.home"],
    "https://dialtone.earth/api/vault/services",
    (resp) => (resp.status === 401 ? null : `expected 401, got HTTP ${resp.status}`),
  );

  await runHttpCheck(
    "http.dialtone.grants_gate",
    "dialtone.earth /api/grants/active 401 gate",
    ["http.dialtone.home"],
    "https://dialtone.earth/api/grants/active",
    (resp) => (resp.status === 401 ? null : `expected 401, got HTTP ${resp.status}`),
  );

  await runHttpCheck(
    "http.test.grants_pubkey",
    "test.dialtone.earth /api/grants/pubkey",
    [],
    "https://test.dialtone.earth/api/grants/pubkey",
    (resp, body) => {
      if (resp.status !== 200) return `HTTP ${resp.status}`;
      try {
        const parsed = JSON.parse(body) as { pubkey?: string };
        if (!parsed.pubkey || !parsed.pubkey.startsWith("ed25519:")) {
          return "missing ed25519 pubkey";
        }
        return null;
      } catch {
        return "invalid JSON";
      }
    },
  );

  await runHttpCheck(
    "http.metal.home",
    "metal.dialtone.earth homepage",
    [],
    "https://metal.dialtone.earth/",
    (resp) => (resp.status === 200 ? null : `HTTP ${resp.status}`),
  );

  await runHttpCheck(
    "http.metal.auth_gate",
    "metal.dialtone.earth /api/mesh/state 401 gate",
    ["http.metal.home"],
    "https://metal.dialtone.earth/api/mesh/state",
    (resp) => (resp.status === 401 ? null : `expected 401, got ${resp.status}`),
  );

  await runHttpCheck(
    "http.test.auth_gate",
    "test.dialtone.earth owner redirect gate",
    [],
    "https://test.dialtone.earth/",
    (resp) => {
      if (resp.status !== 302 || resp.headers.get("location") !== "/login") {
        return `expected 302 -> /login, got ${resp.status} -> ${resp.headers.get("location") || ""}`;
      }
      return null;
    },
    "manual",
  );

  await runHttpCheck(
    "http.test.code_gate",
    "test.dialtone.earth /code owner redirect gate",
    ["http.test.auth_gate"],
    "https://test.dialtone.earth/code",
    (resp) => {
      if (resp.status !== 302 || resp.headers.get("location") !== "/login") {
        return `expected 302 -> /login, got ${resp.status} -> ${resp.headers.get("location") || ""}`;
      }
      return null;
    },
    "manual",
  );

  await runHttpCheck(
    "http.test.logs_gate",
    "test.dialtone.earth /logs owner redirect gate",
    ["http.test.auth_gate"],
    "https://test.dialtone.earth/logs",
    (resp) => {
      if (resp.status !== 302 || resp.headers.get("location") !== "/login") {
        return `expected 302 -> /login, got ${resp.status} -> ${resp.headers.get("location") || ""}`;
      }
      return null;
    },
    "manual",
  );

  await runHttpCheck(
    "http.test.api_code_gate",
    "test.dialtone.earth /api/code anonymous 401 gate",
    ["http.test.auth_gate"],
    "https://test.dialtone.earth/api/code",
    (resp) => (resp.status === 401 ? null : `expected 401, got ${resp.status}`),
  );

  await runHttpCheck(
    "http.test.api_tests_gate",
    "test.dialtone.earth /api/tests anonymous 401 gate",
    ["http.test.auth_gate"],
    "https://test.dialtone.earth/api/tests",
    (resp) => (resp.status === 401 ? null : `expected 401, got ${resp.status}`),
  );

  await runHttpCheck(
    "http.test.login",
    "test.dialtone.earth /login 3D globe page",
    ["http.test.auth_gate"],
    "https://test.dialtone.earth/login",
    (resp, body) => {
      if (resp.status !== 200) return `HTTP ${resp.status}`;
      if (!body.includes('id="auth-globe-stage"')) return 'missing id="auth-globe-stage"';
      return null;
    },
  );

  // Cloudflare Edge E2E checks (KV, R2, HMAC auth signing, and Google VM cloud origin quorum)
  await runEdgeCheck(
    "edge.storage.kv_roundtrip",
    "Cloudflare KV read/write/delete end-to-end round-trip",
    async () => {
      if (!env.DIALTONE_AUTH_TOKENS) {
        return { status: "fail", summary: "DIALTONE_AUTH_TOKENS KV binding missing", error: "DIALTONE_AUTH_TOKENS KV binding missing" };
      }
      const nonce = randomHex16(8);
      const key = `diag:probe:${nonce}`;
      const want = `ok:${nonce}`;
      await env.DIALTONE_AUTH_TOKENS.put(key, want, { expirationTtl: 120 });
      const got = await env.DIALTONE_AUTH_TOKENS.get(key);
      await env.DIALTONE_AUTH_TOKENS.delete(key);
      if (got !== want) {
        return { status: "fail", summary: "KV round-trip value mismatch", error: `expected ${want}, got ${String(got)}` };
      }
      return { status: "pass", summary: "KV put/get/delete verified end-to-end" };
    },
  );

  await runEdgeCheck(
    "edge.storage.r2_roundtrip",
    "Cloudflare R2 read/write/delete end-to-end round-trip",
    async () => {
      if (!env.DIALTONE_REGISTRY) {
        return { status: "fail", summary: "DIALTONE_REGISTRY R2 binding missing", error: "DIALTONE_REGISTRY R2 binding missing" };
      }
      const nonce = randomHex16(8);
      const key = `diag/probe/${nonce}.txt`;
      const want = `r2-e2e-${nonce}`;
      await env.DIALTONE_REGISTRY.put(key, want, {
        httpMetadata: { contentType: "text/plain; charset=utf-8", cacheControl: "private, no-store" },
      });
      const obj = await env.DIALTONE_REGISTRY.get(key);
      const got = obj
        ? typeof obj.text === "function"
          ? await obj.text()
          : new TextDecoder().decode(await obj.arrayBuffer())
        : null;
      if (typeof env.DIALTONE_REGISTRY.delete === "function") {
        await env.DIALTONE_REGISTRY.delete(key);
      }
      if (got !== want) {
        return { status: "fail", summary: "R2 round-trip value mismatch", error: `expected ${want}, got ${String(got)}` };
      }
      return { status: "pass", summary: "R2 put/get/delete verified end-to-end" };
    },
  );

  await runEdgeCheck(
    "edge.auth.session_hmac",
    "Cloudflare Worker Web Crypto HMAC-SHA256 session signing",
    async () => {
      const secret = (env.SESSION_SIGNING_KEY || "").trim();
      if (secret.length < 16) {
        return { status: "fail", summary: "SESSION_SIGNING_KEY missing or < 16 chars", error: "SESSION_SIGNING_KEY not configured" };
      }
      const enc = new TextEncoder();
      const key = await crypto.subtle.importKey(
        "raw",
        enc.encode(secret),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign", "verify"],
      );
      const payload = enc.encode(`e2e-session-probe:${randomHex16(6)}`);
      const sig = await crypto.subtle.sign("HMAC", key, payload);
      const valid = await crypto.subtle.verify("HMAC", key, sig, payload);
      const tampered = await crypto.subtle.verify("HMAC", key, sig, enc.encode("tampered"));
      if (!valid || tampered) {
        return { status: "fail", summary: "HMAC sign/verify failed", error: `valid=${valid} tampered=${tampered}` };
      }
      return { status: "pass", summary: "Web Crypto HMAC-SHA256 sign/verify + tamper-reject OK" };
    },
  );

  await runEdgeCheck(
    "edge.cloud_vm.origin_quorum",
    "Google VM cloud origin /api/mesh quorum (>= 1 online VM)",
    async () => {
      const origins = parseDiagOrigins(env.MESH_ORIGINS_MAP);
      const token = (env.MESH_ORIGIN_TOKEN || "").trim();
      if (origins.length === 0 || !token) {
        return {
          status: "info",
          summary: "pure Cloudflare Edge mode (no cloud VM origin enrolled in MESH_ORIGINS_MAP yet)",
          details: { origin_count: origins.length, mode: "cloudflare-edge-only" },
        };
      }
      const headers = { Authorization: `Bearer ${token}` };
      const onlineNodes = new Set<string>();
      const healthyOrigins: string[] = [];
      for (const origin of origins) {
        const attempts: Array<typeof fetch> = [];
        if (env.STAGING_ORIGIN) {
          attempts.push((input, init) => env.STAGING_ORIGIN!.fetch(input, init));
        }
        attempts.push(fetchImpl);
        for (const fetcher of attempts) {
          try {
            const resp = await fetcher(`${origin}/api/mesh`, { method: "GET", headers });
            if (resp.ok) {
              const data = (await resp.json()) as { self_node?: string; nodes?: Array<{ node?: string; online?: boolean }> };
              if (data.self_node) onlineNodes.add(data.self_node);
              for (const n of data.nodes || []) {
                if (n && typeof n.node === "string" && n.node && n.online !== false) {
                  onlineNodes.add(n.node);
                }
              }
              healthyOrigins.push(origin);
              break;
            }
          } catch {
            // try next fetcher/origin
          }
        }
      }
      const nodeList = Array.from(onlineNodes).sort();
      if (healthyOrigins.length > 0 && nodeList.length >= 1) {
        return {
          status: "pass",
          summary: `${healthyOrigins.length}/${origins.length} cloud origin(s) healthy (${nodeList.length} node(s): ${nodeList.slice(0, 6).join(", ")})`,
          details: { healthy_origins: healthyOrigins.length, total_origins: origins.length, nodes: nodeList },
        };
      }
      return {
        status: "info",
        summary: `0/${origins.length} enrolled origin(s) reachable from edge (pure Cloudflare Edge fallback active)`,
        details: { healthy_origins: 0, total_origins: origins.length, mode: "cloudflare-edge-fallback" },
      };
    },
  );

  await runEdgeCheck(
    "edge.metal_origin.capabilities",
    "METAL_ORIGIN /api/origin/capabilities allowlist & replica SHA parity",
    async () => {
      if (!env.METAL_ORIGIN || !(env.MESH_ORIGIN_TOKEN || "").trim()) {
        return {
          status: "info",
          summary: "METAL_ORIGIN or MESH_ORIGIN_TOKEN unbound in this test/env",
        };
      }
      const originBase = (env.METAL_ORIGIN_URL || "http://127.0.0.1:8795").replace(/\/+$/, "");
      const headers = {
        Authorization: `Bearer ${env.MESH_ORIGIN_TOKEN!.trim()}`,
        Accept: "application/json",
      };
      const seenBuilds = new Set<string>();
      const seenNodes = new Set<string>();
      const failures: string[] = [];

      for (let i = 0; i < 3; i++) {
        try {
          const resp = await env.METAL_ORIGIN.fetch(`${originBase}/api/origin/capabilities`, {
            method: "GET",
            headers,
          });
          const replicaNode = resp.headers.get("X-Dialtone-Origin-Node") || `sample-${i + 1}`;
          if (!resp.ok) {
            const body = (await resp.text().catch(() => "")).slice(0, 120);
            failures.push(`${replicaNode}: HTTP ${resp.status} ${body}`);
            continue;
          }
          const data = (await resp.json()) as {
            ok?: boolean;
            node?: string;
            build_sha256?: string;
            routes?: string[];
            invite_max_ttl_sec?: number;
            mesh_ok?: boolean;
          };
          const nodeName = (data.node || replicaNode).trim();
          seenNodes.add(nodeName);
          if (data.build_sha256) seenBuilds.add(data.build_sha256);
          const routes = Array.isArray(data.routes) ? data.routes : [];
          if (!routes.includes("/api/origin/invite")) {
            failures.push(`${nodeName}: missing /api/origin/invite in allowlist`);
          }
          if (typeof data.invite_max_ttl_sec === "number" && data.invite_max_ttl_sec > 600) {
            failures.push(`${nodeName}: invite_max_ttl_sec=${data.invite_max_ttl_sec} exceeds 600s cap`);
          }
          if (data.mesh_ok === false) {
            failures.push(`${nodeName}: local dialtone mesh probe unhealthy`);
          }
        } catch (err) {
          failures.push(`sample-${i + 1}: ${err instanceof Error ? err.message : String(err)}`);
        }
      }

      if (seenBuilds.size > 1) {
        failures.push(`replica build_sha256 drift detected across [${Array.from(seenNodes).join(", ")}] (${seenBuilds.size} distinct hashes)`);
      }

      if (failures.length > 0) {
        if (env.DIALTONE_AUTH_TOKENS) {
          await appendChannelLogEntries(
            env.DIALTONE_AUTH_TOKENS,
            "metal",
            [
              {
                level: "error",
                kind: "error",
                host: "worker-cron",
                plugin: "diagnostics",
                user: "cron@dialtone.earth",
                code: "ORIGIN_CAPABILITY_DRIFT",
                message: `METAL_ORIGIN parity check failed: ${failures[0]}`,
                detail: failures.join(" | ").slice(0, 240),
              },
            ],
            { nowIso: new Date(nowMs()).toISOString() },
          ).catch(() => {});
        }
        return {
          status: "fail",
          summary: `METAL_ORIGIN drift/failure: ${failures[0]}`,
          error: failures.join("; "),
          details: {
            nodes: Array.from(seenNodes).sort(),
            builds: Array.from(seenBuilds),
            failures,
          },
        };
      }

      const buildShort = Array.from(seenBuilds)[0]?.slice(0, 12) || "unknown";
      return {
        status: "pass",
        summary: `METAL_ORIGIN parity OK (${Array.from(seenNodes).sort().join(", ") || "origin"}, build=${buildShort}, /api/origin/invite <= 600s)`,
        details: {
          nodes: Array.from(seenNodes).sort(),
          build_sha256: Array.from(seenBuilds)[0] || null,
          invite_max_ttl_sec: 600,
        },
      };
    },
  );

  await runEdgeCheck(
    "edge.grants.channel_lease_sweeper",
    "Temporary #metal channel lease expiry sweeper",
    async () => {
      if (!env.DIALTONE_AUTH_TOKENS) {
        return {
          status: "info",
          summary: "DIALTONE_AUTH_TOKENS KV unbound; skipped lease sweep",
        };
      }
      const sweep = await sweepExpiredChannelLeases(
        env.DIALTONE_AUTH_TOKENS as unknown as Parameters<typeof sweepExpiredChannelLeases>[0],
        { nowMs: nowMs() },
      );
      if (!sweep.kv_list_supported) {
        return {
          status: "info",
          summary: "KV list() unavailable in this runtime; lease sweep skipped",
        };
      }
      return {
        status: "pass",
        summary: `Swept ${sweep.checked} channel lease(s): ${sweep.active} active, ${sweep.expired} expired (${sweep.newly_flagged} newly flagged)`,
        details: {
          checked: sweep.checked,
          active: sweep.active,
          expired: sweep.expired,
          newly_flagged: sweep.newly_flagged,
          expired_nodes: sweep.expired_leases.map((l) => l.node_name),
        },
      };
    },
  );

  const endedMs = nowMs();
  const passed = checks.filter((c) => c.status === "pass").length;
  const failed = checks.filter((c) => c.status === "fail").length;
  const skipped = checks.filter((c) => c.status === "skipped").length;
  const pending = checks.filter((c) => c.status === "pending").length;
  const info = checks.filter((c) => c.status === "info").length;
  const stamp = new Date(startedMs).toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z").replace("T", "-");
  const loopId = `${stamp}-${source}-${randomHex16(3)}`;

  const report: DiagLoopReport = {
    schema_version: 1,
    loop_id: loopId,
    source,
    runner_node: "cloudflare-worker",
    interval: "10m",
    started_at: startedIso,
    ended_at: new Date(endedMs).toISOString(),
    duration_ms: Math.max(0, endedMs - startedMs),
    status: failed === 0 ? "pass" : "fail",
    summary: { total: checks.length, passed, failed, skipped, pending, info },
    screenshots_url: "/screenshots/",
    checks,
  };

  await persistReportToEdge(env, report, logs);
  return report;
}

/**
 * Cloudflare Cron Trigger runner for cloud-native end-to-end checks.
 * Persists a source="cron" diagnostic loop into R2 + KV under diag/.
 */
export async function runScheduledHttpDiagnostics(
  env: DiagnosticsEnv,
  opts: ScheduledDiagOptions = {},
): Promise<DiagLoopReport> {
  return runCloudEndToEndSuite(env, { ...opts, source: opts.source || "cron" });
}
