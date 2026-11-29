import type { KvNamespaceBinding, SendEmailBinding, SendEmailPayload } from "./auth.ts";
import type { DiagCheckResult, DiagLoopReport } from "./diagnostics.ts";
import { redactText } from "./redact.ts";

export const ALERT_INCIDENT_KV_KEY = "alert:incident:v1";
export const DEFAULT_ALERT_RECIPIENT = "timcash@gmail.com";
export const DEFAULT_ALERT_BASE_URL = "https://test.dialtone.earth";

export interface AlertEnv {
  DIALTONE_AUTH_TOKENS?: KvNamespaceBinding;
  SEND_EMAIL?: SendEmailBinding;
  OWNER_EMAIL?: string;
  MAGIC_LINK_FROM?: string;
  ALERT_WORKER_ENABLED?: string;
  STAGING_ORIGIN?: { fetch: typeof fetch };
}

export interface AlertFailingCheck {
  check_id: string;
  test_id: string;
  status: string;
  error: string;
  log_url: string;
}

export interface AlertIncidentState {
  status: "ok" | "failing";
  incident_id: string | null;
  opened_at: string | null;
  last_checked_at: string;
  last_alert_sent_at: string | null;
  last_alert_message_id: string | null;
  last_recovery_sent_at: string | null;
  last_recovery_message_id: string | null;
  last_loop_id: string | null;
  consecutive_failures: number;
  failing_checks: AlertFailingCheck[];
  log_url: string | null;
}

export type AlertAction = "none" | "alert_sent" | "deduped" | "recovery_sent" | "error";

export interface AlertEvaluationOutcome {
  action: AlertAction;
  sent: boolean;
  recipient: string;
  subject?: string;
  sent_at?: string;
  message_id?: string;
  incident_id: string | null;
  loop_id: string;
  log_url: string;
  check_log_url?: string;
  error?: string;
  state: AlertIncidentState;
}

export interface AlertEvalOptions {
  sendEmail?: (payload: SendEmailPayload) => Promise<unknown>;
  nowMs?: () => number;
  baseUrl?: string;
  kvKey?: string;
}

export function isAlertingEnabled(env: AlertEnv): boolean {
  const flag = (env.ALERT_WORKER_ENABLED ?? "").trim().toLowerCase();
  if (flag === "false" || flag === "0") return false;
  return flag === "true" || flag === "1" || Boolean(env.STAGING_ORIGIN);
}

export function defaultAlertIncidentState(nowIso: string): AlertIncidentState {
  return {
    status: "ok",
    incident_id: null,
    opened_at: null,
    last_checked_at: nowIso,
    last_alert_sent_at: null,
    last_alert_message_id: null,
    last_recovery_sent_at: null,
    last_recovery_message_id: null,
    last_loop_id: null,
    consecutive_failures: 0,
    failing_checks: [],
    log_url: null,
  };
}

export async function readAlertIncidentState(
  kv: KvNamespaceBinding | undefined,
  kvKey = ALERT_INCIDENT_KV_KEY,
): Promise<AlertIncidentState | null> {
  if (!kv) return null;
  const raw = await kv.get(kvKey);
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Partial<AlertIncidentState>;
    if (!parsed || typeof parsed !== "object") return null;
    const status = parsed.status === "failing" ? "failing" : "ok";
    return {
      status,
      incident_id: typeof parsed.incident_id === "string" ? parsed.incident_id : null,
      opened_at: typeof parsed.opened_at === "string" ? parsed.opened_at : null,
      last_checked_at: typeof parsed.last_checked_at === "string" ? parsed.last_checked_at : "",
      last_alert_sent_at: typeof parsed.last_alert_sent_at === "string" ? parsed.last_alert_sent_at : null,
      last_alert_message_id: typeof parsed.last_alert_message_id === "string" ? parsed.last_alert_message_id : null,
      last_recovery_sent_at: typeof parsed.last_recovery_sent_at === "string" ? parsed.last_recovery_sent_at : null,
      last_recovery_message_id: typeof parsed.last_recovery_message_id === "string" ? parsed.last_recovery_message_id : null,
      last_loop_id: typeof parsed.last_loop_id === "string" ? parsed.last_loop_id : null,
      consecutive_failures:
        typeof parsed.consecutive_failures === "number" && Number.isFinite(parsed.consecutive_failures)
          ? Math.max(0, Math.floor(parsed.consecutive_failures))
          : 0,
      failing_checks: Array.isArray(parsed.failing_checks) ? parsed.failing_checks : [],
      log_url: typeof parsed.log_url === "string" ? parsed.log_url : null,
    };
  } catch {
    return null;
  }
}

export async function resetAlertIncidentState(
  kv: KvNamespaceBinding | undefined,
  nowMs: () => number = () => Date.now(),
  kvKey = ALERT_INCIDENT_KV_KEY,
): Promise<AlertIncidentState> {
  const nowIso = new Date(nowMs()).toISOString();
  const state = defaultAlertIncidentState(nowIso);
  if (kv) {
    await kv.put(kvKey, JSON.stringify(state));
  }
  return state;
}

function randomHex(bytesLen: number): string {
  const buf = new Uint8Array(bytesLen);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
}

function formatLogTs(ms: number): string {
  return new Date(ms).toISOString().replace(/Z$/, "+00:00");
}

function extractFailingChecks(checks: DiagCheckResult[], baseUrl: string): AlertFailingCheck[] {
  const cleanBase = baseUrl.replace(/\/+$/, "");
  return (checks || [])
    .filter((c) => c.status === "fail")
    .map((c) => {
      const testId = typeof c.test_id === "string" ? c.test_id.trim() : "";
      const logUrl = testId
        ? `${cleanBase}/logs/?test-id=${encodeURIComponent(testId)}`
        : `${cleanBase}/diagnostics`;
      return {
        check_id: c.check_id,
        test_id: testId,
        status: c.status,
        error: redactText(c.error || c.summary || "check failed"),
        log_url: logUrl,
      };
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

export function extractSendMessageId(sendResult: unknown, fallbackId: string): string {
  if (typeof sendResult === "string" && sendResult.trim()) {
    return sendResult.trim();
  }
  if (sendResult && typeof sendResult === "object") {
    const rec = sendResult as Record<string, unknown>;
    for (const key of ["messageId", "message_id", "id"]) {
      const val = rec[key];
      if (typeof val === "string" && val.trim()) {
        return val.trim();
      }
    }
  }
  return fallbackId;
}

export function buildAlertEmailPayload(args: {
  fromEmail: string;
  toEmail: string;
  incidentId: string;
  report: DiagLoopReport;
  failingChecks: AlertFailingCheck[];
  runLogUrl: string;
}): SendEmailPayload {
  const { fromEmail, toEmail, incidentId, report, failingChecks, runLogUrl } = args;
  const firstCheck = failingChecks[0]?.check_id || "diagnostic";
  const subject = `[ALERT] dialtone.earth diagnostic failed (${failingChecks.length} check${failingChecks.length === 1 ? "" : "s"}: ${firstCheck})`;

  const lines = [
    "dialtone.earth diagnostic alert",
    "",
    `Status:      FAIL (${report.summary.failed} failed, ${report.summary.passed} passed, ${report.summary.total} total)`,
    `Incident ID: ${incidentId}`,
    `Loop ID:     ${report.loop_id}`,
    `Runner:      ${report.runner_node} (${report.source})`,
    `Checked at:  ${report.ended_at}`,
    `Run log:     ${runLogUrl}`,
    "",
    "Failing checks:",
    ...failingChecks.map(
      (c) => `- ${c.check_id} [${c.status.toUpperCase()}]: ${c.error}\n  Log: ${c.log_url}`,
    ),
    "",
    "Repeated failures in this incident are deduplicated. You will receive one recovery email when all checks pass again.",
  ];

  const rowsHtml = failingChecks
    .map(
      (c) =>
        `<tr><td style="padding:6px 8px;border:1px solid #333;"><code>${escapeHtml(c.check_id)}</code></td><td style="padding:6px 8px;border:1px solid #333;color:#ef4136;font-weight:700;">${escapeHtml(c.status.toUpperCase())}</td><td style="padding:6px 8px;border:1px solid #333;">${escapeHtml(c.error)}</td><td style="padding:6px 8px;border:1px solid #333;"><a href="${escapeHtml(c.log_url)}">view log</a></td></tr>`,
    )
    .join("");

  const html = `<!doctype html><html><body style="font-family:ui-monospace,Menlo,Consolas,monospace;background:#0c0c0c;color:#f0f0f0;padding:18px;">
<h2 style="margin:0 0 12px;color:#ef4136;">[ALERT] dialtone.earth diagnostic failed</h2>
<p style="margin:0 0 12px;">Incident <code>${escapeHtml(incidentId)}</code> opened on loop <code>${escapeHtml(report.loop_id)}</code> (${report.summary.failed} fail / ${report.summary.passed} pass / ${report.summary.total} total).</p>
<p style="margin:0 0 14px;">Run log: <a style="color:#fff;" href="${escapeHtml(runLogUrl)}">${escapeHtml(runLogUrl)}</a></p>
<table style="border-collapse:collapse;width:100%;font-size:12px;">
<thead><tr><th style="text-align:left;padding:6px 8px;border:1px solid #333;">Check</th><th style="text-align:left;padding:6px 8px;border:1px solid #333;">Status</th><th style="text-align:left;padding:6px 8px;border:1px solid #333;">Error</th><th style="text-align:left;padding:6px 8px;border:1px solid #333;">Log</th></tr></thead>
<tbody>${rowsHtml}</tbody>
</table>
<p style="margin:14px 0 0;color:#999;font-size:12px;">Further failures in this incident are deduplicated until recovery.</p>
</body></html>`;

  return {
    from: { email: fromEmail, name: "dialtone.earth alerts" },
    to: toEmail,
    subject,
    text: lines.join("\n"),
    html,
  };
}

export function buildRecoveryEmailPayload(args: {
  fromEmail: string;
  toEmail: string;
  prevIncident: AlertIncidentState;
  report: DiagLoopReport;
  runLogUrl: string;
}): SendEmailPayload {
  const { fromEmail, toEmail, prevIncident, report, runLogUrl } = args;
  const incidentId = prevIncident.incident_id || "unknown";
  const subject = `[RECOVERED] dialtone.earth diagnostic passing (incident ${incidentId})`;

  const prevChecks = (prevIncident.failing_checks || []).map((c) => c.check_id).join(", ") || "none";
  const lines = [
    "dialtone.earth diagnostic recovered",
    "",
    `Status:               PASS (${report.summary.passed} passed, ${report.summary.failed} failed, ${report.summary.total} total)`,
    `Incident ID:          ${incidentId}`,
    `Opened at:            ${prevIncident.opened_at || "unknown"}`,
    `Recovered at:         ${report.ended_at}`,
    `Consecutive failures: ${prevIncident.consecutive_failures}`,
    `Previously failing:   ${prevChecks}`,
    `Recovery loop:        ${report.loop_id}`,
    `Run log:              ${runLogUrl}`,
  ];

  const html = `<!doctype html><html><body style="font-family:ui-monospace,Menlo,Consolas,monospace;background:#0c0c0c;color:#f0f0f0;padding:18px;">
<h2 style="margin:0 0 12px;color:#2fd065;">[RECOVERED] dialtone.earth diagnostic passing</h2>
<p style="margin:0 0 10px;">Incident <code>${escapeHtml(incidentId)}</code> recovered after ${prevIncident.consecutive_failures} failing check run(s).</p>
<p style="margin:0 0 10px;">Previously failing: <code>${escapeHtml(prevChecks)}</code></p>
<p style="margin:0 0 10px;">Recovery loop: <code>${escapeHtml(report.loop_id)}</code> (${report.summary.passed} pass / ${report.summary.failed} fail / ${report.summary.total} total)</p>
<p style="margin:0;">Run log: <a style="color:#fff;" href="${escapeHtml(runLogUrl)}">${escapeHtml(runLogUrl)}</a></p>
</body></html>`;

  return {
    from: { email: fromEmail, name: "dialtone.earth alerts" },
    to: toEmail,
    subject,
    text: lines.join("\n"),
    html,
  };
}

export async function evaluateAndNotifyDiagnosticAlert(
  env: AlertEnv,
  report: DiagLoopReport,
  opts: AlertEvalOptions = {},
): Promise<AlertEvaluationOutcome> {
  const nowMs = opts.nowMs ?? (() => Date.now());
  const nowVal = nowMs();
  const nowIso = new Date(nowVal).toISOString();
  const baseUrl = (opts.baseUrl || DEFAULT_ALERT_BASE_URL).replace(/\/+$/, "");
  const kvKey = opts.kvKey || ALERT_INCIDENT_KV_KEY;
  const recipient = (env.OWNER_EMAIL ?? "").trim().toLowerCase() || DEFAULT_ALERT_RECIPIENT;
  const fromEmail = (env.MAGIC_LINK_FROM ?? "").trim() || "login@dialtone.earth";
  const runLogUrl = `${baseUrl}/diagnostics/runs/${encodeURIComponent(report.loop_id)}`;
  const failingChecks = extractFailingChecks(report.checks || [], baseUrl);
  const isFailing = report.status === "fail" || failingChecks.length > 0;
  const firstCheckLogUrl = failingChecks[0]?.log_url;

  const kv = env.DIALTONE_AUTH_TOKENS;
  const prev = (await readAlertIncidentState(kv, kvKey)) ?? defaultAlertIncidentState(nowIso);

  const sendFn =
    opts.sendEmail ??
    (env.SEND_EMAIL ? (payload: SendEmailPayload) => env.SEND_EMAIL!.send(payload) : null);

  // Case 1: Healthy -> Healthy (no alert)
  if (!isFailing && prev.status !== "failing") {
    const nextState: AlertIncidentState = {
      ...prev,
      status: "ok",
      last_checked_at: nowIso,
      last_loop_id: report.loop_id,
      consecutive_failures: 0,
      failing_checks: [],
      log_url: runLogUrl,
    };
    if (kv) await kv.put(kvKey, JSON.stringify(nextState));
    return {
      action: "none",
      sent: false,
      recipient,
      incident_id: null,
      loop_id: report.loop_id,
      log_url: runLogUrl,
      state: nextState,
    };
  }

  // Case 2: Failing -> Already failing (deduplicate!)
  if (isFailing && prev.status === "failing") {
    const nextState: AlertIncidentState = {
      ...prev,
      status: "failing",
      last_checked_at: nowIso,
      last_loop_id: report.loop_id,
      consecutive_failures: Math.max(1, prev.consecutive_failures) + 1,
      failing_checks: failingChecks,
      log_url: runLogUrl,
    };
    if (kv) await kv.put(kvKey, JSON.stringify(nextState));
    console.log(
      `${formatLogTs(nowVal)} WARN registry/worker/alerts.ts:300 alert deduped incident=${nextState.incident_id} failures=${nextState.consecutive_failures} loop=${report.loop_id}`,
    );
    return {
      action: "deduped",
      sent: false,
      recipient,
      incident_id: nextState.incident_id,
      loop_id: report.loop_id,
      log_url: runLogUrl,
      check_log_url: firstCheckLogUrl,
      state: nextState,
    };
  }

  // Case 3: Healthy -> Failing (open incident + send ONE alert email)
  if (isFailing) {
    const stamp = nowIso.replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z").replace("T", "-");
    const incidentId = `inc-${stamp}-${randomHex(3)}`;
    const payload = buildAlertEmailPayload({
      fromEmail,
      toEmail: recipient,
      incidentId,
      report,
      failingChecks,
      runLogUrl,
    });
    if (!sendFn) {
      const errMsg = "SEND_EMAIL binding is not configured";
      console.error(`${formatLogTs(nowVal)} ERROR registry/worker/alerts.ts:325 alert send failed: ${errMsg}`);
      return {
        action: "error",
        sent: false,
        recipient,
        subject: payload.subject,
        incident_id: incidentId,
        loop_id: report.loop_id,
        log_url: runLogUrl,
        check_log_url: firstCheckLogUrl,
        error: errMsg,
        state: prev,
      };
    }
    try {
      const sendRes = await sendFn(payload);
      const sentAt = new Date(nowMs()).toISOString();
      const messageId = extractSendMessageId(sendRes, `cf-alert-${incidentId}`);
      const nextState: AlertIncidentState = {
        status: "failing",
        incident_id: incidentId,
        opened_at: nowIso,
        last_checked_at: nowIso,
        last_alert_sent_at: sentAt,
        last_alert_message_id: messageId,
        last_recovery_sent_at: prev.last_recovery_sent_at,
        last_recovery_message_id: prev.last_recovery_message_id,
        last_loop_id: report.loop_id,
        consecutive_failures: 1,
        failing_checks: failingChecks,
        log_url: runLogUrl,
      };
      if (kv) await kv.put(kvKey, JSON.stringify(nextState));
      console.log(
        `${formatLogTs(nowVal)} ERROR registry/worker/alerts.ts:355 alert sent incident=${incidentId} message_id=${messageId} loop=${report.loop_id}`,
      );
      return {
        action: "alert_sent",
        sent: true,
        recipient,
        subject: payload.subject,
        sent_at: sentAt,
        message_id: messageId,
        incident_id: incidentId,
        loop_id: report.loop_id,
        log_url: runLogUrl,
        check_log_url: firstCheckLogUrl,
        state: nextState,
      };
    } catch (err) {
      const errMsg = redactText(err instanceof Error ? err.message : String(err));
      console.error(
        `${formatLogTs(nowVal)} ERROR registry/worker/alerts.ts:371 alert send failed incident=${incidentId} error=${errMsg}`,
      );
      return {
        action: "error",
        sent: false,
        recipient,
        subject: payload.subject,
        incident_id: incidentId,
        loop_id: report.loop_id,
        log_url: runLogUrl,
        check_log_url: firstCheckLogUrl,
        error: errMsg,
        state: prev,
      };
    }
  }

  // Case 4: Failing -> Passing (send ONE recovery email + close incident)
  const payload = buildRecoveryEmailPayload({
    fromEmail,
    toEmail: recipient,
    prevIncident: prev,
    report,
    runLogUrl,
  });
  if (!sendFn) {
    const errMsg = "SEND_EMAIL binding is not configured";
    console.error(`${formatLogTs(nowVal)} ERROR registry/worker/alerts.ts:395 recovery send failed: ${errMsg}`);
    return {
      action: "error",
      sent: false,
      recipient,
      subject: payload.subject,
      incident_id: prev.incident_id,
      loop_id: report.loop_id,
      log_url: runLogUrl,
      error: errMsg,
      state: prev,
    };
  }
  try {
    const sendRes = await sendFn(payload);
    const sentAt = new Date(nowMs()).toISOString();
    const messageId = extractSendMessageId(sendRes, `cf-recovery-${prev.incident_id || report.loop_id}`);
    const nextState: AlertIncidentState = {
      status: "ok",
      incident_id: null,
      opened_at: null,
      last_checked_at: nowIso,
      last_alert_sent_at: prev.last_alert_sent_at,
      last_alert_message_id: prev.last_alert_message_id,
      last_recovery_sent_at: sentAt,
      last_recovery_message_id: messageId,
      last_loop_id: report.loop_id,
      consecutive_failures: 0,
      failing_checks: [],
      log_url: runLogUrl,
    };
    if (kv) await kv.put(kvKey, JSON.stringify(nextState));
    console.log(
      `${formatLogTs(nowVal)} INFO registry/worker/alerts.ts:425 recovery sent incident=${prev.incident_id} message_id=${messageId} loop=${report.loop_id}`,
    );
    return {
      action: "recovery_sent",
      sent: true,
      recipient,
      subject: payload.subject,
      sent_at: sentAt,
      message_id: messageId,
      incident_id: prev.incident_id,
      loop_id: report.loop_id,
      log_url: runLogUrl,
      state: nextState,
    };
  } catch (err) {
    const errMsg = redactText(err instanceof Error ? err.message : String(err));
    console.error(
      `${formatLogTs(nowVal)} ERROR registry/worker/alerts.ts:440 recovery send failed incident=${prev.incident_id} error=${errMsg}`,
    );
    return {
      action: "error",
      sent: false,
      recipient,
      subject: payload.subject,
      incident_id: prev.incident_id,
      loop_id: report.loop_id,
      log_url: runLogUrl,
      error: errMsg,
      state: prev,
    };
  }
}
