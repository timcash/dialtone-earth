import { dirname, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(SCRIPT_DIR, "..", "..");

export const SKIP_EXIT_CODE = 77;

const PEM_BLOCK_RE =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;
const SSH_KEY_RE =
  /\b(ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp(?:256|384|521))\s+[A-Za-z0-9+/=]{24,}(?:\s+[^\s]+)?/g;
const URL_CRED_RE =
  /(\b(?:https?|wss?|postgres(?:ql)?|mysql|redis|amqp|nats):\/\/)([^/\s:@]+):([^/\s@]+)@/gi;
const MAGIC_LINK_RE = /https?:\/\/[^\s"'`]+\/auth\/verify\?[^\s"'`]+/gi;
const QUERY_SECRET_RE =
  /([?&](?:token|session|session_id|sig|signature|key|code|secret|auth)=)([^&\s"'`]+)/gi;
const HEADER_SECRET_RE =
  /((?:Authorization|Proxy-Authorization|X-Api-Key|X-Auth-Token|Cookie|Set-Cookie|Cf-Access-Jwt-Assertion)\s*:\s*)([^\r\n"']+)/gi;
const AUTH_SCHEME_RE = /\b(Bearer|Basic|Token)\s+([A-Za-z0-9._~+/=-]{8,})/gi;
const SESSION_COOKIE_RE =
  /\b(dialtone_session|cf_authorization|session_id)=([^;\s"'`]+)/gi;
const KV_SECRET_RE =
  /(\b[A-Z0-9_.-]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|AUTH_?KEY|SIGNING_?KEY|CREDENTIAL|CF_AUTHORIZATION|DIALTONE_SESSION|TICKET|INVITE)[A-Z0-9_.-]*\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s"'`,;]+)/gi;
const KNOWN_TOKEN_RE =
  /\b(?:ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{16,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{16,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;

function pad2(n) {
  return String(n).padStart(2, "0");
}

function pad3(n) {
  return String(n).padStart(3, "0");
}

/**
 * Formats a Date as local RFC3339 with milliseconds and numeric UTC offset,
 * e.g. 2026-11-28T18:33:51.519-08:00.
 */
export function formatLocalRfc3339Ms(date = new Date()) {
  const year = date.getFullYear();
  const month = pad2(date.getMonth() + 1);
  const day = pad2(date.getDate());
  const hour = pad2(date.getHours());
  const min = pad2(date.getMinutes());
  const sec = pad2(date.getSeconds());
  const ms = pad3(date.getMilliseconds());
  const offsetMin = -date.getTimezoneOffset();
  const sign = offsetMin >= 0 ? "+" : "-";
  const absOffset = Math.abs(offsetMin);
  const offH = pad2(Math.floor(absOffset / 60));
  const offM = pad2(absOffset % 60);
  return `${year}-${month}-${day}T${hour}:${min}:${sec}.${ms}${sign}${offH}:${offM}`;
}

export function sanitizeAndRedact(raw) {
  let text = String(raw ?? "")
    .replace(/\r\n|\r|\n/g, " ")
    .replace(/\u2014/g, "--")
    .replace(/\u2013/g, "-")
    .replace(/\u00b7/g, "-")
    .replace(/\u2026/g, "...")
    .replace(/\u2714/g, "ok")
    .replace(/\u2716/g, "FAIL")
    .replace(/\u2139/g, "info")
    .replace(/\u2192/g, "->")
    .replace(/\u25c0/g, "<")
    .replace(/\u25b6/g, ">")
    .trim();
  if (!text) return "";

  const owner = (process.env.OWNER_EMAIL || "timcash@gmail.com").trim().toLowerCase();
  text = text
    .replace(PEM_BLOCK_RE, "[PRIVATE KEY [REDACTED]]")
    .replace(SSH_KEY_RE, "$1 [REDACTED]")
    .replace(URL_CRED_RE, "$1$2:[REDACTED]@")
    .replace(MAGIC_LINK_RE, "[REDACTED_MAGIC_LINK]")
    .replace(QUERY_SECRET_RE, "$1[REDACTED]")
    .replace(HEADER_SECRET_RE, "$1[REDACTED]")
    .replace(AUTH_SCHEME_RE, "$1 [REDACTED]")
    .replace(SESSION_COOKIE_RE, "$1=[REDACTED]")
    .replace(KV_SECRET_RE, "$1[REDACTED]")
    .replace(KNOWN_TOKEN_RE, "[REDACTED]")
    .replace(EMAIL_RE, (addr) => (addr.toLowerCase() === owner ? addr : "[REDACTED_EMAIL]"));
  return text;
}

function normalizeStackFile(rawPath) {
  let filePath = rawPath.trim();
  if (filePath.startsWith("file://")) {
    try {
      filePath = fileURLToPath(filePath);
    } catch {
      filePath = filePath.replace(/^file:\/+/, "");
    }
  }
  const rel = relative(REPO_ROOT, filePath).replace(/\\/g, "/");
  if (rel && !rel.startsWith("..") && !rel.startsWith("/")) {
    return rel;
  }
  const slash = filePath.replace(/\\/g, "/");
  const idx = slash.lastIndexOf("/");
  return idx >= 0 ? slash.slice(idx + 1) : slash;
}

/**
 * Extracts the first caller file:line outside qa-log.mjs from an Error stack.
 */
export function callerFileLine(err = null) {
  const stack = (err instanceof Error && err.stack ? err.stack : new Error().stack) || "";
  const lines = stack.split("\n").slice(1);
  for (const frame of lines) {
    const m =
      /\(([^()]+):(\d+):(\d+)\)\s*$/.exec(frame) ||
      /at\s+([^\s()]+):(\d+):(\d+)\s*$/.exec(frame);
    if (!m) continue;
    const rawFile = m[1];
    if (rawFile.startsWith("node:") || rawFile.includes("qa-log.mjs")) continue;
    return `${normalizeStackFile(rawFile)}:${m[2]}`;
  }
  return "qa-script.mjs:1";
}

export function emitLog(level, message, fileLine = null) {
  const lvl =
    level === "DEBUG" || level === "WARN" || level === "ERROR" ? level : "INFO";
  const src = fileLine || callerFileLine();
  const clean = sanitizeAndRedact(message);
  if (!clean) return;
  process.stdout.write(`${formatLocalRfc3339Ms()} ${lvl} ${src} ${clean}\n`);
}

export function logDebug(message, fileLine = null) {
  emitLog("DEBUG", message, fileLine || callerFileLine());
}

export function logInfo(message, fileLine = null) {
  emitLog("INFO", message, fileLine || callerFileLine());
}

export function logWarn(message, fileLine = null) {
  emitLog("WARN", message, fileLine || callerFileLine());
}

export function logError(message, fileLine = null) {
  emitLog("ERROR", message, fileLine || callerFileLine());
}

export class LoggedCheckError extends Error {
  constructor(message, fileLine) {
    super(message);
    this.name = "LoggedCheckError";
    this.fileLine = fileLine;
    this.alreadyLogged = true;
  }
}

export class SkipTestError extends Error {
  constructor(reason, fileLine = null) {
    super(reason);
    this.name = "SkipTestError";
    this.reason = reason;
    this.fileLine = fileLine || callerFileLine();
  }
}

/**
 * Asserts actual === expected; on failure logs a single ERROR line at the exact
 * caller file:line with expected vs actual and step duration, then throws.
 */
export function checkEqual(step, target, actual, expected, durationMs = null) {
  if (actual === expected) return;
  const src = callerFileLine();
  const durPart = durationMs === null ? "" : ` duration_ms=${Math.round(durationMs)}`;
  const msg = `step=${step} ${target} expected=${JSON.stringify(expected)} actual=${JSON.stringify(actual)}${durPart}`;
  emitLog("ERROR", msg, src);
  throw new LoggedCheckError(msg, src);
}

/**
 * Asserts a boolean condition; on failure logs a single ERROR line at the exact
 * caller file:line with expected vs actual description and step duration, then throws.
 */
export function checkOk(step, target, cond, expectedDesc, actualDesc, durationMs = null) {
  if (cond) return;
  const src = callerFileLine();
  const durPart = durationMs === null ? "" : ` duration_ms=${Math.round(durationMs)}`;
  const msg = `step=${step} ${target} expected=${expectedDesc} actual=${actualDesc}${durPart}`;
  emitLog("ERROR", msg, src);
  throw new LoggedCheckError(msg, src);
}
