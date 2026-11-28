import { clearUserPresence } from "./presence.ts";

export interface KvNamespaceBinding {
  get(key: string): Promise<string | null>;
  put(
    key: string,
    value: string,
    options?: { expirationTtl?: number },
  ): Promise<void>;
  delete(key: string): Promise<void>;
  list?(options?: {
    prefix?: string;
  }): Promise<{ keys: Array<{ name: string }> }>;
}

export interface SendEmailPayload {
  from: string | { email: string; name?: string };
  to: string | string[];
  subject: string;
  text: string;
  html?: string;
}

export interface SendEmailBinding {
  send(message: SendEmailPayload): Promise<unknown>;
}

export interface MagicLinkEnv {
  /** Workers KV namespace storing single-use magic-link nonces & rate limits */
  DIALTONE_AUTH_TOKENS?: KvNamespaceBinding;
  /** Cloudflare native send_email binding */
  SEND_EMAIL?: SendEmailBinding;
  /** 256-bit secret used for HMAC-SHA256 magic tokens and session cookies */
  SESSION_SIGNING_KEY?: string;
  /** JSON map of exact hostname -> array of authorized lowercase emails */
  MAGIC_LINK_ALLOWLIST?: string;
  /** Optional JSON map of login email -> verified destination email for delivery */
  MAGIC_LINK_DELIVERY_MAP?: string;
  /** Optional sender address, e.g. "login@dialtone.earth" */
  MAGIC_LINK_FROM?: string;
  /** Optional JSON map of node name -> base64 Ed25519 public key for agent login */
  AGENT_LOGIN_KEYS?: string;
}

export interface MagicLinkDeps {
  sendEmail?: (payload: SendEmailPayload) => Promise<unknown>;
  nowSec?: () => number;
}

export interface SessionCheckResult {
  valid: boolean;
  subject?: string;
  sessionId?: string;
  reason?: string;
}

export const SESSION_COOKIE_NAME = "dialtone_session";
const MAGIC_TOKEN_TTL_SEC = 600; // 10 minutes
const SESSION_TTL_SEC = 86_400; // 24 hours
const RATE_LIMIT_WINDOW_SEC = 600;
const RATE_LIMIT_MAX_SENDS = 5;
const AGENT_LOGIN_MAX_SKEW_SEC = 60;
const AGENT_NONCE_TTL_SEC = 180;

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const AGENT_NODE_RE = /^[a-zA-Z0-9._-]{1,64}$/;
const AGENT_NONCE_RE = /^[a-zA-Z0-9._-]{8,128}$/;
const SESSION_ID_RE = /^(?:[a-f0-9]{8,64}|agent-[a-zA-Z0-9._-]{1,64}(?:-[a-f0-9]{8,32})?)$/;

interface MagicTokenPayload {
  typ: "magic";
  sub: string;
  host: string;
  jti: string;
  iat: number;
  exp: number;
}

interface SessionTokenPayload {
  typ: "session";
  sub: string;
  host: string;
  sid?: string;
  iat: number;
  exp: number;
}

export function parseAllowlistMap(
  raw: string | undefined,
): Record<string, string[]> {
  if (!raw) return {};
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {};
    }
    const out: Record<string, string[]> = {};
    for (const [host, value] of Object.entries(parsed)) {
      const normalizedHost = host.trim().toLowerCase();
      if (!normalizedHost) continue;
      const items = Array.isArray(value)
        ? value
        : typeof value === "string"
          ? [value]
          : [];
      const emails = items
        .filter((item): item is string => typeof item === "string")
        .map((item) => item.trim().toLowerCase())
        .filter((item) => EMAIL_RE.test(item));
      if (emails.length > 0) {
        out[normalizedHost] = Array.from(new Set(emails));
      }
    }
    return out;
  } catch {
    return {};
  }
}

export function parseDeliveryMap(
  raw: string | undefined,
): Record<string, string> {
  if (!raw) return {};
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {};
    }
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(parsed)) {
      const fromKey = k.trim().toLowerCase();
      if (typeof v !== "string") continue;
      const toAddr = v.trim().toLowerCase();
      if (EMAIL_RE.test(fromKey) && EMAIL_RE.test(toAddr)) {
        out[fromKey] = toAddr;
      }
    }
    return out;
  } catch {
    return {};
  }
}

export function isMagicLinkEnabledForHost(
  env: MagicLinkEnv,
  host: string,
): boolean {
  const key = (env.SESSION_SIGNING_KEY ?? "").trim();
  if (key.length < 16) return false;
  const allowlist = parseAllowlistMap(env.MAGIC_LINK_ALLOWLIST);
  return (allowlist[host.toLowerCase()]?.length ?? 0) > 0;
}

export async function verifySessionCookie(
  request: Request,
  env: MagicLinkEnv,
  host: string,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<SessionCheckResult> {
  const secret = (env.SESSION_SIGNING_KEY ?? "").trim();
  if (secret.length < 16) {
    return { valid: false, reason: "session_not_configured" };
  }
  const token = extractCookie(request, SESSION_COOKIE_NAME);
  if (!token) {
    return { valid: false, reason: "no_session_cookie" };
  }

  const verified = await verifySignedToken<SessionTokenPayload>(
    token,
    secret,
    "session-v1",
  );
  if (!verified.valid || !verified.payload) {
    return { valid: false, reason: verified.reason ?? "invalid_session" };
  }

  const payload = verified.payload;
  if (payload.typ !== "session") {
    return { valid: false, reason: "wrong_token_type" };
  }
  if (typeof payload.exp !== "number" || payload.exp <= nowSec) {
    return { valid: false, reason: "session_expired" };
  }
  if (payload.host !== host.toLowerCase()) {
    return { valid: false, reason: "wrong_host" };
  }

  const allowlist = parseAllowlistMap(env.MAGIC_LINK_ALLOWLIST);
  const allowed = allowlist[host.toLowerCase()] ?? [];
  if (!allowed.includes(payload.sub.toLowerCase())) {
    return { valid: false, reason: "subject_not_allowlisted" };
  }

  const sessionId =
    typeof payload.sid === "string" && SESSION_ID_RE.test(payload.sid)
      ? payload.sid
      : `legacy-${payload.iat}`;

  return { valid: true, subject: payload.sub.toLowerCase(), sessionId };
}

export function parseAgentLoginKeys(
  raw: string | undefined,
): Record<string, string> {
  const trimmed = (raw ?? "").trim();
  if (!trimmed) return {};
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {};
    }
    const out: Record<string, string> = {};
    for (const [node, pub] of Object.entries(parsed)) {
      const cleanNode = node.trim();
      if (!AGENT_NODE_RE.test(cleanNode) || typeof pub !== "string") continue;
      const cleanPub = pub.trim();
      if (!cleanPub) continue;
      out[cleanNode] = cleanPub;
    }
    return out;
  } catch {
    return {};
  }
}

async function issueSessionCookie(opts: {
  subject: string;
  host: string;
  secret: string;
  isSecure: boolean;
  nowSec: number;
  sessionId?: string;
}): Promise<{ cookie: string; sessionId: string; exp: number }> {
  const sessionId = opts.sessionId ?? randomHex(12);
  const exp = opts.nowSec + SESSION_TTL_SEC;
  const sessionPayload: SessionTokenPayload = {
    typ: "session",
    sub: opts.subject.toLowerCase(),
    host: opts.host.toLowerCase(),
    sid: sessionId,
    iat: opts.nowSec,
    exp,
  };
  const sessionToken = await signToken(sessionPayload, opts.secret, "session-v1");
  const cookie = buildSessionCookie(sessionToken, SESSION_TTL_SEC, opts.isSecure);
  return { cookie, sessionId, exp };
}

export async function handleAuthRoute(
  request: Request,
  env: MagicLinkEnv,
  securityHeaders: Record<string, string>,
  deps: MagicLinkDeps = {},
): Promise<Response | null> {
  const url = new URL(request.url);
  const host = url.hostname.toLowerCase();
  const pathname = url.pathname;
  const nowSec = deps.nowSec ? deps.nowSec() : Math.floor(Date.now() / 1000);
  const isSecure =
    url.protocol === "https:" ||
    (host !== "127.0.0.1" && host !== "localhost");

  if (pathname === "/login") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return methodNotAllowed(securityHeaders);
    }
    const existing = await verifySessionCookie(request, env, host, nowSec);
    if (existing.valid) {
      return redirectResponse("/", securityHeaders);
    }
    const sent = url.searchParams.get("sent") === "1";
    const err = url.searchParams.get("error") ?? "";
    return htmlResponse(
      renderLoginPage({
        host,
        sent,
        errorCode: err,
        enabled: isMagicLinkEnabledForHost(env, host),
      }),
      200,
      securityHeaders,
    );
  }

  if (pathname === "/api/auth/request-link") {
    if (request.method !== "POST") {
      return methodNotAllowed(securityHeaders);
    }
    return handleRequestMagicLink(
      request,
      url,
      host,
      env,
      securityHeaders,
      deps,
      nowSec,
    );
  }

  if (pathname === "/auth/verify") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return methodNotAllowed(securityHeaders);
    }
    const token = (url.searchParams.get("token") ?? "").trim();
    const check = await validateMagicToken(token, env, host, nowSec, false);
    if (!check.valid || !check.payload) {
      return htmlResponse(
        renderVerifyPage({ host, valid: false }),
        400,
        securityHeaders,
      );
    }
    return htmlResponse(
      renderVerifyPage({
        host,
        valid: true,
        email: check.payload.sub,
        token,
      }),
      200,
      securityHeaders,
    );
  }

  if (pathname === "/api/auth/verify") {
    if (request.method !== "POST") {
      return methodNotAllowed(securityHeaders);
    }
    const body = await readFormOrJson(request);
    const token = (body.token ?? "").trim();
    const check = await validateMagicToken(token, env, host, nowSec, true);
    const wantsJson = prefersJson(request);
    if (!check.valid || !check.payload) {
      if (wantsJson) {
        return jsonAuthResponse(
          { error: "Sign-in link is invalid or expired" },
          401,
          securityHeaders,
        );
      }
      return redirectResponse("/login?error=invalid", securityHeaders);
    }

    const secret = (env.SESSION_SIGNING_KEY ?? "").trim();
    const { cookie } = await issueSessionCookie({
      subject: check.payload.sub,
      host,
      secret,
      isSecure,
      nowSec,
    });

    if (wantsJson) {
      const resp = jsonAuthResponse(
        {
          authenticated: true,
          subject: check.payload.sub,
          hostname: host,
        },
        200,
        securityHeaders,
      );
      resp.headers.append("Set-Cookie", cookie);
      return resp;
    }

    return redirectResponse("/", securityHeaders, cookie);
  }

  if (pathname === "/api/auth/me") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return methodNotAllowed(securityHeaders);
    }
    const existing = await verifySessionCookie(request, env, host, nowSec);
    if (!existing.valid || !existing.subject) {
      return jsonAuthResponse(
        { signed_in: false, subject: null, via: null },
        200,
        securityHeaders,
      );
    }
    const via = existing.sessionId?.startsWith("agent-") ? "agent" : "session";
    return jsonAuthResponse(
      {
        signed_in: true,
        subject: existing.subject,
        via,
        host,
        session_id: existing.sessionId,
      },
      200,
      securityHeaders,
    );
  }

  if (pathname === "/api/auth/agent-login") {
    if (request.method !== "POST") {
      return methodNotAllowed(securityHeaders);
    }
    return handleAgentLogin(request, host, env, securityHeaders, isSecure, nowSec);
  }

  if (pathname === "/auth/logout" || pathname === "/api/auth/logout") {
    if (
      pathname === "/api/auth/logout" &&
      request.method !== "POST"
    ) {
      return methodNotAllowed(securityHeaders);
    }
    if (
      pathname === "/auth/logout" &&
      request.method !== "GET" &&
      request.method !== "POST"
    ) {
      return methodNotAllowed(securityHeaders);
    }
    const existing = await verifySessionCookie(request, env, host, nowSec);
    if (existing.valid && existing.sessionId) {
      await clearUserPresence(env.DIALTONE_AUTH_TOKENS, host, existing.sessionId);
    }
    const clearCookie = buildSessionCookie("", 0, isSecure);
    if (prefersJson(request)) {
      const resp = jsonAuthResponse({ ok: true }, 200, securityHeaders);
      resp.headers.append("Set-Cookie", clearCookie);
      return resp;
    }
    return redirectResponse("/", securityHeaders, clearCookie);
  }

  return null;
}

async function handleRequestMagicLink(
  request: Request,
  url: URL,
  host: string,
  env: MagicLinkEnv,
  securityHeaders: Record<string, string>,
  deps: MagicLinkDeps,
  nowSec: number,
): Promise<Response> {
  const wantsJson = prefersJson(request);
  const body = await readFormOrJson(request);
  const email = (body.email ?? "").trim().toLowerCase();

  if (!EMAIL_RE.test(email)) {
    if (wantsJson) {
      return jsonAuthResponse(
        { error: "Please enter a valid email address." },
        400,
        securityHeaders,
      );
    }
    return redirectResponse("/login?error=email", securityHeaders);
  }

  const secret = (env.SESSION_SIGNING_KEY ?? "").trim();
  const allowlist = parseAllowlistMap(env.MAGIC_LINK_ALLOWLIST);
  const allowedEmails = allowlist[host] ?? [];
  const isAuthorized = secret.length >= 16 && allowedEmails.includes(email);

  if (isAuthorized) {
    const rateLimited = await checkAndIncrementRateLimit(
      env.DIALTONE_AUTH_TOKENS,
      host,
      email,
    );
    if (!rateLimited) {
      const jti = randomHex(16);
      const payload: MagicTokenPayload = {
        typ: "magic",
        sub: email,
        host,
        jti,
        iat: nowSec,
        exp: nowSec + MAGIC_TOKEN_TTL_SEC,
      };
      const token = await signToken(payload, secret, "magic-v1");

      if (env.DIALTONE_AUTH_TOKENS) {
        await env.DIALTONE_AUTH_TOKENS.put(
          `magic:${jti}`,
          JSON.stringify({ sub: email, host }),
          { expirationTtl: MAGIC_TOKEN_TTL_SEC },
        );
      }

      const verifyUrl = `${url.origin}/auth/verify?token=${encodeURIComponent(token)}`;
      const fromEmail =
        (env.MAGIC_LINK_FROM ?? "").trim() || "login@dialtone.earth";
      const deliveryMap = parseDeliveryMap(env.MAGIC_LINK_DELIVERY_MAP);
      const deliveryTo = deliveryMap[email] ?? email;
      const isAliased = deliveryTo !== email;
      const message: SendEmailPayload = {
        from: { email: fromEmail, name: "dialtone.earth" },
        to: deliveryTo,
        subject: isAliased
          ? `Sign in to ${host} (${email})`
          : `Sign in to ${host}`,
        text: [
          `Sign in to dialtone.earth (${host}) as ${email}`,
          "",
          "Open this single-use link to sign in (valid for 10 minutes):",
          verifyUrl,
          "",
          "If you did not request this sign-in link, you can safely ignore this email.",
        ].join("\n"),
        html: renderMagicLinkEmailHtml(host, email, verifyUrl),
      };

      try {
        if (deps.sendEmail) {
          await deps.sendEmail(message);
        } else if (env.SEND_EMAIL) {
          await env.SEND_EMAIL.send(message);
        } else {
          console.error("[auth] SEND_EMAIL binding is not configured");
        }
      } catch (err) {
        console.error(
          "[auth] failed to send magic link email:",
          err instanceof Error ? err.message : String(err),
        );
      }
    }
  }

  // Always return a uniform response so account membership cannot be enumerated.
  if (wantsJson) {
    return jsonAuthResponse(
      {
        ok: true,
        message: "If that email is authorized, a sign-in link has been sent.",
      },
      200,
      securityHeaders,
    );
  }
  return redirectResponse("/login?sent=1", securityHeaders);
}

async function validateMagicToken(
  token: string,
  env: MagicLinkEnv,
  host: string,
  nowSec: number,
  consume: boolean,
): Promise<{ valid: boolean; payload?: MagicTokenPayload; reason?: string }> {
  const secret = (env.SESSION_SIGNING_KEY ?? "").trim();
  if (!token || secret.length < 16) {
    return { valid: false, reason: "missing_token_or_key" };
  }

  const verified = await verifySignedToken<MagicTokenPayload>(
    token,
    secret,
    "magic-v1",
  );
  if (!verified.valid || !verified.payload) {
    return { valid: false, reason: verified.reason ?? "bad_signature" };
  }

  const payload = verified.payload;
  if (payload.typ !== "magic") {
    return { valid: false, reason: "wrong_token_type" };
  }
  if (typeof payload.exp !== "number" || payload.exp <= nowSec) {
    return { valid: false, reason: "expired" };
  }
  if (payload.host !== host.toLowerCase()) {
    return { valid: false, reason: "wrong_host" };
  }
  if (!payload.jti || !/^[a-f0-9]{16,64}$/.test(payload.jti)) {
    return { valid: false, reason: "invalid_jti" };
  }

  const allowlist = parseAllowlistMap(env.MAGIC_LINK_ALLOWLIST);
  const allowed = allowlist[host.toLowerCase()] ?? [];
  if (!allowed.includes(payload.sub.toLowerCase())) {
    return { valid: false, reason: "subject_not_allowlisted" };
  }

  if (env.DIALTONE_AUTH_TOKENS) {
    const kvKey = `magic:${payload.jti}`;
    const stored = await env.DIALTONE_AUTH_TOKENS.get(kvKey);
    if (!stored) {
      return { valid: false, reason: "already_used_or_expired" };
    }
    try {
      const parsed = JSON.parse(stored) as { sub?: string; host?: string };
      if (
        parsed.sub !== payload.sub.toLowerCase() ||
        parsed.host !== host.toLowerCase()
      ) {
        return { valid: false, reason: "nonce_mismatch" };
      }
    } catch {
      return { valid: false, reason: "corrupt_nonce" };
    }
    if (consume) {
      await env.DIALTONE_AUTH_TOKENS.delete(kvKey);
    }
  }

  return { valid: true, payload };
}

async function checkAndIncrementRateLimit(
  kv: KvNamespaceBinding | undefined,
  host: string,
  email: string,
): Promise<boolean> {
  if (!kv) return false;
  const key = `rl:${host}:${email}`;
  const raw = await kv.get(key);
  const count = raw ? Number.parseInt(raw, 10) : 0;
  if (Number.isFinite(count) && count >= RATE_LIMIT_MAX_SENDS) {
    return true;
  }
  const next = Number.isFinite(count) && count > 0 ? count + 1 : 1;
  await kv.put(key, String(next), { expirationTtl: RATE_LIMIT_WINDOW_SEC });
  return false;
}

async function signToken(
  payload: object,
  secret: string,
  domain: string,
): Promise<string> {
  const payloadB64 = encodeBase64Url(
    new TextEncoder().encode(JSON.stringify(payload)),
  );
  const key = await importHmacKey(secret, domain, ["sign"]);
  const sigBuf = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(`${domain}.${payloadB64}`),
  );
  const sigB64 = encodeBase64Url(new Uint8Array(sigBuf));
  return `${payloadB64}.${sigB64}`;
}

async function verifySignedToken<T>(
  token: string,
  secret: string,
  domain: string,
): Promise<{ valid: boolean; payload?: T; reason?: string }> {
  const parts = token.split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    return { valid: false, reason: "malformed_token" };
  }
  try {
    const key = await importHmacKey(secret, domain, ["verify"]);
    const signature = decodeBase64Url(parts[1]);
    const ok = await crypto.subtle.verify(
      "HMAC",
      key,
      signature,
      new TextEncoder().encode(`${domain}.${parts[0]}`),
    );
    if (!ok) {
      return { valid: false, reason: "bad_signature" };
    }
    const decoded = new TextDecoder().decode(decodeBase64Url(parts[0]));
    const payload = JSON.parse(decoded) as T;
    return { valid: true, payload };
  } catch {
    return { valid: false, reason: "verification_error" };
  }
}

async function importHmacKey(
  secret: string,
  domain: string,
  usages: Array<"sign" | "verify">,
): Promise<CryptoKey> {
  const material = new TextEncoder().encode(`${domain}:${secret}`);
  const derived = await crypto.subtle.digest("SHA-256", material);
  return crypto.subtle.importKey(
    "raw",
    derived,
    { name: "HMAC", hash: "SHA-256" },
    false,
    usages,
  );
}

function renderLoginPage(opts: {
  host: string;
  sent: boolean;
  errorCode: string;
  enabled: boolean;
}): string {
  const subtitle =
    opts.host !== "dialtone.earth" && opts.host.endsWith(".dialtone.earth")
      ? opts.host
      : "";

  let statusBanner = "";
  if (opts.sent) {
    statusBanner = `<p class="notice" role="status">Check your email for a sign-in link.</p>`;
  } else if (opts.errorCode === "invalid" || opts.errorCode === "expired") {
    statusBanner = `<p class="notice" role="alert">That sign-in link has expired or was already used. Request a new one.</p>`;
  } else if (opts.errorCode === "email") {
    statusBanner = `<p class="notice" role="alert">Enter a valid email address.</p>`;
  } else if (!opts.enabled) {
    statusBanner = `<p class="notice" role="status">Sign-in is not enabled on this hostname.</p>`;
  }

  return renderAuthShell(
    "dialtone.earth",
    `
      <div class="brand">
        <img src="/favicon.svg" alt="" width="28" height="28" />
        <div class="brand-text">
          <h1>dialtone.earth</h1>
          ${subtitle ? `<p class="sub">${escapeHtml(subtitle)}</p>` : ""}
        </div>
      </div>
      ${statusBanner}
      <form method="POST" action="/api/auth/request-link" class="auth-form">
        <label class="sr-only" for="email">Email address</label>
        <input
          id="email"
          name="email"
          type="email"
          inputmode="email"
          autocomplete="email"
          placeholder="Email address"
          required
          autofocus
        />
        <button type="submit">Send sign-in link</button>
      </form>
    `,
  );
}

function renderVerifyPage(opts: {
  host: string;
  valid: boolean;
  email?: string;
  token?: string;
}): string {
  if (!opts.valid || !opts.token) {
    return renderAuthShell(
      "dialtone.earth",
      `
        <div class="brand">
          <img src="/favicon.svg" alt="" width="28" height="28" />
          <div class="brand-text">
            <h1>dialtone.earth</h1>
            <p class="sub">${escapeHtml(opts.host)}</p>
          </div>
        </div>
        <p class="notice" role="alert">This sign-in link has expired or was already used.</p>
        <a class="btn-link" href="/login">Request a new link</a>
      `,
    );
  }

  return renderAuthShell(
    "dialtone.earth",
    `
      <div class="brand">
        <img src="/favicon.svg" alt="" width="28" height="28" />
        <div class="brand-text">
          <h1>dialtone.earth</h1>
          <p class="sub">${escapeHtml(opts.host)}</p>
        </div>
      </div>
      <p class="identity">${escapeHtml(opts.email ?? "")}</p>
      <form method="POST" action="/api/auth/verify" class="auth-form">
        <input type="hidden" name="token" value="${escapeHtml(opts.token)}" />
        <button type="submit">Continue to ${escapeHtml(opts.host)}</button>
      </form>
    `,
  );
}

function renderAuthShell(title: string, bodyHtml: string): string {
  return `<!doctype html>
<html lang="en" data-theme="dark">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <meta name="color-scheme" content="dark" />
    <meta name="theme-color" content="#0d0d0d" />
    <link rel="icon" href="/favicon.svg" type="image/svg+xml" />
    <title>${escapeHtml(title)}</title>
    <style>
      *, *::before, *::after { box-sizing: border-box; }
      :root {
        --bg: #0d0d0d;
        --panel: #151515;
        --border: #2a2a2a;
        --border-focus: #8a8a8a;
        --ink: #ececec;
        --muted: #8c8c8c;
        --btn-bg: #e6e6e6;
        --btn-bg-hover: #ffffff;
        --btn-ink: #0d0d0d;
      }
      html, body {
        margin: 0;
        min-height: 100%;
        background: var(--bg);
        color: var(--ink);
        font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace;
        -webkit-font-smoothing: antialiased;
      }
      body {
        min-height: 100vh;
        display: grid;
        place-items: center;
        padding: 24px;
      }
      main {
        width: 100%;
        max-width: 360px;
        background: var(--panel);
        border: 1px solid var(--border);
        border-radius: 10px;
        padding: 28px 24px;
      }
      .brand {
        display: flex;
        align-items: center;
        gap: 12px;
        margin-bottom: 22px;
      }
      .brand img {
        display: block;
        border-radius: 6px;
        flex: none;
      }
      .brand-text h1 {
        margin: 0;
        font-size: 1rem;
        font-weight: 600;
        letter-spacing: 0.04em;
        color: var(--ink);
      }
      .brand-text .sub {
        margin: 2px 0 0;
        font-size: 0.78rem;
        color: var(--muted);
      }
      .notice {
        margin: 0 0 16px;
        padding: 10px 12px;
        border: 1px solid var(--border);
        border-radius: 6px;
        background: #1c1c1c;
        color: #d4d4d4;
        font-size: 0.82rem;
        line-height: 1.45;
      }
      .identity {
        margin: 0 0 16px;
        color: var(--muted);
        font-size: 0.85rem;
        word-break: break-all;
      }
      .auth-form {
        display: flex;
        flex-direction: column;
        gap: 12px;
      }
      .sr-only {
        position: absolute;
        width: 1px;
        height: 1px;
        padding: 0;
        margin: -1px;
        overflow: hidden;
        clip: rect(0, 0, 0, 0);
        white-space: nowrap;
        border: 0;
      }
      input[type="email"] {
        width: 100%;
        height: 44px;
        padding: 0 12px;
        border: 1px solid var(--border);
        border-radius: 6px;
        background: #0d0d0d;
        color: var(--ink);
        font: inherit;
        font-size: 0.9rem;
        outline: none;
        transition: border-color 120ms ease;
      }
      input[type="email"]::placeholder {
        color: #6b6b6b;
      }
      input[type="email"]:focus {
        border-color: var(--border-focus);
      }
      button, .btn-link {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        width: 100%;
        height: 44px;
        padding: 0 14px;
        border: 1px solid #444444;
        border-radius: 6px;
        background: var(--btn-bg);
        color: var(--btn-ink);
        font: inherit;
        font-size: 0.88rem;
        font-weight: 600;
        letter-spacing: 0.02em;
        text-decoration: none;
        cursor: pointer;
        transition: background-color 120ms ease;
      }
      button:hover, .btn-link:hover {
        background: var(--btn-bg-hover);
      }
      button:focus-visible, .btn-link:focus-visible {
        outline: 2px solid #b5b5b5;
        outline-offset: 2px;
      }
    </style>
  </head>
  <body>
    <main>${bodyHtml}</main>
  </body>
</html>`;
}

function renderMagicLinkEmailHtml(
  host: string,
  email: string,
  verifyUrl: string,
): string {
  const safeHost = escapeHtml(host);
  const safeEmail = escapeHtml(email);
  const safeUrl = escapeHtml(verifyUrl);
  return `<!doctype html>
<html lang="en">
  <body style="margin:0;padding:32px 16px;background:#0d0d0d;color:#ececec;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;">
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:440px;margin:0 auto;background:#151515;border:1px solid #2a2a2a;border-radius:10px;">
      <tr>
        <td style="padding:28px 24px;">
          <div style="font-size:16px;font-weight:600;letter-spacing:0.04em;color:#ececec;margin-bottom:4px;">dialtone.earth</div>
          <div style="font-size:12px;color:#8c8c8c;margin-bottom:18px;">${safeHost} · ${safeEmail}</div>
          <a href="${safeUrl}" style="display:inline-block;padding:12px 20px;background:#e6e6e6;color:#0d0d0d;text-decoration:none;border-radius:6px;font-size:14px;font-weight:600;">Sign in to ${safeHost}</a>
          <p style="margin:20px 0 8px;font-size:12px;line-height:1.5;color:#8c8c8c;">This single-use link expires in 10 minutes. If you did not request it, you can ignore this email.</p>
          <p style="margin:0;font-size:11px;line-height:1.4;color:#666666;word-break:break-all;">${safeUrl}</p>
        </td>
      </tr>
    </table>
  </body>
</html>`;
}

async function readFormOrJson(
  request: Request,
): Promise<Record<string, string>> {
  const contentType = (request.headers.get("Content-Type") ?? "").toLowerCase();
  if (contentType.includes("application/json")) {
    try {
      const parsed: unknown = await request.json();
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        const out: Record<string, string> = {};
        for (const [k, v] of Object.entries(parsed)) {
          if (typeof v === "string") out[k] = v;
        }
        return out;
      }
    } catch {
      return {};
    }
    return {};
  }
  try {
    const text = await request.text();
    const params = new URLSearchParams(text);
    const out: Record<string, string> = {};
    for (const [k, v] of params.entries()) {
      out[k] = v;
    }
    return out;
  } catch {
    return {};
  }
}

function prefersJson(request: Request): boolean {
  const accept = (request.headers.get("Accept") ?? "").toLowerCase();
  const contentType = (request.headers.get("Content-Type") ?? "").toLowerCase();
  return (
    accept.includes("application/json") ||
    contentType.includes("application/json")
  );
}

function buildSessionCookie(
  value: string,
  maxAgeSec: number,
  isSecure: boolean,
): string {
  const parts = [
    `${SESSION_COOKIE_NAME}=${value}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${maxAgeSec}`,
  ];
  if (isSecure) {
    parts.push("Secure");
  }
  return parts.join("; ");
}

function extractCookie(request: Request, name: string): string {
  const header = request.headers.get("Cookie") ?? "";
  for (const part of header.split(";")) {
    const [k, ...rest] = part.trim().split("=");
    if (k === name) {
      return rest.join("=").trim();
    }
  }
  return "";
}

function htmlResponse(
  html: string,
  status: number,
  securityHeaders: Record<string, string>,
): Response {
  const headers = new Headers(securityHeaders);
  headers.set("Content-Type", "text/html; charset=utf-8");
  headers.set("Cache-Control", "private, no-store");
  return new Response(html, { status, headers });
}

function jsonAuthResponse(
  payload: unknown,
  status: number,
  securityHeaders: Record<string, string>,
): Response {
  const headers = new Headers(securityHeaders);
  headers.set("Content-Type", "application/json; charset=utf-8");
  headers.set("Cache-Control", "private, no-store");
  return new Response(JSON.stringify(payload), { status, headers });
}

function redirectResponse(
  location: string,
  securityHeaders: Record<string, string>,
  setCookie?: string,
): Response {
  const headers = new Headers(securityHeaders);
  headers.set("Location", location);
  headers.set("Cache-Control", "private, no-store");
  if (setCookie) {
    headers.append("Set-Cookie", setCookie);
  }
  return new Response(null, { status: 303, headers });
}

function methodNotAllowed(securityHeaders: Record<string, string>): Response {
  return jsonAuthResponse({ error: "Method not allowed" }, 405, securityHeaders);
}

function encodeBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function decodeBase64Url(input: string): Uint8Array<ArrayBuffer> {
  const padded =
    input.replace(/-/g, "+").replace(/_/g, "/") +
    "===".slice((input.length + 3) % 4);
  const binary = atob(padded);
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function decodeBase64Bytes(input: string): Uint8Array<ArrayBuffer> | null {
  const clean = input.trim();
  if (!clean) return null;
  try {
    const normalized = clean.replace(/-/g, "+").replace(/_/g, "/");
    const rem = normalized.length % 4;
    if (rem === 1) return null;
    const padded = rem === 0 ? normalized : normalized + "=".repeat(4 - rem);
    const binary = atob(padded);
    const buffer = new ArrayBuffer(binary.length);
    const bytes = new Uint8Array(buffer);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}

async function verifyEd25519Signature(
  publicKeyB64: string,
  message: string,
  signatureB64: string,
): Promise<boolean> {
  const pubBytes = decodeBase64Bytes(publicKeyB64);
  const sigBytes = decodeBase64Bytes(signatureB64);
  if (!pubBytes || pubBytes.length !== 32 || !sigBytes || sigBytes.length !== 64) {
    return false;
  }
  try {
    const key = await crypto.subtle.importKey(
      "raw",
      pubBytes,
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    return await crypto.subtle.verify(
      "Ed25519",
      key,
      sigBytes,
      new TextEncoder().encode(message),
    );
  } catch {
    return false;
  }
}

async function handleAgentLogin(
  request: Request,
  host: string,
  env: MagicLinkEnv,
  securityHeaders: Record<string, string>,
  isSecure: boolean,
  nowSec: number,
): Promise<Response> {
  const agentKeys = parseAgentLoginKeys(env.AGENT_LOGIN_KEYS);
  if (Object.keys(agentKeys).length === 0) {
    return jsonAuthResponse({ error: "Not found" }, 404, securityHeaders);
  }

  let parsed: unknown;
  try {
    parsed = await request.json();
  } catch {
    return jsonAuthResponse({ error: "Invalid request" }, 401, securityHeaders);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return jsonAuthResponse({ error: "Invalid request" }, 401, securityHeaders);
  }
  const body = parsed as Record<string, unknown>;
  const node = typeof body.node === "string" ? body.node.trim() : "";
  const bodyHost =
    typeof body.host === "string" ? body.host.trim().toLowerCase() : "";
  const ts =
    typeof body.ts === "number" && Number.isInteger(body.ts) ? body.ts : NaN;
  const nonce = typeof body.nonce === "string" ? body.nonce.trim() : "";
  const sig = typeof body.sig === "string" ? body.sig.trim() : "";

  if (
    !AGENT_NODE_RE.test(node) ||
    !bodyHost ||
    bodyHost !== host ||
    !Number.isFinite(ts) ||
    Math.abs(nowSec - ts) > AGENT_LOGIN_MAX_SKEW_SEC ||
    !AGENT_NONCE_RE.test(nonce) ||
    !sig
  ) {
    return jsonAuthResponse({ error: "Unauthorized" }, 401, securityHeaders);
  }

  const publicKeyB64 = agentKeys[node] ?? agentKeys[node.toLowerCase()];
  if (!publicKeyB64) {
    return jsonAuthResponse({ error: "Unauthorized" }, 401, securityHeaders);
  }

  const canonical = `agent-login-v1|${bodyHost}|${node}|${ts}|${nonce}`;
  const validSig = await verifyEd25519Signature(publicKeyB64, canonical, sig);
  if (!validSig) {
    return jsonAuthResponse({ error: "Unauthorized" }, 401, securityHeaders);
  }

  if (!env.DIALTONE_AUTH_TOKENS) {
    return jsonAuthResponse(
      { error: "Nonce store unavailable" },
      503,
      securityHeaders,
    );
  }
  const nonceKey = `agent-nonce:${nonce}`;
  const existingNonce = await env.DIALTONE_AUTH_TOKENS.get(nonceKey);
  if (existingNonce) {
    return jsonAuthResponse({ error: "Unauthorized" }, 401, securityHeaders);
  }
  await env.DIALTONE_AUTH_TOKENS.put(
    nonceKey,
    JSON.stringify({ node, host, ts }),
    { expirationTtl: AGENT_NONCE_TTL_SEC },
  );

  const secret = (env.SESSION_SIGNING_KEY ?? "").trim();
  const allowlist = parseAllowlistMap(env.MAGIC_LINK_ALLOWLIST);
  const allowed = allowlist[host] ?? [];
  const ownerEmail = allowed[0] ?? "";
  if (secret.length < 16 || !ownerEmail) {
    return jsonAuthResponse(
      { error: "Host sign-in not configured" },
      503,
      securityHeaders,
    );
  }

  const { cookie, sessionId, exp } = await issueSessionCookie({
    subject: ownerEmail,
    host,
    secret,
    isSecure,
    nowSec,
    sessionId: `agent-${node}-${randomHex(8)}`,
  });

  const resp = jsonAuthResponse(
    {
      ok: true,
      signed_in: true,
      authenticated: true,
      host,
      node,
      subject: ownerEmail,
      via: "agent",
      session_id: sessionId,
      exp,
      expires_at: new Date(exp * 1000).toISOString(),
    },
    200,
    securityHeaders,
  );
  resp.headers.append("Set-Cookie", cookie);
  return resp;
}

function randomHex(byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}
