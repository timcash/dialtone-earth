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
export const CLAIM_COOKIE_NAME = "dialtone_auth_claim";
const MAGIC_TOKEN_TTL_SEC = 600; // 10 minutes
const PENDING_LOGIN_TTL_SEC = 600; // 10 minutes
const SESSION_TTL_SEC = 86_400; // 24 hours
const RATE_LIMIT_WINDOW_SEC = 600;
const RATE_LIMIT_MAX_SENDS = 5;
const AGENT_LOGIN_MAX_SKEW_SEC = 60;
const AGENT_NONCE_TTL_SEC = 180;

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const AGENT_NODE_RE = /^[a-zA-Z0-9._-]{1,64}$/;
const AGENT_NONCE_RE = /^[a-zA-Z0-9._-]{8,128}$/;
const SESSION_ID_RE = /^(?:[a-f0-9]{8,64}|agent-[a-zA-Z0-9._-]{1,64}(?:-[a-f0-9]{8,32})?)$/;
const PENDING_ID_RE = /^[a-f0-9]{32,64}$/;
const CLAIM_SECRET_RE = /^[a-f0-9]{32,128}$/;
const PENDING_STATUS_PATH_RE = /^\/api\/auth\/pending\/([a-f0-9]{32,64})$/;
const PENDING_CLAIM_PATH_RE = /^\/api\/auth\/pending\/([a-f0-9]{32,64})\/claim$/;

interface MagicTokenPayload {
  typ: "magic";
  sub: string;
  host: string;
  jti: string;
  pid?: string;
  iat: number;
  exp: number;
}

interface PendingLoginRecord {
  status: "pending" | "approved" | "claimed";
  claim_hash?: string;
  sub?: string;
  host: string;
  next?: string;
  jti?: string;
  decoy?: boolean;
  iat: number;
  exp: number;
  approved_at?: number;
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
    const claimCookie = sent ? parseClaimCookie(request) : null;
    return htmlResponse(
      renderLoginPage({
        host,
        sent,
        errorCode: err,
        enabled: isMagicLinkEnabledForHost(env, host),
        pendingId: claimCookie?.pendingId ?? "",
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
      isSecure,
      nowSec,
    );
  }

  if (pathname.startsWith("/api/auth/pending/")) {
    const claimMatch = PENDING_CLAIM_PATH_RE.exec(pathname);
    if (claimMatch) {
      if (request.method !== "POST") {
        return methodNotAllowed(securityHeaders);
      }
      return handlePendingClaim(
        request,
        claimMatch[1],
        host,
        env,
        securityHeaders,
        isSecure,
        nowSec,
      );
    }
    const statusMatch = PENDING_STATUS_PATH_RE.exec(pathname);
    if (statusMatch) {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return methodNotAllowed(securityHeaders);
      }
      return handlePendingStatus(
        statusMatch[1],
        host,
        env,
        securityHeaders,
        nowSec,
      );
    }
    if (request.method === "GET" || request.method === "HEAD") {
      return jsonAuthResponse({ status: "expired" }, 200, securityHeaders);
    }
    return jsonAuthResponse({ error: "Invalid pending sign-in id" }, 400, securityHeaders);
  }

  if (pathname === "/auth/auto-verify.js") {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return methodNotAllowed(securityHeaders);
    }
    return new Response(renderAutoVerifyScript(), {
      status: 200,
      headers: {
        ...securityHeaders,
        "Content-Type": "application/javascript; charset=utf-8",
        "Cache-Control": "private, no-store",
      },
    });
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
    const wantsCrosstab = body.crosstab === "1";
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

    const pid = typeof check.payload.pid === "string" ? check.payload.pid.trim() : "";
    if (
      wantsCrosstab &&
      pid &&
      PENDING_ID_RE.test(pid) &&
      env.DIALTONE_AUTH_TOKENS
    ) {
      const pendingKey = `pending:${pid}`;
      const rawPending = await env.DIALTONE_AUTH_TOKENS.get(pendingKey);
      const claimCookie = parseClaimCookie(request);
      if (rawPending && claimCookie && claimCookie.pendingId === pid) {
        let pendingRec: PendingLoginRecord | null = null;
        try {
          pendingRec = JSON.parse(rawPending) as PendingLoginRecord;
        } catch {
          pendingRec = null;
        }
        if (
          pendingRec &&
          !pendingRec.decoy &&
          pendingRec.status === "pending" &&
          pendingRec.host === host &&
          pendingRec.exp > nowSec &&
          pendingRec.sub?.toLowerCase() === check.payload.sub.toLowerCase() &&
          typeof pendingRec.claim_hash === "string"
        ) {
          const gotHash = await sha256Hex(claimCookie.claimSecret);
          if (constantTimeEqual(gotHash, pendingRec.claim_hash)) {
            const approvedRec: PendingLoginRecord = {
              ...pendingRec,
              status: "approved",
              approved_at: nowSec,
            };
            await env.DIALTONE_AUTH_TOKENS.put(
              pendingKey,
              JSON.stringify(approvedRec),
              { expirationTtl: Math.max(60, pendingRec.exp - nowSec) },
            );
            const destination = pendingRec.next || "/";
            if (wantsJson) {
              return jsonAuthResponse(
                {
                  ok: true,
                  mode: "approved",
                  pending_id: pid,
                  next: destination,
                },
                200,
                securityHeaders,
              );
            }
            return htmlResponse(
              renderApprovedClosePage(host),
              200,
              securityHeaders,
            );
          }
        }
      }
    }

    // Fallback or direct verify: consume any associated pending record so the link remains single-use.
    if (pid && PENDING_ID_RE.test(pid) && env.DIALTONE_AUTH_TOKENS) {
      await env.DIALTONE_AUTH_TOKENS.delete(`pending:${pid}`);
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
          ok: true,
          mode: "direct",
          authenticated: true,
          subject: check.payload.sub,
          hostname: host,
          next: "/",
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
  isSecure: boolean,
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

  const pendingId = randomHex(16);
  const claimSecret = randomHex(32);
  const claimHash = await sha256Hex(claimSecret);
  const claimCookie = buildClaimCookie(
    `${pendingId}.${claimSecret}`,
    PENDING_LOGIN_TTL_SEC,
    isSecure,
  );
  let storedPending = false;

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
        pid: pendingId,
        iat: nowSec,
        exp: nowSec + MAGIC_TOKEN_TTL_SEC,
      };
      const token = await signToken(payload, secret, "magic-v1");

      if (env.DIALTONE_AUTH_TOKENS) {
        await env.DIALTONE_AUTH_TOKENS.put(
          `magic:${jti}`,
          JSON.stringify({ sub: email, host, pid: pendingId }),
          { expirationTtl: MAGIC_TOKEN_TTL_SEC },
        );
        const pendingRec: PendingLoginRecord = {
          status: "pending",
          claim_hash: claimHash,
          sub: email,
          host,
          next: "/",
          jti,
          iat: nowSec,
          exp: nowSec + PENDING_LOGIN_TTL_SEC,
        };
        await env.DIALTONE_AUTH_TOKENS.put(
          `pending:${pendingId}`,
          JSON.stringify(pendingRec),
          { expirationTtl: PENDING_LOGIN_TTL_SEC },
        );
        storedPending = true;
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

  // Store a non-approvable decoy pending record so unauthorized requests cannot
  // be distinguished from authorized ones via GET /api/auth/pending/<id>.
  if (!storedPending && env.DIALTONE_AUTH_TOKENS) {
    const decoyRec: PendingLoginRecord = {
      status: "pending",
      claim_hash: claimHash,
      decoy: true,
      host,
      iat: nowSec,
      exp: nowSec + PENDING_LOGIN_TTL_SEC,
    };
    await env.DIALTONE_AUTH_TOKENS.put(
      `pending:${pendingId}`,
      JSON.stringify(decoyRec),
      { expirationTtl: PENDING_LOGIN_TTL_SEC },
    );
  }

  // Always return a uniform response so account membership cannot be enumerated.
  if (wantsJson) {
    const resp = jsonAuthResponse(
      {
        ok: true,
        message: "If that email is authorized, a sign-in link has been sent.",
        pending_id: pendingId,
        expires_in: PENDING_LOGIN_TTL_SEC,
      },
      200,
      securityHeaders,
    );
    resp.headers.append("Set-Cookie", claimCookie);
    return resp;
  }
  return redirectResponse("/login?sent=1", securityHeaders, claimCookie);
}

async function handlePendingStatus(
  pendingId: string,
  host: string,
  env: MagicLinkEnv,
  securityHeaders: Record<string, string>,
  nowSec: number,
): Promise<Response> {
  if (!PENDING_ID_RE.test(pendingId) || !env.DIALTONE_AUTH_TOKENS) {
    return jsonAuthResponse({ status: "expired" }, 200, securityHeaders);
  }
  const raw = await env.DIALTONE_AUTH_TOKENS.get(`pending:${pendingId}`);
  if (!raw) {
    return jsonAuthResponse({ status: "expired" }, 200, securityHeaders);
  }
  let rec: PendingLoginRecord;
  try {
    rec = JSON.parse(raw) as PendingLoginRecord;
  } catch {
    return jsonAuthResponse({ status: "expired" }, 200, securityHeaders);
  }
  if (
    rec.host !== host ||
    typeof rec.exp !== "number" ||
    rec.exp <= nowSec ||
    rec.status === "claimed"
  ) {
    return jsonAuthResponse({ status: "expired" }, 200, securityHeaders);
  }
  if (rec.status === "approved" && !rec.decoy) {
    return jsonAuthResponse({ status: "approved" }, 200, securityHeaders);
  }
  return jsonAuthResponse({ status: "pending" }, 200, securityHeaders);
}

async function handlePendingClaim(
  request: Request,
  pendingId: string,
  host: string,
  env: MagicLinkEnv,
  securityHeaders: Record<string, string>,
  isSecure: boolean,
  nowSec: number,
): Promise<Response> {
  if (!PENDING_ID_RE.test(pendingId)) {
    return jsonAuthResponse({ error: "Invalid pending sign-in id" }, 400, securityHeaders);
  }
  if (!env.DIALTONE_AUTH_TOKENS) {
    return jsonAuthResponse({ error: "Pending store unavailable" }, 503, securityHeaders);
  }
  const pendingKey = `pending:${pendingId}`;
  const raw = await env.DIALTONE_AUTH_TOKENS.get(pendingKey);
  if (!raw) {
    return jsonAuthResponse(
      { error: "Pending sign-in expired", status: "expired" },
      410,
      securityHeaders,
    );
  }
  let rec: PendingLoginRecord;
  try {
    rec = JSON.parse(raw) as PendingLoginRecord;
  } catch {
    return jsonAuthResponse(
      { error: "Pending sign-in expired", status: "expired" },
      410,
      securityHeaders,
    );
  }
  if (rec.host !== host || typeof rec.exp !== "number" || rec.exp <= nowSec) {
    return jsonAuthResponse(
      { error: "Pending sign-in expired", status: "expired" },
      410,
      securityHeaders,
    );
  }
  if (rec.status === "claimed") {
    return jsonAuthResponse(
      { error: "Pending sign-in already claimed", status: "claimed" },
      409,
      securityHeaders,
    );
  }
  if (rec.decoy || !rec.sub || !rec.claim_hash) {
    return jsonAuthResponse(
      { error: "Browser claim verification failed" },
      403,
      securityHeaders,
    );
  }

  const claimCookie = parseClaimCookie(request);
  if (!claimCookie || claimCookie.pendingId !== pendingId) {
    return jsonAuthResponse(
      { error: "Browser claim verification failed" },
      403,
      securityHeaders,
    );
  }
  const gotHash = await sha256Hex(claimCookie.claimSecret);
  if (!constantTimeEqual(gotHash, rec.claim_hash)) {
    return jsonAuthResponse(
      { error: "Browser claim verification failed" },
      403,
      securityHeaders,
    );
  }
  if (rec.status !== "approved") {
    return jsonAuthResponse(
      { error: "Sign-in has not been approved yet", status: "pending" },
      409,
      securityHeaders,
    );
  }

  const secret = (env.SESSION_SIGNING_KEY ?? "").trim();
  const allowlist = parseAllowlistMap(env.MAGIC_LINK_ALLOWLIST);
  const allowed = allowlist[host] ?? [];
  const subject = rec.sub.toLowerCase();
  if (secret.length < 16 || !allowed.includes(subject)) {
    return jsonAuthResponse(
      { error: "Account is no longer authorized" },
      403,
      securityHeaders,
    );
  }

  // Mark claimed immediately (single-use) and strip sensitive fields from KV.
  const claimedRec: PendingLoginRecord = {
    status: "claimed",
    host,
    iat: rec.iat,
    exp: rec.exp,
  };
  await env.DIALTONE_AUTH_TOKENS.put(
    pendingKey,
    JSON.stringify(claimedRec),
    { expirationTtl: Math.max(60, rec.exp - nowSec) },
  );

  const { cookie } = await issueSessionCookie({
    subject,
    host,
    secret,
    isSecure,
    nowSec,
  });
  const clearClaim = buildClaimCookie("", 0, isSecure);
  const destination = rec.next || "/";

  const resp = jsonAuthResponse(
    {
      ok: true,
      authenticated: true,
      signed_in: true,
      subject,
      hostname: host,
      next: destination,
    },
    200,
    securityHeaders,
  );
  resp.headers.append("Set-Cookie", cookie);
  resp.headers.append("Set-Cookie", clearClaim);
  return resp;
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
  pendingId?: string;
}): string {
  const isStaging = opts.host.toLowerCase() === "test.dialtone.earth";
  let statusBanner = "";
  if (opts.sent) {
    statusBanner = `<p class="notice is-ok" role="status">Check your email for a sign-in link. This page will sign in automatically once you click it.</p>`;
  } else if (opts.errorCode === "invalid" || opts.errorCode === "expired") {
    statusBanner = `<p class="notice is-err" role="alert">That sign-in link has expired or was already used. Request a new one.</p>`;
  } else if (opts.errorCode === "email") {
    statusBanner = `<p class="notice is-err" role="alert">Enter a valid email address.</p>`;
  } else if (!opts.enabled) {
    statusBanner = `<p class="notice" role="status">Sign-in is not enabled on this hostname.</p>`;
  }

  const pendingAttr =
    opts.sent && opts.pendingId && PENDING_ID_RE.test(opts.pendingId)
      ? ` data-pending-id="${escapeHtml(opts.pendingId)}"`
      : "";

  return renderAuthShell({
    title: `DIALTONE // EARTH — ${opts.host}`,
    host: opts.host,
    badge: isStaging ? "STAGING AUTH" : "MESH AUTH",
    caption: isStaging
      ? "Owner magic-link sign-in for live test dashboard & deploy."
      : "Single-use passwordless email link for private mesh access.",
    backHref: isStaging ? "https://dialtone.earth/" : "/",
    backLabel: isStaging ? "dialtone.earth" : "overview",
    bodyHtml: `
      <div class="card-head">
        <span class="card-kicker">${isStaging ? "OWNER SIGN IN" : "SIGN IN"}</span>
        <span class="card-host">${escapeHtml(opts.host)}</span>
      </div>
      <div id="auth-status-region" data-next="/"${pendingAttr}>${statusBanner}</div>
      <form method="POST" action="/api/auth/request-link" class="auth-form" data-auth-request-form="1">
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
      <script src="/auth/auto-verify.js" defer></script>
    `,
  });
}

function renderApprovedClosePage(host: string): string {
  return renderAuthShell({
    title: `DIALTONE // EARTH — ${host}`,
    host,
    badge: "SIGNED IN",
    caption: "Sign-in approved for your original tab.",
    backHref: "/",
    backLabel: "open app",
    bodyHtml: `
      <div class="card-head">
        <span class="card-kicker">SIGNED IN</span>
        <span class="card-host">${escapeHtml(host)}</span>
      </div>
      <p class="notice is-ok" role="status" data-auth-state="signed-in-other-tab">You're signed in. You can close this tab.</p>
    `,
  });
}

function renderVerifyPage(opts: {
  host: string;
  valid: boolean;
  email?: string;
  token?: string;
}): string {
  const isStaging = opts.host.toLowerCase() === "test.dialtone.earth";
  if (!opts.valid || !opts.token) {
    return renderAuthShell({
      title: `DIALTONE // EARTH — ${opts.host}`,
      host: opts.host,
      badge: "LINK EXPIRED",
      caption: "Magic links expire after 10 minutes or a single sign-in.",
      backHref: "/login",
      backLabel: "sign in",
      bodyHtml: `
        <div class="card-head">
          <span class="card-kicker">VERIFY LINK</span>
          <span class="card-host">${escapeHtml(opts.host)}</span>
        </div>
        <p class="notice is-err" role="alert">This sign-in link has expired or was already used.</p>
        <a class="btn-link" href="/login">Request a new link</a>
      `,
    });
  }

  return renderAuthShell({
    title: `DIALTONE // EARTH — ${opts.host}`,
    host: opts.host,
    badge: isStaging ? "STAGING VERIFY" : "MESH VERIFY",
    caption: `Completing single-use magic-link session for ${opts.host}.`,
    backHref: "/login",
    backLabel: "sign in",
    bodyHtml: `
      <div class="card-head">
        <span class="card-kicker">VERIFY SESSION</span>
        <span class="card-host">${escapeHtml(opts.host)}</span>
      </div>
      <p class="identity">${escapeHtml(opts.email ?? "")}</p>
      <div id="verify-status-region"></div>
      <form method="POST" action="/api/auth/verify" class="auth-form" data-auto-submit="1">
        <input type="hidden" name="token" value="${escapeHtml(opts.token)}" />
        <button type="submit">Signing in to ${escapeHtml(opts.host)}…</button>
      </form>
      <script src="/auth/auto-verify.js" defer></script>
    `,
  });
}

function renderAutoVerifyScript(): string {
  return `(function(){
var CHANNEL_NAME="dialtone-auth-pending";
var STORAGE_PREFIX="dialtone_auth_pending:";
var FALLBACK_WAIT_MS=3000;
function openChannel(){try{return typeof BroadcastChannel==="function"?new BroadcastChannel(CHANNEL_NAME):null;}catch(_){return null;}}
function notifyTabs(ch,type,pid){
  try{if(ch)ch.postMessage({type:type,pending_id:pid});}catch(_){}
  try{var k=STORAGE_PREFIX+pid;localStorage.setItem(k,type+":"+Date.now());localStorage.removeItem(k);}catch(_){}
}
function setNotice(container,text,cls,state){
  if(!container)return;
  container.textContent="";
  var p=document.createElement("p");
  p.className=cls||"notice";
  p.setAttribute("role",cls&&cls.indexOf("is-err")>=0?"alert":"status");
  if(state)p.setAttribute("data-auth-state",state);
  p.textContent=text;
  container.appendChild(p);
}
function startPendingWatcher(pendingId,nextPath,statusEl,expiresInSec){
  if(!pendingId)return;
  var stopped=false,claiming=false,polls=0;
  var deadline=Date.now()+Math.max(30,(expiresInSec||600))*1000;
  var timer=null;
  var ch=openChannel();
  function cleanup(){
    stopped=true;
    if(timer){clearTimeout(timer);timer=null;}
    if(ch){try{ch.close();}catch(_){}}
    window.removeEventListener("storage",onStorage);
  }
  function attemptClaim(){
    if(stopped||claiming)return;
    claiming=true;
    fetch("/api/auth/pending/"+encodeURIComponent(pendingId)+"/claim",{
      method:"POST",
      credentials:"same-origin",
      headers:{"Accept":"application/json"}
    }).then(function(res){
      return res.json().catch(function(){return {};}).then(function(data){return {ok:res.ok,status:res.status,data:data};});
    }).then(function(r){
      if(r.ok&&r.data&&r.data.authenticated){
        notifyTabs(ch,"claimed",pendingId);
        cleanup();
        setNotice(statusEl,"Signed in. Opening your session…","notice is-ok","signed-in");
        window.location.replace((r.data&&r.data.next)||nextPath||"/");
        return;
      }
      claiming=false;
      if(r.status===409&&r.data&&r.data.status==="pending"){
        schedulePoll();
        return;
      }
      if(r.status===410||r.status===409){
        cleanup();
        setNotice(statusEl,"That sign-in link has expired or was already used. Request a new one.","notice is-err","expired");
      }
    }).catch(function(){
      claiming=false;
      schedulePoll();
    });
  }
  function pollOnce(){
    if(stopped||claiming)return;
    if(Date.now()>=deadline){
      cleanup();
      setNotice(statusEl,"Sign-in link expired. Request a new link.","notice is-err","expired");
      return;
    }
    polls+=1;
    fetch("/api/auth/pending/"+encodeURIComponent(pendingId),{
      method:"GET",
      credentials:"same-origin",
      cache:"no-store",
      headers:{"Accept":"application/json"}
    }).then(function(res){
      return res.json().catch(function(){return {status:"pending"};});
    }).then(function(data){
      if(stopped)return;
      if(data&&data.status==="approved"){
        attemptClaim();
      }else if(data&&data.status==="expired"){
        cleanup();
        setNotice(statusEl,"Sign-in link expired. Request a new link.","notice is-err","expired");
      }else{
        schedulePoll();
      }
    }).catch(function(){
      schedulePoll();
    });
  }
  function schedulePoll(){
    if(stopped)return;
    if(timer)clearTimeout(timer);
    var delay=polls<10?1000:polls<25?1500:2500;
    timer=setTimeout(pollOnce,delay);
  }
  function onStorage(ev){
    if(stopped||!ev||ev.key!==STORAGE_PREFIX+pendingId||!ev.newValue)return;
    if(ev.newValue.indexOf("approved:")===0)attemptClaim();
  }
  if(ch){
    ch.onmessage=function(ev){
      if(stopped||!ev||!ev.data)return;
      if(ev.data.type==="approved"&&ev.data.pending_id===pendingId)attemptClaim();
    };
  }
  window.addEventListener("storage",onStorage);
  schedulePoll();
  return cleanup;
}
function handleLoginPage(){
  var statusEl=document.getElementById("auth-status-region");
  var form=document.querySelector('form[data-auth-request-form="1"]');
  var activeCleanup=null;
  if(statusEl){
    var existingPid=statusEl.getAttribute("data-pending-id")||"";
    var nextPath=statusEl.getAttribute("data-next")||"/";
    if(existingPid){
      activeCleanup=startPendingWatcher(existingPid,nextPath,statusEl,600);
    }
  }
  if(!form)return;
  form.addEventListener("submit",function(ev){
    if(typeof fetch!=="function")return;
    ev.preventDefault();
    var emailInput=form.querySelector('input[name="email"]');
    var btn=form.querySelector('button[type="submit"]');
    var email=emailInput?emailInput.value.trim():"";
    if(!email)return;
    if(btn)btn.disabled=true;
    fetch(form.getAttribute("action")||"/api/auth/request-link",{
      method:"POST",
      credentials:"same-origin",
      headers:{"Content-Type":"application/json","Accept":"application/json"},
      body:JSON.stringify({email:email})
    }).then(function(res){
      return res.json().catch(function(){return {};}).then(function(data){return {ok:res.ok,data:data};});
    }).then(function(r){
      if(btn)btn.disabled=false;
      if(!r.ok){
        setNotice(statusEl,(r.data&&r.data.error)||"Enter a valid email address.","notice is-err","error");
        return;
      }
      setNotice(statusEl,"Check your email for a sign-in link. This page will sign in automatically once you click it.","notice is-ok","waiting");
      if(activeCleanup){activeCleanup();activeCleanup=null;}
      if(r.data&&r.data.pending_id){
        var nextPath=(statusEl&&statusEl.getAttribute("data-next"))||"/";
        activeCleanup=startPendingWatcher(r.data.pending_id,nextPath,statusEl,r.data.expires_in||600);
      }
    }).catch(function(){
      if(btn)btn.disabled=false;
      form.submit();
    });
  });
}
function handleVerifyPage(){
  var form=document.querySelector('form[data-auto-submit="1"]');
  if(!form)return;
  var tokenInput=form.querySelector('input[name="token"]');
  var token=tokenInput?tokenInput.value.trim():"";
  if(!token||typeof fetch!=="function"){form.submit();return;}
  var statusEl=document.getElementById("verify-status-region");
  var btn=form.querySelector('button[type="submit"]');
  if(btn)btn.disabled=true;
  function showCanClose(){
    form.style.display="none";
    setNotice(statusEl,"You're signed in. You can close this tab.","notice is-ok","signed-in-other-tab");
    setTimeout(function(){try{window.close();}catch(_){}},150);
  }
  fetch(form.getAttribute("action")||"/api/auth/verify",{
    method:"POST",
    credentials:"same-origin",
    headers:{"Content-Type":"application/json","Accept":"application/json"},
    body:JSON.stringify({token:token,crosstab:"1"})
  }).then(function(res){
    return res.json().catch(function(){return {};}).then(function(data){return {ok:res.ok,data:data};});
  }).then(function(r){
    if(!r.ok){
      form.style.display="none";
      setNotice(statusEl,(r.data&&r.data.error)||"This sign-in link has expired or was already used.","notice is-err","expired");
      return;
    }
    if(r.data&&r.data.mode==="approved"&&r.data.pending_id){
      var pid=r.data.pending_id;
      var nextPath=r.data.next||"/";
      var done=false;
      var ch=openChannel();
      var fallbackTimer=null;
      function finishAsOtherTab(){
        if(done)return;
        done=true;
        if(fallbackTimer){clearTimeout(fallbackTimer);fallbackTimer=null;}
        if(ch){try{ch.close();}catch(_){}}
        window.removeEventListener("storage",onStorage);
        showCanClose();
      }
      function onStorage(ev){
        if(done||!ev||ev.key!==STORAGE_PREFIX+pid||!ev.newValue)return;
        if(ev.newValue.indexOf("claimed:")===0)finishAsOtherTab();
      }
      if(ch){
        ch.onmessage=function(ev){
          if(done||!ev||!ev.data)return;
          if(ev.data.type==="claimed"&&ev.data.pending_id===pid)finishAsOtherTab();
        };
      }
      window.addEventListener("storage",onStorage);
      setNotice(statusEl,"Signing in on your original tab…","notice is-ok","approving");
      notifyTabs(ch,"approved",pid);
      fallbackTimer=setTimeout(function(){
        if(done)return;
        fetch("/api/auth/pending/"+encodeURIComponent(pid),{
          method:"GET",
          credentials:"same-origin",
          cache:"no-store",
          headers:{"Accept":"application/json"}
        }).then(function(res){
          return res.json().catch(function(){return {};});
        }).then(function(st){
          if(done)return;
          if(!st||st.status!=="approved"){
            finishAsOtherTab();
            return;
          }
          return fetch("/api/auth/pending/"+encodeURIComponent(pid)+"/claim",{
            method:"POST",
            credentials:"same-origin",
            headers:{"Accept":"application/json"}
          }).then(function(cr){
            return cr.json().catch(function(){return {};}).then(function(cd){return {ok:cr.ok,data:cd};});
          }).then(function(cr){
            if(done)return;
            if(cr.ok&&cr.data&&cr.data.authenticated){
              done=true;
              if(ch){try{ch.close();}catch(_){}}
              window.removeEventListener("storage",onStorage);
              window.location.replace((cr.data&&cr.data.next)||nextPath);
            }else{
              finishAsOtherTab();
            }
          });
        }).catch(function(){
          if(!done)finishAsOtherTab();
        });
      },FALLBACK_WAIT_MS);
      return;
    }
    window.location.replace((r.data&&r.data.next)||"/");
  }).catch(function(){
    form.submit();
  });
}
document.addEventListener("DOMContentLoaded",function(){
  handleLoginPage();
  handleVerifyPage();
});
})();\n`;
}

function renderAuthShell(opts: {
  title: string;
  host: string;
  badge: string;
  caption: string;
  backHref: string;
  backLabel: string;
  bodyHtml: string;
}): string {
  return `<!doctype html>
<html lang="en" data-theme="dark">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <meta name="color-scheme" content="dark" />
    <meta name="theme-color" content="#000000" />
    <link rel="icon" href="/favicon.svg" type="image/svg+xml" />
    <title>${escapeHtml(opts.title)}</title>
    <style>
      *, *::before, *::after { box-sizing: border-box; }
      :root {
        --bg: #000000;
        --panel: rgba(10, 10, 10, 0.80);
        --line: #262626;
        --line-hi: #484848;
        --ink: #f0f0f0;
        --muted: #8a8a8a;
        --ok: #36d66b;
        --warn: #e0b44a;
        --err: #ff6b6b;
        --btn-bg: #f0f0f0;
        --btn-bg-hover: #ffffff;
        --btn-ink: #000000;
      }
      html, body {
        margin: 0;
        width: 100%;
        height: 100%;
        overflow: hidden;
        background: var(--bg);
        color: var(--ink);
        font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace;
        -webkit-font-smoothing: antialiased;
      }
      #auth-globe-stage {
        position: fixed;
        inset: 0;
        z-index: 0;
        width: 100%;
        height: 100%;
        background: #000000;
      }
      #auth-globe-stage canvas {
        display: block;
        width: 100% !important;
        height: 100% !important;
      }
      .globe-meta-overlay {
        position: fixed;
        top: 10px;
        right: 12px;
        z-index: 5;
        display: flex;
        flex-direction: column;
        align-items: flex-end;
        gap: 3px;
        text-align: right;
        pointer-events: none;
      }
      .globe-meta-brand-row {
        display: inline-flex;
        align-items: center;
        gap: 8px;
        background: rgba(10, 10, 10, 0.78);
        padding: 3px 8px;
      }
      .tbl-brand {
        font-size: 13px;
        font-weight: 700;
        letter-spacing: 0.08em;
        color: var(--ink);
      }
      .auth-pill {
        font-size: 11px;
        font-weight: 700;
        letter-spacing: 0.06em;
        color: var(--ok);
        border: 1px solid rgba(54, 214, 107, 0.55);
        padding: 1px 6px;
        background: rgba(10, 10, 10, 0.85);
      }
      .globe-meta-line {
        font-size: 11px;
        color: var(--muted);
        background: rgba(10, 10, 10, 0.78);
        padding: 1px 8px;
        line-height: 1.35;
      }
      .globe-meta-line.is-ch {
        color: var(--ok);
        font-weight: 700;
      }
      .auth-center {
        position: fixed;
        inset: 0;
        z-index: 4;
        display: grid;
        place-items: center;
        padding: 84px 16px 64px;
        pointer-events: none;
      }
      main {
        width: 100%;
        max-width: 368px;
        background: var(--panel);
        backdrop-filter: blur(8px);
        -webkit-backdrop-filter: blur(8px);
        border: 1px solid var(--line-hi);
        padding: 20px;
        pointer-events: auto;
      }
      .card-head {
        display: flex;
        align-items: baseline;
        justify-content: space-between;
        gap: 10px;
        padding-bottom: 12px;
        margin-bottom: 16px;
        border-bottom: 1px solid var(--line);
      }
      .card-kicker {
        font-size: 11px;
        font-weight: 700;
        letter-spacing: 0.08em;
        color: var(--ink);
      }
      .card-host {
        font-size: 11px;
        color: var(--muted);
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      .notice {
        margin: 0 0 14px;
        padding: 9px 11px;
        border: 1px solid var(--line-hi);
        background: rgba(18, 18, 18, 0.92);
        color: var(--ink);
        font-size: 12px;
        line-height: 1.45;
      }
      .notice.is-ok {
        border-color: rgba(54, 214, 107, 0.6);
        color: var(--ok);
      }
      .notice.is-err {
        border-color: rgba(255, 107, 107, 0.65);
        color: var(--err);
      }
      .identity {
        margin: 0 0 14px;
        padding: 8px 10px;
        border: 1px solid var(--line);
        background: rgba(0, 0, 0, 0.65);
        color: var(--ink);
        font-size: 12px;
        word-break: break-all;
      }
      .auth-form {
        display: flex;
        flex-direction: column;
        gap: 10px;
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
        height: 40px;
        padding: 0 12px;
        border: 1px solid var(--line-hi);
        background: rgba(0, 0, 0, 0.88);
        color: var(--ink);
        font: inherit;
        font-size: 13px;
        outline: none;
        transition: border-color 120ms ease;
      }
      input[type="email"]::placeholder {
        color: #6b6b6b;
      }
      input[type="email"]:focus {
        border-color: #ffffff;
      }
      button, .btn-link {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        width: 100%;
        height: 40px;
        padding: 0 14px;
        border: 1px solid var(--btn-bg);
        background: var(--btn-bg);
        color: var(--btn-ink);
        font: inherit;
        font-size: 12px;
        font-weight: 700;
        letter-spacing: 0.06em;
        text-transform: uppercase;
        text-decoration: none;
        cursor: pointer;
        transition: background-color 120ms ease, border-color 120ms ease;
      }
      button:hover, .btn-link:hover {
        background: var(--btn-bg-hover);
        border-color: var(--btn-bg-hover);
      }
      button:focus-visible, .btn-link:focus-visible {
        outline: 2px solid #ffffff;
        outline-offset: 2px;
      }
      .auth-bottom-bar {
        position: fixed;
        left: 0;
        right: 0;
        bottom: 0;
        z-index: 6;
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 10px;
        padding: 8px 12px;
        background: rgba(8, 8, 8, 0.92);
        border-top: 1px solid var(--line);
        font-size: 11px;
      }
      .bottom-cc {
        flex: 1;
        min-width: 0;
        display: flex;
        align-items: baseline;
        gap: 8px;
      }
      .bottom-cc-kicker {
        flex-shrink: 0;
        font-weight: 700;
        color: var(--warn);
      }
      .bottom-cc-text {
        color: var(--muted);
        display: -webkit-box;
        -webkit-line-clamp: 2;
        -webkit-box-orient: vertical;
        overflow: hidden;
        line-height: 1.35;
      }
      .bottom-chip {
        flex-shrink: 0;
        display: inline-flex;
        align-items: center;
        padding: 5px 10px;
        border: 1px solid var(--line-hi);
        background: #0d0d0d;
        color: var(--ink);
        text-decoration: none;
        font-size: 11px;
        letter-spacing: 0.03em;
      }
      .bottom-chip:hover {
        border-color: #ffffff;
        background: #181818;
      }
      @media (max-width: 899px) {
        .globe-meta-overlay {
          top: 6px;
          right: 8px;
          gap: 2px;
        }
        .tbl-brand { font-size: 12px; }
        .globe-meta-line { font-size: 10px; padding: 1px 5px; }
        .auth-center { padding: 72px 12px 62px; }
        main { padding: 16px; }
        .auth-bottom-bar { padding: 6px 8px; gap: 8px; }
        .bottom-cc-text { font-size: 10px; }
      }
    </style>
  </head>
  <body>
    <div id="auth-globe-stage" aria-hidden="true"></div>
    <div class="globe-meta-overlay">
      <div class="globe-meta-brand-row">
        <span class="tbl-brand">DIALTONE // EARTH</span>
        <span class="auth-pill">${escapeHtml(opts.badge)}</span>
      </div>
      <div class="globe-meta-line is-ch">H3: GEOSPATIAL MESH · MAGIC LINK</div>
      <div class="globe-meta-line">${escapeHtml(opts.host)}</div>
    </div>
    <div class="auth-center">
      <main>${opts.bodyHtml}</main>
    </div>
    <footer class="auth-bottom-bar">
      <div class="bottom-cc">
        <span class="bottom-cc-kicker">CC AUTH</span>
        <span class="bottom-cc-text">${escapeHtml(opts.caption)}</span>
      </div>
      <a class="bottom-chip" href="${escapeHtml(opts.backHref)}">${escapeHtml(opts.backLabel)}</a>
    </footer>
    <script type="module" src="/auth-globe.js"></script>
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

function buildClaimCookie(
  value: string,
  maxAgeSec: number,
  isSecure: boolean,
): string {
  const parts = [
    `${CLAIM_COOKIE_NAME}=${value}`,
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

function parseClaimCookie(
  request: Request,
): { pendingId: string; claimSecret: string } | null {
  const raw = extractCookie(request, CLAIM_COOKIE_NAME);
  if (!raw) return null;
  const dot = raw.indexOf(".");
  if (dot <= 0) return null;
  const pendingId = raw.slice(0, dot).trim();
  const claimSecret = raw.slice(dot + 1).trim();
  if (!PENDING_ID_RE.test(pendingId) || !CLAIM_SECRET_RE.test(claimSecret)) {
    return null;
  }
  return { pendingId, claimSecret };
}

async function sha256Hex(input: string): Promise<string> {
  const buf = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(input),
  );
  return Array.from(new Uint8Array(buf), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");
}

function constantTimeEqual(a: string, b: string): boolean {
  const ab = new TextEncoder().encode(a);
  const bb = new TextEncoder().encode(b);
  if (ab.length !== bb.length || ab.length === 0) return false;
  let diff = 0;
  for (let i = 0; i < ab.length; i += 1) {
    diff |= ab[i] ^ bb[i];
  }
  return diff === 0;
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
