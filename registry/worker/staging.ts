import { verifySessionCookie } from "./auth.ts";
import { getOwnerEmail } from "./live.ts";
import { hasTestWorkbenchAccess, loadRbacState, verifyCliBearerToken } from "./rbac.ts";
import { handleRegistryRoute, renderOwnerCodePortal } from "./registry.ts";
import { handleScreenshotsRoute } from "./screenshots.ts";
import { handleDiagnosticsRoute, handleStagingEdgeFallback } from "./diagnostics.ts";
import type {
  AccessVerificationResult,
  GatewayDeps,
  GatewayEnv,
} from "./gateway.ts";

export const STAGING_HOST = "test.dialtone.earth";

const STAGING_CSP =
  "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' ws: wss:; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

function constantTimeEqual(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  const maxLen = Math.max(ab.length, bb.length);
  let diff = ab.length ^ bb.length;
  for (let i = 0; i < maxLen; i += 1) {
    diff |= (ab[i] ?? 0) ^ (bb[i] ?? 0);
  }
  return diff === 0;
}

function stagingHeaders(
  baseSecurityHeaders: Record<string, string>,
  contentType?: string | null,
): Headers {
  const headers = new Headers(baseSecurityHeaders);
  headers.set("Content-Security-Policy", STAGING_CSP);
  headers.set("Cache-Control", "private, no-store");
  headers.set("X-Robots-Tag", "noindex, nofollow");
  if (contentType) {
    headers.set("Content-Type", contentType);
  }
  return headers;
}

function parseOriginsList(raw: string | undefined, host: string): string[] {
  if (!raw) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return [];
    const map = parsed as Record<string, unknown>;
    const val = map[host] ?? map["metal.dialtone.earth"];
    const items = Array.isArray(val) ? val : typeof val === "string" ? [val] : [];
    return items
      .filter((x): x is string => typeof x === "string" && x.trim().length > 0)
      .map((x) => x.trim().replace(/\/+$/, ""));
  } catch {
    return [];
  }
}

function parseAudForHost(raw: string | undefined, host: string): string {
  if (!raw) return "";
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return "";
    const val = (parsed as Record<string, unknown>)[host];
    return typeof val === "string" ? val.trim() : "";
  } catch {
    return "";
  }
}

export interface StagingRouteArgs {
  request: Request;
  env: GatewayEnv;
  securityHeaders: Record<string, string>;
  deps: GatewayDeps;
  verifyJwt: (
    token: string,
    expectedAudience: string,
    teamDomain: string,
    fetchImpl: typeof fetch,
  ) => Promise<AccessVerificationResult>;
  fetchImpl: typeof fetch;
  nowSec: number;
}

export async function handleStagingRoute({
  request,
  env,
  securityHeaders,
  verifyJwt,
  fetchImpl,
  nowSec,
}: StagingRouteArgs): Promise<Response | null> {
  const url = new URL(request.url);
  const host = url.hostname.toLowerCase();
  if (host !== STAGING_HOST) {
    return null;
  }

  // Allow public read-only sign-in assets (favicon + spinning H3 globe bundle)
  // directly from env.ASSETS without touching any staging origin or private data.
  const isPublicAuthAsset =
    url.pathname === "/favicon.svg" ||
    url.pathname === "/favicon.ico" ||
    url.pathname === "/land.h3.json" ||
    url.pathname === "/auth-globe.js" ||
    url.pathname === "/graph-app.js" ||
    url.pathname.startsWith("/assets/");
  if (
    isPublicAuthAsset &&
    (request.method === "GET" || request.method === "HEAD") &&
    env.ASSETS
  ) {
    const assetResp = await env.ASSETS.fetch(request);
    if (assetResp.status === 200 || !url.pathname.startsWith("/assets/")) {
      const outHeaders = stagingHeaders(securityHeaders, assetResp.headers.get("Content-Type"));
      return new Response(assetResp.body, { status: assetResp.status, headers: outHeaders });
    }
  }

  const ownerEmail = getOwnerEmail(env);
  const rbacState = await loadRbacState(env);
  let authorizedOwner = false;
  let actorEmail = ownerEmail;
  let forbiddenSubject: string | null = null;

  // 1. Owner LIVE_CONTROL_TOKEN or scoped PKCE CLI token with test.dialtone.earth access
  const expectedBearer = (env.LIVE_CONTROL_TOKEN ?? "").trim();
  const authHeader = (request.headers.get("Authorization") ?? "").trim();
  if (authHeader.toLowerCase().startsWith("bearer ")) {
    const provided = authHeader.slice(7).trim();
    if (expectedBearer && provided && constantTimeEqual(provided, expectedBearer)) {
      authorizedOwner = true;
      actorEmail = ownerEmail;
    } else {
      const cli = await verifyCliBearerToken(request, env, fetchImpl);
      if (cli.valid && cli.testAccess) {
        authorizedOwner = true;
        actorEmail = cli.email;
      } else if (cli.valid) {
        forbiddenSubject = cli.email;
      } else {
        return new Response(JSON.stringify({ error: "Invalid owner Bearer token" }), {
          status: 401,
          headers: stagingHeaders(securityHeaders, "application/json; charset=utf-8"),
        });
      }
    }
  }

  // 2. Magic-link HMAC session cookie minted specifically for test.dialtone.earth
  if (!authorizedOwner && !forbiddenSubject) {
    const session = await verifySessionCookie(request, env, host, nowSec);
    if (session.valid && session.subject) {
      const sub = session.subject.toLowerCase();
      if (sub === ownerEmail || hasTestWorkbenchAccess(env, rbacState, sub)) {
        authorizedOwner = true;
        actorEmail = sub;
      } else {
        forbiddenSubject = sub;
      }
    }
  }

  // 3. Cloudflare Access JWT (oakleon.cloudflareaccess.com) verified for test.dialtone.earth
  if (!authorizedOwner && !forbiddenSubject) {
    const jwt = (request.headers.get("Cf-Access-Jwt-Assertion") ?? "").trim();
    const aud = parseAudForHost(env.ACCESS_AUD_MAP, host);
    const teamDomain = (env.ACCESS_TEAM_DOMAIN ?? "").trim().replace(/\/+$/, "");
    if (jwt && aud && teamDomain) {
      const cfAuth = await verifyJwt(jwt, aud, teamDomain, fetchImpl);
      if (cfAuth.valid && cfAuth.subject) {
        const sub = cfAuth.subject.toLowerCase();
        if (sub === ownerEmail || hasTestWorkbenchAccess(env, rbacState, sub)) {
          authorizedOwner = true;
          actorEmail = sub;
        } else {
          forbiddenSubject = sub;
        }
      }
    }
  }

  if (forbiddenSubject) {
    return new Response(
      JSON.stringify({
        error: `Forbidden: ${STAGING_HOST} staging interface is restricted to ${ownerEmail}`,
        subject: forbiddenSubject,
      }),
      {
        status: 403,
        headers: stagingHeaders(securityHeaders, "application/json; charset=utf-8"),
      },
    );
  }

  if (!authorizedOwner) {
    if (url.pathname.startsWith("/api/")) {
      return new Response(
        JSON.stringify({
          error: `Owner authentication required (${ownerEmail}) for ${STAGING_HOST}`,
        }),
        {
          status: 401,
          headers: stagingHeaders(securityHeaders, "application/json; charset=utf-8"),
        },
      );
    }
    const headers = stagingHeaders(securityHeaders);
    headers.set("Location", "/login");
    return new Response(null, { status: 302, headers });
  }

  // Owner/editor verified: serve Private Cloudflare R2 Code Portal (/code) & private /api/code/* directly from Edge!
  if (
    (url.pathname === "/code" || url.pathname === "/code/") &&
    (request.method === "GET" || request.method === "HEAD")
  ) {
    return renderOwnerCodePortal(env, host, actorEmail, securityHeaders);
  }
  if (url.pathname === "/api/code" || url.pathname.startsWith("/api/code/")) {
    const codeResp = await handleRegistryRoute(request, env, securityHeaders, nowSec);
    if (codeResp) {
      return codeResp;
    }
  }

  // Owner verified: serve and manage stable-link annotated screenshots (/screenshots/ & /api/screenshots/*) from R2 + KV.
  if (
    url.pathname === "/screenshots" ||
    url.pathname.startsWith("/screenshots/") ||
    url.pathname === "/api/screenshots/latest" ||
    url.pathname.startsWith("/api/screenshots/latest/")
  ) {
    const shotResp = await handleScreenshotsRoute(request, env, securityHeaders, nowSec);
    if (shotResp) {
      return shotResp;
    }
  }

  // Owner verified: serve and persist diagnostic loop runs (/diagnostics & /api/diagnostics/* & stored /api/test-runs/*) from R2 + KV.
  if (
    url.pathname === "/diagnostics" ||
    url.pathname.startsWith("/diagnostics/") ||
    url.pathname.startsWith("/api/diagnostics/") ||
    url.pathname.startsWith("/api/test-runs/")
  ) {
    const diagResp = await handleDiagnosticsRoute(request, env, securityHeaders, nowSec);
    if (diagResp) {
      return diagResp;
    }
  }

  // Owner verified: serve Edge platform & hub routes (/admin, /dialtone/admin, /<channel>/admin, /p*, /tests, /api/admin/*, /api/p*, /api/c/*, /api/vault/*, /api/grants/*, /api/push/*, /api/cli/auth/*)
  // directly via handleHubRoute / handlePlatformRoute / handleGrantsRoute instead of proxying them to MESH_ORIGINS_MAP.
  if (
    url.pathname === "/admin" ||
    url.pathname === "/admin/" ||
    url.pathname === "/dialtone/admin" ||
    url.pathname === "/dialtone/admin/" ||
    /^\/[a-z0-9][a-z0-9-]{0,31}\/admin\/?$/.test(url.pathname) ||
    url.pathname === "/p" ||
    url.pathname === "/p/" ||
    url.pathname.startsWith("/p/") ||
    url.pathname === "/tests" ||
    url.pathname === "/tests/" ||
    url.pathname === "/api/p" ||
    url.pathname.startsWith("/api/p/") ||
    url.pathname.startsWith("/api/c/") ||
    url.pathname.startsWith("/api/admin/") ||
    url.pathname.startsWith("/api/vault/") ||
    url.pathname.startsWith("/api/grants/") ||
    url.pathname.startsWith("/api/push/") ||
    url.pathname.startsWith("/api/cli/auth/")
  ) {
    return null;
  }

  // Canonical site capability test specs & explicit Cloudflare Edge E2E endpoints (?target=edge):
  // execute directly inside the Worker so Web and iOS share identical live capability & E2E data.
  if (
    (url.pathname === "/api/tests/capabilities" && (request.method === "GET" || request.method === "HEAD")) ||
    (url.pathname === "/api/tests/run" && request.method === "POST" && url.searchParams.get("target") === "edge") ||
    ((url.pathname === "/api/tests" || url.pathname === "/api/pipeline") &&
      (request.method === "GET" || request.method === "HEAD") &&
      url.searchParams.get("target") === "edge")
  ) {
    const edgeRun = await handleStagingEdgeFallback(request, env, securityHeaders, {
      fetchImpl,
      nowMs: () => nowSec * 1000,
      ownerEmail: actorEmail,
    });
    if (edgeRun) {
      return edgeRun;
    }
  }

  // Owner verified: proxy to enrolled cloud VM / staging origin(s) via /__staging/*
  const origins = parseOriginsList(env.MESH_ORIGINS_MAP, host);
  if (origins.length === 0) {
    const edgeFallback = await handleStagingEdgeFallback(request, env, securityHeaders, {
      fetchImpl,
      nowMs: () => nowSec * 1000,
      ownerEmail: actorEmail,
    });
    if (edgeFallback) {
      return edgeFallback;
    }
    return new Response(
      JSON.stringify({
        error: "Staging test dashboard origin is not enrolled in MESH_ORIGINS_MAP",
      }),
      {
        status: 503,
        headers: stagingHeaders(securityHeaders, "application/json; charset=utf-8"),
      },
    );
  }

  const upstreamHeaders = new Headers();
  const originToken = (env.MESH_ORIGIN_TOKEN ?? "").trim();
  if (originToken) {
    upstreamHeaders.set("Authorization", `Bearer ${originToken}`);
  }
  upstreamHeaders.set("X-Dialtone-Staging-Owner", actorEmail);
  const accept = request.headers.get("Accept");
  if (accept) upstreamHeaders.set("Accept", accept);
  const contentType = request.headers.get("Content-Type");
  if (contentType) upstreamHeaders.set("Content-Type", contentType);

  const hasBody = request.method !== "GET" && request.method !== "HEAD";
  const bodyBuf = hasBody ? await request.arrayBuffer() : undefined;

  let lastUpstreamResp: Response | null = null;
  let vpcTried = false;
  for (let i = 0; i < origins.length; i += 1) {
    const origin = origins[i];
    const targetUrl = `${origin}/__staging${url.pathname}${url.search}`;
    // Try private Workers VPC binding once if configured, then fall over to direct HTTPS
    // cloud VM origins in MESH_ORIGINS_MAP so a dead workstation VPC tunnel never blocks GCP VMs.
    const attempts: Array<typeof fetch> = [];
    if (env.STAGING_ORIGIN && !vpcTried) {
      vpcTried = true;
      attempts.push((input, init) => env.STAGING_ORIGIN!.fetch(input, init));
    }
    attempts.push(fetchImpl);

    for (const originFetch of attempts) {
      try {
        const upstream = await originFetch(targetUrl, {
          method: request.method,
          headers: upstreamHeaders,
          body: bodyBuf,
          redirect: "manual",
        });
        if (upstream.status >= 502 && upstream.status <= 504) {
          lastUpstreamResp = upstream;
          continue;
        }
        // Cloudflare blocks direct-IP Worker fetches with HTTP 403 "error code: 1003".
        // Treat that as an unusable origin so staging falls back cleanly to the Edge UI.
        if (upstream.status === 403) {
          const preview = await upstream.clone().text();
          if (preview.includes("error code: 1003")) {
            lastUpstreamResp = upstream;
            continue;
          }
        }
        const outHeaders = stagingHeaders(
          securityHeaders,
          upstream.headers.get("Content-Type"),
        );
        const loc = upstream.headers.get("Location");
        if (loc) outHeaders.set("Location", loc);
        return new Response(upstream.body, {
          status: upstream.status,
          headers: outHeaders,
        });
      } catch {
        // try next transport or enrolled cloud VM origin
      }
    }
  }

  const edgeFallback = await handleStagingEdgeFallback(request, env, securityHeaders, {
    fetchImpl,
    nowMs: () => nowSec * 1000,
    ownerEmail,
  });
  if (edgeFallback) {
    return edgeFallback;
  }

  if (lastUpstreamResp) {
    const outHeaders = stagingHeaders(
      securityHeaders,
      lastUpstreamResp.headers.get("Content-Type"),
    );
    return new Response(lastUpstreamResp.body, {
      status: lastUpstreamResp.status,
      headers: outHeaders,
    });
  }

  return new Response(
    JSON.stringify({
      error: "Cloud VM and staging origins unreachable (start `dialtone-earth cloud serve` on any Google VM)",
    }),
    {
      status: 502,
      headers: stagingHeaders(securityHeaders, "application/json; charset=utf-8"),
    },
  );
}
