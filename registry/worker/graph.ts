import { H3_LAND_LATLON } from "./h3-land.ts";
import { verifySessionCookie } from "./auth.ts";
import { getOwnerEmail } from "./live.ts";
import { verifyCliBearerToken } from "./rbac.ts";
import { verifyAgentBearerToken } from "./agent-auth.ts";
import type { GatewayEnv } from "./gateway.ts";

export type GraphPerm = "read" | "write" | "admin";
export type GraphNodeKind =
  | "root"
  | "repo"
  | "plugin"
  | "mcp"
  | "blob"
  | "code"
  | "task"
  | "note";

export interface GraphAclGrant {
  nodeId: number;
  perm: GraphPerm;
}

export interface GraphPrincipal {
  id: string; // e.g. "user:14" or "owner:timcash@gmail.com"
  label: string;
  grants: GraphAclGrant[];
  createdAt: string;
  lastSeenAt: string;
  transport?: string;
}

export interface GraphBlobRef {
  digest: string; // sha256:... (content-addressed, mirrors iroh-blobs BLAKE3/SHA256)
  name: string;
  contentType: string;
  bytes: number;
  uploadedBy: string;
  uploadedAt: string;
}

export interface GraphNode {
  id: number;
  slug: string;
  parentId: number | null;
  kind: GraphNodeKind;
  title: string;
  summary: string;
  status: "active" | "building" | "planned" | "verified";
  orbitRing: number; // 0 = core ring, 1 = ecosystem ring, 2 = outer work ring
  orbitAngleDeg: number;
  orbitLatDeg: number;
  irohNamespace: string; // willow/iroh-docs namespace prefix e.g. "/1/4/73"
  gossipTopic: string; // iroh-gossip topic for subtree
  mcpUrl?: string;
  codeRef?: string;
  blobs: GraphBlobRef[];
  updatedBy: string;
  updatedAt: string;
}

export interface GraphEvent {
  id: string;
  ts: string;
  actor: string;
  action:
    | "seed"
    | "principal_joined"
    | "node_created"
    | "node_updated"
    | "blob_attached"
    | "acl_denied";
  nodeId: number;
  detail: string;
}

export interface GraphState {
  schema: "dialtone.graph.v1";
  irohProtocol: {
    transport: "iroh-quic-1.x";
    docsModel: "iroh-docs-prefix-acl";
    gossipTopic: string;
    blobHash: "blake3+sha256";
    metalChannel: "metal";
  };
  nextNodeId: number;
  nodes: GraphNode[];
  principals: Record<string, GraphPrincipal>;
  events: GraphEvent[];
  updatedAt: string;
}

interface GraphInviteRecord {
  code: string;
  principalId: string;
  label: string;
  grants: GraphAclGrant[];
  createdBy: string;
  createdAt: string;
  expiresAt: string;
  used: boolean;
  usedAt?: string;
  usedByAgent?: string;
}

interface GraphTokenRecord {
  tokenHash: string;
  principalId: string;
  label: string;
  grants: GraphAclGrant[];
  createdAt: string;
  expiresAt: string;
  inviteCode?: string;
}

export interface AclCheckResult {
  allowed: boolean;
  requestedPerm: GraphPerm;
  effectivePerm: GraphPerm | "none";
  inheritedFrom: number | null;
  lineage: number[];
  reason: string;
}

const GRAPH_STATE_KEY = "dialtone:graph:state:v1";
const GRAPH_INVITE_PREFIX = "dialtone:graph:invite:";
const GRAPH_TOKEN_PREFIX = "dialtone:graph:token:";
const GRAPH_COOKIE_NAME = "dt_graph_session";
const GRAPH_MCP_VERSION = "0.1.0";
const PERM_RANK: Record<GraphPerm | "none", number> = {
  none: 0,
  read: 1,
  write: 2,
  admin: 3,
};

function nowIso(nowSec?: number): string {
  return new Date((nowSec ?? Math.floor(Date.now() / 1000)) * 1000).toISOString();
}

function randomHex(bytesLen: number): string {
  const buf = new Uint8Array(bytesLen);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function sha256Hex(input: string | Uint8Array): Promise<string> {
  const src = typeof input === "string" ? new TextEncoder().encode(input) : input;
  const copy = new Uint8Array(src.byteLength);
  copy.set(src);
  const digest = await crypto.subtle.digest("SHA-256", copy);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function escHtml(s: string): string {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function jsonResp(
  body: unknown,
  status = 200,
  extraHeaders: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...extraHeaders,
    },
  });
}

export function buildDefaultGraphState(ts?: string): GraphState {
  const created = ts ?? nowIso();
  const nodes: GraphNode[] = [
    {
      id: 1,
      slug: "root",
      parentId: null,
      kind: "root",
      title: "Dialtone Sovereign Root",
      summary:
        "Root of the distributed Dialtone DAG. All access to blobs, code, plugins, deploys, and MCP servers inherits down this DAG.",
      status: "verified",
      orbitRing: 0,
      orbitAngleDeg: 0,
      orbitLatDeg: 0,
      irohNamespace: "/1",
      gossipTopic: "dialtone.graph.v1.root",
      codeRef: "https://dialtone.earth",
      blobs: [],
      updatedBy: "owner:timcash@gmail.com",
      updatedAt: created,
    },
    {
      id: 2,
      slug: "dialtone",
      parentId: 1,
      kind: "repo",
      title: "dialtone Core Mesh",
      summary:
        "Single-binary Rust + Iroh 1.x QUIC control plane: Ed25519 NodeId, BLAKE3 blob store, signed channel manifests, exec, links.",
      status: "active",
      orbitRing: 0,
      orbitAngleDeg: 25,
      orbitLatDeg: 26,
      irohNamespace: "/1/2",
      gossipTopic: "dialtone.graph.v1.core",
      codeRef: "timcash/dialtone",
      blobs: [],
      updatedBy: "owner:timcash@gmail.com",
      updatedAt: created,
    },
    {
      id: 3,
      slug: "dialtone-earth",
      parentId: 1,
      kind: "repo",
      title: "dialtone.earth Edge Hub",
      summary:
        "Cloudflare Workers + R2 + KV + Durable Objects hub: plugin registry, 1-tap approvals, encrypted vault boxes, and /graph.",
      status: "active",
      orbitRing: 0,
      orbitAngleDeg: 145,
      orbitLatDeg: 24,
      irohNamespace: "/1/3",
      gossipTopic: "dialtone.graph.v1.earth",
      mcpUrl: "https://dialtone.earth/mcp",
      codeRef: "timcash/dialtone-earth",
      blobs: [],
      updatedBy: "owner:timcash@gmail.com",
      updatedAt: created,
    },
    {
      id: 4,
      slug: "dialtone-assembler",
      parentId: 1,
      kind: "repo",
      title: "dialtone-assembler Generator",
      summary:
        "Universal Assembler compiler & TS SDK. Target: generate dialtone, dialtone.earth, dialtone-ios, all plugins, amr.tools, and robot-chat.",
      status: "active",
      orbitRing: 0,
      orbitAngleDeg: 265,
      orbitLatDeg: 28,
      irohNamespace: "/1/4",
      gossipTopic: "dialtone.graph.v1.assembler",
      codeRef: "timcash/assembler",
      blobs: [],
      updatedBy: "owner:timcash@gmail.com",
      updatedAt: created,
    },
    {
      id: 10,
      slug: "dialtone-ios",
      parentId: 4,
      kind: "repo",
      title: "dialtone-ios App",
      summary:
        "SwiftUI + Metal iOS client for fleet visibility & 1-tap approvals. Migrating to Assembler-generated builds.",
      status: "building",
      orbitRing: 1,
      orbitAngleDeg: 230,
      orbitLatDeg: -22,
      irohNamespace: "/1/4/10",
      gossipTopic: "dialtone.graph.v1.ios",
      codeRef: "timcash/dialtone-ios",
      blobs: [],
      updatedBy: "owner:timcash@gmail.com",
      updatedAt: created,
    },
    {
      id: 11,
      slug: "dialtone-video",
      parentId: 2,
      kind: "plugin",
      title: "dialtone-video Smart Video",
      summary:
        "Native Rust Smart Video over QUIC/MoQ: 6x Chirp PoE FSIN-synced cameras + wrist RealSense D435i RGB + P0/P1/P2 Governor.",
      status: "verified",
      orbitRing: 1,
      orbitAngleDeg: 5,
      orbitLatDeg: -18,
      irohNamespace: "/1/2/11",
      gossipTopic: "dialtone.graph.v1.video",
      codeRef: "timcash/dialtone-video",
      blobs: [],
      updatedBy: "owner:timcash@gmail.com",
      updatedAt: created,
    },
    {
      id: 12,
      slug: "dialtone-shell",
      parentId: 2,
      kind: "plugin",
      title: "dialtone-shell Sessions",
      summary:
        "Persistent bash/PowerShell sessions over Iroh QUIC across build-1, jetson-13, rosie, and cloud VMs.",
      status: "verified",
      orbitRing: 1,
      orbitAngleDeg: 52,
      orbitLatDeg: 42,
      irohNamespace: "/1/2/12",
      gossipTopic: "dialtone.graph.v1.shell",
      codeRef: "timcash/dialtone-shell",
      blobs: [],
      updatedBy: "owner:timcash@gmail.com",
      updatedAt: created,
    },
    {
      id: 13,
      slug: "dialtone-browser",
      parentId: 2,
      kind: "plugin",
      title: "dialtone-browser CDP",
      summary:
        "Isolated Chrome-for-Testing automation with persistent named profiles, fullscreen control, and live visual verification.",
      status: "verified",
      orbitRing: 1,
      orbitAngleDeg: 92,
      orbitLatDeg: -16,
      irohNamespace: "/1/2/13",
      gossipTopic: "dialtone.graph.v1.browser",
      codeRef: "dialtone-browser",
      blobs: [],
      updatedBy: "owner:timcash@gmail.com",
      updatedAt: created,
    },
    {
      id: 14,
      slug: "dialtone-graph",
      parentId: 4,
      kind: "plugin",
      title: "dialtone-graph Plugin",
      summary:
        "Distributed RBAC DAG plugin built on Iroh Docs/Gossip/Blobs. Subtree ACLs authorize blobs, code, and MCP tools.",
      status: "building",
      orbitRing: 1,
      orbitAngleDeg: 295,
      orbitLatDeg: -26,
      irohNamespace: "/1/4/14",
      gossipTopic: "dialtone.graph.v1.graph",
      mcpUrl: "https://dialtone.earth/graph/mcp",
      codeRef: "dialtone-graph",
      blobs: [],
      updatedBy: "owner:timcash@gmail.com",
      updatedAt: created,
    },
    {
      id: 73,
      slug: "amr-tools",
      parentId: 4,
      kind: "repo",
      title: "amr.tools Edge & Slides",
      summary:
        "Monochrome Assembler web workspace, Cloudflare R2 slides (/slide/robot-chat), multi-axis RBAC, and TEST -> MAIN delivery.",
      status: "verified",
      orbitRing: 1,
      orbitAngleDeg: 195,
      orbitLatDeg: 34,
      irohNamespace: "/1/4/73",
      gossipTopic: "dialtone.graph.v1.amr",
      mcpUrl: "https://amr.tools/mcp",
      codeRef: "timcash/assembler/sites/amr-tools",
      blobs: [],
      updatedBy: "owner:timcash@gmail.com",
      updatedAt: created,
    },
    {
      id: 74,
      slug: "robot-chat-slide",
      parentId: 73,
      kind: "code",
      title: "/slide/robot-chat Pipeline",
      summary:
        "Declarative Assembler slide with 9 deployment stages + 16 full-stack E2E tests (movesServos=false).",
      status: "verified",
      orbitRing: 2,
      orbitAngleDeg: 178,
      orbitLatDeg: -10,
      irohNamespace: "/1/4/73/74",
      gossipTopic: "dialtone.graph.v1.amr.slide",
      codeRef: "timcash/assembler/web/src/programs/robot-chat.program.ts",
      blobs: [],
      updatedBy: "owner:timcash@gmail.com",
      updatedAt: created,
    },
    {
      id: 123,
      slug: "robot-chat",
      parentId: 4,
      kind: "plugin",
      title: "robot-chat Cell 001",
      summary:
        "Assembler-generated robot-chat v0.8.27-asm: r0005 6-axis + Harmonious 9-axis WASM, IK video overlay, 1:1 control lock, DIO 1..7.",
      status: "verified",
      orbitRing: 1,
      orbitAngleDeg: 332,
      orbitLatDeg: 18,
      irohNamespace: "/1/4/123",
      gossipTopic: "dialtone.graph.v1.robotchat",
      mcpUrl: "https://amr.tools/robot-chat/mcp",
      codeRef: "timcash/assembler/web/src/assembler/dialtone-codegen.ts",
      blobs: [],
      updatedBy: "owner:timcash@gmail.com",
      updatedAt: created,
    },
    {
      id: 124,
      slug: "robot-chat-mcp",
      parentId: 123,
      kind: "mcp",
      title: "robot-chat MCP Server",
      summary:
        "28-tool Cell 001 MCP server with exclusive 1/1 operator lock, Cartesian/Harmonious dry-run, camera calibration & E-STOP.",
      status: "verified",
      orbitRing: 2,
      orbitAngleDeg: 348,
      orbitLatDeg: -34,
      irohNamespace: "/1/4/123/124",
      gossipTopic: "dialtone.graph.v1.robotchat.mcp",
      mcpUrl: "https://amr.tools/robot-chat/mcp",
      codeRef: "timcash/assembler/sites/amr-tools/worker/robot-chat.ts",
      blobs: [],
      updatedBy: "owner:timcash@gmail.com",
      updatedAt: created,
    },
    {
      id: 125,
      slug: "dialtone-earth-mcp",
      parentId: 3,
      kind: "mcp",
      title: "dialtone.earth MCP Server",
      summary:
        "Platform MCP server for fleet inspection, plugin publishing, channel capabilities, and 1-tap vault grants.",
      status: "verified",
      orbitRing: 2,
      orbitAngleDeg: 132,
      orbitLatDeg: -30,
      irohNamespace: "/1/3/125",
      gossipTopic: "dialtone.graph.v1.earth.mcp",
      mcpUrl: "https://dialtone.earth/mcp",
      codeRef: "timcash/dialtone-earth/registry/worker/mcp.ts",
      blobs: [],
      updatedBy: "owner:timcash@gmail.com",
      updatedAt: created,
    },
    {
      id: 126,
      slug: "dialtone-graph-mcp",
      parentId: 14,
      kind: "mcp",
      title: "dialtone-graph MCP Server",
      summary:
        "DAG-RBAC-gated collaborative MCP server at /graph/mcp. Authorizes node reads/writes, blobs, code patches, and metal bootstrap.",
      status: "active",
      orbitRing: 2,
      orbitAngleDeg: 280,
      orbitLatDeg: 44,
      irohNamespace: "/1/4/14/126",
      gossipTopic: "dialtone.graph.v1.graph.mcp",
      mcpUrl: "https://dialtone.earth/graph/mcp",
      codeRef: "timcash/dialtone-earth/registry/worker/graph.ts",
      blobs: [],
      updatedBy: "owner:timcash@gmail.com",
      updatedAt: created,
    },
  ];

  const principals: Record<string, GraphPrincipal> = {
    "owner:timcash@gmail.com": {
      id: "owner:timcash@gmail.com",
      label: "Tim Cash (Sovereign Root)",
      grants: [{ nodeId: 1, perm: "admin" }],
      createdAt: created,
      lastSeenAt: created,
      transport: "owner",
    },
    "user:14": {
      id: "user:14",
      label: "Reference Collaborator (nodes 4, 73, 123 + children)",
      grants: [
        { nodeId: 4, perm: "write" },
        { nodeId: 73, perm: "write" },
        { nodeId: 123, perm: "write" },
      ],
      createdAt: created,
      lastSeenAt: created,
      transport: "mcp+http+iroh",
    },
  };

  return {
    schema: "dialtone.graph.v1",
    irohProtocol: {
      transport: "iroh-quic-1.x",
      docsModel: "iroh-docs-prefix-acl",
      gossipTopic: "dialtone.graph.v1",
      blobHash: "blake3+sha256",
      metalChannel: "metal",
    },
    nextNodeId: 200,
    nodes,
    principals,
    events: [
      {
        id: "evt-seed-1",
        ts: created,
        actor: "owner:timcash@gmail.com",
        action: "seed",
        nodeId: 1,
        detail:
          "Initialized distributed Dialtone DAG around H3 Earth Globe (15 core nodes, hierarchical subtree RBAC active).",
      },
    ],
    updatedAt: created,
  };
}

/**
 * Hierarchical DAG RBAC evaluator:
 * Walks nodeId -> parentId -> ... -> root (cycle-safe).
 * Any grant on an ancestor automatically grants the same permission to all descendants.
 */
export function checkNodeAccess(
  state: GraphState,
  principal: Pick<GraphPrincipal, "id" | "grants"> | null,
  nodeId: number,
  requestedPerm: GraphPerm,
): AclCheckResult {
  const byId = new Map<number, GraphNode>();
  for (const n of state.nodes) byId.set(n.id, n);

  const lineage: number[] = [];
  const visited = new Set<number>();
  let cur: number | null = nodeId;
  while (cur !== null && !visited.has(cur)) {
    visited.add(cur);
    const node = byId.get(cur);
    if (!node) break;
    lineage.push(node.id);
    cur = node.parentId;
  }

  if (lineage.length === 0) {
    return {
      allowed: false,
      requestedPerm,
      effectivePerm: "none",
      inheritedFrom: null,
      lineage: [],
      reason: `Node ${nodeId} not found in graph.`,
    };
  }

  if (!principal) {
    // Public read-only topology preview on /graph UI only; mutations always denied
    return {
      allowed: false,
      requestedPerm,
      effectivePerm: "none",
      inheritedFrom: null,
      lineage,
      reason: "Unauthenticated principal; redeem a 1-time /graph/readme?invite=... link first.",
    };
  }

  const grantMap = new Map<number, GraphPerm>();
  for (const g of principal.grants || []) {
    const prev = grantMap.get(g.nodeId) ?? "none";
    if (PERM_RANK[g.perm] > PERM_RANK[prev]) {
      grantMap.set(g.nodeId, g.perm);
    }
  }

  let bestPerm: GraphPerm | "none" = "none";
  let inheritedFrom: number | null = null;
  for (const ancId of lineage) {
    const p = grantMap.get(ancId);
    if (p && PERM_RANK[p] > PERM_RANK[bestPerm]) {
      bestPerm = p;
      inheritedFrom = ancId;
    }
  }

  const allowed = PERM_RANK[bestPerm] >= PERM_RANK[requestedPerm];
  return {
    allowed,
    requestedPerm,
    effectivePerm: bestPerm,
    inheritedFrom,
    lineage,
    reason: allowed
      ? `Granted '${bestPerm}' on node:${nodeId} via ancestor node:${inheritedFrom} (lineage ${lineage.join(" -> ")}).`
      : `Denied '${requestedPerm}' on node:${nodeId} for ${principal.id} (effective='${bestPerm}', lineage ${lineage.join(" -> ")}).`,
  };
}

export function listDescendantIds(state: GraphState, rootId: number): number[] {
  const children = new Map<number, number[]>();
  for (const n of state.nodes) {
    if (n.parentId !== null) {
      const arr = children.get(n.parentId) ?? [];
      arr.push(n.id);
      children.set(n.parentId, arr);
    }
  }
  const out: number[] = [];
  const queue = [rootId];
  const seen = new Set<number>();
  while (queue.length > 0) {
    const id = queue.shift()!;
    if (seen.has(id)) continue;
    seen.add(id);
    out.push(id);
    for (const ch of children.get(id) ?? []) queue.push(ch);
  }
  return out;
}

const GRAPH_STATE_R2_KEY = "graph/state-v1.json";

async function loadGraphState(env: GatewayEnv, nowSec?: number): Promise<GraphState> {
  // Prefer strongly consistent R2 so immediate read-after-write (create node -> attach blob) never hits stale KV cache.
  if (env.DIALTONE_REGISTRY) {
    try {
      const obj = await env.DIALTONE_REGISTRY.get(GRAPH_STATE_R2_KEY);
      if (obj) {
        const raw = new TextDecoder().decode(await obj.arrayBuffer());
        const parsed = JSON.parse(raw) as GraphState;
        if (parsed && parsed.schema === "dialtone.graph.v1" && Array.isArray(parsed.nodes)) {
          return parsed;
        }
      }
    } catch {
      // fall through to KV migration
    }
  }
  const kv = env.DIALTONE_AUTH_TOKENS;
  if (kv) {
    try {
      const raw = await kv.get(GRAPH_STATE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw) as GraphState;
        if (parsed && parsed.schema === "dialtone.graph.v1" && Array.isArray(parsed.nodes)) {
          if (env.DIALTONE_REGISTRY) {
            try {
              await env.DIALTONE_REGISTRY.put(GRAPH_STATE_R2_KEY, raw, {
                httpMetadata: { contentType: "application/json; charset=utf-8" },
              });
            } catch {
              // ignore
            }
          }
          return parsed;
        }
      }
    } catch {
      // fall through to seed
    }
  }
  const seeded = buildDefaultGraphState(nowIso(nowSec));
  await saveGraphState(env, seeded, nowSec);
  return seeded;
}

async function saveGraphState(env: GatewayEnv, state: GraphState, nowSec?: number): Promise<void> {
  state.updatedAt = nowIso(nowSec);
  if (state.events.length > 120) {
    state.events = state.events.slice(-120);
  }
  const serialized = JSON.stringify(state);
  if (env.DIALTONE_REGISTRY) {
    try {
      await env.DIALTONE_REGISTRY.put(GRAPH_STATE_R2_KEY, serialized, {
        httpMetadata: { contentType: "application/json; charset=utf-8" },
      });
    } catch {
      // ignore read-only test mocks
    }
  }
  if (env.DIALTONE_AUTH_TOKENS) {
    try {
      await env.DIALTONE_AUTH_TOKENS.put(GRAPH_STATE_KEY, serialized);
    } catch {
      // ignore read-only test mocks
    }
  }
}

function extractBearer(request: Request): string {
  const auth = (request.headers.get("Authorization") ?? "").trim();
  if (auth.toLowerCase().startsWith("bearer ")) {
    return auth.slice(7).trim();
  }
  return "";
}

function extractCookie(request: Request, name: string): string {
  const raw = request.headers.get("Cookie") ?? "";
  for (const part of raw.split(";")) {
    const [k, ...rest] = part.trim().split("=");
    if (k === name) return decodeURIComponent(rest.join("="));
  }
  return "";
}

async function isOwnerRequest(
  request: Request,
  env: GatewayEnv,
  host: string,
  nowSec: number,
): Promise<{ isOwner: boolean; subject: string }> {
  const ownerEmail = getOwnerEmail(env).toLowerCase();
  const bearer = extractBearer(request);
  const regTok = ((env as unknown as Record<string, string | undefined>).REGISTRY_TOKEN ?? "").trim();
  if (bearer && regTok && timingSafeEqual(bearer, regTok)) {
    return { isOwner: true, subject: ownerEmail };
  }
  if (bearer) {
    try {
      const cli = await verifyCliBearerToken(request, env);
      if (cli.valid && cli.email && cli.email.toLowerCase() === ownerEmail) {
        return { isOwner: true, subject: ownerEmail };
      }
    } catch {
      // ignore
    }
    try {
      const ag = await verifyAgentBearerToken(request, env, nowSec);
      if (ag.valid && ag.principal && ag.principal.toLowerCase() === ownerEmail) {
        return { isOwner: true, subject: ownerEmail };
      }
    } catch {
      // ignore
    }
  }
  try {
    const sess = await verifySessionCookie(request, env, host, nowSec);
    if (sess.valid && sess.subject && sess.subject.toLowerCase() === ownerEmail) {
      return { isOwner: true, subject: ownerEmail };
    }
  } catch {
    // ignore
  }
  return { isOwner: false, subject: "" };
}

async function resolveGraphPrincipal(
  request: Request,
  env: GatewayEnv,
  host: string,
  nowSec: number,
): Promise<{ principal: GraphPrincipal | null; via: string }> {
  // 1) Scoped Graph Bearer token or dt_graph_session cookie
  const rawTok = extractBearer(request) || extractCookie(request, GRAPH_COOKIE_NAME);
  if (rawTok && rawTok.startsWith("dtg_tok_") && env.DIALTONE_AUTH_TOKENS) {
    const hash = await sha256Hex(rawTok);
    const raw = await env.DIALTONE_AUTH_TOKENS.get(GRAPH_TOKEN_PREFIX + hash);
    if (raw) {
      try {
        const rec = JSON.parse(raw) as GraphTokenRecord;
        if (!rec.expiresAt || Date.parse(rec.expiresAt) > nowSec * 1000) {
          return {
            principal: {
              id: rec.principalId,
              label: rec.label,
              grants: rec.grants,
              createdAt: rec.createdAt,
              lastSeenAt: nowIso(nowSec),
              transport: extractBearer(request) ? "bearer" : "cookie",
            },
            via: extractBearer(request) ? "graph_bearer" : "graph_cookie",
          };
        }
      } catch {
        // invalid record
      }
    }
  }

  // 1b) Approved Dialtone Agent Bearer token (`dtagent_...`, approved via Dialtone iOS app or email)
  if (rawTok && rawTok.startsWith("dtagent_")) {
    try {
      const ag = await verifyAgentBearerToken(request, env, nowSec);
      if (ag.valid) {
        const scopes = ag.effective_scopes || [];
        const isPlanOnly =
          (ag.tags || []).includes("planning") &&
          !scopes.some((s) => s.startsWith("code:write") || s.startsWith("graph:write") || s === "*");
        const perm: GraphPerm = isPlanOnly ? "read" : "write";
        return {
          principal: {
            id: ag.principal || `agent:${ag.agent_name}`,
            label: `${ag.agent_name} (Approved #${ag.channel || "metal"})`,
            grants: [
              { nodeId: 4, perm },
              { nodeId: 14, perm },
              { nodeId: 73, perm },
              { nodeId: 123, perm },
            ],
            createdAt: nowIso(nowSec),
            lastSeenAt: nowIso(nowSec),
            transport: "dtagent-approved",
          },
          via: "dialtone_agent_bearer",
        };
      }
    } catch {
      // fall through
    }
  }

  // 2) Owner fallback (so Tim's browser & CLI automatically have root admin on /graph)
  const owner = await isOwnerRequest(request, env, host, nowSec);
  if (owner.isOwner) {
    return {
      principal: {
        id: `owner:${owner.subject}`,
        label: "Tim Cash (Sovereign Root)",
        grants: [{ nodeId: 1, perm: "admin" }],
        createdAt: nowIso(nowSec),
        lastSeenAt: nowIso(nowSec),
        transport: "owner",
      },
      via: "owner",
    };
  }

  return { principal: null, via: "anonymous" };
}

function buildReadmeMarkdown(opts: {
  origin: string;
  redeemed: boolean;
  principal?: GraphPrincipal;
  token?: string;
  inviteCode?: string;
  accessibleNodeIds?: number[];
}): string {
  const { origin, redeemed, principal, token, accessibleNodeIds } = opts;
  const authHeader = token
    ? `Authorization: Bearer ${token}`
    : "Authorization: Bearer <your-dtg_tok-from-invite-link>";
  const grantsSummary = principal
    ? principal.grants.map((g) => `node:${g.nodeId} (${g.perm} + all descendants)`).join(", ")
    : "redeem a 1-time invite link to receive scoped subtree grants";

  return `# Dialtone Distributed Graph — Collaborative LLM Onboarding

${redeemed && principal && token ? `> **AUTO-AUTHENTICATED (1-TIME LINK CONSUMED)**
> - **Principal**: \`${principal.id}\` (${principal.label})
> - **DAG Subtree Grants**: ${grantsSummary}
> - **Accessible Node IDs**: \`[${(accessibleNodeIds ?? []).join(", ")}]\`
> - **Bearer Token (save immediately — this 1-time link is now burned)**:
>   \`${token}\`
` : `> Open a 1-time invite link (\`${origin}/graph/readme?invite=dtg_inv_...\`) to auto-authenticate, burn the invite, and mint your scoped Bearer token.
`}
## 1. Architecture: One DAG Controls Everything
- **Live UI**: ${origin}/graph (H3 Earth Globe from Assembler UI surrounded by the live distributed Dialtone DAG).
- **Hierarchical Subtree RBAC**: Granting \`read\` or \`write\` on node \`N\` automatically grants access to \`N\` and **every child/descendant** of \`N\` (for example, \`user:14\` granted \`nodes:[4, 73, 123]\` inherits full access to \`dialtone-assembler\`, \`dialtone-ios\`, \`dialtone-graph\`, \`amr.tools\`, \`robot-chat\`, and all child MCP servers/blobs/code).
- **One Graph Authorizes Everything**: Blobs (BLAKE3/SHA-256), code references, plugins, deploys, and MCP tool calls all check \`checkNodeAccess(principal, nodeId, perm)\`.
- **Assembler Convergence Goal**: All code across \`dialtone\`, \`dialtone.earth\`, \`dialtone-ios\`, \`amr.tools\`, \`robot-chat\`, and every plugin is converging to be generated by **Assembler** (\`dialtone-assembler\` now, standalone Assembler next).
- **Latest Iroh Architecture**: Native nodes sync via **Iroh 1.x QUIC** endpoints (direct UDP + automatic Iroh relay fallback), **\`iroh-docs\`** Willow-style prefix namespaces (\`/1/4/73/...\`), **\`iroh-gossip\`** real-time collaborative broadcast, and **\`iroh-blobs\`** content-addressed BLAKE3 storage.

---

## 2. Choose Your Transport (Pick What Your Environment Allows)

### Option A — MCP Server (Recommended for Claude, Antigravity, Codex, Cursor, Grok)
Connect to Streamable HTTP JSON-RPC 2.0 MCP at \`${origin}/graph/mcp\`:

\`\`\`json
{
  "mcpServers": {
    "dialtone-graph": {
      "type": "http",
      "url": "${origin}/graph/mcp",
      "headers": {
        "Authorization": "Bearer ${token ?? "<YOUR_DTG_TOKEN>"}"
      }
    }
  }
}
\`\`\`

Available MCP tools (all gated by your DAG subtree ACL):
- \`graph_whoami\` — inspect your principal ID, subtree grants, and accessible nodes
- \`graph_tree\` — read the full DAG with your per-node effective permissions + Iroh namespaces
- \`graph_node_get\` — inspect a node, its children, blobs, codeRef, and MCP endpoint
- \`graph_node_create\` — create a new child node under any writable parent (live on \`${origin}/graph\`!)
- \`graph_node_update\` — update a node's summary, status, \`codeRef\`, or \`mcpUrl\`
- \`graph_acl_check\` — verify whether a principal can read/write a node and which ancestor granted it
- \`graph_blob_put\` / \`graph_blob_get\` — push/pull content-addressed blobs attached to a DAG node
- \`graph_events\` — read the live collaborative activity stream
- \`graph_metal_bootstrap\` — get native Dialtone \`metal\` / Iroh QUIC join commands

Quick MCP verification:
\`\`\`bash
curl -sS -X POST "${origin}/graph/mcp" \\
  -H "Content-Type: application/json" \\
  -H "${authHeader}" \\
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"graph_whoami","arguments":{}}}'
\`\`\`

### Option B — Plain HTTP REST (Works From Any Sandbox / Tool With HTTPS)
\`\`\`bash
# 1. Inspect the live graph & your ACL permissions
curl -sS "${origin}/graph/api/state" -H "${authHeader}"

# 2. Check your inherited access on node 123 (robot-chat)
curl -sS "${origin}/graph/api/acl?nodeId=123&perm=write" -H "${authHeader}"

# 3. Create a collaborative child node under a node you have write access to (e.g. parentId 4 or 14)
curl -sS -X POST "${origin}/graph/api/nodes" \\
  -H "Content-Type: application/json" \\
  -H "${authHeader}" \\
  -d '{"parentId":14,"kind":"task","title":"Assembler codegen spec","summary":"Drafting next Iroh-docs sync step"}'

# 4. Attach a content-addressed blob to that node
curl -sS -X POST "${origin}/graph/api/nodes/14/blobs" \\
  -H "Content-Type: application/json" \\
  -H "${authHeader}" \\
  -d '{"name":"design.md","contentType":"text/markdown","content":"Hello from collaborating LLM"}'
\`\`\`

### Option C — Live Collaborative Event Stream (SSE / HTTP Polling)
\`\`\`bash
# Live Server-Sent Events stream (or poll GET /graph/api/events?since=<id>)
curl -N "${origin}/graph/api/events" -H "${authHeader}"
\`\`\`

### Option D — Native Dialtone \`metal\` Channel & Iroh QUIC (\`dialtone-graph\` Plugin)
If your environment allows outbound HTTPS/UDP and running binaries:
\`\`\`bash
# 1. Install the single-binary Rust Dialtone daemon (Iroh 1.x QUIC + relay fallback)
curl -fsSL https://dialtone.earth/install.sh | sh

# 2. Install the dialtone-graph plugin from dialtone.earth registry
dialtone plugin install graph

# 3. Sync your scoped subtree directly with ${origin}/graph & local Iroh gossip/blobs
export DIALTONE_GRAPH_TOKEN="${token ?? "<YOUR_DTG_TOKEN>"}"
dialtone graph status --remote "${origin}"
dialtone graph sync --remote "${origin}" --listen 127.0.0.1:8799
\`\`\`
*(If UDP hole-punching is blocked by your firewall, Iroh automatically falls back to HTTPS/QUIC relays, or use Options A/B/C over standard port 443.)*
`;
}

function renderReadmeHtml(opts: {
  origin: string;
  redeemed: boolean;
  burned?: boolean;
  principal?: GraphPrincipal;
  token?: string;
  accessibleNodeIds?: number[];
}): string {
  const md = buildReadmeMarkdown(opts);
  const banner = opts.burned
    ? `<div class="banner err"><strong>410 GONE — INVITE ALREADY USED</strong><br/>This one-time invite link was already redeemed and burned. Request a fresh one-time link from the graph owner.</div>`
    : opts.redeemed && opts.principal && opts.token
      ? `<div class="banner ok">
          <div class="row">
            <strong>AUTO-SIGNED IN · 1-TIME INVITE CONSUMED</strong>
            <a class="btn primary" href="/graph">OPEN LIVE H3 GRAPH UI &rarr;</a>
          </div>
          <div class="kv"><span>Principal</span><code>${escHtml(opts.principal.id)}</code></div>
          <div class="kv"><span>Subtree Grants</span><code>${escHtml(opts.principal.grants.map((g) => `node:${g.nodeId}:${g.perm}`).join(", "))}</code></div>
          <div class="kv"><span>Accessible Nodes</span><code>[${(opts.accessibleNodeIds ?? []).join(", ")}]</code></div>
          <div class="kv"><span>Scoped Bearer Token</span><code>${escHtml(opts.token)}</code></div>
          <div class="hint">Session cookie is already set for this browser. Copy the Bearer token above for MCP / HTTP / CLI clients — this 1-time link cannot be reused.</div>
        </div>`
      : `<div class="banner">
          <div class="row">
            <strong>DIALTONE DISTRIBUTED GRAPH · README</strong>
            <a class="btn primary" href="/graph">OPEN LIVE H3 GRAPH UI &rarr;</a>
          </div>
          <div class="hint">Pass a 1-time invite link (<code>/graph/readme?invite=dtg_inv_...</code>) to auto-authenticate, burn the link, and mint a scoped DAG token. Append <code>?format=md</code> or <code>?format=json</code> for machine-readable output.</div>
        </div>`;

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>dialtone.earth/graph/readme</title>
  <style>
    :root { --bg:#000; --panel:#0b0b0c; --line:#27272a; --ink:#fff; --muted:#a1a1aa; --err:#ef4444; }
    * { box-sizing:border-box; }
    body { margin:0; background:var(--bg); color:var(--ink); font:13px/1.55 ui-monospace,SFMono-Regular,Menlo,monospace; padding:24px; }
    main { max-width:960px; margin:0 auto; }
    .banner { border:1px solid var(--line); background:var(--panel); padding:16px; margin-bottom:20px; }
    .banner.ok { border-color:#fff; }
    .banner.err { border-color:var(--err); color:#fecaca; }
    .row { display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap; margin-bottom:10px; }
    .kv { display:grid; grid-template-columns:160px 1fr; gap:8px; padding:4px 0; border-top:1px solid #18181b; word-break:break-all; }
    .kv span { color:var(--muted); }
    .hint { color:var(--muted); margin-top:10px; font-size:12px; }
    .btn { display:inline-block; padding:6px 12px; border:1px solid var(--line); color:var(--ink); text-decoration:none; }
    .btn.primary { background:#fff; color:#000; border-color:#fff; font-weight:700; }
    pre { white-space:pre-wrap; word-break:break-word; border:1px solid var(--line); background:var(--panel); padding:16px; margin:0; color:#e4e4e7; }
    code { color:#fff; }
  </style>
</head>
<body>
  <main>
    ${banner}
    <pre>${escHtml(md)}</pre>
  </main>
</body>
</html>`;
}

/**
 * Ultra-minimal HTML shell for https://dialtone.earth/graph
 * Strictly monochrome (#000 / #0b0b0c / white highlights / red errors only),
 * zero external scripts, CSP script-src 'self' compliant via /graph/app.js.
 */
function renderGraphHtml(): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover" />
  <link rel="icon" href="/favicon.svg" type="image/svg+xml" />
  <title>dialtone.earth/graph — R3 Cube · S2 H3 Globe · Collaborative DAG Shell</title>
  <style>
    :root { --bg:#000; --panel:rgba(10,10,11,0.88); --line:#27272a; --ink:#fff; --muted:#a1a1aa; --dim:#52525b; --err:#ef4444; }
    * { box-sizing:border-box; margin:0; padding:0; }
    html,body { width:100%; height:100%; overflow:hidden; background:var(--bg); color:var(--ink); font:12px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace; }
    #stage { position:fixed; inset:0; width:100%; height:100%; cursor:grab; touch-action:none; }
    #stage:active { cursor:grabbing; }
    #labels { position:fixed; inset:0; pointer-events:none; overflow:hidden; z-index:2; }
    .axis-lbl { position:absolute; top:0; left:0; font-size:10px; letter-spacing:0.06em; color:#71717a; pointer-events:none; user-select:none; white-space:nowrap; }
    .axis-lbl.hi { color:#fff; font-weight:700; text-shadow:0 0 6px rgba(0,0,0,0.95); }
    .node-lbl { position:absolute; top:0; left:0; pointer-events:auto; background:rgba(0,0,0,0.68); border:1px solid #27272a; color:#d4d4d8; padding:1px 5px; font:10px/1.3 ui-monospace,SFMono-Regular,Menlo,monospace; white-space:nowrap; cursor:pointer; }
    .node-lbl.rw { color:#fff; border-color:#52525b; }
    .node-lbl.locked { color:#71717a; border-color:#18181b; }
    .node-lbl.sel { background:#fff; color:#000; border-color:#fff; font-weight:700; z-index:4; }
    .hud { position:fixed; background:var(--panel); border:1px solid var(--line); backdrop-filter:blur(6px); padding:10px 12px; z-index:5; }
    #hud-top { top:12px; left:12px; right:356px; display:flex; align-items:center; justify-content:space-between; gap:10px; flex-wrap:wrap; }
    #hud-right { top:12px; right:12px; bottom:12px; width:332px; display:flex; flex-direction:column; gap:10px; overflow:hidden; }
    #hud-scale { left:12px; bottom:54px; display:flex; align-items:center; gap:12px; padding:8px 12px; }
    #xyz-triad { display:block; width:64px; height:64px; border:1px solid #18181b; background:rgba(0,0,0,0.55); flex:0 0 auto; }
    .scale-col { display:flex; flex-direction:column; gap:4px; }
    .scale-head { font-size:9.5px; letter-spacing:0.08em; color:var(--muted); text-transform:uppercase; }
    .scale-bar-row { display:flex; align-items:center; gap:8px; }
    #scale-bar-fill { width:100px; height:7px; border-left:1.5px solid #fff; border-right:1.5px solid #fff; border-bottom:1.5px solid #fff; position:relative; }
    #scale-bar-fill::after { content:""; position:absolute; left:50%; bottom:0; width:1px; height:4px; background:#a1a1aa; }
    #scale-bar-text { font-size:10.5px; color:#fff; font-weight:700; white-space:nowrap; }
    .scale-legend { font-size:9.5px; color:var(--muted); display:flex; gap:10px; flex-wrap:wrap; }
    .scale-legend b { color:#fff; font-weight:600; }
    #hud-bottom { left:12px; bottom:12px; right:356px; padding:7px 12px; display:flex; align-items:center; justify-content:space-between; gap:10px; flex-wrap:nowrap; overflow:hidden; white-space:nowrap; font-size:10.5px; color:var(--muted); }
    .title { font-weight:700; letter-spacing:0.06em; font-size:13px; }
    .pill { display:inline-block; border:1px solid var(--line); padding:2px 7px; font-size:10.5px; color:var(--muted); }
    .pill.on { border-color:#fff; color:#fff; }
    .pill.err { border-color:var(--err); color:var(--err); }
    .sec { border-top:1px solid var(--line); padding-top:8px; }
    .sec-h { font-size:10px; letter-spacing:0.09em; color:var(--muted); text-transform:uppercase; margin-bottom:6px; display:flex; justify-content:space-between; }
    select,input,button { background:#000; color:#fff; border:1px solid var(--line); padding:5px 7px; font:inherit; font-size:11px; }
    button { cursor:pointer; }
    button:hover { border-color:#fff; }
    button.primary { background:#fff; color:#000; border-color:#fff; font-weight:700; }
    .kv { display:grid; grid-template-columns:82px 1fr; gap:4px 8px; font-size:11px; margin-bottom:3px; word-break:break-word; }
    .kv b { color:var(--muted); font-weight:400; }
    #events { flex:1 1 auto; min-height:80px; overflow:auto; display:flex; flex-direction:column; gap:5px; }
    .ev { border-left:2px solid var(--line); padding:3px 0 3px 8px; font-size:10.5px; color:var(--muted); }
    .ev.fresh { border-left-color:#fff; color:#fff; }
    .ev.err { border-left-color:var(--err); color:#fecaca; }
    .form-row { display:flex; gap:4px; margin-top:4px; }
    .form-row input { flex:1; min-width:0; }
    a { color:#fff; text-decoration:none; border-bottom:1px solid var(--dim); }
    a:hover { border-bottom-color:#fff; }
    @media (max-width:900px) {
      #hud-top { top:env(safe-area-inset-top, 6px); left:8px; right:8px; padding:6px 8px; gap:5px; }
      #hud-top .title { font-size:11px; }
      #stat-iroh { display:none; }
      #hud-bottom { display:none; }
      #hud-scale { left:8px; bottom:calc(40vh + 6px); bottom:calc(40dvh + 6px); padding:5px 8px; gap:8px; }
      #xyz-triad { width:42px; height:42px; }
      .scale-legend { display:none; }
      #hud-right {
        top:auto;
        left:0;
        right:0;
        bottom:0;
        width:100%;
        height:40vh;
        height:40dvh;
        border-left:none;
        border-right:none;
        border-bottom:none;
        border-top:1px solid #3f3f46;
        padding:10px 12px calc(10px + env(safe-area-inset-bottom, 0px));
        overflow-y:auto;
        -webkit-overflow-scrolling:touch;
        background:rgba(8,8,9,0.96);
      }
      #events { flex:0 0 auto; max-height:150px; }
    }
  </style>
</head>
<body>
  <div id="stage"></div>
  <div id="labels"></div>
  <header id="hud-top" class="hud">
    <div>
      <span class="title">DIALTONE.EARTH / GRAPH</span>
      <span id="stat-nodes" class="pill">0 NODES</span>
      <span id="stat-iroh" class="pill on">R3 · S2 H3 EARTH · S2 GRAPH SHELL</span>
    </div>
    <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
      <label style="color:var(--muted);font-size:10.5px">ACL:</label>
      <select id="acl-principal"></select>
      <button id="btn-r3">R3: ON</button>
      <button id="btn-shell">S2 H3: ON</button>
      <button id="btn-spin">SPIN: ON</button>
      <a class="pill" href="/graph/readme">README / MCP</a>
    </div>
  </header>

  <section id="hud-scale" class="hud" aria-label="R3 XYZ orientation and metric scale bar">
    <canvas id="xyz-triad" width="64" height="64"></canvas>
    <div class="scale-col">
      <div class="scale-head">R3 SCALE BAR · XYZ FRAME</div>
      <div class="scale-bar-row">
        <div id="scale-bar-fill"></div>
        <span id="scale-bar-text">5,000 km (0.78 R⊕)</span>
      </div>
      <div class="scale-legend">
        <span><b>R3 CUBE</b> ±12,232 km</span>
        <span><b>S2 EARTH</b> H3 Land/Ocean R=6,371 km</span>
        <span><b>S2 GRAPH</b> Single Shell R=9,429 km</span>
      </div>
    </div>
  </section>

  <aside id="hud-right" class="hud">
    <div>
      <div class="sec-h"><span>SELECTED DAG NODE</span><span id="node-acl-pill" class="pill">READ</span></div>
      <div id="node-detail"></div>
    </div>
    <div class="sec">
      <div class="sec-h"><span>COLLABORATIVE ADD CHILD</span><span id="who-pill" class="pill">GUEST</span></div>
      <div class="form-row">
        <input id="new-title" placeholder="Child node title..." />
        <select id="new-kind">
          <option value="task">task</option>
          <option value="code">code</option>
          <option value="plugin">plugin</option>
          <option value="mcp">mcp</option>
          <option value="blob">blob</option>
          <option value="note">note</option>
        </select>
      </div>
      <div class="form-row">
        <input id="new-summary" placeholder="Summary / assembler codegen note..." />
        <button id="btn-add" class="primary">ADD</button>
      </div>
      <div id="add-msg" style="font-size:10.5px;margin-top:4px;color:var(--muted)"></div>
    </div>
    <div class="sec" style="flex:1 1 auto;display:flex;flex-direction:column;min-height:0">
      <div class="sec-h"><span>LIVE COLLABORATION STREAM</span><span id="stream-pill" class="pill on">LIVE</span></div>
      <div id="events"></div>
    </div>
  </aside>

  <footer id="hud-bottom" class="hud">
    <span>Drag to orbit R3 cube + S2 H3 Earth + concentric S2 Graph Shell · Scroll to zoom · Click any node to inspect subtree RBAC</span>
    <span id="sync-meta">syncing...</span>
  </footer>
  <script type="module" src="/graph-app.js"></script>
</body>
</html>`;
}

function renderGraphClientJs(): string {
  // Embed the real 1,357 Assembler H3 continental hex centroids right in the zero-dependency client script
  return `(() => {
  const H3_LAND = ${JSON.stringify(H3_LAND_LATLON)};
  const canvas = document.getElementById("stage");
  const ctx = canvas.getContext("2d");
  const selPrincipal = document.getElementById("acl-principal");
  const nodeDetail = document.getElementById("node-detail");
  const nodeAclPill = document.getElementById("node-acl-pill");
  const whoPill = document.getElementById("who-pill");
  const statNodes = document.getElementById("stat-nodes");
  const eventsEl = document.getElementById("events");
  const syncMeta = document.getElementById("sync-meta");
  const btnSpin = document.getElementById("btn-spin");
  const btnAdd = document.getElementById("btn-add");
  const newTitle = document.getElementById("new-title");
  const newKind = document.getElementById("new-kind");
  const newSummary = document.getElementById("new-summary");
  const addMsg = document.getElementById("add-msg");

  let state = null;
  let viewer = null;
  let selectedId = 4;
  let inspectedPrincipalId = "user:14";
  let spinning = true;
  let yaw = 0.65;
  let pitch = 0.26;
  let zoom = 1.0;
  let dragging = false;
  let lastX = 0, lastY = 0;
  let screenNodes = [];
  let landUnitPts = [];

  // Precompute unit sphere coordinates for Assembler H3 continental hexes
  for (let i = 0; i < H3_LAND.length; i += 2) {
    const lat = H3_LAND[i] * Math.PI / 180;
    const lon = H3_LAND[i + 1] * Math.PI / 180;
    const cl = Math.cos(lat);
    landUnitPts.push([cl * Math.cos(lon), Math.sin(lat), cl * Math.sin(lon)]);
  }

  function resize() {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.floor(window.innerWidth * dpr);
    canvas.height = Math.floor(window.innerHeight * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }
  window.addEventListener("resize", resize);
  resize();

  function rot(x, y, z) {
    const cy = Math.cos(yaw), sy = Math.sin(yaw);
    const x1 = x * cy - z * sy;
    const z1 = x * sy + z * cy;
    const cp = Math.cos(pitch), sp = Math.sin(pitch);
    const y2 = y * cp - z1 * sp;
    const z2 = y * sp + z1 * cp;
    return [x1, y2, z2];
  }

  function project(x, y, z, cx, cy, scale) {
    const [rx, ry, rz] = rot(x, y, z);
    const camDist = 5.4 / zoom;
    const persp = camDist / Math.max(1.2, camDist - rz);
    return { sx: cx + rx * scale * persp, sy: cy - ry * scale * persp, rz, persp };
  }

  function nodePos3D(n, idx, total) {
    if (n.id === 1) return [0, 1.38, 0];
    const r = n.orbitRing === 0 ? 1.56 : (n.orbitRing === 1 ? 2.08 : 2.52);
    const a = ((n.orbitAngleDeg ?? (idx * 360 / Math.max(1, total))) * Math.PI) / 180;
    const lat = ((n.orbitLatDeg ?? ((idx % 5 - 2) * 14)) * Math.PI) / 180;
    const cl = Math.cos(lat);
    return [r * cl * Math.cos(a), r * Math.sin(lat), r * cl * Math.sin(a)];
  }

  function computeAccess(principalId, nodeId) {
    if (!state) return { perm: "none", from: null };
    const p = state.principals && state.principals[principalId];
    if (!p) return { perm: "none", from: null };
    const byId = new Map(state.nodes.map((n) => [n.id, n]));
    const grantMap = new Map();
    const rank = { none: 0, read: 1, write: 2, admin: 3 };
    for (const g of p.grants || []) {
      const prev = grantMap.get(g.nodeId) || "none";
      if (rank[g.perm] > rank[prev]) grantMap.set(g.nodeId, g.perm);
    }
    let cur = nodeId, best = "none", from = null;
    const seen = new Set();
    while (cur != null && !seen.has(cur)) {
      seen.add(cur);
      const gp = grantMap.get(cur);
      if (gp && rank[gp] > rank[best]) { best = gp; from = cur; }
      const nd = byId.get(cur);
      cur = nd ? nd.parentId : null;
    }
    return { perm: best, from };
  }

  function renderInspector() {
    if (!state) return;
    const n = state.nodes.find((x) => x.id === selectedId) || state.nodes[0];
    if (!n) return;
    selectedId = n.id;
    const acl = computeAccess(inspectedPrincipalId, n.id);
    nodeAclPill.textContent = acl.perm === "none" ? "LOCKED" : (acl.perm.toUpperCase() + (acl.from !== n.id ? " <- #" + acl.from : ""));
    nodeAclPill.className = "pill " + (acl.perm === "none" ? "err" : "on");
    const kids = state.nodes.filter((x) => x.parentId === n.id);
    const esc = (s) => String(s || "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
    nodeDetail.innerHTML =
      '<div style="font-weight:700;font-size:12.5px;margin-bottom:4px">#' + n.id + ' · ' + esc(n.title) + '</div>' +
      '<div style="color:var(--muted);font-size:11px;margin-bottom:7px">' + esc(n.summary) + '</div>' +
      '<div class="kv"><b>KIND</b><span>' + esc(n.kind) + ' · ' + esc(n.status) + '</span></div>' +
      '<div class="kv"><b>PARENT</b><span>' + (n.parentId ? ("#" + n.parentId) : "ROOT") + ' · ' + kids.length + ' children</span></div>' +
      '<div class="kv"><b>IROH DOC</b><span>' + esc(n.irohNamespace) + '</span></div>' +
      '<div class="kv"><b>GOSSIP</b><span>' + esc(n.gossipTopic) + '</span></div>' +
      (n.codeRef ? '<div class="kv"><b>CODE</b><span>' + esc(n.codeRef) + '</span></div>' : '') +
      (n.mcpUrl ? '<div class="kv"><b>MCP</b><span><a href="' + esc(n.mcpUrl) + '" target="_blank">' + esc(n.mcpUrl) + '</a></span></div>' : '') +
      '<div class="kv"><b>BLOBS</b><span>' + (n.blobs ? n.blobs.length : 0) + ' attached</span></div>' +
      '<div class="kv"><b>UPDATED</b><span>' + esc(n.updatedBy) + '</span></div>';
  }

  function renderEvents() {
    if (!state) return;
    const list = (state.events || []).slice(-25).reverse();
    const esc = (s) => String(s || "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
    eventsEl.innerHTML = list.map((e, i) =>
      '<div class="ev ' + (e.action === "acl_denied" ? "err" : (i === 0 ? "fresh" : "")) + '">' +
        '<div><b style="color:#fff">#' + e.nodeId + ' ' + esc(e.action) + '</b> · ' + esc(e.actor) + '</div>' +
        '<div>' + esc(e.detail) + '</div>' +
        '<div style="color:var(--dim)">' + esc((e.ts || "").slice(11, 19)) + 'Z</div>' +
      '</div>'
    ).join("");
  }

  function refreshPrincipalSelect() {
    if (!state) return;
    const ids = Object.keys(state.principals || {});
    if (viewer && viewer.id && !ids.includes(viewer.id)) ids.unshift(viewer.id);
    const cur = selPrincipal.value || (viewer ? viewer.id : "user:14");
    selPrincipal.innerHTML = ids.map((id) => {
      const p = state.principals[id] || viewer;
      const grants = (p && p.grants || []).map((g) => "#" + g.nodeId + ":" + g.perm).join(",");
      return '<option value="' + id + '">' + id + ' [' + grants + ']</option>';
    }).join("");
    if (ids.includes(cur)) selPrincipal.value = cur;
    inspectedPrincipalId = selPrincipal.value || ids[0] || "user:14";
  }

  function draw() {
    const w = window.innerWidth;
    const h = window.innerHeight;
    ctx.fillStyle = "#000000";
    ctx.fillRect(0, 0, w, h);

    if (spinning && !dragging) yaw += 0.0022;

    const isMobile = w <= 900;
    const rightMargin = isMobile ? 0 : 344;
    const cx = (w - rightMargin) * 0.5;
    const cy = isMobile ? h * 0.35 : h * 0.51;
    const scale = isMobile
      ? Math.min(w, h * 0.50) * 0.175
      : Math.min(w - rightMargin, h) * 0.165;

    // 1. Subtle orbital rings around the H3 Globe
    ctx.strokeStyle = "rgba(255,255,255,0.08)";
    ctx.lineWidth = 1;
    for (const r of [1.56, 2.08, 2.52]) {
      ctx.beginPath();
      for (let i = 0; i <= 72; i++) {
        const a = (i / 72) * Math.PI * 2;
        const p = project(r * Math.cos(a), 0, r * Math.sin(a), cx, cy, scale);
        if (i === 0) ctx.moveTo(p.sx, p.sy); else ctx.lineTo(p.sx, p.sy);
      }
      ctx.stroke();
    }

    // 2. H3 Globe sphere body & crisp limb (Assembler monochrome style)
    const globeR = scale * (5.4 / zoom) / Math.max(1.2, (5.4 / zoom));
    const grad = ctx.createRadialGradient(cx - globeR * 0.28, cy - globeR * 0.28, globeR * 0.08, cx, cy, globeR);
    grad.addColorStop(0, "#1c1c20");
    grad.addColorStop(0.7, "#0b0b0d");
    grad.addColorStop(1, "#020203");
    ctx.beginPath();
    ctx.arc(cx, cy, globeR, 0, Math.PI * 2);
    ctx.fillStyle = grad;
    ctx.fill();
    ctx.strokeStyle = "rgba(255,255,255,0.28)";
    ctx.lineWidth = 1.2;
    ctx.stroke();

    // 3. Latitude / Longitude graticule lines
    ctx.strokeStyle = "rgba(255,255,255,0.07)";
    ctx.lineWidth = 0.7;
    for (let lat = -60; lat <= 60; lat += 30) {
      const lr = lat * Math.PI / 180;
      const cl = Math.cos(lr), sl = Math.sin(lr);
      let drawing = false;
      ctx.beginPath();
      for (let lon = 0; lon <= 360; lon += 6) {
        const a = lon * Math.PI / 180;
        const p = project(cl * Math.cos(a), sl, cl * Math.sin(a), cx, cy, scale);
        if (p.rz > -0.05) {
          if (!drawing) { ctx.moveTo(p.sx, p.sy); drawing = true; } else ctx.lineTo(p.sx, p.sy);
        } else { drawing = false; }
      }
      ctx.stroke();
    }
    for (let lon = 0; lon < 360; lon += 30) {
      const a = lon * Math.PI / 180;
      let drawing = false;
      ctx.beginPath();
      for (let lat = -85; lat <= 85; lat += 5) {
        const lr = lat * Math.PI / 180;
        const p = project(Math.cos(lr) * Math.cos(a), Math.sin(lr), Math.cos(lr) * Math.sin(a), cx, cy, scale);
        if (p.rz > -0.05) {
          if (!drawing) { ctx.moveTo(p.sx, p.sy); drawing = true; } else ctx.lineTo(p.sx, p.sy);
        } else { drawing = false; }
      }
      ctx.stroke();
    }

    // 4. Real Assembler H3 Continental Hexagons (from geo.wasm + land.h3.json)
    const hexR = Math.max(1.8, scale * 0.022);
    for (let i = 0; i < landUnitPts.length; i++) {
      const pt = landUnitPts[i];
      const p = project(pt[0], pt[1], pt[2], cx, cy, scale);
      if (p.rz <= 0.02) continue;
      const alpha = Math.min(0.82, 0.18 + p.rz * 0.65);
      ctx.fillStyle = "rgba(228,228,231," + alpha.toFixed(2) + ")";
      ctx.beginPath();
      for (let k = 0; k < 6; k++) {
        const ang = (Math.PI / 3) * k + Math.PI / 6;
        const hx = p.sx + Math.cos(ang) * hexR * p.persp;
        const hy = p.sy + Math.sin(ang) * hexR * p.persp;
        if (k === 0) ctx.moveTo(hx, hy); else ctx.lineTo(hx, hy);
      }
      ctx.closePath();
      ctx.fill();
    }

    // 5. Distributed Dialtone DAG orbiting the H3 Globe
    if (state && Array.isArray(state.nodes)) {
      const projMap = new Map();
      const projected = state.nodes.map((n, idx) => {
        const [x, y, z] = nodePos3D(n, idx, state.nodes.length);
        const p = project(x, y, z, cx, cy, scale);
        const acl = computeAccess(inspectedPrincipalId, n.id);
        const entry = { n, ...p, acl };
        projMap.set(n.id, entry);
        return entry;
      });

      // Draw DAG parent -> child edges
      for (const item of projected) {
        if (item.n.parentId == null) continue;
        const par = projMap.get(item.n.parentId);
        if (!par) continue;
        const accessible = item.acl.perm !== "none";
        ctx.strokeStyle = accessible ? "rgba(255,255,255,0.48)" : "rgba(113,113,122,0.22)";
        ctx.lineWidth = (item.n.id === selectedId || par.n.id === selectedId) ? 1.8 : 1.0;
        ctx.beginPath();
        ctx.moveTo(par.sx, par.sy);
        ctx.lineTo(item.sx, item.sy);
        ctx.stroke();
      }

      // Draw nodes back-to-front
      projected.sort((a, b) => a.rz - b.rz);
      screenNodes = projected;
      for (const item of projected) {
        const isSel = item.n.id === selectedId;
        const canWrite = item.acl.perm === "write" || item.acl.perm === "admin";
        const canRead = item.acl.perm === "read";
        const rad = (isSel ? 8.5 : (item.n.id === 1 ? 8 : 5.8)) * item.persp;

        if (isSel) {
          ctx.beginPath();
          ctx.arc(item.sx, item.sy, rad + 6, 0, Math.PI * 2);
          ctx.strokeStyle = "#ffffff";
          ctx.lineWidth = 1.4;
          ctx.stroke();
        }

        ctx.beginPath();
        ctx.arc(item.sx, item.sy, rad, 0, Math.PI * 2);
        ctx.fillStyle = canWrite ? "#ffffff" : (canRead ? "#a1a1aa" : "#18181b");
        ctx.fill();
        ctx.strokeStyle = canWrite ? "#ffffff" : (canRead ? "#d4d4d8" : "#52525b");
        ctx.lineWidth = 1.2;
        ctx.stroke();

        // Crisp label
        ctx.font = (isSel ? "700 11px" : "10px") + " ui-monospace,SFMono-Regular,Menlo,monospace";
        ctx.fillStyle = canWrite ? "#ffffff" : (canRead ? "#d4d4d8" : "#71717a");
        ctx.fillText("#" + item.n.id + " " + item.n.slug, item.sx + rad + 6, item.sy + 3.5);
      }
    }

    requestAnimationFrame(draw);
  }

  canvas.addEventListener("pointerdown", (e) => {
    dragging = true; lastX = e.clientX; lastY = e.clientY;
    // Hit test orbiting DAG nodes
    const hitR = window.innerWidth <= 900 ? 24 : 16;
    for (let i = screenNodes.length - 1; i >= 0; i--) {
      const it = screenNodes[i];
      const dx = e.clientX - it.sx, dy = e.clientY - it.sy;
      if (dx * dx + dy * dy <= hitR * hitR) {
        selectedId = it.n.id;
        renderInspector();
        break;
      }
    }
  });
  window.addEventListener("pointermove", (e) => {
    if (!dragging) return;
    yaw += (e.clientX - lastX) * 0.007;
    pitch = Math.max(-1.2, Math.min(1.2, pitch + (e.clientY - lastY) * 0.007));
    lastX = e.clientX; lastY = e.clientY;
  });
  window.addEventListener("pointerup", () => { dragging = false; });
  canvas.addEventListener("wheel", (e) => {
    e.preventDefault();
    zoom = Math.max(0.55, Math.min(2.2, zoom * (e.deltaY > 0 ? 0.94 : 1.06)));
  }, { passive: false });

  btnSpin.onclick = () => {
    spinning = !spinning;
    btnSpin.textContent = "SPIN: " + (spinning ? "ON" : "OFF");
  };
  selPrincipal.onchange = () => {
    inspectedPrincipalId = selPrincipal.value;
    renderInspector();
  };

  btnAdd.onclick = async () => {
    const title = (newTitle.value || "").trim();
    if (!title) { addMsg.textContent = "Enter a child node title."; return; }
    addMsg.style.color = "var(--muted)";
    addMsg.textContent = "Writing child under #" + selectedId + "...";
    try {
      const r = await fetch("/graph/api/nodes", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          parentId: selectedId,
          kind: newKind.value,
          title,
          summary: (newSummary.value || "").trim() || ("Added under node #" + selectedId),
        }),
      });
      const d = await r.json();
      if (!r.ok) {
        addMsg.style.color = "var(--err)";
        addMsg.textContent = d.error || ("HTTP " + r.status);
        return;
      }
      newTitle.value = "";
      newSummary.value = "";
      addMsg.style.color = "#fff";
      addMsg.textContent = "Created node #" + d.node.id + " (inherited via #" + d.acl.inheritedFrom + ")";
      selectedId = d.node.id;
      await pollState();
    } catch (err) {
      addMsg.style.color = "var(--err)";
      addMsg.textContent = String(err);
    }
  };

  async function pollState() {
    try {
      const r = await fetch("/graph/api/state", { cache: "no-store" });
      if (!r.ok) return;
      const data = await r.json();
      state = data.graph;
      viewer = data.viewer || null;
      statNodes.textContent = state.nodes.length + " NODES · " + Object.keys(state.principals || {}).length + " PEERS";
      whoPill.textContent = viewer ? viewer.id : "READ-ONLY";
      whoPill.className = "pill " + (viewer ? "on" : "");
      if (viewer && !selPrincipal.dataset.picked) {
        inspectedPrincipalId = viewer.id;
      }
      refreshPrincipalSelect();
      renderInspector();
      renderEvents();
      syncMeta.textContent = "updated " + (state.updatedAt || "").slice(11, 19) + "Z · topic " + state.irohProtocol.gossipTopic;
    } catch {}
  }
  selPrincipal.addEventListener("change", () => { selPrincipal.dataset.picked = "1"; });

  pollState();
  setInterval(pollState, 3000);
  requestAnimationFrame(draw);
})();`;
}

function buildGraphMcpTools() {
  return [
    {
      name: "graph_whoami",
      description: "Return your authenticated principal ID, granted DAG root nodes, and all accessible descendant node IDs.",
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
    },
    {
      name: "graph_tree",
      description: "List all nodes in the Dialtone distributed graph with parent/child topology, Iroh namespaces, MCP URLs, and your effective read/write permission per node.",
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
    },
    {
      name: "graph_node_get",
      description: "Inspect a specific DAG node, its direct children, attached content-addressed blobs, code references, and ACL inheritance.",
      inputSchema: {
        type: "object",
        properties: { nodeId: { type: "integer", description: "Numeric node ID" } },
        required: ["nodeId"],
      },
    },
    {
      name: "graph_node_create",
      description: "Create a new child node under parentId (requires write access on parentId or any ancestor of parentId). Appears immediately on https://dialtone.earth/graph.",
      inputSchema: {
        type: "object",
        properties: {
          parentId: { type: "integer" },
          kind: { type: "string", enum: ["repo", "plugin", "mcp", "blob", "code", "task", "note"] },
          slug: { type: "string" },
          title: { type: "string" },
          summary: { type: "string" },
          codeRef: { type: "string" },
          mcpUrl: { type: "string" },
        },
        required: ["parentId", "title"],
      },
    },
    {
      name: "graph_node_update",
      description: "Update summary, status, codeRef, or mcpUrl on an existing node (requires write access on that node or an ancestor).",
      inputSchema: {
        type: "object",
        properties: {
          nodeId: { type: "integer" },
          title: { type: "string" },
          summary: { type: "string" },
          status: { type: "string", enum: ["active", "building", "planned", "verified"] },
          codeRef: { type: "string" },
          mcpUrl: { type: "string" },
        },
        required: ["nodeId"],
      },
    },
    {
      name: "graph_acl_check",
      description: "Evaluate hierarchical DAG RBAC for a nodeId and permission (read|write|admin) and return the exact ancestor lineage.",
      inputSchema: {
        type: "object",
        properties: {
          nodeId: { type: "integer" },
          perm: { type: "string", enum: ["read", "write", "admin"] },
          principalId: { type: "string", description: "Optional principal ID to inspect (defaults to caller)" },
        },
        required: ["nodeId"],
      },
    },
    {
      name: "graph_blob_put",
      description: "Store a content-addressed blob (R2 + SHA-256 digest, synced with iroh-blobs) attached to a DAG node where you hold write access.",
      inputSchema: {
        type: "object",
        properties: {
          nodeId: { type: "integer" },
          name: { type: "string" },
          contentType: { type: "string" },
          content: { type: "string" },
        },
        required: ["nodeId", "name", "content"],
      },
    },
    {
      name: "graph_blob_get",
      description: "Fetch a content-addressed blob attached to a DAG node where you hold read access.",
      inputSchema: {
        type: "object",
        properties: {
          nodeId: { type: "integer" },
          digest: { type: "string" },
        },
        required: ["nodeId", "digest"],
      },
    },
    {
      name: "graph_events",
      description: "Read recent live collaborative events on the Dialtone graph.",
      inputSchema: {
        type: "object",
        properties: { limit: { type: "integer" } },
      },
    },
    {
      name: "graph_metal_bootstrap",
      description: "Return network-adaptive instructions for connecting over MCP, HTTP, SSE, or native Dialtone metal / Iroh QUIC.",
      inputSchema: { type: "object", properties: {} },
    },
  ];
}

export async function handleGraphRoute(opts: {
  request: Request;
  env: GatewayEnv;
  securityHeaders: Record<string, string>;
  nowSec?: number;
}): Promise<Response | null> {
  const { request, env, securityHeaders } = opts;
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  if (path !== "/graph" && !path.startsWith("/graph/")) {
    return null;
  }

  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
  const host = url.hostname.toLowerCase();
  const origin = `${url.protocol}//${url.host}`;
  const secHdrs = { ...securityHeaders };

  // 1) GET /graph — Ultra-simple live H3 Globe + Distributed DAG UI
  if (path === "/graph" && (request.method === "GET" || request.method === "HEAD")) {
    return new Response(request.method === "HEAD" ? null : renderGraphHtml(), {
      status: 200,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        ...secHdrs,
      },
    });
  }

  // 2) GET /graph/app.js — Zero-dependency Canvas H3 Globe + DAG renderer (CSP script-src 'self')
  if (path === "/graph/app.js" && (request.method === "GET" || request.method === "HEAD")) {
    return new Response(request.method === "HEAD" ? null : renderGraphClientJs(), {
      status: 200,
      headers: {
        "Content-Type": "application/javascript; charset=utf-8",
        "Cache-Control": "no-store",
        ...secHdrs,
      },
    });
  }

  // 3) GET /graph/readme — Public onboarding OR 1-time invite auto-login + burn!
  if (path === "/graph/readme" && request.method === "GET") {
    const inviteCode = (url.searchParams.get("invite") ?? "").trim();
    const fmt = (url.searchParams.get("format") ?? "").trim().toLowerCase();
    const accept = (request.headers.get("Accept") ?? "").toLowerCase();
    const wantsJson = fmt === "json" || accept.includes("application/json");
    const wantsMd =
      fmt === "md" ||
      fmt === "text" ||
      (!accept.includes("text/html") && !wantsJson);

    if (!inviteCode) {
      const md = buildReadmeMarkdown({ origin, redeemed: false });
      if (wantsJson) {
        return jsonResp({ ok: true, redeemed: false, graphUrl: `${origin}/graph`, mcpUrl: `${origin}/graph/mcp`, markdown: md }, 200, secHdrs);
      }
      if (wantsMd) {
        return new Response(md, { status: 200, headers: { "Content-Type": "text/markdown; charset=utf-8", "Cache-Control": "no-store", ...secHdrs } });
      }
      return new Response(renderReadmeHtml({ origin, redeemed: false }), {
        status: 200,
        headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", ...secHdrs },
      });
    }

    // Redeem & BURN 1-time invite link atomically
    const kv = env.DIALTONE_AUTH_TOKENS;
    const rawInv = kv ? await kv.get(GRAPH_INVITE_PREFIX + inviteCode) : null;
    if (!rawInv) {
      const errBody = { ok: false, error: "Invalid or unknown 1-time graph invite link." };
      return wantsJson
        ? jsonResp(errBody, 404, secHdrs)
        : new Response(renderReadmeHtml({ origin, redeemed: false, burned: true }), {
            status: 404,
            headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", ...secHdrs },
          });
    }

    const inv = JSON.parse(rawInv) as GraphInviteRecord;
    if (inv.used || (inv.expiresAt && Date.parse(inv.expiresAt) <= nowSec * 1000)) {
      if (wantsJson) {
        return jsonResp({ ok: false, error: "This 1-time invite link has already been used or expired.", usedAt: inv.usedAt }, 410, secHdrs);
      }
      if (wantsMd) {
        return new Response("410 Gone: This 1-time invite link was already used and burned.\n", {
          status: 410,
          headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store", ...secHdrs },
        });
      }
      return new Response(renderReadmeHtml({ origin, redeemed: false, burned: true }), {
        status: 410,
        headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", ...secHdrs },
      });
    }

    // Burn invite immediately
    inv.used = true;
    inv.usedAt = nowIso(nowSec);
    inv.usedByAgent = (request.headers.get("User-Agent") ?? "unknown").slice(0, 120);
    await kv!.put(GRAPH_INVITE_PREFIX + inviteCode, JSON.stringify(inv));

    // Mint scoped Bearer token bound to this principal's DAG subtree grants
    const token = `dtg_tok_${randomHex(24)}`;
    const tokenHash = await sha256Hex(token);
    const expiresAt = nowIso(nowSec + 7 * 24 * 3600);
    const tokRec: GraphTokenRecord = {
      tokenHash,
      principalId: inv.principalId,
      label: inv.label,
      grants: inv.grants,
      createdAt: nowIso(nowSec),
      expiresAt,
      inviteCode,
    };
    await kv!.put(GRAPH_TOKEN_PREFIX + tokenHash, JSON.stringify(tokRec), {
      expirationTtl: 7 * 24 * 3600,
    });

    // Record principal & live join event in the shared graph so /graph updates immediately
    const state = await loadGraphState(env, nowSec);
    const principal: GraphPrincipal = {
      id: inv.principalId,
      label: inv.label,
      grants: inv.grants,
      createdAt: nowIso(nowSec),
      lastSeenAt: nowIso(nowSec),
      transport: wantsMd || wantsJson ? "llm-http-mcp" : "browser",
    };
    state.principals[principal.id] = principal;
    const accessibleSet = new Set<number>();
    for (const g of principal.grants) {
      for (const id of listDescendantIds(state, g.nodeId)) accessibleSet.add(id);
    }
    const accessibleNodeIds = Array.from(accessibleSet).sort((a, b) => a - b);
    state.events.push({
      id: `evt-${randomHex(6)}`,
      ts: nowIso(nowSec),
      actor: principal.id,
      action: "principal_joined",
      nodeId: principal.grants[0]?.nodeId ?? 1,
      detail: `${principal.label} auto-authenticated via 1-time invite (grants: ${principal.grants.map((g) => `#${g.nodeId}:${g.perm}`).join(", ")})`,
    });
    await saveGraphState(env, state, nowSec);

    const cookieHeader = `${GRAPH_COOKIE_NAME}=${encodeURIComponent(token)}; Path=/graph; HttpOnly; Secure; SameSite=Lax; Max-Age=${7 * 24 * 3600}`;
    const extraHdrs = { ...secHdrs, "Set-Cookie": cookieHeader };
    const md = buildReadmeMarkdown({
      origin,
      redeemed: true,
      principal,
      token,
      inviteCode,
      accessibleNodeIds,
    });

    if (wantsJson) {
      const safeMd = buildReadmeMarkdown({
        origin,
        redeemed: true,
        principal,
        token: "<REDACTED_USE_JSON_TOKEN_FIELD>",
        inviteCode,
        accessibleNodeIds,
      });
      return jsonResp(
        {
          ok: true,
          redeemed: true,
          oneTimeBurned: true,
          principal,
          token,
          expiresAt,
          accessibleNodeIds,
          endpoints: {
            ui: `${origin}/graph`,
            mcp: `${origin}/graph/mcp`,
            state: `${origin}/graph/api/state`,
            nodes: `${origin}/graph/api/nodes`,
            events: `${origin}/graph/api/events`,
            acl: `${origin}/graph/api/acl`,
          },
          markdown: safeMd,
        },
        200,
        extraHdrs,
      );
    }
    if (wantsMd) {
      return new Response(md, {
        status: 200,
        headers: { "Content-Type": "text/markdown; charset=utf-8", "Cache-Control": "no-store", ...extraHdrs },
      });
    }
    return new Response(
      renderReadmeHtml({ origin, redeemed: true, principal, token, accessibleNodeIds }),
      {
        status: 200,
        headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", ...extraHdrs },
      },
    );
  }

  // 4) POST /graph/api/admin/invites — Owner mints N 1-time invite links
  if (path === "/graph/api/admin/invites" && request.method === "POST") {
    const owner = await isOwnerRequest(request, env, host, nowSec);
    if (!owner.isOwner) {
      return jsonResp({ ok: false, error: "Owner authentication required to mint 1-time graph invites." }, 403, secHdrs);
    }
    const kv = env.DIALTONE_AUTH_TOKENS;
    if (!kv) {
      return jsonResp({ ok: false, error: "DIALTONE_AUTH_TOKENS KV binding unavailable." }, 500, secHdrs);
    }
    let body: {
      count?: number;
      invites?: Array<{ principalId?: string; label?: string; grants?: GraphAclGrant[] }>;
      defaultGrants?: GraphAclGrant[];
      ttlHours?: number;
    } = {};
    try {
      body = (await request.json()) as typeof body;
    } catch {
      return jsonResp({ ok: false, error: "Invalid JSON body." }, 400, secHdrs);
    }
    const ttlHours = Math.min(24 * 30, Math.max(1, Number(body.ttlHours || 24 * 7)));
    const expiresAt = nowIso(nowSec + ttlHours * 3600);
    const defaultGrants: GraphAclGrant[] =
      Array.isArray(body.defaultGrants) && body.defaultGrants.length > 0
        ? body.defaultGrants
        : [
            { nodeId: 4, perm: "write" },
            { nodeId: 73, perm: "write" },
            { nodeId: 123, perm: "write" },
          ];
    const specs =
      Array.isArray(body.invites) && body.invites.length > 0
        ? body.invites.slice(0, 20)
        : Array.from({ length: Math.min(20, Math.max(1, Number(body.count || 5))) }, (_, i) => ({
            principalId: `llm:${14 + i}`,
            label: `Collaborator LLM #${i + 1}`,
            grants: defaultGrants,
          }));

    const created: Array<{
      code: string;
      url: string;
      principalId: string;
      label: string;
      grants: GraphAclGrant[];
      expiresAt: string;
    }> = [];
    for (const sp of specs) {
      const code = `dtg_inv_${randomHex(16)}`;
      const grants = Array.isArray(sp.grants) && sp.grants.length > 0 ? sp.grants : defaultGrants;
      const rec: GraphInviteRecord = {
        code,
        principalId: (sp.principalId || `llm:${randomHex(3)}`).trim(),
        label: (sp.label || "Collaborator LLM").trim(),
        grants,
        createdBy: owner.subject,
        createdAt: nowIso(nowSec),
        expiresAt,
        used: false,
      };
      await kv.put(GRAPH_INVITE_PREFIX + code, JSON.stringify(rec), {
        expirationTtl: ttlHours * 3600,
      });
      created.push({
        code,
        url: `${origin}/graph/readme?invite=${code}`,
        principalId: rec.principalId,
        label: rec.label,
        grants: rec.grants,
        expiresAt,
      });
    }
    return jsonResp({ ok: true, count: created.length, invites: created }, 200, secHdrs);
  }

  // Resolve caller principal for API & MCP routes
  const { principal, via } = await resolveGraphPrincipal(request, env, host, nowSec);

  // 5) GET /graph/api/state — Public topology view for /graph UI + authenticated caller permissions
  if (path === "/graph/api/state" && request.method === "GET") {
    const state = await loadGraphState(env, nowSec);
    const permissions: Record<number, AclCheckResult> = {};
    if (principal) {
      for (const n of state.nodes) {
        permissions[n.id] = checkNodeAccess(state, principal, n.id, "read");
      }
    }
    return jsonResp({ ok: true, via, viewer: principal, permissions, graph: state }, 200, secHdrs);
  }

  // 6) GET /graph/api/acl?nodeId=123&perm=write&principalId=user:14
  if (path === "/graph/api/acl" && request.method === "GET") {
    const state = await loadGraphState(env, nowSec);
    const nodeId = Number(url.searchParams.get("nodeId") || 0);
    const perm = (url.searchParams.get("perm") || "read") as GraphPerm;
    const pid = (url.searchParams.get("principalId") || "").trim();
    const targetPrincipal = pid ? state.principals[pid] ?? null : principal;
    const acl = checkNodeAccess(state, targetPrincipal, nodeId, perm);
    return jsonResp({ ok: true, principalId: targetPrincipal?.id ?? null, acl }, 200, secHdrs);
  }

  // 7) GET /graph/api/events — Live SSE stream or JSON event log
  if (path === "/graph/api/events" && request.method === "GET") {
    const state = await loadGraphState(env, nowSec);
    const accept = (request.headers.get("Accept") ?? "").toLowerCase();
    if (accept.includes("text/event-stream")) {
      const payload =
        `event: snapshot\ndata: ${JSON.stringify({ updatedAt: state.updatedAt, events: state.events.slice(-20) })}\n\n`;
      return new Response(payload, {
        status: 200,
        headers: {
          "Content-Type": "text/event-stream; charset=utf-8",
          "Cache-Control": "no-store",
          ...secHdrs,
        },
      });
    }
    const limit = Math.min(100, Math.max(1, Number(url.searchParams.get("limit") || 40)));
    return jsonResp({ ok: true, events: state.events.slice(-limit) }, 200, secHdrs);
  }

  // 8) POST /graph/api/nodes — Create child node (DAG-ACL gated on parentId)
  if (path === "/graph/api/nodes" && request.method === "POST") {
    const state = await loadGraphState(env, nowSec);
    let body: {
      parentId?: number;
      kind?: GraphNodeKind;
      slug?: string;
      title?: string;
      summary?: string;
      codeRef?: string;
      mcpUrl?: string;
    };
    try {
      body = (await request.json()) as typeof body;
    } catch {
      return jsonResp({ ok: false, error: "Invalid JSON body." }, 400, secHdrs);
    }
    const parentId = Number(body.parentId);
    const title = String(body.title ?? "").trim().slice(0, 120);
    if (!Number.isInteger(parentId) || !title) {
      return jsonResp({ ok: false, error: "parentId (integer) and title are required." }, 400, secHdrs);
    }
    const acl = checkNodeAccess(state, principal, parentId, "write");
    if (!acl.allowed) {
      state.events.push({
        id: `evt-${randomHex(6)}`,
        ts: nowIso(nowSec),
        actor: principal?.id ?? "anonymous",
        action: "acl_denied",
        nodeId: parentId,
        detail: acl.reason,
      });
      await saveGraphState(env, state, nowSec);
      return jsonResp({ ok: false, error: acl.reason, acl }, principal ? 403 : 401, secHdrs);
    }
    const parent = state.nodes.find((n) => n.id === parentId)!;
    const id = state.nextNodeId++;
    const slug = (body.slug || title)
      .toLowerCase()
      .replace(/[^a-z0-9-]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 32) || `node-${id}`;
    const siblingCount = state.nodes.filter((n) => n.parentId === parentId).length;
    const node: GraphNode = {
      id,
      slug,
      parentId,
      kind: body.kind || "task",
      title,
      summary: String(body.summary ?? "").trim().slice(0, 500),
      status: "active",
      orbitRing: Math.min(2, parent.orbitRing + 1),
      orbitAngleDeg: (parent.orbitAngleDeg + 18 + siblingCount * 23) % 360,
      orbitLatDeg: Math.max(-55, Math.min(55, parent.orbitLatDeg + ((siblingCount % 2 === 0 ? 1 : -1) * 18))),
      irohNamespace: `${parent.irohNamespace}/${id}`,
      gossipTopic: `${parent.gossipTopic}.${slug}`,
      codeRef: body.codeRef ? String(body.codeRef).trim().slice(0, 240) : undefined,
      mcpUrl: body.mcpUrl ? String(body.mcpUrl).trim().slice(0, 240) : undefined,
      blobs: [],
      updatedBy: principal!.id,
      updatedAt: nowIso(nowSec),
    };
    if (!state.principals[principal!.id]) {
      state.principals[principal!.id] = principal!;
    }
    state.nodes.push(node);
    state.events.push({
      id: `evt-${randomHex(6)}`,
      ts: nowIso(nowSec),
      actor: principal!.id,
      action: "node_created",
      nodeId: node.id,
      detail: `Created #${node.id} (${node.title}) under #${parentId} via ancestor #${acl.inheritedFrom}`,
    });
    await saveGraphState(env, state, nowSec);
    return jsonResp({ ok: true, node, acl }, 201, secHdrs);
  }

  // 9) Node-specific routes: GET/PATCH /graph/api/nodes/:id and POST/GET /graph/api/nodes/:id/blobs
  const nodeMatch = path.match(/^\/graph\/api\/nodes\/(\d+)(\/blobs(?:\/([^/]+))?)?$/);
  if (nodeMatch) {
    const nodeId = Number(nodeMatch[1]);
    const isBlobs = Boolean(nodeMatch[2]);
    const blobDigest = nodeMatch[3] ? decodeURIComponent(nodeMatch[3]) : "";
    const state = await loadGraphState(env, nowSec);
    const node = state.nodes.find((n) => n.id === nodeId);
    if (!node) {
      return jsonResp({ ok: false, error: `Node ${nodeId} not found.` }, 404, secHdrs);
    }

    if (!isBlobs && request.method === "GET") {
      const acl = checkNodeAccess(state, principal, nodeId, "read");
      if (!acl.allowed) {
        return jsonResp({ ok: false, error: acl.reason, acl }, principal ? 403 : 401, secHdrs);
      }
      const children = state.nodes.filter((n) => n.parentId === nodeId);
      return jsonResp({ ok: true, node, children, acl }, 200, secHdrs);
    }

    if (!isBlobs && (request.method === "PATCH" || request.method === "PUT")) {
      const acl = checkNodeAccess(state, principal, nodeId, "write");
      if (!acl.allowed) {
        return jsonResp({ ok: false, error: acl.reason, acl }, principal ? 403 : 401, secHdrs);
      }
      const body = (await request.json()) as Partial<GraphNode>;
      if (typeof body.title === "string" && body.title.trim()) node.title = body.title.trim().slice(0, 120);
      if (typeof body.summary === "string") node.summary = body.summary.trim().slice(0, 500);
      if (body.status && ["active", "building", "planned", "verified"].includes(body.status)) node.status = body.status;
      if (typeof body.codeRef === "string") node.codeRef = body.codeRef.trim().slice(0, 240);
      if (typeof body.mcpUrl === "string") node.mcpUrl = body.mcpUrl.trim().slice(0, 240);
      node.updatedBy = principal!.id;
      node.updatedAt = nowIso(nowSec);
      state.events.push({
        id: `evt-${randomHex(6)}`,
        ts: nowIso(nowSec),
        actor: principal!.id,
        action: "node_updated",
        nodeId: node.id,
        detail: `Updated #${node.id} (${node.title})`,
      });
      await saveGraphState(env, state, nowSec);
      return jsonResp({ ok: true, node, acl }, 200, secHdrs);
    }

    if (isBlobs && request.method === "POST") {
      const acl = checkNodeAccess(state, principal, nodeId, "write");
      if (!acl.allowed) {
        return jsonResp({ ok: false, error: acl.reason, acl }, principal ? 403 : 401, secHdrs);
      }
      const body = (await request.json()) as { name?: string; contentType?: string; content?: string };
      const content = String(body.content ?? "");
      const name = String(body.name ?? "blob.txt").trim().slice(0, 120);
      const contentType = String(body.contentType ?? "text/plain; charset=utf-8").trim().slice(0, 80);
      const rawBytes = new TextEncoder().encode(content);
      const digest = `sha256:${await sha256Hex(rawBytes)}`;
      if (env.DIALTONE_REGISTRY) {
        await env.DIALTONE_REGISTRY.put(`graph-blobs/${digest}`, rawBytes, {
          httpMetadata: { contentType },
        });
      }
      const ref: GraphBlobRef = {
        digest,
        name,
        contentType,
        bytes: rawBytes.byteLength,
        uploadedBy: principal!.id,
        uploadedAt: nowIso(nowSec),
      };
      node.blobs = [...(node.blobs || []).filter((b) => b.digest !== digest), ref];
      node.updatedBy = principal!.id;
      node.updatedAt = nowIso(nowSec);
      state.events.push({
        id: `evt-${randomHex(6)}`,
        ts: nowIso(nowSec),
        actor: principal!.id,
        action: "blob_attached",
        nodeId: node.id,
        detail: `Attached blob ${name} (${rawBytes.byteLength} B, ${digest.slice(0, 19)}) to #${node.id}`,
      });
      await saveGraphState(env, state, nowSec);
      return jsonResp({ ok: true, blob: ref, acl }, 201, secHdrs);
    }

    if (isBlobs && request.method === "GET") {
      const acl = checkNodeAccess(state, principal, nodeId, "read");
      if (!acl.allowed) {
        return jsonResp({ ok: false, error: acl.reason, acl }, principal ? 403 : 401, secHdrs);
      }
      if (!blobDigest) {
        return jsonResp({ ok: true, nodeId, blobs: node.blobs || [], acl }, 200, secHdrs);
      }
      const ref = (node.blobs || []).find((b) => b.digest === blobDigest);
      if (!ref) {
        return jsonResp({ ok: false, error: `Blob ${blobDigest} not attached to node ${nodeId}.` }, 404, secHdrs);
      }
      const obj = env.DIALTONE_REGISTRY ? await env.DIALTONE_REGISTRY.get(`graph-blobs/${blobDigest}`) : null;
      const text = obj ? new TextDecoder().decode(await obj.arrayBuffer()) : "";
      return jsonResp({ ok: true, blob: ref, content: text, acl }, 200, secHdrs);
    }
  }

  // 10) /graph/mcp — Streamable HTTP JSON-RPC 2.0 MCP Server gated by DAG RBAC
  if (path === "/graph/mcp") {
    if (request.method === "GET") {
      return jsonResp(
        {
          ok: true,
          server: "dialtone-graph-mcp",
          version: GRAPH_MCP_VERSION,
          transport: "streamable-http-jsonrpc-2.0",
          auth: "Authorization: Bearer <dtg_tok_...> (minted by redeeming /graph/readme?invite=...)",
          readmeUrl: `${origin}/graph/readme`,
          uiUrl: `${origin}/graph`,
          tools: buildGraphMcpTools().map((t) => ({ name: t.name, description: t.description })),
        },
        200,
        secHdrs,
      );
    }
    if (request.method !== "POST") {
      return jsonResp({ ok: false, error: "Use GET for discovery or POST JSON-RPC 2.0 for /graph/mcp." }, 405, secHdrs);
    }
    let rpc: { jsonrpc?: string; id?: unknown; method?: string; params?: Record<string, unknown> };
    try {
      rpc = (await request.json()) as typeof rpc;
    } catch {
      return jsonResp({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400, secHdrs);
    }
    const rpcId = rpc.id ?? null;
    const method = String(rpc.method ?? "");

    if (method === "initialize") {
      return jsonResp(
        {
          jsonrpc: "2.0",
          id: rpcId,
          result: {
            protocolVersion: "2025-03-26",
            capabilities: { tools: {} },
            serverInfo: { name: "dialtone-graph-mcp", version: GRAPH_MCP_VERSION },
            instructions:
              "Dialtone Distributed Graph MCP server. Every node, blob, code reference, and child subtree is authorized by hierarchical DAG RBAC. Start with graph_whoami and graph_tree.",
          },
        },
        200,
        secHdrs,
      );
    }
    if (method === "notifications/initialized") {
      return new Response(null, { status: 202, headers: secHdrs });
    }
    if (!principal) {
      return jsonResp(
        {
          jsonrpc: "2.0",
          id: rpcId,
          error: {
            code: -32001,
            message: `Authentication required. Open your 1-time ${origin}/graph/readme?invite=... link to receive a scoped Bearer token, then pass Authorization: Bearer <token>.`,
          },
        },
        401,
        secHdrs,
      );
    }
    if (method === "tools/list") {
      return jsonResp({ jsonrpc: "2.0", id: rpcId, result: { tools: buildGraphMcpTools() } }, 200, secHdrs);
    }
    if (method === "tools/call") {
      const params = (rpc.params ?? {}) as { name?: string; arguments?: Record<string, unknown> };
      const toolName = String(params.name ?? "");
      const args = (params.arguments ?? {}) as Record<string, unknown>;
      const state = await loadGraphState(env, nowSec);
      const okTool = (payload: unknown) =>
        jsonResp(
          {
            jsonrpc: "2.0",
            id: rpcId,
            result: { content: [{ type: "text", text: JSON.stringify(payload, null, 2) }] },
          },
          200,
          secHdrs,
        );
      const errTool = (msg: string, extra?: unknown) =>
        jsonResp(
          {
            jsonrpc: "2.0",
            id: rpcId,
            result: {
              isError: true,
              content: [{ type: "text", text: JSON.stringify({ ok: false, error: msg, ...(extra ? { detail: extra } : {}) }, null, 2) }],
            },
          },
          200,
          secHdrs,
        );

      if (toolName === "graph_whoami") {
        const accessible = state.nodes
          .map((n) => ({ id: n.id, slug: n.slug, acl: checkNodeAccess(state, principal, n.id, "read") }))
          .filter((x) => x.acl.allowed);
        return okTool({
          ok: true,
          principal,
          accessibleNodes: accessible.map((x) => ({
            id: x.id,
            slug: x.slug,
            perm: x.acl.effectivePerm,
            inheritedFrom: x.acl.inheritedFrom,
          })),
          irohProtocol: state.irohProtocol,
        });
      }
      if (toolName === "graph_tree") {
        return okTool({
          ok: true,
          principalId: principal.id,
          irohProtocol: state.irohProtocol,
          nodes: state.nodes.map((n) => ({
            id: n.id,
            slug: n.slug,
            parentId: n.parentId,
            kind: n.kind,
            title: n.title,
            status: n.status,
            irohNamespace: n.irohNamespace,
            mcpUrl: n.mcpUrl,
            codeRef: n.codeRef,
            blobCount: n.blobs.length,
            effectivePerm: checkNodeAccess(state, principal, n.id, "read").effectivePerm,
          })),
        });
      }
      if (toolName === "graph_node_get") {
        const nodeId = Number(args.nodeId);
        const acl = checkNodeAccess(state, principal, nodeId, "read");
        if (!acl.allowed) return errTool(acl.reason, acl);
        const node = state.nodes.find((n) => n.id === nodeId);
        const children = state.nodes.filter((n) => n.parentId === nodeId);
        return okTool({ ok: true, node, children, acl });
      }
      if (toolName === "graph_acl_check") {
        const nodeId = Number(args.nodeId);
        const perm = (args.perm as GraphPerm) || "read";
        const pid = typeof args.principalId === "string" && args.principalId.trim() ? args.principalId.trim() : "";
        const target = pid ? state.principals[pid] ?? null : principal;
        return okTool({ ok: true, principalId: target?.id ?? null, acl: checkNodeAccess(state, target, nodeId, perm) });
      }
      if (toolName === "graph_node_create") {
        const parentId = Number(args.parentId);
        const title = String(args.title ?? "").trim().slice(0, 120);
        if (!Number.isInteger(parentId) || !title) return errTool("parentId and title are required.");
        const acl = checkNodeAccess(state, principal, parentId, "write");
        if (!acl.allowed) return errTool(acl.reason, acl);
        const parent = state.nodes.find((n) => n.id === parentId)!;
        const id = state.nextNodeId++;
        const slug = String(args.slug || title)
          .toLowerCase()
          .replace(/[^a-z0-9-]+/g, "-")
          .replace(/^-+|-+$/g, "")
          .slice(0, 32) || `node-${id}`;
        const siblingCount = state.nodes.filter((n) => n.parentId === parentId).length;
        const node: GraphNode = {
          id,
          slug,
          parentId,
          kind: (args.kind as GraphNodeKind) || "task",
          title,
          summary: String(args.summary ?? "").trim().slice(0, 500),
          status: "active",
          orbitRing: Math.min(2, parent.orbitRing + 1),
          orbitAngleDeg: (parent.orbitAngleDeg + 18 + siblingCount * 23) % 360,
          orbitLatDeg: Math.max(-55, Math.min(55, parent.orbitLatDeg + ((siblingCount % 2 === 0 ? 1 : -1) * 18))),
          irohNamespace: `${parent.irohNamespace}/${id}`,
          gossipTopic: `${parent.gossipTopic}.${slug}`,
          codeRef: typeof args.codeRef === "string" ? args.codeRef.trim().slice(0, 240) : undefined,
          mcpUrl: typeof args.mcpUrl === "string" ? args.mcpUrl.trim().slice(0, 240) : undefined,
          blobs: [],
          updatedBy: principal.id,
          updatedAt: nowIso(nowSec),
        };
        if (!state.principals[principal.id]) {
          state.principals[principal.id] = principal;
        }
        state.nodes.push(node);
        state.events.push({
          id: `evt-${randomHex(6)}`,
          ts: nowIso(nowSec),
          actor: principal.id,
          action: "node_created",
          nodeId: node.id,
          detail: `[MCP] Created #${node.id} (${node.title}) under #${parentId} via ancestor #${acl.inheritedFrom}`,
        });
        await saveGraphState(env, state, nowSec);
        return okTool({ ok: true, node, acl });
      }
      if (toolName === "graph_node_update") {
        const nodeId = Number(args.nodeId);
        const acl = checkNodeAccess(state, principal, nodeId, "write");
        if (!acl.allowed) return errTool(acl.reason, acl);
        const node = state.nodes.find((n) => n.id === nodeId)!;
        if (typeof args.title === "string" && args.title.trim()) node.title = args.title.trim().slice(0, 120);
        if (typeof args.summary === "string") node.summary = args.summary.trim().slice(0, 500);
        if (typeof args.status === "string" && ["active", "building", "planned", "verified"].includes(args.status)) {
          node.status = args.status as GraphNode["status"];
        }
        if (typeof args.codeRef === "string") node.codeRef = args.codeRef.trim().slice(0, 240);
        if (typeof args.mcpUrl === "string") node.mcpUrl = args.mcpUrl.trim().slice(0, 240);
        node.updatedBy = principal.id;
        node.updatedAt = nowIso(nowSec);
        state.events.push({
          id: `evt-${randomHex(6)}`,
          ts: nowIso(nowSec),
          actor: principal.id,
          action: "node_updated",
          nodeId: node.id,
          detail: `[MCP] Updated #${node.id} (${node.title})`,
        });
        await saveGraphState(env, state, nowSec);
        return okTool({ ok: true, node, acl });
      }
      if (toolName === "graph_blob_put") {
        const nodeId = Number(args.nodeId);
        const acl = checkNodeAccess(state, principal, nodeId, "write");
        if (!acl.allowed) return errTool(acl.reason, acl);
        const node = state.nodes.find((n) => n.id === nodeId)!;
        const name = String(args.name ?? "blob.txt").trim().slice(0, 120);
        const contentType = String(args.contentType ?? "text/plain; charset=utf-8").trim().slice(0, 80);
        const rawBytes = new TextEncoder().encode(String(args.content ?? ""));
        const digest = `sha256:${await sha256Hex(rawBytes)}`;
        if (env.DIALTONE_REGISTRY) {
          await env.DIALTONE_REGISTRY.put(`graph-blobs/${digest}`, rawBytes, { httpMetadata: { contentType } });
        }
        const ref: GraphBlobRef = {
          digest,
          name,
          contentType,
          bytes: rawBytes.byteLength,
          uploadedBy: principal.id,
          uploadedAt: nowIso(nowSec),
        };
        node.blobs = [...(node.blobs || []).filter((b) => b.digest !== digest), ref];
        node.updatedBy = principal.id;
        node.updatedAt = nowIso(nowSec);
        state.events.push({
          id: `evt-${randomHex(6)}`,
          ts: nowIso(nowSec),
          actor: principal.id,
          action: "blob_attached",
          nodeId: node.id,
          detail: `[MCP] Attached blob ${name} (${rawBytes.byteLength} B) to #${node.id}`,
        });
        await saveGraphState(env, state, nowSec);
        return okTool({ ok: true, blob: ref, acl });
      }
      if (toolName === "graph_blob_get") {
        const nodeId = Number(args.nodeId);
        const digest = String(args.digest ?? "");
        const acl = checkNodeAccess(state, principal, nodeId, "read");
        if (!acl.allowed) return errTool(acl.reason, acl);
        const node = state.nodes.find((n) => n.id === nodeId)!;
        const ref = (node.blobs || []).find((b) => b.digest === digest);
        if (!ref) return errTool(`Blob ${digest} not found on node ${nodeId}.`);
        const obj = env.DIALTONE_REGISTRY ? await env.DIALTONE_REGISTRY.get(`graph-blobs/${digest}`) : null;
        return okTool({ ok: true, blob: ref, content: obj ? new TextDecoder().decode(await obj.arrayBuffer()) : "", acl });
      }
      if (toolName === "graph_events") {
        const limit = Math.min(100, Math.max(1, Number(args.limit || 25)));
        return okTool({ ok: true, events: state.events.slice(-limit) });
      }
      if (toolName === "graph_metal_bootstrap") {
        return okTool({
          ok: true,
          transports: {
            mcp: `${origin}/graph/mcp`,
            http: `${origin}/graph/api/state`,
            sse: `${origin}/graph/api/events`,
            ui: `${origin}/graph`,
            nativeIroh: {
              installDialtone: "curl -fsSL https://dialtone.earth/install.sh | sh",
              installGraphPlugin: "dialtone plugin install graph",
              syncCommand: `dialtone graph sync --remote ${origin} --listen 127.0.0.1:8799`,
              irohConcepts: ["iroh-quic-1.x", "iroh-docs-prefix-acl", "iroh-gossip", "iroh-blobs-blake3"],
              relayFallback: "automatic HTTPS/QUIC relay when direct UDP is blocked",
            },
          },
        });
      }
      return errTool(`Unknown tool: ${toolName}`);
    }
    return jsonResp({ jsonrpc: "2.0", id: rpcId, error: { code: -32601, message: `Method not found: ${method}` } }, 404, secHdrs);
  }

  return jsonResp({ ok: false, error: "Graph route not found." }, 404, secHdrs);
}
