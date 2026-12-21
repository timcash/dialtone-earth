// Pure-HTTP Git Smart HTTP (/git/<repo>.git/*), Direct HTTP Search,
// Branch Test Attestation Gate, and Cloudflare-Wins Bidirectional GitHub Mirror.
// Runs natively on Cloudflare Workers + R2 + Durable Objects (zero external tools).

import type { RegistryEnv } from "./registry.ts";
import {
  collectReachableGitObjects,
  parseGitPackfile,
} from "./git-pack.ts";

export type GitObjectType = "commit" | "tree" | "blob" | "tag";

export interface GitObject {
  type: GitObjectType;
  sha: string;
  data: Uint8Array;
}

export interface BranchTestAttestation {
  repo: string;
  branch: string;
  sha: string;
  stage: "bootstrap" | "slides" | "all";
  passed: boolean;
  checks: string[];
  attested_by: string;
  attested_at: string;
}

export interface GitHubMirrorState {
  repo: string;
  github_repo: string;
  policy: "cloudflare-source-of-truth";
  last_mirrored_sha: string;
  last_sync_at: string;
  last_direction: "outbound" | "inbound" | "reconcile" | "none";
  diverged_archives: Array<{
    github_sha: string;
    archived_ref: string;
    archived_at: string;
  }>;
}

export interface RepoRefState {
  repo: string;
  default_branch: string;
  refs: Record<string, string>; // e.g. "refs/heads/main" -> 40-char hex sha
  attestations: Record<string, BranchTestAttestation>; // keyed by branch
  mirror: GitHubMirrorState;
  updated_at: string;
}

const ZERO_SHA = "0000000000000000000000000000000000000000";
const REPO_NAME_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const SHA_RE = /^[a-f0-9]{40}$/;
const FORBIDDEN_SECRET_PATTERNS = [
  /BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY/,
  /ghp_[A-Za-z0-9]{20,}/,
  /sk_live_[A-Za-z0-9]{16,}/,
  /iroh-blobs:\/\/ticket\//,
];

// ---------------------------------------------------------------------------
// 1. Git Wire Protocol (pkt-line, SHA-1 objects, zlib, PACK v2)
// ---------------------------------------------------------------------------

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: false });

export function concatBytes(chunks: Uint8Array[]): Uint8Array<ArrayBuffer> {
  let total = 0;
  for (const c of chunks) total += c.byteLength;
  const out = new Uint8Array(new ArrayBuffer(total));
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

export function hexFromBytes(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function bytesFromHex(hex: string): Uint8Array {
  const clean = hex.trim().toLowerCase();
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function pktLine(payload: string | Uint8Array): Uint8Array {
  const body = typeof payload === "string" ? textEncoder.encode(payload) : payload;
  const len = body.byteLength + 4;
  const prefix = textEncoder.encode(len.toString(16).padStart(4, "0"));
  return concatBytes([prefix, body]);
}

export function pktFlush(): Uint8Array {
  return textEncoder.encode("0000");
}

export function parsePktLines(raw: Uint8Array): { lines: Uint8Array[]; restOffset: number } {
  const lines: Uint8Array[] = [];
  let offset = 0;
  while (offset + 4 <= raw.byteLength) {
    const lenHex = textDecoder.decode(raw.subarray(offset, offset + 4));
    if (!/^[0-9a-fA-F]{4}$/.test(lenHex)) {
      break;
    }
    const len = parseInt(lenHex, 16);
    offset += 4;
    if (len === 0) {
      // flush-pkt
      break;
    }
    if (len < 4 || offset + (len - 4) > raw.byteLength) {
      break;
    }
    lines.push(raw.subarray(offset, offset + (len - 4)));
    offset += len - 4;
  }
  return { lines, restOffset: offset };
}

export async function sha1Bytes(data: Uint8Array): Promise<Uint8Array> {
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  const digest = await crypto.subtle.digest("SHA-1", copy.buffer);
  return new Uint8Array(digest);
}

export async function hashGitObject(type: GitObjectType, payload: Uint8Array): Promise<string> {
  const header = textEncoder.encode(`${type} ${payload.byteLength}\0`);
  const full = concatBytes([header, payload]);
  return hexFromBytes(await sha1Bytes(full));
}

export async function zlibDeflate(data: Uint8Array): Promise<Uint8Array> {
  const cs = new CompressionStream("deflate");
  const writer = cs.writable.getWriter();
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  void writer.write(copy).then(() => writer.close());
  const buf = await new Response(cs.readable).arrayBuffer();
  return new Uint8Array(buf);
}

export async function zlibInflate(data: Uint8Array): Promise<Uint8Array> {
  const ds = new DecompressionStream("deflate");
  const writer = ds.writable.getWriter();
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  void writer.write(copy).then(() => writer.close());
  const buf = await new Response(ds.readable).arrayBuffer();
  return new Uint8Array(buf);
}

function gitTypeToPackCode(type: GitObjectType): number {
  switch (type) {
    case "commit":
      return 1;
    case "tree":
      return 2;
    case "blob":
      return 3;
    case "tag":
      return 4;
  }
}

function packCodeToGitType(code: number): GitObjectType | null {
  switch (code) {
    case 1:
      return "commit";
    case 2:
      return "tree";
    case 3:
      return "blob";
    case 4:
      return "tag";
    default:
      return null;
  }
}

function encodePackObjectHeader(typeCode: number, size: number): Uint8Array {
  const bytes: number[] = [];
  let first = ((typeCode & 0x07) << 4) | (size & 0x0f);
  let remaining = size >>> 4;
  if (remaining > 0) first |= 0x80;
  bytes.push(first);
  while (remaining > 0) {
    let b = remaining & 0x7f;
    remaining = remaining >>> 7;
    if (remaining > 0) b |= 0x80;
    bytes.push(b);
  }
  return new Uint8Array(bytes);
}

/** Builds a valid Git PACK v2 binary stream with trailing SHA-1 trailer. */
export async function buildGitPackfile(objects: GitObject[]): Promise<Uint8Array> {
  const header = new Uint8Array(12);
  header.set(textEncoder.encode("PACK"), 0);
  const view = new DataView(header.buffer);
  view.setUint32(4, 2, false); // version 2
  view.setUint32(8, objects.length, false);

  const parts: Uint8Array[] = [header];
  for (const obj of objects) {
    const objHeader = encodePackObjectHeader(gitTypeToPackCode(obj.type), obj.data.byteLength);
    const compressed = await zlibDeflate(obj.data);
    parts.push(objHeader, compressed);
  }
  const body = concatBytes(parts);
  const trailer = await sha1Bytes(body);
  return concatBytes([body, trailer]);
}

/**
 * Formats a Git commit object payload in standard canonical Git format.
 */
export function buildGitCommitPayload(opts: {
  treeSha: string;
  parentSha?: string;
  authorName: string;
  authorEmail: string;
  timestampSec: number;
  message: string;
}): Uint8Array {
  const lines = [`tree ${opts.treeSha}`];
  if (opts.parentSha && SHA_RE.test(opts.parentSha)) {
    lines.push(`parent ${opts.parentSha}`);
  }
  const ident = `${opts.authorName} <${opts.authorEmail}> ${opts.timestampSec} +0000`;
  lines.push(`author ${ident}`);
  lines.push(`committer ${ident}`);
  lines.push("");
  lines.push(opts.message.endsWith("\n") ? opts.message : `${opts.message}\n`);
  return textEncoder.encode(lines.join("\n"));
}

/** Builds a canonical single-level or nested Git tree object from path -> blob SHA entries. */
export async function buildGitTreeObjects(
  files: Array<{ path: string; sha: string; mode?: string }>,
): Promise<{ rootTreeSha: string; trees: GitObject[] }> {
  interface TreeNode {
    files: Map<string, { sha: string; mode: string }>;
    dirs: Map<string, TreeNode>;
  }
  const makeNode = (): TreeNode => ({ files: new Map(), dirs: new Map() });
  const root = makeNode();

  for (const f of files) {
    const segs = f.path.split("/").filter(Boolean);
    let cur = root;
    for (let i = 0; i < segs.length - 1; i++) {
      let next = cur.dirs.get(segs[i]);
      if (!next) {
        next = makeNode();
        cur.dirs.set(segs[i], next);
      }
      cur = next;
    }
    cur.files.set(segs[segs.length - 1], { sha: f.sha, mode: f.mode || "100644" });
  }

  const createdTrees: GitObject[] = [];
  const emitNode = async (node: TreeNode): Promise<string> => {
    const entries: Array<{ sortKey: string; mode: string; name: string; sha: string }> = [];
    for (const [name, meta] of node.files.entries()) {
      entries.push({ sortKey: name, mode: meta.mode, name, sha: meta.sha });
    }
    for (const [dirName, child] of node.dirs.entries()) {
      const childSha = await emitNode(child);
      entries.push({ sortKey: `${dirName}/`, mode: "40000", name: dirName, sha: childSha });
    }
    entries.sort((a, b) => (a.sortKey < b.sortKey ? -1 : a.sortKey > b.sortKey ? 1 : 0));

    const chunks: Uint8Array[] = [];
    for (const e of entries) {
      chunks.push(textEncoder.encode(`${e.mode} ${e.name}\0`), bytesFromHex(e.sha));
    }
    const data = concatBytes(chunks);
    const sha = await hashGitObject("tree", data);
    createdTrees.push({ type: "tree", sha, data });
    return sha;
  };

  const rootTreeSha = await emitNode(root);
  return { rootTreeSha, trees: createdTrees };
}

// ---------------------------------------------------------------------------
// 2. R2 Git Object Store Helpers (git/<repo>/objects/<aa>/<bb...>)
// ---------------------------------------------------------------------------

export function r2GitObjectKey(repo: string, sha: string): string {
  const clean = sha.trim().toLowerCase();
  return `git/${repo}/objects/${clean.slice(0, 2)}/${clean.slice(2)}`;
}

export async function putR2GitObject(
  r2: NonNullable<RegistryEnv["DIALTONE_REGISTRY"]>,
  repo: string,
  obj: GitObject,
): Promise<void> {
  const header = textEncoder.encode(`${obj.type} ${obj.data.byteLength}\0`);
  const loose = await zlibDeflate(concatBytes([header, obj.data]));
  await r2.put(r2GitObjectKey(repo, obj.sha), loose, {
    httpMetadata: { contentType: "application/x-git-loose-object" },
    customMetadata: { type: obj.type, sha: obj.sha, bytes: String(obj.data.byteLength) },
  });
}

export async function getR2GitObject(
  r2: NonNullable<RegistryEnv["DIALTONE_REGISTRY"]>,
  repo: string,
  sha: string,
): Promise<GitObject | null> {
  const rawObj = await r2.get(r2GitObjectKey(repo, sha));
  if (!rawObj) return null;
  const compressed = new Uint8Array(await rawObj.arrayBuffer());
  const full = await zlibInflate(compressed);
  const nulIdx = full.indexOf(0);
  if (nulIdx < 0) return null;
  const header = textDecoder.decode(full.subarray(0, nulIdx));
  const [typeRaw] = header.split(" ");
  if (typeRaw !== "commit" && typeRaw !== "tree" && typeRaw !== "blob" && typeRaw !== "tag") {
    return null;
  }
  return {
    type: typeRaw,
    sha: sha.trim().toLowerCase(),
    data: full.subarray(nulIdx + 1),
  };
}

// ---------------------------------------------------------------------------
// 3. Ref State & Atomic CAS (RepoRefsDO Durable Object + KV Fallback)
// ---------------------------------------------------------------------------

function defaultRepoRefState(repo: string, nowIso: string): RepoRefState {
  return {
    repo,
    default_branch: "main",
    refs: {},
    attestations: {},
    mirror: {
      repo,
      github_repo: `timcash/${repo}`,
      policy: "cloudflare-source-of-truth",
      last_mirrored_sha: "",
      last_sync_at: "",
      last_direction: "none",
      diverged_archives: [],
    },
    updated_at: nowIso,
  };
}

export function refStateKvKey(repo: string): string {
  return `git:refs:v2:${repo}`;
}

export async function loadRepoRefState(
  env: RegistryEnv,
  repo: string,
  nowIso: string,
): Promise<RepoRefState> {
  const kv = env.DIALTONE_AUTH_TOKENS;
  const state = defaultRepoRefState(repo, nowIso);

  // Prefer strongly-consistent per-repo RepoRefsDO Durable Object when bound.
  if (env.REPO_REFS) {
    try {
      const stub = env.REPO_REFS.get(env.REPO_REFS.idFromName(repo));
      const resp = await stub.fetch(new Request(`https://repo-refs.internal/state?repo=${encodeURIComponent(repo)}`));
      if (resp.ok) {
        const parsed = (await resp.json()) as RepoRefState;
        state.default_branch = parsed.default_branch || "main";
        state.refs = parsed.refs || {};
        state.attestations = parsed.attestations || {};
        state.mirror = parsed.mirror || state.mirror;
        state.updated_at = parsed.updated_at || nowIso;
      }
    } catch {
      // Fall back to KV mirror if DO unavailable in local test harness.
    }
  } else if (kv) {
    const raw = await kv.get(refStateKvKey(repo));
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as RepoRefState;
        state.default_branch = parsed.default_branch || "main";
        state.refs = parsed.refs || {};
        state.attestations = parsed.attestations || {};
        state.mirror = parsed.mirror || state.mirror;
        state.updated_at = parsed.updated_at || nowIso;
      } catch {
        // Keep default state on parse error.
      }
    }
  }

  // Seed canonical refs from existing registry:code:repo:<repo> metadata when absent
  // so standard `git ls-remote` / Smart HTTP info/refs immediately advertises real branch SHAs.
  if (kv) {
    const legacyRaw = await kv.get(`registry:code:repo:${repo}`);
    if (legacyRaw) {
      try {
        const legacy = JSON.parse(legacyRaw) as {
          default_branch?: string;
          head_sha?: string;
          branches?: Record<string, { sha?: string }>;
        };
        if (legacy.default_branch) {
          state.default_branch = legacy.default_branch;
        }
        if (legacy.branches && typeof legacy.branches === "object") {
          for (const [bName, meta] of Object.entries(legacy.branches)) {
            const sha = String(meta?.sha || "").trim().toLowerCase();
            const refKey = `refs/heads/${bName}`;
            if (SHA_RE.test(sha) && !state.refs[refKey]) {
              state.refs[refKey] = sha;
            }
          }
        }
        const headSha = String(legacy.head_sha || "").trim().toLowerCase();
        const defRef = `refs/heads/${state.default_branch || "main"}`;
        if (SHA_RE.test(headSha) && !state.refs[defRef]) {
          state.refs[defRef] = headSha;
        }
      } catch {
        // Ignore malformed legacy metadata.
      }
    }
  }
  return state;
}

export async function saveRepoRefState(env: RegistryEnv, state: RepoRefState): Promise<void> {
  if (env.REPO_REFS) {
    const stub = env.REPO_REFS.get(env.REPO_REFS.idFromName(state.repo));
    await stub.fetch(
      new Request(`https://repo-refs.internal/save?repo=${encodeURIComponent(state.repo)}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(state),
      }),
    );
  }
  const kv = env.DIALTONE_AUTH_TOKENS;
  if (kv) {
    await kv.put(refStateKvKey(state.repo), JSON.stringify(state));
  }
}

export async function casRepoRef(
  env: RegistryEnv,
  repo: string,
  ref: string,
  oldSha: string,
  newSha: string,
  nowIso: string,
): Promise<{ ok: true; state: RepoRefState } | { ok: false; status: number; error: string }> {
  if (env.REPO_REFS) {
    const stub = env.REPO_REFS.get(env.REPO_REFS.idFromName(repo));
    const resp = await stub.fetch(
      new Request(`https://repo-refs.internal/cas?repo=${encodeURIComponent(repo)}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ref, old_sha: oldSha, new_sha: newSha }),
      }),
    );
    const data = (await resp.json()) as { ok?: boolean; state?: RepoRefState; error?: string };
    if (!resp.ok || !data.ok || !data.state) {
      return { ok: false, status: resp.status || 409, error: data.error || "ref CAS conflict" };
    }
    if (env.DIALTONE_AUTH_TOKENS) {
      await env.DIALTONE_AUTH_TOKENS.put(refStateKvKey(repo), JSON.stringify(data.state));
    }
    return { ok: true, state: data.state };
  }
  const state = await loadRepoRefState(env, repo, nowIso);
  const curSha = state.refs[ref] || ZERO_SHA;
  if (oldSha && oldSha !== curSha) {
    return { ok: false, status: 409, error: "non-fast-forward CAS conflict" };
  }
  if (newSha === ZERO_SHA) {
    delete state.refs[ref];
  } else {
    state.refs[ref] = newSha;
  }
  state.updated_at = nowIso;
  await saveRepoRefState(env, state);
  return { ok: true, state };
}

/**
 * Materializes an HTTP/MCP file commit as canonical Git blob -> tree -> commit objects
 * in R2 (`git/<repo>/objects/...`) and advances `refs/heads/<branch>` so standard
 * `git clone` / `git pull` immediately sees every HTTP commit.
 */
export async function writeHttpCommitAsGitObjects(opts: {
  env: RegistryEnv;
  repo: string;
  branch: string;
  files: Array<{ path: string; bytes: Uint8Array; mode?: string }>;
  message: string;
  authorEmail: string;
  nowSec: number;
}): Promise<{ commitSha: string; treeSha: string; objectCount: number } | null> {
  const r2 = opts.env.DIALTONE_REGISTRY;
  if (!r2 || opts.files.length === 0) return null;
  const nowIso = new Date(opts.nowSec * 1000).toISOString();
  const state = await loadRepoRefState(opts.env, opts.repo, nowIso);
  const refName = `refs/heads/${opts.branch}`;
  const parentSha = state.refs[refName] || state.refs[`refs/heads/${state.default_branch}`] || "";

  const treeEntries: Array<{ path: string; sha: string; mode?: string }> = [];
  let objectCount = 0;
  for (const f of opts.files) {
    const blobSha = await hashGitObject("blob", f.bytes);
    await putR2GitObject(r2, opts.repo, { type: "blob", sha: blobSha, data: f.bytes });
    treeEntries.push({ path: f.path, sha: blobSha, mode: f.mode || "100644" });
    objectCount++;
  }
  const { rootTreeSha, trees } = await buildGitTreeObjects(treeEntries);
  for (const t of trees) {
    await putR2GitObject(r2, opts.repo, t);
    objectCount++;
  }
  const commitPayload = buildGitCommitPayload({
    treeSha: rootTreeSha,
    parentSha: SHA_RE.test(parentSha) ? parentSha : undefined,
    authorName: opts.authorEmail.split("@")[0] || "assembler",
    authorEmail: opts.authorEmail,
    timestampSec: opts.nowSec,
    message: opts.message,
  });
  const commitSha = await hashGitObject("commit", commitPayload);
  await putR2GitObject(r2, opts.repo, { type: "commit", sha: commitSha, data: commitPayload });
  objectCount++;

  state.refs[refName] = commitSha;
  state.updated_at = nowIso;
  await saveRepoRefState(opts.env, state);
  return { commitSha, treeSha: rootTreeSha, objectCount };
}

/**
 * RepoRefsDO provides strongly-consistent per-repository atomic CAS ref updates,
 * branch test attestations, and GitHub mirror state when bound in wrangler.jsonc.
 */
export class RepoRefsDO {
  private readonly state: { storage: { get<T>(k: string): Promise<T | undefined>; put(k: string, v: unknown): Promise<void> } };

  constructor(state: { storage: { get<T>(k: string): Promise<T | undefined>; put(k: string, v: unknown): Promise<void> } }) {
    this.state = state;
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const repo = url.searchParams.get("repo") || "assembler";
    const nowIso = new Date().toISOString();
    const current = (await this.state.storage.get<RepoRefState>("state")) || defaultRepoRefState(repo, nowIso);

    if (request.method === "GET" && url.pathname === "/state") {
      return new Response(JSON.stringify(current), {
        headers: { "Content-Type": "application/json" },
      });
    }
    if (request.method === "PUT" && url.pathname === "/save") {
      const next = (await request.json()) as RepoRefState;
      next.repo = next.repo || repo;
      next.updated_at = next.updated_at || nowIso;
      await this.state.storage.put("state", next);
      return new Response(JSON.stringify({ ok: true, state: next }), {
        headers: { "Content-Type": "application/json" },
      });
    }
    if (request.method === "POST" && url.pathname === "/cas") {
      const body = (await request.json()) as { ref: string; old_sha: string; new_sha: string };
      const curSha = current.refs[body.ref] || ZERO_SHA;
      if (body.old_sha && body.old_sha !== curSha) {
        return new Response(
          JSON.stringify({ ok: false, error: "ref CAS conflict", expected: body.old_sha, actual: curSha }),
          { status: 409, headers: { "Content-Type": "application/json" } },
        );
      }
      if (body.new_sha === ZERO_SHA) {
        delete current.refs[body.ref];
      } else {
        current.refs[body.ref] = body.new_sha;
      }
      current.updated_at = nowIso;
      await this.state.storage.put("state", current);
      return new Response(JSON.stringify({ ok: true, state: current }), {
        headers: { "Content-Type": "application/json" },
      });
    }
    return new Response("Not Found", { status: 404 });
  }
}

// ---------------------------------------------------------------------------
// 4. Full-Text Code Search + Glob Matcher (Zero External Tools)
// ---------------------------------------------------------------------------

export function matchSimpleGlob(filePath: string, globPattern: string): boolean {
  const g = globPattern.trim();
  if (!g || g === "*" || g === "**/*") return true;
  const escaped = g
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*\*\//g, "__GLOBSTAR_SLASH__")
    .replace(/\*\*/g, "__GLOBSTAR__")
    .replace(/\*/g, "__STAR__")
    .replace(/\?/g, "[^/]")
    .replace(/__GLOBSTAR_SLASH__/g, "(?:.+/)?")
    .replace(/__GLOBSTAR__/g, ".*")
    .replace(/__STAR__/g, "[^/]*");
  return new RegExp(`^${escaped}$`).test(filePath);
}

export interface CodeSearchMatch {
  path: string;
  line: number;
  text: string;
}

export function searchFilesMap(
  files: Map<string, string>,
  query: string,
  opts: { glob?: string; maxMatches?: number } = {},
): CodeSearchMatch[] {
  const needle = query.trim().toLowerCase();
  if (!needle) return [];
  const glob = (opts.glob || "").trim();
  const maxMatches = Math.max(1, Math.min(200, opts.maxMatches || 60));
  const matches: CodeSearchMatch[] = [];

  const sortedPaths = Array.from(files.keys()).sort();
  for (const relPath of sortedPaths) {
    if (glob && !matchSimpleGlob(relPath, glob)) continue;
    const content = files.get(relPath) || "";
    const lines = content.split("\n");
    for (let i = 0; i < lines.length; i++) {
      if (lines[i].toLowerCase().includes(needle)) {
        matches.push({
          path: relPath,
          line: i + 1,
          text: lines[i].trim().slice(0, 220),
        });
        if (matches.length >= maxMatches) {
          return matches;
        }
      }
    }
  }
  return matches;
}

// ---------------------------------------------------------------------------
// 5. Branch Test Gate + Cloudflare-Wins GitHub Mirror Helpers
// ---------------------------------------------------------------------------

export function scanCommitContentForSecrets(files: Array<{ path: string; content?: string }>): string | null {
  for (const f of files) {
    if (!f.content) continue;
    for (const pat of FORBIDDEN_SECRET_PATTERNS) {
      if (pat.test(f.content)) {
        return `Refused push/commit: forbidden secret/ticket pattern detected in ${f.path}`;
      }
    }
  }
  return null;
}

export function evaluateBranchPromoteGate(
  state: RepoRefState,
  branch: string,
): { ok: true; branchSha: string; attestation: BranchTestAttestation } | { ok: false; error: string } {
  const cleanBranch = branch.trim();
  if (!cleanBranch || cleanBranch === "main") {
    return { ok: false, error: "Cannot promote 'main' onto itself; pass a work branch" };
  }
  const branchSha = state.refs[`refs/heads/${cleanBranch}`];
  if (!branchSha || !SHA_RE.test(branchSha)) {
    return { ok: false, error: `Branch '${cleanBranch}' has no recorded HEAD SHA` };
  }
  const att = state.attestations[cleanBranch];
  if (!att || !att.passed) {
    return {
      ok: false,
      error: `Branch '${cleanBranch}' has no passing test attestation (run ./assembler.sh test --branch ${cleanBranch})`,
    };
  }
  if (att.sha !== branchSha) {
    return {
      ok: false,
      error: `Stale test attestation: attested ${att.sha.slice(0, 12)} != branch HEAD ${branchSha.slice(0, 12)}`,
    };
  }
  return { ok: true, branchSha, attestation: att };
}

export async function verifyGitHubWebhookSignature(
  secret: string,
  rawBody: Uint8Array,
  signatureHeader: string,
): Promise<boolean> {
  if (!secret || !signatureHeader.startsWith("sha256=")) return false;
  const expectedHex = signatureHeader.slice("sha256=".length).trim().toLowerCase();
  const key = await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const copy = new Uint8Array(rawBody.byteLength);
  copy.set(rawBody);
  const sigBuf = await crypto.subtle.sign("HMAC", key, copy.buffer);
  const actualHex = hexFromBytes(new Uint8Array(sigBuf));
  if (actualHex.length !== expectedHex.length) return false;
  let diff = 0;
  for (let i = 0; i < actualHex.length; i++) {
    diff |= actualHex.charCodeAt(i) ^ expectedHex.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * Reconciles an inbound GitHub push event under the Cloudflare-is-source-of-truth policy.
 * - Echoes of `last_mirrored_sha` are ignored (no loop).
 * - Fast-forward advances from GitHub when Cloudflare main matches `before_sha` are staged onto `github-sync/<branch>`.
 * - Diverged GitHub history is NEVER allowed to overwrite Cloudflare `main`; it is archived safely
 *   to `refs/heads/github-diverged/<short-sha>` and Cloudflare canonical `main` wins.
 */
export function reconcileInboundGitHubPush(
  state: RepoRefState,
  event: { ref: string; before: string; after: string; nowIso: string },
): {
  action: "ignored-echo" | "staged-fast-forward" | "archived-diverged-cloudflare-wins";
  targetRef: string;
  canonicalMainSha: string;
} {
  const canonicalMain = state.refs["refs/heads/main"] || "";
  if (event.after && event.after === state.mirror.last_mirrored_sha) {
    return {
      action: "ignored-echo",
      targetRef: event.ref,
      canonicalMainSha: canonicalMain,
    };
  }
  if (event.ref === "refs/heads/main" && (!canonicalMain || event.before === canonicalMain)) {
    const syncRef = "refs/heads/github-sync/main";
    state.refs[syncRef] = event.after;
    state.mirror.last_sync_at = event.nowIso;
    state.mirror.last_direction = "inbound";
    state.updated_at = event.nowIso;
    return {
      action: "staged-fast-forward",
      targetRef: syncRef,
      canonicalMainSha: canonicalMain,
    };
  }
  // Diverged: Cloudflare wins, archive GitHub commit safely.
  const shortSha = event.after.slice(0, 10) || "unknown";
  const archiveRef = `refs/heads/github-diverged/${shortSha}`;
  state.refs[archiveRef] = event.after;
  state.mirror.diverged_archives.unshift({
    github_sha: event.after,
    archived_ref: archiveRef,
    archived_at: event.nowIso,
  });
  if (state.mirror.diverged_archives.length > 50) {
    state.mirror.diverged_archives.length = 50;
  }
  state.mirror.last_sync_at = event.nowIso;
  state.mirror.last_direction = "reconcile";
  state.updated_at = event.nowIso;
  return {
    action: "archived-diverged-cloudflare-wins",
    targetRef: archiveRef,
    canonicalMainSha: canonicalMain,
  };
}

// ---------------------------------------------------------------------------
// 6. Smart HTTP & Extended /api/code/* Route Handler
// ---------------------------------------------------------------------------

export interface GitHttpRouteHooks {
  requireRepoAuth: (
    repo: string,
    access: "read" | "write",
  ) => Promise<{ denied: Response | null; actorEmail: string; isSuperuser: boolean }>;
  loadRepoTextFiles: (repo: string, branch: string) => Promise<Map<string, string>>;
  githubWebhookSecret?: string;
}

function jsonResp(payload: unknown, status: number, securityHeaders: Record<string, string>): Response {
  return new Response(JSON.stringify(payload, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...securityHeaders,
    },
  });
}

export async function handleGitSmartHttpAndCodeExtensions(
  request: Request,
  env: RegistryEnv,
  securityHeaders: Record<string, string>,
  nowSec: number,
  hooks: GitHttpRouteHooks,
): Promise<Response | null> {
  const url = new URL(request.url);
  const path = url.pathname;
  const nowIso = new Date(nowSec * 1000).toISOString();

  // --- A. Standard Git Smart HTTP: /git/<repo>.git/* ---
  const smartInfoMatch = /^\/git\/([^/]+?)(?:\.git)?\/info\/refs$/.exec(path);
  if (smartInfoMatch && request.method === "GET") {
    const repo = smartInfoMatch[1];
    if (!REPO_NAME_RE.test(repo)) {
      return jsonResp({ error: "Invalid repo name" }, 400, securityHeaders);
    }
    const service = (url.searchParams.get("service") || "").trim();
    if (service !== "git-upload-pack" && service !== "git-receive-pack") {
      return jsonResp({ error: "Unsupported git service" }, 400, securityHeaders);
    }
    const access = service === "git-receive-pack" ? "write" : "read";
    const auth = await hooks.requireRepoAuth(repo, access);
    if (auth.denied) return auth.denied;

    const state = await loadRepoRefState(env, repo, nowIso);
    const refNames = Object.keys(state.refs).sort();
    const caps =
      service === "git-upload-pack"
        ? "multi_ack_detailed side-band-64k ofs-delta agent=dialtone.earth/2.0"
        : "report-status delete-refs ofs-delta agent=dialtone.earth/2.0";

    const chunks: Uint8Array[] = [pktLine(`# service=${service}\n`), pktFlush()];
    if (refNames.length === 0) {
      chunks.push(pktLine(`${ZERO_SHA} capabilities^{}\0${caps}\n`));
    } else {
      const mainSha = state.refs[`refs/heads/${state.default_branch}`] || state.refs[refNames[0]];
      chunks.push(pktLine(`${mainSha} HEAD\0symref=HEAD:refs/heads/${state.default_branch} ${caps}\n`));
      for (const ref of refNames) {
        chunks.push(pktLine(`${state.refs[ref]} ${ref}\n`));
      }
    }
    chunks.push(pktFlush());
    return new Response(concatBytes(chunks), {
      status: 200,
      headers: {
        "Content-Type": `application/x-${service}-advertisement`,
        "Cache-Control": "no-cache",
        ...securityHeaders,
      },
    });
  }

  const uploadPackMatch = /^\/git\/([^/]+?)(?:\.git)?\/git-upload-pack$/.exec(path);
  if (uploadPackMatch && request.method === "POST") {
    const repo = uploadPackMatch[1];
    if (!REPO_NAME_RE.test(repo)) {
      return jsonResp({ error: "Invalid repo name" }, 400, securityHeaders);
    }
    const auth = await hooks.requireRepoAuth(repo, "read");
    if (auth.denied) return auth.denied;
    const r2 = env.DIALTONE_REGISTRY;
    if (!r2) {
      return jsonResp({ error: "DIALTONE_REGISTRY R2 binding not configured" }, 503, securityHeaders);
    }
    const bodyBytes = new Uint8Array(await request.arrayBuffer());
    const wantedShas: string[] = [];
    const haveShas: string[] = [];
    let useSideBand64k = false;

    // Parse all pkt-line sections (wants flush, haves flush, done)
    let off = 0;
    while (off + 4 <= bodyBytes.byteLength) {
      const slice = bodyBytes.subarray(off);
      const parsed = parsePktLines(slice);
      if (parsed.restOffset === 0) break;
      off += parsed.restOffset;
      for (const ln of parsed.lines) {
        const text = textDecoder.decode(ln).trim();
        if (text.startsWith("want ")) {
          const sha = text.slice(5, 45).toLowerCase();
          if (SHA_RE.test(sha)) wantedShas.push(sha);
          if (text.includes("side-band-64k") || text.includes("side-band")) {
            useSideBand64k = true;
          }
        } else if (text.startsWith("have ")) {
          const sha = text.slice(5, 45).toLowerCase();
          if (SHA_RE.test(sha)) haveShas.push(sha);
        }
      }
    }

    const objects = await collectReachableGitObjects(
      (sha) => getR2GitObject(r2, repo, sha),
      wantedShas,
      haveShas,
    );
    const pack = await buildGitPackfile(objects);
    let respBody: Uint8Array<ArrayBuffer>;
    if (useSideBand64k) {
      const sbParts: Uint8Array[] = [pktLine("NAK\n")];
      const maxChunk = 65500;
      for (let i = 0; i < pack.byteLength; i += maxChunk) {
        const chunk = pack.subarray(i, Math.min(pack.byteLength, i + maxChunk));
        const framed = new Uint8Array(chunk.byteLength + 1);
        framed[0] = 1; // side-band channel 1 = pack data
        framed.set(chunk, 1);
        sbParts.push(pktLine(framed));
      }
      sbParts.push(pktFlush());
      respBody = concatBytes(sbParts);
    } else {
      respBody = concatBytes([pktLine("NAK\n"), pack]);
    }
    return new Response(respBody, {
      status: 200,
      headers: {
        "Content-Type": "application/x-git-upload-pack-result",
        "Cache-Control": "no-cache",
        ...securityHeaders,
      },
    });
  }

  const receivePackMatch = /^\/git\/([^/]+?)(?:\.git)?\/git-receive-pack$/.exec(path);
  if (receivePackMatch && request.method === "POST") {
    const repo = receivePackMatch[1];
    if (!REPO_NAME_RE.test(repo)) {
      return jsonResp({ error: "Invalid repo name" }, 400, securityHeaders);
    }
    const auth = await hooks.requireRepoAuth(repo, "write");
    if (auth.denied) return auth.denied;
    const r2 = env.DIALTONE_REGISTRY;
    const bodyBytes = new Uint8Array(await request.arrayBuffer());
    const { lines, restOffset } = parsePktLines(bodyBytes);
    const refUpdates: Array<{ oldSha: string; newSha: string; refName: string }> = [];
    for (const ln of lines) {
      const rawLine = textDecoder.decode(ln).split("\0")[0].trim();
      const parts = rawLine.split(" ");
      if (parts.length < 3) continue;
      refUpdates.push({
        oldSha: parts[0].toLowerCase(),
        newSha: parts[1].toLowerCase(),
        refName: parts[2],
      });
    }

    // Unpack incoming PACK v2 stream (when attached), scan every blob for secrets, and persist objects in R2.
    const packSlice = bodyBytes.subarray(restOffset);
    let unpackErr = "";
    if (
      packSlice.byteLength >= 32 &&
      packSlice[0] === 0x50 &&
      packSlice[1] === 0x41 &&
      packSlice[2] === 0x43 &&
      packSlice[3] === 0x4b
    ) {
      try {
        const unpacked = await parseGitPackfile(
          packSlice,
          r2 ? (sha) => getR2GitObject(r2, repo, sha) : undefined,
        );
        // Pre-receive secret scan on every pushed blob before persisting or advancing refs.
        for (const obj of unpacked) {
          if (obj.type !== "blob") continue;
          const text = textDecoder.decode(obj.data);
          for (const pat of FORBIDDEN_SECRET_PATTERNS) {
            if (pat.test(text)) {
              unpackErr = `refused: forbidden secret/ticket pattern detected in blob ${obj.sha.slice(0, 12)}`;
              break;
            }
          }
          if (unpackErr) break;
        }
        if (!unpackErr && r2) {
          for (const obj of unpacked) {
            await putR2GitObject(r2, repo, obj);
          }
        }
      } catch (err) {
        unpackErr = err instanceof Error ? err.message : "pack unpack failed";
      }
    }

    if (unpackErr) {
      const statusLines: Uint8Array[] = [pktLine(`unpack ${unpackErr}\n`)];
      for (const u of refUpdates) {
        statusLines.push(pktLine(`ng ${u.refName} ${unpackErr}\n`));
      }
      statusLines.push(pktFlush());
      return new Response(concatBytes(statusLines), {
        status: 200,
        headers: {
          "Content-Type": "application/x-git-receive-pack-result",
          "Cache-Control": "no-cache",
          ...securityHeaders,
        },
      });
    }

    const statusLines: Uint8Array[] = [pktLine("unpack ok\n")];
    for (const u of refUpdates) {
      if (u.refName === "refs/heads/main" && !auth.isSuperuser) {
        statusLines.push(
          pktLine(`ng ${u.refName} direct push to main blocked; push to a work branch and promote after tests\n`),
        );
        continue;
      }
      if (u.newSha !== ZERO_SHA && !SHA_RE.test(u.newSha)) {
        statusLines.push(pktLine(`ng ${u.refName} invalid target sha\n`));
        continue;
      }
      const cas = await casRepoRef(env, repo, u.refName, u.oldSha, u.newSha, nowIso);
      if (!cas.ok) {
        statusLines.push(pktLine(`ng ${u.refName} ${cas.error}\n`));
        continue;
      }
      statusLines.push(pktLine(`ok ${u.refName}\n`));
    }
    statusLines.push(pktFlush());
    return new Response(concatBytes(statusLines), {
      status: 200,
      headers: {
        "Content-Type": "application/x-git-receive-pack-result",
        "Cache-Control": "no-cache",
        ...securityHeaders,
      },
    });
  }

  // --- B. Direct HTTP Code Search: GET /api/code/<repo>/search?q=...&ref=main&glob=... ---
  const searchMatch = /^\/api\/code\/([^/]+)\/search$/.exec(path);
  if (searchMatch && request.method === "GET") {
    const repo = searchMatch[1];
    if (!REPO_NAME_RE.test(repo)) {
      return jsonResp({ error: "Invalid repo name" }, 400, securityHeaders);
    }
    const auth = await hooks.requireRepoAuth(repo, "read");
    if (auth.denied) return auth.denied;
    const q = (url.searchParams.get("q") || "").trim();
    if (!q) {
      return jsonResp({ error: "Query parameter ?q= is required" }, 400, securityHeaders);
    }
    const ref = (url.searchParams.get("ref") || url.searchParams.get("branch") || "main").trim();
    const glob = (url.searchParams.get("glob") || "").trim();
    const files = await hooks.loadRepoTextFiles(repo, ref);
    const matches = searchFilesMap(files, q, { glob });
    return jsonResp(
      {
        ok: true,
        repo,
        ref,
        query: q,
        glob: glob || null,
        total_files_scanned: files.size,
        match_count: matches.length,
        matches,
      },
      200,
      securityHeaders,
    );
  }

  // --- C. Signed Test Attestation: POST /api/code/<repo>/attest ---
  const attestMatch = /^\/api\/code\/([^/]+)\/attest$/.exec(path);
  if (attestMatch && request.method === "POST") {
    const repo = attestMatch[1];
    if (!REPO_NAME_RE.test(repo)) {
      return jsonResp({ error: "Invalid repo name" }, 400, securityHeaders);
    }
    const auth = await hooks.requireRepoAuth(repo, "write");
    if (auth.denied) return auth.denied;
    const body = (await request.json()) as {
      branch?: string;
      sha?: string;
      stage?: "bootstrap" | "slides" | "all";
      passed?: boolean;
      checks?: string[];
    };
    const branch = String(body.branch || "").trim();
    const sha = String(body.sha || "").trim().toLowerCase();
    if (!branch || !SHA_RE.test(sha)) {
      return jsonResp({ error: "branch and 40-char hex sha are required" }, 400, securityHeaders);
    }
    const state = await loadRepoRefState(env, repo, nowIso);
    if (!state.refs[`refs/heads/${branch}`]) {
      state.refs[`refs/heads/${branch}`] = sha;
    }
    const att: BranchTestAttestation = {
      repo,
      branch,
      sha,
      stage: body.stage || "all",
      passed: Boolean(body.passed),
      checks: Array.isArray(body.checks) ? body.checks.map(String) : [],
      attested_by: auth.actorEmail,
      attested_at: nowIso,
    };
    state.attestations[branch] = att;
    state.updated_at = nowIso;
    await saveRepoRefState(env, state);
    return jsonResp({ ok: true, attestation: att }, 200, securityHeaders);
  }

  // --- D. Branch Test-Gated Promote to main: POST /api/code/<repo>/promote ---
  const promoteMatch = /^\/api\/code\/([^/]+)\/promote$/.exec(path);
  if (promoteMatch && request.method === "POST") {
    const repo = promoteMatch[1];
    if (!REPO_NAME_RE.test(repo)) {
      return jsonResp({ error: "Invalid repo name" }, 400, securityHeaders);
    }
    const auth = await hooks.requireRepoAuth(repo, "write");
    if (auth.denied) return auth.denied;
    const body = (await request.json()) as { branch?: string };
    const branch = String(body.branch || "").trim();
    const state = await loadRepoRefState(env, repo, nowIso);
    const gate = evaluateBranchPromoteGate(state, branch);
    if (!gate.ok) {
      return jsonResp({ ok: false, error: gate.error }, 412, securityHeaders);
    }
    const prevMain = state.refs["refs/heads/main"] || ZERO_SHA;
    const cas = await casRepoRef(env, repo, "refs/heads/main", prevMain, gate.branchSha, nowIso);
    if (!cas.ok) {
      return jsonResp({ ok: false, error: cas.error }, 409, securityHeaders);
    }
    const nextState = cas.state;
    nextState.attestations = state.attestations;
    nextState.mirror.last_mirrored_sha = gate.branchSha;
    nextState.mirror.last_sync_at = nowIso;
    nextState.mirror.last_direction = "outbound";
    nextState.updated_at = nowIso;
    await saveRepoRefState(env, nextState);
    return jsonResp(
      {
        ok: true,
        repo,
        branch,
        previous_main_sha: prevMain,
        main_sha: gate.branchSha,
        attestation: gate.attestation,
        mirror_policy: nextState.mirror.policy,
        durable_object_cas: Boolean(env.REPO_REFS),
      },
      200,
      securityHeaders,
    );
  }

  // --- E. Bidirectional GitHub Mirror Status, Sync & Inbound Webhook ---
  const mirrorMatch = /^\/api\/code\/([^/]+)\/mirror$/.exec(path);
  if (mirrorMatch && request.method === "GET") {
    const repo = mirrorMatch[1];
    if (!REPO_NAME_RE.test(repo)) {
      return jsonResp({ error: "Invalid repo name" }, 400, securityHeaders);
    }
    const auth = await hooks.requireRepoAuth(repo, "read");
    if (auth.denied) return auth.denied;
    const state = await loadRepoRefState(env, repo, nowIso);
    return jsonResp(
      {
        ok: true,
        repo,
        canonical_main_sha: state.refs["refs/heads/main"] || "",
        mirror: state.mirror,
        git_http_url: `${url.origin}/git/${repo}.git`,
        durable_object_backed: Boolean(env.REPO_REFS),
      },
      200,
      securityHeaders,
    );
  }

  const mirrorSyncMatch = /^\/api\/code\/([^/]+)\/mirror\/sync$/.exec(path);
  if (mirrorSyncMatch && request.method === "POST") {
    const repo = mirrorSyncMatch[1];
    if (!REPO_NAME_RE.test(repo)) {
      return jsonResp({ error: "Invalid repo name" }, 400, securityHeaders);
    }
    const auth = await hooks.requireRepoAuth(repo, "write");
    if (auth.denied) return auth.denied;
    const state = await loadRepoRefState(env, repo, nowIso);
    const canonicalMain = state.refs["refs/heads/main"] || "";
    const ghToken = (env.GITHUB_MIRROR_TOKEN || "").trim();
    let githubStatus: "synced" | "skipped-no-token" | "error" = "skipped-no-token";
    let githubDetail = "Set GITHUB_MIRROR_TOKEN (or lease github-mirror via Vault) for edge-initiated GitHub mirror push";

    if (ghToken && SHA_RE.test(canonicalMain)) {
      try {
        const ghRes = await fetch(
          `https://api.github.com/repos/${state.mirror.github_repo}/git/refs/heads/main`,
          {
            method: "PATCH",
            headers: {
              Authorization: `Bearer ${ghToken}`,
              Accept: "application/vnd.github+json",
              "User-Agent": "dialtone.earth-mirror/2.0",
              "Content-Type": "application/json",
            },
            body: JSON.stringify({ sha: canonicalMain, force: false }),
          },
        );
        if (ghRes.ok) {
          githubStatus = "synced";
          githubDetail = `Updated ${state.mirror.github_repo} refs/heads/main -> ${canonicalMain}`;
        } else {
          githubStatus = "error";
          githubDetail = `GitHub API returned HTTP ${ghRes.status}`;
        }
      } catch (err) {
        githubStatus = "error";
        githubDetail = err instanceof Error ? err.message : "GitHub mirror fetch failed";
      }
    }

    if (canonicalMain) {
      state.mirror.last_mirrored_sha = canonicalMain;
      state.mirror.last_sync_at = nowIso;
      state.mirror.last_direction = "outbound";
      state.updated_at = nowIso;
      await saveRepoRefState(env, state);
    }
    return jsonResp(
      {
        ok: githubStatus !== "error",
        repo,
        canonical_main_sha: canonicalMain,
        mirror_status: githubStatus,
        detail: githubDetail,
        mirror: state.mirror,
      },
      githubStatus === "error" ? 502 : 200,
      securityHeaders,
    );
  }

  const webhookMatch = /^\/api\/code\/([^/]+)\/github-webhook$/.exec(path);
  if (webhookMatch && request.method === "POST") {
    const repo = webhookMatch[1];
    if (!REPO_NAME_RE.test(repo)) {
      return jsonResp({ error: "Invalid repo name" }, 400, securityHeaders);
    }
    const rawBody = new Uint8Array(await request.arrayBuffer());
    const sig = request.headers.get("X-Hub-Signature-256") || "";
    const secret = hooks.githubWebhookSecret || "";
    if (!secret || !(await verifyGitHubWebhookSignature(secret, rawBody, sig))) {
      return jsonResp({ ok: false, error: "Invalid GitHub webhook signature" }, 401, securityHeaders);
    }
    const payload = JSON.parse(textDecoder.decode(rawBody)) as {
      ref?: string;
      before?: string;
      after?: string;
    };
    const state = await loadRepoRefState(env, repo, nowIso);
    const result = reconcileInboundGitHubPush(state, {
      ref: String(payload.ref || "refs/heads/main"),
      before: String(payload.before || ""),
      after: String(payload.after || ""),
      nowIso,
    });
    await saveRepoRefState(env, state);
    return jsonResp({ ok: true, repo, ...result }, 200, securityHeaders);
  }

  return null;
}

export { packCodeToGitType };
