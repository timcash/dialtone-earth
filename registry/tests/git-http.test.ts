import test from "node:test";
import assert from "node:assert/strict";

import {
  buildGitCommitPayload,
  buildGitPackfile,
  buildGitTreeObjects,
  getR2GitObject,
  handleGitSmartHttpAndCodeExtensions,
  hashGitObject,
  hexFromBytes,
  matchSimpleGlob,
  pktFlush,
  pktLine,
  putR2GitObject,
  reconcileInboundGitHubPush,
  searchFilesMap,
  type GitObject,
} from "../worker/git-http.ts";
import type { RegistryEnv } from "../worker/registry.ts";

function makeMemoryEnv(): RegistryEnv {
  const kvStore = new Map<string, string>();
  const r2Store = new Map<string, Uint8Array>();
  return {
    DIALTONE_AUTH_TOKENS: {
      async get(k: string) {
        return kvStore.get(k) ?? null;
      },
      async put(k: string, v: string) {
        kvStore.set(k, v);
      },
      async delete(k: string) {
        kvStore.delete(k);
      },
      async list() {
        return { keys: Array.from(kvStore.keys()).map((name) => ({ name })) };
      },
    },
    DIALTONE_REGISTRY: {
      async get(key: string) {
        const b = r2Store.get(key);
        if (!b) return null;
        return {
          body: b,
          size: b.byteLength,
          async arrayBuffer() {
            return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength);
          },
        };
      },
      async put(key: string, value: ArrayBuffer | ArrayBufferView | ReadableStream | string | null) {
        if (value instanceof Uint8Array) {
          r2Store.set(key, new Uint8Array(value));
        } else if (value instanceof ArrayBuffer) {
          r2Store.set(key, new Uint8Array(value));
        } else if (typeof value === "string") {
          r2Store.set(key, new TextEncoder().encode(value));
        }
      },
    },
  };
}

test("Git objects, PACK v2 generation, and R2 loose object round-trip work purely in Worker", async () => {
  const env = makeMemoryEnv();
  const blobData = new TextEncoder().encode("export const x = 42;\n");
  const blobSha = await hashGitObject("blob", blobData);
  assert.equal(blobSha.length, 40);

  const blobObj: GitObject = { type: "blob", sha: blobSha, data: blobData };
  const { rootTreeSha, trees } = await buildGitTreeObjects([{ path: "web/src/demo.ts", sha: blobSha }]);
  const commitPayload = buildGitCommitPayload({
    treeSha: rootTreeSha,
    authorName: "Tim Cash",
    authorEmail: "timcash@gmail.com",
    timestampSec: 1797800000,
    message: "Initial pure-HTTP commit",
  });
  const commitSha = await hashGitObject("commit", commitPayload);
  const commitObj: GitObject = { type: "commit", sha: commitSha, data: commitPayload };

  for (const obj of [blobObj, ...trees, commitObj]) {
    await putR2GitObject(env.DIALTONE_REGISTRY!, "assembler", obj);
    const loaded = await getR2GitObject(env.DIALTONE_REGISTRY!, "assembler", obj.sha);
    assert.ok(loaded);
    assert.equal(loaded.type, obj.type);
    assert.deepEqual(loaded.data, obj.data);
  }

  const pack = await buildGitPackfile([commitObj, ...trees, blobObj]);
  assert.equal(new TextDecoder().decode(pack.subarray(0, 4)), "PACK");
  assert.ok(pack.byteLength > 32);
});

test("Git Smart HTTP info/refs, branch test attestation gate, promote, and search work end-to-end", async () => {
  const env = makeMemoryEnv();
  const sampleFiles = new Map<string, string>([
    ["web/src/assembler/camera-servo-sync.ts", "export function evaluateImpedanceForceGuard() { return true; }\n"],
    ["README.md", "# Dialtone Assembler\n"],
  ]);
  const hooks = {
    requireRepoAuth: async () => ({ denied: null, actorEmail: "timcash@gmail.com", isSuperuser: true }),
    loadRepoTextFiles: async () => sampleFiles,
    githubWebhookSecret: "test-webhook-secret",
  };

  // 1. Search with glob filter
  assert.equal(matchSimpleGlob("web/src/assembler/camera-servo-sync.ts", "web/src/**/*.ts"), true);
  assert.equal(matchSimpleGlob("README.md", "web/src/**/*.ts"), false);
  const directMatches = searchFilesMap(sampleFiles, "evaluateImpedanceForceGuard", { glob: "web/src/**/*.ts" });
  assert.equal(directMatches.length, 1);

  const searchResp = await handleGitSmartHttpAndCodeExtensions(
    new Request("https://dialtone.earth/api/code/assembler/search?q=evaluateImpedanceForceGuard&glob=web/src/**/*.ts"),
    env,
    {},
    1797800000,
    hooks,
  );
  assert.equal(searchResp?.status, 200);
  const searchJson = (await searchResp!.json()) as { match_count: number };
  assert.equal(searchJson.match_count, 1);

  // 2. Push work branch via Smart HTTP receive-pack
  const branchSha = "1111111111111111111111111111111111111111";
  const recvBody = new Uint8Array([
    ...pktLine(`0000000000000000000000000000000000000000 ${branchSha} refs/heads/work/slice2\0report-status\n`),
    ...pktFlush(),
  ]);
  const recvResp = await handleGitSmartHttpAndCodeExtensions(
    new Request("https://dialtone.earth/git/assembler.git/git-receive-pack", {
      method: "POST",
      body: recvBody,
    }),
    env,
    {},
    1797800001,
    hooks,
  );
  assert.equal(recvResp?.status, 200);
  assert.ok((await recvResp!.text()).includes("ok refs/heads/work/slice2"));

  // 3. Promote BEFORE test attestation must fail with 412 Precondition Failed
  const blockedPromote = await handleGitSmartHttpAndCodeExtensions(
    new Request("https://dialtone.earth/api/code/assembler/promote", {
      method: "POST",
      body: JSON.stringify({ branch: "work/slice2" }),
    }),
    env,
    {},
    1797800002,
    hooks,
  );
  assert.equal(blockedPromote?.status, 412);

  // 4. Record passing test attestation -> promote succeeds and updates refs/heads/main
  const attestResp = await handleGitSmartHttpAndCodeExtensions(
    new Request("https://dialtone.earth/api/code/assembler/attest", {
      method: "POST",
      body: JSON.stringify({ branch: "work/slice2", sha: branchSha, stage: "bootstrap", passed: true, checks: ["go", "ts"] }),
    }),
    env,
    {},
    1797800003,
    hooks,
  );
  assert.equal(attestResp?.status, 200);

  const okPromote = await handleGitSmartHttpAndCodeExtensions(
    new Request("https://dialtone.earth/api/code/assembler/promote", {
      method: "POST",
      body: JSON.stringify({ branch: "work/slice2" }),
    }),
    env,
    {},
    1797800004,
    hooks,
  );
  assert.equal(okPromote?.status, 200);
  const okPromoteJson = (await okPromote!.json()) as { main_sha: string };
  assert.equal(okPromoteJson.main_sha, branchSha);

  // 5. Smart HTTP info/refs advertises refs/heads/main at branchSha
  const infoResp = await handleGitSmartHttpAndCodeExtensions(
    new Request("https://dialtone.earth/git/assembler.git/info/refs?service=git-upload-pack"),
    env,
    {},
    1797800005,
    hooks,
  );
  assert.equal(infoResp?.status, 200);
  const infoText = await infoResp!.text();
  assert.ok(infoText.includes(`${branchSha} refs/heads/main`));

  // 6. GitHub webhook echo suppression + Cloudflare-wins diverged history archive
  const bodyBytes = new TextEncoder().encode(
    JSON.stringify({
      ref: "refs/heads/main",
      before: "9999999999999999999999999999999999999999",
      after: "2222222222222222222222222222222222222222",
    }),
  );
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode("test-webhook-secret"),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = "sha256=" + hexFromBytes(new Uint8Array(await crypto.subtle.sign("HMAC", key, bodyBytes)));
  const hookResp = await handleGitSmartHttpAndCodeExtensions(
    new Request("https://dialtone.earth/api/code/assembler/github-webhook", {
      method: "POST",
      headers: { "X-Hub-Signature-256": sig },
      body: bodyBytes,
    }),
    env,
    {},
    1797800006,
    hooks,
  );
  assert.equal(hookResp?.status, 200);
  const hookJson = (await hookResp!.json()) as { action: string; targetRef: string; canonicalMainSha: string };
  assert.equal(hookJson.action, "archived-diverged-cloudflare-wins");
  assert.equal(hookJson.targetRef, "refs/heads/github-diverged/2222222222");
  assert.equal(hookJson.canonicalMainSha, branchSha);

  // Echo of last_mirrored_sha is ignored
  const echo = reconcileInboundGitHubPush(
    {
      repo: "assembler",
      default_branch: "main",
      refs: { "refs/heads/main": branchSha },
      attestations: {},
      mirror: {
        repo: "assembler",
        github_repo: "timcash/assembler",
        policy: "cloudflare-source-of-truth",
        last_mirrored_sha: branchSha,
        last_sync_at: "",
        last_direction: "outbound",
        diverged_archives: [],
      },
      updated_at: "",
    },
    { ref: "refs/heads/main", before: "0000", after: branchSha, nowIso: "2026-12-20T22:00:00Z" },
  );
  assert.equal(echo.action, "ignored-echo");
});
