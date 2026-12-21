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

test("Git Smart HTTP receive-pack unpacks PACK v2 into R2, blocks secrets, and upload-pack walks full DAG with side-band-64k + RepoRefsDO CAS", async () => {
  const { execFileSync } = await import("node:child_process");
  const fs = await import("node:fs");
  const os = await import("node:os");
  const path = await import("node:path");
  const { RepoRefsDO } = await import("../worker/git-http.ts");
  const { parseGitPackfile } = await import("../worker/git-pack.ts");

  const env = makeMemoryEnv();
  // Wire real in-memory RepoRefsDO Durable Object binding
  const doInstances = new Map<string, InstanceType<typeof RepoRefsDO>>();
  env.REPO_REFS = {
    idFromName(name: string) {
      return name;
    },
    get(id: unknown) {
      const key = String(id);
      let inst = doInstances.get(key);
      if (!inst) {
        const mem = new Map<string, unknown>();
        inst = new RepoRefsDO({
          storage: {
            async get<T>(k: string) {
              return mem.get(k) as T | undefined;
            },
            async put(k: string, v: unknown) {
              mem.set(k, v);
            },
          },
        });
        doInstances.set(key, inst);
      }
      return inst;
    },
  };

  const hooks = {
    requireRepoAuth: async () => ({ denied: null, actorEmail: "timcash@gmail.com", isSuperuser: true }),
    loadRepoTextFiles: async () => new Map<string, string>(),
  };

  // Build a real multi-commit Git repo with real stock `git` (which produces OFS_DELTA packfiles!)
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "dialtone-git-pack-"));
  try {
    const runGit = (cwd: string, args: string[], input?: Buffer) =>
      execFileSync("git", args, {
        cwd,
        input,
        env: {
          ...process.env,
          GIT_AUTHOR_NAME: "Tim Cash",
          GIT_AUTHOR_EMAIL: "timcash@gmail.com",
          GIT_COMMITTER_NAME: "Tim Cash",
          GIT_COMMITTER_EMAIL: "timcash@gmail.com",
        },
      });

    runGit(tmpDir, ["init", "-b", "work/packtest"]);
    fs.mkdirSync(path.join(tmpDir, "web/src"), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, "web/src/app.ts"), "export const v = 1;\n".repeat(40));
    runGit(tmpDir, ["add", "."]);
    runGit(tmpDir, ["commit", "-m", "commit 1"]);
    // Second commit modifies only 1 line so git pack-objects emits a real OFS_DELTA!
    fs.writeFileSync(path.join(tmpDir, "web/src/app.ts"), "export const v = 1;\n".repeat(39) + "export const v2 = 2;\n");
    runGit(tmpDir, ["add", "."]);
    runGit(tmpDir, ["commit", "-m", "commit 2"]);
    const headSha = runGit(tmpDir, ["rev-parse", "HEAD"]).toString("utf8").trim();
    const revList = runGit(tmpDir, ["rev-list", "--objects", "--all"]);
    const packBuf = runGit(tmpDir, ["pack-objects", "--stdout", "--delta-base-offset"], revList);

    // 1. Push real git packfile to git-receive-pack
    const recvBody = new Uint8Array([
      ...pktLine(`0000000000000000000000000000000000000000 ${headSha} refs/heads/work/packtest\0report-status\n`),
      ...pktFlush(),
      ...new Uint8Array(packBuf),
    ]);
    const recvResp = await handleGitSmartHttpAndCodeExtensions(
      new Request("https://dialtone.earth/git/assembler.git/git-receive-pack", {
        method: "POST",
        body: recvBody,
      }),
      env,
      {},
      1797800100,
      hooks,
    );
    assert.equal(recvResp?.status, 200);
    const recvText = await recvResp!.text();
    assert.ok(recvText.includes("unpack ok"), `Expected unpack ok, got: ${recvText}`);
    assert.ok(recvText.includes("ok refs/heads/work/packtest"), `Expected ok ref, got: ${recvText}`);

    // Verify commit object was stored in R2
    const storedCommit = await getR2GitObject(env.DIALTONE_REGISTRY!, "assembler", headSha);
    assert.ok(storedCommit);
    assert.equal(storedCommit.type, "commit");

    // 2. CAS conflict: pushing again with stale ZERO_SHA must fail
    const staleResp = await handleGitSmartHttpAndCodeExtensions(
      new Request("https://dialtone.earth/git/assembler.git/git-receive-pack", {
        method: "POST",
        body: new Uint8Array([
          ...pktLine(`0000000000000000000000000000000000000000 ${headSha} refs/heads/work/packtest\0report-status\n`),
          ...pktFlush(),
        ]),
      }),
      env,
      {},
      1797800101,
      hooks,
    );
    assert.ok((await staleResp!.text()).includes("ng refs/heads/work/packtest"));

    // 3. Pre-receive secret scan rejects a packfile containing a private key
    const secretBlob = new TextEncoder().encode("-----BEGIN RSA PRIVATE KEY-----\nFAKE\n");
    const secretBlobSha = await hashGitObject("blob", secretBlob);
    const secretPack = await buildGitPackfile([{ type: "blob", sha: secretBlobSha, data: secretBlob }]);
    const secretResp = await handleGitSmartHttpAndCodeExtensions(
      new Request("https://dialtone.earth/git/assembler.git/git-receive-pack", {
        method: "POST",
        body: new Uint8Array([
          ...pktLine(`0000000000000000000000000000000000000000 ${secretBlobSha} refs/heads/work/leak\0report-status\n`),
          ...pktFlush(),
          ...secretPack,
        ]),
      }),
      env,
      {},
      1797800102,
      hooks,
    );
    const secretText = await secretResp!.text();
    assert.ok(secretText.includes("forbidden secret/ticket pattern"), `Expected secret block, got: ${secretText}`);

    // 4. git-upload-pack walks full commit -> tree -> blob DAG and frames in side-band-64k
    const uploadReq = new Uint8Array([
      ...pktLine(`want ${headSha} side-band-64k\n`),
      ...pktFlush(),
      ...pktLine("done\n"),
    ]);
    const uploadResp = await handleGitSmartHttpAndCodeExtensions(
      new Request("https://dialtone.earth/git/assembler.git/git-upload-pack", {
        method: "POST",
        body: uploadReq,
      }),
      env,
      {},
      1797800103,
      hooks,
    );
    assert.equal(uploadResp?.status, 200);
    const uploadBytes = new Uint8Array(await uploadResp!.arrayBuffer());
    // Strip NAK pkt-line + demux side-band channel 1 packets
    let p = 0;
    const packChunks: Uint8Array[] = [];
    while (p + 4 <= uploadBytes.byteLength) {
      const len = parseInt(new TextDecoder().decode(uploadBytes.subarray(p, p + 4)), 16);
      p += 4;
      if (len === 0) break;
      const pkt = uploadBytes.subarray(p, p + len - 4);
      p += len - 4;
      if (pkt[0] === 1) packChunks.push(pkt.subarray(1));
    }
    const mergedPack = Buffer.concat(packChunks.map((c) => Buffer.from(c)));
    const roundTripped = await parseGitPackfile(new Uint8Array(mergedPack));
    assert.ok(roundTripped.length >= 6, `Expected full DAG (>=6 objects across 2 commits), got ${roundTripped.length}`);

    // Verify stock `git unpack-objects` accepts our Worker-generated PACK v2 byte-for-byte!
    const unpackDir = fs.mkdtempSync(path.join(os.tmpdir(), "dialtone-git-unpack-"));
    try {
      runGit(unpackDir, ["init", "--bare"]);
      runGit(unpackDir, ["unpack-objects"], mergedPack);
      const checkedOutBlob = runGit(unpackDir, ["show", `${headSha}:web/src/app.ts`]).toString("utf8");
      assert.ok(checkedOutBlob.includes("export const v2 = 2;"));
    } finally {
      fs.rmSync(unpackDir, { recursive: true, force: true });
    }

    // 5. Mirror sync endpoint works cleanly
    const syncResp = await handleGitSmartHttpAndCodeExtensions(
      new Request("https://dialtone.earth/api/code/assembler/mirror/sync", { method: "POST" }),
      env,
      {},
      1797800104,
      hooks,
    );
    assert.equal(syncResp?.status, 200);
    const syncJson = (await syncResp!.json()) as { ok: boolean; mirror_status: string };
    assert.equal(syncJson.ok, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
