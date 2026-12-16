import test from "node:test";
import assert from "node:assert/strict";
import { handleGatewayRequest, type GatewayEnv } from "../worker/gateway.ts";
import { buildDefaultGraphState, checkNodeAccess } from "../worker/graph.ts";

function makeMemoryEnv(): GatewayEnv & { REGISTRY_TOKEN: string } {
  const kvStore = new Map<string, string>();
  const r2Store = new Map<string, { body: Uint8Array; contentType: string }>();

  const kv = {
    async get(key: string) {
      return kvStore.get(key) ?? null;
    },
    async put(key: string, value: string) {
      kvStore.set(key, value);
    },
    async delete(key: string) {
      kvStore.delete(key);
    },
    async list(opts?: { prefix?: string }) {
      const prefix = opts?.prefix ?? "";
      const keys = Array.from(kvStore.keys())
        .filter((k) => k.startsWith(prefix))
        .map((name) => ({ name }));
      return { keys, list_complete: true };
    },
  };

  const r2 = {
    async get(key: string) {
      const hit = r2Store.get(key);
      if (!hit) return null;
      return {
        body: new ReadableStream({
          start(c) {
            c.enqueue(hit.body);
            c.close();
          },
        }),
        size: hit.body.byteLength,
        httpMetadata: { contentType: hit.contentType },
        async arrayBuffer() {
          return hit.body.buffer.slice(hit.body.byteOffset, hit.body.byteOffset + hit.body.byteLength);
        },
      };
    },
    async put(key: string, value: ArrayBuffer | Uint8Array | string, opts?: { httpMetadata?: { contentType?: string } }) {
      const bytes =
        typeof value === "string"
          ? new TextEncoder().encode(value)
          : value instanceof Uint8Array
            ? value
            : new Uint8Array(value);
      r2Store.set(key, {
        body: bytes,
        contentType: opts?.httpMetadata?.contentType ?? "application/octet-stream",
      });
    },
    async head(key: string) {
      const hit = r2Store.get(key);
      return hit ? { size: hit.body.byteLength } : null;
    },
    async list() {
      return { objects: [], truncated: false };
    },
    async delete(key: string) {
      r2Store.delete(key);
    },
  };

  return {
    DIALTONE_AUTH_TOKENS: kv as unknown as GatewayEnv["DIALTONE_AUTH_TOKENS"],
    BOOTSTRAP_KV: kv as unknown as GatewayEnv["BOOTSTRAP_KV"],
    DIALTONE_REGISTRY: r2 as unknown as GatewayEnv["DIALTONE_REGISTRY"],
    OWNER_EMAIL: "timcash@gmail.com",
    REGISTRY_TOKEN: "test-owner-registry-token-123456",
  };
}

test("checkNodeAccess enforces hierarchical DAG subtree inheritance for user:14", () => {
  const state = buildDefaultGraphState("2026-12-16T02:00:00Z");
  const u14 = state.principals["user:14"];
  assert.ok(u14);

  // Direct grant on node 4 (dialtone-assembler)
  const r4 = checkNodeAccess(state, u14, 4, "write");
  assert.equal(r4.allowed, true);
  assert.equal(r4.inheritedFrom, 4);

  // Child & grandchild inheritance under node 4 -> 14 (dialtone-graph) -> 126 (dialtone-graph-mcp)
  const r14 = checkNodeAccess(state, u14, 14, "write");
  assert.equal(r14.allowed, true);
  assert.equal(r14.inheritedFrom, 4);

  const r126 = checkNodeAccess(state, u14, 126, "write");
  assert.equal(r126.allowed, true);
  assert.equal(r126.inheritedFrom, 4);

  // Child of 73 (amr.tools) -> 74 (/slide/robot-chat)
  const r74 = checkNodeAccess(state, u14, 74, "write");
  assert.equal(r74.allowed, true);
  assert.equal(r74.inheritedFrom, 73);

  // Child of 123 (robot-chat) -> 124 (robot-chat-mcp)
  const r124 = checkNodeAccess(state, u14, 124, "write");
  assert.equal(r124.allowed, true);
  assert.equal(r124.inheritedFrom, 123);

  // Outside granted subtrees: node 1 (root), 2 (dialtone core), 3 (dialtone-earth), 11 (dialtone-video)
  for (const deniedId of [1, 2, 3, 11, 12, 13, 125]) {
    const res = checkNodeAccess(state, u14, deniedId, "read");
    assert.equal(res.allowed, false, `expected node ${deniedId} denied for user:14`);
  }
});

test("/graph UI serves monochrome R3 + S2 H3 Globe + S2 Graph Shell HTML (CSP script-src self)", async () => {
  const env = makeMemoryEnv();
  const rHtml = await handleGatewayRequest(new Request("https://dialtone.earth/graph"), env);
  assert.equal(rHtml.status, 200);
  const html = await rHtml.text();
  assert.match(html, /DIALTONE\.EARTH \/ GRAPH/);
  assert.match(html, /<script type="module" src="\/graph-app\.js"><\/script>/);
  assert.match(html, /id="xyz-triad"/);
  assert.match(html, /id="scale-bar-fill"/);
  assert.match(html, /S2 GRAPH/);
  assert.match(rHtml.headers.get("Content-Security-Policy") || "", /script-src 'self'/);

  const rJs = await handleGatewayRequest(new Request("https://dialtone.earth/graph/app.js"), env);
  assert.equal(rJs.status, 200);
  const js = await rJs.text();
  assert.match(js, /H3_LAND/);
  assert.ok(js.length > 5000, "fallback H3 land hexes + canvas renderer present");
});

test("1-time invite auto-authenticates via /graph/readme, burns on first use, and gates REST + Blobs + MCP by DAG ACL", async () => {
  const env = makeMemoryEnv();

  // 1) Owner mints 1-time invite scoped to user:14 -> nodes [4, 73, 123]
  const mintRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/graph/api/admin/invites", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${env.REGISTRY_TOKEN}`,
      },
      body: JSON.stringify({
        invites: [
          {
            principalId: "user:14",
            label: "Collaborator LLM 14",
            grants: [
              { nodeId: 4, perm: "write" },
              { nodeId: 73, perm: "write" },
              { nodeId: 123, perm: "write" },
            ],
          },
        ],
      }),
    }),
    env,
  );
  assert.equal(mintRes.status, 200);
  const mintJson = (await mintRes.json()) as {
    ok: boolean;
    invites: Array<{ code: string; url: string }>;
  };
  assert.equal(mintJson.ok, true);
  assert.equal(mintJson.invites.length, 1);
  const inviteUrl = mintJson.invites[0].url;

  // 2) First visit to /graph/readme?invite=... auto-logs in, sets cookie, returns Bearer token
  const redeemRes = await handleGatewayRequest(
    new Request(inviteUrl + "&format=json", {
      headers: { Accept: "application/json" },
    }),
    env,
  );
  assert.equal(redeemRes.status, 200);
  assert.match(redeemRes.headers.get("Set-Cookie") || "", /dt_graph_session=dtg_tok_/);
  const redeemJson = (await redeemRes.json()) as {
    ok: boolean;
    oneTimeBurned: boolean;
    token: string;
    accessibleNodeIds: number[];
  };
  assert.equal(redeemJson.ok, true);
  assert.equal(redeemJson.oneTimeBurned, true);
  assert.ok(redeemJson.token.startsWith("dtg_tok_"));
  assert.ok(redeemJson.accessibleNodeIds.includes(126)); // descendant of 4 -> 14 -> 126
  assert.ok(!redeemJson.accessibleNodeIds.includes(2)); // outside grants

  // 3) Second visit to SAME 1-time link MUST fail with 410 Gone
  const replayRes = await handleGatewayRequest(
    new Request(inviteUrl + "&format=json", { headers: { Accept: "application/json" } }),
    env,
  );
  assert.equal(replayRes.status, 410);

  const authHeaders = {
    "Content-Type": "application/json",
    Authorization: `Bearer ${redeemJson.token}`,
  };

  // 4) Writing child under node 14 (descendant of granted node 4) SUCCEEDS
  const createOk = await handleGatewayRequest(
    new Request("https://dialtone.earth/graph/api/nodes", {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({
        parentId: 14,
        kind: "code",
        title: "Iroh-docs subtree sync",
        summary: "Willow-style prefix ACL bridge",
      }),
    }),
    env,
  );
  assert.equal(createOk.status, 201);
  const createdJson = (await createOk.json()) as { node: { id: number }; acl: { inheritedFrom: number } };
  assert.equal(createdJson.acl.inheritedFrom, 4);
  const newNodeId = createdJson.node.id;

  // 5) Writing child under node 2 (dialtone-core, NOT granted) is DENIED 403
  const createDenied = await handleGatewayRequest(
    new Request("https://dialtone.earth/graph/api/nodes", {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ parentId: 2, kind: "task", title: "Unauthorized core write" }),
    }),
    env,
  );
  assert.equal(createDenied.status, 403);

  // 6) Attach & fetch content-addressed blob on newly created descendant node via MCP
  const mcpPut = await handleGatewayRequest(
    new Request("https://dialtone.earth/graph/mcp", {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "graph_blob_put",
          arguments: { nodeId: newNodeId, name: "plan.md", content: "Iroh 1.x collaborative blob" },
        },
      }),
    }),
    env,
  );
  assert.equal(mcpPut.status, 200);
  const mcpPutBody = (await mcpPut.json()) as { result: { content: Array<{ text: string }> } };
  const putParsed = JSON.parse(mcpPutBody.result.content[0].text) as { ok: boolean; blob: { digest: string } };
  assert.equal(putParsed.ok, true);
  assert.ok(putParsed.blob.digest.startsWith("sha256:"));

  const mcpGet = await handleGatewayRequest(
    new Request("https://dialtone.earth/graph/mcp", {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "graph_blob_get",
          arguments: { nodeId: newNodeId, digest: putParsed.blob.digest },
        },
      }),
    }),
    env,
  );
  assert.equal(mcpGet.status, 200);
  const mcpGetBody = (await mcpGet.json()) as { result: { content: Array<{ text: string }> } };
  const getParsed = JSON.parse(mcpGetBody.result.content[0].text) as { ok: boolean; content: string };
  assert.equal(getParsed.ok, true);
  assert.equal(getParsed.content, "Iroh 1.x collaborative blob");
});

test("agent auth 1-click email approval unlocks dtagent bearer token for editing dialtone graph", async () => {
  const env = makeMemoryEnv();
  const sentEmails: Array<{ to: string; subject: string; text?: string; html?: string }> = [];
  const deps = {
    sendEmail: async (payload: { to: string; subject: string; text?: string; html?: string }) => {
      sentEmails.push(payload);
    },
  };

  // 1) Neon Cloud worker starts zero-secret agent auth
  const startRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/agent/auth/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        agent_name: "neon-cloud-worker",
        channel: "metal",
        role: "implementer",
        repos: ["dialtone", "dialtone-earth", "assembler"],
        reason: "Collaborate on Dialtone Graph via CLI",
      }),
    }),
    env,
    deps,
  );
  assert.equal(startRes.status, 202);
  const startJson = (await startRes.json()) as {
    ok: boolean;
    session_id: string;
    email_sent: boolean;
    verify_code: string;
  };
  assert.equal(startJson.ok, true);
  assert.equal(startJson.email_sent, true);
  assert.equal(sentEmails.length, 1);

  const match = /https:\/\/dialtone\.earth\/api\/agent\/auth\/email-decide\?token=[^&\s"]+&decision=approve/.exec(
    sentEmails[0].text || "",
  );
  assert.ok(match, "Expected 1-click approve URL in email text");
  const approveUrl = match[0];

  // 2) Link-preview bots (HEAD or Slackbot) must NOT consume the 1-click token
  const botPreview = await handleGatewayRequest(
    new Request(approveUrl, { method: "GET", headers: { "User-Agent": "Slackbot-LinkExpanding 1.0" } }),
    env,
    deps,
  );
  assert.equal(botPreview.status, 200);

  // 3) Owner clicks the 1-click Approve link in email
  const clickApprove = await handleGatewayRequest(new Request(approveUrl, { method: "GET" }), env, deps);
  assert.equal(clickApprove.status, 200);
  const html = await clickApprove.text();
  assert.match(html, /APPROVED/);
  assert.match(html, /neon-cloud-worker/);

  // 4) Replay of the single-use email link is rejected with 410
  const replay = await handleGatewayRequest(new Request(approveUrl, { method: "GET" }), env, deps);
  assert.equal(replay.status, 410);

  // 5) Worker polls /api/agent/auth/poll and receives dtagent_... token
  const pollRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/agent/auth/poll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ session_id: startJson.session_id }),
    }),
    env,
    deps,
  );
  assert.equal(pollRes.status, 200);
  const pollJson = (await pollRes.json()) as { status: string; token: string };
  assert.equal(pollJson.status, "active");
  assert.ok(pollJson.token.startsWith("dtagent_"));

  // 6) Worker uses dtagent_... token to create a child node on Dialtone Graph (same endpoint as dialtone-graph CLI)
  const createNodeRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/graph/api/nodes", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${pollJson.token}`,
      },
      body: JSON.stringify({
        parentId: 14,
        kind: "task",
        title: "Neon worker live graph edit",
        summary: "Created via 1-click email approved dtagent token",
      }),
    }),
    env,
    deps,
  );
  assert.equal(createNodeRes.status, 201);
  const created = (await createNodeRes.json()) as { ok: boolean; node: { id: number; updatedBy: string } };
  assert.equal(created.ok, true);
  assert.equal(created.node.updatedBy, "agent:neon-cloud-worker");
});

