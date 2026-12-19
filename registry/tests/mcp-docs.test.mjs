import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { handleGatewayRequest } from "../worker/gateway.ts";
import { MeshChannelDO } from "../worker/mesh-snapshots.ts";
import {
  isValidChannelSlug,
  loadRbacState,
  mintCliDeviceToken,
  saveRbacState,
} from "../worker/rbac.ts";

function makeKv() {
  const store = new Map();
  return {
    async get(key) {
      return store.has(key) ? store.get(key) : null;
    },
    async put(key, value) {
      store.set(key, value);
    },
    async delete(key) {
      store.delete(key);
    },
    async list(opts) {
      const prefix = opts?.prefix ?? "";
      return {
        keys: Array.from(store.keys())
          .filter((k) => k.startsWith(prefix))
          .map((name) => ({ name })),
      };
    },
  };
}

async function mcpPost(env, body, token) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = `Bearer ${token}`;
  return handleGatewayRequest(
    new Request("https://dialtone.earth/mcp", {
      method: "POST",
      headers,
      body: JSON.stringify(body),
    }),
    env,
  );
}

test("serves /llms.txt, /llms-full.txt, /readme (HTML + Markdown negotiation), and /readme.md", async () => {
  const env = { OWNER_EMAIL: "timcash@gmail.com" };

  // Reserved slugs prevent channel collisions
  assert.equal(isValidChannelSlug("mcp"), false);
  assert.equal(isValidChannelSlug("readme"), false);
  assert.equal(isValidChannelSlug("llms.txt"), false);

  const llmsRes = await handleGatewayRequest(new Request("https://dialtone.earth/llms.txt"), env);
  assert.equal(llmsRes.status, 200);
  assert.match(llmsRes.headers.get("Content-Type") || "", /text\/plain/);
  const llmsText = await llmsRes.text();
  assert.match(llmsText, /# dialtone\.earth/);
  assert.match(llmsText, /https:\/\/dialtone\.earth\/mcp/);
  assert.match(llmsText, /https:\/\/dialtone\.earth\/readme/);

  const htmlRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/readme", {
      headers: { Accept: "text/html,application/xhtml+xml" },
    }),
    env,
  );
  assert.equal(htmlRes.status, 200);
  assert.match(htmlRes.headers.get("Content-Type") || "", /text\/html/);
  const html = await htmlRes.text();
  assert.match(html, /dialtone\.earth\/readme/);
  assert.match(html, /href="\/llms\.txt"/);
  assert.match(html, /href="\/readme\.md"/);
  // Strict CSP forbids inline scripts
  assert.equal(html.includes("<script"), false);

  const mdRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/readme.md"),
    env,
  );
  assert.equal(mdRes.status, 200);
  assert.match(mdRes.headers.get("Content-Type") || "", /text\/markdown/);
  const md = await mdRes.text();
  assert.match(md, /Access-Controlled MCP Server/);

  const negRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/readme", {
      headers: { Accept: "text/markdown" },
    }),
    env,
  );
  assert.equal(negRes.status, 200);
  assert.match(negRes.headers.get("Content-Type") || "", /text\/markdown/);

  const methodRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/readme", { method: "POST" }),
    env,
  );
  assert.equal(methodRes.status, 405);
});

test("/mcp strictly rejects unauthenticated callers (401) and authenticated users without granted RBAC access (403)", async () => {
  const kv = makeKv();
  const env = {
    OWNER_EMAIL: "timcash@gmail.com",
    LIVE_CONTROL_TOKEN: "owner-control-secret-999999",
    DIALTONE_AUTH_TOKENS: kv,
  };

  // 1. Unauthenticated POST initialize -> 401
  const anonInit = await mcpPost(env, { jsonrpc: "2.0", id: 1, method: "initialize" });
  assert.equal(anonInit.status, 401);
  assert.match(anonInit.headers.get("WWW-Authenticate") || "", /Bearer/);

  // 2. Unauthenticated GET /mcp (API client) -> 401 JSON; (Chrome browser) -> 302 /login?next=%2Fmcp
  const anonGet = await handleGatewayRequest(new Request("https://dialtone.earth/mcp"), env);
  assert.equal(anonGet.status, 401);

  const browserAnonGet = await handleGatewayRequest(
    new Request("https://dialtone.earth/mcp", {
      headers: { Accept: "text/html,application/xhtml+xml" },
    }),
    env,
  );
  assert.equal(browserAnonGet.status, 302);
  assert.equal(browserAnonGet.headers.get("Location"), "/login?next=%2Fmcp");

  // 2b. Authenticated Chrome browser (via Cloudflare Access JWT for timcash@gmail.com) -> 200 HTML MCP Console
  const cfEnv = {
    ...env,
    ACCESS_TEAM_DOMAIN: "https://dialtone.cloudflareaccess.com",
    ACCESS_AUD_MAP: JSON.stringify({ "dialtone.earth": "aud-dialtone-test" }),
  };
  const browserOwnerGet = await handleGatewayRequest(
    new Request("https://dialtone.earth/mcp", {
      headers: {
        Accept: "text/html,application/xhtml+xml",
        "Cf-Access-Jwt-Assertion": "valid-cf-jwt",
      },
    }),
    cfEnv,
    {
      verifyJwt: async () => ({ valid: true, subject: "timcash@gmail.com" }),
    },
  );
  assert.equal(browserOwnerGet.status, 200);
  assert.match(browserOwnerGet.headers.get("Content-Type") || "", /text\/html/);
  const consoleHtml = await browserOwnerGet.text();
  assert.match(consoleHtml, /timcash@gmail\.com/);
  assert.match(consoleHtml, /SUPERUSER/);
  assert.match(consoleHtml, /code_commit/);
  assert.equal(consoleHtml.includes("<script"), false);

  // 3. Invalid bearer -> 401
  const badBearer = await mcpPost(
    env,
    { jsonrpc: "2.0", id: 2, method: "tools/list" },
    "dtcli_invalid_bogus_token",
  );
  assert.equal(badBearer.status, 401);

  // 4. Valid CLI token for a user NOT granted any channel or repo access -> 403
  const outsider = await mintCliDeviceToken(env, {
    email: "outsider@example.com",
    deviceName: "outsider-laptop",
    channel: "metal",
  });
  const forbiddenInit = await mcpPost(
    env,
    { jsonrpc: "2.0", id: 3, method: "initialize" },
    outsider.token,
  );
  assert.equal(forbiddenInit.status, 403);
  const forbiddenJson = await forbiddenInit.json();
  assert.equal(forbiddenJson.error.code, -32003);

  const forbiddenGet = await handleGatewayRequest(
    new Request("https://dialtone.earth/mcp", {
      headers: { Authorization: `Bearer ${outsider.token}` },
    }),
    env,
  );
  assert.equal(forbiddenGet.status, 403);
});

test("/mcp enforces least-privilege RBAC across viewer, editor, and superuser roles", async () => {
  const kv = makeKv();
  const env = {
    OWNER_EMAIL: "timcash@gmail.com",
    LIVE_CONTROL_TOKEN: "owner-control-secret-999999",
    DIALTONE_AUTH_TOKENS: kv,
  };

  // Grant julian viewer on metal, and editor@example.com editor on metal
  const rbac = await loadRbacState(env);
  rbac.channels.metal.members["julian@advancedmetalresearch.com"] = {
    email: "julian@advancedmetalresearch.com",
    role: "viewer",
    added_by: "timcash@gmail.com",
    updated_at: "2026-12-13T19:00:00.000Z",
  };
  rbac.channels.metal.members["editor@example.com"] = {
    email: "editor@example.com",
    role: "editor",
    added_by: "timcash@gmail.com",
    updated_at: "2026-12-13T19:00:00.000Z",
  };
  await saveRbacState(env, rbac);

  const viewerCred = await mintCliDeviceToken(env, {
    email: "julian@advancedmetalresearch.com",
    deviceName: "julian-mac",
    channel: "metal",
  });
  const editorCred = await mintCliDeviceToken(env, {
    email: "editor@example.com",
    deviceName: "editor-mac",
    channel: "metal",
  });

  // Viewer: initialize + tools/list should NOT include admin/superuser tools
  const vInit = await mcpPost(env, { jsonrpc: "2.0", id: 1, method: "initialize" }, viewerCred.token);
  assert.equal(vInit.status, 200);
  const vInitJson = await vInit.json();
  assert.equal(vInitJson.result.protocolVersion, "2025-03-26");

  const vToolsRes = await mcpPost(env, { jsonrpc: "2.0", id: 2, method: "tools/list" }, viewerCred.token);
  const vTools = (await vToolsRes.json()).result.tools.map((t) => t.name);
  assert.ok(vTools.includes("whoami"));
  assert.ok(vTools.includes("query_logs"));
  assert.equal(vTools.includes("list_grants_and_sessions"), false);
  assert.equal(vTools.includes("list_keys_metadata"), false);

  // Viewer: list_channels sees ONLY metal (no test/dialtone, no full members array)
  const vChRes = await mcpPost(
    env,
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "list_channels", arguments: {} } },
    viewerCred.token,
  );
  const vCh = (await vChRes.json()).result.structuredContent;
  assert.deepEqual(vCh.channels.map((c) => c.slug), ["metal"]);
  assert.equal(vCh.channels[0].members, undefined);

  // Viewer: cannot emit logs, cannot query test channel, cannot call superuser tools
  const vEmit = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "emit_log", arguments: { channel: "metal", message: "hello" } },
    },
    viewerCred.token,
  );
  assert.equal((await vEmit.json()).result.isError, true);

  const vTestLogs = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { name: "query_logs", arguments: { channel: "test" } },
    },
    viewerCred.token,
  );
  assert.equal((await vTestLogs.json()).result.isError, true);

  const vKeys = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: { name: "list_keys_metadata", arguments: {} },
    },
    viewerCred.token,
  );
  assert.equal((await vKeys.json()).result.isError, true);

  const vTestRes = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 7,
      method: "resources/read",
      params: { uri: "dialtone://channels/test/logs" },
    },
    viewerCred.token,
  );
  assert.equal(vTestRes.status, 403);

  // Editor: CAN emit logs on metal; secrets are redacted and verified principal is stamped
  const eEmit = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 8,
      method: "tools/call",
      params: {
        name: "emit_log",
        arguments: {
          channel: "metal",
          plugin: "assembler",
          host: "rosie",
          code: "COORD_TICK",
          message: "Loop ok Bearer secretvalue12345",
        },
      },
    },
    editorCred.token,
  );
  const eEmitJson = (await eEmit.json()).result.structuredContent;
  assert.equal(eEmitJson.ok, true);
  assert.equal(eEmitJson.entry.user, "editor@example.com");
  assert.match(eEmitJson.entry.message, /Bearer \[REDACTED\]/);
  assert.equal(eEmitJson.entry.message.includes("secretvalue12345"), false);

  // Viewer can now read that emitted metal log via query_logs & resources/read
  const vQuery = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 9,
      method: "tools/call",
      params: { name: "query_logs", arguments: { channel: "metal", plugin: "assembler" } },
    },
    viewerCred.token,
  );
  const vQueryData = (await vQuery.json()).result.structuredContent;
  assert.equal(vQueryData.matched, 1);
  assert.equal(vQueryData.entries[0].code, "COORD_TICK");

  // Superuser: sees all 25 tools and matches MCP_TOOL_CLI_PARITY_MAP 1-to-1
  const suToolsRes = await mcpPost(
    env,
    { jsonrpc: "2.0", id: 10, method: "tools/list" },
    env.LIVE_CONTROL_TOKEN,
  );
  const suTools = (await suToolsRes.json()).result.tools.map((t) => t.name);
  assert.ok(suTools.includes("list_grants_and_sessions"));
  assert.ok(suTools.includes("list_keys_metadata"));
  assert.ok(suTools.includes("code_commit"));
  assert.ok(suTools.includes("create_llm_invite"));
  assert.ok(suTools.includes("loop_record_run"));

  const { MCP_TOOL_CLI_PARITY_MAP } = await import("../worker/mcp.ts");
  assert.deepEqual([...suTools].sort(), Object.keys(MCP_TOOL_CLI_PARITY_MAP).sort());
  for (const [toolName, entry] of Object.entries(MCP_TOOL_CLI_PARITY_MAP)) {
    assert.ok(entry.cli && entry.cli.length > 0, `missing cli mapping for ${toolName}`);
    assert.ok(entry.http && entry.http.length > 0, `missing http mapping for ${toolName}`);
  }

  const suKeysRes = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 11,
      method: "tools/call",
      params: { name: "list_keys_metadata", arguments: {} },
    },
    env.LIVE_CONTROL_TOKEN,
  );
  const suKeys = (await suKeysRes.json()).result.structuredContent;
  assert.ok(Array.isArray(suKeys.signing_keys));
  assert.ok(Array.isArray(suKeys.vault_services));

  // Superuser resources/read on dialtone://readme and dialtone://loop-prompt
  const suRead = await mcpPost(
    env,
    { jsonrpc: "2.0", id: 12, method: "resources/read", params: { uri: "dialtone://readme" } },
    env.LIVE_CONTROL_TOKEN,
  );
  const suReadJson = await suRead.json();
  assert.match(suReadJson.result.contents[0].text, /dialtone\.earth/);

  const loopPromptRes = await mcpPost(
    env,
    { jsonrpc: "2.0", id: 13, method: "resources/read", params: { uri: "dialtone://loop-prompt" } },
    env.LIVE_CONTROL_TOKEN,
  );
  const loopPromptJson = await loopPromptRes.json();
  assert.match(loopPromptJson.result.contents[0].text, /6-Stage Improvement Loop/);
});

function makeR2() {
  const store = new Map();
  return {
    async get(key) {
      if (!store.has(key)) return null;
      const body = store.get(key);
      return {
        body,
        size: body.byteLength,
        async text() {
          return new TextDecoder().decode(body);
        },
        async arrayBuffer() {
          return body.buffer.slice(body.byteOffset, body.byteOffset + body.byteLength);
        },
      };
    },
    async put(key, value) {
      const bytes =
        value instanceof Uint8Array
          ? value
          : typeof value === "string"
            ? new TextEncoder().encode(value)
            : new Uint8Array(value);
      store.set(key, bytes);
    },
    async delete(key) {
      store.delete(key);
    },
  };
}

test("end-to-end superuser LLM email invite -> exchange -> MCP code editing -> 6-stage loop verifier lock -> revoke", async () => {
  const kv = makeKv();
  const r2 = makeR2();
  const sentEmails = [];
  const env = {
    OWNER_EMAIL: "timcash@gmail.com",
    LIVE_CONTROL_TOKEN: "owner-control-secret-999999",
    DIALTONE_AUTH_TOKENS: kv,
    DIALTONE_REGISTRY: r2,
  };
  const deps = {
    sendEmail: async (payload) => {
      sentEmails.push(payload);
    },
  };

  // 1. Superuser creates an LLM invite via MCP (emails onboarding prompt + returns dtinv_...)
  const inviteResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/mcp", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "create_llm_invite",
          arguments: {
            email: "partner@example.com",
            agent_name: "partner-codex",
            channel: "metal",
            repos: ["dialtone-demo"],
            repo_role: "write",
            planning_only: false,
            goal: "fps>=30 && leaks==0",
            send_email: true,
          },
        },
      }),
    }),
    env,
    deps,
  );
  assert.equal(inviteResp.status, 200);
  const inviteData = (await inviteResp.json()).result.structuredContent;
  assert.equal(inviteData.ok, true);
  assert.match(inviteData.invite_code, /^dtinv_/);
  assert.equal(inviteData.email_sent, true);
  assert.equal(sentEmails.length, 1);
  assert.equal(sentEmails[0].to, "partner@example.com");
  assert.match(inviteData.llm_prompt, /https:\/\/dialtone\.earth\/mcp/);
  assert.match(inviteData.llm_prompt, /DIALTONE LOOP/);
  assert.match(inviteData.llm_prompt, /RECURRING COORDINATION CHECK-IN/);
  assert.match(inviteData.llm_prompt, /fps>=30 && leaks==0/);

  // 2. Remote LLM exchanges single-use dtinv_... for scoped dtagent_... Bearer token
  const exResp = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/agent/auth/exchange", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ invite_code: inviteData.invite_code }),
    }),
    env,
    deps,
  );
  assert.equal(exResp.status, 200);
  const exJson = await exResp.json();
  assert.match(exJson.token, /^dtagent_/);
  const agentToken = exJson.token;
  const sessionId = exJson.session_id;
  assert.match(sessionId, /^ag_/);

  // 3. Remote LLM initializes MCP and gets Dialtone Loop instructions
  const initRes = await mcpPost(env, { jsonrpc: "2.0", id: 2, method: "initialize" }, agentToken);
  assert.equal(initRes.status, 200);
  const initJson = await initRes.json();
  assert.match(initJson.result.instructions, /Dialtone Loop/);

  // 4. Remote LLM edits code on authorized repo `dialtone-demo` via MCP (commit -> tree -> read)
  const commitRes = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: {
        name: "code_commit",
        arguments: {
          repo: "dialtone-demo",
          branch: "main",
          message: "feat: add fps gate check",
          files: [{ path: "src/fps.go", content: "package main\nconst MinFPS = 30\n" }],
        },
      },
    },
    agentToken,
  );
  const commitData = (await commitRes.json()).result.structuredContent;
  assert.equal(commitData.ok, true);

  const treeRes = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "code_tree", arguments: { repo: "dialtone-demo", branch: "main" } },
    },
    agentToken,
  );
  const treeData = (await treeRes.json()).result.structuredContent;
  assert.equal(treeData.files.some((f) => f.path === "src/fps.go"), true);

  const readRes = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { name: "code_read", arguments: { repo: "dialtone-demo", path: "src/fps.go" } },
    },
    agentToken,
  );
  assert.match((await readRes.json()).result.content[0].text, /MinFPS = 30/);

  // Unauthorized repo must be denied
  const badCommit = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: {
        name: "code_commit",
        arguments: {
          repo: "dialtone-secret-other",
          message: "should fail",
          files: [{ path: "a.txt", content: "nope" }],
        },
      },
    },
    agentToken,
  );
  assert.equal((await badCommit.json()).result.isError, true);

  // 5. Remote LLM runs 6-stage Dialtone Loop (init locks verifier_sha256 -> speed improves p95 -> tampered verifier rejected!)
  const loopInit = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 7,
      method: "tools/call",
      params: {
        name: "loop_record_run",
        arguments: {
          channel: "metal",
          action: "init",
          goal_id: "amr-tools-fps",
          plugin: "browser",
          metric: "fps>=30 && leaks==0",
          verifier_sha256: "sha256:locked111",
          stage: "init",
          ok: true,
          p95_ms: 9600,
          loc: 3500,
          abstractions: 20,
          fps: 42,
          leaks: 0,
          summary: "Baseline fullscreen run",
        },
      },
    },
    agentToken,
  );
  assert.equal((await loopInit.json()).result.structuredContent.ok, true);

  const loopSpeed = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 8,
      method: "tools/call",
      params: {
        name: "loop_record_run",
        arguments: {
          channel: "metal",
          action: "record",
          goal_id: "amr-tools-fps",
          verifier_sha256: "sha256:locked111",
          stage: "speed",
          ok: true,
          p95_ms: 4200,
          loc: 3450,
          abstractions: 19,
          fps: 58,
          leaks: 0,
          summary: "Faster settle + 58fps",
        },
      },
    },
    agentToken,
  );
  const speedJson = (await loopSpeed.json()).result.structuredContent;
  assert.equal(speedJson.ok, true);
  assert.equal(speedJson.pareto.length, 1);
  assert.equal(speedJson.pareto[0].p95_ms, 4200);

  // Tampered verifier_sha256 MUST fail closed
  const tampered = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 9,
      method: "tools/call",
      params: {
        name: "loop_record_run",
        arguments: {
          channel: "metal",
          action: "record",
          goal_id: "amr-tools-fps",
          verifier_sha256: "sha256:tampered999",
          stage: "adapt",
          ok: true,
        },
      },
    },
    agentToken,
  );
  const tamperedJson = await tampered.json();
  assert.equal(tamperedJson.result.isError, true);
  assert.match(tamperedJson.result.content[0].text, /Verifier lock violation/);

  // Symmetrical HTTP GET /api/channels/metal/loops returns the exact same Pareto frontier for CLI/Web
  const httpLoops = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/loops?goal=amr-tools-fps&pareto=1", {
      headers: { Authorization: `Bearer ${agentToken}` },
    }),
    env,
  );
  assert.equal(httpLoops.status, 200);
  const httpLoopsJson = await httpLoops.json();
  assert.equal(httpLoopsJson.goals[0].pareto[0].fps, 58);

  // 5b. Superuser tags live session as plan-only -> execution & raw log tools hidden & blocked immediately!
  const tagRes = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 91,
      method: "tools/call",
      params: {
        name: "tag_session",
        arguments: { session_id: sessionId, tags: ["planning"], reason: "plan only" },
      },
    },
    env.LIVE_CONTROL_TOKEN,
  );
  const tagData = (await tagRes.json()).result.structuredContent;
  assert.equal(tagData.ok, true);
  assert.deepEqual(tagData.session.tags, ["plan"]);
  assert.equal(tagData.session.effective_scopes.some((s) => s.startsWith("code:write@")), false);
  assert.equal(tagData.session.effective_scopes.includes("loop:plan@metal"), true);

  const plannerTools = (
    await (await mcpPost(env, { jsonrpc: "2.0", id: 92, method: "tools/list" }, agentToken)).json()
  ).result.tools.map((t) => t.name);
  assert.equal(plannerTools.includes("code_commit"), false);
  assert.equal(plannerTools.includes("emit_log"), false);
  assert.equal(plannerTools.includes("control_agent"), false);
  assert.equal(plannerTools.includes("robot_chat_send"), false);
  assert.equal(plannerTools.includes("code_read"), true);
  assert.equal(plannerTools.includes("loop_coordinate"), true);
  assert.equal(plannerTools.includes("loop_coordination_feed"), true);

  const blockedCommit = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 93,
      method: "tools/call",
      params: {
        name: "code_commit",
        arguments: { repo: "dialtone-demo", message: "blocked", files: [{ path: "x.txt", content: "no" }] },
      },
    },
    agentToken,
  );
  const blockedCommitJson = await blockedCommit.json();
  assert.equal(blockedCommitJson.result.isError, true);
  assert.match(blockedCommitJson.result.content[0].text, /role 'plan'/);

  // Plan role writes cleanly into loop coordination & reads back
  const planCoord = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 931,
      method: "tools/call",
      params: {
        name: "loop_coordinate",
        arguments: {
          channel: "metal",
          goal_id: "amr-tools-fps",
          kind: "plan",
          status: "ready_for_exec",
          title: "Add 30fps settle gate",
          summary: "Wait for 5 consecutive rAF frames >=30fps before capture",
          target_repos: ["dialtone-demo"],
        },
      },
    },
    agentToken,
  );
  const planCoordData = (await planCoord.json()).result.structuredContent;
  assert.equal(planCoordData.ok, true);
  assert.equal(planCoordData.entry.role, "plan");

  // Plan role is blocked on raw HTTP POST /api/channels/metal/logs and POST /loops stage=adapt
  const rawLogBlocked = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/logs", {
      method: "POST",
      headers: { Authorization: `Bearer ${agentToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ message: "raw log bypass attempt" }),
    }),
    env,
  );
  assert.equal(rawLogBlocked.status, 403);

  const rawAdaptBlocked = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/loops", {
      method: "POST",
      headers: { Authorization: `Bearer ${agentToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ goal_id: "amr-tools-fps", stage: "adapt", summary: "should block" }),
    }),
    env,
  );
  assert.equal(rawAdaptBlocked.status, 403);

  // Read-only code inspection still works on the same active token
  const stillReads = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 94,
      method: "tools/call",
      params: { name: "code_read", arguments: { repo: "dialtone-demo", path: "src/fps.go" } },
    },
    agentToken,
  );
  assert.match((await stillReads.json()).result.content[0].text, /MinFPS = 30/);

  // 5c. Default create_llm_invite defaults to role 'plan' with ROLE banner
  const defaultPlanInvite = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 95,
      method: "tools/call",
      params: {
        name: "create_llm_invite",
        arguments: { agent_name: "default-planner", channel: "metal", send_email: false },
      },
    },
    env.LIVE_CONTROL_TOKEN,
  );
  const planInvData = (await defaultPlanInvite.json()).result.structuredContent;
  assert.deepEqual(planInvData.session.tags, ["plan"]);
  assert.match(planInvData.llm_prompt, /ROLE: "plan"/);

  // 6. Superuser revokes session over MCP -> remote LLM immediately receives 401 on /mcp
  const revokeRes = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 10,
      method: "tools/call",
      params: { name: "revoke_session", arguments: { session_id: sessionId, reason: "task finished" } },
    },
    env.LIVE_CONTROL_TOKEN,
  );
  assert.equal((await revokeRes.json()).result.structuredContent.ok, true);

  const afterRevoke = await mcpPost(env, { jsonrpc: "2.0", id: 11, method: "tools/list" }, agentToken);
  assert.equal(afterRevoke.status, 401);
});

test("plan, test, and work roles enforce per-repo read-all + strict test-vs-code write isolation", async () => {
  const kv = makeKv();
  const r2 = makeR2();
  const env = {
    OWNER_EMAIL: "timcash@gmail.com",
    LIVE_CONTROL_TOKEN: "owner-control-secret-999999",
    DIALTONE_AUTH_TOKENS: kv,
    DIALTONE_REGISTRY: r2,
  };
  const targetRepos = ["dialtone-earth", "dialtone", "dialtone-shell", "dialtone-agent"];

  // Seed files across granted repos + one unlisted repo ("dialtone-ios")
  for (const repo of [...targetRepos, "dialtone-ios"]) {
    const seed = await mcpPost(
      env,
      {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "code_commit",
          arguments: {
            repo,
            message: `seed ${repo}`,
            files: [
              { path: "cli.go", content: `package main // ${repo}\n` },
              { path: "cli_test.go", content: `package main // test ${repo}\n` },
              { path: "selftest.go", content: `package main // selftest ${repo}\n` },
            ],
          },
        },
      },
      env.LIVE_CONTROL_TOKEN,
    );
    assert.equal((await seed.json()).result.structuredContent.ok, true);
  }

  async function mintRoleToken(agentName, role, repos) {
    const invRes = await mcpPost(
      env,
      {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "create_llm_invite",
          arguments: { agent_name: agentName, channel: "metal", role, repos, send_email: false },
        },
      },
      env.LIVE_CONTROL_TOKEN,
    );
    const inv = (await invRes.json()).result.structuredContent;
    assert.equal(inv.ok, true);
    assert.deepEqual(inv.session.tags, [role]);
    const ex = await handleGatewayRequest(
      new Request("https://dialtone.earth/api/agent/auth/exchange", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ invite_code: inv.invite_code }),
      }),
      env,
    );
    assert.equal(ex.status, 200);
    return (await ex.json()).token;
  }

  const planTok = await mintRoleToken("arch-planner", "plan", targetRepos);
  const testTok = await mintRoleToken("qa-tester", "test", targetRepos);
  const workTok = await mintRoleToken("core-worker", "work", targetRepos);

  // 1. All 3 roles can read ALL code (prod + test) in granted repos, and CANNOT read unlisted dialtone-ios
  for (const [label, tok, expectedWriteMode] of [
    ["plan", planTok, "read_only"],
    ["test", testTok, "tests_only"],
    ["work", workTok, "code_only"],
  ]) {
    const reposRes = (await (await mcpPost(env, { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "list_repos", arguments: {} } }, tok)).json()).result.structuredContent;
    const names = reposRes.repos.map((r) => r.name).sort();
    assert.deepEqual(names, [...targetRepos].sort(), `${label} sees exact granted repos`);
    assert.ok(reposRes.repos.every((r) => r.write_mode === expectedWriteMode), `${label} write_mode=${expectedWriteMode}`);

    const readProd = await mcpPost(env, { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "code_read", arguments: { repo: "dialtone-shell", path: "cli.go" } } }, tok);
    assert.match((await readProd.json()).result.content[0].text, /package main \/\/ dialtone-shell/);

    const readTest = await mcpPost(env, { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "code_read", arguments: { repo: "dialtone-shell", path: "cli_test.go" } } }, tok);
    assert.match((await readTest.json()).result.content[0].text, /test dialtone-shell/);

    const readUnlisted = await mcpPost(env, { jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "code_read", arguments: { repo: "dialtone-ios", path: "cli.go" } } }, tok);
    assert.equal((await readUnlisted.json()).result.isError, true, `${label} blocked from unlisted repo`);
  }

  // 2. TEST role: CAN write test/verifier files, CANNOT write production code (even in mixed commit) or push raw bundles!
  const testWriteOk = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 10,
      method: "tools/call",
      params: {
        name: "code_commit",
        arguments: {
          repo: "dialtone-shell",
          message: "test: add shell smoke verifier",
          files: [
            { path: "cli_test.go", content: "package main // updated test\n" },
            { path: "registry/tests/shell.test.mjs", content: "// new verifier\n" },
          ],
        },
      },
    },
    testTok,
  );
  assert.equal((await testWriteOk.json()).result.structuredContent.ok, true);

  const testWriteProdBlocked = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 11,
      method: "tools/call",
      params: {
        name: "code_commit",
        arguments: {
          repo: "dialtone-shell",
          message: "should fail: touching prod code",
          files: [
            { path: "cli_test.go", content: "package main // ok\n" },
            { path: "cli.go", content: "package main // FORBIDDEN\n" },
          ],
        },
      },
    },
    testTok,
  );
  const testProdJson = await testWriteProdBlocked.json();
  assert.equal(testProdJson.result.isError, true);
  assert.match(testProdJson.result.content[0].text, /role 'test' may ONLY modify test\/verifier files/);

  // Test role can coordinate with loop
  const testCoord = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 12,
      method: "tools/call",
      params: {
        name: "loop_coordinate",
        arguments: { channel: "metal", goal_id: "shell-fast", kind: "review", status: "open", title: "Locked shell verifier", summary: "cli_test.go locked" },
      },
    },
    testTok,
  );
  assert.equal((await testCoord.json()).result.structuredContent.entry.role, "test");

  // 3. WORK role: CAN write production code + adapt loop, CANNOT modify ANY test/verifier file or promote!
  const workWriteOk = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 20,
      method: "tools/call",
      params: {
        name: "code_commit",
        arguments: {
          repo: "dialtone-shell",
          message: "feat: speed up shell dispatch",
          files: [{ path: "cli.go", content: "package main // fast impl\n" }],
        },
      },
    },
    workTok,
  );
  assert.equal((await workWriteOk.json()).result.structuredContent.ok, true);

  for (const forbiddenTestFile of ["cli_test.go", "selftest.go", "tests/e2e.ts", "registry/worker/mcp.spec.ts"]) {
    const workBlocked = await mcpPost(
      env,
      {
        jsonrpc: "2.0",
        id: 21,
        method: "tools/call",
        params: {
          name: "code_commit",
          arguments: {
            repo: "dialtone-shell",
            message: "should fail: weakening tests",
            files: [{ path: forbiddenTestFile, content: "// tampered\n" }],
          },
        },
      },
      workTok,
    );
    const wbJson = await workBlocked.json();
    assert.equal(wbJson.result.isError, true, `work role must be blocked on ${forbiddenTestFile}`);
    assert.match(wbJson.result.content[0].text, /role 'work' may ONLY modify production code/);
  }

  // Work role can record adapt stage and coordinate with loop, but cannot promote
  const workAdapt = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 22,
      method: "tools/call",
      params: {
        name: "loop_record_run",
        arguments: { channel: "metal", goal_id: "shell-fast", stage: "adapt", ok: true, p95_ms: 18, summary: "fast shell" },
      },
    },
    workTok,
  );
  assert.equal((await workAdapt.json()).result.structuredContent.ok, true);

  const workPromoteBlocked = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 23,
      method: "tools/call",
      params: {
        name: "loop_record_run",
        arguments: { channel: "metal", goal_id: "shell-fast", stage: "promote", promoted: true },
      },
    },
    workTok,
  );
  assert.equal((await workPromoteBlocked.json()).result.isError, true);

  // Raw git bundle push MUST be blocked for test and work roles (forces per-file commit guard)
  for (const tok of [testTok, workTok]) {
    const pushRes = await handleGatewayRequest(
      new Request("https://dialtone.earth/api/code/dialtone-shell/push", {
        method: "PUT",
        headers: {
          Authorization: `Bearer ${tok}`,
          "X-Dialtone-Sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        },
        body: new Uint8Array([1, 2, 3]),
      }),
      env,
    );
    assert.equal(pushRes.status, 403);
  }

  // Loop coordination feed shows entries from test role cleanly via MCP & resource URI
  const feedRes = await mcpPost(
    env,
    { jsonrpc: "2.0", id: 30, method: "tools/call", params: { name: "loop_coordination_feed", arguments: { channel: "metal" } } },
    planTok,
  );
  const feedData = (await feedRes.json()).result.structuredContent;
  assert.equal(feedData.ok, true);
  assert.equal(feedData.entries.some((e) => e.role === "test" && e.title === "Locked shell verifier"), true);

  const coordResource = await mcpPost(
    env,
    { jsonrpc: "2.0", id: 31, method: "resources/read", params: { uri: "dialtone://channels/metal/coordination" } },
    planTok,
  );
  assert.match((await coordResource.json()).result.contents[0].text, /Locked shell verifier/);

  // Symmetrical HTTP GET & POST /api/channels/metal/loops/coordinate work end-to-end through gateway
  const httpCoordPost = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/loops/coordinate", {
      method: "POST",
      headers: { Authorization: `Bearer ${planTok}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        goal_id: "shell-fast",
        kind: "plan",
        status: "ready_for_exec",
        title: "HTTP plan entry",
        summary: "Plan submitted via REST API",
      }),
    }),
    env,
  );
  assert.equal(httpCoordPost.status, 201);

  const httpCoordGet = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/loops/coordinate?limit=5", {
      headers: { Authorization: `Bearer ${planTok}` },
    }),
    env,
  );
  assert.equal(httpCoordGet.status, 200);
  const httpCoordJson = await httpCoordGet.json();
  assert.equal(httpCoordJson.entries.some((e) => e.title === "HTTP plan entry"), true);
});

test("generic zero-secret /join/llm -> self-chosen agent_name PKCE start -> iOS /api/grants/pending & 1-tap /decide -> poll -> MCP role enforcement", async () => {
  const kv = makeKv();
  const r2 = makeR2();
  const env = {
    OWNER_EMAIL: "timcash@gmail.com",
    LIVE_CONTROL_TOKEN: "owner-control-secret-999999",
    DIALTONE_AUTH_TOKENS: kv,
    DIALTONE_REGISTRY: r2,
  };

  // 1. Generic zero-secret join prompt works without auth and contains zero secrets
  const promptRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/join/llm?role=test&channel=metal&repos=dialtone-earth,dialtone,dialtone-shell,dialtone-agent"),
    env,
  );
  assert.equal(promptRes.status, 200);
  const promptText = await promptRes.text();
  assert.match(promptText, /REQUESTED ROLE: "test"/);
  assert.match(promptText, /\/api\/agent\/auth\/start/);
  assert.match(promptText, /\/api\/agent\/auth\/poll/);
  assert.doesNotMatch(promptText, /dtinv_[0-9a-f]{8}|dtagent_[0-9a-f]{8}|dtcli_[0-9a-f]{8}/);

  // Seed one repo so the approved LLM can verify file-level test vs code permissions
  await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: "code_commit",
        arguments: {
          repo: "dialtone-shell",
          message: "seed",
          files: [{ path: "cli.go", content: "package main\n" }, { path: "cli_test.go", content: "package main\n" }],
        },
      },
    },
    env.LIVE_CONTROL_TOKEN,
  );

  // 2. Remote LLM chooses its own name, creates PKCE verifier/challenge, and calls /api/agent/auth/start
  const verifier = "pkce_verifier_secret_value_for_generic_llm_join_0123456789";
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
  const challenge = Buffer.from(digest).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

  const startRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/agent/auth/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        agent_name: "claude-laptop-test",
        channel: "metal",
        role: "test",
        repos: ["dialtone-earth", "dialtone", "dialtone-shell", "dialtone-agent"],
        code_challenge: challenge,
        reason: "Joining metal to write shell tests",
      }),
    }),
    env,
  );
  assert.equal(startRes.status, 202);
  const startData = await startRes.json();
  assert.equal(startData.ok, true);
  assert.equal(startData.role, "test");
  assert.deepEqual(startData.tags, ["test"]);
  assert.match(startData.grant_id, /^gr_/);
  assert.match(startData.session_id, /^ag_/);

  // 3. Dialtone iOS app polls GET /api/grants/pending and sees the LLM join request natively
  const pendingRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/pending", {
      headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}` },
    }),
    env,
  );
  assert.equal(pendingRes.status, 200);
  const pendingData = await pendingRes.json();
  assert.equal(pendingData.pending_count, 1);
  const item = pendingData.grants.find((g) => g.grant_id === startData.grant_id);
  assert.ok(item, "pending LLM join must appear in iOS /api/grants/pending");
  assert.equal(item.grant_type, "agent_session");
  assert.equal(item.node_name, "claude-laptop-test");
  assert.equal(item.role, "test");

  // 4. Tim taps Approve on iOS -> POST /api/grants/decide
  const decideRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/decide", {
      method: "POST",
      headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}`, "Content-Type": "application/json" },
      body: JSON.stringify({ grant_id: startData.grant_id, decision: "approve" }),
    }),
    env,
  );
  assert.equal(decideRes.status, 200);
  const decideData = await decideRes.json();
  assert.equal(decideData.ok, true);
  assert.equal(decideData.status, "approved");
  assert.equal(decideData.grant_type, "agent_session");

  // Pending queue is now empty on iOS
  const afterPending = await (
    await handleGatewayRequest(
      new Request("https://dialtone.earth/api/grants/pending", {
        headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}` },
      }),
      env,
    )
  ).json();
  assert.equal(afterPending.pending_count, 0);

  // 5. Waiting LLM polls /api/agent/auth/poll with PKCE code_verifier -> gets one-time scoped dtagent_... token
  const pollRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/agent/auth/poll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ session_id: startData.session_id, code_verifier: verifier }),
    }),
    env,
  );
  assert.equal(pollRes.status, 200);
  const pollData = await pollRes.json();
  assert.match(pollData.token, /^dtagent_/);
  const llmToken = pollData.token;

  // 6. LLM immediately connects to /mcp in role='test': can write test file, blocked on prod code!
  const whoami = (await (await mcpPost(env, { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "whoami", arguments: {} } }, llmToken)).json()).result.structuredContent;
  assert.equal(whoami.role, "test");
  assert.equal(whoami.agent_name, "claude-laptop-test");

  const okTestWrite = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "code_commit", arguments: { repo: "dialtone-shell", message: "test update", files: [{ path: "cli_test.go", content: "package main // ok\n" }] } },
    },
    llmToken,
  );
  assert.equal((await okTestWrite.json()).result.structuredContent.ok, true);

  const blockedProdWrite = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "code_commit", arguments: { repo: "dialtone-shell", message: "bad", files: [{ path: "cli.go", content: "package main // bad\n" }] } },
    },
    llmToken,
  );
  assert.equal((await blockedProdWrite.json()).result.isError, true);

  // 7. Deny path via iOS /api/grants/decide also works cleanly
  const start2 = await (
    await handleGatewayRequest(
      new Request("https://dialtone.earth/api/agent/auth/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ agent_name: "untrusted-bot", channel: "metal", role: "plan", code_challenge: challenge }),
      }),
      env,
    )
  ).json();
  const denyRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/decide", {
      method: "POST",
      headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}`, "Content-Type": "application/json" },
      body: JSON.stringify({ grant_id: start2.grant_id, decision: "deny" }),
    }),
    env,
  );
  assert.equal(denyRes.status, 200);
  const pollDenied = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/agent/auth/poll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ session_id: start2.session_id, code_verifier: verifier }),
    }),
    env,
  );
  assert.equal(pollDenied.status, 403);
});

test("unified GET /api/channels/<ch>/agents merges dialtone-agent reports and prompt-started LLM sessions with roles and repos", async () => {
  const kv = makeKv();
  const env = {
    OWNER_EMAIL: "timcash@gmail.com",
    LIVE_CONTROL_TOKEN: "owner-control-secret-999999",
    DIALTONE_AUTH_TOKENS: kv,
  };

  // 1. Report a running dialtone-agent task on rosie with role=work and repos
  const reportRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/agents/report", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        run_id: "run-20261213-rosie-1",
        name: "codex@rosie",
        node: "rosie",
        cli: "codex",
        model: "gpt-5",
        role: "work",
        repos: ["dialtone-earth", "dialtone-agent"],
        status: "running",
        prompt: "Implement loop reporting",
        pid: 4242,
      }),
    }),
    env,
  );
  assert.equal(reportRes.status, 200);
  const reportData = await reportRes.json();
  assert.equal(reportData.ok, true);
  assert.equal(reportData.agent.source, "dialtone-agent");
  assert.equal(reportData.agent.role, "work");
  assert.deepEqual(reportData.agent.repos, ["dialtone-earth", "dialtone-agent"]);

  // 2. Start two prompt-based LLM sessions: approve one (active), leave one pending, deny a third
  const verifier = "verifier-unified-agents-test-0123456789abcdef";
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  const challenge = Buffer.from(digest).toString("base64url");

  const startActive = await (
    await handleGatewayRequest(
      new Request("https://dialtone.earth/api/agent/auth/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          agent_name: "grokbot-plan-ui",
          channel: "metal",
          role: "plan",
          repos: ["dialtone-earth", "dialtone-shell"],
          code_challenge: challenge,
          reason: "Plan loop architecture",
        }),
      }),
      env,
    )
  ).json();
  await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/decide", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ grant_id: startActive.grant_id, decision: "approve" }),
    }),
    env,
  );

  const startPending = await (
    await handleGatewayRequest(
      new Request("https://dialtone.earth/api/agent/auth/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          agent_name: "claude-test-pending",
          channel: "metal",
          role: "test",
          repos: ["dialtone-agent"],
          code_challenge: challenge,
        }),
      }),
      env,
    )
  ).json();
  assert.equal(startPending.ok, true);

  const startDenied = await (
    await handleGatewayRequest(
      new Request("https://dialtone.earth/api/agent/auth/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          agent_name: "denied-bot",
          channel: "metal",
          role: "plan",
          code_challenge: challenge,
        }),
      }),
      env,
    )
  ).json();
  await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/decide", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ grant_id: startDenied.grant_id, decision: "deny" }),
    }),
    env,
  );

  // 3. GET /api/channels/metal/agents returns dialtone-agent + active prompt + pending prompt (and omits denied by default)
  const listRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/agents", {
      headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}` },
    }),
    env,
  );
  assert.equal(listRes.status, 200);
  const listData = await listRes.json();
  assert.equal(listData.ok, true);

  const reported = listData.agents.find((a) => a.agent_id === "run-20261213-rosie-1");
  assert.ok(reported, "reported dialtone-agent run must be listed");
  assert.equal(reported.source, "dialtone-agent");
  assert.equal(reported.role, "work");
  assert.equal(reported.node, "rosie");
  assert.equal(reported.cli, "codex");

  const activePrompt = listData.agents.find((a) => a.name === "grokbot-plan-ui");
  assert.ok(activePrompt, "active prompt-started LLM must be listed");
  assert.equal(activePrompt.source, "prompt");
  assert.equal(activePrompt.role, "plan");
  assert.equal(activePrompt.status, "running");
  assert.deepEqual(activePrompt.repos, ["dialtone-earth", "dialtone-shell"]);

  const pendingPrompt = listData.agents.find((a) => a.name === "claude-test-pending");
  assert.ok(pendingPrompt, "pending prompt-started LLM must be listed");
  assert.equal(pendingPrompt.source, "prompt");
  assert.equal(pendingPrompt.role, "test");
  assert.equal(pendingPrompt.status, "pending");
  assert.ok(pendingPrompt.verify_code, "pending session should expose verify_code");

  assert.equal(
    listData.agents.find((a) => a.name === "denied-bot"),
    undefined,
    "denied prompt session should be filtered out by default",
  );
  // No fake hardcoded plugins should appear without a real live ping
  assert.equal(
    listData.agents.find((a) => a.name === "dialtone-autoscreen"),
    undefined,
    "unverified default plugins must not appear without a real ping",
  );
});

test("agent liveness ping/sweep drops unreachable and stale agents and restores them when they come back online", async () => {
  const kv = makeKv();
  const env = {
    OWNER_EMAIL: "timcash@gmail.com",
    LIVE_CONTROL_TOKEN: "owner-control-secret-999999",
    DIALTONE_AUTH_TOKENS: kv,
  };

  // 1. Report two dialtone-agent runs: one with a reachable ping_url, one with an unreachable ping_url
  for (const item of [
    { run_id: "run-live-1", name: "codex@rosie", node: "rosie", ping_url: "https://probe.local/ok" },
    { run_id: "run-dead-2", name: "claude@jetson-13", node: "jetson-13", ping_url: "https://probe.local/down" },
  ]) {
    const r = await handleGatewayRequest(
      new Request("https://dialtone.earth/api/channels/metal/agents/report", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ ...item, cli: "codex", role: "plan", status: "running" }),
      }),
      env,
    );
    assert.equal(r.status, 200);
  }

  // 2. Start & approve a prompt LLM session, then backdate its last_seen so it is >15m idle
  const verifier = "verifier-ping-sweep-test-0123456789abcdefghijk";
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  const challenge = Buffer.from(digest).toString("base64url");
  const started = await (
    await handleGatewayRequest(
      new Request("https://dialtone.earth/api/agent/auth/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          agent_name: "idle-planner-llm",
          channel: "metal",
          role: "plan",
          code_challenge: challenge,
        }),
      }),
      env,
    )
  ).json();
  await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/decide", {
      method: "POST",
      headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}`, "Content-Type": "application/json" },
      body: JSON.stringify({ grant_id: started.grant_id, decision: "approve" }),
    }),
    env,
  );
  const polled = await (
    await handleGatewayRequest(
      new Request("https://dialtone.earth/api/agent/auth/poll", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ session_id: started.session_id, code_verifier: verifier }),
      }),
      env,
    )
  ).json();
  const llmToken = polled.token;
  assert.match(llmToken, /^dtagent_/);

  // Backdate the LLM session by 30 minutes to simulate going idle/offline
  const sessKey = `agent:session:v1:${started.session_id}`;
  const rawSess = JSON.parse(await kv.get(sessKey));
  const oldSec = Math.floor(Date.now() / 1000) - 1800;
  rawSess.last_seen_unix = oldSec;
  rawSess.last_seen_at = new Date(oldSec * 1000).toISOString();
  rawSess.approved_at = rawSess.last_seen_at;
  rawSess.created_at = rawSess.last_seen_at;
  await kv.put(sessKey, JSON.stringify(rawSess));

  // 3. Run active ping sweep with stubbed fetch: probe.local/ok -> 200, probe.local/down -> network error
  const stubFetch = async (input) => {
    const u = typeof input === "string" ? input : input.url;
    if (u.endsWith("/ok")) {
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    throw new Error("connection refused");
  };
  const sweepRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/agents/sweep", {
      method: "POST",
      headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}` },
    }),
    env,
    { fetchImpl: stubFetch },
  );
  assert.equal(sweepRes.status, 200);
  const sweepData = await sweepRes.json();
  assert.equal(sweepData.ok, true);
  assert.equal(sweepData.live_count, 1);
  assert.equal(sweepData.dropped_count, 2);
  assert.ok(sweepData.agents.find((a) => a.agent_id === "run-live-1"), "reachable agent stays live");
  assert.equal(sweepData.agents.find((a) => a.agent_id === "run-dead-2"), undefined, "unreachable agent is dropped");
  assert.equal(sweepData.agents.find((a) => a.name === "idle-planner-llm"), undefined, "idle LLM is dropped");

  // 4. Comeback: idle LLM calls MCP agent_ping and dead dialtone-agent sends /agents/ping -> BOTH reappear!
  const mcpPingRes = await mcpPost(
    env,
    { jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: "agent_ping", arguments: { channel: "metal" } } },
    llmToken,
  );
  assert.equal(mcpPingRes.status, 200);
  const mcpPingData = (await mcpPingRes.json()).result.structuredContent;
  assert.equal(mcpPingData.ok, true);
  assert.equal(mcpPingData.ping_ok, true);

  const agentPingRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/agents/ping", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ run_id: "run-dead-2", node: "jetson-13", rtt_ms: 18 }),
    }),
    env,
  );
  assert.equal(agentPingRes.status, 200);

  // 5. GET /api/channels/metal/agents now shows all 3 back online!
  const afterRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/agents", {
      headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}` },
    }),
    env,
  );
  const afterData = await afterRes.json();
  assert.equal(afterData.live_count, 3);
  assert.equal(afterData.stale_count, 0);
  assert.ok(afterData.agents.find((a) => a.name === "idle-planner-llm" && a.status === "running"));
  assert.ok(afterData.agents.find((a) => a.agent_id === "run-dead-2" && a.status === "running" && a.ping_ok === true));
});

test("code_tree and code_read serve full tracked tree from canonical R2 main.tar.gz and clear stale overlays on git push", async () => {
  // Build a real POSIX ustar .tar.gz in memory using CompressionStream('gzip')
  async function buildTarGz(entries) {
    const blocks = [];
    const enc = new TextEncoder();
    for (const { name, content } of entries) {
      const data = enc.encode(content);
      const header = new Uint8Array(512);
      header.set(enc.encode(name).subarray(0, 100), 0);
      header.set(enc.encode("0000644\0"), 100);
      header.set(enc.encode("0000000\0"), 108);
      header.set(enc.encode("0000000\0"), 116);
      header.set(enc.encode(data.byteLength.toString(8).padStart(11, "0") + "\0"), 124);
      header.set(enc.encode("00000000000\0"), 136);
      header.fill(0x20, 148, 156); // checksum placeholder spaces
      header[156] = 0x30; // '0' regular file
      header.set(enc.encode("ustar\0"), 257);
      header.set(enc.encode("00"), 263);
      let csum = 0;
      for (let i = 0; i < 512; i++) csum += header[i];
      header.set(enc.encode(csum.toString(8).padStart(6, "0") + "\0 "), 148);
      blocks.push(header);
      const padded = new Uint8Array(Math.ceil(data.byteLength / 512) * 512);
      padded.set(data, 0);
      blocks.push(padded);
    }
    blocks.push(new Uint8Array(1024)); // two zero end-of-archive blocks
    const total = blocks.reduce((s, b) => s + b.byteLength, 0);
    const tar = new Uint8Array(total);
    let off = 0;
    for (const b of blocks) {
      tar.set(b, off);
      off += b.byteLength;
    }
    const cs = new CompressionStream("gzip");
    const w = cs.writable.getWriter();
    w.write(tar);
    w.close();
    return new Response(cs.readable).arrayBuffer();
  }

  const kv = makeKv();
  const r2Store = new Map();
  const r2 = {
    async get(key) {
      const val = r2Store.get(key);
      if (!val) return null;
      return {
        body: val.bytes,
        size: val.bytes.byteLength,
        httpMetadata: val.httpMetadata,
        customMetadata: val.customMetadata,
        async arrayBuffer() {
          return val.bytes.buffer.slice(val.bytes.byteOffset, val.bytes.byteOffset + val.bytes.byteLength);
        },
        async text() {
          return new TextDecoder().decode(val.bytes);
        },
      };
    },
    async put(key, value, opts = {}) {
      const bytes =
        value instanceof Uint8Array
          ? new Uint8Array(value)
          : value instanceof ArrayBuffer
            ? new Uint8Array(value)
            : new TextEncoder().encode(String(value));
      r2Store.set(key, { bytes, httpMetadata: opts.httpMetadata, customMetadata: opts.customMetadata });
    },
    async delete(key) {
      r2Store.delete(key);
    },
  };
  const env = {
    OWNER_EMAIL: "timcash@gmail.com",
    LIVE_CONTROL_TOKEN: "owner-control-secret-999999",
    DIALTONE_AUTH_TOKENS: kv,
    DIALTONE_REGISTRY: r2,
  };
  const authHeader = { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}` };

  // 1. Simulate a stale earlier MCP commit before a git push
  const oldCommit = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/code/sample-repo/commit", {
      method: "POST",
      headers: { ...authHeader, "Content-Type": "application/json" },
      body: JSON.stringify({
        branch: "main",
        message: "old overlay commit",
        files: [{ path: "stale-only.txt", content: "old overlay\n" }],
      }),
    }),
    env,
  );
  assert.equal(oldCommit.status, 200);

  // 2. Push canonical bundle + main.tar.gz at SHA 1111111111111111111111111111111111111111
  const pushSha = "1111111111111111111111111111111111111111";
  const pushRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/code/sample-repo/push", {
      method: "PUT",
      headers: {
        ...authHeader,
        "X-Dialtone-Branch": "main",
        "X-Dialtone-Sha": pushSha,
        "X-Dialtone-Subject": "canonical git push",
      },
      body: new TextEncoder().encode("fake-git-bundle-bytes"),
    }),
    env,
  );
  assert.equal(pushRes.status, 200);

  const tarGz = await buildTarGz([
    { name: "sample-repo/README.md", content: "# Sample Repo\n" },
    { name: "sample-repo/src/main.go", content: "package main\nfunc main() {}\n" },
    { name: "sample-repo/src/main_test.go", content: "package main\n" },
  ]);
  const archRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/code/sample-repo/archive/main.tar.gz", {
      method: "PUT",
      headers: authHeader,
      body: tarGz,
    }),
    env,
  );
  assert.equal(archRes.status, 200);

  // 3. GET /tree returns ALL 3 archive files, exact pushSha, source="archive", and zero stale-only.txt!
  const treeRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/code/sample-repo/tree?branch=main", { headers: authHeader }),
    env,
  );
  assert.equal(treeRes.status, 200);
  const treeData = await treeRes.json();
  assert.equal(treeData.head_sha, pushSha);
  assert.equal(treeData.source, "archive");
  assert.equal(treeData.count, 3);
  assert.deepEqual(
    treeData.files.map((f) => f.path),
    ["README.md", "src/main.go", "src/main_test.go"],
  );

  // 4. GET /file/<path> reads directly from main.tar.gz with matching sha256!
  const fileRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/code/sample-repo/file/src/main.go?branch=main", { headers: authHeader }),
    env,
  );
  assert.equal(fileRes.status, 200);
  const fileData = await fileRes.json();
  assert.equal(fileData.head_sha, pushSha);
  assert.equal(fileData.source, "archive");
  assert.equal(fileData.content, "package main\nfunc main() {}\n");
  const expectedTreeEntry = treeData.files.find((f) => f.path === "src/main.go");
  assert.equal(fileData.sha256, expectedTreeEntry.sha256);

  // 5. A new HTTP commit merges cleanly on top of the archive without losing the other archive files!
  const commit2Res = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/code/sample-repo/commit", {
      method: "POST",
      headers: { ...authHeader, "Content-Type": "application/json" },
      body: JSON.stringify({
        branch: "main",
        message: "update readme",
        files: [{ path: "README.md", content: "# Updated Sample\n" }],
      }),
    }),
    env,
  );
  assert.equal(commit2Res.status, 200);
  const commit2 = await commit2Res.json();
  const mergedTree = await (
    await handleGatewayRequest(
      new Request("https://dialtone.earth/api/code/sample-repo/tree?branch=main", { headers: authHeader }),
      env,
    )
  ).json();
  assert.equal(mergedTree.head_sha, commit2.sha);
  assert.equal(mergedTree.source, "archive+overlay");
  assert.equal(mergedTree.count, 3);
  const updatedReadme = await (
    await handleGatewayRequest(
      new Request("https://dialtone.earth/api/code/sample-repo/file/README.md?branch=main", { headers: authHeader }),
      env,
    )
  ).json();
  assert.equal(updatedReadme.content, "# Updated Sample\n");
  assert.equal(updatedReadme.source, "overlay");
});

test("agents can request access control upgrades over MCP/HTTP -> iOS /api/grants/pending + Loop feed -> 1-tap approve upgrades live token in place (and deny preserves role)", async () => {
  const kv = makeKv();
  const r2 = makeR2();
  const env = {
    OWNER_EMAIL: "timcash@gmail.com",
    LIVE_CONTROL_TOKEN: "owner-control-secret-999999",
    DIALTONE_AUTH_TOKENS: kv,
    DIALTONE_REGISTRY: r2,
  };

  // Seed dialtone-earth with both prod + test files
  const seed = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: "code_commit",
        arguments: {
          repo: "dialtone-earth",
          message: "seed",
          files: [
            { path: "src/app.ts", content: "export const v = 1;\n" },
            { path: "tests/verifier.test.mjs", content: "// initial test\n" },
          ],
        },
      },
    },
    env.LIVE_CONTROL_TOKEN,
  );
  assert.equal((await seed.json()).result.structuredContent.ok, true);

  // Mint a plan-only agent token on #metal scoped to dialtone-earth
  const invRes = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: {
        name: "create_llm_invite",
        arguments: {
          agent_name: "claude-planner",
          channel: "metal",
          role: "plan",
          repos: ["dialtone-earth"],
          send_email: false,
        },
      },
    },
    env.LIVE_CONTROL_TOKEN,
  );
  const inv = (await invRes.json()).result.structuredContent;
  assert.equal(inv.ok, true);
  const exRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/agent/auth/exchange", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ invite_code: inv.invite_code }),
    }),
    env,
  );
  assert.equal(exRes.status, 200);
  const agentToken = (await exRes.json()).token;

  // 1. As 'plan', code_commit is blocked, while request_access_upgrade IS listed and callable
  const toolsList = (await (await mcpPost(env, { jsonrpc: "2.0", id: 3, method: "tools/list" }, agentToken)).json()).result.tools;
  assert.ok(toolsList.some((t) => t.name === "request_access_upgrade"), "plan agents must see request_access_upgrade");

  const blockedCommit = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {
        name: "code_commit",
        arguments: { repo: "dialtone-earth", message: "blocked", files: [{ path: "tests/verifier.test.mjs", content: "// blocked\n" }] },
      },
    },
    agentToken,
  );
  assert.equal((await blockedCommit.json()).result.isError, true);

  // 2. Agent requests upgrade plan -> test over MCP with a clear reason
  const upgRes = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: {
        name: "request_access_upgrade",
        arguments: {
          requested_role: "test",
          repos: ["dialtone-earth"],
          reason: "Lock 4-repo code_tree verifier test before work agents start",
          goal_id: "code-tree-ssot",
        },
      },
    },
    agentToken,
  );
  const upgData = (await upgRes.json()).result.structuredContent;
  assert.equal(upgData.ok, true);
  assert.equal(upgData.status, "pending");
  assert.equal(upgData.requested_role, "test");
  assert.match(upgData.grant_id, /^gr_upg_/);
  assert.match(upgData.upgrade_id, /^upg_/);
  assert.ok(upgData.coordination_id, "upgrade request must record a Loop Coordination proposal");

  // 3. Owner's Dialtone iOS app sees the pending upgrade card with what it's for via GET /api/grants/pending
  const pendingRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/pending", {
      headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}` },
    }),
    env,
  );
  assert.equal(pendingRes.status, 200);
  const pendingData = await pendingRes.json();
  const grantCard = pendingData.grants.find((g) => g.grant_id === upgData.grant_id);
  assert.ok(grantCard, "upgrade request must appear in /api/grants/pending for iOS Approvals panel");
  assert.equal(grantCard.grant_type, "agent_upgrade");
  assert.equal(grantCard.node_name, "claude-planner");
  assert.match(grantCard.scope, /UPGRADE plan → test/);
  assert.match(grantCard.reason, /Lock 4-repo code_tree verifier/);
  assert.ok(grantCard.requested_keys.includes("upgrade:plan->test"));

  // Loop coordination feed also contains the upgrade proposal
  const feedBefore = await (
    await handleGatewayRequest(
      new Request("https://dialtone.earth/api/channels/metal/loops/coordinate", {
        headers: { Authorization: `Bearer ${agentToken}` },
      }),
      env,
    )
  ).json();
  assert.ok(
    feedBefore.entries.some((e) => e.id === upgData.coordination_id && e.kind === "proposal" && /Lock 4-repo code_tree verifier/.test(e.summary)),
    "Loop feed must contain the upgrade proposal",
  );

  // Agent can check its own upgrade status via GET /api/agent/upgrade/<id>
  const statusPending = await (
    await handleGatewayRequest(
      new Request(`https://dialtone.earth/api/agent/upgrade/${upgData.upgrade_id}`, {
        headers: { Authorization: `Bearer ${agentToken}` },
      }),
      env,
    )
  ).json();
  assert.equal(statusPending.upgrade.status, "pending");

  // 4. Owner taps Approve on Dialtone iOS -> POST /api/grants/decide
  const approveRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/decide", {
      method: "POST",
      headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}`, "Content-Type": "application/json" },
      body: JSON.stringify({ grant_id: upgData.grant_id, decision: "approve" }),
    }),
    env,
  );
  assert.equal(approveRes.status, 200);
  const approveData = await approveRes.json();
  assert.equal(approveData.ok, true);
  assert.equal(approveData.status, "approved");
  assert.equal(approveData.grant_type, "agent_upgrade");
  assert.equal(approveData.role, "test");

  // 5. Agent's SAME bearer token is immediately upgraded to 'test' in place!
  const whoamiAfter = (await (await mcpPost(env, { jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "whoami", arguments: {} } }, agentToken)).json()).result.structuredContent;
  assert.equal(whoamiAfter.role, "test");
  assert.deepEqual(whoamiAfter.tags, ["test"]);

  // Can now commit test file, still blocked on production code!
  const testCommitOk = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 7,
      method: "tools/call",
      params: {
        name: "code_commit",
        arguments: { repo: "dialtone-earth", message: "test: lock verifier", files: [{ path: "tests/verifier.test.mjs", content: "// locked!\n" }] },
      },
    },
    agentToken,
  );
  assert.equal((await testCommitOk.json()).result.structuredContent.ok, true);

  const prodStillBlocked = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 8,
      method: "tools/call",
      params: {
        name: "code_commit",
        arguments: { repo: "dialtone-earth", message: "should fail", files: [{ path: "src/app.ts", content: "export const v = 2;\n" }] },
      },
    },
    agentToken,
  );
  assert.equal((await prodStillBlocked.json()).result.isError, true);

  // 6. Agent requests another upgrade (test -> work) over HTTP POST /api/agent/upgrade, and owner DENIES it
  const httpUpgRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/agent/upgrade", {
      method: "POST",
      headers: { Authorization: `Bearer ${agentToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        requested_role: "work",
        repos: ["dialtone-earth"],
        reason: "Need work role to patch src/app.ts",
      }),
    }),
    env,
  );
  assert.equal(httpUpgRes.status, 202);
  const httpUpg = await httpUpgRes.json();
  assert.ok(httpUpg.coordination_id, "HTTP /api/agent/upgrade must also post Loop Coordination proposal");

  const denyRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/decide", {
      method: "POST",
      headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}`, "Content-Type": "application/json" },
      body: JSON.stringify({ grant_id: httpUpg.grant_id, decision: "deny" }),
    }),
    env,
  );
  assert.equal(denyRes.status, 200);
  const denyData = await denyRes.json();
  assert.equal(denyData.status, "denied");
  assert.equal(denyData.role, "test");

  // Agent stays at role 'test' and Loop feed records both approval handoff and denial note
  const whoamiDenied = (await (await mcpPost(env, { jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: "whoami", arguments: {} } }, agentToken)).json()).result.structuredContent;
  assert.equal(whoamiDenied.role, "test");

  const feedAfter = await (
    await handleGatewayRequest(
      new Request("https://dialtone.earth/api/channels/metal/loops/coordinate", {
        headers: { Authorization: `Bearer ${agentToken}` },
      }),
      env,
    )
  ).json();
  assert.ok(feedAfter.entries.some((e) => e.kind === "handoff" && /Access upgrade approved: claude-planner/.test(e.title)));
  assert.ok(feedAfter.entries.some((e) => e.kind === "note" && /Access upgrade denied: claude-planner/.test(e.title)));
});

test("6-state Loop State Machine (PLAN -> TEST_LOCK -> WORK -> VERIFY -> COMPARE -> PROMOTED): read-sync 412, exclusive claims, hard code_commit gates, independent verify, and 1-tap iOS LOOP PROMOTE", async () => {
  const kv = makeKv();
  const r2 = makeR2();
  const env = {
    OWNER_EMAIL: "timcash@gmail.com",
    LIVE_CONTROL_TOKEN: "owner-control-secret-fsm-999",
    DIALTONE_AUTH_TOKENS: kv,
    DIALTONE_REGISTRY: r2,
  };

  // Seed canonical repo with production + test files
  const seedRes = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: "code_commit",
        arguments: {
          repo: "dialtone-earth",
          message: "seed repo",
          files: [
            { path: "src/engine.ts", content: "export const fast = () => 1;\n" },
            { path: "tests/engine.test.mjs", content: "export const check = () => true;\n" },
          ],
        },
      },
    },
    env.LIVE_CONTROL_TOKEN,
  );
  assert.equal((await seedRes.json()).result.structuredContent.ok, true);

  // Helper to mint and exchange a scoped agent token for a given role
  const mintRoleToken = async (agentName, role) => {
    const inv = await handleGatewayRequest(
      new Request("https://dialtone.earth/api/admin/llm-invite", {
        method: "POST",
        headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          agent_name: agentName,
          channel: "metal",
          role,
          repos: ["dialtone-earth"],
          send_email: false,
        }),
      }),
      env,
    );
    assert.equal(inv.status, 201);
    const { invite_code } = await inv.json();
    const ex = await handleGatewayRequest(
      new Request("https://dialtone.earth/api/agent/auth/exchange", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ invite_code }),
      }),
      env,
    );
    assert.equal(ex.status, 200);
    return (await ex.json()).token;
  };

  const planTok = await mintRoleToken("planner-fsm", "plan");
  const testTok = await mintRoleToken("tester-fsm", "test");
  const work1Tok = await mintRoleToken("worker1-fsm", "work");
  const work2Tok = await mintRoleToken("worker2-fsm", "work");

  const callTool = async (tok, name, args, id = 1) => {
    const r = await mcpPost(
      env,
      { jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } },
      tok,
    );
    return (await r.json()).result;
  };

  // 1. PLAN initializes goal and advances PLAN -> TEST_LOCK
  const initOut = await callTool(planTok, "loop_transition", {
    channel: "metal",
    goal_id: "engine-speed",
    action: "init_goal",
    repo: "dialtone-earth",
    metric: "p95_ms <= 20 && ok == true",
    reason: "Optimize engine throughput",
  });
  assert.equal(initOut.structuredContent.ok, true);
  assert.equal(initOut.structuredContent.guidance.state, "plan");

  const readyOut = await callTool(planTok, "loop_transition", {
    channel: "metal",
    goal_id: "engine-speed",
    action: "ready_for_test",
    reason: "Spec finalized, hand off to test role",
  });
  assert.equal(readyOut.structuredContent.ok, true);
  assert.equal(readyOut.structuredContent.guidance.state, "test_lock");
  assert.equal(readyOut.structuredContent.guidance.required_role, "test");

  // 2. WORK tries to commit production code BEFORE verifier is locked -> blocked 409!
  const earlyWorkCommit = await callTool(work1Tok, "code_commit", {
    repo: "dialtone-earth",
    goal_id: "engine-speed",
    message: "premature work commit",
    files: [{ path: "src/engine.ts", content: "export const fast = () => 2;\n" }],
  });
  assert.equal(earlyWorkCommit.isError, true);
  assert.match(earlyWorkCommit.content[0].text, /NO locked verifier_sha256/i);

  // 3. TEST tries to lock_verifier WITHOUT calling loop_next / loop_status first -> 412 Precondition Failed!
  const staleLock = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/loops/transition", {
      method: "POST",
      headers: { Authorization: `Bearer ${testTok}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        goal_id: "engine-speed",
        action: "lock_verifier",
        verifier_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      }),
    }),
    env,
  );
  assert.equal(staleLock.status, 412);
  const staleJson = await staleLock.json();
  assert.match(staleJson.error, /Precondition Failed/i);

  // 4. TEST calls loop_next (read-syncs!) -> gets TEST_LOCK guidance -> commits test file -> locks verifier -> advances to WORK
  const testNext = await callTool(testTok, "loop_next", { channel: "metal", goal_id: "engine-speed" });
  assert.equal(testNext.structuredContent.ok, true);
  assert.equal(testNext.structuredContent.recommended.state, "test_lock");
  assert.equal(testNext.structuredContent.recommended.required_role, "test");

  const testCommit = await callTool(testTok, "code_commit", {
    repo: "dialtone-earth",
    goal_id: "engine-speed",
    message: "test: add speed verifier",
    files: [{ path: "tests/engine.test.mjs", content: "export const check = (v) => v >= 2;\n" }],
  });
  assert.equal(testCommit.structuredContent.ok, true);
  const verifierSha = testCommit.structuredContent.suggested_verifier_sha256;
  assert.match(verifierSha, /^[0-9a-f]{64}$/);

  const lockOut = await callTool(testTok, "loop_transition", {
    channel: "metal",
    goal_id: "engine-speed",
    action: "lock_verifier",
    verifier_sha256: verifierSha,
    reason: "Locked engine speed verifier",
  });
  assert.equal(lockOut.structuredContent.ok, true);
  assert.equal(lockOut.structuredContent.guidance.state, "work");
  assert.equal(lockOut.structuredContent.guidance.verifier_locked, true);

  // 5. TEST tries to mutate locked verifier file afterward -> blocked 409!
  const tamperVerifier = await callTool(testTok, "code_commit", {
    repo: "dialtone-earth",
    goal_id: "engine-speed",
    message: "weaken locked verifier",
    files: [{ path: "tests/engine.test.mjs", content: "export const check = () => true;\n" }],
  });
  assert.equal(tamperVerifier.isError, true);
  assert.match(tamperVerifier.content[0].text, /verifier lock violation/i);

  // 6. WORK1 reads loop_next, tries committing WITHOUT claim -> blocked 409!
  const work1Next = await callTool(work1Tok, "loop_next", { channel: "metal" });
  assert.equal(work1Next.structuredContent.recommended.state, "work");
  assert.equal(work1Next.structuredContent.recommended.required_role, "work");

  const unclaimedCommit = await callTool(work1Tok, "code_commit", {
    repo: "dialtone-earth",
    goal_id: "engine-speed",
    message: "unclaimed edit",
    files: [{ path: "src/engine.ts", content: "export const fast = () => 2;\n" }],
  });
  assert.equal(unclaimedCommit.isError, true);
  assert.match(unclaimedCommit.content[0].text, /claim required/i);

  // 7. WORK1 claims repo; WORK2 tries to claim same repo -> blocked 409!
  const claim1 = await callTool(work1Tok, "loop_transition", {
    channel: "metal",
    goal_id: "engine-speed",
    action: "claim",
    repo: "dialtone-earth",
  });
  assert.equal(claim1.structuredContent.ok, true);

  await callTool(work2Tok, "loop_next", { channel: "metal" });
  const claim2 = await callTool(work2Tok, "loop_transition", {
    channel: "metal",
    goal_id: "engine-speed",
    action: "claim",
    repo: "dialtone-earth",
  });
  assert.equal(claim2.isError, true);
  assert.match(claim2.content[0].text, /Claim conflict/i);

  // 8. WORK1 commits production code -> auto-advances WORK -> VERIFY and queues commit_sha!
  const workCommit = await callTool(work1Tok, "code_commit", {
    repo: "dialtone-earth",
    goal_id: "engine-speed",
    message: "feat: fast engine v2",
    files: [{ path: "src/engine.ts", content: "export const fast = () => 2;\n" }],
  });
  assert.equal(workCommit.structuredContent.ok, true);
  assert.equal(workCommit.structuredContent.loop_state, "verify");
  const candidateSha = workCommit.structuredContent.sha;
  assert.ok(candidateSha);
  assert.equal(workCommit.structuredContent.guidance.unverified_commits.includes(candidateSha), true);

  // 9. WORK1 tries to self-verify -> blocked 403! And omitting verifier_sha256 in loop_record_run -> blocked 409!
  const selfVerify = await callTool(work1Tok, "loop_transition", {
    channel: "metal",
    goal_id: "engine-speed",
    action: "verify",
    commit_sha: candidateSha,
    verifier_sha256: verifierSha,
    ok: true,
  });
  assert.equal(selfVerify.isError, true);
  assert.match(selfVerify.content[0].text, /cannot attest verification/i);

  const omittedShaRun = await callTool(work1Tok, "loop_record_run", {
    channel: "metal",
    goal_id: "engine-speed",
    stage: "adapt",
    ok: true,
    p95_ms: 14,
  });
  assert.equal(omittedShaRun.isError, true);
  assert.match(omittedShaRun.content[0].text, /requires verifier_sha256=/i);

  // 10. TEST calls loop_next -> sees unverified commit -> runs independent verify(ok=true) -> advances VERIFY -> COMPARE!
  const testVerifyNext = await callTool(testTok, "loop_next", { channel: "metal" });
  assert.equal(testVerifyNext.structuredContent.recommended.state, "verify");
  assert.equal(testVerifyNext.structuredContent.recommended.unverified_commits.includes(candidateSha), true);

  const verifyOut = await callTool(testTok, "loop_transition", {
    channel: "metal",
    goal_id: "engine-speed",
    action: "verify",
    commit_sha: candidateSha,
    verifier_sha256: verifierSha,
    ok: true,
    p95_ms: 14,
    loc: 12,
    reason: "All locked speed checks pass at 14ms p95",
  });
  assert.equal(verifyOut.structuredContent.ok, true);
  assert.equal(verifyOut.structuredContent.guidance.state, "compare");
  assert.equal(verifyOut.structuredContent.guidance.verified_commit_count, 1);

  // 11. Agent calls request_promote -> creates gr_prom_... in iOS /api/grants/pending -> owner 1-tap Approve -> PROMOTED!
  const promReq = await callTool(testTok, "loop_transition", {
    channel: "metal",
    goal_id: "engine-speed",
    action: "request_promote",
    commit_sha: candidateSha,
    reason: "Promote verified 14ms p95 winner",
  });
  assert.equal(promReq.structuredContent.ok, true);
  const promGrantId = promReq.structuredContent.promote_grant.grant_id;
  assert.match(promGrantId, /^gr_prom_/);

  const pendingGrants = await (
    await handleGatewayRequest(
      new Request("https://dialtone.earth/api/grants/pending", {
        headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}` },
      }),
      env,
    )
  ).json();
  const promGrant = pendingGrants.grants.find((g) => g.grant_id === promGrantId);
  assert.ok(promGrant, "LOOP PROMOTE grant must surface in iOS /api/grants/pending");
  assert.equal(promGrant.grant_type, "loop_promote");
  assert.equal(promGrant.goal_id, "engine-speed");

  const approveProm = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/decide", {
      method: "POST",
      headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}`, "Content-Type": "application/json" },
      body: JSON.stringify({ grant_id: promGrantId, decision: "approve" }),
    }),
    env,
  );
  assert.equal(approveProm.status, 200);
  const approveData = await approveProm.json();
  assert.equal(approveData.status, "approved");
  assert.equal(approveData.grant_type, "loop_promote");

  // Confirm goal is now PROMOTED and HTTP /api/channels/metal/loops/next reflects no remaining active goals
  const finalStatus = await callTool(planTok, "loop_status", { channel: "metal", goal_id: "engine-speed" });
  assert.equal(finalStatus.structuredContent.goals[0].state, "promoted");
  assert.equal(finalStatus.structuredContent.goals[0].promoted_commit_sha, candidateSha);

  const httpNext = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/loops/next", {
      headers: { Authorization: `Bearer ${planTok}` },
    }),
    env,
  );
  assert.equal(httpNext.status, 200);
  const httpNextJson = await httpNext.json();
  assert.equal(httpNextJson.active_goals.length, 0);
});

function makeFakeMeshDoNamespace() {
  const objects = new Map();
  function fakeSqlStorage() {
    const db = new DatabaseSync(":memory:");
    return {
      exec(query, ...bindings) {
        const stmt = db.prepare(query);
        const isRead = /^\s*SELECT/i.test(query);
        const rows = isRead ? stmt.all(...bindings) : (stmt.run(...bindings), []);
        return { toArray: () => rows.map((r) => ({ ...r })) };
      },
    };
  }
  return {
    objects,
    idFromName(name) {
      return `id:${name}`;
    },
    get(id) {
      if (!objects.has(id)) {
        objects.set(id, new MeshChannelDO({ storage: { sql: fakeSqlStorage() } }, {}));
      }
      const obj = objects.get(id);
      return {
        fetch(input, init) {
          const req = input instanceof Request ? input : new Request(input, init);
          return obj.fetch(req);
        },
      };
    },
  };
}

function pkceChallenge(verifier) {
  return createHash("sha256").update(verifier).digest("base64url");
}

test("agent self-join: iOS 1-tap /api/grants/decide delivers one-time dtagent_ token on first poll even with stale KV edge cache + immediate /api/agent/whoami", async () => {
  const kv = makeKv();
  const meshDo = makeFakeMeshDoNamespace();
  const env = {
    DIALTONE_AUTH_TOKENS: kv,
    MESH_CHANNEL: meshDo,
    SESSION_SIGNING_KEY: "test-signing-key-strongly-consistent-pickup-2026",
    LIVE_CONTROL_TOKEN: "owner-live-control-token-pickup-test",
    OWNER_EMAIL: "timcash@gmail.com",
  };

  const verifier = "pkce-verifier-strongly-consistent-ios-1tap-test-1234567890";
  const challenge = pkceChallenge(verifier);

  // 1. Agent calls POST /api/agent/auth/start with PKCE code_challenge
  const startRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/agent/auth/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        agent_name: "antigravity-assembler-work-repro",
        channel: "metal",
        role: "work",
        repos: ["dialtone-earth"],
        code_challenge: challenge,
      }),
    }),
    env,
  );
  assert.equal(startRes.status, 202);
  const started = await startRes.json();
  assert.match(started.session_id, /^ag_/);
  assert.match(started.grant_id, /^gr_/);

  // 2. Pre-approval poll returns HTTP 202 pending
  const prePoll = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/agent/auth/poll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ session_id: started.session_id, code_verifier: verifier }),
    }),
    env,
  );
  assert.equal(prePoll.status, 202);
  assert.equal((await prePoll.json()).status, "pending");

  // Snapshot the stale pending KV record to simulate Cloudflare KV's 60s edge cache on the poller's PoP
  const sessKey = `agent:session:v1:${started.session_id}`;
  const stalePendingSessionJson = await kv.get(sessKey);
  assert.ok(stalePendingSessionJson);

  // 3. Owner approves via Dialtone iOS 1-tap: POST /api/grants/decide
  const decideRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/decide", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ grant_id: started.grant_id, decision: "approve" }),
    }),
    env,
  );
  assert.equal(decideRes.status, 200);
  const decided = await decideRes.json();
  assert.equal(decided.ok, true);
  assert.equal(decided.status, "approved");

  // Verify KV session record does NOT store plaintext pickup_token inline
  const activeKvSess = JSON.parse(await kv.get(sessKey));
  assert.equal(activeKvSess.status, "active");
  assert.equal(activeKvSess.pickup_token, undefined);

  // 4. Simulate Cloudflare KV cross-PoP stale read cache:
  //    - poller's PoP still sees status:"pending" in agent:session:v1:<id>
  //    - poller's PoP hasn't replicated agent:tok:v1:<hash> yet
  const tokenHashKey = `agent:tok:v1:${activeKvSess.token_hash}`;
  await kv.put(sessKey, stalePendingSessionJson);
  await kv.delete(tokenHashKey);

  // 5. Wrong PKCE code_verifier returns 403 and MUST NOT consume the pickup token
  const wrongPkce = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/agent/auth/poll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ session_id: started.session_id, code_verifier: "wrong-verifier-value" }),
    }),
    env,
  );
  assert.equal(wrongPkce.status, 403);
  assert.match((await wrongPkce.json()).error, /PKCE/);

  // 6. Very first HTTP 200 poll with matching PKCE code_verifier MUST return dtagent_... immediately (no 25s wait!)
  const poll1 = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/agent/auth/poll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ session_id: started.session_id, code_verifier: verifier }),
    }),
    env,
  );
  assert.equal(poll1.status, 200);
  const poll1Body = await poll1.json();
  assert.equal(poll1Body.ok, true);
  assert.equal(poll1Body.status, "active");
  assert.match(poll1Body.token || "", /^dtagent_[a-f0-9]+$/);
  assert.equal(poll1Body.token_already_collected, undefined);

  // 7. Immediate GET /api/agent/whoami MUST succeed even while KV still has stale pending session & missing token hash!
  const whoamiRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/agent/whoami", {
      headers: { Authorization: `Bearer ${poll1Body.token}` },
    }),
    env,
  );
  assert.equal(whoamiRes.status, 200);
  const whoami = await whoamiRes.json();
  assert.equal(whoami.authenticated, true);
  assert.equal(whoami.kind, "agent");
  assert.equal(whoami.session_id, started.session_id);
  assert.equal(whoami.principal, "agent:antigravity-assembler-work-repro");

  // 8. Second poll MUST return token_already_collected: true with NO token
  const poll2 = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/agent/auth/poll", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ session_id: started.session_id, code_verifier: verifier }),
    }),
    env,
  );
  assert.equal(poll2.status, 200);
  const poll2Body = await poll2.json();
  assert.equal(poll2Body.ok, true);
  assert.equal(poll2Body.status, "active");
  assert.equal(poll2Body.token, undefined);
  assert.equal(poll2Body.token_already_collected, true);

  // 9. Verify channel audit logs recorded collection/already-collected WITHOUT ever logging the secret token
  const logsRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/logs?limit=25", {
      headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}` },
    }),
    env,
  );
  assert.equal(logsRes.status, 200);
  const logsText = await logsRes.text();
  assert.ok(logsText.includes("AGENT_AUTH_TOKEN_COLLECTED"), "should log AGENT_AUTH_TOKEN_COLLECTED");
  assert.ok(logsText.includes("AGENT_AUTH_TOKEN_ALREADY_COLLECTED"), "should log AGENT_AUTH_TOKEN_ALREADY_COLLECTED");
  assert.ok(!logsText.includes(poll1Body.token), "audit logs MUST NEVER contain plaintext dtagent_ token");

  // 10. Concurrent polls after approval: exactly ONE caller gets the token, the other gets token_already_collected
  const v2 = "pkce-verifier-concurrent-poll-test-9876543210";
  const s2 = await (
    await handleGatewayRequest(
      new Request("https://dialtone.earth/api/agent/auth/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          agent_name: "concurrent-poller-work",
          channel: "metal",
          role: "work",
          code_challenge: pkceChallenge(v2),
        }),
      }),
      env,
    )
  ).json();
  await handleGatewayRequest(
    new Request("https://dialtone.earth/api/grants/decide", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ grant_id: s2.grant_id, decision: "approve" }),
    }),
    env,
  );
  const [c1, c2] = await Promise.all([
    handleGatewayRequest(
      new Request("https://dialtone.earth/api/agent/auth/poll", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ session_id: s2.session_id, code_verifier: v2 }),
      }),
      env,
    ).then((r) => r.json()),
    handleGatewayRequest(
      new Request("https://dialtone.earth/api/agent/auth/poll", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ session_id: s2.session_id, code_verifier: v2 }),
      }),
      env,
    ).then((r) => r.json()),
  ]);
  const withToken = [c1, c2].filter((x) => typeof x.token === "string" && x.token.startsWith("dtagent_"));
  const alreadyCollected = [c1, c2].filter((x) => x.token_already_collected === true && !x.token);
  assert.equal(withToken.length, 1, "exactly one concurrent poll must collect the one-time token");
  assert.equal(alreadyCollected.length, 1, "the other concurrent poll must see token_already_collected: true");
});

test("agent self-join: direct /api/agent/tokens/<id>/approve and KV-only fallback deliver one-time token on first poll", async () => {
  for (const useDo of [true, false]) {
    const kv = makeKv();
    const env = {
      DIALTONE_AUTH_TOKENS: kv,
      ...(useDo ? { MESH_CHANNEL: makeFakeMeshDoNamespace() } : {}),
      SESSION_SIGNING_KEY: "test-signing-key-direct-approve-fallback-2026",
      LIVE_CONTROL_TOKEN: "owner-live-control-token-direct-approve",
      OWNER_EMAIL: "timcash@gmail.com",
    };

    const verifier = `pkce-verifier-direct-approve-${useDo ? "do" : "kv"}-12345678`;
    const started = await (
      await handleGatewayRequest(
        new Request("https://dialtone.earth/api/agent/auth/start", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            agent_name: `direct-approve-${useDo ? "do" : "kv"}`,
            channel: "metal",
            role: "test",
            code_challenge: pkceChallenge(verifier),
          }),
        }),
        env,
      )
    ).json();

    const approveRes = await handleGatewayRequest(
      new Request(`https://dialtone.earth/api/agent/tokens/${started.session_id}/approve`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({}),
      }),
      env,
    );
    assert.equal(approveRes.status, 200);

    const poll1 = await (
      await handleGatewayRequest(
        new Request("https://dialtone.earth/api/agent/auth/poll", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ session_id: started.session_id, code_verifier: verifier }),
        }),
        env,
      )
    ).json();
    assert.equal(poll1.ok, true);
    assert.match(poll1.token || "", /^dtagent_[a-f0-9]+$/);
    assert.equal(poll1.token_already_collected, undefined);

    const whoami = await (
      await handleGatewayRequest(
        new Request("https://dialtone.earth/api/agent/whoami", {
          headers: { Authorization: `Bearer ${poll1.token}` },
        }),
        env,
      )
    ).json();
    assert.equal(whoami.authenticated, true);
    assert.equal(whoami.kind, "agent");
    assert.equal(whoami.session_id, started.session_id);

    const poll2 = await (
      await handleGatewayRequest(
        new Request("https://dialtone.earth/api/agent/auth/poll", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ session_id: started.session_id, code_verifier: verifier }),
        }),
        env,
      )
    ).json();
    assert.equal(poll2.token, undefined);
    assert.equal(poll2.token_already_collected, true);
  }
});

test("channel-hosted Assembler (/<channel>/assembler): any #metal member can access SPA + assets; non-members 403; anon redirects to /login", async () => {
  const kv = makeKv();
  const r2Store = new Map();
  const r2 = {
    async get(key) {
      const entry = r2Store.get(key);
      if (!entry) return null;
      return {
        httpMetadata: entry.httpMetadata,
        customMetadata: entry.customMetadata,
        async arrayBuffer() {
          return entry.bytes.buffer.slice(entry.bytes.byteOffset, entry.bytes.byteOffset + entry.bytes.byteLength);
        },
        async text() {
          return new TextDecoder().decode(entry.bytes);
        },
      };
    },
    async put(key, value, opts) {
      const bytes =
        value instanceof ArrayBuffer
          ? new Uint8Array(value)
          : ArrayBuffer.isView(value)
            ? new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
            : new TextEncoder().encode(String(value));
      r2Store.set(key, { bytes, httpMetadata: opts?.httpMetadata, customMetadata: opts?.customMetadata });
    },
  };
  const env = {
    DIALTONE_AUTH_TOKENS: kv,
    DIALTONE_REGISTRY: r2,
    SESSION_SIGNING_KEY: "test-signing-key-metal-assembler-hosting-2026",
    LIVE_CONTROL_TOKEN: "owner-live-control-token-metal-assembler",
    OWNER_EMAIL: "timcash@gmail.com",
  };

  // Seed #metal with alice@example.com as a regular viewer member
  const rbac = await loadRbacState(env);
  rbac.channels.metal.members["alice@example.com"] = {
    email: "alice@example.com",
    role: "viewer",
    added_by: "timcash@gmail.com",
    updated_at: "2026-12-14T00:00:00Z",
  };
  await saveRbacState(env, rbac);

  const aliceCli = await mintCliDeviceToken(env, { email: "alice@example.com", deviceName: "alice-laptop", channel: "metal" });
  const strangerCli = await mintCliDeviceToken(env, { email: "stranger@example.com", deviceName: "stranger", channel: "metal" });

  // 1. Viewer cannot upload assets (403); owner/admin CAN upload index.html + JS asset (200)
  const deniedUpload = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/assembler/assets/index.html", {
      method: "PUT",
      headers: { Authorization: `Bearer ${aliceCli.token}` },
      body: "<html>blocked</html>",
    }),
    env,
  );
  assert.equal(deniedUpload.status, 403);

  const upHtml = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/assembler/assets/index.html", {
      method: "PUT",
      headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}` },
      body: "<!doctype html><html><head><title>dialtone.earth</title></head><body>ASSEMBLER_METAL_OK</body></html>",
    }),
    env,
  );
  assert.equal(upHtml.status, 200);
  assert.equal((await upHtml.json()).ok, true);

  const upJs = await handleGatewayRequest(
    new Request("https://dialtone.earth/api/channels/metal/assembler/assets/assets/main.js", {
      method: "PUT",
      headers: { Authorization: `Bearer ${env.LIVE_CONTROL_TOKEN}` },
      body: "console.log('metal-assembler');",
    }),
    env,
  );
  assert.equal(upJs.status, 200);

  // 2. Unauthenticated browser -> 302 /login?next=%2Fmetal%2Fassembler%2F
  const anonRes = await handleGatewayRequest(new Request("https://dialtone.earth/metal/assembler/"), env);
  assert.equal(anonRes.status, 302);
  assert.match(anonRes.headers.get("location") || "", /^\/login\?next=%2Fmetal%2Fassembler%2F/);

  // 3. Authenticated non-member -> 403
  const strangerRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/metal/assembler/", {
      headers: { Authorization: `Bearer ${strangerCli.token}` },
    }),
    env,
  );
  assert.equal(strangerRes.status, 403);

  // 4. Bare /metal/assembler canonicalizes -> 302 /metal/assembler/ for #metal member
  const bareRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/metal/assembler", {
      headers: { Authorization: `Bearer ${aliceCli.token}` },
    }),
    env,
  );
  assert.equal(bareRes.status, 302);
  assert.equal(bareRes.headers.get("location"), "/metal/assembler/");

  // 5. Regular #metal viewer (alice@example.com) gets HTTP 200 on /, /slide/<id>, /slides/<id>, and /assets/main.js
  for (const p of ["/metal/assembler/", "/metal/assembler/slide/open-stack", "/metal/assembler/slides/local-economies"]) {
    const res = await handleGatewayRequest(
      new Request(`https://dialtone.earth${p}`, {
        headers: { Authorization: `Bearer ${aliceCli.token}` },
      }),
      env,
    );
    assert.equal(res.status, 200, `expected 200 on ${p}`);
    assert.equal(res.headers.get("x-dialtone-channel"), "metal");
    assert.equal(res.headers.get("x-dialtone-plugin"), "assembler");
    assert.match(res.headers.get("content-security-policy") || "", /wasm-unsafe-eval/);
    const html = await res.text();
    assert.ok(html.includes("ASSEMBLER_METAL_OK"), `expected SPA HTML on ${p}`);
  }

  const assetRes = await handleGatewayRequest(
    new Request("https://dialtone.earth/metal/assembler/assets/main.js", {
      headers: { Authorization: `Bearer ${aliceCli.token}` },
    }),
    env,
  );
  assert.equal(assetRes.status, 200);
  assert.match(assetRes.headers.get("content-type") || "", /javascript/);
  assert.match(await assetRes.text(), /metal-assembler/);
});






