import test from "node:test";
import assert from "node:assert/strict";
import { handleGatewayRequest } from "../worker/gateway.ts";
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
  assert.match(inviteData.llm_prompt, /6-STAGE DIALTONE LOOP/);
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

  // 3. Remote LLM initializes MCP and gets 6-stage loop instructions
  const initRes = await mcpPost(env, { jsonrpc: "2.0", id: 2, method: "initialize" }, agentToken);
  assert.equal(initRes.status, 200);
  const initJson = await initRes.json();
  assert.match(initJson.result.instructions, /6-stage Dialtone Loop/);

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

  // 5b. Superuser tags live session as planning-only -> execution tools hidden & blocked immediately without breaking token!
  const tagRes = await mcpPost(
    env,
    {
      jsonrpc: "2.0",
      id: 91,
      method: "tools/call",
      params: {
        name: "tag_session",
        arguments: { session_id: sessionId, tags: ["planning"], reason: "planning only" },
      },
    },
    env.LIVE_CONTROL_TOKEN,
  );
  const tagData = (await tagRes.json()).result.structuredContent;
  assert.equal(tagData.ok, true);
  assert.deepEqual(tagData.session.tags, ["planning"]);
  assert.equal(tagData.session.effective_scopes.some((s) => s.startsWith("code:write@")), false);

  const plannerTools = (
    await (await mcpPost(env, { jsonrpc: "2.0", id: 92, method: "tools/list" }, agentToken)).json()
  ).result.tools.map((t) => t.name);
  assert.equal(plannerTools.includes("code_commit"), false);
  assert.equal(plannerTools.includes("control_agent"), false);
  assert.equal(plannerTools.includes("robot_chat_send"), false);
  assert.equal(plannerTools.includes("code_read"), true);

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
  assert.match(blockedCommitJson.result.content[0].text, /tagged 'planning'/);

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

  // 5c. Default create_llm_invite defaults to planning-only with ROLE TAG banner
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
  assert.deepEqual(planInvData.session.tags, ["planning"]);
  assert.match(planInvData.llm_prompt, /ROLE TAG: PLANNING ONLY/);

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

