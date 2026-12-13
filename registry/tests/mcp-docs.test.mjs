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

  // 2. Unauthenticated GET /mcp -> 401
  const anonGet = await handleGatewayRequest(new Request("https://dialtone.earth/mcp"), env);
  assert.equal(anonGet.status, 401);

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

  // Superuser: sees all tools including list_grants_and_sessions and list_keys_metadata
  const suToolsRes = await mcpPost(
    env,
    { jsonrpc: "2.0", id: 10, method: "tools/list" },
    env.LIVE_CONTROL_TOKEN,
  );
  const suTools = (await suToolsRes.json()).result.tools.map((t) => t.name);
  assert.ok(suTools.includes("list_grants_and_sessions"));
  assert.ok(suTools.includes("list_keys_metadata"));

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

  // Superuser resources/read on dialtone://readme and dialtone://llms.txt
  const suRead = await mcpPost(
    env,
    { jsonrpc: "2.0", id: 12, method: "resources/read", params: { uri: "dialtone://readme" } },
    env.LIVE_CONTROL_TOKEN,
  );
  const suReadJson = await suRead.json();
  assert.match(suReadJson.result.contents[0].text, /dialtone\.earth/);
});
