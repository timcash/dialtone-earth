import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { handleGatewayRequest } from "../worker/gateway.ts";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");

function createMemoryKv() {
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
  };
}

function createMemoryR2() {
  const store = new Map();
  return {
    store,
    async get(key) {
      const entry = store.get(key);
      if (!entry) return null;
      return {
        body: entry.buf,
        size: entry.buf.byteLength,
        httpMetadata: entry.httpMetadata,
        customMetadata: entry.customMetadata,
        async arrayBuffer() {
          return entry.buf.slice(0);
        },
        async text() {
          return new TextDecoder().decode(entry.buf);
        },
      };
    },
    async put(key, value, options = {}) {
      let buf;
      if (value instanceof ArrayBuffer) {
        buf = new Uint8Array(value.slice(0));
      } else if (ArrayBuffer.isView(value)) {
        buf = new Uint8Array(value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength));
      } else if (typeof value === "string") {
        buf = new TextEncoder().encode(value);
      } else {
        buf = new Uint8Array(0);
      }
      store.set(key, {
        buf,
        httpMetadata: options.httpMetadata || {},
        customMetadata: options.customMetadata || {},
      });
    },
    async delete(key) {
      store.delete(key);
    },
  };
}

test("test.dialtone.earth renders split left test list + right preview pane with empty state before runs and real highlighted screenshots + RFC3339 offset logs after commit", async () => {
  const kv = createMemoryKv();
  const r2 = createMemoryR2();
  const env = {
    DIALTONE_AUTH_TOKENS: kv,
    DIALTONE_REGISTRY: r2,
    SESSION_SIGNING_KEY: "super-secret-signing-key-for-preview-worker-tests",
    LIVE_CONTROL_TOKEN: "owner-cli-bearer-preview-token-2026",
    OWNER_EMAIL: "timcash@gmail.com",
  };
  const deps = {
    nowSec: () => 1_796_600_000,
    fetchImpl: async () => new Response("offline", { status: 503 }),
    verifyJwt: async () => ({ valid: false, reason: "invalid" }),
  };
  const ownerAuth = { Authorization: "Bearer owner-cli-bearer-preview-token-2026" };

  // 1. Empty state when no test run or screenshots exist yet.
  const emptyResp = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/", { headers: ownerAuth }),
    env,
    deps,
  );
  assert.equal(emptyResp.status, 200);
  const emptyHtml = await emptyResp.text();
  assert.match(emptyHtml, /id="test-list-pane"/);
  assert.match(emptyHtml, /id="preview-pane"/);
  assert.match(emptyHtml, /data-testid="preview-empty"/);
  const emptyMainOnly = emptyHtml.replace(/<script\b[\s\S]*?<\/script>/gi, "");
  assert.equal(/<img\b/i.test(emptyMainOnly), false, "empty state DOM must not render any <img> tags");
  assert.equal(emptyHtml.includes("\u2014") || emptyHtml.includes("\u2013"), false, "no em-dash or en-dash");

  // 2. Upload real PNG bytes + commit manifest with highlighted selector regions and RFC3339 ms+offset logs.
  const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4]);
  const putShot = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/api/screenshots/latest/files/test-TestDashboardReadsGeneratedState.png", {
      method: "PUT",
      headers: { ...ownerAuth, "Content-Type": "image/png", "X-Dialtone-Loop-Id": "loop-preview-1" },
      body: pngBytes,
    }),
    env,
    deps,
  );
  assert.equal(putShot.status, 200);

  const stepLog = "2026-12-06T23:40:01.250-08:00 PASS capture.go:530 captured test-TestDashboardReadsGeneratedState.png (12 bytes, status=pass, 42ms)";
  const commitResp = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/api/screenshots/latest/commit", {
      method: "POST",
      headers: { ...ownerAuth, "Content-Type": "application/json" },
      body: JSON.stringify({
        loop_id: "loop-preview-1",
        generated_at: "2026-12-06T23:40:02.000-08:00",
        files: [
          { filename: "test-TestDashboardReadsGeneratedState.png", content_type: "image/png", bytes: pngBytes.byteLength, sha256: "abc" },
        ],
        manifest: {
          loop_id: "loop-preview-1",
          shots: [
            {
              id: "test-TestDashboardReadsGeneratedState",
              kind: "test",
              test_name: "TestDashboardReadsGeneratedState",
              title: "Dashboard Reads Generated State",
              status: "pass",
              elapsed: "0.042",
              duration_ms: 42,
              page_path: "/",
              filename: "test-TestDashboardReadsGeneratedState.png",
              annotated: true,
              matched_regions: [
                { selector: '[data-testid="tests-db-table"]', label: "TESTS TABLE", color: "#38bdf8", x: 12, y: 40, width: 420, height: 600 },
              ],
              logs: [stepLog],
              steps: [
                {
                  step_index: 0,
                  name: "TestDashboardReadsGeneratedState",
                  label: "TESTS TABLE",
                  page_path: "/",
                  selector: '[data-testid="tests-db-table"]',
                  status: "pass",
                  elapsed: "0.042",
                  duration_ms: 42,
                  filename: "test-TestDashboardReadsGeneratedState.png",
                  annotated: true,
                  matched_regions: [
                    { selector: '[data-testid="tests-db-table"]', label: "TESTS TABLE", color: "#38bdf8", x: 12, y: 40, width: 420, height: 600 },
                  ],
                  logs: [stepLog],
                },
              ],
            },
          ],
        },
      }),
    }),
    env,
    deps,
  );
  assert.equal(commitResp.status, 200);

  // 3. Populated test page includes the test row, screenshot reference, selector highlight, timing, and RFC3339 offset log line.
  const populatedResp = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/", { headers: ownerAuth }),
    env,
    deps,
  );
  assert.equal(populatedResp.status, 200);
  const popHtml = await populatedResp.text();
  assert.match(popHtml, /TestDashboardReadsGeneratedState/);
  assert.match(popHtml, /test-TestDashboardReadsGeneratedState\.png/);
  assert.match(popHtml, /tests-db-table/);
  assert.match(popHtml, /2026-12-06T23:40:01\.250-08:00 PASS capture\.go:530/);
  assert.equal(popHtml.includes("\u2014") || popHtml.includes("\u2013"), false, "no em-dash or en-dash");

  // 4. Screenshot PNG is served directly from /screenshots/<file>.
  const imgResp = await handleGatewayRequest(
    new Request("https://test.dialtone.earth/screenshots/test-TestDashboardReadsGeneratedState.png", { headers: ownerAuth }),
    env,
    deps,
  );
  assert.equal(imgResp.status, 200);
  assert.equal(imgResp.headers.get("Content-Type"), "image/png");
});

test("DESIGN-TEST-PREVIEW.md covers latency, cost, security, effort, decision, and has no em-dash or en-dash", async () => {
  const design = await readFile(resolve(repoRoot, "DESIGN-TEST-PREVIEW.md"), "utf8");
  for (const term of ["Latency", "Cost", "Security", "Effort", "Chosen"]) {
    assert.ok(design.includes(term), `DESIGN-TEST-PREVIEW.md missing ${term}`);
  }
  assert.equal(design.includes("\u2014") || design.includes("\u2013"), false, "DESIGN-TEST-PREVIEW.md must not contain em-dash or en-dash");
});
