# Test Page Preview Design Note (`test.dialtone.earth`)

## Problem

The test page for `test.dialtone.earth` shows the test list on the left and a preview pane on the right. We need to choose how the right-hand preview pane presents real headless-browser evidence for each test (including outlined and labeled UI elements matching each step's CSS selector, pass/fail status, timing, and structured step logs).

## Options Compared

| Dimension | Headless-Browser Screenshot Stream (Per-Step PNGs) | Live Iframe to a Headless Browser |
| --- | --- | --- |
| **Latency** | Immediate playback on test selection (50-150ms PNG load from Cloudflare R2 `/screenshots/<file>` or local `logs/screenshots/latest/`). During a test run, frames are captured per step (300-900ms) and persisted atomically, avoiding MJPEG/WebSocket connection starvation on HTTP/1.1 or Cloudflare Edge. | 200-1500ms+ round-trip through a remote browser proxy or tunnel, plus cold-start delay to boot Chrome and navigate back to the tested state. Historical steps cannot be inspected without re-running the test live. |
| **Cost** | Minimal. Headless Chrome runs only during test capture (`tools/screenshots` via `chromedp`); captured PNGs and `manifest.json` are stored in `DIALTONE_REGISTRY` R2 + `DIALTONE_AUTH_TOKENS` KV, costing fractions of a cent with zero always-on browser VM or workstation dependency. | Ongoing compute and egress cost to keep a headless Chrome daemon and streaming proxy running 24/7 on a cloud VM or workstation so the iframe target stays reachable. |
| **Security** | High isolation. The preview pane renders static owner-authenticated `<img>` assets with `Cache-Control: private, no-store` and `frame-ancestors 'none'`. No live CDP socket, browser cookies, or relaxed `X-Frame-Options` / CSP headers are exposed to the viewer. | High risk. Proxying a live authenticated browser inside an iframe weakens clickjacking/framing defenses (`frame-ancestors`) and exposes an interactive authenticated session that could mutate staging or leak tokens if misconfigured. |
| **Effort** | Low effort. Reuses `tools/screenshots` (`capture.go`, `overlay.go`, `targets.go`), `screenshots.go`, and the existing Worker routes (`registry/worker/screenshots.ts`, `registry/worker/diagnostics.ts`). Works uniformly on both the standalone Cloudflare Worker edge page and the local `ui/` dashboard. | High effort. Requires maintaining a bidirectional browser-streaming tunnel/proxy, synchronizing viewport size and auth state across multiple viewers, and recovering from dropped connections when no workstation origin is online. |

## Decision

**Chosen: Headless-browser screenshot stream (per-step annotated PNGs captured during each test run).**

### Why

1. **Works 100% on Cloudflare Edge with zero workstation dependency:** `test.dialtone.earth` serves the split test list and right-hand preview pane directly from `registry/worker/diagnostics.ts` backed by R2 + KV (`/screenshots/<file>` and `/api/screenshots/latest`), showing a clean empty state when no run exists yet and real captured PNGs once a run completes.
2. **Exact selector highlight and log pairing:** `tools/screenshots` captures each test in headless Chrome, draws labeled highlight boxes on the exact CSS selectors tested, and records pass/fail, timing, and `<RFC3339 ms+offset> <LEVEL> <file:line> <message>` log lines alongside each screenshot.
3. **Stronger security and lower cost:** Keeps `frame-ancestors 'none'` intact on `test.dialtone.earth` and eliminates the need to host an always-on headless browser just to view test results.
4. **Reuses existing repo tooling:** Extends `tools/screenshots`, `registry/worker/screenshots.ts`, `registry/worker/diagnostics.ts`, and `ui/` without introducing a separate live-iframe streaming stack.
