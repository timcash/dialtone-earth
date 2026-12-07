# GB-62 Verification Report: Test Page Preview from Headless Browser Screenshots

Date: 2026-12-06
Branch: `feat/gb62-test-preview`
Repositories:
- `timcash/cloudflare-template` (serves `test.loopclimber.com`): base `e99e3b0`, implementation commit `e65ca6e3c9dd57d718114af5230fe2a605ec6aba`
- `timcash/dialtone-earth` (serves `test.dialtone.earth`): base `0a540ef`, implementation commit `a8439ab169fa8e3a30300ab400e76d66af6a6a6d`

## Verification Summary (Tests 1-9)

| # | Verification Test | Status | Evidence |
| --- | --- | --- | --- |
| 1 | Test pages for `test.loopclimber.com` and `test.dialtone.earth` show the test list on the left and a preview pane on the right. | PASS | Verified in headless Chrome and DOM tests. `cloudflare-template`: `web/edge_shell.html` (`#test-panel` left, `#stage-panel` / `#preview-panel` right); `dialtone-earth`: `registry/worker/diagnostics.ts` (`#test-list-pane` left, `#preview-pane` right) and `ui/src/main.ts` (`tests:all` left, `preview:screenshots` right). Proof screenshots: `C:\Users\timca\agy-jobs\gb58\screenshots\loopclimber-populated-selected.png`, `C:\Users\timca\agy-jobs\gb58\screenshots\dialtone-earth-populated.png`. |
| 2 | Preview pane shows real screenshots captured by a headless browser during each test run (not drawn, generated, or seeded images); with no run yet it shows an empty state. | PASS | Verified empty state before any run (`data-testid="preview-empty"`, 0 `<img>` tags) and populated state with real PNG captures from Chrome (`C:\Program Files\Google\Chrome\Application\chrome.exe`) via `chromedp`. Proof screenshots: `C:\Users\timca\agy-jobs\gb58\screenshots\loopclimber-empty.png` (53,296 bytes), `C:\Users\timca\agy-jobs\gb58\screenshots\dialtone-earth-empty.png` (24,729 bytes), `C:\Users\timca\agy-jobs\gb58\screenshots\loopclimber-capture-deploy_panel_check.png` (61,984 bytes), `C:\Users\timca\agy-jobs\gb58\screenshots\dialtone-earth-capture-test-TestDashboardReadsGeneratedState.png` (18,992 bytes). |
| 3 | Selecting a test shows its screenshots with the UI elements that test checks outlined and labeled (the CSS selector each step uses is the one highlighted). | PASS | `cloudflare-template/overlay.go` + `profile.go` outline and label each step's exact `step.Selector` (`1. Deploy Panel (#deploy-panel)`) and `web/harness.js` updates `#preview-panel` on test row click. `dialtone-earth/tools/screenshots/overlay.go` outlines and labels each matched selector (`1. TESTS TABLE ([data-testid="tests-db-table"])`) and `registry/worker/diagnostics.ts` + `ui/src/main.ts` update `#preview-pane` on test selection. Verified by `TestHighlightPlacementAccuracyAndClamping`, `TestLoopclimberPreviewPageEmptyAndPopulatedInHeadlessChrome`, and `TestHighlightPlacementAccuracyAndSelectorLabeling`. |
| 4 | Each test step shows pass/fail, timing, and its log lines (format `<RFC3339 ms+offset> <LEVEL> <file:line> <message>`) next to its screenshot. | PASS | Verified both in JSON/Go/Node assertions against `^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}[+-]\d{2}:\d{2} (INFO\|PASS\|WARN\|ERROR\|FAIL) \S+:\d+ .+$` and visually side-by-side next to each screenshot in `loopclimber-populated-selected.png` and `dialtone-earth-populated.png`. Example captured line: `2026-12-06T23:33:01.233-08:00 PASS profile.go:741 assert_text "#deploy-panel": matched text "Deploy"` and `2026-12-06T23:32:14.526-08:00 PASS capture.go:646 captured test-TestDashboardReadsGeneratedState.png (18992 bytes, status=pass, 42ms)`. |
| 5 | Short design note `DESIGN-TEST-PREVIEW.md` in each repo compares a screenshot stream vs an iframe to a headless browser (latency, cost, security, effort) and states which was chosen and why. | PASS | Created `DESIGN-TEST-PREVIEW.md` at repo root in both `timcash/cloudflare-template` and `timcash/dialtone-earth`, comparing latency, cost, security, and effort and stating why per-step headless-browser screenshots were chosen over a live iframe. Checked by automated tests in both repos for required headings and absence of em-dash/en-dash characters. |
| 6 | Work is on branch `feat/gb62-test-preview` in `timcash/cloudflare-template` and `timcash/dialtone-earth`; pushed to that branch only; no merge to `main`, no PR, no issues. | PASS | Committed as `dialtone-agent <dialtone-agent@metal.local>` on `feat/gb62-test-preview` only in both repos (`cloudflare-template`: `e65ca6e3c9dd57d718114af5230fe2a605ec6aba`, `dialtone-earth`: `a8439ab169fa8e3a30300ab400e76d66af6a6a6d`) plus this `REPORT.md` commit, and pushed only `feat/gb62-test-preview`. `main` untouched; no PR or issues created. |
| 7 | Existing tests pass (`go vet ./...`, `go test ./...`, and existing node tests in each repo), and new tests cover highlight placement and screenshot capture. | PASS | All existing and new tests passed cleanly in both repos (see Command Output Excerpts below). New tests: `ct/preview_test.go`, `ct/tests/test-preview.test.mjs`, `de/tools/screenshots/screenshots_test.go` (`TestHighlightPlacementAccuracyAndSelectorLabeling`, `TestStepLogFormatRFC3339OffsetAndCapturePopulatesSteps`), `de/registry/tests/test-preview.test.mjs`, and `de/ui/test/model.test.mjs`. |
| 8 | Publishing to the test sites is NOT done in this run (skip and note it); live/prod is untouched. | PASS (SKIPPED AS REQUIRED) | No `wrangler deploy`, no `deploy --live`, no `--publish-live`, and no Cloudflare API calls were executed. Live/prod and test sites were not modified. |
| 9 | `REPORT.md` at `C:\Users\timca\agy-jobs\gb58\REPORT.md` and on each branch lists tests 1-9 with PASS/FAIL and evidence. | PASS | Written to `C:\Users\timca\agy-jobs\gb58\REPORT.md`, `C:\Users\timca\agy-jobs\gb58\ct\REPORT.md`, and `C:\Users\timca\agy-jobs\gb58\de\REPORT.md` and committed on `feat/gb62-test-preview` in both repos. |

## Proof Screenshot Paths

All screenshots were captured directly by local headless Chrome (`C:\Program Files\Google\Chrome\Application\chrome.exe`):

- `C:\Users\timca\agy-jobs\gb58\screenshots\loopclimber-empty.png` (53,296 bytes) - `test.loopclimber.com` split layout empty state (zero images in preview pane)
- `C:\Users\timca\agy-jobs\gb58\screenshots\loopclimber-populated-selected.png` (121,971 bytes) - `test.loopclimber.com` split layout with `Deploy Panel Visible` selected on left and real annotated screenshot + selector highlight + pass/fail + timing + RFC3339 ms+offset logs on right
- `C:\Users\timca\agy-jobs\gb58\screenshots\loopclimber-capture-tests_panel_check.png` (60,140 bytes) - raw headless-Chrome capture highlighting `#test-panel`
- `C:\Users\timca\agy-jobs\gb58\screenshots\loopclimber-capture-deploy_panel_check.png` (61,984 bytes) - raw headless-Chrome capture highlighting `#deploy-panel`
- `C:\Users\timca\agy-jobs\gb58\screenshots\dialtone-earth-empty.png` (24,729 bytes) - `test.dialtone.earth` split layout empty state (zero images in preview pane)
- `C:\Users\timca\agy-jobs\gb58\screenshots\dialtone-earth-populated.png` (68,710 bytes) - `test.dialtone.earth` split layout with `TestDashboardReadsGeneratedState` selected on left and real annotated screenshot + selector highlight + pass/fail + timing + RFC3339 ms+offset logs on right
- `C:\Users\timca\agy-jobs\gb58\screenshots\dialtone-earth-capture-test-TestDashboardReadsGeneratedState.png` (18,992 bytes) - raw headless-Chrome capture highlighting `[data-testid="tests-db-table"]`
- `C:\Users\timca\agy-jobs\gb58\screenshots\dialtone-earth-capture-test-TestDialtoneEarthCloudflareGateway.png` (17,989 bytes) - raw headless-Chrome capture highlighting `tr[data-test-name="TestDialtoneEarthCloudflareGateway"]`

## Command Output Excerpts

### `timcash/cloudflare-template` (`C:\Users\timca\agy-jobs\gb58\ct`)

```text
> .\template.ps1 lint
lint: in-process esbuild Worker bundle check
lint: go vet ./...
lint=0

> .\template.ps1 build
build: C:\Users\timca\agy-jobs\gb58\ct\bin\cloudflare-template.exe
build=0

> go vet ./...
vet=0

> go test -v -run "TestHighlightPlacement|TestMultiStepScreenshot|TestLoopclimberPreview" ./...
=== RUN   TestHighlightPlacementAccuracyAndClamping
--- PASS: TestHighlightPlacementAccuracyAndClamping (0.69s)
=== RUN   TestMultiStepScreenshotCaptureAndRFC3339OffsetLogs
--- PASS: TestMultiStepScreenshotCaptureAndRFC3339OffsetLogs (1.25s)
=== RUN   TestLoopclimberPreviewPageEmptyAndPopulatedInHeadlessChrome
--- PASS: TestLoopclimberPreviewPageEmptyAndPopulatedInHeadlessChrome (3.82s)
PASS
ok  	github.com/timcash/cloudflare-template	5.888s

> go test -count=1 ./...
ok  	github.com/timcash/cloudflare-template	17.265s
go_test=0

> node --test tests/*.test.mjs
tests 10
pass 10
fail 0
node_test=0
```

### `timcash/dialtone-earth` (`C:\Users\timca\agy-jobs\gb58\de`)

```text
> .\dialtone-earth.ps1 lint
lint: Go vet (CLI & internal)
lint: TypeScript check (tsgo)
lint=0

> .\dialtone-earth.ps1 build
build: Go binary
build: TypeScript web app (esbuild -> registry/dist)
build: test dashboard UI (esbuild -> ui/dist)
build=0

> go vet ./... (root and tools/screenshots)
vet=0
shots_vet=0

> (cd tools/screenshots && go test -v ./...)
=== RUN   TestResolveCaptureSpecKnownAndFallback
--- PASS: TestResolveCaptureSpecKnownAndFallback (0.00s)
=== RUN   TestLoadCustomRegionMapOverride
--- PASS: TestLoadCustomRegionMapOverride (0.02s)
=== RUN   TestBuildInjectOverlayScriptFallbackAndRegions
--- PASS: TestBuildInjectOverlayScriptFallbackAndRegions (0.00s)
=== RUN   TestRenderGalleryHTMLContainsAnnotatedAndFallbackCards
--- PASS: TestRenderGalleryHTMLContainsAnnotatedAndFallbackCards (0.00s)
=== RUN   TestPublishDryRunWritesPlanWithoutNetwork
--- PASS: TestPublishDryRunWritesPlanWithoutNetwork (0.01s)
=== RUN   TestPublishLiveUploadsAndCommitsToMockWorker
--- PASS: TestPublishLiveUploadsAndCommitsToMockWorker (0.02s)
=== RUN   TestCaptureAllEndToEndWithHeadlessChromeAndOverwrite
--- PASS: TestCaptureAllEndToEndWithHeadlessChromeAndOverwrite (5.14s)
=== RUN   TestHighlightPlacementAccuracyAndSelectorLabeling
--- PASS: TestHighlightPlacementAccuracyAndSelectorLabeling (1.45s)
=== RUN   TestStepLogFormatRFC3339OffsetAndCapturePopulatesSteps
--- PASS: TestStepLogFormatRFC3339OffsetAndCapturePopulatesSteps (1.41s)
PASS
ok  	dialtone.earth/tools/screenshots	9.067s

> node --test registry/tests/*.test.mjs
tests 53
pass 53
fail 0
reg_node=0

> npm --prefix ui test
tests 14
pass 14
fail 0
ui_node=0

> go test ./...
ok  	dialtone.earth	20.682s
root_go=0
```
