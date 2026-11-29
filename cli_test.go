package main

// cli_test.go is the test inventory. Go runs these tests in the order they
// appear here, so the file reads top to bottom: Dialtone Earth offline suites
// first, then workflow actions and UI/PWA suites, then contract tests that
// keep this timcash/template structure honest. Add a test where it belongs in
// that sequence and the dashboard picks it up with no other change.

import (
	"bytes"
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func runBrowserStep(t *testing.T, step string) {
	t.Helper()
	tl := newTestLogger(t)
	if os.Getenv("DIALTONE_LIVE_CLOUDFLARE_E2E") != "1" {
		tl.Skip("run `dialtone-earth test --browser` (or set DIALTONE_LIVE_CLOUDFLARE_E2E=1) to execute synced Chrome CDP tests")
	}
	runToolInDir(t, "registry", "node", "scripts/qa-live-browser.mjs", "--step", step)
}

func TestBrowser01SignedOutContainment(t *testing.T) {
	runBrowserStep(t, "01-signed-out")
}

func TestBrowser02MagicLinkLogin(t *testing.T) {
	runBrowserStep(t, "02-login")
}

func TestBrowser03GlobeOverlaysAndLANPaths(t *testing.T) {
	runBrowserStep(t, "03-globe-and-paths")
}

func TestBrowser04LiveDialtoneShellAndRedaction(t *testing.T) {
	runBrowserStep(t, "04-shell-redaction")
}

func TestBrowser05HostAndUsersPresence(t *testing.T) {
	runBrowserStep(t, "05-host-and-users")
}

func TestBrowser06LiveTestsAndLogProxy(t *testing.T) {
	runBrowserStep(t, "06-tests-and-logs")
}

func TestBrowser07Tiling2x2AndCFKV(t *testing.T) {
	runBrowserStep(t, "07-tiling-2x2-kv")
}

func TestBrowser08CameraStudioTSAndReload(t *testing.T) {
	runBrowserStep(t, "08-camera-ts-reload")
}

func TestBrowser09SignOutContainment(t *testing.T) {
	runBrowserStep(t, "09-sign-out")
}

func TestDialtoneEarthLiveMetalDaemonE2E(t *testing.T) {
	runToolInDir(t, "registry", "node", "--test", "--test-name-pattern=^metal-live-daemon-8788", "tests/metal-ui-e2e.test.mjs")
}

func TestDialtoneEarthMetalLiveBrowserE2E(t *testing.T) {
	tl := newTestLogger(t)
	if os.Getenv("DIALTONE_LIVE_CLOUDFLARE_E2E") != "1" {
		tl.Skip("set DIALTONE_LIVE_CLOUDFLARE_E2E=1 (and optional QA_HEADED=1) to run live Chrome CDP login + metal UI E2E")
	}
	if os.Getenv("DIALTONE_CDP_REUSE") == "1" {
		tl.Skip("covered step-by-step by TestBrowser01..09 in --browser mode")
	}
	runToolInDir(t, "registry", "node", "scripts/qa-live-browser.mjs")
}

func TestDialtoneEarthLiveMetalUIParity(t *testing.T) {
	runToolInDir(t, "registry", "node", "--test", "--test-name-pattern=^metal-live-parity", "tests/metal-ui-e2e.test.mjs")
}

func TestDialtoneEarthGlobeH3AndBundledArcs(t *testing.T) {
	runToolInDir(t, "registry", "node", "--test", "--test-name-pattern=^metal-globe-h3-arcs", "tests/metal-ui-e2e.test.mjs")
}

func TestDialtoneEarthTilingWindowManagerAndQueryRates(t *testing.T) {
	runToolInDir(t, "registry", "node", "--test", "--test-name-pattern=^metal-tiling-wm-rates", "tests/metal-ui-e2e.test.mjs")
}

func TestDialtoneEarthCameraStudioTypeScript(t *testing.T) {
	runToolInDir(t, "registry", "node", "--test", "--test-name-pattern=^metal-camera-studio", "tests/metal-ui-e2e.test.mjs")
}

func TestDialtoneEarthCloudflareKVConfigAndTour(t *testing.T) {
	runToolInDir(t, "registry", "node", "--test", "--test-name-pattern=^metal-kv-config-and-captions", "tests/metal-ui-e2e.test.mjs")
}

func TestDialtoneEarthRegistryNetworks(t *testing.T) {
	runToolInDir(t, "registry", "node", "--test", "tests/networks.test.mjs")
}

func TestDialtoneEarthRegistrySecurityHeaders(t *testing.T) {
	runToolInDir(t, "registry", "node", "--test", "tests/security-headers.test.mjs")
}

func TestDialtoneEarthSimulatedTour(t *testing.T) {
	runToolInDir(t, "registry", "node", "--test", "tests/simulation.test.mjs")
}

func TestDialtoneEarthCloudflareGateway(t *testing.T) {
	runToolInDir(t, "registry", "node", "--test", "tests/gateway.test.mjs")
}

func TestDialtoneEarthCloudflareRegistry(t *testing.T) {
	runToolInDir(t, "registry", "node", "--test", "tests/registry.test.mjs")
}

func TestDialtoneEarthOwnerOnlyAccess(t *testing.T) {
	runToolInDir(t, "registry", "node", "--test", "tests/owner-access.test.mjs")
}

func TestDialtoneEarthScreenshotsWorker(t *testing.T) {
	runToolInDir(t, "registry", "node", "--test", "tests/screenshots.test.mjs")
}

func TestDialtoneEarthDiagnosticsWorker(t *testing.T) {
	runToolInDir(t, "registry", "node", "--test", "tests/diagnostics.test.mjs")
}

func TestProductionLiveSmoke(t *testing.T) {
	tl := newTestLogger(t)
	if os.Getenv("DIALTONE_VERIFY_PROD") != "1" {
		tl.Skip("runs automatically after `deploy --live` (or set DIALTONE_VERIFY_PROD=1 to test live production)")
	}
	runToolInDir(t, "registry", "node", "scripts/qa-prod-smoke.mjs")
}

func TestDialtoneEarthOriginBridge(t *testing.T) {
	runToolInDir(t, "registry", "node", "--test", "tests/origin-bridge.test.mjs")
}

func TestLintAllSources(t *testing.T) {
	runAction(t, "lint")
}

func TestBuildArtifacts(t *testing.T) {
	runAction(t, "build")
}

func TestDeployLocalBundle(t *testing.T) {
	runAction(t, "deploy")
}

func TestUIUnitTests(t *testing.T) {
	runTool(t, "npm", "--prefix", "ui", "test")
}

func TestWebUIInstallablePWA(t *testing.T) {
	runTool(t, "npm", "--prefix", "ui", "run", "build")
	runTool(t, "node", "--test", "ui/acceptance/pwa-install.mjs")
}

func TestStructuredTestLogsIncludeTimestampLevelAndSource(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, filepath.Join(root, "sample_test.go"), "package main\n\nfunc TestSampleFailure() {}\n")
	state := newTestState([]string{"TestSampleFailure"})
	stream := strings.Join([]string{
		`{"Time":"2026-11-23T18:30:01.100Z","Action":"run","Test":"TestSampleFailure"}`,
		`{"Time":"2026-11-23T18:30:01.110Z","Action":"output","Test":"TestSampleFailure","Output":"=== RUN   TestSampleFailure\n"}`,
		`{"Time":"2026-11-23T18:30:01.120Z","Action":"output","Test":"TestSampleFailure","Output":"starting metal channel check \u00e2\u20ac\u201d ready \u00c2\u00b7 ok\n\n"}`,
		`{"Time":"2026-11-23T18:30:01.180Z","Action":"output","Test":"TestSampleFailure","Output":"    testlog.go:199: 2026-11-28T18:33:51.519-08:00 INFO registry_test.go:126 step=prod-deny GET https://dialtone.earth/api/code expected=401 actual=401 duration_ms=42\n"}`,
		`{"Time":"2026-11-23T18:30:01.210Z","Action":"output","Test":"TestSampleFailure","Output":"2026-11-28T18:33:51.610-08:00 ERROR registry/scripts/qa-prod-smoke.mjs:148 step=owner-test-code GET https://test.dialtone.earth/code expected=200 actual=401 duration_ms=91\n"}`,
		`{"Time":"2026-11-23T18:30:01.245Z","Action":"output","Test":"TestSampleFailure","Output":"    registry/tests/metal-ui-e2e.test.mjs:290: AssertionError: expected vm-us-metal\n"}`,
		`{"Time":"2026-11-23T18:30:01.250Z","Action":"output","Test":"TestSampleFailure","Output":"--- FAIL: TestSampleFailure (0.15s)\n"}`,
		`{"Time":"2026-11-23T18:30:01.251Z","Action":"fail","Test":"TestSampleFailure","Elapsed":0.15}`,
	}, "\n")
	failures, err := consumeGoTestEvents(root, &state, strings.NewReader(stream), &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if len(failures) != 1 || failures[0] != "TestSampleFailure" {
		t.Fatalf("failures = %v, want [TestSampleFailure]", failures)
	}
	entry := state.Tests[0]
	if entry.Source != "sample_test.go:3" {
		t.Fatalf("entry.Source = %q, want sample_test.go:3", entry.Source)
	}
	log := readFileString(t, filepath.Join(root, "logs", entry.TestID+".log"))
	strictLineRe := regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}[+-]\d{2}:\d{2} (DEBUG|INFO|WARN|ERROR) [A-Za-z0-9_./-]+:\d+ .+$`)
	lines := strings.Split(strings.TrimSuffix(log, "\n"), "\n")
	if len(lines) < 6 {
		t.Fatalf("expected >= 6 structured log lines, got %d:\n%s", len(lines), log)
	}
	for i, line := range lines {
		if !strictLineRe.MatchString(line) {
			t.Errorf("line %d does not match Tim's log format: %q", i+1, line)
		}
		for _, forbidden := range []string{"[INFO ", "[ERROR]", "[WARN ", "[PASS ", " | ", "\u00c2\u00b7", "\u00e2\u20ac\u201d"} {
			if strings.Contains(line, forbidden) {
				t.Errorf("line %d contains legacy formatting or mojibake %q: %q", i+1, forbidden, line)
			}
		}
	}
	for _, want := range []string{
		" INFO sample_test.go:3 start TestSampleFailure",
		" INFO sample_test.go:3 starting metal channel check -- ready - ok",
		"2026-11-28T18:33:51.519-08:00 INFO registry_test.go:126 step=prod-deny GET https://dialtone.earth/api/code expected=401 actual=401 duration_ms=42",
		"2026-11-28T18:33:51.610-08:00 ERROR registry/scripts/qa-prod-smoke.mjs:148 step=owner-test-code GET https://test.dialtone.earth/code expected=200 actual=401 duration_ms=91",
		" ERROR registry/tests/metal-ui-e2e.test.mjs:290 ",
		" ERROR sample_test.go:3 fail TestSampleFailure total_ms=150",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("structured log missing %q:\n%s", want, log)
		}
	}
}

func TestStructuredTestLogsRedactPrivateData(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, filepath.Join(root, "secret_test.go"), "package main\n\nfunc TestSecretLeakGuard() {}\n")
	state := newTestState([]string{"TestSecretLeakGuard"})
	stream := strings.Join([]string{
		`{"Time":"2026-11-28T18:30:01.100Z","Action":"run","Test":"TestSecretLeakGuard"}`,
		`{"Time":"2026-11-28T18:30:01.120Z","Action":"output","Test":"TestSecretLeakGuard","Output":"Authorization: Bearer super_secret_live_token_987654\n"}`,
		`{"Time":"2026-11-28T18:30:01.130Z","Action":"output","Test":"TestSecretLeakGuard","Output":"Cookie: dialtone_session=sess_secret_cookie_value_123\n"}`,
		`{"Time":"2026-11-28T18:30:01.140Z","Action":"output","Test":"TestSecretLeakGuard","Output":"dialtone_session=raw_cookie_without_header_456\n"}`,
		`{"Time":"2026-11-28T18:30:01.150Z","Action":"output","Test":"TestSecretLeakGuard","Output":"magic link https://metal.dialtone.earth/auth/verify?token=magic_single_use_tok_789\n"}`,
		`{"Time":"2026-11-28T18:30:01.160Z","Action":"output","Test":"TestSecretLeakGuard","Output":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISecretTestKeyPayload1234567890 user@host\n"}`,
		`{"Time":"2026-11-28T18:30:01.170Z","Action":"output","Test":"TestSecretLeakGuard","Output":"ghp_SecretToken1234567890abcdef12345678\n"}`,
		`{"Time":"2026-11-28T18:30:01.180Z","Action":"output","Test":"TestSecretLeakGuard","Output":"non-owner coworker@example.com and test@dialtone.earth vs owner timcash@gmail.com\n"}`,
		`{"Time":"2026-11-28T18:30:01.190Z","Action":"pass","Test":"TestSecretLeakGuard","Elapsed":0.09}`,
	}, "\n")
	if _, err := consumeGoTestEvents(root, &state, strings.NewReader(stream), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	log := readFileString(t, filepath.Join(root, "logs", state.Tests[0].TestID+".log"))
	for _, secret := range []string{
		"super_secret_live_token_987654",
		"sess_secret_cookie_value_123",
		"raw_cookie_without_header_456",
		"magic_single_use_tok_789",
		"AAAAC3NzaC1lZDI1NTE5AAAAISecretTestKeyPayload1234567890",
		"ghp_SecretToken1234567890abcdef12345678",
		"coworker@example.com",
		"test@dialtone.earth",
	} {
		if strings.Contains(log, secret) {
			t.Errorf("private value %q leaked into test log:\n%s", secret, log)
		}
	}
	for _, want := range []string{"[REDACTED]", "[REDACTED_MAGIC_LINK]", "[REDACTED_EMAIL]", "timcash@gmail.com"} {
		if !strings.Contains(log, want) {
			t.Errorf("expected marker %q in redacted test log:\n%s", want, log)
		}
	}
}

func TestHelpListsEveryAction(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Run([]string{"help"}, &stdout, &stderr); code != 0 {
		t.Fatalf("Run(help) code = %d, stderr = %s", code, stderr.String())
	}
	for _, action := range actionNames(t) {
		if !strings.Contains(stdout.String(), action) {
			t.Errorf("help is missing %q:\n%s", action, stdout.String())
		}
	}
	stdout.Reset()
	stderr.Reset()
	if code := Run([]string{"not-an-action"}, &stdout, &stderr); code != 2 {
		t.Fatalf("unknown action code = %d, want 2", code)
	}
}

func TestReadmeDocumentsEveryAction(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	documented := map[string]bool{}
	for _, line := range strings.Split(string(readme), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 4 && fields[0] == "go" && fields[1] == "run" && fields[2] == "." {
			documented[fields[3]] = true
		}
	}
	known := map[string]bool{}
	for _, action := range actionNames(t) {
		known[action] = true
		if !documented[action] {
			t.Errorf("README does not show `go run . %s`", action)
		}
	}
	for action := range documented {
		if !known[action] {
			t.Errorf("README shows `go run . %s`, which is not an action", action)
		}
	}
}

func TestTestActionWillNotRunInsideItself(t *testing.T) {
	t.Setenv(testRunEnv, "1")
	var stdout, stderr bytes.Buffer
	if code := Run([]string{"test"}, &stdout, &stderr); code == 0 {
		t.Fatal("test started a second time inside its own run")
	}
	if !strings.Contains(stderr.String(), "already running") {
		t.Fatalf("unexpected failure: %s", stderr.String())
	}
}

func TestGoTestOutputDrivesRunState(t *testing.T) {
	root := t.TempDir()
	state := newTestState([]string{"TestAlpha", "TestBeta"})
	var stdout bytes.Buffer
	failures, err := consumeGoTestEvents(root, &state, strings.NewReader(strings.Join([]string{
		`{"Action":"run","Test":"TestAlpha"}`,
		`{"Action":"output","Test":"TestAlpha","Output":"alpha output\n"}`,
		`{"Action":"output","Test":"TestAlpha/with_a_subtest","Output":"subtest output\n"}`,
		`{"Action":"pass","Test":"TestAlpha/with_a_subtest","Elapsed":0.5}`,
		`{"Action":"pass","Test":"TestAlpha","Elapsed":1.5}`,
		`{"Action":"run","Test":"TestBeta"}`,
		`{"Action":"output","Test":"TestBeta","Output":"beta exploded\n"}`,
		`{"Action":"fail","Test":"TestBeta","Elapsed":0.25}`,
		`{"Action":"output","Output":"FAIL\n"}`,
	}, "\n")), &stdout)
	if err != nil {
		t.Fatal(err)
	}
	if len(failures) != 1 || failures[0] != "TestBeta" {
		t.Fatalf("failures = %v, want [TestBeta]", failures)
	}
	for _, marker := range []string{"alpha output", "subtest output", "beta exploded", "FAIL"} {
		if !strings.Contains(stdout.String(), marker) {
			t.Errorf("stdout is missing %q:\n%s", marker, stdout.String())
		}
	}

	alpha, beta := state.Tests[0], state.Tests[1]
	if alpha.Title != "Alpha" || alpha.Status != "pass" || alpha.Elapsed != "1.500" {
		t.Fatalf("alpha entry = %+v", alpha)
	}
	if beta.Status != "fail" || beta.Elapsed != "0.250" {
		t.Fatalf("beta entry = %+v", beta)
	}
	if len(alpha.TestID) != 32 || alpha.TestID == beta.TestID {
		t.Fatalf("executions must get distinct IDs: %q %q", alpha.TestID, beta.TestID)
	}

	log := readFileString(t, filepath.Join(root, "logs", alpha.TestID+".log"))
	if !strings.Contains(log, "alpha output") || !strings.Contains(log, "subtest output") {
		t.Fatalf("subtest output was not folded into its parent log: %q", log)
	}
	if strings.Contains(log, "beta exploded") || strings.Contains(log, "FAIL") {
		t.Fatalf("log picked up output from another test: %q", log)
	}
	record := readRunRecord(t, root, alpha.TestID)
	if record.Name != "TestAlpha" || record.Status != "pass" || record.CompletedAt == "" {
		t.Fatalf("run record = %+v", record)
	}
	if !strings.Contains(record.Command, "TestAlpha") || record.Artifact != "logs/"+alpha.TestID+".log" {
		t.Fatalf("run record cannot be reproduced or found: %+v", record)
	}

	written := readTestStateFile(t, root)
	if len(written.Tests) != 2 || written.Tests[1].Status != "fail" || written.GeneratedAt == "" {
		t.Fatalf("dashboard state was not written: %+v", written)
	}
}

func TestEachRunKeepsItsOwnLog(t *testing.T) {
	root := t.TempDir()
	stream := strings.Join([]string{
		`{"Action":"run","Test":"TestOnly"}`,
		`{"Action":"output","Test":"TestOnly","Output":"EXECUTION\n"}`,
		`{"Action":"pass","Test":"TestOnly","Elapsed":0.1}`,
	}, "\n")

	var ids []string
	for execution := 1; execution <= 2; execution++ {
		state := newTestState([]string{"TestOnly"})
		if _, err := consumeGoTestEvents(root, &state, strings.NewReader(stream), &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, state.Tests[0].TestID)
	}
	if ids[0] == ids[1] {
		t.Fatal("the rerun reused the first execution ID")
	}
	for _, id := range ids {
		if record := readRunRecord(t, root, id); record.TestID != id || record.Status != "pass" {
			t.Fatalf("an earlier run record was overwritten: %+v", record)
		}
		if log := readFileString(t, filepath.Join(root, "logs", id+".log")); log != "EXECUTION\n" {
			t.Fatalf("an earlier run log was overwritten: %q", log)
		}
	}
}

func TestInstallStepsIncludeFrozenRegistryDependencies(t *testing.T) {
	root := newFixtureRoot(t)
	writeFixture(t, filepath.Join(root, "ui", "package-lock.json"), "{}\n")

	withoutRegistry := installSteps(root, "linux")
	if len(withoutRegistry) != 2 {
		t.Fatalf("without registry: got %d steps (%+v), want 2", len(withoutRegistry), withoutRegistry)
	}

	writeFixture(t, filepath.Join(root, "registry", "package.json"), "{}\n")
	withoutLock := installSteps(root, "linux")
	if len(withoutLock) != 3 {
		t.Fatalf("registry without lockfile: got %d steps (%+v), want 3", len(withoutLock), withoutLock)
	}
	if withoutLock[2].name != "pnpm" || strings.Join(withoutLock[2].args, " ") != "install" {
		t.Fatalf("registry without lockfile step = %+v, want pnpm install", withoutLock[2])
	}

	writeFixture(t, filepath.Join(root, "registry", "pnpm-lock.yaml"), "lockfileVersion: '9.0'\n")
	linuxSteps := installSteps(root, "linux")
	if len(linuxSteps) != 3 {
		t.Fatalf("linux steps: got %d (%+v), want 3", len(linuxSteps), linuxSteps)
	}
	if linuxSteps[1].name != "npm" || strings.Join(linuxSteps[1].args, " ") != "ci" {
		t.Fatalf("linux ui step = %+v, want npm ci", linuxSteps[1])
	}
	if linuxSteps[2].dir != filepath.Join(root, "registry") || linuxSteps[2].name != "pnpm" || strings.Join(linuxSteps[2].args, " ") != "install --frozen-lockfile" {
		t.Fatalf("linux registry step = %+v, want pnpm install --frozen-lockfile in registry/", linuxSteps[2])
	}

	winSteps := installSteps(root, "windows")
	if len(winSteps) != 3 {
		t.Fatalf("windows steps: got %d (%+v), want 3", len(winSteps), winSteps)
	}
	if winSteps[1].name != "npm" || strings.Join(winSteps[1].args, " ") != "install" {
		t.Fatalf("windows ui step = %+v, want npm install", winSteps[1])
	}
	if winSteps[2].dir != filepath.Join(root, "registry") || winSteps[2].name != "pnpm" || strings.Join(winSteps[2].args, " ") != "install --frozen-lockfile" {
		t.Fatalf("windows registry step = %+v, want pnpm install --frozen-lockfile in registry/", winSteps[2])
	}
}

func TestCleanRemovesGeneratedState(t *testing.T) {
	root := newFixtureRoot(t)
	archived := filepath.Join(root, "logs", "0123456789abcdef0123456789abcdef.log")
	for _, path := range []string{
		filepath.Join(root, "bin", "dialtone-earth"),
		filepath.Join(root, "deploy", "local", "manifest.json"),
		filepath.Join(root, "ui", "dist", "index.html"),
		filepath.Join(root, "ui", "node_modules", ".marker"),
		filepath.Join(root, stateFile),
		archived,
	} {
		writeFixture(t, path, "generated\n")
	}
	withWorkingDirectory(t, root)

	var stdout, stderr bytes.Buffer
	if code := Run([]string{"clean"}, &stdout, &stderr); code != 0 {
		t.Fatalf("Run(clean) code = %d\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
	}
	for _, path := range []string{
		"bin", "deploy",
		filepath.Join("ui", "dist"),
		filepath.Join("ui", "node_modules"),
		stateFile,
	} {
		if _, err := os.Stat(filepath.Join(root, path)); !os.IsNotExist(err) {
			t.Errorf("generated path still exists: %s (err=%v)", path, err)
		}
	}
	if readFileString(t, archived) != "generated\n" {
		t.Fatal("clean removed an archived run log")
	}
	if !fileExists(filepath.Join(root, "cli_test.go")) {
		t.Fatal("clean removed the test inventory")
	}
}

func TestDashboardReadsGeneratedState(t *testing.T) {
	mainSource := readFileString(t, filepath.Join("ui", "src", "main.ts"))
	viteSource := readFileString(t, filepath.Join("ui", "vite.config.ts"))
	for _, marker := range []string{
		`data-testid="start-tests"`,
		`startButton?.addEventListener("click"`,
		`setInterval(() =>`,
		`statusLabel(test.status)`,
		`elapsedSeconds(test)`,
	} {
		if !strings.Contains(mainSource, marker) {
			t.Errorf("dashboard source is missing %q", marker)
		}
	}
	for _, marker := range []string{
		`pathname === "/api/tests"`,
		`pathname === "/api/tests/run"`,
		`"logs", "state.json"`,
	} {
		if !strings.Contains(viteSource, marker) {
			t.Errorf("dashboard server is missing %q", marker)
		}
	}
	// The dashboard reads generated state and shells out to the CLI. It must
	// never write state itself, or the two could disagree about a run.
	for _, forbidden := range []string{"writeFile(", "rename("} {
		if strings.Contains(viteSource, forbidden) {
			t.Errorf("dashboard server writes test state with %q; only the CLI may", forbidden)
		}
	}
	if strings.Contains(mainSource, `void startAllTests();`) {
		t.Fatal("the dashboard must not start tests while mounting")
	}
}

func TestRootCLIIsStdlibSelfContained(t *testing.T) {
	goModText := readFileString(t, "go.mod")
	modulePath := "github.com/timcash/dialtone-earth"
	if !strings.Contains(goModText, "module "+modulePath) {
		t.Fatalf("unexpected module declaration:\n%s", goModText)
	}
	for _, directive := range []string{"require ", "replace ", "exclude "} {
		if strings.Contains(goModText, "\n"+directive) {
			t.Fatalf("root go.mod must not contain a %s directive:\n%s", strings.TrimSpace(directive), goModText)
		}
	}

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".go" {
			continue
		}
		raw, err := os.ReadFile(entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(token.NewFileSet(), entry.Name(), raw, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range file.Imports {
			importPath, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(strings.Split(importPath, "/")[0], ".") {
				t.Errorf("%s imports non-standard package %q", entry.Name(), importPath)
			}
		}
	}

	viteConfig := readFileString(t, filepath.Join("ui", "vite.config.ts"))
	if strings.Contains(viteConfig, "repoRoot") {
		t.Fatal("the dashboard must invoke this module, not reach up to a parent repository")
	}
	for _, marker := range []string{`spawn("go", ["run", ".", "test"]`, "cwd: commandRoot"} {
		if !strings.Contains(viteConfig, marker) {
			t.Errorf("the dashboard is missing self-contained marker %q", marker)
		}
	}
}

func TestAuthStatusIsExplicitlyUnconfigured(t *testing.T) {
	for _, args := range [][]string{{"auth", "status"}, {"auth", "status", "--json"}} {
		var out, err bytes.Buffer
		if code := Run(args, &out, &err); code != 1 {
			t.Fatalf("%v: code %d, want 1", args, code)
		}
		if !strings.Contains(out.String(), "not_configured") {
			t.Fatalf("missing status: %s", &out)
		}
		if len(args) == 3 {
			var s struct {
				Provider, Target, Kind, Status, NextStep string
				Configured, Verified                     bool
			}
			var fields map[string]any
			if e := json.Unmarshal(out.Bytes(), &fields); e != nil {
				t.Fatal(e)
			}
			if e := json.Unmarshal(out.Bytes(), &s); e != nil {
				t.Fatal(e)
			}
			if s.Configured || s.Verified || s.Provider != "" || s.Target != "" || s.Kind != "" {
				t.Fatalf("false assurance: %+v", s)
			}
			next, ok := fields["next_step"].(string)
			if !ok || next == "" || len(fields) != 7 {
				t.Fatalf("invalid schema: %v", fields)
			}
		}
	}
}

func TestAuthHelpAndUsage(t *testing.T) {
	for _, args := range [][]string{{"auth"}, {"auth", "help"}, {"auth", "--help"}, {"auth", "status", "--help"}} {
		var out, err bytes.Buffer
		if code := Run(args, &out, &err); code != 0 || !strings.Contains(out.String(), "auth status") {
			t.Fatalf("%v: code %d: %s %s", args, code, &out, &err)
		}
	}
	for _, args := range [][]string{{"auth", "login"}, {"auth", "status", "--token", "sentinel-secret"}, {"auth", "status", "extra"}, {"auth", "help", "extra"}, {"auth", "status", "--json=garbage"}} {
		var out, err bytes.Buffer
		if code := Run(args, &out, &err); code != 2 {
			t.Fatalf("%v: code %d, want 2", args, code)
		}
		if strings.Contains(out.String()+err.String(), "sentinel-secret") {
			t.Fatal("echoed argument")
		}
	}
}

func TestAuthStatusIgnoresAmbientCredentialClaims(t *testing.T) {
	t.Setenv("DIALTONE_EARTH_AUTH_TOKEN", "sentinel-secret")
	t.Setenv("DIALTONE_EARTH_AUTH_VERIFIED", "true")
	var out, err bytes.Buffer
	if code := Run([]string{"auth", "status", "--json"}, &out, &err); code != 1 {
		t.Fatal(code)
	}
	if strings.Contains(out.String()+err.String(), "sentinel-secret") || !strings.Contains(out.String(), `"verified":false`) {
		t.Fatal("ambient claim trusted or leaked")
	}
}

// Helpers.

func runAction(t *testing.T, action string, flags ...string) {
	t.Helper()
	src := callerFileLine(2)
	tl := newTestLogger(t)
	t0 := time.Now()
	cmdText := strings.TrimSpace("go run . " + action + " " + strings.Join(flags, " "))
	tl.emit("INFO", src, "step=action cmd=%q", cmdText)
	code := Run(append([]string{action}, flags...), os.Stdout, os.Stderr)
	dur := time.Since(t0).Milliseconds()
	if code != 0 {
		tl.emit("ERROR", src, "step=action cmd=%q expected=exit_0 actual=exit_%d duration_ms=%d total_ms=%d", cmdText, code, dur, dur)
		t.FailNow()
	}
	tl.emit("INFO", src, "step=action cmd=%q status=ok duration_ms=%d total_ms=%d", cmdText, dur, dur)
}

func runTool(t *testing.T, name string, args ...string) {
	t.Helper()
	src := callerFileLine(2)
	tl := newTestLogger(t)
	root, err := projectRoot()
	if err != nil {
		tl.emit("ERROR", src, "step=exec resolve-root error=%v", err)
		t.FailNow()
	}
	runExternalForTest(t, tl, src, root, ".", name, args...)
}

func runToolInDir(t *testing.T, relDir, name string, args ...string) {
	t.Helper()
	src := callerFileLine(2)
	tl := newTestLogger(t)
	root, err := projectRoot()
	if err != nil {
		tl.emit("ERROR", src, "step=exec resolve-root error=%v", err)
		t.FailNow()
	}
	runExternalForTest(t, tl, src, filepath.Join(root, relDir), relDir, name, args...)
}

func runExternalForTest(t *testing.T, tl *testStepLogger, src, dir, relDir, name string, args ...string) {
	t.Helper()
	t0 := time.Now()
	cmdText := strings.TrimSpace(name + " " + strings.Join(args, " "))
	tl.emit("INFO", src, "step=exec dir=%s cmd=%q", relDir, cmdText)
	err := runExternal(dir, os.Stdout, os.Stderr, name, args...)
	dur := time.Since(t0).Milliseconds()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == testSkipExitCode {
			tl.emit("WARN", src, "step=exec dir=%s cmd=%q status=skip duration_ms=%d total_ms=%d", relDir, cmdText, dur, dur)
			t.SkipNow()
		}
		tl.emit("ERROR", src, "step=exec dir=%s cmd=%q expected=exit_0 actual=%q duration_ms=%d total_ms=%d", relDir, cmdText, err.Error(), dur, dur)
		t.FailNow()
	}
	tl.emit("INFO", src, "step=exec dir=%s cmd=%q status=ok duration_ms=%d total_ms=%d", relDir, cmdText, dur, dur)
}

// actionNames reads the Actions block of the help text, so help stays the one
// place every action is listed.
func actionNames(t *testing.T) []string {
	t.Helper()
	var names []string
	listing := false
	for _, line := range strings.Split(usage, "\n") {
		if strings.HasPrefix(line, "Actions:") {
			listing = true
			continue
		}
		if !listing {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			break
		}
		names = append(names, fields[0])
	}
	if len(names) == 0 {
		t.Fatal("the help text has no Actions block")
	}
	return names
}

func newFixtureRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeFixture(t, filepath.Join(root, "go.mod"), "module example.test/dialtone-earth\n")
	writeFixture(t, filepath.Join(root, "cli.go"), "package main\n")
	writeFixture(t, filepath.Join(root, "cli_test.go"), "package main\n")
	writeFixture(t, filepath.Join(root, "ui", "package.json"), "{}\n")
	return root
}

func writeFixture(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
		t.Fatal(err)
	}
}

func withWorkingDirectory(t *testing.T, directory string) {
	t.Helper()
	previous, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(directory); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(previous); err != nil {
			t.Fatal(err)
		}
	})
}

func readFileString(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func readRunRecord(t *testing.T, root, testID string) testRunRecord {
	t.Helper()
	var record testRunRecord
	if err := json.Unmarshal([]byte(readFileString(t, filepath.Join(root, "logs", testID+".json"))), &record); err != nil {
		t.Fatal(err)
	}
	return record
}

func readTestStateFile(t *testing.T, root string) testState {
	t.Helper()
	var state testState
	if err := json.Unmarshal([]byte(readFileString(t, filepath.Join(root, stateFile))), &state); err != nil {
		t.Fatal(err)
	}
	return state
}
