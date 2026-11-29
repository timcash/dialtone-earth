package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

var runnerConsoleStrictRe = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}[+-]\d\d:\d\d (DEBUG|INFO|WARN|ERROR) [^ ]+:\d+ .+$`)

func assertEveryConsoleLineMatchesTimFormat(t *testing.T, label, output string) []string {
	t.Helper()
	if strings.TrimSpace(output) == "" {
		t.Fatalf("%s: expected non-empty console output", label)
	}
	trimmed := strings.TrimSuffix(output, "\n")
	lines := strings.Split(trimmed, "\n")
	for i, line := range lines {
		if !runnerConsoleStrictRe.MatchString(line) {
			t.Errorf("%s: line %d does not match Tim's console format:\n  got: %q", label, i+1, line)
		}
	}
	return lines
}

func TestRunnerConsoleSummaryFormatAndErrorLevel(t *testing.T) {
	t.Run("passing summary uses INFO and key-value fields", func(t *testing.T) {
		state := testState{}
		for i := 0; i < 58; i++ {
			state.Tests = append(state.Tests, testEntry{Name: "TestPass", Status: "pass"})
		}
		for i := 0; i < 12; i++ {
			state.Tests = append(state.Tests, testEntry{Name: "TestSkip", Status: "skip"})
		}
		var out bytes.Buffer
		printTestSummary(&out, &state, 17480*time.Millisecond)
		lines := assertEveryConsoleLineMatchesTimFormat(t, "pass-summary", out.String())
		if len(lines) != 1 {
			t.Fatalf("expected 1 summary line, got %d:\n%s", len(lines), out.String())
		}
		for _, want := range []string{
			" INFO test_runs.go:",
			" summary ",
			"pass=58",
			"fail=0",
			"skip=12",
			"total=70",
			"elapsed_ms=17480",
			"state=logs/state.json",
		} {
			if !strings.Contains(lines[0], want) {
				t.Errorf("summary line missing %q:\n  %s", want, lines[0])
			}
		}
	})

	t.Run("failing summary uses ERROR and logs each failed test with source and log path", func(t *testing.T) {
		state := testState{
			Tests: []testEntry{
				{Name: "TestPassOne", Status: "pass", Source: "cli_test.go:10", TestID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
				{Name: "TestFailOne", Status: "fail", Source: "cli_test.go:42", TestID: "11111111111111111111111111111111"},
				{Name: "TestSkipOne", Status: "skip", Source: "cli_test.go:77", TestID: "22222222222222222222222222222222"},
				{Name: "TestFailTwo", Status: "fail", Source: "registry_test.go:88", TestID: "33333333333333333333333333333333"},
			},
		}
		var out bytes.Buffer
		printTestSummary(&out, &state, 2500*time.Millisecond)
		lines := assertEveryConsoleLineMatchesTimFormat(t, "fail-summary", out.String())
		if len(lines) != 3 {
			t.Fatalf("expected 3 lines (summary + 2 failures), got %d:\n%s", len(lines), out.String())
		}
		for _, want := range []string{
			" ERROR test_runs.go:",
			" summary ",
			"pass=1",
			"fail=2",
			"skip=1",
			"total=4",
			"elapsed_ms=2500",
			"state=logs/state.json",
		} {
			if !strings.Contains(lines[0], want) {
				t.Errorf("fail summary missing %q:\n  %s", want, lines[0])
			}
		}
		for _, want := range []string{" ERROR test_runs.go:", "TestFailOne", "cli_test.go:42", "logs/11111111111111111111111111111111.log"} {
			if !strings.Contains(lines[1], want) {
				t.Errorf("failed test line 1 missing %q:\n  %s", want, lines[1])
			}
		}
		for _, want := range []string{" ERROR test_runs.go:", "TestFailTwo", "registry_test.go:88", "logs/33333333333333333333333333333333.log"} {
			if !strings.Contains(lines[2], want) {
				t.Errorf("failed test line 2 missing %q:\n  %s", want, lines[2])
			}
		}
	})
}

func TestRunnerConsoleOutputMatchesTimFormatAcrossPaths(t *testing.T) {
	t.Run("consumeGoTestEvents formats every console line and preserves passthrough", func(t *testing.T) {
		root := t.TempDir()
		writeFixture(t, filepath.Join(root, "sample_test.go"), "package main\n\nfunc TestConsoleSample() {}\n")
		state := newTestState([]string{"TestConsoleSample"})
		stream := strings.Join([]string{
			`non-json runner line from go toolchain`,
			`{"Time":"2026-11-28T19:30:01.100-08:00","Action":"run","Test":"TestConsoleSample"}`,
			`{"Time":"2026-11-28T19:30:01.110-08:00","Action":"output","Test":"TestConsoleSample","Output":"=== RUN   TestConsoleSample\n"}`,
			`{"Time":"2026-11-28T19:30:01.120-08:00","Action":"output","Test":"TestConsoleSample","Output":"2026-11-28T19:30:01.120-08:00 INFO registry/scripts/qa-prod-smoke.mjs:44 step=health status=200\n"}`,
			`{"Time":"2026-11-28T19:30:01.130-08:00","Action":"output","Test":"TestConsoleSample","Output":"Authorization: Bearer secret_console_tok_123456\n"}`,
			`{"Time":"2026-11-28T19:30:01.200-08:00","Action":"output","Test":"TestConsoleSample","Output":"--- PASS: TestConsoleSample (0.10s)\n"}`,
			`{"Time":"2026-11-28T19:30:01.201-08:00","Action":"pass","Test":"TestConsoleSample","Elapsed":0.1}`,
			`{"Time":"2026-11-28T19:30:01.205-08:00","Action":"output","Output":"PASS\n"}`,
			`{"Time":"2026-11-28T19:30:01.206-08:00","Action":"output","Output":"ok  \tgithub.com/timcash/dialtone-earth\t0.250s\n"}`,
		}, "\n")
		var stdout bytes.Buffer
		failures, err := consumeGoTestEvents(root, &state, strings.NewReader(stream), &stdout)
		if err != nil {
			t.Fatal(err)
		}
		if len(failures) != 0 {
			t.Fatalf("unexpected failures: %v", failures)
		}
		assertEveryConsoleLineMatchesTimFormat(t, "consumeGoTestEvents", stdout.String())
		if !strings.Contains(stdout.String(), "2026-11-28T19:30:01.120-08:00 INFO registry/scripts/qa-prod-smoke.mjs:44 step=health status=200") {
			t.Errorf("already-formatted child line was not passed through:\n%s", stdout.String())
		}
		if strings.Contains(stdout.String(), "secret_console_tok_123456") {
			t.Fatalf("secret leaked into console stdout:\n%s", stdout.String())
		}
		// Linked per-test log file remains unchanged in Tim's format.
		perTestLog := readFileString(t, filepath.Join(root, "logs", state.Tests[0].TestID+".log"))
		assertEveryConsoleLineMatchesTimFormat(t, "per-test-log", perTestLog)
	})

	t.Run("printDiagSummary formats checks and summary with ERROR on failure", func(t *testing.T) {
		report := &DiagLoopReport{
			LoopID:     "20261128-200000Z-abc123",
			Status:     "fail",
			RunnerNode: "legion",
			DurationMs: 4321,
			Summary:    DiagSummary{Total: 3, Passed: 1, Failed: 1, Skipped: 1},
			Checks: []DiagCheckResult{
				{CheckID: "http.earth", Status: DiagStatusPass, DurationMs: 55, TestID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Summary: "200 OK"},
				{CheckID: "metal.node.rosie", Status: DiagStatusFail, DurationMs: 1200, TestID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Summary: "dial timeout", TaskID: "T-42", TaskAction: "created"},
				{CheckID: "gb35.channels", Status: DiagStatusSkipped, DurationMs: 0, TestID: "cccccccccccccccccccccccccccccccc", Summary: "skipped offline"},
			},
		}
		var out bytes.Buffer
		printDiagSummary(&out, report, "http://127.0.0.1:5174")
		lines := assertEveryConsoleLineMatchesTimFormat(t, "printDiagSummary-fail", out.String())
		if len(lines) != 4 {
			t.Fatalf("expected 4 lines (3 checks + summary), got %d:\n%s", len(lines), out.String())
		}
		if !strings.Contains(lines[1], " ERROR diag.go:") || !strings.Contains(lines[1], "logs/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.log") {
			t.Errorf("failed diag check line missing ERROR or log path:\n  %s", lines[1])
		}
		if !strings.Contains(lines[2], " WARN diag.go:") {
			t.Errorf("skipped diag check line should be WARN:\n  %s", lines[2])
		}
		summaryLine := lines[3]
		for _, want := range []string{" ERROR diag.go:", "diag summary ", "pass=1", "fail=1", "skip=1", "total=3", "elapsed_ms=4321"} {
			if !strings.Contains(summaryLine, want) {
				t.Errorf("diag summary missing %q:\n  %s", want, summaryLine)
			}
		}

		report.Status = "pass"
		report.Summary.Failed = 0
		report.Summary.Passed = 2
		report.Checks = report.Checks[:1]
		out.Reset()
		printDiagSummary(&out, report, "http://127.0.0.1:5174")
		passLines := assertEveryConsoleLineMatchesTimFormat(t, "printDiagSummary-pass", out.String())
		if !strings.Contains(passLines[len(passLines)-1], " INFO diag.go:") {
			t.Errorf("passing diag summary should be INFO:\n  %s", passLines[len(passLines)-1])
		}
	})

	t.Run("consoleLineWriter wraps raw child lines, passes through Tim lines, and redacts secrets", func(t *testing.T) {
		var out bytes.Buffer
		w := newConsoleLineWriter(&out, "", "INFO", "cli.go:267")
		_, _ = w.Write([]byte("vite v5.0.0 building for production...\n"))
		_, _ = w.Write([]byte("2026-11-28T19:33:51.519-08:00 INFO registry/scripts/qa-prod-smoke.mjs:99 step=smoke ok=true\n"))
		_, _ = w.Write([]byte("Cookie: dialtone_session=super_secret_cookie_value_999\n"))
		_, _ = w.Write([]byte("magic https://metal.dialtone.earth/auth/verify?token=one_time_secret_777\n"))
		_, _ = w.Write([]byte("trailing partial line without newline"))
		w.Flush()

		lines := assertEveryConsoleLineMatchesTimFormat(t, "consoleLineWriter", out.String())
		if len(lines) != 5 {
			t.Fatalf("expected 5 formatted lines, got %d:\n%s", len(lines), out.String())
		}
		if !strings.Contains(lines[0], " INFO cli.go:267 vite v5.0.0 building for production...") {
			t.Errorf("unexpected raw child line format: %s", lines[0])
		}
		if lines[1] != "2026-11-28T19:33:51.519-08:00 INFO registry/scripts/qa-prod-smoke.mjs:99 step=smoke ok=true" {
			t.Errorf("already-Tim child line was altered: %s", lines[1])
		}
		if strings.Contains(out.String(), "super_secret_cookie_value_999") || strings.Contains(out.String(), "one_time_secret_777") {
			t.Fatalf("secret leaked through consoleLineWriter:\n%s", out.String())
		}
	})

	t.Run("runner error, live summary, and promote pipeline lines match Tim format", func(t *testing.T) {
		t.Setenv(testRunEnv, "1")
		var out, errBuf bytes.Buffer
		if code := Run([]string{"test"}, &out, &errBuf); code == 0 {
			t.Fatal("expected non-zero exit when nested test run is blocked")
		}
		assertEveryConsoleLineMatchesTimFormat(t, "Run-test-error", errBuf.String())

		out.Reset()
		banner := "live test banner"
		printLiveStateSummary(&out, "https://dialtone.earth/api/live", liveSiteState{Revision: 7, Banner: &banner})
		assertEveryConsoleLineMatchesTimFormat(t, "printLiveStateSummary", out.String())

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"channels":{"test":{"tag":"v0.6.1"},"latest":{"tag":"v0.6.1"}}}`))
		}))
		defer srv.Close()
		out.Reset()
		if tag := promoteTestReleaseChannelToLatest(srv.URL, "", &out); tag != "v0.6.1" {
			t.Fatalf("tag = %q, want v0.6.1", tag)
		}
		assertEveryConsoleLineMatchesTimFormat(t, "promoteTestReleaseChannelToLatest", out.String())
	})
}
