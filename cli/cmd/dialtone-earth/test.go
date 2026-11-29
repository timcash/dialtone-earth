package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/timcash/dialtone-earth/cli/internal/config"
	"github.com/timcash/dialtone-earth/cli/internal/logs"
	"github.com/timcash/dialtone-earth/cli/internal/runtime"
)

const testRecursionEnv = "DIALTONE_EARTH_CLI_TEST_RUN"

const testUsage = `usage: dialtone-earth test [--filter <regexp>] [--list] [--cli-only]

Run the repository's existing TypeScript/Go test suites plus the new cli/ Go tests,
writing redacted structured logs under logs/.
`

type testStep struct {
	name    string
	dir     string
	cmd     string
	args    []string
	extra   []string
	isGo    bool
}

func runTest(args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 && isHelp(args[0]) {
		fmt.Fprint(stdout, testUsage)
		return nil
	}
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	filter := fs.String("filter", "", "Regular expression passed to Go -run")
	listOnly := fs.Bool("list", false, "List test suites without running them")
	cliOnly := fs.Bool("cli-only", false, "Run only the cli/ Go tests")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("test accepts no positional arguments; use --filter <regexp>")
	}
	if os.Getenv(testRecursionEnv) != "" {
		return errors.New("dialtone-earth test is already running; refusing recursive invocation")
	}

	root, err := config.FindRepoRoot("")
	if err != nil {
		return err
	}
	cfg, err := config.Load(root)
	if err != nil {
		return err
	}

	steps := buildTestSteps(root, cfg, strings.TrimSpace(*filter), *cliOnly)
	if *listOnly {
		for _, s := range steps {
			fmt.Fprintf(stdout, "%s: %s %s\n", s.name, s.cmd, strings.Join(s.args, " "))
		}
		return nil
	}

	logsDir := config.LogsDir(root)
	runLog, err := logs.OpenRunLog(logsDir, "cli-test", stdout)
	if err != nil {
		return err
	}
	startedAt := time.Now().UTC()
	relLog, relErr := filepath.Rel(root, runLog.Path())
	if relErr != nil {
		relLog = filepath.Base(runLog.Path())
	}
	relLog = filepath.ToSlash(relLog)

	runLog.Logf("INFO", "test.go:1", "starting test run repo=%s suites=%d log=%s", cfg.Name, len(steps), relLog)

	if !*cliOnly {
		outW := runLog.LineWriter("INFO", "runtime.go")
		errW := runLog.LineWriter("WARN", "runtime.go")
		depErr := runtime.EnsureNodeDeps(root, cfg, outW, errW)
		outW.Flush()
		errW.Flush()
		if depErr != nil {
			runLog.Logf("ERROR", "test.go:1", "dependency check failed: %v", depErr)
			_ = runLog.Close("cli-test-latest.log")
			return depErr
		}
	}

	var outcomes []logs.StepOutcome
	var firstErr error
	for _, s := range steps {
		cmdLine := strings.TrimSpace(s.cmd + " " + strings.Join(s.args, " "))
		runLog.Logf("INFO", "test.go:1", "suite=%s start cmd=%q", s.name, cmdLine)
		t0 := time.Now()
		outW := runLog.LineWriter("INFO", s.name)
		errW := runLog.LineWriter("WARN", s.name)
		stepErr := runtime.RunCommand(s.dir, outW, errW, s.extra, s.cmd, s.args...)
		outW.Flush()
		errW.Flush()
		dur := time.Since(t0).Milliseconds()

		outcome := logs.StepOutcome{
			Name:       s.name,
			Command:    cmdLine,
			Status:     "pass",
			DurationMS: dur,
		}
		if stepErr != nil {
			outcome.Status = "fail"
			outcome.Error = stepErr.Error()
			runLog.Logf("ERROR", "test.go:1", "suite=%s status=fail duration_ms=%d error=%v", s.name, dur, stepErr)
			if firstErr == nil {
				firstErr = fmt.Errorf("suite %s failed: %w", s.name, stepErr)
			}
		} else {
			runLog.Logf("INFO", "test.go:1", "suite=%s status=pass duration_ms=%d", s.name, dur)
		}
		outcomes = append(outcomes, outcome)
	}

	status := "pass"
	if firstErr != nil {
		status = "fail"
	}
	runLog.Logf("INFO", "test.go:1", "finished test run status=%s log=%s", status, relLog)
	if closeErr := runLog.Close("cli-test-latest.log"); closeErr != nil && firstErr == nil {
		firstErr = closeErr
	}

	summary := logs.SuiteSummary{
		RunID:       strings.TrimSuffix(filepath.Base(runLog.Path()), ".log"),
		StartedAt:   startedAt.Format(time.RFC3339),
		CompletedAt: time.Now().UTC().Format(time.RFC3339),
		Status:      status,
		LogFile:     relLog,
		Steps:       outcomes,
	}
	if sumErr := logs.WriteSummary(logsDir, "cli-test-latest.json", summary); sumErr != nil && firstErr == nil {
		firstErr = sumErr
	}
	return firstErr
}

func buildTestSteps(root string, cfg config.RepoConfig, filter string, cliOnly bool) []testStep {
	goArgs := []string{"test", "-count=1"}
	if filter != "" {
		goArgs = append(goArgs, "-run", filter)
	}
	goArgs = append(goArgs, "./...")

	steps := []testStep{
		{
			name:  "cli-go-tests",
			dir:   filepath.Join(root, "cli"),
			cmd:   "go",
			args:  goArgs,
			extra: []string{testRecursionEnv + "=1"},
			isGo:  true,
		},
	}
	if cliOnly {
		return steps
	}

	if filter == "" {
		steps = append(steps, testStep{
			name: "registry-ts-tests",
			dir:  root,
			cmd:  "npm",
			args: []string{"--prefix", cfg.RuntimePath, "test"},
		})
		if cfg.UIPath != "" {
			steps = append(steps, testStep{
				name: "ui-ts-tests",
				dir:  root,
				cmd:  "npm",
				args: []string{"--prefix", cfg.UIPath, "test"},
			})
		}
	}

	rootGoArgs := []string{"test", "-count=1"}
	if filter != "" {
		rootGoArgs = append(rootGoArgs, "-run", filter)
	}
	rootGoArgs = append(rootGoArgs, "./...")
	steps = append(steps, testStep{
		name:  "root-go-tests",
		dir:   root,
		cmd:   "go",
		args:  rootGoArgs,
		extra: []string{testRecursionEnv + "=1"},
		isGo:  true,
	})
	return steps
}
