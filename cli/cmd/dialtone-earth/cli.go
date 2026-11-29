package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/timcash/dialtone-earth/cli/internal/config"
	"github.com/timcash/dialtone-earth/cli/internal/runtime"
)

const usage = `usage: dialtone-earth <action> [flags]

Template CLI commands:
  build     Build TypeScript runtime (registry + ui) and Go CLI into dist/ with .sha256
  test      Run existing repository tests and Go CLI tests, writing logs under logs/
  dev       Start the TypeScript runtime and /code route on a loopback port
  serve     Alias for dev
  deploy    Print dry-run deployment plan (changes nothing remote)
  auth      Verify toolchains and ready a fresh local environment (no gh or uv)
  code      Package or serve repository source for the site /code route
  version   Print CLI, runtime, and protocol versions from dialtone-earth.json
  help      Show this help

Legacy root CLI actions (forwarded to root Go module):
  install, lint, format, clean, live, release, plugins, screenshots, diag, alert

Run "dialtone-earth <action> --help" for command flags.
`

var legacyRootActions = map[string]bool{
	"install":     true,
	"lint":        true,
	"format":      true,
	"clean":       true,
	"live":        true,
	"release":     true,
	"plugins":     true,
	"screenshots": true,
	"diag":        true,
	"alert":       true,
}

func isHelp(arg string) bool {
	return arg == "help" || arg == "-h" || arg == "--help"
}

// Run dispatches a CLI invocation and returns the process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || isHelp(args[0]) {
		fmt.Fprint(stdout, usage)
		return 0
	}

	action := args[0]
	rest := args[1:]

	switch action {
	case "build":
		if err := runBuild(rest, stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "dialtone-earth build: %v\n", err)
			return 1
		}
		return 0
	case "test":
		if err := runTest(rest, stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "dialtone-earth test: %v\n", err)
			return 1
		}
		return 0
	case "dev", "serve":
		if err := runDev(rest, stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "dialtone-earth %s: %v\n", action, err)
			return 1
		}
		return 0
	case "deploy":
		if err := runDeploy(rest, stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "dialtone-earth deploy: %v\n", err)
			return 1
		}
		return 0
	case "auth":
		return runAuth(rest, stdout, stderr)
	case "code":
		if err := runCode(rest, stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "dialtone-earth code: %v\n", err)
			return 1
		}
		return 0
	case "version":
		if err := runVersion(stdout); err != nil {
			fmt.Fprintf(stderr, "dialtone-earth version: %v\n", err)
			return 1
		}
		return 0
	default:
		if legacyRootActions[action] {
			if err := runLegacyRootAction(action, rest, stdout, stderr); err != nil {
				fmt.Fprintf(stderr, "dialtone-earth %s: %v\n", action, err)
				return 1
			}
			return 0
		}
		fmt.Fprintf(stderr, "unknown action %q\n\n%s", action, usage)
		return 2
	}
}

func runVersion(stdout io.Writer) error {
	root, err := config.FindRepoRoot("")
	if err != nil {
		return err
	}
	cfg, err := config.Load(root)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s cli=%s runtime=%s (%s) protocol=%d\n",
		cfg.Name, cfg.CLIVersion, cfg.RuntimeVersion, cfg.RuntimeLanguage, cfg.ProtocolVersion)
	return nil
}

func runLegacyRootAction(action string, args []string, stdout, stderr io.Writer) error {
	root, err := config.FindRepoRoot("")
	if err != nil {
		return err
	}
	goArgs := append([]string{"run", ".", action}, args...)
	if err := runtime.RunCommand(root, stdout, stderr, nil, "go", goArgs...); err != nil {
		return fmt.Errorf("root action %s failed: %w", strings.TrimSpace(action), err)
	}
	return nil
}
