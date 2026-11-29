package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/timcash/dialtone-earth/cli/internal/config"
)

const authUsage = `usage: dialtone-earth auth [check|init|status] [--json]
       dialtone-earth auth help

Ready a fresh local development environment by validating dialtone-earth.json,
verifying required toolchains (go, node, npm, git) without gh or uv, and ensuring
local workspace directories (dist/, logs/) are initialized. Never reads, prints,
or echoes credentials or tokens.
`

type authReport struct {
	Repo            string             `json:"repo"`
	Ready           bool               `json:"ready"`
	ConfigPath      string             `json:"config_path"`
	ConfigValid     bool               `json:"config_valid"`
	RuntimeLanguage string             `json:"runtime_language"`
	RuntimePath     string             `json:"runtime_path"`
	ProtocolVersion int                `json:"protocol_version"`
	DistReady       bool               `json:"dist_ready"`
	LogsReady       bool               `json:"logs_ready"`
	Lockfiles       map[string]bool    `json:"lockfiles"`
	Toolchains      []config.ToolCheck `json:"toolchains"`
	NoGHOrUV        bool               `json:"no_gh_or_uv"`
	NextStep        string             `json:"next_step,omitempty"`
}

func runAuth(args []string, stdout, stderr io.Writer) int {
	sub := "check"
	flagArgs := args
	if len(args) > 0 {
		if isHelp(args[0]) {
			fmt.Fprint(stdout, authUsage)
			return 0
		}
		switch args[0] {
		case "check", "init", "status":
			sub = args[0]
			flagArgs = args[1:]
		default:
			if args[0][0] != '-' {
				// Do not echo unknown arguments in case a secret was accidentally passed.
				fmt.Fprint(stderr, authUsage)
				return 2
			}
		}
	}
	if len(flagArgs) > 0 && isHelp(flagArgs[0]) {
		fmt.Fprint(stdout, authUsage)
		return 0
	}

	fs := flag.NewFlagSet("auth "+sub, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	jsonOut := fs.Bool("json", false, "Emit non-secret environment readiness report as JSON")
	if err := fs.Parse(flagArgs); err != nil || fs.NArg() != 0 {
		fmt.Fprint(stderr, authUsage)
		return 2
	}

	root, err := config.FindRepoRoot("")
	if err != nil {
		fmt.Fprintf(stderr, "dialtone-earth auth: %v\n", err)
		return 1
	}
	cfg, err := config.Load(root)
	if err != nil {
		fmt.Fprintf(stderr, "dialtone-earth auth: %v\n", err)
		return 1
	}

	distOK := os.MkdirAll(config.DistDir(root), 0o755) == nil
	logsOK := os.MkdirAll(config.LogsDir(root), 0o755) == nil

	checks := []config.ToolCheck{
		config.CheckTool("go", true, "version"),
		config.CheckTool("node", true, "-v"),
		config.CheckTool("npm", true, "-v"),
		config.CheckTool("git", true, "--version"),
		config.CheckTool("pnpm", false, "--version"),
	}

	ready := distOK && logsOK
	var missing []string
	for _, tc := range checks {
		if tc.Required && (!tc.Found || tc.Version == "") {
			ready = false
			missing = append(missing, tc.Name)
		}
	}

	lockfiles := map[string]bool{
		filepath.ToSlash(filepath.Join(cfg.RuntimePath, "pnpm-lock.yaml")): fileExists(filepath.Join(cfg.RuntimeDir(root), "pnpm-lock.yaml")),
	}
	if cfg.UIPath != "" {
		lockfiles[filepath.ToSlash(filepath.Join(cfg.UIPath, "package-lock.json"))] = fileExists(filepath.Join(cfg.UIDir(root), "package-lock.json"))
	}

	next := "Environment ready. Run `dialtone-earth build` or `dialtone-earth test`."
	if !ready {
		next = fmt.Sprintf("Install missing required toolchains (%v) and re-run `dialtone-earth auth`.", missing)
	}

	report := authReport{
		Repo:            cfg.Name,
		Ready:           ready,
		ConfigPath:      config.ManifestFile,
		ConfigValid:     true,
		RuntimeLanguage: cfg.RuntimeLanguage,
		RuntimePath:     cfg.RuntimePath,
		ProtocolVersion: cfg.ProtocolVersion,
		DistReady:       distOK,
		LogsReady:       logsOK,
		Lockfiles:       lockfiles,
		Toolchains:      checks,
		NoGHOrUV:        true,
		NextStep:        next,
	}

	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintln(stderr, "dialtone-earth auth: failed to encode report")
			return 1
		}
	} else {
		fmt.Fprintf(stdout, "auth (%s): ready=%t repo=%s runtime=%s (%s) protocol=%d\n",
			sub, report.Ready, report.Repo, report.RuntimeLanguage, report.RuntimePath, report.ProtocolVersion)
		fmt.Fprintf(stdout, "  config: %s (valid=%t)\n", report.ConfigPath, report.ConfigValid)
		fmt.Fprintf(stdout, "  dirs:   dist=%t logs=%t\n", report.DistReady, report.LogsReady)
		for _, tc := range report.Toolchains {
			reqLabel := "optional"
			if tc.Required {
				reqLabel = "required"
			}
			if tc.Found {
				fmt.Fprintf(stdout, "  tool:   %-6s %-8s ok (%s)\n", tc.Name, reqLabel, tc.Version)
			} else {
				fmt.Fprintf(stdout, "  tool:   %-6s %-8s missing\n", tc.Name, reqLabel)
			}
		}
		fmt.Fprintf(stdout, "  next:   %s\n", report.NextStep)
	}

	if !ready {
		return 1
	}
	return 0
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
