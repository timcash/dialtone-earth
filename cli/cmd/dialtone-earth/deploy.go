package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/timcash/dialtone-earth/cli/internal/config"
)

const deployUsage = `usage: dialtone-earth deploy [--dry-run] [--json]

Dry-run only deployment planner. Prints the build, verification, and Cloudflare
Workers deployment plan without executing any remote change.
`

type deployPlan struct {
	Repo            string       `json:"repo"`
	Mode            string       `json:"mode"`
	RemoteChanges   bool         `json:"remote_changes"`
	RuntimeLanguage string       `json:"runtime_language"`
	RuntimePath     string       `json:"runtime_path"`
	WranglerConfig  string       `json:"wrangler_config"`
	DistDir         string       `json:"dist_dir"`
	CodeRoute       string       `json:"code_route"`
	Steps           []deployStep `json:"steps"`
}

type deployStep struct {
	Order   int    `json:"order"`
	Name    string `json:"name"`
	Command string `json:"command"`
	Action  string `json:"action"`
}

func runDeploy(args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 && isHelp(args[0]) {
		fmt.Fprint(stdout, deployUsage)
		return nil
	}
	fs := flag.NewFlagSet("deploy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dryRun := fs.Bool("dry-run", true, "Print deployment plan without modifying remote state (always true)")
	jsonOut := fs.Bool("json", false, "Emit dry-run deployment plan as JSON")
	live := fs.Bool("live", false, "Disabled: template deploy is strictly dry-run only")
	apply := fs.Bool("apply", false, "Disabled: template deploy is strictly dry-run only")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("deploy accepts no positional arguments")
	}
	if *live || *apply || !*dryRun {
		return errors.New("deploy is strictly dry-run only; remote deploys and hosted changes are disabled")
	}

	root, err := config.FindRepoRoot("")
	if err != nil {
		return err
	}
	cfg, err := config.Load(root)
	if err != nil {
		return err
	}

	wranglerRel := filepath.ToSlash(filepath.Join(cfg.RuntimePath, "wrangler.jsonc"))
	if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(wranglerRel))); err != nil {
		wranglerRel = "(not found)"
	}

	plan := deployPlan{
		Repo:            cfg.Name,
		Mode:            "dry-run",
		RemoteChanges:   false,
		RuntimeLanguage: cfg.RuntimeLanguage,
		RuntimePath:     cfg.RuntimePath,
		WranglerConfig:  wranglerRel,
		DistDir:         "dist/",
		CodeRoute:       cfg.CodeRoute,
		Steps: []deployStep{
			{
				Order:   1,
				Name:    "verify-environment",
				Command: "dialtone-earth auth",
				Action:  "Verify Go, Node, npm, git toolchains and dialtone-earth.json config",
			},
			{
				Order:   2,
				Name:    "build-runtime-and-checksums",
				Command: "dialtone-earth build",
				Action:  "Build TypeScript registry/ and ui/ assets, Go CLI binary, /code bundle, and dist/*.sha256",
			},
			{
				Order:   3,
				Name:    "run-tests",
				Command: "dialtone-earth test",
				Action:  "Execute cli/ Go tests, registry/ and ui/ TypeScript tests, and root Go tests; write logs/",
			},
			{
				Order:   4,
				Name:    "package-code-route",
				Command: "dialtone-earth code package",
				Action:  "Generate /code source index, manifest.json, and source.tar.gz + .sha256 in dist/code/",
			},
			{
				Order:   5,
				Name:    "remote-publish-skipped",
				Command: "wrangler deploy (skipped in dry-run)",
				Action:  "Dry-run only: would publish registry/dist and worker via " + wranglerRel + "; no remote changes performed",
			},
		},
	}

	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(plan)
	}

	fmt.Fprintf(stdout, "deploy plan (%s, mode=%s, remote_changes=%t)\n", plan.Repo, plan.Mode, plan.RemoteChanges)
	fmt.Fprintf(stdout, "  runtime:  %s (%s)\n", plan.RuntimeLanguage, plan.RuntimePath)
	fmt.Fprintf(stdout, "  wrangler: %s\n", plan.WranglerConfig)
	fmt.Fprintf(stdout, "  outputs:  %s\n", plan.DistDir)
	fmt.Fprintf(stdout, "  code:     %s\n", plan.CodeRoute)
	for _, s := range plan.Steps {
		fmt.Fprintf(stdout, "  %d. [%s] %s -> %s\n", s.Order, s.Name, s.Command, s.Action)
	}
	fmt.Fprintln(stdout, "dry-run only: no remote resources, routes, storage, domains, or account settings were modified.")
	return nil
}
