package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	goruntime "runtime"
	"time"

	"github.com/timcash/dialtone-earth/cli/internal/config"
	"github.com/timcash/dialtone-earth/cli/internal/runtime"
)

const buildUsage = `usage: dialtone-earth build [--json]

Build the TypeScript runtime (registry/ and ui/ via existing npm and tsc scripts),
compile the Go CLI binary, package the /code source bundle, and write outputs
plus .sha256 checksums under dist/.
`

type buildManifest struct {
	Name            string                  `json:"name"`
	RuntimeLanguage string                  `json:"runtime_language"`
	RuntimePath     string                  `json:"runtime_path"`
	CLIVersion      string                  `json:"cli_version"`
	RuntimeVersion  string                  `json:"runtime_version"`
	ProtocolVersion int                     `json:"protocol_version"`
	GOOS            string                  `json:"goos"`
	GOARCH          string                  `json:"goarch"`
	BuiltAtUTC      string                  `json:"built_at_utc"`
	CLIBinary       string                  `json:"cli_binary"`
	CLIBinarySHA256 string                  `json:"cli_binary_sha256"`
	RuntimeDist     string                  `json:"runtime_dist"`
	UIDist          string                  `json:"ui_dist,omitempty"`
	CodeRoute       string                  `json:"code_route"`
	CodeArchive     string                  `json:"code_archive"`
	CodeSHA256      string                  `json:"code_sha256"`
	ChecksumsFile   string                  `json:"checksums_file"`
	Artifacts       []runtime.ChecksumEntry `json:"artifacts"`
}

func runBuild(args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 && isHelp(args[0]) {
		fmt.Fprint(stdout, buildUsage)
		return nil
	}
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "Emit build manifest as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("build accepts no positional arguments")
	}

	root, err := config.FindRepoRoot("")
	if err != nil {
		return err
	}
	cfg, err := config.Load(root)
	if err != nil {
		return err
	}
	stepOut := stdout
	if *jsonOut {
		stepOut = stderr
	}

	if err := runtime.EnsureNodeDeps(root, cfg, stepOut, stderr); err != nil {
		return err
	}

	// 1. Build the TypeScript web runtime and 3D globe via existing npm + tsc scripts.
	fmt.Fprintf(stepOut, "build: typescript runtime (%s)\n", cfg.RuntimePath)
	if err := runtime.RunCommand(root, stepOut, stderr, nil, "npm", "--prefix", cfg.RuntimePath, "run", "build"); err != nil {
		return fmt.Errorf("runtime build failed: %w", err)
	}

	// 2. Build the companion TypeScript test dashboard UI if present.
	uiBuilt := false
	if cfg.UIPath != "" {
		fmt.Fprintf(stepOut, "build: typescript ui (%s)\n", cfg.UIPath)
		if err := runtime.RunCommand(root, stepOut, stderr, nil, "npm", "--prefix", cfg.UIPath, "run", "build"); err != nil {
			return fmt.Errorf("ui build failed: %w", err)
		}
		uiBuilt = true
	}

	// 3. Prepare dist/ and compile the Go CLI binary into dist/.
	distDir := config.DistDir(root)
	if err := os.MkdirAll(distDir, 0o755); err != nil {
		return fmt.Errorf("create dist dir: %w", err)
	}
	binName := config.BinaryName(cfg.Name)
	binPath := filepath.Join(distDir, binName)
	tmpBinPath := binPath + ".new"
	fmt.Fprintf(stepOut, "build: go cli (%s)\n", binName)
	if err := runtime.RunCommand(filepath.Join(root, "cli"), stepOut, stderr, nil, "go", "build", "-o", tmpBinPath, "./cmd/dialtone-earth"); err != nil {
		_ = os.Remove(tmpBinPath)
		return fmt.Errorf("go cli build failed: %w", err)
	}
	if err := replaceBinaryAtomically(tmpBinPath, binPath); err != nil {
		_ = os.Remove(tmpBinPath)
		return fmt.Errorf("install built cli binary: %w", err)
	}
	binSHA, err := runtime.WriteSHA256File(binPath)
	if err != nil {
		return fmt.Errorf("checksum cli binary: %w", err)
	}

	// 4. Copy built TypeScript outputs under dist/.
	runtimeDst := filepath.Join(distDir, cfg.RuntimePath)
	_ = os.RemoveAll(runtimeDst)
	if err := runtime.CopyDir(filepath.Join(cfg.RuntimeDir(root), "dist"), runtimeDst); err != nil {
		return fmt.Errorf("copy runtime dist: %w", err)
	}
	uiDistRel := ""
	if uiBuilt {
		uiDst := filepath.Join(distDir, cfg.UIPath)
		_ = os.RemoveAll(uiDst)
		if err := runtime.CopyDir(filepath.Join(cfg.UIDir(root), "dist"), uiDst); err != nil {
			return fmt.Errorf("copy ui dist: %w", err)
		}
		uiDistRel = filepath.ToSlash(filepath.Join("dist", cfg.UIPath))
	}

	// 5. Package repository source for /code under dist/code/.
	codeDir := filepath.Join(distDir, "code")
	_ = os.RemoveAll(codeDir)
	codeRes, err := runtime.PackageCode(root, cfg, codeDir)
	if err != nil {
		return fmt.Errorf("package /code bundle: %w", err)
	}

	// 6. Write combined SHA-256 checksums and build manifest under dist/.
	manifestPath := filepath.Join(distDir, "manifest.json")
	entries, err := runtime.WriteDirChecksums(distDir, "SHA256SUMS.sha256")
	if err != nil {
		return fmt.Errorf("write dist checksums: %w", err)
	}

	manifest := buildManifest{
		Name:            cfg.Name,
		RuntimeLanguage: cfg.RuntimeLanguage,
		RuntimePath:     cfg.RuntimePath,
		CLIVersion:      cfg.CLIVersion,
		RuntimeVersion:  cfg.RuntimeVersion,
		ProtocolVersion: cfg.ProtocolVersion,
		GOOS:            goruntime.GOOS,
		GOARCH:          goruntime.GOARCH,
		BuiltAtUTC:      time.Now().UTC().Format(time.RFC3339),
		CLIBinary:       filepath.ToSlash(filepath.Join("dist", binName)),
		CLIBinarySHA256: binSHA,
		RuntimeDist:     filepath.ToSlash(filepath.Join("dist", cfg.RuntimePath)),
		UIDist:          uiDistRel,
		CodeRoute:       codeRes.Route,
		CodeArchive:     filepath.ToSlash(filepath.Join("dist", "code", "source.tar.gz")),
		CodeSHA256:      codeRes.ArchiveSHA256,
		ChecksumsFile:   "dist/SHA256SUMS.sha256",
		Artifacts:       entries,
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(manifestPath, append(raw, '\n'), 0o644); err != nil {
		return err
	}
	if _, err := runtime.WriteSHA256File(manifestPath); err != nil {
		return err
	}
	// Refresh combined SHA256SUMS.sha256 to include manifest.json as well.
	entries, err = runtime.WriteDirChecksums(distDir, "SHA256SUMS.sha256")
	if err != nil {
		return err
	}
	manifest.Artifacts = entries

	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(manifest)
	}

	fmt.Fprintf(stdout, "build ok: %s -> dist/ (%d files hashed in dist/SHA256SUMS.sha256)\n", cfg.Name, len(entries))
	fmt.Fprintf(stdout, "  cli binary:   %s (sha256 %s)\n", manifest.CLIBinary, binSHA[:16])
	fmt.Fprintf(stdout, "  runtime dist: %s\n", manifest.RuntimeDist)
	if manifest.UIDist != "" {
		fmt.Fprintf(stdout, "  ui dist:      %s\n", manifest.UIDist)
	}
	fmt.Fprintf(stdout, "  code bundle:  %s (sha256 %s)\n", manifest.CodeArchive, codeRes.ArchiveSHA256[:16])
	return nil
}

func replaceBinaryAtomically(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	backup := dst + ".old"
	_ = os.Remove(backup)
	if err := os.Rename(dst, backup); err != nil {
		return err
	}
	if err := os.Rename(src, dst); err != nil {
		_ = os.Rename(backup, dst)
		return err
	}
	_ = os.Remove(backup)
	return nil
}
