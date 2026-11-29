package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/timcash/dialtone-earth/cli/internal/config"
	"github.com/timcash/dialtone-earth/cli/internal/runtime"
)

const codeUsage = `usage: dialtone-earth code [package|serve|list] [flags]

Package or serve this repository's own source for its site /code route.
Secrets, credentials, .git/, node_modules/, dist/, and logs/ are excluded.

Subcommands:
  package  (default) Write /code index.html, manifest.json, source.tar.gz + .sha256 under dist/code/
  serve    Serve the repository source locally on a loopback HTTP port at /code
  list     Print the indexed repository source files exposed at /code
`

func runCode(args []string, stdout, stderr io.Writer) error {
	sub := "package"
	rest := args
	if len(args) > 0 {
		if isHelp(args[0]) {
			fmt.Fprint(stdout, codeUsage)
			return nil
		}
		switch args[0] {
		case "package", "bundle", "serve", "list":
			sub = args[0]
			rest = args[1:]
		default:
			if !strings.HasPrefix(args[0], "-") {
				fmt.Fprint(stderr, codeUsage)
				return fmt.Errorf("unknown code subcommand %q", args[0])
			}
		}
	}

	root, err := config.FindRepoRoot("")
	if err != nil {
		return err
	}
	cfg, err := config.Load(root)
	if err != nil {
		return err
	}

	switch sub {
	case "package", "bundle":
		return runCodePackage(root, cfg, rest, stdout, stderr)
	case "serve":
		return runCodeServe(root, cfg, rest, stdout, stderr)
	case "list":
		return runCodeList(root, cfg, rest, stdout, stderr)
	default:
		return fmt.Errorf("unknown code subcommand %q", sub)
	}
}

func runCodePackage(root string, cfg config.RepoConfig, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("code package", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outDir := fs.String("out", filepath.Join(config.DistDir(root), "code"), "Output directory for packaged /code artifacts")
	jsonOut := fs.Bool("json", false, "Emit packaging summary as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("code package accepts no positional arguments")
	}
	res, err := runtime.PackageCode(root, cfg, *outDir)
	if err != nil {
		return err
	}
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}
	relPath := func(p string) string {
		if r, err := filepath.Rel(root, p); err == nil && !strings.HasPrefix(r, "..") {
			return filepath.ToSlash(r)
		}
		return filepath.ToSlash(p)
	}
	fmt.Fprintf(stdout, "code: packaged %d files (%d bytes) for route %s\n", res.FileCount, res.TotalBytes, res.Route)
	fmt.Fprintf(stdout, "  index:    %s\n", relPath(res.IndexHTML))
	fmt.Fprintf(stdout, "  manifest: %s\n", relPath(res.ManifestPath))
	fmt.Fprintf(stdout, "  archive:  %s (sha256 %s)\n", relPath(res.ArchivePath), res.ArchiveSHA256)
	return nil
}

func runCodeServe(root string, cfg config.RepoConfig, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("code serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	host := fs.String("host", "127.0.0.1", "Loopback host to bind")
	port := fs.Int("port", 8080, "Loopback port to bind (0 for ephemeral)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("code serve accepts no positional arguments")
	}
	if !isLoopbackHost(*host) {
		return fmt.Errorf("refusing non-loopback host %q; use 127.0.0.1, localhost, or ::1", *host)
	}

	ln, err := net.Listen("tcp", net.JoinHostPort(*host, strconv.Itoa(*port)))
	if err != nil {
		return fmt.Errorf("listen on %s:%d: %w", *host, *port, err)
	}
	srv := &http.Server{
		Handler:           runtime.NewCodeHandler(root, cfg),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()

	baseURL := "http://" + ln.Addr().String()
	fmt.Fprintf(stdout, "code: serving %s at %s/code (manifest: %s/code/manifest.json)\n", cfg.Name, baseURL, baseURL)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()

	fmt.Fprintln(stdout, "code: stopping cleanly")
	shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return srv.Shutdown(shutCtx)
}

func runCodeList(root string, cfg config.RepoConfig, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("code list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "Emit manifest as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("code list accepts no positional arguments")
	}
	manifest, err := runtime.BuildCodeManifest(root, cfg)
	if err != nil {
		return err
	}
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(manifest)
	}
	for _, f := range manifest.Files {
		fmt.Fprintln(stdout, f.Path)
	}
	return nil
}
