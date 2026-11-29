package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os/signal"
	"strings"
	"syscall"

	"github.com/timcash/dialtone-earth/cli/internal/config"
	"github.com/timcash/dialtone-earth/cli/internal/runtime"
)

const devUsage = `usage: dialtone-earth dev [--host 127.0.0.1] [--port 5174] [--target registry|ui]
       dialtone-earth serve [--host 127.0.0.1] [--port 5174] [--target registry|ui]

Start the TypeScript Vite runtime locally on a loopback port with the /code source
route active, and stop cleanly on SIGINT or SIGTERM.
`

func runDev(args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 && isHelp(args[0]) {
		fmt.Fprint(stdout, devUsage)
		return nil
	}
	fs := flag.NewFlagSet("dev", flag.ContinueOnError)
	fs.SetOutput(stderr)
	host := fs.String("host", "127.0.0.1", "Loopback host to bind")
	listenHost := fs.String("listen-host", "", "Alias for --host")
	port := fs.Int("port", 5174, "Loopback port to bind (0 for ephemeral)")
	target := fs.String("target", "registry", "Runtime target to serve: registry or ui")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("dev accepts no positional arguments")
	}

	bindHost := strings.TrimSpace(*host)
	if strings.TrimSpace(*listenHost) != "" {
		bindHost = strings.TrimSpace(*listenHost)
	}
	if !isLoopbackHost(bindHost) {
		return fmt.Errorf("refusing non-loopback host %q; use 127.0.0.1, localhost, or ::1", bindHost)
	}

	root, err := config.FindRepoRoot("")
	if err != nil {
		return err
	}
	cfg, err := config.Load(root)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	srv, err := runtime.StartDevServer(ctx, runtime.DevOptions{
		Root:   root,
		Config: cfg,
		Host:   bindHost,
		Port:   *port,
		Target: *target,
		Stdout: stderr,
		Stderr: stderr,
	})
	if err != nil {
		return err
	}
	defer srv.Close()

	fmt.Fprintf(stdout, "dev: listening on %s (target=%s, code=%s, health=%s/healthz)\n",
		srv.URL, *target, srv.CodeURL, srv.URL)

	select {
	case <-ctx.Done():
		fmt.Fprintln(stdout, "dev: stopping cleanly")
		return srv.Close()
	case err := <-srv.ViteDone():
		_ = srv.Close()
		if err != nil {
			return fmt.Errorf("runtime server exited: %w", err)
		}
		return nil
	}
}

func isLoopbackHost(h string) bool {
	switch strings.ToLower(strings.TrimSpace(h)) {
	case "127.0.0.1", "localhost", "::1":
		return true
	default:
		return false
	}
}
