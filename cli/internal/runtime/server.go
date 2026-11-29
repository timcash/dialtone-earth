package runtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/timcash/dialtone-earth/cli/internal/config"
)

// DevOptions configures the loopback dev server wrapping the TypeScript Vite runtime.
type DevOptions struct {
	Root   string
	Config config.RepoConfig
	Host   string
	Port   int
	Target string // "registry" (default) or "ui"
	Stdout io.Writer
	Stderr io.Writer
}

// DevServer owns the loopback HTTP proxy (/code + Vite runtime) and child Vite process.
type DevServer struct {
	URL      string
	CodeURL  string
	ViteURL  string
	listener net.Listener
	httpSrv  *http.Server
	viteCmd  *exec.Cmd
	viteDone chan error
	closeMu  sync.Mutex
	closed   bool
}

// StartDevServer starts the existing npm/Vite dev server on an internal loopback port and
// exposes a unified loopback server with /code and /healthz plus reverse-proxied runtime routes.
func StartDevServer(ctx context.Context, opts DevOptions) (*DevServer, error) {
	host := strings.TrimSpace(opts.Host)
	if host == "" {
		host = "127.0.0.1"
	}
	target := strings.TrimSpace(opts.Target)
	if target == "" {
		target = "registry"
	}
	if target != "registry" && target != "ui" {
		return nil, fmt.Errorf("invalid dev target %q (want registry or ui)", target)
	}
	if err := EnsureNodeDeps(opts.Root, opts.Config, opts.Stdout, opts.Stderr); err != nil {
		return nil, err
	}

	// Reserve the public loopback listener first (supports --port 0).
	pubAddr := net.JoinHostPort(host, strconv.Itoa(opts.Port))
	pubListener, err := net.Listen("tcp", pubAddr)
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", pubAddr, err)
	}

	// Pick a free loopback port for the child Vite dev server.
	vitePort, err := allocateLoopbackPort(host)
	if err != nil {
		_ = pubListener.Close()
		return nil, fmt.Errorf("allocate vite port: %w", err)
	}

	npmPath, err := config.LookPath("npm")
	if err != nil {
		_ = pubListener.Close()
		return nil, err
	}
	prefixDir := opts.Config.RuntimePath
	if target == "ui" {
		prefixDir = opts.Config.UIPath
		if prefixDir == "" {
			prefixDir = "ui"
		}
	}

	viteCmd := exec.Command(
		npmPath,
		"--prefix", prefixDir,
		"run", "dev", "--",
		"--host", host,
		"--port", strconv.Itoa(vitePort),
		"--strictPort",
	)
	viteCmd.Dir = opts.Root
	viteCmd.Env = config.ToolchainEnv()
	viteCmd.Stdout = opts.Stdout
	viteCmd.Stderr = opts.Stderr
	if err := viteCmd.Start(); err != nil {
		_ = pubListener.Close()
		return nil, fmt.Errorf("start vite dev server: %w", err)
	}

	viteDone := make(chan error, 1)
	go func() {
		viteDone <- viteCmd.Wait()
	}()

	viteURLStr := fmt.Sprintf("http://%s", net.JoinHostPort(host, strconv.Itoa(vitePort)))
	if err := waitForHTTPReady(ctx, viteURLStr, viteDone, 25*time.Second); err != nil {
		KillProcessTree(viteCmd.Process)
		select {
		case <-viteDone:
		case <-time.After(3 * time.Second):
		}
		_ = pubListener.Close()
		return nil, err
	}

	targetURL, err := url.Parse(viteURLStr)
	if err != nil {
		KillProcessTree(viteCmd.Process)
		_ = pubListener.Close()
		return nil, err
	}
	proxy := httputil.NewSingleHostReverseProxy(targetURL)
	codeHandler := NewCodeHandler(opts.Root, opts.Config)

	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/healthz":
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_, _ = fmt.Fprintf(w, "{\"ok\":true,\"name\":%q,\"target\":%q,\"code_route\":\"/code\"}\n", opts.Config.Name, target)
			return
		case r.URL.Path == "/code" || strings.HasPrefix(r.URL.Path, "/code/"):
			codeHandler.ServeHTTP(w, r)
			return
		default:
			proxy.ServeHTTP(w, r)
		}
	})

	httpSrv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		_ = httpSrv.Serve(pubListener)
	}()

	pubURL := fmt.Sprintf("http://%s", pubListener.Addr().String())
	return &DevServer{
		URL:      pubURL,
		CodeURL:  pubURL + "/code",
		ViteURL:  viteURLStr,
		listener: pubListener,
		httpSrv:  httpSrv,
		viteCmd:  viteCmd,
		viteDone: viteDone,
	}, nil
}

// ViteDone returns a channel that receives when the child Vite process exits.
func (s *DevServer) ViteDone() <-chan error {
	return s.viteDone
}

// Close shuts down the HTTP proxy and terminates the child Vite process tree cleanly.
func (s *DevServer) Close() error {
	s.closeMu.Lock()
	if s.closed {
		s.closeMu.Unlock()
		return nil
	}
	s.closed = true
	s.closeMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = s.httpSrv.Shutdown(ctx)
	_ = s.listener.Close()

	if s.viteCmd != nil && s.viteCmd.Process != nil {
		KillProcessTree(s.viteCmd.Process)
		select {
		case <-s.viteDone:
		case <-time.After(5 * time.Second):
		}
	}
	return nil
}

func allocateLoopbackPort(host string) (int, error) {
	ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		return 0, errors.New("unexpected non-TCP listener address")
	}
	return addr.Port, nil
}

func waitForHTTPReady(ctx context.Context, rawURL string, done <-chan error, timeout time.Duration) error {
	client := &http.Client{Timeout: 800 * time.Millisecond}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-done:
			return fmt.Errorf("vite dev server exited early: %w", err)
		default:
		}
		resp, err := client.Get(rawURL)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode < 500 {
				return nil
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for vite dev server at %s", rawURL)
}
