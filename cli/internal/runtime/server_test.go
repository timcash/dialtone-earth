package runtime

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/timcash/dialtone-earth/cli/internal/config"
)

func TestStartDevServerLoopbackAndCleanStop(t *testing.T) {
	root, err := config.FindRepoRoot("")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(root)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	srv, err := StartDevServer(ctx, DevOptions{
		Root:   root,
		Config: cfg,
		Host:   "127.0.0.1",
		Port:   0,
		Target: "registry",
		Stdout: io.Discard,
		Stderr: io.Discard,
	})
	if err != nil {
		t.Fatalf("StartDevServer: %v", err)
	}
	defer srv.Close()

	client := &http.Client{Timeout: 5 * time.Second}
	for _, path := range []string{"/healthz", "/", "/code", "/code/manifest.json"} {
		resp, err := client.Get(srv.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status=%d body=%s", path, resp.StatusCode, string(body))
		}
		if path == "/code" && !strings.Contains(string(body), "dialtone-earth") {
			t.Fatalf("GET /code missing repo name")
		}
	}

	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Verify loopback port is no longer accepting connections after Close().
	if resp, err := client.Get(srv.URL + "/healthz"); err == nil {
		_ = resp.Body.Close()
		t.Fatalf("expected server to be closed after Close(), got HTTP %d", resp.StatusCode)
	}
}
