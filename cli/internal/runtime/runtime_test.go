package runtime

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/timcash/dialtone-earth/cli/internal/config"
)

func TestWriteSHA256FileAndDirChecksums(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "artifact.txt")
	if err := os.WriteFile(a, []byte("dialtone-earth\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	digest, err := WriteSHA256File(a)
	if err != nil {
		t.Fatal(err)
	}
	if len(digest) != 64 {
		t.Fatalf("digest length = %d, want 64", len(digest))
	}
	raw, err := os.ReadFile(a + ".sha256")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(raw), digest+"  artifact.txt") {
		t.Fatalf("unexpected .sha256 content: %q", string(raw))
	}
	entries, err := WriteDirChecksums(dir, "SHA256SUMS.sha256")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].SHA256 != digest {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestPackageCodeAndHandlerExcludesSecrets(t *testing.T) {
	root := t.TempDir()
	write := func(rel, body string) {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("dialtone-earth.json", `{"name":"dialtone-earth","runtime_language":"typescript","runtime_path":"registry","cli_version":"0.1.0","runtime_version":"0.1.0","protocol_version":1,"code_route":"/code"}`)
	write("README.md", "# Dialtone Earth\n")
	write(".env", "SECRET=do-not-expose\n")
	write("private.key", "do-not-expose\n")
	write("node_modules/pkg/index.js", "ignored\n")

	cfg, err := config.Load(root)
	if err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(root, "dist", "code")
	res, err := PackageCode(root, cfg, outDir)
	if err != nil {
		t.Fatal(err)
	}
	if res.FileCount != 2 {
		t.Fatalf("FileCount = %d, want 2 (excluded .env, private.key, node_modules)", res.FileCount)
	}
	if len(res.ArchiveSHA256) != 64 {
		t.Fatalf("ArchiveSHA256 = %q", res.ArchiveSHA256)
	}

	h := NewCodeHandler(root, cfg)

	req := httptest.NewRequest(http.MethodGet, "/code", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "README.md") {
		t.Fatalf("GET /code status=%d body=%s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/code/manifest.json", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /code/manifest.json status=%d", rec.Code)
	}
	var m CodeManifest
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m.FileCount != 2 {
		t.Fatalf("manifest FileCount = %d, want 2", m.FileCount)
	}

	for _, blocked := range []string{"/code/raw/.env", "/code/raw/private.key", "/code/raw/../etc/passwd", "/code/raw/node_modules/pkg/index.js"} {
		req = httptest.NewRequest(http.MethodGet, blocked, nil)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s status=%d, want 404", blocked, rec.Code)
		}
	}
}
