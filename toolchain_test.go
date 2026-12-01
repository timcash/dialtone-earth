package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildFakeTgz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, content := range files {
		hdr := &tar.Header{
			Name: name,
			Mode: 0o755,
			Size: int64(len(content)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestToolchainPureGoTarballExtractionAndWrappers(t *testing.T) {
	// 1. Verify pure-Go tar.gz binary and package extraction (zero npm/pnpm/node).
	tgz := buildFakeTgz(t, map[string]string{
		"package/bin/esbuild":  "#!/bin/sh\necho fake-esbuild\n",
		"package/package.json": `{"name":"fake","version":"1.0.0"}`,
		"package/index.js":     "export const ok = true;\n",
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(tgz)
	}))
	defer srv.Close()

	dir := t.TempDir()
	binDest := filepath.Join(dir, ".tools", "bin", "esbuild")
	if err := extractSingleFileFromTgz(srv.Client(), srv.URL+"/esbuild.tgz", "package/bin/esbuild", binDest); err != nil {
		t.Fatalf("extractSingleFileFromTgz failed: %v", err)
	}
	if !strings.Contains(readFileString(t, binDest), "fake-esbuild") {
		t.Fatalf("unexpected extracted binary content")
	}

	pkgDest := filepath.Join(dir, ".tools", "vendor", "node_modules", "fake")
	if err := extractTgzPackageDir(srv.Client(), srv.URL+"/pkg.tgz", pkgDest); err != nil {
		t.Fatalf("extractTgzPackageDir failed: %v", err)
	}
	if !fileExists(filepath.Join(pkgDest, "package.json")) || !fileExists(filepath.Join(pkgDest, "index.js")) {
		t.Fatalf("extracted vendor package missing expected files")
	}

	// 2. Verify dialtone-earth.sh and dialtone-earth.ps1 self-bootstrap Go into .tools/ with zero npm/pnpm/node!
	shText := readFileString(t, "dialtone-earth.sh")
	for _, want := range []string{".tools", "go/bin/go", "https://go.dev/dl/", "exec \"$BIN\""} {
		if !strings.Contains(shText, want) {
			t.Errorf("dialtone-earth.sh missing self-bootstrap marker %q", want)
		}
	}
	var shCodeLines []string
	for _, line := range strings.Split(shText, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		shCodeLines = append(shCodeLines, trimmed)
	}
	shCode := strings.Join(shCodeLines, "\n")
	for _, forbidden := range []string{"npm", "pnpm", "npx", "node ", "wrangler", "vite"} {
		if strings.Contains(shCode, forbidden) {
			t.Errorf("dialtone-earth.sh code must not depend on %q", forbidden)
		}
	}

	ps1Text := readFileString(t, "dialtone-earth.ps1")
	if !strings.Contains(ps1Text, "https://go.dev/dl/") || !strings.Contains(ps1Text, ".tools") {
		t.Errorf("dialtone-earth.ps1 missing self-bootstrap Go logic")
	}
	var ps1CodeLines []string
	for _, line := range strings.Split(ps1Text, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		ps1CodeLines = append(ps1CodeLines, trimmed)
	}
	ps1Code := strings.Join(ps1CodeLines, "\n")
	for _, forbidden := range []string{"npm", "pnpm", "npx", "node ", "wrangler", "vite"} {
		if strings.Contains(ps1Code, forbidden) {
			t.Errorf("dialtone-earth.ps1 code must not depend on %q", forbidden)
		}
	}

	// 3. Verify cloudflare-token.env loader
	envDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(envDir, ".dialtone-earth"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(envDir, ".dialtone-earth", "cloudflare-token.env"),
		[]byte("CLOUDFLARE_API_TOKEN=cf_tok_123\nCLOUDFLARE_ACCOUNT_ID=acc_456\n"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLOUDFLARE_API_TOKEN", "")
	t.Setenv("CLOUDFLARE_ACCOUNT_ID", "")
	tok, acc := loadCloudflareDeployEnv(envDir)
	if tok != "cf_tok_123" || acc != "acc_456" {
		t.Fatalf("loadCloudflareDeployEnv = (%q, %q), want (cf_tok_123, acc_456)", tok, acc)
	}
}

func TestZeroGitHubDevWorkflow(t *testing.T) {
	if dirExists(".github") {
		t.Errorf(".github directory must not exist; dialtone.earth CI/CD and dev workflow must be 100%% independent of GitHub")
	}
	for _, file := range []string{
		"go.mod",
		"dialtone-earth.sh",
		"dialtone-earth.ps1",
		"install.sh",
		"install.ps1",
		"registry/worker/platform.ts",
	} {
		text := strings.ToLower(readFileString(t, file))
		if strings.Contains(text, "github.com") || strings.Contains(text, "githubusercontent") {
			t.Errorf("%s must not reference github.com or githubusercontent", file)
		}
	}
}

func TestNoWorkstationDependenciesInDeployConfig(t *testing.T) {
	if dirExists(filepath.Join("scripts", "legion")) {
		t.Errorf("scripts/legion must not exist; deployment and test origins must not depend on Legion, Rosie, or build-1")
	}
	testWrangler := readFileString(t, filepath.Join("registry", "wrangler.test.jsonc"))
	for _, forbidden := range []string{
		"01a224ee-3275-7f92-9005-0de36c54d7a4",
		"dialtone-earth-test-origin",
		"STAGING_ORIGIN",
		"127.0.0.1:8790",
	} {
		if strings.Contains(testWrangler, forbidden) {
			t.Errorf("registry/wrangler.test.jsonc must not contain Legion tunnel dependency %q", forbidden)
		}
	}
}
