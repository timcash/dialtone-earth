package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

const npmRegistryBase = "https://registry.npmjs.org"

func toolsDir(root string) string {
	return filepath.Join(root, ".tools")
}

func toolsBinDir(root string) string {
	return filepath.Join(toolsDir(root), "bin")
}

func toolsVendorModulesDir(root string) string {
	return filepath.Join(toolsDir(root), "vendor", "node_modules")
}

func toolExecutableName(base string) string {
	if runtime.GOOS == "windows" {
		return base + ".exe"
	}
	return base
}

func esbuildBinaryPath(root string) string {
	return filepath.Join(toolsBinDir(root), toolExecutableName("esbuild"))
}

func tsgoDir(root string) string {
	return filepath.Join(toolsDir(root), "tsgo")
}

func tsgoBinaryPath(root string) string {
	return filepath.Join(tsgoDir(root), "lib", toolExecutableName("tsgo"))
}

func tsgoIsInstalled(root string) bool {
	bin := tsgoBinaryPath(root)
	return fileExists(bin) && fileExists(filepath.Join(filepath.Dir(bin), "lib.d.ts"))
}

func esbuildNpmPackage() (pkgName string, tarInnerPath string, err error) {
	switch runtime.GOOS + "/" + runtime.GOARCH {
	case "windows/amd64":
		return "@esbuild/win32-x64", "package/esbuild.exe", nil
	case "windows/arm64":
		return "@esbuild/win32-arm64", "package/esbuild.exe", nil
	case "linux/amd64":
		return "@esbuild/linux-x64", "package/bin/esbuild", nil
	case "linux/arm64":
		return "@esbuild/linux-arm64", "package/bin/esbuild", nil
	case "darwin/amd64":
		return "@esbuild/darwin-x64", "package/bin/esbuild", nil
	case "darwin/arm64":
		return "@esbuild/darwin-arm64", "package/bin/esbuild", nil
	default:
		return "", "", fmt.Errorf("unsupported platform for esbuild: %s/%s", runtime.GOOS, runtime.GOARCH)
	}
}

func tsgoNpmPackage() (pkgName string, tarInnerPath string, err error) {
	switch runtime.GOOS + "/" + runtime.GOARCH {
	case "windows/amd64":
		return "@typescript/native-preview-win32-x64", "package/lib/tsgo.exe", nil
	case "windows/arm64":
		return "@typescript/native-preview-win32-arm64", "package/lib/tsgo.exe", nil
	case "linux/amd64":
		return "@typescript/native-preview-linux-x64", "package/lib/tsgo", nil
	case "linux/arm64":
		return "@typescript/native-preview-linux-arm64", "package/lib/tsgo", nil
	case "darwin/amd64":
		return "@typescript/native-preview-darwin-x64", "package/lib/tsgo", nil
	case "darwin/arm64":
		return "@typescript/native-preview-darwin-arm64", "package/lib/tsgo", nil
	default:
		return "", "", fmt.Errorf("unsupported platform for tsgo: %s/%s", runtime.GOOS, runtime.GOARCH)
	}
}

func resolveNpmTarballURL(client *http.Client, pkgName, tag string) (string, string, error) {
	if tag == "" {
		tag = "latest"
	}
	metaURL := fmt.Sprintf("%s/%s/%s", npmRegistryBase, pkgName, tag)
	req, err := http.NewRequest(http.MethodGet, metaURL, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("fetch metadata %s: %w", metaURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("metadata %s returned HTTP %d", metaURL, resp.StatusCode)
	}
	var meta struct {
		Version string `json:"version"`
		Dist    struct {
			Tarball string `json:"tarball"`
		} `json:"dist"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&meta); err != nil {
		return "", "", err
	}
	if meta.Dist.Tarball == "" {
		return "", "", fmt.Errorf("no tarball URL in %s metadata", pkgName)
	}
	return meta.Dist.Tarball, meta.Version, nil
}

func extractSingleFileFromTgz(client *http.Client, tarballURL, wantEntry, destPath string) error {
	resp, err := client.Get(tarballURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s returned HTTP %d", tarballURL, resp.StatusCode)
	}
	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		return err
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	wantNorm := strings.TrimPrefix(filepath.ToSlash(wantEntry), "./")
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		name := strings.TrimPrefix(filepath.ToSlash(hdr.Name), "./")
		if name == wantNorm || strings.HasSuffix(name, "/"+filepath.Base(wantNorm)) {
			if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
				return err
			}
			tmp := destPath + ".tmp"
			f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(f, tr)
			closeErr := f.Close()
			if copyErr != nil {
				_ = os.Remove(tmp)
				return copyErr
			}
			if closeErr != nil {
				_ = os.Remove(tmp)
				return closeErr
			}
			return os.Rename(tmp, destPath)
		}
	}
	return fmt.Errorf("entry %q not found in %s", wantEntry, tarballURL)
}

func extractTgzPackageDir(client *http.Client, tarballURL, destDir string) error {
	resp, err := client.Get(tarballURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s returned HTTP %d", tarballURL, resp.StatusCode)
	}
	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		return err
	}
	defer gz.Close()

	if err := os.RemoveAll(destDir); err != nil {
		return err
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		clean := strings.TrimPrefix(filepath.ToSlash(hdr.Name), "./")
		// Strip the single top-level directory segment (usually "package/", or e.g. "three/" for @types/three).
		_, rel, ok := strings.Cut(clean, "/")
		if !ok || rel == "" || strings.Contains(rel, "..") {
			continue
		}
		target := filepath.Join(destDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		mode := os.FileMode(0o644)
		if hdr.Mode&0o111 != 0 || strings.HasSuffix(rel, "/tsgo") || strings.HasSuffix(rel, "/tsgo.exe") || strings.HasSuffix(rel, "/esbuild") || strings.HasSuffix(rel, "/esbuild.exe") {
			mode = 0o755
		}
		f, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(f, tr)
		closeErr := f.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

// installLocalToolchain downloads Go-native TypeScript tools (esbuild + tsgo) and pure-ESM
// browser libraries (h3-js, three, @types/three) directly into <repo>/.tools/ using pure Go stdlib
// with zero Node.js, npm, pnpm, or Wrangler required.
func installLocalToolchain(root string, stdout, stderr io.Writer) error {
	client := &http.Client{Timeout: 90 * time.Second}
	if err := os.MkdirAll(toolsBinDir(root), 0o755); err != nil {
		return err
	}

	// 1. esbuild (Go static binary)
	esbuildBin := esbuildBinaryPath(root)
	if !fileExists(esbuildBin) {
		pkg, entry, err := esbuildNpmPackage()
		if err != nil {
			return err
		}
		tarURL, ver, err := resolveNpmTarballURL(client, pkg, "latest")
		if err != nil {
			return fmt.Errorf("resolve esbuild (%s): %w", pkg, err)
		}
		fmt.Fprintf(stdout, "install: esbuild v%s (%s) -> .tools/bin/\n", ver, pkg)
		if err := extractSingleFileFromTgz(client, tarURL, entry, esbuildBin); err != nil {
			return fmt.Errorf("install esbuild: %w", err)
		}
	} else {
		fmt.Fprintln(stdout, "install: esbuild already present in .tools/bin/")
	}

	// 2. tsgo (Microsoft TypeScript 7 Go static binary + sibling lib.*.d.ts declarations)
	if !tsgoIsInstalled(root) {
		pkg, _, err := tsgoNpmPackage()
		if err != nil {
			return err
		}
		tarURL, ver, err := resolveNpmTarballURL(client, pkg, "latest")
		if err != nil {
			return fmt.Errorf("resolve tsgo (%s): %w", pkg, err)
		}
		fmt.Fprintf(stdout, "install: tsgo v%s (%s) -> .tools/tsgo/\n", ver, pkg)
		if err := extractTgzPackageDir(client, tarURL, tsgoDir(root)); err != nil {
			return fmt.Errorf("install tsgo: %w", err)
		}
		// Remove any legacy standalone .tools/bin/tsgo binary from an earlier install.
		_ = os.Remove(filepath.Join(toolsBinDir(root), toolExecutableName("tsgo")))
	} else {
		fmt.Fprintln(stdout, "install: tsgo already present in .tools/tsgo/")
	}

	// 3. Pure-ESM TypeScript dependencies (three, h3-js, @types/three) into .tools/vendor/node_modules/
	// Zero npm/pnpm/node needed — extracted directly from tarballs in pure Go.
	vendorPkgs := []struct {
		name string
		tag  string
	}{
		{"h3-js", "latest"},
		{"three", "latest"},
		{"@types/three", "latest"},
	}
	vendorRoot := toolsVendorModulesDir(root)
	for _, vp := range vendorPkgs {
		dest := filepath.Join(vendorRoot, filepath.FromSlash(vp.name))
		if fileExists(filepath.Join(dest, "package.json")) {
			continue
		}
		// If registry/node_modules already has it locally, we don't even need a network fetch.
		existing := filepath.Join(root, "registry", "node_modules", filepath.FromSlash(vp.name))
		if fileExists(filepath.Join(existing, "package.json")) {
			continue
		}
		tarURL, ver, err := resolveNpmTarballURL(client, vp.name, vp.tag)
		if err != nil {
			fmt.Fprintf(stderr, "install: warning skipping optional vendor %s: %v\n", vp.name, err)
			continue
		}
		fmt.Fprintf(stdout, "install: %s@%s -> .tools/vendor/node_modules/\n", vp.name, ver)
		if err := extractTgzPackageDir(client, tarURL, dest); err != nil {
			return fmt.Errorf("extract %s: %w", vp.name, err)
		}
	}

	fmt.Fprintln(stdout, "install: pure Go + TypeScript toolchain ready in .tools/ (zero Node/npm/pnpm/Wrangler)")
	return nil
}

func ensureLocalTool(root, binPath string, stdout, stderr io.Writer) (string, error) {
	if binPath == tsgoBinaryPath(root) {
		if tsgoIsInstalled(root) {
			return binPath, nil
		}
	} else if fileExists(binPath) {
		return binPath, nil
	}
	if err := installLocalToolchain(root, stdout, stderr); err != nil {
		return "", err
	}
	if !fileExists(binPath) {
		return "", fmt.Errorf("expected tool binary not found at %s", binPath)
	}
	return binPath, nil
}

func nodePathEnv(root string) string {
	var parts []string
	for _, candidate := range []string{
		filepath.Join(root, "registry", "node_modules"),
		toolsVendorModulesDir(root),
	} {
		if dirExists(candidate) {
			parts = append(parts, candidate)
		}
	}
	return strings.Join(parts, string(os.PathListSeparator))
}

func runToolWithNodePath(root, dir string, stdout, stderr io.Writer, bin string, args ...string) error {
	cmd := exec.Command(bin, args...)
	cmd.Dir = dir
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	env := os.Environ()
	if np := nodePathEnv(root); np != "" {
		env = append(env, "NODE_PATH="+np)
	}
	cmd.Env = env
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w", filepath.Base(bin), strings.Join(args, " "), err)
	}
	return nil
}

func typecheckTypeScript(root string, stdout, stderr io.Writer) error {
	tsgoBin, err := ensureLocalTool(root, tsgoBinaryPath(root), stdout, stderr)
	if err != nil {
		return err
	}
	regDir := filepath.Join(root, "registry")
	if fileExists(filepath.Join(regDir, "tsconfig.json")) {
		if dirExists(filepath.Join(regDir, "node_modules")) {
			if err := runToolWithNodePath(root, regDir, stdout, stderr, tsgoBin, "--noEmit", "-p", "tsconfig.json"); err != nil {
				return fmt.Errorf("tsgo (registry): %w", err)
			}
		} else {
			cfgPath := filepath.Join(toolsDir(root), "tsgo-registry.json")
			cssDecl := filepath.Join(toolsDir(root), "assets.d.ts")
			_ = os.WriteFile(cssDecl, []byte("declare module \"*.css\";\n"), 0o644)
			cfg := `{
  "extends": "../registry/tsconfig.json",
  "compilerOptions": {
    "paths": {
      "three": ["./vendor/node_modules/@types/three/index.d.ts"],
      "three/examples/jsm/*": ["./vendor/node_modules/@types/three/examples/jsm/*"],
      "*": ["./vendor/node_modules/*"]
    }
  },
  "include": ["assets.d.ts", "../registry/src", "../registry/worker"]
}
`
			if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
				return err
			}
			if err := runToolWithNodePath(root, toolsDir(root), stdout, stderr, tsgoBin, "--noEmit", "-p", cfgPath); err != nil {
				return fmt.Errorf("tsgo (registry): %w", err)
			}
		}
	}
	uiDir := filepath.Join(root, "ui")
	if fileExists(filepath.Join(uiDir, "tsconfig.json")) {
		if dirExists(filepath.Join(uiDir, "node_modules")) {
			if err := runToolWithNodePath(root, uiDir, stdout, stderr, tsgoBin, "--noEmit", "-p", "tsconfig.json"); err != nil {
				return fmt.Errorf("tsgo (ui): %w", err)
			}
		} else {
			cfgPath := filepath.Join(toolsDir(root), "tsgo-ui.json")
			cssDecl := filepath.Join(toolsDir(root), "assets.d.ts")
			_ = os.WriteFile(cssDecl, []byte("declare module \"*.css\";\ninterface ImportMeta {\n  readonly env: Record<string, any>;\n}\n"), 0o644)
			cfg := `{
  "extends": "../ui/tsconfig.json",
  "compilerOptions": {
    "types": []
  },
  "include": ["assets.d.ts", "../ui/src"]
}
`
			if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
				return err
			}
			if err := runToolWithNodePath(root, toolsDir(root), stdout, stderr, tsgoBin, "--noEmit", "-p", cfgPath); err != nil {
				return fmt.Errorf("tsgo (ui): %w", err)
			}
		}
	}
	return nil
}

func buildRegistryFrontend(root string, stdout, stderr io.Writer) error {
	esbuildBin, err := ensureLocalTool(root, esbuildBinaryPath(root), stdout, stderr)
	if err != nil {
		return err
	}
	regDir := filepath.Join(root, "registry")
	distDir := filepath.Join(regDir, "dist")
	assetsDir := filepath.Join(distDir, "assets")
	if err := os.RemoveAll(distDir); err != nil {
		return err
	}
	if err := os.MkdirAll(assetsDir, 0o755); err != nil {
		return err
	}

	// Copy static public assets + installers into registry/dist
	pubDir := filepath.Join(regDir, "public")
	if dirExists(pubDir) {
		if err := copyDir(pubDir, distDir); err != nil {
			return err
		}
	}
	for _, scriptName := range []string{"install.sh", "install.ps1"} {
		src := filepath.Join(root, scriptName)
		if fileExists(src) {
			if err := copyFile(src, filepath.Join(distDir, scriptName)); err != nil {
				return err
			}
		}
	}

	// Bundle main.ts (with ESM code-splitting for overview-globe.ts) + style.css via Go esbuild
	if err := runToolWithNodePath(root, regDir, stdout, stderr, esbuildBin,
		"src/main.ts",
		"--bundle",
		"--splitting",
		"--format=esm",
		"--target=es2022",
		"--minify",
		"--outdir=dist/assets",
	); err != nil {
		return fmt.Errorf("esbuild registry main.ts: %w", err)
	}

	// Bundle auth-globe.ts for /login
	if fileExists(filepath.Join(regDir, "src", "auth-globe.ts")) {
		if err := runToolWithNodePath(root, regDir, stdout, stderr, esbuildBin,
			"src/auth-globe.ts",
			"--bundle",
			"--format=esm",
			"--target=es2022",
			"--minify",
			"--outfile=dist/auth-globe.js",
		); err != nil {
			return fmt.Errorf("esbuild registry auth-globe.ts: %w", err)
		}
	}

	// Build clean index.html pointing at /assets/main.js and /assets/main.css
	indexHTML := `<!doctype html>
<html lang="en" data-theme="dark">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <meta name="description" content="dialtone.earth - a registry of dialtone networks" />
    <meta name="theme-color" content="#111111" />
    <link rel="icon" href="/favicon.svg" type="image/svg+xml" />
    <title>dialtone.earth</title>
    <script type="module" crossorigin src="/assets/main.js"></script>
    <link rel="stylesheet" crossorigin href="/assets/main.css" />
  </head>
  <body>
    <div id="app"></div>
  </body>
</html>
`
	if err := os.WriteFile(filepath.Join(distDir, "index.html"), []byte(indexHTML), 0o644); err != nil {
		return err
	}
	return nil
}

func buildDashboardUI(root string, stdout, stderr io.Writer) error {
	esbuildBin, err := ensureLocalTool(root, esbuildBinaryPath(root), stdout, stderr)
	if err != nil {
		return err
	}
	uiDir := filepath.Join(root, "ui")
	if !fileExists(filepath.Join(uiDir, "src", "main.ts")) {
		return nil
	}
	distDir := filepath.Join(uiDir, "dist")
	assetsDir := filepath.Join(distDir, "assets")
	if err := os.RemoveAll(distDir); err != nil {
		return err
	}
	if err := os.MkdirAll(assetsDir, 0o755); err != nil {
		return err
	}
	if pubDir := filepath.Join(uiDir, "public"); dirExists(pubDir) {
		if err := copyDir(pubDir, distDir); err != nil {
			return err
		}
	}
	if err := runToolWithNodePath(root, uiDir, stdout, stderr, esbuildBin,
		"src/main.ts",
		"--bundle",
		"--format=esm",
		"--target=es2022",
		"--minify",
		"--outdir=dist/assets",
	); err != nil {
		return fmt.Errorf("esbuild ui main.ts: %w", err)
	}
	indexHTML := `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>dialtone.earth test dashboard</title>
    <link rel="stylesheet" href="/assets/main.css" />
  </head>
  <body>
    <div id="app"></div>
    <script type="module" src="/assets/main.js"></script>
  </body>
</html>
`
	return os.WriteFile(filepath.Join(distDir, "index.html"), []byte(indexHTML), 0o644)
}

// runPureGoDevServer serves the local test dashboard on http://<host>:<port>/ using 100% pure Go
// stdlib (zero Node, Vite, npm, or pnpm). Read-only with respect to logs/state.json.
func runPureGoDevServer(root, host string, port int, stdout, stderr io.Writer) error {
	if err := buildDashboardUI(root, stdout, stderr); err != nil {
		fmt.Fprintf(stderr, "dev: ui build warning (serving fallback UI): %v\n", err)
	}
	distDir := filepath.Join(root, "ui", "dist")
	testRunRe := regexp.MustCompile(`^/api/test-runs/([a-f0-9]{32})(/log)?$`)

	var runMu sync.Mutex
	running := false

	mux := http.NewServeMux()
	mux.HandleFunc("/api/tests", func(w http.ResponseWriter, r *http.Request) {
		raw, err := os.ReadFile(filepath.Join(root, stateFile))
		if err != nil {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_, _ = w.Write([]byte(`{"generated_at":"","tests":[]}`))
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(raw)
	})
	mux.HandleFunc("/api/tests/run", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		runMu.Lock()
		if running {
			runMu.Unlock()
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"ok":true,"started":false,"running":true}`))
			return
		}
		running = true
		runMu.Unlock()

		go func() {
			defer func() {
				runMu.Lock()
				running = false
				runMu.Unlock()
			}()
			bin := filepath.Join(root, "bin", binaryName())
			var cmd *exec.Cmd
			if fileExists(bin) {
				cmd = exec.Command(bin, "test")
			} else {
				cmd = exec.Command("go", "run", ".", "test")
			}
			cmd.Dir = root
			cmd.Stdout = stdout
			cmd.Stderr = stderr
			_ = cmd.Run()
		}()

		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"ok":true,"started":true,"running":true}`))
	})
	mux.HandleFunc("/api/pipeline", func(w http.ResponseWriter, r *http.Request) {
		raw, err := os.ReadFile(filepath.Join(root, pipelineFile))
		if err != nil {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_, _ = w.Write([]byte(`{"stage":"idle","message":"Pure-Go local dev server ready"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write(raw)
	})
	mux.HandleFunc("/api/test-runs/", func(w http.ResponseWriter, r *http.Request) {
		m := testRunRe.FindStringSubmatch(r.URL.Path)
		if m == nil {
			http.NotFound(w, r)
			return
		}
		tid := m[1]
		logBytes, err := os.ReadFile(filepath.Join(root, "logs", tid+".log"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if m[2] == "/log" {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write(logBytes)
			return
		}
		rec := map[string]any{"test-id": tid}
		if recBytes, rErr := os.ReadFile(filepath.Join(root, "logs", tid+".json")); rErr == nil {
			_ = json.Unmarshal(recBytes, &rec)
		}
		rec["log"] = string(logBytes)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(map[string]any{"run": rec})
	})
	mux.HandleFunc("/api/diagnostics/latest", func(w http.ResponseWriter, r *http.Request) {
		raw, err := os.ReadFile(filepath.Join(root, "logs", "diag", "latest.json"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write(raw)
	})
	mux.HandleFunc("/api/diagnostics/history", func(w http.ResponseWriter, r *http.Request) {
		raw, err := os.ReadFile(filepath.Join(root, "logs", "diag", "history.json"))
		if err != nil {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_, _ = w.Write([]byte(`{"history":[]}`))
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte(`{"history":` + string(raw) + `}`))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		rel := strings.TrimPrefix(r.URL.Path, "/")
		if rel == "" {
			rel = "index.html"
		}
		if !strings.Contains(rel, "..") {
			candidate := filepath.Join(distDir, filepath.FromSlash(rel))
			if fileExists(candidate) {
				if ct := mime.TypeByExtension(filepath.Ext(candidate)); ct != "" {
					w.Header().Set("Content-Type", ct)
				}
				http.ServeFile(w, r, candidate)
				return
			}
		}
		indexPath := filepath.Join(distDir, "index.html")
		if fileExists(indexPath) {
			http.ServeFile(w, r, indexPath)
			return
		}
		http.NotFound(w, r)
	})

	addr := fmt.Sprintf("%s:%d", host, port)
	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	go func() {
		<-ctx.Done()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer shutCancel()
		_ = srv.Shutdown(shutCtx)
	}()

	fmt.Fprintf(stdout, "dev: http://%s/ (pure-Go stdlib server, zero Node/Vite)\n", addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func loadCloudflareDeployEnv(root string) (apiToken, accountID string) {
	apiToken = strings.TrimSpace(os.Getenv("CLOUDFLARE_API_TOKEN"))
	accountID = strings.TrimSpace(os.Getenv("CLOUDFLARE_ACCOUNT_ID"))
	for _, p := range []string{
		filepath.Join(root, ".dialtone-earth", "cloudflare-token.env"),
	} {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			k = strings.TrimSpace(k)
			v = strings.Trim(strings.TrimSpace(v), `"'`)
			if k == "CLOUDFLARE_API_TOKEN" && apiToken == "" {
				apiToken = v
			}
			if k == "CLOUDFLARE_ACCOUNT_ID" && accountID == "" {
				accountID = v
			}
		}
	}
	return apiToken, accountID
}

// uploadWorkerStaticAssetsPureGo implements Cloudflare's 3-step Workers Static Assets
// Upload Session API in pure Go stdlib so `./dialtone-earth.sh deploy` uploads BOTH
// registry/dist/* static assets and the Worker module with zero Wrangler / zero Node.
func uploadWorkerStaticAssetsPureGo(client *http.Client, apiToken, accountID, scriptName, distDir string, stdout io.Writer) (string, int, error) {
	type assetEntry struct {
		Hash string `json:"hash"`
		Size int64  `json:"size"`
	}
	manifest := map[string]assetEntry{}
	hashToFile := map[string]string{}
	if err := filepath.Walk(distDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		rel, err := filepath.Rel(distDir, path)
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(raw)
		// Cloudflare Workers Assets manifest expects 32-hex-char (16-byte) SHA-256 prefix.
		h := hex.EncodeToString(sum[:16])
		webPath := "/" + filepath.ToSlash(rel)
		manifest[webPath] = assetEntry{Hash: h, Size: int64(len(raw))}
		hashToFile[h] = path
		return nil
	}); err != nil {
		return "", 0, err
	}
	if len(manifest) == 0 {
		return "", 0, nil
	}

	reqBody, err := json.Marshal(map[string]any{"manifest": manifest})
	if err != nil {
		return "", 0, err
	}
	sessURL := fmt.Sprintf("https://api.cloudflare.com/client/v4/accounts/%s/workers/scripts/%s/assets-upload-session", accountID, scriptName)
	req, err := http.NewRequest(http.MethodPost, sessURL, bytes.NewReader(reqBody))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Authorization", "Bearer "+apiToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, err
	}
	sessRaw, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", 0, fmt.Errorf("assets-upload-session HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(sessRaw)))
	}
	var sess struct {
		Result struct {
			JWT     string     `json:"jwt"`
			Buckets [][]string `json:"buckets"`
		} `json:"result"`
	}
	if err := json.Unmarshal(sessRaw, &sess); err != nil {
		return "", 0, err
	}
	jwt := sess.Result.JWT
	uploaded := 0
	for _, bucket := range sess.Result.Buckets {
		var mpBuf bytes.Buffer
		mw := multipart.NewWriter(&mpBuf)
		for _, h := range bucket {
			fpath, ok := hashToFile[h]
			if !ok {
				continue
			}
			raw, err := os.ReadFile(fpath)
			if err != nil {
				return "", uploaded, err
			}
			ct := mime.TypeByExtension(filepath.Ext(fpath))
			if ct == "" {
				ct = "application/octet-stream"
			}
			hdr := make(textproto.MIMEHeader)
			hdr.Set("Content-Disposition", fmt.Sprintf(`form-data; name="%s"; filename="%s"`, h, h))
			hdr.Set("Content-Type", ct)
			part, err := mw.CreatePart(hdr)
			if err != nil {
				return "", uploaded, err
			}
			if _, err := part.Write([]byte(base64.StdEncoding.EncodeToString(raw))); err != nil {
				return "", uploaded, err
			}
			uploaded++
		}
		if err := mw.Close(); err != nil {
			return "", uploaded, err
		}
		upURL := fmt.Sprintf("https://api.cloudflare.com/client/v4/accounts/%s/workers/assets/upload?base64=true", accountID)
		upReq, err := http.NewRequest(http.MethodPost, upURL, &mpBuf)
		if err != nil {
			return "", uploaded, err
		}
		upReq.Header.Set("Authorization", "Bearer "+jwt)
		upReq.Header.Set("Content-Type", mw.FormDataContentType())
		upResp, err := client.Do(upReq)
		if err != nil {
			return "", uploaded, err
		}
		upRaw, _ := io.ReadAll(io.LimitReader(upResp.Body, 256*1024))
		upResp.Body.Close()
		if upResp.StatusCode < 200 || upResp.StatusCode >= 300 {
			return "", uploaded, fmt.Errorf("assets upload HTTP %d: %s", upResp.StatusCode, strings.TrimSpace(string(upRaw)))
		}
		var upRes struct {
			Result struct {
				JWT string `json:"jwt"`
			} `json:"result"`
		}
		if err := json.Unmarshal(upRaw, &upRes); err == nil && upRes.Result.JWT != "" {
			jwt = upRes.Result.JWT
		}
	}
	fmt.Fprintf(stdout, "deploy: synced %d static assets (%d uploaded) via Cloudflare Assets API\n", len(manifest), uploaded)
	return jwt, len(manifest), nil
}

// deployWorkerPureGo builds registry/dist + bundles registry/worker/index.ts with Go esbuild
// and uploads BOTH static assets and the Worker directly to the Cloudflare Workers REST API
// (zero GitHub, zero Wrangler, zero Node/pnpm).
func deployWorkerPureGo(root, scriptName string, dryRun bool, stdout, stderr io.Writer) error {
	esbuildBin, err := ensureLocalTool(root, esbuildBinaryPath(root), stdout, stderr)
	if err != nil {
		return err
	}
	if err := typecheckTypeScript(root, stdout, stderr); err != nil {
		return err
	}
	if err := buildRegistryFrontend(root, stdout, stderr); err != nil {
		return err
	}
	outDir := filepath.Join(root, "deploy", "worker")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	bundlePath := filepath.Join(outDir, scriptName+".mjs")
	regDir := filepath.Join(root, "registry")
	if err := runToolWithNodePath(root, regDir, stdout, stderr, esbuildBin,
		"worker/index.ts",
		"--bundle",
		"--format=esm",
		"--platform=neutral",
		"--conditions=workerd,worker,browser",
		"--target=es2022",
		"--minify",
		"--outfile="+bundlePath,
	); err != nil {
		return fmt.Errorf("bundle worker/index.ts: %w", err)
	}
	bundleBytes, err := os.ReadFile(bundlePath)
	if err != nil {
		return err
	}

	apiToken, accountID := loadCloudflareDeployEnv(root)
	client := &http.Client{Timeout: 60 * time.Second}
	doBindings, doMigrations, doSummary, err := planWorkerDO(context.Background(), client, root, scriptName, apiToken, accountID)
	if err != nil {
		return fmt.Errorf("durable objects plan: %w", err)
	}
	vpcBindings, vpcSummary, err := loadWorkerVPCServiceBindings(wranglerConfigForScript(root, scriptName))
	if err != nil {
		return fmt.Errorf("vpc services plan: %w", err)
	}
	if dryRun {
		_, sha := diagGitInfo(root)
		fmt.Fprintf(stdout, "deploy --dry-run (pure-Go Cloudflare API deployer, zero GitHub, zero Wrangler):\n")
		fmt.Fprintf(stdout, "  script:     %s\n", scriptName)
		fmt.Fprintf(stdout, "  commit:     %s\n", sha)
		fmt.Fprintf(stdout, "  bundle:     %s (%d bytes)\n", filepath.ToSlash(bundlePath), len(bundleBytes))
		fmt.Fprintf(stdout, "  assets_dir: %s\n", filepath.ToSlash(filepath.Join(regDir, "dist")))
		fmt.Fprintf(stdout, "  account_id: %s\n", map[bool]string{true: accountID, false: "(set CLOUDFLARE_ACCOUNT_ID or .dialtone-earth/cloudflare-token.env)"}[accountID != ""])
		fmt.Fprintf(stdout, "  api_token:  %s\n", map[bool]string{true: "configured", false: "(set CLOUDFLARE_API_TOKEN or .dialtone-earth/cloudflare-token.env)"}[apiToken != ""])
		fmt.Fprintf(stdout, "  config:     %s\n", filepath.ToSlash(wranglerConfigForScript(root, scriptName)))
		fmt.Fprintf(stdout, "  keep:       existing secret/plain_text/kv/r2/send_email bindings (unchanged)\n")
		for _, line := range doSummary {
			fmt.Fprintf(stdout, "  durable:    %s\n", line)
		}
		for _, line := range vpcSummary {
			fmt.Fprintf(stdout, "  vpc:        %s\n", line)
		}
		return nil
	}
	if apiToken == "" || accountID == "" {
		return errors.New("CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID required (in env or .dialtone-earth/cloudflare-token.env)")
	}

	assetsJWT, _, err := uploadWorkerStaticAssetsPureGo(client, apiToken, accountID, scriptName, filepath.Join(regDir, "dist"), stdout)
	if err != nil {
		return fmt.Errorf("upload static assets: %w", err)
	}

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	metaPart, err := mw.CreateFormField("metadata")
	if err != nil {
		return err
	}
	keepBindings := []string{"secret_text", "plain_text", "kv_namespace", "r2_bucket", "send_email", "assets"}
	if len(vpcBindings) == 0 {
		keepBindings = append(keepBindings, "vpc_service")
	}
	metaPayload := map[string]any{
		"main_module":        "index.mjs",
		"compatibility_date": "2026-11-12",
		"keep_bindings":      keepBindings,
	}
	var allBindings []map[string]any
	allBindings = append(allBindings, doBindings...)
	allBindings = append(allBindings, vpcBindings...)
	if len(allBindings) > 0 {
		metaPayload["bindings"] = allBindings
	}
	if doMigrations != nil {
		metaPayload["migrations"] = doMigrations
	}
	for _, line := range doSummary {
		fmt.Fprintf(stdout, "deploy: %s\n", line)
	}
	for _, line := range vpcSummary {
		fmt.Fprintf(stdout, "deploy: %s\n", line)
	}
	if assetsJWT != "" {
		metaPayload["assets"] = map[string]any{
			"jwt": assetsJWT,
			"config": map[string]any{
				"not_found_handling": "404-page",
				"run_worker_first":   true,
			},
		}
	}
	metaJSON, err := json.Marshal(metaPayload)
	if err != nil {
		return err
	}
	_, _ = metaPart.Write(metaJSON)

	h := make(textproto.MIMEHeader)
	h.Set("Content-Disposition", `form-data; name="index.mjs"; filename="index.mjs"`)
	h.Set("Content-Type", "application/javascript+module")
	modPart, err := mw.CreatePart(h)
	if err != nil {
		return err
	}
	if _, err := modPart.Write(bundleBytes); err != nil {
		return err
	}
	if err := mw.Close(); err != nil {
		return err
	}

	apiURL := fmt.Sprintf("https://api.cloudflare.com/client/v4/accounts/%s/workers/scripts/%s", accountID, scriptName)
	req, err := http.NewRequest(http.MethodPut, apiURL, &body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+apiToken)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respRaw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("Cloudflare Workers API returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respRaw)))
	}
	fmt.Fprintf(stdout, "deploy: uploaded %s (%d bytes) + static assets directly to Cloudflare Workers API (zero Wrangler, zero GitHub)\n", scriptName, len(bundleBytes))
	var uploadResp struct {
		Result struct {
			DeploymentID string `json:"deployment_id"`
			Etag         string `json:"etag"`
		} `json:"result"`
	}
	if json.Unmarshal(respRaw, &uploadResp) == nil {
		if id := firstNonEmpty(uploadResp.Result.DeploymentID, uploadResp.Result.Etag); id != "" {
			fmt.Fprintf(stdout, "Current Version ID: %s\n", id)
		}
	}
	return nil
}
