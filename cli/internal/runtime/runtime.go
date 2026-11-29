package runtime

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/timcash/dialtone-earth/cli/internal/config"
)

// ChecksumEntry pairs a relative file path with its SHA-256 hex digest and size.
type ChecksumEntry struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

// RunCommand executes an external toolchain command using PATH plus standard toolchain dirs.
func RunCommand(dir string, stdout, stderr io.Writer, extraEnv []string, name string, args ...string) error {
	resolved := name
	if filepath.Base(name) == name {
		p, err := config.LookPath(name)
		if err != nil {
			return err
		}
		resolved = p
	}
	cmd := exec.Command(resolved, args...)
	cmd.Dir = dir
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.Env = append(config.ToolchainEnv(), extraEnv...)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

// EnsureNodeDeps installs workspace Node dependencies strictly from existing lockfiles when node_modules is absent.
func EnsureNodeDeps(root string, cfg config.RepoConfig, stdout, stderr io.Writer) error {
	runtimeDir := cfg.RuntimeDir(root)
	if fileExists(filepath.Join(runtimeDir, "package.json")) && !dirExists(filepath.Join(runtimeDir, "node_modules")) {
		if fileExists(filepath.Join(runtimeDir, "pnpm-lock.yaml")) {
			if _, err := config.LookPath("pnpm"); err == nil {
				if err := RunCommand(runtimeDir, stdout, stderr, nil, "pnpm", "install", "--frozen-lockfile"); err != nil {
					return fmt.Errorf("install runtime dependencies: %w", err)
				}
			} else {
				return fmt.Errorf("registry/node_modules missing and pnpm is not available for registry/pnpm-lock.yaml")
			}
		} else if fileExists(filepath.Join(runtimeDir, "package-lock.json")) {
			if err := RunCommand(runtimeDir, stdout, stderr, nil, "npm", "ci"); err != nil {
				return fmt.Errorf("install runtime dependencies: %w", err)
			}
		}
	}

	uiDir := cfg.UIDir(root)
	if uiDir != "" && fileExists(filepath.Join(uiDir, "package.json")) && !dirExists(filepath.Join(uiDir, "node_modules")) {
		if fileExists(filepath.Join(uiDir, "package-lock.json")) {
			if err := RunCommand(uiDir, stdout, stderr, nil, "npm", "ci"); err != nil {
				return fmt.Errorf("install ui dependencies: %w", err)
			}
		}
	}
	return nil
}

// FileSHA256 returns the lowercase hex SHA-256 digest and byte size of path.
func FileSHA256(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// WriteSHA256File writes "<hex>  <basename>\n" to "<path>.sha256" and returns the digest.
func WriteSHA256File(path string) (string, error) {
	digest, _, err := FileSHA256(path)
	if err != nil {
		return "", err
	}
	content := fmt.Sprintf("%s  %s\n", digest, filepath.Base(path))
	if err := os.WriteFile(path+".sha256", []byte(content), 0o644); err != nil {
		return "", err
	}
	return digest, nil
}

// WriteDirChecksums hashes all non-.sha256 files under dir and writes a combined .sha256 manifest.
func WriteDirChecksums(dir, manifestFilename string) ([]ChecksumEntry, error) {
	var rels []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		lower := strings.ToLower(d.Name())
		if strings.HasSuffix(lower, ".sha256") || strings.HasSuffix(lower, ".old") || strings.HasSuffix(lower, ".new") {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		rels = append(rels, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(rels)

	var entries []ChecksumEntry
	var lines strings.Builder
	for _, rel := range rels {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		digest, n, err := FileSHA256(full)
		if err != nil {
			return nil, err
		}
		entries = append(entries, ChecksumEntry{Path: rel, SHA256: digest, Bytes: n})
		fmt.Fprintf(&lines, "%s  %s\n", digest, rel)
	}
	if err := os.WriteFile(filepath.Join(dir, manifestFilename), []byte(lines.String()), 0o644); err != nil {
		return nil, err
	}
	return entries, nil
}

// CopyFile copies a single file, creating parent directories as needed.
func CopyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	mode := info.Mode().Perm()
	if mode == 0 {
		mode = 0o644
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// CopyDir recursively copies src into dst.
func CopyDir(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		return CopyFile(path, target)
	})
}

// CreateTarGzFromFiles packs the listed relative file paths under root into outPath.
func CreateTarGzFromFiles(root string, relFiles []string, outPath string) error {
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(outPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)

	sorted := append([]string(nil), relFiles...)
	sort.Strings(sorted)
	for _, rel := range sorted {
		full := filepath.Join(root, filepath.FromSlash(rel))
		info, err := os.Stat(full)
		if err != nil || info.IsDir() {
			continue
		}
		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			_ = tw.Close()
			_ = gz.Close()
			_ = f.Close()
			return err
		}
		hdr.Name = filepath.ToSlash(rel)
		if err := tw.WriteHeader(hdr); err != nil {
			_ = tw.Close()
			_ = gz.Close()
			_ = f.Close()
			return err
		}
		in, err := os.Open(full)
		if err != nil {
			_ = tw.Close()
			_ = gz.Close()
			_ = f.Close()
			return err
		}
		_, copyErr := io.Copy(tw, in)
		_ = in.Close()
		if copyErr != nil {
			_ = tw.Close()
			_ = gz.Close()
			_ = f.Close()
			return copyErr
		}
	}
	if err := tw.Close(); err != nil {
		_ = gz.Close()
		_ = f.Close()
		return err
	}
	if err := gz.Close(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// KillProcessTree terminates a process and its children cleanly on Windows and Unix.
func KillProcessTree(proc *os.Process) {
	if proc == nil || proc.Pid <= 0 {
		return
	}
	if goruntime.GOOS == "windows" {
		_ = exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(proc.Pid)).Run()
	}
	_ = proc.Kill()
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}
