package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const ManifestFile = "dialtone-earth.json"

// RepoConfig matches the root dialtone-earth.json contract.
type RepoConfig struct {
	Name            string `json:"name"`
	RuntimeLanguage string `json:"runtime_language"`
	RuntimePath     string `json:"runtime_path"`
	UIPath          string `json:"ui_path,omitempty"`
	CLIVersion      string `json:"cli_version"`
	RuntimeVersion  string `json:"runtime_version"`
	ProtocolVersion int    `json:"protocol_version"`
	CodeRoute       string `json:"code_route,omitempty"`
}

// ToolCheck describes a resolved toolchain binary on PATH or standard install locations.
type ToolCheck struct {
	Name     string `json:"name"`
	Required bool   `json:"required"`
	Found    bool   `json:"found"`
	Path     string `json:"path,omitempty"`
	Version  string `json:"version,omitempty"`
	Error    string `json:"error,omitempty"`
}

// FindRepoRoot walks upward from startDir (or os.Getwd when empty) to find dialtone-earth.json.
func FindRepoRoot(startDir string) (string, error) {
	dir := strings.TrimSpace(startDir)
	if dir == "" {
		var err error
		dir, err = os.Getwd()
		if err != nil {
			return "", fmt.Errorf("resolve working directory: %w", err)
		}
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("resolve absolute path: %w", err)
	}
	for cur := abs; ; cur = filepath.Dir(cur) {
		manifest := filepath.Join(cur, ManifestFile)
		if info, err := os.Stat(manifest); err == nil && !info.IsDir() {
			return cur, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", fmt.Errorf("could not locate %s from %s", ManifestFile, abs)
		}
	}
}

// Load reads and validates dialtone-earth.json from root.
func Load(root string) (RepoConfig, error) {
	raw, err := os.ReadFile(filepath.Join(root, ManifestFile))
	if err != nil {
		return RepoConfig{}, fmt.Errorf("read %s: %w", ManifestFile, err)
	}
	var cfg RepoConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return RepoConfig{}, fmt.Errorf("parse %s: %w", ManifestFile, err)
	}
	if err := cfg.Validate(); err != nil {
		return RepoConfig{}, err
	}
	return cfg, nil
}

// Validate checks required template manifest fields.
func (c RepoConfig) Validate() error {
	if strings.TrimSpace(c.Name) == "" {
		return errors.New("manifest missing name")
	}
	if strings.TrimSpace(c.RuntimeLanguage) == "" {
		return errors.New("manifest missing runtime_language")
	}
	if strings.TrimSpace(c.RuntimePath) == "" {
		return errors.New("manifest missing runtime_path")
	}
	if strings.TrimSpace(c.CLIVersion) == "" {
		return errors.New("manifest missing cli_version")
	}
	if strings.TrimSpace(c.RuntimeVersion) == "" {
		return errors.New("manifest missing runtime_version")
	}
	if c.ProtocolVersion != 1 {
		return fmt.Errorf("manifest protocol_version = %d, want 1", c.ProtocolVersion)
	}
	return nil
}

// RuntimeDir returns the absolute path to the primary TypeScript runtime (registry/).
func (c RepoConfig) RuntimeDir(root string) string {
	return filepath.Join(root, filepath.FromSlash(c.RuntimePath))
}

// UIDir returns the absolute path to the companion dashboard UI (ui/) when configured.
func (c RepoConfig) UIDir(root string) string {
	if strings.TrimSpace(c.UIPath) == "" {
		return ""
	}
	return filepath.Join(root, filepath.FromSlash(c.UIPath))
}

// DistDir returns <root>/dist.
func DistDir(root string) string {
	return filepath.Join(root, "dist")
}

// LogsDir returns <root>/logs.
func LogsDir(root string) string {
	return filepath.Join(root, "logs")
}

// BinaryName returns the platform executable name for this CLI.
func BinaryName(name string) string {
	if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(name), ".exe") {
		return name + ".exe"
	}
	return name
}

// ExtraToolDirs returns extra standard toolchain directories beyond PATH:
// ~/.cargo/bin, %USERPROFILE%\.cargo\bin, and /usr/local/go/bin.
func ExtraToolDirs() []string {
	var dirs []string
	seen := map[string]bool{}
	add := func(d string) {
		d = strings.TrimSpace(d)
		if d == "" {
			return
		}
		clean := filepath.Clean(d)
		key := clean
		if runtime.GOOS == "windows" {
			key = strings.ToLower(clean)
		}
		if seen[key] {
			return
		}
		seen[key] = true
		dirs = append(dirs, clean)
	}

	if home, err := os.UserHomeDir(); err == nil && home != "" {
		add(filepath.Join(home, ".cargo", "bin"))
	}
	if profile := os.Getenv("USERPROFILE"); profile != "" {
		add(filepath.Join(profile, ".cargo", "bin"))
	}
	if runtime.GOOS != "windows" {
		add("/usr/local/go/bin")
	} else {
		add(`C:\Program Files\Go\bin`)
	}
	return dirs
}

// ToolchainEnv returns os.Environ() with ExtraToolDirs appended to PATH if missing.
func ToolchainEnv() []string {
	env := os.Environ()
	extras := ExtraToolDirs()
	if len(extras) == 0 {
		return env
	}
	pathIdx := -1
	pathKey := "PATH"
	pathVal := ""
	for i, kv := range env {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		k := kv[:eq]
		if strings.EqualFold(k, "PATH") {
			pathIdx = i
			pathKey = k
			pathVal = kv[eq+1:]
			break
		}
	}
	existing := filepath.SplitList(pathVal)
	present := map[string]bool{}
	for _, p := range existing {
		clean := filepath.Clean(p)
		if runtime.GOOS == "windows" {
			clean = strings.ToLower(clean)
		}
		present[clean] = true
	}
	for _, d := range extras {
		key := d
		if runtime.GOOS == "windows" {
			key = strings.ToLower(d)
		}
		if !present[key] {
			if info, err := os.Stat(d); err == nil && info.IsDir() {
				existing = append(existing, d)
				present[key] = true
			}
		}
	}
	joined := strings.Join(existing, string(os.PathListSeparator))
	if pathIdx >= 0 {
		env[pathIdx] = pathKey + "=" + joined
	} else {
		env = append(env, "PATH="+joined)
	}
	return env
}

// LookPath searches PATH first, then ExtraToolDirs.
func LookPath(name string) (string, error) {
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	candidates := []string{name}
	if runtime.GOOS == "windows" && filepath.Ext(name) == "" {
		candidates = []string{name + ".exe", name + ".cmd", name + ".bat", name + ".ps1", name}
	}
	for _, dir := range ExtraToolDirs() {
		for _, cand := range candidates {
			full := filepath.Join(dir, cand)
			if info, err := os.Stat(full); err == nil && !info.IsDir() {
				return full, nil
			}
		}
	}
	return "", fmt.Errorf("%s not found on PATH or standard toolchain paths", name)
}

// CheckTool locates a tool binary and probes its version line.
func CheckTool(name string, required bool, versionArgs ...string) ToolCheck {
	tc := ToolCheck{Name: name, Required: required}
	p, err := LookPath(name)
	if err != nil {
		tc.Error = err.Error()
		return tc
	}
	tc.Found = true
	tc.Path = p
	if len(versionArgs) == 0 {
		versionArgs = []string{"--version"}
	}
	cmd := exec.Command(p, versionArgs...)
	cmd.Env = ToolchainEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		tc.Error = fmt.Sprintf("version check failed: %v", err)
		return tc
	}
	line := strings.TrimSpace(string(out))
	if idx := strings.IndexAny(line, "\r\n"); idx >= 0 {
		line = strings.TrimSpace(line[:idx])
	}
	tc.Version = line
	return tc
}
