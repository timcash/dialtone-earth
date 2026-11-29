package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFindRepoRootAndLoadManifest(t *testing.T) {
	root, err := FindRepoRoot("")
	if err != nil {
		t.Fatalf("FindRepoRoot: %v", err)
	}
	cfg, err := Load(root)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Name != "dialtone-earth" {
		t.Fatalf("Name = %q, want dialtone-earth", cfg.Name)
	}
	if cfg.RuntimeLanguage != "typescript" {
		t.Fatalf("RuntimeLanguage = %q, want typescript", cfg.RuntimeLanguage)
	}
	if cfg.RuntimePath != "registry" {
		t.Fatalf("RuntimePath = %q, want registry", cfg.RuntimePath)
	}
	if cfg.ProtocolVersion != 1 {
		t.Fatalf("ProtocolVersion = %d, want 1", cfg.ProtocolVersion)
	}
	if cfg.CodeRoute != "/code" {
		t.Fatalf("CodeRoute = %q, want /code", cfg.CodeRoute)
	}
}

func TestValidateRejectsInvalidProtocol(t *testing.T) {
	dir := t.TempDir()
	bad := `{"name":"x","runtime_language":"typescript","runtime_path":"registry","cli_version":"0.1.0","runtime_version":"0.1.0","protocol_version":2}`
	if err := os.WriteFile(filepath.Join(dir, ManifestFile), []byte(bad), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("expected error for protocol_version != 1")
	}
}

func TestCheckToolFindsGo(t *testing.T) {
	tc := CheckTool("go", true, "version")
	if !tc.Found || tc.Version == "" {
		t.Fatalf("expected go toolchain to be detected, got %+v", tc)
	}
}
