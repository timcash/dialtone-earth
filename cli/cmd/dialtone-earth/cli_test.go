package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/timcash/dialtone-earth/cli/internal/config"
)

func TestHelpAndUnknownAction(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := Run([]string{"help"}, &out, &errBuf); code != 0 {
		t.Fatalf("help exit=%d stderr=%s", code, errBuf.String())
	}
	for _, want := range []string{"usage: dialtone-earth <action>", "build", "test", "dev", "serve", "deploy", "auth", "code"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("help missing %q:\n%s", want, out.String())
		}
	}

	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"not-a-command"}, &out, &errBuf); code != 2 {
		t.Fatalf("unknown action exit=%d, want 2", code)
	}
}

func TestVersionReadsRootManifest(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := Run([]string{"version"}, &out, &errBuf); code != 0 {
		t.Fatalf("version exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "dialtone-earth") || !strings.Contains(out.String(), "protocol=1") {
		t.Fatalf("unexpected version output: %q", out.String())
	}
}

func TestDeployIsDryRunOnly(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := Run([]string{"deploy", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("deploy --json exit=%d stderr=%s", code, errBuf.String())
	}
	var plan deployPlan
	if err := json.Unmarshal(out.Bytes(), &plan); err != nil {
		t.Fatalf("parse deploy plan: %v\n%s", err, out.String())
	}
	if plan.Mode != "dry-run" || plan.RemoteChanges {
		t.Fatalf("expected dry-run with remote_changes=false, got %+v", plan)
	}

	for _, args := range [][]string{{"deploy", "--live"}, {"deploy", "--apply"}, {"deploy", "--dry-run=false"}} {
		out.Reset()
		errBuf.Reset()
		if code := Run(args, &out, &errBuf); code == 0 {
			t.Errorf("%v unexpectedly succeeded; deploy must be dry-run only", args)
		}
	}
}

func TestAuthReadiesEnvironmentWithoutGHOrUV(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := Run([]string{"auth", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("auth --json exit=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	var report authReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("parse auth report: %v\n%s", err, out.String())
	}
	if !report.Ready || !report.ConfigValid || !report.NoGHOrUV {
		t.Fatalf("expected ready environment report, got %+v", report)
	}
	for _, tc := range report.Toolchains {
		if tc.Name == "gh" || tc.Name == "uv" {
			t.Fatalf("auth must not require or check %q", tc.Name)
		}
	}

	// Ensure unknown arguments are not echoed back.
	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"auth", "status", "--secret", "sentinel-do-not-echo"}, &out, &errBuf); code != 2 {
		t.Fatalf("invalid auth args exit=%d, want 2", code)
	}
	if strings.Contains(out.String()+errBuf.String(), "sentinel-do-not-echo") {
		t.Fatal("auth echoed an invalid argument")
	}
}

func TestCodePackageWritesArtifactsAndChecksums(t *testing.T) {
	tmp := t.TempDir()
	var out, errBuf bytes.Buffer
	if code := Run([]string{"code", "package", "--out", tmp, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("code package exit=%d stderr=%s", code, errBuf.String())
	}
	for _, rel := range []string{"index.html", "manifest.json", "manifest.json.sha256", "source.tar.gz", "source.tar.gz.sha256"} {
		if _, err := os.Stat(filepath.Join(tmp, rel)); err != nil {
			t.Errorf("missing packaged code artifact %s: %v", rel, err)
		}
	}
}

func TestReadmeHasNoEmDashAndDocumentsTemplateCLI(t *testing.T) {
	root, err := config.FindRepoRoot("")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(root, "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Contains(text, "\u2014") {
		t.Fatal("README.md contains an em-dash character (U+2014)")
	}
	for _, cmd := range []string{"build", "test", "dev", "deploy", "auth", "code"} {
		if !strings.Contains(text, cmd) {
			t.Errorf("README.md missing documentation for %q", cmd)
		}
	}
}
