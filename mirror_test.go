package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// newMirrorTestRepo creates a throwaway git repo with one commit on main.
func newMirrorTestRepo(t *testing.T) (dir, sha string) {
	t.Helper()
	dir = t.TempDir()
	for _, args := range [][]string{
		{"init", "-q", "-b", "main"},
		{"config", "user.email", "mirror-test@example.invalid"},
		{"config", "user.name", "mirror test"},
		{"config", "commit.gpgsign", "false"},
	} {
		mustGit(t, dir, args...)
	}
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("mirror test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit(t, dir, "add", "README.md")
	mustGit(t, dir, "commit", "-q", "-m", "init")
	sha = strings.TrimSpace(mustGit(t, dir, "rev-parse", "HEAD"))
	return dir, sha
}

func mustGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// isolateMirrorEnv keeps tests from touching the real mirror key or config.
func isolateMirrorEnv(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("DIALTONE_MIRROR", "")
	t.Setenv("DIALTONE_MIRROR_KEY", "")
	t.Setenv("DIALTONE_MIRROR_TIMEOUT", "20s")
	t.Setenv("GIT_TERMINAL_PROMPT", "0")
}

func fakeCodeRegistry(t *testing.T, pushes *int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/push") {
			*pushes++
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"bundle_url":"https://example.invalid/b","bundle_bytes":1,"bundle_sha256":"abcdef0123456789"}`))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestMirrorFailureNeverFailsCodePush(t *testing.T) {
	isolateMirrorEnv(t)
	dir, _ := newMirrorTestRepo(t)
	pushes := 0
	srv := fakeCodeRegistry(t, &pushes)
	t.Setenv("DIALTONE_LIVE_TOKEN", "test-token")
	// Unreachable mirror: a path that does not exist (no network needed).
	t.Setenv("DIALTONE_MIRROR", filepath.Join(t.TempDir(), "does-not-exist.git"))
	t.Chdir(dir)

	var out, errBuf bytes.Buffer
	code := Run([]string{"code", "push", "--repo", "mirrortest", "--branch", "main", "--no-archive", "--url", srv.URL}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("code push must succeed even when the mirror fails; exit=%d\nstdout:%s\nstderr:%s", code, out.String(), errBuf.String())
	}
	if pushes != 1 {
		t.Fatalf("expected exactly 1 R2 push before mirroring, got %d", pushes)
	}
	if !strings.Contains(out.String(), "mirror: WARNING") {
		t.Fatalf("expected mirror warning in output, got:\n%s", out.String())
	}
}

func TestMirrorPushesExactShaToMain(t *testing.T) {
	isolateMirrorEnv(t)
	dir, sha := newMirrorTestRepo(t)
	bare := filepath.Join(t.TempDir(), "mirror.git")
	mustGit(t, t.TempDir(), "init", "-q", "--bare", bare)
	t.Setenv("DIALTONE_MIRROR", bare)
	var out bytes.Buffer
	if st := mirrorToGitHub(dir, "mirrortest", "main", sha, false, &out); st != mirrorOK {
		t.Fatalf("expected mirror ok, got %s: %s", st, out.String())
	}
	got := strings.TrimSpace(mustGit(t, bare, "rev-parse", "refs/heads/main"))
	if got != sha {
		t.Fatalf("mirror main = %s, want %s", got, sha)
	}
}

func TestMirrorSkips(t *testing.T) {
	isolateMirrorEnv(t)
	dir, sha := newMirrorTestRepo(t)
	var out bytes.Buffer
	if st := mirrorToGitHub(dir, "r", "main", sha, true, &out); st != mirrorSkipped {
		t.Fatalf("--no-mirror should skip, got %s", st)
	}
	t.Setenv("DIALTONE_MIRROR", "off")
	if st := mirrorToGitHub(dir, "r", "main", sha, false, &out); st != mirrorSkipped {
		t.Fatalf("DIALTONE_MIRROR=off should skip, got %s", st)
	}
	t.Setenv("DIALTONE_MIRROR", "")
	if st := mirrorToGitHub(dir, "r", "main", sha, false, &out); st != mirrorSkipped {
		t.Fatalf("unconfigured mirror should skip, got %s", st)
	}
	t.Setenv("DIALTONE_MIRROR", filepath.Join(t.TempDir(), "x.git"))
	if st := mirrorToGitHub(dir, "r", "feature/x", sha, false, &out); st != mirrorSkipped {
		t.Fatalf("non-main branch should not be mirrored to main, got %s", st)
	}
}

func TestRedactMirrorURL(t *testing.T) {
	if got := redactMirrorURL("https://user:secret@github.com/o/r.git"); strings.Contains(got, "secret") {
		t.Fatalf("token leaked in %q", got)
	}
}

// The live deploy path must be pure-Go only: no pnpm/Wrangler fallback anywhere.
func TestDeployHasNoWranglerFallback(t *testing.T) {
	for _, f := range []string{"cli.go", "live.go", "registry.go", "toolchain.go"} {
		src := readFileString(t, f)
		for _, forbidden := range []string{`exec.Command("pnpm"`, `"wrangler", "deploy"`, `"wrangler", "secret"`, "cloudflareWranglerEnv"} {
			if strings.Contains(src, forbidden) {
				t.Errorf("%s must not contain %s", f, forbidden)
			}
		}
	}
}

func TestDeployLiveMissingCredsErrors(t *testing.T) {
	for _, k := range []string{"CLOUDFLARE_API_TOKEN", "CLOUDFLARE_ACCOUNT_ID"} {
		t.Setenv(k, "")
	}
	root, err := projectRoot()
	if err != nil {
		t.Skip("no project root")
	}
	if tok, acc := loadCloudflareDeployEnv(root); tok != "" && acc != "" {
		t.Skip("repo-local cloudflare-token.env present; cannot test missing-creds path here")
	}
	if err := runDeployLive("test", &bytes.Buffer{}, &bytes.Buffer{}); err != errMissingCloudflareCreds {
		t.Fatalf("expected errMissingCloudflareCreds, got %v", err)
	}
	if _, err := workerScriptForTarget("bogus"); err == nil {
		t.Fatal("unknown target must error")
	}
	if s, _ := workerScriptForTarget("test"); s != "dialtone-earth-test" {
		t.Fatalf("test target -> %s", s)
	}
}
