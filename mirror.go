package main

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// GitHub is a downstream, one-way mirror of the canonical Cloudflare R2 code store.
// Nothing in the CLI reads from GitHub. After R2 has accepted a push of branch main,
// mirrorToGitHub force-pushes that exact commit to the mirror's refs/heads/main.
// It is best-effort: bounded by a short timeout, prints a warning on failure, and
// never returns an error, so it can never change the exit code of a push.

const defaultMirrorTimeout = 60 * time.Second

type mirrorStatus string

const (
	mirrorSkipped mirrorStatus = "skipped"
	mirrorOK      mirrorStatus = "ok"
	mirrorFailed  mirrorStatus = "failed"
)

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func mirrorDisabledValue(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "off", "0", "false", "no", "none", "disabled":
		return true
	}
	return false
}

// resolvePushBranch returns the branch name used for a push (explicit, else current, else main).
func resolvePushBranch(dir, branch string) string {
	if b := strings.TrimSpace(branch); b != "" {
		return b
	}
	b, err := runGitOutput(dir, "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil || b == "" || b == "HEAD" {
		return "main"
	}
	return b
}

func gitConfigValue(dir, key string) string {
	out, err := exec.Command("git", "-C", dir, "config", "--get", key).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// redactMirrorURL strips any userinfo (e.g. a token in https://x@github.com/...) before printing.
func redactMirrorURL(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.User != nil {
		u.User = url.User("***")
		return u.String()
	}
	return raw
}

func mirrorToGitHub(dir, repo, branch, sha string, skip bool, stdout io.Writer) mirrorStatus {
	if skip {
		fmt.Fprintln(stdout, "mirror: skipped (--no-mirror)")
		return mirrorSkipped
	}
	envMirror := os.Getenv("DIALTONE_MIRROR")
	if mirrorDisabledValue(envMirror) {
		fmt.Fprintln(stdout, "mirror: skipped (DIALTONE_MIRROR=off)")
		return mirrorSkipped
	}
	target := firstNonEmpty(envMirror, gitConfigValue(dir, "dialtone.mirror"))
	if target == "" || mirrorDisabledValue(target) {
		fmt.Fprintln(stdout, "mirror: skipped (no dialtone.mirror configured)")
		return mirrorSkipped
	}
	mirrorBranch := firstNonEmpty(gitConfigValue(dir, "dialtone.mirrorBranch"), "main")
	if strings.TrimSpace(branch) != mirrorBranch {
		fmt.Fprintf(stdout, "mirror: skipped (pushed branch %q is not %q)\n", branch, mirrorBranch)
		return mirrorSkipped
	}
	if strings.TrimSpace(sha) == "" {
		fmt.Fprintln(stdout, "mirror: WARNING skipped (no commit sha)")
		return mirrorSkipped
	}
	timeout := defaultMirrorTimeout
	if d, err := time.ParseDuration(strings.TrimSpace(os.Getenv("DIALTONE_MIRROR_TIMEOUT"))); err == nil && d > 0 {
		timeout = d
	}
	keyPath := firstNonEmpty(os.Getenv("DIALTONE_MIRROR_KEY"), gitConfigValue(dir, "dialtone.mirrorKey"))
	if keyPath == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			cand := filepath.Join(home, ".config", "timcash-auth", "github-mirror-"+repo+".key")
			if fileExists(cand) {
				keyPath = cand
			}
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "push", "--force", "--no-verify", "--quiet", target, sha+":refs/heads/"+mirrorBranch)
	cmd.Dir = dir
	env := append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	if keyPath != "" {
		sshCmd := fmt.Sprintf(`ssh -i "%s" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10`, filepath.ToSlash(keyPath))
		env = append(env, "GIT_SSH_COMMAND="+sshCmd)
	}
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	shown := redactMirrorURL(target)
	if ctx.Err() == context.DeadlineExceeded {
		fmt.Fprintf(stdout, "mirror: WARNING timed out after %s pushing %s to %s (R2 push already succeeded)\n", timeout, shortSHA(sha), shown)
		return mirrorFailed
	}
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 400 {
			msg = msg[:400] + "..."
		}
		fmt.Fprintf(stdout, "mirror: WARNING push of %s to %s failed: %v %s (R2 push already succeeded)\n", shortSHA(sha), shown, err, msg)
		return mirrorFailed
	}
	fmt.Fprintf(stdout, "mirror: %s -> %s refs/heads/%s (one-way GitHub copy)\n", shortSHA(sha), shown, mirrorBranch)
	return mirrorOK
}

func shortSHA(sha string) string {
	if len(sha) > 10 {
		return sha[:10]
	}
	return sha
}
