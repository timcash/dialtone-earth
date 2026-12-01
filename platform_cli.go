package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

const defaultPlatformURL = "https://dialtone.earth"

func cliTokenCandidatePaths() []string {
	var paths []string
	if root, err := projectRoot(); err == nil {
		paths = append(paths, filepath.Join(root, ".dialtone-earth", "token"))
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		paths = append(paths, filepath.Join(home, ".config-dialtone-earth", "token"))
	}
	return paths
}

func loadPlatformAuthToken(tokenFile string) (string, error) {
	if trimmed := strings.TrimSpace(tokenFile); trimmed != "" {
		raw, err := os.ReadFile(trimmed)
		if err != nil {
			return "", fmt.Errorf("read token file %s: %w", trimmed, err)
		}
		if tok := strings.TrimSpace(string(raw)); tok != "" {
			return tok, nil
		}
	}
	for _, envKey := range []string{"DIALTONE_CLI_TOKEN", "DIALTONE_LIVE_TOKEN"} {
		if tok := strings.TrimSpace(os.Getenv(envKey)); tok != "" {
			return tok, nil
		}
	}
	for _, p := range cliTokenCandidatePaths() {
		if raw, err := os.ReadFile(p); err == nil {
			if tok := strings.TrimSpace(string(raw)); tok != "" {
				return tok, nil
			}
		}
	}
	if tok, err := loadLiveControlToken(""); err == nil && tok != "" {
		return tok, nil
	}
	return "", errors.New("not signed in; run `dialtone-earth auth login <email>` first")
}

func saveCliToken(token string) ([]string, error) {
	var saved []string
	for _, p := range cliTokenCandidatePaths() {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			continue
		}
		if err := os.WriteFile(p, []byte(strings.TrimSpace(token)+"\n"), 0o600); err != nil {
			continue
		}
		saved = append(saved, p)
	}
	if len(saved) == 0 {
		return nil, errors.New("failed to save CLI token to disk")
	}
	return saved, nil
}

func deleteLocalCliTokens() {
	for _, p := range cliTokenCandidatePaths() {
		_ = os.Remove(p)
	}
}

func generatePKCEPair() (verifier, challenge string, err error) {
	var raw [32]byte
	if _, err = rand.Read(raw[:]); err != nil {
		return "", "", err
	}
	verifier = hex.EncodeToString(raw[:])
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge, nil
}

func platformJSONRequest(
	client *http.Client,
	method, targetURL, bearer string,
	body any,
) (int, []byte, error) {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, targetURL, reader)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if strings.TrimSpace(bearer) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(bearer))
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	return resp.StatusCode, out, err
}

func runAuthLogin(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("auth login", flag.ContinueOnError)
	fs.SetOutput(stderr)
	baseURL := fs.String("url", defaultPlatformURL, "Base URL of dialtone.earth")
	channel := fs.String("channel", "dialtone", "Channel scope (default: dialtone)")
	device := fs.String("device", "", "Device label (default: hostname)")
	timeout := fs.Duration("timeout", 4*time.Minute, "Max time to wait for email confirmation")
	pollInterval := fs.Duration("poll-interval", 2*time.Second, "Poll interval")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 || !strings.Contains(fs.Arg(0), "@") {
		fmt.Fprintln(stderr, "usage: dialtone-earth auth login <email> [--url https://dialtone.earth] [--channel dialtone]")
		return 2
	}
	email := strings.TrimSpace(strings.ToLower(fs.Arg(0)))
	devName := strings.TrimSpace(*device)
	if devName == "" {
		devName, _ = os.Hostname()
	}
	if devName == "" {
		devName = "cli-device"
	}

	verifier, challenge, err := generatePKCEPair()
	if err != nil {
		fmt.Fprintf(stderr, "auth login failed: %v\n", err)
		return 1
	}
	origin := strings.TrimRight(strings.TrimSpace(*baseURL), "/")
	code, raw, err := platformJSONRequest(nil, http.MethodPost, origin+"/api/cli/auth/start", "", map[string]string{
		"email":          email,
		"code_challenge": challenge,
		"device_name":    devName,
		"channel":        strings.TrimSpace(*channel),
	})
	if err != nil || code != http.StatusOK {
		fmt.Fprintf(stderr, "auth login start failed (status=%d err=%v): %s\n", code, err, strings.TrimSpace(string(raw)))
		return 1
	}
	var startResp struct {
		State      string `json:"state"`
		VerifyCode string `json:"verify_code"`
	}
	if err := json.Unmarshal(raw, &startResp); err != nil || startResp.State == "" {
		fmt.Fprintf(stderr, "auth login invalid start response: %s\n", strings.TrimSpace(string(raw)))
		return 1
	}
	fmt.Fprintf(stdout, "dialtone-earth PKCE sign-in started for %s (device=%s)\n", email, devName)
	fmt.Fprintf(stdout, "Verification code: %s\n", startResp.VerifyCode)
	fmt.Fprintf(stdout, "Check your email and click 'Confirm & Sign In CLI'...\n")

	deadline := time.Now().Add(*timeout)
	interval := *pollInterval
	if interval <= 0 {
		interval = 2 * time.Second
	}
	for time.Now().Before(deadline) {
		pCode, pRaw, pErr := platformJSONRequest(nil, http.MethodPost, origin+"/api/cli/auth/poll", "", map[string]string{
			"state":         startResp.State,
			"code_verifier": verifier,
		})
		if pErr == nil && pCode == http.StatusOK {
			var pollResp struct {
				Status      string   `json:"status"`
				Token       string   `json:"token"`
				Email       string   `json:"email"`
				DeviceID    string   `json:"device_id"`
				IsSuperuser bool     `json:"is_superuser"`
				TestAccess  bool     `json:"test_access"`
				Channels    []string `json:"channels"`
			}
			if json.Unmarshal(pRaw, &pollResp) == nil && pollResp.Status == "approved" && pollResp.Token != "" {
				saved, saveErr := saveCliToken(pollResp.Token)
				if saveErr != nil {
					fmt.Fprintf(stderr, "auth login approved, but failed saving token: %v\n", saveErr)
					return 1
				}
				fmt.Fprintf(stdout, "Signed in as %s (device=%s, superuser=%v, test_access=%v, channels=%s)\n",
					pollResp.Email, pollResp.DeviceID, pollResp.IsSuperuser, pollResp.TestAccess, strings.Join(pollResp.Channels, ","))
				fmt.Fprintf(stdout, "Saved scoped CLI token to %s\n", saved[0])
				return 0
			}
		} else if pCode == http.StatusNotFound || pCode == http.StatusUnauthorized {
			fmt.Fprintf(stderr, "auth login failed (status=%d): %s\n", pCode, strings.TrimSpace(string(pRaw)))
			return 1
		}
		time.Sleep(interval)
	}
	fmt.Fprintln(stderr, "auth login timed out waiting for email confirmation")
	return 1
}

func runAuthWhoami(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("auth whoami", flag.ContinueOnError)
	fs.SetOutput(stderr)
	baseURL := fs.String("url", defaultPlatformURL, "Base URL of dialtone.earth")
	tokenFile := fs.String("token-file", "", "Optional token file override")
	jsonOut := fs.Bool("json", false, "Output raw JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	tok, err := loadPlatformAuthToken(*tokenFile)
	if err != nil {
		fmt.Fprintf(stderr, "auth whoami: %v\n", err)
		return 1
	}
	origin := strings.TrimRight(strings.TrimSpace(*baseURL), "/")
	code, raw, err := platformJSONRequest(nil, http.MethodGet, origin+"/api/cli/auth/whoami", tok, nil)
	if err != nil || code != http.StatusOK {
		fmt.Fprintf(stderr, "auth whoami failed (status=%d err=%v): %s\n", code, err, strings.TrimSpace(string(raw)))
		return 1
	}
	if *jsonOut {
		_, _ = stdout.Write(append(bytes.TrimSpace(raw), '\n'))
		return 0
	}
	var info struct {
		Email       string   `json:"email"`
		Via         string   `json:"via"`
		DeviceID    string   `json:"device_id"`
		IsSuperuser bool     `json:"is_superuser"`
		CanEdit     bool     `json:"can_edit"`
		TestAccess  bool     `json:"test_access"`
		Channels    []string `json:"channels"`
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		fmt.Fprintf(stderr, "auth whoami invalid JSON: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "email:       %s\nvia:         %s\ndevice_id:   %s\nsuperuser:   %v\ncan_edit:    %v\ntest_access: %v\nchannels:    %s\n",
		info.Email, info.Via, info.DeviceID, info.IsSuperuser, info.CanEdit, info.TestAccess, strings.Join(info.Channels, ", "))
	return 0
}

func runAuthLogout(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("auth logout", flag.ContinueOnError)
	fs.SetOutput(stderr)
	baseURL := fs.String("url", defaultPlatformURL, "Base URL of dialtone.earth")
	tokenFile := fs.String("token-file", "", "Optional token file override")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if tok, err := loadPlatformAuthToken(*tokenFile); err == nil && tok != "" {
		origin := strings.TrimRight(strings.TrimSpace(*baseURL), "/")
		_, _, _ = platformJSONRequest(nil, http.MethodPost, origin+"/api/cli/auth/logout", tok, nil)
	}
	deleteLocalCliTokens()
	fmt.Fprintln(stdout, "Logged out and revoked local CLI token.")
	return 0
}

func runPull(args []string, stdout, stderr io.Writer) error {
	return runCodePull(args, stdout, stderr)
}

type laneFileUpload struct {
	RelPath     string
	AbsPath     string
	SHA256      string
	ContentType string
	Bytes       int64
}

func collectDistFiles(distDir string) ([]laneFileUpload, error) {
	var files []laneFileUpload
	err := filepath.WalkDir(distDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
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
		slashRel := "/" + filepath.ToSlash(rel)
		ct := mime.TypeByExtension(strings.ToLower(filepath.Ext(slashRel)))
		if ct == "" {
			ct = "application/octet-stream"
		}
		files = append(files, laneFileUpload{
			RelPath:     slashRel,
			AbsPath:     path,
			SHA256:      hex.EncodeToString(sum[:]),
			ContentType: ct,
			Bytes:       int64(len(raw)),
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].RelPath < files[j].RelPath })
	return files, nil
}

func pushDistToTestLane(
	root, baseURL, token, message string,
	noBuild bool,
	stdout, stderr io.Writer,
) error {
	start := time.Now()
	regDir := filepath.Join(root, "registry")
	if !noBuild {
		if err := typecheckTypeScript(root, stdout, stderr); err != nil {
			return fmt.Errorf("typecheck TypeScript (tsgo): %w", err)
		}
		if err := buildRegistryFrontend(root, stdout, stderr); err != nil {
			return fmt.Errorf("build registry/dist (esbuild): %w", err)
		}
	}
	distDir := filepath.Join(regDir, "dist")
	files, err := collectDistFiles(distDir)
	if err != nil {
		return fmt.Errorf("scan %s: %w", distDir, err)
	}
	if len(files) == 0 {
		return fmt.Errorf("no files found in %s", distDir)
	}

	origin := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	hashes := make([]string, 0, len(files))
	seen := map[string]bool{}
	for _, f := range files {
		if !seen[f.SHA256] {
			seen[f.SHA256] = true
			hashes = append(hashes, f.SHA256)
		}
	}

	code, raw, err := platformJSONRequest(nil, http.MethodPost, origin+"/api/lanes/blobs/check", token, map[string]any{
		"hashes": hashes,
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("POST /api/lanes/blobs/check failed (status=%d err=%v): %s", code, err, strings.TrimSpace(string(raw)))
	}
	var checkResp struct {
		Missing []string `json:"missing"`
	}
	if err := json.Unmarshal(raw, &checkResp); err != nil {
		return err
	}
	missingSet := map[string]bool{}
	for _, h := range checkResp.Missing {
		missingSet[strings.ToLower(h)] = true
	}

	client := &http.Client{Timeout: 45 * time.Second}
	uploaded := 0
	for _, f := range files {
		if !missingSet[f.SHA256] {
			continue
		}
		missingSet[f.SHA256] = false
		data, err := os.ReadFile(f.AbsPath)
		if err != nil {
			return err
		}
		req, err := http.NewRequest(http.MethodPut, origin+"/api/lanes/blobs/"+f.SHA256, bytes.NewReader(data))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", f.ContentType)
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("PUT blob %s failed (status=%d): %s", f.RelPath, resp.StatusCode, strings.TrimSpace(string(respBody)))
		}
		uploaded++
	}

	filesMap := make(map[string]map[string]any, len(files))
	for _, f := range files {
		filesMap[f.RelPath] = map[string]any{
			"sha256":       f.SHA256,
			"content_type": f.ContentType,
			"bytes":        f.Bytes,
		}
	}
	_, gitSHA := diagGitInfo(root)
	code, raw, err = platformJSONRequest(client, http.MethodPost, origin+"/api/lanes/test", token, map[string]any{
		"message": message,
		"git_sha": gitSHA,
		"files":   filesMap,
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("POST /api/lanes/test failed (status=%d err=%v): %s", code, err, strings.TrimSpace(string(raw)))
	}
	fmt.Fprintf(stdout, "push --test: published %d file(s) (%d new blob(s) uploaded) to TEST lane in %dms (MAIN untouched)\n",
		len(files), uploaded, time.Since(start).Milliseconds())
	return nil
}

func runPush(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("push", flag.ContinueOnError)
	fs.SetOutput(stderr)
	testLane := fs.Bool("test", true, "Push preview build to isolated TEST lane (leaving MAIN untouched)")
	noBuild := fs.Bool("no-build", false, "Skip rebuilding registry/dist before uploading")
	baseURL := fs.String("url", defaultPlatformURL, "Base URL of dialtone.earth")
	tokenFile := fs.String("token-file", "", "Optional token file override")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !*testLane {
		return errors.New("use `dialtone-earth promote` to flip TEST -> MAIN")
	}
	root, err := projectRoot()
	if err != nil {
		return err
	}
	tok, err := loadPlatformAuthToken(*tokenFile)
	if err != nil {
		return err
	}
	msg := strings.TrimSpace(strings.Join(fs.Args(), " "))
	if msg == "" {
		msg = "TEST preview push"
	}
	return pushDistToTestLane(root, *baseURL, tok, msg, *noBuild, stdout, stderr)
}

func runWatch(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("watch", flag.ContinueOnError)
	flags.SetOutput(stderr)
	baseURL := flags.String("url", defaultPlatformURL, "Base URL of dialtone.earth")
	tokenFile := flags.String("token-file", "", "Optional token file override")
	interval := flags.Duration("interval", 1*time.Second, "File scan interval")
	if err := flags.Parse(args); err != nil {
		return err
	}
	root, err := projectRoot()
	if err != nil {
		return err
	}
	tok, err := loadPlatformAuthToken(*tokenFile)
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	snapshotTree := func() string {
		h := sha256.New()
		watchDirs := []string{
			filepath.Join(root, "registry", "src"),
			filepath.Join(root, "registry", "public"),
			filepath.Join(root, "registry", "index.html"),
		}
		for _, target := range watchDirs {
			_ = filepath.WalkDir(target, func(path string, d fs.DirEntry, walkErr error) error {
				if walkErr != nil || d.IsDir() {
					return nil
				}
				if info, statErr := d.Info(); statErr == nil {
					fmt.Fprintf(h, "%s:%d:%d\n", path, info.Size(), info.ModTime().UnixNano())
				}
				return nil
			})
		}
		return hex.EncodeToString(h.Sum(nil))
	}

	fmt.Fprintf(stdout, "watch: live-editing TEST lane on %s (MAIN untouched; Ctrl+C to stop)\n", *baseURL)
	lastHash := snapshotTree()
	if err := pushDistToTestLane(root, *baseURL, tok, "watch initial sync", false, stdout, stderr); err != nil {
		fmt.Fprintf(stderr, "watch initial push error: %v\n", err)
	}
	ticker := time.NewTicker(*interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			fmt.Fprintln(stdout, "watch: stopped")
			return nil
		case <-ticker.C:
			cur := snapshotTree()
			if cur != lastHash {
				lastHash = cur
				fmt.Fprintf(stdout, "\nwatch: change detected at %s -> syncing TEST lane...\n", time.Now().Format("15:04:05"))
				if err := pushDistToTestLane(root, *baseURL, tok, "watch save", false, stdout, stderr); err != nil {
					fmt.Fprintf(stderr, "watch push error: %v\n", err)
				}
			}
		}
	}
}

func runPromote(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("promote", flag.ContinueOnError)
	fs.SetOutput(stderr)
	discard := fs.Bool("discard", false, "Discard unpromoted TEST preview so TEST matches MAIN")
	baseURL := fs.String("url", defaultPlatformURL, "Base URL of dialtone.earth")
	tokenFile := fs.String("token-file", "", "Optional token file override")
	if err := fs.Parse(args); err != nil {
		return err
	}
	tok, err := loadPlatformAuthToken(*tokenFile)
	if err != nil {
		return err
	}
	origin := strings.TrimRight(strings.TrimSpace(*baseURL), "/")
	msg := strings.TrimSpace(strings.Join(fs.Args(), " "))
	gitSHA := ""
	if root, rErr := projectRoot(); rErr == nil {
		_, gitSHA = diagGitInfo(root)
	}
	payload := map[string]any{
		"discard": *discard,
		"message": msg,
		"git_sha": gitSHA,
	}
	code, raw, err := platformJSONRequest(nil, http.MethodPost, origin+"/api/lanes/promote", tok, payload)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("POST /api/lanes/promote failed (status=%d err=%v): %s", code, err, strings.TrimSpace(string(raw)))
	}
	if *discard {
		fmt.Fprintln(stdout, "promote --discard: reset TEST lane back to MAIN.")
		return nil
	}
	var resp struct {
		Rev int `json:"rev"`
	}
	_ = json.Unmarshal(raw, &resp)
	fmt.Fprintf(stdout, "promote: flipped TEST -> MAIN atomically (rev %d) on %s\n", resp.Rev, origin)
	return nil
}

func runRollback(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("rollback", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rev := fs.Int("rev", 0, "Target revision number to roll back or roll forward to")
	baseURL := fs.String("url", defaultPlatformURL, "Base URL of dialtone.earth")
	tokenFile := fs.String("token-file", "", "Optional token file override")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *rev < 1 {
		return errors.New("rollback requires --rev <N> (e.g. `dialtone-earth rollback --rev 3`)")
	}
	tok, err := loadPlatformAuthToken(*tokenFile)
	if err != nil {
		return err
	}
	origin := strings.TrimRight(strings.TrimSpace(*baseURL), "/")
	code, raw, err := platformJSONRequest(nil, http.MethodPost, origin+"/api/lanes/rollback", tok, map[string]any{
		"rev": *rev,
	})
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("POST /api/lanes/rollback failed (status=%d err=%v): %s", code, err, strings.TrimSpace(string(raw)))
	}
	fmt.Fprintf(stdout, "rollback: switched MAIN to rev %d on %s\n", *rev, origin)
	return nil
}
