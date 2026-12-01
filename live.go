package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultLiveSiteURL       = "https://dialtone.earth"
	defaultCloudflareAccount = "e2f771d3f869b99b6bd643050699d234"
	defaultWorkerName        = "dialtone-earth"
)

const liveUsage = `usage: dialtone-earth live <subcommand> [flags]

Modify the public https://dialtone.earth/ website live on the internet (updates
open browsers in ~1.5s without redeploying or refreshing).

Subcommands:
  status      Show current live site state (public GET /api/live)
  set         Apply live edits to https://dialtone.earth/ (PATCH /api/live)
  reset       Clear all live overrides back to stock defaults (DELETE /api/live)
  watch       Watch local files and auto-deploy live to https://dialtone.earth/
  init-token  Generate LIVE_CONTROL_TOKEN locally and upload to Cloudflare Worker

Flags for "live set":
  --banner <text>     Live announcement bar across the top (empty "" clears)
  --title <text>      Custom header wordmark & page title (empty "" clears)
  --badge <text>      Custom status badge pill (empty "" clears)
  --headline <text>   Custom overview & tour headline (empty "" clears)
  --subline <text>    Custom overview & tour subtitle (empty "" clears)
  --theme <mode>      Switch site theme live: light, dark, or "" to clear
  --view <view>       Switch view live: overview, network, host, users, tests, log
  --network <slug>    Focus 3D globe on network: sim-atlas, sim-foundry, sim-orbit
  --tour <mode>       Guided tour playback: play, pause, or "" to clear
  --fullscreen <mode> Fullscreen table over faded globe: on, off, or "" to clear
  --url <url>         Target site base URL (default: https://dialtone.earth)
  --token-file <path> Path to LIVE_CONTROL_TOKEN file (or set DIALTONE_LIVE_TOKEN)
  --json              Emit raw JSON response

Flags for "live watch":
  --test              Run synced staging tests on every file save (default: true)
  --browser           Drive persistent CDP Chrome projected into test.dialtone.earth (default: true)
  --keep-signed-in    Preserve the authenticated LIVE metal session in Chrome (default: true)
  --deploy-on-pass    Opt-in auto-deploy on pass (default: false — promote manually from test.dialtone.earth)
  --push              Also push git bundle + source archives to Cloudflare R2 on pass
  --filter <regexp>   Optional Go test filter regexp (empty runs all tests)
  --screenshots       Capture annotated test UI screenshots after each loop (default: true, dry-run)
  --screenshots-publish-live  Explicitly upload screenshots to Cloudflare R2 (default: false)
  --interval <dur>    File change poll interval (default: 1.2s)
`

type liveSiteState struct {
	Revision    int     `json:"revision"`
	UpdatedAt   *string `json:"updated_at"`
	UpdatedBy   *string `json:"updated_by"`
	Title       *string `json:"title"`
	Badge       *string `json:"badge"`
	Banner      *string `json:"banner"`
	Headline    *string `json:"headline"`
	Subline     *string `json:"subline"`
	Theme       *string `json:"theme"`
	View        *string `json:"view"`
	Network     *string `json:"network"`
	TourPlaying *bool   `json:"tour_playing"`
	Fullscreen  *bool   `json:"fullscreen"`
}

func defaultLiveTokenPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config-dialtone-earth", "live-control-token.txt"), nil
}

func loadLiveControlToken(tokenFile string) (string, error) {
	if envTok := strings.TrimSpace(os.Getenv("DIALTONE_LIVE_TOKEN")); envTok != "" && tokenFile == "" {
		return envTok, nil
	}
	if envTok := strings.TrimSpace(os.Getenv("DIALTONE_TOKEN")); envTok != "" && tokenFile == "" {
		return envTok, nil
	}
	path := strings.TrimSpace(tokenFile)
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("missing token at %s: %w", path, err)
		}
		tok := strings.TrimSpace(string(raw))
		if tok == "" {
			return "", fmt.Errorf("token file %s is empty", path)
		}
		return tok, nil
	}
	var candidates []string
	if defPath, err := defaultLiveTokenPath(); err == nil {
		candidates = append(candidates, defPath)
	}
	if root, err := projectRoot(); err == nil {
		candidates = append(candidates, filepath.Join(root, ".dialtone-earth", "token"))
	}
	if home, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates, filepath.Join(home, ".config-dialtone-earth", "token"))
	}
	for _, cand := range candidates {
		raw, err := os.ReadFile(cand)
		if err != nil {
			continue
		}
		if tok := strings.TrimSpace(string(raw)); tok != "" {
			return tok, nil
		}
	}
	return "", errors.New("missing dialtone.earth auth token (run `./dialtone-earth.sh auth login <email>` or set DIALTONE_TOKEN / DIALTONE_LIVE_TOKEN)")
}

func runLive(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || isHelp(args[0]) {
		fmt.Fprint(stdout, liveUsage)
		return nil
	}
	switch args[0] {
	case "status":
		return runLiveStatus(args[1:], stdout, stderr)
	case "set":
		return runLiveSet(args[1:], stdout, stderr)
	case "reset":
		return runLiveReset(args[1:], stdout, stderr)
	case "watch":
		return runLiveWatch(args[1:], stdout, stderr)
	case "init-token":
		return runLiveInitToken(args[1:], stdout, stderr)
	default:
		fmt.Fprint(stderr, liveUsage)
		return fmt.Errorf("unknown live subcommand %q", args[0])
	}
}

func runLiveStatus(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("live status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	baseURL := fs.String("url", defaultLiveSiteURL, "Target site base URL")
	jsonOut := fs.Bool("json", false, "Emit raw JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("live status accepts no positional arguments")
	}

	endpoint := strings.TrimRight(strings.TrimSpace(*baseURL), "/") + "/api/live"
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Get(endpoint)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s returned HTTP %d: %s", endpoint, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if *jsonOut {
		_, err = stdout.Write(append(bytes.TrimSpace(body), '\n'))
		return err
	}
	var st liveSiteState
	if err := json.Unmarshal(body, &st); err != nil {
		return err
	}
	printLiveStateSummary(stdout, endpoint, st)
	return nil
}

func runLiveSet(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("live set", flag.ContinueOnError)
	fs.SetOutput(stderr)
	banner := fs.String("banner", "", "Live announcement banner")
	title := fs.String("title", "", "Custom brand title")
	badge := fs.String("badge", "", "Custom header badge")
	headline := fs.String("headline", "", "Custom headline")
	subline := fs.String("subline", "", "Custom subline")
	theme := fs.String("theme", "", "Theme: light, dark, or empty")
	view := fs.String("view", "", "View: overview, network, host, users, tests, log")
	network := fs.String("network", "", "Network slug (e.g. sim-atlas, sim-foundry, sim-orbit)")
	tour := fs.String("tour", "", "Guided tour playback: play, pause, or empty")
	fullscreen := fs.String("fullscreen", "", "Fullscreen table over faded globe: on, off, or empty")
	baseURL := fs.String("url", defaultLiveSiteURL, "Target site base URL")
	tokenFile := fs.String("token-file", "", "Path to LIVE_CONTROL_TOKEN file")
	jsonOut := fs.Bool("json", false, "Emit raw JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("live set accepts flags only; use --banner, --headline, --theme, --view, --network, etc.")
	}

	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) {
		visited[f.Name] = true
	})

	payload := map[string]any{}
	if visited["banner"] {
		payload["banner"] = *banner
	}
	if visited["title"] {
		payload["title"] = *title
	}
	if visited["badge"] {
		payload["badge"] = *badge
	}
	if visited["headline"] {
		payload["headline"] = *headline
	}
	if visited["subline"] {
		payload["subline"] = *subline
	}
	if visited["theme"] {
		payload["theme"] = *theme
	}
	if visited["view"] {
		payload["view"] = *view
	}
	if visited["network"] {
		payload["network"] = *network
	}
	if visited["tour"] {
		switch strings.ToLower(strings.TrimSpace(*tour)) {
		case "":
			payload["tour_playing"] = nil
		case "play", "true", "on", "1":
			payload["tour_playing"] = true
		case "pause", "stop", "false", "off", "0":
			payload["tour_playing"] = false
		default:
			return fmt.Errorf("invalid --tour value %q (use play, pause, or empty)", *tour)
		}
	}
	if visited["fullscreen"] {
		switch strings.ToLower(strings.TrimSpace(*fullscreen)) {
		case "":
			payload["fullscreen"] = nil
		case "on", "true", "full", "1":
			payload["fullscreen"] = true
		case "off", "false", "dock", "0":
			payload["fullscreen"] = false
		default:
			return fmt.Errorf("invalid --fullscreen value %q (use on, off, or empty)", *fullscreen)
		}
	}

	if len(payload) == 0 {
		return errors.New("live set requires at least one field flag (e.g. --banner, --headline, --theme, --view, --network, --tour)")
	}
	if host, err := os.Hostname(); err == nil && strings.TrimSpace(host) != "" {
		payload["updated_by"] = "cli@" + strings.ToLower(strings.TrimSpace(host))
	}

	token, err := loadLiveControlToken(*tokenFile)
	if err != nil {
		return err
	}

	rawReq, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	endpoint := strings.TrimRight(strings.TrimSpace(*baseURL), "/") + "/api/live"
	req, err := http.NewRequest(http.MethodPatch, endpoint, bytes.NewReader(rawReq))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("PATCH %s returned HTTP %d: %s", endpoint, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if *jsonOut {
		_, err = stdout.Write(append(bytes.TrimSpace(body), '\n'))
		return err
	}
	var envResp struct {
		OK    bool          `json:"ok"`
		State liveSiteState `json:"state"`
	}
	if err := json.Unmarshal(body, &envResp); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "live: updated %s (rev #%d — visible in browsers within ~1.5s)\n", strings.TrimRight(strings.TrimSpace(*baseURL), "/"), envResp.State.Revision)
	printLiveStateSummary(stdout, endpoint, envResp.State)
	return nil
}

func runLiveReset(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("live reset", flag.ContinueOnError)
	fs.SetOutput(stderr)
	baseURL := fs.String("url", defaultLiveSiteURL, "Target site base URL")
	tokenFile := fs.String("token-file", "", "Path to LIVE_CONTROL_TOKEN file")
	jsonOut := fs.Bool("json", false, "Emit raw JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("live reset accepts no positional arguments")
	}

	token, err := loadLiveControlToken(*tokenFile)
	if err != nil {
		return err
	}
	endpoint := strings.TrimRight(strings.TrimSpace(*baseURL), "/") + "/api/live"
	req, err := http.NewRequest(http.MethodDelete, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("DELETE %s returned HTTP %d: %s", endpoint, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if *jsonOut {
		_, err = stdout.Write(append(bytes.TrimSpace(body), '\n'))
		return err
	}
	var envResp struct {
		OK    bool          `json:"ok"`
		State liveSiteState `json:"state"`
	}
	if err := json.Unmarshal(body, &envResp); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "live: reset %s back to stock defaults (rev #%d)\n", strings.TrimRight(strings.TrimSpace(*baseURL), "/"), envResp.State.Revision)
	return nil
}

func runLiveWatch(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("live watch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	interval := fs.Duration("interval", 1200*time.Millisecond, "File change poll interval")
	runTests := fs.Bool("test", true, "Run synced tests before deploying live")
	browser := fs.Bool("browser", true, "Run with persistent CDP Chrome browser synced to the test dashboard")
	keepSignedIn := fs.Bool("keep-signed-in", true, "Keep persistent CDP Chrome signed into LIVE metal")
	deployOnPass := fs.Bool("deploy-on-pass", false, "Opt-in auto-deploy to https://dialtone.earth/ on pass (default false: promote from test.dialtone.earth)")
	filter := fs.String("filter", "", "Optional Go test filter regexp (empty runs all tests)")
	screenshots := fs.Bool("screenshots", true, "Capture annotated test UI screenshots after each test loop (dry-run by default)")
	screenshotsPublishLive := fs.Bool("screenshots-publish-live", false, "Explicitly upload screenshots to Cloudflare R2 after each loop (default: false)")
	diagEnabled := fs.Bool("diag", false, "Also run periodic diagnostic DAG loops alongside live watch")
	diagInterval := fs.Duration("diag-interval", 10*time.Minute, "Diagnostic loop interval when --diag is set")
	diagPublishURL := fs.String("diag-publish-url", defaultDiagPublishURL, "Target URL for diagnostic loop publish when --diag is set")
	pushCode := fs.Bool("push", false, "Also push git bundle to Cloudflare R2 on pass")
	repo := fs.String("repo", defaultRepoSlug(), "Repository slug when --push is set")
	baseURL := fs.String("url", defaultLiveSiteURL, "Registry base URL when --push is set")
	tokenFile := fs.String("token-file", "", "Path to LIVE_CONTROL_TOKEN file when --push is set")
	if err := fs.Parse(args); err != nil {
		return err
	}
	root, err := projectRoot()
	if err != nil {
		return err
	}
	watchDirs := []string{
		filepath.Join(root, "registry", "src"),
		filepath.Join(root, "registry", "worker"),
	}
	snapshotMap := func() map[string]string {
		m := map[string]string{}
		for _, dir := range watchDirs {
			_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, walkErr error) error {
				if walkErr != nil || d.IsDir() {
					return nil
				}
				if info, err := d.Info(); err == nil {
					rel, _ := filepath.Rel(root, path)
					m[filepath.ToSlash(rel)] = fmt.Sprintf("%d:%d", info.Size(), info.ModTime().UnixNano())
				}
				return nil
			})
		}
		return m
	}
	last := snapshotMap()
	if *diagEnabled {
		if _, err := ValidateDiagPublishTarget(*diagPublishURL, false); err != nil {
			return err
		}
		go func() {
			_ = runDiagWatch([]string{
				"--interval", diagInterval.String(),
				"--publish-url", *diagPublishURL,
			}, stdout, stderr)
		}()
	}
	fmt.Fprintf(stdout, "live watch: watching registry/src & registry/worker (every %s) -> test -> deploy https://dialtone.earth/\n", *interval)
	fmt.Fprintln(stdout, "live watch: save any file to trigger synced tests + auto-deploy on pass (Ctrl+C to stop)")
	ticker := time.NewTicker(*interval)
	defer ticker.Stop()
	for range ticker.C {
		cur := snapshotMap()
		var changed []string
		for k, v := range cur {
			if last[k] != v {
				changed = append(changed, k)
			}
		}
		for k := range last {
			if _, ok := cur[k]; !ok {
				changed = append(changed, k)
			}
		}
		if len(changed) == 0 {
			continue
		}
		last = cur
		changedLabel := strings.Join(changed, ", ")
		fmt.Fprintf(stdout, "\n[%s] live watch: edit detected in %s\n", time.Now().Format("15:04:05"), changedLabel)
		writePipelineState(root, pipelineState{
			Stage:   "edit",
			Changed: changedLabel,
			Message: "Edit detected in " + changedLabel + " — triggering synced test pipeline...",
		})
		if *runTests {
			testArgs := []string{"test"}
			if *browser {
				testArgs = append(testArgs, "--browser")
				if *keepSignedIn {
					testArgs = append(testArgs, "--keep-signed-in")
				}
			}
			if *deployOnPass {
				testArgs = append(testArgs, "--deploy-on-pass")
			}
			if *filter != "" {
				testArgs = append(testArgs, "--filter", *filter)
			}
			if *screenshots {
				testArgs = append(testArgs, "--screenshots")
				if *screenshotsPublishLive {
					testArgs = append(testArgs, "--screenshots-publish-live")
				}
			} else {
				testArgs = append(testArgs, "--no-screenshots")
			}
			testArgs = append(testArgs, "--trigger-file", changedLabel)
			if code := Run(testArgs, stdout, stderr); code != 0 {
				fmt.Fprintf(stderr, "live watch: tests failed (exit %d) — deploy blocked\n", code)
				continue
			}
		} else if *deployOnPass {
			if err := runDeployLive("prod", stdout, stderr); err != nil {
				fmt.Fprintf(stderr, "live watch deploy error: %v\n", err)
				continue
			}
		}
		if *pushCode {
			if tok, err := loadLiveControlToken(*tokenFile); err == nil {
				if _, err := pushCodeBundle(root, *repo, "", "", *baseURL, tok, true, stdout); err != nil {
					fmt.Fprintf(stderr, "live watch code push error: %v\n", err)
				}
			}
		}
	}
	return nil
}

func runLiveInitToken(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("live init-token", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tokenFile := fs.String("token-file", "", "Path to store LIVE_CONTROL_TOKEN")
	workerName := fs.String("worker", defaultWorkerName, "Cloudflare Worker name")
	rotate := fs.Bool("rotate", false, "Force generating a new token even if one already exists")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("live init-token accepts no positional arguments")
	}

	path := strings.TrimSpace(*tokenFile)
	if path == "" {
		var err error
		path, err = defaultLiveTokenPath()
		if err != nil {
			return err
		}
	}

	var token string
	if !*rotate {
		if existing, err := os.ReadFile(path); err == nil {
			token = strings.TrimSpace(string(existing))
		}
	}
	if token == "" {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return err
		}
		token = hex.EncodeToString(buf)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "live: generated new LIVE_CONTROL_TOKEN at %s\n", path)
	} else {
		fmt.Fprintf(stdout, "live: reusing existing LIVE_CONTROL_TOKEN at %s\n", path)
	}

	root, err := projectRoot()
	if err != nil {
		return err
	}
	if err := putWorkerSecretPureGo(root, *workerName, "LIVE_CONTROL_TOKEN", token); err != nil {
		return fmt.Errorf("upload LIVE_CONTROL_TOKEN to Cloudflare Worker %q: %w", *workerName, err)
	}
	fmt.Fprintf(stdout, "live: uploaded LIVE_CONTROL_TOKEN secret to Cloudflare Worker %s\n", *workerName)
	return nil
}

// errMissingCloudflareCreds is returned by every live deploy path when Cloudflare API
// credentials are absent. There is intentionally NO Node/pnpm/Wrangler fallback.
var errMissingCloudflareCreds = errors.New("deploy --live: CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID are required (set them in the environment or <repo>/.dialtone-earth/cloudflare-token.env); there is no Wrangler fallback")

// workerScriptForTarget maps a deploy target to its Cloudflare Worker script name.
func workerScriptForTarget(target string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(target)) {
	case "", "prod", "production", "main":
		return defaultWorkerName, nil
	case "test", "staging":
		return defaultWorkerName + "-test", nil
	}
	return "", fmt.Errorf("unknown deploy target %q (want prod or test)", target)
}

// siteURLForTarget returns the public origin served by the target Worker.
func siteURLForTarget(target string) string {
	if script, _ := workerScriptForTarget(target); script == defaultWorkerName+"-test" {
		return "https://test.dialtone.earth"
	}
	return defaultLiveSiteURL
}

// runDeployLive publishes the Worker for target ("prod" -> dialtone-earth,
// "test" -> dialtone-earth-test) through the pure-Go Cloudflare API deployer
// (deployWorkerPureGo). Missing credentials are a hard error; nothing shells out
// to pnpm or Wrangler.
func runDeployLive(target string, stdout, stderr io.Writer) error {
	root, err := projectRoot()
	if err != nil {
		return err
	}
	scriptName, err := workerScriptForTarget(target)
	if err != nil {
		return err
	}
	if apiTok, accID := loadCloudflareDeployEnv(root); apiTok == "" || accID == "" {
		return errMissingCloudflareCreds
	}
	regDir := filepath.Join(root, "registry")
	if !dirExists(regDir) {
		return fmt.Errorf("registry directory not found at %s", regDir)
	}
	// Sync root install.sh & install.ps1 into registry/public so /install.{sh,ps1} stay current.
	for _, script := range []string{"install.sh", "install.ps1"} {
		src := filepath.Join(root, script)
		if fileExists(src) {
			_ = copyFile(src, filepath.Join(regDir, "public", script))
		}
	}
	fmt.Fprintf(stdout, "deploy --live: publishing Worker %s (%s/) via pure-Go Cloudflare API\n", scriptName, siteURLForTarget(target))
	if err := deployWorkerPureGo(root, scriptName, false, stdout, stderr); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "deploy --live: published live to %s/\n", siteURLForTarget(target))
	return nil
}

// putWorkerSecretPureGo sets a secret_text binding on a Worker via the Cloudflare API
// (replaces `wrangler secret put`). The value is sent in the request body only and never printed.
func putWorkerSecretPureGo(root, scriptName, name, value string) error {
	apiToken, accountID := loadCloudflareDeployEnv(root)
	if apiToken == "" || accountID == "" {
		return errMissingCloudflareCreds
	}
	body, err := json.Marshal(map[string]string{"name": name, "text": value, "type": "secret_text"})
	if err != nil {
		return err
	}
	endpoint := fmt.Sprintf("https://api.cloudflare.com/client/v4/accounts/%s/workers/scripts/%s/secrets", accountID, scriptName)
	req, err := http.NewRequest(http.MethodPut, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+apiToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024))
		return fmt.Errorf("Cloudflare secrets API returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

func runProductionSmokeVerification(root string, stdout, stderr io.Writer) error {
	regDir := filepath.Join(root, "registry")
	script := filepath.Join(regDir, "scripts", "qa-prod-smoke.mjs")
	if !fileExists(script) {
		return fmt.Errorf("production smoke script not found at %s", script)
	}
	fmt.Fprintln(stdout, "prod-verify: running live production smoke suite against https://dialtone.earth/")
	cmd := exec.Command("node", "scripts/qa-prod-smoke.mjs")
	cmd.Dir = regDir
	env := os.Environ()
	if tok, err := loadLiveControlToken(""); err == nil && tok != "" {
		env = append(env, "DIALTONE_LIVE_TOKEN="+tok)
	}
	cmd.Env = env
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("live production smoke verification failed: %w", err)
	}
	fmt.Fprintln(stdout, "prod-verify: live production https://dialtone.earth/ verified (4/4 checks passed)")
	return nil
}

func printLiveStateSummary(w io.Writer, endpoint string, st liveSiteState) {
	fmt.Fprintf(w, "endpoint: %s (rev #%d)\n", endpoint, st.Revision)
	if st.UpdatedAt != nil {
		by := "unknown"
		if st.UpdatedBy != nil {
			by = *st.UpdatedBy
		}
		fmt.Fprintf(w, "updated:  %s by %s\n", *st.UpdatedAt, by)
	}
	showStr := func(label string, v *string) {
		if v != nil && *v != "" {
			fmt.Fprintf(w, "%-9s %s\n", label+":", *v)
		}
	}
	showStr("title", st.Title)
	showStr("badge", st.Badge)
	showStr("banner", st.Banner)
	showStr("headline", st.Headline)
	showStr("subline", st.Subline)
	showStr("theme", st.Theme)
	showStr("view", st.View)
	showStr("network", st.Network)
	if st.TourPlaying != nil {
		mode := "pause"
		if *st.TourPlaying {
			mode = "play"
		}
		fmt.Fprintf(w, "%-9s %s\n", "tour:", mode)
	}
	if st.Fullscreen != nil {
		mode := "dock"
		if *st.Fullscreen {
			mode = "full"
		}
		fmt.Fprintf(w, "%-9s %s\n", "table:", mode)
	}
}
