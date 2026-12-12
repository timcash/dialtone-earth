package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const agentUsage = `dialtone-earth agent — Symmetrical LLM & Scoped Agent Access CLI (HTTP + Iroh)

Usage:
  dialtone-earth agent spec
  dialtone-earth agent whoami [--hub https://dialtone.earth]
  dialtone-earth agent login --name <agent> [--channel metal] [--bundle bundle:robot-chat@build-1] [--vault discord] [--ttl 3600]
  dialtone-earth agent exchange <dtinv_...> [--hub https://dialtone.earth]
  dialtone-earth agent mint --name <agent> [--channel metal] [--bundle bundle:robot-chat@build-1] [--vault discord] [--ttl 3600] [--direct]
  dialtone-earth agent ls [--channel metal]
  dialtone-earth agent approve <session_id> [--ttl 3600]
  dialtone-earth agent deny <session_id>
  dialtone-earth agent extend <session_id> [--add 3600 | --ttl 7200]
  dialtone-earth agent rotate <session_id> [--grace 0]
  dialtone-earth agent revoke <session_id> [--reason "..."]
  dialtone-earth agent cameras [--channel metal]
  dialtone-earth agent start|stop|restart <agent_id> [--channel metal]
  dialtone-earth agent vault <service>
  dialtone-earth agent code tree <repo> [--branch main]
  dialtone-earth agent code read <repo> <path> [--branch main]
  dialtone-earth agent code commit <repo> --path <relpath> --file <localfile> --message "<msg>" [--branch main]
`

func agentTokenPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config-dialtone-earth", "token")
}

func loadAgentBearer() string {
	if t := strings.TrimSpace(os.Getenv("DIALTONE_AGENT_TOKEN")); t != "" {
		return t
	}
	if t := strings.TrimSpace(os.Getenv("DIALTONE_TOKEN")); t != "" {
		return t
	}
	b, err := os.ReadFile(agentTokenPath())
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func saveAgentBearer(token string) error {
	p := agentTokenPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return os.WriteFile(p, []byte(strings.TrimSpace(token)+"\n"), 0o600)
}

func agentHTTPJSON(method, fullURL, token string, body any) (int, []byte, error) {
	var bodyReader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, fullURL, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", "dialtone-cli/2.0")
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{Timeout: 25 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	return resp.StatusCode, raw, err
}

func splitCSVFlag(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func runAgentCLI(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || isHelp(args[0]) {
		fmt.Fprint(stdout, agentUsage)
		return nil
	}
	sub := args[0]
	rest := args[1:]

	defaultHub := strings.TrimRight(os.Getenv("DIALTONE_HUB"), "/")
	if defaultHub == "" {
		defaultHub = "https://dialtone.earth"
	}

	switch sub {
	case "spec":
		fs := flag.NewFlagSet("agent spec", flag.ContinueOnError)
		fs.SetOutput(stderr)
		hub := fs.String("hub", defaultHub, "hub URL")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		code, raw, err := agentHTTPJSON("GET", strings.TrimRight(*hub, "/")+"/api/agent/spec.json", "", nil)
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, string(raw))
		if code >= 400 {
			return fmt.Errorf("HTTP %d", code)
		}
		return nil

	case "whoami":
		fs := flag.NewFlagSet("agent whoami", flag.ContinueOnError)
		fs.SetOutput(stderr)
		hub := fs.String("hub", defaultHub, "hub URL")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		code, raw, err := agentHTTPJSON("GET", strings.TrimRight(*hub, "/")+"/api/agent/whoami", loadAgentBearer(), nil)
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, string(raw))
		if code >= 400 {
			return fmt.Errorf("HTTP %d", code)
		}
		return nil

	case "exchange":
		fs := flag.NewFlagSet("agent exchange", flag.ContinueOnError)
		fs.SetOutput(stderr)
		hub := fs.String("hub", defaultHub, "hub URL")
		noSave := fs.Bool("no-save", false, "do not overwrite saved token file")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: dialtone-earth agent exchange <dtinv_...>")
		}
		code, raw, err := agentHTTPJSON("POST", strings.TrimRight(*hub, "/")+"/api/agent/auth/exchange", "", map[string]any{
			"invite_code": fs.Arg(0),
		})
		if err != nil {
			return err
		}
		if code >= 400 {
			fmt.Fprintln(stderr, string(raw))
			return fmt.Errorf("exchange failed (HTTP %d)", code)
		}
		var parsed struct {
			Token           string   `json:"token"`
			Principal       string   `json:"principal"`
			Channel         string   `json:"channel"`
			EffectiveScopes []string `json:"effective_scopes"`
			ExpiresAt       string   `json:"expires_at"`
		}
		if err := json.Unmarshal(raw, &parsed); err == nil && parsed.Token != "" && !*noSave {
			if err := saveAgentBearer(parsed.Token); err != nil {
				return err
			}
			fmt.Fprintf(stdout, "Authenticated as %s on #%s (expires %s)\nSaved token to %s\nScopes: %s\n",
				parsed.Principal, parsed.Channel, parsed.ExpiresAt, agentTokenPath(), strings.Join(parsed.EffectiveScopes, ", "))
			return nil
		}
		fmt.Fprintln(stdout, string(raw))
		return nil

	case "login":
		fs := flag.NewFlagSet("agent login", flag.ContinueOnError)
		fs.SetOutput(stderr)
		hub := fs.String("hub", defaultHub, "hub URL")
		name := fs.String("name", "", "agent name (e.g. grok-bot)")
		channel := fs.String("channel", "metal", "target channel")
		bundles := fs.String("bundle", "bundle:robot-chat@build-1", "comma-separated bundles")
		scopes := fs.String("scopes", "", "comma-separated extra scopes")
		vault := fs.String("vault", "", "comma-separated vault services (e.g. discord)")
		ttl := fs.Int("ttl", 3600, "requested TTL in seconds")
		reason := fs.String("reason", "CLI agent login", "reason shown to approver")
		timeoutSec := fs.Int("wait", 300, "seconds to wait for approval")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if strings.TrimSpace(*name) == "" {
			return errors.New("--name is required")
		}
		verifierBytes := make([]byte, 32)
		if _, err := rand.Read(verifierBytes); err != nil {
			return err
		}
		verifier := base64.RawURLEncoding.EncodeToString(verifierBytes)
		sum := sha256.Sum256([]byte(verifier))
		challenge := base64.RawURLEncoding.EncodeToString(sum[:])

		code, raw, err := agentHTTPJSON("POST", strings.TrimRight(*hub, "/")+"/api/agent/auth/start", "", map[string]any{
			"agent_name":     *name,
			"channel":        *channel,
			"bundles":        splitCSVFlag(*bundles),
			"scopes":         splitCSVFlag(*scopes),
			"vault_services": splitCSVFlag(*vault),
			"ttl_sec":        *ttl,
			"reason":         *reason,
			"code_challenge": challenge,
		})
		if err != nil {
			return err
		}
		if code >= 400 {
			fmt.Fprintln(stderr, string(raw))
			return fmt.Errorf("auth start failed (HTTP %d)", code)
		}
		var startResp struct {
			SessionID      string   `json:"session_id"`
			VerifyCode     string   `json:"verify_code"`
			ExpandedScopes []string `json:"expanded_scopes"`
		}
		_ = json.Unmarshal(raw, &startResp)
		fmt.Fprintf(stdout, "Requested login for agent:%s on #%s (session %s, verify code %s)\nExpanded scopes: %s\nWaiting for 1-tap approval on iOS/Web/CLI...\n",
			*name, *channel, startResp.SessionID, startResp.VerifyCode, strings.Join(startResp.ExpandedScopes, ", "))

		deadline := time.Now().Add(time.Duration(*timeoutSec) * time.Second)
		for time.Now().Before(deadline) {
			time.Sleep(2 * time.Second)
			pCode, pRaw, pErr := agentHTTPJSON("POST", strings.TrimRight(*hub, "/")+"/api/agent/auth/poll", "", map[string]any{
				"session_id":    startResp.SessionID,
				"code_verifier": verifier,
			})
			if pErr != nil {
				continue
			}
			if pCode == 202 {
				continue
			}
			if pCode == 200 {
				var okResp struct {
					Token     string `json:"token"`
					Principal string `json:"principal"`
					ExpiresAt string `json:"expires_at"`
				}
				_ = json.Unmarshal(pRaw, &okResp)
				if okResp.Token != "" {
					if err := saveAgentBearer(okResp.Token); err != nil {
						return err
					}
					fmt.Fprintf(stdout, "Approved! Signed in as %s (expires %s). Token saved to %s\n", okResp.Principal, okResp.ExpiresAt, agentTokenPath())
					return nil
				}
				fmt.Fprintln(stdout, string(pRaw))
				return nil
			}
			fmt.Fprintln(stderr, string(pRaw))
			return fmt.Errorf("approval failed (HTTP %d)", pCode)
		}
		return errors.New("timed out waiting for approval")

	case "mint":
		fs := flag.NewFlagSet("agent mint", flag.ContinueOnError)
		fs.SetOutput(stderr)
		hub := fs.String("hub", defaultHub, "hub URL")
		name := fs.String("name", "", "agent name")
		channel := fs.String("channel", "metal", "channel")
		bundles := fs.String("bundle", "bundle:robot-chat@build-1", "comma-separated bundles")
		scopes := fs.String("scopes", "", "comma-separated extra scopes")
		vault := fs.String("vault", "", "comma-separated vault services")
		ttl := fs.Int("ttl", 3600, "TTL seconds")
		direct := fs.Bool("direct", false, "mint live dtagent_ token directly instead of one-time invite")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if strings.TrimSpace(*name) == "" {
			return errors.New("--name is required")
		}
		mode := "invite"
		if *direct {
			mode = "direct"
		}
		code, raw, err := agentHTTPJSON("POST", strings.TrimRight(*hub, "/")+"/api/agent/auth/mint", loadAgentBearer(), map[string]any{
			"agent_name":     *name,
			"channel":        *channel,
			"bundles":        splitCSVFlag(*bundles),
			"scopes":         splitCSVFlag(*scopes),
			"vault_services": splitCSVFlag(*vault),
			"ttl_sec":        *ttl,
			"mode":           mode,
		})
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, string(raw))
		if code >= 400 {
			return fmt.Errorf("mint failed (HTTP %d)", code)
		}
		return nil

	case "ls", "list":
		fs := flag.NewFlagSet("agent ls", flag.ContinueOnError)
		fs.SetOutput(stderr)
		hub := fs.String("hub", defaultHub, "hub URL")
		channel := fs.String("channel", "", "optional channel filter")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		u := strings.TrimRight(*hub, "/") + "/api/agent/tokens"
		if *channel != "" {
			u += "?channel=" + *channel
		}
		code, raw, err := agentHTTPJSON("GET", u, loadAgentBearer(), nil)
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, string(raw))
		if code >= 400 {
			return fmt.Errorf("HTTP %d", code)
		}
		return nil

	case "approve", "deny", "extend", "rotate", "revoke":
		fs := flag.NewFlagSet("agent "+sub, flag.ContinueOnError)
		fs.SetOutput(stderr)
		hub := fs.String("hub", defaultHub, "hub URL")
		ttl := fs.Int("ttl", 0, "new TTL seconds")
		addSec := fs.Int("add", 0, "additional seconds (for extend)")
		grace := fs.Int("grace", 0, "grace seconds for old token (for rotate)")
		reason := fs.String("reason", "", "optional reason")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return fmt.Errorf("usage: dialtone-earth agent %s <session_id>", sub)
		}
		payload := map[string]any{}
		if *ttl > 0 {
			payload["ttl_sec"] = *ttl
		}
		if *addSec > 0 {
			payload["add_sec"] = *addSec
		}
		if *grace > 0 {
			payload["grace_sec"] = *grace
		}
		if *reason != "" {
			payload["reason"] = *reason
		}
		u := fmt.Sprintf("%s/api/agent/tokens/%s/%s", strings.TrimRight(*hub, "/"), fs.Arg(0), sub)
		code, raw, err := agentHTTPJSON("POST", u, loadAgentBearer(), payload)
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, string(raw))
		if code >= 400 {
			return fmt.Errorf("HTTP %d", code)
		}
		return nil

	case "cameras":
		fs := flag.NewFlagSet("agent cameras", flag.ContinueOnError)
		fs.SetOutput(stderr)
		hub := fs.String("hub", defaultHub, "hub URL")
		channel := fs.String("channel", "metal", "channel")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		u := fmt.Sprintf("%s/api/channels/%s/cameras", strings.TrimRight(*hub, "/"), *channel)
		code, raw, err := agentHTTPJSON("GET", u, loadAgentBearer(), nil)
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, string(raw))
		if code >= 400 {
			return fmt.Errorf("HTTP %d", code)
		}
		return nil

	case "start", "stop", "restart":
		fs := flag.NewFlagSet("agent "+sub, flag.ContinueOnError)
		fs.SetOutput(stderr)
		hub := fs.String("hub", defaultHub, "hub URL")
		channel := fs.String("channel", "metal", "channel")
		note := fs.String("note", "", "optional note")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return fmt.Errorf("usage: dialtone-earth agent %s <agent_id> [--channel metal]", sub)
		}
		u := fmt.Sprintf("%s/api/channels/%s/agents/%s/%s", strings.TrimRight(*hub, "/"), *channel, fs.Arg(0), sub)
		code, raw, err := agentHTTPJSON("POST", u, loadAgentBearer(), map[string]any{"note": *note})
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, string(raw))
		if code >= 400 {
			return fmt.Errorf("HTTP %d", code)
		}
		return nil

	case "vault":
		fs := flag.NewFlagSet("agent vault", flag.ContinueOnError)
		fs.SetOutput(stderr)
		hub := fs.String("hub", defaultHub, "hub URL")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: dialtone-earth agent vault <service>")
		}
		u := fmt.Sprintf("%s/api/vault/lease/%s", strings.TrimRight(*hub, "/"), fs.Arg(0))
		code, raw, err := agentHTTPJSON("POST", u, loadAgentBearer(), map[string]any{})
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, string(raw))
		if code >= 400 {
			return fmt.Errorf("HTTP %d", code)
		}
		return nil

	case "code":
		if len(rest) < 2 {
			return errors.New("usage: dialtone-earth agent code <tree|read|commit> <repo> ...")
		}
		cSub := rest[0]
		repo := rest[1]
		cRest := rest[2:]
		switch cSub {
		case "tree":
			fs := flag.NewFlagSet("agent code tree", flag.ContinueOnError)
			fs.SetOutput(stderr)
			hub := fs.String("hub", defaultHub, "hub URL")
			branch := fs.String("branch", "main", "branch")
			if err := fs.Parse(cRest); err != nil {
				return err
			}
			u := fmt.Sprintf("%s/api/code/%s/tree?branch=%s", strings.TrimRight(*hub, "/"), repo, *branch)
			code, raw, err := agentHTTPJSON("GET", u, loadAgentBearer(), nil)
			if err != nil {
				return err
			}
			fmt.Fprintln(stdout, string(raw))
			if code >= 400 {
				return fmt.Errorf("HTTP %d", code)
			}
			return nil
		case "read":
			if len(cRest) < 1 {
				return errors.New("usage: dialtone-earth agent code read <repo> <path>")
			}
			relPath := cRest[0]
			fs := flag.NewFlagSet("agent code read", flag.ContinueOnError)
			fs.SetOutput(stderr)
			hub := fs.String("hub", defaultHub, "hub URL")
			branch := fs.String("branch", "main", "branch")
			if err := fs.Parse(cRest[1:]); err != nil {
				return err
			}
			u := fmt.Sprintf("%s/api/code/%s/file/%s?branch=%s", strings.TrimRight(*hub, "/"), repo, relPath, *branch)
			code, raw, err := agentHTTPJSON("GET", u, loadAgentBearer(), nil)
			if err != nil {
				return err
			}
			fmt.Fprintln(stdout, string(raw))
			if code >= 400 {
				return fmt.Errorf("HTTP %d", code)
			}
			return nil
		case "commit":
			fs := flag.NewFlagSet("agent code commit", flag.ContinueOnError)
			fs.SetOutput(stderr)
			hub := fs.String("hub", defaultHub, "hub URL")
			branch := fs.String("branch", "main", "branch")
			relPath := fs.String("path", "", "repo-relative file path")
			localFile := fs.String("file", "", "local file path to read content from")
			message := fs.String("message", "CLI agent commit", "commit message")
			if err := fs.Parse(cRest); err != nil {
				return err
			}
			if *relPath == "" || *localFile == "" {
				return errors.New("--path and --file are required")
			}
			content, err := os.ReadFile(*localFile)
			if err != nil {
				return err
			}
			u := fmt.Sprintf("%s/api/code/%s/commit", strings.TrimRight(*hub, "/"), repo)
			code, raw, err := agentHTTPJSON("POST", u, loadAgentBearer(), map[string]any{
				"branch":  *branch,
				"message": *message,
				"files":   []map[string]any{{"path": *relPath, "content": string(content)}},
			})
			if err != nil {
				return err
			}
			fmt.Fprintln(stdout, string(raw))
			if code >= 400 {
				return fmt.Errorf("HTTP %d", code)
			}
			return nil
		default:
			return fmt.Errorf("unknown agent code subcommand %q", cSub)
		}

	default:
		fmt.Fprint(stderr, agentUsage)
		return fmt.Errorf("unknown agent subcommand %q", sub)
	}
}
