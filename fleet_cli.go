package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const dialtoneFleetUsage = `usage: dialtone-earth dialtone <status|bootstrap|install|shell|exec> [flags]

Inspect the local Dialtone mesh daemon, execute remote commands over QUIC,
manage persistent cross-OS shell sessions (dialtone/shell/1), bootstrap new
hosts from https://dialtone.earth, and install blob-backed plugins.

Subcommands:
  dialtone status    [--listen 127.0.0.1:8788] [--dialtone <path>] [--json]
  dialtone bootstrap --gcp <vm> --project <p> --zone <z> | --ssh <user@host> [flags]
  dialtone install   <plugin> [--ticket <uri>] [--file <path>] [--force] [--json]
  dialtone shell     <new|send|capture|ls|interrupt|kill> [flags]
  dialtone exec      [--node <peer>] [--bash|--powershell] [--cwd <dir>] [--timeout 30s] [--json] -- <command...>
`

const shellFleetUsage = `usage: dialtone-earth shell <new|send|capture|ls|interrupt|kill> [flags]

Manage persistent bash/PowerShell terminal sessions on this node or any admitted
Dialtone mesh peer over QUIC (dialtone/shell/1) — replaces SSH and tmux.

Subcommands:
  shell new       <name> [--node <peer>] [--shell auto|bash|powershell] [--bash|--powershell] [--cwd <dir>] [--json]
  shell send      <name> [--node <peer>] [--timeout 30s] [--json] -- <command...>
  shell capture   <name> [--node <peer>] [--lines 100] [--json]
  shell ls               [--node <peer>] [--json]
  shell interrupt <name> [--node <peer>] [--json]
  shell kill      <name> [--node <peer>] [--json]
`

type localDialtonePeer struct {
	Node    string `json:"node"`
	NodeID  string `json:"node_id"`
	OS      string `json:"os"`
	Version string `json:"version"`
}

type localDialtoneStatus struct {
	Installed  bool                `json:"installed"`
	BinaryPath string              `json:"binary_path,omitempty"`
	Running    bool                `json:"running"`
	Listen     string              `json:"listen"`
	SelfNode   string              `json:"self_node,omitempty"`
	Channel    string              `json:"channel,omitempty"`
	Peers      []localDialtonePeer `json:"peers"`
}

func runDialtoneFleet(args []string, stdout, stderr io.Writer) error {
	code := runDialtoneFleetWithDeps(context.Background(), args, os.Getenv, nativeVMCmdRunner{}, http.DefaultClient, stdout, stderr)
	if code != 0 {
		return fmt.Errorf("exit status %d", code)
	}
	return nil
}

func runShellFleet(args []string, stdout, stderr io.Writer) error {
	code := runShellFleetWithDeps(context.Background(), args, os.Getenv, http.DefaultClient, stdout, stderr)
	if code != 0 {
		return fmt.Errorf("exit status %d", code)
	}
	return nil
}

func runDialtoneFleetWithDeps(
	ctx context.Context,
	args []string,
	getenv func(string) string,
	runner vmCmdRunner,
	client *http.Client,
	out, errOut io.Writer,
) int {
	if len(args) == 0 || isHelp(args[0]) {
		fmt.Fprint(out, dialtoneFleetUsage)
		return 0
	}
	switch strings.ToLower(strings.TrimSpace(args[0])) {
	case "status":
		return runLocalDialtoneStatus(ctx, args[1:], getenv, client, out, errOut)
	case "bootstrap":
		return runBootstrapWithDeps(ctx, args[1:], getenv, runner, client, out, errOut)
	case "install":
		return runLocalDialtoneInstall(ctx, args[1:], getenv, client, out, errOut)
	case "shell":
		return runShellFleetWithDeps(ctx, args[1:], getenv, client, out, errOut)
	case "exec":
		return runLocalDialtoneExec(ctx, args[1:], getenv, client, out, errOut)
	default:
		fmt.Fprintf(errOut, "unknown dialtone subcommand %q\n\n%s", args[0], dialtoneFleetUsage)
		return 2
	}
}

func findLocalDialtoneBin(explicit string, getenv func(string) string) string {
	if explicit != "" {
		if info, err := os.Stat(explicit); err == nil && !info.IsDir() {
			return explicit
		}
		return ""
	}
	if fromEnv := strings.TrimSpace(getenv("DIALTONE_BIN")); fromEnv != "" {
		if info, err := os.Stat(fromEnv); err == nil && !info.IsDir() {
			return fromEnv
		}
	}
	if p, err := exec.LookPath("dialtone"); err == nil {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	exe := "dialtone"
	if runtime.GOOS == "windows" {
		exe = "dialtone.exe"
	}
	for _, rel := range []string{
		filepath.Join(".dialtone", "bin", exe),
		filepath.Join(".local", "bin", exe),
	} {
		candidate := filepath.Join(home, rel)
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	return ""
}

func resolveLocalDialtoneToken(explicit string, getenv func(string) string) string {
	if t := strings.TrimSpace(explicit); t != "" {
		return t
	}
	if t := strings.TrimSpace(getenv("DIALTONE_API_TOKEN")); t != "" {
		return t
	}
	var dirs []string
	if sd := strings.TrimSpace(getenv("DIALTONE_STATE_DIR")); sd != "" {
		dirs = append(dirs, sd)
	}
	if home, err := os.UserHomeDir(); err == nil {
		dirs = append(dirs, filepath.Join(home, ".dialtone"))
	}
	for _, dir := range dirs {
		if raw, err := os.ReadFile(filepath.Join(dir, "api-token")); err == nil {
			if tok := strings.TrimSpace(string(raw)); len(tok) >= 16 {
				return tok
			}
		}
	}
	return ""
}

func normalizeLocalDialtoneURL(listen string) string {
	s := strings.TrimSpace(listen)
	if s == "" {
		s = "127.0.0.1:8788"
	}
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		return strings.TrimRight(s, "/")
	}
	return "http://" + strings.TrimRight(s, "/")
}

func localDialtonePostJSON(ctx context.Context, client *http.Client, listen, endpoint, token string, body any, timeout time.Duration) (int, []byte, error) {
	baseURL := normalizeLocalDialtoneURL(listen)
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		reader = bytes.NewReader(raw)
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, baseURL+endpoint, reader)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("dialtone daemon unavailable at %s: %w", baseURL, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, raw, err
}

func runLocalDialtoneStatus(ctx context.Context, args []string, getenv func(string) string, client *http.Client, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("dialtone status", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	listen := fs.String("listen", vmFirstNonEmpty(getenv("DIALTONE_LISTEN"), "127.0.0.1:8788"), "local Dialtone HTTP API")
	binPath := fs.String("dialtone", "", "explicit dialtone binary path")
	jsonOut := fs.Bool("json", false, "output JSON")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		fmt.Fprint(errOut, dialtoneFleetUsage)
		return 2
	}

	resolved := findLocalDialtoneBin(*binPath, getenv)
	report := localDialtoneStatus{
		Installed:  resolved != "",
		BinaryPath: resolved,
		Listen:     *listen,
		Peers:      []localDialtonePeer{},
	}

	reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, normalizeLocalDialtoneURL(*listen)+"/api/mesh", nil); err == nil {
		if resp, err := client.Do(req); err == nil {
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var mesh struct {
					SelfNode   string `json:"self_node"`
					MeshConfig struct {
						Channel string `json:"channel"`
					} `json:"mesh_config"`
					Nodes []localDialtonePeer `json:"nodes"`
				}
				if json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&mesh) == nil {
					report.Running = true
					report.SelfNode = mesh.SelfNode
					report.Channel = mesh.MeshConfig.Channel
					if mesh.Nodes != nil {
						report.Peers = mesh.Nodes
					}
				}
			}
		}
	}

	if *jsonOut {
		_ = json.NewEncoder(out).Encode(report)
	} else {
		fmt.Fprintf(out, "installed: %t (%s)\nrunning: %t (%s)\n", report.Installed, report.BinaryPath, report.Running, report.Listen)
		if report.Running {
			fmt.Fprintf(out, "self: %s  channel: %s  peers: %d\n", report.SelfNode, report.Channel, len(report.Peers))
			for _, p := range report.Peers {
				fmt.Fprintf(out, "  %-16s  os=%-8s  version=%-8s  id=%s\n", p.Node, p.OS, p.Version, p.NodeID)
			}
		}
	}
	if !report.Running {
		return 1
	}
	return 0
}

func runLocalDialtoneExec(ctx context.Context, args []string, getenv func(string) string, client *http.Client, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("dialtone exec", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	node := fs.String("node", "", "target mesh peer")
	shell := fs.String("shell", "auto", "auto|bash|powershell")
	useBash := fs.Bool("bash", false, "shorthand for --shell bash")
	usePS := fs.Bool("powershell", false, "shorthand for --shell powershell")
	cwd := fs.String("cwd", "", "working directory on target")
	timeout := fs.Duration("timeout", 30*time.Second, "command timeout")
	listen := fs.String("listen", vmFirstNonEmpty(getenv("DIALTONE_LISTEN"), "127.0.0.1:8788"), "Dialtone listen address")
	apiToken := fs.String("api-token", "", "Dialtone API bearer token")
	jsonOut := fs.Bool("json", false, "output JSON")
	if fs.Parse(args) != nil || fs.NArg() == 0 || *timeout <= 0 {
		fmt.Fprint(errOut, dialtoneFleetUsage)
		return 2
	}
	if *useBash && *usePS {
		fmt.Fprintln(errOut, "--bash and --powershell are mutually exclusive")
		return 2
	}
	effShell := strings.ToLower(strings.TrimSpace(*shell))
	if *useBash {
		effShell = "bash"
	} else if *usePS {
		effShell = "powershell"
	}
	switch effShell {
	case "", "auto", "bash", "sh", "powershell", "pwsh", "ps":
	default:
		fmt.Fprintf(errOut, "unsupported shell %q\n", effShell)
		return 2
	}
	command := strings.TrimSpace(strings.Join(fs.Args(), " "))
	if command == "" {
		fmt.Fprint(errOut, dialtoneFleetUsage)
		return 2
	}
	token := resolveLocalDialtoneToken(*apiToken, getenv)
	if token == "" {
		fmt.Fprintln(errOut, "dialtone API token not found (set --api-token, DIALTONE_API_TOKEN, or ensure ~/.dialtone/api-token exists)")
		return 1
	}
	timeoutSecs := uint64((*timeout + time.Second - 1) / time.Second)
	payload := map[string]any{
		"node":         strings.TrimSpace(*node),
		"command":      command,
		"shell":        effShell,
		"timeout_secs": timeoutSecs,
	}
	if strings.TrimSpace(*cwd) != "" {
		payload["cwd"] = strings.TrimSpace(*cwd)
	}
	status, raw, err := localDialtonePostJSON(ctx, client, *listen, "/api/exec", token, payload, *timeout+15*time.Second)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	if status != http.StatusOK {
		fmt.Fprintf(errOut, "dialtone exec failed (%d): %s\n", status, strings.TrimSpace(string(raw)))
		return 1
	}
	if *jsonOut {
		_, _ = out.Write(append(bytes.TrimSpace(raw), '\n'))
		return 0
	}
	var resp struct {
		ExitCode int    `json:"exit_code"`
		Stdout   string `json:"stdout"`
		Stderr   string `json:"stderr"`
		TimedOut bool   `json:"timed_out"`
	}
	_ = json.Unmarshal(raw, &resp)
	_, _ = io.WriteString(out, resp.Stdout)
	_, _ = io.WriteString(errOut, resp.Stderr)
	if resp.TimedOut {
		fmt.Fprintln(errOut, "dialtone exec timed out")
		return 1
	}
	return resp.ExitCode
}

func runLocalDialtoneInstall(ctx context.Context, args []string, getenv func(string) string, client *http.Client, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("dialtone install", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	ticket := fs.String("ticket", "", "optional peer blob ticket URI")
	file := fs.String("file", "", "optional local plugin blob path")
	force := fs.Bool("force", false, "force pull even if cached")
	listen := fs.String("listen", vmFirstNonEmpty(getenv("DIALTONE_LISTEN"), "127.0.0.1:8788"), "Dialtone listen address")
	apiToken := fs.String("api-token", "", "Dialtone API bearer token")
	jsonOut := fs.Bool("json", false, "output JSON")

	name, flagArgs := extractFirstPositional(args)
	if fs.Parse(flagArgs) != nil {
		fmt.Fprint(errOut, dialtoneFleetUsage)
		return 2
	}
	if name == "" && fs.NArg() > 0 {
		name = fs.Arg(0)
	}
	if strings.TrimSpace(name) == "" {
		fmt.Fprint(errOut, dialtoneFleetUsage)
		return 2
	}
	token := resolveLocalDialtoneToken(*apiToken, getenv)
	if token == "" {
		fmt.Fprintln(errOut, "dialtone API token not found")
		return 1
	}
	payload := map[string]any{"name": strings.TrimSpace(name), "force": *force}
	if strings.TrimSpace(*ticket) != "" {
		payload["ticket"] = strings.TrimSpace(*ticket)
	}
	if strings.TrimSpace(*file) != "" {
		payload["file"] = strings.TrimSpace(*file)
	}
	status, raw, err := localDialtonePostJSON(ctx, client, *listen, "/api/plugins/install", token, payload, 60*time.Second)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	if status != http.StatusOK {
		fmt.Fprintf(errOut, "dialtone install failed (%d): %s\n", status, strings.TrimSpace(string(raw)))
		return 1
	}
	if *jsonOut {
		_, _ = out.Write(append(bytes.TrimSpace(raw), '\n'))
		return 0
	}
	var m struct {
		Name           string `json:"name"`
		Kind           string `json:"kind"`
		BlobDigest     string `json:"blob_digest"`
		ArtifactDigest string `json:"artifact_digest"`
		Bytes          uint64 `json:"bytes"`
	}
	_ = json.Unmarshal(raw, &m)
	fmt.Fprintf(out, "installed plugin %q (%s) digest=%s bytes=%d\n", m.Name, m.Kind, vmFirstNonEmpty(m.BlobDigest, m.ArtifactDigest), m.Bytes)
	return 0
}

func runShellFleetWithDeps(ctx context.Context, args []string, getenv func(string) string, client *http.Client, out, errOut io.Writer) int {
	if len(args) == 0 || isHelp(args[0]) {
		fmt.Fprint(out, shellFleetUsage)
		return 0
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]

	fs := flag.NewFlagSet("shell "+sub, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	node := fs.String("node", "", "target mesh peer")
	shell := fs.String("shell", "auto", "auto|bash|powershell")
	useBash := fs.Bool("bash", false, "shorthand for --shell bash")
	usePS := fs.Bool("powershell", false, "shorthand for --shell powershell")
	cwd := fs.String("cwd", "", "initial working directory")
	lines := fs.Int("lines", 100, "scrollback lines for capture")
	timeout := fs.Duration("timeout", 30*time.Second, "command timeout")
	listen := fs.String("listen", vmFirstNonEmpty(getenv("DIALTONE_LISTEN"), "127.0.0.1:8788"), "Dialtone listen address")
	apiToken := fs.String("api-token", "", "Dialtone API bearer token")
	jsonOut := fs.Bool("json", false, "output JSON")

	var sessionName string
	if sub != "ls" && sub != "list" {
		sessionName, rest = extractFirstPositional(rest)
	}
	if fs.Parse(rest) != nil {
		fmt.Fprint(errOut, shellFleetUsage)
		return 2
	}
	extra := fs.Args()
	if sessionName == "" && sub != "ls" && sub != "list" && len(extra) > 0 {
		sessionName = extra[0]
		extra = extra[1:]
	}
	token := resolveLocalDialtoneToken(*apiToken, getenv)
	if token == "" {
		fmt.Fprintln(errOut, "dialtone API token not found")
		return 1
	}

	var req map[string]any
	httpTimeout := 20 * time.Second
	switch sub {
	case "new":
		if sessionName == "" {
			fmt.Fprint(errOut, shellFleetUsage)
			return 2
		}
		effShell := strings.ToLower(strings.TrimSpace(*shell))
		if *useBash {
			effShell = "bash"
		} else if *usePS {
			effShell = "powershell"
		}
		req = map[string]any{"action": "new", "name": sessionName, "shell": effShell}
		if strings.TrimSpace(*cwd) != "" {
			req["cwd"] = strings.TrimSpace(*cwd)
		}
	case "send":
		cmdText := strings.TrimSpace(strings.Join(extra, " "))
		if sessionName == "" || cmdText == "" {
			fmt.Fprint(errOut, shellFleetUsage)
			return 2
		}
		timeoutSecs := uint64((*timeout + time.Second - 1) / time.Second)
		req = map[string]any{"action": "send", "name": sessionName, "command": cmdText, "timeout_secs": timeoutSecs}
		httpTimeout = *timeout + 15*time.Second
	case "capture":
		if sessionName == "" {
			fmt.Fprint(errOut, shellFleetUsage)
			return 2
		}
		req = map[string]any{"action": "capture", "name": sessionName, "lines": *lines}
	case "ls", "list":
		req = map[string]any{"action": "list"}
	case "interrupt", "ctrl-c":
		if sessionName == "" {
			fmt.Fprint(errOut, shellFleetUsage)
			return 2
		}
		req = map[string]any{"action": "interrupt", "name": sessionName}
	case "kill", "rm":
		if sessionName == "" {
			fmt.Fprint(errOut, shellFleetUsage)
			return 2
		}
		req = map[string]any{"action": "kill", "name": sessionName}
	default:
		fmt.Fprint(errOut, shellFleetUsage)
		return 2
	}

	payload := map[string]any{"node": strings.TrimSpace(*node), "request": req}
	status, raw, err := localDialtonePostJSON(ctx, client, *listen, "/api/shell", token, payload, httpTimeout)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	if status != http.StatusOK {
		fmt.Fprintf(errOut, "shell %s failed (%d): %s\n", sub, status, strings.TrimSpace(string(raw)))
		return 1
	}
	if *jsonOut {
		_, _ = out.Write(append(bytes.TrimSpace(raw), '\n'))
		return 0
	}
	switch sub {
	case "send":
		var resp struct {
			Result struct {
				ExitCode int    `json:"exit_code"`
				Stdout   string `json:"stdout"`
				Stderr   string `json:"stderr"`
				TimedOut bool   `json:"timed_out"`
			} `json:"result"`
		}
		_ = json.Unmarshal(raw, &resp)
		_, _ = io.WriteString(out, resp.Result.Stdout)
		_, _ = io.WriteString(errOut, resp.Result.Stderr)
		if resp.Result.TimedOut {
			fmt.Fprintln(errOut, "shell command timed out")
			return 1
		}
		return resp.Result.ExitCode
	case "capture":
		var resp struct {
			Capture struct {
				Lines []string `json:"lines"`
			} `json:"capture"`
		}
		_ = json.Unmarshal(raw, &resp)
		for _, line := range resp.Capture.Lines {
			fmt.Fprintln(out, line)
		}
	case "ls", "list":
		var resp struct {
			Sessions []struct {
				Name        string `json:"name"`
				Shell       string `json:"shell"`
				OS          string `json:"os"`
				PID         uint32 `json:"pid"`
				Alive       bool   `json:"alive"`
				CommandsRun uint64 `json:"commands_run"`
			} `json:"sessions"`
		}
		_ = json.Unmarshal(raw, &resp)
		fmt.Fprintf(out, "%-16s %-12s %-10s %-8s %-6s CMDS\n", "SESSION", "SHELL", "OS", "PID", "ALIVE")
		for _, s := range resp.Sessions {
			fmt.Fprintf(out, "%-16s %-12s %-10s %-8d %-6t %d\n", s.Name, s.Shell, s.OS, s.PID, s.Alive, s.CommandsRun)
		}
	default:
		_, _ = out.Write(append(bytes.TrimSpace(raw), '\n'))
	}
	return 0
}

func extractFirstPositional(args []string) (string, []string) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return args[0], args[1:]
	}
	return "", args
}
