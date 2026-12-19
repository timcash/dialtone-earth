package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
	"unicode/utf16"
)

const bootstrapUsage = `usage: dialtone-earth bootstrap [flags]

Bootstrap dialtone (from https://dialtone.earth/releases/dialtone, zero GitHub)
onto a GCP VM or SSH host, join your private Dialtone channel, install the daemon
and persistent shell plugin, and verify peer + dialtone/shell/1 reachability over QUIC.

Targets (choose exactly one):
  --gcp <vm> --project <p> --zone <z>   Bootstrap a GCP Compute Engine VM (starts if TERMINATED)
  --ssh <user@host>                     Bootstrap any Linux/macOS/Windows host reachable via SSH
  --tailscale <user@host>               Alias for --ssh (backwards compatible with timcash/net)

Options:
  --node <name>               Mesh node name (default: inferred from target)
  --os auto|linux|macos|windows  Target OS (default: auto)
  --invite <ticket>           Explicit dialtone-invite-v2 ticket (prefer --invite-file / DIALTONE_INVITE)
  --invite-file <path>        Owner-only (0600) file containing dialtone-invite-v2
  --dialtone-version <vX.Y.Z> Pin a specific release tag (default: latest from dialtone.earth)
  --skip-install              Skip downloading installer (assume dialtone binary already installed)
  --install-shell             Install/verify dialtone shell plugin (default: true)
  --skip-verify               Skip mesh peer and QUIC shell verification
  --listen <host:port>        Local Dialtone daemon API (default: 127.0.0.1:8788)
  --api-token <tok>           Local Dialtone API bearer token (default: ~/.dialtone/api-token)
  --dialtone <path>           Local dialtone binary path (used to auto-mint invite if needed)
  --gcloud <path>             gcloud executable (default: gcloud)
  --account <email>           Optional explicit gcloud account
  --timeout <dur>             End-to-end timeout (default: 5m)
  --poll-interval <dur>       Verification poll interval (default: 3s)
  --dry-run                   Print redacted plan without executing remote commands
  --json                      Output machine-readable JSON report
`

type bootstrapOptions struct {
	GCPInstance     string
	Project         string
	Zone            string
	Account         string
	Gcloud          string
	SSHTarget       string
	NodeName        string
	TargetOS        string
	Invite          string
	InviteFile      string
	DialtoneVersion string
	SkipInstall     bool
	InstallShell    bool
	SkipVerify      bool
	Listen          string
	APIToken        string
	DialtoneBin     string
	Timeout         time.Duration
	PollInterval    time.Duration
	DryRun          bool
	JSONOut         bool
}

type bootstrapReport struct {
	OK            bool     `json:"ok"`
	DryRun        bool     `json:"dry_run,omitempty"`
	Transport     string   `json:"transport"`
	Target        string   `json:"target"`
	NodeName      string   `json:"node_name"`
	TargetOS      string   `json:"target_os"`
	Channel       string   `json:"channel,omitempty"`
	StartedVM     bool     `json:"started_vm,omitempty"`
	PeerJoined    bool     `json:"peer_joined"`
	ShellVerified bool     `json:"shell_verified"`
	Steps         []string `json:"steps"`
	Error         string   `json:"error,omitempty"`
}

func runBootstrap(args []string, stdout, stderr io.Writer) error {
	code := runBootstrapWithDeps(context.Background(), args, os.Getenv, nativeVMCmdRunner{}, http.DefaultClient, stdout, stderr)
	if code != 0 {
		return fmt.Errorf("exit status %d", code)
	}
	return nil
}

func runBootstrapWithDeps(
	ctx context.Context,
	args []string,
	getenv func(string) string,
	runner vmCmdRunner,
	client *http.Client,
	out, errOut io.Writer,
) int {
	if len(args) > 0 && isHelp(args[0]) {
		fmt.Fprint(out, bootstrapUsage)
		return 0
	}
	fs := flag.NewFlagSet("bootstrap", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var opts bootstrapOptions
	var tailscaleAlias string
	fs.StringVar(&opts.GCPInstance, "gcp", "", "GCP VM instance name")
	fs.StringVar(&opts.Project, "project", vmFirstNonEmpty(getenv("GOOGLE_CLOUD_PROJECT"), getenv("CLOUDSDK_CORE_PROJECT")), "GCP project")
	fs.StringVar(&opts.Zone, "zone", vmFirstNonEmpty(getenv("GOOGLE_CLOUD_ZONE"), getenv("CLOUDSDK_COMPUTE_ZONE")), "GCP zone")
	fs.StringVar(&opts.Account, "account", strings.TrimSpace(getenv("CLOUDSDK_CORE_ACCOUNT")), "optional GCP account")
	fs.StringVar(&opts.Gcloud, "gcloud", "gcloud", "gcloud executable")
	fs.StringVar(&opts.SSHTarget, "ssh", "", "SSH target user@host")
	fs.StringVar(&tailscaleAlias, "tailscale", "", "alias for --ssh")
	fs.StringVar(&opts.NodeName, "node", "", "Dialtone mesh node name")
	fs.StringVar(&opts.TargetOS, "os", "auto", "target OS: auto|linux|macos|windows")
	fs.StringVar(&opts.Invite, "invite", "", "dialtone-invite-v2 ticket")
	fs.StringVar(&opts.InviteFile, "invite-file", "", "owner-only invite file")
	fs.StringVar(&opts.DialtoneVersion, "dialtone-version", strings.TrimSpace(getenv("DIALTONE_VERSION")), "optional Dialtone version tag")
	fs.BoolVar(&opts.SkipInstall, "skip-install", false, "skip installing dialtone binary")
	fs.BoolVar(&opts.InstallShell, "install-shell", true, "install/verify dialtone shell plugin")
	fs.BoolVar(&opts.SkipVerify, "skip-verify", false, "skip mesh & shell verification")
	fs.StringVar(&opts.Listen, "listen", vmFirstNonEmpty(getenv("DIALTONE_LISTEN"), "127.0.0.1:8788"), "local Dialtone HTTP API listen address")
	fs.StringVar(&opts.APIToken, "api-token", "", "local Dialtone API bearer token")
	fs.StringVar(&opts.DialtoneBin, "dialtone", "", "local dialtone binary path")
	fs.DurationVar(&opts.Timeout, "timeout", 5*time.Minute, "end-to-end timeout")
	fs.DurationVar(&opts.PollInterval, "poll-interval", 3*time.Second, "poll interval")
	fs.BoolVar(&opts.DryRun, "dry-run", false, "print plan without running remote commands")
	fs.BoolVar(&opts.JSONOut, "json", false, "output JSON")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(out, bootstrapUsage)
			return 0
		}
		fmt.Fprint(errOut, bootstrapUsage)
		return 2
	}
	if opts.SSHTarget == "" && tailscaleAlias != "" {
		opts.SSHTarget = tailscaleAlias
	}
	hasGCP := strings.TrimSpace(opts.GCPInstance) != ""
	hasSSH := strings.TrimSpace(opts.SSHTarget) != ""
	if hasGCP == hasSSH || fs.NArg() != 0 {
		fmt.Fprintln(errOut, "bootstrap requires exactly one of --gcp <vm> or --ssh <user@host>")
		fmt.Fprint(errOut, bootstrapUsage)
		return 2
	}
	if hasGCP && (strings.TrimSpace(opts.Project) == "" || strings.TrimSpace(opts.Zone) == "") {
		fmt.Fprintln(errOut, "bootstrap --gcp requires --project and --zone")
		return 2
	}
	opts.TargetOS = strings.ToLower(strings.TrimSpace(opts.TargetOS))
	switch opts.TargetOS {
	case "auto", "linux", "macos", "windows":
	default:
		fmt.Fprintf(errOut, "unsupported --os %q (expected auto, linux, macos, or windows)\n", opts.TargetOS)
		return 2
	}
	if opts.DialtoneVersion != "" && !vmVersionRE.MatchString(opts.DialtoneVersion) {
		fmt.Fprintf(errOut, "invalid --dialtone-version %q\n", opts.DialtoneVersion)
		return 2
	}
	if opts.Timeout <= 0 || opts.PollInterval <= 0 {
		fmt.Fprintln(errOut, "--timeout and --poll-interval must be positive")
		return 2
	}

	transport := "ssh"
	target := strings.TrimSpace(opts.SSHTarget)
	if hasGCP {
		transport = "gcp"
		target = strings.TrimSpace(opts.GCPInstance)
	}
	if strings.TrimSpace(opts.NodeName) == "" {
		opts.NodeName = inferBootstrapNodeName(target)
	}
	report := bootstrapReport{
		DryRun:    opts.DryRun,
		Transport: transport,
		Target:    target,
		NodeName:  opts.NodeName,
		TargetOS:  opts.TargetOS,
		Steps:     []string{},
	}

	if opts.DryRun {
		resolvedOS := opts.TargetOS
		if resolvedOS == "auto" {
			resolvedOS = "linux"
		}
		report.TargetOS = resolvedOS
		report.OK = true
		report.Steps = append(report.Steps,
			fmt.Sprintf("transport=%s target=%s node=%s os=%s", transport, target, opts.NodeName, resolvedOS),
			"install dialtone from https://dialtone.earth/releases/dialtone/install.{sh,ps1} (zero GitHub)",
			"pass dialtone-invite-v2 strictly over stdin, run dialtone join + daemon install",
		)
		if !opts.SkipVerify {
			report.Steps = append(report.Steps, fmt.Sprintf("verify peer %q on %s/api/mesh and dialtone/shell/1", opts.NodeName, opts.Listen))
		}
		return writeBootstrapReportOut(out, report, opts.JSONOut)
	}

	runCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	// 1. Resolve or auto-mint dialtone-invite-v2 ticket.
	invite, err := resolveVMInvite(opts.Invite, opts.InviteFile, getenv("DIALTONE_INVITE"))
	if err != nil {
		report.Error = err.Error()
		return writeBootstrapReportOut(out, report, opts.JSONOut)
	}
	if invite == "" {
		minted, mErr := mintLocalDialtoneInvite(runCtx, runner, opts.DialtoneBin, getenv)
		if mErr != nil {
			report.Error = fmt.Sprintf("no --invite provided and failed to mint local invite: %v", mErr)
			return writeBootstrapReportOut(out, report, opts.JSONOut)
		}
		invite = minted
		report.Steps = append(report.Steps, "minted dialtone-invite-v2 from local dialtone node")
	}
	if err := validateVMInvite(invite); err != nil {
		report.Error = err.Error()
		return writeBootstrapReportOut(out, report, opts.JSONOut)
	}

	// 2. If GCP, ensure instance is RUNNING and detect OS if auto.
	if hasGCP {
		started, detectedOS, gErr := ensureBootstrapGCPReady(runCtx, runner, opts)
		if gErr != nil {
			report.Error = redactVMSensitive(gErr.Error())
			return writeBootstrapReportOut(out, report, opts.JSONOut)
		}
		report.StartedVM = started
		if started {
			report.Steps = append(report.Steps, "started TERMINATED GCE VM "+opts.GCPInstance)
		}
		if opts.TargetOS == "auto" && detectedOS != "" {
			opts.TargetOS = detectedOS
		}
	} else if opts.TargetOS == "auto" {
		if detectedOS, dErr := detectSSHRemoteOS(runCtx, runner, opts.SSHTarget); dErr == nil && detectedOS != "" {
			opts.TargetOS = detectedOS
		}
	}
	if opts.TargetOS == "auto" {
		opts.TargetOS = "linux"
	}
	report.TargetOS = opts.TargetOS
	report.Steps = append(report.Steps, "target_os="+opts.TargetOS)

	// 3. Execute remote bootstrap (installer from dialtone.earth, invite via stdin).
	cmdSpec := buildRemoteBootstrapSpec(opts, invite)
	res, err := runner.Run(runCtx, cmdSpec)
	if err != nil || res.ExitCode != 0 {
		report.Error = fmt.Sprintf("remote bootstrap failed (exit=%d): %s", res.ExitCode, redactVMSensitive(strings.TrimSpace(res.Stderr)))
		return writeBootstrapReportOut(out, report, opts.JSONOut)
	}
	report.Steps = append(report.Steps, "remote dialtone install + join + daemon install completed")

	// 4. Verify peer visibility and dialtone/shell/1 over local Dialtone daemon.
	if !opts.SkipVerify {
		ch, vErr := waitForLocalMeshPeer(runCtx, client, opts.Listen, opts.NodeName, opts.PollInterval)
		if vErr != nil {
			report.Error = redactVMSensitive(vErr.Error())
			return writeBootstrapReportOut(out, report, opts.JSONOut)
		}
		report.PeerJoined = true
		report.Channel = ch
		report.Steps = append(report.Steps, fmt.Sprintf("verified peer %q on channel %q", opts.NodeName, ch))

		if opts.InstallShell {
			tok := resolveLocalDialtoneToken(opts.APIToken, getenv)
			if tok != "" {
				if sErr := verifyLocalMeshShell(runCtx, client, opts.Listen, tok, opts.NodeName, opts.PollInterval); sErr != nil {
					report.Error = redactVMSensitive(sErr.Error())
					return writeBootstrapReportOut(out, report, opts.JSONOut)
				}
				report.ShellVerified = true
				report.Steps = append(report.Steps, "verified dialtone/shell/1 on "+opts.NodeName)
			}
		}
	}

	report.OK = true
	return writeBootstrapReportOut(out, report, opts.JSONOut)
}

func inferBootstrapNodeName(target string) string {
	s := strings.TrimSpace(target)
	if idx := strings.LastIndex(s, "@"); idx >= 0 {
		s = s[idx+1:]
	}
	if idx := strings.Index(s, "."); idx > 0 {
		s = s[:idx]
	}
	if s == "" {
		return "node"
	}
	return s
}

func mintLocalDialtoneInvite(ctx context.Context, runner vmCmdRunner, explicitBin string, getenv func(string) string) (string, error) {
	bin := findLocalDialtoneBin(explicitBin, getenv)
	if bin == "" {
		return "", errors.New("dialtone binary not found locally")
	}
	res, err := runner.Run(ctx, vmCmdSpec{Name: bin, Args: []string{"invite"}, MaxBytes: 64 << 10})
	if err != nil || res.ExitCode != 0 {
		return "", fmt.Errorf("dialtone invite exited %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	for _, field := range strings.Fields(res.Stdout) {
		if strings.HasPrefix(field, "dialtone-invite-v2:") {
			return field, nil
		}
	}
	return "", errors.New("dialtone invite output did not contain a dialtone-invite-v2 ticket")
}

func ensureBootstrapGCPReady(ctx context.Context, runner vmCmdRunner, opts bootstrapOptions) (bool, string, error) {
	spec := gcloudComputeSpec(opts.Gcloud, opts.Project, opts.Zone, opts.Account,
		"compute", "instances", "describe", opts.GCPInstance, "--format=json(status,disks)")
	res, err := runner.Run(ctx, spec)
	if err != nil || res.ExitCode != 0 {
		return false, "", fmt.Errorf("gcloud describe %s failed: %s", opts.GCPInstance, strings.TrimSpace(res.Stderr))
	}
	var desc struct {
		Status string `json:"status"`
		Disks  []struct {
			Licenses []string `json:"licenses"`
		} `json:"disks"`
	}
	_ = json.Unmarshal([]byte(res.Stdout), &desc)
	detectedOS := "linux"
	for _, d := range desc.Disks {
		for _, lic := range d.Licenses {
			if strings.Contains(strings.ToLower(lic), "windows") {
				detectedOS = "windows"
			}
		}
	}
	started := false
	if desc.Status != "RUNNING" {
		if sRes, sErr := runner.Run(ctx, gcloudComputeSpec(opts.Gcloud, opts.Project, opts.Zone, opts.Account,
			"compute", "instances", "start", opts.GCPInstance)); sErr != nil || sRes.ExitCode != 0 {
			return false, detectedOS, fmt.Errorf("gcloud start %s failed: %s", opts.GCPInstance, strings.TrimSpace(sRes.Stderr))
		}
		if err := waitGCEStatus(ctx, runner, opts.Gcloud, opts.Project, opts.Zone, opts.Account, opts.GCPInstance, "RUNNING", opts.Timeout, opts.PollInterval); err != nil {
			return false, detectedOS, err
		}
		started = true
	}
	return started, detectedOS, nil
}

func detectSSHRemoteOS(ctx context.Context, runner vmCmdRunner, sshTarget string) (string, error) {
	res, err := runner.Run(ctx, vmCmdSpec{
		Name:     "ssh",
		Args:     []string{"-o", "BatchMode=yes", "-o", "ConnectTimeout=10", sshTarget, "uname -s"},
		MaxBytes: 4096,
	})
	if err == nil && res.ExitCode == 0 {
		out := strings.ToLower(strings.TrimSpace(res.Stdout))
		switch {
		case strings.Contains(out, "darwin"):
			return "macos", nil
		case strings.Contains(out, "linux"):
			return "linux", nil
		case strings.Contains(out, "mingw"), strings.Contains(out, "msys"), strings.Contains(out, "cygwin"):
			return "windows", nil
		}
	}
	return "linux", err
}

func buildRemoteBootstrapSpec(opts bootstrapOptions, invite string) vmCmdSpec {
	var remoteCmd string
	if opts.TargetOS == "windows" {
		ps := buildWindowsBootstrapPS(opts.NodeName, opts.DialtoneVersion, opts.SkipInstall, opts.InstallShell)
		remoteCmd = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " + encodeBootstrapUTF16LE(ps)
	} else {
		skipFlag := "0"
		if opts.SkipInstall {
			skipFlag = "1"
		}
		shellFlag := "0"
		if opts.InstallShell {
			shellFlag = "1"
		}
		verArg := opts.DialtoneVersion
		if verArg == "" {
			verArg = "_"
		}
		encoded := base64.StdEncoding.EncodeToString([]byte(posixBootstrapScript))
		remoteCmd = fmt.Sprintf(
			"sh -c 's=$(mktemp); echo $1 | base64 -d > $s; sh $s $2 $3 $4 $5; rc=$?; rm -f $s; exit $rc' dialtone-bootstrap %s %s %s %s %s",
			encoded,
			bootstrapShellQuote(opts.NodeName),
			bootstrapShellQuote(verArg),
			skipFlag,
			shellFlag,
		)
	}
	if strings.TrimSpace(opts.GCPInstance) != "" {
		return gcloudSSHSpec(opts.Gcloud, opts.Project, opts.Zone, opts.Account, opts.GCPInstance, remoteCmd, []byte(invite+"\n"), true)
	}
	return vmCmdSpec{
		Name:        "ssh",
		Args:        []string{"-o", "BatchMode=yes", "-o", "ConnectTimeout=15", opts.SSHTarget, remoteCmd},
		Stdin:       []byte(invite + "\n"),
		StdinSecret: true,
		MaxBytes:    2 << 20,
	}
}

const posixBootstrapScript = `set -eu
umask 077
node=$1
version=$2
[ "$version" = "_" ] && version=""
skip_install=$3
install_shell=$4
invite_file=$(mktemp "${TMPDIR:-/tmp}/dialtone-invite.XXXXXXXX")
installer=$(mktemp "${TMPDIR:-/tmp}/dialtone-install.XXXXXXXX")
cleanup() {
  rm -f -- "$invite_file" "$installer"
}
trap cleanup EXIT HUP INT TERM
cat > "$invite_file"
if [ "$skip_install" != "1" ]; then
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --connect-timeout 15 --max-time 60 \
    https://dialtone.earth/releases/dialtone/install.sh -o "$installer"
  if [ -n "$version" ]; then
    DIALTONE_VERSION=$version DIALTONE_RELEASE_BASE_URL=https://dialtone.earth/releases/dialtone sh "$installer"
  else
    DIALTONE_RELEASE_BASE_URL=https://dialtone.earth/releases/dialtone sh "$installer"
  fi
fi
DIALTONE_BIN=""
for candidate in "$HOME/.local/bin/dialtone" "$HOME/.dialtone/bin/dialtone" "$(command -v dialtone 2>/dev/null || true)"; do
  if [ -n "$candidate" ] && [ -x "$candidate" ]; then
    DIALTONE_BIN="$candidate"
    break
  fi
done
if [ -z "$DIALTONE_BIN" ]; then
  echo "dialtone binary not found on target" >&2
  exit 1
fi
invite=$(tr -d '\r\n' < "$invite_file")
case "$invite" in
  dialtone-invite-v2:?*) ;;
  *) echo "invalid dialtone-invite-v2 ticket" >&2; exit 2 ;;
esac
pkill -x dialtone 2>/dev/null || true
sleep 1
"$DIALTONE_BIN" join "$invite" --node "$node" --once
if command -v loginctl >/dev/null 2>&1; then
  sudo -n loginctl enable-linger "$(id -un)" 2>/dev/null || loginctl enable-linger "$(id -un)" 2>/dev/null || true
fi
"$DIALTONE_BIN" daemon install
if [ "$install_shell" = "1" ]; then
  ACTIVE_BIN="$HOME/.dialtone/bin/dialtone"
  [ -x "$ACTIVE_BIN" ] || ACTIVE_BIN="$DIALTONE_BIN"
  sleep 2
  "$ACTIVE_BIN" install shell
fi
`

func buildWindowsBootstrapPS(node, version string, skipInstall, installShell bool) string {
	var b strings.Builder
	b.WriteString("$ErrorActionPreference = 'Stop'\n")
	b.WriteString("$invite = ([Console]::In.ReadToEnd()).Trim()\n")
	b.WriteString("if (-not $invite.StartsWith('dialtone-invite-v2:')) { throw 'invalid dialtone-invite-v2 ticket' }\n")
	if !skipInstall {
		b.WriteString("$inst = Join-Path ([IO.Path]::GetTempPath()) ('dialtone-install-' + [Guid]::NewGuid().ToString('N') + '.ps1')\n")
		b.WriteString("try {\n")
		b.WriteString("  Invoke-WebRequest -UseBasicParsing -Uri 'https://dialtone.earth/releases/dialtone/install.ps1' -OutFile $inst\n")
		if version != "" {
			b.WriteString(fmt.Sprintf("  & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $inst -Version '%s'\n", version))
		} else {
			b.WriteString("  & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $inst\n")
		}
		b.WriteString("} finally { Remove-Item -Force -ErrorAction SilentlyContinue $inst }\n")
	}
	b.WriteString("$bin = @((Join-Path $HOME '.local\\bin\\dialtone.exe'), (Join-Path $HOME '.dialtone\\bin\\dialtone.exe')) | Where-Object { Test-Path $_ } | Select-Object -First 1\n")
	b.WriteString("if (-not $bin) { throw 'dialtone.exe not found on target' }\n")
	b.WriteString("Get-Process -Name dialtone -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue\n")
	b.WriteString("Start-Sleep -Seconds 1\n")
	b.WriteString(fmt.Sprintf("& $bin join $invite --node '%s' --once\n", node))
	b.WriteString("& $bin daemon install\n")
	if installShell {
		b.WriteString("$active = Join-Path $HOME '.dialtone\\bin\\dialtone.exe'\n")
		b.WriteString("if (-not (Test-Path $active)) { $active = $bin }\n")
		b.WriteString("Start-Sleep -Seconds 2\n")
		b.WriteString("& $active install shell\n")
	}
	return b.String()
}

func encodeBootstrapUTF16LE(script string) string {
	u16 := utf16.Encode([]rune(script))
	raw := make([]byte, len(u16)*2)
	for i, v := range u16 {
		raw[i*2] = byte(v)
		raw[i*2+1] = byte(v >> 8)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func bootstrapShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func waitForLocalMeshPeer(ctx context.Context, client *http.Client, listen, nodeName string, poll time.Duration) (string, error) {
	baseURL := normalizeLocalDialtoneURL(listen)
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/mesh", nil)
		if err != nil {
			return "", err
		}
		resp, err := client.Do(req)
		if err == nil {
			var mesh struct {
				SelfNode   string `json:"self_node"`
				MeshConfig struct {
					Channel string `json:"channel"`
				} `json:"mesh_config"`
				Nodes []localDialtonePeer `json:"nodes"`
			}
			dErr := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&mesh)
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK && dErr == nil {
				if strings.EqualFold(mesh.SelfNode, nodeName) {
					return mesh.MeshConfig.Channel, nil
				}
				for _, n := range mesh.Nodes {
					if strings.EqualFold(n.Node, nodeName) {
						return mesh.MeshConfig.Channel, nil
					}
				}
			}
		}
		if ctx.Err() != nil {
			return "", fmt.Errorf("timed out waiting for peer %q on %s/api/mesh", nodeName, baseURL)
		}
		if err := vmSleepContext(ctx, poll); err != nil {
			return "", err
		}
	}
}

func verifyLocalMeshShell(ctx context.Context, client *http.Client, listen, token, nodeName string, poll time.Duration) error {
	baseURL := normalizeLocalDialtoneURL(listen)
	body, _ := json.Marshal(map[string]any{
		"node":    nodeName,
		"request": map[string]any{"action": "list"},
	})
	var lastErr error
	for i := 0; i < 20; i++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/shell", bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		if err == nil {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
			lastErr = fmt.Errorf("POST /api/shell returned %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
		} else {
			lastErr = err
		}
		if ctx.Err() != nil {
			break
		}
		if err := vmSleepContext(ctx, poll); err != nil {
			return err
		}
	}
	if lastErr == nil {
		lastErr = errors.New("shell verification timed out")
	}
	return lastErr
}

func writeBootstrapReportOut(out io.Writer, report bootstrapReport, jsonOut bool) int {
	if jsonOut {
		_ = json.NewEncoder(out).Encode(report)
	} else {
		fmt.Fprintf(out, "bootstrap %s (%s) -> node=%s os=%s ok=%t\n",
			report.Target, report.Transport, report.NodeName, report.TargetOS, report.OK)
		for _, step := range report.Steps {
			fmt.Fprintf(out, "  - %s\n", step)
		}
		if report.Error != "" {
			fmt.Fprintf(out, "  error: %s\n", report.Error)
		}
	}
	if !report.OK {
		return 1
	}
	return 0
}
