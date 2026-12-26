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
	"os"
	"os/exec"
	"path"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
)

const vmUsage = `usage: dialtone-earth vm <list|status|start|restart|stop|exec> [flags]

Manage Google Cloud Compute Engine VMs and join them to a Dialtone mesh using
zero-GitHub installers from https://dialtone.earth. Never creates or deletes VMs.

Subcommands:
  vm list    [--project P] [--account A] [--json]
  vm status  [--project P] [--account A] [--json]
  vm start   <instance> [--project P] [--zone Z] [--invite T | --invite-file F] [--expected-peer P] [--dry-run]
  vm restart <instance> [--project P] [--zone Z] [--invite T | --invite-file F] [--expected-peer P] [--dry-run]
  vm stop    <instance> [--project P] [--zone Z] [--dry-run]
  vm exec    [--project P] [--account A] [--dry-run] [--timeout 30s] -- <gcloud args...>

Aliases:
  dialtone-earth gcp <vms|list|status|exec> ...
  dialtone-earth start|restart|stop <instance> [flags]

Configuration environment variables:
  GOOGLE_CLOUD_PROJECT / CLOUDSDK_CORE_PROJECT
  GOOGLE_CLOUD_ZONE    / CLOUDSDK_COMPUTE_ZONE
  CLOUDSDK_CORE_ACCOUNT
  DIALTONE_INVITE / DIALTONE_VERSION / DIALTONE_EXPECTED_PEERS
`

const cfUsage = `usage: dialtone-earth cf <status|exec> [flags]

Safe, scoped Cloudflare CLI & token status helper. Never prints secret tokens
and blocks auth-mutating subcommands (login, logout, auth create/delete/activate).

Subcommands:
  cf status [--profile P] [--account ID] [--json]
  cf exec   [--profile P] [--dry-run] [--timeout 30s] -- <cf args...>
`

var (
	vmInstanceNameRE = regexp.MustCompile(`^[a-z](?:[-a-z0-9]{0,61}[a-z0-9])?$`)
	vmVersionRE      = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9][A-Za-z0-9.-]*)?$`)
	vmProtectedNames = map[string]string{
		"vm-us":   "live metal cloud VM",
		"vm-eu":   "live metal cloud VM",
		"vm-asia": "live metal cloud VM",
	}
	vmDefaultExpectedPeers = []string{"vm-us", "vm-eu", "vm-asia"}
)

type vmCmdSpec struct {
	Name        string
	Args        []string
	EnvExtra    []string
	Stdin       []byte
	StdinSecret bool
	MaxBytes    int
}

type vmCmdResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
	TimedOut bool
}

type vmCmdRunner interface {
	Run(ctx context.Context, cmd vmCmdSpec) (vmCmdResult, error)
}

type nativeVMCmdRunner struct{}

func (nativeVMCmdRunner) Run(ctx context.Context, spec vmCmdSpec) (vmCmdResult, error) {
	if strings.TrimSpace(spec.Name) == "" {
		return vmCmdResult{ExitCode: -1}, errors.New("empty executable name")
	}
	cmd := exec.CommandContext(ctx, spec.Name, spec.Args...)
	if len(spec.EnvExtra) > 0 {
		cmd.Env = append(os.Environ(), spec.EnvExtra...)
	}
	if len(spec.Stdin) > 0 {
		cmd.Stdin = bytes.NewReader(spec.Stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	maxB := spec.MaxBytes
	if maxB <= 0 {
		maxB = 2 << 20
	}
	res := vmCmdResult{
		Stdout: truncateStringBytes(stdout.String(), maxB),
		Stderr: truncateStringBytes(stderr.String(), maxB),
	}
	if ctx.Err() == context.DeadlineExceeded {
		res.TimedOut = true
		res.ExitCode = -1
		return res, ctx.Err()
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
			return res, err
		}
		res.ExitCode = -1
		return res, err
	}
	return res, nil
}

func truncateStringBytes(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	return s[:maxBytes]
}

// isProtectedVMInstance mirrors timcash/net's protected-fleet safety labels.
func isProtectedVMInstance(name string) (string, bool) {
	if reason, ok := vmProtectedNames[name]; ok {
		return reason, true
	}
	if strings.HasPrefix(name, "gcloud-") {
		return "reserved gcloud-* test fleet name", true
	}
	return "", false
}

func vmFirstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

type vmStringList []string

func (s *vmStringList) String() string { return strings.Join(*s, ",") }
func (s *vmStringList) Set(value string) error {
	v := strings.TrimSpace(value)
	if v == "" {
		return errors.New("value cannot be empty")
	}
	*s = append(*s, v)
	return nil
}

func runVM(args []string, stdout, stderr io.Writer) error {
	code := runVMWithDeps(context.Background(), args, os.Getenv, nativeVMCmdRunner{}, stdout, stderr)
	if code != 0 {
		return fmt.Errorf("exit status %d", code)
	}
	return nil
}

func runVMWithDeps(ctx context.Context, args []string, getenv func(string) string, runner vmCmdRunner, out, errOut io.Writer) int {
	if len(args) == 0 || isHelp(args[0]) {
		fmt.Fprint(out, vmUsage)
		return 0
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	switch sub {
	case "list", "vms":
		return runVMList(ctx, args[1:], getenv, runner, out, errOut)
	case "status":
		return runVMStatus(ctx, args[1:], getenv, runner, out, errOut)
	case "exec":
		return runVMExec(ctx, args[1:], getenv, runner, out, errOut)
	case "start", "restart", "stop":
		return runVMLifecycle(ctx, sub, args[1:], getenv, runner, out, errOut)
	default:
		fmt.Fprintf(errOut, "unknown vm subcommand %q\n\n%s", args[0], vmUsage)
		return 2
	}
}

type vmListRow struct {
	Name        string `json:"name"`
	Zone        string `json:"zone"`
	MachineType string `json:"machine_type"`
	Status      string `json:"status"`
	ExternalIP  string `json:"external_ip"`
	Protected   bool   `json:"protected"`
	GuardReason string `json:"guard_reason,omitempty"`
}

func runVMStatus(ctx context.Context, args []string, getenv func(string) string, runner vmCmdRunner, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("vm status", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	project := fs.String("project", vmFirstNonEmpty(getenv("GOOGLE_CLOUD_PROJECT"), getenv("CLOUDSDK_CORE_PROJECT")), "GCP project")
	account := fs.String("account", strings.TrimSpace(getenv("CLOUDSDK_CORE_ACCOUNT")), "GCP account")
	gcloudBin := fs.String("gcloud", "gcloud", "gcloud executable")
	jsonOut := fs.Bool("json", false, "output JSON")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		fmt.Fprint(errOut, vmUsage)
		return 2
	}

	gArgs := []string{"config", "list", "--format=json", "--no-log-http"}
	if *project != "" {
		gArgs = append(gArgs, "--project", *project)
	}
	if *account != "" {
		gArgs = append(gArgs, "--account", *account)
	}
	runCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	res, err := runner.Run(runCtx, vmCmdSpec{Name: *gcloudBin, Args: gArgs, MaxBytes: 1 << 20})

	activeAccount := *account
	activeProject := *project
	verified := false
	statusText := "unverified"
	if err == nil && res.ExitCode == 0 {
		var cfg struct {
			Core struct {
				Account string `json:"account"`
				Project string `json:"project"`
			} `json:"core"`
		}
		if json.Unmarshal([]byte(res.Stdout), &cfg) == nil {
			if activeAccount == "" {
				activeAccount = cfg.Core.Account
			}
			if activeProject == "" {
				activeProject = cfg.Core.Project
			}
			if activeAccount != "" && activeProject != "" {
				verified = true
				statusText = "verified"
			} else {
				statusText = "not_configured"
			}
		}
	} else {
		statusText = "unavailable"
	}

	report := map[string]any{
		"provider":   "gcloud",
		"account":    activeAccount,
		"project":    activeProject,
		"status":     statusText,
		"configured": activeAccount != "" || activeProject != "",
		"verified":   verified,
	}
	if *jsonOut {
		_ = json.NewEncoder(out).Encode(report)
	} else {
		fmt.Fprintf(out, "provider=gcloud  account=%s  project=%s  status=%s  verified=%t\n",
			activeAccount, activeProject, statusText, verified)
	}
	if !verified {
		return 1
	}
	return 0
}

func runVMList(ctx context.Context, args []string, getenv func(string) string, runner vmCmdRunner, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("vm list", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	project := fs.String("project", vmFirstNonEmpty(getenv("GOOGLE_CLOUD_PROJECT"), getenv("CLOUDSDK_CORE_PROJECT")), "GCP project")
	account := fs.String("account", strings.TrimSpace(getenv("CLOUDSDK_CORE_ACCOUNT")), "GCP account")
	gcloudBin := fs.String("gcloud", "gcloud", "gcloud executable")
	jsonOut := fs.Bool("json", false, "output JSON")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		fmt.Fprint(errOut, vmUsage)
		return 2
	}
	if strings.TrimSpace(*project) == "" {
		fmt.Fprintln(errOut, "vm list requires --project (or GOOGLE_CLOUD_PROJECT / CLOUDSDK_CORE_PROJECT)")
		return 2
	}

	gArgs := []string{
		"compute", "instances", "list",
		"--project", *project,
		"--format=json(name,zone,machineType,status,networkInterfaces)",
		"--no-log-http",
	}
	var envExtra []string
	envExtra = append(envExtra, "CLOUDSDK_CORE_PROJECT="+*project)
	if *account != "" {
		gArgs = append(gArgs, "--account", *account)
		envExtra = append(envExtra, "CLOUDSDK_CORE_ACCOUNT="+*account)
	}

	runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	res, err := runner.Run(runCtx, vmCmdSpec{Name: *gcloudBin, Args: gArgs, EnvExtra: envExtra, MaxBytes: 2 << 20})
	if err != nil || res.TimedOut || res.ExitCode != 0 {
		fmt.Fprintf(errOut, "gcloud compute instances list failed: %s\n", redactVMSensitive(strings.TrimSpace(res.Stderr)))
		return 1
	}

	var wire []struct {
		Name              string `json:"name"`
		Zone              string `json:"zone"`
		MachineType       string `json:"machineType"`
		Status            string `json:"status"`
		NetworkInterfaces []struct {
			AccessConfigs []struct {
				NatIP string `json:"natIP"`
			} `json:"accessConfigs"`
		} `json:"networkInterfaces"`
	}
	if err := json.Unmarshal([]byte(res.Stdout), &wire); err != nil {
		fmt.Fprintln(errOut, "unable to parse gcloud instances JSON")
		return 1
	}

	rows := make([]vmListRow, 0, len(wire))
	for _, item := range wire {
		ip := ""
		if len(item.NetworkInterfaces) > 0 && len(item.NetworkInterfaces[0].AccessConfigs) > 0 {
			ip = item.NetworkInterfaces[0].AccessConfigs[0].NatIP
		}
		reason, protected := isProtectedVMInstance(item.Name)
		rows = append(rows, vmListRow{
			Name:        item.Name,
			Zone:        path.Base(item.Zone),
			MachineType: path.Base(item.MachineType),
			Status:      item.Status,
			ExternalIP:  ip,
			Protected:   protected,
			GuardReason: reason,
		})
	}
	if *jsonOut {
		_ = json.NewEncoder(out).Encode(map[string]any{
			"version": 1,
			"account": *account,
			"project": *project,
			"vms":     rows,
		})
		return 0
	}
	fmt.Fprintf(out, "project: %s", *project)
	if *account != "" {
		fmt.Fprintf(out, "  account: %s", *account)
	}
	fmt.Fprintln(out)
	for _, r := range rows {
		guard := ""
		if r.Protected {
			guard = "  [protected: " + r.GuardReason + "]"
		}
		fmt.Fprintf(out, "  %-16s  %-20s  %-14s  %-10s  %s%s\n",
			r.Name, r.Zone, r.MachineType, r.Status, r.ExternalIP, guard)
	}
	return 0
}

func isForbiddenGcloudArgs(args []string) bool {
	if len(args) == 0 {
		return true
	}
	for _, a := range args {
		if strings.ContainsAny(a, "\x00\r\n") {
			return true
		}
		lower := strings.ToLower(a)
		if lower == "print-access-token" || lower == "print-identity-token" ||
			lower == "--account" || strings.HasPrefix(lower, "--account=") ||
			lower == "--project" || strings.HasPrefix(lower, "--project=") ||
			lower == "--impersonate-service-account" || strings.HasPrefix(lower, "--impersonate-service-account=") ||
			lower == "--log-http" {
			return true
		}
	}
	if strings.EqualFold(args[0], "auth") && len(args) >= 2 {
		switch strings.ToLower(args[1]) {
		case "login", "revoke", "activate-service-account", "application-default":
			return true
		}
	}
	if strings.EqualFold(args[0], "config") && len(args) >= 2 {
		switch strings.ToLower(args[1]) {
		case "set", "unset", "configurations":
			return true
		}
	}
	if len(args) >= 3 && strings.EqualFold(args[0], "compute") && strings.EqualFold(args[1], "instances") && strings.EqualFold(args[2], "delete") {
		return true
	}
	return false
}

func runVMExec(ctx context.Context, args []string, getenv func(string) string, runner vmCmdRunner, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("vm exec", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	project := fs.String("project", vmFirstNonEmpty(getenv("GOOGLE_CLOUD_PROJECT"), getenv("CLOUDSDK_CORE_PROJECT")), "GCP project")
	account := fs.String("account", strings.TrimSpace(getenv("CLOUDSDK_CORE_ACCOUNT")), "GCP account")
	gcloudBin := fs.String("gcloud", "gcloud", "gcloud executable")
	dryRun := fs.Bool("dry-run", false, "print plan without running gcloud")
	timeout := fs.Duration("timeout", 30*time.Second, "command timeout")
	if fs.Parse(args) != nil || fs.NArg() == 0 || *timeout <= 0 {
		fmt.Fprint(errOut, vmUsage)
		return 2
	}
	if strings.TrimSpace(*project) == "" {
		fmt.Fprintln(errOut, "vm exec requires --project (or GOOGLE_CLOUD_PROJECT / CLOUDSDK_CORE_PROJECT)")
		return 2
	}
	userArgs := fs.Args()
	if isForbiddenGcloudArgs(userArgs) {
		fmt.Fprintln(errOut, "refusing disallowed gcloud argument (token output, auth/config mutation, instance delete, or account/project override)")
		return 2
	}

	gArgs := append([]string(nil), userArgs...)
	gArgs = append(gArgs, "--project", *project, "--no-log-http")
	envExtra := []string{"CLOUDSDK_CORE_PROJECT=" + *project}
	if *account != "" {
		gArgs = append(gArgs, "--account", *account)
		envExtra = append(envExtra, "CLOUDSDK_CORE_ACCOUNT="+*account)
	}
	if *dryRun {
		fmt.Fprintf(out, "Dry run: would execute %s %s\n", *gcloudBin, strings.Join(gArgs, " "))
		return 0
	}

	runCtx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	res, _ := runner.Run(runCtx, vmCmdSpec{Name: *gcloudBin, Args: gArgs, EnvExtra: envExtra, MaxBytes: 2 << 20})
	if res.Stdout != "" {
		_, _ = io.WriteString(out, res.Stdout)
	}
	if res.Stderr != "" {
		_, _ = io.WriteString(errOut, res.Stderr)
	}
	if res.TimedOut {
		fmt.Fprintln(errOut, "vm exec timed out")
		return 1
	}
	if res.ExitCode < 0 {
		return 1
	}
	return res.ExitCode
}

func runVMLifecycle(ctx context.Context, action string, args []string, getenv func(string) string, runner vmCmdRunner, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("vm "+action, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	project := fs.String("project", vmFirstNonEmpty(getenv("GOOGLE_CLOUD_PROJECT"), getenv("CLOUDSDK_CORE_PROJECT")), "GCP project")
	zone := fs.String("zone", vmFirstNonEmpty(getenv("GOOGLE_CLOUD_ZONE"), getenv("CLOUDSDK_COMPUTE_ZONE")), "GCP zone")
	account := fs.String("account", strings.TrimSpace(getenv("CLOUDSDK_CORE_ACCOUNT")), "optional GCP account")
	gcloudBin := fs.String("gcloud", "gcloud", "gcloud executable")
	channel := fs.String("channel", "metal", "Dialtone mesh channel name")
	dryRun := fs.Bool("dry-run", false, "print a redacted plan without running gcloud")
	timeout := fs.Duration("timeout", 5*time.Minute, "lifecycle and mesh verification timeout")
	pollInterval := fs.Duration("poll-interval", 5*time.Second, "polling interval")

	var (
		invite        string
		inviteFile    string
		version       string
		expectedPeers vmStringList
	)
	if action != "stop" {
		fs.StringVar(&invite, "invite", "", "dialtone-invite-v2 ticket (prefer --invite-file or DIALTONE_INVITE)")
		fs.StringVar(&inviteFile, "invite-file", "", "owner-only (0600) file containing the Dialtone invite")
		fs.StringVar(&version, "dialtone-version", strings.TrimSpace(getenv("DIALTONE_VERSION")), "optional explicit Dialtone release tag (e.g. v0.6.8)")
		fs.Var(&expectedPeers, "expected-peer", "required peer name; repeat to replace the default cloud peer set")
	}

	name := ""
	flagArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name = args[0]
		flagArgs = args[1:]
	}
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(out, vmUsage)
			return 0
		}
		fmt.Fprint(errOut, vmUsage)
		return 2
	}
	if name == "" {
		if fs.NArg() != 1 {
			fmt.Fprintf(errOut, "vm %s requires exactly one instance name\n", action)
			return 2
		}
		name = fs.Arg(0)
	} else if fs.NArg() != 0 {
		fmt.Fprintf(errOut, "vm %s requires exactly one instance name\n", action)
		return 2
	}

	if err := validateVMLifecycleConfig(name, *project, *zone, version, *timeout, *pollInterval); err != nil {
		fmt.Fprintf(errOut, "vm %s failed: %v\n", action, err)
		return 2
	}

	if action == "stop" {
		if *dryRun {
			fmt.Fprintf(out, "Dry run: would stop %s in project %s, zone %s (never deletes VMs)\n", name, *project, *zone)
			return 0
		}
		if err := stopGCEInstance(ctx, runner, *gcloudBin, *project, *zone, *account, name, *timeout, *pollInterval, out); err != nil {
			fmt.Fprintf(errOut, "vm stop failed: %v\n", err)
			return 1
		}
		return 0
	}

	resolvedInvite, err := resolveVMInvite(invite, inviteFile, getenv("DIALTONE_INVITE"))
	if err != nil {
		fmt.Fprintf(errOut, "vm %s failed: %v\n", action, err)
		return 2
	}
	if err := validateVMInvite(resolvedInvite); err != nil {
		fmt.Fprintf(errOut, "vm %s failed: %v\n", action, err)
		return 2
	}
	peers := chooseVMExpectedPeers(expectedPeers, getenv("DIALTONE_EXPECTED_PEERS"), name)
	if len(peers) == 0 {
		fmt.Fprintf(errOut, "vm %s failed: at least one expected peer other than %s is required\n", action, name)
		return 2
	}

	if *dryRun {
		verText := "latest from https://dialtone.earth/releases/dialtone"
		if version != "" {
			verText = version + " from https://dialtone.earth/releases/dialtone"
		}
		fmt.Fprintf(out, "Dry run: would %s %s in project %s, zone %s\n", action, name, *project, *zone)
		fmt.Fprintf(out, "  install Dialtone (%s), join channel %s via stdin invite (<redacted>), and verify peers: %s\n",
			verText, *channel, strings.Join(peers, ", "))
		return 0
	}

	report, err := startGCEInstanceAndJoin(ctx, runner, vmStartOpts{
		Action:        action,
		Gcloud:        *gcloudBin,
		Project:       *project,
		Zone:          *zone,
		Account:       *account,
		Instance:      name,
		Channel:       *channel,
		Invite:        resolvedInvite,
		Version:       version,
		ExpectedPeers: peers,
		Timeout:       *timeout,
		PollInterval:  *pollInterval,
	}, out)
	if err != nil {
		fmt.Fprintf(errOut, "vm %s failed: %v\n", action, redactVMSensitive(err.Error()))
		return 1
	}
	fmt.Fprintf(out, "%s is ready on channel %s; nodes: %s; probe: %d/%d\n",
		name, *channel, strings.Join(report.Nodes, ", "), report.ProbePassed, report.ProbeTotal)
	return 0
}

type vmStartOpts struct {
	Action        string
	Gcloud        string
	Project       string
	Zone          string
	Account       string
	Instance      string
	Channel       string
	Invite        string
	Version       string
	ExpectedPeers []string
	Timeout       time.Duration
	PollInterval  time.Duration
}

type vmReadyReport struct {
	Nodes       []string
	ProbePassed int
	ProbeTotal  int
}

func validateVMLifecycleConfig(name, project, zone, version string, timeout, poll time.Duration) error {
	if strings.TrimSpace(project) == "" {
		return errors.New("project is required (use --project, GOOGLE_CLOUD_PROJECT, or CLOUDSDK_CORE_PROJECT)")
	}
	if strings.TrimSpace(zone) == "" {
		return errors.New("zone is required (use --zone, GOOGLE_CLOUD_ZONE, or CLOUDSDK_COMPUTE_ZONE)")
	}
	if !vmInstanceNameRE.MatchString(name) {
		return fmt.Errorf("invalid instance name %q", name)
	}
	if version != "" && !vmVersionRE.MatchString(version) {
		return fmt.Errorf("invalid --dialtone-version %q (expected vX.Y.Z)", version)
	}
	if timeout <= 0 || poll <= 0 {
		return errors.New("timeout and poll-interval must be positive")
	}
	return nil
}

func resolveVMInvite(flagVal, pathVal, envVal string) (string, error) {
	if flagVal != "" && pathVal != "" {
		return "", errors.New("--invite and --invite-file are mutually exclusive")
	}
	if flagVal != "" {
		return strings.TrimSpace(flagVal), nil
	}
	if pathVal == "" {
		return strings.TrimSpace(envVal), nil
	}
	info, err := os.Stat(pathVal)
	if err != nil {
		return "", fmt.Errorf("read invite file: %w", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("invite file %q must be owner-only (chmod 600)", pathVal)
	}
	raw, err := os.ReadFile(pathVal)
	if err != nil {
		return "", fmt.Errorf("read invite file: %w", err)
	}
	return strings.TrimSpace(string(raw)), nil
}

func validateVMInvite(invite string) error {
	if invite == "" {
		return errors.New("Dialtone invite required via --invite, --invite-file, or DIALTONE_INVITE")
	}
	if !strings.HasPrefix(invite, "dialtone-invite-v2:") || strings.ContainsAny(invite, " \t\r\n") {
		return errors.New("invalid dialtone-invite-v2 ticket")
	}
	return nil
}

func chooseVMExpectedPeers(flags []string, envVal, selfName string) []string {
	src := flags
	if len(src) == 0 && strings.TrimSpace(envVal) != "" {
		for _, p := range strings.Split(envVal, ",") {
			if p = strings.TrimSpace(p); p != "" {
				src = append(src, p)
			}
		}
	}
	if len(src) == 0 {
		src = vmDefaultExpectedPeers
	}
	seen := map[string]bool{}
	var out []string
	for _, p := range src {
		if p == "" || p == selfName || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func gcloudComputeSpec(gcloudBin, project, zone, account string, extra ...string) vmCmdSpec {
	args := append([]string(nil), extra...)
	args = append(args, "--project", project, "--zone", zone, "--no-log-http")
	envExtra := []string{"CLOUDSDK_CORE_PROJECT=" + project, "CLOUDSDK_COMPUTE_ZONE=" + zone}
	if account != "" {
		args = append(args, "--account", account)
		envExtra = append(envExtra, "CLOUDSDK_CORE_ACCOUNT="+account)
	}
	return vmCmdSpec{Name: gcloudBin, Args: args, EnvExtra: envExtra, MaxBytes: 1 << 20}
}

func gcloudSSHSpec(gcloudBin, project, zone, account, instance, remoteCmd string, stdin []byte, stdinSecret bool) vmCmdSpec {
	spec := gcloudComputeSpec(gcloudBin, project, zone, account,
		"compute", "ssh", instance, "--command", remoteCmd)
	spec.Stdin = stdin
	spec.StdinSecret = stdinSecret
	return spec
}

func describeGCEStatus(ctx context.Context, runner vmCmdRunner, gcloudBin, project, zone, account, instance string) (string, error) {
	spec := gcloudComputeSpec(gcloudBin, project, zone, account,
		"compute", "instances", "describe", instance, "--format=value(status)")
	res, err := runner.Run(ctx, spec)
	if err != nil || res.ExitCode != 0 {
		return "", fmt.Errorf("describe %s failed: %s", instance, strings.TrimSpace(res.Stderr))
	}
	return strings.TrimSpace(res.Stdout), nil
}

func waitGCEStatus(ctx context.Context, runner vmCmdRunner, gcloudBin, project, zone, account, instance, wanted string, timeout, poll time.Duration) error {
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	last := ""
	for {
		st, err := describeGCEStatus(waitCtx, runner, gcloudBin, project, zone, account, instance)
		if err == nil && st == wanted {
			return nil
		}
		if err == nil {
			last = st
		}
		if waitCtx.Err() != nil {
			return fmt.Errorf("%s did not reach status %s within %s (last=%q)", instance, wanted, timeout, last)
		}
		if err := vmSleepContext(waitCtx, poll); err != nil {
			return err
		}
	}
}

func stopGCEInstance(ctx context.Context, runner vmCmdRunner, gcloudBin, project, zone, account, instance string, timeout, poll time.Duration, out io.Writer) error {
	st, err := describeGCEStatus(ctx, runner, gcloudBin, project, zone, account, instance)
	if err != nil {
		return err
	}
	if st == "TERMINATED" {
		fmt.Fprintf(out, "%s is already TERMINATED\n", instance)
		return nil
	}
	fmt.Fprintf(out, "Stopping %s in project %s, zone %s\n", instance, project, zone)
	if res, err := runner.Run(ctx, gcloudComputeSpec(gcloudBin, project, zone, account, "compute", "instances", "stop", instance)); err != nil || res.ExitCode != 0 {
		return fmt.Errorf("gcloud stop failed: %s", strings.TrimSpace(res.Stderr))
	}
	if err := waitGCEStatus(ctx, runner, gcloudBin, project, zone, account, instance, "TERMINATED", timeout, poll); err != nil {
		return err
	}
	fmt.Fprintf(out, "%s is stopped\n", instance)
	return nil
}

func startGCEInstanceAndJoin(ctx context.Context, runner vmCmdRunner, opts vmStartOpts, out io.Writer) (vmReadyReport, error) {
	st, err := describeGCEStatus(ctx, runner, opts.Gcloud, opts.Project, opts.Zone, opts.Account, opts.Instance)
	if err != nil {
		return vmReadyReport{}, fmt.Errorf("%w; vm %s does not create missing instances", err, opts.Action)
	}
	switch {
	case opts.Action == "restart" && st == "RUNNING":
		fmt.Fprintf(out, "Resetting %s in project %s, zone %s\n", opts.Instance, opts.Project, opts.Zone)
		if res, err := runner.Run(ctx, gcloudComputeSpec(opts.Gcloud, opts.Project, opts.Zone, opts.Account, "compute", "instances", "reset", opts.Instance)); err != nil || res.ExitCode != 0 {
			return vmReadyReport{}, fmt.Errorf("gcloud reset failed: %s", strings.TrimSpace(res.Stderr))
		}
	case st != "RUNNING":
		fmt.Fprintf(out, "Starting %s in project %s, zone %s\n", opts.Instance, opts.Project, opts.Zone)
		if res, err := runner.Run(ctx, gcloudComputeSpec(opts.Gcloud, opts.Project, opts.Zone, opts.Account, "compute", "instances", "start", opts.Instance)); err != nil || res.ExitCode != 0 {
			return vmReadyReport{}, fmt.Errorf("gcloud start failed: %s", strings.TrimSpace(res.Stderr))
		}
	default:
		fmt.Fprintf(out, "%s is already RUNNING; refreshing Dialtone install and mesh membership\n", opts.Instance)
	}

	if err := waitGCEStatus(ctx, runner, opts.Gcloud, opts.Project, opts.Zone, opts.Account, opts.Instance, "RUNNING", opts.Timeout, opts.PollInterval); err != nil {
		return vmReadyReport{}, err
	}

	// Wait for remote SSH readiness.
	sshCtx, sshCancel := context.WithTimeout(ctx, opts.Timeout)
	defer sshCancel()
	for {
		res, err := runner.Run(sshCtx, gcloudSSHSpec(opts.Gcloud, opts.Project, opts.Zone, opts.Account, opts.Instance, "true", nil, false))
		if err == nil && res.ExitCode == 0 {
			break
		}
		if sshCtx.Err() != nil {
			return vmReadyReport{}, fmt.Errorf("%s SSH did not become ready within %s", opts.Instance, opts.Timeout)
		}
		if err := vmSleepContext(sshCtx, opts.PollInterval); err != nil {
			return vmReadyReport{}, err
		}
	}

	// Install Dialtone from dialtone.earth and join channel (invite via stdin only).
	fmt.Fprintf(out, "Installing Dialtone from https://dialtone.earth and joining channel %s\n", opts.Channel)
	encoded := base64.StdEncoding.EncodeToString([]byte(posixBootstrapScript))
	verArg := opts.Version
	if verArg == "" {
		verArg = "_"
	}
	remote := fmt.Sprintf(
		"sh -c 's=$(mktemp); echo $1 | base64 -d > $s; sh $s $2 $3 0 1; rc=$?; rm -f $s; exit $rc' dialtone-join %s %s %s",
		encoded, bootstrapShellQuote(opts.Instance), bootstrapShellQuote(verArg),
	)
	if res, err := runner.Run(ctx, gcloudSSHSpec(opts.Gcloud, opts.Project, opts.Zone, opts.Account, opts.Instance, remote, []byte(opts.Invite+"\n"), true)); err != nil || res.ExitCode != 0 {
		return vmReadyReport{}, fmt.Errorf("join %s failed: %s", opts.Instance, redactVMSensitive(strings.TrimSpace(res.Stderr)))
	}

	// Verify /api/mesh + POST /api/probe on the VM.
	verifyCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	lastErr := "verification has not run"
	for {
		meshRes, mErr := runner.Run(verifyCtx, gcloudSSHSpec(opts.Gcloud, opts.Project, opts.Zone, opts.Account, opts.Instance,
			`curl --fail --silent --show-error --connect-timeout 3 --max-time 10 http://127.0.0.1:8788/api/mesh`, nil, false))
		if mErr != nil || meshRes.ExitCode != 0 {
			lastErr = "mesh API unavailable"
		} else if nodes, vErr := validateVMMesh(meshRes.Stdout, opts.Channel, opts.Instance, opts.ExpectedPeers); vErr != nil {
			lastErr = vErr.Error()
		} else {
			probeRes, pErr := runner.Run(verifyCtx, gcloudSSHSpec(opts.Gcloud, opts.Project, opts.Zone, opts.Account, opts.Instance,
				`set -eu; token=$(cat "$HOME/.dialtone/api-token"); curl --fail --silent --show-error --connect-timeout 3 --max-time 30 -X POST -H "Authorization: Bearer $token" -H "Content-Type: application/json" --data '{"all":false}' http://127.0.0.1:8788/api/probe`,
				nil, false))
			if pErr != nil || probeRes.ExitCode != 0 {
				lastErr = "probe API unavailable"
			} else if passed, total, pvErr := validateVMProbe(probeRes.Stdout); pvErr != nil {
				lastErr = pvErr.Error()
			} else {
				return vmReadyReport{Nodes: nodes, ProbePassed: passed, ProbeTotal: total}, nil
			}
		}
		if verifyCtx.Err() != nil {
			return vmReadyReport{}, fmt.Errorf("%s did not become ready on channel %s within %s: %s", opts.Instance, opts.Channel, opts.Timeout, lastErr)
		}
		if err := vmSleepContext(verifyCtx, opts.PollInterval); err != nil {
			return vmReadyReport{}, err
		}
	}
}

func validateVMMesh(raw, channel, selfNode string, expectedPeers []string) ([]string, error) {
	var resp struct {
		SelfNode   string `json:"self_node"`
		MeshConfig struct {
			Channel string `json:"channel"`
		} `json:"mesh_config"`
		Nodes []struct {
			Node string `json:"node"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		return nil, fmt.Errorf("invalid mesh JSON: %w", err)
	}
	if channel != "" && resp.MeshConfig.Channel != channel {
		return nil, fmt.Errorf("mesh channel is %q, want %q", resp.MeshConfig.Channel, channel)
	}
	if resp.SelfNode != selfNode {
		return nil, fmt.Errorf("mesh self_node is %q, want %q", resp.SelfNode, selfNode)
	}
	present := map[string]bool{}
	var nodes []string
	for _, n := range resp.Nodes {
		if n.Node != "" && !present[n.Node] {
			present[n.Node] = true
			nodes = append(nodes, n.Node)
		}
	}
	if !present[selfNode] {
		return nil, fmt.Errorf("node %q absent from mesh nodes", selfNode)
	}
	var missing []string
	for _, want := range expectedPeers {
		if !present[want] {
			missing = append(missing, want)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, fmt.Errorf("missing expected peers: %s", strings.Join(missing, ", "))
	}
	sort.Strings(nodes)
	return nodes, nil
}

func validateVMProbe(raw string) (int, int, error) {
	var resp struct {
		Status string `json:"status"`
		Probe  struct {
			PassedCount int `json:"passed_count"`
			TotalCount  int `json:"total_count"`
			Checks      []struct {
				Code   string `json:"code"`
				OK     bool   `json:"ok"`
				Detail string `json:"detail"`
			} `json:"checks"`
		} `json:"probe"`
	}
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		return 0, 0, fmt.Errorf("invalid probe JSON: %w", err)
	}
	if resp.Status != "ok" || resp.Probe.TotalCount == 0 {
		return resp.Probe.PassedCount, resp.Probe.TotalCount, fmt.Errorf("probe status=%q total=%d", resp.Status, resp.Probe.TotalCount)
	}
	required := map[string]bool{"MSH": false, "NBR": false, "BEAT": false}
	var failed []string
	for _, c := range resp.Probe.Checks {
		if _, ok := required[c.Code]; ok && c.OK {
			required[c.Code] = true
		}
		if !c.OK {
			failed = append(failed, c.Code)
		}
	}
	for code, ok := range required {
		if !ok {
			failed = append(failed, code+" missing")
		}
	}
	if resp.Probe.PassedCount != resp.Probe.TotalCount {
		failed = append(failed, fmt.Sprintf("summary %d/%d", resp.Probe.PassedCount, resp.Probe.TotalCount))
	}
	if len(failed) > 0 {
		sort.Strings(failed)
		return resp.Probe.PassedCount, resp.Probe.TotalCount, fmt.Errorf("probe failed: %s", strings.Join(failed, "; "))
	}
	return resp.Probe.PassedCount, resp.Probe.TotalCount, nil
}

// --- Cloudflare (`cf`) safe wrapper ---

func runCF(args []string, stdout, stderr io.Writer) error {
	code := runCFWithDeps(context.Background(), args, os.Getenv, nativeVMCmdRunner{}, stdout, stderr)
	if code != 0 {
		return fmt.Errorf("exit status %d", code)
	}
	return nil
}

func runCFWithDeps(ctx context.Context, args []string, getenv func(string) string, runner vmCmdRunner, out, errOut io.Writer) int {
	if len(args) == 0 || isHelp(args[0]) {
		fmt.Fprint(out, cfUsage)
		return 0
	}
	switch strings.ToLower(strings.TrimSpace(args[0])) {
	case "status":
		return runCFStatus(ctx, args[1:], getenv, runner, out, errOut)
	case "exec":
		return runCFExec(ctx, args[1:], getenv, runner, out, errOut)
	default:
		fmt.Fprintf(errOut, "unknown cf subcommand %q\n\n%s", args[0], cfUsage)
		return 2
	}
}

func isForbiddenCFArgs(args []string) bool {
	if len(args) == 0 {
		return true
	}
	for _, a := range args {
		if strings.ContainsAny(a, "\x00\r\n") {
			return true
		}
		lower := strings.ToLower(a)
		if lower == "--profile" || strings.HasPrefix(lower, "--profile=") {
			return true
		}
	}
	if strings.EqualFold(args[0], "auth") && len(args) >= 2 {
		switch strings.ToLower(args[1]) {
		case "login", "logout", "create", "delete", "activate", "deactivate":
			return true
		}
	}
	if strings.EqualFold(args[0], "login") || strings.EqualFold(args[0], "logout") {
		return true
	}
	return false
}

func runCFStatus(ctx context.Context, args []string, getenv func(string) string, runner vmCmdRunner, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("cf status", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	profile := fs.String("profile", "", "optional cf CLI profile")
	account := fs.String("account", strings.TrimSpace(getenv("CLOUDFLARE_ACCOUNT_ID")), "Cloudflare account ID")
	cfBin := fs.String("cf", "cf", "cf executable")
	jsonOut := fs.Bool("json", false, "output JSON")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		fmt.Fprint(errOut, cfUsage)
		return 2
	}

	hasToken := strings.TrimSpace(getenv("CLOUDFLARE_API_TOKEN")) != ""
	verified := false
	statusText := "not_configured"
	if hasToken && *account != "" {
		verified = true
		statusText = "configured_env"
	} else {
		cArgs := []string{"whoami"}
		if *profile != "" {
			cArgs = append(cArgs, "--profile", *profile)
		}
		runCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		res, err := runner.Run(runCtx, vmCmdSpec{Name: *cfBin, Args: cArgs, MaxBytes: 1 << 20})
		if err == nil && res.ExitCode == 0 {
			verified = true
			statusText = "verified_cli"
		}
	}

	report := map[string]any{
		"provider":   "cloudflare",
		"account":    *account,
		"profile":    *profile,
		"configured": hasToken || verified,
		"verified":   verified,
		"status":     statusText,
	}
	if *jsonOut {
		_ = json.NewEncoder(out).Encode(report)
	} else {
		fmt.Fprintf(out, "provider=cloudflare  account=%s  profile=%s  status=%s  verified=%t\n",
			*account, *profile, statusText, verified)
	}
	if !verified {
		return 1
	}
	return 0
}

func runCFExec(ctx context.Context, args []string, getenv func(string) string, runner vmCmdRunner, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("cf exec", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	profile := fs.String("profile", "", "optional cf CLI profile")
	cfBin := fs.String("cf", "cf", "cf executable")
	dryRun := fs.Bool("dry-run", false, "print plan without running cf")
	timeout := fs.Duration("timeout", 30*time.Second, "command timeout")
	if fs.Parse(args) != nil || fs.NArg() == 0 || *timeout <= 0 {
		fmt.Fprint(errOut, cfUsage)
		return 2
	}
	userArgs := fs.Args()
	if isForbiddenCFArgs(userArgs) {
		fmt.Fprintln(errOut, "refusing disallowed Cloudflare cf argument (auth mutation or --profile override)")
		return 2
	}
	cfArgs := append([]string(nil), userArgs...)
	if *profile != "" {
		cfArgs = append(cfArgs, "--profile", *profile)
	}
	if *dryRun {
		fmt.Fprintf(out, "Dry run: would execute %s %s\n", *cfBin, strings.Join(cfArgs, " "))
		return 0
	}
	runCtx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	res, _ := runner.Run(runCtx, vmCmdSpec{Name: *cfBin, Args: cfArgs, MaxBytes: 2 << 20})
	if res.Stdout != "" {
		_, _ = io.WriteString(out, res.Stdout)
	}
	if res.Stderr != "" {
		_, _ = io.WriteString(errOut, res.Stderr)
	}
	if res.TimedOut {
		fmt.Fprintln(errOut, "cf exec timed out")
		return 1
	}
	if res.ExitCode < 0 {
		return 1
	}
	return res.ExitCode
}

func vmSleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func redactVMSensitive(s string) string {
	for _, prefix := range []string{"dialtone-invite-v2:", "dt_cli_", "ya29."} {
		for {
			idx := strings.Index(s, prefix)
			if idx < 0 {
				break
			}
			end := idx + len(prefix)
			for end < len(s) && !strings.ContainsRune(" \t\r\n'\"`,;()[]{}", rune(s[end])) {
				end++
			}
			s = s[:idx] + prefix + "<redacted>" + s[end:]
		}
	}
	return s
}
