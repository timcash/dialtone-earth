package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf16"
)

type fakeVMRunner struct {
	calls   []vmCmdSpec
	handler func(spec vmCmdSpec) (vmCmdResult, error)
}

func (f *fakeVMRunner) Run(_ context.Context, spec vmCmdSpec) (vmCmdResult, error) {
	f.calls = append(f.calls, spec)
	if f.handler != nil {
		return f.handler(spec)
	}
	return vmCmdResult{}, nil
}

func TestVMListAndProtectedMarkers(t *testing.T) {
	runner := &fakeVMRunner{
		handler: func(spec vmCmdSpec) (vmCmdResult, error) {
			return vmCmdResult{Stdout: `[
				{"name":"vm-us","zone":"projects/p/zones/us-central1-a","machineType":"zones/us-central1-a/machineTypes/e2-small","status":"RUNNING","networkInterfaces":[{"accessConfigs":[{"natIP":"34.1.2.3"}]}]},
				{"name":"worker-1","zone":"projects/p/zones/us-west1-a","machineType":"zones/us-west1-a/machineTypes/e2-micro","status":"TERMINATED","networkInterfaces":[]}
			]`}, nil
		},
	}
	var out, errBuf bytes.Buffer
	code := runVMWithDeps(context.Background(), []string{"list", "--project", "demo-proj", "--json"}, func(string) string { return "" }, runner, &out, &errBuf)
	if code != 0 {
		t.Fatalf("vm list code=%d stderr=%s", code, errBuf.String())
	}
	var parsed struct {
		Project string      `json:"project"`
		VMs     []vmListRow `json:"vms"`
	}
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal: %v\n%s", err, out.String())
	}
	if parsed.Project != "demo-proj" || len(parsed.VMs) != 2 {
		t.Fatalf("unexpected parsed result: %+v", parsed)
	}
	if !parsed.VMs[0].Protected || parsed.VMs[0].Zone != "us-central1-a" || parsed.VMs[0].ExternalIP != "34.1.2.3" {
		t.Fatalf("vm-us row unexpected: %+v", parsed.VMs[0])
	}
	if parsed.VMs[1].Protected || parsed.VMs[1].Status != "TERMINATED" {
		t.Fatalf("worker-1 row unexpected: %+v", parsed.VMs[1])
	}
}

func TestVMExecGuardrailsAndDryRun(t *testing.T) {
	runner := &fakeVMRunner{}
	blocked := [][]string{
		{"exec", "--project", "p", "--", "auth", "print-access-token"},
		{"exec", "--project", "p", "--", "auth", "login"},
		{"exec", "--project", "p", "--", "config", "set", "project", "other"},
		{"exec", "--project", "p", "--", "compute", "instances", "delete", "vm-us"},
		{"exec", "--project", "p", "--", "compute", "instances", "list", "--project=evil"},
		{"exec", "--project", "p", "--", "compute", "instances", "list", "--log-http"},
	}
	for _, args := range blocked {
		var out, errBuf bytes.Buffer
		if code := runVMWithDeps(context.Background(), args, func(string) string { return "" }, runner, &out, &errBuf); code != 2 {
			t.Fatalf("expected exit 2 for %v, got %d (stderr=%s)", args, code, errBuf.String())
		}
	}
	if len(runner.calls) != 0 {
		t.Fatalf("blocked commands invoked runner: %+v", runner.calls)
	}

	var out, errBuf bytes.Buffer
	code := runVMWithDeps(context.Background(), []string{"exec", "--project", "p", "--dry-run", "--", "compute", "zones", "list"}, func(string) string { return "" }, runner, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "--no-log-http") {
		t.Fatalf("dry-run failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
}

func TestVMLifecycleStartStopAndInviteFilePerms(t *testing.T) {
	tmp := t.TempDir()
	badInvite := filepath.Join(tmp, "world.invite")
	if err := os.WriteFile(badInvite, []byte("dialtone-invite-v2:secret123\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		var out, errBuf bytes.Buffer
		code := runVMWithDeps(context.Background(), []string{
			"start", "vm-test", "--project", "p", "--zone", "us-central1-a", "--invite-file", badInvite, "--dry-run",
		}, func(string) string { return "" }, &fakeVMRunner{}, &out, &errBuf)
		if code != 2 || !strings.Contains(errBuf.String(), "chmod 600") {
			t.Fatalf("expected 0600 error, got code=%d stderr=%s", code, errBuf.String())
		}
	}

	// Dry-run must never leak invite ticket.
	var out, errBuf bytes.Buffer
	code := runVMWithDeps(context.Background(), []string{
		"start", "vm-test", "--project", "p", "--zone", "us-central1-a",
		"--invite", "dialtone-invite-v2:SUPERSECRET999", "--dry-run",
	}, func(string) string { return "" }, &fakeVMRunner{}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("dry-run start failed: code=%d stderr=%s", code, errBuf.String())
	}
	if strings.Contains(out.String()+errBuf.String(), "SUPERSECRET999") {
		t.Fatalf("invite secret leaked in dry-run output: %s", out.String())
	}
	if !strings.Contains(out.String(), "https://dialtone.earth/releases/dialtone") || strings.Contains(out.String(), "legion") {
		t.Fatalf("expected dialtone.earth URL and cloud-only default peers, got: %s", out.String())
	}

	// Full mocked start + mesh + probe flow.
	statusSeq := []string{"TERMINATED", "RUNNING"}
	statusIdx := 0
	runner := &fakeVMRunner{
		handler: func(spec vmCmdSpec) (vmCmdResult, error) {
			joined := strings.Join(spec.Args, " ")
			switch {
			case strings.Contains(joined, "instances describe"):
				s := statusSeq[statusIdx]
				if statusIdx < len(statusSeq)-1 {
					statusIdx++
				}
				return vmCmdResult{Stdout: s + "\n"}, nil
			case strings.Contains(joined, "instances start"):
				return vmCmdResult{}, nil
			case strings.Contains(joined, "/api/mesh"):
				return vmCmdResult{Stdout: `{"self_node":"vm-test","mesh_config":{"channel":"metal"},"nodes":[{"node":"vm-test"},{"node":"vm-us"},{"node":"vm-eu"},{"node":"vm-asia"}]}`}, nil
			case strings.Contains(joined, "/api/probe"):
				return vmCmdResult{Stdout: `{"status":"ok","probe":{"passed_count":3,"total_count":3,"checks":[{"code":"MSH","ok":true},{"code":"NBR","ok":true},{"code":"BEAT","ok":true}]}}`}, nil
			default:
				if spec.StdinSecret && !strings.HasPrefix(string(spec.Stdin), "dialtone-invite-v2:") {
					t.Fatalf("expected invite on stdin")
				}
				return vmCmdResult{}, nil
			}
		},
	}
	out.Reset()
	errBuf.Reset()
	code = runVMWithDeps(context.Background(), []string{
		"start", "vm-test", "--project", "p", "--zone", "us-central1-a",
		"--invite", "dialtone-invite-v2:okticket", "--poll-interval", "1ms",
	}, func(string) string { return "" }, runner, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "vm-test is ready on channel metal") {
		t.Fatalf("mocked start failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// Mocked stop flow.
	stopSeq := []string{"RUNNING", "TERMINATED"}
	stopIdx := 0
	stopRunner := &fakeVMRunner{
		handler: func(spec vmCmdSpec) (vmCmdResult, error) {
			joined := strings.Join(spec.Args, " ")
			if strings.Contains(joined, "instances describe") {
				s := stopSeq[stopIdx]
				if stopIdx < len(stopSeq)-1 {
					stopIdx++
				}
				return vmCmdResult{Stdout: s + "\n"}, nil
			}
			return vmCmdResult{}, nil
		},
	}
	out.Reset()
	errBuf.Reset()
	code = runVMWithDeps(context.Background(), []string{
		"stop", "vm-test", "--project", "p", "--zone", "us-central1-a", "--poll-interval", "1ms",
	}, func(string) string { return "" }, stopRunner, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "vm-test is stopped") {
		t.Fatalf("mocked stop failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
}

func TestCFGuardrailsAndStatus(t *testing.T) {
	runner := &fakeVMRunner{}
	for _, args := range [][]string{
		{"exec", "--", "login"},
		{"exec", "--", "logout"},
		{"exec", "--", "auth", "delete"},
		{"exec", "--", "zones", "list", "--profile=other"},
	} {
		var out, errBuf bytes.Buffer
		if code := runCFWithDeps(context.Background(), args, func(string) string { return "" }, runner, &out, &errBuf); code != 2 {
			t.Fatalf("cf blocked args %v: code=%d want 2", args, code)
		}
	}

	var out, errBuf bytes.Buffer
	getenv := func(k string) string {
		switch k {
		case "CLOUDFLARE_API_TOKEN":
			return "super-secret-cf-token"
		case "CLOUDFLARE_ACCOUNT_ID":
			return "acct-123"
		default:
			return ""
		}
	}
	code := runCFWithDeps(context.Background(), []string{"status", "--json"}, getenv, runner, &out, &errBuf)
	if code != 0 || strings.Contains(out.String(), "super-secret-cf-token") || !strings.Contains(out.String(), `"verified":true`) {
		t.Fatalf("cf status failed or leaked token: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
}

func TestBootstrapZeroGitHubScriptsAndMockedFlow(t *testing.T) {
	// Verify POSIX & Windows scripts point strictly to dialtone.earth and never github.com.
	if !strings.Contains(posixBootstrapScript, "https://dialtone.earth/releases/dialtone/install.sh") ||
		strings.Contains(posixBootstrapScript, "github.com") {
		t.Fatalf("posixBootstrapScript must use dialtone.earth only")
	}
	winScript := buildWindowsBootstrapPS("win-node", "v0.6.8", false, true)
	if !strings.Contains(winScript, "https://dialtone.earth/releases/dialtone/install.ps1") ||
		strings.Contains(winScript, "github.com") {
		t.Fatalf("Windows bootstrap script must use dialtone.earth only")
	}
	// Verify UTF-16LE roundtrip for PowerShell -EncodedCommand.
	enc := encodeBootstrapUTF16LE("hello")
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil || len(raw) != 10 {
		t.Fatalf("bad UTF-16LE encoding: %v len=%d", err, len(raw))
	}
	u16 := make([]uint16, len(raw)/2)
	for i := range u16 {
		u16[i] = uint16(raw[i*2]) | uint16(raw[i*2+1])<<8
	}
	if string(utf16.Decode(u16)) != "hello" {
		t.Fatalf("UTF-16LE decode mismatch")
	}

	// Full mocked GCP bootstrap + mesh peer + QUIC shell verification.
	daemon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/mesh":
			_, _ = w.Write([]byte(`{"self_node":"cloud-agent","mesh_config":{"channel":"metal"},"nodes":[{"node":"vm-new","node_id":"nid1","os":"linux","version":"0.6.8"}]}`))
		case "/api/shell":
			if r.Header.Get("Authorization") != "Bearer tok-1234567890abcdef" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"sessions":[]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer daemon.Close()

	runner := &fakeVMRunner{
		handler: func(spec vmCmdSpec) (vmCmdResult, error) {
			joined := strings.Join(spec.Args, " ")
			if strings.Contains(joined, "instances describe") {
				return vmCmdResult{Stdout: `{"status":"RUNNING","disks":[{"licenses":["projects/debian-cloud/global/licenses/debian-12"]}]}`}, nil
			}
			if spec.StdinSecret && !strings.HasPrefix(string(spec.Stdin), "dialtone-invite-v2:") {
				t.Fatalf("bootstrap did not pass invite on stdin")
			}
			return vmCmdResult{}, nil
		},
	}

	var out, errBuf bytes.Buffer
	code := runBootstrapWithDeps(context.Background(), []string{
		"--gcp", "vm-new", "--project", "demo", "--zone", "us-central1-a",
		"--invite", "dialtone-invite-v2:testticket",
		"--listen", daemon.URL, "--api-token", "tok-1234567890abcdef",
		"--poll-interval", "1ms", "--json",
	}, func(string) string { return "" }, runner, daemon.Client(), &out, &errBuf)
	if code != 0 {
		t.Fatalf("bootstrap failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	var rep bootstrapReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid bootstrap JSON: %v\n%s", err, out.String())
	}
	if !rep.OK || !rep.PeerJoined || !rep.ShellVerified || rep.Channel != "metal" || rep.TargetOS != "linux" {
		t.Fatalf("unexpected bootstrap report: %+v", rep)
	}
}

func TestDialtoneFleetAndShellHTTPBridge(t *testing.T) {
	daemon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/mesh":
			_, _ = w.Write([]byte(`{"self_node":"cloud-agent","mesh_config":{"channel":"metal"},"nodes":[{"node":"vm-us","node_id":"abc","os":"linux","version":"0.6.8"}]}`))
		case "/api/exec":
			_, _ = w.Write([]byte(`{"exit_code":0,"stdout":"hello-from-vm-us\n","stderr":"","timed_out":false}`))
		case "/api/plugins/install":
			_, _ = w.Write([]byte(`{"name":"auth","kind":"blob-binary","blob_digest":"sha256:deadbeef","bytes":4096}`))
		case "/api/shell":
			var body struct {
				Request struct {
					Action string `json:"action"`
				} `json:"request"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			switch body.Request.Action {
			case "list":
				_, _ = w.Write([]byte(`{"sessions":[{"name":"work","shell":"bash","os":"linux","pid":42,"alive":true,"commands_run":3}]}`))
			case "send":
				_, _ = w.Write([]byte(`{"result":{"exit_code":0,"stdout":"ok-shell\n","stderr":"","timed_out":false}}`))
			default:
				_, _ = w.Write([]byte(`{"ok":true}`))
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer daemon.Close()

	getenv := func(k string) string {
		if k == "DIALTONE_API_TOKEN" {
			return "tok-1234567890abcdef"
		}
		return ""
	}

	var out, errBuf bytes.Buffer
	if code := runDialtoneFleetWithDeps(context.Background(), []string{"status", "--listen", daemon.URL, "--json"}, getenv, &fakeVMRunner{}, daemon.Client(), &out, &errBuf); code != 0 || !strings.Contains(out.String(), `"vm-us"`) {
		t.Fatalf("dialtone status failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runDialtoneFleetWithDeps(context.Background(), []string{"exec", "--node", "vm-us", "--bash", "--listen", daemon.URL, "--", "echo", "hi"}, getenv, &fakeVMRunner{}, daemon.Client(), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "hello-from-vm-us") {
		t.Fatalf("dialtone exec failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runDialtoneFleetWithDeps(context.Background(), []string{"install", "auth", "--listen", daemon.URL}, getenv, &fakeVMRunner{}, daemon.Client(), &out, &errBuf); code != 0 || !strings.Contains(out.String(), `installed plugin "auth"`) {
		t.Fatalf("dialtone install failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runShellFleetWithDeps(context.Background(), []string{"ls", "--node", "vm-us", "--listen", daemon.URL}, getenv, daemon.Client(), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "work") {
		t.Fatalf("shell ls failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runShellFleetWithDeps(context.Background(), []string{"send", "work", "--node", "vm-us", "--listen", daemon.URL, "--", "uname -a"}, getenv, daemon.Client(), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "ok-shell") {
		t.Fatalf("shell send failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
}
