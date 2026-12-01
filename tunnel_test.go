package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const testOriginSecret = "origin-secret-0123456789abcdef-XYZ"
const testTunnelSecret = "eyJhIjoiZmFrZS10dW5uZWwtdG9rZW4tdmFsdWUtZm9yLXRlc3RzIn0"

type fakeNode struct {
	windows   bool
	ip        string
	connector bool
	priv      *rsa.PrivateKey
	written   map[string]string
	commands  []string
	originOK  bool
}

type fakeFleet struct {
	t     *testing.T
	nodes map[string]*fakeNode
}

func (f *fakeFleet) exec(ctx context.Context, node string, windows bool, timeout time.Duration, command string) (dialtoneExecJSON, error) {
	n, ok := f.nodes[node]
	if !ok {
		return dialtoneExecJSON{}, fmt.Errorf("no such node %s", node)
	}
	n.commands = append(n.commands, command)
	res := dialtoneExecJSON{Node: node, OS: map[bool]string{true: "windows", false: "linux"}[windows], Shell: "bash"}
	switch {
	case strings.Contains(command, "echo os=linux"):
		sha := func(p string) string {
			if v, ok := n.written[p]; ok {
				s := sha256.Sum256([]byte(v))
				return fmt.Sprintf("%x", s)
			}
			return ""
		}
		svc := "inactive"
		if n.connector {
			svc = "active"
		}
		res.Stdout = fmt.Sprintf("os=linux\narch=x86_64\nearth_bin=1\ncloud_serve=1\ncloudflared=cloudflared version 2026.11.1\ntoken_file_flag=1\norigin_service=active\nconnector_service=%s\nsha_mesh-origin=%s\nsha_metal-tunnel=%s\nopenssl=/usr/bin/openssl\npublic_ip=%s\n",
			svc, sha(vmOriginTokenPath), sha(vmTunnelTokenPath), n.ip)
	case strings.Contains(command, `"os=windows"`):
		roots := ""
		if n.connector {
			roots = "27096"
		}
		res.Stdout = fmt.Sprintf("os=windows\nconnector_processes=%d\nconnector_root_pids=%s\ncloudflared_pids=30168\norigin_pid=12324\norigin_is_bridge=1\nstack_script=1\npublic_ip=%s\n", map[bool]int{true: 3, false: 0}[n.connector], roots, n.ip)
	case strings.Contains(command, "openssl genpkey"):
		k, _ := rsa.GenerateKey(rand.Reader, 2048)
		n.priv = k
		der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
		res.Stdout = "KEY=/home/timca/.dialtone-earth/.xfer-1.key\n" + string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	case strings.Contains(command, "dec() {"):
		re := regexp.MustCompile(`dec "([^"]+)" '([^']+)'`)
		for _, m := range re.FindAllStringSubmatch(command, -1) {
			ct, _ := base64.StdEncoding.DecodeString(m[2])
			pt, err := rsa.DecryptOAEP(sha256.New(), nil, n.priv, ct, nil)
			if err != nil {
				f.t.Fatalf("decrypt: %v", err)
			}
			n.written[m[1]] = string(pt)
		}
		res.Stdout = "secrets_written\n"
	case strings.Contains(command, "base64 -d > \"$T\""):
		if strings.Contains(command, "CLOUDFLARE_TUNNEL_TOKEN_FILE") {
			n.connector = true
		}
	case strings.Contains(command, "STATE_JSON"):
		if n.originOK {
			res.Stdout = `unauth=401
state_status=200
mesh_status=200
STATE_JSON={"node":"` + node + `","processes":[1,2]}
MESH_JSON={"mesh_config":{"node_name":"` + node + `"},"boot_stages":[{"id":"store","detail":"Store active at /home/timca/.dialtone/blobs (self-check x)"}],"nodes":[1,2,3]}
`
		} else {
			res.Stdout = "unauth=401\nstate_status=502\nmesh_status=502\n"
		}
	case strings.Contains(command, "echo \"REQ $i"):
		if n.written[verifyTokenPath] != "cli-secret-token-value-123456" {
			f.t.Fatalf("verify token not delivered")
		}
		res.Stdout = "colo=AMS\nREQ 1 cf-ray: x-AMS HTTP=200 MS=0.2 node=vm-us store=/home/timca/.dialtone/blobs\nREQ 2 cf-ray: y-AMS HTTP=200 MS=0.2 node=vm-us store=/home/timca/.dialtone/blobs\n"
	case strings.Contains(command, "off_done"):
		n.connector = false
		res.Stdout = "off_done\n"
	case strings.Contains(command, "Start-Process"):
		n.connector = true
	}
	return res, nil
}

func newFakeTunnelRuntime(t *testing.T, fleet *fakeFleet) (*tunnelRuntime, *bytes.Buffer, *int) {
	tokenCalls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer cf-api" {
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"message":"auth"}]}`))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/token") {
			tokenCalls++
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": testTunnelSecret})
			return
		}
		var conns []map[string]any
		for name, n := range fleet.nodes {
			if n.connector {
				conns = append(conns, map[string]any{"id": "conn-" + name, "version": "2026.11.1", "conns": []map[string]any{{"colo_name": "ord01", "origin_ip": n.ip}, {"colo_name": "ord02", "origin_ip": n.ip}}})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": conns})
	}))
	t.Cleanup(srv.Close)
	var out bytes.Buffer
	return &tunnelRuntime{
		exec:       fleet.exec,
		httpClient: srv.Client(),
		apiBase:    srv.URL,
		apiToken:   "cf-api",
		accountID:  "acct",
		tunnelID:   defaultMetalTunnelID,
		sleep:      func(time.Duration) {},
		stdout:     &out,
		stderr:     &out,
	}, &out, &tokenCalls
}

func writeOriginTokenFile(t *testing.T) string {
	p := filepath.Join(t.TempDir(), "origin.token")
	if err := os.WriteFile(p, []byte(testOriginSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func assertNoSecrets(t *testing.T, s string) {
	t.Helper()
	if strings.Contains(s, testOriginSecret) || strings.Contains(s, testTunnelSecret) {
		t.Fatalf("secret leaked into output/commands")
	}
}

func TestTunnelOnInstallsVerifiesThenConnects(t *testing.T) {
	fleet := &fakeFleet{t: t, nodes: map[string]*fakeNode{
		"vm-us":  {ip: "35.0.0.1", written: map[string]string{}, originOK: true},
		"legion": {windows: true, ip: "172.0.0.1", connector: true, written: map[string]string{}},
	}}
	rt, out, _ := newFakeTunnelRuntime(t, fleet)
	if err := rt.on(context.Background(), "vm-us", tunnelOnOptions{OriginTokenFile: writeOriginTokenFile(t), CloudflaredURL: defaultCloudflaredURL, DiagInterval: "0", Timeout: time.Second}); err != nil {
		t.Fatalf("on: %v\n%s", err, out)
	}
	n := fleet.nodes["vm-us"]
	if n.written[vmOriginTokenPath] != testOriginSecret || n.written[vmTunnelTokenPath] != testTunnelSecret {
		t.Fatalf("secrets not delivered: %v", n.written)
	}
	if !n.connector || !strings.Contains(out.String(), "connector conn-vm-us registered") {
		t.Fatalf("connector not registered:\n%s", out)
	}
	joined := strings.Join(n.commands, "\n")
	assertNoSecrets(t, joined)
	assertNoSecrets(t, out.String())
	// Origin verification must happen before the connector install.
	vIdx, cIdx := -1, -1
	for i, c := range n.commands {
		if strings.Contains(c, "STATE_JSON") && vIdx < 0 {
			vIdx = i
		}
		if strings.Contains(c, "CLOUDFLARE_TUNNEL_TOKEN_FILE") {
			cIdx = i
		}
	}
	if vIdx < 0 || cIdx < 0 || vIdx > cIdx {
		t.Fatalf("expected origin verify (%d) before connector install (%d)", vIdx, cIdx)
	}
	// Idempotent: second run does not re-send secrets.
	before := len(n.commands)
	if err := rt.on(context.Background(), "vm-us", tunnelOnOptions{OriginTokenFile: writeOriginTokenFile(t), CloudflaredURL: defaultCloudflaredURL, DiagInterval: "0", Timeout: time.Second}); err != nil {
		t.Fatalf("second on: %v", err)
	}
	for _, c := range n.commands[before:] {
		if strings.Contains(c, "openssl genpkey") {
			t.Fatalf("second on re-transferred secrets")
		}
	}
}

func TestTunnelOnRefusesToConnectBrokenOrigin(t *testing.T) {
	fleet := &fakeFleet{t: t, nodes: map[string]*fakeNode{"vm-eu": {ip: "34.0.0.2", written: map[string]string{}, originOK: false}}}
	rt, out, tokenCalls := newFakeTunnelRuntime(t, fleet)
	err := rt.on(context.Background(), "vm-eu", tunnelOnOptions{OriginTokenFile: writeOriginTokenFile(t), CloudflaredURL: defaultCloudflaredURL, DiagInterval: "0", Timeout: time.Second})
	if err == nil || !strings.Contains(err.Error(), "tunnel NOT connected") {
		t.Fatalf("expected refusal, got %v\n%s", err, out)
	}
	if fleet.nodes["vm-eu"].connector || *tokenCalls != 0 {
		t.Fatalf("connector must not be installed and tunnel token not fetched when origin fails")
	}
}

func TestTunnelOffDropsConnectorAndDryRunChangesNothing(t *testing.T) {
	fleet := &fakeFleet{t: t, nodes: map[string]*fakeNode{
		"vm-us":  {ip: "35.0.0.1", connector: true, written: map[string]string{}},
		"legion": {windows: true, ip: "172.0.0.1", connector: true, written: map[string]string{}},
	}}
	rt, out, _ := newFakeTunnelRuntime(t, fleet)
	if err := rt.off(context.Background(), "legion", tunnelOffOptions{DryRun: true, All: true, Timeout: time.Second}); err != nil {
		t.Fatalf("legion dry-run: %v", err)
	}
	if !fleet.nodes["legion"].connector || !strings.Contains(out.String(), "taskkill /T /F /PID 27096") || !strings.Contains(out.String(), "Stop-Process -Id 12324") {
		t.Fatalf("legion dry-run must only describe:\n%s", out)
	}
	for _, c := range fleet.nodes["legion"].commands {
		if strings.Contains(c, "taskkill") {
			t.Fatalf("dry-run executed taskkill")
		}
	}
	if err := rt.off(context.Background(), "vm-us", tunnelOffOptions{Timeout: time.Second}); err != nil {
		t.Fatalf("off: %v\n%s", err, out)
	}
	if fleet.nodes["vm-us"].connector || !strings.Contains(out.String(), "no longer has a connector") {
		t.Fatalf("vm-us connector should be dropped:\n%s", out)
	}
	last := fleet.nodes["vm-us"].commands[len(fleet.nodes["vm-us"].commands)-1]
	_ = last
	if strings.Contains(linuxOffCommand(false, false), "dialtone-earth-cloud") {
		t.Fatalf("plain off must leave the origin service running")
	}
	if !strings.Contains(linuxOffCommand(false, true), "rm -f /etc/systemd/system/cloudflared-dialtone.service") {
		t.Fatalf("purge must remove unit files")
	}
}

func TestTunnelStatusMatchesConnectorsToNodes(t *testing.T) {
	fleet := &fakeFleet{t: t, nodes: map[string]*fakeNode{
		"vm-us":  {ip: "35.0.0.1", connector: true, written: map[string]string{}},
		"vm-eu":  {ip: "34.0.0.2", written: map[string]string{}},
		"legion": {windows: true, ip: "172.0.0.1", connector: true, written: map[string]string{}},
	}}
	rt, out, _ := newFakeTunnelRuntime(t, fleet)
	if err := rt.status(context.Background(), []string{"legion", "vm-us", "vm-eu", "vm-asia"}, false); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	for _, want := range []string{"nodes in pool: 2", "vm-asia  unreachable", "IN POOL: conn-vm-us", "IN POOL: conn-legion"} {
		if !strings.Contains(s, want) {
			t.Fatalf("status missing %q:\n%s", want, s)
		}
	}
}

func TestTunnelVerifyTalliesOrigins(t *testing.T) {
	i := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer cli-tok" || r.URL.Path != "/api/channels/metal/mesh/state" {
			w.WriteHeader(401)
			return
		}
		i++
		node, store := "legion", `C:\\Users\\timca\\.dialtone\\blobs`
		if i%2 == 0 {
			node, store = "vm-us", "/home/timca/.dialtone/blobs"
		}
		fmt.Fprintf(w, `{"mesh_config":{"node_name":"%s"},"boot_stages":[{"id":"store","detail":"Store active at %s (self-check sha256:1)"}],"nodes":[1]}`, node, store)
	}))
	defer srv.Close()
	var out bytes.Buffer
	if err := tunnelVerify(srv.Client(), srv.URL, "metal", "cli-tok", 4, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "2 distinct origin(s)") || !strings.Contains(out.String(), "node=vm-us store=/home/timca/.dialtone/blobs") {
		t.Fatalf("verify output:\n%s", out.String())
	}
	if strings.Contains(out.String(), "cli-tok") {
		t.Fatalf("token leaked")
	}
}

func TestTunnelHelpAndEmbeddedScript(t *testing.T) {
	var out, errb bytes.Buffer
	if code := Run([]string{"tunnel", "help"}, &out, &errb); code != 0 {
		t.Fatalf("tunnel help exit %d: %s", code, errb.String())
	}
	for _, want := range []string{"tunnel <status|on|off|verify|help>", "--purge", "replica closest"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("help missing %q", want)
		}
	}
	for _, want := range []string{"INSTALL_ORIGIN", "--token-file $TUNNEL_TOKEN_FILE", "dialtone-earth-cloud.service", "cloudflared-dialtone.service"} {
		if !strings.Contains(embeddedInstallCloudOriginScript, want) {
			t.Fatalf("embedded script missing %q", want)
		}
	}
	if strings.Contains(embeddedInstallCloudOriginScript, `--token "\$(cat`) {
		t.Fatalf("tunnel token must not be passed on the cloudflared command line")
	}
	cmd := installScriptCommand(map[string]string{"INSTALL_ORIGIN": "0"})
	if !strings.Contains(cmd, "INSTALL_ORIGIN='0'") {
		t.Fatalf("install command env: %s", cmd)
	}
}

func TestRedactTunnelText(t *testing.T) {
	got := redactTunnelText("error token=" + testTunnelSecret + " at /home/timca/.dialtone-earth/metal-tunnel.token")
	assertNoSecrets(t, got)
	if !strings.Contains(got, "/home/timca/.dialtone-earth/metal-tunnel.token") {
		t.Fatalf("paths should be kept: %s", got)
	}
}

func TestTunnelVerifyFromNode(t *testing.T) {
	fleet := &fakeFleet{t: t, nodes: map[string]*fakeNode{"vm-eu": {ip: "34.0.0.2", written: map[string]string{}}}}
	rt, out, _ := newFakeTunnelRuntime(t, fleet)
	if err := rt.verifyFromNode(context.Background(), "vm-eu", "https://dialtone.earth", "metal", "cli-secret-token-value-123456", 2); err != nil {
		t.Fatalf("verifyFromNode: %v", err)
	}
	if !strings.Contains(out.String(), "colo AMS") || !strings.Contains(out.String(), "2 x node=vm-us") {
		t.Fatalf("output:\n%s", out)
	}
	for _, c := range fleet.nodes["vm-eu"].commands {
		if strings.Contains(c, "cli-secret-token-value-123456") {
			t.Fatalf("token appeared in a node command")
		}
	}
}
