package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

//go:embed scripts/gcp/install-cloud-origin.sh
var embeddedInstallCloudOriginScript string

const (
	defaultMetalTunnelID     = "89a34c3a-7ec6-4fa2-b0e4-7b7f2ed27f86"
	defaultLegionStackScript = `C:\Users\timca\agy-jobs\metal-origin\metal-origin-stack.ps1`
	defaultCloudflaredURL    = "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-{arch}"
	vmOriginTokenPath        = "$HOME/.dialtone-earth/mesh-origin.token"
	vmTunnelTokenPath        = "$HOME/.dialtone-earth/metal-tunnel.token"
)

var defaultTunnelNodes = []string{"legion", "vm-us", "vm-eu", "vm-asia"}

const tunnelUsage = `usage: dialtone-earth tunnel <status|on|off|verify|help> [flags]

Turn the metal origin replica (mesh origin service + Cloudflare Tunnel connector) on or off
per mesh node, list which nodes serve metal.dialtone.earth, and verify where live responses
come from. Every node runs a connector for the SAME tunnel (dialtone-earth-metal-origin), so
starting a node adds it to the pool behind the Worker's METAL_ORIGIN VPC binding with no
Worker, binding, route or DNS change. Cloudflare sends each request to the replica closest
to the Cloudflare data center handling it (failover, not round-robin).

Remote steps run over the Dialtone mesh ('dialtone exec'); no SSH. Secrets (MESH_ORIGIN_TOKEN,
tunnel token) are never printed: they are RSA-OAEP encrypted to a one-time key generated on the
node, written to 0600 files there, and the one-time key is deleted.

Subcommands:
  status [--node <name>] [--json]
        Probe each node (default: legion,vm-us,vm-eu,vm-asia) and match its public IP to the
        live tunnel connectors from the Cloudflare API.
  on --node <name> [--dry-run]
        Linux VM: download cloudflared if missing, install the origin token, run the embedded
        scripts/gcp/install-cloud-origin.sh (dialtone-earth-cloud.service on 127.0.0.1:8795),
        verify the origin locally (401 without token, 200 + node name with token), and only then
        install cloudflared-dialtone.service and wait for the connector to register.
        Windows (legion): run the existing metal origin stack script (starts the bridge on
        :8795 and the tunnel only if not already running).
  off --node <name> [--all] [--purge] [--dry-run]
        Stop and disable the connector (removes the node from the pool) and wait for Cloudflare
        to drop it. --all also stops the origin service. --purge (Linux) also removes the unit
        files, token files and cloudflared binary (full rollback of 'on').
        Windows (legion): stops the wrangler/cloudflared process tree for the tunnel
        (--all also stops the mesh-origin-bridge on :8795). Use --dry-run to list the PIDs.
  verify [--count 10] [--base https://dialtone.earth] [--channel metal] [--from-node <name>]
        Fetch /api/channels/<channel>/mesh/state repeatedly with your dialtone-earth sign-in and
        tally which node and blob store answered (shows whether more than one replica serves).
        --from-node sends the requests from a Linux mesh node (so they enter Cloudflare at another
        data center); the sign-in token is encrypted to a one-time key there and deleted after.

Common flags:
  --tunnel-id <uuid>          Tunnel (default: dialtone-earth-metal-origin 89a34c3a-...)
  --account-id <id>           Cloudflare account (default: CLOUDFLARE_ACCOUNT_ID or dialtone's)
  --dialtone-bin <path>       dialtone CLI used for 'dialtone exec' (default ~/.dialtone/bin/dialtone)
  --nodes <csv>               Nodes for 'status' (default: legion,vm-us,vm-eu,vm-asia)
  --origin-token-file <path>  File holding MESH_ORIGIN_TOKEN for 'on' (default:
                              ~/.config-dialtone-earth/metal-origin-token.txt, or MESH_ORIGIN_TOKEN env)
  --cloudflared-url <url>     Download URL for cloudflared ({arch} = amd64 or arm64)
  --diag-interval <dur>       cloud serve diagnostic loop on the VM (default 0 = origin only)
  --legion-stack <path>       Windows stack script (default: ` + defaultLegionStackScript + `)
  --timeout <dur>             Wait for connector register/drop (default 90s)

Needs CLOUDFLARE_API_TOKEN with Cloudflare Tunnel Read (env or .dialtone-earth/cloudflare-token.env).
`

// tunnelExecFunc runs a command on a mesh node.
type tunnelExecFunc func(ctx context.Context, node string, windows bool, timeout time.Duration, command string) (dialtoneExecJSON, error)

type tunnelRuntime struct {
	exec       tunnelExecFunc
	httpClient *http.Client
	apiBase    string
	apiToken   string
	accountID  string
	tunnelID   string
	sleep      func(time.Duration)
	stdout     io.Writer
	stderr     io.Writer
}

type tunnelConnector struct {
	ID      string   `json:"id"`
	Arch    string   `json:"arch"`
	Version string   `json:"version"`
	IPs     []string `json:"origin_ips"`
	Colos   []string `json:"colos"`
}

type tunnelNodeStatus struct {
	Node       string            `json:"node"`
	OS         string            `json:"os"`
	Reachable  bool              `json:"reachable"`
	Error      string            `json:"error,omitempty"`
	PublicIP   string            `json:"public_ip,omitempty"`
	Origin     string            `json:"origin"`
	Connector  string            `json:"connector"`
	Connectors []tunnelConnector `json:"cloudflare_connectors"`
	Facts      map[string]string `json:"facts,omitempty"`
}

func runTunnel(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || isHelp(args[0]) {
		fmt.Fprint(stdout, tunnelUsage)
		return nil
	}
	sub := args[0]
	fs := flag.NewFlagSet("tunnel "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	node := fs.String("node", "", "Mesh node name")
	nodesCSV := fs.String("nodes", strings.Join(defaultTunnelNodes, ","), "Nodes for status")
	asJSON := fs.Bool("json", false, "JSON output")
	dryRun := fs.Bool("dry-run", false, "Print the plan without changing anything")
	all := fs.Bool("all", false, "off: also stop the origin service")
	purge := fs.Bool("purge", false, "off: remove units, token files and cloudflared (Linux)")
	tunnelID := fs.String("tunnel-id", defaultMetalTunnelID, "Cloudflare tunnel id")
	accountFlag := fs.String("account-id", "", "Cloudflare account id")
	dialtoneBin := fs.String("dialtone-bin", "", "dialtone CLI path")
	originTokenFile := fs.String("origin-token-file", "", "MESH_ORIGIN_TOKEN file")
	cloudflaredURL := fs.String("cloudflared-url", defaultCloudflaredURL, "cloudflared download URL")
	diagInterval := fs.String("diag-interval", "0", "cloud serve diag interval on the VM")
	legionStack := fs.String("legion-stack", defaultLegionStackScript, "Windows metal origin stack script")
	waitTimeout := fs.Duration("timeout", 90*time.Second, "Wait for connector register/drop")
	count := fs.Int("count", 10, "verify: number of requests")
	base := fs.String("base", defaultPlatformURL, "verify: platform base URL")
	channel := fs.String("channel", "metal", "verify: channel")
	fromNode := fs.String("from-node", "", "verify: run the requests from this Linux mesh node (different Cloudflare colo)")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, tunnelUsage)
			return nil
		}
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("tunnel %s accepts flags only; run `dialtone-earth tunnel help`", sub)
	}

	if sub == "verify" {
		tok, err := loadPlatformAuthToken("")
		if err != nil {
			return err
		}
		if fn := strings.TrimSpace(*fromNode); fn != "" {
			rt := newTunnelRuntime(*dialtoneBin, *accountFlag, *tunnelID, stdout, stderr)
			return rt.verifyFromNode(context.Background(), fn, strings.TrimRight(*base, "/"), *channel, tok, *count)
		}
		return tunnelVerify(&http.Client{Timeout: 20 * time.Second}, strings.TrimRight(*base, "/"), *channel, tok, *count, stdout)
	}

	rt := newTunnelRuntime(*dialtoneBin, *accountFlag, *tunnelID, stdout, stderr)
	ctx := context.Background()
	switch sub {
	case "status":
		nodes := splitCSV(*nodesCSV)
		if strings.TrimSpace(*node) != "" {
			nodes = []string{strings.TrimSpace(*node)}
		}
		return rt.status(ctx, nodes, *asJSON)
	case "on", "off":
		n := strings.TrimSpace(*node)
		if n == "" {
			return fmt.Errorf("tunnel %s requires --node <name>", sub)
		}
		if sub == "on" {
			return rt.on(ctx, n, tunnelOnOptions{
				DryRun:          *dryRun,
				OriginTokenFile: *originTokenFile,
				CloudflaredURL:  *cloudflaredURL,
				DiagInterval:    *diagInterval,
				LegionStack:     *legionStack,
				Timeout:         *waitTimeout,
			})
		}
		return rt.off(ctx, n, tunnelOffOptions{DryRun: *dryRun, All: *all, Purge: *purge, Timeout: *waitTimeout})
	default:
		fmt.Fprint(stderr, tunnelUsage)
		return fmt.Errorf("unknown tunnel subcommand %q", sub)
	}
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func newTunnelRuntime(dialtoneBin, accountFlag, tunnelID string, stdout, stderr io.Writer) *tunnelRuntime {
	root, _ := projectRoot()
	apiToken, accountID := loadCloudflareDeployEnv(root)
	if strings.TrimSpace(accountFlag) != "" {
		accountID = strings.TrimSpace(accountFlag)
	}
	if accountID == "" {
		accountID = defaultCloudflareAccount
	}
	bin := strings.TrimSpace(dialtoneBin)
	if bin == "" {
		bin = defaultDialtoneBinary()
	}
	return &tunnelRuntime{
		exec: func(ctx context.Context, node string, windows bool, timeout time.Duration, command string) (dialtoneExecJSON, error) {
			res, _, stderrOut, err := runDialtoneExec(ctx, bin, node, windows, timeout, command)
			if res.Node == "" && res.Shell == "" {
				if err == nil {
					err = errors.New("no JSON result from dialtone exec")
				}
				return res, fmt.Errorf("dialtone exec on %s failed: %v %s", node, err, redactTunnelText(strings.TrimSpace(stderrOut)))
			}
			return res, nil
		},
		httpClient: &http.Client{Timeout: 20 * time.Second},
		apiBase:    "https://api.cloudflare.com/client/v4",
		apiToken:   apiToken,
		accountID:  accountID,
		tunnelID:   strings.TrimSpace(tunnelID),
		sleep:      time.Sleep,
		stdout:     stdout,
		stderr:     stderr,
	}
}

// redactTunnelText removes anything that looks like a long token from text we print.
func redactTunnelText(s string) string {
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '\n' || r == '\t' || r == '"' || r == '\'' || r == '='
	})
	for _, f := range fields {
		if len(f) >= 40 && !strings.ContainsAny(f, "/\\:") {
			s = strings.ReplaceAll(s, f, "<redacted>")
		}
	}
	return s
}

func isWindowsTunnelNode(node string) bool {
	return isWindowsPeer(node, nil)
}

// ---------- Cloudflare API ----------

func (rt *tunnelRuntime) cfGet(ctx context.Context, path string, out any) error {
	if rt.apiToken == "" {
		return errors.New("CLOUDFLARE_API_TOKEN is required (env or .dialtone-earth/cloudflare-token.env)")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rt.apiBase+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+rt.apiToken)
	resp, err := rt.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("cloudflare api %s: %w", path, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	var env struct {
		Success bool            `json:"success"`
		Errors  json.RawMessage `json:"errors"`
		Result  json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return fmt.Errorf("cloudflare api %s: HTTP %d (non-JSON)", path, resp.StatusCode)
	}
	if !env.Success {
		return fmt.Errorf("cloudflare api %s: HTTP %d %s", path, resp.StatusCode, string(env.Errors))
	}
	return json.Unmarshal(env.Result, out)
}

func (rt *tunnelRuntime) connectors(ctx context.Context) ([]tunnelConnector, error) {
	var raw []struct {
		ID      string `json:"id"`
		Arch    string `json:"arch"`
		Version string `json:"version"`
		Conns   []struct {
			Colo     string `json:"colo_name"`
			OriginIP string `json:"origin_ip"`
		} `json:"conns"`
	}
	if err := rt.cfGet(ctx, fmt.Sprintf("/accounts/%s/cfd_tunnel/%s/connections", rt.accountID, rt.tunnelID), &raw); err != nil {
		return nil, err
	}
	var out []tunnelConnector
	for _, c := range raw {
		if len(c.Conns) == 0 {
			continue
		}
		tc := tunnelConnector{ID: c.ID, Arch: c.Arch, Version: c.Version}
		seen := map[string]bool{}
		for _, cn := range c.Conns {
			if !seen[cn.OriginIP] {
				seen[cn.OriginIP] = true
				tc.IPs = append(tc.IPs, cn.OriginIP)
			}
			tc.Colos = append(tc.Colos, cn.Colo)
		}
		out = append(out, tc)
	}
	return out, nil
}

// tunnelToken fetches the connector token. The value is only ever encrypted to the node.
func (rt *tunnelRuntime) tunnelToken(ctx context.Context) (string, error) {
	var tok string
	if err := rt.cfGet(ctx, fmt.Sprintf("/accounts/%s/cfd_tunnel/%s/token", rt.accountID, rt.tunnelID), &tok); err != nil {
		return "", err
	}
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return "", errors.New("cloudflare returned an empty tunnel token")
	}
	return tok, nil
}

func connectorsForIP(all []tunnelConnector, ip string) []tunnelConnector {
	var out []tunnelConnector
	if ip == "" {
		return out
	}
	for _, c := range all {
		for _, cip := range c.IPs {
			if cip == ip {
				out = append(out, c)
				break
			}
		}
	}
	return out
}

// ---------- node probes ----------

func parseKV(s string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(strings.ReplaceAll(s, "\r", ""), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok && strings.TrimSpace(k) != "" {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

func linuxProbeScript() string {
	return `set +e
echo os=linux
echo arch=$(uname -m)
B="$HOME/bin/dialtone-earth"
if [ -x "$B" ]; then echo earth_bin=1; else echo earth_bin=0; fi
if "$B" cloud help 2>/dev/null | grep -q 'serve'; then echo cloud_serve=1; else echo cloud_serve=0; fi
C="$HOME/bin/cloudflared"
if [ -x "$C" ]; then echo "cloudflared=$("$C" --version 2>/dev/null | head -n1)"; else echo cloudflared=; fi
if [ -x "$C" ] && "$C" tunnel run --help 2>/dev/null | grep -q -- '--token-file'; then echo token_file_flag=1; else echo token_file_flag=0; fi
echo "origin_service=$(systemctl is-active dialtone-earth-cloud.service 2>/dev/null)"
echo "origin_enabled=$(systemctl is-enabled dialtone-earth-cloud.service 2>/dev/null)"
echo "connector_service=$(systemctl is-active cloudflared-dialtone.service 2>/dev/null)"
echo "connector_enabled=$(systemctl is-enabled cloudflared-dialtone.service 2>/dev/null)"
echo "origin_unauth_status=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1:8795/api/state)"
for f in ` + vmOriginTokenPath + ` ` + vmTunnelTokenPath + `; do
  n=$(basename "$f" .token)
  if [ -s "$f" ]; then echo "sha_$n=$(tr -d '\r\n' < "$f" | sha256sum | cut -c1-64)"; else echo "sha_$n="; fi
done
echo "openssl=$(command -v openssl)"
echo "stray_tmp=$(ls -a "$HOME/.dialtone-earth" 2>/dev/null | grep -cE '^\.(xfer|verify|hdr|state|mesh)')"
echo "public_ip=$(curl -s --max-time 6 https://www.cloudflare.com/cdn-cgi/trace | sed -n 's/^ip=//p')"
`
}

func windowsProbeScript(tunnelID, stack string) string {
	return `$ErrorActionPreference = 'SilentlyContinue'
"os=windows"
$tid = '` + tunnelID + `'
$procs = @(Get-CimInstance Win32_Process -Filter "Name='node.exe' OR Name='cmd.exe' OR Name='cloudflared.exe'")
$tun = @($procs | Where-Object { $_.CommandLine -and $_.CommandLine -match [regex]::Escape($tid) -and $_.CommandLine -match 'tunnel\s+run' })
$ids = @($tun | ForEach-Object { $_.ProcessId })
$cf = @($procs | Where-Object { $_.Name -eq 'cloudflared.exe' -and ($ids -contains $_.ParentProcessId) })
$roots = @($tun | Where-Object { -not ($ids -contains $_.ParentProcessId) } | ForEach-Object { $_.ProcessId })
"connector_processes=$($tun.Count + $cf.Count)"
"connector_root_pids=$($roots -join ',')"
"cloudflared_pids=$(@($cf | ForEach-Object { $_.ProcessId }) -join ',')"
$l = Get-NetTCPConnection -State Listen -LocalPort 8795 | Select-Object -First 1
if ($l) {
  "origin_pid=$($l.OwningProcess)"
  $op = Get-CimInstance Win32_Process -Filter "ProcessId=$($l.OwningProcess)"
  "origin_is_bridge=$([int]([string]$op.CommandLine -match 'mesh-origin-bridge'))"
} else { "origin_pid=" }
try { $r = Invoke-WebRequest -UseBasicParsing -Uri http://127.0.0.1:8795/api/state -TimeoutSec 5; "origin_unauth_status=$($r.StatusCode)" } catch { "origin_unauth_status=$([int]$_.Exception.Response.StatusCode)" }
"stack_script=$([int](Test-Path -LiteralPath '` + stack + `'))"
try { $t = (Invoke-WebRequest -UseBasicParsing -Uri https://www.cloudflare.com/cdn-cgi/trace -TimeoutSec 6).Content; foreach ($line in ($t -split "` + "`" + `n")) { if ($line -like 'ip=*') { "public_ip=$($line.Substring(3))" } } } catch { "public_ip=" }
`
}

func (rt *tunnelRuntime) probe(ctx context.Context, node, legionStack string) (map[string]string, error) {
	win := isWindowsTunnelNode(node)
	script := linuxProbeScript()
	if win {
		script = windowsProbeScript(rt.tunnelID, legionStack)
	}
	res, err := rt.exec(ctx, node, win, 45*time.Second, script)
	if err != nil {
		return nil, err
	}
	kv := parseKV(res.Stdout)
	if res.OS != "" {
		kv["os"] = res.OS
	}
	return kv, nil
}

func summarizeNode(node string, kv map[string]string, conns []tunnelConnector) tunnelNodeStatus {
	st := tunnelNodeStatus{Node: node, OS: kv["os"], Reachable: true, PublicIP: kv["public_ip"], Facts: map[string]string{}}
	st.Connectors = connectorsForIP(conns, st.PublicIP)
	if st.OS == "windows" {
		st.Origin = "stopped"
		if kv["origin_pid"] != "" {
			st.Origin = "running (pid " + kv["origin_pid"] + ", unauth HTTP " + kv["origin_unauth_status"] + ")"
		}
		st.Connector = "stopped"
		if kv["connector_processes"] != "" && kv["connector_processes"] != "0" {
			st.Connector = "running (roots " + kv["connector_root_pids"] + ", cloudflared " + kv["cloudflared_pids"] + ")"
		}
	} else {
		st.Origin = fmt.Sprintf("%s/%s (unauth HTTP %s)", orDash(kv["origin_service"]), orDash(kv["origin_enabled"]), orDash(kv["origin_unauth_status"]))
		st.Connector = fmt.Sprintf("%s/%s", orDash(kv["connector_service"]), orDash(kv["connector_enabled"]))
	}
	for _, k := range []string{"arch", "cloudflared", "earth_bin", "cloud_serve", "stack_script", "stray_tmp"} {
		if v, ok := kv[k]; ok {
			st.Facts[k] = v
		}
	}
	return st
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func (rt *tunnelRuntime) status(ctx context.Context, nodes []string, asJSON bool) error {
	conns, cfErr := rt.connectors(ctx)
	results := make([]tunnelNodeStatus, len(nodes))
	var wg sync.WaitGroup
	for i, n := range nodes {
		wg.Add(1)
		go func(i int, n string) {
			defer wg.Done()
			kv, err := rt.probe(ctx, n, defaultLegionStackScript)
			if err != nil {
				results[i] = tunnelNodeStatus{Node: n, Reachable: false, Error: err.Error(), Origin: "-", Connector: "-"}
				return
			}
			results[i] = summarizeNode(n, kv, conns)
		}(i, n)
	}
	wg.Wait()
	matched := map[string]bool{}
	for _, r := range results {
		for _, c := range r.Connectors {
			matched[c.ID] = true
		}
	}
	var unknown []tunnelConnector
	for _, c := range conns {
		if !matched[c.ID] {
			unknown = append(unknown, c)
		}
	}
	if asJSON {
		payload := map[string]any{"tunnel_id": rt.tunnelID, "nodes": results, "unmatched_connectors": unknown}
		if cfErr != nil {
			payload["cloudflare_error"] = cfErr.Error()
		}
		enc := json.NewEncoder(rt.stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(payload)
	}
	fmt.Fprintf(rt.stdout, "tunnel %s (dialtone-earth-metal-origin)\n", rt.tunnelID)
	if cfErr != nil {
		fmt.Fprintf(rt.stdout, "  cloudflare: %v\n", cfErr)
	} else {
		fmt.Fprintf(rt.stdout, "  cloudflare: %d live connector(s)\n", len(conns))
	}
	inPool := 0
	for _, r := range results {
		if !r.Reachable {
			fmt.Fprintf(rt.stdout, "  %-8s unreachable: %s\n", r.Node, r.Error)
			continue
		}
		pool := "not in pool"
		if len(r.Connectors) > 0 {
			inPool++
			var parts []string
			for _, c := range r.Connectors {
				parts = append(parts, fmt.Sprintf("%s [%s %s]", c.ID, c.Version, strings.Join(c.Colos, ",")))
			}
			pool = "IN POOL: " + strings.Join(parts, "; ")
		}
		extra := ""
		if v := r.Facts["stray_tmp"]; v != "" && v != "0" {
			extra = " WARNING: " + v + " leftover temp secret file(s)"
		}
		fmt.Fprintf(rt.stdout, "  %-8s os=%s ip=%s origin=%s connector=%s%s\n           %s\n", r.Node, r.OS, orDash(r.PublicIP), r.Origin, r.Connector, extra, pool)
	}
	for _, c := range unknown {
		fmt.Fprintf(rt.stdout, "  (unmatched) connector %s ips=%s colos=%s\n", c.ID, strings.Join(c.IPs, ","), strings.Join(c.Colos, ","))
	}
	fmt.Fprintf(rt.stdout, "  nodes in pool: %d\n", inPool)
	return nil
}

// ---------- secret transfer ----------

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func encryptForNode(pubPEM string, secret string) (string, error) {
	block, _ := pem.Decode([]byte(pubPEM))
	if block == nil {
		return "", errors.New("node did not return a PEM public key")
	}
	pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return "", err
	}
	pub, ok := pubAny.(*rsa.PublicKey)
	if !ok || pub.N.BitLen() < 2048 {
		return "", errors.New("node public key must be RSA >= 2048 bits")
	}
	ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, []byte(secret), nil)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ct), nil
}

// pushSecretsToLinuxNode writes each secret to its 0600 path on the node without the
// plaintext ever appearing in a command line, exec log, or our output.
func (rt *tunnelRuntime) pushSecretsToLinuxNode(ctx context.Context, node string, secrets map[string]string) error {
	if len(secrets) == 0 {
		return nil
	}
	keyCmd := `set -e; umask 077; mkdir -p "$HOME/.dialtone-earth"; K="$HOME/.dialtone-earth/.xfer-$$.key"; ` +
		`openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$K" 2>/dev/null; echo "KEY=$K"; openssl pkey -in "$K" -pubout`
	res, err := rt.exec(ctx, node, false, 60*time.Second, keyCmd)
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("one-time key generation failed on %s: %s", node, redactTunnelText(res.Stderr))
	}
	keyPath := ""
	for _, line := range strings.Split(res.Stdout, "\n") {
		if strings.HasPrefix(line, "KEY=") {
			keyPath = strings.TrimSpace(strings.TrimPrefix(line, "KEY="))
		}
	}
	if keyPath == "" || strings.ContainsAny(keyPath, "'\"`$;") {
		return errors.New("unexpected one-time key path from node")
	}
	var b strings.Builder
	b.WriteString("set -e; umask 077; K='" + keyPath + "'\n")
	b.WriteString(`dec() { printf '%s' "$2" | base64 -d | openssl pkeyutl -decrypt -inkey "$K" -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 -pkeyopt rsa_mgf1_md:sha256 > "$1.tmp"; chmod 600 "$1.tmp"; mv -f "$1.tmp" "$1"; }` + "\n")
	b.WriteString(`trap 'rm -f "$K"' EXIT` + "\n")
	paths := make([]string, 0, len(secrets))
	for p := range secrets {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		ct, err := encryptForNode(res.Stdout[strings.Index(res.Stdout, "-----BEGIN"):], secrets[p])
		if err != nil {
			return err
		}
		b.WriteString(fmt.Sprintf("dec \"%s\" '%s'\n", p, ct))
	}
	b.WriteString("echo secrets_written\n")
	res2, err := rt.exec(ctx, node, false, 60*time.Second, b.String())
	if err != nil {
		return err
	}
	if res2.ExitCode != 0 || !strings.Contains(res2.Stdout, "secrets_written") {
		return fmt.Errorf("writing secrets on %s failed: %s", node, redactTunnelText(res2.Stderr))
	}
	return nil
}

// ---------- on ----------

type tunnelOnOptions struct {
	DryRun          bool
	OriginTokenFile string
	CloudflaredURL  string
	DiagInterval    string
	LegionStack     string
	Timeout         time.Duration
}

func loadTunnelOriginToken(path string) (string, error) {
	p := strings.TrimSpace(path)
	if p == "" {
		if env := strings.TrimSpace(os.Getenv("MESH_ORIGIN_TOKEN")); env != "" {
			if len(env) < 16 {
				return "", errors.New("MESH_ORIGIN_TOKEN must be at least 16 characters")
			}
			return env, nil
		}
		home, _ := os.UserHomeDir()
		p = filepath.Join(home, ".config-dialtone-earth", "metal-origin-token.txt")
	}
	return loadCloudOriginToken(p)
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func installScriptCommand(env map[string]string) string {
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var envs []string
	for _, k := range keys {
		v := env[k]
		if strings.HasPrefix(v, "$HOME/") {
			envs = append(envs, k+"=\"$HOME\""+shellQuote(strings.TrimPrefix(v, "$HOME")))
			continue
		}
		envs = append(envs, k+"="+shellQuote(v))
	}
	enc := base64.StdEncoding.EncodeToString([]byte(embeddedInstallCloudOriginScript))
	return "set -e; T=$(mktemp); trap 'rm -f \"$T\"' EXIT; printf '%s' '" + enc + "' | base64 -d > \"$T\"; " +
		"export USER=\"${USER:-$(id -un)}\"; env " + strings.Join(envs, " ") + " bash \"$T\""
}

func (rt *tunnelRuntime) on(ctx context.Context, node string, o tunnelOnOptions) error {
	out := rt.stdout
	if isWindowsTunnelNode(node) {
		kv, err := rt.probe(ctx, node, o.LegionStack)
		if err != nil {
			return err
		}
		running := kv["connector_processes"] != "" && kv["connector_processes"] != "0"
		fmt.Fprintf(out, "tunnel on %s (windows): origin pid=%s connector running=%v stack script present=%s\n", node, orDash(kv["origin_pid"]), running, kv["stack_script"])
		if kv["stack_script"] != "1" {
			return fmt.Errorf("stack script %s not found on %s", o.LegionStack, node)
		}
		if running && kv["origin_pid"] != "" {
			fmt.Fprintln(out, "  already on (origin and connector running); nothing to do")
			return nil
		}
		cmd := "Start-Process -WindowStyle Hidden -FilePath powershell.exe -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File'," + psQuote(o.LegionStack) + ")"
		if o.DryRun {
			fmt.Fprintf(out, "  dry-run: would run on %s: %s\n", node, cmd)
			return nil
		}
		if _, err := rt.exec(ctx, node, true, 60*time.Second, cmd); err != nil {
			return err
		}
		return rt.waitConnector(ctx, node, o.LegionStack, true, o.Timeout)
	}

	// Linux VM
	kv, err := rt.probe(ctx, node, o.LegionStack)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "tunnel on %s: arch=%s ip=%s cloudflared=%q origin=%s connector=%s\n", node, kv["arch"], orDash(kv["public_ip"]), kv["cloudflared"], orDash(kv["origin_service"]), orDash(kv["connector_service"]))
	if kv["earth_bin"] != "1" || kv["cloud_serve"] != "1" {
		return fmt.Errorf("%s: ~/bin/dialtone-earth missing or lacks `cloud serve`; distribute a current build first", node)
	}
	if kv["openssl"] == "" {
		return fmt.Errorf("%s: openssl is required for the secret transfer", node)
	}
	arch := "amd64"
	if strings.Contains(kv["arch"], "aarch64") || strings.Contains(kv["arch"], "arm64") {
		arch = "arm64"
	}
	cfURL := o.CloudflaredURL
	if strings.Contains(cfURL, "{arch}") {
		cfURL = strings.ReplaceAll(cfURL, "{arch}", arch)
	}
	needCloudflared := kv["cloudflared"] == "" || kv["token_file_flag"] != "1"

	originTok, err := loadTunnelOriginToken(o.OriginTokenFile)
	if err != nil {
		return err
	}
	if o.DryRun {
		fmt.Fprintf(out, "  dry-run plan for %s:\n", node)
		if needCloudflared {
			fmt.Fprintf(out, "    1. download cloudflared from %s to ~/bin/cloudflared\n", cfURL)
		} else {
			fmt.Fprintln(out, "    1. cloudflared present (supports --token-file)")
		}
		fmt.Fprintf(out, "    2. write %s (0600) via one-time RSA key [changed=%v]\n", vmOriginTokenPath, kv["sha_mesh-origin"] != sha256Hex(originTok))
		fmt.Fprintln(out, "    3. run embedded install-cloud-origin.sh (origin only): dialtone-earth-cloud.service on 127.0.0.1:8795")
		fmt.Fprintln(out, "    4. verify origin locally: 401 without token, 200 with token and node name")
		fmt.Fprintf(out, "    5. fetch tunnel token from Cloudflare API, write %s (0600), install cloudflared-dialtone.service\n", vmTunnelTokenPath)
		fmt.Fprintln(out, "    6. wait for the connector to appear in the Cloudflare API from this node's IP")
		return nil
	}

	// 1. cloudflared
	if needCloudflared {
		fmt.Fprintf(out, "  [1/6] downloading cloudflared (%s)\n", arch)
		cmd := `set -e; mkdir -p "$HOME/bin"; curl -fsSL --max-time 180 -o "$HOME/bin/cloudflared.tmp" ` + shellQuote(cfURL) +
			`; chmod 755 "$HOME/bin/cloudflared.tmp"; "$HOME/bin/cloudflared.tmp" --version; mv -f "$HOME/bin/cloudflared.tmp" "$HOME/bin/cloudflared"; ` +
			`"$HOME/bin/cloudflared" tunnel run --help | grep -q -- --token-file && echo token_file_ok`
		res, err := rt.exec(ctx, node, false, 240*time.Second, cmd)
		if err != nil {
			return err
		}
		if res.ExitCode != 0 || !strings.Contains(res.Stdout, "token_file_ok") {
			return fmt.Errorf("cloudflared install failed on %s: %s", node, strings.TrimSpace(res.Stderr))
		}
		fmt.Fprintf(out, "        %s\n", strings.TrimSpace(strings.Split(res.Stdout, "\n")[0]))
	} else {
		fmt.Fprintf(out, "  [1/6] cloudflared present: %s\n", kv["cloudflared"])
	}

	// 2. origin token
	if kv["sha_mesh-origin"] == sha256Hex(originTok) {
		fmt.Fprintln(out, "  [2/6] origin token already current on node")
	} else {
		fmt.Fprintln(out, "  [2/6] writing origin token (encrypted transfer, 0600)")
		if err := rt.pushSecretsToLinuxNode(ctx, node, map[string]string{vmOriginTokenPath: originTok}); err != nil {
			return err
		}
	}

	// 3. origin service via embedded install script
	fmt.Fprintln(out, "  [3/6] installing dialtone-earth-cloud.service (embedded install-cloud-origin.sh)")
	res, err := rt.exec(ctx, node, false, 120*time.Second, installScriptCommand(map[string]string{
		"CLOUD_DIAG_INTERVAL":    o.DiagInterval,
		"MESH_ORIGIN_TOKEN_FILE": "$HOME/.dialtone-earth/mesh-origin.token",
	}))
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("install script (origin) failed on %s: %s", node, redactTunnelText(strings.TrimSpace(res.Stderr+"\n"+res.Stdout)))
	}

	// 4. local verification before connecting
	fmt.Fprintln(out, "  [4/6] verifying origin on 127.0.0.1:8795 before connecting the tunnel")
	nodeName, detail, err := rt.verifyLinuxOrigin(ctx, node)
	if err != nil {
		return fmt.Errorf("origin verification failed on %s; tunnel NOT connected: %w", node, err)
	}
	fmt.Fprintf(out, "        ok: %s\n", detail)
	if !strings.EqualFold(nodeName, node) {
		return fmt.Errorf("origin on %s reports node %q; tunnel NOT connected", node, nodeName)
	}

	// 5. connector
	tunTok, err := rt.tunnelToken(ctx)
	if err != nil {
		return err
	}
	if kv["sha_metal-tunnel"] == sha256Hex(tunTok) {
		fmt.Fprintln(out, "  [5/6] tunnel token already current on node; (re)installing connector service")
	} else {
		fmt.Fprintln(out, "  [5/6] writing tunnel token (encrypted transfer, 0600) and installing cloudflared-dialtone.service")
		if err := rt.pushSecretsToLinuxNode(ctx, node, map[string]string{vmTunnelTokenPath: tunTok}); err != nil {
			return err
		}
	}
	res, err = rt.exec(ctx, node, false, 120*time.Second, installScriptCommand(map[string]string{
		"INSTALL_ORIGIN":               "0",
		"CLOUDFLARE_TUNNEL_TOKEN_FILE": "$HOME/.dialtone-earth/metal-tunnel.token",
	}))
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("install script (connector) failed on %s: %s", node, redactTunnelText(strings.TrimSpace(res.Stderr+"\n"+res.Stdout)))
	}

	// 6. wait for Cloudflare to list the connector
	return rt.waitConnector(ctx, node, o.LegionStack, true, o.Timeout)
}

func psQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func (rt *tunnelRuntime) verifyLinuxOrigin(ctx context.Context, node string) (string, string, error) {
	cmd := `set +e
for i in $(seq 1 20); do c=$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 http://127.0.0.1:8795/api/state); [ "$c" = "401" ] && break; sleep 1; done
echo "unauth=$c"
printf 'Authorization: Bearer %s\n' "$(tr -d '\r\n' < "$HOME/.dialtone-earth/mesh-origin.token")" > "$HOME/.dialtone-earth/.hdr-$$"; chmod 600 "$HOME/.dialtone-earth/.hdr-$$"
echo "state_status=$(curl -s -o "$HOME/.dialtone-earth/.state-$$" -w '%{http_code}' --max-time 8 -H @"$HOME/.dialtone-earth/.hdr-$$" http://127.0.0.1:8795/api/state)"
echo "mesh_status=$(curl -s -o "$HOME/.dialtone-earth/.mesh-$$" -w '%{http_code}' --max-time 8 -H @"$HOME/.dialtone-earth/.hdr-$$" http://127.0.0.1:8795/api/mesh)"
rm -f "$HOME/.dialtone-earth/.hdr-$$"
echo "STATE_JSON=$(head -c 200000 "$HOME/.dialtone-earth/.state-$$" | tr -d '\n')"
echo "MESH_JSON=$(head -c 200000 "$HOME/.dialtone-earth/.mesh-$$" | tr -d '\n')"
rm -f "$HOME/.dialtone-earth/.state-$$" "$HOME/.dialtone-earth/.mesh-$$"
`
	res, err := rt.exec(ctx, node, false, 60*time.Second, cmd)
	if err != nil {
		return "", "", err
	}
	kv := parseKV(res.Stdout)
	if kv["unauth"] != "401" {
		return "", "", fmt.Errorf("origin without token returned HTTP %s (want 401)", orDash(kv["unauth"]))
	}
	if kv["state_status"] != "200" || kv["mesh_status"] != "200" {
		return "", "", fmt.Errorf("origin with token: /api/state HTTP %s, /api/mesh HTTP %s (want 200)", orDash(kv["state_status"]), orDash(kv["mesh_status"]))
	}
	stateJSON, meshJSON := "", ""
	for _, line := range strings.Split(res.Stdout, "\n") {
		if strings.HasPrefix(line, "STATE_JSON=") {
			stateJSON = strings.TrimPrefix(line, "STATE_JSON=")
		}
		if strings.HasPrefix(line, "MESH_JSON=") {
			meshJSON = strings.TrimPrefix(line, "MESH_JSON=")
		}
	}
	var st map[string]any
	if err := json.Unmarshal([]byte(stateJSON), &st); err != nil {
		return "", "", fmt.Errorf("origin /api/state is not JSON")
	}
	nodeName, _ := st["node"].(string)
	procs, _ := st["processes"].([]any)
	mi := meshIdentity([]byte(meshJSON))
	return nodeName, fmt.Sprintf("401 unauth; /api/state 200 node=%s processes=%d; /api/mesh 200 node=%s store=%s peers=%d", nodeName, len(procs), mi.Node, mi.Store, mi.Peers), nil
}

func (rt *tunnelRuntime) waitConnector(ctx context.Context, node, legionStack string, wantPresent bool, timeout time.Duration) error {
	kv, err := rt.probe(ctx, node, legionStack)
	if err != nil {
		return err
	}
	ip := kv["public_ip"]
	if ip == "" {
		return fmt.Errorf("could not determine public IP of %s to match its connector", node)
	}
	deadline := time.Now().Add(timeout)
	for {
		conns, err := rt.connectors(ctx)
		if err == nil {
			mine := connectorsForIP(conns, ip)
			if wantPresent && len(mine) > 0 {
				for _, c := range mine {
					fmt.Fprintf(rt.stdout, "  [ok] %s connector %s registered (%s, %d connections: %s); pool now has %d connector(s)\n", node, c.ID, c.Version, len(c.Colos), strings.Join(c.Colos, ","), len(conns))
				}
				return nil
			}
			if !wantPresent && len(mine) == 0 {
				fmt.Fprintf(rt.stdout, "  [ok] %s (%s) no longer has a connector; pool now has %d connector(s)\n", node, ip, len(conns))
				return nil
			}
		}
		if time.Now().After(deadline) {
			if wantPresent {
				return fmt.Errorf("timed out waiting for %s (%s) connector to register", node, ip)
			}
			return fmt.Errorf("timed out waiting for %s (%s) connector to drop", node, ip)
		}
		rt.sleep(3 * time.Second)
	}
}

// ---------- off ----------

type tunnelOffOptions struct {
	DryRun  bool
	All     bool
	Purge   bool
	Timeout time.Duration
}

func linuxOffCommand(all, purge bool) string {
	cmd := `set -e; sudo systemctl disable --now cloudflared-dialtone.service 2>/dev/null || true`
	if all || purge {
		cmd += `; sudo systemctl disable --now dialtone-earth-cloud.service 2>/dev/null || true`
	}
	if purge {
		cmd += `; sudo rm -f /etc/systemd/system/cloudflared-dialtone.service /etc/systemd/system/dialtone-earth-cloud.service; sudo systemctl daemon-reload; ` +
			`rm -f "$HOME/.dialtone-earth/metal-tunnel.token" "$HOME/.dialtone-earth/mesh-origin.token" "$HOME/bin/cloudflared"`
	}
	return cmd + `; echo off_done`
}

func windowsOffCommand(rootPIDs []string, originPID string) string {
	var parts []string
	for _, p := range rootPIDs {
		parts = append(parts, "taskkill /T /F /PID "+p+" | Out-Null")
	}
	if originPID != "" {
		parts = append(parts, "Stop-Process -Id "+originPID+" -Force")
	}
	parts = append(parts, "'off_done'")
	return strings.Join(parts, "; ")
}

func (rt *tunnelRuntime) off(ctx context.Context, node string, o tunnelOffOptions) error {
	out := rt.stdout
	win := isWindowsTunnelNode(node)
	kv, err := rt.probe(ctx, node, defaultLegionStackScript)
	if err != nil {
		return err
	}
	conns, _ := rt.connectors(ctx)
	mine := connectorsForIP(conns, kv["public_ip"])
	fmt.Fprintf(out, "tunnel off %s: ip=%s cloudflare connectors from this node=%d\n", node, orDash(kv["public_ip"]), len(mine))
	var cmd string
	if win {
		roots := splitCSV(kv["connector_root_pids"])
		originPID := ""
		if o.All && kv["origin_is_bridge"] == "1" {
			originPID = kv["origin_pid"]
		}
		if len(roots) == 0 && originPID == "" {
			fmt.Fprintln(out, "  already off (no tunnel processes for this tunnel)")
			return nil
		}
		cmd = windowsOffCommand(roots, originPID)
		fmt.Fprintf(out, "  would stop tunnel process trees (root PIDs %s; cloudflared %s)", orDash(strings.Join(roots, ",")), orDash(kv["cloudflared_pids"]))
		if originPID != "" {
			fmt.Fprintf(out, " and mesh-origin-bridge PID %s", originPID)
		}
		fmt.Fprintln(out)
	} else {
		if o.Purge {
			o.All = true
		}
		cmd = linuxOffCommand(o.All, o.Purge)
		fmt.Fprintf(out, "  plan: disable --now cloudflared-dialtone.service")
		if o.All {
			fmt.Fprint(out, ", dialtone-earth-cloud.service")
		}
		if o.Purge {
			fmt.Fprint(out, "; remove unit files, token files and ~/bin/cloudflared")
		}
		fmt.Fprintln(out)
	}
	if o.DryRun {
		fmt.Fprintf(out, "  dry-run: command on %s: %s\n", node, cmd)
		return nil
	}
	res, err := rt.exec(ctx, node, win, 90*time.Second, cmd)
	if err != nil {
		return err
	}
	if !strings.Contains(res.Stdout, "off_done") {
		return fmt.Errorf("tunnel off on %s failed: %s", node, redactTunnelText(strings.TrimSpace(res.Stderr)))
	}
	if len(mine) == 0 {
		fmt.Fprintln(out, "  [ok] node had no registered connector")
		return nil
	}
	return rt.waitConnector(ctx, node, defaultLegionStackScript, false, o.Timeout)
}

// ---------- verify ----------

type meshIdent struct {
	Node  string
	Store string
	Peers int
}

func meshIdentity(body []byte) meshIdent {
	var m struct {
		Node       string `json:"node"`
		MeshConfig struct {
			NodeName string `json:"node_name"`
		} `json:"mesh_config"`
		BootStages []struct {
			ID     string `json:"id"`
			Detail string `json:"detail"`
		} `json:"boot_stages"`
		Nodes    []any  `json:"nodes"`
		StoreDir string `json:"store_dir"`
	}
	_ = json.Unmarshal(body, &m)
	id := meshIdent{Node: m.MeshConfig.NodeName, Store: m.StoreDir, Peers: len(m.Nodes)}
	if id.Node == "" {
		id.Node = m.Node
	}
	for _, s := range m.BootStages {
		if s.ID == "store" && id.Store == "" {
			d := strings.TrimPrefix(s.Detail, "Store active at ")
			if i := strings.Index(d, " ("); i > 0 {
				d = d[:i]
			}
			id.Store = d
		}
	}
	return id
}

func tunnelVerify(client *http.Client, base, channel, token string, count int, out io.Writer) error {
	if count < 1 {
		count = 1
	}
	tally := map[string]int{}
	var order []string
	fails := 0
	for i := 0; i < count; i++ {
		req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/api/channels/%s/mesh/state", base, channel), nil)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/json")
		start := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			fails++
			fmt.Fprintf(out, "  #%d error: %v\n", i+1, err)
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		ms := time.Since(start).Milliseconds()
		if resp.StatusCode != http.StatusOK {
			fails++
			fmt.Fprintf(out, "  #%d HTTP %d (%dms)\n", i+1, resp.StatusCode, ms)
			continue
		}
		id := meshIdentity(body)
		key := fmt.Sprintf("node=%s store=%s", orDash(id.Node), orDash(id.Store))
		if tally[key] == 0 {
			order = append(order, key)
		}
		tally[key]++
		fmt.Fprintf(out, "  #%d HTTP 200 %dms %s peers=%d cf-ray=%s\n", i+1, ms, key, id.Peers, resp.Header.Get("Cf-Ray"))
	}
	fmt.Fprintf(out, "verify %s/api/channels/%s/mesh/state: %d request(s), %d failed, %d distinct origin(s)\n", base, channel, count, fails, len(order))
	for _, k := range order {
		fmt.Fprintf(out, "  %3d x %s\n", tally[k], k)
	}
	if fails == count {
		return errors.New("every verify request failed")
	}
	return nil
}

const verifyTokenPath = "$HOME/.dialtone-earth/.verify-cli.token"

func verifyFromNodeScript(base, channel string, count int) string {
	return `set +e
F="$HOME/.dialtone-earth/.verify-cli.token"; H="$HOME/.dialtone-earth/.verify-hdr-$$"; B="$HOME/.dialtone-earth/.verify-body-$$"
trap 'rm -f "$F" "$H" "$B"' EXIT
umask 077
printf 'Authorization: Bearer %s\n' "$(tr -d '\r\n' < "$F")" > "$H"; rm -f "$F"
echo "colo=$(curl -s --max-time 6 https://www.cloudflare.com/cdn-cgi/trace | sed -n 's/^colo=//p')"
for i in $(seq 1 ` + fmt.Sprint(count) + `); do
  r=$(curl -s -o "$B" -D - --max-time 15 -w 'HTTP=%{http_code} MS=%{time_total}' -H @"$H" -H 'Accept: application/json' ` + shellQuote(base+"/api/channels/"+channel+"/mesh/state") + ` | tr -d '\r' | grep -iE '^cf-ray:|HTTP=' | tr '\n' ' ')
  n=$(grep -o '"node_name":"[^"]*"' "$B" | head -n1 | cut -d'"' -f4)
  s=$(grep -o 'Store active at [^ ]*' "$B" | head -n1 | cut -d' ' -f4)
  echo "REQ $i $r node=$n store=$s"
done
`
}

func (rt *tunnelRuntime) verifyFromNode(ctx context.Context, node, base, channel, token string, count int) error {
	if isWindowsTunnelNode(node) {
		return errors.New("--from-node supports Linux mesh nodes only")
	}
	if count < 1 {
		count = 1
	}
	if err := rt.pushSecretsToLinuxNode(ctx, node, map[string]string{verifyTokenPath: token}); err != nil {
		return err
	}
	res, err := rt.exec(ctx, node, false, time.Duration(30+count*16)*time.Second, verifyFromNodeScript(base, channel, count))
	if err != nil {
		return err
	}
	out := strings.ReplaceAll(res.Stdout, token, "<redacted>")
	tally := map[string]int{}
	var order []string
	colo := ""
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "colo=") {
			colo = strings.TrimPrefix(line, "colo=")
		}
		if !strings.HasPrefix(line, "REQ ") {
			continue
		}
		fmt.Fprintf(rt.stdout, "  %s\n", line)
		if !strings.Contains(line, "HTTP=200") {
			continue
		}
		key := ""
		if i := strings.Index(line, "node="); i >= 0 {
			key = line[i:]
		}
		if tally[key] == 0 {
			order = append(order, key)
		}
		tally[key]++
	}
	fmt.Fprintf(rt.stdout, "verify from %s (Cloudflare colo %s): %d request(s), %d distinct origin(s)\n", node, orDash(colo), count, len(order))
	for _, k := range order {
		fmt.Fprintf(rt.stdout, "  %3d x %s\n", tally[k], k)
	}
	if len(order) == 0 {
		return errors.New("no successful verify responses from " + node)
	}
	return nil
}
