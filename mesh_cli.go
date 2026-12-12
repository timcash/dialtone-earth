package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const meshUsage = `usage: dialtone-earth mesh <keys|publish|help> ...

Durable Object mesh snapshots (tunnel independence, phase one). Nodes push read-only mesh
JSON to POST /api/channels/<channel>/mesh/ingest; the Worker's MeshChannelDO stores the newest
snapshot per endpoint and serves it, falling back to the tunnel when it is empty or >30s old.

Per-node ingest keys (Worker secret MESH_INGEST_KEYS; key values are never printed):
  keys list   [--target prod|test]
  keys add    --node <name> [--channel metal] [--target prod|test] [--rotate] [--dry-run]
  keys revoke --node <name> [--target prod|test] [--dry-run]
  keys sync   [--target prod|test] [--dry-run]     Re-upload MESH_INGEST_KEYS from the local keyring
        The keyring lives at ~/.config-dialtone-earth/mesh-ingest-keys.<target>.json (0600).
        add/revoke/sync update the secret on the Worker via the Cloudflare API unless --dry-run.

Publisher (runs inside 'cloud serve' on each Linux mesh node; no restart needed):
  publish on  --node <name> [--target prod|test] [--channel metal] [--interval 5s] [--dry-run]
        Sends the node's ingest key over the mesh (RSA-OAEP to a one-time key, 0600 file) and
        writes ~/.dialtone-earth/mesh-publish.json there (enabled). Requires 'keys add' first.
  publish off --node <name> [--purge] [--dry-run]
        Writes enabled=false (--purge also deletes the node's key file and config).
  publish status [--target prod|test] [--channel metal] [--node <name>] [--json]
        Worker side: which snapshot keys are stored, from which node, and how fresh (no bodies).
        --node also prints that node's local publisher status file.
  publish preview [--mesh-origin http://127.0.0.1:8788] [--node <name>] [--json]
        Collect one snapshot set from a local daemon and print keys, sizes and hashes.
        Sends nothing.

Kill switch (no deploy needed; Worker secret MESH_SNAPSHOTS_DISABLED):
  snapshots off [--target prod|test] [--dry-run]   Ingest returns 503; reads go tunnel-only
  snapshots on  [--target prod|test] [--dry-run]   Re-enable DO-first reads and ingest

Common flags: --dialtone-bin <path> (for 'dialtone exec'), --base <url> (status override)
`

const meshIngestSecretName = "MESH_INGEST_KEYS"

type meshKeyringEntry struct {
	Key       string   `json:"key"`
	Channels  []string `json:"channels"`
	CreatedAt string   `json:"created_at,omitempty"`
}

func meshKeyringPath(target string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	t := strings.ToLower(strings.TrimSpace(target))
	if t != "prod" && t != "test" {
		return "", fmt.Errorf("unknown target %q (want prod or test)", target)
	}
	return filepath.Join(home, ".config-dialtone-earth", "mesh-ingest-keys."+t+".json"), nil
}

func loadMeshKeyring(path string) (map[string]meshKeyringEntry, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]meshKeyringEntry{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string]meshKeyringEntry{}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return out, nil
}

func saveMeshKeyring(path string, ring map[string]meshKeyringEntry) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(ring, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// meshIngestSecretValue is the Worker secret JSON: {"<node>": {"key","channels"}}.
func meshIngestSecretValue(ring map[string]meshKeyringEntry) (string, error) {
	out := map[string]map[string]any{}
	for node, e := range ring {
		out[node] = map[string]any{"key": e.Key, "channels": e.Channels}
	}
	raw, err := json.Marshal(out)
	return string(raw), err
}

func newMeshIngestKey() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "dtmesh_" + base64.RawURLEncoding.EncodeToString(b), nil
}

func sortedRingNodes(ring map[string]meshKeyringEntry) []string {
	nodes := make([]string, 0, len(ring))
	for n := range ring {
		nodes = append(nodes, n)
	}
	sort.Strings(nodes)
	return nodes
}

// meshSecretPutter is swapped in tests; production uses the pure-Go Cloudflare API.
var meshSecretPutter = func(scriptName, name, value string) error {
	root, err := projectRoot()
	if err != nil {
		return err
	}
	return putWorkerSecretPureGo(root, scriptName, name, value)
}

func runMesh(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || isHelp(args[0]) {
		fmt.Fprint(stdout, meshUsage)
		return nil
	}
	if len(args) < 2 || isHelp(args[1]) {
		fmt.Fprint(stdout, meshUsage)
		if len(args) < 2 && args[0] != "keys" && args[0] != "publish" && args[0] != "snapshots" {
			return fmt.Errorf("unknown mesh subcommand %q", args[0])
		}
		return nil
	}
	group, sub := args[0], args[1]
	fs := flag.NewFlagSet("mesh "+group+" "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	node := fs.String("node", "", "Mesh node name")
	target := fs.String("target", "prod", "Worker target: prod (dialtone-earth) or test (dialtone-earth-test)")
	channel := fs.String("channel", "metal", "Channel slug")
	dryRun := fs.Bool("dry-run", false, "Show the plan without changing anything")
	rotate := fs.Bool("rotate", false, "keys add: replace an existing key")
	interval := fs.String("interval", "5s", "publish on: publish interval")
	purge := fs.Bool("purge", false, "publish off: delete the node's key file and config")
	asJSON := fs.Bool("json", false, "JSON output")
	base := fs.String("base", "", "Worker base URL override")
	meshOrigin := fs.String("mesh-origin", "http://127.0.0.1:8788", "publish preview: local daemon URL")
	dialtoneBin := fs.String("dialtone-bin", "", "dialtone CLI path for 'dialtone exec'")
	if err := fs.Parse(args[2:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, meshUsage)
			return nil
		}
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("mesh %s %s accepts flags only", group, sub)
	}
	scriptName, err := workerScriptForTarget(*target)
	if err != nil {
		return err
	}
	baseURL := strings.TrimRight(strings.TrimSpace(*base), "/")
	if baseURL == "" {
		baseURL = siteURLForTarget(*target)
	}
	n := strings.TrimSpace(*node)
	ch := strings.TrimSpace(*channel)
	if !meshChannelSlugRe.MatchString(ch) {
		return fmt.Errorf("invalid channel %q", ch)
	}

	switch group {
	case "snapshots":
		if sub != "on" && sub != "off" {
			return fmt.Errorf("usage: dialtone-earth mesh snapshots on|off [--target prod|test] [--dry-run]")
		}
		value := map[string]string{"on": "0", "off": "1"}[sub]
		if *dryRun {
			fmt.Fprintf(stdout, "mesh snapshots %s --dry-run: would set secret MESH_SNAPSHOTS_DISABLED=%s on Worker %s\n", sub, value, scriptName)
			return nil
		}
		if err := meshSecretPutter(scriptName, "MESH_SNAPSHOTS_DISABLED", value); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "mesh snapshots %s: MESH_SNAPSHOTS_DISABLED=%s on Worker %s (takes effect on new requests)\n", sub, value, scriptName)
		return nil
	case "keys":
		ringPath, err := meshKeyringPath(*target)
		if err != nil {
			return err
		}
		return runMeshKeys(sub, ringPath, scriptName, n, ch, *rotate, *dryRun, stdout)
	case "publish":
		switch sub {
		case "status":
			return runMeshPublishStatus(baseURL, ch, n, *dialtoneBin, *asJSON, stdout, stderr)
		case "preview":
			return runMeshPublishPreview(*meshOrigin, n, ch, *asJSON, stdout)
		case "on", "off":
			if n == "" {
				return fmt.Errorf("mesh publish %s requires --node <name>", sub)
			}
			if !meshNodeNameRe.MatchString(n) {
				return fmt.Errorf("invalid node name %q", n)
			}
			if isWindowsTunnelNode(n) {
				return fmt.Errorf("mesh publish %s: %s is a Windows node; phase one publishes from Linux cloud VMs (vm-us, vm-eu, vm-asia)", sub, n)
			}
			rt := newTunnelRuntime(*dialtoneBin, "", defaultMetalTunnelID, stdout, stderr)
			if sub == "on" {
				ringPath, err := meshKeyringPath(*target)
				if err != nil {
					return err
				}
				return runMeshPublishOn(context.Background(), rt, ringPath, n, ch, baseURL, *interval, *dryRun, stdout)
			}
			return runMeshPublishOff(context.Background(), rt, n, *purge, *dryRun, stdout)
		}
	}
	fmt.Fprint(stderr, meshUsage)
	return fmt.Errorf("unknown mesh subcommand %q %q", group, sub)
}

func runMeshKeys(sub, ringPath, scriptName, node, channel string, rotate, dryRun bool, stdout io.Writer) error {
	ring, err := loadMeshKeyring(ringPath)
	if err != nil {
		return err
	}
	upload := func(action string) error {
		value, err := meshIngestSecretValue(ring)
		if err != nil {
			return err
		}
		if dryRun {
			fmt.Fprintf(stdout, "mesh keys %s --dry-run: would set secret %s on Worker %s with nodes [%s] (values not shown); keyring %s unchanged\n",
				action, meshIngestSecretName, scriptName, strings.Join(sortedRingNodes(ring), ", "), ringPath)
			return nil
		}
		if err := meshSecretPutter(scriptName, meshIngestSecretName, value); err != nil {
			return fmt.Errorf("set %s on %s: %w", meshIngestSecretName, scriptName, err)
		}
		fmt.Fprintf(stdout, "mesh keys %s: secret %s on Worker %s now has nodes [%s]\n",
			action, meshIngestSecretName, scriptName, strings.Join(sortedRingNodes(ring), ", "))
		return nil
	}
	switch sub {
	case "list":
		if len(ring) == 0 {
			fmt.Fprintf(stdout, "mesh keys: no ingest keys in %s\n", ringPath)
			return nil
		}
		fmt.Fprintf(stdout, "%-12s %-20s %s\n", "NODE", "CHANNELS", "CREATED")
		for _, n := range sortedRingNodes(ring) {
			e := ring[n]
			fmt.Fprintf(stdout, "%-12s %-20s %s\n", n, strings.Join(e.Channels, ","), orDash(e.CreatedAt))
		}
		return nil
	case "add":
		if !meshNodeNameRe.MatchString(node) {
			return errors.New("mesh keys add requires --node <name>")
		}
		if existing, ok := ring[node]; ok && !rotate {
			has := false
			for _, c := range existing.Channels {
				has = has || c == channel
			}
			if has {
				return fmt.Errorf("node %s already has an ingest key for %s (use --rotate to replace it)", node, channel)
			}
			existing.Channels = append(existing.Channels, channel)
			sort.Strings(existing.Channels)
			ring[node] = existing
		} else {
			key, err := newMeshIngestKey()
			if err != nil {
				return err
			}
			ring[node] = meshKeyringEntry{Key: key, Channels: []string{channel}, CreatedAt: time.Now().UTC().Format(time.RFC3339)}
		}
		if dryRun {
			return upload("add")
		}
		if err := saveMeshKeyring(ringPath, ring); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "mesh keys add: stored key for %s (channels %s) in %s (0600; not printed)\n", node, strings.Join(ring[node].Channels, ","), ringPath)
		return upload("add")
	case "revoke":
		if _, ok := ring[node]; !ok {
			return fmt.Errorf("no ingest key for node %q", node)
		}
		delete(ring, node)
		if dryRun {
			return upload("revoke")
		}
		if err := saveMeshKeyring(ringPath, ring); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "mesh keys revoke: removed %s from %s\n", node, ringPath)
		return upload("revoke")
	case "sync":
		return upload("sync")
	}
	return fmt.Errorf("unknown mesh keys subcommand %q", sub)
}

const (
	nodeMeshKeyPath    = "$HOME/.dialtone-earth/mesh-ingest.key"
	nodeMeshConfigPath = "$HOME/.dialtone-earth/mesh-publish.json"
	nodeMeshStatusPath = "$HOME/.dialtone-earth/mesh-publish-status.json"
)

func meshNodeConfigJSON(enabled bool, baseURL, channel, node, interval string) (string, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return "", err
	}
	cfg := MeshPublishConfig{
		Enabled:  enabled,
		URL:      baseURL,
		Channel:  channel,
		Node:     node,
		Interval: interval,
		KeyFile:  "", // filled by the node shell ($HOME expansion)
		Live:     !isLocalPublishURL(u),
	}
	raw, err := json.Marshal(cfg)
	return string(raw), err
}

// writeNodeConfigCommand writes mesh-publish.json on the node with key_file set to its $HOME path.
func writeNodeConfigCommand(cfgJSON string) string {
	enc := base64.StdEncoding.EncodeToString([]byte(cfgJSON))
	return `set -e; umask 077; mkdir -p "$HOME/.dialtone-earth"; C="$HOME/.dialtone-earth/mesh-publish.json"; ` +
		`printf '%s' '` + enc + `' | base64 -d | sed "s#\"key_file\":\"\"#\"key_file\":\"$HOME/.dialtone-earth/mesh-ingest.key\"#" > "$C.tmp"; ` +
		`chmod 600 "$C.tmp"; mv -f "$C.tmp" "$C"; echo config_written`
}

func runMeshPublishOn(ctx context.Context, rt *tunnelRuntime, ringPath, node, channel, baseURL, interval string, dryRun bool, stdout io.Writer) error {
	if d, err := time.ParseDuration(interval); err != nil || d < meshPublishMinInterval {
		return errors.New("--interval must be a duration >= 1s")
	}
	ring, err := loadMeshKeyring(ringPath)
	if err != nil {
		return err
	}
	entry, ok := ring[node]
	if !ok {
		return fmt.Errorf("no ingest key for %s in %s; run `dialtone-earth mesh keys add --node %s` first", node, ringPath, node)
	}
	allowed := false
	for _, c := range entry.Channels {
		allowed = allowed || c == channel || c == "*"
	}
	if !allowed {
		return fmt.Errorf("%s's ingest key does not cover channel %s; run `mesh keys add --node %s --channel %s`", node, channel, node, channel)
	}
	cfgJSON, err := meshNodeConfigJSON(true, baseURL, channel, node, interval)
	if err != nil {
		return err
	}
	if dryRun {
		fmt.Fprintf(stdout, "mesh publish on --dry-run (node %s):\n", node)
		fmt.Fprintf(stdout, "  1. send ingest key (encrypted to a one-time node key) -> %s (0600)\n", nodeMeshKeyPath)
		fmt.Fprintf(stdout, "  2. write %s: %s (key_file -> %s)\n", nodeMeshConfigPath, cfgJSON, nodeMeshKeyPath)
		fmt.Fprintf(stdout, "  3. the running 'cloud serve' picks it up within 5s and publishes to %s/api/channels/%s/mesh/ingest\n", baseURL, channel)
		return nil
	}
	if err := rt.pushSecretsToLinuxNode(ctx, node, map[string]string{nodeMeshKeyPath: entry.Key}); err != nil {
		return err
	}
	res, err := rt.exec(ctx, node, false, 60*time.Second, writeNodeConfigCommand(cfgJSON))
	if err != nil {
		return err
	}
	if res.ExitCode != 0 || !strings.Contains(res.Stdout, "config_written") {
		return fmt.Errorf("writing %s on %s failed: %s", nodeMeshConfigPath, node, redactTunnelText(res.Stderr))
	}
	fmt.Fprintf(stdout, "mesh publish on: %s publishes channel %s to %s every %s (check: dialtone-earth mesh publish status --node %s)\n", node, channel, baseURL, interval, node)
	return nil
}

func runMeshPublishOff(ctx context.Context, rt *tunnelRuntime, node string, purge, dryRun bool, stdout io.Writer) error {
	cmd := `set -e; C="$HOME/.dialtone-earth/mesh-publish.json"; if [ -f "$C" ]; then ` +
		`sed 's/"enabled":true/"enabled":false/' "$C" > "$C.tmp" && chmod 600 "$C.tmp" && mv -f "$C.tmp" "$C"; fi; echo publish_off`
	if purge {
		cmd = `set -e; rm -f "$HOME/.dialtone-earth/mesh-publish.json" "$HOME/.dialtone-earth/mesh-ingest.key"; echo publish_off`
	}
	if dryRun {
		action := "set enabled=false in " + nodeMeshConfigPath
		if purge {
			action = "delete " + nodeMeshConfigPath + " and " + nodeMeshKeyPath
		}
		fmt.Fprintf(stdout, "mesh publish off --dry-run (node %s): %s; cloud serve stops publishing within 5s\n", node, action)
		return nil
	}
	res, err := rt.exec(ctx, node, false, 60*time.Second, cmd)
	if err != nil {
		return err
	}
	if res.ExitCode != 0 || !strings.Contains(res.Stdout, "publish_off") {
		return fmt.Errorf("mesh publish off on %s failed: %s", node, redactTunnelText(res.Stderr))
	}
	fmt.Fprintf(stdout, "mesh publish off: %s stopped publishing (purge=%v)\n", node, purge)
	return nil
}

func runMeshPublishStatus(baseURL, channel, node, dialtoneBin string, asJSON bool, stdout, stderr io.Writer) error {
	tok, err := loadPlatformAuthToken("")
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodGet, baseURL+"/api/channels/"+url.PathEscape(channel)+"/mesh/snapshot-status", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusNotFound {
		fmt.Fprintf(stdout, "mesh publish status: %s does not serve snapshot-status yet (Worker without MeshChannelDO deployed)\n", baseURL)
	} else if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("snapshot-status HTTP %d: %s", resp.StatusCode, redactTunnelText(strings.TrimSpace(string(raw))))
	} else if asJSON {
		_, _ = stdout.Write(append(raw, '\n'))
	} else {
		var st struct {
			Configured bool `json:"configured"`
			Keys       int  `json:"ingest_keys_configured"`
			Snapshots  []struct {
				Key   string `json:"key"`
				Node  string `json:"node"`
				Gen   string `json:"generated_at"`
				AgeMs int64  `json:"age_ms"`
				Fresh bool   `json:"fresh"`
				Bytes int    `json:"bytes"`
			} `json:"snapshots"`
		}
		_ = json.Unmarshal(raw, &st)
		fmt.Fprintf(stdout, "mesh publish status: %s channel %s (DO configured=%v, ingest keys=%d)\n", baseURL, channel, st.Configured, st.Keys)
		if len(st.Snapshots) == 0 {
			fmt.Fprintln(stdout, "  no snapshots stored yet (reads use the tunnel)")
		}
		for _, s := range st.Snapshots {
			fresh := "stale"
			if s.Fresh {
				fresh = "fresh"
			}
			fmt.Fprintf(stdout, "  %-18s %-10s %-6s age=%-8s %d bytes\n", s.Key, s.Node, fresh, (time.Duration(s.AgeMs) * time.Millisecond).Round(time.Second), s.Bytes)
		}
	}
	if node != "" {
		rt := newTunnelRuntime(dialtoneBin, "", defaultMetalTunnelID, stdout, stderr)
		res, err := rt.exec(context.Background(), node, false, 30*time.Second,
			`F="$HOME/.dialtone-earth/mesh-publish-status.json"; if [ -f "$F" ]; then cat "$F"; else echo '{"enabled":false,"note":"no status file"}'; fi`)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "node %s publisher: %s\n", node, redactTunnelText(strings.TrimSpace(res.Stdout)))
	}
	return nil
}

func runMeshPublishPreview(meshOrigin, node, channel string, asJSON bool, stdout io.Writer) error {
	p := &MeshPublisher{DaemonURL: strings.TrimRight(meshOrigin, "/"), HTTPClient: &http.Client{Timeout: 10 * time.Second}}
	r := meshPublishResolved{Channel: channel, Node: node, ProbeEvery: 0, DetailsEvery: meshPublishDefaultDetail}
	snaps := p.CollectSnapshots(context.Background(), r)
	if len(snaps) == 0 {
		return fmt.Errorf("no snapshot data from %s (is the dialtone daemon running?)", meshOrigin)
	}
	batches, hashes, err := p.planBatches(snaps, true)
	if err != nil {
		return err
	}
	keys := make([]string, 0, len(hashes))
	for k := range hashes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	type row struct {
		Key   string `json:"key"`
		Bytes int    `json:"bytes"`
		Hash  string `json:"sha256"`
	}
	var rows []row
	for _, k := range keys {
		_, raw, _ := hashJSON(snaps[k])
		rows = append(rows, row{k, len(raw), hashes[k]})
	}
	if asJSON {
		out, _ := json.MarshalIndent(map[string]any{"channel": channel, "requests": len(batches), "snapshots": rows}, "", "  ")
		_, _ = stdout.Write(append(out, '\n'))
		return nil
	}
	fmt.Fprintf(stdout, "mesh publish preview (nothing sent; probe skipped): %d snapshots in %d request(s) from %s\n", len(rows), len(batches), meshOrigin)
	for _, r := range rows {
		fmt.Fprintf(stdout, "  %-22s %7d bytes  %s\n", r.Key, r.Bytes, r.Hash[:16])
	}
	return nil
}
