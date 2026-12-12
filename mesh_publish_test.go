package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const testMeshKey = "test-mesh-ingest-key-0123456789abcdef0123"

// Shared vector with registry/tests/mesh-snapshots.test.mjs (Worker hmacSha256Hex).
func TestMeshIngestSignatureMatchesWorkerVector(t *testing.T) {
	got := signMeshIngest(strings.Repeat("k", 40), "metal", "vm-us", "1795800000", "00112233445566778899aabbccddeeff", []byte(`{"a":1}`))
	want := "v1=848f274872406cdc0faf46a45ca9380afebe07fbc742bd6b359491450c7f9083"
	if got != want {
		t.Fatalf("signature mismatch: got %s want %s", got, want)
	}
}

type fakeIngest struct {
	mu       sync.Mutex
	requests []map[string]any
	fail     int // number of next requests to fail with 503
	missed   []string
	sigOK    bool
}

func (f *fakeIngest) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.fail > 0 {
			f.fail--
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"down"}`))
			return
		}
		if r.URL.Path != "/api/channels/metal/mesh/ingest" || r.Method != http.MethodPost {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		node, ts, nonce := r.Header.Get("X-Dialtone-Node"), r.Header.Get("X-Dialtone-Timestamp"), r.Header.Get("X-Dialtone-Nonce")
		sum := sha256.Sum256(body)
		mac := hmac.New(sha256.New, []byte(testMeshKey))
		mac.Write([]byte(meshCanonical("metal", node, ts, nonce, hex.EncodeToString(sum[:]))))
		f.sigOK = r.Header.Get("X-Dialtone-Signature") == "v1="+hex.EncodeToString(mac.Sum(nil))
		if !f.sigOK || len(nonce) != 32 {
			t.Errorf("bad signature or nonce")
		}
		var doc map[string]any
		_ = json.Unmarshal(body, &doc)
		f.requests = append(f.requests, doc)
		touched := 0
		if u, ok := doc["unchanged"].(map[string]any); ok {
			touched = len(u)
		}
		resp, _ := json.Marshal(map[string]any{"ok": true, "touched": touched, "touch_missed": f.missed})
		f.missed = nil
		_, _ = w.Write(resp)
	}
}

func newFakeDaemon(t *testing.T, probeCalls *int, state *string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/mesh":
			_, _ = w.Write([]byte(*state))
		case "/api/state":
			_, _ = w.Write([]byte(`{"node":"vm-us","events":[],"secret_field":"x","processes":[]}`))
		case "/api/shell/sessions":
			_, _ = w.Write([]byte(`{"sessions":[{"last_command":"curl -H 'Authorization: Bearer abcdefghijklmnop1234' x","last_output":"API_TOKEN=supersecretvalue123"}]}`))
		case "/api/plugins":
			_, _ = w.Write([]byte(`{"plugins":[{"name":"shell"}]}`))
		case "/api/probe":
			*probeCalls++
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/details":
			_, _ = w.Write([]byte(`{"node_id":"` + r.URL.Query().Get("node_id") + `"}`))
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestMeshPublisherSendsOnlyChangesTouchesHeartbeatAndRedacts(t *testing.T) {
	probeCalls := 0
	state := `{"nodes":[{"node":"vm-us"},{"node":"vm-eu"}]}`
	daemon := newFakeDaemon(t, &probeCalls, &state)
	defer daemon.Close()
	ing := &fakeIngest{}
	srv := httptest.NewServer(ing.handler(t))
	defer srv.Close()

	now := time.Unix(1_795_800_000, 0)
	p := &MeshPublisher{DaemonURL: daemon.URL, HTTPClient: srv.Client(), Now: func() time.Time { return now }}
	r := meshPublishResolved{URL: srv.URL, Channel: "metal", Node: "vm-us", Interval: 5 * time.Second, Key: testMeshKey,
		Heartbeat: 10 * time.Second, ProbeEvery: 60 * time.Second, DetailsEvery: 15 * time.Second}

	// tick 1: everything is new
	if n, err := p.Tick(context.Background(), r); err != nil || n != 1 {
		t.Fatalf("tick1 n=%d err=%v", n, err)
	}
	first := ing.requests[0]
	snaps := first["snapshots"].(map[string]any)
	for _, k := range []string{"state", "full-state", "shell/sessions", "plugins", "probe", "details/vm-us", "details/vm-eu"} {
		if _, ok := snaps[k]; !ok {
			t.Fatalf("tick1 missing %s: %v", k, keysOf(snaps))
		}
	}
	if _, ok := snaps["net"]; ok {
		t.Fatal("404 endpoints must be skipped")
	}
	raw, _ := json.Marshal(snaps["shell/sessions"])
	if bytes.Contains(raw, []byte("abcdefghijklmnop1234")) || bytes.Contains(raw, []byte("supersecretvalue123")) {
		t.Fatalf("shell sessions not redacted: %s", raw)
	}
	fs, _ := json.Marshal(snaps["full-state"])
	if bytes.Contains(fs, []byte("secret_field")) {
		t.Fatalf("full-state not sanitized: %s", fs)
	}
	if hashes := first["hashes"].(map[string]any); len(hashes) != len(snaps) {
		t.Fatalf("every snapshot needs a hash")
	}

	// tick 2 (+5s): nothing changed, heartbeat not due -> no request
	now = now.Add(5 * time.Second)
	if n, err := p.Tick(context.Background(), r); err != nil || n != 0 {
		t.Fatalf("tick2 should send nothing, n=%d err=%v", n, err)
	}
	// tick 3 (+10s): heartbeat due -> touches only
	now = now.Add(5 * time.Second)
	if n, err := p.Tick(context.Background(), r); err != nil || n != 1 {
		t.Fatalf("tick3 n=%d err=%v", n, err)
	}
	third := ing.requests[1]
	if len(third["snapshots"].(map[string]any)) != 0 || len(third["unchanged"].(map[string]any)) == 0 {
		t.Fatalf("heartbeat should be touches only: %v", third)
	}
	// tick 4: state changes -> only state body is sent
	state = `{"nodes":[{"node":"vm-us"},{"node":"vm-eu"},{"node":"vm-asia"}]}`
	now = now.Add(5 * time.Second)
	if _, err := p.Tick(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	fourth := ing.requests[2]["snapshots"].(map[string]any)
	// state changed; details for the new node vm-asia are new too (details refresh is due at +15s)
	if _, ok := fourth["state"]; !ok || len(fourth) != 2 || fourth["details/vm-asia"] == nil {
		t.Fatalf("only changed snapshots should be resent: %v", keysOf(fourth))
	}
	if probeCalls != 1 {
		t.Fatalf("probe must be rate limited to once per 60s, got %d calls", probeCalls)
	}

	// Worker reports touch_missed -> body resent next time
	ing.missed = []string{"plugins"}
	now = now.Add(10 * time.Second)
	if _, err := p.Tick(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	now = now.Add(5 * time.Second)
	if _, err := p.Tick(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	last := ing.requests[len(ing.requests)-1]["snapshots"].(map[string]any)
	if _, ok := last["plugins"]; !ok {
		t.Fatalf("touch_missed key must be resent: %v", keysOf(last))
	}
}

func keysOf(m map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestMeshPublisherBackoffAndRetryKeepsDirtyState(t *testing.T) {
	probeCalls := 0
	state := `{"nodes":[]}`
	daemon := newFakeDaemon(t, &probeCalls, &state)
	defer daemon.Close()
	ing := &fakeIngest{fail: 2}
	srv := httptest.NewServer(ing.handler(t))
	defer srv.Close()
	p := &MeshPublisher{DaemonURL: daemon.URL, HTTPClient: srv.Client()}
	r := meshPublishResolved{URL: srv.URL, Channel: "metal", Node: "vm-us", Interval: 2 * time.Second, Key: testMeshKey, Heartbeat: 10 * time.Second}
	if _, err := p.Tick(context.Background(), r); err == nil {
		t.Fatal("expected failure")
	}
	b1 := p.nextBackoff(r.Interval)
	if _, err := p.Tick(context.Background(), r); err == nil {
		t.Fatal("expected failure")
	}
	b2 := p.nextBackoff(r.Interval)
	if b1 < 3*time.Second || b2 <= b1 {
		t.Fatalf("backoff should grow: %s then %s", b1, b2)
	}
	for i := 0; i < 20; i++ {
		p.nextBackoff(r.Interval)
	}
	if b := p.nextBackoff(r.Interval); b > meshPublishMaxBackoff*12/10 {
		t.Fatalf("backoff must cap near 5m, got %s", b)
	}
	if _, err := p.Tick(context.Background(), r); err != nil {
		t.Fatalf("recovery tick: %v", err)
	}
	if len(ing.requests) != 1 || len(ing.requests[0]["snapshots"].(map[string]any)) == 0 {
		t.Fatal("after failures the full snapshot set must still be sent")
	}
}

func TestMeshPublisherSplitsLargeBatches(t *testing.T) {
	p := &MeshPublisher{}
	snaps := map[string]any{}
	big := strings.Repeat("a", 400*1024)
	for _, k := range []string{"state", "full-state", "processes", "plugins"} {
		snaps[k] = map[string]any{"blob": big}
	}
	snaps["links"] = map[string]any{"blob": strings.Repeat("b", 600*1024)} // over per-snapshot cap: skipped
	batches, hashes, err := p.planBatches(snaps, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := hashes["links"]; ok {
		t.Fatal("oversized snapshot must be skipped")
	}
	if len(batches) < 2 {
		t.Fatalf("expected split into >=2 requests, got %d", len(batches))
	}
	for _, b := range batches {
		total := 0
		for _, raw := range b.Snapshots {
			total += len(raw)
		}
		if total > meshPublishMaxBody {
			t.Fatalf("batch too large: %d", total)
		}
	}
}

func TestResolveMeshPublishConfigValidation(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "k")
	_ = os.WriteFile(keyFile, []byte(testMeshKey+"\n"), 0o600)
	short := filepath.Join(dir, "short")
	_ = os.WriteFile(short, []byte("tooshort"), 0o600)

	if _, err := resolveMeshPublishConfig(MeshPublishConfig{URL: "https://dialtone.earth", KeyFile: keyFile, Interval: "5s"}, "vm-us"); err == nil || !strings.Contains(err.Error(), "publish-mesh-live") {
		t.Fatalf("non-localhost URL must require live: %v", err)
	}
	if _, err := resolveMeshPublishConfig(MeshPublishConfig{URL: "http://dialtone.earth", KeyFile: keyFile, Live: true}, "vm-us"); err == nil {
		t.Fatal("plain http to a remote host must be rejected")
	}
	if _, err := resolveMeshPublishConfig(MeshPublishConfig{URL: "http://127.0.0.1:8787", KeyFile: short}, "vm-us"); err == nil || strings.Contains(err.Error(), "tooshort") {
		t.Fatalf("short key must be rejected without echoing it: %v", err)
	}
	if _, err := resolveMeshPublishConfig(MeshPublishConfig{URL: "http://127.0.0.1:8787", KeyFile: keyFile, Interval: "100ms"}, "vm-us"); err == nil {
		t.Fatal("interval < 1s must be rejected")
	}
	r, err := resolveMeshPublishConfig(MeshPublishConfig{URL: "https://test.dialtone.earth/", KeyFile: keyFile, Live: true}, "vm-eu")
	if err != nil || r.Channel != "metal" || r.Node != "vm-eu" || r.Interval != 5*time.Second || r.URL != "https://test.dialtone.earth" {
		t.Fatalf("defaults: %+v %v", r, err)
	}
}

func TestMeshPublisherRunHonorsConfigFileOnOff(t *testing.T) {
	probeCalls := 0
	state := `{"nodes":[]}`
	daemon := newFakeDaemon(t, &probeCalls, &state)
	defer daemon.Close()
	ing := &fakeIngest{}
	srv := httptest.NewServer(ing.handler(t))
	defer srv.Close()
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "mesh-ingest.key")
	_ = os.WriteFile(keyFile, []byte(testMeshKey), 0o600)
	cfgPath := filepath.Join(dir, meshPublishConfigName)
	cfg, _ := json.Marshal(MeshPublishConfig{Enabled: true, URL: srv.URL, Channel: "metal", Node: "vm-us", Interval: "1s", KeyFile: keyFile})
	_ = os.WriteFile(cfgPath, cfg, 0o600)

	p := &MeshPublisher{ConfigPath: cfgPath, DaemonURL: daemon.URL, DataDir: dir, HTTPClient: srv.Client()}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	p.Run(ctx)
	ing.mu.Lock()
	n := len(ing.requests)
	ing.mu.Unlock()
	if n == 0 {
		t.Fatal("enabled config file should publish")
	}
	raw, err := os.ReadFile(filepath.Join(dir, meshPublishStatusName))
	if err != nil || bytes.Contains(raw, []byte(testMeshKey)) || !bytes.Contains(raw, []byte(`"last_ok_at"`)) {
		t.Fatalf("status file missing/leaks key: %s %v", raw, err)
	}
	// off
	cfgOff, _ := json.Marshal(MeshPublishConfig{Enabled: false, URL: srv.URL, KeyFile: keyFile})
	_ = os.WriteFile(cfgPath, cfgOff, 0o600)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel2()
	p.Run(ctx2)
	ing.mu.Lock()
	defer ing.mu.Unlock()
	if len(ing.requests) != n {
		t.Fatal("disabled config must not publish")
	}
}

func TestMeshKeysAddRevokeNeverPrintKeys(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	var puts []string
	orig := meshSecretPutter
	meshSecretPutter = func(script, name, value string) error {
		puts = append(puts, script+"|"+name+"|"+value)
		return nil
	}
	defer func() { meshSecretPutter = orig }()

	var out bytes.Buffer
	if err := runMesh([]string{"keys", "add", "--node", "vm-us", "--target", "test", "--dry-run"}, &out, &out); err != nil {
		t.Fatal(err)
	}
	if len(puts) != 0 {
		t.Fatal("dry-run must not set the secret")
	}
	ring, _ := meshKeyringPath("test")
	if _, err := os.Stat(ring); err == nil {
		t.Fatal("dry-run must not write the keyring")
	}
	if err := runMesh([]string{"keys", "add", "--node", "vm-us", "--target", "test"}, &out, &out); err != nil {
		t.Fatal(err)
	}
	if err := runMesh([]string{"keys", "add", "--node", "vm-eu", "--target", "test"}, &out, &out); err != nil {
		t.Fatal(err)
	}
	if len(puts) != 2 || !strings.HasPrefix(puts[1], "dialtone-earth-test|MESH_INGEST_KEYS|") {
		t.Fatalf("expected two secret puts on the test Worker: %d", len(puts))
	}
	var secret map[string]struct {
		Key      string   `json:"key"`
		Channels []string `json:"channels"`
	}
	if err := json.Unmarshal([]byte(strings.SplitN(puts[1], "|", 3)[2]), &secret); err != nil {
		t.Fatal(err)
	}
	if len(secret) != 2 || len(secret["vm-us"].Key) < 32 || secret["vm-us"].Channels[0] != "metal" {
		t.Fatalf("secret shape: %+v", secret)
	}
	for _, e := range secret {
		if strings.Contains(out.String(), e.Key) {
			t.Fatal("a key value was printed")
		}
	}
	st, _ := os.Stat(ring)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("keyring perms %v", st.Mode().Perm())
	}
	if err := runMesh([]string{"keys", "add", "--node", "vm-us", "--target", "test"}, &out, &out); err == nil {
		t.Fatal("re-adding without --rotate must fail")
	}
	if err := runMesh([]string{"keys", "revoke", "--node", "vm-us", "--target", "test"}, &out, &out); err != nil {
		t.Fatal(err)
	}
	secret = nil
	_ = json.Unmarshal([]byte(strings.SplitN(puts[len(puts)-1], "|", 3)[2]), &secret)
	if _, ok := secret["vm-us"]; ok || len(secret) != 1 {
		t.Fatalf("revoke must remove vm-us: %v", len(secret))
	}
	out.Reset()
	if err := runMesh([]string{"keys", "list", "--target", "test"}, &out, &out); err != nil || !strings.Contains(out.String(), "vm-eu") {
		t.Fatalf("list: %v %s", err, out.String())
	}
}

func TestMeshPublishOnDryRunAndWindowsRefusal(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	orig := meshSecretPutter
	meshSecretPutter = func(string, string, string) error { return nil }
	defer func() { meshSecretPutter = orig }()
	var out bytes.Buffer
	if err := runMesh([]string{"publish", "on", "--node", "vm-us", "--target", "test", "--dry-run"}, &out, &out); err == nil || !strings.Contains(err.Error(), "keys add") {
		t.Fatalf("publish on without a key must point at keys add: %v", err)
	}
	_ = runMesh([]string{"keys", "add", "--node", "vm-us", "--target", "test"}, &out, &out)
	out.Reset()
	if err := runMesh([]string{"publish", "on", "--node", "vm-us", "--target", "test", "--dry-run"}, &out, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "https://test.dialtone.earth/api/channels/metal/mesh/ingest") || !strings.Contains(out.String(), `"live":true`) {
		t.Fatalf("dry-run plan: %s", out.String())
	}
	if err := runMesh([]string{"publish", "on", "--node", "legion", "--dry-run"}, &out, &out); err == nil {
		t.Fatal("Windows nodes are refused in phase one")
	}
	cmd := writeNodeConfigCommand(`{"enabled":true,"key_file":""}`)
	if strings.Contains(cmd, testMeshKey) || !strings.Contains(cmd, "mesh-ingest.key") {
		t.Fatal("config command must not carry the key")
	}
}
