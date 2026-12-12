package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Mesh snapshot publisher (phase one of tunnel independence).
//
// `cloud serve --publish-mesh <interval>` (or a mesh-publish.json written by
// `dialtone-earth mesh publish on --node <n>`) reads the local dialtone daemon's read-only
// JSON endpoints and POSTs only changed snapshots to the Worker's
// /api/channels/<channel>/mesh/ingest, HMAC-signed with this node's ingest key.
// Unchanged snapshots are refreshed with tiny hash-only "unchanged" touches on a heartbeat
// so the Worker keeps serving them as fresh. Failures back off exponentially (max 5m).

const (
	meshSnapshotSchema       = "dialtone.mesh.snapshot.v1"
	meshSignaturePrefix      = "dialtone-mesh-ingest-v1"
	meshPublishMaxBody       = 900 * 1024
	meshPublishMaxItems      = 60
	meshPublishMaxSnapshot   = 500 * 1024
	meshPublishMaxBackoff    = 5 * time.Minute
	meshPublishMinInterval   = time.Second
	meshPublishConfigName    = "mesh-publish.json"
	meshPublishStatusName    = "mesh-publish-status.json"
	meshPublishDefaultHB     = 10 * time.Second
	meshPublishDefaultProbe  = 60 * time.Second
	meshPublishDefaultDetail = 15 * time.Second
	meshMinIngestKeyLen      = 32
)

var (
	meshChannelSlugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	meshNodeNameRe    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
)

// meshPublishEndpoints maps snapshot keys to daemon paths (probe/details are handled separately).
var meshPublishEndpoints = []struct{ Key, Path string }{
	{"state", "/api/mesh"},
	{"full-state", "/api/state"},
	{"plugins", "/api/plugins"},
	{"shell/sessions", "/api/shell/sessions"},
	{"processes", "/api/processes"},
	{"net", "/api/net"},
	{"links", "/api/links"},
}

// MeshPublishConfig is the on-disk (mesh-publish.json) and flag form of the publisher config.
// It never contains the key itself, only key_file.
type MeshPublishConfig struct {
	Enabled      bool   `json:"enabled"`
	URL          string `json:"url"`
	Channel      string `json:"channel"`
	Node         string `json:"node,omitempty"`
	Interval     string `json:"interval"`
	KeyFile      string `json:"key_file"`
	Live         bool   `json:"live"`
	Heartbeat    string `json:"heartbeat,omitempty"`
	ProbeEvery   string `json:"probe_every,omitempty"`
	DetailsEvery string `json:"details_every,omitempty"`
}

type meshPublishResolved struct {
	URL          string
	Channel      string
	Node         string
	Interval     time.Duration
	Key          string
	Heartbeat    time.Duration
	ProbeEvery   time.Duration
	DetailsEvery time.Duration
}

func parseDurDefault(s string, def time.Duration) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return def, nil
	}
	return time.ParseDuration(s)
}

func isLocalPublishURL(u *url.URL) bool {
	h := strings.ToLower(u.Hostname())
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

// resolveMeshPublishConfig validates a config and loads the key (never returned in errors).
func resolveMeshPublishConfig(c MeshPublishConfig, defaultNode string) (meshPublishResolved, error) {
	var r meshPublishResolved
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(c.URL), "/"))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return r, errors.New("publish-mesh url must be an absolute http(s) URL")
	}
	if u.Scheme == "http" && !isLocalPublishURL(u) {
		return r, errors.New("publish-mesh url must be https unless it is localhost")
	}
	if !isLocalPublishURL(u) && !c.Live {
		return r, errors.New("publishing mesh snapshots to a non-localhost URL requires --publish-mesh-live (or \"live\": true)")
	}
	r.URL = u.String()
	r.Channel = strings.TrimSpace(c.Channel)
	if r.Channel == "" {
		r.Channel = "metal"
	}
	if !meshChannelSlugRe.MatchString(r.Channel) {
		return r, fmt.Errorf("invalid channel %q", r.Channel)
	}
	r.Node = strings.TrimSpace(c.Node)
	if r.Node == "" {
		r.Node = strings.TrimSpace(defaultNode)
	}
	if !meshNodeNameRe.MatchString(r.Node) {
		return r, fmt.Errorf("invalid or unknown node name %q (set --publish-mesh-node)", r.Node)
	}
	if r.Interval, err = parseDurDefault(c.Interval, 5*time.Second); err != nil || r.Interval < meshPublishMinInterval {
		return r, errors.New("publish-mesh interval must be a duration >= 1s")
	}
	if r.Heartbeat, err = parseDurDefault(c.Heartbeat, meshPublishDefaultHB); err != nil || r.Heartbeat <= 0 {
		return r, errors.New("invalid heartbeat")
	}
	if r.ProbeEvery, err = parseDurDefault(c.ProbeEvery, meshPublishDefaultProbe); err != nil || r.ProbeEvery < 0 {
		return r, errors.New("invalid probe_every")
	}
	if r.DetailsEvery, err = parseDurDefault(c.DetailsEvery, meshPublishDefaultDetail); err != nil || r.DetailsEvery < 0 {
		return r, errors.New("invalid details_every")
	}
	key, err := loadMeshIngestKey(c.KeyFile)
	if err != nil {
		return r, err
	}
	r.Key = key
	return r, nil
}

func loadMeshIngestKey(path string) (string, error) {
	p := strings.TrimSpace(path)
	if p == "" {
		if env := strings.TrimSpace(os.Getenv("MESH_INGEST_KEY")); env != "" {
			if len(env) < meshMinIngestKeyLen {
				return "", errors.New("MESH_INGEST_KEY is too short")
			}
			return env, nil
		}
		return "", errors.New("mesh ingest key required (--publish-mesh-key-file or MESH_INGEST_KEY)")
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return "", fmt.Errorf("read mesh ingest key file %s: %w", p, err)
	}
	k := strings.TrimSpace(string(raw))
	if len(k) < meshMinIngestKeyLen {
		return "", fmt.Errorf("mesh ingest key in %s is too short", p)
	}
	return k, nil
}

// meshCanonical is the signed string; must match registry/worker/mesh-snapshots.ts.
func meshCanonical(channel, node, ts, nonce, bodySHA string) string {
	return strings.Join([]string{meshSignaturePrefix, channel, node, ts, nonce, bodySHA}, "\n")
}

func signMeshIngest(key, channel, node, ts, nonce string, body []byte) string {
	bodySum := sha256.Sum256(body)
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(meshCanonical(channel, node, ts, nonce, hex.EncodeToString(bodySum[:]))))
	return "v1=" + hex.EncodeToString(mac.Sum(nil))
}

// deepRedactMesh redacts secrets from every string in a decoded JSON value.
func deepRedactMesh(v any) any {
	switch t := v.(type) {
	case string:
		out, _ := RedactDiagText(t)
		return out
	case []any:
		for i := range t {
			t[i] = deepRedactMesh(t[i])
		}
		return t
	case map[string]any:
		for k, val := range t {
			t[k] = deepRedactMesh(val)
		}
		return t
	default:
		return v
	}
}

type meshPublishStatus struct {
	Enabled        bool     `json:"enabled"`
	URL            string   `json:"url,omitempty"`
	Channel        string   `json:"channel,omitempty"`
	Node           string   `json:"node,omitempty"`
	Interval       string   `json:"interval,omitempty"`
	LastAttemptAt  string   `json:"last_attempt_at,omitempty"`
	LastOKAt       string   `json:"last_ok_at,omitempty"`
	LastError      string   `json:"last_error,omitempty"`
	LastSentKeys   []string `json:"last_sent_keys,omitempty"`
	LastTouched    int      `json:"last_touched"`
	Requests       int64    `json:"requests"`
	Failures       int64    `json:"failures"`
	ConsecutiveErr int      `json:"consecutive_errors"`
	Backoff        string   `json:"backoff,omitempty"`
	UpdatedAt      string   `json:"updated_at"`
}

// MeshPublisher pushes snapshots from the local daemon to the Worker.
type MeshPublisher struct {
	// Static config from flags; ConfigPath (if the file exists) overrides it on every tick.
	FlagConfig  MeshPublishConfig
	ConfigPath  string
	DefaultNode string
	DaemonURL   string
	DataDir     string
	HTTPClient  *http.Client
	TestsFunc   func() any
	Now         func() time.Time
	Log         io.Writer

	mu          sync.Mutex
	acked       map[string]string // key -> hash the Worker has
	lastSend    time.Time
	lastProbe   time.Time
	lastDetails time.Time
	cached      map[string]any // last fetched probe/details payloads
	backoff     time.Duration
	status      meshPublishStatus
}

func (p *MeshPublisher) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

func (p *MeshPublisher) logf(format string, args ...any) {
	if p.Log != nil {
		fmt.Fprintf(p.Log, "[mesh-publish] "+format+"\n", args...)
	}
}

// currentConfig returns the effective config (file wins when present).
func (p *MeshPublisher) currentConfig() (MeshPublishConfig, error) {
	if strings.TrimSpace(p.ConfigPath) != "" {
		raw, err := os.ReadFile(p.ConfigPath)
		if err == nil {
			var c MeshPublishConfig
			if jerr := json.Unmarshal(raw, &c); jerr != nil {
				return MeshPublishConfig{}, fmt.Errorf("parse %s: %w", p.ConfigPath, jerr)
			}
			return c, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return MeshPublishConfig{}, err
		}
	}
	return p.FlagConfig, nil
}

func (p *MeshPublisher) client() *http.Client {
	if p.HTTPClient != nil {
		return p.HTTPClient
	}
	return &http.Client{Timeout: 15 * time.Second}
}

func (p *MeshPublisher) fetchDaemonJSON(ctx context.Context, path string) (any, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(p.DaemonURL, "/")+path, nil)
	if err != nil {
		return nil, false
	}
	req.Header.Set("Accept", "application/json")
	resp, err := p.client().Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, false
	}
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return nil, false
	}
	switch v.(type) {
	case map[string]any, []any:
		return v, true
	}
	return nil, false
}

// CollectSnapshots reads the daemon and returns key -> JSON value (already redacted/sanitized).
func (p *MeshPublisher) CollectSnapshots(ctx context.Context, r meshPublishResolved) map[string]any {
	out := map[string]any{}
	for _, ep := range meshPublishEndpoints {
		v, ok := p.fetchDaemonJSON(ctx, ep.Path)
		if !ok {
			continue
		}
		switch ep.Key {
		case "full-state":
			if m, isMap := v.(map[string]any); isMap {
				v = deepRedactMesh(sanitizeMeshStatePayload(m))
			}
		case "shell/sessions":
			v = deepRedactMesh(v)
		}
		out[ep.Key] = v
	}
	now := p.now()
	p.mu.Lock()
	if p.cached == nil {
		p.cached = map[string]any{}
	}
	needProbe := r.ProbeEvery > 0 && (p.lastProbe.IsZero() || now.Sub(p.lastProbe) >= r.ProbeEvery)
	needDetails := r.DetailsEvery > 0 && (p.lastDetails.IsZero() || now.Sub(p.lastDetails) >= r.DetailsEvery)
	p.mu.Unlock()
	if needProbe {
		// GET /api/probe runs a live probe on the daemon, so it is rate-limited here and the
		// Worker never triggers it from page views when the snapshot is fresh.
		if v, ok := p.fetchDaemonJSON(ctx, "/api/probe"); ok {
			p.mu.Lock()
			p.cached["probe"] = v
			p.lastProbe = now
			p.mu.Unlock()
		}
	}
	if needDetails {
		for _, nodeID := range meshNodeIDs(out["state"]) {
			if v, ok := p.fetchDaemonJSON(ctx, "/api/details?node_id="+url.QueryEscape(nodeID)); ok {
				p.mu.Lock()
				p.cached["details/"+nodeID] = v
				p.mu.Unlock()
			}
		}
		p.mu.Lock()
		p.lastDetails = now
		p.mu.Unlock()
	}
	p.mu.Lock()
	for k, v := range p.cached {
		out[k] = v
	}
	p.mu.Unlock()
	if p.TestsFunc != nil {
		if t := p.TestsFunc(); t != nil {
			raw, err := json.Marshal(t)
			var v any
			if err == nil && json.Unmarshal(raw, &v) == nil {
				out["tests"] = v
			}
		}
	}
	return out
}

// meshNodeIDs extracts node ids from a /api/mesh payload ({nodes:[{node|id|name}]}), max 32.
func meshNodeIDs(state any) []string {
	m, ok := state.(map[string]any)
	if !ok {
		return nil
	}
	arr, _ := m["nodes"].([]any)
	seen := map[string]bool{}
	var ids []string
	for _, item := range arr {
		n, ok := item.(map[string]any)
		if !ok {
			continue
		}
		for _, f := range []string{"node_id", "node", "id", "name"} {
			if s, ok := n[f].(string); ok && cloudSafeNodeIDRe.MatchString(s) {
				if !seen[s] {
					seen[s] = true
					ids = append(ids, s)
				}
				break
			}
		}
		if len(ids) >= 32 {
			break
		}
	}
	sort.Strings(ids)
	return ids
}

func hashJSON(v any) (string, []byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", nil, err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), raw, nil
}

type meshIngestBatch struct {
	Snapshots map[string]json.RawMessage `json:"snapshots"`
	Hashes    map[string]string          `json:"hashes"`
	Unchanged map[string]string          `json:"unchanged"`
	size      int
}

// planBatches splits changed bodies + unchanged touches into size/item-capped requests.
func (p *MeshPublisher) planBatches(snaps map[string]any, heartbeatDue bool) ([]*meshIngestBatch, map[string]string, error) {
	p.mu.Lock()
	acked := map[string]string{}
	for k, v := range p.acked {
		acked[k] = v
	}
	p.mu.Unlock()

	keys := make([]string, 0, len(snaps))
	for k := range snaps {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	hashes := map[string]string{}
	var batches []*meshIngestBatch
	cur := &meshIngestBatch{Snapshots: map[string]json.RawMessage{}, Hashes: map[string]string{}, Unchanged: map[string]string{}}
	flush := func() {
		if len(cur.Snapshots)+len(cur.Unchanged) > 0 {
			batches = append(batches, cur)
		}
		cur = &meshIngestBatch{Snapshots: map[string]json.RawMessage{}, Hashes: map[string]string{}, Unchanged: map[string]string{}}
	}
	for _, k := range keys {
		h, raw, err := hashJSON(snaps[k])
		if err != nil {
			continue
		}
		if len(raw) > meshPublishMaxSnapshot {
			p.logf("skipping %s: %d bytes exceeds per-snapshot cap", k, len(raw))
			continue
		}
		hashes[k] = h
		if acked[k] == h {
			if heartbeatDue {
				if len(cur.Snapshots)+len(cur.Unchanged)+1 > meshPublishMaxItems {
					flush()
				}
				cur.Unchanged[k] = h
				cur.size += len(k) + 70
			}
			continue
		}
		if cur.size+len(raw)+200 > meshPublishMaxBody || len(cur.Snapshots)+len(cur.Unchanged)+1 > meshPublishMaxItems {
			flush()
		}
		cur.Snapshots[k] = raw
		cur.Hashes[k] = h
		cur.size += len(raw) + len(k) + 70
	}
	flush()
	return batches, hashes, nil
}

func randomNonceHex() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

type meshIngestResult struct {
	OK          bool     `json:"ok"`
	Stored      int      `json:"stored"`
	Touched     int      `json:"touched"`
	TouchMissed []string `json:"touch_missed"`
	Error       string   `json:"error"`
}

func (p *MeshPublisher) postBatch(ctx context.Context, r meshPublishResolved, b *meshIngestBatch) (meshIngestResult, error) {
	var res meshIngestResult
	doc := map[string]any{
		"schema":       meshSnapshotSchema,
		"node":         r.Node,
		"generated_at": p.now().UnixMilli(),
		"snapshots":    b.Snapshots,
		"hashes":       b.Hashes,
		"unchanged":    b.Unchanged,
	}
	body, err := json.Marshal(doc)
	if err != nil {
		return res, err
	}
	nonce, err := randomNonceHex()
	if err != nil {
		return res, err
	}
	ts := strconv.FormatInt(p.now().Unix(), 10)
	endpoint := r.URL + "/api/channels/" + url.PathEscape(r.Channel) + "/mesh/ingest"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return res, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Dialtone-Node", r.Node)
	req.Header.Set("X-Dialtone-Timestamp", ts)
	req.Header.Set("X-Dialtone-Nonce", nonce)
	req.Header.Set("X-Dialtone-Signature", signMeshIngest(r.Key, r.Channel, r.Node, ts, nonce, body))
	resp, err := p.client().Do(req)
	if err != nil {
		return res, fmt.Errorf("POST ingest: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	_ = json.Unmarshal(raw, &res)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := res.Error
		if msg == "" {
			msg = strings.TrimSpace(string(raw))
			if len(msg) > 200 {
				msg = msg[:200]
			}
		}
		return res, fmt.Errorf("ingest HTTP %d: %s", resp.StatusCode, msg)
	}
	return res, nil
}

// Tick collects and publishes once. Returns the number of requests sent.
func (p *MeshPublisher) Tick(ctx context.Context, r meshPublishResolved) (int, error) {
	snaps := p.CollectSnapshots(ctx, r)
	if len(snaps) == 0 {
		return 0, errors.New("local dialtone daemon returned no snapshot data")
	}
	p.mu.Lock()
	heartbeatDue := p.lastSend.IsZero() || p.now().Sub(p.lastSend) >= r.Heartbeat
	p.mu.Unlock()
	batches, hashes, err := p.planBatches(snaps, heartbeatDue)
	if err != nil {
		return 0, err
	}
	sent := 0
	var sentKeys []string
	touched := 0
	for _, b := range batches {
		res, err := p.postBatch(ctx, r, b)
		sent++
		if err != nil {
			return sent, err
		}
		p.mu.Lock()
		if p.acked == nil {
			p.acked = map[string]string{}
		}
		for k := range b.Snapshots {
			p.acked[k] = hashes[k]
			sentKeys = append(sentKeys, k)
		}
		for _, k := range res.TouchMissed {
			delete(p.acked, k) // Worker lost it (e.g. other node newer or DO reset): resend body next tick
		}
		p.lastSend = p.now()
		p.mu.Unlock()
		touched += res.Touched
	}
	sort.Strings(sentKeys)
	p.mu.Lock()
	p.status.LastSentKeys = sentKeys
	p.status.LastTouched = touched
	p.mu.Unlock()
	return sent, nil
}

func (p *MeshPublisher) nextBackoff(interval time.Duration) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.backoff < interval {
		p.backoff = interval
	}
	p.backoff *= 2
	if p.backoff > meshPublishMaxBackoff {
		p.backoff = meshPublishMaxBackoff
	}
	// ±20% jitter
	j, _ := rand.Int(rand.Reader, big.NewInt(400))
	return time.Duration(float64(p.backoff) * (0.8 + float64(j.Int64())/1000))
}

func (p *MeshPublisher) writeStatus() {
	if strings.TrimSpace(p.DataDir) == "" {
		return
	}
	p.mu.Lock()
	p.status.UpdatedAt = p.now().UTC().Format(time.RFC3339)
	raw, _ := json.MarshalIndent(p.status, "", "  ")
	p.mu.Unlock()
	path := filepath.Join(p.DataDir, meshPublishStatusName)
	tmp := path + ".tmp"
	if os.WriteFile(tmp, raw, 0o600) == nil {
		_ = os.Rename(tmp, path)
	}
}

// Run loops until ctx is done. Disabled config is polled every 5s so `mesh publish on|off`
// takes effect without restarting cloud serve.
func (p *MeshPublisher) Run(ctx context.Context) {
	sleep := func(d time.Duration) bool {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
			return true
		}
	}
	lastState := ""
	for {
		cfg, err := p.currentConfig()
		if err != nil || !cfg.Enabled {
			state := "disabled"
			if err != nil {
				state = "config error: " + err.Error()
			}
			if state != lastState {
				p.logf("%s", state)
				lastState = state
				p.mu.Lock()
				p.status = meshPublishStatus{Enabled: false, LastError: map[bool]string{true: state, false: ""}[err != nil]}
				p.acked = nil
				p.mu.Unlock()
				p.writeStatus()
			}
			if !sleep(5 * time.Second) {
				return
			}
			continue
		}
		r, err := resolveMeshPublishConfig(cfg, p.DefaultNode)
		if err != nil {
			if s := "invalid config: " + err.Error(); s != lastState {
				p.logf("%s", s)
				lastState = s
			}
			p.mu.Lock()
			p.status = meshPublishStatus{Enabled: true, LastError: err.Error()}
			p.mu.Unlock()
			p.writeStatus()
			if !sleep(15 * time.Second) {
				return
			}
			continue
		}
		if s := fmt.Sprintf("publishing %s/%s as %s every %s", r.URL, r.Channel, r.Node, r.Interval); s != lastState {
			p.logf("%s", s)
			lastState = s
		}
		p.mu.Lock()
		p.status.Enabled, p.status.URL, p.status.Channel, p.status.Node, p.status.Interval = true, r.URL, r.Channel, r.Node, r.Interval.String()
		p.status.LastAttemptAt = p.now().UTC().Format(time.RFC3339)
		p.mu.Unlock()

		tickCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		n, err := p.Tick(tickCtx, r)
		cancel()
		wait := r.Interval
		p.mu.Lock()
		p.status.Requests += int64(n)
		if err != nil {
			p.status.Failures++
			p.status.ConsecutiveErr++
			p.status.LastError = redactTunnelText(err.Error())
			p.mu.Unlock()
			wait = p.nextBackoff(r.Interval)
			p.mu.Lock()
			p.status.Backoff = wait.Round(time.Second).String()
		} else {
			p.status.ConsecutiveErr = 0
			p.status.LastError = ""
			p.status.Backoff = ""
			p.status.LastOKAt = p.now().UTC().Format(time.RFC3339)
			p.backoff = 0
		}
		p.mu.Unlock()
		if err != nil {
			p.logf("error (retry in %s): %s", wait.Round(time.Second), redactTunnelText(err.Error()))
		}
		p.writeStatus()
		if !sleep(wait) {
			return
		}
	}
}
