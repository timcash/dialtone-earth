package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"image"
	"image/color"
	"image/jpeg"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const cloudUsage = `usage: dialtone-earth cloud <subcommand> [flags]

Run the lightweight pure-Go cloud origin and diagnostic test runner for Google Cloud VMs
(vm-us, vm-eu, vm-asia) with zero Node.js, Vite, or workstation dependencies.

Subcommands:
  serve       Run the Bearer-authenticated mesh origin bridge + cloud test dashboard/runner
  help        Show this help

Flags for "cloud serve":
  --listen <addr>          Loopback bind address (default: 127.0.0.1:8795)
  --mesh-origin <url>      Local dialtone daemon HTTP API (default: http://127.0.0.1:8788)
  --token-file <path>      File containing MESH_ORIGIN_TOKEN (>= 16 chars; or set MESH_ORIGIN_TOKEN env)
  --data-dir <path>        Directory for local logs and diagnostics (default: repo root or ~/.dialtone-earth)
  --nodes <csv>            Comma-separated cloud VM nodes (default: vm-us,vm-eu,vm-asia)
  --dialtone-bin <path>    Path to dialtone CLI binary (default: ~/.dialtone/bin/dialtone)
  --task-bin <path>        Path to dialtone-task binary (default: ~/.dialtone/plugins/task/dialtone-task)
  --diag-interval <dur>    Periodic cloud-only diagnostic interval (default: 10m; 0 disables background loop)
  --publish-url <url>      Optional URL to publish diagnostic reports (e.g. https://test.dialtone.earth)
  --publish-live           Explicitly allow publishing to a non-localhost URL
  --live-token-file <path> Path to LIVE_CONTROL_TOKEN file for --publish-live
  --no-tasks               Disable dialtone-task mutations from diagnostic loops (default: true)

Mesh snapshot publisher (pushes read-only mesh JSON to the Worker's Durable Object so
metal.dialtone.earth needs no tunnel; HMAC-signed per node; only changed snapshots are sent):
  --publish-mesh <dur>          Publish interval, e.g. 5s (default 0 = off unless mesh-publish.json enables it)
  --publish-mesh-url <url>      Worker base URL (e.g. https://dialtone.earth or https://test.dialtone.earth)
  --publish-mesh-channel <ch>   Channel slug (default: metal)
  --publish-mesh-node <name>    This node's ingest key name (default: detected mesh node name)
  --publish-mesh-key-file <p>   File with this node's ingest key (or MESH_INGEST_KEY env); never printed
  --publish-mesh-live           Explicitly allow publishing to a non-localhost URL
  --publish-mesh-config <path>  JSON config re-read every tick; overrides the flags when present
                                (default: <data-dir>/mesh-publish.json, written by 'mesh publish on|off')
`

var (
	cloudAllowedMeshRoutes = map[string]bool{
		"/api/mesh":           true,
		"/api/state":          true,
		"/api/details":        true,
		"/api/plugins":        true,
		"/api/shell/sessions": true,
		"/api/processes":      true,
		"/api/probe":          true,
		"/api/net":            true,
		"/api/links":          true,
	}
	cloudSafeNodeIDRe    = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)
	cloudTestRunPathRe   = regexp.MustCompile(`^/api/test-runs/([a-f0-9]{32})(/log)?$`)
	cloudSafeLoopIDRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{2,80}$`)
	cloudVideoCamFrameRe = regexp.MustCompile(`^(?:/video)?/cam/([a-zA-Z0-9_-]{1,24})/frame\.jpg$`)
)

type cachedVideoResponse struct {
	status      int
	contentType string
	body        []byte
	fetchedAt   time.Time
}

// CloudServerConfig configures the lightweight GCP VM origin and test runner.
type CloudServerConfig struct {
	ListenAddr      string
	MeshOrigin      string
	VideoOrigin     string
	RobotChatOrigin string
	Token           string
	DataDir         string
	Nodes           []string
	DialtoneBin     string
	TaskBin         string
	DiagInterval    time.Duration
	PublishURL      string
	PublishLive     bool
	LiveToken       string
	NoTasks         bool
	HTTPClient      *http.Client
	DiagRunnerFunc  func(ctx context.Context) (*DiagLoopReport, error)
}

const (
	cloudOriginMaxInviteTTLSecs      int64 = 600 // Hard 10-minute cap for join tickets
	cloudOriginInviteRateLimitPerMin       = 10  // Max minted invites per minute per replica
	cloudOriginInviteSigMaxSkewSecs  int64 = 120 // Max clock skew for Worker HMAC approval context
)

type cloudOriginServer struct {
	cfg         CloudServerConfig
	httpClient  *http.Client
	runnerNode  string
	buildSHA256 string

	mu        sync.Mutex
	running   bool
	lastError string
	lastRun   *DiagLoopReport

	videoMu    sync.Mutex
	videoCache map[string]cachedVideoResponse

	inviteRateMu     sync.Mutex
	inviteTimestamps []time.Time
}

func runCloud(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || isHelp(args[0]) {
		fmt.Fprint(stdout, cloudUsage)
		return nil
	}
	switch args[0] {
	case "serve":
		return runCloudServe(args[1:], stdout, stderr)
	default:
		fmt.Fprint(stderr, cloudUsage)
		return fmt.Errorf("unknown cloud subcommand %q", args[0])
	}
}

func loadCloudOriginToken(tokenFile string) (string, error) {
	if trimmed := strings.TrimSpace(tokenFile); trimmed != "" {
		raw, err := os.ReadFile(trimmed)
		if err != nil {
			return "", fmt.Errorf("read token file %s: %w", trimmed, err)
		}
		tok := strings.TrimSpace(string(raw))
		if len(tok) < 16 {
			return "", errors.New("MESH_ORIGIN_TOKEN must be at least 16 characters")
		}
		return tok, nil
	}
	if envTok := strings.TrimSpace(os.Getenv("MESH_ORIGIN_TOKEN")); envTok != "" {
		if len(envTok) < 16 {
			return "", errors.New("MESH_ORIGIN_TOKEN must be at least 16 characters")
		}
		return envTok, nil
	}
	return "", errors.New("MESH_ORIGIN_TOKEN (>= 16 chars) is required via --token-file or MESH_ORIGIN_TOKEN env")
}

func runCloudServe(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("cloud serve", flag.ContinueOnError)
	fs.SetOutput(stderr)

	listen := fs.String("listen", "127.0.0.1:8795", "Loopback listen address")
	meshOrigin := fs.String("mesh-origin", "http://127.0.0.1:8788", "Local dialtone daemon URL")
	videoOrigin := fs.String("video-origin", "http://127.0.0.1:9730", "Local dialtone-video link import URL (build-1/video)")
	robotChatOrigin := fs.String("robot-chat-origin", "http://127.0.0.1:5174", "Local robot-chat MHS+Claude backend URL (build-1/robot-chat)")
	tokenFile := fs.String("token-file", "", "Path to MESH_ORIGIN_TOKEN file")
	dataDirFlag := fs.String("data-dir", "", "Directory for local logs/diag output")
	nodesCSV := fs.String("nodes", strings.Join(defaultCloudFleetNodes, ","), "Comma-separated cloud VM nodes")
	dialtoneBin := fs.String("dialtone-bin", "", "Path to dialtone CLI binary")
	taskBin := fs.String("task-bin", "", "Path to dialtone-task binary")
	diagInterval := fs.Duration("diag-interval", 10*time.Minute, "Periodic cloud-only diagnostic interval (0 disables)")
	publishURL := fs.String("publish-url", "", "Optional target URL to publish diagnostic reports")
	publishLive := fs.Bool("publish-live", false, "Allow publishing diagnostic reports to non-localhost URL")
	liveTokenFile := fs.String("live-token-file", "", "Path to LIVE_CONTROL_TOKEN file for --publish-live")
	noTasks := fs.Bool("no-tasks", true, "Disable dialtone-task mutations from diagnostic loops")
	publishMesh := fs.Duration("publish-mesh", 0, "Mesh snapshot publish interval (0 = off unless config file enables it)")
	publishMeshURL := fs.String("publish-mesh-url", "", "Worker base URL for mesh snapshot ingest")
	publishMeshChannel := fs.String("publish-mesh-channel", "metal", "Channel slug for mesh snapshots")
	publishMeshNode := fs.String("publish-mesh-node", "", "Node name for the ingest key (default: detected node)")
	publishMeshKeyFile := fs.String("publish-mesh-key-file", "", "Path to this node's mesh ingest key")
	publishMeshLive := fs.Bool("publish-mesh-live", false, "Allow mesh snapshot publishing to a non-localhost URL")
	publishMeshConfig := fs.String("publish-mesh-config", "", "Publisher JSON config (default <data-dir>/mesh-publish.json)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, cloudUsage)
			return nil
		}
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("cloud serve accepts flags only; run `dialtone-earth cloud help`")
	}

	token, err := loadCloudOriginToken(*tokenFile)
	if err != nil {
		return err
	}
	dataDir, err := resolveDiagDataDir(*dataDirFlag)
	if err != nil {
		return err
	}

	liveToken := ""
	if strings.TrimSpace(*publishURL) != "" {
		if _, err := ValidateDiagPublishTarget(*publishURL, *publishLive); err != nil {
			return err
		}
		if *publishLive {
			tok, tokErr := loadLiveControlToken(*liveTokenFile)
			if tokErr != nil {
				return tokErr
			}
			liveToken = tok
		}
	}

	var nodes []string
	for _, p := range strings.Split(*nodesCSV, ",") {
		if t := strings.TrimSpace(p); t != "" {
			nodes = append(nodes, t)
		}
	}
	if len(nodes) == 0 {
		nodes = append([]string(nil), defaultCloudFleetNodes...)
	}

	srvObj, err := newCloudOriginServer(CloudServerConfig{
		ListenAddr:      strings.TrimSpace(*listen),
		MeshOrigin:      strings.TrimRight(strings.TrimSpace(*meshOrigin), "/"),
		VideoOrigin:     strings.TrimRight(strings.TrimSpace(*videoOrigin), "/"),
		RobotChatOrigin: strings.TrimRight(strings.TrimSpace(*robotChatOrigin), "/"),
		Token:           token,
		DataDir:         dataDir,
		Nodes:           nodes,
		DialtoneBin:     strings.TrimSpace(*dialtoneBin),
		TaskBin:         strings.TrimSpace(*taskBin),
		DiagInterval:    *diagInterval,
		PublishURL:      strings.TrimSpace(*publishURL),
		PublishLive:     *publishLive,
		LiveToken:       liveToken,
		NoTasks:         *noTasks,
	})
	if err != nil {
		return err
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if srvObj.cfg.DiagInterval > 0 {
		go srvObj.backgroundDiagLoop(ctx, stdout, stderr)
	}

	meshCfgPath := strings.TrimSpace(*publishMeshConfig)
	if meshCfgPath == "" {
		meshCfgPath = filepath.Join(dataDir, meshPublishConfigName)
	}
	meshPub := srvObj.newMeshPublisher(MeshPublishConfig{
		Enabled:  *publishMesh > 0,
		URL:      strings.TrimSpace(*publishMeshURL),
		Channel:  strings.TrimSpace(*publishMeshChannel),
		Node:     strings.TrimSpace(*publishMeshNode),
		Interval: publishMesh.String(),
		KeyFile:  strings.TrimSpace(*publishMeshKeyFile),
		Live:     *publishMeshLive,
	}, meshCfgPath, stderr)
	if *publishMesh > 0 {
		if _, err := resolveMeshPublishConfig(meshPub.FlagConfig, meshPub.DefaultNode); err != nil {
			return fmt.Errorf("--publish-mesh: %w", err)
		}
	}
	go meshPub.Run(ctx)

	httpServer := &http.Server{
		Addr:              srvObj.cfg.ListenAddr,
		Handler:           srvObj,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		_ = httpServer.Shutdown(shutCtx)
	}()

	fmt.Fprintf(stdout, "dialtone-earth cloud serve listening on http://%s\n", srvObj.cfg.ListenAddr)
	fmt.Fprintf(stdout, "  runner node:   %s\n", srvObj.runnerNode)
	fmt.Fprintf(stdout, "  mesh upstream: %s\n", srvObj.cfg.MeshOrigin)
	fmt.Fprintf(stdout, "  cloud nodes:   %s\n", strings.Join(srvObj.cfg.Nodes, ", "))
	fmt.Fprintf(stdout, "  data dir:      %s\n", srvObj.cfg.DataDir)
	if srvObj.cfg.DiagInterval > 0 {
		fmt.Fprintf(stdout, "  diag interval: %s (cloud-only quorum >= 1)\n", srvObj.cfg.DiagInterval)
	}
	if *publishMesh > 0 {
		fmt.Fprintf(stdout, "  mesh publish:  every %s to %s (channel %s)\n", *publishMesh, strings.TrimSpace(*publishMeshURL), strings.TrimSpace(*publishMeshChannel))
	} else {
		fmt.Fprintf(stdout, "  mesh publish:  off unless %s enables it\n", meshCfgPath)
	}
	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// NewCloudOriginHandler creates the pure-Go HTTP handler for GCP VM cloud origins.
func NewCloudOriginHandler(cfg CloudServerConfig) (http.Handler, error) {
	return newCloudOriginServer(cfg)
}

func newCloudOriginServer(cfg CloudServerConfig) (*cloudOriginServer, error) {
	if len(strings.TrimSpace(cfg.Token)) < 16 {
		return nil, errors.New("MESH_ORIGIN_TOKEN (>= 16 chars) is required")
	}
	if strings.TrimSpace(cfg.MeshOrigin) == "" {
		cfg.MeshOrigin = "http://127.0.0.1:8788"
	}
	cfg.MeshOrigin = strings.TrimRight(strings.TrimSpace(cfg.MeshOrigin), "/")
	if len(cfg.Nodes) == 0 {
		cfg.Nodes = append([]string(nil), defaultCloudFleetNodes...)
	}
	if strings.TrimSpace(cfg.DataDir) == "" {
		dir, err := resolveDiagDataDir("")
		if err != nil {
			return nil, err
		}
		cfg.DataDir = dir
	}
	if strings.TrimSpace(cfg.VideoOrigin) == "" {
		cfg.VideoOrigin = "http://127.0.0.1:9730"
	} else {
		cfg.VideoOrigin = strings.TrimRight(strings.TrimSpace(cfg.VideoOrigin), "/")
	}
	if strings.TrimSpace(cfg.RobotChatOrigin) == "" {
		cfg.RobotChatOrigin = "http://127.0.0.1:5174"
	} else {
		cfg.RobotChatOrigin = strings.TrimRight(strings.TrimSpace(cfg.RobotChatOrigin), "/")
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	s := &cloudOriginServer{
		cfg:         cfg,
		httpClient:  client,
		runnerNode:  detectRunnerNode(cfg.DialtoneBin),
		buildSHA256: detectOriginBinarySHA256(),
		videoCache:  make(map[string]cachedVideoResponse),
	}
	if latest := s.loadLatestReport(); latest != nil {
		s.lastRun = latest
	}
	return s, nil
}

func detectOriginBinarySHA256() string {
	exe, err := os.Executable()
	if err != nil || strings.TrimSpace(exe) == "" {
		return "unknown"
	}
	f, err := os.Open(exe)
	if err != nil {
		return "unknown"
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "unknown"
	}
	return hex.EncodeToString(h.Sum(nil))
}

func cloudOriginAllowlistedRoutes() []string {
	routes := make([]string, 0, len(cloudAllowedMeshRoutes)+12)
	for r := range cloudAllowedMeshRoutes {
		routes = append(routes, r)
	}
	routes = append(routes,
		"/api/origin/capabilities",
		"/api/origin/invite",
		"/api/tests",
		"/api/robot-chat/telemetry",
		"/api/robot-chat/history",
		"/api/robot-chat/prompt",
		"/api/robot-chat/estop",
		"/video/health",
		"/video/cameras.json",
		"/video/tags.json",
		"/video/telemetry.json",
		"/cam/<id>/frame.jpg",
	)
	sort.Strings(routes)
	return routes
}

func constantTimeTokenEqual(provided, expected string) bool {
	if provided == "" || expected == "" || len(provided) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

func writeCloudJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func sanitizeMeshStatePayload(raw map[string]any) map[string]any {
	sliceLast := func(v any, max int) []any {
		arr, ok := v.([]any)
		if !ok {
			return []any{}
		}
		if len(arr) > max {
			return arr[len(arr)-max:]
		}
		return arr
	}
	nodeStr, _ := raw["node"].(string)
	procs, ok := raw["processes"].([]any)
	if !ok {
		procs = []any{}
	}
	return map[string]any{
		"node":         nodeStr,
		"events":       sliceLast(raw["events"], 25),
		"alerts":       sliceLast(raw["alerts"], 25),
		"blob_fetches": sliceLast(raw["blob_fetches"], 25),
		"probe":        raw["probe"],
		"processes":    procs,
		"stats":        raw["stats"],
	}
}

func (s *cloudOriginServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	isStaging := path == "/__staging" || strings.HasPrefix(path, "/__staging/")
	isRobotChatWrite := path == "/api/robot-chat/prompt" || path == "/api/robot-chat/estop"

	// Non-staging routes are strictly read-only except authenticated robot-chat prompt/estop proxy.
	if !isStaging && !isRobotChatWrite && r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeCloudJSON(w, http.StatusMethodNotAllowed, map[string]string{
			"error": "Method not allowed; cloud origin bridge is read-only",
		})
		return
	}

	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	bearer := ""
	if len(authHeader) >= 7 && strings.EqualFold(authHeader[:7], "Bearer ") {
		bearer = strings.TrimSpace(authHeader[7:])
	}
	if !constantTimeTokenEqual(bearer, s.cfg.Token) {
		writeCloudJSON(w, http.StatusUnauthorized, map[string]string{"error": "Unauthorized"})
		return
	}
	if s.runnerNode != "" {
		w.Header().Set("X-Dialtone-Origin-Node", s.runnerNode)
	}
	if s.buildSHA256 != "" {
		w.Header().Set("X-Dialtone-Origin-Build", s.buildSHA256)
	}

	if isStaging {
		owner := strings.TrimSpace(r.Header.Get("X-Dialtone-Staging-Owner"))
		if owner == "" {
			writeCloudJSON(w, http.StatusForbidden, map[string]string{
				"error": "Missing verified staging owner header",
			})
			return
		}
		subPath := strings.TrimPrefix(path, "/__staging")
		if subPath == "" {
			subPath = "/"
		}
		s.handleStagingSubroute(w, r, subPath, owner)
		return
	}

	// Live Claude + MHS robot-chat backend proxy (build-1:5174) & MHS telemetry (build-1:9720).
	if path == "/api/robot-chat/telemetry" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		s.proxyRobotTelemetry(w, r)
		return
	}
	if path == "/api/robot-chat/history" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		s.proxyRobotChatHistory(w, r)
		return
	}
	if path == "/api/robot-chat/prompt" && r.Method == http.MethodPost {
		s.proxyRobotChatPrompt(w, r, false)
		return
	}
	if path == "/api/robot-chat/estop" && r.Method == http.MethodPost {
		s.proxyRobotChatPrompt(w, r, true)
		return
	}

	// Read-only mesh & test routes for metal.dialtone.earth
	if cloudAllowedMeshRoutes[path] {
		s.proxyMeshRoute(w, r, path)
		return
	}
	if path == "/api/tests" {
		writeCloudJSON(w, http.StatusOK, s.buildTestsState())
		return
	}
	if m := cloudTestRunPathRe.FindStringSubmatch(path); m != nil {
		s.serveTestRunLog(w, m[1], m[2] == "/log")
		return
	}
	if upstreamVideoPath, ttl, ok := resolveAllowlistedVideoPath(path); ok {
		s.proxyVideoRoute(w, r, upstreamVideoPath, ttl)
		return
	}
	if path == "/api/origin/capabilities" {
		s.serveOriginCapabilities(w, r)
		return
	}
	if path == "/api/origin/invite" {
		s.serveOriginInvite(w, r)
		return
	}

	writeCloudJSON(w, http.StatusNotFound, map[string]string{"error": "Route not allowlisted"})
}

func (s *cloudOriginServer) proxyRobotTelemetry(w http.ResponseWriter, r *http.Request) {
	const cacheKey = "__robot_telemetry__"
	s.videoMu.Lock()
	cached, hit := s.videoCache[cacheKey]
	s.videoMu.Unlock()
	if hit && time.Since(cached.fetchedAt) <= 200*time.Millisecond {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("X-Dialtone-Telemetry-Cache", "hit")
		w.WriteHeader(cached.status)
		if r.Method != http.MethodHead {
			_, _ = w.Write(cached.body)
		}
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:9720/telemetry", nil)
	if err != nil {
		writeCloudJSON(w, http.StatusBadGateway, map[string]string{"error": "Invalid robot telemetry URL"})
		return
	}
	req.Header.Set("Accept", "application/json")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		writeCloudJSON(w, http.StatusBadGateway, map[string]string{"error": "Robot gateway 127.0.0.1:9720 unreachable"})
		return
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		writeCloudJSON(w, http.StatusBadGateway, map[string]string{"error": "Failed reading robot telemetry"})
		return
	}
	var parsed map[string]any
	if json.Unmarshal(raw, &parsed) != nil || parsed == nil {
		writeCloudJSON(w, http.StatusBadGateway, map[string]string{"error": "Invalid JSON from robot telemetry"})
		return
	}
	// Slim response down to live pose & safety fields needed for 3D simulation.
	slim := map[string]any{
		"ok":             true,
		"connected":      true,
		"device_id":      "r0005_arm",
		"actual_rad":     parsed["actual_rad"],
		"drives_enabled": parsed["drives_enabled"],
		"all_op_enabled": parsed["all_op_enabled"],
		"estop_active":   parsed["estop_active"],
		"read_only":      parsed["read_only"],
		"fault_count":    parsed["fault_count"],
		"wkc":            parsed["wkc"],
		"version":        parsed["version"],
		"axes":           parsed["axes"],
	}
	encoded, _ := json.Marshal(slim)
	s.videoMu.Lock()
	s.videoCache[cacheKey] = cachedVideoResponse{
		status:      http.StatusOK,
		contentType: "application/json; charset=utf-8",
		body:        encoded,
		fetchedAt:   time.Now(),
	}
	s.videoMu.Unlock()

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Dialtone-Telemetry-Cache", "miss")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(encoded)
	}
}

func (s *cloudOriginServer) proxyRobotChatHistory(w http.ResponseWriter, r *http.Request) {
	if strings.TrimSpace(s.cfg.RobotChatOrigin) == "" {
		writeCloudJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "Robot-chat origin not configured"})
		return
	}
	target := strings.TrimSpace(r.URL.Query().Get("target"))
	if target == "" {
		target = "jetson-13"
	}
	if !cloudSafeNodeIDRe.MatchString(target) {
		writeCloudJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid target"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	upstreamURL := s.cfg.RobotChatOrigin + "/api/cell/chat/stream?target=" + url.QueryEscape(target)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, upstreamURL, nil)
	if err != nil {
		writeCloudJSON(w, http.StatusBadGateway, map[string]string{"error": "Invalid robot-chat upstream URL"})
		return
	}
	req.Header.Set("Accept", "text/event-stream")
	// Use a client without a short global timeout for SSE reading; ctx controls cancellation.
	sseClient := &http.Client{Transport: s.httpClient.Transport}
	resp, err := sseClient.Do(req)
	if err != nil {
		writeCloudJSON(w, http.StatusBadGateway, map[string]string{"error": "Robot-chat SSE upstream unreachable"})
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		writeCloudJSON(w, http.StatusBadGateway, map[string]string{"error": fmt.Sprintf("Robot-chat SSE returned HTTP %d", resp.StatusCode)})
		return
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	eventName := ""
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "event:") {
			eventName = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			continue
		}
		if strings.HasPrefix(line, "data:") && (eventName == "snapshot" || eventName == "") {
			rawJSON := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			var snap map[string]any
			if err := json.Unmarshal([]byte(rawJSON), &snap); err == nil && snap != nil {
				snap["ok"] = true
				snap["backend"] = "build-1:mhs+claude"
				writeCloudJSON(w, http.StatusOK, snap)
				return
			}
		}
	}
	writeCloudJSON(w, http.StatusBadGateway, map[string]string{"error": "Robot-chat SSE snapshot timed out"})
}

func (s *cloudOriginServer) proxyRobotChatPrompt(w http.ResponseWriter, r *http.Request, forceEstop bool) {
	if strings.TrimSpace(s.cfg.RobotChatOrigin) == "" {
		writeCloudJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "Robot-chat origin not configured"})
		return
	}
	var in map[string]any
	if !forceEstop {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 256*1024))
		if err != nil {
			writeCloudJSON(w, http.StatusBadRequest, map[string]string{"error": "Failed reading prompt body"})
			return
		}
		if err := json.Unmarshal(raw, &in); err != nil || in == nil {
			writeCloudJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON body"})
			return
		}
	} else {
		in = map[string]any{
			"prompt": "estop",
			"target": "jetson-13",
			"source": "ios",
		}
	}
	if _, ok := in["target"]; !ok || strings.TrimSpace(fmt.Sprint(in["target"])) == "" {
		in["target"] = "jetson-13"
	}
	if _, ok := in["source"]; !ok || strings.TrimSpace(fmt.Sprint(in["source"])) == "" {
		in["source"] = "ios"
	}
	in["stream"] = false

	encoded, err := json.Marshal(in)
	if err != nil {
		writeCloudJSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed encoding prompt payload"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 95*time.Second)
	defer cancel()
	upstreamURL := s.cfg.RobotChatOrigin + "/api/cell/prompt"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, upstreamURL, bytes.NewReader(encoded))
	if err != nil {
		writeCloudJSON(w, http.StatusBadGateway, map[string]string{"error": "Invalid robot-chat prompt URL"})
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	// Long-timeout client for Claude + MHS MCP tool calls.
	promptClient := &http.Client{Transport: s.httpClient.Transport, Timeout: 100 * time.Second}
	resp, err := promptClient.Do(req)
	if err != nil {
		writeCloudJSON(w, http.StatusBadGateway, map[string]string{"error": "Robot-chat backend unreachable: " + err.Error()})
		return
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		writeCloudJSON(w, http.StatusBadGateway, map[string]string{"error": "Failed reading robot-chat backend response"})
		return
	}
	var parsed map[string]any
	if json.Unmarshal(respBody, &parsed) == nil && parsed != nil {
		parsed["backend"] = "build-1:mhs+claude"
		writeCloudJSON(w, resp.StatusCode, parsed)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}

func (s *cloudOriginServer) serveOriginCapabilities(w http.ResponseWriter, r *http.Request) {
	originBase := strings.TrimRight(strings.TrimSpace(s.cfg.MeshOrigin), "/")
	if originBase == "" {
		originBase = "http://127.0.0.1:8788"
	}
	if !strings.HasPrefix(originBase, "http://") && !strings.HasPrefix(originBase, "https://") {
		originBase = "http://" + originBase
	}
	meshOK := false
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if req, err := http.NewRequestWithContext(ctx, http.MethodGet, originBase+"/api/probe", nil); err == nil {
		req.Header.Set("Accept", "application/json")
		if resp, err := s.httpClient.Do(req); err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
			resp.Body.Close()
			meshOK = resp.StatusCode == http.StatusOK
		}
	}
	writeCloudJSON(w, http.StatusOK, map[string]any{
		"ok":                        true,
		"node":                      s.runnerNode,
		"build_sha256":              s.buildSHA256,
		"routes":                    cloudOriginAllowlistedRoutes(),
		"invite_route_enabled":      true,
		"invite_max_ttl_sec":        cloudOriginMaxInviteTTLSecs,
		"invite_rate_limit_per_min": cloudOriginInviteRateLimitPerMin,
		"mesh_ok":                   meshOK,
		"timestamp":                 time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *cloudOriginServer) allowOriginInviteRate(now time.Time) bool {
	cutoff := now.Add(-time.Minute)
	s.inviteRateMu.Lock()
	defer s.inviteRateMu.Unlock()
	kept := s.inviteTimestamps[:0]
	for _, ts := range s.inviteTimestamps {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= cloudOriginInviteRateLimitPerMin {
		s.inviteTimestamps = kept
		return false
	}
	s.inviteTimestamps = append(kept, now)
	return true
}

func computeOriginInviteHMAC(token, ts, grantID, channel, targetNode, approver string) string {
	mac := hmac.New(sha256.New, []byte(token))
	payload := fmt.Sprintf("%s:%s:%s:%s:%s", ts, grantID, channel, targetNode, approver)
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *cloudOriginServer) serveOriginInvite(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	channel := strings.TrimSpace(r.URL.Query().Get("channel"))
	if channel == "" {
		channel = "metal"
	}
	if !cloudSafeNodeIDRe.MatchString(channel) {
		writeCloudJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid channel"})
		return
	}

	grantID := strings.TrimSpace(r.Header.Get("X-Dialtone-Grant-Id"))
	approver := strings.TrimSpace(r.Header.Get("X-Dialtone-Approver"))
	targetNode := strings.TrimSpace(r.Header.Get("X-Dialtone-Target-Node"))
	inviteTs := strings.TrimSpace(r.Header.Get("X-Dialtone-Invite-Ts"))
	inviteSig := strings.TrimSpace(r.Header.Get("X-Dialtone-Invite-Sig"))
	sigVerified := false
	if inviteSig != "" {
		tsUnix, err := strconv.ParseInt(inviteTs, 10, 64)
		if err != nil {
			writeCloudJSON(w, http.StatusForbidden, map[string]string{"error": "Invalid X-Dialtone-Invite-Ts header"})
			return
		}
		skew := now.Unix() - tsUnix
		if skew < 0 {
			skew = -skew
		}
		if skew > cloudOriginInviteSigMaxSkewSecs {
			writeCloudJSON(w, http.StatusForbidden, map[string]string{"error": "Expired X-Dialtone-Invite-Ts header"})
			return
		}
		expectedSig := computeOriginInviteHMAC(s.cfg.Token, inviteTs, grantID, channel, targetNode, approver)
		if !constantTimeTokenEqual(strings.ToLower(inviteSig), expectedSig) {
			writeCloudJSON(w, http.StatusForbidden, map[string]string{"error": "Invalid X-Dialtone-Invite-Sig signature"})
			return
		}
		sigVerified = true
	}

	if !s.allowOriginInviteRate(now) {
		writeCloudJSON(w, http.StatusTooManyRequests, map[string]string{
			"error": "Origin invite rate limit exceeded (max 10/min per replica)",
		})
		return
	}

	// Hard cap join ticket TTL to 10 minutes: dialtone-invite-v2 is a one-shot join ticket,
	// never a multi-day membership token. Membership expiry is enforced separately by the hub.
	rawTTL := strings.TrimSpace(r.URL.Query().Get("ttl"))
	ttl := "10m"
	var ttlSecs int64 = cloudOriginMaxInviteTTLSecs
	ttlClamped := false
	switch rawTTL {
	case "1m":
		ttl = "1m"
		ttlSecs = 60
	case "5m":
		ttl = "5m"
		ttlSecs = 300
	case "10m", "":
		ttl = "10m"
		ttlSecs = cloudOriginMaxInviteTTLSecs
	default:
		ttl = "10m"
		ttlSecs = cloudOriginMaxInviteTTLSecs
		ttlClamped = true
	}

	originBase := strings.TrimRight(strings.TrimSpace(s.cfg.MeshOrigin), "/")
	if originBase == "" {
		originBase = "http://127.0.0.1:8788"
	}
	if !strings.HasPrefix(originBase, "http://") && !strings.HasPrefix(originBase, "https://") {
		originBase = "http://" + originBase
	}

	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()

	auditMint := func() {
		fmt.Fprintf(os.Stderr, "[origin-invite] node=%s channel=%s ttl=%s ttl_clamped=%t grant_id=%s target_node=%s approver=%s sig_verified=%t\n",
			s.runnerNode, channel, ttl, ttlClamped, grantID, targetNode, approver, sigVerified)
	}

	// Primary path: call local dialtone HTTP API directly (works cleanly on Windows & Unix without spawning a subprocess).
	var apiToken string
	if home, err := os.UserHomeDir(); err == nil {
		if rawTok, readErr := os.ReadFile(filepath.Join(home, ".dialtone", "api-token")); readErr == nil {
			apiToken = strings.TrimSpace(string(rawTok))
		}
	}
	if apiToken != "" {
		reqBody, _ := json.Marshal(map[string]any{
			"channel":  channel,
			"ttl_secs": ttlSecs,
		})
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, originBase+"/api/invites", strings.NewReader(string(reqBody)))
		if reqErr == nil {
			req.Header.Set("Authorization", "Bearer "+apiToken)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json")
			resp, doErr := s.httpClient.Do(req)
			if doErr == nil {
				raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
				resp.Body.Close()
				var parsed map[string]any
				if resp.StatusCode == http.StatusOK && json.Unmarshal(raw, &parsed) == nil && parsed != nil {
					invStr, _ := parsed["invite"].(string)
					if strings.HasPrefix(strings.TrimSpace(invStr), "dialtone-invite-v2:") {
						parsed["ok"] = true
						parsed["channel"] = channel
						parsed["ttl"] = ttl
						parsed["ttl_secs"] = ttlSecs
						parsed["ttl_clamped"] = ttlClamped
						parsed["origin_node"] = s.runnerNode
						parsed["build_sha256"] = s.buildSHA256
						if grantID != "" {
							parsed["grant_id"] = grantID
						}
						if targetNode != "" {
							parsed["target_node"] = targetNode
						}
						auditMint()
						writeCloudJSON(w, http.StatusOK, parsed)
						return
					}
				}
			}
		}
	}

	// Fallback path: invoke dialtone CLI (supporting both dialtone.exe on Windows and dialtone on Unix).
	bin := strings.TrimSpace(s.cfg.DialtoneBin)
	if bin == "" {
		if home, err := os.UserHomeDir(); err == nil {
			for _, name := range []string{"dialtone.exe", "dialtone"} {
				cand := filepath.Join(home, ".dialtone", "bin", name)
				if _, statErr := os.Stat(cand); statErr == nil {
					bin = cand
					break
				}
			}
		}
	}
	if bin == "" {
		bin = "dialtone"
	}
	listenAddr := strings.TrimPrefix(strings.TrimPrefix(originBase, "http://"), "https://")
	cmd := exec.CommandContext(ctx, bin, "invite", "--listen", listenAddr, "--channel", channel, "--ttl", ttl, "--json")
	out, err := cmd.Output()
	if err != nil {
		writeCloudJSON(w, http.StatusBadGateway, map[string]string{"error": "Failed to mint channel invite on origin"})
		return
	}
	var parsed map[string]any
	if json.Unmarshal(out, &parsed) != nil || parsed == nil {
		writeCloudJSON(w, http.StatusBadGateway, map[string]string{"error": "Invalid invite response from dialtone"})
		return
	}
	parsed["ok"] = true
	parsed["channel"] = channel
	parsed["ttl"] = ttl
	parsed["ttl_secs"] = ttlSecs
	parsed["ttl_clamped"] = ttlClamped
	parsed["origin_node"] = s.runnerNode
	parsed["build_sha256"] = s.buildSHA256
	if grantID != "" {
		parsed["grant_id"] = grantID
	}
	if targetNode != "" {
		parsed["target_node"] = targetNode
	}
	auditMint()
	writeCloudJSON(w, http.StatusOK, parsed)
}

func resolveAllowlistedVideoPath(path string) (upstreamPath string, cacheTTL time.Duration, ok bool) {
	switch path {
	case "/video/health":
		return "/health", 2 * time.Second, true
	case "/video/cameras.json", "/cameras.json":
		return "/cameras.json", 2 * time.Second, true
	case "/video/tags.json", "/tags.json":
		return "/tags.json", 500 * time.Millisecond, true
	case "/video/telemetry.json", "/telemetry.json":
		return "/telemetry.json", 500 * time.Millisecond, true
	case "/video/mosaic.jpg", "/mosaic.jpg":
		return "/mosaic.jpg", 150 * time.Millisecond, true
	}
	if m := cloudVideoCamFrameRe.FindStringSubmatch(path); m != nil {
		return "/cam/" + m[1] + "/frame.jpg", 150 * time.Millisecond, true
	}
	return "", 0, false
}

func (s *cloudOriginServer) proxyVideoRoute(w http.ResponseWriter, r *http.Request, upstreamPath string, cacheTTL time.Duration) {
	if strings.TrimSpace(s.cfg.VideoOrigin) == "" {
		writeCloudJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "Video origin not configured"})
		return
	}
	q := url.Values{}
	for _, key := range []string{"w", "h", "q"} {
		if raw := strings.TrimSpace(r.URL.Query().Get(key)); raw != "" {
			if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 4096 {
				q.Set(key, strconv.Itoa(n))
			}
		}
	}
	cacheKey := upstreamPath
	if encoded := q.Encode(); encoded != "" {
		cacheKey += "?" + encoded
	}
	bypassCache := r.URL.Query().Get("fresh") == "1"

	if !bypassCache && cacheTTL > 0 {
		s.videoMu.Lock()
		cached, hit := s.videoCache[cacheKey]
		s.videoMu.Unlock()
		if hit && time.Since(cached.fetchedAt) <= cacheTTL {
			w.Header().Set("Content-Type", cached.contentType)
			w.Header().Set("Cache-Control", "private, no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("X-Dialtone-Video-Cache", "hit")
			w.WriteHeader(cached.status)
			if r.Method != http.MethodHead {
				_, _ = w.Write(cached.body)
			}
			return
		}
	}

	target := s.cfg.VideoOrigin + cacheKey
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()

	expectImage := strings.HasSuffix(upstreamPath, ".jpg")
	expectJSON := strings.HasSuffix(upstreamPath, ".json")
	var status int
	var ct string
	var body []byte
	sourceTag := "primary"

	if req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil); err == nil {
		if resp, err := s.httpClient.Do(req); err == nil {
			rawBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
			resp.Body.Close()
			if readErr == nil {
				rawCT := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
				validPrimary := resp.StatusCode == http.StatusOK && len(rawBody) > 0 &&
					(!expectImage || strings.Contains(rawCT, "image/")) &&
					(!expectJSON || strings.Contains(rawCT, "json"))
				if validPrimary {
					status = resp.StatusCode
					ct = resp.Header.Get("Content-Type")
					if ct == "" {
						if expectImage {
							ct = "image/jpeg"
						} else {
							ct = "application/json; charset=utf-8"
						}
					}
					body = rawBody
				}
			}
		}
	}

	if len(body) == 0 {
		fbStatus, fbCT, fbBody, ok := s.serveWatchPortsVideoFallback(ctx, upstreamPath)
		if !ok {
			writeCloudJSON(w, http.StatusBadGateway, map[string]string{
				"error": "Video upstream unavailable on both primary origin and local watch ports 9731-9735",
			})
			return
		}
		status = fbStatus
		ct = fbCT
		body = fbBody
		sourceTag = "watch-ports-9731-9735"
	}

	if status == http.StatusOK && cacheTTL > 0 && len(body) > 0 {
		s.videoMu.Lock()
		s.videoCache[cacheKey] = cachedVideoResponse{
			status:      status,
			contentType: ct,
			body:        body,
			fetchedAt:   time.Now(),
		}
		s.videoMu.Unlock()
	}

	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Dialtone-Video-Cache", "miss")
	w.Header().Set("X-Dialtone-Video-Source", sourceTag)
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

func (s *cloudOriginServer) fetchWatchPortFrame(ctx context.Context, camNum int) ([]byte, bool) {
	port := 9730 + camNum
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/frame.jpg", port), nil)
	if err != nil {
		return nil, false
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "image/") {
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil || len(data) < 256 {
		return nil, false
	}
	return data, true
}

func blitScaledNearest(dst *image.RGBA, dstRect image.Rectangle, src image.Image) {
	sb := src.Bounds()
	sw, sh := sb.Dx(), sb.Dy()
	dw, dh := dstRect.Dx(), dstRect.Dy()
	if sw <= 0 || sh <= 0 || dw <= 0 || dh <= 0 {
		return
	}
	for y := 0; y < dh; y++ {
		sy := sb.Min.Y + (y*sh)/dh
		for x := 0; x < dw; x++ {
			sx := sb.Min.X + (x*sw)/dw
			dst.Set(dstRect.Min.X+x, dstRect.Min.Y+y, src.At(sx, sy))
		}
	}
}

func (s *cloudOriginServer) serveWatchPortsVideoFallback(ctx context.Context, upstreamPath string) (int, string, []byte, bool) {
	if upstreamPath == "/cameras.json" {
		type camDesc struct {
			ID      string `json:"id"`
			Name    string `json:"name"`
			Backend string `json:"backend"`
			Width   int    `json:"width"`
			Height  int    `json:"height"`
			Active  bool   `json:"active"`
			Seq     int    `json:"seq"`
		}
		names := map[int]string{
			1: "RealSense 435i RGB",
			2: "CAM3 Wrist/Bench",
			3: "Arducam OV9281 #3",
			4: "Arducam OV9281 #4",
			5: "Arducam OV9281 #5",
		}
		results := make([]camDesc, 5)
		var wg sync.WaitGroup
		for i := 1; i <= 5; i++ {
			wg.Add(1)
			go func(cam int) {
				defer wg.Done()
				d := camDesc{
					ID:      strconv.Itoa(cam),
					Name:    names[cam],
					Backend: "dialtone-video-watch",
					Width:   1280,
					Height:  800,
					Active:  false,
				}
				if raw, ok := s.fetchWatchPortFrame(ctx, cam); ok {
					d.Active = true
					d.Seq = 1
					if cfg, err := jpeg.DecodeConfig(bytes.NewReader(raw)); err == nil {
						d.Width = cfg.Width
						d.Height = cfg.Height
					}
				}
				results[cam-1] = d
			}(i)
		}
		wg.Wait()
		anyActive := false
		for _, c := range results {
			if c.Active {
				anyActive = true
				break
			}
		}
		if !anyActive {
			return 0, "", nil, false
		}
		out, err := json.Marshal(map[string]any{
			"ok":      true,
			"node":    "build-1",
			"cameras": results,
		})
		if err != nil {
			return 0, "", nil, false
		}
		return http.StatusOK, "application/json; charset=utf-8", out, true
	}

	if m := cloudVideoCamFrameRe.FindStringSubmatch(upstreamPath); m != nil {
		camNum, err := strconv.Atoi(m[1])
		if err != nil {
			return 0, "", nil, false
		}
		if camNum == 0 {
			camNum = 1
		}
		if camNum < 1 || camNum > 5 {
			return 0, "", nil, false
		}
		if raw, ok := s.fetchWatchPortFrame(ctx, camNum); ok {
			return http.StatusOK, "image/jpeg", raw, true
		}
		return 0, "", nil, false
	}

	if upstreamPath == "/mosaic.jpg" {
		frames := make([]image.Image, 5)
		var wg sync.WaitGroup
		for i := 1; i <= 5; i++ {
			wg.Add(1)
			go func(cam int) {
				defer wg.Done()
				if raw, ok := s.fetchWatchPortFrame(ctx, cam); ok {
					if img, err := jpeg.Decode(bytes.NewReader(raw)); err == nil {
						frames[cam-1] = img
					}
				}
			}(i)
		}
		wg.Wait()
		count := 0
		for _, f := range frames {
			if f != nil {
				count++
			}
		}
		if count == 0 {
			return 0, "", nil, false
		}
		const tileW, tileH = 320, 240
		canvas := image.NewRGBA(image.Rect(0, 0, tileW*3, tileH*2))
		bg := color.RGBA{R: 12, G: 14, B: 18, A: 255}
		for y := 0; y < tileH*2; y++ {
			for x := 0; x < tileW*3; x++ {
				canvas.SetRGBA(x, y, bg)
			}
		}
		for idx, img := range frames {
			if img == nil {
				continue
			}
			col := idx % 3
			row := idx / 3
			rect := image.Rect(col*tileW+2, row*tileH+2, (col+1)*tileW-2, (row+1)*tileH-2)
			blitScaledNearest(canvas, rect, img)
		}
		var buf bytes.Buffer
		if err := jpeg.Encode(&buf, canvas, &jpeg.Options{Quality: 74}); err != nil {
			return 0, "", nil, false
		}
		return http.StatusOK, "image/jpeg", buf.Bytes(), true
	}

	return 0, "", nil, false
}

func (s *cloudOriginServer) proxyMeshRoute(w http.ResponseWriter, r *http.Request, path string) {
	upstreamPath := path
	if path == "/api/details" {
		nodeID := r.URL.Query().Get("node_id")
		if cloudSafeNodeIDRe.MatchString(nodeID) {
			upstreamPath = "/api/details?node_id=" + url.QueryEscape(nodeID)
		}
	}

	target := s.cfg.MeshOrigin + upstreamPath
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, target, nil)
	if err != nil {
		writeCloudJSON(w, http.StatusBadGateway, map[string]string{"error": "Invalid upstream URL"})
		return
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		writeCloudJSON(w, http.StatusBadGateway, map[string]string{"error": "Local Dialtone upstream unavailable"})
		return
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		writeCloudJSON(w, http.StatusBadGateway, map[string]string{"error": "Failed reading Dialtone upstream"})
		return
	}
	if path == "/api/state" && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		var parsed map[string]any
		if json.Unmarshal(body, &parsed) == nil && parsed != nil {
			writeCloudJSON(w, http.StatusOK, sanitizeMeshStatePayload(parsed))
			return
		}
	}

	ct := resp.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/json; charset=utf-8"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(resp.StatusCode)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

func (s *cloudOriginServer) handleStagingSubroute(w http.ResponseWriter, r *http.Request, subPath, owner string) {
	switch {
	case subPath == "/api/cloud/health" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		s.mu.Lock()
		running := s.running
		lastErr := s.lastError
		last := s.lastRun
		s.mu.Unlock()
		payload := map[string]any{
			"ok":          true,
			"mode":        "cloud-vm-only",
			"runner_node": s.runnerNode,
			"cloud_nodes": s.cfg.Nodes,
			"running":     running,
			"last_error":  lastErr,
		}
		if last != nil {
			payload["last_loop_id"] = last.LoopID
			payload["last_status"] = last.Status
			payload["last_ended_at"] = last.EndedAt
			payload["last_summary"] = last.Summary
		}
		writeCloudJSON(w, http.StatusOK, payload)
		return

	case subPath == "/api/tests" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		writeCloudJSON(w, http.StatusOK, s.buildTestsState())
		return

	case subPath == "/api/tests/run" && r.Method == http.MethodPost:
		started := s.triggerAsyncDiagRun(io.Discard, io.Discard)
		writeCloudJSON(w, http.StatusAccepted, map[string]any{
			"ok":          true,
			"started":     started,
			"running":     true,
			"runner_node": s.runnerNode,
			"mode":        "cloud-vm-only",
		})
		return

	case subPath == "/api/pipeline" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		writeCloudJSON(w, http.StatusOK, s.buildCloudPipeline())
		return

	case subPath == "/api/diagnostics/latest" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		rep := s.currentReport()
		if rep == nil {
			writeCloudJSON(w, http.StatusNotFound, map[string]string{"error": "No cloud diagnostic loop recorded yet"})
			return
		}
		writeCloudJSON(w, http.StatusOK, rep)
		return

	case subPath == "/api/diagnostics/history" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		writeCloudJSON(w, http.StatusOK, map[string]any{"history": s.loadHistory()})
		return

	case strings.HasPrefix(subPath, "/api/diagnostics/runs/") && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		loopID := strings.TrimPrefix(subPath, "/api/diagnostics/runs/")
		if !cloudSafeLoopIDRe.MatchString(loopID) {
			writeCloudJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid loop_id"})
			return
		}
		raw, err := os.ReadFile(filepath.Join(s.cfg.DataDir, "logs", "diag", "runs", loopID+".json"))
		if err != nil {
			writeCloudJSON(w, http.StatusNotFound, map[string]string{"error": "Loop not found"})
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "private, no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
		return

	case cloudTestRunPathRe.MatchString(subPath) && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		m := cloudTestRunPathRe.FindStringSubmatch(subPath)
		s.serveTestRunLog(w, m[1], m[2] == "/log")
		return

	case (subPath == "/logs" || subPath == "/logs/") && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		s.renderCloudLogsHTML(w, r, owner)
		return

	case (subPath == "/" || subPath == "/index.html") && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		s.renderCloudDashboardHTML(w, r, owner)
		return
	}

	writeCloudJSON(w, http.StatusNotFound, map[string]string{"error": "Cloud staging route not found"})
}

func (s *cloudOriginServer) serveTestRunLog(w http.ResponseWriter, testID string, rawOnly bool) {
	logPath := filepath.Join(s.cfg.DataDir, "logs", testID+".log")
	logBytes, err := os.ReadFile(logPath)
	if err != nil {
		writeCloudJSON(w, http.StatusNotFound, map[string]string{"error": "Test run log not found"})
		return
	}
	if rawOnly {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(logBytes)
		return
	}
	rec := map[string]any{
		"test-id": testID,
		"name":    "cloud-check",
		"title":   "Cloud diagnostic check",
		"status":  "pass",
	}
	if recBytes, recErr := os.ReadFile(filepath.Join(s.cfg.DataDir, "logs", testID+".json")); recErr == nil {
		var parsed map[string]any
		if json.Unmarshal(recBytes, &parsed) == nil && parsed != nil {
			rec = parsed
		}
	}
	rec["log"] = string(logBytes)
	writeCloudJSON(w, http.StatusOK, map[string]any{"run": rec})
}

func (s *cloudOriginServer) loadLatestReport() *DiagLoopReport {
	raw, err := os.ReadFile(filepath.Join(s.cfg.DataDir, "logs", "diag", "latest.json"))
	if err != nil {
		return nil
	}
	var rep DiagLoopReport
	if json.Unmarshal(raw, &rep) != nil || rep.LoopID == "" {
		return nil
	}
	return &rep
}

func (s *cloudOriginServer) loadHistory() []DiagHistoryEntry {
	raw, err := os.ReadFile(filepath.Join(s.cfg.DataDir, "logs", "diag", "history.json"))
	if err != nil {
		return []DiagHistoryEntry{}
	}
	var hist []DiagHistoryEntry
	if json.Unmarshal(raw, &hist) != nil {
		return []DiagHistoryEntry{}
	}
	return hist
}

func (s *cloudOriginServer) currentReport() *DiagLoopReport {
	s.mu.Lock()
	rep := s.lastRun
	s.mu.Unlock()
	if rep != nil {
		return rep
	}
	return s.loadLatestReport()
}

func (s *cloudOriginServer) buildTestsState() testState {
	s.mu.Lock()
	running := s.running
	rep := s.lastRun
	s.mu.Unlock()
	if rep == nil {
		rep = s.loadLatestReport()
	}

	if rep == nil {
		specs := BuildDiagnosticDAG(DiagChecksConfig{
			DialtoneBin:  s.cfg.DialtoneBin,
			TaskBin:      s.cfg.TaskBin,
			DaemonAPIURL: s.cfg.MeshOrigin,
			Nodes:        s.cfg.Nodes,
			CloudOnly:    true,
		})
		tests := make([]testEntry, 0, len(specs))
		for _, sp := range specs {
			st := "pending"
			if running {
				st = "running"
			}
			tests = append(tests, testEntry{
				Name:    sp.ID,
				Title:   sp.Title,
				Section: "Cloud: " + sp.Category,
				Status:  st,
				Source:  "diag:" + sp.ID,
			})
		}
		return testState{
			GeneratedAt: time.Now().UTC().Format(time.RFC3339),
			Tests:       tests,
		}
	}

	tests := make([]testEntry, 0, len(rep.Checks))
	for _, c := range rep.Checks {
		st := c.Status
		switch st {
		case DiagStatusSkipped:
			st = "skip"
		case DiagStatusInfo:
			st = "pass"
		}
		elapsedStr := fmt.Sprintf("%.3f", float64(c.DurationMs)/1000.0)
		tests = append(tests, testEntry{
			Name:        c.CheckID,
			Title:       c.Title,
			Section:     "Cloud: " + c.Category,
			Status:      st,
			Elapsed:     elapsedStr,
			LastElapsed: elapsedStr,
			TestID:      c.TestID,
			Source:      "diag:" + c.CheckID,
			Timestamp:   c.EndedAt,
		})
	}
	genAt := rep.EndedAt
	if genAt == "" {
		genAt = time.Now().UTC().Format(time.RFC3339)
	}
	return testState{
		GeneratedAt: genAt,
		Tests:       tests,
	}
}

func (s *cloudOriginServer) buildCloudPipeline() map[string]any {
	s.mu.Lock()
	running := s.running
	lastErr := s.lastError
	rep := s.lastRun
	s.mu.Unlock()
	if rep == nil {
		rep = s.loadLatestReport()
	}

	stage := "idle"
	msg := fmt.Sprintf("Cloud VM origin ready on %s (quorum >= 1 Google VM)", s.runnerNode)
	passed, failed, total := 0, 0, 0
	if rep != nil {
		passed = rep.Summary.Passed
		failed = rep.Summary.Failed
		total = rep.Summary.Total
		if rep.Status == DiagStatusPass {
			stage = "deployed"
			msg = fmt.Sprintf("Cloud-only suite passed (%d/%d) on %s", passed, total, rep.RunnerNode)
		} else {
			stage = "failed"
			msg = fmt.Sprintf("Cloud-only suite had %d failure(s) on %s", failed, rep.RunnerNode)
		}
	}
	if running {
		stage = "testing"
		msg = fmt.Sprintf("Running cloud-only diagnostics on %s...", s.runnerNode)
	}
	return map[string]any{
		"stage":       stage,
		"message":     msg,
		"mode":        "cloud-vm-only",
		"runner_node": s.runnerNode,
		"cloud_nodes": s.cfg.Nodes,
		"passed":      passed,
		"failed":      failed,
		"total":       total,
		"last_error":  lastErr,
		"updated_at":  time.Now().UTC().Format(time.RFC3339),
	}
}

func (s *cloudOriginServer) executeOneCloudDiag(ctx context.Context, stdout, stderr io.Writer) (*DiagLoopReport, error) {
	if s.cfg.DiagRunnerFunc != nil {
		rep, err := s.cfg.DiagRunnerFunc(ctx)
		if err == nil && rep != nil {
			_ = PersistDiagReportLocally(s.cfg.DataDir, rep, defaultDiagHistoryMax)
		}
		return rep, err
	}

	specs := BuildDiagnosticDAG(DiagChecksConfig{
		DialtoneBin:  s.cfg.DialtoneBin,
		TaskBin:      s.cfg.TaskBin,
		DaemonAPIURL: s.cfg.MeshOrigin,
		Nodes:        s.cfg.Nodes,
		CloudOnly:    true,
		OwnerToken:   s.cfg.LiveToken,
	})
	report, err := ExecuteDiagDAG(ctx, specs, DiagRunMeta{
		Source:     "cloud-vm",
		RunnerNode: s.runnerNode,
		Interval:   s.cfg.DiagInterval.String(),
	})
	if err != nil {
		return nil, err
	}
	if !s.cfg.NoTasks {
		store := &CLIDiagTaskStore{BinPath: s.cfg.TaskBin}
		if fileExists(store.bin()) {
			_ = SyncDiagTasks(ctx, store, report)
		}
	}
	if err := PersistDiagReportLocally(s.cfg.DataDir, report, defaultDiagHistoryMax); err != nil {
		return report, err
	}
	if s.cfg.PublishURL != "" {
		if pubErr := PublishDiagReport(ctx, s.cfg.DataDir, report, DiagPublishOptions{
			BaseURL:     s.cfg.PublishURL,
			PublishLive: s.cfg.PublishLive,
			Token:       s.cfg.LiveToken,
		}); pubErr != nil {
			fmt.Fprintf(stderr, "cloud diag publish warning: %v\n", pubErr)
		}
	}
	fmt.Fprintf(stdout, "[cloud-diag] loop=%s status=%s pass=%d fail=%d skip=%d node=%s\n",
		report.LoopID, report.Status, report.Summary.Passed, report.Summary.Failed, report.Summary.Skipped, s.runnerNode)
	return report, nil
}

func (s *cloudOriginServer) triggerAsyncDiagRun(stdout, stderr io.Writer) bool {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return false
	}
	s.running = true
	s.lastError = ""
	s.mu.Unlock()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		rep, err := s.executeOneCloudDiag(ctx, stdout, stderr)
		s.mu.Lock()
		s.running = false
		if err != nil {
			s.lastError = err.Error()
		}
		if rep != nil {
			s.lastRun = rep
		}
		s.mu.Unlock()
	}()
	return true
}

func (s *cloudOriginServer) backgroundDiagLoop(ctx context.Context, stdout, stderr io.Writer) {
	runOnce := func() {
		s.mu.Lock()
		if s.running {
			s.mu.Unlock()
			return
		}
		s.running = true
		s.lastError = ""
		s.mu.Unlock()

		runCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		rep, err := s.executeOneCloudDiag(runCtx, stdout, stderr)
		cancel()

		s.mu.Lock()
		s.running = false
		if err != nil {
			s.lastError = err.Error()
		}
		if rep != nil {
			s.lastRun = rep
		}
		s.mu.Unlock()
	}

	runOnce()
	ticker := time.NewTicker(s.cfg.DiagInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runOnce()
		}
	}
}

func (s *cloudOriginServer) renderCloudLogsHTML(w http.ResponseWriter, r *http.Request, owner string) {
	testID := strings.TrimSpace(r.URL.Query().Get("test-id"))
	var body strings.Builder
	if testID != "" && regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(testID) {
		raw, err := os.ReadFile(filepath.Join(s.cfg.DataDir, "logs", testID+".log"))
		if err != nil {
			body.WriteString(`<section class="card"><p class="err">Log not found for test-id ` + html.EscapeString(testID) + `</p><p><a class="link" href="/logs">Back to logs index</a></p></section>`)
		} else {
			body.WriteString(`<section class="card"><h2>LOG // ` + html.EscapeString(testID) + `</h2><p><a class="link" href="/logs">All logs</a> | <a class="link" href="/api/test-runs/` + html.EscapeString(testID) + `/log">Raw text</a></p><pre>` + html.EscapeString(string(raw)) + `</pre></section>`)
		}
	} else {
		st := s.buildTestsState()
		var rows strings.Builder
		for _, t := range st.Tests {
			logCell := `<span class="muted">pending</span>`
			if t.TestID != "" {
				logCell = `<a class="link" href="/logs/?test-id=` + html.EscapeString(t.TestID) + `"><code>` + html.EscapeString(t.TestID[:12]) + `</code></a>`
			}
			rows.WriteString(`<tr><td><span class="st-` + html.EscapeString(t.Status) + `">` + html.EscapeString(strings.ToUpper(t.Status)) + `</span></td><td><code>` + html.EscapeString(t.Name) + `</code></td><td>` + html.EscapeString(t.Elapsed) + `s</td><td>` + logCell + `</td></tr>`)
		}
		body.WriteString(`<section class="card"><h2>CLOUD TEST LOGS (` + html.EscapeString(s.runnerNode) + `)</h2><table><thead><tr><th>STATUS</th><th>CHECK</th><th>ELAPSED</th><th>LOG</th></tr></thead><tbody>` + rows.String() + `</tbody></table></section>`)
	}

	page := fmt.Sprintf(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Logs | test.dialtone.earth</title>
<style>
body{margin:0;background:#0c0c0c;color:#fff;font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
header{display:flex;flex-wrap:wrap;justify-content:space-between;gap:12px;padding:14px 20px;border-bottom:1px solid #2c2c2c;background:#080808}
nav{display:flex;gap:14px} main{max-width:1280px;margin:0 auto;padding:18px 20px}
.card{background:#131313;border:1px solid #2c2c2c;padding:14px 16px}
.link{color:#fff;text-decoration:underline} .muted{color:#9a9a9a} .err{color:#ef4136}
table{width:100%%;border-collapse:collapse;font-size:12px} th,td{text-align:left;padding:7px 10px;border-bottom:1px solid #2c2c2c}
pre{background:#090909;border:1px solid #2c2c2c;padding:12px;overflow:auto;white-space:pre-wrap}
.st-pass{color:#2fd065} .st-fail{color:#ef4136} .st-skip{color:#f1c84b} .st-pending{color:#5bc0eb}
</style></head><body>
<header><div><strong>TEST.DIALTONE.EARTH // LOGS</strong> <span class="muted">(%s via %s)</span></div>
<nav><a class="link" href="/">Dashboard</a><a class="link" href="/diagnostics">Diagnostics</a><a class="link" href="/logs">Logs</a><a class="link" href="/code">Code</a><a class="link" href="/auth/logout">Sign out</a></nav></header>
<main>%s</main></body></html>`,
		html.EscapeString(owner), html.EscapeString(s.runnerNode), body.String())

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, page)
	}
}

func (s *cloudOriginServer) renderCloudDashboardHTML(w http.ResponseWriter, r *http.Request, owner string) {
	st := s.buildTestsState()
	pipe := s.buildCloudPipeline()

	var rows strings.Builder
	for _, t := range st.Tests {
		logCell := `<span class="muted">n/a</span>`
		if t.TestID != "" {
			logCell = `<a class="link" href="/logs/?test-id=` + html.EscapeString(t.TestID) + `">log</a>`
		}
		lastEl := t.LastElapsed
		if lastEl == "" {
			lastEl = t.Elapsed
		}
		if lastEl == "" {
			lastEl = "0.500"
		}
		fillWidth := "0%"
		if t.Status == "pass" || t.Status == "fail" {
			fillWidth = "100%"
		}
		rows.WriteString(fmt.Sprintf(`<tr class="test-row st-row-%s" data-test-id="%s" data-check-id="%s" data-last-elapsed="%s"><td><span class="badge st-%s">%s</span></td><td class="prog-cell"><div class="prog-track"><div class="prog-fill" style="width:%s"></div></div><div class="prog-label"><code>%s</code> <span class="muted">%s</span></div></td><td class="num">%ss</td><td>%s</td></tr>`,
			html.EscapeString(t.Status),
			html.EscapeString(t.TestID),
			html.EscapeString(t.Name),
			html.EscapeString(lastEl),
			html.EscapeString(t.Status), html.EscapeString(strings.ToUpper(t.Status)),
			fillWidth,
			html.EscapeString(t.Name), html.EscapeString(t.Title), html.EscapeString(t.Elapsed), logCell))
	}

	page := fmt.Sprintf(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cloud Test Dashboard | test.dialtone.earth</title>
<style>
:root{--bg:#0c0c0c;--panel:#131313;--fg:#fff;--muted:#9a9a9a;--line:#2c2c2c;--ok:#2fd065;--err:#ef4136;--warn:#f1c84b;--pending:#5bc0eb}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;padding:14px 20px;border-bottom:1px solid var(--line);background:#080808}
nav{display:flex;flex-wrap:wrap;gap:14px} main{max-width:1440px;margin:0 auto;padding:18px 20px 40px;display:flex;flex-direction:column;gap:14px}
.card{background:var(--panel);border:1px solid var(--line);padding:14px 16px}
.bar{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px}
.actions{display:flex;flex-wrap:wrap;gap:8px}
button{background:#1c1c1c;color:#fff;border:1px solid #fff;padding:7px 14px;font:inherit;cursor:pointer}
button:hover:not(:disabled){background:#fff;color:#000} button:disabled{opacity:0.5;cursor:default}
button.secondary{border-color:#555;color:#ddd}
.link{color:#fff;text-decoration:underline} .muted{color:var(--muted)}
.badge{display:inline-block;padding:2px 6px;font-size:11px;font-weight:700;border:1px solid var(--line)}
.st-pass{color:var(--ok);border-color:var(--ok)} .st-fail{color:var(--err);border-color:var(--err)} .st-skip{color:var(--warn);border-color:var(--warn)} .st-pending,.st-running{color:var(--pending);border-color:var(--pending)}
table{width:100%%;border-collapse:collapse;font-size:12px} th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:middle}
tr.test-row{cursor:pointer} tr.test-row:hover{background:rgba(255,255,255,0.05)}
.prog-cell{position:relative;min-width:300px}
.prog-track{position:absolute;inset:2px 4px;background:rgba(255,255,255,0.03);overflow:hidden;pointer-events:none}
.prog-fill{height:100%%;background:rgba(255,255,255,0.10);transition:width 0.25s linear}
.st-row-fail .prog-fill,.is-overtime .prog-fill{background:rgba(239,65,54,0.32)}
.st-row-pass .prog-fill{background:rgba(47,208,101,0.14)}
.prog-label{position:relative;z-index:1} .num{white-space:nowrap;font-variant-numeric:tabular-nums}
#log-drawer{display:none} #log-drawer.open{display:block}
pre{background:#090909;border:1px solid var(--line);padding:12px;overflow:auto;white-space:pre-wrap;max-height:360px}
</style></head><body>
<header>
  <div><strong>TEST.DIALTONE.EARTH // CLOUD VM RUNNER</strong> <span class="muted">(node=%s owner=%s)</span></div>
  <nav>
    <a class="link" href="/">Dashboard</a>
    <a class="link" href="/diagnostics">Diagnostics DAG</a>
    <a class="link" href="/logs">Logs</a>
    <a class="link" href="/code">Code</a>
    <a class="link" href="/screenshots/">Screenshots</a>
    <a class="link" href="/auth/logout">Sign out</a>
  </nav>
</header>
<main>
  <section class="card bar">
    <div>
      <div id="status-line"><strong>STATUS:</strong> %s</div>
      <div class="muted">Cloud fleet: %s (quorum >= 1 online Google VM; zero workstation dependency)</div>
    </div>
    <div class="actions">
      <button id="run-btn" type="button">Run End-to-End Tests</button>
      <button id="edge-btn" class="secondary" type="button">Run Edge Checks</button>
    </div>
  </section>
  <section id="log-drawer" class="card">
    <div class="bar"><strong id="log-title">LOG</strong><button id="close-log" class="secondary" type="button">Close</button></div>
    <pre id="log-body">Click any check row to inspect its structured log.</pre>
  </section>
  <section class="card">
    <table><thead><tr><th>STATUS</th><th>CHECK</th><th>TIME</th><th>LOG</th></tr></thead><tbody>%s</tbody></table>
  </section>
</main>
<script>
(() => {
  const runBtn = document.getElementById('run-btn');
  const edgeBtn = document.getElementById('edge-btn');
  const statusLine = document.getElementById('status-line');
  const drawer = document.getElementById('log-drawer');
  const logTitle = document.getElementById('log-title');
  const logBody = document.getElementById('log-body');
  document.getElementById('close-log')?.addEventListener('click', () => drawer.classList.remove('open'));
  document.querySelectorAll('tr.test-row').forEach((tr) => {
    tr.addEventListener('click', async (ev) => {
      if (ev.target && ev.target.closest('a')) return;
      const tid = tr.getAttribute('data-test-id');
      if (!tid) return;
      drawer.classList.add('open');
      logTitle.textContent = 'LOG // ' + (tr.getAttribute('data-check-id') || tid);
      logBody.textContent = 'Loading...';
      try {
        const r = await fetch('/api/test-runs/' + encodeURIComponent(tid), { cache: 'no-store' });
        const d = await r.json();
        logBody.textContent = (d && d.run && d.run.log) ? d.run.log : JSON.stringify(d, null, 2);
      } catch (e) { logBody.textContent = String(e); }
    });
  });
  let tick = null;
  const startProgress = () => {
    const t0 = Date.now();
    clearInterval(tick);
    tick = setInterval(() => {
      const s = (Date.now() - t0) / 1000;
      document.querySelectorAll('tr.test-row').forEach((tr) => {
        const last = parseFloat(tr.getAttribute('data-last-elapsed') || '0.5') || 0.5;
        const fill = tr.querySelector('.prog-fill');
        if (fill) fill.style.width = Math.min(100, Math.round((s / Math.max(0.05, last)) * 100)) + '%%';
        if (s > last * 1.25 + 0.25) tr.classList.add('is-overtime');
      });
    }, 200);
  };
  const trigger = async (url, label) => {
    runBtn.disabled = true; edgeBtn.disabled = true;
    statusLine.innerHTML = '<strong>STATUS:</strong> Running ' + label + '...';
    startProgress();
    try {
      const r = await fetch(url, { method: 'POST' });
      setTimeout(() => location.reload(), r.status === 202 ? 3500 : 500);
    } catch (e) {
      clearInterval(tick);
      statusLine.innerHTML = '<strong>STATUS:</strong> Error: ' + String(e);
      runBtn.disabled = false; edgeBtn.disabled = false;
    }
  };
  runBtn?.addEventListener('click', () => trigger('/api/tests/run', 'Cloud VM End-to-End Suite'));
  edgeBtn?.addEventListener('click', () => trigger('/api/tests/run?target=edge', 'Cloudflare Edge Checks'));
})();
</script>
</body></html>`,
		html.EscapeString(s.runnerNode),
		html.EscapeString(owner),
		html.EscapeString(fmt.Sprint(pipe["message"])),
		html.EscapeString(strings.Join(s.cfg.Nodes, ", ")),
		rows.String(),
	)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, page)
	}
}

// newMeshPublisher wires the snapshot publisher to this origin's daemon URL, data dir and
// local test state (no network listener of its own).
func (s *cloudOriginServer) newMeshPublisher(flagCfg MeshPublishConfig, configPath string, log io.Writer) *MeshPublisher {
	return &MeshPublisher{
		FlagConfig:  flagCfg,
		ConfigPath:  configPath,
		DefaultNode: s.runnerNode,
		DaemonURL:   s.cfg.MeshOrigin,
		DataDir:     s.cfg.DataDir,
		HTTPClient:  &http.Client{Timeout: 15 * time.Second},
		TestsFunc:   func() any { return s.buildTestsState() },
		Log:         log,
	}
}
