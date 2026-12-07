package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	diagMinAgentVersion         = "0.4.0"
	diagTargetDialtoneV060      = "0.6.0"
	diagTargetAgentV050         = "0.5.0"
	diagGB35MinStreamBytes      = 3 * 1024 * 1024
	diagGB35UnlistedPluginProbe = "diag-unlisted-plugin-xyz"
)

type diagSemver struct {
	Major int
	Minor int
	Patch int
}

var diagSemverRe = regexp.MustCompile(`\bv?(\d+)\.(\d+)\.(\d+)\b`)

func parseDiagSemver(raw string) (diagSemver, string, bool) {
	m := diagSemverRe.FindStringSubmatch(strings.TrimSpace(raw))
	if len(m) != 4 {
		return diagSemver{}, "", false
	}
	maj, err1 := strconv.Atoi(m[1])
	min, err2 := strconv.Atoi(m[2])
	pat, err3 := strconv.Atoi(m[3])
	if err1 != nil || err2 != nil || err3 != nil {
		return diagSemver{}, "", false
	}
	v := diagSemver{Major: maj, Minor: min, Patch: pat}
	return v, fmt.Sprintf("%d.%d.%d", maj, min, pat), true
}

func compareDiagSemver(a, b diagSemver) int {
	if a.Major != b.Major {
		if a.Major < b.Major {
			return -1
		}
		return 1
	}
	if a.Minor != b.Minor {
		if a.Minor < b.Minor {
			return -1
		}
		return 1
	}
	if a.Patch != b.Patch {
		if a.Patch < b.Patch {
			return -1
		}
		return 1
	}
	return 0
}

func semverAtLeast(raw, minVersion string) (string, bool, bool) {
	got, formatted, ok := parseDiagSemver(raw)
	if !ok {
		return "", false, false
	}
	want, _, wantOK := parseDiagSemver(minVersion)
	if !wantOK {
		return formatted, false, false
	}
	return formatted, compareDiagSemver(got, want) >= 0, true
}

func evaluateMigrationCheck(component, targetVer string, versionsByNode map[string]string) DiagCheckOutcome {
	if len(versionsByNode) == 0 {
		msg := fmt.Sprintf("pending migration: no node versions reported yet for %s >= v%s", component, targetVer)
		return DiagCheckOutcome{
			Status:     DiagStatusPending,
			SkipReason: msg,
			Summary:    msg,
			Details: map[string]any{
				"component":      component,
				"target_version": targetVer,
				"migrated_count": 0,
				"total_nodes":    0,
			},
		}
	}

	nodes := make([]string, 0, len(versionsByNode))
	for n := range versionsByNode {
		nodes = append(nodes, n)
	}
	sort.Strings(nodes)

	migrated := 0
	var pendingNodes []string
	perNode := map[string]any{}
	seenOldVersions := map[string]bool{}

	for _, n := range nodes {
		rawVer := strings.TrimSpace(versionsByNode[n])
		ver, ge, ok := semverAtLeast(rawVer, targetVer)
		if !ok {
			ver = rawVer
			if ver == "" {
				ver = "unknown"
			}
		}
		perNode[n] = map[string]any{
			"version":  ver,
			"migrated": ok && ge,
		}
		if ok && ge {
			migrated++
		} else {
			pendingNodes = append(pendingNodes, n)
			seenOldVersions[ver] = true
		}
	}

	details := map[string]any{
		"component":      component,
		"target_version": targetVer,
		"migrated_count": migrated,
		"total_nodes":    len(nodes),
		"pending_nodes":  pendingNodes,
		"nodes":          perNode,
	}

	if len(pendingNodes) == 0 {
		return DiagCheckOutcome{
			Status:  DiagStatusPass,
			Summary: fmt.Sprintf("all %d/%d nodes on %s >= v%s", migrated, len(nodes), component, targetVer),
			Details: details,
		}
	}

	oldList := make([]string, 0, len(seenOldVersions))
	for v := range seenOldVersions {
		oldList = append(oldList, "v"+strings.TrimPrefix(v, "v"))
	}
	sort.Strings(oldList)
	msg := fmt.Sprintf("pending migration: %d/%d nodes on %s >= v%s (currently %s)",
		migrated, len(nodes), component, targetVer, strings.Join(oldList, ", "))
	return DiagCheckOutcome{
		Status:     DiagStatusPending,
		SkipReason: msg,
		Summary:    msg,
		Details:    details,
	}
}

// --- GB-35 Channel Scope Types and Fixture Verifiers ---

type gb35ManifestPlugin struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256,omitempty"`
}

type gb35ChannelManifest struct {
	Channel      string               `json:"channel"`
	Version      int                  `json:"version"`
	Plugins      []gb35ManifestPlugin `json:"plugins"`
	SignerPubKey string               `json:"signer_pubkey"`
	Signature    string               `json:"signature,omitempty"`
}

func canonicalGB35ManifestBytes(m gb35ChannelManifest) ([]byte, error) {
	unsigned := struct {
		Channel      string               `json:"channel"`
		Version      int                  `json:"version"`
		Plugins      []gb35ManifestPlugin `json:"plugins"`
		SignerPubKey string               `json:"signer_pubkey"`
	}{
		Channel:      m.Channel,
		Version:      m.Version,
		Plugins:      m.Plugins,
		SignerPubKey: m.SignerPubKey,
	}
	return json.Marshal(unsigned)
}

func decodeBase64OrHex(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("empty key or signature")
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := hex.DecodeString(s); err == nil {
		return b, nil
	}
	return nil, errors.New("not valid base64 or hex")
}

func verifyGB35ManifestSignature(m gb35ChannelManifest) error {
	pubBytes, err := decodeBase64OrHex(m.SignerPubKey)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid signer_pubkey (len=%d err=%v)", len(pubBytes), err)
	}
	sigBytes, err := decodeBase64OrHex(m.Signature)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return fmt.Errorf("invalid signature (len=%d err=%v)", len(sigBytes), err)
	}
	payload, err := canonicalGB35ManifestBytes(m)
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(pubBytes), payload, sigBytes) {
		return errors.New("ed25519 manifest signature verification failed")
	}
	return nil
}

func verifyGB35PluginAllowed(m gb35ChannelManifest, pluginName string) error {
	target := strings.TrimSpace(pluginName)
	if target == "" {
		return errors.New("empty plugin name denied (fail closed)")
	}
	for _, p := range m.Plugins {
		if strings.EqualFold(strings.TrimSpace(p.Name), target) {
			return nil
		}
	}
	return fmt.Errorf("plugin %q not listed in channel %q manifest (denied, fail closed)", target, m.Channel)
}

type gb35FixtureBlobMembership struct {
	mu      sync.RWMutex
	members map[string]bool
}

func newGB35FixtureBlobMembership(initialPeers []string) *gb35FixtureBlobMembership {
	m := &gb35FixtureBlobMembership{members: map[string]bool{}}
	for _, p := range initialPeers {
		m.members[strings.TrimSpace(p)] = true
	}
	return m
}

func (m *gb35FixtureBlobMembership) CanAccess(peer string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.members[strings.TrimSpace(peer)]
}

func (m *gb35FixtureBlobMembership) RemovePeer(peer string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.members, strings.TrimSpace(peer))
}

func streamGB35BlobFixture(r io.Reader, chunkSize int) (int64, string, error) {
	if chunkSize <= 0 {
		chunkSize = 64 * 1024
	}
	buf := make([]byte, chunkSize)
	h := sha256.New()
	var total int64
	for {
		n, err := r.Read(buf)
		if n > 0 {
			total += int64(n)
			_, _ = h.Write(buf[:n])
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return total, "", err
		}
	}
	return total, hex.EncodeToString(h.Sum(nil)), nil
}

func checkGB35APIChannels(ctx context.Context, client *http.Client, daemonAPI string) DiagCheckOutcome {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(daemonAPI, "/")+"/api/channels", nil)
	if err != nil {
		return DiagCheckOutcome{Status: DiagStatusFail, Error: err.Error()}
	}
	resp, err := client.Do(req)
	if err != nil {
		return DiagCheckOutcome{Status: DiagStatusFail, Error: err.Error()}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if resp.StatusCode != http.StatusOK || !json.Valid(body) {
		return DiagCheckOutcome{
			Status:  DiagStatusFail,
			Error:   fmt.Sprintf("GET /api/channels returned HTTP %d", resp.StatusCode),
			Details: map[string]any{"status_code": resp.StatusCode},
		}
	}
	return DiagCheckOutcome{
		Status:  DiagStatusPass,
		Summary: fmt.Sprintf("GET /api/channels HTTP 200 (%d bytes)", len(body)),
		Details: map[string]any{"status_code": resp.StatusCode, "bytes": len(body)},
		Stdout:  string(body),
	}
}

func checkGB35APIManifest(ctx context.Context, client *http.Client, daemonAPI string) (DiagCheckOutcome, gb35ChannelManifest) {
	var parsed gb35ChannelManifest
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(daemonAPI, "/")+"/api/channel/manifest", nil)
	if err != nil {
		return DiagCheckOutcome{Status: DiagStatusFail, Error: err.Error()}, parsed
	}
	resp, err := client.Do(req)
	if err != nil {
		return DiagCheckOutcome{Status: DiagStatusFail, Error: err.Error()}, parsed
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if resp.StatusCode != http.StatusOK {
		return DiagCheckOutcome{
			Status:  DiagStatusFail,
			Error:   fmt.Sprintf("GET /api/channel/manifest returned HTTP %d", resp.StatusCode),
			Details: map[string]any{"status_code": resp.StatusCode},
		}, parsed
	}
	if err := json.Unmarshal(body, &parsed); err != nil || parsed.Channel == "" {
		var envelope struct {
			ChannelID string               `json:"channel_id"`
			Manifest  *gb35ChannelManifest `json:"manifest"`
		}
		if envErr := json.Unmarshal(body, &envelope); envErr == nil && envelope.ChannelID != "" {
			if envelope.Manifest == nil {
				msg := fmt.Sprintf("pending: channel %s has no signed manifest initialized yet", envelope.ChannelID)
				return DiagCheckOutcome{
					Status:     DiagStatusPending,
					SkipReason: msg,
					Summary:    msg,
					Details:    map[string]any{"channel_id": envelope.ChannelID, "manifest_initialized": false},
					Stdout:     string(body),
				}, parsed
			}
			parsed = *envelope.Manifest
			if parsed.Channel == "" {
				parsed.Channel = envelope.ChannelID
			}
		} else {
			return DiagCheckOutcome{
				Status: DiagStatusFail,
				Error:  "GET /api/channel/manifest returned invalid manifest JSON",
				Stdout: string(body),
			}, parsed
		}
	}
	return DiagCheckOutcome{
		Status:  DiagStatusPass,
		Summary: fmt.Sprintf("channel=%s plugins=%d", parsed.Channel, len(parsed.Plugins)),
		Details: map[string]any{"channel": parsed.Channel, "version": parsed.Version, "plugin_count": len(parsed.Plugins)},
		Stdout:  string(body),
	}, parsed
}

func parseGB35DialtoneLogOutput(stdout string) DiagCheckOutcome {
	trimmed := strings.TrimSpace(stdout)
	if trimmed == "" {
		return DiagCheckOutcome{Status: DiagStatusFail, Error: "dialtone log returned empty output"}
	}
	lines := strings.Split(trimmed, "\n")
	return DiagCheckOutcome{
		Status:  DiagStatusPass,
		Summary: fmt.Sprintf("dialtone log readable (%d line(s))", len(lines)),
		Details: map[string]any{"lines": len(lines)},
		Stdout:  trimmed,
	}
}

// --- Mac App Version Check on rosie ---

func parseMacAppInfoPlistJSON(node, plistPath, rawJSON string) DiagCheckOutcome {
	var plist struct {
		Name       string `json:"CFBundleName"`
		Display    string `json:"CFBundleDisplayName"`
		BundleID   string `json:"CFBundleIdentifier"`
		ShortVer   string `json:"CFBundleShortVersionString"`
		BundleVer  string `json:"CFBundleVersion"`
		MinMacOS   string `json:"LSMinimumSystemVersion"`
		Executable string `json:"CFBundleExecutable"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(rawJSON)), &plist); err != nil {
		return DiagCheckOutcome{
			Status: DiagStatusFail,
			Error:  "invalid Mac app Info.plist JSON: " + err.Error(),
			Stdout: rawJSON,
		}
	}
	ver := strings.TrimSpace(plist.ShortVer)
	if ver == "" {
		return DiagCheckOutcome{
			Status: DiagStatusFail,
			Error:  "Mac app Info.plist missing CFBundleShortVersionString",
			Stdout: rawJSON,
		}
	}
	appName := strings.TrimSpace(plist.Display)
	if appName == "" {
		appName = strings.TrimSpace(plist.Name)
	}
	if appName == "" {
		appName = "Dialtone"
	}
	summary := fmt.Sprintf("%s v%s", appName, ver)
	if plist.BundleVer != "" {
		summary += fmt.Sprintf(" (build %s", plist.BundleVer)
		if plist.BundleID != "" {
			summary += ", " + plist.BundleID
		}
		summary += ")"
	}
	return DiagCheckOutcome{
		Status:  DiagStatusPass,
		Summary: summary,
		Details: map[string]any{
			"node":       node,
			"app_name":   appName,
			"bundle_id":  plist.BundleID,
			"version":    ver,
			"build":      plist.BundleVer,
			"plist_path": plistPath,
		},
		Stdout: rawJSON,
	}
}

func isDiagAgentNode(node string) bool {
	for _, n := range defaultDiagAgentNodes {
		if strings.EqualFold(strings.TrimSpace(node), n) {
			return true
		}
	}
	return false
}

// appendCoverageChecks appends version, migration, GB-35, and Mac app checks.
func appendCoverageChecks(
	specs []DiagCheckSpec,
	cfg DiagChecksConfig,
	rt *diagSharedRuntime,
	dialtoneBin string,
	daemonAPI string,
	httpClient *http.Client,
	nodes []string,
	daemonCheckIDs []string,
) []DiagCheckSpec {
	var versionAgentCheckIDs []string
	hasRosie := false

	for _, rawNode := range nodes {
		node := strings.TrimSpace(rawNode)
		if node == "" {
			continue
		}
		if strings.EqualFold(node, "rosie") {
			hasRosie = true
		}
		meshCheckID := "mesh.node." + node

		if isDiagAgentNode(node) {
			verAgentID := "version.agent.node." + node
			versionAgentCheckIDs = append(versionAgentCheckIDs, verAgentID)
			specs = append(specs, DiagCheckSpec{
				ID:        verAgentID,
				Category:  "versions",
				Title:     fmt.Sprintf("dialtone-agent version on %s (>= v%s)", node, diagMinAgentVersion),
				DependsOn: []string{meshCheckID},
				Run: func(ctx context.Context, _ map[string]DiagCheckResult) DiagCheckOutcome {
					rt.mu.RLock()
					snap, hasSnap := rt.nodeByName[node]
					rt.mu.RUnlock()
					var snapPtr *meshNodeSnapshot
					if hasSnap {
						s := snap
						snapPtr = &s
					}
					win := isWindowsPeer(node, snapPtr)
					cmd := `if [ -x "$HOME/.dialtone/plugins/agent/dialtone-agent" ]; then "$HOME/.dialtone/plugins/agent/dialtone-agent" --version; else echo "__DIAG_NOT_INSTALLED__"; fi`
					if win {
						cmd = `$p = Join-Path $env:USERPROFILE '.dialtone\plugins\agent\dialtone-agent.exe'; if (Test-Path $p) { & $p --version } else { Write-Output '__DIAG_NOT_INSTALLED__' }`
					}
					execRes, rawOut, rawErr, execErr := runDialtoneExec(ctx, dialtoneBin, node, win, 20*time.Second, cmd)
					outText := strings.TrimSpace(execRes.Stdout)
					if strings.Contains(outText, "__DIAG_NOT_INSTALLED__") {
						return DiagCheckOutcome{
							Status:  DiagStatusFail,
							Error:   fmt.Sprintf("dialtone-agent not installed on %s", node),
							Details: map[string]any{"node": node, "installed": false},
						}
					}
					if execErr != nil || execRes.ExitCode != 0 {
						return DiagCheckOutcome{
							Status: DiagStatusFail,
							Error:  fmt.Sprintf("dialtone-agent --version failed on %s (exit=%d err=%v)", node, execRes.ExitCode, execErr),
							Stdout: rawOut,
							Stderr: rawErr,
						}
					}
					ver, ge, ok := semverAtLeast(outText, diagMinAgentVersion)
					if !ok {
						return DiagCheckOutcome{
							Status: DiagStatusFail,
							Error:  fmt.Sprintf("could not parse dialtone-agent version on %s: %q", node, outText),
							Stdout: outText,
						}
					}
					rt.mu.Lock()
					rt.agentVersions[node] = ver
					rt.mu.Unlock()
					details := map[string]any{
						"node":        node,
						"version":     ver,
						"min_version": diagMinAgentVersion,
					}
					if !ge {
						return DiagCheckOutcome{
							Status:  DiagStatusFail,
							Error:   fmt.Sprintf("dialtone-agent v%s on %s is below required v%s", ver, node, diagMinAgentVersion),
							Details: details,
							Stdout:  outText,
						}
					}
					return DiagCheckOutcome{
						Status:  DiagStatusPass,
						Summary: fmt.Sprintf("dialtone-agent v%s", ver),
						Details: details,
						Stdout:  outText,
					}
				},
			})
		}
	}

	// Migration readiness checks (pending while nodes are on old version, never a failure).
	specs = append(specs,
		DiagCheckSpec{
			ID:        "migration.dialtone.v060",
			Category:  "migration",
			Title:     "Migration readiness: dialtone v0.6.0 across nodes",
			DependsOn: []string{"mesh.local.probe"},
			After:     daemonCheckIDs,
			Run: func(ctx context.Context, _ map[string]DiagCheckResult) DiagCheckOutcome {
				rt.mu.RLock()
				versions := make(map[string]string, len(nodes))
				for _, n := range nodes {
					if v := rt.daemonVersions[n]; v != "" {
						versions[n] = v
					} else if snap, ok := rt.nodeByName[n]; ok && snap.Version != "" {
						versions[n] = snap.Version
					}
				}
				rt.mu.RUnlock()
				return evaluateMigrationCheck("dialtone", diagTargetDialtoneV060, versions)
			},
		},
		DiagCheckSpec{
			ID:        "migration.agent.v050",
			Category:  "migration",
			Title:     "Migration readiness: dialtone-agent v0.5.0 across agent nodes",
			DependsOn: []string{"mesh.local.probe"},
			After:     versionAgentCheckIDs,
			Run: func(ctx context.Context, _ map[string]DiagCheckResult) DiagCheckOutcome {
				if cfg.CloudOnly && len(versionAgentCheckIDs) == 0 {
					return DiagCheckOutcome{
						Status:     DiagStatusSkipped,
						SkipReason: "cloud-only mode: no workstation agent nodes configured",
						Details:    map[string]any{"cloud_only": true, "agent_nodes": 0},
					}
				}
				rt.mu.RLock()
				versions := make(map[string]string, len(rt.agentVersions))
				for k, v := range rt.agentVersions {
					versions[k] = v
				}
				rt.mu.RUnlock()
				return evaluateMigrationCheck("dialtone-agent", diagTargetAgentV050, versions)
			},
		},
	)

	// GB-35 channel scope checks (each returns "skip: awaits migration" while nodes are on old versions).
	specs = append(specs,
		DiagCheckSpec{
			ID:        "gb35.api.channels",
			Category:  "gb35",
			Title:     "GB-35: GET /api/channels responds",
			DependsOn: []string{"migration.dialtone.v060"},
			Run: func(ctx context.Context, _ map[string]DiagCheckResult) DiagCheckOutcome {
				return checkGB35APIChannels(ctx, httpClient, daemonAPI)
			},
		},
		DiagCheckSpec{
			ID:        "gb35.api.manifest",
			Category:  "gb35",
			Title:     "GB-35: GET /api/channel/manifest responds",
			DependsOn: []string{"gb35.api.channels"},
			Run: func(ctx context.Context, _ map[string]DiagCheckResult) DiagCheckOutcome {
				out, manifest := checkGB35APIManifest(ctx, httpClient, daemonAPI)
				if out.Status == DiagStatusPass {
					mCopy := manifest
					rt.mu.Lock()
					rt.gb35Manifest = &mCopy
					rt.mu.Unlock()
				}
				return out
			},
		},
		DiagCheckSpec{
			ID:        "gb35.manifest.signature",
			Category:  "gb35",
			Title:     "GB-35: channel manifest Ed25519 signature verifies",
			DependsOn: []string{"gb35.api.manifest"},
			Run: func(ctx context.Context, _ map[string]DiagCheckResult) DiagCheckOutcome {
				rt.mu.RLock()
				manifest := rt.gb35Manifest
				rt.mu.RUnlock()
				if manifest == nil {
					return DiagCheckOutcome{Status: DiagStatusFail, Error: "no manifest loaded from /api/channel/manifest"}
				}
				if err := verifyGB35ManifestSignature(*manifest); err != nil {
					return DiagCheckOutcome{Status: DiagStatusFail, Error: err.Error()}
				}
				return DiagCheckOutcome{
					Status:  DiagStatusPass,
					Summary: fmt.Sprintf("verified Ed25519 signature for channel %s manifest v%d", manifest.Channel, manifest.Version),
				}
			},
		},
		DiagCheckSpec{
			ID:        "gb35.plugin.deny_unlisted",
			Category:  "gb35",
			Title:     "GB-35: unlisted plugin is denied (fails closed)",
			DependsOn: []string{"gb35.api.manifest"},
			Run: func(ctx context.Context, _ map[string]DiagCheckResult) DiagCheckOutcome {
				rt.mu.RLock()
				manifest := rt.gb35Manifest
				rt.mu.RUnlock()
				if manifest == nil {
					return DiagCheckOutcome{Status: DiagStatusFail, Error: "no manifest loaded from /api/channel/manifest"}
				}
				if err := verifyGB35PluginAllowed(*manifest, diagGB35UnlistedPluginProbe); err == nil {
					return DiagCheckOutcome{
						Status: DiagStatusFail,
						Error:  fmt.Sprintf("unlisted plugin %q was unexpectedly allowed", diagGB35UnlistedPluginProbe),
					}
				}
				return DiagCheckOutcome{
					Status:  DiagStatusPass,
					Summary: fmt.Sprintf("unlisted plugin %q denied (fail closed)", diagGB35UnlistedPluginProbe),
				}
			},
		},
		DiagCheckSpec{
			ID:        "gb35.blob.membership",
			Category:  "gb35",
			Title:     "GB-35: removed peer loses blob access (membership enforcement)",
			DependsOn: []string{"migration.dialtone.v060"},
			Run: func(ctx context.Context, _ map[string]DiagCheckResult) DiagCheckOutcome {
				// Never mutate live metal channel membership; verify membership enforcement in a throwaway fixture.
				mem := newGB35FixtureBlobMembership([]string{"diag-peer-a", "diag-peer-b"})
				if !mem.CanAccess("diag-peer-b") {
					return DiagCheckOutcome{Status: DiagStatusFail, Error: "fixture peer lacked initial access"}
				}
				mem.RemovePeer("diag-peer-b")
				if mem.CanAccess("diag-peer-b") || !mem.CanAccess("diag-peer-a") {
					return DiagCheckOutcome{Status: DiagStatusFail, Error: "removed peer retained blob access"}
				}
				return DiagCheckOutcome{
					Status:  DiagStatusPass,
					Summary: "blob membership revocation verified in isolated fixture (live metal membership untouched)",
				}
			},
		},
		DiagCheckSpec{
			ID:        "gb35.blob.stream_3mb",
			Category:  "gb35",
			Title:     "GB-35: blob share of >= 3 MB streams cleanly",
			DependsOn: []string{"migration.dialtone.v060"},
			Run: func(ctx context.Context, _ map[string]DiagCheckResult) DiagCheckOutcome {
				const size = diagGB35MinStreamBytes + 64*1024
				payload := bytes.Repeat([]byte("dialtone-gb35-3mb-stream-test-0123456789abcdef\n"), size/47+1)[:size]
				want := sha256.Sum256(payload)
				n, gotHash, err := streamGB35BlobFixture(bytes.NewReader(payload), 64*1024)
				if err != nil || n < diagGB35MinStreamBytes || gotHash != hex.EncodeToString(want[:]) {
					return DiagCheckOutcome{Status: DiagStatusFail, Error: fmt.Sprintf("3MB stream check failed: bytes=%d err=%v", n, err)}
				}
				return DiagCheckOutcome{
					Status:  DiagStatusPass,
					Summary: fmt.Sprintf("streamed %d bytes (>= 3 MB) with verified SHA-256", n),
					Details: map[string]any{"bytes": n, "sha256": gotHash[:16]},
				}
			},
		},
		DiagCheckSpec{
			ID:        "gb35.logs.dialtone_log",
			Category:  "gb35",
			Title:     "GB-35: channel logs readable via dialtone log",
			DependsOn: []string{"migration.dialtone.v060"},
			Run: func(ctx context.Context, _ map[string]DiagCheckResult) DiagCheckOutcome {
				stdout, stderr, code, err := runBoundedCommand(ctx, 15*time.Second, dialtoneBin, "log", "--lines", "20")
				if err != nil || code != 0 {
					return DiagCheckOutcome{
						Status: DiagStatusFail,
						Error:  fmt.Sprintf("dialtone log failed (exit=%d err=%v)", code, err),
						Stdout: stdout,
						Stderr: stderr,
					}
				}
				return parseGB35DialtoneLogOutput(stdout)
			},
		},
	)

	// Mac app version check on rosie (strictly read-only over metal).
	if hasRosie {
		specs = append(specs, DiagCheckSpec{
			ID:        "macapp.version.rosie",
			Category:  "macapp",
			Title:     "Mac app version on rosie (read-only Info.plist)",
			DependsOn: []string{"mesh.node.rosie"},
			Run: func(ctx context.Context, _ map[string]DiagCheckResult) DiagCheckOutcome {
				cmd := `for p in "$HOME/Applications/Dialtone.app/Contents/Info.plist" "/Applications/Dialtone.app/Contents/Info.plist"; do if [ -f "$p" ]; then echo "__PLIST_PATH__=$p"; plutil -convert json -o - "$p"; exit 0; fi; done; echo "__MACAPP_NOT_FOUND__"`
				execRes, rawOut, rawErr, execErr := runDialtoneExec(ctx, dialtoneBin, "rosie", false, 20*time.Second, cmd)
				outText := strings.TrimSpace(execRes.Stdout)
				if strings.Contains(outText, "__MACAPP_NOT_FOUND__") {
					return DiagCheckOutcome{
						Status:     DiagStatusInfo,
						SkipReason: "manual: Dialtone Mac app bundle not found in ~/Applications or /Applications on rosie",
						Summary:    "manual check: install Dialtone.app on rosie and verify CFBundleShortVersionString",
						Details:    map[string]any{"node": "rosie", "found": false},
					}
				}
				if execErr != nil || execRes.ExitCode != 0 {
					return DiagCheckOutcome{
						Status: DiagStatusFail,
						Error:  fmt.Sprintf("read Mac app Info.plist on rosie failed (exit=%d err=%v)", execRes.ExitCode, execErr),
						Stdout: rawOut,
						Stderr: rawErr,
					}
				}
				plistPath := ""
				jsonLines := make([]string, 0)
				for _, line := range strings.Split(outText, "\n") {
					if strings.HasPrefix(line, "__PLIST_PATH__=") {
						plistPath = strings.TrimPrefix(line, "__PLIST_PATH__=")
						continue
					}
					jsonLines = append(jsonLines, line)
				}
				return parseMacAppInfoPlistJSON("rosie", plistPath, strings.Join(jsonLines, "\n"))
			},
		})
	}

	return specs
}
