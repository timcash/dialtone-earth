package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCloudOriginAuthReadOnlyAndStateSanitization(t *testing.T) {
	meshSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/mesh":
			_, _ = w.Write([]byte(`{"self_node":"vm-us","nodes":[{"node":"vm-us","os":"linux","online":true}]}`))
		case "/api/state":
			_, _ = w.Write([]byte(`{"node":"vm-us","secret_key":"should-be-stripped","events":["e1","e2"],"alerts":[],"blob_fetches":[],"processes":[{"name":"dialtone-shell"}],"probe":{"ok":true},"stats":{"mem_percent":41}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer meshSrv.Close()

	token := "cloud-origin-secret-token-123456"
	handler, err := NewCloudOriginHandler(CloudServerConfig{
		MeshOrigin: meshSrv.URL,
		Token:      token,
		DataDir:    t.TempDir(),
		Nodes:      []string{"vm-us", "vm-eu", "vm-asia"},
	})
	if err != nil {
		t.Fatalf("NewCloudOriginHandler failed: %v", err)
	}

	// 1. Missing Bearer token -> 401
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/mesh", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing bearer status = %d, want 401", rec.Code)
	}

	// 2. Non-GET on mesh route -> 405
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/mesh", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/mesh status = %d, want 405", rec.Code)
	}

	// 3. GET /api/mesh with Bearer -> 200 with single Google VM
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/mesh", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"vm-us"`) {
		t.Fatalf("GET /api/mesh failed: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 4. GET /api/state strips secret_key and retains allowed fields
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/state", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/state status = %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "should-be-stripped") {
		t.Fatalf("/api/state leaked secret field: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"vm-us"`) {
		t.Fatalf("/api/state missing node field: %s", rec.Body.String())
	}
}

func TestCloudOriginStagingDashboardAndDiagRunner(t *testing.T) {
	token := "cloud-staging-secret-token-987654"
	dataDir := t.TempDir()
	testID := strings.Repeat("a", 32)

	handler, err := NewCloudOriginHandler(CloudServerConfig{
		MeshOrigin: "http://127.0.0.1:1",
		Token:      token,
		DataDir:    dataDir,
		Nodes:      []string{"vm-us"},
		DiagRunnerFunc: func(ctx context.Context) (*DiagLoopReport, error) {
			now := time.Now().UTC().Format(time.RFC3339Nano)
			return &DiagLoopReport{
				SchemaVersion: 1,
				LoopID:        "loop-cloud-1vm",
				Source:        "cloud-vm",
				RunnerNode:    "vm-us",
				StartedAt:     now,
				EndedAt:       now,
				Status:        DiagStatusPass,
				Summary:       DiagSummary{Total: 1, Passed: 1},
				Checks: []DiagCheckResult{
					{
						CheckID:    "mesh.cloud.quorum",
						TestID:     testID,
						Category:   "metal",
						Title:      "Google VM cloud fleet quorum",
						Status:     DiagStatusPass,
						StartedAt:  now,
						EndedAt:    now,
						DurationMs: 12,
						Summary:    "1/1 Google VM(s) online (vm-us) - quorum >= 1 satisfied",
					},
				},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewCloudOriginHandler failed: %v", err)
	}

	// Missing X-Dialtone-Staging-Owner -> 403
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/__staging/api/tests", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("missing staging owner status = %d, want 403", rec.Code)
	}

	// Trigger POST /__staging/api/tests/run -> 202
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/__staging/api/tests/run", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-Dialtone-Staging-Owner", "timcash@gmail.com")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST /__staging/api/tests/run status = %d, want 202 (%s)", rec.Code, rec.Body.String())
	}

	// Poll briefly for async run to persist
	var testsPayload testState
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, "/__staging/api/tests", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-Dialtone-Staging-Owner", "timcash@gmail.com")
		handler.ServeHTTP(rec, req)
		if rec.Code == http.StatusOK && json.Unmarshal(rec.Body.Bytes(), &testsPayload) == nil && len(testsPayload.Tests) == 1 && testsPayload.Tests[0].TestID == testID {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if len(testsPayload.Tests) != 1 || testsPayload.Tests[0].Name != "mesh.cloud.quorum" {
		t.Fatalf("expected persisted cloud test result, got %+v", testsPayload)
	}

	// Verify /__staging/api/test-runs/<id>/log and /__staging/ and /__staging/logs
	for _, path := range []string{
		"/__staging/",
		"/__staging/logs",
		"/__staging/logs/?test-id=" + testID,
		"/__staging/api/test-runs/" + testID + "/log",
		"/__staging/api/cloud/health",
	} {
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-Dialtone-Staging-Owner", "timcash@gmail.com")
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s status = %d, want 200", path, rec.Code)
		}
	}

	// Verify `cloud help` CLI action
	var stdout, stderr bytes.Buffer
	if code := Run([]string{"cloud", "help"}, &stdout, &stderr); code != 0 {
		t.Fatalf("cloud help exit=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "cloud serve") {
		t.Fatalf("cloud help missing 'cloud serve': %s", stdout.String())
	}
}
