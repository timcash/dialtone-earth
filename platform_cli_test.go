package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPlatformCLIPKCEAuthAndLaneLifecycle(t *testing.T) {
	// Fake dialtone.earth server implementing PKCE auth + TEST/MAIN lanes + rollback.
	var storedToken string
	var blobs = map[string][]byte{}
	var promotedRev int
	var rolledBackRev int

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/cli/auth/start" && r.Method == http.MethodPost:
			_, _ = w.Write([]byte(`{"ok":true,"state":"st-123","verify_code":"DT-ABCD"}`))
		case r.URL.Path == "/api/cli/auth/poll" && r.Method == http.MethodPost:
			storedToken = "dtcli_test_token_1234567890abcdef"
			_, _ = w.Write([]byte(`{"status":"approved","token":"dtcli_test_token_1234567890abcdef","email":"timcash@gmail.com","device_id":"dev-1","is_superuser":true,"test_access":true,"channels":["dialtone","metal"]}`))
		case r.URL.Path == "/api/cli/auth/whoami" && r.Method == http.MethodGet:
			if r.Header.Get("Authorization") != "Bearer "+storedToken {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"authenticated":true,"email":"timcash@gmail.com","via":"cli-token","device_id":"dev-1","is_superuser":true,"can_edit":true,"test_access":true,"channels":["dialtone","metal"]}`))
		case r.URL.Path == "/api/lanes/blobs/check" && r.Method == http.MethodPost:
			var body struct {
				Hashes []string `json:"hashes"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			var missing []string
			for _, h := range body.Hashes {
				if _, ok := blobs[h]; !ok {
					missing = append(missing, h)
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"missing": missing})
		case strings.HasPrefix(r.URL.Path, "/api/lanes/blobs/") && r.Method == http.MethodPut:
			sha := strings.TrimPrefix(r.URL.Path, "/api/lanes/blobs/")
			var buf bytes.Buffer
			_, _ = buf.ReadFrom(r.Body)
			blobs[sha] = buf.Bytes()
			_, _ = w.Write([]byte(`{"ok":true}`))
		case r.URL.Path == "/api/lanes/test" && r.Method == http.MethodPost:
			_, _ = w.Write([]byte(`{"ok":true,"lane":"test"}`))
		case r.URL.Path == "/api/lanes/promote" && r.Method == http.MethodPost:
			promotedRev = 2
			_, _ = w.Write([]byte(`{"ok":true,"rev":2}`))
		case r.URL.Path == "/api/lanes/rollback" && r.Method == http.MethodPost:
			var body struct {
				Rev int `json:"rev"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			rolledBackRev = body.Rev
			_, _ = w.Write([]byte(`{"ok":true,"active_rev":1}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Isolate home & token dir so we never touch user's real token files.
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)
	tokFile := filepath.Join(tmpHome, "tok.txt")

	// 1. PKCE login round-trip
	var out, errBuf bytes.Buffer
	if code := runAuthLogin([]string{"--url", srv.URL, "--poll-interval", "10ms", "timcash@gmail.com"}, &out, &errBuf); code != 0 {
		t.Fatalf("auth login code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "DT-ABCD") || !strings.Contains(out.String(), "timcash@gmail.com") {
		t.Fatalf("unexpected auth login output: %s", out.String())
	}

	if err := os.WriteFile(tokFile, []byte(storedToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. auth whoami
	out.Reset()
	errBuf.Reset()
	if code := runAuthWhoami([]string{"--url", srv.URL, "--token-file", tokFile}, &out, &errBuf); code != 0 {
		t.Fatalf("auth whoami code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "superuser:   true") {
		t.Fatalf("unexpected whoami output: %s", out.String())
	}

	// 3. pushDistToTestLane uploads content-addressed blobs cleanly
	fakeRoot := t.TempDir()
	distDir := filepath.Join(fakeRoot, "registry", "dist")
	if err := os.MkdirAll(distDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(distDir, "index.html"), []byte("<html>ok</html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := pushDistToTestLane(fakeRoot, srv.URL, storedToken, "test msg", true, &out, &errBuf); err != nil {
		t.Fatalf("pushDistToTestLane failed: %v", err)
	}
	if len(blobs) != 1 || !strings.Contains(out.String(), "1 new blob(s) uploaded") {
		t.Fatalf("expected 1 uploaded blob, got blobs=%d out=%s", len(blobs), out.String())
	}

	// 4. promote & rollback
	out.Reset()
	if err := runPromote([]string{"--url", srv.URL, "--token-file", tokFile, "ship it"}, &out, &errBuf); err != nil {
		t.Fatalf("runPromote failed: %v", err)
	}
	if promotedRev != 2 {
		t.Fatalf("promotedRev = %d, want 2", promotedRev)
	}
	out.Reset()
	if err := runRollback([]string{"--url", srv.URL, "--token-file", tokFile, "--rev", "1"}, &out, &errBuf); err != nil {
		t.Fatalf("runRollback failed: %v", err)
	}
	if rolledBackRev != 1 {
		t.Fatalf("rolledBackRev = %d, want 1", rolledBackRev)
	}
}
