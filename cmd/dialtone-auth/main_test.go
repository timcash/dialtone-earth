package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAuthBox1SealOpenAndTamper(t *testing.T) {
	priv, pubStr, secStr, err := generateX25519Keypair()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	parsedPriv, err := parseAuthSec(secStr)
	if err != nil {
		t.Fatalf("parseAuthSec: %v", err)
	}
	if !bytes.Equal(priv.Bytes(), parsedPriv.Bytes()) {
		t.Fatalf("private key roundtrip mismatch")
	}
	plain := []byte(`{"api_key":"secret-test-value"}`)
	box, err := sealAuthBox1(pubStr, plain)
	if err != nil {
		t.Fatalf("sealAuthBox1: %v", err)
	}
	if !bytes.HasPrefix(box, []byte(authboxMagic)) {
		t.Fatalf("missing AUTHBOX1 header")
	}
	got, err := openAuthBox1(parsedPriv, box)
	if err != nil {
		t.Fatalf("openAuthBox1: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("plaintext mismatch: got %q want %q", got, plain)
	}
	// Tampering ciphertext must fail closed.
	box[len(box)-1] ^= 0xff
	if _, err := openAuthBox1(parsedPriv, box); err == nil {
		t.Fatalf("expected tamper error")
	}
}

func TestVaultPushListAnd1TapPullRoundtrip(t *testing.T) {
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 keygen: %v", err)
	}
	pubStr := "ed25519:" + hex.EncodeToString(edPub)
	storedBlobs := map[string][]byte{}
	pending := map[string]struct {
		challenge string
		ephPub    string
		scope     string
		nodeID    string
		nodeName  string
		channel   string
	}{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/grants/pubkey":
			_ = json.NewEncoder(w).Encode(map[string]string{"pubkey": pubStr, "schema": grantLeaseSchema})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/vault/blobs/"):
			if r.Header.Get("Authorization") != "Bearer test-owner-token" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			svc := strings.TrimPrefix(r.URL.Path, "/api/vault/blobs/")
			raw, _ := io.ReadAll(r.Body)
			storedBlobs[svc] = raw
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "service": svc, "bytes": len(raw)})
		case r.Method == http.MethodGet && r.URL.Path == "/api/vault/services":
			if r.Header.Get("Authorization") != "Bearer test-owner-token" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			svcs := make([]map[string]any, 0, len(storedBlobs))
			for k, v := range storedBlobs {
				svcs = append(svcs, map[string]any{"service": k, "bytes": len(v)})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"services": svcs})
		case r.Method == http.MethodPost && r.URL.Path == "/api/grants/request":
			var body struct {
				NodeID        string `json:"node_id"`
				NodeName      string `json:"node_name"`
				Channel       string `json:"channel"`
				Scope         string `json:"scope"`
				CodeChallenge string `json:"code_challenge"`
				X25519Pubkey  string `json:"x25519_pubkey"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			pending["gr_test_vault_1"] = struct {
				challenge string
				ephPub    string
				scope     string
				nodeID    string
				nodeName  string
				channel   string
			}{body.CodeChallenge, body.X25519Pubkey, body.Scope, body.NodeID, body.NodeName, body.Channel}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "grant_id": "gr_test_vault_1", "status": "pending"})
		case r.Method == http.MethodPost && r.URL.Path == "/api/grants/poll":
			var body struct {
				GrantID      string `json:"grant_id"`
				CodeVerifier string `json:"code_verifier"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			rec, ok := pending[body.GrantID]
			if !ok {
				http.Error(w, `{"status":"expired"}`, http.StatusNotFound)
				return
			}
			sum := sha256.Sum256([]byte(body.CodeVerifier))
			if base64.RawURLEncoding.EncodeToString(sum[:]) != rec.challenge {
				http.Error(w, "bad verifier", http.StatusUnauthorized)
				return
			}
			svc := strings.TrimPrefix(rec.scope, "vault:")
			sealed, err := sealAuthBox1(rec.ephPub, storedBlobs[svc])
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			now := time.Now().Unix()
			lease := signedGrantLease{
				Schema:         grantLeaseSchema,
				GrantID:        body.GrantID,
				NodeID:         rec.nodeID,
				NodeName:       rec.nodeName,
				Channel:        rec.channel,
				GrantType:      "vault_box",
				Scope:          rec.scope,
				IssuedAtUnix:   now,
				ExpiresAtUnix:  now + 600,
				Approver:       "timcash@gmail.com",
				ApproverPubkey: pubStr,
			}
			sig := ed25519.Sign(edPriv, []byte(canonicalGrantLeaseMessage(lease)))
			lease.Signature = hex.EncodeToString(sig)
			delete(pending, body.GrantID)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":             "approved",
				"grant_id":           body.GrantID,
				"expires_at":         time.Unix(now+600, 0).UTC().Format(time.RFC3339),
				"lease":              lease,
				"sealed_payload_b64": base64.StdEncoding.EncodeToString(sealed),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	stateDir := t.TempDir()
	var stdout, stderr bytes.Buffer

	// 1. init
	if code := run([]string{"init", "--hub", srv.URL, "--node", "test-vm"}, stateDir, &stdout, &stderr); code != 0 {
		t.Fatalf("init failed (%d): %s", code, stderr.String())
	}

	// 2. vault push (encrypts client-side before upload!)
	secretText := "top-secret-service-credential-never-echoed"
	srcFile := filepath.Join(t.TempDir(), "openai.key")
	if err := os.WriteFile(srcFile, []byte(secretText), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"vault", "push", "--hub", srv.URL, "--token", "test-owner-token", "openai", srcFile}, stateDir, &stdout, &stderr); code != 0 {
		t.Fatalf("vault push failed (%d): %s", code, stderr.String())
	}
	if strings.Contains(stdout.String()+stderr.String(), secretText) {
		t.Fatalf("secret leaked in stdout/stderr")
	}
	if bytes.Contains(storedBlobs["openai"], []byte(secretText)) {
		t.Fatalf("vault push uploaded plaintext instead of AUTHBOX1 ciphertext")
	}

	// 3. vault list
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"vault", "list", "--hub", srv.URL, "--token", "test-owner-token"}, stateDir, &stdout, &stderr); code != 0 {
		t.Fatalf("vault list failed (%d): %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"openai"`) {
		t.Fatalf("vault list missing openai: %s", stdout.String())
	}

	// 4. vault pull (1-tap approval -> Ed25519 verify -> transport + client AUTHBOX1 decrypt -> 0600 file, zero echo)
	outFile := filepath.Join(t.TempDir(), "pulled-openai.key")
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"vault", "pull", "--hub", srv.URL, "--out", outFile, "openai"}, stateDir, &stdout, &stderr); code != 0 {
		t.Fatalf("vault pull failed (%d): %s", code, stderr.String())
	}
	if strings.Contains(stdout.String()+stderr.String(), secretText) {
		t.Fatalf("secret leaked during vault pull")
	}
	gotBytes, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read pulled file: %v", err)
	}
	if string(gotBytes) != secretText {
		t.Fatalf("pulled secret mismatch: got %q want %q", string(gotBytes), secretText)
	}
	fi, err := os.Stat(outFile)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected mode 0600, got %v (err=%v)", fi.Mode().Perm(), err)
	}
}
