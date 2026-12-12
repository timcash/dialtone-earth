// Command dialtone-auth is the zero-GitHub, dialtone.earth-native auth & vault
// plugin for Dialtone (`dialtone auth ...`). It replaces the standalone
// timcash/auth CLI and auth.dialtone.earth/vault.dialtone.earth Workers with
// direct dialtone.earth Edge APIs (/api/grants/* and /api/vault/*).
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultHubURL    = "https://dialtone.earth"
	authboxMagic     = "AUTHBOX1\n"
	authboxPubPrefix = "authpub1_"
	authboxSecPrefix = "authsec1_"
	authboxHKDFInfo  = "timcash-authbox-v1"
	authboxAAD       = "AUTHBOX1"
	grantLeaseSchema = "dialtone.grant.lease.v1"
	pluginVersion    = "0.1.0"
)

type pluginConfig struct {
	HubURL    string `json:"hub_url"`
	Channel   string `json:"channel"`
	NodeName  string `json:"node_name"`
	VaultPub  string `json:"vault_pubkey,omitempty"`
	KeyPath   string `json:"vault_key_path,omitempty"`
	UpdatedAt string `json:"updated_at"`
}

type signedGrantLease struct {
	Schema         string `json:"schema"`
	GrantID        string `json:"grant_id"`
	NodeID         string `json:"node_id"`
	NodeName       string `json:"node_name"`
	Channel        string `json:"channel"`
	GrantType      string `json:"grant_type"`
	Scope          string `json:"scope"`
	IssuedAtUnix   int64  `json:"issued_at_unix"`
	ExpiresAtUnix  int64  `json:"expires_at_unix"`
	Approver       string `json:"approver"`
	ApproverPubkey string `json:"approver_pubkey"`
	Signature      string `json:"signature"`
}

func defaultStateDir() string {
	if v := strings.TrimSpace(os.Getenv("DIALTONE_STATE_DIR")); v != "" {
		return filepath.Join(v, "auth")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".dialtone", "auth")
}

func generateX25519Keypair() (priv *ecdh.PrivateKey, pubStr, secStr string, err error) {
	priv, err = ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", "", err
	}
	pubStr = authboxPubPrefix + base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	secStr = authboxSecPrefix + base64.RawURLEncoding.EncodeToString(priv.Bytes())
	return priv, pubStr, secStr, nil
}

func parseAuthPub(s string) (*ecdh.PublicKey, []byte, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, authboxPubPrefix) {
		return nil, nil, errors.New("public key must start with authpub1_")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, authboxPubPrefix))
	if err != nil || len(raw) != 32 {
		return nil, nil, errors.New("invalid authpub1_ public key")
	}
	pk, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return nil, nil, err
	}
	return pk, raw, nil
}

func parseAuthSec(s string) (*ecdh.PrivateKey, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, authboxSecPrefix) {
		return nil, errors.New("private key must start with authsec1_")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, authboxSecPrefix))
	if err != nil || len(raw) != 32 {
		return nil, errors.New("invalid authsec1_ private key")
	}
	return ecdh.X25519().NewPrivateKey(raw)
}

// sealAuthBox1 produces the exact binary AUTHBOX1 envelope wire-compatible with
// dialtone.earth/registry/worker/grants.ts and dialtone/src/lease.rs:
//
//	"AUTHBOX1\n" (9B) || ephPub (32B) || nonce (12B) || AES-256-GCM(ct || tag)
func sealAuthBox1(recipientAuthPub string, plaintext []byte) ([]byte, error) {
	peerPub, peerPubRaw, err := parseAuthPub(recipientAuthPub)
	if err != nil {
		return nil, err
	}
	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ephPubRaw := ephPriv.PublicKey().Bytes()
	shared, err := ephPriv.ECDH(peerPub)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, 64)
	copy(salt[:32], ephPubRaw)
	copy(salt[32:], peerPubRaw)
	aesKey, err := hkdf.Key(sha256.New, shared, salt, authboxHKDFInfo, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	ct := aead.Seal(nil, nonce, plaintext, []byte(authboxAAD))
	out := make([]byte, 0, len(authboxMagic)+32+12+len(ct))
	out = append(out, authboxMagic...)
	out = append(out, ephPubRaw...)
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

// openAuthBox1 decrypts a binary AUTHBOX1 envelope using the recipient's X25519 private key.
func openAuthBox1(recipientPriv *ecdh.PrivateKey, box []byte) ([]byte, error) {
	headerLen := len(authboxMagic) + 32 + 12
	if len(box) < headerLen+16 || !bytes.HasPrefix(box, []byte(authboxMagic)) {
		return nil, errors.New("invalid AUTHBOX1 envelope header or length")
	}
	ephPubRaw := box[len(authboxMagic) : len(authboxMagic)+32]
	nonce := box[len(authboxMagic)+32 : headerLen]
	ct := box[headerLen:]
	ephPub, err := ecdh.X25519().NewPublicKey(ephPubRaw)
	if err != nil {
		return nil, err
	}
	shared, err := recipientPriv.ECDH(ephPub)
	if err != nil {
		return nil, err
	}
	recipientPubRaw := recipientPriv.PublicKey().Bytes()
	salt := make([]byte, 64)
	copy(salt[:32], ephPubRaw)
	copy(salt[32:], recipientPubRaw)
	aesKey, err := hkdf.Key(sha256.New, shared, salt, authboxHKDFInfo, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, nonce, ct, []byte(authboxAAD))
	if err != nil {
		return nil, errors.New("AUTHBOX1 decryption failed")
	}
	return plain, nil
}

func canonicalGrantLeaseMessage(l signedGrantLease) string {
	return strings.Join([]string{
		l.Schema,
		l.GrantID,
		l.NodeID,
		l.NodeName,
		l.Channel,
		l.GrantType,
		l.Scope,
		fmt.Sprintf("%d", l.IssuedAtUnix),
		fmt.Sprintf("%d", l.ExpiresAtUnix),
		l.Approver,
		l.ApproverPubkey,
	}, "\n")
}

func verifyGrantLease(l signedGrantLease, expectedPubkey string, nowUnix int64) error {
	if l.Schema != grantLeaseSchema {
		return fmt.Errorf("unsupported grant lease schema %q", l.Schema)
	}
	if l.ExpiresAtUnix <= nowUnix {
		return fmt.Errorf("grant lease %q expired", l.GrantID)
	}
	if expectedPubkey != "" && !strings.EqualFold(l.ApproverPubkey, strings.TrimSpace(expectedPubkey)) {
		return fmt.Errorf("approver_pubkey %q does not match expected %q", l.ApproverPubkey, expectedPubkey)
	}
	pubHex := strings.TrimPrefix(l.ApproverPubkey, "ed25519:")
	pubBytes, err := hex.DecodeString(pubHex)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return errors.New("invalid approver_pubkey")
	}
	sigBytes, err := hex.DecodeString(strings.TrimSpace(l.Signature))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return errors.New("invalid lease signature")
	}
	if !ed25519.Verify(ed25519.PublicKey(pubBytes), []byte(canonicalGrantLeaseMessage(l)), sigBytes) {
		return errors.New("grant lease Ed25519 signature verification failed")
	}
	return nil
}

func writeFile0600(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func loadConfig(stateDir string) pluginConfig {
	cfg := pluginConfig{
		HubURL:  defaultHubURL,
		Channel: "metal",
		KeyPath: filepath.Join(stateDir, "vault.key"),
	}
	if envHub := strings.TrimSpace(os.Getenv("DIALTONE_GRANTS_HUB_URL")); envHub != "" {
		cfg.HubURL = strings.TrimRight(envHub, "/")
	}
	if raw, err := os.ReadFile(filepath.Join(stateDir, "config.json")); err == nil {
		_ = json.Unmarshal(raw, &cfg)
	}
	if cfg.NodeName == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			cfg.NodeName = h
		} else {
			cfg.NodeName = "dialtone-node"
		}
	}
	return cfg
}

func ownerBearerToken(explicit string) string {
	for _, v := range []string{
		explicit,
		os.Getenv("DIALTONE_OWNER_TOKEN"),
		os.Getenv("LIVE_CONTROL_TOKEN"),
	} {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func httpClient() *http.Client {
	return &http.Client{Timeout: 30 * time.Second}
}

func randomPKCE() (verifier, challenge string, err error) {
	raw := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", "", err
	}
	verifier = hex.EncodeToString(raw)
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge, nil
}

func resolveNodeID() string {
	if id := strings.TrimSpace(os.Getenv("DIALTONE_NODE_ID")); len(id) == 64 {
		return strings.ToLower(id)
	}
	// Deterministic fallback hex ID if invoked outside a running dialtone daemon.
	raw := make([]byte, 32)
	_, _ = io.ReadFull(rand.Reader, raw)
	return hex.EncodeToString(raw)
}

func runInit(args []string, stateDir string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	hubURL := fs.String("hub", defaultHubURL, "dialtone.earth hub URL")
	channel := fs.String("channel", "metal", "default channel")
	nodeName := fs.String("node", "", "node name")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	keyPath := filepath.Join(stateDir, "vault.key")
	var pubStr string
	if raw, err := os.ReadFile(keyPath); err == nil {
		priv, err := parseAuthSec(string(raw))
		if err != nil {
			fmt.Fprintf(stderr, "dialtone auth init: existing vault.key invalid: %v\n", err)
			return 1
		}
		pubStr = authboxPubPrefix + base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	} else {
		_, p, s, err := generateX25519Keypair()
		if err != nil {
			fmt.Fprintf(stderr, "dialtone auth init: keygen: %v\n", err)
			return 1
		}
		if err := writeFile0600(keyPath, []byte(s+"\n")); err != nil {
			fmt.Fprintf(stderr, "dialtone auth init: write vault.key: %v\n", err)
			return 1
		}
		pubStr = p
	}
	n := strings.TrimSpace(*nodeName)
	if n == "" {
		n, _ = os.Hostname()
	}
	cfg := pluginConfig{
		HubURL:    strings.TrimRight(strings.TrimSpace(*hubURL), "/"),
		Channel:   strings.TrimSpace(*channel),
		NodeName:  n,
		VaultPub:  pubStr,
		KeyPath:   keyPath,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	rawCfg, _ := json.MarshalIndent(cfg, "", "  ")
	if err := writeFile0600(filepath.Join(stateDir, "config.json"), append(rawCfg, '\n')); err != nil {
		fmt.Fprintf(stderr, "dialtone auth init: write config.json: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "initialized dialtone auth plugin (hub=%s, vault_pubkey=%s)\n", cfg.HubURL, cfg.VaultPub)
	return 0
}

func runVaultList(args []string, stateDir string, stdout, stderr io.Writer) int {
	cfg := loadConfig(stateDir)
	fs := flag.NewFlagSet("vault list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	hubURL := fs.String("hub", cfg.HubURL, "dialtone.earth hub URL")
	token := fs.String("token", "", "owner bearer token (default: DIALTONE_OWNER_TOKEN)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	tok := ownerBearerToken(*token)
	if tok == "" {
		fmt.Fprintln(stderr, "dialtone auth vault list: set DIALTONE_OWNER_TOKEN or --token")
		return 1
	}
	req, _ := http.NewRequest(http.MethodGet, strings.TrimRight(*hubURL, "/")+"/api/vault/services", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("User-Agent", "dialtone-auth/"+pluginVersion)
	resp, err := httpClient().Do(req)
	if err != nil {
		fmt.Fprintf(stderr, "dialtone auth vault list: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(stderr, "dialtone auth vault list (%d): %s\n", resp.StatusCode, strings.TrimSpace(string(body)))
		return 1
	}
	_, _ = stdout.Write(body)
	if len(body) == 0 || body[len(body)-1] != '\n' {
		fmt.Fprintln(stdout)
	}
	return 0
}

func runVaultPush(args []string, stateDir string, stdout, stderr io.Writer) int {
	cfg := loadConfig(stateDir)
	fs := flag.NewFlagSet("vault push", flag.ContinueOnError)
	fs.SetOutput(stderr)
	hubURL := fs.String("hub", cfg.HubURL, "dialtone.earth hub URL")
	token := fs.String("token", "", "owner bearer token (default: DIALTONE_OWNER_TOKEN)")
	vaultPub := fs.String("pubkey", cfg.VaultPub, "recipient authpub1_ public key")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 2 {
		fmt.Fprintln(stderr, "usage: dialtone auth vault push [--hub <url>] [--pubkey <authpub1_...>] <service> <file>")
		return 2
	}
	service := strings.TrimSpace(fs.Arg(0))
	filePath := strings.TrimSpace(fs.Arg(1))
	tok := ownerBearerToken(*token)
	if tok == "" {
		fmt.Fprintln(stderr, "dialtone auth vault push: set DIALTONE_OWNER_TOKEN or --token")
		return 1
	}
	if strings.TrimSpace(*vaultPub) == "" {
		fmt.Fprintln(stderr, "dialtone auth vault push: run `dialtone auth init` or pass --pubkey")
		return 1
	}
	plaintext, err := os.ReadFile(filePath)
	if err != nil {
		fmt.Fprintf(stderr, "dialtone auth vault push: read %s: %v\n", filePath, err)
		return 1
	}
	sealed, err := sealAuthBox1(*vaultPub, plaintext)
	if err != nil {
		fmt.Fprintf(stderr, "dialtone auth vault push: seal AUTHBOX1: %v\n", err)
		return 1
	}
	url := strings.TrimRight(*hubURL, "/") + "/api/vault/blobs/" + service
	req, _ := http.NewRequest(http.MethodPut, url, bytes.NewReader(sealed))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("User-Agent", "dialtone-auth/"+pluginVersion)
	resp, err := httpClient().Do(req)
	if err != nil {
		fmt.Fprintf(stderr, "dialtone auth vault push: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(stderr, "dialtone auth vault push (%d): %s\n", resp.StatusCode, strings.TrimSpace(string(body)))
		return 1
	}
	fmt.Fprintf(stdout, "uploaded encrypted AUTHBOX1 blob for service=%s (%d bytes)\n", service, len(sealed))
	return 0
}

func runVaultPull(args []string, stateDir string, stdout, stderr io.Writer) int {
	cfg := loadConfig(stateDir)
	fs := flag.NewFlagSet("vault pull", flag.ContinueOnError)
	fs.SetOutput(stderr)
	hubURL := fs.String("hub", cfg.HubURL, "dialtone.earth hub URL")
	channel := fs.String("channel", cfg.Channel, "channel slug")
	nodeName := fs.String("node", cfg.NodeName, "node name")
	outPath := fs.String("out", "", "output file path (mode 0600)")
	ttlSec := fs.Int("ttl", 900, "lease TTL seconds")
	timeoutSec := fs.Int("timeout", 600, "approval wait timeout seconds")
	unsealLocal := fs.Bool("unseal", true, "also decrypt inner client AUTHBOX1 if local vault.key exists")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: dialtone auth vault pull [--hub <url>] [--out <file>] <service>")
		return 2
	}
	service := strings.TrimSpace(fs.Arg(0))
	hub := strings.TrimRight(strings.TrimSpace(*hubURL), "/")
	client := httpClient()

	// Fetch pinned pubkey if configured.
	var expectedPub string
	if pkReq, err := http.NewRequest(http.MethodGet, hub+"/api/grants/pubkey", nil); err == nil {
		pkReq.Header.Set("User-Agent", "dialtone-auth/"+pluginVersion)
		if pkResp, err := client.Do(pkReq); err == nil {
			var pkBody struct {
				Pubkey string `json:"pubkey"`
			}
			_ = json.NewDecoder(pkResp.Body).Decode(&pkBody)
			pkResp.Body.Close()
			expectedPub = pkBody.Pubkey
		}
	}

	ephPriv, ephPub, _, err := generateX25519Keypair()
	if err != nil {
		fmt.Fprintf(stderr, "dialtone auth vault pull: keygen: %v\n", err)
		return 1
	}
	verifier, challenge, err := randomPKCE()
	if err != nil {
		fmt.Fprintf(stderr, "dialtone auth vault pull: pkce: %v\n", err)
		return 1
	}
	reqPayload, _ := json.Marshal(map[string]any{
		"node_id":        resolveNodeID(),
		"node_name":      *nodeName,
		"channel":        *channel,
		"grant_type":     "vault_box",
		"scope":          "vault:" + service,
		"reason":         "dialtone auth vault pull " + service,
		"ttl_sec":        *ttlSec,
		"code_challenge": challenge,
		"x25519_pubkey":  ephPub,
	})
	req, _ := http.NewRequest(http.MethodPost, hub+"/api/grants/request", bytes.NewReader(reqPayload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "dialtone-auth/"+pluginVersion)
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(stderr, "dialtone auth vault pull: %v\n", err)
		return 1
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(stderr, "dialtone auth vault pull rejected (%d): %s\n", resp.StatusCode, strings.TrimSpace(string(body)))
		return 1
	}
	var reqRes struct {
		GrantID string `json:"grant_id"`
	}
	_ = json.Unmarshal(body, &reqRes)
	if reqRes.GrantID == "" {
		fmt.Fprintln(stderr, "dialtone auth vault pull: missing grant_id")
		return 1
	}
	fmt.Fprintf(stderr, "dialtone auth: approval email sent via %s (grant_id=%s, service=%s). Waiting for 1-tap confirmation...\n", hub, reqRes.GrantID, service)

	deadline := time.Now().Add(time.Duration(*timeoutSec) * time.Second)
	for time.Now().Before(deadline) {
		pollBody, _ := json.Marshal(map[string]string{
			"grant_id":      reqRes.GrantID,
			"code_verifier": verifier,
		})
		pReq, _ := http.NewRequest(http.MethodPost, hub+"/api/grants/poll", bytes.NewReader(pollBody))
		pReq.Header.Set("Content-Type", "application/json")
		pReq.Header.Set("User-Agent", "dialtone-auth/"+pluginVersion)
		pResp, err := client.Do(pReq)
		if err != nil {
			fmt.Fprintf(stderr, "dialtone auth vault pull poll: %v\n", err)
			return 1
		}
		pRaw, _ := io.ReadAll(pResp.Body)
		pResp.Body.Close()
		if pResp.StatusCode != http.StatusOK {
			fmt.Fprintf(stderr, "dialtone auth vault pull poll (%d): %s\n", pResp.StatusCode, strings.TrimSpace(string(pRaw)))
			return 1
		}
		var pr struct {
			Status           string            `json:"status"`
			ExpiresAt        string            `json:"expires_at"`
			Lease            *signedGrantLease `json:"lease"`
			SealedPayloadB64 string            `json:"sealed_payload_b64"`
		}
		_ = json.Unmarshal(pRaw, &pr)
		switch pr.Status {
		case "pending":
			time.Sleep(2 * time.Second)
			continue
		case "denied", "revoked":
			fmt.Fprintf(stderr, "dialtone auth vault pull: grant %s was %s\n", reqRes.GrantID, pr.Status)
			return 1
		case "approved":
			if pr.Lease != nil {
				if err := verifyGrantLease(*pr.Lease, expectedPub, time.Now().Unix()); err != nil {
					fmt.Fprintf(stderr, "dialtone auth vault pull: lease verification failed: %v\n", err)
					return 1
				}
			}
			sealedBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pr.SealedPayloadB64))
			if err != nil {
				fmt.Fprintf(stderr, "dialtone auth vault pull: decode sealed payload: %v\n", err)
				return 1
			}
			payload, err := openAuthBox1(ephPriv, sealedBytes)
			if err != nil {
				fmt.Fprintf(stderr, "dialtone auth vault pull: decrypt transport AUTHBOX1: %v\n", err)
				return 1
			}
			if *unsealLocal && bytes.HasPrefix(payload, []byte(authboxMagic)) {
				if keyRaw, err := os.ReadFile(cfg.KeyPath); err == nil {
					if localPriv, err := parseAuthSec(string(keyRaw)); err == nil {
						if inner, err := openAuthBox1(localPriv, payload); err == nil {
							payload = inner
						}
					}
				}
			}
			dest := strings.TrimSpace(*outPath)
			if dest == "" {
				dest = filepath.Join(stateDir, "pulled", service+".bin")
			}
			if err := writeFile0600(dest, payload); err != nil {
				fmt.Fprintf(stderr, "dialtone auth vault pull: write %s: %v\n", dest, err)
				return 1
			}
			fmt.Fprintf(stdout, "approved grant %s (service=%s, expires_at=%s, written=%s, bytes=%d)\n", reqRes.GrantID, service, pr.ExpiresAt, dest, len(payload))
			return 0
		default:
			fmt.Fprintf(stderr, "dialtone auth vault pull: unexpected status %q\n", pr.Status)
			return 1
		}
	}
	fmt.Fprintf(stderr, "dialtone auth vault pull: timed out waiting for approval (%s)\n", reqRes.GrantID)
	return 1
}

func runStatus(args []string, stateDir string, stdout, stderr io.Writer) int {
	cfg := loadConfig(stateDir)
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	hubURL := fs.String("hub", cfg.HubURL, "dialtone.earth hub URL")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	hub := strings.TrimRight(strings.TrimSpace(*hubURL), "/")
	pubStatus := "unconfigured"
	req, _ := http.NewRequest(http.MethodGet, hub+"/api/grants/pubkey", nil)
	req.Header.Set("User-Agent", "dialtone-auth/"+pluginVersion)
	if resp, err := httpClient().Do(req); err == nil {
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			var pk struct {
				Pubkey string `json:"pubkey"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&pk)
			if pk.Pubkey != "" {
				pubStatus = pk.Pubkey
			}
		} else {
			pubStatus = fmt.Sprintf("http-%d", resp.StatusCode)
		}
	}
	out, _ := json.MarshalIndent(map[string]any{
		"plugin":             "auth",
		"version":            pluginVersion,
		"hub_url":            hub,
		"channel":            cfg.Channel,
		"vault_pubkey":       cfg.VaultPub,
		"hub_signing_pubkey": pubStatus,
	}, "", "  ")
	fmt.Fprintln(stdout, string(out))
	return 0
}

func run(args []string, stateDir string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(stdout, "dialtone-auth — zero-GitHub, dialtone.earth-native auth & encrypted R2 vault plugin")
		fmt.Fprintln(stdout, "usage: dialtone auth <init|status|vault list|vault push|vault pull|version>")
		return 0
	}
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, "dialtone-auth "+pluginVersion)
		return 0
	case "init":
		return runInit(args[1:], stateDir, stdout, stderr)
	case "status":
		return runStatus(args[1:], stateDir, stdout, stderr)
	case "vault":
		if len(args) < 2 {
			fmt.Fprintln(stderr, "usage: dialtone auth vault <list|push|pull>")
			return 2
		}
		switch args[1] {
		case "list":
			return runVaultList(args[2:], stateDir, stdout, stderr)
		case "push":
			return runVaultPush(args[2:], stateDir, stdout, stderr)
		case "pull":
			return runVaultPull(args[2:], stateDir, stdout, stderr)
		default:
			fmt.Fprintf(stderr, "unknown vault subcommand %q\n", args[1])
			return 2
		}
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q (try: init, status, vault)\n", args[0])
		return 2
	}
}

func main() {
	os.Exit(run(os.Args[1:], defaultStateDir(), os.Stdout, os.Stderr))
}
