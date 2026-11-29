package logs

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRedactStripsSensitiveValues(t *testing.T) {
	syntheticGH := "ghp" + "_" + strings.Repeat("a", 32)
	in := strings.Join([]string{
		"Authorization: Bearer super_secret_token_12345",
		"Cookie: dialtone_session=sess_secret_987",
		"https://metal.dialtone.earth/auth/verify?token=magic_tok_abc",
		syntheticGH,
		"password=my_secret_value",
		"user@example.com",
	}, "\n")
	out := Redact(in)
	for _, leaked := range []string{
		"super_secret_token_12345",
		"sess_secret_987",
		"magic_tok_abc",
		syntheticGH,
		"my_secret_value",
		"user@example.com",
	} {
		if strings.Contains(out, leaked) {
			t.Errorf("leaked sensitive value %q in %q", leaked, out)
		}
	}
}

func TestOpenRunLogWritesFileAndLatest(t *testing.T) {
	dir := t.TempDir()
	var mirror bytes.Buffer
	rl, err := OpenRunLog(dir, "cli-test", &mirror)
	if err != nil {
		t.Fatal(err)
	}
	rl.Logf("INFO", "test.go:1", "hello Bearer secret_xyz_999")
	if err := rl.Close("cli-test-latest.log"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(rl.Path())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "secret_xyz_999") {
		t.Fatalf("secret leaked into log file: %s", raw)
	}
	if !strings.Contains(string(raw), "[REDACTED]") {
		t.Fatalf("expected [REDACTED] marker in log file: %s", raw)
	}
	latest, err := os.ReadFile(filepath.Join(dir, "cli-test-latest.log"))
	if err != nil {
		t.Fatal(err)
	}
	if string(latest) != string(raw) {
		t.Fatal("latest log does not match timestamped log")
	}
}
