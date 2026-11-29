package logs

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const timeLayout = "2006-01-02T15:04:05.000-07:00"

var (
	reBearer      = regexp.MustCompile(`(?i)(authorization\s*:\s*bearer\s+|bearer\s+)[^\s"'` + "`" + `]+`)
	reCookie      = regexp.MustCompile(`(?i)(dialtone_session=)[^\s;,"'` + "`" + `]+`)
	reMagicLink   = regexp.MustCompile(`https?://[^\s"'` + "`" + `]*/auth/verify\?token=[^\s"'` + "`" + `&]+`)
	reGitHubToken = regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}\b`)
	reSSHKey      = regexp.MustCompile(`\b(ssh-(?:ed25519|rsa|dss)|ecdsa-sha2-nistp\d+)\s+[A-Za-z0-9+/=]{16,}(?:\s+\S+)?`)
	rePrivKeyPEM  = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	reSecretKV    = regexp.MustCompile(`(?i)\b(x-access-token|access_token|api_key|api_secret|password|passwd|secret_key|live_control_token)\s*[:=]\s*[^\s"'` + "`" + `]+`)
	reEmail       = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`)
)

// Redact strips credentials, tokens, cookies, private keys, and emails from log text.
func Redact(text string) string {
	s := text
	s = rePrivKeyPEM.ReplaceAllString(s, "[REDACTED_PRIVATE_KEY]")
	s = reMagicLink.ReplaceAllString(s, "[REDACTED_MAGIC_LINK]")
	s = reBearer.ReplaceAllString(s, "${1}[REDACTED]")
	s = reCookie.ReplaceAllString(s, "${1}[REDACTED]")
	s = reGitHubToken.ReplaceAllString(s, "[REDACTED]")
	s = reSSHKey.ReplaceAllString(s, "${1} [REDACTED]")
	s = reSecretKV.ReplaceAllString(s, "${1}=[REDACTED]")
	s = reEmail.ReplaceAllString(s, "[REDACTED_EMAIL]")
	return s
}

// RunLog records a single CLI test or command execution under <root>/logs/.
type RunLog struct {
	mu       sync.Mutex
	logsDir  string
	filePath string
	file     *os.File
	mirror   io.Writer
}

// SuiteSummary is written to logs/cli-test-latest.json after a test run.
type SuiteSummary struct {
	RunID       string         `json:"run_id"`
	StartedAt   string         `json:"started_at"`
	CompletedAt string         `json:"completed_at"`
	Status      string         `json:"status"`
	LogFile     string         `json:"log_file"`
	Steps       []StepOutcome  `json:"steps"`
}

// StepOutcome captures a single test suite step.
type StepOutcome struct {
	Name       string `json:"name"`
	Command    string `json:"command"`
	Status     string `json:"status"`
	DurationMS int64  `json:"duration_ms"`
	Error      string `json:"error,omitempty"`
}

// OpenRunLog creates <logsDir>/<prefix>-<utc-stamp>.log and mirrors lines to mirror if non-nil.
func OpenRunLog(logsDir, prefix string, mirror io.Writer) (*RunLog, error) {
	if err := os.MkdirAll(logsDir, 0o755); err != nil {
		return nil, fmt.Errorf("create logs dir: %w", err)
	}
	stamp := time.Now().UTC().Format("20060102T150405.000Z")
	stamp = strings.ReplaceAll(stamp, ".", "-")
	name := fmt.Sprintf("%s-%s.log", prefix, stamp)
	fullPath := filepath.Join(logsDir, name)
	f, err := os.OpenFile(fullPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return nil, fmt.Errorf("open log file: %w", err)
	}
	return &RunLog{
		logsDir:  logsDir,
		filePath: fullPath,
		file:     f,
		mirror:   mirror,
	}, nil
}

// Path returns the absolute path of the active log file.
func (l *RunLog) Path() string {
	return l.filePath
}

// Logf writes a redacted structured line to the log file and optional mirror writer.
func (l *RunLog) Logf(level, source, format string, args ...any) {
	msg := Redact(fmt.Sprintf(format, args...))
	msg = strings.ReplaceAll(msg, "\r\n", "\n")
	ts := time.Now().Format(timeLayout)
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, rawLine := range strings.Split(strings.TrimRight(msg, "\n"), "\n") {
		line := fmt.Sprintf("%s %s %s %s\n", ts, level, source, rawLine)
		_, _ = io.WriteString(l.file, line)
		if l.mirror != nil {
			_, _ = io.WriteString(l.mirror, line)
		}
	}
}

// LineWriter returns an io.Writer that logs each completed line at the given level and source.
func (l *RunLog) LineWriter(level, source string) *LineWriter {
	return &LineWriter{log: l, level: level, source: source}
}

// LineWriter buffers arbitrary stdout/stderr chunks into redacted structured log lines.
type LineWriter struct {
	mu     sync.Mutex
	log    *RunLog
	level  string
	source string
	buf    bytes.Buffer
}

func (w *LineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, b := range p {
		if b == '\n' {
			line := strings.TrimRight(w.buf.String(), "\r")
			w.buf.Reset()
			if strings.TrimSpace(line) != "" {
				w.log.Logf(w.level, w.source, "%s", line)
			}
			continue
		}
		w.buf.WriteByte(b)
	}
	return len(p), nil
}

// Flush emits any trailing buffered bytes as a final log line.
func (w *LineWriter) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	line := strings.TrimRight(w.buf.String(), "\r")
	w.buf.Reset()
	if strings.TrimSpace(line) != "" {
		w.log.Logf(w.level, w.source, "%s", line)
	}
}

// Close flushes and closes the underlying file, also updating <prefix>-latest.log.
func (l *RunLog) Close(latestName string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	if err != nil {
		return err
	}
	if strings.TrimSpace(latestName) != "" {
		if raw, readErr := os.ReadFile(l.filePath); readErr == nil {
			_ = os.WriteFile(filepath.Join(l.logsDir, latestName), raw, 0o644)
		}
	}
	return nil
}

// WriteSummary writes a redacted JSON test summary under logsDir.
func WriteSummary(logsDir, filename string, summary SuiteSummary) error {
	if err := os.MkdirAll(logsDir, 0o755); err != nil {
		return err
	}
	for i := range summary.Steps {
		summary.Steps[i].Error = Redact(summary.Steps[i].Error)
	}
	raw, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(logsDir, filename), append(raw, '\n'), 0o644)
}
