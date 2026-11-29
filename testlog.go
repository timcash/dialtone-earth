package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	// timLogTimestampLayout formats local timestamps with milliseconds and numeric UTC offset,
	// e.g. 2026-11-28T18:33:51.519-08:00.
	timLogTimestampLayout = "2006-01-02T15:04:05.000-07:00"

	// testSkipExitCode is returned by child QA scripts (e.g. qa-live-browser.mjs)
	// when a precondition is missing on the host so the Go test cleanly skips.
	testSkipExitCode = 77
)

var (
	// timLogLineRe matches one event line in Tim's structured log format:
	// <RFC3339 timestamp with ms and offset> <LEVEL> <file:line> <message>
	timLogLineRe = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}(?:[+-]\d{2}:\d{2}|Z)) (DEBUG|INFO|WARN|ERROR) ([A-Za-z0-9_./-]+:\d+) (.+)$`)

	// strictTimLogLineRe enforces numeric UTC offset ([+-]HH:MM) and non-space file:line
	// for every runner console line.
	strictTimLogLineRe = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}[+-]\d\d:\d\d (DEBUG|INFO|WARN|ERROR) [^ ]+:\d+ .+$`)

	// consoleSourceLineRe checks that a source token has no whitespace and ends in :line.
	consoleSourceLineRe = regexp.MustCompile(`^[^ ]+:\d+$`)

	// goTestLogPrefixRe matches Go's testing.T.Log / T.Skip / T.Error indentation prefix.
	goTestLogPrefixRe = regexp.MustCompile(`^\s*([A-Za-z0-9_.-]+\.go:\d+):\s*(.*)$`)

	// testMagicLinkURLRe redacts single-use magic-link verify URLs in logs.
	testMagicLinkURLRe = regexp.MustCompile(`(?i)https?://[^\s"'` + "`" + `]+/auth/verify\?[^\s"'` + "`" + `]+`)

	// testQuerySecretRe redacts token/session/sig/key query parameters in URLs.
	testQuerySecretRe = regexp.MustCompile(`(?i)([?&](?:token|session|session_id|sig|signature|key|code|secret|auth)=)([^&\s"'` + "`" + `]+)`)

	// testSessionCookieRe redacts session cookies even without Cookie: header prefix.
	testSessionCookieRe = regexp.MustCompile(`(?i)\b(dialtone_session|cf_authorization|session_id)=([^;\s"'` + "`" + `]+)`)

	// testEmailRe matches email addresses so non-owner emails can be redacted from logs.
	testEmailRe = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`)

	// testGoBannerPassFailRe matches Go's --- PASS/FAIL/SKIP summary lines.
	testGoBannerResultRe = regexp.MustCompile(`^---\s+(PASS|FAIL|SKIP):\s+(\S+)\s+\(([\d.]+)s\)$`)
	testGoBannerRunRe    = regexp.MustCompile(`^===\s+RUN\s+(\S+)$`)
)

var mojibakeReplacer = strings.NewReplacer(
	"\u00e2\u20ac\u201d", "--", // UTF-8 em-dash read as Windows-1252
	"\u00e2\u20ac\u201c", "-", // UTF-8 en-dash read as Windows-1252
	"\u00e2\u20ac\u00a6", "...", // UTF-8 ellipsis read as Windows-1252
	"\u00c2\u00b7", "-", // UTF-8 middle dot read as Windows-1252
	"\u00e2\u0153\u201d", "ok", // UTF-8 heavy checkmark mojibake
	"\u00e2\u0153\u2013", "FAIL", // UTF-8 heavy cross mojibake
	"\u00e2\u201e\u00b9", "info", // UTF-8 info symbol mojibake
	"\u00e2\u2020\u2019", "->", // UTF-8 arrow mojibake
	"\u2014", "--",
	"\u2013", "-",
	"\u00b7", "-",
	"\u2026", "...",
	"\u2714", "ok",
	"\u2716", "FAIL",
	"\u2139", "info",
	"\u2192", "->",
	"\u25c0", "<",
	"\u25b6", ">",
)

// sanitizeTestLogText normalizes whitespace and replaces non-ASCII punctuation or
// Windows-1252 mojibake with clean single-line ASCII.
func sanitizeTestLogText(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = mojibakeReplacer.Replace(s)
	return strings.TrimSpace(s)
}

func testLogOwnerEmail() string {
	if v := strings.TrimSpace(os.Getenv("OWNER_EMAIL")); v != "" {
		return strings.ToLower(v)
	}
	return "timcash@gmail.com"
}

// redactTestLogText scrubs tokens, cookies, sessions, magic-link URLs, keys,
// and non-owner emails before anything is written to a test log file.
func redactTestLogText(input string) string {
	if input == "" {
		return ""
	}
	out, _ := RedactDiagText(input)
	out = testMagicLinkURLRe.ReplaceAllString(out, "[REDACTED_MAGIC_LINK]")
	out = testQuerySecretRe.ReplaceAllString(out, "${1}[REDACTED]")
	out = testSessionCookieRe.ReplaceAllString(out, "${1}=[REDACTED]")
	owner := testLogOwnerEmail()
	out = testEmailRe.ReplaceAllStringFunc(out, func(addr string) string {
		if strings.EqualFold(addr, owner) {
			return addr
		}
		return "[REDACTED_EMAIL]"
	})
	return out
}

// normalizeLogSourcePath strips absolute repo root prefixes so file:line values
// stay portable and never leak local user directories.
func normalizeLogSourcePath(root, file string) string {
	file = strings.ReplaceAll(strings.TrimSpace(file), "\\", "/")
	if file == "" {
		return "test:0"
	}
	if root != "" {
		rootSlash := strings.TrimSuffix(strings.ReplaceAll(root, "\\", "/"), "/")
		rootNoDrive := rootSlash
		if len(rootNoDrive) >= 2 && rootNoDrive[1] == ':' {
			rootNoDrive = strings.TrimPrefix(rootNoDrive[2:], "/")
		}
		file = strings.TrimPrefix(file, rootSlash+"/")
		file = strings.TrimPrefix(file, rootNoDrive+"/")
		// Case-insensitive prefix check for Windows drive paths.
		if len(file) > len(rootSlash)+1 && strings.EqualFold(file[:len(rootSlash)+1], rootSlash+"/") {
			file = file[len(rootSlash)+1:]
		}
	}
	// Never emit an absolute OS path in a source location.
	if strings.HasPrefix(file, "/") || (len(file) >= 2 && file[1] == ':') {
		file = filepath.Base(file)
	}
	file = strings.ReplaceAll(file, " ", "_")
	return file
}

// callerFileLine returns the repo-relative file:line of the caller `skip` frames up.
func callerFileLine(skip int) string {
	_, file, line, ok := runtime.Caller(skip)
	if !ok || line <= 0 {
		return "test:0"
	}
	root, _ := projectRoot()
	rel := normalizeLogSourcePath(root, file)
	return fmt.Sprintf("%s:%d", rel, line)
}

func formatTimLogTimestamp(t time.Time) string {
	if t.IsZero() {
		t = time.Now()
	}
	return t.In(time.Local).Format(timLogTimestampLayout)
}

func normalizeLogLevel(level string) string {
	switch strings.ToUpper(strings.TrimSpace(level)) {
	case "DEBUG":
		return "DEBUG"
	case "WARN", "WARNING":
		return "WARN"
	case "ERROR", "FAIL", "FATAL":
		return "ERROR"
	default:
		return "INFO"
	}
}

func formatTimLogLine(t time.Time, level, source, message string) string {
	ts := formatTimLogTimestamp(t)
	lvl := normalizeLogLevel(level)
	src := strings.TrimSpace(source)
	if src == "" {
		src = "test:0"
	}
	msg := redactTestLogText(sanitizeTestLogText(message))
	if msg == "" {
		return ""
	}
	return fmt.Sprintf("%s %s %s %s", ts, lvl, src, msg)
}

// testStepLogger emits structured lines in Tim's format from Go tests using
// runtime.Caller so each event carries the exact file:line that ran or failed.
type testStepLogger struct {
	t       *testing.T
	started time.Time
	origin  string
}

func newTestLogger(t *testing.T) *testStepLogger {
	t.Helper()
	return &testStepLogger{
		t:       t,
		started: time.Now(),
		origin:  callerFileLine(2),
	}
}

func (l *testStepLogger) emit(level, source, format string, args ...any) {
	l.t.Helper()
	msg := format
	if len(args) > 0 {
		msg = fmt.Sprintf(format, args...)
	}
	line := formatTimLogLine(time.Now(), level, source, msg)
	if line != "" {
		l.t.Log(line)
	}
}

func (l *testStepLogger) Debug(format string, args ...any) {
	l.t.Helper()
	l.emit("DEBUG", callerFileLine(2), format, args...)
}

func (l *testStepLogger) Info(format string, args ...any) {
	l.t.Helper()
	l.emit("INFO", callerFileLine(2), format, args...)
}

func (l *testStepLogger) Warn(format string, args ...any) {
	l.t.Helper()
	l.emit("WARN", callerFileLine(2), format, args...)
}

func (l *testStepLogger) Error(format string, args ...any) {
	l.t.Helper()
	l.emit("ERROR", callerFileLine(2), format, args...)
}

func (l *testStepLogger) Failf(format string, args ...any) {
	l.t.Helper()
	l.emit("ERROR", callerFileLine(2), format, args...)
	l.t.FailNow()
}

func (l *testStepLogger) Skip(reason string) {
	l.t.Helper()
	totalMs := time.Since(l.started).Milliseconds()
	l.emit("WARN", callerFileLine(2), "skip: %s total_ms=%d", reason, totalMs)
	l.t.SkipNow()
}

func (l *testStepLogger) Done(detail string) {
	l.t.Helper()
	totalMs := time.Since(l.started).Milliseconds()
	if strings.TrimSpace(detail) == "" {
		l.emit("INFO", callerFileLine(2), "step=summary status=ok total_ms=%d", totalMs)
		return
	}
	l.emit("INFO", callerFileLine(2), "step=summary %s total_ms=%d", detail, totalMs)
}

func normalizeConsoleSource(source string) string {
	src := strings.ReplaceAll(strings.TrimSpace(source), " ", "_")
	if consoleSourceLineRe.MatchString(src) {
		return src
	}
	if src == "" {
		return "test:0"
	}
	return src + ":0"
}

// writeConsoleLogAt writes one sanitized, redacted line in Tim's structured log
// format to w using the provided timestamp, level, and file:line source.
func writeConsoleLogAt(w io.Writer, t time.Time, level, source, format string, args ...any) {
	if w == nil {
		return
	}
	msg := format
	if len(args) > 0 {
		msg = fmt.Sprintf(format, args...)
	}
	line := formatTimLogLine(t, level, normalizeConsoleSource(source), msg)
	if line == "" {
		return
	}
	_, _ = io.WriteString(w, line+"\n")
}

func logConsoleDebug(w io.Writer, format string, args ...any) {
	writeConsoleLogAt(w, time.Now(), "DEBUG", callerFileLine(2), format, args...)
}

func logConsoleInfo(w io.Writer, format string, args ...any) {
	writeConsoleLogAt(w, time.Now(), "INFO", callerFileLine(2), format, args...)
}

func logConsoleWarn(w io.Writer, format string, args ...any) {
	writeConsoleLogAt(w, time.Now(), "WARN", callerFileLine(2), format, args...)
}

func logConsoleError(w io.Writer, format string, args ...any) {
	writeConsoleLogAt(w, time.Now(), "ERROR", callerFileLine(2), format, args...)
}

// writeConsoleLines emits multi-line text to w where every non-empty line is in
// Tim's structured format. Lines already formatted in Tim's format (e.g. from a
// child QA script) pass through with timestamp/source normalization and redaction.
func writeConsoleLines(w io.Writer, root string, t time.Time, defaultLevel, defaultSource, raw string) {
	if w == nil || raw == "" {
		return
	}
	if root == "" {
		root, _ = projectRoot()
	}
	fallbackSrc := normalizeConsoleSource(defaultSource)
	trimmed := strings.TrimSuffix(raw, "\n")
	for _, line := range strings.Split(trimmed, "\n") {
		clean := sanitizeTestLogText(strings.TrimRight(line, "\r"))
		if clean == "" {
			continue
		}
		candidate := clean
		if m := goTestLogPrefixRe.FindStringSubmatch(clean); len(m) == 3 {
			if timLogLineRe.MatchString(strings.TrimSpace(m[2])) {
				candidate = strings.TrimSpace(m[2])
			}
		}
		if m := timLogLineRe.FindStringSubmatch(candidate); len(m) == 5 {
			lineTs := m[1]
			if strings.HasSuffix(lineTs, "Z") {
				lineTs = formatLogTimestamp(lineTs)
			}
			lineLvl := normalizeLogLevel(m[2])
			parts := strings.SplitN(m[3], ":", 2)
			lineSrc := m[3]
			if len(parts) == 2 {
				lineSrc = normalizeLogSourcePath(root, parts[0]) + ":" + parts[1]
			}
			lineSrc = normalizeConsoleSource(lineSrc)
			lineMsg := redactTestLogText(strings.TrimSpace(m[4]))
			if lineMsg == "" {
				continue
			}
			_, _ = fmt.Fprintf(w, "%s %s %s %s\n", lineTs, lineLvl, lineSrc, lineMsg)
			continue
		}

		lvl := detectLogLevel(clean)
		if defaultLevel != "" && lvl == "INFO" {
			lvl = normalizeLogLevel(defaultLevel)
		}
		src := normalizeConsoleSource(extractLineSource(root, clean, fallbackSrc))
		formatted := formatTimLogLine(t, lvl, src, clean)
		if formatted != "" {
			_, _ = io.WriteString(w, formatted+"\n")
		}
	}
}

// consoleLineWriter wraps an io.Writer for child process stdout/stderr so every
// emitted line conforms to Tim's structured log format (passing through child
// lines that already use Tim's format with redaction).
type consoleLineWriter struct {
	mu           sync.Mutex
	dst          io.Writer
	root         string
	defaultLevel string
	source       string
	buf          bytes.Buffer
}

func newConsoleLineWriter(dst io.Writer, root, defaultLevel, source string) *consoleLineWriter {
	if root == "" {
		root, _ = projectRoot()
	}
	return &consoleLineWriter{
		dst:          dst,
		root:         root,
		defaultLevel: defaultLevel,
		source:       normalizeConsoleSource(source),
	}
}

func (w *consoleLineWriter) Write(p []byte) (int, error) {
	if w == nil || w.dst == nil {
		return len(p), nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf.Write(p)
	for {
		data := w.buf.Bytes()
		idx := bytes.IndexByte(data, '\n')
		if idx < 0 {
			break
		}
		line := string(data[:idx])
		w.buf.Next(idx + 1)
		writeConsoleLines(w.dst, w.root, time.Now(), w.defaultLevel, w.source, line)
	}
	return len(p), nil
}

func (w *consoleLineWriter) Flush() {
	if w == nil || w.dst == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.buf.Len() == 0 {
		return
	}
	rem := w.buf.String()
	w.buf.Reset()
	writeConsoleLines(w.dst, w.root, time.Now(), w.defaultLevel, w.source, rem)
}
