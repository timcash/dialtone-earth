package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	defaultAlertBaseURL   = "https://test.dialtone.earth"
	defaultAlertRecipient = "timcash@gmail.com"
)

const alertUsage = `usage: dialtone-earth alert <subcommand> [flags]

Manage and test deduplicated diagnostic email alerts backed by TEST storage
(https://test.dialtone.earth).

Subcommands:
  test        Run a diagnostic alert evaluation (use --force-fail to test alerting & dedupe)
  status      Fetch current alert incident state from test.dialtone.earth
  help        Show this help

Flags for "alert test":
  --force-fail          Inject a failing check to trigger an alert email (or dedupe if active)
  --reason <text>       Custom failure reason when --force-fail is set
  --reset               Reset the TEST incident state to "ok" without sending email
  --url <url>           Base URL for the test Worker (default: https://test.dialtone.earth)
  --token-file <path>   Path to owner Bearer token file (or DIALTONE_TEST_LIVE_TOKEN_FILE / DIALTONE_LIVE_TOKEN)
  --json                Emit raw JSON response to stdout

Flags for "alert status":
  --url <url>           Base URL for the test Worker (default: https://test.dialtone.earth)
  --token-file <path>   Path to owner Bearer token file
  --json                Emit raw JSON response to stdout
`

// AlertFailingCheck describes one failing diagnostic check in an incident.
type AlertFailingCheck struct {
	CheckID string `json:"check_id"`
	TestID  string `json:"test_id"`
	Status  string `json:"status"`
	Error   string `json:"error"`
	LogURL  string `json:"log_url"`
}

// AlertIncidentState tracks deduplicated incident state stored in TEST KV.
type AlertIncidentState struct {
	Status                string              `json:"status"`
	IncidentID            string              `json:"incident_id,omitempty"`
	OpenedAt              string              `json:"opened_at,omitempty"`
	LastCheckedAt         string              `json:"last_checked_at"`
	LastAlertSentAt       string              `json:"last_alert_sent_at,omitempty"`
	LastAlertMessageID    string              `json:"last_alert_message_id,omitempty"`
	LastRecoverySentAt    string              `json:"last_recovery_sent_at,omitempty"`
	LastRecoveryMessageID string              `json:"last_recovery_message_id,omitempty"`
	LastLoopID            string              `json:"last_loop_id,omitempty"`
	ConsecutiveFailures   int                 `json:"consecutive_failures"`
	FailingChecks         []AlertFailingCheck `json:"failing_checks"`
	LogURL                string              `json:"log_url,omitempty"`
}

// AlertEmailMessage is the formatted email produced on incident open or recovery.
type AlertEmailMessage struct {
	To      string `json:"to"`
	Subject string `json:"subject"`
	Text    string `json:"text"`
}

// AlertTransitionResult summarizes the alert decision for a diagnostic run.
type AlertTransitionResult struct {
	Action      string             `json:"action"` // "none" | "alert_sent" | "deduped" | "recovery_sent"
	ShouldSend  bool               `json:"should_send"`
	IncidentID  string             `json:"incident_id,omitempty"`
	LoopID      string             `json:"loop_id"`
	LogURL      string             `json:"log_url"`
	CheckLogURL string             `json:"check_log_url,omitempty"`
	Email       *AlertEmailMessage `json:"email,omitempty"`
}

func newIncidentID(now time.Time) string {
	var buf [3]byte
	_, _ = rand.Read(buf[:])
	return fmt.Sprintf("inc-%s-%s", now.UTC().Format("20060102-150405Z"), hex.EncodeToString(buf[:]))
}

func extractAlertFailingChecks(checks []DiagCheckResult, baseURL string) []AlertFailingCheck {
	cleanBase := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if cleanBase == "" {
		cleanBase = defaultAlertBaseURL
	}
	var out []AlertFailingCheck
	for _, c := range checks {
		if c.Status != DiagStatusFail {
			continue
		}
		errMsg := strings.TrimSpace(c.Error)
		if errMsg == "" {
			errMsg = strings.TrimSpace(c.Summary)
		}
		if errMsg == "" {
			errMsg = "check failed"
		}
		redactedErr, _ := RedactDiagText(errMsg)
		logURL := cleanBase + "/diagnostics"
		if tid := strings.TrimSpace(c.TestID); tid != "" {
			logURL = cleanBase + "/logs/?test-id=" + url.QueryEscape(tid)
		}
		out = append(out, AlertFailingCheck{
			CheckID: c.CheckID,
			TestID:  strings.TrimSpace(c.TestID),
			Status:  c.Status,
			Error:   redactedErr,
			LogURL:  logURL,
		})
	}
	return out
}

// FormatAlertEmail formats an incident alert email with failing check, status, and log links.
func FormatAlertEmail(recipient string, report *DiagLoopReport, incident AlertIncidentState, baseURL string) AlertEmailMessage {
	to := strings.TrimSpace(recipient)
	if to == "" {
		to = defaultAlertRecipient
	}
	cleanBase := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if cleanBase == "" {
		cleanBase = defaultAlertBaseURL
	}
	runLogURL := cleanBase + "/diagnostics/runs/" + url.PathEscape(report.LoopID)
	checks := incident.FailingChecks
	firstCheck := "diagnostic"
	if len(checks) > 0 && checks[0].CheckID != "" {
		firstCheck = checks[0].CheckID
	}
	plural := "s"
	if len(checks) == 1 {
		plural = ""
	}
	subject := fmt.Sprintf("[ALERT] dialtone.earth diagnostic failed (%d check%s: %s)", len(checks), plural, firstCheck)

	var b strings.Builder
	fmt.Fprintf(&b, "dialtone.earth diagnostic alert\n\n")
	fmt.Fprintf(&b, "Status:      FAIL (%d failed, %d passed, %d total)\n", report.Summary.Failed, report.Summary.Passed, report.Summary.Total)
	fmt.Fprintf(&b, "Incident ID: %s\n", incident.IncidentID)
	fmt.Fprintf(&b, "Loop ID:     %s\n", report.LoopID)
	fmt.Fprintf(&b, "Runner:      %s (%s)\n", report.RunnerNode, report.Source)
	fmt.Fprintf(&b, "Checked at:  %s\n", report.EndedAt)
	fmt.Fprintf(&b, "Run log:     %s\n\n", runLogURL)
	fmt.Fprintf(&b, "Failing checks:\n")
	for _, c := range checks {
		fmt.Fprintf(&b, "- %s [%s]: %s\n  Log: %s\n", c.CheckID, strings.ToUpper(c.Status), c.Error, c.LogURL)
	}
	fmt.Fprintf(&b, "\nRepeated failures in this incident are deduplicated. You will receive one recovery email when all checks pass again.\n")

	safeSubj, _ := RedactDiagText(subject)
	safeText, _ := RedactDiagText(b.String())
	return AlertEmailMessage{
		To:      to,
		Subject: safeSubj,
		Text:    safeText,
	}
}

// FormatRecoveryEmail formats a single recovery email when an active incident clears.
func FormatRecoveryEmail(recipient string, report *DiagLoopReport, prev AlertIncidentState, baseURL string) AlertEmailMessage {
	to := strings.TrimSpace(recipient)
	if to == "" {
		to = defaultAlertRecipient
	}
	cleanBase := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if cleanBase == "" {
		cleanBase = defaultAlertBaseURL
	}
	runLogURL := cleanBase + "/diagnostics/runs/" + url.PathEscape(report.LoopID)
	incidentID := prev.IncidentID
	if incidentID == "" {
		incidentID = "unknown"
	}
	var prevIDs []string
	for _, c := range prev.FailingChecks {
		if c.CheckID != "" {
			prevIDs = append(prevIDs, c.CheckID)
		}
	}
	prevSummary := "none"
	if len(prevIDs) > 0 {
		prevSummary = strings.Join(prevIDs, ", ")
	}
	subject := fmt.Sprintf("[RECOVERED] dialtone.earth diagnostic passing (incident %s)", incidentID)
	var b strings.Builder
	fmt.Fprintf(&b, "dialtone.earth diagnostic recovered\n\n")
	fmt.Fprintf(&b, "Status:               PASS (%d passed, %d failed, %d total)\n", report.Summary.Passed, report.Summary.Failed, report.Summary.Total)
	fmt.Fprintf(&b, "Incident ID:          %s\n", incidentID)
	fmt.Fprintf(&b, "Opened at:            %s\n", prev.OpenedAt)
	fmt.Fprintf(&b, "Recovered at:         %s\n", report.EndedAt)
	fmt.Fprintf(&b, "Consecutive failures: %d\n", prev.ConsecutiveFailures)
	fmt.Fprintf(&b, "Previously failing:   %s\n", prevSummary)
	fmt.Fprintf(&b, "Recovery loop:        %s\n", report.LoopID)
	fmt.Fprintf(&b, "Run log:              %s\n", runLogURL)

	safeSubj, _ := RedactDiagText(subject)
	safeText, _ := RedactDiagText(b.String())
	return AlertEmailMessage{
		To:      to,
		Subject: safeSubj,
		Text:    safeText,
	}
}

// EvaluateAlertTransition computes the deduplicated alert / recovery state transition
// for one diagnostic report against previous TEST incident state.
func EvaluateAlertTransition(
	prev *AlertIncidentState,
	report *DiagLoopReport,
	recipient string,
	baseURL string,
	now time.Time,
) (AlertTransitionResult, AlertIncidentState) {
	nowIso := now.UTC().Format(time.RFC3339Nano)
	cleanBase := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if cleanBase == "" {
		cleanBase = defaultAlertBaseURL
	}
	runLogURL := cleanBase + "/diagnostics/runs/" + url.PathEscape(report.LoopID)
	failing := extractAlertFailingChecks(report.Checks, cleanBase)
	isFailing := report.Status == DiagStatusFail || len(failing) > 0
	firstCheckLogURL := ""
	if len(failing) > 0 {
		firstCheckLogURL = failing[0].LogURL
	}

	var prior AlertIncidentState
	if prev != nil {
		prior = *prev
	}
	if prior.Status != "failing" {
		prior.Status = "ok"
	}

	// Healthy -> Healthy
	if !isFailing && prior.Status != "failing" {
		next := prior
		next.Status = "ok"
		next.LastCheckedAt = nowIso
		next.LastLoopID = report.LoopID
		next.ConsecutiveFailures = 0
		next.FailingChecks = nil
		next.LogURL = runLogURL
		return AlertTransitionResult{
			Action:     "none",
			ShouldSend: false,
			LoopID:     report.LoopID,
			LogURL:     runLogURL,
		}, next
	}

	// Failing -> Already failing (deduped)
	if isFailing && prior.Status == "failing" {
		next := prior
		next.Status = "failing"
		next.LastCheckedAt = nowIso
		next.LastLoopID = report.LoopID
		if next.ConsecutiveFailures < 1 {
			next.ConsecutiveFailures = 1
		}
		next.ConsecutiveFailures++
		next.FailingChecks = failing
		next.LogURL = runLogURL
		return AlertTransitionResult{
			Action:      "deduped",
			ShouldSend:  false,
			IncidentID:  next.IncidentID,
			LoopID:      report.LoopID,
			LogURL:      runLogURL,
			CheckLogURL: firstCheckLogURL,
		}, next
	}

	// Healthy -> Failing (open incident + send 1 alert email)
	if isFailing {
		incID := newIncidentID(now)
		next := AlertIncidentState{
			Status:                "failing",
			IncidentID:            incID,
			OpenedAt:              nowIso,
			LastCheckedAt:         nowIso,
			LastAlertSentAt:       nowIso,
			LastRecoverySentAt:    prior.LastRecoverySentAt,
			LastRecoveryMessageID: prior.LastRecoveryMessageID,
			LastLoopID:            report.LoopID,
			ConsecutiveFailures:   1,
			FailingChecks:         failing,
			LogURL:                runLogURL,
		}
		email := FormatAlertEmail(recipient, report, next, cleanBase)
		return AlertTransitionResult{
			Action:      "alert_sent",
			ShouldSend:  true,
			IncidentID:  incID,
			LoopID:      report.LoopID,
			LogURL:      runLogURL,
			CheckLogURL: firstCheckLogURL,
			Email:       &email,
		}, next
	}

	// Failing -> Passing (send 1 recovery email + close incident)
	email := FormatRecoveryEmail(recipient, report, prior, cleanBase)
	next := AlertIncidentState{
		Status:             "ok",
		LastCheckedAt:      nowIso,
		LastAlertSentAt:    prior.LastAlertSentAt,
		LastAlertMessageID: prior.LastAlertMessageID,
		LastRecoverySentAt: nowIso,
		LastLoopID:         report.LoopID,
		ConsecutiveFailures: 0,
		LogURL:             runLogURL,
	}
	return AlertTransitionResult{
		Action:     "recovery_sent",
		ShouldSend: true,
		IncidentID: prior.IncidentID,
		LoopID:     report.LoopID,
		LogURL:     runLogURL,
		Email:      &email,
	}, next
}

func loadAlertToken(tokenFile string) (string, error) {
	if path := strings.TrimSpace(tokenFile); path != "" {
		return loadLiveControlToken(path)
	}
	if envPath := strings.TrimSpace(os.Getenv("DIALTONE_TEST_LIVE_TOKEN_FILE")); envPath != "" {
		return loadLiveControlToken(envPath)
	}
	return loadLiveControlToken("")
}

type alertTestAPIResponse struct {
	OK           bool                `json:"ok"`
	ReportStatus string              `json:"report_status"`
	LoopID       string              `json:"loop_id"`
	LogURL       string              `json:"log_url"`
	CheckLogURL  string              `json:"check_log_url"`
	Action       string              `json:"action"`
	Sent         bool                `json:"sent"`
	Recipient    string              `json:"recipient"`
	IncidentID   string              `json:"incident_id"`
	SentAt       string              `json:"sent_at"`
	MessageID    string              `json:"message_id"`
	Error        string              `json:"error"`
	State        *AlertIncidentState `json:"state"`
}

func runAlert(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || isHelp(args[0]) {
		fmt.Fprint(stdout, alertUsage)
		return nil
	}
	switch args[0] {
	case "test":
		return runAlertTest(args[1:], stdout, stderr)
	case "status":
		return runAlertStatus(args[1:], stdout, stderr)
	default:
		fmt.Fprint(stderr, alertUsage)
		return fmt.Errorf("unknown alert subcommand %q", args[0])
	}
}

func runAlertTest(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("alert test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	forceFail := fs.Bool("force-fail", false, "Inject a forced failure check in test mode")
	reason := fs.String("reason", "", "Custom failure reason when --force-fail is set")
	reset := fs.Bool("reset", false, "Reset TEST incident state to ok without sending email")
	baseURL := fs.String("url", defaultAlertBaseURL, "Base URL of the test Worker")
	tokenFile := fs.String("token-file", "", "Path to owner Bearer token file")
	jsonOut := fs.Bool("json", false, "Emit JSON response to stdout")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, alertUsage)
			return nil
		}
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("alert test accepts flags only; run `dialtone-earth alert help`")
	}

	token, err := loadAlertToken(*tokenFile)
	if err != nil {
		return fmt.Errorf("load owner token for alert test: %w", err)
	}
	cleanBase := strings.TrimRight(strings.TrimSpace(*baseURL), "/")
	if cleanBase == "" {
		cleanBase = defaultAlertBaseURL
	}
	reqBody, err := json.Marshal(map[string]any{
		"force_fail": *forceFail,
		"reason":     strings.TrimSpace(*reason),
		"reset":      *reset,
	})
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	endpoint := cleanBase + "/api/diagnostics/alert-test"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("POST %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		redacted, _ := RedactDiagText(strings.TrimSpace(string(rawResp)))
		return fmt.Errorf("POST %s returned HTTP %d: %s", endpoint, resp.StatusCode, redacted)
	}

	var parsed alertTestAPIResponse
	if err := json.Unmarshal(rawResp, &parsed); err != nil {
		return fmt.Errorf("decode alert-test response: %w", err)
	}
	if *jsonOut {
		pretty, _ := json.MarshalIndent(parsed, "", "  ")
		_, _ = stdout.Write(append(pretty, '\n'))
		return nil
	}

	level := "INFO"
	if parsed.Action == "alert_sent" || parsed.Action == "error" {
		level = "ERROR"
	} else if parsed.Action == "deduped" {
		level = "WARN"
	}
	writeConsoleLogAt(stdout, time.Now(), level, callerFileLine(1),
		"alert test action=%s sent=%t recipient=%s incident_id=%s sent_at=%s message_id=%s loop_id=%s log_url=%s check_log_url=%s",
		parsed.Action, parsed.Sent, parsed.Recipient, parsed.IncidentID, parsed.SentAt, parsed.MessageID, parsed.LoopID, parsed.LogURL, parsed.CheckLogURL)
	if parsed.Error != "" {
		return errors.New(parsed.Error)
	}
	return nil
}

func runAlertStatus(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("alert status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	baseURL := fs.String("url", defaultAlertBaseURL, "Base URL of the test Worker")
	tokenFile := fs.String("token-file", "", "Path to owner Bearer token file")
	jsonOut := fs.Bool("json", false, "Emit JSON response to stdout")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, alertUsage)
			return nil
		}
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("alert status accepts flags only; run `dialtone-earth alert help`")
	}

	token, err := loadAlertToken(*tokenFile)
	if err != nil {
		return fmt.Errorf("load owner token for alert status: %w", err)
	}
	cleanBase := strings.TrimRight(strings.TrimSpace(*baseURL), "/")
	if cleanBase == "" {
		cleanBase = defaultAlertBaseURL
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	endpoint := cleanBase + "/api/diagnostics/alert-status"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("GET %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		redacted, _ := RedactDiagText(strings.TrimSpace(string(rawResp)))
		return fmt.Errorf("GET %s returned HTTP %d: %s", endpoint, resp.StatusCode, redacted)
	}

	var parsed struct {
		OK              bool               `json:"ok"`
		AlertingEnabled bool               `json:"alerting_enabled"`
		State           AlertIncidentState `json:"state"`
	}
	if err := json.Unmarshal(rawResp, &parsed); err != nil {
		return fmt.Errorf("decode alert-status response: %w", err)
	}
	if *jsonOut {
		pretty, _ := json.MarshalIndent(parsed, "", "  ")
		_, _ = stdout.Write(append(pretty, '\n'))
		return nil
	}
	writeConsoleLogAt(stdout, time.Now(), "INFO", callerFileLine(1),
		"alert status enabled=%t status=%s incident_id=%s consecutive_failures=%d last_alert_sent_at=%s last_recovery_sent_at=%s last_loop_id=%s",
		parsed.AlertingEnabled, parsed.State.Status, parsed.State.IncidentID, parsed.State.ConsecutiveFailures,
		parsed.State.LastAlertSentAt, parsed.State.LastRecoverySentAt, parsed.State.LastLoopID)
	return nil
}
