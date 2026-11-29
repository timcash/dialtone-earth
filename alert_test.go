package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func sampleDiagReport(loopID string, failedCheck *DiagCheckResult) *DiagLoopReport {
	checks := []DiagCheckResult{
		{
			CheckID: "http.dialtone.home",
			TestID:  "11111111111111111111111111111111",
			Status:  DiagStatusPass,
			Summary: "HTTP 200 (22ms)",
		},
	}
	status := DiagStatusPass
	failed := 0
	passed := 1
	if failedCheck != nil {
		checks = append(checks, *failedCheck)
		status = DiagStatusFail
		failed = 1
	}
	return &DiagLoopReport{
		SchemaVersion: 1,
		LoopID:        loopID,
		Source:        "cron",
		RunnerNode:    "cloudflare-worker",
		StartedAt:     "2026-11-29T17:00:00Z",
		EndedAt:       "2026-11-29T17:00:01Z",
		DurationMs:    1000,
		Status:        status,
		Summary: DiagSummary{
			Total:  len(checks),
			Passed: passed,
			Failed: failed,
		},
		Checks: checks,
	}
}

func TestAlertTransitionDedupeAndRecovery(t *testing.T) {
	t0 := time.Date(2026, 11, 29, 17, 0, 0, 0, time.UTC)
	baseURL := "https://test.dialtone.earth"

	// 1. Healthy baseline -> no email.
	passReport := sampleDiagReport("20261129-170000Z-cron-aaa111", nil)
	res0, state0 := EvaluateAlertTransition(nil, passReport, "timcash@gmail.com", baseURL, t0)
	if res0.Action != "none" || res0.ShouldSend || res0.Email != nil {
		t.Fatalf("healthy baseline should not send email: %+v", res0)
	}
	if state0.Status != "ok" || state0.ConsecutiveFailures != 0 {
		t.Fatalf("unexpected healthy state: %+v", state0)
	}

	// 2. First failure -> opens incident and sends ONE alert email with check, status, and log links.
	fail1 := sampleDiagReport("20261129-171000Z-cron-bbb222", &DiagCheckResult{
		CheckID: "metal.origin.mesh",
		TestID:  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Status:  DiagStatusFail,
		Error:   "HTTP 502 (want 200)",
	})
	res1, state1 := EvaluateAlertTransition(&state0, fail1, "timcash@gmail.com", baseURL, t0.Add(10*time.Minute))
	if res1.Action != "alert_sent" || !res1.ShouldSend || res1.Email == nil {
		t.Fatalf("first failure should send alert email: %+v", res1)
	}
	if state1.Status != "failing" || state1.IncidentID == "" || state1.ConsecutiveFailures != 1 {
		t.Fatalf("unexpected failing state after 1st failure: %+v", state1)
	}
	if res1.Email.To != "timcash@gmail.com" {
		t.Fatalf("unexpected recipient: %q", res1.Email.To)
	}
	if !strings.Contains(res1.Email.Subject, "[ALERT]") || !strings.Contains(res1.Email.Subject, "metal.origin.mesh") {
		t.Fatalf("unexpected alert subject: %q", res1.Email.Subject)
	}
	for _, want := range []string{
		"Status:      FAIL",
		"metal.origin.mesh",
		"HTTP 502 (want 200)",
		"https://test.dialtone.earth/diagnostics/runs/20261129-171000Z-cron-bbb222",
		"https://test.dialtone.earth/logs/?test-id=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	} {
		if !strings.Contains(res1.Email.Text, want) {
			t.Fatalf("alert email body missing %q:\n%s", want, res1.Email.Text)
		}
	}

	// 3. Repeated failure in same incident -> DEDUPED (0 emails sent, incident ID preserved, count incremented).
	fail2 := sampleDiagReport("20261129-172000Z-cron-ccc333", &DiagCheckResult{
		CheckID: "metal.origin.mesh",
		TestID:  "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		Status:  DiagStatusFail,
		Error:   "HTTP 502 (want 200)",
	})
	res2, state2 := EvaluateAlertTransition(&state1, fail2, "timcash@gmail.com", baseURL, t0.Add(20*time.Minute))
	if res2.Action != "deduped" || res2.ShouldSend || res2.Email != nil {
		t.Fatalf("repeated failure must be deduped with no email: %+v", res2)
	}
	if state2.IncidentID != state1.IncidentID || state2.ConsecutiveFailures != 2 {
		t.Fatalf("expected same incident_id=%q and count=2, got %+v", state1.IncidentID, state2)
	}

	// 4. Recovery -> sends ONE recovery email and closes incident.
	recReport := sampleDiagReport("20261129-173000Z-cron-ddd444", nil)
	res3, state3 := EvaluateAlertTransition(&state2, recReport, "timcash@gmail.com", baseURL, t0.Add(30*time.Minute))
	if res3.Action != "recovery_sent" || !res3.ShouldSend || res3.Email == nil {
		t.Fatalf("recovery should send one recovery email: %+v", res3)
	}
	if state3.Status != "ok" || state3.IncidentID != "" || state3.ConsecutiveFailures != 0 {
		t.Fatalf("unexpected state after recovery: %+v", state3)
	}
	if !strings.Contains(res3.Email.Subject, "[RECOVERED]") || !strings.Contains(res3.Email.Subject, state1.IncidentID) {
		t.Fatalf("unexpected recovery subject: %q", res3.Email.Subject)
	}
	for _, want := range []string{
		"Status:               PASS",
		"Consecutive failures: 2",
		"metal.origin.mesh",
		"https://test.dialtone.earth/diagnostics/runs/20261129-173000Z-cron-ddd444",
	} {
		if !strings.Contains(res3.Email.Text, want) {
			t.Fatalf("recovery email body missing %q:\n%s", want, res3.Email.Text)
		}
	}

	// 5. Subsequent pass after recovery -> no email.
	passAfter := sampleDiagReport("20261129-174000Z-cron-eee555", nil)
	res4, state4 := EvaluateAlertTransition(&state3, passAfter, "timcash@gmail.com", baseURL, t0.Add(40*time.Minute))
	if res4.Action != "none" || res4.ShouldSend || res4.Email != nil {
		t.Fatalf("passing after recovery should send no email: %+v", res4)
	}
	if state4.Status != "ok" {
		t.Fatalf("expected ok state, got %+v", state4)
	}

	// 6. New independent failure after recovery -> opens a brand-new incident and sends 1 new alert email.
	failNew := sampleDiagReport("20261129-175000Z-cron-fff666", &DiagCheckResult{
		CheckID: "http.test.health",
		TestID:  "cccccccccccccccccccccccccccccccc",
		Status:  DiagStatusFail,
		Error:   "HTTP 503",
	})
	res5, state5 := EvaluateAlertTransition(&state4, failNew, "timcash@gmail.com", baseURL, t0.Add(50*time.Minute))
	if res5.Action != "alert_sent" || !res5.ShouldSend || res5.Email == nil {
		t.Fatalf("second independent incident should send alert email: %+v", res5)
	}
	if state5.IncidentID == "" || state5.IncidentID == state1.IncidentID {
		t.Fatalf("expected new incident_id distinct from %q, got %q", state1.IncidentID, state5.IncidentID)
	}
}

func TestAlertEmailRedactsPrivateSecrets(t *testing.T) {
	fail := sampleDiagReport("20261129-180000Z-cron-sec001", &DiagCheckResult{
		CheckID: "http.dialtone.home",
		TestID:  "dddddddddddddddddddddddddddddddd",
		Status:  DiagStatusFail,
		Error:   "upstream failed Authorization: Bearer super_secret_token_999 dialtone_session=cookie_secret_xyz",
	})
	res, _ := EvaluateAlertTransition(nil, fail, "timcash@gmail.com", "https://test.dialtone.earth", time.Now().UTC())
	if res.Email == nil {
		t.Fatal("expected alert email")
	}
	for _, secret := range []string{"super_secret_token_999", "cookie_secret_xyz"} {
		if strings.Contains(res.Email.Text, secret) || strings.Contains(res.Email.Subject, secret) {
			t.Fatalf("secret %q leaked into formatted alert email:\n%s", secret, res.Email.Text)
		}
	}
}

func TestAlertCLIForceFailAndDedupe(t *testing.T) {
	const testToken = "test-owner-bearer-token-never-printed-123456"
	var state *AlertIncidentState
	sendCount := 0

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		if r.URL.Path == "/api/diagnostics/alert-test" && r.Method == http.MethodPost {
			var body struct {
				ForceFail bool   `json:"force_fail"`
				Reason    string `json:"reason"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			var failCheck *DiagCheckResult
			if body.ForceFail {
				failCheck = &DiagCheckResult{
					CheckID: "alert.forced_failure",
					TestID:  "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
					Status:  DiagStatusFail,
					Error:   body.Reason,
				}
			}
			rep := sampleDiagReport("20261129-181000Z-cron-cli001", failCheck)
			tr, next := EvaluateAlertTransition(state, rep, "timcash@gmail.com", "https://test.dialtone.earth", time.Date(2026, 11, 29, 18, 10, 0, 0, time.UTC))
			state = &next
			msgID := ""
			sentAt := ""
			if tr.ShouldSend {
				sendCount++
				msgID = "msg-test-001"
				sentAt = "2026-11-29T18:10:00Z"
			}
			_ = json.NewEncoder(w).Encode(alertTestAPIResponse{
				OK:           true,
				ReportStatus: rep.Status,
				LoopID:       rep.LoopID,
				LogURL:       tr.LogURL,
				CheckLogURL:  tr.CheckLogURL,
				Action:       tr.Action,
				Sent:         tr.ShouldSend,
				Recipient:    "timcash@gmail.com",
				IncidentID:   tr.IncidentID,
				SentAt:       sentAt,
				MessageID:    msgID,
				State:        state,
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	tokFile := filepath.Join(t.TempDir(), "token.txt")
	if err := os.WriteFile(tokFile, []byte(testToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// First forced failure -> sends 1 email and logs in Tim's structured format without printing token.
	var out1, err1 bytes.Buffer
	code := Run([]string{"alert", "test", "--force-fail", "--reason", "unit test failure", "--url", srv.URL, "--token-file", tokFile}, &out1, &err1)
	if code != 0 {
		t.Fatalf("1st alert test failed: code=%d stderr=%s", code, err1.String())
	}
	if sendCount != 1 {
		t.Fatalf("expected sendCount=1 after first forced fail, got %d", sendCount)
	}
	if strings.Contains(out1.String(), testToken) || strings.Contains(err1.String(), testToken) {
		t.Fatal("owner bearer token leaked into CLI output")
	}
	timLogRe := regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}[+-]\d{2}:\d{2} (DEBUG|INFO|WARN|ERROR) [A-Za-z0-9_./-]+:\d+ .+$`)
	line1 := strings.TrimSpace(out1.String())
	if !timLogRe.MatchString(line1) {
		t.Fatalf("output does not match Tim log format: %q", line1)
	}
	if !strings.Contains(line1, "action=alert_sent") || !strings.Contains(line1, "message_id=msg-test-001") {
		t.Fatalf("unexpected 1st alert output: %q", line1)
	}

	// Second forced failure within same incident -> deduped, sends 0 emails.
	var out2, err2 bytes.Buffer
	code = Run([]string{"alert", "test", "--force-fail", "--reason", "unit test failure 2", "--url", srv.URL, "--token-file", tokFile}, &out2, &err2)
	if code != 0 {
		t.Fatalf("2nd alert test failed: code=%d stderr=%s", code, err2.String())
	}
	if sendCount != 1 {
		t.Fatalf("expected sendCount to remain 1 on deduped run, got %d", sendCount)
	}
	if !strings.Contains(out2.String(), "action=deduped") || !strings.Contains(out2.String(), "sent=false") {
		t.Fatalf("expected deduped output on 2nd forced fail: %q", out2.String())
	}
}
