package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestDialtoneEarthRegistryCLI(t *testing.T) {
	const secret = "test-registry-bearer-token"
	var storedPlugin map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/code":
			if r.Header.Get("Authorization") != "Bearer "+secret {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"repos":[{"name":"dialtone-earth","default_branch":"main","head_sha":"abcdef123456","head_subject":"cloudflare vcs","tags":["v0.6.0"]}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/releases/dialtone-earth":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"repo":"dialtone-earth","releases":[{"tag":"v0.6.0","sha":"abcdef123456","notes":"cf release","download_base":"https://dialtone.earth/releases/dialtone-earth/download/v0.6.0","assets":{"dialtone-earth-linux-amd64":{}}}]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/plugins/dialtone-shell":
			if r.Header.Get("Authorization") != "Bearer "+secret {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &storedPlugin)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/plugins":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"plugins":[{"name":"dialtone-shell","version":"0.5.5","description":"Persistent Iroh remote shell","protocols":["dialtone/shell/1"],"iroh_ticket":"blob-ticket-123","bytes":455168}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("DIALTONE_LIVE_TOKEN", secret)
	var stdout, stderr bytes.Buffer
	if code := Run([]string{"code", "list", "--url", srv.URL}, &stdout, &stderr); code != 0 {
		t.Fatalf("code list failed (%d): %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "dialtone-earth") || !strings.Contains(stdout.String(), "tags=1") {
		t.Fatalf("unexpected code list output:\n%s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := Run([]string{"release", "list", "--repo", "dialtone-earth", "--url", srv.URL}, &stdout, &stderr); code != 0 {
		t.Fatalf("release list failed (%d): %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "v0.6.0") {
		t.Fatalf("unexpected release list output:\n%s", stdout.String())
	}

	t.Setenv("DIALTONE_LIVE_TOKEN", secret)
	stdout.Reset()
	stderr.Reset()
	if code := Run([]string{"plugins", "publish", "dialtone-shell", "--version", "0.5.5", "--protocols", "dialtone/shell/1", "--description", "Persistent Iroh remote shell", "--ticket", "blob-ticket-123", "--url", srv.URL}, &stdout, &stderr); code != 0 {
		t.Fatalf("plugins publish failed (%d): %s", code, stderr.String())
	}
	if storedPlugin["version"] != "0.5.5" || storedPlugin["iroh_ticket"] != "blob-ticket-123" {
		t.Fatalf("unexpected stored plugin payload: %+v", storedPlugin)
	}

	stdout.Reset()
	stderr.Reset()
	if code := Run([]string{"plugins", "list", "--url", srv.URL}, &stdout, &stderr); code != 0 {
		t.Fatalf("plugins list failed (%d): %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "dialtone-shell") || !strings.Contains(stdout.String(), "dialtone/shell/1") {
		t.Fatalf("unexpected plugins list output:\n%s", stdout.String())
	}
}

func TestDialtoneEarthLiveOwnerAccessOnCloudflare(t *testing.T) {
	tl := newTestLogger(t)
	if os.Getenv("DIALTONE_LIVE_CLOUDFLARE_E2E") != "1" {
		tl.Skip("set DIALTONE_LIVE_CLOUDFLARE_E2E=1 (or run `dialtone-earth test --browser`) to verify live owner-only security on https://dialtone.earth/")
	}
	base := "https://dialtone.earth"
	stagingBase := "https://test.dialtone.earth"
	client := &http.Client{Timeout: 15 * time.Second}
	noRedirectClient := &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. Anonymous & forged credentials must be rejected (401) across private git repo and all write endpoints.
	deniedChecks := []struct {
		method string
		path   string
		auth   string
		label  string
		body   string
	}{
		{http.MethodGet, "/api/code", "", "anon", ""},
		{http.MethodGet, "/api/code/dialtone-earth", "", "anon", ""},
		{http.MethodGet, "/api/code/dialtone-earth/bundle", "", "anon", ""},
		{http.MethodGet, "/api/code/dialtone-earth/archive/main.tar.gz", "", "anon", ""},
		{http.MethodGet, "/api/code", "Bearer invalid-attacker-token", "forged", ""},
		{http.MethodPut, "/api/code/dialtone-earth/push", "Bearer invalid-attacker-token", "forged", "hijack"},
		{http.MethodPatch, "/api/live", "", "anon", `{"banner":"hijack"}`},
		{http.MethodPatch, "/api/live", "Bearer invalid-attacker-token", "forged", `{"banner":"hijack"}`},
		{http.MethodPost, "/api/releases/dialtone-earth/v9.9.9", "", "anon", `{"sha":"deadbeef1234"}`},
		{http.MethodPut, "/api/plugins/unauthorized-probe", "", "anon", `{"version":"1.0.0"}`},
	}
	for _, chk := range deniedChecks {
		t0 := time.Now()
		var bodyReader io.Reader
		if chk.body != "" {
			bodyReader = strings.NewReader(chk.body)
		}
		req, err := http.NewRequest(chk.method, base+chk.path, bodyReader)
		if err != nil {
			tl.Failf("step=prod-deny %s %s%s auth=%s error=%v duration_ms=%d", chk.method, base, chk.path, chk.label, err, time.Since(t0).Milliseconds())
		}
		if chk.auth != "" {
			req.Header.Set("Authorization", chk.auth)
		}
		if chk.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		dur := time.Since(t0).Milliseconds()
		if err != nil {
			tl.Failf("step=prod-deny %s %s%s auth=%s expected=401 actual=error(%v) duration_ms=%d", chk.method, base, chk.path, chk.label, err, dur)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			tl.Failf("step=prod-deny %s %s%s auth=%s expected=401 actual=%d duration_ms=%d", chk.method, base, chk.path, chk.label, resp.StatusCode, dur)
		}
		tl.Info("step=prod-deny %s %s%s auth=%s expected=401 actual=%d duration_ms=%d", chk.method, base, chk.path, chk.label, resp.StatusCode, dur)
	}

	// 2. Apex /login must be enabled for owner magic-link login.
	t0 := time.Now()
	loginResp, err := client.Get(base + "/login")
	dur := time.Since(t0).Milliseconds()
	if err != nil {
		tl.Failf("step=prod-login GET %s/login expected=200 actual=error(%v) duration_ms=%d", base, err, dur)
	}
	loginHTML, _ := io.ReadAll(io.LimitReader(loginResp.Body, 1<<20))
	_ = loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK || !strings.Contains(string(loginHTML), `name="email"`) {
		tl.Failf("step=prod-login GET %s/login expected=200+email-form actual=%d has_form=%t duration_ms=%d", base, loginResp.StatusCode, strings.Contains(string(loginHTML), `name="email"`), dur)
	}
	tl.Info("step=prod-login GET %s/login expected=200 actual=%d duration_ms=%d", base, loginResp.StatusCode, dur)

	// 3. Owner token CAN read the private git repo and head on https://dialtone.earth/.
	token, err := loadLiveControlToken("")
	if err != nil {
		tl.Failf("step=prod-token load local owner token expected=present actual=error(%v)", err)
	}
	t0 = time.Now()
	reqList, _ := http.NewRequest(http.MethodGet, base+"/api/code", nil)
	reqList.Header.Set("Authorization", "Bearer "+token)
	respList, err := client.Do(reqList)
	dur = time.Since(t0).Milliseconds()
	if err != nil {
		tl.Failf("step=prod-owner-code GET %s/api/code expected=200 actual=error(%v) duration_ms=%d", base, err, dur)
	}
	rawList, _ := io.ReadAll(io.LimitReader(respList.Body, 1<<20))
	_ = respList.Body.Close()
	if respList.StatusCode != http.StatusOK || !strings.Contains(string(rawList), `"dialtone-earth"`) {
		tl.Failf("step=prod-owner-code GET %s/api/code expected=200+dialtone-earth actual=%d duration_ms=%d", base, respList.StatusCode, dur)
	}
	tl.Info("step=prod-owner-code GET %s/api/code expected=200 actual=%d duration_ms=%d", base, respList.StatusCode, dur)

	t0 = time.Now()
	reqHead, _ := http.NewRequest(http.MethodGet, base+"/api/code/dialtone-earth", nil)
	reqHead.Header.Set("Authorization", "Bearer "+token)
	respHead, err := client.Do(reqHead)
	dur = time.Since(t0).Milliseconds()
	if err != nil {
		tl.Failf("step=prod-owner-repo GET %s/api/code/dialtone-earth expected=200 actual=error(%v) duration_ms=%d", base, err, dur)
	}
	_ = respHead.Body.Close()
	if respHead.StatusCode != http.StatusOK {
		tl.Failf("step=prod-owner-repo GET %s/api/code/dialtone-earth expected=200 actual=%d duration_ms=%d", base, respHead.StatusCode, dur)
	}
	tl.Info("step=prod-owner-repo GET %s/api/code/dialtone-earth expected=200 actual=%d duration_ms=%d", base, respHead.StatusCode, dur)

	// 4. Live test.dialtone.earth: anonymous / , /code , /logs must redirect 302 -> /login;
	//    anonymous /api/code and /api/tests must return 401; /login must load the spinning H3 globe.
	for _, pagePath := range []string{"/", "/code", "/logs"} {
		t0 = time.Now()
		resp, err := noRedirectClient.Get(stagingBase + pagePath)
		dur = time.Since(t0).Milliseconds()
		if err != nil {
			tl.Failf("step=test-anon-page GET %s%s expected=302(/login) actual=error(%v) duration_ms=%d", stagingBase, pagePath, err, dur)
		}
		_ = resp.Body.Close()
		loc := resp.Header.Get("Location")
		if resp.StatusCode != http.StatusFound || loc != "/login" {
			tl.Failf("step=test-anon-page GET %s%s expected=302(/login) actual=%d(%s) duration_ms=%d", stagingBase, pagePath, resp.StatusCode, loc, dur)
		}
		tl.Info("step=test-anon-page GET %s%s expected=302(/login) actual=%d(%s) duration_ms=%d", stagingBase, pagePath, resp.StatusCode, loc, dur)
	}
	for _, apiPath := range []string{"/api/code", "/api/tests"} {
		t0 = time.Now()
		resp, err := noRedirectClient.Get(stagingBase + apiPath)
		dur = time.Since(t0).Milliseconds()
		if err != nil {
			tl.Failf("step=test-anon-api GET %s%s expected=401 actual=error(%v) duration_ms=%d", stagingBase, apiPath, err, dur)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			tl.Failf("step=test-anon-api GET %s%s expected=401 actual=%d duration_ms=%d", stagingBase, apiPath, resp.StatusCode, dur)
		}
		tl.Info("step=test-anon-api GET %s%s expected=401 actual=%d duration_ms=%d", stagingBase, apiPath, resp.StatusCode, dur)
	}

	t0 = time.Now()
	stagingLoginResp, err := client.Get(stagingBase + "/login")
	dur = time.Since(t0).Milliseconds()
	if err != nil {
		tl.Failf("step=test-login GET %s/login expected=200 actual=error(%v) duration_ms=%d", stagingBase, err, dur)
	}
	stagingLoginHTML, _ := io.ReadAll(io.LimitReader(stagingLoginResp.Body, 1<<20))
	_ = stagingLoginResp.Body.Close()
	if stagingLoginResp.StatusCode != http.StatusOK ||
		!strings.Contains(string(stagingLoginHTML), `id="auth-globe-stage"`) ||
		!strings.Contains(string(stagingLoginHTML), `src="/auth-globe.js"`) {
		tl.Failf("step=test-login GET %s/login expected=200+auth-globe-stage actual=%d duration_ms=%d", stagingBase, stagingLoginResp.StatusCode, dur)
	}
	tl.Info("step=test-login GET %s/login expected=200 actual=%d duration_ms=%d", stagingBase, stagingLoginResp.StatusCode, dur)

	t0 = time.Now()
	globeResp, err := client.Get(stagingBase + "/auth-globe.js")
	dur = time.Since(t0).Milliseconds()
	if err != nil {
		tl.Failf("step=test-login-asset GET %s/auth-globe.js expected=200 actual=error(%v) duration_ms=%d", stagingBase, err, dur)
	}
	_ = globeResp.Body.Close()
	if globeResp.StatusCode != http.StatusOK {
		tl.Failf("step=test-login-asset GET %s/auth-globe.js expected=200 actual=%d duration_ms=%d", stagingBase, globeResp.StatusCode, dur)
	}
	tl.Info("step=test-login-asset GET %s/auth-globe.js expected=200 actual=%d duration_ms=%d", stagingBase, globeResp.StatusCode, dur)

	// 4b. Worker token isolation: the prod LIVE_CONTROL_TOKEN must be rejected (401) by dialtone-earth-test.
	stagingToken, hasStagingToken, testTokErr := loadTestLiveControlToken()
	if testTokErr != nil {
		tl.Failf("step=test-token-load load DIALTONE_TEST_LIVE_TOKEN_FILE expected=ok actual=error(%v)", testTokErr)
	}
	if !hasStagingToken || stagingToken != token {
		for _, isoPath := range []string{"/code", "/api/code"} {
			t0 = time.Now()
			isoReq, _ := http.NewRequest(http.MethodGet, stagingBase+isoPath, nil)
			isoReq.Header.Set("Authorization", "Bearer "+token)
			isoResp, err := noRedirectClient.Do(isoReq)
			dur = time.Since(t0).Milliseconds()
			if err != nil {
				tl.Failf("step=test-isolation GET %s%s auth=prod-worker expected=401 actual=error(%v) duration_ms=%d", stagingBase, isoPath, err, dur)
			}
			_ = isoResp.Body.Close()
			if isoResp.StatusCode != http.StatusUnauthorized {
				tl.Failf("step=test-isolation GET %s%s auth=prod-worker expected=401 actual=%d duration_ms=%d", stagingBase, isoPath, isoResp.StatusCode, dur)
			}
			tl.Info("step=test-isolation GET %s%s auth=prod-worker expected=401 actual=%d duration_ms=%d", stagingBase, isoPath, isoResp.StatusCode, dur)
		}
	}

	// 5. Owner-authenticated /code, /api/code, /logs, and /api/tests on https://test.dialtone.earth/
	//    require the separate dialtone-earth-test Worker token (DIALTONE_TEST_LIVE_TOKEN_FILE).
	if !hasStagingToken {
		tl.Skip("DIALTONE_TEST_LIVE_TOKEN_FILE not set; prod owner checks and prod-worker 401 rejection on test.dialtone.earth passed, skipping test-Worker owner checks")
	}

	t0 = time.Now()
	reqCodePortal, _ := http.NewRequest(http.MethodGet, stagingBase+"/code", nil)
	reqCodePortal.Header.Set("Authorization", "Bearer "+stagingToken)
	respCodePortal, err := noRedirectClient.Do(reqCodePortal)
	dur = time.Since(t0).Milliseconds()
	if err != nil {
		tl.Failf("step=test-owner-code GET %s/code expected=200 actual=error(%v) duration_ms=%d", stagingBase, err, dur)
	}
	codePortalBody, _ := io.ReadAll(io.LimitReader(respCodePortal.Body, 1<<20))
	_ = respCodePortal.Body.Close()
	codePortalHTML := string(codePortalBody)
	// dialtone-earth-test uses its own isolated R2 bucket/KV and may legitimately have zero pushed repos.
	if respCodePortal.StatusCode != http.StatusOK || !strings.Contains(codePortalHTML, "DIALTONE // CODE") {
		tl.Failf("step=test-owner-code GET %s/code expected=200+DIALTONE-CODE actual=%d has_header=%t duration_ms=%d", stagingBase, respCodePortal.StatusCode, strings.Contains(codePortalHTML, "DIALTONE // CODE"), dur)
	}
	tl.Info("step=test-owner-code GET %s/code expected=200 actual=%d duration_ms=%d", stagingBase, respCodePortal.StatusCode, dur)

	t0 = time.Now()
	reqStagingCodeApi, _ := http.NewRequest(http.MethodGet, stagingBase+"/api/code", nil)
	reqStagingCodeApi.Header.Set("Authorization", "Bearer "+stagingToken)
	respStagingCodeApi, err := noRedirectClient.Do(reqStagingCodeApi)
	dur = time.Since(t0).Milliseconds()
	if err != nil {
		tl.Failf("step=test-owner-code-api GET %s/api/code expected=200 actual=error(%v) duration_ms=%d", stagingBase, err, dur)
	}
	stagingCodeApiBody, _ := io.ReadAll(io.LimitReader(respStagingCodeApi.Body, 1<<20))
	_ = respStagingCodeApi.Body.Close()
	var stagingCodePayload struct {
		Repos []json.RawMessage `json:"repos"`
	}
	if respStagingCodeApi.StatusCode != http.StatusOK ||
		json.Unmarshal(stagingCodeApiBody, &stagingCodePayload) != nil ||
		stagingCodePayload.Repos == nil {
		tl.Failf("step=test-owner-code-api GET %s/api/code expected=200+repos-array actual=%d duration_ms=%d", stagingBase, respStagingCodeApi.StatusCode, dur)
	}
	tl.Info("step=test-owner-code-api GET %s/api/code expected=200 actual=%d repos=%d duration_ms=%d", stagingBase, respStagingCodeApi.StatusCode, len(stagingCodePayload.Repos), dur)

	t0 = time.Now()
	reqLogsPage, _ := http.NewRequest(http.MethodGet, stagingBase+"/logs", nil)
	reqLogsPage.Header.Set("Authorization", "Bearer "+stagingToken)
	respLogsPage, err := noRedirectClient.Do(reqLogsPage)
	dur = time.Since(t0).Milliseconds()
	if err != nil {
		tl.Failf("step=test-owner-logs GET %s/logs expected=200 actual=error(%v) duration_ms=%d", stagingBase, err, dur)
	}
	logsPageBody, _ := io.ReadAll(io.LimitReader(respLogsPage.Body, 1<<20))
	_ = respLogsPage.Body.Close()
	if respLogsPage.StatusCode != http.StatusOK || !strings.Contains(strings.ToLower(string(logsPageBody)), "<html") {
		tl.Failf("step=test-owner-logs GET %s/logs expected=200+html actual=%d duration_ms=%d", stagingBase, respLogsPage.StatusCode, dur)
	}
	tl.Info("step=test-owner-logs GET %s/logs expected=200 actual=%d duration_ms=%d", stagingBase, respLogsPage.StatusCode, dur)

	t0 = time.Now()
	reqStagingTests, _ := http.NewRequest(http.MethodGet, stagingBase+"/api/tests", nil)
	reqStagingTests.Header.Set("Authorization", "Bearer "+stagingToken)
	respStagingTests, err := noRedirectClient.Do(reqStagingTests)
	dur = time.Since(t0).Milliseconds()
	if err != nil {
		tl.Failf("step=test-owner-tests GET %s/api/tests expected=200 actual=error(%v) duration_ms=%d", stagingBase, err, dur)
	}
	stagingTestsBody, _ := io.ReadAll(io.LimitReader(respStagingTests.Body, 1<<20))
	_ = respStagingTests.Body.Close()
	if respStagingTests.StatusCode != http.StatusOK || !strings.Contains(string(stagingTestsBody), `"tests"`) {
		tl.Failf("step=test-owner-tests GET %s/api/tests expected=200+tests-json actual=%d duration_ms=%d", stagingBase, respStagingTests.StatusCode, dur)
	}
	tl.Info("step=test-owner-tests GET %s/api/tests expected=200 actual=%d duration_ms=%d", stagingBase, respStagingTests.StatusCode, dur)
	tl.Done("live prod and test owner access verified")
}
