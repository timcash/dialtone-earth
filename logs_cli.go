package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const logsUsage = `usage: dialtone logs [flags]

Query or write centralized channel diagnostic & error logs on dialtone.earth
(iOS app errors, Cloudflare Worker video/chat errors, and CLI diagnostics).

Flags:
  --channel <ch>       Channel slug (default: metal)
  --level <lvl>        Filter or write level: error | warn | info | debug
  --component <comp>   Filter or write component (e.g. video, robot-chat, ota)
  --source <src>       Filter or write source (e.g. ios, worker, cli)
  --limit <n>          Maximum entries to show (default: 30)
  --hub <url>          Hub base URL (default: https://dialtone.earth)
  --write <message>    Append a log entry instead of querying
  --code <code>        Optional short error code for --write
  --detail <text>      Optional detail text for --write
  --json               Print raw JSON response
`

type channelLogEntry struct {
	ID         string `json:"id"`
	TS         string `json:"ts"`
	Channel    string `json:"channel"`
	Level      string `json:"level"`
	Source     string `json:"source"`
	Component  string `json:"component"`
	Actor      string `json:"actor,omitempty"`
	Message    string `json:"message"`
	HTTPStatus int    `json:"http_status,omitempty"`
	Code       string `json:"code,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

func loadDialtoneEarthTokenForLogs() (string, error) {
	if envTok := strings.TrimSpace(os.Getenv("DIALTONE_EARTH_TOKEN")); envTok != "" {
		return envTok, nil
	}
	home, err := os.UserHomeDir()
	if err == nil {
		for _, cand := range []string{
			filepath.Join(home, ".config-dialtone-earth", "token"),
			filepath.Join(home, ".dialtone-earth", "token"),
		} {
			if raw, rerr := os.ReadFile(cand); rerr == nil {
				if tok := strings.TrimSpace(string(raw)); len(tok) >= 16 {
					return tok, nil
				}
			}
		}
	}
	return "", errors.New("DIALTONE_EARTH_TOKEN not found (sign in via dialtone-earth auth login or ~/.config-dialtone-earth/token)")
}

func runLogs(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("logs", flag.ContinueOnError)
	fs.SetOutput(stderr)

	channel := fs.String("channel", "metal", "Channel slug")
	level := fs.String("level", "", "Filter or write level (error|warn|info|debug)")
	component := fs.String("component", "", "Filter or write component (video|robot-chat|ota)")
	source := fs.String("source", "", "Filter or write source (ios|worker|cli)")
	limit := fs.Int("limit", 30, "Max log entries")
	hub := fs.String("hub", "https://dialtone.earth", "Dialtone Earth hub URL")
	writeMsg := fs.String("write", "", "Write a log entry instead of reading")
	code := fs.String("code", "", "Optional short code for --write")
	detail := fs.String("detail", "", "Optional detail for --write")
	asJSON := fs.Bool("json", false, "Output raw JSON")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, logsUsage)
			return nil
		}
		return err
	}

	tok, err := loadDialtoneEarthTokenForLogs()
	if err != nil {
		return err
	}
	base := strings.TrimRight(strings.TrimSpace(*hub), "/")
	ch := strings.TrimSpace(*channel)
	if ch == "" {
		ch = "metal"
	}

	client := &http.Client{Timeout: 15 * time.Second}

	if msg := strings.TrimSpace(*writeMsg); msg != "" {
		lvl := strings.TrimSpace(*level)
		if lvl == "" {
			lvl = "info"
		}
		comp := strings.TrimSpace(*component)
		if comp == "" {
			comp = "cli"
		}
		src := strings.TrimSpace(*source)
		if src == "" {
			src = "cli"
		}
		payload := map[string]any{
			"level":     lvl,
			"component": comp,
			"source":    src,
			"message":   msg,
		}
		if strings.TrimSpace(*code) != "" {
			payload["code"] = strings.TrimSpace(*code)
		}
		if strings.TrimSpace(*detail) != "" {
			payload["detail"] = strings.TrimSpace(*detail)
		}
		bodyBytes, _ := json.Marshal(payload)
		endpoint := fmt.Sprintf("%s/api/channels/%s/logs", base, url.PathEscape(ch))
		req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "dialtone-logs/1.0")
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
		if resp.StatusCode >= 400 {
			return fmt.Errorf("POST %s -> HTTP %d: %s", endpoint, resp.StatusCode, strings.TrimSpace(string(raw)))
		}
		if *asJSON {
			fmt.Fprintln(stdout, strings.TrimSpace(string(raw)))
			return nil
		}
		fmt.Fprintf(stdout, "logged [%s/%s] on #%s: %s\n", lvl, comp, ch, msg)
		return nil
	}

	q := url.Values{}
	if v := strings.TrimSpace(*level); v != "" {
		q.Set("level", v)
	}
	if v := strings.TrimSpace(*component); v != "" {
		q.Set("component", v)
	}
	if v := strings.TrimSpace(*source); v != "" {
		q.Set("source", v)
	}
	if *limit > 0 {
		q.Set("limit", fmt.Sprintf("%d", *limit))
	}
	endpoint := fmt.Sprintf("%s/api/channels/%s/logs?%s", base, url.PathEscape(ch), q.Encode())
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "dialtone-logs/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("GET %s -> HTTP %d: %s", endpoint, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if *asJSON {
		fmt.Fprintln(stdout, strings.TrimSpace(string(raw)))
		return nil
	}
	var parsed struct {
		OK      bool              `json:"ok"`
		Channel string            `json:"channel"`
		Total   int               `json:"total"`
		Count   int               `json:"count"`
		Entries []channelLogEntry `json:"entries"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return fmt.Errorf("parse logs response: %w", err)
	}
	if len(parsed.Entries) == 0 {
		fmt.Fprintf(stdout, "#%s: no matching log entries (total=%d)\n", ch, parsed.Total)
		return nil
	}
	fmt.Fprintf(stdout, "#%s logs (%d/%d):\n", ch, parsed.Count, parsed.Total)
	for _, e := range parsed.Entries {
		tsShort := e.TS
		if len(tsShort) >= 19 {
			tsShort = tsShort[11:19]
		}
		extra := ""
		if e.HTTPStatus > 0 {
			extra += fmt.Sprintf(" http=%d", e.HTTPStatus)
		}
		if e.Code != "" {
			extra += " code=" + e.Code
		}
		if e.Detail != "" {
			extra += " | " + e.Detail
		}
		fmt.Fprintf(stdout, "  %s [%-5s] %-10s %-10s %s%s\n", tsShort, strings.ToUpper(e.Level), e.Source, e.Component, e.Message, extra)
	}
	return nil
}
