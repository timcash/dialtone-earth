package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// Durable Object bindings + migrations for the pure-Go Cloudflare API deployer.
// The deployer otherwise keeps all existing bindings (keep_bindings); Durable Object
// namespaces are declared explicitly from registry/wrangler(.test).jsonc and the pending
// migrations (after the script's current migration_tag) are sent with the upload.

type workerDOBinding struct {
	Name       string `json:"name"`
	ClassName  string `json:"class_name"`
	ScriptName string `json:"script_name,omitempty"`
}

type workerMigration struct {
	Tag               string   `json:"tag"`
	NewClasses        []string `json:"new_classes,omitempty"`
	NewSqliteClasses  []string `json:"new_sqlite_classes,omitempty"`
	DeletedClasses    []string `json:"deleted_classes,omitempty"`
	RenamedClasses    []any    `json:"renamed_classes,omitempty"`
	TransferedClasses []any    `json:"transferred_classes,omitempty"`
}

type workerDOConfig struct {
	Bindings   []workerDOBinding
	Migrations []workerMigration
}

// wranglerConfigForScript returns registry/wrangler.test.jsonc for the -test Worker and
// registry/wrangler.jsonc otherwise.
func wranglerConfigForScript(root, scriptName string) string {
	if scriptName == defaultWorkerName+"-test" {
		return filepath.Join(root, "registry", "wrangler.test.jsonc")
	}
	return filepath.Join(root, "registry", "wrangler.jsonc")
}

// stripJSONC removes // and /* */ comments (outside strings) and trailing commas.
func stripJSONC(in []byte) []byte {
	var out []byte
	inStr, esc := false, false
	for i := 0; i < len(in); i++ {
		c := in[i]
		if inStr {
			out = append(out, c)
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			out = append(out, c)
			continue
		}
		if c == '/' && i+1 < len(in) && in[i+1] == '/' {
			for i < len(in) && in[i] != '\n' {
				i++
			}
			if i < len(in) {
				out = append(out, '\n')
			}
			continue
		}
		if c == '/' && i+1 < len(in) && in[i+1] == '*' {
			i += 2
			for i+1 < len(in) && !(in[i] == '*' && in[i+1] == '/') {
				i++
			}
			i++
			continue
		}
		out = append(out, c)
	}
	// trailing commas: ",<ws>}" or ",<ws>]"
	var res []byte
	inStr, esc = false, false
	for i := 0; i < len(out); i++ {
		c := out[i]
		if inStr {
			res = append(res, c)
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
		}
		if c == ',' {
			j := i + 1
			for j < len(out) && (out[j] == ' ' || out[j] == '\n' || out[j] == '\r' || out[j] == '\t') {
				j++
			}
			if j < len(out) && (out[j] == '}' || out[j] == ']') {
				continue
			}
		}
		res = append(res, c)
	}
	return res
}

func loadWorkerDOConfig(path string) (workerDOConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return workerDOConfig{}, err
	}
	var parsed struct {
		DurableObjects struct {
			Bindings []workerDOBinding `json:"bindings"`
		} `json:"durable_objects"`
		Migrations []workerMigration `json:"migrations"`
	}
	if err := json.Unmarshal(stripJSONC(raw), &parsed); err != nil {
		return workerDOConfig{}, fmt.Errorf("parse %s: %w", filepath.Base(path), err)
	}
	for _, b := range parsed.DurableObjects.Bindings {
		if strings.TrimSpace(b.Name) == "" || strings.TrimSpace(b.ClassName) == "" {
			return workerDOConfig{}, fmt.Errorf("%s: durable_objects binding needs name and class_name", filepath.Base(path))
		}
	}
	seen := map[string]bool{}
	for _, m := range parsed.Migrations {
		if strings.TrimSpace(m.Tag) == "" || seen[m.Tag] {
			return workerDOConfig{}, fmt.Errorf("%s: migrations need unique non-empty tags", filepath.Base(path))
		}
		seen[m.Tag] = true
	}
	return workerDOConfig{Bindings: parsed.DurableObjects.Bindings, Migrations: parsed.Migrations}, nil
}

// pendingWorkerMigrations returns the migrations after currentTag ("" = none applied yet).
func pendingWorkerMigrations(all []workerMigration, currentTag string) ([]workerMigration, error) {
	if strings.TrimSpace(currentTag) == "" {
		return all, nil
	}
	for i, m := range all {
		if m.Tag == currentTag {
			return all[i+1:], nil
		}
	}
	return nil, fmt.Errorf("Worker's current migration tag %q is not in the config's migrations; refusing to guess", currentTag)
}

// workerMigrationsMetadata builds the upload metadata "migrations" object (multi-step form).
func workerMigrationsMetadata(pending []workerMigration, currentTag string) map[string]any {
	if len(pending) == 0 {
		return nil
	}
	steps := make([]map[string]any, 0, len(pending))
	for _, m := range pending {
		step := map[string]any{}
		if len(m.NewClasses) > 0 {
			step["new_classes"] = m.NewClasses
		}
		if len(m.NewSqliteClasses) > 0 {
			step["new_sqlite_classes"] = m.NewSqliteClasses
		}
		if len(m.DeletedClasses) > 0 {
			step["deleted_classes"] = m.DeletedClasses
		}
		if len(m.RenamedClasses) > 0 {
			step["renamed_classes"] = m.RenamedClasses
		}
		if len(m.TransferedClasses) > 0 {
			step["transferred_classes"] = m.TransferedClasses
		}
		steps = append(steps, step)
	}
	out := map[string]any{"new_tag": pending[len(pending)-1].Tag, "steps": steps}
	if strings.TrimSpace(currentTag) != "" {
		out["old_tag"] = currentTag
	}
	return out
}

func workerDOBindingsMetadata(bindings []workerDOBinding) []map[string]any {
	out := make([]map[string]any, 0, len(bindings))
	for _, b := range bindings {
		m := map[string]any{"type": "durable_object_namespace", "name": b.Name, "class_name": b.ClassName}
		if b.ScriptName != "" {
			m["script_name"] = b.ScriptName
		}
		out = append(out, m)
	}
	return out
}

// fetchWorkerMigrationTag reads the script's current migration_tag (read-only GET).
// found=false means the script does not exist yet.
func fetchWorkerMigrationTag(ctx context.Context, client *http.Client, apiBase, apiToken, accountID, scriptName string) (tag string, found bool, err error) {
	if apiToken == "" || accountID == "" {
		return "", false, errMissingCloudflareCreds
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("%s/accounts/%s/workers/scripts", strings.TrimRight(apiBase, "/"), accountID), nil)
	if err != nil {
		return "", false, err
	}
	req.Header.Set("Authorization", "Bearer "+apiToken)
	resp, err := client.Do(req)
	if err != nil {
		return "", false, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	var env struct {
		Success bool `json:"success"`
		Result  []struct {
			ID           string `json:"id"`
			MigrationTag string `json:"migration_tag"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || !env.Success {
		return "", false, fmt.Errorf("list Workers scripts: HTTP %d", resp.StatusCode)
	}
	for _, s := range env.Result {
		if s.ID == scriptName {
			return s.MigrationTag, true, nil
		}
	}
	return "", false, nil
}

// planWorkerDO loads DO config for scriptName and (when creds exist) the pending migrations.
// Returns bindings metadata, migrations metadata and a human summary (no secrets).
func planWorkerDO(ctx context.Context, client *http.Client, root, scriptName, apiToken, accountID string) ([]map[string]any, map[string]any, []string, error) {
	cfg, err := loadWorkerDOConfig(wranglerConfigForScript(root, scriptName))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil, nil
		}
		return nil, nil, nil, err
	}
	var summary []string
	bindings := workerDOBindingsMetadata(cfg.Bindings)
	for _, b := range cfg.Bindings {
		summary = append(summary, fmt.Sprintf("durable_object_namespace %s -> class %s", b.Name, b.ClassName))
	}
	if len(cfg.Migrations) == 0 {
		return bindings, nil, summary, nil
	}
	currentTag, known := "", false
	if apiToken != "" && accountID != "" {
		tag, _, ferr := fetchWorkerMigrationTag(ctx, client, "https://api.cloudflare.com/client/v4", apiToken, accountID, scriptName)
		if ferr != nil {
			return nil, nil, nil, ferr
		}
		currentTag, known = tag, true
	}
	pending, err := pendingWorkerMigrations(cfg.Migrations, currentTag)
	if err != nil {
		return nil, nil, nil, err
	}
	mig := workerMigrationsMetadata(pending, currentTag)
	switch {
	case !known:
		summary = append(summary, fmt.Sprintf("migrations: current tag unknown (no API token/account id); would apply all %d through %q", len(pending), cfg.Migrations[len(cfg.Migrations)-1].Tag))
	case len(pending) == 0:
		summary = append(summary, fmt.Sprintf("migrations: none pending (current tag %q)", currentTag))
	default:
		tags := make([]string, 0, len(pending))
		for _, m := range pending {
			desc := m.Tag
			if len(m.NewSqliteClasses) > 0 {
				desc += " (new_sqlite_classes: " + strings.Join(m.NewSqliteClasses, ",") + ")"
			}
			tags = append(tags, desc)
		}
		from := currentTag
		if from == "" {
			from = "(none)"
		}
		summary = append(summary, fmt.Sprintf("migrations: %s -> apply %s", from, strings.Join(tags, ", ")))
	}
	return bindings, mig, summary, nil
}

type workerVPCServiceBinding struct {
	Binding   string `json:"binding"`
	ServiceID string `json:"service_id"`
}

func loadWorkerVPCServiceBindings(path string) ([]map[string]any, []string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	var parsed struct {
		VPCServices []workerVPCServiceBinding `json:"vpc_services"`
	}
	if err := json.Unmarshal(stripJSONC(raw), &parsed); err != nil {
		return nil, nil, fmt.Errorf("parse vpc_services in %s: %w", filepath.Base(path), err)
	}
	var bindings []map[string]any
	var summary []string
	for _, v := range parsed.VPCServices {
		name := strings.TrimSpace(v.Binding)
		sid := strings.TrimSpace(v.ServiceID)
		if name == "" || sid == "" {
			continue
		}
		bindings = append(bindings, map[string]any{
			"type":       "vpc_service",
			"name":       name,
			"service_id": sid,
		})
		summary = append(summary, fmt.Sprintf("vpc_service %s -> %s", name, sid))
	}
	return bindings, summary, nil
}

