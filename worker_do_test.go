package main

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

func TestWorkerDOConfigFromRegistryWranglerFiles(t *testing.T) {
	root, err := projectRoot()
	if err != nil {
		t.Fatal(err)
	}
	for _, script := range []string{"dialtone-earth", "dialtone-earth-test"} {
		cfg, err := loadWorkerDOConfig(wranglerConfigForScript(root, script))
		if err != nil {
			t.Fatalf("%s: %v", script, err)
		}
		if len(cfg.Bindings) != 1 || cfg.Bindings[0].Name != "MESH_CHANNEL" || cfg.Bindings[0].ClassName != "MeshChannelDO" {
			t.Fatalf("%s bindings: %+v", script, cfg.Bindings)
		}
		if len(cfg.Migrations) != 1 || cfg.Migrations[0].Tag != "v1-mesh-channel" || cfg.Migrations[0].NewSqliteClasses[0] != "MeshChannelDO" {
			t.Fatalf("%s migrations: %+v", script, cfg.Migrations)
		}
		vpc, _, err := loadWorkerVPCServiceBindings(wranglerConfigForScript(root, script))
		if err != nil {
			t.Fatalf("%s vpc: %v", script, err)
		}
		if len(vpc) != 1 || vpc[0]["type"] != "vpc_service" || vpc[0]["name"] != "METAL_ORIGIN" {
			t.Fatalf("%s vpc bindings: %+v", script, vpc)
		}
	}
	if !strings.HasSuffix(filepath.ToSlash(wranglerConfigForScript(root, "dialtone-earth-test")), "registry/wrangler.test.jsonc") {
		t.Fatal("test target must use wrangler.test.jsonc")
	}
}

func TestStripJSONCKeepsStringsAndDropsCommentsAndTrailingCommas(t *testing.T) {
	in := []byte(`{
  // comment
  "url": "http://x//y", /* block */
  "a": [1, 2,],
}`)
	var v map[string]any
	if err := json.Unmarshal(stripJSONC(in), &v); err != nil {
		t.Fatalf("%v: %s", err, stripJSONC(in))
	}
	if v["url"] != "http://x//y" {
		t.Fatalf("string mangled: %v", v["url"])
	}
}

func TestPendingWorkerMigrationsAndMetadata(t *testing.T) {
	all := []workerMigration{{Tag: "v1", NewSqliteClasses: []string{"A"}}, {Tag: "v2", NewSqliteClasses: []string{"B"}}}
	p, err := pendingWorkerMigrations(all, "")
	if err != nil || len(p) != 2 {
		t.Fatal(p, err)
	}
	md := workerMigrationsMetadata(p, "")
	if md["new_tag"] != "v2" || md["old_tag"] != nil || len(md["steps"].([]map[string]any)) != 2 {
		t.Fatalf("metadata: %v", md)
	}
	p, _ = pendingWorkerMigrations(all, "v1")
	md = workerMigrationsMetadata(p, "v1")
	if len(p) != 1 || md["old_tag"] != "v1" || md["new_tag"] != "v2" {
		t.Fatalf("after v1: %v", md)
	}
	if p, _ := pendingWorkerMigrations(all, "v2"); workerMigrationsMetadata(p, "v2") != nil {
		t.Fatal("nothing pending must yield no migrations metadata")
	}
	if _, err := pendingWorkerMigrations(all, "zzz"); err == nil {
		t.Fatal("unknown current tag must refuse")
	}
	b := workerDOBindingsMetadata([]workerDOBinding{{Name: "MESH_CHANNEL", ClassName: "MeshChannelDO"}})
	if b[0]["type"] != "durable_object_namespace" || b[0]["class_name"] != "MeshChannelDO" {
		t.Fatalf("binding metadata: %v", b)
	}
}

func TestPlanWorkerDOWithoutCredsIsOffline(t *testing.T) {
	root, _ := projectRoot()
	bindings, mig, summary, err := planWorkerDO(context.Background(), &http.Client{Transport: failTransport{t}}, root, "dialtone-earth", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(bindings) != 1 || mig["new_tag"] != "v1-mesh-channel" || len(summary) != 2 || !strings.Contains(summary[1], "unknown") {
		t.Fatalf("plan: %v %v %v", bindings, mig, summary)
	}
}

type failTransport struct{ t *testing.T }

func (f failTransport) RoundTrip(*http.Request) (*http.Response, error) {
	f.t.Fatal("no network call expected without credentials")
	return nil, nil
}
