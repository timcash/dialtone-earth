package runtime

import (
	"encoding/json"
	"fmt"
	"html"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/timcash/dialtone-earth/cli/internal/config"
)

// CodeFileEntry describes a repository source file exposed under /code.
type CodeFileEntry struct {
	Path   string `json:"path"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// CodeManifest is written to dist/code/manifest.json and served at /code/manifest.json.
type CodeManifest struct {
	Repo        string          `json:"repo"`
	Route       string          `json:"route"`
	GeneratedAt string          `json:"generated_at"`
	FileCount   int             `json:"file_count"`
	TotalBytes  int64           `json:"total_bytes"`
	Files       []CodeFileEntry `json:"files"`
}

// CodePackageResult summarizes packaged /code outputs written under dist/code.
type CodePackageResult struct {
	Route          string `json:"route"`
	OutputDir      string `json:"output_dir"`
	IndexHTML      string `json:"index_html"`
	ManifestPath   string `json:"manifest_path"`
	ArchivePath    string `json:"archive_path"`
	ArchiveSHA256  string `json:"archive_sha256"`
	FileCount      int    `json:"file_count"`
	TotalBytes     int64  `json:"total_bytes"`
}

var excludedCodeDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"dist":         true,
	".vite":        true,
	".wrangler":    true,
	".vscode":      true,
	".idea":        true,
}

var excludedRootDirs = map[string]bool{
	"logs":   true,
	"bin":    true,
	"deploy": true,
}

var excludedCodeExts = map[string]bool{
	".key":   true,
	".pem":   true,
	".p12":   true,
	".pfx":   true,
	".exe":   true,
	".dll":   true,
	".so":    true,
	".dylib": true,
	".test":  true,
	".out":   true,
}

func isExcludedCodeFile(rel string) bool {
	slash := filepath.ToSlash(rel)
	parts := strings.Split(slash, "/")
	if len(parts) > 0 && excludedRootDirs[parts[0]] {
		return true
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return true
		}
		if excludedCodeDirs[part] {
			return true
		}
	}
	base := strings.ToLower(parts[len(parts)-1])
	if base == ".env" || strings.HasPrefix(base, ".env.") || base == ".ds_store" || base == "thumbs.db" {
		return true
	}
	if strings.Contains(base, "secret") && strings.HasSuffix(base, ".json") {
		return true
	}
	if excludedCodeExts[strings.ToLower(filepath.Ext(base))] {
		return true
	}
	return false
}

// ListSourceFiles enumerates safe, non-ignored, non-secret source files in root.
func ListSourceFiles(root string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == root {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		slash := filepath.ToSlash(rel)
		if d.IsDir() {
			if excludedCodeDirs[d.Name()] || (!strings.Contains(slash, "/") && excludedRootDirs[d.Name()]) {
				return filepath.SkipDir
			}
			return nil
		}
		if isExcludedCodeFile(slash) {
			return nil
		}
		files = append(files, slash)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	return files, nil
}

// BuildCodeManifest hashes and indexes all repo source files for /code.
func BuildCodeManifest(root string, cfg config.RepoConfig) (CodeManifest, error) {
	files, err := ListSourceFiles(root)
	if err != nil {
		return CodeManifest{}, err
	}
	route := cfg.CodeRoute
	if strings.TrimSpace(route) == "" {
		route = "/code"
	}
	manifest := CodeManifest{
		Repo:        cfg.Name,
		Route:       route,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Files:       make([]CodeFileEntry, 0, len(files)),
	}
	for _, rel := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		digest, n, err := FileSHA256(full)
		if err != nil {
			return CodeManifest{}, err
		}
		manifest.Files = append(manifest.Files, CodeFileEntry{
			Path:   rel,
			Bytes:  n,
			SHA256: digest,
		})
		manifest.TotalBytes += n
	}
	manifest.FileCount = len(manifest.Files)
	return manifest, nil
}

// RenderCodeIndexHTML produces a standalone monochrome HTML index for /code.
func RenderCodeIndexHTML(m CodeManifest) string {
	var b strings.Builder
	b.WriteString("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n")
	fmt.Fprintf(&b, "<title>%s - %s</title>\n", html.EscapeString(m.Repo), html.EscapeString(m.Route))
	b.WriteString("<style>body{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;background:#111;color:#eee;margin:24px;line-height:1.5}a{color:#fff}table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:6px 10px;border-bottom:1px solid #2a2a2a}th{color:#aaa}.muted{color:#888}</style>\n")
	b.WriteString("</head>\n<body>\n")
	fmt.Fprintf(&b, "<h1>%s <span class=\"muted\">%s</span></h1>\n", html.EscapeString(m.Repo), html.EscapeString(m.Route))
	fmt.Fprintf(&b, "<p class=\"muted\">%d source files (%d bytes) | <a href=\"/code/manifest.json\">manifest.json</a></p>\n", m.FileCount, m.TotalBytes)
	b.WriteString("<table><thead><tr><th>File</th><th>Bytes</th><th>SHA-256</th></tr></thead><tbody>\n")
	for _, f := range m.Files {
		short := f.SHA256
		if len(short) > 12 {
			short = short[:12]
		}
		fmt.Fprintf(&b, "<tr><td><a href=\"/code/raw/%s\">%s</a></td><td>%d</td><td class=\"muted\">%s</td></tr>\n",
			html.EscapeString(f.Path), html.EscapeString(f.Path), f.Bytes, html.EscapeString(short))
	}
	b.WriteString("</tbody></table>\n</body>\n</html>\n")
	return b.String()
}

// PackageCode writes /code index, manifest, source.tar.gz, and .sha256 files into outDir.
func PackageCode(root string, cfg config.RepoConfig, outDir string) (CodePackageResult, error) {
	manifest, err := BuildCodeManifest(root, cfg)
	if err != nil {
		return CodePackageResult{}, err
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return CodePackageResult{}, err
	}
	rawManifest, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return CodePackageResult{}, err
	}
	manifestPath := filepath.Join(outDir, "manifest.json")
	if err := os.WriteFile(manifestPath, append(rawManifest, '\n'), 0o644); err != nil {
		return CodePackageResult{}, err
	}
	if _, err := WriteSHA256File(manifestPath); err != nil {
		return CodePackageResult{}, err
	}

	indexPath := filepath.Join(outDir, "index.html")
	if err := os.WriteFile(indexPath, []byte(RenderCodeIndexHTML(manifest)), 0o644); err != nil {
		return CodePackageResult{}, err
	}

	rels := make([]string, 0, len(manifest.Files))
	for _, f := range manifest.Files {
		rels = append(rels, f.Path)
	}
	archivePath := filepath.Join(outDir, "source.tar.gz")
	if err := CreateTarGzFromFiles(root, rels, archivePath); err != nil {
		return CodePackageResult{}, err
	}
	archiveDigest, err := WriteSHA256File(archivePath)
	if err != nil {
		return CodePackageResult{}, err
	}

	return CodePackageResult{
		Route:         manifest.Route,
		OutputDir:     outDir,
		IndexHTML:     indexPath,
		ManifestPath:  manifestPath,
		ArchivePath:   archivePath,
		ArchiveSHA256: archiveDigest,
		FileCount:     manifest.FileCount,
		TotalBytes:    manifest.TotalBytes,
	}, nil
}

// NewCodeHandler returns an HTTP handler serving the repo's own source under /code.
func NewCodeHandler(root string, cfg config.RepoConfig) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		p := r.URL.Path
		switch {
		case p == "/healthz":
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_, _ = w.Write([]byte(`{"ok":true,"route":"/code"}` + "\n"))
			return
		case p == "/":
			http.Redirect(w, r, "/code", http.StatusFound)
			return
		case p == "/code" || p == "/code/":
			manifest, err := BuildCodeManifest(root, cfg)
			if err != nil {
				http.Error(w, "failed to index repository source", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte(RenderCodeIndexHTML(manifest)))
			}
			return
		case p == "/code/manifest.json":
			manifest, err := BuildCodeManifest(root, cfg)
			if err != nil {
				http.Error(w, "failed to index repository source", http.StatusInternalServerError)
				return
			}
			raw, err := json.MarshalIndent(manifest, "", "  ")
			if err != nil {
				http.Error(w, "failed to encode manifest", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			if r.Method == http.MethodGet {
				_, _ = w.Write(append(raw, '\n'))
			}
			return
		case strings.HasPrefix(p, "/code/raw/"):
			rel := strings.TrimPrefix(p, "/code/raw/")
			serveRepoFile(w, r, root, rel)
			return
		default:
			http.NotFound(w, r)
		}
	})
}

func serveRepoFile(w http.ResponseWriter, r *http.Request, root, rawRel string) {
	cleaned := strings.TrimPrefix(path.Clean("/"+rawRel), "/")
	if cleaned == "" || cleaned == "." || strings.Contains(cleaned, "..") || isExcludedCodeFile(cleaned) {
		http.NotFound(w, r)
		return
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	target := filepath.Join(absRoot, filepath.FromSlash(cleaned))
	relCheck, err := filepath.Rel(absRoot, target)
	if err != nil || strings.HasPrefix(relCheck, "..") {
		http.NotFound(w, r)
		return
	}
	info, err := os.Stat(target)
	if err != nil || info.IsDir() {
		http.NotFound(w, r)
		return
	}
	data, err := os.ReadFile(target)
	if err != nil {
		http.Error(w, "read failed", http.StatusInternalServerError)
		return
	}
	ct := mime.TypeByExtension(filepath.Ext(cleaned))
	if ct == "" {
		ct = "text/plain; charset=utf-8"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet {
		_, _ = w.Write(data)
	}
}
