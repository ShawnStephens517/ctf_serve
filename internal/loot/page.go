//go:build loot

package loot

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/shawnstephens517/ctf_serve/internal/listing"
	"github.com/shawnstephens517/ctf_serve/web"
)

// pageCSP is strict: scripts and styles only from this origin, no inline
// code, no framing, forms and fetches to this origin only.
const pageCSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

type asset struct {
	ct   string
	data []byte
}

var (
	assetOnce sync.Once
	assetMap  map[string]asset
	assetHash string
)

func loadAssets() map[string]asset {
	assetOnce.Do(func() {
		read := func(f fs.FS, name string) []byte {
			b, err := fs.ReadFile(f, "assets/"+name)
			if err != nil {
				panic(fmt.Sprintf("embedded %s missing: %v", name, err))
			}
			return b
		}
		assetMap = map[string]asset{
			"app.css":    {"text/css; charset=utf-8", read(web.Assets, "app.css")},
			"upload.css": {"text/css; charset=utf-8", read(web.UploadAssets, "upload.css")},
			"upload.js":  {"text/javascript; charset=utf-8", read(web.UploadAssets, "upload.js")},
		}
		h := sha256.New()
		for _, n := range []string{"app.css", "upload.css", "upload.js"} {
			h.Write(assetMap[n].data)
		}
		assetHash = hex.EncodeToString(h.Sum(nil))[:12]
	})
	return assetMap
}

func assetVer() string { loadAssets(); return assetHash }

func (h *Handler) assetFor(r *http.Request) (asset, bool) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return asset{}, false
	}
	name, ok := strings.CutPrefix(r.URL.Path, listing.AssetBase)
	if !ok {
		return asset{}, false
	}
	a, ok := h.assets[name]
	return a, ok
}

func (h *Handler) serveAsset(w http.ResponseWriter, r *http.Request, a asset) {
	hd := w.Header()
	hd.Set("Content-Type", a.ct)
	if r.URL.Query().Get("v") == assetVer() {
		hd.Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		hd.Set("Cache-Control", "no-cache")
	}
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(a.data))
}

func pageTheme(t string) string {
	switch t {
	case listing.ThemeLight, listing.ThemeAuto:
		return t
	}
	return listing.ThemeDark
}

type pageData struct {
	Action string
	Drop   bool
	Recent []Received

	// filled in by page
	Theme, AssetBase, Ver string
	Max                   int64
}

type resultData struct {
	Theme, AssetBase, Ver string
	Back                  string
	Files                 []Received
}

func (h *Handler) page(w http.ResponseWriter, r *http.Request, d pageData, headOnly bool) {
	d.Theme, d.AssetBase, d.Ver, d.Max = h.theme, listing.AssetBase, assetVer(), h.cfg.MaxSize
	var b bytes.Buffer
	if err := pageTmpl.Execute(&b, d); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if headOnly {
		return
	}
	_, _ = w.Write(b.Bytes()) // #nosec G705 -- produced by html/template
}

var funcs = template.FuncMap{
	"human": humanSize,
	"ts":    func(t time.Time) string { return t.Format("15:04:05") },
}

func humanSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit && exp < 4; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTP"[exp])
}

const pageHead = `<!DOCTYPE html>
<html lang="en" class="theme-{{ .Theme }}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark light">
<title>Upload</title>
<link rel="stylesheet" href="{{ .AssetBase }}app.css?v={{ .Ver }}">
<link rel="stylesheet" href="{{ .AssetBase }}upload.css?v={{ .Ver }}">
<script src="{{ .AssetBase }}upload.js?v={{ .Ver }}" defer></script>
</head>`

const recvTable = `<table class="files recv" id="recv">
<thead><tr><th class="c-name">Name</th><th class="c-size">Size</th><th class="c-hash">SHA-256</th><th class="c-date">Time</th></tr></thead>
<tbody>{{ range .Files }}
<tr><td class="c-name">{{ .Name }}</td><td class="c-size">{{ human .Size }}</td><td class="c-hash"><code>{{ .SHA256 }}</code></td><td class="c-date">{{ ts .Time }}</td></tr>{{ end }}
</tbody></table>`

var pageTmpl = template.Must(template.New("page").Funcs(funcs).Parse(pageHead + `
<body>
<main class="wrap">
<h1 class="crumbs">Upload{{ if .Drop }} <span class="lead">to this drop box</span>{{ end }}</h1>
<form id="up" class="dropzone" method="post" action="{{ .Action }}" enctype="multipart/form-data" data-max="{{ .Max }}">
<p><input id="files" type="file" name="file" multiple required></p>
<p class="js-only dz-hint">Drag and drop files here</p>
<p><button type="submit">Upload</button></p>
<p class="hint">Largest request: {{ human .Max }}.</p>
</form>
<div id="progress" class="progress js-only" hidden><progress id="bar" max="100" value="0"></progress> <span id="status"></span></div>
{{ if .Drop }}<h2 id="rh" class="js-only" hidden>Sent</h2>{{ else }}<h2 id="rh">Received</h2>{{ end }}
` + strings.ReplaceAll(strings.ReplaceAll(recvTable, "range .Files", "range .Recent"), `<table class="files recv"`, `<table class="files recv"{{ if .Drop }} hidden{{ end }}`) + `
</main>
</body>
</html>
`))

var resultTmpl = template.Must(template.New("result").Funcs(funcs).Parse(pageHead + `
<body>
<main class="wrap">
<h1 class="crumbs">Upload complete</h1>
` + recvTable + `
<p><a href="{{ .Back }}">Upload more</a></p>
</main>
</body>
</html>
`))

// record notes a stored upload in the in-memory ledger and the manifest.
func (h *Handler) record(rec Received) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ledger = append(h.ledger, rec)
	if len(h.ledger) > ledgerMax {
		h.ledger = h.ledger[len(h.ledger)-ledgerMax:]
	}
	if h.manifest != nil {
		// sha256sum-compatible: verify with `sha256sum -c MANIFEST` run in
		// the upload directory.
		if _, err := fmt.Fprintf(h.manifest, "%s  %s\n", rec.SHA256, rec.Name); err != nil && h.logger != nil {
			h.logger.Printf("[loot] manifest write failed: %v", err)
		}
	}
}

// openManifest opens the append-only manifest. It must live outside the
// upload directory so an upload can never replace it.
func openManifest(p string, notIn ...string) (*os.File, error) {
	full, err := resolveOutside(p, notIn...)
	if err != nil {
		return nil, fmt.Errorf("--manifest: %w", err)
	}
	f, err := os.OpenFile(full, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600) // #nosec G304 -- operator-supplied path
	if err != nil {
		return nil, fmt.Errorf("--manifest: %w", err)
	}
	return f, nil
}
