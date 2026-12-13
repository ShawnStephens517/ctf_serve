package server

import (
	"errors"
	"io/fs"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"

	"github.com/shawnstephens517/ctf_serve/internal/listing"
)

const listingCSP = "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

func iconHandler() http.Handler {
	fsrv := http.FileServerFS(listing.Icons())
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=86400")
		fsrv.ServeHTTP(w, r)
	})
}

// fileHandler serves files and directory listings confined to an os.Root.
// os.Root refuses ".." traversal and symlinks that point outside the root,
// closing the escape paths a prefix check on a string path would miss.
type fileHandler struct{ root *os.Root }

func (h *fileHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	clean := path.Clean("/" + r.URL.Path)
	rel := strings.TrimPrefix(clean, "/")
	if rel == "" {
		rel = "."
	}
	wantDir := strings.HasSuffix(r.URL.Path, "/")

	f, err := h.root.Open(rel)
	if err != nil {
		fail(w, err)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		fail(w, err)
		return
	}

	if st.IsDir() {
		if !wantDir {
			// Redirect to canonical slash form so relative links resolve.
			u := url.URL{Path: strings.TrimSuffix(clean, "/") + "/", RawQuery: r.URL.RawQuery}
			http.Redirect(w, r, u.String(), http.StatusMovedPermanently)
			return
		}
		h.list(w, r, f, clean)
		return
	}
	if wantDir {
		http.NotFound(w, r)
		return
	}
	ct := mime.TypeByExtension(path.Ext(rel))
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	http.ServeContent(w, r, st.Name(), st.ModTime(), f)
}

func (h *fileHandler) list(w http.ResponseWriter, r *http.Request, dir *os.File, clean string) {
	des, err := dir.ReadDir(-1)
	if err != nil {
		fail(w, err)
		return
	}
	base := strings.TrimPrefix(clean, "/")
	if base == "" {
		base = "."
	}
	entries := make([]listing.Entry, 0, len(des))
	for _, de := range des {
		// Stat through the root so symlinks are followed but cannot escape;
		// escaping or broken links are hidden from the listing.
		st, err := h.root.Stat(path.Join(base, de.Name()))
		if err != nil {
			continue
		}
		entries = append(entries, listing.Entry{Name: de.Name(), IsDir: st.IsDir(), Size: st.Size()})
	}
	urlPath := clean
	if urlPath != "/" {
		urlPath += "/"
	}
	body, err := listing.Render(urlPath, entries)
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	hd := w.Header()
	hd.Set("Content-Type", "text/html; charset=utf-8")
	hd.Set("Content-Security-Policy", listingCSP)
	hd.Set("Cache-Control", "no-store")
	_, _ = w.Write(body) // #nosec G705 -- body is produced by html/template (auto-escaped)
}

// fail maps filesystem errors to generic responses. Missing files and escape
// attempts (".." or symlinks leaving the root) both give 404 so the server
// leaks nothing about the filesystem.
func fail(w http.ResponseWriter, err error) {
	if errors.Is(err, fs.ErrPermission) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	http.Error(w, "Not Found", http.StatusNotFound)
}
