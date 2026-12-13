package server

import (
	"errors"
	"fmt"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"

	"github.com/shawnstephens517/ctf_serve/internal/listing"
)

func assetHandler() http.Handler {
	fsrv := http.FileServerFS(listing.Assets())
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("v") == listing.AssetVersion() {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		fsrv.ServeHTTP(w, r)
	})
}

// fileHandler serves files and directory listings confined to an os.Root.
// os.Root refuses ".." traversal and symlinks that point outside the root,
// closing the escape paths a prefix check on a string path would miss.
type fileHandler struct {
	root      *os.Root
	pol       policy
	theme     string
	sig       string // Server header value, for the Apache footer
	noListing bool
	hasher    *hasher
	zip       *zipper
}

// resolve turns a request path into a clean root-relative path ("." for the
// root) and reports whether the client asked for a directory (trailing slash).
// It is pure so it can be fuzzed.
func resolve(urlPath string) (rel string, wantDir bool) {
	clean := path.Clean("/" + urlPath)
	rel = strings.TrimPrefix(clean, "/")
	if rel == "" {
		rel = "."
	}
	return rel, strings.HasSuffix(urlPath, "/")
}

func (h *fileHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	rel, wantDir := resolve(r.URL.Path)
	// Hidden/denied names are refused before touching the filesystem so they
	// are indistinguishable from missing files.
	if !h.pol.permitted(rel, true) {
		http.NotFound(w, r)
		return
	}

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
		if h.noListing {
			http.NotFound(w, r)
			return
		}
		if !wantDir {
			// Redirect to canonical slash form so relative links resolve.
			u := url.URL{Path: "/" + strings.TrimSuffix(rel, "/") + "/", RawQuery: r.URL.RawQuery}
			if rel == "." {
				u.Path = "/"
			}
			http.Redirect(w, r, u.String(), http.StatusMovedPermanently)
			return
		}
		if _, ok := r.URL.Query()["zip"]; ok {
			h.serveZip(w, r, rel)
			return
		}
		h.list(w, r, f, rel)
		return
	}
	if wantDir || !h.pol.permitted(rel, false) {
		http.NotFound(w, r)
		return
	}
	if algos := r.URL.Query()["hash"]; len(algos) > 0 {
		h.hasher.serve(w, r, f, rel, st, strings.ToLower(algos[0]))
		return
	}
	ct := mime.TypeByExtension(path.Ext(rel))
	if ct == "" {
		ct = "application/octet-stream"
	}
	hd := w.Header()
	hd.Set("Content-Type", ct)
	// A validator lets If-Range / If-None-Match work for resumed downloads.
	hd.Set("ETag", fmt.Sprintf(`"%x-%x"`, st.ModTime().UnixNano(), st.Size()))
	http.ServeContent(w, r, st.Name(), st.ModTime(), f)
}

func (h *fileHandler) list(w http.ResponseWriter, r *http.Request, dir *os.File, rel string) {
	des, err := dir.ReadDir(-1)
	if err != nil {
		fail(w, err)
		return
	}
	entries := make([]listing.Entry, 0, len(des))
	for _, de := range des {
		child := path.Join(rel, de.Name())
		if rel == "." {
			child = de.Name()
		}
		// Stat through the root so symlinks are followed but cannot escape;
		// escaping or broken links are hidden from the listing.
		st, err := h.root.Stat(child)
		if err != nil || !h.pol.permitted(child, st.IsDir()) {
			continue
		}
		entries = append(entries, listing.Entry{Name: de.Name(), IsDir: st.IsDir(), Size: st.Size(), ModTime: st.ModTime()})
	}
	urlPath := "/"
	if rel != "." {
		urlPath = "/" + rel + "/"
	}
	host, port := hostPort(r)
	key, order := listing.ParseSort(r.URL.Query())
	body, err := listing.Render(listing.Params{
		Path: urlPath, Entries: entries, Theme: h.theme, Sort: key, Order: order,
		Signature: apacheSignature(h.sig), Host: host, Port: port, Zip: true,
	})
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	hd := w.Header()
	hd.Set("Content-Type", "text/html; charset=utf-8")
	hd.Set("Content-Security-Policy", listing.CSP(h.theme))
	hd.Set("Cache-Control", "no-store")
	hd.Set("X-Frame-Options", "DENY")
	hd.Set("Cross-Origin-Opener-Policy", "same-origin")
	hd.Set("Cross-Origin-Resource-Policy", "same-origin")
	hd.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
	_, _ = w.Write(body) // #nosec G705 -- body is produced by html/template (auto-escaped)
}

// apacheSignature reuses the Server header for the footer when it is an
// Apache string, so page and header agree.
func apacheSignature(sig string) string {
	if strings.HasPrefix(strings.ToLower(sig), "apache") {
		return sig
	}
	return ""
}

func hostPort(r *http.Request) (host, port string) {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		host, port = r.Host, "80"
		if r.TLS != nil {
			port = "443"
		}
	}
	return host, port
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
