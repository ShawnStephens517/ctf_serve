package server

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"sort"
	"strings"
	"time"
)

// Zip limits. They protect this server from being asked to read or send an
// unbounded tree; they do not protect the client (the receiver should still
// treat any archive as untrusted).
const (
	// DefaultZipMaxMB is the default cap on the summed size of a zipped tree.
	DefaultZipMaxMB = 4096
	// DefaultZipMaxFiles is the default cap on entries (files and folders).
	DefaultZipMaxFiles = 10000

	zipMaxDepth   = 32
	zipConcurrent = 4
)

var errZipTooBig = errors.New("zip: tree exceeds the size or entry limit")

type zipEntry struct {
	rel  string // root-relative, slash separated
	name string // name inside the archive
	dir  bool
	size int64
	mode fs.FileMode
	mod  time.Time
}

// zipper streams a directory as a ZIP archive without a temporary file.
type zipper struct {
	deflate  bool
	maxBytes int64 // 0 = unlimited
	maxFiles int   // 0 = unlimited
	sem      chan struct{}
}

func newZipper(deflate bool, maxMB int64, maxFiles int) *zipper {
	if maxMB < 0 {
		maxMB = DefaultZipMaxMB
	}
	return &zipper{deflate: deflate, maxBytes: maxMB << 20, maxFiles: maxFiles, sem: make(chan struct{}, zipConcurrent)}
}

// zipName returns the archive's base name for a root-relative directory. The
// served root itself is called "files" so the real directory name is not
// disclosed.
func zipName(rel string) string {
	if rel == "." {
		return "files"
	}
	return cleanZipPart(path.Base(rel))
}

// cleanZipPart makes one name safe for use inside an archive: no backslashes
// (Windows would read them as separators), no control characters, and never
// "." or "..".
func cleanZipPart(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < 0x20, r == 0x7f, r == '\\', r == '/', r == 0xfffd:
			b.WriteByte('_')
		default:
			b.WriteRune(r)
		}
	}
	out := b.String()
	if out == "" || out == "." || out == ".." {
		return "_"
	}
	return out
}

// plan walks dirRel through the root (so symlinks cannot leave it), applies
// the visibility policy and the caps, and returns the entries in a stable
// order. Symlinks to directories are skipped (no loops, no duplicated trees);
// symlinks to files are followed only while they stay inside the root, which
// os.Root enforces. Only regular files are archived, so a FIFO or device can
// never block the stream.
func (h *fileHandler) plan(z *zipper, dirRel, prefix string) ([]zipEntry, error) {
	var out []zipEntry
	var total int64
	var walk func(rel, name string, depth int) error
	walk = func(rel, name string, depth int) error {
		if depth > zipMaxDepth {
			return errZipTooBig
		}
		d, err := h.root.Open(rel)
		if err != nil {
			return nil // vanished or unreadable: leave it out
		}
		des, err := d.ReadDir(-1)
		_ = d.Close()
		if err != nil {
			return nil
		}
		sort.Slice(des, func(i, j int) bool { return des[i].Name() < des[j].Name() })
		for _, de := range des {
			child := path.Join(rel, de.Name())
			if rel == "." {
				child = de.Name()
			}
			st, err := h.root.Stat(child)
			if err != nil {
				continue // broken link or escape attempt
			}
			isDir := st.IsDir()
			if !h.pol.permitted(child, isDir) {
				continue
			}
			ename := name + "/" + cleanZipPart(de.Name())
			switch {
			case isDir:
				if de.Type()&fs.ModeSymlink != 0 {
					continue
				}
				if z.maxFiles > 0 && len(out) >= z.maxFiles {
					return errZipTooBig
				}
				out = append(out, zipEntry{rel: child, name: ename + "/", dir: true, mode: st.Mode(), mod: st.ModTime()})
				if err := walk(child, ename, depth+1); err != nil {
					return err
				}
			case st.Mode().IsRegular():
				if z.maxFiles > 0 && len(out) >= z.maxFiles {
					return errZipTooBig
				}
				total += st.Size()
				if z.maxBytes > 0 && total > z.maxBytes {
					return errZipTooBig
				}
				out = append(out, zipEntry{rel: child, name: ename, size: st.Size(), mode: st.Mode(), mod: st.ModTime()})
			}
		}
		return nil
	}
	if err := walk(dirRel, prefix, 0); err != nil {
		return nil, err
	}
	return out, nil
}

// serveZip answers GET/HEAD ?zip for the directory at rel.
func (h *fileHandler) serveZip(w http.ResponseWriter, r *http.Request, rel string) {
	z := h.zip
	select {
	case z.sem <- struct{}{}:
		defer func() { <-z.sem }()
	default:
		w.Header().Set("Retry-After", "5")
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return
	}
	base := zipName(rel)
	entries, err := h.plan(z, rel, base)
	if err != nil {
		http.Error(w, "Payload Too Large", http.StatusRequestEntityTooLarge)
		return
	}
	hd := w.Header()
	hd.Set("Content-Type", "application/zip")
	hd.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": base + ".zip"}))
	hd.Set("Cache-Control", "no-store")
	if r.Method == http.MethodHead {
		return
	}
	zw := zip.NewWriter(w)
	method := zip.Store
	if z.deflate {
		method = zip.Deflate
	}
	ctx := r.Context()
	buf := make([]byte, 64<<10)
	for _, e := range entries {
		if ctx.Err() != nil {
			return
		}
		hdr := &zip.FileHeader{Name: e.name, Method: method, Modified: e.mod}
		if e.dir {
			hdr.Method = zip.Store
			hdr.SetMode(fs.ModeDir | 0o755)
		} else {
			// Keep the exec bit (useful for tools) but drop group/other write.
			hdr.SetMode(e.mode.Perm() &^ 0o022)
		}
		fw, err := zw.CreateHeader(hdr)
		if err != nil {
			return
		}
		if e.dir {
			continue
		}
		if err := h.copyEntry(fw, e, buf); err != nil {
			// Abort the connection so the client sees a failed download
			// instead of a silently short but well-formed archive.
			panic(http.ErrAbortHandler)
		}
	}
	if err := zw.Close(); err != nil {
		panic(http.ErrAbortHandler)
	}
}

// copyEntry streams one file. It reads at most the size seen while planning,
// so a file that grows during the download cannot exceed the cap, and it
// re-checks the file type after opening.
func (h *fileHandler) copyEntry(dst io.Writer, e zipEntry, buf []byte) error {
	f, err := h.root.Open(e.rel)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return fmt.Errorf("zip: %s changed", e.rel)
	}
	n, err := io.CopyBuffer(dst, io.LimitReader(f, e.size), buf)
	if err != nil {
		return err
	}
	if n != e.size {
		return fmt.Errorf("zip: %s shrank", e.rel)
	}
	return nil
}
