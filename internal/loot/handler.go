//go:build loot

package loot

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/shawnstephens517/ctf_serve/internal/access"
	"github.com/shawnstephens517/ctf_serve/internal/listing"
)

const (
	maxParts       = 100
	maxNameLen     = 200
	idleReadWindow = 30 * time.Second
	ledgerMax      = 200
	// DropPath is the URL path every drop-box link is bound to.
	DropPath = "/drop"
)

// GenerateToken returns a random 128-bit hex token.
func GenerateToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Options configure the upload handler.
type Options struct {
	Config       Config
	ServerHeader string
	Theme        string        // page theme: dark (default), light or auto
	AccessLog    io.Writer     // nil disables logging
	Links        *access.Links // signed-link signer for drop boxes; nil disables them
	ManifestPath string        // optional sha256sum-style manifest of received files
	ServeDir     string        // the download directory; the manifest may not live in it
}

// Received is one stored upload.
type Received struct {
	Name   string    `json:"name"`
	Size   int64     `json:"size"`
	SHA256 string    `json:"sha256"`
	Time   time.Time `json:"-"`
	Via    string    `json:"-"` // "token" or "drop"
}

// Handler serves the upload endpoints. Close releases the upload directory.
type Handler struct {
	root      *os.Root
	cfg       Config
	tokenHash [sha256.Size]byte
	header    string
	theme     string
	logger    *log.Logger
	links     *access.Links
	assets    map[string]asset

	mu       sync.Mutex // guards ledger and manifest
	ledger   []Received
	manifest *os.File
}

// New opens the upload directory and returns a Handler.
func New(o Options) (*Handler, error) {
	root, err := os.OpenRoot(o.Config.Dir)
	if err != nil {
		return nil, fmt.Errorf("open upload dir: %w", err)
	}
	h := &Handler{root: root, cfg: o.Config, header: o.ServerHeader, links: o.Links, theme: pageTheme(o.Theme), assets: loadAssets()}
	h.tokenHash = sha256.Sum256([]byte(o.Config.Token))
	if o.AccessLog != nil {
		h.logger = log.New(o.AccessLog, "", 0)
	}
	if o.ManifestPath != "" {
		if h.manifest, err = openManifest(o.ManifestPath, o.Config.Dir, o.ServeDir); err != nil {
			_ = root.Close()
			return nil, err
		}
	}
	return h, nil
}

// Close releases the upload directory handle and the manifest.
func (h *Handler) Close() error {
	if h.manifest != nil {
		_ = h.manifest.Close()
	}
	return h.root.Close()
}

// MintDrop signs a drop-box link. The returned path is the URL path; the
// token goes in the "sig" query parameter.
func (h *Handler) MintDrop(ttl time.Duration, uses int) (urlPath, token string, err error) {
	if h.links == nil {
		return "", "", errors.New("drop links need a signer")
	}
	tok, _, err := h.links.Mint(access.ScopeUpload, DropPath, ttl, uses)
	return DropPath, tok, err
}

type statusWriter struct {
	http.ResponseWriter
	status int
	n      int64
}

func (w *statusWriter) WriteHeader(c int) {
	if w.status == 0 {
		w.status = c
	}
	w.ResponseWriter.WriteHeader(c)
}
func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = 200
	}
	n, err := w.ResponseWriter.Write(b)
	w.n += int64(n)
	return n, err
}
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// uploadCtx describes who is uploading and how names are treated.
type uploadCtx struct {
	prefix    string // prepended to every stored name
	overwrite bool
	via       string
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	w := &statusWriter{ResponseWriter: rw}
	hd := w.Header()
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Cache-Control", "no-store")
	hd.Set("Referrer-Policy", "no-referrer")
	hd.Set("Content-Security-Policy", pageCSP)
	hd.Set("X-Frame-Options", "DENY")
	if h.header != "" {
		hd.Set("Server", h.header)
	}
	defer func() {
		if h.logger != nil {
			ip, _, _ := net.SplitHostPort(r.RemoteAddr)
			// Only the path is logged: never the query, which may hold the token.
			st := w.status
			if st == 0 {
				st = http.StatusOK
			}
			h.logger.Printf("[loot] %s %s %s %d %d", ip, r.Method, r.URL.EscapedPath(), st, w.n)
		}
	}()

	// Page assets hold nothing secret and must load before any login.
	if a, ok := h.assetFor(r); ok {
		h.serveAsset(w, r, a)
		return
	}
	if r.URL.Query().Get(access.SigParam) != "" && (r.URL.Path == DropPath || strings.HasPrefix(r.URL.Path, DropPath+"/")) {
		h.drop(w, r)
		return
	}
	if !h.authorized(r) {
		hd.Set("WWW-Authenticate", `Bearer realm="loot"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	uc := uploadCtx{overwrite: h.cfg.Overwrite, via: "token"}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		h.form(w, r)
	case http.MethodPost:
		h.post(w, r, uc)
	case http.MethodPut:
		h.put(w, r, strings.TrimPrefix(r.URL.Path, "/"), uc)
	case http.MethodDelete:
		h.del(w, r)
	default:
		hd.Set("Allow", "GET, HEAD, POST, PUT, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *Handler) authorized(r *http.Request) bool {
	if h.cfg.NoAuth {
		return true
	}
	tok := r.URL.Query().Get("token")
	if a, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		tok = a
	}
	got := sha256.Sum256([]byte(tok))
	return subtle.ConstantTimeCompare(got[:], h.tokenHash[:]) == 1
}

// drop handles requests that carry a signed drop-box link. The link allows
// exactly: viewing the upload page, one POST per use, or a PUT of one named
// file. It never lists, deletes or overwrites anything.
func (h *Handler) drop(w *statusWriter, r *http.Request) {
	tok := r.URL.Query().Get(access.SigParam)
	if h.links == nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var (
		c   access.Claims
		err error
	)
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		c, err = h.links.Peek(tok, access.ScopeUpload, DropPath)
	case http.MethodPost, http.MethodPut:
		c, err = h.links.Redeem(tok, access.ScopeUpload, DropPath)
	default:
		w.Header().Set("Allow", "GET, HEAD, POST, PUT")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	uc := uploadCtx{prefix: "drop-" + c.ID[:6] + "-", via: "drop"}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if r.URL.Path != DropPath {
			http.NotFound(w, r)
			return
		}
		h.page(w, r, pageData{Action: DropPath + "?" + access.SigParam + "=" + url.QueryEscape(tok), Drop: true}, r.Method == http.MethodHead)
	case http.MethodPost:
		if r.URL.Path != DropPath {
			http.NotFound(w, r)
			return
		}
		h.post(w, r, uc)
	default:
		name, ok := strings.CutPrefix(r.URL.Path, DropPath+"/")
		if !ok {
			http.Error(w, "invalid file name", http.StatusBadRequest)
			return
		}
		h.put(w, r, name, uc)
	}
}

func (h *Handler) form(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	action := "/"
	if !h.cfg.NoAuth {
		if t := r.URL.Query().Get("token"); t != "" { // the Bearer header cannot be sent by a browser form
			action = "/?token=" + url.QueryEscape(t)
		}
	}
	h.mu.Lock()
	recent := append([]Received(nil), h.ledger...)
	h.mu.Unlock()
	h.page(w, r, pageData{Action: action, Recent: recent}, r.Method == http.MethodHead)
}

// limit applies the size cap and an idle read deadline to the request body.
func (h *Handler) limit(w http.ResponseWriter, r *http.Request) (ok bool) {
	if r.ContentLength > h.cfg.MaxSize {
		w.Header().Set("Connection", "close")
		http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
		return false
	}
	r.Body = http.MaxBytesReader(w, &idleReader{rc: http.NewResponseController(w), r: r.Body}, h.cfg.MaxSize)
	return true
}

// idleReader pushes the read deadline forward on every read so a stalled
// client is dropped without capping total upload time.
type idleReader struct {
	rc *http.ResponseController
	r  io.ReadCloser
}

func (i *idleReader) Read(p []byte) (int, error) {
	_ = i.rc.SetReadDeadline(time.Now().Add(idleReadWindow))
	return i.r.Read(p)
}
func (i *idleReader) Close() error { return i.r.Close() }

func (h *Handler) put(w http.ResponseWriter, r *http.Request, raw string, uc uploadCtx) {
	name, ok := SafeName(raw)
	if !ok {
		http.Error(w, "invalid file name", http.StatusBadRequest)
		return
	}
	if !h.limit(w, r) {
		return
	}
	rec, err := h.store(name, r.Body, uc)
	if err != nil {
		h.fail(w, err)
		return
	}
	h.reply(w, r, []Received{rec})
}

func (h *Handler) post(w http.ResponseWriter, r *http.Request, uc uploadCtx) {
	if !h.limit(w, r) {
		return
	}
	mr, err := r.MultipartReader()
	if err != nil {
		http.Error(w, "expected multipart/form-data", http.StatusBadRequest)
		return
	}
	var got []Received
	count := 0
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			h.fail(w, err)
			return
		}
		if count++; count > maxParts {
			http.Error(w, "too many parts", http.StatusBadRequest)
			return
		}
		rec, ok, err := h.savePart(part, uc)
		if err != nil {
			h.fail(w, err)
			return
		}
		if ok {
			got = append(got, rec)
		}
	}
	if len(got) == 0 {
		http.Error(w, "no file in request", http.StatusBadRequest)
		return
	}
	h.reply(w, r, got)
}

func (h *Handler) savePart(p *multipart.Part, uc uploadCtx) (Received, bool, error) {
	defer p.Close()
	if p.FileName() == "" {
		return Received{}, false, nil // ordinary form field; ignore without reading
	}
	name, ok := SafeName(p.FileName())
	if !ok {
		return Received{}, false, errBadName
	}
	rec, err := h.store(name, p, uc)
	return rec, err == nil, err
}

var errBadName = errors.New("invalid file name")

// reply answers an upload: JSON for scripts that ask for it, an HTML result
// page for browsers (the no-JavaScript path), plain text for curl.
func (h *Handler) reply(w http.ResponseWriter, r *http.Request, recs []Received) {
	accept := r.Header.Get("Accept")
	switch {
	case strings.Contains(accept, "application/json"):
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(struct {
			Files []Received `json:"files"`
		}{recs})
	case strings.Contains(accept, "text/html"):
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusCreated)
		_ = resultTmpl.Execute(w, resultData{Theme: h.theme, AssetBase: listing.AssetBase, Ver: assetVer(), Files: recs})
	default:
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusCreated)
		for _, f := range recs {
			fmt.Fprintf(w, "saved %s (%d bytes) sha256=%s\n", f.Name, f.Size, f.SHA256)
		}
	}
}

func (h *Handler) fail(w http.ResponseWriter, err error) {
	var mbe *http.MaxBytesError
	switch {
	case errors.As(err, &mbe):
		w.Header().Set("Connection", "close")
		http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
	case errors.Is(err, errBadName):
		http.Error(w, "invalid file name", http.StatusBadRequest)
	default:
		if h.logger != nil {
			h.logger.Printf("[loot] error: %v", err)
		}
		http.Error(w, "upload failed", http.StatusInternalServerError)
	}
}

// store streams src to a temp file in the upload dir while hashing it, then
// moves it into place. Without overwrite an existing name gets a unique suffix.
func (h *Handler) store(name string, src io.Reader, uc uploadCtx) (Received, error) {
	name = uc.prefix + name
	if len(name) > maxNameLen+32 {
		name = name[:maxNameLen+32]
	}
	tmp := ".part-" + randHex(8)
	f, err := h.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return Received{}, err
	}
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, sum), src)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = h.root.Remove(tmp)
		return Received{}, err
	}
	final := name
	if uc.overwrite {
		if err := h.root.Rename(tmp, final); err != nil {
			_ = h.root.Remove(tmp)
			return Received{}, err
		}
	} else {
		for attempt := 0; ; attempt++ {
			err := h.root.Link(tmp, final) // atomic, fails if final exists
			if err == nil {
				_ = h.root.Remove(tmp)
				break
			}
			if !errors.Is(err, fs.ErrExist) || attempt > 20 {
				_ = h.root.Remove(tmp)
				return Received{}, err
			}
			final = suffixed(name, randHex(4))
		}
	}
	rec := Received{Name: final, Size: n, SHA256: hex.EncodeToString(sum.Sum(nil)), Time: time.Now().UTC(), Via: uc.via}
	h.record(rec)
	return rec, nil
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func suffixed(name, suf string) string {
	i := strings.LastIndexByte(name, '.')
	if i <= 0 {
		return name + "-" + suf
	}
	return name[:i] + "-" + suf + name[i:]
}

func (h *Handler) del(w http.ResponseWriter, r *http.Request) {
	raw := strings.TrimPrefix(r.URL.Path, "/")
	name, ok := SafeName(raw)
	if !ok || name != raw { // only exact stored names, no path tricks
		http.Error(w, "invalid file name", http.StatusBadRequest)
		return
	}
	st, err := h.root.Lstat(name)
	if err != nil || !st.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	if err := h.root.Remove(name); err != nil {
		http.Error(w, "delete failed", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

var reserved = map[string]bool{"CON": true, "PRN": true, "AUX": true, "NUL": true,
	"COM1": true, "COM2": true, "COM3": true, "COM4": true, "COM5": true, "COM6": true, "COM7": true, "COM8": true, "COM9": true,
	"LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true, "LPT5": true, "LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true}

// SafeName reduces a client-supplied name to a single safe path element. It
// strips any directory part (/ or \), replaces unusual characters with '_',
// removes leading dots, and bounds the length. ok is false when nothing usable
// remains.
func SafeName(in string) (string, bool) {
	if !utf8.ValidString(in) || strings.ContainsRune(in, 0) {
		return "", false
	}
	if i := strings.LastIndexAny(in, `/\`); i >= 0 {
		in = in[i+1:]
	}
	var b strings.Builder
	for _, r := range in {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '-', r == '_', r == '+', r == '@', r == '=', r == ',', r == '(', r == ')':
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('_')
		case r > 0x7f && r != utf8.RuneError && r >= 0xa0 && !(r >= 0x2000 && r <= 0x206f) && !(r >= 0xfff0):
			b.WriteRune(r) // printable non-ASCII (no controls, bidi or format chars)
		default:
			b.WriteByte('_')
		}
	}
	s := strings.TrimLeft(b.String(), ".")
	s = strings.TrimRight(s, ".") // Windows strips trailing dots
	if len(s) > maxNameLen {
		cut := maxNameLen
		for !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut]
	}
	if s == "" {
		return "", false
	}
	stem, _, _ := strings.Cut(s, ".")
	if reserved[strings.ToUpper(stem)] {
		s = "_" + s
	}
	return s, true
}
