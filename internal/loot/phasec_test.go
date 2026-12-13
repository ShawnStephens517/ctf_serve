//go:build loot

package loot

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shawnstephens517/ctf_serve/internal/access"
)

func newDrop(t *testing.T, mut func(*Options)) (*Handler, string, *access.Links) {
	t.Helper()
	links, err := access.NewLinks()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	o := Options{Config: Config{Dir: dir, MaxSize: 1 << 10, Token: tok}, Links: links}
	if mut != nil {
		mut(&o)
	}
	h, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h, dir, links
}

func dropURL(t *testing.T, h *Handler, ttl time.Duration, uses int) string {
	t.Helper()
	p, tok, err := h.MintDrop(ttl, uses)
	if err != nil {
		t.Fatal(err)
	}
	return p + "?sig=" + url.QueryEscape(tok)
}

func multipartBody(t *testing.T, name, content string) (*bytes.Buffer, string) {
	t.Helper()
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	fw, _ := mw.CreateFormFile("file", name)
	fw.Write([]byte(content))
	mw.Close()
	return &b, mw.FormDataContentType()
}

func TestDropBoxUploadOnce(t *testing.T) {
	h, dir, _ := newDrop(t, nil)
	u := dropURL(t, h, time.Minute, 1)

	if w := do(h, "GET", u, nil, nil); w.Code != 200 || !strings.Contains(w.Body.String(), `action="/drop?sig=`) {
		t.Fatalf("page: %d %s", w.Code, w.Body)
	}
	if w := do(h, "GET", u, nil, nil); w.Code != 200 { // viewing does not use the link up
		t.Fatalf("second view: %d", w.Code)
	}
	b, ct := multipartBody(t, "../evil.txt", "payload")
	w := do(h, "POST", u, b, map[string]string{"Content-Type": ct, "Accept": "application/json"})
	if w.Code != 201 {
		t.Fatalf("post: %d %s", w.Code, w.Body)
	}
	var resp struct{ Files []Received }
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || len(resp.Files) != 1 {
		t.Fatalf("json: %v %s", err, w.Body)
	}
	sum := sha256.Sum256([]byte("payload"))
	f := resp.Files[0]
	if f.SHA256 != hex.EncodeToString(sum[:]) || f.Size != 7 || !strings.HasPrefix(f.Name, "drop-") || !strings.HasSuffix(f.Name, "-evil.txt") {
		t.Errorf("record %+v", f)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, f.Name)); string(got) != "payload" {
		t.Errorf("stored %q", got)
	}
	b, ct = multipartBody(t, "again.txt", "x")
	if w := do(h, "POST", u, b, map[string]string{"Content-Type": ct}); w.Code != 403 {
		t.Errorf("second upload on one-use link: %d", w.Code)
	}
	if w := do(h, "GET", u, nil, nil); w.Code != 403 {
		t.Errorf("page of spent link: %d", w.Code)
	}
}

func TestDropBoxPut(t *testing.T) {
	h, dir, _ := newDrop(t, func(o *Options) { o.Config.Overwrite = true })
	u := dropURL(t, h, time.Minute, 0)
	sig := strings.SplitN(u, "?", 2)[1]
	for i := 0; i < 2; i++ {
		if w := do(h, "PUT", "/drop/a.txt?"+sig, strings.NewReader("one"), nil); w.Code != 201 || !strings.Contains(w.Body.String(), "sha256=") {
			t.Fatalf("put: %d %s", w.Code, w.Body)
		}
	}
	// A drop link never overwrites, even when the main listener does.
	ents, _ := os.ReadDir(dir)
	if len(ents) != 2 {
		t.Errorf("want 2 distinct files, got %d", len(ents))
	}
	for _, p := range []string{"/drop?" + sig, "/drop/?" + sig} {
		if w := do(h, "PUT", p, strings.NewReader("x"), nil); w.Code != 400 && w.Code != 404 {
			t.Errorf("PUT %s: %d", p, w.Code)
		}
	}
}

func TestDropBoxRejects(t *testing.T) {
	h, dir, links := newDrop(t, nil)
	good := dropURL(t, h, time.Minute, 0)
	sig := strings.SplitN(good, "?", 2)[1]
	os.WriteFile(filepath.Join(dir, "keep.txt"), []byte("k"), 0o600)

	dl, _, _ := links.Mint(access.ScopeDownload, DropPath, time.Minute, 0)
	other, _, _ := links.Mint(access.ScopeUpload, "/elsewhere", time.Minute, 0)
	for name, q := range map[string]string{"empty": "sig=", "junk": "sig=abc.def", "wrong scope": "sig=" + dl, "wrong path": "sig=" + other, "tampered": strings.TrimSuffix(sig, "A") + "B"} {
		b, ct := multipartBody(t, "x.txt", "x")
		if w := do(h, "POST", "/drop?"+q, b, map[string]string{"Content-Type": ct}); w.Code == 201 {
			t.Errorf("%s accepted", name)
		}
	}
	// Other methods and paths are refused: no delete, no listing.
	if w := do(h, "DELETE", "/drop/keep.txt?"+sig, nil, nil); w.Code != 405 {
		t.Errorf("DELETE: %d", w.Code)
	}
	if _, err := os.Stat(filepath.Join(dir, "keep.txt")); err != nil {
		t.Error("file deleted through drop link")
	}
	if w := do(h, "GET", "/drop/keep.txt?"+sig, nil, nil); w.Code != 404 {
		t.Errorf("GET sub path: %d", w.Code)
	}
	// The drop link does not unlock the main endpoints.
	if w := do(h, "GET", "/?"+sig, nil, nil); w.Code != 401 {
		t.Errorf("main page with sig: %d", w.Code)
	}
	if w := do(h, "PUT", "/x?"+sig, strings.NewReader("x"), nil); w.Code != 401 {
		t.Errorf("main PUT with sig: %d", w.Code)
	}
	// Expired.
	short := dropURL(t, h, time.Second, 0)
	time.Sleep(1100 * time.Millisecond)
	if w := do(h, "GET", short, nil, nil); w.Code != 403 {
		t.Errorf("expired: %d", w.Code)
	}
}

func TestDropWithoutSignerIsPlainPath(t *testing.T) {
	h, dir := newH(t, nil) // no Links configured
	if w := do(h, "PUT", "/drop?sig=x", strings.NewReader("x"), nil); w.Code != 403 {
		t.Errorf("no signer: %d", w.Code)
	}
	// Without a sig the name "drop" is just a file for token holders.
	if w := do(h, "PUT", "/drop", strings.NewReader("x"), bearer); w.Code != 201 {
		t.Errorf("plain drop file: %d", w.Code)
	}
	if _, err := os.Stat(filepath.Join(dir, "drop")); err != nil {
		t.Error(err)
	}
}

func TestReplyFormats(t *testing.T) {
	h, _ := newH(t, nil)
	b, ct := multipartBody(t, "a<b>.txt", "hi")
	w := do(h, "POST", "/", b, map[string]string{"Authorization": "Bearer " + tok, "Content-Type": ct, "Accept": "text/html,*/*"})
	body := w.Body.String()
	if w.Code != 201 || !strings.Contains(body, "Upload complete") || strings.Contains(body, "<b>") || !strings.Contains(body, "a_b_.txt") {
		t.Errorf("html: %d %s", w.Code, body)
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'self'") || strings.Contains(w.Header().Get("Content-Security-Policy"), "unsafe-inline") {
		t.Errorf("csp %q", w.Header().Get("Content-Security-Policy"))
	}
	b, ct = multipartBody(t, "b.txt", "hi")
	w = do(h, "POST", "/", b, map[string]string{"Authorization": "Bearer " + tok, "Content-Type": ct})
	if !strings.HasPrefix(w.Body.String(), "saved b.txt (2 bytes) sha256=") {
		t.Errorf("text: %q", w.Body)
	}
}

func TestPageListsReceivedForTokenOnly(t *testing.T) {
	h, _, _ := newDrop(t, nil)
	do(h, "PUT", "/seen.txt", strings.NewReader("abc"), bearer)
	w := do(h, "GET", "/?token="+tok, nil, nil)
	sum := sha256.Sum256([]byte("abc"))
	if !strings.Contains(w.Body.String(), "seen.txt") || !strings.Contains(w.Body.String(), hex.EncodeToString(sum[:])) {
		t.Errorf("ledger missing: %s", w.Body)
	}
	if w := do(h, "GET", dropURL(t, h, time.Minute, 0), nil, nil); strings.Contains(w.Body.String(), "seen.txt") {
		t.Error("drop page leaks received files")
	}
}

func TestAssets(t *testing.T) {
	h, _ := newH(t, nil)
	for p, ct := range map[string]string{"upload.js": "text/javascript", "upload.css": "text/css", "app.css": "text/css"} {
		w := do(h, "GET", "/.ctf_serve/assets/"+p, nil, nil) // no login needed
		if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), ct) || w.Body.Len() == 0 {
			t.Errorf("%s: %d %q", p, w.Code, w.Header().Get("Content-Type"))
		}
	}
	for _, p := range []string{"app.js", "../x", "nope"} {
		if w := do(h, "GET", "/.ctf_serve/assets/"+p, nil, nil); w.Code == 200 {
			t.Errorf("%s served", p)
		}
	}
	if w := do(h, "PUT", "/.ctf_serve/assets/upload.js", strings.NewReader("x"), bearer); w.Code != 201 {
		t.Errorf("PUT of that name should just store a file: %d", w.Code)
	}
	if w := do(h, "GET", "/.ctf_serve/assets/upload.js", nil, nil); strings.Contains(w.Body.String(), "x") && w.Body.Len() == 1 {
		t.Error("asset replaced by upload")
	}
}

func TestManifest(t *testing.T) {
	mdir := t.TempDir()
	mpath := filepath.Join(mdir, "MANIFEST.sha256")
	h, _, _ := newDrop(t, func(o *Options) { o.ManifestPath = mpath })
	do(h, "PUT", "/a.txt", strings.NewReader("abc"), bearer)
	do(h, "PUT", "/b.txt", strings.NewReader(""), bearer)
	got, _ := os.ReadFile(mpath)
	want := "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  a.txt\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  b.txt\n"
	if string(got) != want {
		t.Errorf("manifest:\n%s", got)
	}
	if st, _ := os.Stat(mpath); runtimeUnix() && st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode().Perm())
	}
	// Must not live in the upload dir.
	dir := t.TempDir()
	if _, err := New(Options{Config: Config{Dir: dir, MaxSize: 10}, ManifestPath: filepath.Join(dir, "m")}); err == nil {
		t.Error("manifest inside upload dir accepted")
	}
	if _, err := New(Options{Config: Config{Dir: dir, MaxSize: 10}, ManifestPath: filepath.Join(mdir, "m"), ServeDir: mdir}); err == nil {
		t.Error("manifest inside served dir accepted")
	}
}

func TestRequestLog(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "req.jsonl")
	lg, err := OpenRequestLog(p, 400)
	if err != nil {
		t.Fatal(err)
	}
	defer lg.Close()
	h, _, _ := newDrop(t, nil)
	srv := lg.Middleware("upload", h)

	r := httptest.NewRequest("PUT", "/a.txt?token="+tok+"&sig=SECRETSIG", strings.NewReader("x"))
	r.Header.Set("Authorization", "Bearer "+tok)
	r.Header.Set("Cookie", "session=COOKIEVAL")
	r.Header.Set("User-Agent", "evil\r\n{\"forged\":true}")
	srv.ServeHTTP(httptest.NewRecorder(), r)

	raw, _ := os.ReadFile(p)
	for _, secret := range []string{tok, "SECRETSIG", "COOKIEVAL", "Authorization"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("log leaks %q: %s", secret, raw)
		}
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 1 {
		t.Fatalf("log forging? %d lines: %s", len(lines), raw)
	}
	var l logLine
	if err := json.Unmarshal([]byte(lines[0]), &l); err != nil {
		t.Fatal(err)
	}
	if l.Method != "PUT" || l.Path != "/a.txt" || l.Status != 201 || l.Listener != "upload" || l.Remote != "192.0.2.1" {
		t.Errorf("%+v", l)
	}
	if st, _ := os.Stat(p); runtimeUnix() && st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode().Perm())
	}
	// Rotation: stays under the cap and keeps one backup.
	for range 10 {
		srv.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	}
	if st, _ := os.Stat(p); st.Size() > 400 {
		t.Errorf("not rotated: %d", st.Size())
	}
	if _, err := os.Stat(p + ".1"); err != nil {
		t.Error("no backup after rotation")
	}
}

func TestRequestLogSeesRefusals(t *testing.T) {
	p := filepath.Join(t.TempDir(), "l")
	lg, _ := OpenRequestLog(p, 0)
	defer lg.Close()
	denied := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", http.StatusForbidden) })
	lg.Middleware("serve", denied).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/x", nil))
	if raw, _ := os.ReadFile(p); !strings.Contains(string(raw), `"status":403`) || !strings.Contains(string(raw), `"listener":"serve"`) {
		t.Errorf("%s", raw)
	}
	if _, err := OpenRequestLog(filepath.Join(os.TempDir(), "x", "nodir", "l"), 0); err == nil {
		t.Error("missing dir accepted")
	}
	dir := t.TempDir()
	if _, err := OpenRequestLog(filepath.Join(dir, "l"), 0, dir); err == nil {
		t.Error("log inside forbidden dir accepted")
	}
}
