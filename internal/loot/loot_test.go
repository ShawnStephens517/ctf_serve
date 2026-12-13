//go:build loot

package loot

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const tok = "s3cretToken123"

func newH(t *testing.T, mut func(*Config)) (*Handler, string) {
	t.Helper()
	dir := t.TempDir()
	c := Config{Dir: dir, MaxSize: 1 << 10, Token: tok}
	if mut != nil {
		mut(&c)
	}
	h, err := New(Options{Config: c})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h, dir
}

func do(h http.Handler, method, target string, body io.Reader, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, body)
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

var bearer = map[string]string{"Authorization": "Bearer " + tok}

func TestAuth(t *testing.T) {
	h, _ := newH(t, nil)
	for name, hdr := range map[string]map[string]string{
		"none": nil, "wrong": {"Authorization": "Bearer nope"}, "basic": {"Authorization": "Basic " + tok},
	} {
		if w := do(h, "PUT", "/a", strings.NewReader("x"), hdr); w.Code != 401 {
			t.Errorf("%s: got %d want 401", name, w.Code)
		}
	}
	if w := do(h, "PUT", "/a?token=bad", strings.NewReader("x"), nil); w.Code != 401 {
		t.Errorf("bad query token: %d", w.Code)
	}
	if w := do(h, "PUT", "/a?token="+tok, strings.NewReader("x"), nil); w.Code != 201 {
		t.Errorf("query token: %d", w.Code)
	}
	if w := do(h, "PUT", "/b", strings.NewReader("x"), bearer); w.Code != 201 {
		t.Errorf("bearer: %d", w.Code)
	}
}

func TestNoAuth(t *testing.T) {
	h, _ := newH(t, func(c *Config) { c.NoAuth, c.Token = true, "" })
	if w := do(h, "PUT", "/a", strings.NewReader("x"), nil); w.Code != 201 {
		t.Fatalf("got %d", w.Code)
	}
}

func TestPutAndNoOverwrite(t *testing.T) {
	h, dir := newH(t, nil)
	do(h, "PUT", "/a.txt", strings.NewReader("one"), bearer)
	w := do(h, "PUT", "/a.txt", strings.NewReader("two"), bearer)
	if w.Code != 201 {
		t.Fatal(w.Code)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "a.txt"))
	if string(got) != "one" {
		t.Errorf("original overwritten: %q", got)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 2 {
		t.Fatalf("want 2 files, got %d", len(ents))
	}
	if !strings.Contains(w.Body.String(), "a-") || !strings.Contains(w.Body.String(), ".txt") {
		t.Errorf("no unique suffix: %q", w.Body.String())
	}
}

func TestOverwrite(t *testing.T) {
	h, dir := newH(t, func(c *Config) { c.Overwrite = true })
	do(h, "PUT", "/a.txt", strings.NewReader("one"), bearer)
	do(h, "PUT", "/a.txt", strings.NewReader("two"), bearer)
	got, _ := os.ReadFile(filepath.Join(dir, "a.txt"))
	if string(got) != "two" {
		t.Errorf("got %q", got)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Errorf("stray files: %d", len(ents))
	}
}

func TestSizeLimit(t *testing.T) {
	h, dir := newH(t, nil)
	big := strings.Repeat("A", 2048)
	if w := do(h, "PUT", "/big", strings.NewReader(big), bearer); w.Code != 413 {
		t.Errorf("content-length: %d", w.Code)
	}
	// Unknown length (chunked) must be caught while streaming and cleaned up.
	r := httptest.NewRequest("PUT", "/big2", io.NopCloser(strings.NewReader(big)))
	r.ContentLength = -1
	r.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 413 {
		t.Errorf("chunked: %d", w.Code)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Errorf("partial files left: %v", ents)
	}
}

func TestPostMultipart(t *testing.T) {
	h, dir := newH(t, nil)
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	mw.WriteField("note", "ignored")
	fw, _ := mw.CreateFormFile("file", "../../etc/pass wd.txt")
	fw.Write([]byte("hello"))
	mw.Close()
	w := do(h, "POST", "/", &b, map[string]string{"Authorization": "Bearer " + tok, "Content-Type": mw.FormDataContentType()})
	if w.Code != 201 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	got, err := os.ReadFile(filepath.Join(dir, "pass_wd.txt"))
	if err != nil || string(got) != "hello" {
		t.Fatalf("file: %q %v", got, err)
	}
	st, _ := os.Stat(filepath.Join(dir, "pass_wd.txt"))
	if runtimeUnix() && st.Mode().Perm() != 0o600 {
		t.Errorf("perm %v", st.Mode().Perm())
	}
}

func runtimeUnix() bool { return filepath.Separator == '/' }

func TestPostNotMultipart(t *testing.T) {
	h, _ := newH(t, nil)
	if w := do(h, "POST", "/", strings.NewReader("x"), bearer); w.Code != 400 {
		t.Errorf("got %d", w.Code)
	}
}

func TestDelete(t *testing.T) {
	h, dir := newH(t, nil)
	do(h, "PUT", "/a.txt", strings.NewReader("x"), bearer)
	os.Mkdir(filepath.Join(dir, "sub"), 0o700)
	for _, c := range []struct {
		path string
		want int
	}{{"/sub", 404}, {"/nope", 404}, {"/..%2fx", 400}, {"/.part-1", 400}, {"/a.txt", 204}, {"/a.txt", 404}} {
		if w := do(h, "DELETE", c.path, nil, bearer); w.Code != c.want {
			t.Errorf("DELETE %s: got %d want %d", c.path, w.Code, c.want)
		}
	}
	if do(h, "DELETE", "/a.txt", nil, nil).Code != 401 {
		t.Error("unauthenticated delete allowed")
	}
}

func TestSymlinkEscape(t *testing.T) {
	h, dir := newH(t, func(c *Config) { c.Overwrite = true })
	outside := filepath.Join(t.TempDir(), "victim")
	os.WriteFile(outside, []byte("safe"), 0o600)
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Skip("symlinks unavailable")
	}
	do(h, "PUT", "/link", strings.NewReader("pwned"), bearer)
	if got, _ := os.ReadFile(outside); string(got) != "safe" {
		t.Errorf("wrote through symlink: %q", got)
	}
}

func TestFormPage(t *testing.T) {
	h, _ := newH(t, nil)
	if w := do(h, "GET", "/", nil, nil); w.Code != 401 {
		t.Errorf("unauth form: %d", w.Code)
	}
	w := do(h, "GET", "/?token="+tok, nil, nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `action="/?token=`+tok) {
		t.Errorf("form: %d %s", w.Code, w.Body)
	}
	if w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Error("missing nosniff")
	}
	if do(h, "PATCH", "/", nil, bearer).Code != 405 {
		t.Error("PATCH allowed")
	}
}

func TestLogOmitsToken(t *testing.T) {
	var log bytes.Buffer
	c := Config{Dir: t.TempDir(), MaxSize: 100, Token: tok}
	h, _ := New(Options{Config: c, AccessLog: &log, ServerHeader: "nginx"})
	defer h.Close()
	w := do(h, "PUT", "/a?token="+tok, strings.NewReader("x"), nil)
	if strings.Contains(log.String(), tok) || !strings.Contains(log.String(), "PUT /a 201") {
		t.Errorf("log: %q", log.String())
	}
	if w.Header().Get("Server") != "nginx" {
		t.Error("server header not applied")
	}
}

func TestSafeName(t *testing.T) {
	cases := map[string]string{
		"a.txt": "a.txt", "../../x": "x", `C:\evil\run.exe`: "run.exe", ".bashrc": "bashrc",
		"my file!.sh": "my_file_.sh", "con.txt": "_con.txt", "a\x01b": "a_b", "name.": "name",
		"dä.txt": "dä.txt", "x\u202ey.exe": "x_y.exe",
	}
	for in, want := range cases {
		if got, ok := SafeName(in); !ok || got != want {
			t.Errorf("SafeName(%q) = %q,%v want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"", ".", "..", "a/", "\x00", "..."} {
		if got, ok := SafeName(in); ok {
			t.Errorf("SafeName(%q) accepted as %q", in, got)
		}
	}
	long, _ := SafeName(strings.Repeat("é", 300))
	if len(long) > maxNameLen {
		t.Errorf("too long: %d", len(long))
	}
}

func TestParseSize(t *testing.T) {
	for in, want := range map[string]int64{"5": 5, "10KB": 10 << 10, "2m": 2 << 20, "1 GB": 1 << 30} {
		if got, err := ParseSize(in); err != nil || got != want {
			t.Errorf("%q: %d %v", in, got, err)
		}
	}
	for _, in := range []string{"", "0", "-1", "abc", "99999999999GB"} {
		if _, err := ParseSize(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestHumanSize(t *testing.T) {
	for n, want := range map[int64]string{0: "0 B", 1023: "1023 B", 1024: "1.0 KiB", 5 << 20: "5.0 MiB"} {
		if got := humanSize(n); got != want {
			t.Errorf("%d: %q want %q", n, got, want)
		}
	}
}
