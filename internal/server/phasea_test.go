package server

import (
	"crypto/md5"  // #nosec G501 -- test vector only
	"crypto/sha1" // #nosec G505 -- test vector only
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func get(t *testing.T, url string, hdr map[string]string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	must(t, err)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	must(t, err)
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

// ---- hardening: hidden files, no-listing, allow/deny ----

func TestHiddenFilesAreInvisible(t *testing.T) {
	ts, root, _ := newTestServer(t, Options{})
	must(t, os.WriteFile(filepath.Join(root, ".secret"), []byte("S"), 0o600))
	must(t, os.MkdirAll(filepath.Join(root, ".git"), 0o755))
	must(t, os.WriteFile(filepath.Join(root, ".git", "config"), []byte("S"), 0o600))
	must(t, os.WriteFile(filepath.Join(root, "sub", ".env"), []byte("S"), 0o600))
	for _, p := range []string{"/.secret", "/.git/config", "/.git/", "/.git", "/sub/.env", "/sub/../.secret", "/%2esecret", "/.ctf_serve/../.secret"} {
		if code, body, _ := rawGet(t, ts, p); code == 200 || body == "S" {
			t.Errorf("%s -> %d", p, code)
		}
	}
	_, body, _ := rawGet(t, ts, "/")
	if strings.Contains(body, ".secret") || strings.Contains(body, ".git") {
		t.Error("dotfiles listed")
	}
	_, body, _ = rawGet(t, ts, "/sub/")
	if strings.Contains(body, ".env") {
		t.Error("nested dotfile listed")
	}

	ts2, root2, _ := newTestServer(t, Options{ShowHidden: true})
	must(t, os.WriteFile(filepath.Join(root2, ".secret"), []byte("S"), 0o600))
	if code, body, _ := rawGet(t, ts2, "/.secret"); code != 200 || body != "S" {
		t.Errorf("--show-hidden: %d", code)
	}
	if _, body, _ := rawGet(t, ts2, "/"); !strings.Contains(body, ".secret") {
		t.Error("--show-hidden should list dotfiles")
	}
}

func TestNoListing(t *testing.T) {
	ts, _, _ := newTestServer(t, Options{NoListing: true})
	for _, p := range []string{"/", "/sub/", "/sub"} {
		if code, _, _ := rawGet(t, ts, p); code != 404 {
			t.Errorf("%s -> %d, want 404", p, code)
		}
	}
	if code, body, _ := rawGet(t, ts, "/sub/in.txt"); code != 200 || body != "in" {
		t.Errorf("known file should still work: %d", code)
	}
}

func TestAllowDenyGlobs(t *testing.T) {
	ts, root, _ := newTestServer(t, Options{Allow: []string{"*.txt"}, Deny: []string{"we*", "sub/in.txt", "keys"}})
	must(t, os.WriteFile(filepath.Join(root, "run.sh"), []byte("x"), 0o644))
	must(t, os.MkdirAll(filepath.Join(root, "keys"), 0o755))
	must(t, os.WriteFile(filepath.Join(root, "keys", "a.txt"), []byte("K"), 0o644))
	cases := map[string]int{
		"/hello.txt": 200, "/link_in.txt": 200, "/run.sh": 404, // allow list
		"/sub/in.txt": 404, "/keys/a.txt": 404, "/keys/": 404, // deny wins, covers children
	}
	for p, want := range cases {
		if code, _, _ := rawGet(t, ts, p); code != want {
			t.Errorf("%s -> %d, want %d", p, code, want)
		}
	}
	if code, _, _ := rawGet(t, ts, "/we%3Ci%3Erd%3F%23.txt"); code != 404 {
		t.Errorf("deny we*: %d", code)
	}
	_, body, _ := rawGet(t, ts, "/")
	for _, bad := range []string{"run.sh", "keys", "we&lt;i"} {
		if strings.Contains(body, bad) {
			t.Errorf("listing shows filtered %q", bad)
		}
	}
	if !strings.Contains(body, "hello.txt") || !strings.Contains(body, "sub/") {
		t.Error("allowed entries missing")
	}
}

func TestPolicyUnit(t *testing.T) {
	p := policy{deny: []string{"*.key", "/etc/x"}, allow: []string{"*.sh"}}
	for _, c := range []struct {
		rel   string
		isDir bool
		want  bool
	}{
		{".", true, true}, {"a.sh", false, true}, {"d/b.sh", false, true}, {"a.txt", false, false},
		{"d", true, true}, {"a.key", false, false}, {"d/.h.sh", false, false}, {"etc/x", true, false},
	} {
		if got := p.permitted(c.rel, c.isDir); got != c.want {
			t.Errorf("permitted(%q,dir=%v)=%v want %v", c.rel, c.isDir, got, c.want)
		}
	}
}

// ---- hashes ----

func TestHash(t *testing.T) {
	ts, root, _ := newTestServer(t, Options{HashCache: true, HashMaxBytes: 1 << 20})
	data := []byte("hello world")
	sums := map[string]string{
		"sha256": fmt.Sprintf("%x", sha256.Sum256(data)),
		"sha1":   fmt.Sprintf("%x", sha1.Sum(data)), // #nosec G401
		"md5":    fmt.Sprintf("%x", md5.Sum(data)),  // #nosec G401
	}
	for algo, sum := range sums {
		resp, body := get(t, ts.URL+"/hello.txt?hash="+strings.ToUpper(algo), nil)
		if resp.StatusCode != 200 || body != sum+"  hello.txt\n" {
			t.Errorf("%s: %d %q", algo, resp.StatusCode, body)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
			t.Errorf("content type %q", ct)
		}
		if resp.Header.Get("Cache-Control") != "no-store" {
			t.Error("hash answers must not be cached")
		}
	}
	// cache is invalidated when the file changes
	must(t, os.WriteFile(filepath.Join(root, "hello.txt"), []byte("changed!!!!"), 0o644))
	future := time.Now().Add(time.Hour)
	must(t, os.Chtimes(filepath.Join(root, "hello.txt"), future, future))
	_, body := get(t, ts.URL+"/hello.txt?hash=sha256", nil)
	if want := fmt.Sprintf("%x", sha256.Sum256([]byte("changed!!!!"))); !strings.HasPrefix(body, want) {
		t.Errorf("stale cache: %q", body)
	}
	if resp, _ := get(t, ts.URL+"/hello.txt?hash=crc32", nil); resp.StatusCode != 400 {
		t.Errorf("unknown algo: %d", resp.StatusCode)
	}
	if resp, _ := get(t, ts.URL+"/sub/?hash=sha256", nil); resp.StatusCode != 200 {
		t.Errorf("dir with hash param should list: %d", resp.StatusCode)
	}
	// symlink escape and hidden files are not hashable either
	if resp, _ := get(t, ts.URL+"/link_out.txt?hash=sha256", nil); resp.StatusCode != 404 {
		t.Errorf("escaping link hashed: %d", resp.StatusCode)
	}
}

func TestHashSizeCap(t *testing.T) {
	ts, root, _ := newTestServer(t, Options{HashMaxBytes: 1024})
	must(t, os.WriteFile(filepath.Join(root, "big.bin"), make([]byte, 2048), 0o644))
	resp, _ := get(t, ts.URL+"/big.bin?hash=sha256", nil)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("want 413, got %d", resp.StatusCode)
	}
	// the cap does not affect plain downloads
	if _, body := get(t, ts.URL+"/big.bin", nil); len(body) != 2048 {
		t.Error("download blocked by hash cap")
	}
}

func TestHashConcurrencyLimit(t *testing.T) {
	h := newHasher(0, false)
	h.slots <- struct{}{}
	h.slots <- struct{}{}
	rec := httptest.NewRecorder()
	f, _ := os.Open("hash.go")
	defer f.Close()
	st, _ := f.Stat()
	h.serve(rec, httptest.NewRequest("GET", "/x?hash=sha256", nil), f, "x", st, "sha256")
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Errorf("want 429, got %d", rec.Code)
	}
}

// ---- range / resume ----

func TestRangeSemantics(t *testing.T) {
	ts, root, _ := newTestServer(t, Options{})
	content := make([]byte, 100000)
	for i := range content {
		content[i] = byte(i % 251)
	}
	must(t, os.WriteFile(filepath.Join(root, "data.bin"), content, 0o644))
	u := ts.URL + "/data.bin"

	resp, body := get(t, u, nil)
	if resp.StatusCode != 200 || resp.Header.Get("Accept-Ranges") != "bytes" || len(body) != len(content) {
		t.Fatalf("plain GET: %d ranges=%q len=%d", resp.StatusCode, resp.Header.Get("Accept-Ranges"), len(body))
	}
	etag, lm := resp.Header.Get("ETag"), resp.Header.Get("Last-Modified")
	if etag == "" || lm == "" {
		t.Fatalf("validators missing: etag=%q lm=%q", etag, lm)
	}
	if !regexp.MustCompile(`^"[0-9a-f]+-[0-9a-f]+"$`).MatchString(etag) {
		t.Errorf("etag shape %q", etag)
	}

	// closed range, open end, suffix
	for _, c := range []struct {
		rng        string
		start, end int
	}{{"bytes=0-9", 0, 10}, {"bytes=500-", 500, len(content)}, {"bytes=-100", len(content) - 100, len(content)}, {"bytes=99990-999999", 99990, len(content)}} {
		resp, body := get(t, u, map[string]string{"Range": c.rng})
		if resp.StatusCode != 206 || body != string(content[c.start:c.end]) {
			t.Errorf("%s: %d len=%d", c.rng, resp.StatusCode, len(body))
		}
		wantCR := fmt.Sprintf("bytes %d-%d/%d", c.start, c.end-1, len(content))
		if resp.Header.Get("Content-Range") != wantCR {
			t.Errorf("%s: Content-Range %q want %q", c.rng, resp.Header.Get("Content-Range"), wantCR)
		}
	}
	// unsatisfiable
	resp, _ = get(t, u, map[string]string{"Range": "bytes=200000-"})
	if resp.StatusCode != http.StatusRequestedRangeNotSatisfiable || resp.Header.Get("Content-Range") != fmt.Sprintf("bytes */%d", len(content)) {
		t.Errorf("416: %d %q", resp.StatusCode, resp.Header.Get("Content-Range"))
	}
	// multi-range
	resp, body = get(t, u, map[string]string{"Range": "bytes=0-1,10-11"})
	if resp.StatusCode != 206 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "multipart/byteranges") || !strings.Contains(body, "Content-Range: bytes 10-11/") {
		t.Errorf("multi-range: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	// If-Range with matching validators resumes; stale validators restart in full.
	for _, v := range []string{etag, lm} {
		resp, body = get(t, u, map[string]string{"Range": "bytes=10-19", "If-Range": v})
		if resp.StatusCode != 206 || body != string(content[10:20]) {
			t.Errorf("If-Range %q matching: %d", v, resp.StatusCode)
		}
	}
	for _, v := range []string{`"nope"`, "Mon, 02 Jan 2006 15:04:05 GMT"} {
		resp, body = get(t, u, map[string]string{"Range": "bytes=10-19", "If-Range": v})
		if resp.StatusCode != 200 || len(body) != len(content) {
			t.Errorf("If-Range %q stale should give full 200, got %d len=%d", v, resp.StatusCode, len(body))
		}
	}
	// conditional GET
	resp, body = get(t, u, map[string]string{"If-None-Match": etag})
	if resp.StatusCode != http.StatusNotModified || body != "" {
		t.Errorf("If-None-Match: %d", resp.StatusCode)
	}
	resp, _ = get(t, u, map[string]string{"If-Modified-Since": lm})
	if resp.StatusCode != http.StatusNotModified {
		t.Errorf("If-Modified-Since: %d", resp.StatusCode)
	}
	// HEAD advertises size and ranges without a body
	hr, err := http.Head(u)
	must(t, err)
	hr.Body.Close()
	if hr.StatusCode != 200 || hr.ContentLength != int64(len(content)) || hr.Header.Get("Accept-Ranges") != "bytes" {
		t.Errorf("HEAD: %d len=%d", hr.StatusCode, hr.ContentLength)
	}
	// the ETag changes when the file does
	must(t, os.WriteFile(filepath.Join(root, "data.bin"), content[:50], 0o644))
	if resp, _ = get(t, u, nil); resp.Header.Get("ETag") == etag {
		t.Error("etag did not change with the file")
	}
}

// A sparse 5 GiB file proves offsets past 32 bits work without using disk.
func TestRangeLargeFile(t *testing.T) {
	ts, root, _ := newTestServer(t, Options{})
	const size = int64(5) << 30
	f, err := os.Create(filepath.Join(root, "huge.bin")) // #nosec G304 -- test path
	must(t, err)
	if err := f.Truncate(size); err != nil {
		f.Close()
		t.Skipf("filesystem cannot make a sparse file: %v", err)
	}
	_, err = f.WriteAt([]byte("TAIL"), size-4)
	must(t, err)
	must(t, f.Close())
	resp, body := get(t, ts.URL+"/huge.bin", map[string]string{"Range": "bytes=-4"})
	if resp.StatusCode != 206 || body != "TAIL" || resp.Header.Get("Content-Range") != fmt.Sprintf("bytes %d-%d/%d", size-4, size-1, size) {
		t.Errorf("tail of 5 GiB file: %d %q %q", resp.StatusCode, body, resp.Header.Get("Content-Range"))
	}
	hr, err := http.Head(ts.URL + "/huge.bin")
	must(t, err)
	hr.Body.Close()
	if hr.ContentLength != size {
		t.Errorf("HEAD length %d", hr.ContentLength)
	}
}

// curl -C - and wget -c are what people actually use; run them when installed.
func TestResumeWithRealClients(t *testing.T) {
	ts, root, _ := newTestServer(t, Options{})
	content := make([]byte, 300000)
	for i := range content {
		content[i] = byte(i * 7)
	}
	must(t, os.WriteFile(filepath.Join(root, "r.bin"), content, 0o644))
	for _, c := range []struct {
		tool string
		args func(out string) []string
	}{
		{"curl", func(out string) []string { return []string{"-sS", "-C", "-", "-o", out, ts.URL + "/r.bin"} }},
		{"wget", func(out string) []string { return []string{"-q", "-c", "-O", out, ts.URL + "/r.bin"} }},
	} {
		bin, err := exec.LookPath(c.tool)
		if err != nil {
			t.Logf("%s not installed; skipping", c.tool)
			continue
		}
		out := filepath.Join(t.TempDir(), "r.bin")
		must(t, os.WriteFile(out, content[:123456], 0o644))                           // a partial download
		if o, err := exec.Command(bin, c.args(out)...).CombinedOutput(); err != nil { // #nosec G204 -- fixed tool names
			t.Fatalf("%s: %v\n%s", c.tool, err, o)
		}
		got, _ := os.ReadFile(out) // #nosec G304
		if string(got) != string(content) {
			t.Errorf("%s -c resume produced a corrupt file (%d bytes)", c.tool, len(got))
		}
	}
}

// ---- headers and CSP ----

func TestListingSecurityHeadersAndCSP(t *testing.T) {
	ts, _, _ := newTestServer(t, Options{})
	resp, body := get(t, ts.URL+"/", nil)
	want := map[string]string{
		"Cache-Control":                "no-store",
		"X-Content-Type-Options":       "nosniff",
		"Referrer-Policy":              "no-referrer",
		"X-Frame-Options":              "DENY",
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Cross-Origin-Resource-Policy": "same-origin",
	}
	for k, v := range want {
		if got := resp.Header.Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	csp := resp.Header.Get("Content-Security-Policy")
	for _, d := range []string{"default-src 'none'", "script-src 'self'", "style-src 'self'", "img-src 'self' data:", "connect-src 'self'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, d) {
			t.Errorf("CSP lacks %q: %s", d, csp)
		}
	}
	if strings.Contains(csp, "unsafe") {
		t.Errorf("CSP uses unsafe: %s", csp)
	}
	if !strings.Contains(body, "/.ctf_serve/assets/app.js") {
		t.Error("page does not reference the script")
	}
	// downloads: no CSP/CORP so served HTML/JS payloads keep working cross-origin
	resp, _ = get(t, ts.URL+"/hello.txt", nil)
	if resp.Header.Get("Cross-Origin-Resource-Policy") != "" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("file headers: %v", resp.Header)
	}
}

func TestAssetsCaching(t *testing.T) {
	ts, _, _ := newTestServer(t, Options{})
	_, body := get(t, ts.URL+"/", nil)
	m := regexp.MustCompile(`/\.ctf_serve/assets/app\.js\?v=([0-9a-f]+)`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no versioned script URL")
	}
	resp, js := get(t, ts.URL+m[0], nil)
	if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Cache-Control"), "immutable") || len(js) == 0 {
		t.Errorf("versioned asset: %d %q", resp.StatusCode, resp.Header.Get("Cache-Control"))
	}
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/javascript") && !strings.Contains(resp.Header.Get("Content-Type"), "javascript") {
		t.Errorf("js content type %q", resp.Header.Get("Content-Type"))
	}
	resp, _ = get(t, ts.URL+"/.ctf_serve/assets/app.js", nil)
	if resp.Header.Get("Cache-Control") != "no-cache" {
		t.Errorf("unversioned asset must revalidate: %q", resp.Header.Get("Cache-Control"))
	}
	if resp, _ = get(t, ts.URL+"/.ctf_serve/assets/nope.js", nil); resp.StatusCode != 404 {
		t.Errorf("unknown asset: %d", resp.StatusCode)
	}
}

func TestThemesViaServer(t *testing.T) {
	for theme, marker := range map[string]string{"nginx": "<hr><pre>", "apache": "<address>Apache/2.4.58 (Ubuntu) Server at", "dark": `class="theme-dark"`, "light": `class="theme-light"`, "auto": `class="theme-auto"`} {
		ts, _, _ := newTestServer(t, Options{Theme: theme})
		resp, body := get(t, ts.URL+"/", nil)
		if !strings.Contains(body, marker) {
			t.Errorf("%s: missing %q", theme, marker)
		}
		csp := resp.Header.Get("Content-Security-Policy")
		if (theme == "nginx" || theme == "apache") == strings.Contains(csp, "script-src") {
			t.Errorf("%s: CSP %q", theme, csp)
		}
	}
	ts, _, _ := newTestServer(t, Options{Theme: "apache", ServerHeader: "Apache/2.4.7 (Debian)"})
	if _, body := get(t, ts.URL+"/?C=S;O=D", nil); !strings.Contains(body, "Apache/2.4.7 (Debian) Server at") {
		t.Error("footer should reuse the Server header")
	}
}

func TestServerSideSort(t *testing.T) {
	ts, root, _ := newTestServer(t, Options{})
	must(t, os.WriteFile(filepath.Join(root, "aaa.txt"), make([]byte, 5000), 0o644))
	_, body := get(t, ts.URL+"/?sort=size&order=desc", nil)
	if strings.Index(body, "aaa.txt") > strings.Index(body, "hello.txt") {
		t.Error("size desc: bigger file should come first")
	}
}

// ---- fuzz ----

func FuzzResolve(f *testing.F) {
	for _, s := range []string{"/", "/a/b", "/../x", "//..//x", "/a/./b/", "/%2e%2e/x", "/a\x00b", "/.//", "", "..", "/a/../../b"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		rel, _ := resolve(p)
		if strings.HasPrefix(rel, "/") || rel == "" {
			t.Fatalf("resolve(%q)=%q: absolute or empty", p, rel)
		}
		for _, seg := range strings.Split(rel, "/") {
			if seg == ".." || (seg == "." && rel != ".") || seg == "" {
				t.Fatalf("resolve(%q)=%q has segment %q", p, rel, seg)
			}
		}
		// hidden-file policy must hold for whatever cleaning produced
		pol := policy{}
		for _, seg := range strings.Split(rel, "/") {
			if strings.HasPrefix(seg, ".") && seg != "." && pol.permitted(rel, false) {
				t.Fatalf("dotfile segment %q permitted in %q", seg, rel)
			}
		}
	})
}

// FuzzRequestPath throws arbitrary request targets and Range headers at the
// real handler: it must never panic, never leak the file outside the root and
// only answer with expected status codes.
func FuzzRequestPath(f *testing.F) {
	f.Add("/hello.txt", "bytes=0-4")
	f.Add("/../root-sibling.txt", "")
	f.Add("/dir_out/secret.txt", "bytes=-1")
	f.Add("/.hidden", "bytes=5-2")
	f.Add("/sub/", "bytes=0-0,1-1")
	f.Add("/%2e%2e/root-sibling.txt", "bytes=9999999999999999999-")
	f.Add("/hello.txt?hash=md5", "garbage")
	base := f.TempDir()
	root := filepath.Join(base, "root")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{filepath.Join(root, "sub"), outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			f.Fatal(err)
		}
	}
	for p, c := range map[string]string{filepath.Join(root, "hello.txt"): "hello world", filepath.Join(root, ".hidden"): "HIDDEN",
		filepath.Join(outside, "secret.txt"): "SECRET", filepath.Join(base, "root-sibling.txt"): "SECRET"} {
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			f.Fatal(err)
		}
	}
	_ = os.Symlink(outside, filepath.Join(root, "dir_out"))
	s, err := New(Options{Dir: root})
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { s.Close() })
	h := s.Handler()
	f.Fuzz(func(t *testing.T, target, rng string) {
		if !strings.HasPrefix(target, "/") || strings.ContainsAny(target, " \r\n\x00") {
			return
		}
		req, err := http.NewRequest(http.MethodGet, "http://x"+target, nil)
		if err != nil {
			return
		}
		if !strings.ContainsAny(rng, "\r\n\x00") {
			req.Header.Set("Range", rng)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		switch rec.Code {
		case 200, 206, 301, 304, 307, 308, 400, 404, 405, 413, 416, 429:
		default:
			t.Fatalf("%q range %q -> unexpected %d", target, rng, rec.Code)
		}
		if b := rec.Body.String(); strings.Contains(b, "SECRET") || strings.Contains(b, "HIDDEN") {
			t.Fatalf("%q range %q leaked: %q", target, rng, b)
		}
	})
}
