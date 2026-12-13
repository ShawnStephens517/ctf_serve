package server

import (
	"archive/zip"
	"bytes"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shawnstephens517/ctf_serve/internal/access"
)

func readZip(t *testing.T, b []byte) map[string]*zip.File {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	must(t, err)
	m := map[string]*zip.File{}
	for _, f := range zr.File {
		m[f.Name] = f
	}
	return m
}

func zipBody(t *testing.T, resp *http.Response, body string) map[string]*zip.File {
	t.Helper()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/zip" {
		t.Fatalf("status %d type %q body %.80q", resp.StatusCode, resp.Header.Get("Content-Type"), body)
	}
	return readZip(t, []byte(body))
}

func TestZipRootContents(t *testing.T) {
	ts, root, _ := newTestServer(t, Options{ZipMaxMB: 1, ZipMaxFiles: 100})
	must(t, os.WriteFile(filepath.Join(root, ".hidden"), []byte("H"), 0o600))
	must(t, os.Mkdir(filepath.Join(root, ".git"), 0o755))
	must(t, os.WriteFile(filepath.Join(root, ".git", "config"), []byte("H"), 0o600))
	resp, body := do(t, ts, "/?zip", nil)
	files := zipBody(t, resp, body)
	if cd := resp.Header.Get("Content-Disposition"); cd != `attachment; filename=files.zip` {
		t.Errorf("disposition %q", cd)
	}
	for _, want := range []string{"files/hello.txt", "files/sub/", "files/sub/in.txt", "files/link_in.txt"} {
		if files[want] == nil {
			t.Errorf("missing %s in %v", want, keys(files))
		}
	}
	for name := range files {
		for _, bad := range []string{"secret", ".hidden", ".git", "link_out", "dir_out", "SECRET"} {
			if strings.Contains(name, bad) {
				t.Errorf("leaked %s", name)
			}
		}
	}
	rc, _ := files["files/hello.txt"].Open()
	got, _ := io.ReadAll(rc)
	rc.Close()
	if string(got) != "hello world" {
		t.Errorf("content %q", got)
	}
	if files["files/hello.txt"].Method != zip.Store {
		t.Error("default should be store")
	}
}

func TestZipSubdirAndDeflate(t *testing.T) {
	ts, root, _ := newTestServer(t, Options{ZipDeflate: true, ZipMaxMB: 1, ZipMaxFiles: 100})
	must(t, os.WriteFile(filepath.Join(root, "sub", "big.txt"), bytes.Repeat([]byte("a"), 50000), 0o644))
	resp, body := do(t, ts, "/sub/?zip", nil)
	files := zipBody(t, resp, body)
	if f := files["sub/big.txt"]; f == nil || f.Method != zip.Deflate || f.CompressedSize64 > 1000 {
		t.Errorf("not deflated: %+v", f)
	}
	if !strings.Contains(resp.Header.Get("Content-Disposition"), "sub.zip") {
		t.Error(resp.Header.Get("Content-Disposition"))
	}
	// Without the trailing slash the redirect keeps the query.
	resp, _ = do(t, ts, "/sub?zip", nil)
	if resp.StatusCode != 301 || !strings.HasSuffix(resp.Header.Get("Location"), "/sub/?zip") {
		t.Errorf("redirect: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestZipCaps(t *testing.T) {
	ts, root, _ := newTestServer(t, Options{ZipMaxMB: 1, ZipMaxFiles: 100})
	must(t, os.WriteFile(filepath.Join(root, "sub", "huge"), make([]byte, 2<<20), 0o644))
	if resp, _ := do(t, ts, "/sub/?zip", nil); resp.StatusCode != 413 {
		t.Errorf("size cap: %d", resp.StatusCode)
	}
	ts2, root2, _ := newTestServer(t, Options{ZipMaxFiles: 3})
	for _, n := range []string{"a", "b", "c", "d"} {
		must(t, os.WriteFile(filepath.Join(root2, "sub", n), []byte(n), 0o644))
	}
	if resp, _ := do(t, ts2, "/sub/?zip", nil); resp.StatusCode != 413 {
		t.Errorf("entry cap: %d", resp.StatusCode)
	}
	// Depth cap.
	ts3, root3, _ := newTestServer(t, Options{})
	deep := root3
	for range zipMaxDepth + 2 {
		deep = filepath.Join(deep, "d")
	}
	must(t, os.MkdirAll(deep, 0o755))
	if resp, _ := do(t, ts3, "/?zip", nil); resp.StatusCode != 413 {
		t.Errorf("depth cap: %d", resp.StatusCode)
	}
}

func TestZipRespectsPolicyAndListing(t *testing.T) {
	ts, root, _ := newTestServer(t, Options{Deny: []string{"*.key"}, Allow: []string{"*.txt"}})
	must(t, os.WriteFile(filepath.Join(root, "sub", "a.key"), []byte("K"), 0o644))
	must(t, os.WriteFile(filepath.Join(root, "sub", "b.sh"), []byte("S"), 0o644))
	resp, body := do(t, ts, "/sub/?zip", nil)
	files := zipBody(t, resp, body)
	if files["sub/in.txt"] == nil || files["sub/a.key"] != nil || files["sub/b.sh"] != nil {
		t.Errorf("policy not applied: %v", keys(files))
	}
	ts2, _, _ := newTestServer(t, Options{NoListing: true})
	if resp, _ := do(t, ts2, "/sub/?zip", nil); resp.StatusCode != 404 {
		t.Errorf("--no-listing: %d", resp.StatusCode)
	}
	if resp, _ := do(t, ts, "/.git/?zip", nil); resp.StatusCode != 404 {
		t.Errorf("hidden dir: %d", resp.StatusCode)
	}
}

func TestZipHeadAndFile(t *testing.T) {
	ts, _, _ := newTestServer(t, Options{})
	req, _ := http.NewRequest("HEAD", ts.URL+"/sub/?zip", nil)
	resp, err := http.DefaultClient.Do(req)
	must(t, err)
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/zip" {
		t.Errorf("HEAD: %d", resp.StatusCode)
	}
	// ?zip on a file is ignored: the file is served as usual.
	if _, body := do(t, ts, "/hello.txt?zip", nil); body != "hello world" {
		t.Errorf("file with ?zip: %q", body)
	}
}

func TestZipNeedsLogin(t *testing.T) {
	links, err := access.NewLinks()
	must(t, err)
	ts, _, _ := newTestServer(t, Options{Access: access.GateConfig{Creds: creds(t, "bob", "hunter22", ""), Links: links}})
	if resp, _ := do(t, ts, "/sub/?zip", nil); resp.StatusCode != 401 {
		t.Errorf("anonymous zip: %d", resp.StatusCode)
	}
	resp, body := do(t, ts, "/sub/?zip", func(r *http.Request) { r.SetBasicAuth("bob", "hunter22") })
	zipBody(t, resp, body)
	// A signed link for a file cannot be turned into a folder zip.
	tok, _, err := links.Mint(access.ScopeDownload, "/sub/", 60e9, 0)
	must(t, err)
	if resp, _ := do(t, ts, "/sub/?zip&sig="+tok, nil); resp.StatusCode == 200 {
		t.Error("signed link produced a zip")
	}
}

func TestZipNames(t *testing.T) {
	for in, want := range map[string]string{"a.txt": "a.txt", `a\b`: "a_b", "a\nb": "a_b", "..": "_", "": "_"} {
		if got := cleanZipPart(in); got != want {
			t.Errorf("cleanZipPart(%q)=%q want %q", in, got, want)
		}
	}
	if zipName(".") != "files" || zipName("a/b") != "b" {
		t.Error("zipName")
	}
}

func keys(m map[string]*zip.File) []string {
	var k []string
	for n := range m {
		k = append(k, n)
	}
	return k
}
