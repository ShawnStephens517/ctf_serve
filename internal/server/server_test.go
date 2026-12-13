package server

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newTestServer(t *testing.T, opts Options) (*httptest.Server, string, string) {
	t.Helper()
	base := t.TempDir()
	root := filepath.Join(base, "root")
	outside := filepath.Join(base, "outside")
	must(t, os.MkdirAll(filepath.Join(root, "sub"), 0o755))
	must(t, os.MkdirAll(outside, 0o755))
	must(t, os.WriteFile(filepath.Join(root, "hello.txt"), []byte("hello world"), 0o644))
	must(t, os.WriteFile(filepath.Join(root, "sub", "in.txt"), []byte("in"), 0o644))
	must(t, os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("SECRET"), 0o644))
	must(t, os.WriteFile(filepath.Join(base, "root-sibling.txt"), []byte("SECRET"), 0o644))
	// symlinks: one escaping a file, one escaping a dir, one internal
	must(t, os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(root, "link_out.txt")))
	must(t, os.Symlink(outside, filepath.Join(root, "dir_out")))
	must(t, os.Symlink("hello.txt", filepath.Join(root, "link_in.txt")))
	must(t, os.WriteFile(filepath.Join(root, "we<i>rd?#.txt"), []byte("x"), 0o644))
	opts.Dir = root
	s, err := New(opts)
	must(t, err)
	t.Cleanup(func() { s.Close() })
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return ts, root, outside
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// rawGet sends the request path unmodified (no client-side cleaning).
func rawGet(t *testing.T, ts *httptest.Server, rawPath string) (int, string, http.Header) {
	t.Helper()
	conn, err := net.Dial("tcp", ts.Listener.Addr().String())
	must(t, err)
	defer conn.Close()
	_, err = conn.Write([]byte("GET " + rawPath + " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))
	must(t, err)
	resp, err := http.ReadResponse(bufioReader(conn), nil)
	must(t, err)
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

func TestServeFileAndListing(t *testing.T) {
	ts, _, _ := newTestServer(t, Options{})
	code, body, _ := rawGet(t, ts, "/hello.txt")
	if code != 200 || body != "hello world" {
		t.Fatalf("got %d %q", code, body)
	}
	code, body, h := rawGet(t, ts, "/")
	if code != 200 || !strings.Contains(body, "hello.txt") {
		t.Fatalf("listing: %d %s", code, body)
	}
	if h.Get("Content-Security-Policy") == "" || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("missing security headers", h)
	}
	if strings.Contains(body, os.TempDir()) {
		t.Error("listing leaks filesystem path")
	}
	if !strings.Contains(body, "we&lt;i&gt;rd") || !strings.Contains(body, "we%3Ci%3Erd%3F%23.txt") {
		t.Errorf("escaping wrong:\n%s", body)
	}
	if code, _, _ = rawGet(t, ts, "/sub"); code != 301 {
		t.Errorf("dir without slash: %d", code)
	}
	if code, _, _ = rawGet(t, ts, "/hello.txt/"); code != 404 {
		t.Errorf("file with slash: %d", code)
	}
	if code, body, _ = rawGet(t, ts, "/link_in.txt"); code != 200 || body != "hello world" {
		t.Errorf("internal symlink should work: %d", code)
	}
}

func TestTraversalAndSymlinkEscape(t *testing.T) {
	ts, _, _ := newTestServer(t, Options{})
	paths := []string{
		"/../root-sibling.txt", "/%2e%2e/root-sibling.txt", "/..%2froot-sibling.txt",
		"/sub/../../root-sibling.txt", "/%2e%2e%2f%2e%2e%2froot-sibling.txt",
		"/..%5croot-sibling.txt", "/link_out.txt", "/dir_out/secret.txt", "/dir_out/", "/dir_out",
		"/hello.txt%00", "//..//root-sibling.txt",
	}
	for _, p := range paths {
		code, body, _ := rawGet(t, ts, p)
		if strings.Contains(body, "SECRET") {
			t.Errorf("%s leaked secret (status %d)", p, code)
		}
		if code == 200 && !strings.Contains(p, "..") && p != "/hello.txt%00" {
			t.Errorf("%s -> 200", p)
		}
	}
	// escaping links are hidden from listings
	_, body, _ := rawGet(t, ts, "/")
	if strings.Contains(body, "link_out") || strings.Contains(body, "dir_out") {
		t.Error("escaping symlinks listed")
	}
}

func TestMethodsAndRange(t *testing.T) {
	ts, _, _ := newTestServer(t, Options{})
	resp, err := http.Post(ts.URL+"/hello.txt", "text/plain", strings.NewReader("x"))
	must(t, err)
	resp.Body.Close()
	if resp.StatusCode != 405 || resp.Header.Get("Allow") == "" {
		t.Errorf("POST: %d", resp.StatusCode)
	}
	req, _ := http.NewRequest("GET", ts.URL+"/hello.txt", nil)
	req.Header.Set("Range", "bytes=0-4")
	resp, err = http.DefaultClient.Do(req)
	must(t, err)
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 206 || string(b) != "hello" {
		t.Errorf("range: %d %q", resp.StatusCode, b)
	}
	if resp, err = http.Head(ts.URL + "/hello.txt"); err != nil || resp.StatusCode != 200 {
		t.Errorf("HEAD failed: %v", err)
	}
}

func TestServerHeaderAndAssets(t *testing.T) {
	ts, _, _ := newTestServer(t, Options{ServerHeader: "nginx/1.24.0"})
	resp, err := http.Get(ts.URL + "/hello.txt")
	must(t, err)
	resp.Body.Close()
	if resp.Header.Get("Server") != "nginx/1.24.0" {
		t.Errorf("Server=%q", resp.Header.Get("Server"))
	}
	for _, a := range []string{"app.js", "app.css"} {
		resp, err = http.Get(ts.URL + "/.ctf_serve/assets/" + a)
		must(t, err)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Errorf("asset %s: %d", a, resp.StatusCode)
		}
	}
	ts2, _, _ := newTestServer(t, Options{})
	resp, _ = http.Get(ts2.URL + "/hello.txt")
	resp.Body.Close()
	if v := resp.Header.Get("Server"); v != "" {
		t.Errorf("default should send no Server header, got %q", v)
	}
}

func TestAccessLogQuotesPath(t *testing.T) {
	var buf bytes.Buffer
	ts, _, _ := newTestServer(t, Options{AccessLog: &buf})
	rawGet(t, ts, "/hello.txt?a=%0aFAKE")
	out := buf.String()
	if strings.Count(out, "\n") != 1 || !strings.Contains(out, " 200 11") {
		t.Errorf("log: %q", out)
	}
}

func TestServeGracefulShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	addrc := make(chan net.Addr, 1)
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, "127.0.0.1:0", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }), nil, func(a net.Addr) { addrc <- a })
	}()
	a := <-addrc
	resp, err := http.Get("http://" + a.String())
	must(t, err)
	resp.Body.Close()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no shutdown")
	}
}
