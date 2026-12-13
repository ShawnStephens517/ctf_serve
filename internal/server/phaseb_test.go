package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shawnstephens517/ctf_serve/internal/access"
)

func creds(t *testing.T, user, pass, tok string) *access.Credentials {
	t.Helper()
	c, err := access.NewCredentials(user, pass, tok)
	must(t, err)
	return c
}

func do(t *testing.T, ts *httptest.Server, path string, mod func(*http.Request)) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest("GET", ts.URL+path, nil)
	must(t, err)
	if mod != nil {
		mod(req)
	}
	cl := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cl.Do(req)
	must(t, err)
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestBasicAuthRequired(t *testing.T) {
	ts, _, _ := newTestServer(t, Options{Access: access.GateConfig{Creds: creds(t, "bob", "hunter22", "")}})
	for _, p := range []string{"/", "/hello.txt", "/_assets/", "/hello.txt?hash=sha256"} {
		resp, _ := do(t, ts, p, nil)
		if resp.StatusCode != 401 || !strings.HasPrefix(resp.Header.Get("WWW-Authenticate"), "Basic") {
			t.Errorf("%s: %d %q", p, resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
		}
	}
	resp, body := do(t, ts, "/hello.txt", func(r *http.Request) { r.SetBasicAuth("bob", "hunter22") })
	if resp.StatusCode != 200 || body != "hello world" {
		t.Fatalf("authed: %d %q", resp.StatusCode, body)
	}
	resp, _ = do(t, ts, "/hello.txt", func(r *http.Request) { r.SetBasicAuth("bob", "wrongwrong") })
	if resp.StatusCode != 401 {
		t.Fatalf("bad pass: %d", resp.StatusCode)
	}
}

func TestTokenQueryBecomesCookie(t *testing.T) {
	const tok = "0123456789abcdef"
	ts, _, _ := newTestServer(t, Options{Access: access.GateConfig{Creds: creds(t, "", "", tok)}})
	resp, _ := do(t, ts, "/sub/?token="+tok+"&sort=name", nil)
	if resp.StatusCode != 303 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if strings.Contains(loc, "token") || !strings.Contains(loc, "sort=name") {
		t.Fatalf("redirect keeps the token or loses params: %q", loc)
	}
	ck := resp.Cookies()
	if len(ck) != 1 || !ck[0].HttpOnly || ck[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie flags: %+v", ck)
	}
	resp, body := do(t, ts, "/hello.txt", func(r *http.Request) { r.AddCookie(ck[0]) })
	if resp.StatusCode != 200 || body != "hello world" {
		t.Fatalf("cookie auth: %d", resp.StatusCode)
	}
	resp, body = do(t, ts, "/hello.txt", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+tok) })
	if resp.StatusCode != 200 || body != "hello world" {
		t.Fatalf("bearer: %d", resp.StatusCode)
	}
	if resp, _ = do(t, ts, "/hello.txt?token=nope", nil); resp.StatusCode != 401 {
		t.Fatalf("wrong token: %d", resp.StatusCode)
	}
}

func TestLockoutAfterFailures(t *testing.T) {
	ts, _, _ := newTestServer(t, Options{Access: access.GateConfig{
		Creds:   creds(t, "bob", "hunter22", ""),
		Limiter: access.NewFailLimiter(3, time.Hour),
	}})
	bad := func(r *http.Request) { r.SetBasicAuth("bob", "guessguess") }
	for i := range 3 {
		if resp, _ := do(t, ts, "/", bad); resp.StatusCode != 401 {
			t.Fatalf("try %d: %d", i, resp.StatusCode)
		}
	}
	resp, _ := do(t, ts, "/", bad)
	if resp.StatusCode != 429 || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("want 429, got %d", resp.StatusCode)
	}
	// Even the right password is refused while locked out.
	if resp, _ = do(t, ts, "/", func(r *http.Request) { r.SetBasicAuth("bob", "hunter22") }); resp.StatusCode != 429 {
		t.Fatalf("correct creds during lockout: %d", resp.StatusCode)
	}
}

func TestMissingCredsDoNotCountAsFailures(t *testing.T) {
	ts, _, _ := newTestServer(t, Options{Access: access.GateConfig{
		Creds: creds(t, "bob", "hunter22", ""), Limiter: access.NewFailLimiter(2, time.Hour),
	}})
	for range 10 {
		if resp, _ := do(t, ts, "/", nil); resp.StatusCode != 401 {
			t.Fatalf("got %d", resp.StatusCode)
		}
	}
	if resp, _ := do(t, ts, "/", func(r *http.Request) { r.SetBasicAuth("bob", "hunter22") }); resp.StatusCode != 200 {
		t.Fatalf("browser prompt must not lock the user out: %d", resp.StatusCode)
	}
}

func TestIPFilterMiddlewareAndProxyTrust(t *testing.T) {
	allow, _ := access.ParseIPList([]string{"198.51.100.0/24"})
	filter := access.NewIPFilter(allow, nil)
	// Direct: the test client is 127.0.0.1, which is not allowed.
	ts, _, _ := newTestServer(t, Options{Access: access.GateConfig{Filter: filter}})
	if resp, _ := do(t, ts, "/hello.txt", nil); resp.StatusCode != 403 {
		t.Fatalf("direct: %d", resp.StatusCode)
	}
	// Spoofed XFF is ignored without --trust-proxy.
	spoof := func(r *http.Request) { r.Header.Set("X-Forwarded-For", "198.51.100.7") }
	if resp, _ := do(t, ts, "/hello.txt", spoof); resp.StatusCode != 403 {
		t.Fatalf("spoofed XFF honoured without trust-proxy: %d", resp.StatusCode)
	}
	ts2, _, _ := newTestServer(t, Options{Access: access.GateConfig{Filter: filter, TrustProxy: true}})
	if resp, _ := do(t, ts2, "/hello.txt", spoof); resp.StatusCode != 200 {
		t.Fatalf("trusted XFF: %d", resp.StatusCode)
	}
	// Client-supplied left-most entries cannot launder an address.
	launder := func(r *http.Request) { r.Header.Set("X-Forwarded-For", "198.51.100.7, 203.0.113.1") }
	if resp, _ := do(t, ts2, "/hello.txt", launder); resp.StatusCode != 403 {
		t.Fatalf("left-most XFF entry trusted: %d", resp.StatusCode)
	}
}

func shareURL(t *testing.T, s *Server, file string, ttl time.Duration, uses int) string {
	t.Helper()
	p, tok, err := s.Share(file, ttl, uses)
	must(t, err)
	return p + "?sig=" + tok
}

func newShareServer(t *testing.T, opts Options) (*httptest.Server, *Server) {
	t.Helper()
	base := t.TempDir()
	must(t, writeTree(base))
	opts.Dir = base
	s, err := New(opts)
	must(t, err)
	t.Cleanup(func() { s.Close() })
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return ts, s
}

func TestSignedLinkBypassesLoginButOnlyForItsFile(t *testing.T) {
	ts, s := newShareServer(t, Options{Access: access.GateConfig{Creds: creds(t, "bob", "hunter22", "")}})
	u := shareURL(t, s, "hello.txt", time.Minute, 0)
	resp, body := do(t, ts, u, nil)
	if resp.StatusCode != 200 || body != "hello world" {
		t.Fatalf("link: %d %q", resp.StatusCode, body)
	}
	tok := u[strings.Index(u, "sig=")+4:]
	for _, p := range []string{"/sub/in.txt?sig=" + tok, "/?sig=" + tok, "/hello.txt/?sig=" + tok, "/other.txt?sig=" + tok} {
		if resp, _ := do(t, ts, p, nil); resp.StatusCode == 200 {
			t.Errorf("%s served with a link for another path", p)
		}
	}
	// Extra query params are dropped, so a link cannot become a hash oracle.
	_, body = do(t, ts, u+"&hash=sha256", nil)
	if body != "hello world" {
		t.Errorf("hash param honoured on a signed link: %q", body)
	}
	// A non-canonical path must not be served by the link.
	if resp, _ := do(t, ts, "/sub/../hello.txt?sig="+tok, nil); resp.StatusCode == 200 {
		t.Errorf("non-canonical path served: %d", resp.StatusCode)
	}
}

func TestOneTimeLink(t *testing.T) {
	ts, s := newShareServer(t, Options{Access: access.GateConfig{Creds: creds(t, "bob", "hunter22", "")}})
	u := shareURL(t, s, "hello.txt", time.Minute, 1)
	req, _ := http.NewRequest("HEAD", ts.URL+u, nil)
	if r, err := http.DefaultClient.Do(req); err != nil || r.StatusCode != 200 {
		t.Fatalf("HEAD must not consume: %v %v", r, err)
	}
	if resp, _ := do(t, ts, u, nil); resp.StatusCode != 200 {
		t.Fatalf("first use: %d", resp.StatusCode)
	}
	if resp, _ := do(t, ts, u, nil); resp.StatusCode != 401 {
		t.Fatalf("second use: %d", resp.StatusCode)
	}
}

func TestExpiredAndForgedLinkWithoutLogin(t *testing.T) {
	ts, s := newShareServer(t, Options{})
	u := shareURL(t, s, "hello.txt", time.Minute, 0)
	forged := u[:len(u)-3] + "AAA"
	if resp, _ := do(t, ts, forged, nil); resp.StatusCode != 403 {
		t.Fatalf("forged: %d", resp.StatusCode)
	}
}

func TestLinkMustNotPointAtForbiddenFiles(t *testing.T) {
	_, s := newShareServer(t, Options{Deny: []string{"*.key"}})
	for _, f := range []string{".hidden", "x.key", "sub", ".", "", "nope.txt", "../x", "link_out.txt"} {
		if _, _, err := s.Share(f, time.Minute, 0); err == nil {
			t.Errorf("Share(%q) accepted", f)
		}
	}
	if _, _, err := s.Share("sub/in.txt", time.Minute, 0); err != nil {
		t.Errorf("Share(sub/in.txt): %v", err)
	}
}

func TestExitWhenSpent(t *testing.T) {
	ts, s := newShareServer(t, Options{})
	fired := make(chan struct{}, 2)
	s.ExitWhenSpent(func() { fired <- struct{}{} })
	a := shareURL(t, s, "hello.txt", time.Minute, 1)
	b := shareURL(t, s, "sub/in.txt", time.Minute, 1)
	do(t, ts, a, nil)
	select {
	case <-fired:
		t.Fatal("fired with one link still unused")
	case <-time.After(100 * time.Millisecond):
	}
	do(t, ts, b, nil)
	select {
	case <-fired:
	case <-time.After(2 * time.Second):
		t.Fatal("did not fire after all links were used")
	}
	_ = netip.Addr{}
}

func TestAccessLogRedactsSecrets(t *testing.T) {
	var sb strings.Builder
	ts, s := newShareServer(t, Options{AccessLog: &sb})
	u := shareURL(t, s, "hello.txt", time.Minute, 0)
	do(t, ts, u+"&token=hunter22hunter22", nil)
	if strings.Contains(sb.String(), "hunter22") || strings.Contains(sb.String(), u[strings.Index(u, "sig=")+4:]) {
		t.Fatalf("log leaks secrets: %s", sb.String())
	}
	if !strings.Contains(sb.String(), "REDACTED") {
		t.Fatalf("log: %s", sb.String())
	}
}

func writeTree(base string) error {
	for _, f := range []struct{ p, c string }{
		{"hello.txt", "hello world"}, {"sub/in.txt", "in"}, {"other.txt", "other"},
		{".hidden", "h"}, {"x.key", "k"},
	} {
		full := filepath.Join(base, f.p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(full, []byte(f.c), 0o644); err != nil {
			return err
		}
	}
	outside := filepath.Join(filepath.Dir(base), "outside-"+filepath.Base(base))
	if err := os.WriteFile(outside, []byte("SECRET"), 0o644); err != nil {
		return err
	}
	return os.Symlink(outside, filepath.Join(base, "link_out.txt"))
}

func TestTokenRedirectIsNeverProtocolRelative(t *testing.T) {
	const tok = "0123456789abcdef"
	ts, _, _ := newTestServer(t, Options{Access: access.GateConfig{Creds: creds(t, "", "", tok)}})
	for _, p := range []string{"//evil.example/x?token=" + tok, "/\\evil.example/?token=" + tok, "///evil.example?token=" + tok} {
		_, _, h := rawGet(t, ts, p)
		loc := h.Get("Location")
		if loc != "" && (strings.HasPrefix(loc, "//") || strings.HasPrefix(loc, "/\\") || strings.Contains(loc, "://")) {
			t.Errorf("%q redirected to %q", p, loc)
		}
	}
}
