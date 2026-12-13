package access

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newLinks(t *testing.T) (*Links, *clock) {
	t.Helper()
	l, err := NewLinks()
	if err != nil {
		t.Fatal(err)
	}
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	l.now = c.now
	return l, c
}

func TestLinkRoundTripAndBinding(t *testing.T) {
	l, _ := newLinks(t)
	tok, c, err := l.Mint(ScopeDownload, "/a/b.txt", time.Minute, 0)
	if err != nil {
		t.Fatal(err)
	}
	if c.ID == "" {
		t.Fatal("no id")
	}
	if _, err := l.Redeem(tok, ScopeDownload, "/a/b.txt"); err != nil {
		t.Fatalf("valid link rejected: %v", err)
	}
	for name, tc := range map[string][2]string{
		"other path":  {ScopeDownload, "/a/c.txt"},
		"other scope": {ScopeUpload, "/a/b.txt"},
		"prefix":      {ScopeDownload, "/a/b.tx"},
	} {
		if _, err := l.Redeem(tok, tc[0], tc[1]); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLinkTamperAndForeignKey(t *testing.T) {
	l, _ := newLinks(t)
	tok, _, _ := l.Mint(ScopeDownload, "/f", time.Minute, 0)
	payload, sig, _ := strings.Cut(tok, ".")
	bad := []string{
		"", ".", payload, payload + ".", "." + sig, payload + "." + sig + "A", payload + "." + sig + ".x",
		payload[:len(payload)-1] + "A." + sig, strings.Repeat("A", maxTokenLen+1),
	}
	for _, b := range bad {
		if _, err := l.Redeem(b, ScopeDownload, "/f"); err == nil && b != tok {
			t.Errorf("accepted %.30q", b)
		}
	}
	// A token from another process (different key) never verifies.
	l2, _ := newLinks(t)
	if _, err := l2.Redeem(tok, ScopeDownload, "/f"); err == nil {
		t.Error("foreign key accepted")
	}
	// Signature must cover the payload: swap in another link's payload.
	tok2, _, _ := l.Mint(ScopeDownload, "/g", time.Minute, 0)
	p2, _, _ := strings.Cut(tok2, ".")
	if _, err := l.Redeem(p2+"."+sig, ScopeDownload, "/g"); err == nil {
		t.Error("spliced payload accepted")
	}
}

func TestLinkExpiry(t *testing.T) {
	l, c := newLinks(t)
	tok, _, _ := l.Mint(ScopeDownload, "/f", time.Minute, 0)
	c.t = c.t.Add(59 * time.Second)
	if _, err := l.Redeem(tok, ScopeDownload, "/f"); err != nil {
		t.Fatalf("expired early: %v", err)
	}
	c.t = c.t.Add(2 * time.Second)
	if _, err := l.Redeem(tok, ScopeDownload, "/f"); err == nil {
		t.Fatal("expired link accepted")
	}
}

func TestLinkMintLimits(t *testing.T) {
	l, _ := newLinks(t)
	for _, tc := range []struct {
		scope, path string
		ttl         time.Duration
		uses        int
	}{
		{"", "/f", time.Minute, 0}, {ScopeDownload, "", time.Minute, 0}, {ScopeDownload, "/f", 0, 0},
		{ScopeDownload, "/f", -time.Second, 0}, {ScopeDownload, "/f", 8 * 24 * time.Hour, 0},
		{ScopeDownload, "/f", time.Minute, -1}, {ScopeDownload, "/" + strings.Repeat("a", maxLinkPath), time.Minute, 0},
	} {
		if _, _, err := l.Mint(tc.scope, tc.path, tc.ttl, tc.uses); err == nil {
			t.Errorf("Mint(%+v) succeeded", tc)
		}
	}
}

func TestOnceIsAtomic(t *testing.T) {
	l, _ := newLinks(t)
	tok, c, _ := l.Mint(ScopeDownload, "/f", time.Minute, 1)
	if _, err := l.Peek(tok, ScopeDownload, "/f"); err != nil {
		t.Fatal(err)
	}
	if l.Spent(c) {
		t.Fatal("spent before use")
	}
	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := l.Redeem(tok, ScopeDownload, "/f"); err == nil {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 1 {
		t.Fatalf("%d redemptions of a one-time link", ok.Load())
	}
	if _, err := l.Peek(tok, ScopeDownload, "/f"); err == nil {
		t.Error("peek passes after link was used")
	}
	if !l.Spent(c) {
		t.Error("not spent after use")
	}
}

func TestMaxUsesN(t *testing.T) {
	l, _ := newLinks(t)
	tok, _, _ := l.Mint(ScopeDownload, "/f", time.Minute, 3)
	for i := range 3 {
		if _, err := l.Redeem(tok, ScopeDownload, "/f"); err != nil {
			t.Fatalf("use %d: %v", i, err)
		}
	}
	if _, err := l.Redeem(tok, ScopeDownload, "/f"); err == nil {
		t.Fatal("4th use accepted")
	}
}

func TestUseTablePruned(t *testing.T) {
	l, c := newLinks(t)
	for range pruneAbove + 10 {
		tok, _, _ := l.Mint(ScopeDownload, "/f", time.Second, 1)
		if _, err := l.Redeem(tok, ScopeDownload, "/f"); err != nil {
			t.Fatal(err)
		}
	}
	c.t = c.t.Add(time.Minute)
	tok, _, _ := l.Mint(ScopeDownload, "/f", time.Second, 1)
	_, _ = l.Redeem(tok, ScopeDownload, "/f")
	if n := len(l.uses); n > 2 {
		t.Fatalf("use table not pruned: %d", n)
	}
}

func FuzzVerify(f *testing.F) {
	l, _ := NewLinks()
	tok, _, _ := l.Mint(ScopeDownload, "/f", time.Minute, 0)
	f.Add(tok)
	f.Add("a.b")
	f.Fuzz(func(t *testing.T, s string) {
		if s == tok {
			return
		}
		if _, err := l.Peek(s, ScopeDownload, "/f"); err == nil {
			t.Fatalf("forged token accepted: %q", s)
		}
	})
}

func TestIPFilter(t *testing.T) {
	allow, err := ParseIPList([]string{"10.0.0.0/8, 192.0.2.7", "2001:db8::/32"})
	if err != nil {
		t.Fatal(err)
	}
	deny, _ := ParseIPList([]string{"10.9.0.0/16"})
	f := NewIPFilter(allow, deny)
	for ip, want := range map[string]bool{
		"10.1.2.3": true, "10.9.1.1": false, "192.0.2.7": true, "192.0.2.8": false,
		"::ffff:10.1.2.3": true, "::ffff:10.9.0.1": false, "2001:db8::1": true, "2001:dead::1": false, "8.8.8.8": false,
	} {
		if got := f.Permit(netip.MustParseAddr(ip)); got != want {
			t.Errorf("Permit(%s)=%v want %v", ip, got, want)
		}
	}
	if !NewIPFilter(nil, deny).Permit(netip.MustParseAddr("8.8.8.8")) {
		t.Error("deny-only filter should allow others")
	}
	for _, bad := range []string{"10.0.0.0/33", "banana", "1.2.3"} {
		if _, err := ParseIPList([]string{bad}); err == nil {
			t.Errorf("ParseIPList(%q) ok", bad)
		}
	}
	if (*IPFilter)(nil).Active() || !(*IPFilter)(nil).Permit(netip.MustParseAddr("1.1.1.1")) {
		t.Error("nil filter must permit everything")
	}
}

func TestClientAddr(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "203.0.113.5:4444"
	r.Header.Add("X-Forwarded-For", "6.6.6.6, 198.51.100.9")
	if a, _ := ClientAddr(r, false); a.String() != "203.0.113.5" {
		t.Errorf("untrusted proxy: got %v (XFF must be ignored)", a)
	}
	if a, _ := ClientAddr(r, true); a.String() != "198.51.100.9" {
		t.Errorf("trusted: got %v, want right-most entry", a)
	}
	r.Header.Set("X-Forwarded-For", "junk")
	if a, _ := ClientAddr(r, true); a.String() != "203.0.113.5" {
		t.Errorf("unparseable XFF should fall back, got %v", a)
	}
}

func TestFailLimiter(t *testing.T) {
	l := NewFailLimiter(3, 10*time.Second)
	c := &clock{t: time.Unix(1000, 0)}
	l.now = c.now
	a := netip.MustParseAddr("1.2.3.4")
	for range 3 {
		if _, b := l.Blocked(a); b {
			t.Fatal("blocked too early")
		}
		l.Fail(a)
	}
	wait, b := l.Blocked(a)
	if !b || wait <= 0 || wait > 10*time.Second {
		t.Fatalf("want blocked with wait<=10s, got %v %v", wait, b)
	}
	if _, b := l.Blocked(netip.MustParseAddr("1.2.3.5")); b {
		t.Fatal("other IP blocked")
	}
	c.t = c.t.Add(11 * time.Second)
	if _, b := l.Blocked(a); b {
		t.Fatal("still blocked after refill")
	}
	l.Fail(a)
	if _, b := l.Blocked(a); !b {
		t.Fatal("one token should allow only one more try")
	}
}

func TestFailLimiterV6SubnetAndBound(t *testing.T) {
	l := NewFailLimiter(1, time.Hour)
	l.maxKeys = 50
	l.Fail(netip.MustParseAddr("2001:db8:1:2::1"))
	if _, b := l.Blocked(netip.MustParseAddr("2001:db8:1:2:ffff::9")); !b {
		t.Fatal("same /64 must share a bucket")
	}
	for i := range 500 {
		l.Fail(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}))
	}
	if len(l.m) > 50 {
		t.Fatalf("limiter map grew to %d", len(l.m))
	}
}

func TestParseAndValidate(t *testing.T) {
	if u, p, err := ParseBasic("bob:pass:word1"); err != nil || u != "bob" || p != "pass:word1" {
		t.Fatalf("got %q %q %v", u, p, err)
	}
	for _, bad := range []string{"", "bob", ":password1", "bob:short", "bob:pässwörd1"} {
		if _, _, err := ParseBasic(bad); err == nil {
			t.Errorf("ParseBasic(%q) ok", bad)
		}
	}
	if ValidateToken("short") == nil || ValidateToken("has space in it 1234") == nil || ValidateToken("0123456789abcdef") != nil {
		t.Error("ValidateToken wrong")
	}
	a, _ := GenerateToken()
	b, _ := GenerateToken()
	if len(a) != 32 || a == b {
		t.Error("tokens not random 128-bit hex")
	}
}

func TestCredentialsCheck(t *testing.T) {
	c, _ := NewCredentials("bob", "hunter22", "0123456789abcdef")
	req := func(mod func(*http.Request)) *http.Request {
		r := httptest.NewRequest("GET", "/x?a=1", nil)
		if mod != nil {
			mod(r)
		}
		return r
	}
	cases := []struct {
		name string
		mod  func(*http.Request)
		want Result
	}{
		{"none", nil, NoCredentials},
		{"basic ok", func(r *http.Request) { r.SetBasicAuth("bob", "hunter22") }, OK},
		{"basic bad pass", func(r *http.Request) { r.SetBasicAuth("bob", "hunter23") }, Bad},
		{"basic bad user", func(r *http.Request) { r.SetBasicAuth("eve", "hunter22") }, Bad},
		{"bearer ok", func(r *http.Request) { r.Header.Set("Authorization", "Bearer 0123456789abcdef") }, OK},
		{"bearer bad", func(r *http.Request) { r.Header.Set("Authorization", "Bearer nope") }, Bad},
		{"query ok", func(r *http.Request) { r.URL.RawQuery = "token=0123456789abcdef" }, OKQueryToken},
		{"query bad", func(r *http.Request) { r.URL.RawQuery = "token=zzz" }, Bad},
		{"cookie ok", func(r *http.Request) { r.AddCookie(c.SessionCookie(false)) }, OK},
		{"cookie bad", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: CookieName, Value: "x"}) }, Bad},
		{"empty bearer", func(r *http.Request) { r.Header.Set("Authorization", "Bearer ") }, Bad},
	}
	for _, tc := range cases {
		if got := c.Check(req(tc.mod)); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
	tokOnly, _ := NewCredentials("", "", "0123456789abcdef")
	r := req(func(r *http.Request) { r.SetBasicAuth("bob", "hunter22") })
	if tokOnly.Check(r) == OK {
		t.Error("basic accepted when only a token is configured")
	}
	basicOnly, _ := NewCredentials("bob", "hunter22", "")
	r = req(func(r *http.Request) { r.URL.RawQuery = "token=anything" })
	if basicOnly.Check(r) == OK || basicOnly.Check(r) == OKQueryToken {
		t.Error("?token= accepted when no token is configured")
	}
}

func TestRedactURI(t *testing.T) {
	u, _ := url.Parse("/f?x=1&sig=SECRET.MAC&token=hunter")
	got := RedactURI(u)
	if strings.Contains(got, "SECRET") || strings.Contains(got, "hunter") || !strings.Contains(got, "x=1") {
		t.Errorf("RedactURI = %q", got)
	}
	u, _ = url.Parse("/plain?a=b")
	if RedactURI(u) != "/plain?a=b" {
		t.Error("untouched URL changed")
	}
}

func TestGuardFiltersAndCapsConnections(t *testing.T) {
	deny, _ := ParseIPList([]string{"127.0.0.1"})
	var dropped atomic.Int32
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, _ := Guard{Filter: NewIPFilter(nil, deny), OnDrop: func(string) { dropped.Add(1) }}.Wrap(raw)
	go func() { _, _ = ln.Accept() }() // never returns a conn: all peers denied
	c, err := net.Dial("tcp", raw.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("denied peer got data")
	}
	ln.Close()
	if dropped.Load() != 1 {
		t.Fatalf("dropped=%d", dropped.Load())
	}

	raw2, _ := net.Listen("tcp", "127.0.0.1:0")
	ln2, _ := Guard{MaxConns: 1}.Wrap(raw2)
	defer ln2.Close()
	first := make(chan net.Conn, 1)
	go func() { c, _ := ln2.Accept(); first <- c }()
	d1, _ := net.Dial("tcp", raw2.Addr().String())
	defer d1.Close()
	s1 := <-first
	second := make(chan net.Conn, 1)
	go func() { c, _ := ln2.Accept(); second <- c }()
	d2, _ := net.Dial("tcp", raw2.Addr().String())
	defer d2.Close()
	select {
	case <-second:
		t.Fatal("second connection accepted over the cap")
	case <-time.After(150 * time.Millisecond):
	}
	s1.Close()
	select {
	case s2 := <-second:
		s2.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("slot not released after Close")
	}
}
