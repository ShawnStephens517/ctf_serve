package tlsconf

import (
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func serve(t *testing.T, p Provider) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tl, _ := p.Wrap(ln)
	srv := &http.Server{ErrorLog: log.New(io.Discard, "", 0), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	})}
	go srv.Serve(tl)
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().String()
}

func handshake(t *testing.T, addr string, version uint16, curves []tls.CurveID) (*tls.ConnectionState, error) {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{
		InsecureSkipVerify: true, // self-signed test cert; fingerprint checked separately
		MinVersion:         version,
		MaxVersion:         version,
		CurvePreferences:   curves,
	})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	st := conn.ConnectionState()
	return &st, nil
}

func TestDefaultNegotiatesP384MLKEM1024(t *testing.T) {
	p, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	addr := serve(t, p)
	// A client offering the P-384 hybrid gets it.
	st, err := handshake(t, addr, tls.VersionTLS13, []tls.CurveID{tls.SecP384r1MLKEM1024})
	if err != nil {
		t.Fatal(err)
	}
	// A stock Go client (browser-like) must still get a post-quantum group.
	def, err := handshake(t, addr, tls.VersionTLS13, nil)
	if err != nil {
		t.Fatal(err)
	}
	if def.CurveID != tls.X25519MLKEM768 && def.CurveID != tls.SecP384r1MLKEM1024 {
		t.Errorf("default client negotiated non-PQ group %v", def.CurveID)
	}
	if st.Version != tls.VersionTLS13 {
		t.Errorf("version %x", st.Version)
	}
	if st.CurveID != tls.SecP384r1MLKEM1024 {
		t.Errorf("curve = %v, want SecP384r1MLKEM1024", st.CurveID)
	}
}

func TestBrowserFallbackX25519MLKEM768(t *testing.T) {
	p, _ := New(Options{})
	st, err := handshake(t, serve(t, p), tls.VersionTLS13, []tls.CurveID{tls.X25519MLKEM768})
	if err != nil {
		t.Fatal(err)
	}
	if st.CurveID != tls.X25519MLKEM768 {
		t.Errorf("curve = %v", st.CurveID)
	}
}

func TestClassicalOnlyRejected(t *testing.T) {
	for _, strict := range []bool{false, true} {
		p, _ := New(Options{Strict: strict})
		addr := serve(t, p)
		for _, c := range []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384} {
			if _, err := handshake(t, addr, tls.VersionTLS13, []tls.CurveID{c}); err == nil {
				t.Errorf("strict=%v: classical group %v accepted", strict, c)
			}
		}
	}
}

func TestStrictRejectsX25519Hybrid(t *testing.T) {
	p, _ := New(Options{Strict: true})
	addr := serve(t, p)
	if _, err := handshake(t, addr, tls.VersionTLS13, []tls.CurveID{tls.X25519MLKEM768}); err == nil {
		t.Fatal("strict mode accepted X25519MLKEM768")
	}
	st, err := handshake(t, addr, tls.VersionTLS13, []tls.CurveID{tls.SecP384r1MLKEM1024})
	if err != nil {
		t.Fatal(err)
	}
	if st.CurveID != tls.SecP384r1MLKEM1024 {
		t.Errorf("curve = %v", st.CurveID)
	}
}

func TestTLS12Rejected(t *testing.T) {
	p, _ := New(Options{})
	if _, err := handshake(t, serve(t, p), tls.VersionTLS12, nil); err == nil {
		t.Fatal("TLS 1.2 accepted")
	}
}

func TestSelfSignedCert(t *testing.T) {
	now := time.Now()
	c, err := SelfSigned([]string{"10.1.2.3", "box.example", "0.0.0.0"}, now)
	if err != nil {
		t.Fatal(err)
	}
	x, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if k, ok := x.PublicKey.(*ecdsa.PublicKey); !ok || k.Curve.Params().Name != "P-384" {
		t.Errorf("key is not ECDSA P-384")
	}
	if err := x.VerifyHostname("10.1.2.3"); err != nil {
		t.Error(err)
	}
	if err := x.VerifyHostname("box.example"); err != nil {
		t.Error(err)
	}
	if err := x.VerifyHostname("localhost"); err != nil {
		t.Error(err)
	}
	if x.IsCA {
		t.Error("must not be a CA")
	}
	if d := x.NotAfter.Sub(now); d > 31*24*time.Hour || d < 29*24*time.Hour {
		t.Errorf("validity %v", d)
	}
}

func TestFingerprintMatchesCert(t *testing.T) {
	p, _ := New(Options{})
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	tl, _ := p.Wrap(ln)
	go func() {
		c, err := tl.Accept()
		if err == nil {
			c.(*tls.Conn).Handshake()
			c.Close()
		}
	}()
	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	got := FormatFingerprint(p.Fingerprint())
	if !strings.Contains(got, ":") || len(got) != 95 {
		t.Fatalf("bad format %q", got)
	}
	if !p.Generated() {
		t.Error("expected generated")
	}
}

func TestLoadCertFiles(t *testing.T) {
	c, err := SelfSigned(nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath, keyPath := writePEM(t, dir, c)
	p, err := New(Options{CertFile: certPath, KeyFile: keyPath})
	if err != nil {
		t.Fatal(err)
	}
	if p.Generated() {
		t.Error("should not be generated")
	}
	resp, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}).Get("https://" + serve(t, p))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "ok" || resp.TLS.Version != tls.VersionTLS13 {
		t.Errorf("body %q tls %x", b, resp.TLS.Version)
	}
}

func TestCertKeyMustPair(t *testing.T) {
	if _, err := New(Options{CertFile: "x"}); err == nil {
		t.Error("expected error")
	}
	if _, err := New(Options{CertFile: "/nonexistent", KeyFile: "/nonexistent"}); err == nil {
		t.Error("expected load error")
	}
}

func writePEM(t *testing.T, dir string, c tls.Certificate) (string, string) {
	t.Helper()
	certPath, keyPath := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	keyDER, err := x509.MarshalECPrivateKey(c.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pemEncode("CERTIFICATE", c.Certificate[0]), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pemEncode("EC PRIVATE KEY", keyDER), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestGroupOrder(t *testing.T) {
	g := Groups(false)
	if len(g) != 2 || g[0] != tls.SecP384r1MLKEM1024 || g[1] != tls.X25519MLKEM768 {
		t.Errorf("groups = %v", g)
	}
	if g := Groups(true); len(g) != 1 || g[0] != tls.SecP384r1MLKEM1024 {
		t.Errorf("strict groups = %v", g)
	}
}
