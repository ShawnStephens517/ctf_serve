// Package tlsconf builds the TLS configuration for ctf_serve.
//
// Policy (aligned with NSA CNSA 2.0 guidance and the 2 Dec 2026 advisory):
//   - TLS 1.3 only.
//   - Post-quantum hybrid key exchange only: SecP384r1MLKEM1024 and
//     X25519MLKEM768 (so current browsers still connect). No classical-only
//     groups are offered. Go ignores the order of CurvePreferences and applies
//     its own internal preference among the allowed groups, so the list is an
//     allow-list; the order below is documentation only.
//   - Strict mode drops the X25519 hybrid and offers only the P-384 + ML-KEM-1024
//     hybrid. (Go's crypto/tls has no standalone pure ML-KEM-1024 group.)
//   - Certificates are ECDSA P-384 (self-signed, in memory) or user supplied.
//     Go has no ML-DSA certificate support yet, so signatures stay classical.
//
// Note: Go does not allow configuring TLS 1.3 cipher suites. Its server picks
// AES-256-GCM or AES-128-GCM/ChaCha20 based on the client's preference and
// hardware. The cipher suite is therefore not restricted here.
//
// Everything is hidden behind Provider so the TLS stack can be swapped (for
// example for an ML-DSA capable implementation or a Rust port) without
// touching the server.
package tlsconf

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
	"time"
)

// Options select the TLS behaviour.
type Options struct {
	CertFile string   // PEM certificate chain; empty = generate self-signed
	KeyFile  string   // PEM private key
	Strict   bool     // CNSA-style: only the P-384 + ML-KEM-1024 hybrid
	Hosts    []string // extra SANs for the generated certificate (IPs or names)
	Now      func() time.Time
}

// Provider supplies a server TLS configuration and describes it.
// It is the seam for a future ML-DSA / Rust implementation.
type Provider interface {
	// Wrap layers TLS over a TCP listener (satisfies server.ListenerWrapper).
	Wrap(net.Listener) (net.Listener, error)
	// Fingerprint is the hex SHA-256 of the leaf certificate (DER).
	Fingerprint() string
	// Describe returns a one-line summary of the negotiated policy.
	Describe() string
	// Generated reports whether the certificate was self-generated.
	Generated() bool
}

// Groups returns the key exchange groups offered, in preference order.
func Groups(strict bool) []tls.CurveID {
	if strict {
		return []tls.CurveID{tls.SecP384r1MLKEM1024}
	}
	return []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768}
}

type provider struct {
	cfg       *tls.Config
	fp        string
	generated bool
	strict    bool
}

// New builds a Provider from opts.
func New(opts Options) (Provider, error) {
	if (opts.CertFile == "") != (opts.KeyFile == "") {
		return nil, errors.New("--cert and --key must be given together")
	}
	var cert tls.Certificate
	generated := false
	if opts.CertFile != "" {
		c, err := tls.LoadX509KeyPair(opts.CertFile, opts.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load certificate: %w", err)
		}
		cert = c
	} else {
		now := time.Now
		if opts.Now != nil {
			now = opts.Now
		}
		c, err := SelfSigned(opts.Hosts, now())
		if err != nil {
			return nil, err
		}
		cert, generated = c, true
	}
	if len(cert.Certificate) == 0 {
		return nil, errors.New("certificate chain is empty")
	}
	sum := sha256.Sum256(cert.Certificate[0])
	return &provider{
		cfg: &tls.Config{
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: Groups(opts.Strict),
			Certificates:     []tls.Certificate{cert},
			NextProtos:       []string{"h2", "http/1.1"},
		},
		fp:        hex.EncodeToString(sum[:]),
		generated: generated,
		strict:    opts.Strict,
	}, nil
}

func (p *provider) Wrap(ln net.Listener) (net.Listener, error) {
	return tls.NewListener(ln, p.cfg.Clone()), nil
}

func (p *provider) Fingerprint() string { return p.fp }
func (p *provider) Generated() bool     { return p.generated }

func (p *provider) Describe() string {
	if p.strict {
		return "TLS 1.3, strict: SecP384r1MLKEM1024 only"
	}
	return "TLS 1.3, SecP384r1MLKEM1024 + X25519MLKEM768"
}

// FormatFingerprint renders hex as colon-separated upper-case pairs.
func FormatFingerprint(hexFP string) string {
	var b strings.Builder
	for i := 0; i+1 < len(hexFP); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(strings.ToUpper(hexFP[i : i+2]))
	}
	return b.String()
}

// SelfSigned makes an in-memory ECDSA P-384 self-signed certificate valid for
// 30 days. hosts may contain IPs and DNS names; localhost and loopback are
// always included. Unspecified addresses (0.0.0.0, ::) are expanded to the
// machine's interface addresses.
func SelfSigned(hosts []string, now time.Time) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "ctf_serve"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	names := append([]string{"localhost", "127.0.0.1", "::1"}, hosts...)
	if h, err := os.Hostname(); err == nil && h != "" {
		names = append(names, h)
	}
	seenIP, seenDNS := map[string]bool{}, map[string]bool{}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			if ip.IsUnspecified() {
				for _, a := range interfaceIPs() {
					addIP(tmpl, seenIP, a)
				}
				continue
			}
			addIP(tmpl, seenIP, ip)
		} else if n != "" && !seenDNS[n] {
			seenDNS[n] = true
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func addIP(t *x509.Certificate, seen map[string]bool, ip net.IP) {
	if s := ip.String(); !seen[s] {
		seen[s] = true
		t.IPAddresses = append(t.IPAddresses, ip)
	}
}

func interfaceIPs() []net.IP {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []net.IP
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			out = append(out, ipn.IP)
		}
	}
	return out
}
