// Package config parses and validates ctf_serve's command line, environment
// and (optionally) interactive input into a single immutable Config.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// DefaultPort is a non-privileged port so the binary works without root.
const DefaultPort = 8080

// DefaultTLSPort is the non-privileged default HTTPS port.
const DefaultTLSPort = 8443

// Config is the fully validated runtime configuration.
type Config struct {
	Directory    string // absolute, existing directory
	IP           string // bind address
	Port         int
	Quiet        bool // no banner, no startup/access logs
	NoBanner     bool
	Interactive  bool
	ServerHeader string // resolved header value; empty means "send none"

	TLS       bool   // serve HTTPS (post-quantum hybrid, TLS 1.3 only)
	TLSPort   int    // HTTPS port
	CertFile  string // optional PEM certificate; empty = self-signed in memory
	KeyFile   string
	TLSStrict bool // only the P-384 + ML-KEM-1024 hybrid group
	NoHTTP    bool // with TLS: do not start the plain HTTP listener
}

// TLSAddr returns the host:port HTTPS listen address.
func (c Config) TLSAddr() string {
	return net.JoinHostPort(c.IP, strconv.Itoa(c.TLSPort))
}

// Addr returns the host:port listen address.
func (c Config) Addr() string {
	return net.JoinHostPort(c.IP, strconv.Itoa(c.Port))
}

// Presets maps friendly names to realistic Server header values.
var Presets = map[string]string{
	"nginx":   "nginx/1.24.0",
	"apache":  "Apache/2.4.58 (Ubuntu)",
	"traefik": "traefik",
	"iis":     "Microsoft-IIS/10.0",
}

// ResolveServerHeader turns a preset name or custom string into a header
// value. It rejects control characters to prevent header injection.
func ResolveServerHeader(v string) (string, error) {
	if v == "" {
		return "", nil
	}
	if p, ok := Presets[strings.ToLower(v)]; ok {
		return p, nil
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f || r > 0x7e {
			return "", errors.New("server header must be printable ASCII")
		}
	}
	if len(v) > 200 {
		return "", errors.New("server header too long")
	}
	return v, nil
}

// Validate normalises and checks the config, resolving Directory to an
// absolute path.
func (c *Config) Validate() error {
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("invalid port %d (must be 1-65535)", c.Port)
	}
	if _, err := netip.ParseAddr(c.IP); err != nil {
		return fmt.Errorf("invalid IP address %q", c.IP)
	}
	if !c.TLS {
		if c.TLSStrict || c.NoHTTP || c.CertFile != "" || c.KeyFile != "" {
			return errors.New("--tls-strict, --no-http, --cert and --key require --tls")
		}
	} else {
		if c.TLSPort < 1 || c.TLSPort > 65535 {
			return fmt.Errorf("invalid TLS port %d (must be 1-65535)", c.TLSPort)
		}
		if (c.CertFile == "") != (c.KeyFile == "") {
			return errors.New("--cert and --key must be given together")
		}
		if !c.NoHTTP && c.TLSPort == c.Port {
			return fmt.Errorf("--tls-port and --port are both %d", c.Port)
		}
	}
	abs, err := filepath.Abs(c.Directory)
	if err != nil {
		return err
	}
	st, err := os.Stat(abs)
	if err != nil {
		return fmt.Errorf("directory: %w", err)
	}
	if !st.IsDir() {
		return fmt.Errorf("%s is not a directory", abs)
	}
	c.Directory = abs
	return nil
}
