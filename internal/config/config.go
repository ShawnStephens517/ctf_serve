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

// Config is the fully validated runtime configuration.
type Config struct {
	Directory    string // absolute, existing directory
	IP           string // bind address
	Port         int
	Quiet        bool // no banner, no startup/access logs
	NoBanner     bool
	Interactive  bool
	ServerHeader string // resolved header value; empty means "send none"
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
