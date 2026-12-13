// Package config parses and validates ctf_serve's command line, environment
// and (optionally) interactive input into a single immutable Config.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/shawnstephens517/ctf_serve/internal/listing"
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

	Theme       string   // resolved: dark, light, auto, nginx or apache
	ShowHidden  bool     // serve and list dotfiles
	NoListing   bool     // do not list directories (404); files still served by exact path
	Allow, Deny []string // glob filters (see --allow/--deny)
	HashCache   bool     // cache file digests in memory
	HashMaxMB   int64    // largest file (MiB) the hash button will read; 0 = unlimited
	ZipDeflate  bool     // compress folder zips (default: store, which is fastest)
	ZipMaxMB    int64    // largest total size (MiB) of one folder zip; 0 = unlimited
	ZipMaxFiles int      // most entries in one folder zip; 0 = unlimited

	// Access control (Phase B).
	AuthUser, AuthPass string         // HTTP Basic, both empty when off
	AuthToken          string         // bearer token; empty when off
	AutoToken          bool           // AuthToken was generated (print the URL)
	AllowIP, DenyIP    []netip.Prefix // connection allow/deny lists
	TrustProxy         bool           // use the right-most X-Forwarded-For
	MaxConns           int            // simultaneous connection cap; 0 = none
	Shares             []string       // files to mint signed links for
	ShareTTL           time.Duration  // lifetime of share links
	ShareOnce          bool           // links work once
	ShareMax           int            // links work N times (0 = unlimited)
	LinkHost           string         // host used in printed links ("" = auto)
	Timeout            time.Duration  // exit after this long; 0 = never
	ExitAfterOnce      bool           // exit once every share link is used up
}

// Defaults for the access-control flags.
const (
	DefaultShareTTL = 15 * time.Minute
	DefaultMaxConns = 512
)

// ResolveTheme picks the page theme. An explicit --theme wins. Otherwise a
// Server header that looks like nginx or Apache selects the matching classic
// page, and everything else gets the default dark theme.
func ResolveTheme(theme, serverHeader string) (string, error) {
	if theme != "" {
		t := strings.ToLower(theme)
		for _, ok := range listing.Themes {
			if t == ok {
				return t, nil
			}
		}
		return "", fmt.Errorf("unknown theme %q (use %s)", theme, strings.Join(listing.Themes, ", "))
	}
	switch h := strings.ToLower(serverHeader); {
	case strings.HasPrefix(h, "nginx"):
		return listing.ThemeNginx, nil
	case strings.HasPrefix(h, "apache"):
		return listing.ThemeApache, nil
	}
	return listing.ThemeDark, nil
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
	if c.ZipMaxMB < 0 || c.ZipMaxFiles < 0 {
		return errors.New("--zip-max-mb and --zip-max-files must be 0 or more")
	}
	if c.HashMaxMB < 0 {
		return errors.New("--hash-max-mb must be 0 or more")
	}
	for _, g := range append(append([]string(nil), c.Allow...), c.Deny...) {
		if _, err := path.Match(g, ""); err != nil {
			return fmt.Errorf("bad glob %q: %w", g, err)
		}
	}
	if err := c.validateAccess(); err != nil {
		return err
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

func (c *Config) validateAccess() error {
	if c.ShareTTL == 0 {
		c.ShareTTL = DefaultShareTTL
	}
	if c.MaxConns < 0 {
		return errors.New("--max-conns must be 0 or more")
	}
	if c.Timeout < 0 {
		return errors.New("--timeout must be positive")
	}
	if c.LinkHost != "" && !validLinkHost(c.LinkHost) {
		return fmt.Errorf("invalid --link-host %q (host or host:port, no scheme)", c.LinkHost)
	}
	if len(c.Shares) == 0 {
		if c.ShareOnce || c.ShareMax != 0 || c.ShareTTL != DefaultShareTTL || c.ExitAfterOnce {
			return errors.New("--ttl, --once, --max-downloads and --exit-after-once need --share")
		}
		return nil
	}
	if c.Quiet {
		return errors.New("--share with --quiet would never show the links")
	}
	if c.ShareTTL <= 0 || c.ShareTTL > 7*24*time.Hour {
		return errors.New("--ttl must be between 1s and 168h")
	}
	if c.ShareMax < 0 {
		return errors.New("--max-downloads must be 0 or more")
	}
	if c.ShareOnce && c.ShareMax > 1 {
		return errors.New("--once and --max-downloads N (N>1) conflict")
	}
	if c.ExitAfterOnce && !c.ShareOnce && c.ShareMax == 0 {
		return errors.New("--exit-after-once needs --once or --max-downloads (unlimited links never run out)")
	}
	return nil
}

func validLinkHost(h string) bool {
	if host, port, err := net.SplitHostPort(h); err == nil {
		if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
			return false
		}
		h = host
	}
	h = strings.Trim(h, "[]")
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	if h == "" || len(h) > 253 {
		return false
	}
	for _, r := range h {
		if !(r == '-' || r == '.' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return false
		}
	}
	return true
}

// MaxUses returns the use limit for share links (1 for --once).
func (c Config) MaxUses() int {
	if c.ShareOnce {
		return 1
	}
	return c.ShareMax
}
