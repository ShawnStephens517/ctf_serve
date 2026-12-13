//go:build loot

// Package loot implements the optional upload ("loot") listener. It is only
// compiled with `-tags loot`; the default build contains none of this code.
package loot

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/spf13/pflag"
)

// Default values.
const (
	DefaultPort    = 8445
	DefaultDir     = "./loot"
	DefaultMaxSize = 100 << 20
)

// Flags holds the raw flag values; call Resolve after parsing.
type Flags struct {
	fs      *pflag.FlagSet
	getenv  func(string) string
	enabled bool
	port    int
	dir     string
	maxSize string
	token   string
	noAuth  bool
	overwr  bool

	manifest  string
	dropLinks int
	dropTTL   time.Duration
	dropUses  int
	logFile   string
	logMax    string
}

// Config is the validated upload configuration.
type Config struct {
	Port      int
	Dir       string // absolute
	MaxSize   int64
	Token     string // empty when NoAuth
	NoAuth    bool
	Overwrite bool
	Generated bool // token was auto-generated

	Manifest  string        // sha256sum-style manifest path; empty = off
	DropLinks int           // drop-box links to mint at start
	DropTTL   time.Duration // lifetime of drop-box links
	DropUses  int           // uploads each drop link allows (0 = until expiry)
}

// Defaults for drop-box links.
const (
	DefaultDropTTL  = 15 * time.Minute
	MaxDropTTL      = 7 * 24 * time.Hour
	MaxDropLinks    = 20
	DefaultDropUses = 1
)

// BindFlags registers the upload flags on fs.
func BindFlags(fs *pflag.FlagSet, getenv func(string) string) *Flags {
	f := &Flags{fs: fs, getenv: getenv}
	fs.BoolVar(&f.enabled, "upload", false, "enable the upload (loot) listener: POST form, PUT (curl -T), DELETE")
	fs.IntVar(&f.port, "upload-port", DefaultPort, "TCP port for the upload listener")
	fs.StringVar(&f.dir, "upload-dir", DefaultDir, "directory uploads are written to (must be separate from the served dir)")
	fs.StringVar(&f.maxSize, "max-size", "100MB", "maximum size per request, e.g. 500KB, 100MB, 2GB")
	fs.StringVar(&f.token, "token", "", "auth token (Authorization: Bearer or ?token=); default: random, printed at start. Env: CTF_SERVE_TOKEN")
	fs.BoolVar(&f.noAuth, "no-auth", false, "disable upload authentication (anyone who can reach the port can write)")
	fs.BoolVar(&f.overwr, "overwrite", false, "overwrite existing files instead of adding a unique suffix")
	fs.StringVar(&f.manifest, "manifest", "", "append a sha256sum-style line for every received file to this file (outside --upload-dir)")
	fs.IntVar(&f.dropLinks, "drop-links", 0, "print N signed drop-box upload links at start; each works without the main token")
	fs.DurationVar(&f.dropTTL, "drop-ttl", DefaultDropTTL, "how long drop-box links stay valid, e.g. 10m, 2h (max 168h)")
	fs.IntVar(&f.dropUses, "drop-uses", DefaultDropUses, "uploads each drop-box link allows (0 = until expiry)")
	fs.StringVar(&f.logFile, "log-file", "", "write JSON-lines request logs to this file (mode 0600; never logs tokens or query strings)")
	fs.StringVar(&f.logMax, "log-max-size", "10MB", "rotate --log-file to <file>.1 at this size")
	return f
}

// LogConfig returns the request-log settings. An empty path means logging is
// off. It is independent of --upload: the log also covers the download port.
func (f *Flags) LogConfig() (path string, maxBytes int64, err error) {
	if f.logFile == "" {
		if f.fs.Changed("log-max-size") {
			return "", 0, errors.New("--log-max-size requires --log-file")
		}
		return "", 0, nil
	}
	if maxBytes, err = ParseSize(f.logMax); err != nil {
		return "", 0, fmt.Errorf("--log-max-size: %w", err)
	}
	return f.logFile, maxBytes, nil
}

// Enabled reports whether --upload was given.
func (f *Flags) Enabled() bool { return f.enabled }

// Resolve validates the flags. It returns (nil, nil) when uploads are off.
// serveDir and mainPort come from the main configuration; quiet means the
// operator will not see an auto-generated token.
func (f *Flags) Resolve(serveDir string, mainPort int, quiet bool) (*Config, error) {
	if !f.enabled {
		for _, n := range []string{"upload-port", "upload-dir", "max-size", "token", "no-auth", "overwrite", "manifest", "drop-links", "drop-ttl", "drop-uses"} {
			if f.fs.Changed(n) {
				return nil, fmt.Errorf("--%s requires --upload", n)
			}
		}
		return nil, nil
	}
	c := &Config{Port: f.port, NoAuth: f.noAuth, Overwrite: f.overwr}
	if c.Port < 1 || c.Port > 65535 {
		return nil, fmt.Errorf("invalid upload port %d", c.Port)
	}
	if c.Port == mainPort {
		return nil, errors.New("--upload-port must differ from --port")
	}
	c.Manifest, c.DropLinks, c.DropTTL, c.DropUses = f.manifest, f.dropLinks, f.dropTTL, f.dropUses
	switch {
	case c.DropLinks < 0 || c.DropLinks > MaxDropLinks:
		return nil, fmt.Errorf("--drop-links must be 0 to %d", MaxDropLinks)
	case c.DropLinks == 0 && (f.fs.Changed("drop-ttl") || f.fs.Changed("drop-uses")):
		return nil, errors.New("--drop-ttl and --drop-uses need --drop-links")
	case c.DropTTL <= 0 || c.DropTTL > MaxDropTTL:
		return nil, errors.New("--drop-ttl must be between 1s and 168h")
	case c.DropUses < 0:
		return nil, errors.New("--drop-uses must be 0 or more")
	case c.DropLinks > 0 && c.NoAuth:
		return nil, errors.New("--drop-links is pointless with --no-auth (anyone can already upload)")
	case c.DropLinks > 0 && quiet:
		return nil, errors.New("--drop-links with --quiet would never show the links")
	}
	size, err := ParseSize(f.maxSize)
	if err != nil {
		return nil, fmt.Errorf("--max-size: %w", err)
	}
	c.MaxSize = size

	tok := f.token
	if tok == "" && f.getenv != nil {
		tok = f.getenv("CTF_SERVE_TOKEN")
	}
	switch {
	case c.NoAuth && tok != "":
		return nil, errors.New("--no-auth cannot be combined with --token")
	case c.NoAuth:
	case tok != "":
		if len(tok) < 8 {
			return nil, errors.New("token must be at least 8 characters")
		}
		for _, r := range tok {
			if r > unicode.MaxASCII || !unicode.IsPrint(r) || r == ' ' {
				return nil, errors.New("token must be printable ASCII without spaces")
			}
		}
		c.Token = tok
	default:
		if quiet {
			return nil, errors.New("--quiet with --upload needs --token or --no-auth (a generated token would never be shown)")
		}
		if c.Token, err = GenerateToken(); err != nil {
			return nil, err
		}
		c.Generated = true
	}

	abs, err := filepath.Abs(f.dir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return nil, fmt.Errorf("upload dir: %w", err)
	}
	if abs, err = filepath.EvalSymlinks(abs); err != nil {
		return nil, fmt.Errorf("upload dir: %w", err)
	}
	real, err := filepath.EvalSymlinks(serveDir)
	if err != nil {
		return nil, err
	}
	if within(abs, real) || within(real, abs) {
		return nil, errors.New("--upload-dir and --dir must not contain one another (uploads would be served)")
	}
	c.Dir = abs
	return c, nil
}

func within(a, b string) bool {
	rel, err := filepath.Rel(b, a)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// ParseSize parses "123", "10KB", "5MB", "1GB" (also K/M/G, binary units).
func ParseSize(s string) (int64, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	mult := int64(1)
	for _, u := range []struct {
		suf string
		m   int64
	}{{"GB", 1 << 30}, {"MB", 1 << 20}, {"KB", 1 << 10}, {"G", 1 << 30}, {"M", 1 << 20}, {"K", 1 << 10}, {"B", 1}} {
		if strings.HasSuffix(s, u.suf) {
			mult, s = u.m, strings.TrimSpace(strings.TrimSuffix(s, u.suf))
			break
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 {
		return 0, errors.New("must be a positive size such as 100MB")
	}
	if n > (1<<62)/mult {
		return 0, errors.New("size too large")
	}
	return n * mult, nil
}
