package config

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"

	"github.com/spf13/pflag"

	"github.com/shawnstephens517/ctf_serve/internal/access"
)

// Usage is the long help text.
const Usage = `ctf_serve - single-binary static file server (python http.server replacement)

Usage: ctf_serve [flags]

Flags:
`

// ExtraFlags, when non-nil, registers additional flags (used by the optional
// `loot` build). It is nil in the default build.
var ExtraFlags func(fs *pflag.FlagSet, getenv func(string) string)

// Parse builds a Config from args and env. It never prompts unless
// -I/--interactive is given; interactive prompting is done by the caller via
// Prompt. Environment variables CTF_SERVE_DIR, CTF_SERVE_BIND and
// CTF_SERVE_PORT act as defaults that flags override.
func Parse(args []string, getenv func(string) string, errOut io.Writer) (*Config, bool, error) {
	fs := pflag.NewFlagSet("ctf_serve", pflag.ContinueOnError)
	fs.SetOutput(errOut)

	dir := "."
	bind := "0.0.0.0"
	port := DefaultPort
	if v := getenv("CTF_SERVE_DIR"); v != "" {
		dir = v
	}
	if v := getenv("CTF_SERVE_BIND"); v != "" {
		bind = v
	}
	if v := getenv("CTF_SERVE_PORT"); v != "" {
		p, err := strconv.Atoi(v)
		if err != nil {
			return nil, false, fmt.Errorf("CTF_SERVE_PORT: %w", err)
		}
		port = p
	}

	var c Config
	var header, theme, auth string
	var allowIP, denyIP []string
	var version bool
	fs.StringVarP(&c.Directory, "dir", "d", dir, "directory to serve")
	fs.StringVarP(&c.IP, "bind", "b", bind, "IP address to bind to")
	fs.IntVarP(&c.Port, "port", "p", port, "TCP port to listen on")
	fs.BoolVarP(&c.Quiet, "quiet", "q", false, "no banner and no logging (errors still go to stderr)")
	fs.BoolVar(&c.NoBanner, "no-banner", false, "do not print the ASCII banner")
	fs.BoolVarP(&c.Interactive, "interactive", "I", false, "prompt for directory, interface and port")
	fs.StringVar(&header, "server-header", "", "spoof the Server header: nginx, apache, traefik, iis, or any custom string (default: none)")
	fs.BoolVar(&c.TLS, "tls", false, "serve HTTPS: TLS 1.3 only with post-quantum hybrid key exchange (ML-KEM)")
	fs.IntVar(&c.TLSPort, "tls-port", DefaultTLSPort, "TCP port for HTTPS")
	fs.StringVar(&c.CertFile, "cert", "", "PEM certificate for --tls (default: self-signed ECDSA P-384, in memory)")
	fs.StringVar(&c.KeyFile, "key", "", "PEM private key for --cert")
	fs.BoolVar(&c.TLSStrict, "tls-strict", false, "CNSA 2.0 style: accept only the SecP384r1MLKEM1024 hybrid group (no X25519; browsers may fail)")
	fs.BoolVar(&c.NoHTTP, "no-http", false, "with --tls: do not start the plain HTTP listener")
	fs.StringVar(&theme, "theme", "", "page theme: dark (default), light, auto, nginx, apache. --server-header nginx|apache picks the matching classic page")
	fs.BoolVar(&c.ShowHidden, "show-hidden", false, "list and serve dotfiles (hidden by default)")
	fs.BoolVar(&c.NoListing, "no-listing", false, "do not list folders (404); files are still served by exact path")
	fs.StringArrayVar(&c.Allow, "allow", nil, "only serve files matching this glob, e.g. '*.sh' (repeatable)")
	fs.StringArrayVar(&c.Deny, "deny", nil, "never serve names or paths matching this glob, e.g. '*.key' (repeatable; wins over --allow)")
	fs.BoolVar(&c.HashCache, "hash-cache", false, "remember file hashes in memory until the file changes")
	fs.Int64Var(&c.HashMaxMB, "hash-max-mb", 1024, "largest file in MiB the hash feature will read (0 = no limit)")
	fs.BoolVar(&c.ZipDeflate, "zip-deflate", false, "compress folder zips (?zip); default is store, which is fastest")
	fs.Int64Var(&c.ZipMaxMB, "zip-max-mb", 4096, "largest total size in MiB of one folder zip (0 = no limit)")
	fs.IntVar(&c.ZipMaxFiles, "zip-max-files", 10000, "most entries in one folder zip (0 = no limit)")
	fs.StringVar(&auth, "auth", "", "require HTTP Basic login user:password (min 8 char password). Env CTF_SERVE_AUTH keeps it out of ps")
	fs.StringVar(&c.AuthToken, "auth-token", "", "require this bearer token (Authorization: Bearer, or ?token= once, which sets a cookie). Env CTF_SERVE_AUTH_TOKEN")
	fs.BoolVar(&c.AutoToken, "auto-token", false, "generate a random access token and print a ready-to-paste URL")
	fs.StringSliceVar(&allowIP, "allow-ip", nil, "only accept connections from these IPs/CIDRs (comma separated or repeated)")
	fs.StringSliceVar(&denyIP, "deny-ip", nil, "refuse connections from these IPs/CIDRs (wins over --allow-ip)")
	fs.BoolVar(&c.TrustProxy, "trust-proxy", false, "take the client IP from the right-most X-Forwarded-For (only behind a proxy you control)")
	fs.IntVar(&c.MaxConns, "max-conns", DefaultMaxConns, "most simultaneous connections per listener (0 = no limit)")
	fs.StringArrayVar(&c.Shares, "share", nil, "print a signed, expiring link for this file (repeatable)")
	fs.DurationVar(&c.ShareTTL, "ttl", DefaultShareTTL, "how long --share links stay valid, e.g. 10m, 2h (max 168h)")
	fs.BoolVar(&c.ShareOnce, "once", false, "--share links work for one download only")
	fs.IntVar(&c.ShareMax, "max-downloads", 0, "--share links work for N downloads (0 = until expiry)")
	fs.StringVar(&c.LinkHost, "link-host", "", "host[:port] to put in printed links (default: bind address or first local IP)")
	fs.DurationVar(&c.Timeout, "timeout", 0, "shut down after this long, e.g. 30m (0 = run until stopped)")
	fs.BoolVar(&c.ExitAfterOnce, "exit-after-once", false, "shut down once every --share link is used up")
	fs.BoolVar(&version, "version", false, "print version and exit")
	if ExtraFlags != nil {
		ExtraFlags(fs, getenv)
	}
	fs.Usage = func() {
		fmt.Fprint(errOut, Usage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return nil, false, err
	}
	if version {
		return &c, true, nil
	}
	h, err := ResolveServerHeader(header)
	if err != nil {
		return nil, false, err
	}
	c.ServerHeader = h
	if c.Theme, err = ResolveTheme(theme, h); err != nil {
		return nil, false, err
	}
	if err := resolveAccess(&c, fs, auth, allowIP, denyIP, getenv); err != nil {
		return nil, false, err
	}
	if fs.NArg() > 0 {
		return nil, false, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return &c, false, nil
}

// Getenv is os.Getenv, exposed for callers.
var Getenv = os.Getenv

func resolveAccess(c *Config, fs *pflag.FlagSet, auth string, allowIP, denyIP []string, getenv func(string) string) error {
	if auth == "" {
		auth = getenv("CTF_SERVE_AUTH")
	}
	if auth != "" {
		var err error
		if c.AuthUser, c.AuthPass, err = access.ParseBasic(auth); err != nil {
			return err
		}
	}
	if c.AuthToken == "" {
		c.AuthToken = getenv("CTF_SERVE_AUTH_TOKEN")
	}
	switch {
	case c.AutoToken && c.AuthToken != "":
		return errors.New("--auto-token cannot be combined with --auth-token")
	case c.AutoToken:
		t, err := access.GenerateToken()
		if err != nil {
			return err
		}
		c.AuthToken = t
	case c.AuthToken != "":
		if err := access.ValidateToken(c.AuthToken); err != nil {
			return err
		}
	}
	if fs.Changed("ttl") && c.ShareTTL <= 0 {
		return errors.New("--ttl must be between 1s and 168h")
	}
	if c.AutoToken && c.Quiet {
		return errors.New("--auto-token with --quiet would never show the token")
	}
	var err error
	if c.AllowIP, err = access.ParseIPList(allowIP); err != nil {
		return fmt.Errorf("--allow-ip: %w", err)
	}
	if c.DenyIP, err = access.ParseIPList(denyIP); err != nil {
		return fmt.Errorf("--deny-ip: %w", err)
	}
	if c.TrustProxy && len(c.AllowIP) == 0 && len(c.DenyIP) == 0 && !c.hasAuth() {
		return errors.New("--trust-proxy has no effect without --allow-ip, --deny-ip or auth")
	}
	return nil
}

func (c Config) hasAuth() bool { return c.AuthUser != "" || c.AuthToken != "" }

// HasAuth reports whether any download login is configured.
func (c Config) HasAuth() bool { return c.hasAuth() }
