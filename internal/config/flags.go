package config

import (
	"fmt"
	"io"
	"os"
	"strconv"

	"github.com/spf13/pflag"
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
	var header string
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
	if fs.NArg() > 0 {
		return nil, false, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return &c, false, nil
}

// Getenv is os.Getenv, exposed for callers.
var Getenv = os.Getenv
