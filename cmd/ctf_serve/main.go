// Command ctf_serve is a single-binary static file server.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/shawnstephens517/ctf_serve/internal/access"
	"github.com/shawnstephens517/ctf_serve/internal/config"
	"github.com/shawnstephens517/ctf_serve/internal/server"
	"github.com/shawnstephens517/ctf_serve/internal/tlsconf"
)

var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, in io.Reader, out, errOut io.Writer) int {
	cfg, showVersion, err := config.Parse(args, config.Getenv, errOut)
	if err != nil {
		if err.Error() != "pflag: help requested" {
			fmt.Fprintln(errOut, "error:", err)
			return 2
		}
		return 0
	}
	if showVersion {
		fmt.Fprintln(out, "ctf_serve", version)
		return 0
	}
	if cfg.Interactive {
		home, _ := os.UserHomeDir()
		if err := config.Prompt(cfg, in, out, home); err != nil {
			fmt.Fprintln(errOut, "error:", err)
			return 2
		}
	}
	if err := cfg.Validate(); err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 2
	}

	opts := server.Options{
		Dir: cfg.Directory, ServerHeader: cfg.ServerHeader,
		Theme: cfg.Theme, ShowHidden: cfg.ShowHidden, NoListing: cfg.NoListing,
		Allow: cfg.Allow, Deny: cfg.Deny,
		HashCache: cfg.HashCache, HashMaxBytes: cfg.HashMaxMB << 20,
		ZipDeflate: cfg.ZipDeflate, ZipMaxMB: cfg.ZipMaxMB, ZipMaxFiles: cfg.ZipMaxFiles,
	}
	filter := access.NewIPFilter(cfg.AllowIP, cfg.DenyIP)
	opts.Access = access.GateConfig{Filter: filter, Limiter: access.NewFailLimiter(5, 10*time.Second), TrustProxy: cfg.TrustProxy}
	if cfg.HasAuth() {
		if opts.Access.Creds, err = access.NewCredentials(cfg.AuthUser, cfg.AuthPass, cfg.AuthToken); err != nil {
			fmt.Fprintln(errOut, "error:", err)
			return 1
		}
	}
	// Connection-level guard: IP filter (unless the peer is a trusted proxy,
	// in which case the gate checks the forwarded address) and connection cap.
	guard := access.Guard{MaxConns: cfg.MaxConns}
	if !cfg.TrustProxy {
		guard.Filter = filter
	}
	if !cfg.Quiet {
		opts.AccessLog = out
		if !cfg.NoBanner {
			banner(out)
		}
	}
	closeLoot, err := setupLoot(cfg, &opts)
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 2
	}
	defer closeLoot()
	srv, err := server.New(opts)
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 1
	}
	defer srv.Close()

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithCancel(sigCtx)
	defer cancel()
	if cfg.Timeout > 0 {
		var tcancel context.CancelFunc
		ctx, tcancel = context.WithTimeout(ctx, cfg.Timeout)
		defer tcancel()
	}

	var wrap server.ListenerWrapper // TLS layer; nil = plain HTTP
	var prov tlsconf.Provider
	if cfg.TLS {
		prov, err = tlsconf.New(tlsconf.Options{
			CertFile: cfg.CertFile, KeyFile: cfg.KeyFile, Strict: cfg.TLSStrict,
			Hosts: []string{cfg.IP},
		})
		if err != nil {
			fmt.Fprintln(errOut, "error:", err)
			return 2
		}
		wrap = prov
		if !cfg.Quiet {
			scheme := "self-signed ECDSA P-384 (generated)"
			if !prov.Generated() {
				scheme = "user-supplied"
			}
			fmt.Fprintf(out, "TLS: %s\nCertificate: %s\nSHA-256 fingerprint: %s\n", prov.Describe(), scheme, tlsconf.FormatFingerprint(prov.Fingerprint()))
			if cfg.TLSStrict {
				fmt.Fprintln(out, "Strict mode: clients must offer SecP384r1MLKEM1024 (many browsers do not yet).")
			}
		}
	}

	guarded := server.Chain(guard, wrap)
	if err := announceAccess(out, cfg, srv, cancel); err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 2
	}

	lootDone, err := startLoot(ctx, cancel, cfg, srv, opts, out, wrap, guard)
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 2
	}

	onListen := func(scheme string) func(net.Addr) {
		return func(a net.Addr) {
			if !cfg.Quiet {
				fmt.Fprintf(out, "Serving %s on %s://%s (Ctrl+C to stop)\n", cfg.Directory, scheme, a)
			}
		}
	}
	type listener struct {
		addr   string
		wrap   server.ListenerWrapper
		scheme string
	}
	var ls []listener
	if !cfg.TLS || !cfg.NoHTTP {
		ls = append(ls, listener{cfg.Addr(), server.Chain(guard, nil), "http"})
	}
	if cfg.TLS {
		ls = append(ls, listener{cfg.TLSAddr(), guarded, "https"})
	}
	errs := make(chan error, len(ls))
	for _, l := range ls {
		go func() {
			err := server.Serve(ctx, l.addr, srv.Handler(), l.wrap, onListen(l.scheme))
			if err != nil {
				cancel() // one listener failing stops the rest
			}
			errs <- err
		}()
	}
	var serveErr error
	for range ls {
		if err := <-errs; err != nil && serveErr == nil {
			serveErr = err
		}
	}
	cancel() // stop the loot listener (if any) as well
	var lootErr error
	if lootDone != nil {
		lootErr = <-lootDone
	}
	for _, err := range []error{serveErr, lootErr} {
		if err != nil {
			fmt.Fprintln(errOut, "error:", err)
			return 1
		}
	}
	if !cfg.Quiet {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			fmt.Fprintf(out, "Timeout (%s) reached.\n", cfg.Timeout)
		}
		fmt.Fprintln(out, "Shut down cleanly.")
	}
	return 0
}

func banner(w io.Writer) {
	fmt.Fprint(w, "\n___  ____  ____      ____  ____  ____  _  _  ____ \n"+
		"/ __)(_  _)(  __)    / ___)(  __)(  _ \\/ )( \\(  __)\n"+
		"( (__   )(   ) _)____ \\___ \\ ) _)  )   /\\ \\/ / ) _) \n"+
		"\\___) (__) (__)(____)(____/(____)(__\\_) \\__/ (____)\n\n")
}

// linkBase returns scheme://host:port for printed download URLs.
func linkBase(cfg *config.Config) string {
	if cfg.TLS {
		return linkBaseAt(cfg, "https", cfg.TLSPort)
	}
	return linkBaseAt(cfg, "http", cfg.Port)
}

// linkBaseAt returns scheme://host:port for a listener on port. A --link-host
// without a port is used with port; one with a port is used as given for the
// download listener, and only its host part for any other port.
func linkBaseAt(cfg *config.Config, scheme string, port int) string {
	host := cfg.LinkHost
	if host != "" {
		if h, p, err := net.SplitHostPort(host); err == nil {
			if p == strconv.Itoa(port) || port == cfg.Port || port == cfg.TLSPort {
				return scheme + "://" + host
			}
			host = h
		}
		if a, err := netip.ParseAddr(host); err == nil && a.Is6() {
			host = "[" + host + "]"
		}
		return scheme + "://" + host + ":" + strconv.Itoa(port)
	}
	host = cfg.IP
	if a, err := netip.ParseAddr(cfg.IP); err == nil && a.IsUnspecified() {
		host = firstLocalIP()
	}
	if a, err := netip.ParseAddr(host); err == nil && a.Is6() {
		host = "[" + host + "]"
	}
	return scheme + "://" + net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port))
}

func firstLocalIP() string {
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsGlobalUnicast() {
			return n.IP.String()
		}
	}
	return "127.0.0.1"
}

// announceAccess mints the --share links and prints the access summary.
func announceAccess(out io.Writer, cfg *config.Config, srv *server.Server, cancel context.CancelFunc) error {
	base := linkBase(cfg)
	say := func(f string, a ...any) {
		if !cfg.Quiet {
			fmt.Fprintf(out, f, a...)
		}
	}
	if cfg.HasAuth() && !cfg.TLS {
		say("WARNING: login is enabled without --tls; credentials and cookies cross the network in clear text.\n")
	}
	if cfg.AutoToken {
		say("Access token: %s\n  %s/?token=%s\n  curl -H 'Authorization: Bearer %s' %s/FILE\n", cfg.AuthToken, base, cfg.AuthToken, cfg.AuthToken, base)
	}
	if cfg.AuthUser != "" {
		say("Login: user %q (HTTP Basic)\n", cfg.AuthUser)
	}
	if len(cfg.Shares) == 0 {
		return nil
	}
	if !cfg.HasAuth() {
		say("WARNING: no --auth/--auth-token, so every file is readable without a link. Links only expire when a login is required.\n")
	}
	uses := cfg.MaxUses()
	for _, f := range cfg.Shares {
		p, tok, err := srv.Share(f, cfg.ShareTTL, uses)
		if err != nil {
			return err
		}
		u := url.URL{Path: p, RawQuery: access.SigParam + "=" + tok}
		limit := "until expiry"
		if uses > 0 {
			limit = fmt.Sprintf("%d download(s)", uses)
		}
		say("Share %s (valid %s, %s):\n  %s%s\n", f, cfg.ShareTTL, limit, base, u.String())
	}
	if cfg.ExitAfterOnce {
		srv.ExitWhenSpent(func() {
			say("All share links used; shutting down.\n")
			cancel()
		})
	}
	return nil
}
