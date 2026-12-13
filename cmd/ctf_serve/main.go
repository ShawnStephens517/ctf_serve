// Command ctf_serve is a single-binary static file server.
package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"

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
	}
	if !cfg.Quiet {
		opts.AccessLog = out
		if !cfg.NoBanner {
			banner(out)
		}
	}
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

	var wrap server.ListenerWrapper // nil = plain HTTP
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

	lootDone, err := startLoot(ctx, cancel, cfg, opts, out, wrap)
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
		ls = append(ls, listener{cfg.Addr(), nil, "http"})
	}
	if cfg.TLS {
		ls = append(ls, listener{cfg.TLSAddr(), wrap, "https"})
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
