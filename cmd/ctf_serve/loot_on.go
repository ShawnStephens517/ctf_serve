//go:build loot

package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"

	"github.com/spf13/pflag"

	"github.com/shawnstephens517/ctf_serve/internal/access"
	"github.com/shawnstephens517/ctf_serve/internal/config"
	"github.com/shawnstephens517/ctf_serve/internal/loot"
	"github.com/shawnstephens517/ctf_serve/internal/server"
)

var lootFlags *loot.Flags

func init() {
	config.ExtraFlags = func(fs *pflag.FlagSet, getenv func(string) string) {
		lootFlags = loot.BindFlags(fs, getenv)
	}
}

var lootCfg *loot.Config

// setupLoot validates the loot flags and, when --log-file is set, installs the
// request logger around the download handler. The returned func releases it.
func setupLoot(cfg *config.Config, so *server.Options) (func(), error) {
	var err error
	if lootCfg, err = lootFlags.Resolve(cfg.Directory, cfg.Port, cfg.Quiet); err != nil {
		return nil, err
	}
	path, max, err := lootFlags.LogConfig()
	if err != nil || path == "" {
		return func() {}, err
	}
	notIn := []string{cfg.Directory}
	if lootCfg != nil {
		notIn = append(notIn, lootCfg.Dir)
	}
	lg, err := loot.OpenRequestLog(path, max, notIn...)
	if err != nil {
		return nil, err
	}
	lootLog = lg
	so.Wrap = func(h http.Handler) http.Handler { return lg.Middleware("serve", h) }
	return func() { _ = lg.Close() }, nil
}

var lootLog *loot.RequestLog

// startLoot starts the upload listener when --upload is set. The returned
// channel yields its final error.
func startLoot(ctx context.Context, cancel context.CancelFunc, cfg *config.Config, srv *server.Server, so server.Options, out io.Writer, wrap, guard server.ListenerWrapper) (<-chan error, error) {
	lc := lootCfg
	if lc == nil {
		return nil, nil
	}
	h, err := loot.New(loot.Options{
		Config: *lc, ServerHeader: so.ServerHeader, Theme: cfg.Theme, AccessLog: so.AccessLog,
		Links: srv.Links(), ManifestPath: lc.Manifest, ServeDir: cfg.Directory,
	})
	if err != nil {
		return nil, err
	}
	var handler http.Handler = h
	if lootLog != nil {
		handler = lootLog.Middleware("upload", h)
	}
	addr := net.JoinHostPort(cfg.IP, fmt.Sprint(lc.Port))
	done := make(chan error, 1)
	onListen := func(a net.Addr) {
		if cfg.Quiet {
			return
		}
		scheme := "http"
		if wrap != nil {
			scheme = "https"
		}
		fmt.Fprintf(out, "Upload (loot) listener on %s://%s -> %s (max %d bytes)\n", scheme, a, lc.Dir, lc.MaxSize)
		if lc.Manifest != "" {
			fmt.Fprintf(out, "Manifest: %s (sha256sum format)\n", lc.Manifest)
		}
		insecure := ""
		if wrap != nil {
			insecure = "-k " // self-signed certs; pin the fingerprint printed above where possible
		}
		switch {
		case lc.NoAuth:
			fmt.Fprintln(out, "WARNING: upload authentication is DISABLED (--no-auth)")
		case lc.Generated:
			fmt.Fprintf(out, "Upload token: %s\n  curl %s-T file -H 'Authorization: Bearer %s' %s://%s/\n", lc.Token, insecure, lc.Token, scheme, a)
		}
		base := linkBaseAt(cfg, scheme, lc.Port)
		for range lc.DropLinks {
			p, tok, err := h.MintDrop(lc.DropTTL, lc.DropUses)
			if err != nil {
				fmt.Fprintln(out, "drop link:", err)
				continue
			}
			u := url.URL{Path: p, RawQuery: access.SigParam + "=" + tok}
			limit := "until expiry"
			if lc.DropUses > 0 {
				limit = fmt.Sprintf("%d upload(s)", lc.DropUses)
			}
			fmt.Fprintf(out, "Drop box (valid %s, %s):\n  %s%s\n", lc.DropTTL, limit, base, u.String())
		}
	}
	go func() {
		defer h.Close()
		err := server.Serve(ctx, addr, handler, server.Chain(guard, wrap), onListen)
		if err != nil {
			cancel()
		}
		done <- err
	}()
	return done, nil
}
