//go:build loot

package main

import (
	"context"
	"fmt"
	"io"
	"net"

	"github.com/spf13/pflag"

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

// startLoot validates the upload flags and, when --upload is set, starts the
// upload listener. The returned channel yields its final error.
func startLoot(ctx context.Context, cancel context.CancelFunc, cfg *config.Config, so server.Options, out io.Writer) (<-chan error, error) {
	lc, err := lootFlags.Resolve(cfg.Directory, cfg.Port, cfg.Quiet)
	if err != nil || lc == nil {
		return nil, err
	}
	h, err := loot.New(loot.Options{Config: *lc, ServerHeader: so.ServerHeader, AccessLog: so.AccessLog})
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(cfg.IP, fmt.Sprint(lc.Port))
	done := make(chan error, 1)
	onListen := func(a net.Addr) {
		if cfg.Quiet {
			return
		}
		fmt.Fprintf(out, "Upload (loot) listener on http://%s -> %s (max %d bytes)\n", a, lc.Dir, lc.MaxSize)
		switch {
		case lc.NoAuth:
			fmt.Fprintln(out, "WARNING: upload authentication is DISABLED (--no-auth)")
		case lc.Generated:
			fmt.Fprintf(out, "Upload token: %s\n  curl -T file -H 'Authorization: Bearer %s' http://%s/\n", lc.Token, lc.Token, a)
		}
	}
	go func() {
		defer h.Close()
		err := server.Serve(ctx, addr, h, nil, onListen)
		if err != nil {
			cancel()
		}
		done <- err
	}()
	return done, nil
}
