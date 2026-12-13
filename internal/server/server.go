// Package server wires the file handler, middleware and graceful lifecycle.
//
// It is intentionally small and composable: later features (upload listener,
// TLS) plug in through Server.Handle and ListenerWrapper without changes here.
package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/shawnstephens517/ctf_serve/internal/listing"
)

// Options configure a Server.
type Options struct {
	Dir          string    // directory to serve (opened as an os.Root)
	ServerHeader string    // value for the Server header; empty = none
	AccessLog    io.Writer // nil disables request logging

	Theme        string   // listing theme; empty = dark
	ShowHidden   bool     // list and serve dotfiles
	NoListing    bool     // directories answer 404; known file paths still work
	Allow, Deny  []string // glob filters, see policy
	HashCache    bool     // cache digests in memory
	HashMaxBytes int64    // largest file ?hash= will read; 0 = unlimited
}

// Server is the HTTP application: a mux plus the middleware chain.
type Server struct {
	mux  *http.ServeMux
	root *os.Root
	opts Options
}

// New opens the served directory and builds the handler tree.
// Close must be called to release the directory handle.
func New(opts Options) (*Server, error) {
	root, err := os.OpenRoot(opts.Dir)
	if err != nil {
		return nil, fmt.Errorf("open root: %w", err)
	}
	s := &Server{mux: http.NewServeMux(), root: root, opts: opts}
	theme := opts.Theme
	if theme == "" {
		theme = listing.ThemeDark
	}
	s.mux.Handle("GET "+listing.AssetBase, http.StripPrefix(listing.AssetBase, assetHandler()))
	s.mux.Handle("/", &fileHandler{
		root:      root,
		pol:       policy{showHidden: opts.ShowHidden, allow: opts.Allow, deny: opts.Deny},
		theme:     theme,
		sig:       opts.ServerHeader,
		noListing: opts.NoListing,
		hasher:    newHasher(opts.HashMaxBytes, opts.HashCache),
	})
	return s, nil
}

// Close releases the served directory.
func (s *Server) Close() error { return s.root.Close() }

// Handle registers an extra route (used by optional features such as uploads).
// It must be called before Handler is used to serve traffic.
func (s *Server) Handle(pattern string, h http.Handler) { s.mux.Handle(pattern, h) }

// Handler returns the complete handler with middleware applied.
func (s *Server) Handler() http.Handler {
	var h http.Handler = s.mux
	h = headers(s.opts.ServerHeader, h)
	if s.opts.AccessLog != nil {
		h = accessLog(log.New(s.opts.AccessLog, "", 0), h)
	}
	return h
}

// ListenerWrapper lets a caller layer something (e.g. TLS) over a TCP
// listener. A nil wrapper means plain HTTP.
type ListenerWrapper interface {
	Wrap(net.Listener) (net.Listener, error)
}

// Serve listens on addr and serves h until ctx is cancelled, then shuts down
// gracefully. onListen, if non-nil, is called with the bound address.
func Serve(ctx context.Context, addr string, h http.Handler, w ListenerWrapper, onListen func(net.Addr)) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	if w != nil {
		if ln, err = w.Wrap(ln); err != nil {
			return err
		}
	}
	if onListen != nil {
		onListen(ln.Addr())
	}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       0, // uploads/large bodies are bounded elsewhere
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		_ = srv.Close()
	}
	if err := <-errc; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
