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

	"github.com/shawnstephens517/ctf_serve/internal/access"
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

	ZipDeflate  bool  // compress ?zip archives (default: store)
	ZipMaxMB    int64 // largest summed file size of one ?zip in MiB; 0 = unlimited
	ZipMaxFiles int   // most entries in one ?zip; 0 = unlimited

	// Wrap, if set, wraps the complete handler (outermost, so it sees
	// requests the access gate refuses). Used by the loot build's request log.
	Wrap func(http.Handler) http.Handler

	// Access configures login, IP filter, lockout and proxy trust. Links is
	// created if nil.
	Access access.GateConfig
}

// Server is the HTTP application: a mux plus the middleware chain.
type Server struct {
	mux  *http.ServeMux
	root *os.Root
	opts Options
	gate *access.Gate

	fileHandler *fileHandler
}

// New opens the served directory and builds the handler tree.
// Close must be called to release the directory handle.
func New(opts Options) (*Server, error) {
	root, err := os.OpenRoot(opts.Dir)
	if err != nil {
		return nil, fmt.Errorf("open root: %w", err)
	}
	if opts.Access.Links == nil {
		if opts.Access.Links, err = access.NewLinks(); err != nil {
			_ = root.Close()
			return nil, err
		}
	}
	s := &Server{mux: http.NewServeMux(), root: root, opts: opts, gate: access.NewGate(opts.Access)}
	theme := opts.Theme
	if theme == "" {
		theme = listing.ThemeDark
	}
	s.mux.Handle("GET "+listing.AssetBase, http.StripPrefix(listing.AssetBase, assetHandler()))
	s.fileHandler = &fileHandler{
		root:      root,
		pol:       policy{showHidden: opts.ShowHidden, allow: opts.Allow, deny: opts.Deny},
		theme:     theme,
		sig:       opts.ServerHeader,
		noListing: opts.NoListing,
		hasher:    newHasher(opts.HashMaxBytes, opts.HashCache),
		zip:       newZipper(opts.ZipDeflate, opts.ZipMaxMB, opts.ZipMaxFiles),
	}
	s.mux.Handle("/", s.fileHandler)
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
	h = s.gate.Middleware(h)
	h = headers(s.opts.ServerHeader, h)
	if s.opts.AccessLog != nil {
		h = accessLog(log.New(s.opts.AccessLog, "", 0), h)
	}
	if s.opts.Wrap != nil {
		h = s.opts.Wrap(h)
	}
	return h
}

// Links returns the signed-link signer. The upload build uses it to mint and
// redeem drop-box links (access.ScopeUpload) with the same key and use
// counters as download links.
func (s *Server) Links() *access.Links { return s.opts.Access.Links }

// Share mints a signed download link for one file. The file must exist, be a
// regular (non-directory) path and be permitted by the hide/allow/deny
// policy. maxUses 0 means unlimited. The returned path is the URL path
// (without the query) and token goes in the "sig" query parameter.
func (s *Server) Share(file string, ttl time.Duration, maxUses int) (urlPath, token string, err error) {
	rel, wantDir := resolve(file)
	if wantDir || rel == "." || !s.fileHandler.pol.permitted(rel, false) {
		return "", "", fmt.Errorf("share %q: not a servable file", file)
	}
	st, err := s.root.Stat(rel)
	if err != nil || st.IsDir() {
		return "", "", fmt.Errorf("share %q: not a servable file", file)
	}
	urlPath = "/" + rel
	tok, c, err := s.opts.Access.Links.Mint(access.ScopeDownload, urlPath, ttl, maxUses)
	if err != nil {
		return "", "", err
	}
	if maxUses > 0 {
		s.gate.Track(c)
	}
	return urlPath, tok, nil
}

// ExitWhenSpent calls fn (once) after every limited link made by Share is
// used up and the downloads that used them have finished.
func (s *Server) ExitWhenSpent(fn func()) { s.gate.OnSpent(fn) }

// ListenerWrapper lets a caller layer something (e.g. TLS) over a TCP
// listener. A nil wrapper means plain HTTP.
type ListenerWrapper interface {
	Wrap(net.Listener) (net.Listener, error)
}

type chained struct{ first, then ListenerWrapper }

func (c chained) Wrap(ln net.Listener) (net.Listener, error) {
	ln, err := c.first.Wrap(ln)
	if err != nil {
		return nil, err
	}
	return c.then.Wrap(ln)
}

// Chain applies first to the raw listener, then second to the result. Either
// may be nil. Put connection-level guards first and TLS second so refused
// peers never reach a handshake.
func Chain(first, second ListenerWrapper) ListenerWrapper {
	switch {
	case first == nil:
		return second
	case second == nil:
		return first
	}
	return chained{first, second}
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
