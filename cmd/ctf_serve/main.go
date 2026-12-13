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

	opts := server.Options{Dir: cfg.Directory, ServerHeader: cfg.ServerHeader}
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

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	onListen := func(a net.Addr) {
		if !cfg.Quiet {
			fmt.Fprintf(out, "Serving %s on http://%s (Ctrl+C to stop)\n", cfg.Directory, a)
		}
	}
	if err := server.Serve(ctx, cfg.Addr(), srv.Handler(), nil, onListen); err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 1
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
