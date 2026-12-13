//go:build !loot

package main

import (
	"context"
	"io"

	"github.com/shawnstephens517/ctf_serve/internal/config"
	"github.com/shawnstephens517/ctf_serve/internal/server"
)

// startLoot is a no-op in the default build: no upload code is compiled in.
func startLoot(context.Context, context.CancelFunc, *config.Config, server.Options, io.Writer, server.ListenerWrapper, server.ListenerWrapper) (<-chan error, error) {
	return nil, nil
}
