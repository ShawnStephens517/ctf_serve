// Package web holds the static assets compiled into the binary.
package web

import "embed"

// FS contains index.html and icons/.
//
//go:embed index.html icons
var FS embed.FS
