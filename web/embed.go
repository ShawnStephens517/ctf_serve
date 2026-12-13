// Package web holds the static assets compiled into the binary.
package web

import "embed"

// Assets holds the compiled frontend (app.js, app.css). It is built from
// frontend/ and committed, so the Go build needs no Node toolchain.
//
//go:embed assets/app.js assets/app.css
var Assets embed.FS

// Templates holds the HTML page templates and the SVG icon sprite.
//
//go:embed templates
var Templates embed.FS
