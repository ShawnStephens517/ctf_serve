//go:build loot

package web

import "embed"

// UploadAssets holds the upload page script and stylesheet. They are embedded
// only in loot builds, so the default binary contains no upload page code.
//
//go:embed assets/upload.js assets/upload.css
var UploadAssets embed.FS
