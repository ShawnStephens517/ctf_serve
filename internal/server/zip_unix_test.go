//go:build !windows

package server

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestZipSkipsFifoAndDirSymlink(t *testing.T) {
	ts, root, _ := newTestServer(t, Options{})
	if err := syscall.Mkfifo(filepath.Join(root, "sub", "pipe"), 0o644); err != nil {
		t.Skip("mkfifo unavailable")
	}
	must(t, os.Symlink("sub", filepath.Join(root, "sub_alias")))
	must(t, os.Symlink("..", filepath.Join(root, "sub", "loop")))
	resp, body := do(t, ts, "/?zip", nil)
	files := zipBody(t, resp, body)
	for name := range files {
		if strings.Contains(name, "pipe") || strings.Contains(name, "alias") || strings.Contains(name, "loop") {
			t.Errorf("unexpected entry %s", name)
		}
	}
}
