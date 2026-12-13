//go:build !loot

package main

import (
	"bytes"
	"strings"
	"testing"
)

// The default build must not know about uploads at all.
func TestUploadFlagAbsentInDefaultBuild(t *testing.T) {
	var out, errb bytes.Buffer
	rc := run([]string{"-d", t.TempDir(), "--upload"}, strings.NewReader(""), &out, &errb)
	if rc != 2 || !strings.Contains(errb.String(), "unknown flag") {
		t.Errorf("rc=%d err=%q", rc, errb.String())
	}
}
