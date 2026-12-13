//go:build loot

package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func runArgs(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var out, errb bytes.Buffer
	rc := run(args, strings.NewReader(""), &out, &errb)
	return rc, errb.String()
}

func TestUploadFlagValidation(t *testing.T) {
	d := t.TempDir()
	up := t.TempDir()
	cases := map[string][]string{
		"requires --upload":   {"-d", d, "--token", "abcdefgh12"},
		"must differ":         {"-d", d, "--upload", "--upload-dir", up, "-p", "9001", "--upload-port", "9001", "--token", "abcdefgh12"},
		"cannot be combined":  {"-d", d, "--upload", "--upload-dir", up, "--no-auth", "--token", "abcdefgh12"},
		"at least 8":          {"-d", d, "--upload", "--upload-dir", up, "--token", "short"},
		"never be shown":      {"-d", d, "--upload", "--upload-dir", up, "-q"},
		"must not contain":    {"-d", d, "--upload", "--upload-dir", d, "--token", "abcdefgh12"},
		"--max-size":          {"-d", d, "--upload", "--upload-dir", up, "--max-size", "lots", "--token", "abcdefgh12"},
		"--drop-links must":   {"-d", d, "--upload", "--upload-dir", up, "--token", "abcdefgh12", "--drop-links", "99"},
		"need --drop-links":   {"-d", d, "--upload", "--upload-dir", up, "--token", "abcdefgh12", "--drop-ttl", "5m"},
		"pointless":           {"-d", d, "--upload", "--upload-dir", up, "--no-auth", "--drop-links", "1"},
		"--drop-ttl must":     {"-d", d, "--upload", "--upload-dir", up, "--token", "abcdefgh12", "--drop-links", "1", "--drop-ttl", "999h"},
		"--manifest requires": {"-d", d, "--manifest", "m"},
		"requires --log-file": {"-d", d, "--log-max-size", "1MB"},
		"--log-max-size":      {"-d", d, "--log-file", filepath.Join(up, "x"), "--log-max-size", "huge"},
		"must be outside":     {"-d", d, "--log-file", filepath.Join(d, "req.log")},
	}
	for want, args := range cases {
		rc, msg := runArgs(t, args...)
		if rc != 2 || !strings.Contains(msg, want) {
			t.Errorf("%v: rc=%d msg=%q want %q", args, rc, msg, want)
		}
	}
}
