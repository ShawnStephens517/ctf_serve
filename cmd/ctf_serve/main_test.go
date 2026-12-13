package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunErrors(t *testing.T) {
	var out, errb bytes.Buffer
	if rc := run([]string{"-d", "/definitely/not/here"}, strings.NewReader(""), &out, &errb); rc != 2 {
		t.Errorf("rc=%d", rc)
	}
	if rc := run([]string{"--version"}, strings.NewReader(""), &out, &errb); rc != 0 || !strings.Contains(out.String(), "ctf_serve") {
		t.Errorf("version rc=%d out=%q", rc, out.String())
	}
	if rc := run([]string{"-h"}, strings.NewReader(""), &out, &errb); rc != 0 {
		t.Errorf("help rc=%d", rc)
	}
}
