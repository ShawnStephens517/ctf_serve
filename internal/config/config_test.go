package config

import (
	"bytes"
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestParseDefaults(t *testing.T) {
	c, _, err := Parse(nil, env(nil), &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if c.Port != 8080 || c.IP != "0.0.0.0" || c.Directory != "." || c.Interactive || c.ServerHeader != "" {
		t.Errorf("%+v", c)
	}
}

func TestParseFlagsOverrideEnv(t *testing.T) {
	c, _, err := Parse([]string{"-d", "/x", "-b", "127.0.0.1", "-p", "9000", "-q", "--server-header", "nginx"},
		env(map[string]string{"CTF_SERVE_PORT": "1234", "CTF_SERVE_DIR": "/env"}), &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if c.Port != 9000 || c.Directory != "/x" || c.IP != "127.0.0.1" || !c.Quiet || c.ServerHeader != Presets["nginx"] {
		t.Errorf("%+v", c)
	}
	c, _, _ = Parse(nil, env(map[string]string{"CTF_SERVE_PORT": "1234"}), &bytes.Buffer{})
	if c.Port != 1234 {
		t.Error("env port ignored")
	}
}

func TestParseErrors(t *testing.T) {
	for _, args := range [][]string{{"--bogus"}, {"extra"}, {"--server-header", "a\r\nX: y"}} {
		if _, _, err := Parse(args, env(nil), &bytes.Buffer{}); err == nil {
			t.Errorf("expected error for %v", args)
		}
	}
	if _, _, err := Parse(nil, env(map[string]string{"CTF_SERVE_PORT": "abc"}), &bytes.Buffer{}); err == nil {
		t.Error("bad env port accepted")
	}
}

func TestPresets(t *testing.T) {
	for _, k := range []string{"nginx", "apache", "traefik", "iis", "NGINX"} {
		if v, err := ResolveServerHeader(k); err != nil || v == "" {
			t.Errorf("%s: %q %v", k, v, err)
		}
	}
	if v, _ := ResolveServerHeader("MyServer/1"); v != "MyServer/1" {
		t.Error("custom not passed through")
	}
}

func TestValidate(t *testing.T) {
	dir := t.TempDir()
	good := Config{Directory: dir, IP: "127.0.0.1", Port: 8080}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []Config{
		{Directory: dir, IP: "127.0.0.1", Port: 0},
		{Directory: dir, IP: "127.0.0.1", Port: 70000},
		{Directory: dir, IP: "nope", Port: 80},
		{Directory: dir + "/missing", IP: "127.0.0.1", Port: 80},
	} {
		if c.Validate() == nil {
			t.Errorf("accepted %+v", c)
		}
	}
}

func TestPrompt(t *testing.T) {
	c := Config{Directory: ".", IP: "0.0.0.0", Port: 8080}
	var out bytes.Buffer
	if err := Prompt(&c, strings.NewReader("3\n1\n9090\n"), &out, "/home/x"); err != nil {
		t.Fatal(err)
	}
	if c.Directory != "/tmp" || c.IP != "0.0.0.0" || c.Port != 9090 {
		t.Errorf("%+v", c)
	}
	if Prompt(&c, strings.NewReader(""), &out, "/h") == nil {
		t.Error("EOF should error")
	}
}
