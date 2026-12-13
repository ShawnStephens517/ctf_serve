package config

import (
	"io"
	"strings"
	"testing"
)

func parse(t *testing.T, env map[string]string, args ...string) (*Config, error) {
	t.Helper()
	c, _, err := Parse(args, func(k string) string { return env[k] }, io.Discard)
	if err != nil {
		return nil, err
	}
	return c, c.Validate()
}

func TestAccessFlagsValid(t *testing.T) {
	c, err := parse(t, nil, "--auth", "bob:hunter22", "--allow-ip", "10.0.0.0/8,192.0.2.1", "--deny-ip", "10.1.0.0/16",
		"--share", "a.txt", "--ttl", "10m", "--once", "--exit-after-once", "--timeout", "30m", "--link-host", "files.example:8080")
	if err != nil {
		t.Fatal(err)
	}
	if c.AuthUser != "bob" || len(c.AllowIP) != 2 || len(c.DenyIP) != 1 || c.MaxUses() != 1 || c.MaxConns != DefaultMaxConns {
		t.Fatalf("%+v", c)
	}
}

func TestAccessEnvHidesSecretsFromPS(t *testing.T) {
	c, err := parse(t, map[string]string{"CTF_SERVE_AUTH": "bob:hunter22", "CTF_SERVE_AUTH_TOKEN": "0123456789abcdef"})
	if err != nil || c.AuthUser != "bob" || c.AuthToken != "0123456789abcdef" {
		t.Fatalf("%+v %v", c, err)
	}
	// A flag beats the environment.
	c, err = parse(t, map[string]string{"CTF_SERVE_AUTH": "bob:hunter22"}, "--auth", "amy:otherpass1")
	if err != nil || c.AuthUser != "amy" {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestAutoToken(t *testing.T) {
	c, err := parse(t, nil, "--auto-token")
	if err != nil || len(c.AuthToken) != 32 || !c.AutoToken {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestAccessFlagErrors(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--auth", "bob"}, "user:password"},
		{[]string{"--auth", "bob:short"}, "8 characters"},
		{[]string{"--auth-token", "short"}, "16 characters"},
		{[]string{"--auto-token", "--auth-token", "0123456789abcdef"}, "cannot be combined"},
		{[]string{"--auto-token", "-q"}, "never show"},
		{[]string{"--allow-ip", "nonsense"}, "--allow-ip"},
		{[]string{"--deny-ip", "1.2.3.4/99"}, "--deny-ip"},
		{[]string{"--trust-proxy"}, "no effect"},
		{[]string{"--once"}, "need --share"},
		{[]string{"--ttl", "1h"}, "need --share"},
		{[]string{"--exit-after-once"}, "need --share"},
		{[]string{"--share", "a", "--exit-after-once"}, "never run out"},
		{[]string{"--share", "a", "--ttl", "0s"}, "--ttl"},
		{[]string{"--share", "a", "--ttl", "200h"}, "--ttl"},
		{[]string{"--share", "a", "--once", "--max-downloads", "3"}, "conflict"},
		{[]string{"--share", "a", "-q"}, "never show"},
		{[]string{"--share", "a", "--link-host", "http://evil"}, "--link-host"},
		{[]string{"--share", "a", "--link-host", "a b"}, "--link-host"},
		{[]string{"--max-conns", "-1"}, "--max-conns"},
		{[]string{"--timeout", "-5s"}, "--timeout"},
	} {
		_, err := parse(t, nil, tc.args...)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: err=%v, want %q", tc.args, err, tc.want)
		}
	}
}
