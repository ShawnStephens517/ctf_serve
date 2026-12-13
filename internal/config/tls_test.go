package config

import (
	"bytes"
	"testing"
)

func TestTLSDefaultsOff(t *testing.T) {
	c, _, err := Parse(nil, env(nil), &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if c.TLS || c.TLSPort != 8443 {
		t.Errorf("%+v", c)
	}
}

func TestTLSValidate(t *testing.T) {
	cases := []struct {
		name string
		args []string
		ok   bool
	}{
		{"plain", nil, true},
		{"tls", []string{"--tls"}, true},
		{"tls strict no-http", []string{"--tls", "--tls-strict", "--no-http"}, true},
		{"strict without tls", []string{"--tls-strict"}, false},
		{"no-http without tls", []string{"--no-http"}, false},
		{"cert without tls", []string{"--cert", "a", "--key", "b"}, false},
		{"cert without key", []string{"--tls", "--cert", "a"}, false},
		{"bad tls port", []string{"--tls", "--tls-port", "0"}, false},
		{"same port", []string{"--tls", "--tls-port", "8080"}, false},
		{"same port ok when http off", []string{"--tls", "--no-http", "-p", "8443"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, _, err := Parse(append([]string{"-d", t.TempDir()}, tc.args...), env(nil), &bytes.Buffer{})
			if err != nil {
				t.Fatal(err)
			}
			if err := c.Validate(); (err == nil) != tc.ok {
				t.Errorf("Validate() = %v, want ok=%v", err, tc.ok)
			}
		})
	}
}
