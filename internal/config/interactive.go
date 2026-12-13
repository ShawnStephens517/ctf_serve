package config

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

// Prompt interactively fills in Directory, IP and Port. It is only used with
// -I/--interactive. Reads from in, writes to out.
func Prompt(c *Config, in io.Reader, out io.Writer, home string) error {
	r := bufio.NewReader(in)
	ask := func(q string) (string, error) {
		fmt.Fprint(out, q)
		s, err := r.ReadString('\n')
		if err != nil && s == "" {
			return "", err
		}
		return strings.TrimSpace(s), nil
	}

	fmt.Fprintf(out, "Directory to serve:\n1) current (%s)\n2) %s\n3) /tmp\n4) custom\n", c.Directory, home)
	ch, err := ask("Choice [1-4]: ")
	if err != nil {
		return err
	}
	switch ch {
	case "2":
		c.Directory = home
	case "3":
		c.Directory = "/tmp"
	case "4":
		if c.Directory, err = ask("Directory: "); err != nil {
			return err
		}
	}

	ips := localIPv4s()
	fmt.Fprintln(out, "Bind address:")
	fmt.Fprintln(out, "1) 0.0.0.0 (all interfaces)")
	for i, ip := range ips {
		fmt.Fprintf(out, "%d) %s\n", i+2, ip)
	}
	ch, err = ask(fmt.Sprintf("Choice [1-%d]: ", len(ips)+1))
	if err != nil {
		return err
	}
	if n, e := strconv.Atoi(ch); e == nil && n >= 2 && n <= len(ips)+1 {
		c.IP = ips[n-2]
	} else if ch != "" && ch != "1" {
		return fmt.Errorf("invalid choice %q", ch)
	}

	ch, err = ask(fmt.Sprintf("Port [%d]: ", c.Port))
	if err != nil {
		return err
	}
	if ch != "" {
		p, e := strconv.Atoi(ch)
		if e != nil {
			return fmt.Errorf("invalid port %q", ch)
		}
		c.Port = p
	}
	return nil
}

func localIPv4s() []string {
	var out []string
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
			out = append(out, n.IP.String())
		}
	}
	return out
}
