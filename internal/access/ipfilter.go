package access

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// IPFilter is an allow/deny list of addresses and CIDR ranges. Deny wins. An
// empty allow list allows everything not denied.
type IPFilter struct {
	allow, deny []netip.Prefix
}

// ParseIPList parses entries like "10.0.0.0/8" or "192.0.2.7" (a bare address
// is a /32 or /128). Each element may itself be comma separated.
func ParseIPList(items []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, it := range items {
		for _, s := range strings.Split(it, ",") {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			if p, err := netip.ParsePrefix(s); err == nil {
				out = append(out, p.Masked())
				continue
			}
			a, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("bad IP or CIDR %q", s)
			}
			a = a.Unmap()
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out, nil
}

// NewIPFilter builds a filter from parsed lists.
func NewIPFilter(allow, deny []netip.Prefix) *IPFilter {
	return &IPFilter{allow: allow, deny: deny}
}

// Active reports whether the filter restricts anything.
func (f *IPFilter) Active() bool { return f != nil && (len(f.allow) > 0 || len(f.deny) > 0) }

// Permit reports whether addr may connect. IPv4-mapped IPv6 addresses are
// unmapped first so "::ffff:10.0.0.1" matches "10.0.0.0/8".
func (f *IPFilter) Permit(addr netip.Addr) bool {
	if f == nil {
		return true
	}
	addr = addr.Unmap()
	for _, p := range f.deny {
		if p.Contains(addr) {
			return false
		}
	}
	if len(f.allow) == 0 {
		return true
	}
	for _, p := range f.allow {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ClientAddr returns the peer address of r. When trustProxy is set, the
// right-most X-Forwarded-For entry (the one appended by the nearest proxy) is
// used if it parses; the left-most entries are client-controlled and are
// never used. ok is false if no address could be determined.
func ClientAddr(r *http.Request, trustProxy bool) (netip.Addr, bool) {
	if trustProxy {
		if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
			parts := strings.Split(xff[len(xff)-1], ",")
			if a, err := netip.ParseAddr(strings.TrimSpace(parts[len(parts)-1])); err == nil {
				return a.Unmap(), true
			}
		}
	}
	return remoteAddr(r.RemoteAddr)
}

func remoteAddr(s string) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(s)
	if err != nil {
		host = s
	}
	if i := strings.IndexByte(host, '%'); i >= 0 { // zone
		host = host[:i]
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}
