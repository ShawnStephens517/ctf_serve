package access

import (
	"net"
	"sync"
)

// Guard wraps a raw TCP listener. It drops connections from addresses the
// IPFilter refuses (before any bytes are read, so a denied scanner sees an
// immediate close) and caps simultaneous connections. Wrap the raw listener
// before any TLS layer so denied peers never reach a handshake.
type Guard struct {
	Filter   *IPFilter
	MaxConns int // 0 = unlimited
	// OnDrop, if non-nil, is called with the peer address of each dropped
	// connection.
	OnDrop func(string)
}

// Wrap implements server.ListenerWrapper.
func (g Guard) Wrap(ln net.Listener) (net.Listener, error) {
	gl := &guardListener{Listener: ln, g: g}
	if g.MaxConns > 0 {
		gl.sem = make(chan struct{}, g.MaxConns)
	}
	return gl, nil
}

type guardListener struct {
	net.Listener
	g   Guard
	sem chan struct{}
}

func (l *guardListener) Accept() (net.Conn, error) {
	for {
		if l.sem != nil {
			l.sem <- struct{}{}
		}
		c, err := l.Listener.Accept()
		if err != nil {
			l.release()
			return nil, err
		}
		if l.g.Filter.Active() {
			if a, ok := remoteAddr(c.RemoteAddr().String()); !ok || !l.g.Filter.Permit(a) {
				_ = c.Close()
				l.release()
				if l.g.OnDrop != nil {
					l.g.OnDrop(c.RemoteAddr().String())
				}
				continue
			}
		}
		return &guardConn{Conn: c, release: l.release}, nil
	}
}

func (l *guardListener) release() {
	if l.sem != nil {
		<-l.sem
	}
}

type guardConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *guardConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}
