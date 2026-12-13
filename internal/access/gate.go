package access

import (
	"net/http"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// SigParam is the query parameter that carries a signed link token.
const SigParam = "sig"

// GateConfig configures the HTTP access gate. Every field is optional.
type GateConfig struct {
	Creds      *Credentials
	Filter     *IPFilter
	Limiter    *FailLimiter
	Links      *Links
	TrustProxy bool
}

// Gate is HTTP middleware that enforces, in order: IP filter, failed-login
// lockout, signed download links, then credentials.
//
// A valid signed link grants exactly one thing: GET/HEAD of the exact path it
// was minted for, with all other query parameters ignored. It bypasses the
// login (that is its purpose) but never the IP filter or the lockout.
type Gate struct {
	GateConfig

	mu       sync.Mutex
	tracked  map[string]Claims // limited share links that gate auto-exit
	inflight atomic.Int32
	onSpent  func()
	fired    bool
}

// NewGate builds a gate.
func NewGate(c GateConfig) *Gate { return &Gate{GateConfig: c, tracked: map[string]Claims{}} }

// Track registers a limited link; once every tracked link is spent and no
// request that redeemed one is still running, the OnSpent callback fires once.
func (g *Gate) Track(c Claims) {
	g.mu.Lock()
	g.tracked[c.ID] = c
	g.mu.Unlock()
}

// OnSpent sets the callback used for --exit-after-once.
func (g *Gate) OnSpent(fn func()) {
	g.mu.Lock()
	g.onSpent = fn
	g.mu.Unlock()
}

func (g *Gate) checkSpent() {
	if g.inflight.Load() != 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.onSpent == nil || g.fired || len(g.tracked) == 0 {
		return
	}
	for _, c := range g.tracked {
		if !g.Links.Spent(c) {
			return
		}
	}
	g.fired = true
	go g.onSpent()
}

func deny(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, msg, code)
}

// Middleware wraps next.
func (g *Gate) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addr, ok := ClientAddr(r, g.TrustProxy)
		if !ok {
			addr = netip.IPv6Unspecified() // unparseable peers share one bucket
		}
		if g.Filter.Active() && !g.Filter.Permit(addr) {
			deny(w, http.StatusForbidden, "Forbidden")
			return
		}
		if g.Limiter != nil {
			if wait, blocked := g.Limiter.Blocked(addr); blocked {
				w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
				deny(w, http.StatusTooManyRequests, "Too Many Requests")
				return
			}
		}
		fail := func() {
			if g.Limiter != nil {
				g.Limiter.Fail(addr)
			}
		}

		// Signed download link.
		if tok := r.URL.Query().Get(SigParam); tok != "" && g.Links != nil && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			// The path must already be canonical: a non-canonical request would
			// be redirected by the mux after burning a use.
			p := path.Clean("/" + r.URL.Path)
			err := ErrInvalidLink
			switch {
			case p != r.URL.Path:
			case r.Method == http.MethodHead:
				_, err = g.Links.Peek(tok, ScopeDownload, p)
			default:
				_, err = g.Links.Redeem(tok, ScopeDownload, p)
			}
			if err == nil {
				// Serve only the plain file: drop every query parameter so a
				// link cannot be turned into a hash/listing request.
				r2 := r.Clone(r.Context())
				r2.URL.RawQuery = ""
				g.inflight.Add(1)
				defer func() {
					g.inflight.Add(-1)
					g.checkSpent()
				}()
				next.ServeHTTP(w, r2)
				return
			}
			fail() // bad/expired/used/mismatched link: same answer for all
			if g.Creds.Required() {
				// fall through to the login; a stale link must not lock out
				// a user who has real credentials
			} else {
				deny(w, http.StatusForbidden, "Forbidden")
				return
			}
		}

		if g.Creds.Required() {
			switch g.Creds.Check(r) {
			case OK:
			case OKQueryToken:
				http.SetCookie(w, g.Creds.SessionCookie(r.TLS != nil))
				q := r.URL.Query()
				q.Del("token")
				u := *r.URL
				u.RawQuery = q.Encode()
				// Same-origin only: collapse leading slashes/backslashes so
				// "//host" can never become a protocol-relative redirect.
				u.Path = "/" + strings.TrimLeft(u.Path, `/\`)
				u.RawPath = ""
				w.Header().Set("Cache-Control", "no-store")
				http.Redirect(w, r, u.RequestURI(), http.StatusSeeOther) // #nosec G710 -- path forced to a single leading "/"
				return
			case Bad:
				fail()
				g.challenge(w)
				return
			default:
				g.challenge(w)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (g *Gate) challenge(w http.ResponseWriter) {
	if g.Creds.HasBasic() {
		w.Header().Set("WWW-Authenticate", `Basic realm="ctf_serve", charset="UTF-8"`)
	} else {
		w.Header().Set("WWW-Authenticate", `Bearer realm="ctf_serve"`)
	}
	deny(w, http.StatusUnauthorized, "Unauthorized")
}
