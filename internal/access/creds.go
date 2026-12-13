package access

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"unicode"
)

// Credential limits.
const (
	MinPasswordLen = 8
	MinTokenLen    = 16
)

// Credentials is the download-side login: HTTP Basic user:password and/or a
// bearer token. Either one grants access. Secrets are kept only as SHA-256
// digests and compared in constant time.
type Credentials struct {
	user, pass [32]byte
	hasBasic   bool
	token      [32]byte
	hasToken   bool
	cookieVal  string
}

// ParseBasic splits and validates "user:password".
func ParseBasic(s string) (user, pass string, err error) {
	user, pass, ok := strings.Cut(s, ":")
	if !ok || user == "" {
		return "", "", errors.New("--auth must look like user:password")
	}
	if len(pass) < MinPasswordLen {
		return "", "", errors.New("password must be at least 8 characters")
	}
	if !printable(user) || !printable(pass) {
		return "", "", errors.New("user and password must be printable ASCII")
	}
	return user, pass, nil
}

// ValidateToken checks a bearer token's shape.
func ValidateToken(t string) error {
	if len(t) < MinTokenLen {
		return errors.New("auth token must be at least 16 characters")
	}
	if !printable(t) || strings.ContainsAny(t, " ") {
		return errors.New("auth token must be printable ASCII without spaces")
	}
	return nil
}

// GenerateToken returns a random 128-bit hex token.
func GenerateToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func printable(s string) bool {
	for _, r := range s {
		if r > unicode.MaxASCII || !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// NewCredentials builds a checker. Empty user/token mean "not configured".
func NewCredentials(user, pass, token string) (*Credentials, error) {
	c := &Credentials{}
	if user != "" {
		c.user, c.pass, c.hasBasic = sha256.Sum256([]byte(user)), sha256.Sum256([]byte(pass)), true
	}
	if token != "" {
		c.token, c.hasToken = sha256.Sum256([]byte(token)), true
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	// The cookie that replaces ?token= after the first visit is a random
	// per-run value, useless without first knowing the token.
	c.cookieVal = hex.EncodeToString(k)
	return c, nil
}

// Required reports whether any login is configured.
func (c *Credentials) Required() bool { return c != nil && (c.hasBasic || c.hasToken) }

// HasBasic reports whether HTTP Basic is accepted.
func (c *Credentials) HasBasic() bool { return c != nil && c.hasBasic }

// CookieName is the session cookie set after a successful ?token= visit.
const CookieName = "ctf_serve_session"

// Result of checking a request's credentials.
type Result int

const (
	// NoCredentials: nothing presented (not a failed guess).
	NoCredentials Result = iota
	// Bad: credentials presented but wrong (counts as a failure).
	Bad
	// OK: valid.
	OK
	// OKQueryToken: valid via ?token=; the caller should set the cookie and
	// redirect so the token leaves the URL.
	OKQueryToken
)

func eq(a [32]byte, s string) bool {
	h := sha256.Sum256([]byte(s))
	return subtle.ConstantTimeCompare(a[:], h[:]) == 1
}

// Check inspects Authorization (Basic or Bearer), the session cookie and the
// ?token= query parameter, in that order.
func (c *Credentials) Check(r *http.Request) Result {
	presented := false
	if h := r.Header.Get("Authorization"); h != "" {
		presented = true
		if u, p, ok := r.BasicAuth(); ok && c.hasBasic {
			// Evaluate both so timing does not reveal which was wrong.
			a, b := eq(c.user, u), eq(c.pass, p)
			if a && b {
				return OK
			}
		} else if t, ok := strings.CutPrefix(h, "Bearer "); ok && c.hasToken && eq(c.token, t) {
			return OK
		}
	}
	if c.hasToken {
		if ck, err := r.Cookie(CookieName); err == nil {
			presented = true
			if hmac.Equal([]byte(ck.Value), []byte(c.cookieVal)) {
				return OK
			}
		}
		if q := r.URL.Query(); q.Has("token") {
			presented = true
			if eq(c.token, q.Get("token")) {
				return OKQueryToken
			}
		}
	}
	if presented {
		return Bad
	}
	return NoCredentials
}

// SessionCookie returns the cookie to set after OKQueryToken.
func (c *Credentials) SessionCookie(secure bool) *http.Cookie {
	// Secure is set whenever the request came over TLS; on plain HTTP the
	// browser would drop a Secure cookie, so it cannot be forced.
	return &http.Cookie{Name: CookieName, Value: c.cookieVal, Path: "/", HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode} // #nosec G124
}

// RedactURI renders u for logs with secret query parameters (token, sig)
// masked, so logs and the console never hold a usable credential.
func RedactURI(u *url.URL) string {
	q := u.Query()
	changed := false
	for _, k := range []string{"token", "sig"} {
		if q.Has(k) {
			q.Set(k, "REDACTED")
			changed = true
		}
	}
	if !changed {
		return u.RequestURI()
	}
	c := *u
	c.RawQuery = q.Encode()
	return c.RequestURI()
}
