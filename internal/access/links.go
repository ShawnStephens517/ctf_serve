// Package access holds ctf_serve's access-control building blocks: signed
// expiring links, IP filtering, failed-login rate limiting, credential checks
// and a connection guard.
//
// The signed-link code is deliberately generic (a Scope plus an opaque Path)
// so the upload build can reuse it for drop-box links: mint a link with
// ScopeUpload and a drop-box identifier as the Path, then Redeem it on the
// upload listener.
package access

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"
)

// Link scopes. A token minted for one scope never verifies for another.
const (
	ScopeDownload = "dl"
	ScopeUpload   = "up" // reserved for upload drop-box links (loot builds)
)

const (
	linkVersion  = 1
	maxTokenLen  = 2048
	maxLinkPath  = 1024
	macDomain    = "ctf_serve/link/v1\x00"
	pruneAbove   = 1024
	maxLinkTTL   = 7 * 24 * time.Hour
	maxUsesLimit = 1 << 20
)

// ErrInvalidLink is returned for every verification failure (bad signature,
// wrong scope or path, expired, used up). Callers must not tell the client
// which one it was.
var ErrInvalidLink = errors.New("invalid or expired link")

// Claims is the signed content of a link.
type Claims struct {
	Scope   string
	Path    string // exact path the link is bound to
	Expires time.Time
	MaxUses int    // 0 = unlimited
	ID      string // random per link, keys the use counter
}

type wire struct {
	V int    `json:"v"`
	S string `json:"s"`
	P string `json:"p"`
	E int64  `json:"e"`
	M int    `json:"m,omitempty"`
	N string `json:"n"`
}

// Links mints and verifies HMAC-signed links. The key is random per Links
// value and lives only in memory, so every link dies when the process exits.
// The only state kept is a small use counter per link that has a use limit.
type Links struct {
	key []byte
	now func() time.Time

	mu   sync.Mutex
	uses map[string]*useRec
}

type useRec struct {
	n   int
	exp time.Time
}

// NewLinks creates a signer with a fresh random 256-bit key.
func NewLinks() (*Links, error) {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return &Links{key: k, now: time.Now, uses: map[string]*useRec{}}, nil
}

// Mint signs a link for scope+path that expires after ttl and may be used at
// most maxUses times (0 = unlimited). It returns the token and its claims.
func (l *Links) Mint(scope, path string, ttl time.Duration, maxUses int) (string, Claims, error) {
	switch {
	case scope == "" || path == "" || len(path) > maxLinkPath:
		return "", Claims{}, errors.New("link needs a scope and a path of at most 1024 bytes")
	case ttl <= 0 || ttl > maxLinkTTL:
		return "", Claims{}, errors.New("link ttl must be between 1ns and 7 days")
	case maxUses < 0 || maxUses > maxUsesLimit:
		return "", Claims{}, errors.New("invalid link use limit")
	}
	id := make([]byte, 12)
	if _, err := rand.Read(id); err != nil {
		return "", Claims{}, err
	}
	c := Claims{Scope: scope, Path: path, Expires: l.now().Add(ttl).Truncate(time.Second), MaxUses: maxUses, ID: hex.EncodeToString(id)}
	body, err := json.Marshal(wire{V: linkVersion, S: c.Scope, P: c.Path, E: c.Expires.Unix(), M: c.MaxUses, N: c.ID})
	if err != nil {
		return "", Claims{}, err
	}
	payload := base64.RawURLEncoding.EncodeToString(body)
	return payload + "." + base64.RawURLEncoding.EncodeToString(l.mac(payload)), c, nil
}

func (l *Links) mac(payload string) []byte {
	m := hmac.New(sha256.New, l.key)
	m.Write([]byte(macDomain))
	m.Write([]byte(payload))
	return m.Sum(nil)
}

// verify checks signature, scope, path and expiry. It does not look at use
// counts.
func (l *Links) verify(token, scope, path string) (Claims, error) {
	if len(token) == 0 || len(token) > maxTokenLen {
		return Claims{}, ErrInvalidLink
	}
	payload, sig, ok := strings.Cut(token, ".")
	if !ok || strings.Contains(sig, ".") {
		return Claims{}, ErrInvalidLink
	}
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || !hmac.Equal(got, l.mac(payload)) {
		return Claims{}, ErrInvalidLink
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return Claims{}, ErrInvalidLink
	}
	var w wire
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if dec.Decode(&w) != nil || w.V != linkVersion || w.N == "" {
		return Claims{}, ErrInvalidLink
	}
	// Constant-time on scope and path too: both are attacker-visible, but
	// there is no reason to leak where they differ.
	if !hmac.Equal([]byte(w.S), []byte(scope)) || !hmac.Equal([]byte(w.P), []byte(path)) {
		return Claims{}, ErrInvalidLink
	}
	exp := time.Unix(w.E, 0)
	if !l.now().Before(exp) {
		return Claims{}, ErrInvalidLink
	}
	return Claims{Scope: w.S, Path: w.P, Expires: exp, MaxUses: w.M, ID: w.N}, nil
}

// Peek verifies a link without using it up (for HEAD requests and checks).
func (l *Links) Peek(token, scope, path string) (Claims, error) {
	c, err := l.verify(token, scope, path)
	if err != nil {
		return Claims{}, err
	}
	if c.MaxUses > 0 {
		l.mu.Lock()
		defer l.mu.Unlock()
		if r := l.uses[c.ID]; r != nil && r.n >= c.MaxUses {
			return Claims{}, ErrInvalidLink
		}
	}
	return c, nil
}

// Redeem verifies a link and, if it has a use limit, atomically counts one
// use. Two concurrent requests can never both pass a one-time link.
func (l *Links) Redeem(token, scope, path string) (Claims, error) {
	c, err := l.verify(token, scope, path)
	if err != nil {
		return Claims{}, err
	}
	if c.MaxUses == 0 {
		return c, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.uses) > pruneAbove {
		now := l.now()
		for id, r := range l.uses {
			if !now.Before(r.exp) {
				delete(l.uses, id)
			}
		}
	}
	r := l.uses[c.ID]
	if r == nil {
		r = &useRec{exp: c.Expires}
		l.uses[c.ID] = r
	}
	if r.n >= c.MaxUses {
		return Claims{}, ErrInvalidLink
	}
	r.n++
	return c, nil
}

// Spent reports whether a limited link has used all its uses or expired.
// Unlimited links are never spent.
func (l *Links) Spent(c Claims) bool {
	if c.MaxUses == 0 {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if r := l.uses[c.ID]; r != nil && r.n >= c.MaxUses {
		return true
	}
	return !l.now().Before(c.Expires)
}
