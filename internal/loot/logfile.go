//go:build loot

package loot

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// DefaultLogMax is the default size at which the request log rotates.
const DefaultLogMax = 10 << 20

const maxLoggedField = 256

// RequestLog writes one JSON object per request to a file (mode 0600). When
// the file would pass its size cap it is renamed to <path>.1 (replacing any
// older backup) and a fresh file is started, so disk use stays under about
// twice the cap.
//
// Privacy rules: only the escaped URL path is logged, never the query string
// (which can hold ?token= or ?sig=), and no request header is logged except a
// length-capped User-Agent. Authorization and cookies are never read.
type RequestLog struct {
	path string
	max  int64

	mu   sync.Mutex
	f    *os.File
	size int64
}

// OpenRequestLog opens (appending to) path.
func OpenRequestLog(path string, maxBytes int64, notIn ...string) (*RequestLog, error) {
	full, err := resolveOutside(path, notIn...)
	if err != nil {
		return nil, fmt.Errorf("--log-file: %w", err)
	}
	l := &RequestLog{path: full, max: maxBytes}
	if err := l.open(); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *RequestLog) open() error {
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600) // #nosec G304 -- operator-supplied path
	if err != nil {
		return fmt.Errorf("--log-file: %w", err)
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	// A pre-existing file keeps its mode; tighten it.
	if st.Mode().Perm()&0o077 != 0 {
		_ = f.Chmod(0o600)
	}
	l.f, l.size = f, st.Size()
	return nil
}

// Close closes the file.
func (l *RequestLog) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}

type logLine struct {
	Time     string `json:"time"`
	Listener string `json:"listener"`
	Remote   string `json:"remote"`
	Method   string `json:"method"`
	Path     string `json:"path"`
	Status   int    `json:"status"`
	Bytes    int64  `json:"bytes"`
	Millis   int64  `json:"ms"`
	UA       string `json:"ua,omitempty"`
}

func (l *RequestLog) write(v logLine) {
	b, err := json.Marshal(v) // escapes control characters, so no log forging
	if err != nil {
		return
	}
	b = append(b, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.max > 0 && l.size+int64(len(b)) > l.max && l.size > 0 {
		_ = l.f.Close()
		_ = os.Remove(l.path + ".1")
		_ = os.Rename(l.path, l.path+".1")
		if err := l.open(); err != nil {
			return
		}
	}
	n, _ := l.f.Write(b)
	l.size += int64(n)
}

func clip(s string) string {
	if len(s) > maxLoggedField {
		return s[:maxLoggedField]
	}
	return s
}

// Middleware logs every request that passes through next, including the ones
// an inner layer refuses. listener names the port ("serve" or "upload").
func (l *RequestLog) Middleware(listener string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusWriter{ResponseWriter: w}
		defer func() {
			// A handler that aborts (panic) still gets its line.
			ip, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				ip = r.RemoteAddr
			}
			st := rec.status
			if st == 0 {
				st = http.StatusOK
			}
			l.write(logLine{
				Time: start.UTC().Format(time.RFC3339), Listener: listener, Remote: ip, Method: clip(r.Method),
				Path: clip(r.URL.EscapedPath()), Status: st, Bytes: rec.n, Millis: time.Since(start).Milliseconds(),
				UA: clip(r.UserAgent()),
			})
		}()
		next.ServeHTTP(rec, r)
	})
}

// resolveOutside returns the absolute path for p (symlinks in its directory
// resolved) and refuses it if it lies inside any of dirs, so a log or manifest
// can never be served or replaced through the file or upload directories.
func resolveOutside(p string, dirs ...string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return "", err
	}
	full := filepath.Join(parent, filepath.Base(abs))
	for _, d := range dirs {
		if d == "" {
			continue
		}
		if real, err := filepath.EvalSymlinks(d); err == nil {
			d = real
		}
		if within(full, d) {
			return "", fmt.Errorf("%s must be outside %s", p, d)
		}
	}
	return full, nil
}
