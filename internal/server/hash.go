package server

import (
	"context"
	"crypto/md5"  // #nosec G501 -- offered for CTF file-integrity habits, not for security
	"crypto/sha1" // #nosec G505 -- same: checksum convenience only
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"net/http"
	"os"
	"sync"
	"time"
)

var hashAlgos = map[string]func() hash.Hash{
	"sha256": sha256.New,
	"sha512": sha512.New,
	"sha1":   sha1.New, // #nosec G401
	"md5":    md5.New,  // #nosec G401
}

// hashTimeout bounds one hash computation.
const hashTimeout = 10 * time.Minute

// hasher computes streaming file digests with a size cap, a small concurrency
// limit (so hashing cannot starve downloads) and an optional in-memory cache.
type hasher struct {
	maxSize int64
	slots   chan struct{}

	mu    sync.Mutex
	cache map[hashKey]string // nil when caching is off
}

type hashKey struct {
	rel, algo string
	size      int64
	mtime     int64
}

const maxCacheEntries = 4096

func newHasher(maxSize int64, cache bool) *hasher {
	h := &hasher{maxSize: maxSize, slots: make(chan struct{}, 2)}
	if cache {
		h.cache = make(map[hashKey]string)
	}
	return h
}

// serve answers GET/HEAD ?hash=ALGO for an open file with "HEX  name\n"
// (the sha256sum format).
func (h *hasher) serve(w http.ResponseWriter, r *http.Request, f *os.File, rel string, st os.FileInfo, algo string) {
	newH, ok := hashAlgos[algo]
	if !ok {
		http.Error(w, "unsupported hash; use sha256, sha512, sha1 or md5", http.StatusBadRequest)
		return
	}
	if h.maxSize > 0 && st.Size() > h.maxSize {
		http.Error(w, fmt.Sprintf("file too large to hash (limit %d MiB)", h.maxSize>>20), http.StatusRequestEntityTooLarge)
		return
	}
	key := hashKey{rel, algo, st.Size(), st.ModTime().UnixNano()}
	sum, hit := h.lookup(key)
	if !hit {
		select {
		case h.slots <- struct{}{}:
			defer func() { <-h.slots }()
		default:
			w.Header().Set("Retry-After", "2")
			http.Error(w, "too many hashes in progress", http.StatusTooManyRequests)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), hashTimeout)
		defer cancel()
		hh := newH()
		if _, err := io.Copy(hh, &ctxReader{ctx: ctx, r: f}); err != nil {
			http.Error(w, "hash failed", http.StatusInternalServerError)
			return
		}
		sum = hex.EncodeToString(hh.Sum(nil))
		h.store(key, sum)
	}
	hd := w.Header()
	hd.Set("Content-Type", "text/plain; charset=utf-8")
	hd.Set("Cache-Control", "no-store")
	_, _ = fmt.Fprintf(w, "%s  %s\n", sum, st.Name()) // #nosec G705 -- text/plain, nosniff
}

func (h *hasher) lookup(k hashKey) (string, bool) {
	if h.cache == nil {
		return "", false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	v, ok := h.cache[k]
	return v, ok
}

func (h *hasher) store(k hashKey, v string) {
	if h.cache == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.cache) >= maxCacheEntries {
		clear(h.cache)
	}
	h.cache[k] = v
}

// ctxReader aborts a long read when the client disconnects or time runs out.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
