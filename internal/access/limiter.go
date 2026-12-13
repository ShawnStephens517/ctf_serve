package access

import (
	"net/netip"
	"sync"
	"time"
)

// FailLimiter is a per-client token bucket that only failed authentication
// attempts drain. When a client's bucket is empty every request from it is
// refused (even with correct credentials) until a token refills, which caps
// online guessing at roughly one try per refill interval.
//
// IPv6 clients are keyed by /64 so rotating addresses inside one subnet does
// not reset the bucket. Memory is bounded by maxKeys.
type FailLimiter struct {
	burst   float64
	every   time.Duration
	maxKeys int
	now     func() time.Time

	mu sync.Mutex
	m  map[netip.Addr]*bucket
}

type bucket struct {
	tokens float64
	at     time.Time
}

// NewFailLimiter allows burst failures, then one more per every.
func NewFailLimiter(burst int, every time.Duration) *FailLimiter {
	return &FailLimiter{burst: float64(burst), every: every, maxKeys: 10000, now: time.Now, m: map[netip.Addr]*bucket{}}
}

func limiterKey(a netip.Addr) netip.Addr {
	a = a.Unmap()
	if a.Is6() {
		return netip.PrefixFrom(a, 64).Masked().Addr()
	}
	return a
}

// refill must be called with mu held.
func (l *FailLimiter) refill(b *bucket, now time.Time) {
	b.tokens += float64(now.Sub(b.at)) / float64(l.every)
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.at = now
}

// Blocked reports whether addr is locked out and, if so, how long until it
// may try again.
func (l *FailLimiter) Blocked(addr netip.Addr) (time.Duration, bool) {
	k := limiterKey(addr)
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.m[k]
	if b == nil {
		return 0, false
	}
	now := l.now()
	l.refill(b, now)
	if b.tokens >= 1 {
		return 0, false
	}
	return time.Duration((1 - b.tokens) * float64(l.every)), true
}

// Fail records one failed attempt from addr.
func (l *FailLimiter) Fail(addr netip.Addr) {
	k := limiterKey(addr)
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b := l.m[k]
	if b == nil {
		if len(l.m) >= l.maxKeys {
			l.evict(now)
		}
		b = &bucket{tokens: l.burst, at: now}
		l.m[k] = b
	}
	l.refill(b, now)
	b.tokens--
}

// evict drops fully-refilled buckets, then, if still full, arbitrary ones.
func (l *FailLimiter) evict(now time.Time) {
	for k, b := range l.m {
		l.refill(b, now)
		if b.tokens >= l.burst {
			delete(l.m, k)
		}
	}
	for k := range l.m {
		if len(l.m) < l.maxKeys {
			break
		}
		delete(l.m, k)
	}
}
