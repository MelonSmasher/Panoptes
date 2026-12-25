package api

import (
	"crypto/sha256"
	"math"
	"net"
	"net/netip"
	"sync"
	"time"
)

// limiter counts something for each of many keys, such as the wrong passwords from an
// address. Every key has a bucket that starts out full, loses what's taken and fills up again
// over time. It's kept in memory, so each process counts on its own.
type limiter struct {
	burst float64
	// refill is how long it takes for one to come back.
	refill time.Duration
	now    func() time.Time

	mu      sync.Mutex
	buckets map[string]*bucket
}

type bucket struct {
	left float64
	at   time.Time
}

// maxBuckets bounds the memory. Buckets that are full again are as good as none.
const maxBuckets = 20000

// longKey is how long a key can be to be kept as it is. Of longer ones, there's only the hash: some keys
// have a name in them that anybody can send, and it would stay in memory.
const longKey = 100

func shortKey(key string) string {
	if len(key) <= longKey {
		return key
	}
	hash := sha256.Sum256([]byte(key))
	return string(hash[:])
}

func newLimiter(burst int, refill time.Duration, now func() time.Time) *limiter {
	return &limiter{burst: float64(burst), refill: refill, now: now, buckets: map[string]*bucket{}}
}

// take takes n from a key's bucket. If there isn't enough left, it takes nothing, and returns
// how long it will be until there is.
func (l *limiter) take(key string, n int) (wait time.Duration, ok bool) {
	return l.takeFrom(key, float64(n), l.burst, l.refill)
}

// takeFrom is take for a key with its own limits.
func (l *limiter) takeFrom(key string, n, burst float64, refill time.Duration) (wait time.Duration, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	key = shortKey(key)
	b := l.buckets[key]
	if b == nil {
		if len(l.buckets) >= maxBuckets {
			l.sweep(now)
		}
		b = &bucket{left: burst, at: now}
		l.buckets[key] = b
	}
	b.left = min(burst, b.left+float64(now.Sub(b.at))/float64(refill))
	b.at = now
	if b.left < n {
		return time.Duration(math.Ceil((n - b.left) * float64(refill))), false
	}
	b.left -= n
	return 0, true
}

// giveBack returns what take took, for something that turned out not to count.
func (l *limiter) giveBack(key string, n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if b := l.buckets[shortKey(key)]; b != nil {
		b.left = min(l.burst, b.left+float64(n))
	}
}

// sweep forgets the buckets that must be full again. If that's not enough, it forgets them
// all: whoever filled up the memory shouldn't also get to lock everybody out.
func (l *limiter) sweep(now time.Time) {
	for key, b := range l.buckets {
		if b.left+float64(now.Sub(b.at))/float64(l.refill) >= l.burst {
			delete(l.buckets, key)
		}
	}
	if len(l.buckets) >= maxBuckets {
		clear(l.buckets)
	}
}

// clientKey is what stands for a client in a limiter. One host can have all of the addresses
// of an IPv6 network.
func clientKey(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is6() {
		p, _ := addr.Prefix(64) // always valid
		return p.String()
	}
	return addr.String()
}
