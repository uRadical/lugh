package main

import (
	"math"
	"sync"
	"time"
)

// tokenBucket is the arithmetic of a token bucket. It does no locking: its owner does.
//
// Tokens are fractional, so time between requests is never lost to rounding. (With whole tokens,
// requests closer together than one token's worth of time each reset the clock and refilled
// nothing, and a busy location stopped refilling at all.)
type tokenBucket struct {
	tokens   float64
	capacity float64
	rate     float64 // tokens per second, > 0
	last     time.Time
}

// newBucket returns a full bucket. A burst below one becomes the rate, rounded up.
func newBucket(rate float64, burst int, now time.Time) tokenBucket {
	capacity := float64(burst)
	if burst < 1 {
		capacity = math.Max(math.Ceil(rate), 1)
	}
	return tokenBucket{tokens: capacity, capacity: capacity, rate: rate, last: now}
}

func (b *tokenBucket) refill(now time.Time) {
	if elapsed := now.Sub(b.last); elapsed > 0 {
		b.tokens = math.Min(b.capacity, b.tokens+b.rate*elapsed.Seconds())
	}
	b.last = now
}

// take takes a token if there is one. If not, it says how long until there will be.
func (b *tokenBucket) take(now time.Time) (bool, time.Duration) {
	b.refill(now)
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	return false, time.Duration((1 - b.tokens) / b.rate * float64(time.Second))
}

// RateLimiter is one token bucket shared by every request to a location.
type RateLimiter struct {
	mu  sync.Mutex
	b   tokenBucket
	now func() time.Time
}

// NewRateLimiter creates a bucket that refills at requestsPerSecond and holds up to burst
// tokens, starting full. requestsPerSecond must be positive.
func NewRateLimiter(requestsPerSecond float64, burst int) *RateLimiter {
	return newRateLimiterAt(requestsPerSecond, burst, time.Now)
}

func newRateLimiterAt(rate float64, burst int, now func() time.Time) *RateLimiter {
	return &RateLimiter{b: newBucket(rate, burst, now()), now: now}
}

// Allow takes a token if one is available.
func (l *RateLimiter) Allow() bool {
	ok, _ := l.take()
	return ok
}

func (l *RateLimiter) take() (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.take(l.now())
}

const (
	// maxLimiterKeys bounds the memory a flood from many addresses can make a keyed limiter use.
	maxLimiterKeys = 100_000
	// limiterSweepEvery is how often buckets that have refilled completely are dropped: a full
	// bucket is the same as no bucket.
	limiterSweepEvery = time.Minute
)

// keyedLimiter keeps a token bucket per key, such as a client address.
type keyedLimiter struct {
	rate  float64
	burst int
	now   func() time.Time

	mu        sync.Mutex
	buckets   map[string]*tokenBucket
	lastSweep time.Time
}

func newKeyedLimiter(rate float64, burst int, now func() time.Time) *keyedLimiter {
	return &keyedLimiter{rate: rate, burst: burst, now: now, buckets: make(map[string]*tokenBucket), lastSweep: now()}
}

// take takes a token from key's bucket.
//
// If the table is full even after a sweep, a new key is let through rather than refused: under a
// flood from that many addresses the shared bucket is what protects the backend, and refusing
// every newcomer would turn the flood into an outage for everyone.
func (k *keyedLimiter) take(key string) (bool, time.Duration) {
	k.mu.Lock()
	defer k.mu.Unlock()

	now := k.now()
	if now.Sub(k.lastSweep) >= limiterSweepEvery || len(k.buckets) >= maxLimiterKeys {
		k.sweep(now)
	}

	b := k.buckets[key]
	if b == nil {
		if len(k.buckets) >= maxLimiterKeys {
			return true, 0
		}
		nb := newBucket(k.rate, k.burst, now)
		b = &nb
		k.buckets[key] = b
	}
	return b.take(now)
}

func (k *keyedLimiter) sweep(now time.Time) {
	for key, b := range k.buckets {
		b.refill(now)
		if b.tokens >= b.capacity {
			delete(k.buckets, key)
		}
	}
	k.lastSweep = now
}

func (k *keyedLimiter) len() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.buckets)
}
