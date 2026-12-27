package heal

import (
	"sync"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
)

// Breaker stops calling something that keeps failing and probes it again with a
// single request after a growing pause. It protects both the upstream
// application and the AI provider.
type Breaker struct {
	mu      sync.Mutex
	now     core.Clock
	after   int
	pauses  []time.Duration
	fails   int
	trips   int
	until   time.Time
	probing bool
	last    string
}

// NewBreaker opens after n consecutive failures and climbs pauses on each trip.
func NewBreaker(now core.Clock, n int, pauses ...time.Duration) *Breaker {
	return &Breaker{now: now, after: n, pauses: pauses}
}

// Allow reports whether a call may go out. After the pause exactly one caller
// gets through until its result is known.
func (b *Breaker) Allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.until.IsZero() {
		return true
	}
	if b.now().Before(b.until) || b.probing {
		return false
	}
	b.probing = true
	return true
}

// OK records a success and closes the breaker.
func (b *Breaker) OK() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.fails, b.trips, b.until, b.probing, b.last = 0, 0, time.Time{}, false, ""
}

// Fail records a failure. hard failures (no credit, bad key) trip at once.
// wait, when set, is the pause the other side asked for.
func (b *Breaker) Fail(reason string, hard bool, wait time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.fails++
	b.last = reason
	if hard || b.probing || b.fails >= b.after {
		p := b.pauses[min(b.trips, len(b.pauses)-1)]
		b.until = b.now().Add(max(p, wait))
		b.trips++
		b.fails = 0
	}
	b.probing = false
}

// Cancel returns a probe slot when the caller gave up for its own reasons.
func (b *Breaker) Cancel() {
	b.mu.Lock()
	b.probing = false
	b.mu.Unlock()
}

// State is "closed" (working), "open" or "half-open", with the last error.
func (b *Breaker) State() (state, last string, until time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case b.until.IsZero():
		return "closed", b.last, b.until
	case b.now().Before(b.until):
		return "open", b.last, b.until
	}
	return "half-open", b.last, b.until
}
