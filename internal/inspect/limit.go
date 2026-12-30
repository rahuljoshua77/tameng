package inspect

import (
	"errors"
	"sync"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
)

func (l *Limit) compile() error {
	if l.Max < 1 || l.Max > 1_000_000 {
		return errors.New("max must be between 1 and 1000000")
	}
	d, err := time.ParseDuration(l.Per)
	if err != nil || d < time.Second || d > 24*time.Hour {
		return errors.New(`per is the window, from "1s" to "24h"`)
	}
	switch l.By {
	case "":
		l.By = "client"
	case "client", "address":
	default:
		return errors.New(`by is "client" or "address"`)
	}
	l.window = d
	return nil
}

// limiterRoom is how many visitors and rules are counted at the same time. Past
// it a new visitor is not counted, which is better than forgetting the memory.
const limiterRoom = 200_000

// A Limiter counts how often each visitor matched a rule with a limit. It
// belongs to the gateway, not to a set of rules, so reading a changed rule file
// does not give anybody a fresh start.
type Limiter struct {
	mu    sync.Mutex
	now   core.Clock
	seen  map[limitKey]*tally
	clean time.Time
}

type limitKey struct{ rule, who string }

// A tally is a sliding window made of two counters: the current period and the
// one before it, which counts less the further the current one has advanced.
type tally struct {
	start     time.Time // beginning of the current period
	cur, prev int
	last      time.Time
	keep      time.Duration
}

// NewLimiter returns an empty limiter.
func NewLimiter(now core.Clock) *Limiter {
	return &Limiter{now: now, seen: map[limitKey]*tally{}}
}

// Hit counts one request. It says how many there were within the window, how
// long until the current period ends, and whether the limit is exceeded. The
// requests that are refused count too, so whoever keeps on sending does not get
// in before they stop.
func (l *Limiter) Hit(rule, who string, lim *Limit) (n int, wait time.Duration, over bool) {
	if who == "" {
		return 0, 0, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if now.After(l.clean) {
		l.clean = now.Add(time.Minute)
		for k, t := range l.seen {
			if now.Sub(t.last) > t.keep {
				delete(l.seen, k)
			}
		}
	}
	key := limitKey{rule, who}
	t := l.seen[key]
	if t == nil {
		if len(l.seen) >= limiterRoom {
			return 0, 0, false
		}
		t = &tally{start: now, keep: 2 * lim.window}
		l.seen[key] = t
	}
	if el := now.Sub(t.start); el >= lim.window {
		t.prev = 0
		if el < 2*lim.window {
			t.prev = t.cur
		}
		t.cur = 0
		t.start = t.start.Add(el / lim.window * lim.window)
	}
	t.cur++
	t.last = now
	gone := float64(now.Sub(t.start)) / float64(lim.window)
	est := float64(t.prev)*(1-gone) + float64(t.cur)
	return int(est + .5), t.start.Add(lim.window).Sub(now), est > float64(lim.Max)
}
