package ingest

import (
	"sync"
	"time"
)

// clocks compares the times inside of records with their arrival. Agents correct
// their own clock. For everything else it is only possible to say that a source
// is always late, or ahead: its clock may be wrong, or it delivers late.
type clocks struct {
	mu   sync.Mutex
	have map[string]*lag
}

type lag struct {
	n         int
	since     time.Time
	min, max  time.Duration
	last      time.Duration // the result of the last complete round, 0 = nothing strange
	concluded time.Time
}

const (
	clockRound = 10 * time.Minute
	clockLate  = 5 * time.Minute
	clockAhead = time.Minute
)

// see takes a record. A source is judged by the most punctual record of a round,
// because a log that is read from its beginning is late only at first.
func (c *clocks) see(source string, d time.Duration, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	x := c.have[source]
	if x == nil {
		if c.have == nil {
			c.have = map[string]*lag{}
		}
		if len(c.have) >= 5000 {
			return
		}
		x = &lag{since: now, min: d, max: d}
		c.have[source] = x
	}
	if now.Sub(x.since) > clockRound {
		if x.n >= 10 {
			x.last, x.concluded = x.judge(), now
		}
		x.n, x.since, x.min, x.max = 0, now, d, d
	}
	x.n++
	x.min, x.max = min(x.min, d), max(x.max, d)
}

func (x *lag) judge() time.Duration {
	switch {
	case x.min > clockLate:
		return x.min
	case x.max < -clockAhead:
		return x.max
	}
	return 0
}

// Clocks lists the sources whose times cannot be right, with the least
// difference that was seen: more than 0 is late.
func (s *Stats) Clocks(now time.Time) map[string]time.Duration {
	c := &s.clocks
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]time.Duration{}
	for source, x := range c.have {
		if now.Sub(x.since) > 24*time.Hour {
			delete(c.have, source)
			continue
		}
		if x.last != 0 && now.Sub(x.concluded) < 24*time.Hour {
			out[source] = x.last
		}
	}
	return out
}
