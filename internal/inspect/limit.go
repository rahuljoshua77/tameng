package inspect

import (
	"errors"
	"hash/maphash"
	"slices"
	"strconv"
	"strings"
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
	case "client", "address", "value":
	default:
		return errors.New(`by is "client", "address" or "value"`)
	}
	l.Of = strings.ToLower(strings.TrimSpace(l.Of))
	if (l.By == "value") != (l.Of != "") {
		return errors.New(`by "value" needs the name of a field in "of", and nothing else does`)
	}
	l.window = d
	return nil
}

// limiterRoom is how many visitors and rules are counted at the same time. Past
// it the least active of a few takes the place of the new one: whoever floods the
// gateway with invented visitors, who come once each, pushes out those, and not
// the ones who are close to a limit.
const limiterRoom = 200_000

// A Limiter counts how often each visitor matched a rule with a limit. It
// belongs to the gateway, not to a set of rules, so reading a changed rule file
// does not give anybody a fresh start.
type Limiter struct {
	mu    sync.Mutex
	now   core.Clock
	seen  map[limitKey]*tally
	clean time.Time
	seed  maphash.Seed
}

// hash stands for a value in memory, which may be the telephone number or the
// address of a person.
func (l *Limiter) hash(value string) string {
	return "v" + strconv.FormatUint(maphash.String(l.seed, value), 36)
}

const maxValues = 10 // that one request can name

// values returns what the field holds, in one spelling: whoever writes a number
// with a country code, spaces or dashes means the same telephone.
func (l *Limit) values(q *Request) (out []string) {
	at := Condition{Name: l.Of}
	for i := range q.Fields {
		f := &q.Fields[i]
		name := strings.TrimSuffix(strings.ToLower(f.Name), "[]")
		if f.In != "query" && f.In != "body" || !at.named(name) {
			continue
		}
		if v := oneSpelling(f.Norm.Lower); v != "" && !slices.Contains(out, v) && len(out) < maxValues {
			out = append(out, v)
		}
	}
	return out
}

func oneSpelling(v string) string {
	v = strings.TrimSpace(v)
	digits := strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, v)
	if len(digits) >= 9 && strings.Trim(v, "0123456789+-(). /") == "" {
		return digits[len(digits)-9:]
	}
	if name, host, ok := strings.Cut(v, "@"); ok {
		name, _, _ = strings.Cut(name, "+") // somebody+1@ and somebody+2@ are one mailbox
		return name + "@" + host
	}
	return v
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
	return &Limiter{now: now, seen: map[limitKey]*tally{}, seed: maphash.MakeSeed()}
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
			l.evict()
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

func (l *Limiter) evict() {
	var least limitKey
	few, looked := -1, 0
	for k, t := range l.seen { // Go begins at a random place
		if n := t.cur + t.prev; few < 0 || n < few {
			least, few = k, n
		}
		if looked++; looked == 16 {
			break
		}
	}
	delete(l.seen, least)
}

// NewLimit makes a limit in code.
func NewLimit(most int, per time.Duration) *Limit {
	return &Limit{Max: most, Per: per.String(), By: "client", window: per}
}

// Forget starts the count of somebody again.
func (l *Limiter) Forget(rule, who string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.seen, limitKey{rule, who})
}
