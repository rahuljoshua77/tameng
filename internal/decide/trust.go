package decide

import (
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
)

// Rule precision is a Beta posterior. The prior says a new rule is right about
// 95% of the time with the weight of ten observations, so a handful of
// confirmed mistakes visibly weakens it and confirmed hits restore it.
const (
	priorHit  = 9.5
	priorMiss = .5
	priorMean = priorHit / (priorHit + priorMiss)
)

// RuleTrust is a rule's track record.
type RuleTrust struct {
	Hits      float64   `json:"hits"`
	Misses    float64   `json:"misses"`
	Limited   bool      `json:"limited"` // in the places below
	LimitedAt time.Time `json:"limited_at,omitzero"`
	Reason    string    `json:"reason,omitempty"`
	Places    []string  `json:"places,omitempty"` // "GET /search query:q", or "" for the whole site
}

// Precision is the posterior mean.
func (r RuleTrust) Precision() float64 {
	return (priorHit + r.Hits) / (priorHit + priorMiss + r.Hits + r.Misses)
}

// Trust learns which rules deserve belief, and notices a rule that starts to hit
// established visitors.
//
// The likely cause is then the rule, but it can also be an attacker who behaved
// well for a while in order to look established. So a limit must be worth
// nothing to an attacker:
//
//   - It holds only where it was noticed, one field of one route, and only for
//     established visitors. Everybody else is judged as before.
//   - A rule that recognises an attack by its content keeps refusing. The limit
//     only keeps the visitor from being blocked for it.
//   - A rule about what is usual, which a new version of the site can make wrong
//     overnight, can no longer refuse an established visitor on its own.
//   - Networks are counted, not browsers, and compared with everybody
//     established who used the same route since.
type Trust struct {
	mu      sync.Mutex
	now     core.Clock
	rules   map[string]*RuleTrust
	places  map[place]*crowd
	byRoute map[string][]*crowd
}

type place struct{ rule, route, where string }

func (p place) String() string { return strings.TrimSpace(p.route + " " + p.where) }

// crowd is who came to a place since a rule first hit an established visitor
// there.
type crowd struct {
	since    time.Time
	hit, all map[string]time.Time // networks
	done     bool                 // limited
}

// NewTrust returns an empty record.
func NewTrust(now core.Clock) *Trust {
	return &Trust{now: now, rules: map[string]*RuleTrust{}, places: map[place]*crowd{}, byRoute: map[string][]*crowd{}}
}

func (t *Trust) rule(id string) *RuleTrust {
	r := t.rules[id]
	if r == nil {
		r = &RuleTrust{}
		t.rules[id] = r
	}
	return r
}

// Weight scales a rule's confidence; 1 for a rule that has done nothing wrong.
func (t *Trust) Weight(id string) float64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	r := t.rules[id]
	if r == nil {
		return 1
	}
	return min(1, r.Precision()/priorMean)
}

// Feedback records a confirmed result. weight below 1 is used for AI verdicts.
func (t *Trust) Feedback(rules []string, correct bool, weight float64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, id := range rules {
		if r := t.rule(id); correct {
			r.Hits += weight
		} else {
			r.Misses += weight
		}
	}
}

const (
	governorNetworks = 5   // networks of established visitors hit within an hour...
	governorShare    = .2  // ...at least this share of all that used the route...
	maxWatched       = 500 // places
	maxCrowd         = 4000
)

// governorTime is how long a rule must have been hitting established visitors.
// Meanwhile ordinary ones come by and show whether they are hit as well.
const governorTime = 10 * time.Minute

// at names the place of a signal. How a visitor behaves has none.
func at(s core.Signal, route string) place {
	if s.Family == core.FamBehaviour || s.Family == core.FamAI {
		return place{rule: s.Rule}
	}
	where, _, _ := strings.Cut(s.Where, " (")
	return place{s.Rule, route, where}
}

// A Limit says which rule was limited where.
type Limit struct {
	Rule, Place string
	Networks    int
	Refuses     bool // it still refuses such requests
}

// See counts a request of an established visitor and returns the rules that are
// limited from now on. address is the pseudonym of the network.
func (t *Trust) See(address, route string, trusted bool, signals []core.Signal) (limited []Limit) {
	if !trusted || address == "" {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	for _, r := range []string{"", route} {
		for _, c := range t.byRoute[r] {
			if _, known := c.all[address]; known || len(c.all) < maxCrowd {
				c.all[address] = now
			}
		}
	}
	for _, s := range signals {
		if s.Confidence < SlowAt {
			continue
		}
		p := at(s, route)
		c := t.places[p]
		if c == nil {
			if len(t.places) >= maxWatched {
				t.sweep(now)
			}
			if len(t.places) >= maxWatched {
				continue
			}
			c = &crowd{since: now, hit: map[string]time.Time{}, all: map[string]time.Time{address: now}}
			t.places[p] = c
			t.byRoute[p.route] = append(t.byRoute[p.route], c)
		}
		if len(c.hit) < maxCrowd {
			c.hit[address] = now
		}
		hit := fresh(c.hit, now)
		if c.done || hit < governorNetworks || now.Sub(c.since) < governorTime || float64(hit) < governorShare*float64(fresh(c.all, now)) {
			continue
		}
		c.done = true
		t.limit(p, now)
		limited = append(limited, Limit{Rule: s.Rule, Place: p.String(), Networks: hit, Refuses: tells(s.Family)})
	}
	return limited
}

func (t *Trust) limit(p place, now time.Time) {
	r := t.rule(p.rule)
	r.Limited, r.LimitedAt = true, now
	r.Reason = "hit many established visitors within one hour"
	if name := p.String(); !slices.Contains(r.Places, name) {
		r.Places = append(r.Places, name)
	}
}

// sweep forgets places where nothing has happened for an hour.
func (t *Trust) sweep(now time.Time) {
	for p, c := range t.places {
		if !c.done && fresh(c.hit, now) == 0 {
			delete(t.places, p)
			t.byRoute[p.route] = slices.DeleteFunc(t.byRoute[p.route], func(x *crowd) bool { return x == c })
			if len(t.byRoute[p.route]) == 0 {
				delete(t.byRoute, p.route)
			}
		}
	}
}

func fresh(m map[string]time.Time, now time.Time) int {
	for k, at := range m {
		if now.Sub(at) > time.Hour {
			delete(m, k)
		}
	}
	return len(m)
}

// Limited reports whether a rule is limited anywhere.
func (t *Trust) Limited(id string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	r := t.rules[id]
	return r != nil && r.Limited
}

// At is how the rules count for one request: on this route, from somebody who
// is established or not.
func (t *Trust) At(route string, trusted bool) Weigher { return view{t, route, trusted} }

type view struct {
	*Trust
	route   string
	trusted bool
}

func (v view) Limited(s core.Signal) bool {
	if !v.trusted {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	r := v.rules[s.Rule]
	return r != nil && r.Limited && slices.Contains(r.Places, at(s, v.route).String())
}

// Restore gives a limited rule its powers back.
func (t *Trust) Restore(id string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	r := t.rules[id]
	if r == nil || !r.Limited {
		return false
	}
	r.Limited, r.Reason, r.Places = false, "", nil
	for p, c := range t.places {
		if p.rule == id {
			c.done, c.since, c.hit = false, t.now(), map[string]time.Time{}
		}
	}
	return true
}

// Snapshot and Load persist the record. Only counts are stored.
func (t *Trust) Snapshot() map[string]RuleTrust {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[string]RuleTrust, len(t.rules))
	for k, r := range t.rules {
		c := *r
		c.Places = slices.Clone(r.Places)
		out[k] = c
	}
	return out
}

func (t *Trust) Load(m map[string]RuleTrust) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, r := range m {
		c := r
		if len(c.Places) == 0 { // saved by a version that limited rules everywhere
			c.Limited, c.LimitedAt, c.Reason = false, time.Time{}, ""
		}
		t.rules[k] = &c
	}
}
