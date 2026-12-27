// Package detect runs rules over the stream of events.
//
// The work is done in two steps. Matching single events needs no memory, so a
// Set can be used by many goroutines at once. What depends on earlier events
// (correlations, baselines, and the joining of repeated findings) belongs to
// the Engine, which sees the events one after the other.
//
// What belongs together is decided by the time of the events, never by the
// clock. How long something is remembered depends on when the events arrived,
// which is recorded with them. The same events therefore always lead to the same
// findings with the same identifiers, which is what makes replaying after a
// crash, and testing on old logs, possible.
package detect

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/event"
	"github.com/rahuljoshua77/tameng/internal/soc/sigma"
)

// Set is an unchangeable collection of rules, ready to be matched.
type Set struct {
	rules   []*sigma.Rule
	hash    []string
	byID    map[string]int
	stats   []stat
	parents [][]int // rules that use the findings of a rule
	parts   [][]int // rules whose findings a rule uses
	origins sync.Map
	known   atomic.Int64 // origins, about
	sampled atomic.Uint64
}

const maxOrigins = 2000

type stat struct {
	seen, matched, nanos, timed atomic.Uint64
	last                        atomic.Int64
}

// Stat tells how a rule behaves.
type Stat struct {
	Checked   uint64    `json:"checked"`         // events it was compared with
	Matched   uint64    `json:"matched"`         // events that fitted
	Nanos     uint64    `json:"nanos_per_event"` // mean cost of one comparison
	LastMatch time.Time `json:"last_match,omitzero"`
}

// NewSet links rules with each other. It fails when an identifier is used
// twice, when a correlation names a rule that does not exist, or when rules
// depend on themselves.
func NewSet(rules []*sigma.Rule) (*Set, error) {
	s := &Set{rules: rules, byID: map[string]int{}, stats: make([]stat, len(rules)), parents: make([][]int, len(rules)), hash: make([]string, len(rules))}
	named := map[string]int{}
	for i, r := range rules {
		if _, twice := s.byID[r.ID]; twice {
			return nil, fmt.Errorf("the id %s is used by two rules", r.ID)
		}
		s.byID[r.ID] = i
		if r.Name != "" {
			if _, twice := named[r.Name]; twice {
				return nil, fmt.Errorf("the name %s is used by two rules", r.Name)
			}
			named[r.Name] = i
		}
		h := sha256.Sum256([]byte(r.Source()))
		s.hash[i] = hex.EncodeToString(h[:8])
	}
	find := func(ref string) (int, bool) {
		if i, ok := s.byID[ref]; ok {
			return i, true
		}
		i, ok := named[ref]
		return i, ok
	}
	children := make([][]int, len(rules))
	s.parts = children
	for i, r := range rules {
		for _, ref := range needs(r) {
			j, ok := find(ref)
			if !ok {
				return nil, fmt.Errorf("%s: there is no rule %q", r.ID, ref)
			}
			if slices.Contains(children[i], j) { // once by its name and once by its id
				return nil, fmt.Errorf("%s: the rule %s is named twice", r.ID, rules[j].ID)
			}
			children[i] = append(children[i], j)
			s.parents[j] = append(s.parents[j], i)
		}
	}
	state := make([]int, len(rules)) // 1 while being visited, 2 when done
	var visit func(i int) error
	visit = func(i int) error {
		switch state[i] {
		case 1:
			return fmt.Errorf("%s depends on itself", rules[i].ID)
		case 2:
			return nil
		}
		state[i] = 1
		for _, j := range children[i] {
			if err := visit(j); err != nil {
				return err
			}
		}
		state[i] = 2
		return nil
	}
	for i := range rules {
		if err := visit(i); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func needs(r *sigma.Rule) []string {
	switch r.Kind {
	case sigma.Correlation:
		return r.Corr.Rules
	case sigma.Baseline:
		return r.Base.Rules
	}
	return nil
}

// Rules returns all rules, ordered by severity and title.
func (s *Set) Rules() []*sigma.Rule {
	out := append([]*sigma.Rule(nil), s.rules...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Level != out[j].Level {
			return out[i].Level > out[j].Level
		}
		return out[i].Title < out[j].Title
	})
	return out
}

// Users names the active rules that count what a rule finds, by its identifier.
func (s *Set) Users() map[string][]string {
	out := map[string][]string{}
	for i, l := range s.parents {
		for _, p := range l {
			if !s.rules[p].Muted {
				out[s.rules[i].ID] = append(out[s.rules[i].ID], s.rules[p].Title)
			}
		}
	}
	return out
}

// Rule finds a rule by its identifier.
func (s *Set) Rule(id string) *sigma.Rule {
	if i, ok := s.byID[id]; ok {
		return s.rules[i]
	}
	return nil
}

// HasData says whether events have arrived that a rule can work with. A sequence
// needs all of its parts, a count needs one of them.
func (s *Set) HasData(id string) bool {
	i, ok := s.byID[id]
	return ok && s.hasData(i)
}

func (s *Set) hasData(i int) bool {
	parts, r := s.parts[i], s.rules[i]
	if len(parts) == 0 {
		return s.stats[i].seen.Load() > 0
	}
	need := 1
	if r.Kind == sigma.Correlation && (r.Corr.Type == "temporal" || r.Corr.Type == "temporal_ordered") {
		need = r.Corr.AtLeast
	}
	for _, j := range parts {
		if s.hasData(j) {
			need--
		}
	}
	return need <= 0
}

// Inherit takes over the counters of rules that have not changed, so that
// saving one rule does not make all others look unused.
func (s *Set) Inherit(old *Set) {
	if old == nil {
		return
	}
	for id, i := range s.byID {
		j, ok := old.byID[id]
		if !ok || old.hash[j] != s.hash[i] {
			continue
		}
		a, b := &s.stats[i], &old.stats[j]
		a.seen.Add(b.seen.Load())
		a.matched.Add(b.matched.Load())
		a.nanos.Add(b.nanos.Load())
		a.timed.Add(b.timed.Load())
		a.last.Store(max(a.last.Load(), b.last.Load()))
	}
}

// Stat returns the counters of one rule since the start, or since it changed.
func (s *Set) Stat(id string) Stat {
	i, ok := s.byID[id]
	if !ok {
		return Stat{}
	}
	st := &s.stats[i]
	out := Stat{Checked: st.seen.Load(), Matched: st.matched.Load()}
	if n := st.timed.Load(); n > 0 {
		out.Nanos = st.nanos.Load() / n
	}
	if t := st.last.Load(); t > 0 {
		out.LastMatch = time.UnixMilli(t).UTC()
	}
	return out
}

// Hits are the positions of the single-event rules that fit an event.
type Hits []int

// Match compares an event with all rules that are meant for its origin. Several
// goroutines may call it at once.
func (s *Set) Match(v *sigma.View) Hits {
	var candidates []int
	if c, ok := s.origins.Load(v.E.Log); ok {
		candidates = c.([]int)
	} else {
		for i, r := range s.rules {
			if r.Kind == sigma.Single && r.Applies(v.E.Log) {
				candidates = append(candidates, i)
			}
		}
		if s.known.Add(1) <= maxOrigins { // senders of JSON choose the origin themselves
			s.origins.Store(v.E.Log, candidates)
		}
	}
	// Reading the clock costs more than most rules, so one event in 64 is timed.
	timed := s.sampled.Add(1)%64 == 0
	var hits Hits
	for _, i := range candidates {
		st := &s.stats[i]
		var ok bool
		if timed {
			t := time.Now()
			ok = s.rules[i].Match(v)
			st.nanos.Add(uint64(time.Since(t)))
			st.timed.Add(1)
		} else {
			ok = s.rules[i].Match(v)
		}
		st.seen.Add(1)
		if ok {
			st.matched.Add(1)
			st.last.Store(v.E.Time.UnixMilli())
			hits = append(hits, i)
		}
	}
	return hits
}

// Uses reports whether any rule is meant for events of this origin.
func (s *Set) Uses(l event.Log) bool {
	for _, r := range s.rules {
		if r.Kind == sigma.Single && (r.Log != event.Log{}) && r.Applies(l) {
			return true
		}
	}
	return false
}

func inNetwork(network, ip string) (in, isNetwork bool) {
	p, err := netip.ParsePrefix(network)
	if err != nil {
		return false, false
	}
	a, err := netip.ParseAddr(ip)
	return err == nil && p.Masked().Contains(a.Unmap()), true
}
