package detect

import (
	"bytes"
	"cmp"
	"encoding/gob"
	"fmt"
	"maps"
	"math"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/event"
	"github.com/rahuljoshua77/tameng/internal/soc/sigma"
)

// Limits of the memory. When one is reached, the oldest entries go first and
// the loss is counted.
const (
	maxGroups  = 50_000 // for each rule
	maxOpen    = 100_000
	maxSeen    = 100       // events that a group remembers, unless the limit of its rule needs more
	maxEntries = 2_000_000 // events that all groups remember together
	maxSamples = 50        // events that a finding refers to
	maxKnown   = 500       // values that a baseline remembers for one group
	maxValues  = 3_000_000 // values that all baselines remember together, about 250 MB
	maxTimes   = 1000      // events that one line can stand for
	quietTime  = time.Hour
	forget     = 60 * 24 * time.Hour
	// Events may come late, for example from an agent that was cut off for a
	// while. What belongs to them is remembered for so much longer than a rule
	// looks back.
	grace = 30 * time.Minute
)

// Finding is one alert. The same Finding is reported again with a higher Count
// when more events belong to it.
type Finding struct {
	ID         string            `json:"id"`
	Rule       *sigma.Rule       `json:"-"`
	First      time.Time         `json:"first"`
	Last       time.Time         `json:"last"`
	Count      int               `json:"count"`
	Entities   map[string]string `json:"entities"`
	Events     []string          `json:"events"` // identifiers, the first and the latest ones
	Confidence float64           `json:"confidence"`
	Reason     string            `json:"reason"` // in words, with the numbers behind it
	New        bool              `json:"new"`
}

// Exception keeps a rule quiet where its owner knows better.
type Exception struct {
	ID    string            `json:"id"`
	Rule  string            `json:"rule"`  // identifier, or * for all
	Match map[string]string `json:"match"` // field -> value, with * as wildcard, or a network for addresses
	Until time.Time         `json:"until,omitzero"`
}

func (x *Exception) covers(rule string, get func(string) string, at time.Time) bool {
	if x.Rule != "*" && x.Rule != rule || !x.Until.IsZero() && at.After(x.Until) || len(x.Match) == 0 {
		return false
	}
	for f, want := range x.Match {
		if !fits(want, get(f)) {
			return false
		}
	}
	return true
}

// Engine holds everything that depends on earlier events. It is not safe for
// use by several goroutines.
type Engine struct {
	set        *Set
	exceptions []Exception
	groups     map[string]map[string]*Group // rule -> group
	bases      map[string]map[string]*Known
	volumes    map[string]map[string]*Volume
	open       map[string]*Open
	hashes     map[string]string // rule -> version whose state is kept
	clock      time.Time         // when the latest event arrived
	swept      time.Time
	entries    int // events that all groups remember
	values     int // values that all baselines remember
	limit      int // for entries; tests lower it
	evicted    uint64
	excepted   uint64
}

// Group is what a correlation remembers about one entity.
type Group struct {
	Seen  []Seen
	Extra int   // events beyond the first one that single entries stand for, when events are counted
	Used  int64 // milliseconds, when the latest event arrived
}

// Seen is one event that counts for a correlation. When different values are
// counted, it stands for all events with the same value. For a finding of
// another rule there are up to two: when it was made, and when it last went on.
type Seen struct {
	At    int64 // milliseconds, of the latest one
	First int64
	N     int
	Event string
	Rule  int8 // position among the rules of the correlation
	Value string
	Of    string // the finding
}

// Known is what a new_value baseline has learned about one group.
type Known struct {
	Since, Last int64
	Values      map[string]int64 // value -> last seen
}

// Volume is what a volume baseline has learned about one group.
type Volume struct {
	Since, Bucket int64
	Count         int
	All           Mean
	Hour          [24]Mean
	Alarm         bool // this bucket was already reported
}

// Mean is a mean and variance that slowly forget.
type Mean struct {
	N        int
	Avg, Var float64
}

func (m *Mean) add(x, alpha float64) {
	m.N++
	if a := 1 / float64(m.N); a > alpha {
		alpha = a // a plain mean until there is enough to forget
	}
	d := x - m.Avg
	m.Avg += alpha * d
	m.Var = (1 - alpha) * (m.Var + alpha*d*d)
}

func (m *Mean) deviation() float64 { return max(math.Sqrt(m.Var), math.Sqrt(m.Avg), 1) }

// Open is a finding that still collects events.
type Open struct {
	F      Finding
	RuleID string
	Quiet  int64 // milliseconds without an event after which it is closed
	Used   int64 // milliseconds, when the latest event arrived
	Told   int   // the count that was last reported
	Dirty  bool
	Hidden bool // nobody was told, because the rule is switched off
}

// NewEngine starts without any memory.
func NewEngine(set *Set) *Engine {
	en := &Engine{groups: map[string]map[string]*Group{}, bases: map[string]map[string]*Known{}, volumes: map[string]map[string]*Volume{}, open: map[string]*Open{}, hashes: map[string]string{}, limit: maxEntries}
	en.Use(set)
	return en
}

// Use changes the rules. What was learned for rules that stay the same is kept.
func (en *Engine) Use(set *Set) {
	if set != en.set {
		en.adopt(set)
	}
}

func (en *Engine) adopt(set *Set) {
	en.set = set
	now := map[string]string{}
	for i, r := range set.rules {
		now[r.ID] = set.hash[i]
	}
	for id, h := range en.hashes {
		if now[id] != h {
			delete(en.groups, id)
			delete(en.bases, id)
			delete(en.volumes, id)
			for k, o := range en.open {
				if o.RuleID == id {
					delete(en.open, k)
				}
			}
		}
	}
	en.hashes = now
	for k, o := range en.open {
		if o.F.Rule = set.Rule(o.RuleID); o.F.Rule == nil {
			delete(en.open, k)
		}
	}
}

// Except replaces the exceptions.
func (en *Engine) Except(list []Exception) { en.exceptions = list }

// Load is the size of the memory and what was lost.
type Load struct {
	Groups   int    `json:"groups"`
	Entries  int    `json:"entries"`
	Open     int    `json:"open"`
	Evicted  uint64 `json:"evicted"`
	Excepted uint64 `json:"excepted"`
}

// Load tells how much the engine remembers.
func (en *Engine) Load() Load {
	n := 0
	for _, g := range en.groups {
		n += len(g)
	}
	for _, g := range en.bases {
		n += len(g)
	}
	for _, g := range en.volumes {
		n += len(g)
	}
	return Load{n, en.entries, len(en.open), en.evicted, en.excepted}
}

// signal is a match on its way to the rules that build on it.
type signal struct {
	rule   int
	at     time.Time
	since  time.Time // when what it stands for began
	get    func(string) string
	events []string
	n      int // how many events it stands for
	// A finding of another rule. It counts once, however long it goes on, but it
	// has to be known that it does: whoever logs in after guessing for hours has
	// guessed the password.
	of    string
	again bool          // the finding was reported before and goes on
	lag   time.Duration // between what happened and its arrival
}

// Advance takes the next event with its hits and returns new and changed
// findings.
func (en *Engine) Advance(e *event.Event, hits Hits) []Finding {
	arrived := e.Received
	if arrived.IsZero() {
		arrived = e.Time
	}
	if arrived.After(en.clock) {
		en.clock = arrived
	}
	var out []Finding
	var queue []signal
	if len(hits) > 0 {
		n := times(e)
		for _, i := range hits {
			queue = append(queue, signal{rule: i, at: e.Time, since: e.Time, get: e.Get, events: []string{e.ID}, n: n, lag: arrived.Sub(e.Time)})
		}
	}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		r := en.set.rules[s.rule]
		if en.excused(r.ID, s.get, s.at) {
			continue
		}
		if r.Kind == sigma.Single && !r.Quiet {
			if f, ok := en.report(r, s, entities(r, s.get), quietTime, s.n, reasonSingle(r, s.get)); ok {
				out = append(out, f)
			}
		}
		for _, p := range en.set.parents[s.rule] {
			parent := en.set.rules[p]
			next, f, ok := en.feed(parent, p, r, s)
			if f != nil {
				out = append(out, *f)
			}
			if ok {
				queue = append(queue, next)
			}
		}
	}
	if en.clock.Sub(en.swept) > time.Minute {
		out = append(out, en.sweep()...)
	}
	return out
}

// times reads for how many events a line stands. Programs that write logs join
// equal lines: "message repeated 5 times".
func times(e *event.Event) int {
	n, err := strconv.Atoi(e.Fields["event.repeated"])
	if err != nil {
		return 1
	}
	return min(max(n, 1), maxTimes)
}

func (en *Engine) excused(rule string, get func(string) string, at time.Time) bool {
	for i := range en.exceptions {
		if en.exceptions[i].covers(rule, get, at) {
			en.excepted++
			return true
		}
	}
	return false
}

// feed gives a signal to a rule that builds on it.
func (en *Engine) feed(r *sigma.Rule, at int, from *sigma.Rule, s signal) (next signal, f *Finding, fired bool) {
	switch r.Kind {
	case sigma.Correlation:
		return en.correlate(r, at, from, s)
	case sigma.Baseline:
		if s.again {
			return // a habit is learned from what happens, not from how long it is reported
		}
		switch r.Base.Type {
		case "new_value":
			return en.unfamiliar(r, at, s)
		case "volume":
			return en.volume(r, at, s)
		}
	}
	return
}

func groupKey(names []string, get func(string) string) (string, map[string]string, bool) {
	var b strings.Builder
	vals := make(map[string]string, len(names))
	for _, n := range names {
		v := get(n)
		if v == "" {
			return "", nil, false // without the entity there is nothing to count for
		}
		vals[n] = v
		b.WriteString(v)
		b.WriteByte(0)
	}
	return b.String(), vals, true
}

func (en *Engine) correlate(r *sigma.Rule, at int, from *sigma.Rule, s signal) (next signal, f *Finding, fired bool) {
	c := r.Corr
	get := func(name string) string { return s.get(c.Field(name, from)) }
	key, vals, ok := groupKey(c.GroupBy, get)
	if !ok {
		return
	}
	openKey := r.ID + "\x00" + key
	// A machine whose clock is behind, or records that waited for hours, are
	// counted among themselves. In one group with the present, the present would
	// push them out of the window, and an attack on that machine would be missed.
	if s.lag > max(2*c.Span, 10*time.Minute) {
		key += "\x00late"
	}
	groups := en.groups[r.ID]
	if groups == nil {
		groups = map[string]*Group{}
		en.groups[r.ID] = groups
	}
	g := groups[key]
	if g == nil {
		if len(groups) >= maxGroups {
			en.shrink(groups, c.Span)
			en.recount()
		}
		g = &Group{}
		groups[key] = g
	}
	g.Used = en.clock.UnixMilli()
	x := Seen{At: s.at.UnixMilli(), First: s.since.UnixMilli(), N: s.n, Event: s.events[len(s.events)-1], Of: s.of}
	for i, ref := range c.Rules {
		if ref == from.ID || ref == from.Name {
			x.Rule = int8(i)
		}
	}
	if c.Type == "value_count" {
		if x.Value = get(c.Fields[0]); x.Value == "" {
			return
		}
		for _, name := range c.Fields[1:] {
			v := get(name)
			if v == "" {
				return
			}
			x.Value += " " + v
		}
	}
	before := len(g.Seen)
	if !g.add(x, c) {
		return // delivered twice
	}
	if en.entries += len(g.Seen) - before; en.entries > en.limit {
		en.relieve()
	}

	hit := false
	var mask uint64
	kinds := 0
	switch c.Type {
	case "event_count":
		hit = len(g.Seen)+g.Extra >= c.AtLeast
	case "value_count":
		hit = len(g.Seen) >= c.AtLeast
	case "temporal":
		for _, y := range g.Seen {
			if mask&(1<<y.Rule) == 0 {
				mask |= 1 << y.Rule
				kinds++
			}
		}
		hit = kinds >= c.AtLeast
	case "temporal_ordered":
		for _, y := range g.Seen {
			if int(y.Rule) == kinds {
				if kinds++; kinds == len(c.Rules) {
					break
				}
			}
		}
		hit = kinds == len(c.Rules)
		mask = math.MaxUint64
	}
	entity := func(name string) string {
		if v, ok := vals[name]; ok {
			return v
		}
		return get(name)
	}
	o := en.open[openKey]
	already := o != nil && s.at.UnixMilli()-o.F.Last.UnixMilli() <= o.Quiet
	if !hit {
		if !already {
			return
		}
		if s.again {
			en.prolong(o, s)
		} else {
			en.extend(o, s)
		}
		return signal{rule: at, at: s.at, since: o.F.First, get: entity, events: []string{x.Event}, n: 1, of: o.F.ID, again: true, lag: s.lag}, nil, true
	}
	if en.excused(r.ID, entity, s.at) {
		en.entries -= len(g.Seen)
		g.empty()
		return signal{}, nil, false
	}
	// What an open finding has to learn is only the new event.
	ids := []string{x.Event}
	if !already || r.Quiet {
		ids = g.events()
	}
	began, count := s.since.UnixMilli(), 0
	for i, y := range g.Seen {
		if began = min(began, y.First); y.Of == "" || !slices.ContainsFunc(g.Seen[:i], func(z Seen) bool { return z.Of == y.Of && z.Rule == y.Rule }) {
			count += y.N
		}
	}
	next = signal{rule: at, at: s.at, since: time.UnixMilli(began).UTC(), get: entity, events: ids, n: 1, lag: s.lag}
	different, shown := len(g.Seen), g.Seen
	reason := func() string {
		switch c.Type {
		case "event_count":
			return fmt.Sprintf("%s within %s (limit %d)", plural(count, "matching event"), word(c.Span), c.AtLeast)
		case "value_count":
			var show []string
			for _, y := range shown[:min(5, len(shown))] {
				show = append(show, event.Clip(y.Value, 60))
			}
			return fmt.Sprintf("%d different values of %s within %s (limit %d), for example %s", different, strings.Join(c.Fields, " and "), word(c.Span), c.AtLeast, strings.Join(show, ", "))
		case "temporal":
			return fmt.Sprintf("%d of %d kinds of events within %s: %s", kinds, len(c.Rules), word(c.Span), en.titles(c, mask))
		}
		return fmt.Sprintf("In this order within %s: %s", word(c.Span), en.titles(c, mask))
	}
	if c.Type != "event_count" && c.Type != "value_count" {
		en.entries -= len(g.Seen)
		g.empty() // the same events must not complete the sequence again
	}
	if r.Quiet {
		// A building block passes on what it was given, as if it were not there.
		next.of, next.again = s.of, s.again
		return next, nil, true
	}
	out, tell := en.reportAs(openKey, r, next, entities(r, entity), max(c.Span, 10*time.Minute), count, reason, next.since)
	if tell {
		f = &out
	}
	// Rules further up count this finding once, not once for each event.
	now := en.open[openKey]
	next.since, next.of, next.again = now.F.First, now.F.ID, already
	return next, f, true
}

func (g *Group) empty() { g.Seen, g.Extra = nil, 0 }

// events lists the events of a group for the evidence: the first and the latest
// ones.
func (g *Group) events() []string {
	all := make([]string, 0, len(g.Seen))
	for i, y := range g.Seen {
		// The same event can count twice, for two of the rules.
		if i == 0 || g.Seen[i-1].Event != y.Event {
			all = append(all, y.Event)
		}
	}
	if len(all) > maxSamples {
		all = slices.Delete(all, maxSamples/2, len(all)-maxSamples/2)
	}
	return all
}

// add remembers an event and forgets what is outside of the time window. The
// list stays sorted and short, whatever arrives. It returns false for an event
// that is there already.
func (g *Group) add(x Seen, c *sigma.Corr) bool {
	counts := c.Type == "event_count" || c.Type == "value_count"
	i := len(g.Seen) // events may arrive a little out of order
	for i > 0 && g.Seen[i-1].At > x.At {
		i--
	}
	if x.Of == "" {
		for k := i - 1; k >= 0 && g.Seen[k].At == x.At; k-- {
			if g.Seen[k].Event == x.Event && g.Seen[k].Rule == x.Rule {
				return false
			}
		}
	}
	switch {
	case c.Type == "value_count":
		i = g.join(i, &x, func(y Seen) bool { return y.Value == x.Value })
	case x.Of != "" && counts:
		i = g.join(i, &x, func(y Seen) bool { return y.Of == x.Of && y.Rule == x.Rule })
	case x.Of != "":
		// The first entry says when the finding was made, the second one that it
		// goes on. Both matter for the order.
		same := 0
		for k := len(g.Seen) - 1; k >= 0; k-- {
			if y := g.Seen[k]; y.Of == x.Of && y.Rule == x.Rule {
				same++
			}
		}
		if same > 1 {
			i = g.join(i, &x, func(y Seen) bool { return y.Of == x.Of && y.Rule == x.Rule })
		}
	}
	g.Seen = slices.Insert(g.Seen, i, x)
	if c.Type == "event_count" {
		g.Extra += x.N - 1
	}
	oldest := g.Seen[len(g.Seen)-1].At - c.Span.Milliseconds()
	drop := 0
	for drop < len(g.Seen) && g.Seen[drop].At < oldest {
		drop++
	}
	if most := max(c.AtLeast*2, maxSeen); len(g.Seen)-drop > most {
		if counts {
			drop = len(g.Seen) - most
		} else {
			g.thin(len(c.Rules))
		}
	}
	if drop > 0 {
		if c.Type == "event_count" {
			for _, y := range g.Seen[:drop] {
				g.Extra -= y.N - 1
			}
		}
		g.Seen = slices.Delete(g.Seen, 0, drop)
	}
	return true
}

// join takes the latest entry of the same kind out of the list and puts what it
// stood for into the new one, which belongs to position i.
func (g *Group) join(i int, x *Seen, same func(Seen) bool) int {
	for k := len(g.Seen) - 1; k >= 0; k-- {
		y := g.Seen[k]
		if !same(y) {
			continue
		}
		if x.First = min(x.First, y.First); x.Of == "" || x.Of != y.Of {
			x.N += y.N
		} else {
			x.N = y.N // the finding is known, it only goes on
		}
		if y.At > x.At {
			x.At, x.Event = y.At, y.Event
			i = k
		} else if k < i {
			i--
		}
		g.Extra -= y.N - 1
		g.Seen = slices.Delete(g.Seen, k, k+1)
		return i
	}
	return i
}

// thin removes one event of the most frequent kind, from the middle. Nobody can
// hide the first steps of a sequence behind a flood of others.
func (g *Group) thin(kinds int) {
	n := make([]int, kinds)
	most := 0
	for _, y := range g.Seen {
		if n[y.Rule]++; n[y.Rule] > n[most] {
			most = int(y.Rule)
		}
	}
	skip := n[most] / 2
	for i, y := range g.Seen {
		if int(y.Rule) == most {
			if skip == 0 {
				g.Seen = slices.Delete(g.Seen, i, i+1)
				return
			}
			skip--
		}
	}
}

// relieve makes room when all groups together remember too much. The rule that
// needs the most gives up its oldest groups.
func (en *Engine) relieve() {
	worst, most := "", -1
	for id, groups := range en.groups {
		n := 0
		for _, g := range groups {
			n += len(g.Seen)
		}
		if n > most {
			worst, most = id, n
		}
	}
	if r := en.set.Rule(worst); r != nil && r.Corr != nil {
		en.shrink(en.groups[worst], r.Corr.Span)
	} else {
		delete(en.groups, worst)
	}
	en.recount()
}

func (en *Engine) recount() {
	en.entries, en.values = 0, 0
	for _, groups := range en.bases {
		for _, g := range groups {
			en.values += len(g.Values)
		}
	}
	for _, groups := range en.groups {
		for _, g := range groups {
			en.entries += len(g.Seen)
		}
	}
}

func (en *Engine) titles(c *sigma.Corr, mask uint64) string {
	var out []string
	for i, ref := range c.Rules {
		if mask&(1<<i) == 0 {
			continue
		}
		name := ref
		for _, r := range en.set.rules {
			if r.ID == ref || r.Name == ref {
				name = r.Title
			}
		}
		out = append(out, name)
	}
	return strings.Join(out, ", then ")
}

func (en *Engine) unfamiliar(r *sigma.Rule, at int, s signal) (next signal, f *Finding, fired bool) {
	b := r.Base
	key, _, ok := groupKey(b.GroupBy, s.get)
	value := s.get(b.Field)
	if !ok || value == "" {
		return
	}
	groups := en.bases[r.ID]
	if groups == nil {
		groups = map[string]*Known{}
		en.bases[r.ID] = groups
	}
	now := s.at.UnixMilli()
	k := groups[key]
	if k == nil {
		if len(groups) >= maxGroups {
			en.evicted++
			return // better no judgement than a wrong one
		}
		k = &Known{Since: now, Values: map[string]int64{}}
		groups[key] = k
	}
	k.Last = max(k.Last, now)
	_, known := k.Values[value]
	if !known && len(k.Values) >= maxKnown { // forget what was not seen for the longest time
		oldest, at := "", int64(math.MaxInt64)
		for v, seen := range k.Values {
			if seen < at {
				oldest, at = v, seen
			}
		}
		delete(k.Values, oldest)
		en.values--
	} else if !known && en.values >= maxValues {
		en.evicted++
		return
	}
	if k.Values[value] = now; !known {
		en.values++
	}
	if known || now-k.Since < b.Learn.Milliseconds() || en.excused(r.ID, s.get, s.at) {
		return
	}
	usual := slices.Sorted(maps.Keys(k.Values))
	usual = slices.DeleteFunc(usual, func(v string) bool { return v == value })
	shown := strings.Join(usual[:min(len(usual), 5)], ", ")
	if len(usual) > 5 {
		shown += fmt.Sprintf(" and %d more", len(usual)-5)
	}
	reason := fmt.Sprintf("%s = %s was not seen here in %s of watching. Usual: %s", b.Field, event.Clip(value, 120), word(time.Duration(now-k.Since)*time.Millisecond), shown)
	ent := entities(r, s.get)
	ent[b.Field] = value
	next = signal{rule: at, at: s.at, since: s.at, get: s.get, events: s.events, n: 1, lag: s.lag}
	if r.Quiet {
		return next, nil, true
	}
	openKey := r.ID + "\x00" + key + value
	out, tell := en.reportAs(openKey, r, s, ent, quietTime, 1, func() string { return reason }, s.at)
	if tell {
		f = &out
	}
	next.of = en.open[openKey].F.ID
	return next, f, true
}

func (en *Engine) volume(r *sigma.Rule, at int, s signal) (next signal, f *Finding, fired bool) {
	b := r.Base
	key, _, ok := groupKey(b.GroupBy, s.get)
	if !ok {
		return
	}
	groups := en.volumes[r.ID]
	if groups == nil {
		groups = map[string]*Volume{}
		en.volumes[r.ID] = groups
	}
	step := b.Bucket.Milliseconds()
	now := s.at.UnixMilli()
	bucket := now / step
	v := groups[key]
	if v == nil {
		if len(groups) >= maxGroups {
			en.evicted++
			return
		}
		v = &Volume{Since: now, Bucket: bucket}
		groups[key] = v
	}
	if bucket < v.Bucket {
		return // too late to count
	}
	if bucket > v.Bucket {
		perDay := float64(24 * time.Hour / b.Bucket)
		limit, _, _ := v.expected(b, v.Bucket*step)
		v.learn(v.Bucket*step, min(float64(v.Count), max(limit, float64(b.Minimum))), perDay)
		// Quiet buckets belong to the habit as well. After a long pause a day of
		// them is enough.
		for i := max(v.Bucket+1, bucket-int64(perDay)); i < bucket; i++ {
			v.learn(i*step, 0, perDay)
		}
		v.Bucket, v.Count, v.Alarm = bucket, 0, false
	}
	v.Count += s.n
	limit, usual, ready := v.expected(b, now)
	if !ready || now-v.Since < b.Learn.Milliseconds() || v.Count < b.Minimum || float64(v.Count) <= limit {
		return
	}
	openKey := r.ID + "\x00" + key
	if v.Alarm {
		if o := en.open[openKey]; o != nil {
			en.extend(o, s)
			return signal{rule: at, at: s.at, since: o.F.First, get: s.get, events: s.events, n: 1, of: o.F.ID, again: true, lag: s.lag}, nil, true
		}
		return
	}
	v.Alarm = true
	if en.excused(r.ID, s.get, s.at) {
		return
	}
	reason := fmt.Sprintf("%d events within %s, usual at this time are %.0f, and more than %.0f are rare", v.Count, word(b.Bucket), usual, limit)
	next = signal{rule: at, at: s.at, since: time.UnixMilli(bucket * step).UTC(), get: s.get, events: s.events, n: 1, lag: s.lag}
	if r.Quiet {
		return next, nil, true
	}
	out, tell := en.reportAs(openKey, r, s, entities(r, s.get), quietTime, v.Count, func() string { return reason }, next.since)
	if tell {
		f = &out
	}
	next.of = en.open[openKey].F.ID
	return next, f, true
}

func (v *Volume) learn(at int64, x, perDay float64) {
	v.All.add(x, 1/(7*perDay))
	h := time.UnixMilli(at).UTC().Hour()
	v.Hour[h].add(x, 1/(14*perDay/24))
}

// expected returns the limit for a bucket and its usual size. The hour of the
// day counts as soon as it was seen on about two days.
func (v *Volume) expected(b *sigma.Base, at int64) (limit, usual float64, ready bool) {
	m := &v.All
	if h := &v.Hour[time.UnixMilli(at).UTC().Hour()]; h.N >= int(2*time.Hour/b.Bucket) {
		m = h
	}
	return m.Avg + b.Factor*m.deviation(), m.Avg, v.All.N >= 12
}

// --- findings

func entities(r *sigma.Rule, get func(string) string) map[string]string {
	names := r.Entity
	if len(names) == 0 {
		names = []string{"source.ip", "user.name", "host.name"}
	}
	out := make(map[string]string, len(names)+2)
	for _, n := range names {
		if v := get(n); v != "" {
			out[n] = v
		}
	}
	return out
}

// context adds who and where to a finding, also when they do not tell it apart
// from others.
var context = []string{"source.ip", "user.name", "host.name", "destination.ip", "user.target.name", "process.name", "container.name", "kubernetes.namespace"}

func (en *Engine) report(r *sigma.Rule, s signal, ent map[string]string, quiet time.Duration, count int, reason string) (Finding, bool) {
	names := slices.Sorted(maps.Keys(ent))
	var b strings.Builder
	b.WriteString(r.ID)
	for _, n := range names {
		b.WriteByte(0)
		b.WriteString(ent[n])
	}
	return en.reportAs(b.String(), r, s, ent, quiet, count, func() string { return reason }, s.at)
}

func (en *Engine) reportAs(key string, r *sigma.Rule, s signal, ent map[string]string, quiet time.Duration, count int, reason func() string, first time.Time) (Finding, bool) {
	if o := en.open[key]; o != nil && s.at.UnixMilli()-o.F.Last.UnixMilli() <= o.Quiet {
		f, tell := en.extend(o, s)
		if o.Hidden && !r.Muted { // switched on again while it goes on: this is news
			f, tell, o.Hidden = o.tell(), true, false
			f.New = true
		}
		if tell && r.Kind == sigma.Correlation {
			o.F.Reason = reason()
			f.Reason = o.F.Reason
		}
		return f, tell && !r.Muted
	}
	if len(en.open) >= maxOpen {
		en.shrinkOpen()
	}
	for _, n := range context {
		if _, ok := ent[n]; !ok {
			if v := s.get(n); v != "" {
				ent[n] = v
			}
		}
	}
	f := Finding{ID: "A" + event.Key(first, r.ID, key), Rule: r, First: first.UTC(), Last: s.at.UTC(), Count: count, Entities: ent, Events: slices.Clone(s.events), Confidence: r.Confidence, Reason: reason(), New: true}
	en.open[key] = &Open{F: f, RuleID: r.ID, Quiet: quiet.Milliseconds(), Used: en.clock.UnixMilli(), Told: count, Hidden: r.Muted}
	return f, !r.Muted
}

// extend adds an event to an open finding. It is told again when it has grown
// by half, otherwise with the next sweep, so that a flood of events does not
// become a flood of updates.
func (en *Engine) extend(o *Open, s signal) (Finding, bool) {
	f := &o.F
	en.prolong(o, s)
	fresh := false
	for _, id := range s.events {
		if slices.Contains(f.Events, id) {
			continue
		}
		fresh = true
		if len(f.Events) >= maxSamples { // keep the first half, renew the second
			copy(f.Events[maxSamples/2:], f.Events[maxSamples/2+1:])
			f.Events = f.Events[:maxSamples-1]
		}
		f.Events = append(f.Events, id)
	}
	if fresh { // not when it is delivered twice, or arrives through two rules
		f.Count += s.n
	}
	if f.Count > o.Told+o.Told/2+1 {
		return o.tell(), true
	}
	return Finding{}, false
}

// prolong notes that what a finding is about still goes on, without counting
// anything.
func (en *Engine) prolong(o *Open, s signal) {
	if s.at.After(o.F.Last) {
		o.F.Last = s.at.UTC()
	}
	o.F.New, o.Dirty, o.Used = false, true, en.clock.UnixMilli()
}

func (o *Open) tell() Finding {
	o.Told, o.Dirty = o.F.Count, false
	f := o.F
	f.Events = slices.Clone(f.Events)
	f.Entities = maps.Clone(f.Entities)
	return f
}

// Flush reports everything that has changed since it was last told.
func (en *Engine) Flush() []Finding {
	var out []Finding
	for _, o := range en.open {
		if o.Dirty && !o.Hidden && !o.F.Rule.Muted {
			out = append(out, o.tell())
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// sweep forgets what is over and reports pending changes. It goes by the time
// of arrival. The time inside of an event is that of a clock which may be wrong,
// and the wrong clock of one machine must not make the engine forget what
// happens on the others.
func (en *Engine) sweep() []Finding {
	out := en.Flush()
	en.swept = en.clock
	now := en.clock.UnixMilli()
	for k, o := range en.open {
		if now-o.Used > o.Quiet+grace.Milliseconds() {
			delete(en.open, k)
		}
	}
	for id, groups := range en.groups {
		r := en.set.Rule(id)
		if r == nil || r.Corr == nil {
			delete(en.groups, id)
			continue
		}
		oldest := now - (r.Corr.Span + grace).Milliseconds()
		for k, g := range groups {
			if len(g.Seen) == 0 || g.Used < oldest {
				delete(groups, k)
			}
		}
	}
	en.recount()
	for _, groups := range en.bases {
		for k, g := range groups {
			if now-g.Last > forget.Milliseconds() {
				delete(groups, k)
				continue
			}
			for v, at := range g.Values {
				if now-at > forget.Milliseconds() {
					delete(g.Values, v)
				}
			}
		}
	}
	for id, groups := range en.volumes {
		if r := en.set.Rule(id); r != nil && r.Base != nil {
			for k, g := range groups {
				if now-g.Bucket*r.Base.Bucket.Milliseconds() > forget.Milliseconds() {
					delete(groups, k)
				}
			}
		}
	}
	return out
}

// shrink makes room when a rule follows too many groups at once. Groups that
// are only kept for events that come late go first, and are no loss.
func (en *Engine) shrink(groups map[string]*Group, span time.Duration) {
	type aged struct {
		key string
		at  int64
	}
	all := make([]aged, 0, len(groups))
	for k, g := range groups {
		at := g.Used
		if len(g.Seen) == 0 {
			at = 0
		}
		all = append(all, aged{k, at})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].at < all[j].at })
	limit := en.clock.Add(-span).UnixMilli()
	for i, a := range all {
		if a.at >= limit {
			if i >= len(all)/5 {
				break
			}
			en.evicted++
		}
		delete(groups, a.key)
	}
}

func (en *Engine) shrinkOpen() {
	keys := slices.SortedFunc(maps.Keys(en.open), func(a, b string) int { return cmp.Compare(en.open[a].Used, en.open[b].Used) })
	for _, k := range keys[:len(keys)/10+1] {
		delete(en.open, k)
		en.evicted++
	}
}

// --- saving

type saved struct {
	Version   int
	Hashes    map[string]string
	Groups    map[string]map[string]*Group
	Bases     map[string]map[string]*Known
	Volumes   map[string]map[string]*Volume
	Open      map[string]*Open
	Watermark time.Time // the clock; the name is from the first version
	Evicted   uint64
}

// Save writes the memory, so that a restart continues where it stopped.
func (en *Engine) Save() ([]byte, error) {
	open := make(map[string]*Open, len(en.open))
	for k, o := range en.open {
		c := *o
		c.F.Rule = nil
		open[k] = &c
	}
	var b bytes.Buffer
	err := gob.NewEncoder(&b).Encode(saved{1, en.hashes, en.groups, en.bases, en.volumes, open, en.clock, en.evicted})
	return b.Bytes(), err
}

// Restore reads what Save has written. The state of rules that have changed
// since is left out.
func (en *Engine) Restore(b []byte) error {
	var s saved
	if err := gob.NewDecoder(bytes.NewReader(b)).Decode(&s); err != nil {
		return err
	}
	if s.Version != 1 {
		return fmt.Errorf("the state has version %d", s.Version)
	}
	for _, m := range []any{&s.Groups, &s.Bases, &s.Volumes, &s.Open, &s.Hashes} { // gob leaves empty maps out
		switch m := m.(type) {
		case *map[string]map[string]*Group:
			if *m == nil {
				*m = map[string]map[string]*Group{}
			}
		case *map[string]map[string]*Known:
			if *m == nil {
				*m = map[string]map[string]*Known{}
			}
		case *map[string]map[string]*Volume:
			if *m == nil {
				*m = map[string]map[string]*Volume{}
			}
		case *map[string]*Open:
			if *m == nil {
				*m = map[string]*Open{}
			}
		case *map[string]string:
			if *m == nil {
				*m = map[string]string{}
			}
		}
	}
	for _, g := range s.Bases {
		for _, k := range g {
			if k.Values == nil {
				k.Values = map[string]int64{}
			}
		}
	}
	// The first version did not note when something arrived.
	used := s.Watermark.UnixMilli()
	for _, groups := range s.Groups {
		for _, g := range groups {
			g.Used = cmp.Or(g.Used, used)
		}
	}
	for _, o := range s.Open {
		o.Used = cmp.Or(o.Used, used)
	}
	en.groups, en.bases, en.volumes, en.open, en.hashes, en.clock, en.evicted = s.Groups, s.Bases, s.Volumes, s.Open, s.Hashes, s.Watermark, s.Evicted
	en.adopt(en.set)
	en.recount()
	return nil
}

// --- words

func reasonSingle(r *sigma.Rule, get func(string) string) string {
	var parts []string
	for _, f := range r.Required() {
		if v := get(f); v != "" && len(parts) < 4 {
			parts = append(parts, f+" = "+event.Clip(v, 160))
		}
	}
	return strings.Join(parts, ", ")
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

func word(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%d days", int(d/(24*time.Hour)))
	case d >= 2*time.Hour:
		return fmt.Sprintf("%d hours", int(d/time.Hour))
	case d >= 2*time.Minute:
		return fmt.Sprintf("%d minutes", int(d/time.Minute))
	}
	return fmt.Sprintf("%d seconds", int(d/time.Second))
}

// fits compares a value with a pattern of an exception.
func fits(want, have string) bool {
	if have == "" {
		return false
	}
	if strings.Contains(want, "/") {
		if in, ok := inNetwork(want, have); ok {
			return in
		}
	}
	if strings.EqualFold(want, have) {
		return true
	}
	if !strings.Contains(want, "*") {
		return false
	}
	// path.Match treats "/" specially, which values do not.
	esc := strings.NewReplacer("/", "\x01", `\`, `\\`, "[", `\[`, "?", `\?`)
	ok, _ := path.Match(strings.ToLower(esc.Replace(want)), strings.ToLower(strings.ReplaceAll(have, "/", "\x01")))
	return ok
}
