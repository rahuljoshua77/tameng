package detect

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/event"
	"github.com/rahuljoshua77/tameng/internal/soc/sigma"
)

var start = time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)

type bench struct {
	t    testing.TB
	en   *Engine
	set  *Set
	n    int
	all  []Finding
	last map[string]Finding
}

func with(t testing.TB, src string) *bench {
	t.Helper()
	rules, err := sigma.Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	set, err := NewSet(rules)
	if err != nil {
		t.Fatal(err)
	}
	return &bench{t: t, en: NewEngine(set), set: set, last: map[string]Finding{}}
}

func (b *bench) at(after time.Duration, kv ...string) []Finding {
	b.n++
	e := &event.Event{ID: fmt.Sprintf("event%05d", b.n), Time: start.Add(after), Dataset: "t", Fields: map[string]string{}}
	for i := 0; i+1 < len(kv); i += 2 {
		e.Fields[kv[i]] = kv[i+1]
	}
	out := b.en.Advance(e, b.set.Match(sigma.Look(e)))
	b.all = append(b.all, out...)
	for _, f := range out {
		b.last[f.ID] = f
	}
	return out
}

func (b *bench) fresh() (out []string) {
	for _, f := range b.all {
		if f.New {
			out = append(out, f.Rule.ID)
		}
	}
	return out
}

const logins = `
title: Failed login
id: login-failed
name: failed
detection: {s: {outcome: failure}, condition: s}
level: informational
---
title: Login
id: login-ok
name: worked
detection: {s: {outcome: success}, condition: s}
level: informational
---
title: Brute force
id: brute-force
correlation: {type: event_count, rules: failed, group-by: [source.ip], timespan: 5m, condition: {gte: 5}}
level: medium
---
title: Password spraying
id: spraying
correlation: {type: value_count, rules: failed, group-by: [source.ip], timespan: 1h, condition: {field: user.name, gte: 4}}
level: high
---
title: Guessed a password
id: guessed
correlation: {type: temporal_ordered, rules: [brute-force, worked], group-by: [source.ip], timespan: 30m, generate: true}
level: critical
`

func TestCountsWithinTheWindow(t *testing.T) {
	b := with(t, logins)
	for i := range 4 {
		b.at(time.Duration(i)*time.Minute, "outcome", "failure", "source.ip", "203.0.113.9", "user.name", "a")
	}
	b.at(20*time.Minute, "outcome", "failure", "source.ip", "203.0.113.9", "user.name", "a")
	b.at(20*time.Minute, "outcome", "failure", "source.ip", "203.0.113.10", "user.name", "a")
	if len(b.all) != 0 {
		t.Fatalf("five failures in twenty minutes are not five in five: %v", b.fresh())
	}
	for i := range 40 {
		b.at(21*time.Minute+time.Duration(i)*time.Second, "outcome", "failure", "source.ip", "203.0.113.9", "user.name", "a")
	}
	b.all = append(b.all, b.en.Flush()...)
	if got := b.fresh(); !slices.Equal(got, []string{"brute-force"}) {
		t.Fatalf("one finding is expected, got %v", got)
	}
	final := b.all[len(b.all)-1]
	if final.New || final.Count != 41 || final.ID != b.all[0].ID || final.Entities["source.ip"] != "203.0.113.9" || !strings.Contains(final.Reason, "limit 5") || len(b.all) > 12 {
		t.Errorf("%d reports, the last is %+v", len(b.all), final)
	}
}

func TestCountsValues(t *testing.T) {
	b := with(t, logins)
	for i := range 8 {
		b.at(time.Duration(i)*9*time.Minute, "outcome", "failure", "source.ip", "203.0.113.9", "user.name", []string{"a", "b", "a", "c", "a", "d", "e", "f"}[i])
	}
	if got := b.fresh(); !slices.Equal(got, []string{"spraying"}) {
		t.Fatalf("%v", got)
	}
}

func TestSequence(t *testing.T) {
	b := with(t, logins)
	b.at(0, "outcome", "success", "source.ip", "203.0.113.9", "user.name", "a")
	for i := range 6 {
		b.at(time.Minute+time.Duration(i)*time.Second, "outcome", "failure", "source.ip", "203.0.113.9", "user.name", "a")
	}
	if slices.Contains(b.fresh(), "guessed") {
		t.Fatal("the login came before the failures")
	}
	b.at(2*time.Minute, "outcome", "success", "source.ip", "203.0.113.77", "user.name", "a")
	if slices.Contains(b.fresh(), "guessed") {
		t.Fatal("the login came from somebody else")
	}
	b.at(3*time.Minute, "outcome", "success", "source.ip", "203.0.113.9", "user.name", "a")
	b.at(4*time.Minute, "outcome", "success", "source.ip", "203.0.113.9", "user.name", "a")
	if got := b.fresh(); !slices.Equal(got, []string{"brute-force", "guessed"}) {
		t.Fatalf("%v", got)
	}
}

// An event that arrives a little late still counts at its place.
func TestOutOfOrder(t *testing.T) {
	b := with(t, logins)
	for _, s := range []int{10, 5, 30, 20, 25} {
		b.at(time.Duration(s)*time.Second, "outcome", "failure", "source.ip", "203.0.113.9", "user.name", "a")
	}
	if got := b.fresh(); !slices.Equal(got, []string{"brute-force"}) {
		t.Fatalf("%v", got)
	}
}

func TestSingleFindingsAreJoined(t *testing.T) {
	b := with(t, "title: Bad\nid: bad-thing\ndetection: {s: {x: '1'}, condition: s}\nlevel: high\ntameng: {entity: [host]}")
	for i := range 100 {
		b.at(time.Duration(i)*time.Second, "x", "1", "host", "a", "user.name", fmt.Sprint(i))
	}
	b.at(time.Second, "x", "1", "host", "b")
	b.at(3*time.Hour, "x", "1", "host", "a")
	if got := len(b.fresh()); got != 3 {
		t.Errorf("%d findings instead of 3: one for each host, and one after the pause", got)
	}
}

func TestExceptions(t *testing.T) {
	b := with(t, logins)
	b.en.Except([]Exception{{Rule: "login-failed", Match: map[string]string{"source.ip": "198.51.100.0/24"}}, {Rule: "*", Match: map[string]string{"user.name": "scanner-*"}, Until: start.Add(time.Hour)}})
	for i := range 10 {
		b.at(time.Duration(i)*time.Second, "outcome", "failure", "source.ip", "198.51.100.7", "user.name", "a")
		b.at(time.Duration(i)*time.Second, "outcome", "failure", "source.ip", "203.0.113.9", "user.name", "scanner-1")
	}
	if len(b.all) != 0 || b.en.Load().Excepted != 20 {
		t.Errorf("%v %+v", b.fresh(), b.en.Load())
	}
	for i := range 10 {
		b.at(2*time.Hour+time.Duration(i)*time.Second, "outcome", "failure", "source.ip", "203.0.113.9", "user.name", "scanner-1")
	}
	if len(b.fresh()) != 1 {
		t.Error("the exception has ended")
	}
}

const habits = `
title: Login
id: login
name: login
detection: {s: {outcome: success}, condition: s}
level: informational
---
title: Login from a new country
id: new-country
baseline: {type: new_value, rules: login, field: country, group-by: [user.name], learn: 7d}
level: medium
---
title: Unusual amount
id: too-many
baseline: {type: volume, rules: login, group-by: [host], bucket: 5m, learn: 2d, minimum: 30, factor: 6}
level: medium
`

func TestNewValue(t *testing.T) {
	b := with(t, habits)
	for d := range 20 {
		b.at(time.Duration(d)*24*time.Hour, "outcome", "success", "user.name", "alice", "country", []string{"ID", "SG"}[d%2])
	}
	b.at(20*24*time.Hour, "outcome", "success", "user.name", "bob", "country", "RU")
	if len(b.all) != 0 {
		t.Fatalf("nothing unusual happened: %v", b.fresh())
	}
	b.at(21*24*time.Hour, "outcome", "success", "user.name", "alice", "country", "RU")
	b.at(22*24*time.Hour, "outcome", "success", "user.name", "alice", "country", "RU")
	if len(b.fresh()) != 1 || !strings.Contains(b.all[0].Reason, "Usual: ID, SG") || b.all[0].Entities["country"] != "RU" {
		t.Errorf("%+v", b.all)
	}
}

func TestVolume(t *testing.T) {
	b := with(t, habits)
	// Five days with a daily rhythm: 20 in a bucket by day, 2 by night.
	for i := range 5 * 288 {
		at := time.Duration(i) * 5 * time.Minute
		n := 2
		if h := start.Add(at).Hour(); h >= 8 && h < 18 {
			n = 20 + i%7
		}
		for j := range n {
			b.at(at+time.Duration(j)*time.Second, "outcome", "success", "host", "web")
		}
	}
	if len(b.all) != 0 {
		t.Fatalf("the daily rhythm is not unusual: %+v", b.all[0])
	}
	night := 5*24*time.Hour + 17*time.Hour // one in the morning
	for j := range 60 {
		b.at(night+time.Duration(j)*time.Second, "outcome", "success", "host", "web")
	}
	if len(b.fresh()) != 1 {
		t.Fatalf("60 at night were not noticed: %v", b.fresh())
	}
	if r := b.all[0].Reason; !strings.Contains(r, "usual at this time are 2") {
		t.Errorf("reason: %s", r)
	}
}

func TestSavedStateContinues(t *testing.T) {
	b := with(t, logins)
	for i := range 4 {
		b.at(time.Duration(i)*time.Second, "outcome", "failure", "source.ip", "203.0.113.9", "user.name", "a")
	}
	state, err := b.en.Save()
	if err != nil {
		t.Fatal(err)
	}
	c := with(t, logins)
	if err := c.en.Restore(state); err != nil {
		t.Fatal(err)
	}
	c.n = b.n
	b.at(5*time.Second, "outcome", "failure", "source.ip", "203.0.113.9", "user.name", "a")
	c.at(5*time.Second, "outcome", "failure", "source.ip", "203.0.113.9", "user.name", "a")
	if len(c.all) != 1 || c.all[0].ID != b.all[0].ID {
		t.Errorf("after a restart: %+v", c.all)
	}
	// A changed rule starts without the old memory.
	d := with(t, strings.Replace(logins, "gte: 5", "gte: 6", 1))
	if err := d.en.Restore(state); err != nil {
		t.Fatal(err)
	}
	if len(d.en.groups["brute-force"]) != 0 || len(d.en.groups["spraying"]) == 0 {
		t.Error("only the state of the changed rule must be lost")
	}
}

func TestBadSets(t *testing.T) {
	for name, src := range map[string]string{
		"unknown reference": "title: A\nid: aaa\ncorrelation: {type: event_count, rules: nobody, group-by: [x], timespan: 1h, condition: {gte: 2}}",
		"twice":             "title: A\nid: aaa\ndetection: {s: {a: b}, condition: s}\n---\ntitle: B\nid: aaa\ndetection: {s: {a: b}, condition: s}",
		"circle":            "title: A\nid: aaa\ncorrelation: {type: event_count, rules: bbb, group-by: [x], timespan: 1h, condition: {gte: 2}}\n---\ntitle: B\nid: bbb\ncorrelation: {type: event_count, rules: aaa, group-by: [x], timespan: 1h, condition: {gte: 2}}",
	} {
		rules, err := sigma.Parse([]byte(src))
		if err != nil {
			t.Fatal(name, err)
		}
		if _, err := NewSet(rules); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// A flood of different addresses must not grow the memory without limit.
func TestMemoryIsLimited(t *testing.T) {
	b := with(t, logins)
	for i := range maxGroups + 5000 {
		b.at(time.Duration(i)*time.Millisecond, "outcome", "failure", "source.ip", fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255), "user.name", "a")
	}
	if n := len(b.en.groups["brute-force"]); n > maxGroups {
		t.Errorf("%d groups", n)
	}
	if b.en.Load().Evicted == 0 {
		t.Error("the loss must be counted")
	}
}

func BenchmarkAdvance(b *testing.B) {
	x := with(b, logins)
	e := &event.Event{ID: "x", Dataset: "t", Fields: map[string]string{"outcome": "failure", "user.name": "a"}}
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		e.Time = start.Add(time.Duration(i) * time.Millisecond)
		e.Fields["source.ip"] = fmt.Sprintf("10.0.%d.%d", i>>8&255, i&255)
		x.en.Advance(e, x.set.Match(sigma.Look(e)))
	}
}

// A flood must neither push the first step of an attack out of the memory nor
// make each event more expensive than the one before.
func TestFloodHidesNothing(t *testing.T) {
	b := with(t, `
title: A
id: step-a
name: a
detection: {s: {k: a}, condition: s}
---
title: B
id: step-b
name: b
detection: {s: {k: b}, condition: s}
---
title: C
id: step-c
name: c
detection: {s: {k: c}, condition: s}
---
title: Chain
id: chain
level: high
correlation: {type: temporal_ordered, rules: [a, b, c], group-by: [ip], timespan: 1h, generate: true}
`)
	b.at(0, "ip", "1", "k", "a")
	for i := range 5000 {
		b.at(time.Second+time.Duration(i)*time.Millisecond, "ip", "1", "k", "b")
	}
	if n := b.en.Load().Entries; n > maxSeen {
		t.Errorf("%d events are remembered for one address", n)
	}
	b.at(10*time.Second, "ip", "1", "k", "c")
	if !slices.Contains(b.fresh(), "chain") {
		t.Error("5000 repetitions of the second step have hidden the first one")
	}
}

func TestManyValuesStayCheap(t *testing.T) {
	b := with(t, `
title: Failed
id: failed
name: failed
detection: {s: {outcome: failure}, condition: s}
---
title: From many addresses
id: many
level: high
correlation: {type: value_count, rules: [failed], group-by: [user], timespan: 1h, condition: {field: ip, gte: 20}, generate: true}
`)
	for i := range 20000 {
		b.at(time.Duration(i)*time.Millisecond, "ip", fmt.Sprint(i), "user", "root", "outcome", "failure")
	}
	if n := b.en.Load().Entries; n > maxSeen {
		t.Errorf("%d addresses are remembered", n)
	}
	b.all = append(b.all, b.en.Flush()...)
	last := Finding{}
	for _, f := range b.all {
		if f.Rule.ID == "many" {
			last = f
		}
	}
	if last.Count != 20000 {
		t.Errorf("counted %d", last.Count)
	}
}

func TestAllGroupsTogetherAreLimited(t *testing.T) {
	b := with(t, `
title: Failed
id: failed
name: failed
detection: {s: {outcome: failure}, condition: s}
---
title: Many
id: many
level: high
correlation: {type: event_count, rules: [failed], group-by: [ip], timespan: 1h, condition: {gte: 50}}
`)
	b.en.limit = 1000
	for i := range 5000 {
		b.at(time.Duration(i)*time.Millisecond, "ip", fmt.Sprint(i/10), "outcome", "failure")
		if b.en.entries > 1001 {
			t.Fatalf("%d events are remembered", b.en.entries)
		}
	}
	l := b.en.Load()
	b.en.recount()
	if l.Evicted == 0 || l.Entries != b.en.entries {
		t.Errorf("%+v, counted again %d", l, b.en.entries)
	}
}
