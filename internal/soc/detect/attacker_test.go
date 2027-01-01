package detect

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/event"
	"github.com/rahuljoshua77/tameng/internal/soc/sigma"
)

// deliver gives the engine an event whose clock and arrival differ.
func (b *bench) deliver(id string, happened, arrived time.Duration, kv ...string) []Finding {
	e := &event.Event{ID: id, Time: start.Add(happened), Received: start.Add(arrived), Dataset: "t", Fields: map[string]string{}}
	for i := 0; i+1 < len(kv); i += 2 {
		e.Fields[kv[i]] = kv[i+1]
	}
	out := b.en.Advance(e, b.set.Match(sigma.Look(e)))
	b.all = append(b.all, out...)
	return out
}

// Guessing for hours and then getting in is one attack, however long the first
// step took. The rule for the sequence looks back 30 minutes only.
func TestLongAttackThatSucceeds(t *testing.T) {
	b := with(t, logins)
	for i := range 3 * 60 * 6 { // three hours, one try every ten seconds
		b.at(time.Duration(i)*10*time.Second, "outcome", "failure", "source.ip", "203.0.113.9", "user.name", "a")
	}
	if slices.Contains(b.fresh(), "guessed") {
		t.Fatal("nobody has logged in yet")
	}
	b.at(3*time.Hour+5*time.Second, "outcome", "success", "source.ip", "203.0.113.9", "user.name", "a")
	if got := b.fresh(); !slices.Equal(got, []string{"brute-force", "guessed"}) {
		t.Fatalf("the login after three hours of guessing was not connected with it: %v", got)
	}
	for _, f := range b.all {
		if f.Rule.ID == "guessed" && f.First.After(start.Add(time.Minute)) {
			t.Errorf("the attack began at %s, not at %s", start, f.First)
		}
	}
	// Somebody who logs in long after the guessing has ended is somebody else.
	b.at(5*time.Hour, "outcome", "success", "source.ip", "203.0.113.9", "user.name", "a")
	if got := b.fresh(); len(got) != 2 {
		t.Errorf("%v", got)
	}
}

// A finding that goes on is still one finding for the rules that count them.
func TestOngoingFindingCountsOnce(t *testing.T) {
	b := with(t, logins+`
---
title: Several attackers on one machine
id: several
correlation: {type: event_count, rules: brute-force, group-by: [host.name], timespan: 1h, condition: {gte: 3}, generate: true}
level: high
`)
	for i := range 600 {
		b.at(time.Duration(i)*5*time.Second, "outcome", "failure", "source.ip", fmt.Sprintf("203.0.113.%d", i%2), "user.name", "a", "host.name", "web-1")
	}
	if slices.Contains(b.fresh(), "several") {
		t.Fatal("two attackers are not three")
	}
	for i := range 6 {
		b.at(50*time.Minute+time.Duration(i)*time.Second, "outcome", "failure", "source.ip", "203.0.113.77", "user.name", "a", "host.name", "web-1")
	}
	if !slices.Contains(b.fresh(), "several") {
		t.Errorf("the third attacker was not counted together with the two that are still at work: %v", b.fresh())
	}
}

// One machine with a wrong clock must not make the rules forget what happens on
// all the others.
func TestFastClockBlindsNobody(t *testing.T) {
	b := with(t, logins)
	n := 0
	for s := 0; s < 600; s += 5 {
		n++
		b.deliver(fmt.Sprintf("clock%05d", n), time.Duration(s)*time.Second+9*time.Minute, time.Duration(s)*time.Second, "host.name", "fast", "source.ip", "192.0.2.1")
		if s%55 == 0 { // somebody else tries a password every 55 seconds, five in less than five minutes
			b.deliver(fmt.Sprintf("login%05d", n), time.Duration(s)*time.Second, time.Duration(s)*time.Second, "outcome", "failure", "source.ip", "203.0.113.9", "user.name", "a")
		}
	}
	if got := b.fresh(); !slices.Equal(got, []string{"brute-force"}) {
		t.Fatalf("a clock that is nine minutes fast has hidden an attack elsewhere: %v", got)
	}
}

// A machine that writes its local time, west of Greenwich, looks hours late.
// Its events belong together all the same, and to one finding.
func TestSlowClockKeepsItsFindings(t *testing.T) {
	b := with(t, logins)
	n := 0
	for s := 0; s < 1200; s += 2 {
		n++
		b.deliver(fmt.Sprintf("other%05d", n), time.Duration(s)*time.Second, time.Duration(s)*time.Second, "host.name", "right", "source.ip", "192.0.2.1")
		if s%40 == 0 {
			b.deliver(fmt.Sprintf("login%05d", n), time.Duration(s)*time.Second-5*time.Hour, time.Duration(s)*time.Second, "outcome", "failure", "source.ip", "203.0.113.9", "user.name", "a")
		}
	}
	if got := b.fresh(); !slices.Equal(got, []string{"brute-force"}) {
		t.Fatalf("one attack should be one finding: %v", got)
	}
}

// The same event delivered twice is one event.
func TestRepeatedDeliveryCountsOnce(t *testing.T) {
	b := with(t, logins)
	for range 5 {
		for i := range 3 {
			b.deliver(fmt.Sprintf("same%05d", i), time.Duration(i)*time.Second, time.Minute, "outcome", "failure", "source.ip", "203.0.113.9", "user.name", "a")
		}
	}
	if got := b.fresh(); len(got) != 0 {
		t.Fatalf("three failures that were delivered five times are not fifteen: %v", got)
	}
}

// Programs that write logs join equal lines: "message repeated 9 times".
func TestJoinedLinesCountInFull(t *testing.T) {
	b := with(t, logins)
	b.at(0, "outcome", "failure", "source.ip", "203.0.113.9", "user.name", "a")
	b.at(time.Second, "outcome", "failure", "source.ip", "203.0.113.9", "user.name", "a", "event.repeated", "9")
	if got := b.fresh(); !slices.Equal(got, []string{"brute-force"}) {
		t.Fatalf("ten failures in two lines were not recognised: %v", got)
	}
	if f := b.all[0]; f.Count != 10 {
		t.Errorf("the finding counts %d of 10 events", f.Count)
	}
	// The same while the finding is open.
	b.at(2*time.Second, "outcome", "failure", "source.ip", "203.0.113.9", "user.name", "a", "event.repeated", "20")
	if f := b.last[b.all[0].ID]; f.Count != 30 {
		t.Errorf("the finding counts %d of 30 events", f.Count)
	}
}

// A rule of an operator must not be able to stop the engine.
func TestCorrelationOfTooManyRules(t *testing.T) {
	src, refs := "", ""
	for i := range 130 {
		src += fmt.Sprintf("title: Part %d\nid: part-%d\ndetection: {s: {n: '%d'}, condition: s}\nlevel: informational\n---\n", i, i, i)
		refs += fmt.Sprintf("part-%d, ", i)
	}
	src += "title: All\nid: all\ncorrelation: {type: temporal, rules: [" + refs[:len(refs)-2] + "], group-by: [source.ip], timespan: 1h, condition: {gte: 2}}\nlevel: high\n"
	rules, err := sigma.Parse([]byte(src))
	if err != nil {
		return // refused with an explanation, which is right
	}
	set, err := NewSet(rules)
	if err != nil {
		return
	}
	b := &bench{t: t, en: NewEngine(set), set: set, last: map[string]Finding{}}
	b.at(0, "n", "0", "source.ip", "203.0.113.9")
	b.at(time.Second, "n", "129", "source.ip", "203.0.113.9") // must not panic
	if got := b.fresh(); !slices.Equal(got, []string{"all"}) {
		t.Errorf("%v", got)
	}
}

func TestCorrelationNamesARuleTwice(t *testing.T) {
	rules, err := sigma.Parse([]byte(logins + `
---
title: Twice
id: twice
correlation: {type: temporal_ordered, rules: [failed, login-failed], group-by: [source.ip], timespan: 1h}
level: high
`))
	if err == nil {
		_, err = NewSet(rules)
	}
	if err == nil {
		t.Error("a sequence of a rule and the same rule can never be complete, and nobody is told")
	}
}
