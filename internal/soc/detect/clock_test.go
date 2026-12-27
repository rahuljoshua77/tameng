package detect

import (
	"fmt"
	"testing"
	"time"
)

const guessing = `
title: Failed login
id: failed
name: failed
detection: {s: {outcome: failure}, condition: s}
level: informational
---
title: Brute force
id: brute
correlation: {type: event_count, rules: failed, group-by: [source.ip], timespan: 5m, condition: {gte: 10}}
level: high
`

// One machine is three hours behind. The attack hits it while the same address
// also touches a machine with a correct clock now and then.
func TestAttackOnAMachineWithASlowClock(t *testing.T) {
	for _, behind := range []time.Duration{0, 4 * time.Minute, 20 * time.Minute, 3 * time.Hour} {
		b := with(t, guessing)
		for i := range 60 {
			now := time.Duration(i) * time.Second
			if i%10 == 0 {
				b.deliver(fmt.Sprint("right", i), now, now, "outcome", "failure", "source.ip", "203.0.113.9", "host", "right")
			}
			b.deliver(fmt.Sprint("slow", i), now-behind, now, "outcome", "failure", "source.ip", "203.0.113.9", "host", "slow")
		}
		if n := len(b.fresh()); n != 1 {
			t.Errorf("%v behind: %d alerts", behind, n)
		}
	}
}

// A log of last night that is delivered at once is judged by its own times.
func TestAnOldLogIsJudgedByItsOwnTimes(t *testing.T) {
	b := with(t, guessing)
	for i := range 40 { // one failure every ten minutes
		b.deliver(fmt.Sprint("old", i), time.Duration(i-60)*10*time.Minute, time.Second, "outcome", "failure", "source.ip", "203.0.113.9")
	}
	if n := len(b.fresh()); n != 0 {
		t.Errorf("%d alerts for one failure every ten minutes", n)
	}
	for i := range 12 {
		b.deliver(fmt.Sprint("night", i), -8*time.Hour+time.Duration(i)*time.Second, time.Second, "outcome", "failure", "source.ip", "203.0.113.10")
	}
	if n := len(b.fresh()); n != 1 {
		t.Errorf("%d alerts for twelve failures in a row", n)
	}
}

const newCountry = `
title: Login
id: login
name: login
detection: {s: {outcome: success}, condition: s}
level: informational
---
title: New country
id: new-country
baseline: {type: new_value, rules: login, field: country, group-by: [user.name], learn: 7d}
level: high
`

func TestAGroupWithManyValuesIsStillJudged(t *testing.T) {
	b := with(t, newCountry)
	step := 10 * 24 * time.Hour / (maxKnown + 100)
	for i := range maxKnown + 100 {
		b.at(time.Duration(i)*step, "outcome", "success", "user.name", "u", "country", fmt.Sprintf("c%d", i))
	}
	n := len(b.fresh())
	b.at(11*24*time.Hour, "outcome", "success", "user.name", "u", "country", "never-seen")
	if len(b.fresh()) != n+1 {
		t.Error("the rule has stopped to work for this user")
	}
	if g := b.en.bases["new-country"]; len(g) != 1 || b.en.values != maxKnown {
		t.Errorf("%d values are remembered", b.en.values)
	}
	b.en.recount()
	if b.en.values != maxKnown {
		t.Errorf("counted again: %d", b.en.values)
	}
}
