package api

import (
	"fmt"
	"testing"
	"time"
)

func TestAFullTableTurnsNobodyAway(t *testing.T) {
	var l limiter
	l.init(10.0/60, 10)
	now := time.Now()
	for i := range 3 * maxBuckets {
		l.allow(fmt.Sprint("flood", i), now.Add(time.Duration(i)*time.Microsecond))
	}
	if !l.allow("somebody", now.Add(time.Second)) {
		t.Error("a new address is refused because others are many")
	}
	if len(l.have) > maxBuckets {
		t.Errorf("%d addresses are remembered", len(l.have))
	}
	var g guesses
	g.init()
	for i := range maxTries + 500 {
		g.failed(fmt.Sprint("name", i), "203.0.113.9", now.Add(time.Duration(i)*time.Microsecond))
	}
	if len(g.tried) > maxTries {
		t.Errorf("%d attempts are remembered", len(g.tried))
	}
}

func TestWaitingGrowsAndEnds(t *testing.T) {
	var g guesses
	g.init()
	now := time.Now()
	var waits []time.Duration
	for range 13 {
		g.failed("Alice", "2001:db8::1", now)
		d := g.wait("alice", "2001:db8::ffff", now) // the same network
		waits = append(waits, d)
		now = now.Add(d)
	}
	want := []time.Duration{0, 0, 0, 0, 30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute, 15 * time.Minute, 15 * time.Minute, 15 * time.Minute}
	if fmt.Sprint(waits) != fmt.Sprint(want) {
		t.Errorf("%v", waits)
	}
	now = now.Add(2 * forgetTries)
	g.failed("alice", "2001:db8::1", now)
	if d := g.wait("alice", "2001:db8::1", now); d != 0 {
		t.Errorf("one mistake after two hours: wait %v", d)
	}
}
