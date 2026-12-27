package event

import (
	"strings"
	"testing"
	"time"
)

func TestFinish(t *testing.T) {
	now := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	e := &Event{Dataset: "x", Time: now.Add(-time.Minute), Fields: map[string]string{"source.ip": "::ffff:203.0.113.9", "destination.ip": "web-1", "long": strings.Repeat("é", MaxValue)}}
	if err := e.Finish(now); err != nil {
		t.Fatal(err)
	}
	if e.Fields["source.ip"] != "203.0.113.9" || e.Has("destination.ip") || e.Get("destination.address") != "web-1" || len(e.Fields["long"]) > MaxValue || e.Category != Other {
		t.Errorf("%+v", e)
	}
	for name, at := range map[string]time.Time{"future": now.Add(time.Hour), "ancient": now.AddDate(-3, 0, 0)} {
		e := &Event{Dataset: "x", Time: at}
		if err := e.Finish(now); err != nil || !e.Time.Equal(now) || e.Get("event.time_corrected") != "true" {
			t.Errorf("%s: %v %+v", name, err, e)
		}
	}
	many := map[string]string{}
	for i := range MaxFields + 1 {
		many[strings.Repeat("a", 1+i%100)+time.Duration(i).String()] = "x"
	}
	for name, e := range map[string]*Event{"no dataset": {}, "too many": {Dataset: "x", Fields: many}, "bad name": {Dataset: "x", Fields: map[string]string{"": "x"}}} {
		if e.Finish(now) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestKeySortsByTimeAndIsStable(t *testing.T) {
	a, b := time.UnixMilli(1000), time.UnixMilli(2000)
	if Key(a, "x", "y") != Key(a, "x", "y") || Key(a, "x", "y") == Key(a, "xy", "") || Key(a, "z") >= Key(b, "a") {
		t.Error("keys must be stable, distinct and sorted")
	}
	if !ValidKey(Key(a, "x")) || ValidKey("short") || ValidKey("has space here") {
		t.Error("ValidKey")
	}
}

func TestAddress(t *testing.T) {
	for in, want := range map[string]string{"203.0.113.9:443": "203.0.113.9", "[2001:db8::1]:443": "2001:db8::1", "fe80::1%en0": "fe80::1", " 10.0.0.1 ": "10.0.0.1", "host": "", "": "", "1.2.3": ""} {
		if got := Address(in); got != want {
			t.Errorf("Address(%q) = %q", in, got)
		}
	}
	for ip, want := range map[string]bool{"10.1.2.3": true, "127.0.0.1": true, "100.64.1.1": true, "203.0.113.9": false, "x": false} {
		if Internal(ip) != want {
			t.Errorf("Internal(%s)", ip)
		}
	}
}
