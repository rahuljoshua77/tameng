package ingest

import (
	"testing"
	"time"
)

func TestClocks(t *testing.T) {
	var s Stats
	now := time.Now()
	for i := range 200 {
		at := now.Add(time.Duration(i) * 10 * time.Second)
		s.clocks.see("fine", 2*time.Second, at)
		s.clocks.see("slow", 3*time.Hour+time.Duration(i%7)*time.Second, at)
		s.clocks.see("ahead", -2*time.Hour, at)
		s.clocks.see("history", max(0, time.Duration(100-i))*time.Hour, at) // read from the beginning
		s.clocks.see("mixed", time.Duration(i%2)*time.Hour, at)
		if i%30 == 0 {
			s.clocks.see("rare", 3*time.Hour, at)
		}
	}
	got := s.Clocks(now.Add(2000 * time.Second))
	if len(got) != 2 || got["slow"] != 3*time.Hour || got["ahead"] != -2*time.Hour {
		t.Errorf("%v", got)
	}
}

func TestShiftedRecord(t *testing.T) {
	r := Record{Source: "agent:a", Agent: "a1", Received: time.UnixMilli(1_700_000_000_000).UTC(), Shift: -90 * time.Minute, Zone: "+07:00", Data: "x"}
	got, err := decode(r.encode())
	if err != nil || got != r {
		t.Errorf("%+v %v", got, err)
	}
}
