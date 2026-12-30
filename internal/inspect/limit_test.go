package inspect

import (
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
)

const limited = `[
  {"id":"login-rate","title":"Login: at most 5 a minute","when":[{"in":"path","match":"^/api/login"}],"limit":{"max":5,"per":"1m"}},
  {"id":"export-rate","title":"Export: at most 2 a minute for an address","when":[{"in":"path","match":"^/api/export"}],"limit":{"max":2,"per":"1m","by":"address"}}
]`

func TestLimitPerEndpoint(t *testing.T) {
	own, err := ParseKnown([]byte(limited))
	if err != nil {
		t.Fatal(err)
	}
	if own[0].Method != "rate-burst" || own[0].Limit.By != "client" {
		t.Fatalf("defaults: %+v %+v", own[0], own[0].Limit)
	}
	set := Compile(own)
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	l := NewLimiter(func() time.Time { return now })
	send := func(path, client, address string) []core.Signal {
		return set.AttacksBy(Parse(httptest.NewRequest("POST", path, nil), nil, false), l, client, address)
	}

	for i := 1; i <= 5; i++ {
		if s := send("/api/login", "a", "ip1"); len(s) != 0 {
			t.Fatalf("request %d of 5 is within the limit: %+v", i, s)
		}
	}
	s := send("/api/login", "a", "ip1")
	if len(s) != 1 || s[0].Rule != "known.login-rate" || s[0].Family != core.FamBehaviour || s[0].Retry < 1 || !strings.Contains(s[0].Evidence, "limit is 5") {
		t.Fatalf("sixth request: %+v", s)
	}
	if s := send("/api/login", "b", "ip2"); len(s) != 0 {
		t.Errorf("another client shares the count: %+v", s)
	}
	if s := send("/api/profile", "a", "ip1"); len(s) != 0 {
		t.Errorf("another endpoint is counted: %+v", s)
	}
	if s := set.Attacks(Parse(httptest.NewRequest("POST", "/api/login", nil), nil, false)); len(s) != 0 {
		t.Errorf("without an owner of the request, a limit never speaks: %+v", s)
	}

	// By address: a client who changes its fingerprint stays in the same count.
	send("/api/export", "c1", "ip3")
	send("/api/export", "c2", "ip3")
	if s := send("/api/export", "c3", "ip3"); len(s) != 1 {
		t.Errorf("three clients of one address: %+v", s)
	}

	// The count slides: after a full window of silence the visitor starts again.
	now = now.Add(2 * time.Minute)
	if s := send("/api/login", "a", "ip1"); len(s) != 0 {
		t.Errorf("after two quiet windows: %+v", s)
	}
}

func TestLimitIsSlidingNotFixed(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	l := NewLimiter(func() time.Time { return now })
	lim := &Limit{Max: 10, Per: "1m"}
	if err := lim.compile(); err != nil {
		t.Fatal(err)
	}
	// Ten at the end of one window and ten at the start of the next is a burst of
	// twenty within seconds, which a fixed window would let through.
	now = now.Add(55 * time.Second)
	for range 10 {
		l.Hit("r", "a", lim)
	}
	now = now.Add(10 * time.Second)
	over := false
	for range 10 {
		_, _, over = l.Hit("r", "a", lim)
	}
	if !over {
		t.Error("twenty requests within ten seconds stayed under a limit of ten a minute")
	}
}

func TestLimitIsChecked(t *testing.T) {
	for name, bad := range map[string]string{
		"no maximum":                `[{"id":"abc","title":"x","when":[{"in":"path","match":"^/login"}],"limit":{"per":"1m"}}]`,
		"no window":                 `[{"id":"abc","title":"x","when":[{"in":"path","match":"^/login"}],"limit":{"max":3}}]`,
		"a window of 0.1s":          `[{"id":"abc","title":"x","when":[{"in":"path","match":"^/login"}],"limit":{"max":3,"per":"100ms"}}]`,
		"a week":                    `[{"id":"abc","title":"x","when":[{"in":"path","match":"^/login"}],"limit":{"max":3,"per":"168h"}}]`,
		"who is a stranger":         `[{"id":"abc","title":"x","when":[{"in":"path","match":"^/login"}],"limit":{"max":3,"per":"1m","by":"everybody"}}]`,
		"a value without its field": `[{"id":"abc","title":"x","when":[{"in":"path","match":"^/login"}],"limit":{"max":3,"per":"1m","by":"value"}}]`,
		"a field without value":     `[{"id":"abc","title":"x","when":[{"in":"path","match":"^/login"}],"limit":{"max":3,"per":"1m","of":"phone"}}]`,
		"a value that blocks":       `[{"id":"abc","title":"x","confidence":0.95,"when":[{"in":"path","match":"^/login"}],"limit":{"max":3,"per":"1m","by":"value","of":"phone"}}]`,
		"off with a limit":          `[{"id":"CVE-2017-9841","off":true,"limit":{"max":3,"per":"1m"}}]`,
	} {
		if _, err := ParseKnown([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Invented visitors cannot make the limiter forget about the real ones.
func TestLimitSurvivesAFlood(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	l := NewLimiter(func() time.Time { return now })
	lim := &Limit{Max: 5, Per: "24h"}
	if err := lim.compile(); err != nil {
		t.Fatal(err)
	}
	for range 6 {
		l.Hit("r", "early", lim)
	}
	for i := range limiterRoom + 50_000 {
		l.Hit("r", "invented"+strconv.Itoa(i), lim)
	}
	if len(l.seen) > limiterRoom {
		t.Errorf("%d entries", len(l.seen))
	}
	if _, _, over := l.Hit("r", "early", lim); !over {
		t.Error("somebody over the limit was forgotten")
	}
	over := false
	for range 6 {
		_, _, over = l.Hit("r", "late", lim)
	}
	if !over {
		t.Error("nobody new is counted once the limiter is full")
	}
}
