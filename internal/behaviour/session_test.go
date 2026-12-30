package behaviour

import (
	"net/http/httptest"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/inspect"
)

// A copied session shows in another browser and another network while the owner
// is still there. Everything that happens to honest people changes one of them.
func TestCopiedSession(t *testing.T) {
	now := time.Date(2026, 1, 5, 8, 0, 0, 0, time.UTC)
	tr, err := New(Config{}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	use := func(session string, print, net uint32, change ...func(*Visit)) bool {
		client := strconv.Itoa(int(net)) + "|" + strconv.Itoa(int(print))
		v := &Visit{Client: client, Address: "a" + strconv.Itoa(int(net)), Session: session, Print: print, Net: net, Req: inspect.Parse(httptest.NewRequest("GET", "/account", nil), nil, false)}
		for _, f := range change {
			f(v)
		}
		p := tr.Before(v)
		tr.After(v, p.Route, Outcome{Status: 200})
		now = now.Add(5 * time.Second)
		return slices.ContainsFunc(p.Signals, func(s core.Signal) bool { return s.Rule == "session.moved" })
	}
	at := func(session string, print, net uint32) {
		for range 20 {
			if use(session, print, net) {
				t.Fatalf("%s: the owner is reported", session)
			}
		}
	}
	at("copied", 1, 1)
	if !use("copied", 2, 2) || !use("copied", 2, 2) {
		t.Error("another browser in another network goes unnoticed")
	}
	if use("copied", 1, 1) {
		t.Error("the owner is reported after the theft")
	}
	at("travels", 11, 11)
	if use("travels", 11, 12) {
		t.Error("a phone that leaves the house")
	}
	at("updated", 21, 21)
	if use("updated", 22, 21) {
		t.Error("a browser after an update")
	}
	at("tomorrow", 31, 31)
	now = now.Add(time.Hour)
	if use("tomorrow", 32, 32) {
		t.Error("an hour later nobody can tell")
	}
	at("office", 41, 41)
	if use("office", 42, 42, func(v *Visit) { v.Staff = true }) {
		t.Error("a network that the operator allowed")
	}
	at("key of an app", 51, 51)
	if use("key of an app", 52, 52, func(v *Visit) { v.Token = true }) {
		t.Error("a key that an app sends for everybody")
	}
	// The server that renders the pages sends the sessions of many visitors.
	n := 0
	for i := range uint32(12) {
		s := "rendered" + strconv.Itoa(int(i))
		at(s, 100+i, 100+i)
		if use(s, 99, 99) {
			n++
		}
	}
	if n >= carrier {
		t.Errorf("a server of the application is reported for %d of 12 sessions", n)
	}
}
