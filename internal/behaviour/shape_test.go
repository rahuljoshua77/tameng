package behaviour

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/inspect"
)

// A route that always gets JSON notices the day it gets something else, and a
// path that only ever read notices a write.
func TestRequestBuiltDifferentlyFromTheRoute(t *testing.T) {
	now := time.Date(2026, 1, 5, 8, 0, 0, 0, time.UTC)
	tr, err := New(Config{}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	visit := func(who int, method, target, ct, body string) *Visit {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		if ct != "" {
			r.Header.Set("Content-Type", ct)
		}
		ip := fmt.Sprintf("198.51.100.%d", who)
		return &Visit{Client: ip + " browser", Address: ip, Req: inspect.Parse(r, []byte(body), false)}
	}
	send := func(v *Visit) []core.Signal {
		p := tr.Before(v)
		tr.After(v, p.Route, Outcome{Status: 200})
		now = now.Add(time.Second)
		return p.Signals
	}
	has := func(sigs []core.Signal, rule string) bool {
		for _, s := range sigs {
			if s.Rule == rule {
				return true
			}
		}
		return false
	}
	for i := range 80 {
		who := 1 + i%10
		send(visit(who, "POST", "/api/orders", "application/json; charset=utf-8", `{"item":"a","qty":1}`))
		send(visit(who, "GET", fmt.Sprintf("/api/items/%d", i), "", ""))
	}

	if s := send(visit(1, "POST", "/api/orders", "application/json", `{"item":"b","qty":2}`)); has(s, "profile.content-type") {
		t.Errorf("the usual kind of body: %+v", s)
	}
	xml := `<?xml version="1.0"?><order><item>b</item></order>`
	s := send(visit(20, "POST", "/api/orders", "application/xml", xml))
	if !has(s, "profile.content-type") {
		t.Errorf("XML on a route that only gets JSON: %+v", s)
	}
	for _, x := range s {
		if x.Rule == "profile.content-type" && (x.Method != "xxe" || x.Family != core.FamProfile || x.Confidence >= .6) {
			t.Errorf("it must only be a hint: %+v", x)
		}
	}
	if !has(send(visit(20, "POST", "/api/orders", "text/plain", `{"item":"b"}`)), "profile.content-type") {
		t.Error("JSON sent as text")
	}

	if s := send(visit(1, "GET", "/api/items/5", "", "")); has(s, "profile.method-swap") {
		t.Errorf("the usual method: %+v", s)
	}
	if s := send(visit(20, "DELETE", "/api/items/5", "", "")); !has(s, "profile.method-swap") {
		t.Errorf("DELETE on a path that was only read: %+v", s)
	}
	if s := send(visit(20, "DELETE", "/api/brand-new", "", "")); has(s, "profile.method-swap") {
		t.Errorf("a path that nobody knows is not a swap: %+v", s)
	}
}
