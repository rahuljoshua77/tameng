package platform

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/wire"
)

// The server fails, comes back, and has then received everything exactly once.
// What it had blocked before stays blocked while it is away.
func TestServerIsAway(t *testing.T) {
	var mu sync.Mutex
	away, seen, tries := true, map[string]int{}, map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer k" {
			w.WriteHeader(401)
			return
		}
		if r.Method == "GET" {
			if away {
				_ = json.NewEncoder(w).Encode(wire.Decisions{Full: true, Last: 4, Items: []wire.Decision{{Kind: "ip", Value: "203.0.113.5", Active: true}, {Kind: "network", Value: "2001:db8::/48", Active: true, Until: time.Now().Add(time.Hour)}, {Kind: "ip", Value: "203.0.113.6", Active: true, Until: time.Now().Add(-time.Minute)}, {Kind: "user", Value: "alice", Active: true}}})
			} else {
				w.WriteHeader(503)
			}
			return
		}
		id := r.Header.Get("Idempotency-Key")
		if tries[id]++; away {
			w.WriteHeader(502)
			return
		}
		z, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		b, _ := io.ReadAll(z)
		for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			var x struct{ Reference string }
			if err := json.Unmarshal([]byte(l), &x); err != nil {
				t.Error(err)
			}
			seen[x.Reference]++
		}
	}))
	defer srv.Close()
	c := Config{URL: srv.URL, Send: "findings", Block: true, Key: "k"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	l := New(c)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); l.Run(ctx) }()
	l.Send(Request{Reference: "ordinary", Decision: "allow"})
	l.Send(Request{Reference: "one", Decision: "block", Attack: "sqli"})
	l.Send(Request{Reference: "two", Decision: "block", Attack: "xss"})
	wait := func(what string, f func() bool) {
		t.Helper()
		for range 300 {
			if f() {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("waited in vain for %s", what)
	}
	blocked := func(ip string) bool { _, yes := l.Blocked(netip.MustParseAddr(ip)); return yes }
	wait("the decisions", func() bool { return blocked("203.0.113.5") })
	if !blocked("::ffff:203.0.113.5") || !blocked("2001:db8::1") || blocked("203.0.113.6") || blocked("203.0.113.7") {
		t.Error("the decisions are not applied as they were made")
	}
	wait("the second try", func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, n := range tries {
			if n > 1 {
				away = false
				return true
			}
		}
		return false
	})
	wait("the delivery", func() bool { return l.Sent.Load() == 2 })
	if !blocked("203.0.113.5") {
		t.Error("a block is gone because the server cannot be asked")
	}
	l.Send(Request{Reference: "last", Decision: "block"})
	cancel() // what waits is still delivered at the end
	<-done
	mu.Lock()
	defer mu.Unlock()
	if len(tries) != 2 || seen["one"] != 1 || seen["two"] != 1 || seen["last"] != 1 || seen["ordinary"] != 0 || l.Lost.Load() != 0 {
		t.Errorf("tries %v, seen %v, lost %d", tries, seen, l.Lost.Load())
	}
}

func TestConfig(t *testing.T) {
	for _, c := range []Config{
		{URL: "http://soc.example.com", Send: "all", Key: "k"}, // would send the key in the clear
		{URL: "https://soc.example.com/path", Send: "all", Key: "k"},
		{URL: "https://soc.example.com", Send: "some", Key: "k"},
		{URL: "https://soc.example.com", Send: "all"},
		{URL: "https://soc.example.com", Send: "all", Key: "k", Fingerprint: "zz"},
		{URL: "soc.example.com", Send: "all", Key: "k"},
	} {
		if c.Validate() == nil {
			t.Errorf("%+v was accepted", c)
		}
	}
	if err := (&Config{}).Validate(); err != nil {
		t.Error(err)
	}
	if New(Config{}) != nil {
		t.Error("a link without a server")
	}
	var none *Link
	none.Send(Request{}) // no server: nothing happens
	none.Run(context.Background())
}
