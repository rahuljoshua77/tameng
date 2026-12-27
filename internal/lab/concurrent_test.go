package lab

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/brain"
)

// Visitors, attackers, operators and the AI loop all at once. Its purpose is to
// give the race detector something to find: go test -race -run Concurrent
func TestConcurrentTraffic(t *testing.T) {
	t.Parallel()
	l, _ := withAI(t, "malicious", "malicious", "or 1=1")
	ctx, cancel := context.WithCancel(context.Background())
	var side, traffic sync.WaitGroup
	for _, f := range []func(){
		func() { l.Brain.Step(ctx) },
		func() {
			for _, in := range l.Brain.List(brain.Open, 5) {
				_ = l.Brain.Resolve(in.ID, len(in.ID)%2 == 0)
			}
		},
		func() { l.Brain.Audit(ctx); l.Brain.Track.Stats(); l.Brain.Trust.Snapshot(); l.Brain.Patches.List() },
		func() { l.Guard.SetMode(true); l.Clock.Advance(time.Second); l.Brain.Enforce.List() },
	} {
		side.Add(1)
		go func() {
			defer side.Done()
			for ctx.Err() == nil {
				f()
				time.Sleep(time.Millisecond)
			}
		}()
	}
	for g := range 12 {
		traffic.Add(1)
		go func() {
			defer traffic.Done()
			ip, session := fmt.Sprintf("203.0.113.%d", 200+g), fmt.Sprintf("user%d", 1+g%4)
			for i := range 60 {
				switch (i + g) % 6 {
				case 0:
					l.raw(ip, session, "GET", fmt.Sprintf("/api/v1/orders/%d", 10+i), "")
				case 1:
					l.raw(ip, "", "GET", probe, "")
				case 2:
					l.raw(ip, "", "GET", "/.env", "")
				case 3:
					l.raw(ip, "", "POST", "/api/v1/login", fmt.Sprintf(`{"email":"person%d@example.com","password":"x"}`, i))
				case 4:
					l.raw(ip, session, "POST", "/api/v1/orders", `{"product_id":1,"amount":10000}`)
				default:
					l.raw(ip, session, "GET", "/products", "")
				}
			}
		}()
	}
	traffic.Wait()
	cancel()
	side.Wait()
	if n := l.Guard.Count.Failures.Load(); n != 0 {
		t.Fatalf("%d internal failures", n)
	}
}

func (l *Lab) raw(ip, session, method, target, body string) {
	h := map[string]string{"User-Agent": agents[len(ip)%4], "Accept": "application/json"}
	if body != "" {
		h["Content-Type"] = "application/json"
	}
	l.Do(ip, session, method, target, h, body)
}
