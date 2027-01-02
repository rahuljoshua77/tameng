package lab

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/behaviour"
	"github.com/rahuljoshua77/tameng/internal/brain"
	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/guard"
	"github.com/rahuljoshua77/tameng/internal/heal"
)

// A rule with a limit refuses with 429 and says when to come back. It counts for
// one visitor and one endpoint only, and forgives after the window.
func TestRateLimitOfOneEndpoint(t *testing.T) {
	rules := filepath.Join(t.TempDir(), "rules.json")
	text := `[{"id":"login-rate","title":"Login: 3 a minute","when":[{"in":"path","match":"^/api/login"}],"limit":{"max":3,"per":"1m"}}]`
	if err := os.WriteFile(rules, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	defer up.Close()
	clock := &Clock{t: time.Date(2026, 1, 5, 8, 0, 0, 0, time.UTC)}
	cfg := config.Default()
	cfg.Maze.Enabled = false // this is about refusals
	cfg.Upstream, cfg.Mode, cfg.RulesFile = up.URL, "enforce", rules
	priv, _ := core.NewPrivacy([]byte("lab-only-secret-lab-only-secret-0000"))
	track, _ := behaviour.New(cfg.Behaviour, clock.Now)
	g, err := guard.New(cfg, priv, brain.New(brain.Config{}, clock.Now, track, nil, nil, heal.Benign()), nil, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	ask := func(ip, target string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", target, nil)
		r.RemoteAddr = ip + ":40000"
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		return w
	}
	const me, other = "198.51.100.20", "198.51.100.21"
	for i := 1; i <= 3; i++ {
		if w := ask(me, "/api/login"); w.Code != http.StatusOK {
			t.Fatalf("request %d of 3: %d", i, w.Code)
		}
	}
	w := ask(me, "/api/login")
	if secs, err := strconv.Atoi(w.Header().Get("Retry-After")); w.Code != http.StatusTooManyRequests || err != nil || secs < 1 || secs > 60 {
		t.Fatalf("fourth request: %d, Retry-After %q", w.Code, w.Header().Get("Retry-After"))
	}
	if w := ask(me, "/api/profile"); w.Code != http.StatusOK {
		t.Errorf("another endpoint of the same visitor: %d", w.Code)
	}
	if w := ask(other, "/api/login"); w.Code != http.StatusOK {
		t.Errorf("another visitor: %d", w.Code)
	}
	// Whoever keeps on asking stays out, but is no attacker: neither the visitor nor
	// the others behind the same address are blocked for it.
	for range 60 {
		if w := ask(me, "/api/login"); w.Code != http.StatusTooManyRequests {
			t.Fatalf("an impatient visitor: %d", w.Code)
		}
		clock.Advance(time.Second)
	}
	if w := ask(me, "/api/profile"); w.Code != http.StatusOK {
		t.Errorf("an impatient visitor is blocked everywhere: %d", w.Code)
	}
	clock.Advance(3 * time.Minute)
	if w := ask(me, "/api/login"); w.Code != http.StatusOK {
		t.Errorf("after the window: %d", w.Code)
	}
}
