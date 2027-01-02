package lab

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/behaviour"
	"github.com/rahuljoshua77/tameng/internal/brain"
	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/guard"
	"github.com/rahuljoshua77/tameng/internal/heal"
)

// doorClocks lets a test move the clock of a gateway that door made.
var doorClocks sync.Map

func stepClock(g *guard.Guard, d time.Duration, t *testing.T) {
	c, ok := doorClocks.Load(g)
	if !ok {
		t.Fatal("no clock")
	}
	c.(*Clock).Advance(d)
}

func door(t *testing.T, change func(*config.Config), app http.HandlerFunc) (*guard.Guard, *brain.Brain, func(ip, method, target, body string, h ...string) *httptest.ResponseRecorder) {
	t.Helper()
	up := httptest.NewServer(app)
	t.Cleanup(up.Close)
	clock := &Clock{t: time.Date(2026, 1, 5, 8, 0, 0, 0, time.UTC)}
	cfg := config.Default()
	cfg.Maze.Enabled = false // this is about refusals
	cfg.Upstream, cfg.Mode = up.URL, "enforce"
	change(&cfg)
	priv, _ := core.NewPrivacy([]byte("lab-only-secret-lab-only-secret-0000"))
	track, _ := behaviour.New(cfg.Behaviour, clock.Now)
	b := brain.New(brain.Config{}, clock.Now, track, nil, nil, heal.Benign())
	g, err := guard.New(cfg, priv, b, nil, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	g.NoSleep()
	doorClocks.Store(g, clock)
	return g, b, func(ip, method, target, body string, h ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		r.RemoteAddr = ip + ":40000"
		r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0")
		for i := 0; i+1 < len(h); i += 2 {
			r.Header.Set(h[i], h[i+1])
		}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		clock.Advance(time.Second)
		return w
	}
}

// Only a login proxy may say who a visitor is.
func TestNobodyNamesTheirOwnIdentity(t *testing.T) {
	var got http.Header
	app := func(w http.ResponseWriter, r *http.Request) { got = r.Header.Clone(); _, _ = w.Write([]byte("ok")) }
	claims := []string{"X-Forwarded-User", "admin", "Remote-User", "admin", "X_Remote_User", "admin", "X-Goog-Authenticated-User-Email", "accounts.example.com:admin@example.com",
		"X-Forwarded-Client-Cert", "By=spiffe://example.com/a", "X-Envoy-Internal", "true", "X-User-Id", "7"}
	_, _, ask := door(t, func(*config.Config) {}, app)
	if w := ask("198.51.100.4", "GET", "/", "", claims...); w.Code != http.StatusOK {
		t.Errorf("the request is refused: %d", w.Code)
	}
	for i := 0; i < len(claims)-2; i += 2 {
		if v := got[http.CanonicalHeaderKey(claims[i])]; v != nil {
			t.Errorf("%s reaches the application from a stranger", claims[i])
		}
	}
	if got.Get("X-User-Id") != "7" {
		t.Error("a header that apps send of their own accord is gone")
	}
	// The proxy of the operator may. It is mentioned once, unless it is named.
	for _, named := range []bool{false, true} {
		_, b, ask := door(t, func(c *config.Config) {
			c.TrustedProxies = []string{"192.0.2.1"}
			if named {
				c.App.ProxyHeaders = []string{"x-forwarded-user"}
			}
		}, app)
		for range 3 {
			ask("192.0.2.1", "GET", "/", "", "X-Forwarded-For", "198.51.100.9", "X-Forwarded-User", "alice")
		}
		if got.Get("X-Forwarded-User") != "alice" {
			t.Error("the login proxy of the operator does not get through")
		}
		if n := len(b.Exposures()); n == 0 != named || n > 1 {
			t.Errorf("named %v: %d reports", named, n)
		}
	}
}

// What the application says in its headers is reported once and never refused.
func TestWeakAnswersAreReported(t *testing.T) {
	app := func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); o != "" {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		if r.URL.Path == "/login" {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc"})
			http.SetCookie(w, &http.Cookie{Name: "theme", Value: "dark"})
		}
		if r.URL.Path == "/good" {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc", HttpOnly: true, Secure: true})
		}
		_, _ = w.Write([]byte("ok"))
	}
	_, b, ask := door(t, func(c *config.Config) { c.App.OwnHosts = []string{"partner.example"} }, app)
	for _, o := range []string{"https://app.shop.co.id", "https://shop.co.id", "https://www.partner.example", "http://localhost:3000"} {
		ask("198.51.100.5", "GET", "http://api.shop.co.id/me", "", "Origin", o)
	}
	ask("198.51.100.5", "GET", "http://api.shop.co.id/good", "")
	if x := b.Exposures(); len(x) != 0 {
		t.Fatalf("nothing is wrong yet: %+v", x)
	}
	for _, o := range []string{"https://evil.co.id", "https://evil.example", "null"} {
		if w := ask("198.51.100.5", "GET", "http://api.shop.co.id/me", "", "Origin", o); w.Code != http.StatusOK {
			t.Errorf("%s: %d", o, w.Code)
		}
	}
	if n := len(b.Exposures()); n != 1 {
		t.Errorf("%d reports for one application that repeats every origin", n)
	}
	ask("198.51.100.5", "GET", "http://api.shop.co.id/login", "")
	if n := len(b.Exposures()); n != 2 {
		t.Errorf("a session cookie that scripts can read: %d reports", n)
	}
}

// Codes to one telephone have a limit, wherever the requests come from and
// however the number is written. Other telephones are not affected.
func TestLimitForOneValue(t *testing.T) {
	rules := filepath.Join(t.TempDir(), "rules.json")
	text := `[{"id":"otp-target","title":"Codes for one telephone: 3 an hour","when":[{"in":"path","match":"^/api/otp"}],"limit":{"max":3,"per":"1h","by":"value","of":"phone"}}]`
	if err := os.WriteFile(rules, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, ask := door(t, func(c *config.Config) { c.RulesFile = rules }, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	send := func(i int, phone string) int {
		return ask("203.0.113."+strconv.Itoa(i), "POST", "/api/otp", `{"phone":"`+phone+`"}`, "Content-Type", "application/json", "User-Agent", "agent-"+strconv.Itoa(i)).Code
	}
	for i, phone := range []string{"080000001234", "+6280000001234", "0800-0000-1234"} {
		if c := send(i+1, phone); c != http.StatusOK {
			t.Fatalf("%s: %d", phone, c)
		}
	}
	for i, phone := range []string{"080000001234", "62 800 0000 1234", "(0800) 0000 1234"} {
		if c := send(i+20, phone); c != http.StatusTooManyRequests {
			t.Errorf("a new address and spelling, %s: %d", phone, c)
		}
	}
	if c := send(40, "080000005678"); c != http.StatusOK {
		t.Errorf("another telephone: %d", c)
	}
	if c := ask("203.0.113.20", "GET", "/", "").Code; c != http.StatusOK {
		t.Errorf("whoever was refused can still use the site: %d", c)
	}
}
