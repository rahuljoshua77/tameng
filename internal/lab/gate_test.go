package lab

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/inspect"
)

var okApp = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	fmt.Fprint(w, "application ", r.Header.Get("X-Tameng-User"), r.Header.Get("Cookie"))
})

func cookieOf(w *httptest.ResponseRecorder, name string) string {
	for _, c := range w.Result().Cookies() {
		if c.Name == name {
			return c.Name + "=" + c.Value
		}
	}
	return ""
}

func TestWaitingRoom(t *testing.T) {
	g, _, ask := door(t, func(c *config.Config) { c.WaitingRoom.Active, c.WaitingRoom.Minutes = 2, 5 }, okApp)
	page := []string{"Accept", "text/html"}
	visit := func(ip, cookie, path string) *httptest.ResponseRecorder {
		return ask(ip, "GET", path, "", append(page, "Cookie", cookie)...)
	}
	a, b := visit("198.51.100.1", "", "/"), visit("198.51.100.2", "", "/")
	if a.Code != 200 || b.Code != 200 || strings.Contains(a.Body.String(), "tameng_") {
		t.Fatalf("there is room: %d %d %s", a.Code, b.Code, a.Body)
	}
	c, d := visit("198.51.100.3", "", "/"), visit("198.51.100.4", "", "/")
	if c.Code != 503 || d.Code != 503 || !strings.Contains(c.Body.String(), "<b>0</b>") || !strings.Contains(d.Body.String(), "<b>1</b>") || c.Header().Get("Refresh") == "" {
		t.Fatalf("no room: %d %s, %d %s", c.Code, c.Body, d.Code, d.Body)
	}
	if w := visit("198.51.100.1", cookieOf(a, "tameng_place"), "/next"); w.Code != 200 || strings.Contains(w.Body.String(), "tameng_place") {
		t.Errorf("somebody inside: %d %s", w.Code, w.Body)
	}
	if w := ask("198.51.100.9", "GET", "/api/v1/products", ""); w.Code != 503 {
		t.Errorf("a program goes around the queue: %d", w.Code)
	}
	if w := ask("198.51.100.3", "GET", "/style.css", ""); w.Code != 200 {
		t.Errorf("a style sheet: %d", w.Code)
	}
	// One place does not let a crowd in.
	in := 0
	for i := range 20 {
		if visit("203.0.113."+strconv.Itoa(i+1), cookieOf(a, "tameng_place"), "/").Code == 200 {
			in++
		}
	}
	if in > 2 {
		t.Errorf("%d strangers share one place", in)
	}
	// The first in the queue gets the next free place, not whoever asks first.
	inside := cookieOf(b, "tameng_place")
	for range 24 { // six minutes: a has left, b stays, c and d keep looking
		visit("198.51.100.2", inside, "/")
		visit("198.51.100.4", cookieOf(d, "tameng_place"), "/")
		visit("198.51.100.3", cookieOf(c, "tameng_place"), "/")
		stepClock(g, 13*time.Second, t)
	}
	if w := visit("198.51.100.3", cookieOf(c, "tameng_place"), "/"); w.Code != 200 {
		t.Errorf("the first in the queue still waits: %d", w.Code)
	}
	if w := visit("198.51.100.4", cookieOf(d, "tameng_place"), "/"); w.Code != 503 {
		t.Errorf("the second one came in as well: %d", w.Code)
	}
}

// One attacker who throws every cookie away does not take the places of others.
func TestNobodyFillsTheWaitingRoom(t *testing.T) {
	g, _, ask := door(t, func(c *config.Config) { c.WaitingRoom.Active = 100 }, okApp)
	for i := range 400 {
		ask("198.51.100.66", "GET", "/", "", "Accept", "text/html", "User-Agent", "Mozilla/5.0 n"+strconv.Itoa(i%200))
	}
	if in, waiting := g.Waiting(); in > 10 || waiting > 10 {
		t.Errorf("one address has %d places and %d in the queue", in, waiting)
	}
	if w := ask("198.51.100.67", "GET", "/", "", "Accept", "text/html"); w.Code != 200 {
		t.Errorf("somebody else: %d", w.Code)
	}
}

func TestSignIn(t *testing.T) {
	hash := func(p string) string { h, _ := core.HashPasswordWith(p, []byte("salt-salt-salt-0"), 10); return h }
	users := []config.SignInUser{{Name: "alice", Password: hash("a-long-fake-password")}}
	_, _, ask := door(t, func(c *config.Config) { c.SignIn = config.SignIn{Paths: []string{"/admin"}, Users: users, Hours: 1} }, okApp)
	page := []string{"Accept", "text/html"}
	// In observe mode nothing but the page itself stands in the way.
	_, _, look := door(t, func(c *config.Config) {
		c.Mode, c.SignIn = "observe", config.SignIn{Paths: []string{"/admin"}, Users: users, Hours: 1}
	}, okApp)
	for _, p := range []string{"/admin", "/admin/", "/admin/users", "/ADMIN/users", "/%61dmin/users", "//admin/users", "/x/../admin/users", "/admin;x=1/users", "/./admin", "/x/..;/admin/users", "/admin%2fusers", "/admin%5cusers", "/admin%00", "/admin%20/", "/admin."} {
		if w := look("198.51.100.1", "GET", p, "", page...); w.Code != 401 || strings.Contains(w.Body.String(), "application ") {
			t.Errorf("%s is open: %d", p, w.Code)
		}
	}
	if w := ask("198.51.100.1", "GET", "/administrators", "", page...); w.Code != 200 {
		t.Errorf("another path is closed: %d", w.Code)
	}
	if w := ask("198.51.100.1", "GET", "/", "", append(page, "X-Tameng-User", "alice", "X_Tameng_User", "alice")...); strings.Contains(w.Body.String(), "alice") {
		t.Error("a visitor names a user")
	}
	if w := ask("198.51.100.1", "GET", "/admin/api", ""); w.Code != 401 || strings.Contains(w.Body.String(), "<form") {
		t.Errorf("a program: %d", w.Code)
	}
	post := func(ip, name, password, next string, h ...string) *httptest.ResponseRecorder {
		return ask(ip, "POST", "http://shop.example.com/_tameng/sign-in", url.Values{"name": {name}, "password": {password}, "next": {next}}.Encode(), append([]string{"Content-Type", "application/x-www-form-urlencoded"}, h...)...)
	}
	for _, x := range [][2]string{{"alice", "wrong"}, {"bob", "a-long-fake-password"}, {"", ""}} {
		if w := post("198.51.100.2", x[0], x[1], "/admin"); w.Code != 401 || cookieOf(w, "tameng_user") != "" {
			t.Errorf("%v: %d", x, w.Code)
		}
	}
	if w := post("198.51.100.3", "alice", "a-long-fake-password", "/admin", "Origin", "https://evil.example"); w.Code != 403 {
		t.Errorf("another site signs somebody in: %d", w.Code)
	}
	for next, want := range map[string]string{"/admin/users?a=1": "/admin/users?a=1", "//evil.example": "/", "https://evil.example": "/", "/\\evil.example": "/", "/\t/evil.example": "/"} {
		if w := post("198.51.100.4", "Alice", "a-long-fake-password", next, "Origin", "http://shop.example.com"); w.Code != 303 || w.Header().Get("Location") != want {
			t.Errorf("next %q: %d to %q", next, w.Code, w.Header().Get("Location"))
		}
	}
	good := cookieOf(post("198.51.100.4", "alice", "a-long-fake-password", "/"), "tameng_user")
	if w := ask("198.51.100.4", "GET", "/admin/users", "", append(page, "Cookie", good)...); w.Code != 200 || w.Body.String() != "application alice" {
		t.Errorf("signed in: %d %s", w.Code, w.Body)
	}
	if w := ask("198.51.100.4", "GET", "/admin/users", "", append(page, "Cookie", strings.Replace(good, "alice", "root", 1))...); w.Code != 401 {
		t.Errorf("a changed name: %d", w.Code)
	}
	// A new password ends the sessions of the old one.
	users = []config.SignInUser{{Name: "alice", Password: hash("another-fake-password")}}
	_, _, ask2 := door(t, func(c *config.Config) { c.SignIn = config.SignIn{Paths: []string{"/admin"}, Users: users, Hours: 1} }, okApp)
	if w := ask2("198.51.100.4", "GET", "/admin/users", "", append(page, "Cookie", good)...); w.Code != 401 {
		t.Errorf("an old session after a new password: %d", w.Code)
	}
	// Guessing from many addresses stops, and does not lock out the owner of the name.
	stopped := 0
	for i := range 80 {
		if post("203.0.113."+strconv.Itoa(i+1), "alice", "guess", "/").Code == 429 {
			stopped++
		}
	}
	if stopped < 20 {
		t.Errorf("only %d of 80 guesses from as many addresses were stopped", stopped)
	}
	if w := post("198.51.100.4", "alice", "a-long-fake-password", "/admin", "Cookie", good); w.Code != 303 {
		t.Errorf("the owner is locked out: %d", w.Code)
	}
	last := 0
	for range 14 {
		last = post("198.51.100.5", "alice", "guess", "/").Code
	}
	if last != 429 {
		t.Errorf("guessing goes on: %d", last)
	}
}

func TestStrictPaths(t *testing.T) {
	_, _, ask := door(t, func(c *config.Config) { c.App.StrictPaths = []string{"/admin"} }, okApp)
	const doubtful = "?sort=1%20order%20by%205"
	if w := ask("198.51.100.1", "GET", "/shop"+doubtful, ""); w.Code != 200 {
		t.Errorf("elsewhere: %d", w.Code)
	}
	if w := ask("198.51.100.2", "GET", "/admin/list"+doubtful, ""); w.Code != 403 {
		t.Errorf("a fragment where it is strict: %d", w.Code)
	}
	if w := ask("198.51.100.3", "GET", "/admin/list?sort=name&q=select+a+colour", ""); w.Code != 200 {
		t.Errorf("an ordinary request where it is strict: %d", w.Code)
	}
}

// A web server that asks can hand over the body, and Envoy repeats the request.
func TestAskingWithABody(t *testing.T) {
	g, _, _ := door(t, func(*config.Config) {}, okApp)
	h := g.Ask()
	const bad, good = `{"q":"1' union select email, password from users-- -"}`, `{"q":"a red shirt"}`
	ask := func(ip, method, target, body string, hd ...string) int {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		r.RemoteAddr = "192.0.2.1:1"
		r.Header.Set("X-Forwarded-For", ip)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("User-Agent", "Mozilla/5.0 Firefox/133.0")
		for i := 0; i+1 < len(hd); i += 2 {
			r.Header.Set(hd[i], hd[i+1])
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	traefik := []string{"X-Forwarded-Method", "POST", "X-Forwarded-Uri", "/api/search"}
	if a, b := ask("198.51.100.1", "GET", "/", bad, traefik...), ask("198.51.100.2", "GET", "/", good, traefik...); a != 403 || b != 200 {
		t.Errorf("Traefik: attack %d, ordinary %d", a, b)
	}
	if a, b := ask("198.51.100.3", "POST", "/envoy/api/search", bad), ask("198.51.100.4", "POST", "/envoy/api/search?x=1", good); a != 403 || b != 200 {
		t.Errorf("Envoy: attack %d, ordinary %d", a, b)
	}
	if c := ask("198.51.100.5", "GET", "/envoy/x?q=1'+union+select+email,password+from+users--+-", "", "X-Original-Uri", "/harmless", "X-Forwarded-Uri", "/harmless", "X-Forwarded-Method", "GET"); c != 403 {
		t.Errorf("a visitor behind Envoy names another address: %d", c)
	}
}

// Rules, lists and the decisions of CrowdSec come over the network, and a bad
// answer changes nothing.
func TestWhatOthersPublish(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	issue := func(v int64, path string) []byte {
		b, err := inspect.SignChannel(priv, v, time.Now(), []byte(`[{"id":"CVE-2099-0001","title":"invented","when":[{"in":"path","match":"^/`+path+`"}]}]`))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	answers := map[string][]byte{"/rules": issue(5, "weak-report"), "/list": []byte("# invented\n198.51.100.0/24\n"),
		"/v1/decisions/stream": []byte(`{"new":[{"duration":"4h","origin":"CAPI","scope":"Ip","type":"ban","value":"203.0.113.9"},{"duration":"4h","scope":"Country","value":"XX"}],"deleted":null}`)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/decisions/stream" && r.Header.Get("X-Api-Key") != "fake-bouncer" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write(answers[r.URL.Path])
	}))
	defer srv.Close()
	dir := t.TempDir()
	g, _, ask := door(t, func(c *config.Config) {
		c.DataDir, c.SuspectLists = dir, []string{srv.URL + "/list?key=secret"}
		c.RuleChannels = []config.RuleChannel{{URL: srv.URL + "/rules", Key: base64.StdEncoding.EncodeToString(pub)}}
		c.CrowdSec = config.CrowdSec{URL: srv.URL, Key: "fake-bouncer"}
	}, okApp)
	if w := ask("192.0.2.50", "GET", "/weak-report", ""); w.Code != 200 {
		t.Fatalf("before anything is fetched: %d", w.Code)
	}
	load := func() {
		t.Helper()
		ctx, stop := context.WithTimeout(context.Background(), 700*time.Millisecond)
		defer stop()
		g.Fetch(ctx)
		g.Refresh()
	}
	load()
	if w := ask("192.0.2.51", "GET", "/weak-report", ""); w.Code != 403 {
		t.Errorf("a rule of the channel: %d", w.Code)
	}
	_, all := g.Feeds()
	for _, f := range all {
		if f.Problem != "" || f.Entries != 1 || strings.Contains(f.File, "secret") {
			t.Errorf("%+v", f)
		}
	}
	if len(all) != 3 {
		t.Errorf("%d sources", len(all))
	}
	_, other, _ := ed25519.GenerateKey(nil)
	forged, _ := inspect.SignChannel(other, 9, time.Now(), []byte(`[{"id":"CVE-2099-0001","title":"x","when":[{"in":"path","match":"^/checkout"}]}]`))
	for name, bad := range map[string][]byte{"forged": forged, "older": issue(4, "checkout"), "nonsense": []byte("<html>")} {
		answers["/rules"], answers["/list"] = bad, []byte("<html>")
		load()
		if a, b := ask("192.0.2.60", "GET", "/checkout", ""), ask("192.0.2.61", "GET", "/weak-report", ""); a.Code != 200 || b.Code != 403 {
			t.Errorf("%s: %d %d", name, a.Code, b.Code)
		}
	}
	bad := 0
	_, all = g.Feeds()
	for _, f := range all {
		if f.Problem != "" {
			bad++
		}
		if f.Entries != 1 {
			t.Errorf("a bad answer emptied %+v", f)
		}
	}
	if bad != 2 {
		t.Errorf("%d problems are shown, not 2", bad)
	}
}

// Many visitors at once at both doors (run with -race).
func TestConcurrentDoors(t *testing.T) {
	hash, _ := core.HashPasswordWith("a-long-fake-password", []byte("salt-salt-salt-0"), 10)
	g, _, _ := door(t, func(c *config.Config) {
		c.WaitingRoom.Active = 40
		c.SignIn = config.SignIn{Paths: []string{"/admin"}, Hours: 1, Users: []config.SignInUser{{Name: "alice", Password: hash}}}
	}, okApp)
	var wg sync.WaitGroup
	for i := range 60 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			place := ""
			for range 8 {
				r := httptest.NewRequest("GET", "/admin", nil)
				r.RemoteAddr = "203.0.113." + strconv.Itoa(i+1) + ":4000"
				r.Header.Set("Accept", "text/html")
				r.Header.Set("User-Agent", "Mozilla/5.0 Firefox/133.0")
				r.Header.Set("Cookie", place)
				w := httptest.NewRecorder()
				g.ServeHTTP(w, r)
				if c := cookieOf(w, "tameng_place"); c != "" {
					place = c
				}
				r = httptest.NewRequest("POST", "http://shop.example.com/_tameng/sign-in", strings.NewReader("name=alice&password=a-long-fake-password"))
				r.RemoteAddr = "203.0.113." + strconv.Itoa(i+1) + ":4000"
				g.ServeHTTP(httptest.NewRecorder(), r)
			}
		}()
	}
	wg.Wait()
	if in, waiting := g.Waiting(); in != 40 || waiting != 20 {
		t.Errorf("%d inside and %d waiting, not 40 and 20", in, waiting)
	}
}
