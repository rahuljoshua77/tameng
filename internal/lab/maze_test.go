package lab

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

// Only whoever gave itself away enters the maze. It is never refused there, it
// never reaches the application, and it is let out when it falls silent.
func TestMazeCatchesOnlyWhoGivesItselfAway(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("real application")) }))
	defer up.Close()
	clock := &Clock{t: time.Date(2026, 1, 5, 8, 0, 0, 0, time.UTC)}
	start := func(maze bool) (*guard.Guard, *brain.Brain) {
		cfg := config.Default()
		cfg.Upstream, cfg.Mode, cfg.DecoyPaths = up.URL, "enforce", []string{"/backup-2024-old"}
		cfg.Maze.Enabled = maze
		priv, _ := core.NewPrivacy([]byte("lab-only-secret-lab-only-secret-0000"))
		track, _ := behaviour.New(cfg.Behaviour, clock.Now)
		b := brain.New(brain.Config{}, clock.Now, track, nil, nil, heal.Benign())
		g, err := guard.New(cfg, priv, b, nil, clock.Now)
		if err != nil {
			t.Fatal(err)
		}
		g.NoSleep()
		return g, b
	}
	ask := func(g *guard.Guard, ip, ua, target string, h ...string) (int, string) {
		r := httptest.NewRequest("GET", target, nil)
		r.RemoteAddr = ip + ":40000"
		r.Header.Set("User-Agent", ua)
		r.Header.Set("Accept", "text/html")
		for i := 0; i+1 < len(h); i += 2 {
			r.Header.Set(h[i], h[i+1])
		}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	const browser = "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0"
	const decoy = "/backup-2024-old"
	g, b := start(true)

	if code, body := ask(g, "198.51.100.30", browser, "/"); code != 200 || body != "real application" {
		t.Fatalf("an ordinary visitor: %d %q", code, body)
	}
	if code, body := ask(g, "198.51.100.31", browser, decoy); code != 200 || body == "real application" {
		t.Fatalf("the visitor that opened a decoy: %d", code)
	}
	for _, p := range []string{"/", "/something/else", "/api/v3/users/1", "/admin"} {
		code, body := ask(g, "198.51.100.31", browser, p)
		if body == "real application" || code == 0 || code == http.StatusTooManyRequests {
			t.Errorf("%s: the visitor reaches the application or is refused: %d", p, code)
		}
	}
	if _, body := ask(g, "198.51.100.31", browser, "/api/v3/users/1"); !strings.Contains(body, "example.com") {
		t.Error("the records are not invented")
	}
	// A decoy credential that it takes from the maze is used inside the maze.
	_, env := ask(g, "198.51.100.31", browser, "/.env")
	key := ""
	for _, line := range strings.Split(env, "\n") {
		if v, ok := strings.CutPrefix(line, "INTERNAL_API_KEY="); ok {
			key = v
		}
	}
	if len(key) != 32 {
		t.Fatalf("no decoy credential in the file: %q", env)
	}
	if code, _ := ask(g, "198.51.100.31", browser, "/admin/users", "Authorization", "Bearer "+key); code != 200 {
		t.Errorf("the decoy credential is refused: %d", code)
	}
	proof := false
	for _, in := range b.List("", 0) {
		proof = proof || in.Methods["canary-use"] > 0
	}
	if !proof {
		t.Error("the use of the decoy credential is not an incident")
	}
	// Others are not touched.
	if code, body := ask(g, "198.51.100.30", browser, "/"); code != 200 || body != "real application" {
		t.Errorf("an ordinary visitor after the catch: %d %q", code, body)
	}
	// An assessment that the operator ordered is spared. It is refused as before.
	if code, body := ask(g, "198.51.100.32", "ARTEX-Assessment/1.0 (engagement=T-1)", decoy); code != http.StatusForbidden || body == "real application" {
		t.Errorf("a declared assessment: %d", code)
	}
	if g.Count.Trapped.Load() != 1 || g.Count.Mazed.Load() < 6 {
		t.Errorf("trapped %d, pages %d", g.Count.Trapped.Load(), g.Count.Mazed.Load())
	}
	// Many requests of one visitor at the same time: counts, remembered changes
	// and the list of visitors must hold up (run with -race).
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for k := range 25 {
				r := httptest.NewRequest("PUT", "/api/v3/users/"+strconv.Itoa(1+k%5), strings.NewReader(`{"role":"admin"}`))
				r.RemoteAddr = "198.51.100.31:40000"
				r.Header.Set("User-Agent", browser)
				r.Header.Set("Accept", "text/html")
				g.ServeHTTP(httptest.NewRecorder(), r)
				if i%2 == 0 {
					ask(g, "198.51.100.31", browser, "/api/v3/users?offset="+strconv.Itoa(k))
				}
			}
		}()
	}
	wg.Wait()
	// Silence lets it out.
	clock.Advance(2 * time.Hour)
	if code, body := ask(g, "198.51.100.31", browser, "/"); code != 200 || body != "real application" {
		t.Errorf("after two quiet hours: %d %q", code, body)
	}
	// A mistake that the operator takes back lets the visitor out at once.
	ask(g, "198.51.100.31", browser, decoy)
	if _, body := ask(g, "198.51.100.31", browser, "/"); body == "real application" {
		t.Fatal("not caught again")
	}
	for _, in := range b.List("", 0) {
		_ = b.Resolve(in.ID, false) // one that was decided before refuses
	}
	if code, body := ask(g, "198.51.100.31", browser, "/"); code != 200 || body != "real application" {
		t.Errorf("after a false positive: %d %q", code, body)
	}

	// Off, a decoy is refused as it always was.
	off, _ := start(false)
	if code, _ := ask(off, "198.51.100.33", browser, decoy); code != http.StatusForbidden {
		t.Errorf("without the maze: %d", code)
	}
}

// Another site, or a link, can make the browser of a customer send anything. That
// must never put the customer in the maze, and whatever the maze repeats must not
// run on the address of the real site.
func TestMazeCannotBeTurnedAgainstCustomers(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.env" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte("real application"))
	}))
	defer up.Close()
	clock := &Clock{t: time.Date(2026, 1, 5, 8, 0, 0, 0, time.UTC)}
	cfg := config.Default()
	cfg.Upstream, cfg.Mode, cfg.DecoyPaths, cfg.Maze.Enabled = up.URL, "enforce", []string{"/backup-2024-old"}, true
	priv, _ := core.NewPrivacy([]byte("lab-only-secret-lab-only-secret-0000"))
	track, _ := behaviour.New(cfg.Behaviour, clock.Now)
	g, err := guard.New(cfg, priv, brain.New(brain.Config{}, clock.Now, track, nil, nil, heal.Benign()), nil, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	g.NoSleep()
	ask := func(ip, method, target, body string, h ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		r.RemoteAddr = ip + ":40000"
		r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0")
		r.Header.Set("Accept", "text/html")
		for i := 0; i+1 < len(h); i += 2 {
			r.Header.Set(h[i], h[i+1])
		}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		return w
	}
	for i, h := range [][]string{
		{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "no-cors"},
		{"Sec-Fetch-Site", "none", "Sec-Fetch-Mode", "navigate"},
		{"Cookie", "session=customer"},
	} {
		ip := "198.51.100." + strconv.Itoa(50+i)
		for _, p := range []string{"/.env", "/backup-2024-old"} {
			ask(ip, "GET", p, "", h...)
		}
		if w := ask(ip, "GET", "/", ""); w.Body.String() != "real application" {
			t.Errorf("%v: a customer is in the maze", h)
		}
	}
	if n := g.Count.Trapped.Load(); n != 0 {
		t.Fatalf("%d customers were caught", n)
	}

	const bot = "198.51.100.60"
	ask(bot, "GET", "/backup-2024-old", "")
	w := ask(bot, "GET", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", "")
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(w.Body.String(), "<script>") || !strings.Contains(csp, "sandbox") || strings.Contains(csp, "allow-scripts") {
		t.Errorf("a page that repeats a script can run it: %q", csp)
	}
	// Somebody with a session who shares the address and the browser gets the real site.
	if w := ask(bot, "GET", "/", "", "Cookie", "session=neighbour"); w.Body.String() != "real application" {
		t.Error("a customer who looks like the attacker is in the maze")
	}
	if w := ask(bot, "GET", "/", "", "Authorization", "Bearer aaa.bbb.ccc"); w.Body.String() != "real application" {
		t.Error("a customer with a token who looks like the attacker is in the maze")
	}
	// Its own token, also with changed claims, keeps the attacker inside.
	var in struct{ Token string }
	_ = json.Unmarshal(ask(bot, "POST", "/api/v3/auth/login", `{"username":"admin","password":"admin"}`).Body.Bytes(), &in)
	parts := strings.Split(in.Token, ".")
	if len(parts) != 3 {
		t.Fatalf("no token from the login of the maze: %q", in.Token)
	}
	for _, token := range []string{in.Token, parts[0] + ".eyJzdWIiOiI3In0." + parts[2], "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0."} {
		if w := ask(bot, "GET", "/admin/users", "", "Authorization", "Bearer "+token); w.Code != http.StatusOK || w.Body.String() == "real application" {
			t.Errorf("the attacker got out with %s: %d", token, w.Code)
		}
	}
	// The attacker decides what is written, so what is remembered has an end.
	for i := range 300 {
		ask(bot, "PUT", "/api/v3/users/"+strconv.Itoa(1+i%40), `{"k`+strconv.Itoa(i)+`":"`+strings.Repeat("A", 90)+`","long`+strconv.Itoa(i)+`":"`+strings.Repeat("B", 5000)+`"}`)
	}
	clock.Advance(time.Minute) // so many at once are told to slow down
	if w := ask(bot, "GET", "/api/v3/users/1", ""); w.Code != http.StatusOK || w.Body.Len() > 6000 {
		t.Errorf("one record grew to %d bytes (status %d)", w.Body.Len(), w.Code)
	}
	// One address with a new name each time does not fill the maze.
	for i := range 80 {
		ask("198.51.100.61", "GET", "/backup-2024-old", "", "User-Agent", "agent-"+strconv.Itoa(i))
	}
	if n := g.Count.Trapped.Load(); n > 1+50 {
		t.Errorf("%d visitors from one address", n-1)
	}
	// Those who never come back give up the room of their address.
	clock.Advance(48 * time.Hour)
	before := g.Count.Trapped.Load()
	ask("198.51.100.61", "GET", "/backup-2024-old", "", "User-Agent", "agent-late")
	if g.Count.Trapped.Load() != before+1 {
		t.Error("visitors that left still hold the room of their address")
	}
}
