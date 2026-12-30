package lab

import (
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

	// Off, a decoy is refused as it always was.
	off, _ := start(false)
	if code, _ := ask(off, "198.51.100.33", browser, decoy); code != http.StatusForbidden {
		t.Errorf("without the maze: %d", code)
	}
}
