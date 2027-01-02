package lab

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/behaviour"
	"github.com/rahuljoshua77/tameng/internal/brain"
	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/guard"
	"github.com/rahuljoshua77/tameng/internal/heal"
)

// Rules and lists change while the gateway runs, and a broken file changes
// nothing.
func TestFilesAreFollowedWhileRunning(t *testing.T) {
	dir := t.TempDir()
	rules, list := filepath.Join(dir, "rules.json"), filepath.Join(dir, "list.txt")
	stamp := time.Now().Add(-time.Hour)
	write := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		stamp = stamp.Add(time.Minute)
		if err := os.Chtimes(path, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	write(rules, `[{"id":"old-api","title":"No longer used","when":[{"in":"path","match":"^/old-api/"}]}]`)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	defer up.Close()
	cfg := config.Default()
	cfg.Maze.Enabled = false
	cfg.Upstream, cfg.Mode, cfg.RulesFile, cfg.SuspectLists = up.URL, "enforce", rules, []string{list} // the list does not exist yet
	priv, _ := core.NewPrivacy([]byte("lab-only-secret-lab-only-secret-0000"))
	track, _ := behaviour.New(cfg.Behaviour, time.Now)
	b := brain.New(brain.Config{}, time.Now, track, nil, nil, heal.Benign())
	g, err := guard.New(cfg, priv, b, nil, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	ask := func(ip, target string) int {
		n++
		r := httptest.NewRequest("GET", target, nil)
		r.RemoteAddr = ip + ":40000"
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		return w.Code
	}
	const listed, other = "198.51.100.7", "198.51.100.8"
	if c := ask("198.51.100.20", "/old-api/x"); c != http.StatusForbidden {
		t.Errorf("own rule: %d", c)
	}
	write(rules, `[{"id":"broken"`)
	g.Refresh()
	if c := ask("198.51.100.21", "/old-api/x"); c != http.StatusForbidden {
		t.Errorf("a broken file removed the rules: %d", c)
	}
	if _, f := g.Feeds(); len(f) != 2 || f[0].Problem == "" || f[1].Problem == "" {
		t.Errorf("problems are not reported: %+v", f)
	}
	write(rules, `[]`)
	g.Refresh()
	if c := ask("198.51.100.22", "/old-api/x"); c != http.StatusOK {
		t.Errorf("a removed rule still refuses: %d", c)
	}

	// Being listed disturbs nobody, but it tips a doubtful request over.
	const doubtful = "/?sort=1%20order%20by%205"
	if c := ask(other, doubtful); c != http.StatusOK {
		t.Fatalf("the doubtful request alone is refused: %d", c)
	}
	write(list, listed+"\n")
	g.Refresh()
	for range 30 {
		if c := ask(listed, "/"); c != http.StatusOK {
			t.Fatalf("an ordinary request from a listed address: %d", c)
		}
	}
	if len(b.List("", 0)) == 0 {
		t.Fatal("the doubtful request was not recorded")
	}
	if c := ask("198.51.100.7", "/?sort=1%20order%20by%205&x=java.lang.Integer"); c != http.StatusForbidden {
		t.Errorf("a doubtful request from a listed address: %d", c)
	}
	write(list, "")
	g.Refresh()
	if _, f := g.Feeds(); f[1].Problem == "" || f[1].Entries != 1 {
		t.Errorf("an empty download replaced the list: %+v", f)
	}

	// A configuration with a broken rule file is refused as a whole.
	write(rules, `[{"id":"broken"`)
	if g2, err := guard.New(cfg, priv, b, nil, time.Now); err == nil {
		t.Errorf("a gateway started with broken rules: %v", g2)
	}
}
