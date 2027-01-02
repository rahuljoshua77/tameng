package lab

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/guard"
	"github.com/rahuljoshua77/tameng/internal/protect"
)

const (
	anAgent = "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0"
	aQuery  = "1' union select email, password from users-- -"
	aScript = "<p>Hello</p><script>play()</script>"
)

// guarded is a gateway with switches. Every request comes from another visitor,
// so that no refusal is a consequence of the one before.
type guarded struct {
	g   *guard.Guard
	ask func(method, target, body string) *httptest.ResponseRecorder
}

func newGuarded(t *testing.T, off protect.Settings, app http.HandlerFunc, edit func(*config.Config)) guarded {
	t.Helper()
	g, _, ask := door(t, func(c *config.Config) {
		c.DataDir, c.Protection = t.TempDir(), off
		if edit != nil {
			edit(c)
		}
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
	}, app)
	n := 0
	return guarded{g, func(method, target, body string) *httptest.ResponseRecorder {
		n++
		h := []string{"User-Agent", anAgent, "Accept", "application/json"}
		if body != "" {
			h = append(h, "Content-Type", "application/json")
		}
		return ask(fmt.Sprintf("198.51.100.%d", n), method, target, body, h...)
	}}
}

// comment sends a text in a field and returns the status.
func (x guarded) comment(text string) int {
	body, _ := json.Marshal(map[string]string{"content": text})
	return x.ask("POST", "/comments", string(body)).Code
}

func realApplication(w http.ResponseWriter, _ *http.Request) {
	_, _ = io.WriteString(w, "real application")
}

func modulesOff(ids ...string) protect.Settings { return protect.Settings{DisabledModules: ids} }
func rulesOff(ids ...string) protect.Settings   { return protect.Settings{DisabledRules: ids} }

func TestAModuleThatIsOffStopsNothingAndTheOthersGoOn(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		off           protect.Settings
		query, script int
	}{
		{modulesOff(), 403, 403},
		{modulesOff("sql-injection"), 200, 403},
		{modulesOff("xss"), 403, 200},
		{modulesOff("sql-injection", "xss"), 200, 200},
		{modulesOff("files", "logins", "graphql"), 403, 403},
	} {
		x := newGuarded(t, c.off, realApplication, nil)
		if got := x.comment(aQuery); got != c.query {
			t.Errorf("off %v: SQL injection gets %d, want %d", c.off.DisabledModules, got, c.query)
		}
		if got := x.comment(aScript); got != c.script {
			t.Errorf("off %v: a script gets %d, want %d", c.off.DisabledModules, got, c.script)
		}
	}
}

func TestWithEveryModuleOffNothingIsRefused(t *testing.T) {
	t.Parallel()
	var all []string
	for _, m := range protect.Modules() {
		all = append(all, m.ID)
	}
	x := newGuarded(t, modulesOff(all...), realApplication, func(c *config.Config) { c.DecoyPaths = []string{bait} })
	for _, target := range []string{"/search?q=1%27%20OR%201%3D1--%20", "/search?q=$%7Bjndi:ldap://x.example.net/a%7D", "/search?q=../../../../etc/passwd", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", "/wp-login.php", bait} {
		if w := x.ask("GET", target, ""); w.Code != 200 || w.Body.String() != "real application" {
			t.Errorf("%s: %d %s", target, w.Code, w.Body)
		}
	}
	if n := x.g.Count.Denied.Load() + x.g.Count.Blocked.Load() + x.g.Count.Slowed.Load(); n != 0 {
		t.Errorf("%d requests disturbed", n)
	}
}

// An operator switches off the one rule that is wrong for the site, and keeps the
// rest of its module.
func TestOneRuleIsOff(t *testing.T) {
	t.Parallel()
	rules := filepath.Join(t.TempDir(), "rules.json")
	text := `[{"id":"old-api","title":"No longer used","when":[{"in":"path","match":"^/old-api/"}]},{"id":"old-shop","title":"No longer used","when":[{"in":"path","match":"^/old-shop/"}]}]`
	if err := os.WriteFile(rules, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		off       protect.Settings
		api, shop int
	}{
		{protect.Settings{}, 403, 403},
		{rulesOff("known.old-api"), 200, 403},
		{modulesOff(protect.Known), 200, 200},
		{modulesOff("sql-injection"), 403, 403},
	} {
		x := newGuarded(t, c.off, realApplication, func(c *config.Config) { c.RulesFile = rules })
		if got := x.ask("GET", "/old-api/x", "").Code; got != c.api {
			t.Errorf("%+v: the first rule answers %d, want %d", c.off, got, c.api)
		}
		if got := x.ask("GET", "/old-shop/x", "").Code; got != c.shop {
			t.Errorf("%+v: the second rule answers %d, want %d", c.off, got, c.shop)
		}
	}
}

func TestDecoysThatAreOffGiveNobodyAway(t *testing.T) {
	t.Parallel()
	app := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.env" {
			http.NotFound(w, r)
			return
		}
		realApplication(w, r)
	}
	for _, c := range []struct {
		off         protect.Settings
		trap, bogus bool // the address leads into the maze, and a secret file is invented
	}{
		{protect.Settings{}, true, true},
		{modulesOff("decoys"), false, false},
		{rulesOff("decoy.path"), false, true},
		{rulesOff("decoy.canary"), true, false},
	} {
		x := newGuarded(t, c.off, app, func(c *config.Config) { c.DecoyPaths, c.Maze.Enabled = []string{bait}, true })
		if caught := x.ask("GET", bait, "").Body.String() != "real application"; caught != c.trap {
			t.Errorf("%+v: whoever opens a decoy is caught: %v, want %v", c.off, caught, c.trap)
		}
		x = newGuarded(t, c.off, app, nil)
		if given := strings.Contains(x.ask("GET", "/.env", "").Body.String(), "INTERNAL_API_KEY="); given != c.bogus {
			t.Errorf("%+v: a file is invented: %v, want %v", c.off, given, c.bogus)
		}
	}
}

func TestAnswersAreOnlyWithheldWhileTheirRuleIsOn(t *testing.T) {
	t.Parallel()
	app := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if r.URL.Path == "/broken" {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, "You have an error in your SQL syntax near 'x' at line 1")
			return
		}
		_, _ = io.WriteString(w, "<?php\n// an example for our customers\necho 'hello';\n$pdo = new PDO($dsn);\n")
	}
	for _, c := range []struct {
		off    protect.Settings
		source int
		detail bool // the visitor sees the message of the database
	}{
		{protect.Settings{}, 403, false},
		{modulesOff("leaks"), 200, true},
		{rulesOff("leak.source-code"), 200, false},
		{rulesOff("leak.sql-error"), 403, true},
		{rulesOff("leak.web-shell"), 403, false},
	} {
		x := newGuarded(t, c.off, app, nil)
		if got := x.ask("GET", "/hello", "").Code; got != c.source {
			t.Errorf("%+v: source code is answered with %d, want %d", c.off, got, c.source)
		}
		if got := strings.Contains(x.ask("GET", "/broken", "").Body.String(), "SQL syntax"); got != c.detail {
			t.Errorf("%+v: the visitor sees details: %v, want %v", c.off, got, c.detail)
		}
	}
}

func TestNobodyIsSlowedDownWhileBurstsAreOff(t *testing.T) {
	t.Parallel()
	slowed := func(off protect.Settings) int64 {
		x := newGuarded(t, off, realApplication, nil)
		for range 400 { // the clock stands still, so this is one moment
			r := httptest.NewRequest("GET", "/api/v1/products", nil)
			r.RemoteAddr = "203.0.113.55:40000"
			r.Header.Set("User-Agent", anAgent)
			r.Header.Set("Accept", "application/json")
			x.g.ServeHTTP(httptest.NewRecorder(), r)
		}
		return x.g.Count.Slowed.Load()
	}
	if n := slowed(protect.Settings{}); n < 200 {
		t.Errorf("only %d of 400 requests at once were slowed down", n)
	}
	for _, off := range []protect.Settings{modulesOff("scraping"), rulesOff("rate.burst")} {
		if n := slowed(off); n != 0 {
			t.Errorf("%+v: %d requests were slowed down", off, n)
		}
	}
}

// The rest of a large body is inspected while it streams, by the same rules.
func TestTheEndOfALargeBodyFollowsTheSwitches(t *testing.T) {
	t.Parallel()
	g, addr := real(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) }))
	body, _ := json.Marshal(map[string]string{"content": strings.Repeat("<p>one more paragraph</p>", 20000) + aScript})
	for i, c := range []struct {
		off  protect.Settings
		want int
	}{{modulesOff("xss"), 200}, {protect.Settings{}, 403}, {modulesOff("sql-injection"), 403}} {
		cfg := config.Default()
		cfg.Mode, cfg.DataDir, cfg.Protection = "enforce", t.TempDir(), c.off
		cfg.Maze.Enabled = false
		if err := g.Apply(cfg); err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest("POST", "http://"+addr+"/comments", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", fmt.Sprintf("Mozilla/5.0 visitor%d", i))
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != c.want {
			t.Errorf("%+v: status %d, want %d", c.off, resp.StatusCode, c.want)
		}
	}
}

// A patch that rests is not asked, so it neither refuses nor learns.
func TestVirtualPatchesRestWhileTheyAreOff(t *testing.T) {
	t.Parallel()
	l := warm(t, "enforce", App(), nil)
	cfg := config.Default()
	cfg.Upstream, cfg.Mode, cfg.DataDir = "http://site.invalid", "enforce", t.TempDir()
	cfg.Maze.Enabled = false
	l.Do("203.0.113.90", "", "GET", "/api/v1/products?page=1%27%20OR%201%3D1--%20&limit=20", browser, "")
	if n := len(l.Brain.Patches.List()); n != 1 {
		t.Fatalf("the attack made %d patches", n)
	}
	asked := func() int {
		t.Helper()
		if err := l.Guard.Apply(cfg); err != nil {
			t.Fatal(err)
		}
		before := l.Brain.Patches.List()[0].Seen
		if w := l.Do("203.0.113.91", "", "GET", "/api/v1/products?page=2&limit=20", browser, ""); w.Code != 200 {
			t.Fatalf("an ordinary request: %d", w.Code)
		}
		l.Clock.Advance(time.Second)
		return l.Brain.Patches.List()[0].Seen - before
	}
	if n := asked(); n != 1 {
		t.Errorf("with the module on, the patch has checked %d of 1 request", n)
	}
	cfg.Protection = modulesOff(protect.Patches)
	if n := asked(); n != 0 {
		t.Errorf("with the module off, the patch has checked %d requests", n)
	}
}

// What the dashboard switches applies to the next request, also after a restart,
// until the configuration says something new.
func TestSwitchesApplyAtOnceAndAreKept(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	same := func(c *config.Config) { c.DataDir = dir }
	x := newGuarded(t, protect.Settings{}, realApplication, same)
	if got := x.comment(aScript); got != 403 {
		t.Fatalf("at the start: %d", got)
	}
	if saved, err := x.g.SetProtection(modulesOff("xss")); err != nil || !saved {
		t.Fatalf("%v %v", saved, err)
	}
	if got := x.comment(aScript); got != 200 {
		t.Errorf("switched off: %d", got)
	}
	if got := x.comment(aQuery); got != 403 {
		t.Errorf("another module: %d", got)
	}
	if _, err := x.g.SetProtection(modulesOff("no-such-module")); err == nil {
		t.Error("a module that does not exist was switched off")
	}

	again := newGuarded(t, protect.Settings{}, realApplication, same)
	if off, beside := again.g.Protection(); !beside || len(off.DisabledModules) != 1 {
		t.Errorf("after a restart: %+v %v", off, beside)
	}
	if got := again.comment(aScript); got != 200 {
		t.Errorf("switched off, after a restart: %d", got)
	}
	again.g.ForgetProtection()
	if got := again.comment(aScript); got != 403 {
		t.Errorf("back to the configuration: %d", got)
	}

	if _, err := again.g.SetProtection(modulesOff("xss")); err != nil {
		t.Fatal(err)
	}
	changed := newGuarded(t, modulesOff("graphql"), realApplication, same)
	if off, beside := changed.g.Protection(); beside || len(off.DisabledModules) != 1 || off.DisabledModules[0] != "graphql" {
		t.Errorf("the configuration has changed, but %+v %v applies", off, beside)
	}
	if got := changed.comment(aScript); got != 403 {
		t.Errorf("after a change of the configuration: %d", got)
	}
}

// A file that somebody has damaged must not switch anything off.
func TestDamagedSwitchesLeaveEverythingOn(t *testing.T) {
	t.Parallel()
	for _, text := range []string{"", "{", `{"protection":{"disabled_modules":["xs"]}}`, `{"protection":{"disabled_rules":["sqli"]}}`} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "protection.json"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		x := newGuarded(t, protect.Settings{}, realApplication, func(c *config.Config) { c.DataDir = dir })
		if off, beside := x.g.Protection(); beside || len(off.DisabledModules)+len(off.DisabledRules) != 0 {
			t.Errorf("%q: %+v %v", text, off, beside)
		}
		if got := x.comment(aScript); got != 403 {
			t.Errorf("%q: %d", text, got)
		}
	}
}
