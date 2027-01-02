package guard

import (
	"net/http"
	"net/http/httptest"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/decide"
)

type testClock struct{ t time.Time }

func (c *testClock) now() time.Time { return c.t }

func puzzleGuard(t *testing.T) (*Guard, *testClock) {
	t.Helper()
	c := &testClock{time.Date(2026, 1, 5, 8, 0, 0, 0, time.UTC)}
	priv, err := core.NewPrivacy([]byte("test-only-secret-test-only-secret-00"))
	if err != nil {
		t.Fatal(err)
	}
	return &Guard{priv: priv, now: c.now}, c
}

// solve does in Go what puzzle.js does in the browser.
func solve(g *Guard, token string) string {
	for n := 0; ; n++ {
		if c := token + "." + strconv.Itoa(n); g.solved("client", c) {
			return c
		}
	}
}

func TestAPassIsBoundToItsVisitorAndEnds(t *testing.T) {
	g, c := puzzleGuard(t)
	pass := solve(g, g.token("client", c.t.Add(passTime)))
	if g.solved("somebody else", pass) {
		t.Error("a pass works for another visitor")
	}
	if g.solved("client", pass[:len(pass)-1]) && g.solved("client", pass+"0") {
		t.Error("the number does not matter")
	}
	far := g.token("client", c.t.Add(365*24*time.Hour))
	if g.solved("client", solveBlind(far)) {
		t.Error("a pass may last a year")
	}
	for _, bad := range []string{"", ".", "a.b", "..", strings.Repeat("a", 500), "zzzzzzzzzzzzz.x.1"} {
		if g.solved("client", bad) {
			t.Errorf("%q was accepted", bad)
		}
	}
	c.t = c.t.Add(passTime + time.Second)
	if g.solved("client", pass) {
		t.Error("a pass never ends")
	}
}

func solveBlind(token string) string { return token + ".1" }

func TestThePassIsRemovedFromTheRequest(t *testing.T) {
	g, c := puzzleGuard(t)
	pass := solve(g, g.token("client", c.t.Add(passTime)))
	for in, want := range map[string]string{
		"a=1; tameng_pass=" + pass + "; b=2": "a=1; b=2",
		"tameng_pass=" + pass:                "",
		"tameng_pass=wrong; a=1":             "a=1",
		"not_tameng_pass=1":                  "not_tameng_pass=1",
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Cookie", in)
		st := &state{who: decide.Who{Client: "client"}}
		g.takePass(r, st)
		if got := r.Header.Get("Cookie"); got != want {
			t.Errorf("%q became %q, want %q", in, got, want)
		}
		if st.passed != strings.Contains(in, pass) {
			t.Errorf("%q: passed %v", in, st.passed)
		}
	}
}

// The page must contain what the browser needs, and the browser must come to the
// same result as the server. Node is not needed to build Tameng, so the second
// half is left out where it is missing.
func TestThePuzzleCanBeSolvedByABrowser(t *testing.T) {
	g, _ := puzzleGuard(t)
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Accept", "text/html,application/xhtml+xml")
	r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0")
	st := &state{who: decide.Who{Client: "client"}, set: &settings{enforce: true, puzzle: "always"}, ip: "198.51.100.7", ref: "TMG-TEST"}
	w := httptest.NewRecorder()
	if !g.challenge(w, r, st, judgement{decision: decide.Decision{Action: decide.Allow}}) || w.Code != http.StatusForbidden {
		t.Fatal("no puzzle")
	}
	page := w.Body.String()
	token := regexp.MustCompile(`data-token="([^"]+)"`).FindStringSubmatch(page)
	if token == nil || !strings.Contains(page, "<noscript>") || strings.Contains(w.Header().Get("Content-Security-Policy"), "unsafe") {
		t.Fatal(page)
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	// A browser in ten lines. Node itself may or may not define a global
	// "navigator" depending on its version, and the page must not depend on
	// that accident, so the fake browser always gives it one, same as a real
	// one would.
	const browser = `
let jar = "", said = {textContent: ""};
globalThis.document = {getElementById: () => said, body: {dataset: {token: process.argv[1], bits: process.argv[2]}},
  get cookie() { return jar; }, set cookie(v) { jar = v.split(";")[0]; }};
globalThis.location = {protocol: "https:", reload() { console.log(jar); process.exit(0); }};
globalThis.navigator = {};
`
	out, err := exec.Command(node, "-e", browser+puzzleJS, token[1], "16").CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	pass := strings.TrimPrefix(strings.TrimSpace(string(out)), passCookie+"=")
	if !g.solved("client", pass) {
		t.Fatalf("the browser found %q, which the server refuses", pass)
	}
}

func TestOnlyPagesGetAPuzzle(t *testing.T) {
	g, _ := puzzleGuard(t)
	slow := judgement{decision: decide.Decision{Action: decide.Slow, Score: .65, Method: "content-discovery"}}
	for name, c := range map[string]struct {
		edit func(*http.Request, *state, *judgement)
		want bool
	}{
		"a suspicious page view":   {func(*http.Request, *state, *judgement) {}, true},
		"data for a script":        {func(r *http.Request, _ *state, _ *judgement) { r.Header.Set("Accept", "application/json") }, false},
		"a form that was sent":     {func(r *http.Request, _ *state, _ *judgement) { r.Method = "POST" }, false},
		"a picture":                {func(r *http.Request, _ *state, _ *judgement) { r.Header.Set("Sec-Fetch-Mode", "no-cors") }, false},
		"somebody with a pass":     {func(_ *http.Request, st *state, _ *judgement) { st.passed = true }, false},
		"a search engine":          {func(_ *http.Request, st *state, _ *judgement) { st.crawler = 1 }, false},
		"while only observing":     {func(_ *http.Request, st *state, _ *judgement) { st.set.enforce = false }, false},
		"switched off":             {func(_ *http.Request, st *state, _ *judgement) { st.set.puzzle = "off" }, false},
		"records of somebody else": {func(_ *http.Request, _ *state, j *judgement) { j.decision.Method = "bola" }, false},
		"an attack":                {func(_ *http.Request, _ *state, j *judgement) { j.decision.Action = decide.Block }, false},
		"a harmless request":       {func(_ *http.Request, _ *state, j *judgement) { j.decision = decide.Decision{Action: decide.Allow} }, false},
		"a harmless one, but listed": {func(_ *http.Request, st *state, j *judgement) {
			st.listed, j.decision = true, decide.Decision{Action: decide.Allow}
		}, true},
		"listed, but an old customer": {func(_ *http.Request, st *state, j *judgement) {
			st.listed, j.pre.Trusted, j.decision = true, true, decide.Decision{Action: decide.Allow}
		}, false},
		"harmless while always is set": {func(_ *http.Request, st *state, j *judgement) {
			st.set.puzzle, j.decision = "always", decide.Decision{Action: decide.Allow}
		}, true},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Accept", "text/html")
		r.Header.Set("User-Agent", "Mozilla/5.0 synthetic")
		cfg := config.Default()
		st := &state{who: decide.Who{Client: "client"}, set: &settings{enforce: true, puzzle: cfg.Challenge}, ip: "198.51.100.7"}
		j := slow
		c.edit(r, st, &j)
		if got := g.challenge(httptest.NewRecorder(), r, st, j); got != c.want {
			t.Errorf("%s: puzzle %v, want %v", name, got, c.want)
		}
	}
}
