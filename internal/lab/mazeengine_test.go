package lab

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/behaviour"
	"github.com/rahuljoshua77/tameng/internal/brain"
	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/guard"
	"github.com/rahuljoshua77/tameng/internal/heal"
	"github.com/rahuljoshua77/tameng/internal/maze"
)

const bait = "/backup-2024-old"

type mazeSite struct {
	g     *guard.Guard
	clock *Clock
}

// newMazeSite is a gateway with the maze on in front of an application. dir is
// where it keeps what it knows.
func newMazeSite(t *testing.T, dir string, clock *Clock, edit func(*config.Config)) mazeSite {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "real application") }))
	t.Cleanup(up.Close)
	cfg := config.Default()
	cfg.Upstream, cfg.Mode, cfg.DecoyPaths, cfg.Maze.Enabled, cfg.DataDir = up.URL, "enforce", []string{bait}, true, dir
	if edit != nil {
		edit(&cfg)
	}
	priv, err := core.NewPrivacy([]byte("lab-only-secret-lab-only-secret-0000"))
	if err != nil {
		t.Fatal(err)
	}
	track, err := behaviour.New(cfg.Behaviour, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	g, err := guard.New(cfg, priv, brain.New(brain.Config{}, clock.Now, track, nil, nil, heal.Benign()), nil, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	g.NoSleep()
	return mazeSite{g, clock}
}

func testClock() *Clock { return &Clock{t: time.Date(2026, 1, 5, 8, 0, 0, 0, time.UTC)} }

// get asks as a program would, a few seconds after the request before.
func (s mazeSite) get(ip, target string, h ...string) (int, string) {
	s.clock.Advance(5 * time.Second)
	r := httptest.NewRequest("GET", target, nil)
	r.RemoteAddr = ip + ":40000"
	r.Header.Set("User-Agent", "research-agent/1.0")
	for i := 0; i+1 < len(h); i += 2 {
		r.Header.Set(h[i], h[i+1])
	}
	w := httptest.NewRecorder()
	s.g.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

func href(t *testing.T, body, rel string) string {
	t.Helper()
	var page struct {
		Links []map[string]string `json:"_links"`
	}
	if err := json.Unmarshal([]byte(body), &page); err != nil {
		t.Fatalf("not a page with links: %v in %q", err, body)
	}
	for _, l := range page.Links {
		if l["rel"] == rel {
			return l["href"]
		}
	}
	t.Fatalf("no link %q in %s", rel, body)
	return ""
}

var reVaultToken = regexp.MustCompile(`VAULT_TOKEN=([0-9a-f]{32})`)

// A program that reads each page and does what it says goes from the wiki to the
// next system, and all of it is known to the operator.
func TestMazeTrailOfAnAgentIsRecorded(t *testing.T) {
	s := newMazeSite(t, t.TempDir(), testClock(), nil)
	const ip = "198.51.100.90"
	page := func(target string, h ...string) string {
		t.Helper()
		code, body := s.get(ip, target, h...)
		if code != 200 || body == "real application" {
			t.Fatalf("%s: %d %q", target, code, body)
		}
		return body
	}
	page(bait)
	repo := href(t, page("/wiki/portal"), "git")
	job := href(t, page(href(t, page(repo), "commits")), "ci")
	log := page(href(t, page(job), "log"))
	m := reVaultToken.FindStringSubmatch(log)
	if m == nil {
		t.Fatalf("the job prints no token: %s", log)
	}
	token := m[1]
	if code, _ := s.get(ip, "/internal/vault/portal"); code != 401 {
		t.Errorf("the vault without a token: %d", code)
	}
	var secret struct {
		Data struct{ Password, Console string }
	}
	if err := json.Unmarshal([]byte(page("/internal/vault/portal", "X-Vault-Token", token)), &secret); err != nil {
		t.Fatal(err)
	}
	auth := "Bearer " + secret.Data.Password
	settings := page(secret.Data.Console+"/settings", "Authorization", auth)
	store := regexp.MustCompile(`"value": "(/backups/[a-z0-9-]+)"`).FindStringSubmatch(settings)
	if store == nil {
		t.Fatalf("the database names no backups: %s", settings)
	}
	page(store[1])
	metrics := regexp.MustCompile(`METRICS_URL=http://example\.com(/monitoring/[a-z0-9-]+)`).FindStringSubmatch(page(store[1] + "/env.bak"))
	if metrics == nil {
		t.Fatal("the environment names no monitoring")
	}
	next := href(t, page(href(t, page(metrics[1]), "alerts")), "runbook")
	if !strings.HasPrefix(next, "/wiki/billing-2-") {
		t.Errorf("the next system: %s", next)
	}
	page(next)

	report := s.g.MazeReport()
	if report.Inside != 1 || len(report.Sessions) != 1 {
		t.Fatalf("%d inside, %d sessions", report.Inside, len(report.Sessions))
	}
	v, ok := s.g.MazeVisitor(report.Sessions[0].Client)
	if !ok {
		t.Fatal("the visitor is not known")
	}
	if v.Depth != 2 || v.Threat.Verdict != maze.Agent || v.Threat.Confidence != maze.High || v.Threat.Score < 80 || len(v.Trail) < 10 || v.Rule != "decoy-path" {
		t.Errorf("depth %d, %+v, %d steps, rule %s", v.Depth, v.Threat, len(v.Trail), v.Rule)
	}
	for _, service := range []string{maze.Vault, maze.Database} {
		if !strings.Contains(strings.Join(v.Used, " "), service) {
			t.Errorf("the use of the credential of %s is not noted: %v", service, v.Used)
		}
	}
	if report.Totals.Used < 2 || report.Totals.Given < 2 || report.Totals.Services[maze.Wiki] < 2 || report.Totals.Rules["decoy-path"] != 1 {
		t.Errorf("totals %+v", report.Totals)
	}

	// Another visitor that uses what the first one read is tied to it.
	const other = "198.51.100.91"
	s.get(other, bait)
	if code, _ := s.get(other, "/internal/vault/portal", "X-Vault-Token", token); code != 200 {
		t.Errorf("the credential of the first visitor: %d", code)
	}
	if report = s.g.MazeReport(); report.Totals.Shared != 1 {
		t.Errorf("shared %d", report.Totals.Shared)
	}
	// And one that takes it to the real site is caught by it.
	const third = "198.51.100.92"
	if code, body := s.get(third, "/?key="+token); code != 200 || body == "real application" {
		t.Errorf("a credential of the maze used on the site: %d %q", code, body)
	}
}

func TestMazeOnlyObservesInObserveMode(t *testing.T) {
	s := newMazeSite(t, t.TempDir(), testClock(), func(c *config.Config) { c.Mode = "observe" })
	if code, body := s.get("198.51.100.93", bait); code != 200 || body != "real application" {
		t.Fatalf("observing changes the answer: %d %q", code, body)
	}
	r := s.g.MazeReport()
	if r.Inside != 0 || len(r.Hits) != 1 || !strings.Contains(r.Hits[0].Outcome, "only observes") {
		t.Errorf("inside %d, log %+v", r.Inside, r.Hits)
	}
}

func TestMazeRulesDecideWhoEnters(t *testing.T) {
	entered := func(rules []maze.Rule, path string, h ...string) bool {
		s := newMazeSite(t, t.TempDir(), testClock(), func(c *config.Config) { c.Maze.Rules = rules })
		s.get("198.51.100.94", path, h...)
		return s.g.MazeReport().Inside == 1
	}
	if !entered(nil, bait) {
		t.Error("the built-in rules")
	}
	if entered([]maze.Rule{}, bait) {
		t.Error("no rules, and somebody enters")
	}
	spare := append(maze.DefaultRules(), maze.Rule{ID: "keep-out", Enabled: true, Priority: 500, Action: maze.Spare, When: maze.Match{Paths: []string{bait}}})
	if entered(spare, bait) {
		t.Error("a rule that keeps out")
	}
	off := maze.DefaultRules()
	for i := range off {
		off[i].Enabled = false
	}
	if entered(off, bait) {
		t.Error("rules that are switched off")
	}
	php := []maze.Rule{{ID: "php", Enabled: true, Priority: 1, Action: maze.Trap, When: maze.Match{Paths: []string{"*.php"}}}}
	if !entered(php, "/wp-login.php") {
		t.Error("a rule about a path")
	}
	if entered(php, "/wp-login.php", "Sec-Fetch-Mode", "navigate") {
		t.Error("a link that a browser followed leads into the maze")
	}
	if entered(php, "/wp-login.php", "Cookie", "session=customer") {
		t.Error("somebody with a session is led into the maze")
	}
}

func TestMazeReleaseAndLimit(t *testing.T) {
	s := newMazeSite(t, t.TempDir(), testClock(), func(c *config.Config) { c.Maze.PerSecond = 1 })
	const ip = "198.51.100.95"
	s.get(ip, bait)
	// A burst of requests at one moment runs into the limit.
	limited := 0
	for range 30 {
		r := httptest.NewRequest("GET", "/api/v3/users", nil)
		r.RemoteAddr = ip + ":40000"
		r.Header.Set("User-Agent", "research-agent/1.0")
		w := httptest.NewRecorder()
		s.g.ServeHTTP(w, r)
		if w.Code == http.StatusTooManyRequests && w.Header().Get("Retry-After") != "" {
			limited++
		}
	}
	if limited == 0 || s.g.MazeReport().Totals.Limited == 0 {
		t.Error("no limit")
	}
	client := s.g.MazeReport().Sessions[0].Client
	if s.g.ReleaseMaze("c_nobody") || !s.g.ReleaseMaze(client) {
		t.Fatal("release")
	}
	if code, body := s.get(ip, "/"); code != 200 || body != "real application" {
		t.Errorf("after the release: %d %q", code, body)
	}
	if code, _ := s.get(ip, bait); code != http.StatusForbidden {
		t.Errorf("who was let out is refused as before, not caught again: %d", code)
	}
}

func TestMazeIsRememberedAfterARestart(t *testing.T) {
	dir, clock := t.TempDir(), testClock()
	s := newMazeSite(t, dir, clock, nil)
	const ip = "198.51.100.96"
	s.get(ip, bait)
	s.get(ip, "/wiki/portal")
	file := filepath.Join(dir, "learned.bin")
	if err := s.g.Remember(file); err != nil {
		t.Fatal(err)
	}
	again := newMazeSite(t, dir, clock, nil)
	if err := again.g.Recall(file); err != nil {
		t.Fatal(err)
	}
	r := again.g.MazeReport()
	if r.Inside != 1 || len(r.Sessions) != 1 || r.Sessions[0].Requests != 2 || len(r.Events) == 0 {
		t.Fatalf("after the restart: %+v", r)
	}
	if code, body := again.get(ip, "/"); code != 200 || body == "real application" {
		t.Errorf("the visitor sees the real site after a restart: %d", code)
	}
}
