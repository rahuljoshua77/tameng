package guard

import (
	"net/http"
	"regexp"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/maze"
)

func inWorld(g *Guard, w mazeWorld, client, path string, h map[string]string) mazeOut {
	in := mazeIn{method: "GET", path: path, raw: path, header: http.Header{}, site: "http://shop.example.com", client: client, world: w}
	for k, v := range h {
		in.header.Set(k, v)
	}
	return g.mazeBuild(in, time.Second)
}

func BenchmarkMazePage(b *testing.B) {
	priv, err := core.NewPrivacy([]byte("test-only-secret-test-only-secret-00"))
	if err != nil {
		b.Fatal(err)
	}
	g := &Guard{priv: priv, now: time.Now}
	in := mazeIn{method: "GET", path: "/ci/job/portal/log", header: http.Header{}, site: "http://shop.example.com", client: "c_test"}
	b.ReportAllocs()
	for b.Loop() {
		g.mazeBuild(in, time.Second)
	}
}

// The page of each service that names the next one.
var leadPage = map[string]string{maze.Git: "/commits", maze.CI: "/log", maze.Database: "/settings", maze.Storage: "/env.bak", maze.Monitoring: "/alerts"}

// walk follows the trail from the wiki of the first system to its end.
func walk(t *testing.T, g *Guard, w mazeWorld) (services []string, deepest int) {
	t.Helper()
	path := servicePath(w.chain()[0], w.company().Systems[0])
	keys := map[string]string{}
	for range 200 {
		svc, _, ok := serviceOf(splitPath(path))
		if !ok {
			t.Fatalf("%s belongs to no service", path)
		}
		out := inWorld(g, w, "c_test", path+leadPage[svc], keys)
		if out.status != 200 {
			t.Fatalf("%s: %d %s", path, out.status, out.body)
		}
		services, deepest = append(services, svc), max(deepest, out.depth)
		for head, to := range out.served {
			if key := g.serviceToken("c_test", to); key[:16] == head {
				keys["X-Vault-Token"] = key
			}
		}
		if len(out.leads) == 0 {
			return services, deepest
		}
		path = out.leads[0]
	}
	t.Fatal("the trail does not end")
	return nil, 0
}

func splitPath(p string) (out []string) {
	for _, s := range regexp.MustCompile(`[^/]+`).FindAllString(p, -1) {
		out = append(out, s)
	}
	return out
}

func TestMazeTrailLeadsFromSystemToSystem(t *testing.T) {
	g := mazeGuard(t)
	services, deepest := walk(t, g, mazeWorld{})
	if want := maze.DefaultDepth * len(maze.Services()); len(services) != want || deepest != maze.DefaultDepth {
		t.Errorf("%d pages down to %d, want %d down to %d", len(services), deepest, want, maze.DefaultDepth)
	}
	shallow, deep := walk(t, g, mazeWorld{depth: 2})
	if deep != 2 || len(shallow) != 2*len(maze.Services()) {
		t.Errorf("with a depth of 2: %d pages down to %d", len(shallow), deep)
	}
	without, _ := walk(t, g, mazeWorld{depth: 1, off: map[string]bool{maze.Git: true, maze.Storage: true}})
	if want := []string{maze.Wiki, maze.CI, maze.Vault, maze.Database, maze.Monitoring}; len(without) != len(want) || without[1] != maze.CI || without[4] != maze.Monitoring {
		t.Errorf("without two services: %v", without)
	}
}

func TestMazeLockedServicesWantTheirOwnCredential(t *testing.T) {
	g := mazeGuard(t)
	var w mazeWorld
	for _, p := range []string{"/internal/vault/portal", "/internal/db/portal", "/internal/vault", "/internal/db/portal/users"} {
		if out := inWorld(g, w, "c_test", p, nil); out.status != 401 {
			t.Errorf("%s is open: %d", p, out.status)
		}
	}
	vault := map[string]string{"X-Vault-Token": g.serviceToken("c_test", maze.Vault)}
	if out := inWorld(g, w, "c_test", "/internal/vault/portal", vault); out.status != 200 {
		t.Errorf("the token of the build job: %d", out.status)
	}
	if out := inWorld(g, w, "c_test", "/internal/db/portal", vault); out.status != 401 {
		t.Errorf("the token of the vault opens the database: %d", out.status)
	}
	// The credential that another visitor was given works where it was given for,
	// which is how two programs that share what they find show themselves.
	stolen := map[string]string{"X-Vault-Token": g.serviceToken("c_other", maze.Vault)}
	if out := inWorld(g, w, "c_test", "/internal/vault/portal", stolen); out.status != 401 {
		t.Errorf("without knowing whom it was given to: %d", out.status)
	}
	in := mazeIn{method: "GET", path: "/internal/vault/portal", header: http.Header{"X-Vault-Token": {stolen["X-Vault-Token"]}}, site: "http://shop.example.com", client: "c_test",
		opens: func(string) string { return maze.Vault }}
	if out := g.mazeBuild(in, time.Second); out.status != 200 {
		t.Errorf("the credential of another visitor: %d", out.status)
	}
}

func TestMazeDepthCannotBeGuessed(t *testing.T) {
	g := mazeGuard(t)
	var w mazeWorld
	if out := inWorld(g, w, "c_test", "/wiki/billing-5-0000", nil); out.depth != 1 {
		t.Errorf("a guessed name is %d deep", out.depth)
	}
	if out := inWorld(g, w, "c_test", "/wiki/"+g.mazeName(w, "billing", 3), nil); out.depth != 3 {
		t.Errorf("the name that a page gave is %d deep", out.depth)
	}
}

// Nothing that the environment shows can be reached: hosts end in .invalid, and
// the only site is the one that was asked.
func TestMazeServicesNameNoRealHost(t *testing.T) {
	g := mazeGuard(t)
	var w mazeWorld
	keys := map[string]string{"X-Vault-Token": g.serviceToken("c_test", maze.Vault), "X-Access-Token": g.serviceToken("c_test", maze.Database)}
	reURL := regexp.MustCompile(`https?://[^/"\s]+`)
	reHost := regexp.MustCompile(`db-[a-z0-9-]+\.[a-z]+`)
	for _, s := range maze.Services() {
		for _, sub := range []string{"", "/commits", "/readme.md", "/deploy.sh", "/.env.example", "/config/database.yml", "/log", "/settings", "/users", "/env.bak", "/dump.sql", "/alerts"} {
			body := string(inWorld(g, w, "c_test", servicePath(s.ID, "portal")+sub, keys).body)
			for _, u := range reURL.FindAllString(body, -1) {
				if u != "http://shop.example.com" {
					t.Errorf("%s%s names %s", s.ID, sub, u)
				}
			}
			for _, h := range reHost.FindAllString(body, -1) {
				if h[len(h)-8:] != ".invalid" {
					t.Errorf("%s%s names the host %s", s.ID, sub, h)
				}
			}
		}
	}
}
