package admin

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"

	"github.com/rahuljoshua77/tameng/internal/brain"
)

// nulls names the places in an answer that hold null.
func nulls(at string, v any) (out []string) {
	switch v := v.(type) {
	case nil:
		return []string{at}
	case map[string]any:
		for k, x := range v {
			out = append(out, nulls(at+"."+k, x)...)
		}
	case []any:
		for _, x := range v {
			out = append(out, nulls(at+"[]", x)...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// shownRoutes reads in the source which addresses answer a GET, so that a new one
// cannot be forgotten here.
func shownRoutes(t *testing.T) (out []string) {
	t.Helper()
	sources, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	route := regexp.MustCompile(`\bapi\("GET (/api/[^"{]+)"`)
	for _, p := range sources {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range route.FindAllStringSubmatch(string(raw), -1) {
			out = append(out, m[1])
		}
	}
	if !slices.Contains(out, "/api/overview") || !slices.Contains(out, "/api/maze") || !slices.Contains(out, "/api/protection") {
		t.Fatalf("the routes are written in another way now, found only %v", out)
	}
	return out
}

// The pages take the length of every list that they get. One null among the
// lists, and a page shows an error instead of everything else on it. A gateway
// on which nothing has happened yet has the most empty lists.
func TestNoListIsNull(t *testing.T) {
	a := newMazeAPI(t, false)
	check := func(when, path string) {
		t.Helper()
		w := a.do("GET", path, "")
		var v any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &v) != nil {
			t.Errorf("%s, GET %s: %d %s", when, path, w.Code, w.Body)
			return
		}
		for _, n := range nulls("", v) {
			if path == "/api/config" && n == ".maze.rules" {
				continue // there null says that the built-in rules apply
			}
			t.Errorf("%s, GET %s: %s is null", when, path, n)
		}
	}
	routes := shownRoutes(t)
	all := func(when string) {
		t.Helper()
		for _, p := range routes {
			if p == "/api/series" {
				p += "?range=1h"
			}
			check(when, p)
		}
	}
	all("nothing has happened")
	a.patch(t, `{"enabled":false,"spare_agents":null,"disabled_services":null,"profiles":null}`, "data")
	all("the maze is off")

	// A visitor that is only suspected has seen and used nothing in the maze.
	a.patch(t, `{"enabled":true}`, "data")
	a.lab.Do("203.0.113.9", "", "GET", "/search?q=1%27%20OR%201%3D1--%20", map[string]string{"User-Agent": "Mozilla/5.0 test"}, "")
	all("after an attack")
	visitors, incidents := a.lab.Guard.MazeReport().Sessions, a.lab.Brain.List(brain.Open, 1)
	if len(visitors) == 0 || len(incidents) == 0 {
		t.Fatalf("an attack left %d visitors and %d incidents", len(visitors), len(incidents))
	}
	check("after an attack", "/api/maze/sessions/"+url.PathEscape(visitors[0].Client))
	check("after an attack", "/api/incidents/"+url.PathEscape(incidents[0].ID)+"/capture")
}
