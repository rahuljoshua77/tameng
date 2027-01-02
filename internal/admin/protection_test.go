package admin

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/lab"
	"github.com/rahuljoshua77/tameng/internal/protect"
)

// switches reads the Protection page, and tells which modules and rules are off.
func (a *mazeAPI) switches(t *testing.T) (v protectionView, modules, rules []string) {
	t.Helper()
	w := a.do("GET", "/api/protection", "")
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &v) != nil {
		t.Fatalf("GET /api/protection: %d %s", w.Code, w.Body)
	}
	for _, m := range v.Modules {
		if !m.On {
			modules = append(modules, m.ID)
		}
		for _, r := range m.Rules {
			if !r.On {
				rules = append(rules, r.ID)
			}
		}
	}
	return v, modules, rules
}

func (a *mazeAPI) flip(t *testing.T, body, want string) {
	t.Helper()
	w := a.do("PATCH", "/api/protection", body)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"saved":"`+want+`"`) {
		t.Fatalf("PATCH %s: %d %s", body, w.Code, w.Body)
	}
}

func TestTheProtectionPageShowsEverySwitch(t *testing.T) {
	a := newMazeAPI(t, true)
	v, modules, rules := a.switches(t)
	if len(modules)+len(rules) != 0 || !v.Maze || !v.Enforce || v.Beside {
		t.Errorf("at the start: modules %v, rules %v, maze %v, enforce %v, beside %v", modules, rules, v.Maze, v.Enforce, v.Beside)
	}
	if len(v.Modules) != len(protect.Modules()) {
		t.Errorf("%d modules are shown, there are %d", len(v.Modules), len(protect.Modules()))
	}
	shown := map[string]string{}
	for _, m := range v.Modules {
		for _, r := range m.Rules {
			shown[r.ID] = m.ID
		}
		if len(m.Rules) == 0 && m.ID != protect.Patches {
			t.Errorf("the module %s has no rules", m.ID)
		}
	}
	for _, r := range protect.Rules() {
		if shown[r.ID] == "" {
			t.Errorf("%s has no switch on the page", r.ID)
		}
	}
	for _, k := range a.lab.Guard.Rules() {
		if shown["known."+k.ID] != protect.Known {
			t.Errorf("known.%s is shown in %q", k.ID, shown["known."+k.ID])
		}
	}
}

func TestProtectionSwitchesInTheConfigurationFile(t *testing.T) {
	a := newMazeAPI(t, true)
	a.flip(t, `{"modules":{"xss":false,"graphql":false},"rules":{"sqli.time":false}}`, "configuration")
	if _, modules, rules := a.switches(t); fmt.Sprint(modules, rules) != "[xss graphql] [sqli.time]" {
		t.Errorf("off are %v %v", modules, rules)
	}
	// What is in the file is what is there after a restart.
	c, err := config.Load(a.file)
	if err != nil || len(c.Protection.DisabledModules) != 2 || len(c.Protection.DisabledRules) != 1 {
		t.Fatalf("the file: %+v %v", c.Protection, err)
	}
	if w := a.do("GET", "/api/overview", ""); !strings.Contains(w.Body.String(), `"modules_off":2`) || !strings.Contains(w.Body.String(), `"rules_off":1`) {
		t.Errorf("the overview: %s", w.Body)
	}
	// One change leaves the others alone.
	a.flip(t, `{"modules":{"graphql":true}}`, "configuration")
	if _, modules, rules := a.switches(t); fmt.Sprint(modules, rules) != "[xss] [sqli.time]" {
		t.Errorf("off are %v %v", modules, rules)
	}
	a.flip(t, `{"modules":{"xss":true},"rules":{"sqli.time":true}}`, "configuration")
	if _, modules, rules := a.switches(t); len(modules)+len(rules) != 0 {
		t.Errorf("still off are %v %v", modules, rules)
	}
	if _, err := os.Stat(filepath.Join(a.dir, "protection.json")); !os.IsNotExist(err) {
		t.Error("switches were kept beside a configuration that can be written")
	}
}

func TestProtectionSwitchesWithoutAConfigurationFile(t *testing.T) {
	a := newMazeAPI(t, false)
	a.flip(t, `{"modules":{"leaks":false}}`, "data")
	a.flip(t, `{"rules":{"xss.tag":false}}`, "data")
	if v, modules, rules := a.switches(t); !v.Beside || fmt.Sprint(modules, rules) != "[leaks] [xss.tag]" {
		t.Fatalf("beside %v, off are %v %v", v.Beside, modules, rules)
	}
	// A restart reads what was saved.
	again, err := lab.New("enforce", lab.App(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := again.Guard.Apply(a.config); err != nil {
		t.Fatal(err)
	}
	if off, beside := again.Guard.Protection(); !beside || fmt.Sprint(off.DisabledModules, off.DisabledRules) != "[leaks] [xss.tag]" {
		t.Errorf("after a restart: %+v %v", off, beside)
	}
	if w := a.do("DELETE", "/api/protection/override", ""); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if v, modules, rules := a.switches(t); v.Beside || len(modules)+len(rules) != 0 {
		t.Errorf("back to the configuration: beside %v, off are %v %v", v.Beside, modules, rules)
	}
	if _, err := os.Stat(filepath.Join(a.dir, "protection.json")); !os.IsNotExist(err) {
		t.Error("the file is still there")
	}
}

// What the dashboard switches is what happens to the next request.
func TestTheSwitchReachesTheGateway(t *testing.T) {
	a := newMazeAPI(t, true)
	n := 0
	attack := func() int {
		n++
		return a.lab.Do(fmt.Sprintf("203.0.113.%d", n), "", "GET", "/search?q=1%27%20OR%201%3D1--%20", map[string]string{"User-Agent": "Mozilla/5.0 test"}, "").Code
	}
	if c := attack(); c != 403 {
		t.Fatalf("with everything on: %d", c)
	}
	a.flip(t, `{"modules":{"sql-injection":false}}`, "configuration")
	if c := attack(); c != 200 {
		t.Errorf("with the module off: %d", c)
	}
	a.flip(t, `{"modules":{"sql-injection":true}}`, "configuration")
	if c := attack(); c != 403 {
		t.Errorf("on again: %d", c)
	}
}

// A rule for a published vulnerability is switched by the name that incidents
// show, and the Rules page tells that it is off.
func TestKnownRulesCanBeSwitched(t *testing.T) {
	a := newMazeAPI(t, true)
	all := a.lab.Guard.Rules()
	if len(all) == 0 {
		t.Fatal("there are no rules for published vulnerabilities")
	}
	id := all[0].ID
	a.flip(t, `{"rules":{"known.`+id+`":false}}`, "configuration")
	var known struct {
		Rules []struct {
			ID string `json:"id"`
			On bool   `json:"on"`
		} `json:"rules"`
	}
	off := func() (out []string) {
		t.Helper()
		if w := a.do("GET", "/api/known", ""); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &known) != nil {
			t.Fatalf("GET /api/known: %d %s", w.Code, w.Body)
		}
		for _, r := range known.Rules {
			if !r.On {
				out = append(out, r.ID)
			}
		}
		return out
	}
	if got := off(); len(got) != 1 || got[0] != id {
		t.Errorf("off are %v, want %s", got, id)
	}
	a.flip(t, `{"modules":{"known":false}}`, "configuration")
	if got := off(); len(got) != len(all) {
		t.Errorf("with the module off, %d of %d rules are shown as off", len(got), len(all))
	}
}

// The file of a rule can be gone for a while. Its switch stays in the list, or
// nobody could find out why the rule does nothing when the file is back.
func TestASwitchedRuleWhoseFileIsGoneIsStillShown(t *testing.T) {
	a := newMazeAPI(t, false)
	if _, err := a.lab.Guard.SetProtection(protect.Settings{DisabledRules: []string{"known.old-api"}}); err != nil {
		t.Fatal(err)
	}
	if _, _, rules := a.switches(t); fmt.Sprint(rules) != "[known.old-api]" {
		t.Errorf("off are %v", rules)
	}
	a.flip(t, `{"rules":{"known.old-api":true}}`, "data")
	if _, _, rules := a.switches(t); len(rules) != 0 {
		t.Errorf("still off are %v", rules)
	}
}

func TestProtectionRefusesWhatItDoesNotKnow(t *testing.T) {
	a := newMazeAPI(t, true)
	for _, body := range []string{``, `{}`, `[]`, `{"modules":{}}`, `{"xss":false}`, `{"modules":{"xs":false}}`, `{"modules":{"xss":null}}`, `{"modules":{"xss":"off"}}`, `{"modules":["xss"]}`,
		`{"rules":{"sqli.onion":false}}`, `{"rules":{"known.no-such-rule":false}}`, `{"rules":{"sqli.time":null}}`, `{"modules":{"xss":false},"rules":{"nonsense":false}}`} {
		if w := a.do("PATCH", "/api/protection", body); w.Code != 400 {
			t.Errorf("%s is accepted: %d %s", body, w.Code, w.Body)
		}
	}
	if _, modules, rules := a.switches(t); len(modules)+len(rules) != 0 {
		t.Errorf("a refused change switched off %v %v", modules, rules)
	}
}

// Two people who switch at the same time must not undo each other's change.
func TestSwitchesAtTheSameTimeAllSurvive(t *testing.T) {
	a := newMazeAPI(t, false)
	ids := []string{"xss", "files", "graphql", "leaks", "scraping", "access"}
	var wg sync.WaitGroup
	for _, id := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if w := a.do("PATCH", "/api/protection", `{"modules":{"`+id+`":false}}`); w.Code != 200 {
				t.Errorf("%s: %d %s", id, w.Code, w.Body)
			}
		}()
	}
	wg.Wait()
	if _, modules, _ := a.switches(t); len(modules) != len(ids) {
		t.Errorf("only %v are off", modules)
	}
}
