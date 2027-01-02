package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/journal"
	"github.com/rahuljoshua77/tameng/internal/lab"
)

type mazeAPI struct {
	lab    *lab.Lab
	dir    string
	file   string // the configuration file, "" when there is none
	config config.Config
	h      http.Handler
}

// newMazeAPI is a dashboard whose configuration can be written, or, as in a
// container without a file, cannot.
func newMazeAPI(t *testing.T, writable bool) *mazeAPI {
	t.Helper()
	l, err := lab.New("enforce", lab.App(), nil)
	if err != nil {
		t.Fatal(err)
	}
	log, err := journal.Open(t.TempDir(), 1, l.Clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(log.Close)
	a := &mazeAPI{lab: l, dir: t.TempDir()}
	a.config = config.Default()
	a.config.Mode, a.config.DataDir, a.config.Upstream = "enforce", a.dir, "http://site.invalid"
	if writable {
		a.file = filepath.Join(t.TempDir(), "tameng.json")
		raw, _ := json.Marshal(map[string]any{"mode": "enforce", "data_dir": a.dir, "upstream": "http://site.invalid"})
		if err := os.WriteFile(a.file, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Guard.Apply(a.config); err != nil {
		t.Fatal(err)
	}
	a.h = (&Server{Guard: l.Guard, Brain: l.Brain, Log: log, Token: []byte("test-token-test-token-test"),
		Config: func() config.Config { return a.config },
		Update: func(patch []byte) error {
			c, err := config.Update(a.file, patch)
			if err != nil {
				return err
			}
			a.config = c
			return l.Guard.Apply(c)
		}}).Handler()
	return a
}

func (a *mazeAPI) do(method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = "127.0.0.1:9797"
	bearer(r)
	w := httptest.NewRecorder()
	a.h.ServeHTTP(w, r)
	return w
}

type mazeShown struct {
	Settings     config.Maze `json:"settings"`
	BuiltinRules bool        `json:"builtin_rules"`
	Beside       bool        `json:"beside"`
	Threshold    float64     `json:"threshold"`
}

func (a *mazeAPI) shown(t *testing.T) (v mazeShown) {
	t.Helper()
	w := a.do("GET", "/api/maze", "")
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &v) != nil {
		t.Fatalf("GET /api/maze: %d %s", w.Code, w.Body)
	}
	return v
}

func (a *mazeAPI) patch(t *testing.T, body, want string) {
	t.Helper()
	w := a.do("PATCH", "/api/maze", body)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"saved":"`+want+`"`) {
		t.Fatalf("PATCH %s: %d %s", body, w.Code, w.Body)
	}
}

func TestMazeSettingsInTheConfigurationFile(t *testing.T) {
	a := newMazeAPI(t, true)
	if v := a.shown(t); !v.Settings.Enabled || !v.BuiltinRules || len(v.Settings.Rules) == 0 || v.Beside || v.Threshold != 50 {
		t.Fatalf("at the start: %+v", v)
	}
	a.patch(t, `{"enabled":false,"sensitivity":"high","depth":3}`, "configuration")
	// What is in the file is what is there after a restart.
	c, err := config.Load(a.file)
	if err != nil || c.Maze.Enabled || c.Maze.Depth != 3 || c.Maze.Sensitivity != "high" {
		t.Fatalf("the file: %+v %v", c.Maze, err)
	}
	if v := a.shown(t); v.Settings.Enabled || v.Beside || v.Threshold != 35 {
		t.Errorf("after the change: %+v", v)
	}
	// An empty list of rules is not the same as the built-in rules.
	a.patch(t, `{"rules":[]}`, "configuration")
	if v := a.shown(t); v.BuiltinRules || len(v.Settings.Rules) != 0 {
		t.Errorf("no rules: %+v", v.Settings.Rules)
	}
	a.patch(t, `{"delay_ms":0}`, "configuration")
	if v := a.shown(t); v.BuiltinRules {
		t.Error("another change brought the built-in rules back")
	}
	a.patch(t, `{"rules":null}`, "configuration")
	if v := a.shown(t); !v.BuiltinRules || len(v.Settings.Rules) == 0 {
		t.Error("the built-in rules do not come back")
	}
	if _, err := os.Stat(filepath.Join(a.dir, "maze.json")); !os.IsNotExist(err) {
		t.Error("settings were kept beside a configuration that can be written")
	}
}

func TestMazeSettingsWithoutAConfigurationFile(t *testing.T) {
	a := newMazeAPI(t, false)
	a.patch(t, `{"enabled":false,"disabled_services":["vault"]}`, "data")
	if v := a.shown(t); v.Settings.Enabled || !v.Beside {
		t.Fatalf("%+v", v)
	}
	// A restart reads what was saved.
	again, err := lab.New("enforce", lab.App(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := again.Guard.Apply(a.config); err != nil {
		t.Fatal(err)
	}
	if m, beside := again.Guard.MazeSettings(); m.Enabled || !beside || len(m.DisabledServices) != 1 {
		t.Errorf("after a restart: %+v %v", m, beside)
	}
	// When the configuration says something new, it wins again.
	changed := a.config
	changed.Maze.Depth = 2
	if err := again.Guard.Apply(changed); err != nil {
		t.Fatal(err)
	}
	if m, beside := again.Guard.MazeSettings(); !m.Enabled || beside || m.Depth != 2 {
		t.Errorf("after a change of the configuration: %+v %v", m, beside)
	}
	a.patch(t, `{"enabled":false}`, "data")
	if w := a.do("DELETE", "/api/maze/override", ""); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if v := a.shown(t); !v.Settings.Enabled || v.Beside {
		t.Errorf("back to the configuration: %+v", v)
	}
}

func TestMazeRefusesWhatWouldDoHarm(t *testing.T) {
	a := newMazeAPI(t, false)
	for _, body := range []string{``, `{}`, `[]`, `{"nonsense":1}`, `{"depth":99}`, `{"sensitivity":"wild"}`, `{"profile":"none"}`, `{"spare_agents":["a"]}`,
		`{"disabled_services":["kitchen"]}`, `{"rules":[{"id":"all","enabled":true,"priority":1,"action":"maze","when":{"paths":["/*"]}}]}`,
		`{"rules":[{"id":"ua","enabled":true,"priority":1,"action":"maze","when":{"user_agents":["curl/"]}}]}`} {
		if w := a.do("PATCH", "/api/maze", body); w.Code != 400 {
			t.Errorf("%s is accepted: %d %s", body, w.Code, w.Body)
		}
	}
	if v := a.shown(t); v.Beside || v.Settings.Depth != config.Default().Maze.Depth || !v.BuiltinRules {
		t.Errorf("a refused change changed something: %+v", v.Settings)
	}
	if w := a.do("GET", "/api/maze/sessions/c_nobody", ""); w.Code != 400 {
		t.Errorf("a visitor that nobody knows: %d", w.Code)
	}
	if w := a.do("POST", "/api/maze/sessions/c_nobody/release", ""); w.Code != 400 {
		t.Errorf("releasing nobody: %d", w.Code)
	}
}

func TestMazeRulesCanBeTried(t *testing.T) {
	a := newMazeAPI(t, false)
	try := func(body, rule string) {
		t.Helper()
		w := a.do("POST", "/api/maze/test", body)
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"rule":"`+rule+`"`) {
			t.Errorf("%s: %d %s, want rule %q", body, w.Code, w.Body, rule)
		}
	}
	try(`{"path":"/x","decoy_path":true}`, "decoy-path")
	try(`{"path":"/x","refused":true,"detected":"content-discovery"}`, "program-behaviour")
	try(`{"path":"/x","refused":true,"score":80,"confidence":"high"}`, "threat-score")
	try(`{"path":"/x","refused":true,"score":80,"confidence":"low"}`, "")
	try(`{"path":"/x","user_agent":"sqlmap/1.0"}`, "")
	try(`{"path":"/a.php","rules":[{"id":"draft","enabled":true,"priority":1,"action":"maze","when":{"paths":["*.php"]}}]}`, "draft")
	if w := a.do("POST", "/api/maze/test", `{"path":"/x","rules":[{"id":"bad","action":"run"}]}`); w.Code != 400 {
		t.Errorf("a draft that cannot be saved: %d", w.Code)
	}
	if v := a.shown(t); !v.BuiltinRules {
		t.Error("trying a draft saved it")
	}
}
