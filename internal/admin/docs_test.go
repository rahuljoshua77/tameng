package admin

import (
	"encoding/json"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/inspect"
	"github.com/rahuljoshua77/tameng/internal/protect"
	"go.yaml.in/yaml/v3"
)

// The Connect page and the guide show the same configuration.
func TestGuideShowsTheSnippetsOfTheDashboard(t *testing.T) {
	raw, err := files.ReadFile("ui/connect.json")
	if err != nil {
		t.Fatal(err)
	}
	var groups map[string][]struct{ Name, Code string }
	if err := json.Unmarshal(raw, &groups); err != nil {
		t.Fatal(err)
	}
	guide, err := os.ReadFile("../../docs/integration.md")
	if err != nil {
		t.Fatal(err)
	}
	fill := strings.NewReplacer("{listen}", "127.0.0.1:8080", "{upstream}", "http://127.0.0.1:3000", "{asks}", "127.0.0.1:9799")
	for _, g := range groups {
		for _, s := range g {
			if !strings.Contains(string(guide), fill.Replace(s.Code)) {
				t.Errorf("docs/integration.md does not show the current snippet for %s", s.Name)
			}
		}
	}
	if len(groups["proxy"]) == 0 || len(groups["account"]) == 0 {
		t.Error("the dashboard has no snippets")
	}
}

// Every setting that can change while Tameng runs has a field on the Settings
// page, so that nobody has to edit the file for it. The mode has its own button.
func TestEverySettingThatCanChangeIsOnTheSettingsPage(t *testing.T) {
	raw, err := files.ReadFile("ui/pages.js")
	if err != nil {
		t.Fatal(err)
	}
	page := string(raw)
	var paths []string
	for _, key := range config.Live {
		switch key {
		case "mode":
		case "maze": // has a page of its own
			mazePageHasEverySetting(t)
		case "protection": // the same, with a switch for every module and rule
			protectionPageHasEverySwitch(t)
		case "exclude":
			paths = append(paths, "exclude.hosts", "exclude.paths")
		case "app":
			typ := reflect.TypeOf(inspect.Options{})
			for i := 0; i < typ.NumField(); i++ {
				if name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ","); name != "" && name != "-" {
					paths = append(paths, "app."+name)
				}
			}
		default:
			paths = append(paths, key)
		}
	}
	if len(paths) < 15 {
		t.Fatalf("only %d settings were found, the test no longer looks at the right place", len(paths))
	}
	for _, p := range paths {
		if !strings.Contains(page, `["`+p+`",`) {
			t.Errorf("the Settings page has no field for %s", p)
		}
	}
}

// Every setting of the maze has a control on the Maze page.
func mazePageHasEverySetting(t *testing.T) {
	t.Helper()
	raw, err := files.ReadFile("ui/maze.js")
	if err != nil {
		t.Fatal(err)
	}
	page := string(raw)
	// These have a control of their own instead of a field in the form.
	own := map[string]string{"enabled": "save({ enabled:", "disabled_services": "save({ disabled_services:", "rules": "save({ rules:"}
	typ := reflect.TypeOf(config.Maze{})
	for i := range typ.NumField() {
		name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
		want := own[name]
		if want == "" {
			want = `["` + name + `",`
		}
		if !strings.Contains(page, want) {
			t.Errorf("the Maze page has no control for maze.%s", name)
		}
	}
}

// The switches of the modules and rules, and that of the maze, are on the
// Protection page, and the page is in the menu.
func protectionPageHasEverySwitch(t *testing.T) {
	t.Helper()
	for file, wants := range map[string][]string{
		"ui/protection.js": {"save({ modules:", "save({ rules:", "mazeSwitch(ctx,"},
		"ui/pages.js":      {`export { protection } from "./protection.js";`},
		"ui/app.js":        {`["protection", "Protection"]`},
	} {
		raw, err := files.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range wants {
			if !strings.Contains(string(raw), want) {
				t.Errorf("%s does not contain %s", file, want)
			}
		}
	}
}

// The guide to the dashboard names every module, so that an operator can read
// what a switch does.
func TestDashboardGuideNamesEveryModule(t *testing.T) {
	guide, err := os.ReadFile("../../docs/dashboard.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range protect.Modules() {
		if !strings.Contains(string(guide), "| `"+m.ID+"` |") {
			t.Errorf("docs/dashboard.md does not name the module %s", m.ID)
		}
	}
}

// The guide to the configuration names every setting that can change while
// Tameng runs.
func TestConfigurationGuideListsTheSettingsThatCanChange(t *testing.T) {
	guide, err := os.ReadFile("../../docs/configuration.md")
	if err != nil {
		t.Fatal(err)
	}
	var line string
	for _, l := range strings.Split(string(guide), "\n") {
		if strings.Contains(l, "can change while Tameng runs") {
			line = l
			break
		}
	}
	if line == "" {
		t.Fatal("docs/configuration.md no longer says which settings can change while Tameng runs")
	}
	for _, key := range config.Live {
		if !strings.Contains(line, "`"+key+"`") {
			t.Errorf("docs/configuration.md does not name %s among the settings that can change", key)
		}
	}
}

// dig follows keys and list positions through what yaml.Unmarshal has made.
func dig(v any, path ...any) any {
	for _, p := range path {
		switch k := p.(type) {
		case string:
			m, _ := v.(map[string]any)
			v = m[k]
		case int:
			l, _ := v.([]any)
			if k >= len(l) {
				return nil
			}
			v = l[k]
		}
	}
	return v
}

// The snippet for Kong is configuration that Kong can read: the service points
// at Tameng, and the route keeps the Host of the visitor.
func TestKongSnippetIsConfigurationOfKong(t *testing.T) {
	raw, err := files.ReadFile("ui/connect.json")
	if err != nil {
		t.Fatal(err)
	}
	var groups map[string][]struct{ Name, Code string }
	if err := json.Unmarshal(raw, &groups); err != nil {
		t.Fatal(err)
	}
	var code string
	for _, s := range groups["proxy"] {
		if s.Name == "Kong" {
			code = s.Code
		}
	}
	if code == "" {
		t.Fatal("the Connect page has no snippet for Kong")
	}
	code = strings.NewReplacer("{listen}", "127.0.0.1:8080", "{upstream}", "http://127.0.0.1:3000").Replace(code)
	var cfg map[string]any
	if err := yaml.Unmarshal([]byte(code), &cfg); err != nil {
		t.Fatalf("the snippet for Kong is not YAML: %v", err)
	}
	check := func(what string, got, want any) {
		t.Helper()
		if got != want {
			t.Errorf("%s in the snippet for Kong is %v, want %v", what, got, want)
		}
	}
	check("the format", dig(cfg, "_format_version"), "3.0")
	check("the address", dig(cfg, "services", 0, "url"), "http://127.0.0.1:8080")
	check("the path", dig(cfg, "services", 0, "routes", 0, "paths", 0), "/")
	check("preserve_host", dig(cfg, "services", 0, "routes", 0, "preserve_host"), true)
}

// The plugin of Kong in the guide delivers to the platform in the way that the
// platform takes: the address of /ingest with a decoder that exists, the key as a
// bearer token, and batches.
func TestKongPluginOfTheGuideDeliversToTheIngest(t *testing.T) {
	guide, err := os.ReadFile("../../docs/integration.md")
	if err != nil {
		t.Fatal(err)
	}
	var block string
	for _, m := range regexp.MustCompile("(?s)```yaml\n(.*?)```").FindAllStringSubmatch(string(guide), -1) {
		if strings.Contains(m[1], "http-log") {
			block = m[1]
		}
	}
	if block == "" {
		t.Fatal("docs/integration.md has no configuration of the plugin http-log")
	}
	var cfg map[string]any
	if err := yaml.Unmarshal([]byte(block), &cfg); err != nil {
		t.Fatalf("the plugin of Kong is not YAML: %v", err)
	}
	if got := dig(cfg, "plugins", 0, "name"); got != "http-log" {
		t.Errorf("the plugin is %v", got)
	}
	endpoint, _ := dig(cfg, "plugins", 0, "config", "http_endpoint").(string)
	u, err := url.Parse(endpoint)
	if err != nil || u.Path != "/api/v1/ingest" || u.Query().Get("format") != "web-access" {
		t.Errorf("the endpoint of the plugin is %q, want the address of /api/v1/ingest with format=web-access", endpoint)
	}
	if auth, _ := dig(cfg, "plugins", 0, "config", "headers", "Authorization").(string); !strings.HasPrefix(auth, "Bearer ") {
		t.Errorf("the plugin sends %q, want the key as a bearer token", auth)
	}
	if got := dig(cfg, "plugins", 0, "config", "queue", "max_batch_size"); got != 100 {
		t.Errorf("the plugin sends batches of %v, want 100", got)
	}
}
