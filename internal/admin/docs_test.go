package admin

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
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
