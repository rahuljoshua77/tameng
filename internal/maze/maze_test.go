package maze

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestBuiltInRulesAndProfilesAreValid(t *testing.T) {
	if err := Validate(DefaultRules(), Names(nil)); err != nil {
		t.Error(err)
	}
	var own []Profile
	for _, p := range Builtin() {
		p.Name += "-copy"
		own = append(own, p)
	}
	if err := ValidateProfiles(own); err != nil {
		t.Error(err)
	}
}

func TestRulesThatCannotBeSaved(t *testing.T) {
	trap := func(id string, m Match) Rule { return Rule{ID: id, Enabled: true, Priority: 1, Action: Trap, When: m} }
	for name, rules := range map[string][]Rule{
		"no condition":              {trap("a", Match{})},
		"a User-Agent alone":        {trap("a", Match{UserAgents: []string{"curl/"}})},
		"an HTTP method alone":      {trap("a", Match{Methods: []string{"GET"}})},
		"a User-Agent and a method": {trap("a", Match{UserAgents: []string{"curl/"}, Methods: []string{"GET"}})},
		"every path":                {trap("a", Match{Paths: []string{"/*"}})},
		"an unknown attack":         {trap("a", Match{Detected: []string{"nothing-like-it"}})},
		"a path without a slash":    {trap("a", Match{Paths: []string{"admin"}})},
		"a bad id":                  {trap("A b", Match{Refused: true})},
		"the same id twice":         {trap("a", Match{Refused: true}), trap("a", Match{DecoyPath: true})},
		"an unknown action":         {{ID: "a", Action: "run", When: Match{Refused: true}}},
		"an unknown profile":        {{ID: "a", Action: Trap, Profile: "none", When: Match{Refused: true}}},
		"an unknown confidence":     {trap("a", Match{MinConfidence: "certain"})},
		"a score out of range":      {trap("a", Match{MinScore: 101})},
	} {
		if err := Validate(rules, Names(nil)); err == nil {
			t.Errorf("%s is accepted", name)
		}
	}
	// To keep out, or only to note, a User-Agent is enough.
	spare := Rule{ID: "scanner-of-ours", Action: Spare, When: Match{UserAgents: []string{"our-scanner/"}}}
	if err := Validate([]Rule{spare}, Names(nil)); err != nil {
		t.Error(err)
	}
}

func TestPriorityWatchAndSpare(t *testing.T) {
	rules := []Rule{
		{ID: "low", Enabled: true, Priority: 1, Action: Trap, When: Match{Refused: true}},
		{ID: "partner", Enabled: true, Priority: 50, Action: Spare, When: Match{Paths: []string{"/partner/*"}}},
		{ID: "note", Enabled: true, Priority: 90, Action: Watch, When: Match{Refused: true}},
		{ID: "off", Enabled: false, Priority: 100, Action: Trap, When: Match{Refused: true}},
	}
	set, err := Compile(rules, Names(nil))
	if err != nil {
		t.Fatal(err)
	}
	hit, watched := set.Ask(Facts{Path: "/partner/orders", Refused: true})
	if hit == nil || hit.Rule.ID != "partner" || len(watched) != 1 || watched[0].Rule.ID != "note" {
		t.Errorf("hit %+v, watched %+v", hit, watched)
	}
	if hit, _ = set.Ask(Facts{Path: "/x", Refused: true}); hit == nil || hit.Rule.ID != "low" || len(hit.Reasons) == 0 {
		t.Errorf("hit %+v", hit)
	}
	if hit, _ = set.Ask(Facts{Path: "/x"}); hit != nil {
		t.Errorf("a clean request fits %s", hit.Rule.ID)
	}
	if !set.Names("/PARTNER/a") || set.Names("/x") {
		t.Error("the paths that can fit a clean request")
	}
}

func TestPathPatterns(t *testing.T) {
	for _, c := range []struct {
		pattern, path string
		fits          bool
	}{
		{"/admin/*", "/admin/users/1", true}, {"/admin/*", "/admin", false}, {"*.php", "/a/b.php", true}, {"*.php", "/a.php/b", false},
		{"/a/*/c", "/a/b/c", true}, {"/a/*/c", "/a/c", false}, {"/exact", "/exact", true}, {"/exact", "/exact/more", false}, {"/a*a", "/a", false},
	} {
		if glob(c.pattern, c.path) != c.fits {
			t.Errorf("%s on %s", c.pattern, c.path)
		}
	}
}

// The name of a program proves nothing, and a score always comes with reasons.
func TestScoreIsExplainedAndNotReadFromTheName(t *testing.T) {
	only := Assess(Observed{Requests: 1, Program: "sqlmap"})
	if only.Score >= Threshold("high", 0) || only.Confidence != NoConfidence || only.Verdict != Unclear {
		t.Errorf("the name alone: %+v", only)
	}
	o := Observed{Requests: 40, Suspicious: 30, Refused: 10, Methods: map[string]int{"content-discovery": 20, "payload-probing": 10}, Content: []string{"sqli", "xss"}}
	a, b := Assess(o), Assess(o)
	if !reflect.DeepEqual(a, b) {
		t.Error("the same observations give another result")
	}
	sum := 0
	for _, f := range a.Factors {
		if f.Name == "" {
			t.Error("a factor without a name")
		}
		sum += f.Points
	}
	if a.Score != float64(min(sum, 100)) || a.Score < Threshold("balanced", 0) || a.Confidence < Medium || a.Verdict != Scanner {
		t.Errorf("a scanner: %+v", a)
	}
}

func TestKindOfVisitor(t *testing.T) {
	start := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)
	walk := func(pause time.Duration, browser bool) string {
		var o Observed
		for i := range 8 {
			o.Add(Sighting{At: start.Add(time.Duration(i) * pause), Browser: browser})
			o.Lead(pause)
		}
		return Assess(o).Verdict
	}
	if got := walk(5*time.Second, false); got != Agent {
		t.Errorf("a program that reads before it follows: %s", got)
	}
	if got := walk(5*time.Second, true); got != Manual {
		t.Errorf("a browser that reads before it follows: %s", got)
	}
	if got := walk(20*time.Millisecond, false); got != Follower {
		t.Errorf("a program that only collects links: %s", got)
	}
}

// A suspicious request is scored and asked about the rules before it is answered.
func BenchmarkAssessAndAsk(b *testing.B) {
	set, err := Compile(DefaultRules(), Names(nil))
	if err != nil {
		b.Fatal(err)
	}
	o := Observed{Requests: 40, Suspicious: 30, Refused: 10, Methods: map[string]int{"content-discovery": 30}, Content: []string{"sqli"}}
	b.ReportAllocs()
	for b.Loop() {
		a := Assess(o)
		set.Ask(Facts{Path: "/x", Detected: "content-discovery", Refused: true, Score: a.Score, Threshold: 50, Confidence: a.Confidence})
	}
}

func TestThreshold(t *testing.T) {
	if Threshold("low", 0) != 70 || Threshold("balanced", 0) != 50 || Threshold("high", 0) != 35 || Threshold("", 0) != 50 || Threshold("low", 12) != 12 {
		t.Error("thresholds")
	}
}

func TestProfilesThatCannotBeSaved(t *testing.T) {
	good := []string{"alpha", "beta", "gamma"}
	for name, p := range map[string]Profile{
		"markup in the title": {"mine", "<script>", good},
		"a taken name":        {"generic", "Mine", good},
		"two systems":         {"mine", "Mine", good[:2]},
		"a hyphen":            {"mine", "Mine", []string{"al-pha", "beta", "gamma"}},
		"the same twice":      {"mine", "Mine", []string{"alpha", "alpha", "gamma"}},
		"a long title":        {"mine", strings.Repeat("a", 49), good},
	} {
		if err := ValidateProfiles([]Profile{p}); err == nil {
			t.Errorf("%s is accepted", name)
		}
	}
	if got := Find("mine", []Profile{{"mine", "Mine", good}}); got.Title != "Mine" {
		t.Errorf("found %+v", got)
	}
	if got := Find("gone", nil); got.Name != "generic" {
		t.Errorf("a profile that is gone: %+v", got)
	}
}
