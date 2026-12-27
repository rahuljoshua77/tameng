package rules

import (
	"slices"
	"testing"

	"github.com/rahuljoshua77/tameng/internal/soc/attack"
	"github.com/rahuljoshua77/tameng/internal/soc/detect"
	"github.com/rahuljoshua77/tameng/internal/soc/enrich"
	"github.com/rahuljoshua77/tameng/internal/soc/parse"
	"github.com/rahuljoshua77/tameng/internal/soc/sigma"
)

// Every rule that alerts must say what it means, what to do, and prove with its
// own examples that it fires when it should and stays quiet when it should not.
func TestBuiltinRules(t *testing.T) {
	list, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	set, err := detect.NewSet(list)
	if err != nil {
		t.Fatal(err)
	}
	p, x := parse.NewSet(nil), enrich.New()
	alerting, tests := 0, 0
	for _, r := range list {
		if r.Level == sigma.Informational {
			continue
		}
		alerting++
		tech, tac := r.Techniques()
		if r.Description == "" || len(r.Response) == 0 || r.Confidence == 0 || len(r.Entity) == 0 {
			t.Errorf("%s needs a description, a response, a confidence and an entity", r.ID)
		}
		if (len(tech) == 0 || len(tac) == 0) && r.Log.Product != "tameng" {
			t.Errorf("%s names no technique or no tactic of ATT&CK", r.ID)
		}
		yes, no := 0, 0
		for _, res := range Check(set, r, p, x) {
			tests++
			if !res.OK() {
				t.Errorf("%s, %q: fired %v instead of %v %s; others: %v", res.Rule, res.Test, res.Got, res.Want, res.Error, res.Others)
			}
			if res.Want {
				yes++
			} else {
				no++
			}
		}
		if yes == 0 || no == 0 {
			t.Errorf("%s needs a test that fires and one that does not", r.ID)
		}
	}
	t.Logf("%d rules, %d of them alert, %d tests", len(list), alerting, tests)
}

// Tactics and techniques of the built-in rules have to fit together, as MITRE
// has defined them.
func TestAttackTags(t *testing.T) {
	list, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range list {
		ids, tactics := r.Techniques()
		all := map[string]bool{}
		for _, id := range ids {
			x, ok := attack.Find(id)
			if !ok {
				t.Errorf("%s: %s is not a technique", r.ID, id)
			}
			if !slices.ContainsFunc(x.Tactics, func(y string) bool { return slices.Contains(tactics, y) }) {
				t.Errorf("%s: %s belongs to %v, the rule names %v", r.ID, id, x.Tactics, tactics)
			}
			for _, y := range x.Tactics {
				all[y] = true
			}
		}
		for _, y := range tactics {
			if !all[y] {
				t.Errorf("%s: no technique for the tactic %s (%v)", r.ID, y, ids)
			}
		}
	}
}
