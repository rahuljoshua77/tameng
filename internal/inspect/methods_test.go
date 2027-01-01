package inspect

import (
	"testing"

	"github.com/rahuljoshua77/tameng/internal/core"
)

// CONTRIBUTING says that the method of a rule must exist in the catalogue. The
// dashboard and the attack map are made from the catalogue, so a rule with
// another name would be refused and counted, but shown nowhere.
func TestEveryRuleNamesAMethodOfTheCatalogue(t *testing.T) {
	all := append(append([]rule{}, rules...), fragmentRules...)
	if len(all) < 80 {
		t.Fatalf("only %d rules, the test no longer looks at the right place", len(all))
	}
	for _, r := range all {
		if _, ok := core.MethodByID(r.method); !ok {
			t.Errorf("%s: the method %q is not in internal/core/catalog.json", r.id, r.method)
		}
	}
}
