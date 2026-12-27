package attack

import (
	"slices"
	"testing"
)

func TestTable(t *testing.T) {
	if len(known) < 600 || len(replaced) < 100 {
		t.Fatalf("%d techniques, %d withdrawn", len(known), len(replaced))
	}
	used := map[string]bool{}
	for id, x := range known {
		if x.Name == "" || len(x.Tactics) == 0 {
			t.Errorf("%s is not complete: %+v", id, x)
		}
		for _, y := range x.Tactics {
			used[y] = true
			if !slices.Contains(Tactics, y) {
				t.Errorf("%s: %s is not a tactic", id, y)
			}
		}
	}
	if len(used) != len(Tactics) {
		t.Errorf("%d of %d tactics have techniques", len(used), len(Tactics))
	}
	for old, id := range replaced {
		if _, ok := known[id]; !ok {
			t.Errorf("%s leads to %s, which does not exist", old, id)
		}
	}
}

func TestFind(t *testing.T) {
	for in, want := range map[string]string{"T1078": "Valid Accounts", "t1110.001": "Brute Force: Password Guessing", "T1562.001": "Disable or Modify Tools", "T9999": "", "": ""} {
		if x, ok := Find(in); x.Name != want || ok != (want != "") {
			t.Errorf("%s: %+v", in, x)
		}
	}
	for _, c := range []struct {
		name string
		ids  []string
		want []string
	}{
		{"defense_evasion", []string{"T1562.001"}, []string{"defense-impairment"}},
		{"defense_evasion", []string{"T1027"}, []string{"stealth"}},
		{"defense_evasion", nil, []string{"stealth"}},
		{"Command_and_Control", nil, []string{"command-and-control"}},
		{"nonsense", nil, nil},
	} {
		if got := Tactic(c.name, c.ids); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}
