package protect

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/rahuljoshua77/tameng/internal/core"
)

func TestEverythingIsOnUntilItIsSwitchedOff(t *testing.T) {
	on := Settings{}.Compile()
	for _, m := range Modules() {
		if !on.Module(m.ID) {
			t.Errorf("module %s is off by default", m.ID)
		}
	}
	for _, r := range Rules() {
		if !on.On(r.ID, r.Method) {
			t.Errorf("rule %s is off by default", r.ID)
		}
	}
	// Rules that a file or a later version adds are on without being named.
	if !on.On("known.made-up-rule", "nday") || !on.On("later.rule", "sqli") || !on.On("patch.VP-0001", "sqli") {
		t.Error("something new is off by default")
	}
}

func TestEveryMethodBelongsToOneModule(t *testing.T) {
	seen := map[string]string{}
	for _, m := range Modules() {
		if m.Name == "" || m.About == "" || m.Risk == "" || m.Methods == nil {
			t.Errorf("module %s is not described", m.ID)
		}
		for _, method := range m.Methods {
			if _, ok := core.MethodByID(method); !ok {
				t.Errorf("module %s names the method %q, which does not exist", m.ID, method)
			}
			if seen[method] != "" {
				t.Errorf("%s belongs to %s and to %s", method, seen[method], m.ID)
			}
			seen[method] = m.ID
		}
	}
	// What happens where no gateway can see it has nothing to switch.
	outside := []string{"passive-osint", "edr-evasion", "supply-chain"}
	for _, m := range core.Catalog() {
		if seen[m.ID] == "" && !slices.Contains(outside, m.ID) {
			t.Errorf("the method %s belongs to no module, so it cannot be switched off", m.ID)
		}
	}
}

// A rule that is missing in the list could not be switched off, and nobody would
// notice. So the list is compared with the source code.
func TestEveryRuleOfTheProgramHasASwitch(t *testing.T) {
	listed, prefix := map[string]bool{}, map[string]bool{}
	for _, r := range Rules() {
		if listed[r.ID] {
			t.Errorf("%s is listed twice", r.ID)
		}
		listed[r.ID] = true
		p, _, _ := strings.Cut(r.ID, ".")
		prefix[p] = true
		if ModuleOf(r.ID, r.Method) == "" {
			t.Errorf("%s belongs to no module", r.ID)
		}
	}
	// Findings about the application itself, and about a file that path.secret-file
	// has asked for. No request is refused because of them.
	reports := []string{"leak.address-with-password", "leak.basic-login", "leak.written-secret", "leak.exposed-file"}
	name := regexp.MustCompile(`"([a-z]+)\.[a-z0-9-]+"`)
	found := map[string]bool{}
	for _, dir := range []string{"inspect", "behaviour", "guard"} {
		files, err := filepath.Glob(filepath.Join("..", dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("no source code in %s: %v", dir, err)
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			raw, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, line := range strings.Split(string(raw), "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), "//") {
					continue
				}
				for _, m := range name.FindAllStringSubmatch(line, -1) {
					if id := strings.Trim(m[0], `"`); prefix[m[1]] {
						found[id] = true
						if !listed[id] && !slices.Contains(reports, id) {
							t.Errorf("%s uses the rule %s, which is not in the list of package protect", f, id)
						}
					}
				}
			}
		}
	}
	for id := range listed {
		if !found[id] {
			t.Errorf("%s is listed, but no code uses it", id)
		}
	}
}

func TestOnlyWhatIsOffIsLeftOut(t *testing.T) {
	sigs := []core.Signal{{Rule: "sqli.union", Method: "sqli"}, {Rule: "sqli.time", Method: "sqli"}, {Rule: "xss.tag", Method: "xss"}, {Rule: "known.old-api", Method: "sqli"}, {Rule: "patch.VP-0001", Method: "xss"}}
	names := func(s []core.Signal) (out []string) {
		for _, x := range s {
			out = append(out, x.Rule)
		}
		return out
	}
	before := names(sigs)
	for _, c := range []struct {
		off  Settings
		want []string
	}{
		{Settings{}, before},
		{Settings{DisabledRules: []string{"sqli.union"}}, []string{"sqli.time", "xss.tag", "known.old-api", "patch.VP-0001"}},
		// A rule of the operator and a patch have switches of their own, also when
		// they stop the same kind of attack.
		{Settings{DisabledModules: []string{"sql-injection"}}, []string{"xss.tag", "known.old-api", "patch.VP-0001"}},
		{Settings{DisabledModules: []string{"xss"}}, []string{"sqli.union", "sqli.time", "known.old-api", "patch.VP-0001"}},
		{Settings{DisabledModules: []string{Known}}, []string{"sqli.union", "sqli.time", "xss.tag", "patch.VP-0001"}},
		{Settings{DisabledModules: []string{Patches}}, []string{"sqli.union", "sqli.time", "xss.tag", "known.old-api"}},
		{Settings{DisabledRules: []string{"known.old-api"}}, []string{"sqli.union", "sqli.time", "xss.tag", "patch.VP-0001"}},
		{Settings{DisabledModules: []string{"files"}, DisabledRules: []string{"xss.uri"}}, before},
	} {
		if got := names(c.off.Compile().Keep(sigs)); !slices.Equal(got, c.want) {
			t.Errorf("%+v leaves %v, want %v", c.off, got, c.want)
		}
		if !slices.Equal(names(sigs), before) {
			t.Fatalf("%+v changed the list that it was given", c.off)
		}
	}
}

func TestSwitchingLeavesTheOldSettingsAlone(t *testing.T) {
	old := Settings{DisabledModules: []string{"xss"}, DisabledRules: []string{"sqli.time"}}
	now := old.SwitchModule("files", false).SwitchModule("xss", true).SwitchRule("sqli.code", false).SwitchRule("sqli.code", false)
	if !slices.Equal(now.DisabledModules, []string{"files"}) || !slices.Equal(now.DisabledRules, []string{"sqli.code", "sqli.time"}) {
		t.Errorf("after the changes: %+v", now)
	}
	if !slices.Equal(old.DisabledModules, []string{"xss"}) || !slices.Equal(old.DisabledRules, []string{"sqli.time"}) {
		t.Errorf("the settings in force were changed: %+v", old)
	}
}

func TestNamesThatDoNotExistAreRefused(t *testing.T) {
	good := Settings{DisabledModules: []string{"xss", Known, Patches}, DisabledRules: []string{"sqli.union", "known.any-rule"}}
	if err := good.Validate(); err != nil {
		t.Error(err)
	}
	for _, bad := range []Settings{{DisabledModules: []string{"xs"}}, {DisabledModules: []string{""}}, {DisabledRules: []string{"sqli.onion"}}, {DisabledRules: []string{"sqli"}},
		{DisabledRules: []string{"known."}}, {DisabledRules: []string{"known.a b c"}}, {DisabledRules: []string{"leak.exposed-file"}}} {
		if bad.Validate() == nil {
			t.Errorf("%+v is accepted", bad)
		}
	}
}
