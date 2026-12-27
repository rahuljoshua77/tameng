package lab

import "testing"

// A change must not open what is closed. What is only recorded is listed here
// with the reason, so that nobody has to find out from an attacker.
func TestDrill(t *testing.T) {
	list, err := Drill()
	if err != nil {
		t.Fatal(err)
	}
	open := map[string]string{
		"records: other users, slowly":         "missed",   // four records that nobody has opened before: no sign of whose they are
		"OAuth: redirect to another host":      "recorded", // a login provider sends people to other hosts all day
		"functions: method hidden in a header": "recorded", // some libraries do that
		"trust: another address each time":     "recorded", // the header never reaches the application, and the proxies of companies send it too
		"input: the same parameter twice":      "recorded", // lists with several choices are written the same way
	}
	for _, f := range list {
		want, known := open[f.Name]
		if f.Outcome == "missed" || f.Outcome == "recorded" {
			if !known || f.Outcome == "missed" && want != "missed" {
				t.Errorf("%s: %s", f.Name, f.Outcome)
			}
		} else if known {
			t.Errorf("%s is %s now, remove it from the list", f.Name, f.Outcome)
		}
	}
	t.Log("\n" + DrillMarkdown(list))
}
