package lab

import (
	"slices"
	"testing"
)

// What the documentation and the demo show must stay true.
func TestScenarios(t *testing.T) {
	t.Parallel()
	list, err := PlayAll()
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range list {
		switch {
		case o.Label == "benign" && o.First > 0:
			t.Errorf("%s: harmless, but refused at request %d", o.ID, o.First)
		case o.Label == "attack" && o.First == 0:
			t.Errorf("%s: not refused: %+v", o.ID, o.Incident)
		case o.Label == "attack" && (o.Incident == nil || o.Incident.Methods[o.Class] == 0):
			t.Errorf("%s: not recognised as %s: %+v", o.ID, o.Class, o.Incident)
		}
	}
	t.Log("\n" + Markdown(list))
}

// A blocked visitor who calls support reads out a code. It must lead to the
// incident, also for the requests that came after the block.
func TestCodeOfABlockedVisitorLeadsToTheIncident(t *testing.T) {
	t.Parallel()
	l := warm(t, "enforce", App(), nil)
	var last string
	for range 8 {
		last = l.Do("203.0.113.44", "", "GET", probe, browser, "").Header().Get("X-Request-Id")
	}
	in := l.Brain.List("", 1)[0]
	if last == "" || !slices.Contains(in.Refs, last) {
		t.Fatalf("code %q is not among %v", last, in.Refs)
	}
}
