package incident

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/detect"
	"github.com/rahuljoshua77/tameng/internal/soc/event"
	"github.com/rahuljoshua77/tameng/internal/soc/sigma"
	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

var (
	ctx = context.Background()
	t0  = time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
)

func setup(t *testing.T) (*Manager, *store.Store) {
	t.Helper()
	st, err := store.Open(t.TempDir(), bytes.Repeat([]byte("k"), 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return NewManager(st, func(string) int { return 1 }), st
}

func finding(id string, level sigma.Level, at time.Duration, tactic string, kv ...string) (detect.Finding, []*event.Event) {
	r := &sigma.Rule{ID: "rule-" + id, Title: "Rule " + id, Level: level, Tags: []string{"attack." + tactic, "attack.t1110"}}
	f := detect.Finding{ID: event.Key(t0.Add(at), id), Rule: r, First: t0.Add(at), Last: t0.Add(at), Count: 1, Confidence: .6, Entities: map[string]string{}}
	e := &event.Event{ID: event.Key(t0.Add(at), id, "e"), Time: t0.Add(at), Received: t0.Add(at), Dataset: "t", Fields: map[string]string{}}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i] == "host.name" {
			e.Host = kv[i+1]
		} else {
			e.Fields[kv[i]] = kv[i+1]
		}
	}
	return f, []*event.Event{e}
}

func (m *Manager) must(t *testing.T, f detect.Finding, e []*event.Event) Change {
	t.Helper()
	c, err := m.Take(ctx, f, e)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestGrouping(t *testing.T) {
	m, st := setup(t)
	take := func(id string, l sigma.Level, at time.Duration, tactic string, kv ...string) Change {
		f, e := finding(id, l, at, tactic, kv...)
		return m.must(t, f, e)
	}
	a := take("scan", sigma.Medium, 0, "reconnaissance", "source.ip", "203.0.113.9", "host.name", "web-1")
	if !a.New || a.Incident.Level != int(sigma.Medium) || a.Incident.Title != "Rule scan from 203.0.113.9 on web-1" {
		t.Fatalf("%+v", a)
	}
	b := take("brute", sigma.Medium, 10*time.Minute, "credential_access", "source.ip", "203.0.113.9", "host.name", "web-2")
	if b.New || b.Incident.ID != a.Incident.ID || b.Raised {
		t.Fatalf("the same attacker on another machine is the same case: %+v", b)
	}
	other := take("scan2", sigma.Medium, 11*time.Minute, "reconnaissance", "source.ip", "203.0.113.200", "host.name", "web-1")
	if !other.New {
		t.Fatalf("another attacker is another case: %+v", other)
	}
	c := take("login", sigma.High, 12*time.Minute, "initial_access", "source.ip", "203.0.113.9", "host.name", "web-1", "user.name", "Root")
	if c.Incident.ID != a.Incident.ID || !c.Raised || c.Incident.Level != int(sigma.Critical) {
		t.Fatalf("three stages must raise the severity: %+v", c.Incident)
	}
	d := take("shell", sigma.High, 20*time.Minute, "execution", "host.name", "web-1")
	if d.New || d.Incident.ID != a.Incident.ID {
		t.Fatalf("what the machine reports belongs to the most serious case on it: %+v", d.Incident)
	}
	if e := take("shell", sigma.High, 5*time.Hour, "execution", "host.name", "web-9"); !e.New {
		t.Fatalf("another machine: %+v", e.Incident)
	}
	if e := take("late", sigma.Medium, 40*time.Hour, "reconnaissance", "source.ip", "203.0.113.9"); !e.New {
		t.Fatal("after more than a day it is a new case")
	}
	i, err := st.Incident(ctx, a.Incident.ID)
	if err != nil || i.Alerts != 4 || len(i.Tactics) != 4 || !i.First.Equal(t0) || i.Risk < 80 {
		t.Errorf("%+v %v", i, err)
	}
	ents, _ := st.Entities(ctx, i.ID)
	if s := fmt.Sprint(ents); !strings.Contains(s, "{user.name root") || !strings.Contains(s, "{host web-2") {
		t.Errorf("%s", s)
	}
	if rel, err := st.Related(ctx, i.ID); err != nil || len(rel) != 2 {
		t.Errorf("%d related incidents, %v", len(rel), err)
	}
}

func TestRepeatedFinding(t *testing.T) {
	m, st := setup(t)
	f, e := finding("a", sigma.High, 0, "execution", "host.name", "web-1")
	a := m.must(t, f, e)
	low := int(sigma.Low)
	if _, _, err := st.ChangeIncident(ctx, a.Incident.ID, "alice", store.Change{Level: &low}); err != nil {
		t.Fatal(err)
	}
	f.Count, f.Last = 7, t0.Add(time.Minute)
	b := m.must(t, f, nil)
	if b.New || b.Raised || b.Incident.Events != 7 || b.Incident.Level != low {
		t.Errorf("%+v", b)
	}
	// Processing the same again after a crash changes nothing.
	f.Count = 3
	if c := m.must(t, f, e); c.Incident.Events != 7 || c.Incident.Alerts != 1 {
		t.Errorf("%+v", c)
	}
}

func TestClosedStaysClosed(t *testing.T) {
	m, st := setup(t)
	f, e := finding("a", sigma.High, 0, "execution", "source.ip", "203.0.113.9")
	a := m.must(t, f, e)
	closed, verdict := "closed", "false_positive"
	if _, _, err := st.ChangeIncident(ctx, a.Incident.ID, "alice", store.Change{Status: &closed, Verdict: &verdict}); err != nil {
		t.Fatal(err)
	}
	f, e = finding("b", sigma.High, time.Minute, "execution", "source.ip", "203.0.113.9")
	if b := m.must(t, f, e); !b.New {
		t.Error("something new after the end of a case is a new case")
	}
}

func TestAssess(t *testing.T) {
	al := func(rule string, level int, conf float64, tactic string) store.Alert {
		return store.Alert{RuleID: rule, Title: rule, Level: level, Confidence: conf, Count: 1, Tactics: []string{tactic}, First: t0, Last: t0}
	}
	same := Assess(store.Incident{}, []store.Alert{al("a", 2, .6, "x"), al("a", 2, .6, "x"), al("a", 2, .6, "x")}, 2)
	if same.Confidence != .6 {
		t.Errorf("one rule that repeats itself does not become surer: %v", same.Confidence)
	}
	two := Assess(store.Incident{}, []store.Alert{al("a", 2, .6, "x"), al("b", 2, .6, "x")}, 2)
	if two.Confidence <= .6 || two.Confidence >= .84 {
		t.Errorf("%v", two.Confidence)
	}
	if vital := Assess(store.Incident{}, []store.Alert{al("a", 2, .6, "x")}, 4); vital.Risk != same.Risk+16 {
		t.Errorf("%d %d", vital.Risk, same.Risk)
	}
}

// An attack that goes on after somebody has closed its incident must not go on
// unseen.
func TestAttackGoesOnAfterTheEnd(t *testing.T) {
	m, st := setup(t)
	for verdict, want := range map[string]bool{"attack": true, "false_positive": false, "harmless": false} {
		f, e := finding("a", sigma.High, 0, "execution", "source.ip", "203.0.113.9")
		f.ID += verdict
		a := m.must(t, f, e)
		closed := "closed"
		if _, _, err := st.ChangeIncident(ctx, a.Incident.ID, "alice", store.Change{Status: &closed, Verdict: &verdict}); err != nil {
			t.Fatal(err)
		}
		f.Count, f.Last = f.Count+1, time.Now() // what was on its way when it was closed
		if b := m.must(t, f, nil); b.Reopened || b.Incident.Status != "closed" {
			t.Errorf("%s: %+v", verdict, b)
		}
		f.Count, f.Last = f.Count+5, time.Now().Add(5*time.Minute)
		b := m.must(t, f, nil)
		if b.Reopened != want || (b.Incident.Status == "new") != want || b.Incident.ID != a.Incident.ID {
			t.Errorf("%s: %+v", verdict, b)
		}
		f.Count, f.Last = f.Count+5, time.Now().Add(6*time.Minute)
		if b = m.must(t, f, nil); b.Reopened {
			t.Errorf("%s: opened again twice", verdict)
		}
		i, err := st.Incident(ctx, a.Incident.ID)
		if err != nil || want != i.Closed.IsZero() {
			t.Errorf("%s: %+v %v", verdict, i, err)
		}
		if i.Status != "closed" {
			if _, _, err := st.ChangeIncident(ctx, i.ID, "alice", store.Change{Status: &closed}); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// That something harmless has surely happened is no proof of something serious.
func TestConfidenceBelongsToTheSeverity(t *testing.T) {
	al := func(rule string, level int, conf float64) store.Alert {
		return store.Alert{RuleID: rule, Title: rule, Level: level, Confidence: conf, Count: 1, First: t0, Last: t0}
	}
	weak := Assess(store.Incident{}, []store.Alert{al("a", 4, .4), al("b", 1, .95)}, 2)
	if weak.Level != 4 || weak.Confidence < .4 || weak.Confidence > .5 {
		t.Errorf("critical with %v", weak.Confidence)
	}
	both := Assess(store.Incident{}, []store.Alert{al("a", 3, .7), al("b", 3, .7)}, 2)
	near := Assess(store.Incident{}, []store.Alert{al("a", 3, .7), al("b", 1, .7)}, 2)
	if both.Confidence <= near.Confidence || near.Confidence <= .7 {
		t.Errorf("%v %v", both.Confidence, near.Confidence)
	}
}
