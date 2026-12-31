package server

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/demo"
	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

// What a person does with incidents, and that the overview, the list and the
// numbers of the rule say the same afterwards.
func TestWorkOnIncidents(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	admin := x.admin()
	in := x.key(admin, "ingest")
	for _, sc := range demo.Attacks() {
		x.deliver(admin, in, "attack", sc.Format, demo.Text(sc.At(time.Now())))
	}
	x.settle()

	type numbers struct {
		Open     int
		Opened   int            `json:"opened_in_period"`
		Levels   map[string]int `json:"open_by_severity"`
		Verdicts map[string]int
		Urgent   []store.Incident
	}
	look := func() (o numbers, list listOf[store.Incident]) {
		t.Helper()
		admin.must("GET", "/overview", nil, &o)
		admin.must("GET", "/incidents?status=open&limit=100", nil, &list)
		sum := 0
		for _, n := range o.Levels {
			sum += n
		}
		if o.Open != list.Total || o.Open != sum || len(o.Urgent) != min(o.Open, 8) {
			t.Errorf("the overview says %d open (%v, %d shown), the list has %d", o.Open, o.Levels, len(o.Urgent), list.Total)
		}
		return o, list
	}
	before, list := look()
	if before.Open < 3 || before.Open != before.Opened {
		t.Fatalf("%d open, %d opened", before.Open, before.Opened)
	}

	a, b := list.Items[0], list.Items[1]
	path := fmt.Sprintf("/incidents/%d", a.ID)
	admin.must("PATCH", path, map[string]any{"status": "investigating", "assignee": "admin", "escalated": true}, nil)
	admin.must("POST", path+"/notes", map[string]string{"text": "Looked at the logins."}, nil)
	if o, _ := look(); o.Open != before.Open {
		t.Errorf("an incident in progress is open: %d instead of %d", o.Open, before.Open)
	}
	admin.must("PATCH", path, map[string]any{"status": "closed", "verdict": "false_positive"}, nil)
	admin.must("PATCH", fmt.Sprintf("/incidents/%d", b.ID), map[string]any{"status": "closed", "verdict": "attack"}, nil)
	o, _ := look()
	if o.Open != before.Open-2 || o.Opened != before.Opened || o.Verdicts["false_positive"] != 1 || o.Verdicts["attack"] != 1 {
		t.Errorf("two were closed: %+v, before %+v", o, before)
	}

	var full struct {
		store.Incident
		Alerts  []store.Alert `json:"alert_list"`
		Notes   []store.Note
		History []store.History
	}
	admin.must("GET", path, nil, &full)
	var done []string
	for _, h := range full.History {
		if h.Actor == "admin" {
			done = append(done, h.What)
		}
	}
	for _, w := range []string{"status", "assigned", "escalated", "verdict"} {
		if !slices.Contains(done, w) {
			t.Errorf("the history lacks %q: %v", w, done)
		}
	}
	if full.Status != "closed" || full.Verdict != "false_positive" || full.Assignee != "admin" || !full.Escalated || len(full.Notes) != 1 {
		t.Errorf("%+v, %d notes", full.Incident, len(full.Notes))
	}
	// The result counts for each rule that took part.
	var rules listOf[struct {
		ID      string
		Results store.RuleResult
	}]
	admin.must("GET", "/rules", nil, &rules)
	for _, al := range full.Alerts {
		i := slices.IndexFunc(rules.Items, func(r struct {
			ID      string
			Results store.RuleResult
		}) bool {
			return r.ID == al.RuleID
		})
		if i < 0 || rules.Items[i].Results.FalsePositive < 1 {
			t.Errorf("the false alarm of %s was not counted", al.RuleID)
		}
	}
	for _, f := range []string{"markdown", "json"} {
		if code, b := admin.do("GET", path+"/report?format="+f, nil); code != 200 || !strings.Contains(string(b), "Looked at the logins.") {
			t.Errorf("report as %s: %d", f, code)
		}
	}
	// Work on incidents leaves traces in the audit log.
	if _, b := admin.do("GET", "/audit?limit=100", nil); strings.Count(string(b), "incident.changed") < 3 {
		t.Errorf("the audit log lacks the changes: %.500s", b)
	}
}

// A form that was opened before somebody has stopped the automatic measures
// must not start them again.
func TestOldFormDoesNotEndThePause(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	admin := x.admin()
	var old map[string]any
	admin.must("GET", "/system/settings", nil, &old)
	admin.must("POST", "/system/pause", map[string]bool{"on": true}, nil)
	if code, body := admin.do("PUT", "/system/settings", old); code != 409 {
		t.Errorf("an old form was accepted: %d %s", code, body)
	}
	delete(old, "automatic_response_paused")
	old["event_days"] = 12
	admin.must("PUT", "/system/settings", old, nil)
	var now struct {
		Days   int  `json:"event_days"`
		Paused bool `json:"automatic_response_paused"`
	}
	admin.must("GET", "/system/settings", nil, &now)
	if now.Days != 12 || !now.Paused || !x.s.respond.Paused() {
		t.Errorf("%+v", now)
	}
}

// Through the interface: a partner is blocked, somebody protects the partner,
// and gateways hear at once that the block has ended.
func TestProtectionEndsABlock(t *testing.T) {
	t.Parallel()
	x := start(t, nil)
	admin := x.admin()
	gate := x.key(admin, "enforcer")
	admin.must("POST", "/actions", map[string]any{"kind": "block_ip", "target": "203.0.113.7", "minutes": 60, "reason": "test", "now": true}, nil)
	list := func() (l struct{ Items []store.Decision }) {
		gate.must("GET", "/enforce/decisions", nil, &l)
		return l
	}
	x.until("the block", func() bool { return len(list().Items) == 1 })
	if code, _ := admin.do("POST", "/allowlist", map[string]any{"kind": "network", "value": "0.0.0.0/1", "reason": "all"}); code != 422 {
		t.Errorf("half of the internet is protected: %d", code)
	}
	var out struct{ Ended []int64 }
	admin.must("POST", "/allowlist", map[string]any{"kind": "network", "value": "203.0.113.0/28", "reason": "a partner"}, &out)
	if len(out.Ended) != 1 {
		t.Errorf("%+v", out)
	}
	x.until("the end of the block", func() bool { return len(list().Items) == 0 })
	if l := x.audited("action.undone"); len(l) != 1 {
		t.Errorf("the audit log has %d entries about it", len(l))
	}
}
