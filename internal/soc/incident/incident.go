// Package incident puts alerts that belong together into one case, and works
// out how urgent it is.
//
// Everything it decides is written down in words (the field why), so that an
// analyst can disagree with a reason instead of with a number.
package incident

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/detect"
	"github.com/rahuljoshua77/tameng/internal/soc/enrich"
	"github.com/rahuljoshua77/tameng/internal/soc/event"
	"github.com/rahuljoshua77/tameng/internal/soc/sigma"
	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

const (
	sameAddress = 24 * time.Hour // an attacker who comes back within a day continues the same case
	sameHost    = time.Hour      // what happens on one machine soon after each other
	goesOn      = time.Minute    // after the end of an incident, before it is opened again
)

// Manager groups alerts.
type Manager struct {
	st      *store.Store
	version func(rule string) int
}

// NewManager needs to know the current version of a rule, for the record.
func NewManager(st *store.Store, version func(string) int) *Manager { return &Manager{st, version} }

// Change tells what an alert has done to an incident.
type Change struct {
	Incident store.Incident
	New      bool // the incident was opened
	Raised   bool // its severity went up
	Reopened bool // it was closed, but the attack goes on
}

// alertOf turns a finding into the form that is stored. What the rule does not
// name is taken from the events, if all of them agree.
func alertOf(f detect.Finding, evidence []*event.Event, version int) store.Alert {
	tech, tac := f.Rule.Techniques()
	a := store.Alert{ID: f.ID, RuleID: f.Rule.ID, RuleVersion: version, Title: f.Rule.Title, Level: int(f.Rule.Level), Confidence: f.Confidence,
		First: f.First, Last: f.Last, Count: f.Count, Reason: f.Reason, Entities: f.Entities, Techniques: tech, Tactics: tac}
	common := func(field string) string {
		if v := f.Entities[field]; v != "" {
			return v
		}
		v := ""
		for _, e := range evidence {
			switch x := e.Get(field); {
			case x == "":
			case v == "":
				v = x
			case v != x:
				return ""
			}
		}
		return v
	}
	a.Src, a.User, a.Host = common("source.ip"), common("user.name"), common("host.name")
	seen := map[string]bool{}
	for _, e := range evidence {
		for _, m := range enrich.Matches(e) {
			if k := m.Feed + "|" + m.Value; !seen[k] && len(a.Intel) < 20 {
				seen[k] = true
				a.Intel = append(a.Intel, m)
			}
		}
	}
	return a
}

// entitiesOf lists who and what takes part, for grouping and for searching.
func entitiesOf(a store.Alert, evidence []*event.Event) []store.Entity {
	seen := map[string]bool{}
	var out []store.Entity
	add := func(kind, v string) {
		if v = strings.TrimSpace(v); kind == "user.name" {
			v = strings.ToLower(v)
		}
		if k := kind + "|" + v; v != "" && len(v) < 300 && !seen[k] && len(out) < 60 {
			seen[k] = true
			out = append(out, store.Entity{Kind: kind, Value: v})
		}
	}
	add("source.ip", a.Src)
	add("user.name", a.User)
	add("host", a.Host)
	for _, e := range evidence {
		add("source.ip", e.Get("source.ip"))
		add("destination.ip", e.Get("destination.ip"))
		add("user.name", e.Get("user.name"))
		add("host", e.Host)
		add("agent", e.Agent)
		add("url.domain", e.Get("url.domain"))
		add("container", e.Get("container.name"))
		add("file.hash", e.Get("file.hash.sha256"))
	}
	return out
}

// Take stores a finding and puts it into an incident.
func (m *Manager) Take(ctx context.Context, f detect.Finding, evidence []*event.Event) (Change, error) {
	a := alertOf(f, evidence, m.version(f.Rule.ID))
	ents := entitiesOf(a, evidence)
	var out Change
	err := m.st.WithCase(ctx, func(c *store.Case) error {
		id, isNew, err := c.PutAlert(a, evidence)
		if err != nil {
			return err
		}
		if id == 0 && !isNew {
			return nil // its incident was removed after the retention time
		}
		joined := ""
		if id == 0 {
			if id, joined, err = m.find(c, a); err != nil {
				return err
			}
		}
		if id == 0 {
			if id, err = c.Open(store.Incident{Title: a.Title, Level: a.Level, First: a.First, Last: a.Last}); err != nil {
				return err
			}
			out.New = true
		} else if isNew {
			if err := c.History(id, "alert added", a.Title+" ("+joined+")"); err != nil {
				return err
			}
		}
		if err := c.Attach(id, a, ents); err != nil {
			return err
		}
		before, err := c.Get(id)
		if err != nil {
			return err
		}
		// An alert that was going on when somebody closed the incident belongs to it
		// still. If it was no attack, more of the same is none either.
		if before.Status == "closed" && before.Verdict == "attack" && a.Last.After(before.Closed.Add(goesOn)) {
			if err := c.Reopen(id, a.Title+" goes on after the incident was closed."); err != nil {
				return err
			}
			if before, err = c.Get(id); err != nil {
				return err
			}
			out.Reopened = true
		}
		now, err := m.assess(c, before)
		if err != nil {
			return err
		}
		if !isNew { // more of the same does not overrule somebody who has set the severity by hand
			now.Level = before.Level
		}
		if out.Raised = !out.New && now.Level > before.Level; out.Raised {
			if err := c.History(id, "severity", fmt.Sprintf("raised from %s to %s", sigma.Level(before.Level), sigma.Level(now.Level))); err != nil {
				return err
			}
		}
		out.Incident = now
		return c.Update(now)
	})
	return out, err
}

// find looks for an open incident to which an alert belongs.
func (m *Manager) find(c *store.Case, a store.Alert) (id int64, why string, err error) {
	external := a.Src != "" && !event.Internal(a.Src)
	if external {
		list, err := c.Find([]store.Entity{{Kind: "source.ip", Value: a.Src}}, a.First.Add(-sameAddress))
		if err != nil || len(list) > 0 {
			return first(list), "same source address", err
		}
	}
	if a.User != "" && a.Host != "" {
		list, err := c.Find([]store.Entity{{Kind: "user.name", Value: strings.ToLower(a.User)}}, a.First.Add(-sameAddress))
		if err != nil {
			return 0, "", err
		}
		onHost, err := c.Find([]store.Entity{{Kind: "host", Value: a.Host}}, a.First.Add(-sameAddress))
		if err != nil {
			return 0, "", err
		}
		for _, i := range list {
			if slices.ContainsFunc(onHost, func(o store.Incident) bool { return o.ID == i.ID }) {
				return i.ID, "same user on the same machine", nil
			}
		}
	}
	// Many strangers may attack one machine at the same time, and each of them is
	// a case of its own. Only what the machine itself reports belongs to the
	// most serious case around it.
	if !external {
		var ents []store.Entity
		if a.Host != "" {
			ents = append(ents, store.Entity{Kind: "host", Value: a.Host})
		}
		if a.Src != "" {
			ents = append(ents, store.Entity{Kind: "source.ip", Value: a.Src})
		}
		list, err := c.Find(ents, a.First.Add(-sameHost))
		if err != nil || len(list) == 0 {
			return 0, "", err
		}
		best := slices.MaxFunc(list, func(x, y store.Incident) int { return x.Risk - y.Risk })
		return best.ID, "same machine within an hour", nil
	}
	return 0, "", nil
}

func first(l []store.Incident) int64 {
	if len(l) == 0 {
		return 0
	}
	return l[0].ID
}

// assess works out severity, confidence and risk from all alerts.
func (m *Manager) assess(c *store.Case, i store.Incident) (store.Incident, error) {
	list, err := c.AlertsOf(i.ID)
	if err != nil || len(list) == 0 {
		return i, err
	}
	hosts := map[string]bool{}
	for _, a := range list {
		if a.Host != "" {
			hosts[a.Host] = true
		}
	}
	names := make([]string, 0, len(hosts))
	for h := range hosts {
		names = append(names, h)
	}
	slices.Sort(names)
	crit, err := c.Criticality(names)
	if err != nil {
		return i, err
	}
	out := Assess(i, list, crit)
	n, err := c.Exposed(names)
	if err != nil {
		return i, err
	}
	return exposed(out, n), nil
}

const exposedRisk = 10

// exposed raises the risk of an attack on a machine that has holes which
// attackers are known to use.
func exposed(i store.Incident, holes int) store.Incident {
	if holes > 0 {
		i.Risk = min(i.Risk+exposedRisk, 100)
		i.Why = append(i.Why, fmt.Sprintf("Open holes on the machine that are exploited in the wild: %d. Close them.", holes))
	}
	return i
}

var weight = [...]float64{5, 25, 45, 70, 90}

// Assess is the calculation without the database.
func Assess(i store.Incident, list []store.Alert, criticality int) store.Incident {
	i.Alerts, i.Events, i.Tactics, i.Techniques, i.Why = len(list), 0, nil, nil, nil
	i.First, i.Last = list[0].First, list[0].Last
	top := list[0]
	type opinion struct {
		level      int
		confidence float64
	}
	sure := map[string]opinion{} // rule -> its best confidence
	feeds := map[string]bool{}
	for _, a := range list {
		i.Events += int64(a.Count)
		if a.First.Before(i.First) {
			i.First = a.First
		}
		if a.Last.After(i.Last) {
			i.Last = a.Last
		}
		for _, t := range a.Tactics {
			if !slices.Contains(i.Tactics, t) {
				i.Tactics = append(i.Tactics, t)
			}
		}
		for _, t := range a.Techniques {
			if !slices.Contains(i.Techniques, t) {
				i.Techniques = append(i.Techniques, t)
			}
		}
		for _, x := range a.Intel {
			feeds[x.Feed] = true
		}
		if o, ok := sure[a.RuleID]; !ok || a.Level > o.level || a.Level == o.level && a.Confidence > o.confidence {
			sure[a.RuleID] = opinion{a.Level, a.Confidence}
		}
		if a.Level > top.Level || a.Level == top.Level && a.Confidence > top.Confidence {
			top = a
		}
	}
	slices.Sort(i.Techniques)

	level := top.Level
	i.Why = append(i.Why, fmt.Sprintf("Most serious alert: %s (%s).", top.Title, sigma.Level(top.Level)))
	if len(i.Tactics) >= 3 && len(sure) >= 3 && level < int(sigma.Critical) && level >= int(sigma.Medium) {
		level++
		i.Why = append(i.Why, fmt.Sprintf("Raised by one level, because %d different rules cover %d stages of an attack.", len(sure), len(i.Tactics)))
	}
	// Rules look at the same events, so they are not independent. Each further
	// one therefore counts half as much as the one before. The confidence belongs
	// to the severity: that something harmless has surely happened says little
	// about something serious. From two levels below on, a rule counts half as
	// much again for each level.
	cs := make([]opinion, 0, len(sure))
	for _, c := range sure {
		cs = append(cs, c)
	}
	slices.SortFunc(cs, func(a, b opinion) int {
		return cmp.Or(cmp.Compare(b.level, a.level), cmp.Compare(b.confidence, a.confidence))
	})
	miss, share := 1.0, 1.0
	for _, c := range cs {
		miss *= 1 - c.confidence*share*math.Pow(.5, float64(max(top.Level-c.level-1, 0)))
		share /= 2
	}
	i.Confidence = math.Round(min(1-miss, .99)*100) / 100
	if len(cs) > 1 {
		i.Why = append(i.Why, fmt.Sprintf("%d rules together give a confidence of %.0f%%. The most serious ones count most.", len(cs), i.Confidence*100))
	}
	if len(feeds) > 0 {
		i.Why = append(i.Why, fmt.Sprintf("%d intelligence feeds know something that takes part. That is a hint, not a proof.", len(feeds)))
	}
	risk := weight[min(max(level, 0), 4)] * (.5 + .5*i.Confidence)
	if criticality != 2 && criticality > 0 {
		risk += float64(criticality-2) * 8
		i.Why = append(i.Why, map[int]string{1: "The machine is of low importance.", 3: "The machine is important.", 4: "The machine is vital."}[criticality])
	}
	if len(feeds) > 0 {
		risk += 3
	}
	i.Risk = int(math.Round(min(max(risk, 1), 100)))
	// Whoever has set the severity by hand knows more than the calculation; it
	// can still go up.
	i.Level = max(i.Level, level)
	i.Title = title(top)
	return i
}

func title(a store.Alert) string {
	switch {
	case a.Src != "" && a.Host != "":
		return a.Title + " from " + a.Src + " on " + a.Host
	case a.Src != "":
		return a.Title + " from " + a.Src
	case a.Host != "":
		return a.Title + " on " + a.Host
	case a.User != "":
		return a.Title + " with the account " + a.User
	}
	return a.Title
}
