package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/event"
)

// Alert is one finding of a rule.
type Alert struct {
	ID          string            `json:"id"`
	RuleID      string            `json:"rule_id"`
	RuleVersion int               `json:"rule_version"`
	Title       string            `json:"title"`
	Level       int               `json:"level"`
	Confidence  float64           `json:"confidence"`
	First       time.Time         `json:"first"`
	Last        time.Time         `json:"last"`
	Count       int               `json:"count"`
	Reason      string            `json:"reason"`
	Entities    map[string]string `json:"entities"`
	Src         string            `json:"source_ip,omitempty"`
	User        string            `json:"user,omitempty"`
	Host        string            `json:"host,omitempty"`
	Tactics     []string          `json:"tactics"`
	Techniques  []string          `json:"techniques"`
	Intel       []Match           `json:"intel"`
	IncidentID  int64             `json:"incident_id,omitempty"`
}

// Match is what a source of threat intelligence says about something that
// occurs in an event. It is an opinion of that source, not a proof.
type Match struct {
	Feed       string `json:"feed"`
	Type       string `json:"type"`
	Value      string `json:"value"`
	Confidence int    `json:"confidence"`
	About      string `json:"about,omitempty"`
	Link       string `json:"link,omitempty"`
}

const alertColumns = `a.id, a.rule_id, a.rule_version, a.title, a.level, a.confidence, a.first, a.last, a.count, a.reason, a.entities, a.src, a.usr, a.host, a.tactics, a.techniques, a.intel, a.incident_id`

func scanAlert(r scanner) (a Alert, err error) {
	var f, l int64
	var ent, tac, tec, intel string
	var inc sql.NullInt64
	if err = r.Scan(&a.ID, &a.RuleID, &a.RuleVersion, &a.Title, &a.Level, &a.Confidence, &f, &l, &a.Count, &a.Reason, &ent, &a.Src, &a.User, &a.Host, &tac, &tec, &intel, &inc); err != nil {
		return a, err
	}
	a.First, a.Last, a.IncidentID = at(f), at(l), inc.Int64
	for _, x := range []struct {
		s string
		v any
	}{{ent, &a.Entities}, {tac, &a.Tactics}, {tec, &a.Techniques}, {intel, &a.Intel}} {
		if err = json.Unmarshal([]byte(x.s), x.v); err != nil {
			return a, err
		}
	}
	return a, nil
}

// AlertFilter says which alerts are wanted.
type AlertFilter struct {
	From, To                    time.Time
	Rule, Src, User, Host, Text string
	Technique                   string
	MinLevel                    int
	Incident                    int64
}

// Alerts returns alerts, newest first.
func (s *Store) Alerts(ctx context.Context, f AlertFilter, p Page) ([]Alert, int, error) {
	w := &where{}
	if !f.From.IsZero() {
		w.add("a.last >= ?", ms(f.From))
	}
	if !f.To.IsZero() {
		w.add("a.first < ?", ms(f.To))
	}
	if f.Rule != "" {
		var or []string
		var args []any
		for _, id := range strings.Split(f.Rule, ",") {
			if start, ok := strings.CutSuffix(id, "*"); ok {
				or, args = append(or, `a.rule_id LIKE ? ESCAPE '\'`), append(args, strings.TrimPrefix(like(start), "%"))
			} else {
				or, args = append(or, "a.rule_id = ?"), append(args, id)
			}
		}
		w.add("("+strings.Join(or[:min(len(or), 50)], " OR ")+")", args[:min(len(args), 50)]...)
	}
	if f.Src != "" {
		w.add("a.src = ? AND a.src <> ''", f.Src)
	}
	if f.User != "" {
		w.add("a.usr = ? AND a.usr <> ''", strings.ToLower(f.User)) // the second lets SQLite use the partial index
	}
	if f.Host != "" {
		w.add("a.host = ? AND a.host <> ''", f.Host)
	}
	if f.Text != "" {
		w.add(`(a.title LIKE ? ESCAPE '\' OR a.reason LIKE ? ESCAPE '\')`, like(f.Text), like(f.Text))
	}
	if f.Technique != "" {
		w.add(`EXISTS (SELECT 1 FROM json_each(a.techniques) WHERE value = ? OR value LIKE ? ESCAPE '\')`, f.Technique, strings.TrimPrefix(like(f.Technique+"."), "%"))
	}
	if f.MinLevel > 0 {
		w.add("a.level >= ?", f.MinLevel)
	}
	if f.Incident != 0 {
		w.add("a.incident_id = ?", f.Incident)
	}
	return paged(ctx, s, scanAlert, alertColumns, `alerts a`, w, `a.last DESC, a.id`, p)
}

// Alert finds one alert.
func (s *Store) Alert(ctx context.Context, id string) (Alert, error) {
	return one(ctx, s.r, scanAlert, `SELECT `+alertColumns+` FROM alerts a WHERE a.id = ?`, id)
}

// Evidence returns the events that led to an alert, or to all alerts of an
// incident, in the order in which they happened.
func (s *Store) Evidence(ctx context.Context, alert string, incident int64, limit int) ([]*event.Event, error) {
	q, arg := `SELECT DISTINCT e.event_id, e.event, e.time FROM evidence e WHERE e.alert_id = ?`, any(alert)
	if alert == "" {
		q, arg = `SELECT DISTINCT e.event_id, e.event, e.time FROM evidence e JOIN alerts a ON a.id = e.alert_id WHERE a.incident_id = ?`, incident
	}
	return rows(ctx, s.r, func(r scanner) (*event.Event, error) {
		var id, b string
		var t int64
		if err := r.Scan(&id, &b, &t); err != nil {
			return nil, err
		}
		e := &event.Event{}
		return e, json.Unmarshal([]byte(b), e)
	}, q+` ORDER BY e.time, e.event_id LIMIT ?`, arg, limit)
}

// Incident is a group of alerts that belong together.
type Incident struct {
	ID         int64     `json:"id"`
	Title      string    `json:"title"`
	Level      int       `json:"level"`
	Confidence float64   `json:"confidence"`
	Risk       int       `json:"risk"` // 0 to 100, what to look at first
	Status     string    `json:"status"`
	Verdict    string    `json:"verdict"`
	Assignee   string    `json:"assignee"`
	Escalated  bool      `json:"escalated"`
	First      time.Time `json:"first"`
	Last       time.Time `json:"last"`
	Created    time.Time `json:"created"`
	Updated    time.Time `json:"updated"`
	Closed     time.Time `json:"closed,omitzero"`
	Alerts     int       `json:"alerts"`
	Events     int64     `json:"events"`
	Tactics    []string  `json:"tactics"`
	Techniques []string  `json:"techniques"`
	Why        []string  `json:"why"` // reasons for the severity and the grouping
}

const incidentColumns = `i.id, i.title, i.level, i.confidence, i.risk, i.status, i.verdict, i.assignee, i.escalated, i.first, i.last, i.created, i.updated, i.closed, i.alerts, i.events, i.tactics, i.techniques, i.why`

func scanIncident(r scanner) (i Incident, err error) {
	var f, l, c, u int64
	var closed sql.NullInt64
	var tac, tec, why string
	if err = r.Scan(&i.ID, &i.Title, &i.Level, &i.Confidence, &i.Risk, &i.Status, &i.Verdict, &i.Assignee, &i.Escalated, &f, &l, &c, &u, &closed, &i.Alerts, &i.Events, &tac, &tec, &why); err != nil {
		return i, err
	}
	i.First, i.Last, i.Created, i.Updated, i.Closed = at(f), at(l), at(c), at(u), nat(closed)
	for _, x := range []struct {
		s string
		v any
	}{{tac, &i.Tactics}, {tec, &i.Techniques}, {why, &i.Why}} {
		if err = json.Unmarshal([]byte(x.s), x.v); err != nil {
			return i, err
		}
	}
	return i, nil
}

// IncidentFilter says which incidents are wanted.
type IncidentFilter struct {
	Status, Assignee, Text, Verdict string // Status is one or more, with commas; "open" means everything that is not closed
	EntityKind, Entity              string
	MinLevel                        int
	From                            time.Time
	Order                           string // risk or newest
}

// Incidents returns incidents, by default the most urgent first.
func (s *Store) Incidents(ctx context.Context, f IncidentFilter, p Page) ([]Incident, int, error) {
	w := &where{}
	switch f.Status {
	case "":
	case "open":
		w.add("i.status <> 'closed'")
	default:
		w.add("i.status IN (SELECT value FROM json_each(?))", js(strings.Split(f.Status, ",")))
	}
	if f.Assignee != "" {
		w.add("i.assignee = ?", strings.TrimPrefix(f.Assignee, "nobody"))
	}
	if f.Verdict != "" {
		w.add("i.verdict = ?", f.Verdict)
	}
	if f.MinLevel > 0 {
		w.add("i.level >= ?", f.MinLevel)
	}
	if !f.From.IsZero() {
		w.add("i.last >= ?", ms(f.From))
	}
	if f.Text != "" {
		if n := strings.TrimPrefix(f.Text, "#"); n != "" && strings.Trim(n, "0123456789") == "" && len(n) < 10 {
			w.add("i.id = ?", n)
		} else {
			w.add(`(i.title LIKE ? ESCAPE '\' OR EXISTS (SELECT 1 FROM incident_entities x WHERE x.incident_id = i.id AND x.value LIKE ? ESCAPE '\'))`, like(f.Text), like(f.Text))
		}
	}
	if f.Entity != "" {
		if f.EntityKind != "" {
			w.add(`i.id IN (SELECT x.incident_id FROM incident_entities x WHERE x.kind = ? AND x.value = ?)`, f.EntityKind, f.Entity)
		} else {
			w.add(`i.id IN (SELECT x.incident_id FROM incident_entities x WHERE x.value = ?)`, f.Entity)
		}
	}
	order := `i.status = 'closed', i.risk DESC, i.last DESC`
	if f.Order == "newest" {
		order = `i.last DESC, i.id DESC`
	}
	return paged(ctx, s, scanIncident, incidentColumns, `incidents i`, w, order, p)
}

// Incident finds one incident.
func (s *Store) Incident(ctx context.Context, id int64) (Incident, error) {
	return one(ctx, s.r, scanIncident, `SELECT `+incidentColumns+` FROM incidents i WHERE i.id = ?`, id)
}

// Entity is something that takes part in an incident.
type Entity struct {
	Kind  string    `json:"kind"` // source.ip, destination.ip, user.name, host, …
	Value string    `json:"value"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
}

// Entities lists what takes part in an incident.
func (s *Store) Entities(ctx context.Context, incident int64) ([]Entity, error) {
	return rows(ctx, s.r, func(r scanner) (e Entity, err error) {
		var f, l int64
		err = r.Scan(&e.Kind, &e.Value, &f, &l)
		e.First, e.Last = at(f), at(l)
		return
	}, `SELECT kind, value, first, last FROM incident_entities WHERE incident_id = ? ORDER BY kind, last DESC LIMIT 200`, incident)
}

// Related finds other incidents with the same address, user or host.
func (s *Store) Related(ctx context.Context, incident int64) ([]Incident, error) {
	return rows(ctx, s.r, scanIncident, `SELECT `+incidentColumns+` FROM incidents i WHERE i.id <> ?1 AND i.id IN
		(SELECT b.incident_id FROM incident_entities a JOIN incident_entities b ON a.kind = b.kind AND a.value = b.value WHERE a.incident_id = ?1 AND a.kind IN ('source.ip','user.name','host'))
		ORDER BY i.last DESC LIMIT 20`, incident)
}

// History is a step in the life of an incident.
type History struct {
	At     time.Time `json:"at"`
	Actor  string    `json:"actor"`
	What   string    `json:"what"`
	Detail string    `json:"detail,omitempty"`
}

// IncidentHistory returns the steps of an incident, oldest first.
func (s *Store) IncidentHistory(ctx context.Context, id int64) ([]History, error) {
	return rows(ctx, s.r, func(r scanner) (h History, err error) {
		var t int64
		err = r.Scan(&t, &h.Actor, &h.What, &h.Detail)
		h.At = at(t)
		return
	}, `SELECT at, actor, what, detail FROM incident_history WHERE incident_id = ? ORDER BY id`, id)
}

// Note is a comment of an analyst.
type Note struct {
	ID      int64     `json:"id"`
	Author  string    `json:"author"`
	Created time.Time `json:"created"`
	Text    string    `json:"text"`
}

// Notes returns the comments on an incident.
func (s *Store) Notes(ctx context.Context, id int64) ([]Note, error) {
	return rows(ctx, s.r, func(r scanner) (n Note, err error) {
		var c int64
		err = r.Scan(&n.ID, &n.Author, &c, &n.Text)
		n.Created = at(c)
		return
	}, `SELECT id, author, created, text FROM incident_notes WHERE incident_id = ? ORDER BY id`, id)
}

// AddNote adds a comment.
func (s *Store) AddNote(ctx context.Context, id int64, author, text string) error {
	return s.change(ctx, func(tx *sql.Tx) error {
		if err := changed(tx.ExecContext(ctx, `UPDATE incidents SET updated = ? WHERE id = ?`, ms(time.Now()), id)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO incident_notes (incident_id, author, created, text) VALUES (?, ?, ?, ?)`, id, author, ms(time.Now()), text)
		return err
	})
}

func addHistory(ctx context.Context, tx *sql.Tx, id int64, actor, what, detail string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO incident_history (incident_id, at, actor, what, detail) VALUES (?, ?, ?, ?, ?)`, id, ms(time.Now()), actor, what, detail)
	return err
}

// AddHistory records a step.
func (s *Store) AddHistory(ctx context.Context, id int64, actor, what, detail string) error {
	return s.change(ctx, func(tx *sql.Tx) error { return addHistory(ctx, tx, id, actor, what, detail) })
}

// Change is what an analyst decides about an incident. Nil means unchanged.
type Change struct {
	Status    *string `json:"status"`
	Verdict   *string `json:"verdict"`
	Assignee  *string `json:"assignee"`
	Escalated *bool   `json:"escalated"`
	Level     *int    `json:"level"`
}

// ChangeIncident applies a decision and writes it into the history. When all of
// it holds already, nothing is written, also not into the audit log.
func (s *Store) ChangeIncident(ctx context.Context, id int64, actor string, c Change, log ...Entry) (i Incident, did bool, err error) {
	err = s.change(ctx, func(tx *sql.Tx) error {
		i, err := one(ctx, tx, scanIncident, `SELECT `+incidentColumns+` FROM incidents i WHERE i.id = ?`, id)
		if err != nil {
			return err
		}
		now := time.Now()
		var steps [][2]string
		if c.Assignee != nil && *c.Assignee != i.Assignee {
			i.Assignee = *c.Assignee
			steps = append(steps, [2]string{"assigned", defaultTo(i.Assignee, "nobody")})
		}
		if c.Level != nil && *c.Level != i.Level {
			i.Level = *c.Level
			steps = append(steps, [2]string{"severity", [...]string{"informational", "low", "medium", "high", "critical"}[min(max(i.Level, 0), 4)]})
		}
		if c.Escalated != nil && *c.Escalated != i.Escalated {
			i.Escalated = *c.Escalated
			steps = append(steps, [2]string{"escalated", fmt.Sprint(i.Escalated)})
		}
		if c.Verdict != nil && *c.Verdict != i.Verdict {
			i.Verdict = *c.Verdict
			steps = append(steps, [2]string{"verdict", defaultTo(i.Verdict, "none")})
		}
		if c.Status != nil && *c.Status != i.Status {
			if *c.Status == "closed" && i.Verdict == "" {
				return &Conflict{"say whether it was an attack before closing the incident"}
			}
			i.Status, i.Closed = *c.Status, time.Time{}
			if i.Status == "closed" {
				i.Closed = now
			}
			steps = append(steps, [2]string{"status", i.Status})
		}
		if did = len(steps) > 0; !did {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `UPDATE incidents SET status = ?, verdict = ?, assignee = ?, escalated = ?, level = ?, closed = ?, updated = ? WHERE id = ?`,
			i.Status, i.Verdict, i.Assignee, i.Escalated, i.Level, nms(i.Closed), ms(now), id); err != nil {
			return err
		}
		for _, st := range steps {
			if err := addHistory(ctx, tx, id, actor, st[0], st[1]); err != nil {
				return err
			}
		}
		for _, e := range log {
			if err := s.addAudit(ctx, tx, e); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return Incident{}, false, err
	}
	i, err = s.Incident(ctx, id)
	return i, did, err
}

// Case is one transaction of the incident grouping.
type Case struct {
	ctx context.Context
	tx  *sql.Tx
}

// WithCase runs f in a transaction, so that an alert, its evidence and its
// incident change together or not at all.
func (s *Store) WithCase(ctx context.Context, f func(*Case) error) error {
	return s.change(ctx, func(tx *sql.Tx) error { return f(&Case{ctx, tx}) })
}

// PutAlert stores a finding, or the newer state of one, and returns the
// incident that it already belongs to. An older state never replaces a newer
// one, so that events can be processed again after a crash.
func (c *Case) PutAlert(a Alert, evidence []*event.Event) (incident int64, isNew bool, err error) {
	var inc sql.NullInt64
	err = c.tx.QueryRowContext(c.ctx, `SELECT incident_id FROM alerts WHERE id = ?`, a.ID).Scan(&inc)
	isNew = err == sql.ErrNoRows
	if err != nil && !isNew {
		return 0, false, err
	}
	if a.Intel == nil {
		a.Intel = []Match{}
	}
	if a.Entities == nil {
		a.Entities = map[string]string{}
	}
	if _, err = c.tx.ExecContext(c.ctx, `INSERT INTO alerts (id, rule_id, rule_version, title, level, confidence, first, last, count, reason, entities, src, usr, host, tactics, techniques, intel)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT (id) DO UPDATE SET last = excluded.last, count = excluded.count, reason = excluded.reason, first = min(first, excluded.first),
		confidence = max(confidence, excluded.confidence), intel = CASE WHEN excluded.intel <> '[]' THEN excluded.intel ELSE intel END WHERE excluded.count > count`,
		a.ID, a.RuleID, a.RuleVersion, a.Title, a.Level, a.Confidence, ms(a.First), ms(a.Last), a.Count, a.Reason, js(a.Entities), a.Src, strings.ToLower(a.User), a.Host, js(nonNil(a.Tactics)), js(nonNil(a.Techniques)), js(a.Intel)); err != nil {
		return 0, false, err
	}
	for _, e := range evidence {
		if _, err = c.tx.ExecContext(c.ctx, `INSERT OR IGNORE INTO evidence VALUES (?, ?, ?, ?)`, a.ID, e.ID, ms(e.Time), js(e)); err != nil {
			return 0, false, err
		}
	}
	return inc.Int64, isNew, nil
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

// Find returns open incidents that contain one of the entities and were active
// after a time.
func (c *Case) Find(ents []Entity, since time.Time) ([]Incident, error) {
	if len(ents) == 0 {
		return nil, nil
	}
	w := &where{}
	var parts []string
	args := []any{ms(since)}
	for _, e := range ents {
		parts = append(parts, "(x.kind = ? AND x.value = ?)")
		args = append(args, e.Kind, e.Value)
	}
	w.add("i.status <> 'closed' AND i.last >= ? AND i.id IN (SELECT x.incident_id FROM incident_entities x WHERE "+strings.Join(parts, " OR ")+")", args...)
	return rows(c.ctx, c.tx, scanIncident, `SELECT `+incidentColumns+` FROM incidents i`+w.String()+` ORDER BY i.last DESC LIMIT 20`, w.args...)
}

// Open creates an incident.
func (c *Case) Open(i Incident) (int64, error) {
	now := ms(time.Now())
	r, err := c.tx.ExecContext(c.ctx, `INSERT INTO incidents (title, level, confidence, risk, first, last, created, updated) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, i.Title, i.Level, i.Confidence, i.Risk, ms(i.First), ms(i.Last), now, now)
	if err != nil {
		return 0, err
	}
	id, err := r.LastInsertId()
	if err != nil {
		return 0, err
	}
	return id, addHistory(c.ctx, c.tx, id, "tameng", "opened", i.Title)
}

// Attach puts an alert and its entities into an incident.
func (c *Case) Attach(incident int64, a Alert, ents []Entity) error {
	if _, err := c.tx.ExecContext(c.ctx, `UPDATE alerts SET incident_id = ? WHERE id = ?`, incident, a.ID); err != nil {
		return err
	}
	for _, e := range ents {
		if _, err := c.tx.ExecContext(c.ctx, `INSERT INTO incident_entities VALUES (?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET first = min(first, excluded.first), last = max(last, excluded.last)`,
			incident, e.Kind, e.Value, ms(a.First), ms(a.Last)); err != nil {
			return err
		}
	}
	return nil
}

// AlertsOf returns the alerts of an incident.
func (c *Case) AlertsOf(incident int64) ([]Alert, error) {
	return rows(c.ctx, c.tx, scanAlert, `SELECT `+alertColumns+` FROM alerts a WHERE a.incident_id = ? ORDER BY a.first`, incident)
}

// Get returns an incident as it is within the transaction.
func (c *Case) Get(id int64) (Incident, error) {
	return one(c.ctx, c.tx, scanIncident, `SELECT `+incidentColumns+` FROM incidents i WHERE i.id = ?`, id)
}

// Criticality returns the highest importance among named assets, 2 when none is
// known.
func (c *Case) Criticality(hosts []string) (int, error) {
	best := 0
	for _, h := range hosts {
		var n sql.NullInt64
		q := `SELECT max(criticality) FROM assets WHERE name = ?1`
		// Looking into the addresses reads every asset, and only an address can
		// be among them.
		if _, err := netip.ParseAddr(h); err == nil {
			q += ` OR EXISTS (SELECT 1 FROM json_each(addresses) WHERE value = ?1)`
		}
		if err := c.tx.QueryRowContext(c.ctx, q, h).Scan(&n); err != nil {
			return 0, err
		}
		best = max(best, int(n.Int64))
	}
	if best == 0 {
		best = 2
	}
	return best, nil
}

// Update stores what was worked out about an incident. The decisions of people
// are not touched.
func (c *Case) Update(i Incident) error {
	_, err := c.tx.ExecContext(c.ctx, `UPDATE incidents SET title = ?, level = ?, confidence = ?, risk = ?, first = ?, last = ?, alerts = ?, events = ?, tactics = ?, techniques = ?, why = ?, updated = ? WHERE id = ?`,
		i.Title, i.Level, i.Confidence, i.Risk, ms(i.First), ms(i.Last), i.Alerts, i.Events, js(nonNil(i.Tactics)), js(nonNil(i.Techniques)), js(nonNil(i.Why)), ms(time.Now()), i.ID)
	return err
}

// Reopen continues an incident that was closed too early.
func (c *Case) Reopen(id int64, why string) error {
	if _, err := c.tx.ExecContext(c.ctx, `UPDATE incidents SET status = 'new', closed = NULL WHERE id = ?`, id); err != nil {
		return err
	}
	return c.History(id, "reopened", why)
}

// History records a step within the transaction.
func (c *Case) History(id int64, what, detail string) error {
	return addHistory(c.ctx, c.tx, id, "tameng", what, detail)
}

// IncidentCounts counts open incidents by severity, and all by status.
func (s *Store) IncidentCounts(ctx context.Context) (levels [5]int, status map[string]int, err error) {
	status = map[string]int{"new": 0, "investigating": 0, "contained": 0, "closed": 0}
	type row struct {
		st string
		l  int
		n  int
	}
	list, err := rows(ctx, s.r, func(r scanner) (x row, err error) { err = r.Scan(&x.st, &x.l, &x.n); return }, `SELECT status, level, count(*) FROM incidents GROUP BY status, level`)
	for _, x := range list {
		status[x.st] += x.n
		if x.st != "closed" && x.l >= 0 && x.l < 5 {
			levels[x.l] += x.n
		}
	}
	return levels, status, err
}

// Verdicts counts how closed incidents were judged since a time.
func (s *Store) Verdicts(ctx context.Context, since time.Time) (map[string]int, error) {
	cs, err := rows(ctx, s.r, func(r scanner) (c Count, err error) { err = r.Scan(&c.Value, &c.N); return }, `SELECT verdict, count(*) FROM incidents WHERE status = 'closed' AND closed >= ? GROUP BY verdict`, ms(since))
	out := map[string]int{}
	for _, c := range cs {
		out[c.Value] = int(c.N)
	}
	return out, err
}

// Attention returns the median time from the first event to the opening of an
// incident, and from the opening to its closing, in seconds.
func (s *Store) Attention(ctx context.Context, since time.Time) (detect, resolve float64, n int, err error) {
	type row struct{ first, created, closed int64 }
	list, err := rows(ctx, s.r, func(r scanner) (x row, err error) {
		var c sql.NullInt64
		err = r.Scan(&x.first, &x.created, &c)
		x.closed = c.Int64
		return
	}, `SELECT first, created, closed FROM incidents WHERE created >= ?`, ms(since))
	var d, c []float64
	for _, x := range list {
		d = append(d, max(0, float64(x.created-x.first)/1000))
		if x.closed > 0 {
			c = append(c, float64(x.closed-x.created)/1000)
		}
	}
	return median(d), median(c), len(list), err
}

func median(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	slices.Sort(v)
	return v[len(v)/2]
}

// TechniqueCounts counts alerts for each ATT&CK technique since a time.
func (s *Store) TechniqueCounts(ctx context.Context, since time.Time) (map[string]int, error) {
	cs, err := rows(ctx, s.r, func(r scanner) (c Count, err error) { err = r.Scan(&c.Value, &c.N); return }, `SELECT j.value, count(*) FROM alerts a, json_each(a.techniques) j WHERE a.last >= ? GROUP BY j.value`, ms(since))
	out := map[string]int{}
	for _, c := range cs {
		out[c.Value] = int(c.N)
	}
	return out, err
}

// TopAlerts counts alerts by source address, user, host or rule since a time.
func (s *Store) TopAlerts(ctx context.Context, by string, since time.Time, limit int) ([]Count, error) {
	col, ok := map[string]string{"source.ip": "src", "user.name": "usr", "host": "host", "rule": "title"}[by]
	if !ok {
		return nil, fmt.Errorf("alerts cannot be counted by %q", by)
	}
	return rows(ctx, s.r, func(r scanner) (c Count, err error) { err = r.Scan(&c.Value, &c.N); return },
		`SELECT `+col+`, count(*) AS n FROM alerts WHERE last >= ? AND `+col+` <> '' GROUP BY 1 ORDER BY n DESC, 1 LIMIT ?`, ms(since), limit)
}

// AlertHistogram counts alerts by the time of their first event.
func (s *Store) AlertHistogram(ctx context.Context, from, to time.Time, step time.Duration) (map[string][]Point, error) {
	type row struct{ level, b, n int64 }
	list, err := rows(ctx, s.r, func(r scanner) (x row, err error) { err = r.Scan(&x.level, &x.b, &x.n); return },
		`SELECT level, first / ?, count(*) FROM alerts WHERE first >= ? AND first < ? AND last >= ? GROUP BY 1, 2`, step.Milliseconds(), ms(from), ms(to), ms(from))
	if err != nil {
		return nil, err
	}
	sums := [5]map[int64]int64{{}, {}, {}, {}, {}}
	for _, x := range list {
		if x.level >= 0 && x.level < 5 {
			sums[x.level][x.b] += x.n
		}
	}
	out := map[string][]Point{}
	for i, name := range []string{"informational", "low", "medium", "high", "critical"} {
		out[name] = points(sums[i], from, to, step)
	}
	return out, nil
}
