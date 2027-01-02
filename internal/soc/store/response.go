package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Policy says what may be done about which incidents. Spec is interpreted by
// the respond package.
type Policy struct {
	ID        int64           `json:"id"`
	Name      string          `json:"name"`
	Enabled   bool            `json:"enabled"`
	Mode      string          `json:"mode"` // propose or automatic
	Spec      json.RawMessage `json:"spec"`
	Updated   time.Time       `json:"updated"`
	UpdatedBy string          `json:"updated_by"`
	Revision  string          `json:"revision,omitempty"` // send it back, and a change of somebody else in between is not lost
}

const policyColumns = `id, name, enabled, mode, spec, updated, updated_by`

func scanPolicy(r scanner) (p Policy, err error) {
	var spec string
	var u int64
	err = r.Scan(&p.ID, &p.Name, &p.Enabled, &p.Mode, &spec, &u, &p.UpdatedBy)
	p.Spec, p.Updated, p.Revision = json.RawMessage(spec), at(u), revision(p.Name, p.Enabled, p.Mode, spec)
	return
}

// Policies lists all policies.
func (s *Store) Policies(ctx context.Context) ([]Policy, error) {
	return rows(ctx, s.r, scanPolicy, `SELECT `+policyColumns+` FROM policies ORDER BY id`)
}

// SavePolicy creates or changes a policy.
func (s *Store) SavePolicy(ctx context.Context, p Policy, log ...Entry) (int64, error) {
	now := ms(time.Now())
	const taken = "there is already a policy with this name"
	if p.ID != 0 {
		return p.ID, s.change(ctx, func(tx *sql.Tx) error {
			old, err := one(ctx, tx, scanPolicy, `SELECT `+policyColumns+` FROM policies WHERE id = ?`, p.ID)
			if err == nil {
				err = unchanged(p.Revision, old.Revision)
			}
			if err != nil {
				return err
			}
			return unique(changed(tx.ExecContext(ctx, `UPDATE policies SET name = ?, enabled = ?, mode = ?, spec = ?, updated = ?, updated_by = ? WHERE id = ?`, p.Name, p.Enabled, p.Mode, string(p.Spec), now, p.UpdatedBy, p.ID)), taken)
		}, log...)
	}
	id, err := s.insert(ctx, log, `INSERT INTO policies (id, name, enabled, mode, spec, updated, updated_by) VALUES (`+next("policies")+`, ?, ?, ?, ?, ?, ?)`, p.Name, p.Enabled, p.Mode, string(p.Spec), now, p.UpdatedBy)
	return id, unique(err, taken)
}

// DropPolicy removes a policy.
func (s *Store) DropPolicy(ctx context.Context, id int64, log ...Entry) error {
	return s.touch(ctx, log, `DELETE FROM policies WHERE id = ?`, id)
}

// Action is one measure against an attack, from the proposal to its end.
type Action struct {
	ID          int64           `json:"id"`
	IncidentID  int64           `json:"incident_id,omitempty"`
	PolicyID    int64           `json:"policy_id,omitempty"`
	Kind        string          `json:"kind"`
	Target      string          `json:"target"`
	Agent       string          `json:"agent,omitempty"`
	Params      json.RawMessage `json:"params"`
	Reason      string          `json:"reason"`
	Status      string          `json:"status"`
	RequestedBy string          `json:"requested_by"`
	Requested   time.Time       `json:"requested"`
	DecidedBy   string          `json:"decided_by,omitempty"`
	Decided     time.Time       `json:"decided,omitzero"`
	Finished    time.Time       `json:"finished,omitzero"`
	Until       time.Time       `json:"until,omitzero"`
	Result      string          `json:"result"`
	Attempts    int             `json:"attempts"`
	NextTry     time.Time       `json:"-"`
}

const actionColumns = `id, incident_id, policy_id, kind, target, agent, params, reason, status, requested_by, requested, decided_by, decided, finished, until, result, attempts, next_try`

func scanAction(r scanner) (a Action, err error) {
	var inc, pol, dec, fin, until sql.NullInt64
	var params string
	var req, next int64
	err = r.Scan(&a.ID, &inc, &pol, &a.Kind, &a.Target, &a.Agent, &params, &a.Reason, &a.Status, &a.RequestedBy, &req, &a.DecidedBy, &dec, &fin, &until, &a.Result, &a.Attempts, &next)
	a.IncidentID, a.PolicyID, a.Params, a.Requested, a.Decided, a.Finished, a.Until, a.NextTry = inc.Int64, pol.Int64, json.RawMessage(params), at(req), nat(dec), nat(fin), nat(until), at(next)
	return
}

// ActionFilter says which actions are wanted.
type ActionFilter struct {
	Status, Kind, Text, Agent string
	Incident                  int64
}

// Actions returns actions, newest first.
func (s *Store) Actions(ctx context.Context, f ActionFilter, p Page) ([]Action, int, error) {
	w := &where{}
	if f.Status != "" {
		w.add("status IN (SELECT value FROM json_each(?))", js(strings.Split(f.Status, ",")))
	}
	if f.Kind != "" {
		w.add("kind = ?", f.Kind)
	}
	if f.Agent != "" {
		w.add("agent = ?", f.Agent)
	}
	if f.Incident != 0 {
		w.add("incident_id = ?", f.Incident)
	}
	if f.Text != "" {
		w.add(`(target LIKE ? ESCAPE '\' OR reason LIKE ? ESCAPE '\')`, like(f.Text), like(f.Text))
	}
	return paged(ctx, s, scanAction, actionColumns, `actions`, w, `id DESC`, p)
}

// Action finds one action.
func (s *Store) Action(ctx context.Context, id int64) (Action, error) {
	return one(ctx, s.r, scanAction, `SELECT `+actionColumns+` FROM actions WHERE id = ?`, id)
}

// ErrExists says that the same action was already asked for.
var ErrExists = errors.New("this action exists already")

// AddAction stores a new action. What the audit log says about an action depends
// on what has become of it, so its entries are made here, in the transaction.
func (s *Store) AddAction(ctx context.Context, a Action, log ...func(Action) Entry) (id int64, err error) {
	err = s.change(ctx, func(tx *sql.Tx) error {
		if len(a.Params) == 0 {
			a.Params = json.RawMessage("{}")
		}
		r, err := tx.ExecContext(ctx, `INSERT INTO actions (incident_id, policy_id, kind, target, agent, params, reason, status, requested_by, requested, decided_by, decided, until, result)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, nzero(a.IncidentID), nzero(a.PolicyID), a.Kind, a.Target, a.Agent, string(a.Params), a.Reason, a.Status, a.RequestedBy, ms(a.Requested), a.DecidedBy, nms(a.Decided), nms(a.Until), a.Result)
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE constraint") {
				return ErrExists
			}
			return err
		}
		if id, err = r.LastInsertId(); err != nil {
			return err
		}
		if a.ID = id; a.IncidentID != 0 {
			if err := addHistory(ctx, tx, a.IncidentID, a.RequestedBy, "action "+a.Status, fmt.Sprintf("#%d %s %s", id, a.Kind, a.Target)); err != nil {
				return err
			}
		}
		return s.auditAction(ctx, tx, a, log)
	})
	return id, err
}

func (s *Store) auditAction(ctx context.Context, tx *sql.Tx, a Action, log []func(Action) Entry) error {
	for _, f := range log {
		if err := s.addAudit(ctx, tx, f(a)); err != nil {
			return err
		}
	}
	return nil
}

func nzero(v int64) any {
	if v == 0 {
		return nil
	}
	return v
}

// MoveAction changes the state of an action, but only when it is still in one
// of the states that the caller expects. Two people who decide at the same time
// therefore cannot both succeed.
func (s *Store) MoveAction(ctx context.Context, id int64, from []string, to, actor, result string, set func(*Action), log ...func(Action) Entry) (Action, error) {
	var out Action
	err := s.change(ctx, func(tx *sql.Tx) (err error) {
		if out, err = moveAction(ctx, tx, id, from, to, actor, result, set); err != nil {
			return err
		}
		return s.auditAction(ctx, tx, out, log)
	})
	return out, err
}

func moveAction(ctx context.Context, tx *sql.Tx, id int64, from []string, to, actor, result string, set func(*Action)) (Action, error) {
	a, err := one(ctx, tx, scanAction, `SELECT `+actionColumns+` FROM actions WHERE id = ?`, id)
	if err != nil {
		return a, err
	}
	ok := false
	for _, f := range from {
		ok = ok || a.Status == f
	}
	if !ok {
		return a, &Conflict{"the action is " + a.Status}
	}
	old := a.Status
	a.Status = to
	if result != "" {
		a.Result = result
	}
	now := time.Now()
	switch to {
	case "queued", "rejected":
		if old == "proposed" {
			a.DecidedBy, a.Decided = actor, now
		}
	case "done", "failed", "undone", "expired":
		a.Finished = now
	}
	if set != nil {
		set(&a)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE actions SET status = ?, decided_by = ?, decided = ?, finished = ?, until = ?, result = ?, attempts = ?, next_try = ?, agent = ?, params = ?, reason = ?, policy_id = ? WHERE id = ?`,
		a.Status, a.DecidedBy, nms(a.Decided), nms(a.Finished), nms(a.Until), a.Result, a.Attempts, ms(a.NextTry), a.Agent, string(a.Params), a.Reason, nzero(a.PolicyID), id); err != nil {
		return a, err
	}
	if a.IncidentID != 0 && old != to {
		return a, addHistory(ctx, tx, a.IncidentID, actor, "action "+to, strings.TrimSpace(fmt.Sprintf("#%d %s %s %s", id, a.Kind, a.Target, result)))
	}
	return a, nil
}

// TakeBack ends a measure and what it has put on the list. When another measure
// still wants the same, the decision stays in the name of that one.
func (s *Store) TakeBack(ctx context.Context, id int64, kind, by string, log ...func(Action) Entry) (a Action, err error) {
	err = s.change(ctx, func(tx *sql.Tx) error {
		if a, err = one(ctx, tx, scanAction, `SELECT `+actionColumns+` FROM actions WHERE id = ?`, id); err != nil {
			return err
		}
		result := "taken back by " + by
		other, err := sameMeasure(ctx, tx, a)
		switch {
		case err == nil:
			result += "; " + other.stillHolds()
			_, err = tx.ExecContext(ctx, `UPDATE decisions SET seq = `+nextSeq+`, action_id = ?, reason = ?, until = ? WHERE kind = ? AND value = ? AND active = 1`, other.ID, other.Reason, nms(other.Until), kind, a.Target)
		case errors.Is(err, ErrNotFound):
			_, err = tx.ExecContext(ctx, `UPDATE decisions SET active = 0, seq = `+nextSeq+`, ended = ?, ended_by = ? WHERE kind = ? AND value = ? AND active = 1`, ms(time.Now()), by, kind, a.Target)
		}
		if err != nil {
			return err
		}
		if a, err = moveAction(ctx, tx, id, []string{"done"}, "undone", by, result, nil); err != nil {
			return err
		}
		return s.auditAction(ctx, tx, a, log)
	})
	return a, err
}

func (a Action) stillHolds() string {
	end := ""
	if !a.Until.IsZero() {
		end = " until " + a.Until.UTC().Format("2 January 2006 15:04 UTC")
	}
	return fmt.Sprintf("but measure %d by %s keeps it in force%s", a.ID, a.RequestedBy, end)
}

// Another finds a measure that wants the same as this one and still holds, or
// ErrNotFound, and says so in words.
func (s *Store) Another(ctx context.Context, a Action) (string, error) {
	other, err := sameMeasure(ctx, s.r, a)
	return other.stillHolds(), err
}

func sameMeasure(ctx context.Context, q querier, a Action) (Action, error) {
	return one(ctx, q, scanAction, `SELECT `+actionColumns+` FROM actions WHERE status = 'done' AND kind = ? AND target = ? AND agent = ? AND id <> ? AND (until IS NULL OR until > ?)
		ORDER BY until IS NULL DESC, until DESC LIMIT 1`, a.Kind, a.Target, a.Agent, a.ID, ms(time.Now()))
}

// DueActions returns actions of a state whose time has come.
func (s *Store) DueActions(ctx context.Context, status string, now time.Time) ([]Action, error) {
	return rows(ctx, s.r, scanAction, `SELECT `+actionColumns+` FROM actions WHERE status = ? AND next_try <= ? ORDER BY id LIMIT 200`, status, ms(now))
}

// DueQueued returns the queued webhooks whose time has come, or else everything
// else that is queued. They are read apart, so that many webhooks which wait for
// a slow server cannot push a block out of the first 200.
func (s *Store) DueQueued(ctx context.Context, webhooks bool, now time.Time) ([]Action, error) {
	return rows(ctx, s.r, scanAction, `SELECT `+actionColumns+` FROM actions WHERE status = 'queued' AND (kind = 'webhook') = ? AND next_try <= ? ORDER BY id LIMIT 200`, webhooks, ms(now))
}

// DoneActions returns the next actions that were carried out and not ended,
// after the given ID, until there are none. Unlike pages, which stop at an
// offset, this reaches every one of them.
func (s *Store) DoneActions(ctx context.Context, after int64) ([]Action, error) {
	// The + keeps SQLite on the order of the IDs instead of sorting every round.
	return rows(ctx, s.r, scanAction, `SELECT `+actionColumns+` FROM actions WHERE +status = 'done' AND id > ? ORDER BY id LIMIT 500`, after)
}

// EndedActions returns finished actions whose effect has to end now.
func (s *Store) EndedActions(ctx context.Context, now time.Time) ([]Action, error) {
	return rows(ctx, s.r, scanAction, `SELECT `+actionColumns+` FROM actions WHERE status = 'done' AND until IS NOT NULL AND until <= ? ORDER BY id LIMIT 200`, ms(now))
}

// CountActions counts what somebody, or a policy, has let run since a time.
func (s *Store) CountActions(ctx context.Context, kind, by string, since time.Time) (n int, err error) {
	err = s.r.QueryRowContext(ctx, `SELECT count(*) FROM actions WHERE kind = ? AND decided_by = ? AND decided >= ? AND status <> 'rejected'`, kind, by, ms(since)).Scan(&n)
	return
}

// --- decisions

// Decision is something that enforcers have to refuse.
type Decision struct {
	ID       int64     `json:"id"`
	Seq      int64     `json:"seq"`
	Kind     string    `json:"kind"` // ip, network, user or session
	Value    string    `json:"value"`
	Active   bool      `json:"active"`
	Reason   string    `json:"reason"`
	ActionID int64     `json:"action_id,omitempty"`
	Created  time.Time `json:"created"`
	Until    time.Time `json:"until,omitzero"`
	Ended    time.Time `json:"ended,omitzero"`
	EndedBy  string    `json:"ended_by,omitempty"`
}

const decisionColumns = `id, seq, kind, value, active, reason, action_id, created, until, ended, ended_by`

func scanDecision(r scanner) (d Decision, err error) {
	var act, until, ended sql.NullInt64
	var c int64
	err = r.Scan(&d.ID, &d.Seq, &d.Kind, &d.Value, &d.Active, &d.Reason, &act, &c, &until, &ended, &d.EndedBy)
	d.ActionID, d.Created, d.Until, d.Ended = act.Int64, at(c), nat(until), nat(ended)
	return
}

// The number is the time in milliseconds, or one more than the last. Numbers
// must never be used again, also not after old decisions were removed or a
// backup was restored: an enforcer that knows a higher one would miss them.
const nextSeq = `(SELECT max(coalesce(max(seq), 0) + 1, CAST(unixepoch('subsec') * 1000 AS INTEGER)) FROM decisions)`

const maxChanges = 10_000 // in one answer

// Decide adds a decision. When the same one is active already, the longer
// duration wins.
func (s *Store) Decide(ctx context.Context, d Decision) error {
	return s.change(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO decisions (seq, kind, value, reason, action_id, created, until) VALUES (`+nextSeq+`, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (kind, value) WHERE active = 1 DO UPDATE SET seq = `+nextSeq+`, action_id = excluded.action_id, reason = excluded.reason,
			until = CASE WHEN until IS NULL OR excluded.until IS NULL THEN NULL ELSE max(until, excluded.until) END`,
			d.Kind, d.Value, d.Reason, nzero(d.ActionID), ms(time.Now()), nms(d.Until))
		return err
	})
}

// EndDecisions ends those whose time is over.
func (s *Store) EndDecisions(ctx context.Context, now time.Time) (int64, error) {
	r, err := s.w.ExecContext(ctx, `UPDATE decisions SET active = 0, seq = `+nextSeq+`, ended = ?, ended_by = 'expired' WHERE active = 1 AND until IS NOT NULL AND until <= ?`, ms(now), ms(now))
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}

// Decisions returns active decisions, or with all also those that have ended.
func (s *Store) Decisions(ctx context.Context, all bool, text string, p Page) ([]Decision, int, error) {
	w := &where{}
	if !all {
		w.add("active = 1 AND (until IS NULL OR until > ?)", ms(time.Now()))
	}
	if text != "" {
		w.add(`(value LIKE ? ESCAPE '\' OR reason LIKE ? ESCAPE '\')`, like(text), like(text))
	}
	return paged(ctx, s, scanDecision, decisionColumns, `decisions`, w, `active DESC, id DESC`, p)
}

// DecisionsSince returns what has changed after a number, and the newest
// number. full means that the list is everything that is active, and replaces
// what the enforcer has. That is the answer to 0, to a number that this database
// has never given, and when too much has changed.
func (s *Store) DecisionsSince(ctx context.Context, seq int64) (list []Decision, last int64, full bool, err error) {
	// The number comes first: what is added in between is delivered twice, and
	// not never.
	if err = s.r.QueryRowContext(ctx, `SELECT coalesce(max(seq), 0) FROM decisions`).Scan(&last); err != nil {
		return nil, 0, false, err
	}
	full = seq <= 0 || seq > last
	if !full {
		list, err = rows(ctx, s.r, scanDecision, `SELECT `+decisionColumns+` FROM decisions WHERE seq > ? ORDER BY seq LIMIT ?`, seq, maxChanges+1)
		full = len(list) > maxChanges
	}
	if full && err == nil {
		list, err = rows(ctx, s.r, scanDecision, `SELECT `+decisionColumns+` FROM decisions WHERE active = 1 AND (until IS NULL OR until > ?) ORDER BY seq`, ms(time.Now()))
	}
	if err != nil {
		return nil, 0, false, err
	}
	for _, d := range list {
		last = max(last, d.Seq)
	}
	return list, last, full, nil
}

// --- allowlist

// Allowed is something that no measure may ever hit.
type Allowed struct {
	ID        int64     `json:"id"`
	Kind      string    `json:"kind"` // network, user or host
	Value     string    `json:"value"`
	Reason    string    `json:"reason"`
	CreatedBy string    `json:"created_by"`
	Created   time.Time `json:"created"`
	Until     time.Time `json:"until,omitzero"`
}

// Allowlist lists the entries that still hold.
func (s *Store) Allowlist(ctx context.Context) ([]Allowed, error) {
	return rows(ctx, s.r, func(r scanner) (a Allowed, err error) {
		var c int64
		var u sql.NullInt64
		err = r.Scan(&a.ID, &a.Kind, &a.Value, &a.Reason, &a.CreatedBy, &c, &u)
		a.Created, a.Until = at(c), nat(u)
		return
	}, `SELECT id, kind, value, reason, created_by, created, until FROM allowlist WHERE until IS NULL OR until > ? ORDER BY kind, value`, ms(time.Now()))
}

// Allow adds an entry to the allowlist.
func (s *Store) Allow(ctx context.Context, a Allowed, log ...Entry) (int64, error) {
	id, err := s.insert(ctx, log, `INSERT INTO allowlist (id, kind, value, reason, created_by, created, until) VALUES (`+next("allowlist")+`, ?, ?, ?, ?, ?, ?)`, a.Kind, a.Value, a.Reason, a.CreatedBy, ms(time.Now()), nms(a.Until))
	return id, unique(err, "this entry exists already")
}

// Disallow removes an entry.
func (s *Store) Disallow(ctx context.Context, id int64, log ...Entry) error {
	return s.touch(ctx, log, `DELETE FROM allowlist WHERE id = ?`, id)
}

// --- notifications

// Channel is a place where people are told about incidents. URL and Secret are
// sealed, because the address of a chat hook is itself a credential.
type Channel struct {
	ID       int64     `json:"id"`
	Name     string    `json:"name"`
	Kind     string    `json:"kind"`
	URL      []byte    `json:"-"`
	Secret   []byte    `json:"-"`
	MinLevel int       `json:"min_level"`
	Enabled  bool      `json:"enabled"`
	LastOK   time.Time `json:"last_ok,omitzero"`
	Error    string    `json:"error,omitempty"`
	Revision string    `json:"revision,omitempty"`
}

func scanChannel(r scanner) (c Channel, err error) {
	var ok sql.NullInt64
	err = r.Scan(&c.ID, &c.Name, &c.Kind, &c.URL, &c.Secret, &c.MinLevel, &c.Enabled, &ok, &c.Error)
	c.LastOK, c.Revision = nat(ok), revision(c.Name, c.Kind, c.URL, c.Secret, c.MinLevel, c.Enabled)
	return
}

const channelColumns = `id, name, kind, url, secret, min_level, enabled, last_ok, error`

// Channels lists all channels.
func (s *Store) Channels(ctx context.Context) ([]Channel, error) {
	return rows(ctx, s.r, scanChannel, `SELECT `+channelColumns+` FROM channels ORDER BY name`)
}

// Channel finds one channel.
func (s *Store) Channel(ctx context.Context, id int64) (Channel, error) {
	return one(ctx, s.r, scanChannel, `SELECT `+channelColumns+` FROM channels WHERE id = ?`, id)
}

// SaveChannel creates or changes a channel. Without URL the old one stays.
func (s *Store) SaveChannel(ctx context.Context, c Channel, log ...Entry) (int64, error) {
	const taken = "there is already a channel with this name"
	if c.ID != 0 {
		return c.ID, s.change(ctx, func(tx *sql.Tx) error {
			old, err := one(ctx, tx, scanChannel, `SELECT `+channelColumns+` FROM channels WHERE id = ?`, c.ID)
			if err == nil {
				err = unchanged(c.Revision, old.Revision)
			}
			if err == nil && old.Kind != c.Kind {
				err = calls(ctx, tx, c.ID) // a policy can only call a webhook
			}
			if err != nil {
				return err
			}
			if !c.Enabled { // when it is switched on again, only news is sent
				if _, err := tx.ExecContext(ctx, `UPDATE outbox SET next_try = 0 WHERE channel_id = ?`, c.ID); err != nil {
					return err
				}
			}
			return unique(changed(tx.ExecContext(ctx, `UPDATE channels SET name = ?, kind = ?, min_level = ?, enabled = ?, error = '', url = coalesce(?, url), secret = coalesce(?, secret) WHERE id = ?`, c.Name, c.Kind, c.MinLevel, c.Enabled, blob(c.URL), blob(c.Secret), c.ID)), taken)
		}, log...)
	}
	id, err := s.insert(ctx, log, `INSERT INTO channels (id, name, kind, url, secret, min_level, enabled) VALUES (`+next("channels")+`, ?, ?, ?, ?, ?, ?)`, c.Name, c.Kind, c.URL, blob(c.Secret), c.MinLevel, c.Enabled)
	return id, unique(err, taken)
}

func blob(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return b
}

// DropChannel removes a channel.
func (s *Store) DropChannel(ctx context.Context, id int64, log ...Entry) error {
	return s.change(ctx, func(tx *sql.Tx) error {
		if err := calls(ctx, tx, id); err != nil {
			return err
		}
		return changed(tx.ExecContext(ctx, `DELETE FROM channels WHERE id = ?`, id))
	}, log...)
}

// calls refuses to touch a channel that a policy calls.
func calls(ctx context.Context, tx *sql.Tx, id int64) error {
	var name string
	switch err := tx.QueryRowContext(ctx, `SELECT name FROM policies WHERE json_extract(spec, '$.channel') = ? LIMIT 1`, id).Scan(&name); {
	case err == sql.ErrNoRows:
		return nil
	case err != nil:
		return err
	}
	return &Conflict{"the policy " + name + " calls this channel; change the policy first"}
}

// Message is a notification that waits for delivery.
type Message struct {
	ID        int64
	ChannelID int64
	Subject   string
	Body      string
	Attempts  int
}

// Notify queues a message for a channel. The same subject is sent only once.
func (s *Store) Notify(ctx context.Context, channel int64, subject, body string) error {
	now := ms(time.Now())
	_, err := s.w.ExecContext(ctx, `INSERT OR IGNORE INTO outbox (channel_id, subject, body, created, next_try) VALUES (?, ?, ?, ?, ?)`, channel, subject, body, now, now)
	return err
}

// Messages returns those that should be delivered now.
func (s *Store) Messages(ctx context.Context, now time.Time) ([]Message, error) {
	return rows(ctx, s.r, func(r scanner) (m Message, err error) {
		err = r.Scan(&m.ID, &m.ChannelID, &m.Subject, &m.Body, &m.Attempts)
		return
	}, `SELECT o.id, o.channel_id, o.subject, o.body, o.attempts FROM outbox o JOIN channels c ON c.id = o.channel_id WHERE c.enabled = 1 AND o.next_try > 0 AND o.next_try <= ? ORDER BY o.id LIMIT 100`, ms(now))
}

// Delivered records how sending a message went. next is when to try again; the
// zero time means never.
func (s *Store) Delivered(ctx context.Context, m Message, failure string, next time.Time) error {
	return s.change(ctx, func(tx *sql.Tx) error {
		until, ok := int64(0), any(nil)
		if failure == "" {
			ok = ms(time.Now())
		} else if !next.IsZero() {
			until = ms(next)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE outbox SET attempts = attempts + 1, next_try = ? WHERE id = ?`, until, m.ID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE channels SET error = ?, last_ok = coalesce(?, last_ok) WHERE id = ?`, failure, ok, m.ChannelID)
		return err
	})
}
