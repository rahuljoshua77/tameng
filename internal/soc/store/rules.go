package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"time"
)

// RuleRow is the stored part of a rule: its current text and its switch.
type RuleRow struct {
	ID        string    `json:"id"`
	Origin    string    `json:"origin"` // builtin or custom
	Enabled   bool      `json:"enabled"`
	Version   int       `json:"version"`
	Updated   time.Time `json:"updated"`
	UpdatedBy string    `json:"updated_by"`
	Source    string    `json:"-"`
}

const ruleSelect = `SELECT r.id, r.origin, r.enabled, r.version, r.updated, r.updated_by, v.source FROM rules r JOIN rule_versions v ON v.rule_id = r.id AND v.version = r.version`

func scanRule(r scanner) (x RuleRow, err error) {
	var u int64
	err = r.Scan(&x.ID, &x.Origin, &x.Enabled, &x.Version, &u, &x.UpdatedBy, &x.Source)
	x.Updated = at(u)
	return
}

// Rules returns the current version of every rule.
func (s *Store) Rules(ctx context.Context) ([]RuleRow, error) {
	return rows(ctx, s.r, scanRule, ruleSelect+` ORDER BY r.id`)
}

// Rule returns the current version of one rule.
func (s *Store) Rule(ctx context.Context, id string) (RuleRow, error) {
	return one(ctx, s.r, scanRule, ruleSelect+` WHERE r.id = ?`, id)
}

// SaveRules stores own rules and switches them on: all of them or none. A
// changed text becomes a new version. sources has the text for each identifier.
func (s *Store) SaveRules(ctx context.Context, sources map[string]string, author, note string) error {
	return s.change(ctx, func(tx *sql.Tx) error {
		for _, id := range slices.Sorted(maps.Keys(sources)) {
			if _, err := saveRule(ctx, tx, id, "custom", sources[id], author, note); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE rules SET enabled = 1 WHERE id = ?`, id); err != nil {
				return err
			}
		}
		return nil
	})
}

func saveRule(ctx context.Context, tx *sql.Tx, id, origin, source, author, note string) (int, error) {
	now, sum := ms(time.Now()), Hash(source)
	var version int
	var have, haveSum string
	err := tx.QueryRowContext(ctx, `SELECT r.version, r.origin, v.sha256 FROM rules r JOIN rule_versions v ON v.rule_id = r.id AND v.version = r.version WHERE r.id = ?`, id).Scan(&version, &have, &haveSum)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		version = 0
	case err != nil:
		return 0, err
	case have != origin:
		return 0, &Conflict{"the identifier belongs to a built-in rule; switch that one off and give yours another identifier"}
	case haveSum == sum:
		return version, nil
	}
	version++
	if _, err := tx.ExecContext(ctx, `INSERT INTO rules (id, origin, version, updated, updated_by) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET version = excluded.version, updated = excluded.updated, updated_by = excluded.updated_by`, id, origin, version, now, author); err != nil {
		return 0, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO rule_versions VALUES (?, ?, ?, ?, ?, ?, ?)`, id, version, source, sum, author, now, note)
	return version, err
}

// SyncBuiltin brings the rules of this version of the program into the
// database. Those that no longer exist are removed; whether a rule is switched
// on stays as it is.
func (s *Store) SyncBuiltin(ctx context.Context, sources map[string]string, release string) error {
	return s.change(ctx, func(tx *sql.Tx) error {
		have, err := rows(ctx, tx, func(r scanner) (id string, err error) { err = r.Scan(&id); return }, `SELECT id FROM rules WHERE origin = 'builtin'`)
		if err != nil {
			return err
		}
		for _, id := range have {
			if _, ok := sources[id]; !ok {
				if _, err := tx.ExecContext(ctx, `DELETE FROM rules WHERE id = ?`, id); err != nil {
					return err
				}
			}
		}
		for id, src := range sources {
			_, err := saveRule(ctx, tx, id, "builtin", src, "tameng", release)
			if c := (*Conflict)(nil); errors.As(err, &c) {
				// Somebody gave a rule this identifier before the program did. The
				// server has to start all the same; theirs stays in use.
				slog.Warn("a rule of your own has the identifier of a built-in one, which is not used", "rule", id)
			} else if err != nil {
				return err
			}
		}
		return nil
	})
}

// EnableRule switches a rule on or off.
func (s *Store) EnableRule(ctx context.Context, id string, on bool) error {
	return changed(s.w.ExecContext(ctx, `UPDATE rules SET enabled = ? WHERE id = ?`, on, id))
}

// DropRule removes a custom rule with its versions.
func (s *Store) DropRule(ctx context.Context, id string) error {
	return s.change(ctx, func(tx *sql.Tx) error {
		if err := changed(tx.ExecContext(ctx, `DELETE FROM rules WHERE id = ? AND origin = 'custom'`, id)); err != nil {
			return err
		}
		// A new rule may get the same name, and has to begin without them.
		_, err := tx.ExecContext(ctx, `DELETE FROM exceptions WHERE rule_id = ?`, id)
		return err
	})
}

// RuleVersion is an older or the current text of a rule.
type RuleVersion struct {
	Version int       `json:"version"`
	Source  string    `json:"source"`
	SHA256  string    `json:"sha256"`
	Author  string    `json:"author"`
	Created time.Time `json:"created"`
	Note    string    `json:"note"`
}

// RuleVersions returns the history of a rule, newest first.
func (s *Store) RuleVersions(ctx context.Context, id string) ([]RuleVersion, error) {
	return rows(ctx, s.r, func(r scanner) (v RuleVersion, err error) {
		var c int64
		err = r.Scan(&v.Version, &v.Source, &v.SHA256, &v.Author, &c, &v.Note)
		v.Created = at(c)
		return
	}, `SELECT version, source, sha256, author, created, note FROM rule_versions WHERE rule_id = ? ORDER BY version DESC`, id)
}

// RuleResult says how often a rule has alerted and what people thought of it.
type RuleResult struct {
	Alerts        int       `json:"alerts"`
	Confirmed     int       `json:"confirmed"`
	FalsePositive int       `json:"false_positives"`
	Last          time.Time `json:"last,omitzero"`
}

// RuleResults counts the alerts of all rules since a time.
func (s *Store) RuleResults(ctx context.Context, since time.Time) (map[string]RuleResult, error) {
	type row struct {
		id string
		r  RuleResult
	}
	list, err := rows(ctx, s.r, func(r scanner) (x row, err error) {
		var l int64
		err = r.Scan(&x.id, &x.r.Alerts, &x.r.Confirmed, &x.r.FalsePositive, &l)
		x.r.Last = at(l)
		return
	}, `SELECT a.rule_id, count(*), coalesce(sum(i.verdict = 'attack'), 0), coalesce(sum(i.verdict = 'false_positive'), 0), max(a.last)
		FROM alerts a LEFT JOIN incidents i ON i.id = a.incident_id WHERE a.last >= ? GROUP BY a.rule_id`, ms(since))
	out := map[string]RuleResult{}
	for _, x := range list {
		out[x.id] = x.r
	}
	return out, err
}

// --- decoders

// DecoderRow is a decoder that an operator wrote.
type DecoderRow struct {
	Name      string    `json:"name"`
	Source    string    `json:"source"`
	Enabled   bool      `json:"enabled"`
	Updated   time.Time `json:"updated"`
	UpdatedBy string    `json:"updated_by"`
}

// Decoders lists the decoders of the operators.
func (s *Store) Decoders(ctx context.Context) ([]DecoderRow, error) {
	return rows(ctx, s.r, func(r scanner) (d DecoderRow, err error) {
		var u int64
		err = r.Scan(&d.Name, &d.Source, &d.Enabled, &u, &d.UpdatedBy)
		d.Updated = at(u)
		return
	}, `SELECT name, source, enabled, updated, updated_by FROM decoders ORDER BY name`)
}

// SaveDecoder creates or replaces a decoder.
func (s *Store) SaveDecoder(ctx context.Context, d DecoderRow) error {
	_, err := s.w.ExecContext(ctx, `INSERT INTO decoders VALUES (?, ?, ?, ?, ?) ON CONFLICT (name) DO UPDATE SET source = excluded.source, enabled = excluded.enabled, updated = excluded.updated, updated_by = excluded.updated_by`,
		d.Name, d.Source, d.Enabled, ms(time.Now()), d.UpdatedBy)
	return err
}

// DropDecoder removes a decoder.
func (s *Store) DropDecoder(ctx context.Context, name string) error {
	return changed(s.w.ExecContext(ctx, `DELETE FROM decoders WHERE name = ?`, name))
}

// --- exceptions

// Exception keeps a rule quiet for something that is known to be harmless.
type Exception struct {
	ID        int64             `json:"id"`
	RuleID    string            `json:"rule_id"` // * for all rules
	Match     map[string]string `json:"match"`
	Reason    string            `json:"reason"`
	CreatedBy string            `json:"created_by"`
	Created   time.Time         `json:"created"`
	Until     time.Time         `json:"until,omitzero"`
}

// Exceptions lists the exceptions that still hold.
func (s *Store) Exceptions(ctx context.Context) ([]Exception, error) {
	return rows(ctx, s.r, func(r scanner) (x Exception, err error) {
		var m string
		var c int64
		var u sql.NullInt64
		if err = r.Scan(&x.ID, &x.RuleID, &m, &x.Reason, &x.CreatedBy, &c, &u); err != nil {
			return
		}
		x.Created, x.Until = at(c), nat(u)
		return x, json.Unmarshal([]byte(m), &x.Match)
	}, `SELECT id, rule_id, match, reason, created_by, created, until FROM exceptions WHERE until IS NULL OR until > ? ORDER BY id DESC`, ms(time.Now()))
}

// AddException stores an exception.
func (s *Store) AddException(ctx context.Context, x Exception) (int64, error) {
	r, err := s.w.ExecContext(ctx, `INSERT INTO exceptions (id, rule_id, match, reason, created_by, created, until) VALUES (`+next("exceptions")+`, ?, ?, ?, ?, ?, ?)`, x.RuleID, js(x.Match), x.Reason, x.CreatedBy, ms(time.Now()), nms(x.Until))
	if err != nil {
		return 0, err
	}
	return r.LastInsertId()
}

// DropException removes an exception.
func (s *Store) DropException(ctx context.Context, id int64) error {
	return changed(s.w.ExecContext(ctx, `DELETE FROM exceptions WHERE id = ?`, id))
}
