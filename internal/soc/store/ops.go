package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// DeadLetter is a record that could not be turned into an event.
type DeadLetter struct {
	ID      int64     `json:"id"`
	At      time.Time `json:"at"`
	Source  string    `json:"source"`
	Agent   string    `json:"agent,omitempty"`
	Format  string    `json:"format"`
	Host    string    `json:"host,omitempty"`
	Reason  string    `json:"reason"`
	Data    string    `json:"data"`
	Retried int       `json:"retried"`
}

const maxDeadLetters = 20_000

func scanDead(r scanner) (d DeadLetter, err error) {
	var t int64
	err = r.Scan(&d.ID, &t, &d.Source, &d.Agent, &d.Format, &d.Host, &d.Reason, &d.Data, &d.Retried)
	d.At = at(t)
	return
}

const deadColumns = `id, at, source, agent, format, host, reason, data, retried`

// DeadLetters returns records that failed, newest first.
func (s *Store) DeadLetters(ctx context.Context, source, text string, p Page) ([]DeadLetter, int, error) {
	w := &where{}
	if source != "" {
		w.add("source = ?", source)
	}
	if text != "" {
		w.add(`(reason LIKE ? ESCAPE '\' OR data LIKE ? ESCAPE '\')`, like(text), like(text))
	}
	return paged(ctx, s, scanDead, deadColumns, `dead_letters`, w, `id DESC`, p)
}

// OldestDeadLetters returns records that could not be understood, by number or
// the oldest ones.
func (s *Store) OldestDeadLetters(ctx context.Context, ids []int64, n int) ([]DeadLetter, error) {
	w := &where{}
	if len(ids) > 0 {
		w.add("id IN (SELECT value FROM json_each(?))", js(ids))
	}
	return rows(ctx, s.r, scanDead, `SELECT `+deadColumns+` FROM dead_letters`+w.String()+` ORDER BY id LIMIT ?`, append(w.args, n)...)
}

// ForgetDeadLetters removes those that are somewhere else now.
func (s *Store) ForgetDeadLetters(ctx context.Context, l []DeadLetter) error {
	ids := make([]int64, 0, len(l))
	for _, d := range l {
		ids = append(ids, d.ID)
	}
	_, err := s.w.ExecContext(ctx, `DELETE FROM dead_letters WHERE id IN (SELECT value FROM json_each(?))`, js(ids))
	return err
}

func addDead(ctx context.Context, tx *sql.Tx, l []DeadLetter) error {
	for _, d := range l {
		if _, err := tx.ExecContext(ctx, `INSERT INTO dead_letters (at, source, agent, format, host, reason, data, retried) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, ms(d.At), d.Source, d.Agent, d.Format, d.Host, d.Reason, d.Data, d.Retried); err != nil {
			return err
		}
	}
	return nil
}

// DropDeadLetters removes all records that failed.
func (s *Store) DropDeadLetters(ctx context.Context) (int64, error) {
	r, err := s.w.ExecContext(ctx, `DELETE FROM dead_letters`)
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}

// Counter is a number of things of one kind within one minute.
type Counter struct {
	Name, Label string
	Minute      int64 // seconds since 1970
}

// SourceDelta is what a source has delivered since the last checkpoint.
type SourceDelta struct {
	Agent                   string
	First, Last             time.Time
	Events, Bytes, Failures int64
}

// Checkpoint is everything that has to change together with the position in the
// queue, so that a restart neither loses nor repeats anything.
type Checkpoint struct {
	Position int64
	State    []byte
	Counters map[Counter]int64
	Sources  map[string]*SourceDelta
	Assets   []SeenAsset
	Dead     []DeadLetter
}

// LastCheckpoint returns where processing has to continue.
func (s *Store) LastCheckpoint(ctx context.Context) (position int64, state []byte, err error) {
	err = s.r.QueryRowContext(ctx, `SELECT position, state FROM checkpoint WHERE id = 1`).Scan(&position, &state)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil, nil
	}
	return position, state, err
}

// Commit stores a checkpoint.
func (s *Store) Commit(ctx context.Context, c Checkpoint) error {
	return s.change(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO checkpoint VALUES (1, ?, ?, ?) ON CONFLICT DO UPDATE SET position = excluded.position, state = excluded.state, at = excluded.at`, c.Position, c.State, ms(time.Now())); err != nil {
			return err
		}
		if len(c.Counters) > 0 {
			st, err := tx.PrepareContext(ctx, `INSERT INTO counters VALUES (?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET n = n + excluded.n`)
			if err != nil {
				return err
			}
			defer st.Close()
			for k, n := range c.Counters {
				for _, step := range []int64{60, 3600} {
					if _, err := st.ExecContext(ctx, step, k.Minute/step*step, k.Name, k.Label, n); err != nil {
						return err
					}
				}
			}
		}
		for id, d := range c.Sources {
			if _, err := tx.ExecContext(ctx, `INSERT INTO sources (id, agent, first_seen, last_seen, events, bytes, failures) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET
				agent = excluded.agent, last_seen = max(last_seen, excluded.last_seen), events = events + excluded.events, bytes = bytes + excluded.bytes, failures = failures + excluded.failures`,
				id, d.Agent, ms(d.First), ms(d.Last), d.Events, d.Bytes, d.Failures); err != nil {
				return err
			}
		}
		for _, a := range c.Assets {
			if err := seeAsset(ctx, tx, a); err != nil {
				return err
			}
		}
		if err := addDead(ctx, tx, c.Dead); err != nil {
			return err
		}
		if len(c.Dead) > 0 {
			if _, err := tx.ExecContext(ctx, `DELETE FROM dead_letters WHERE id <= (SELECT max(id) FROM dead_letters) - ?`, maxDeadLetters); err != nil {
				return err
			}
		}
		return nil
	})
}

// Sync puts everything that was stored on the disk. A commit alone survives the
// end of the process, but the last ones can be lost when the power fails. That
// does no harm as long as the queue still has the records.
func (s *Store) Sync() error {
	files := []string{filepath.Join(s.dir, "tameng.db-wal")}
	s.mu.Lock()
	for name := range s.parts {
		files = append(files, filepath.Join(s.dir, "events", name+".db-wal"))
	}
	s.mu.Unlock()
	for _, name := range files {
		f, err := os.OpenFile(name, os.O_RDWR, 0)
		if errors.Is(err, os.ErrNotExist) {
			continue // everything is in the database itself, which was synced for that
		}
		if err != nil {
			return err
		}
		err = f.Sync()
		if e := f.Close(); err == nil {
			err = e
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// Counters exist for each minute of the last two days, and for each hour.
const minutesKept = 48 * time.Hour

// Finest returns the shortest step that exists for a time that starts at from.
func Finest(from time.Time) time.Duration {
	if time.Since(from) < minutesKept-time.Hour {
		return time.Minute
	}
	return time.Hour
}

// Series returns a counter over time, one line for each label, with the labels
// beyond the most frequent ones summed up as "other".
func (s *Store) Series(ctx context.Context, name string, from, to time.Time, step time.Duration, lines int) (map[string][]Point, error) {
	if step < Finest(from) {
		return nil, fmt.Errorf("steps shorter than %s are not kept for this time", Finest(from))
	}
	res := int64(3600)
	if step < time.Hour {
		res = 60
	}
	type row struct {
		label string
		b, n  int64
	}
	st := int64(step / time.Second)
	list, err := rows(ctx, s.r, func(r scanner) (x row, err error) { err = r.Scan(&x.label, &x.b, &x.n); return },
		`SELECT label, bucket / ?, sum(n) FROM counters WHERE step = ? AND name = ? AND bucket >= ? AND bucket < ? GROUP BY 1, 2`, st, res, name, from.Unix()/res*res, to.Unix())
	if err != nil {
		return nil, err
	}
	total := map[string]int64{}
	for _, x := range list {
		total[x.label] += x.n
	}
	keep := map[string]bool{}
	for _, c := range top(total, lines) {
		keep[c.Value] = true
	}
	sums := map[string]map[int64]int64{}
	for _, x := range list {
		if !keep[x.label] {
			x.label = "other"
		}
		if sums[x.label] == nil {
			sums[x.label] = map[int64]int64{}
		}
		sums[x.label][x.b] += x.n
	}
	out := map[string][]Point{}
	for l, m := range sums {
		out[l] = points(m, from, to, step)
	}
	return out, nil
}

// Sum adds up a counter for each label.
func (s *Store) Sum(ctx context.Context, name string, from, to time.Time, limit int) ([]Count, error) {
	res := int64(3600)
	if to.Sub(from) <= 24*time.Hour {
		res = int64(Finest(from) / time.Second)
	}
	list, err := rows(ctx, s.r, func(r scanner) (c Count, err error) { err = r.Scan(&c.Value, &c.N); return },
		`SELECT label, sum(n) AS n FROM counters WHERE step = ? AND name = ? AND bucket >= ? AND bucket < ? GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT ?`, res, name, from.Unix()/res*res, to.Unix(), limit)
	return list, err
}

// Keep says how long things are kept.
type Keep struct {
	Events, Alerts, Audit time.Duration
	Once                  []string // measures without a lasting effect; those that worked are history
}

// A message that nobody could receive for so long is no news any more.
const staleMessage = 24 * time.Hour

// Cleanup removes what is older than it has to be. Incidents are removed
// together with their alerts, but only when they are closed.
func (s *Store) Cleanup(ctx context.Context, k Keep, now time.Time) (days []string, err error) {
	if days, err = s.DropEvents(ctx, now.Add(-k.Events)); err != nil {
		return days, err
	}
	old := ms(now.Add(-k.Alerts))
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM alerts WHERE incident_id IN (SELECT id FROM incidents WHERE status = 'closed' AND closed < ?)`, []any{old}},
		{`DELETE FROM alerts WHERE incident_id IS NULL AND last < ?`, []any{old}},
		{`DELETE FROM incidents WHERE status = 'closed' AND closed < ?`, []any{old}},
		{`DELETE FROM actions WHERE status IN ('refused','rejected','undone','expired','failed') AND requested < ?`, []any{old}},
		{`DELETE FROM actions WHERE status = 'done' AND requested < ? AND kind IN (SELECT value FROM json_each(?))`, []any{old, js(k.Once)}},
		{`DELETE FROM decisions WHERE active = 0 AND ended < ?`, []any{old}},
		{`DELETE FROM counters WHERE step = 60 AND bucket < ?`, []any{now.Add(-minutesKept).Unix()}},
		{`DELETE FROM counters WHERE step = 3600 AND bucket < ?`, []any{now.Add(-k.Alerts).Unix()}},
		{`DELETE FROM dead_letters WHERE at < ?`, []any{ms(now.Add(-k.Events))}},
		{`UPDATE outbox SET next_try = 0 WHERE next_try > 0 AND created < ?`, []any{ms(now.Add(-staleMessage))}},
		{`DELETE FROM outbox WHERE created < ? AND next_try = 0`, []any{ms(now.Add(-30 * 24 * time.Hour))}},
		{`DELETE FROM lookups WHERE at < ?`, []any{ms(now.Add(-30 * 24 * time.Hour))}},
		{`DELETE FROM exceptions WHERE until < ?`, []any{old}},
		{`DELETE FROM allowlist WHERE until < ?`, []any{old}},
		{`DELETE FROM enrollments WHERE expires < ?`, []any{old}},
		{`DELETE FROM sources WHERE last_seen < ?`, []any{old}},
		{`DELETE FROM agents WHERE disabled = 1 AND last_seen < ?`, []any{old}},
		{`DELETE FROM vulnerabilities WHERE resolved IS NOT NULL AND resolved < ?`, []any{old}},
		{`DELETE FROM vulnerabilities WHERE agent NOT IN (SELECT id FROM agents)`, nil},
	} {
		if _, err := s.w.ExecContext(ctx, q.sql, q.args...); err != nil {
			return days, fmt.Errorf("%s: %w", q.sql, err)
		}
	}
	if err := s.trimAudit(ctx, now.Add(-k.Audit)); err != nil {
		return days, fmt.Errorf("the audit log: %w", err)
	}
	return days, nil
}
