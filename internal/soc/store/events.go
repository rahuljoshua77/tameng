package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/event"
)

// Files of days that nobody asks for are closed again.
const (
	keepOpen  = 40
	closeIdle = 10 * time.Minute
)

func dayOf(t time.Time) string { return t.UTC().Format("20060102") }

func (s *Store) partition(name string, create bool) (*partition, error) {
	if !reDay.MatchString(name) {
		return nil, fmt.Errorf("%q is not a day", name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if p := s.parts[name]; p != nil {
		p.used = time.Now()
		return p, nil
	}
	path := filepath.Join(s.dir, "events", name+".db")
	if _, err := os.Stat(path); err != nil && !create {
		return nil, ErrNotFound
	}
	if len(s.parts) >= keepOpen {
		for n, p := range s.parts {
			if time.Since(p.used) > closeIdle {
				_ = p.r.Close()
				_ = p.w.Close()
				delete(s.parts, n)
			}
		}
	}
	w, r, err := openFile(path, "events")
	if err != nil {
		return nil, err
	}
	p := &partition{name: name, w: w, r: r, used: time.Now()}
	s.parts[name] = p
	return p, nil
}

// AddEvents stores events in one transaction for each day of arrival. Events
// that are there already are left alone, so that a batch can be repeated.
func (s *Store) AddEvents(ctx context.Context, events []*event.Event) error {
	days := map[string][]*event.Event{}
	for _, e := range events {
		d := dayOf(e.Received)
		days[d] = append(days[d], e)
	}
	for day, list := range days {
		err := s.addDay(ctx, day, list)
		if corrupt(err) {
			if err = s.setAside(ctx, day, err); err == nil {
				err = s.addDay(ctx, day, list)
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) addDay(ctx context.Context, day string, list []*event.Event) error {
	p, err := s.partition(day, true)
	if err != nil {
		return err
	}
	tx, err := p.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	n, first, last, err := insertEvents(ctx, tx, list)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	_, err = s.w.ExecContext(ctx, `INSERT INTO partitions VALUES (?, ?, ?, ?) ON CONFLICT (name) DO UPDATE SET
		first = excluded.first, last = excluded.last, events = excluded.events`, day, first, last, n)
	if err != nil {
		// %v, not %w: damage to the main database must not make AddEvents put
		// the sound file of this day aside.
		return fmt.Errorf("the overview of the days: %v", err)
	}
	return nil
}

// insertEvents returns how many events the day has now, and from when to when.
// It reads this from the file itself: after a crash the overview may be older
// than the file, and the same events are then stored once more.
func insertEvents(ctx context.Context, tx *sql.Tx, list []*event.Event) (n, first, last int64, err error) {
	st, err := tx.PrepareContext(ctx, `INSERT OR IGNORE INTO events
		(id, time, received, source, agent, host, dataset, category, action, outcome, src, dst, usr, message, log, fields)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return 0, 0, 0, err
	}
	defer st.Close()
	for _, e := range list {
		fields, err := json.Marshal(e.Fields)
		if err != nil {
			return 0, 0, 0, err
		}
		if _, err = st.ExecContext(ctx, e.ID, ms(e.Time), ms(e.Received), e.Source, e.Agent, e.Host, e.Dataset, e.Category, e.Action, e.Outcome,
			e.Fields["source.ip"], e.Fields["destination.ip"], strings.ToLower(e.Fields["user.name"]), e.Message,
			e.Log.Category+"|"+e.Log.Product+"|"+e.Log.Service, string(fields)); err != nil {
			return 0, 0, 0, err
		}
	}
	// Single events are never removed, so the highest number is their count.
	err = tx.QueryRowContext(ctx, `SELECT (SELECT max(n) FROM events), (SELECT min(time) FROM events), (SELECT max(time) FROM events)`).Scan(&n, &first, &last)
	return n, first, last, err
}

const eventColumns = `id, time, received, source, agent, host, dataset, category, action, outcome, message, log, fields`

func scanEvent(r scanner) (*event.Event, error) {
	var e event.Event
	var t, rec int64
	var log, fields string
	if err := r.Scan(&e.ID, &t, &rec, &e.Source, &e.Agent, &e.Host, &e.Dataset, &e.Category, &e.Action, &e.Outcome, &e.Message, &log, &fields); err != nil {
		return nil, err
	}
	e.Time, e.Received = at(t), at(rec)
	if l := strings.SplitN(log, "|", 3); len(l) == 3 {
		e.Log = event.Log{Category: l[0], Product: l[1], Service: l[2]}
	}
	return &e, json.Unmarshal([]byte(fields), &e.Fields)
}

// also reads one column more than the function that gets it knows about.
type also struct {
	r    scanner
	more any
}

func (a also) Scan(dest ...any) error { return a.r.Scan(append(dest, a.more)...) }

// scan waits for its turn when a search has to read every event of the time in
// question, which is hard work. Only a few of these run at once, so that all
// other pages stay fast.
func (s *Store) scan(ctx context.Context, hard bool) (free func(), err error) {
	if !hard {
		return func() {}, nil
	}
	select {
	case s.scans <- struct{}{}:
		return func() { <-s.scans }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// hard says that the columns with an index are not enough.
func (f EventFilter) hard() bool {
	for n := range f.Fields {
		if _, ok := countable[n]; !ok {
			return true
		}
	}
	return f.Text != ""
}

// EventFilter says which events are wanted. Empty parts do not matter.
type EventFilter struct {
	From, To                                          time.Time
	Source, Agent, Host, Dataset, Category            string
	Action, Outcome, Src, Dst, IP, User, Text, Ignore string
	Fields                                            map[string]string // any other field, * as wildcard at the end
}

var reField = regexp.MustCompile(`^[A-Za-z0-9_.@-]{1,128}$`)

func (f EventFilter) where() (*where, error) {
	w := &where{}
	if !f.From.IsZero() {
		w.add("time >= ?", ms(f.From))
	}
	if !f.To.IsZero() {
		w.add("time < ?", ms(f.To))
	}
	for _, c := range [...]struct{ col, val string }{
		{"source", f.Source}, {"agent", f.Agent}, {"dataset", f.Dataset}, {"category", f.Category}, {"action", f.Action}, {"outcome", f.Outcome},
	} {
		if c.val != "" {
			w.add(c.col+" = ?", c.val)
		}
	}
	// The second condition lets SQLite use the partial index.
	if f.Host != "" {
		w.add("host = ? AND host <> ''", f.Host)
	}
	if f.Src != "" {
		w.add("src = ? AND src <> ''", f.Src)
	}
	if f.Dst != "" {
		w.add("dst = ? AND dst <> ''", f.Dst)
	}
	if f.IP != "" {
		w.add("((src = ? AND src <> '') OR (dst = ? AND dst <> ''))", f.IP, f.IP)
	}
	if f.User != "" {
		w.add("usr = ? AND usr <> ''", strings.ToLower(f.User))
	}
	if f.Text != "" {
		w.add(`(message LIKE ? ESCAPE '\' OR fields LIKE ? ESCAPE '\')`, like(f.Text), like(f.Text))
	}
	names := make([]string, 0, len(f.Fields))
	for n := range f.Fields {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		if !reField.MatchString(n) {
			return nil, fmt.Errorf("%q is not the name of a field", n)
		}
		v, start := f.Fields[n], strings.TrimPrefix(like(strings.TrimSuffix(f.Fields[n], "*")), "%")
		if col, ok := countable[n]; ok {
			switch {
			case v == "*":
				w.add(col + " <> ''")
			case col == "usr" && !strings.HasSuffix(v, "*"):
				w.add("usr = ?", strings.ToLower(v))
			case strings.HasSuffix(v, "*"):
				w.add(col+` LIKE ? ESCAPE '\'`, start)
			default:
				w.add(col+" = ?", v)
			}
			continue
		}
		path := `$."` + n + `"`
		switch {
		case v == "*":
			w.add("json_extract(fields, ?) IS NOT NULL", path)
		case strings.HasSuffix(v, "*"):
			w.add(`json_extract(fields, ?) LIKE ? ESCAPE '\'`, path, start)
		default:
			w.add("json_extract(fields, ?) = ?", path, v)
		}
	}
	return w, nil
}

type span struct {
	name        string
	first, last int64
	events      int64
}

// spans returns the days that can contain events of a time, newest first.
func (s *Store) spans(ctx context.Context, from, to time.Time) ([]span, error) {
	w := &where{}
	if !from.IsZero() {
		w.add("last >= ?", ms(from))
	}
	if !to.IsZero() {
		w.add("first < ?", ms(to))
	}
	return rows(ctx, s.r, func(r scanner) (p span, err error) { err = r.Scan(&p.name, &p.first, &p.last, &p.events); return }, `SELECT name, first, last, events FROM partitions`+w.String()+` ORDER BY last DESC`, w.args...)
}

// Events returns the newest matching events and the cursor for the next page,
// which is empty on the last one.
func (s *Store) Events(ctx context.Context, f EventFilter, limit int, cursor string) ([]*event.Event, string, error) {
	limit, _ = Page{Limit: limit}.clean()
	w, err := f.where()
	if err != nil {
		return nil, "", err
	}
	// The order is time, day of arrival, place in the file: the last two are for
	// events of the same moment, and the indexes contain them already.
	var ct, cn int64
	var cday string
	if cursor != "" {
		p := strings.Split(cursor, "_")
		ok := len(p) == 3 && len(p[1]) == 8
		if ok {
			var e1, e2 error
			ct, e1 = strconv.ParseInt(p[0], 10, 64)
			cn, e2 = strconv.ParseInt(p[2], 10, 64)
			cday, ok = p[1], e1 == nil && e2 == nil
		}
		if !ok {
			return nil, "", errors.New("the cursor is not valid")
		}
		if to := at(ct + 1); f.To.IsZero() || to.Before(f.To) {
			f.To = to
		}
	}
	free, err := s.scan(ctx, f.hard())
	if err != nil {
		return nil, "", err
	}
	defer free()
	parts, err := s.spans(ctx, f.From, f.To)
	if err != nil {
		return nil, "", err
	}
	type hit struct {
		e   *event.Event
		day string
		n   int64
	}
	var out []hit
	for _, p := range parts {
		// Later files cannot contain anything newer than what we have.
		if len(out) > limit && ms(out[limit].e.Time) > p.last {
			break
		}
		here := &where{slices.Clone(w.parts), slices.Clone(w.args)}
		switch {
		case cday == "":
		case p.name < cday:
			here.add("time <= ?", ct)
		case p.name == cday:
			here.add("time <= ? AND (time < ? OR n < ?)", ct, ct, cn)
		default:
			here.add("time < ?", ct)
		}
		var more []hit
		if err := s.read(p, func(db *sql.DB) (err error) {
			more, err = rows(ctx, db, func(r scanner) (h hit, err error) {
				h.day = p.name
				h.e, err = scanEvent(also{r, &h.n})
				return h, err
			}, `SELECT `+eventColumns+`, n FROM events`+here.String()+` ORDER BY time DESC, n DESC LIMIT ?`, append(here.args, limit+1)...)
			return err
		}); err != nil {
			return nil, "", err
		}
		out = append(out, more...)
		slices.SortFunc(out, func(a, b hit) int {
			return cmp.Or(b.e.Time.Compare(a.e.Time), cmp.Compare(b.day, a.day), cmp.Compare(b.n, a.n))
		})
		if len(out) > limit+1 {
			out = out[:limit+1]
		}
	}
	next := ""
	if len(out) > limit {
		out = out[:limit]
		h := out[limit-1]
		next = fmt.Sprintf("%d_%s_%d", ms(h.e.Time), h.day, h.n)
	}
	list := make([]*event.Event, len(out))
	for i, h := range out {
		list[i] = h.e
	}
	return list, next, nil
}

// Event finds one event by its identifier, also when only the copy that belongs
// to an alert is left.
func (s *Store) Event(ctx context.Context, id string) (*event.Event, error) {
	from, to := time.Time{}, time.Time{}
	if t, ok := event.KeyTime(id); ok {
		from, to = t, t.Add(time.Millisecond)
	}
	parts, err := s.spans(ctx, from, to)
	if err != nil {
		return nil, err
	}
	for _, p := range parts {
		var e *event.Event
		if err := s.read(p, func(db *sql.DB) (err error) {
			x, err := one(ctx, db, scanEvent, `SELECT `+eventColumns+` FROM events WHERE id = ?`, id)
			if err == nil {
				e = x
			}
			return err
		}); e != nil || err != nil {
			return e, err
		}
	}
	return one(ctx, s.r, func(r scanner) (*event.Event, error) {
		var b string
		if err := r.Scan(&b); err != nil {
			return nil, err
		}
		e := &event.Event{}
		return e, json.Unmarshal([]byte(b), e)
	}, `SELECT event FROM evidence WHERE event_id = ? LIMIT 1`, id)
}

// EachEvent hands over matching events from the oldest to the newest, for
// testing rules on what has happened. It stops when f returns false.
func (s *Store) EachEvent(ctx context.Context, f EventFilter, do func(*event.Event) bool) error {
	w, err := f.where()
	if err != nil {
		return err
	}
	parts, err := s.spans(ctx, f.From, f.To)
	if err != nil {
		return err
	}
	slices.Reverse(parts)
	for _, p := range parts {
		stop := false
		if err := s.read(p, func(db *sql.DB) error {
			rs, err := db.QueryContext(ctx, `SELECT `+eventColumns+` FROM events`+w.String()+` ORDER BY time, n`, w.args...)
			if err != nil {
				return err
			}
			defer rs.Close()
			for rs.Next() {
				e, err := scanEvent(rs)
				if err != nil {
					return err
				}
				if stop = !do(e); stop {
					return nil
				}
			}
			return rs.Err()
		}); err != nil || stop {
			return err
		}
	}
	return nil
}

// Count is a value with how often it occurs.
type Count struct {
	Value string `json:"value"`
	N     int64  `json:"n"`
}

// columns that may be counted, by the name that the API uses.
var countable = map[string]string{
	"source.ip": "src", "destination.ip": "dst", "user.name": "usr", "host": "host", "dataset": "dataset", "category": "category",
	"action": "action", "outcome": "outcome", "source": "source", "agent": "agent",
	// The same by the names that rules use.
	"host.name": "host", "event.dataset": "dataset", "event.category": "category", "event.action": "action", "event.outcome": "outcome",
	"event.source": "source", "agent.id": "agent", "message": "message",
}

// TopValues counts the values of a field among matching events.
func (s *Store) TopValues(ctx context.Context, f EventFilter, field string, limit int) ([]Count, error) {
	w, err := f.where()
	if err != nil {
		return nil, err
	}
	col, ok := countable[field]
	args := []any{}
	if ok {
		w.add(col + " <> ''")
	} else {
		if !reField.MatchString(field) {
			return nil, fmt.Errorf("%q is not the name of a field", field)
		}
		col = "json_extract(fields, ?)"
		args = append(args, `$."`+field+`"`)
		w.add("v IS NOT NULL")
	}
	parts, err := s.spans(ctx, f.From, f.To)
	if err != nil {
		return nil, err
	}
	free, err := s.scan(ctx, !ok || f.hard())
	if err != nil {
		return nil, err
	}
	defer free()
	sum := map[string]int64{}
	for _, p := range parts {
		var cs []Count
		if err := s.read(p, func(db *sql.DB) (err error) {
			cs, err = rows(ctx, db, func(r scanner) (c Count, err error) { err = r.Scan(&c.Value, &c.N); return },
				`SELECT `+col+` AS v, count(*) AS n FROM events`+w.String()+` GROUP BY v ORDER BY n DESC LIMIT 5000`, append(slices.Clone(args), w.args...)...)
			return err
		}); err != nil {
			return nil, err
		}
		for _, c := range cs {
			sum[c.Value] += c.N
		}
	}
	return top(sum, limit), nil
}

func top(sum map[string]int64, limit int) []Count {
	out := make([]Count, 0, len(sum))
	for v, n := range sum {
		out = append(out, Count{v, n})
	}
	slices.SortFunc(out, func(a, b Count) int { return cmp.Or(cmp.Compare(b.N, a.N), cmp.Compare(a.Value, b.Value)) })
	return out[:min(len(out), max(limit, 1))]
}

// Point is a number at a time.
type Point struct {
	Time time.Time `json:"time"`
	N    int64     `json:"n"`
}

// EventHistogram counts matching events for each step of time.
func (s *Store) EventHistogram(ctx context.Context, f EventFilter, step time.Duration) ([]Point, error) {
	if f.From.IsZero() || f.To.IsZero() || step < time.Second || f.To.Sub(f.From)/step > 1000 {
		return nil, errors.New("a histogram needs a beginning, an end and at most 1000 steps")
	}
	w, err := f.where()
	if err != nil {
		return nil, err
	}
	parts, err := s.spans(ctx, f.From, f.To)
	if err != nil {
		return nil, err
	}
	free, err := s.scan(ctx, f.hard())
	if err != nil {
		return nil, err
	}
	defer free()
	sum := map[int64]int64{}
	for _, p := range parts {
		var ps [][2]int64
		if err := s.read(p, func(db *sql.DB) (err error) {
			ps, err = rows(ctx, db, func(r scanner) (v [2]int64, err error) { err = r.Scan(&v[0], &v[1]); return },
				`SELECT time / ? AS b, count(*) FROM events`+w.String()+` GROUP BY b`, append([]any{step.Milliseconds()}, w.args...)...)
			return err
		}); err != nil {
			return nil, err
		}
		for _, v := range ps {
			sum[v[0]] += v[1]
		}
	}
	return points(sum, f.From, f.To, step), nil
}

// points fills the gaps with zeros, because "nothing" is an answer as well.
func points(sum map[int64]int64, from, to time.Time, step time.Duration) []Point {
	out := []Point{}
	st := step.Milliseconds()
	for b := ms(from) / st; b*st < ms(to); b++ {
		out = append(out, Point{at(b * st), sum[b]})
	}
	return out
}

// Partitions describes the stored days.
func (s *Store) Partitions(ctx context.Context) (days int, oldest time.Time, events int64, err error) {
	ps, err := s.spans(ctx, time.Time{}, time.Time{})
	for _, p := range ps {
		events += p.events
		if t, e := time.Parse("20060102", p.name); e == nil && (oldest.IsZero() || t.Before(oldest)) {
			oldest = t
		}
	}
	return len(ps), oldest, events, err
}

// DropEvents removes the days that ended before a time.
func (s *Store) DropEvents(ctx context.Context, before time.Time) (dropped []string, err error) {
	names, err := s.partitionFiles()
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		day, err := time.Parse("20060102", n)
		if err != nil || day.AddDate(0, 0, 1).After(before) {
			continue
		}
		if _, err := s.w.ExecContext(ctx, `DELETE FROM partitions WHERE name = ?`, n); err != nil {
			return dropped, err
		}
		s.mu.Lock()
		if p := s.parts[n]; p != nil {
			_ = p.r.Close()
			_ = p.w.Close()
			delete(s.parts, n)
		}
		delete(s.broken, n)
		s.mu.Unlock()
		path := filepath.Join(s.dir, "events", n+".db")
		for _, suffix := range []string{"-wal", "-shm", ""} {
			if err := os.Remove(path + suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
				return dropped, err
			}
		}
		dropped = append(dropped, n)
	}
	// What was put aside holds the same personal data and is kept no longer.
	aside, err := filepath.Glob(filepath.Join(s.dir, "events", "*.damaged-*"))
	for _, f := range aside {
		if day, e := time.Parse("20060102", filepath.Base(f)[:8]); e == nil && !day.AddDate(0, 0, 1).After(before) {
			err = errors.Join(err, os.Remove(f))
		}
	}
	return dropped, err
}
