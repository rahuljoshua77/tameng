package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/event"
)

var (
	ctx    = context.Background()
	master = bytes.Repeat([]byte("k"), 32)
	day0   = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
)

func fresh(t testing.TB) *Store {
	t.Helper()
	s, err := Open(t.TempDir(), master)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func ev(n int, at time.Time, kv ...string) *event.Event {
	e := &event.Event{ID: event.Key(at, fmt.Sprint(n)), Time: at, Received: at, Source: "test", Dataset: "linux.auth", Category: "authentication", Host: "web-1", Message: fmt.Sprintf("line %d", n), Fields: map[string]string{}}
	for i := 0; i+1 < len(kv); i += 2 {
		e.Fields[kv[i]] = kv[i+1]
	}
	return e
}

func TestEvents(t *testing.T) {
	s := fresh(t)
	var list []*event.Event
	for i := range 300 { // three days, a hundred each
		list = append(list, ev(i, day0.Add(time.Duration(i)*(72*time.Hour/300)), "source.ip", fmt.Sprintf("203.0.113.%d", i%5), "user.name", []string{"Alice", "bob"}[i%2], "x.y", fmt.Sprint(i%3)))
	}
	list[7].Message = "a 100%_sure thing"
	must(t, s.AddEvents(ctx, list))
	must(t, s.AddEvents(ctx, list[:50])) // delivered twice
	if n, _, total, err := s.Partitions(ctx); n != 3 || total != 300 || err != nil {
		t.Fatalf("%d days, %d events, %v", n, total, err)
	}
	for name, c := range map[string]struct {
		f EventFilter
		n int
	}{
		"all":          {EventFilter{}, 300},
		"source":       {EventFilter{Src: "203.0.113.1"}, 60},
		"either side":  {EventFilter{IP: "203.0.113.1"}, 60},
		"user":         {EventFilter{User: "ALICE"}, 150},
		"both":         {EventFilter{User: "alice", Src: "203.0.113.1"}, 30},
		"time":         {EventFilter{From: day0.Add(24 * time.Hour), To: day0.Add(48 * time.Hour)}, 100},
		"any field":    {EventFilter{Fields: map[string]string{"x.y": "2"}}, 100},
		"prefix":       {EventFilter{Fields: map[string]string{"source.ip": "203.0.113.*"}}, 300},
		"column":       {EventFilter{Fields: map[string]string{"host.name": "web-1", "event.dataset": "linux.*", "message": "*", "user.name": "Alice"}}, 150},
		"no column":    {EventFilter{Fields: map[string]string{"event.action": "*"}}, 0},
		"has field":    {EventFilter{Fields: map[string]string{"nothing": "*"}}, 0},
		"text":         {EventFilter{Text: "100%_sure"}, 1},
		"text is text": {EventFilter{Text: "1%2"}, 0},
		"quote":        {EventFilter{Text: `' OR 1=1 --`}, 0},
	} {
		seen, cursor, last := map[string]bool{}, "", time.Time{}
		for pages := 0; ; pages++ {
			got, next, err := s.Events(ctx, c.f, 37, cursor)
			must(t, err)
			for _, e := range got {
				if seen[e.ID] || (!last.IsZero() && e.Time.After(last)) {
					t.Fatalf("%s: %s comes twice or out of order", name, e.ID)
				}
				seen[e.ID], last = true, e.Time
			}
			if cursor = next; cursor == "" || pages > 20 {
				break
			}
		}
		if len(seen) != c.n {
			t.Errorf("%s: %d events instead of %d", name, len(seen), c.n)
		}
	}
	if _, _, err := s.Events(ctx, EventFilter{Fields: map[string]string{`a") OR 1=1 --`: "x"}}, 10, ""); err == nil {
		t.Error("an impossible field name was accepted")
	}
	if _, _, err := s.Events(ctx, EventFilter{}, 10, "1; DROP TABLE events_x"); err == nil {
		t.Error("an impossible cursor was accepted")
	}
	e, err := s.Event(ctx, list[7].ID)
	must(t, err)
	if e.Message != list[7].Message || e.Get("user.name") != "bob" || !e.Time.Equal(list[7].Time) {
		t.Errorf("%+v", e)
	}
	vals, err := s.TopValues(ctx, EventFilter{}, "source.ip", 3)
	must(t, err)
	if len(vals) != 3 || vals[0].N != 60 {
		t.Errorf("%v", vals)
	}
	if vals, err := s.TopValues(ctx, EventFilter{}, "host.name", 3); err != nil || len(vals) != 1 || vals[0].Value != "web-1" {
		t.Errorf("machines: %v, %v", vals, err)
	}
	if vals, err = s.TopValues(ctx, EventFilter{Src: "203.0.113.1"}, "x.y", 10); err != nil || len(vals) != 3 {
		t.Errorf("%v %v", vals, err)
	}
	h, err := s.EventHistogram(ctx, EventFilter{From: day0, To: day0.Add(72 * time.Hour)}, 24*time.Hour)
	must(t, err)
	if len(h) != 3 || h[0].N != 100 || h[2].N != 100 {
		t.Errorf("%v", h)
	}
	n := 0
	must(t, s.EachEvent(ctx, EventFilter{User: "bob"}, func(e *event.Event) bool { n++; return n < 100 }))
	if n != 100 {
		t.Errorf("%d", n)
	}
	gone, err := s.DropEvents(ctx, day0.Add(47*time.Hour))
	must(t, err)
	if len(gone) != 1 {
		t.Errorf("only the first day is old enough: %v", gone)
	}
	if got, _, err := s.Events(ctx, EventFilter{To: day0.Add(24 * time.Hour)}, 10, ""); err != nil || len(got) != 0 {
		t.Errorf("%d events are left, %v", len(got), err)
	}
}

func TestAuditChain(t *testing.T) {
	s := fresh(t)
	for i := range 5 {
		must(t, s.Audit(ctx, Entry{Actor: "alice", Action: "login", Object: fmt.Sprint(i)}))
	}
	if x, err := s.CheckAudit(ctx); x.Entries != 5 || !x.Intact || x.Broken != 0 || err != nil {
		t.Fatalf("%+v %v", x, err)
	}
	if _, err := s.w.Exec(`UPDATE audit SET actor = 'bob' WHERE id = 3`); err == nil {
		t.Error("the audit log was changed")
	}
	// Somebody with the file can remove the trigger, but not without a trace.
	_, err := s.w.Exec(`DROP TRIGGER audit_no_update; UPDATE audit SET actor = 'bob' WHERE id = 3`)
	must(t, err)
	if x, _ := s.CheckAudit(ctx); x.Intact || x.Broken != 3 {
		t.Errorf("the change was found at %d", x.Broken)
	}
}

func TestUsers(t *testing.T) {
	s := fresh(t)
	id, err := s.AddUser(ctx, "Admin", "admin", "hash", true)
	must(t, err)
	var c *Conflict
	if _, err := s.AddUser(ctx, "admin", "viewer", "hash", false); !errors.As(err, &c) {
		t.Errorf("the name is taken: %v", err)
	}
	if err := s.SetUser(ctx, id, new("viewer"), nil); !errors.As(err, &c) {
		t.Errorf("the last administrator must stay: %v", err)
	}
	if err := s.DropUser(ctx, id); !errors.As(err, &c) {
		t.Errorf("the last administrator must stay: %v", err)
	}
	now := time.Now()
	must(t, s.AddSession(ctx, Session{Hash: "h", UserID: id, Created: now, Seen: now, Expires: now.Add(time.Hour)}))
	if _, u, err := s.Session(ctx, "h", time.Hour); err != nil || u.Name != "Admin" || u.LastLogin.IsZero() {
		t.Errorf("%+v %v", u, err)
	}
	must(t, s.SetPassword(ctx, id, "new", false))
	if _, _, err := s.Session(ctx, "h", time.Hour); !errors.Is(err, ErrNotFound) {
		t.Errorf("a new password must end the sessions: %v", err)
	}
	for range 5 {
		must(t, s.LoginFailed(ctx, id))
	}
	if u, _ := s.User(ctx, id); u.Failed != 5 {
		t.Errorf("%d wrong passwords are counted", u.Failed)
	}
}

// An address from which somebody signed in stays that of a person for the whole
// day, also after the session ended by a logout or a new password.
func TestRecentLoginsOutliveTheSession(t *testing.T) {
	s := fresh(t)
	id, err := s.AddUser(ctx, "Admin", "admin", "hash", true)
	must(t, err)
	now := time.Now()
	must(t, s.AddSession(ctx, Session{Hash: "h", UserID: id, Created: now, Seen: now, Expires: now.Add(time.Hour), IP: "203.0.113.5"}))
	must(t, s.Audit(ctx, Entry{Actor: "Admin", IP: "203.0.113.5", Action: "login"}))
	must(t, s.Audit(ctx, Entry{Actor: "Admin", IP: "203.0.113.9", Action: "login.failed"}))
	if l, err := s.RecentLogins(ctx, now.Add(-time.Hour)); err != nil || len(l) != 1 || l[0] != "203.0.113.5" {
		t.Errorf("%v %v", l, err)
	}
	must(t, s.DropSession(ctx, "h"))
	if l, err := s.RecentLogins(ctx, now.Add(-time.Hour)); err != nil || len(l) != 1 || l[0] != "203.0.113.5" {
		t.Errorf("after the logout, the address is no longer known: %v %v", l, err)
	}
	if l, _ := s.RecentLogins(ctx, now.Add(time.Hour)); len(l) != 0 {
		t.Errorf("a login of the past is not recent: %v", l)
	}
}

func TestEnrollment(t *testing.T) {
	s := fresh(t)
	must(t, s.AddEnrollment(ctx, "servers", "e", "alice", time.Now().Add(time.Hour), 1))
	must(t, s.Enroll(ctx, "e", "t1", Agent{ID: "a1", Name: "web-1", Capabilities: []string{"block_ip"}}, time.Minute))
	if err := s.Enroll(ctx, "e", "t2", Agent{ID: "a2", Name: "web-2"}, time.Minute); !errors.Is(err, ErrNotFound) {
		t.Errorf("the token was used twice: %v", err)
	}
	if a, err := s.AgentByHash(ctx, "t1"); err != nil || a.Name != "web-1" || len(a.Capabilities) != 1 {
		t.Errorf("%+v %v", a, err)
	}
	must(t, s.DisableAgent(ctx, "a1", true))
	if _, err := s.AgentByHash(ctx, "t1"); !errors.Is(err, ErrNotFound) {
		t.Error("a disabled agent was accepted")
	}
}

func TestDecisions(t *testing.T) {
	s := fresh(t)
	now := time.Now()
	must(t, s.Decide(ctx, Decision{Kind: "ip", Value: "203.0.113.9", Reason: "a", Until: now.Add(time.Hour)}))
	must(t, s.Decide(ctx, Decision{Kind: "ip", Value: "203.0.113.9", Reason: "b", Until: now.Add(time.Minute)}))
	list, seq, _, err := s.DecisionsSince(ctx, 0)
	must(t, err)
	if len(list) != 1 || time.Until(list[0].Until) < 50*time.Minute {
		t.Fatalf("the longer duration wins: %+v", list)
	}
	id, err := s.AddAction(ctx, Action{Kind: "block_ip", Target: "203.0.113.9", Status: "done", Reason: "a", RequestedBy: "alice", Requested: now})
	must(t, err)
	if a, err := s.TakeBack(ctx, id, "ip", "alice"); err != nil || a.Status != "undone" {
		t.Errorf("%+v %v", a, err)
	}
	if list, _, _, _ = s.DecisionsSince(ctx, 0); len(list) != 0 {
		t.Errorf("%+v", list)
	}
	if list, _, _, _ = s.DecisionsSince(ctx, seq); len(list) != 1 || list[0].Active {
		t.Errorf("an enforcer must hear about the end: %+v", list)
	}
}

func TestActionsMoveOnce(t *testing.T) {
	s := fresh(t)
	a := Action{Kind: "block_ip", Target: "203.0.113.9", Status: "proposed", Reason: "r", RequestedBy: "tameng", Requested: time.Now()}
	id, err := s.AddAction(ctx, a)
	must(t, err)
	if _, err := s.MoveAction(ctx, id, []string{"proposed"}, "queued", "alice", "", nil); err != nil {
		t.Fatal(err)
	}
	var c *Conflict
	if _, err := s.MoveAction(ctx, id, []string{"proposed"}, "rejected", "bob", "", nil); !errors.As(err, &c) {
		t.Errorf("a decided action was decided again: %v", err)
	}
	if got, _ := s.Action(ctx, id); got.DecidedBy != "alice" || got.Status != "queued" {
		t.Errorf("%+v", got)
	}
}

func TestCheckpointIsAtomic(t *testing.T) {
	s := fresh(t)
	c := Checkpoint{Position: 10, State: []byte("s"), Counters: map[Counter]int64{{"events", "a", day0.Unix()}: 5},
		Sources: map[string]*SourceDelta{"x": {First: day0, Last: day0, Events: 5}}, Dead: []DeadLetter{{At: day0, Source: "x", Reason: "bad", Data: "?"}},
		Assets: []SeenAsset{{Name: "web-1", Addresses: []string{"10.0.0.1"}, Last: day0}}}
	must(t, s.Commit(ctx, c))
	c.Position, c.Assets[0].Addresses = 20, []string{"10.0.0.2"}
	must(t, s.Commit(ctx, c))
	if p, st, err := s.LastCheckpoint(ctx); p != 20 || string(st) != "s" || err != nil {
		t.Errorf("%d %s %v", p, st, err)
	}
	if sum, _ := s.Sum(ctx, "events", day0, day0.Add(time.Hour), 5); len(sum) != 1 || sum[0].N != 10 {
		t.Errorf("%v", sum)
	}
	if a, err := s.AssetByName(ctx, "WEB-1"); err != nil || len(a.Addresses) != 2 {
		t.Errorf("%+v %v", a, err)
	}
	dead, err := s.OldestDeadLetters(ctx, nil, 1)
	must(t, err)
	must(t, s.ForgetDeadLetters(ctx, dead))
	if _, n, _ := s.DeadLetters(ctx, "", "", Page{}); len(dead) != 1 || n != 1 {
		t.Errorf("%d taken, %d left", len(dead), n)
	}
}

func TestRuleVersions(t *testing.T) {
	s := fresh(t)
	must(t, s.SyncBuiltin(ctx, map[string]string{"aaa": "one", "bbb": "two"}, "v1"))
	must(t, s.EnableRule(ctx, "aaa", false))
	must(t, s.SyncBuiltin(ctx, map[string]string{"aaa": "changed"}, "v2"))
	list, err := s.Rules(ctx)
	must(t, err)
	if len(list) != 1 || list[0].Version != 2 || list[0].Enabled || list[0].Source != "changed" {
		t.Errorf("%+v", list)
	}
	var c *Conflict
	if err := s.SaveRules(ctx, map[string]string{"new": "x", "aaa": "x"}, "alice", ""); !errors.As(err, &c) {
		t.Errorf("a built-in rule was replaced: %v", err)
	}
	if _, err := s.Rule(ctx, "new"); !errors.Is(err, ErrNotFound) {
		t.Errorf("only a part of the rules was saved: %v", err)
	}
	for _, src := range []string{"1", "1", "2"} {
		_ = s.EnableRule(ctx, "mine", false)
		must(t, s.SaveRules(ctx, map[string]string{"mine": src}, "alice", ""))
		if r, _ := s.Rule(ctx, "mine"); !r.Enabled {
			t.Error("a rule that was saved is off")
		}
	}
	if v, _ := s.RuleVersions(ctx, "mine"); len(v) != 2 || v[0].Source != "2" {
		t.Errorf("%+v", v)
	}
}

func TestSecretsAndKey(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, master)
	must(t, err)
	b, err := s.Seal("hunter2-example")
	must(t, err)
	if strings.Contains(string(b), "hunter2") {
		t.Error("the secret is readable")
	}
	if v, err := s.Unseal(b); err != nil || v != "hunter2-example" {
		t.Errorf("%q %v", v, err)
	}
	s.Close()
	if _, err := Open(dir, bytes.Repeat([]byte("x"), 32)); err == nil || !strings.Contains(err.Error(), "master key") {
		t.Errorf("a wrong key was accepted: %v", err)
	}
}

func TestBackup(t *testing.T) {
	s := fresh(t)
	must(t, s.AddEvents(ctx, []*event.Event{ev(1, day0), ev(2, day0.AddDate(0, 0, 1))}))
	must(t, s.SetSetting(ctx, "a", "b"))
	dir := filepath.Join(t.TempDir(), "copy")
	must(t, s.Backup(ctx, dir))
	if err := s.Backup(ctx, dir); err == nil {
		t.Error("a backup was overwritten")
	}
	c, err := Open(dir, master)
	must(t, err)
	defer c.Close()
	if got, _, err := c.Events(ctx, EventFilter{}, 10, ""); len(got) != 2 || err != nil {
		t.Errorf("%d events, %v", len(got), err)
	}
	if v, _ := c.Setting(ctx, "a"); v != "b" {
		t.Errorf("%q", v)
	}
}

func TestMigrationsAreGuarded(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, master)
	must(t, err)
	_, err = s.w.Exec(`INSERT INTO schema_migrations VALUES (99, 'future', 'x', 0)`)
	must(t, err)
	s.Close()
	if _, err := Open(dir, master); err == nil || !strings.Contains(err.Error(), "newer version") {
		t.Errorf("a database of the future was opened: %v", err)
	}
	db, err := sql.Open("sqlite", dsn(filepath.Join(dir, "tameng.db"), false))
	must(t, err)
	_, err = db.Exec(`DELETE FROM schema_migrations WHERE version = 99; UPDATE schema_migrations SET sha256 = 'y' WHERE version = 1`)
	must(t, err)
	db.Close()
	if _, err := Open(dir, master); err == nil || !strings.Contains(err.Error(), "was changed") {
		t.Errorf("a changed migration was not noticed: %v", err)
	}
}

func TestCases(t *testing.T) {
	s := fresh(t)
	a := Alert{ID: "a1", RuleID: "r", Title: "T", Level: 3, Confidence: .8, First: day0, Last: day0, Count: 1, Entities: map[string]string{"source.ip": "203.0.113.9"}, Src: "203.0.113.9", Techniques: []string{"T1110.003"}}
	var id int64
	must(t, s.WithCase(ctx, func(c *Case) error {
		inc, isNew, err := c.PutAlert(a, []*event.Event{ev(1, day0)})
		if err != nil || inc != 0 || !isNew {
			return fmt.Errorf("%d %v %w", inc, isNew, err)
		}
		if id, err = c.Open(Incident{Title: "T", Level: 3, First: day0, Last: day0}); err != nil {
			return err
		}
		return c.Attach(id, a, []Entity{{Kind: "source.ip", Value: "203.0.113.9"}})
	}))
	a.Count, a.Last = 5, day0.Add(time.Minute)
	older := a
	older.Count = 2
	must(t, s.WithCase(ctx, func(c *Case) error {
		for _, x := range []Alert{a, older} {
			if inc, isNew, err := c.PutAlert(x, nil); err != nil || inc != id || isNew {
				return fmt.Errorf("%d %v %w", inc, isNew, err)
			}
		}
		found, err := c.Find([]Entity{{Kind: "source.ip", Value: "203.0.113.9"}}, day0.Add(-time.Hour))
		if err != nil || len(found) != 1 {
			return fmt.Errorf("%v %w", found, err)
		}
		return nil
	}))
	got, n, err := s.Alerts(ctx, AlertFilter{Technique: "T1110"}, Page{})
	must(t, err)
	if n != 1 || got[0].Count != 5 || got[0].IncidentID != id {
		t.Errorf("%+v", got)
	}
	if e, err := s.Evidence(ctx, "", id, 10); err != nil || len(e) != 1 {
		t.Errorf("%v %v", e, err)
	}
	closed, verdict := "closed", "attack"
	var c *Conflict
	if _, _, err := s.ChangeIncident(ctx, id, "alice", Change{Status: &closed}); !errors.As(err, &c) {
		t.Errorf("closing needs a verdict: %v", err)
	}
	i, _, err := s.ChangeIncident(ctx, id, "alice", Change{Status: &closed, Verdict: &verdict})
	must(t, err)
	if h, _ := s.IncidentHistory(ctx, id); i.Closed.IsZero() || len(h) != 3 {
		t.Errorf("%+v %+v", i, h)
	}
	if r, _ := s.RuleResults(ctx, day0); r["r"].Confirmed != 1 {
		t.Errorf("%+v", r)
	}
	_, err = s.Cleanup(ctx, Keep{Events: time.Hour, Alerts: time.Hour, Audit: time.Hour}, time.Now().Add(2*time.Hour))
	must(t, err)
	if _, err := s.Incident(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Errorf("old incidents must go: %v", err)
	}
}

// Logs often know only the second, so many events have the same time. They also
// arrive on different days when a machine was away.
func TestPagesOfTheSameMoment(t *testing.T) {
	s := fresh(t)
	var list []*event.Event
	for i := range 400 {
		e := ev(i, day0, "source.ip", "203.0.113.1", "event.original", "x")
		e.ID = event.Key(e.Time, "x", strconv.Itoa(i))
		e.Received = day0.Add(time.Duration(i%3) * 24 * time.Hour)
		list = append(list, e)
	}
	must(t, s.AddEvents(ctx, list))
	seen, cursor := map[string]bool{}, ""
	for range 20 {
		got, next, err := s.Events(ctx, EventFilter{Src: "203.0.113.1"}, 33, cursor)
		must(t, err)
		for _, e := range got {
			if seen[e.ID] {
				t.Fatal("an event comes twice")
			}
			seen[e.ID] = true
		}
		if cursor = next; next == "" {
			break
		}
	}
	if len(seen) != 400 {
		t.Errorf("%d of 400 events", len(seen))
	}
}

func BenchmarkAddEvents(b *testing.B) {
	s := fresh(b)
	n := 0
	for b.Loop() {
		list := make([]*event.Event, 1000)
		for i := range list {
			n++
			list[i] = ev(n, day0.Add(time.Duration(n)*time.Millisecond), "source.ip", fmt.Sprintf("203.0.%d.%d", n>>8&255, n&255), "user.name", "alice", "process.name", "sshd", "event.original", "x")
		}
		if err := s.AddEvents(ctx, list); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(n)/b.Elapsed().Seconds(), "events/s")
}

// A process can end after the events were stored and before the overview of the
// days was. The same events then come once more.
func TestCountAfterACrash(t *testing.T) {
	s := fresh(t)
	var list []*event.Event
	for i := range 30 {
		list = append(list, ev(i, day0.Add(time.Duration(i)*time.Minute)))
	}
	must(t, s.AddEvents(ctx, list[:10]))
	must(t, s.AddEvents(ctx, list[10:20]))
	_, err := s.w.Exec(`UPDATE partitions SET events = 10, last = first`) // as it was before the second batch
	must(t, err)
	must(t, s.AddEvents(ctx, list[10:20]))
	if _, _, n, err := s.Partitions(ctx); n != 20 || err != nil {
		t.Errorf("20 events are stored, the overview says %d (%v)", n, err)
	}
	if l, _, err := s.Events(ctx, EventFilter{From: day0.Add(15 * time.Minute), To: day0.Add(time.Hour)}, 50, ""); err != nil || len(l) != 5 {
		t.Errorf("%d events are found (%v)", len(l), err)
	}
}

// An enforcer remembers the last number. It must hear about every block, also
// after old decisions were removed or an older backup was restored.
func TestDecisionNumbersNeverGoBack(t *testing.T) {
	s := fresh(t)
	block := func(ip string) { must(t, s.Decide(ctx, Decision{Kind: "ip", Value: ip, Reason: "a"})) }
	block("203.0.113.1")
	block("203.0.113.2")
	id, err := s.AddAction(ctx, Action{Kind: "block_ip", Target: "203.0.113.2", Status: "done", Reason: "a", RequestedBy: "alice", Requested: time.Now()})
	must(t, err)
	_, err = s.TakeBack(ctx, id, "ip", "alice")
	must(t, err)
	_, known, _, err := s.DecisionsSince(ctx, 0)
	must(t, err)
	if _, err := s.w.Exec(`DELETE FROM decisions WHERE active = 0`); err != nil { // as the retention time does
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond) // in truth it is days
	block("203.0.113.3")
	list, last, full, err := s.DecisionsSince(ctx, known)
	must(t, err)
	if last <= known || !full && (len(list) != 1 || list[0].Value != "203.0.113.3") {
		t.Errorf("after %d came %d with %+v", known, last, list)
	}
	// A number that this database has never given: the whole list follows.
	list, back, full, err := s.DecisionsSince(ctx, last+1000)
	must(t, err)
	if !full || back != last || len(list) != 2 {
		t.Errorf("full %v, %d, %+v", full, back, list)
	}
	if list, _, full, err = s.DecisionsSince(ctx, last); err != nil || full || len(list) != 0 {
		t.Errorf("nothing has changed: %v %+v %v", full, list, err)
	}
}

func TestManyDecisionsAtOnce(t *testing.T) {
	s := fresh(t)
	must(t, s.Decide(ctx, Decision{Kind: "ip", Value: "203.0.113.1", Reason: "a"}))
	_, known, _, err := s.DecisionsSince(ctx, 0)
	must(t, err)
	_, err = s.w.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < ?) INSERT INTO decisions (seq, kind, value, reason, created) SELECT ?, 'user', 'user-' || i, 'a', 0 FROM n`, maxChanges+5, known+1)
	must(t, err)
	list, _, full, err := s.DecisionsSince(ctx, known)
	if err != nil || !full || len(list) != maxChanges+6 {
		t.Errorf("full %v, %d decisions, %v", full, len(list), err)
	}
}

// An update may bring a rule with an identifier that somebody has used already.
func TestOwnRuleKeepsItsIdentifier(t *testing.T) {
	s := fresh(t)
	must(t, s.SaveRules(ctx, map[string]string{"mine": "own"}, "alice", ""))
	must(t, s.SyncBuiltin(ctx, map[string]string{"mine": "built in", "other": "x"}, "v2"))
	r, err := s.Rule(ctx, "mine")
	must(t, err)
	if r.Origin != "custom" || r.Source != "own" {
		t.Errorf("%+v", r)
	}
}

// Whoever reads page by page until one is short has to get to an end.
func TestPagesEnd(t *testing.T) {
	if limit, _ := (Page{Limit: 500, Offset: maxOffset + 500}).clean(); limit != 0 {
		t.Errorf("the same page again: %d rows", limit)
	}
}
