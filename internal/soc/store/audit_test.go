package store

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// What can somebody do to the audit log who can write to the database, but does
// not have the master key? The hashes of earlier versions could be made again by
// everybody.
func TestTheAuditLogShowsEveryChange(t *testing.T) {
	again := func(s *Store, from int64) { // makes the chain fit again, as well as it goes without the key
		l, _, err := s.AuditLog(ctx, "", "", "", Page{Limit: 500})
		must(t, err)
		before := ""
		for i := len(l) - 1; i >= 0; i-- {
			if e := l[i]; e.ID >= from {
				_, err := s.w.Exec(`UPDATE audit SET hash = ? WHERE id = ?`, s.sum(e, before, false), e.ID)
				must(t, err)
				before = s.sum(e, before, false)
			} else {
				before = e.Hash
			}
		}
	}
	for name, c := range map[string]struct {
		do     func(s *Store) error
		broken int64
	}{
		"an entry is changed": {func(s *Store) error { _, err := s.w.Exec(`UPDATE audit SET actor = 'bob' WHERE id = 7`); return err }, 7},
		"and the hashes are made again": {func(s *Store) error {
			_, err := s.w.Exec(`UPDATE audit SET actor = 'bob' WHERE id = 7`)
			again(s, 7)
			return err
		}, 7},
		"an entry of the earlier version is changed, and the hashes are made again": {func(s *Store) error {
			_, err := s.w.Exec(`UPDATE audit SET actor = 'bob' WHERE id = 2`)
			again(s, 1)
			return err
		}, 4},
		"one is removed from the middle":  {func(s *Store) error { _, err := s.w.Exec(`DELETE FROM audit WHERE id = 6`); return err }, 7},
		"the newest ones are removed":     {func(s *Store) error { _, err := s.w.Exec(`DELETE FROM audit WHERE id > 7`); return err }, 8},
		"the oldest ones are removed":     {func(s *Store) error { _, err := s.w.Exec(`DELETE FROM audit WHERE id < 3`); return err }, 3},
		"the note about the ends is gone": {func(s *Store) error { _, err := s.w.Exec(`DELETE FROM settings WHERE key = 'audit_ends'`); return err }, 1},
		"the note is replaced": {func(s *Store) error {
			_, err := s.w.Exec(`UPDATE settings SET value = 'AAAA' WHERE key = 'audit_ends'`)
			return err
		}, 1},
		"one is added": {func(s *Store) error {
			_, err := s.w.Exec(`INSERT INTO audit VALUES (11, 1, 'bob', '', 'login', '', '', 'x')`)
			return err
		}, 11},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			s, err := Open(dir, master)
			must(t, err)
			// Three entries of the earlier version, then an update, then six more.
			_, err = s.w.Exec(`DROP TRIGGER audit_no_update; DELETE FROM settings WHERE key = 'audit_ends'`)
			must(t, err)
			before := ""
			for i := range 3 {
				e := Entry{ID: int64(i + 1), At: day0, Actor: "alice", Action: "login"}
				before = s.sum(e, before, false)
				_, err := s.w.Exec(`INSERT INTO audit VALUES (?, ?, 'alice', '', 'login', '', '', ?)`, e.ID, ms(e.At), before)
				must(t, err)
			}
			must(t, s.Close())
			s, err = Open(dir, master)
			must(t, err)
			for i := range 6 {
				must(t, s.Audit(ctx, Entry{Actor: "alice", Action: "login", Object: fmt.Sprint(i)}))
			}
			if x, err := s.CheckAudit(ctx); err != nil || !x.Intact || x.Entries != 10 || x.Keyed != 4 {
				t.Fatalf("before the change: %+v %v", x, err)
			}
			must(t, c.do(s))
			look := func(when string) {
				t.Helper()
				if x, err := s.CheckAudit(ctx); err != nil || x.Intact || x.Broken != c.broken {
					t.Errorf("%s: %+v %v", when, x, err)
				}
			}
			look("at once")
			// The server goes on writing, is started again, and still says so.
			must(t, s.Audit(ctx, Entry{Actor: "alice", Action: "logout"}))
			if x, _ := s.CheckAudit(ctx); x.Intact {
				t.Error("one entry later nothing is seen any more")
			}
			must(t, s.Close())
			s, err = Open(dir, master)
			must(t, err)
			defer s.Close()
			if x, _ := s.CheckAudit(ctx); x.Intact {
				t.Error("after a start nothing is seen any more")
			}
		})
	}
}

func TestOldAuditEntriesAreRemovedFromTheEnd(t *testing.T) {
	s := fresh(t)
	now := time.Now()
	for i, days := range []int{40, 39, 38, 2, 37, 1} { // for the fourth the clock was wrong
		must(t, s.Audit(ctx, Entry{At: now.AddDate(0, 0, -days), Actor: "alice", Action: "login", Object: fmt.Sprint(i)}))
	}
	keep := Keep{Events: time.Hour, Alerts: time.Hour, Audit: 30 * 24 * time.Hour}
	for range 2 {
		_, err := s.Cleanup(ctx, keep, now)
		must(t, err)
		if x, err := s.CheckAudit(ctx); err != nil || !x.Intact || x.Entries != 3 {
			t.Fatalf("%+v %v", x, err)
		}
	}
	_, err := s.w.Exec(`DELETE FROM audit WHERE id = 4`)
	must(t, err)
	if x, _ := s.CheckAudit(ctx); x.Broken != 5 {
		t.Errorf("one more was removed: %+v", x)
	}
	// The newest entry stays, however old it is.
	s = fresh(t)
	must(t, s.Audit(ctx, Entry{At: now.AddDate(-3, 0, 0), Actor: "alice", Action: "login"}))
	_, err = s.Cleanup(ctx, keep, now)
	must(t, err)
	if x, err := s.CheckAudit(ctx); err != nil || !x.Intact || x.Entries != 1 {
		t.Errorf("%+v %v", x, err)
	}
}

// All of the audit log is removed, together with the note about it.
func TestAnEmptyAuditLogIsNoticed(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, master)
	must(t, err)
	_, err = s.AddUser(ctx, "admin", "admin", "hash", true)
	must(t, err)
	must(t, s.Audit(ctx, Entry{Actor: "admin", Action: "login"}))
	_, err = s.w.Exec(`DELETE FROM audit; DELETE FROM settings WHERE key = 'audit_ends'`)
	must(t, err)
	must(t, s.Close())
	s, err = Open(dir, master)
	must(t, err)
	defer s.Close()
	l, _, err := s.AuditLog(ctx, "", "audit.sealed", "", Page{})
	if err != nil || len(l) != 1 {
		t.Errorf("%+v %v", l, err)
	}
}

// A database of version 1.0 with content is brought up to date, and nothing of
// it is lost.
func TestUpdateFromTheFirstSchema(t *testing.T) {
	dir := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(dir, "events"), 0o700))
	db, err := sql.Open("sqlite", dsn(filepath.Join(dir, "tameng.db"), false))
	must(t, err)
	src, err := migrations.ReadFile("migrations/core/0001_init.sql")
	must(t, err)
	_, err = db.Exec(string(src))
	must(t, err)
	_, err = db.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, sha256 TEXT NOT NULL, applied INTEGER NOT NULL);
		INSERT INTO schema_migrations VALUES (1, '0001_init.sql', '` + Hash(string(src)) + `', 1);
		INSERT INTO users (id, name, role, password, locked_until, created) VALUES (1, 'admin', 'admin', 'h', 99, 1), (2, 'alice', 'viewer', 'h', 0, 1);
		INSERT INTO sessions VALUES ('s', 1, 1, 1, 9999999999999, '192.0.2.1', 'test');
		INSERT INTO rules VALUES ('mine', 'custom', 1, 1, 1, 'alice');
		INSERT INTO rule_versions VALUES ('mine', 1, 'text', 'x', 'alice', 1, '');
		INSERT INTO exceptions (rule_id, match, reason, created_by, created) VALUES ('mine', '{}', 'r', 'alice', 1), ('*', '{}', 'r', 'alice', 1), ('gone', '{}', 'r', 'alice', 1);
		INSERT INTO feeds (id, name, kind, url, every, confidence, lifetime) VALUES (3, 'list', 'plain', 'https://feeds.example.com/', 3600, 50, 86400);
		INSERT INTO indicators VALUES ('ip', '203.0.113.9', 3, 50, 1, 1, 9999999999999, '', '');`)
	must(t, err)
	must(t, db.Close())
	for range 2 { // the second start changes nothing
		s, err := Open(dir, master)
		must(t, err)
		us, err := s.Users(ctx)
		if err != nil || len(us) != 2 || us[0].Name != "admin" {
			t.Errorf("users: %+v %v", us, err)
		}
		if _, u, err := s.Session(ctx, "s", 100*365*24*time.Hour); err != nil || u.Name != "admin" {
			t.Errorf("session: %+v %v", u, err)
		}
		if x, err := s.Exceptions(ctx); err != nil || len(x) != 2 {
			t.Errorf("exceptions: %+v %v", x, err)
		}
		if l, _, err := s.Indicators(ctx, "", "", 3, Page{}); err != nil || len(l) != 1 {
			t.Errorf("indicators: %+v %v", l, err)
		}
		if v, err := s.Schema(ctx); v != 2 || err != nil {
			t.Errorf("schema %d %v", v, err)
		}
		must(t, s.CheckAll(ctx))
		must(t, s.Close())
	}
}

func TestNumbersAreNotUsedAgain(t *testing.T) {
	s := fresh(t)
	_, err := s.AddUser(ctx, "admin", "admin", "h", false)
	must(t, err)
	made := map[string]func(n int) (int64, error){
		"user": func(n int) (int64, error) { return s.AddUser(ctx, fmt.Sprint("user", n), "viewer", "h", false) },
		"channel": func(n int) (int64, error) {
			return s.SaveChannel(ctx, Channel{Name: fmt.Sprint(n), Kind: "slack", URL: []byte("u")})
		},
		"policy": func(n int) (int64, error) {
			return s.SavePolicy(ctx, Policy{Name: fmt.Sprint(n), Mode: "propose", Spec: []byte(`{}`)})
		},
		"feed": func(n int) (int64, error) { return s.SaveFeed(ctx, Feed{Name: fmt.Sprint(n), Kind: "plain"}) },
		"asset": func(n int) (int64, error) {
			return s.SaveAsset(ctx, Asset{Name: fmt.Sprint(n), Kind: "host", Criticality: 1})
		},
		"allowed":   func(n int) (int64, error) { return s.Allow(ctx, Allowed{Kind: "user", Value: fmt.Sprint(n)}) },
		"exception": func(n int) (int64, error) { return s.AddException(ctx, Exception{RuleID: "*"}) },
	}
	drop := map[string]func(int64) error{
		"user": func(i int64) error { return s.DropUser(ctx, i) }, "channel": func(i int64) error { return s.DropChannel(ctx, i) }, "policy": func(i int64) error { return s.DropPolicy(ctx, i) },
		"feed": func(i int64) error { return s.DropFeed(ctx, i) }, "asset": func(i int64) error { return s.DropAsset(ctx, i) }, "allowed": func(i int64) error { return s.Disallow(ctx, i) },
		"exception": func(i int64) error { return s.DropException(ctx, i) },
	}
	for what, make := range made {
		seen := map[int64]bool{}
		for n := range 5 {
			id, err := make(n)
			if err != nil || seen[id] {
				t.Errorf("%s: number %d again, %v", what, id, err)
			}
			seen[id] = true
			must(t, drop[what](id))
		}
	}
}

// Whoever saves an old form hears about it.
func TestRevisions(t *testing.T) {
	s := fresh(t)
	id, err := s.SaveFeed(ctx, Feed{Name: "list", Kind: "plain", URL: "https://feeds.example.com/", Enabled: true, Every: 3600, Lifetime: 7200})
	must(t, err)
	old, err := s.Feed(ctx, id)
	must(t, err)
	must(t, s.FeedRead(ctx, id, "etag", "", true)) // what the server itself writes is no change
	mine := old
	mine.Enabled = false
	_, err = s.SaveFeed(ctx, mine)
	must(t, err)
	if _, err := s.SaveFeed(ctx, old); err == nil {
		t.Error("the feed was switched on again by an old form")
	}
	old.Revision = ""
	if _, err := s.SaveFeed(ctx, old); err != nil {
		t.Errorf("without a revision everything is replaced: %v", err)
	}
}

func TestWhatIsKept(t *testing.T) {
	s := fresh(t)
	long := time.Now().AddDate(-2, 0, 0)
	id, err := s.SaveChannel(ctx, Channel{Name: "duty", Kind: "slack", URL: []byte("u"), Enabled: true})
	must(t, err)
	must(t, s.Notify(ctx, id, "incident-1", "body"))
	if l, err := s.Messages(ctx, time.Now()); err != nil || len(l) != 1 {
		t.Fatalf("%v %v", l, err)
	}
	c, err := s.Channel(ctx, id)
	must(t, err)
	c.Enabled, c.Revision = false, ""
	_, err = s.SaveChannel(ctx, c)
	must(t, err)
	c.Enabled = true
	_, err = s.SaveChannel(ctx, c)
	must(t, err)
	if l, _ := s.Messages(ctx, time.Now()); len(l) != 0 {
		t.Error("a channel that is switched on again sends what is old")
	}
	for _, kind := range []string{"webhook", "block_ip", "isolate_host"} {
		_, err = s.w.Exec(`INSERT INTO actions (kind, target, reason, status, requested_by, requested) VALUES (?, 'x', 'r', 'done', 'a', ?)`, kind, ms(long))
		must(t, err)
	}
	for id, last := range map[string]time.Time{"old": long, "new": time.Now()} {
		_, err = s.w.Exec(`INSERT INTO sources (id, agent, first_seen, last_seen) VALUES (?, '', ?, ?)`, id, ms(long), ms(last))
		must(t, err)
	}
	_, err = s.Cleanup(ctx, Keep{Events: 24 * time.Hour, Alerts: 365 * 24 * time.Hour, Audit: 365 * 24 * time.Hour, Once: []string{"webhook", "kill_process"}}, time.Now())
	must(t, err)
	if l, _, err := s.Actions(ctx, ActionFilter{}, Page{}); err != nil || len(l) != 2 {
		t.Errorf("a measure that still holds was forgotten, or one that is history stayed: %+v %v", l, err)
	}
	if l, err := s.Sources(ctx); err != nil || len(l) != 1 || l[0].ID != "new" {
		t.Errorf("%+v %v", l, err)
	}
}
