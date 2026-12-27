package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"modernc.org/sqlite"
	lib "modernc.org/sqlite/lib"
)

// Each day of events has a file of its own. When one of them is damaged, by a
// failing disk or a full one, the others must go on working, and above all new
// events have to be stored: without that, detection would stand still.

// corrupt tells damage from everything that may pass, such as a full disk.
func corrupt(err error) bool {
	var e *sqlite.Error
	return errors.As(err, &e) && (e.Code()&0xff == lib.SQLITE_CORRUPT || e.Code()&0xff == lib.SQLITE_NOTADB)
}

// setAside gives the file of a day another name, so that a new one can be
// started. It stays where it is until a person has repaired or removed it.
func (s *Store) setAside(ctx context.Context, day string, why error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p := s.parts[day]; p != nil {
		_ = p.r.Close()
		_ = p.w.Close()
		delete(s.parts, day)
	}
	path := filepath.Join(s.dir, "events", day+".db")
	aside := path + ".damaged-" + time.Now().UTC().Format("150405.000")
	for _, suffix := range []string{"-wal", "-shm", ""} {
		if err := os.Rename(path+suffix, aside+suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("the damaged events of %s cannot be put aside: %w", day, err)
		}
	}
	slog.Error("a file of events is damaged and was put aside; a new one is started", "day", day, "file", aside, "error", why)
	delete(s.broken, day)
	_, err := s.w.ExecContext(ctx, `DELETE FROM partitions WHERE name = ?`, day)
	return err
}

// read asks one day. A day that is damaged is left out of the answer, and named
// by Damaged from then on.
func (s *Store) read(p span, f func(*sql.DB) error) error {
	db, err := s.partition(p.name, false)
	if err == nil {
		err = f(db.r)
	}
	switch {
	case errors.Is(err, ErrNotFound): // removed a moment ago, or nothing in it
		return nil
	case corrupt(err):
		s.note(p.name, err)
		return nil
	}
	return err
}

func (s *Store) note(day string, why error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.broken[day] == "" {
		slog.Error("the events of a day cannot be read", "day", day, "error", why)
	}
	s.broken[day] = why.Error()
}

var reAside = regexp.MustCompile(`^(\d{8})\.db\.damaged-[\d.]+$`)

// Damaged lists the days whose events are missing in searches, with the reason
// or the file that was put aside.
func (s *Store) Damaged() map[string]string {
	out := map[string]string{}
	files, _ := filepath.Glob(filepath.Join(s.dir, "events", "*.damaged-*"))
	for _, f := range files {
		if m := reAside.FindStringSubmatch(filepath.Base(f)); m != nil {
			out[m[1]] = "They were put aside as " + f + "."
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for day, why := range s.broken {
		out[day] = strings.TrimSpace(out[day] + " " + why)
	}
	return out
}

// CheckAll looks for damage in all databases, for example in a backup. It reads
// everything once.
func (s *Store) CheckAll(ctx context.Context) error {
	errs := []error{}
	if err := s.Check(ctx); err != nil {
		errs = append(errs, fmt.Errorf("the main database: %w", err))
	}
	days, err := s.partitionFiles()
	if err != nil {
		return err
	}
	for _, day := range days {
		db, err := s.partition(day, false)
		if err == nil {
			err = quickCheck(ctx, db.r)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("the events of %s: %w", day, err))
		}
	}
	return errors.Join(errs...)
}

// Without removes days from a copy, so that the rest of it can be used.
func (s *Store) Without(ctx context.Context) (left []string, err error) {
	days, err := s.partitionFiles()
	if err != nil {
		return nil, err
	}
	for _, day := range days {
		db, err := s.partition(day, false)
		if err == nil {
			err = quickCheck(ctx, db.r)
		}
		if err == nil {
			continue
		}
		if err := s.setAside(ctx, day, err); err != nil {
			return left, err
		}
		left = append(left, day)
	}
	slices.Sort(left)
	return left, nil
}

func quickCheck(ctx context.Context, db *sql.DB) error {
	var v string
	if err := db.QueryRowContext(ctx, `PRAGMA quick_check(1)`).Scan(&v); err != nil {
		return err
	}
	if v != "ok" {
		return errors.New(v)
	}
	return nil
}
