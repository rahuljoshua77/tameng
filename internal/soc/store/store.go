// Package store keeps everything that must survive a restart, in SQLite.
//
// One file holds the state of the product (users, rules, incidents, actions).
// Events go into one file for each day, so that removing old events means
// deleting a file and never slows down anything else.
//
// SQLite allows one writer at a time. All changes therefore go through a single
// connection, while any number of readers work beside it (WAL mode).
package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite" // the database driver
)

//go:embed migrations
var migrations embed.FS

// ErrNotFound is returned when a record does not exist.
var ErrNotFound = errors.New("not found")

// Store is safe for use by several goroutines.
type Store struct {
	dir  string
	w, r *sql.DB
	seal cipher.AEAD

	mu     sync.Mutex
	parts  map[string]*partition
	broken map[string]string // days that could not be read, and why
	chain  []byte            // the key of the audit log
	scans  chan struct{}     // searches that read everything
}

type partition struct {
	name string
	w, r *sql.DB
	used time.Time
}

// Open opens or creates the databases in a directory. key protects secrets such
// as the credentials of feeds.
func Open(dir string, key []byte) (*Store, error) {
	if len(key) < 32 {
		return nil, errors.New("the master key must have at least 32 bytes")
	}
	if err := os.MkdirAll(filepath.Join(dir, "events"), 0o700); err != nil {
		return nil, err
	}
	k := sha256.Sum256(append([]byte("tameng/platform/secrets/"), key...))
	block, err := aes.NewCipher(k[:])
	if err != nil {
		return nil, err
	}
	s := &Store{dir: dir, parts: map[string]*partition{}, broken: map[string]string{}, scans: make(chan struct{}, 3)}
	if s.seal, err = cipher.NewGCM(block); err != nil {
		return nil, err
	}
	a := sha256.Sum256(append([]byte("tameng/platform/audit/"), key...))
	s.chain = a[:]
	if s.w, s.r, err = openFile(filepath.Join(dir, "tameng.db"), "core"); err != nil {
		return nil, err
	}
	// The key must be the one that the secrets were written with.
	probe, err := s.Setting(context.Background(), "key_check")
	if err == nil && probe == "" {
		var b []byte
		if b, err = s.Seal("tameng"); err == nil {
			err = s.SetSetting(context.Background(), "key_check", base64.StdEncoding.EncodeToString(b))
		}
	} else if err == nil {
		b, _ := base64.StdEncoding.DecodeString(probe)
		if v, e := s.Unseal(b); e != nil || v != "tameng" {
			err = errors.New("the master key does not belong to this database")
		}
	}
	if err == nil {
		err = s.sealAudit(context.Background())
	}
	if err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// Dir is the directory with all data.
func (s *Store) Dir() string { return s.dir }

func dsn(path string, readOnly bool) string {
	q := url.Values{}
	cache := "cache_size(-32000)"
	if readOnly && filepath.Base(filepath.Dir(path)) == "events" {
		cache = "cache_size(-8000)" // a search asks every day, each with a connection of its own
	}
	for _, p := range []string{"busy_timeout(10000)", "journal_mode(wal)", "synchronous(normal)", "foreign_keys(on)", cache, "wal_autocheckpoint(4000)", "temp_store(memory)"} {
		q.Add("_pragma", p)
	}
	if readOnly {
		q.Add("_pragma", "query_only(on)")
	} else {
		q.Add("_txlock", "immediate")
	}
	return "file:" + (&url.URL{Path: path}).EscapedPath() + "?" + q.Encode()
}

// openFile opens a database, brings its schema up to date and returns a writer
// and a pool of readers.
func openFile(path, kind string) (w, r *sql.DB, err error) {
	hold()
	if w, err = sql.Open("sqlite", dsn(path, false)); err != nil {
		return nil, nil, err
	}
	w.SetMaxOpenConns(1)
	if err = migrate(w, kind); err != nil {
		w.Close()
		return nil, nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	_ = os.Chmod(path, 0o600)
	if r, err = sql.Open("sqlite", dsn(path, true)); err != nil {
		w.Close()
		return nil, nil, err
	}
	r.SetMaxOpenConns(8)
	r.SetMaxIdleConns(4)
	if kind == "events" {
		// There is a file for each day that is kept, and a search opens all of
		// them. Their connections give back the memory when nobody asks.
		w.SetConnMaxIdleTime(time.Minute)
		r.SetConnMaxIdleTime(time.Minute)
	}
	return w, r, nil
}

// migrate applies the numbered files that the database has not seen. Each one
// is a transaction of its own, and its checksum is kept, because a migration
// that was changed after it ran would leave two different schemas in the world.
func migrate(db *sql.DB, kind string) error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, sha256 TEXT NOT NULL, applied INTEGER NOT NULL)`); err != nil {
		return err
	}
	files, err := fs.Glob(migrations, "migrations/"+kind+"/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(files)
	highest := 0
	for _, f := range files {
		name := filepath.Base(f)
		v, err := strconv.Atoi(name[:4])
		if err != nil {
			return fmt.Errorf("the migration %s has no number", name)
		}
		highest = max(highest, v)
		src, err := migrations.ReadFile(f)
		if err != nil {
			return err
		}
		sum := fmt.Sprintf("%x", sha256.Sum256(src))
		var have string
		switch err := db.QueryRow(`SELECT sha256 FROM schema_migrations WHERE version = ?`, v).Scan(&have); {
		case err == nil && have != sum:
			return fmt.Errorf("the migration %s was changed after it had been applied", name)
		case err == nil:
			continue
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		if _, err = tx.Exec(string(src)); err == nil {
			_, err = tx.Exec(`INSERT INTO schema_migrations VALUES (?, ?, ?, ?)`, v, name, sum, time.Now().UnixMilli())
		}
		if err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migration %s: %w", name, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("migration %s: %w", name, err)
		}
	}
	var newest int
	if err := db.QueryRow(`SELECT coalesce(max(version), 0) FROM schema_migrations`).Scan(&newest); err != nil {
		return err
	}
	if newest > highest {
		return fmt.Errorf("the database has schema %d, this version of Tameng knows only %d; install the newer version again", newest, highest)
	}
	return nil
}

// Schema returns the version of the schema.
func (s *Store) Schema(ctx context.Context) (v int, err error) {
	err = s.r.QueryRowContext(ctx, `SELECT max(version) FROM schema_migrations`).Scan(&v)
	return v, err
}

// Close closes all files.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	for _, p := range s.parts {
		err = errors.Join(err, p.r.Close(), p.w.Close())
	}
	s.parts = map[string]*partition{}
	if s.r != nil {
		err = errors.Join(err, s.r.Close())
	}
	if s.w != nil {
		err = errors.Join(err, s.w.Close())
	}
	return err
}

// Ping checks that the database can be written.
func (s *Store) Ping(ctx context.Context) error {
	return s.SetSetting(ctx, "alive", strconv.FormatInt(time.Now().Unix(), 10))
}

// change runs f in a transaction, and writes what it has done into the audit log
// in the same one. So the log has the order in which things have changed, also
// when two people change the same at once, and there is never one without the
// other.
func (s *Store) change(ctx context.Context, f func(*sql.Tx) error, log ...Entry) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	// Does nothing after a commit. Without it a panic in f, which a web server
	// survives, would keep the only writer for ever.
	defer func() { _ = tx.Rollback() }()
	if err := f(tx); err != nil {
		return err
	}
	for _, e := range log {
		if err := s.addAudit(ctx, tx, e); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// touch is a change of a row that has to exist.
func (s *Store) touch(ctx context.Context, log []Entry, query string, args ...any) error {
	return s.change(ctx, func(tx *sql.Tx) error { return changed(tx.ExecContext(ctx, query, args...)) }, log...)
}

// insert is a change that adds a row, and returns its number.
func (s *Store) insert(ctx context.Context, log []Entry, query string, args ...any) (id int64, err error) {
	err = s.change(ctx, func(tx *sql.Tx) error {
		r, err := tx.ExecContext(ctx, query, args...)
		if err != nil {
			return err
		}
		id, err = r.LastInsertId()
		return err
	}, log...)
	if err != nil {
		return 0, err
	}
	return id, nil
}

// next is the number for a new row. Numbers of removed rows are not used again.
func next(table string) string {
	return `(SELECT 1 + max(coalesce((SELECT max(id) FROM ` + table + `), 0), coalesce((SELECT id FROM removed_ids WHERE name = '` + table + `'), 0)))`
}

// revision is short for the content of something that people can change. A form
// sends it back, so that it cannot undo what somebody else has done since it was
// opened.
func revision(parts ...any) string { return Hash(js(parts))[:16] }

// unchanged compares a revision with what is stored now. Whoever sends none
// wants to overwrite.
func unchanged(sent, now string) error {
	if sent != "" && sent != now {
		return &Conflict{"somebody has changed this in the meantime; look at it again before you save"}
	}
	return nil
}

// --- small helpers

type querier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

type scanner interface{ Scan(...any) error }

func rows[T any](ctx context.Context, q querier, scan func(scanner) (T, error), query string, args ...any) ([]T, error) {
	rs, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := []T{}
	for rs.Next() {
		v, err := scan(rs)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rs.Err()
}

func one[T any](ctx context.Context, q querier, scan func(scanner) (T, error), query string, args ...any) (T, error) {
	v, err := scan(q.QueryRowContext(ctx, query, args...))
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return v, err
}

// changed turns "no row was touched" into ErrNotFound.
func changed(r sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, err := r.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}

func ms(t time.Time) int64 { return t.UnixMilli() }

// nms stores the zero time as NULL.
func nms(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UnixMilli()
}

func at(v int64) time.Time { return time.UnixMilli(v).UTC() }

func nat(v sql.NullInt64) time.Time {
	if !v.Valid {
		return time.Time{}
	}
	return at(v.Int64)
}

func js(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "null"
	}
	return string(b)
}

// Page limits a list.
type Page struct {
	Limit  int
	Offset int
}

func (p Page) clean() (limit, offset int) {
	if p.Limit <= 0 {
		p.Limit = 50
	}
	if p.Offset > maxOffset {
		// Nothing, and not the last page again and again: whoever reads page by
		// page until one is short would never end.
		return 0, maxOffset
	}
	return min(p.Limit, 500), max(p.Offset, 0)
}

const maxOffset = 100_000

// where collects conditions with their values.
type where struct {
	parts []string
	args  []any
}

func (w *where) add(cond string, args ...any) {
	w.parts = append(w.parts, cond)
	w.args = append(w.args, args...)
}

func (w *where) String() string {
	if len(w.parts) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(w.parts, " AND ")
}

// like escapes a text for LIKE ... ESCAPE '\'.
func like(s string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(s) + "%"
}

// --- secrets and settings

// Seal encrypts a secret for the database.
func (s *Store) Seal(plain string) ([]byte, error) {
	if plain == "" {
		return nil, nil
	}
	nonce := make([]byte, s.seal.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return s.seal.Seal(nonce, nonce, []byte(plain), nil), nil
}

// Unseal decrypts what Seal has encrypted.
func (s *Store) Unseal(b []byte) (string, error) {
	if len(b) == 0 {
		return "", nil
	}
	n := s.seal.NonceSize()
	if len(b) < n {
		return "", errors.New("the secret is damaged")
	}
	p, err := s.seal.Open(nil, b[:n], b[n:], nil)
	if err != nil {
		return "", errors.New("the secret cannot be read with this master key")
	}
	return string(p), nil
}

// Setting returns a stored value, or the empty string.
func (s *Store) Setting(ctx context.Context, key string) (v string, err error) {
	err = s.r.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return v, err
}

// SetSetting stores a value.
func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	_, err := s.w.ExecContext(ctx, `INSERT INTO settings VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// --- backup

const partial = ".partial" // a backup that is not complete

// Backup writes consistent copies of all databases into a new directory while
// the server keeps running.
func (s *Store) Backup(ctx context.Context, dir string) error {
	if _, err := os.Stat(dir); err == nil {
		return fmt.Errorf("%s exists already", dir)
	}
	part := dir + partial
	if err := os.RemoveAll(part); err != nil {
		return err
	}
	defer os.RemoveAll(part) // after a failure; otherwise it has its final name
	if err := os.MkdirAll(filepath.Join(part, "events"), 0o700); err != nil {
		return err
	}
	if err := copyFile(ctx, filepath.Join(s.dir, "tameng.db"), filepath.Join(part, "tameng.db")); err != nil {
		return fmt.Errorf("the main database: %w", err)
	}
	names, err := s.partitionFiles()
	if err != nil {
		return err
	}
	for _, n := range names {
		if err := copyFile(ctx, filepath.Join(s.dir, "events", n+".db"), filepath.Join(part, "events", n+".db")); corrupt(err) {
			// The other days are worth keeping all the same.
			s.note(n, err)
			_ = os.Remove(filepath.Join(part, "events", n+".db"))
		} else if err != nil {
			return fmt.Errorf("the events of %s: %w", n, err)
		}
	}
	return os.Rename(part, dir)
}

// copyFile makes a consistent copy of a database that is in use. It has a
// connection of its own, so that writing goes on meanwhile.
func copyFile(ctx context.Context, from, to string) error {
	db, err := sql.Open("sqlite", dsn(from, false))
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, to); err != nil {
		return err
	}
	return os.Chmod(to, 0o600)
}

// Check looks for damage in the main database.
func (s *Store) Check(ctx context.Context) error {
	return quickCheck(ctx, s.r)
}

var reDay = regexp.MustCompile(`^\d{8}$`)

func (s *Store) partitionFiles() ([]string, error) {
	files, err := filepath.Glob(filepath.Join(s.dir, "events", "*.db"))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, f := range files {
		if n := strings.TrimSuffix(filepath.Base(f), ".db"); reDay.MatchString(n) {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out, nil
}

// Size returns the bytes that the databases occupy.
func (s *Store) Size() (total int64) {
	_ = filepath.WalkDir(s.dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if i, err := d.Info(); err == nil {
				total += i.Size()
			}
		}
		return nil
	})
	return total
}
