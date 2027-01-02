package store

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Token makes a random secret with a prefix that tells what it is for. Only its
// hash is stored.
func Token(prefix string) string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("no randomness: " + err.Error()) // nothing secret can be made without it
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

// Hash is how tokens are stored. They are random and long, so a fast hash is
// enough; passwords are treated differently.
func Hash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// --- users

// User is a person who may use the dashboard.
type User struct {
	ID         int64     `json:"id"`
	Name       string    `json:"name"`
	Role       string    `json:"role"`
	Password   string    `json:"-"`
	TOTP       []byte    `json:"-"`
	HasTOTP    bool      `json:"two_factor"`
	MustChange bool      `json:"must_change_password"`
	Disabled   bool      `json:"disabled"`
	Failed     int       `json:"failed_logins"` // since the last login
	Created    time.Time `json:"created"`
	LastLogin  time.Time `json:"last_login,omitzero"`
}

const userColumns = `id, name, role, password, totp, must_change, disabled, failed, created, last_login`

func scanUser(r scanner) (u User, err error) {
	var created int64
	var login sql.NullInt64
	err = r.Scan(&u.ID, &u.Name, &u.Role, &u.Password, &u.TOTP, &u.MustChange, &u.Disabled, &u.Failed, &created, &login)
	u.HasTOTP, u.Created, u.LastLogin = len(u.TOTP) > 0, at(created), nat(login)
	return u, err
}

// Users lists all users.
func (s *Store) Users(ctx context.Context) ([]User, error) {
	return rows(ctx, s.r, scanUser, `SELECT `+userColumns+` FROM users ORDER BY name`)
}

// User finds a user by number.
func (s *Store) User(ctx context.Context, id int64) (User, error) {
	return one(ctx, s.r, scanUser, `SELECT `+userColumns+` FROM users WHERE id = ?`, id)
}

// UserByName finds a user by name.
func (s *Store) UserByName(ctx context.Context, name string) (User, error) {
	return one(ctx, s.r, scanUser, `SELECT `+userColumns+` FROM users WHERE name = ?`, name)
}

// AddUser creates a user.
func (s *Store) AddUser(ctx context.Context, name, role, password string, mustChange bool, log ...Entry) (int64, error) {
	id, err := s.insert(ctx, log, `INSERT INTO users (id, name, role, password, must_change, created) VALUES (`+next("users")+`, ?, ?, ?, ?, ?)`, name, role, password, mustChange, ms(time.Now()))
	return id, unique(err, "there is already a user with this name")
}

// unique gives the violation of a UNIQUE rule a message for people.
func unique(err error, message string) error {
	if err != nil && strings.Contains(err.Error(), "UNIQUE constraint") {
		return &Conflict{message}
	}
	return err
}

// Conflict is returned when something exists already or was changed meanwhile.
type Conflict struct{ Message string }

func (c *Conflict) Error() string { return c.Message }

// SetUser changes the role of a user, or locks the user out. What is nil stays
// as it is. There is always one administrator left.
func (s *Store) SetUser(ctx context.Context, id int64, role *string, disabled *bool, log ...Entry) error {
	return s.change(ctx, func(tx *sql.Tx) error {
		if err := changed(tx.ExecContext(ctx, `UPDATE users SET role = coalesce(?, role), disabled = coalesce(?, disabled) WHERE id = ?`, role, disabled, id)); err != nil {
			return err
		}
		return lastAdmin(ctx, tx, id)
	}, log...)
}

func lastAdmin(ctx context.Context, tx *sql.Tx, id int64) error {
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE role = 'admin' AND disabled = 0`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return &Conflict{"this is the last administrator"}
	}
	// Whoever has other rights now has to log in again.
	_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, id)
	return err
}

// DropUser removes a user. Open incidents of theirs belong to nobody then, so
// that they are not overlooked.
func (s *Store) DropUser(ctx context.Context, id int64, log ...Entry) error {
	return s.change(ctx, func(tx *sql.Tx) error {
		open, err := rows(ctx, tx, func(r scanner) (n int64, err error) { err = r.Scan(&n); return },
			`SELECT i.id FROM incidents i JOIN users u ON u.name = i.assignee COLLATE NOCASE WHERE u.id = ? AND i.status <> 'closed'`, id)
		if err != nil {
			return err
		}
		for _, n := range open {
			if _, err := tx.ExecContext(ctx, `UPDATE incidents SET assignee = '' WHERE id = ?`, n); err != nil {
				return err
			}
			if err := addHistory(ctx, tx, n, "tameng", "assigned", "nobody, because the account was removed"); err != nil {
				return err
			}
		}
		if err := changed(tx.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)); err != nil {
			return err
		}
		return lastAdmin(ctx, tx, id)
	}, log...)
}

// SetPassword stores a new password hash and ends all sessions of the user.
func (s *Store) SetPassword(ctx context.Context, id int64, hash string, mustChange bool, log ...Entry) error {
	return s.change(ctx, func(tx *sql.Tx) error {
		if err := changed(tx.ExecContext(ctx, `UPDATE users SET password = ?, must_change = ?, failed = 0 WHERE id = ?`, hash, mustChange, id)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, id)
		return err
	}, log...)
}

// SetTOTP stores the sealed secret of the second factor, or removes it.
func (s *Store) SetTOTP(ctx context.Context, id int64, sealed []byte, log ...Entry) error {
	return s.touch(ctx, log, `UPDATE users SET totp = ? WHERE id = ?`, sealed, id)
}

// LoginFailed counts the wrong passwords since the last login, for the people
// who look after the accounts. Who has to wait is decided by address, elsewhere.
func (s *Store) LoginFailed(ctx context.Context, id int64) error {
	_, err := s.w.ExecContext(ctx, `UPDATE users SET failed = failed + 1 WHERE id = ?`, id)
	return err
}

// LoginsSince returns the name and address of all logins since a time.
func (s *Store) LoginsSince(ctx context.Context, since time.Time) ([][2]string, error) {
	return rows(ctx, s.r, func(r scanner) (x [2]string, err error) { err = r.Scan(&x[0], &x[1]); return },
		`SELECT DISTINCT actor, ip FROM audit WHERE at >= ? AND action = 'login' LIMIT 20000`, ms(since))
}

// --- sessions

// Session is a login.
type Session struct {
	Hash    string    `json:"-"`
	UserID  int64     `json:"-"`
	Created time.Time `json:"created"`
	Seen    time.Time `json:"seen"`
	Expires time.Time `json:"expires"`
	IP      string    `json:"ip"`
	Agent   string    `json:"agent"`
}

// AddSession stores a login and resets the counter of failures.
func (s *Store) AddSession(ctx context.Context, x Session) error {
	return s.change(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE expires < ?`, ms(time.Now())); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET failed = 0, last_login = ? WHERE id = ?`, ms(x.Created), x.UserID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO sessions VALUES (?, ?, ?, ?, ?, ?, ?)`, x.Hash, x.UserID, ms(x.Created), ms(x.Seen), ms(x.Expires), x.IP, x.Agent)
		return err
	})
}

// Session finds a valid login together with its user.
func (s *Store) Session(ctx context.Context, hash string, idle time.Duration) (Session, User, error) {
	now := time.Now()
	x, err := one(ctx, s.r, func(r scanner) (x Session, err error) {
		var c, seen, exp int64
		err = r.Scan(&x.Hash, &x.UserID, &c, &seen, &exp, &x.IP, &x.Agent)
		x.Created, x.Seen, x.Expires = at(c), at(seen), at(exp)
		return
	}, `SELECT hash, user_id, created, seen, expires, ip, agent FROM sessions WHERE hash = ? AND expires > ? AND seen > ?`, hash, ms(now), ms(now.Add(-idle)))
	if err != nil {
		return x, User{}, err
	}
	u, err := s.User(ctx, x.UserID)
	if err == nil && u.Disabled {
		err = ErrNotFound
	}
	if err == nil && now.Sub(x.Seen) > time.Minute {
		_, err = s.w.ExecContext(ctx, `UPDATE sessions SET seen = ? WHERE hash = ?`, ms(now), hash)
	}
	return x, u, err
}

// DropSession ends one login.
func (s *Store) DropSession(ctx context.Context, hash string) error {
	_, err := s.w.ExecContext(ctx, `DELETE FROM sessions WHERE hash = ?`, hash)
	return err
}

// --- API keys

// Key is a credential for a program.
type Key struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Role      string    `json:"role"`
	CreatedBy string    `json:"created_by"`
	Created   time.Time `json:"created"`
	Expires   time.Time `json:"expires,omitzero"`
	LastUsed  time.Time `json:"last_used,omitzero"`
	Revoked   time.Time `json:"revoked,omitzero"`
}

func scanKey(r scanner) (k Key, err error) {
	var c int64
	var e, l, v sql.NullInt64
	err = r.Scan(&k.ID, &k.Name, &k.Role, &k.CreatedBy, &c, &e, &l, &v)
	k.Created, k.Expires, k.LastUsed, k.Revoked = at(c), nat(e), nat(l), nat(v)
	return k, err
}

const keyColumns = `id, name, role, created_by, created, expires, last_used, revoked`

// Keys lists all API keys.
func (s *Store) Keys(ctx context.Context) ([]Key, error) {
	return rows(ctx, s.r, scanKey, `SELECT `+keyColumns+` FROM api_keys ORDER BY revoked IS NOT NULL, id DESC`)
}

// AddKey stores a key by its hash. Two keys that work never have the same name,
// because the name stands for the program in sources and in the audit log.
func (s *Store) AddKey(ctx context.Context, name, role, hash, by string, expires time.Time, log ...Entry) (id int64, err error) {
	now := ms(time.Now())
	err = s.change(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM api_keys WHERE name = ? COLLATE NOCASE AND revoked IS NULL AND (expires IS NULL OR expires > ?)`, name, now).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return &Conflict{"there is already a key with this name"}
		}
		r, err := tx.ExecContext(ctx, `INSERT INTO api_keys (name, role, hash, created_by, created, expires) VALUES (?, ?, ?, ?, ?, ?)`, name, role, hash, by, now, nms(expires))
		if err != nil {
			return err
		}
		id, err = r.LastInsertId()
		return err
	}, log...)
	return id, err
}

// KeyByHash finds a key that may be used.
func (s *Store) KeyByHash(ctx context.Context, hash string) (Key, error) {
	now := time.Now()
	k, err := one(ctx, s.r, scanKey, `SELECT `+keyColumns+` FROM api_keys WHERE hash = ? AND revoked IS NULL AND (expires IS NULL OR expires > ?)`, hash, ms(now))
	if err == nil && now.Sub(k.LastUsed) > time.Minute {
		_, err = s.w.ExecContext(ctx, `UPDATE api_keys SET last_used = ? WHERE id = ?`, ms(now), k.ID)
	}
	return k, err
}

// KeysOf lists the keys of somebody that still work.
func (s *Store) KeysOf(ctx context.Context, by string) ([]Key, error) {
	return rows(ctx, s.r, scanKey, `SELECT `+keyColumns+` FROM api_keys WHERE created_by = ? COLLATE NOCASE AND revoked IS NULL AND (expires IS NULL OR expires > ?) ORDER BY id`, by, ms(time.Now()))
}

// RevokeKey makes a key useless.
func (s *Store) RevokeKey(ctx context.Context, id int64, log ...Entry) error {
	return s.touch(ctx, log, `UPDATE api_keys SET revoked = ? WHERE id = ? AND revoked IS NULL`, ms(time.Now()), id)
}

// --- audit log

// Entry is one line of the audit log.
type Entry struct {
	ID     int64     `json:"id"`
	At     time.Time `json:"at"`
	Actor  string    `json:"actor"`
	IP     string    `json:"ip,omitempty"`
	Action string    `json:"action"`
	Object string    `json:"object,omitempty"`
	Detail string    `json:"detail,omitempty"`
	Hash   string    `json:"hash"`
}

func (e Entry) content(before string) []byte {
	b, _ := json.Marshal([]string{before, fmt.Sprint(e.ID), fmt.Sprint(ms(e.At)), e.Actor, e.IP, e.Action, e.Object, e.Detail})
	return b
}

// sum makes the hash of an entry. The key comes from the master key, which is
// not in the database, so whoever can only write to the database cannot make a
// chain that fits. Entries of earlier versions have a hash without a key.
func (s *Store) sum(e Entry, before string, keyed bool) string {
	if !keyed {
		return Hash(string(e.content(before)))
	}
	h := hmac.New(sha256.New, s.chain)
	h.Write(e.content(before))
	return hex.EncodeToString(h.Sum(nil))
}

// ends says where the audit log begins and where it stops. It is stored
// encrypted, because a chain alone does not show that entries are missing at
// one of its ends.
type ends struct {
	Keyed  int64  `json:"keyed"` // the first entry with a keyed hash
	First  int64  `json:"first"` // the oldest entry that is left
	Before string `json:"before"`
	Known  bool   `json:"known"` // Before is known
	Last   int64  `json:"last"`
	Hash   string `json:"hash"`
}

const endsKey = "audit_ends"

func (s *Store) readEnds(ctx context.Context, q querier) (*ends, error) {
	var v string
	if err := q.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, endsKey).Scan(&v); err == sql.ErrNoRows {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return nil, errEnds
	}
	p, err := s.Unseal(b)
	if err != nil {
		return nil, errEnds
	}
	var x ends
	if json.Unmarshal([]byte(p), &x) != nil {
		return nil, errEnds
	}
	return &x, nil
}

var errEnds = errors.New("the note about the ends of the audit log was changed")

func (s *Store) writeEnds(ctx context.Context, tx *sql.Tx, x ends) error {
	b, err := s.Seal(js(x))
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO settings VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value`, endsKey, base64.StdEncoding.EncodeToString(b))
	return err
}

func newest(ctx context.Context, q querier) (id int64, hash string, err error) {
	if err = q.QueryRowContext(ctx, `SELECT id, hash FROM audit ORDER BY id DESC LIMIT 1`).Scan(&id, &hash); err == sql.ErrNoRows {
		err = nil
	}
	return id, hash, err
}

// sealAudit begins the keyed part of the audit log when a database has none
// yet. That entries of an earlier version are only protected without a key is
// written into the log itself, also because the same would happen after somebody
// has removed the note about its ends.
func (s *Store) sealAudit(ctx context.Context) error {
	return s.change(ctx, func(tx *sql.Tx) error {
		if x, err := s.readEnds(ctx, tx); x != nil || err == errEnds {
			return nil // CheckAudit tells about the damage
		} else if err != nil {
			return err
		}
		last, hash, err := newest(ctx, tx)
		if err != nil {
			return err
		}
		x := ends{Keyed: last + 1, First: 1, Known: true, Last: last, Hash: hash}
		note := fmt.Sprintf("From here on the hashes need the master key. The entries up to %d were protected without it.", last)
		if last == 0 {
			var used bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users)`).Scan(&used); err != nil {
				return err
			}
			note = "The audit log was empty, although this server has been in use. Somebody may have removed it."
			if !used {
				note = ""
			}
		} else {
			if err := tx.QueryRowContext(ctx, `SELECT min(id) FROM audit`).Scan(&x.First); err != nil {
				return err
			}
			x.Known = x.First == 1
		}
		if err := s.writeEnds(ctx, tx, x); err != nil || note == "" {
			return err
		}
		return s.addAudit(ctx, tx, Entry{Actor: "tameng", Action: "audit.sealed", Detail: note})
	})
}

// Audit adds an entry about something that is no change in here. Those take their
// entry with them. Each entry contains the hash of the one before it, so that
// changing or removing one breaks the chain.
func (s *Store) Audit(ctx context.Context, e Entry) error {
	return s.change(ctx, func(tx *sql.Tx) error { return s.addAudit(ctx, tx, e) })
}

func (s *Store) addAudit(ctx context.Context, tx *sql.Tx, e Entry) error {
	id, before, err := newest(ctx, tx)
	if err != nil {
		return err
	}
	x, err := s.readEnds(ctx, tx)
	if err != nil && err != errEnds {
		return err
	}
	if e.ID = id + 1; x != nil {
		// If somebody has removed the newest entries, the gap has to stay visible.
		e.ID = max(id, x.Last) + 1
	}
	if e.At.IsZero() {
		e.At = time.Now()
	}
	hash := s.sum(e, before, true)
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, e.ID, ms(e.At), e.Actor, e.IP, e.Action, e.Object, e.Detail, hash); err != nil || x == nil {
		return err
	}
	x.Last, x.Hash = e.ID, hash
	return s.writeEnds(ctx, tx, *x)
}

// trimAudit removes the entries before a time, from the old end only: a clock
// that was wrong once must not tear a hole into the middle. The newest entry
// always stays.
func (s *Store) trimAudit(ctx context.Context, before time.Time) error {
	return s.change(ctx, func(tx *sql.Tx) error {
		var keep sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT coalesce((SELECT min(id) FROM audit WHERE at >= ?), (SELECT max(id) FROM audit))`, ms(before)).Scan(&keep); err != nil || !keep.Valid {
			return err
		}
		var last Entry
		if err := tx.QueryRowContext(ctx, `SELECT id, hash FROM audit WHERE id < ? ORDER BY id DESC LIMIT 1`, keep.Int64).Scan(&last.ID, &last.Hash); err == sql.ErrNoRows {
			return nil
		} else if err != nil {
			return err
		}
		x, err := s.readEnds(ctx, tx)
		if err != nil && err != errEnds {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM audit WHERE id < ?`, keep.Int64); err != nil || x == nil {
			return err
		}
		if x.First > last.ID { // entries that should not have been there
			return nil
		}
		x.First, x.Before, x.Known = keep.Int64, last.Hash, true
		return s.writeEnds(ctx, tx, *x)
	})
}

func scanEntry(r scanner) (e Entry, err error) {
	var t int64
	err = r.Scan(&e.ID, &t, &e.Actor, &e.IP, &e.Action, &e.Object, &e.Detail, &e.Hash)
	e.At = at(t)
	return
}

// AuditLog returns entries, newest first.
func (s *Store) AuditLog(ctx context.Context, actor, action, text string, p Page) ([]Entry, int, error) {
	w := &where{}
	if actor != "" {
		w.add("actor = ?", actor)
	}
	if action != "" {
		w.add(`action LIKE ? ESCAPE '\'`, strings.TrimPrefix(like(action), "%"))
	}
	if text != "" {
		w.add(`(object LIKE ? ESCAPE '\' OR detail LIKE ? ESCAPE '\')`, like(text), like(text))
	}
	return paged(ctx, s, scanEntry, `id, at, actor, ip, action, object, detail, hash`, `audit`, w, `id DESC`, p)
}

func paged[T any](ctx context.Context, s *Store, scan func(scanner) (T, error), columns, from string, w *where, order string, p Page) ([]T, int, error) {
	var total int
	if err := s.r.QueryRowContext(ctx, `SELECT count(*) FROM `+from+w.String(), w.args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	limit, offset := p.clean()
	list, err := rows(ctx, s.r, scan, `SELECT `+columns+` FROM `+from+w.String()+` ORDER BY `+order+` LIMIT ? OFFSET ?`, append(append([]any{}, w.args...), limit, offset)...)
	return list, total, err
}

// AuditState is the result of checking the audit log.
type AuditState struct {
	Entries int    `json:"entries"`
	Intact  bool   `json:"intact"`
	Broken  int64  `json:"first_broken"` // the first entry that does not fit, or 0
	Why     string `json:"why,omitempty"`
	Keyed   int64  `json:"keyed_from"` // entries before this one come from an earlier version
}

// CheckAudit follows the chain from one end to the other.
func (s *Store) CheckAudit(ctx context.Context) (out AuditState, err error) {
	tx, err := s.r.BeginTx(ctx, nil) // so that no entry is added while we look
	if err != nil {
		return out, err
	}
	defer func() { _ = tx.Rollback() }()
	broken := func(id int64, why string) (AuditState, error) {
		out.Broken, out.Why = id, why
		return out, nil
	}
	x, err := s.readEnds(ctx, tx)
	if err == errEnds || err == nil && x == nil {
		return broken(1, "the note about the ends of the log was changed or removed")
	} else if err != nil {
		return out, err
	}
	out.Keyed = x.Keyed
	rs, err := tx.QueryContext(ctx, `SELECT id, at, actor, ip, action, object, detail, hash FROM audit ORDER BY id`)
	if err != nil {
		return out, err
	}
	defer rs.Close()
	last := Entry{ID: x.First - 1, Hash: x.Before}
	for rs.Next() {
		e, err := scanEntry(rs)
		if err != nil {
			return out, err
		}
		if e.ID != last.ID+1 {
			return broken(e.ID, "entries before this one are missing, or it was added later")
		}
		if (out.Entries > 0 || x.Known) && e.Hash != s.sum(e, last.Hash, e.ID >= x.Keyed) {
			return broken(e.ID, "the content of this entry was changed, or its hash")
		}
		last = e
		out.Entries++
	}
	if err := rs.Err(); err != nil {
		return out, err
	}
	switch {
	case last.ID < x.Last:
		return broken(last.ID+1, "the newest entries are missing")
	case last.ID > x.Last || last.Hash != x.Hash:
		return broken(last.ID, "the newest entry was not written by this server")
	}
	out.Intact = true
	return out, nil
}

// RecentLogins returns the addresses from which people have used the dashboard:
// those of the sessions that are still there, and those of the logins in the
// audit log. A session is gone after a logout or a new password, and the address
// is no less that of a person then.
func (s *Store) RecentLogins(ctx context.Context, since time.Time) ([]string, error) {
	return rows(ctx, s.r, func(r scanner) (ip string, err error) { err = r.Scan(&ip); return },
		`SELECT ip FROM sessions WHERE seen >= ? UNION SELECT ip FROM audit WHERE at >= ? AND action = 'login' AND ip != '' LIMIT 20000`, ms(since), ms(since))
}
