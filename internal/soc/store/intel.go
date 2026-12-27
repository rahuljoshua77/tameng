package store

import (
	"context"
	"database/sql"
	"time"
)

// Feed is a source of threat intelligence that is fetched regularly.
type Feed struct {
	ID         int64     `json:"id"`
	Name       string    `json:"name"`
	Kind       string    `json:"kind"`
	URL        string    `json:"url"`
	Secret     []byte    `json:"-"`
	HasSecret  bool      `json:"has_secret"`
	Enabled    bool      `json:"enabled"`
	Every      int64     `json:"every_seconds"`
	Confidence int       `json:"confidence"`
	Lifetime   int64     `json:"lifetime_seconds"`
	LastTry    time.Time `json:"last_try,omitzero"`
	LastOK     time.Time `json:"last_ok,omitzero"`
	Failures   int       `json:"failures"`
	Error      string    `json:"error,omitempty"`
	ETag       string    `json:"-"`
	Count      int       `json:"count"`
	LastFull   time.Time `json:"last_full,omitzero"` // when everything was read, and not only what is new
	Note       string    `json:"note,omitempty"`     // what was left out the last time
	Revision   string    `json:"revision,omitempty"`
}

const feedColumns = `id, name, kind, url, secret, enabled, every, confidence, lifetime, last_try, last_ok, failures, error, etag, count, last_full, note`

func scanFeed(r scanner) (f Feed, err error) {
	var try, ok, full sql.NullInt64
	err = r.Scan(&f.ID, &f.Name, &f.Kind, &f.URL, &f.Secret, &f.Enabled, &f.Every, &f.Confidence, &f.Lifetime, &try, &ok, &f.Failures, &f.Error, &f.ETag, &f.Count, &full, &f.Note)
	f.HasSecret, f.LastTry, f.LastOK, f.LastFull = len(f.Secret) > 0, nat(try), nat(ok), nat(full)
	f.Revision = revision(f.Name, f.Kind, f.URL, f.Secret, f.Enabled, f.Every, f.Confidence, f.Lifetime)
	return
}

// Feeds lists all feeds.
func (s *Store) Feeds(ctx context.Context) ([]Feed, error) {
	return rows(ctx, s.r, scanFeed, `SELECT `+feedColumns+` FROM feeds ORDER BY name`)
}

// Feed finds one feed.
func (s *Store) Feed(ctx context.Context, id int64) (Feed, error) {
	return one(ctx, s.r, scanFeed, `SELECT `+feedColumns+` FROM feeds WHERE id = ?`, id)
}

// SaveFeed creates or changes a feed. Without Secret the old one stays.
func (s *Store) SaveFeed(ctx context.Context, f Feed) (int64, error) {
	const taken = "there is already a feed with this name"
	if f.ID != 0 {
		return f.ID, s.change(ctx, func(tx *sql.Tx) error {
			old, err := one(ctx, tx, scanFeed, `SELECT `+feedColumns+` FROM feeds WHERE id = ?`, f.ID)
			if err == nil {
				err = unchanged(f.Revision, old.Revision)
			}
			if err != nil {
				return err
			}
			// Everything is read again: it may be another list now.
			return unique(changed(tx.ExecContext(ctx, `UPDATE feeds SET name = ?, kind = ?, url = ?, secret = coalesce(?, secret), enabled = ?, every = ?, confidence = ?, lifetime = ?, etag = '', last_try = NULL, last_full = NULL, failures = 0, error = '' WHERE id = ?`,
				f.Name, f.Kind, f.URL, blob(f.Secret), f.Enabled, f.Every, f.Confidence, f.Lifetime, f.ID)), taken)
		})
	}
	r, err := s.w.ExecContext(ctx, `INSERT INTO feeds (id, name, kind, url, secret, enabled, every, confidence, lifetime) VALUES (`+next("feeds")+`, ?, ?, ?, ?, ?, ?, ?, ?)`, f.Name, f.Kind, f.URL, blob(f.Secret), f.Enabled, f.Every, f.Confidence, f.Lifetime)
	if err != nil {
		return 0, unique(err, taken)
	}
	return r.LastInsertId()
}

// DropFeed removes a feed with its indicators.
func (s *Store) DropFeed(ctx context.Context, id int64) error {
	return changed(s.w.ExecContext(ctx, `DELETE FROM feeds WHERE id = ?`, id))
}

// FeedFailed records that a feed could not be fetched, or not completely. The
// indicators of the last successful time stay.
func (s *Store) FeedFailed(ctx context.Context, id int64, why string) error {
	_, err := s.w.ExecContext(ctx, `UPDATE feeds SET last_try = ?, failures = failures + 1, error = ?, count = (SELECT count(*) FROM indicators WHERE feed_id = feeds.id) WHERE id = ?`, ms(time.Now()), why, id)
	return err
}

// FeedRead records that a feed was fetched. full says that it was everything,
// and not only what is new; note tells what was left out.
func (s *Store) FeedRead(ctx context.Context, id int64, etag, note string, full bool) error {
	now := ms(time.Now())
	_, err := s.w.ExecContext(ctx, `UPDATE feeds SET last_try = ?, last_ok = ?, failures = 0, error = '', etag = ?, note = ?, last_full = CASE WHEN ? THEN ? ELSE last_full END,
		count = (SELECT count(*) FROM indicators WHERE feed_id = feeds.id) WHERE id = ?`, now, now, etag, note, full, now, id)
	return err
}

// Indicator is something that a feed calls suspicious.
type Indicator struct {
	Type       string    `json:"type"` // ip, network, domain, url or hash
	Value      string    `json:"value"`
	FeedID     int64     `json:"feed_id"`
	Feed       string    `json:"feed"`
	Confidence int       `json:"confidence"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
	Expires    time.Time `json:"expires"`
	About      string    `json:"about,omitempty"`
	Link       string    `json:"link,omitempty"`
	Ends       time.Time `json:"-"` // the feed itself says so, whatever the lifetime
}

// PutIndicators stores what a feed has delivered. They get a number together,
// so that ProlongFeed knows what the last answer contained.
func (s *Store) PutIndicators(ctx context.Context, feed int64, list []Indicator) error {
	if _, err := s.w.ExecContext(ctx, `UPDATE feeds SET batch = batch + 1 WHERE id = ?`, feed); err != nil {
		return err
	}
	for len(list) > 0 {
		n := min(len(list), 5000) // the writer is free for others in between
		if err := s.change(ctx, func(tx *sql.Tx) error {
			st, err := tx.PrepareContext(ctx, `INSERT INTO indicators (type, value, feed_id, confidence, first_seen, last_seen, expires, about, link, ends, batch) SELECT ?, ?, id, ?, ?, ?, ?, ?, ?, ?, batch FROM feeds WHERE id = ?
				ON CONFLICT DO UPDATE SET confidence = excluded.confidence, last_seen = max(last_seen, excluded.last_seen), expires = excluded.expires, about = excluded.about, link = excluded.link, ends = excluded.ends, batch = excluded.batch`)
			if err != nil {
				return err
			}
			defer st.Close()
			for _, i := range list[:n] {
				if _, err := st.ExecContext(ctx, i.Type, i.Value, i.Confidence, ms(i.FirstSeen), ms(i.LastSeen), ms(i.Expires), i.About, i.Link, nms(i.Ends), feed); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
		list = list[n:]
	}
	return nil
}

const indicatorSelect = `SELECT i.type, i.value, i.feed_id, f.name, i.confidence, i.first_seen, i.last_seen, i.expires, i.about, i.link FROM indicators i JOIN feeds f ON f.id = i.feed_id`

func scanIndicator(r scanner) (i Indicator, err error) {
	var f, l, x int64
	err = r.Scan(&i.Type, &i.Value, &i.FeedID, &i.Feed, &i.Confidence, &f, &l, &x, &i.About, &i.Link)
	i.FirstSeen, i.LastSeen, i.Expires = at(f), at(l), at(x)
	return
}

// EachIndicator hands over all valid indicators of enabled feeds.
func (s *Store) EachIndicator(ctx context.Context, do func(Indicator)) error {
	rs, err := s.r.QueryContext(ctx, indicatorSelect+` WHERE i.expires > ? AND f.enabled = 1`, ms(time.Now()))
	if err != nil {
		return err
	}
	defer rs.Close()
	for rs.Next() {
		i, err := scanIndicator(rs)
		if err != nil {
			return err
		}
		do(i)
	}
	return rs.Err()
}

// Indicators searches the stored indicators.
func (s *Store) Indicators(ctx context.Context, kind, text string, feed int64, p Page) ([]Indicator, int, error) {
	w := &where{}
	w.add("i.expires > ?", ms(time.Now()))
	if kind != "" {
		w.add("i.type = ?", kind)
	}
	if feed != 0 {
		w.add("i.feed_id = ?", feed)
	}
	if text != "" {
		w.add(`(i.value LIKE ? ESCAPE '\' OR i.about LIKE ? ESCAPE '\')`, like(text), like(text))
	}
	return paged(ctx, s, scanIndicator, `i.type, i.value, i.feed_id, f.name, i.confidence, i.first_seen, i.last_seen, i.expires, i.about, i.link`, `indicators i JOIN feeds f ON f.id = i.feed_id`, w, `i.last_seen DESC, i.value`, p)
}

// ExpireIndicators removes what is no longer valid.
func (s *Store) ExpireIndicators(ctx context.Context) (int64, error) {
	r, err := s.w.ExecContext(ctx, `DELETE FROM indicators WHERE expires <= ?`, ms(time.Now()))
	if err != nil {
		return 0, err
	}
	n, err := r.RowsAffected()
	if n > 0 && err == nil {
		_, err = s.w.ExecContext(ctx, `UPDATE feeds SET count = (SELECT count(*) FROM indicators WHERE feed_id = feeds.id)`)
	}
	return n, err
}

// Lookup returns a remembered answer of a reputation service.
func (s *Store) Lookup(ctx context.Context, provider, value string, maxAge time.Duration) (result string, when time.Time, err error) {
	var t int64
	err = s.r.QueryRowContext(ctx, `SELECT result, at FROM lookups WHERE provider = ? AND value = ? AND at > ?`, provider, value, ms(time.Now().Add(-maxAge))).Scan(&result, &t)
	if err == sql.ErrNoRows {
		return "", time.Time{}, ErrNotFound
	}
	return result, at(t), err
}

// SaveLookup remembers an answer.
func (s *Store) SaveLookup(ctx context.Context, provider, value, result string) error {
	_, err := s.w.ExecContext(ctx, `INSERT INTO lookups VALUES (?, ?, ?, ?) ON CONFLICT DO UPDATE SET result = excluded.result, at = excluded.at`, provider, value, result, ms(time.Now()))
	return err
}

// ProlongFeed keeps the indicators of a feed that has not changed: those of its
// last answer, not those that were gone from it already.
func (s *Store) ProlongFeed(ctx context.Context, id int64, until time.Time) error {
	_, err := s.w.ExecContext(ctx, `UPDATE indicators SET expires = min(?1, coalesce(ends, ?1)) WHERE feed_id = ?2 AND batch = (SELECT batch FROM feeds WHERE id = ?2)`, ms(until), id)
	return err
}
