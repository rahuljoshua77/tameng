package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

// Agent is a program on an endpoint that reports to the server.
type Agent struct {
	ID           string          `json:"id"`
	Name         string          `json:"name"`
	OS           string          `json:"os"`
	Arch         string          `json:"arch"`
	Version      string          `json:"version"`
	IP           string          `json:"ip"`
	Capabilities []string        `json:"capabilities"` // actions that its own configuration allows
	Enrolled     time.Time       `json:"enrolled"`
	LastSeen     time.Time       `json:"last_seen"`
	Status       json.RawMessage `json:"status"`
	Disabled     bool            `json:"disabled"`
}

const agentColumns = `id, name, os, arch, version, ip, capabilities, enrolled, last_seen, status, disabled`

func scanAgent(r scanner) (a Agent, err error) {
	var caps, status string
	var en, seen int64
	if err = r.Scan(&a.ID, &a.Name, &a.OS, &a.Arch, &a.Version, &a.IP, &caps, &en, &seen, &status, &a.Disabled); err != nil {
		return a, err
	}
	a.Enrolled, a.LastSeen, a.Status = at(en), at(seen), json.RawMessage(status)
	return a, json.Unmarshal([]byte(caps), &a.Capabilities)
}

// Agents lists all agents.
func (s *Store) Agents(ctx context.Context) ([]Agent, error) {
	return rows(ctx, s.r, scanAgent, `SELECT `+agentColumns+` FROM agents ORDER BY name`)
}

// Agent finds one agent.
func (s *Store) Agent(ctx context.Context, id string) (Agent, error) {
	return one(ctx, s.r, scanAgent, `SELECT `+agentColumns+` FROM agents WHERE id = ?`, id)
}

// AgentByHash finds the agent that owns a token.
func (s *Store) AgentByHash(ctx context.Context, hash string) (Agent, error) {
	return one(ctx, s.r, scanAgent, `SELECT `+agentColumns+` FROM agents WHERE hash = ? AND disabled = 0`, hash)
}

// SeenAgent stores what an agent says about itself.
func (s *Store) SeenAgent(ctx context.Context, a Agent) error {
	return changed(s.w.ExecContext(ctx, `UPDATE agents SET version = ?, ip = ?, capabilities = ?, last_seen = ?, status = ? WHERE id = ?`, a.Version, a.IP, js(a.Capabilities), ms(time.Now()), string(a.Status), a.ID))
}

// DisableAgent refuses or accepts an agent.
func (s *Store) DisableAgent(ctx context.Context, id string, disabled bool, log ...Entry) error {
	return s.touch(ctx, log, `UPDATE agents SET disabled = ? WHERE id = ?`, disabled, id)
}

// DropAgent forgets an agent that is refused already, and what it had found on
// its machine.
func (s *Store) DropAgent(ctx context.Context, id string, log ...Entry) error {
	err := s.change(ctx, func(tx *sql.Tx) error {
		if err := changed(tx.ExecContext(ctx, `DELETE FROM agents WHERE id = ? AND disabled = 1`, id)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM vulnerabilities WHERE agent = ?`, id)
		return err
	}, log...)
	if errors.Is(err, ErrNotFound) {
		if _, e := s.Agent(ctx, id); e == nil {
			return &Conflict{"refuse the agent first; one that is accepted cannot be removed"}
		}
	}
	return err
}

// Enrollment lets new agents join.
type Enrollment struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	CreatedBy string    `json:"created_by"`
	Created   time.Time `json:"created"`
	Expires   time.Time `json:"expires"`
	UsesLeft  int       `json:"uses_left"`
}

// Enrollments lists those that can still be used.
func (s *Store) Enrollments(ctx context.Context) ([]Enrollment, error) {
	return rows(ctx, s.r, func(r scanner) (e Enrollment, err error) {
		var c, x int64
		err = r.Scan(&e.ID, &e.Name, &e.CreatedBy, &c, &x, &e.UsesLeft)
		e.Created, e.Expires = at(c), at(x)
		return
	}, `SELECT id, name, created_by, created, expires, uses_left FROM enrollments WHERE uses_left > 0 AND expires > ? ORDER BY id DESC`, ms(time.Now()))
}

// AddEnrollment stores an enrollment token by its hash.
func (s *Store) AddEnrollment(ctx context.Context, name, hash, by string, expires time.Time, uses int, log ...Entry) error {
	_, err := s.insert(ctx, log, `INSERT INTO enrollments (id, name, hash, created_by, created, expires, uses_left) VALUES (`+next("enrollments")+`, ?, ?, ?, ?, ?, ?)`, name, hash, by, ms(time.Now()), ms(expires), uses)
	return err
}

// DropEnrollment makes an enrollment token useless.
func (s *Store) DropEnrollment(ctx context.Context, id int64, log ...Entry) error {
	return s.touch(ctx, log, `UPDATE enrollments SET uses_left = 0 WHERE id = ? AND uses_left > 0`, id)
}

// Enroll uses up an enrollment token and adds an agent.
//
// A name belongs to one machine. While an agent with this name is reporting,
// another one is refused: their records and measures would be mixed up.
func (s *Store) Enroll(ctx context.Context, enrollment, tokenHash string, a Agent, alive time.Duration, log ...Entry) error {
	return s.change(ctx, func(tx *sql.Tx) error {
		now := ms(time.Now())
		var taken int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM agents WHERE name = ? COLLATE NOCASE AND disabled = 0 AND last_seen > ?`, a.Name, now-alive.Milliseconds()).Scan(&taken); err != nil {
			return err
		}
		if err := changed(tx.ExecContext(ctx, `UPDATE enrollments SET uses_left = uses_left - 1 WHERE hash = ? AND uses_left > 0 AND expires > ?`, enrollment, now)); err != nil {
			return err
		}
		if taken > 0 { // after the token, so that a stranger does not learn names
			return &Conflict{"an agent with this name is reporting already. Give this machine another name, or disable the other agent first; after a new installation of the same machine, wait a few minutes"}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO agents (id, name, hash, os, arch, version, ip, capabilities, enrolled, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			a.ID, a.Name, tokenHash, a.OS, a.Arch, a.Version, a.IP, js(a.Capabilities), now, now)
		return err
	}, log...)
}

// --- sources

// Source is something that delivers events.
type Source struct {
	ID        string    `json:"id"`
	Agent     string    `json:"agent,omitempty"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Events    int64     `json:"events"`
	Bytes     int64     `json:"bytes"`
	Failures  int64     `json:"failures"`
	Silence   int64     `json:"silence_seconds"` // 0 = not decided, below 0 = nobody wants to know when it stops
	Silent    bool      `json:"silent"`
}

func scanSource(r scanner) (x Source, err error) {
	var f, l int64
	err = r.Scan(&x.ID, &x.Agent, &f, &l, &x.Events, &x.Bytes, &x.Failures, &x.Silence, &x.Silent)
	x.FirstSeen, x.LastSeen = at(f), at(l)
	return
}

// Sources lists everything that has delivered events.
func (s *Store) Sources(ctx context.Context) ([]Source, error) {
	return rows(ctx, s.r, scanSource, `SELECT id, agent, first_seen, last_seen, events, bytes, failures, silence, silent FROM sources ORDER BY id`)
}

// SetSilence says after how much time without events somebody wants to know.
func (s *Store) SetSilence(ctx context.Context, id string, seconds int64, log ...Entry) error {
	return s.touch(ctx, log, `UPDATE sources SET silence = ?, silent = 0 WHERE id = ?`, seconds, id)
}

// WatchNewSources gives sources that nobody has decided about a limit. A
// negative limit means that somebody has decided not to watch it.
func (s *Store) WatchNewSources(ctx context.Context, seconds int64) error {
	_, err := s.w.ExecContext(ctx, `UPDATE sources SET silence = ? WHERE silence = 0 AND id <> 'tameng'`, seconds)
	return err
}

// MarkSilent finds sources that have just become silent, and those that have
// come back.
func (s *Store) MarkSilent(ctx context.Context, now time.Time) (silent, back []Source, err error) {
	all, err := s.Sources(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, x := range all {
		quiet := x.Silence > 0 && now.Sub(x.LastSeen) > time.Duration(x.Silence)*time.Second
		if quiet == x.Silent {
			continue
		}
		if _, err := s.w.ExecContext(ctx, `UPDATE sources SET silent = ? WHERE id = ?`, quiet, x.ID); err != nil {
			return silent, back, err
		}
		if x.Silent = quiet; quiet {
			silent = append(silent, x)
		} else {
			back = append(back, x)
		}
	}
	return silent, back, nil
}

// --- assets

// Asset is a machine, a service or anything else that is worth protecting.
type Asset struct {
	ID          int64           `json:"id"`
	Name        string          `json:"name"`
	Kind        string          `json:"kind"`
	Criticality int             `json:"criticality"` // 1 low, 2 normal, 3 high, 4 vital
	Owner       string          `json:"owner"`
	Notes       string          `json:"notes"`
	OS          string          `json:"os"`
	Agent       string          `json:"agent,omitempty"`
	Addresses   []string        `json:"addresses"`
	Inventory   json.RawMessage `json:"inventory,omitempty"`
	FirstSeen   time.Time       `json:"first_seen"`
	LastSeen    time.Time       `json:"last_seen"`
	Revision    string          `json:"revision,omitempty"`
}

const assetColumns = `id, name, kind, criticality, owner, notes, os, agent, addresses, inventory, first_seen, last_seen`

func scanAsset(r scanner) (a Asset, err error) {
	var addr, inv string
	var f, l int64
	if err = r.Scan(&a.ID, &a.Name, &a.Kind, &a.Criticality, &a.Owner, &a.Notes, &a.OS, &a.Agent, &addr, &inv, &f, &l); err != nil {
		return a, err
	}
	a.Inventory, a.FirstSeen, a.LastSeen, a.Revision = json.RawMessage(inv), at(f), at(l), revision(a.Kind, a.Criticality, a.Owner, a.Notes)
	return a, json.Unmarshal([]byte(addr), &a.Addresses)
}

// Assets lists assets, the most important ones first.
func (s *Store) Assets(ctx context.Context, text string, p Page) ([]Asset, int, error) {
	w := &where{}
	if text != "" {
		w.add(`(name LIKE ? ESCAPE '\' OR addresses LIKE ? ESCAPE '\' OR owner LIKE ? ESCAPE '\')`, like(text), like(text), like(text))
	}
	return paged(ctx, s, scanAsset, assetColumns, `assets`, w, `criticality DESC, name`, p)
}

// Asset finds an asset by number.
func (s *Store) Asset(ctx context.Context, id int64) (Asset, error) {
	return one(ctx, s.r, scanAsset, `SELECT `+assetColumns+` FROM assets WHERE id = ?`, id)
}

// AssetByName finds an asset by its name.
func (s *Store) AssetByName(ctx context.Context, name string) (Asset, error) {
	return one(ctx, s.r, scanAsset, `SELECT `+assetColumns+` FROM assets WHERE name = ?`, name)
}

// SaveAsset creates an asset, or changes what people decide about it.
func (s *Store) SaveAsset(ctx context.Context, a Asset, log ...Entry) (int64, error) {
	now := ms(time.Now())
	if a.ID != 0 {
		return a.ID, s.change(ctx, func(tx *sql.Tx) error {
			old, err := one(ctx, tx, scanAsset, `SELECT `+assetColumns+` FROM assets WHERE id = ?`, a.ID)
			if err == nil {
				err = unchanged(a.Revision, old.Revision)
			}
			if err != nil {
				return err
			}
			return changed(tx.ExecContext(ctx, `UPDATE assets SET kind = ?, criticality = ?, owner = ?, notes = ? WHERE id = ?`, a.Kind, a.Criticality, a.Owner, a.Notes, a.ID))
		}, log...)
	}
	if a.Addresses == nil {
		a.Addresses = []string{}
	}
	id, err := s.insert(ctx, log, `INSERT INTO assets (id, name, kind, criticality, owner, notes, os, addresses, first_seen, last_seen) VALUES (`+next("assets")+`, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.Name, a.Kind, a.Criticality, a.Owner, a.Notes, a.OS, js(a.Addresses), now, now)
	return id, unique(err, "there is already an asset with this name")
}

// DropAsset removes an asset.
func (s *Store) DropAsset(ctx context.Context, id int64, log ...Entry) error {
	return s.touch(ctx, log, `DELETE FROM assets WHERE id = ?`, id)
}

// SeenAsset is what telemetry says about a machine.
type SeenAsset struct {
	Name, OS, Agent string
	Addresses       []string
	Inventory       json.RawMessage
	Last            time.Time
}

func seeAsset(ctx context.Context, tx *sql.Tx, a SeenAsset) error {
	var have string
	err := tx.QueryRowContext(ctx, `SELECT addresses FROM assets WHERE name = ?`, a.Name).Scan(&have)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	var addr []string
	_ = json.Unmarshal([]byte(have), &addr) // a damaged list is replaced
	for _, x := range a.Addresses {
		if x != "" && !slices.Contains(addr, x) {
			addr = append(addr, x)
		}
	}
	if len(addr) > 32 {
		addr = addr[len(addr)-32:]
	}
	if addr == nil {
		addr = []string{}
	}
	inv := string(a.Inventory)
	_, err = tx.ExecContext(ctx, `INSERT INTO assets (id, name, os, agent, addresses, inventory, first_seen, last_seen) VALUES (`+next("assets")+`, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (name) DO UPDATE SET addresses = excluded.addresses, last_seen = max(last_seen, excluded.last_seen),
		os = CASE WHEN excluded.os <> '' THEN excluded.os ELSE os END, agent = CASE WHEN excluded.agent <> '' THEN excluded.agent ELSE agent END,
		inventory = CASE WHEN excluded.inventory <> '{}' THEN excluded.inventory ELSE inventory END`,
		a.Name, a.OS, a.Agent, js(addr), defaultTo(inv, "{}"), ms(a.Last), ms(a.Last))
	return err
}

// SeeAsset stores what an agent reports about its machine.
func (s *Store) SeeAsset(ctx context.Context, a SeenAsset) error {
	return s.change(ctx, func(tx *sql.Tx) error { return seeAsset(ctx, tx, a) })
}

func defaultTo(v, d string) string {
	if strings.TrimSpace(v) == "" {
		return d
	}
	return v
}
