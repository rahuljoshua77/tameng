package store

import (
	"context"
	"database/sql"
	"slices"
	"time"
)

// Vulnerability is one hole of one package on one machine.
type Vulnerability struct {
	ID            int64     `json:"id"`
	Agent         string    `json:"agent"`
	Host          string    `json:"host"`
	Package       string    `json:"package"`
	Version       string    `json:"version"`
	Fixed         string    `json:"fixed_version"`
	CVE           string    `json:"cve"`
	Score         float64   `json:"score"` // CVSS base score, 0 when nobody has given one
	EPSS          float64   `json:"epss"`  // probability of attacks within 30 days, 0 when not known
	Exploited     bool      `json:"exploited"`
	Ransomware    bool      `json:"ransomware"`
	Urgency       int       `json:"-"`
	Priority      string    `json:"priority"` // now, soon, planned or low
	FirstSeen     time.Time `json:"first_seen"`
	LastSeen      time.Time `json:"last_seen"`
	Resolved      time.Time `json:"resolved,omitzero"`
	AcceptedBy    string    `json:"accepted_by,omitempty"`
	AcceptedWhy   string    `json:"accepted_reason,omitempty"`
	AcceptedUntil time.Time `json:"accepted_until,omitzero"`
	Criticality   int       `json:"criticality"` // of the machine, 2 when it is not known
}

// Priorities names the urgencies, from 1 on.
var Priorities = []string{"low", "planned", "soon", "now"}

// Urgency turns the name of a priority into its number, or 0.
func Urgency(priority string) int { return slices.Index(Priorities, priority) + 1 }

// HostRisk is what is open on one machine.
type HostRisk struct {
	Host        string `json:"host"`
	Criticality int    `json:"criticality"`
	Now         int    `json:"now"`
	Soon        int    `json:"soon"`
	Total       int    `json:"total"`
}

// VulnerabilityCounts sums up what is open and not accepted.
type VulnerabilityCounts struct {
	Now       int        `json:"now"`
	Soon      int        `json:"soon"`
	Planned   int        `json:"planned"`
	Low       int        `json:"low"`
	Exploited int        `json:"exploited"`
	Hosts     int        `json:"hosts"`
	Accepted  int        `json:"accepted"`
	Top       []HostRisk `json:"top"` // the machines that need attention first
}

const vulnerabilityColumns = `v.id, v.agent, v.host, v.package, v.version, v.fixed, v.cve, v.score, v.epss, v.exploited, v.ransomware, v.urgency, v.first_seen, v.last_seen, v.resolved, v.accepted_by, v.accepted_why, v.accepted_until,
	coalesce((SELECT a.criticality FROM assets a WHERE a.name = v.host), 2) AS criticality`

func scanVulnerability(r scanner) (v Vulnerability, err error) {
	var first, last, until int64
	var resolved sql.NullInt64
	err = r.Scan(&v.ID, &v.Agent, &v.Host, &v.Package, &v.Version, &v.Fixed, &v.CVE, &v.Score, &v.EPSS, &v.Exploited, &v.Ransomware, &v.Urgency, &first, &last, &resolved, &v.AcceptedBy, &v.AcceptedWhy, &until, &v.Criticality)
	v.FirstSeen, v.LastSeen, v.Resolved = at(first), at(last), nat(resolved)
	if until > 0 {
		v.AcceptedUntil = at(until)
	}
	if v.Urgency >= 1 && v.Urgency <= len(Priorities) {
		v.Priority = Priorities[v.Urgency-1]
	}
	return v, err
}

// VulnerabilityFilter narrows the list.
type VulnerabilityFilter struct {
	Text     string
	Host     string
	Priority string
	Status   string // open (also when empty), accepted, resolved or all
}

// Vulnerabilities lists holes, the most urgent first.
func (s *Store) Vulnerabilities(ctx context.Context, f VulnerabilityFilter, p Page) ([]Vulnerability, int, error) {
	w := &where{}
	switch f.Status {
	case "", "open":
		w.add("v.resolved IS NULL AND v.accepted_until <= ?", ms(time.Now()))
	case "accepted":
		w.add("v.resolved IS NULL AND v.accepted_until > ?", ms(time.Now()))
	case "resolved":
		w.add("v.resolved IS NOT NULL")
	}
	if f.Priority != "" {
		w.add("v.urgency = ?", Urgency(f.Priority))
	}
	if f.Host != "" {
		w.add("v.host = ?", f.Host)
	}
	if f.Text != "" {
		w.add(`(v.cve LIKE ? ESCAPE '\' OR v.package LIKE ? ESCAPE '\' OR v.host LIKE ? ESCAPE '\')`, like(f.Text), like(f.Text), like(f.Text))
	}
	return paged(ctx, s, scanVulnerability, vulnerabilityColumns, `vulnerabilities v`, w, `v.urgency DESC, criticality DESC, v.epss DESC, v.score DESC, v.id`, p)
}

// Vulnerability finds one.
func (s *Store) Vulnerability(ctx context.Context, id int64) (Vulnerability, error) {
	return one(ctx, s.r, scanVulnerability, `SELECT `+vulnerabilityColumns+` FROM vulnerabilities v WHERE v.id = ?`, id)
}

// VulnerabilitySummary counts what is open.
func (s *Store) VulnerabilitySummary(ctx context.Context) (out VulnerabilityCounts, err error) {
	now := ms(time.Now())
	type level struct{ urgency, n, exploited int }
	levels, err := rows(ctx, s.r, func(r scanner) (x level, err error) {
		err = r.Scan(&x.urgency, &x.n, &x.exploited)
		return
	}, `SELECT urgency, count(*), sum(exploited) FROM vulnerabilities WHERE resolved IS NULL AND accepted_until <= ? GROUP BY urgency`, now)
	if err != nil {
		return out, err
	}
	for _, x := range levels {
		switch x.urgency {
		case 4:
			out.Now = x.n
		case 3:
			out.Soon = x.n
		case 2:
			out.Planned = x.n
		case 1:
			out.Low = x.n
		}
		out.Exploited += x.exploited
	}
	if err := s.r.QueryRowContext(ctx, `SELECT count(DISTINCT host) FROM vulnerabilities WHERE resolved IS NULL AND accepted_until <= ?`, now).Scan(&out.Hosts); err != nil {
		return out, err
	}
	if err := s.r.QueryRowContext(ctx, `SELECT count(*) FROM vulnerabilities WHERE resolved IS NULL AND accepted_until > ?`, now).Scan(&out.Accepted); err != nil {
		return out, err
	}
	out.Top, err = rows(ctx, s.r, func(r scanner) (h HostRisk, err error) {
		err = r.Scan(&h.Host, &h.Criticality, &h.Now, &h.Soon, &h.Total)
		return
	}, `SELECT v.host, coalesce((SELECT a.criticality FROM assets a WHERE a.name = v.host), 2), sum(v.urgency = 4), sum(v.urgency = 3), count(*)
		FROM vulnerabilities v WHERE v.resolved IS NULL AND v.accepted_until <= ? GROUP BY v.host ORDER BY 3 DESC, 2 DESC, 4 DESC, 5 DESC LIMIT 10`, now)
	return out, err
}

// ReportVulnerabilities takes what an agent has found. What is not in the list
// any more is closed, unless the list was cut.
func (s *Store) ReportVulnerabilities(ctx context.Context, agent, host string, list []Vulnerability, partial bool, now time.Time) error {
	return s.change(ctx, func(tx *sql.Tx) error {
		stamp := ms(now)
		if !partial { // -1 marks what has to show up again; nobody else sees it
			if _, err := tx.ExecContext(ctx, `UPDATE vulnerabilities SET resolved = -1 WHERE agent = ? AND resolved IS NULL`, agent); err != nil {
				return err
			}
		}
		put, err := tx.PrepareContext(ctx, `INSERT INTO vulnerabilities (agent, host, package, version, fixed, cve, score, epss, exploited, ransomware, urgency, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (agent, package, cve) DO UPDATE SET host = excluded.host, version = excluded.version, fixed = excluded.fixed, score = excluded.score, epss = excluded.epss,
			exploited = excluded.exploited, ransomware = excluded.ransomware, urgency = excluded.urgency, last_seen = excluded.last_seen,
			first_seen = CASE WHEN resolved IS NULL OR resolved = -1 THEN first_seen ELSE excluded.first_seen END,
			announced = CASE WHEN resolved IS NULL OR resolved = -1 THEN announced ELSE 0 END,
			resolved = NULL`)
		if err != nil {
			return err
		}
		defer put.Close()
		for _, v := range list {
			if _, err := put.ExecContext(ctx, agent, host, v.Package, v.Version, v.Fixed, v.CVE, v.Score, v.EPSS, v.Exploited, v.Ransomware, v.Urgency, stamp, stamp); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE vulnerabilities SET resolved = ? WHERE agent = ? AND resolved = -1`, stamp, agent); err != nil {
			return err
		}
		// A sender that invents new names all the time must not fill the disk.
		_, err = tx.ExecContext(ctx, `DELETE FROM vulnerabilities WHERE id IN (SELECT id FROM vulnerabilities WHERE agent = ? AND resolved IS NOT NULL ORDER BY resolved DESC LIMIT -1 OFFSET 20000)`, agent)
		return err
	})
}

// Rerank applies newer lists to everything that is open.
func (s *Store) Rerank(ctx context.Context, rank func(cve string, score float64) Vulnerability) error {
	type hole struct {
		cve   string
		score float64
	}
	list, err := rows(ctx, s.r, func(r scanner) (h hole, err error) {
		err = r.Scan(&h.cve, &h.score)
		return
	}, `SELECT DISTINCT cve, score FROM vulnerabilities WHERE resolved IS NULL`)
	if err != nil {
		return err
	}
	// In parts, so that other writers do not wait for all of it.
	for part := range slices.Chunk(list, 500) {
		if err := s.change(ctx, func(tx *sql.Tx) error {
			for _, h := range part {
				v := rank(h.cve, h.score)
				if _, err := tx.ExecContext(ctx, `UPDATE vulnerabilities SET epss = ?1, exploited = ?2, ransomware = ?3, urgency = ?4 WHERE cve = ?5 AND score = ?6 AND resolved IS NULL AND (epss <> ?1 OR exploited <> ?2 OR ransomware <> ?3 OR urgency <> ?4)`,
					v.EPSS, v.Exploited, v.Ransomware, v.Urgency, h.cve, h.score); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// Unannounced lists exploited holes about which no alert was raised yet, those
// of one package on one machine together.
func (s *Store) Unannounced(ctx context.Context, limit int) ([]Vulnerability, error) {
	return rows(ctx, s.r, scanVulnerability, `SELECT `+vulnerabilityColumns+` FROM vulnerabilities v
		WHERE v.exploited = 1 AND v.announced = 0 AND v.resolved IS NULL AND v.accepted_until <= ? ORDER BY v.host, v.package LIMIT ?`, ms(time.Now()), limit)
}

// Announced remembers that an alert was raised.
func (s *Store) Announced(ctx context.Context, ids []int64) error {
	_, err := s.w.ExecContext(ctx, `UPDATE vulnerabilities SET announced = 1 WHERE id IN (SELECT value FROM json_each(?))`, js(ids))
	return err
}

// AcceptVulnerability takes a hole off the list of what is open, for a while.
func (s *Store) AcceptVulnerability(ctx context.Context, id int64, by, why string, until time.Time, log ...Entry) error {
	return s.touch(ctx, log, `UPDATE vulnerabilities SET accepted_by = ?, accepted_why = ?, accepted_until = ? WHERE id = ? AND resolved IS NULL`, by, why, ms(until), id)
}

// UnacceptVulnerability puts it back.
func (s *Store) UnacceptVulnerability(ctx context.Context, id int64, log ...Entry) error {
	return s.touch(ctx, log, `UPDATE vulnerabilities SET accepted_by = '', accepted_why = '', accepted_until = 0 WHERE id = ? AND accepted_until > 0`, id)
}

// Exposed counts the holes of named machines that are open and exploited.
func (c *Case) Exposed(hosts []string) (n int, err error) {
	err = c.tx.QueryRowContext(c.ctx, `SELECT count(*) FROM vulnerabilities WHERE resolved IS NULL AND exploited = 1 AND accepted_until <= ? AND host IN (SELECT value FROM json_each(?))`, ms(time.Now()), js(hosts)).Scan(&n)
	return n, err
}
