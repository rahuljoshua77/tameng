package api

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/store"
	"github.com/rahuljoshua77/tameng/internal/soc/vuln"
	"github.com/rahuljoshua77/tameng/internal/soc/wire"
)

// --- holes of installed packages

const (
	maxReport    = 8 << 20
	maxPackages  = 5000
	maxHoles     = 20_000
	maxExport    = 10_000
	maxAcceptFor = 365
)

var reHole = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)

type vulnerabilitySummary struct {
	store.VulnerabilityCounts
	Lists vuln.Lists `json:"lists"`
}

type acceptIn struct {
	Reason string `json:"reason"`
	Days   int    `json:"days"`
}

func (c *call) holeFilter() (f store.VulnerabilityFilter, err error) {
	f = store.VulnerabilityFilter{Text: c.q("q"), Host: c.q("host"), Priority: c.q("priority"), Status: c.q("status")}
	if f.Priority != "" && store.Urgency(f.Priority) == 0 {
		return f, invalid("priority is now, soon, planned or low")
	}
	switch f.Status {
	case "", "open", "accepted", "resolved", "all":
		return f, nil
	}
	return f, invalid("status is open, accepted, resolved or all")
}

func (c *call) vulnerabilities() (any, error) {
	f, err := c.holeFilter()
	if err != nil {
		return nil, err
	}
	return list(c.a.Store.Vulnerabilities(c.ctx, f, c.page()))
}

func (c *call) vulnerabilityCounts() (any, error) {
	n, err := c.a.Store.VulnerabilitySummary(c.ctx)
	if err != nil {
		return nil, err
	}
	return vulnerabilitySummary{n, c.a.Vulns.Lists()}, nil
}

// plain keeps a spreadsheet from taking a cell for a formula. The names come
// from other machines.
func plain(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func (c *call) exportVulnerabilities() (any, error) {
	f, err := c.holeFilter()
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	_ = w.Write([]string{"priority", "cve", "package", "installed", "fixed", "host", "importance", "exploited", "ransomware", "epss", "cvss", "first_seen", "resolved", "accepted_until", "accepted_reason"})
	when := func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.Format(time.RFC3339)
	}
	for offset := 0; offset < maxExport; offset += 500 {
		l, total, err := c.a.Store.Vulnerabilities(c.ctx, f, store.Page{Limit: 500, Offset: offset})
		if err != nil {
			return nil, err
		}
		for _, v := range l {
			_ = w.Write([]string{v.Priority, plain(v.CVE), plain(v.Package), plain(v.Version), plain(v.Fixed), plain(v.Host), strconv.Itoa(v.Criticality), strconv.FormatBool(v.Exploited), strconv.FormatBool(v.Ransomware),
				strconv.FormatFloat(v.EPSS, 'f', 4, 64), strconv.FormatFloat(v.Score, 'f', 1, 64), when(v.FirstSeen), when(v.Resolved), when(v.AcceptedUntil), plain(v.AcceptedWhy)})
		}
		if offset+len(l) >= total {
			break
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	// The list says where every machine is open: who took a copy is kept.
	if err := c.audit("vulnerability.exported", "csv", c.r.URL.RawQuery); err != nil {
		return nil, err
	}
	return raw{"text/csv; charset=utf-8", "vulnerabilities.csv", b.Bytes()}, nil
}

func (c *call) acceptVulnerability() (any, error) {
	id, err := c.id()
	if err != nil {
		return nil, err
	}
	in, err := read[acceptIn](c)
	if err != nil {
		return nil, err
	}
	if in.Reason = strings.TrimSpace(in.Reason); in.Reason == "" || len(in.Reason) > 500 || in.Days < 1 || in.Days > maxAcceptFor {
		return nil, invalid("say why, in at most 500 characters, and for 1 to %d days", maxAcceptFor)
	}
	v, err := c.a.Store.Vulnerability(c.ctx, id)
	if err != nil {
		return nil, err
	}
	if err := c.a.Store.AcceptVulnerability(c.ctx, id, c.who.Name, in.Reason, time.Now().Add(time.Duration(in.Days)*24*time.Hour)); err != nil {
		return nil, err
	}
	return nil, c.audit("vulnerability.accepted", v.CVE+" "+v.Package+" on "+v.Host, fmt.Sprintf("for %d days: %s", in.Days, in.Reason))
}

func (c *call) unacceptVulnerability() (any, error) {
	id, err := c.id()
	if err != nil {
		return nil, err
	}
	v, err := c.a.Store.Vulnerability(c.ctx, id)
	if err != nil {
		return nil, err
	}
	if err := c.a.Store.UnacceptVulnerability(c.ctx, id); err != nil {
		return nil, err
	}
	return nil, c.audit("vulnerability.reopened", v.CVE+" "+v.Package+" on "+v.Host, "")
}

// agentVulnerabilities takes the result of a scan. An agent only speaks for its
// own machine.
func (c *call) agentVulnerabilities() (any, error) {
	c.r.Body = http.MaxBytesReader(c.w, c.r.Body, maxReport)
	in, err := read[wire.Vulnerabilities](c)
	if err != nil {
		return nil, err
	}
	if in.Packages == nil || len(in.Packages) > maxPackages {
		return nil, invalid("a report has a list of at most %d packages", maxPackages)
	}
	n := 0
	for _, p := range in.Packages {
		if p.Package == "" || len(p.Package) > 200 || len(p.Version) > 200 || len(p.Fixed) > 200 {
			return nil, invalid("a package needs a name, and names and versions of at most 200 characters")
		}
		for _, h := range p.Holes {
			if !reHole.MatchString(h.ID) || h.Score < 0 || h.Score > 10 {
				return nil, invalid("a hole needs an identifier and a score from 0 to 10")
			}
		}
		if n += len(p.Holes); n > maxHoles {
			return nil, invalid("a report has at most %d holes", maxHoles)
		}
	}
	ag := c.who.agent
	return nil, c.a.Vulns.Report(c.ctx, ag.ID, ag.Name, in)
}
