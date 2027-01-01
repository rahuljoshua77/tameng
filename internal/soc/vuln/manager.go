package vuln

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/store"
	"github.com/rahuljoshua77/tameng/internal/soc/wire"
)

// Options says where the lists come from and whom to tell.
type Options struct {
	// Dir keeps the lists. Files that somebody copies there by hand are used too,
	// so that a server without a way to the internet can rank as well.
	Dir string
	// KEV and EPSS are the addresses of the lists. Nothing is fetched without them.
	KEV, EPSS string
	Client    *http.Client
	// Tell raises an event about a machine.
	Tell func(fields map[string]string, text string) error
}

// Manager ranks what agents report and raises an alert for what is exploited.
type Manager struct {
	st    *store.Store
	o     Options
	intel atomic.Pointer[Intel]
	one   sync.Mutex // one change of the ranks or announcement at a time
}

const (
	kevFile  = "kev.json"
	epssFile = "epss.csv.gz"
	epssText = "epss.csv" // unpacked, as somebody may copy it there

	maxList      = 64 << 20
	refreshEvery = 12 * time.Hour
	retryAfter   = 15 * time.Minute
	announceRows = 2000
)

// NewManager reads the lists that are there.
func NewManager(st *store.Store, o Options) *Manager {
	m := &Manager{st: st, o: o}
	m.intel.Store(&Intel{})
	if err := m.Load(); err != nil {
		slog.Error("a list of holes could not be read", "error", err)
	}
	return m
}

// Load reads the lists from their files. A missing file is no error, and one
// that is damaged leaves what was read before.
func (m *Manager) Load() error {
	next := *m.intel.Load()
	var errs []error
	read := func(name string, f func(io.Reader) error) bool {
		file, err := os.Open(filepath.Join(m.o.Dir, name))
		if errors.Is(err, fs.ErrNotExist) {
			return false
		}
		if err == nil {
			err = f(file)
			file.Close()
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
		return true
	}
	if !read(kevFile, func(r io.Reader) error {
		l, date, err := readKEV(r)
		if err == nil {
			next.kev, next.KEVDate = l, date
		}
		return err
	}) {
		next.kev, next.KEVDate = nil, ""
	}
	scores := func(r io.Reader) error {
		l, date, err := readEPSS(r)
		if err == nil {
			next.epss, next.EPSSDate = l, date
		}
		return err
	}
	if !read(epssFile, scores) && !read(epssText, scores) {
		next.epss, next.EPSSDate = nil, ""
	}
	m.intel.Store(&next)
	return errors.Join(errs...)
}

// Lists says how fresh the ranking is.
type Lists struct {
	Exploited     int    `json:"exploited_listed"` // holes that the catalogue of CISA names
	Scored        int    `json:"scored"`           // holes with a score of EPSS
	ExploitedDate string `json:"exploited_date,omitempty"`
	ScoredDate    string `json:"scored_date,omitempty"`
}

// Lists returns what is loaded.
func (m *Manager) Lists() Lists {
	i := m.intel.Load()
	kev, epss := i.Size()
	return Lists{Exploited: kev, Scored: epss, ExploitedDate: i.KEVDate, ScoredDate: i.EPSSDate}
}

// judge ranks one hole.
func (m *Manager) judge(cve string, score float64) store.Vulnerability {
	e := m.intel.Load().Look(cve)
	return store.Vulnerability{EPSS: e.EPSS, Exploited: e.Exploited, Ransomware: e.Ransomware, Urgency: int(Rank(score, e))}
}

// Report takes what an agent has found on its machine.
func (m *Manager) Report(ctx context.Context, agent, host string, in wire.Vulnerabilities) error {
	// Ranked and stored in one go, so that newer lists cannot come in between.
	m.one.Lock()
	defer m.one.Unlock()
	var list []store.Vulnerability
	for _, p := range in.Packages {
		for _, h := range p.Holes {
			v := m.judge(h.ID, h.Score)
			v.Package, v.Version, v.Fixed, v.CVE, v.Score = p.Package, p.Version, p.Fixed, h.ID, h.Score
			list = append(list, v)
		}
	}
	if err := m.st.ReportVulnerabilities(ctx, agent, host, list, in.Partial, time.Now()); err != nil {
		return err
	}
	// The report is stored. An alert that cannot be raised now is raised later.
	if err := m.announce(ctx); err != nil {
		slog.Warn("an alert about a hole could not be raised yet", "error", err)
	}
	return nil
}

// Refresh fetches the lists, ranks what is open again and raises alerts for what
// has become exploited since.
func (m *Manager) Refresh(ctx context.Context) error {
	var errs []error
	// Fetched without the lock: a server that answers slowly must not make the
	// agents wait with their reports. A file is replaced as a whole.
	if m.o.KEV != "" {
		errs = append(errs, m.fetch(ctx, m.o.KEV, kevFile, func(r io.Reader) error { _, _, err := readKEV(r); return err }))
	}
	if m.o.EPSS != "" {
		errs = append(errs, m.fetch(ctx, m.o.EPSS, epssFile, func(r io.Reader) error { _, _, err := readEPSS(r); return err }))
	}
	m.one.Lock()
	defer m.one.Unlock()
	errs = append(errs, m.Load(), m.st.Rerank(ctx, m.judge), m.announce(ctx))
	return errors.Join(errs...)
}

// fetch replaces a file, but only with something that can be read.
func (m *Manager) fetch(ctx context.Context, address, name string, check func(io.Reader) error) error {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	r.Header.Set("User-Agent", "Tameng")
	res, err := m.o.Client.Do(r)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: the server answered %d", name, res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, maxList+1))
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if len(b) > maxList {
		return fmt.Errorf("%s has more than %d bytes", name, maxList)
	}
	if err := check(bytes.NewReader(b)); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if err := os.MkdirAll(m.o.Dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(m.o.Dir, ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // fails after the rename, which is fine
	_, err = f.Write(b)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(m.o.Dir, name))
}

// announce raises one alert for the exploited holes of each package on each
// machine. It is called with m.one held.
func (m *Manager) announce(ctx context.Context) error {
	if m.o.Tell == nil {
		return nil
	}
	list, err := m.st.Unannounced(ctx, announceRows)
	if err != nil {
		return err
	}
	for len(list) > 0 {
		n := 1
		for n < len(list) && list[n].Host == list[0].Host && list[n].Package == list[0].Package {
			n++
		}
		group := list[:n]
		list = list[n:]
		ids, cves, ransomware := make([]int64, 0, n), make([]string, 0, n), false
		for _, v := range group {
			ids, cves = append(ids, v.ID), append(cves, v.CVE)
			ransomware = ransomware || v.Ransomware
		}
		slices.Sort(cves)
		named := strings.Join(cves[:min(len(cves), 30)], ", ")
		x := group[0]
		fields := map[string]string{"host.name": x.Host, "package.name": x.Package, "package.version": x.Version, "package.fixed_version": x.Fixed,
			"vulnerability.id": named, "vulnerability.count": strconv.Itoa(n), "vulnerability.exploited": "true", "vulnerability.ransomware": strconv.FormatBool(ransomware)}
		text := fmt.Sprintf("%s %s on %s has holes that are exploited in the wild, %s closes them: %s", x.Package, x.Version, x.Host, x.Fixed, named)
		if err := m.o.Tell(fields, text); err != nil {
			return err
		}
		if err := m.st.Announced(ctx, ids); err != nil {
			return err
		}
	}
	return nil
}

// Run keeps the lists fresh until the context ends.
func (m *Manager) Run(ctx context.Context) {
	refresh := time.NewTimer(0)
	defer refresh.Stop()
	look := time.NewTicker(time.Minute)
	defer look.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-refresh.C:
			next := refreshEvery
			if err := m.Refresh(ctx); err != nil && ctx.Err() == nil {
				slog.Warn("the lists of holes could not be brought up to date", "error", err)
				next = retryAfter
			}
			refresh.Reset(next)
		case <-look.C: // what could not be told before
			m.one.Lock()
			err := m.announce(ctx)
			m.one.Unlock()
			if err != nil && ctx.Err() == nil {
				slog.Warn("an alert about a hole could not be raised yet", "error", err)
			}
		}
	}
}
