package guard

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/rahuljoshua77/tameng/internal/heal"
	"github.com/rahuljoshua77/tameng/internal/inspect"
	"github.com/rahuljoshua77/tameng/internal/journal"
)

// Rules of an operator and lists of suspicious addresses come from files that
// other programs may replace at any time. Tameng itself downloads nothing.
type feeds struct {
	rules    string
	lists    []string
	stamps   map[string]time.Time
	problems map[string]string
	entries  map[string]int
	own      int
}

// Feed tells the dashboard about one file.
type Feed struct {
	File    string    `json:"file"`
	Kind    string    `json:"kind"` // rules | addresses | log | block list
	Entries int       `json:"entries"`
	Changed time.Time `json:"changed"`
	Problem string    `json:"problem,omitempty"`
}

// ReadRules loads and checks an operator's rule file.
func ReadRules(path string) ([]inspect.Known, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	own, err := inspect.ParseKnown(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var errs []error
	for _, k := range own {
		for _, text := range heal.Benign() {
			if k.FitsText(text) {
				errs = append(errs, fmt.Errorf("%s: %s: matches ordinary text such as %q", path, k.ID, text))
				break
			}
		}
	}
	return own, errors.Join(errs...)
}

// follow starts to use the files that the configuration names. A wrong rule file
// refuses the whole configuration. A list of addresses that cannot be read does
// not: it is only a hint, and its source may be down.
func (g *Guard) follow(rules string, lists []string) error {
	g.feedMu.Lock()
	defer g.feedMu.Unlock()
	if g.feeds.stamps != nil && g.feeds.rules == rules && slices.Equal(g.feeds.lists, lists) {
		return nil
	}
	known, own := inspect.BuiltIn(), 0
	stamps := map[string]time.Time{}
	if rules != "" {
		stamps[rules] = stamp(rules)
		list, err := ReadRules(rules)
		if err != nil {
			return err
		}
		known, own = inspect.Merge(list), len(list)
	}
	g.feeds = feeds{rules: rules, lists: slices.Clone(lists), stamps: stamps, problems: map[string]string{}, entries: map[string]int{}, own: own}
	g.known.Store(inspect.Compile(known))
	g.readLists()
	return nil
}

func stamp(path string) time.Time {
	if st, err := os.Stat(path); err == nil {
		return st.ModTime()
	}
	return time.Time{}
}

// readLists builds the set of suspicious addresses again. A file that became
// unreadable, or empty from one moment to the next, keeps what is known.
func (g *Guard) readLists() {
	all, old := netSet{}, g.suspects.Load()
	for _, path := range g.feeds.lists {
		g.feeds.stamps[path] = stamp(path)
		n, err := all.readFile(path)
		if err == nil && n == 0 {
			err = errors.New("no address found in it")
		}
		delete(g.feeds.problems, path)
		if err != nil {
			g.feeds.problems[path] = err.Error()
			slog.Warn("a list of suspicious addresses cannot be used", "file", path, "error", err)
			if old != nil && g.feeds.entries[path] > 0 {
				return
			}
		}
		g.feeds.entries[path] = n
	}
	g.suspects.Store(&all)
}

// Refresh reads the files that have changed. After an error the last good
// content stays in force.
func (g *Guard) Refresh() {
	g.feedMu.Lock()
	defer g.feedMu.Unlock()
	if p := g.feeds.rules; p != "" {
		if now := stamp(p); !now.IsZero() && !now.Equal(g.feeds.stamps[p]) {
			g.feeds.stamps[p] = now
			own, err := ReadRules(p)
			if err != nil {
				g.feeds.problems[p] = err.Error()
				slog.Error("new rules refused, still using the old ones", "error", err)
			} else {
				delete(g.feeds.problems, p)
				known := inspect.Merge(own)
				g.feeds.own = len(own)
				g.known.Store(inspect.Compile(known))
				g.log.Add(journal.Entry{Event: "system", Note: fmt.Sprintf("rules reloaded: %d of the operator", len(own))})
				slog.Info("rules reloaded", "own", len(own), "all", len(known))
			}
		}
	}
	for _, p := range g.feeds.lists {
		if now := stamp(p); !now.IsZero() && !now.Equal(g.feeds.stamps[p]) {
			g.readLists()
			break
		}
	}
}

// Watch calls Refresh until ctx ends.
func (g *Guard) Watch(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			g.Refresh()
			g.WriteExports()
		}
	}
}

// Feeds lists the files in use, and how many rules come with Tameng itself.
func (g *Guard) Feeds() (builtIn int, out []Feed) {
	g.feedMu.Lock()
	defer g.feedMu.Unlock()
	out = []Feed{}
	if p := g.feeds.rules; p != "" {
		out = append(out, Feed{filepath.Base(p), "rules", g.feeds.own, g.feeds.stamps[p], g.feeds.problems[p]})
	}
	for _, p := range g.feeds.lists {
		out = append(out, Feed{filepath.Base(p), "addresses", g.feeds.entries[p], g.feeds.stamps[p], g.feeds.problems[p]})
	}
	for _, s := range g.Logs.Sources() {
		out = append(out, Feed{filepath.Base(s.Name), "log", int(s.Events), s.Last, s.Problem})
	}
	x := &g.exports
	x.mu.Lock()
	defer x.mu.Unlock()
	for _, f := range x.files {
		out = append(out, Feed{filepath.Base(f.File), "block list", x.count, stamp(f.File), x.trouble[f.File]})
	}
	return len(inspect.BuiltIn()), out
}

// Rules returns the rules for known vulnerabilities that are in force.
func (g *Guard) Rules() []inspect.Known { return g.known.Load().List }

// --- networks

const maxListed = 1_000_000

// A netSet holds networks by their size, so that a lookup costs one map access
// for each size that occurs.
type netSet struct {
	sizes []int // bits; IPv6 counts from 1000
	nets  map[netip.Prefix]struct{}
}

func (s *netSet) add(p netip.Prefix) bool {
	a := p.Addr().Unmap()
	if a != p.Addr() {
		p = netip.PrefixFrom(a, max(0, p.Bits()-96))
	}
	// A list that names half the internet or somebody's own network is wrong.
	if a.Is4() && p.Bits() < 8 || a.Is6() && p.Bits() < 19 || !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	if s.nets == nil {
		s.nets = map[netip.Prefix]struct{}{}
	}
	size := p.Bits()
	if a.Is6() {
		size += 1000
	}
	if !slices.Contains(s.sizes, size) {
		s.sizes = append(s.sizes, size)
	}
	s.nets[p.Masked()] = struct{}{}
	return true
}

func (s *netSet) has(a netip.Addr) bool {
	if s == nil || len(s.nets) == 0 {
		return false
	}
	a = a.Unmap()
	for _, size := range s.sizes {
		if (size >= 1000) != a.Is6() {
			continue
		}
		if p, err := a.Prefix(size % 1000); err == nil {
			if _, ok := s.nets[p]; ok {
				return true
			}
		}
	}
	return false
}

// readFile accepts what the usual sources offer: one address or network in each
// line, alone or in a column, with comments after "#" or ";".
func (s *netSet) readFile(path string) (n int, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	in := bufio.NewScanner(io.LimitReader(f, 256<<20))
	for in.Scan() {
		line, _, _ := strings.Cut(in.Text(), "#")
		line, _, _ = strings.Cut(line, ";")
		for _, w := range strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '"' }) {
			w = strings.TrimPrefix(strings.TrimPrefix(w, "Ip:"), "Range:") // how CrowdSec exports them
			p, err := netip.ParsePrefix(w)
			if err != nil {
				a, err := netip.ParseAddr(w)
				if err != nil {
					continue
				}
				p = netip.PrefixFrom(a.WithZone(""), a.BitLen())
			}
			if s.add(p) {
				n++
			}
			break
		}
		if len(s.nets) > maxListed {
			return n, fmt.Errorf("more than %d entries, the rest is ignored", maxListed)
		}
	}
	return n, in.Err()
}
