package guard

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/heal"
	"github.com/rahuljoshua77/tameng/internal/inspect"
	"github.com/rahuljoshua77/tameng/internal/journal"
	"github.com/rahuljoshua77/tameng/internal/remote"
)

// Rules of an operator and lists of suspicious addresses come from files that
// other programs may replace at any time. What is fetched from elsewhere is
// written into such files first.
type feeds struct {
	rules    string
	mine     []inspect.Known // the rules of the operator
	channels []channel
	lists    []string
	stamps   map[string]time.Time
	problems map[string]string
	entries  map[string]int
	own      int
	labels   map[string]string // what to call a file that holds a copy
	empty    map[string]bool   // files that may have no entry
}

// A channel is a file with the signed rules of somebody else.
type channel struct {
	file string
	key  ed25519.PublicKey
}

// sources turns the addresses in the configuration into files and into what has
// to be fetched to fill them.
func sources(cfg config.Config) (lists []string, channels []channel, fetch []remote.Source, labels map[string]string, empty map[string]bool, err error) {
	labels, empty = map[string]string{}, map[string]bool{}
	file := func(kind, address string) string {
		sum := sha256.Sum256([]byte(address))
		f := filepath.Join(cfg.DataDir, "remote", kind+"-"+hex.EncodeToString(sum[:8]))
		labels[f] = address
		if u, err := url.Parse(address); err == nil {
			labels[f] = u.Host + u.Path // a query may hold a key
		}
		return f
	}
	for _, l := range cfg.SuspectLists {
		if !config.Remote(l) {
			lists = append(lists, l)
			continue
		}
		f := file("list", l)
		lists = append(lists, f)
		fetch = append(fetch, remote.Source{Name: labels[f], URL: l, File: f, Every: 6 * time.Hour, Check: func(b []byte) ([]byte, error) {
			var s netSet
			if n, err := s.read(bytes.NewReader(b)); err != nil || n == 0 {
				return nil, cmp.Or(err, errors.New("no address found in it"))
			}
			return b, nil
		}})
	}
	if cfg.CrowdSec.URL != "" {
		f := file("crowdsec", cfg.CrowdSec.URL)
		labels[f], empty[f] = "CrowdSec", true
		lists = append(lists, f)
		fetch = append(fetch, remote.Source{Name: "CrowdSec", URL: strings.TrimSuffix(cfg.CrowdSec.URL, "/") + "/v1/decisions/stream?startup=true", File: f, Every: 5 * time.Minute,
			Header: http.Header{"X-Api-Key": {cfg.CrowdSec.Key}}, Check: crowdSec})
	}
	for _, x := range cfg.RuleChannels {
		key, err := inspect.ChannelKey(x.Key)
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		f := file("rules", x.URL)
		channels = append(channels, channel{f, key})
		fetch = append(fetch, remote.Source{Name: labels[f], URL: x.URL, File: f, Every: time.Hour, Check: func(b []byte) ([]byte, error) {
			next, err := inspect.OpenChannel(key, b)
			if err != nil {
				return nil, err
			}
			if err := harmless(next.Rules); err != nil {
				return nil, err
			}
			// Somebody in between could send an old issue, without the rule for a hole
			// that is known by now.
			if old, err := os.ReadFile(f); err == nil {
				if last, err := inspect.OpenChannel(key, old); err == nil && next.Version < last.Version {
					return nil, fmt.Errorf("version %d is older than the one in use, %d", next.Version, last.Version)
				}
			}
			return b, nil
		}})
	}
	return lists, channels, fetch, labels, empty, nil
}

// crowdSec writes down the addresses in an answer of the local API.
func crowdSec(b []byte) ([]byte, error) {
	var x struct {
		New *[]struct{ Scope, Value, Duration string }
	}
	if err := json.Unmarshal(b, &x); err != nil {
		return nil, fmt.Errorf("this is no answer of CrowdSec: %w", err)
	}
	out := bytes.NewBufferString("# addresses that CrowdSec has decided about\n")
	if x.New != nil {
		for _, d := range *x.New {
			if s := strings.ToLower(d.Scope); (s == "ip" || s == "range") && !strings.HasPrefix(d.Duration, "-") {
				out.WriteString(d.Value + "\n")
			}
		}
	}
	return out.Bytes(), nil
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
	if err := harmless(own); err != nil {
		return own, fmt.Errorf("%s: %w", path, err)
	}
	return own, nil
}

// harmless refuses rules that would fit what customers write.
func harmless(rules []inspect.Known) error {
	var errs []error
	for _, k := range rules {
		for _, text := range heal.Benign() {
			if k.FitsText(text) {
				errs = append(errs, fmt.Errorf("%s: matches ordinary text such as %q", k.ID, text))
				break
			}
		}
	}
	return errors.Join(errs...)
}

// compile puts together all rules: those of the operator before those of others,
// and both before the built-in ones.
func (g *Guard) compile() {
	all := slices.Clone(g.feeds.mine)
	have := map[string]bool{}
	for _, k := range all {
		have[k.ID] = true
	}
	for _, c := range g.feeds.channels {
		g.feeds.stamps[c.file] = stamp(c.file)
		delete(g.feeds.problems, c.file)
		g.feeds.entries[c.file] = 0
		raw, err := os.ReadFile(c.file)
		if errors.Is(err, os.ErrNotExist) {
			continue // not fetched yet
		}
		var got inspect.Channel
		if err == nil {
			got, err = inspect.OpenChannel(c.key, raw)
		}
		if err != nil {
			g.feeds.problems[c.file] = err.Error()
			slog.Error("the rules of a channel cannot be used", "channel", g.feeds.labels[c.file], "error", err)
			continue
		}
		g.feeds.entries[c.file] = len(got.Rules)
		for _, k := range got.Rules {
			if !have[k.ID] {
				have[k.ID] = true
				all = append(all, k)
			}
		}
	}
	g.known.Store(inspect.Compile(inspect.Merge(all)))
}

// follow starts to use the files that the configuration names. A wrong rule file
// refuses the whole configuration. A list of addresses that cannot be read does
// not: it is only a hint, and its source may be down.
func (g *Guard) follow(cfg config.Config) error {
	rules := cfg.RulesFile
	lists, channels, fetch, labels, empty, err := sources(cfg)
	if err != nil {
		return err
	}
	g.feedMu.Lock()
	defer g.feedMu.Unlock()
	if g.fetcher == nil {
		g.fetcher = remote.New(fetch)
	}
	if g.feeds.stamps != nil && g.feeds.rules == rules && slices.Equal(g.feeds.lists, lists) {
		return nil
	}
	var mine []inspect.Known
	stamps := map[string]time.Time{}
	if rules != "" {
		stamps[rules] = stamp(rules)
		list, err := ReadRules(rules)
		if err != nil {
			return err
		}
		mine = list
	}
	g.feeds = feeds{rules: rules, mine: mine, channels: channels, lists: slices.Clone(lists), stamps: stamps, problems: map[string]string{}, entries: map[string]int{}, own: len(mine), labels: labels, empty: empty}
	g.compile()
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
		if err == nil && n == 0 && !g.feeds.empty[path] {
			err = errors.New("no address found in it")
		}
		delete(g.feeds.problems, path)
		if err != nil {
			g.feeds.problems[path] = err.Error()
			if g.feeds.labels[path] != "" && errors.Is(err, os.ErrNotExist) {
				g.feeds.problems[path] = "not fetched yet"
				g.feeds.entries[path] = 0
				continue
			}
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
				g.feeds.mine, g.feeds.own = own, len(own)
				g.compile()
				g.log.Add(journal.Entry{Event: "system", Note: fmt.Sprintf("rules reloaded: %d of the operator", len(own))})
				slog.Info("rules reloaded", "own", len(own), "all", len(g.known.Load().List))
			}
		}
	}
	for _, c := range g.feeds.channels {
		if now := stamp(c.file); !now.IsZero() && !now.Equal(g.feeds.stamps[c.file]) {
			g.compile()
			g.log.Add(journal.Entry{Event: "system", Note: fmt.Sprintf("rules of %s loaded: %d", g.feeds.labels[c.file], g.feeds.entries[c.file])})
			break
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

// Fetch keeps the copies of what others publish up to date, and hands the blocked
// addresses to the services in front, until ctx ends.
func (g *Guard) Fetch(ctx context.Context) {
	var both sync.WaitGroup
	both.Add(2)
	go func() { defer both.Done(); g.fetcher.Run(ctx) }()
	go func() {
		defer both.Done()
		g.exports.edge.Run(ctx, func() []netip.Prefix {
			list := g.Banned()
			out := make([]netip.Prefix, len(list))
			for i, b := range list {
				out[i] = b.Network
			}
			return out
		})
	}()
	both.Wait()
}

// Feeds lists the files in use, and how many rules come with Tameng itself.
func (g *Guard) Feeds() (builtIn int, out []Feed) {
	g.feedMu.Lock()
	defer g.feedMu.Unlock()
	out = []Feed{}
	if p := g.feeds.rules; p != "" {
		out = append(out, Feed{filepath.Base(p), "rules", g.feeds.own, g.feeds.stamps[p], g.feeds.problems[p]})
	}
	name := func(p string) string { return cmp.Or(g.feeds.labels[p], filepath.Base(p)) }
	for _, c := range g.feeds.channels {
		out = append(out, Feed{name(c.file), "rules", g.feeds.entries[c.file], g.feeds.stamps[c.file], cmp.Or(g.fetcher.Trouble(c.file), g.feeds.problems[c.file])})
	}
	for _, p := range g.feeds.lists {
		out = append(out, Feed{name(p), "addresses", g.feeds.entries[p], g.feeds.stamps[p], cmp.Or(g.fetcher.Trouble(p), g.feeds.problems[p])})
	}
	for _, s := range g.Logs.Sources() {
		out = append(out, Feed{filepath.Base(s.Name), "log", int(s.Events), s.Last, s.Problem})
	}
	x := &g.exports
	x.mu.Lock()
	defer x.mu.Unlock()
	for _, s := range x.edge.States() {
		out = append(out, Feed{s.Name, "block list", s.Entries, s.Changed, s.Problem})
	}
	if x.kernel != nil {
		n, when, trouble := x.kernel.State()
		out = append(out, Feed{"firewall of this machine", "block list", n, when, trouble})
	}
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
	return s.read(f)
}

func (s *netSet) read(r io.Reader) (n int, err error) {
	in := bufio.NewScanner(io.LimitReader(r, 256<<20))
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
