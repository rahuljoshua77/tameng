package guard

// What the gateway remembers about the visitors of the maze and about those on
// their way to it: who they are as pseudonyms, what they did, and why they are
// scored the way they are. Everything is bounded, because it is the visitor who
// decides how much happens. Nothing that a visitor submits is kept, and paths
// are redacted before they are stored.

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/maze"
)

const (
	maxDossiers = 2000 // visitors that are remembered; the longest silent ones make room
	maxTrail    = 40   // requests of one visitor that are kept
	maxEvents   = 500
	maxHits     = 200
	maxLeads    = 32  // pages that one visitor was pointed at and has not opened
	maxPosted   = 8   // leads that the adaptive mode puts up for one visitor
	maxVisited  = 512 // pages of one visitor that are remembered as read
	stalledFor  = 30  // requests without getting deeper after which a lead is put up
	interested  = 3   // requests about one theme after which the maze leans toward it
	sparedFor   = 24 * time.Hour
	mazeMemory  = 7 * 24 * time.Hour
)

// MazeStep is one request in the maze.
type MazeStep struct {
	At      time.Time `json:"at"`
	Method  string    `json:"method"`
	Path    string    `json:"path"` // redacted, without the query
	Status  int       `json:"status"`
	Service string    `json:"service"`
	Depth   int       `json:"depth,omitempty"`
	Tried   []string  `json:"tried,omitempty"` // attack methods that the request shows
}

// MazeEvent is something worth knowing that happened around the maze.
type MazeEvent struct {
	At      time.Time `json:"at"`
	Kind    string    `json:"kind"`
	Client  string    `json:"client"`
	Service string    `json:"service,omitempty"`
	Path    string    `json:"path,omitempty"`
	Note    string    `json:"note,omitempty"`
}

// MazeHit is one time that a rule fitted, and what came of it.
type MazeHit struct {
	At      time.Time `json:"at"`
	Ref     string    `json:"ref"`
	Client  string    `json:"client"`
	Rule    string    `json:"rule"`
	Action  string    `json:"action"`
	Outcome string    `json:"outcome"`
	Path    string    `json:"path"`
	Score   float64   `json:"score"`
	Reasons []string  `json:"reasons"`
	Count   int       `json:"count"`
}

// MazeTotals are counted since the gateway began to remember.
type MazeTotals struct {
	Released int64            `json:"released"`
	Given    int64            `json:"tokens_given"`
	Used     int64            `json:"tokens_used"`
	Shared   int64            `json:"tokens_shared"` // used by another visitor than it was given to
	Limited  int64            `json:"rate_limited"`
	Rules    map[string]int64 `json:"rules"`    // by rule, how often it fitted
	Services map[string]int64 `json:"services"` // by service, the pages that were given
}

type mazeLeadGiven struct {
	Path string    `json:"path"`
	At   time.Time `json:"at"`
}

// dossier is what is known about one visitor.
type dossier struct {
	Client      string            `json:"client"`
	Address     string            `json:"address"`
	First       time.Time         `json:"first"`
	Last        time.Time         `json:"last"`
	Caught      time.Time         `json:"caught"`
	SparedUntil time.Time         `json:"spared_until"`
	Rule        string            `json:"rule"`
	Why         string            `json:"why"`
	Profile     string            `json:"profile"`
	Requests    int               `json:"requests"` // answered by the maze
	Depth       int               `json:"depth"`
	Stalled     int               `json:"stalled"`
	Seen        maze.Observed     `json:"seen"`
	Services    map[string]int    `json:"services"`
	Trail       []MazeStep        `json:"trail"`
	Given       map[string]string `json:"given"`     // head of a credential -> service
	Presented   map[string]string `json:"presented"` // the same, of those that were used
	Linked      []string          `json:"linked"`    // visitors that used its credentials, or whose it used
	Leads       []mazeLeadGiven   `json:"leads"`
	Interest    map[string]int    `json:"interest"`
	Posted      map[uint32]string `json:"posted"` // hash of a path -> lead that was put on it
	Visited     map[uint32]bool   `json:"visited"`

	budget float64 // requests that may still be answered right away
	filled time.Time
}

// mazeIntel keeps the dossiers. Its lock is never held together with another.
type mazeIntel struct {
	mu       sync.Mutex
	names    sync.Map // who has a dossier, so that a clean request waits for no lock
	visitors map[string]*dossier
	events   []MazeEvent // the oldest first
	hits     []MazeHit
	totals   MazeTotals
}

// at returns the dossier of a visitor, and makes one. The caller holds the lock.
func (m *mazeIntel) at(client, address string, now time.Time) *dossier {
	if d := m.visitors[client]; d != nil {
		d.Last = now
		return d
	}
	if m.visitors == nil {
		m.visitors = map[string]*dossier{}
	}
	if len(m.visitors) >= maxDossiers {
		// A tenth at once, so that a flood of new names does not sort every time.
		old := slices.SortedFunc(maps.Values(m.visitors), func(a, b *dossier) int { return a.Last.Compare(b.Last) })
		for _, d := range old[:maxDossiers/10] {
			delete(m.visitors, d.Client)
			m.names.Delete(d.Client)
		}
	}
	d := &dossier{Client: client, Address: address, First: now, Last: now}
	m.visitors[client] = d
	m.names.Store(client, true)
	return d
}

func (m *mazeIntel) knows(client string) bool {
	_, ok := m.names.Load(client)
	return ok
}

// sight adds a request to what is known, and weighs it.
func (m *mazeIntel) sight(client, address, program string, s maze.Sighting) (maze.Observed, maze.Assessment) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d := m.at(client, address, s.At)
	d.Seen.Program = program
	d.Seen.Add(s)
	return d.Seen, maze.Assess(d.Seen)
}

// event notes something that happened. The caller holds the lock.
func (m *mazeIntel) event(e MazeEvent) {
	e.Path = core.Evidence(e.Path)
	m.events = append(m.events, e)
	if len(m.events) > maxEvents {
		m.events = slices.Delete(m.events, 0, len(m.events)-maxEvents)
	}
}

func (m *mazeIntel) note(e MazeEvent) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.event(e)
}

// fitted writes down that a rule fitted. A program sends the same again and
// again, and that is one line with a count.
func (m *mazeIntel) fitted(h MazeHit) {
	h.Path, h.Count = core.Evidence(h.Path), 1
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.totals.Rules == nil {
		m.totals.Rules = map[string]int64{}
	}
	m.totals.Rules[h.Rule]++
	for i := len(m.hits) - 1; i >= 0 && i >= len(m.hits)-8; i-- {
		if x := &m.hits[i]; x.Client == h.Client && x.Rule == h.Rule && x.Outcome == h.Outcome && h.At.Sub(x.At) < time.Minute {
			h.Count += x.Count
			m.hits = slices.Delete(m.hits, i, i+1)
			break
		}
	}
	m.hits = append(m.hits, h)
	if len(m.hits) > maxHits {
		m.hits = slices.Delete(m.hits, 0, len(m.hits)-maxHits)
	}
}

// caught notes that a visitor entered the maze.
func (m *mazeIntel) caught(client, address, rule, why, profile string, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d := m.at(client, address, now)
	d.Caught, d.Rule, d.Why, d.Profile = now, rule, why, profile
	m.event(MazeEvent{At: now, Kind: "caught", Client: client, Note: why})
}

// sparedNow tells whether the operator has just let this visitor out.
func (m *mazeIntel) sparedNow(client string, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	d := m.visitors[client]
	return d != nil && now.Before(d.SparedUntil)
}

func (m *mazeIntel) profileOf(client string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if d := m.visitors[client]; d != nil {
		return d.Profile
	}
	return ""
}

// spend takes one request out of the allowance of a visitor. When there is none
// left, it says how long it takes until there is.
func (m *mazeIntel) spend(client, address string, now time.Time, rate int) (wait time.Duration, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d := m.at(client, address, now)
	burst := float64(10 * rate)
	if d.filled.IsZero() {
		d.budget = burst
	} else if since := now.Sub(d.filled).Seconds(); since > 0 {
		d.budget = min(burst, d.budget+since*float64(rate))
	}
	d.filled = now
	if d.budget < 1 {
		m.totals.Limited++
		if n := len(m.events); n == 0 || m.events[n-1].Kind != "rate limited" || m.events[n-1].Client != client {
			m.event(MazeEvent{At: now, Kind: "rate limited", Client: client})
		}
		return time.Duration((1 - d.budget) / float64(rate) * float64(time.Second)), false
	}
	d.budget--
	return 0, true
}

func link(a, b *dossier) {
	if !slices.Contains(a.Linked, b.Client) && len(a.Linked) < 16 {
		a.Linked = append(a.Linked, b.Client)
	}
}

// given notes that a credential of one service was shown to a visitor. It tells
// whether it is the first time.
func (m *mazeIntel) given(client, address, head, service, path string, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	d := m.at(client, address, now)
	if _, known := d.Given[head]; known || len(d.Given) >= 32 {
		return false
	}
	if d.Given == nil {
		d.Given = map[string]string{}
	}
	d.Given[head] = service
	m.totals.Given++
	m.event(MazeEvent{At: now, Kind: "token given", Client: client, Service: service, Path: path})
	return true
}

// used notes that a visitor showed a credential of the maze. owner is who it was
// given to, "" when that is not known.
func (m *mazeIntel) used(client, address, owner, head, service, path string, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d := m.at(client, address, now)
	if _, known := d.Presented[head]; known || len(d.Presented) >= 32 {
		return
	}
	if d.Presented == nil {
		d.Presented = map[string]string{}
	}
	d.Presented[head] = service
	d.Seen.Tokens++
	m.totals.Used++
	m.event(MazeEvent{At: now, Kind: "token used", Client: client, Service: service, Path: path})
	if owner == "" || owner == client {
		return
	}
	m.totals.Shared++
	m.event(MazeEvent{At: now, Kind: "token shared", Client: client, Service: service, Note: "it was given to " + owner})
	if o := m.visitors[owner]; o != nil {
		link(o, d)
		link(d, o)
	}
}

// mazeThemes says what a path is about, which is what its sender is after.
var mazeThemes = []struct {
	svc   string
	words []string
}{
	{maze.Git, []string{"git", "repo", "source", ".svn"}},
	{maze.CI, []string{"jenkins", "pipeline", "build", "deploy"}},
	{maze.Database, []string{"sql", "database", "adminer", "phpmyadmin"}},
	{maze.Vault, []string{"secret", "vault", ".env", "credential", "token"}},
	{maze.Storage, []string{"backup", ".bak", "dump", ".zip", ".tar", "export"}},
	{maze.Monitoring, []string{"grafana", "metrics", "actuator", "prometheus", "monitor"}},
}

// adapt makes the environment lean toward what the visitor is after: somebody who
// keeps asking for backups without finding them, or who stops getting deeper, is
// shown a way there. It only adds: a page that was read before stays as it was.
func (d *dossier) adapt(w mazeWorld, path string, fresh bool) string {
	page := short(path)
	if href := d.Posted[page]; href != "" {
		return href
	}
	if !fresh || len(d.Posted) >= maxPosted {
		return ""
	}
	want := ""
	for _, t := range mazeThemes {
		if !w.off[t.svc] && d.Services[t.svc] == 0 && d.Interest[t.svc] >= interested {
			want = t.svc
			break
		}
	}
	if want == "" && d.Stalled >= stalledFor {
		for _, svc := range w.chain() {
			if !gatedService(svc) && d.Services[svc] == 0 {
				want = svc
				break
			}
		}
	}
	if want == "" {
		return ""
	}
	// What is locked is reached through the build job, which prints the key.
	if gatedService(want) && !w.off[maze.CI] {
		want = maze.CI
	}
	href := servicePath(want, w.company().Systems[0])
	if href == path || slices.Contains(slices.Collect(maps.Values(d.Posted)), href) {
		return ""
	}
	if d.Posted == nil {
		d.Posted = map[uint32]string{}
	}
	d.Posted[page], d.Stalled = href, 0
	return href
}

// answered notes a request that the maze answered. It returns a lead to put on
// the page, "" for none, and how much longer the visitor should wait.
func (m *mazeIntel) answered(client, address string, step MazeStep, path string, leads []string, w mazeWorld, adaptive bool) (post string, tarpit time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d := m.at(client, address, step.At)
	d.Requests++
	// Opening what only an answer of the maze had named is reading and acting.
	if i := slices.IndexFunc(d.Leads, func(l mazeLeadGiven) bool { return l.Path == path }); i >= 0 {
		d.Seen.Lead(step.At.Sub(d.Leads[i].At))
		d.Leads = slices.Delete(d.Leads, i, i+1)
	}
	if m.totals.Services == nil {
		m.totals.Services = map[string]int64{}
	}
	m.totals.Services[step.Service]++
	if d.Services == nil {
		d.Services = map[string]int{}
	}
	d.Services[step.Service]++
	if step.Depth > d.Depth {
		d.Depth, d.Stalled = step.Depth, 0
	} else {
		d.Stalled++
	}
	for _, t := range mazeThemes {
		if slices.ContainsFunc(t.words, func(word string) bool { return strings.Contains(path, word) }) {
			if d.Interest == nil {
				d.Interest = map[string]int{}
			}
			d.Interest[t.svc]++
		}
	}
	key := short(path)
	fresh := !d.Visited[key]
	if fresh && len(d.Visited) < maxVisited {
		if d.Visited == nil {
			d.Visited = map[uint32]bool{}
		}
		d.Visited[key] = true
	}
	if adaptive {
		before := len(d.Posted)
		if post = d.adapt(w, path, fresh && step.Status == 200); len(d.Posted) > before {
			m.event(MazeEvent{At: step.At, Kind: "lead posted", Client: client, Path: post})
		}
		if post != "" {
			leads = append(leads, post)
		}
		// A program that fires without reading is made to wait longer.
		if d.Seen.Gaps.N >= 20 && d.Seen.Gaps.Mean < .1 {
			tarpit = 500 * time.Millisecond
		}
	}
	for _, l := range leads {
		if !slices.ContainsFunc(d.Leads, func(x mazeLeadGiven) bool { return x.Path == l }) {
			d.Leads = append(d.Leads, mazeLeadGiven{l, step.At})
		}
	}
	if len(d.Leads) > maxLeads {
		d.Leads = slices.Delete(d.Leads, 0, len(d.Leads)-maxLeads)
	}
	step.Path = core.Evidence(step.Path)
	d.Trail = append(d.Trail, step)
	if len(d.Trail) > maxTrail {
		d.Trail = slices.Delete(d.Trail, 0, len(d.Trail)-maxTrail)
	}
	return post, tarpit
}

// forget clears the case against a visitor. spare keeps it out for a while.
func (m *mazeIntel) forget(client, note string, spare bool, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d := m.visitors[client]
	if d == nil {
		return
	}
	if !d.Caught.IsZero() {
		m.totals.Released++
		m.event(MazeEvent{At: now, Kind: "released", Client: client, Note: note})
	}
	d.Caught, d.Seen, d.Leads = time.Time{}, maze.Observed{}, nil
	if spare {
		d.SparedUntil = now.Add(sparedFor)
	}
}

// MazeSession is one visitor as the dashboard shows it.
type MazeSession struct {
	Client   string          `json:"client"`
	Inside   bool            `json:"inside"`
	First    time.Time       `json:"first"`
	Last     time.Time       `json:"last"`
	Caught   time.Time       `json:"caught"`
	Rule     string          `json:"rule"`
	Why      string          `json:"why"`
	Profile  string          `json:"profile"`
	Program  string          `json:"program"`
	Requests int             `json:"requests"`
	Depth    int             `json:"depth"`
	Services map[string]int  `json:"services"`
	Threat   maze.Assessment `json:"threat"`
	Given    []string        `json:"given"` // services whose credential it was shown
	Used     []string        `json:"used"`  // and of which it used one
	Linked   []string        `json:"linked"`
	Trail    []MazeStep      `json:"trail,omitempty"`
}

func (d *dossier) session(inside, trail bool) MazeSession {
	s := MazeSession{Client: d.Client, Inside: inside, First: d.First, Last: d.Last, Caught: d.Caught, Rule: d.Rule, Why: d.Why, Profile: d.Profile,
		Program: d.Seen.Program, Requests: d.Requests, Depth: d.Depth, Services: maps.Clone(d.Services), Threat: maze.Assess(d.Seen),
		Given: filled(slices.Sorted(maps.Values(d.Given))), Used: filled(slices.Sorted(maps.Values(d.Presented))), Linked: filled(slices.Clone(d.Linked))}
	s.Services, s.Threat.Factors = counted(s.Services), filled(s.Threat.Factors)
	if trail {
		s.Trail = slices.Clone(d.Trail)
	}
	return s
}

// MazeReport is the state of the maze.
type MazeReport struct {
	Inside   int           `json:"inside"` // visitors that are held right now
	Caught   int64         `json:"caught"` // since the start of this process
	Pages    int64         `json:"pages"`
	Totals   MazeTotals    `json:"totals"`
	Sessions []MazeSession `json:"sessions"` // the latest first
	Events   []MazeEvent   `json:"events"`   // the latest first
	Hits     []MazeHit     `json:"hits"`     // the latest first
}

// heldNow is who is in the maze at this moment.
func (g *Guard) heldNow() map[string]bool {
	ttl := time.Duration(g.set.Load().maze.HoldMinutes) * time.Minute
	g.maze.mu.Lock()
	defer g.maze.mu.Unlock()
	now, out := g.now(), map[string]bool{}
	for k, h := range g.maze.held {
		if now.Sub(h.last) <= ttl {
			out[k] = true
		}
	}
	return out
}

// MazeInside is how many visitors are in the maze.
func (g *Guard) MazeInside() int { return len(g.heldNow()) }

// filled and counted make [] and {} of nothing. The dashboard takes the length of
// each list, and slices.Clone, slices.Sorted and maps.Clone keep or return nil,
// which would be null in the answer.
func filled[T any](list []T) []T {
	if list == nil {
		return []T{}
	}
	return list
}

func counted[N any](m map[string]N) map[string]N {
	if m == nil {
		return map[string]N{}
	}
	return m
}

func newest[T any](list []T, n int) []T {
	out := filled(slices.Clone(list[max(0, len(list)-n):]))
	slices.Reverse(out)
	return out
}

// MazeReport tells what happens in the maze, for the dashboard.
func (g *Guard) MazeReport() MazeReport {
	inside := g.heldNow()
	r := MazeReport{Inside: len(inside), Caught: g.Count.Trapped.Load(), Pages: g.Count.Mazed.Load()}
	m := &g.intel
	m.mu.Lock()
	defer m.mu.Unlock()
	all := slices.SortedFunc(maps.Values(m.visitors), func(a, b *dossier) int {
		return cmp.Or(compareBool(inside[b.Client], inside[a.Client]), b.Last.Compare(a.Last), strings.Compare(a.Client, b.Client))
	})
	r.Sessions = []MazeSession{}
	for _, d := range all[:min(len(all), 100)] {
		r.Sessions = append(r.Sessions, d.session(inside[d.Client], false))
	}
	r.Events, r.Hits = newest(m.events, 100), newest(m.hits, 100)
	r.Totals = m.totals
	r.Totals.Rules, r.Totals.Services = counted(maps.Clone(m.totals.Rules)), counted(maps.Clone(m.totals.Services))
	return r
}

func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

// MazeVisitor returns one visitor with the path it took.
func (g *Guard) MazeVisitor(client string) (MazeSession, bool) {
	inside := g.heldNow()[client]
	g.intel.mu.Lock()
	defer g.intel.mu.Unlock()
	d := g.intel.visitors[client]
	if d == nil {
		return MazeSession{}, false
	}
	return d.session(inside, true), true
}

// ReleaseMaze lets a visitor out on the word of the operator, and keeps it out
// for a day, or it would be caught again at its next request.
func (g *Guard) ReleaseMaze(client string) bool {
	g.maze.mu.Lock()
	held := g.maze.held[client] != nil
	g.maze.drop(client)
	g.maze.mu.Unlock()
	if !held && !g.intel.knows(client) {
		return false
	}
	g.intel.forget(client, "let out by the operator", true, g.now())
	return true
}

// What is known about the maze survives a restart, encrypted like everything that
// Tameng learns: who is held, so that an update does not show the attacker the
// real site, and what it did.

const (
	mazeMemoryFile = "maze-memory.bin"
	mazeMemoryUse  = "maze memory"
)

type mazeHeld struct {
	Client  string    `json:"client"`
	Address string    `json:"address"`
	Why     string    `json:"why"`
	Since   time.Time `json:"since"`
	Last    time.Time `json:"last"`
	N       int       `json:"n"`
}

type mazeSaved struct {
	Visitors []*dossier  `json:"visitors"`
	Events   []MazeEvent `json:"events"`
	Hits     []MazeHit   `json:"hits"`
	Totals   MazeTotals  `json:"totals"`
	Held     []mazeHeld  `json:"held"`
}

func (g *Guard) rememberMaze(path string) error {
	var s mazeSaved
	g.maze.mu.Lock()
	for client, h := range g.maze.held {
		s.Held = append(s.Held, mazeHeld{client, h.address, h.why, h.since, h.last, h.n})
	}
	g.maze.mu.Unlock()

	m := &g.intel
	m.mu.Lock()
	for _, d := range m.visitors {
		if g.now().Sub(d.Last) < mazeMemory {
			s.Visitors = append(s.Visitors, d)
		}
	}
	s.Events, s.Hits, s.Totals = m.events, m.hits, m.totals
	// Encoded under the lock: the dossiers change while requests arrive.
	var raw []byte
	var err error
	if len(s.Visitors)+len(s.Events)+len(s.Hits)+len(s.Held) > 0 {
		raw, err = json.Marshal(s)
	}
	m.mu.Unlock()
	switch {
	case err != nil:
		return err
	case raw == nil:
		// Nothing to keep, and what was kept before is out of date.
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	return core.WriteFile(path, g.priv.Encrypt(mazeMemoryUse, raw))
}

func (g *Guard) recallMaze(path string) error {
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	var s mazeSaved
	if err == nil {
		if raw, err = g.priv.Decrypt(mazeMemoryUse, raw); err == nil {
			err = json.Unmarshal(raw, &s)
		}
	}
	if err != nil {
		_ = os.Rename(path, path+".unreadable")
		return fmt.Errorf("what was known about the maze cannot be read (%s.unreadable): %w", path, err)
	}
	now := g.now()
	m := &g.intel
	m.mu.Lock()
	for _, d := range s.Visitors {
		if d == nil || d.Client == "" || now.Sub(d.Last) >= mazeMemory || len(m.visitors) >= maxDossiers {
			continue
		}
		if m.visitors == nil {
			m.visitors = map[string]*dossier{}
		}
		m.visitors[d.Client] = d
		m.names.Store(d.Client, true)
	}
	m.events, m.hits, m.totals = s.Events, s.Hits, s.Totals
	m.mu.Unlock()

	g.maze.mu.Lock()
	defer g.maze.mu.Unlock()
	for _, h := range s.Held {
		// How long a visitor is held is asked at its next request, as always.
		if h.Client == "" || now.Sub(h.Last) >= 24*time.Hour || len(g.maze.held) >= maxHeld || g.maze.from[h.Address] >= maxHeldAddress || g.maze.held[h.Client] != nil {
			continue
		}
		if g.maze.held == nil {
			g.maze.held, g.maze.from = map[string]*held{}, map[string]int{}
		}
		g.maze.held[h.Client] = &held{address: h.Address, why: h.Why, since: h.Since, last: h.Last, n: h.N}
		g.maze.from[h.Address]++
	}
	return nil
}
