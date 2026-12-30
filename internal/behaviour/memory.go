package behaviour

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"time"
)

// What Tameng has learned about a site is worth more than any rule, and what it
// knows about a visitor who comes back every few hours is the only thing that
// shows a slow attack. Both would be lost with every restart, and an attacker
// who works for days sees several. So the tracker writes them down: a line for
// each visitor and each function, as compressed JSON. The caller encrypts it.
const (
	memoryVersion = 1
	savedActors   = 30_000
	savedAccounts = 50_000
	savedAge      = 14 * 24 * time.Hour
	maxMemory     = 256 << 20 // uncompressed, a limit against a damaged file
)

type savedHead struct {
	Version  int                 `json:"version"`
	Time     time.Time           `json:"time"`
	Doors    map[string][2]int   `json:"doors,omitempty"`
	Children map[string][]string `json:"children,omitempty"`
	Accounts map[string]string   `json:"accounts,omitempty"` // by session
}

type savedActor struct {
	Key     string            `json:"k"`
	Regular bool              `json:"r,omitempty"`
	First   time.Time         `json:"f"`
	Last    time.Time         `json:"l"`
	Refused time.Time         `json:"x,omitzero"`
	Reqs    int               `json:"n"`
	Clean   int               `json:"c,omitempty"`
	Denied  int               `json:"d,omitempty"`
	Risk    float64           `json:"i,omitempty"`
	Sums    [3]float64        `json:"s,omitzero"` // scan, priv, login
	Fails   map[string]failed `json:"p,omitempty"`
	Users   []string          `json:"u,omitempty"`
	Foreign []string          `json:"o,omitempty"`
	Proven  []string          `json:"v,omitempty"`
	Trials  map[string]*trial `json:"t,omitempty"`
	Said    map[string]failed `json:"q,omitempty"` // refusals by the application, by route
}

type failed struct {
	N  float64   `json:"n"`
	At time.Time `json:"t"`
}

type savedParam struct {
	N        int            `json:"n"`
	Actors   []string       `json:"a"`
	Kinds    map[string]int `json:"k"`
	MaxLen   int            `json:"m"`
	High     savedExtreme   `json:"h,omitzero"`
	Low      savedExtreme   `json:"l,omitzero"`
	Negative []string       `json:"g,omitempty"`
	choices
}

type savedExtreme struct {
	Who []string  `json:"w,omitempty"`
	V   []float64 `json:"v,omitempty"`
}

func (e extreme) saved() (s savedExtreme) {
	return savedExtreme{slices.Clone(e.who[:e.n]), slices.Clone(e.v[:e.n])}
}

func (s savedExtreme) restore() (e extreme) {
	e.n = min(len(s.Who), len(s.V), len(e.v))
	copy(e.who[:e.n], s.Who)
	copy(e.v[:e.n], s.V)
	return e
}

type savedObject struct {
	ID      string    `json:"i"`
	Owner   string    `json:"o,omitempty"`
	Account bool      `json:"a,omitempty"`
	Reads   int       `json:"r,omitempty"`
	Shared  bool      `json:"s,omitempty"`
	Since   time.Time `json:"t,omitzero"`
	Before  string    `json:"b,omitempty"`
}

type savedShelf struct {
	Objects   []savedObject        `json:"o"`
	Reread    int                  `json:"r,omitempty"`
	Shared    int                  `json:"s,omitempty"`
	Anonymous int                  `json:"n,omitempty"`
	Contested map[string]time.Time `json:"c,omitempty"`
	Hoarders  []string             `json:"h,omitempty"`
	Back      []string             `json:"b,omitempty"`
}

type savedRoute struct {
	Name    string                 `json:"k"`
	N       int                    `json:"n"`
	Known   int                    `json:"w,omitempty"`
	Nobody  int                    `json:"y,omitempty"`
	Actors  []string               `json:"a"`
	Params  map[string]*savedParam `json:"p,omitempty"`
	Shelves map[string]*savedShelf `json:"s,omitempty"`
	Bodies  map[string]int         `json:"b,omitempty"`
}

type savedLine struct {
	Actor *savedActor `json:"a,omitempty"`
	Route *savedRoute `json:"r,omitempty"`
}

func (s set) list(n int) (out []string) {
	for k := range s {
		if len(out) == n {
			break
		}
		out = append(out, k)
	}
	return out
}

func setOf(list []string) set {
	s := make(set, len(list))
	for _, k := range list {
		s[k] = struct{}{}
	}
	return s
}

// worth reports whether a visitor should be remembered over a restart: whoever
// comes often, and whoever has done something that counts.
func (a *actor) worth(now time.Time) bool {
	if now.Sub(a.last) > savedAge {
		return false
	}
	return a.clean >= 20 || a.risk > .02 || a.scan.s > 0 || a.priv.s > 0 || a.login.s > 0 || len(a.userFails) > 0 || len(a.foreign) > 0 || len(a.trials) > 0 || len(a.declined) > 0 || !a.refused.IsZero()
}

func (a *actor) saved(regular bool) *savedActor {
	s := &savedActor{Key: a.key, Regular: regular, First: a.first, Last: a.last, Refused: a.refused, Reqs: a.reqs, Clean: a.clean, Denied: a.denied, Risk: a.risk,
		Sums: [3]float64{a.scan.s, a.priv.s, a.login.s}, Users: a.users.list(64), Foreign: a.foreign.list(8), Proven: a.proven.list(8)}
	for u, x := range a.userFails {
		if len(s.Fails) == 64 {
			break
		}
		if s.Fails == nil {
			s.Fails = map[string]failed{}
		}
		s.Fails[u] = failed{x.n, x.at}
	}
	for k, x := range a.declined {
		if s.Said == nil {
			s.Said = map[string]failed{}
		}
		s.Said[k] = failed{x.n, x.at}
	}
	for k, x := range a.trials {
		if s.Trials == nil {
			s.Trials = map[string]*trial{}
		}
		s.Trials[k] = &trial{slices.Clone(x.Values), x.Last}
	}
	return s
}

// Save writes down what was learned. It holds the lock for a few visitors or one
// function at a time only, so that no request has to wait for it.
func (t *Tracker) Save(w io.Writer) error {
	z, _ := gzip.NewWriterLevel(w, gzip.BestSpeed)
	enc := json.NewEncoder(z)

	t.mu.Lock()
	head := savedHead{Version: memoryVersion, Time: t.now(), Doors: map[string][2]int{}, Children: map[string][]string{}}
	for k, d := range t.doors {
		head.Doors[k] = [2]int{d.redirects, d.pages}
	}
	for k, m := range t.children {
		head.Children[k] = set(m).list(4 * collapseAt)
	}
	for s, a := range t.accounts {
		if len(head.Accounts) == savedAccounts {
			break
		}
		if _, known := t.actors[a]; known {
			if head.Accounts == nil {
				head.Accounts = map[string]string{}
			}
			head.Accounts[s] = a
		}
	}
	names := make([]string, 0, len(t.routes))
	for k := range t.routes {
		names = append(names, k)
	}
	// Newest first, those who come often before the others.
	keys, regulars := make([]string, 0, min(len(t.actors), savedActors)), 0
	for e := t.regulars.Front(); e != nil && len(keys) < savedActors*4/5; e = e.Next() {
		keys = append(keys, e.Value.(*actor).key)
	}
	regulars = len(keys)
	for e := t.strangers.Front(); e != nil && len(keys) < savedActors; e = e.Next() {
		if a := e.Value.(*actor); a.worth(t.now()) {
			keys = append(keys, a.key)
		}
	}
	t.mu.Unlock()
	if err := enc.Encode(head); err != nil {
		return err
	}

	// Oldest first in the file, so that reading it restores the order.
	for end := len(keys); end > 0; end -= 200 {
		var some []*savedActor
		t.mu.Lock()
		for i := end - 1; i >= max(0, end-200); i-- {
			if e, ok := t.actors[keys[i]]; ok {
				if a := e.Value.(*actor); a.worth(t.now()) {
					some = append(some, a.saved(i < regulars))
				}
			}
		}
		t.mu.Unlock()
		for _, a := range some {
			if err := enc.Encode(savedLine{Actor: a}); err != nil {
				return err
			}
		}
	}
	for _, k := range names {
		t.mu.Lock()
		r := t.routes[k]
		var s *savedRoute
		if r != nil {
			s = r.saved(k)
		}
		t.mu.Unlock()
		if s == nil {
			continue
		}
		if err := enc.Encode(savedLine{Route: s}); err != nil {
			return err
		}
	}
	return z.Close()
}

func (r *routeStat) saved(name string) *savedRoute {
	s := &savedRoute{Name: name, N: r.n, Known: r.known, Nobody: r.nobody, Actors: set(r.actors).list(actorSetCap), Params: map[string]*savedParam{}, Shelves: map[string]*savedShelf{}, Bodies: maps.Clone(r.bodies)}
	for k, p := range r.params {
		s.Params[k] = &savedParam{N: p.n, Actors: set(p.actors).list(actorSetCap), Kinds: maps.Clone(p.kinds), MaxLen: p.maxLen, High: p.high.saved(), Low: p.low.saved(), Negative: p.negative.list(3), choices: p.clone()}
	}
	for k, h := range r.shelves {
		x := &savedShelf{Objects: make([]savedObject, 0, len(h.objects)), Reread: h.reread, Shared: h.shared, Anonymous: h.anonymous, Contested: maps.Clone(h.contested), Hoarders: h.hoarders.list(4096), Back: h.back.list(maxObjects)}
		for id, o := range h.objects {
			x.Objects = append(x.Objects, savedObject{id, o.owner, o.account, o.reads, o.shared, o.since, o.before})
		}
		s.Shelves[k] = x
	}
	return s
}

// Load restores what Save wrote, into a tracker that has not seen anybody yet.
// Whatever cannot be read ends it there: the rest is learned again.
func (t *Tracker) Load(r io.Reader) error {
	z, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(io.LimitReader(z, maxMemory))
	var head savedHead
	if err := dec.Decode(&head); err != nil {
		return err
	}
	if head.Version != memoryVersion {
		return fmt.Errorf("version %d is not known", head.Version)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, d := range head.Doors {
		if len(t.doors) < 1000 {
			t.doors[k] = door{d[0], d[1]}
		}
	}
	if len(head.Accounts) <= savedAccounts && len(head.Accounts) > 0 {
		t.accounts = head.Accounts
	}
	for k, list := range head.Children {
		if len(t.children) <= 20000 {
			t.children[k] = setOf(list[:min(len(list), 4*collapseAt)])
		}
	}
	for {
		var l savedLine
		if err := dec.Decode(&l); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
		switch {
		case l.Actor != nil && t.now().Sub(l.Actor.Last) <= savedAge && len(t.actors) < t.cfg.MaxActors:
			t.restoreActor(l.Actor)
		case l.Route != nil && len(t.routes) < 5000:
			t.restoreRoute(l.Route)
		}
	}
}

func (t *Tracker) restoreActor(s *savedActor) {
	a := t.get(s.Key)
	a.first, a.last, a.refused, a.reqs, a.clean, a.denied = s.First, s.Last, s.Refused, s.Reqs, s.Clean, s.Denied
	a.risk = max(0, min(s.Risk, 1))
	a.scan.s, a.priv.s, a.login.s = max(0, s.Sums[0]), max(0, s.Sums[1]), max(0, s.Sums[2])
	for u, x := range s.Fails {
		a.userFails[u] = tries{n: x.N, at: x.At}
	}
	for k, x := range s.Said {
		if len(a.declined) < 8 {
			if a.declined == nil {
				a.declined = map[string]tries{}
			}
			a.declined[k], t.asks[k] = tries{n: x.N, at: x.At}, true
		}
	}
	a.users, a.foreign, a.proven = setOf(s.Users), setOf(s.Foreign), setOf(s.Proven)
	for k, x := range s.Trials {
		if x == nil || len(a.trials) >= maxTrials {
			continue
		}
		if a.trials == nil {
			a.trials = map[string]*trial{}
		}
		x.Values = x.Values[:min(len(x.Values), 16)]
		a.trials[k] = x
	}
	if s.Regular {
		t.settle(a)
	}
}

func (t *Tracker) restoreRoute(s *savedRoute) {
	r := newRoute()
	r.known, r.nobody, r.n, r.actors = s.Known, s.Nobody, s.N, setOf(s.Actors[:min(len(s.Actors), actorSetCap)])
	if len(s.Bodies) <= 8 {
		r.bodies = s.Bodies
	}
	for k, p := range s.Params {
		if p == nil || len(r.params) >= 200 {
			continue
		}
		x := &paramStat{n: p.N, actors: setOf(p.Actors[:min(len(p.Actors), actorSetCap)]), kinds: p.Kinds, maxLen: p.MaxLen, high: p.High.restore(), low: p.Low.restore(), negative: setOf(p.Negative)}
		if x.kinds == nil {
			x.kinds = map[string]int{}
		}
		if x.choices = p.choices; len(x.Values) > maxChoices || len(x.Odd) > keepOdd || len(x.Vouch) > keepOdd || len(x.New) > newWords {
			x.choices = choices{Open: true}
		}
		r.params[k] = x
	}
	for k, h := range s.Shelves {
		x := r.shelf(k)
		if x == nil || h == nil {
			continue
		}
		x.reread, x.shared, x.anonymous, x.hoarders, x.back = h.Reread, h.Shared, h.Anonymous, setOf(h.Hoarders), setOf(h.Back)
		for n, at := range h.Contested {
			x.contested[n] = at
		}
		for _, o := range h.Objects {
			if len(x.objects) >= maxObjects || t.objects >= maxAllObjects {
				break
			}
			if _, twice := x.objects[o.ID]; twice {
				continue
			}
			x.objects[o.ID] = &object{o.Owner, o.Account, o.Reads, o.Shared, o.Since, o.Before}
			x.perSess[o.Owner]++
			t.objects++
		}
	}
	t.routes[s.Name] = r
}
