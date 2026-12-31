package decide

import (
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
)

// ladder is how long each successive block lasts. There is no permanent block:
// addresses change hands, and an expired mistake heals itself.
var ladder = []time.Duration{5 * time.Minute, 30 * time.Minute, 2 * time.Hour, 24 * time.Hour}

const (
	strikeMemory = 24 * time.Hour
	deniesWindow = 10 * time.Minute
	seenWindow   = 24 * time.Hour // the same for what was only seen in a log
	seenLevel    = 2              // a log is read late, so its first block lasts two hours
	deniesLimit  = 4              // refusals for different reasons inside the window that lead to a block
	repeatLimit  = 10             // the same for refusals of any kind
	dayCauses    = 8              // refusals for different reasons within a day that lead to a block, for the patient
	maxRefusals  = 64             // remembered of one visitor
	maxVisitors  = 50000          // whose refusals are remembered
	maxBlocks    = 50000
	widenAt      = 3 // blocked fingerprints on one address before the address is blocked
)

// BlockEntry is one active block. Key is a pseudonym, never an address.
type BlockEntry struct {
	Key      string    `json:"key"`
	Scope    string    `json:"scope"` // client | session | address | account
	Until    time.Time `json:"until"`
	Since    time.Time `json:"since"`
	Level    int       `json:"level"`
	Reason   string    `json:"reason"`
	Method   string    `json:"method"`
	Incident string    `json:"incident"`
	Ref      string    `json:"ref"` // the code a blocked visitor sees, so that support can find the cause
	Rules    []string  `json:"rules"`
	Refused  int       `json:"refused"`
	Manual   bool      `json:"manual,omitempty"`   // set by a person or another system
	Observed bool      `json:"observed,omitempty"` // found while only observing, so nobody was refused
	Sealed   string    `json:"sealed,omitempty"`   // the address, encrypted, when a firewall may have it
	Origin   string    `json:"origin,omitempty"`   // the other Tameng that decided this, "" for this one
}

// A Lifted block must not come back from another Tameng that has not heard of it.
type Lifted struct {
	Key string    `json:"key"`
	At  time.Time `json:"at"`
	own bool
}

type strikes struct {
	Level int       `json:"level"`
	Last  time.Time `json:"last"`
}

// Enforcer keeps the block list.
type Enforcer struct {
	mu      sync.Mutex
	now     core.Clock
	blocks  map[string]*BlockEntry
	strikes map[string]strikes
	denies  map[string][]refusal
	perAddr map[string]map[string]time.Time // blocked clients
	sources map[string]map[string]time.Time // refused clients
	lifted  map[string]Lifted
	observe bool
}

// NewEnforcer returns an empty list.
func NewEnforcer(now core.Clock) *Enforcer {
	return &Enforcer{now: now, blocks: map[string]*BlockEntry{}, strikes: map[string]strikes{}, denies: map[string][]refusal{}, perAddr: map[string]map[string]time.Time{}, sources: map[string]map[string]time.Time{}, lifted: map[string]Lifted{}}
}

// Check returns the active block for any of the keys.
func (e *Enforcer) Check(keys ...string) *BlockEntry {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	for _, k := range keys {
		if k == "" {
			continue
		}
		if b, ok := e.blocks[k]; ok {
			if now.Before(b.Until) {
				b.Refused++
				c := *b
				return &c
			}
			delete(e.blocks, k)
		}
	}
	return nil
}

// Who identifies the parties of a request, narrowest first. Seen marks somebody
// known from a log only: what they did was never refused, so they get less
// patience and a longer block.
type Who struct {
	Client, Session, Address string
	Seen                     bool
}

// A Cause is what a refusal rests on. An empty name is always a new cause. Brief
// says that it counts for minutes only: an old program that repeats a password
// all day is not an attacker.
type Cause struct {
	Name  string
	Brief bool
}

type refusal struct {
	At    time.Time `json:"t"`
	Cause string    `json:"c,omitempty"`
	Brief bool      `json:"b,omitempty"`
}

// Denied counts a refused request and reports whether the actor has now earned
// a block. The same cause weighs less: a page repeats its tracking field with
// every click, while an attacker tries something else each time.
//
// wide says that the whole address has earned it. Somebody who changes the
// browser with every request is a new client each time, but still sits at one
// address. That takes twice as many refusals, from more than one client.
func (e *Enforcer) Denied(w Who, c Cause) (block, wide bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.count(w.Client, "", c, w.Seen, 1) {
		return true, false
	}
	if w.Address == "" || w.Address == w.Client || w.Seen {
		return false, false
	}
	return false, e.count(w.Address, w.Client, c, false, 2)
}

// causes counts different names, up to enough of them.
type causes struct {
	names     []string
	n, enough int
}

func (c *causes) add(name string) {
	if c.n >= c.enough || name != "" && slices.Contains(c.names, name) {
		return
	}
	if name != "" {
		c.names = append(c.names, name)
	}
	c.n++
}

// count notes a refusal under key. from tells the clients of an address apart.
func (e *Enforcer) count(key, from string, c Cause, seen bool, times int) bool {
	now, window := e.now(), deniesWindow
	if seen {
		window = seenWindow
	}
	keep := e.denies[key][:0]
	soon, day, near := causes{enough: deniesLimit * times}, causes{enough: dayCauses * times}, 0
	for _, r := range append(e.denies[key], refusal{now, c.Name, c.Brief}) {
		age := now.Sub(r.At)
		if age >= 24*time.Hour && age >= window {
			continue
		}
		keep = append(keep, r)
		if age < window {
			soon.add(r.Cause)
			near++
		}
		if !r.Brief {
			day.add(r.Cause)
		}
	}
	if len(keep) > maxRefusals {
		keep = append(keep[:0:0], keep[len(keep)-maxRefusals:]...)
	}
	if _, known := e.denies[key]; !known && len(e.denies) >= maxVisitors {
		for k := range e.denies { // forget any one
			delete(e.denies, k)
			break
		}
	}
	e.denies[key] = keep
	if from != "" {
		m := e.sources[key]
		if m == nil {
			if len(e.sources) >= maxVisitors {
				clear(e.sources)
			}
			m = map[string]time.Time{}
			e.sources[key] = m
		}
		if m[from] = now; len(m) < 2 {
			return false
		}
		if len(m) > 8 {
			for k := range m {
				delete(m, k)
				break
			}
		}
	}
	return soon.n >= soon.enough || near >= repeatLimit*times || day.n >= day.enough
}

// Add blocks the narrowest identity that fits: address+fingerprint, so other
// people behind the same office or mobile-carrier address keep working. The
// whole address is blocked only after several of its fingerprints were. cause
// holds the method, reason, incident, reference and rules.
func (e *Enforcer) Add(w Who, cause BlockEntry) BlockEntry {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	if w.Seen {
		cause.Level = seenLevel
	}
	if w.Client == w.Address { // a log tells nothing but the address, and a whole address can earn a block
		return e.put(w.Address, "address", cause)
	}
	b := e.put(w.Client, "client", cause)
	if w.Session != "" {
		e.put(w.Session, "session", cause)
	}
	if w.Address == "" {
		return b
	}
	m := e.perAddr[w.Address]
	if m == nil {
		m = map[string]time.Time{}
		e.perAddr[w.Address] = m
	}
	m[w.Client] = now
	for k, at := range m {
		if now.Sub(at) > time.Hour {
			delete(m, k)
		}
	}
	if len(m) >= widenAt {
		cause.Reason = "several clients at this address were blocked"
		e.put(w.Address, "address", cause)
	}
	return b
}

func (e *Enforcer) put(key, scope string, cause BlockEntry) BlockEntry {
	now := e.now()
	if b, ok := e.blocks[key]; ok && b.Manual && now.Before(b.Until) {
		return *b // a decision made by hand is not replaced by a shorter one
	}
	st := e.strikes[key]
	if now.Sub(st.Last) > strikeMemory {
		st.Level = 0
	}
	level := min(max(st.Level, cause.Level), len(ladder)-1)
	b := &BlockEntry{Key: key, Scope: scope, Since: now, Until: now.Add(ladder[level]), Level: level + 1, Method: cause.Method, Reason: cause.Reason, Incident: cause.Incident, Ref: cause.Ref, Rules: cause.Rules, Sealed: cause.Sealed, Observed: e.observe}
	if _, known := e.blocks[key]; !known && len(e.blocks) >= maxBlocks {
		for k := range e.blocks { // a flood from countless addresses must not fill the memory
			delete(e.blocks, k)
			break
		}
	}
	e.blocks[key] = b
	e.strikes[key] = strikes{Level: level + 1, Last: b.Until} // clean time starts when the block ends
	delete(e.denies, key)
	delete(e.sources, key)
	return *b
}

// Observing says whether blocks have consequences. Blocks collected while
// observing were never reviewed, so they are dropped when enforcement starts.
func (e *Enforcer) Observing(on bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.observe = on
	if on {
		return
	}
	for k, b := range e.blocks {
		if b.Observed {
			delete(e.blocks, k)
			delete(e.strikes, k)
			delete(e.denies, k)
			delete(e.perAddr, k)
		}
	}
}

// MaxManual is the longest block that can be set by hand.
const MaxManual = 30 * 24 * time.Hour

// Set blocks an address or account because a person or another system said so.
func (e *Enforcer) Set(key, scope, reason, sealed string, d time.Duration) BlockEntry {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	b := &BlockEntry{Key: key, Scope: scope, Since: now, Until: now.Add(min(d, MaxManual)), Level: 1, Reason: reason, Ref: core.NewRef(), Rules: []string{}, Sealed: sealed, Manual: true}
	e.blocks[key] = b
	return *b
}

// Manual reports whether the key is blocked by hand.
func (e *Enforcer) Manual(key string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	b, ok := e.blocks[key]
	return ok && b.Manual && e.now().Before(b.Until)
}

// Release lifts blocks: by key, or every block of an incident. It also forgets
// the strikes, because a mistaken block must not lengthen the next one.
func (e *Enforcer) Release(match func(BlockEntry) bool) []BlockEntry {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []BlockEntry
	for k, b := range e.blocks {
		if match(*b) {
			out = append(out, *b)
			e.forget(k)
			e.lifted[k] = Lifted{Key: k, At: e.now(), own: true}
		}
	}
	e.unlink(out)
	return out
}

func (e *Enforcer) forget(k string) {
	delete(e.blocks, k)
	delete(e.strikes, k)
	delete(e.denies, k)
	delete(e.sources, k)
}

func (e *Enforcer) unlink(out []BlockEntry) {
	for addr, m := range e.perAddr {
		for _, b := range out {
			delete(m, b.Key)
		}
		if len(m) == 0 {
			delete(e.perAddr, addr)
		}
	}
}

// maxShared limits one exchange with another Tameng. It is all that one keeps:
// blocks that were left out here would be missing there without anybody knowing.
const maxShared = maxBlocks

// Export returns what this Tameng decided since the given time, for others.
// Blocks that were only observed, and what others decided, are left out.
func (e *Enforcer) Export(since time.Time) (blocks []BlockEntry, lifted []Lifted) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	for _, b := range e.blocks {
		if b.Origin == "" && !b.Observed && now.Before(b.Until) && !b.Since.Before(since) && len(blocks) < maxShared {
			blocks = append(blocks, *b)
		}
	}
	for k, l := range e.lifted {
		if now.Sub(l.At) > MaxManual {
			delete(e.lifted, k)
		} else if l.own && !l.At.Before(since) && len(lifted) < maxShared {
			lifted = append(lifted, l)
		}
	}
	return blocks, lifted
}

var scopes = map[string]bool{"client": true, "session": true, "address": true, "account": true}

// Import takes over what another Tameng decided. It returns how many blocks were
// new. The later decision about somebody wins, and a block set by hand is not
// replaced by a shorter one.
func (e *Enforcer) Import(from string, blocks []BlockEntry, lifted []Lifted) (added int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	var gone []BlockEntry
	for _, l := range lifted[:min(len(lifted), maxShared)] {
		if old, ok := e.lifted[l.Key]; ok && !l.At.After(old.At) || l.Key == "" || l.At.After(now.Add(time.Minute)) {
			continue
		}
		e.lifted[l.Key] = Lifted{Key: l.Key, At: l.At}
		if b, ok := e.blocks[l.Key]; ok && !b.Since.After(l.At) {
			gone = append(gone, *b)
			e.forget(l.Key)
		}
	}
	e.unlink(gone)
	for _, b := range blocks[:min(len(blocks), maxShared)] {
		if b.Key == "" || !scopes[b.Scope] || !now.Before(b.Until) || b.Until.After(now.Add(MaxManual+time.Hour)) {
			continue
		}
		if l, ok := e.lifted[b.Key]; ok && !b.Since.After(l.At) {
			continue
		}
		old, known := e.blocks[b.Key]
		if known && now.Before(old.Until) && !old.Until.Before(b.Until) || !known && len(e.blocks) >= maxBlocks {
			continue
		}
		b.Origin, b.Observed, b.Refused = from, false, 0
		e.blocks[b.Key] = &b
		e.strikes[b.Key] = strikes{Level: b.Level, Last: b.Until}
		if !known {
			added++
		}
	}
	return added
}

// List returns active blocks, newest first, and drops expired state.
func (e *Enforcer) List() []BlockEntry {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	out := []BlockEntry{}
	for k, b := range e.blocks {
		if now.Before(b.Until) {
			out = append(out, *b)
		} else {
			delete(e.blocks, k)
		}
	}
	for k, s := range e.strikes {
		if now.Sub(s.Last) > strikeMemory {
			delete(e.strikes, k)
		}
	}
	for addr, m := range e.perAddr {
		for k, at := range m {
			if now.Sub(at) > time.Hour {
				delete(m, k)
			}
		}
		if len(m) == 0 {
			delete(e.perAddr, addr)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Since.After(out[j].Since) })
	return out
}

// Memory is what the enforcer knows beyond the blocks themselves. Without it a
// restart would be a fresh start for everybody who was stopped before.
type Memory struct {
	Strikes  map[string]strikes   `json:"strikes,omitempty"`
	Refusals map[string][]refusal `json:"refusals,omitempty"`
}

// Remember returns what is worth keeping over a restart.
func (e *Enforcer) Remember() Memory {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	m := Memory{map[string]strikes{}, map[string][]refusal{}}
	for k, s := range e.strikes {
		if now.Sub(s.Last) <= strikeMemory && len(m.Strikes) < 20000 {
			m.Strikes[k] = s
		}
	}
	for k, list := range e.denies {
		if n := len(list); n > 0 && now.Sub(list[n-1].At) >= 24*time.Hour {
			delete(e.denies, k)
			delete(e.sources, k)
		} else if n > 0 && len(m.Refusals) < 20000 {
			m.Refusals[k] = append([]refusal(nil), list...)
		}
	}
	return m
}

// Recall restores it. Call it before Load.
func (e *Enforcer) Recall(m Memory) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for k, s := range m.Strikes {
		e.strikes[k] = strikes{Level: max(0, min(s.Level, len(ladder))), Last: s.Last}
	}
	for k, list := range m.Refusals {
		e.denies[k] = list[max(0, len(list)-maxRefusals):]
	}
}

// Load restores blocks after a restart.
func (e *Enforcer) Load(list []BlockEntry) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, b := range list {
		if e.now().Before(b.Until) {
			c := b
			e.blocks[b.Key] = &c
			e.strikes[b.Key] = strikes{Level: b.Level, Last: b.Until}
		}
	}
}
