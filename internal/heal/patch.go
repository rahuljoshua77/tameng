// Package heal repairs things without a deploy: it closes a hole at the gateway
// with a virtual patch, proves the patch is harmless before enforcing it, and
// undoes it when it is not. It also keeps a failing upstream from taking the
// gateway down.
package heal

import (
	"cmp"
	"errors"
	"fmt"
	"hash/fnv"
	"regexp"
	"regexp/syntax"
	"strings"
	"sync"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/inspect"
)

// State is a step in a patch's life. Patches only move forward by passing
// checks; one harmed established user sends any patch straight to RolledBack.
type State string

const (
	Shadow     State = "shadow"      // evaluated, never acts
	Canary     State = "canary"      // acts for a quarter of actors
	Enforced   State = "enforced"    // acts for everyone, until it expires
	RolledBack State = "rolled_back" // hit an established user or an operator refused it
	Expired    State = "expired"     // reached the end of its life without hits
)

// Limits of promotion.
const (
	shadowMin   = 100
	shadowAge   = 15 * time.Minute
	canaryMin   = 300
	canaryAge   = time.Hour
	quietAge    = 24 * time.Hour // low-traffic routes may promote on age instead
	quietMin    = 15
	patchLife   = 14 * 24 * time.Hour
	canaryShare = 25
	maxPatches  = 200
)

// Patch restricts one field of one route.
type Patch struct {
	ID       string    `json:"id"`
	Route    string    `json:"route"`
	Field    string    `json:"field"`             // Field.Where()
	Kind     string    `json:"kind"`              // type | regex
	Type     string    `json:"type,omitempty"`    // kind=type: int, uuid or bool
	Pattern  string    `json:"pattern,omitempty"` // kind=regex: values matching it are refused
	Method   string    `json:"method"`
	Origin   string    `json:"origin"` // profile | ai | operator
	Incident string    `json:"incident"`
	Reason   string    `json:"reason"`
	State    State     `json:"state"`
	Created  time.Time `json:"created"`
	Changed  time.Time `json:"changed"`
	Expires  time.Time `json:"expires"`
	Seen     int       `json:"seen"`    // requests evaluated in the current state
	Hits     int       `json:"hits"`    // requests it matched
	Trusted  int       `json:"trusted"` // established users it matched
	Note     string    `json:"note,omitempty"`
	re       *regexp.Regexp
	harmed   map[string]struct{} // networks of visitors it matched who did nothing else
	hurt     map[string]struct{} // the same for established visitors
}

// A wrong patch undoes itself. Networks are counted rather than visitors, and
// newcomers only when they are a noticeable part of all, because an attacker who
// changes the browser with every request must not be able to undo a right one.
const (
	maxHurt    = 2  // networks of established visitors
	maxHarmed  = 5  // networks of others...
	harmedPart = 50 // ...and one in fifty requests with this field
)

// Patches is the set of virtual patches.
type Patches struct {
	mu    sync.Mutex
	now   core.Clock
	items map[string]*Patch
	// routes holds the same patches by route. Every request looks here, and
	// patches that are over stay in items for as long as the state is kept.
	routes map[string][]*Patch
	n      int
	// Benign must not match a proposed regular expression.
	Benign []string
}

// NewPatches returns an empty set. benign is the built-in regression text.
func NewPatches(now core.Clock, benign []string) *Patches {
	return &Patches{now: now, items: map[string]*Patch{}, routes: map[string][]*Patch{}, Benign: benign}
}

var typeRE = map[string]*regexp.Regexp{
	"int":  regexp.MustCompile(`^-?\d{1,19}$`),
	"uuid": regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`),
	"bool": regexp.MustCompile(`(?i)^(?:true|false|0|1)$`),
}

// Vet decides whether a proposed patch is safe to even observe with. A model
// may write the pattern; these checks decide.
func (ps *Patches) Vet(p *Patch, evidence []string) error {
	if p.Route == "" || p.Field == "" || !strings.Contains(p.Field, ":") {
		return errors.New("route and field are required")
	}
	switch p.Kind {
	case "type":
		if typeRE[p.Type] == nil {
			return fmt.Errorf("type %q is not supported", p.Type)
		}
		return nil
	case "regex":
	default:
		return fmt.Errorf("unknown kind of patch %q", p.Kind)
	}
	if len(p.Pattern) < 6 || len(p.Pattern) > 200 {
		return errors.New("a pattern must have 6 to 200 characters")
	}
	tree, err := syntax.Parse(p.Pattern, syntax.Perl)
	if err != nil {
		return fmt.Errorf("invalid pattern: %w", err)
	}
	if min := literalLen(tree); min < 3 {
		return errors.New("the pattern is too general: it needs at least three fixed characters")
	}
	re, err := regexp.Compile("(?i)" + p.Pattern)
	if err != nil {
		return fmt.Errorf("invalid pattern: %w", err)
	}
	hit := false
	for _, e := range evidence {
		hit = hit || re.MatchString(strings.ToLower(e))
	}
	if !hit {
		return errors.New("the pattern does not match the evidence of the incident")
	}
	for _, b := range ps.Benign {
		if m := re.FindString(strings.ToLower(b)); m != "" {
			return fmt.Errorf("the pattern matches ordinary text: %q", m)
		}
	}
	p.re = re
	return nil
}

// literalLen is the number of literal characters every match must contain.
func literalLen(r *syntax.Regexp) int {
	switch r.Op {
	case syntax.OpLiteral:
		return len(r.Rune)
	case syntax.OpConcat:
		n := 0
		for _, s := range r.Sub {
			n += literalLen(s)
		}
		return n
	case syntax.OpCapture, syntax.OpPlus:
		return literalLen(r.Sub[0])
	case syntax.OpRepeat:
		return r.Min * literalLen(r.Sub[0])
	case syntax.OpAlternate:
		n := literalLen(r.Sub[0])
		for _, s := range r.Sub[1:] {
			n = min(n, literalLen(s))
		}
		return n
	}
	return 0
}

// Propose vets a patch and starts it in shadow. A patch for the same route and
// field that is still alive is kept instead of adding a duplicate.
func (ps *Patches) Propose(p Patch, evidence []string) (Patch, error) {
	if err := ps.Vet(&p, evidence); err != nil {
		return p, err
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	alive := 0
	for _, x := range ps.items {
		if x.State != RolledBack && x.State != Expired && ps.now().After(x.Expires) {
			x.State, x.Changed = Expired, ps.now() // nobody asks for its route any more
		}
		if x.State != RolledBack && x.State != Expired {
			alive++
		}
		if x.Route == p.Route && x.Field == p.Field && x.Kind == p.Kind && x.Type == p.Type && x.Pattern == p.Pattern && x.State != Expired {
			return *x, errors.New("the same patch already exists")
		}
	}
	if alive >= maxPatches {
		return p, errors.New("the maximum number of patches is reached")
	}
	ps.n++
	now := ps.now()
	p.ID = fmt.Sprintf("VP-%04d", ps.n)
	p.State, p.Created, p.Changed, p.Expires = Shadow, now, now, now.Add(patchLife)
	p.Seen, p.Hits, p.Trusted = 0, 0, 0
	ps.add(&p)
	return p, nil
}

func (ps *Patches) add(p *Patch) {
	ps.items[p.ID] = p
	ps.routes[p.Route] = append(ps.routes[p.Route], p)
}

func (p *Patch) violates(f *inspect.Field) bool {
	if p.Kind == "type" {
		if f.Kind == "object" || f.Kind == "array" {
			return true
		}
		v := strings.TrimSpace(f.Norm.Text)
		return v != "" && !typeRE[p.Type].MatchString(v)
	}
	return p.re != nil && p.re.MatchString(f.Norm.Lower)
}

func inCanary(id, client string) bool {
	h := fnv.New32a()
	h.Write([]byte(id + client))
	return h.Sum32()%100 < canaryShare
}

// Evaluate runs live patches. suspicious says other detectors already object to
// the request; a hit on such a request is a success, not a mistake.
func (ps *Patches) Evaluate(route, client, network string, trusted, suspicious bool, q *inspect.Request) (out []core.Signal, rolledBack []Patch) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	now := ps.now()
	for _, p := range ps.routes[route] {
		if p.State == RolledBack || p.State == Expired {
			continue
		}
		if now.After(p.Expires) {
			p.State, p.Changed = Expired, now
			continue
		}
		// An object or a list has no text of its own, so the text alone cannot say
		// whether the patch was hit.
		seen, hit, value := false, false, ""
		for i := range q.Fields {
			f := &q.Fields[i]
			if f.Where() == p.Field {
				seen = true
				if p.violates(f) {
					hit, value = true, cmp.Or(f.Norm.Lower, f.Kind)
					break
				}
			}
		}
		if !seen {
			continue
		}
		p.Seen++
		if !hit {
			ps.promote(p, now)
			continue
		}
		p.Hits++
		if !suspicious {
			who := &p.harmed
			if trusted {
				p.Trusted++
				who = &p.hurt
			}
			if *who == nil {
				*who = map[string]struct{}{}
			}
			if len(*who) < 1000 {
				(*who)[network] = struct{}{}
			}
			if len(p.hurt) >= maxHurt || len(p.harmed) >= maxHarmed && p.Hits*harmedPart >= p.Seen {
				p.Note = "hit several visitors who did nothing suspicious; undone automatically"
				if len(p.hurt) >= maxHurt {
					p.Note = "hit established visitors who did nothing suspicious; undone automatically"
				}
				p.State, p.Changed, p.harmed, p.hurt = RolledBack, now, nil, nil
				rolledBack = append(rolledBack, *p)
				continue
			}
		}
		if p.State == Enforced || p.State == Canary && inCanary(p.ID, client) {
			if p.State == Enforced && p.Expires.Sub(now) < patchLife/2 {
				p.Expires = now.Add(patchLife) // still needed
			}
			out = append(out, core.Signal{Rule: "patch." + p.ID, Method: p.Method, Family: core.FamPatch, Confidence: .85, Where: p.Field, Evidence: core.Evidence(value)})
		}
	}
	return out, rolledBack
}

func (ps *Patches) promote(p *Patch, now time.Time) {
	age := now.Sub(p.Changed)
	quiet := age >= quietAge && p.Seen >= quietMin
	switch p.State {
	case Shadow:
		if p.Seen >= shadowMin && age >= shadowAge || quiet {
			p.State, p.Changed, p.Seen = Canary, now, 0
		}
	case Canary:
		if p.Seen >= canaryMin && age >= canaryAge || quiet {
			p.State, p.Changed, p.Seen = Enforced, now, 0
		}
	}
}

// Reject lets an operator (or a false-positive verdict) undo patches.
func (ps *Patches) Reject(match func(Patch) bool, note string) int {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	n := 0
	for _, p := range ps.items {
		if p.State != RolledBack && p.State != Expired && match(*p) {
			p.State, p.Changed, p.Note = RolledBack, ps.now(), note
			n++
		}
	}
	return n
}

// List returns copies, for display and persistence.
func (ps *Patches) List() []Patch {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	out := make([]Patch, 0, len(ps.items))
	for _, p := range ps.items {
		out = append(out, *p)
	}
	return out
}

// Load restores patches; one that no longer passes compilation is dropped.
func (ps *Patches) Load(list []Patch) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	for _, p := range list {
		if p.Kind == "regex" {
			re, err := regexp.Compile("(?i)" + p.Pattern)
			if err != nil {
				continue
			}
			p.re = re
		} else if typeRE[p.Type] == nil {
			continue
		}
		var n int
		if _, err := fmt.Sscanf(p.ID, "VP-%d", &n); err == nil {
			ps.n = max(ps.n, n)
		}
		c := p
		if ps.items[p.ID] == nil {
			ps.add(&c)
		}
	}
}
