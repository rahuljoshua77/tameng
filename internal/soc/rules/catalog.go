package rules

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/detect"
	"github.com/rahuljoshua77/tameng/internal/soc/enrich"
	"github.com/rahuljoshua77/tameng/internal/soc/event"
	"github.com/rahuljoshua77/tameng/internal/soc/parse"
	"github.com/rahuljoshua77/tameng/internal/soc/sigma"
	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

// Catalog manages the rules in the database and keeps the running set in step
// with them. A change that would leave a set that does not work is refused, so
// that a mistake in one rule never stops the others.
type Catalog struct {
	st      *store.Store
	enrich  *enrich.Enricher
	publish Publisher

	mu       sync.Mutex
	set      *detect.Set
	versions map[string]int
	decoders *parse.Set
	off      []string // own rules that had to be switched off at the start

	quiet    map[string]bool         // whether a built-in rule only serves others
	compiled map[string][]sigma.Rule // by their text: a change of one rule leaves the others as they are
}

// Publisher is what works with the rules.
type Publisher interface {
	Rules(*detect.Set)
	Decoders(*parse.Set)
	Except([]detect.Exception)
}

// NewCatalog opens the catalog.
func NewCatalog(st *store.Store, x *enrich.Enricher) *Catalog {
	return &Catalog{st: st, enrich: x, decoders: parse.NewSet(nil)}
}

// Load brings the rules of this version into the database and builds the set.
func (c *Catalog) Load(ctx context.Context, release string) error {
	rs, err := Builtin()
	if err != nil {
		return err
	}
	src := map[string]string{}
	for _, r := range rs {
		src[r.ID] = r.Source()
	}
	if err := c.st.SyncBuiltin(ctx, src, release); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.quiet = map[string]bool{}
	for _, r := range rs {
		c.quiet[r.ID] = r.Quiet
	}
	if err := c.reloadDecoders(ctx); err != nil {
		return err
	}
	return c.reload(ctx, true)
}

// Publish names who works with the rules, and hands them over.
func (c *Catalog) Publish(ctx context.Context, p Publisher) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.publish = p
	p.Rules(c.set)
	p.Decoders(c.decoders)
	return c.exceptions(ctx)
}

// Set returns the rules in use.
func (c *Catalog) Set() *detect.Set {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.set
}

// SwitchedOff names the own rules and decoders that do not work with this
// version. They were switched off at the start, so that the others could run.
func (c *Catalog) SwitchedOff() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.off)
}

func (c *Catalog) switchOff(ctx context.Context, id string, why error) error {
	c.off = append(c.off, id)
	return errors.Join(c.st.EnableRule(ctx, id, false), c.st.Audit(ctx, store.Entry{Actor: "tameng", Action: "rule.disabled", Object: id, Detail: why.Error()}))
}

// Version tells which version of a rule is in use.
func (c *Catalog) Version(id string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.versions[id]
}

// change names the rules that a draft treats differently from the database.
type change struct{ on, off, gone string }

// draft builds a set from the enabled rules in the database after a change, and
// with other texts. A rule that is switched off but used by one that is not
// stays in the set without raising alerts: whoever switches off a noisy rule
// does not want to lose the attacks that it is only one step of.
func (c *Catalog) draft(ctx context.Context, add []*sigma.Rule, ch change, lenient bool) (*detect.Set, map[string]int, error) {
	list, err := c.st.Rules(ctx)
	if err != nil {
		return nil, nil, err
	}
	quiet, compiled := c.quiet, map[string][]sigma.Rule{}
	// Each draft marks its rules in its own way, so it gets copies. What was
	// compiled is only read and can be shared.
	read := func(src string) (out []*sigma.Rule, err error) {
		have, ok := c.compiled[src]
		if !ok {
			l, err := sigma.Parse([]byte(src))
			if err != nil {
				return nil, err
			}
			for _, r := range l {
				have = append(have, *r)
			}
		}
		compiled[src] = have
		for _, r := range have {
			out = append(out, &r)
		}
		return out, nil
	}
	rs := slices.Clone(add)
	custom := map[string]bool{}
	for _, r := range add {
		custom[r.ID] = true
	}
	versions := map[string]int{}
	muted := map[string]*sigma.Rule{} // by identifier and by name
	for _, r := range list {
		if r.ID == ch.gone || slices.ContainsFunc(add, func(a *sigma.Rule) bool { return a.ID == r.ID }) {
			continue
		}
		if !r.Enabled && r.ID != ch.on || r.ID == ch.off {
			one, err := read(r.Source)
			if err != nil {
				continue // it is off already
			}
			for _, x := range one {
				x.Muted, x.Quiet = true, x.Quiet || r.Origin == "builtin" && quiet[r.ID]
				custom[x.ID] = r.Origin != "builtin"
				if muted[x.ID] = x; x.Name != "" {
					muted[x.Name] = x
				}
			}
			versions[r.ID] = r.Version
			continue
		}
		one, err := read(r.Source)
		if err != nil && lenient && r.Origin != "builtin" {
			// This version is stricter than the one that accepted the rule.
			if err := c.switchOff(ctx, r.ID, err); err != nil {
				return nil, nil, err
			}
			continue
		}
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", r.ID, err)
		}
		for _, x := range one {
			if x.Quiet = x.Quiet || r.Origin == "builtin" && quiet[r.ID]; r.Origin != "builtin" {
				custom[r.ID] = true
			}
		}
		rs = append(rs, one...)
		versions[r.ID] = r.Version
	}
	c.compiled = compiled // without the texts that are gone
	have := map[string]bool{}
	for _, r := range rs {
		have[r.ID], have[r.Name] = true, true
	}
	for i := 0; i < len(rs); i++ { // grows while it runs
		var refs []string
		if rs[i].Corr != nil {
			refs = rs[i].Corr.Rules
		} else if rs[i].Base != nil {
			refs = rs[i].Base.Rules
		}
		for _, ref := range refs {
			if x := muted[ref]; x != nil && !have[ref] {
				have[x.ID], have[x.Name] = true, true
				rs = append(rs, x)
			}
		}
	}
	// The rules are stored one by one, so what belongs together has to be found
	// again: a correlation turns those it builds on into building blocks. It
	// never does so with a built-in rule, which somebody may rely on.
	for _, r := range rs {
		if r.Corr == nil || r.Corr.Generate || !custom[r.ID] {
			continue
		}
		for _, x := range rs {
			if custom[x.ID] && (slices.Contains(r.Corr.Rules, x.ID) || x.Name != "" && slices.Contains(r.Corr.Rules, x.Name)) {
				x.Quiet = true
			}
		}
	}
	// A building block has no alerts to be spared, so it is either used or off.
	rs = slices.DeleteFunc(rs, func(r *sigma.Rule) bool { return r.Muted && r.Quiet })
	set, err := detect.NewSet(rs)
	// After an update a custom rule may refer to a built-in one that is gone.
	// The others have to work all the same.
	for lenient && err != nil && len(rs) > 0 {
		at := slices.IndexFunc(rs, func(r *sigma.Rule) bool { return strings.HasPrefix(err.Error(), r.ID+": ") })
		if at < 0 {
			break
		}
		if !rs[at].Muted {
			if e := c.switchOff(ctx, rs[at].ID, err); e != nil {
				return nil, nil, e
			}
		}
		rs = slices.Delete(rs, at, at+1)
		set, err = detect.NewSet(rs)
	}
	return set, versions, err
}

func (c *Catalog) reload(ctx context.Context, lenient bool) error {
	set, versions, err := c.draft(ctx, nil, change{}, lenient)
	if err != nil {
		return err
	}
	set.Inherit(c.set)
	c.set, c.versions = set, versions
	if c.publish != nil {
		c.publish.Rules(set)
	}
	return nil
}

// Report is the result of checking rules before they are saved.
type Report struct {
	IDs    []string `json:"ids"`
	Tests  []Result `json:"tests"`
	Failed int      `json:"failed"`
	Advice []string `json:"advice"`

	rules []*sigma.Rule
	set   *detect.Set
}

// Invalid is an error in what somebody has written.
type Invalid struct{ Message string }

func (e *Invalid) Error() string { return e.Message }

// Check reads rules and runs their tests together with the enabled ones.
func (c *Catalog) Check(ctx context.Context, src string) (Report, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.check(ctx, src)
}

func (c *Catalog) check(ctx context.Context, src string) (Report, error) {
	out := Report{IDs: []string{}, Tests: []Result{}, Advice: []string{}}
	rs, err := sigma.Parse([]byte(src))
	if err != nil {
		return out, &Invalid{err.Error()}
	}
	if len(rs) == 0 {
		return out, &Invalid{"there is no rule in this text"}
	}
	set, _, err := c.draft(ctx, rs, change{}, false)
	if err != nil {
		return out, &Invalid{err.Error()}
	}
	out.rules, out.set = rs, set
	for _, r := range rs {
		out.IDs = append(out.IDs, r.ID)
		for _, t := range Check(set, r, c.decoders, c.enrich) {
			if out.Tests = append(out.Tests, t); !t.OK() {
				out.Failed++
			}
		}
		if len(r.Unknown) > 0 {
			out.Advice = append(out.Advice, r.ID+": nobody reads "+strings.Join(r.Unknown, ", ")+"; check the spelling")
		}
		if r.Quiet {
			continue
		}
		yes, no := 0, 0
		for _, t := range r.Tests {
			if t.Fires {
				yes++
			} else {
				no++
			}
		}
		if yes == 0 || no == 0 {
			out.Advice = append(out.Advice, r.ID+": add at least one test that must fire and one that must not")
		}
		if tech, _ := r.Techniques(); len(tech) == 0 {
			out.Advice = append(out.Advice, r.ID+": add the ATT&CK technique as a tag, for example attack.t1110")
		}
		if len(r.Response) == 0 {
			out.Advice = append(out.Advice, r.ID+": say under response what to do when it fires")
		}
	}
	return out, nil
}

// Save checks and stores rules. A rule whose own tests fail is not accepted. A
// version says which one the author has changed; 0 overwrites any. The entries
// for the audit log get the identifiers of the rules as their object.
func (c *Catalog) Save(ctx context.Context, src, author, note string, version int, log ...store.Entry) (Report, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rep, err := c.check(ctx, src)
	if err != nil {
		return rep, err
	}
	if rep.Failed > 0 {
		return rep, &Invalid{fmt.Sprintf("%d of the tests in the rule failed", rep.Failed)}
	}
	for _, r := range rep.rules {
		if have, err := c.st.Rule(ctx, r.ID); err == nil && have.Origin != "custom" {
			return rep, &store.Conflict{Message: "the identifier " + r.ID + " belongs to a built-in rule; switch that one off and give yours another identifier"}
		} else if err != nil && !errors.Is(err, store.ErrNotFound) {
			return rep, err
		} else if err == nil && version != 0 && len(rep.rules) == 1 && have.Version != version {
			return rep, &store.Conflict{Message: fmt.Sprintf("%s has saved version %d of this rule in the meantime; look at it before you save yours", have.UpdatedBy, have.Version)}
		}
	}
	sources := map[string]string{}
	for _, r := range rep.rules {
		sources[r.ID] = r.Source()
	}
	if err := c.st.SaveRules(ctx, sources, author, note, about(strings.Join(rep.IDs, ", "), log)...); err != nil {
		return rep, err
	}
	return rep, c.reload(ctx, false)
}

// about names the object of entries whose author does not know it yet.
func about(object string, log []store.Entry) []store.Entry {
	log = slices.Clone(log)
	for i := range log {
		log[i].Object = object
	}
	return log
}

// Enable switches a rule on or off, unless others would stop working. What a
// rule finds that is off still counts for the rules that use it.
func (c *Catalog) Enable(ctx context.Context, id string, on bool, log ...store.Entry) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch := change{off: id}
	if on {
		ch = change{on: id}
	}
	if _, _, err := c.draft(ctx, nil, ch, false); err != nil {
		return &store.Conflict{Message: "not possible, because rules depend on each other: " + err.Error()}
	}
	if err := c.st.EnableRule(ctx, id, on, log...); err != nil {
		return err
	}
	return c.reload(ctx, false)
}

// Drop removes a custom rule.
func (c *Catalog) Drop(ctx context.Context, id string, log ...store.Entry) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, _, err := c.draft(ctx, nil, change{gone: id}, false); err != nil {
		return &store.Conflict{Message: "not possible, because rules depend on each other: " + err.Error()}
	}
	if err := c.st.DropRule(ctx, id, log...); err != nil {
		return err
	}
	return c.reload(ctx, false)
}

// Tests runs the tests of one stored rule.
func (c *Catalog) Tests(ctx context.Context, id string) ([]Result, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	set, _, err := c.draft(ctx, nil, change{on: id}, false)
	if err != nil {
		return nil, err
	}
	r := set.Rule(id)
	if r == nil {
		return nil, store.ErrNotFound
	}
	return Check(set, r, c.decoders, c.enrich), nil
}

// Replay is what rules would have found in stored events.
type Replay struct {
	Events    int              `json:"events"`
	Seconds   float64          `json:"seconds"`
	Complete  bool             `json:"complete"` // false when it was stopped by a limit
	Until     time.Time        `json:"until,omitzero"`
	Alerts    int              `json:"alerts"`
	PerRule   map[string]int   `json:"per_rule"`
	Examples  []detect.Finding `json:"examples"`
	Different int              `json:"different_entities"`
}

const (
	replayEvents = 2_000_000
	replayTime   = 50 * time.Second
)

// Replay runs rules over what has really happened, without raising an alert.
// With src it tries an unsaved text, otherwise the stored rule id.
func (c *Catalog) Replay(ctx context.Context, src, id string, from, to time.Time) (Replay, error) {
	out := Replay{PerRule: map[string]int{}, Examples: []detect.Finding{}, Complete: true}
	c.mu.Lock()
	var set *detect.Set
	want := map[string]bool{}
	var err error
	if src != "" {
		var rep Report
		if rep, err = c.check(ctx, src); err == nil {
			set = rep.set
			for _, r := range rep.IDs {
				want[r] = true
			}
		}
	} else if set, _, err = c.draft(ctx, nil, change{on: id}, false); err == nil {
		if want[id] = true; set.Rule(id) == nil {
			err = store.ErrNotFound
		}
	}
	c.mu.Unlock()
	if err != nil {
		return out, err
	}
	began := time.Now()
	en := detect.NewEngine(set)
	seen := map[string]bool{}
	see := func(fs []detect.Finding) {
		for _, f := range fs {
			if !want[f.Rule.ID] {
				continue
			}
			if f.New {
				out.Alerts++
				out.PerRule[f.Rule.ID]++
				seen[fmt.Sprint(f.Rule.ID, f.Entities)] = true
				if len(out.Examples) < 50 {
					out.Examples = append(out.Examples, f)
				}
				continue
			}
			for i := range out.Examples {
				if out.Examples[i].ID == f.ID {
					out.Examples[i] = f
				}
			}
		}
	}
	err = c.st.EachEvent(ctx, store.EventFilter{From: from, To: to}, func(e *event.Event) bool {
		if out.Events >= replayEvents || out.Events%1000 == 0 && time.Since(began) > replayTime {
			out.Complete, out.Until = false, e.Time
			return false
		}
		out.Events++
		see(en.Advance(e, set.Match(sigma.Look(e))))
		return true
	})
	if err != nil {
		return out, err
	}
	see(en.Flush())
	out.Seconds, out.Different = float64(time.Since(began).Milliseconds())/1000, len(seen)
	return out, nil
}

// --- decoders and exceptions

func (c *Catalog) reloadDecoders(ctx context.Context) error {
	list, err := c.st.Decoders(ctx)
	if err != nil {
		return err
	}
	var custom []*parse.Custom
	for _, d := range list {
		if !d.Enabled {
			continue
		}
		x, err := parse.LoadCustom([]byte(d.Source))
		if err != nil { // this version is stricter than the one that accepted it
			d.Enabled, c.off = false, append(c.off, "decoder "+d.Name)
			if e := errors.Join(c.st.SaveDecoder(ctx, d), c.st.Audit(ctx, store.Entry{Actor: "tameng", Action: "decoder.disabled", Object: d.Name, Detail: err.Error()})); e != nil {
				return e
			}
			continue
		}
		custom = append(custom, x)
	}
	c.decoders = parse.NewSet(custom)
	if c.publish != nil {
		c.publish.Decoders(c.decoders)
	}
	return nil
}

// Decoders returns the decoders in use.
func (c *Catalog) Decoders() *parse.Set {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.decoders
}

// SaveDecoder stores a decoder after checking it. The entries for the audit log
// get its name as their object.
func (c *Catalog) SaveDecoder(ctx context.Context, src, by string, enabled bool, log ...store.Entry) (string, error) {
	x, err := parse.LoadCustom([]byte(src))
	if err != nil {
		return "", &Invalid{err.Error()}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.st.SaveDecoder(ctx, store.DecoderRow{Name: x.Name, Source: src, Enabled: enabled, UpdatedBy: by}, about(x.Name, log)...); err != nil {
		return "", err
	}
	return x.Name, c.reloadDecoders(ctx)
}

// DropDecoder removes a decoder.
func (c *Catalog) DropDecoder(ctx context.Context, name string, log ...store.Entry) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.st.DropDecoder(ctx, name, log...); err != nil {
		return err
	}
	return c.reloadDecoders(ctx)
}

// Decode shows what becomes of a line, with src also by an unsaved decoder.
func (c *Catalog) Decode(src, format, data string) (*event.Event, error) {
	set := c.Decoders()
	if src != "" {
		x, err := parse.LoadCustom([]byte(src))
		if err != nil {
			return nil, &Invalid{err.Error()}
		}
		set, format = parse.NewSet([]*parse.Custom{x}), x.Name
	}
	now := time.Now()
	e, err := set.Decode(parse.Input{Format: format, Data: data, Received: now})
	if err != nil {
		return nil, &Invalid{err.Error()}
	}
	if err := e.Finish(now); err != nil {
		return nil, &Invalid{err.Error()}
	}
	c.enrich.Do(e)
	return e, nil
}

// Exceptions hands the exceptions to whoever works with the rules.
func (c *Catalog) Exceptions(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.exceptions(ctx)
}

func (c *Catalog) exceptions(ctx context.Context) error {
	list, err := c.st.Exceptions(ctx)
	if err != nil {
		return err
	}
	out := make([]detect.Exception, 0, len(list))
	for _, x := range list {
		out = append(out, detect.Exception{ID: strconv.FormatInt(x.ID, 10), Rule: x.RuleID, Match: x.Match, Until: x.Until})
	}
	if c.publish != nil {
		c.publish.Except(out)
	}
	return nil
}
