package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/attack"
	"github.com/rahuljoshua77/tameng/internal/soc/detect"
	"github.com/rahuljoshua77/tameng/internal/soc/event"
	"github.com/rahuljoshua77/tameng/internal/soc/intel"
	"github.com/rahuljoshua77/tameng/internal/soc/parse"
	"github.com/rahuljoshua77/tameng/internal/soc/respond"
	"github.com/rahuljoshua77/tameng/internal/soc/rules"
	"github.com/rahuljoshua77/tameng/internal/soc/sigma"
	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

// --- rules

type ruleOut struct {
	ID             string           `json:"id"`
	Title          string           `json:"title"`
	Description    string           `json:"description"`
	Level          string           `json:"level"`
	Kind           string           `json:"kind"`
	Block          bool             `json:"building_block"`
	Confidence     float64          `json:"confidence"`
	Techniques     []string         `json:"techniques"`
	Tactics        []string         `json:"tactics"`
	Log            event.Log        `json:"log"`
	Required       []string         `json:"required_fields"`
	Window         string           `json:"window,omitempty"`
	Threshold      int              `json:"threshold,omitempty"`
	GroupBy        []string         `json:"group_by,omitempty"`
	Response       []string         `json:"response"`
	FalsePositives []string         `json:"false_positives"`
	References     []string         `json:"references"`
	Tests          int              `json:"tests"`
	Origin         string           `json:"origin"`
	Enabled        bool             `json:"enabled"`
	Version        int              `json:"version"`
	Updated        time.Time        `json:"updated,omitzero"`
	UpdatedBy      string           `json:"updated_by"`
	UsedBy         []string         `json:"used_by"`  // titles of the active rules that count what it finds, also when it is off
	HasData        bool             `json:"has_data"` // events that it can work with have arrived
	Stat           detect.Stat      `json:"performance"`
	Results        store.RuleResult `json:"results"` // of the last 30 days
}

func nonNil[T any](l []T) []T {
	if l == nil {
		return []T{}
	}
	return l
}

func describe(r *sigma.Rule) ruleOut {
	tech, tac := r.Techniques()
	o := ruleOut{ID: r.ID, Title: r.Title, Description: r.Description, Level: r.Level.String(), Block: r.Quiet, Confidence: r.Confidence, Techniques: nonNil(tech), Tactics: nonNil(tac), Log: r.Log,
		Required: nonNil(r.Required()), Response: nonNil(r.Response), FalsePositives: nonNil(r.FalsePositives), References: nonNil(r.References), Tests: len(r.Tests)}
	switch {
	case r.Corr != nil:
		o.Kind, o.Window, o.Threshold, o.GroupBy = "correlation: "+r.Corr.Type, r.Corr.Span.String(), r.Corr.AtLeast, r.Corr.GroupBy
	case r.Base != nil:
		o.Kind, o.GroupBy = "baseline: "+r.Base.Type, r.Base.GroupBy
	default:
		o.Kind = "signature"
	}
	return o
}

func (c *call) ruleOuts() ([]ruleOut, []store.RuleRow, error) {
	rowsOf, err := c.a.Store.Rules(c.ctx)
	if err != nil {
		return nil, nil, err
	}
	res, err := c.a.Store.RuleResults(c.ctx, time.Now().AddDate(0, 0, -30))
	if err != nil {
		return nil, nil, err
	}
	set := c.a.Catalog.Set()
	users := set.Users()
	out := make([]ruleOut, 0, len(rowsOf))
	for _, w := range rowsOf {
		r := set.Rule(w.ID)
		if r == nil { // switched off
			l, err := sigma.Parse([]byte(w.Source))
			if err != nil {
				return nil, nil, fmt.Errorf("%s: %w", w.ID, err)
			}
			r = l[0]
		}
		o := describe(r)
		o.Origin, o.Enabled, o.Version, o.Updated, o.UpdatedBy, o.HasData, o.Stat, o.Results = w.Origin, w.Enabled, w.Version, w.Updated, w.UpdatedBy, set.HasData(w.ID), set.Stat(w.ID), res[w.ID]
		o.UsedBy = nonNil(users[w.ID])
		out = append(out, o)
	}
	return out, rowsOf, nil
}

func (c *call) rules() (any, error) {
	l, _, err := c.ruleOuts()
	return all(l, err)
}

type ruleFull struct {
	ruleOut
	Source   string              `json:"source"`
	Versions []store.RuleVersion `json:"versions"`
	Results  []rules.Result      `json:"test_results"`
}

func (c *call) rule() (any, error) {
	id := c.r.PathValue("id")
	l, rowsOf, err := c.ruleOuts()
	if err != nil {
		return nil, err
	}
	at := slices.IndexFunc(l, func(r ruleOut) bool { return r.ID == id })
	if at < 0 {
		return nil, store.ErrNotFound
	}
	o := ruleFull{ruleOut: l[at], Source: rowsOf[at].Source}
	if o.Versions, err = c.a.Store.RuleVersions(c.ctx, id); err != nil {
		return nil, err
	}
	if o.Results, err = c.a.Catalog.Tests(c.ctx, id); err != nil {
		// It may need another rule that is switched off as well.
		o.Results = []rules.Result{{Rule: id, Error: err.Error()}}
	}
	return o, nil
}

type sourceIn struct {
	Source  string `json:"source"`
	Note    string `json:"note,omitempty"`
	Version int    `json:"version,omitempty"` // of the rule that was changed; saving fails when there is a newer one
}

func (c *call) checkRule() (any, error) {
	in, err := read[sourceIn](c)
	if err != nil {
		return nil, err
	}
	return c.a.Catalog.Check(c.ctx, in.Source)
}

func (c *call) saveRule() (any, error) {
	in, err := read[sourceIn](c)
	if err != nil {
		return nil, err
	}
	rep, err := c.a.Catalog.Save(c.ctx, in.Source, c.who.Name, event.Clip(in.Note, 200), in.Version)
	if err != nil {
		return nil, err
	}
	return rep, c.audit("rule.saved", strings.Join(rep.IDs, ", "), in.Note)
}

type replayIn struct {
	Source string    `json:"source,omitempty"` // an unsaved text, or
	Rule   string    `json:"rule,omitempty"`   // the identifier of a stored rule
	From   time.Time `json:"from"`
	To     time.Time `json:"to"`
}

func (c *call) replay() (any, error) {
	in, err := read[replayIn](c)
	if err != nil {
		return nil, err
	}
	if !in.From.Before(in.To) || (in.Source == "") == (in.Rule == "") {
		return nil, invalid("name a rule or give its text, and a time")
	}
	if !c.a.replays.TryLock() {
		return nil, fail(429, "busy", "somebody tries a rule on old events already, wait a moment")
	}
	defer c.a.replays.Unlock()
	return c.a.Catalog.Replay(c.ctx, in.Source, in.Rule, in.From, in.To)
}

func (c *call) enableRule() (any, error) {
	on, err := c.on()
	if err != nil {
		return nil, err
	}
	id := c.r.PathValue("id")
	if err := c.a.Catalog.Enable(c.ctx, id, on); err != nil {
		return nil, err
	}
	return nil, c.audit("rule.enabled", id, strconv.FormatBool(on))
}

func (c *call) dropRule() (any, error) {
	id := c.r.PathValue("id")
	if err := c.a.Catalog.Drop(c.ctx, id); err != nil {
		return nil, err
	}
	return nil, c.audit("rule.removed", id, "")
}

type coverageOut struct {
	Version    string      `json:"attack_version"`
	Tactics    []string    `json:"tactics"` // in the order of an attack
	Techniques []technique `json:"techniques"`
}

type technique struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Tactics []string `json:"tactics"`
	Rules   []string `json:"rules"`
	Fed     int      `json:"rules_with_data"` // rules that have seen events of their kind since the start
	Alerts  int      `json:"alerts"`          // in the last 30 days
}

func (c *call) coverage() (any, error) {
	l, _, err := c.ruleOuts()
	if err != nil {
		return nil, err
	}
	n, err := c.a.Store.TechniqueCounts(c.ctx, time.Now().AddDate(0, 0, -30))
	if err != nil {
		return nil, err
	}
	have := map[string]*technique{}
	for _, r := range l {
		if !r.Enabled {
			continue
		}
		for _, id := range r.Techniques {
			t := have[id]
			if t == nil {
				x, _ := attack.Find(id)
				t = &technique{ID: id, Name: x.Name, Alerts: n[id], Tactics: nonNil(x.Tactics), Rules: []string{}}
				have[id] = t
			}
			t.Rules = append(t.Rules, r.ID)
			if r.HasData {
				t.Fed++
			}
		}
	}
	out := coverageOut{Version: attack.Version, Tactics: attack.Tactics, Techniques: make([]technique, 0, len(have))}
	for _, t := range have {
		out.Techniques = append(out.Techniques, *t)
	}
	slices.SortFunc(out.Techniques, func(a, b technique) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

type exceptionIn struct {
	Rule   string            `json:"rule"` // identifier, or * for all
	Match  map[string]string `json:"match"`
	Reason string            `json:"reason"`
	Days   int               `json:"days"` // 0 = for ever
}

func (c *call) exceptions() (any, error) { return all(c.a.Store.Exceptions(c.ctx)) }

func (c *call) addException() (any, error) {
	in, err := read[exceptionIn](c)
	if err != nil {
		return nil, err
	}
	if in.Rule != "*" {
		if _, err := c.a.Store.Rule(c.ctx, in.Rule); err != nil {
			return nil, invalid("there is no rule %q", in.Rule)
		}
	}
	if len(in.Match) == 0 || len(in.Match) > 10 {
		return nil, invalid("name one to ten fields that have to fit; to silence a rule completely, switch it off")
	}
	wide := true
	for f, v := range in.Match {
		if f == "" || v == "" || len(f) > event.MaxName || len(v) > 300 {
			return nil, invalid("the fields and values must not be empty or very long")
		}
		// Halves of the internet together are the whole of it.
		p, err := netip.ParsePrefix(v)
		huge := err == nil && (p.Addr().Is4() && p.Bits() < 8 || p.Addr().Is6() && p.Bits() < 16)
		wide = wide && (strings.Trim(v, "*") == "" || huge)
	}
	if wide {
		return nil, invalid("this exception would fit nearly everything; name something smaller, networks from /8, or /16 for IPv6")
	}
	if in.Reason = strings.TrimSpace(in.Reason); in.Reason == "" || len(in.Reason) > 500 {
		return nil, invalid("say in up to 500 characters why this is harmless")
	}
	if in.Days < 0 || in.Days > 3650 {
		return nil, invalid("the number of days is not valid")
	}
	x := store.Exception{RuleID: in.Rule, Match: in.Match, Reason: in.Reason, CreatedBy: c.who.Name}
	if in.Days > 0 {
		x.Until = time.Now().AddDate(0, 0, in.Days)
	}
	id, err := c.a.Store.AddException(c.ctx, x)
	if err != nil {
		return nil, err
	}
	if err := c.a.Catalog.Exceptions(c.ctx); err != nil {
		return nil, err
	}
	b, _ := json.Marshal(in)
	return idOut{id}, c.audit("exception.added", in.Rule, string(b))
}

func (c *call) dropException() (any, error) {
	id, err := c.id()
	if err != nil {
		return nil, err
	}
	if err := c.a.Store.DropException(c.ctx, id); err != nil {
		return nil, err
	}
	if err := c.a.Catalog.Exceptions(c.ctx); err != nil {
		return nil, err
	}
	return nil, c.audit("exception.removed", strconv.FormatInt(id, 10), "")
}

type decodersOut struct {
	Builtin []parse.Format     `json:"builtin"`
	Own     []store.DecoderRow `json:"own"`
}

func (c *call) decoders() (any, error) {
	l, err := c.a.Store.Decoders(c.ctx)
	return decodersOut{parse.Formats(), nonNil(l)}, err
}

type decoderIn struct {
	Source  string `json:"source"`
	Enabled bool   `json:"enabled"`
}

func (c *call) saveDecoder() (any, error) {
	in, err := read[decoderIn](c)
	if err != nil {
		return nil, err
	}
	name, err := c.a.Catalog.SaveDecoder(c.ctx, in.Source, c.who.Name, in.Enabled)
	if err != nil {
		return nil, err
	}
	return map[string]string{"name": name}, c.audit("decoder.saved", name, "")
}

func (c *call) dropDecoder() (any, error) {
	name := c.r.PathValue("id")
	if err := c.a.Catalog.DropDecoder(c.ctx, name); err != nil {
		return nil, err
	}
	return nil, c.audit("decoder.removed", name, "")
}

type tryIn struct {
	Source string `json:"source,omitempty"` // an unsaved decoder
	Format string `json:"format,omitempty"`
	Data   string `json:"data"`
}

func (c *call) try() (any, error) {
	in, err := read[tryIn](c)
	if err != nil {
		return nil, err
	}
	return c.a.Catalog.Decode(in.Source, in.Format, in.Data)
}

// --- response

func asRefused(err error, to **respond.Refused) bool { return errors.As(err, to) }

func (c *call) actions() (any, error) {
	inc, err := c.number("incident")
	if err != nil {
		return nil, err
	}
	return list(c.a.Store.Actions(c.ctx, store.ActionFilter{Status: c.q("status"), Kind: c.q("kind"), Text: c.q("q"), Incident: inc}, c.page()))
}

func (c *call) kinds() (any, error) { return respond.Kinds, nil }

type actionIn struct {
	Kind     string          `json:"kind"`
	Target   string          `json:"target"`
	Agent    string          `json:"agent,omitempty"`
	Incident int64           `json:"incident,omitempty"`
	Reason   string          `json:"reason"`
	Minutes  int             `json:"minutes"` // 0 = until somebody ends it
	Params   json.RawMessage `json:"params,omitempty"`
	Now      bool            `json:"now"` // carry it out without a second person
}

func (c *call) addAction() (any, error) {
	in, err := read[actionIn](c)
	if err != nil {
		return nil, err
	}
	if in.Now && c.who.Role&responders == 0 {
		return nil, fail(403, "forbidden", "your role may only propose measures")
	}
	if in.Minutes < 0 {
		return nil, invalid("the duration is not valid")
	}
	if k := respond.KindByID(in.Kind); in.Minutes == 0 && k != nil && k.Undo && c.who.Role != Admin {
		return nil, fail(403, "forbidden", "only an administrator can ask for a measure without an end; choose a duration")
	}
	if in.Incident != 0 {
		if _, err := c.a.Store.Incident(c.ctx, in.Incident); err != nil {
			return nil, err
		}
	}
	a, err := c.a.Respond.Ask(c.ctx, respond.Request{Kind: in.Kind, Target: in.Target, Agent: in.Agent, Incident: in.Incident, Reason: in.Reason, For: time.Duration(in.Minutes) * time.Minute, Params: in.Params, By: c.who.Name, Approved: in.Now})
	if err != nil {
		return nil, err
	}
	what := "action.proposed"
	if in.Now {
		what = "action.requested"
	}
	return a, c.audit(what, in.Kind+" "+a.Target, in.Reason)
}

func (c *call) approve() (any, error) {
	in := reasonIn{}
	if c.r.ContentLength != 0 {
		var err error
		if in, err = read[reasonIn](c); err != nil {
			return nil, err
		}
	}
	id, err := c.id()
	if err != nil {
		return nil, err
	}
	in.Reason = event.Clip(strings.TrimSpace(in.Reason), 300)
	a, err := c.a.Respond.Approve(c.ctx, id, c.who.Name, in.Reason)
	if err != nil {
		return nil, err
	}
	return a, c.audit("action.approved", a.Kind+" "+a.Target, strings.TrimSpace(fmt.Sprintf("measure %d, proposed by %s. %s", a.ID, a.RequestedBy, in.Reason)))
}

type reasonIn struct {
	Reason string `json:"reason"`
}

func (c *call) reject() (any, error) {
	in, err := read[reasonIn](c)
	if err != nil {
		return nil, err
	}
	id, err := c.id()
	if err != nil {
		return nil, err
	}
	a, err := c.a.Respond.Reject(c.ctx, id, c.who.Name, event.Clip(in.Reason, 300))
	if err != nil {
		return nil, err
	}
	return a, c.audit("action.rejected", a.Kind+" "+a.Target, in.Reason)
}

func (c *call) undo() (any, error) {
	id, err := c.id()
	if err != nil {
		return nil, err
	}
	a, err := c.a.Respond.Undo(c.ctx, id, c.who.Name)
	if err != nil {
		return nil, err
	}
	return a, c.audit("action.undone", a.Kind+" "+a.Target, a.Result)
}

func (c *call) policies() (any, error) { return all(c.a.Store.Policies(c.ctx)) }

func (c *call) savePolicy() (any, error) {
	p, err := read[store.Policy](c)
	if err != nil {
		return nil, err
	}
	s, err := respond.CheckPolicy(p)
	if err != nil {
		return nil, invalid("%s", err)
	}
	if s.Channel != 0 {
		if ch, err := c.a.Store.Channel(c.ctx, s.Channel); err != nil || ch.Kind != "webhook" {
			return nil, invalid("the channel does not exist or is not a webhook")
		}
	}
	p.UpdatedBy = c.who.Name
	id, err := c.a.Store.SavePolicy(c.ctx, p)
	if err != nil {
		return nil, err
	}
	return idOut{id}, c.audit("policy.saved", p.Name, p.Mode+" "+string(p.Spec))
}

func (c *call) dropPolicy() (any, error) {
	id, err := c.id()
	if err != nil {
		return nil, err
	}
	if err := c.a.Store.DropPolicy(c.ctx, id); err != nil {
		return nil, err
	}
	return nil, c.audit("policy.removed", strconv.FormatInt(id, 10), "")
}

func (c *call) allowlist() (any, error) { return all(c.a.Store.Allowlist(c.ctx)) }

func (c *call) allow() (any, error) {
	x, err := read[store.Allowed](c)
	if err != nil {
		return nil, err
	}
	x.Value = strings.TrimSpace(x.Value)
	switch x.Kind {
	case "network":
		p, err := netip.ParsePrefix(x.Value)
		if err != nil {
			a, err := netip.ParseAddr(x.Value)
			if err != nil {
				return nil, invalid("%q is neither an address nor a network", x.Value)
			}
			p = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
		}
		if p.Bits() < 8 || p.Addr().Is6() && p.Bits() < 16 {
			return nil, invalid("with %s protected, hardly anything could be blocked; name networks from /8, or /16 for IPv6", p.Masked())
		}
		x.Value = p.Masked().String()
	case "user", "host":
		if x.Value == "" || len(x.Value) > 200 {
			return nil, invalid("the value is missing or too long")
		}
	default:
		return nil, invalid("the kind is network, user or host")
	}
	if x.Reason = strings.TrimSpace(x.Reason); x.Reason == "" || len(x.Reason) > 300 {
		return nil, invalid("say in up to 300 characters why this is protected")
	}
	x.CreatedBy = c.who.Name
	id, err := c.a.Store.Allow(c.ctx, x)
	if err != nil {
		return nil, err
	}
	if err := c.audit("allowlist.added", x.Kind+" "+x.Value, x.Reason); err != nil {
		return nil, err
	}
	ended, err := c.a.Respond.Release(c.ctx, c.who.Name)
	for _, n := range ended {
		err = errors.Join(err, c.audit("action.undone", fmt.Sprint(n), "its target is protected now"))
	}
	return allowOut{id, append([]int64{}, ended...)}, err
}

type allowOut struct {
	ID    int64   `json:"id"`
	Ended []int64 `json:"ended"` // measures against it, which are taken back
}

func (c *call) disallow() (any, error) {
	id, err := c.id()
	if err != nil {
		return nil, err
	}
	if err := c.a.Store.Disallow(c.ctx, id); err != nil {
		return nil, err
	}
	return nil, c.audit("allowlist.removed", strconv.FormatInt(id, 10), "")
}

func (c *call) decisions() (any, error) {
	return list(c.a.Store.Decisions(c.ctx, c.q("all") == "1", c.q("q"), c.page()))
}

type channelIn struct {
	ID       int64  `json:"id,omitempty"`
	Name     string `json:"name"`
	Kind     string `json:"kind"` // webhook, or slack for everything that understands its format
	URL      string `json:"url,omitempty"`
	Secret   string `json:"secret,omitempty"` // signs the messages of a webhook
	MinLevel string `json:"min_level"`
	Enabled  bool   `json:"enabled"`
	Revision string `json:"revision,omitempty"`
}

func (c *call) channels() (any, error) { return all(c.a.Store.Channels(c.ctx)) }

func (c *call) saveChannel() (any, error) {
	in, err := read[channelIn](c)
	if err != nil {
		return nil, err
	}
	l, ok := sigma.ParseLevel(in.MinLevel)
	if in.Name = strings.TrimSpace(in.Name); in.Name == "" || len(in.Name) > 80 || !ok || in.Kind != "webhook" && in.Kind != "slack" {
		return nil, invalid("a channel needs a name, the kind webhook or slack, and a lowest severity")
	}
	ch := store.Channel{ID: in.ID, Name: in.Name, Kind: in.Kind, MinLevel: int(l), Enabled: in.Enabled, Revision: in.Revision}
	if in.URL != "" {
		if err := intel.CheckURL(in.URL); err != nil {
			return nil, invalid("%s", err)
		}
		if ch.URL, err = c.a.Store.Seal(in.URL); err != nil {
			return nil, err
		}
	} else if in.ID == 0 {
		return nil, invalid("the address is missing")
	}
	if in.Secret != "" {
		if ch.Secret, err = c.a.Store.Seal(in.Secret); err != nil {
			return nil, err
		}
	}
	id, err := c.a.Store.SaveChannel(c.ctx, ch)
	if err != nil {
		return nil, err
	}
	return idOut{id}, c.audit("channel.saved", in.Name, in.Kind)
}

func (c *call) testChannel() (any, error) {
	id, err := c.id()
	if err != nil {
		return nil, err
	}
	ch, err := c.a.Store.Channel(c.ctx, id)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(c.ctx, 15*time.Second)
	defer cancel()
	if err := c.a.Respond.Test(ctx, ch); err != nil {
		return nil, fail(502, "delivery", "the message was not delivered: %v", err)
	}
	return nil, nil
}

func (c *call) dropChannel() (any, error) {
	id, err := c.id()
	if err != nil {
		return nil, err
	}
	if err := c.a.Store.DropChannel(c.ctx, id); err != nil {
		return nil, err
	}
	return nil, c.audit("channel.removed", strconv.FormatInt(id, 10), "")
}

// --- intelligence

type feedsOut struct {
	Items     []store.Feed     `json:"items"`
	Kinds     []intel.Kind     `json:"kinds"`
	Providers []intel.Provider `json:"providers"`
	Ready     []string         `json:"providers_ready"` // those with a key
	Known     int              `json:"indicators"`
}

type feedIn struct {
	ID         int64  `json:"id,omitempty"`
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	URL        string `json:"url"`
	Secret     string `json:"secret,omitempty"`
	Enabled    bool   `json:"enabled"`
	Every      int64  `json:"every_seconds"`
	Confidence int    `json:"confidence"`
	Lifetime   int64  `json:"lifetime_seconds"`
	Revision   string `json:"revision,omitempty"`
}

func (c *call) feeds() (any, error) {
	l, err := c.a.Store.Feeds(c.ctx)
	if c.who.Role != Admin {
		for i, f := range l { // some services want their key in the address
			if at := strings.IndexByte(f.URL, '?'); at >= 0 {
				l[i].URL = f.URL[:at] + "?…"
			}
		}
	}
	o := feedsOut{Items: nonNil(l), Kinds: intel.Kinds, Providers: intel.Providers, Ready: c.a.Intel.Ready()}
	if x := c.a.Intel.Index(); x != nil {
		o.Known = x.Size()
	}
	return o, err
}

func (c *call) saveFeed() (any, error) {
	in, err := read[feedIn](c)
	if err != nil {
		return nil, err
	}
	f := store.Feed{ID: in.ID, Name: strings.TrimSpace(in.Name), Kind: in.Kind, URL: in.URL, Enabled: in.Enabled, Every: in.Every, Confidence: in.Confidence, Lifetime: in.Lifetime, Revision: in.Revision}
	if err := intel.Check(f); err != nil {
		return nil, invalid("%s", err)
	}
	if in.Secret != "" {
		if f.Secret, err = c.a.Store.Seal(in.Secret); err != nil {
			return nil, err
		}
	} else if in.ID != 0 {
		// The secret must not travel to another server that somebody enters, and
		// not without encryption where it had one.
		old, err := c.a.Store.Feed(c.ctx, in.ID)
		if err != nil {
			return nil, err
		}
		if old.HasSecret && (hostOf(old.URL) != hostOf(f.URL) || old.Kind != f.Kind) {
			return nil, invalid("enter the secret again, because it would go to another server, or in another way")
		}
	}
	id, err := c.a.Store.SaveFeed(c.ctx, f)
	if err != nil {
		return nil, err
	}
	c.a.Intel.Wake()
	return idOut{id}, c.audit("feed.saved", f.Name, f.Kind)
}

// hostOf returns the scheme, name and port of an address.
func hostOf(u string) string {
	scheme, rest, _ := strings.Cut(u, "://")
	if at := strings.IndexAny(rest, "/?#"); at >= 0 {
		rest = rest[:at]
	}
	return strings.ToLower(scheme + "://" + rest)
}

type syncOut struct {
	Indicators int `json:"indicators"`
}

func (c *call) sync() (any, error) {
	id, err := c.id()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(c.ctx, 50*time.Second)
	defer cancel()
	n, err := c.a.Intel.SyncNow(ctx, id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil, err
	case errors.Is(err, intel.ErrBusy):
		return nil, fail(409, "busy", "%v", err)
	case err != nil:
		return nil, fail(502, "feed", "the feed could not be fetched: %v", err)
	}
	return syncOut{n}, c.audit("feed.synced", strconv.FormatInt(id, 10), strconv.Itoa(n))
}

func (c *call) dropFeed() (any, error) {
	id, err := c.id()
	if err != nil {
		return nil, err
	}
	if err := c.a.Store.DropFeed(c.ctx, id); err != nil {
		return nil, err
	}
	if err := c.a.Intel.Reload(c.ctx); err != nil {
		return nil, err
	}
	return nil, c.audit("feed.removed", strconv.FormatInt(id, 10), "")
}

func (c *call) indicators() (any, error) {
	feed, err := c.number("feed")
	if err == nil {
		err = c.oneOf("kind", "ip", "network", "domain", "url", "hash")
	}
	if err != nil {
		return nil, err
	}
	return list(c.a.Store.Indicators(c.ctx, c.q("kind"), c.q("q"), feed, c.page()))
}

type reputationOut struct {
	Kind      string           `json:"kind"`
	Value     string           `json:"value"`
	Matches   []store.Match    `json:"matches"`
	Incidents []store.Incident `json:"incidents"`
	Total     int              `json:"incident_total"`
	Decisions []store.Decision `json:"decisions"`
	Protected string           `json:"protected,omitempty"` // why it would never be blocked
	Events    int64            `json:"events_7d"`
	Hosts     []store.Count    `json:"hosts"`
	Users     []store.Count    `json:"users"`
	Actions   []store.Count    `json:"actions"`
	Services  []string         `json:"services"` // reputation services that could be asked
	Country   string           `json:"country,omitempty"`
}

func (c *call) reputation() (any, error) {
	v := strings.TrimSpace(c.q("value"))
	kind, value, ok := intel.Classify(v)
	if a := event.Address(v); a != "" {
		kind, value, ok = "ip", a, true
	}
	if !ok {
		return nil, invalid("this is neither an address, nor a domain, nor the checksum of a file")
	}
	// Empty lists and not none: only for an address are they all filled, and the
	// page takes the length of each.
	o := reputationOut{Kind: kind, Value: value, Matches: []store.Match{}, Services: []string{},
		Decisions: []store.Decision{}, Hosts: []store.Count{}, Users: []store.Count{}, Actions: []store.Count{}}
	if x := c.a.Intel.Index(); x != nil {
		switch kind {
		case "ip":
			o.Matches = nonNil(x.IP(value))
		case "domain":
			o.Matches = nonNil(x.Domain(value))
		case "url":
			o.Matches = nonNil(x.URL(value))
		case "hash":
			o.Matches = nonNil(x.Hash(value))
		}
	}
	var err error
	if o.Incidents, o.Total, err = c.a.Store.Incidents(c.ctx, store.IncidentFilter{Entity: value, Order: "newest"}, store.Page{Limit: 10}); err != nil {
		return nil, err
	}
	if kind == "ip" {
		if o.Decisions, _, err = c.a.Store.Decisions(c.ctx, true, value, store.Page{Limit: 10}); err != nil {
			return nil, err
		}
		var ref *respond.Refused
		if err := c.a.Respond.Guard(c.ctx, "block_ip", value, ""); errors.As(err, &ref) {
			o.Protected = ref.Reason
		} else if err != nil {
			return nil, err
		}
		defer c.patient()()
		f := store.EventFilter{From: time.Now().AddDate(0, 0, -7), To: time.Now(), IP: value}
		h, err := c.a.Store.EventHistogram(c.ctx, f, 24*time.Hour)
		if err != nil {
			return nil, err
		}
		for _, p := range h {
			o.Events += p.N
		}
		for field, to := range map[string]*[]store.Count{"host": &o.Hosts, "user.name": &o.Users, "action": &o.Actions} {
			if *to, err = c.a.Store.TopValues(c.ctx, f, field, 8); err != nil {
				return nil, err
			}
		}
		if l, err := c.a.Store.TopValues(c.ctx, store.EventFilter{From: f.From, Src: value}, "source.geo.country_iso_code", 1); err == nil && len(l) > 0 {
			o.Country = l[0].Value
		}
	}
	o.Services = nonNil(c.a.Intel.Configured(kind))
	return o, nil
}

type valueIn struct {
	Value string `json:"value"`
}

func (c *call) ask() (any, error) {
	in, err := read[valueIn](c)
	if err != nil {
		return nil, err
	}
	s, err := c.a.Health.Settings(c.ctx)
	if err != nil {
		return nil, err
	}
	if !s.Lookups {
		return nil, fail(403, "off", "asking reputation services is switched off in the settings")
	}
	if _, _, ok := intel.Classify(in.Value); !ok {
		return nil, invalid("this is neither a public address, nor a domain, nor the checksum of a file")
	}
	ctx, cancel := context.WithTimeout(c.ctx, 40*time.Second)
	defer cancel()
	l, err := c.a.Intel.Ask(ctx, in.Value)
	if err != nil {
		return nil, err
	}
	return map[string]any{"items": l}, c.audit("reputation.asked", in.Value, "")
}
