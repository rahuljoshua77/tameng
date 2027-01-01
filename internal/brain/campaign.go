package brain

import (
	"cmp"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/notify"
)

// A Campaign is everything that seems to be the work of one attacker. An
// incident belongs to one client, and somebody who changes tools, browsers or
// accounts, or lets several programs work at once, is many clients. What ties
// them together is hard to change all at once: an address that nobody else
// uses, an account, and a decoy credential that one was given and another used.
//
// It also remembers how far the attacker got. One stage of an attack says
// little. Somebody who first looked for hidden functions, then tried passwords
// and now sends a doubtful request a day later deserves no benefit of the doubt.
type Campaign struct {
	ID        string            `json:"id"`
	First     time.Time         `json:"first"`
	Last      time.Time         `json:"last"`
	Incidents []string          `json:"incidents"`
	Clients   []string          `json:"clients"`
	Addresses []string          `json:"addresses"`
	Accounts  []string          `json:"accounts,omitempty"`
	Programs  []string          `json:"programs,omitempty"` // as they call themselves
	Stages    map[string]*Stage `json:"stages"`
	Links     []string          `json:"links,omitempty"` // why it is one campaign
	Requests  int               `json:"requests"`
	Refused   int               `json:"refused"`
	Reached   int               `json:"reached"` // suspicious requests that the application answered
	Worked    bool              `json:"worked"`
	Told      bool              `json:"told,omitempty"`
	ToldHit   bool              `json:"told_hit,omitempty"`
}

// A Stage is what a campaign did in one phase of an attack.
type Stage struct {
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
	Count   int       `json:"count"`
	Methods []string  `json:"methods"`
}

// Handed is a decoy credential that somebody was given.
type Handed struct {
	Client  string    `json:"client"`
	Address string    `json:"address"`
	At      time.Time `json:"at"`
	Path    string    `json:"path"`
}

const (
	campaignLife = 14 * 24 * time.Hour
	maxCampaigns = 1000
	maxMembers   = 200
	maxHanded    = 5000
	sureStage    = .6 // confidence from which a finding counts as a stage
)

func appendNew(list []string, limit int, v string) []string {
	if v == "" || len(list) >= limit || slices.Contains(list, v) {
		return list
	}
	return append(list, v)
}

// keys are the names under which a campaign is found again.
func (c *Campaign) keys() []string { return slices.Concat(c.Clients, c.Accounts, c.Addresses) }

func (b *Brain) campaignOf(key string, now time.Time) *Campaign {
	c := b.member[key]
	if c == nil || key == "" || now.Sub(c.Last) > campaignLife {
		return nil
	}
	return c
}

// join files an incident under a campaign.
func (b *Brain) join(in *Incident, r Report, now time.Time) *Campaign {
	account := ""
	if r.Personal {
		account = cmp.Or(r.Account, r.Who.Session)
	}
	address := r.Who.Address
	if r.Shared {
		address = ""
	}
	var c *Campaign
	why := func(found *Campaign, reason string) {
		switch {
		case found == nil || found == c:
		case c == nil:
			if c = found; !slices.Contains(found.Clients, r.Who.Client) {
				c.Links = appendNew(c.Links, 8, reason)
			}
		default:
			c = b.merge(c, found)
			c.Links = appendNew(c.Links, 8, reason)
		}
	}
	why(b.campaignOf(r.Who.Client, now), "")
	why(b.campaignOf(account, now), "the same account")
	why(b.campaignOf(address, now), "the same address, which no established visitor uses")
	if h, ok := b.handed[r.Decoy]; ok && r.Decoy != "" {
		from := b.campaignOf(h.Client, now)
		if from == nil && h.Client != r.Who.Client {
			from = b.begin(h.At)
			from.Clients, from.Addresses = []string{h.Client}, []string{h.Address}
			b.index(from)
		}
		why(from, "one used a decoy credential that Tameng had given to the other")
	}
	if c == nil {
		c = b.begin(now)
	}
	c.Last = now
	c.Clients = appendNew(c.Clients, maxMembers, r.Who.Client)
	c.Accounts = appendNew(c.Accounts, maxMembers, account)
	c.Addresses = appendNew(c.Addresses, maxMembers, address)
	c.Programs = appendNew(c.Programs, 16, r.Program)
	c.Incidents = appendNew(c.Incidents, maxMembers, in.ID)
	// Only what this request brought: index would walk every member each time.
	for _, k := range []struct {
		key string
		in  []string
	}{{r.Who.Client, c.Clients}, {account, c.Accounts}, {address, c.Addresses}} {
		if k.key != "" && slices.Contains(k.in, k.key) {
			b.member[k.key] = c
		}
	}
	in.Campaign = c.ID
	return c
}

func (b *Brain) begin(at time.Time) *Campaign {
	if len(b.campaigns) >= maxCampaigns {
		list := make([]*Campaign, 0, len(b.campaigns))
		for _, c := range b.campaigns {
			list = append(list, c)
		}
		// Those that got furthest stay longest.
		sort.Slice(list, func(i, j int) bool {
			if a, b := len(list[i].Stages), len(list[j].Stages); a != b {
				return a < b
			}
			return list[i].Last.Before(list[j].Last)
		})
		for _, c := range list[:maxCampaigns/10] {
			b.dissolve(c)
		}
	}
	b.campaignN++
	c := &Campaign{ID: fmt.Sprintf("CMP-%05d", b.campaignN), First: at, Last: at, Stages: map[string]*Stage{}}
	b.campaigns[c.ID] = c
	return c
}

func (b *Brain) index(c *Campaign) {
	for _, k := range c.keys() {
		b.member[k] = c
	}
}

func (b *Brain) dissolve(c *Campaign) {
	for _, k := range c.keys() {
		if b.member[k] == c {
			delete(b.member, k)
		}
	}
	delete(b.campaigns, c.ID)
}

func (b *Brain) merge(c, d *Campaign) *Campaign {
	if d.First.Before(c.First) {
		c, d = d, c
	}
	b.dissolve(d)
	for _, x := range []struct{ to, from *[]string }{{&c.Clients, &d.Clients}, {&c.Accounts, &d.Accounts}, {&c.Addresses, &d.Addresses}, {&c.Incidents, &d.Incidents}, {&c.Programs, &d.Programs}, {&c.Links, &d.Links}} {
		for _, v := range *x.from {
			*x.to = appendNew(*x.to, maxMembers, v)
		}
	}
	for name, s := range d.Stages {
		if have := c.Stages[name]; have == nil {
			c.Stages[name] = s
		} else {
			have.Count += s.Count
			if s.First.Before(have.First) {
				have.First = s.First
			}
			if s.Last.After(have.Last) {
				have.Last = s.Last
			}
			for _, m := range s.Methods {
				have.Methods = appendNew(have.Methods, 12, m)
			}
		}
	}
	c.Requests, c.Refused, c.Reached = c.Requests+d.Requests, c.Refused+d.Refused, c.Reached+d.Reached
	c.Worked, c.Told, c.ToldHit = c.Worked || d.Worked, c.Told || d.Told, c.ToldHit || d.ToldHit
	if d.Last.After(c.Last) {
		c.Last = d.Last
	}
	for _, id := range d.Incidents {
		if in := b.byID[id]; in != nil {
			in.Campaign = c.ID
		}
	}
	b.index(c)
	return c
}

// follow notes what a request adds to a campaign.
func (c *Campaign) follow(in *Incident, r Report, now time.Time) {
	c.Requests++
	switch {
	case r.Refused:
		c.Refused++
	case r.answered():
		c.Reached++
	}
	c.Worked = c.Worked || in.Succeeded
	if r.Decision.Excused {
		return
	}
	for _, s := range r.Signals {
		m, ok := core.MethodByID(s.Method)
		if !ok || s.Confidence < sureStage || s.Family == core.FamResponse || s.Family == core.FamAI {
			continue
		}
		x := c.Stages[m.Stage]
		if x == nil {
			x = &Stage{First: now}
			c.Stages[m.Stage] = x
		}
		if x.Last != now {
			x.Count++
		}
		x.Last = now
		x.Methods = appendNew(x.Methods, 12, s.Method)
	}
}

// history turns the stages of a campaign into suspicion. It only counts next to
// something doubtful, so it never condemns a clean request.
func (c *Campaign) history() float64 {
	switch len(c.Stages) {
	case 0, 1:
		return 0
	case 2:
		return .4
	}
	return .8
}

// Known is what is remembered about a visitor: the suspicion of the AI auditor,
// and that of earlier stages of an attack. shared is asked when only the address
// matches, because others may use it by now.
func (b *Brain) Known(client, account, address string, shared func(string) bool) (boost core.Signal, suspected bool, history float64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	boost, suspected = b.aiBoost[client]
	now := b.now()
	c := b.campaignOf(client, now)
	if c == nil {
		c = b.campaignOf(account, now)
	}
	if c != nil {
		return boost, suspected, c.history()
	}
	if c = b.campaignOf(address, now); c != nil && c.history() > 0 {
		b.mu.Unlock() // the tracker has a lock of its own
		others := shared(address)
		b.mu.Lock()
		if !others {
			history = c.history() / 2
		}
	}
	return boost, suspected, history
}

// Hand notes who was given a decoy credential, so that its use by somebody else
// shows that the two belong together.
func (b *Brain) Hand(decoy string, h Handed) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, known := b.handed[decoy]; !known && len(b.handed) >= maxHanded {
		oldest := ""
		for k, x := range b.handed {
			if oldest == "" || x.At.Before(b.handed[oldest].At) {
				oldest = k
			}
		}
		delete(b.handed, oldest)
	}
	b.handed[decoy] = h
}

// HandedTo tells who was given a decoy credential.
func (b *Brain) HandedTo(decoy string) (Handed, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	h, ok := b.handed[decoy]
	return h, ok
}

// leave takes an incident out of its campaign after somebody found it harmless.
func (b *Brain) leave(in *Incident) {
	c := b.campaigns[in.Campaign]
	in.Campaign = ""
	if c == nil {
		return
	}
	c.Incidents = slices.DeleteFunc(c.Incidents, func(id string) bool { return id == in.ID })
	if len(c.Incidents) == 0 {
		b.dissolve(c)
	}
}

// tell sends one message when several visitors turn out to be one attacker who
// has come as far as an attack, and one when it worked.
func (b *Brain) tell(c *Campaign) {
	_, exploit := c.Stages["exploit"]
	_, impact := c.Stages["impact"]
	large := len(c.Clients) >= 3 && (exploit || impact)
	if !(large && !c.Told || c.Worked && !c.ToldHit && len(c.Clients) >= 2) || !b.Notify.Wants("P2") {
		return
	}
	c.Told, c.ToldHit = true, c.Worked
	text := fmt.Sprintf("%d visitors belong together (%s). %d of %d requests were refused, %d suspicious ones were answered by the application.", len(c.Clients), c.ID, c.Refused, c.Requests, c.Reached)
	if c.Worked {
		text += " A response shows that an attack worked."
	}
	b.Notify.Add(notify.Event{Event: "campaign", Time: c.Last.UTC(), Text: text, Level: "P2", Succeeded: c.Worked, Requests: c.Requests, Refused: c.Refused, Why: slices.Clone(c.Links)})
}

// Campaigns lists those that consist of more than one visitor or more than one
// stage, the most advanced first.
func (b *Brain) Campaigns(limit int) []Campaign {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := []Campaign{}
	for _, c := range b.campaigns {
		if c.listed() {
			out = append(out, c.clone())
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := &out[i], &out[j]
		if a.Worked != b.Worked {
			return a.Worked
		}
		if len(a.Stages) != len(b.Stages) {
			return len(a.Stages) > len(b.Stages)
		}
		return a.Last.After(b.Last)
	})
	return out[:min(limit, len(out))]
}

// listed tells whether a campaign says more than its one incident does.
func (c *Campaign) listed() bool { return len(c.Clients) > 1 || len(c.Stages) > 1 }

func (c *Campaign) clone() Campaign {
	x := *c
	x.Incidents, x.Clients, x.Addresses = slices.Clone(c.Incidents), slices.Clone(c.Clients), slices.Clone(c.Addresses)
	x.Accounts, x.Programs, x.Links = slices.Clone(c.Accounts), slices.Clone(c.Programs), slices.Clone(c.Links)
	x.Stages = make(map[string]*Stage, len(c.Stages))
	for k, s := range c.Stages {
		y := *s
		y.Methods = slices.Clone(s.Methods)
		x.Stages[k] = &y
	}
	return x
}

// loadCampaigns restores them after a restart.
func (b *Brain) loadCampaigns(list []Campaign, handed map[string]Handed, n int) {
	b.campaignN = n
	for i := range list {
		c := &list[i]
		if b.now().Sub(c.Last) > campaignLife || len(b.campaigns) >= maxCampaigns {
			continue
		}
		if c.Stages == nil {
			c.Stages = map[string]*Stage{}
		}
		b.campaigns[c.ID] = c
		b.index(c)
	}
	if handed != nil {
		b.handed = handed
	}
}
