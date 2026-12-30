package api

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/event"
	"github.com/rahuljoshua77/tameng/internal/soc/respond"
	"github.com/rahuljoshua77/tameng/internal/soc/sigma"
	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

type overviewOut struct {
	From     time.Time                `json:"from"`
	To       time.Time                `json:"to"`
	Step     int64                    `json:"step_seconds"`
	Levels   map[string]int           `json:"open_by_severity"`
	Status   map[string]int           `json:"by_status"`
	Verdicts map[string]int           `json:"verdicts"`
	Detect   float64                  `json:"median_seconds_to_incident"`
	Resolve  float64                  `json:"median_seconds_to_close"`
	Open     int                      `json:"open"`
	Opened   int                      `json:"opened_in_period"`
	Urgent   []store.Incident         `json:"urgent"`
	Events   map[string][]store.Point `json:"events"`
	Alerts   map[string][]store.Point `json:"alerts"`
	Sources  []store.Count            `json:"top_sources"`
	Hosts    []store.Count            `json:"top_hosts"`
	Rules    []store.Count            `json:"top_rules"`
	Waiting  int                      `json:"waiting_actions"`
	Blocked  int                      `json:"active_decisions"`
	Paused   bool                     `json:"automatic_response_paused"`
	Problems []Problem                `json:"problems"`
}

// step chooses a width of bars for a time, about 60 of them.
func step(from, to time.Time) time.Duration {
	d := to.Sub(from)
	for _, s := range []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute, time.Hour, 3 * time.Hour, 6 * time.Hour, 12 * time.Hour, 24 * time.Hour, 7 * 24 * time.Hour} {
		if d/s <= 72 {
			return s
		}
	}
	return 30 * 24 * time.Hour
}

func (c *call) overview() (any, error) {
	from, to, err := c.span(24 * time.Hour)
	if err != nil {
		return nil, err
	}
	o := overviewOut{From: from, To: to, Levels: map[string]int{}, Paused: c.a.Respond.Paused(), Problems: c.a.Health.Problems()}
	st := c.a.Store
	sp := c.wide(from, to)
	o.Step = int64(sp / time.Second)
	var levels [5]int
	steps := []func() error{
		func() (err error) { levels, o.Status, err = st.IncidentCounts(c.ctx); return },
		func() (err error) { o.Verdicts, err = st.Verdicts(c.ctx, from); return },
		func() (err error) { o.Detect, o.Resolve, o.Opened, err = st.Attention(c.ctx, from); return },
		func() (err error) {
			o.Urgent, _, err = st.Incidents(c.ctx, store.IncidentFilter{Status: "open"}, store.Page{Limit: 8})
			return
		},
		func() (err error) { o.Events, err = st.Series(c.ctx, "events", from, to, sp, 8); return },
		func() (err error) { o.Alerts, err = st.AlertHistogram(c.ctx, from, to, sp); return },
		func() (err error) { o.Sources, err = st.TopAlerts(c.ctx, "source.ip", from, 8); return },
		func() (err error) { o.Hosts, err = st.TopAlerts(c.ctx, "host", from, 8); return },
		func() (err error) { o.Rules, err = st.TopAlerts(c.ctx, "rule", from, 8); return },
		func() (err error) {
			_, o.Waiting, err = st.Actions(c.ctx, store.ActionFilter{Status: "proposed"}, store.Page{Limit: 1})
			return
		},
		func() (err error) { _, o.Blocked, err = st.Decisions(c.ctx, false, "", store.Page{Limit: 1}); return },
	}
	for _, f := range steps {
		if err := f(); err != nil {
			return nil, err
		}
	}
	for i, n := range levels {
		o.Levels[sigma.Level(i).String()] = n
		o.Open += n
	}
	return o, nil
}

// wide keeps the steps as long as the counters that are kept for a time.
func (c *call) wide(from, to time.Time) time.Duration {
	return max(step(from, to), store.Finest(from))
}

var counters = []string{"events", "dataset", "source", "country", "intel", "login", "network", "http", "web_attack", "alerts", "failed"}

func (c *call) series() (any, error) {
	from, to, err := c.span(24 * time.Hour)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(counters, c.q("name")) {
		return nil, invalid("the name is one of %s", strings.Join(counters, ", "))
	}
	return c.a.Store.Series(c.ctx, c.q("name"), from, to, c.wide(from, to), min(max(c.num("lines", 8), 1), 50))
}

func (c *call) sums() (any, error) {
	from, to, err := c.span(24 * time.Hour)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(counters, c.q("name")) {
		return nil, invalid("the name is one of %s", strings.Join(counters, ", "))
	}
	return all(c.a.Store.Sum(c.ctx, c.q("name"), from, to, min(max(c.num("limit", 20), 1), 500)))
}

// --- events

type eventsOut struct {
	Items []*event.Event `json:"items"`
	Next  string         `json:"next"` // cursor of the next page, empty on the last one
}

func (c *call) filter(otherwise time.Duration) (f store.EventFilter, err error) {
	q := c.r.URL.Query()
	f = store.EventFilter{Source: q.Get("source"), Agent: q.Get("agent"), Host: q.Get("host"), Dataset: q.Get("dataset"), Category: q.Get("category"), Action: q.Get("action"), Outcome: q.Get("outcome"),
		Src: address(q.Get("src")), Dst: address(q.Get("dst")), IP: address(q.Get("ip")), User: q.Get("user"), Text: q.Get("q"), Fields: map[string]string{}}
	for k, v := range q {
		if n, ok := strings.CutPrefix(k, "field."); ok && len(v) > 0 && v[0] != "" {
			f.Fields[n] = v[0]
		}
	}
	if len(f.Fields) > 10 {
		return f, invalid("a search uses ten fields at most")
	}
	if otherwise > 0 {
		f.From, f.To, err = c.span(otherwise)
	}
	return f, err
}

func address(s string) string {
	if a := event.Address(s); a != "" {
		return a
	}
	return s
}

// patient gives an expensive search a limit of its own.
func (c *call) patient() context.CancelFunc {
	ctx, cancel := context.WithTimeout(c.ctx, 25*time.Second)
	c.ctx = ctx
	return cancel
}

func (c *call) events() (any, error) {
	f, err := c.filter(24 * time.Hour)
	if err != nil {
		return nil, err
	}
	defer c.patient()()
	l, next, err := c.a.Store.Events(c.ctx, f, c.num("limit", 50), c.q("cursor"))
	if err != nil {
		return nil, badSearch(err)
	}
	return eventsOut{l, next}, nil
}

// badSearch tells mistakes in a filter from failures of the database.
func badSearch(err error) error {
	if s := err.Error(); strings.Contains(s, "is not the name of a field") || strings.Contains(s, "cursor is not valid") || strings.Contains(s, "histogram needs") {
		return invalid("%s", s)
	}
	return err
}

func (c *call) event() (any, error) {
	id := c.r.PathValue("id")
	if !event.ValidKey(id) {
		return nil, store.ErrNotFound
	}
	return c.a.Store.Event(c.ctx, id)
}

func (c *call) topEvents() (any, error) {
	f, err := c.filter(24 * time.Hour)
	if err != nil {
		return nil, err
	}
	defer c.patient()()
	l, err := c.a.Store.TopValues(c.ctx, f, c.q("field"), min(max(c.num("limit", 10), 1), 500))
	if err != nil {
		return nil, badSearch(err)
	}
	return all(l, nil)
}

func (c *call) histogram() (any, error) {
	f, err := c.filter(24 * time.Hour)
	if err != nil {
		return nil, err
	}
	defer c.patient()()
	l, err := c.a.Store.EventHistogram(c.ctx, f, step(f.From, f.To))
	if err != nil {
		return nil, badSearch(err)
	}
	return all(l, nil)
}

// --- live view

// hub hands new events to whoever watches.
type hub struct {
	mu   sync.Mutex
	subs map[*viewer]struct{}
	over chan struct{}
}

type viewer struct {
	who  string
	f    store.EventFilter
	ch   chan *event.Event
	lost int
}

func (h *hub) init()  { h.subs, h.over = map[*viewer]struct{}{}, make(chan struct{}) }
func (h *hub) close() { close(h.over) }

// Show offers events to those who watch at the moment. It never waits.
func (a *API) Show(l []*event.Event) {
	h := &a.hub
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.subs) == 0 {
		return
	}
	for v := range h.subs {
		for _, e := range l {
			if !v.fits(e) {
				continue
			}
			select {
			case v.ch <- e:
			default:
				v.lost++
			}
		}
	}
}

func (v *viewer) fits(e *event.Event) bool {
	f := &v.f
	eq := func(want, have string) bool { return want == "" || want == have }
	if !eq(f.Source, e.Source) || !eq(f.Agent, e.Agent) || !eq(f.Host, e.Host) || !eq(f.Dataset, e.Dataset) || !eq(f.Category, e.Category) || !eq(f.Action, e.Action) || !eq(f.Outcome, e.Outcome) ||
		!eq(f.Src, e.Get("source.ip")) || !eq(f.Dst, e.Get("destination.ip")) || f.User != "" && !strings.EqualFold(f.User, e.Get("user.name")) {
		return false
	}
	if f.IP != "" && f.IP != e.Get("source.ip") && f.IP != e.Get("destination.ip") {
		return false
	}
	for n, want := range f.Fields {
		have := e.Get(n)
		if start, ok := strings.CutSuffix(want, "*"); have == "" || ok && !strings.HasPrefix(strings.ToLower(have), strings.ToLower(start)) || !ok && have != want {
			return false
		}
	}
	return f.Text == "" || strings.Contains(strings.ToLower(e.Message), strings.ToLower(f.Text))
}

const (
	maxViewers = 50 // of the live view
	maxOwn     = 5  // for each person or key, so that nobody takes all places
)

func (c *call) live() (any, error) {
	f, err := c.filter(0)
	if err != nil {
		return nil, err
	}
	h := &c.a.hub
	v := &viewer{f: f, who: c.who.Name, ch: make(chan *event.Event, 200)}
	h.mu.Lock()
	if len(h.subs) >= maxViewers {
		h.mu.Unlock()
		return nil, fail(429, "too_many_viewers", "%d people watch already", maxViewers)
	}
	own := 0
	for x := range h.subs {
		if x.who == v.who {
			own++
		}
	}
	if own >= maxOwn {
		h.mu.Unlock()
		return nil, fail(429, "too_many_viewers", "you watch in %d places already; close one of them", maxOwn)
	}
	h.subs[v] = struct{}{}
	h.mu.Unlock()
	defer func() { h.mu.Lock(); delete(h.subs, v); h.mu.Unlock() }()

	rc := http.NewResponseController(c.w)
	c.w.Header().Set("Content-Type", "text/event-stream")
	c.w.Header().Set("X-Accel-Buffering", "no")
	write := func(f string, a ...any) error {
		_ = rc.SetWriteDeadline(time.Now().Add(20 * time.Second))
		if _, err := fmt.Fprintf(c.w, f, a...); err != nil {
			return err
		}
		return rc.Flush()
	}
	if write(": hello\n\n") != nil {
		return streamed{}, nil
	}
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	end := time.NewTimer(30 * time.Minute) // the browser connects again, and the rights are checked again
	defer end.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return streamed{}, nil
		case <-h.over:
			return streamed{}, nil
		case <-end.C:
			return streamed{}, nil
		case e := <-v.ch:
			b, err := json.Marshal(e)
			if err != nil || write("data: %s\n\n", b) != nil {
				return streamed{}, nil
			}
		case <-tick.C:
			// Whoever was locked out in the meantime sees nothing more.
			was := c.who
			if err := c.identify(); err != nil || c.who.Name != was.Name || c.who.Role != was.Role {
				return streamed{}, nil
			}
			h.mu.Lock()
			lost := v.lost
			v.lost = 0
			h.mu.Unlock()
			if write("event: skipped\ndata: %d\n\n", lost) != nil {
				return streamed{}, nil
			}
		}
	}
}

// --- alerts and incidents

type alertOut struct {
	store.Alert
	Events []*event.Event `json:"evidence"`
	Rule   *ruleOut       `json:"rule,omitempty"`
}

func (c *call) level() (int, error) {
	v := c.q("level")
	if v == "" {
		return 0, nil
	}
	l, ok := sigma.ParseLevel(v)
	if !ok {
		return 0, invalid("%q is not a severity", v)
	}
	return int(l), nil
}

func (c *call) alerts() (any, error) {
	l, err := c.level()
	if err != nil {
		return nil, err
	}
	from, to, err := c.span(30 * 24 * time.Hour)
	if err != nil {
		return nil, err
	}
	return list(c.a.Store.Alerts(c.ctx, store.AlertFilter{Rule: c.q("rule"), MinLevel: l, Text: c.q("q"), Src: address(c.q("src")), User: c.q("user"), Host: c.q("host"), From: from, To: to}, c.page()))
}

func (c *call) alert() (any, error) {
	a, err := c.a.Store.Alert(c.ctx, c.r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	out := alertOut{Alert: a}
	if out.Events, err = c.a.Store.Evidence(c.ctx, a.ID, 0, 100); err != nil {
		return nil, err
	}
	if r := c.a.Catalog.Set().Rule(a.RuleID); r != nil {
		x := describe(r)
		out.Rule = &x
	}
	return out, nil
}

func (c *call) incidents() (any, error) {
	l, err := c.level()
	if err != nil {
		return nil, err
	}
	f := store.IncidentFilter{Status: c.q("status"), Assignee: c.q("assignee"), Verdict: c.q("verdict"), Text: c.q("q"), Entity: c.q("entity"), EntityKind: c.q("kind"), MinLevel: l, Order: c.q("order")}
	return list(c.a.Store.Incidents(c.ctx, f, c.page()))
}

type incidentOut struct {
	store.Incident
	Items    []store.Alert    `json:"alert_list"`
	Entities []store.Entity   `json:"entities"`
	Evidence []*event.Event   `json:"evidence"`
	History  []store.History  `json:"history"`
	Notes    []store.Note     `json:"notes"`
	Actions  []store.Action   `json:"actions"`
	Related  []store.Incident `json:"related"`
	Assets   []store.Asset    `json:"assets"`
	Steps    []advice         `json:"recommended"`
	Possible []possible       `json:"possible_actions"`
	Agents   []agentRef       `json:"agents"`
}

type advice struct {
	Rule  string   `json:"rule"`
	Steps []string `json:"steps"`
}

// possible is a measure that makes sense for the incident. Refused says why
// the safeguards would not allow it.
type possible struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Target  string `json:"target"`
	Agent   string `json:"agent,omitempty"`
	Refused string `json:"refused,omitempty"`
}

type agentRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (c *call) full() (*incidentOut, error) {
	id, err := c.id()
	if err != nil {
		return nil, err
	}
	st := c.a.Store
	o := &incidentOut{Steps: []advice{}, Assets: []store.Asset{}, Possible: []possible{}, Agents: []agentRef{}}
	if o.Incident, err = st.Incident(c.ctx, id); err != nil {
		return nil, err
	}
	for _, f := range []func() error{
		func() (err error) {
			o.Items, _, err = st.Alerts(c.ctx, store.AlertFilter{Incident: id}, store.Page{Limit: 200})
			return
		},
		func() (err error) { o.Entities, err = st.Entities(c.ctx, id); return },
		func() (err error) { o.Evidence, err = st.Evidence(c.ctx, "", id, 300); return },
		func() (err error) { o.History, err = st.IncidentHistory(c.ctx, id); return },
		func() (err error) { o.Notes, err = st.Notes(c.ctx, id); return },
		func() (err error) {
			o.Actions, _, err = st.Actions(c.ctx, store.ActionFilter{Incident: id}, store.Page{Limit: 200})
			return
		},
		func() (err error) { o.Related, err = st.Related(c.ctx, id); return },
	} {
		if err := f(); err != nil {
			return nil, err
		}
	}
	set, seen := c.a.Catalog.Set(), map[string]bool{}
	worst := slices.Clone(o.Items) // what matters most comes first
	slices.SortStableFunc(worst, func(a, b store.Alert) int { return cmp.Compare(b.Level, a.Level) })
	for _, a := range worst {
		if r := set.Rule(a.RuleID); r != nil && !seen[a.RuleID] && len(r.Response) > 0 {
			seen[a.RuleID] = true
			o.Steps = append(o.Steps, advice{r.Title, r.Response})
		}
	}
	return o, c.options(o)
}

// options works out which measures fit, and asks the safeguards about them.
func (c *call) options(o *incidentOut) error {
	agents, err := c.a.Store.Agents(c.ctx)
	if err != nil {
		return err
	}
	add := func(kind, target, agent string) error {
		p := possible{Kind: kind, Name: respond.KindByID(kind).Name, Target: target, Agent: agent}
		err := c.a.Respond.Guard(c.ctx, kind, target, agent)
		if ref := (*respond.Refused)(nil); asRefused(err, &ref) {
			p.Refused = ref.Reason
		} else if err != nil {
			return err
		}
		o.Possible = append(o.Possible, p)
		return nil
	}
	n := map[string]int{}
	for _, e := range o.Entities {
		if n[e.Kind]++; n[e.Kind] > 5 {
			continue
		}
		switch e.Kind {
		case "source.ip":
			if !event.Internal(e.Value) {
				if err := add("block_ip", e.Value, ""); err != nil {
					return err
				}
			}
		case "user.name":
			if err := add("suspend_user", e.Value, ""); err != nil {
				return err
			}
		case "host":
			a, err := c.a.Store.AssetByName(c.ctx, e.Value)
			if err == nil {
				a.Inventory = nil
				o.Assets = append(o.Assets, a)
			} else if err != store.ErrNotFound {
				return err
			}
		case "agent":
			for _, ag := range agents {
				if ag.ID != e.Value {
					continue
				}
				o.Agents = append(o.Agents, agentRef{ag.ID, ag.Name})
				if err := add("isolate_host", ag.Name, ag.ID); err != nil {
					return err
				}
			}
		}
	}
	// Processes and users that an agent has seen.
	offered := map[string]bool{}
	for _, e := range o.Evidence {
		if e.Agent == "" {
			continue
		}
		var targets [][2]string
		if pid, start, exe := e.Get("process.pid"), e.Get("process.start"), e.Get("process.executable"); pid != "" && start != "" && exe != "" {
			targets = append(targets, [2]string{"kill_process", pid + " " + start + " " + exe})
		}
		if u := e.Get("user.name"); u != "" && (e.Category == event.Authentication || e.Category == event.Process) && e.Outcome != "failure" {
			targets = append(targets, [2]string{"lock_user", u})
		}
		if e.Action == "malware-found" && e.Get("file.path") != "" {
			targets = append(targets, [2]string{"quarantine_file", e.Get("file.hash.sha256") + " " + e.Get("file.path")})
		}
		for _, t := range targets {
			if key := t[0] + e.Agent + t[1]; !offered[key] && len(offered) < 10 {
				offered[key] = true
				if err := add(t[0], t[1], e.Agent); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (c *call) incident() (any, error) { return c.full() }

func (c *call) changeIncident() (any, error) {
	in, err := read[store.Change](c)
	if err != nil {
		return nil, err
	}
	id, err := c.id()
	if err != nil {
		return nil, err
	}
	if in.Status != nil && !slices.Contains([]string{"new", "investigating", "contained", "closed"}, *in.Status) {
		return nil, invalid("the status is new, investigating, contained or closed")
	}
	if in.Verdict != nil && !slices.Contains([]string{"", "attack", "false_positive", "harmless"}, *in.Verdict) {
		return nil, invalid("the verdict is attack, false_positive, harmless or empty")
	}
	if in.Level != nil && (*in.Level < 0 || *in.Level > 4) {
		return nil, invalid("the severity is a number from 0 to 4")
	}
	if in.Assignee != nil && *in.Assignee != "" {
		if u, err := c.a.Store.UserByName(c.ctx, *in.Assignee); err != nil || u.Disabled {
			return nil, invalid("there is no user called %q", *in.Assignee)
		}
	}
	i, did, err := c.a.Store.ChangeIncident(c.ctx, id, c.who.Name, in)
	if err != nil {
		return nil, err
	}
	if !did {
		return i, nil
	}
	b, _ := json.Marshal(in)
	return i, c.audit("incident.changed", fmt.Sprint(id), string(b))
}

type noteIn struct {
	Text string `json:"text"`
}

func (c *call) addNote() (any, error) {
	in, err := read[noteIn](c)
	if err != nil {
		return nil, err
	}
	id, err := c.id()
	if err != nil {
		return nil, err
	}
	if in.Text = strings.TrimSpace(in.Text); in.Text == "" || len(in.Text) > 10_000 {
		return nil, invalid("a note has 1 to 10,000 characters")
	}
	return nil, c.a.Store.AddNote(c.ctx, id, c.who.Name, in.Text)
}

func (c *call) report() (any, error) {
	if err := c.oneOf("format", "markdown", "json"); err != nil {
		return nil, err
	}
	o, err := c.full()
	if err != nil {
		return nil, err
	}
	if err := c.audit("incident.exported", fmt.Sprint(o.ID), c.q("format")); err != nil {
		return nil, err
	}
	if c.q("format") == "json" {
		b, err := json.MarshalIndent(o, "", "  ")
		return raw{"application/json", fmt.Sprintf("incident-%d.json", o.ID), b}, err
	}
	return raw{"text/markdown; charset=utf-8", fmt.Sprintf("incident-%d.md", o.ID), []byte(o.markdown(c.who.Name, time.Now()))}, nil
}

// cell makes a value harmless inside of a Markdown table. Much of a report was
// written by attackers.
func cell(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	return "`" + strings.NewReplacer("`", "'", "|", "\\|").Replace(event.Clip(s, 300)) + "`"
}

func (o *incidentOut) markdown(by string, now time.Time) string {
	var b strings.Builder
	p := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	ts := func(t time.Time) string {
		if t.IsZero() {
			return "-"
		}
		return t.UTC().Format("2006-01-02 15:04:05")
	}
	or := func(s, d string) string {
		if s == "" {
			return d
		}
		return s
	}
	p("# Incident %d\n", o.ID)
	p("%s\n", cell(o.Title))
	p("Exported by %s on %s UTC. This report contains personal data such as addresses and user names. Share it only with those who need it.\n", cell(by), ts(now))
	p("| | |\n|---|---|")
	p("| Severity | %s |", sigma.Level(o.Level))
	p("| Confidence | %.0f%% |", o.Confidence*100)
	p("| Risk | %d of 100 |", o.Risk)
	p("| Status | %s |", o.Status)
	p("| Verdict | %s |", or(strings.ReplaceAll(o.Verdict, "_", " "), "open"))
	p("| Assigned to | %s |", or(o.Assignee, "nobody"))
	p("| First event | %s UTC |", ts(o.First))
	p("| Last event | %s UTC |", ts(o.Last))
	p("| Events | %d in %d alerts |", o.Incident.Events, o.Alerts)
	p("| Techniques | %s |\n", or(strings.ToUpper(strings.Join(o.Techniques, ", ")), "-"))
	p("## Why this is an incident\n")
	for _, w := range o.Why {
		p("- %s", strings.ReplaceAll(event.Clip(w, 500), "\n", " "))
	}
	p("\n## Alerts\n\n| First (UTC) | Severity | Rule | Events | Reason |\n|---|---|---|---|---|")
	for _, a := range o.Items {
		p("| %s | %s | %s | %d | %s |", ts(a.First), sigma.Level(a.Level), a.RuleID, a.Count, cell(a.Reason))
	}
	p("\n## Who and what takes part\n\n| Kind | Value | First (UTC) | Last (UTC) |\n|---|---|---|---|")
	for _, e := range o.Entities {
		p("| %s | %s | %s | %s |", e.Kind, cell(e.Value), ts(e.First), ts(e.Last))
	}
	intel := false
	for _, a := range o.Items {
		for _, m := range a.Intel {
			if !intel {
				p("\n## Threat intelligence\n\nWhat the sources say is a hint, not a proof.\n")
				intel = true
			}
			j, _ := json.Marshal(m)
			p("- %s", cell(string(j)))
		}
	}
	p("\n## Evidence\n\nThe first %d events, oldest first.\n\n| Time (UTC) | Machine | Source | Original record |\n|---|---|---|---|", min(len(o.Evidence), 50))
	for _, e := range o.Evidence[:min(len(o.Evidence), 50)] {
		p("| %s | %s | %s | %s |", ts(e.Time), cell(e.Host), cell(e.Get("source.ip")), cell(e.Message))
	}
	p("\n## What was done\n\n| Time (UTC) | Who | What | Detail |\n|---|---|---|---|")
	for _, h := range o.History {
		p("| %s | %s | %s | %s |", ts(h.At), cell(h.Actor), h.What, cell(h.Detail))
	}
	for _, a := range o.Actions {
		p("| %s | %s | %s: %s | %s |", ts(a.Requested), cell(a.RequestedBy), a.Kind, a.Status, cell(a.Target+" "+a.Result))
	}
	if len(o.Notes) > 0 {
		p("\n## Notes\n")
		for _, n := range o.Notes {
			p("**%s, %s UTC**\n", cell(n.Author), ts(n.Created))
			for _, l := range strings.Split(n.Text, "\n") {
				p("    %s", l) // as code, so that nothing in it is formatted
			}
			p("")
		}
	}
	if len(o.Steps) > 0 {
		p("\n## Recommended steps\n")
		for _, s := range o.Steps {
			p("%s:\n", s.Rule)
			for _, x := range s.Steps {
				p("- %s", x)
			}
			p("")
		}
	}
	return b.String()
}
