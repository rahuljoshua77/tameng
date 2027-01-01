package brain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"regexp"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/rahuljoshua77/tameng/internal/ai"
	"github.com/rahuljoshua77/tameng/internal/behaviour"
	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/decide"
	"github.com/rahuljoshua77/tameng/internal/heal"
	"github.com/rahuljoshua77/tameng/internal/journal"
	"github.com/rahuljoshua77/tameng/internal/notify"
)

// Config of the brain.
type Config struct {
	Assets     []Asset `json:"assets"`
	KEVLookup  bool    `json:"kev_lookup"` // ask vulnerability.circl.lu which listed CVEs are exploited
	KEVBaseURL string  `json:"kev_base_url"`
	StatePath  string  `json:"-"`
}

// Brain owns incidents and everything that reacts to them.
type Brain struct {
	cfg     Config
	now     core.Clock
	Track   *behaviour.Tracker
	Trust   *decide.Trust
	Enforce *decide.Enforcer
	Patches *heal.Patches
	AI      *ai.Client
	Log     *journal.Journal
	Notify  *notify.Notifier // nil when no webhook is set
	// Forgiven is told about a visitor that was found harmless, so that whoever
	// else holds it lets it go. The gateway sets it before it serves.
	Forgiven func(client string)

	mu        sync.Mutex
	byID      map[string]*Incident
	open      map[string]*Incident // by client
	waves     map[string]map[string]struct{}
	exploited map[string]bool
	aiBoost   map[string]core.Signal // auditor suspicion per client, capped in decide
	n         int
	campaigns map[string]*Campaign
	member    map[string]*Campaign // client, account or address -> campaign
	handed    map[string]Handed    // decoy credential -> who got it
	campaignN int
	exposures map[string]*Exposure
	wake      chan struct{}
	saveEvery time.Duration
}

// New wires the parts together.
func New(cfg Config, now core.Clock, track *behaviour.Tracker, aiClient *ai.Client, log *journal.Journal, benign []string) *Brain {
	return &Brain{cfg: cfg, now: now, Track: track, Trust: decide.NewTrust(now), Enforce: decide.NewEnforcer(now),
		Patches: heal.NewPatches(now, benign), AI: aiClient, Log: log, byID: map[string]*Incident{}, open: map[string]*Incident{},
		waves: map[string]map[string]struct{}{}, exploited: map[string]bool{}, aiBoost: map[string]core.Signal{},
		campaigns: map[string]*Campaign{}, member: map[string]*Campaign{}, handed: map[string]Handed{}, exposures: map[string]*Exposure{}, wake: make(chan struct{}, 1), saveEvery: 20 * time.Second}
}

// Report is one judged request.
type Report struct {
	Ref      string
	Who      decide.Who
	Route    string
	Status   int
	Signals  []core.Signal
	Decision decide.Decision
	Refused  bool
	Leaked   bool // the response carried damage
	Withheld bool // ...and the gateway did not deliver it
	Baited   bool // the answer came from Tameng: a decoy, or "not found"
	Trusted  bool
	Types    map[string]string
	Account  string // as the application reports it, "" when nobody knows
	Personal bool   // the session belongs to one person
	Shared   bool   // others use the address
	Program  string // as it calls itself
	Decoy    string // the decoy credential that was used, if any
}

// answered tells whether the application did something with a suspicious request.
// If it said "not found" or "not allowed", or Tameng answered in its place, the
// attacker got nowhere.
func (r *Report) answered() bool {
	return !r.Refused && !r.Baited && r.Decision.Score >= decide.SlowAt && r.Status > 0 && (r.Status < 400 || r.Status >= 500)
}

// Record files a request under an incident and returns the incident id.
func (b *Brain) Record(r Report) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	in := b.open[r.Who.Client]
	if in == nil || now.Sub(in.Last) > 24*time.Hour {
		b.n++
		in = &Incident{ID: fmt.Sprintf("INC-%05d", b.n), Client: r.Who.Client, Address: r.Who.Address, First: now, Last: now, Status: Open,
			Methods: map[string]int{}, Routes: map[string]int{}, Statuses: map[string]int{}}
		b.byID[in.ID], b.open[r.Who.Client] = in, in
		b.trim()
	}
	in.Last = now
	in.Requests++
	switch {
	case r.Refused:
		in.Refused++
	case r.answered():
		in.Reached++
	}
	if r.Who.Session != "" {
		in.Session = r.Who.Session
	}
	if len(in.Routes) < 40 || in.Routes[r.Route] > 0 {
		in.Routes[r.Route]++
	}
	if r.Status > 0 && !r.Refused {
		in.Statuses[fmt.Sprint(r.Status)]++
	}
	in.Trusted = r.Trusted
	in.absorb(r.Route, r.Ref, r.Signals)
	in.follow(r, now)
	if len(in.Refs) >= 20 {
		in.Refs = in.Refs[1:]
	}
	in.Refs = append(in.Refs, r.Ref)
	if r.Decision.Score >= in.Score && r.Decision.Method != "" {
		in.Score, in.Method = r.Decision.Score, r.Decision.Method
	}
	if in.Method == "" && len(r.Signals) > 0 {
		in.Method, in.Score = r.Signals[0].Method, max(in.Score, r.Decision.Score)
	}
	// Damage counts only together with an attack in the same request; a stack
	// trace on its own is a bug of ours, not somebody's success.
	if r.Leaked {
		for _, s := range r.Signals {
			if s.Family != core.FamResponse && s.Confidence >= decide.ObserveAt {
				in.Succeeded = true
			}
		}
	}
	for _, s := range r.Signals {
		if s.Family == core.FamSignature && s.Confidence >= .6 {
			id := skeleton(s.Method, r.Route, s.Evidence)
			m := b.waves[id]
			if m == nil {
				if len(b.waves) > 5000 {
					b.waves = map[string]map[string]struct{}{}
				}
				m = map[string]struct{}{}
				b.waves[id] = m
			}
			if len(m) < 1000 {
				m[r.Who.Address] = struct{}{}
			}
			if len(m) >= 2 {
				in.Wave = id
			}
			break
		}
	}
	if in.Status == AutoReleased && r.Decision.Score >= decide.DenyAt {
		in.Status, in.Panel, in.Resolved = Open, "", "" // it came back; look again
	}
	c := b.join(in, r, now)
	c.follow(in, r, now)
	b.rank(in)
	b.tell(c)
	b.autoPatch(in, r)
	select {
	case b.wake <- struct{}{}:
	default:
	}
	return in.ID
}

func (b *Brain) rank(in *Incident) {
	in.prioritize(b.cfg.Assets, b.exploited, len(b.waves[in.Wave]))
	b.announce(in)
}

// announce sends one message when an incident first becomes important enough,
// one when it gets more urgent, and one when the attack worked.
func (b *Brain) announce(in *Incident) {
	news := in.Notified == "" || in.Level < in.Notified || in.Succeeded && !in.NotifiedHit
	if in.Status != Open || !news || !b.Notify.Wants(in.Level) {
		return
	}
	in.Notified, in.NotifiedHit = in.Level, in.Succeeded
	m, _ := core.MethodByID(in.Method)
	text := fmt.Sprintf("%s: %s (%s, priority %d)", in.Level, m.Name, in.ID, in.Priority)
	if in.Succeeded {
		text += ". The response shows that the attack worked."
	}
	routes := make([]string, 0, 5)
	for r := range in.Routes {
		if len(routes) < 5 {
			routes = append(routes, r)
		}
	}
	sort.Strings(routes)
	b.Notify.Add(notify.Event{Event: "incident", Time: in.Last.UTC(), Text: text, Incident: in.ID, Level: in.Level, Priority: in.Priority, Method: in.Method,
		Succeeded: in.Succeeded, Requests: in.Requests, Refused: in.Refused, Routes: routes, Why: append([]string(nil), in.Why...)})
}

// trim keeps memory bounded by forgetting the oldest settled incidents.
func (b *Brain) trim() {
	const limit = 3000
	if len(b.byID) <= limit {
		return
	}
	list := make([]*Incident, 0, len(b.byID))
	for _, x := range b.byID {
		list = append(list, x)
	}
	sort.Slice(list, func(i, j int) bool {
		if (list[i].Status == Open) != (list[j].Status == Open) {
			return list[i].Status != Open
		}
		return list[i].Last.Before(list[j].Last)
	})
	// A tenth at once, so that a flood does not sort everything for each new one.
	for _, x := range list[:len(list)-limit*9/10] {
		delete(b.byID, x.ID)
		if b.open[x.Client] == x {
			delete(b.open, x.Client)
		}
	}
}

// autoPatch closes the hole an attack aimed at, without any model: if the
// learned profile says a field is always a number, the patch simply enforces
// that. It starts in shadow like every other patch.
func (b *Brain) autoPatch(in *Incident, r Report) {
	if r.Decision.Score < decide.BlockAt {
		return
	}
	for _, s := range r.Signals {
		if s.Family != core.FamSignature && s.Family != core.FamProtocol {
			continue
		}
		where, _, _ := strings.Cut(s.Where, " ")
		typ := r.Types[where]
		if typ != "int" && typ != "uuid" && typ != "bool" {
			continue
		}
		p, err := b.Patches.Propose(heal.Patch{Route: r.Route, Field: where, Kind: "type", Type: typ, Method: s.Method, Origin: "profile", Incident: in.ID,
			Reason: fmt.Sprintf("normal traffic always sends type %s in this field", typ)}, nil)
		if err == nil {
			in.Patch = p.ID
			b.Log.Add(journal.Entry{Event: "patch", Incident: in.ID, Route: r.Route, Note: p.ID + " created from the profile, state shadow"})
		}
		return
	}
}

// List returns incidents by priority. status "" means all.
func (b *Brain) List(status string, limit int) []Incident {
	b.mu.Lock()
	defer b.mu.Unlock()
	var list []*Incident
	for _, in := range b.byID {
		if status == "" || in.Status == status {
			list = append(list, in)
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Priority != list[j].Priority {
			return list[i].Priority > list[j].Priority
		}
		return list[i].Last.After(list[j].Last)
	})
	if limit > 0 && len(list) > limit {
		list = list[:limit]
	}
	// Only what is returned is copied: requests wait for the lock meanwhile.
	out := make([]Incident, len(list))
	for i, in := range list {
		out[i] = in.clone()
	}
	return out
}

// Counts sums up the incidents for the overview, without copying them: requests
// wait for the same lock. Levels are those of open incidents; campaigns are
// those that Campaigns would list.
func (b *Brain) Counts() (status, levels, methods map[string]int, campaigns int) {
	status, levels, methods = map[string]int{}, map[string]int{"P1": 0, "P2": 0, "P3": 0, "P4": 0}, map[string]int{}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, in := range b.byID {
		status[in.Status]++
		if in.Status == Open {
			levels[in.Level]++
		}
		for m, n := range in.Methods {
			methods[m] += n
		}
	}
	for _, c := range b.campaigns {
		if c.listed() {
			campaigns++
		}
	}
	return
}

// StaffPermit is how long an account may open records of others after an
// operator called that legitimate.
const StaffPermit = 30 * 24 * time.Hour

// Resolve applies an operator's decision. This is the strongest signal the
// system learns from.
func (b *Brain) Resolve(id string, attack bool) error {
	b.mu.Lock()
	in := b.byID[id]
	if in == nil {
		b.mu.Unlock()
		return errors.New("incident not found")
	}
	if in.Resolved == "operator" {
		b.mu.Unlock()
		return errors.New("an operator already decided this incident")
	}
	in.Resolved = "operator"
	rules := in.rules()
	if attack {
		in.Status = Confirmed
	} else {
		in.Status = FalsePositive
	}
	if b.open[in.Client] == in {
		delete(b.open, in.Client)
	}
	if !attack {
		b.leave(in)
	}
	client, address, session, bola := in.Client, in.Address, in.Session, in.Methods["bola"] > 0
	b.mu.Unlock()

	b.Trust.Feedback(rules, attack, 1)
	note := "confirmed as an attack"
	if !attack {
		note = "marked as a false positive; block lifted and rules weakened"
		if bola && session != "" {
			b.Track.Permit(session, b.now().Add(StaffPermit))
			note += "; this account may open other accounts' records for 30 days"
		}
		b.heal(id, client, address, session, "cancelled by the operator")
	}
	b.Log.Add(journal.Entry{Event: "operator", Incident: id, Rules: rules, Note: note})
	return nil
}

// heal undoes everything a wrong detection caused.
func (b *Brain) heal(id, client, address, session, note string) {
	b.Enforce.Release(func(e decide.BlockEntry) bool { return e.Incident == id || e.Key == client })
	b.Track.Forgive(client, address, session)
	if b.Forgiven != nil {
		b.Forgiven(client)
	}
	b.Patches.Reject(func(p heal.Patch) bool { return p.Incident == id }, note)
	b.mu.Lock()
	delete(b.aiBoost, client)
	b.mu.Unlock()
}

// Run processes incidents until ctx ends.
func (b *Brain) Run(ctx context.Context, auditEvery time.Duration) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	// On its own, because an answer of the AI can take minutes.
	saved := make(chan struct{})
	go func() {
		defer close(saved)
		save := time.NewTicker(b.saveEvery)
		defer save.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-save.C:
				b.persist()
			}
		}
	}()
	var audit <-chan time.Time
	if auditEvery > 0 {
		t := time.NewTicker(auditEvery)
		defer t.Stop()
		audit = t.C
	}
	// On its own too, because it asks a service on the internet for each number.
	go func() {
		kev := time.NewTicker(12 * time.Hour)
		defer kev.Stop()
		for {
			survive(func() { b.refreshKEV(ctx) })
			select {
			case <-ctx.Done():
				return
			case <-kev.C:
			}
		}
	}()
	for {
		select {
		case <-ctx.Done():
			<-saved
			b.persist()
			return
		case <-b.wake:
			survive(func() { b.Step(ctx) })
		case <-tick.C:
			survive(func() { b.expire(); b.Step(ctx) })
		case <-audit:
			survive(func() { b.Audit(ctx) })
		}
	}
}

func (b *Brain) persist() {
	survive(func() {
		if err := b.Save(); err != nil {
			slog.Error("state could not be saved", "error", err)
		}
	})
}

// survive keeps a bug in background work from ending the whole process, which
// would take the protected site down with it.
func survive(f func()) {
	defer func() {
		if e := recover(); e != nil {
			slog.Error("background work failed", "error", fmt.Sprint(e), "stack", string(debug.Stack()))
		}
	}()
	f()
}

func (b *Brain) expire() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, in := range b.byID {
		if in.Status == Open && b.now().Sub(in.Last) > 24*time.Hour {
			in.Status = Closed
			if b.open[in.Client] == in {
				delete(b.open, in.Client)
			}
		}
	}
}

// next picks the most important incident whose picture changed since the panel
// last saw it.
func (b *Brain) next() *Incident {
	b.mu.Lock()
	defer b.mu.Unlock()
	var best *Incident
	picture := func(in *Incident) string {
		return fmt.Sprintf("%s|%d|%v|%d", in.Method, len(in.Findings), in.Succeeded, int(in.Score*10))
	}
	for _, in := range b.byID {
		// The cheap questions first: this runs under the lock that requests need.
		if in.Status != Open || in.Score < decide.ObserveAt || in.Looks >= maxLooks ||
			best != nil && in.Priority <= best.Priority || b.now().Sub(in.askedAt) < 30*time.Second {
			continue
		}
		if in.askedState != picture(in) {
			best = in
		}
	}
	if best == nil {
		return nil
	}
	best.askedState = picture(best)
	best.askedAt = b.now()
	best.Looks++
	c := best.clone()
	return &c
}

// Step consults the panel about one incident, most important first.
func (b *Brain) Step(ctx context.Context) {
	if !b.AI.Ready() {
		return
	}
	in := b.next()
	if in == nil {
		return
	}
	d := in.dossier()
	first, err := b.AI.Triage(ctx, d)
	if err != nil {
		if noCall(err) {
			b.mu.Lock()
			if x := b.byID[in.ID]; x != nil {
				x.Looks-- // nobody was asked, so it is not one of the looks
			}
			b.mu.Unlock()
		}
		b.aiFailed(in.ID, err)
		return
	}
	second, err := b.AI.Skeptic(ctx, d)
	if err != nil {
		b.Apply(ctx, in.ID, first, nil)
		b.aiFailed(in.ID, err)
		return
	}
	b.Apply(ctx, in.ID, first, &second)
}

func (b *Brain) aiFailed(id string, err error) {
	b.mu.Lock()
	if in := b.byID[id]; in != nil {
		in.askedState = "" // retry later; askedAt still spaces the attempts
	}
	b.mu.Unlock()
	if !noCall(err) {
		slog.Warn("the AI could not judge the incident, the decision of the rules stands", "incident", id, "error", err)
	}
}

// noCall tells whether the AI was not reached at all.
func noCall(err error) bool {
	return errors.Is(err, ai.ErrRate) || errors.Is(err, ai.ErrOpen) || errors.Is(err, ai.ErrBudget)
}

const (
	panelSure = .8
	// An attacker can change the picture of an incident at will, and each change
	// would ask the models again until they once get it wrong. So the number of
	// opinions is limited, and what counts is the worst one so far.
	maxLooks = 6
)

// Apply is the only place where AI opinions have consequences, and what they
// can do is fixed here:
//
//   - Escalate only when both models agree AND the rules already scored the
//     incident at least 0.6. AI alone never blocks anyone.
//   - Release only when both agree it is harmless, nothing decisive was found,
//     nothing leaked, and the traffic did not try to talk to the AI. This works
//     once: an incident that comes back, or that a model once called an attack,
//     waits for a person.
//   - Any disagreement goes to a person and changes nothing.
func (b *Brain) Apply(ctx context.Context, id string, first ai.Verdict, second *ai.Verdict) {
	now := b.now()
	b.mu.Lock()
	in := b.byID[id]
	if in == nil || in.Status != Open {
		b.mu.Unlock()
		return
	}
	in.Triage, in.Skeptic, in.Panel = opinion(first, now), nil, "split"
	if second != nil {
		in.Skeptic = opinion(*second, now)
		if first.Verdict == second.Verdict && first.Confidence >= panelSure && second.Confidence >= panelSure {
			switch first.Verdict {
			case "malicious":
				in.Panel = "agreed_malicious"
			case "benign":
				in.Panel = "agreed_benign"
			}
		}
	} else {
		in.Panel = ""
	}
	in.Accused = in.Accused || first.Verdict == "malicious" || second != nil && second.Verdict == "malicious"
	b.rank(in)
	rules := in.rules()
	who := decide.Who{Client: in.Client, Session: in.Session, Address: in.Address}
	escalate := in.Panel == "agreed_malicious" && in.Score >= decide.SlowAt
	release := in.Panel == "agreed_benign" && !in.decisive() && !in.Succeeded && !in.Injection && !in.Accused && !in.Released
	needPatch := escalate && in.Patch == "" && in.Score >= decide.DenyAt
	method, score, panel := in.Method, in.Score, in.Panel
	c, ref := in.clone(), ""
	if len(c.Refs) > 0 {
		ref = c.Refs[len(c.Refs)-1]
	}
	if escalate {
		in.Status, in.Resolved = Confirmed, "AI panel"
		delete(b.open, in.Client)
	}
	if release {
		in.Status, in.Resolved, in.Released = AutoReleased, "AI panel", true
		b.leave(in)
	}
	b.mu.Unlock()

	b.Log.Add(journal.Entry{Event: "verdict", Incident: id, Method: method, Score: score, Note: "panel: " + panel})
	switch {
	case escalate:
		b.Trust.Feedback(rules, true, .25)
		if b.Enforce.Check(who.Client) == nil {
			b.Enforce.Add(who, decide.BlockEntry{Method: method, Reason: "the rules and both AI models agree", Incident: id, Ref: ref, Rules: rules})
			b.Track.Cool(who.Client, who.Session)
		}
		if needPatch {
			b.propose(ctx, c)
		}
	case release:
		// The opinion counts for this incident only. Eight wrong ones would
		// otherwise switch a rule off for the whole site.
		b.heal(id, who.Client, who.Address, who.Session, "the AI panel judged it harmless")
	}
}

// propose asks the author model for a pattern and hands it to the vetting in
// package heal, which decides.
func (b *Brain) propose(ctx context.Context, in Incident) {
	switch in.Method {
	case "bola", "bfla", "credential-attack", "content-discovery", "race", "rate-burst", "param-mining":
		return // not a payload problem; a pattern would only hurt users
	}
	idea, model, err := b.AI.Author(ctx, in.dossier())
	if err != nil || !idea.Possible {
		return
	}
	var evidence []string
	for _, f := range in.Findings {
		if f.Where == idea.Field {
			evidence = append(evidence, f.Evidence)
		}
	}
	p, err := b.Patches.Propose(heal.Patch{Route: idea.Route, Field: idea.Field, Kind: "regex", Pattern: idea.Pattern, Method: in.Method, Origin: "ai", Incident: in.ID,
		Reason: idea.Reason + " (" + model + ")"}, evidence)
	note := p.ID + " proposed by the AI, state shadow"
	if err != nil {
		note = "patch proposed by the AI was rejected: " + err.Error()
	}
	b.Log.Add(journal.Entry{Event: "patch", Incident: in.ID, Route: idea.Route, Note: note})
	if err == nil {
		b.mu.Lock()
		if x := b.byID[in.ID]; x != nil {
			x.Patch = p.ID
		}
		b.mu.Unlock()
	}
}

// Audit hunts false negatives: actors that stayed under every threshold are
// shown to a model as counts. Its suspicion becomes one capped signal that can
// raise attention but cannot refuse a request.
func (b *Brain) Audit(ctx context.Context) {
	if !b.AI.Ready() {
		return
	}
	quiet := b.Track.Quiet(25)
	if len(quiet) == 0 {
		return
	}
	found, err := b.AI.Audit(ctx, quiet)
	if err != nil {
		return
	}
	known := map[string]bool{}
	for _, q := range quiet {
		known[q.Actor] = true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.aiBoost) > 10000 {
		b.aiBoost = map[string]core.Signal{}
	}
	for _, f := range found {
		if !known[f.Actor] || f.Suspicion < .5 {
			continue
		}
		if _, ok := core.MethodByID(f.Method); !ok {
			f.Method = "content-discovery"
		}
		b.aiBoost[f.Actor] = core.Signal{Rule: "ai.auditor", Method: f.Method, Family: core.FamAI, Confidence: min(.5, f.Suspicion/2+.1), Where: "actor", Evidence: core.Evidence(f.Reason)}
		b.Log.Add(journal.Entry{Event: "system", Client: f.Actor, Method: f.Method, Note: "the AI auditor suspects this visitor: " + f.Reason})
	}
}

// --- KEV

var reCVE = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// refreshKEV asks the public Vulnerability-Lookup service which of the
// operator's listed CVEs are known to be exploited. Only CVE ids leave the
// machine.
func (b *Brain) refreshKEV(ctx context.Context) {
	if !b.cfg.KEVLookup {
		return
	}
	base := strings.TrimRight(b.cfg.KEVBaseURL, "/")
	if base == "" {
		base = "https://vulnerability.circl.lu"
	}
	client := &http.Client{Timeout: 15 * time.Second}
	for _, a := range b.cfg.Assets {
		for _, id := range a.CVEs {
			if !reCVE.MatchString(id) {
				slog.Warn("not a CVE number, skipped", "id", id)
				continue
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/kev?per_page=1&vuln_id="+id, nil)
			if err != nil {
				continue
			}
			resp, err := client.Do(req)
			if err != nil {
				slog.Warn("KEV could not be checked", "id", id, "error", err)
				continue
			}
			var r struct {
				Data []struct {
					Status struct {
						Exploited bool `json:"exploited"`
					} `json:"status"`
				} `json:"data"`
			}
			err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r)
			resp.Body.Close()
			if err != nil || resp.StatusCode != http.StatusOK {
				slog.Warn("KEV could not be checked", "id", id, "status", resp.StatusCode)
				continue
			}
			b.mu.Lock()
			b.exploited[id] = len(r.Data) > 0 && r.Data[0].Status.Exploited
			b.mu.Unlock()
		}
	}
}

// --- persistence

type state struct {
	Incidents []Incident                  `json:"incidents"`
	Blocks    []decide.BlockEntry         `json:"blocks"`
	Memory    decide.Memory               `json:"memory"`
	Trust     map[string]decide.RuleTrust `json:"trust"`
	Patches   []heal.Patch                `json:"patches"`
	Staff     map[string]time.Time        `json:"staff,omitempty"`
	N         int                         `json:"n"`
	Campaigns []Campaign                  `json:"campaigns,omitempty"`
	CampaignN int                         `json:"campaign_n,omitempty"`
	Handed    map[string]Handed           `json:"handed,omitempty"`
	Exposures []Exposure                  `json:"exposures,omitempty"`
}

// Save writes state atomically. It holds pseudonyms and redacted text only.
func (b *Brain) Save() error {
	if b.cfg.StatePath == "" {
		return nil
	}
	b.mu.Lock()
	n, cn, handed, list := b.n, b.campaignN, maps.Clone(b.handed), make([]Campaign, 0, len(b.campaigns))
	for _, c := range b.campaigns {
		list = append(list, c.clone())
	}
	b.mu.Unlock()
	raw, err := json.Marshal(state{Incidents: b.List("", 1500), Blocks: b.Enforce.List(), Memory: b.Enforce.Remember(), Trust: b.Trust.Snapshot(), Patches: b.Patches.List(), Staff: b.Track.Staff(), N: n, Campaigns: list, CampaignN: cn, Handed: handed, Exposures: b.Exposures()})
	if err != nil {
		return err
	}
	return core.WriteFile(b.cfg.StatePath, raw)
}

// Load restores state. A damaged file is set aside, not fatal: the gateway must
// come up.
func (b *Brain) Load() error {
	raw, err := os.ReadFile(b.cfg.StatePath)
	if errors.Is(err, os.ErrNotExist) || b.cfg.StatePath == "" {
		return nil
	}
	if err != nil {
		return err
	}
	var s state
	if err := json.Unmarshal(raw, &s); err != nil {
		aside := b.cfg.StatePath + ".corrupt"
		_ = os.Rename(b.cfg.StatePath, aside)
		return fmt.Errorf("damaged state moved to %s, starting empty: %w", aside, err)
	}
	b.Enforce.Recall(s.Memory)
	b.Enforce.Load(s.Blocks)
	b.Trust.Load(s.Trust)
	b.Patches.Load(s.Patches)
	b.Track.LoadStaff(s.Staff)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.n = s.N
	b.loadCampaigns(s.Campaigns, s.Handed, s.CampaignN)
	for i := range s.Exposures {
		b.exposures[s.Exposures[i].ID] = &s.Exposures[i]
	}
	for i := range s.Incidents {
		in := &s.Incidents[i]
		b.byID[in.ID] = in
		if in.Status == Open {
			b.open[in.Client] = in
		}
	}
	return nil
}
