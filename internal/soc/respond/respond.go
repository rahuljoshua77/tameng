// Package respond carries out measures against attacks, and makes sure that
// they do not become an attack themselves.
//
// Three things can go wrong with an automatic answer: it hits somebody
// innocent, it locks out the people who have to repair it, or an attacker uses
// it on purpose against others. Every measure therefore passes the same checks,
// whoever asks for it, and an automatic one passes more of them. Whatever
// cannot be undone waits for a person.
package respond

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/event"
	"github.com/rahuljoshua77/tameng/internal/soc/sigma"
	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

// Kind is a type of measure.
type Kind struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	About     string `json:"about"`
	Target    string `json:"target"` // ip, network, user, session, host, process, file or text
	Where     string `json:"where"`  // list, agent or webhook
	Undo      bool   `json:"undo"`
	Automatic bool   `json:"automatic"` // may a policy do it without a person
}

// Kinds lists all measures.
var Kinds = []Kind{
	{"block_ip", "Block an address", "Puts the address on the list that gateways, firewalls, reverse proxies and agents fetch.", "ip", "list", true, true},
	{"block_network", "Block a network", "The same for a whole network.", "network", "list", true, false},
	{"suspend_user", "Suspend an account", "Puts the account on the list that applications fetch. They have to refuse it themselves.", "user", "list", true, false},
	{"revoke_session", "End a session", "Puts a session on the list that applications fetch. They have to end it themselves.", "session", "list", false, false},
	{"lock_user", "Lock a user on a machine", "The agent locks the user of the operating system and ends its sessions.", "user", "agent", true, false},
	{"kill_process", "Stop a process", "The agent stops a process, if number, program and start time still fit.", "process", "agent", false, false},
	{"isolate_host", "Isolate a machine", "The agent allows connections to the Tameng server only.", "host", "agent", true, false},
	{"quarantine_file", "Put a file into quarantine", "The agent moves a file away that it has found to be malicious, if its content is still the same.", "file", "agent", true, false},
	{"webhook", "Call a webhook", "Sends the incident to a channel of the kind webhook, for anything else that should happen.", "text", "webhook", false, true},
}

// Once lists the measures that happen once and leave nothing that would have to
// end or be taken back.
func Once() (out []string) {
	for _, k := range Kinds {
		if !k.Undo && k.Where != "list" {
			out = append(out, k.ID)
		}
	}
	return out
}

// KindByID finds a kind of measure.
func KindByID(id string) *Kind {
	for i := range Kinds {
		if Kinds[i].ID == id {
			return &Kinds[i]
		}
	}
	return nil
}

// Spec is the content of a policy.
type Spec struct {
	Rules         []string `json:"rules"` // identifiers, with * as wildcard; empty means all
	MinLevel      string   `json:"min_level"`
	MinConfidence float64  `json:"min_confidence"`
	Action        string   `json:"action"`
	Minutes       int      `json:"minutes"`
	MaxPerHour    int      `json:"max_per_hour"`
	Channel       int64    `json:"channel,omitempty"`
}

// Limits for measures without a person.
const (
	maxAutomatic   = 24 * time.Hour
	proposalsLast  = 24 * time.Hour
	agentPatience  = 10 * time.Minute
	sharedUsers    = 3
	lowConfidence  = .75
	manualLongest  = 365 * 24 * time.Hour
	activeAutoMost = 5000
)

// CheckPolicy refuses a policy that is wrong or too dangerous.
func CheckPolicy(p store.Policy) (Spec, error) {
	var s Spec
	if strings.TrimSpace(p.Name) == "" || len(p.Name) > 80 {
		return s, errors.New("a policy needs a name of up to 80 characters")
	}
	d := json.NewDecoder(bytes.NewReader(p.Spec))
	d.DisallowUnknownFields() // a misspelt limit would be no limit
	if err := d.Decode(&s); err != nil {
		return s, fmt.Errorf("the content of the policy is not valid: %w", err)
	}
	k := KindByID(s.Action)
	if k == nil {
		return s, fmt.Errorf("there is no measure called %q", s.Action)
	}
	// An alert names an address, a user or a machine. A policy for anything else
	// would be saved and then never do anything. One that is off is let through,
	// so that an old one can still be switched off.
	if p.Enabled && !slices.Contains([]string{"ip", "user", "host", "text"}, k.Target) {
		return s, fmt.Errorf("%q cannot be the measure of a policy, because an alert does not name what it would act on; ask for it from the incident", k.Name)
	}
	l, ok := sigma.ParseLevel(s.MinLevel)
	if !ok {
		return s, fmt.Errorf("%q is not a severity", s.MinLevel)
	}
	if s.MinConfidence < 0 || s.MinConfidence > .99 {
		return s, errors.New("the confidence lies between 0 and 0.99")
	}
	if k.Undo && (s.Minutes < 1 || s.Minutes > 7*24*60) {
		return s, errors.New("a policy needs a duration between a minute and seven days")
	}
	if s.MaxPerHour < 1 || s.MaxPerHour > 1000 {
		return s, errors.New("a policy needs a limit between 1 and 1000 measures an hour")
	}
	if s.Action == "webhook" && s.Channel == 0 {
		return s, errors.New("choose the channel that is to be called")
	}
	for _, r := range s.Rules {
		if _, err := path.Match(r, "x"); err != nil {
			return s, fmt.Errorf("%q is not a pattern", r)
		}
	}
	switch p.Mode {
	case "propose":
	case "automatic":
		if !k.Automatic {
			return s, fmt.Errorf("%q always needs the approval of a person", k.Name)
		}
		if l < sigma.Medium || s.MinConfidence < lowConfidence {
			return s, fmt.Errorf("without approval a policy needs at least medium severity and a confidence of %.2f", lowConfidence)
		}
		if k.Undo && time.Duration(s.Minutes)*time.Minute > maxAutomatic {
			return s, errors.New("without approval a measure ends after 24 hours at the latest")
		}
	default:
		return s, errors.New("the mode is propose or automatic")
	}
	return s, nil
}

// Manager decides about measures and carries them out.
type Manager struct {
	st    *store.Store
	hooks *http.Client
	never []netip.Prefix // networks of the operator that are never blocked
	link  string
	own   func() []netip.Addr
	dry   atomic.Bool
	queue chan int64
	wake  chan struct{}
	call  chan struct{}                   // the same for webhooks
	known atomic.Pointer[[]store.Channel] // for messages when the database does not answer
}

// Options are what the server knows and a policy cannot change.
type Options struct {
	Never     []netip.Prefix // trusted networks
	Client    *http.Client   // for webhooks
	PublicURL string
	Own       func() []netip.Addr // addresses of the server itself
}

// NewManager prepares the response.
func NewManager(st *store.Store, o Options) *Manager {
	return &Manager{st: st, hooks: o.Client, never: o.Never, link: strings.TrimRight(o.PublicURL, "/"), own: o.Own, queue: make(chan int64, 1000), wake: make(chan struct{}, 1), call: make(chan struct{}, 1)}
}

// Pause stops all automatic measures, or allows them again. Proposals are still
// made.
func (m *Manager) Pause(on bool) { m.dry.Store(on) }

// Paused says whether automatic measures are stopped.
func (m *Manager) Paused() bool { return m.dry.Load() }

// Refused explains why a measure is not possible.
type Refused struct{ Reason string }

func (r *Refused) Error() string { return r.Reason }

func refuse(f string, a ...any) error { return &Refused{fmt.Sprintf(f, a...)} }

var fileTarget = regexp.MustCompile(`^[0-9a-f]{64} (?:/|[A-Za-z]:\\)[^\x00\r\n]+$`)

// Clean brings a target into one form.
func Clean(kind, target string) (string, error) {
	k := KindByID(kind)
	if k == nil {
		return "", refuse("there is no measure called %q", kind)
	}
	target = strings.TrimSpace(target)
	switch k.Target {
	case "ip":
		ip := event.Address(target)
		if ip == "" {
			return "", refuse("%q is not an address", event.Clip(target, 60))
		}
		return ip, nil
	case "network":
		p, err := netip.ParsePrefix(target)
		if err != nil {
			return "", refuse("%q is not a network such as 203.0.113.0/24", event.Clip(target, 60))
		}
		p = p.Masked()
		if a := p.Addr(); (a.Is4() && p.Bits() < 16) || (a.Is6() && p.Bits() < 32) {
			return "", refuse("a network of this size contains too many people; /16 and /32 are the largest that can be blocked")
		}
		return p.String(), nil
	case "file":
		if !fileTarget.MatchString(target) || len(target) > 2000 {
			return "", refuse("the target is a checksum and the path of the file")
		}
		return target, nil
	}
	if target == "" || len(target) > 300 || strings.ContainsAny(target, "\x00\r\n") {
		return "", refuse("the target is missing or not valid")
	}
	return target, nil
}

// Guard says why a measure must not be taken, whoever asks for it.
func (m *Manager) Guard(ctx context.Context, kind, target, agent string) error {
	k := KindByID(kind)
	if k == nil {
		return refuse("there is no measure called %q", kind)
	}
	allowed, err := m.st.Allowlist(ctx)
	if err != nil {
		return err
	}
	switch k.Target {
	case "ip", "network":
		var p netip.Prefix
		if a, err := netip.ParseAddr(target); err == nil {
			p = netip.PrefixFrom(a, a.BitLen())
		} else if p, err = netip.ParsePrefix(target); err != nil {
			return refuse("%q is not an address", event.Clip(target, 60))
		}
		if event.Internal(p.Addr().String()) || !p.Addr().IsGlobalUnicast() {
			return refuse("%s belongs to the own network", target)
		}
		if err := m.shielded(allowed, k, target, ""); err != nil {
			return err
		}
		if m.own != nil {
			for _, a := range m.own() {
				if p.Contains(a) {
					return refuse("%s is this server", target)
				}
			}
		}
		agents, err := m.st.Agents(ctx)
		if err != nil {
			return err
		}
		for _, x := range agents {
			if a, err := netip.ParseAddr(x.IP); err == nil && p.Contains(a) && !x.Disabled {
				return refuse("%s is the address of the agent %s", target, x.Name)
			}
		}
		logins, err := m.st.RecentLogins(ctx, time.Now().Add(-24*time.Hour))
		if err != nil {
			return err
		}
		for _, l := range logins {
			if a, err := netip.ParseAddr(l); err == nil && p.Contains(a.Unmap()) {
				return refuse("somebody has used this dashboard from %s within the last day", l)
			}
		}
	case "user":
		if err := m.shielded(allowed, k, target, ""); err != nil {
			return err
		}
	}
	if k.Where == "agent" {
		a, err := m.st.Agent(ctx, agent)
		if errors.Is(err, store.ErrNotFound) {
			return refuse("this needs the agent of the machine")
		} else if err != nil {
			return err
		}
		if err := m.shielded(allowed, k, target, a.Name); err != nil {
			return err
		}
		if a.Disabled {
			return refuse("the agent of %s is disabled", a.Name)
		}
		if !slices.Contains(a.Capabilities, kind) {
			return refuse("the configuration of the agent on %s does not allow %s", a.Name, kind)
		}
		if kind == "lock_user" && slices.Contains([]string{"root", "administrator", "system"}, strings.ToLower(target)) {
			return refuse("locking %s could make the machine unusable", target)
		}
	}
	return nil
}

// shielded says what the operator has done to protect a target.
func (m *Manager) shielded(allowed []store.Allowed, k *Kind, target, host string) error {
	switch p, err := prefix(target); {
	case (k.Target == "ip" || k.Target == "network") && err == nil:
		for _, n := range m.never {
			if n.Overlaps(p) {
				return refuse("%s is in %s, which the configuration protects", target, n)
			}
		}
		for _, a := range allowed {
			if n, err := prefix(a.Value); a.Kind == "network" && err == nil && n.Overlaps(p) {
				return refuse("%s is on the list of protected targets: %s", target, a.Reason)
			}
		}
	case k.Target == "user":
		for _, a := range allowed {
			if a.Kind == "user" && strings.EqualFold(a.Value, target) {
				return refuse("the account %s is protected: %s", target, a.Reason)
			}
		}
	}
	for _, a := range allowed {
		if a.Kind == "host" && host != "" && strings.EqualFold(a.Value, host) {
			return refuse("the machine %s is protected: %s", host, a.Reason)
		}
	}
	return nil
}

// Release ends the measures that hit something that is protected by now. Who
// protects an address often does so because it is blocked at the moment.
func (m *Manager) Release(ctx context.Context, by string, log ...Log) (ended []int64, err error) {
	allowed, err := m.st.Allowlist(ctx)
	if err != nil {
		return nil, err
	}
	agents, err := m.st.Agents(ctx)
	if err != nil {
		return nil, err
	}
	hosts := map[string]string{}
	for _, a := range agents {
		hosts[a.ID] = a.Name
	}
	var hit []int64
	for after := int64(0); ; {
		l, err := m.st.DoneActions(ctx, after)
		if err != nil {
			return nil, err
		}
		if len(l) == 0 {
			break
		}
		for _, a := range l {
			after = a.ID
			if k := KindByID(a.Kind); k != nil && k.Undo && m.shielded(allowed, k, a.Target, hosts[a.Agent]) != nil {
				hit = append(hit, a.ID)
			}
		}
	}
	for _, id := range hit {
		if _, err := m.Undo(ctx, id, by, log...); err != nil {
			if c := (*store.Conflict)(nil); errors.As(err, &c) {
				continue // it has ended by itself in the meantime
			}
			return ended, err
		}
		ended = append(ended, id)
	}
	if len(ended) > 0 {
		m.poke()
	}
	return ended, nil
}

func prefix(v string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(v); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	return netip.ParsePrefix(v)
}

// GuardAutomatic adds what must hold when no person has looked at it.
func (m *Manager) GuardAutomatic(ctx context.Context, i store.Incident, kind, target string) error {
	if KindByID(kind).Target != "ip" {
		return nil
	}
	alerts, _, err := m.st.Alerts(ctx, store.AlertFilter{Incident: i.ID}, store.Page{Limit: 500})
	if err != nil {
		return err
	}
	// What a feed says counts for nothing here.
	best := 0.0
	for _, a := range alerts {
		if a.Src == target && !strings.HasPrefix(a.RuleID, "intel-") {
			best = max(best, a.Confidence)
		}
	}
	if best < .6 {
		return refuse("nothing but threat intelligence, or only weak evidence, speaks against %s", target)
	}
	// A sender can write any address into a single packet. Only a connection that
	// came about, as for a login or a web request, proves who it was.
	evidence, err := m.st.Evidence(ctx, "", i.ID, 300)
	if err != nil {
		return err
	}
	real := false
	for _, e := range evidence {
		if e.Get("source.ip") == target && (e.Category == event.Web || e.Category == event.Authentication || e.Category == event.Database || e.Category == event.Network && e.Outcome == "success") {
			real = true
			break
		}
	}
	if !real {
		return refuse("no complete connection was seen from %s, so the address may be forged", target)
	}
	// Mobile carriers and offices hide many people behind one address.
	users, err := m.st.TopValues(ctx, store.EventFilter{From: time.Now().Add(-24 * time.Hour), Src: target, Action: "login", Outcome: "success"}, "user.name", sharedUsers)
	if err != nil {
		return err
	}
	if len(users) >= sharedUsers {
		return refuse("at least %d different users have logged in from %s within a day, so many people share it", sharedUsers, target)
	}
	return nil
}

// Request is what somebody wants to be done.
type Request struct {
	Kind, Target, Agent, Reason string
	Incident                    int64
	Policy                      int64
	For                         time.Duration // 0 = until somebody ends it
	Params                      json.RawMessage
	By                          string
	Approved                    bool // the one who asks may also decide
}

// Log makes the entry of the audit log about a measure from what has become of
// it. The entry is stored together with the change.
type Log = func(store.Action) store.Entry

// Ask checks a request and stores it, either as a proposal or ready to run.
func (m *Manager) Ask(ctx context.Context, r Request, log ...Log) (store.Action, error) {
	target, err := Clean(r.Kind, r.Target)
	if err != nil {
		return store.Action{}, err
	}
	if r.Reason = strings.TrimSpace(r.Reason); r.Reason == "" || len(r.Reason) > 500 {
		return store.Action{}, refuse("say in up to 500 characters why this is needed")
	}
	if r.For < 0 || r.For > manualLongest {
		return store.Action{}, refuse("a measure lasts a year at most")
	}
	if err := m.Guard(ctx, r.Kind, target, r.Agent); err != nil {
		return store.Action{}, err
	}
	now := time.Now()
	a := store.Action{IncidentID: r.Incident, PolicyID: r.Policy, Kind: r.Kind, Target: target, Agent: r.Agent, Params: r.Params, Reason: r.Reason, Status: "proposed", RequestedBy: r.By, Requested: now}
	if r.For > 0 && KindByID(r.Kind).Undo {
		// The clock starts when the measure is carried out; until then this is a
		// duration, kept with the parameters.
		a.Params = withMinutes(a.Params, r.For)
	}
	if r.Approved {
		a.Status, a.DecidedBy, a.Decided = "queued", r.By, now
	}
	id, err := m.st.AddAction(ctx, a, log...)
	if errors.Is(err, store.ErrExists) && r.Approved {
		return m.takeOver(ctx, a, log)
	}
	if err != nil {
		return a, err
	}
	m.poke()
	return m.st.Action(ctx, id)
}

// takeOver carries out a proposal that waits for the very measure which
// somebody has now decided on.
func (m *Manager) takeOver(ctx context.Context, a store.Action, log []Log) (store.Action, error) {
	open, _, err := m.st.Actions(ctx, store.ActionFilter{Status: "proposed", Kind: a.Kind, Incident: a.IncidentID}, store.Page{Limit: 100})
	if err != nil {
		return a, err
	}
	for _, o := range open {
		if o.Target != a.Target || o.Agent != a.Agent {
			continue
		}
		o, err = m.st.MoveAction(ctx, o.ID, []string{"proposed"}, "queued", a.DecidedBy, "", func(x *store.Action) {
			x.Reason, x.Params = a.Reason, a.Params
		}, log...)
		if err == nil {
			m.poke()
		}
		return o, err
	}
	return a, store.ErrExists // it runs already
}

func withMinutes(p json.RawMessage, d time.Duration) json.RawMessage {
	v := map[string]any{}
	_ = json.Unmarshal(p, &v) // nothing in it is as good as no parameters
	if v == nil {
		v = map[string]any{}
	}
	v["minutes"] = max(1, int(d/time.Minute))
	b, _ := json.Marshal(v)
	return b
}

func until(a store.Action, now time.Time) time.Time {
	var p struct {
		Minutes int `json:"minutes"`
	}
	if json.Unmarshal(a.Params, &p) != nil || p.Minutes <= 0 {
		return time.Time{}
	}
	return now.Add(time.Duration(p.Minutes) * time.Minute)
}

// Approve lets a proposal run. The checks are repeated, because the world may
// have changed since it was made.
func (m *Manager) Approve(ctx context.Context, id int64, by, note string, log ...Log) (store.Action, error) {
	a, err := m.st.Action(ctx, id)
	if err != nil {
		return a, err
	}
	if err := m.Guard(ctx, a.Kind, a.Target, a.Agent); err != nil {
		return a, err
	}
	a, err = m.st.MoveAction(ctx, id, []string{"proposed"}, "queued", by, note, nil, log...)
	if err == nil {
		m.poke()
	}
	return a, err
}

// Reject ends a proposal.
func (m *Manager) Reject(ctx context.Context, id int64, by, reason string, log ...Log) (store.Action, error) {
	return m.st.MoveAction(ctx, id, []string{"proposed"}, "rejected", by, reason, nil, log...)
}

// Undo takes a measure back.
func (m *Manager) Undo(ctx context.Context, id int64, by string, log ...Log) (store.Action, error) {
	a, err := m.st.Action(ctx, id)
	if err != nil {
		return a, err
	}
	k := KindByID(a.Kind)
	if k == nil || !k.Undo {
		return a, refuse("this measure cannot be taken back")
	}
	if k.Where != "agent" {
		return m.st.TakeBack(ctx, id, decisionKind(a.Kind), by, log...)
	}
	switch why, err := m.st.Another(ctx, a); {
	case err == nil: // the machine keeps doing it for somebody else
		return m.st.MoveAction(ctx, id, []string{"done"}, "undone", by, "taken back by "+by+"; "+why, nil, log...)
	case !errors.Is(err, store.ErrNotFound):
		return a, err
	}
	return m.st.MoveAction(ctx, id, []string{"done"}, "undoing", by, "", func(a *store.Action) { a.Attempts = 0 }, log...)
}

func decisionKind(kind string) string {
	return map[string]string{"block_ip": "ip", "block_network": "network", "suspend_user": "user", "revoke_session": "session"}[kind]
}

func (m *Manager) poke() {
	for _, c := range []chan struct{}{m.wake, m.call} {
		select {
		case c <- struct{}{}:
		default:
		}
	}
}

// Consider lets the policies look at an incident. It never waits: when too much
// happens at once, the regular round catches up.
func (m *Manager) Consider(incident int64) {
	select {
	case m.queue <- incident:
	default:
	}
}

// Run works until the context ends.
func (m *Manager) Run(ctx context.Context) {
	if l, err := m.Release(ctx, "tameng"); err != nil {
		slog.Error("measures against protected targets could not be ended", "error", err)
	} else if len(l) > 0 {
		slog.Info("measures were ended, because the configuration protects their targets now", "measures", l)
	}
	m.CatchUp(ctx, time.Hour)
	m.remind(ctx, time.Hour)
	// A webhook that hangs must not hold back a block or its end, so they are
	// called apart from everything else.
	hooks := make(chan struct{})
	defer func() { <-hooks }()
	go func() {
		defer close(hooks)
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-m.call:
			case <-t.C:
			}
			if err := m.webhooks(ctx, time.Now()); err != nil && ctx.Err() == nil {
				slog.Error("a webhook could not be processed", "error", err)
			}
		}
	}()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for n := 0; ; n++ {
		select {
		case <-ctx.Done():
			return
		case id := <-m.queue:
			if err := m.apply(ctx, id); err != nil && ctx.Err() == nil {
				slog.Error("the policies could not be applied", "incident", id, "error", err)
			}
			continue
		case <-m.wake:
		case <-t.C:
		}
		if err := m.step(ctx, time.Now()); err != nil && ctx.Err() == nil {
			slog.Error("a measure could not be processed", "error", err)
		}
		if n%150 == 149 {
			m.CatchUp(ctx, 15*time.Minute)
		}
	}
}

// CatchUp looks again at incidents that changed recently.
func (m *Manager) CatchUp(ctx context.Context, within time.Duration) {
	list, _, err := m.st.Incidents(ctx, store.IncidentFilter{Status: "open", From: time.Now().Add(-within)}, store.Page{Limit: 500})
	if err != nil {
		if ctx.Err() == nil {
			slog.Error("the incidents could not be read", "error", err)
		}
		return
	}
	for _, i := range list {
		if err := m.apply(ctx, i.ID); err != nil && ctx.Err() == nil {
			slog.Error("the policies could not be applied", "incident", i.ID, "error", err)
		}
	}
}

// remind announces incidents that were stored right before the server ended.
// What a channel has heard already is not sent again.
func (m *Manager) remind(ctx context.Context, within time.Duration) {
	list, _, err := m.st.Incidents(ctx, store.IncidentFilter{Status: "open", From: time.Now().Add(-within)}, store.Page{Limit: 500})
	for _, i := range list {
		if err == nil && time.Since(i.Created) < within {
			err = m.Announce(ctx, "opened", i)
		}
	}
	if err != nil && ctx.Err() == nil {
		slog.Error("recent incidents could not be announced", "error", err)
	}
}

// fits says whether a policy is meant for an incident, and for which address.
func fits(s Spec, i store.Incident, alerts []store.Alert) (targets []string) {
	l, _ := sigma.ParseLevel(s.MinLevel)
	if i.Status == "closed" || i.Level < int(l) || i.Confidence < s.MinConfidence {
		return nil
	}
	for _, a := range alerts {
		ok := len(s.Rules) == 0
		for _, r := range s.Rules {
			if m, _ := path.Match(r, a.RuleID); m {
				ok = true
			}
		}
		if !ok {
			continue
		}
		t := about(s.Action, a)
		if KindByID(s.Action).Target == "text" {
			t = fmt.Sprintf("incident %d", i.ID)
		}
		if t != "" && !slices.Contains(targets, t) && len(targets) < 10 {
			targets = append(targets, t)
		}
	}
	return targets
}

func (m *Manager) apply(ctx context.Context, id int64) error {
	i, err := m.st.Incident(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return err
	}
	ps, err := m.st.Policies(ctx)
	if err != nil || i.Status == "closed" {
		return err
	}
	alerts, _, err := m.st.Alerts(ctx, store.AlertFilter{Incident: id}, store.Page{Limit: 500})
	if err != nil {
		return err
	}
	for _, p := range ps {
		if !p.Enabled {
			continue
		}
		s, err := CheckPolicy(p)
		if err != nil {
			slog.Error("a policy is not valid and was skipped", "policy", p.Name, "error", err)
			continue
		}
		for _, t := range fits(s, i, alerts) {
			if err := m.one(ctx, p, s, i, t, alerts); err != nil {
				return err
			}
		}
	}
	return nil
}

// about returns what a measure of this kind would be directed at.
func about(kind string, a store.Alert) string {
	switch KindByID(kind).Target {
	case "ip":
		return a.Src
	case "user":
		return a.User
	case "host":
		return a.Host
	}
	return ""
}

func (m *Manager) one(ctx context.Context, p store.Policy, s Spec, i store.Incident, target string, alerts []store.Alert) error {
	have, _, err := m.st.Actions(ctx, store.ActionFilter{Incident: i.ID, Kind: s.Action}, store.Page{Limit: 200})
	if err != nil {
		return err
	}
	named := target
	if clean, err := Clean(s.Action, target); err == nil {
		target = clean
	}
	var open *store.Action
	var ended time.Time // the last one ended because its time was over
	for _, a := range have {
		if a.Target != target {
			continue
		}
		if a.Status == "expired" {
			ended = later(ended, later(a.Finished, a.Until))
			continue
		}
		if a.Status != "proposed" || p.Mode != "automatic" {
			return nil // done, running, refused or taken back by a person: not again for this incident
		}
		// Proposed when less was known. It may be certain enough by now.
		open = &a
	}
	// After the end of a block the attacker may simply go on. What was known
	// before is no reason to block again.
	if open == nil && !ended.IsZero() && !slices.ContainsFunc(alerts, func(a store.Alert) bool {
		return about(s.Action, a) == named && a.Last.After(ended)
	}) {
		return nil
	}
	by := "policy: " + p.Name
	r := Request{Kind: s.Action, Target: target, Incident: i.ID, Policy: p.ID, For: time.Duration(s.Minutes) * time.Minute, By: by, Reason: event.Clip(i.Title, 400)}
	if s.Channel != 0 {
		r.Params, _ = json.Marshal(map[string]any{"channel": s.Channel})
	}
	if KindByID(s.Action).Where == "agent" {
		if a, err := m.agentOf(ctx, i, target, s.Action); err == nil {
			r.Agent = a
		}
	}
	if p.Mode == "automatic" {
		r.Approved = true
		err := m.GuardAutomatic(ctx, i, s.Action, target)
		if err == nil && m.Paused() {
			err = refuse("automatic measures are paused")
		}
		if err == nil {
			n, e := m.st.CountActions(ctx, s.Action, by, time.Now().Add(-time.Hour))
			if e != nil {
				return e
			}
			if n >= s.MaxPerHour {
				err = refuse("the policy has reached its limit of %d measures an hour", s.MaxPerHour)
			}
		}
		if ref := (*Refused)(nil); errors.As(err, &ref) {
			if open != nil {
				return nil
			}
			// Not certain enough for a machine, but a person may decide.
			r.Approved, r.Reason = false, event.Clip(r.Reason+". Not carried out automatically: "+ref.Reason, 500)
		} else if err != nil {
			return err
		}
	}
	if open != nil {
		if err := m.Guard(ctx, open.Kind, target, open.Agent); err != nil {
			if ref := (*Refused)(nil); errors.As(err, &ref) {
				return nil // it stays a proposal, and whoever approves it learns the reason
			}
			return err
		}
		_, err := m.st.MoveAction(ctx, open.ID, []string{"proposed"}, "queued", by, "", func(a *store.Action) {
			a.PolicyID, a.Reason, a.Params = p.ID, r.Reason, withMinutes(r.Params, r.For)
		})
		if c := (*store.Conflict)(nil); errors.As(err, &c) {
			return nil // a person was faster
		}
		if err == nil {
			m.poke()
		}
		return err
	}
	_, err = m.Ask(ctx, r)
	if ref := (*Refused)(nil); errors.As(err, &ref) {
		_, err = m.st.AddAction(ctx, store.Action{IncidentID: i.ID, PolicyID: p.ID, Kind: s.Action, Target: target, Agent: r.Agent, Reason: r.Reason, Status: "refused", RequestedBy: by, Requested: time.Now(), Result: ref.Reason})
	}
	if errors.Is(err, store.ErrExists) {
		return nil
	}
	return err
}

func (m *Manager) agentOf(ctx context.Context, i store.Incident, target, kind string) (string, error) {
	agents, err := m.st.Agents(ctx)
	if err != nil {
		return "", err
	}
	ents, err := m.st.Entities(ctx, i.ID)
	if err != nil {
		return "", err
	}
	// The agent that saw the attack comes first. A machine that was set up again
	// has a second agent with its name, so otherwise the one counts that works.
	for _, e := range ents {
		for _, a := range agents {
			if e.Kind == "agent" && e.Value == a.ID && !a.Disabled && (kind != "isolate_host" || strings.EqualFold(a.Name, target)) {
				return a.ID, nil
			}
		}
	}
	var best *store.Agent
	for i := range agents {
		if a := &agents[i]; kind == "isolate_host" && strings.EqualFold(a.Name, target) && !a.Disabled && (best == nil || a.LastSeen.After(best.LastSeen)) {
			best = a
		}
	}
	if best == nil {
		return "", store.ErrNotFound
	}
	return best.ID, nil
}

// Step carries out what is due: measures of the server, ends and time limits.
func (m *Manager) Step(ctx context.Context, now time.Time) error {
	if err := m.step(ctx, now); err != nil {
		return err
	}
	return m.webhooks(ctx, now)
}

// webhooks calls those that are due.
func (m *Manager) webhooks(ctx context.Context, now time.Time) error {
	due, err := m.st.DueQueued(ctx, true, now)
	if err != nil {
		return err
	}
	for _, a := range due {
		err := m.webhook(ctx, a, now)
		if c := (*store.Conflict)(nil); err != nil && !errors.As(err, &c) {
			return err
		}
	}
	return nil
}

// step is everything that does not wait for somebody else.
func (m *Manager) step(ctx context.Context, now time.Time) error {
	due, err := m.st.DueQueued(ctx, false, now)
	if err != nil {
		return err
	}
	for _, a := range due {
		k := KindByID(a.Kind)
		switch {
		case k == nil:
			_, err = m.st.MoveAction(ctx, a.ID, []string{"queued"}, "failed", "tameng", "this version does not know the measure", nil)
		case k.Where == "list":
			err = m.list(ctx, a, now)
		case k.Where == "agent" && now.Sub(later(a.Requested, a.Decided)) > agentPatience:
			_, err = m.st.MoveAction(ctx, a.ID, []string{"queued"}, "failed", "tameng", "the agent has not fetched it within ten minutes", nil)
		}
		if c := (*store.Conflict)(nil); err != nil && !errors.As(err, &c) {
			return err
		}
	}
	running, err := m.st.DueActions(ctx, "running", now)
	if err != nil {
		return err
	}
	for _, a := range running {
		if now.Sub(later(a.Requested, a.Decided)) > 2*agentPatience {
			if _, err := m.st.MoveAction(ctx, a.ID, []string{"running"}, "failed", "tameng", "the agent has not reported a result; check the machine", nil); err != nil {
				return err
			}
		}
	}
	old, err := m.st.DueActions(ctx, "proposed", now)
	if err != nil {
		return err
	}
	for _, a := range old {
		if now.Sub(a.Requested) > proposalsLast {
			if _, err := m.st.MoveAction(ctx, a.ID, []string{"proposed"}, "expired", "tameng", "nobody has decided within a day", nil); err != nil {
				return err
			}
		}
	}
	ended, err := m.st.EndedActions(ctx, now)
	if err != nil {
		return err
	}
	for _, a := range ended {
		to, result := "expired", "the time is over"
		if KindByID(a.Kind).Where == "agent" {
			why, err := m.st.Another(ctx, a)
			if errors.Is(err, store.ErrNotFound) {
				to = "undoing"
			} else if err != nil {
				return err
			} else {
				result += "; " + why
			}
		}
		_, err = m.st.MoveAction(ctx, a.ID, []string{"done"}, to, "tameng", result, func(a *store.Action) {
			if to == "undoing" {
				a.Until, a.Attempts = time.Time{}, 0
			}
		})
		if err != nil {
			return err
		}
	}
	_, err = m.st.EndDecisions(ctx, now)
	return err
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func (m *Manager) list(ctx context.Context, a store.Action, now time.Time) error {
	end := until(a, now)
	if err := m.st.Decide(ctx, store.Decision{Kind: decisionKind(a.Kind), Value: a.Target, Reason: a.Reason, ActionID: a.ID, Until: end}); err != nil {
		return err
	}
	_, err := m.st.MoveAction(ctx, a.ID, []string{"queued"}, "done", "tameng", "on the list that enforcers fetch", func(a *store.Action) { a.Until = end })
	return err
}

// ForAgent hands an agent its work: what it has to do and what to take back.
func (m *Manager) ForAgent(ctx context.Context, agent string) ([]store.Action, error) {
	out := []store.Action{}
	for _, status := range []string{"queued", "undoing"} {
		list, _, err := m.st.Actions(ctx, store.ActionFilter{Agent: agent, Status: status}, store.Page{Limit: 50})
		if err != nil {
			return nil, err
		}
		slices.Reverse(list)
		for _, a := range list {
			to := "running"
			if status == "undoing" {
				to = "undoing"
			}
			a, err := m.st.MoveAction(ctx, a.ID, []string{status}, to, "agent", "", func(a *store.Action) { a.Attempts++ })
			if c := (*store.Conflict)(nil); errors.As(err, &c) {
				continue
			} else if err != nil {
				return nil, err
			}
			out = append(out, a)
		}
	}
	return out, nil
}

// Done records what an agent has reported.
func (m *Manager) Done(ctx context.Context, agent string, id int64, ok bool, result string) error {
	a, err := m.st.Action(ctx, id)
	if err != nil || a.Agent != agent {
		return store.ErrNotFound
	}
	result = event.Clip(result, 500)
	switch {
	case a.Status == "undoing" && ok:
		_, err = m.st.MoveAction(ctx, id, []string{"undoing"}, "undone", "agent", result, nil)
	case a.Status == "undoing" && a.Attempts < 20:
		return nil // it gets it again
	case a.Status == "undoing":
		_, err = m.st.MoveAction(ctx, id, []string{"undoing"}, "failed", "agent", "could not be taken back: "+result, nil)
	case ok:
		_, err = m.st.MoveAction(ctx, id, []string{"running"}, "done", "agent", result, func(a *store.Action) { a.Until = until(*a, time.Now()) })
	default:
		_, err = m.st.MoveAction(ctx, id, []string{"running"}, "failed", "agent", result, nil)
	}
	return err
}
