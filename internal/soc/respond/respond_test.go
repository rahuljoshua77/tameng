package respond

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/detect"
	"github.com/rahuljoshua77/tameng/internal/soc/event"
	"github.com/rahuljoshua77/tameng/internal/soc/incident"
	"github.com/rahuljoshua77/tameng/internal/soc/sigma"
	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

var ctx = context.Background()

type world struct {
	t  *testing.T
	st *store.Store
	m  *Manager
	in *incident.Manager
	n  int
}

func setup(t *testing.T) *world {
	t.Helper()
	st, err := store.Open(t.TempDir(), bytes.Repeat([]byte("k"), 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	m := NewManager(st, Options{Never: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, Client: http.DefaultClient, PublicURL: "https://soc.example.com/",
		Own: func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("8.8.8.8")} }})
	return &world{t: t, st: st, m: m, in: incident.NewManager(st, func(string) int { return 1 })}
}

func (w *world) must(err error) {
	w.t.Helper()
	if err != nil {
		w.t.Fatal(err)
	}
}

// attack makes an incident out of one alert.
func (w *world) attack(rule, src string, conf float64, category string) store.Incident {
	w.t.Helper()
	w.n++
	now := time.Now().UTC()
	e := &event.Event{ID: event.Key(now, fmt.Sprint(w.n)), Time: now, Received: now, Dataset: "t", Category: category, Host: "web-1", Agent: "a1", Fields: map[string]string{"source.ip": src}}
	r := &sigma.Rule{ID: rule, Title: "Title of " + rule, Level: sigma.High, Tags: []string{"attack.t1110"}}
	c, err := w.in.Take(ctx, detect.Finding{ID: event.Key(now, fmt.Sprint(w.n), "f"), Rule: r, First: now, Last: now, Count: 20, Confidence: conf, Entities: map[string]string{"source.ip": src}}, []*event.Event{e})
	w.must(err)
	return c.Incident
}

func (w *world) policy(mode string, change func(*Spec)) {
	w.t.Helper()
	s := Spec{MinLevel: "high", MinConfidence: .8, Action: "block_ip", Minutes: 60, MaxPerHour: 5}
	if change != nil {
		change(&s)
	}
	b, _ := json.Marshal(s)
	p := store.Policy{Name: mode + fmt.Sprint(w.n), Enabled: true, Mode: mode, Spec: b, UpdatedBy: "alice"}
	if _, err := CheckPolicy(p); err != nil {
		w.t.Fatal(err)
	}
	_, err := w.st.SavePolicy(ctx, p)
	w.must(err)
}

func (w *world) run(i store.Incident) []store.Action {
	w.t.Helper()
	w.must(w.m.apply(ctx, i.ID))
	w.must(w.m.Step(ctx, time.Now()))
	list, _, err := w.st.Actions(ctx, store.ActionFilter{Incident: i.ID}, store.Page{})
	w.must(err)
	return list
}

func (w *world) blocked() (out []string) {
	list, _, _, err := w.st.DecisionsSince(ctx, 0)
	w.must(err)
	for _, d := range list {
		out = append(out, d.Value)
	}
	return out
}

func (w *world) actions(incident int64) []store.Action {
	w.t.Helper()
	l, _, err := w.st.Actions(ctx, store.ActionFilter{Incident: incident}, store.Page{Limit: 50})
	w.must(err)
	return l
}

func TestAutomaticBlock(t *testing.T) {
	w := setup(t)
	w.policy("automatic", nil)
	i := w.attack("ssh-brute-force", "203.0.113.9", .9, event.Authentication)
	a := w.run(i)
	if len(a) != 1 || a[0].Status != "done" || a[0].Until.IsZero() || fmt.Sprint(w.blocked()) != "[203.0.113.9]" {
		t.Fatalf("%+v %v", a, w.blocked())
	}
	if a = w.run(i); len(a) != 1 {
		t.Errorf("the same incident must not lead to a second measure: %+v", a)
	}
	// It ends by itself.
	w.must(w.m.Step(ctx, time.Now().Add(61*time.Minute)))
	if got, _ := w.st.Action(ctx, a[0].ID); got.Status != "expired" || len(w.blocked()) != 0 {
		t.Errorf("%+v %v", got, w.blocked())
	}
	h, _ := w.st.IncidentHistory(ctx, i.ID)
	if s := fmt.Sprint(h); !strings.Contains(s, "action done") || !strings.Contains(s, "action expired") {
		t.Errorf("the history must tell what happened: %s", s)
	}
}

func TestAutomaticNeedsCertainty(t *testing.T) {
	for name, c := range map[string]struct {
		prepare func(*world)
		attack  func(*world) store.Incident
		status  string
		why     string
	}{
		"only intelligence": {nil, func(w *world) store.Incident {
			return w.attack("intel-login", "203.0.113.9", .95, event.Authentication)
		}, "proposed", "threat intelligence"},
		"forged sender": {nil, func(w *world) store.Incident { return w.attack("network-port-scan", "203.0.113.9", .95, event.Network) }, "proposed", "forged"},
		"shared address": {func(w *world) {
			var l []*event.Event
			for i := range 4 {
				now := time.Now().UTC().Add(-time.Hour)
				l = append(l, &event.Event{ID: event.Key(now, fmt.Sprint("s", i)), Time: now, Received: now, Dataset: "t", Category: event.Authentication, Action: "login", Outcome: "success", Fields: map[string]string{"source.ip": "203.0.113.9", "user.name": fmt.Sprint("u", i)}})
			}
			w.must(w.st.AddEvents(ctx, l))
		}, func(w *world) store.Incident {
			return w.attack("ssh-brute-force", "203.0.113.9", .95, event.Authentication)
		}, "proposed", "many people share it"},
		"paused": {func(w *world) { w.m.Pause(true) }, func(w *world) store.Incident {
			return w.attack("ssh-brute-force", "203.0.113.9", .95, event.Authentication)
		}, "proposed", "paused"},
		"own network": {nil, func(w *world) store.Incident {
			return w.attack("ssh-brute-force", "10.0.0.7", .95, event.Authentication)
		}, "refused", "own network"},
		"configured": {nil, func(w *world) store.Incident {
			return w.attack("ssh-brute-force", "198.51.100.7", .95, event.Authentication)
		}, "refused", "configuration protects"},
		"this server": {nil, func(w *world) store.Incident {
			return w.attack("ssh-brute-force", "8.8.8.8", .95, event.Authentication)
		}, "refused", "this server"},
		"allowlist": {func(w *world) {
			_, err := w.st.Allow(ctx, store.Allowed{Kind: "network", Value: "203.0.113.0/28", Reason: "partner", CreatedBy: "a"})
			w.must(err)
		}, func(w *world) store.Incident {
			return w.attack("ssh-brute-force", "203.0.113.9", .95, event.Authentication)
		}, "refused", "partner"},
		"an analyst": {func(w *world) {
			id, err := w.st.AddUser(ctx, "alice", "admin", "x", false)
			w.must(err)
			now := time.Now()
			w.must(w.st.AddSession(ctx, store.Session{Hash: "h", UserID: id, Created: now, Seen: now, Expires: now.Add(time.Hour), IP: "203.0.113.9"}))
		}, func(w *world) store.Incident {
			return w.attack("ssh-brute-force", "203.0.113.9", .95, event.Authentication)
		}, "refused", "used this dashboard"},
	} {
		t.Run(name, func(t *testing.T) {
			w := setup(t)
			w.policy("automatic", nil)
			if c.prepare != nil {
				c.prepare(w)
			}
			a := w.run(c.attack(w))
			if len(a) != 1 || a[0].Status != c.status || !strings.Contains(a[0].Reason+a[0].Result, c.why) || len(w.blocked()) != 0 {
				t.Errorf("%+v, blocked %v", a, w.blocked())
			}
		})
	}
}

// What was only a proposal, because the address might have been forged, is
// carried out as soon as a real connection proves who it is.
func TestProposalBecomesCertain(t *testing.T) {
	w := setup(t)
	w.policy("propose", func(s *Spec) { s.Minutes = 6000 })
	w.policy("automatic", nil)
	i := w.attack("network-port-scan", "203.0.113.9", .9, event.Network)
	w.must(w.m.apply(ctx, i.ID))
	w.must(w.m.apply(ctx, i.ID))
	if a := w.actions(i.ID); len(a) != 1 || a[0].Status != "proposed" {
		t.Fatalf("%+v", a)
	}
	if again := w.attack("ssh-brute-force", "203.0.113.9", .9, event.Authentication); again.ID != i.ID {
		t.Fatalf("incident %d and %d", i.ID, again.ID)
	}
	w.must(w.m.apply(ctx, i.ID))
	w.must(w.m.Step(ctx, time.Now()))
	a := w.actions(i.ID)
	if len(a) != 1 || a[0].Status != "done" || a[0].DecidedBy == "" {
		t.Fatalf("%+v", a)
	}
	if d := time.Until(a[0].Until); d > time.Hour || d < 59*time.Minute {
		t.Errorf("the time of the automatic policy counts, not %s", d)
	}
	// A person has the last word.
	i = w.attack("network-port-scan", "203.0.113.10", .9, event.Network)
	w.must(w.m.apply(ctx, i.ID))
	_, err := w.m.Reject(ctx, w.actions(i.ID)[0].ID, "alice", "our own scanner")
	w.must(err)
	w.attack("ssh-brute-force", "203.0.113.10", .9, event.Authentication)
	w.must(w.m.apply(ctx, i.ID))
	if a := w.actions(i.ID); len(a) != 1 || a[0].Status != "rejected" {
		t.Errorf("%+v", a)
	}
}

// A policy has proposed something, and a person does the same without having
// seen the proposal.
func TestPersonTakesOverProposal(t *testing.T) {
	w := setup(t)
	w.policy("propose", nil)
	i := w.attack("network-port-scan", "203.0.113.9", .9, event.Network)
	w.must(w.m.apply(ctx, i.ID))
	r := Request{Kind: "block_ip", Target: "203.0.113.9", Incident: i.ID, Reason: "seen in the log", By: "bob", For: 2 * time.Hour}
	if _, err := w.m.Ask(ctx, r); !errors.Is(err, store.ErrExists) {
		t.Errorf("a second proposal: %v", err)
	}
	r.Approved = true
	_, err := w.m.Ask(ctx, r)
	w.must(err)
	w.must(w.m.Step(ctx, time.Now()))
	a := w.actions(i.ID)
	if len(a) != 1 || a[0].Status != "done" || a[0].DecidedBy != "bob" || a[0].Reason != "seen in the log" || time.Until(a[0].Until) < 119*time.Minute || len(w.blocked()) != 1 {
		t.Errorf("%+v", a)
	}
	if _, err := w.m.Ask(ctx, r); !errors.Is(err, store.ErrExists) {
		t.Errorf("it runs already: %v", err)
	}
}

func TestWeakIncidentIsLeftAlone(t *testing.T) {
	w := setup(t)
	w.policy("automatic", nil)
	if a := w.run(w.attack("ssh-brute-force", "203.0.113.9", .5, event.Authentication)); len(a) != 0 {
		t.Errorf("%+v", a)
	}
}

func TestLimitForEachHour(t *testing.T) {
	w := setup(t)
	w.policy("automatic", func(s *Spec) { s.MaxPerHour = 3 })
	for i := range 6 {
		w.run(w.attack("ssh-brute-force", fmt.Sprintf("203.0.113.%d", i+1), .95, event.Authentication))
	}
	if n := len(w.blocked()); n != 3 {
		t.Errorf("%d addresses were blocked", n)
	}
	if _, n, _ := w.st.Actions(ctx, store.ActionFilter{Status: "proposed"}, store.Page{}); n != 3 {
		t.Errorf("%d proposals", n)
	}
}

func TestFileTargets(t *testing.T) {
	sum := strings.Repeat("0a", 32)
	for target, good := range map[string]bool{
		sum + " /var/www/a b.php": true,
		sum + ` C:\Users\x\a.exe`: true,
		sum + " a.php":            false,
		sum + " /a\n/b":           false,
		"/var/www/a.php":          false,
		sum:                       false,
	} {
		if _, err := Clean("quarantine_file", target); (err == nil) != good {
			t.Errorf("%q: %v", target, err)
		}
	}
}

func TestPoliciesAreChecked(t *testing.T) {
	good := Spec{MinLevel: "high", MinConfidence: .8, Action: "block_ip", Minutes: 60, MaxPerHour: 5}
	for name, c := range map[string]struct {
		mode   string
		change func(*Spec)
	}{
		"isolation without a person":  {"automatic", func(s *Spec) { s.Action = "isolate_host" }},
		"kill without a person":       {"automatic", func(s *Spec) { s.Action = "kill_process" }},
		"quarantine without a person": {"automatic", func(s *Spec) { s.Action = "quarantine_file" }},
		"suspend without a person":    {"automatic", func(s *Spec) { s.Action = "suspend_user" }},
		"too weak":                    {"automatic", func(s *Spec) { s.MinConfidence = .5 }},
		"too low":                     {"automatic", func(s *Spec) { s.MinLevel = "low" }},
		"too long":                    {"automatic", func(s *Spec) { s.Minutes = 3000 }},
		"for ever":                    {"propose", func(s *Spec) { s.Minutes = 0 }},
		"no limit":                    {"propose", func(s *Spec) { s.MaxPerHour = 0 }},
		"unknown":                     {"propose", func(s *Spec) { s.Action = "format_disk" }},
		"a network no alert names":    {"propose", func(s *Spec) { s.Action = "block_network" }},
		"mode":                        {"always", func(*Spec) {}},
	} {
		s := good
		c.change(&s)
		b, _ := json.Marshal(s)
		if _, err := CheckPolicy(store.Policy{Name: "x", Mode: c.mode, Spec: b, Enabled: true}); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestProposalAndUndo(t *testing.T) {
	w := setup(t)
	ask := func(ip string) store.Action {
		a, err := w.m.Ask(ctx, Request{Kind: "block_ip", Target: ip, Reason: "r", By: "bob", For: time.Hour})
		w.must(err)
		return a
	}
	a := ask(" 203.0.113.9 ")
	w.must(w.m.Step(ctx, time.Now()))
	if len(w.blocked()) != 0 || a.Status != "proposed" {
		t.Fatal("a proposal must not have an effect")
	}
	_, err := w.m.Approve(ctx, a.ID, "alice", "")
	w.must(err)
	w.must(w.m.Step(ctx, time.Now()))
	if len(w.blocked()) != 1 {
		t.Fatal("not blocked after the approval")
	}
	u, err := w.m.Undo(ctx, a.ID, "alice")
	w.must(err)
	if u.Status != "undone" || len(w.blocked()) != 0 {
		t.Errorf("%+v %v", u, w.blocked())
	}
	b := ask("203.0.113.10")
	_, err = w.m.Reject(ctx, b.ID, "alice", "a customer")
	w.must(err)
	if _, err := w.m.Approve(ctx, b.ID, "carol", ""); err == nil {
		t.Error("a rejected proposal was approved")
	}
	c := ask("203.0.113.11")
	w.must(w.m.Step(ctx, time.Now().Add(25*time.Hour)))
	if got, _ := w.st.Action(ctx, c.ID); got.Status != "expired" {
		t.Errorf("%+v", got)
	}
	// The world changes between the proposal and the approval.
	d := ask("203.0.113.12")
	_, err = w.st.Allow(ctx, store.Allowed{Kind: "network", Value: "203.0.113.12", Reason: "partner", CreatedBy: "a"})
	w.must(err)
	var ref *Refused
	if _, err := w.m.Approve(ctx, d.ID, "alice", ""); !errors.As(err, &ref) {
		t.Errorf("%v", err)
	}
	for _, bad := range []Request{{Kind: "block_network", Target: "203.0.0.0/8", Reason: "r"}, {Kind: "block_ip", Target: "; rm -rf /", Reason: "r"}, {Kind: "block_ip", Target: "203.0.113.50"}, {Kind: "nothing", Target: "x", Reason: "r"}, {Kind: "kill_process", Target: "1", Reason: "r", Agent: "nobody"}} {
		if _, err := w.m.Ask(ctx, bad); !errors.As(err, &ref) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
}

func TestAgentActions(t *testing.T) {
	w := setup(t)
	w.must(w.st.AddEnrollment(ctx, "e", "e", "a", time.Now().Add(time.Hour), 5))
	w.must(w.st.Enroll(ctx, "e", "t", store.Agent{ID: "a1", Name: "web-1", IP: "203.0.113.80", Capabilities: []string{"isolate_host"}}, time.Minute))
	var ref *Refused
	if _, err := w.m.Ask(ctx, Request{Kind: "kill_process", Target: "42", Agent: "a1", Reason: "r", By: "alice"}); !errors.As(err, &ref) {
		t.Errorf("the agent does not allow it: %v", err)
	}
	if _, err := w.m.Ask(ctx, Request{Kind: "block_ip", Target: "203.0.113.80", Reason: "r", By: "alice"}); !errors.As(err, &ref) {
		t.Errorf("an agent must not be blocked: %v", err)
	}
	a, err := w.m.Ask(ctx, Request{Kind: "isolate_host", Target: "web-1", Agent: "a1", Reason: "r", By: "alice", Approved: true, For: time.Hour})
	w.must(err)
	if l, _ := w.m.ForAgent(ctx, "a2"); len(l) != 0 {
		t.Error("another agent got the work")
	}
	l, err := w.m.ForAgent(ctx, "a1")
	w.must(err)
	if len(l) != 1 || l[0].Status != "running" {
		t.Fatalf("%+v", l)
	}
	if again, _ := w.m.ForAgent(ctx, "a1"); len(again) != 0 {
		t.Error("the same work was handed out twice")
	}
	if err := w.m.Done(ctx, "a2", a.ID, true, ""); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("another agent reported a result: %v", err)
	}
	w.must(w.m.Done(ctx, "a1", a.ID, true, "isolated"))
	if got, _ := w.st.Action(ctx, a.ID); got.Status != "done" || got.Until.IsZero() {
		t.Fatalf("%+v", got)
	}
	w.must(w.m.Step(ctx, time.Now().Add(2*time.Hour))) // the time is over
	l, _ = w.m.ForAgent(ctx, "a1")
	if len(l) != 1 || l[0].Status != "undoing" {
		t.Fatalf("%+v", l)
	}
	w.must(w.m.Done(ctx, "a1", a.ID, false, "busy")) // is tried again
	if l, _ = w.m.ForAgent(ctx, "a1"); len(l) != 1 {
		t.Fatalf("%+v", l)
	}
	w.must(w.m.Done(ctx, "a1", a.ID, true, "open again"))
	if got, _ := w.st.Action(ctx, a.ID); got.Status != "undone" {
		t.Errorf("%+v", got)
	}
	b, err := w.m.Ask(ctx, Request{Kind: "isolate_host", Target: "web-1", Agent: "a1", Reason: "r", By: "alice", Approved: true, For: time.Hour})
	w.must(err)
	w.must(w.m.Step(ctx, time.Now().Add(11*time.Minute)))
	if got, _ := w.st.Action(ctx, b.ID); got.Status != "failed" {
		t.Errorf("an agent that is gone must be noticed: %+v", got)
	}
}

func TestMessages(t *testing.T) {
	w := setup(t)
	var got []string
	status := 200
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		h := hmac.New(sha256.New, []byte("s3"))
		h.Write([]byte(r.Header.Get("X-Tameng-Timestamp") + "."))
		h.Write(b)
		if r.Header.Get("X-Tameng-Signature") != "sha256="+hex.EncodeToString(h.Sum(nil)) {
			t.Error("the signature is wrong")
		}
		got = append(got, string(b))
		rw.WriteHeader(status)
	}))
	defer srv.Close()
	u, _ := w.st.Seal(srv.URL + "/secret-path")
	s, _ := w.st.Seal("s3")
	id, err := w.st.SaveChannel(ctx, store.Channel{Name: "c", Kind: "webhook", URL: u, Secret: s, MinLevel: int(sigma.High), Enabled: true})
	w.must(err)
	i := w.attack("ssh-brute-force", "203.0.113.9", .9, event.Authentication)
	for range 3 {
		w.must(w.m.Announce(ctx, "opened", i))
	}
	list, _ := w.st.Messages(ctx, time.Now())
	if len(list) != 1 || strings.Contains(list[0].Body, "203.0.113.9") || !strings.Contains(list[0].Body, "https://soc.example.com/#/incidents/") {
		t.Fatalf("%+v", list)
	}
	low := i
	low.ID, low.Level = 99, int(sigma.Low)
	w.must(w.m.Announce(ctx, "opened", low))
	if l, _ := w.st.Messages(ctx, time.Now()); len(l) != 1 {
		t.Error("a message below the level of the channel")
	}
	// As a measure, with a failure first.
	w.policy("automatic", func(s *Spec) { s.Action, s.Channel = "webhook", id })
	status = 500
	a := w.run(i)
	if len(a) != 1 || a[0].Status != "queued" || a[0].Attempts != 1 || strings.Contains(a[0].Result, "secret-path") {
		t.Fatalf("%+v", a)
	}
	status = 200
	w.must(w.m.Step(ctx, time.Now().Add(time.Minute)))
	if x, _ := w.st.Action(ctx, a[0].ID); x.Status != "done" || len(got) != 2 {
		t.Errorf("%+v, %d calls", x, len(got))
	}
}

// When the time of a block is over, the attacker may go on. That is a reason to
// block again, but what was known before is not.
func TestBlockAgainAfterItsEnd(t *testing.T) {
	w := setup(t)
	w.policy("automatic", nil)
	i := w.attack("ssh-x", "203.0.113.9", .9, event.Authentication)
	if w.run(i); len(w.blocked()) != 1 {
		t.Fatal("not blocked")
	}
	w.must(w.m.Step(ctx, time.Now().Add(61*time.Minute)))
	if l := w.run(i); len(l) != 1 || l[0].Status != "expired" || len(w.blocked()) != 0 {
		t.Fatalf("blocked again without a reason: %+v", l)
	}
	// The same alert goes on after the end.
	alerts, _, err := w.st.Alerts(ctx, store.AlertFilter{Incident: i.ID}, store.Page{Limit: 1})
	w.must(err)
	a := alerts[0]
	r := &sigma.Rule{ID: a.RuleID, Title: a.Title, Level: sigma.High}
	_, err = w.in.Take(ctx, detect.Finding{ID: a.ID, Rule: r, First: a.First, Last: time.Now().Add(62 * time.Minute), Count: a.Count + 9, Confidence: .9, Entities: map[string]string{"source.ip": "203.0.113.9"}}, nil)
	w.must(err)
	if l := w.run(i); len(l) != 2 || len(w.blocked()) != 1 {
		t.Errorf("not blocked again: %+v", l)
	}
	// What a person has taken back stays so.
	l := w.actions(i.ID)
	_, err = w.m.Undo(ctx, l[0].ID, "alice")
	w.must(err)
	if l := w.run(i); len(l) != 2 || len(w.blocked()) != 0 {
		t.Errorf("a person was overruled: %+v", l)
	}
}

// Whatever was stored before a crash is announced after it, but only once.
func TestAnnouncedAfterACrash(t *testing.T) {
	w := setup(t)
	_, err := w.st.SaveChannel(ctx, store.Channel{Name: "duty", Kind: "webhook", URL: []byte("https://example.com/hook"), MinLevel: 3, Enabled: true})
	w.must(err)
	i := w.attack("ssh-x", "203.0.113.9", .9, event.Authentication)
	count := func() int {
		l, err := w.st.Messages(ctx, time.Now().Add(time.Second))
		w.must(err)
		return len(l)
	}
	w.m.remind(ctx, time.Hour)
	w.m.remind(ctx, time.Hour)
	w.must(w.m.Announce(ctx, "opened", i))
	if n := count(); n != 1 {
		t.Errorf("%d messages", n)
	}
	i.Last = i.Last.Add(time.Hour)
	w.must(w.m.Announce(ctx, "reopened", i))
	if n := count(); n != 2 {
		t.Errorf("%d messages after it went on", n)
	}
}

// Two measures want the same address blocked. Taking one back leaves the other
// in force, and a proposal that was never carried out ends nothing.
func TestUndoLeavesOtherMeasuresInForce(t *testing.T) {
	const evil = "203.0.113.9"
	w := setup(t)
	w.policy("automatic", nil)
	i := w.attack("ssh-brute-force", evil, .9, event.Authentication)
	auto := w.run(i)
	if len(auto) != 1 || auto[0].Status != "done" {
		t.Fatalf("%+v", auto)
	}
	block := func(by string, d time.Duration, now bool) store.Action {
		a, err := w.m.Ask(ctx, Request{Kind: "block_ip", Target: evil, Reason: "seen by " + by, By: by, Approved: now, For: d})
		w.must(err)
		w.must(w.m.Step(ctx, time.Now()))
		a, err = w.st.Action(ctx, a.ID)
		w.must(err)
		return a
	}
	alice := block("alice", 7*24*time.Hour, true)
	if _, err := w.m.Undo(ctx, block("eve", time.Hour, false).ID, "eve"); err == nil {
		t.Error("a proposal can be taken back")
	}
	if !slices.Contains(w.blocked(), evil) {
		t.Fatal("the attempt to take back a proposal has ended the block of others")
	}
	u, err := w.m.Undo(ctx, auto[0].ID, "bob")
	w.must(err)
	l, _, err := w.st.Decisions(ctx, false, "", store.Page{})
	w.must(err)
	if u.Status != "undone" || !strings.Contains(u.Result, "by alice") || len(l) != 1 || l[0].ActionID != alice.ID || !l[0].Until.Equal(alice.Until) || l[0].Reason != "seen by alice" {
		t.Errorf("%+v\n%+v", u, l)
	}
	if u, err = w.m.Undo(ctx, alice.ID, "bob"); err != nil || len(w.blocked()) != 0 {
		t.Errorf("%+v %v %v", u, err, w.blocked())
	}
}

// The same for what an agent does on a machine.
func TestTwoReasonsToIsolate(t *testing.T) {
	w := setup(t)
	w.must(w.st.AddEnrollment(ctx, "e", "e", "a", time.Now().Add(time.Hour), 5))
	for i, n := range []string{"a0", "a1"} {
		w.must(w.st.Enroll(ctx, "e", "t"+n, store.Agent{ID: n, Name: "web-1", Capabilities: []string{"isolate_host"}}, time.Minute))
		w.must(w.st.DisableAgent(ctx, "a0", i == 0)) // the machine was set up again
	}
	w.must(w.st.DisableAgent(ctx, "a0", true))
	i := w.attack("ssh-brute-force", "203.0.113.9", .9, event.Authentication)
	got, err := w.m.agentOf(ctx, i, "web-1", "isolate_host")
	w.must(err)
	if got != "a1" {
		t.Fatalf("the measure goes to %s, which is switched off", got)
	}
	var ids []int64
	for n, inc := range []int64{i.ID, 0} {
		a, err := w.m.Ask(ctx, Request{Kind: "isolate_host", Target: "web-1", Agent: got, Incident: inc, Reason: "r", By: fmt.Sprint("person", n), Approved: true})
		w.must(err)
		_, err = w.m.ForAgent(ctx, got)
		w.must(err)
		w.must(w.m.Done(ctx, got, a.ID, true, "isolated"))
		ids = append(ids, a.ID)
	}
	u, err := w.m.Undo(ctx, ids[0], "bob")
	w.must(err)
	if work, _ := w.m.ForAgent(ctx, got); u.Status != "undone" || len(work) != 0 {
		t.Errorf("the machine is freed although somebody else wants it isolated: %+v %+v", u, work)
	}
	u, err = w.m.Undo(ctx, ids[1], "bob")
	w.must(err)
	if work, _ := w.m.ForAgent(ctx, got); u.Status != "undoing" || len(work) != 1 {
		t.Errorf("%+v %+v", u, work)
	}
}

// Somebody protects a partner because the partner is blocked at the moment.
func TestProtectingFreesAtOnce(t *testing.T) {
	w := setup(t)
	ask := func(kind, target string) store.Action {
		t.Helper()
		a, err := w.m.Ask(ctx, Request{Kind: kind, Target: target, Reason: "test", For: time.Hour, By: "rita", Approved: true})
		w.must(err)
		w.must(w.m.Step(ctx, time.Now()))
		return a
	}
	one, two, net, other, user := ask("block_ip", "203.0.113.7"), ask("block_ip", "203.0.113.7"), ask("block_network", "203.0.113.0/24"), ask("block_ip", "203.0.114.7"), ask("suspend_user", "Partner")
	if l, err := w.m.Release(ctx, "rita"); err != nil || len(l) != 0 {
		t.Fatalf("nothing is protected yet: %v %v", l, err)
	}
	_, err := w.st.Allow(ctx, store.Allowed{Kind: "network", Value: "203.0.113.7/32", Reason: "a partner"})
	w.must(err)
	_, err = w.st.Allow(ctx, store.Allowed{Kind: "user", Value: "partner", Reason: "a partner"})
	w.must(err)
	l, err := w.m.Release(ctx, "rita")
	w.must(err)
	slices.Sort(l)
	want := []int64{one.ID, two.ID, net.ID, user.ID}
	if slices.Sort(want); !slices.Equal(slices.Compact(l), slices.Compact(want)) {
		t.Errorf("ended %v instead of %v", l, want)
	}
	if b := w.blocked(); !slices.Equal(b, []string{other.Target}) {
		t.Errorf("still blocked: %v", b)
	}
	if l, err := w.m.Release(ctx, "rita"); err != nil || len(l) != 0 {
		t.Errorf("the second time: %v %v", l, err)
	}
}

// The same for a machine: the agent is told to end its isolation.
func TestProtectingAMachineEndsItsIsolation(t *testing.T) {
	w := setup(t)
	id := "a1"
	w.must(w.st.AddEnrollment(ctx, "e", "e", "a", time.Now().Add(time.Hour), 5))
	w.must(w.st.Enroll(ctx, "e", "t", store.Agent{ID: id, Name: "web-1", Capabilities: []string{"isolate_host"}}, time.Minute))
	a, err := w.m.Ask(ctx, Request{Kind: "isolate_host", Target: "web-1", Agent: id, Reason: "test", For: time.Hour, By: "rita", Approved: true})
	w.must(err)
	work, err := w.m.ForAgent(ctx, id)
	if err != nil || len(work) != 1 {
		t.Fatalf("%+v %v", work, err)
	}
	w.must(w.m.Done(ctx, id, a.ID, true, "isolated"))
	_, err = w.st.Allow(ctx, store.Allowed{Kind: "host", Value: "WEB-1", Reason: "the shop"})
	w.must(err)
	if l, err := w.m.Release(ctx, "rita"); err != nil || !slices.Equal(l, []int64{a.ID}) {
		t.Fatalf("%v %v", l, err)
	}
	if work, err := w.m.ForAgent(ctx, id); err != nil || len(work) != 1 || work[0].Status != "undoing" {
		t.Errorf("%+v %v", work, err)
	}
}
