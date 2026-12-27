package rules

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/detect"
	"github.com/rahuljoshua77/tameng/internal/soc/enrich"
	"github.com/rahuljoshua77/tameng/internal/soc/event"
	"github.com/rahuljoshua77/tameng/internal/soc/parse"
	"github.com/rahuljoshua77/tameng/internal/soc/sigma"
	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

type user struct {
	set    *detect.Set
	except []detect.Exception
	dec    *parse.Set
}

func (u *user) Rules(s *detect.Set)         { u.set = s }
func (u *user) Decoders(d *parse.Set)       { u.dec = d }
func (u *user) Except(x []detect.Exception) { u.except = x }

func catalog(t *testing.T) (*Catalog, *store.Store, *user) {
	t.Helper()
	st, err := store.Open(t.TempDir(), bytes.Repeat([]byte("k"), 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	c, u := NewCatalog(st, enrich.New()), &user{}
	if err := c.Load(context.Background(), "test"); err != nil {
		t.Fatal(err)
	}
	if err := c.Publish(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	return c, st, u
}

func TestStoredRulesBehaveLikeTheFiles(t *testing.T) {
	c, _, _ := catalog(t)
	want, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	if n := len(c.Set().Rules()); n != len(want) {
		t.Fatalf("%d of %d rules", n, len(want))
	}
	for _, r := range want {
		got := c.Set().Rule(r.ID)
		if got == nil || got.Quiet != r.Quiet || got.Level != r.Level || got.Title != r.Title {
			t.Errorf("%s: %+v", r.ID, got)
		}
		for _, x := range Check(c.Set(), got, c.Decoders(), c.enrich) {
			if !x.OK() {
				t.Errorf("%s, %s: %+v", r.ID, x.Test, x)
			}
		}
	}
}

const pair = `title: Voucher refused
id: shop-voucher-refused
name: voucher_refused
detection: {s: {event.action: voucher-refused}, condition: s}
level: low
---
title: Somebody guesses vouchers
id: shop-voucher-guessing
tags: [attack.t1110]
correlation: {type: event_count, rules: [voucher_refused], group-by: [source.ip], timespan: 10m, condition: {gte: %d}}
level: high
tameng:
  response: [Block the address.]
  tests:
    - {name: many, fires: true, events: [{"@repeat": 10, event.action: voucher-refused, source.ip: 203.0.113.9}]}
    - {name: one, fires: false, events: [{event.action: voucher-refused, source.ip: 203.0.113.9}]}
`

func TestOwnRules(t *testing.T) {
	ctx := context.Background()
	c, st, u := catalog(t)
	var bad *Invalid
	if _, err := c.Save(ctx, fmt.Sprintf(pair, 50), "alice", "", 0); !errors.As(err, &bad) {
		t.Fatalf("a rule whose own test fails was accepted: %v", err)
	}
	for name, src := range map[string]string{"no YAML": "{", "empty": "", "reference": strings.Replace(fmt.Sprintf(pair, 5), "[voucher_refused]", "[nothing]", 1)} {
		if _, err := c.Save(ctx, src, "alice", "", 0); !errors.As(err, &bad) {
			t.Errorf("%s: %v", name, err)
		}
	}
	rep, err := c.Save(ctx, fmt.Sprintf(pair, 5), "alice", "first", 0)
	if err != nil || len(rep.Advice) != 0 || len(rep.Tests) != 2 {
		t.Fatalf("%+v %v", rep, err)
	}
	if r := u.set.Rule("shop-voucher-refused"); r == nil || !r.Quiet {
		t.Error("the building block must not alert itself")
	}
	if _, err := c.Save(ctx, fmt.Sprintf(pair, 6), "bob", "second", 0); err != nil {
		t.Fatal(err)
	}
	if v, _ := st.RuleVersions(ctx, "shop-voucher-guessing"); len(v) != 2 || v[0].Author != "bob" || c.Version("shop-voucher-guessing") != 2 {
		t.Errorf("%+v", v)
	}
	var conflict *store.Conflict
	if err := c.Enable(ctx, "shop-voucher-refused", false); !errors.As(err, &conflict) {
		t.Errorf("another rule needs it: %v", err)
	}
	if err := c.Enable(ctx, "shop-voucher-guessing", false); err != nil || u.set.Rule("shop-voucher-guessing") != nil {
		t.Errorf("still in use (%v)", err)
	}
	if err := c.Drop(ctx, "shop-voucher-refused"); err != nil {
		t.Errorf("nobody needs it any more: %v", err)
	}
	if err := c.Drop(ctx, "ssh-brute-force"); err == nil {
		t.Error("a built-in rule was removed")
	}
	if _, err := c.Save(ctx, strings.ReplaceAll(fmt.Sprintf(pair, 5), "shop-voucher-guessing", "ssh-brute-force"), "a", "", 0); !errors.As(err, &conflict) {
		t.Errorf("a built-in rule was replaced: %v", err)
	}
}

// Whoever switches off a noisy rule loses its alerts, not the attacks that it is
// one step of.
func TestSwitchedOffRuleStillCountsForOthers(t *testing.T) {
	ctx := context.Background()
	c, _, u := catalog(t)
	at := time.Now().UTC().Add(-time.Hour)
	n := 0
	login := func(outcome string) *event.Event {
		n++
		at = at.Add(time.Second)
		return &event.Event{ID: event.Key(at, fmt.Sprint(n)), Time: at, Received: at, Dataset: "sshd", Log: event.Log{Product: "linux", Service: "sshd"}, Category: event.Authentication, Action: "login", Outcome: outcome,
			Fields: map[string]string{"source.ip": "203.0.113.9", "user.name": "root", "host.name": "web-1", "network.protocol": "ssh"}}
	}
	en := detect.NewEngine(u.set)
	attack := func() map[string]bool {
		out := map[string]bool{}
		for i := range 13 {
			e := login("failure")
			if i == 12 {
				e = login("success")
			}
			for _, f := range en.Advance(e, u.set.Match(sigma.Look(e))) {
				if f.Rule.ID == "ssh-brute-force" && !out[f.Rule.ID] && !f.New {
					t.Errorf("%s: an alert goes on that nobody has seen", f.Rule.ID)
				}
				out[f.Rule.ID] = true
			}
		}
		return out
	}
	if err := c.Enable(ctx, "ssh-brute-force", false); err != nil {
		t.Fatalf("a rule that others use cannot be switched off: %v", err)
	}
	en.Use(u.set)
	if got := attack(); got["ssh-brute-force"] || !got["login-guessed"] {
		t.Errorf("switched off: %v", got)
	}
	for _, f := range en.Flush() {
		if f.Rule.ID == "ssh-brute-force" {
			t.Error("it is told later")
		}
	}
	if err := c.Enable(ctx, "ssh-brute-force", true); err != nil {
		t.Fatal(err)
	}
	en.Use(u.set)
	if got := attack(); !got["ssh-brute-force"] {
		t.Errorf("switched on again: %v", got)
	}
	// Every built-in rule that raises alerts can be switched off, also all of them.
	for _, r := range u.set.Rules() {
		if !r.Quiet {
			if err := c.Enable(ctx, r.ID, false); err != nil {
				t.Errorf("%s: %v", r.ID, err)
			}
		}
	}
	if err := c.Load(ctx, "test"); err != nil {
		t.Fatal(err)
	}
	for _, r := range u.set.Rules() {
		if !r.Quiet && !r.Muted {
			t.Errorf("%s is on", r.ID)
		}
	}
}

func TestReplay(t *testing.T) {
	ctx := context.Background()
	c, st, _ := catalog(t)
	now := time.Now().UTC()
	var l []*event.Event
	for i := range 30 {
		at := now.Add(-time.Hour + time.Duration(i)*time.Second)
		l = append(l, &event.Event{ID: event.Key(at, fmt.Sprint(i)), Time: at, Received: at, Dataset: "shop", Category: event.Other, Action: "voucher-refused", Fields: map[string]string{"source.ip": fmt.Sprintf("203.0.113.%d", 1+i%2)}})
	}
	if err := st.AddEvents(ctx, l); err != nil {
		t.Fatal(err)
	}
	r, err := c.Replay(ctx, fmt.Sprintf(pair, 5), "", now.Add(-2*time.Hour), now)
	if err != nil || r.Events != 30 || r.Alerts != 2 || r.Different != 2 || !r.Complete {
		t.Errorf("%+v %v", r, err)
	}
	if n := len(r.Examples); n != 2 || r.Examples[0].Count != 15 {
		t.Errorf("%+v", r.Examples)
	}
	if _, n, _ := st.Alerts(ctx, store.AlertFilter{}, store.Page{}); n != 0 {
		t.Error("trying a rule must not raise an alert")
	}
	if r, err = c.Replay(ctx, "", "ssh-brute-force", now.Add(-2*time.Hour), now); err != nil || r.Alerts != 0 {
		t.Errorf("%+v %v", r, err)
	}
	if _, err = c.Replay(ctx, "", "nothing", now.Add(-2*time.Hour), now); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("%v", err)
	}
}

func TestOwnDecoder(t *testing.T) {
	ctx := context.Background()
	c, _, u := catalog(t)
	src := `name: shop
pattern: '^(?P<time>\S+) order (?P<event__action>\w+) from (?P<source__ip>\S+)$'
dataset: shop.orders
category: other
sample: '2026-12-27T08:00:00Z order refused from 203.0.113.9'
`
	if _, err := c.SaveDecoder(ctx, src, "alice", true); err != nil {
		t.Fatal(err)
	}
	e, err := u.dec.Decode(parse.Input{Format: "shop", Data: "2026-12-27T08:00:00Z order refused from 203.0.113.9"})
	if err != nil || e.Dataset != "shop.orders" || e.Get("source.ip") != "203.0.113.9" {
		t.Errorf("%+v %v", e, err)
	}
	if e, err = c.Decode(src, "", "2026-12-27T08:00:00Z order refused from 203.0.113.9"); err != nil || e.Dataset != "shop.orders" {
		t.Errorf("%+v %v", e, err)
	}
	var bad *Invalid
	if _, err := c.SaveDecoder(ctx, strings.Replace(src, "order refused", "nothing", 1), "alice", true); !errors.As(err, &bad) {
		t.Errorf("the sample does not fit: %v", err)
	}
	if err := c.DropDecoder(ctx, "shop"); err != nil {
		t.Error(err)
	}
}

// What an older version has accepted may be wrong for a newer one. The server
// has to start all the same, and to say what is missing.
func TestStartWithBrokenOwnRules(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(t.TempDir(), []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for id, src := range map[string]string{
		"old-syntax":    "title: Old\nid: old-syntax\nlevel: low\ndetection: {a: {x|gone: 1}, condition: a}\n",
		"old-reference": "title: Old\nid: old-reference\nlevel: low\ncorrelation: {type: event_count, rules: [was-built-in], group-by: [source.ip], timespan: 5m, condition: {gte: 3}}\n",
		"still-good":    "title: Good\nid: still-good\nlevel: low\ndetection: {a: {x: 1}, condition: a}\n",
	} {
		if err := st.SaveRules(ctx, map[string]string{id: src}, "alice", ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SaveDecoder(ctx, store.DecoderRow{Name: "old-app", Source: "name: old-app\npattern: '('\n", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	c := NewCatalog(st, enrich.New())
	if err := c.Load(ctx, "test"); err != nil {
		t.Fatalf("the server would not start: %v", err)
	}
	off := c.SwitchedOff()
	slices.Sort(off)
	if want := []string{"decoder old-app", "old-reference", "old-syntax"}; !slices.Equal(off, want) {
		t.Errorf("switched off: %q", off)
	}
	if c.Set().Rule("still-good") == nil || c.Set().Rule("ssh-brute-force") == nil {
		t.Error("the other rules are missing")
	}
	again := NewCatalog(st, enrich.New())
	if err := again.Load(ctx, "test"); err != nil || len(again.SwitchedOff()) != 0 {
		t.Errorf("second start: %q %v", again.SwitchedOff(), err)
	}
}
