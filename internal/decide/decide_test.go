package decide

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func sig(rule string, fam core.Family, conf float64, decisive bool) core.Signal {
	return core.Signal{Rule: rule, Method: "sqli", Family: fam, Confidence: conf, Decisive: decisive}
}

func TestOneExpressionCanRefuseButNotBan(t *testing.T) {
	tr := NewTrust((&clock{time.Unix(1e9, 0)}).now)
	for name, c := range map[string]struct {
		signals []core.Signal
		want    Action
	}{
		"one pattern":                {[]core.Signal{sig("a", core.FamSignature, .95, false)}, Deny},
		"several patterns, one kind": {[]core.Signal{sig("a", core.FamSignature, .95, false), sig("b", core.FamSignature, .95, false), sig("c", core.FamSignature, .95, false)}, Deny},
		"two kinds of evidence":      {[]core.Signal{sig("a", core.FamSignature, .9, false), sig("b", core.FamBehaviour, .6, false)}, Block},
		"one decisive proof":         {[]core.Signal{sig("a", core.FamSignature, .97, true)}, Block},
		"AI very sure, on its own":   {[]core.Signal{sig("ai", core.FamAI, 1, true)}, Observe},
		"weak signal":                {[]core.Signal{sig("a", core.FamSignature, .2, false)}, Allow},
		"no signal at all":           {nil, Allow},
	} {
		if d := Fuse(c.signals, 0, tr.At("GET /", false)); d.Action != c.want {
			t.Errorf("%s: %s (%.2f), want %s", name, d.Action, d.Score, c.want)
		}
	}
}

func placed(rule string, fam core.Family, where string) []core.Signal {
	return []core.Signal{{Rule: rule, Method: "sqli", Family: fam, Confidence: .93, Decisive: fam == core.FamSignature, Where: where}}
}

// hitRegulars lets regular visitors from five networks meet a rule for a while.
func hitRegulars(c *clock, tr *Trust, route string, sigs []core.Signal) (out []Limit) {
	for i := range 15 {
		out = append(out, tr.See(fmt.Sprint("net", i%5), route, true, sigs)...)
		c.t = c.t.Add(time.Minute)
	}
	return out
}

// Relief that comes by itself must be worth nothing to an attacker who behaved
// well for a while in order to look established.
func TestARuleIsLimitedOnlyForEstablishedVisitorsInOnePlace(t *testing.T) {
	c := &clock{time.Unix(1e9, 0)}
	tr := NewTrust(c.now)
	bad := placed("bad", core.FamSignature, "query:q")
	for i := range 50 { // newcomers cannot limit anything
		tr.See(fmt.Sprint("new", i), "GET /search", false, bad)
	}
	for range 50 { // nor can one network, whatever it calls itself
		tr.See("net1", "GET /search", true, bad)
		c.t = c.t.Add(time.Minute)
	}
	if tr.Limited("bad") {
		t.Fatal("limited by newcomers or by one network")
	}
	got := hitRegulars(c, tr, "GET /search", bad)
	if len(got) != 1 || got[0].Rule != "bad" || got[0].Place != "GET /search query:q" || !got[0].Refuses || got[0].Networks != 5 {
		t.Fatalf("not limited, or not in the right place: %+v", got)
	}
	for name, x := range map[string]struct {
		route   string
		trusted bool
		sigs    []core.Signal
		want    Action
	}{
		"established, same place": {"GET /search", true, bad, Deny}, // what the request contains keeps being refused
		"newcomer, same place":    {"GET /search", false, bad, Block},
		"established, other page": {"GET /other", true, bad, Block},
		"established, other name": {"GET /search", true, placed("bad", core.FamSignature, "query:page"), Block},
		"with other evidence":     {"GET /search", true, append(placed("other", core.FamBehaviour, ""), bad...), Block},
	} {
		if d := Fuse(x.sigs, 0, tr.At(x.route, x.trusted)); d.Action != x.want {
			t.Errorf("%s: %s, want %s", name, d.Action, x.want)
		}
	}
	if d := Fuse(bad, 0, tr.At("GET /search", true)); !d.Excused {
		t.Error("the refusal is held against an established visitor")
	}
	if !tr.Restore("bad") || tr.Limited("bad") || Fuse(bad, 0, tr.At("GET /search", true)).Action != Block {
		t.Error("an operator cannot restore it")
	}
}

// A new version of the site can make wrong what was learned about the old one.
func TestWhatIsUsualCanChange(t *testing.T) {
	c := &clock{time.Unix(1e9, 0)}
	tr := NewTrust(c.now)
	odd := placed("profile.type-break", core.FamProfile, "body:note")
	if Fuse(odd, 0, tr.At("POST /orders", true)).Action != Deny {
		t.Fatal("precondition failed")
	}
	if got := hitRegulars(c, tr, "POST /orders", odd); len(got) != 1 || got[0].Refuses {
		t.Fatalf("not limited: %+v", got)
	}
	if d := Fuse(odd, 0, tr.At("POST /orders", true)); d.Action == Deny || d.Action == Block {
		t.Errorf("an established visitor is still refused: %s", d.Action)
	}
	if d := Fuse(odd, 0, tr.At("POST /orders", false)); d.Action != Deny {
		t.Errorf("everybody profits: %s", d.Action)
	}
}

// Five of a thousand regular visitors prove nothing about a rule.
func TestAFewVisitorsAmongManyDoNotLimitARule(t *testing.T) {
	c := &clock{time.Unix(1e9, 0)}
	tr := NewTrust(c.now)
	bad := placed("bad", core.FamSignature, "query:q")
	tr.See("net0", "GET /search", true, bad)
	for i := range 100 {
		tr.See(fmt.Sprint("other", i), "GET /search", true, nil)
	}
	if got := hitRegulars(c, tr, "GET /search", bad); len(got) != 0 {
		t.Errorf("5 of 105 networks limited it: %+v", got)
	}
}

func TestFeedbackMovesWeight(t *testing.T) {
	tr := NewTrust(time.Now)
	tr.Feedback([]string{"a"}, false, 1)
	one := tr.Weight("a")
	for range 10 {
		tr.Feedback([]string{"a"}, false, 1)
	}
	if one >= 1 || one < .85 || tr.Weight("a") > .6 {
		t.Fatalf("one mistake %.2f, eleven mistakes %.2f", one, tr.Weight("a"))
	}
}

func TestBlocksGetLongerButNeverPermanent(t *testing.T) {
	c := &clock{time.Unix(1e9, 0)}
	e := NewEnforcer(c.now)
	w := Who{Client: "c1", Session: "s1", Address: "a1"}
	for i, want := range []time.Duration{5 * time.Minute, 30 * time.Minute, 2 * time.Hour, 24 * time.Hour, 24 * time.Hour} {
		b := e.Add(w, BlockEntry{Method: "sqli"})
		if b.Until.Sub(c.t) != want {
			t.Fatalf("block %d lasts %v, want %v", i+1, b.Until.Sub(c.t), want)
		}
		if e.Check("c1") == nil || e.Check("c2", "a1") != nil {
			t.Fatal("wrong scope: only that client may be affected")
		}
		c.t = b.Until.Add(time.Second)
		if e.Check("c1", "s1") != nil {
			t.Fatal("did not lift by itself")
		}
	}
	e.Add(Who{Client: "c2", Address: "a1"}, BlockEntry{Method: "sqli"})
	if e.Check("a1") != nil {
		t.Fatal("the address was blocked too early")
	}
	e.Add(Who{Client: "c3", Address: "a1"}, BlockEntry{Method: "sqli"})
	e.Add(Who{Client: "c4", Address: "a1"}, BlockEntry{Method: "sqli"})
	if e.Check("a1") == nil {
		t.Fatal("a visitor who changes fingerprints was not stopped")
	}
}

func TestRepeatingOneThingWeighsLessThanTryingMany(t *testing.T) {
	now := time.Date(2026, 1, 5, 8, 0, 0, 0, time.UTC)
	count := func(cause func(int) string) int {
		e := NewEnforcer(func() time.Time { return now })
		for i := 1; i < 50; i++ {
			if own, _ := e.Denied(Who{Client: "c"}, Cause{Name: cause(i)}); own {
				return i
			}
		}
		return 0
	}
	if n := count(func(i int) string { return fmt.Sprint("rule", i) }); n != 4 {
		t.Errorf("four different attacks: blocked at %d", n)
	}
	if n := count(func(int) string { return "" }); n != 4 {
		t.Errorf("behaviour: blocked at %d", n)
	}
	if n := count(func(int) string { return "xss.script body:page" }); n != 10 {
		t.Errorf("one field that is repeated: blocked at %d", n)
	}
}

func TestPatienceAndNewBrowsersDoNotHelp(t *testing.T) {
	c := &clock{time.Date(2026, 1, 5, 8, 0, 0, 0, time.UTC)}
	run := func(gap time.Duration, who func(i int) Who, cause func(i int) Cause, restart bool) (own, wide int) {
		e := NewEnforcer(c.now)
		for i := 1; i < 60; i++ {
			a, b := e.Denied(who(i), cause(i))
			if a {
				return i, 0
			}
			if b {
				return 0, i
			}
			if restart {
				raw, _ := json.Marshal(e.Remember())
				var m Memory
				if err := json.Unmarshal(raw, &m); err != nil {
					t.Fatal(err)
				}
				e = NewEnforcer(c.now)
				e.Recall(m)
			}
			c.t = c.t.Add(gap)
		}
		return 0, 0
	}
	one := func(int) Who { return Who{Client: "c", Address: "a"} }
	many := func(i int) Who { return Who{Client: fmt.Sprint("c", i), Address: "a"} }
	shared := func(i int) Who { return Who{Client: fmt.Sprint("c", i)} } // many people use the address
	new := func(i int) Cause { return Cause{Name: fmt.Sprint("rule", i)} }
	same := func(int) Cause { return Cause{Name: "xss.script body:page"} }
	old := func(int) Cause { return Cause{Brief: true} }
	for _, x := range []struct {
		name      string
		gap       time.Duration
		who       func(int) Who
		cause     func(int) Cause
		restart   bool
		own, wide int
	}{
		{"something else every half hour", 30 * time.Minute, one, new, false, 8, 0},
		{"the same with restarts", 30 * time.Minute, one, new, true, 8, 0},
		{"something else every four hours", 4 * time.Hour, one, new, false, 0, 0},
		{"a page that repeats one field all day", 30 * time.Minute, one, same, false, 0, 0},
		{"an old program with a wrong password", 30 * time.Minute, one, old, false, 0, 0},
		{"a new browser each time", time.Second, many, new, false, 0, 8},
		{"a new browser each time, slowly", 30 * time.Minute, many, new, false, 0, 16},
		{"many people behind one address", time.Second, shared, new, false, 0, 0},
	} {
		if own, wide := run(x.gap, x.who, x.cause, x.restart); own != x.own || wide != x.wide {
			t.Errorf("%s: client blocked at %d, address at %d, want %d and %d", x.name, own, wide, x.own, x.wide)
		}
	}
}

func TestARestartIsNoFreshStart(t *testing.T) {
	c := &clock{time.Unix(1e9, 0)}
	e := NewEnforcer(c.now)
	for range 3 {
		c.t = e.Add(Who{Client: "c"}, BlockEntry{}).Until.Add(time.Minute)
	}
	m, blocks := e.Remember(), e.List()
	e = NewEnforcer(c.now)
	e.Recall(m)
	e.Load(blocks)
	if b := e.Add(Who{Client: "c"}, BlockEntry{}); b.Until.Sub(c.t) != 24*time.Hour {
		t.Errorf("the fourth block lasts %v", b.Until.Sub(c.t))
	}
}
