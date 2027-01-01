package heal

import (
	"fmt"
	"github.com/rahuljoshua77/tameng/internal/inspect"
	"testing"
	"time"
)

func TestBreaker(t *testing.T) {
	now := time.Unix(1e9, 0)
	b := NewBreaker(func() time.Time { return now }, 3, 5*time.Second, 15*time.Second)
	for range 2 {
		b.Fail("x", false, 0)
	}
	b.OK()
	for range 3 {
		if !b.Allow() {
			t.Fatal("opened too early")
		}
		b.Fail("x", false, 0)
	}
	if b.Allow() {
		t.Fatal("did not open after three failures")
	}
	now = now.Add(6 * time.Second)
	if !b.Allow() || b.Allow() {
		t.Fatal("after the pause only one attempt may pass")
	}
	b.Fail("x", false, 0)
	now = now.Add(6 * time.Second)
	if b.Allow() {
		t.Fatal("the second pause must be longer")
	}
	now = now.Add(10 * time.Second)
	if !b.Allow() {
		t.Fatal("does not try again")
	}
	b.OK()
	if s, _, _ := b.State(); s != "closed" {
		t.Fatal(s)
	}
	b.Fail("wrong key", true, 0)
	if b.Allow() {
		t.Fatal("an error that cannot recover must open it at once")
	}
}

func TestUnsafePatternsAreRejected(t *testing.T) {
	ps := NewPatches(time.Now, Benign())
	for _, p := range []string{".*.*.*", "[a-z]+[a-z]+", "a|b|c|d|e", "(((((((", "semoga", "semangat|x' or", ".{0,99}"} {
		if _, err := ps.Propose(Patch{Route: "GET /s", Field: "query:q", Kind: "regex", Pattern: p, Origin: "ai"}, []string{"x' or 1=1 semoga aaa"}); err == nil {
			t.Errorf("pattern %q was accepted", p)
		}
	}
	good := Patch{Route: "GET /s", Field: "query:q", Kind: "regex", Pattern: `'\s*or\s+1=1`, Origin: "ai"}
	if _, err := ps.Propose(good, []string{"other text"}); err == nil {
		t.Error("a pattern that does not match the evidence was accepted")
	}
	if p, err := ps.Propose(good, []string{"x' or 1=1"}); err != nil || p.State != Shadow {
		t.Errorf("a reasonable pattern was rejected or active at once: %v %v", p.State, err)
	}
}

func query(name, value string) *inspect.Request {
	f := inspect.Field{In: "query", Name: name, Raw: value}
	f.Norm.Text, f.Norm.Lower = value, value
	return &inspect.Request{Fields: []inspect.Field{f}}
}

// Ordinary visitors whom Tameng does not know yet count as well: a patch that
// keeps hitting them must not be promoted until it refuses them.
func TestAPatchThatHitsOrdinaryVisitorsIsNotPromoted(t *testing.T) {
	now := time.Unix(1.7e9, 0)
	ps := NewPatches(func() time.Time { return now }, Benign())
	p, err := ps.Propose(Patch{Route: "GET /list", Field: "query:page", Kind: "type", Type: "int", Method: "sqli", Origin: "profile"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	refused := 0
	for i := range 2000 {
		now = now.Add(5 * time.Second)
		v := "2"
		if i%2 == 1 {
			v = "last" // half of the visitors use the link to the last page
		}
		out, _ := ps.Evaluate("GET /list", fmt.Sprintf("c_%d", i), fmt.Sprintf("n_%d", i%200), false, false, query("page", v))
		refused += len(out)
	}
	l := ps.List()
	if refused > 0 {
		t.Errorf("%s is %s with %d hits; %d of 1000 harmless requests got a refusing signal", p.ID, l[0].State, l[0].Hits, refused)
	}
}

// Patches on routes that nobody uses any more must not count against the maximum
// for ever.
func TestPatchesOnDeadRoutesExpire(t *testing.T) {
	now := time.Unix(1.7e9, 0)
	ps := NewPatches(func() time.Time { return now }, nil)
	for i := range maxPatches {
		if _, err := ps.Propose(Patch{Route: fmt.Sprintf("GET /old%d", i), Field: "query:id", Kind: "type", Type: "int"}, nil); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(60 * 24 * time.Hour)
	if _, err := ps.Propose(Patch{Route: "GET /new", Field: "query:id", Kind: "type", Type: "int"}, nil); err != nil {
		t.Errorf("60 days later: %v", err)
	}
}

// An object or a list has no text of its own, and a patch for a number refuses
// it all the same.
func TestAnObjectWhereANumberBelongsIsAHit(t *testing.T) {
	ps := NewPatches(time.Now, Benign())
	if _, err := ps.Propose(Patch{Route: "POST /list", Field: "body:id", Kind: "type", Type: "int"}, nil); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"object", "array"} {
		ps.Evaluate("POST /list", "c_1", "n_1", false, true, &inspect.Request{Fields: []inspect.Field{{In: "body", Name: "id", Kind: kind}}})
	}
	if l := ps.List(); l[0].Hits != 2 {
		t.Errorf("%d hits", l[0].Hits)
	}
}
