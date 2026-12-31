package inspect

import (
	"math/rand/v2"
	"regexp"
	"regexp/syntax"
	"strings"
	"sync"
	"testing"
)

// The automaton must find whatever the regexp package finds.
func TestDFANeverHidesAMatch(t *testing.T) {
	patterns := []string{`a+b`, `^ab|cd$`, `\bor\b\s*\d`, `(?i)select\s+k`, `[^a-z]x.{0,9}y`, `(?m)^b.$`, `\Bab\B`, `é+|\x{2028}z`, `a{3,7}c`, `(?s)a.c`, `\bé|_\b`, `$^`, `x*$`}
	exact := map[string]*regexp.Regexp{}
	for _, p := range patterns {
		exact[p] = regexp.MustCompile(p)
	}
	rng := rand.New(rand.NewPCG(3, 9))
	alphabet := []string{"a", "b", "c", "d", "x", "y", "or", "1", " ", "\n", "_", "é", "\u2028", "z", "select", "SELECT", "\u212a", "k", "\xff", "-"}
	hits, sure, all := 0, 0, 0
	for _, p := range patterns {
		d := newDFA([]string{p})
		for range 4000 {
			var b strings.Builder
			for range rng.IntN(9) {
				b.WriteString(alphabet[rng.IntN(len(alphabet))])
			}
			s := b.String()
			want, got := exact[p].MatchString(s), d.possible(s)
			if want && !got {
				t.Fatalf("%q matches %q, the automaton says no", p, s)
			}
			if want {
				hits++
			} else if all++; !got {
				sure++
			}
		}
	}
	t.Logf("%d matches; %d of %d others excluded", hits, sure, all)
	if hits < 3000 || sure*100 < all*97 {
		t.Error("the test texts or the automaton are too weak")
	}
}

func TestDFAOfAllRules(t *testing.T) {
	rng := rand.New(rand.NewPCG(5, 5))
	partList, from := ready().parts, ready().from
	for i, r := range rules {
		re, _ := syntax.Parse(r.re.String(), syntax.Perl)
		for range tries(300, 80) {
			var b strings.Builder
			b.WriteString([]string{"", "the order and ", "x='", "1 "}[rng.IntN(4)])
			sample(re, rng, &b)
			b.WriteString([]string{"", " from here", "' or", "\n"}[rng.IntN(4)])
			s := b.String()
			for k := from[i]; k < from[i+1]; k++ {
				if partList[k].re.get().MatchString(s) && !partList[k].group.possible(s) {
					t.Fatalf("%s matches %q, its group says no", r.id, s)
				}
			}
		}
	}
}

func TestDFAInParallel(t *testing.T) {
	d := newDFA([]string{`union\s+select`, `\b(?:and|or)\b.{0,40}=`})
	var wg sync.WaitGroup
	for w := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rng := rand.New(rand.NewPCG(uint64(w), 1))
			for range 3000 {
				s := strings.Repeat("a sand castle or two ", rng.IntN(5)) + string(rune('a'+rng.IntN(26)))
				if d.possible(s) || !d.possible(s+"union  select") {
					t.Errorf("wrong answer for %q", s)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func FuzzDFA(f *testing.F) {
	f.Add("id=1' or 1=1 -- ")
	f.Add("<img src=x onerror=alert(1)>")
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 4096 {
			return
		}
		partList, from := ready().parts, ready().from
		for i, r := range rules {
			for k := from[i]; k < from[i+1]; k++ {
				if p := &partList[k]; p.re.get().MatchString(s) && !p.group.possible(s) {
					t.Fatalf("%s matches %q, its group says no", r.id, s)
				}
			}
		}
	})
}
