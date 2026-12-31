package inspect

import (
	"math/rand/v2"
	"regexp/syntax"
	"strings"
	"testing"
)

// sample writes a random string that matches re, ignoring anchors.
func sample(re *syntax.Regexp, rng *rand.Rand, b *strings.Builder) {
	switch re.Op {
	case syntax.OpLiteral:
		for _, c := range re.Rune {
			b.WriteRune(c)
		}
	case syntax.OpCharClass:
		if len(re.Rune) == 0 {
			return
		}
		i := rng.IntN(len(re.Rune)/2) * 2
		lo, hi := re.Rune[i], min(re.Rune[i+1], re.Rune[i]+200)
		b.WriteRune(lo + rune(rng.IntN(int(hi-lo)+1)))
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		b.WriteRune([]rune("ax 1é")[rng.IntN(5)])
	case syntax.OpCapture:
		sample(re.Sub[0], rng, b)
	case syntax.OpConcat:
		for _, s := range re.Sub {
			sample(s, rng, b)
		}
	case syntax.OpAlternate:
		sample(re.Sub[rng.IntN(len(re.Sub))], rng, b)
	case syntax.OpStar, syntax.OpPlus, syntax.OpQuest, syntax.OpRepeat:
		lo, hi := 0, 2
		switch re.Op {
		case syntax.OpPlus:
			lo = 1
		case syntax.OpQuest:
			hi = 1
		case syntax.OpRepeat:
			lo, hi = re.Min, re.Min+2
			if re.Max >= 0 {
				hi = min(hi, re.Max)
			}
		}
		for range lo + rng.IntN(hi-lo+1) {
			sample(re.Sub[0], rng, b)
		}
	}
}

// tries is how many random samples a test draws. make race runs with -short:
// it looks for races, and the random comparisons are as good with fewer.
func tries(full, short int) int {
	if testing.Short() {
		return short
	}
	return full
}

// Whatever a rule can match must pass its gate; otherwise the shortcut would
// hide attacks. Matching strings are generated from each pattern itself.
func TestGatesNeverHideAMatch(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 7))
	partList, from, vocabulary := ready().parts, ready().from, ready().words
	matched := 0
	for i, r := range rules {
		re, err := syntax.Parse(r.re.String(), syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		own := 0
		for range tries(3000, 600) {
			var b strings.Builder
			sample(re, rng, &b)
			if s := b.String(); r.re.MatchString(s) {
				own++
				found := false
				for k := from[i]; k < from[i+1]; k++ {
					p := &partList[k]
					if !p.re.get().MatchString(s) {
						continue
					}
					found = true
					if !p.gate.opens(charsOf(s)) {
						t.Fatalf("%s matches %q but its gate is closed", r.id, s)
					}
					if !p.need.met(s) {
						t.Fatalf("%s matches %q but the word search skips it", r.id, s)
					}
					if read := vocabulary.read(s); !read.may.has(k) || !p.need.in(&read) || read.chars != charsOf(s) {
						t.Fatalf("%s matches %q but the lexicon skips it", r.id, s)
					}
				}
				if !found {
					t.Fatalf("%s matches %q but none of its parts does", r.id, s)
				}
			}
		}
		if own < tries(100, 20) {
			t.Errorf("%s: only %d samples match, so this test proves nothing for it", r.id, own)
		}
		matched += own
	}
	t.Logf("%d matching samples from %d rules", matched, len(rules))
}

func BenchmarkOrdinaryRequest(b *testing.B) {
	Warm()
	f := &Field{In: "header", Name: "User-Agent", Raw: "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36"}
	f.Norm = Normalize(f.Raw)
	for b.Loop() {
		matchField(f, f.Norm.Text, f.Norm.Lower, "", false, &work{left: maxWork})
	}
}
