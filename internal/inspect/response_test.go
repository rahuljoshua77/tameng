package inspect

import (
	"fmt"
	"math/rand/v2"
	"regexp/syntax"
	"strings"
	"testing"
)

// Whatever a leak pattern can match must contain the words it needs.
func TestNeededWordsNeverHideALeak(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 9))
	for i, l := range leaks {
		for _, p := range l.res {
			if p.need == nil {
				t.Errorf("%s: %s needs no word and would run on every response", l.id, p.re)
			}
			tree, err := syntax.Parse(p.re.String(), syntax.Perl)
			if err != nil {
				t.Fatal(err)
			}
			own := 0
			for range 2000 {
				var b strings.Builder
				sample(tree, rng, &b)
				if s := b.String(); p.re.MatchString(s) {
					own++
					if read := leakWords.read(s); !read.may.has(i) || p.find(&read) == "" {
						t.Fatalf("%s matches %q but the word search skips it", l.id, s)
					}
				}
			}
			if own < 100 {
				t.Errorf("%s: only %d samples of %s match, so this test proves nothing for it", l.id, own, p.re)
			}
		}
	}
}

// personal must count exactly what the plain patterns count.
func TestPersonalDataCountMatchesThePatterns(t *testing.T) {
	nik, phone := rx(`\b\d{16}\b`), rx(`(?:\+62|\b62|\b0)8\d{8,11}\b`)
	pieces := []string{"0000", "08", "628", "+62", "8", "12345678", "00000000", "a", "_", " ", "@", "@@", ".", "-", "+", "%", "example", ".com", "x@example.com", "\"", ",", "é", "\n", "0800000", "0000000000000000"}
	rng := rand.New(rand.NewPCG(5, 5))
	found := 0
	for range 60000 {
		var b strings.Builder
		for range 1 + rng.IntN(14) {
			b.WriteString(pieces[rng.IntN(len(pieces))])
		}
		s, want := b.String(), map[string]struct{}{}
		for _, m := range nik.FindAllString(s, -1) {
			want[m] = struct{}{}
		}
		for _, m := range phone.FindAllString(s, -1) {
			want[strings.TrimPrefix(m, "+")] = struct{}{} // one number, written two ways
		}
		for _, m := range reEmail.FindAllString(s, -1) {
			want[m] = struct{}{}
		}
		if got := personal(s); got != len(want) {
			t.Fatalf("%q: counted %d, the patterns find %d: %q", s, got, len(want), want)
		}
		found += len(want)
	}
	if found < 5000 {
		t.Fatalf("only %d items generated; the comparison proves little", found)
	}
}

func BenchmarkResponse(b *testing.B) {
	var list strings.Builder
	for i := 0; list.Len() < 256<<10; i++ {
		fmt.Fprintf(&list, `{"id":%d,"title":"Books for the library at Example Street (phase %d)","amount":%d,"url":"https://www.example.com/c/%d"},`, i, i%7, i*1000, i)
	}
	for _, c := range []struct{ name, body string }{{"2KB", list.String()[:2048]}, {"256KB", list.String()}, {"256KB-at-signs", strings.Repeat("a@", 128<<10)}, {"256KB-digits", strings.Repeat("0812345678 ", 24<<10)}} {
		b.Run(c.name, func(b *testing.B) {
			b.SetBytes(int64(len(c.body)))
			for b.Loop() {
				Response([]byte(c.body), 50)
			}
		})
	}
}
