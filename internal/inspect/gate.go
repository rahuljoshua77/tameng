package inspect

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
)

// A gate is a set of ASCII characters of which every match of a pattern
// contains at least one. A text with none of them cannot match, so the pattern
// is skipped. The set is derived from the pattern itself and never written by
// hand: a wrong one would silently blind a rule.
type gate struct {
	lo, hi uint64
	ok     bool // false: nothing is known, always run the pattern
}

func (g *gate) add(c rune) {
	if c < 64 {
		g.lo |= 1 << c
	} else {
		g.hi |= 1 << (c - 64)
	}
}

func (g gate) opens(text gate) bool { return !g.ok || g.lo&text.lo != 0 || g.hi&text.hi != 0 }

// charsOf records which ASCII characters s contains.
func charsOf(s string) (g gate) {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 128 {
			g.add(rune(c))
		}
	}
	return g
}

// has reports whether any of these characters occurs.
func (g gate) has(any string) bool {
	x := charsOf(any)
	return g.lo&x.lo != 0 || g.hi&x.hi != 0
}

// cost estimates how often ordinary text passes the gate.
func (g gate) cost() (n int) {
	for c := rune(0); c < 128; c++ {
		var one gate
		one.add(c)
		if g.lo&one.lo == 0 && g.hi&one.hi == 0 {
			continue
		}
		switch {
		case c >= 'a' && c <= 'z' || c == ' ':
			n += 20
		case c >= '0' && c <= '9' || c == '/' || c == '.' || c == '-':
			n += 10
		default:
			n++
		}
	}
	return n
}

func gateOf(pattern string) gate {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return gate{}
	}
	return derive(re)
}

func derive(re *syntax.Regexp) gate {
	best := func(a, b gate) gate {
		if !a.ok || b.ok && b.cost() < a.cost() {
			return b
		}
		return a
	}
	switch re.Op {
	case syntax.OpLiteral:
		var out gate
		for _, c := range re.Rune {
			// Case folding reaches outside ASCII (the Kelvin sign matches k).
			letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
			if c >= 128 || letter && re.Flags&syntax.FoldCase != 0 {
				continue
			}
			g := gate{ok: true}
			g.add(c)
			out = best(out, g)
		}
		return out
	case syntax.OpCharClass:
		g := gate{ok: true}
		for i := 0; i < len(re.Rune); i += 2 {
			if re.Rune[i+1] >= 128 {
				return gate{}
			}
			for c := re.Rune[i]; c <= re.Rune[i+1]; c++ {
				g.add(c)
			}
		}
		return g
	case syntax.OpCapture, syntax.OpPlus:
		return derive(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min > 0 {
			return derive(re.Sub[0])
		}
	case syntax.OpConcat:
		var out gate
		for _, s := range re.Sub {
			out = best(out, derive(s))
		}
		return out
	case syntax.OpAlternate:
		out := gate{ok: true}
		for _, s := range re.Sub {
			g := derive(s)
			if !g.ok {
				return gate{}
			}
			out.lo, out.hi = out.lo|g.lo, out.hi|g.hi
		}
		return out
	}
	return gate{}
}

// A need is a condition that every match of a pattern fulfils: the text contains
// certain words. Like a gate it is derived from the pattern, but it suits long
// texts, in which single characters rule out nothing.
type need struct {
	word string
	id   int32 // number of the word in a lexicon, 0 for none
	all  []*need
	any  []*need
}

func (n *need) met(s string) bool {
	switch {
	case n == nil:
		return true
	case n.word != "":
		return strings.Contains(s, n.word)
	case n.any != nil:
		for _, x := range n.any {
			if x.met(s) {
				return true
			}
		}
		return false
	}
	for _, x := range n.all {
		if !x.met(s) {
			return false
		}
	}
	return true
}

func needOf(pattern string) *need {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	return require(re)
}

func require(re *syntax.Regexp) *need {
	switch re.Op {
	case syntax.OpLiteral:
		if re.Flags&syntax.FoldCase == 0 {
			return &need{word: string(re.Rune)}
		}
	case syntax.OpCharClass:
		out := &need{}
		for i := 0; i < len(re.Rune); i += 2 {
			if re.Rune[i+1]-re.Rune[i] > 3 || len(out.any) > 4 {
				return nil // too many to be worth a search
			}
			for c := re.Rune[i]; c <= re.Rune[i+1]; c++ {
				out.any = append(out.any, &need{word: string(c)})
			}
		}
		if len(out.any) > 0 {
			return out
		}
	case syntax.OpCapture, syntax.OpPlus:
		return require(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min > 0 {
			return require(re.Sub[0])
		}
	case syntax.OpConcat:
		out := &need{}
		for _, s := range re.Sub {
			if n := require(s); n != nil {
				out.all = append(out.all, n)
			}
		}
		// The longest word is the least likely to be there.
		slices.SortStableFunc(out.all, func(a, b *need) int { return b.weight() - a.weight() })
		if len(out.all) > 0 {
			return out
		}
	case syntax.OpAlternate:
		out := &need{}
		for _, s := range re.Sub {
			n := require(s)
			if n == nil {
				return nil
			}
			out.any = append(out.any, n)
		}
		return out
	}
	return nil
}

// weight is the length of the shortest text that fulfils n.
func (n *need) weight() int {
	w := len(n.word)
	for i, x := range n.any {
		if v := x.weight(); i == 0 || v < w {
			w = v
		}
	}
	for _, x := range n.all {
		w += x.weight()
	}
	return w
}

// A part is a pattern together with what tells quickly that it cannot match.
type part struct {
	re    *onDemand
	gate  gate
	need  *need
	group *dfa // tells whether this pattern or a related one can match
}

// An onDemand pattern is compiled when a text first needs it, which for most of them
// never happens. The tests compile every one.
type onDemand struct {
	expr string
	once sync.Once
	re   *regexp.Regexp
}

func (l *onDemand) get() *regexp.Regexp {
	l.once.Do(func() {
		if l.re == nil {
			l.re = regexp.MustCompile(l.expr)
		}
	})
	return l.re
}

// prepared is what is worked out from the rules before the first text can be
// judged.
type prepared struct {
	parts []part   // the alternatives of all rules one after the other
	from  []int    // those of rule i begin here
	words *lexicon // finds the words that they need
	// any says whether a text needs a closer look at all; the second one is for
	// rules that distinguish capital letters.
	any [2]*dfa
}

// ready builds the tables when the first text is judged. That takes a moment and
// a lot of memory, and most commands of the program never judge a text.
var ready = sync.OnceValue(func() *prepared {
	var list []part
	var from []int
	var b lexiconBuilder
	for _, r := range rules {
		from = append(from, len(list))
		// Most patterns list many ways to do one thing, and one alternative with
		// nothing but common characters would otherwise make the whole pattern run
		// on every text.
		list = append(list, split(r.re, r.check == nil && !r.closes)...)
	}
	groups, members := map[string]*dfa{}, map[string][]string{}
	var each [2][]string
	name := func(r *rule) string { return fmt.Sprint(r.method, r.cased) }
	for i := range rules {
		for k := from[i]; k < append(from, len(list))[i+1]; k++ {
			members[name(&rules[i])] = append(members[name(&rules[i])], list[k].re.expr)
			each[cased(&rules[i])] = append(each[cased(&rules[i])], list[k].re.expr)
		}
	}
	for n, patterns := range members {
		groups[n] = newDFA(patterns)
	}
	for i := range rules {
		for k := from[i]; k < append(from, len(list))[i+1]; k++ {
			list[k].group = groups[name(&rules[i])]
		}
	}
	for i := range list {
		b.add(i, list[i].need)
	}
	return &prepared{list, append(from, len(list)), b.build(len(list)), [2]*dfa{newDFA(each[0]), newDFA(each[1])}}
})

// Warm prepares everything now, so that the first visitor does not wait for it,
// and gives back the memory that only this needed.
func Warm() {
	for _, d := range ready().any {
		d.possible("")
	}
	leaking()
	debug.FreeOSMemory()
}

func cased(r *rule) int {
	if r.cased {
		return 1
	}
	return 0
}

// split returns patterns that together match exactly what re matches. Each of
// them has a filter of its own, and those that begin with a fixed character are
// much faster to search for.
func split(re *regexp.Regexp, may bool) (out []part) {
	p := re.String()
	tree, err := syntax.Parse(p, syntax.Perl)
	var all []string
	if err == nil && may {
		all = fan(tree)
	}
	if len(all) < 2 {
		return []part{{re: &onDemand{expr: p, re: re}, gate: gateOf(p), need: needOf(p)}}
	}
	for _, p := range all {
		out = append(out, part{re: &onDemand{expr: p}, gate: gateOf(p), need: needOf(p)})
	}
	return out
}

// fan writes (a|b)c as ac and bc. Writing a tree down takes long when it holds
// large sets of characters, so what the alternatives share is written once.
func fan(re *syntax.Regexp) []string {
	const most = 12
	switch re.Op {
	case syntax.OpAlternate:
		var out []string
		for _, s := range re.Sub {
			out = append(out, fan(s)...)
		}
		return out
	case syntax.OpCharClass:
		var out []string
		for i := 0; i < len(re.Rune); i += 2 {
			if len(out)+int(re.Rune[i+1]-re.Rune[i]) >= most {
				return []string{re.String()}
			}
			for c := re.Rune[i]; c <= re.Rune[i+1]; c++ {
				out = append(out, (&syntax.Regexp{Op: syntax.OpLiteral, Flags: re.Flags &^ syntax.FoldCase, Rune: []rune{c}}).String())
			}
		}
		if len(out) > 0 {
			return out
		}
	case syntax.OpCapture:
		return fan(re.Sub[0])
	case syntax.OpConcat:
		first := fan(re.Sub[0])
		if len(first) < 2 || len(first) > most {
			break
		}
		rest := (&syntax.Regexp{Op: syntax.OpConcat, Flags: re.Flags, Sub: re.Sub[1:]}).String()
		out := make([]string, len(first))
		for i, f := range first {
			out[i] = "(?:" + f + ")(?:" + rest + ")"
		}
		return out
	}
	return []string{re.String()}
}

// A sieve is a pattern for short texts that nearly never match.
type sieve struct {
	expr  string
	once  sync.Once
	parts []part
	words *lexicon
}

func sieveOf(expr string) *sieve { return &sieve{expr: expr} }

func (s *sieve) prepare() {
	s.parts = split(rx(s.expr), true)
	var b lexiconBuilder
	for i := range s.parts {
		b.add(i, s.parts[i].need)
	}
	s.words = b.build(len(s.parts))
}

// FindString returns a match or "". When there are several, it need not be the
// leftmost one.
func (s *sieve) FindString(text string) string {
	s.once.Do(s.prepare)
	t := s.words.read(text)
	if !t.may.any(0, len(s.parts)) {
		return ""
	}
	for i := range s.parts {
		if p := &s.parts[i]; t.may.has(i) && p.gate.opens(t.chars) && p.need.in(&t) {
			if at := p.re.get().FindStringIndex(text); at != nil && at[1] > at[0] {
				return text[at[0]:at[1]]
			}
		}
	}
	return ""
}

func (s *sieve) MatchString(text string) bool { return s.FindString(text) != "" }
