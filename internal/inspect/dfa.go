package inspect

import (
	"regexp/syntax"
	"slices"
	"sync"
	"sync/atomic"
	"unicode"
	"unicode/utf8"
)

// A dfa answers one question about a group of patterns: can any of them match
// somewhere in this text? It reads every character once, however many patterns
// there are, while the regexp package follows all possibilities of one pattern
// at a time. Ordinary text gets a "no", and the patterns never run.
//
// A "no" is certain. A "yes" is not, because long repetitions are not counted:
// x{0,60} is read as x*. The patterns themselves have the last word.
//
// The automaton is built while it is used, and only the part that real texts
// reach (Thompson, 1968; RE2 works the same way).
type dfa struct {
	insts  []syntax.Inst
	starts []uint32
	ascii  [utf8.RuneSelf]uint16
	bounds []rune   // first character of each class
	reps   []rune   // one character of each class
	kinds  []before // what each class means for \b and ^ at the next character

	mu    sync.Mutex
	first atomic.Pointer[dfaState]
	index map[string]*dfaState
	fresh []*entry // what begins with a character, by kind of the one before and class
	count int
	mark  []uint32 // instructions seen in the current step
	step  uint32
}

// An entry holds the instructions that a new match has reached after its first
// character. It is the same in every state.
type entry struct {
	pcs  []uint32
	done bool
}

type before uint8

const (
	atStart before = iota
	afterLine
	afterWord
	afterOther
)

// A dfaState is everything that can still become a match.
type dfaState struct {
	next []atomic.Pointer[dfaState]
	pcs  []uint32
	prev before
}

// matched is reached when a pattern fits.
var matched = &dfaState{}

const (
	maxStatesKept  = 3000
	maxStatesBuilt = 200 // for one text; whoever forces more gets the slow way
)

func newDFA(patterns []string) *dfa {
	d := &dfa{}
	for _, p := range patterns {
		tree, err := syntax.Parse(p, syntax.Perl)
		if err != nil {
			panic(err)
		}
		prog, err := syntax.Compile(loosen(tree).Simplify())
		if err != nil {
			panic(err)
		}
		base := uint32(len(d.insts))
		for _, in := range prog.Inst {
			in.Out += base
			if in.Op == syntax.InstAlt || in.Op == syntax.InstAltMatch {
				in.Arg += base
			}
			d.insts = append(d.insts, in)
		}
		d.starts = append(d.starts, base+uint32(prog.Start))
	}
	d.classes()
	d.mark = make([]uint32, len(d.insts))
	d.fresh = make([]*entry, 4*(len(d.reps)+1))
	d.reset()
	return d
}

// loosen makes a pattern match more, so that nothing has to be counted.
func loosen(re *syntax.Regexp) *syntax.Regexp {
	out := *re
	out.Sub = make([]*syntax.Regexp, len(re.Sub))
	for i, s := range re.Sub {
		out.Sub[i] = loosen(s)
	}
	if re.Op == syntax.OpRepeat && (re.Max < 0 || re.Max > 4) {
		out.Min, out.Max = min(re.Min, 4), -1
	}
	return &out
}

// classes divides all characters into groups that no pattern tells apart.
func (d *dfa) classes() {
	edges := map[rune]bool{0: true, '\n': true, '\n' + 1: true, '0': true, '9' + 1: true, 'A': true, 'Z' + 1: true, '_': true, '_' + 1: true, 'a': true, 'z' + 1: true, utf8.RuneSelf: true}
	for i := range d.insts {
		in := &d.insts[i]
		switch in.Op {
		case syntax.InstRune, syntax.InstRune1:
			if len(in.Rune) == 1 {
				r := in.Rune[0]
				edges[r], edges[r+1] = true, true
				if syntax.Flags(in.Arg)&syntax.FoldCase != 0 {
					for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
						edges[f], edges[f+1] = true, true
					}
				}
			}
			for j := 0; j+1 < len(in.Rune); j += 2 {
				edges[in.Rune[j]], edges[in.Rune[j+1]+1] = true, true
			}
		}
	}
	for r := range edges {
		d.bounds = append(d.bounds, r)
	}
	slices.Sort(d.bounds)
	for _, r := range d.bounds {
		d.reps = append(d.reps, r)
		switch {
		case r == '\n':
			d.kinds = append(d.kinds, afterLine)
		case syntax.IsWordChar(r):
			d.kinds = append(d.kinds, afterWord)
		default:
			d.kinds = append(d.kinds, afterOther)
		}
	}
	for r := range d.ascii {
		d.ascii[r] = d.classOf(rune(r))
	}
}

func (d *dfa) classOf(r rune) uint16 {
	i, exact := slices.BinarySearch(d.bounds, r)
	if !exact {
		i--
	}
	return uint16(i)
}

func (d *dfa) reset() {
	d.index, d.count = map[string]*dfaState{}, 0
	d.first.Store(d.state(nil, atStart))
}

// state returns the state for a set of instructions, which may be new.
func (d *dfa) state(pcs []uint32, prev before) *dfaState {
	slices.Sort(pcs)
	key := make([]byte, 1, 1+3*len(pcs))
	key[0] = byte(prev)
	for _, pc := range pcs {
		key = append(key, byte(pc), byte(pc>>8), byte(pc>>16))
	}
	s := d.index[string(key)]
	if s == nil {
		s = &dfaState{next: make([]atomic.Pointer[dfaState], len(d.reps)+1), pcs: slices.Clone(pcs), prev: prev}
		d.index[string(key)] = s
		d.count++
	}
	return s
}

// possible reports whether any of the patterns can match in s.
func (d *dfa) possible(s string) bool {
	state, built := d.first.Load(), 0
	for i := 0; i < len(s); {
		var class uint16
		if c := s[i]; c < utf8.RuneSelf {
			class = d.ascii[c]
			i++
		} else {
			r, n := utf8.DecodeRuneInString(s[i:])
			class = d.classOf(r)
			i += n
		}
		next := state.next[class].Load()
		if next == nil {
			if built++; built > maxStatesBuilt {
				return true
			}
			next = d.build(state, int(class))
		}
		if next == matched {
			return true
		}
		state = next
	}
	end := state.next[len(d.reps)].Load()
	if end == nil {
		end = d.build(state, len(d.reps))
	}
	return end == matched
}

// build works out where a state leads with a class of characters, or with the
// end of the text.
func (d *dfa) build(from *dfaState, class int) *dfaState {
	d.mu.Lock()
	defer d.mu.Unlock()
	if s := from.next[class].Load(); s != nil {
		return s
	}
	if d.count >= maxStatesKept {
		d.reset() // texts that are being read keep their states until they are done
	}
	at := int(from.prev)*(len(d.reps)+1) + class
	start := d.fresh[at]
	if start == nil {
		start = &entry{}
		start.pcs, start.done = d.follow(d.starts, from.prev, class)
		d.fresh[at] = start
	}
	next, done := d.follow(from.pcs, from.prev, class)
	var s *dfaState
	switch {
	case done || start.done:
		s = matched
	case class == len(d.reps):
		s = d.first.Load() // the text is over, any state will do
	default:
		next = append(next, start.pcs...)
		slices.Sort(next)
		s = d.state(slices.Compact(next), d.kinds[class])
	}
	from.next[class].Store(s)
	return s
}

// follow takes one step with all given instructions. done means that a pattern
// ends before the character.
func (d *dfa) follow(pcs []uint32, prev before, class int) (next []uint32, done bool) {
	end := class == len(d.reps)
	word := !end && d.kinds[class] == afterWord
	var flags syntax.EmptyOp
	if prev == atStart {
		flags |= syntax.EmptyBeginText | syntax.EmptyBeginLine
	}
	if prev == afterLine {
		flags |= syntax.EmptyBeginLine
	}
	if end {
		flags |= syntax.EmptyEndText | syntax.EmptyEndLine
	} else if d.kinds[class] == afterLine {
		flags |= syntax.EmptyEndLine
	}
	if word != (prev == afterWord) {
		flags |= syntax.EmptyWordBoundary
	} else {
		flags |= syntax.EmptyNoWordBoundary
	}
	d.step++
	stack := slices.Clone(pcs)
	for len(stack) > 0 {
		pc := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if d.mark[pc] == d.step {
			continue
		}
		d.mark[pc] = d.step
		in := &d.insts[pc]
		switch in.Op {
		case syntax.InstMatch:
			return nil, true
		case syntax.InstAlt, syntax.InstAltMatch:
			stack = append(stack, in.Out, in.Arg)
		case syntax.InstCapture, syntax.InstNop:
			stack = append(stack, in.Out)
		case syntax.InstEmptyWidth:
			if syntax.EmptyOp(in.Arg)&^flags == 0 {
				stack = append(stack, in.Out)
			}
		case syntax.InstRune, syntax.InstRune1, syntax.InstRuneAny, syntax.InstRuneAnyNotNL:
			if !end && fits(in, d.reps[class]) {
				next = append(next, in.Out)
			}
		}
	}
	return next, false
}

func fits(in *syntax.Inst, r rune) bool {
	switch in.Op {
	case syntax.InstRuneAny:
		return true
	case syntax.InstRuneAnyNotNL:
		return r != '\n'
	}
	return in.MatchRune(r)
}
