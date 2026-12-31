package inspect

import (
	"math/bits"
	"slices"
	"strings"
)

// A lexicon knows the words that hundreds of patterns need, and finds all of
// them in a text in one pass, however many there are (Aho and Corasick, 1975).
// A pattern runs only when its words are there, so another thousand rules cost
// an ordinary request next to nothing.
//
// Every pattern belongs to an owner, a number that the caller chooses. An owner
// without words is always a candidate.
type lexicon struct {
	class [256]uint8 // letters that occur in no word share class 0
	width int
	next  []int32 // state (a multiple of width) + class -> state
	at    []int32 // state / width -> entry in hits, 0 for none
	hits  [][]hit

	words  int
	owners int
	always bitset
}

type hit struct {
	word   int32
	owners []int32 // patterns that become candidates
}

type bitset []uint64

func newBitset(n int) bitset    { return make(bitset, (n+63)/64) }
func (b bitset) set(i int)      { b[i>>6] |= 1 << (i & 63) }
func (b bitset) has(i int) bool { return b[i>>6]&(1<<(i&63)) != 0 }
func (b bitset) any(lo, hi int) bool { // of lo <= i < hi
	for i := lo; i < hi; i = (i | 63) + 1 {
		w := b[i>>6] >> (i & 63)
		if n := bits.TrailingZeros64(w); w != 0 && i+n < hi {
			return true
		}
	}
	return false
}

// A scan is a text together with the words that were found in it.
type scan struct {
	text  string
	chars gate
	found bitset // nil when there is none
	may   bitset // owners that can match
}

// maxStates limits the memory for an operator's own rules. Words beyond it are
// searched one by one.
const maxStates = 1 << 16

type lexiconBuilder struct {
	ids    map[string]int32
	owners map[int32][]int32
	list   []string
	always []int32
	size   int // upper limit for the number of states
}

// add registers a pattern and gives its words their numbers.
func (b *lexiconBuilder) add(owner int, n *need) {
	if b.ids == nil {
		b.ids, b.owners = map[string]int32{}, map[int32][]int32{}
	}
	b.number(n)
	starts, ok := n.triggers()
	if !ok {
		b.always = append(b.always, int32(owner))
		return
	}
	for _, id := range starts {
		b.owners[id] = append(b.owners[id], int32(owner))
	}
}

func (b *lexiconBuilder) number(n *need) {
	if n == nil {
		return
	}
	for _, x := range n.any {
		b.number(x)
	}
	for _, x := range n.all {
		b.number(x)
	}
	if len(n.word) < 2 {
		return // charsOf answers that
	}
	id, ok := b.ids[n.word]
	if !ok {
		if b.size += len(n.word); b.size > maxStates {
			return
		}
		b.list = append(b.list, n.word)
		id = int32(len(b.list)) // 0 means that the word has no number
		b.ids[n.word] = id
	}
	n.id = id
}

// triggers returns words of which every text that fulfils n contains at least
// one, or false when there is no such set.
func (n *need) triggers() ([]int32, bool) {
	switch {
	case n == nil:
		return nil, false
	case n.id > 0:
		return []int32{n.id}, true
	case n.any != nil:
		var out []int32
		for _, x := range n.any {
			ids, ok := x.triggers()
			if !ok {
				return nil, false
			}
			out = append(out, ids...)
		}
		return out, true
	}
	// Sorted by length: the first one is the rarest.
	for _, x := range n.all {
		if ids, ok := x.triggers(); ok {
			return ids, true
		}
	}
	return nil, false
}

func (b *lexiconBuilder) build(owners int) *lexicon {
	l := &lexicon{words: len(b.list) + 1, owners: owners, always: newBitset(owners), hits: make([][]hit, 1)}
	for _, o := range b.always {
		l.always.set(int(o))
	}
	l.width = 1
	for _, w := range b.list {
		for i := 0; i < len(w); i++ {
			if l.class[w[i]] == 0 {
				l.class[w[i]] = uint8(l.width) // at most 255: no word contains all 256 bytes
				l.width++
			}
		}
	}
	// The tree of all words.
	grow := func() int32 {
		at := int32(len(l.next))
		l.next = append(l.next, make([]int32, l.width)...)
		return at
	}
	grow()
	ends := map[int32][]int32{}
	for i, w := range b.list {
		s := int32(0)
		for j := 0; j < len(w); j++ {
			slot := s + int32(l.class[w[j]])
			if l.next[slot] == 0 {
				l.next[slot] = grow()
			}
			s = l.next[slot]
		}
		ends[s] = append(ends[s], int32(i+1))
	}
	// Where to go on when a word breaks off: the longest end of what was read
	// that is the beginning of another word.
	w32 := int32(l.width)
	fail := make([]int32, len(l.next)/l.width)
	l.at = make([]int32, len(fail))
	queue := []int32{0}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		f := fail[s/w32]
		if s != 0 {
			var all []hit
			if e := l.at[f/w32]; e > 0 {
				all = append(all, l.hits[e]...)
			}
			for _, id := range ends[s] {
				all = append(all, hit{id, b.owners[id]})
			}
			if len(all) > 0 {
				l.at[s/w32] = int32(len(l.hits))
				l.hits = append(l.hits, all)
			}
		}
		for c := int32(0); c < w32; c++ {
			t := l.next[s+c]
			switch {
			case t == 0 && s != 0:
				l.next[s+c] = l.next[f+c]
			case t != 0:
				if s != 0 {
					fail[t/w32] = l.next[f+c]
				}
				queue = append(queue, t)
			}
		}
	}
	l.next = slices.Clone(l.next) // without the room for more
	return l
}

// read finds the words of s.
func (l *lexicon) read(s string) scan {
	out := scan{text: s, may: l.always}
	l.more(&out, s)
	return out
}

// more adds the words of another text. The conditions of one rule may be
// fulfilled in different places of a request.
func (l *lexicon) more(out *scan, s string) {
	state, next, width := int32(0), l.next, int32(l.width)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 64 {
			out.chars.lo |= 1 << c
		} else if c < 128 {
			out.chars.hi |= 1 << (c - 64)
		}
		state = next[state+int32(l.class[c])]
		if state == 0 {
			continue
		}
		if e := l.at[state/width]; e > 0 {
			l.note(out, l.hits[e])
		}
	}
}

func (l *lexicon) note(out *scan, list []hit) {
	if out.found == nil {
		both := make(bitset, len(l.always)+(l.words+63)/64)
		copy(both, l.always)
		out.may, out.found = both[:len(l.always)], both[len(l.always):]
	}
	for _, h := range list {
		if out.found.has(int(h.word)) {
			continue
		}
		out.found.set(int(h.word))
		for _, o := range h.owners {
			out.may.set(int(o))
		}
	}
}

// in reports whether a text fulfils n. The text must have been read with the
// lexicon that n was added to.
func (n *need) in(t *scan) bool {
	switch {
	case n == nil:
		return true
	case n.id > 0:
		return t.found != nil && t.found.has(int(n.id))
	case len(n.word) == 1 && n.word[0] < 128:
		var g gate
		g.add(rune(n.word[0]))
		return g.lo&t.chars.lo != 0 || g.hi&t.chars.hi != 0
	case n.word != "":
		return t.text == "" || strings.Contains(t.text, n.word) // several texts: unknown
	case n.any != nil:
		for _, x := range n.any {
			if x.in(t) {
				return true
			}
		}
		return false
	}
	for _, x := range n.all {
		if !x.in(t) {
			return false
		}
	}
	return true
}
