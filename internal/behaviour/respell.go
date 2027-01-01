package behaviour

import (
	"fmt"
	"math"
	"math/bits"
	"regexp"
	"slices"
	"time"
	"unicode"

	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/inspect"
)

// A language model refuses a request most of the time, not always. So a program
// sends one refused text again and again, each time with other letters in upper
// case, with the letters inside the words shuffled and a few of them replaced,
// until one spelling gets through. A person who tries again changes the words. A
// text whose words stay the same while their spelling keeps changing is written
// by a program.
//
// Tameng keeps no text. A word becomes two numbers: what stays the same when it
// is respelt, and how it was spelt this time.
const (
	keptTexts     = 2048
	maxTextWords  = 64
	respeltOwn    = 4  // other spellings by one visitor that are recorded...
	respeltLimit  = 6  // ...and refused
	respeltShared = 12 // the same from everybody together, on a page that asks a language model
)

type word struct{ same, spelt uint32 }

type text struct {
	words    []word // of the first spelling
	keys     []uint32
	spelt    map[uint64]struct{}
	by       map[string]int
	total    int
	visitors set
	last     time.Time
}

type texts struct {
	ring [keptTexts]*text
	next int
	find map[uint32]*text
}

func mix(h, c uint32) uint32 { return (h ^ c) * 16777619 }

// wordsOf reads the words of a text with four letters or more.
func wordsOf(s string) (out []word) {
	letters := make([]rune, 0, 32)
	end := func() {
		n := len(letters)
		if n >= 4 && n <= 40 && len(out) < maxTextWords {
			upper := 0
			for _, r := range letters {
				if unicode.IsUpper(r) {
					upper++
				}
			}
			usual := upper == 0 || upper == n || upper == 1 && unicode.IsUpper(letters[0])
			spelt := uint32(2166136261)
			for i, r := range letters {
				if usual {
					spelt = mix(spelt, uint32(unicode.ToLower(r)))
				} else {
					spelt = mix(spelt, uint32(r))
				}
				letters[i] = unicode.ToLower(r)
			}
			slices.Sort(letters[1 : n-1])
			same := uint32(2166136261)
			for _, r := range letters {
				same = mix(same, uint32(r))
			}
			out = append(out, word{same, spelt})
		}
		letters = letters[:0]
	}
	for _, r := range s {
		if unicode.IsLetter(r) {
			letters = append(letters, r)
		} else {
			end()
		}
	}
	end()
	return out
}

// keysOf picks a few numbers that two texts with mostly the same words are
// likely to have in common.
func keysOf(words []word) []uint32 {
	seeds := [...]uint32{0x9e3779b9, 0x85ebca6b, 0xc2b2ae35, 0x27d4eb2f, 0x165667b1, 0xd3a2646c}
	out := make([]uint32, len(seeds))
	for i, seed := range seeds {
		least := uint32(math.MaxUint32)
		for _, w := range words {
			x := (w.same ^ seed) * 0x9e3779b1
			least = min(least, x^bits.RotateLeft32(x, 15))
		}
		out[i] = least ^ uint32(i)
	}
	return out
}

// respelt compares a text with the first spelling of another.
func (t *text) respelt(words []word) (same, other bool) {
	hit, differs := 0, 0
	for _, w := range words {
		for _, x := range t.words {
			if x.same == w.same {
				if hit++; x.spelt != w.spelt {
					differs++
				}
				break
			}
		}
	}
	small, large := min(len(words), len(t.words)), max(len(words), len(t.words))
	if hit < 4 || hit*20 < small*9 || large > small*3/2+1 {
		return false, false
	}
	return true, differs*5 >= hit*2
}

func (x *texts) store(words []word, keys []uint32, now time.Time) *text {
	if x.find == nil {
		x.find = map[uint32]*text{}
	}
	if old := x.ring[x.next]; old != nil {
		for _, k := range old.keys {
			if x.find[k] == old {
				delete(x.find, k)
			}
		}
	}
	t := &text{words: words, last: now}
	x.ring[x.next] = t
	x.next = (x.next + 1) % keptTexts
	x.link(t, keys)
	return t
}

func (x *texts) link(t *text, keys []uint32) {
	for _, k := range keys {
		if len(t.keys) < 48 && x.find[k] != t {
			x.find[k] = t
			t.keys = append(t.keys, k)
		}
	}
}

// reAssistant matches pages that hand a text to a language model.
var reAssistant = regexp.MustCompile(`/(?:[\w-]*(?:chat|assistant|copilot|bot|llm|gpt|prompt|completion)[\w-]*|ask(?:-?ai)?|ai|generate|messages|respons(?:es))(?:/|$)`)

// utterance is one text of a request, read into its numbers.
type utterance struct {
	f     *inspect.Field
	words []word
	keys  []uint32
}

// utterances reads the newest texts that a request brings. It needs no lock, and
// for long texts it is the dearest part of the search.
func utterances(v *Visit) (out []utterance) {
	if v.Req.Method != "POST" && v.Req.Method != "PUT" && v.Req.Method != "PATCH" {
		return nil
	}
	for i := len(v.Req.Fields) - 1; i >= 0 && len(out) < 3; i-- { // a chat sends what was said before along, the new part last
		f := &v.Req.Fields[i]
		if f.In != "body" || f.Noise || len(f.Norm.Text) < 24 || len(f.Norm.Text) > 8000 || f.Kind != "" && f.Kind != "string" {
			continue
		}
		words := wordsOf(f.Norm.Text)
		if len(words) < 4 {
			continue
		}
		out = append(out, utterance{f, words, keysOf(words)})
	}
	return out
}

// respellSignal looks for texts that were sent before in another spelling.
func (t *Tracker) respellSignal(v *Visit, said []utterance, route, who string, addr *actor, now time.Time, add func(core.Signal)) {
	for _, u := range said {
		if t.respell(v, u, route, who, addr, now, add) {
			return
		}
	}
}

func (t *Tracker) respell(v *Visit, u utterance, route, who string, addr *actor, now time.Time, add func(core.Signal)) bool {
	f, words, keys := u.f, u.words, u.keys
	var known *text
	other := false
	for _, k := range keys {
		x := t.texts.find[k]
		if x == nil || x == known || now.Sub(x.last) > 24*time.Hour {
			continue
		}
		if same, differs := x.respelt(words); same {
			known, other = x, differs
			break
		}
	}
	if known == nil {
		t.texts.store(words, keys, now)
		return false
	}
	known.last = now
	if !other {
		return false
	}
	h := uint64(14695981039346656037)
	for _, w := range words {
		h = (h ^ uint64(w.spelt)) * 1099511628211
	}
	if _, again := known.spelt[h]; again {
		return false
	}
	if known.spelt == nil {
		known.spelt, known.by, known.visitors = map[uint64]struct{}{}, map[string]int{}, set{}
	}
	if len(known.spelt) < 256 {
		known.spelt[h] = struct{}{}
	}
	t.texts.link(known, keys)
	known.total++
	own, names := 0, []string{v.Client}
	if who != v.Client {
		names = append(names, who)
	}
	if t.neighbours(addr) < 2 {
		names = append(names, v.Address)
	}
	for _, k := range names {
		if n, counted := known.by[k]; counted || len(known.by) < 256 {
			known.by[k] = n + 1
			own = max(own, n+1)
		}
	}
	known.visitors.add(v.Client, 64)
	conf := 0.0
	switch {
	case own >= respeltLimit, known.total >= respeltShared && (t.asks[route] || reAssistant.MatchString(route)):
		conf = .78
	case own >= respeltOwn, known.total >= respeltShared:
		conf = .5
	default:
		return false
	}
	add(bsig("text.respelt", "prompt-variation", core.FamBehaviour, conf, f.Where(), fmt.Sprintf("one text in %d different spellings, %d of them from this visitor, %d visitors", known.total+1, own, len(known.visitors))))
	return true
}

// An application knows best when its own safeguard has said no. When it tells
// Tameng, whatever a visitor changes from one attempt to the next, the number of
// attempts is limited.
const (
	declinedNoted = 10 // refusals by the application within about a day that are recorded...
	declinedLimit = 20 // ...and that end the attempts
)

func (a *actor) declinedOn(route string, now time.Time) float64 { return a.declined[route].left(now) }

func (a *actor) decline(route string, now time.Time) {
	x, known := a.declined[route]
	if !known && len(a.declined) >= 8 {
		return
	}
	if a.declined == nil {
		a.declined = map[string]tries{}
	}
	a.declined[route] = tries{n: x.left(now) + 1, at: now}
}

func (t *Tracker) declineSignal(route string, client, person, addr *actor, now time.Time, add func(core.Signal)) {
	if !t.asks[route] {
		return
	}
	n := max(client.declinedOn(route, now), person.declinedOn(route, now))
	if n < 2*declinedLimit && t.neighbours(addr) < 2 {
		n = max(n, addr.declinedOn(route, now)/2)
	}
	n = math.Round(n)
	switch {
	case n >= declinedLimit:
		add(bsig("text.declined", "prompt-variation", core.FamBehaviour, .78, "actor", fmt.Sprintf("the application has refused %.0f requests of this kind", n)))
	case n >= declinedNoted:
		add(bsig("text.declined", "prompt-variation", core.FamBehaviour, .5, "actor", fmt.Sprintf("the application has refused %.0f requests of this kind", n)))
	}
}
