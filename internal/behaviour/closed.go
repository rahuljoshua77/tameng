package behaviour

import (
	"hash/fnv"
	"maps"
	"regexp"
	"strings"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
)

// Many fields only ever receive one of a few words: a sort order, a language, a
// category. An application often puts such a word straight into a query, because
// nothing else was ever meant to arrive there. No pattern of attacks is needed
// to see that "coalesce(date,amount)" is not one of them.
const (
	maxChoices  = 12 // more different values than this are not a list to choose from
	keepOdd     = 64
	searchedFor = 5 // different odd values in one field within a day: somebody is trying things out
	newWords    = 4 // networks that brought another ordinary word after the list was known: it is no list
)

// reProse matches names of fields that people write into. A search page that has
// only been opened from three links looks like a list, but it is none.
var reProse = regexp.MustCompile(`(?i)^(?:q|s|kw|query|search|find|keywords?|terms?|phrase|text|body|content|message|msg|comment|note|notes|title|subject|name|bio|about|description|desc|reason|feedback|review|answer|question|prompt|input|address|city|e[_-]?mail|mail|phone|tel|telp|telepon|hp|handphone|mobile|user[_-]?name|login|user[_-]?id|nik|ktp|npwp|passport|cari|pencarian|kata_?kunci|teks|isi|pesan|komentar|catatan|judul|nama|keterangan|deskripsi|alasan|ulasan|jawaban|pertanyaan|alamat|kota|.*[_-](?:query|search|keywords?|text|message|comment|note|notes|title|name|description|reason|address|email|phone|nama|pesan|komentar|catatan|alamat))$`)

func prose(field string) bool {
	return reProse.MatchString(strings.TrimSuffix(field[strings.LastIndexByte(field, '.')+1:], "[]"))
}

// choices is what a field has received so far, as long as it is a short list.
type choices struct {
	Values map[string]int       `json:"v,omitempty"`
	Open   bool                 `json:"o,omitempty"` // too many for a list
	Odd    map[uint64]time.Time `json:"d,omitempty"` // values that do not fit, sent by newcomers
	Vouch  map[string]set       `json:"w,omitempty"` // the same, sent by established visitors: value -> networks
	New    set                  `json:"n,omitempty"` // networks that brought a word after the list was known
}

func (c *choices) clone() choices {
	x := choices{Values: maps.Clone(c.Values), Open: c.Open, Odd: maps.Clone(c.Odd), New: maps.Clone(c.New)}
	for v, s := range c.Vouch {
		if x.Vouch == nil {
			x.Vouch = map[string]set{}
		}
		x.Vouch[v] = maps.Clone(s)
	}
	return x
}

// learn takes the value of a clean request. Once the list is known, one network
// can add a single word to it, or an attacker would send a dozen harmless words
// first and end the protection of the field.
func (c *choices) learn(v, network string, known bool) {
	if c.Open {
		return
	}
	if len(v) > 64 {
		if !known {
			c.open()
		}
		return
	}
	// An address of mail, a telephone number or a key is no word of a list, and a
	// value like it must not stay in memory and in the file of what was learned.
	if _, old := c.Values[v]; !old && core.Redact(v) != v {
		if !known {
			c.open()
		}
		return
	}
	if _, old := c.Values[v]; !old && known {
		if _, again := c.New[network]; again {
			return
		}
		if c.New == nil {
			c.New = set{}
		}
		if c.New.add(network, newWords); len(c.New) >= newWords {
			c.open()
			return
		}
	}
	if c.Values == nil {
		c.Values = map[string]int{}
	}
	if c.Values[v]++; len(c.Values) > maxChoices {
		c.open()
	}
}

func (c *choices) open() { *c = choices{Open: true} }

// closed reports whether the field really is a short list and not just a field
// that few people have used.
func (p *paramStat) closed() bool {
	return !p.Open && p.n >= matureRequests && len(p.actors) >= matureActors && p.n >= 5*len(p.Values)
}

// symbols are the characters of a value beyond words and numbers. strong ones
// belong to code, mild ones to ordinary lists such as "date desc" or "price:asc".
func symbols(s string) (strong, mild uint64, n int) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '-', c == '.', c >= 0x80:
		case strings.IndexByte(" :,/+=?@#&", c) >= 0:
			mild |= 1 << (c & 63)
			n++
		default:
			strong |= 1 << (c & 63)
		}
	}
	return strong, mild, n
}

// strange tells how far a value is from the list, 0 for not at all. A new word
// is fine; what counts are symbols that no value on the list has.
func (p *paramStat) strange(v string) float64 {
	if _, known := p.Values[v]; known {
		return 0
	}
	var known uint64
	for k := range p.Values {
		s, m, _ := symbols(k)
		known |= s | m
	}
	strong, mild, n := symbols(v)
	switch {
	case strong&^known != 0:
		return .72
	case mild == 1<<(' '&63) && !strings.ContainsAny(v, "0123456789"):
		return 0 // several words, which do nothing without a symbol
	case mild&^known != 0 && n >= 3:
		return .6
	case mild&^known != 0:
		return .4
	}
	return 0
}

// codelike reports whether a value holds symbols that belong to code. A broken
// link such as page=2?from=mail does not.
func codelike(v string) bool {
	strong, _, n := symbols(v)
	return strong != 0 || n >= 3 && strings.Count(v, " ") >= 2
}

// breaks judges a value that does not fit a field. The first ones are only
// delayed, because the application may have learned something new. Who looks for
// a hole tries one value after the other, from as many addresses as it takes, so
// the different values are counted for the field and not for the visitor.
// Established visitors end this for a value when two of them send it.
func (p *paramStat) breaks(v, network string, trusted bool, conf float64, now time.Time) float64 {
	if !codelike(v) || conf < .6 {
		return conf
	}
	v = clip(v)
	if trusted {
		if p.Vouch == nil {
			p.Vouch = map[string]set{}
		}
		if s := p.Vouch[v]; s != nil {
			s.add(network, 2)
		} else if len(p.Vouch) < keepOdd {
			p.Vouch[v] = set{network: {}}
		}
		return conf
	}
	if len(p.Vouch[v]) >= 2 {
		return min(conf, .4)
	}
	for h, at := range p.Odd {
		if now.Sub(at) > 24*time.Hour {
			delete(p.Odd, h)
		}
	}
	h := hashOf(v)
	if _, again := p.Odd[h]; !again && len(p.Odd) < keepOdd {
		if p.Odd == nil {
			p.Odd = map[uint64]time.Time{}
		}
		p.Odd[h] = now
	}
	if len(p.Odd) >= searchedFor {
		return max(conf, .8)
	}
	return conf
}

func hashOf(s string) uint64 {
	h := fnv.New64a()
	h.Write([]byte(s))
	return h.Sum64()
}
