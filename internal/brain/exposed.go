package brain

import (
	"sort"
	"time"
)

// Exposure is something of the site itself that others can use, such as a
// credential in a script. It is no attack and has no visitor.
type Exposure struct {
	ID    string    `json:"id"`
	Where string    `json:"where"`
	Text  string    `json:"text"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
}

const maxExposures = 200

// Expose notes one and reports whether it is new.
func (b *Brain) Expose(id, where, text string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if x, known := b.exposures[id]; known {
		x.Last, x.Where = b.now(), where
		return false
	}
	if len(b.exposures) >= maxExposures {
		return false
	}
	b.exposures[id] = &Exposure{ID: id, Where: where, Text: text, First: b.now(), Last: b.now()}
	return true
}

// Exposures lists what was seen within the last 30 days, newest first.
func (b *Brain) Exposures() []Exposure {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := []Exposure{}
	for id, x := range b.exposures {
		if b.now().Sub(x.Last) > 30*24*time.Hour {
			delete(b.exposures, id)
			continue
		}
		out = append(out, *x)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].First.After(out[j].First) })
	return out
}
