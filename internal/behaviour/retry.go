package behaviour

import (
	"fmt"
	"strings"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/inspect"
)

// To a program that adapts, a refusal is the result of an experiment: it changes
// what it sent and tries again. So Tameng remembers in which field it refused
// something. Whoever keeps changing the value there gets less benefit of the
// doubt with every attempt, and what comes closest to passing is what is judged
// most strictly.
const (
	retriesOwn     = 3 // different values refused in one field before the next one is judged like this
	retriesAddress = 6 // the same for everybody at one address together
	maxTrials      = 32
)

// A trial is what was refused in one field of one function.
type trial struct {
	Values []uint64  `json:"v"`
	Last   time.Time `json:"t"`
}

func (t *trial) has(h uint64) bool {
	for _, x := range t.Values {
		if x == h {
			return true
		}
	}
	return false
}

// refusedIn notes a value that was refused.
func (a *actor) refusedIn(place string, value uint64, now time.Time) {
	x := a.trials[place]
	if x != nil && now.Sub(x.Last) > 24*time.Hour {
		x = nil
	}
	if x == nil {
		if _, old := a.trials[place]; !old && len(a.trials) >= maxTrials {
			return // enough is known about this visitor
		}
		if a.trials == nil {
			a.trials = map[string]*trial{}
		}
		x = &trial{}
		a.trials[place] = x
	}
	if x.Last = now; len(x.Values) < 16 && !x.has(value) {
		x.Values = append(x.Values, value)
	}
}

func (a *actor) refusals(place string, now time.Time) (n int, x *trial) {
	if x = a.trials[place]; x == nil || now.Sub(x.Last) > 24*time.Hour {
		return 0, nil
	}
	return len(x.Values), x
}

// valueOf returns what a request has in a field that a signal names.
func valueOf(q *inspect.Request, where string) (name, value string, ok bool) {
	where, _, _ = strings.Cut(where, " (")
	for i := range q.Fields {
		if f := &q.Fields[i]; (f.In == "query" || f.In == "body" || f.In == "path" || f.In == "header") && f.Where() == where {
			return where, f.Norm.Text, true
		}
	}
	return where, "", false
}

// retrySignal judges a changed value in a field where others were refused.
func (t *Tracker) retrySignal(a, addr *actor, v *Visit, route string, now time.Time, add func(core.Signal)) {
	if len(a.trials) == 0 && len(addr.trials) == 0 {
		return
	}
	several := false
	if len(addr.trials) > 0 {
		several = t.neighbours(addr) >= 2 // people who have nothing to do with each other
	}
	for i := range v.Req.Fields {
		f := &v.Req.Fields[i]
		if f.In == "cookie" || len(f.Raw) == 0 {
			continue
		}
		place := route + " " + f.Where()
		n, own := a.refusals(place, now)
		all, others := 0, (*trial)(nil)
		if !several {
			all, others = addr.refusals(place, now)
		}
		if n < retriesOwn && all < retriesAddress {
			continue
		}
		h := hashOf(f.Norm.Text)
		if n >= retriesOwn && own.has(h) || n < retriesOwn && others.has(h) || !codelike(f.Norm.Text) {
			continue // the same again teaches nothing, and an ordinary value is no attempt
		}
		add(bsig("probe.retry", "payload-probing", core.FamBehaviour, .65, f.Where(), fmt.Sprintf("changed again after %d different values were refused here", max(n, all))))
		return
	}
}
