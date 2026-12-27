// Package decide turns evidence into an action. Every threshold that can hurt a
// legitimate user lives here, in code. No model output reaches this package
// except as a capped signal.
package decide

import (
	"fmt"
	"math"
	"sort"

	"github.com/rahuljoshua77/tameng/internal/core"
)

// Action is what the gateway does with one request.
type Action string

const (
	Allow   Action = "allow"
	Observe Action = "observe" // forwarded, recorded
	Slow    Action = "slow"    // forwarded after a delay
	Deny    Action = "deny"    // this request is refused, the actor is not punished
	Block   Action = "block"   // refused, and the actor is blocked for a while
)

// Thresholds of the fused score.
const (
	ObserveAt = .35
	SlowAt    = .6
	DenyAt    = .75
	BlockAt   = .9
)

// Decision is the explainable result.
type Decision struct {
	Action   Action        `json:"action"`
	Score    float64       `json:"score"`
	Method   string        `json:"method,omitempty"` // strongest attack method
	Families []core.Family `json:"families,omitempty"`
	Why      string        `json:"why,omitempty"`

	// Fresh is the score without the history of the visitor. Only this is
	// remembered, otherwise a history would keep feeding itself.
	Fresh float64 `json:"-"`
	// Excused says that only limited rules speak against an established visitor,
	// so what they did is not held against them.
	Excused bool `json:"-"`
}

// Weigher adjusts a rule's confidence by its track record.
type Weigher interface {
	Weight(rule string) float64
	Limited(s core.Signal) bool // here, for this visitor
}

// tells reports whether a finding of this kind says what the visitor sent,
// rather than that it was unusual.
func tells(f core.Family) bool {
	return f != core.FamProfile && f != core.FamBehaviour && f != core.FamAI
}

// Fuse combines signals.
//
// Inside one family signals are correlated (five SQL rules firing on one string
// is one observation), so a second rule adds little. Across families they are
// treated as independent and combined with noisy-OR. Blocking an actor needs
// either two families that agree or one decisive signal: a single regular
// expression can refuse a request but cannot ban a visitor.
func Fuse(signals []core.Signal, carried float64, w Weigher) Decision {
	type fam struct{ best, second float64 }
	fams := map[core.Family]*fam{}
	decisive, limitedOnly, limited, content := false, true, false, false
	perMethod := map[string]float64{}
	for _, s := range signals {
		c := s.Confidence * w.Weight(s.Rule)
		if s.Family == core.FamAI {
			c = min(c, .5)
		}
		f := fams[s.Family]
		if f == nil {
			f = &fam{}
			fams[s.Family] = f
		}
		if c > f.best {
			f.best, f.second = c, f.best
		} else if c > f.second {
			f.second = c
		}
		if c >= ObserveAt {
			switch {
			case !w.Limited(s):
				limitedOnly = false
				decisive = decisive || s.Decisive && c >= .85
			case tells(s.Family):
				limited, content = true, true
			default:
				limited = true
			}
		}
		sev := 5
		if m, ok := core.MethodByID(s.Method); ok {
			sev = m.Severity
		}
		if v := c * (1 + float64(sev)/20); v > perMethod[s.Method] {
			perMethod[s.Method] = v
		}
	}
	d := Decision{Action: Allow}
	miss, strong, sure := 1.0, 0, 0
	for name, f := range fams {
		p := 1 - (1-f.best)*(1-.3*f.second)
		miss *= 1 - p
		if p >= .3 {
			strong++
			d.Families = append(d.Families, name)
		}
		if p >= .5 {
			sure++
		}
	}
	d.Score = 1 - miss
	d.Fresh = d.Score
	// History tips a doubtful request over but can never condemn a clean one.
	if d.Score >= .2 {
		d.Score = 1 - (1-d.Score)*(1-.5*carried)
	}
	d.Score = math.Round(d.Score*1000) / 1000
	sort.Slice(d.Families, func(i, j int) bool { return d.Families[i] < d.Families[j] })
	for m, v := range perMethod {
		if v > perMethod[d.Method] || d.Method == "" || v == perMethod[d.Method] && m < d.Method {
			d.Method = m
		}
	}
	switch {
	case d.Score >= BlockAt && (decisive || sure >= 2) && !limitedOnly:
		d.Action = Block
		d.Why = fmt.Sprintf("score %.2f from %d kinds of evidence", d.Score, sure)
		if decisive {
			d.Why = fmt.Sprintf("score %.2f with decisive proof", d.Score)
		}
	case d.Score >= DenyAt && (!limitedOnly || content || strong >= 2):
		d.Action = Deny
		d.Why = fmt.Sprintf("score %.2f, not enough to block the visitor", d.Score)
	case d.Score >= SlowAt:
		d.Action = Slow
		d.Why = fmt.Sprintf("score %.2f, doubtful", d.Score)
	case d.Score >= ObserveAt:
		d.Action = Observe
		d.Why = fmt.Sprintf("score %.2f, only recorded", d.Score)
	}
	if d.Action == Allow {
		d.Method = ""
	}
	d.Excused = limited && limitedOnly
	return d
}
