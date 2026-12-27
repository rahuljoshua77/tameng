package guard

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
)

// Kind is what happened to a request.
type Kind int

// Every request counts as All, and as one of the others when it applies.
const (
	All      Kind = iota
	Recorded      // forwarded, but written down
	Delayed       // forwarded after a pause
	Refused       // this request was dangerous
	Blocked       // the visitor is blocked, or was from this request on
	Errors        // the application answered 5xx or not at all
	kinds
)

const (
	slotTime  = 10 * time.Second
	slotCount = int(24 * time.Hour / slotTime)
	methodMax = 64
)

// slot is what happened during ten seconds.
type slot struct {
	n       int64 // slots since 1970
	kind    [kinds]atomic.Uint32
	inspect [len(bounds) + 1]atomic.Uint32
	method  [methodMax]atomic.Uint32
}

// Series keeps the last 24 hours in memory for the charts on the dashboard. It
// takes at most 4 MB and starts empty with every process; Prometheus is the
// place for a longer history.
type Series struct {
	slots [slotCount]atomic.Pointer[slot]
	mu    sync.Mutex
	last  [200]Event
	next  int
}

// Event is one decision, for the live list on the dashboard.
type Event struct {
	Time     time.Time `json:"time"`
	Ref      string    `json:"ref"`
	Client   string    `json:"client"`
	Route    string    `json:"route"`
	Action   string    `json:"action"`
	Method   string    `json:"method"`
	Rule     string    `json:"rule"`
	Incident string    `json:"incident"`
	Status   int       `json:"status"`
	Score    float64   `json:"score"`
	Refused  bool      `json:"refused"`
}

func (s *Series) at(t time.Time) *slot {
	n := t.Unix() / int64(slotTime/time.Second)
	p := &s.slots[n%int64(slotCount)]
	for {
		old := p.Load()
		if old != nil && old.n >= n {
			return old
		}
		p.CompareAndSwap(old, &slot{n: n})
	}
}

var methodIndex = func() map[string]int {
	out := map[string]int{}
	for i, m := range core.Catalog() {
		if i < methodMax {
			out[m.ID] = i
		}
	}
	return out
}()

func (s *Series) add(t time.Time, k Kind) { s.at(t).kind[k].Add(1) }

func (s *Series) event(e Event) {
	if i, ok := methodIndex[e.Method]; ok {
		s.at(e.Time).method[i].Add(1)
	}
	s.mu.Lock()
	s.last[s.next%len(s.last)] = e
	s.next++
	s.mu.Unlock()
}

// Events returns the newest decisions first.
func (s *Series) Events(limit int) []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Event{}
	for i := s.next - 1; i >= 0 && i >= s.next-len(s.last) && len(out) < limit; i-- {
		out = append(out, s.last[i%len(s.last)])
	}
	return out
}

// Point sums up one step of a chart.
type Point struct {
	Time     time.Time `json:"time"`
	Seconds  float64   `json:"seconds"` // how much of the step has been observed; 0 means Tameng was not running
	Requests uint32    `json:"requests"`
	Recorded uint32    `json:"recorded"`
	Delayed  uint32    `json:"delayed"`
	Refused  uint32    `json:"refused"`
	Blocked  uint32    `json:"blocked"`
	Errors   uint32    `json:"errors"`
	P50      float64   `json:"p50_ms"`
	P95      float64   `json:"p95_ms"`
}

// Window is a range of the series.
type Window struct {
	Step    int               `json:"step_seconds"`
	Points  []Point           `json:"points"`
	Total   Point             `json:"total"`
	Methods map[string]uint32 `json:"methods"`
}

// Read divides the last span into steps. The steps lie on fixed times, so that
// a chart does not shift each time it is refreshed.
func (s *Series) Read(now, started time.Time, span, step time.Duration) Window {
	w := Window{Step: int(step / time.Second), Points: []Point{}, Methods: map[string]uint32{}}
	end := now.Truncate(step).Add(step)
	var all [len(bounds) + 1]uint32
	for from := end.Add(-span); from.Before(end); from = from.Add(step) {
		p := Point{Time: from}
		seen := earlier(from.Add(step), now).Sub(later(from, started)).Seconds()
		p.Seconds = max(0, seen)
		var hist [len(bounds) + 1]uint32
		for t := from; t.Before(from.Add(step)); t = t.Add(slotTime) {
			n := t.Unix() / int64(slotTime/time.Second)
			x := s.slots[n%int64(slotCount)].Load()
			if x == nil || x.n != n {
				continue
			}
			p.Requests += x.kind[All].Load()
			p.Recorded += x.kind[Recorded].Load()
			p.Delayed += x.kind[Delayed].Load()
			p.Refused += x.kind[Refused].Load()
			p.Blocked += x.kind[Blocked].Load()
			p.Errors += x.kind[Errors].Load()
			for i := range hist {
				hist[i] += x.inspect[i].Load()
			}
			for id, i := range methodIndex {
				if c := x.method[i].Load(); c > 0 {
					w.Methods[id] += c
				}
			}
		}
		p.P50, p.P95 = quantile(hist, .5), quantile(hist, .95)
		for i := range hist {
			all[i] += hist[i]
		}
		w.Total.Seconds += p.Seconds
		w.Total.Requests += p.Requests
		w.Total.Recorded += p.Recorded
		w.Total.Delayed += p.Delayed
		w.Total.Refused += p.Refused
		w.Total.Blocked += p.Blocked
		w.Total.Errors += p.Errors
		w.Points = append(w.Points, p)
	}
	w.Total.Time, w.Total.P50, w.Total.P95 = now, quantile(all, .5), quantile(all, .95)
	return w
}

func earlier(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// quantile estimates a quantile in milliseconds from the buckets.
func quantile(hist [len(bounds) + 1]uint32, q float64) float64 {
	var n uint32
	for _, c := range hist {
		n += c
	}
	if n == 0 {
		return 0
	}
	want, below := q*float64(n), 0.0
	for i, c := range hist {
		if below+float64(c) >= want && c > 0 {
			lo, hi := time.Duration(0), bounds[len(bounds)-1]
			if i > 0 {
				lo = bounds[i-1]
			}
			if i < len(bounds) {
				hi = bounds[i]
			}
			return (float64(lo) + float64(hi-lo)*(want-below)/float64(c)) / float64(time.Millisecond)
		}
		below += float64(c)
	}
	return 0
}
