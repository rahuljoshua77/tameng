package ingest

import (
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/detect"
)

// Stats are the numbers of the pipeline since the start.
type Stats struct {
	Received, Refused, Dropped atomic.Uint64 // records at the inputs
	Processed, Failed, Repeated,
	Alerts, Panics, StoreFailures atomic.Uint64

	engine     atomic.Pointer[detect.Load]
	storeError atomic.Pointer[string]
	checkpoint atomic.Int64
	stateSize  atomic.Int64

	clocks clocks

	mu      sync.Mutex
	seconds [60]struct{ at, n int64 }
	delay   [len(Buckets) + 1]uint64
	sum     float64
	last    time.Time
}

// Buckets are the limits of the histogram of delays, in seconds.
var Buckets = [...]float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30, 60, 300}

func (s *Stats) done(items []item) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	n := int64(0)
	for i := range items {
		if items[i].err != nil || items[i].again {
			continue
		}
		n++
		d := max(0, now.Sub(items[i].rec.Received).Seconds())
		s.sum += d
		b := 0
		for b < len(Buckets) && d > Buckets[b] {
			b++
		}
		s.delay[b]++
	}
	s.Processed.Add(uint64(n))
	sec := &s.seconds[now.Unix()%60]
	if sec.at != now.Unix() {
		sec.at, sec.n = now.Unix(), 0
	}
	sec.n += n
	if n > 0 {
		s.last = now
	}
}

// Snapshot is the state for the health page.
type Snapshot struct {
	Received   uint64                   `json:"received"`
	Refused    uint64                   `json:"refused"`
	Dropped    uint64                   `json:"dropped"`
	Processed  uint64                   `json:"processed"`
	Failed     uint64                   `json:"failed"`
	Repeated   uint64                   `json:"repeated"`
	Alerts     uint64                   `json:"alerts"`
	Panics     uint64                   `json:"panics"`
	PerSecond  float64                  `json:"per_second"` // mean of the last minute
	Delay50    float64                  `json:"delay_p50_seconds"`
	Delay95    float64                  `json:"delay_p95_seconds"`
	Delay99    float64                  `json:"delay_p99_seconds"`
	LastEvent  time.Time                `json:"last_event,omitzero"`
	Checkpoint time.Time                `json:"last_checkpoint,omitzero"`
	StateBytes int64                    `json:"state_bytes"`
	StoreError string                   `json:"store_error,omitempty"`
	Clocks     map[string]time.Duration `json:"-"`
	Engine     detect.Load              `json:"engine"`
}

// Snapshot reads all numbers.
func (s *Stats) Snapshot() Snapshot {
	x := Snapshot{Received: s.Received.Load(), Refused: s.Refused.Load(), Dropped: s.Dropped.Load(), Processed: s.Processed.Load(), Failed: s.Failed.Load(), Repeated: s.Repeated.Load(), Alerts: s.Alerts.Load(), Panics: s.Panics.Load(), StateBytes: s.stateSize.Load(), Clocks: s.Clocks(time.Now())}
	if e := s.storeError.Load(); e != nil {
		x.StoreError = *e
	}
	if l := s.engine.Load(); l != nil {
		x.Engine = *l
	}
	if c := s.checkpoint.Load(); c > 0 {
		x.Checkpoint = time.UnixMilli(c).UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().Unix()
	n := int64(0)
	for _, v := range s.seconds {
		if now-v.at < 60 {
			n += v.n
		}
	}
	x.PerSecond, x.LastEvent = math.Round(float64(n)/60*10)/10, s.last
	x.Delay50, x.Delay95, x.Delay99 = s.quantile(.5), s.quantile(.95), s.quantile(.99)
	return x
}

func (s *Stats) quantile(q float64) float64 {
	total := uint64(0)
	for _, n := range s.delay {
		total += n
	}
	if total == 0 {
		return 0
	}
	want, have := q*float64(total), 0.0
	for i, n := range s.delay {
		if have+float64(n) >= want && n > 0 {
			low, high := 0.0, Buckets[len(Buckets)-1]
			if i > 0 {
				low = Buckets[i-1]
			}
			if i < len(Buckets) {
				high = Buckets[i]
			}
			return low + (high-low)*(want-have)/float64(n)
		}
		have += float64(n)
	}
	return Buckets[len(Buckets)-1]
}

// Delays returns the histogram for Prometheus.
func (s *Stats) Delays() (counts []uint64, sum float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append(counts, s.delay[:]...), s.sum
}
